"""Drop-in `fusepy` compatibility layer running across Windows (WinFsp/ProjFS/Dokan) and Linux (FUSE3)."""

from __future__ import annotations

import ctypes
import errno
import inspect
import os
import stat as stat_mod
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from ._native import (
    OP_ACCESS,
    OP_CHMOD,
    OP_CHOWN,
    OP_CREATE,
    OP_DESTROY,
    OP_FLUSH,
    OP_FSYNC,
    OP_GETATTR,
    OP_INIT,
    OP_LINK,
    OP_MKDIR,
    OP_OPEN,
    OP_OPENDIR,
    OP_READ,
    OP_READDIR,
    OP_READLINK,
    OP_RELEASE,
    OP_RELEASEDIR,
    OP_RENAME,
    OP_RMDIR,
    OP_STATFS,
    OP_SYMLINK,
    OP_TRUNCATE,
    OP_UNLINK,
    OP_UTIMENS,
    OP_WRITE,
    PLYFS_O_ACCMODE,
    PLYFS_O_RDONLY,
    PLYFS_O_TRUNC,
    PLYFS_UTIME_NOW,
    PLYFS_UTIME_OMIT,
    PlyfsFuseOperations,
    PlyfsFuseStat,
    PlyfsFuseStatVfs,
    load_plyfs_core,
)
from .mount import MountHandle, mount
from .simplefs import _exc_to_neg_errno, _fill_fuse_stat, _norm_fuse_path

_ENOSYS = getattr(errno, "ENOSYS", errno.EINVAL)


class FuseOSError(OSError):
    def __init__(self, err: int) -> None:
        super().__init__(err, os.strerror(err) if err else "")


def fuse_get_context() -> Tuple[int, int, int]:
    """Return `(uid, gid, pid)` for the active FUSE operation."""
    core = load_plyfs_core()
    if core is None:
        return (0, 0, os.getpid())
    ctx_ptr = core.plyfs_fuse_get_context()
    if not ctx_ptr:
        return (0, 0, os.getpid())
    ctx = ctx_ptr.contents
    return (int(ctx.uid), int(ctx.gid), int(ctx.pid))


class Operations:
    """Upstream-compatible `fusepy.Operations` base class."""

    def __call__(self, op: str, *args: Any) -> Any:
        if not hasattr(self, op):
            raise FuseOSError(_ENOSYS)
        return getattr(self, op)(*args)

    def access(self, path: str, amode: int) -> int:
        return 0

    def chmod(self, path: str, mode: int) -> int:
        raise FuseOSError(errno.EROFS)

    def chown(self, path: str, uid: int, gid: int) -> int:
        raise FuseOSError(errno.EROFS)

    def create(self, path: str, mode: int, fi: Any = None) -> int:
        raise FuseOSError(errno.EROFS)

    def destroy(self, path: str) -> None:
        return None

    def flush(self, path: str, fh: int) -> int:
        return 0

    def fsync(self, path: str, datasync: int, fh: int) -> int:
        return 0

    def getattr(self, path: str, fh: Optional[int] = None) -> Dict[str, Any]:
        if path != "/":
            raise FuseOSError(errno.ENOENT)
        return {"st_mode": stat_mod.S_IFDIR | 0o755, "st_nlink": 2}

    def init(self, path: str) -> None:
        return None

    def link(self, target: str, source: str) -> int:
        raise FuseOSError(errno.EROFS)

    def mkdir(self, path: str, mode: int) -> int:
        raise FuseOSError(errno.EROFS)

    def open(self, path: str, flags: int) -> int:
        return 0

    def opendir(self, path: str) -> int:
        return 0

    def read(self, path: str, size: int, offset: int, fh: int) -> bytes:
        raise FuseOSError(errno.EIO)

    def readdir(self, path: str, fh: int) -> Iterable[Union[str, Tuple[str, Dict[str, Any], int]]]:
        return [".", ".."]

    def readlink(self, path: str) -> str:
        raise FuseOSError(errno.ENOENT)

    def release(self, path: str, fh: int) -> int:
        return 0

    def releasedir(self, path: str, fh: int) -> int:
        return 0

    def rename(self, old: str, new: str) -> int:
        raise FuseOSError(errno.EROFS)

    def rmdir(self, path: str) -> int:
        raise FuseOSError(errno.EROFS)

    def statfs(self, path: str) -> Dict[str, int]:
        return {}

    def symlink(self, target: str, source: str) -> int:
        raise FuseOSError(errno.EROFS)

    def truncate(self, path: str, length: int, fh: Optional[int] = None) -> int:
        raise FuseOSError(errno.EROFS)

    def unlink(self, path: str) -> int:
        raise FuseOSError(errno.EROFS)

    def utimens(self, path: str, times: Optional[Tuple[float, float]] = None) -> int:
        return 0

    def write(self, path: str, data: bytes, offset: int, fh: int) -> int:
        raise FuseOSError(errno.EROFS)

    def _to_plyfs_fuse_ops(
        self, encoding: str = "utf-8", force_ro: Optional[bool] = None
    ) -> Tuple[PlyfsFuseOperations, List[Any], bool, str]:
        ops_obj = self
        cls = type(ops_obj)
        write_methods = ("write", "create", "truncate", "mkdir", "unlink", "rmdir", "rename", "symlink", "link")
        inferred_ro = not any(getattr(cls, m) is not getattr(Operations, m) for m in write_methods)
        ro = inferred_ro if force_ro is None else bool(force_ro)
        writable = not ro

        handle_lock = threading.Lock()
        open_paths: Dict[int, str] = {}

        def _accepts_extra_arg(method_name: str, expected_min_with_extra: int) -> bool:
            fn = getattr(cls, method_name, None)
            if fn is None:
                return True
            try:
                sig = inspect.signature(fn)
                params = list(sig.parameters.values())
                if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
                    return True
                return len(params) >= expected_min_with_extra
            except (TypeError, ValueError):
                return True

        getattr_takes_fh = _accepts_extra_arg("getattr", 3)
        truncate_takes_fh = _accepts_extra_arg("truncate", 4)
        create_takes_fi = _accepts_extra_arg("create", 4)

        def path_from_args(raw_path: Optional[bytes], fi_ptr) -> str:
            if raw_path:
                return _norm_fuse_path(raw_path)
            if fi_ptr:
                fh = int(fi_ptr.contents.fh)
                with handle_lock:
                    if fh in open_paths:
                        return open_paths[fh]
            return "/"

        @OP_INIT
        def _cb_init(_conn, _cfg):
            try:
                ops_obj("init", "/")
            except Exception:
                pass
            return None

        @OP_DESTROY
        def _cb_destroy(_priv):
            try:
                ops_obj("destroy", "/")
            except Exception:
                pass

        @OP_GETATTR
        def _cb_getattr(raw_path, st_ptr, fi_ptr):
            try:
                path = path_from_args(raw_path, fi_ptr)
                fh = int(fi_ptr.contents.fh) if fi_ptr else None
                res = ops_obj("getattr", path, fh) if getattr_takes_fh else ops_obj("getattr", path)
                _fill_fuse_stat(res, writable, st_ptr.contents)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_READLINK
        def _cb_readlink(raw_path, buf_ptr, buf_size):
            try:
                if buf_size == 0 or not buf_ptr:
                    return -errno.EINVAL
                tgt = str(ops_obj("readlink", _norm_fuse_path(raw_path))).encode(encoding)
                n = min(len(tgt), int(buf_size) - 1)
                if n > 0:
                    ctypes.memmove(buf_ptr, tgt, n)
                ctypes.memset(ctypes.c_void_p(int(buf_ptr) + n), 0, 1)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_OPENDIR
        def _cb_opendir(raw_path, fi_ptr):
            try:
                fh = ops_obj("opendir", _norm_fuse_path(raw_path))
                if fi_ptr:
                    fi_ptr.contents.fh = int(fh or 0)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_READDIR
        def _cb_readdir(raw_path, buf_ptr, filler, _off, fi_ptr, _flags):
            try:
                path = path_from_args(raw_path, fi_ptr)
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                for item in ops_obj("readdir", path, fh):
                    if isinstance(item, tuple):
                        name = item[0]
                        attrs = item[1] if len(item) > 1 else None
                        off = int(item[2]) if len(item) > 2 and item[2] is not None else 0
                        if not name or name in (".", ".."):
                            continue
                        if attrs:
                            st = PlyfsFuseStat()
                            _fill_fuse_stat(attrs, writable, st)
                            filler(buf_ptr, str(name).encode(encoding), ctypes.byref(st), off, 0)
                        else:
                            filler(buf_ptr, str(name).encode(encoding), None, off, 0)
                    else:
                        name = str(item)
                        if not name or name in (".", ".."):
                            continue
                        filler(buf_ptr, name.encode(encoding), None, 0, 0)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_RELEASEDIR
        def _cb_releasedir(raw_path, fi_ptr):
            try:
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                ops_obj("releasedir", path_from_args(raw_path, fi_ptr), fh)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_OPEN
        def _cb_open(raw_path, fi_ptr):
            try:
                path = _norm_fuse_path(raw_path)
                flags = int(fi_ptr.contents.flags) if fi_ptr else PLYFS_O_RDONLY
                if ro and (((flags & PLYFS_O_ACCMODE) != PLYFS_O_RDONLY) or ((flags & PLYFS_O_TRUNC) != 0)):
                    return -errno.EROFS
                fh = int(ops_obj("open", path, flags) or 0)
                if fi_ptr:
                    fi_ptr.contents.fh = fh
                if fh != 0:
                    with handle_lock:
                        open_paths[fh] = path
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_CREATE
        def _cb_create(raw_path, mode, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                path = _norm_fuse_path(raw_path)
                if create_takes_fi:
                    fh = int(ops_obj("create", path, int(mode), fi_ptr.contents if fi_ptr else None) or 0)
                else:
                    fh = int(ops_obj("create", path, int(mode)) or 0)
                if fi_ptr:
                    fi_ptr.contents.fh = fh
                if fh != 0:
                    with handle_lock:
                        open_paths[fh] = path
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_READ
        def _cb_read(raw_path, buf_ptr, size, offset, fi_ptr):
            try:
                path = path_from_args(raw_path, fi_ptr)
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                if size == 0 or not buf_ptr:
                    return 0
                data = ops_obj("read", path, int(size), int(offset), fh)
                if not data:
                    return 0
                raw_bytes = bytes(data)
                n = min(len(raw_bytes), int(size))
                if n > 0:
                    ctypes.memmove(buf_ptr, raw_bytes, n)
                return n
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_WRITE
        def _cb_write(raw_path, buf_ptr, size, offset, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                path = path_from_args(raw_path, fi_ptr)
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                data = ctypes.string_at(buf_ptr, int(size)) if size > 0 else b""
                n = ops_obj("write", path, data, int(offset), fh)
                return int(n) if n is not None else len(data)
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_FLUSH
        def _cb_flush(raw_path, fi_ptr):
            try:
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                ops_obj("flush", path_from_args(raw_path, fi_ptr), fh)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_FSYNC
        def _cb_fsync(raw_path, datasync, fi_ptr):
            try:
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                ops_obj("fsync", path_from_args(raw_path, fi_ptr), int(datasync), fh)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_RELEASE
        def _cb_release(raw_path, fi_ptr):
            try:
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                path = path_from_args(raw_path, fi_ptr)
                with handle_lock:
                    open_paths.pop(fh, None)
                ops_obj("release", path, fh)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_TRUNCATE
        def _cb_truncate(raw_path, length, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                fh = int(fi_ptr.contents.fh) if fi_ptr else None
                if truncate_takes_fh:
                    ops_obj("truncate", path_from_args(raw_path, fi_ptr), int(length), fh)
                else:
                    ops_obj("truncate", path_from_args(raw_path, fi_ptr), int(length))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_MKDIR
        def _cb_mkdir(raw_path, mode):
            if ro:
                return -errno.EROFS
            try:
                ops_obj("mkdir", _norm_fuse_path(raw_path), int(mode))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_UNLINK
        def _cb_unlink(raw_path):
            if ro:
                return -errno.EROFS
            try:
                ops_obj("unlink", _norm_fuse_path(raw_path))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_RMDIR
        def _cb_rmdir(raw_path):
            if ro:
                return -errno.EROFS
            try:
                ops_obj("rmdir", _norm_fuse_path(raw_path))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_RENAME
        def _cb_rename(raw_from, raw_to, _flags):
            if ro:
                return -errno.EROFS
            try:
                ops_obj("rename", _norm_fuse_path(raw_from), _norm_fuse_path(raw_to))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_CHMOD
        def _cb_chmod(raw_path, mode, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                ops_obj("chmod", path_from_args(raw_path, fi_ptr), int(mode))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_CHOWN
        def _cb_chown(raw_path, uid, gid, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                ops_obj("chown", path_from_args(raw_path, fi_ptr), int(uid), int(gid))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_UTIMENS
        def _cb_utimens(raw_path, tv_ptr, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                times = None
                if tv_ptr:
                    now_s = time.time()
                    def _to_float(idx: int) -> float:
                        ts = tv_ptr[idx]
                        if ts.tv_nsec == PLYFS_UTIME_NOW or ts.tv_nsec == PLYFS_UTIME_OMIT:
                            return now_s
                        return float(ts.tv_sec) + float(ts.tv_nsec) / 1_000_000_000.0
                    times = (_to_float(0), _to_float(1))
                ops_obj("utimens", path_from_args(raw_path, fi_ptr), times)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_SYMLINK
        def _cb_symlink(raw_target, raw_link):
            if ro:
                return -errno.EROFS
            try:
                t = raw_target.decode(encoding, errors="surrogateescape") if raw_target else ""
                ops_obj("symlink", _norm_fuse_path(raw_link), t)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_LINK
        def _cb_link(raw_target, raw_link):
            if ro:
                return -errno.EROFS
            try:
                ops_obj("link", _norm_fuse_path(raw_link), _norm_fuse_path(raw_target))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_STATFS
        def _cb_statfs(raw_path, stvfs_ptr):
            try:
                d = ops_obj("statfs", _norm_fuse_path(raw_path)) or {}
                sv: PlyfsFuseStatVfs = stvfs_ptr.contents
                sv.f_bsize = int(d.get("f_bsize", 4096))
                sv.f_frsize = int(d.get("f_frsize", sv.f_bsize))
                sv.f_blocks = int(d.get("f_blocks", 1024 * 1024))
                sv.f_bfree = int(d.get("f_bfree", 0 if ro else sv.f_blocks))
                sv.f_bavail = int(d.get("f_bavail", sv.f_bfree))
                sv.f_files = int(d.get("f_files", 0))
                sv.f_ffree = int(d.get("f_ffree", 0))
                sv.f_favail = int(d.get("f_favail", 0))
                sv.f_namemax = int(d.get("f_namemax", 255))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_ACCESS
        def _cb_access(raw_path, mask):
            try:
                if ro and (mask & os.W_OK):
                    return -errno.EROFS
                ops_obj("access", _norm_fuse_path(raw_path), int(mask))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        ops = PlyfsFuseOperations()
        ops.init = _cb_init
        ops.destroy = _cb_destroy
        ops.getattr = _cb_getattr
        ops.readlink = _cb_readlink
        ops.opendir = _cb_opendir
        ops.readdir = _cb_readdir
        ops.releasedir = _cb_releasedir
        ops.open = _cb_open
        ops.create = _cb_create
        ops.read = _cb_read
        ops.write = _cb_write
        ops.flush = _cb_flush
        ops.fsync = _cb_fsync
        ops.release = _cb_release
        ops.truncate = _cb_truncate
        ops.mkdir = _cb_mkdir
        ops.unlink = _cb_unlink
        ops.rmdir = _cb_rmdir
        ops.rename = _cb_rename
        ops.chmod = _cb_chmod
        ops.chown = _cb_chown
        ops.utimens = _cb_utimens
        ops.symlink = _cb_symlink
        ops.link = _cb_link
        ops.statfs = _cb_statfs
        ops.access = _cb_access

        keepalive = [
            _cb_init,
            _cb_destroy,
            _cb_getattr,
            _cb_readlink,
            _cb_opendir,
            _cb_readdir,
            _cb_releasedir,
            _cb_open,
            _cb_create,
            _cb_read,
            _cb_write,
            _cb_flush,
            _cb_fsync,
            _cb_release,
            _cb_truncate,
            _cb_mkdir,
            _cb_unlink,
            _cb_rmdir,
            _cb_rename,
            _cb_chmod,
            _cb_chown,
            _cb_utimens,
            _cb_symlink,
            _cb_link,
            _cb_statfs,
            _cb_access,
        ]
        return ops, keepalive, ro, type(ops_obj).__name__


class LoggingMixIn:
    """Optional logging mix-in matching `fusepy.LoggingMixIn`."""

    def __call__(self, op: str, path: str, *args: Any) -> Any:
        try:
            return super().__call__(op, path, *args)  # type: ignore[misc]
        except Exception:
            raise


class _FuseOpsAdapterBridge:
    def __init__(self, ops: Operations, encoding: str, force_ro: Optional[bool]) -> None:
        self._ops = ops
        self._encoding = encoding
        self._force_ro = force_ro

    def _to_plyfs_fuse_ops(self) -> Tuple[PlyfsFuseOperations, List[Any], bool, str]:
        return self._ops._to_plyfs_fuse_ops(encoding=self._encoding, force_ro=self._force_ro)


class FUSE:
    """Drop-in `fusepy.FUSE` mounting `Operations` via `plyfs.mount`."""

    def __init__(
        self,
        operations: Operations,
        mountpoint: Union[str, os.PathLike],
        raw_fi: bool = False,
        encoding: str = "utf-8",
        foreground: bool = True,
        nothreads: bool = False,
        ro: bool = False,
        allow_other: bool = False,
        frontend: str = "auto",
        enable_cache: bool = True,
        meta_ttl_ms: int = 1000,
        ready_timeout_ms: int = 15000,
        **kwargs: Any,
    ) -> None:
        del raw_fi, kwargs
        bridge = _FuseOpsAdapterBridge(operations, encoding=encoding, force_ro=(True if ro else None))
        self.handle: Optional[MountHandle] = mount(
            bridge,
            mountpoint,
            frontend=frontend,
            read_only=(True if ro else None),
            serialize_calls=True,
            enable_cache=enable_cache,
            meta_ttl_ms=meta_ttl_ms,
            ready_timeout_ms=ready_timeout_ms,
            allow_other=allow_other,
            single_thread=nothreads,
        )
        if foreground:
            try:
                while self.handle is not None and self.handle.is_running:
                    time.sleep(0.2)
            except KeyboardInterrupt:
                pass
            finally:
                self.unmount()

    def unmount(self) -> None:
        if self.handle is not None:
            h = self.handle
            self.handle = None
            h.unmount()

    def __enter__(self) -> "FUSE":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.unmount()


__all__ = [
    "FUSE",
    "FuseOSError",
    "LoggingMixIn",
    "Operations",
    "fuse_get_context",
]
