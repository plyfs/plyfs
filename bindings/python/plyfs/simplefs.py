"""Pythonic `SimpleFS` base class for building cross-platform filesystems in ~10 lines."""

from __future__ import annotations

import ctypes
import errno
import os
import posixpath
import stat as stat_mod
import threading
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
)
from .vfs import StatResult

_WRITE_METHODS = (
    "write",
    "create",
    "truncate",
    "mkdir",
    "unlink",
    "rmdir",
    "rename",
    "chmod",
    "chown",
    "utimens",
    "symlink",
    "link",
)


def _norm_fuse_path(raw: Optional[bytes]) -> str:
    if not raw:
        return "/"
    s = raw.decode("utf-8", errors="surrogateescape")
    if not s or s == "/":
        return "/"
    if not s.startswith("/"):
        s = "/" + s
    while len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    return s


def _exc_to_neg_errno(exc: BaseException) -> int:
    if isinstance(exc, FileNotFoundError):
        return -errno.ENOENT
    if isinstance(exc, FileExistsError):
        return -errno.EEXIST
    if isinstance(exc, IsADirectoryError):
        return -errno.EISDIR
    if isinstance(exc, NotADirectoryError):
        return -errno.ENOTDIR
    if isinstance(exc, PermissionError):
        return -errno.EACCES
    if isinstance(exc, NotImplementedError):
        return -(getattr(errno, "ENOTSUP", errno.ENOSYS))
    if isinstance(exc, OSError) and exc.errno:
        return -abs(int(exc.errno))
    if isinstance(exc, KeyError):
        return -errno.ENOENT
    if isinstance(exc, ValueError):
        return -errno.EINVAL
    return -errno.EIO


def _fill_fuse_stat(val: Union[Dict[str, Any], StatResult, os.stat_result], default_writable: bool, st_out: PlyfsFuseStat) -> None:
    ctypes.memset(ctypes.byref(st_out), 0, ctypes.sizeof(PlyfsFuseStat))
    if isinstance(val, StatResult):
        st_out.st_mode = val.mode
        st_out.st_nlink = val.nlink
        st_out.st_size = 0 if val.is_dir else val.size
        st_out.st_ino = val.ino
        st_out.st_uid = val.uid
        st_out.st_gid = val.gid
        st_out.st_blocks = val.blocks
        st_out.st_atim.tv_sec, st_out.st_atim.tv_nsec = divmod(val.atime_ns, 1_000_000_000)
        st_out.st_mtim.tv_sec, st_out.st_mtim.tv_nsec = divmod(val.mtime_ns, 1_000_000_000)
        st_out.st_ctim.tv_sec, st_out.st_ctim.tv_nsec = divmod(val.ctime_ns, 1_000_000_000)
        return

    if isinstance(val, os.stat_result):
        st_out.st_mode = int(val.st_mode)
        st_out.st_nlink = int(val.st_nlink)
        st_out.st_size = int(val.st_size)
        st_out.st_ino = int(val.st_ino)
        st_out.st_uid = int(val.st_uid)
        st_out.st_gid = int(val.st_gid)
        st_out.st_atim.tv_sec, st_out.st_atim.tv_nsec = divmod(int(getattr(val, "st_atime_ns", int(val.st_atime * 1e9))), 1_000_000_000)
        st_out.st_mtim.tv_sec, st_out.st_mtim.tv_nsec = divmod(int(getattr(val, "st_mtime_ns", int(val.st_mtime * 1e9))), 1_000_000_000)
        st_out.st_ctim.tv_sec, st_out.st_ctim.tv_nsec = divmod(int(getattr(val, "st_ctime_ns", int(val.st_ctime * 1e9))), 1_000_000_000)
        st_out.st_blocks = (st_out.st_size + 511) // 512
        return

    if isinstance(val, dict):
        is_dir = bool(val.get("is_dir", False))
        mode = val.get("st_mode")
        if mode is None:
            mode = val.get("mode")
        if mode is None:
            if is_dir:
                mode = stat_mod.S_IFDIR | (0o755 if default_writable else 0o555)
            else:
                mode = stat_mod.S_IFREG | (0o644 if default_writable else 0o444)
        st_out.st_mode = int(mode)
        st_out.st_nlink = int(val.get("st_nlink", 2 if stat_mod.S_ISDIR(st_out.st_mode) else 1))
        st_out.st_size = 0 if stat_mod.S_ISDIR(st_out.st_mode) else int(val.get("st_size", val.get("size", 0)))
        st_out.st_ino = int(val.get("st_ino", val.get("ino", 0)))
        st_out.st_uid = int(val.get("st_uid", val.get("uid", 0)))
        st_out.st_gid = int(val.get("st_gid", val.get("gid", 0)))
        st_out.st_blocks = int(val.get("st_blocks", (st_out.st_size + 511) // 512))
        for key_sec, key_ns, ts in (
            ("st_atime", "atime_ns", st_out.st_atim),
            ("st_mtime", "mtime_ns", st_out.st_mtim),
            ("st_ctime", "ctime_ns", st_out.st_ctim),
        ):
            if key_ns in val:
                ns = int(val[key_ns])
                ts.tv_sec, ts.tv_nsec = divmod(ns, 1_000_000_000)
            elif key_sec in val:
                f = float(val[key_sec])
                sec = int(f)
                nsec = int(round((f - sec) * 1_000_000_000))
                if nsec >= 1_000_000_000:
                    sec += 1
                    nsec -= 1_000_000_000
                ts.tv_sec = sec
                ts.tv_nsec = nsec
        return

    raise TypeError(f"unsupported stat result type: {type(val)!r}")


class SimpleFS:
    """Minimal Python filesystem base class.

    Subclasses only need to implement `readdir(path)` and `read(path, size, offset)`.
    Default `stat()` automatically infers files vs directories and sizes from `readdir()`/`read()`.
    """

    def readdir(self, path: str) -> Iterable[str]:
        raise NotImplementedError

    def read(self, path: str, size: int, offset: int) -> bytes:
        raise NotImplementedError

    # Optional overrides for richer metadata or writable filesystems
    def stat(self, path: str) -> Union[Dict[str, Any], StatResult, os.stat_result]:
        raise NotImplementedError

    def size(self, path: str) -> Optional[int]:
        raise NotImplementedError

    def open(self, path: str, flags: int) -> Optional[int]:
        return 0

    def release(self, path: str, fh: int) -> None:
        return None

    def flush(self, path: str, fh: int) -> None:
        return None

    def fsync(self, path: str, datasync: bool, fh: int) -> None:
        return None

    def create(self, path: str, mode: int) -> Optional[int]:
        raise PermissionError("read-only filesystem")

    def write(self, path: str, data: bytes, offset: int) -> int:
        raise PermissionError("read-only filesystem")

    def truncate(self, path: str, length: int) -> None:
        raise PermissionError("read-only filesystem")

    def mkdir(self, path: str, mode: int) -> None:
        raise PermissionError("read-only filesystem")

    def unlink(self, path: str) -> None:
        raise PermissionError("read-only filesystem")

    def rmdir(self, path: str) -> None:
        raise PermissionError("read-only filesystem")

    def rename(self, old: str, new: str) -> None:
        raise PermissionError("read-only filesystem")

    def chmod(self, path: str, mode: int) -> None:
        raise PermissionError("read-only filesystem")

    def chown(self, path: str, uid: int, gid: int) -> None:
        raise PermissionError("read-only filesystem")

    def utimens(self, path: str, atime_ns: Optional[int], mtime_ns: Optional[int]) -> None:
        raise PermissionError("read-only filesystem")

    def readlink(self, path: str) -> str:
        raise NotImplementedError

    def symlink(self, target: str, linkpath: str) -> None:
        raise PermissionError("read-only filesystem")

    def link(self, target: str, linkpath: str) -> None:
        raise PermissionError("read-only filesystem")

    def statfs(self, path: str) -> Dict[str, int]:
        return {
            "f_bsize": 4096,
            "f_frsize": 4096,
            "f_blocks": 1024 * 1024,
            "f_bfree": 0 if self.is_read_only else 1024 * 1024,
            "f_bavail": 0 if self.is_read_only else 1024 * 1024,
            "f_namemax": 255,
        }

    def init(self) -> None:
        return None

    def destroy(self) -> None:
        return None

    @property
    def is_read_only(self) -> bool:
        cls = type(self)
        return not any(getattr(cls, name) is not getattr(SimpleFS, name) for name in _WRITE_METHODS)

    def _infer_stat(self, path: str, writable: bool, st_out: PlyfsFuseStat) -> None:
        if type(self).stat is not SimpleFS.stat:
            res = self.stat(path)
            _fill_fuse_stat(res, writable, st_out)
            return

        if path == "/":
            _fill_fuse_stat({"is_dir": True}, writable, st_out)
            return

        parent, name = posixpath.split(path)
        parent = parent or "/"
        sibling_names = set(self.readdir(parent))
        if name not in sibling_names:
            raise FileNotFoundError(path)

        if type(self).size is not SimpleFS.size:
            sz = self.size(path)
            if sz is None:
                _fill_fuse_stat({"is_dir": True}, writable, st_out)
            else:
                _fill_fuse_stat({"is_dir": False, "st_size": int(sz)}, writable, st_out)
            return

        # Probe read() first so 5-line filesystems that return [] for non-dirs in readdir()
        # are still classified properly as files or directories.
        try:
            chunk_limit = 1 << 20
            total = 0
            while True:
                data = self.read(path, chunk_limit, total)
                n = len(data)
                total += n
                if n < chunk_limit or n == 0:
                    break
            _fill_fuse_stat({"is_dir": False, "st_size": total}, writable, st_out)
            return
        except IsADirectoryError:
            _fill_fuse_stat({"is_dir": True}, writable, st_out)
            return
        except (FileNotFoundError, KeyError, PermissionError, OSError):
            # If read() failed for a directory entry present in parent readdir(), check readdir(path)
            try:
                _ = list(self.readdir(path))
                _fill_fuse_stat({"is_dir": True}, writable, st_out)
                return
            except (NotADirectoryError, FileNotFoundError, KeyError):
                raise FileNotFoundError(path)

    def _to_plyfs_fuse_ops(self) -> Tuple[PlyfsFuseOperations, List[Any], bool, str]:
        fs = self
        ro = fs.is_read_only
        writable = not ro
        cls = type(fs)

        handle_lock = threading.Lock()
        open_handles: Dict[int, Tuple[str, int]] = {}
        next_fh = 1

        def alloc_fh(path: str, flags: int) -> int:
            nonlocal next_fh
            with handle_lock:
                fh = next_fh
                next_fh += 1
                open_handles[fh] = (path, flags)
                return fh

        def lookup_path(raw_path: Optional[bytes], fi_ptr) -> str:
            if raw_path:
                return _norm_fuse_path(raw_path)
            if fi_ptr:
                fh = int(fi_ptr.contents.fh)
                with handle_lock:
                    rec = open_handles.get(fh)
                    if rec:
                        return rec[0]
            return "/"

        @OP_INIT
        def _cb_init(_conn, _cfg):
            try:
                fs.init()
            except Exception:
                pass
            return None

        @OP_DESTROY
        def _cb_destroy(_priv):
            try:
                fs.destroy()
            except Exception:
                pass

        @OP_GETATTR
        def _cb_getattr(raw_path, st_ptr, fi_ptr):
            try:
                path = lookup_path(raw_path, fi_ptr)
                fs._infer_stat(path, writable, st_ptr.contents)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_READLINK
        def _cb_readlink(raw_path, buf_ptr, buf_size):
            if cls.readlink is SimpleFS.readlink:
                return -getattr(errno, "ENOTSUP", errno.ENOSYS)
            try:
                if buf_size == 0 or not buf_ptr:
                    return -errno.EINVAL
                target = fs.readlink(_norm_fuse_path(raw_path)).encode("utf-8")
                n = min(len(target), int(buf_size) - 1)
                if n > 0:
                    ctypes.memmove(buf_ptr, target, n)
                ctypes.memset(ctypes.c_void_p(int(buf_ptr) + n), 0, 1)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_OPENDIR
        def _cb_opendir(raw_path, _fi):
            try:
                st = PlyfsFuseStat()
                fs._infer_stat(_norm_fuse_path(raw_path), writable, st)
                if not stat_mod.S_ISDIR(st.st_mode):
                    return -errno.ENOTDIR
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_READDIR
        def _cb_readdir(raw_path, buf_ptr, filler, _off, _fi, _flags):
            try:
                path = _norm_fuse_path(raw_path)
                for name in fs.readdir(path):
                    if not name or name in (".", ".."):
                        continue
                    if filler(buf_ptr, name.encode("utf-8"), None, 0, 0) != 0:
                        break
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_RELEASEDIR
        def _cb_releasedir(_raw_path, _fi):
            return 0

        @OP_OPEN
        def _cb_open(raw_path, fi_ptr):
            try:
                path = _norm_fuse_path(raw_path)
                flags = int(fi_ptr.contents.flags) if fi_ptr else PLYFS_O_RDONLY
                if ro and (((flags & PLYFS_O_ACCMODE) != PLYFS_O_RDONLY) or ((flags & PLYFS_O_TRUNC) != 0)):
                    return -errno.EROFS
                user_fh = fs.open(path, flags) if cls.open is not SimpleFS.open else None
                fh = alloc_fh(path, flags)
                if fi_ptr:
                    fi_ptr.contents.fh = fh if user_fh is None or user_fh == 0 else int(user_fh)
                    if user_fh is not None and user_fh != 0:
                        with handle_lock:
                            open_handles[int(user_fh)] = (path, flags)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_CREATE
        def _cb_create(raw_path, mode, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                path = _norm_fuse_path(raw_path)
                user_fh = fs.create(path, int(mode))
                fh = alloc_fh(path, 0)
                if user_fh is not None and user_fh != 0:
                    fh = int(user_fh)
                    with handle_lock:
                        open_handles[fh] = (path, 0)
                if fi_ptr:
                    fi_ptr.contents.fh = fh
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_READ
        def _cb_read(raw_path, buf_ptr, size, offset, fi_ptr):
            try:
                path = lookup_path(raw_path, fi_ptr)
                if size == 0 or not buf_ptr:
                    return 0
                data = fs.read(path, int(size), int(offset))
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
                path = lookup_path(raw_path, fi_ptr)
                data = ctypes.string_at(buf_ptr, int(size)) if size > 0 else b""
                n = fs.write(path, data, int(offset))
                return int(n) if n is not None else len(data)
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_FLUSH
        def _cb_flush(raw_path, fi_ptr):
            try:
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                fs.flush(lookup_path(raw_path, fi_ptr), fh)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_FSYNC
        def _cb_fsync(raw_path, datasync, fi_ptr):
            try:
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                fs.fsync(lookup_path(raw_path, fi_ptr), bool(datasync), fh)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_RELEASE
        def _cb_release(raw_path, fi_ptr):
            try:
                fh = int(fi_ptr.contents.fh) if fi_ptr else 0
                path = lookup_path(raw_path, fi_ptr)
                with handle_lock:
                    open_handles.pop(fh, None)
                fs.release(path, fh)
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_TRUNCATE
        def _cb_truncate(raw_path, size, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                fs.truncate(lookup_path(raw_path, fi_ptr), int(size))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_MKDIR
        def _cb_mkdir(raw_path, mode):
            if ro:
                return -errno.EROFS
            try:
                fs.mkdir(_norm_fuse_path(raw_path), int(mode))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_UNLINK
        def _cb_unlink(raw_path):
            if ro:
                return -errno.EROFS
            try:
                fs.unlink(_norm_fuse_path(raw_path))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_RMDIR
        def _cb_rmdir(raw_path):
            if ro:
                return -errno.EROFS
            try:
                fs.rmdir(_norm_fuse_path(raw_path))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_RENAME
        def _cb_rename(raw_from, raw_to, _flags):
            if ro:
                return -errno.EROFS
            try:
                fs.rename(_norm_fuse_path(raw_from), _norm_fuse_path(raw_to))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_CHMOD
        def _cb_chmod(raw_path, mode, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                fs.chmod(lookup_path(raw_path, fi_ptr), int(mode))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_CHOWN
        def _cb_chown(raw_path, uid, gid, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                fs.chown(lookup_path(raw_path, fi_ptr), int(uid), int(gid))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_UTIMENS
        def _cb_utimens(raw_path, tv_ptr, fi_ptr):
            if ro:
                return -errno.EROFS
            try:
                def _ts_ns(idx: int) -> Optional[int]:
                    if not tv_ptr:
                        return None
                    ts = tv_ptr[idx]
                    if ts.tv_nsec == PLYFS_UTIME_OMIT:
                        return -1
                    if ts.tv_nsec == PLYFS_UTIME_NOW:
                        return None
                    return int(ts.tv_sec) * 1_000_000_000 + int(ts.tv_nsec)

                at = _ts_ns(0)
                mt = _ts_ns(1)
                fs.utimens(
                    lookup_path(raw_path, fi_ptr),
                    None if at == -1 else at,
                    None if mt == -1 else mt,
                )
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_SYMLINK
        def _cb_symlink(raw_target, raw_linkpath):
            if ro:
                return -errno.EROFS
            try:
                target = raw_target.decode("utf-8", errors="surrogateescape") if raw_target else ""
                fs.symlink(target, _norm_fuse_path(raw_linkpath))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_LINK
        def _cb_link(raw_target, raw_linkpath):
            if ro:
                return -errno.EROFS
            try:
                fs.link(_norm_fuse_path(raw_target), _norm_fuse_path(raw_linkpath))
                return 0
            except BaseException as exc:
                return _exc_to_neg_errno(exc)

        @OP_STATFS
        def _cb_statfs(raw_path, stvfs_ptr):
            try:
                d = fs.statfs(_norm_fuse_path(raw_path))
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
                st = PlyfsFuseStat()
                fs._infer_stat(_norm_fuse_path(raw_path), writable, st)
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
        return ops, keepalive, ro, type(fs).__name__
