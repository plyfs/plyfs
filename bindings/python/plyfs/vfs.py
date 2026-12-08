"""Zero-driver direct VFS reading API (`plyfs.open`)."""

from __future__ import annotations

import ctypes
import io
import os
import stat as stat_mod
from dataclasses import dataclass
from typing import Any, Iterator, List, Optional, Tuple, Union

from ._native import (
    PLYFS_VFS_ABI_VERSION,
    VFS_READDIR_CB,
    PlyfsVfsDirEntry,
    PlyfsVfsOpenOpts,
    PlyfsVfsStat,
    load_sdk,
    raise_for_error,
)


@dataclass(frozen=True)
class StatResult:
    size: int
    mode: int
    is_dir: bool
    is_symlink: bool
    is_file: bool
    ino: int
    nlink: int
    uid: int
    gid: int
    atime_ns: int
    mtime_ns: int
    ctime_ns: int
    blocks: int


@dataclass(frozen=True)
class DirEntry:
    name: str
    ino: int
    mode: int
    is_dir: bool
    size: int
    atime_ns: int
    mtime_ns: int
    ctime_ns: int


def _encode_path(path: Union[str, os.PathLike]) -> bytes:
    return os.fspath(path).encode("utf-8")


class VfsFile(io.RawIOBase):
    """Seekable binary file handle opened inside a `Vfs` instance."""

    def __init__(self, vfs: "Vfs", file_ptr: ctypes.c_void_p, size: int) -> None:
        self._vfs = vfs
        self._sdk = load_sdk()
        self._handle: Optional[ctypes.c_void_p] = file_ptr
        self._size = size
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed file.")
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed file.")
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._size + offset
        else:
            raise ValueError(f"invalid whence: {whence}")
        if target < 0:
            raise ValueError("negative seek position")
        self._pos = target
        return self._pos

    def read(self, size: Optional[int] = -1) -> bytes:
        if self.closed:
            raise ValueError("I/O operation on closed file.")
        if size is None or size < 0:
            to_read = max(0, self._size - self._pos)
        else:
            to_read = size
        if to_read == 0:
            return b""
        buf = (ctypes.c_ubyte * to_read)()
        got = ctypes.c_size_t(0)
        rc = self._sdk.plyfs_vfs_file_read(
            self._handle,
            ctypes.c_uint64(self._pos),
            buf,
            ctypes.c_size_t(to_read),
            ctypes.byref(got),
        )
        raise_for_error(rc, "plyfs_vfs_file_read")
        n = int(got.value)
        self._pos += n
        return bytes(memoryview(buf)[:n])

    def readinto(self, b: bytearray) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def close(self) -> None:
        if self._handle is not None:
            h = self._handle
            self._handle = None
            self._sdk.plyfs_vfs_file_close(h)
        super().close()

    def __del__(self) -> None:
        try:
            if getattr(self, "_handle", None) is not None:
                self.close()
        except Exception:
            pass


class Vfs:
    """Zero-driver archive, container, or disk image reader."""

    def __init__(
        self,
        handle: ctypes.c_void_p,
        *,
        keepalive: Optional[List[object]] = None,
    ) -> None:
        self._sdk = load_sdk()
        self._handle: Optional[ctypes.c_void_p] = handle
        self._keepalive: List[object] = list(keepalive) if keepalive else []

    def _ensure_open(self) -> ctypes.c_void_p:
        if self._handle is None:
            raise ValueError("Vfs is closed")
        return self._handle

    @property
    def format(self) -> str:
        h = self._ensure_open()
        raw = self._sdk.plyfs_vfs_detected_format(h)
        return raw.decode("utf-8", errors="replace") if raw else ""

    def stat(self, path: Union[str, os.PathLike] = "/") -> StatResult:
        h = self._ensure_open()
        st = PlyfsVfsStat()
        rc = self._sdk.plyfs_vfs_stat(h, _encode_path(path), ctypes.byref(st))
        raise_for_error(rc, f"stat({path!r})")
        is_dir = bool(st.is_dir or stat_mod.S_ISDIR(st.mode))
        is_symlink = bool(st.is_symlink or stat_mod.S_ISLNK(st.mode))
        return StatResult(
            size=int(st.size),
            mode=int(st.mode),
            is_dir=is_dir,
            is_symlink=is_symlink,
            is_file=(not is_dir and not is_symlink),
            ino=int(st.ino),
            nlink=int(st.nlink),
            uid=int(st.uid),
            gid=int(st.gid),
            atime_ns=int(st.atime_ns),
            mtime_ns=int(st.mtime_ns),
            ctime_ns=int(st.ctime_ns),
            blocks=int(st.blocks),
        )

    def scandir(self, path: Union[str, os.PathLike] = "/") -> List[DirEntry]:
        h = self._ensure_open()
        entries: List[DirEntry] = []

        @VFS_READDIR_CB
        def _cb(ent_ptr, _user):
            ent = ent_ptr.contents
            name = ent.name.decode("utf-8", errors="surrogateescape") if ent.name else ""
            if name and name not in (".", ".."):
                entries.append(
                    DirEntry(
                        name=name,
                        ino=int(ent.ino),
                        mode=int(ent.mode),
                        is_dir=bool(ent.is_dir),
                        size=int(ent.size),
                        atime_ns=int(ent.atime_ns),
                        mtime_ns=int(ent.mtime_ns),
                        ctime_ns=int(ent.ctime_ns),
                    )
                )
            return 0

        rc = self._sdk.plyfs_vfs_readdir(h, _encode_path(path), _cb, None)
        raise_for_error(rc, f"readdir({path!r})")
        return entries

    def listdir(self, path: Union[str, os.PathLike] = "/") -> List[str]:
        return [e.name for e in self.scandir(path)]

    def exists(self, path: Union[str, os.PathLike]) -> bool:
        try:
            self.stat(path)
            return True
        except FileNotFoundError:
            return False

    def isdir(self, path: Union[str, os.PathLike]) -> bool:
        try:
            return self.stat(path).is_dir
        except FileNotFoundError:
            return False

    def isfile(self, path: Union[str, os.PathLike]) -> bool:
        try:
            return self.stat(path).is_file
        except FileNotFoundError:
            return False

    def read_range(self, path: Union[str, os.PathLike], offset: int, size: int) -> bytes:
        h = self._ensure_open()
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        if size == 0:
            return b""
        buf = (ctypes.c_ubyte * size)()
        got = ctypes.c_size_t(0)
        rc = self._sdk.plyfs_vfs_read(
            h,
            _encode_path(path),
            ctypes.c_uint64(offset),
            buf,
            ctypes.c_size_t(size),
            ctypes.byref(got),
        )
        raise_for_error(rc, f"read({path!r})")
        return bytes(memoryview(buf)[: int(got.value)])

    def read_bytes(self, path: Union[str, os.PathLike]) -> bytes:
        st = self.stat(path)
        if st.is_dir:
            raise IsADirectoryError(f"{path!r} is a directory")
        if st.size == 0:
            return b""
        return self.read_range(path, 0, st.size)

    def read_text(
        self,
        path: Union[str, os.PathLike],
        encoding: str = "utf-8",
        errors: str = "strict",
    ) -> str:
        return self.read_bytes(path).decode(encoding, errors=errors)

    def open_file(
        self,
        path: Union[str, os.PathLike],
        mode: str = "rb",
        encoding: str = "utf-8",
        errors: str = "strict",
    ):
        h = self._ensure_open()
        if any(flag in mode for flag in ("w", "a", "+", "x")):
            raise ValueError("Vfs.open_file only supports read-only modes ('r' / 'rb')")
        st = self.stat(path)
        if st.is_dir:
            raise IsADirectoryError(f"{path!r} is a directory")
        file_ptr = ctypes.c_void_p()
        rc = self._sdk.plyfs_vfs_file_open(h, _encode_path(path), ctypes.byref(file_ptr))
        raise_for_error(rc, f"open_file({path!r})")
        raw = VfsFile(self, file_ptr, st.size)
        buffered = io.BufferedReader(raw)
        if "b" in mode:
            return buffered
        return io.TextIOWrapper(buffered, encoding=encoding, errors=errors)

    def readlink(self, path: Union[str, os.PathLike]) -> str:
        h = self._ensure_open()
        buf = (ctypes.c_ubyte * 4096)()
        out_len = ctypes.c_size_t(0)
        rc = self._sdk.plyfs_vfs_readlink(
            h, _encode_path(path), buf, ctypes.c_size_t(len(buf)), ctypes.byref(out_len)
        )
        raise_for_error(rc, f"readlink({path!r})")
        n = min(int(out_len.value), len(buf) - 1)
        return bytes(memoryview(buf)[:n]).decode("utf-8", errors="surrogateescape")

    def walk(self, top: Union[str, os.PathLike] = "/") -> Iterator[Tuple[str, List[str], List[str]]]:
        top_str = os.fspath(top)
        if not top_str.startswith("/"):
            top_str = "/" + top_str
        entries = self.scandir(top_str)
        dirs = [e.name for e in entries if e.is_dir]
        files = [e.name for e in entries if not e.is_dir]
        yield (top_str, dirs, files)
        for d in dirs:
            sub = f"/{d}" if top_str == "/" else f"{top_str.rstrip('/')}/{d}"
            yield from self.walk(sub)

    def close(self) -> None:
        if self._handle is not None:
            h = self._handle
            self._handle = None
            try:
                self._sdk.plyfs_vfs_close(h)
            finally:
                self._keepalive.clear()

    def __enter__(self) -> "Vfs":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            if getattr(self, "_handle", None) is not None:
                self.close()
        except Exception:
            pass


def open(
    source: Union[str, os.PathLike, Any],
    *,
    format: Optional[str] = None,
    part: int = 0,
    read_only: bool = True,
    cache: Union[bool, str] = True,
    meta_ttl_ms: int = 0,
) -> Vfs:
    """Open an image, disk partition (`#part=1`), container, or Python `BlockSource` without drivers."""
    if isinstance(cache, bool):
        enable_cache = 1 if cache else 0
    elif isinstance(cache, str):
        mode = cache.strip().lower()
        if mode == "sparse":
            enable_cache = 1
        elif mode == "none":
            enable_cache = 0
        elif mode == "full":
            enable_cache = 2
        else:
            raise ValueError(
                f"unsupported cache mode {cache!r}; expected 'sparse', 'none', or 'full'"
            )
    else:
        raise TypeError("cache must be bool or str ('sparse' | 'none' | 'full')")

    sdk = load_sdk()
    opts = PlyfsVfsOpenOpts()
    opts.struct_size = ctypes.sizeof(PlyfsVfsOpenOpts)
    opts.version = PLYFS_VFS_ABI_VERSION
    opts.format_hint = format.encode("utf-8") if format else None
    opts.read_only = 1 if read_only else 0
    opts.enable_cache = enable_cache
    opts.meta_ttl_ms = max(0, int(meta_ttl_ms))
    opts.reserved = 0

    handle = ctypes.c_void_p()
    if hasattr(source, "_to_plyfs_block_source_ops"):
        if not hasattr(sdk, "plyfs_vfs_open_block_source"):
            raise RuntimeError("loaded plyfs-sdk does not export plyfs_vfs_open_block_source")
        src_ops, keepalive = source._to_plyfs_block_source_ops()
        rc = sdk.plyfs_vfs_open_block_source(
            ctypes.byref(src_ops),
            ctypes.byref(opts),
            max(0, int(part)),
            ctypes.byref(handle),
        )
        raise_for_error(rc, f"plyfs.open({type(source).__name__})")
        return Vfs(handle, keepalive=keepalive)

    rc = sdk.plyfs_vfs_open(_encode_path(source), ctypes.byref(opts), ctypes.byref(handle))
    raise_for_error(rc, f"plyfs.open({source!r})")
    return Vfs(handle)
