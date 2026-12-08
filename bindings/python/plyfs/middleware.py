"""Composable Python MiddlewareFS wrapping any built-in PlyFS C++ VFS backend.

Combine built-in C++ parsers (or a Python `BlockSource`) with lightweight Python
interceptors (redaction, virtual overlay files, encryption/decryption, access
logging) while stacking C++ `CachedPosixFsOps` and `CowOverlay` on top.
"""

from __future__ import annotations

import errno
import os
from typing import Any, Dict, Iterable, Optional, Union

from .block_source import BlockSource
from .simplefs import SimpleFS
from .vfs import StatResult, Vfs, open as vfs_open


class MiddlewareFS(SimpleFS):
    """SimpleFS subclass delegating to an underlying C++ `plyfs.Vfs` backend.

    Override any subset of `stat`, `readdir`, `read`, or `readlink` to inject
    virtual files, transform file contents, or log reads; mount via
    `plyfs.mount(mw, target, enable_cache=True, cow=...)` to layer C++
    `CachedPosixFsOps` and `CowOverlay` automatically.
    """

    def __init__(
        self,
        inner: Union[Vfs, str, os.PathLike, BlockSource],
        *,
        format: Optional[str] = None,
        part: int = 0,
        cache: Union[bool, str] = True,
        owns_inner: Optional[bool] = None,
    ) -> None:
        if isinstance(inner, Vfs):
            self._vfs = inner
            self._owns_inner = False if owns_inner is None else bool(owns_inner)
        else:
            self._vfs = vfs_open(inner, format=format, part=part, cache=cache)
            self._owns_inner = True if owns_inner is None else bool(owns_inner)

    @property
    def inner(self) -> Vfs:
        return self._vfs

    def _norm(self, path: str) -> str:
        if not path or path == "/":
            return "/"
        return path if path.startswith("/") else "/" + path

    def stat(self, path: str) -> Union[StatResult, Dict[str, Any]]:
        try:
            st = self._vfs.stat(self._norm(path))
        except Exception as exc:
            if isinstance(exc, FileNotFoundError):
                raise
            if getattr(exc, "code", None) == 6:  # PLYFS_ERR_NOT_FOUND
                raise FileNotFoundError(errno.ENOENT, str(exc), path) from exc
            raise
        return {
            "is_dir": st.is_dir,
            "is_symlink": st.is_symlink,
            "st_mode": st.mode,
            "st_nlink": st.nlink,
            "st_size": st.size,
            "st_ino": st.ino,
            "st_atime": st.atime_ns / 1e9,
            "st_mtime": st.mtime_ns / 1e9,
            "st_ctime": st.ctime_ns / 1e9,
        }

    def readdir(self, path: str) -> Iterable[str]:
        return [e.name for e in self._vfs.scandir(self._norm(path))]

    def read(self, path: str, size: int, offset: int) -> bytes:
        return self._vfs.read_range(self._norm(path), offset, size)

    def readlink(self, path: str) -> str:
        return self._vfs.readlink(self._norm(path))

    def destroy(self) -> None:
        if self._owns_inner and self._vfs is not None:
            try:
                self._vfs.close()
            except Exception:
                pass
