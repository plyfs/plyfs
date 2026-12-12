"""Cross-platform mount API (`plyfs.mount`) supporting sources and Python filesystems."""

from __future__ import annotations

import ctypes
import os
from typing import Any, List, Optional, Union

from ._native import (
    PLYFS_VFS_ABI_VERSION,
    PlyfsFuseMountOpts,
    PlyfsMountOpts,
    load_sdk,
    raise_for_error,
)


class MountHandle:
    """Active OS filesystem mount handle with automatic `with` context cleanup."""

    def __init__(
        self,
        handle: ctypes.c_void_p,
        *,
        frontend: str = "",
        target: str = "",
        keepalive: Optional[List[Any]] = None,
    ) -> None:
        self._sdk = load_sdk()
        self._handle: Optional[ctypes.c_void_p] = handle
        self._keepalive: List[Any] = list(keepalive) if keepalive else []
        if not frontend and handle:
            raw_fe = self._sdk.plyfs_mount_frontend_name(handle)
            frontend = raw_fe.decode("utf-8", errors="replace") if raw_fe else ""
        if not target and handle:
            raw_tgt = self._sdk.plyfs_mount_target(handle)
            target = raw_tgt.decode("utf-8", errors="replace") if raw_tgt else ""
        self._frontend = frontend
        self._target = target

    @property
    def frontend(self) -> str:
        return self._frontend

    @property
    def target(self) -> str:
        return self._target

    @property
    def is_running(self) -> bool:
        if self._handle is None:
            return False
        return bool(self._sdk.plyfs_mount_is_running(self._handle))

    def unmount(self) -> None:
        if self._handle is not None:
            h = self._handle
            self._handle = None
            try:
                rc = self._sdk.plyfs_unmount(h)
                raise_for_error(rc, "plyfs_unmount")
            finally:
                # Keep ctypes CFUNCTYPE callbacks alive until strictly after native teardown.
                self._keepalive.clear()

    def __enter__(self) -> "MountHandle":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.unmount()

    def __del__(self) -> None:
        try:
            if getattr(self, "_handle", None) is not None:
                self.unmount()
        except Exception:
            pass


def mount(
    source_or_fs: Union[str, os.PathLike, Any],
    target: Union[str, os.PathLike],
    *,
    frontend: str = "auto",
    format: Optional[str] = None,
    part: int = 0,
    cow: Optional[Union[str, os.PathLike]] = None,
    cache: Optional[str] = "sparse",
    read_only: Optional[bool] = None,
    serialize_calls: bool = True,
    enable_cache: bool = True,
    meta_ttl_ms: int = 1000,
    ready_timeout_ms: int = 15000,
    allow_other: bool = False,
    single_thread: bool = False,
    kernel_cache_timeout_sec: float = 0.0,
    fs_name: Optional[str] = None,
) -> MountHandle:
    """Mount an image, directory, `plyfs.SimpleFS`, or `plyfs.fusepy.Operations` onto `target`.

    The macOS nfs3 frontend does not support a cow directory. For callback
    filesystems, a zero kernel_cache_timeout_sec disables NFS attribute caching
    so that meta_ttl_ms controls metadata freshness.

    Returns a `MountHandle` context manager that unmounts automatically on exit.
    """
    sdk = load_sdk()
    target_bytes = os.fspath(target).encode("utf-8")
    frontend_bytes = (frontend or "auto").encode("utf-8")
    cow_bytes = os.fspath(cow).encode("utf-8") if cow else None

    if hasattr(source_or_fs, "_to_plyfs_fuse_ops"):
        ops_struct, keepalive, default_ro, default_name = source_or_fs._to_plyfs_fuse_ops()
        effective_ro = default_ro if read_only is None else bool(read_only)
        fopts = PlyfsFuseMountOpts()
        fopts.struct_size = ctypes.sizeof(PlyfsFuseMountOpts)
        fopts.version = PLYFS_VFS_ABI_VERSION
        fopts.target_utf8 = target_bytes
        fopts.frontend = frontend_bytes
        fopts.cow_dir_utf8 = cow_bytes
        fopts.fs_name = (fs_name or default_name or "plyfs").encode("utf-8")
        fopts.user_data = None
        fopts.read_only = 1 if effective_ro else 0
        fopts.serialize_calls = 1 if serialize_calls else 0
        fopts.enable_cache = 1 if enable_cache else 0
        fopts.ready_timeout_ms = max(0, int(ready_timeout_ms))
        fopts.meta_ttl_ms = max(0, int(meta_ttl_ms))
        fopts.allow_other = 1 if allow_other else 0
        fopts.single_thread = 1 if single_thread else 0
        fopts.kernel_cache_timeout_sec = float(kernel_cache_timeout_sec)

        handle_ptr = ctypes.c_void_p()
        rc = sdk.plyfs_mount_fuse_ops(
            ctypes.byref(ops_struct), ctypes.byref(fopts), ctypes.byref(handle_ptr)
        )
        raise_for_error(rc, f"plyfs.mount({type(source_or_fs).__name__}, {target!r})")
        return MountHandle(handle_ptr, keepalive=[ops_struct, *keepalive])

    if hasattr(source_or_fs, "_to_plyfs_block_source_ops"):
        if not hasattr(sdk, "plyfs_mount_block_source"):
            raise RuntimeError("loaded plyfs-sdk does not export plyfs_mount_block_source")
        src_ops, keepalive = source_or_fs._to_plyfs_block_source_ops()
        effective_ro = (cow is None) if read_only is None else bool(read_only)
        mopts = PlyfsMountOpts()
        mopts.struct_size = ctypes.sizeof(PlyfsMountOpts)
        mopts.version = PLYFS_VFS_ABI_VERSION
        mopts.frontend = frontend_bytes
        mopts.format_hint = format.encode("utf-8") if format else None
        mopts.cow_dir_utf8 = cow_bytes
        mopts.cache_mode = cache.encode("utf-8") if cache else None
        mopts.read_only = 1 if effective_ro else 0
        mopts.ready_timeout_ms = max(0, int(ready_timeout_ms))
        mopts.allow_other = 1 if allow_other else 0
        mopts.single_thread = 1 if single_thread else 0
        mopts.kernel_cache_timeout_sec = float(kernel_cache_timeout_sec)

        handle_ptr = ctypes.c_void_p()
        rc = sdk.plyfs_mount_block_source(
            ctypes.byref(src_ops),
            target_bytes,
            ctypes.byref(mopts),
            max(0, int(part)),
            ctypes.byref(handle_ptr),
        )
        raise_for_error(rc, f"plyfs.mount({type(source_or_fs).__name__}, {target!r})")
        return MountHandle(handle_ptr, keepalive=keepalive)

    if not isinstance(source_or_fs, (str, os.PathLike)):
        raise TypeError(
            "source_or_fs must be a path/URL string, PathLike, BlockSource, SimpleFS, or fusepy Operations"
        )

    effective_ro = (cow is None) if read_only is None else bool(read_only)
    mopts = PlyfsMountOpts()
    mopts.struct_size = ctypes.sizeof(PlyfsMountOpts)
    mopts.version = PLYFS_VFS_ABI_VERSION
    mopts.frontend = frontend_bytes
    mopts.format_hint = format.encode("utf-8") if format else None
    mopts.cow_dir_utf8 = cow_bytes
    mopts.cache_mode = cache.encode("utf-8") if cache else None
    mopts.read_only = 1 if effective_ro else 0
    mopts.ready_timeout_ms = max(0, int(ready_timeout_ms))
    mopts.allow_other = 1 if allow_other else 0
    mopts.single_thread = 1 if single_thread else 0
    mopts.kernel_cache_timeout_sec = float(kernel_cache_timeout_sec)

    handle_ptr = ctypes.c_void_p()
    rc = sdk.plyfs_mount_source(
        os.fspath(source_or_fs).encode("utf-8"),
        target_bytes,
        ctypes.byref(mopts),
        ctypes.byref(handle_ptr),
    )
    raise_for_error(rc, f"plyfs.mount({source_or_fs!r}, {target!r})")
    return MountHandle(handle_ptr)
