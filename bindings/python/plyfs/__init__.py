"""PlyFS Python bindings: zero-driver archive/disk VFS reader, mounter, SimpleFS & fusepy."""

from __future__ import annotations

from ._native import (
    PLYFS_SDK_CAP_MOUNT_COW,
    PLYFS_SDK_CAP_MOUNT_DOKAN,
    PLYFS_SDK_CAP_MOUNT_FUSE3,
    PLYFS_SDK_CAP_MOUNT_PROJFS,
    PLYFS_SDK_CAP_MOUNT_WINFSP,
    PLYFS_SDK_CAP_VFS_OPEN,
    PlyfsError,
    PlyfsExistsError,
    PlyfsNotFoundError,
    PlyfsPermissionError,
    PlyfsUnsupportedError,
    sdk_capabilities,
    sdk_version,
)
from . import fusepy
from .mount import MountHandle, mount
from .simplefs import SimpleFS
from .vfs import DirEntry, StatResult, Vfs, VfsFile, open

__version__ = "0.3.5a0"

__all__ = [
    "__version__",
    "DirEntry",
    "MountHandle",
    "PLYFS_SDK_CAP_MOUNT_COW",
    "PLYFS_SDK_CAP_MOUNT_DOKAN",
    "PLYFS_SDK_CAP_MOUNT_FUSE3",
    "PLYFS_SDK_CAP_MOUNT_PROJFS",
    "PLYFS_SDK_CAP_MOUNT_WINFSP",
    "PLYFS_SDK_CAP_VFS_OPEN",
    "PlyfsError",
    "PlyfsExistsError",
    "PlyfsNotFoundError",
    "PlyfsPermissionError",
    "PlyfsUnsupportedError",
    "SimpleFS",
    "StatResult",
    "Vfs",
    "VfsFile",
    "fusepy",
    "mount",
    "open",
    "sdk_capabilities",
    "sdk_version",
]
