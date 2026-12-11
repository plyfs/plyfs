"""PlyFS Python bindings: zero-driver archive/disk VFS reader, mounter, SimpleFS & fusepy."""

from __future__ import annotations

from ._native import (
    PLYFS_SDK_CAP_BLOCK_SOURCE,
    PLYFS_SDK_CAP_FUSE_MAIN,
    PLYFS_SDK_CAP_MOUNT_COW,
    PLYFS_SDK_CAP_MOUNT_DOKAN,
    PLYFS_SDK_CAP_MOUNT_FUSE3,
    PLYFS_SDK_CAP_MOUNT_NFS3,
    PLYFS_SDK_CAP_FUSE_WIRE,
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
from . import cowgit, fusepy
from .block_source import BlockSource, BytesBlockSource
from .middleware import MiddlewareFS
from .mount import MountHandle, mount
from .simplefs import SimpleFS
from .vfs import DirEntry, StatResult, Vfs, VfsFile, open

from ._version import __version__

__all__ = [
    "__version__",
    "BlockSource",
    "BytesBlockSource",
    "DirEntry",
    "MiddlewareFS",
    "MountHandle",
    "PLYFS_SDK_CAP_BLOCK_SOURCE",
    "PLYFS_SDK_CAP_FUSE_MAIN",
    "PLYFS_SDK_CAP_MOUNT_COW",
    "PLYFS_SDK_CAP_MOUNT_DOKAN",
    "PLYFS_SDK_CAP_MOUNT_FUSE3",
    "PLYFS_SDK_CAP_MOUNT_NFS3",
    "PLYFS_SDK_CAP_FUSE_WIRE",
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
    "cowgit",
    "fusepy",
    "mount",
    "open",
    "sdk_capabilities",
    "sdk_version",
]
