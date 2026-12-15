"""Verify C11 ABI struct sizes in plyfs_vfs_c.h match ctypes.sizeof exactly."""

import ctypes

import plyfs
from plyfs._native import (
    PlyfsFuseFileInfo,
    PlyfsFuseMountOpts,
    PlyfsFuseOperations,
    PlyfsFuseStat,
    PlyfsFuseStatVfs,
    PlyfsFuseTimespec,
    PlyfsMountOpts,
    PlyfsSdkAbiLayout,
    PlyfsVfsDirEntry,
    PlyfsVfsOpenOpts,
    PlyfsVfsStat,
    get_abi_layout,
)


def test_sdk_version_and_abi_layout() -> None:
    assert plyfs.sdk_version() == plyfs.__version__
    layout = get_abi_layout()
    assert layout.version == 1
    assert layout.struct_size == ctypes.sizeof(PlyfsSdkAbiLayout)
    assert layout.vfs_open_opts_size == ctypes.sizeof(PlyfsVfsOpenOpts)
    assert layout.vfs_stat_size == ctypes.sizeof(PlyfsVfsStat)
    assert layout.vfs_dir_entry_size == ctypes.sizeof(PlyfsVfsDirEntry)
    assert layout.mount_opts_size == ctypes.sizeof(PlyfsMountOpts)
    assert layout.fuse_mount_opts_size == ctypes.sizeof(PlyfsFuseMountOpts)
    assert layout.fuse_stat_size == ctypes.sizeof(PlyfsFuseStat)
    assert layout.fuse_file_info_size == ctypes.sizeof(PlyfsFuseFileInfo)
    assert layout.fuse_operations_size == ctypes.sizeof(PlyfsFuseOperations)
    assert layout.fuse_statvfs_size == ctypes.sizeof(PlyfsFuseStatVfs)
    assert layout.fuse_timespec_size == ctypes.sizeof(PlyfsFuseTimespec)
