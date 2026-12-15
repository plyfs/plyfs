"""Low-level ctypes bindings for plyfs-sdk (unified pure-C11 UTF-8 ABI)."""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import sys
from pathlib import Path
from typing import List, Optional

# ---------------------------------------------------------------------------
# Error codes matching plyfs_error_t in plyfs_c.h
# ---------------------------------------------------------------------------

PLYFS_OK = 0
PLYFS_ERR_INVALID_ARGUMENT = 1
PLYFS_ERR_INVALID_PATH = 2
PLYFS_ERR_PATH_ESCAPES_ROOT = 3
PLYFS_ERR_PATH_NOT_REPRESENTABLE = 4
PLYFS_ERR_UNSUPPORTED = 5
PLYFS_ERR_NOT_FOUND = 6
PLYFS_ERR_ALREADY_EXISTS = 7
PLYFS_ERR_ACCESS_DENIED = 8
PLYFS_ERR_IO_ERROR = 9
PLYFS_ERR_CORRUPT = 10
PLYFS_ERR_OUT_OF_RESOURCES = 11
PLYFS_ERR_IMPLEMENTATION_NOT_FOUND = 12
PLYFS_ERR_ABI_MISMATCH = 13
PLYFS_ERR_INTERNAL = 14

PLYFS_VFS_ABI_VERSION = 1

PLYFS_SDK_CAP_VFS_OPEN = 1 << 0
PLYFS_SDK_CAP_MOUNT_WINFSP = 1 << 1
PLYFS_SDK_CAP_MOUNT_DOKAN = 1 << 2
PLYFS_SDK_CAP_MOUNT_PROJFS = 1 << 3
PLYFS_SDK_CAP_MOUNT_FUSE3 = 1 << 4
PLYFS_SDK_CAP_MOUNT_COW = 1 << 5
PLYFS_SDK_CAP_BLOCK_SOURCE = 1 << 6
PLYFS_SDK_CAP_FUSE_MAIN = 1 << 7
PLYFS_SDK_CAP_MOUNT_NFS3 = 1 << 8
PLYFS_SDK_CAP_FUSE_WIRE = 1 << 9

PLYFS_FUSE_FILL_DIR_PLUS = 1 << 1
PLYFS_FUSE_READDIR_PLUS = 1 << 0

PLYFS_O_RDONLY = 0
PLYFS_O_WRONLY = 1
PLYFS_O_RDWR = 2
PLYFS_O_ACCMODE = 3
PLYFS_O_CREAT = 0o100
PLYFS_O_EXCL = 0o200
PLYFS_O_TRUNC = 0o1000
PLYFS_O_APPEND = 0o2000

PLYFS_UTIME_NOW = (1 << 30) - 1
PLYFS_UTIME_OMIT = (1 << 30) - 2


class PlyfsError(OSError):
    """Base error raised for PlyFS SDK / VFS / mount failures."""

    def __init__(self, code: int, message: str, winerror: Optional[int] = None) -> None:
        posix_err = _CODE_TO_ERRNO.get(code, errno.EIO)
        if winerror is not None and sys.platform == "win32":
            super().__init__(posix_err, message, None, winerror)
        else:
            super().__init__(posix_err, message)
        self.code = code
        self.message = message


class PlyfsNotFoundError(FileNotFoundError, PlyfsError):
    def __init__(self, code: int, message: str) -> None:
        FileNotFoundError.__init__(self, errno.ENOENT, message)
        self.code = code
        self.message = message


class PlyfsExistsError(FileExistsError, PlyfsError):
    def __init__(self, code: int, message: str) -> None:
        FileExistsError.__init__(self, errno.EEXIST, message)
        self.code = code
        self.message = message


class PlyfsPermissionError(PermissionError, PlyfsError):
    def __init__(self, code: int, message: str) -> None:
        PermissionError.__init__(self, errno.EACCES, message)
        self.code = code
        self.message = message


class PlyfsUnsupportedError(PlyfsError):
    pass


_CODE_TO_ERRNO = {
    PLYFS_ERR_INVALID_ARGUMENT: errno.EINVAL,
    PLYFS_ERR_INVALID_PATH: errno.EINVAL,
    PLYFS_ERR_PATH_ESCAPES_ROOT: errno.EACCES,
    PLYFS_ERR_PATH_NOT_REPRESENTABLE: errno.EINVAL,
    PLYFS_ERR_UNSUPPORTED: errno.ENOTSUP if hasattr(errno, "ENOTSUP") else errno.EINVAL,
    PLYFS_ERR_NOT_FOUND: errno.ENOENT,
    PLYFS_ERR_ALREADY_EXISTS: errno.EEXIST,
    PLYFS_ERR_ACCESS_DENIED: errno.EACCES,
    PLYFS_ERR_IO_ERROR: errno.EIO,
    PLYFS_ERR_CORRUPT: errno.EIO,
    PLYFS_ERR_OUT_OF_RESOURCES: errno.ENOMEM,
    PLYFS_ERR_IMPLEMENTATION_NOT_FOUND: errno.ENOENT,
    PLYFS_ERR_ABI_MISMATCH: errno.EINVAL,
    PLYFS_ERR_INTERNAL: errno.EIO,
}


# ---------------------------------------------------------------------------
# ctypes Structure definitions matching fuse_compat.h & plyfs_vfs_c.h
# ---------------------------------------------------------------------------


class PlyfsFuseTimespec(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_nsec", ctypes.c_int64),
    ]


class PlyfsFuseStat(ctypes.Structure):
    _fields_ = [
        ("st_dev", ctypes.c_uint64),
        ("st_ino", ctypes.c_uint64),
        ("st_mode", ctypes.c_uint32),
        ("st_nlink", ctypes.c_uint32),
        ("st_uid", ctypes.c_uint32),
        ("st_gid", ctypes.c_uint32),
        ("st_rdev", ctypes.c_uint64),
        ("st_size", ctypes.c_int64),
        ("st_blksize", ctypes.c_int64),
        ("st_blocks", ctypes.c_int64),
        ("st_atim", PlyfsFuseTimespec),
        ("st_mtim", PlyfsFuseTimespec),
        ("st_ctim", PlyfsFuseTimespec),
        ("st_atime_sec", ctypes.c_int64),
        ("st_mtime_sec", ctypes.c_int64),
        ("st_ctime_sec", ctypes.c_int64),
    ]


class PlyfsFuseStatVfs(ctypes.Structure):
    _fields_ = [
        ("f_bsize", ctypes.c_uint64),
        ("f_frsize", ctypes.c_uint64),
        ("f_blocks", ctypes.c_uint64),
        ("f_bfree", ctypes.c_uint64),
        ("f_bavail", ctypes.c_uint64),
        ("f_files", ctypes.c_uint64),
        ("f_ffree", ctypes.c_uint64),
        ("f_favail", ctypes.c_uint64),
        ("f_fsid", ctypes.c_uint64),
        ("f_flag", ctypes.c_uint64),
        ("f_namemax", ctypes.c_uint64),
    ]


class PlyfsFuseFileInfo(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_int),
        ("writepage", ctypes.c_uint, 1),
        ("direct_io", ctypes.c_uint, 1),
        ("keep_cache", ctypes.c_uint, 1),
        ("flush", ctypes.c_uint, 1),
        ("nonseekable", ctypes.c_uint, 1),
        ("flock_release", ctypes.c_uint, 1),
        ("cache_readdir", ctypes.c_uint, 1),
        ("padding", ctypes.c_uint, 25),
        ("fh", ctypes.c_uint64),
        ("lock_owner", ctypes.c_uint64),
        ("poll_events", ctypes.c_uint32),
    ]


class PlyfsFuseConnInfo(ctypes.Structure):
    _fields_ = [
        ("proto_major", ctypes.c_uint),
        ("proto_minor", ctypes.c_uint),
        ("max_write", ctypes.c_uint),
        ("max_read", ctypes.c_uint),
        ("max_readahead", ctypes.c_uint),
        ("capable", ctypes.c_uint),
        ("want", ctypes.c_uint),
        ("max_background", ctypes.c_uint),
        ("congestion_threshold", ctypes.c_uint),
        ("time_gran", ctypes.c_uint),
    ]


class PlyfsFuseConfig(ctypes.Structure):
    _fields_ = [
        ("set_gid", ctypes.c_int),
        ("gid", ctypes.c_uint),
        ("set_uid", ctypes.c_int),
        ("uid", ctypes.c_uint),
        ("set_mode", ctypes.c_int),
        ("umask", ctypes.c_uint),
        ("entry_timeout", ctypes.c_double),
        ("negative_timeout", ctypes.c_double),
        ("attr_timeout", ctypes.c_double),
        ("intr", ctypes.c_int),
        ("intr_signal", ctypes.c_int),
        ("remember", ctypes.c_int),
        ("hard_remove", ctypes.c_int),
        ("use_ino", ctypes.c_int),
        ("readdir_ino", ctypes.c_int),
        ("direct_io", ctypes.c_int),
        ("kernel_cache", ctypes.c_int),
        ("auto_cache", ctypes.c_int),
        ("no_rofd_flush", ctypes.c_int),
        ("ac_attr_timeout_set", ctypes.c_int),
        ("ac_attr_timeout", ctypes.c_double),
        ("nullpath_ok", ctypes.c_int),
    ]


class PlyfsFuseContext(ctypes.Structure):
    _fields_ = [
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("private_data", ctypes.c_void_p),
        ("umask", ctypes.c_uint32),
    ]


# FUSE callback signatures (raw buffer pointers use c_void_p to avoid NUL truncation!)
FILL_DIR_CB = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.POINTER(PlyfsFuseStat),
    ctypes.c_int64,
    ctypes.c_uint,
)
FILL_DIR_V2_CB = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.POINTER(PlyfsFuseStat),
    ctypes.c_int64,
)

OP_INIT = ctypes.CFUNCTYPE(
    ctypes.c_void_p, ctypes.POINTER(PlyfsFuseConnInfo), ctypes.POINTER(PlyfsFuseConfig)
)
OP_DESTROY = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
OP_GETATTR = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.POINTER(PlyfsFuseStat),
    ctypes.POINTER(PlyfsFuseFileInfo),
)
OP_GETATTR_V2 = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(PlyfsFuseStat)
)
OP_READLINK = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t
)
OP_READDIR = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_void_p,
    FILL_DIR_CB,
    ctypes.c_int64,
    ctypes.POINTER(PlyfsFuseFileInfo),
    ctypes.c_uint,
)
OP_READDIR_V2 = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_void_p,
    FILL_DIR_V2_CB,
    ctypes.c_int64,
    ctypes.POINTER(PlyfsFuseFileInfo),
)
OP_OPEN = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_CREATE = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_READ = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_int64,
    ctypes.POINTER(PlyfsFuseFileInfo),
)
OP_WRITE = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_int64,
    ctypes.POINTER(PlyfsFuseFileInfo),
)
OP_RELEASE = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_TRUNCATE = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.c_int64, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_MKDIR = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
OP_UNLINK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p)
OP_RMDIR = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p)
OP_RENAME = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint
)
OP_LINK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p)
OP_SYMLINK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p)
OP_FLUSH = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_FSYNC = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_OPENDIR = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_RELEASEDIR = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_CHMOD = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(PlyfsFuseFileInfo)
)
OP_CHOWN = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.POINTER(PlyfsFuseFileInfo),
)
OP_UTIMENS = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.POINTER(PlyfsFuseTimespec),
    ctypes.POINTER(PlyfsFuseFileInfo),
)
OP_STATFS = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(PlyfsFuseStatVfs)
)
OP_ACCESS = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
OP_MKNOD = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint64
)


class PlyfsFuseOperations(ctypes.Structure):
    _fields_ = [
        ("init", OP_INIT),
        ("destroy", OP_DESTROY),
        ("getattr", OP_GETATTR),
        ("getattr_v2", OP_GETATTR_V2),
        ("readlink", OP_READLINK),
        ("readdir", OP_READDIR),
        ("readdir_v2", OP_READDIR_V2),
        ("open", OP_OPEN),
        ("create", OP_CREATE),
        ("read", OP_READ),
        ("write", OP_WRITE),
        ("release", OP_RELEASE),
        ("truncate", OP_TRUNCATE),
        ("mkdir", OP_MKDIR),
        ("unlink", OP_UNLINK),
        ("rmdir", OP_RMDIR),
        ("rename", OP_RENAME),
        ("link", OP_LINK),
        ("symlink", OP_SYMLINK),
        ("flush", OP_FLUSH),
        ("fsync", OP_FSYNC),
        ("opendir", OP_OPENDIR),
        ("releasedir", OP_RELEASEDIR),
        ("chmod", OP_CHMOD),
        ("chown", OP_CHOWN),
        ("utimens", OP_UTIMENS),
        ("statfs", OP_STATFS),
        ("access", OP_ACCESS),
        ("mknod", OP_MKNOD),
    ]


class PlyfsSdkAbiLayout(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("vfs_open_opts_size", ctypes.c_uint32),
        ("vfs_stat_size", ctypes.c_uint32),
        ("vfs_dir_entry_size", ctypes.c_uint32),
        ("mount_opts_size", ctypes.c_uint32),
        ("fuse_mount_opts_size", ctypes.c_uint32),
        ("fuse_stat_size", ctypes.c_uint32),
        ("fuse_file_info_size", ctypes.c_uint32),
        ("fuse_operations_size", ctypes.c_uint32),
        ("fuse_statvfs_size", ctypes.c_uint32),
        ("fuse_timespec_size", ctypes.c_uint32),
    ]


class PlyfsVfsOpenOpts(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("format_hint", ctypes.c_char_p),
        ("read_only", ctypes.c_uint32),
        ("enable_cache", ctypes.c_uint32),
        ("meta_ttl_ms", ctypes.c_uint64),
        ("reserved", ctypes.c_uint32),
    ]


class PlyfsVfsStat(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint64),
        ("blocks", ctypes.c_uint64),
        ("atime_ns", ctypes.c_int64),
        ("mtime_ns", ctypes.c_int64),
        ("ctime_ns", ctypes.c_int64),
        ("mode", ctypes.c_uint32),
        ("nlink", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("ino", ctypes.c_uint64),
        ("is_dir", ctypes.c_uint32),
        ("is_symlink", ctypes.c_uint32),
    ]


class PlyfsVfsDirEntry(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("ino", ctypes.c_uint64),
        ("mode", ctypes.c_uint32),
        ("is_dir", ctypes.c_uint32),
        ("size", ctypes.c_uint64),
        ("atime_ns", ctypes.c_int64),
        ("mtime_ns", ctypes.c_int64),
        ("ctime_ns", ctypes.c_int64),
    ]


VFS_READDIR_CB = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.POINTER(PlyfsVfsDirEntry), ctypes.c_void_p
)


class PlyfsMountOpts(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("frontend", ctypes.c_char_p),
        ("format_hint", ctypes.c_char_p),
        ("cow_dir_utf8", ctypes.c_char_p),
        ("cache_mode", ctypes.c_char_p),
        ("read_only", ctypes.c_uint32),
        ("ready_timeout_ms", ctypes.c_uint32),
        ("allow_other", ctypes.c_uint32),
        ("single_thread", ctypes.c_uint32),
        ("kernel_cache_timeout_sec", ctypes.c_double),
    ]


class PlyfsFuseMountOpts(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("target_utf8", ctypes.c_char_p),
        ("frontend", ctypes.c_char_p),
        ("cow_dir_utf8", ctypes.c_char_p),
        ("fs_name", ctypes.c_char_p),
        ("user_data", ctypes.c_void_p),
        ("read_only", ctypes.c_uint32),
        ("serialize_calls", ctypes.c_uint32),
        ("enable_cache", ctypes.c_uint32),
        ("ready_timeout_ms", ctypes.c_uint32),
        ("meta_ttl_ms", ctypes.c_uint64),
        ("allow_other", ctypes.c_uint32),
        ("single_thread", ctypes.c_uint32),
        ("kernel_cache_timeout_sec", ctypes.c_double),
    ]


BLOCK_READ_AT_CB = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_uint64,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
)
BLOCK_WRITE_AT_CB = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_uint64,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
)
BLOCK_FLUSH_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)
BLOCK_DESTROY_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p)


class PlyfsBlockSourceOps(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("size_bytes", ctypes.c_uint64),
        ("block_size", ctypes.c_uint32),
        ("is_readonly", ctypes.c_uint32),
        ("user_data", ctypes.c_void_p),
        ("read_at", BLOCK_READ_AT_CB),
        ("write_at", BLOCK_WRITE_AT_CB),
        ("flush", BLOCK_FLUSH_CB),
        ("destroy", BLOCK_DESTROY_CB),
    ]


# ---------------------------------------------------------------------------
# Library loading (strictly ctypes.CDLL so GIL is released during C calls)
# ---------------------------------------------------------------------------

_DLL_DIR_HANDLES: List[object] = []
_SDK_LIB: Optional[ctypes.CDLL] = None
_PLYFS_LIB: Optional[ctypes.CDLL] = None


def _platform_lib_names() -> tuple[str, str]:
    if sys.platform == "win32":
        return ("plyfs-sdk.dll", "plyfs.dll")
    if sys.platform == "darwin":
        return ("libplyfs-sdk.dylib", "libplyfs.dylib")
    return ("libplyfs-sdk.so", "libplyfs.so")


def _candidate_sdk_paths() -> List[Path]:
    sdk_name, _ = _platform_lib_names()
    candidates: List[Path] = []
    env_path = os.environ.get("PLYFS_SDK_LIB")
    if env_path:
        candidates.append(Path(env_path))

    here = Path(__file__).resolve().parent
    candidates.append(here / "_libs" / sdk_name)

    # Repo checkout build directories
    if len(here.parents) >= 3:
        repo = here.parents[2]
        candidates.extend(
            [
                repo / "build" / sdk_name,
                repo / "build-sdk" / sdk_name,
                repo / "build-linux-sdk" / sdk_name,
                repo / "build" / "Release" / sdk_name,
            ]
        )
    return candidates


def _register_win32_dll_dirs(sdk_path: Path) -> None:
    if sys.platform != "win32" or not hasattr(os, "add_dll_directory"):
        return
    dirs = [sdk_path.parent]
    plugins = sdk_path.parent / "plugins"
    if plugins.is_dir():
        dirs.append(plugins)
    # Optional developer DLL search path overrides or standard MSYS2 runtime directory
    extra_dirs = [p for p in os.environ.get("PLYFS_DLL_DIRS", "").split(os.pathsep) if p]
    has_explicit_dll_dirs = False
    for raw_dir in extra_dirs:
        p = Path(raw_dir)
        if p.is_dir():
            dirs.append(p)
            has_explicit_dll_dirs = True
    if not has_explicit_dll_dirs and not (sdk_path.parent / "libstdc++-6.dll").is_file():
        mingw_bin = Path(r"C:\msys64\mingw64\bin")
        if mingw_bin.is_dir():
            dirs.append(mingw_bin)
        else:
            for raw_dir in os.environ.get("PATH", "").split(os.pathsep):
                if not raw_dir:
                    continue
                p = Path(raw_dir)
                if (p / "libstdc++-6.dll").is_file() and p not in dirs:
                    dirs.append(p)
                    break
    for d in dirs:
        if d.is_dir():
            _DLL_DIR_HANDLES.append(os.add_dll_directory(str(d)))


def _configure_sdk_signatures(lib: ctypes.CDLL) -> None:
    lib.plyfs_sdk_version.argtypes = []
    lib.plyfs_sdk_version.restype = ctypes.c_char_p

    lib.plyfs_sdk_capabilities.argtypes = []
    lib.plyfs_sdk_capabilities.restype = ctypes.c_uint64

    lib.plyfs_sdk_last_error.argtypes = []
    lib.plyfs_sdk_last_error.restype = ctypes.c_char_p

    lib.plyfs_sdk_get_abi_layout.argtypes = [ctypes.POINTER(PlyfsSdkAbiLayout)]
    lib.plyfs_sdk_get_abi_layout.restype = None

    lib.plyfs_vfs_open.argtypes = [
        ctypes.c_char_p,
        ctypes.POINTER(PlyfsVfsOpenOpts),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.plyfs_vfs_open.restype = ctypes.c_uint32

    if hasattr(lib, "plyfs_vfs_open_block_source"):
        lib.plyfs_vfs_open_block_source.argtypes = [
            ctypes.POINTER(PlyfsBlockSourceOps),
            ctypes.POINTER(PlyfsVfsOpenOpts),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.plyfs_vfs_open_block_source.restype = ctypes.c_uint32

    lib.plyfs_vfs_close.argtypes = [ctypes.c_void_p]
    lib.plyfs_vfs_close.restype = ctypes.c_uint32

    lib.plyfs_vfs_detected_format.argtypes = [ctypes.c_void_p]
    lib.plyfs_vfs_detected_format.restype = ctypes.c_char_p

    lib.plyfs_vfs_stat.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(PlyfsVfsStat),
    ]
    lib.plyfs_vfs_stat.restype = ctypes.c_uint32

    lib.plyfs_vfs_readdir.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        VFS_READDIR_CB,
        ctypes.c_void_p,
    ]
    lib.plyfs_vfs_readdir.restype = ctypes.c_uint32

    lib.plyfs_vfs_read.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.plyfs_vfs_read.restype = ctypes.c_uint32

    lib.plyfs_vfs_file_open.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.plyfs_vfs_file_open.restype = ctypes.c_uint32

    lib.plyfs_vfs_file_read.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.plyfs_vfs_file_read.restype = ctypes.c_uint32

    lib.plyfs_vfs_file_close.argtypes = [ctypes.c_void_p]
    lib.plyfs_vfs_file_close.restype = ctypes.c_uint32

    lib.plyfs_vfs_readlink.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.plyfs_vfs_readlink.restype = ctypes.c_uint32

    lib.plyfs_mount_source.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(PlyfsMountOpts),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.plyfs_mount_source.restype = ctypes.c_uint32

    if hasattr(lib, "plyfs_mount_block_source"):
        lib.plyfs_mount_block_source.argtypes = [
            ctypes.POINTER(PlyfsBlockSourceOps),
            ctypes.c_char_p,
            ctypes.POINTER(PlyfsMountOpts),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.plyfs_mount_block_source.restype = ctypes.c_uint32

    lib.plyfs_mount_fuse_ops.argtypes = [
        ctypes.POINTER(PlyfsFuseOperations),
        ctypes.POINTER(PlyfsFuseMountOpts),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.plyfs_mount_fuse_ops.restype = ctypes.c_uint32

    lib.plyfs_unmount.argtypes = [ctypes.c_void_p]
    lib.plyfs_unmount.restype = ctypes.c_uint32

    lib.plyfs_mount_frontend_name.argtypes = [ctypes.c_void_p]
    lib.plyfs_mount_frontend_name.restype = ctypes.c_char_p

    lib.plyfs_mount_target.argtypes = [ctypes.c_void_p]
    lib.plyfs_mount_target.restype = ctypes.c_char_p

    lib.plyfs_mount_is_running.argtypes = [ctypes.c_void_p]
    lib.plyfs_mount_is_running.restype = ctypes.c_int


def load_sdk() -> ctypes.CDLL:
    global _SDK_LIB, _PLYFS_LIB
    if _SDK_LIB is not None:
        return _SDK_LIB

    sdk_name, plyfs_name = _platform_lib_names()
    chosen: Optional[Path] = None
    for cand in _candidate_sdk_paths():
        if cand.is_file():
            chosen = cand
            break

    if chosen is not None:
        _register_win32_dll_dirs(chosen)
        sibling_plyfs = chosen.parent / plyfs_name
        if sibling_plyfs.is_file() and _PLYFS_LIB is None:
            _PLYFS_LIB = ctypes.CDLL(str(sibling_plyfs))
            _PLYFS_LIB.plyfs_fuse_get_context.argtypes = []
            _PLYFS_LIB.plyfs_fuse_get_context.restype = ctypes.POINTER(PlyfsFuseContext)
        lib = ctypes.CDLL(str(chosen))
    else:
        found = ctypes.util.find_library("plyfs-sdk") or sdk_name
        lib = ctypes.CDLL(found)

    _configure_sdk_signatures(lib)
    _SDK_LIB = lib
    return _SDK_LIB


def load_plyfs_core() -> Optional[ctypes.CDLL]:
    global _PLYFS_LIB
    if _PLYFS_LIB is not None:
        return _PLYFS_LIB
    load_sdk()
    if _PLYFS_LIB is not None:
        return _PLYFS_LIB
    _, plyfs_name = _platform_lib_names()
    try:
        lib = ctypes.CDLL(ctypes.util.find_library("plyfs") or plyfs_name)
        lib.plyfs_fuse_get_context.argtypes = []
        lib.plyfs_fuse_get_context.restype = ctypes.POINTER(PlyfsFuseContext)
        _PLYFS_LIB = lib
    except OSError:
        return None
    return _PLYFS_LIB


def get_abi_layout() -> PlyfsSdkAbiLayout:
    sdk = load_sdk()
    layout = PlyfsSdkAbiLayout()
    sdk.plyfs_sdk_get_abi_layout(ctypes.byref(layout))
    return layout


def sdk_version() -> str:
    raw = load_sdk().plyfs_sdk_version()
    return raw.decode("utf-8", errors="replace") if raw else ""


def sdk_capabilities() -> int:
    return int(load_sdk().plyfs_sdk_capabilities())


def last_error_message() -> str:
    raw = load_sdk().plyfs_sdk_last_error()
    return raw.decode("utf-8", errors="replace") if raw else ""


def raise_for_error(code: int, context: str = "") -> None:
    if code == PLYFS_OK:
        return
    detail = last_error_message()
    if context and detail:
        msg = f"{context}: {detail}"
    else:
        msg = detail or context or f"plyfs error {code}"
    if code == PLYFS_ERR_NOT_FOUND:
        raise PlyfsNotFoundError(code, msg)
    if code == PLYFS_ERR_ALREADY_EXISTS:
        raise PlyfsExistsError(code, msg)
    if code in (PLYFS_ERR_ACCESS_DENIED, PLYFS_ERR_PATH_ESCAPES_ROOT):
        raise PlyfsPermissionError(code, msg)
    if code == PLYFS_ERR_UNSUPPORTED:
        raise PlyfsUnsupportedError(code, msg)
    raise PlyfsError(code, msg)
