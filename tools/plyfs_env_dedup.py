#!/usr/bin/env python3
"""
plyfs_env_dedup: Cross-platform post-write extent deduplication.

- Linux (XFS reflink=1, Btrfs, bcachefs): kernel-atomic FIDEDUPERANGE
  (ioctl 0xC0189436) in 16 MiB chunks.
- Windows (ReFS Dev Drive): FSCTL_DUPLICATE_EXTENTS_TO_FILE (0x00098344)
  with GetDiskFreeSpaceW cluster alignment, FILE_SHARE_READ writer lock-out,
  and pre-clone blake2b double-verification (since ReFS does not compare
  bytes in-kernel).

Safety guarantees:
- Default 60s mtime cooldown skips actively written build outputs.
- Never follows symlinks; skips hardlinked inodes and files < min_size.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import platform
import struct
import time
from collections import defaultdict
from pathlib import Path

# Linux <linux/fs.h>: _IOWR(0x94, 54, struct file_dedupe_range)
FIDEDUPERANGE = 0xC0189436
FILE_DEDUPE_RANGE_SAME = 0
FILE_DEDUPE_RANGE_DIFFERS = 1
MAX_CHUNK_BYTES = 16 * 1024 * 1024  # Kernel MAX_DEDUPE_LEN (16 MiB)

# Windows [MS-FSCC] ReFS Block Cloning IOCTLs
FSCTL_DUPLICATE_EXTENTS_TO_FILE = 0x00098344
FSCTL_SET_SPARSE = 0x000900C4

_HDR_FMT = "<QQHHI"   # src_offset, src_length, dest_count, reserved1, reserved2 (24B)
_INFO_FMT = "<qQQiI"  # dest_fd, dest_offset, bytes_deduped, status, reserved (32B)


class DuplicateExtentsData(ctypes.Structure):
    """Windows [MS-FSCC] DUPLICATE_EXTENTS_DATA (32 bytes on x64)."""

    _fields_ = [
        ("FileHandle", ctypes.c_void_p),
        ("SourceFileOffset", ctypes.c_int64),
        ("TargetFileOffset", ctypes.c_int64),
        ("ByteCount", ctypes.c_int64),
    ]


def compute_refs_aligned_chunks(
    file_size: int,
    cluster_size: int,
    max_chunk: int = MAX_CHUNK_BYTES,
) -> list[tuple[int, int]]:
    """Split file_size into ReFS cluster-aligned (offset, byte_count) chunks.

    Per [MS-FSCC], SourceFileOffset, TargetFileOffset, and ByteCount must be
    multiples of the volume cluster size; the final partial cluster rounds up
    to the next cluster boundary when source and target have identical size.
    """
    if file_size <= 0 or cluster_size <= 0:
        return []
    aligned_max = max(cluster_size, (max_chunk // cluster_size) * cluster_size)
    aligned_total = ((file_size + cluster_size - 1) // cluster_size) * cluster_size
    chunks: list[tuple[int, int]] = []
    offset = 0
    while offset < aligned_total:
        chunk = min(aligned_max, aligned_total - offset)
        chunks.append((offset, chunk))
        offset += chunk
    return chunks


def _blake2b_file(path: Path) -> str:
    h = hashlib.blake2b(digest_size=32)
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _dedupe_pair_linux(src: Path, dst: Path, size: int) -> tuple[int, int]:
    """Deduplicate dst against src using FIDEDUPERANGE in 16 MiB chunks.

    Returns (bytes_deduped, status_errno_or_0).
    """
    import fcntl

    total_deduped = 0
    src_fd = os.open(src, os.O_RDONLY)
    try:
        try:
            dst_fd = os.open(dst, os.O_RDWR)
        except OSError as exc:
            # Read-only destination cannot be deduped by non-root user
            return 0, exc.errno or errno.EACCES
        try:
            offset = 0
            while offset < size:
                chunk = min(MAX_CHUNK_BYTES, size - offset)
                buf = bytearray(
                    struct.pack(_HDR_FMT, offset, chunk, 1, 0, 0)
                    + struct.pack(_INFO_FMT, dst_fd, offset, 0, 0, 0)
                )
                try:
                    fcntl.ioctl(src_fd, FIDEDUPERANGE, buf, True)
                except OSError as exc:
                    return total_deduped, exc.errno or errno.EINVAL

                _, _, bytes_deduped, status, _ = struct.unpack_from(_INFO_FMT, buf, 24)
                if status == FILE_DEDUPE_RANGE_SAME:
                    total_deduped += bytes_deduped
                    if bytes_deduped == 0:
                        break
                    offset += bytes_deduped
                elif status == FILE_DEDUPE_RANGE_DIFFERS:
                    # File changed concurrently; stop cleanly without error
                    return total_deduped, 0
                else:
                    # Negative errno reported per-destination by kernel
                    return total_deduped, -status if status < 0 else errno.EINVAL
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)
    return total_deduped, 0


def _dedupe_pair_windows(
    src: Path,
    dst: Path,
    size: int,
    expected_digest: str,
) -> tuple[int, int]:
    """Deduplicate dst against src on Windows ReFS via FSCTL_DUPLICATE_EXTENTS_TO_FILE."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    FILE_ATTRIBUTE_SPARSE_FILE = 0x200
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    ERROR_NOT_SUPPORTED = 50
    ERROR_INVALID_FUNCTION = 1

    # 1. Verify ReFS volume and query cluster size
    drive = os.path.splitdrive(str(dst))[0]
    root_vol = (drive + "\\") if drive else "\\"
    fs_name_buf = ctypes.create_unicode_buffer(64)
    if not kernel32.GetVolumeInformationW(
        ctypes.c_wchar_p(root_vol),
        None,
        0,
        None,
        None,
        None,
        fs_name_buf,
        64,
    ):
        return 0, errno.EOPNOTSUPP
    if fs_name_buf.value.upper() != "REFS":
        return 0, errno.EOPNOTSUPP

    spc = ctypes.c_uint32(0)
    bps = ctypes.c_uint32(0)
    free_cl = ctypes.c_uint32(0)
    tot_cl = ctypes.c_uint32(0)
    if not kernel32.GetDiskFreeSpaceW(
        ctypes.c_wchar_p(root_vol),
        ctypes.byref(spc),
        ctypes.byref(bps),
        ctypes.byref(free_cl),
        ctypes.byref(tot_cl),
    ):
        return 0, errno.EINVAL
    cluster_size = int(spc.value) * int(bps.value)
    if cluster_size <= 0:
        return 0, errno.EINVAL

    # 2. Open with FILE_SHARE_READ to block concurrent writers while cloning
    kernel32.CreateFileW.restype = ctypes.c_void_p
    src_h = kernel32.CreateFileW(
        ctypes.c_wchar_p(str(src)),
        GENERIC_READ,
        FILE_SHARE_READ,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if src_h == INVALID_HANDLE_VALUE or not src_h:
        return 0, errno.EACCES
    dst_h = kernel32.CreateFileW(
        ctypes.c_wchar_p(str(dst)),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if dst_h == INVALID_HANDLE_VALUE or not dst_h:
        kernel32.CloseHandle(ctypes.c_void_p(src_h))
        return 0, errno.EACCES

    try:
        # 3. Re-verify byte equality while writers are locked out (ReFS does not compare bytes)
        try:
            if src.stat().st_size != size or dst.stat().st_size != size:
                return 0, 0
            if _blake2b_file(src) != expected_digest or _blake2b_file(dst) != expected_digest:
                return 0, 0
        except OSError:
            return 0, 0

        # 4. Match sparse attribute if source is sparse
        src_attrs = kernel32.GetFileAttributesW(ctypes.c_wchar_p(str(src)))
        dst_attrs = kernel32.GetFileAttributesW(ctypes.c_wchar_p(str(dst)))
        if (
            src_attrs != 0xFFFFFFFF
            and dst_attrs != 0xFFFFFFFF
            and (src_attrs & FILE_ATTRIBUTE_SPARSE_FILE)
            and not (dst_attrs & FILE_ATTRIBUTE_SPARSE_FILE)
        ):
            ret_bytes = ctypes.c_uint32(0)
            kernel32.DeviceIoControl(
                ctypes.c_void_p(dst_h),
                FSCTL_SET_SPARSE,
                None,
                0,
                None,
                0,
                ctypes.byref(ret_bytes),
                None,
            )

        # 5. Issue cluster-aligned FSCTL_DUPLICATE_EXTENTS_TO_FILE chunks
        for offset, byte_count in compute_refs_aligned_chunks(size, cluster_size):
            req = DuplicateExtentsData(
                FileHandle=src_h,
                SourceFileOffset=offset,
                TargetFileOffset=offset,
                ByteCount=byte_count,
            )
            ret_bytes = ctypes.c_uint32(0)
            ok = kernel32.DeviceIoControl(
                ctypes.c_void_p(dst_h),
                FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                ctypes.byref(req),
                ctypes.sizeof(req),
                None,
                0,
                ctypes.byref(ret_bytes),
                None,
            )
            if not ok:
                win_err = ctypes.get_last_error()
                if win_err in (ERROR_NOT_SUPPORTED, ERROR_INVALID_FUNCTION):
                    return 0, errno.EOPNOTSUPP
                return 0, errno.EINVAL
        return size, 0
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(dst_h))
        kernel32.CloseHandle(ctypes.c_void_p(src_h))


def dedup_directory(
    root: Path,
    *,
    cooldown_sec: float = 60.0,
    min_size: int = 4096,
    dry_run: bool = False,
) -> dict:
    """Scan root and deduplicate identical regular files via FIDEDUPERANGE or ReFS block cloning."""
    t0 = time.monotonic()
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")

    now = time.time()
    scanned = 0
    skipped_small = 0
    skipped_cooldown = 0
    skipped_hardlink = 0
    seen_inodes: set[tuple[int, int]] = set()
    by_dev_size: dict[tuple[int, int], list[Path]] = defaultdict(list)

    for dp, _, fnames in os.walk(root, followlinks=False):
        for fn in fnames:
            fp = Path(dp) / fn
            try:
                st = fp.lstat()
            except OSError:
                continue
            if not os.path.stat.S_ISREG(st.st_mode):
                continue
            scanned += 1
            if st.st_size < min_size:
                skipped_small += 1
                continue
            if cooldown_sec > 0 and (now - st.st_mtime) < cooldown_sec:
                skipped_cooldown += 1
                continue
            ino_key = (st.st_dev, st.st_ino)
            if ino_key in seen_inodes:
                skipped_hardlink += 1
                continue
            seen_inodes.add(ino_key)
            by_dev_size[(st.st_dev, st.st_size)].append(fp)

    sys_name = platform.system()
    is_linux = sys_name == "Linux"
    is_windows = sys_name == "Windows"
    duplicate_groups = 0
    deduped_files = 0
    saved_bytes = 0
    unsupported_fs = not (is_linux or is_windows)
    errors: list[str] = []

    for (_, size), paths in sorted(by_dev_size.items(), key=lambda kv: -kv[0][1]):
        if len(paths) < 2:
            continue
        by_hash: dict[str, list[Path]] = defaultdict(list)
        for fp in paths:
            try:
                by_hash[_blake2b_file(fp)].append(fp)
            except OSError:
                continue

        for digest, group in by_hash.items():
            if len(group) < 2:
                continue
            group.sort()
            duplicate_groups += 1
            src = group[0]
            for dst in group[1:]:
                if dry_run:
                    deduped_files += 1
                    saved_bytes += size
                    continue
                if is_linux:
                    deduped, err = _dedupe_pair_linux(src, dst, size)
                elif is_windows:
                    deduped, err = _dedupe_pair_windows(src, dst, size, digest)
                else:
                    continue
                if err in (errno.EOPNOTSUPP, errno.ENOTSUP, errno.EXDEV):
                    unsupported_fs = True
                    continue
                if err != 0:
                    if len(errors) < 10:
                        errors.append(f"{dst.name}: errno={err}")
                    continue
                if deduped > 0:
                    deduped_files += 1
                    saved_bytes += deduped

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "ok": True,
        "root": root.as_posix(),
        "platform": sys_name.lower(),
        "dry_run": dry_run,
        "cooldown_sec": cooldown_sec,
        "min_size": min_size,
        "scanned": scanned,
        "skipped_small": skipped_small,
        "skipped_cooldown": skipped_cooldown,
        "skipped_hardlink": skipped_hardlink,
        "duplicate_groups": duplicate_groups,
        "deduped_files": deduped_files,
        "saved_bytes": saved_bytes,
        "unsupported_fs": unsupported_fs,
        "errors": errors,
        "elapsed_ms": elapsed_ms,
    }
