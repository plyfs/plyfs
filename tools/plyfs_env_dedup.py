#!/usr/bin/env python3
"""
plyfs_env_dedup: Linux kernel-atomic FIDEDUPERANGE post-write deduplication.

Groups regular files by (st_dev, st_size) -> blake2b-256 digest and asks the
kernel (ioctl 0xC0189436, FIDEDUPERANGE) to share identical extents atomically
on reflink-capable filesystems (XFS reflink=1, Btrfs, bcachefs).

Safety guarantees:
- Kernel verifies byte-for-byte equality under inode locks before sharing
  extents; concurrent writers cannot corrupt data.
- Default 60s mtime cooldown skips actively written build outputs.
- Never follows symlinks; skips hardlinked inodes and files < min_size.
"""

from __future__ import annotations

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

_HDR_FMT = "<QQHHI"   # src_offset, src_length, dest_count, reserved1, reserved2 (24B)
_INFO_FMT = "<qQQiI"  # dest_fd, dest_offset, bytes_deduped, status, reserved (32B)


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


def dedup_directory(
    root: Path,
    *,
    cooldown_sec: float = 60.0,
    min_size: int = 4096,
    dry_run: bool = False,
) -> dict:
    """Scan root and deduplicate identical regular files via FIDEDUPERANGE."""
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

    is_linux = platform.system() == "Linux"
    duplicate_groups = 0
    deduped_files = 0
    saved_bytes = 0
    unsupported_fs = not is_linux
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

        for _, group in by_hash.items():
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
                if not is_linux:
                    continue
                deduped, err = _dedupe_pair_linux(src, dst, size)
                if err in (errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.EXDEV):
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
        "platform": platform.system().lower(),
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
