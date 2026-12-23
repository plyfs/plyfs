#!/usr/bin/env python3
"""
plyfs_devdrive: Cross-platform PlyDevDrive hybrid architecture advisor & planner.

Inspects the local filesystem/OS capabilities and generates a ready-to-apply
PlyDevDrive hybrid configuration combining:
- Small-file Virtual Slab (<64 KiB) to eliminate NTFS/MFT & inode bloat
- Reflink / Block-Cloning (ReFS FSCTL_DUPLICATE_EXTENTS_TO_FILE, Linux XFS/Btrfs
  FICLONE + FIDEDUPERANGE, macOS APFS clonefile) for >=64 KiB binaries/artifacts
- 14-day idle Auto-Park cold tiering into SquashFS-Zstd
"""

from __future__ import annotations

import os
import platform
from pathlib import Path


def _detect_linux_fstype(target: Path) -> str:
    best_mp = ""
    best_fs = "unknown"
    resolved = str(target.resolve())
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mp, fstype = parts[1], parts[2]
                if resolved == mp or resolved.startswith(mp.rstrip("/") + "/"):
                    if len(mp) > len(best_mp):
                        best_mp = mp
                        best_fs = fstype
    except OSError:
        pass
    return best_fs


def inspect_devdrive_status(target: Path) -> dict:
    """Detect OS, underlying filesystem, and native block-cloning capabilities."""
    path = Path(target).resolve()
    sys_name = platform.system().lower()
    fstype = "unknown"
    reflink_capable = False
    native_clone_api = "none"
    tier_recommendation = "slab_plus_cow_overlay"

    if sys_name == "linux":
        fstype = _detect_linux_fstype(path)
        if fstype in ("xfs", "btrfs", "bcachefs", "ocfs2"):
            reflink_capable = True
            native_clone_api = "ioctl(FICLONE / FIDEDUPERANGE)"
            tier_recommendation = "xfs_reflink_plus_slab_auto_park"
        else:
            native_clone_api = "fuse3_cow_overlay"
            tier_recommendation = "fuse3_overlay_plus_slab_auto_park"
    elif sys_name == "windows":
        fstype = "refs_or_ntfs"
        reflink_capable = True
        native_clone_api = "FSCTL_DUPLICATE_EXTENTS_TO_FILE (ReFS Dev Drive)"
        tier_recommendation = "refs_devdrive_plus_virtual_slab_auto_park"
    elif sys_name == "darwin":
        fstype = "apfs"
        reflink_capable = True
        native_clone_api = "clonefile(2)"
        tier_recommendation = "apfs_clonefile_plus_auto_park"

    return {
        "ok": True,
        "path": path.as_posix(),
        "os": sys_name,
        "arch": platform.machine().lower(),
        "filesystem": fstype,
        "reflink_capable": reflink_capable,
        "native_clone_api": native_clone_api,
        "recommended_profile": tier_recommendation,
    }


def generate_devdrive_plan(
    target: Path,
    *,
    slab_threshold_kib: int = 64,
    auto_park_days: int = 14,
    quota_gib: int = 50,
) -> dict:
    """Generate a hybrid PlyDevDrive configuration plan and TOML snippet."""
    status = inspect_devdrive_status(target)
    plan = {
        "ok": True,
        "status": status,
        "hybrid_tiers": {
            "hot_small_files": {
                "threshold_kib": slab_threshold_kib,
                "backend": "plyfs_virtual_slab",
                "rationale": f"Collapse <{slab_threshold_kib} KiB source/metadata files into a single append-only Slab to avoid NTFS/ReFS MFT & loose-inode overhead.",
            },
            "hot_large_files": {
                "threshold_kib": slab_threshold_kib,
                "backend": status["native_clone_api"],
                "dedup_mode": "FSCTL_DUPLICATE_EXTENTS_TO_FILE" if status["os"] == "windows" else "FIDEDUPERANGE",
                "cooldown_sec": 60,
                "rationale": f"Keep >={slab_threshold_kib} KiB artifacts (JAR/APK/DLL/.so/.rlib) native for zero-copy block cloning and post-write dedup.",
            },
            "cold_auto_park": {
                "idle_days": auto_park_days,
                "format": "squashfs-zstd",
                "soft_quota_gib": quota_gib,
                "rationale": f"Automatically cold-park worktrees/caches idle >{auto_park_days} days via `plyfs-env park-scan`.",
            },
        },
        "windows_devdrive_hints": {
            "volume_fs": "ReFS (Format-Volume -FileSystem ReFS -DevDrive)",
            "defender_mode": "Performance Mode (async AV scan on trusted Dev Drive)",
            "env_vars": {
                "npm_config_cache": "D:\\packages\\npm",
                "CARGO_HOME": "D:\\packages\\cargo",
                "MAVEN_OPTS": "-Dmaven.repo.local=D:\\packages\\m2",
                "PIP_CACHE_DIR": "D:\\packages\\pip",
            },
        },
        "toml_snippet": (
            "[env.devdrive]\n"
            f'profile = "{status["recommended_profile"]}"\n'
            f"slab_threshold_kib = {slab_threshold_kib}\n"
            f"auto_park_idle_days = {auto_park_days}\n"
            f"soft_quota_gib = {quota_gib}\n"
            'cold_format = "squashfs-zstd"\n'
        ),
    }
    return plan
