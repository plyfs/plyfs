"""Shared pytest fixtures for PlyFS Python E2E tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import List

import pytest

import plyfs

REPO_ROOT = Path(__file__).resolve().parents[3]
DEMO_QCOW2 = REPO_ROOT / "assets" / "demo-qcow2-iso.qcow2"


def available_mount_frontends() -> List[str]:
    caps = plyfs.sdk_capabilities()
    out: List[str] = []
    if sys.platform == "win32":
        if caps & plyfs.PLYFS_SDK_CAP_MOUNT_WINFSP:
            out.append("winfsp")
        if caps & plyfs.PLYFS_SDK_CAP_MOUNT_PROJFS:
            out.append("projfs")
        if caps & plyfs.PLYFS_SDK_CAP_MOUNT_DOKAN:
            out.append("dokan")
    elif sys.platform.startswith("linux"):
        if (
            (caps & plyfs.PLYFS_SDK_CAP_MOUNT_FUSE3)
            and os.access("/dev/fuse", os.R_OK | os.W_OK)
            and (os.access("/usr/bin/fusermount3", os.X_OK) or os.access("/bin/fusermount3", os.X_OK))
        ):
            out.append("fuse3")
    elif sys.platform == "darwin":
        if (caps & plyfs.PLYFS_SDK_CAP_MOUNT_NFS3) and os.access("/sbin/mount_nfs", os.X_OK):
            out.append("nfs3")
    return out


def available_rw_frontends() -> List[str]:
    # ProjFS is read-only; macOS NFSv3 COW overlay is tracked in P1.1.
    return [fe for fe in available_mount_frontends() if fe not in ("projfs", "nfs3")]


@pytest.fixture(scope="session")
def demo_qcow2_path() -> Path:
    assert DEMO_QCOW2.is_file(), f"Missing fixture: {DEMO_QCOW2}"
    return DEMO_QCOW2
