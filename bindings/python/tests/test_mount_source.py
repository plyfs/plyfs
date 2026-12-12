"""Cross-platform source mount tests (`plyfs.mount(source, target)`)."""

from __future__ import annotations

from pathlib import Path

import pytest

import plyfs
from conftest import available_mount_frontends, available_rw_frontends

FRONTENDS = available_mount_frontends()


@pytest.mark.parametrize("fe", FRONTENDS)
def test_mount_demo_qcow2_readonly(
    fe: str, demo_qcow2_path: Path, tmp_path: Path
) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    mnt = tmp_path / f"mnt_{fe}"
    with plyfs.mount(f"{demo_qcow2_path}#part=1", mnt, frontend=fe) as h:
        assert h.is_running
        assert h.frontend == fe
        names = sorted(p.name for p in mnt.iterdir())
        assert "HELLO.TXT" in names
        assert "README.TXT" in names
        content = (mnt / "HELLO.TXT").read_text(encoding="utf-8")
        assert "Hello from plyfs QCOW2 -> GPT -> ISO9660 live demo!" in content
    assert not h.is_running


@pytest.mark.skipif("nfs3" not in FRONTENDS, reason="requires the macOS NFSv3 frontend")
def test_nfs3_rejects_cow_directory(demo_qcow2_path: Path, tmp_path: Path) -> None:
    mnt = tmp_path / "mnt_nfs3"
    cow_dir = tmp_path / "cow_nfs3"
    with pytest.raises(plyfs.PlyfsUnsupportedError, match="cow_dir"):
        with plyfs.mount(f"{demo_qcow2_path}#part=1", mnt, frontend="nfs3", cow=cow_dir):
            pytest.fail("nfs3 accepted a COW directory without overlay support")
    assert not mnt.is_mount()
    assert not cow_dir.exists()


@pytest.mark.parametrize("fe", available_rw_frontends())
def test_mount_demo_qcow2_cow(
    fe: str, demo_qcow2_path: Path, tmp_path: Path
) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    mnt = tmp_path / f"mnt_cow_{fe}"
    cow_dir = tmp_path / f"cow_{fe}"
    with plyfs.mount(f"{demo_qcow2_path}#part=1", mnt, frontend=fe, cow=cow_dir) as h:
        assert h.is_running
        assert "Hello from plyfs" in (mnt / "HELLO.TXT").read_text(encoding="utf-8")

        save_file = mnt / "save_slot1.txt"
        save_file.write_text("level=3;hp=100\n", encoding="utf-8")
        assert save_file.read_text(encoding="utf-8") == "level=3;hp=100\n"
    assert not h.is_running
    assert (cow_dir / "save_slot1.txt").read_text(encoding="utf-8") == "level=3;hp=100\n"
