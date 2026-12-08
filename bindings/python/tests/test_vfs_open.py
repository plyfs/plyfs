"""Zero-driver VFS reader tests (`plyfs.open`) across Windows, Linux, and macOS."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import plyfs

HAS_BACKENDS = bool(plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN)
pytestmark = pytest.mark.skipif(not HAS_BACKENDS, reason="plyfs-sdk built without plyfs_backends")


def test_open_demo_qcow2_part1(demo_qcow2_path: Path) -> None:
    spec = f"{demo_qcow2_path}#part=1"
    with plyfs.open(spec) as fs:
        assert fs.format == "iso"
        root_st = fs.stat("/")
        assert root_st.is_dir
        assert not root_st.is_file

        names = fs.listdir("/")
        assert "HELLO.TXT" in names
        assert "README.TXT" in names

        entries = {e.name: e for e in fs.scandir("/")}
        assert "HELLO.TXT" in entries
        assert not entries["HELLO.TXT"].is_dir
        assert entries["HELLO.TXT"].size > 10

        assert fs.exists("/HELLO.TXT")
        assert fs.isfile("/HELLO.TXT")
        assert not fs.isdir("/HELLO.TXT")
        assert not fs.exists("/NO_SUCH_FILE.TXT")

        expected = "Hello from plyfs QCOW2 -> GPT -> ISO9660 live demo!\n"
        assert fs.read_text("/HELLO.TXT") == expected
        assert fs.read_bytes("/HELLO.TXT") == expected.encode("utf-8")
        assert fs.read_range("/HELLO.TXT", 6, 10) == b"from plyfs"

        with fs.open_file("/HELLO.TXT", "rb") as f:
            assert f.read(5) == b"Hello"
            f.seek(6, os.SEEK_SET)
            assert f.read(10) == b"from plyfs"
            assert f.tell() == 16
            f.seek(-6, os.SEEK_END)
            assert f.read() == b"demo!\n"

        with fs.open_file("/README.TXT", "r", encoding="utf-8") as tf:
            txt = tf.read()
            assert "QCOW2" in txt

        walked = list(fs.walk("/"))
        assert len(walked) == 1
        assert walked[0][0] == "/"
        assert "HELLO.TXT" in walked[0][2]

        with pytest.raises(FileNotFoundError):
            fs.stat("/MISSING.TXT")
        with pytest.raises(plyfs.PlyfsError):
            fs.stat("/MISSING.TXT")


def test_open_demo_qcow2_auto_partition(demo_qcow2_path: Path) -> None:
    with plyfs.open(demo_qcow2_path, cache=False) as fs:
        assert fs.format == "iso"
        assert "HELLO.TXT" in fs.listdir("/")
        assert "Hello from plyfs" in fs.read_text("/HELLO.TXT")


def test_open_missing_source_raises(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.qcow2"
    with pytest.raises(FileNotFoundError):
        plyfs.open(missing)
