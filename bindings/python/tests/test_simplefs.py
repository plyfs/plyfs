"""Cross-platform E2E tests for `plyfs.SimpleFS`."""

from __future__ import annotations

import os
import stat as stat_mod
import time
from pathlib import Path
from typing import Dict

import pytest

import plyfs
from conftest import available_mount_frontends, available_rw_frontends

ALL_FRONTENDS = available_mount_frontends()
RW_FRONTENDS = available_rw_frontends()


class HelloFS(plyfs.SimpleFS):
    def __init__(self) -> None:
        self.stat_calls = 0
        self.destroy_called = False

    def readdir(self, path: str):
        if path == "/":
            return ["hello.txt", "sub"]
        if path == "/sub":
            return ["nested.txt"]
        return []

    def read(self, path: str, size: int, offset: int) -> bytes:
        self.stat_calls += 1
        files = {
            "/hello.txt": b"Hello from SimpleFS!\n",
            "/sub/nested.txt": b"0123456789ABCDEF",
        }
        if path not in files:
            raise FileNotFoundError(path)
        return files[path][offset : offset + size]

    def destroy(self) -> None:
        self.destroy_called = True


class MemRwSimpleFS(plyfs.SimpleFS):
    def __init__(self) -> None:
        self.files: Dict[str, bytearray] = {"/init.txt": bytearray(b"seed")}
        self.dirs = {"/"}

    def _children(self, path: str):
        prefix = "/" if path == "/" else path + "/"
        out = set()
        for d in self.dirs:
            if d != "/" and d.startswith(prefix):
                rest = d[len(prefix) :]
                if "/" not in rest:
                    out.add(rest)
        for f in self.files:
            if f.startswith(prefix):
                rest = f[len(prefix) :]
                if "/" not in rest:
                    out.add(rest)
        return sorted(out)

    def stat(self, path: str):
        if path in self.dirs:
            return {"st_mode": stat_mod.S_IFDIR | 0o755, "st_nlink": 2}
        if path in self.files:
            return {"st_mode": stat_mod.S_IFREG | 0o644, "st_size": len(self.files[path])}
        raise FileNotFoundError(path)

    def readdir(self, path: str):
        if path not in self.dirs:
            raise FileNotFoundError(path)
        return self._children(path)

    def read(self, path: str, size: int, offset: int) -> bytes:
        if path not in self.files:
            raise FileNotFoundError(path)
        return bytes(self.files[path][offset : offset + size])

    def create(self, path: str, mode: int) -> int:
        self.files[path] = bytearray()
        return 0

    def write(self, path: str, data: bytes, offset: int) -> int:
        if path not in self.files:
            self.files[path] = bytearray()
        buf = self.files[path]
        if offset + len(data) > len(buf):
            buf.extend(b"\x00" * (offset + len(data) - len(buf)))
        buf[offset : offset + len(data)] = data
        return len(data)

    def truncate(self, path: str, length: int) -> None:
        buf = self.files[path]
        if length < len(buf):
            del buf[length:]
        elif length > len(buf):
            buf.extend(b"\x00" * (length - len(buf)))

    def mkdir(self, path: str, mode: int) -> None:
        if path in self.dirs or path in self.files:
            raise FileExistsError(path)
        self.dirs.add(path)

    def unlink(self, path: str) -> None:
        if path not in self.files:
            raise FileNotFoundError(path)
        del self.files[path]

    def rmdir(self, path: str) -> None:
        if path not in self.dirs:
            raise FileNotFoundError(path)
        if self._children(path):
            raise OSError(os.errno.ENOTEMPTY if hasattr(os, "errno") else 39, "not empty")
        self.dirs.remove(path)

    def rename(self, old: str, new: str) -> None:
        if old in self.files:
            self.files[new] = self.files.pop(old)
            return
        raise FileNotFoundError(old)


@pytest.mark.parametrize("fe", ALL_FRONTENDS)
def test_simplefs_readonly_10_lines(fe: str, tmp_path: Path) -> None:
    fs = HelloFS()
    mnt = tmp_path / f"simple_ro_{fe}"
    with plyfs.mount(fs, mnt, frontend=fe) as h:
        assert h.is_running
        assert sorted(p.name for p in mnt.iterdir()) == ["hello.txt", "sub"]
        assert (mnt / "hello.txt").read_text(encoding="utf-8") == "Hello from SimpleFS!\n"
        assert (mnt / "sub" / "nested.txt").read_bytes() == b"0123456789ABCDEF"
        assert not (mnt / "missing.txt").exists()
    assert fs.destroy_called


@pytest.mark.parametrize("fe", RW_FRONTENDS)
def test_simplefs_writable(fe: str, tmp_path: Path) -> None:
    fs = MemRwSimpleFS()
    mnt = tmp_path / f"simple_rw_{fe}"
    with plyfs.mount(fs, mnt, frontend=fe, enable_cache=True, meta_ttl_ms=500):
        assert (mnt / "init.txt").read_bytes() == b"seed"

        target = mnt / "created.txt"
        target.write_bytes(b"HelloRW!")
        assert target.read_bytes() == b"HelloRW!"

        with open(target, "r+b") as fh:
            fh.truncate(5)
        assert target.read_bytes() == b"Hello"

        d = mnt / "folder"
        d.mkdir()
        moved = d / "moved.txt"
        target.rename(moved)
        assert moved.read_bytes() == b"Hello"
        assert not target.exists()

        moved.unlink()
        d.rmdir()
        assert not d.exists()


@pytest.mark.parametrize("fe", [f for f in ALL_FRONTENDS if f not in ("projfs", "nfs3")])
def test_simplefs_metadata_ttl_cache(fe: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if fe == "winfsp":
        monkeypatch.setenv("PLYFS_WINFSP_META_TIMEOUT_MS", "0")

    class CountStatFS(plyfs.SimpleFS):
        def __init__(self) -> None:
            self.item_calls = 0

        def stat(self, path: str):
            if path == "/":
                return {"is_dir": True}
            if path == "/ITEM.TXT":
                self.item_calls += 1
                return {"is_dir": False, "st_size": 4}
            raise FileNotFoundError(path)

        def readdir(self, path: str):
            return ["ITEM.TXT"] if path == "/" else []

        def read(self, path: str, size: int, offset: int) -> bytes:
            if path == "/ITEM.TXT":
                return b"abcd"[offset : offset + size]
            raise FileNotFoundError(path)

        def chmod(self, path: str, mode: int) -> None:
            return None

    fs = CountStatFS()
    mnt = tmp_path / f"simple_ttl_{fe}"
    with plyfs.mount(fs, mnt, frontend=fe, enable_cache=True, meta_ttl_ms=80, kernel_cache_timeout_sec=0.0):
        p = mnt / "ITEM.TXT"
        _ = os.stat(p)
        assert fs.item_calls >= 1
        calls_after_first = fs.item_calls
        _ = os.stat(p)
        assert fs.item_calls == calls_after_first
        time.sleep(0.15)
        _ = os.stat(p)
        assert fs.item_calls > calls_after_first
