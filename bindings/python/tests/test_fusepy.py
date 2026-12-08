"""Cross-platform E2E tests for `plyfs.fusepy` compatibility layer."""

from __future__ import annotations

import errno
import stat as stat_mod
import time
from pathlib import Path
from typing import Dict

import pytest

from conftest import available_mount_frontends, available_rw_frontends
from plyfs.fusepy import FUSE, FuseOSError, Operations, fuse_get_context

ALL_FRONTENDS = available_mount_frontends()
RW_FRONTENDS = available_rw_frontends()


class ReadOnlyMemoryFusepy(Operations):
    def __init__(self) -> None:
        self.init_called = False
        self.destroy_called = False
        self.last_ctx = None
        self.files = {"/greet.txt": b"Hi from fusepy!\n"}

    def init(self, path: str) -> None:
        self.init_called = True
        self.last_ctx = fuse_get_context()

    def destroy(self, path: str) -> None:
        self.destroy_called = True

    def getattr(self, path: str, fh=None):
        now = time.time()
        if path == "/":
            return {"st_mode": stat_mod.S_IFDIR | 0o555, "st_nlink": 2, "st_mtime": now}
        if path in self.files:
            return {
                "st_mode": stat_mod.S_IFREG | 0o444,
                "st_nlink": 1,
                "st_size": len(self.files[path]),
                "st_mtime": now,
            }
        raise FuseOSError(errno.ENOENT)

    def readdir(self, path: str, fh):
        if path != "/":
            raise FuseOSError(errno.ENOENT)
        return [".", "..", "greet.txt"]

    def open(self, path: str, flags: int) -> int:
        if path not in self.files:
            raise FuseOSError(errno.ENOENT)
        return 42

    def read(self, path: str, size: int, offset: int, fh: int) -> bytes:
        assert fh == 42
        return self.files[path][offset : offset + size]


class RwMemoryFusepy(Operations):
    def __init__(self) -> None:
        self.files: Dict[str, bytearray] = {}
        self.dirs = {"/"}
        self.fd = 10

    def getattr(self, path: str, fh=None):
        if path in self.dirs:
            return {"st_mode": stat_mod.S_IFDIR | 0o755, "st_nlink": 2}
        if path in self.files:
            return {
                "st_mode": stat_mod.S_IFREG | 0o644,
                "st_nlink": 1,
                "st_size": len(self.files[path]),
            }
        raise FuseOSError(errno.ENOENT)

    def readdir(self, path: str, fh):
        yield "."
        yield ".."
        prefix = "/" if path == "/" else path + "/"
        for f in sorted(self.files):
            if f.startswith(prefix) and "/" not in f[len(prefix) :]:
                yield f[len(prefix) :]
        for d in sorted(self.dirs):
            if d != "/" and d.startswith(prefix) and "/" not in d[len(prefix) :]:
                yield d[len(prefix) :]

    def open(self, path: str, flags: int) -> int:
        if path not in self.files:
            raise FuseOSError(errno.ENOENT)
        self.fd += 1
        return self.fd

    def create(self, path: str, mode: int, fi=None) -> int:
        self.files[path] = bytearray()
        self.fd += 1
        return self.fd

    def read(self, path: str, size: int, offset: int, fh: int) -> bytes:
        return bytes(self.files[path][offset : offset + size])

    def write(self, path: str, data: bytes, offset: int, fh: int) -> int:
        buf = self.files[path]
        if offset + len(data) > len(buf):
            buf.extend(b"\x00" * (offset + len(data) - len(buf)))
        buf[offset : offset + len(data)] = data
        return len(data)

    def truncate(self, path: str, length: int, fh=None) -> int:
        buf = self.files[path]
        if length < len(buf):
            del buf[length:]
        elif length > len(buf):
            buf.extend(b"\x00" * (length - len(buf)))
        return 0

    def unlink(self, path: str) -> int:
        del self.files[path]
        return 0

    def mkdir(self, path: str, mode: int) -> int:
        self.dirs.add(path)
        return 0

    def rmdir(self, path: str) -> int:
        self.dirs.remove(path)
        return 0

    def rename(self, old: str, new: str) -> int:
        self.files[new] = self.files.pop(old)
        return 0


@pytest.mark.parametrize("fe", ALL_FRONTENDS)
def test_fusepy_readonly(fe: str, tmp_path: Path) -> None:
    ops = ReadOnlyMemoryFusepy()
    mnt = tmp_path / f"fusepy_ro_{fe}"
    with FUSE(ops, mnt, foreground=False, ro=True, frontend=fe) as f:
        assert f.handle is not None and f.handle.is_running
        assert ops.init_called
        assert ops.last_ctx is not None and len(ops.last_ctx) == 3
        assert (mnt / "greet.txt").read_text(encoding="utf-8") == "Hi from fusepy!\n"
        assert [p.name for p in mnt.iterdir()] == ["greet.txt"]
    assert ops.destroy_called


@pytest.mark.parametrize("fe", RW_FRONTENDS)
def test_fusepy_readwrite(fe: str, tmp_path: Path) -> None:
    ops = RwMemoryFusepy()
    mnt = tmp_path / f"fusepy_rw_{fe}"
    with FUSE(ops, mnt, foreground=False, frontend=fe):
        f = mnt / "notes.txt"
        f.write_text("alpha-beta", encoding="utf-8")
        assert f.read_text(encoding="utf-8") == "alpha-beta"

        f2 = mnt / "notes2.txt"
        f.rename(f2)
        assert not f.exists()
        assert f2.read_text(encoding="utf-8") == "alpha-beta"
        f2.unlink()
        assert not f2.exists()
