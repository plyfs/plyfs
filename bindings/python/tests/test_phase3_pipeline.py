"""End-to-end tests for Phase 3 M2 Python Composable Pipeline:
  - Custom Python `BlockSource` -> C++ QCOW2/GPT/ISO & ZipFs parsers (`open` + `mount` + `cow`)
  - Python `MiddlewareFS` wrapping C++ VFS + C++ `CachedPosixFsOps` + `CowOverlay`
  - `plyfs.cowgit` AI agent sandbox lifecycle (`doctor`, `sandbox`, `snapshot`, `reset`, `diff`)
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import pytest

import plyfs
from conftest import available_mount_frontends, available_rw_frontends

REPO_ROOT = Path(__file__).resolve().parents[3]
DEMO_QCOW2 = REPO_ROOT / "assets" / "demo-qcow2-iso.qcow2"
FRONTENDS = available_mount_frontends()
RW_FRONTENDS = available_rw_frontends()


class XorEncryptedBlockSource(plyfs.BlockSource):
    """Simulates a custom encrypted/chunked block backend in 10 lines of Python."""

    def __init__(self, ciphertext: bytes, key: int = 0x5A) -> None:
        self._cipher = ciphertext
        self._key = key & 0xFF
        self.read_calls = 0
        self.closed = False

    def size(self) -> int:
        return len(self._cipher)

    def read_at(self, offset: int, size: int) -> bytes:
        self.read_calls += 1
        chunk = self._cipher[offset : offset + size]
        k = self._key
        return bytes(b ^ k for b in chunk)

    def close(self) -> None:
        self.closed = True


def _require_block_source() -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_BLOCK_SOURCE):
        pytest.skip("plyfs-sdk built without PLYFS_SDK_CAP_BLOCK_SOURCE (plyfs_backends)")


def test_block_source_encrypted_qcow2_open() -> None:
    _require_block_source()
    raw = DEMO_QCOW2.read_bytes()
    encrypted = bytes(b ^ 0xA5 for b in raw)
    src = XorEncryptedBlockSource(encrypted, key=0xA5)

    with plyfs.open(src) as vfs:
        assert vfs.format == "iso"
        entries = vfs.listdir("/")
        assert any(n.upper() == "HELLO.TXT" for n in entries)
        hello = next(n for n in entries if n.upper() == "HELLO.TXT")
        text = vfs.read_text(f"/{hello}")
        assert "plyfs" in text.lower() or "hello" in text.lower()
        assert src.read_calls > 0

    assert src.closed is True


def test_block_source_in_memory_zip_open() -> None:
    _require_block_source()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("greeting.txt", "Hello from BytesBlockSource -> C++ ZipFs!")
        zf.writestr("nested/data.json", '{"pipeline":"python-block-source"}')

    src = plyfs.BytesBlockSource(buf.getvalue())
    with plyfs.open(src) as vfs:
        assert vfs.format == "zip"
        assert vfs.read_text("/greeting.txt") == "Hello from BytesBlockSource -> C++ ZipFs!"
        assert vfs.read_text("/nested/data.json") == '{"pipeline":"python-block-source"}'


@pytest.mark.parametrize("fe", RW_FRONTENDS)
def test_block_source_mount_with_cow(fe: str, tmp_path: Path) -> None:
    _require_block_source()
    raw = DEMO_QCOW2.read_bytes()
    src = XorEncryptedBlockSource(bytes(b ^ 0x3C for b in raw), key=0x3C)

    mnt = tmp_path / f"mnt_blk_{fe}"
    cow = tmp_path / f"cow_blk_{fe}"
    with plyfs.mount(src, mnt, frontend=fe, cow=cow) as h:
        assert h.is_running
        names = [p.name for p in mnt.iterdir()]
        hello = next(n for n in names if n.upper() == "HELLO.TXT")
        assert len((mnt / hello).read_text(encoding="utf-8")) > 0

        delta = mnt / "agent_patch.txt"
        delta.write_text("cow-on-encrypted-block-source", encoding="utf-8")
        assert delta.read_text(encoding="utf-8") == "cow-on-encrypted-block-source"

    assert (cow / "agent_patch.txt").read_text(encoding="utf-8") == "cow-on-encrypted-block-source"
    assert src.closed is True


@pytest.mark.parametrize("fe", RW_FRONTENDS)
def test_middleware_fs_with_cpp_cache_and_cow(fe: str, tmp_path: Path) -> None:
    _require_block_source()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hello.txt", "lower backend secret payload")

    class TransformingMiddleware(plyfs.MiddlewareFS):
        def readdir(self, path: str):
            base = list(super().readdir(path))
            if path == "/" and "VIRTUAL.TXT" not in base:
                base.append("VIRTUAL.TXT")
            return base

        def stat(self, path: str):
            if path == "/VIRTUAL.TXT":
                return {"is_dir": False, "st_size": len(b"injected-by-python-middleware")}
            return super().stat(path)

        def read(self, path: str, size: int, offset: int) -> bytes:
            if path == "/VIRTUAL.TXT":
                return b"injected-by-python-middleware"[offset : offset + size]
            raw = super().read(path, size, offset)
            if path == "/hello.txt":
                return raw.upper()
            return raw

    mw = TransformingMiddleware(plyfs.BytesBlockSource(buf.getvalue()))
    mnt = tmp_path / f"mnt_mw_{fe}"
    cow = tmp_path / f"cow_mw_{fe}"

    with plyfs.mount(
        mw, mnt, frontend=fe, cow=cow, enable_cache=True, meta_ttl_ms=500
    ) as h:
        assert h.is_running
        assert (mnt / "hello.txt").read_text(encoding="utf-8") == "LOWER BACKEND SECRET PAYLOAD"
        assert (mnt / "VIRTUAL.TXT").read_text(encoding="utf-8") == "injected-by-python-middleware"

        written = mnt / "overlay_new.txt"
        written.write_text("saved-in-cpp-cow-overlay", encoding="utf-8")
        assert written.read_text(encoding="utf-8") == "saved-in-cpp-cow-overlay"

    assert (cow / "overlay_new.txt").read_text(encoding="utf-8") == "saved-in-cpp-cow-overlay"


def test_cowgit_doctor_and_sandbox_lifecycle(tmp_path: Path) -> None:
    if not plyfs.cowgit.available():
        pytest.skip("cowgit executable not found (set PLYFS_COWGIT_BIN or build cowgit)")
    if shutil.which("git") is None:
        pytest.skip("git not found in PATH")
    if sys.platform.startswith("linux") and not os.access("/dev/fuse", os.R_OK | os.W_OK):
        pytest.skip("/dev/fuse not accessible")

    if sys.platform == "win32" and not RW_FRONTENDS:
        pytest.skip("No RW Windows frontend available for CowGit sandbox")

    doc = plyfs.cowgit.doctor()
    assert doc.get("ok") is True

    repo = tmp_path / "demo_repo"
    repo.mkdir()
    git_env = dict(os.environ)
    git_env.setdefault("GIT_AUTHOR_NAME", "PlyFS Test")
    git_env.setdefault("GIT_AUTHOR_EMAIL", "test@plyfs.dev")
    git_env.setdefault("GIT_COMMITTER_NAME", "PlyFS Test")
    git_env.setdefault("GIT_COMMITTER_EMAIL", "test@plyfs.dev")

    subprocess.run(["git", "init"], cwd=repo, env=git_env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    (repo / "app.txt").write_text("base-v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.txt"], cwd=repo, env=git_env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, env=git_env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    fe_arg = RW_FRONTENDS[0] if sys.platform == "win32" else None
    # Keep Unix domain control-socket path short on Linux (< 108-byte sun_path limit)
    with tempfile.TemporaryDirectory(prefix="cg_") as short_store:
        store = Path(short_store)
        with plyfs.cowgit.sandbox(repo, name="py-e2e", frontend=fe_arg, store_dir=store) as sb:
            assert sb.id
            assert (sb.path / "app.txt").read_text(encoding="utf-8") == "base-v1\n"

            # Mutate inside sandbox & snapshot
            (sb.path / "app.txt").write_text("step-1\n", encoding="utf-8")
            snap1 = sb.snapshot("after-step-1")
            assert snap1

            # Mutate further & roll back to snap1
            (sb.path / "app.txt").write_text("broken-step-2\n", encoding="utf-8")
            (sb.path / "temp_junk.txt").write_text("junk", encoding="utf-8")
            sb.reset(snap1)

            assert (sb.path / "app.txt").read_text(encoding="utf-8") == "step-1\n"
            assert not (sb.path / "temp_junk.txt").exists()

            diff = sb.diff()
            assert diff.get("ok") is True
            # Base repository must remain completely untouched
            assert (repo / "app.txt").read_text(encoding="utf-8") == "base-v1\n"

        # Sandbox should be cleaned up after context exit
        remaining = plyfs.cowgit.sandbox_list(repo, store_dir=store)
        assert all(item.get("id") != sb.id for item in remaining)
