"""Black-box E2E tests for the 3 pure-C99 Drop-in `<fuse3/fuse.h>` demos:
  - `hello_fuse3`
  - `memfs_fuse3` (full read-write POSIX operations)
  - `tarfs_fuse3` (mounts real ustar `.tar` archive)
"""

from __future__ import annotations

import io
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import List, Optional

import pytest

from conftest import available_mount_frontends, available_rw_frontends

REPO_ROOT = Path(__file__).resolve().parents[3]


def _find_demo_bin(name: str) -> Optional[Path]:
    env_dir = os.environ.get("PLYFS_FUSE3_DEMOS_DIR")
    exe = f"{name}.exe" if sys.platform == "win32" else name
    if env_dir:
        cand = Path(env_dir) / exe
        if cand.is_file():
            return cand
    for rel in (f"build/{exe}", f"build/Release/{exe}", f"build-sdk/{exe}"):
        cand = REPO_ROOT / rel
        if cand.is_file():
            return cand
    return None


def _start_demo(cmd: List[str]) -> subprocess.Popen:
    kwargs = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    return subprocess.Popen(cmd, **kwargs)


def _stop_demo(proc: subprocess.Popen, mnt: Path) -> None:
    if proc.poll() is None:
        try:
            sig = signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGINT
            proc.send_signal(sig)
            proc.wait(timeout=8)
        except Exception:
            pass
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)
    if sys.platform.startswith("linux"):
        fusermount = shutil.which("fusermount3") or shutil.which("fusermount")
        if fusermount and mnt.exists():
            subprocess.run(
                [fusermount, "-u", "-z", str(mnt)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    elif sys.platform == "darwin" and mnt.exists():
        subprocess.run(
            ["/sbin/umount", "-f", str(mnt)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def _wait_ready(proc: subprocess.Popen, ready_file: Path, timeout_sec: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise AssertionError(
                f"FUSE3 demo exited prematurely with rc={proc.returncode}\n"
                f"stdout:\n{out}\nstderr:\n{err}"
            )
        if ready_file.is_file():
            return
        time.sleep(0.05)
    proc.terminate()
    out, err = proc.communicate(timeout=5)
    raise AssertionError(f"Timed out waiting for {ready_file}\nstdout:\n{out}\nstderr:\n{err}")


def _mount_opt(ready_file: Path, *, frontend: Optional[str] = None, extra: str = "") -> str:
    parts = [f"ready_file={ready_file}"]
    if frontend:
        parts.append(f"frontend={frontend}")
    if extra:
        parts.append(extra)
    return ",".join(parts)


def test_dropin_hello_fuse3_e2e(tmp_path: Path) -> None:
    exe = _find_demo_bin("hello_fuse3")
    if exe is None:
        pytest.skip("hello_fuse3 demo binary not built")
    if sys.platform.startswith("linux") and not os.access("/dev/fuse", os.R_OK | os.W_OK):
        pytest.skip("/dev/fuse not accessible")
    fe = available_mount_frontends()[0] if sys.platform == "win32" and available_mount_frontends() else None
    if sys.platform == "win32" and not fe:
        pytest.skip("No Windows mount frontend available")

    ver = subprocess.run([str(exe), "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    assert ver.returncode == 0
    assert "PlyFS FUSE3" in ver.stdout

    mnt = tmp_path / "mnt_hello"
    if sys.platform != "win32":
        mnt.mkdir()
    ready = tmp_path / "hello.ready"

    proc = _start_demo([str(exe), "-f", "-o", _mount_opt(ready, frontend=fe), str(mnt)])
    try:
        _wait_ready(proc, ready)
        assert (mnt / "hello.txt").read_text(encoding="utf-8") == "Hello from Drop-in <fuse3/fuse.h> on PlyFS!\n"
        assert (mnt / "info" / "readme.txt").read_text(encoding="utf-8") == "Compiled once in pure C99 with zero #ifdef _WIN32.\n"
    finally:
        _stop_demo(proc, mnt)


def test_dropin_hello_fuse2_e2e(tmp_path: Path) -> None:
    """Verifies FUSE 2.6 drop-in branch (<fuse.h>, FUSE_USE_VERSION=26) + read_buf auto-bridging."""
    exe = _find_demo_bin("hello_fuse2")
    if exe is None:
        pytest.skip("hello_fuse2 demo binary not built")
    if sys.platform.startswith("linux") and not os.access("/dev/fuse", os.R_OK | os.W_OK):
        pytest.skip("/dev/fuse not accessible")
    fe = available_mount_frontends()[0] if sys.platform == "win32" and available_mount_frontends() else None
    if sys.platform == "win32" and not fe:
        pytest.skip("No Windows mount frontend available")

    ver = subprocess.run([str(exe), "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    assert ver.returncode == 0
    assert "PlyFS FUSE3" in ver.stdout

    mnt = tmp_path / "mnt_hello_v2"
    if sys.platform != "win32":
        mnt.mkdir()
    ready = tmp_path / "hello_v2.ready"

    proc = _start_demo([str(exe), "-f", "-o", _mount_opt(ready, frontend=fe), str(mnt)])
    try:
        _wait_ready(proc, ready)
        assert sorted(p.name for p in mnt.iterdir()) == ["hello_v2.txt"]
        assert (mnt / "hello_v2.txt").read_text(encoding="utf-8") == (
            "Hello from FUSE 2.6 drop-in (<fuse.h>) on PlyFS!\n"
        )
    finally:
        _stop_demo(proc, mnt)


def test_dropin_memfs_fuse3_rw_e2e(tmp_path: Path) -> None:
    exe = _find_demo_bin("memfs_fuse3")
    if exe is None:
        pytest.skip("memfs_fuse3 demo binary not built")
    if sys.platform.startswith("linux") and not os.access("/dev/fuse", os.R_OK | os.W_OK):
        pytest.skip("/dev/fuse not accessible")
    rw = available_rw_frontends()
    if sys.platform == "win32" and not rw:
        pytest.skip("No RW Windows frontend (WinFsp/Dokan) available")
    fe = rw[0] if sys.platform == "win32" else None

    mnt = tmp_path / "mnt_memfs"
    if sys.platform != "win32":
        mnt.mkdir()
    ready = tmp_path / "memfs.ready"

    proc = _start_demo([str(exe), "-f", "-s", "-o", _mount_opt(ready, frontend=fe), str(mnt)])
    try:
        _wait_ready(proc, ready)
        assert (mnt / "welcome.txt").read_text(encoding="utf-8") == "PlyFS Drop-in FUSE3 MemFS Ready!\n"

        sub = mnt / "docs"
        sub.mkdir()
        f1 = sub / "draft.txt"
        f1.write_text("0123456789abcdef", encoding="utf-8")
        assert f1.read_text(encoding="utf-8") == "0123456789abcdef"

        # Truncate and verify 64-bit stat size
        with open(f1, "r+b") as fh:
            fh.truncate(6)
        assert f1.stat().st_size == 6
        assert f1.read_text(encoding="utf-8") == "012345"

        # Rename & unlink & rmdir
        f2 = sub / "final.txt"
        f1.rename(f2)
        assert not f1.exists()
        assert f2.read_text(encoding="utf-8") == "012345"

        f2.unlink()
        assert not f2.exists()
        sub.rmdir()
        assert not sub.exists()
    finally:
        _stop_demo(proc, mnt)


def test_dropin_tarfs_fuse3_e2e(tmp_path: Path) -> None:
    exe = _find_demo_bin("tarfs_fuse3")
    if exe is None:
        pytest.skip("tarfs_fuse3 demo binary not built")
    if sys.platform.startswith("linux") and not os.access("/dev/fuse", os.R_OK | os.W_OK):
        pytest.skip("/dev/fuse not accessible")
    fe = available_mount_frontends()[0] if sys.platform == "win32" and available_mount_frontends() else None
    if sys.platform == "win32" and not fe:
        pytest.skip("No Windows mount frontend available")

    tar_path = tmp_path / "sample.tar"
    with tarfile.open(tar_path, "w", format=tarfile.USTAR_FORMAT) as tf:
        payload = b"Hello from Drop-in tarfs_fuse3!"
        ti = tarfile.TarInfo("dir/note.txt")
        ti.size = len(payload)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(payload))

    mnt = tmp_path / "mnt_tarfs"
    if sys.platform != "win32":
        mnt.mkdir()
    ready = tmp_path / "tarfs.ready"

    proc = _start_demo(
        [str(exe), str(tar_path), str(mnt), "-f", "-o", _mount_opt(ready, frontend=fe)]
    )
    try:
        _wait_ready(proc, ready)
        assert (mnt / "dir" / "note.txt").read_text(encoding="utf-8") == "Hello from Drop-in tarfs_fuse3!"
    finally:
        _stop_demo(proc, mnt)


def test_dropin_passthrough_fuse3_rw_e2e(tmp_path: Path) -> None:
    """Verify pure-C99 POSIX host-directory passthrough FUSE3 (lstat/fstat/opendir/d_type/
    pread/pwrite/fsync/ftruncate/mkdir(2)/rename/unlink/rmdir/statvfs) on Windows & Linux."""
    exe = _find_demo_bin("passthrough_fuse3")
    if exe is None:
        pytest.skip("passthrough_fuse3 demo binary not built")
    if sys.platform.startswith("linux") and not os.access("/dev/fuse", os.R_OK | os.W_OK):
        pytest.skip("/dev/fuse not accessible")
    rw = available_rw_frontends()
    if not rw:
        pytest.skip("No writable mount frontend available")
    fe = rw[0] if sys.platform == "win32" else None

    backing = tmp_path / "backing_root"
    backing.mkdir()
    (backing / "seed.txt").write_text("backed-by-host-disk", encoding="utf-8")

    mnt = tmp_path / "mnt_passthrough"
    if sys.platform != "win32":
        mnt.mkdir()
    ready = tmp_path / "passthrough.ready"

    proc = _start_demo(
        [str(exe), f"--root={backing}", str(mnt), "-f", "-o", _mount_opt(ready, frontend=fe)]
    )
    try:
        _wait_ready(proc, ready)
        assert (mnt / "seed.txt").read_text(encoding="utf-8") == "backed-by-host-disk"

        sub = mnt / "nested"
        sub.mkdir()
        f1 = sub / "rw.bin"
        f1.write_bytes(b"0123456789ABCDEF")
        with f1.open("r+b") as fp:
            fp.seek(4)
            fp.write(b"ZZZZ")
            fp.flush()
            os.fsync(fp.fileno())
        assert f1.read_bytes() == b"0123ZZZZ89ABCDEF"

        with f1.open("r+b") as fp:
            fp.truncate(8)
        assert f1.read_bytes() == b"0123ZZZZ"

        f2 = mnt / "moved.bin"
        f1.rename(f2)
        assert not f1.exists()
        assert f2.read_bytes() == b"0123ZZZZ"
        assert (backing / "moved.bin").read_bytes() == b"0123ZZZZ"

        assert sorted(p.name for p in mnt.iterdir()) == ["moved.bin", "nested", "seed.txt"]

        f2.unlink()
        sub.rmdir()
        assert not (backing / "moved.bin").exists()
        assert not (backing / "nested").exists()
    finally:
        _stop_demo(proc, mnt)
