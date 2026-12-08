"""Black-box CLI E2E tests for mounting remote HTTP(S) ZIP archives.

Covers:
  - Windows: ``plyfs.exe mount http://... <mnt> --cow <dir> --http-cache sparse|full``
  - Linux:   ``plyfs-fuse-overlay --lower http://... --upper <dir> --mount <mnt> --http-cache sparse|full``
"""

from __future__ import annotations

import io
import os
import shutil
import signal
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Optional

import pytest

from conftest import available_mount_frontends, available_rw_frontends
from test_http_zip import (
    _LoopbackZipServer,
    _make_compressible_blob,
    _make_deterministic_blob,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _find_win_cli() -> Optional[Path]:
    if sys.platform != "win32":
        return None
    env_bin = os.environ.get("PLYFS_CLI_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    for rel in ("build/plyfs.exe", "build/Release/plyfs.exe", "build/RelWithDebInfo/plyfs.exe"):
        cand = REPO_ROOT / rel
        if cand.is_file():
            return cand
    return None


def _find_linux_fuse_overlay_cli() -> Optional[Path]:
    if not sys.platform.startswith("linux"):
        return None
    env_bin = os.environ.get("PLYFS_FUSE_OVERLAY_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    for cand in (
        REPO_ROOT / "build-fuse/plyfs-fuse-overlay",
        REPO_ROOT / "build/plyfs-fuse-overlay",
    ):
        if cand.is_file():
            return cand
    found = shutil.which("plyfs-fuse-overlay")
    return Path(found) if found else None


def _stop_win_cli(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.send_signal(signal.CTRL_BREAK_EVENT)
        proc.wait(timeout=8)
        return
    except Exception:
        pass
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
        proc.wait(timeout=5)


def _stop_linux_cli(proc: subprocess.Popen, mnt: Path) -> None:
    if proc.poll() is None:
        try:
            proc.send_signal(signal.SIGINT)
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
    fusermount = shutil.which("fusermount3") or shutil.which("fusermount")
    if fusermount and mnt.exists():
        subprocess.run(
            [fusermount, "-u", "-z", str(mnt)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def _wait_for_path(proc: subprocess.Popen, target: Path, timeout_sec: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise AssertionError(
                f"CLI exited prematurely with rc={proc.returncode}\n"
                f"stdout:\n{out}\nstderr:\n{err}"
            )
        if target.exists():
            return
        time.sleep(0.05)
    proc.terminate()
    out, err = proc.communicate(timeout=5)
    raise AssertionError(
        f"Timed out waiting for {target}\nstdout:\n{out}\nstderr:\n{err}"
    )


@pytest.fixture(scope="module")
def cli_http_zip_server():
    unused_blob = _make_deterministic_blob(3 * 1024 * 1024)
    deflate_blob = _make_compressible_blob(2 * 1024 * 1024 + 512 * 1024)

    buf_big = io.BytesIO()
    with zipfile.ZipFile(buf_big, "w") as zf:
        zf.writestr("heavy/unused.bin", unused_blob, compress_type=zipfile.ZIP_STORED)
        zf.writestr(
            "large/checkpointed.bin", deflate_blob, compress_type=zipfile.ZIP_DEFLATED
        )
        zf.writestr("readme.txt", "Hello CLI HTTP ZIP!", compress_type=zipfile.ZIP_STORED)
        zf.writestr(
            "nested/info.json",
            '{"cli":"e2e","engine":"zip_fs"}',
            compress_type=zipfile.ZIP_DEFLATED,
        )
    dataset_zip = buf_big.getvalue()

    buf_small = io.BytesIO()
    with zipfile.ZipFile(buf_small, "w") as zf:
        zf.writestr("readme.txt", "CLI No-Range Fallback!", compress_type=zipfile.ZIP_STORED)
    small_zip = buf_small.getvalue()

    srv = _LoopbackZipServer(
        {
            "/dataset.zip": (dataset_zip, True, '"cli-ds-1"'),
            "/no-range.zip": (small_zip, False, '"cli-nr-1"'),
        }
    ).start()
    try:
        yield srv, dataset_zip, deflate_blob
    finally:
        srv.stop()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows plyfs.exe CLI test")
def test_win_cli_mount_http_zip_cow_sparse(cli_http_zip_server, tmp_path: Path) -> None:
    cli = _find_win_cli()
    if cli is None:
        pytest.skip("plyfs.exe not found (set PLYFS_CLI_BIN or build plyfs)")
    rw_frontends = available_rw_frontends()
    if not rw_frontends:
        pytest.skip("No RW Windows frontend (WinFsp/Dokan) available")
    fe = rw_frontends[0]

    srv, dataset_zip, deflate_blob = cli_http_zip_server
    srv.reset_metrics()

    mnt = tmp_path / "win_cli_mnt"
    cow = tmp_path / "win_cli_cow"
    cache_file = tmp_path / "win_cli_sparse.cache"

    proc = subprocess.Popen(
        [
            str(cli),
            "mount",
            f"{srv.url}/dataset.zip",
            str(mnt),
            "--frontend",
            fe,
            "--cow",
            str(cow),
            "--http-cache",
            "sparse",
            "--cache-file",
            str(cache_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
    )
    try:
        _wait_for_path(proc, mnt / "readme.txt")
        assert (mnt / "readme.txt").read_text(encoding="utf-8") == "Hello CLI HTTP ZIP!"
        assert (mnt / "nested" / "info.json").read_text(
            encoding="utf-8"
        ) == '{"cli":"e2e","engine":"zip_fs"}'

        # Verify partial Range fetch well below total archive size before reading large deflate entry
        assert srv.bytes_sent["/dataset.zip"] < len(dataset_zip) // 4

        # Verify random Deflate checkpoint seek (tail then mid-stream)
        tail_off = len(deflate_blob) - 4096
        mid_off = 1024 * 1024 + 123
        with open(mnt / "large" / "checkpointed.bin", "rb") as fh:
            fh.seek(tail_off)
            assert fh.read(4096) == deflate_blob[tail_off : tail_off + 4096]
            fh.seek(mid_off)
            assert fh.read(2048) == deflate_blob[mid_off : mid_off + 2048]

        # Verify COW write overlay isolation
        save = mnt / "savegame.txt"
        save.write_text("cli-cow-save-v035", encoding="utf-8")
        assert save.read_text(encoding="utf-8") == "cli-cow-save-v035"
        assert cache_file.is_file()
    finally:
        _stop_win_cli(proc)

    assert (cow / "savegame.txt").read_text(encoding="utf-8") == "cli-cow-save-v035"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows plyfs.exe CLI test")
@pytest.mark.parametrize("fe", available_mount_frontends() if sys.platform == "win32" else [])
def test_win_cli_mount_http_zip_no_range_and_full_fallback(
    fe: str, cli_http_zip_server, tmp_path: Path
) -> None:
    cli = _find_win_cli()
    if cli is None:
        pytest.skip("plyfs.exe not found (set PLYFS_CLI_BIN or build plyfs)")

    srv, _, _ = cli_http_zip_server
    cache_dir = tmp_path / f"win_cli_full_cache_{fe}"
    mnt_fail = tmp_path / f"win_cli_nr_fail_{fe}"

    res = subprocess.run(
        [
            str(cli),
            "mount",
            f"{srv.url}/no-range.zip",
            str(mnt_fail),
            "--frontend",
            fe,
            "--http-cache",
            "sparse",
            "--cache-dir",
            str(cache_dir),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=15,
        check=False,
    )
    assert res.returncode != 0, "Expected sparse mode to fail-closed on non-Range server"

    mnt_ok = tmp_path / f"win_cli_nr_full_{fe}"
    proc = subprocess.Popen(
        [
            str(cli),
            "mount",
            f"{srv.url}/no-range.zip",
            str(mnt_ok),
            "--frontend",
            fe,
            "--http-cache",
            "full",
            "--cache-dir",
            str(cache_dir),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
    )
    try:
        _wait_for_path(proc, mnt_ok / "readme.txt")
        assert (mnt_ok / "readme.txt").read_text(encoding="utf-8") == "CLI No-Range Fallback!"
    finally:
        _stop_win_cli(proc)


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="Linux plyfs-fuse-overlay CLI test"
)
def test_linux_cli_fuse_overlay_http_zip_cow_sparse(
    cli_http_zip_server, tmp_path: Path
) -> None:
    cli = _find_linux_fuse_overlay_cli()
    if cli is None:
        pytest.skip("plyfs-fuse-overlay not found (set PLYFS_FUSE_OVERLAY_BIN)")
    if not os.access("/dev/fuse", os.R_OK | os.W_OK):
        pytest.skip("/dev/fuse not accessible")

    srv, dataset_zip, deflate_blob = cli_http_zip_server
    srv.reset_metrics()

    mnt = tmp_path / "linux_cli_mnt"
    cow = tmp_path / "linux_cli_cow"
    mnt.mkdir()
    cow.mkdir()
    cache_file = tmp_path / "linux_cli_sparse.cache"
    ready_file = tmp_path / "linux_cli.ready"

    proc = subprocess.Popen(
        [
            str(cli),
            "--lower",
            f"{srv.url}/dataset.zip",
            "--upper",
            str(cow),
            "--mount",
            str(mnt),
            "--http-cache",
            "sparse",
            "--cache-file",
            str(cache_file),
            "--allow-remote",
            "--ready-file",
            str(ready_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_path(proc, ready_file)
        assert (mnt / "readme.txt").read_text(encoding="utf-8") == "Hello CLI HTTP ZIP!"
        assert (mnt / "nested" / "info.json").read_text(
            encoding="utf-8"
        ) == '{"cli":"e2e","engine":"zip_fs"}'
        assert srv.bytes_sent["/dataset.zip"] < len(dataset_zip) // 4

        tail_off = len(deflate_blob) - 4096
        mid_off = 1024 * 1024 + 123
        with open(mnt / "large" / "checkpointed.bin", "rb") as fh:
            fh.seek(tail_off)
            assert fh.read(4096) == deflate_blob[tail_off : tail_off + 4096]
            fh.seek(mid_off)
            assert fh.read(2048) == deflate_blob[mid_off : mid_off + 2048]

        save = mnt / "savegame.txt"
        save.write_text("linux-cli-cow-v035", encoding="utf-8")
        assert save.read_text(encoding="utf-8") == "linux-cli-cow-v035"
        assert cache_file.is_file()
    finally:
        _stop_linux_cli(proc, mnt)

    assert (cow / "savegame.txt").read_text(encoding="utf-8") == "linux-cli-cow-v035"


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="Linux plyfs-fuse-overlay CLI test"
)
def test_linux_cli_fuse_overlay_http_zip_no_range_and_full_fallback(
    cli_http_zip_server, tmp_path: Path
) -> None:
    cli = _find_linux_fuse_overlay_cli()
    if cli is None:
        pytest.skip("plyfs-fuse-overlay not found (set PLYFS_FUSE_OVERLAY_BIN)")
    if not os.access("/dev/fuse", os.R_OK | os.W_OK):
        pytest.skip("/dev/fuse not accessible")

    srv, _, _ = cli_http_zip_server
    cache_dir = tmp_path / "linux_cli_full_cache"
    mnt_fail = tmp_path / "linux_cli_nr_fail"
    cow_fail = tmp_path / "linux_cli_cow_fail"
    mnt_fail.mkdir()
    cow_fail.mkdir()

    res = subprocess.run(
        [
            str(cli),
            "--lower",
            f"{srv.url}/no-range.zip",
            "--upper",
            str(cow_fail),
            "--mount",
            str(mnt_fail),
            "--http-cache",
            "sparse",
            "--cache-dir",
            str(cache_dir),
            "--allow-remote",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=15,
        check=False,
    )
    assert res.returncode != 0, "Expected sparse mode to fail-closed on non-Range server"

    mnt_ok = tmp_path / "linux_cli_nr_full"
    cow_ok = tmp_path / "linux_cli_cow_full"
    mnt_ok.mkdir()
    cow_ok.mkdir()
    ready_file = tmp_path / "linux_cli_full.ready"

    proc = subprocess.Popen(
        [
            str(cli),
            "--lower",
            f"{srv.url}/no-range.zip",
            "--upper",
            str(cow_ok),
            "--mount",
            str(mnt_ok),
            "--http-cache",
            "full",
            "--cache-dir",
            str(cache_dir),
            "--allow-remote",
            "--ready-file",
            str(ready_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_path(proc, ready_file)
        assert (mnt_ok / "readme.txt").read_text(encoding="utf-8") == "CLI No-Range Fallback!"
    finally:
        _stop_linux_cli(proc, mnt_ok)
