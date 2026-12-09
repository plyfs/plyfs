"""Black-box E2E tests for pure-C99 `<fuse3/fuse_lowlevel.h>` demos running over
PlyFS L2 Userspace Linux `/dev/fuse` 7.31 Wire-Protocol Engine:
  - `hello_ll_fuse3` (canonical upstream libfuse3 `hello_ll.c` lifecycle)
  - `memfs_ll_fuse3` (full read-write Low-Level Inode filesystem: create/write/
    random-offset write/truncate/rename/mkdir/unlink/rmdir/readdirplus)
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from conftest import available_mount_frontends, available_rw_frontends
from test_dropin_fuse3_demos import _find_demo_bin, _start_demo, _stop_demo, _wait_ready

FRONTENDS = available_mount_frontends()
RW_FRONTENDS = available_rw_frontends()


def test_dropin_hello_ll_fuse3_e2e(tmp_path: Path) -> None:
    if not FRONTENDS:
        pytest.skip("no mount frontend available")
    exe = _find_demo_bin("hello_ll_fuse3")
    if exe is None:
        pytest.skip("hello_ll_fuse3 demo binary not built")

    fe = FRONTENDS[0]
    mnt = tmp_path / f"mnt_hello_ll_{fe}"
    ready = tmp_path / "hello_ll.ready"
    if os.name != "nt":
        mnt.mkdir(parents=True, exist_ok=True)

    proc = _start_demo(
        [str(exe), "-f", "-o", f"frontend={fe},ready_file={ready}", str(mnt)]
    )
    try:
        _wait_ready(proc, ready)
        assert (mnt / "hello").read_text(encoding="utf-8") == (
            "Hello Low-Level FUSE3 via PlyFS L2 Wire Engine!\n"
        )
        assert sorted(p.name for p in mnt.iterdir()) == ["hello"]
    finally:
        _stop_demo(proc, mnt)


@pytest.mark.parametrize("fe", RW_FRONTENDS)
def test_dropin_memfs_ll_fuse3_rw_e2e(tmp_path: Path, fe: str) -> None:
    exe = _find_demo_bin("memfs_ll_fuse3")
    if exe is None:
        pytest.skip("memfs_ll_fuse3 demo binary not built")

    mnt = tmp_path / f"mnt_memfs_ll_{fe}"
    ready = tmp_path / f"memfs_ll_{fe}.ready"
    if os.name != "nt":
        mnt.mkdir(parents=True, exist_ok=True)

    proc = _start_demo(
        [str(exe), "-f", "-o", f"frontend={fe},ready_file={ready}", str(mnt)]
    )
    try:
        _wait_ready(proc, ready)
        assert (mnt / "welcome.txt").read_text(encoding="utf-8") == "Low-Level RW memfs ready!\n"

        # Directory + create + write + random-offset overwrite + truncate
        (mnt / "sub").mkdir()
        f1 = mnt / "sub" / "data.txt"
        f1.write_text("0123456789ABCDEF", encoding="utf-8")
        with f1.open("r+b") as fp:
            fp.seek(4)
            fp.write(b"XXXX")
        assert f1.read_text(encoding="utf-8") == "0123XXXX89ABCDEF"

        with f1.open("r+b") as fp:
            fp.truncate(8)
        assert f1.read_text(encoding="utf-8") == "0123XXXX"

        # Rename across directories
        f2 = mnt / "moved.txt"
        f1.rename(f2)
        assert not f1.exists()
        assert f2.read_text(encoding="utf-8") == "0123XXXX"

        # Readdirplus listing check
        names = sorted(p.name for p in mnt.iterdir())
        assert names == ["moved.txt", "sub", "welcome.txt"]

        # Unlink + rmdir
        f2.unlink()
        (mnt / "sub").rmdir()
        assert not f2.exists()
        assert not (mnt / "sub").exists()
    finally:
        _stop_demo(proc, mnt)
