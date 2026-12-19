#!/usr/bin/env python3
"""
Focused live-mount regression verifier for Windows Full-GPL plugins on WinFsp:
  1. DwarFS (.dwarfs): plyfs inspect --json + WinFsp RO mount + file read
  2. Ext4 RW (fuse2fs-backend.dll): WinFsp --rw mount, write + unmount + remount persistence
  3. NTFS RW (ntfs-backend.dll): WinFsp --rw mount, write + unmount + remount persistence
  4. ZIP RW (archive-backend.dll): WinFsp --rw mount, write + unmount + remount persistence
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Iterator


def wait_until(pred, timeout_s: float = 20.0, poll_s: float = 0.15) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if pred():
                return True
        except OSError:
            pass
        time.sleep(poll_s)
    return False


@contextmanager
def mounted_plyfs(
    plyfs_exe: Path,
    image: Path,
    mnt: Path,
    *,
    rw: bool = False,
    env: dict[str, str],
    ready_pred,
    label: str,
) -> Iterator[Path]:
    mnt.parent.mkdir(parents=True, exist_ok=True)
    if mnt.exists():
        shutil.rmtree(mnt, ignore_errors=True)
    cmd = [str(plyfs_exe), "mount", "-d", "-f", "winfsp"]
    if rw:
        cmd.append("--rw")
    cmd.extend([str(image), str(mnt)])
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
    )
    try:
        if not wait_until(
            lambda: proc.poll() is not None or (mnt.exists() and ready_pred(mnt)),
            timeout_s=25.0,
        ):
            raise RuntimeError(f"[{label}] mount timed out: {cmd}")
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=5)
            raise RuntimeError(
                f"[{label}] mount exited early (rc={proc.returncode}):\nstdout:\n{out}\nstderr:\n{err}"
            )
        yield mnt
    finally:
        if proc.poll() is None:
            try:
                proc.send_signal(getattr(subprocess, "CTRL_BREAK_EVENT", 2))
            except Exception:
                proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        # Allow WinFsp to release the mount directory handle
        wait_until(lambda: not mnt.exists(), timeout_s=10.0)


def verify_inspect(plyfs_exe: Path, image: Path, env: dict[str, str], label: str) -> dict:
    proc = subprocess.run(
        [str(plyfs_exe), "inspect", "--json", str(image)],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"[{label}] inspect failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    return json.loads(proc.stdout)


def verify_dwarfs_ro(plyfs_exe: Path, dwarfs_img: Path, work: Path, env: dict[str, str]) -> str:
    info = verify_inspect(plyfs_exe, dwarfs_img, env, "dwarfs-ro")
    mnt = work / "mnt_dwarfs_ro"
    file_count = 0
    total_bytes = 0
    with mounted_plyfs(
        plyfs_exe,
        dwarfs_img,
        mnt,
        rw=False,
        env=env,
        ready_pred=lambda m: any(m.iterdir()),
        label="dwarfs-ro",
    ):
        for p in mnt.rglob("*"):
            if p.is_file():
                data = p.read_bytes()
                file_count += 1
                total_bytes += len(data)
    if file_count == 0:
        raise RuntimeError("[dwarfs-ro] mounted dwarfs image contained 0 readable files")
    return f"backend={info.get('backend')}, files={file_count}, bytes={total_bytes}"


def verify_rw_persistence(
    plyfs_exe: Path,
    src_img: Path,
    work: Path,
    env: dict[str, str],
    label: str,
) -> str:
    img = work / f"{label}{src_img.suffix}"
    shutil.copy2(src_img, img)
    payload = (f"plyfs-full-gpl-rw-check-{label}\n" * 512).encode("utf-8")
    want_sha = hashlib.sha256(payload).hexdigest()
    rel_name = f"gpl_rw_{label}.txt"

    mnt1 = work / f"mnt_{label}_1"
    with mounted_plyfs(
        plyfs_exe,
        img,
        mnt1,
        rw=True,
        env=env,
        ready_pred=lambda m: m.is_dir(),
        label=f"{label}-write",
    ):
        target = mnt1 / rel_name
        target.write_bytes(payload)
        got = target.read_bytes()
        if hashlib.sha256(got).hexdigest() != want_sha:
            raise RuntimeError(f"[{label}] immediate readback SHA-256 mismatch")

    mnt2 = work / f"mnt_{label}_2"
    with mounted_plyfs(
        plyfs_exe,
        img,
        mnt2,
        rw=False,
        env=env,
        ready_pred=lambda m: (m / rel_name).is_file(),
        label=f"{label}-remount",
    ):
        persisted = (mnt2 / rel_name).read_bytes()
        if hashlib.sha256(persisted).hexdigest() != want_sha:
            raise RuntimeError(f"[{label}] remount persistence SHA-256 mismatch")

    return f"wrote {len(payload)}B + remount SHA-256 verified"


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify Windows Full-GPL plugins on WinFsp")
    ap.add_argument("--plyfs-exe", required=True, type=Path)
    ap.add_argument("--dwarfs-image", required=True, type=Path)
    ap.add_argument("--ext4-image", required=True, type=Path)
    ap.add_argument("--ntfs-image", required=True, type=Path)
    ap.add_argument("--zip-image", required=True, type=Path)
    args = ap.parse_args()

    plyfs_exe = args.plyfs_exe.resolve()
    env = dict(os.environ)
    env["PLYFS_LANG"] = "en"
    env["PATH"] = str(plyfs_exe.parent) + os.pathsep + env.get("PATH", "")

    results: list[tuple[str, str]] = []
    with tempfile.TemporaryDirectory(prefix="plyfs_full_gpl_") as td:
        work = Path(td)
        checks = [
            ("dwarfs_ro[winfsp]", lambda: verify_dwarfs_ro(plyfs_exe, args.dwarfs_image.resolve(), work, env)),
            ("ext4_rw[fuse2fs+winfsp]", lambda: verify_rw_persistence(plyfs_exe, args.ext4_image.resolve(), work, env, "ext4")),
            ("ntfs_rw[ntfs3g+winfsp]", lambda: verify_rw_persistence(plyfs_exe, args.ntfs_image.resolve(), work, env, "ntfs")),
            ("zip_rw[archive+winfsp]", lambda: verify_rw_persistence(plyfs_exe, args.zip_image.resolve(), work, env, "zip")),
        ]
        for name, fn in checks:
            t0 = time.perf_counter()
            detail = fn()
            dt = time.perf_counter() - t0
            print(f"[PASS] {name} ({dt:.2f}s): {detail}", flush=True)
            results.append((name, detail))

    print(f"\nFull-GPL WinFsp live verification passed: {len(results)}/{len(results)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
