#!/usr/bin/env python3
"""
Comprehensive Live Stress, Real-World Workload & Scenario Permutation Matrix
for PlyFS Writable Backends + Drop-in FUSE2/FUSE3 + L2 Wire Engine on Windows.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import os
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = Path(os.environ.get("PLYFS_BUILD_DIR", str(REPO_ROOT / "build")))
PLYFS_EXE = BUILD_DIR / "plyfs.exe"

# Ensure build DLLs and optional MinGW runtime DLLs + Python bindings are discoverable
_extra_path = [str(BUILD_DIR)]
_mingw_bin = os.environ.get("PLYFS_MINGW_BIN", "")
if _mingw_bin:
    _extra_path.append(_mingw_bin)
os.environ["PATH"] = os.pathsep.join(_extra_path) + os.pathsep + os.environ.get("PATH", "")
sys.path.insert(0, str(REPO_ROOT / "bindings" / "python"))
sys.path.insert(0, str(REPO_ROOT / "bindings" / "python" / "tests"))

from test_phase3_l2_fuse_wire import _PurePythonLinuxFuseDaemon  # type: ignore


# ---------------------------------------------------------------------------
# Pure-Python FAT32 & Dynamic VHDX 1.0 image builders (zero external deps)
# ---------------------------------------------------------------------------

def _crc32c(data: bytes, zero_off: int = -1, zero_len: int = 0) -> int:
    crc = 0xFFFFFFFF
    for i, b in enumerate(data):
        if zero_off >= 0 and zero_off <= i < zero_off + zero_len:
            b = 0
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if (crc & 1) else (crc >> 1)
    return crc ^ 0xFFFFFFFF


def create_fat32_raw(path: Path, size_mb: int = 34) -> None:
    """Create a minimal valid 34 MiB FAT32 filesystem image matching Fat32Image::format_image."""
    total_bytes = size_mb * 1024 * 1024
    bps = 512
    spc = 1
    reserved = 32
    num_fats = 2
    total_sectors = total_bytes // bps
    # FAT size calculation: enough entries for all clusters
    # fat_size_sectors * (512 / 4) >= total_sectors - reserved - 2*fat_size + 2
    fat_sz = (total_sectors - reserved + 129) // 130
    data_sectors = total_sectors - reserved - num_fats * fat_sz
    cluster_count = data_sectors // spc
    assert cluster_count >= 65525, f"FAT32 requires >=65525 clusters, got {cluster_count}"

    bpb = bytearray(512)
    bpb[0:3] = b"\xEB\x58\x90"
    bpb[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bpb, 11, bps)
    bpb[13] = spc
    struct.pack_into("<H", bpb, 14, reserved)
    bpb[16] = num_fats
    bpb[21] = 0xF8
    struct.pack_into("<H", bpb, 24, 63)
    struct.pack_into("<H", bpb, 26, 255)
    struct.pack_into("<I", bpb, 32, total_sectors)
    struct.pack_into("<I", bpb, 36, fat_sz)
    struct.pack_into("<I", bpb, 44, 2)  # root cluster = 2
    struct.pack_into("<H", bpb, 48, 1)  # fsinfo sector = 1
    struct.pack_into("<H", bpb, 50, 6)  # backup boot sector = 6
    bpb[64] = 0x80
    bpb[66] = 0x29
    struct.pack_into("<I", bpb, 67, 0x12345678)
    bpb[71:82] = b"PLYFS_STRES"
    bpb[82:90] = b"FAT32   "
    bpb[510:512] = b"\x55\xAA"

    fsi = bytearray(512)
    struct.pack_into("<I", fsi, 0, 0x41615252)
    struct.pack_into("<I", fsi, 484, 0x61417272)
    struct.pack_into("<I", fsi, 488, cluster_count - 1)
    struct.pack_into("<I", fsi, 492, 3)
    fsi[510:512] = b"\x55\xAA"

    fat0 = bytearray(512)
    struct.pack_into("<III", fat0, 0, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)

    with open(path, "wb") as f:
        f.truncate(total_bytes)
        f.seek(0)
        f.write(bpb)
        f.seek(512)
        f.write(fsi)
        f.seek(6 * 512)
        f.write(bpb)
        f.seek(reserved * 512)
        f.write(fat0)
        f.seek((reserved + fat_sz) * 512)
        f.write(fat0)


def create_dynamic_vhdx_with_fat32(vhdx_path: Path, size_mb: int = 34) -> None:
    """Create a valid MS-VHDX 1.0 Dynamic disk pre-populated with a formatted FAT32 volume."""
    raw_tmp = vhdx_path.with_suffix(".seed.fat32")
    create_fat32_raw(raw_tmp, size_mb=size_mb)
    try:
        virtual_size = size_mb * 1024 * 1024
        block_size = 1048576  # 1 MiB
        meta_off = 0x100000
        meta_len = 0x100000
        bat_off = 0x200000
        bat_len = 0x100000
        data_base = 0x300000

        # Copy non-zero 1 MiB blocks from raw FAT32 (only first 2 MiB are non-zero!)
        raw_bytes = raw_tmp.read_bytes()
        img = bytearray(data_base)
        img[0:8] = b"vhdxfile"

        def write_hdr(off: int, seq: int) -> None:
            h = bytearray(4096)
            h[0:4] = b"head"
            struct.pack_into("<Q", h, 8, seq)
            h[16] = 0x11
            h[32] = 0x22
            struct.pack_into("<H", h, 66, 1)
            crc = _crc32c(bytes(h), 4, 4)
            struct.pack_into("<I", h, 4, crc)
            img[off : off + 4096] = h

        write_hdr(0x10000, 1)
        write_hdr(0x20000, 2)

        bat_guid = bytes([0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
                          0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08])
        meta_guid = bytes([0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
                           0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E])

        def write_reg(off: int) -> None:
            r = bytearray(65536)
            r[0:4] = b"regi"
            struct.pack_into("<I", r, 8, 2)
            r[16:32] = bat_guid
            struct.pack_into("<QII", r, 32, bat_off, bat_len, 1)
            r[48:64] = meta_guid
            struct.pack_into("<QII", r, 64, meta_off, meta_len, 1)
            crc = _crc32c(bytes(r), 4, 4)
            struct.pack_into("<I", r, 4, crc)
            img[off : off + 65536] = r

        write_reg(0x30000)
        write_reg(0x40000)

        fp_guid = bytes([0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
                         0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B])
        vs_guid = bytes([0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
                         0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8])
        ls_guid = bytes([0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
                         0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F])

        img[meta_off : meta_off + 8] = b"metadata"
        struct.pack_into("<H", img, meta_off + 10, 3)
        img[meta_off + 32 : meta_off + 48] = fp_guid
        struct.pack_into("<II", img, meta_off + 48, 65536, 8)
        struct.pack_into("<II", img, meta_off + 65536, block_size, 0)
        img[meta_off + 64 : meta_off + 80] = vs_guid
        struct.pack_into("<II", img, meta_off + 80, 65544, 8)
        struct.pack_into("<Q", img, meta_off + 65544, virtual_size)
        img[meta_off + 96 : meta_off + 112] = ls_guid
        struct.pack_into("<II", img, meta_off + 112, 65552, 4)
        struct.pack_into("<I", img, meta_off + 65552, 512)

        # Populate non-zero 1 MiB blocks & BAT entries
        chunk_ratio = ((1 << 23) * 512) // block_size
        next_file_off = data_base
        for blk_idx in range(size_mb):
            chunk = raw_bytes[blk_idx * block_size : (blk_idx + 1) * block_size]
            if any(chunk):
                bat_idx = blk_idx + (blk_idx // chunk_ratio)
                entry = ((next_file_off // 1048576) << 20) | 6
                struct.pack_into("<Q", img, bat_off + bat_idx * 8, entry)
                img.extend(chunk)
                next_file_off += block_size

        vhdx_path.write_bytes(img)
    finally:
        raw_tmp.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Process mount helper
# ---------------------------------------------------------------------------

class LiveMount:
    def __init__(self, cmd: List[str], mnt: Path, ready_check: Callable[[], bool], label: str) -> None:
        self.cmd = cmd
        self.mnt = mnt
        self.ready_check = ready_check
        self.label = label
        self.proc: Optional[subprocess.Popen] = None
        self.stdout_text = ""
        self.stderr_text = ""

    def __enter__(self) -> "LiveMount":
        self.proc = subprocess.Popen(
            self.cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        deadline = time.monotonic() + 14.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self.stdout_text, self.stderr_text = self.proc.communicate(timeout=3)
                raise RuntimeError(
                    f"[{self.label}] mount exited early rc={self.proc.returncode}\n"
                    f"cmd={self.cmd}\nstdout={self.stdout_text}\nstderr={self.stderr_text}"
                )
            try:
                if self.ready_check():
                    return self
            except OSError:
                pass
            time.sleep(0.05)
        self._stop()
        raise TimeoutError(
            f"[{self.label}] timed out waiting for mount ready\n"
            f"cmd={self.cmd}\nstdout={self.stdout_text}\nstderr={self.stderr_text}"
        )

    def _stop(self) -> None:
        if not self.proc:
            return
        if self.proc.poll() is None:
            try:
                self.proc.send_signal(signal.CTRL_BREAK_EVENT)
                self.proc.wait(timeout=8)
            except Exception:
                pass
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=5)
        try:
            self.stdout_text, self.stderr_text = self.proc.communicate(timeout=3)
        except Exception:
            pass

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop()


# ---------------------------------------------------------------------------
# Reusable real-world workloads
# ---------------------------------------------------------------------------

def workload_basic_unicode_and_atomic_replace(mnt: Path) -> None:
    """Unicode/CJK names, spaces, depth-4 nesting, random seek write, truncate, atomic os.replace, unlink/rmdir."""
    d = mnt / "中文目录" / "sub space" / "deep"
    d.mkdir(parents=True, exist_ok=True)
    f1 = d / "测试_αβγ.txt"
    f1.write_text("初始内容-1234567890", encoding="utf-8")
    assert f1.read_text(encoding="utf-8") == "初始内容-1234567890"

    # Random-offset overwrite + truncate
    binf = mnt / "random.bin"
    with open(binf, "wb") as fh:
        fh.write(b"\x00" * 8192)
    with open(binf, "r+b") as fh:
        fh.seek(4096)
        fh.write(b"MID_PATCH")
        fh.seek(0)
        fh.write(b"HEAD")
        fh.truncate(4105)
    got = binf.read_bytes()
    assert len(got) == 4105 and got[:4] == b"HEAD" and got[4096:4105] == b"MID_PATCH"

    # Atomic replace (classic editor / git pattern)
    target = mnt / "config.json"
    target.write_text('{"v":1}', encoding="utf-8")
    tmp = mnt / "config.json.tmp"
    tmp.write_text('{"v":2,"ok":true}', encoding="utf-8")
    os.replace(tmp, target)
    assert target.read_text(encoding="utf-8") == '{"v":2,"ok":true}'
    assert not tmp.exists()

    # Zero-byte file + unlink + rmdir
    z = mnt / "empty.zero"
    z.write_bytes(b"")
    assert z.stat().st_size == 0
    z.unlink()
    assert not z.exists()
    tdir = mnt / "temp_rm"
    tdir.mkdir()
    tdir.rmdir()
    assert not tdir.exists()


def workload_real_sqlite(mnt: Path) -> str:
    """Run real SQLite3 transactions + integrity check on the mounted filesystem."""
    db_path = mnt / "app.sqlite3"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, k TEXT, v BLOB);")
        for batch in range(5):
            with conn:
                conn.executemany(
                    "INSERT INTO items(k, v) VALUES(?, ?)",
                    [(f"key-{batch}-{i}", os.urandom(256)) for i in range(40)],
                )
        with conn:
            conn.execute("UPDATE items SET k = k || '-upd' WHERE id % 5 = 0;")
            conn.execute("DELETE FROM items WHERE id % 7 = 0;")
        chk = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        cnt = conn.execute("SELECT COUNT(*) FROM items;").fetchone()[0]
        assert chk == "ok", f"SQLite integrity_check failed: {chk}"
        assert cnt > 150, f"Unexpected row count: {cnt}"
        return f"sqlite rows={cnt} integrity=ok"
    finally:
        conn.close()


def workload_real_git(mnt: Path) -> str:
    """Run real `git init`, `git add`, `git commit`, modify + `git diff`, `git log` inside mount."""
    repo = mnt / "git_proj"
    repo.mkdir(exist_ok=True)
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "PlyFS Test",
        "GIT_AUTHOR_EMAIL": "test@plyfs.local",
        "GIT_COMMITTER_NAME": "PlyFS Test",
        "GIT_COMMITTER_EMAIL": "test@plyfs.local",
    })
    def run_git(*args: str) -> str:
        r = subprocess.run(
            ["git", *args], cwd=str(repo), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
        )
        if r.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed rc={r.returncode}\nout={r.stdout}\nerr={r.stderr}")
        return r.stdout

    run_git("init", "-q")
    (repo / "README.md").write_text("# PlyFS Live Mount Git Test\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    run_git("add", ".")
    run_git("commit", "-q", "-m", "initial commit")
    (repo / "src" / "main.c").write_text("int main(void) { return 42; }\n", encoding="utf-8")
    diff = run_git("diff")
    assert "return 42;" in diff
    run_git("commit", "-q", "-am", "second commit")
    log = run_git("log", "--oneline")
    assert len(log.strip().splitlines()) == 2
    return "git 2 commits + diff ok"


def workload_concurrent_io(mnt: Path, threads: int = 4, files_per_thread: int = 10) -> str:
    """Multi-threaded concurrent create/write/read/SHA-256 verify/unlink stress."""
    base = mnt / "mt_stress"
    base.mkdir(exist_ok=True)
    t0 = time.perf_counter()

    def worker(tid: int) -> int:
        ops = 0
        for i in range(files_per_thread):
            p = base / f"t{tid}_f{i}.bin"
            payload = bytes(((tid * 31 + i * 17 + j) & 0xFF) for j in range(4096))
            p.write_bytes(payload)
            got = p.read_bytes()
            assert got == payload, f"data mismatch in {p}"
            ops += 2
            if i % 2 == 1:
                p.unlink()
                ops += 1
        return ops

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futs = [ex.submit(worker, t) for t in range(threads)]
        total_ops = sum(f.result() for f in futs)

    dt = time.perf_counter() - t0
    return f"{threads}T {total_ops} ops in {dt:.2f}s ({total_ops / dt:.0f} ops/s)"


def workload_throughput(mnt: Path, size_mb: int = 4, name: str = "stream.bin") -> str:
    """Sequential write + read + SHA-256 verification throughput benchmark."""
    p = mnt / name
    # Mix compressible & pseudo-random blocks
    block = os.urandom(65536)
    data = block * (size_mb * 16)
    expected_sha = hashlib.sha256(data).hexdigest()

    t0 = time.perf_counter()
    p.write_bytes(data)
    tw = time.perf_counter() - t0

    t1 = time.perf_counter()
    got = p.read_bytes()
    tr = time.perf_counter() - t1

    assert hashlib.sha256(got).hexdigest() == expected_sha, f"SHA-256 mismatch on {p}"
    w_mbs = size_mb / max(tw, 1e-6)
    r_mbs = size_mb / max(tr, 1e-6)
    return f"{size_mb}MiB W={w_mbs:.1f}MB/s R={r_mbs:.1f}MB/s sha=ok"


# ---------------------------------------------------------------------------
# Test registry & runner
# ---------------------------------------------------------------------------

@dataclass
class CaseResult:
    group: str
    name: str
    passed: bool
    elapsed: float
    detail: str


results: List[CaseResult] = []


def run_case(group: str, name: str, fn: Callable[[], str]) -> None:
    t0 = time.perf_counter()
    try:
        detail = fn()
        dt = time.perf_counter() - t0
        results.append(CaseResult(group, name, True, dt, detail))
        print(f"[PASS] [{group}] {name} ({dt:.2f}s) -> {detail}", flush=True)
    except Exception as exc:
        dt = time.perf_counter() - t0
        results.append(CaseResult(group, name, False, dt, f"{type(exc).__name__}: {exc}"))
        print(f"[FAIL] [{group}] {name} ({dt:.2f}s) -> {type(exc).__name__}: {exc}", flush=True)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="plyfs_stress_") as td:
        root = Path(td)

        # ===================================================================
        # GROUP 1: Frontend x Writable Backend Matrix (WinFsp & Dokan)
        # ===================================================================
        for fe in ("winfsp", "dokan"):
            # 1A. Pure-MIT Writable ZIP (basic + unicode + atomic replace + sqlite + git + reopen testzip!)
            def case_zip_rw(fe: str = fe) -> str:
                zp = root / f"rw_{fe}.zip"
                mnt = root / f"mnt_zip_rw_{fe}"
                with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("seed.txt", "seed-untouched-" + "X" * 1024)
                with LiveMount(
                    [str(PLYFS_EXE), "mount", "--direct", "--rw", "--frontend", fe, str(zp), str(mnt)],
                    mnt, lambda: (mnt / "seed.txt").is_file(), f"zip_rw[{fe}]"
                ):
                    workload_basic_unicode_and_atomic_replace(mnt)
                    s_info = workload_real_sqlite(mnt)
                    g_info = workload_real_git(mnt)
                    t_info = workload_throughput(mnt, size_mb=2, name="big2m.bin")
                with zipfile.ZipFile(zp, "r") as zf:
                    bad = zf.testzip()
                    assert bad is None, f"CRC32 corruption on {bad}"
                    assert zf.read("seed.txt") == ("seed-untouched-" + "X" * 1024).encode()
                    assert "config.json" in zf.namelist()
                    n_entries = len(zf.namelist())
                return f"entries={n_entries} testzip=OK | {s_info} | {g_info} | {t_info}"

            run_case("M1-RW", f"zip_rw[{fe}] (Unicode+SQLite+Git+2MiB)", case_zip_rw)

            # 1B. Empty 0-entry ZIP RW -> populate -> testzip
            def case_empty_zip_rw(fe: str = fe) -> str:
                zp = root / f"empty_{fe}.zip"
                mnt = root / f"mnt_ezip_{fe}"
                with zipfile.ZipFile(zp, "w") as zf:
                    pass
                with LiveMount(
                    [str(PLYFS_EXE), "mount", "--direct", "--rw", "--frontend", fe, str(zp), str(mnt)],
                    mnt, lambda: mnt.exists() and os.path.isdir(mnt), f"empty_zip[{fe}]"
                ):
                    time.sleep(0.15)
                    (mnt / "first.txt").write_text("born-from-empty-zip", encoding="utf-8")
                    (mnt / "dir1").mkdir()
                    (mnt / "dir1" / "second.txt").write_text("ok", encoding="utf-8")
                with zipfile.ZipFile(zp, "r") as zf:
                    assert zf.testzip() is None
                    assert zf.read("first.txt") == b"born-from-empty-zip"
                    assert zf.read("dir1/second.txt") == b"ok"
                return "0-entry ZIP populated & verified"

            run_case("M1-RW", f"empty_zip_rw[{fe}]", case_empty_zip_rw)

            # 1C. FAT32 inside Dynamic VHDX 1.0 RW (real mount + 4MiB cross-block + persist check)
            def case_fat32_vhdx(fe: str = fe) -> str:
                vp = root / f"fat32_{fe}.vhdx"
                mnt = root / f"mnt_vhdx_{fe}"
                create_dynamic_vhdx_with_fat32(vp, size_mb=34)
                with LiveMount(
                    [str(PLYFS_EXE), "mount", "--direct", "--rw", "--frontend", fe, str(vp), str(mnt)],
                    mnt, lambda: mnt.exists() and os.path.isdir(mnt), f"fat32_vhdx[{fe}]"
                ):
                    time.sleep(0.15)
                    (mnt / "docs").mkdir()
                    (mnt / "docs" / "hello.txt").write_text("FAT32-inside-VHDX-live!", encoding="utf-8")
                    t_info = workload_throughput(mnt, size_mb=4, name="vhdx4m.bin")
                    expected_sha = hashlib.sha256((mnt / "vhdx4m.bin").read_bytes()).hexdigest()
                # Reopen RO via plyfs mount and verify persistence across unmount!
                mnt_ro = root / f"mnt_vhdx_ro_{fe}"
                with LiveMount(
                    [str(PLYFS_EXE), "mount", "--direct", "--frontend", fe, str(vp), str(mnt_ro)],
                    mnt_ro, lambda: (mnt_ro / "docs" / "hello.txt").is_file(), f"fat32_vhdx_ro[{fe}]"
                ):
                    assert (mnt_ro / "docs" / "hello.txt").read_text(encoding="utf-8") == "FAT32-inside-VHDX-live!"
                    got_sha = hashlib.sha256((mnt_ro / "vhdx4m.bin").read_bytes()).hexdigest()
                    assert got_sha == expected_sha
                return f"VHDX persisted across remount | {t_info}"

            run_case("M1-RW", f"fat32_in_vhdx_rw[{fe}] (4MiB+remount)", case_fat32_vhdx)

            # 1D. Drop-in High-level FUSE3 `passthrough_fuse3` (Unicode+SQLite+Git+8MiB)
            def case_passthrough(fe: str = fe) -> str:
                src = root / f"pt_src_{fe}"
                src.mkdir()
                mnt = root / f"mnt_pt_{fe}"
                ready = root / f"pt_{fe}.ready"
                (src / "seed.txt").write_text("pt-seed", encoding="utf-8")
                with LiveMount(
                    [str(BUILD_DIR / "passthrough_fuse3.exe"), f"--root={src}", "-f",
                     "-o", f"frontend={fe},ready_file={ready}", str(mnt)],
                    mnt, lambda: ready.is_file(), f"passthrough_fuse3[{fe}]"
                ):
                    workload_basic_unicode_and_atomic_replace(mnt)
                    s_info = workload_real_sqlite(mnt)
                    g_info = workload_real_git(mnt)
                    t_info = workload_throughput(mnt, size_mb=8, name="pt8m.bin")
                assert (src / "config.json").read_text(encoding="utf-8") == '{"v":2,"ok":true}'
                return f"{s_info} | {g_info} | {t_info}"

            run_case("M1-FUSE", f"passthrough_fuse3[{fe}] (SQLite+Git+8MiB)", case_passthrough)

            # 1E. Drop-in Low-level FUSE3 `memfs_ll_fuse3` (MT concurrent I/O + Unicode + throughput)
            def case_ll_mt(fe: str = fe) -> str:
                mnt = root / f"mnt_ll_{fe}"
                ready = root / f"ll_{fe}.ready"
                with LiveMount(
                    [str(BUILD_DIR / "memfs_ll_fuse3.exe"), "-f",
                     "-o", f"frontend={fe},ready_file={ready}", str(mnt)],
                    mnt, lambda: ready.is_file(), f"memfs_ll_fuse3[{fe}]"
                ):
                    workload_basic_unicode_and_atomic_replace(mnt)
                    mt_info = workload_concurrent_io(mnt, threads=6, files_per_thread=12)
                    t_info = workload_throughput(mnt, size_mb=2, name="ll2m.bin")
                return f"{mt_info} | {t_info}"

            run_case("M1-FUSE", f"memfs_ll_fuse3[{fe}] (6T MT + 2MiB)", case_ll_mt)

            # 1F. `plyfs.exe mount --rw fusewire://` CLI (4MiB + concurrent I/O)
            def case_fusewire_cli(fe: str = fe) -> str:
                daemon = _PurePythonLinuxFuseDaemon({"hello.txt": b"wire-stress"}).start()
                mnt = root / f"mnt_fw_{fe}"
                try:
                    with LiveMount(
                        [str(PLYFS_EXE), "mount", "--rw", "--frontend", fe,
                         f"fusewire://127.0.0.1:{daemon.port}", str(mnt)],
                        mnt, lambda: (mnt / "hello.txt").is_file(), f"fusewire_cli[{fe}]"
                    ):
                        mt_info = workload_concurrent_io(mnt, threads=4, files_per_thread=10)
                        t_info = workload_throughput(mnt, size_mb=4, name="fw4m.bin")
                    assert daemon.read_backing_file("fw4m.bin") is not None
                    return f"{mt_info} | {t_info}"
                finally:
                    daemon.stop()

            run_case("M1-WIRE", f"plyfs_cli_fusewire[{fe}] (4T + 4MiB)", case_fusewire_cli)

        # ===================================================================
        # GROUP 2: Concurrency Stress on Writable ZIP (WinFsp)
        # ===================================================================
        def case_zip_mt_stress() -> str:
            zp = root / "mt_stress.zip"
            mnt = root / "mnt_zip_mt"
            with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("keep.txt", "keep-under-load")
            with LiveMount(
                [str(PLYFS_EXE), "mount", "--direct", "--rw", "--frontend", "winfsp", str(zp), str(mnt)],
                mnt, lambda: (mnt / "keep.txt").is_file(), "zip_mt_stress"
            ):
                mt_info = workload_concurrent_io(mnt, threads=4, files_per_thread=10)
            with zipfile.ZipFile(zp, "r") as zf:
                assert zf.testzip() is None
                assert zf.read("keep.txt") == b"keep-under-load"
                cnt = len(zf.namelist())
            return f"{mt_info} | committed_entries={cnt} testzip=OK"

        run_case("M2-STRESS", "zip_rw_concurrent_4T[winfsp]", case_zip_mt_stress)

        # ===================================================================
        # GROUP 3: RO vs COW vs RW Guardrails & Combination Matrix
        # ===================================================================
        def case_zip_ro_cow_isolation() -> str:
            zp = root / "iso_test.zip"
            with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("a.txt", "immutable-zip-data")
            orig_sha = hashlib.sha256(zp.read_bytes()).hexdigest()

            # 3A: RO mount rejects writes & preserves ZIP byte-for-byte
            mnt_ro = root / "mnt_zip_ro"
            with LiveMount(
                [str(PLYFS_EXE), "mount", "--direct", "--frontend", "winfsp", str(zp), str(mnt_ro)],
                mnt_ro, lambda: (mnt_ro / "a.txt").is_file(), "zip_ro"
            ):
                assert (mnt_ro / "a.txt").read_text() == "immutable-zip-data"
                try:
                    (mnt_ro / "forbidden.txt").write_text("no")
                    raise AssertionError("RO mount unexpectedly allowed write!")
                except OSError:
                    pass
            assert hashlib.sha256(zp.read_bytes()).hexdigest() == orig_sha

            # 3B: COW mount writes into --cow dir while keeping ZIP byte-for-byte untouched
            mnt_cow = root / "mnt_zip_cow"
            cow_dir = root / "cow_zip"
            with LiveMount(
                [str(PLYFS_EXE), "mount", "--direct", "--frontend", "winfsp",
                 "--cow", str(cow_dir), str(zp), str(mnt_cow)],
                mnt_cow, lambda: (mnt_cow / "a.txt").is_file(), "zip_cow"
            ):
                (mnt_cow / "a.txt").write_text("shadowed-in-cow")
                (mnt_cow / "extra.txt").write_text("cow-only")
                assert (mnt_cow / "a.txt").read_text() == "shadowed-in-cow"
            assert hashlib.sha256(zp.read_bytes()).hexdigest() == orig_sha
            assert (cow_dir / "extra.txt").read_text() == "cow-only"
            return "RO blocked write + COW isolated upper + ZIP SHA-256 unchanged"

        run_case("M3-MATRIX", "zip RO vs COW isolation [winfsp]", case_zip_ro_cow_isolation)

        def case_qcow2_rw_reject_and_cow_ok() -> str:
            qcow2 = REPO_ROOT / "assets" / "demo-qcow2-iso.qcow2"
            mnt_fail = root / "mnt_qcow2_rw_fail"
            r = subprocess.run(
                [str(PLYFS_EXE), "mount", "--direct", "--rw", "--frontend", "winfsp", str(qcow2), str(mnt_fail)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15,
            )
            assert r.returncode != 0 and "read-only" in (r.stderr + r.stdout).lower(), (
                f"Expected RO-container rejection, got rc={r.returncode} out={r.stdout} err={r.stderr}"
            )
            mnt_cow = root / "mnt_qcow2_cow"
            cow_dir = root / "cow_qcow2"
            with LiveMount(
                [str(PLYFS_EXE), "mount", "--direct", "--frontend", "winfsp",
                 "--cow", str(cow_dir), str(qcow2), str(mnt_cow)],
                mnt_cow, lambda: mnt_cow.exists() and any(mnt_cow.iterdir()), "qcow2_cow"
            ):
                lower_items = [p.name for p in mnt_cow.iterdir()]
                (mnt_cow / "cow_note.txt").write_text("qcow2-cow-works")
                assert (mnt_cow / "cow_note.txt").read_text() == "qcow2-cow-works"
            assert (cow_dir / "cow_note.txt").read_text() == "qcow2-cow-works"
            return f"qcow2 --rw rejected fast | --cow ok (lower={lower_items[:3]})"

        run_case("M3-MATRIX", "qcow2 --rw guard vs --cow [winfsp]", case_qcow2_rw_reject_and_cow_ok)

        def case_fuse2_and_projfs_ro() -> str:
            # Verify FUSE 2.6 (`hello_fuse2` + `read_buf`) on WinFsp, Dokan, AND driverless ProjFS!
            ok_fes = []
            for fe in ("winfsp", "dokan", "projfs"):
                mnt = root / f"mnt_fuse2_{fe}"
                ready = root / f"fuse2_{fe}.ready"
                with LiveMount(
                    [str(BUILD_DIR / "hello_fuse2.exe"), "-f",
                     "-o", f"frontend={fe},ready_file={ready}", str(mnt)],
                    mnt, lambda: ready.is_file(), f"hello_fuse2[{fe}]"
                ):
                    txt = (mnt / "hello_v2.txt").read_text(encoding="utf-8")
                    assert "FUSE 2.6" in txt
                ok_fes.append(fe)
            return f"hello_fuse2 mounted & read across {ok_fes}"

        run_case("M3-MATRIX", "hello_fuse2 across [winfsp, dokan, projfs]", case_fuse2_and_projfs_ro)

    # Summary
    passed = sum(1 for r in results if r.passed)
    failed = sum(1 for r in results if not r.passed)
    print("\n================ STRESS & MATRIX SUMMARY ================")
    print(f"Total: {len(results)} | Passed: {passed} | Failed: {failed}")
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        print(f"  [{tag}] {r.group:10s} | {r.name:48s} | {r.elapsed:5.2f}s | {r.detail}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
