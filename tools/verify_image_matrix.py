#!/usr/bin/env python3
"""
Automated multi-format image regression & benchmark suite for plyfs (Windows).

Workflow:
  1. Generate a deterministic synthetic fixture tree (~2.1 MiB, multi-level dirs,
     empty file, 50 small files, 1.5 MiB binary chunked file, 512 KiB structured
     compressible file, and Unicode/space paths) with ground-truth SHA-256 manifest.
  2. Pack the fixture tree into multiple formats via `tools/mkfs-tool.py pack`.
  3. For each (format, frontend) pair:
     - `inspect`: Verify `plyfs inspect --json` detects the filesystem cleanly.
     - `ro`:      Real foreground mount via `plyfs mount -d -f <fe>`, verifying:
                    * full directory/file/size tree parity
                    * full-file SHA-256 integrity across all files
                    * 16 random & cross-256KiB-chunk boundary slice reads
                    * read-only write rejection
                    * cold full-hash time, warm `stat` ops/s, warm 64 KiB read MiB/s
     - `cow`:     Real writable overlay mount via `dwarfs-union -u <upper> -l <img> -m <mnt> -f <fe>`, verifying:
                    * new file creation & listing
                    * lower file overwrite (copy-up) & base image immutability
                    * lower file delete (whiteout `.wh` hides file & marker itself)
                    * lower directory delete + recreate (`.wh` -> `.opaque` blocks old children)
                    * cross-directory rename of lower file (exact SHA-256 preserved)
                    * clean unmount & base image SHA-256 unchanged
  4. Print a structured summary matrix (or JSON with `--json`) and exit non-zero on failure.
"""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
MKFS_TOOL = REPO_ROOT / "tools" / "mkfs-tool.py"

DEFAULT_FORMATS_FAST = [
    "dwarfs",
    "squashfs-lz4",
    "erofs",
    "wim-xpress",
    "ext4",
    "iso",
    "zip",
]
DEFAULT_FORMATS_ALL = [
    "dwarfs",
    "squashfs-lz4",
    "squashfs-zstd",
    "erofs-lz4",
    "erofs-lz4hc",
    "erofs-raw",
    "wim-xpress",
    "wim-lzx",
    "iso",
    "ext4",
    "ext2",
    "7z",
    "zip",
]

SENTINEL_REL = "empty.dat"
BIG_FILE_REL = "chunked_1m.bin"
COMP_FILE_REL = "compressible_512k.bin"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, buf_size: int = 65536) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(buf_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def find_exe(explicit: str | None, candidates_names: tuple[str, ...]) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    for name in candidates_names:
        candidates.append(REPO_ROOT / "build" / name)
        hit = shutil.which(name)
        if hit:
            candidates.append(Path(hit))
    for c in candidates:
        if c.is_file():
            return c.resolve()
    return None


def win_env_with_exe(exe_path: Path | None) -> dict[str, str]:
    env = dict(os.environ)
    prefix: list[str] = []
    suffix: list[str] = []
    if exe_path:
        prefix.append(str(exe_path.parent))
    for d in (
        r"C:\DevTools\Tools\msys64\mingw64\bin",
        r"C:\msys64\mingw64\bin",
    ):
        if os.path.isdir(d):
            suffix.append(d)
    cur = env.get("PATH", "")
    parts = prefix + ([cur] if cur else []) + suffix
    env["PATH"] = os.pathsep.join(parts)
    return env


def run_capture(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float | None = 120.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def detect_available_frontends(plyfs_exe: Path, env: dict[str, str]) -> list[str]:
    proc = run_capture([str(plyfs_exe), "doctor", "--json"], env=env, timeout=20.0)
    if proc.returncode != 0:
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    out: list[str] = []
    if data.get("dokany_ready"):
        out.append("dokan")
    if data.get("winfsp_present"):
        out.append("winfsp")
    return out


@dataclass
class FixtureManifest:
    root: Path
    dirs: set[str] = field(default_factory=set)
    files: dict[str, tuple[int, str]] = field(default_factory=dict)  # rel -> (size, sha256)
    big_bytes: bytes = b""
    slices: list[tuple[int, int, str]] = field(default_factory=list)  # (offset, length, sha256)


def generate_fixture(root: Path, *, include_unicode: bool = True) -> FixtureManifest:
    root.mkdir(parents=True, exist_ok=True)
    m = FixtureManifest(root=root)

    def put_file(rel: str, data: bytes) -> None:
        p = root / Path(rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        norm_rel = rel.replace("\\", "/")
        m.files[norm_rel] = (len(data), sha256_bytes(data))
        parent = Path(norm_rel).parent
        while str(parent) not in ("", "."):
            m.dirs.add(parent.as_posix())
            parent = parent.parent

    # 1. Empty sentinel file
    put_file(SENTINEL_REL, b"")

    # 2. 50 small files across root and nested directories
    for i in range(50):
        body = (f"plyfs-matrix-small-{i:03d}\n" * (4 + (i % 40))).encode("utf-8")
        if i < 20:
            put_file(f"small_{i:03d}.txt", body)
        elif i < 35:
            put_file(f"dir_a/item_{i:03d}.txt", body)
        else:
            put_file(f"dir_a/sub_1/sub_2/leaf_{i:03d}.txt", body)

    # 3. 1.5 MiB deterministic binary file (exercises >256 KiB chunked LRU cache & cross-chunk slices)
    big_size = 1536 * 1024
    # Fast deterministic PRNG stream (xorshift32 per 4B word)
    state = 0x12345678
    words = bytearray(big_size)
    mv = memoryview(words)
    # Build 64 KiB unique blocks quickly using hashlib.blake2b
    for blk_idx in range(big_size // 65536):
        seed = f"plyfs-big-block-{blk_idx:04d}".encode("ascii")
        chunk = bytearray()
        counter = 0
        while len(chunk) < 65536:
            chunk.extend(hashlib.blake2b(seed + counter.to_bytes(4, "little"), digest_size=64).digest())
            counter += 1
        start = blk_idx * 65536
        mv[start : start + 65536] = chunk[:65536]
    del mv
    big_bytes = bytes(words)
    put_file(BIG_FILE_REL, big_bytes)
    m.big_bytes = big_bytes

    # 16 deterministic random + cross-256KiB-boundary slices
    slice_specs = [
        (0, 512),
        (13, 4096),
        (262144 - 512, 1024),        # crosses 256 KiB chunk 0 -> 1
        (262144 + 7, 8192),
        (524288 - 100, 500),         # crosses 512 KiB chunk 1 -> 2
        (524288 + 4096, 65536),
        (786432 - 4096, 12288),      # crosses 768 KiB chunk 2 -> 3
        (1048576 - 17, 64),          # crosses 1 MiB boundary
        (1048576 + 12345, 32768),
        (1310720 - 2048, 8192),      # crosses 1.25 MiB boundary
        (big_size - 4096, 4096),     # exact tail 4 KiB
        (big_size - 123, 123),       # exact unaligned tail
        (65535, 3),                  # crosses 64 KiB boundary
        (300000, 131072),            # multi-block unaligned read
        (900000, 1),                 # single-byte mid-file read
        (big_size - 1, 1),           # last byte
    ]
    for off, length in slice_specs:
        m.slices.append((off, length, sha256_bytes(big_bytes[off : off + length])))

    # 4. 512 KiB structured compressible file (exercises solid/LZ4/Zstd/XPRESS compression)
    pattern = b"PLYFS_STRUCTURED_RECORD_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ__\n"
    comp_bytes = (pattern * ((512 * 1024) // len(pattern) + 1))[: 512 * 1024]
    put_file(COMP_FILE_REL, comp_bytes)

    # 5. Subdirectory targeted by COW delete + recreate (.wh -> .opaque) test
    put_file("dir_a/sub_1/cow_victim_a.txt", b"lower-child-a-must-not-resurrect\n")
    put_file("dir_a/sub_1/cow_victim_b.txt", b"lower-child-b-must-not-resurrect\n")

    # 6. Empty directory (catches empty-subdir enumeration bugs such as missing "."/"..")
    (root / "empty_dir").mkdir(parents=True, exist_ok=True)
    m.dirs.add("empty_dir")

    # 7. Unicode & space filename
    if include_unicode:
        put_file("中文目录/测试文件 01.txt", "你好 plyfs 多格式镜像回归!\n".encode("utf-8"))

    return m


def rmtree_retry(path: Path, attempts: int = 20, delay_s: float = 0.15) -> None:
    if not path.exists():
        return
    last_err: Exception | None = None
    for _ in range(attempts):
        try:
            shutil.rmtree(path)
            return
        except OSError as exc:
            last_err = exc
            time.sleep(delay_s)
    if path.exists() and last_err is not None:
        raise last_err


class MountedView:
    """Context manager for a foreground Windows plyfs/dwarfs-union mount."""

    def __init__(
        self,
        cmd: list[str],
        mount_dir: Path,
        sentinel_rel: str,
        *,
        env: dict[str, str],
        timeout_s: float = 15.0,
    ) -> None:
        self.cmd = cmd
        self.mount_dir = mount_dir
        self.sentinel_rel = sentinel_rel
        self.env = env
        self.timeout_s = timeout_s
        self.proc: subprocess.Popen[str] | None = None
        self._stderr_path: Path | None = None
        self._stderr_fh: Any = None

    def _read_stderr(self) -> str:
        if self._stderr_fh:
            try:
                self._stderr_fh.flush()
            except OSError:
                pass
        if self._stderr_path and self._stderr_path.is_file():
            try:
                return self._stderr_path.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return ""
        return ""

    def __enter__(self) -> Path:
        self.mount_dir.mkdir(parents=True, exist_ok=True)
        self._stderr_path = self.mount_dir.parent / f".{self.mount_dir.name}.stderr.log"
        self._stderr_fh = self._stderr_path.open("w+", encoding="utf-8", errors="replace")
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        self.proc = subprocess.Popen(
            self.cmd,
            env=self.env,
            stdout=subprocess.DEVNULL,
            stderr=self._stderr_fh,
            creationflags=creationflags,
        )
        sentinel = self.mount_dir / Path(self.sentinel_rel)
        deadline = time.perf_counter() + self.timeout_s
        while time.perf_counter() < deadline:
            rc = self.proc.poll()
            if rc is not None:
                err_txt = self._read_stderr()
                raise RuntimeError(
                    f"Mount process exited early (rc={rc}) for cmd={self.cmd}: {err_txt}"
                )
            try:
                if sentinel.is_file():
                    return self.mount_dir
            except OSError:
                pass
            time.sleep(0.05)

        self.__exit__(None, None, None)
        raise TimeoutError(
            f"Timed out ({self.timeout_s:.1f}s) waiting for mount ready at {self.mount_dir}: {self._read_stderr()}"
        )

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.proc is not None and self.proc.poll() is None:
            # Send CTRL_BREAK_EVENT to the child's process group for graceful unmount.
            prev_handler = None
            has_sigbreak = hasattr(signal, "SIGBREAK")
            if has_sigbreak:
                prev_handler = signal.getsignal(signal.SIGBREAK)
                signal.signal(signal.SIGBREAK, signal.SIG_IGN)
            try:
                if os.name == "nt":
                    ctypes.windll.kernel32.GenerateConsoleCtrlEvent(1, self.proc.pid)
                else:
                    # On Linux FUSE3, try fusermount3 -u first so kernel releases mount cleanly
                    for umount_cmd in (
                        ["fusermount3", "-u", str(self.mount_dir)],
                        ["fusermount", "-u", str(self.mount_dir)],
                    ):
                        if shutil.which(umount_cmd[0]):
                            subprocess.run(umount_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5.0)
                            break
                    if self.proc.poll() is None:
                        self.proc.send_signal(signal.SIGINT)
                try:
                    self.proc.wait(timeout=8.0)
                except subprocess.TimeoutExpired:
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=3.0)
            finally:
                if has_sigbreak and prev_handler is not None:
                    signal.signal(signal.SIGBREAK, prev_handler)
        if self._stderr_fh is not None:
            try:
                self._stderr_fh.close()
            except OSError:
                pass
            self._stderr_fh = None
        # Give Windows filter/VFS stack a brief moment to release mount directory handle.
        time.sleep(0.15)


def verify_ro_mount(
    mnt: Path,
    manifest: FixtureManifest,
    *,
    fmt: str = "",
    check_ro_reject: bool = True,
) -> dict[str, Any]:
    # 1. Cold full tree walk + size + SHA-256 verification (fail loudly on any unreadable dir!)
    t_cold0 = time.perf_counter()
    seen_dirs: set[str] = set()
    seen_files: dict[str, tuple[int, str]] = {}

    def _on_walk_err(err: OSError) -> None:
        raise AssertionError(f"os.walk failed inside RO mount: {err}") from err

    for dirpath, dirnames, filenames in os.walk(mnt, onerror=_on_walk_err):
        rel_dir = Path(dirpath).relative_to(mnt)
        if str(rel_dir) not in ("", "."):
            seen_dirs.add(rel_dir.as_posix())
        for fn in filenames:
            p = Path(dirpath) / fn
            rel_file = p.relative_to(mnt).as_posix()
            st = p.stat()
            seen_files[rel_file] = (st.st_size, sha256_file(p))
    cold_ms = (time.perf_counter() - t_cold0) * 1000.0

    # mke2fs automatically creates an empty root `lost+found` directory on ext2/ext4 images.
    expected_dirs = set(manifest.dirs)
    if fmt in ("ext2", "ext4", "vhdx-ext4", "qcow2-ext4") and "lost+found" in seen_dirs:
        expected_dirs.add("lost+found")

    # FAT32 8.3 names from mcopy are uppercase and case-insensitive by spec
    if fmt == "fat32":
        exp_dirs_cmp = {d.lower() for d in expected_dirs}
        seen_dirs_cmp = {d.lower() for d in seen_dirs}
        exp_files_cmp = {k.lower(): v for k, v in manifest.files.items()}
        seen_files_cmp = {k.lower(): v for k, v in seen_files.items()}
    else:
        exp_dirs_cmp = expected_dirs
        seen_dirs_cmp = seen_dirs
        exp_files_cmp = manifest.files
        seen_files_cmp = seen_files

    # Check exact directory & file parity
    missing_dirs = sorted(exp_dirs_cmp - seen_dirs_cmp)
    extra_dirs = sorted(seen_dirs_cmp - exp_dirs_cmp)
    missing_files = sorted(set(exp_files_cmp) - set(seen_files_cmp))
    extra_files = sorted(set(seen_files_cmp) - set(exp_files_cmp))
    mismatched_files: list[str] = []
    for rel, expected in exp_files_cmp.items():
        got = seen_files_cmp.get(rel)
        if got != expected:
            mismatched_files.append(f"{rel}: expected={expected} got={got}")
    if missing_dirs or extra_dirs or missing_files or extra_files or mismatched_files:
        raise AssertionError(
            f"RO tree/hash mismatch: missing_dirs={missing_dirs[:3]} extra_dirs={extra_dirs[:3]} "
            f"missing_files={missing_files[:3]} extra_files={extra_files[:3]} "
            f"mismatched={mismatched_files[:3]}"
        )

    # 2. Random & cross-256KiB-chunk boundary slice verification on big file
    big_path = mnt / Path(BIG_FILE_REL)
    with big_path.open("rb") as f:
        for off, length, expected_sha in manifest.slices:
            f.seek(off)
            got_bytes = f.read(length)
            if len(got_bytes) != length or sha256_bytes(got_bytes) != expected_sha:
                raise AssertionError(
                    f"Slice mismatch at off={off} len={length}: got_len={len(got_bytes)}"
                )

    # 3. Read-only enforcement: creating a new file must fail (only on RO mounts)
    if check_ro_reject:
        ro_probe = mnt / "__plyfs_ro_write_should_fail__.tmp"
        write_rejected = False
        try:
            ro_probe.write_bytes(b"nope")
        except OSError:
            write_rejected = True
        if not write_rejected:
            raise AssertionError("RO mount unexpectedly allowed creating a file")

    # 4. Warm metadata `stat` benchmark (10 passes over all fixture files)
    stat_targets = [mnt / Path(rel) for rel in sorted(manifest.files)]
    stat_passes = 10
    t_stat0 = time.perf_counter()
    for _ in range(stat_passes):
        for p in stat_targets:
            _ = p.stat().st_size
    stat_elapsed = max(time.perf_counter() - t_stat0, 1e-6)
    warm_stat_ops_s = (len(stat_targets) * stat_passes) / stat_elapsed

    # 5. Warm sequential 64 KiB read throughput benchmark (8 passes over 1.5 MiB file = 12 MiB)
    read_passes = 8
    total_read_bytes = 0
    t_read0 = time.perf_counter()
    for _ in range(read_passes):
        with big_path.open("rb") as f:
            while True:
                buf = f.read(65536)
                if not buf:
                    break
                total_read_bytes += len(buf)
    read_elapsed = max(time.perf_counter() - t_read0, 1e-6)
    warm_read_mibs = (total_read_bytes / (1024.0 * 1024.0)) / read_elapsed

    return {
        "files_verified": len(seen_files),
        "slices_verified": len(manifest.slices),
        "cold_tree_hash_ms": round(cold_ms, 2),
        "warm_stat_ops_s": round(warm_stat_ops_s, 1),
        "warm_read_mibs": round(warm_read_mibs, 1),
    }


def verify_cow_mount(mnt: Path, manifest: FixtureManifest) -> dict[str, Any]:
    checks_passed = 0

    # 1. Create new file
    new_file = mnt / "cow_created.txt"
    new_payload = b"created-inside-cow-overlay\n"
    new_file.write_bytes(new_payload)
    if new_file.read_bytes() != new_payload or "cow_created.txt" not in os.listdir(mnt):
        raise AssertionError("COW Check 1 failed: created file unreadable or missing in listdir")
    checks_passed += 1

    # 2. Modify existing lower file (copy-up)
    target_mod = mnt / "small_000.txt"
    mod_payload = b"cow-overwritten-payload-v2\n" * 16
    target_mod.write_bytes(mod_payload)
    if target_mod.read_bytes() != mod_payload:
        raise AssertionError("COW Check 2 failed: overwritten lower file mismatch")
    checks_passed += 1

    # 3. Delete lower file (whiteout .wh hides both target and .wh marker)
    target_del = mnt / "small_001.txt"
    target_del.unlink()
    root_names = set(os.listdir(mnt))
    if target_del.exists() or "small_001.txt" in root_names or "small_001.txt.wh" in root_names:
        raise AssertionError("COW Check 3 failed: deleted lower file or .wh marker still visible")
    checks_passed += 1

    # 4. Delete lower directory subtree + recreate same dir (.wh -> .opaque prevents lower child resurrection)
    sub_dir = mnt / "dir_a" / "sub_1"
    shutil.rmtree(sub_dir)
    if sub_dir.exists() or "sub_1" in os.listdir(mnt / "dir_a"):
        raise AssertionError("COW Check 4a failed: deleted lower directory still visible")
    sub_dir.mkdir()
    recreated_entries = os.listdir(sub_dir)
    if recreated_entries:
        raise AssertionError(
            f"COW Check 4b failed: recreated directory resurrected lower children: {recreated_entries}"
        )
    fresh_child = sub_dir / "fresh_after_opaque.txt"
    fresh_child.write_bytes(b"opaque-ok\n")
    if fresh_child.read_bytes() != b"opaque-ok\n":
        raise AssertionError("COW Check 4c failed: write inside recreated opaque dir failed")
    checks_passed += 1

    # 5. Cross-directory rename of lower file
    src_ren = mnt / "small_002.txt"
    dst_ren = mnt / "dir_a" / "renamed_002.txt"
    expected_size, expected_sha = manifest.files["small_002.txt"]
    src_ren.rename(dst_ren)
    if src_ren.exists() or not dst_ren.is_file():
        raise AssertionError("COW Check 5a failed: renamed file missing or source still exists")
    if dst_ren.stat().st_size != expected_size or sha256_file(dst_ren) != expected_sha:
        raise AssertionError("COW Check 5b failed: renamed lower file content mismatch")
    checks_passed += 1

    # 6. Read unmodified large lower file intact alongside COW mutations
    big_path = mnt / Path(BIG_FILE_REL)
    if sha256_file(big_path) != manifest.files[BIG_FILE_REL][1]:
        raise AssertionError("COW Check 6 failed: unmodified large lower file hash mismatch")
    checks_passed += 1

    return {"cow_checks_passed": checks_passed}


def parse_csv_or_list(raw: list[str] | str) -> list[str]:
    items = [raw] if isinstance(raw, str) else list(raw)
    out: list[str] = []
    for item in items:
        for part in item.split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def parse_formats(raw: list[str] | str) -> list[str]:
    tokens = parse_csv_or_list(raw)
    if tokens == ["fast"]:
        return list(DEFAULT_FORMATS_FAST)
    if tokens == ["all"]:
        return list(DEFAULT_FORMATS_ALL)
    return tokens


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="verify_image_matrix",
        description="Automated multi-format image regression & benchmark suite for plyfs",
    )
    p.add_argument(
        "-t",
        "--formats",
        nargs="+",
        default=["fast"],
        help="Comma-separated formats or preset: fast (7 formats) | all (13 formats)",
    )
    p.add_argument(
        "-f",
        "--frontends",
        nargs="+",
        default=["auto"],
        help="Comma-separated Windows frontends: auto | dokan | winfsp | dokan,winfsp",
    )
    p.add_argument(
        "--mode",
        choices=("inspect", "ro", "cow", "all"),
        default="all",
        help="Verification stages to execute (default: all = inspect + ro + cow)",
    )
    p.add_argument("--wsl-distro", default=None, help="Override WSL distro passed to mkfs-tool.py")
    p.add_argument("--plyfs-exe", default=None, help="Path to plyfs.exe (or plyfs-inspect on Linux)")
    p.add_argument("--union-exe", default=None, help="Path to dwarfs-union.exe (for Windows COW overlay mounts)")
    p.add_argument("--fuse-overlay-exe", default=None, help="Path to plyfs-fuse-overlay (for Linux FUSE3 live mounts)")
    p.add_argument(
        "--pack-only",
        action="store_true",
        help="Generate fixture, pack requested formats + manifest.json into --out-dir, and exit (works natively on Linux without WSL)",
    )
    p.add_argument("--out-dir", default=None, help="Output directory for --pack-only (images + manifest.json)")
    p.add_argument(
        "--images-dir",
        default=None,
        help="Use pre-packed images + manifest.json from this directory (skips packing/WSL; ideal for Windows CI)",
    )
    p.add_argument("--strict", action="store_true", help="Fail if any requested format builder is missing")
    p.add_argument("--keep-tmp", action="store_true", help="Keep temporary fixture/images directory on exit")
    p.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    return p


POSIX_FORMAT_EXT: dict[str, str] = {
    "dwarfs": ".dwarfs",
    "squashfs-lz4": ".lz4.squashfs",
    "squashfs-zstd": ".squashfs",
    "erofs-lz4": ".erofs",
    "erofs-lz4hc": ".hc.erofs",
    "erofs-raw": ".raw.erofs",
    "wim-xpress": ".xpress.wim",
    "wim-lzx": ".wim",
    "iso": ".iso",
    "ext4": ".ext4",
    "ext2": ".ext2",
    "btrfs": ".btrfs",
    "fat32": ".fat32.img",
    "vhdx-ext4": ".vhdx",
    "qcow2-ext4": ".qcow2",
    "7z": ".7z",
    "zip": ".zip",
}


def canonical_format_name(fmt: str) -> str:
    return {
        "erofs": "erofs-lz4",
        "squashfs": "squashfs-zstd",
        "wim": "wim-lzx",
    }.get(fmt.lower(), fmt.lower())


def pack_one_posix(fmt: str, src: Path, out: Path, src_bytes: int) -> dict[str, Any] | None:
    """Pack one format natively on Linux/POSIX without WSL. Returns None if builder missing."""
    canon = canonical_format_name(fmt)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()

    t0 = time.perf_counter()
    if canon == "zip":
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for dirpath, dirnames, filenames in os.walk(src):
                rel_dir = Path(dirpath).relative_to(src)
                if str(rel_dir) not in ("", ".") and not dirnames and not filenames:
                    zf.writestr(rel_dir.as_posix() + "/", b"")
                for fn in filenames:
                    fp = Path(dirpath) / fn
                    zf.write(fp, fp.relative_to(src).as_posix())
    elif canon == "dwarfs":
        tool = shutil.which("mkdwarfs")
        if not tool:
            return None
        cmd = [tool, "-i", str(src), "-o", str(out), "-f", "-l", "4", "--log-level", "warn"]
        proc = run_capture(cmd, timeout=180.0)
        if proc.returncode != 0:
            raise RuntimeError(f"mkdwarfs failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon in ("squashfs-lz4", "squashfs-zstd"):
        tool = shutil.which("mksquashfs")
        if not tool:
            return None
        comp = "lz4" if canon == "squashfs-lz4" else "zstd"
        cmd = [tool, str(src), str(out), "-noappend", "-comp", comp, "-no-progress"]
        proc = run_capture(cmd, timeout=180.0)
        if proc.returncode != 0:
            raise RuntimeError(f"mksquashfs failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon in ("erofs-lz4", "erofs-lz4hc", "erofs-raw"):
        tool = shutil.which("mkfs.erofs")
        if not tool:
            return None
        cmd = [tool, "-x-1", "-d0"]
        if canon == "erofs-lz4":
            cmd.append("-zlz4")
        elif canon == "erofs-lz4hc":
            cmd.append("-zlz4hc,level=9")
        cmd.extend([str(out), str(src)])
        proc = run_capture(cmd, timeout=180.0)
        if proc.returncode != 0:
            raise RuntimeError(f"mkfs.erofs failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon in ("wim-xpress", "wim-lzx"):
        tool = shutil.which("wimlib-imagex")
        if not tool:
            return None
        comp = "xpress" if canon == "wim-xpress" else "lzx"
        cmd = [tool, "capture", str(src), str(out), "image", f"--compress={comp}", "--no-acls"]
        proc = run_capture(cmd, timeout=180.0)
        if proc.returncode != 0:
            raise RuntimeError(f"wimlib-imagex failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon == "iso":
        tool = shutil.which("xorriso")
        if not tool:
            return None
        cmd = [tool, "-as", "mkisofs", "-R", "-J", "-joliet-long", "-iso-level", "3", "-o", str(out), str(src)]
        proc = run_capture(cmd, timeout=180.0)
        if proc.returncode != 0:
            raise RuntimeError(f"xorriso failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon in ("ext4", "ext2"):
        tool = shutil.which("mke2fs") or shutil.which("mkfs.ext4")
        if not tool:
            return None
        fs_type = "ext2" if canon == "ext2" else "ext4"
        cmd = [tool, "-t", fs_type, "-q", "-F", "-m", "0", "-N", "2048", "-d", str(src), str(out), "10M"]
        proc = run_capture(cmd, timeout=180.0)
        if proc.returncode != 0:
            raise RuntimeError(f"mke2fs failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon == "7z":
        tool = shutil.which("7z") or shutil.which("7zz")
        if not tool:
            return None
        proc = subprocess.run(
            [tool, "a", "-t7z", "-y", "-bd", str(out.resolve()), "."],
            cwd=str(src),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=180.0,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"7z failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon == "btrfs":
        tool = shutil.which("mkfs.btrfs")
        if not tool:
            return None
        out.write_bytes(b"")
        os.truncate(out, 128 * 1024 * 1024)
        cmd = [tool, "-q", "-f", "--rootdir", str(src), "--shrink", str(out)]
        proc = run_capture(cmd, timeout=180.0)
        if proc.returncode != 0:
            raise RuntimeError(f"mkfs.btrfs failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon == "fat32":
        mkfs = shutil.which("mkfs.vfat") or shutil.which("mkfs.fat")
        mcopy = shutil.which("mcopy")
        if not mkfs or not mcopy:
            return None
        out.write_bytes(b"")
        os.truncate(out, 36 * 1024 * 1024)
        proc = run_capture([mkfs, "-F", "32", "-n", "PLYFS", str(out)], timeout=180.0)
        if proc.returncode != 0:
            raise RuntimeError(f"mkfs.vfat failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
        mcopy_env = dict(os.environ)
        mcopy_env["MTOOLS_SKIP_CHECK"] = "1"
        top_items = [str(child) for child in sorted(src.iterdir())]
        if top_items:
            proc = run_capture([mcopy, "-i", str(out), "-s", *top_items, "::/"], env=mcopy_env, timeout=180.0)
            if proc.returncode != 0:
                raise RuntimeError(f"mcopy failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    elif canon in ("vhdx-ext4", "qcow2-ext4"):
        mke2fs = shutil.which("mke2fs") or shutil.which("mkfs.ext4")
        qemu_img = shutil.which("qemu-img")
        if not mke2fs or not qemu_img:
            return None
        raw_tmp = out.with_suffix(".tmp.ext4")
        try:
            proc = run_capture(
                [mke2fs, "-t", "ext4", "-q", "-F", "-m", "0", "-N", "2048", "-d", str(src), str(raw_tmp), "10M"],
                timeout=180.0,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"mke2fs failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
            if canon == "vhdx-ext4":
                qcmd = [qemu_img, "convert", "-f", "raw", "-O", "vhdx", "-o", "subformat=dynamic", str(raw_tmp), str(out)]
            else:
                qcmd = [qemu_img, "convert", "-f", "raw", "-O", "qcow2", str(raw_tmp), str(out)]
            proc = run_capture(qcmd, timeout=180.0)
            if proc.returncode != 0:
                raise RuntimeError(f"qemu-img failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
        finally:
            raw_tmp.unlink(missing_ok=True)
    else:
        raise RuntimeError(f"Unsupported format: {fmt}")

    elapsed_s = time.perf_counter() - t0
    out_bytes = out.stat().st_size
    ratio = (out_bytes / src_bytes * 100.0) if src_bytes > 0 else 0.0
    return {
        "format": fmt,
        "output": str(out),
        "filename": out.name,
        "out_bytes": out_bytes,
        "ratio_pct": round(ratio, 2),
        "elapsed_s": round(elapsed_s, 3),
        "image_sha256": sha256_file(out),
    }


def save_manifest(out_dir: Path, manifest: FixtureManifest, packed: dict[str, dict[str, Any]]) -> Path:
    payload = {
        "schema": 1,
        "dirs": sorted(manifest.dirs),
        "files": {k: [sz, h] for k, (sz, h) in sorted(manifest.files.items())},
        "slices": [[off, ln, h] for off, ln, h in manifest.slices],
        "images": [
            {
                "format": fmt,
                "filename": Path(pdata["output"]).name,
                "pack_s": pdata.get("elapsed_s", 0.0),
                "out_bytes": pdata.get("out_bytes", 0),
                "ratio_pct": pdata.get("ratio_pct", 0.0),
                "image_sha256": pdata["image_sha256"],
            }
            for fmt, pdata in packed.items()
        ],
    }
    mf_path = out_dir / "manifest.json"
    mf_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return mf_path


def load_manifest(images_dir: Path) -> tuple[FixtureManifest, dict[str, dict[str, Any]]]:
    mf_path = images_dir / "manifest.json"
    if not mf_path.is_file():
        raise FileNotFoundError(f"manifest.json not found in --images-dir: {images_dir}")
    data = json.loads(mf_path.read_text(encoding="utf-8"))
    manifest = FixtureManifest(
        root=images_dir,
        dirs=set(data.get("dirs", [])),
        files={k: (int(v[0]), str(v[1])) for k, v in data.get("files", {}).items()},
        slices=[(int(s[0]), int(s[1]), str(s[2])) for s in data.get("slices", [])],
    )
    packed: dict[str, dict[str, Any]] = {}
    for img in data.get("images", []):
        img_path = (images_dir / img["filename"]).resolve()
        if not img_path.is_file():
            raise FileNotFoundError(f"Pre-packed image missing: {img_path}")
        packed[img["format"]] = {
            "format": img["format"],
            "output": str(img_path),
            "elapsed_s": float(img.get("pack_s", 0.0)),
            "out_bytes": int(img.get("out_bytes", img_path.stat().st_size)),
            "ratio_pct": float(img.get("ratio_pct", 0.0)),
            "image_sha256": str(img.get("image_sha256") or sha256_file(img_path)),
        }
    return manifest, packed


def run_inspect_check(plyfs_exe: Path, img_path: Path, env: dict[str, str]) -> dict[str, Any]:
    # Support both `plyfs.exe inspect <path> --json` and standalone `plyfs-inspect <path> --json`
    if plyfs_exe.stem.lower() == "plyfs-inspect":
        cmd = [str(plyfs_exe), str(img_path), "--json"]
    else:
        cmd = [str(plyfs_exe), "inspect", str(img_path), "--json"]
    proc = run_capture(cmd, env=env, timeout=30.0)
    parsed: dict[str, Any] = {}
    if proc.returncode == 0:
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            parsed = {}
    root_fs = parsed.get("root_filesystem") if isinstance(parsed, dict) else {}
    if not isinstance(root_fs, dict):
        root_fs = {}
    ok = proc.returncode == 0 and bool(parsed.get("ok")) and bool(root_fs.get("detected"))
    if not ok:
        err_detail = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
        raise RuntimeError(f"plyfs inspect failed for {img_path.name}: {err_detail}")
    return {
        "ok": True,
        "backend": str(root_fs.get("backend") or ""),
        "plugin": str(root_fs.get("plugin") or ""),
    }


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    if args.pack_only and args.images_dir:
        print("error: --pack-only and --images-dir are mutually exclusive", file=sys.stderr)
        return 2

    formats = parse_formats(args.formats)
    results: list[dict[str, Any]] = []
    failures = 0

    # --- Mode 1: --pack-only (native Linux or Windows pack + manifest.json) ---
    if args.pack_only:
        if not args.out_dir:
            print("error: --pack-only requires --out-dir <dir>", file=sys.stderr)
            return 2
        out_dir = Path(args.out_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        work_root = Path(tempfile.mkdtemp(prefix="plyfs_pack_only_"))
        try:
            fixture_dir = work_root / "fixture"
            manifest = generate_fixture(fixture_dir, include_unicode=True)
            src_bytes = sum(sz for sz, _ in manifest.files.values())
            packed: dict[str, dict[str, Any]] = {}

            if os.name != "nt":
                for fmt in formats:
                    canon = canonical_format_name(fmt)
                    ext = POSIX_FORMAT_EXT.get(canon, f".{fmt}")
                    out_file = out_dir / f"fixture_{fmt}{ext}"
                    try:
                        pdata = pack_one_posix(fmt, fixture_dir, out_file, src_bytes)
                    except Exception as exc:  # noqa: BLE001
                        failures += 1
                        results.append({"format": fmt, "frontend": "pack", "status": "FAIL", "error": str(exc)})
                        continue
                    if pdata is None:
                        msg = f"builder missing for format '{fmt}'"
                        if args.strict:
                            failures += 1
                            results.append({"format": fmt, "frontend": "pack", "status": "FAIL", "error": msg})
                        else:
                            results.append({"format": fmt, "frontend": "pack", "status": "SKIP", "error": msg})
                        continue
                    packed[fmt] = pdata
                    results.append({
                        "format": fmt,
                        "frontend": "pack",
                        "backend": "-",
                        "pack_s": pdata["elapsed_s"],
                        "out_bytes": pdata["out_bytes"],
                        "ratio_pct": pdata["ratio_pct"],
                        "status": "PASS",
                    })
            else:
                env = win_env_with_exe(None)
                doc_cmd = [sys.executable, str(MKFS_TOOL)]
                if args.wsl_distro:
                    doc_cmd.extend(["--wsl-distro", args.wsl_distro])
                doc_cmd.extend(["doctor", "--json"])
                doc_proc = run_capture(doc_cmd, env=env, timeout=30.0)
                if doc_proc.returncode != 0:
                    print(f"error: mkfs-tool doctor failed: {doc_proc.stderr}", file=sys.stderr)
                    return 2
                doc_info = json.loads(doc_proc.stdout)
                ext_lookup = {r["format"]: r["ext"] for r in doc_info.get("formats", [])}
                ready_map = {r["format"]: bool(r.get("ready")) for r in doc_info.get("formats", [])}
                for fmt in formats:
                    canon = canonical_format_name(fmt)
                    if canon in ready_map and not ready_map[canon]:
                        msg = f"builder missing for format '{fmt}'"
                        if args.strict:
                            failures += 1
                            results.append({"format": fmt, "frontend": "pack", "status": "FAIL", "error": msg})
                        else:
                            results.append({"format": fmt, "frontend": "pack", "status": "SKIP", "error": msg})
                        continue
                    ext = ext_lookup.get(canon, f".{fmt}")
                    out_file = out_dir / f"fixture_{fmt}{ext}"
                    pack_cmd = [sys.executable, str(MKFS_TOOL)]
                    if args.wsl_distro:
                        pack_cmd.extend(["--wsl-distro", args.wsl_distro])
                    pack_cmd.extend(["pack", str(fixture_dir), "-t", fmt, "-f", "--no-inspect", "--json", "-o", str(out_file)])
                    pproc = run_capture(pack_cmd, env=env, timeout=180.0)
                    if pproc.returncode != 0:
                        failures += 1
                        err_msg = (pproc.stderr or pproc.stdout or f"rc={pproc.returncode}").strip().splitlines()[-1]
                        results.append({"format": fmt, "frontend": "pack", "status": "FAIL", "error": err_msg})
                        continue
                    pdata = json.loads(pproc.stdout)
                    pdata["image_sha256"] = sha256_file(Path(pdata["output"]))
                    packed[fmt] = pdata
                    results.append({
                        "format": fmt,
                        "frontend": "pack",
                        "backend": "-",
                        "pack_s": pdata.get("elapsed_s", 0.0),
                        "out_bytes": pdata.get("out_bytes", 0),
                        "ratio_pct": pdata.get("ratio_pct", 0.0),
                        "status": "PASS",
                    })

            mf_path = save_manifest(out_dir, manifest, packed)
        finally:
            if not args.keep_tmp:
                rmtree_retry(work_root)

        payload = {
            "mode": "pack-only",
            "out_dir": str(out_dir),
            "manifest": str(mf_path),
            "failures": failures,
            "results": results,
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Packed {len(packed)} format(s) into {out_dir} (manifest: {mf_path.name})")
            for r in results:
                extra = f" ({r['error']})" if r.get("error") else ""
                print(f"  {r['format']:<14} {r['status']:<5} {r.get('ratio_pct', 0.0):>6.1f}%{extra}")
        return 1 if failures else 0

    # --- Mode 2: Verify (inspect / ro / cow / all), either via --images-dir or on-the-fly packing ---
    fe_tokens = [x.lower() for x in parse_csv_or_list(args.frontends)]
    is_linux_fuse = (os.name != "nt") and (fe_tokens == ["fuse3"] or (fe_tokens == ["auto"] and args.mode != "inspect"))

    if os.name != "nt" and args.mode != "inspect" and not is_linux_fuse:
        print("error: On Linux use -f fuse3 (with --fuse-overlay-exe) or --mode inspect / --pack-only", file=sys.stderr)
        return 2

    exe_candidates = ("plyfs.exe",) if os.name == "nt" else ("plyfs-inspect", "plyfs")
    plyfs_exe = find_exe(args.plyfs_exe, exe_candidates)
    union_exe = find_exe(args.union_exe, ("dwarfs-union.exe",)) if os.name == "nt" else None
    fuse_overlay_exe = find_exe(args.fuse_overlay_exe, ("plyfs-fuse-overlay",)) if os.name != "nt" else None

    if os.name == "nt" and not plyfs_exe:
        print(f"error: plyfs CLI not found ({', '.join(exe_candidates)}; pass --plyfs-exe)", file=sys.stderr)
        return 2
    if os.name == "nt" and args.mode in ("cow", "all") and not union_exe:
        print("error: dwarfs-union.exe not found (build it or pass --union-exe, or use --mode ro)", file=sys.stderr)
        return 2
    if is_linux_fuse and not fuse_overlay_exe:
        print("error: plyfs-fuse-overlay not found (build cmake/plyfs-fuse-only or pass --fuse-overlay-exe)", file=sys.stderr)
        return 2
    if is_linux_fuse and not Path("/dev/fuse").exists():
        print("error: /dev/fuse not available for Linux FUSE3 live mount matrix", file=sys.stderr)
        return 2

    env = win_env_with_exe(plyfs_exe) if os.name == "nt" else dict(os.environ)

    if args.mode == "inspect":
        frontends = ["inspect"]
    elif is_linux_fuse:
        frontends = ["fuse3"]
    elif fe_tokens == ["auto"]:
        frontends = detect_available_frontends(plyfs_exe, env)
        if not frontends:
            print("error: no ready Windows mount frontend (dokan/winfsp) detected by `plyfs doctor`", file=sys.stderr)
            return 2
    else:
        frontends = fe_tokens

    work_root = Path(tempfile.mkdtemp(prefix="plyfs_img_matrix_"))

    try:
        packed: dict[str, dict[str, Any]] = {}
        if args.images_dir:
            manifest, loaded_packed = load_manifest(Path(args.images_dir).resolve())
            explicit_formats = parse_csv_or_list(args.formats)
            if explicit_formats in (["fast"], ["all"]):
                # When consuming a pre-packed artifact without explicit filter, verify all images in manifest
                selected = list(loaded_packed.keys())
            else:
                selected = explicit_formats
            for fmt in selected:
                if fmt in loaded_packed:
                    packed[fmt] = loaded_packed[fmt]
                else:
                    msg = f"pre-packed image for format '{fmt}' missing from manifest.json"
                    if args.strict:
                        failures += 1
                        results.append({"format": fmt, "frontend": "-", "status": "FAIL", "error": msg})
                    else:
                        results.append({"format": fmt, "frontend": "-", "status": "SKIP", "error": msg})
        else:
            # On-the-fly packing via mkfs-tool.py (Windows) or native POSIX packer (Linux)
            fixture_dir = work_root / "fixture"
            images_dir = work_root / "images"
            images_dir.mkdir(parents=True, exist_ok=True)
            manifest = generate_fixture(fixture_dir, include_unicode=True)

            if os.name != "nt":
                src_bytes = sum(sz for sz, _ in manifest.files.values())
                for fmt in formats:
                    canon = canonical_format_name(fmt)
                    ext = POSIX_FORMAT_EXT.get(canon, f".{fmt}")
                    out_file = images_dir / f"fixture_{fmt}{ext}"
                    try:
                        pdata = pack_one_posix(fmt, fixture_dir, out_file, src_bytes)
                    except Exception as exc:  # noqa: BLE001
                        failures += 1
                        results.append({"format": fmt, "frontend": "-", "status": "FAIL", "error": f"pack: {exc}"})
                        continue
                    if pdata is None:
                        msg = f"builder missing for format '{fmt}'"
                        if args.strict:
                            failures += 1
                            results.append({"format": fmt, "frontend": "-", "status": "FAIL", "error": msg})
                        else:
                            results.append({"format": fmt, "frontend": "-", "status": "SKIP", "error": msg})
                        continue
                    packed[fmt] = pdata
            else:
                doc_cmd = [sys.executable, str(MKFS_TOOL)]
                if args.wsl_distro:
                    doc_cmd.extend(["--wsl-distro", args.wsl_distro])
                doc_cmd.extend(["doctor", "--json"])
                doc_proc = run_capture(doc_cmd, env=env, timeout=30.0)
                if doc_proc.returncode != 0:
                    print(f"error: mkfs-tool doctor failed: {doc_proc.stderr}", file=sys.stderr)
                    return 2
                doc_info = json.loads(doc_proc.stdout)
                ready_map: dict[str, bool] = {}
                for row in doc_info.get("formats", []):
                    ready_map[row["format"]] = bool(row.get("ready"))
                if "erofs-lz4" in ready_map:
                    ready_map["erofs"] = ready_map["erofs-lz4"]
                if "squashfs-zstd" in ready_map:
                    ready_map["squashfs"] = ready_map["squashfs-zstd"]
                if "wim-lzx" in ready_map:
                    ready_map["wim"] = ready_map["wim-lzx"]
                ext_lookup = {r["format"]: r["ext"] for r in doc_info.get("formats", [])}

                for fmt in formats:
                    if fmt in ready_map and not ready_map[fmt]:
                        msg = f"builder missing for format '{fmt}'"
                        if args.strict:
                            failures += 1
                            results.append({"format": fmt, "frontend": "-", "status": "FAIL", "error": msg})
                        else:
                            results.append({"format": fmt, "frontend": "-", "status": "SKIP", "error": msg})
                        continue

                    canon = canonical_format_name(fmt)
                    ext = ext_lookup.get(canon, f".{fmt}")
                    out_file = images_dir / f"fixture_{fmt}{ext}"
                    pack_cmd = [sys.executable, str(MKFS_TOOL), "--plyfs-exe", str(plyfs_exe)]
                    if args.wsl_distro:
                        pack_cmd.extend(["--wsl-distro", args.wsl_distro])
                    pack_cmd.extend(["pack", str(fixture_dir), "-t", fmt, "-f", "--json", "-o", str(out_file)])

                    pproc = run_capture(pack_cmd, env=env, timeout=180.0)
                    if pproc.returncode != 0:
                        failures += 1
                        err_msg = (pproc.stderr or pproc.stdout or f"rc={pproc.returncode}").strip().splitlines()[-1]
                        results.append({"format": fmt, "frontend": "-", "status": "FAIL", "error": f"pack: {err_msg}"})
                        continue
                    pdata = json.loads(pproc.stdout)
                    pdata["image_sha256"] = sha256_file(Path(pdata["output"]))
                    packed[fmt] = pdata

        # Verify each packed format across requested frontends
        for fmt, pdata in packed.items():
            img_path = Path(pdata["output"])
            base_img_sha = pdata["image_sha256"]

            # Ensure `plyfs inspect` runs when using pre-packed images or POSIX packer (when CLI is present)
            inspect_res = pdata.get("inspect")
            if plyfs_exe and not (isinstance(inspect_res, dict) and inspect_res.get("ok")):
                try:
                    inspect_res = run_inspect_check(plyfs_exe, img_path, env)
                    pdata["inspect"] = inspect_res
                except Exception as exc:  # noqa: BLE001
                    failures += 1
                    results.append({
                        "format": fmt,
                        "frontend": "inspect",
                        "pack_s": pdata.get("elapsed_s", 0.0),
                        "out_bytes": pdata.get("out_bytes", 0),
                        "ratio_pct": pdata.get("ratio_pct", 0.0),
                        "status": "FAIL",
                        "error": str(exc),
                    })
                    continue

            for fe in frontends:
                rec: dict[str, Any] = {
                    "format": fmt,
                    "frontend": fe,
                    "backend": (pdata.get("inspect") or {}).get("backend", canonical_format_name(fmt)),
                    "pack_s": pdata.get("elapsed_s", 0.0),
                    "out_bytes": pdata.get("out_bytes", 0),
                    "ratio_pct": pdata.get("ratio_pct", 0.0),
                    "status": "PASS",
                }
                try:
                    if fe == "fuse3":
                        mnt_fuse = work_root / f"mnt_fuse_{fmt}"
                        upper_dir = work_root / f"upper_fuse_{fmt}"
                        upper_dir.mkdir(parents=True, exist_ok=True)
                        fuse_cmd = [
                            str(fuse_overlay_exe),
                            "--lower",
                            str(img_path),
                            "--lower-type",
                            "image",
                            "--upper",
                            str(upper_dir),
                            "--mount",
                            str(mnt_fuse),
                        ]
                        with MountedView(fuse_cmd, mnt_fuse, SENTINEL_REL, env=env):
                            if args.mode in ("ro", "all"):
                                rec["ro"] = verify_ro_mount(mnt_fuse, manifest, fmt=fmt, check_ro_reject=False)
                            if args.mode in ("cow", "all"):
                                rec["cow"] = verify_cow_mount(mnt_fuse, manifest)
                        if sha256_file(img_path) != base_img_sha:
                            raise AssertionError("Base image SHA-256 changed after FUSE3 overlay mount!")
                        if args.mode in ("cow", "all") and not (upper_dir / "cow_created.txt").is_file():
                            raise AssertionError("Upper directory missing COW-created file after FUSE3 unmount")
                        rmtree_retry(mnt_fuse)
                        rmtree_retry(upper_dir)
                    else:
                        if args.mode in ("ro", "all"):
                            mnt_ro = work_root / f"mnt_ro_{fmt}_{fe}"
                            ro_cmd = [str(plyfs_exe), "mount", "-d", "-f", fe, str(img_path), str(mnt_ro)]
                            with MountedView(ro_cmd, mnt_ro, SENTINEL_REL, env=env):
                                rec["ro"] = verify_ro_mount(mnt_ro, manifest, fmt=fmt)
                            rmtree_retry(mnt_ro)

                        if args.mode in ("cow", "all"):
                            mnt_cow = work_root / f"mnt_cow_{fmt}_{fe}"
                            upper_dir = work_root / f"upper_{fmt}_{fe}"
                            upper_dir.mkdir(parents=True, exist_ok=True)
                            cow_cmd = [
                                str(union_exe),
                                "-u",
                                str(upper_dir),
                                "-l",
                                str(img_path),
                                "-m",
                                str(mnt_cow),
                                "-f",
                                fe,
                            ]
                            with MountedView(cow_cmd, mnt_cow, SENTINEL_REL, env=env):
                                rec["cow"] = verify_cow_mount(mnt_cow, manifest)
                            # Verify base image remained 100% immutable after COW mutations + unmount
                            if sha256_file(img_path) != base_img_sha:
                                raise AssertionError("Base image SHA-256 changed after COW mount!")
                            if not (upper_dir / "cow_created.txt").is_file():
                                raise AssertionError("Upper directory missing COW-created file after unmount")
                            rmtree_retry(mnt_cow)
                            rmtree_retry(upper_dir)
                except Exception as exc:  # noqa: BLE001
                    failures += 1
                    rec["status"] = "FAIL"
                    rec["error"] = str(exc)

                results.append(rec)
    finally:
        if not args.keep_tmp:
            rmtree_retry(work_root)

    payload = {
        "mode": args.mode,
        "frontends": frontends,
        "formats": formats,
        "failures": failures,
        "work_root": str(work_root) if args.keep_tmp else "",
        "results": results,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 1 if failures else 0

    print(
        f"{'Format':<14} {'Frontend':<8} {'Backend':<10} {'Pack':>6} {'Ratio':>7} "
        f"{'RO(F/S)':<9} {'COW':<5} {'Stat/s':>9} {'Read MiB/s':>10} {'Status'}"
    )
    print("-" * 96)
    for r in results:
        ro = r.get("ro") or {}
        cow = r.get("cow") or {}
        ro_s = f"{ro['files_verified']}/{ro['slices_verified']}" if ro else "-"
        cow_s = f"{cow['cow_checks_passed']}/6" if cow else "-"
        stat_s = f"{ro['warm_stat_ops_s']:.0f}" if ro else "-"
        read_s = f"{ro['warm_read_mibs']:.1f}" if ro else "-"
        pack_s = f"{r['pack_s']:.2f}s" if "pack_s" in r else "-"
        ratio_s = f"{r['ratio_pct']:.1f}%" if "ratio_pct" in r else "-"
        tail = r["status"] if not r.get("error") else f"{r['status']} ({r['error']})"
        print(
            f"{r['format']:<14} {r['frontend']:<8} {str(r.get('backend', '-')):<10} "
            f"{pack_s:>6} {ratio_s:>7} {ro_s:<9} {cow_s:<5} {stat_s:>9} {read_s:>10} {tail}"
        )
    print("-" * 96)
    passed = sum(1 for r in results if r["status"] == "PASS")
    skipped = sum(1 for r in results if r["status"] == "SKIP")
    print(f"Summary: {passed} passed, {skipped} skipped, {failures} failed (total {len(results)})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
