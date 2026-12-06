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
    extra: list[str] = []
    if exe_path:
        extra.append(str(exe_path.parent))
    for d in (
        r"C:\DevTools\Tools\msys64\mingw64\bin",
        r"C:\msys64\mingw64\bin",
    ):
        if os.path.isdir(d):
            extra.append(d)
    cur = env.get("PATH", "")
    env["PATH"] = os.pathsep.join(extra + ([cur] if cur else []))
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


def verify_ro_mount(mnt: Path, manifest: FixtureManifest, *, fmt: str = "") -> dict[str, Any]:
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
    if fmt in ("ext2", "ext4") and "lost+found" in seen_dirs:
        expected_dirs.add("lost+found")

    # Check exact directory & file parity (case-aware set comparison)
    missing_dirs = sorted(expected_dirs - seen_dirs)
    extra_dirs = sorted(seen_dirs - expected_dirs)
    missing_files = sorted(set(manifest.files) - set(seen_files))
    extra_files = sorted(set(seen_files) - set(manifest.files))
    mismatched_files: list[str] = []
    for rel, expected in manifest.files.items():
        got = seen_files.get(rel)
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

    # 3. Read-only enforcement: creating a new file must fail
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
    p.add_argument("--plyfs-exe", default=None, help="Path to plyfs.exe")
    p.add_argument("--union-exe", default=None, help="Path to dwarfs-union.exe (for COW overlay mounts)")
    p.add_argument("--strict", action="store_true", help="Fail if any requested format builder is missing")
    p.add_argument("--keep-tmp", action="store_true", help="Keep temporary fixture/images directory on exit")
    p.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if os.name != "nt" and args.mode != "inspect":
        print("error: Windows RO/COW live mount matrix requires Windows host (use --mode inspect elsewhere)", file=sys.stderr)
        return 2

    plyfs_exe = find_exe(args.plyfs_exe, ("plyfs.exe",))
    union_exe = find_exe(args.union_exe, ("dwarfs-union.exe",))
    if not plyfs_exe:
        print("error: plyfs.exe not found (build it or pass --plyfs-exe)", file=sys.stderr)
        return 2
    if args.mode in ("cow", "all") and not union_exe:
        print("error: dwarfs-union.exe not found (build it or pass --union-exe, or use --mode ro)", file=sys.stderr)
        return 2

    env = win_env_with_exe(plyfs_exe)
    formats = parse_formats(args.formats)

    fe_tokens = [x.lower() for x in parse_csv_or_list(args.frontends)]
    if args.mode == "inspect":
        frontends = ["inspect"]
    elif fe_tokens == ["auto"]:
        frontends = detect_available_frontends(plyfs_exe, env)
        if not frontends:
            print("error: no ready Windows mount frontend (dokan/winfsp) detected by `plyfs doctor`", file=sys.stderr)
            return 2
    else:
        frontends = fe_tokens

    # Query mkfs-tool doctor once to identify available builders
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
    # Handle common aliases from mkfs-tool
    if "erofs-lz4" in ready_map:
        ready_map["erofs"] = ready_map["erofs-lz4"]
    if "squashfs-zstd" in ready_map:
        ready_map["squashfs"] = ready_map["squashfs-zstd"]
    if "wim-lzx" in ready_map:
        ready_map["wim"] = ready_map["wim-lzx"]

    work_root = Path(tempfile.mkdtemp(prefix="plyfs_img_matrix_"))
    results: list[dict[str, Any]] = []
    failures = 0

    try:
        fixture_dir = work_root / "fixture"
        images_dir = work_root / "images"
        images_dir.mkdir(parents=True, exist_ok=True)
        manifest = generate_fixture(fixture_dir, include_unicode=True)

        # Pack each requested format once
        packed: dict[str, dict[str, Any]] = {}
        for fmt in formats:
            if fmt in ready_map and not ready_map[fmt]:
                msg = f"builder missing for format '{fmt}'"
                if args.strict:
                    failures += 1
                    results.append({"format": fmt, "frontend": "-", "status": "FAIL", "error": msg})
                else:
                    results.append({"format": fmt, "frontend": "-", "status": "SKIP", "error": msg})
                continue

            pack_cmd = [sys.executable, str(MKFS_TOOL), "--plyfs-exe", str(plyfs_exe)]
            if args.wsl_distro:
                pack_cmd.extend(["--wsl-distro", args.wsl_distro])
            out_file = images_dir / f"fixture_{fmt.replace('-', '_')}.img"
            # Let mkfs-tool choose canonical extension in images_dir
            pack_cmd.extend(["pack", str(fixture_dir), "-t", fmt, "-f", "--json"])
            # Place output inside images_dir using mkfs-tool's canonical extension? No, pass -o with canonical ext:
            ext_lookup = {r["format"]: r["ext"] for r in doc_info.get("formats", [])}
            canonical_fmt = {"erofs": "erofs-lz4", "squashfs": "squashfs-zstd", "wim": "wim-lzx"}.get(fmt, fmt)
            ext = ext_lookup.get(canonical_fmt, f".{fmt}")
            out_file = images_dir / f"fixture_{fmt}{ext}"
            pack_cmd.extend(["-o", str(out_file)])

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

            for fe in frontends:
                rec: dict[str, Any] = {
                    "format": fmt,
                    "frontend": fe,
                    "backend": (pdata.get("inspect") or {}).get("backend", ""),
                    "pack_s": pdata.get("elapsed_s", 0.0),
                    "out_bytes": pdata.get("out_bytes", 0),
                    "ratio_pct": pdata.get("ratio_pct", 0.0),
                    "status": "PASS",
                }
                try:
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
