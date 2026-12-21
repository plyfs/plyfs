#!/usr/bin/env python3
"""
Unified plyfs image packaging scaffold (Windows + MSYS2 + WSL).

Subcommands:
  doctor   Inspect local Windows/MSYS2/WSL packaging tools and plyfs inspect readiness.
  formats  List supported target formats and their underlying builders.
  pack     Pack a source directory into a single image/archive and verify with plyfs inspect.
  matrix   Pack one source directory into multiple formats and print size/ratio/time comparison.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WSL_DISTRO = os.environ.get("PLYFS_MKFS_WSL_DISTRO", "Alpine")
WSL_CLEAN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

EXTRA_WIN_TOOL_DIRS = [
    r"C:\msys64\mingw64\bin",
    r"C:\msys64\usr\bin",
    r"D:\DevTools\Tools\dwarfs\bin",
    r"C:\DevTools\Tools\msys64\mingw64\bin",
    r"C:\DevTools\Tools\msys64\usr\bin",
]

DEFAULT_MATRIX_FAST = ["dwarfs", "squashfs-lz4", "erofs", "wim-xpress", "ext4"]
DEFAULT_MATRIX_ALL = [
    "dwarfs",
    "squashfs-lz4",
    "squashfs-zstd",
    "erofs",
    "erofs-lz4hc",
    "wim-lzx",
    "iso",
    "ext4",
    "zip",
]


@dataclass(frozen=True)
class FormatSpec:
    name: str
    ext: str
    env_kind: str  # "win", "msys", "wsl", "builtin"
    tool_exe: str
    install_hint: str
    description: str
    aliases: tuple[str, ...] = ()


FORMATS: tuple[FormatSpec, ...] = (
    FormatSpec(
        name="dwarfs",
        ext=".dwarfs",
        env_kind="win",
        tool_exe="mkdwarfs.exe",
        install_hint="Install DwarFS (mkdwarfs.exe) and add its bin/ to PATH or PLYFS_MKFS_TOOL_DIRS",
        description="DwarFS deduplicated compressed RO image (default -l 4)",
    ),
    FormatSpec(
        name="squashfs-lz4",
        ext=".lz4.squashfs",
        env_kind="msys_or_wsl",
        tool_exe="mksquashfs",
        install_hint="pacman -S msys/squashfs-tools (or wsl apk add squashfs-tools)",
        description="SquashFS with LZ4 compression (low-latency random read)",
    ),
    FormatSpec(
        name="squashfs-zstd",
        ext=".squashfs",
        env_kind="msys_or_wsl",
        tool_exe="mksquashfs",
        install_hint="pacman -S msys/squashfs-tools (or wsl apk add squashfs-tools)",
        description="SquashFS with Zstd compression (balanced density/speed)",
        aliases=("squashfs",),
    ),
    FormatSpec(
        name="erofs-lz4",
        ext=".erofs",
        env_kind="wsl",
        tool_exe="mkfs.erofs",
        install_hint="wsl apk add erofs-utils",
        description="EROFS 4KB-aligned RO image with LZ4 compression",
        aliases=("erofs",),
    ),
    FormatSpec(
        name="erofs-lz4hc",
        ext=".hc.erofs",
        env_kind="wsl",
        tool_exe="mkfs.erofs",
        install_hint="wsl apk add erofs-utils",
        description="EROFS 4KB-aligned RO image with LZ4HC (higher compression)",
    ),
    FormatSpec(
        name="erofs-raw",
        ext=".raw.erofs",
        env_kind="wsl",
        tool_exe="mkfs.erofs",
        install_hint="wsl apk add erofs-utils",
        description="EROFS uncompressed baseline image",
    ),
    FormatSpec(
        name="wim-lzx",
        ext=".wim",
        env_kind="wsl",
        tool_exe="wimlib-imagex",
        install_hint="wsl apk add wimlib",
        description="Windows Imaging Format (LZX compression)",
        aliases=("wim",),
    ),
    FormatSpec(
        name="wim-xpress",
        ext=".xpress.wim",
        env_kind="wsl",
        tool_exe="wimlib-imagex",
        install_hint="wsl apk add wimlib",
        description="Windows Imaging Format (XPRESS fast compression)",
    ),
    FormatSpec(
        name="iso",
        ext=".iso",
        env_kind="msys_or_wsl",
        tool_exe="xorriso",
        install_hint="pacman -S msys/xorriso (or wsl apk add xorriso)",
        description="ISO 9660 + RockRidge + Joliet Level 3 image",
    ),
    FormatSpec(
        name="ext4",
        ext=".ext4",
        env_kind="wsl",
        tool_exe="mkfs.ext4",
        install_hint="wsl apk add e2fsprogs",
        description="ext4 block image built directly via mkfs.ext4 -d",
    ),
    FormatSpec(
        name="ext2",
        ext=".ext2",
        env_kind="wsl",
        tool_exe="mke2fs",
        install_hint="wsl apk add e2fsprogs",
        description="ext2 block image built directly via mke2fs -t ext2 -d",
    ),
    FormatSpec(
        name="7z",
        ext=".7z",
        env_kind="win_or_wsl",
        tool_exe="7z",
        install_hint="pacman -S mingw64/mingw-w64-x86_64-7zip (or wsl apk add 7zip)",
        description="7z archive",
    ),
    FormatSpec(
        name="zip",
        ext=".zip",
        env_kind="win_or_wsl",
        tool_exe="7z",
        install_hint="pacman -S mingw64/mingw-w64-x86_64-7zip (fallback Python zipfile)",
        description="ZIP archive",
    ),
    FormatSpec(
        name="vhdx-ext4",
        ext=".vhdx",
        env_kind="wsl",
        tool_exe="qemu-img",
        install_hint="wsl apk add e2fsprogs qemu-img",
        description="Dynamic VHDX container wrapping ext4 (zero-admin, plyfs-readable)",
        aliases=("vhdx",),
    ),
    FormatSpec(
        name="vhdx-ntfs",
        ext=".ntfs.vhdx",
        env_kind="win",
        tool_exe="diskpart.exe",
        install_hint="Built-in Windows diskpart.exe (requires elevated Administrator terminal)",
        description="Native Windows dynamic NTFS VHDX (vhdmp.sys mountable, requires Admin)",
    ),
)

FORMAT_MAP: dict[str, FormatSpec] = {}
for _spec in FORMATS:
    FORMAT_MAP[_spec.name] = _spec
    for _alias in _spec.aliases:
        FORMAT_MAP[_alias] = _spec


def augmented_win_env(extra_dirs: list[Path] | None = None) -> dict[str, str]:
    """Return Windows process env with MSYS2/MinGW/DwarFS and build DLL dirs prepended."""
    env = dict(os.environ)
    dirs = []
    if extra_dirs:
        dirs.extend(str(d) for d in extra_dirs)
    env_extra = env.get("PLYFS_MKFS_TOOL_DIRS", "")
    if env_extra:
        dirs.extend(d for d in env_extra.split(os.pathsep) if d and os.path.isdir(d))
    dirs.extend(d for d in EXTRA_WIN_TOOL_DIRS if os.path.isdir(d))
    current = env.get("PATH", "")
    env["PATH"] = os.pathsep.join(dirs + ([current] if current else []))
    return env


def win_to_drive_posix(path: Path, prefix: str) -> str:
    """Convert a resolved Windows path like D:\\a\\b to '<prefix>/d/a/b'."""
    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    if not drive:
        raise ValueError(f"Unsupported non-drive Windows path for POSIX translation: {resolved}")
    tail = resolved.as_posix()[len(resolved.drive) :].lstrip("/")
    base = prefix.rstrip("/")
    return f"{base}/{drive}/{tail}" if tail else f"{base}/{drive}"


def to_msys_path(path: Path) -> str:
    return win_to_drive_posix(path, "")


def to_wsl_path(path: Path) -> str:
    return win_to_drive_posix(path, "/mnt")


def find_win_tool(name: str, env: dict[str, str]) -> str | None:
    return shutil.which(name, path=env.get("PATH"))


def run_capture(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess with safe UTF-8 decoding (tolerating OEM/GBK bytes)."""
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def find_wsl_tool(name: str, distro: str) -> str | None:
    cmd = [
        "wsl",
        "-d",
        distro,
        "--",
        "env",
        "-i",
        f"PATH={WSL_CLEAN_PATH}",
        "HOME=/root",
        "which",
        name,
    ]
    try:
        proc = run_capture(cmd, timeout=10)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    out = proc.stdout.strip().splitlines()
    return out[0].strip() if out else None


def find_plyfs_exe(explicit: str | None, env: dict[str, str]) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    for exe_name in ("plyfs.exe", "dwarfs-union.exe"):
        candidates.append(REPO_ROOT / "build" / exe_name)
        which_hit = shutil.which(exe_name, path=env.get("PATH"))
        if which_hit:
            candidates.append(Path(which_hit))
    for c in candidates:
        if c.is_file():
            return c.resolve()
    return None


def scan_tree_stats(src: Path) -> tuple[int, int, int]:
    """Return (total_bytes, file_count, dir_count) using os.scandir."""
    total_bytes = 0
    file_count = 0
    dir_count = 1
    stack = [str(src)]
    while stack:
        cur = stack.pop()
        with os.scandir(cur) as it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        dir_count += 1
                        stack.append(entry.path)
                    else:
                        file_count += 1
                        total_bytes += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    pass
    return total_bytes, file_count, dir_count


def resolve_tool_location(
    spec: FormatSpec, win_env: dict[str, str], wsl_distro: str, wsl_cache: dict[str, str | None]
) -> tuple[str | None, str | None]:
    """Return (backend_mode, resolved_path) where backend_mode is 'win', 'msys', 'wsl', or 'builtin'."""
    def cached_wsl(name: str) -> str | None:
        if name not in wsl_cache:
            wsl_cache[name] = find_wsl_tool(name, wsl_distro)
        return wsl_cache[name]

    if spec.env_kind == "win":
        p = find_win_tool(spec.tool_exe, win_env)
        return ("win", p) if p else (None, None)

    if spec.env_kind == "msys_or_wsl":
        exe = find_win_tool(spec.tool_exe + ".exe", win_env) or find_win_tool(spec.tool_exe, win_env)
        if exe:
            mode = "msys" if "msys64" in exe.lower() else "win"
            return (mode, exe)
        wp = cached_wsl(spec.tool_exe)
        return ("wsl", wp) if wp else (None, None)

    if spec.env_kind == "win_or_wsl":
        exe = find_win_tool(spec.tool_exe + ".exe", win_env) or find_win_tool(spec.tool_exe, win_env)
        if exe:
            return ("win", exe)
        wp = cached_wsl(spec.tool_exe)
        if wp:
            return ("wsl", wp)
        if spec.name == "zip":
            return ("builtin", "python:zipfile")
        return (None, None)

    if spec.env_kind == "wsl":
        if os.name != "nt":
            np = shutil.which(spec.tool_exe)
            return ("posix", np) if np else (None, None)
        wp = cached_wsl(spec.tool_exe)
        return ("wsl", wp) if wp else (None, None)

    return (None, None)


def run_checked(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    dry_run: bool = False,
) -> None:
    if dry_run:
        prefix = f"  [dry-run] (cwd={cwd})" if cwd else "  [dry-run]"
        print(prefix, subprocess.list2cmdline(cmd))
        return
    proc = run_capture(cmd, cwd=cwd, env=env)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={proc.returncode}): {subprocess.list2cmdline(cmd)}\n"
            f"stdout: {proc.stdout.strip()}\nstderr: {proc.stderr.strip()}"
        )


def build_wsl_cmd(wsl_distro: str, inner_cmd: list[str]) -> list[str]:
    return [
        "wsl",
        "-d",
        wsl_distro,
        "--",
        "env",
        "-i",
        f"PATH={WSL_CLEAN_PATH}",
        "HOME=/root",
        *inner_cmd,
    ]


def build_wsl_staged_cmd(
    wsl_distro: str,
    dest_wsl: str,
    ext: str,
    inner_cmd: list[str],
    out_token: str = "__MKFS_OUT__",
) -> list[str]:
    """Run WSL builder targeting Linux /tmp first (avoiding slow 9p random writes), then move to dest."""
    stage_path = f"/tmp/mkfs-stage-{os.getpid()}{ext}"
    cmd_replaced = [stage_path if tok == out_token else tok for tok in inner_cmd]
    # Zero-quote / zero-$ / zero-newline python3 wrapper so wsl.exe never mangles argv quoting.
    py_code = (
        "import os,shutil,subprocess,sys;"
        "d,s=sys.argv[1],sys.argv[2];"
        "(os.path.exists(s) and os.unlink(s));"
        "r=subprocess.run(sys.argv[3:]).returncode;"
        "shutil.move(s,d) if r==0 else (os.path.exists(s) and os.unlink(s));"
        "sys.exit(r)"
    )
    wrapper = ["/usr/bin/python3", "-c", py_code, dest_wsl, stage_path, *cmd_replaced]
    return build_wsl_cmd(wsl_distro, wrapper)


def estimate_ext_fs_params(src_bytes: int, file_count: int, dir_count: int) -> tuple[int, int]:
    """Compute conservative ext2/ext4 (size_mb, inode_count) to hold src cleanly."""
    entries = file_count + dir_count
    inodes = max(2048, entries + max(1024, entries // 4))
    inode_bytes = inodes * 256
    headroom = max(6 * 1024 * 1024, min(128 * 1024 * 1024, int(src_bytes * 0.08)))
    est_bytes = int(src_bytes * 1.12) + entries * 4096 + inode_bytes + headroom
    size_mb = max(8, math.ceil(est_bytes / (1024 * 1024)))
    return size_mb, inodes


def pack_one(
    spec: FormatSpec,
    src: Path,
    out: Path,
    *,
    win_env: dict[str, str],
    wsl_distro: str,
    wsl_cache: dict[str, str | None],
    src_stats: tuple[int, int, int],
    level: int | None,
    threads: int | None,
    force: bool,
    dry_run: bool,
    verify_exe: Path | None,
) -> dict[str, object]:
    if not src.is_dir():
        raise RuntimeError(f"Source directory does not exist: {src}")
    if out.exists():
        if not force:
            raise RuntimeError(f"Output already exists (pass -f/--force to overwrite): {out}")
        if not dry_run:
            out.unlink()
    if not dry_run:
        out.parent.mkdir(parents=True, exist_ok=True)

    mode, tool_path = resolve_tool_location(spec, win_env, wsl_distro, wsl_cache)
    if not mode or not tool_path:
        raise RuntimeError(f"Missing tool '{spec.tool_exe}' for format '{spec.name}'. Hint: {spec.install_hint}")

    src_bytes, file_count, dir_count = src_stats
    t0 = time.perf_counter()

    if spec.name == "dwarfs":
        lvl = 4 if level is None else level
        cmd = [tool_path, "-i", str(src), "-o", str(out), "-f", "-l", str(lvl), "--log-level", "warn"]
        if threads:
            cmd.extend(["-N", str(threads)])
        run_checked(cmd, env=win_env, dry_run=dry_run)

    elif spec.name in ("squashfs-lz4", "squashfs-zstd"):
        comp = "lz4" if spec.name == "squashfs-lz4" else "zstd"
        if mode == "wsl":
            inner = [tool_path, to_wsl_path(src), "__MKFS_OUT__", "-noappend", "-comp", comp, "-no-progress"]
            if threads:
                inner.extend(["-processors", str(threads)])
            run_checked(build_wsl_staged_cmd(wsl_distro, to_wsl_path(out), spec.ext, inner), dry_run=dry_run)
        else:
            cmd = [tool_path, str(src), str(out), "-noappend", "-comp", comp, "-no-progress"]
            if threads:
                cmd.extend(["-processors", str(threads)])
            run_checked(cmd, env=win_env, dry_run=dry_run)

    elif spec.name in ("erofs-lz4", "erofs-lz4hc", "erofs-raw"):
        flags = ["-x-1", "-d0"]
        if spec.name == "erofs-lz4":
            flags.append("-zlz4")
        elif spec.name == "erofs-lz4hc":
            lvl = 9 if level is None else level
            flags.append(f"-zlz4hc,level={lvl}")
        if mode == "wsl":
            inner = [tool_path, *flags, "__MKFS_OUT__", to_wsl_path(src)]
            run_checked(build_wsl_staged_cmd(wsl_distro, to_wsl_path(out), spec.ext, inner), dry_run=dry_run)
        else:
            cmd = [tool_path, *flags, str(out), str(src)]
            run_checked(cmd, env=win_env, dry_run=dry_run)

    elif spec.name in ("wim-lzx", "wim-xpress"):
        comp = "lzx" if spec.name == "wim-lzx" else "xpress"
        inner = [tool_path, "capture", to_wsl_path(src), "__MKFS_OUT__", src.name or "image", f"--compress={comp}", "--no-acls"]
        if threads:
            inner.append(f"--threads={threads}")
        run_checked(build_wsl_staged_cmd(wsl_distro, to_wsl_path(out), spec.ext, inner), dry_run=dry_run)

    elif spec.name == "iso":
        iso_args = ["-as", "mkisofs", "-R", "-J", "-joliet-long", "-iso-level", "3"]
        if mode == "wsl":
            inner = [tool_path, *iso_args, "-o", "__MKFS_OUT__", to_wsl_path(src)]
            run_checked(build_wsl_staged_cmd(wsl_distro, to_wsl_path(out), spec.ext, inner), dry_run=dry_run)
        elif mode == "msys":
            cmd = [tool_path, *iso_args, "-o", to_msys_path(out), to_msys_path(src)]
            run_checked(cmd, env=win_env, dry_run=dry_run)
        else:
            cmd = [tool_path, *iso_args, "-o", str(out), str(src)]
            run_checked(cmd, env=win_env, dry_run=dry_run)

    elif spec.name in ("ext4", "ext2"):
        size_mb, inodes = estimate_ext_fs_params(src_bytes, file_count, dir_count)
        if mode == "wsl":
            fs_flags = ["-q", "-F", "-m", "0", "-N", str(inodes), "-d", to_wsl_path(src)]
            inner = ([tool_path, "-t", "ext2", *fs_flags, "__MKFS_OUT__", f"{size_mb}M"]
                     if spec.name == "ext2"
                     else [tool_path, *fs_flags, "__MKFS_OUT__", f"{size_mb}M"])
            run_checked(build_wsl_staged_cmd(wsl_distro, to_wsl_path(out), spec.ext, inner), dry_run=dry_run)
        else:
            fs_flags = ["-q", "-F", "-m", "0", "-N", str(inodes), "-d", str(src)]
            cmd = ([tool_path, "-t", "ext2", *fs_flags, str(out), f"{size_mb}M"]
                   if spec.name == "ext2"
                   else [tool_path, *fs_flags, str(out), f"{size_mb}M"])
            run_checked(cmd, env=win_env, dry_run=dry_run)

    elif spec.name == "vhdx-ext4":
        size_mb, inodes = estimate_ext_fs_params(src_bytes, file_count, dir_count)
        mkfs_ext4 = find_wsl_tool("mkfs.ext4", wsl_distro) or find_wsl_tool("mke2fs", wsl_distro)
        if not mkfs_ext4:
            raise RuntimeError("Missing mkfs.ext4/mke2fs in WSL for vhdx-ext4 (install e2fsprogs)")
        py_code = (
            "import os,shutil,subprocess,sys,tempfile;"
            "mk,inodes,src,mb,qi,dst=sys.argv[1:7];"
            "td=tempfile.mkdtemp(prefix=chr(109)+chr(107));"
            "raw=os.path.join(td,chr(114));"
            "vh=os.path.join(td,chr(118));"
            "rc=subprocess.run([mk,chr(45)+chr(113),chr(45)+chr(70),chr(45)+chr(109),chr(48),chr(45)+chr(78),inodes,chr(45)+chr(100),src,raw,mb+chr(77)]).returncode;"
            "rc=subprocess.run([qi,chr(99)+chr(111)+chr(110)+chr(118)+chr(101)+chr(114)+chr(116),chr(45)+chr(102),chr(114)+chr(97)+chr(119),chr(45)+chr(79),chr(118)+chr(104)+chr(100)+chr(120),chr(45)+chr(111),chr(115)+chr(117)+chr(98)+chr(102)+chr(111)+chr(114)+chr(109)+chr(97)+chr(116)+chr(61)+chr(100)+chr(121)+chr(110)+chr(97)+chr(109)+chr(105)+chr(99),raw,vh]).returncode if rc==0 else rc;"
            "shutil.copyfile(vh,dst) if rc==0 else None;"
            "shutil.rmtree(td,ignore_errors=True);"
            "sys.exit(rc)"
        )
        wrapper = [
            "/usr/bin/python3", "-c", py_code,
            mkfs_ext4, str(inodes), to_wsl_path(src), str(size_mb), tool_path, to_wsl_path(out),
        ]
        run_checked(build_wsl_cmd(wsl_distro, wrapper), dry_run=dry_run)

    elif spec.name == "vhdx-ntfs":
        import tempfile
        size_mb, _ = estimate_ext_fs_params(src_bytes, file_count, dir_count)
        size_mb = max(32, size_mb)
        out_abs = out.resolve()
        if dry_run:
            print(f"  [dry-run] diskpart create vdisk file=\"{out_abs}\" maximum={size_mb} type=expandable -> NTFS -> robocopy -> detach")
        else:
            mnt_dir = Path(tempfile.mkdtemp(prefix="plyfs_vhdx_mnt_"))
            dp_create = Path(tempfile.mkstemp(prefix="plyfs_dp_create_", suffix=".txt")[1])
            dp_detach = Path(tempfile.mkstemp(prefix="plyfs_dp_detach_", suffix=".txt")[1])
            try:
                dp_create.write_text(
                    f'create vdisk file="{out_abs}" maximum={size_mb} type=expandable\n'
                    f'select vdisk file="{out_abs}"\n'
                    f'attach vdisk\n'
                    f'convert gpt\n'
                    f'create partition primary\n'
                    f'format fs=ntfs quick label="PLYFS_VHDX"\n'
                    f'assign mount="{mnt_dir}"\n',
                    encoding="utf-8",
                )
                dp_detach.write_text(
                    f'select vdisk file="{out_abs}"\n'
                    f'detach vdisk\n',
                    encoding="utf-8",
                )
                run_checked([tool_path, "/s", str(dp_create)], env=win_env, dry_run=False)
                # robocopy returns 0..7 for success
                rproc = run_capture(
                    ["robocopy", str(src), str(mnt_dir), "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NC", "/NS", "/NP"],
                    env=win_env,
                )
                if rproc.returncode >= 8:
                    raise RuntimeError(f"robocopy into VHDX failed (rc={rproc.returncode}): {rproc.stdout} {rproc.stderr}")
            finally:
                run_capture([tool_path, "/s", str(dp_detach)], env=win_env)
                dp_create.unlink(missing_ok=True)
                dp_detach.unlink(missing_ok=True)
                shutil.rmtree(mnt_dir, ignore_errors=True)

    elif spec.name in ("7z", "zip"):
        fmt = "7z" if spec.name == "7z" else "zip"
        if mode == "builtin":
            if dry_run:
                print(f"  [dry-run] python zipfile -> {out}")
            else:
                import zipfile
                with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for root_d, _, files in os.walk(src):
                        for fn in files:
                            fp = Path(root_d) / fn
                            zf.write(fp, fp.relative_to(src).as_posix())
        elif mode == "wsl":
            inner = [tool_path, "a", f"-t{fmt}", "-y", "-bd", to_wsl_path(out), "."]
            # For WSL 7z, pack contents of src without nesting the folder name itself.
            shell_cmd = ["sh", "-lc", f'cd "$1" && exec "$2" a -t{fmt} -y -bd "$3" .', "sh", to_wsl_path(src), tool_path, to_wsl_path(out)]
            run_checked(build_wsl_cmd(wsl_distro, shell_cmd), dry_run=dry_run)
        else:
            # 7z packs contents cleanly when invoked with cwd=src and target='.'
            cmd = [tool_path, "a", f"-t{fmt}", "-y", "-bd"]
            if level is not None:
                cmd.append(f"-mx={level}")
            cmd.extend([str(out.resolve()), "."])
            run_checked(cmd, cwd=src, env=win_env, dry_run=dry_run)
    else:
        raise RuntimeError(f"Unhandled format: {spec.name}")

    elapsed_s = time.perf_counter() - t0
    out_bytes = 0 if dry_run else out.stat().st_size
    ratio = (out_bytes / src_bytes * 100.0) if (not dry_run and src_bytes > 0) else 0.0

    inspect_info: dict[str, object] = {"ran": False}
    if verify_exe and not dry_run:
        inspect_env = augmented_win_env([verify_exe.parent])
        iproc = run_capture([str(verify_exe), "inspect", str(out), "--json"], env=inspect_env)
        parsed = {}
        if iproc.returncode == 0:
            try:
                parsed = json.loads(iproc.stdout)
            except json.JSONDecodeError:
                parsed = {}
        root_fs = parsed.get("root_filesystem") if isinstance(parsed, dict) else {}
        if not isinstance(root_fs, dict):
            root_fs = {}
        inspect_info = {
            "ran": True,
            "ok": iproc.returncode == 0 and bool(parsed.get("ok")) and bool(root_fs.get("detected")),
            "backend": root_fs.get("backend") or "",
            "plugin": root_fs.get("plugin") or "",
        }
        if not inspect_info["ok"]:
            raise RuntimeError(
                f"plyfs inspect failed for {out} (rc={iproc.returncode}): {iproc.stdout} {iproc.stderr}"
            )

    return {
        "format": spec.name,
        "output": str(out),
        "mode": mode,
        "tool": tool_path,
        "src_bytes": src_bytes,
        "out_bytes": out_bytes,
        "ratio_pct": round(ratio, 2),
        "elapsed_s": round(elapsed_s, 3),
        "inspect": inspect_info,
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    win_env = augmented_win_env()
    wsl_cache: dict[str, str | None] = {}
    plyfs_exe = find_plyfs_exe(args.plyfs_exe, win_env)

    rows = []
    for spec in FORMATS:
        mode, path = resolve_tool_location(spec, win_env, args.wsl_distro, wsl_cache)
        rows.append({
            "format": spec.name,
            "ext": spec.ext,
            "ready": bool(mode and path),
            "mode": mode or "missing",
            "tool": path or "",
            "hint": "" if (mode and path) else spec.install_hint,
        })

    payload = {
        "wsl_distro": args.wsl_distro,
        "plyfs_exe": str(plyfs_exe) if plyfs_exe else "",
        "formats": rows,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(f"plyfs CLI        : {plyfs_exe or 'NOT FOUND (inspect verification disabled)'}")
    print(f"WSL distro       : {args.wsl_distro}")
    print()
    print(f"{'Format':<15} {'Status':<8} {'Mode':<8} {'Tool / Install Hint'}")
    print("-" * 78)
    for r in rows:
        status = "OK" if r["ready"] else "MISSING"
        detail = r["tool"] if r["ready"] else r["hint"]
        print(f"{r['format']:<15} {status:<8} {r['mode']:<8} {detail}")
    return 0


def cmd_formats(_args: argparse.Namespace) -> int:
    print(f"{'Format':<15} {'Aliases':<18} {'Ext':<15} {'Description'}")
    print("-" * 88)
    for spec in FORMATS:
        aliases = ",".join(spec.aliases) if spec.aliases else "-"
        print(f"{spec.name:<15} {aliases:<18} {spec.ext:<15} {spec.description}")
    return 0


def parse_formats_arg(raw: str) -> list[FormatSpec]:
    if raw == "fast":
        names = DEFAULT_MATRIX_FAST
    elif raw == "all":
        names = DEFAULT_MATRIX_ALL
    else:
        names = [x.strip() for x in raw.split(",") if x.strip()]
    specs: list[FormatSpec] = []
    seen: set[str] = set()
    for n in names:
        key = n.lower()
        if key not in FORMAT_MAP:
            raise ValueError(f"Unknown format '{n}'. Run 'formats' to inspect supported names.")
        sp = FORMAT_MAP[key]
        if sp.name not in seen:
            seen.add(sp.name)
            specs.append(sp)
    return specs


def cmd_pack(args: argparse.Namespace) -> int:
    key = args.format.lower()
    if key not in FORMAT_MAP:
        print(f"error: unknown format '{args.format}'", file=sys.stderr)
        return 2
    spec = FORMAT_MAP[key]
    src = Path(args.source).resolve()
    if not src.is_dir():
        print(f"error: source directory does not exist: {src}", file=sys.stderr)
        return 2
    out = Path(args.output).resolve() if args.output else (src.parent / f"{src.name}{spec.ext}").resolve()

    win_env = augmented_win_env()
    wsl_cache: dict[str, str | None] = {}
    verify_exe = None if args.no_inspect else find_plyfs_exe(args.plyfs_exe, win_env)
    src_stats = scan_tree_stats(src)

    res = pack_one(
        spec,
        src,
        out,
        win_env=win_env,
        wsl_distro=args.wsl_distro,
        wsl_cache=wsl_cache,
        src_stats=src_stats,
        level=args.level,
        threads=args.threads,
        force=args.force,
        dry_run=args.dry_run,
        verify_exe=verify_exe,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        insp = res["inspect"]
        insp_s = f"inspect=OK({insp['backend']})" if insp.get("ran") else "inspect=skipped"
        print(
            f"[OK] {res['format']} -> {res['output']} | "
            f"{res['out_bytes'] / (1024 * 1024):.2f} MiB ({res['ratio_pct']}%) | "
            f"{res['elapsed_s']}s | {insp_s}"
        )
    return 0


def cmd_matrix(args: argparse.Namespace) -> int:
    src = Path(args.source).resolve()
    if not src.is_dir():
        print(f"error: source directory does not exist: {src}", file=sys.stderr)
        return 2
    try:
        specs = parse_formats_arg(args.formats)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out_dir).resolve() if args.out_dir else (src.parent / f"{src.name}_images").resolve()
    stem = args.name or src.name
    win_env = augmented_win_env()
    wsl_cache: dict[str, str | None] = {}
    verify_exe = None if args.no_inspect else find_plyfs_exe(args.plyfs_exe, win_env)
    src_stats = scan_tree_stats(src)
    src_bytes, file_count, dir_count = src_stats

    results = []
    failures = 0
    total_specs = len(specs)
    for idx, spec in enumerate(specs, start=1):
        out_path = out_dir / f"{stem}{spec.ext}"
        print(f"[{idx}/{total_specs}] packing {spec.name} -> {out_path.name} ...", file=sys.stderr, flush=True)
        try:
            res = pack_one(
                spec,
                src,
                out_path,
                win_env=win_env,
                wsl_distro=args.wsl_distro,
                wsl_cache=wsl_cache,
                src_stats=src_stats,
                level=args.level,
                threads=args.threads,
                force=args.force,
                dry_run=args.dry_run,
                verify_exe=verify_exe,
            )
            results.append({"ok": True, **res})
            print(
                f"[{idx}/{total_specs}] done {spec.name}: "
                f"{res['out_bytes'] / (1024 * 1024):.1f} MiB in {res['elapsed_s']:.2f}s",
                file=sys.stderr,
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001
            failures += 1
            results.append({"ok": False, "format": spec.name, "output": str(out_path), "error": str(exc)})
            print(f"[{idx}/{total_specs}] FAILED {spec.name}: {exc}", file=sys.stderr, flush=True)

    summary = {
        "source": str(src),
        "src_bytes": src_bytes,
        "files": file_count,
        "dirs": dir_count,
        "out_dir": str(out_dir),
        "failures": failures,
        "results": results,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 1 if failures else 0

    print(f"Source: {src} ({file_count} files, {dir_count} dirs, {src_bytes / (1024 * 1024):.2f} MiB)")
    print(f"{'Format':<15} {'Status':<7} {'Out MiB':>9} {'Ratio':>8} {'Time':>7} {'Backend':<10} {'Output'}")
    print("-" * 92)
    for r in results:
        if r["ok"]:
            out_mb = f"{r['out_bytes'] / (1024 * 1024):.2f}"
            ratio = f"{r['ratio_pct']:.1f}%"
            t_s = f"{r['elapsed_s']:.2f}s"
            insp = r.get("inspect", {})
            backend = insp.get("backend") if insp.get("ran") else "-"
            print(f"{r['format']:<15} {'OK':<7} {out_mb:>9} {ratio:>8} {t_s:>7} {str(backend):<10} {r['output']}")
        else:
            print(f"{r['format']:<15} {'FAIL':<7} {'-':>9} {'-':>8} {'-':>7} {'-':<10} {r['error']}")
    return 1 if failures else 0


def cmd_diff_vhdx(args: argparse.Namespace) -> int:
    """Create a Differencing VHDX backed by a read-only parent VHDX (Windows diskpart)."""
    parent = Path(args.parent).resolve()
    child = Path(args.output).resolve()
    if not parent.is_file():
        print(f"error: parent VHDX not found: {parent}", file=sys.stderr)
        return 2
    if child.exists():
        if not args.force:
            print(f"error: output already exists (pass -f to overwrite): {child}", file=sys.stderr)
            return 2
        if not args.dry_run:
            child.unlink()
    child.parent.mkdir(parents=True, exist_ok=True)

    win_env = augmented_win_env()
    diskpart = find_win_tool("diskpart.exe", win_env)
    if not diskpart:
        print("error: diskpart.exe not found (Windows host required for native Differencing VHDX)", file=sys.stderr)
        return 2

    script_body = f'create vdisk file="{child}" parent="{parent}"\n'
    if args.dry_run:
        print(f"[dry-run] diskpart /s <script>:\n{script_body.strip()}")
        return 0

    import tempfile
    dp_script = Path(tempfile.mkstemp(prefix="plyfs_dp_diff_", suffix=".txt")[1])
    try:
        dp_script.write_text(script_body, encoding="utf-8")
        run_checked([diskpart, "/s", str(dp_script)], env=win_env, dry_run=False)
    finally:
        dp_script.unlink(missing_ok=True)
    print(f"[OK] differencing VHDX created: {child} -> parent: {parent}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mkfs-tool", description="Unified image builder scaffold for plyfs")
    p.add_argument("--wsl-distro", default=DEFAULT_WSL_DISTRO, help=f"WSL distro name (default: {DEFAULT_WSL_DISTRO})")
    p.add_argument(
        "--plyfs-exe",
        "--union-exe",
        dest="plyfs_exe",
        default=None,
        help="Path to plyfs.exe for inspect verification",
    )

    sub = p.add_subparsers(dest="subcmd", required=True)

    sp_doc = sub.add_parser("doctor", help="Check tool availability across Windows/MSYS2/WSL")
    sp_doc.add_argument("--json", action="store_true")
    sp_doc.set_defaults(func=cmd_doctor)

    sp_fmt = sub.add_parser("formats", help="List supported target formats")
    sp_fmt.set_defaults(func=cmd_formats)

    sp_pack = sub.add_parser("pack", help="Pack one directory into a single image/archive")
    sp_pack.add_argument("source", help="Source directory path")
    sp_pack.add_argument("-t", "--format", required=True, help="Target format (e.g. dwarfs, squashfs-lz4, erofs, wim, iso, ext4)")
    sp_pack.add_argument("-o", "--output", default=None, help="Output image path (default: next to source)")
    sp_pack.add_argument("-l", "--level", type=int, default=None, help="Compression level override")
    sp_pack.add_argument("-j", "--threads", type=int, default=None, help="Worker thread count override")
    sp_pack.add_argument("-f", "--force", "--overwrite", action="store_true", help="Overwrite existing output file")
    sp_pack.add_argument("--no-inspect", action="store_true", help="Skip plyfs inspect verification")
    sp_pack.add_argument("--dry-run", action="store_true", help="Print commands without executing")
    sp_pack.add_argument("--json", action="store_true")
    sp_pack.set_defaults(func=cmd_pack)

    sp_mat = sub.add_parser("matrix", help="Pack one directory into multiple formats for comparison")
    sp_mat.add_argument("source", help="Source directory path")
    sp_mat.add_argument("-t", "--formats", default="fast", help="Comma list or preset: fast | all (default: fast)")
    sp_mat.add_argument("-d", "--out-dir", default=None, help="Output directory (default: <src>_images)")
    sp_mat.add_argument("-n", "--name", default=None, help="Output filename stem (default: source dir name)")
    sp_mat.add_argument("-l", "--level", type=int, default=None, help="Compression level override")
    sp_mat.add_argument("-j", "--threads", type=int, default=None, help="Worker thread count override")
    sp_mat.add_argument("-f", "--force", "--overwrite", action="store_true", help="Overwrite existing output files")
    sp_mat.add_argument("--no-inspect", action="store_true", help="Skip plyfs inspect verification")
    sp_mat.add_argument("--dry-run", action="store_true", help="Print commands without executing")
    sp_mat.add_argument("--json", action="store_true")
    sp_mat.set_defaults(func=cmd_matrix)

    sp_diff = sub.add_parser("diff-vhdx", help="Create a Windows native Differencing VHDX backed by a parent VHDX (requires Admin)")
    sp_diff.add_argument("parent", help="Parent base .vhdx file path")
    sp_diff.add_argument("output", help="Child differencing .vhdx/.avhdx file path")
    sp_diff.add_argument("-f", "--force", "--overwrite", action="store_true", help="Overwrite existing output file")
    sp_diff.add_argument("--dry-run", action="store_true", help="Print diskpart command without executing")
    sp_diff.set_defaults(func=cmd_diff_vhdx)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
