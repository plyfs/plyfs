#!/usr/bin/env python3
"""Build a self-contained platform wheel for `plyfs` (py3-none-<plat>.whl).

Bundles `plyfs-sdk` + `plyfs` core runtime shared libraries into `plyfs/_libs/`
inside a clean temporary staging copy (never mutates the source tree) so a single
`py3-none-<platform>` wheel works across Python 3.9+ without any C compiler.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG_SRC = HERE / "plyfs"
PYPROJECT = HERE / "pyproject.toml"
README = HERE / "README.md"
REPO_ROOT = HERE.parent.parent

WIN_REQUIRED_DLLS = (
    "plyfs-sdk.dll",
    "plyfs.dll",
    "plyfs-overlay.dll",
)
WIN_OPTIONAL_RUNTIME_DLLS = (
    "libgcc_s_seh-1.dll",
    "libstdc++-6.dll",
    "libwinpthread-1.dll",
    "libbz2-1.dll",
    "liblzma-5.dll",
    "libzstd.dll",
    "zlib1.dll",
    "libz-1.dll",
    "liblz4.dll",
    "libssh2-1.dll",
    "libcrypto-3-x64.dll",
    "libcrypto-4-x64.dll",
)


def read_version() -> str:
    for line in PYPROJECT.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s.startswith("version") and "=" in s:
            return s.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError(f"cannot find version in {PYPROJECT}")


def default_plat_name() -> str:
    mach = platform.machine().lower()
    if sys.platform == "win32":
        return "win_amd64" if mach in ("amd64", "x86_64") else f"win_{mach}"
    if sys.platform == "darwin":
        return "macosx_13_0_universal2"
    arch = "x86_64" if mach in ("x86_64", "amd64") else "aarch64"
    return f"manylinux_2_28_{arch}"


def collect_native_libs(prefix: Path) -> list[tuple[Path, str]]:
    """Return list of (source_path, rel_path_under__libs)."""
    found: list[tuple[Path, str]] = []
    if sys.platform == "win32":
        bin_dir = prefix / "bin" if (prefix / "bin").is_dir() else prefix
        for name in WIN_REQUIRED_DLLS:
            p = bin_dir / name
            if not p.is_file():
                raise FileNotFoundError(f"missing required Windows library: {p}")
            found.append((p, name))
        for name in WIN_OPTIONAL_RUNTIME_DLLS:
            p = bin_dir / name
            if p.is_file():
                found.append((p, name))
    elif sys.platform == "darwin":
        lib_dir = prefix / "lib" if (prefix / "lib").is_dir() else prefix
        for name in ("libplyfs-sdk.dylib", "libplyfs.dylib"):
            p = lib_dir / name
            if not p.is_file():
                raise FileNotFoundError(f"missing required macOS library: {p}")
            found.append((p, name))
    else:
        lib_dir = prefix / "lib" if (prefix / "lib").is_dir() else prefix
        for name in ("libplyfs-sdk.so", "libplyfs.so"):
            p = lib_dir / name
            if not p.is_file():
                raise FileNotFoundError(f"missing required Linux library: {p}")
            found.append((p, name))
    return found


def build_wheel(prefix: Path, out_dir: Path, plat_name: str, version: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    libs = collect_native_libs(prefix)
    whl_name = f"plyfs-{version}-py3-none-{plat_name}.whl"
    whl_path = out_dir / whl_name
    dist_info = f"plyfs-{version}.dist-info"

    records: list[tuple[str, str, int]] = []

    def add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
        info = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        zf.writestr(info, data)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        records.append((arcname, f"sha256={digest}", len(data)))

    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        # 1. Pure-Python package files
        for py in sorted(PKG_SRC.rglob("*.py")):
            if "__pycache__" in py.parts:
                continue
            rel = py.relative_to(HERE).as_posix()
            add_bytes(zf, rel, py.read_bytes())

        # 2. Bundled native SDK libraries under plyfs/_libs/
        for src_path, lib_rel in libs:
            add_bytes(zf, f"plyfs/_libs/{lib_rel}", src_path.read_bytes())

        # 3. License + dist-info metadata
        lic_path = REPO_ROOT / "LICENSE"
        if lic_path.is_file():
            add_bytes(zf, f"{dist_info}/LICENSE", lic_path.read_bytes())

        readme_text = README.read_text(encoding="utf-8") if README.is_file() else ""
        metadata = (
            "Metadata-Version: 2.1\n"
            "Name: plyfs\n"
            f"Version: {version}\n"
            "Summary: Zero-driver archive & disk image VFS reader, cross-platform mounter, SimpleFS, and fusepy bindings for PlyFS\n"
            "Home-page: https://plyfs.github.io\n"
            "License: MIT\n"
            "Requires-Python: >=3.9\n"
            "Description-Content-Type: text/markdown\n\n"
            f"{readme_text}\n"
        ).encode("utf-8")
        add_bytes(zf, f"{dist_info}/METADATA", metadata)

        wheel_meta = (
            "Wheel-Version: 1.0\n"
            "Generator: plyfs-build-wheel\n"
            "Root-Is-Purelib: false\n"
            f"Tag: py3-none-{plat_name}\n"
        ).encode("utf-8")
        add_bytes(zf, f"{dist_info}/WHEEL", wheel_meta)
        add_bytes(zf, f"{dist_info}/top_level.txt", b"plyfs\n")

        record_lines = [f"{arc},{h},{sz}" for arc, h, sz in records]
        record_lines.append(f"{dist_info}/RECORD,,")
        zf.writestr(f"{dist_info}/RECORD", ("\n".join(record_lines) + "\n").encode("utf-8"))

    return whl_path


def smoke_test_wheel(whl_path: Path, demo_image: Path) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="plyfs-whl-smoke-"))
    try:
        site_dir = tmp / "site"
        with zipfile.ZipFile(whl_path, "r") as zf:
            zf.extractall(site_dir)

        env = os.environ.copy()
        env.pop("PLYFS_SDK_LIB", None)
        env.pop("PLYFS_DLL_DIRS", None)
        env["PYTHONPATH"] = str(site_dir)

        code = (
            "import sys, plyfs\n"
            "from pathlib import Path\n"
            "print('wheel_file:', plyfs.__file__)\n"
            "print('py_version:', plyfs.__version__, 'sdk_version:', plyfs.sdk_version())\n"
            "assert '_libs' in str(Path(plyfs.__file__).parent / '_libs')\n"
            "with plyfs.open(sys.argv[1]) as fs:\n"
            "    text = fs.read_text('/HELLO.TXT').strip()\n"
            "    print('format:', fs.format, 'HELLO.TXT:', text)\n"
            "    assert 'Hello from plyfs' in text\n"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, r'{site_dir}');\n" + code, str(demo_image)],
            cwd=str(tmp),
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"wheel smoke test failed:\n{proc.stdout}\n{proc.stderr}")
        print(proc.stdout.strip())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--install-prefix", required=True, type=Path, help="PlyFS install prefix containing bin/ or lib/")
    ap.add_argument("--out-dir", default=HERE / "dist", type=Path, help="Output directory for built .whl")
    ap.add_argument("--plat-name", default=default_plat_name(), help="PEP 425 platform tag (e.g. win_amd64)")
    ap.add_argument("--version", default=read_version(), help="Wheel version (default from pyproject.toml)")
    ap.add_argument("--smoke-test", action="store_true", help="Extract wheel in isolated dir and verify VFS open")
    args = ap.parse_args()

    whl = build_wheel(args.install_prefix.resolve(), args.out_dir.resolve(), args.plat_name, args.version)
    print(f"Built wheel: {whl} ({whl.stat().st_size:,} bytes)")
    if args.smoke_test:
        demo = REPO_ROOT / "assets" / "demo-qcow2-iso.qcow2"
        smoke_test_wheel(whl, demo)
        print("PASS: isolated wheel smoke test succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
