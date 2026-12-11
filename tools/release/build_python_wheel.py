"""Build the Python wheel from the same native prefix as the public MIT release."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--version", required=True, help="Native release version, e.g. 0.3.5 or 0.3.5-rc1")
    parser.add_argument("--extra-notices", type=Path, help="Distribution notices for libraries bundled by wheel repair")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    prefix = args.prefix.resolve()
    version = re.fullmatch(r"(\d+\.\d+\.\d+)(?:-rc(\d+))?", args.version)
    if not version:
        parser.error("expected X.Y.Z or X.Y.Z-rcN")
    pyversion = args.version.replace("-rc", "rc")
    with tempfile.TemporaryDirectory(prefix="plyfs-wheel-") as tmp:
        project = Path(tmp)
        source = repo / "bindings/python"
        for name in ("README.md", "setup.py", "pyproject.toml"):
            shutil.copy2(source / name, project / name)
        shutil.copytree(source / "plyfs", project / "plyfs", ignore=shutil.ignore_patterns("__pycache__", "_libs"))
        version_file = project / "plyfs/_version.py"
        if version_file.read_text().strip() != f'__version__ = "{version[1]}"':
            parser.error("release version does not match Python source version")
        version_file.write_text(f'__version__ = "{pyversion}"\n')
        libs = project / "plyfs/_libs"
        libs.mkdir()
        shutil.copy2(repo / "LICENSE", project / "LICENSE")
        if sys.platform == "win32":
            manifest = json.loads((prefix / "release-manifest.json").read_text(encoding="utf-8-sig"))
            if manifest["package_mode"] != "mit-only":
                parser.error("use the verified MIT release prefix, not a Full or developer build")
            for name in ("plyfs-sdk.dll", "plyfs.dll"):
                if not (prefix / "bin" / name).is_file():
                    parser.error(f"MIT package is missing {name}")
            for dll in (prefix / "bin").glob("*.dll"):
                shutil.copy2(dll, libs / dll.name)
            shutil.copytree(prefix / "bin/plugins", libs / "plugins")
        else:
            ext = "dylib" if sys.platform == "darwin" else "so"
            for stem in ("libplyfs", "libplyfs-sdk"):
                name = f"{stem}.{ext}"
                shutil.copy2(prefix / "lib" / name, libs / name)
            if sys.platform == "darwin":
                (project / "setup.cfg").write_text("[bdist_wheel]\nplat_name=macosx_13_0_universal2\n")
        if (prefix / "licenses").is_dir():
            shutil.copytree(prefix / "licenses", libs / "licenses")
        if (prefix / "THIRD_PARTY_NOTICES.txt").is_file():
            shutil.copy2(prefix / "THIRD_PARTY_NOTICES.txt", libs)
        if args.extra_notices:
            shutil.copytree(args.extra_notices, libs / "licenses/distribution")
        subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir",
                        str(args.out.resolve()), str(project)], check=True)


if __name__ == "__main__":
    main()
