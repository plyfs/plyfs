"""Install one release wheel outside the checkout and read the shipped QCOW2 example."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv


def check_installed(frontend):
    from importlib.metadata import version
    import plyfs

    assert version("plyfs") == plyfs.__version__
    assert plyfs.sdk_version() == plyfs.__version__.split("rc")[0]
    sample = Path(__file__).resolve().parents[2] / "assets/demo-qcow2-iso.qcow2"
    with plyfs.open(str(sample) + "#part=1") as fs:
        assert "Hello from plyfs" in fs.read_text("/HELLO.TXT")
    if frontend:
        class HelloFS(plyfs.SimpleFS):
            def readdir(self, path):
                if path == "/":
                    return ["hello.txt"]
                raise FileNotFoundError(path)

            def read(self, path, size, offset):
                if path != "/hello.txt":
                    raise FileNotFoundError(path)
                return b"wheel mount OK"[offset:offset + size]

        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "mnt"
            target.mkdir()
            with plyfs.mount(HelloFS(), target, frontend=frontend) as handle:
                assert handle.is_running
                assert (target / "hello.txt").read_bytes() == b"wheel mount OK"
        print(f"Mounted, read and unmounted via {frontend}")
    print(f"Installed {plyfs.__version__} from {Path(plyfs.__file__).parent}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheels", type=Path, nargs="?")
    parser.add_argument("--frontend", help="Also mount a SimpleFS on this prepared host")
    parser.add_argument("--installed", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.installed:
        return check_installed(args.frontend)
    if not args.wheels:
        parser.error("supply the release wheel directory")
    wheel, = args.wheels.resolve().glob("*.whl")
    with tempfile.TemporaryDirectory(prefix="plyfs-wheel-smoke-") as tmp:
        root = Path(tmp)
        venv.EnvBuilder(with_pip=True).create(root)
        python = root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        env = os.environ.copy()
        for key in ("PYTHONPATH", "PLYFS_SDK_LIB", "PLYFS_PLUGIN_DIR", "LD_LIBRARY_PATH",
                    "DYLD_LIBRARY_PATH", "PLYFS_MINGW_BIN"):
            env.pop(key, None)
        subprocess.run([python, "-Im", "pip", "install", "--no-deps", "--no-index", wheel],
                       check=True, cwd=root, env=env)
        check = [python, "-I", Path(__file__).resolve(), "--installed"]
        if args.frontend:
            check.extend(["--frontend", args.frontend])
        subprocess.run(check, check=True, cwd=root, env=env)


if __name__ == "__main__":
    main()
