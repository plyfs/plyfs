"""Native-image integration tests for tools/plyfs-env.py. No driver or mount needed."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


CLI = Path(__file__).resolve().parents[1] / "tools" / "plyfs-env.py"


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.store = self.root / "env store"
        self.source = self.root / "node_modules"
        self.source.mkdir()
        self.config = self.root / ".cowgit.toml"
        self.original = (
            b'# workspace\r\n[env.js] # keep\r\npath = "old"\r\n'
            b'source = "old.dwarfs"\r\ncustom = true\r\n'
            b'[env.python]\r\nimage = "venv.erofs"\r\n[build]\r\njobs = 3\r\n'
        )
        self.config.write_bytes(self.original)
        self.bind = ("--bind", self.root, "--name", "js", "--mount", "app/node_modules")

    def cli(self, *args, fail=False, store=None):
        result = subprocess.run(
            [sys.executable, CLI, *args], capture_output=True, encoding="utf-8",
            env=dict(os.environ, PLYFS_ENV_STORE=str(store or self.store)),
        )
        if fail:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("error:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout) if "--json" in args else result.stdout

    def test_invalid_inputs_leave_config_unchanged(self):
        for bad in ("/absolute", "dir/../pkg", ".GIT/objects", "file:stream", "pkg.wh"):
            with self.subTest(mount=bad):
                self.cli("seal", self.source, "--bind", self.root, "--mount", bad, fail=True)
        self.cli("seal", self.source, *self.bind, store=self.source / "sub", fail=True)
        (self.source / ".opaque").touch()
        self.assertIn("reserved overlay", self.cli("seal", self.source, *self.bind, fail=True))
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_link_is_not_followed(self):
        try:
            (self.source / "link").symlink_to(self.config)
        except OSError as exc:
            self.skipTest(f"cannot create symlinks on this host: {exc}")
        self.assertIn("symlink", self.cli("seal", self.source, *self.bind, fail=True))
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_empty_directory_needs_no_image(self):
        (self.source / "empty").mkdir()
        result = self.cli("seal", self.source, "--json")
        self.assertEqual((result["files"], result["dirs"], result["segments"]), (0, 1, 0))
        self.assertIn("\tempty\n", Path(result["manifest"]).read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("mkdwarfs"), "requires mkdwarfs on PATH")
    def test_incremental_seal_and_rebind(self):
        package = self.source / "包"
        package.mkdir()
        script = package / "index.js"
        script.write_bytes(b"abc")
        duplicate = self.source / "copy"
        duplicate.write_bytes(b"abc")
        (package / "large").write_bytes(b"x" * (1024 * 1024 + 1))
        (package / "empty").touch()
        first = self.cli("seal", self.source, *self.bind, "--json")
        self.assertEqual((first["files"], first["new_objects"], first["reused_files"]), (4, 3, 1))
        old = Path(first["manifest"])
        old_index = old.read_bytes()
        image, = old.parent.glob("*.dwarfs")
        old_image = image.read_bytes()
        config = self.config.read_bytes()
        self.assertIn(b'[env.js] # keep\r\nmount = "app/node_modules"\r\n', config)
        self.assertIn(first["manifest"].encode(), config)
        self.assertTrue(config.endswith(self.original[self.original.index(b"custom"):]))
        self.assertNotIn(b"old.dwarfs", config)
        repeat = self.cli("seal", self.source, "--json")
        self.assertEqual(repeat["manifest"], first["manifest"])
        self.assertEqual(repeat["added_image_bytes"], 0)

        # A same-size edit with the same timestamp must change the object ID.
        before = script.stat()
        script.write_bytes(b"xyz")
        os.utime(script, ns=(before.st_atime_ns, before.st_mtime_ns))
        second = self.cli("seal", self.source, *self.bind, "--json")
        self.assertNotEqual(second["manifest"], first["manifest"])
        self.assertEqual((second["new_objects"], second["segments"]), (1, 2))
        self.assertGreater(second["added_image_bytes"], 0)
        self.assertEqual(old.read_bytes(), old_index)
        self.assertEqual(image.read_bytes(), old_image)
        self.assertIn(second["manifest"].encode(), self.config.read_bytes())
        self.assertNotIn(first["manifest"].encode(), self.config.read_bytes())

        duplicate.unlink()
        script.rename(package / "renamed.js")
        third = self.cli("seal", self.source, "--json")
        self.assertEqual(third["added_image_bytes"], 0)
        current = Path(third["manifest"]).read_text(encoding="utf-8")
        self.assertIn("\t包/renamed.js\n", current)
        self.assertNotIn("\tcopy\n", current)
        self.cli("gc", "--all")
        self.assertEqual(self.cli("list", "--json")["envs"], [])
        inventory = self.cli("snapshots", "--json")
        self.assertEqual((len(inventory["snapshots"]), inventory["segments"]), (3, 2))
        self.assertEqual(inventory["image_bytes"], len(old_image) + second["added_image_bytes"])

        # A broken store must never replace a working binding with a new one.
        image.rename(image.with_suffix(".unavailable"))
        previous = self.config.read_bytes()
        self.cli("seal", self.source, *self.bind, fail=True)
        self.assertEqual(previous, self.config.read_bytes())


if __name__ == "__main__":
    unittest.main()
