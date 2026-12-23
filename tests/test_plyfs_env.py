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

    @unittest.skipUnless(shutil.which("mkdwarfs"), "requires mkdwarfs on PATH")
    def test_snapshot_prune_and_orphan_gc(self):
        pkg = self.source / "pkg"
        pkg.mkdir()
        (pkg / "base.js").write_bytes(b"shared-base")
        first = self.cli("seal", self.source, "--json")

        # Second snapshot adds a unique file -> creates a second segment.
        extra = pkg / "only-in-second.js"
        extra.write_bytes(b"unique-second-payload")
        second = self.cli("seal", self.source, "--json")
        self.assertEqual((second["new_objects"], second["segments"]), (1, 2))

        snaps_dir = self.store / "snapshots"
        # Simulate an orphan unreferenced segment and stale .seal-* dir from an interrupted seal.
        orphan_seg = snaps_dir / ("0" * 32 + ".dwarfs")
        orphan_seg.write_bytes(b"orphan-image-bytes")
        orphan_dir = snaps_dir / ".seal-interrupted"
        orphan_dir.mkdir()
        (orphan_dir / "temp").write_bytes(b"junk")
        old_ts = os.path.getmtime(orphan_dir) - 600
        os.utime(orphan_dir, (old_ts, old_ts))

        # Dry run must report orphan segment and dir without deleting anything.
        dry = self.cli("prune", "--dry-run", "--json")
        self.assertEqual(dry["removed_segments"], ["0" * 32])
        self.assertEqual(dry["removed_orphans"], [".seal-interrupted"])
        self.assertTrue(orphan_seg.exists() and orphan_dir.exists())

        # Real prune without --drop cleans orphans while keeping both snapshots and both live segments.
        cleaned = self.cli("prune", "--json")
        self.assertEqual(cleaned["kept_snapshots"], 2)
        self.assertEqual(cleaned["kept_segments"], 2)
        self.assertEqual(cleaned["removed_segments"], ["0" * 32])
        self.assertFalse(orphan_seg.exists() or orphan_dir.exists())

        # Dropping an unknown snapshot key fails closed.
        self.cli("prune", "--drop", "f" * 64, fail=True)

        # Dropping the second snapshot removes ONLY the segment exclusive to it, keeping first intact.
        dropped = self.cli("prune", "--drop", second["key"], "--json")
        self.assertEqual(dropped["dropped_snapshots"], [second["key"]])
        self.assertEqual(dropped["kept_snapshots"], 1)
        self.assertEqual(len(dropped["removed_segments"]), 1)
        self.assertEqual(dropped["kept_segments"], 1)
        self.assertEqual(dropped["removed_objects"], 1)
        self.assertGreater(dropped["reclaimed_bytes"], 0)
        self.assertFalse(Path(second["manifest"]).exists())
        self.assertTrue(Path(first["manifest"]).exists())

        # Re-sealing the same second state must pack a new object cleanly (catalog rows were purged).
        resealed = self.cli("seal", self.source, "--json")
        self.assertEqual(resealed["new_objects"], 1)
        self.assertEqual(resealed["segments"], 2)
        self.assertGreater(resealed["added_image_bytes"], 0)

        # A corrupt manifest in the store must fail closed and delete zero segments.
        corrupt = snaps_dir / ("a" * 64 + ".plyenv")
        corrupt.write_bytes(b"NOT-A-VALID-HEADER\n")
        before_imgs = sorted(p.name for p in snaps_dir.glob("*.dwarfs"))
        self.cli("prune", "--drop", resealed["key"], fail=True)
        self.assertEqual(sorted(p.name for p in snaps_dir.glob("*.dwarfs")), before_imgs)
        self.assertTrue(Path(resealed["manifest"]).exists())




class EnvV2Tests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.store = self.root / "store"

    def cli(self, *args, fail=False):
        res = subprocess.run(
            [sys.executable, CLI, *args],
            capture_output=True,
            encoding="utf-8",
            env=dict(os.environ, PLYFS_ENV_STORE=str(self.store)),
        )
        if fail:
            self.assertNotEqual(res.returncode, 0)
            return res.stderr
        self.assertEqual(res.returncode, 0, res.stderr)
        return json.loads(res.stdout) if "--json" in args else res.stdout

    def test_plyidx02_dfl_symlinks_crc_and_generation_swap(self):
        tree = self.root / "venv"
        (tree / "bin").mkdir(parents=True)
        py = tree / "bin" / "python3"
        py.write_bytes(b"#!/bin/sh\necho ok\n")
        os.chmod(py, 0o755)
        (tree / "bin" / "python").symlink_to("python3")
        (tree / "lib").mkdir()
        (tree / "lib" / "mod.py").write_text("x = 1\n", encoding="utf-8")

        out_dir = self.root / "idx"
        g1 = self.cli("index", "build", str(tree), "--out", str(out_dir), "--json")
        self.assertEqual(g1["format"], "PLYIDX02")
        self.assertEqual(g1["generation"], 1)
        self.assertEqual((g1["dirs"], g1["files"], g1["symlinks"]), (2, 2, 1))

        # Lookup symlink ('L'), regular executable ('F'), and dir ('D')
        lk = self.cli("index", "lookup", str(out_dir), "bin/python", "--json")
        self.assertTrue(lk["found"])
        self.assertEqual(lk["entry"]["kind"], "L")
        self.assertEqual(lk["entry"]["target"], "python3")

        lf = self.cli("index", "lookup", str(out_dir), "bin/python3", "--json")
        self.assertTrue(lf["found"] and lf["entry"]["kind"] == "F" and lf["entry"]["executable"])

        # Generation-numbered atomic swap (gen-1 stays intact, gen-2 becomes current)
        (tree / "lib" / "mod2.py").write_text("y = 2\n", encoding="utf-8")
        g2 = self.cli("index", "build", str(tree), "--out", str(out_dir), "--json")
        self.assertEqual(g2["generation"], 2)
        self.assertTrue((out_dir / "index.gen-1.plyidx").is_file())
        self.assertEqual((out_dir / "index.current").read_text(encoding="utf-8").strip(), "index.gen-2.plyidx")

        # Tamper detection via CRC32
        p2 = Path(g2["index_path"])
        raw = bytearray(p2.read_bytes())
        raw[-1] ^= 0xFF
        p2.write_bytes(bytes(raw))
        err = self.cli("index", "lookup", str(out_dir), "bin/python", fail=True)
        self.assertIn("CRC32 mismatch", err)

    def test_profile_rust_and_java_layered_m2_and_status_du(self):
        repo = self.root / "poly_repo"
        repo.mkdir()
        (repo / "Cargo.toml").write_text('[package]\nname = "a"\n', encoding="utf-8")
        (repo / "pom.xml").write_text("<project/>\n", encoding="utf-8")

        prof = self.cli("profile", str(repo), "--apply", "--json")
        self.assertEqual(prof["archetype"], "polyglot")
        ids = {p["id"] for p in prof["profiles"]}
        self.assertEqual(ids, {"rust", "java"})
        toml_body = (repo / ".cowgit.toml").read_text(encoding="utf-8")
        self.assertIn('mode = "scratch_mode"', toml_body)
        self.assertIn('mode = "layered_m2"', toml_body)
        self.assertIn("snapshot_isolation = true", toml_body)

        st = self.cli("status", str(repo), "--du", "--json")
        self.assertEqual(st["profile"]["archetype"], "polyglot")
        self.assertIn("du", st)

    def test_park_and_wake_single_file_and_full(self):
        src = self.root / "idle_env"
        (src / "sub").mkdir(parents=True)
        (src / "sub" / "a.txt").write_text("alpha-payload", encoding="utf-8")
        (src / "b.txt").write_text("beta-payload", encoding="utf-8")

        parked = self.cli("park", str(src), "--json")
        self.assertFalse(src.exists())
        arc = Path(parked["archive"])
        self.assertTrue(arc.is_file())

        # Single-file wake
        wake_one = self.root / "wake_one"
        self.cli("wake", str(arc), str(wake_one), "--file", "sub/a.txt", "--json")
        self.assertEqual((wake_one / "sub" / "a.txt").read_text(encoding="utf-8"), "alpha-payload")
        self.assertFalse((wake_one / "b.txt").exists())

        # Full wake
        wake_all = self.root / "wake_all"
        self.cli("wake", str(arc), str(wake_all), "--json")
        self.assertEqual((wake_all / "b.txt").read_text(encoding="utf-8"), "beta-payload")


if __name__ == "__main__":
    unittest.main()
