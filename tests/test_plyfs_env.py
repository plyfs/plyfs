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



class Wave2Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="plyfs-env-w2-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "store"
        self.env = {**os.environ, "PLYFS_ENV_STORE": str(self.store)}

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *args, fail=False):
        r = subprocess.run(
            [sys.executable, str(CLI), *args],
            env=self.env,
            capture_output=True,
            text=True,
        )
        if fail:
            self.assertNotEqual(r.returncode, 0, f"expected failure, got stdout={r.stdout}")
            return r.stderr
        self.assertEqual(r.returncode, 0, f"cli failed: {r.stderr}\n{r.stdout}")
        return json.loads(r.stdout) if "--json" in args else r.stdout

    def test_dedup_fideduperange_cooldown_and_hardlinks(self):
        d = self.root / "dedup_target"
        d.mkdir()
        payload = (b"PLYFS-DEDUP-BLOCK-0123456789ABCDEF" * 2048)  # 64 KiB
        f1 = d / "a.bin"
        f2 = d / "b.bin"
        f3 = d / "c.bin"
        f1.write_bytes(payload)
        f2.write_bytes(payload)
        f3.write_bytes(payload)
        os.link(f1, d / "a_hardlink.bin")
        (d / "tiny.txt").write_bytes(b"small")

        # Default cooldown (60s) skips freshly written files
        r_cool = self.cli("dedup", str(d), "--json")
        self.assertEqual(r_cool["deduped_files"], 0)
        self.assertGreaterEqual(r_cool["skipped_cooldown"], 3)
        self.assertEqual(r_cool["skipped_small"], 1)

        # Dry-run with cooldown 0 reports 2 duplicate files
        r_dry = self.cli("dedup", str(d), "--cooldown", "0", "--dry-run", "--json")
        self.assertEqual(r_dry["duplicate_groups"], 1)
        self.assertEqual(r_dry["deduped_files"], 2)
        self.assertEqual(r_dry["saved_bytes"], len(payload) * 2)
        self.assertEqual(r_dry["skipped_hardlink"], 1)

        # Live kernel FIDEDUPERANGE run
        r_live = self.cli("dedup", str(d), "--cooldown", "0", "--json")
        self.assertTrue(r_live["ok"])
        if not r_live["unsupported_fs"]:
            self.assertEqual(r_live["deduped_files"], 2)
            self.assertEqual(r_live["saved_bytes"], len(payload) * 2)
        # Byte-for-byte integrity preserved
        for fp in (f1, f2, f3):
            self.assertEqual(fp.read_bytes(), payload)

    def test_npm_proxy_root_path_cas_and_auth(self):
        import http.server
        import threading
        import urllib.request

        sys.path.insert(0, str(CLI.parent))
        from plyfs_env_npm_proxy import NpmCasProxy

        hits = []

        class MockUpstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                hits.append((self.path, self.headers.get("Authorization")))
                body = f"TGZ:{self.path}:{self.headers.get('Authorization', '')}".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        up = http.server.HTTPServer(("127.0.0.1", 0), MockUpstream)
        up_port = up.server_address[1]
        t = threading.Thread(target=up.serve_forever, daemon=True)
        t.start()
        try:
            cache_dir = self.store / "npm-cas"
            with NpmCasProxy(upstream=f"http://127.0.0.1:{up_port}", cache_dir=cache_dir) as proxy:
                target = proxy.url.rstrip("/") + "/@acme/widget/-/widget-1.2.3.tgz"
                req1 = urllib.request.Request(target, headers={"Authorization": "Bearer tok-A"})
                with urllib.request.urlopen(req1) as resp1:
                    self.assertEqual(resp1.headers.get("X-Plyfs-Cache"), "MISS")
                    b1 = resp1.read()
                    self.assertIn(b"Bearer tok-A", b1)

                # Second request with same token must be a CAS HIT without contacting upstream
                req2 = urllib.request.Request(target, headers={"Authorization": "Bearer tok-A"})
                with urllib.request.urlopen(req2) as resp2:
                    self.assertEqual(resp2.headers.get("X-Plyfs-Cache"), "HIT")
                    self.assertEqual(resp2.read(), b1)
                self.assertEqual(len(hits), 1)

                # Different credential must not leak cached private tarball
                req3 = urllib.request.Request(target, headers={"Authorization": "Bearer tok-B"})
                with urllib.request.urlopen(req3) as resp3:
                    self.assertEqual(resp3.headers.get("X-Plyfs-Cache"), "MISS")
                    self.assertIn(b"Bearer tok-B", resp3.read())
                self.assertEqual(len(hits), 2)
        finally:
            up.shutdown()
            up.server_close()

        # CLI smoke check
        info = self.cli("npm-proxy", "--once-health", "--json")
        self.assertTrue(info["ok"])
        self.assertTrue(info["url"].startswith("http://127.0.0.1:"))

    def test_park_scan_dry_run_and_apply(self):
        ws = self.root / "workspace"
        old_nm = ws / "proj_old" / "node_modules"
        new_nm = ws / "proj_new" / "node_modules"
        old_nm.mkdir(parents=True)
        new_nm.mkdir(parents=True)
        old_file = old_nm / "index.js"
        old_file.write_text("module.exports = 1;\n", encoding="utf-8")
        (new_nm / "index.js").write_text("module.exports = 2;\n", encoding="utf-8")

        # Backdate old_nm by 30 days
        old_ts = os.path.getmtime(old_file) - 30 * 86400
        os.utime(old_file, (old_ts, old_ts))
        os.utime(old_nm, (old_ts, old_ts))

        dry = self.cli("park-scan", str(ws), "--idle-days", "14", "--dry-run", "--json")
        self.assertEqual(dry["candidates_count"], 1)
        self.assertEqual(dry["parked_count"], 0)
        self.assertTrue(old_nm.is_dir())

        applied = self.cli("park-scan", str(ws), "--idle-days", "14", "--apply", "--json")
        self.assertEqual(applied["candidates_count"], 1)
        self.assertEqual(applied["parked_count"], 1)
        self.assertFalse(old_nm.exists())
        self.assertTrue(new_nm.is_dir())

    def test_windows_refs_dedup_struct_chunking_and_dispatch(self):
        import ctypes
        import errno
        from unittest import mock

        sys.path.insert(0, str(CLI.parent))
        import plyfs_env_dedup as ded

        # 64-bit x64 DUPLICATE_EXTENTS_DATA must be 32 bytes
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(ded.DuplicateExtentsData), 32)
        self.assertEqual(ded.FSCTL_DUPLICATE_EXTENTS_TO_FILE, 0x00098344)
        self.assertEqual(ded.FSCTL_SET_SPARSE, 0x000900C4)

        # Cluster alignment math (4 KiB and 64 KiB clusters, tail rounding, >16 MiB chunking)
        self.assertEqual(ded.compute_refs_aligned_chunks(5000, 4096), [(0, 8192)])
        self.assertEqual(ded.compute_refs_aligned_chunks(65536, 65536), [(0, 65536)])
        self.assertEqual(ded.compute_refs_aligned_chunks(70000, 65536), [(0, 131072)])
        big = ded.compute_refs_aligned_chunks(20 * 1024 * 1024, 65536)
        self.assertEqual(big, [(0, 16 * 1024 * 1024), (16 * 1024 * 1024, 4 * 1024 * 1024)])

        # Mocked Windows dispatch: non-ReFS sets unsupported_fs=True; ReFS reports saved_bytes
        d = self.root / "win_refs_mock"
        d.mkdir()
        payload = b"REFS-MOCK-DATA-0123456789ABCDEF" * 2048
        (d / "x.bin").write_bytes(payload)
        (d / "y.bin").write_bytes(payload)

        with mock.patch.object(ded.platform, "system", return_value="Windows"), \
             mock.patch.object(ded, "_dedupe_pair_windows", return_value=(0, errno.EOPNOTSUPP)):
            r_ntfs = ded.dedup_directory(d, cooldown_sec=0)
            self.assertTrue(r_ntfs["ok"])
            self.assertTrue(r_ntfs["unsupported_fs"])
            self.assertEqual(r_ntfs["deduped_files"], 0)

        with mock.patch.object(ded.platform, "system", return_value="Windows"), \
             mock.patch.object(ded, "_dedupe_pair_windows", return_value=(len(payload), 0)):
            r_refs = ded.dedup_directory(d, cooldown_sec=0)
            self.assertTrue(r_refs["ok"])
            self.assertFalse(r_refs["unsupported_fs"])
            self.assertEqual(r_refs["deduped_files"], 1)
            self.assertEqual(r_refs["saved_bytes"], len(payload))


class Wave3Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="plyfs-env-w3-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "store"
        self.env = {**os.environ, "PLYFS_ENV_STORE": str(self.store)}

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *args, fail=False):
        r = subprocess.run(
            [sys.executable, str(CLI), *args],
            env=self.env,
            capture_output=True,
            text=True,
        )
        if fail:
            self.assertNotEqual(r.returncode, 0, f"expected failure, got stdout={r.stdout}")
            return r.stderr
        self.assertEqual(r.returncode, 0, f"cli failed: {r.stderr}\n{r.stdout}")
        return json.loads(r.stdout) if "--json" in args else r.stdout

    def _build_synthetic_apk_with_sig_block(self, out_apk: Path) -> None:
        import struct
        import zipfile

        raw_zip = self.root / "raw.zip"
        with zipfile.ZipFile(raw_zip, "w") as zf:
            zf.writestr("lib/arm64-v8a/libnative.so", b"ELF-STORE-PAYLOAD-" * 512, compress_type=zipfile.ZIP_STORED)
            zf.writestr("classes.dex", b"DEX-DEFLATE-PAYLOAD-" * 1024, compress_type=zipfile.ZIP_DEFLATED)
            zf.writestr("AndroidManifest.xml", b"<manifest package=\"com.plyfs.demo\"/>", compress_type=zipfile.ZIP_DEFLATED)

        buf = bytearray(raw_zip.read_bytes())
        eocd_pos = buf.rfind(b"PK\x05\x06")
        cd_size, cd_offset = struct.unpack_from("<II", buf, eocd_pos + 12)

        # Build valid APK Signing Block v2/v3 structure right before Central Directory
        sig_payload = b"\x00" * 128
        block_size = len(sig_payload) + 8 + 16
        apk_sig_block = struct.pack("<Q", block_size) + sig_payload + struct.pack("<Q", block_size) + b"APK Sig Block 42"

        new_cd_offset = cd_offset + len(apk_sig_block)
        rebuilt = bytes(buf[:cd_offset]) + apk_sig_block + bytes(buf[cd_offset:eocd_pos + 16]) + struct.pack("<I", new_cd_offset) + bytes(buf[eocd_pos + 20:])
        out_apk.write_bytes(rebuilt)

    def test_container_apk_sig_block_store_and_preflate_bit_exact(self):
        apk = self.root / "app-release.apk"
        self._build_synthetic_apk_with_sig_block(apk)

        for codec in ("store", "preflate"):
            unpacked = self.root / f"unpacked_{codec}"
            repacked = self.root / f"repacked_{codec}.apk"
            u = self.cli("container", "unpack", str(apk), str(unpacked), "--codec", codec, "--json")
            self.assertTrue(u["ok"])
            self.assertTrue(u["has_apk_sig_block"])
            self.assertEqual(u["store_entries"], 1)
            self.assertEqual(u["deflate_entries"], 2)

            r = self.cli("container", "repack", str(unpacked), str(repacked), "--json")
            self.assertTrue(r["ok"])
            self.assertTrue(r["bit_exact"])
            self.assertEqual(r["repacked_sha256"], r["original_sha256"])
            self.assertEqual(repacked.read_bytes(), apk.read_bytes())

    def test_devdrive_status_and_plan(self):
        st = self.cli("devdrive", "status", str(self.root), "--json")
        self.assertTrue(st["ok"])
        self.assertIn("filesystem", st)
        self.assertIn("recommended_profile", st)

        plan = self.cli("devdrive", "plan", str(self.root), "--slab-kib", "64", "--idle-days", "14", "--quota-gib", "50", "--json")
        self.assertTrue(plan["ok"])
        self.assertEqual(plan["hybrid_tiers"]["hot_small_files"]["threshold_kib"], 64)
        self.assertEqual(plan["hybrid_tiers"]["cold_auto_park"]["idle_days"], 14)
        self.assertIn("[env.devdrive]", plan["toml_snippet"])

if __name__ == "__main__":
    unittest.main()
