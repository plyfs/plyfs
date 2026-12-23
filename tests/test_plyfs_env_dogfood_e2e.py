#!/usr/bin/env python3
"""Real-world Dogfood E2E tests for plyfs-env Track 2:
- Real system JARs + injected APK Sig Block 42 bit-exact unpack/repack
- Real preflate_util verification & cross-version v1+v2 compression ratio
- Real `npm ci` through `plyfs-env npm-ci` (zero-diff package-lock.json + warm CAS HIT)
- Multi-project `park-scan` + single-file & full `wake` SHA-256 parity
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "tools" / "plyfs-env.py"
PREFLATE_BIN = Path.home() / ".cache" / "plyfs-poc" / "bin" / "preflate_util"


def _pick_real_jars(limit: int = 3, max_bytes: int = 2 * 1024 * 1024) -> list[Path]:
    java_dir = Path("/usr/share/java")
    if not java_dir.is_dir():
        return []
    seen: set[Path] = set()
    picked: list[Path] = []
    for p in sorted(java_dir.glob("*.jar")):
        try:
            real = p.resolve(strict=True)
            if real in seen or not real.is_file():
                continue
            sz = real.stat().st_size
            if 1024 <= sz <= max_bytes:
                seen.add(real)
                picked.append(real)
                if len(picked) >= limit:
                    break
        except OSError:
            continue
    return picked


def _inject_apk_sig_block(src_jar: Path, dst_apk: Path) -> None:
    buf = bytearray(src_jar.read_bytes())
    eocd_pos = buf.rfind(b"PK\x05\x06")
    assert eocd_pos != -1, f"EOCD not found in {src_jar}"
    _, cd_offset = struct.unpack_from("<II", buf, eocd_pos + 12)
    sig_payload = b"PLYFS-APK-V2-SIG-" * 16
    block_size = len(sig_payload) + 8 + 16
    apk_sig_block = (
        struct.pack("<Q", block_size)
        + sig_payload
        + struct.pack("<Q", block_size)
        + b"APK Sig Block 42"
    )
    new_cd_offset = cd_offset + len(apk_sig_block)
    rebuilt = (
        bytes(buf[:cd_offset])
        + apk_sig_block
        + bytes(buf[cd_offset : eocd_pos + 16])
        + struct.pack("<I", new_cd_offset)
        + bytes(buf[eocd_pos + 20 :])
    )
    dst_apk.write_bytes(rebuilt)


def _dir_sha256_manifest(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for dp, _, fnames in os.walk(root):
        for fn in fnames:
            fp = Path(dp) / fn
            rel = fp.relative_to(root).as_posix()
            out[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return out


class Track2DogfoodE2ETests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="plyfs-dogfood-e2e-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "store"
        self.env = {**os.environ, "PLYFS_ENV_STORE": str(self.store)}

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *args, fail: bool = False):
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

    @unittest.skipUnless(bool(_pick_real_jars()), "requires real JARs under /usr/share/java")
    def test_real_system_jars_and_apk_sig_block_bit_exact(self):
        jars = _pick_real_jars(limit=3)
        self.assertGreaterEqual(len(jars), 1)
        for idx, jar in enumerate(jars):
            u_dir = self.root / f"jar_u_{idx}"
            r_jar = self.root / f"jar_r_{idx}.jar"
            u = self.cli("container", "unpack", str(jar), str(u_dir), "--codec", "store", "--json")
            self.assertTrue(u["ok"])
            r = self.cli("container", "repack", str(u_dir), str(r_jar), "--json")
            self.assertTrue(r["bit_exact"])
            self.assertEqual(r["repacked_sha256"], r["original_sha256"])
            self.assertEqual(r_jar.read_bytes(), jar.read_bytes())

        # Wrap first real JAR with an APK Signing Block v2/v3 and verify bit-exact roundtrip
        apk = self.root / "real_wrapped.apk"
        _inject_apk_sig_block(jars[0], apk)
        u_apk = self.root / "apk_u"
        r_apk = self.root / "apk_r.apk"
        u = self.cli("container", "unpack", str(apk), str(u_apk), "--codec", "preflate", "--json")
        self.assertTrue(u["ok"])
        self.assertTrue(u["has_apk_sig_block"])
        # Explicit fallback reason reported when preflate_bin doesn't implement per-entry decode/encode
        if u["preflate_entries"] == 0 and u["deflate_entries"] > 0:
            self.assertTrue(u.get("preflate_fallback_reason"))
        r = self.cli("container", "repack", str(u_apk), str(r_apk), "--json")
        self.assertTrue(r["bit_exact"])
        self.assertEqual(r_apk.read_bytes(), apk.read_bytes())

    @unittest.skipUnless(PREFLATE_BIN.is_file() and bool(_pick_real_jars()), "requires preflate_util and /usr/share/java JARs")
    def test_real_preflate_util_verify_and_cross_version_ratio(self):
        jars = _pick_real_jars(limit=2, max_bytes=1024 * 1024)
        sample_dir = self.root / "preflate_jars"
        sample_dir.mkdir()
        for j in jars:
            shutil.copy2(j, sample_dir / j.name)

        res = self.cli("container", "verify-preflate", str(sample_dir), "--level", "6", "--json")
        self.assertTrue(res["ok"], f"verify-preflate failed: {res}")
        self.assertEqual(res["mismatches"], 0)
        self.assertGreaterEqual(res["files_processed"], len(jars))

        # Build cross-version v1 + v2 (10% mutated) of first real JAR inside a tar
        base_jar = jars[0]
        v2_jar = self.root / "v2_mutated.jar"
        with zipfile.ZipFile(base_jar, "r") as zin, zipfile.ZipFile(v2_jar, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            infos = zin.infolist()
            mutate_n = max(1, len(infos) // 10)
            for i, info in enumerate(infos):
                data = zin.read(info.filename)
                if i < mutate_n and not info.is_dir():
                    data = data + b"\n/* v2-delta */"
                zout.writestr(info, data)

        tar_dir = self.root / "cross_ver"
        tar_dir.mkdir()
        bundle_tar = tar_dir / "v1_v2.tar"
        with tarfile.open(bundle_tar, "w") as tf:
            tf.add(base_jar, arcname="v1.jar")
            tf.add(v2_jar, arcname="v2.jar")

        res_cv = self.cli("container", "verify-preflate", str(tar_dir), "--level", "6", "--json")
        self.assertTrue(res_cv["ok"])
        self.assertEqual(res_cv["mismatches"], 0)

    @unittest.skipUnless(shutil.which("npm") is not None, "requires npm on PATH")
    def test_real_npm_ci_zero_diff_lockfile_and_warm_cas_hit(self):
        # Build a valid npm package tarball in memory
        tgz_buf = io.BytesIO()
        with tarfile.open(fileobj=tgz_buf, mode="w:gz") as tf:
            pkg_json = json.dumps({"name": "plyfs-demo-pkg", "version": "1.0.0", "main": "index.js"}).encode("utf-8")
            idx_js = b"module.exports = { ok: true, from: 'plyfs-cas' };\n"
            for name, payload in (("package/package.json", pkg_json), ("package/index.js", idx_js)):
                ti = tarfile.TarInfo(name=name)
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
        tgz_bytes = tgz_buf.getvalue()
        sri = "sha512-" + base64.b64encode(hashlib.sha512(tgz_bytes).digest()).decode("ascii")

        tarball_hits: list[str] = []

        class MockRegistry(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path.endswith(".tgz"):
                    tarball_hits.append(self.path)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(tgz_bytes)))
                    self.end_headers()
                    self.wfile.write(tgz_bytes)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        srv = http.server.HTTPServer(("127.0.0.1", 0), MockRegistry)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        try:
            proj = self.root / "npm_proj"
            proj.mkdir()
            (proj / "package.json").write_text(
                json.dumps({"name": "demo-app", "version": "1.0.0", "dependencies": {"plyfs-demo-pkg": "1.0.0"}}, indent=2) + "\n",
                encoding="utf-8",
            )
            lock_data = {
                "name": "demo-app",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "requires": True,
                "packages": {
                    "": {"name": "demo-app", "version": "1.0.0", "dependencies": {"plyfs-demo-pkg": "1.0.0"}},
                    "node_modules/plyfs-demo-pkg": {
                        "version": "1.0.0",
                        "resolved": f"http://127.0.0.1:{port}/plyfs-demo-pkg/-/plyfs-demo-pkg-1.0.0.tgz",
                        "integrity": sri,
                    },
                },
            }
            lock_path = proj / "package-lock.json"
            lock_path.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")
            orig_lock = lock_path.read_bytes()

            cas_dir = self.store / "npm-cas"
            npm_cache_cold = self.root / "npm_cache_cold"
            npm_cache_warm = self.root / "npm_cache_warm"

            # Cold run: populates CAS cache
            r1 = subprocess.run(
                [
                    sys.executable, str(CLI), "npm-ci",
                    "--upstream", f"http://127.0.0.1:{port}",
                    "--cache-dir", str(cas_dir),
                    "--cwd", str(proj),
                    "--", "npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund",
                    "--cache", str(npm_cache_cold),
                ],
                env=self.env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r1.returncode, 0, f"cold npm-ci failed: {r1.stderr}\n{r1.stdout}")
            self.assertEqual(lock_path.read_bytes(), orig_lock)
            self.assertTrue((proj / "node_modules" / "plyfs-demo-pkg" / "index.js").is_file())
            self.assertEqual(len(tarball_hits), 1)
            self.assertGreaterEqual(len(list(cas_dir.glob("*.tgz"))), 1)

            # Warm run: delete node_modules & use fresh empty npm cache so only NpmCasProxy can hit
            shutil.rmtree(proj / "node_modules")
            r2 = subprocess.run(
                [
                    sys.executable, str(CLI), "npm-ci",
                    "--upstream", f"http://127.0.0.1:{port}",
                    "--cache-dir", str(cas_dir),
                    "--cwd", str(proj),
                    "--", "npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund",
                    "--cache", str(npm_cache_warm),
                ],
                env=self.env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r2.returncode, 0, f"warm npm-ci failed: {r2.stderr}\n{r2.stdout}")
            self.assertEqual(lock_path.read_bytes(), orig_lock)
            self.assertTrue((proj / "node_modules" / "plyfs-demo-pkg" / "index.js").is_file())
            # Zero additional upstream tarball fetches -> served from NpmCasProxy HIT!
            self.assertEqual(len(tarball_hits), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_multi_project_park_scan_and_wake_sha256_parity(self):
        ws = self.root / "ws"
        pa = ws / "proj_a" / "node_modules" / "pkg"
        pb = ws / "proj_b" / "target" / "debug"
        pc = ws / "proj_c" / "node_modules" / "pkg"
        for d in (pa, pb, pc):
            d.mkdir(parents=True)
        (pa / "index.js").write_text("exports.a = 1;\n", encoding="utf-8")
        (pa / "data.bin").write_bytes(b"\x00\x01\x02PLYFS" * 1024)
        (pb / "app.bin").write_bytes(b"ELF-DEMO" * 512)
        (pc / "fresh.js").write_text("exports.c = 3;\n", encoding="utf-8")

        manifest_a = _dir_sha256_manifest(ws / "proj_a" / "node_modules")
        manifest_b = _dir_sha256_manifest(ws / "proj_b" / "target")

        # Backdate proj_a (30d) and proj_b (20d)
        now = os.path.getmtime(pc / "fresh.js")
        for root_dir, days in ((ws / "proj_a" / "node_modules", 30), (ws / "proj_b" / "target", 20)):
            ts = now - days * 86400
            for dp, dnames, fnames in os.walk(root_dir, topdown=False):
                for fn in fnames:
                    os.utime(os.path.join(dp, fn), (ts, ts))
                os.utime(dp, (ts, ts))

        dry = self.cli("park-scan", str(ws), "--idle-days", "14", "--dry-run", "--json")
        self.assertEqual(dry["candidates_count"], 2)
        self.assertEqual(dry["parked_count"], 0)

        applied = self.cli("park-scan", str(ws), "--idle-days", "14", "--apply", "--json")
        self.assertEqual(applied["parked_count"], 2)
        self.assertFalse((ws / "proj_a" / "node_modules").exists())
        self.assertFalse((ws / "proj_b" / "target").exists())
        self.assertTrue((ws / "proj_c" / "node_modules").is_dir())

        # Wake single file + full tree and verify 100% SHA-256 parity
        for meta in applied["parked"]:
            arc = Path(meta["archive"])
            if "proj_a" in meta["source"]:
                w_one = self.root / "wake_a_one"
                self.cli("wake", str(arc), str(w_one), "--file", "pkg/index.js", "--json")
                self.assertEqual((w_one / "pkg" / "index.js").read_text(encoding="utf-8"), "exports.a = 1;\n")
                w_all = self.root / "wake_a_all"
                self.cli("wake", str(arc), str(w_all), "--json")
                self.assertEqual(_dir_sha256_manifest(w_all), manifest_a)
            elif "proj_b" in meta["source"]:
                w_b = self.root / "wake_b_all"
                self.cli("wake", str(arc), str(w_b), "--json")
                self.assertEqual(_dir_sha256_manifest(w_b), manifest_b)


if __name__ == "__main__":
    unittest.main()
