#!/usr/bin/env python3
"""Full CLI parity + real-world Dogfood E2E test runner against the native C++17 `plyfs-env` binary.

Runs EVERY CLI test in `test_plyfs_env.py` (14 tests) and `test_plyfs_env_dogfood_e2e.py` (4 tests)
by redirecting subprocess invocations of `tools/plyfs-env.py` directly to the compiled native
`plyfs-env` binary (`PLYFS_ENV_BIN`), plus a live native HTTP/1.1 `npm-proxy` HIT/MISS/Auth test.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
sys.path.insert(0, str(TESTS_DIR))

NATIVE_BIN = os.environ.get("PLYFS_ENV_BIN") or str(REPO_ROOT / "build-env-native" / "plyfs-env")


def _install_native_cli_redirect():
    orig_run = subprocess.run

    def redirected_run(cmd, *args, **kwargs):
        if (
            isinstance(cmd, (list, tuple))
            and len(cmd) >= 2
            and str(cmd[1]).endswith("plyfs-env.py")
        ):
            cmd = [NATIVE_BIN, *[str(x) for x in cmd[2:]]]
        return orig_run(cmd, *args, **kwargs)

    subprocess.run = redirected_run


class NativeNpmProxyLiveTests(unittest.TestCase):
    def test_native_npm_proxy_http_cas_hit_miss_and_auth_isolation(self):
        hits = []
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        class MockUpstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                hits.append((self.path, self.headers.get("Authorization")))
                body = f"NATIVE-TGZ:{self.path}:{self.headers.get('Authorization', '')}".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        up = http.server.HTTPServer(("127.0.0.1", 0), MockUpstream)
        up_port = up.server_address[1]
        t = threading.Thread(target=up.serve_forever, daemon=True)
        t.start()

        with tempfile.TemporaryDirectory(prefix="plyfs-native-proxy-") as td:
            cache_dir = Path(td) / "npm-cas"
            proc = subprocess.Popen(
                [
                    NATIVE_BIN,
                    "npm-proxy",
                    "--upstream",
                    f"http://127.0.0.1:{up_port}",
                    "--cache-dir",
                    str(cache_dir),
                    "--json",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                line = proc.stdout.readline()
                if not line:
                    self.fail(f"proxy exited early: {proc.stderr.read()}")
                info = json.loads(line)
                self.assertTrue(info["ok"])
                base_url = info["url"].rstrip("/")

                with opener.open(base_url + "/__plyfs_health", timeout=10) as hr:
                    hdata = json.loads(hr.read().decode("utf-8"))
                    self.assertTrue(hdata["ok"])

                target = base_url + "/@acme/widget/-/widget-1.2.3.tgz"
                req1 = urllib.request.Request(target, headers={"Authorization": "Bearer tok-A"})
                with opener.open(req1, timeout=10) as r1:
                    self.assertEqual(r1.headers.get("X-Plyfs-Cache"), "MISS")
                    b1 = r1.read()
                    self.assertIn(b"Bearer tok-A", b1)

                req2 = urllib.request.Request(target, headers={"Authorization": "Bearer tok-A"})
                with opener.open(req2, timeout=10) as r2:
                    self.assertEqual(r2.headers.get("X-Plyfs-Cache"), "HIT")
                    self.assertEqual(r2.read(), b1)
                self.assertEqual(len(hits), 1)

                req3 = urllib.request.Request(target, headers={"Authorization": "Bearer tok-B"})
                with opener.open(req3, timeout=10) as r3:
                    self.assertEqual(r3.headers.get("X-Plyfs-Cache"), "MISS")
                    self.assertIn(b"Bearer tok-B", r3.read())
                self.assertEqual(len(hits), 2)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                up.shutdown()
                up.server_close()


def load_tests(loader, tests, pattern):
    _install_native_cli_redirect()
    import test_plyfs_env
    import test_plyfs_env_dogfood_e2e

    suite = unittest.TestSuite()
    suite.addTests(loader.loadTestsFromModule(test_plyfs_env))
    suite.addTests(loader.loadTestsFromModule(test_plyfs_env_dogfood_e2e))
    suite.addTests(loader.loadTestsFromTestCase(NativeNpmProxyLiveTests))
    return suite


if __name__ == "__main__":
    if not Path(NATIVE_BIN).is_file():
        print(f"error: native plyfs-env binary not found at {NATIVE_BIN}", file=sys.stderr)
        sys.exit(2)
    unittest.main(verbosity=2)
