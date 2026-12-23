#!/usr/bin/env python3
"""
plyfs_env_npm_proxy: Zero-pollution root-path HTTP CAS proxy for npm/pnpm/yarn.

Listens on 127.0.0.1:<port>/ (root path, avoiding npm/cli#10159 subpath bugs),
forwards Authorization/Accept headers for private @scope packages, and caches
immutable .tgz tarballs in ~/.plyfs/store/env/npm-cas/ with atomic writes.

Responses carry:
  X-Plyfs-Cache: HIT | MISS | BYPASS
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import socketserver
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def _is_tarball_path(path: str) -> bool:
    clean = path.split("?", 1)[0]
    return clean.endswith(".tgz") or "/-/" in clean


def _cache_key(path: str, auth_header: str | None) -> str:
    h = hashlib.sha256()
    h.update(path.encode("utf-8"))
    if auth_header:
        # Isolate private registry caches by credential digest
        h.update(b"\x00auth:")
        h.update(hashlib.sha256(auth_header.encode("utf-8")).digest())
    return h.hexdigest()


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class NpmCasProxy:
    """Embedded root-path HTTP CAS proxy for npm registries."""

    def __init__(
        self,
        *,
        upstream: str = "https://registry.npmjs.org",
        cache_dir: Path | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        timeout: float = 30.0,
    ) -> None:
        self.upstream = upstream.rstrip("/")
        self.cache_dir = Path(
            cache_dir or (Path.home() / ".plyfs" / "store" / "env" / "npm-cas")
        ).resolve()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.host = host
        self.port = port
        self.timeout = timeout
        self._stats_lock = threading.Lock()
        self.stats = {"hits": 0, "misses": 0, "bypass": 0, "bytes_served": 0}
        self._server: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        if self._server is None:
            raise RuntimeError("proxy not started")
        h, p = self._server.server_address[:2]
        return f"http://{h}:{p}/"

    def _make_handler(self):
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def _serve_cached(self, data_path: Path, meta_path: Path, head_only: bool) -> bool:
                if not data_path.is_file():
                    return False
                ctype = "application/octet-stream"
                if meta_path.is_file():
                    try:
                        meta = json.loads(meta_path.read_text(encoding="utf-8"))
                        ctype = meta.get("content_type", ctype)
                    except Exception:
                        pass
                body = data_path.read_bytes()
                with proxy._stats_lock:
                    proxy.stats["hits"] += 1
                    proxy.stats["bytes_served"] += len(body)
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Plyfs-Cache", "HIT")
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)
                return True

            def _handle_request(self, head_only: bool = False) -> None:
                if self.path.split("?", 1)[0] == "/__plyfs_health":
                    with proxy._stats_lock:
                        payload = json.dumps({"ok": True, "upstream": proxy.upstream, "stats": dict(proxy.stats)}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    if not head_only:
                        self.wfile.write(payload)
                    return

                auth = self.headers.get("Authorization")
                cacheable = _is_tarball_path(self.path)
                key = _cache_key(self.path, auth) if cacheable else ""
                data_path = proxy.cache_dir / f"{key}.tgz" if cacheable else Path()
                meta_path = proxy.cache_dir / f"{key}.json" if cacheable else Path()

                if cacheable and self._serve_cached(data_path, meta_path, head_only):
                    return

                target_url = f"{proxy.upstream}{self.path}"
                req_headers = {}
                for hname in ("Authorization", "Accept", "User-Agent", "npm-auth-type"):
                    val = self.headers.get(hname)
                    if val is not None:
                        req_headers[hname] = val
                method = "HEAD" if head_only else "GET"
                req = urllib.request.Request(target_url, headers=req_headers, method=method)

                try:
                    with urllib.request.urlopen(req, timeout=proxy.timeout) as resp:
                        status = resp.status
                        ctype = resp.headers.get("Content-Type", "application/octet-stream")
                        body = b"" if head_only else resp.read()
                except urllib.error.HTTPError as exc:
                    body = b"" if head_only else exc.read()
                    self.send_response(exc.code)
                    self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("X-Plyfs-Cache", "BYPASS")
                    self.end_headers()
                    if not head_only:
                        self.wfile.write(body)
                    return
                except Exception as exc:
                    err = json.dumps({"error": str(exc)}).encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    if not head_only:
                        self.wfile.write(err)
                    return

                cache_hdr = "BYPASS"
                if cacheable and status == 200 and not head_only:
                    cache_hdr = "MISS"
                    fd, tmp_name = tempfile.mkstemp(dir=proxy.cache_dir, prefix=".tmp-npm-")
                    try:
                        with os.fdopen(fd, "wb") as f:
                            f.write(body)
                        os.replace(tmp_name, data_path)
                        mfd, mtmp = tempfile.mkstemp(dir=proxy.cache_dir, prefix=".tmp-meta-")
                        try:
                            with os.fdopen(mfd, "w", encoding="utf-8") as mf:
                                mf.write(json.dumps({"path": self.path, "content_type": ctype, "size": len(body)}) + "\n")
                            os.replace(mtmp, meta_path)
                        except Exception:
                            try:
                                os.unlink(mtmp)
                            except OSError:
                                pass
                    except Exception:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                    with proxy._stats_lock:
                        proxy.stats["misses"] += 1
                        proxy.stats["bytes_served"] += len(body)
                else:
                    with proxy._stats_lock:
                        proxy.stats["bypass"] += 1
                        proxy.stats["bytes_served"] += len(body)

                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Plyfs-Cache", cache_hdr)
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)

            def do_GET(self) -> None:
                self._handle_request(head_only=False)

            def do_HEAD(self) -> None:
                self._handle_request(head_only=True)

        return Handler

    def start(self) -> str:
        self._server = _ThreadingHTTPServer((self.host, self.port), self._make_handler())
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "NpmCasProxy":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
