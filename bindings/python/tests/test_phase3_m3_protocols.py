"""End-to-end cross-platform tests for Phase 3 M3 multi-protocol network support:
  - S3 (`s3://bucket/key`) with strict AWS Signature Version 4 verification + 3-tier sparse cache + COW
  - WebDAV (`dav://user:pass@host/...`) for BOTH remote ZIP archives AND `PROPFIND` directory VFS
  - FTP (`ftp://user:pass@host:port/pack.zip`) with `SIZE`/`EPSV`/`PASV`/`REST`/`RETR` + sparse cache + COW
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import socket
import subprocess
import sys
import threading
import urllib.parse
import zipfile
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Optional, Tuple

import pytest

import plyfs
from conftest import available_mount_frontends, available_rw_frontends
from test_cli_http_zip_e2e import (
    _find_linux_fuse_overlay_cli,
    _find_win_cli,
    _stop_linux_cli,
    _stop_win_cli,
    _wait_for_path,
)
from test_http_zip import _make_deterministic_blob

FRONTENDS = available_mount_frontends()
RW_FRONTENDS = available_rw_frontends()


def _build_test_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("heavy/unused.bin", _make_deterministic_blob(4 * 1024 * 1024), compress_type=zipfile.ZIP_STORED)
        zf.writestr("readme.txt", "Hello M3 Multi-Protocol ZIP!", compress_type=zipfile.ZIP_STORED)
        zf.writestr("nested/meta.json", '{"m3":true,"protocols":["s3","webdav","ftp"]}', compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _verify_aws_sigv4(
    method: str,
    raw_path: str,
    host_header: str,
    amz_date: str,
    payload_sha: str,
    auth_header: str,
    expected_ak: str,
    expected_sk: str,
    expected_region: str = "us-east-1",
    expected_service: str = "s3",
) -> bool:
    if not auth_header.startswith("AWS4-HMAC-SHA256 "):
        return False
    parts = {}
    for tok in auth_header[len("AWS4-HMAC-SHA256 ") :].split(","):
        if "=" in tok:
            k, v = tok.strip().split("=", 1)
            parts[k.strip()] = v.strip()
    cred = parts.get("Credential", "")
    signed_hdrs = parts.get("SignedHeaders", "")
    got_sig = parts.get("Signature", "")
    if not cred or not signed_hdrs or not got_sig:
        return False

    date_stamp = amz_date[:8]
    scope = f"{date_stamp}/{expected_region}/{expected_service}/aws4_request"
    if cred != f"{expected_ak}/{scope}":
        return False

    parsed = urllib.parse.urlsplit(raw_path)
    canonical_uri = urllib.parse.quote(urllib.parse.unquote(parsed.path), safe="/-_.~")
    q_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    q_pairs.sort()
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in q_pairs
    )

    hdr_map = {
        "host": host_header.lower(),
        "x-amz-content-sha256": payload_sha,
        "x-amz-date": amz_date,
    }
    canon_hdrs = "".join(f"{h}:{hdr_map[h]}\n" for h in signed_hdrs.split(";") if h in hdr_map)
    canon_req = f"{method}\n{canonical_uri}\n{canonical_query}\n{canon_hdrs}\n{signed_hdrs}\n{payload_sha}"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon_req.encode('utf-8')).hexdigest()}"

    k_date = _hmac_sha256(("AWS4" + expected_sk).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, expected_region)
    k_service = _hmac_sha256(k_region, expected_service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    expected_sig = hmac.new(k_signing, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(got_sig, expected_sig)


class _SigV4S3Server:
    def __init__(self, objects: Dict[str, bytes], ak: str, sk: str, region: str = "us-east-1") -> None:
        self.objects = objects
        self.ak = ak
        self.sk = sk
        self.region = region
        self.lock = threading.Lock()
        self.verified_requests = 0
        self.rejected_requests = 0
        self.bytes_sent = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def _check_auth(self, method: str) -> bool:
                ok = _verify_aws_sigv4(
                    method=method,
                    raw_path=self.path,
                    host_header=self.headers.get("Host", ""),
                    amz_date=self.headers.get("x-amz-date", ""),
                    payload_sha=self.headers.get("x-amz-content-sha256", ""),
                    auth_header=self.headers.get("Authorization", ""),
                    expected_ak=outer.ak,
                    expected_sk=outer.sk,
                    expected_region=outer.region,
                )
                with outer.lock:
                    if ok:
                        outer.verified_requests += 1
                    else:
                        outer.rejected_requests += 1
                if not ok:
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                return ok

            def do_HEAD(self) -> None:  # noqa: N802
                if not self._check_auth("HEAD"):
                    return
                payload = outer.objects.get(self.path)
                if payload is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("ETag", '"s3-etag-1"')
                self.send_header("Connection", "close")
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_auth("GET"):
                    return
                payload = outer.objects.get(self.path)
                if payload is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                rh = self.headers.get("Range")
                if rh and rh.startswith("bytes="):
                    s_str, e_str = rh[6:].split("-", 1)
                    start = int(s_str) if s_str else 0
                    end = min(int(e_str) if e_str else len(payload) - 1, len(payload) - 1)
                    chunk = payload[start : end + 1]
                    self.send_response(206)
                    self.send_header("Content-Length", str(len(chunk)))
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("ETag", '"s3-etag-1"')
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(chunk)
                    with outer.lock:
                        outer.bytes_sent += len(chunk)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("ETag", '"s3-etag-1"')
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                with outer.lock:
                    outer.bytes_sent += len(payload)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def endpoint(self) -> str:
        h, p = self._srv.server_address
        return f"http://{h}:{p}"

    def start(self) -> "_SigV4S3Server":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=5)


class _WebDavServer:
    def __init__(self, user: str, password: str, zip_bytes: bytes) -> None:
        self.expected_auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.zip_bytes = zip_bytes
        self.files: Dict[str, bytes] = {
            "/share/hello.txt": b"Hello from RFC 4918 WebDAV!",
            "/share/docs/guide.txt": b"Nested WebDAV document body.",
        }
        self.dirs = {"/share", "/share/docs"}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def _auth(self) -> bool:
                if self.headers.get("Authorization") != outer.expected_auth:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="plyfs-dav"')
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return False
                return True

            def do_HEAD(self) -> None:  # noqa: N802
                if not self._auth():
                    return
                if self.path == "/archives/pack.zip":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(outer.zip_bytes)))
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("ETag", '"dav-zip-1"')
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def do_PROPFIND(self) -> None:  # noqa: N802
                if not self._auth():
                    return
                cl = int(self.headers.get("Content-Length", "0"))
                if cl > 0:
                    self.rfile.read(cl)
                depth = int(self.headers.get("Depth", "0"))
                norm = self.path.rstrip("/") or "/"

                entries = []
                if norm in outer.dirs:
                    entries.append((norm + "/", True, 0))
                    if depth >= 1:
                        prefix = norm + "/"
                        for d in sorted(outer.dirs):
                            if d.startswith(prefix) and "/" not in d[len(prefix) :]:
                                entries.append((d + "/", True, 0))
                        for f, data in sorted(outer.files.items()):
                            if f.startswith(prefix) and "/" not in f[len(prefix) :]:
                                entries.append((f, False, len(data)))
                elif norm in outer.files:
                    entries.append((norm, False, len(outer.files[norm])))
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                xml_parts = ['<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">']
                for href, is_dir, sz in entries:
                    rt = "<D:collection/>" if is_dir else ""
                    cl_xml = "" if is_dir else f"<D:getcontentlength>{sz}</D:getcontentlength>"
                    xml_parts.append(
                        f"<D:response><D:href>{href}</D:href>"
                        f"<D:propstat><D:prop><D:resourcetype>{rt}</D:resourcetype>{cl_xml}</D:prop>"
                        f"<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                    )
                xml_parts.append("</D:multistatus>")
                body = "".join(xml_parts).encode("utf-8")
                self.send_response(207)
                self.send_header("Content-Type", "application/xml; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if not self._auth():
                    return
                payload = outer.zip_bytes if self.path == "/archives/pack.zip" else outer.files.get(self.path)
                if payload is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                rh = self.headers.get("Range")
                if rh and rh.startswith("bytes="):
                    s_str, e_str = rh[6:].split("-", 1)
                    start = int(s_str) if s_str else 0
                    end = min(int(e_str) if e_str else len(payload) - 1, len(payload) - 1)
                    chunk = payload[start : end + 1]
                    self.send_response(206)
                    self.send_header("Content-Length", str(len(chunk)))
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("ETag", '"dav-zip-1"')
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(chunk)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def host_port(self) -> str:
        h, p = self._srv.server_address
        return f"{h}:{p}"

    def start(self) -> "_WebDavServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=5)


class _LoopbackFtpServer:
    """Minimal RFC 959/2428 loopback FTP server supporting SIZE, EPSV, PASV, REST, RETR."""

    def __init__(self, files: Dict[str, bytes], user: str = "ftpuser", password: str = "ftppass") -> None:
        self.files = files
        self.user = user
        self.password = password
        self.lock = threading.Lock()
        self.bytes_sent = 0
        self.rest_offsets: List[int] = []
        self._stop = threading.Event()
        self._lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._lsock.bind(("127.0.0.1", 0))
        self._lsock.listen(8)
        self._lsock.settimeout(0.2)
        self.port = self._lsock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> "_LoopbackFtpServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self._lsock.close()
        except OSError:
            pass
        self._thread.join(timeout=5)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                cs, _ = self._lsock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(cs,), daemon=True).start()

    def _handle_client(self, cs: socket.socket) -> None:
        data_srv: Optional[socket.socket] = None
        rest_off = 0
        authed = False
        pending_user = ""
        try:
            cs.settimeout(5.0)
            cs.sendall(b"220 PlyFS Test FTP Ready\r\n")
            buf = b""
            while not self._stop.is_set():
                while b"\n" not in buf:
                    chunk = cs.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                line_b, buf = buf.split(b"\n", 1)
                line = line_b.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                parts = line.split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1].strip() if len(parts) > 1 else ""

                if cmd == "USER":
                    pending_user = arg
                    cs.sendall(b"331 Password required\r\n")
                elif cmd == "PASS":
                    if pending_user == self.user and arg == self.password:
                        authed = True
                        cs.sendall(b"230 Login ok\r\n")
                    else:
                        cs.sendall(b"530 Login incorrect\r\n")
                elif not authed:
                    cs.sendall(b"530 Not logged in\r\n")
                elif cmd == "TYPE":
                    cs.sendall(b"200 Type set\r\n")
                elif cmd == "NOOP":
                    cs.sendall(b"200 OK\r\n")
                elif cmd == "SIZE":
                    data = self.files.get(arg)
                    if data is None:
                        cs.sendall(b"550 Not found\r\n")
                    else:
                        cs.sendall(f"213 {len(data)}\r\n".encode())
                elif cmd == "EPSV":
                    if data_srv:
                        data_srv.close()
                    data_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    data_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    data_srv.bind(("127.0.0.1", 0))
                    data_srv.listen(1)
                    data_srv.settimeout(5.0)
                    dp = data_srv.getsockname()[1]
                    cs.sendall(f"229 Entering Extended Passive Mode (|||{dp}|)\r\n".encode())
                elif cmd == "REST":
                    rest_off = max(0, int(arg))
                    with self.lock:
                        self.rest_offsets.append(rest_off)
                    cs.sendall(f"350 Restarting at {rest_off}\r\n".encode())
                elif cmd == "RETR":
                    payload = self.files.get(arg)
                    if payload is None or data_srv is None:
                        cs.sendall(b"550 File unavailable\r\n")
                        continue
                    cs.sendall(b"150 Opening binary data connection\r\n")
                    ds, _ = data_srv.accept()
                    data_srv.close()
                    data_srv = None
                    try:
                        # Bound loopback send buffer so early client close produces realistic backpressure.
                        try:
                            ds.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
                        except OSError:
                            pass
                        mv = memoryview(payload)[rest_off:]
                        pos = 0
                        while pos < len(mv):
                            piece = mv[pos : pos + 16384]
                            ds.sendall(piece)
                            pos += len(piece)
                            with self.lock:
                                self.bytes_sent += len(piece)
                        ds.close()
                        cs.sendall(b"226 Transfer complete\r\n")
                    except OSError:
                        try:
                            ds.close()
                        except OSError:
                            pass
                        cs.sendall(b"426 Connection closed; transfer aborted\r\n")
                    rest_off = 0
                elif cmd == "QUIT":
                    cs.sendall(b"221 Bye\r\n")
                    return
                else:
                    cs.sendall(b"502 Not implemented\r\n")
        except OSError:
            pass
        finally:
            if data_srv:
                try:
                    data_srv.close()
                except OSError:
                    pass
            try:
                cs.close()
            except OSError:
                pass


def test_s3_sigv4_open_mount_and_auth_reject(tmp_path: Path, monkeypatch) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    zip_bytes = _build_test_zip()
    srv = _SigV4S3Server({"/game-bucket/pack.zip": zip_bytes}, ak="AKIAPLYFSTEST", sk="wJalrXUtnFEMI/K7MDENG/bPxRfiCYPLYFSKEY").start()
    try:
        monkeypatch.setenv("PLYFS_HTTP_CACHE_DIR", str(tmp_path / "s3_cache"))
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAPLYFSTEST")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYPLYFSKEY")
        monkeypatch.setenv("AWS_REGION", "us-east-1")

        s3_url = f"s3://game-bucket/pack.zip?endpoint={urllib.parse.quote(srv.endpoint, safe='')}"
        with plyfs.open(s3_url, cache="sparse") as vfs:
            assert vfs.format == "zip"
            assert vfs.read_text("/readme.txt") == "Hello M3 Multi-Protocol ZIP!"
            assert vfs.read_text("/nested/meta.json") == '{"m3":true,"protocols":["s3","webdav","ftp"]}'

        assert srv.verified_requests >= 2
        assert srv.rejected_requests == 0
        assert srv.bytes_sent < len(zip_bytes) // 3

        # Mount S3 ZIP with writable COW overlay
        if RW_FRONTENDS:
            fe = RW_FRONTENDS[0]
            mnt = tmp_path / f"mnt_s3_{fe}"
            cow = tmp_path / f"cow_s3_{fe}"
            with plyfs.mount(s3_url, mnt, frontend=fe, cow=cow, cache="sparse") as h:
                assert h.is_running
                assert (mnt / "readme.txt").read_text(encoding="utf-8") == "Hello M3 Multi-Protocol ZIP!"
                (mnt / "s3_save.txt").write_text("saved-on-s3-zip", encoding="utf-8")
            assert (cow / "s3_save.txt").read_text(encoding="utf-8") == "saved-on-s3-zip"

        # Wrong secret key must fail closed (HTTP 403)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "WRONG-SECRET-KEY")
        with pytest.raises(plyfs.PlyfsError):
            plyfs.open(s3_url, cache="none")
        assert srv.rejected_requests >= 1
    finally:
        srv.stop()


def test_webdav_zip_and_directory_vfs(tmp_path: Path, monkeypatch) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    zip_bytes = _build_test_zip()
    srv = _WebDavServer("davuser", "davpass", zip_bytes).start()
    try:
        monkeypatch.setenv("PLYFS_HTTP_CACHE_DIR", str(tmp_path / "dav_cache"))

        # 1. WebDAV remote ZIP archive (dav:// -> HttpRangeBlockImagePort + Basic Auth -> ZipFs)
        dav_zip = f"dav://davuser:davpass@{srv.host_port}/archives/pack.zip"
        with plyfs.open(dav_zip, cache="sparse") as vfs:
            assert vfs.format == "zip"
            assert vfs.read_text("/readme.txt") == "Hello M3 Multi-Protocol ZIP!"

        # 2. WebDAV directory VFS (PROPFIND Depth 0/1 + GET Range)
        dav_dir = f"dav://davuser:davpass@{srv.host_port}/share/"
        with plyfs.open(dav_dir) as vfs:
            assert vfs.format == "webdav"
            root_names = sorted(vfs.listdir("/"))
            assert root_names == ["docs", "hello.txt"]
            assert vfs.read_text("/hello.txt") == "Hello from RFC 4918 WebDAV!"
            assert vfs.read_text("/docs/guide.txt") == "Nested WebDAV document body."

        if FRONTENDS:
            fe = FRONTENDS[0]
            mnt = tmp_path / f"mnt_dav_{fe}"
            with plyfs.mount(dav_dir, mnt, frontend=fe) as h:
                assert h.is_running
                assert (mnt / "hello.txt").read_text(encoding="utf-8") == "Hello from RFC 4918 WebDAV!"
                assert (mnt / "docs" / "guide.txt").read_text(encoding="utf-8") == "Nested WebDAV document body."
    finally:
        srv.stop()


def test_ftp_range_zip_open_and_cow_mount(tmp_path: Path, monkeypatch) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    zip_bytes = _build_test_zip()
    srv = _LoopbackFtpServer({"/pack.zip": zip_bytes}).start()
    try:
        monkeypatch.setenv("PLYFS_HTTP_CACHE_DIR", str(tmp_path / "ftp_cache"))
        ftp_url = f"ftp://ftpuser:ftppass@127.0.0.1:{srv.port}/pack.zip"

        with plyfs.open(ftp_url, cache="sparse") as vfs:
            assert vfs.format == "zip"
            assert vfs.read_text("/readme.txt") == "Hello M3 Multi-Protocol ZIP!"
            assert vfs.read_text("/nested/meta.json") == '{"m3":true,"protocols":["s3","webdav","ftp"]}'

        assert len(srv.rest_offsets) >= 1
        assert srv.bytes_sent < len(zip_bytes) // 2

        if RW_FRONTENDS:
            fe = RW_FRONTENDS[0]
            mnt = tmp_path / f"mnt_ftp_{fe}"
            cow = tmp_path / f"cow_ftp_{fe}"
            with plyfs.mount(ftp_url, mnt, frontend=fe, cow=cow, cache="sparse") as h:
                assert h.is_running
                assert (mnt / "readme.txt").read_text(encoding="utf-8") == "Hello M3 Multi-Protocol ZIP!"
                (mnt / "ftp_save.txt").write_text("cow-on-ftp-zip", encoding="utf-8")
            assert (cow / "ftp_save.txt").read_text(encoding="utf-8") == "cow-on-ftp-zip"
    finally:
        srv.stop()


def test_cli_m3_s3_and_ftp_cow_mount(tmp_path: Path) -> None:
    """Black-box CLI E2E verifying Windows `plyfs.exe mount` and Linux `plyfs-fuse-overlay`
    accept `s3://` and `ftp://` remote URLs with sparse cache + COW."""
    if not RW_FRONTENDS:
        pytest.skip("no writable mount frontend available")

    win_cli = _find_win_cli()
    linux_cli = _find_linux_fuse_overlay_cli()
    if win_cli is None and linux_cli is None:
        pytest.skip("neither Windows plyfs.exe nor Linux plyfs-fuse-overlay binary found")

    zip_bytes = _build_test_zip()
    s3_srv = _SigV4S3Server(
        {"/cli-bucket/pack.zip": zip_bytes},
        ak="AKIACLITEST",
        sk="wJalrXUtnFEMI/K7MDENG/bPxRfiCYCLIKEY",
    ).start()
    ftp_srv = _LoopbackFtpServer({"/pack.zip": zip_bytes}).start()
    try:
        s3_url = f"s3://cli-bucket/pack.zip?endpoint={urllib.parse.quote(s3_srv.endpoint, safe='')}"
        ftp_url = f"ftp://ftpuser:ftppass@127.0.0.1:{ftp_srv.port}/pack.zip"
        env = os.environ.copy()
        env["AWS_ACCESS_KEY_ID"] = "AKIACLITEST"
        env["AWS_SECRET_ACCESS_KEY"] = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYCLIKEY"
        env["AWS_REGION"] = "us-east-1"

        if win_cli is not None:
            fe = RW_FRONTENDS[0]
            for tag, url in (("s3", s3_url), ("ftp", ftp_url)):
                mnt = tmp_path / f"cli_win_mnt_{tag}"
                cow = tmp_path / f"cli_win_cow_{tag}"
                cdir = tmp_path / f"cli_win_cache_{tag}"
                cmd = [
                    str(win_cli),
                    "mount",
                    url,
                    str(mnt),
                    "--cow",
                    str(cow),
                    "--frontend",
                    fe,
                    "--http-cache",
                    "sparse",
                    "--cache-dir",
                    str(cdir),
                ]
                proc = subprocess.Popen(
                    cmd,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
                )
                try:
                    _wait_for_path(proc, mnt / "readme.txt", timeout_sec=15.0)
                    assert (mnt / "readme.txt").read_text(encoding="utf-8") == "Hello M3 Multi-Protocol ZIP!"
                    (mnt / f"cli_{tag}.txt").write_text(f"cli-cow-{tag}", encoding="utf-8")
                finally:
                    _stop_win_cli(proc)
                assert (cow / f"cli_{tag}.txt").read_text(encoding="utf-8") == f"cli-cow-{tag}"
        elif linux_cli is not None:
            # Fail-closed guard: omitting --allow-remote must reject s3://
            denied = subprocess.run(
                [
                    str(linux_cli),
                    "--lower",
                    s3_url,
                    "--upper",
                    str(tmp_path / "denied_cow"),
                    "--mount",
                    str(tmp_path / "denied_mnt"),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                check=False,
            )
            assert denied.returncode == 2
            assert "requires explicit --allow-remote" in denied.stderr

            for tag, url in (("s3", s3_url), ("ftp", ftp_url)):
                mnt = tmp_path / f"cli_lnx_mnt_{tag}"
                cow = tmp_path / f"cli_lnx_cow_{tag}"
                cdir = tmp_path / f"cli_lnx_cache_{tag}"
                mnt.mkdir(parents=True, exist_ok=True)
                cow.mkdir(parents=True, exist_ok=True)
                cdir.mkdir(parents=True, exist_ok=True)
                cmd = [
                    str(linux_cli),
                    "--lower",
                    url,
                    "--upper",
                    str(cow),
                    "--mount",
                    str(mnt),
                    "--allow-remote",
                    "--http-cache",
                    "sparse",
                    "--cache-dir",
                    str(cdir),
                ]
                proc = subprocess.Popen(
                    cmd,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    _wait_for_path(proc, mnt / "readme.txt", timeout_sec=15.0)
                    assert (mnt / "readme.txt").read_text(encoding="utf-8") == "Hello M3 Multi-Protocol ZIP!"
                    (mnt / f"cli_{tag}.txt").write_text(f"cli-cow-{tag}", encoding="utf-8")
                finally:
                    _stop_linux_cli(proc, mnt)
                assert (cow / f"cli_{tag}.txt").read_text(encoding="utf-8") == f"cli-cow-{tag}"
    finally:
        s3_srv.stop()
        ftp_srv.stop()
