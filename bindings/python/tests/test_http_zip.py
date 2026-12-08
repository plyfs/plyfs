"""End-to-end Python tests for HTTP(S) Range + ZipFs + 3-tier cache + COW mount."""

from __future__ import annotations

import hashlib
import io
import os
import threading
import zipfile
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Tuple

import pytest

import plyfs
from conftest import available_mount_frontends, available_rw_frontends

FRONTENDS = available_mount_frontends()
RW_FRONTENDS = available_rw_frontends()


def _make_deterministic_blob(size: int) -> bytes:
    """Build pseudo-random Store payload that keeps ZIP size > 3 MiB."""
    chunks = []
    block = hashlib.sha256(b"plyfs-store-seed-0").digest()
    while sum(len(c) for c in chunks) < size:
        block = hashlib.sha256(block).digest() * 128  # 4096 bytes
        chunks.append(block)
    return b"".join(chunks)[:size]


def _make_compressible_blob(size: int) -> bytes:
    unit = (b"PLYFS_DEFLATE_ROW_0123456789ABCDEF_" * 120)[:4096]
    blocks = []
    n_blocks = (size + 4095) // 4096
    for i in range(n_blocks):
        tag = f"BLK{i:05d}".encode("ascii")
        blocks.append(tag + unit[len(tag) :])
    return b"".join(blocks)[:size]


class _LoopbackZipServer:
    def __init__(self, routes: Dict[str, Tuple[bytes, bool, str]]) -> None:
        # route -> (payload, support_range, etag)
        self.routes = routes
        self.lock = threading.Lock()
        self.get_counts: Dict[str, int] = defaultdict(int)
        self.bytes_sent: Dict[str, int] = defaultdict(int)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def do_HEAD(self) -> None:  # noqa: N802
                route = outer.routes.get(self.path)
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                payload, support_range, etag = route
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Accept-Ranges", "bytes" if support_range else "none")
                if etag:
                    self.send_header("ETag", etag)
                self.send_header("Connection", "close")
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                route = outer.routes.get(self.path)
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                payload, support_range, etag = route
                with outer.lock:
                    outer.get_counts[self.path] += 1

                range_hdr = self.headers.get("Range")
                if support_range and range_hdr and range_hdr.startswith("bytes="):
                    spec = range_hdr[6:].split(",", 1)[0].strip()
                    start_s, end_s = spec.split("-", 1)
                    start = int(start_s) if start_s else 0
                    end = int(end_s) if end_s else len(payload) - 1
                    end = min(end, len(payload) - 1)
                    if start < 0 or start >= len(payload) or start > end:
                        self.send_response(416)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return
                    chunk = payload[start : end + 1]
                    try:
                        self.send_response(206)
                        self.send_header("Content-Length", str(len(chunk)))
                        self.send_header(
                            "Content-Range", f"bytes {start}-{end}/{len(payload)}"
                        )
                        self.send_header("Accept-Ranges", "bytes")
                        if etag:
                            self.send_header("ETag", etag)
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        with outer.lock:
                            outer.bytes_sent[self.path] += len(chunk)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                    return

                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header(
                        "Accept-Ranges", "bytes" if support_range else "none"
                    )
                    if etag:
                        self.send_header("ETag", etag)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    mv = memoryview(payload)
                    for off in range(0, len(payload), 65536):
                        part = mv[off : off + 65536]
                        self.wfile.write(part)
                        self.wfile.flush()
                        with outer.lock:
                            outer.bytes_sent[self.path] += len(part)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._srv.server_address
        return f"http://{host}:{port}"

    def start(self) -> "_LoopbackZipServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=5)

    def reset_metrics(self) -> None:
        with self.lock:
            self.get_counts.clear()
            self.bytes_sent.clear()


@pytest.fixture(scope="module")
def http_zip_server():
    unused_blob = _make_deterministic_blob(3 * 1024 * 1024)
    deflate_blob = _make_compressible_blob(2 * 1024 * 1024 + 512 * 1024)

    buf_big = io.BytesIO()
    with zipfile.ZipFile(buf_big, "w") as zf:
        zf.writestr("heavy/unused.bin", unused_blob, compress_type=zipfile.ZIP_STORED)
        zf.writestr(
            "large/checkpointed.bin", deflate_blob, compress_type=zipfile.ZIP_DEFLATED
        )
        zf.writestr("readme.txt", "Hello HTTP ZIP v0.3.5!", compress_type=zipfile.ZIP_STORED)
        zf.writestr(
            "nested/info.json",
            '{"phase":2,"engine":"zip_fs"}',
            compress_type=zipfile.ZIP_DEFLATED,
        )
    dataset_zip = buf_big.getvalue()

    buf_small = io.BytesIO()
    with zipfile.ZipFile(buf_small, "w") as zf:
        zf.writestr("readme.txt", "No-Cache HTTP Check!", compress_type=zipfile.ZIP_STORED)
        zf.writestr(
            "nested/info.json",
            '{"no_range":true}',
            compress_type=zipfile.ZIP_DEFLATED,
        )
    small_zip = buf_small.getvalue()

    srv = _LoopbackZipServer(
        {
            "/dataset.zip": (dataset_zip, True, '"ds-etag-1"'),
            "/nocache.zip": (small_zip, True, '"nc-etag-1"'),
            "/no-range.zip": (small_zip, False, '"nr-etag-1"'),
        }
    ).start()
    try:
        yield srv, dataset_zip, deflate_blob
    finally:
        srv.stop()


def test_open_http_zip_partial_fetch_and_deflate_seek(http_zip_server, tmp_path: Path, monkeypatch) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    srv, dataset_zip, deflate_blob = http_zip_server
    monkeypatch.setenv("PLYFS_HTTP_CACHE_DIR", str(tmp_path / "cache_sparse"))
    srv.reset_metrics()

    with plyfs.open(f"{srv.url}/dataset.zip", cache="sparse") as vfs:
        assert vfs.read_text("/readme.txt") == "Hello HTTP ZIP v0.3.5!"
        assert vfs.read_text("/nested/info.json") == '{"phase":2,"engine":"zip_fs"}'
        # Read tail of >2.5 MiB Deflate member via DeflateCheckpointReader
        with vfs.open_file("/large/checkpointed.bin") as fh:
            tail_off = len(deflate_blob) - 4096
            fh.seek(tail_off)
            got_tail = fh.read(4096)
            assert got_tail == deflate_blob[tail_off : tail_off + 4096]
            mid_off = 1024 * 1024 + 321
            fh.seek(mid_off)
            got_mid = fh.read(4096)
            assert got_mid == deflate_blob[mid_off : mid_off + 4096]

    sent = srv.bytes_sent["/dataset.zip"]
    assert len(dataset_zip) > 3 * 1024 * 1024
    assert sent < len(dataset_zip) // 3, (
        f"Expected partial HTTP Range fetch << {len(dataset_zip)}, got {sent} bytes"
    )


def test_open_http_zip_cache_none(http_zip_server) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    srv, _, _ = http_zip_server
    srv.reset_metrics()

    with plyfs.open(f"{srv.url}/nocache.zip", cache="none") as vfs:
        txt1 = vfs.read_text("/readme.txt")
        gets1 = srv.get_counts["/nocache.zip"]
        txt2 = vfs.read_text("/readme.txt")
        gets2 = srv.get_counts["/nocache.zip"]
        assert txt1 == "No-Cache HTTP Check!"
        assert txt2 == "No-Cache HTTP Check!"
        assert gets2 > gets1, f"Expected cache='none' to re-fetch over HTTP ({gets1} -> {gets2})"


def test_open_http_zip_no_range_and_full_fallback(http_zip_server, tmp_path: Path, monkeypatch) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    srv, _, _ = http_zip_server
    monkeypatch.setenv("PLYFS_HTTP_CACHE_DIR", str(tmp_path / "cache_full"))
    monkeypatch.delenv("PLYFS_HTTP_CACHE_FILE", raising=False)

    with pytest.raises(plyfs.PlyfsError):
        plyfs.open(f"{srv.url}/no-range.zip", cache="sparse")

    with plyfs.open(f"{srv.url}/no-range.zip", cache="full") as vfs:
        assert vfs.read_text("/readme.txt") == "No-Cache HTTP Check!"
        assert vfs.read_text("/nested/info.json") == '{"no_range":true}'


@pytest.mark.parametrize("fe", RW_FRONTENDS)
def test_mount_http_zip_cow_sparse(fe: str, http_zip_server, tmp_path: Path, monkeypatch) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    srv, dataset_zip, _ = http_zip_server
    monkeypatch.setenv("PLYFS_HTTP_CACHE_DIR", str(tmp_path / f"cache_mnt_{fe}"))
    srv.reset_metrics()

    mnt = tmp_path / f"mnt_http_zip_{fe}"
    cow_dir = tmp_path / f"cow_http_zip_{fe}"
    with plyfs.mount(
        f"{srv.url}/dataset.zip", mnt, frontend=fe, cow=cow_dir, cache="sparse"
    ) as h:
        assert h.is_running
        assert (mnt / "readme.txt").read_text(encoding="utf-8") == "Hello HTTP ZIP v0.3.5!"
        assert (mnt / "nested" / "info.json").read_text(
            encoding="utf-8"
        ) == '{"phase":2,"engine":"zip_fs"}'

        note = mnt / "cow_note.txt"
        note.write_text("written-over-http-zip", encoding="utf-8")
        assert note.read_text(encoding="utf-8") == "written-over-http-zip"

    assert (cow_dir / "cow_note.txt").read_text(encoding="utf-8") == "written-over-http-zip"
    assert srv.bytes_sent["/dataset.zip"] < len(dataset_zip) // 4


@pytest.mark.parametrize("fe", FRONTENDS)
def test_mount_http_zip_full_fallback(fe: str, http_zip_server, tmp_path: Path, monkeypatch) -> None:
    if not (plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_VFS_OPEN):
        pytest.skip("plyfs-sdk built without plyfs_backends")

    srv, _, _ = http_zip_server
    monkeypatch.setenv("PLYFS_HTTP_CACHE_DIR", str(tmp_path / f"cache_full_mnt_{fe}"))

    mnt = tmp_path / f"mnt_full_{fe}"
    with plyfs.mount(f"{srv.url}/no-range.zip", mnt, frontend=fe, cache="full") as h:
        assert h.is_running
        assert (mnt / "readme.txt").read_text(encoding="utf-8") == "No-Cache HTTP Check!"
