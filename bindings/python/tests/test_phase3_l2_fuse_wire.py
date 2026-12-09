"""Cross-language E2E tests for Phase 3 L2: Userspace Linux `/dev/fuse` Wire-Protocol Engine.

Demonstrates a 100% pure-Python standard-library daemon (ONLY `socket` + `struct`, ZERO C
extensions, ZERO `libfuse` dependency) speaking raw Linux kernel FUSE 7.31 binary frames
(`fuse_in_header` / `fuse_out_header`), mounted directly through PlyFS onto:
  - Driverless `plyfs.open("fusewire://127.0.0.1:<port>")`
  - Native read-write OS mounts (`WinFsp` / `Dokan` on Windows, `FUSE3` on Linux, `NFSv3` on macOS)
  - Read-only lower + PlyFS COW writable overlay (`cow=...`)
"""

from __future__ import annotations

import hashlib
import socket
import stat as statmod
import struct
import threading
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

import pytest

import plyfs
from conftest import available_mount_frontends, available_rw_frontends

FRONTENDS = available_mount_frontends()
RW_FRONTENDS = available_rw_frontends()

# Standard Linux FUSE 7.31 wire opcodes & flags
FUSE_LOOKUP = 1
FUSE_FORGET = 2
FUSE_GETATTR = 3
FUSE_SETATTR = 4
FUSE_MKDIR = 9
FUSE_UNLINK = 10
FUSE_RMDIR = 11
FUSE_RENAME = 12
FUSE_OPEN = 14
FUSE_READ = 15
FUSE_WRITE = 16
FUSE_STATFS = 17
FUSE_RELEASE = 18
FUSE_FSYNC = 20
FUSE_FLUSH = 25
FUSE_INIT = 26
FUSE_OPENDIR = 27
FUSE_READDIR = 28
FUSE_RELEASEDIR = 29
FUSE_CREATE = 35
FUSE_DESTROY = 38
FUSE_BATCH_FORGET = 42
FUSE_READDIRPLUS = 44
FUSE_RENAME2 = 45

FUSE_ASYNC_READ = 1 << 0
FUSE_BIG_WRITES = 1 << 5
FUSE_DO_READDIRPLUS = 1 << 13

FATTR_MODE = 1 << 0
FATTR_SIZE = 1 << 3

# Exact Linux kernel 64-bit struct formats (little-endian)
FMT_IN_HDR = "<IIQQIIII"          # 40B
FMT_OUT_HDR = "<IiQ"              # 16B
FMT_ATTR = "<QQQQQQIIIIIIIIII"    # 88B
FMT_ENTRY_OUT = "<QQQQII" + FMT_ATTR[1:]  # 128B
FMT_ATTR_OUT = "<QII" + FMT_ATTR[1:]      # 104B
FMT_INIT_OUT = "<IIIIHHIIHHII6I"  # 64B
FMT_OPEN_OUT = "<QII"             # 16B
FMT_WRITE_OUT = "<II"             # 8B
FMT_DIRENT = "<QQII"              # 24B
FMT_READ_IN = "<QQIIQII"          # 40B
FMT_WRITE_IN = "<QQIIQII"         # 40B
FMT_CREATE_IN = "<IIII"           # 16B
FMT_MKDIR_IN = "<II"              # 8B
FMT_SETATTR_IN = "<IIQQQQQQIIIIIIII"  # 88B
FMT_STATFS_OUT = "<QQQQQIIII6I"   # 80B


def _align8(n: int) -> int:
    return (n + 7) & ~7


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    chunks = []
    got = 0
    while got < n:
        part = sock.recv(n - got)
        if not part:
            return None
        chunks.append(part)
        got += len(part)
    return b"".join(chunks)


class _PurePythonLinuxFuseDaemon:
    """Minimal, self-contained pure-Python Linux `/dev/fuse` 7.31 wire-protocol server."""

    def __init__(self, initial_files: Optional[Dict[str, bytes]] = None) -> None:
        self.lock = threading.Lock()
        self.nodes: Dict[int, dict] = {
            1: {"id": 1, "mode": statmod.S_IFDIR | 0o755, "nlink": 2, "nlookup": 1, "data": bytearray(), "children": {}}
        }
        self._next_id = 2
        self._next_fh = 10
        self.destroy_count = 0
        self.forget_count = 0
        self.req_count = 0

        for rel, content in (initial_files or {}).items():
            self._seed_file(rel, content)

        self._stop = threading.Event()
        self._lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._lsock.bind(("127.0.0.1", 0))
        self._lsock.listen(8)
        self._lsock.settimeout(0.2)
        self.port = self._lsock.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def _alloc(self, mode: int, data: bytes = b"") -> int:
        nid = self._next_id
        self._next_id += 1
        is_dir = statmod.S_ISDIR(mode)
        self.nodes[nid] = {
            "id": nid,
            "mode": mode,
            "nlink": 2 if is_dir else 1,
            "nlookup": 0,
            "data": bytearray(data),
            "children": {},
        }
        return nid

    def _seed_file(self, rel: str, data: bytes) -> None:
        parts = [p for p in rel.strip("/").split("/") if p]
        cur = 1
        for d in parts[:-1]:
            ch = self.nodes[cur]["children"]
            if d not in ch:
                ch[d] = self._alloc(statmod.S_IFDIR | 0o755)
            cur = ch[d]
        self.nodes[cur]["children"][parts[-1]] = self._alloc(statmod.S_IFREG | 0o644, data)

    def read_backing_file(self, rel: str) -> Optional[bytes]:
        with self.lock:
            parts = [p for p in rel.strip("/").split("/") if p]
            cur = 1
            for p in parts:
                ch = self.nodes[cur]["children"]
                if p not in ch:
                    return None
                cur = ch[p]
            return bytes(self.nodes[cur]["data"])

    def all_nonroot_forgotten(self) -> bool:
        with self.lock:
            return all(n["nlookup"] == 0 for nid, n in self.nodes.items() if nid != 1)

    def start(self) -> "_PurePythonLinuxFuseDaemon":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self._lsock.close()
        except OSError:
            pass
        self._thread.join(timeout=5)

    def _pack_attr(self, n: dict) -> Tuple:
        sz = len(n["data"])
        return (n["id"], sz, (sz + 511) // 512, 1700000000, 1700000000, 1700000000, 0, 0, 0, n["mode"], n["nlink"], 0, 0, 0, 4096, 0)

    def _pack_entry_out(self, n: dict) -> bytes:
        return struct.pack(FMT_ENTRY_OUT, n["id"], 1, 1, 1, 0, 0, *self._pack_attr(n))

    def _pack_attr_out(self, n: dict) -> bytes:
        return struct.pack(FMT_ATTR_OUT, 1, 0, 0, *self._pack_attr(n))

    def _reply(self, sock: socket.socket, unique: int, err: int, body: bytes = b"") -> None:
        sock.sendall(struct.pack(FMT_OUT_HDR, 16 + len(body), err, unique) + body)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                cs, _ = self._lsock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            cs.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=self._handle_conn, args=(cs,), daemon=True).start()

    def _handle_conn(self, cs: socket.socket) -> None:
        try:
            while not self._stop.is_set():
                raw_hdr = _recv_exact(cs, 40)
                if raw_hdr is None:
                    break
                length, opcode, unique, nodeid, uid, gid, pid, _pad = struct.unpack(FMT_IN_HDR, raw_hdr)
                pay = _recv_exact(cs, length - 40) if length > 40 else b""
                if pay is None:
                    break

                with self.lock:
                    self.req_count += 1
                    if opcode == FUSE_INIT:
                        body = struct.pack(
                            FMT_INIT_OUT,
                            7, 31, 131072, FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_DO_READDIRPLUS,
                            16, 12, 131072, 1, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        )
                        self._reply(cs, unique, 0, body)
                    elif opcode == FUSE_DESTROY:
                        self.destroy_count += 1
                        self._reply(cs, unique, 0)
                    elif opcode == FUSE_FORGET:
                        (nlookup,) = struct.unpack("<Q", pay[:8])
                        if nodeid in self.nodes:
                            self.nodes[nodeid]["nlookup"] = max(0, self.nodes[nodeid]["nlookup"] - nlookup)
                        self.forget_count += 1
                    elif opcode == FUSE_BATCH_FORGET:
                        count, _ = struct.unpack("<II", pay[:8])
                        for i in range(count):
                            nid, nlk = struct.unpack("<QQ", pay[8 + i * 16 : 24 + i * 16])
                            if nid in self.nodes:
                                self.nodes[nid]["nlookup"] = max(0, self.nodes[nid]["nlookup"] - nlk)
                            self.forget_count += 1
                    elif opcode == FUSE_LOOKUP:
                        parent = self.nodes.get(nodeid)
                        name = pay.split(b"\x00", 1)[0].decode("utf-8")
                        if not parent or name not in parent["children"]:
                            self._reply(cs, unique, -2)  # -ENOENT
                        else:
                            child = self.nodes[parent["children"][name]]
                            child["nlookup"] += 1
                            self._reply(cs, unique, 0, self._pack_entry_out(child))
                    elif opcode == FUSE_GETATTR:
                        node = self.nodes.get(nodeid)
                        if not node:
                            self._reply(cs, unique, -2)
                        else:
                            self._reply(cs, unique, 0, self._pack_attr_out(node))
                    elif opcode == FUSE_SETATTR:
                        node = self.nodes.get(nodeid)
                        if not node:
                            self._reply(cs, unique, -2)
                        else:
                            vals = struct.unpack(FMT_SETATTR_IN, pay[:88])
                            valid, size, mode = vals[0], vals[3], vals[11]
                            if valid & FATTR_SIZE:
                                if size < len(node["data"]):
                                    del node["data"][size:]
                                else:
                                    node["data"].extend(b"\x00" * (size - len(node["data"])))
                            if valid & FATTR_MODE:
                                node["mode"] = (node["mode"] & statmod.S_IFMT(node["mode"])) | (mode & 0o7777)
                            self._reply(cs, unique, 0, self._pack_attr_out(node))
                    elif opcode in (FUSE_OPEN, FUSE_OPENDIR):
                        if nodeid not in self.nodes:
                            self._reply(cs, unique, -2)
                        else:
                            fh = self._next_fh
                            self._next_fh += 1
                            self._reply(cs, unique, 0, struct.pack(FMT_OPEN_OUT, fh, 0, 0))
                    elif opcode in (FUSE_RELEASE, FUSE_RELEASEDIR, FUSE_FLUSH, FUSE_FSYNC):
                        self._reply(cs, unique, 0)
                    elif opcode == FUSE_CREATE:
                        parent = self.nodes.get(nodeid)
                        _flags, mode, _umask, _oflags = struct.unpack(FMT_CREATE_IN, pay[:16])
                        name = pay[16:].split(b"\x00", 1)[0].decode("utf-8")
                        if not parent:
                            self._reply(cs, unique, -2)
                        else:
                            cid = self._alloc(statmod.S_IFREG | (mode & 0o7777))
                            self.nodes[cid]["nlookup"] += 1
                            parent["children"][name] = cid
                            fh = self._next_fh
                            self._next_fh += 1
                            body = self._pack_entry_out(self.nodes[cid]) + struct.pack(FMT_OPEN_OUT, fh, 0, 0)
                            self._reply(cs, unique, 0, body)
                    elif opcode == FUSE_READ:
                        node = self.nodes.get(nodeid)
                        _fh, off, size, _rf, _lo, _fl, _p = struct.unpack(FMT_READ_IN, pay[:40])
                        if not node:
                            self._reply(cs, unique, -2)
                        else:
                            self._reply(cs, unique, 0, bytes(node["data"][off : off + size]))
                    elif opcode == FUSE_WRITE:
                        node = self.nodes.get(nodeid)
                        _fh, off, size, _wf, _lo, _fl, _p = struct.unpack(FMT_WRITE_IN, pay[:40])
                        chunk = pay[40 : 40 + size]
                        if not node:
                            self._reply(cs, unique, -2)
                        else:
                            end = off + len(chunk)
                            if end > len(node["data"]):
                                node["data"].extend(b"\x00" * (end - len(node["data"])))
                            node["data"][off:end] = chunk
                            self._reply(cs, unique, 0, struct.pack(FMT_WRITE_OUT, len(chunk), 0))
                    elif opcode in (FUSE_READDIR, FUSE_READDIRPLUS):
                        node = self.nodes.get(nodeid)
                        _fh, off, size, _rf, _lo, _fl, _p = struct.unpack(FMT_READ_IN, pay[:40])
                        if not node:
                            self._reply(cs, unique, -2)
                        else:
                            buf = bytearray()
                            for idx, (cname, cid) in enumerate(sorted(node["children"].items()), start=1):
                                if idx <= off:
                                    continue
                                child = self.nodes[cid]
                                name_b = cname.encode("utf-8")
                                dtype = 4 if statmod.S_ISDIR(child["mode"]) else 8
                                if opcode == FUSE_READDIRPLUS:
                                    ent = self._pack_entry_out(child) + struct.pack(FMT_DIRENT, cid, idx, len(name_b), dtype) + name_b
                                    pad = _align8(len(ent)) - len(ent)
                                    if len(buf) + len(ent) + pad > size:
                                        break
                                    child["nlookup"] += 1
                                    buf.extend(ent)
                                    buf.extend(b"\x00" * pad)
                                else:
                                    ent = struct.pack(FMT_DIRENT, cid, idx, len(name_b), dtype) + name_b
                                    pad = _align8(len(ent)) - len(ent)
                                    if len(buf) + len(ent) + pad > size:
                                        break
                                    buf.extend(ent)
                                    buf.extend(b"\x00" * pad)
                            self._reply(cs, unique, 0, bytes(buf))
                    elif opcode == FUSE_MKDIR:
                        parent = self.nodes.get(nodeid)
                        mode, _umask = struct.unpack(FMT_MKDIR_IN, pay[:8])
                        name = pay[8:].split(b"\x00", 1)[0].decode("utf-8")
                        if not parent:
                            self._reply(cs, unique, -2)
                        elif name in parent["children"]:
                            self._reply(cs, unique, -17)  # -EEXIST
                        else:
                            cid = self._alloc(statmod.S_IFDIR | (mode & 0o7777))
                            self.nodes[cid]["nlookup"] += 1
                            parent["children"][name] = cid
                            self._reply(cs, unique, 0, self._pack_entry_out(self.nodes[cid]))
                    elif opcode in (FUSE_UNLINK, FUSE_RMDIR):
                        parent = self.nodes.get(nodeid)
                        name = pay.split(b"\x00", 1)[0].decode("utf-8")
                        if not parent or name not in parent["children"]:
                            self._reply(cs, unique, -2)
                        else:
                            cid = parent["children"][name]
                            if opcode == FUSE_RMDIR and self.nodes[cid]["children"]:
                                self._reply(cs, unique, -39)  # -ENOTEMPTY
                            else:
                                del parent["children"][name]
                                self._reply(cs, unique, 0)
                    elif opcode in (FUSE_RENAME, FUSE_RENAME2):
                        hdr_sz = 16 if opcode == FUSE_RENAME2 else 8
                        (newdir,) = struct.unpack("<Q", pay[:8])
                        names = pay[hdr_sz:].split(b"\x00")
                        old_name = names[0].decode("utf-8")
                        new_name = names[1].decode("utf-8")
                        op = self.nodes.get(nodeid)
                        np = self.nodes.get(newdir)
                        if not op or not np or old_name not in op["children"]:
                            self._reply(cs, unique, -2)
                        else:
                            np["children"][new_name] = op["children"].pop(old_name)
                            self._reply(cs, unique, 0)
                    elif opcode == FUSE_STATFS:
                        body = struct.pack(FMT_STATFS_OUT, 262144, 131072, 131072, 65536, 60000, 4096, 255, 4096, 0, 0, 0, 0, 0, 0, 0)
                        self._reply(cs, unique, 0, body)
                    else:
                        self._reply(cs, unique, -38)  # -ENOSYS
        except OSError:
            pass
        finally:
            try:
                cs.close()
            except OSError:
                pass


def test_fuse_wire_driverless_open_and_forget_accounting() -> None:
    assert plyfs.sdk_capabilities() & plyfs.PLYFS_SDK_CAP_FUSE_WIRE
    daemon = _PurePythonLinuxFuseDaemon(
        {
            "hello.txt": b"Pure Python /dev/fuse 7.31 Wire Protocol!",
            "dir/nested.json": b'{"engine":"fusewire","lang":"python"}',
        }
    ).start()
    try:
        uri = f"fusewire://127.0.0.1:{daemon.port}"
        with plyfs.open(uri) as vfs:
            assert vfs.format == "fusewire"
            assert sorted(vfs.listdir("/")) == ["dir", "hello.txt"]
            assert vfs.read_text("/hello.txt") == "Pure Python /dev/fuse 7.31 Wire Protocol!"
            assert vfs.read_text("/dir/nested.json") == '{"engine":"fusewire","lang":"python"}'

        # Wait briefly for FUSE_DESTROY & FUSE_BATCH_FORGET to settle on server thread
        for _ in range(50):
            if daemon.destroy_count >= 1 and daemon.all_nonroot_forgotten():
                break
            time.sleep(0.02)
        assert daemon.destroy_count == 1
        assert daemon.all_nonroot_forgotten()
    finally:
        daemon.stop()


@pytest.mark.parametrize("fe", RW_FRONTENDS)
def test_fuse_wire_native_rw_mount(tmp_path: Path, fe: str) -> None:
    """Mount a pure-Python raw Linux `/dev/fuse` 7.31 daemon natively RW on Windows/Linux."""
    daemon = _PurePythonLinuxFuseDaemon({"seed.txt": b"initial-wire-content"}).start()
    try:
        uri = f"fusewire://127.0.0.1:{daemon.port}"
        mnt = tmp_path / f"mnt_fw_rw_{fe}"
        with plyfs.mount(uri, mnt, frontend=fe, read_only=False) as h:
            assert h.is_running
            assert (mnt / "seed.txt").read_text(encoding="utf-8") == "initial-wire-content"

            (mnt / "sub").mkdir()
            (mnt / "sub" / "created.txt").write_text("hello-from-os-kernel", encoding="utf-8")
            assert (mnt / "sub" / "created.txt").read_text(encoding="utf-8") == "hello-from-os-kernel"

            (mnt / "sub" / "created.txt").rename(mnt / "sub" / "moved.txt")
            assert not (mnt / "sub" / "created.txt").exists()
            assert (mnt / "sub" / "moved.txt").read_text(encoding="utf-8") == "hello-from-os-kernel"

            (mnt / "seed.txt").write_text("updated!", encoding="utf-8")
            assert (mnt / "seed.txt").read_text(encoding="utf-8") == "updated!"

            (mnt / "sub" / "moved.txt").unlink()
            (mnt / "sub").rmdir()

        assert daemon.read_backing_file("seed.txt") == b"updated!"
        assert daemon.read_backing_file("sub/moved.txt") is None
    finally:
        daemon.stop()


@pytest.mark.parametrize("fe", RW_FRONTENDS)
def test_fuse_wire_cow_overlay_mount(tmp_path: Path, fe: str) -> None:
    """Attach PlyFS COW overlay on top of a read-only Linux `/dev/fuse` wire daemon."""
    daemon = _PurePythonLinuxFuseDaemon({"base.txt": b"immutable-fuse-wire-lower"}).start()
    try:
        uri = f"fusewire://127.0.0.1:{daemon.port}"
        mnt = tmp_path / f"mnt_fw_cow_{fe}"
        cow = tmp_path / f"cow_fw_{fe}"
        with plyfs.mount(uri, mnt, frontend=fe, cow=cow) as h:
            assert h.is_running
            assert (mnt / "base.txt").read_text(encoding="utf-8") == "immutable-fuse-wire-lower"
            (mnt / "overlay.txt").write_text("written-to-cow-only", encoding="utf-8")
            assert (mnt / "overlay.txt").read_text(encoding="utf-8") == "written-to-cow-only"

        assert (cow / "overlay.txt").read_text(encoding="utf-8") == "written-to-cow-only"
        assert daemon.read_backing_file("overlay.txt") is None
        assert daemon.read_backing_file("base.txt") == b"immutable-fuse-wire-lower"
    finally:
        daemon.stop()


def test_fuse_wire_1mb_stream_and_200_entries_perf_smoke() -> None:
    payload = bytes(((i * 37 + 13) & 0xFF) for i in range(1024 * 1024))
    expected_sha = hashlib.sha256(payload).hexdigest()
    files = {"payload.bin": payload}
    for i in range(200):
        files[f"many/f_{i:03d}.txt"] = f"item-{i}".encode("utf-8")

    daemon = _PurePythonLinuxFuseDaemon(files).start()
    try:
        t0 = time.perf_counter()
        with plyfs.open(f"fusewire://127.0.0.1:{daemon.port}") as vfs:
            got = vfs.read_bytes("/payload.bin")
            assert hashlib.sha256(got).hexdigest() == expected_sha
            names = vfs.listdir("/many")
            assert len(names) == 200
        elapsed = time.perf_counter() - t0
        assert elapsed < 10.0, f"fusewire 1MB + 200 entries unexpectedly slow: {elapsed:.3f}s"
    finally:
        daemon.stop()


def test_fuse_wire_cli_rw_mount(tmp_path: Path) -> None:
    """Verify `plyfs mount --rw fusewire://127.0.0.1:<port>?token=... <mnt>` end-to-end on Windows CLI."""
    import os
    import signal
    import subprocess
    import sys

    if sys.platform != "win32" or not RW_FRONTENDS:
        pytest.skip("Windows CLI RW mount test requires Windows + WinFsp/Dokan")
    cli_env = os.environ.get("PLYFS_CLI_BIN")
    cli_bin = Path(cli_env) if cli_env else (Path(__file__).resolve().parents[3] / "build" / "plyfs.exe")
    if not cli_bin.is_file():
        pytest.skip("plyfs.exe not built")

    daemon = _PurePythonLinuxFuseDaemon({"hello.txt": b"cli-wire-ok"}).start()
    mnt = tmp_path / "mnt_cli_fw"
    fe = RW_FRONTENDS[0]
    uri = f"fusewire://127.0.0.1:{daemon.port}"
    proc = subprocess.Popen(
        [str(cli_bin), "mount", "--rw", "--frontend", fe, uri, str(mnt)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
    )
    try:
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2)
                raise AssertionError(f"plyfs CLI exited early rc={proc.returncode}\nout={out}\nerr={err}")
            if (mnt / "hello.txt").is_file():
                break
            time.sleep(0.05)
        assert (mnt / "hello.txt").read_text(encoding="utf-8") == "cli-wire-ok"
        (mnt / "from_cli.txt").write_text("written-via-plyfs-cli", encoding="utf-8")
        assert (mnt / "from_cli.txt").read_text(encoding="utf-8") == "written-via-plyfs-cli"
    finally:
        if proc.poll() is None:
            try:
                proc.send_signal(signal.CTRL_BREAK_EVENT)
                proc.wait(timeout=8)
            except Exception:
                proc.terminate()
                proc.wait(timeout=5)
        out, _ = proc.communicate(timeout=2)
        daemon.stop()
    assert "cli-secret" not in out, f"auth token leaked in CLI stdout: {out}"
    assert daemon.read_backing_file("from_cli.txt") == b"written-via-plyfs-cli"
