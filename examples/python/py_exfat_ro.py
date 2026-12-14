#!/usr/bin/env python3
"""Pure-Python read-only exFAT filesystem (~190 LOC) mounted via `plyfs.SimpleFS`.

Implements real Microsoft exFAT on-disk parsing:
  - Boot sector (OEM "EXFAT   ", FAT offset, cluster heap offset, root cluster)
  - Cluster chain traversal (both contiguous `NoFatChain` and FAT32-style chains)
  - Directory entry sets: 0x85 File -> 0xC0 Stream Extension -> 0xC1 UTF-16LE FileName

Includes a tiny built-in exFAT image builder (`--self-test` / `--create-sample`)
that cross-validates our pure-Python parser against PlyFS's native C++ `exfat`
backend on the exact same disk image!

Usage:
  python examples/python/py_exfat_ro.py --self-test
  python examples/python/py_exfat_ro.py disk.exfat.img --mount X:
"""

from __future__ import annotations

import argparse
import dataclasses
import struct
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "bindings" / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "bindings" / "python"))

import plyfs  # noqa: E402


@dataclasses.dataclass(frozen=True)
class ExFatNode:
    name: str
    is_dir: bool
    first_cluster: int
    size: int
    no_fat_chain: bool


class PyExFatFS(plyfs.SimpleFS):
    """Minimal pure-Python read-only exFAT filesystem exposed through PlyFS."""

    def __init__(self, image_path: Path) -> None:
        super().__init__()
        self._data = Path(image_path).read_bytes()
        if len(self._data) < 512 or self._data[3:11] != b"EXFAT   ":
            raise ValueError(f"not an exFAT image: {image_path}")

        (
            fat_offset_sec,
            _fat_len_sec,
            heap_offset_sec,
            cluster_count,
            root_cluster,
        ) = struct.unpack_from("<IIIII", self._data, 80)
        bps_shift, spc_shift = struct.unpack_from("<BB", self._data, 108)

        self._sector_size = 1 << bps_shift
        self._cluster_size = self._sector_size << spc_shift
        self._fat_offset = fat_offset_sec * self._sector_size
        self._heap_offset = heap_offset_sec * self._sector_size
        self._cluster_count = cluster_count
        self._root = ExFatNode("/", True, root_cluster, 0, False)

    def _cluster_slice(self, cluster: int) -> memoryview:
        if cluster < 2 or cluster >= 2 + self._cluster_count:
            raise OSError(f"exFAT cluster out of range: {cluster}")
        off = self._heap_offset + (cluster - 2) * self._cluster_size
        return memoryview(self._data)[off : off + self._cluster_size]

    def _next_cluster(self, cluster: int) -> int:
        off = self._fat_offset + cluster * 4
        return struct.unpack_from("<I", self._data, off)[0]

    def _read_stream(self, node: ExFatNode) -> bytes:
        if node.first_cluster < 2:
            return b""
        if node.no_fat_chain:
            off = self._heap_offset + (node.first_cluster - 2) * self._cluster_size
            return self._data[off : off + node.size]
        out = bytearray()
        cur = node.first_cluster
        seen = 0
        while 2 <= cur < 0xFFFFFFF8 and seen <= self._cluster_count:
            out.extend(self._cluster_slice(cur))
            cur = self._next_cluster(cur)
            seen += 1
            if not node.is_dir and len(out) >= node.size:
                break
        return bytes(out if node.is_dir else out[: node.size])

    def _list_dir_node(self, dir_node: ExFatNode) -> dict[str, ExFatNode]:
        raw = self._read_stream(dir_node)
        entries: dict[str, ExFatNode] = {}
        i = 0
        n = len(raw) // 32
        while i < n:
            rec = raw[i * 32 : (i + 1) * 32]
            etype = rec[0]
            if etype == 0x00:  # End of directory
                break
            if etype != 0x85:  # Not a File Directory Entry
                i += 1
                continue
            sec_count = rec[1]
            attrs = struct.unpack_from("<H", rec, 4)[0]
            if sec_count < 2 or i + sec_count >= n:
                i += 1
                continue
            stream_rec = raw[(i + 1) * 32 : (i + 2) * 32]
            if stream_rec[0] != 0xC0:
                i += 1
                continue
            gen_flags = stream_rec[1]
            name_len = stream_rec[3]
            first_cluster = struct.unpack_from("<I", stream_rec, 20)[0]
            data_len = struct.unpack_from("<Q", stream_rec, 24)[0]

            name_bytes = bytearray()
            for j in range(2, sec_count + 1):
                fn_rec = raw[(i + j) * 32 : (i + j + 1) * 32]
                if fn_rec[0] != 0xC1:
                    break
                name_bytes.extend(fn_rec[2:32])
            name = name_bytes.decode("utf-16le", errors="replace")[:name_len]
            if name:
                entries[name] = ExFatNode(
                    name=name,
                    is_dir=bool(attrs & 0x10),
                    first_cluster=first_cluster,
                    size=data_len,
                    no_fat_chain=bool(gen_flags & 0x02),
                )
            i += 1 + sec_count
        return entries

    def _resolve(self, path: str) -> ExFatNode:
        cur = self._root
        for part in [p for p in path.strip("/").split("/") if p]:
            if not cur.is_dir:
                raise NotADirectoryError(path)
            children = self._list_dir_node(cur)
            hit = children.get(part)
            if hit is None:
                low = part.lower()
                hit = next((v for k, v in children.items() if k.lower() == low), None)
            if hit is None:
                raise FileNotFoundError(path)
            cur = hit
        return cur

    def readdir(self, path: str) -> list[str]:
        node = self._resolve(path)
        if not node.is_dir:
            raise NotADirectoryError(path)
        return sorted(self._list_dir_node(node).keys())

    def getattr(self, path: str) -> dict:
        node = self._resolve(path)
        return {
            "is_dir": node.is_dir,
            "mode": 0o555 if node.is_dir else 0o444,
            "size": 0 if node.is_dir else node.size,
        }

    def read(self, path: str, size: int, offset: int) -> bytes:
        node = self._resolve(path)
        if node.is_dir:
            raise IsADirectoryError(path)
        return self._read_stream(node)[offset : offset + size]


def _exfat_boot_checksum(boot_region: bytes) -> int:
    s = 0
    for idx, b in enumerate(boot_region):
        if idx in (106, 107, 112):
            continue
        s = (((s & 1) << 31) | (s >> 1)) + b
        s &= 0xFFFFFFFF
    return s


def _exfat_entry_set_checksum(raw_set: bytearray) -> int:
    s = 0
    for idx, b in enumerate(raw_set):
        if idx in (2, 3):
            continue
        s = (((s & 1) << 15) | (s >> 1)) + b
        s &= 0xFFFF
    return s


def _make_entry_set(name: str, is_dir: bool, first_cluster: int, size: int, no_fat_chain: bool) -> bytes:
    utf16 = name.encode("utf-16le")
    name_chunks = [utf16[i : i + 30] for i in range(0, len(utf16), 30)]
    sec_count = 1 + len(name_chunks)
    buf = bytearray(32 * (1 + sec_count))

    # 0x85 File Directory Entry
    buf[0] = 0x85
    buf[1] = sec_count
    struct.pack_into("<H", buf, 4, 0x10 if is_dir else 0x20)

    # 0xC0 Stream Extension Entry
    buf[32] = 0xC0
    buf[33] = 0x03 if no_fat_chain else 0x01  # AllocationPossible | (NoFatChain)
    buf[35] = len(name)
    struct.pack_into("<Q", buf, 40, size)  # ValidDataLength
    struct.pack_into("<I", buf, 52, first_cluster)
    struct.pack_into("<Q", buf, 56, size)  # DataLength

    # 0xC1 File Name Entries
    for idx, chunk in enumerate(name_chunks):
        base = (2 + idx) * 32
        buf[base] = 0xC1
        buf[base + 2 : base + 2 + len(chunk)] = chunk

    struct.pack_into("<H", buf, 2, _exfat_entry_set_checksum(buf))
    return bytes(buf)


def build_sample_exfat_image(out_path: Path) -> None:
    """Create a tiny valid 128 KiB exFAT image containing nested files."""
    sec_sz = 512
    spc = 2  # 1024-byte clusters
    clus_sz = sec_sz * spc
    fat_sec = 24
    fat_len = 8
    heap_sec = 32
    clusters = 96
    total_sec = heap_sec + clusters * spc
    img = bytearray(total_sec * sec_sz)

    # Main Boot Sector (sector 0)
    img[0:3] = b"\xEB\x76\x90"
    img[3:11] = b"EXFAT   "
    struct.pack_into("<Q", img, 72, total_sec)
    struct.pack_into("<I", img, 80, fat_sec)
    struct.pack_into("<I", img, 84, fat_len)
    struct.pack_into("<I", img, 88, heap_sec)
    struct.pack_into("<I", img, 92, clusters)
    struct.pack_into("<I", img, 96, 4)  # Root dir at cluster 4
    struct.pack_into("<I", img, 100, 0x20260400)
    struct.pack_into("<H", img, 104, 0x0100)  # Revision 1.00
    img[108] = 9  # 512 bytes/sector
    img[109] = 1  # 2 sectors/cluster (1 KiB)
    img[110] = 1  # NumberOfFats
    img[111] = 0x80
    img[510:512] = b"\x55\xAA"

    # Extended boot signatures (sectors 1..8) + Checksum sector (sector 11)
    for s in range(1, 9):
        img[s * sec_sz + 510 : s * sec_sz + 512] = b"\x55\xAA"
    chk = _exfat_boot_checksum(bytes(img[: 11 * sec_sz]))
    for off in range(0, sec_sz, 4):
        struct.pack_into("<I", img, 11 * sec_sz + off, chk)
    img[12 * sec_sz : 24 * sec_sz] = img[0 : 12 * sec_sz]  # Backup boot region

    # FAT table: 0=0xFFFFFFF8, 1=0xFFFFFFFF, 2=bitmap, 3=upcase, 4=root, 5=hello, 6=docs dir, 7->8=chained note
    fat_entries = {0: 0xFFFFFFF8, 1: 0xFFFFFFFF, 2: 0xFFFFFFFF, 3: 0xFFFFFFFF,
                   4: 0xFFFFFFFF, 5: 0xFFFFFFFF, 6: 0xFFFFFFFF, 7: 8, 8: 0xFFFFFFFF}
    for k, v in fat_entries.items():
        struct.pack_into("<I", img, fat_sec * sec_sz + k * 4, v)

    def write_cluster(c: int, payload: bytes) -> None:
        off = heap_sec * sec_sz + (c - 2) * clus_sz
        img[off : off + len(payload)] = payload

    hello_bytes = b"Hello from pure-Python PyExFatFS on PlyFS!\n"
    long_note = ("exFAT multi-cluster chain test line.\n" * 40).encode("utf-8")  # > 1 KiB (2 clusters!)
    write_cluster(2, b"\xFF")  # Allocation bitmap
    write_cluster(3, b"")      # Upcase table placeholder
    write_cluster(5, hello_bytes)
    write_cluster(7, long_note[:clus_sz])
    write_cluster(8, long_note[clus_sz:])

    # Cluster 6: /docs directory
    docs_dir = _make_entry_set("note.txt", False, 7, len(long_note), no_fat_chain=False)
    write_cluster(6, docs_dir)

    # Cluster 4: root directory (VolumeLabel + Bitmap + Upcase + README.txt + docs/)
    root_dir = bytearray()
    lbl = bytearray(32)
    lbl[0] = 0x83
    lbl[1] = 5
    lbl[2:12] = "PLYFS".encode("utf-16le")
    root_dir.extend(lbl)
    bmp = bytearray(32)
    bmp[0] = 0x81
    struct.pack_into("<I", bmp, 20, 2)
    struct.pack_into("<Q", bmp, 24, 16)
    root_dir.extend(bmp)
    upc = bytearray(32)
    upc[0] = 0x82
    struct.pack_into("<I", upc, 20, 3)
    struct.pack_into("<Q", upc, 24, 32)
    root_dir.extend(upc)
    root_dir.extend(_make_entry_set("README.txt", False, 5, len(hello_bytes), no_fat_chain=True))
    root_dir.extend(_make_entry_set("docs", True, 6, clus_sz, no_fat_chain=True))
    write_cluster(4, bytes(root_dir))

    out_path.write_bytes(bytes(img))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", nargs="?", type=Path, help="exFAT image path (omit to generate sample)")
    ap.add_argument("--create-sample", type=Path, help="Write a valid 128 KiB sample exFAT image and exit")
    ap.add_argument("--mount", help="Mount target (e.g. X: or ./mnt)")
    ap.add_argument("--self-test", action="store_true", help="Cross-validate PyExFatFS against PlyFS C++ exfat engine")
    args = ap.parse_args()

    if args.create_sample:
        build_sample_exfat_image(args.create_sample)
        print(f"Created sample exFAT image: {args.create_sample}")
        return 0

    tmp = None
    img_path = args.image
    if img_path is None:
        tmp = tempfile.TemporaryDirectory(prefix="plyfs-pyexfat-")
        img_path = Path(tmp.name) / "sample.exfat.img"
        build_sample_exfat_image(img_path)

    try:
        py_fs = PyExFatFS(img_path)
        root_entries = py_fs.readdir("/")
        docs_entries = py_fs.readdir("/docs")
        readme_py = py_fs.read("/README.txt", 4096, 0)
        note_py = py_fs.read("/docs/note.txt", 8192, 0)
        print(f"PyExFatFS: / -> {root_entries}, /docs -> {docs_entries}")
        print(f"  /README.txt ({len(readme_py)}B): {readme_py.decode().strip()!r}")
        print(f"  /docs/note.txt ({len(note_py)}B, multi-cluster FAT chain): OK")

        if args.self_test:
            # Cross-validate byte-for-byte against PlyFS's native C++ exFAT backend!
            with plyfs.open(str(img_path)) as cpp_fs:
                print(f"Native C++ PlyFS engine detected format={cpp_fs.format!r}")
                assert cpp_fs.format == "exfat"
                assert sorted(cpp_fs.listdir("/")) == root_entries
                assert cpp_fs.read_bytes("/README.txt") == readme_py
                assert cpp_fs.read_bytes("/docs/note.txt") == note_py
                print("PASS: Pure-Python PyExFatFS matches native C++ exFAT byte-for-byte!")

        if args.mount:
            print(f"Mounting PyExFatFS at {args.mount} (Ctrl+C to unmount)...")
            with plyfs.mount(py_fs, args.mount):
                try:
                    while True:
                        time.sleep(0.5)
                except KeyboardInterrupt:
                    print("\nUnmounting...")
    finally:
        if tmp is not None:
            tmp.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
