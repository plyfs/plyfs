#!/usr/bin/env python3
"""
M2 P1.1：生成极小 (<64 KB)、真实可读的 QCOW2 v3 (raw deflate) -> GPT -> ISO9660 复合演示镜像。

用法：
  python3 tools/release/gen_wave1_demo_image.py --out assets/demo-qcow2-iso.qcow2
"""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import zlib

ROOT = Path(__file__).resolve().parent.parent.parent


def make_iso9660(files: list[tuple[str, bytes]]) -> bytes:
    sec = 2048
    n_secs = 20 + len(files)
    iso = bytearray(n_secs * sec)

    # Sector 16: Primary Volume Descriptor
    pvd = 16 * sec
    iso[pvd] = 1
    iso[pvd + 1 : pvd + 6] = b"CD001"
    iso[pvd + 6] = 1
    iso[pvd + 8 : pvd + 40] = b"PLYFS_DEMO".ljust(32, b" ")
    iso[pvd + 40 : pvd + 72] = b"PLYFS_WAVE1_DEMO".ljust(32, b" ")
    struct.pack_into("<I", iso, pvd + 80, n_secs)
    struct.pack_into(">I", iso, pvd + 84, n_secs)
    struct.pack_into("<H", iso, pvd + 120, 1)
    struct.pack_into(">H", iso, pvd + 122, 1)
    struct.pack_into("<H", iso, pvd + 124, 1)
    struct.pack_into(">H", iso, pvd + 126, 1)
    struct.pack_into("<H", iso, pvd + 128, sec)
    struct.pack_into(">H", iso, pvd + 130, sec)

    def make_dr(name: bytes, lba: int, size: int, flags: int) -> bytes:
        rlen = 33 + len(name)
        if rlen % 2 == 1:
            rlen += 1
        rec = bytearray(rlen)
        rec[0] = rlen
        struct.pack_into("<I", rec, 2, lba)
        struct.pack_into(">I", rec, 6, lba)
        struct.pack_into("<I", rec, 10, size)
        struct.pack_into(">I", rec, 14, size)
        rec[25] = flags
        struct.pack_into("<H", rec, 28, 1)
        struct.pack_into(">H", rec, 30, 1)
        rec[32] = len(name)
        rec[33 : 33 + len(name)] = name
        return bytes(rec)

    root_dr = make_dr(b"\x00", 18, sec, 2)
    iso[pvd + 156 : pvd + 156 + len(root_dr)] = root_dr

    # Sector 17: Volume Descriptor Set Terminator
    term = 17 * sec
    iso[term] = 255
    iso[term + 1 : term + 6] = b"CD001"
    iso[term + 6] = 1

    # Sector 18: Root Directory
    pos = 18 * sec
    for fixed in (make_dr(b"\x00", 18, sec, 2), make_dr(b"\x01", 18, sec, 2)):
        iso[pos : pos + len(fixed)] = fixed
        pos += len(fixed)

    for idx, (fname, data) in enumerate(files):
        lba = 19 + idx
        iso_name = (fname.upper() + ";1").encode("ascii")
        rec = make_dr(iso_name, lba, len(data), 0)
        iso[pos : pos + len(rec)] = rec
        pos += len(rec)
        iso[lba * sec : lba * sec + len(data)] = data

    return bytes(iso)


def make_gpt_disk(iso_bytes: bytes) -> bytes:
    lba_size = 512
    part_start_lba = 64
    iso_sectors = (len(iso_bytes) + lba_size - 1) // lba_size
    part_end_lba = part_start_lba + iso_sectors - 1
    # 至少保留 34 个尾备份扇区
    total_lbas = max(512, part_end_lba + 64)
    disk = bytearray(total_lbas * lba_size)

    # LBA 0: Protective MBR
    disk[446 + 4] = 0xEE
    struct.pack_into("<II", disk, 446 + 8, 1, total_lbas - 1)
    disk[510] = 0x55
    disk[511] = 0xAA

    # LBA 2: GPT Partition Entries (entry 0)
    ent_off = 2 * lba_size
    # Basic Data Partition GUID: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
    type_guid = bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7")
    part_guid = bytes.fromhex("11223344556677889900aabbccddeeff")
    disk[ent_off : ent_off + 16] = type_guid
    disk[ent_off + 16 : ent_off + 32] = part_guid
    struct.pack_into("<QQQ", disk, ent_off + 32, part_start_lba, part_end_lba, 0)
    pname = "plyfs-demo".encode("utf-16-le")
    disk[ent_off + 56 : ent_off + 56 + len(pname)] = pname

    entries_crc = zlib.crc32(disk[ent_off : ent_off + 4 * 128]) & 0xFFFFFFFF

    # LBA 1: GPT Header
    hdr_off = 1 * lba_size
    disk[hdr_off : hdr_off + 8] = b"EFI PART"
    struct.pack_into("<IIII", disk, hdr_off + 8, 0x00010000, 92, 0, 0)
    struct.pack_into("<QQQQ", disk, hdr_off + 24, 1, total_lbas - 1, 34, total_lbas - 34)
    disk[hdr_off + 56 : hdr_off + 72] = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    struct.pack_into("<QIII", disk, hdr_off + 72, 2, 4, 128, entries_crc)
    hdr_crc = zlib.crc32(disk[hdr_off : hdr_off + 92]) & 0xFFFFFFFF
    struct.pack_into("<I", disk, hdr_off + 16, hdr_crc)

    # Partition payload
    disk[part_start_lba * lba_size : part_start_lba * lba_size + len(iso_bytes)] = iso_bytes
    return bytes(disk)


def raw_deflate(data: bytes) -> bytes:
    comp = zlib.compressobj(level=9, wbits=-15)
    return comp.compress(data) + comp.flush()


def make_qcow2_v3(raw_disk: bytes) -> bytes:
    # cluster_bits=12 (4 KiB 簇) 可让 L1/L2 元数据仅占 12 KiB，成品文件 < 20 KiB
    cluster_bits = 12
    cluster_size = 1 << cluster_bits
    if len(raw_disk) % cluster_size != 0:
        raw_disk += b"\x00" * (cluster_size - (len(raw_disk) % cluster_size))
    num_clusters = len(raw_disk) // cluster_size
    assert num_clusters <= (cluster_size // 8)

    l1_off = cluster_size
    l2_off = 2 * cluster_size
    data_start = 3 * cluster_size

    out = bytearray(data_start)
    # QCOW2 v3 header (104 bytes)
    struct.pack_into(
        ">IIQIIQIIQQIIQ",
        out,
        0,
        0x514649FB,      # magic "QFI\xfb"
        3,               # version 3
        0,               # backing_file_offset
        0,               # backing_file_size
        cluster_bits,    # cluster_bits = 16 (64 KiB)
        len(raw_disk),   # virtual_size
        0,               # crypt_method = none
        1,               # l1_size
        l1_off,          # l1_table_offset
        0,               # refcount_table_offset
        0,               # refcount_table_clusters
        0,               # nb_snapshots
        0,               # snapshots_offset
    )
    struct.pack_into(">QQII", out, 72, 0, 0, 0, 104)

    # L1[0] -> L2 table offset
    struct.pack_into(">Q", out, l1_off, l2_off | (1 << 63))

    csize_shift = 62 - (cluster_bits - 8)
    for cidx in range(num_clusters):
        chunk = raw_disk[cidx * cluster_size : (cidx + 1) * cluster_size]
        if not any(chunk):
            continue
        comp = raw_deflate(chunk)
        # 写入到当前文件尾并对齐到 512 字节边界
        if len(out) % 512 != 0:
            out.extend(b"\x00" * (512 - (len(out) % 512)))
        coffset = len(out)
        nb_csectors = (len(comp) + 511) // 512
        out.extend(comp)
        if len(comp) % 512 != 0:
            out.extend(b"\x00" * (nb_csectors * 512 - len(comp)))
        l2_ent = (1 << 62) | ((nb_csectors - 1) << csize_shift) | coffset
        struct.pack_into(">Q", out, l2_off + cidx * 8, l2_ent)

    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate <64KB QCOW2->GPT->ISO9660 demo image")
    ap.add_argument("--out", default="assets/demo-qcow2-iso.qcow2")
    args = ap.parse_args()

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)

    readme = (
        b"plyfs + plyfs-backends Wave-1 Live Demo Image\n"
        b"==============================================\n"
        b"Container Chain: QCOW2 (raw deflate compressed) -> GPT ('plyfs-demo') -> ISO 9660\n"
        b"Zero-extraction mount & inspection under pure MIT license.\n"
    )
    hello = b"Hello from plyfs QCOW2 -> GPT -> ISO9660 live demo!\n"
    iso = make_iso9660([("README.TXT", readme), ("HELLO.TXT", hello)])
    disk = make_gpt_disk(iso)
    qcow2 = make_qcow2_v3(disk)
    out_path.write_bytes(qcow2)
    print(f"Generated {out_path.as_posix()} ({len(qcow2)} bytes, virtual={len(disk)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
