"""PLYIDX02: Immutable mmap-friendly binary directory index with D/F/L symlinks,
CRC32 integrity header, and generation-numbered atomic swap.
"""

from __future__ import annotations

import hashlib
import mmap
import os
import stat
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any

MAGIC = b"PLYIDX02"
VERSION = 2
FLAG_HAS_SYMLINKS = 1 << 0

# Header (48 bytes):
#   8s magic ("PLYIDX02")
#   I  version (2)
#   I  flags
#   Q  generation
#   I  entry_count
#   I  strings_offset
#   I  strings_bytes
#   I  crc32
#   Q  reserved
HEADER_FMT = "<8sIIQIIIIQ"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
assert HEADER_SIZE == 48

# Entry (32 bytes):
#   Q  path_hash (64-bit blake2b prefix of UTF-8 rel path)
#   I  path_off
#   H  path_len
#   B  kind ('D'=68, 'F'=70, 'L'=76)
#   B  mode_flags (bit 0 = executable)
#   Q  size (file bytes for 'F', target len for 'L', 0 for 'D')
#   I  target_off (symlink target for 'L', digest hex for 'F', 0 for 'D')
#   H  target_len
#   H  reserved
ENTRY_FMT = "<QIHBBQIH H".replace(" ", "")
ENTRY_SIZE = struct.calcsize(ENTRY_FMT)
assert ENTRY_SIZE == 32


def _path_hash64(rel_bytes: bytes) -> int:
    return int.from_bytes(hashlib.blake2b(rel_bytes, digest_size=8).digest(), "little")


def _file_digest16(path: Path) -> bytes:
    h = hashlib.blake2b(digest_size=16)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().encode("ascii")


def _next_generation(out_dir: Path) -> int:
    ptr = out_dir / "index.current"
    if ptr.is_file():
        text = ptr.read_text(encoding="utf-8").strip()
        if text.startswith("index.gen-") and text.endswith(".plyidx"):
            try:
                return int(text[len("index.gen-"):-len(".plyidx")]) + 1
            except ValueError:
                pass
    existing = []
    for p in out_dir.glob("index.gen-*.plyidx"):
        stem = p.name[len("index.gen-"):-len(".plyidx")]
        if stem.isdigit():
            existing.append(int(stem))
    return (max(existing) + 1) if existing else 1


def build_plyidx02(
    source_dir: Path,
    out_dir: Path,
    generation: int | None = None,
    hash_files: bool = True,
) -> dict[str, Any]:
    """Build an immutable PLYIDX02 binary index (D/F/L) and atomically swap index.current."""
    src = Path(source_dir).resolve(strict=True)
    if not src.is_dir():
        raise ValueError(f"not a directory: {src}")
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    gen = generation if generation is not None else _next_generation(out)
    records: list[tuple[int, bytes, int, int, int, bytes]] = []
    dirs = files = symlinks = 0
    total_file_bytes = 0

    for dp, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames.sort()
        filenames.sort()
        dp_path = Path(dp)
        # Note: os.walk puts symlinks-to-dirs into dirnames when followlinks=False
        for name in dirnames:
            p = dp_path / name
            rel = p.relative_to(src).as_posix().encode("utf-8")
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode):
                tgt = os.readlink(p).encode("utf-8")
                records.append((_path_hash64(rel), rel, ord("L"), 0, len(tgt), tgt))
                symlinks += 1
            else:
                records.append((_path_hash64(rel), rel, ord("D"), 0, 0, b""))
                dirs += 1
        for name in filenames:
            p = dp_path / name
            rel = p.relative_to(src).as_posix().encode("utf-8")
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode):
                tgt = os.readlink(p).encode("utf-8")
                records.append((_path_hash64(rel), rel, ord("L"), 0, len(tgt), tgt))
                symlinks += 1
            elif stat.S_ISREG(st.st_mode):
                mode_flags = 1 if (st.st_mode & 0o111) else 0
                ref = _file_digest16(p) if hash_files else b""
                records.append((_path_hash64(rel), rel, ord("F"), mode_flags, st.st_size, ref))
                files += 1
                total_file_bytes += st.st_size

    # Deterministic sort by (path_hash, rel_bytes) for O(log N) binary search over mmap
    records.sort(key=lambda r: (r[0], r[1]))

    flags = FLAG_HAS_SYMLINKS if symlinks > 0 else 0
    entry_count = len(records)
    strings_offset = HEADER_SIZE + entry_count * ENTRY_SIZE

    str_pool = bytearray()
    entry_table = bytearray(entry_count * ENTRY_SIZE)
    for i, (ph, rel, kind, mflags, sz, target) in enumerate(records):
        p_off = len(str_pool)
        str_pool.extend(rel)
        if target:
            t_off = len(str_pool)
            str_pool.extend(target)
            t_len = len(target)
        else:
            t_off = 0
            t_len = 0
        struct.pack_into(
            ENTRY_FMT,
            entry_table,
            i * ENTRY_SIZE,
            ph,
            p_off,
            len(rel),
            kind,
            mflags,
            sz,
            t_off,
            t_len,
            0,
        )

    strings_bytes = len(str_pool)
    header_prefix = struct.pack(
        "<8sIIQIII",
        MAGIC,
        VERSION,
        flags,
        gen,
        entry_count,
        strings_offset,
        strings_bytes,
    )
    crc = zlib.crc32(header_prefix)
    crc = zlib.crc32(entry_table, crc)
    crc = zlib.crc32(str_pool, crc) & 0xFFFFFFFF

    header = struct.pack(
        HEADER_FMT,
        MAGIC,
        VERSION,
        flags,
        gen,
        entry_count,
        strings_offset,
        strings_bytes,
        crc,
        0,
    )

    gen_name = f"index.gen-{gen}.plyidx"
    dest = out / gen_name
    with tempfile.NamedTemporaryFile(dir=out, prefix=".plyidx-tmp-", delete=False) as tf:
        tmp_path = Path(tf.name)
        tf.write(header)
        tf.write(entry_table)
        tf.write(str_pool)
        tf.flush()
        os.fsync(tf.fileno())
    tmp_path.replace(dest)

    # Generation-numbered atomic pointer swap (never overwrites live mmap'd generation file)
    ptr_dest = out / "index.current"
    with tempfile.NamedTemporaryFile(dir=out, prefix=".plyidx-ptr-", delete=False) as pf:
        ptr_tmp = Path(pf.name)
        pf.write((gen_name + "\n").encode("utf-8"))
        pf.flush()
        os.fsync(pf.fileno())
    ptr_tmp.replace(ptr_dest)

    index_bytes = dest.stat().st_size
    return {
        "format": "PLYIDX02",
        "generation": gen,
        "index_path": dest.as_posix(),
        "current_pointer": ptr_dest.as_posix(),
        "entries": entry_count,
        "dirs": dirs,
        "files": files,
        "symlinks": symlinks,
        "source_bytes": total_file_bytes,
        "index_bytes": index_bytes,
        "bytes_per_inode": round(index_bytes / entry_count, 2) if entry_count else 0.0,
        "crc32": f"{crc:08x}",
    }


def resolve_index_path(path: Path) -> Path:
    p = Path(path).resolve()
    if p.is_dir():
        ptr = p / "index.current"
        if not ptr.is_file():
            raise FileNotFoundError(f"no index.current in {p}")
        return p / ptr.read_text(encoding="utf-8").strip()
    return p


class PlyIdx02Reader:
    """Zero-copy mmap reader with CRC32 verification and O(log N) binary lookup."""

    def __init__(self, index_path: Path, verify_crc: bool = True):
        self.path = resolve_index_path(index_path)
        self._fp = self.path.open("rb")
        self._size = os.fstat(self._fp.fileno()).st_size
        if self._size < HEADER_SIZE:
            self._fp.close()
            raise ValueError(f"truncated PLYIDX02 file: {self.path}")
        self._mm = mmap.mmap(self._fp.fileno(), 0, access=mmap.ACCESS_READ)
        (
            magic,
            version,
            self.flags,
            self.generation,
            self.entry_count,
            self.strings_offset,
            self.strings_bytes,
            self.crc32,
            _reserved,
        ) = struct.unpack_from(HEADER_FMT, self._mm, 0)
        if magic != MAGIC or version != VERSION:
            self.close()
            raise ValueError(f"invalid PLYIDX02 header in {self.path}")
        expected_size = self.strings_offset + self.strings_bytes
        if expected_size != self._size:
            self.close()
            raise ValueError(f"corrupt PLYIDX02 size ({self._size} != {expected_size})")
        if verify_crc:
            calc = zlib.crc32(self._mm[:36])
            calc = zlib.crc32(self._mm[HEADER_SIZE:self.strings_offset], calc)
            calc = zlib.crc32(self._mm[self.strings_offset:], calc) & 0xFFFFFFFF
            if calc != self.crc32:
                self.close()
                raise ValueError(f"PLYIDX02 CRC32 mismatch ({calc:08x} != {self.crc32:08x})")

    def close(self) -> None:
        if getattr(self, "_mm", None) is not None:
            self._mm.close()
            self._mm = None
        if getattr(self, "_fp", None) is not None:
            self._fp.close()
            self._fp = None

    def __enter__(self) -> "PlyIdx02Reader":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _decode_entry(self, idx: int) -> dict[str, Any]:
        off = HEADER_SIZE + idx * ENTRY_SIZE
        ph, p_off, p_len, kind_b, mflags, sz, t_off, t_len, _ = struct.unpack_from(
            ENTRY_FMT, self._mm, off
        )
        p_abs = self.strings_offset + p_off
        rel = self._mm[p_abs:p_abs + p_len].decode("utf-8")
        kind = chr(kind_b)
        out: dict[str, Any] = {
            "path": rel,
            "kind": kind,
            "size": sz,
            "executable": bool(mflags & 1),
        }
        if t_len > 0:
            t_abs = self.strings_offset + t_off
            val = self._mm[t_abs:t_abs + t_len].decode("utf-8")
            if kind == "L":
                out["target"] = val
            elif kind == "F":
                out["digest"] = val
        return out

    def lookup(self, rel_path: str) -> dict[str, Any] | None:
        norm = rel_path.replace("\\", "/").strip("/")
        key_bytes = norm.encode("utf-8")
        target_hash = _path_hash64(key_bytes)
        lo, hi = 0, self.entry_count - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            off = HEADER_SIZE + mid * ENTRY_SIZE
            ph, p_off, p_len = struct.unpack_from("<QIH", self._mm, off)
            if ph < target_hash:
                lo = mid + 1
            elif ph > target_hash:
                hi = mid - 1
            else:
                p_abs = self.strings_offset + p_off
                cand = self._mm[p_abs:p_abs + p_len]
                if cand < key_bytes:
                    lo = mid + 1
                elif cand > key_bytes:
                    hi = mid - 1
                else:
                    return self._decode_entry(mid)
        return None
