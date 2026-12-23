#!/usr/bin/env python3
"""
plyfs_env_container: Bit-exact ZIP / JAR / APK container unpacker & repacker.

Supports:
- Zero-dependency STORE pass-through extraction (loose files for cross-version
  block deduplication across JAR/APK/WAR/WHL updates).
- Byte-for-byte preservation of APK Signing Block v2/v3 ("APK Sig Block 42"),
  SFX/shebang prefixes, Data Descriptors, and Central Directory + EOCD.
- Optional --codec preflate hook (invokes preflate_util if available,
  gracefully falling back to DeflateVerbatim) with 100.0% SHA-256 bit-exact
  roundtrip verification.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

EOCD_SIG = b"PK\x05\x06"
CD_SIG = b"PK\x01\x02"
LFH_SIG = b"PK\x03\x04"
APK_SIG_MAGIC = b"APK Sig Block 42"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _find_preflate_bin() -> Path | None:
    env_p = os.environ.get("PLYFS_PREFLATE_BIN")
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    poc = Path.home() / ".cache" / "plyfs-poc" / "bin" / "preflate_util"
    if poc.is_file():
        return poc
    found = shutil.which("preflate_util")
    return Path(found) if found else None


def _find_eocd(buf: bytes) -> int:
    # EOCD is at least 22 bytes; comment length is max 65535 bytes
    min_pos = max(0, len(buf) - 22 - 65535)
    pos = buf.rfind(EOCD_SIG, min_pos)
    while pos >= min_pos:
        if pos + 22 <= len(buf):
            comment_len = struct.unpack_from("<H", buf, pos + 20)[0]
            if pos + 22 + comment_len == len(buf):
                return pos
        pos = buf.rfind(EOCD_SIG, min_pos, pos)
    raise ValueError("ZIP EOCD signature (PK\\x05\\x06) not found")


def _safe_filename(idx: int, raw_name: bytes) -> str:
    name = raw_name.decode("utf-8", errors="replace").replace("\\", "/")
    base = name.rsplit("/", 1)[-1] or "entry"
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", base)[:64]
    return f"{idx:06d}_{clean}"


def unpack_container(
    archive_path: Path,
    out_dir: Path,
    *,
    codec: str = "store",
) -> dict:
    """Unpack a ZIP/JAR/APK into loose entries + bit-exact reconstruction metadata."""
    if codec not in ("store", "preflate"):
        raise ValueError(f"unsupported codec '{codec}' (expected 'store' or 'preflate')")

    src = Path(archive_path).resolve(strict=True)
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    entries_dir = out / "entries"
    entries_dir.mkdir(parents=True, exist_ok=True)
    meta_dir = out / ".plyfs-container"
    meta_dir.mkdir(parents=True, exist_ok=True)

    buf = src.read_bytes()
    orig_sha256 = _sha256_bytes(buf)
    eocd_pos = _find_eocd(buf)

    _, _, _, cd_entries, cd_size, cd_offset, _ = struct.unpack_from("<HHHHIIH", buf, eocd_pos + 4)
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or cd_entries == 0xFFFF:
        raise ValueError("ZIP64 archives are not yet supported by container unpacker")
    if cd_offset + cd_size > eocd_pos:
        raise ValueError("corrupt ZIP: Central Directory extends past EOCD")

    # Parse Central Directory entries
    cd_records: list[dict] = []
    cur = cd_offset
    for _ in range(cd_entries):
        if cur + 46 > cd_offset + cd_size or buf[cur : cur + 4] != CD_SIG:
            raise ValueError(f"corrupt ZIP Central Directory at offset {cur}")
        (
            _ver_made,
            _ver_need,
            flags,
            comp_method,
            _mtime,
            _mdate,
            crc32,
            comp_size,
            uncomp_size,
            fname_len,
            extra_len,
            comment_len,
            _disk,
            _iattr,
            _eattr,
            lfh_offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", buf, cur + 4)
        fname_bytes = buf[cur + 46 : cur + 46 + fname_len]
        cur += 46 + fname_len + extra_len + comment_len
        cd_records.append(
            {
                "lfh_offset": lfh_offset,
                "flags": flags,
                "comp_method": comp_method,
                "crc32": crc32,
                "comp_size": comp_size,
                "uncomp_size": uncomp_size,
                "name": fname_bytes.decode("utf-8", errors="replace"),
            }
        )

    cd_records.sort(key=lambda r: r["lfh_offset"])

    # Preserve any prefix before first LFH (e.g., executable JAR shebang / SFX)
    first_off = cd_records[0]["lfh_offset"] if cd_records else cd_offset
    prefix_bytes = buf[:first_off]
    if prefix_bytes:
        (meta_dir / "prefix.bin").write_bytes(prefix_bytes)

    preflate_bin = _find_preflate_bin() if codec == "preflate" else None
    headers_blob = bytearray()
    descriptors_blob = bytearray()
    manifest_entries: list[dict] = []
    store_count = 0
    deflate_count = 0
    preflate_count = 0
    preflate_fallback_reason = ""
    last_entry_end = first_off

    for idx, rec in enumerate(cd_records):
        off = rec["lfh_offset"]
        if off + 30 > cd_offset or buf[off : off + 4] != LFH_SIG:
            raise ValueError(f"corrupt Local File Header at offset {off}")
        lfh_fname_len, lfh_extra_len = struct.unpack_from("<HH", buf, off + 26)
        lfh_total = 30 + lfh_fname_len + lfh_extra_len
        data_start = off + lfh_total
        data_end = data_start + rec["comp_size"]
        if data_end > cd_offset:
            raise ValueError(f"entry {rec['name']!r} extends past Central Directory")

        # Determine any trailing Data Descriptor or inter-entry padding before next LFH
        if idx + 1 < len(cd_records):
            next_off = cd_records[idx + 1]["lfh_offset"]
            trailer_bytes = buf[data_end:next_off]
            last_entry_end = next_off
        else:
            # For the final entry, only consume an explicit Data Descriptor if bit 3 is set
            trailer_bytes = b""
            if rec["flags"] & 0x0008:
                if buf[data_end : data_end + 4] == b"PK\x07\x08":
                    trailer_bytes = buf[data_end : data_end + 16]
                else:
                    trailer_bytes = buf[data_end : data_end + 12]
            last_entry_end = data_end + len(trailer_bytes)

        hdr_off = len(headers_blob)
        headers_blob.extend(buf[off:data_start])
        desc_off = len(descriptors_blob)
        descriptors_blob.extend(trailer_bytes)

        payload = buf[data_start:data_end]
        entry_rel = _safe_filename(idx, rec["name"].encode("utf-8"))
        entry_file = entries_dir / entry_rel
        entry_codec = "store"
        recon_rel = ""

        if rec["comp_method"] == 0:
            entry_file.write_bytes(payload)
            entry_codec = "store"
            store_count += 1
        elif rec["comp_method"] == 8:
            deflate_count += 1
            used_preflate = False
            if preflate_bin is not None and len(payload) >= 64:
                # Try preflate_util if it supports raw deflate split; fallback cleanly to DeflateVerbatim
                raw_tmp = meta_dir / f".tmp_{idx}.deflate"
                uncomp_tmp = entries_dir / f"{entry_rel}.uncomp"
                recon_tmp = meta_dir / f"{entry_rel}.recon"
                try:
                    raw_tmp.write_bytes(payload)
                    proc = subprocess.run(
                        [str(preflate_bin), "decode", str(raw_tmp), str(uncomp_tmp), str(recon_tmp)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=15,
                    )
                    if proc.returncode == 0 and uncomp_tmp.is_file() and recon_tmp.is_file():
                        os.replace(uncomp_tmp, entry_file)
                        entry_codec = "preflate"
                        recon_rel = recon_tmp.name
                        preflate_count += 1
                        used_preflate = True
                    elif not preflate_fallback_reason:
                        preflate_fallback_reason = f"preflate_bin exited with rc={proc.returncode} (does not implement per-entry decode/encode; fell back to deflate_verbatim)"
                except Exception as exc:
                    if not preflate_fallback_reason:
                        preflate_fallback_reason = f"preflate_bin error: {exc}"
                finally:
                    cleanup = (raw_tmp, uncomp_tmp) if used_preflate else (raw_tmp, uncomp_tmp, recon_tmp)
                    for p in cleanup:
                        try:
                            if p.exists():
                                p.unlink()
                        except OSError:
                            pass
            if not used_preflate:
                entry_file.write_bytes(payload)
                entry_codec = "deflate_verbatim"
        else:
            entry_file.write_bytes(payload)
            entry_codec = "raw_verbatim"

        manifest_entries.append(
            {
                "index": idx,
                "name": rec["name"],
                "file": entry_rel,
                "comp_method": rec["comp_method"],
                "codec": entry_codec,
                "recon": recon_rel,
                "hdr_off": hdr_off,
                "hdr_len": lfh_total,
                "desc_off": desc_off,
                "desc_len": len(trailer_bytes),
                "comp_size": rec["comp_size"],
                "uncomp_size": rec["uncomp_size"],
            }
        )

    # Preserve pre-CD gap (includes APK Signing Block v2/v3 verbatim!)
    gap_bytes = buf[last_entry_end:cd_offset]
    has_apk_sig_block = APK_SIG_MAGIC in gap_bytes
    if gap_bytes:
        (meta_dir / "signing_block.bin").write_bytes(gap_bytes)

    (meta_dir / "headers.bin").write_bytes(bytes(headers_blob))
    (meta_dir / "descriptors.bin").write_bytes(bytes(descriptors_blob))
    (meta_dir / "central_dir_eocd.bin").write_bytes(buf[cd_offset:])

    manifest = {
        "format": "plyfs-container-v1",
        "source_name": src.name,
        "requested_codec": codec,
        "preflate_available": preflate_bin is not None,
        "original_size": len(buf),
        "original_sha256": orig_sha256,
        "prefix_bytes": len(prefix_bytes),
        "signing_block_bytes": len(gap_bytes),
        "has_apk_sig_block": has_apk_sig_block,
        "central_dir_eocd_bytes": len(buf) - cd_offset,
        "entries_count": len(manifest_entries),
        "store_entries": store_count,
        "deflate_entries": deflate_count,
        "preflate_entries": preflate_count,
        "entries": manifest_entries,
    }
    (meta_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "source": src.as_posix(),
        "out_dir": out.as_posix(),
        "original_size": len(buf),
        "original_sha256": orig_sha256,
        "entries": len(manifest_entries),
        "store_entries": store_count,
        "deflate_entries": deflate_count,
        "preflate_entries": preflate_count,
        "preflate_fallback_reason": (
            preflate_fallback_reason
            if preflate_fallback_reason
            else ("preflate_util not found on PATH" if codec == "preflate" and preflate_bin is None and deflate_count > 0 else "")
        ),
        "signing_block_bytes": len(gap_bytes),
        "has_apk_sig_block": has_apk_sig_block,
    }


def repack_container(unpacked_dir: Path, out_archive: Path) -> dict:
    """Reconstruct a ZIP/JAR/APK bit-for-bit identically and verify SHA-256."""
    root = Path(unpacked_dir).resolve(strict=True)
    meta_dir = root / ".plyfs-container"
    entries_dir = root / "entries"
    manifest_path = meta_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError(f"not an unpacked plyfs container directory: {root}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    headers_blob = (meta_dir / "headers.bin").read_bytes()
    descriptors_blob = (meta_dir / "descriptors.bin").read_bytes()
    cd_eocd = (meta_dir / "central_dir_eocd.bin").read_bytes()
    prefix_path = meta_dir / "prefix.bin"
    sig_path = meta_dir / "signing_block.bin"
    preflate_bin = _find_preflate_bin()

    out_path = Path(out_archive).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with out_path.open("wb") as out_f:
        if prefix_path.is_file():
            out_f.write(prefix_path.read_bytes())

        for item in manifest["entries"]:
            h_off = item["hdr_off"]
            h_len = item["hdr_len"]
            out_f.write(headers_blob[h_off : h_off + h_len])

            entry_file = entries_dir / item["file"]
            if item["codec"] == "preflate":
                if preflate_bin is None:
                    raise ValueError("preflate_util required to repack preflate-encoded entry")
                recon_file = meta_dir / item["recon"]
                recomp_tmp = meta_dir / f".tmp_recomp_{item['index']}.deflate"
                try:
                    subprocess.run(
                        [str(preflate_bin), "encode", str(entry_file), str(recon_file), str(recomp_tmp)],
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    out_f.write(recomp_tmp.read_bytes())
                finally:
                    try:
                        if recomp_tmp.exists():
                            recomp_tmp.unlink()
                    except OSError:
                        pass
            else:
                out_f.write(entry_file.read_bytes())

            d_off = item["desc_off"]
            d_len = item["desc_len"]
            if d_len:
                out_f.write(descriptors_blob[d_off : d_off + d_len])

        if sig_path.is_file():
            out_f.write(sig_path.read_bytes())
        out_f.write(cd_eocd)

    repacked_sha256 = _sha256_file(out_path)
    repacked_size = out_path.stat().st_size
    bit_exact = repacked_sha256 == manifest["original_sha256"]

    return {
        "ok": bit_exact,
        "bit_exact": bit_exact,
        "out_archive": out_path.as_posix(),
        "original_sha256": manifest["original_sha256"],
        "repacked_sha256": repacked_sha256,
        "original_size": manifest["original_size"],
        "repacked_size": repacked_size,
        "has_apk_sig_block": manifest["has_apk_sig_block"],
        "entries": manifest["entries_count"],
        "store_entries": manifest["store_entries"],
        "deflate_entries": manifest["deflate_entries"],
        "preflate_entries": manifest["preflate_entries"],
    }


def verify_preflate_container(target_path: Path, *, level: int = 9) -> dict:
    """Invoke real preflate_util (--verify --baseline) on an archive or directory."""
    preflate_bin = _find_preflate_bin()
    if preflate_bin is None:
        raise ValueError("preflate_util not found (set PLYFS_PREFLATE_BIN or install into ~/.cache/plyfs-poc/bin/preflate_util)")
    src = Path(target_path).resolve(strict=True)
    proc = subprocess.run(
        [str(preflate_bin), str(src), "-c", str(level), "--verify", "--baseline"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
    files_processed = sum(1 for ln in lines if "Processing file:" in ln)
    if files_processed == 0 and proc.returncode == 0:
        files_processed = 1 if src.is_file() else sum(1 for p in src.rglob("*") if p.is_file())
    mismatches = sum(
        1 for ln in lines
        if any(tok in ln.lower() for tok in ("mismatch", "panic", "assert", "verification failed"))
    )
    return {
        "ok": proc.returncode == 0 and mismatches == 0,
        "returncode": proc.returncode,
        "preflate_bin": preflate_bin.as_posix(),
        "target": src.as_posix(),
        "level": level,
        "files_processed": files_processed,
        "mismatches": mismatches,
        "output_tail": lines[-10:],
    }
