#!/usr/bin/env python3
"""Transparent encrypted disk-image mounting via `plyfs.BlockSource`.

Demonstrates one of PlyFS's most distinctive Python SDK capabilities:
Python supplies a custom random-access block stream (here, a deterministic
BLAKE2b-CTR stream cipher over an encrypted QCOW2 disk image), while PlyFS's
C++ engine transparently parses `QCOW2 -> GPT -> ISO9660` and reads/mounts
the decrypted filesystem with zero plaintext written to disk.

Usage:
  python examples/python/encrypted_block_source.py --self-test
  python examples/python/encrypted_block_source.py --mount M:
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "bindings" / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "bindings" / "python"))

import plyfs  # noqa: E402


def _keystream(key: bytes, offset: int, length: int) -> bytes:
    """Seekable 64-byte counter-mode keystream built purely from stdlib blake2b."""
    out = bytearray()
    block_idx = offset // 64
    skip = offset % 64
    need = length + skip
    while len(out) < need:
        out.extend(hashlib.blake2b(struct.pack("<Q", block_idx), key=key, digest_size=64).digest())
        block_idx += 1
    return bytes(out[skip : skip + length])


def xor_crypt(data: bytes, key: bytes, offset: int = 0) -> bytes:
    ks = _keystream(key, offset, len(data))
    return bytes(a ^ b for a, b in zip(data, ks))


class EncryptedBlockSource(plyfs.BlockSource):
    """Random-access decrypting BlockSource backed by an encrypted image blob."""

    def __init__(self, ciphertext: bytes, key: bytes) -> None:
        self._ciphertext = ciphertext
        self._key = key

    def size(self) -> int:
        return len(self._ciphertext)

    def read_at(self, offset: int, size: int) -> bytes:
        chunk = self._ciphertext[offset : offset + size]
        if not chunk:
            return b""
        return xor_crypt(chunk, self._key, offset=offset)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--image",
        type=Path,
        default=REPO_ROOT / "assets" / "demo-qcow2-iso.qcow2",
        help="Plaintext image to encrypt in memory for the demo",
    )
    ap.add_argument("--key", default="plyfs-demo-secret-key", help="Demo passphrase")
    ap.add_argument("--mount", help="Optional mount target (e.g. M: or ./mnt)")
    ap.add_argument("--self-test", action="store_true", help="Verify decrypted VFS reads and exit")
    args = ap.parse_args()

    raw = args.image.read_bytes()
    key = hashlib.blake2b(args.key.encode("utf-8"), digest_size=32).digest()
    ciphertext = xor_crypt(raw, key, offset=0)
    assert ciphertext[:4] != raw[:4], "ciphertext must not expose QCOW2 magic"

    src = EncryptedBlockSource(ciphertext, key)
    with plyfs.open(src) as fs:
        entries = fs.listdir("/")
        print(f"Decrypted in-flight via C++ parser: format={fs.format!r}, root={entries}")
        if "HELLO.TXT" in entries:
            content = fs.read_text("/HELLO.TXT").strip()
            print(f"  /HELLO.TXT -> {content!r}")
            assert "Hello from plyfs" in content

    if args.mount:
        print(f"Mounting encrypted image at {args.mount} (Ctrl+C to unmount)...")
        with plyfs.mount(EncryptedBlockSource(ciphertext, key), args.mount):
            try:
                while True:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                print("\nUnmounting...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
