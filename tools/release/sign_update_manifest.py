#!/usr/bin/env python3
"""
PlyFS signed update manifest helper (Ed25519, `plyfs-ed25519-v1` envelope).

Usage:
  # Generate a new Ed25519 keypair (outputs private seed hex & public key hex):
  python3 tools/release/sign_update_manifest.py keygen --key-id release-2026 --out-dir ./keys

  # Sign update-manifest.json -> update-manifest.json.sig:
  PLYFS_UPDATE_SIGNING_KEY=<64-hex-seed> \
    python3 tools/release/sign_update_manifest.py sign \
      --manifest update-manifest.json \
      --key-id release-2026 \
      --out update-manifest.json.sig

  # Verify update-manifest.json + update-manifest.json.sig with 64-hex public key:
  python3 tools/release/sign_update_manifest.py verify \
      --manifest update-manifest.json \
      --sig update-manifest.json.sig \
      --pubkey <64-hex-pubkey>
"""

import argparse
import base64
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives import serialization
except ImportError as exc:
    sys.stderr.write(
        "error: Python 'cryptography' package is required (pip install cryptography)\n"
    )
    raise SystemExit(2) from exc


def cmd_keygen(args: argparse.Namespace) -> int:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    seed = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    seed_hex = seed.hex()
    pub_hex = pub_bytes.hex()

    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        priv_path = out_dir / f"{args.key_id}.private.hex"
        pub_path = out_dir / f"{args.key_id}.public.hex"
        priv_path.write_text(seed_hex + "\n", encoding="utf-8")
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass
        pub_path.write_text(pub_hex + "\n", encoding="utf-8")
        print(f"key_id={args.key_id}")
        print(f"private_key_file={priv_path} (KEEP SECRET; store in protected release Environment or offline vault)")
        print(f"public_key_file={pub_path}")
        print(f"public_key_hex={pub_hex}")
    else:
        print(f"key_id={args.key_id}")
        print(f"private_seed_hex={seed_hex}")
        print(f"public_key_hex={pub_hex}")
    return 0


def load_private_seed(args: argparse.Namespace) -> bytes:
    raw_hex = None
    if args.key_file:
        raw_hex = Path(args.key_file).read_text(encoding="utf-8").strip()
    elif os.environ.get("PLYFS_UPDATE_SIGNING_KEY"):
        raw_hex = os.environ["PLYFS_UPDATE_SIGNING_KEY"].strip()
    if not raw_hex:
        raise ValueError("Provide --key-file or PLYFS_UPDATE_SIGNING_KEY (64-hex Ed25519 seed)")
    seed = bytes.fromhex(raw_hex)
    if len(seed) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 seed, got {len(seed)} bytes")
    return seed


def cmd_sign(args: argparse.Namespace) -> int:
    seed = load_private_seed(args)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    manifest_bytes = Path(args.manifest).read_bytes()
    sig_bytes = priv.sign(manifest_bytes)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    envelope = f"plyfs-ed25519-v1\nkey_id={args.key_id}\nsig={sig_b64}\n"
    out_path = Path(args.out) if args.out else Path(str(args.manifest) + ".sig")
    out_path.write_text(envelope, encoding="utf-8", newline="\n")
    print(f"Signed {args.manifest} -> {out_path} (key_id={args.key_id})")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    pub_hex = (
        Path(args.pubkey_file).read_text(encoding="utf-8").strip()
        if args.pubkey_file
        else (args.pubkey or "").strip()
    )
    pub_bytes = bytes.fromhex(pub_hex)
    if len(pub_bytes) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 public key, got {len(pub_bytes)} bytes")
    pub = Ed25519PublicKey.from_public_bytes(pub_bytes)

    sig_lines = [
        ln.strip()
        for ln in Path(args.sig).read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not sig_lines or sig_lines[0] != "plyfs-ed25519-v1":
        raise ValueError("Unsupported signature envelope header")
    kv = {}
    for ln in sig_lines[1:]:
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()
    sig_bytes = base64.b64decode(kv["sig"])
    manifest_bytes = Path(args.manifest).read_bytes()
    pub.verify(sig_bytes, manifest_bytes)
    print(f"OK: verified {args.manifest} with key_id={kv.get('key_id', '?')}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="PlyFS Ed25519 update manifest signer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate a new Ed25519 keypair")
    p_kg.add_argument("--key-id", default="release-2026")
    p_kg.add_argument("--out-dir", default="")
    p_kg.set_defaults(func=cmd_keygen)

    p_s = sub.add_parser("sign", help="Sign an update manifest JSON file")
    p_s.add_argument("--manifest", required=True)
    p_s.add_argument("--key-id", required=True)
    p_s.add_argument("--key-file", default="")
    p_s.add_argument("--out", default="")
    p_s.set_defaults(func=cmd_sign)

    p_v = sub.add_parser("verify", help="Verify a signed update manifest")
    p_v.add_argument("--manifest", required=True)
    p_v.add_argument("--sig", required=True)
    p_v.add_argument("--pubkey", default="")
    p_v.add_argument("--pubkey-file", default="")
    p_v.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
