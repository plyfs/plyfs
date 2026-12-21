#!/usr/bin/env python3
"""
Generate a PlyFS `update-manifest.json` (schema_version=1) from built release
installer artifacts, and optionally sign it with `sign_update_manifest.py`
when PLYFS_UPDATE_SIGNING_KEY (or --key-file) is provided.

Example:
  python3 tools/release/generate_update_manifest.py \
    --version 0.5.5 \
    --edition full-gpl \
    --channel stable \
    --win-x64-file dist/plyfs-setup-full-0.5.5-x64.exe \
    --win-x64-url https://github.com/plyfs/plyfs/releases/download/v0.5.5/plyfs-setup-full-0.5.5-x64.exe \
    --out dist/stable-full-gpl.json \
    --key-id release-2026
"""

import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


def sha256_and_size(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest().lower(), total


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate (and optionally sign) PlyFS update-manifest.json")
    ap.add_argument("--version", required=True)
    ap.add_argument("--edition", required=True, choices=["mit", "full-gpl", "commercial"])
    ap.add_argument("--channel", default="stable", choices=["stable", "beta"])
    ap.add_argument("--min-upgrade-from", default="0.5.0")
    ap.add_argument("--release-notes-url", default="")
    ap.add_argument("--requires-driver-upgrade", action="store_true")
    ap.add_argument("--win-x64-file", required=True)
    ap.add_argument("--win-x64-url", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--key-id", default="release-2026")
    ap.add_argument("--key-file", default="")
    args = ap.parse_args()

    win_path = Path(args.win_x64_file)
    if not win_path.is_file():
        sys.stderr.write(f"error: installer file not found: {win_path}\n")
        return 2
    if not args.win_x64_url.startswith("https://"):
        sys.stderr.write("error: --win-x64-url must start with https://\n")
        return 2

    digest, size = sha256_and_size(win_path)
    published_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    notes_url = args.release_notes_url or f"https://github.com/plyfs/plyfs/releases/tag/v{args.version.lstrip('v')}"

    manifest = {
        "schema_version": 1,
        "edition": args.edition,
        "channel": args.channel,
        "version": args.version.lstrip("v"),
        "published_at": published_at,
        "min_upgrade_from": args.min_upgrade_from.lstrip("v"),
        "release_notes_url": notes_url,
        "requires_driver_upgrade": bool(args.requires_driver_upgrade),
        "assets": {
            "windows-x64": {
                "filename": win_path.name,
                "url": args.win_x64_url,
                "sha256": digest,
                "size": size,
            }
        },
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {out_path} (version={manifest['version']}, edition={manifest['edition']}, sha256={digest[:12]}...)")

    if args.key_file or os.environ.get("PLYFS_UPDATE_SIGNING_KEY"):
        signer = Path(__file__).with_name("sign_update_manifest.py")
        cmd = [
            sys.executable,
            str(signer),
            "sign",
            "--manifest",
            str(out_path),
            "--key-id",
            args.key_id,
            "--out",
            str(out_path) + ".sig",
        ]
        if args.key_file:
            cmd.extend(["--key-file", args.key_file])
        subprocess.run(cmd, check=True)
    else:
        print("Note: PLYFS_UPDATE_SIGNING_KEY not set; skipped detached .sig generation.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
