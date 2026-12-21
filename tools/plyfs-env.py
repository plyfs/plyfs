#!/usr/bin/env python3
"""
plyfs-env: dependency environment images and indexed DwarFS snapshots.

Packs lockfile-keyed dependency directories (node_modules, .venv, vendor, etc.)
into immutable deduplicated read-only images (.dwarfs / .erofs / .sqsh) under
~/.plyfs/store/env/ and binds them into .cowgit.toml [env.<name>] for single-
mountpoint composite COW mounting with zero NTFS loose-file fragmentation.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


FORMAT_EXT = {
    "dwarfs": ".dwarfs",
    "erofs": ".erofs",
    "erofs-lz4": ".erofs",
    "erofs-lz4hc": ".erofs",
    "squashfs-lz4": ".sqsh",
    "squashfs-zstd": ".sqsh",
}


def default_store_root() -> Path:
    env_dir = os.environ.get("PLYFS_ENV_STORE")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".plyfs" / "store" / "env").resolve()


def dir_stats(root: Path) -> tuple[int, int, int]:
    files = 0
    dirs = 0
    total_bytes = 0
    for dp, dnames, fnames in os.walk(root):
        dirs += len(dnames)
        for fn in fnames:
            fp = Path(dp) / fn
            try:
                total_bytes += fp.stat().st_size
                files += 1
            except OSError:
                pass
    return files, dirs, total_bytes


def compute_env_key(source_dir: Path, lockfile: Path | None, fmt: str) -> str:
    h = hashlib.sha256()
    h.update(f"os={platform.system().lower()};arch={platform.machine().lower()};fmt={fmt}\n".encode())
    if lockfile and lockfile.is_file():
        h.update(b"lockfile:")
        h.update(lockfile.read_bytes())
    else:
        # Deterministic metadata fingerprint over relative file paths + sizes
        entries: list[str] = []
        for dp, _, fnames in os.walk(source_dir):
            for fn in fnames:
                fp = Path(dp) / fn
                try:
                    rel = fp.relative_to(source_dir).as_posix()
                    entries.append(f"{rel}:{fp.stat().st_size}")
                except OSError:
                    pass
        entries.sort()
        h.update("\n".join(entries).encode("utf-8"))
    return h.hexdigest()[:16]


def find_mkfs_tool() -> Path:
    here = Path(__file__).resolve().parent
    cand = here / "mkfs-tool.py"
    if cand.is_file():
        return cand
    raise FileNotFoundError(f"mkfs-tool.py not found next to {__file__}")


def bind_cowgit_toml(repo_root: Path, env_name: str, mount_rel: str, image_path: Path) -> Path:
    toml_path = repo_root / ".cowgit.toml"
    if toml_path.is_symlink():
        raise ValueError(f"refusing to replace a symlink: {toml_path}")
    existing = toml_path.read_bytes().decode("utf-8") if toml_path.is_file() else ""
    newline = "\r\n" if "\r\n" in existing else "\n"
    header = f"[env.{env_name}]"
    lines = existing.splitlines(keepends=True)
    start = end = None
    for i, line in enumerate(lines):
        section = line.partition("#")[0].strip()
        if not section.startswith("["):
            continue
        if section == header:
            if start is not None:
                raise ValueError(f"duplicate {header} in {toml_path}")
            start = i + 1
        elif start is not None and end is None:
            end = i
    if start is None:
        if existing and not existing.endswith("\n"):
            lines.append(newline)
        if existing:
            lines.append(newline)
        lines.append(header + newline)
        start = len(lines)

    # Replace just the two bindings, not other keys or subsequent tables.
    values = {"mount": mount_rel, "image": image_path.resolve().as_posix()}
    aliases = {"path": "mount", "source": "image"}
    block = []
    for line in lines[start:end]:
        key, sep, _ = line.partition("=")
        if sep and aliases.get(key.strip(), key.strip()) in values:
            continue
        block.append(line)
    lines[start:end] = [
        f"{key} = {json.dumps(value, ensure_ascii=False)}{newline}"
        for key, value in values.items()
    ] + block
    if start > 0 and not lines[start - 1].endswith("\n"):
        lines[start - 1] += newline
    with tempfile.TemporaryDirectory(dir=repo_root, prefix=".plyfs-bind-") as tmp:
        draft = Path(tmp) / toml_path.name
        draft.write_bytes("".join(lines).encode("utf-8"))
        draft.replace(toml_path)
    return toml_path


def cmd_capture(args: argparse.Namespace) -> int:
    src = Path(args.source).resolve()
    if not src.is_dir():
        print(f"error: source directory does not exist: {src}", file=sys.stderr)
        return 2
    fmt = args.format
    if fmt not in FORMAT_EXT:
        print(f"error: unsupported format '{fmt}' (choose from: {', '.join(FORMAT_EXT)})", file=sys.stderr)
        return 2

    lockfile = Path(args.lockfile).resolve() if args.lockfile else None
    if lockfile and not lockfile.is_file():
        print(f"error: lockfile not found: {lockfile}", file=sys.stderr)
        return 2

    store = default_store_root()
    store.mkdir(parents=True, exist_ok=True)
    key = compute_env_key(src, lockfile, fmt)
    ext = FORMAT_EXT[fmt]
    out_img = store / f"{key}{ext}"
    meta_path = store / f"{key}.json"

    n_files, n_dirs, src_bytes = dir_stats(src)
    if out_img.is_file() and not args.force:
        print(f"[cache hit] {out_img} (already captured for key {key})")
    else:
        mkfs = find_mkfs_tool()
        cmd = [
            sys.executable,
            str(mkfs),
            "pack",
            str(src),
            "-t",
            fmt,
            "-o",
            str(out_img),
        ]
        if args.no_inspect:
            cmd.append("--no-inspect")
        rc = subprocess.call(cmd)
        if rc != 0 or not out_img.is_file():
            print(f"error: packing failed (rc={rc})", file=sys.stderr)
            return rc if rc != 0 else 1

    img_bytes = out_img.stat().st_size
    ratio = (img_bytes / src_bytes) if src_bytes > 0 else 0.0
    lockfile_sha256 = hashlib.sha256(lockfile.read_bytes()).hexdigest() if lockfile else ""
    mount_target = (args.mount or src.name).replace("\\", "/").strip("/")
    meta = {
        "key": key,
        "name": args.name or src.name,
        "format": fmt,
        "image_path": out_img.resolve().as_posix(),
        "source_dir": src.as_posix(),
        "lockfile": lockfile.as_posix() if lockfile else "",
        "lockfile_sha256": lockfile_sha256,
        "mount_target": mount_target,
        "files": n_files,
        "dirs": n_dirs,
        "source_bytes": src_bytes,
        "image_bytes": img_bytes,
        "ratio": round(ratio, 4),
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    if lockfile_sha256:
        idx_dir = store / "lockindex"
        idx_dir.mkdir(parents=True, exist_ok=True)
        idx_meta = {
            "lockfile_sha256": lockfile_sha256,
            "lockfile_name": lockfile.name,
            "mount_target": mount_target,
            "source_path": out_img.resolve().as_posix(),
            "name": meta["name"],
            "created_at": meta["created_at"],
        }
        (idx_dir / f"{lockfile_sha256}.json").write_text(
            json.dumps(idx_meta, indent=2) + "\n", encoding="utf-8"
        )

    print(
        f"Captured env '{meta['name']}' -> {out_img}\n"
        f"  key   : {key} ({fmt})\n"
        f"  files : {n_files} files, {n_dirs} dirs\n"
        f"  size  : {src_bytes / (1024*1024):.2f} MiB -> {img_bytes / (1024*1024):.2f} MiB "
        f"({ratio * 100:.1f}%, saved {(src_bytes - img_bytes) / (1024*1024):.2f} MiB)"
    )

    if args.bind:
        repo = Path(args.bind).resolve()
        mount_rel = (args.mount or src.name).replace("\\", "/").strip("/")
        env_name = re.sub(r"[^A-Za-z0-9_-]", "_", args.name or src.name)
        toml_path = bind_cowgit_toml(repo, env_name, mount_rel, out_img)
        print(f"  bound : {toml_path} ([env.{env_name}] mount='{mount_rel}')")
    return 0


def cmd_seal(args: argparse.Namespace) -> int:
    import sqlite3
    from plyfs_env_store import check_component, seal

    src = Path(args.source).expanduser().absolute()
    if not args.bind and (args.mount or args.name):
        raise ValueError("--mount and --name require --bind")
    if args.bind:
        repo = Path(args.bind).resolve(strict=True)
        if not repo.is_dir():
            raise ValueError(f"not a repository directory: {repo}")
        mount = (args.mount or src.name).replace("\\", "/")
        name = args.name or re.sub(r"[^A-Za-z0-9_-]", "_", src.name)
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ValueError("invalid env name (expected letters, digits, _ or -)")
        for part in mount.split("/"):
            check_component(part)
            if part.lower() == ".git" or ".." in part or "=" in part or part != part.strip():
                raise ValueError(f"invalid repository-relative mount: {mount!r}")

    try:
        result = seal(src, default_store_root())
    except sqlite3.Error as exc:
        raise ValueError(f"cannot update snapshot index: {exc}") from exc
    if args.bind:
        bound = bind_cowgit_toml(repo, name, mount, Path(result["manifest"]))
        result["bound"] = bound.as_posix()

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Snapshot: {result['manifest']}")
        print(f"  {result['files']} files, {result['reused_files']} reused, "
              f"{result['new_objects']} new objects in {result['segments']} total segments")
        print(f"  Added image bytes: {result['added_image_bytes']:,}; "
              f"manifest: {result['manifest_bytes']:,} bytes")
        if args.bind:
            print(f"  Bound: {bound} ([env.{name}] mount='{mount}')")
    return 0


def cmd_snapshots(args: argparse.Namespace) -> int:
    from plyfs_env_store import inventory

    data = inventory(default_store_root())
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(f"Snapshots: {data['store']}")
        for item in data["snapshots"]:
            print(f"  {item['key']}  {item['files']} files  {item['segments']} segments")
        print(f"{len(data['snapshots'])} snapshots; {data['segments']} images "
              f"({data['image_bytes']:,} bytes), {data['manifest_bytes']:,} manifest bytes, "
              f"{data['index_bytes']:,} index bytes")
    return 0


def cmd_prune(args: argparse.Namespace) -> int:
    import sqlite3
    from plyfs_env_store import prune_snapshots

    try:
        result = prune_snapshots(
            default_store_root(),
            drop_keys=args.drop or [],
            dry_run=args.dry_run,
        )
    except sqlite3.Error as exc:
        raise ValueError(f"cannot prune snapshot index: {exc}") from exc

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        verb = "Would remove" if result["dry_run"] else "Removed"
        print(f"Snapshot GC ({result['store']}):")
        print(f"  {verb}: {len(result['dropped_snapshots'])} snapshot(s), "
              f"{len(result['removed_segments'])} segment(s), "
              f"{result['removed_objects']} catalog object(s), "
              f"{len(result['removed_orphans'])} orphan temp dir(s)")
        print(f"  Kept: {result['kept_snapshots']} snapshot(s), {result['kept_segments']} segment(s)")
        print(f"  Reclaimed: {result['reclaimed_bytes']:,} bytes")
    return 0


def load_all_envs(store: Path) -> list[dict]:
    if not store.is_dir():
        return []
    items: list[dict] = []
    for mp in sorted(store.glob("*.json")):
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            img = Path(data.get("image_path", ""))
            data["exists"] = img.is_file()
            data["meta_path"] = mp.as_posix()
            items.append(data)
        except Exception:
            pass
    return items


def cmd_list(args: argparse.Namespace) -> int:
    store = default_store_root()
    items = load_all_envs(store)
    if args.json:
        print(json.dumps({"store": store.as_posix(), "envs": items}, indent=2))
        return 0
    if not items:
        print(f"No captured environments in {store}")
        return 0
    print(f"{'KEY':16s}  {'NAME':16s}  {'FORMAT':12s}  {'FILES':>7s}  {'ORIG MiB':>9s}  {'IMG MiB':>8s}  {'RATIO':>6s}")
    for d in items:
        src_mb = d.get("source_bytes", 0) / (1024 * 1024)
        img_mb = d.get("image_bytes", 0) / (1024 * 1024)
        ratio = d.get("ratio", 0.0) * 100.0
        print(
            f"{d.get('key',''):16s}  {d.get('name','')[:16]:16s}  {d.get('format',''):12s}  "
            f"{d.get('files',0):7d}  {src_mb:9.2f}  {img_mb:8.2f}  {ratio:5.1f}%"
        )
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    store = default_store_root()
    items = load_all_envs(store)
    tot_src = sum(d.get("source_bytes", 0) for d in items if d.get("exists"))
    tot_img = sum(d.get("image_bytes", 0) for d in items if d.get("exists"))
    tot_files = sum(d.get("files", 0) for d in items if d.get("exists"))
    saved = max(0, tot_src - tot_img)
    out = {
        "store": store.as_posix(),
        "env_count": len(items),
        "total_files_collapsed": tot_files,
        "source_bytes": tot_src,
        "image_bytes": tot_img,
        "saved_bytes": saved,
        "ratio": round(tot_img / tot_src, 4) if tot_src > 0 else 0.0,
    }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"PlyFS Env Store: {store}")
        print(f"  environments : {out['env_count']}")
        print(f"  loose files  : {tot_files} collapsed into {out['env_count']} image file(s)")
        print(f"  original     : {tot_src / (1024*1024):.2f} MiB")
        print(f"  packed       : {tot_img / (1024*1024):.2f} MiB ({out['ratio']*100:.1f}%)")
        print(f"  disk saved   : {saved / (1024*1024):.2f} MiB")
    return 0


def cmd_gc(args: argparse.Namespace) -> int:
    store = default_store_root()
    if not store.is_dir():
        print("Env store does not exist; nothing to clean.")
        return 0
    items = load_all_envs(store)
    removed = 0
    for d in items:
        if args.all or not d.get("exists"):
            mp = Path(d["meta_path"])
            ip = Path(d.get("image_path", ""))
            if args.dry_run:
                print(f"[dry-run] would remove {d.get('key')} ({ip})")
            else:
                if ip.is_file():
                    ip.unlink()
                if mp.is_file():
                    mp.unlink()
                print(f"Removed {d.get('key')} ({ip.name})")
            removed += 1
    print(f"GC complete: {removed} item(s) {'matched' if args.dry_run else 'removed'}.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="plyfs-env", description="PlyFS dependency environment store")
    sub = p.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("capture", help="Pack a dependency directory into the global ~/.plyfs/store/env store")
    pc.add_argument("source", help="Dependency directory to capture (e.g. ./node_modules, ./.venv)")
    pc.add_argument("-t", "--format", default="dwarfs", help="Image format: dwarfs (default), erofs-lz4, squashfs-lz4")
    pc.add_argument("--lockfile", help="Lockfile path used to compute deterministic env key")
    pc.add_argument("--name", help="Friendly environment name (default: source dir basename)")
    pc.add_argument("--mount", help="Relative mount path inside repo (default: source dir basename)")
    pc.add_argument("--bind", help="Target repo root to update .cowgit.toml [env.<name>]")
    pc.add_argument("--force", action="store_true", help="Repack even if key already exists in store")
    pc.add_argument("--no-inspect", action="store_true", help="Skip plyfs inspect validation during pack")
    pc.set_defaults(func=cmd_capture)

    seal = sub.add_parser("seal", help="Snapshot a directory; pack only new contents (Windows DwarFS submount)")
    seal.add_argument("source", help="Directory to seal, e.g. ./node_modules")
    seal.add_argument("--bind", help="Point an [env.*] entry in this repo at the new manifest")
    seal.add_argument("--mount", help="Relative mount path for --bind (default: source basename)")
    seal.add_argument("--name", help="Section name for --bind (default: sanitized source basename)")
    seal.add_argument("--json", action="store_true")
    seal.set_defaults(func=cmd_seal)

    snapshots = sub.add_parser("snapshots", help="List sealed views and shared DwarFS storage usage")
    snapshots.add_argument("--json", action="store_true")
    snapshots.set_defaults(func=cmd_snapshots)

    prune = sub.add_parser("prune", help="Drop selected snapshots and garbage-collect unreferenced DwarFS segments")
    prune.add_argument("--drop", action="append", default=[], help="Snapshot key to drop (repeatable)")
    prune.add_argument("--dry-run", action="store_true", help="Report what would be removed without deleting")
    prune.add_argument("--json", action="store_true")
    prune.set_defaults(func=cmd_prune)

    pl = sub.add_parser("list", help="List single-image captures")
    pl.add_argument("--json", action="store_true")
    pl.set_defaults(func=cmd_list)

    ps = sub.add_parser("stats", help="Show single-image capture statistics")
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(func=cmd_stats)

    pg = sub.add_parser("gc", help="Garbage-collect dangling (or --all) environments")
    pg.add_argument("--all", action="store_true", help="Remove all single-image captures (not sealed snapshots)")
    pg.add_argument("--dry-run", action="store_true")
    pg.set_defaults(func=cmd_gc)

    args = p.parse_args()
    try:
        return args.func(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
