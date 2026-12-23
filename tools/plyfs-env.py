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



# ---- plyfs-env v2: Control-Sock RPC, PLYIDX02, Profiles (4+1), Park/Wake, Status ----

def _ctrl_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("=", "\\=")


def _ctrl_unescape(val: str) -> str:
    out = []
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if ch == "\\" and i + 1 < n:
            nxt = val[i + 1]
            if nxt == "\\": out.append("\\")
            elif nxt == "n": out.append("\n")
            elif nxt == "r": out.append("\r")
            elif nxt == "=": out.append("=")
            else: out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def control_sock_rpc(sock_path: str, cmd: str, fields: dict[str, str] | None = None, timeout: float = 10.0) -> dict[str, str]:
    import socket as _socket
    import struct as _struct

    lines = [f"version=1\n", f"cmd={_ctrl_escape(cmd)}\n"]
    for k, v in (fields or {}).items():
        if k not in ("version", "cmd"):
            lines.append(f"{k}={_ctrl_escape(str(v))}\n")
    payload = "".join(lines).encode("utf-8")
    frame = _struct.pack("!I", len(payload)) + payload

    with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        s.sendall(frame)
        hdr = b""
        while len(hdr) < 4:
            chunk = s.recv(4 - len(hdr))
            if not chunk:
                raise OSError("unexpected EOF reading control-sock response header")
            hdr += chunk
        (resp_len,) = _struct.unpack("!I", hdr)
        body = b""
        while len(body) < resp_len:
            chunk = s.recv(resp_len - len(body))
            if not chunk:
                raise OSError("unexpected EOF reading control-sock response body")
            body += chunk

    kv: dict[str, str] = {}
    for line in body.decode("utf-8", errors="replace").splitlines():
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        kv[k] = _ctrl_unescape(v)
    return kv


def _human_bytes(n: int) -> str:
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f} GiB"
    if n >= 1024 ** 2:
        return f"{n / (1024 ** 2):.2f} MiB"
    if n >= 1024:
        return f"{n / 1024:.1f} KiB"
    return f"{n} B"


def _physical_dir_bytes(root: Path) -> int:
    total = 0
    if not root.exists():
        return 0
    if root.is_file():
        st = root.lstat()
        return (st.st_blocks * 512) if hasattr(st, "st_blocks") and st.st_blocks > 0 else st.st_size
    for dp, _, fnames in os.walk(root, followlinks=False):
        for fn in fnames:
            try:
                st = (Path(dp) / fn).lstat()
                total += (st.st_blocks * 512) if hasattr(st, "st_blocks") and st.st_blocks > 0 else st.st_size
            except OSError:
                pass
    return total


def detect_ecosystem_profile(repo: Path) -> dict:
    detected: list[dict] = []
    if (repo / "Cargo.toml").is_file():
        detected.append({
            "id": "rust",
            "mode": "scratch_mode",
            "scratch_paths": ["target"],
            "env_hints": {
                "CARGO_TARGET_DIR": (Path.home() / ".cache" / "cargo-target").as_posix(),
            },
            "guidance": "Use per-worktree --scratch target or shared host CARGO_TARGET_DIR; avoid --share-ignored target on multi-worktree Cargo builds (#48).",
        })
    if (repo / "pom.xml").is_file() or (repo / "build.gradle").is_file() or (repo / "build.gradle.kts").is_file():
        detected.append({
            "id": "java",
            "mode": "layered_m2",
            "m2_lower": (Path.home() / ".m2" / "repository").as_posix(),
            "m2_upper_policy": "per-worktree-snapshot-isolation",
            "scratch_paths": ["target", "build", ".gradle"],
            "guidance": "Layer read-only Release JARs from ~/.m2/repository below per-worktree upper so concurrent -SNAPSHOT builds never poison each other.",
        })
    if (repo / "package.json").is_file():
        detected.append({
            "id": "node",
            "mode": "immutable_cas_submount",
            "submount": "node_modules",
            "registry_proxy": "root-cas-http",
            "guidance": "Seal node_modules into PLYIDX02 + CAS segments or use root CAS registry proxy + reflink dedup.",
        })
    if (repo / "pyproject.toml").is_file() or (repo / "requirements.txt").is_file() or (repo / "uv.lock").is_file():
        detected.append({
            "id": "python",
            "mode": "immutable_venv_reflink",
            "submount": ".venv",
            "symlinks": True,
            "guidance": "Index .venv with PLYIDX02 (D/F/L symlinks enabled) and mount read-only lower + thin CoW upper.",
        })
    archetype = "generic" if not detected else (detected[0]["id"] if len(detected) == 1 else "polyglot")
    return {
        "repo": repo.as_posix(),
        "archetype": archetype,
        "profiles": detected,
    }


def apply_profile_to_cowgit_toml(repo: Path, prof: dict) -> Path:
    toml_path = repo / ".cowgit.toml"
    existing = toml_path.read_text(encoding="utf-8") if toml_path.is_file() else ""
    marker_start = "# BEGIN plyfs-env v2 profile\n"
    marker_end = "# END plyfs-env v2 profile\n"
    lines = [marker_start, "[env.v2]\n", f'archetype = {json.dumps(prof["archetype"])}\n']
    scratch_all: list[str] = []
    for p in prof["profiles"]:
        for sp in p.get("scratch_paths", []):
            if sp not in scratch_all:
                scratch_all.append(sp)
    if scratch_all:
        lines.append(f"scratch_paths = {json.dumps(scratch_all)}\n")
    for p in prof["profiles"]:
        if p["id"] == "rust":
            lines.append("[env.v2.rust]\n")
            lines.append('mode = "scratch_mode"\n')
            lines.append(f'recommended_cargo_target_dir = {json.dumps(p["env_hints"]["CARGO_TARGET_DIR"])}\n')
        elif p["id"] == "java":
            lines.append("[env.v2.java]\n")
            lines.append('mode = "layered_m2"\n')
            lines.append(f'm2_lower = {json.dumps(p["m2_lower"])}\n')
            lines.append('snapshot_isolation = true\n')
    lines.append(marker_end)
    block = "".join(lines)

    if marker_start in existing and marker_end in existing:
        pre, rest = existing.split(marker_start, 1)
        _, post = rest.split(marker_end, 1)
        updated = pre + block + post
    else:
        sep = "\n" if existing and not existing.endswith("\n") else ""
        pad = "\n" if existing else ""
        updated = existing + sep + pad + block

    with tempfile.TemporaryDirectory(dir=repo, prefix=".plyfs-prof-") as tmp:
        draft = Path(tmp) / toml_path.name
        draft.write_bytes(updated.encode("utf-8"))
        draft.replace(toml_path)
    return toml_path


def cmd_index(args: argparse.Namespace) -> int:
    from plyfs_env_idx02 import PlyIdx02Reader, build_plyidx02

    if args.index_cmd == "build":
        src = Path(args.source).resolve()
        out_dir = Path(args.out).resolve() if args.out else (default_store_root() / "idx02" / src.name)
        res = build_plyidx02(src, out_dir, hash_files=not args.no_hash)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Built PLYIDX02 gen-{res['generation']}: {res['index_path']}")
            print(f"  entries : {res['entries']} ({res['dirs']} D, {res['files']} F, {res['symlinks']} L)")
            print(f"  size    : {res['index_bytes']:,} bytes ({res['bytes_per_inode']} B/inode, crc32={res['crc32']})")
        return 0
    if args.index_cmd == "lookup":
        with PlyIdx02Reader(Path(args.index_path)) as reader:
            hit = reader.lookup(args.rel_path)
            out = {"found": hit is not None, "generation": reader.generation, "entry": hit}
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            if hit is None:
                print(f"NOT FOUND: {args.rel_path}")
                return 1
            print(f"{hit['kind']} {hit['path']} (size={hit['size']})" + (f" -> {hit['target']}" if "target" in hit else ""))
        return 0 if out["found"] else 1
    raise ValueError(f"unknown index subcommand: {args.index_cmd}")


def cmd_profile(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise ValueError(f"not a directory: {repo}")
    prof = detect_ecosystem_profile(repo)
    if args.apply:
        toml_p = apply_profile_to_cowgit_toml(repo, prof)
        prof["applied_to"] = toml_p.as_posix()
    if args.json:
        print(json.dumps(prof, indent=2))
    else:
        print(f"Repo      : {prof['repo']}")
        print(f"Archetype : {prof['archetype']}")
        for p in prof["profiles"]:
            print(f"  - {p['id']} ({p['mode']}): {p['guidance']}")
        if "applied_to" in prof:
            print(f"Applied   : {prof['applied_to']}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    store = default_store_root()
    out: dict = {
        "path": target.as_posix(),
        "store": store.as_posix(),
        "profile": detect_ecosystem_profile(target) if target.is_dir() else None,
        "store_envs": len(load_all_envs(store)),
    }
    if args.du:
        store_bytes = _physical_dir_bytes(store)
        target_bytes = _physical_dir_bytes(target) if target.exists() else 0
        out["du"] = {
            "store_bytes": store_bytes,
            "store_human": _human_bytes(store_bytes),
            "path_bytes": target_bytes,
            "path_human": _human_bytes(target_bytes),
        }
    if args.sock:
        ping = control_sock_rpc(args.sock, "PING")
        dirty = control_sock_rpc(args.sock, "UPPER_DIRTY_LIST", {"limit": str(args.limit)})
        out["overlay"] = {
            "ping": ping,
            "dirty_total": int(dirty.get("total", "0")),
            "dirty_bytes": int(dirty.get("total_bytes", "0")),
            "dirty_human": _human_bytes(int(dirty.get("total_bytes", "0"))),
        }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        arch = out["profile"]["archetype"] if out["profile"] else "n/a"
        print(f"plyfs-env status ({out['path']}):")
        print(f"  archetype  : {arch}")
        print(f"  env store  : {out['store']} ({out['store_envs']} capture(s))")
        if "du" in out:
            print(f"  store du   : {out['du']['store_human']}")
            print(f"  path du    : {out['du']['path_human']}")
        if "overlay" in out:
            ov = out["overlay"]
            print(f"  upper dirty: {ov['dirty_total']} item(s), {ov['dirty_human']}")
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    act = args.action
    if not args.sock:
        raise ValueError("--sock <control-sock-path> is required for overlay snapshots")
    if act == "list":
        resp = control_sock_rpc(args.sock, "SNAP_LIST")
        if resp.get("status") != "ok":
            raise ValueError(resp.get("msg", "SNAP_LIST failed"))
        cnt = int(resp.get("count", "0"))
        names = [resp[f"s.{i}"] for i in range(cnt) if f"s.{i}" in resp]
        out = {"ok": True, "snapshots": names}
    else:
        if not args.name:
            raise ValueError(f"snapshot name is required for '{act}'")
        cmd_map = {"create": "SNAP_CREATE", "rollback": "SNAP_ROLLBACK", "delete": "SNAP_DELETE"}
        resp = control_sock_rpc(args.sock, cmd_map[act], {"name": args.name})
        if resp.get("status") != "ok":
            raise ValueError(resp.get("msg", f"{cmd_map[act]} failed"))
        out = {"ok": True, "action": act, "name": args.name}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        if act == "list":
            for n in out["snapshots"]:
                print(n)
        else:
            print(f"snapshot {act}: {args.name} ok")
    return 0


def cmd_park(args: argparse.Namespace) -> int:
    import shutil as _shutil
    import tarfile as _tarfile

    src = Path(args.source).resolve(strict=True)
    if not src.is_dir():
        raise ValueError(f"not a directory: {src}")
    orig_bytes = _physical_dir_bytes(src)
    use_sqsh = _shutil.which("mksquashfs") is not None and not args.tar
    if args.out:
        out_path = Path(args.out).resolve()
    else:
        park_dir = default_store_root() / "parked"
        park_dir.mkdir(parents=True, exist_ok=True)
        ext = ".sqsh" if use_sqsh else ".tar.gz"
        out_path = park_dir / f"{src.name}{ext}"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if use_sqsh and out_path.suffix == ".sqsh":
        subprocess.run(
            ["mksquashfs", str(src), str(out_path), "-comp", "zstd", "-noappend", "-quiet"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        fmt = "squashfs-zstd"
    else:
        with _tarfile.open(out_path, "w:gz") as tf:
            tf.add(src, arcname=".")
        fmt = "tar.gz"

    packed_bytes = out_path.stat().st_size
    meta = {
        "source": src.as_posix(),
        "archive": out_path.as_posix(),
        "format": fmt,
        "original_bytes": orig_bytes,
        "packed_bytes": packed_bytes,
        "ratio": round(packed_bytes / orig_bytes, 4) if orig_bytes > 0 else 0.0,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    meta_path = Path(str(out_path) + ".park.json")
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    if not args.keep_source:
        _shutil.rmtree(src)
    if args.json:
        print(json.dumps(meta, indent=2))
    else:
        print(f"Parked {src} -> {out_path} ({fmt}, {_human_bytes(orig_bytes)} -> {_human_bytes(packed_bytes)})")
    return 0


def cmd_wake(args: argparse.Namespace) -> int:
    import shutil as _shutil
    import tarfile as _tarfile

    arc = Path(args.archive).resolve(strict=True)
    dest = Path(args.dest).resolve()
    dest.mkdir(parents=True, exist_ok=True)

    if arc.suffix == ".sqsh":
        if _shutil.which("unsquashfs") is None:
            raise ValueError("unsquashfs not found on PATH")
        cmd = ["unsquashfs", "-f", "-d", str(dest), str(arc)]
        if args.file:
            cmd.append(args.file.lstrip("/"))
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    else:
        with _tarfile.open(arc, "r:*") as tf:
            if args.file:
                rel = args.file.lstrip("/")
                cand = [m for m in tf.getmembers() if m.name.lstrip("./") == rel]
                if not cand:
                    raise ValueError(f"file not found in archive: {rel}")
                tf.extractall(dest, members=cand)
            else:
                tf.extractall(dest)

    out = {"ok": True, "archive": arc.as_posix(), "dest": dest.as_posix(), "file": args.file or ""}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"Woke {arc} -> {dest}" + (f" (file={args.file})" if args.file else ""))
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


    pidx = sub.add_parser("index", help="Build or query PLYIDX02 immutable binary directory index (D/F/L symlinks)")
    idx_sub = pidx.add_subparsers(dest="index_cmd", required=True)
    pidx_b = idx_sub.add_parser("build", help="Build PLYIDX02 index with generation-numbered atomic swap")
    pidx_b.add_argument("source", help="Directory to index")
    pidx_b.add_argument("--out", help="Output directory for index.gen-<N>.plyidx & index.current")
    pidx_b.add_argument("--no-hash", action="store_true", help="Skip content hashing for metadata-only indexing")
    pidx_b.add_argument("--json", action="store_true")
    pidx_b.set_defaults(func=cmd_index)
    pidx_l = idx_sub.add_parser("lookup", help="O(log N) mmap lookup in a PLYIDX02 index")
    pidx_l.add_argument("index_path", help="Path to .plyidx file or directory containing index.current")
    pidx_l.add_argument("rel_path", help="Relative POSIX path to look up")
    pidx_l.add_argument("--json", action="store_true")
    pidx_l.set_defaults(func=cmd_index)

    pprof = sub.add_parser("profile", help="Detect or apply declarative 4+1 ecosystem profile (Rust scratch_mode, Java layered .m2, Node, Python)")
    pprof.add_argument("repo", nargs="?", default=".", help="Repository directory (default: .)")
    pprof.add_argument("--apply", action="store_true", help="Write profile section into .cowgit.toml")
    pprof.add_argument("--json", action="store_true")
    pprof.set_defaults(func=cmd_profile)

    pst = sub.add_parser("status", help="Show environment status, profile, optional physical --du, and live overlay dirty stats")
    pst.add_argument("path", nargs="?", default=".", help="Workspace or directory path (default: .)")
    pst.add_argument("--du", action="store_true", help="Compute physical disk usage of store and path")
    pst.add_argument("--sock", help="Optional plyfs-fuse-overlay control-sock path for live upper dirty inspection")
    pst.add_argument("--limit", type=int, default=256, help="Max dirty entries to inspect via control-sock")
    pst.add_argument("--json", action="store_true")
    pst.set_defaults(func=cmd_status)

    psnap = sub.add_parser("snapshot", help="Manage live plyfs-fuse-overlay snapshots via control-sock")
    psnap.add_argument("action", choices=["create", "list", "rollback", "delete"])
    psnap.add_argument("name", nargs="?", help="Snapshot name (required for create/rollback/delete)")
    psnap.add_argument("--sock", required=True, help="plyfs-fuse-overlay control-sock path")
    psnap.add_argument("--json", action="store_true")
    psnap.set_defaults(func=cmd_snapshot)

    ppark = sub.add_parser("park", help="Cold-park an idle directory into SquashFS-Zstd (or tar.gz fallback)")
    ppark.add_argument("source", help="Directory to park")
    ppark.add_argument("--out", help="Output archive path")
    ppark.add_argument("--keep-source", action="store_true", help="Keep source directory after parking")
    ppark.add_argument("--tar", action="store_true", help="Force tar.gz instead of SquashFS")
    ppark.add_argument("--json", action="store_true")
    ppark.set_defaults(func=cmd_park)

    pwake = sub.add_parser("wake", help="Wake a parked archive (full tree or single --file)")
    pwake.add_argument("archive", help="Path to parked .sqsh or .tar.gz archive")
    pwake.add_argument("dest", help="Destination directory")
    pwake.add_argument("--file", help="Optional single relative file path to extract")
    pwake.add_argument("--json", action="store_true")
    pwake.set_defaults(func=cmd_wake)

    from plyfs_env_cli_ext import register_wave2_3_subparsers
    register_wave2_3_subparsers(
        sub,
        default_store_root=default_store_root,
        human_bytes=_human_bytes,
        physical_dir_bytes=_physical_dir_bytes,
        cmd_park_fn=cmd_park,
    )

    args = p.parse_args()
    try:
        return args.func(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
