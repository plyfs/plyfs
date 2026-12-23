#!/usr/bin/env python3
"""
plyfs_env_cli_ext: Wave 2 (v0.7.0) & Wave 3 (v0.8.0) CLI subcommands for plyfs-env.

Wave 2 (默认档无感护航):
- dedup      : Linux kernel-atomic FIDEDUPERANGE post-write deduplication
- npm-proxy  : Zero-pollution root-path HTTP CAS proxy for npm/pnpm/yarn
- npm-ci     : Run `npm ci` (or custom command) through ephemeral npm-proxy
- park-scan  : Automated idle directory scanner & batch cold-parker

Wave 3 (容器反打包 & PlyDevDrive):
- container  : Bit-exact ZIP/JAR/APK unpack & repack (STORE + APK Sig Block + optional preflate)
- devdrive   : Cross-platform PlyDevDrive hybrid architecture status & planner
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import time
from pathlib import Path

DEFAULT_PARK_CANDIDATE_NAMES = frozenset({
    "node_modules",
    ".venv",
    "venv",
    "target",
    "build",
    ".gradle",
    "vendor",
    "__pycache__",
})


def _latest_mtime(root: Path) -> float:
    latest = 0.0
    try:
        latest = root.lstat().st_mtime
    except OSError:
        return 0.0
    for dp, _, fnames in os.walk(root, followlinks=False):
        try:
            mt = os.lstat(dp).st_mtime
            if mt > latest:
                latest = mt
        except OSError:
            pass
        for fn in fnames:
            try:
                mt = os.lstat(os.path.join(dp, fn)).st_mtime
                if mt > latest:
                    latest = mt
            except OSError:
                pass
    return latest


def register_wave2_3_subparsers(
    sub: argparse._SubParsersAction,
    *,
    default_store_root,
    human_bytes,
    physical_dir_bytes,
    cmd_park_fn,
) -> None:
    # ---- Wave 2A: dedup ----
    def cmd_dedup(args: argparse.Namespace) -> int:
        from plyfs_env_dedup import dedup_directory

        res = dedup_directory(
            Path(args.target),
            cooldown_sec=args.cooldown,
            min_size=args.min_size,
            dry_run=args.dry_run,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            mode = " [dry-run]" if res["dry_run"] else ""
            print(f"plyfs-env dedup{mode} ({res['root']}):")
            print(
                f"  scanned: {res['scanned']}, groups: {res['duplicate_groups']}, "
                f"deduped: {res['deduped_files']}, saved: {human_bytes(res['saved_bytes'])} "
                f"({res['elapsed_ms']} ms)"
            )
            if res["unsupported_fs"]:
                print("  note: filesystem does not support FIDEDUPERANGE reflinks")
        return 0

    pdedup = sub.add_parser(
        "dedup",
        help="Kernel-atomic FIDEDUPERANGE post-write deduplication (Linux XFS/Btrfs)",
    )
    pdedup.add_argument("target", help="Directory to scan and deduplicate")
    pdedup.add_argument("--cooldown", type=float, default=60.0, help="Skip files modified within N seconds (default: 60)")
    pdedup.add_argument("--min-size", type=int, default=4096, help="Minimum file size in bytes (default: 4096)")
    pdedup.add_argument("--dry-run", action="store_true", help="Report potential savings without calling ioctl")
    pdedup.add_argument("--json", action="store_true")
    pdedup.set_defaults(func=cmd_dedup)

    # ---- Wave 2B: npm-proxy & npm-ci ----
    def cmd_npm_proxy(args: argparse.Namespace) -> int:
        from plyfs_env_npm_proxy import NpmCasProxy

        cache_dir = Path(args.cache_dir).resolve() if args.cache_dir else (default_store_root() / "npm-cas")
        proxy = NpmCasProxy(
            upstream=args.upstream,
            cache_dir=cache_dir,
            host=args.host,
            port=args.port,
        )
        url = proxy.start()
        info = {"ok": True, "url": url, "upstream": proxy.upstream, "cache_dir": proxy.cache_dir.as_posix()}
        if args.json:
            print(json.dumps(info), flush=True)
        else:
            print(f"plyfs-env npm-proxy listening on {url} -> {proxy.upstream} (cache: {proxy.cache_dir})", flush=True)

        if args.once_health:
            proxy.stop()
            return 0

        stop_ev = False

        def _sig_handler(_signum, _frame):
            nonlocal stop_ev
            stop_ev = True

        signal.signal(signal.SIGINT, _sig_handler)
        signal.signal(signal.SIGTERM, _sig_handler)
        try:
            while not stop_ev:
                time.sleep(0.2)
        finally:
            proxy.stop()
        return 0

    pnp = sub.add_parser(
        "npm-proxy",
        help="Start root-path HTTP CAS registry proxy for zero-pollution npm ci",
    )
    pnp.add_argument("--upstream", default="https://registry.npmjs.org", help="Upstream npm registry URL")
    pnp.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    pnp.add_argument("--port", type=int, default=0, help="Bind port (default: 0 = ephemeral)")
    pnp.add_argument("--cache-dir", help="Tarball CAS cache directory (default: ~/.plyfs/store/env/npm-cas)")
    pnp.add_argument("--once-health", action="store_true", help="Start, print bind info, and exit immediately")
    pnp.add_argument("--json", action="store_true")
    pnp.set_defaults(func=cmd_npm_proxy)

    def cmd_npm_ci(args: argparse.Namespace) -> int:
        from plyfs_env_npm_proxy import NpmCasProxy

        cache_dir = Path(args.cache_dir).resolve() if args.cache_dir else (default_store_root() / "npm-cas")
        cmd = args.command if args.command else ["npm", "ci"]
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        with NpmCasProxy(upstream=args.upstream, cache_dir=cache_dir) as proxy:
            env = os.environ.copy()
            env["npm_config_registry"] = proxy.url
            env["npm_config_replace_registry_host"] = "always"
            rc = subprocess.call(cmd, env=env, cwd=args.cwd or None)
        return rc

    pnci = sub.add_parser(
        "npm-ci",
        help="Run npm ci (or a custom command) with ephemeral root-path CAS proxy",
    )
    pnci.add_argument("--upstream", default="https://registry.npmjs.org")
    pnci.add_argument("--cache-dir", help="Tarball CAS cache directory")
    pnci.add_argument("--cwd", help="Working directory")
    pnci.add_argument("command", nargs=argparse.REMAINDER, help="Command to run (default: npm ci)")
    pnci.set_defaults(func=cmd_npm_ci)

    # ---- Wave 2C: park-scan ----
    def cmd_park_scan(args: argparse.Namespace) -> int:
        root = Path(args.root).resolve(strict=True)
        if not root.is_dir():
            raise ValueError(f"not a directory: {root}")
        now = time.time()
        cutoff = args.idle_days * 86400.0
        target_names = set(args.names) if args.names else set(DEFAULT_PARK_CANDIDATE_NAMES)
        candidates: list[dict] = []

        for dp, dnames, _ in os.walk(root, followlinks=False):
            rel_depth = len(Path(dp).relative_to(root).parts) if Path(dp) != root else 0
            if rel_depth >= args.max_depth:
                dnames[:] = []
                continue
            matched = []
            for dn in list(dnames):
                if dn in target_names or (args.all_dirs and rel_depth == 0):
                    cand_dir = Path(dp) / dn
                    mt = _latest_mtime(cand_dir)
                    idle_sec = max(0.0, now - mt)
                    if idle_sec >= cutoff:
                        pbytes = physical_dir_bytes(cand_dir)
                        candidates.append({
                            "path": cand_dir.as_posix(),
                            "name": dn,
                            "idle_days": round(idle_sec / 86400.0, 2),
                            "physical_bytes": pbytes,
                            "physical_human": human_bytes(pbytes),
                        })
                    matched.append(dn)
            # Do not descend into already-matched candidate directories
            for dn in matched:
                dnames.remove(dn)

        parked_items: list[dict] = []
        reclaimed_bytes = 0
        if args.apply and not args.dry_run:
            import shutil as _shutil
            park_dir = default_store_root() / "parked"
            park_dir.mkdir(parents=True, exist_ok=True)
            use_sqsh = _shutil.which("mksquashfs") is not None and not args.tar
            run_ts = int(time.time())
            for idx, item in enumerate(candidates):
                src_p = Path(item["path"])
                ext = ".sqsh" if use_sqsh else ".tar.gz"
                safe_tag = f"{src_p.parent.name}_{src_p.name}_{run_ts}_{idx}"
                out_arc = park_dir / f"{safe_tag}{ext}"
                ns = argparse.Namespace(
                    source=str(src_p),
                    out=str(out_arc),
                    keep_source=args.keep_source,
                    tar=args.tar,
                    json=False,
                )
                # Suppress stdout when --json is requested
                if args.json:
                    import io as _io
                    import contextlib as _cl
                    with _cl.redirect_stdout(_io.StringIO()):
                        cmd_park_fn(ns)
                else:
                    cmd_park_fn(ns)
                meta_p = Path(str(out_arc) + ".park.json")
                if meta_p.is_file():
                    meta = json.loads(meta_p.read_text(encoding="utf-8"))
                    parked_items.append(meta)
                    reclaimed_bytes += max(0, meta.get("original_bytes", 0) - meta.get("packed_bytes", 0))

        out = {
            "ok": True,
            "root": root.as_posix(),
            "idle_days_threshold": args.idle_days,
            "dry_run": args.dry_run or not args.apply,
            "candidates_count": len(candidates),
            "candidates": candidates,
            "parked_count": len(parked_items),
            "parked": parked_items,
            "reclaimed_bytes": reclaimed_bytes,
            "reclaimed_human": human_bytes(reclaimed_bytes),
        }
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            mode = "apply" if (args.apply and not args.dry_run) else "dry-run"
            print(f"plyfs-env park-scan ({root}, idle>={args.idle_days}d, mode={mode}): {len(candidates)} candidate(s)")
            for c in candidates:
                print(f"  - {c['path']} (idle={c['idle_days']}d, size={c['physical_human']})")
            if parked_items:
                print(f"  parked: {len(parked_items)}, reclaimed: {out['reclaimed_human']}")
        return 0

    pps = sub.add_parser(
        "park-scan",
        help="Scan for idle dependency/build directories and optionally cold-park them",
    )
    pps.add_argument("root", help="Root directory to scan")
    pps.add_argument("--idle-days", type=float, default=14.0, help="Idle threshold in days (default: 14)")
    pps.add_argument("--max-depth", type=int, default=4, help="Max scan depth (default: 4)")
    pps.add_argument("--name", dest="names", action="append", default=[], help="Custom directory name to match (repeatable)")
    pps.add_argument("--all-dirs", action="store_true", help="Consider all top-level subdirectories")
    pps.add_argument("--dry-run", action="store_true", help="List candidates without parking")
    pps.add_argument("--apply", action="store_true", help="Cold-park all matched idle directories")
    pps.add_argument("--tar", action="store_true", help="Force tar.gz instead of SquashFS")
    pps.add_argument("--keep-source", action="store_true", help="Keep source directories after parking")
    pps.add_argument("--json", action="store_true")
    pps.set_defaults(func=cmd_park_scan)

    # ---- Wave 3A: container unpack / repack ----
    def cmd_container(args: argparse.Namespace) -> int:
        from plyfs_env_container import repack_container, unpack_container, verify_preflate_container

        if args.container_cmd == "unpack":
            res = unpack_container(Path(args.archive), Path(args.out), codec=args.codec)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"Unpacked {res['source']} -> {res['out_dir']} "
                    f"({res['entries']} entries: {res['store_entries']} STORE, "
                    f"{res['deflate_entries']} DEFLATE, {res['preflate_entries']} preflate, "
                    f"apk_sig_block={res['has_apk_sig_block']})"
                )
            return 0
        if args.container_cmd == "repack":
            res = repack_container(Path(args.unpacked_dir), Path(args.out))
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                status = "BIT-EXACT OK" if res["bit_exact"] else "SHA-256 MISMATCH"
                print(
                    f"Repacked -> {res['out_archive']} [{status}] "
                    f"(sha256={res['repacked_sha256'][:16]}..., apk_sig_block={res['has_apk_sig_block']})"
                )
            return 0 if res["bit_exact"] else 1
        if args.container_cmd == "verify-preflate":
            res = verify_preflate_container(Path(args.target), level=args.level)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                st = "OK" if res["ok"] else "FAILED"
                print(f"preflate verify [{st}]: {res['target']} (files={res['files_processed']}, mismatches={res['mismatches']})")
            return 0 if res["ok"] else 1
        raise ValueError(f"unknown container subcommand: {args.container_cmd}")

    pcnt = sub.add_parser(
        "container",
        help="Bit-exact ZIP/JAR/APK container unpack & repack (STORE + APK Sig Block + optional preflate)",
    )
    cnt_sub = pcnt.add_subparsers(dest="container_cmd", required=True)
    pcnt_u = cnt_sub.add_parser("unpack", help="Unpack ZIP/JAR/APK into loose entries + bit-exact metadata")
    pcnt_u.add_argument("archive", help="Path to .zip / .jar / .apk archive")
    pcnt_u.add_argument("out", help="Output directory")
    pcnt_u.add_argument("--codec", choices=["store", "preflate"], default="store", help="Codec for DEFLATE entries")
    pcnt_u.add_argument("--json", action="store_true")
    pcnt_u.set_defaults(func=cmd_container)

    pcnt_r = cnt_sub.add_parser("repack", help="Repack unpacked container bit-for-bit identically and verify SHA-256")
    pcnt_r.add_argument("unpacked_dir", help="Directory created by `container unpack`")
    pcnt_r.add_argument("out", help="Output archive path")
    pcnt_r.add_argument("--json", action="store_true")
    pcnt_r.set_defaults(func=cmd_container)

    pcnt_v = cnt_sub.add_parser("verify-preflate", help="Run real preflate_util --verify --baseline on an archive or directory")
    pcnt_v.add_argument("target", help="Archive file or directory")
    pcnt_v.add_argument("-c", "--level", type=int, default=9, help="Zstd level (default: 9)")
    pcnt_v.add_argument("--json", action="store_true")
    pcnt_v.set_defaults(func=cmd_container)

    # ---- Wave 3B: devdrive status / plan ----
    def cmd_devdrive(args: argparse.Namespace) -> int:
        from plyfs_devdrive import generate_devdrive_plan, inspect_devdrive_status

        if args.devdrive_cmd == "status":
            res = inspect_devdrive_status(Path(args.path))
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"PlyDevDrive status ({res['path']}): os={res['os']} fs={res['filesystem']} "
                    f"reflink={res['reflink_capable']} api={res['native_clone_api']} "
                    f"profile={res['recommended_profile']}"
                )
            return 0
        if args.devdrive_cmd == "plan":
            res = generate_devdrive_plan(
                Path(args.path),
                slab_threshold_kib=args.slab_kib,
                auto_park_days=args.idle_days,
                quota_gib=args.quota_gib,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                st = res["status"]
                print(f"PlyDevDrive Plan ({st['path']} — {st['recommended_profile']}):")
                print(res["toml_snippet"])
            return 0
        raise ValueError(f"unknown devdrive subcommand: {args.devdrive_cmd}")

    pdd = sub.add_parser(
        "devdrive",
        help="Cross-platform PlyDevDrive hybrid advisor & config generator",
    )
    dd_sub = pdd.add_subparsers(dest="devdrive_cmd", required=True)
    pdd_s = dd_sub.add_parser("status", help="Inspect OS, filesystem, and native block-cloning capability")
    pdd_s.add_argument("path", nargs="?", default=".", help="Path to inspect (default: .)")
    pdd_s.add_argument("--json", action="store_true")
    pdd_s.set_defaults(func=cmd_devdrive)

    pdd_p = dd_sub.add_parser("plan", help="Generate hybrid PlyDevDrive tiering plan and TOML snippet")
    pdd_p.add_argument("path", nargs="?", default=".", help="Workspace path (default: .)")
    pdd_p.add_argument("--slab-kib", type=int, default=64, help="Virtual Slab small-file threshold in KiB (default: 64)")
    pdd_p.add_argument("--idle-days", type=int, default=14, help="Auto-park idle threshold in days (default: 14)")
    pdd_p.add_argument("--quota-gib", type=int, default=50, help="Soft quota in GiB (default: 50)")
    pdd_p.add_argument("--json", action="store_true")
    pdd_p.set_defaults(func=cmd_devdrive)
