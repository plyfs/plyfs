#!/usr/bin/env python3
"""Regression coverage for CowGit env-submount isolation.

The fixture is deliberately just a local CowGit registry and view tree.  It
does not create a mount, contact a frontend service, or depend on an installed
PlyFS deployment.  The test exercises both the scattered-file COW scanner and
the mounted block-overlay view through the public CLI/MCP entry points.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any


def fail(message: str) -> None:
    raise AssertionError(message)


def check(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


def write_state(store: Path, entry: dict[str, Any]) -> None:
    meta = Path(entry["meta_dir_abs"])
    meta.mkdir(parents=True, exist_ok=True)
    (meta / "state.json").write_text(json.dumps(entry), encoding="utf-8")
    registry = store / "registry.json"
    entries: list[dict[str, Any]] = []
    if registry.exists():
        entries = json.loads(registry.read_text(encoding="utf-8"))["entries"]
    entries = [old for old in entries if old.get("id") != entry["id"]]
    entries.append(entry)
    registry.write_text(json.dumps({"version": 1, "entries": entries}), encoding="utf-8")


def make_entry(store: Path, entry_id: str, base: Path, *, block: bool) -> dict[str, Any]:
    sb = store / "sandboxes" / entry_id
    cow = sb / "cow"
    meta = sb / "meta"
    view = sb / "view"
    cow.mkdir(parents=True)
    meta.mkdir(parents=True)
    view.mkdir(parents=True)
    if block:
        (cow / ".plyfs-overlay.cowblk").write_bytes(b"fixture")
    return {
        "kind": "sandbox",
        "id": entry_id,
        "name": entry_id,
        "base_repo": str(base),
        "store_dir_abs": str(sb),
        "mount_point_abs": str(view),
        "git_dir_abs": "",
        "cow_dir_abs": str(cow),
        "snapshots_dir_abs": str(sb / "snapshots"),
        "meta_dir_abs": str(meta),
        "include_dirty": True,
        "env_submounts": [],
    }


def run_cli(exe: Path, store: Path, *args: str) -> dict[str, Any]:
    proc = subprocess.run(
        [str(exe), "--json", "--store-dir", str(store), *args],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "COWGIT_GLOBAL_INDEX": str(store / "global-index.tsv")},
    )
    check(proc.returncode == 0, f"CLI failed ({proc.returncode}): {proc.stdout} {proc.stderr}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        fail(f"CLI did not return JSON: {proc.stdout!r}: {exc}")


def run_cli_raw(exe: Path, store: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(exe), "--json", "--store-dir", str(store), *args],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "COWGIT_GLOBAL_INDEX": str(store / "global-index.tsv")},
    )


def mcp_call(proc: subprocess.Popen[str], request_id: int, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    request = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(request) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    check(bool(line), f"MCP server exited before replying to {tool}")
    outer = json.loads(line)
    text = outer["result"]["content"][0]["text"]
    return json.loads(text)


def run(exe: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="cowgit-env-isolation-") as temp:
        root = Path(temp)
        store = root / "store"
        store.mkdir()

        # Scattered-file COW: the env subtree and its whiteout are ignored,
        # while a similarly named sibling remains a real change.
        base = root / "scattered-repo"
        (base / "node_modules" / ".vite").mkdir(parents=True)
        (base / "node_modules" / ".vite" / "original.js").write_text("keep", encoding="utf-8")
        (base / "packages" / "deps").mkdir(parents=True)
        (base / "packages" / "deps" / "original.txt").write_text("keep", encoding="utf-8")
        entry = make_entry(store, "scattered", base, block=False)
        env_source = root / "env-source"
        env_source.mkdir()
        env_prefix = "Node_Modules" if os.name == "nt" else "node_modules"
        entry["env_submounts"] = [f"{env_prefix}={env_source}", f"packages/deps={env_source}"]
        cow = Path(entry["cow_dir_abs"])
        (cow / "node_modules" / ".vite").mkdir(parents=True)
        (cow / "node_modules" / ".vite" / "cache.js").write_text("ignored", encoding="utf-8")
        (cow / "node_modules" / ".wh.deleted.js").write_text("", encoding="utf-8")
        (cow / "packages" / "deps").mkdir(parents=True)
        (cow / "packages" / "deps" / "cache.dat").write_text("ignored", encoding="utf-8")
        (cow / "node_modules-extra").mkdir()
        (cow / "node_modules-extra" / "kept.txt").write_text("boundary", encoding="utf-8")
        (cow / "src").mkdir()
        (cow / "src" / "change.txt").write_text("apply", encoding="utf-8")
        write_state(store, entry)

        # A whiteout of the parent directory would remove the env mountpoint
        # itself.  It must be rejected, rather than silently dropped or passed
        # through to remove_all().
        (cow / ".wh.packages").write_text("", encoding="utf-8")
        unsafe = run_cli_raw(exe, store, "sandbox", "diff", "scattered")
        check(unsafe.returncode != 0 and "ancestor of env submount" in unsafe.stdout,
              f"parent whiteout was not rejected: {unsafe.stdout} {unsafe.stderr}")
        (cow / ".wh.packages").unlink()
        shutil.rmtree(cow / "packages")
        (cow / "packages").write_text("replacement", encoding="utf-8")
        unsafe = run_cli_raw(exe, store, "sandbox", "apply", "scattered")
        check(unsafe.returncode != 0 and "ancestor of env submount" in unsafe.stdout,
              f"parent file replacement was not rejected: {unsafe.stdout} {unsafe.stderr}")
        (cow / "packages").unlink()
        (cow / "packages" / "deps").mkdir(parents=True)
        (cow / "packages" / "deps" / "cache.dat").write_text("ignored", encoding="utf-8")

        # A missing metadata file must fail closed; otherwise the scanner
        # would proceed with an empty prefix set and could apply env paths.
        state_path = Path(entry["meta_dir_abs"]) / "state.json"
        state_text = state_path.read_text(encoding="utf-8")
        state_path.unlink()
        unsafe = run_cli_raw(exe, store, "sandbox", "diff", "scattered")
        check(unsafe.returncode != 0 and "cannot verify env submounts" in unsafe.stdout,
              f"missing state did not fail closed: {unsafe.stdout} {unsafe.stderr}")
        state_path.write_text(state_text, encoding="utf-8")

        diff = run_cli(exe, store, "sandbox", "diff", "scattered")
        paths = {change["path"] for change in diff["changes"]}
        check(paths == {"node_modules-extra/kept.txt", "src/change.txt"},
              f"scattered diff leaked env paths: {paths}")
        check(diff["env_paths_count"] >= 1, "scattered diff did not report ignored env changes")

        applied = run_cli(exe, store, "sandbox", "apply", "scattered")
        check(applied["applied_count"] == 2, f"unexpected scattered apply count: {applied}")
        check(applied["env_paths_count"] >= 1, "scattered apply did not report ignored env changes")
        check((base / "src" / "change.txt").read_text(encoding="utf-8") == "apply",
              "scattered non-env change was not applied")
        check((base / "node_modules" / ".vite" / "original.js").read_text(encoding="utf-8") == "keep",
              "scattered apply touched env subtree")

        # Block-overlay view: use a plain mounted view directory plus the
        # marker file.  MCP diff/apply/conflict paths all share the same
        # env-prefix boundary filter.
        block_base = root / "block-repo"
        (block_base / "src").mkdir(parents=True)
        (block_base / "src" / "change.txt").write_text("base", encoding="utf-8")
        (block_base / "node_modules-extra").mkdir()
        (block_base / "node_modules-extra" / "kept.txt").write_text("base-boundary", encoding="utf-8")
        (block_base / "node_modules" / ".vite").mkdir(parents=True)
        (block_base / "node_modules" / ".vite" / "original.js").write_text("keep", encoding="utf-8")
        (block_base / "packages" / "deps").mkdir(parents=True)
        (block_base / "packages" / "deps" / "original.txt").write_text("keep", encoding="utf-8")
        block = make_entry(store, "block", block_base, block=True)
        block["env_submounts"] = [f"{env_prefix}={env_source}", f"packages/deps={env_source}"]
        view = Path(block["mount_point_abs"])
        shutil.copytree(block_base, view, dirs_exist_ok=True)
        (view / "node_modules" / ".vite" / "cache.js").write_text("ignored-view", encoding="utf-8")
        (view / "packages" / "deps" / "cache.dat").write_text("ignored-view", encoding="utf-8")
        (view / "node_modules-extra" / "kept.txt").write_text("view-boundary", encoding="utf-8")
        (view / "src" / "change.txt").write_text("view-change", encoding="utf-8")
        write_state(store, block)

        mcp = subprocess.Popen(
            [str(exe), "--store-dir", str(store), "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            env={**os.environ, "COWGIT_GLOBAL_INDEX": str(store / "global-index.tsv")},
        )
        try:
            # The scattered-file conflict precheck must use the same filtered
            # change set: only the real source change is a conflict.
            scattered_marker = Path(entry["meta_dir_abs"]) / "state.json"
            os.utime(base / "node_modules-extra" / "kept.txt", (900, 900))
            os.utime(scattered_marker, (1000, 1000))
            os.utime(base / "src" / "change.txt", (2000, 2000))
            scattered_conflict = mcp_call(mcp, 1, "sandbox_apply", {
                "sandbox_id": "scattered", "base_repo": str(base),
            })
            check(scattered_conflict.get("conflicts") == ["src/change.txt"],
                  f"scattered conflict status was not isolated: {scattered_conflict}")

            diff = mcp_call(mcp, 2, "sandbox_diff", {
                "sandbox_id": "block", "base_repo": str(block_base),
                "include_patch": True,
            })
            block_paths = {change["path"] for change in diff["changes"]}
            check(block_paths == {"node_modules-extra/kept.txt", "src/change.txt"},
                  f"block diff leaked env paths: {block_paths}")
            check(diff["env_paths_count"] >= 1, "block diff did not report ignored env changes")
            check("node_modules/.vite/cache.js" not in diff["patch"],
                  "block patch included an env-submount path")

            dry = mcp_call(mcp, 3, "sandbox_apply", {
                "sandbox_id": "block", "base_repo": str(block_base), "dry_run": True,
            })
            check(dry["applied_count"] == 2 and dry["env_paths_count"] >= 1,
                  f"block dry-run did not preserve isolation: {dry}")

            # Removing the parent directory from the block view is a
            # destructive ancestor operation, even though the actual env
            # mount is one level below it.  Reject it before apply/remove_all.
            shutil.rmtree(view / "packages")
            unsafe = mcp_call(mcp, 4, "sandbox_diff", {
                "sandbox_id": "block", "base_repo": str(block_base),
            })
            check(not unsafe.get("ok") and "ancestor of env submount" in unsafe.get("error", ""),
                  f"block parent deletion was not rejected: {unsafe}")
            unsafe_apply = mcp_call(mcp, 5, "sandbox_apply", {
                "sandbox_id": "block", "base_repo": str(block_base),
            })
            check(not unsafe_apply.get("ok") and "ancestor of env submount" in unsafe_apply.get("error", ""),
                  f"block parent deletion reached apply: {unsafe_apply}")
            check((block_base / "packages" / "deps" / "original.txt").exists(),
                  "block ancestor rejection removed the base env mountpoint")
            shutil.copytree(block_base / "packages", view / "packages")

            # Force the target mtime after the state marker to exercise the
            # conflict refusal.  The env change must not become a conflict.
            marker = Path(block["meta_dir_abs"]) / "state.json"
            os.utime(block_base / "node_modules-extra" / "kept.txt", (900, 900))
            os.utime(marker, (1000, 1000))
            os.utime(block_base / "src" / "change.txt", (2000, 2000))
            conflict = mcp_call(mcp, 6, "sandbox_apply", {
                "sandbox_id": "block", "base_repo": str(block_base),
            })
            check(conflict.get("conflicts") == ["src/change.txt"],
                  f"block conflict status was not isolated: {conflict}")

            # Restore a clean marker/target ordering and apply the two real
            # changes.  The mounted env source remains untouched.
            os.utime(block_base / "src" / "change.txt", (900, 900))
            applied = mcp_call(mcp, 7, "sandbox_apply", {
                "sandbox_id": "block", "base_repo": str(block_base),
            })
            check(applied["applied_count"] == 2 and applied["env_paths_count"] >= 1,
                  f"block apply did not preserve isolation: {applied}")
            check((block_base / "src" / "change.txt").read_text(encoding="utf-8") == "view-change",
                  "block non-env change was not applied")
            check((block_base / "node_modules" / ".vite" / "original.js").read_text(encoding="utf-8") == "keep",
                  "block apply touched env subtree")
        finally:
            if mcp.poll() is None:
                mcp.kill()
            mcp.wait()

    print("PASS: scattered and block-overlay env_submount diff/apply/conflict isolation")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path, help="cowgit executable")
    args = parser.parse_args()
    run(args.exe)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
