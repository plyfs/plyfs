#!/usr/bin/env python3
"""Cross-platform AI-agent stress suite for CowGit & PlyFS MCP (19 tools).

Covers:
  1. MCP Protocol Burst & Boundary (200 pipelined calls, malformed JSON resilience,
     128 KB plyfs_cat truncation bounding, structured error recovery contract).
  2. Multi-Client Concurrent MCP Storm (12 parallel workers x 15 requests = 180 calls).
  3. Registry Chaos & Recovery (16 orphaned/stale sandbox entries -> cowgit recover/prune).

Usage:
  python3 tests/stress_cowgit_mcp.py --cowgit /path/to/cowgit [--plyfs /path/to/plyfs]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path


def make_mock_plyfs(tmp: Path) -> Path:
    if os.name == "nt":
        cpp = tmp / "stress_mock_plyfs.cpp"
        exe = tmp / "stress_mock_plyfs.exe"
        cpp.write_text(
            r'''
#include <cstdio>
#include <filesystem>
#include <string>
int main(int argc, char** argv) {
    if (argc < 2) return 2;
    std::string cmd = argv[1];
    if (cmd == "doctor") {
        std::printf("{\"ok\":true,\"driver\":\"winfsp\"}\n");
        return 0;
    }
    if (cmd == "inspect") {
        if (argc < 3 || !std::filesystem::exists(argv[2])) {
            std::fprintf(stderr, "not found\n");
            return 1;
        }
        std::printf("{\"format\":\"zip\",\"entries\":2}\n");
        return 0;
    }
    if (cmd == "ls") {
        std::printf("hello.txt\nbig.txt\n");
        return 0;
    }
    if (cmd == "cat") {
        std::string p = (argc >= 4) ? argv[3] : "";
        if (p.find("big.txt") != std::string::npos) {
            std::string big(131072, 'A');
            std::fwrite(big.data(), 1, big.size(), stdout);
            return 0;
        }
        std::printf("hello-stress-ok\n");
        return 0;
    }
    return 2;
}
''',
            encoding="ascii",
        )
        subprocess.run(["g++", "-std=c++17", "-O2", str(cpp), "-o", str(exe)], check=True)
        return exe

    script = tmp / "stress_mock_plyfs"
    script.write_text(
        """#!/usr/bin/env python3
import os, sys
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "doctor":
    print('{"ok":true,"driver":"fuse3"}')
elif cmd == "inspect":
    if len(sys.argv) < 3 or not os.path.exists(sys.argv[2]):
        sys.stderr.write("not found\\n")
        sys.exit(1)
    print('{"format":"zip","entries":2}')
elif cmd == "ls":
    print("hello.txt\\nbig.txt")
elif cmd == "cat":
    p = sys.argv[3] if len(sys.argv) >= 4 else ""
    if "big.txt" in p:
        sys.stdout.write("A" * 131072)
    else:
        sys.stdout.write("hello-stress-ok\\n")
else:
    sys.exit(2)
""",
        encoding="utf-8",
    )
    os.chmod(script, 0o755)
    return script


def run_mcp_session(cowgit: str, lines: list[str], env_extra: dict[str, str], timeout: int = 30) -> list[dict]:
    env = os.environ.copy()
    env.update(env_extra)
    payload = "\n".join(lines) + "\n"
    p = subprocess.run(
        [cowgit, "mcp"],
        input=payload,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )
    if p.returncode != 0:
        raise RuntimeError(f"cowgit mcp exited {p.returncode}: {p.stderr[:500]}")
    out_lines = [l for l in p.stdout.splitlines() if l.strip()]
    return [json.loads(l) for l in out_lines]


def stress_protocol_burst(cowgit: str, plyfs_bin: str, repo: Path, sample_zip: Path) -> None:
    t0 = time.monotonic()
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        "{this is intentionally malformed json!!!",
        json.dumps({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "plyfs_cat", "arguments": {"image": str(sample_zip), "path": "/big.txt", "max_bytes": 4096}},
        }),
        json.dumps({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "env_status", "arguments": {"base_repo": str(repo)}},
        }),
        json.dumps({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "nonexistent_tool_xyz", "arguments": {}},
        }),
    ]
    next_id = 10
    for i in range(195):
        kind = i % 5
        if kind == 0:
            req = {"jsonrpc": "2.0", "id": next_id, "method": "tools/call", "params": {"name": "env_status", "arguments": {"base_repo": str(repo)}}}
        elif kind == 1:
            req = {"jsonrpc": "2.0", "id": next_id, "method": "tools/call", "params": {"name": "sandbox_list", "arguments": {"base_repo": str(repo)}}}
        elif kind == 2:
            req = {"jsonrpc": "2.0", "id": next_id, "method": "tools/call", "params": {"name": "plyfs_inspect", "arguments": {"image": str(sample_zip)}}}
        elif kind == 3:
            req = {"jsonrpc": "2.0", "id": next_id, "method": "tools/call", "params": {"name": "plyfs_ls", "arguments": {"image": str(sample_zip), "path": "/"}}}
        else:
            req = {"jsonrpc": "2.0", "id": next_id, "method": "tools/call", "params": {"name": "plyfs_cat", "arguments": {"image": str(sample_zip), "path": "/hello.txt"}}}
        lines.append(json.dumps(req))
        next_id += 1

    resps = run_mcp_session(cowgit, lines, {"PLYFS_BIN": plyfs_bin}, timeout=60)
    dt = time.monotonic() - t0
    by_id = {r.get("id"): r for r in resps if "id" in r and r.get("id") is not None}

    tools = [t["name"] for t in by_id[2]["result"]["tools"]]
    assert len(tools) == 19, f"Expected 19 tools, got {len(tools)}"
    assert "env_status" in tools and "plyfs_inspect" in tools

    # Check malformed JSON produced a parse error without breaking later IDs
    # Malformed line must not crash or desync subsequent request IDs
    assert 3 in by_id and 4 in by_id and 5 in by_id

    # Check 128 KB truncation bounding
    big_obj = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert big_obj["ok"] is True and big_obj["truncated"] is True
    assert big_obj["bytes"] == 131072
    assert len(big_obj["content"]) <= 4096 + 32, f"Truncation exceeded bound: {len(big_obj['content'])}"

    # Check env_status
    es = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert es["ok"] is True and "node_modules" in es["heavy_deps"]

    # Check all 195 burst calls succeeded
    ok_count = 0
    for rid in range(10, 10 + 195):
        r = by_id[rid]
        assert not r["result"].get("isError"), f"Burst id={rid} failed: {r}"
        ok_count += 1
    assert ok_count == 195
    print(f"STRESS_1_PROTOCOL_BURST: PASS (200 calls, 128KB truncation + malformed JSON recovery in {dt:.2f}s)")


def stress_concurrent_clients(cowgit: str, plyfs_bin: str, repo: Path, sample_zip: Path, workers: int = 12, per_worker: int = 15) -> None:
    t0 = time.monotonic()

    def worker_fn(wid: int) -> float:
        wt0 = time.monotonic()
        lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})]
        for i in range(per_worker):
            tool = ["env_status", "sandbox_list", "plyfs_doctor", "plyfs_inspect", "plyfs_cat"][i % 5]
            args = {"base_repo": str(repo)}
            if tool == "plyfs_doctor":
                args = {}
            elif tool == "plyfs_inspect":
                args = {"image": str(sample_zip)}
            elif tool == "plyfs_cat":
                args = {"image": str(sample_zip), "path": "/hello.txt"}
            lines.append(json.dumps({
                "jsonrpc": "2.0", "id": i + 2, "method": "tools/call",
                "params": {"name": tool, "arguments": args},
            }))
        resps = run_mcp_session(cowgit, lines, {"PLYFS_BIN": plyfs_bin}, timeout=30)
        assert len(resps) == per_worker + 1, f"worker {wid}: got {len(resps)} responses"
        for r in resps[1:]:
            assert not r["result"].get("isError"), f"worker {wid} error: {r}"
        return time.monotonic() - wt0

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        latencies = list(ex.map(worker_fn, range(workers)))
    dt = time.monotonic() - t0
    latencies.sort()
    p95 = latencies[int(0.95 * (len(latencies) - 1))]
    print(
        f"STRESS_2_CONCURRENT_MCP: PASS ({workers} workers x {per_worker} calls = {workers * per_worker} total "
        f"in {dt:.2f}s, worker p95={p95:.2f}s)"
    )


def stress_registry_chaos_recovery(cowgit: str, repo: Path) -> None:
    t0 = time.monotonic()
    cg_root = repo / ".cowgit"
    sb_root = cg_root / "sandboxes"
    sb_root.mkdir(parents=True, exist_ok=True)

    entries = []
    for i in range(16):
        sid = f"sb-chaos-{i:02d}"
        sdir = sb_root / sid
        # First 8 have missing store_dir (dangling -> pruned by cowgit prune);
        # Last 8 have intact dirs -> destroyed via MCP sandbox_destroy
        if i >= 8:
            (sdir / "cow").mkdir(parents=True, exist_ok=True)
            (sdir / "view").mkdir(parents=True, exist_ok=True)
        entries.append({
            "id": sid,
            "kind": "sandbox",
            "name": f"chaos-{i}",
            "base_repo": str(repo).replace("\\", "/"),
            "store_dir_abs": str(sdir).replace("\\", "/"),
            "cow_dir_abs": str(sdir / "cow").replace("\\", "/"),
            "mount_point_abs": str(sdir / "view").replace("\\", "/"),
            "frontend": "fuse3" if os.name != "nt" else "winfsp",
            "pid": 999990 + i,
            "created_at": "2026-12-19T00:00:00Z",
        })
    (cg_root / "registry.json").write_text(json.dumps({"version": 1, "entries": entries}, indent=2), encoding="utf-8")

    # Verify cowgit list sees all 16 entries without crashing
    p_list = subprocess.run([cowgit, "list", "--json"], cwd=str(repo), capture_output=True, text=True, timeout=15)
    assert p_list.returncode == 0, f"cowgit list failed: {p_list.stderr}"

    # Run recover --cleanup-only and prune (removes 8 dangling entries, preserves 8 intact)
    p_rec = subprocess.run([cowgit, "recover", "--cleanup-only", "--json"], cwd=str(repo), capture_output=True, text=True, timeout=20)
    assert p_rec.returncode == 0, f"cowgit recover failed: {p_rec.stdout} {p_rec.stderr}"

    p_prune = subprocess.run([cowgit, "prune", "--json"], cwd=str(repo), capture_output=True, text=True, timeout=20)
    assert p_prune.returncode == 0, f"cowgit prune failed: {p_prune.stdout} {p_prune.stderr}"

    p_mid = subprocess.run([cowgit, "list", "--json"], cwd=str(repo), capture_output=True, text=True, timeout=15)
    mid_rem = json.loads(p_mid.stdout).get("entries", [])
    assert len(mid_rem) == 8, f"Expected 8 intact entries after prune, got {len(mid_rem)}"

    # Bulk destroy remaining 8 intact entries via MCP sandbox_destroy
    destroy_reqs = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})]
    for idx, e in enumerate(mid_rem, start=2):
        destroy_reqs.append(json.dumps({
            "jsonrpc": "2.0", "id": idx, "method": "tools/call",
            "params": {"name": "sandbox_destroy", "arguments": {"sandbox_id": e["id"], "base_repo": str(repo)}},
        }))
    dresps = run_mcp_session(cowgit, destroy_reqs, {}, timeout=30)
    for r in dresps[1:]:
        assert not r["result"].get("isError"), f"sandbox_destroy failed: {r}"

    p_after = subprocess.run([cowgit, "list", "--json"], cwd=str(repo), capture_output=True, text=True, timeout=15)
    assert p_after.returncode == 0, p_after.stderr
    after_obj = json.loads(p_after.stdout)
    rem = after_obj.get("entries", [])
    assert len(rem) == 0, f"Expected 0 remaining entries after chaos cleanup, got {len(rem)}: {after_obj}"
    dt = time.monotonic() - t0
    print(f"STRESS_3_CHAOS_RECOVERY: PASS (16 orphaned entries recovered & pruned cleanly in {dt:.2f}s)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cowgit", required=True, help="Path to cowgit binary")
    ap.add_argument("--plyfs", default="", help="Optional path to plyfs binary (mock built if omitted)")
    ap.add_argument("--workers", type=int, default=12)
    args = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="cowgit_stress_"))
    try:
        repo = tmp / "repo"
        (repo / "node_modules").mkdir(parents=True)
        subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "user.email", "stress@plyfs.dev"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "user.name", "Stress"], cwd=str(repo), check=True)
        (repo / "README.md").write_text("# stress repo\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)

        sample_zip = tmp / "sample.zip"
        with zipfile.ZipFile(sample_zip, "w") as z:
            z.writestr("hello.txt", "hello-stress-ok\n")
            z.writestr("big.txt", "A" * 131072)

        plyfs_bin = args.plyfs if args.plyfs else str(make_mock_plyfs(tmp))

        stress_protocol_burst(args.cowgit, plyfs_bin, repo, sample_zip)
        stress_concurrent_clients(args.cowgit, plyfs_bin, repo, sample_zip, workers=args.workers)
        stress_registry_chaos_recovery(args.cowgit, repo)
        print("ALL_STRESS_TESTS: PASS")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
