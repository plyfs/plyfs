#!/usr/bin/env python3
"""
Real-mount PLYSLAB3 + CowGit + Git + FSMonitor + Shim + ECC Self-Heal + Salvage + Chaos Kill-9 E2E Fuzz Suite.

Usage:
    python tools/verify_slab_ecc_and_cowgit_fuzz.py
    python tools/verify_slab_ecc_and_cowgit_fuzz.py --only suite_c
    PLYFS_COWGIT_BIN=/path/to/cowgit python tools/verify_slab_ecc_and_cowgit_fuzz.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def resolve_cowgit() -> Path:
    env_bin = os.environ.get("PLYFS_COWGIT_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p
    exe = "cowgit.exe" if sys.platform == "win32" else "cowgit"
    for cand in (
        REPO / "build" / exe,
        REPO / "bld-cowgit" / exe,
        REPO / "build-cowgit" / exe,
    ):
        if cand.is_file():
            return cand
    found = shutil.which(exe)
    if found:
        return Path(found)
    raise FileNotFoundError(f"Could not locate {exe}; build cowgit or set PLYFS_COWGIT_BIN")


COWGIT = resolve_cowgit()

BASE_ENV = os.environ.copy()
if sys.platform == "win32":
    mingw_bin = os.environ.get("PLYFS_MINGW_BIN", r"C:\DevTools\Tools\msys64\mingw64\bin")
    if os.path.isdir(mingw_bin) and mingw_bin.lower() not in BASE_ENV.get("PATH", "").lower():
        BASE_ENV["PATH"] = mingw_bin + os.pathsep + BASE_ENV.get("PATH", "")


def run(cmd, cwd=None, env=None, check=True):
    r = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env or BASE_ENV,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and r.returncode != 0:
        raise RuntimeError(
            f"CMD FAILED ({r.returncode}): {cmd}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        )
    return r


def snapshot_tree(root: Path) -> dict[str, str]:
    """Return dict[rel_posix -> sha256] of all files excluding .git/."""
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if rel == ".git" or rel.startswith(".git/"):
            continue
        if p.is_file():
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def setup_base_repo(tmp: Path) -> Path:
    base = tmp / "base_repo"
    base.mkdir(parents=True, exist_ok=True)
    run(["git", "init", "-b", "main"], cwd=base)
    run(["git", "config", "user.name", "FuzzBot"], cwd=base)
    run(["git", "config", "user.email", "fuzz@plyfs.dev"], cwd=base)
    run(["git", "config", "core.autocrlf", "false"], cwd=base)
    (base / ".gitignore").write_bytes(b"*.tmp\nbuild/\n")
    (base / "src").mkdir()
    (base / "src" / "a.txt").write_bytes(b"main-a-v1\n")
    (base / "src" / "b.txt").write_bytes(b"main-b-v1\n")
    (base / "README.md").write_bytes(b"# Fuzz Base\n")
    run(["git", "add", "."], cwd=base)
    run(["git", "commit", "-m", "init main"], cwd=base)

    # Create feature-a branch
    run(["git", "checkout", "-b", "feature-a"], cwd=base)
    (base / "src" / "a.txt").write_bytes(b"feature-a-content\n" * 40)
    (base / "src" / "feat_a.txt").write_bytes(b"only-on-feature-a\n")
    run(["git", "add", "."], cwd=base)
    run(["git", "commit", "-m", "feature-a commit"], cwd=base)

    # Create feature-b branch
    run(["git", "checkout", "-b", "feature-b", "main"], cwd=base)
    (base / "src" / "b.txt").write_bytes(b"feature-b-content\n" * 30)
    (base / "src" / "feat_b.txt").write_bytes(b"only-on-feature-b\n")
    run(["git", "add", "."], cwd=base)
    run(["git", "commit", "-m", "feature-b commit"], cwd=base)

    run(["git", "checkout", "main"], cwd=base)
    return base


def get_wt_store(base: Path, wt_id: str) -> Path:
    r = run([str(COWGIT), "list", "--json"], cwd=base)
    cg_root = Path(json.loads(r.stdout)["cowgit_root"])
    return cg_root / "worktrees" / wt_id


def kill_pid_hard(pid: int) -> None:
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
    else:
        os.kill(pid, signal.SIGKILL)


def test_suite_a_differential_git_fsmonitor(tmp: Path) -> None:
    print("\n=== Fuzz Suite A+B: Differential Native Git vs CowGit+PLYSLAB3+FSMonitor+Shim ===")
    base = setup_base_repo(tmp / "suite_a")

    # Prepare isolated shim dir containing git shim (copy of cowgit binary)
    git_shim_name = "git.exe" if sys.platform == "win32" else "git"
    fake_la = tmp / "suite_a" / "localappdata"
    shim_dir = fake_la / "CowGit" / "shim"
    shim_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(COWGIT, shim_dir / git_shim_name)
    (shim_dir / "cowgit.path").write_text(str(COWGIT) + "\n", encoding="utf-8")
    shim_env = BASE_ENV.copy()
    if sys.platform == "win32":
        shim_env["LOCALAPPDATA"] = str(fake_la)
    else:
        shim_env["XDG_DATA_HOME"] = str(fake_la)
    shim_env["PATH"] = (
        str(shim_dir) + os.pathsep + str(COWGIT.parent) + os.pathsep + shim_env.get("PATH", "")
    )

    oracle_wt = tmp / "suite_a" / "oracle_wt"
    cow_wt = tmp / "suite_a" / "cow_wt"
    run(["git", "worktree", "add", "-b", "oracle-br", str(oracle_wt), "main"], cwd=base)
    wt_cmd = [str(COWGIT), "worktree", "add", str(cow_wt), "-b", "cow-br", "main", "--json"]
    if sys.platform == "win32":
        wt_cmd.append("--fsmonitor")
    else:
        wt_cmd.extend(["--upper-backend", "slab"])
    r = run(wt_cmd, cwd=base)
    info = json.loads(r.stdout)
    wt_id = info["id"]

    rng = random.Random(0xF022A001)
    tracked_pool = ["src/a.txt", "src/b.txt", "README.md"]
    untracked_pool = ["untracked_1.txt", "src/new_sub/u2.txt", "notes.md"]
    ignored_pool = ["scratch.tmp", "build/artifact.bin"]

    def check_invariants(step_label: str) -> None:
        st_fsm = run(["git", "status", "--porcelain=v1", "-uall"], cwd=cow_wt).stdout
        st_raw = run(["git", "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-uall"], cwd=cow_wt).stdout
        if st_fsm != st_raw:
            raise AssertionError(
                f"[{step_label}] FSMonitor MISMATCH!\n--- FSMonitor ---\n{st_fsm}\n--- FullScan ---\n{st_raw}"
            )
        st_ora = run(["git", "status", "--porcelain=v1", "-uall"], cwd=oracle_wt).stdout
        if st_raw != st_ora:
            raise AssertionError(
                f"[{step_label}] Oracle status MISMATCH!\n--- CowGit ---\n{st_raw}\n--- Oracle ---\n{st_ora}"
            )
        t_cow = snapshot_tree(cow_wt)
        t_ora = snapshot_tree(oracle_wt)
        if t_cow != t_ora:
            diffs = []
            for k in sorted(set(t_cow) | set(t_ora)):
                if t_cow.get(k) != t_ora.get(k):
                    cb = (cow_wt / k).read_bytes() if (cow_wt / k).exists() else None
                    ob = (oracle_wt / k).read_bytes() if (oracle_wt / k).exists() else None
                    diffs.append(f"  {k}: cow={cb[:80]!r} vs ora={ob[:80]!r}")
            raise AssertionError(f"[{step_label}] Tree hash MISMATCH!\n" + "\n".join(diffs))

    try:
        check_invariants("init")
        for step in range(25):
            action = rng.choice([
                "mod_tracked", "mod_tracked", "add_untracked", "add_ignored",
                "del_file", "clean_fd", "clean_fdx", "reset_hard", "switch_detached",
                "commit_and_edit",
            ])

            if action == "mod_tracked":
                rel = rng.choice(tracked_pool)
                content = (f"step-{step}-val-{rng.randint(1, 9999)}\n" * rng.randint(1, 40)).encode("utf-8")
                for root in (oracle_wt, cow_wt):
                    p = root / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(content)

            elif action == "add_untracked":
                rel = rng.choice(untracked_pool)
                content = f"untracked-{step}-{rng.randint(1, 9999)}\n".encode("utf-8")
                for root in (oracle_wt, cow_wt):
                    p = root / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(content)

            elif action == "add_ignored":
                rel = rng.choice(ignored_pool)
                content = bytes(rng.getrandbits(8) for _ in range(512))
                for root in (oracle_wt, cow_wt):
                    p = root / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(content)

            elif action == "del_file":
                cands = [r for r in tracked_pool + untracked_pool if (oracle_wt / r).exists()]
                if cands:
                    rel = rng.choice(cands)
                    (oracle_wt / rel).unlink()
                    (cow_wt / rel).unlink()

            elif action == "clean_fd":
                run(["git", "clean", "-fd"], cwd=oracle_wt)
                run([str(shim_dir / git_shim_name), "clean", "-fd"], cwd=cow_wt, env=shim_env)

            elif action == "clean_fdx":
                run(["git", "clean", "-fdx"], cwd=oracle_wt)
                run([str(shim_dir / git_shim_name), "clean", "-fdx"], cwd=cow_wt, env=shim_env)

            elif action == "reset_hard":
                run(["git", "reset", "--hard"], cwd=oracle_wt)
                run([str(shim_dir / git_shim_name), "reset", "--hard"], cwd=cow_wt, env=shim_env)

            elif action == "switch_detached":
                tgt = rng.choice(["main", "feature-a", "feature-b"])
                r_ora = run(["git", "switch", "--detach", tgt], cwd=oracle_wt, check=False)
                r_cow = run(
                    [str(shim_dir / git_shim_name), "switch", "--detach", tgt],
                    cwd=cow_wt, env=shim_env, check=False,
                )
                if (r_ora.returncode == 0) != (r_cow.returncode == 0):
                    raise AssertionError(
                        f"[step {step} switch {tgt}] rc mismatch: ora={r_ora.returncode} ({r_ora.stderr}) "
                        f"cow={r_cow.returncode} ({r_cow.stderr})"
                    )

            elif action == "commit_and_edit":
                for root in (oracle_wt, cow_wt):
                    run(["git", "add", "-A"], cwd=root)
                    st = run(["git", "diff", "--cached", "--quiet"], cwd=root, check=False)
                    if st.returncode != 0:
                        run(["git", "commit", "-m", f"fuzz-step-{step}"], cwd=root)
                rel = rng.choice(tracked_pool)
                val = f"post-commit-{step}\n".encode("utf-8")
                for root in (oracle_wt, cow_wt):
                    (root / rel).write_bytes(val)

            check_invariants(f"step-{step}-{action}")

        # Suite B: Shim CLI Argument Safety Fuzz
        (cow_wt / "src" / "a.txt").write_bytes(b"before-path-checkout\n")
        run([str(shim_dir / git_shim_name), "checkout", "--", "src/a.txt"], cwd=cow_wt, env=shim_env)
        (oracle_wt / "src" / "a.txt").write_bytes(b"before-path-checkout\n")
        run(["git", "checkout", "--", "src/a.txt"], cwd=oracle_wt)
        check_invariants("shim-checkout-pathspec")

        # Dry-run clean -nfd must NOT delete untracked file
        (cow_wt / "keep_dry.txt").write_bytes(b"keep-me\n")
        (oracle_wt / "keep_dry.txt").write_bytes(b"keep-me\n")
        run([str(shim_dir / git_shim_name), "clean", "-nfd"], cwd=cow_wt, env=shim_env)
        run(["git", "clean", "-nfd"], cwd=oracle_wt)
        assert (cow_wt / "keep_dry.txt").exists(), "clean -nfd deleted file!"
        check_invariants("shim-clean-dryrun")

        print("  [OK] Suite A+B: 25 differential random Git/FSMonitor/Shim steps + CLI safety passed (0 mismatches)!")
    finally:
        run([str(COWGIT), "worktree", "remove", wt_id, "--force"], cwd=base, check=False)
        run(["git", "worktree", "remove", "--force", str(oracle_wt)], cwd=base, check=False)


def test_suite_c_ecc_repair_and_salvage(tmp: Path) -> None:
    print("\n=== Fuzz Suite C: PLYSLAB3 8KiB Bad-Sector + Footer + Superblock Self-Heal & Salvage ===")
    base = setup_base_repo(tmp / "suite_c")
    wt = tmp / "suite_c" / "wt_ecc"
    wt_cmd = [str(COWGIT), "worktree", "add", str(wt), "-b", "ecc-br", "main", "--json"]
    if sys.platform != "win32":
        wt_cmd.extend(["--upper-backend", "slab"])
    r = run(wt_cmd, cwd=base)
    info = json.loads(r.stdout)
    wt_id = info["id"]
    wt_store = get_wt_store(base, wt_id)
    slab_file = wt_store / "cow" / "upper.slab"

    rng = random.Random(0xECC5A17)
    try:
        a_bytes = ("edited-by-ecc-fuzz\n" * 50).encode("utf-8")
        (wt / "src" / "a.txt").write_bytes(a_bytes)
        (wt / "src" / "b.txt").unlink()
        (wt / "assets").mkdir()
        expected = {"src/a.txt": a_bytes}
        for i in range(36):
            rel = f"assets/blob_{i:02d}.bin"
            data = (
                bytes(rng.getrandbits(8) for _ in range(12288))
                if (i % 3 != 0)
                else (f"text-{i}-abcdef\n" * 600).encode("utf-8")
            )
            (wt / rel).write_bytes(data)
            expected[rel] = data

        # Unmount cleanly so PLYSLAB3 flushes P+Q stripes + RS Footer + Dual-Slot Superblock
        run([str(COWGIT), "unmount", wt_id], cwd=base)
        assert slab_file.is_file(), f"slab_file missing: {slab_file}, info={info}"
        assert slab_file.stat().st_size > 260000, f"slab_file size={slab_file.stat().st_size}"

        st_before = json.loads(run([str(COWGIT), "slab", "stats", wt_id, "--json"], cwd=base).stdout)
        assert st_before["format_version"] == 3 and st_before["ecc_stripes"] >= 1, st_before

        # Inject TRIPLE REAL-WORLD DISK CORRUPTION into upper.slab:
        #  1. Wipe Superblock Slot A [0..63]
        #  2. Wipe 2 full 4 KiB sectors (8 KiB continuous!) inside Stripe 0
        #  3. XOR-smash 128 B continuous burst inside Index Footer
        raw = bytearray(slab_file.read_bytes())
        raw[0:64] = b"\xFF" * 64
        raw[128 + 2 * 4096 : 128 + 4 * 4096] = b"\x00" * 8192
        f_off = int.from_bytes(raw[-32:-24], "little")
        f_blen = int.from_bytes(raw[-24:-20], "little")
        burst = min(128, f_blen // 4)
        for i in range(burst):
            raw[f_off + 56 + 16 + i] ^= 0x5A
        slab_file.write_bytes(bytes(raw))

        # 1. `cowgit slab verify` MUST detect damage (exit code != 0)
        rv = run([str(COWGIT), "slab", "verify", wt_id, "--json"], cwd=base, check=False)
        vj = json.loads(rv.stdout)
        assert rv.returncode != 0 and not vj["healthy"] and vj["corrupted_pages"] == 2, vj

        # 2. `cowgit slab repair` MUST self-heal Superblock + 2 x 4KiB pages + RS Footer
        rr = run([str(COWGIT), "slab", "repair", wt_id, "--json"], cwd=base)
        rj = json.loads(rr.stdout)
        assert rj["healthy"] and rj["repaired_pages"] == 2 and rj["unrecoverable_pages"] == 0, rj

        # 3. `cowgit salvage` extracts 100% exact bytes + valid patch
        salv_out = tmp / "suite_c" / "salvaged"
        salv_patch = tmp / "suite_c" / "salvaged.patch"
        rs = run(
            [str(COWGIT), "salvage", str(slab_file),
             "--base", str(base), "--out", str(salv_out), "--patch", str(salv_patch), "--json"],
            cwd=base,
        )
        sj = json.loads(rs.stdout)
        assert sj["ok"] and sj["files_exported"] == len(expected) and sj["deletions_recorded"] == 1 and sj["patch_written"], sj
        for rel, data in expected.items():
            got = (salv_out / rel).read_bytes()
            assert got == data, f"Salvaged mismatch on {rel}!"

        print("  [OK] Suite C: Triple corruption (SlotA + 8KiB bad sectors + 128B footer burst) 100% self-healed & salvaged!")
    finally:
        run([str(COWGIT), "worktree", "remove", wt_id, "--force"], cwd=base, check=False)


def test_suite_d_chaos_kill9_recovery(tmp: Path) -> None:
    print("\n=== Fuzz Suite D: 8x Hard Kill-9 + `cowgit recover` Chaos Loop ===")
    base = setup_base_repo(tmp / "suite_d")
    wt = tmp / "suite_d" / "wt_chaos"
    wt_cmd = [str(COWGIT), "worktree", "add", str(wt), "-b", "chaos-br", "main", "--json"]
    if sys.platform == "win32":
        wt_cmd.append("--fsmonitor")
    else:
        wt_cmd.extend(["--upper-backend", "slab"])
    r = run(wt_cmd, cwd=base)
    info = json.loads(r.stdout)
    wt_id = info["id"]

    expected_files: dict[str, bytes] = {}
    try:
        for cycle in range(8):
            rel = f"chaos_{cycle}.txt"
            body = (f"survived-kill9-cycle-{cycle}\n" * 20).encode("utf-8")
            (wt / rel).write_bytes(body)
            expected_files[rel] = body

            pid = 0
            for line in run([str(COWGIT), "list", "--tsv"], cwd=base).stdout.splitlines():
                cols = line.split("\t")
                if len(cols) >= 5 and cols[4] == wt_id:
                    pid = int(cols[3])
                    break
            assert pid > 0, f"Cycle {cycle}: could not find mounted daemon PID for {wt_id}"
            kill_pid_hard(pid)
            time.sleep(0.35)

            run([str(COWGIT), "recover", str(base), "--json"], cwd=base)

            for k, v in expected_files.items():
                got = (wt / k).read_bytes()
                assert got == v, f"Cycle {cycle}: lost/corrupted {k}!"
            st_fsm = run(["git", "status", "--porcelain=v1", "-uall"], cwd=wt).stdout
            st_raw = run(["git", "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-uall"], cwd=wt).stdout
            assert st_fsm == st_raw, f"Cycle {cycle}: FSMonitor mismatch after kill-9 recovery!"

        print("  [OK] Suite D: 8/8 hard kill-9 + recover cycles passed with 0 data loss and 0 FSMonitor drift!")
    finally:
        run([str(COWGIT), "worktree", "remove", wt_id, "--force"], cwd=base, check=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="PLYSLAB3 + CowGit Real-Mount E2E Fuzz Suite")
    parser.add_argument(
        "--only",
        choices=["suite_a", "suite_c", "suite_d"],
        default=None,
        help="Run only a single fuzz suite",
    )
    args = parser.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="cowgit_fuzz_e2e_"))
    t0 = time.time()
    try:
        if args.only in (None, "suite_a"):
            test_suite_a_differential_git_fsmonitor(tmp)
        if args.only in (None, "suite_c"):
            test_suite_c_ecc_repair_and_salvage(tmp)
        if args.only in (None, "suite_d"):
            test_suite_d_chaos_kill9_recovery(tmp)
        print(f"\nALL COWGIT E2E FUZZ SUITES PASSED in {time.time() - t0:.1f}s!")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
