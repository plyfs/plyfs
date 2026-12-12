#!/usr/bin/env python3
"""Regression for failed in-place conversion preserving the source tree."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=repo, check=False, capture_output=True, text=True
    )


def run(exe: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="cowgit-convert-recovery-") as temp:
        repo = Path(temp) / "repo"
        repo.mkdir()
        check(git(repo, "init", "-q", "-b", "main").returncode == 0, "git init failed")
        check(git(repo, "config", "user.email", "cowgit-test@example.invalid").returncode == 0,
              "git email setup failed")
        check(git(repo, "config", "user.name", "CowGit Test").returncode == 0,
              "git name setup failed")

        (repo / ".gitignore").write_text("ignored-dir/\n", encoding="utf-8")
        (repo / "tracked.txt").write_text("base\n", encoding="utf-8")
        check(git(repo, "add", ".").returncode == 0, "git add failed")
        check(git(repo, "commit", "-qm", "initial").returncode == 0, "git commit failed")

        # These are the unique data that conversion must secure and restore.
        (repo / "tracked.txt").write_text("dirty\n", encoding="utf-8")
        (repo / "staged.txt").write_text("A\n", encoding="utf-8")
        check(git(repo, "add", "staged.txt").returncode == 0, "staged add failed")
        (repo / "staged.txt").write_text("B\n", encoding="utf-8")
        (repo / "ignored-dir").mkdir()
        (repo / "ignored-dir" / "secret.txt").write_text("secret\n", encoding="utf-8")
        (repo / "untracked.txt").write_text("untracked\n", encoding="utf-8")
        before_cached = git(repo, "diff", "--cached").stdout
        before_worktree = git(repo, "diff").stdout
        test_env = {
            **os.environ,
            "COWGIT_GLOBAL_INDEX": str(Path(temp) / "global-index.tsv"),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "status.showUntrackedFiles",
            "GIT_CONFIG_VALUE_0": "no",
        }

        # An unknown frontend fails before any service or real mount is used.
        proc = subprocess.run(
            [str(exe), "--json", "convert", "--in-place", str(repo),
             "--frontend", "definitely-no-such-frontend", "--yes"],
            check=False,
            capture_output=True,
            text=True,
            env=test_env,
        )
        check(proc.returncode != 0, f"conversion unexpectedly succeeded: {proc.stdout}")
        check("repository and dirty data were restored" in proc.stdout or
              "recovery incomplete" in proc.stdout,
              f"conversion did not report a recovery result: {proc.stdout} {proc.stderr}")

        check((repo / ".git").is_dir(), "failed conversion removed the source .git")
        check((repo / "tracked.txt").read_text(encoding="utf-8") == "dirty\n",
              "failed conversion lost the dirty tracked file")
        check((repo / "staged.txt").read_text(encoding="utf-8") == "B\n",
              "failed conversion lost the staged-A/unstaged-B worktree value")
        check((repo / "ignored-dir" / "secret.txt").read_text(encoding="utf-8") == "secret\n",
              "failed conversion lost the ignored directory")
        check((repo / "untracked.txt").read_text(encoding="utf-8") == "untracked\n",
              "failed conversion lost the untracked file")
        status = git(repo, "status", "--porcelain", "--ignored=matching")
        check(status.returncode == 0, "restored repository is not usable by git")
        check(git(repo, "diff", "--cached").stdout == before_cached,
              "failed conversion changed the staged index diff")
        check(git(repo, "diff").stdout == before_worktree,
              "failed conversion changed the unstaged worktree diff")

        nested_store_env = {
            **test_env,
            "COWGIT_STORE_DIR": str(repo / "cache" / "store"),
        }
        nested_store = subprocess.run(
            [str(exe), "--json", "convert", "--in-place", str(repo),
             "--frontend", "definitely-no-such-frontend", "--yes"],
            check=False,
            capture_output=True,
            text=True,
            env=nested_store_env,
        )
        check(nested_store.returncode != 0 and "store must be outside the repository tree" in nested_store.stdout,
              f"in-repository store was not rejected: {nested_store.stdout}")
        check((repo / ".git").is_dir() and (repo / "untracked.txt").exists(),
              "in-repository store preflight changed source data")

        # Exercise Windows 8.3 aliases when the volume supports them.  Git may
        # report the long spelling while the configured store uses the short one.
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            get_short_path = ctypes.windll.kernel32.GetShortPathNameW
            get_short_path.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
            get_short_path.restype = wintypes.DWORD
            size = get_short_path(str(repo), None, 0)
            if size:
                short_path = ctypes.create_unicode_buffer(size)
                if get_short_path(str(repo), short_path, size):
                    short_env = {**test_env, "COWGIT_STORE_DIR": str(Path(short_path.value) / "cache" / "store")}
                    short_store = subprocess.run(
                        [str(exe), "--json", "convert", "--in-place", str(repo),
                         "--frontend", "definitely-no-such-frontend", "--yes"],
                        check=False, capture_output=True, text=True, env=short_env,
                    )
                    check(short_store.returncode != 0 and "store must be outside the repository tree" in short_store.stdout,
                          f"aliased in-repository store was not rejected: {short_store.stdout}")
                    check((repo / ".git").is_dir() and (repo / "untracked.txt").exists(),
                          "aliased store preflight changed source data")

        # The -z rename record has a second pathname.  It is rejected before
        # staging so the original index/worktree pair remains recoverable.
        check(git(repo, "mv", "-f", "tracked.txt", "renamed.txt").returncode == 0,
              "git rename setup failed")
        rename_proc = subprocess.run(
            [str(exe), "--json", "convert", "--in-place", str(repo),
             "--frontend", "definitely-no-such-frontend", "--yes"],
            check=False,
            capture_output=True,
            text=True,
            env=test_env,
        )
        check(rename_proc.returncode != 0 and "refuses status" in rename_proc.stdout,
              f"rename status was not rejected before conversion: {rename_proc.stdout}")
        check((repo / ".git").is_dir() and (repo / "renamed.txt").read_text(encoding="utf-8") == "dirty\n",
              "rename preflight changed the source worktree")

    print("PASS: failed in-place conversion restores .git, dirty, ignored, and untracked data")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path, help="cowgit executable")
    run(parser.parse_args().exe)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
