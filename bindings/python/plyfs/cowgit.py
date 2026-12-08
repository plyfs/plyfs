"""Python control API for `cowgit` instant Copy-on-Write Git sandboxes & worktrees.

Designed for LangGraph, SWE-bench, and parallel AI agent harnesses that need
millisecond isolated workspaces with snapshot/rollback and diff/apply semantics.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Union

from ._native import PLYFS_ERR_INTERNAL, PlyfsError


class CowGitError(PlyfsError):
    """Raised when a `cowgit` command fails."""


def find_cowgit_binary() -> Optional[Path]:
    """Locate the `cowgit` executable from env, repo build dir, or PATH."""
    env_bin = os.environ.get("PLYFS_COWGIT_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)

    exe_name = "cowgit.exe" if sys.platform == "win32" else "cowgit"
    here = Path(__file__).resolve().parent
    if len(here.parents) >= 3:
        repo = here.parents[2]
        for rel in (
            f"build/{exe_name}",
            f"build/Release/{exe_name}",
            f"build-fuse/{exe_name}",
            f"build-linux/{exe_name}",
        ):
            cand = repo / rel
            if cand.is_file():
                return cand

    found = shutil.which(exe_name) or shutil.which("cowgit")
    return Path(found) if found else None


def available() -> bool:
    """Return True if a `cowgit` executable is discoverable."""
    return find_cowgit_binary() is not None


def _run_cowgit_json(
    args: Sequence[str],
    *,
    store_dir: Optional[Union[str, os.PathLike]] = None,
    timeout: float = 60.0,
) -> Dict[str, Any]:
    binary = find_cowgit_binary()
    if binary is None:
        raise CowGitError(
            PLYFS_ERR_INTERNAL,
            "cowgit executable not found (install PlyFS or set PLYFS_COWGIT_BIN)",
        )
    cmd = [str(binary)]
    if store_dir is not None:
        cmd.extend(["--store-dir", os.fspath(store_dir)])
    cmd.append("--json")
    cmd.extend(args)

    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    raw_out = (res.stdout or "").strip()
    data: Optional[Dict[str, Any]] = None
    if raw_out:
        # Parse last JSON line in case driver plugins emitted diagnostic banners
        for line in reversed(raw_out.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    data = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
    if res.returncode != 0 or (data is not None and data.get("ok") is False):
        err_msg = (
            (data.get("error") if isinstance(data, dict) else None)
            or (res.stderr or "").strip()
            or raw_out
            or f"cowgit exited with code {res.returncode}"
        )
        raise CowGitError(PLYFS_ERR_INTERNAL, f"cowgit {' '.join(args)}: {err_msg}")
    if data is None:
        return {"ok": True, "stdout": raw_out}
    return data


def doctor(*, store_dir: Optional[Union[str, os.PathLike]] = None) -> Dict[str, Any]:
    """Run `cowgit doctor --json` to inspect Git, mount engine, and store readiness."""
    return _run_cowgit_json(["doctor"], store_dir=store_dir)


def workspace_init(
    directory: Union[str, os.PathLike],
    *,
    store_dir: Optional[Union[str, os.PathLike]] = None,
) -> Dict[str, Any]:
    """Initialize a `.cowgit/` managed workspace root."""
    return _run_cowgit_json(["workspace", "init", os.fspath(directory)], store_dir=store_dir)


class CowGitSandbox:
    """Handle to a mounted CowGit Copy-on-Write sandbox."""

    def __init__(
        self,
        info: Dict[str, Any],
        *,
        store_dir: Optional[Union[str, os.PathLike]] = None,
        keep: bool = False,
    ) -> None:
        self.raw: Dict[str, Any] = dict(info)
        self.id: str = str(info.get("id") or info.get("sandbox_id") or "")
        self.name: str = str(info.get("name") or "")
        self.view_path: Path = Path(str(info.get("view_path") or ""))
        self.base_repo: Path = Path(str(info.get("base_repo") or ""))
        self.cow_dir: Path = Path(str(info.get("cow_dir") or ""))
        self.frontend: str = str(info.get("frontend") or "")
        self._store_dir = store_dir
        self._keep = keep
        self._destroyed = False

    @property
    def path(self) -> Path:
        """Mounted sandbox working tree path."""
        return self.view_path

    def run(
        self,
        cmd: Union[str, Sequence[str]],
        *,
        cwd: Optional[Union[str, os.PathLike]] = None,
        env: Optional[Dict[str, str]] = None,
        check: bool = True,
        timeout: Optional[float] = None,
    ) -> subprocess.CompletedProcess:
        """Execute a command inside the mounted sandbox directory."""
        work_dir = Path(cwd) if cwd is not None else self.view_path
        use_shell = isinstance(cmd, str)
        return subprocess.run(
            cmd,
            cwd=str(work_dir),
            env=env,
            shell=use_shell,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=check,
        )

    def snapshot(self, label: Optional[str] = None) -> str:
        """Capture an instant COW snapshot and return its `snapshot_id`."""
        args = ["sandbox", "snapshot", self.id]
        if label:
            args.extend(["--label", label])
        res = _run_cowgit_json(args, store_dir=self._store_dir)
        return str(res.get("snapshot_id") or "")

    def reset(self, snapshot_id: Optional[str] = None) -> Dict[str, Any]:
        """Roll back the sandbox to a snapshot (or clean base if omitted)."""
        args = ["sandbox", "reset", self.id]
        if snapshot_id:
            args.extend(["--snapshot", snapshot_id])
        return _run_cowgit_json(args, store_dir=self._store_dir)

    def diff(self, *, stat: bool = False) -> Dict[str, Any]:
        """Inspect COW modifications inside this sandbox."""
        args = ["sandbox", "diff", self.id]
        if stat:
            args.append("--stat")
        return _run_cowgit_json(args, store_dir=self._store_dir)

    def apply(self, *, dry_run: bool = False) -> Dict[str, Any]:
        """Apply sandbox changes back into the base repository."""
        args = ["sandbox", "apply", self.id]
        if dry_run:
            args.append("--dry-run")
        return _run_cowgit_json(args, store_dir=self._store_dir)

    def promote(self, branch: str) -> Dict[str, Any]:
        """Promote sandbox changes onto a new Git branch."""
        return _run_cowgit_json(
            ["sandbox", "promote", self.id, "--branch", branch],
            store_dir=self._store_dir,
        )

    def destroy(self, *, force: bool = True) -> Dict[str, Any]:
        """Unmount and destroy this sandbox."""
        if self._destroyed:
            return {"ok": True, "already_destroyed": True}
        args = ["sandbox", "destroy", self.id]
        if force:
            args.append("--force")
        res = _run_cowgit_json(args, store_dir=self._store_dir)
        self._destroyed = True
        return res

    def __enter__(self) -> "CowGitSandbox":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if not self._keep and not self._destroyed:
            self.destroy(force=True)


def sandbox_create(
    base: Union[str, os.PathLike] = ".",
    *,
    name: Optional[str] = None,
    no_dirty: bool = False,
    frontend: Optional[str] = None,
    store_dir: Optional[Union[str, os.PathLike]] = None,
    keep: bool = False,
) -> CowGitSandbox:
    """Create and mount an instant CowGit sandbox for `base`."""
    args = ["sandbox", "create", os.fspath(base)]
    if name:
        args.extend(["--name", name])
    if no_dirty:
        args.append("--no-dirty")
    if frontend:
        args.extend(["--frontend", frontend])
    info = _run_cowgit_json(args, store_dir=store_dir)
    return CowGitSandbox(info, store_dir=store_dir, keep=keep)


@contextmanager
def sandbox(
    base: Union[str, os.PathLike] = ".",
    *,
    name: Optional[str] = None,
    no_dirty: bool = False,
    frontend: Optional[str] = None,
    store_dir: Optional[Union[str, os.PathLike]] = None,
    keep: bool = False,
) -> Iterator[CowGitSandbox]:
    """Context manager creating a CowGit sandbox and tearing it down on exit."""
    sb = sandbox_create(
        base,
        name=name,
        no_dirty=no_dirty,
        frontend=frontend,
        store_dir=store_dir,
        keep=keep,
    )
    try:
        yield sb
    finally:
        if not keep:
            sb.destroy(force=True)


def sandbox_list(
    base: Optional[Union[str, os.PathLike]] = None,
    *,
    store_dir: Optional[Union[str, os.PathLike]] = None,
) -> List[Dict[str, Any]]:
    """List active sandboxes in the store."""
    args = ["sandbox", "list"]
    if base is not None:
        args.append(os.fspath(base))
    res = _run_cowgit_json(args, store_dir=store_dir)
    items = res.get("sandboxes", [])
    return list(items) if isinstance(items, list) else []


def worktree_add(
    path: Optional[Union[str, os.PathLike]] = None,
    *,
    branch: Optional[str] = None,
    ref: Optional[str] = None,
    base: Optional[Union[str, os.PathLike]] = None,
    share_ignored: Optional[Sequence[str]] = None,
    store_dir: Optional[Union[str, os.PathLike]] = None,
) -> Dict[str, Any]:
    """Create a CowGit worktree sharing ignored dependency directories."""
    args = ["worktree", "add"]
    if path is not None:
        args.append(os.fspath(path))
    if branch:
        args.extend(["-b", branch])
    if ref:
        args.append(ref)
    if base is not None:
        args.extend(["--base", os.fspath(base)])
    if share_ignored:
        for item in share_ignored:
            args.extend(["--share-ignored", item])
    return _run_cowgit_json(args, store_dir=store_dir)


def worktree_list(
    base: Optional[Union[str, os.PathLike]] = None,
    *,
    store_dir: Optional[Union[str, os.PathLike]] = None,
) -> List[Dict[str, Any]]:
    args = ["worktree", "list"]
    if base is not None:
        args.append(os.fspath(base))
    res = _run_cowgit_json(args, store_dir=store_dir)
    items = res.get("worktrees", [])
    return list(items) if isinstance(items, list) else []


def worktree_remove(
    id_or_path: Union[str, os.PathLike],
    *,
    force: bool = True,
    store_dir: Optional[Union[str, os.PathLike]] = None,
) -> Dict[str, Any]:
    args = ["worktree", "remove", os.fspath(id_or_path)]
    if force:
        args.append("--force")
    return _run_cowgit_json(args, store_dir=store_dir)
