# PlyFS CowGit Isolation Policy

CowGit provides OS-level Copy-on-Write (COW) overlays (Windows Dokany 2 / WinFsp, Linux FUSE3, macOS APFS `clonefile(2)`) plus Git `objects/info/alternates`. Creating a sandbox or worktree takes milliseconds and near-zero extra disk space—even in multi-GB repositories with `node_modules`, `.venv`, or `target`.

## When to Use CowGit vs Edit Directly

| Task | Action |
| :--- | :--- |
| Read-only lookup or small, safe 1–2 file edit | **Edit directly.** Do NOT spin up a sandbox. |
| Risky multi-file refactor, speculative experiment, unfamiliar build/migration, or destructive script | **`sandbox_create`** — inherits uncommitted edits and gitignored deps (`node_modules`, `.venv`, `.env`) with zero pack copy. Checkpoint with `sandbox_snapshot` / `sandbox_reset`; settle with `sandbox_apply`, `sandbox_promote`, or `sandbox_destroy`. |
| Parallel independent branch / PR / subagent workspace needing clean `HEAD` | **`worktree_add`** — clean `HEAD` semantics + selective COW sharing of gitignored deps from `.cowgit.toml` or `share_ignored`. Clean up with `worktree_remove`. |
| Resuming after context compaction or checking leftover mounts | **`sandbox_list`** / **`worktree_list`** to recover active handles. |

## Mandatory Hygiene

1. **Always pass `base_repo`**: Pass the absolute workspace repository path as `base_repo` on every CowGit MCP tool call so cross-CWD launches work reliably.
2. **Keep normal `git` native**: Run ordinary `git status`, `git diff`, `git commit`, and `git log` directly inside the sandbox or worktree directory.
3. **Never leave mounts dangling**: Before ending a task, either `sandbox_apply` + `sandbox_destroy`, `sandbox_promote` + `sandbox_destroy`, or `sandbox_destroy` (and `worktree_remove` when a temporary worktree is done). On Windows, ensure no shell CWD is inside the mountpoint before `sandbox_reset`, `sandbox_destroy`, or `worktree_remove`.
4. **Load the `cowgit` skill** for full 11-tool parameter recipes, `.cowgit.toml` setup, CLI fallbacks, and platform caveats.
