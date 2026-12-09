# PlyFS CowGit Isolation Policy

CowGit provides OS-level Copy-on-Write (COW) overlays (Windows WinFsp / external frontend plugins / Dokany 2 fallback, Linux FUSE3, macOS APFS `clonefile(2)`) plus Git `objects/info/alternates`. Creating a sandbox or worktree takes milliseconds and near-zero extra disk space—even in multi-GB repositories with `node_modules`, `.venv`, or `target`.

## When to Use CowGit vs Edit Directly

| Task | Action |
| :--- | :--- |
| Read-only lookup or small, safe 1–2 file edit | **Edit directly.** Do NOT spin up a sandbox. |
| One-shot test/migration/script dry-run | **`sandbox_exec`** — runs a command in an instant ephemeral (or existing) COW sandbox and returns `exit_code`, bounded stdout/stderr, and COW diff in **1 tool call**. |
| Risky multi-file refactor, speculative A/B experiment, or unfamiliar build | **`sandbox_create`** — inherits uncommitted edits and gitignored deps (`node_modules`, `.venv`, `.env`) with zero pack copy. Checkpoint with `sandbox_snapshot` / `sandbox_reset`; inspect with `sandbox_diff(include_patch=true)`; settle with `sandbox_apply(destroy_after=true)` (conflict-checked), `sandbox_promote(destroy_after=true)`, or `sandbox_destroy`. |
| Parallel independent branch / PR / subagent workspace needing clean `HEAD` | **`worktree_add`** — clean `HEAD` semantics + selective COW sharing of gitignored deps from `.cowgit.toml` or `share_ignored`. Clean up with `worktree_remove`. |
| Checking engine health or recovering after context compaction | **`cowgit_doctor`** / **`sandbox_list`** / **`worktree_list`** to inspect active frontends and recover handles. |

## Mandatory Hygiene

1. **Always pass `base_repo`**: Pass the absolute workspace repository path as `base_repo` on every CowGit MCP tool call so cross-CWD launches work reliably.
2. **Keep normal `git` native**: Run ordinary `git status`, `git diff`, `git commit`, and `git log` directly inside the sandbox or worktree directory.
3. **Never leave mounts dangling**: Prefer `sandbox_exec` (auto-destroys ephemeral sandboxes) or `destroy_after: true` on `sandbox_apply` / `sandbox_promote`. On Windows, if unmount returns `blocking_processes`, close or `cd` out of the mountpoint in the reported PID(s) and retry.
4. **Load the `cowgit` skill** for full 13-tool parameter recipes, parallel subagent/Best-of-N patterns, `.cowgit.toml` setup, CLI fallbacks, and platform caveats.
