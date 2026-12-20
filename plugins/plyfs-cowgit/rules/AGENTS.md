# PlyFS CowGit Isolation Policy

CowGit provides OS-level Copy-on-Write (COW) overlays (Windows WinFsp / external frontend plugins / Dokany 2 fallback, Linux FUSE3, macOS APFS `clonefile(2)`) plus Git `objects/info/alternates`. Creating a sandbox or worktree takes milliseconds and near-zero extra disk space—even in multi-GB repositories with `node_modules`, `.venv`, or `target`.

## Threshold-Gated Proactivity (When to Use CowGit vs Edit Directly)

Do **not** wrap trivial 1–2 file edits in a sandbox. Proactively engage CowGit when `SessionStart` signals or task scope cross a high-leverage threshold:

| Task / Signal | Action |
| :--- | :--- |
| Read-only lookup or small, safe 1–2 file edit | **Edit directly.** Do NOT spin up a sandbox. |
| One-shot test, migration, codegen, or script dry-run | **`sandbox_exec`** — runs a command in an instant ephemeral (or existing) COW sandbox and returns `exit_code`, bounded stdout/stderr, and COW diff in **1 tool call** (auto-destroys). |
| Speculative multi-file refactor, A/B experiment, unfamiliar build, or `signals: dirty_worktree` | **`sandbox_create`** — inherits uncommitted edits and gitignored deps (`include_dirty: true`) without polluting the user's dirty working tree. Checkpoint with `sandbox_snapshot` / `sandbox_reset`; inspect with `sandbox_diff(include_patch=true)`; settle with `sandbox_apply(destroy_after=true)`, `sandbox_promote(destroy_after=true)`, or `sandbox_destroy`. |
| Parallel independent branch / PR / subagent workspace, especially with `signals: heavy_deps=[...]` | **`worktree_add`** — clean `HEAD` semantics + selective COW sharing of gitignored deps via `.cowgit.toml` or `share_ignored`. Clean up with `worktree_remove`. |
| `plyfs env` (sealed/persistent dependency environments) | **High-threshold / opt-in only.** Only propose or use when the user asks for reproducible/sealed dependency environments or `.cowgit.toml` already defines `[env]` submounts; use `sandbox_reset_env` to reset dirty submounts cleanly. |
| Inspecting disk images, archives, or containers (`.qcow2`, `.vhdx`, `.squashfs`, `.erofs`, `.ext4`, `.wim`, `.dwarfs`, `.iso`, `.zip`, `sftp://`) | **`plyfs_inspect`** / **`plyfs_ls`** / **`plyfs_cat`** — zero-extract, read-only inspection across 28+ formats with no root/admin required (prefer over `7z`/`tar`/`qemu-nbd`). |
| Checking engine health or recovering after context compaction | **`cowgit_doctor`** / **`plyfs_doctor`, and `env_status` (check `plyfs-env` cache & heavy deps)** / **`sandbox_list`** / **`worktree_list`** to inspect active frontends, plugins, and recover handles. |

## Safe Error Recovery Redlines (`recovery_policy`)

Every CowGit MCP error includes `error_code`, `recovery_policy`, `suggested_action`, and `hint`. Obey `recovery_policy` strictly:

- **`auto_retry`** (`ERR_INVALID_ARGUMENT`, `ERR_NOT_FOUND`, `ERR_REPO_NOT_FOUND`): Fix parameters (e.g. pass absolute `base_repo`), call `sandbox_list` / `worktree_list` to recover IDs, or switch to an available frontend from `cowgit_doctor`.
- **`auto_retry_if_self_owned_else_ask_user`** (`ERR_MOUNT_LOCKED`): Check `blocking_processes`. If the PID is your own subshell/tool process, `cd` out or close it and retry; **NEVER** kill user-owned processes (IDE/Explorer/terminals)—report the PIDs and ask the user.
- **`ask_user`** (`ERR_APPLY_CONFLICT`, `ERR_DRIVER_UNAVAILABLE`): **NEVER** silently retry `sandbox_apply` with `force: true` and **NEVER** silently install OS drivers (`WinFsp` / `Dokany` / `fuse3`). Show conflicts or suggest the install command (`irm https://plyfs.github.io/install-full.ps1 | iex` on Windows) and wait for user approval; if engine is `DEGRADED`, gracefully fall back to native Git for routine edits.
- **`abort_and_report`** (`ERR_ENGINE_FAILURE`, `ERR_UNMOUNT_FAILED`): Stop retrying immediately and **NEVER** run `rm -rf` on a mountpoint. Run `cowgit_doctor` (or read-only diagnostics) and report the structured error to the user.

## Mandatory Hygiene

1. **Always pass `base_repo`**: Pass the absolute workspace repository path as `base_repo` on every CowGit MCP tool call so cross-CWD launches work reliably.
2. **Keep normal `git` native**: Run ordinary `git status`, `git diff`, `git commit`, and `git log` directly inside the sandbox or worktree directory.
3. **Never leave mounts dangling**: Prefer `sandbox_exec` (auto-destroys ephemeral sandboxes) or `destroy_after: true` on `sandbox_apply` / `sandbox_promote`.
4. **Load the `cowgit` skill** for full 18-tool parameter recipes, parallel subagent/Best-of-N patterns, `.cowgit.toml` setup, CLI fallbacks, and platform caveats.
