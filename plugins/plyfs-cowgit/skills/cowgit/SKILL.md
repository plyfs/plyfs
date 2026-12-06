---
name: cowgit
description: >-
  Use when isolating risky multi-file refactors, speculative code experiments,
  parallel feature branches, or subagent workspaces in a Git repository using
  Copy-on-Write sandboxes or worktrees, or when recovering, checkpointing,
  applying, promoting, or cleaning up CowGit mounts.
---

# CowGit: Instant Copy-on-Write Git Sandboxes & Worktrees

CowGit (`cowgit` / `git cow`) pairs PlyFS OS-level Copy-on-Write overlays (Windows Dokany 2 / WinFsp, Linux FUSE3, macOS native APFS `clonefile(2)`) with Git `objects/info/alternates` so agents can isolate work in milliseconds with ~0 disk overhead—keeping `node_modules`, `.venv`, `target`, and `.env` immediately runnable without re-installing dependencies.

## Sandbox vs Worktree: Choose the Right Primitive

- **Sandbox (`sandbox_*`)**: Clones the current working tree **including uncommitted edits and gitignored dependencies** (`include_dirty: true` by default). Best for risky refactors, A/B experiments, build/migration trials, and iterative checkpointing (`sandbox_snapshot` / `sandbox_reset`).
- **Worktree (`worktree_*`)**: Standard clean `HEAD` Git worktree with **selective COW sharing** of gitignored dependencies via `.cowgit.toml` (`[worktree] share_ignored = [...]`) or the `share_ignored` parameter. Best for parallel branches, PR preparation, and isolated subagent lanes.

> Always pass `base_repo` (absolute path to the workspace repo) on every MCP call so the server resolves the right store even when launched from `$HOME` or `/`.

---

## MCP Tool Reference (11 Tools)

### Sandbox Lifecycle (8 Tools)

| Tool | Required Args | Key Optional Args | Purpose |
| :--- | :--- | :--- | :--- |
| `sandbox_create` | — | `base_repo`, `name`, `include_dirty` (default `true`), `frontend` (`auto\|fuse3\|dokan\|winfsp\|apfs`) | Create and mount an instant COW sandbox; returns `id` and `mountpoint`. |
| `sandbox_list` | — | `base_repo` | List active and unmounted sandboxes (use after context compaction or resume). |
| `sandbox_snapshot` | `sandbox_id` | `base_repo`, `label` | Take an instant checkpoint of the COW upper layer before a risky step. |
| `sandbox_reset` | `sandbox_id` | `base_repo`, `snapshot_id` | Roll back to a labeled snapshot (or omit `snapshot_id` to reset to initial state). |
| `sandbox_diff` | `sandbox_id` | `base_repo`, `stat_only` | List added, modified, and deleted paths in the COW layer. |
| `sandbox_apply` | `sandbox_id` | `base_repo`, `dry_run` | Apply verified COW file edits back to `base_repo` working tree. |
| `sandbox_promote` | `sandbox_id`, `branch` | `base_repo` | Fetch commits created inside the sandbox into `<branch>` in `base_repo`. |
| `sandbox_destroy` | `sandbox_id` | `base_repo` | Unmount and delete the sandbox and its temporary COW store. |

### Worktree Lifecycle (3 Tools)

| Tool | Required Args | Key Optional Args | Purpose |
| :--- | :--- | :--- | :--- |
| `worktree_add` | — | `base_repo`, `branch`, `create_branch` (default `true` if `branch` set), `start_ref` (`HEAD`), `path`, `share_ignored` (`string[]`), `frontend` | Create a clean-`HEAD` COW worktree sharing specified gitignored deps. |
| `worktree_list` | — | `base_repo` | List registered COW worktrees and mount status. |
| `worktree_remove` | `worktree_id` | `base_repo` | Unmount, prune Git worktree metadata, and remove the worktree directory/store. |

---

## Standard Workflows

### 1. Speculative Refactor with Checkpoints (Sandbox)

```text
1. sandbox_create(base_repo="/abs/path/repo", name="refactor-auth")
   -> returns { id, mountpoint }
2. Edit files and run tests inside <mountpoint> (normal file tools + shell commands).
3. Before a risky sub-step:
   sandbox_snapshot(sandbox_id=id, base_repo=repo, label="tests-green")
4. If the next experiment breaks:
   sandbox_reset(sandbox_id=id, base_repo=repo, snapshot_id="tests-green")
5. Inspect changes:
   sandbox_diff(sandbox_id=id, base_repo=repo)
6. Settle and clean up:
   - Keep working-tree edits: sandbox_apply(sandbox_id=id, base_repo=repo) -> sandbox_destroy(...)
   - Or keep commits on a new branch: git commit inside <mountpoint> -> sandbox_promote(sandbox_id=id, base_repo=repo, branch="feat/auth") -> sandbox_destroy(...)
   - Or abandon experiment: sandbox_destroy(sandbox_id=id, base_repo=repo)
```

### 2. Parallel Feature Branch with Shared Deps (Worktree)

```text
1. worktree_add(
     base_repo="/abs/path/repo",
     branch="feat/billing",
     share_ignored=["node_modules", ".venv", ".env"]
   )
   -> returns { id, mountpoint, branch }
2. Work, test, and commit inside <mountpoint> using standard git commands.
3. When finished:
   worktree_remove(worktree_id=id, base_repo="/abs/path/repo")
```

### 3. CLI Fallback (Subagents / Shells Without MCP)

```bash
# One-shot isolated command with automatic cleanup
cowgit run --on-exit discard -- npm test
cowgit run --on-exit apply -- python -m pytest

# Explicit sandbox lifecycle
cowgit sandbox create --name exp-1
cowgit sandbox snapshot <id> --label before-migration
cowgit sandbox reset <id> --snapshot before-migration
cowgit sandbox diff <id>
cowgit sandbox apply <id>
cowgit sandbox destroy <id>

# Worktree lifecycle
cowgit worktree add ../feat-x -b feat/x --share-ignored node_modules
cowgit worktree list
cowgit worktree remove <id>

# One-click MCP registration (Antigravity, Claude Code, Codex CLI, Cursor)
cowgit mcp install --all        # or --agy / --claude / --codex / --cursor / --dry-run
cowgit mcp uninstall --all
```

---

## Project Config (`.cowgit.toml`)

Add a `.cowgit.toml` at the repository root to share gitignored dependencies automatically across all worktrees and optionally move sandbox/worktree mountpoints outside `.cowgit/`:

```toml
mount_base = "../_cowgit_mounts"

[worktree]
share_ignored = ["node_modules", ".venv", "target", ".env"]
```

---

## Platform Caveats & Recovery

- **Windows (Dokany 2 / WinFsp)**: Never hold an open shell CWD or file handle inside `<mountpoint>` when calling `sandbox_reset`, `sandbox_destroy`, or `worktree_remove`. Switch CWD out (e.g., to `base_repo`) before unmounting.
- **Node/Express static servers & dot-prefixed paths**: Default sandboxes mount under `.cowgit/sandboxes/...`, and Express `send` rejects dotfiles when any ancestor starts with `.`. Set `mount_base = "../_cowgit_mounts"` in `.cowgit.toml` (outside `base_repo` to avoid recursive overlay mounts) so both sandboxes and default worktrees mount under non-dot paths.
- **Linux FUSE3**: External symlinks such as `.venv/bin/python` work out of the box (`--symlink-policy raw`).
- **macOS (`13.0+`)**: Uses native zero-kext APFS `clonefile(2)` with automatic `copyfile(3)` fallback.
- **After context compaction**: Call `sandbox_list(base_repo=...)` or `worktree_list(base_repo=...)` first to recover existing handles before creating duplicates.
