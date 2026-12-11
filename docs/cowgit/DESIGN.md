# CowGit Architecture & Design Specification (`v0.3.0`)

> **CowGit** — Instant Copy-on-Write Git Workspaces, Dependency-Inheriting Worktrees & AI Agent Sandboxes, powered by **PlyFS** (Pure MIT).

---

## 1. Design Goals & Principles

1. **Zero-Touch Original Repository**: Existing Git repositories are never modified or hollowed out by default. Primary workflows (`cowgit run`, `cowgit sandbox`, `cowgit worktree`, `cowgit clone`, `cowgit mcp`) operate safely without risking user data.
2. **Respect Standard Git Conventions**:
   - `cowgit worktree` strictly preserves standard `git worktree` semantics (clean target branch tree, never leaking uncommitted dirty edits unless explicitly requested) while optionally layering `.gitignore`'d environment directories (`node_modules/`, `target/`, `.venv/`, `build/`, `.env`) via Copy-on-Write so `git status` remains 100% clean.
   - `cowgit sandbox` / `cowgit run` provides a 1:1 instant isolated COW replica (including uncommitted edits and dependencies) with full native `git add / commit / branch / checkout / reset` support and 1ms snapshot/rollback.
3. **No `.git/objects/pack` Write Amplification**: Worktree files and `.git` object storage are cleanly separated — every sandbox/worktree shares the base repository's GB-scale `objects/pack` and LFS cache read-only via Git's native `objects/info/alternates` and `lfs.storage`, with `gc.auto=0`.
4. **Honest Platform Engine Boundaries**:
   - **Windows (`cowgit` writable workspaces)**: **Dokany 2** (primary) and **WinFsp** (secondary) true out-of-tree overlay (`lower + cow/`). Windows ProjFS is intentionally *not* used for writable `cowgit` workspaces due to OS-level in-place hydration; ProjFS remains an explicit driverless / pure-MIT fallback for `plyfs` read-only mounts and SSHFS.
   - **Linux**: **FUSE3** (`plyfs-fuse-overlay`) true out-of-tree overlay.
   - **macOS**: Native **APFS `clonefile(2)`** (zero kernel extension, zero SIP changes, Universal `arm64 + x86_64`).
5. **Single Clean Storage Format**: Brand-new `.cowgit/` directory layout only, shared identically across Windows, Linux, and macOS.

---

## 2. On-Disk Layout Specification

### 2.1 `.cowgit/` Store Discovery Rule (Same-Volume, Upward Search)
Starting from the **parent directory** of the target repository/workspace, search upward **on the same volume/filesystem** for an existing `.cowgit/` directory (stopping before the user home root or volume root to avoid polluting `C:\` or `/`):
- **Found** (e.g., an explicit managed development workspace created by `cowgit workspace init /path/to/dev`): automatically enroll into that `.cowgit/` store and share its `cache/`.
- **Not found**: create `.cowgit/` in the immediate parent directory (never inside an existing native repository's working tree or `.git/` directory, avoiding `.gitignore` changes and `/.git/` path-exclusion bugs in tools like `ripgrep`, ESLint, and IDEs).
- Overridable via `--store-dir <path>` or `COWGIT_STORE_DIR`.

### 2.2 Internal `.cowgit/` Tree
```text
<root>/.cowgit/
  ├── README.txt                    # Plain-text safety guide & recovery commands
  ├── config.json                   # Workspace defaults (workspace flag, frontend, share_ignored)
  ├── registry.json                 # Fast index of all repos, worktrees, and sandboxes (`cowgit list`)
  ├── cache/                        # Cross-repo shared object cache (FGOC)
  │
  ├── repos/<name>-<id>/            # Managed repos (`cowgit clone` / `import` / `convert --in-place`)
  │     ├── .git/                   # Real Git metadata
  │     ├── cow/                    # Sole writable upper layer (direct Dokany/WinFsp/FUSE3 upper, incl. .wh)
  │     ├── snapshots/              # Point-in-time snapshots
  │     └── meta/                   # state.json (relative + absolute paths), mounted.json, ready, control.sock
  │
  ├── worktrees/<repo>__<wt>-<id>/  # COW Worktrees (`cowgit worktree add`)
  │     ├── cow/                    # Exclusive writable upper layer
  │     ├── snapshots/
  │     ├── meta/                   # state.json (base_repo, branch, mount_point, share_ignored)
  │     └── [view/]                 # Default mountpoint when user omits explicit path
  │
  └── sandboxes/<repo>__<sb>-<id>/  # Isolated Agent/Experiment Sandboxes (`cowgit sandbox` / `run` / `mcp`)
        ├── view/                   # Live workspace (Win/Linux mountpoint; macOS APFS clonefile tree)
        ├── .git/                   # Independent lightweight .git (alternates -> base objects, gc.auto=0)
        ├── cow/                    # Sole writable diff layer (source/test changes only; zero pack bloat)
        ├── snapshots/              # Instant snapshots for 1ms `reset` / rollback
        └── meta/                   # state.json, mounted.json, ready, control.sock
```

### 2.3 Safety & Zero-Panic Guarantees
- **Unmounted Sentinel File (`_COWGIT_NOT_MOUNTED.txt`)**:
  - When a managed mountpoint is cleanly unmounted, `cowgit` writes a read-only `_COWGIT_NOT_MOUNTED.txt` inside the mountpoint containing exact relative & absolute paths to `.git` and `cow/`, plus copy-pasteable `cowgit mount` and `cowgit restore` commands.
  - Respecting Windows NTFS Reparse Point rules (Dokany requires an empty directory; WinFsp requires a non-existent path), `cowgit mount` verifies the mountpoint contains *only* this sentinel file before removing it and mounting.
  - On unexpected crashes on Windows, `plyfs-service` monitors workers to clean up stale Reparse Points and remount/restore the sentinel; `cowgit mount` also auto-repairs dangling mountpoint junctions.
- **Explicit Escape Hatches**:
  - `cowgit clone` and `cowgit import` print `cowgit restore <path>` on initial creation.
  - `cowgit convert --in-place <repo>` is opt-in only, requires its configured store to be outside the repository tree, performs fail-fast CWD & Windows open-handle preflight checks before touching any file, and requires interactive `y` confirmation (or `--yes`). It preserves ordinary modified/added states, including staged `A` plus a different unstaged worktree value, and `!!`/`??` ignored or untracked paths; deletion, rename/copy, conflict, and type-change statuses are rejected before movement. State, index, and worktree recovery are transactional; a failed move/save/rollback retains `<store>/repos/<id>/` and its recovery registry entry instead of deleting the only secured copy, and successful conversion prints `cowgit restore <repo>`.

---

## 3. Dual-Base & `.git` Isolation Model

| Base Type | Working Tree Lower | Object Store (`alternates`) |
| :--- | :--- | :--- |
| **Native Git Repo (`my-app/`)** | **Sandbox**: Read-only `DirLower(my-app)` excluding top-level `.git/` (inherits dirty edits + ignored deps).<br>**Worktree**: `GitBackend(target_ref)` + selective COW lower layers for configured `.gitignore` paths (`node_modules`, `target`, `.venv`, `.env`). | `<base>/.git/objects` |
| **Managed `.cowgit` Repo** | **Sandbox**: `GitBackend(HEAD)` + `<repo_store>/cow` (+ selective ignored paths).<br>**Worktree**: `GitBackend(target_ref)` + selective ignored paths. | `<repo_store>/.git/objects` + `.cowgit/cache` |

- **Worktree `.git` channel**: Uses standard Git worktree text gitfile (`gitdir: <base>/.git/worktrees/<name>`), requiring zero NTFS junctions and working identically on Windows, Linux, and macOS.
- **Shared ignored config**: Reads `.cowgit.toml` in repository root and automatically falls back to reading `.cursor/worktrees.json` copy/share entries when present.

---

## 4. Unified CLI & MCP Contract

All commands support `--json` output and standard exit codes (`0` = OK, `1` = runtime error, `2` = usage/argument error). Installed binaries: **`cowgit`** and **`git-cow`** (enabling native `git cow <subcmd>`).

### 4.1 CLI Subcommands
- **Instant Flow**:
  - `cowgit run [--name <name>] [--keep] [--no-dirty] [--] <cmd...>`
    Launches `<cmd...>` inside an instant COW sandbox of the current repo; on exit offers interactive `[d]iff / [a]pply / [b]ranch / [x]discard` (non-interactive defaults to `--keep` or explicit `--on-exit apply|discard|keep`).
- **Sandbox Lifecycle**:
  - `cowgit sandbox create [base] [--name <name>] [--no-dirty] [--frontend auto|dokan|winfsp|fuse3|apfs]`
  - `cowgit sandbox list [base]`
  - `cowgit sandbox snapshot <id> [--label <text>]`
  - `cowgit sandbox reset <id> [--snapshot <snap_id>]`
  - `cowgit sandbox diff <id> [--stat]`
  - `cowgit sandbox apply <id> [--dry-run]`
  - `cowgit sandbox promote <id> --branch <name>` (uses native `git fetch` to pull sandbox commits cleanly into base repo)
  - `cowgit sandbox destroy <id> [--force]`
- **Worktrees**:
  - `cowgit worktree add [path] [-b <branch>] [ref] [--share-ignored <paths...>] [--with-dirty]`
  - `cowgit worktree list [base]`
  - `cowgit worktree remove <path|id> [--force]`
  - `cowgit worktree mount / unmount <path|id>`
- **Managed Repos & Workspace**:
  - `cowgit workspace init [dir]`
  - `cowgit clone <url> [dir]`
  - `cowgit import <src-repo> [dest]`
  - `cowgit convert --in-place <repo> [--yes]`
  - `cowgit mount / unmount / status / restore <path>`
  - `cowgit list` / `cowgit prune [--dry-run]`
- **Optional Reversible Git Shim**:
  - `cowgit shim enable / disable / status` (100% pass-through `exec` to real `git` for all normal repos; never overwrites system `git`).
- **AI Agent MCP Server**:
  - `cowgit mcp` (stdio JSON-RPC 2.0 server exposing 11 atomic sandbox & worktree tools with cross-CWD `base_repo` resolution: `sandbox_create`, `sandbox_list`, `sandbox_snapshot`, `sandbox_reset`, `sandbox_diff`, `sandbox_apply`, `sandbox_promote`, `sandbox_destroy`, `worktree_add`, `worktree_list`, `worktree_remove`).
  - `cowgit mcp install [--claude|--cursor|--codex]`.

---

## 5. Module Layout (`src/cowgit/`)

```text
src/cowgit/
  ├── cowgit_store.{h,cpp}        # .cowgit/ upward discovery, config/registry/state JSON, sentinel files
  ├── cowgit_config.{h,cpp}       # .cowgit.toml & .cursor/worktrees.json parser
  ├── cowgit_base.{h,cpp}         # Dual-base detection (Native Git vs .cowgit managed repo)
  ├── cowgit_git.{h,cpp}          # Portable git CLI helpers, lightweight .git + alternates/gc.auto=0, worktree, promote
  ├── cowgit_diff.{h,cpp}         # cow/-backed diff, apply, snapshot, rollback
  ├── cowgit_engine.h             # Thin platform engine abstraction
  ├── cowgit_engine_linux.cpp     # Linux FUSE3 (`plyfs-fuse-overlay` with --exclude-top & extra lowers)
  ├── cowgit_engine_win.cpp       # Windows Dokany 2 + WinFsp (`OverlayFs` + CWD/RmGetList preflight)
  ├── cowgit_engine_macos.cpp     # macOS APFS `clonefile(2)` zero-copy tree & snapshots
  ├── cowgit_shim.{h,cpp}         # Reversible PATH shim
  ├── cowgit_mcp.{h,cpp}          # Pure-MIT stdio JSON-RPC 2.0 MCP server
  └── cowgit_main.cpp             # Unified `cowgit` / `git-cow` entrypoint
```

---

## 6. Phased Delivery Plan

1. **Phase 1 — Cross-Platform Core + Linux FUSE3**: Build `src/cowgit/` core, add `--exclude-top` & selective multi-lower support to `plyfs-fuse-overlay`, wire CMake `cowgit` + `git-cow`, verify full sandbox/worktree/run lifecycle on WSL2 `/dev/fuse`.
2. **Phase 2 — Windows Dokany 2 + WinFsp**: Add filtered/selective lower support to `OverlayFs`/`NtfsBackend`, implement `cowgit_engine_win.cpp` (Dokany primary, WinFsp secondary, sentinel handling, CWD/handle preflight), export `cowgit.exe` + `git-cow.exe`, verify both drivers locally on Windows.
3. **Phase 3 — macOS APFS `clonefile(2)` Universal**: Implement `cowgit_engine_macos.cpp`, build Universal `arm64 + x86_64` (`minos 13.0`) + static `libzstd.a`, verify end-to-end on GitHub `macos-latest` CI.
4. **Phase 4 — `cowgit mcp` + `cowgit shim` + `cowgit workspace` + SLSA Attestations**: Complete MCP server & tests, reversible shim, workspace management, and wire `cowgit` into all 7 release CI jobs + `.deb`/`.rpm`/`.apk`/`.tar.gz`/`.zip`/`setup.exe`.
5. **Phase 5 — `v0.3.0` Release & Ecosystem Launch**: Tag/publish `v0.3.0`, launch `plyfs/homebrew-tap` & `winget-pkgs` PR & `plyfs.github.io/cowgit/`, record demos, and launch community announcements.
