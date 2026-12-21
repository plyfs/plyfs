# RFC: Orthogonal Architecture for `plyfs env`, Sandbox, and `cowgit`

- **Status**: Draft (Design Consensus)
- **Date**: 2026-12-21
- **Scope**: `plyfs` Runtime, `plyfs env` (Images & Sandboxes), `cowgit` (Git-Compatible CoW Workspace), and Configuration Layering

---

## 1. Background & Problem Statement

Real-world Linux/Windows dogfooding exposed two structural tensions in the current design:

1. **Overloaded `.cowgit.toml`**: A single repository-root file currently mixes five unrelated concerns—four of which do not belong in a Git-tracked team file:
   - `mount_base` (machine/user preference)
   - `upper_mode` (`posix`/`ntfs`/`apfs`/`slab` — OS/hardware preference)
   - `[env.*]` absolute host paths (breaks across machines and OSes)
   - `git` shim opt-in trigger (forces polluting `git status` in open-source or shared repos)
   - `share_ignored` (`node_modules`, `.venv`, `target`)
2. **Semantic Confusion Between Git Worktrees and Runtime Environments**:
   - Borrowing `base_repo/node_modules` or `base_repo/.venv` via `share_ignored` violates pure `git worktree` semantics: a worktree checked out on an older or divergent branch can have completely different dependencies, and running `npm install`/`uv sync` in `base_repo` mutates the live lower layer underneath active worktrees.
   - Conversely, CoW sandboxes (`cowgit sandbox` / `cowgit run`) are artificially restricted to Git repositories, even though "mount an isolated CoW copy of any directory, run commands, inspect `diff`, then `apply` or `discard`" is a general environment capability—not a Git-only feature.
3. **Pure CoW Alone Is Insufficient for Dev Sandboxes**:
   - Without lightweight ecosystem awareness, pure CoW hits four practical pain points:
     1. **Build-artifact write amplification & diff noise** (`target/`, `build/`, `.next/`, `__pycache__/` flooding `SlabUpper` WAL and polluting `diff`).
     2. **Hardcoded absolute paths** (Python `.venv` shebangs, `CMakeCache.txt` breaking when relocated to a sandbox path).
     3. **Out-of-tree state & locks** (`~/.cargo` locks, global caches, local dev-server port collisions).
     4. **Lockfile-to-environment mapping** (`package-lock.json` → `node_modules`, `uv.lock` → `.venv`).

---

## 2. Core Architectural Principle: Orthogonal Separation

Unify all CoW workspaces under **one runtime primitive**, and split user-facing responsibilities cleanly along two orthogonal axes:

```text
PlyFS Layer Stack = [Read-Only Lower Stack] + [Writable CoW Upper] + [Submounts (Immutable Env / Scratch)] + [Lifecycle Runtime]
```

### 2.1 Layer 1 — Pure Generic CoW Core (Zero Language Assumptions)

The VFS & lifecycle kernel remains 100% language-agnostic and works on any directory or image:

- **Overlay Stack**: Read-only lower (host directory, Git tree backend, or read-only filesystem image) + writable CoW upper (`posix` / `ntfs` / `apfs` / `slab`).
- **Two Submount Primitives**:
  - **Immutable Env Submount**: Mounts a content-addressed, read-only dependency image (`erofs` / `squashfs`) at a subpath (e.g., `node_modules`, `.venv`) with an independently resettable upper delta.
  - **Scratch / Ephemeral Submount (New Primitive)**: Maps high-churn build directories (e.g., `target/`, `build/`, `.pytest_cache/`) directly to a host scratch directory—**bypassing `SlabUpper` WAL/CRC32 (zero write amplification) and automatically excluded from `diff`, `apply`, and `snapshot`**.
- **Generic Operations**: `mount`, `unmount`, `snapshot`, `reset`, `diff`, `apply`, `salvage`.
- **Unified Lifecycle Runtime**: PID identity verification (`start_ticks` / `GetProcessTimes` + process image check), `EBUSY` lock-holder diagnostics without killing healthy daemons, stale `ENOTCONN` self-healing, `desired_state` reboot auto-recovery (`systemd --user` / Scheduled Task), and automatic 7-day soft-trash GC.

### 2.2 Layer 2 — `plyfs env` (Static Images + Dynamic Sandboxes + Pluggable Profiles)

`plyfs env` owns **reproducible environments and isolated execution spaces**, with two symmetric halves:

1. **Static Side — Immutable Env Images**:
   - Built as read-only images (`erofs` / `squashfs`) and indexed by **lockfile content hash** (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `Cargo.lock`, etc.).
   - Same lockfile hash across two worktrees → instant zero-copy shared mount with a **guaranteed immutable lower layer**.
   - Different lockfile hash → never silently mounts mismatched dependencies from another directory.
2. **Dynamic Side — General CoW Sandboxes**:
   - Works on **any directory** (Git repo, multi-repo workspace, config dir, data dir).
   - Supports ephemeral execution (`--on-exit discard|apply`), snapshots, reset, and diff review.
3. **Pluggable Declarative Ecosystem Profiles (Data-Driven, Outside Kernel)**:
   - Lightweight declarative profiles (built-in for Rust, Node/TS, Python, CMake, Go, Java; extensible by users) translate ecosystem conventions into Layer 1 primitives:
     - **Detect**: Marker files (`Cargo.toml`, `package.json`, `pyproject.toml`, `CMakeLists.txt`).
     - **Env Binding**: Lockfile → immutable env mountpoint (`uv.lock` → `.venv`, `package-lock.json` → `node_modules`).
     - **Scratch Paths**: High-churn build dirs routed to Scratch Submounts (`target/`, `build/`, `.next/`, `__pycache__/`).
     - **Runtime Env Injection**: `CARGO_TARGET_DIR`, `VIRTUAL_ENV`, `PATH` prefixing, `PYTHONDONTWRITEBYTECODE=1`, etc.
   - Always transparent and opt-outable (`--no-profile` falls back to 100% raw CoW; `plyfs env inspect` shows all active submounts, scratch paths, and injected env vars).

### 2.3 Layer 3 — `cowgit` (Git-Compatible + CoW-Upgraded Member of `env`)

`cowgit` is a specialized **Git-backed member of the `env` family** that keeps Git semantics 100% pure:

- **Git-Compatible**: `cowgit worktree add/list/remove` and the `git` shim strictly preserve native Git semantics—a new worktree is a clean checkout of the target commit and **never silently borrows `base_repo`'s untracked/ignored dependencies**.
- **CoW-Upgraded**: Millisecond zero-copy worktrees, `.git/worktrees/<name>/locked` prune protection, snapshots/rollback, 7-day soft-trash + offline salvage, reboot auto-recovery, and optional orthogonal composition with `plyfs env` (e.g., `cowgit worktree add --env auto` to attach lockfile-matched immutable env images).
- **Backward-Compatible Thin Shell**: Existing `cowgit sandbox *`, `cowgit run`, `cowgit env *`, and all 19 MCP tool names remain supported by delegating to the unified `env`/runtime engine (retaining Git-specific actions such as `cowgit sandbox promote`).

---

## 3. Configuration Redesign (Decentralizing `.cowgit.toml`)

Replace `.cowgit.toml` as a mandatory repo-root dependency with a clean, non-polluting precedence chain:

```text
CLI / MCP flags
  > Environment variables
  > .git/cowgit.toml                  (per-repo machine-local overrides; NEVER tracked by Git)
  > ~/.config/plyfs/config.toml       (global user/machine preferences & shim directory allowlist)
  > .cowgit.toml / .cursor/worktrees.json (optional, read-only backward compatibility)
  > Built-in defaults & Ecosystem Profiles
```

- **Zero-pollution opt-in**: `cowgit enable` writes `enabled = true` into `.git/cowgit.toml` (inside `.git/`, never dirties `git status`), replacing `.cowgit.toml` as the `git` shim trigger.
- **Machine-local settings moved out of Git**: `mount_base`, `upper_mode`, `frontend`, and host-local `[env.*]` paths live in `~/.config/plyfs/config.toml` or `.git/cowgit.toml`.

---

## 4. Phased Migration Plan (Zero Breaking Changes)

1. **Phase 1 — Config & MCP Completeness**:
   - Support `~/.config/plyfs/config.toml` + `.git/cowgit.toml` + `cowgit enable`.
   - Add MCP `worktree_mount` and `recover` tools to close the AI self-recovery loop.
   - Add automatic >7-day `.cowgit/trash/` GC inside `cowgit service run` and `linger` check in `cowgit service install`.
2. **Phase 2 — Scratch Submount Primitive & Ecosystem Profiles**:
   - Implement Scratch / Ephemeral Submount in `plyfs-fuse-overlay` / WinFsp `OverlayFs` (bypassing `SlabUpper` WAL and excluding from `diff`/`apply`).
   - Add declarative Ecosystem Profiles (Rust, Node, Python, CMake) with `--no-profile` and `inspect`.
3. **Phase 3 — Lockfile-Keyed `plyfs env` & Unified Sandbox**:
   - Add lockfile-hash indexing and `--env auto` matching in `plyfs env`.
   - Lift general non-Git directory sandbox into `plyfs env` while keeping `cowgit sandbox *` / `cowgit run` as transparent backward-compatible aliases.
