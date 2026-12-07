# Wave-2 Design Spec: `plyfs env` / `plyfs dev` & Composite Dependency Layering

> Status: **Phase V1 Implemented & Verified (Composite Submounts + `tools/plyfs-env.py` + `.cowgit.toml [env.*]`)**; Phase V2 (`PlyPack` CAS) Planned
> Related: [`docs/cowgit/DESIGN.md`](../cowgit/DESIGN.md), [`docs/wave2/FSKIT_AND_SEEKABLE_ZSTD.md`](FSKIT_AND_SEEKABLE_ZSTD.md)

---

## 1. Problem Statement

Even when a developer or AI agent runs inside a Copy-on-Write workspace (`cowgit sandbox` / `cowgit worktree`), unmanaged dependency directories (`node_modules`, `.venv`, `~/.m2`, `target`, `vendor`, datasets) remain a major bottleneck—especially on Windows NTFS:

1. **Fragmented Loose-File Tax**: A typical frontend or Python workspace contains 30,000–150,000 tiny files. On first cold read, install, copy, delete, or IDE indexing, NTFS incurs heavy MFT fragmentation, random I/O, and per-file Windows Defender AV scans.
2. **Cross-Project Duplication**: Without centralized governance, identical packages (React, TypeScript, Babel, ESLint, PyTorch, Spring Boot JARs) are duplicated across every repository on the machine.
3. **Why Package-Manager-Specific Tools (`pnpm`, `uv`, or Hypothetical `cownpm`/`cowpip`/`cowmvn`) Only Solve Half the Problem**:
   - **Hardlinks still explode NTFS metadata**: `pnpm` deduplicates file *blocks* via hardlinks, yet still creates 50,000+ NTFS directory/MFT entries per project (still triggering slow deletes, MFT bloat, and Defender scans).
   - **Symlink isolation breaks compatibility**: Strict `.pnpm` symlink layouts break legacy bundlers, IDE resolvers, and Windows native tools, forcing users back to hoisted layouts.
   - **Ecosystem fragmentation**: Building separate `cownpm` / `cowpip` / `cowmvn` wrappers would duplicate package-manager resolution logic and inherit endless ecosystem-specific quirks (lockfiles, workspaces, postinstall hooks, native addons).

---

## 2. Product Positioning & CLI Boundaries

Instead of creating per-language `cow*` wrappers or fracturing into a third top-level brand (`plydev` / `plygit`), keep a crisp two-brand boundary:

| Brand / Entry | Responsibility |
| --- | --- |
| **`plyfs`** (Core VFS Engine) | Universal multi-format image mounting, container unwrapping, remote VFS, and **language-agnostic dependency/environment layering (`plyfs env`, `plyfs dev`)**. |
| **`cowgit`** (Vertical Git & Agent UX) | Copy-on-Write Git sandboxes, worktrees, snapshots, MCP server, and seamless consumption of `plyfs env` layers inside Git workspaces via `.cowgit.toml`. |

- Keep **`cowgit`** as the user-facing Git sandbox name (immediately self-explanatory as *Copy-on-Write Git*, zero migration cost for existing `v0.3.x` releases, Scoop/Homebrew/Winget manifests, and `plugins/plyfs-cowgit`).
- Converge non-Git or multi-repo workspace orchestration under **`plyfs dev`** and global dependency store management under **`plyfs env`**.

---

## 3. Core Architecture

### 3.1 Single-Mountpoint Composite Submounts (`OverlayFs` Submount Table)

Rather than spawning separate WinFsp / Dokany / FUSE3 mountpoints for `/`, `/node_modules`, and `/.venv`, extend `OverlayFs` with an internal **Composite Submount Table** so one workspace exposes a **single OS mountpoint**:

```text
Single Workspace Mountpoint (e.g., M:\ or /mnt/work/my-app)
├── /                -> Git working tree (cowgit lower + per-sandbox COW upper)
├── /node_modules    -> plyfs env layer (immutable store + per-sandbox COW upper)
└── /.venv           -> plyfs env layer (immutable store + per-sandbox COW upper)
```

Properties:
- **100% flat standard directory view**: Tools (`node`, `tsc`, `vite`, `webpack`, `python`, `pytest`, IDEs) see normal files and directories with **zero symlink hacks**.
- **Shared COW upper semantics**: Temporary installs (`npm install <extra-pkg>`), `.pyc` bytecode writes, or native build outputs land cleanly in the sandbox's writable upper layer without mutating the shared read-only env store.
- **Cross-platform parity**: Works identically across Windows (WinFsp / Dokany), Linux (FUSE3), and future macOS (`FSKit`).

### 3.2 Two-Phase Storage Evolution

#### Phase V1 — Lockfile-Keyed Immutable Env Images (`.dwarfs` / `.erofs`)
- Key: `sha256(lockfile_bytes + os + arch + runtime_abi)`
- Storage: `~/.plyfs/store/env/<hash>.dwarfs` (or `.erofs` / `.squashfs`)
- Ingestion model (**Stage-then-Ingest**):
  1. Run the native package manager (`npm ci`, `uv sync`, etc.) once inside a fast native scratch directory.
  2. Pack into a single deduplicated, compressed read-only image (`3x–5x` smaller, 1 NTFS file instead of 50,000).
  3. Delete the scratch directory and mount the image into the workspace submount.
- Pros: Reuses existing PlyFS backends and `OverlayFs` single-lower fast paths immediately; ideal for validation spikes.
- Trade-off: Two environments differing by 1 package do not share blocks across separate image files.

#### Phase V2 — `PlyPack` CAS Store + In-Memory Manifest VFS (Pure MIT)
To eliminate cross-project duplication *and* avoid re-packing 50,000 files on single-package updates:
- **Global Content-Addressed Pack Store (`~/.plyfs/cas/`)**:
  - Stores deduplicated file/chunk blobs compressed with Zstd inside append-only large packfiles (similar to Git `.pack` / DwarFS blocks).
  - Host NTFS sees only a handful of large packfiles across the entire machine—eliminating MFT fragmentation and per-file Defender scan storms.
- **Lightweight Environment Manifest (`~/.plyfs/envs/<hash>.plyenv`)**:
  - Compact binary directory tree + metadata + content-hash pointers (typically a few hundred KiB per environment), loaded directly into memory for `O(1)` `lookup()` / `readdir()`.
- **Benefits**:
  - **100% cross-project & cross-language deduplication** (identical files/chunks across 10 JS/Python/Java projects stored once).
  - **Millisecond incremental updates**: Adding 1 package appends only new blobs to the pack store and writes a tiny new manifest.
  - **Instant branch switching**: Switching to a Git branch with a different lockfile swaps the active submount manifest in `<10 ms`.

### 3.3 Declarative Workspace Configuration (`.cowgit.toml` / `plyfs.toml`)

```toml
[env.node_modules]
mount = "node_modules"
lockfile = "package-lock.json"
install = "npm ci"
store = "dwarfs"        # v1: "dwarfs" | "erofs"; v2: "cas"

[env.venv]
mount = ".venv"
lockfile = "uv.lock"
install = "uv sync --frozen"
relocate_python_venv = true
```

Planned CLI surface:
- `plyfs env capture <dir> --key <lockfile>` / `plyfs env ingest` — pack/dedup a dependency tree into `~/.plyfs/store`.
- `plyfs env list` / `plyfs env stats` — inspect environments, total deduplicated savings, and reference counts.
- `plyfs env gc` — garbage-collect unreferenced env images / CAS packs.
- `plyfs dev up` / `plyfs dev down` — mount/unmount a non-Git workspace with all declared env submounts.
- `cowgit sandbox create` / `cowgit worktree add` — automatically bind declared `[env.*]` layers via composite submounts.

---

## 4. Empirical Feasibility Spike Results (Verified on Windows 11, `v0.3.3`)

Real-world workload: `node v22.16.0`, `typescript@7.0.2` (Go native `tsc.exe` 24.5 MB), `vite@8.4.1` (Rust N-API `rolldown-binding.node` 24.4 MB + `lightningcss.node` 9.5 MB), `esbuild@0.28.2` (`esbuild.exe` 11.7 MB) — **824 files / 77.63 MiB** on NTFS.

| Mode | Footprint | Mount / Unmount | `tsc` Cold / Warm | `vite build` Cold / Warm | `SEC_IMAGE` Native PE/N-API |
| --- | --- | --- | --- | --- | --- |
| **Native NTFS** | 77.63 MiB (824 files) | — | 1294 ms / 241 ms | 509 ms / 457 ms | PASS |
| **`dwarfs` + WinFsp** | **24.52 MiB** (1 file, **3.17x**) | **52 ms / 15 ms** | **358 ms** / 250 ms | 570 ms / 463 ms | **PASS** (14 ms `esbuild` core) |
| **`dwarfs` + Dokany 2** | **24.52 MiB** (1 file, **3.17x**) | 53 ms / 1692 ms | 439 ms / 301 ms | 690 ms / 565 ms | **PASS** |
| **`erofs-lz4` + WinFsp** | 44.74 MiB (1 file, 1.74x) | 50 ms / 14 ms | 541 ms / 330 ms | 667 ms / 427 ms | **PASS** |

Key engineering findings from Spike + Live Composite E2E:
1. **`SEC_IMAGE` & Native Addons Passed Across All Frontends**: Go PEs (`tsc.exe`, `esbuild.exe`) and Rust N-API DLLs (`rolldown`, `lightningcss`) executed cleanly from `.dwarfs` and `.erofs` with zero Defender blocks; cold `tsc` on `dwarfs + WinFsp` beat Native NTFS by **3.6x**.
2. **Directory Mount Compatibility Note (Dokany 2 vs WinFsp)**:
   - On **Dokany 2** directory mounts (`\??\Volume{...}\`), full composite `node_modules` E2E (`tsc`, Vite 8 / Rust `rolldown`, `esbuild`, COW writes inside `node_modules/.vite`, and `git diff`) passed **100%**.
   - On **WinFsp** directory mounts (`\Device\Volume{...}\`), `tsc`, `esbuild`, COW writes, and `git diff` passed, while Rust `std::fs::canonicalize` inside `rolldown` failed when the repo root itself was a WinFsp directory mount (no DOS volume name for `GetFinalPathNameByHandleW`; WinFsp drive-letter mounts or mounting only `node_modules` avoid this). This validates keeping **Dokany 2** as the default Windows CowGit directory-mount frontend.
3. **Remaining Spike (#3)**: Python `.venv` path-relocation COW overlay remains planned ahead of Phase V2 (`PlyPack` CAS).

---

## 5. Tiered `cowgit` Real-World Validation & Dogfooding Roadmap

Before building Wave-2 `plyfs env`, validate the newly released **`v0.3.2`** across four progressive user tiers—culminating in daily **Geek-Mode Dogfooding** where `plyfs` itself is developed inside a stable `v0.3.2` `cowgit` setup:

| Tier | Persona | Focus & Pass Criteria |
| --- | --- | --- |
| **L0** | **AI Agent / MCP & Plugin** | Install `plugins/plyfs-cowgit`, connect `cowgit mcp` (11 tools) from external CWD (`$HOME`), verify `sandbox_create` → edit → `sandbox_snapshot` → `sandbox_reset` → `sandbox_diff` → `sandbox_promote` → `worktree_add`/`worktree_remove` → recovery via `sandbox_list`. |
| **L1** | **Regular User (Zero-Config)** | Install `v0.3.2` via official channel (`scoop` / `install-full.ps1` / setup `.exe`), run `plyfs doctor` & `cowgit doctor`, run `cowgit run -- <cmd>` & `cowgit sandbox` on an existing native Git repo; verify zero `.gitignore` or base-tree pollution and clean `destroy`. |
| **L2** | **Enthusiast User** | Configure `.cowgit.toml` (`share_ignored`), run 2–3 concurrent `cowgit worktree` / `sandbox` mounts comparing WinFsp vs Dokany 2, test opt-in `cowgit shim enable` (`git clone` / `git worktree add` interception) and clean `cowgit shim disable` rollback. |
| **L3** | **Geek Mode (Daily Dogfooding)** | Install stable `v0.3.2` into an isolated system PATH (separate from repo `build/` to prevent Windows DLL/EXE locking during self-rebuilds). Use `cowgit workspace` + `cowgit sandbox` daily for `plyfs` C++/CMake/Ninja/CTest development and real IDE/LSP workflows, logging real friction points to drive `v0.3.3` / Wave-2 priorities. |

### Dogfooding Safety Rules (L3 Self-Hosting)
- **Strict binary isolation**: Always run the active workspace mount daemon from the installed **previous stable release (`v0.3.3`)**, never from the in-tree `build/` directory being compiled.
- **Canonical repo safety**: Keep the canonical base repository on native NTFS (Non-invasive Geek Mode: use `cowgit sandbox` / `cowgit worktree` over native NTFS base) and run periodic `git fsck --full` after `sandbox apply` / `promote` during the first week of daily dogfooding.
- **Build output separation**: Keep heavy transient build directories (`build/`) out of Git tracking and monitor upper-layer write amplification vs native scratch builds.

---

## 6. Windows Driver Independence, Crash Recovery & Frontend Performance

### 6.1 Single-Driver Self-Sufficiency Principle
PlyFS MUST NOT create a de-facto dual-driver dependency on Windows. A user who installs only **Dokany 2** OR only **WinFsp** must have a complete, fast, self-sufficient experience:
- **Dokany 2 Optimization Path (Implemented & Verified)**:
  - Enabled `DOKAN_OPTION_ALLOW_IPC_BATCHING` (`PLYFS_DOKANY_IPC_BATCHING`, default ON) to reduce kernel↔userspace IRP round-trips under bursty `stat`/`read` workloads.
  - Enabled `OverlayMetaCache` directory prefill on untouched RW lower directories (`!upper_->exists(rel)`) and skipped `open_ex` on stat-only Lower opens (`!want_data_read`)—cutting `git status` from `1.997s` to `0.147s` (**13.6x**), `cmake -G Ninja` from `14.70s` to `5.34s` (**2.75x**, beating WinFsp `6.40s`), `cmake --build -j 8` from `17.66s` to `11.87s` (beating WinFsp `12.72s`), and `ctest` from `2.15s` to `0.75s` (**2.87x**), with verified COW write coherence.
  - Implemented `GetFileSecurity` via static zero-allocation `CachedAllowAllSd`, avoiding per-call Dokan SDDL synthesis.
- **WinFsp Optimization & Compatibility Path**:
  - Preserve exact on-disk casing in `CbGetDirInfoByName` (`FindFirstFileExW`) and enable RW untouched lower directory prefill in `CbReadDirectory`.
  - Provide optional drive-letter mounting (`--drive auto` / `M:`) for WinFsp-only users whose toolchains (e.g., Rust `std::fs::canonicalize` in Vite 8 `rolldown`) require a DOS volume name via `GetFinalPathNameByHandleW(VOLUME_NAME_DOS)`.

### 6.2 Crash / Upgrade Failure Modes & Mountpoint Transition Safety
- **Data Durability**: All saved edits reside in native NTFS `.cowgit/<id>/cow/` and `.git/`. If a mount daemon crashes or is terminated during an installer upgrade (`/CLOSEAPPLICATIONS`), open OS handles receive `ERROR_NO_SUCH_DEVICE` / `STATUS_VOLUME_DISMOUNTED`, preventing silent corruption of the underlying store.
- **Mountpoint Lifecycle Across Driver Switches (Dokany ↔ WinFsp)**:
  - Graceful unmount writes `_COWGIT_NOT_MOUNTED.txt` inside the empty mountpoint directory so users and scripts do not accidentally write into an unmounted host folder.
  - Before any mount, `prepare_mountpoint_for_mount()` + `cleanup_dangling_mountpoint()` automatically clear dead Dokany volume junctions and sentinel-only directories, then either **remove** the empty directory (for WinFsp `FILE_CREATE` semantics) or **keep/create** it (for Dokany semantics). Non-empty directories containing real user files are strictly rejected to prevent hiding unmounted writes.
- **Known Recovery Edge Cases (Planned Hardening)**:
  - **Ghost CWD Lock on WinFsp Recovery**: If an idle shell or Explorer window holds `cwd` inside the empty mountpoint directory, WinFsp's `RemoveDirectoryW` fails with `ERROR_SHARING_VIOLATION (32)`. Planned mitigation: use Windows Restart Manager (`rstrtmgr.dll`) to report the exact blocking PID/process name.
  - **Post-Upgrade Re-mount (`cowgit recover`)**: Planned one-command recovery to clear stale junctions and re-mount previously active entries after an installer upgrade or crash.

