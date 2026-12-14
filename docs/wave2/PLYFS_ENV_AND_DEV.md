# Wave 2: Sharing dependency trees across workspaces

A package manager still decides what to install and where. PlyFS can take the resulting
tree, store identical file contents once and present each project with its original
directory layout. A write in one workspace goes to that workspace's upper layer.

**Available in this checkout:** single-image `capture` and experimental indexed
`seal` via [`tools/plyfs-env.py`](../../tools/plyfs-env.py). The indexed reader targets
Windows CowGit submounts. The examples below use the source tree, not an installed
0.3.x release.

See the [workspace performance roadmap](WORKSPACE_PERFORMANCE.md) for the current
CowGit and Env backlog, including change tracking, view reset and installer opt-in.

## 1. Make and update a snapshot

Use a finished, idle dependency directory. The example assumes npm has already
populated `C:\scratch\app\node_modules`. Run from the PlyFS checkout with Python
3.9+ (including SQLite) and `mkdwarfs` on PATH.

```powershell
$env:PLYFS_ENV_STORE = 'C:\scratch\env-store'
python tools/plyfs-env.py seal C:\scratch\app\node_modules --json
python tools/plyfs-env.py snapshots
```

After changing a dependency with npm, run the same `seal` command again. Check
`new_objects` and `added_image_bytes`: a rename, deletion or identical second
capture adds no image data. Each seal still scans and hashes the full source.
A same-size edit with an unchanged lockfile or timestamp changes the file's content ID.
`reused_files` counts both duplicates within this input and matches in earlier images.

The source remains in place. The store defaults to `~/.plyfs/store/env`; keep it
outside the source. Use regular files and directories only. The writer rejects links,
junctions, other reparse points, conflicting names and reserved overlay markers
(`.opaque`, `*.wh`, `*.cowtmp.*`). It does not resolve workspace links, preserve
ACLs or relocate virtual environments. No package commands or lifecycle hooks run
during sealing.

## 2. Use a snapshot in a Windows test workspace

Use a disposable checkout with the matching CowGit, `plyfs-overlay.dll`, Dokany or
WinFsp frontend, and the DwarFS plugin. CowGit `diff`, `apply`, and `promote` now
exclude configured environment submounts (sandboxes also add submount prefixes to
their private `.git/info/exclude`, and `promote` refuses commits that force-staged
submount paths). The no-mount check below works without a driver.

```powershell
python tools/plyfs-env.py seal C:\scratch\app\node_modules --bind C:\scratch\demo --mount node_modules --name js
```

This updates two keys in `C:\scratch\demo\.cowgit.toml` after publication:

```toml
[env.js]
mount = "node_modules"
image = "C:/scratch/env-store/snapshots/<snapshot-id>.plyenv"
```

The path is machine-local. Keep it out of shared Git configuration. Use a single
binding per mount prefix. A **new** sandbox or worktree uses the bound snapshot;
editing the file does not switch a running workspace. To use a previous snapshot,
point `image` at its manifest from `snapshots --json` and create a fresh workspace.
A single OS mount presents the project files and the dependency submount. Both use
the workspace's writable upper; the snapshot and other workspaces stay unchanged.
To discard only the private writes under a workspace's env submount while preserving
unrelated source edits and the shared snapshot, run `cowgit sandbox reset-env <id> [--mount <prefix>]`
or `cowgit worktree reset-env <id|path> [--mount <prefix>]` (MCP: `sandbox_reset_env`).

The script is the explicit opt-in path. An installer option for automatic reuse,
project policies and wider integration are future entry points for the same store.
Scripts can orchestrate package managers; lookup, reads and copy-up stay native.
No `plyfs env init`, package-manager shim or installer integration is required to
try the script.

## 3. How storage and reads work

### 3.1 Single-image captures

`capture SOURCE [--lockfile FILE]` writes one image and a JSON record in the store.
The cache key includes OS, architecture, format and either the lockfile bytes or
relative filenames and sizes. Use `--force` when the key is unchanged but the
installed contents changed. `list`, `stats` and `gc` operate on these records only.
Two independent captures do not share an object index.

### 3.2 Indexed DwarFS snapshots (scheme A)

Each seal publishes a complete namespace and **at most one new standard DwarFS
image**. Existing images are not rewritten. There is no custom compression format
or DwarFS fork. Under `<store>/snapshots/`:

| File | Purpose |
| --- | --- |
| `index.sqlite` | Writer-only catalog mapping BLAKE2b-256 file content IDs to segments. One transaction serializes deduplication and publishing new objects. |
| `<segment>.dwarfs` | An immutable image with one root file per new content ID. The current writer uses package traversal order, 128 KiB blocks and Zstd level 9. |
| `<snapshot-id>.plyenv` | Complete path tree with metadata and a direct segment/object address for each file. The snapshot ID is the BLAKE2b-256 digest of the manifest. |

The writer stages new objects, publishes their image, writes the manifest, and commits
the catalog under a single SQLite `BEGIN IMMEDIATE` transaction so concurrent `seal` and
`prune` operations serialize safely. Large files are temporarily spooled while hashing.
`snapshots` counts image, manifest and catalog bytes separately, counting each image
once. Users can invoke all store operations through the formal CLI entry `cowgit env`
(`cowgit env seal`, `cowgit env snapshots`, `cowgit env prune`, `cowgit env reset`,
`cowgit env capture|list|stats|gc`), which resolves `plyfs-env.py` from the installed
`share/plyfs/tools/` directory (or the in-tree `tools/` directory in development builds;
override with `PLYFS_ENV_TOOL` / `PLYFS_PYTHON`). Use `cowgit env prune [--drop <snapshot-id>...] [--dry-run] [--json]`
to drop selected snapshots and garbage-collect unreferenced `.dwarfs` segments, catalog
rows, and stale `.seal-*` staging directories; `prune` parses every remaining manifest
and fails closed if any manifest is corrupt, so live segments are never removed.
Do not delete `.dwarfs` files manually.

### 3.2.1 Indexed `.plyenv` + CowGit Real Frontend E2E (`0.4.0`)

Verified on Windows WinFsp with a real `npm install` (`typescript` + `esbuild` including native `@esbuild/win32-x64/esbuild.exe`, 152 files / 34.39 MiB on NTFS):

- `cowgit env seal ./node_modules --bind .` packed 152 files into **8.75 MiB** (25.5%, ~3.9x compression) in 1.23 s; loose `node_modules/` was deleted from the base repo.
- Inside a WinFsp CowGit sandbox (`0.59 s` create): `tsc --noEmit` passed in `0.66 s` and native `esbuild.exe` executed directly from the `.plyenv` DwarFS submount to bundle TS in `0.32 s`.
- Private `node_modules/` writes (64 files + deleted file) stayed excluded from `cowgit sandbox diff`, `git status`, and `cowgit sandbox promote`.
- `cowgit env reset <sandbox_id>` restored `node_modules/` cleanly (`stage_ms=2.49 ms`, `usable_ms=97.68 ms`, `reclaim_ms=149.67 ms`) while preserving `src/math.ts` edits.
- A second incremental `cowgit env seal` with 1 added file reused **152/152** files and added only **763 bytes**; `cowgit env prune --drop` cleanly reclaimed the dropped manifest and segment.

Manifest v1 is UTF-8, tab-separated and LF-terminated. The root is implicit; parents
precede children. Times are unsigned decimal Windows FILETIME ticks and paths
are relative with `/` separators. Segment and object IDs are respectively 32 and
64 lowercase hexadecimal characters.

```text
PLYFS-ENV<tab>1
D<tab>mtime<tab>path
F<tab>mtime<tab>size-in-bytes<tab>segment<tab>object<tab>path
```

The native reader loads the manifest into a case-insensitive path index that
preserves original spelling. Directory enumeration and missing-path probes need no
image reads or SQLite queries. Opening a file selects just its segment. Each view
retains up to four recent readers; open handles can keep evicted readers alive.
An explicit data-cache hint is divided among the four slots, not enforced as a
process memory limit. Missing segments fail initialization; missing objects and
size mismatches are reported on open.

### 3.3 Verify the writer and reader without mounting

In a configured Windows build with the DwarFS plugin available, compare the
snapshot's complete tree and file bytes against the original directory:

```powershell
python tests/test_plyfs_env.py -v
cmake --build build --target test_env_backend
ctest --test-dir build -R '^test_env_(parser|readers)$' --output-on-failure
$source = 'C:\scratch\app\node_modules'
$view = python tools/plyfs-env.py seal $source --json | ConvertFrom-Json
build\test_env_backend.exe (Resolve-Path build\plugins\dwarfs-backend.dll).Path $view.manifest $source
```

The following historical measurements used **single images**. They do not
establish indexed snapshot performance or compatibility with a mounted npm install.

---

## 4. Historical single-image measurements (Windows 11, `v0.3.3`)

Real-world workload: `node v22.16.0`, `typescript@7.0.2` (Go native `tsc.exe` 24.5 MB), `vite@8.4.1` (Rust N-API `rolldown-binding.node` 24.4 MB + `lightningcss.node` 9.5 MB), `esbuild@0.28.2` (`esbuild.exe` 11.7 MB) — **824 files / 77.63 MiB** on NTFS.

| Mode | Footprint | Mount / Unmount | `tsc` Cold / Warm | `vite build` Cold / Warm | `SEC_IMAGE` Native PE/N-API |
| --- | --- | --- | --- | --- | --- |
| **Native NTFS** | 77.63 MiB (824 files) | — | 1294 ms / 241 ms | 509 ms / 457 ms | PASS |
| **`dwarfs` + WinFsp** | **24.52 MiB** (1 file, **3.17x**) | **52 ms / 15 ms** | **358 ms** / 250 ms | 570 ms / 463 ms | **PASS** (14 ms `esbuild` core) |
| **`dwarfs` + Dokany 2** | **24.52 MiB** (1 file, **3.17x**) | 53 ms / 1692 ms | 439 ms / 301 ms | 690 ms / 565 ms | **PASS** |
| **`erofs-lz4` + WinFsp** | 44.74 MiB (1 file, 1.74x) | 50 ms / 14 ms | 541 ms / 330 ms | 667 ms / 427 ms | **PASS** |

Key engineering findings from Spike + Live Composite E2E:
1. **`SEC_IMAGE` & Native Addons Passed Across All Frontends**: Go PEs (`tsc.exe`, `esbuild.exe`) and Rust N-API DLLs (`rolldown`, `lightningcss`) executed cleanly from `.dwarfs` and `.erofs` with zero Defender blocks; in this run, cold `tsc` on `dwarfs + WinFsp` was **3.6x** as fast as on NTFS.
2. **Directory Mount Compatibility Note (Dokany 2 vs WinFsp)**:
   - On **Dokany 2** directory mounts (`\??\Volume{...}\`), full composite `node_modules` E2E (`tsc`, Vite 8 / Rust `rolldown`, `esbuild`, COW writes inside `node_modules/.vite`, and `git diff`) passed **100%**.
   - On **WinFsp** directory mounts (`\Device\Volume{...}\`), `tsc`, `esbuild`, COW writes, and `git diff` passed, while Rust `std::fs::canonicalize` inside `rolldown` failed when the repo root itself was a WinFsp directory mount (no DOS volume name for `GetFinalPathNameByHandleW`; WinFsp drive-letter mounts or mounting only `node_modules` avoid this). For tools with this limitation, try Dokany 2 explicitly. Current Windows CowGit auto-selection prefers WinFsp unless configured otherwise.
3. **Open question**: Python `.venv` path relocation and link handling need their own compatibility tests.

---

## 5. Historical `cowgit` validation tiers

The original `v0.3.2` dogfooding plan covered four tiers. It is retained here for context; the release binaries in this table predate `.plyenv`.

| Tier | Persona | Focus & Pass Criteria |
| --- | --- | --- |
| **L0** | **AI Agent / MCP & Plugin** | Install `plugins/plyfs-cowgit`, connect `cowgit mcp` (11 tools) from external CWD (`$HOME`), verify `sandbox_create` → edit → `sandbox_snapshot` → `sandbox_reset` → `sandbox_diff` → `sandbox_promote` → `worktree_add`/`worktree_remove` → recovery via `sandbox_list`. |
| **L1** | **Regular User (Zero-Config)** | Install `v0.3.2` via official channel (`scoop` / `install-full.ps1` / setup `.exe`), run `plyfs doctor` & `cowgit doctor`, run `cowgit run -- <cmd>` & `cowgit sandbox` on an existing native Git repo; verify zero `.gitignore` or base-tree pollution and clean `destroy`. |
| **L2** | **Enthusiast User** | Configure `.cowgit.toml` (`share_ignored`), run 2–3 concurrent `cowgit worktree` / `sandbox` mounts comparing WinFsp vs Dokany 2, test opt-in `cowgit shim enable` (`git clone` / `git worktree add` interception) and clean `cowgit shim disable` rollback. |
| **L3** | **Geek Mode (Daily Dogfooding)** | Install stable `v0.3.2` into an isolated system PATH (separate from repo `build/` to prevent Windows DLL/EXE locking during self-rebuilds). Use `cowgit workspace` + `cowgit sandbox` daily for `plyfs` C++/CMake/Ninja/CTest development and real IDE/LSP workflows, logging real friction points to drive `v0.3.3` / Wave-2 priorities. |

### Dogfooding Safety Rules (L3 Self-Hosting)
- **Strict binary isolation**: Always run the active workspace mount daemon from a separate installed stable release, never from the in-tree `build/` directory being compiled.
- **Canonical repo safety**: Keep the canonical base repository on native NTFS (Non-invasive Geek Mode: use `cowgit sandbox` / `cowgit worktree` over native NTFS base) and run periodic `git fsck --full` after `sandbox apply` / `promote` during the first week of daily dogfooding.
- **Build output separation**: Keep heavy transient build directories (`build/`) out of Git tracking and monitor upper-layer write amplification vs native scratch builds.

---

## 6. Windows Driver Independence, Crash Recovery & Frontend Performance

### 6.1 Single-Driver Self-Sufficiency Principle
PlyFS MUST NOT create a de-facto dual-driver dependency on Windows. A user who installs only **Dokany 2** OR only **WinFsp** must have a complete, fast, self-sufficient experience:
- **Dokany 2 Optimization Path (Implemented & Verified)**:
  - The original experiment enabled `DOKAN_OPTION_ALLOW_IPC_BATCHING` (`PLYFS_DOKANY_IPC_BATCHING=1`, now off by default) to reduce kernel↔userspace IRP round-trips under bursty `stat`/`read` workloads.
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
- **Recovery tools**:
  - **Ghost CWD Lock on WinFsp Recovery**: If an idle shell or Explorer window holds `cwd` inside the empty mountpoint directory, WinFsp's `RemoveDirectoryW` fails with `ERROR_SHARING_VIOLATION (32)`. CowGit queries Windows Restart Manager for lock holders when mountpoint preparation fails. Close the reported handle or move the shell out of the directory before retrying.
  - **Post-Upgrade Re-mount (`cowgit recover`)**: Run `cowgit recover --dry-run` to inspect candidates before `cowgit recover`.

