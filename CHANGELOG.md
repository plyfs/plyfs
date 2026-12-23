# Changelog

All notable changes for the Wave-1 open-source release and core VFS runtime are documented here.

## [Unreleased]

## [0.5.7] - 2026-12-23

### Added
- **Zero-Dependency Native C++17 `plyfs-env` Control Plane (#49, #50, #51, #52)**:
  - Rewrote the entire `plyfs-env` control plane in zero-dependency C++17 (`src/env/`, ~728 KB Linux / ~974 KB Windows binary) with 100% parity across all 19 commands and 23 subcommand routes.
  - Added native `PLYIDX02` mmap lower index, `FICLONE` / `FIDEDUPERANGE` / Windows ReFS deduplication backends, root `npm` CAS proxy, `park-scan`, bit-exact APK/JAR container unpack/repack, `PlyDevDrive` planner, and real-world Dogfood E2E coverage.
- **Git 3.0 `cowgit` Support (#47)**: Auto-detects Git 3.0 SHA-256 `objectFormat` and `reftable` `refStorage` repositories.
- **Complete 5-Platform Release Matrix & Signed Auto-Update Manifests (#53)**:
  - Shipped native `plyfs-env` across all 5 release targets (Linux x86_64/aarch64, macOS Universal, Windows MIT & Full-GPL).
  - Generated and Ed25519-signed both `mit` and `full-gpl` update manifests (`stable-mit.json(.sig)` & `stable-full-gpl.json(.sig)`) for automatic sync to `https://plyfs.github.io/updates/`.

## [0.5.6] - 2026-12-22

### Added
- **Container & Reboot Self-Healing for `cowgit` Worktrees (#45)**:
  - **`cowgit worktree remount [id|path] [--adopt-stray] [--quiet]`**: Added dedicated `remount` alias (`remount` without a target remounts all pending worktrees) plus `--adopt-stray` on `worktree remount`, `worktree mount`, `cowgit recover`, and MCP `worktree_mount` to atomically stage stray files written into an unmounted mountpoint and migrate them into the mounted upper layer (with rollback on mount failure).
  - **Non-Systemd Linux Container Auto-Remount Fallback**: Extended `cowgit service install | status | uninstall` with a `shell_profile` fallback (`~/.profile` and `~/.bashrc`) when `systemctl --user` is unavailable, automatically restoring `desired_state == "mounted"` worktrees on shell startup.
  - **Zero-Overhead `git` Shim On-Demand Auto-Remount**: When invoked inside an unmounted CowGit worktree after a container restart, the `git` shim detects the dropped FUSE mount with zero overhead on normal repositories and transparently auto-remounts it (or prints a `--adopt-stray` recovery hint if stray files exist).
  - **POSIX E2E Scenario 25a–25f**: Added end-to-end tests covering `worktree remount`, stray-file refusal and `--adopt-stray` migration, non-systemd `shell_profile` service lifecycle, `git`-shim auto-remount, and `cowgit recover --adopt-stray`.

## [0.5.5] - 2026-12-21

### Added
- **Orthogonal `env` / `sandbox` / `cowgit` Architecture (Phases 1–3, #42)**:
  - **Phase 1**: Zero-pollution config layering (`.git/cowgit.toml` > `~/.config/plyfs/config.toml` > `.cowgit.toml`), `cowgit enable` / `disable`, 21-tool MCP server with self-recovery (`worktree_mount`, `recover`), and automatic >7-day soft-trash GC (`cowgit trash list/restore/purge`).
  - **Phase 2**: FUSE3 Scratch Submount bypassing `SlabUpper` WAL (`scratch_paths` / `scratch` TOML alias) and declarative Ecosystem Profiles (`node`, `rust`, `python`, `go`, `java`, etc.) with `cowgit env inspect` and `--no-profile`.
  - **Phase 3**: Lockfile SHA-256 environment index (`cowgit env register` / `env resolve` & `worktree add --env auto`) and general non-Git directory sandboxes (`cowgit env sandbox` & `cowgit env run`), verified by 24-scenario POSIX E2E.
- **Ed25519 Signed Updates & Silent Auto-Updater (#37)**: Added Ed25519 signature verification for update manifests, silent no-UAC auto-updater, Settings UI integration, and CI release manifest signing.
- **Lifecycle Hardening & Recovery (#36, #38, #39, #40, #41)**: Added built-in frontend fallback, `-C` working-directory flag, `desired_state` tracking, `cowgit worktree mount --all`, Linux systemd `KillMode=process`, `EBUSY` unmount guards, short control-socket paths, and native Linux `mkfs` tool detection.

### Fixed
- **Symlink Preservation on `sandbox snapshot` / `reset` (#43)**: Switched `copy_tree` and `copy_dir_recursive_small` from `fs::relative` to `lexically_relative` so symlink targets are preserved intact across snapshot and reset cycles.
- **Windows UTF-8 & CJK/Unicode Workspace Paths (#43)**: Embedded `<activeCodePage>UTF-8</activeCodePage>` and `<longPathAware>true</longPathAware>` in Windows `VFT_APP` manifests, decoded Windows `argv` via `CommandLineToArgvW`, and routed `cowgit` path conversions through UTF-8 (`path_from_utf8` / `to_generic_string`) to prevent `std::filesystem::filesystem_error` on non-ASCII directories.
- **Windows WinFsp + `SlabUpper` Overwrite Truncation (`plyfs-plugins-gpl#1`)**: Truncated non-NTFS upper layers when `CbSetFileSize` shrinks `AllocationSize < FileSize` (e.g., PowerShell `Set-Content` / .NET `SetLength(0)`), matching NTFS `FileAllocationInformation` semantics.

## [0.5.4] - 2026-12-20

### Added
- **Zero-Friction `cowgit setup`, `cowgit mcp status` & Gemini CLI (`--gemini`) Target (#34)**: Added top-level `cowgit setup` alias (defaults to `cowgit mcp status`, forwards flags to `mcp install`), 5-client MCP readiness inspection (`agy`, `claude`, `codex`, `cursor`, `gemini` via `~/.gemini/settings.json`), `--home <dir>` test isolation override, `tests/test_cowgit_setup.py`, and the live Windows WinFsp + MCP stress suite (`tests/stress_winfsp_live.mjs`).
- **19-Tool CowGit & PlyFS MCP Server (#31, #32, #33)**: Expanded `cowgit mcp` from 14 to 19 tools with 4 read-only zero-extract `plyfs_*` inspection tools (`plyfs_inspect`, `plyfs_ls`, `plyfs_cat`, `plyfs_doctor`) and `env_status` for heavy-dependency readiness, plus a structured error recovery contract (`error_code`, `recovery_policy`, `suggested_action`, `hint`).
- **Subprocess Timeout Guard (`ERR_TIMEOUT`) & MCP Stress Suite (#33)**: Added configurable `timeout_ms` process-tree termination (POSIX `setpgid`/`SIGKILL` and Windows Job Object) on `sandbox_exec` and `plyfs_*` calls returning structured `ERR_TIMEOUT` (`exit_code: 124`, zero leaked sandboxes), alongside `tests/stress_cowgit_mcp.py`.
- **Cross-Harness AI Agent Plugin Alignment (#31, #32, #33)**: Updated `plugins/plyfs-cowgit` (`session-start.mjs`, `SKILL.md`, and README) with threshold-gated proactivity (`dirty_worktree`, `heavy_deps`), 19-tool MCP coverage, and 1-command `cowgit setup`.

## [0.5.3] - 2026-12-19

### Added
- **macOS `FSKit` M1/M2/M3 Foundation (#25, #27)**: Added the pure-C11 inode-addressed bridge (`src/frontends/fskit/plyfs_fskit_bridge.{h,cpp}`) with pinned root (`id=2`), refcounted `InodeTable` + `reclaim()` jetsam eviction, cookie-paginated `readdir`, and full M3 writable COW overlay (`plyfs_fskit_open_cow`, whiteouts `.wh.<name>`/`.wh..wh..opq`, atomic copy-up, `create`/`mkdir`/`write`/`truncate`/`unlink`/`rmdir`/`rename`), plus the `macos/PlyFSKitExtension/` SwiftPM package verified on `macos-latest` CI.
- **Expanded Live Mount Regression Matrix & Full-GPL WinFsp CI (#24, #26)**: Expanded `image-matrix.yml` from 7 to 11 formats (`btrfs`, `fat32`, `vhdx-ext4`, `qcow2-ext4` added alongside `squashfs-lz4`, `erofs`, `wim-xpress`, `wim-lzx`, `ext4`, `iso`, `zip`) and added `verify-windows-full-gpl` (`tools/verify_full_gpl_winfsp.py`) verifying live WinFsp `dwarfs_ro`, `ext4_rw` (`fuse2fs`), `ntfs_rw` (`ntfs-3g`), and `zip_rw` persistence.
- **Actionable MIT vs Full-GPL Guidance Hints (#23)**: Added `src/cli/edition_guidance.h` with bilingual EN/ZH hints when optional GPL/LGPL plugins (`dwarfs-backend.dll`, `fuse2fs-backend.dll`, `ntfs-backend.dll`, `winfsp-frontend.dll`, `dokany-frontend.dll`) or `--cow`/`--rw` drivers are missing, pointing directly to `irm https://plyfs.github.io/install-full.ps1 | iex` and pure-MIT read-only alternatives.
- **Optional Windows Authenticode Code-Signing Hook (#28)**: Added `tools/release/sign-windows-binaries.ps1` and `docs/wave2/WINDOWS_CODE_SIGNING.md` wired into `plyfs-release` (`windows-mit` and `windows-full-gpl`) with zero-blocking skip when signing secrets are absent.
- **CI Release Version & Windows Manifest Guard (#22)**: Left-shifted version alignment and Windows `VERSIONINFO` / `package-licenses.json` / `plyfs-setup.iss` consistency checks into `plyfs-ci`.

## [0.5.2] - 2026-12-19

### Added
- **Standalone Portable MIT `plyfs-rescue` CLI (#12)**: Added a zero-driver, zero-service rescue binary (`status`, `diff`/`list`, `salvage -o <out_dir> [--repair]`, `history [--limit N]`) with JSON output for inspecting and salvaging local CoW directories and `PLYSLAB3` (`.slab`) overlays even when PlyFS is uninstalled.
- **RAM-disk Unmount `--dump-to <dir>` & Confirmation (#13)**: Added `--dump-to <dir>` and `-f`/`--force` to `plyfs unmount` (strictly separate from `Uninstall`; rejects `--dump-to` with `--all`). Interactive unmounts of RAM-backed mounts prompt to dump or proceed; non-interactive runs cancel safely unless `--dump-to` or `-f` is supplied. Successful dumps record a recovery command in `unmount-history.jsonl`, and failed dumps abort unmount to protect volatile data.
- **Upgrade Backup to `prev-version/` & Post-Upgrade `doctor --smoke` Auto-Rollback (#14)**:
  - Added lightweight zero-driver `plyfs doctor --smoke` (with `-j`/`--json` and bilingual diagnostics; mutually exclusive with `--fix`) returning non-zero on startup sanity failures.
  - Updated `packaging/windows/plyfs-setup.iss` to back up `{app}\bin` to `{app}\prev-version` during `ssInstall` on upgrade and automatically restore it if `plyfs doctor --smoke` exits non-zero in `ssPostInstall`, with clear bilingual user notifications.
- **`PlyFS Settings` Unmount History & One-Click Recovery (#15)**: Added a cross-platform `unmount-history.jsonl` parser/model (`src/shell/unmount_history_model.h`) and a new **Unmount History & Recovery** section in the Win32 `PlyFS Settings` dialog showing timestamp, type (`cow`/`cowgit`/`ramdisk`), source, and overlay paths newest-first, with **Refresh**, **Remount** (`remount_cmd`), and **Salvage...** (`plyfs cow salvage` with `plyfs-rescue` fallback) actions.
- **Driver-Free `plyfs cow` CLI, `cowgit` 7-Day Soft-Trash & Uninstaller Guard (#11)**: Added `plyfs cow <status|diff|salvage|history>`, 7-day soft-trash retention on `cowgit worktree remove` / `sandbox destroy` (with `--purge` and `cowgit trash <list|restore|purge>`), `unmount-history.jsonl` logging on `cowgit unmount`, and Windows uninstaller write-layer reporting/metadata-keep prompt (never deleting user write layers).
- **Windows Inno Setup (`ISCC`) CI Verification (#16)**: Added an `ISCC.exe` compilation gate for `packaging/windows/plyfs-setup.iss` to the `windows` CI job alongside 4-platform unit tests for `test_cow_cli_safety`, `test_unmount_dump`, `test_doctor_smoke`, and `test_unmount_history_model`.

### Changed & Fixed
- **CoW Data Safety & Unified `--upper local|slab` Naming (#10)**: Ensured `PLYSLAB3` external blobs are flushed (`fsync`/`FlushFileBuffers`) before `kOpBlobPromote` WAL append, unified cross-platform `--upper local|slab` naming (keeping legacy aliases), added `--cow-upper <local|slab>` to `plyfs mount`, guarded against nested/overlapping source and `--cow` paths, added cross-process `.plyfs.lock` locking on `--cow` directories, waited for graceful flush on `CTRL_CLOSE`/`LOGOFF`/`SHUTDOWN`, and began recording unmount recovery entries to `%LOCALAPPDATA%\PlyFS\unmount-history.jsonl`.

## [0.5.0] - 2026-12-18 (Self-Healing PLYSLAB3 ECC Upper Layer, Cross-Platform SlabUpper, O(1) Virtual Git, Offline Salvage & Zero-Mod Drop-in FUSE3)

### Added
- **Self-Healing `PLYSLAB3` Single-File `SlabUpper` with Reed-Solomon & RAID-6 `P+Q` ECC**:
  - Added pure-MIT `GF(2^8)` systematic shortened `RS(255,223)` (up to 64-way interleaved, surviving up to 1,024 B continuous bursts) and 4 KiB page RAID-6 `P+Q` erasure codec in [`src/unionfs/slab_ecc.h`](src/unionfs/slab_ecc.h).
  - Upgraded `SlabBackend` ([`src/unionfs/slab_backend.h`](src/unionfs/slab_backend.h), [`src/unionfs/slab_backend.cpp`](src/unionfs/slab_backend.cpp)) to **`PLYSLAB3`**: 128 B Dual-Slot Superblock (`Slot A [0..63]` + `Slot B [64..127]` with Anti-Wipe Safety Valve and backward read compatibility for `PLYSLAB2`), ~14.3% interleaved `RS(255,223)` Tail Index Footer (`kFooterVersionV2`, zero RS CPU cost on healthy reads), streaming RAID-6 `P+Q` data stripes (default `K=64, P=2`, ~3.125% overhead; configurable via `PLYFS_SLAB_DATA_ECC=off|3|6`), automatic live self-healing on LZ4 read failures, `SLB2` magic resync scanner for beyond-ECC damage, and L2 `> 8 MiB` external blob separation (`upper.blobs/<id>.bin`).
  - Added `cowgit slab stats|compact|verify|repair <id|path>` CLI commands and enabled `SlabUpper` by default on Windows WinFsp (`--upper slab` supported cross-platform on Linux FUSE3 `plyfs-fuse-overlay` with durable POSIX `symlink` and `chmod` mode bits).
- **O(1) Virtual Git Workflows, Offline Driver-Free Salvage & Global Auto-Recovery**:
  - Added `cowgit salvage <id|path|upper.slab> [--out <dir>] [--patch <file>]` driver-free offline recovery with best-effort partial salvage on missing external blobs (`files_failed` + `warnings` + `SALVAGE_MANIFEST.txt` `[FAILED]` markers) and native Win32 `\\?\` `> 260`-char long-path export.
  - Added HEAD-keyed index/seed cache, O(1) virtual `switch` / `checkout` / `reset --hard` / `clean`, `SlabUpper` worktree stash, `cowgit recover --all`, and zero-admin auto-recover service.
- **Zero-Modification Drop-in FUSE3 & Linux Compatibility Headers (Layer 1/2)**:
  - Added manual high-level FUSE3 lifecycle APIs, reentrant dispatch cookie, POSIX signal shims, unified FD table with `/proc/self/fd`, `include/plyfs_linux_compat/` headers, and `tools/plyfs-fuse-env.ps1`, enabling zero-modification Windows builds of upstream `libfuse3` examples and `squashfuse`.
  - Added multi-location `plugins.manifest` fallback discovery in `plyfs-sdk`, plus `FUSE_DONT_MASK` advertisement and `stat` backfill on `READDIR` / zero-nodeid `READDIRPLUS` in `fuse-wire`.
- **Python SDK Standalone Wheel Builder & Examples**:
  - Added standalone wheel build tooling and 3 runnable examples (encrypted `BlockSource`, `SqliteFS`, `PyExFatFS`) in `bindings/python/`.
- **Comprehensive Fuzz, Sanitizer, Scale & Multi-Platform E2E Verification**:
  - Added [`tests/test_slab_fuzz.cpp`](tests/test_slab_fuzz.cpp) (69,160 checks across ECC math, 2,500-op stateful differential oracle, disk corruption & malformed binary fuzzing, 5-thread concurrency, and L2 `> 8 MiB` blobs), permanently gated in Linux x86_64 & ARM64 CI under **ASan + UBSan + LSan** and **TSan** (0 errors, 0 leaks, 0 races).
  - Added [`tests/bench_slab_scale_soak.cpp`](tests/bench_slab_scale_soak.cpp) (10,000 files / 107.4 MiB: `9.52 ms` Windows / `7.25 ms` Linux healthy RS Footer cold-open vs `578 ms` / `329 ms` WAL replay; 82% dead-space online concurrent compaction reclaiming 81.1% with 0 errors) and [`tools/verify_slab_ecc_and_cowgit_fuzz.py`](tools/verify_slab_ecc_and_cowgit_fuzz.py) (Suites A–H running live on Windows WinFsp + Dokany 2 and Linux FUSE3 CI). Full data archived in [`docs/wave2/SLAB_ECC_AND_FUZZ_REPORT.md`](docs/wave2/SLAB_ECC_AND_FUZZ_REPORT.md).

### Fixed
- **SlabUpper Concurrency & L2 Blob Checkpoint Safety**: Held `shared_lock<shared_mutex>` across `SlabBackend::read()` extent reads to eliminate concurrent `compact()` races, and deferred physical `upper.blobs/` deletion while checkpoints exist so rollback restores deleted `> 8 MiB` blobs cleanly.
- **Linux FUSE3 Unmount Flush Race**: Updated `cowgit_engine_linux.cpp` and `plyfs_fuse_overlay_main.cpp` to wait for graceful exit after `fusermount3 -u` and shield teardown from `SIGTERM`/`SIGINT` so `SlabUpper` reliably flushes final `P+Q` stripes and RS Footer.
- **Local Directory `--cow` Routing & Explicit `-b ntfs` Direct Mount**:
  - Added `FormatProbeOptions::prefer_host_directory` so `--cow` (and `--rw`) mounts of local directories containing `.git/` default to `ntfs-directory` instead of read-only `gitfs`, keeping `.git/` and untracked directories visible while still honoring explicit `-b gitfs`.
  - Stopped appending `#backend=<override>` back onto `effective_spec` in `run_direct_mount_inprocess()` after `fastfs_resolve_backend_ex()` resolves `plan.backend_name`, fixing silent empty mounts with `-b ntfs`.
- **Cross-Platform SDK, Packaging & CI Fixes**: Fixed `PlyfsFuseOperations` `mknod` Python ctypes ABI layout, POSIX `-std=c99` / macOS Xcode 26 `<fuse3/fuse.h>` header compatibility, Linux `PLYFS_FUSE_OVERLAY_BIN` discovery, Alpine APK `-rN` pre-release version mapping, and Windows MSYS2 `lld` linking.

## [0.4.0] - 2026-12-14 (CowGit High-Availability & FSMonitor v2, Indexed DwarFS Env Snapshots, Drop-in FUSE3/FUSE2 SDK & Writable Backends)

### Added
- **CowGit High-Availability, WinFsp FSMonitor v2 & Detached Worktree Index Seeding**:
  - Added detached worktree index stat seeding (`cowgit_index_seed_win.cpp`) and native Git **FSMonitor v2** hook integration (`cowgit_fsmonitor_win.cpp`, `cowgit_fsmonitor_config_win.cpp`, opt-in per-mount `cowgit worktree add/mount --fsmonitor`) without patching Git or injecting processes.
  - Added cross-platform inter-process file locking (`ScopedFileLock`: Win32 `LockFileEx` / POSIX `flock`) around `registry.json` and global workspace index updates, plus Windows `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` atomic replacement with sharing retry (`src/cowgit/cowgit_store.cpp`), verified under 8-thread CTest and 6-process concurrent AI Agent WinFsp/MCP stress tests.
  - Expanded CowGit MCP server to 14 tools (including `sandbox_reset_env` and `worktree_add` `fsmonitor` support) and hardened `convert --in-place` ReadOnly cleanup and upgrade/unmount safety.
- **Indexed DwarFS Env Snapshots (`.plyenv`) & Unified `cowgit env` CLI**:
  - Added deduplicated content-addressed DwarFS snapshot store (`tools/plyfs_env_store.py`, `tools/plyfs-env.py`) and native read-only `.plyenv` backend (`src/unionfs/env_backend.cpp`) with transactional SQLite `BEGIN IMMEDIATE` sealing and fail-closed `prune` GC of unreferenced `.dwarfs` segments.
  - Added unified `cowgit env` CLI (`seal`, `snapshots`, `prune`, `reset`, `capture`, `list`, `stats`, `gc`), installed `share/plyfs/tools/{plyfs-env.py,plyfs_env_store.py,mkfs-tool.py}` across Windows/Linux/macOS packages, and added `env tool` readiness to `cowgit doctor`.
  - Isolated configured env submounts from `cowgit sandbox diff / apply / promote` (and private sandbox `.git/info/exclude`) and added O(1)-detach `cowgit env reset` / `cowgit sandbox|worktree reset-env` (`stage_ms`, `usable_ms`, `reclaim_ms` reported separately).
- **Virtual Linux `/dev/fuse` 7.31 Wire Engine & Drop-in FUSE2/FUSE3 Compatibility Layer**:
  - **L2 Userspace Linux `/dev/fuse` 7.31 Wire-Protocol Engine (`fusewire://`)**: Pure-MIT binary wire-protocol initiator ([`src/frontends/fuse_wire/fuse_wire_protocol.h`](src/frontends/fuse_wire/fuse_wire_protocol.h), [`src/frontends/fuse_wire/fuse_wire_posix_fs.cpp`](src/frontends/fuse_wire/fuse_wire_posix_fs.cpp)) supporting async multiplexed RPC, `READDIRPLUS`/`RENAME2` auto-fallback, exact `FORGET`/`BATCH_FORGET` accounting, token auth, and unsolicited server-to-kernel cache invalidation (`FUSE_NOTIFY_INVAL_INODE`, `FUSE_NOTIFY_INVAL_ENTRY`, `FUSE_NOTIFY_DELETE`), covered by [`tests/test_fuse_wire_engine.cpp`](tests/test_fuse_wire_engine.cpp).
  - **Drop-in High-level FUSE3 & FUSE2 (`<fuse3/fuse.h>`, `<fuse.h>`, `<fuse3/fuse_common.h>`, `<fuse3/fuse_opt.h>`)**: Zero-`#ifdef _WIN32` C99/C++ drop-in headers ([`include/plyfs_fuse3/`](include/plyfs_fuse3/)) supporting both `FUSE_USE_VERSION >= 30` (FUSE3) and `FUSE_USE_VERSION < 30` (FUSE 2.6/2.9), `fuse_bufvec` / cross-platform `fuse_buf_copy` (mem & FD), automatic `read_buf`/`write_buf` and `mknod` create-fallback bridging, and `statvfs()` C/C++ compatibility.
  - **Drop-in Low-level FUSE3 (`<fuse3/fuse_lowlevel.h>`)**: Full inode-based low-level runtime ([`src/frontends/fuse_wire/fuse_lowlevel_bridge.cpp`](src/frontends/fuse_wire/fuse_lowlevel_bridge.cpp)) over the L2 wire bridge with multi-threaded request dispatch (`fuse_session_loop_mt`), `fuse_reply_iov`, `fuse_reply_data`, `fsyncdir`, and `fuse_lowlevel_notify_inval_inode` / `fuse_lowlevel_notify_inval_entry` / `fuse_lowlevel_notify_delete`.
  - **Pure-MIT Windows Filesystem POSIX Shim (`plyfs_posix_win32.h`)**: Win32-backed UTF-8 filesystem primitives (`stat`/`lstat`/`fstat`/`fstatat`, `statvfs`, `opendir`/`readdir`, `open` with `FILE_SHARE_DELETE`, `pread`/`pwrite`, `ftruncate`, `fsync`, `flock`, `*at()` family) in [`src/frontends/fuse_wire/posix_win32_shim.cpp`](src/frontends/fuse_wire/posix_win32_shim.cpp).
  - **Unified C11 VFS/Mount SDK (`plyfs-sdk`), Python Bindings & Writable Backends**: Added `plyfs-sdk.dll` / `plyfs-sdkConfig.cmake` / `fuse3.pc`, zero-compiler `bindings/python` (`plyfs.open`, `mount`, `SimpleFS`, `fusepy`, `BlockSource`, `MiddlewareFS`), macOS loopback NFSv3 frontend, HTTP(S) 3-tier sparse cache (`--http-cache`), and pure-MIT writable `ZipFs` / writable VHDX 1.0 / `BlockImagePort` FAT32 + live RW `ext4`/`NTFS` verification.

### Performance
- **CowGit WinFsp 100k-File Lifecycle & Small-File Create Optimization (`plyfs` + `plyfs-backends` + `plyfs-plugins-gpl`)**:
  - Eliminated O(n²) directory re-scans on upper-only creates, collapsed WinFsp dynamic-metadata lookup/open/volume hot paths (`Backend::path_exists`, `OverlayFs::lookup` upper-first reorder, single-handle `CREATE_NEW` + `GetFileInformationByHandle`), and cut per-file create latency by ~41–43% in 6-round interleaved paired A/B tests (`volume_pair.py`).
  - Across 3 alternating rounds on a 100,001-tracked-file worktree lifecycle (vs tuned native NTFS Git with built-in `fsmonitor--daemon` + `untrackedCache`): create-to-first-clean-status dropped from `76.48 s` to **`6.36 s`** (**12.0× faster**), 4,096 ignored small-file generation fell from `85.38 s` (P1.7) to **`15.58 s`** (−81.7%), worktree removal dropped from `45.53 s` to **`2.69 s`** (**16.9× faster**), incremental disk allocation fell from `319.01 MiB` to **`9.27 MiB`** (−97.1%), and full lifecycle median dropped from `125.09 s` to **`25.88 s`** (**4.83× faster**, 3/3 FSMonitor cursor hits, 0 full-scan fallbacks).

### Fixed
- **Drop-in FUSE3 Edge Cases**: Fixed C++ `statvfs()` macro/function visibility, non-Windows `fuse_buf_copy()` `FUSE_BUF_IS_FD` handling, Windows `plyfs_win_fstatat()` `AT_SYMLINK_NOFOLLOW` flag handling, `plyfs_win_open()` Linux vs MinGW CRT `O_EXCL`/`O_APPEND` disambiguation, and `has_write_ops` auto-RW detection for `symlink`/`link`/`chmod`/`chown`/`utimens`/`mknod`.
- **Windows Install Closure & Release Pipeline**: Registered `plyfs-sdk.dll` in REL-4 install license allowlists (`cmake/package-licenses.json`, `cmake/install-fastfs-licenses.cmake.in`, `cmake/verify-fastfs-install.cmake.in`, `tests/verify_fastfs_install.ps1`) and included `plyfs-sdk` in `.github/workflows/release.yml` Windows build targets.

## [0.3.4] - 2026-12-08 (Windows UX & Reliability: WinFsp Primary Engine, Native Settings UI, Mount Next to File & Installer Hardening)

### Added
- **Unified WinFsp Primary Engine & Trusted External Driver DLL Verification**:
  - Standardized Windows default mount engine priority to `WinFsp > Dokany 2 > ProjFS` across CLI, `--direct`, CowGit, and Service-owned workers, configurable via `default_frontend` in `config.toml` or `PLYFS_DEFAULT_FRONTEND` ([`src/runtime/worker/service_owned_frontend_policy.h`](src/runtime/worker/service_owned_frontend_policy.h), [`src/runtime/worker/mount_worker.cpp`](src/runtime/worker/mount_worker.cpp)).
  - Added [`src/runtime/security/trusted_driver_dll.h`](src/runtime/security/trusted_driver_dll.h) (`verify_and_load_trusted_driver_dll()`) enforcing non-reparse resolution, handle pinning, admin-only ACL checks, offline Authenticode signature validation (with opt-in system-config `allow_unsigned_driver_dll`), `LOAD_LIBRARY_SEARCH_SYSTEM32` isolation, and required export verification for both `winfsp-x64.dll` and `dokan2.dll`, covered by [`tests/test_trusted_driver_dll.cpp`](tests/test_trusted_driver_dll.cpp).
  - Added Dokany crash-guard quarantine detection and safe dangling-mount cleanup ([`src/runtime/security/dokany_crash_guard.h`](src/runtime/security/dokany_crash_guard.h), [`src/cowgit/cowgit_engine_win.cpp`](src/cowgit/cowgit_engine_win.cpp)).
- **Native Win32 Settings UI, `plyfs config`/`settings` CLI & Explorer "Mount Next to File"**:
  - Added native Win32 **PlyFS Settings** dialog (`plyfs-shell-open.exe --settings`, Start Menu shortcut, Explorer context menu, and `plyfs settings`) supporting memory profiles, cache tuning, default mount engine selection, driver status/update badges, Dokany quarantine reset, user config save, and UAC-elevated system/service config application with sync prompt ([`src/shell/settings_dialog.cpp`](src/shell/settings_dialog.cpp), [`src/runtime/config/plyfs_config.cpp`](src/runtime/config/plyfs_config.cpp)).
  - Added `plyfs config [show|get|set|reset|path] [--system] [--json]` CLI subcommands ([`src/cli/fastfsctl_main.cpp`](src/cli/fastfsctl_main.cpp)).
  - Added Explorer right-click **Mount Next to File** (`plyfs-shell-open.exe --mount-adjacent`) to mount archives/images directly into a sibling folder and open it, covered by [`tests/test_settings_and_adjacent_mount.cpp`](tests/test_settings_and_adjacent_mount.cpp).
- **Windows Installer (`plyfs-setup.iss`) Smart Detection & Verified Download Cache**:
  - Added version-aware driver task states for WinFsp 2.2, Dokany 2.3.1, and Windows ProjFS (grayed & checked when up to date, explicit update prompts when outdated, friendly pending-reboot guidance when `Services\dokan2\DeleteFlag` is set, and automatic pre-uninstall of legacy `Dokan Library 2.*` before installing Dokany 2.3.1 to prevent MSI `1603` failures).
  - Preserved enabled CowGit PATH shim across upgrades (auto pre-checks and refreshes `shim\git.exe`), detected already-installed GPL plugins for the current version, and added a SHA-256-verified download cache under `%LOCALAPPDATA%\PlyFS\installer-cache\`.

### Fixed
- **User-Session Explicit Mount Poll-Retry Hijack (`status=5 state=6 cap=2`)**: Fixed `ManagerHost::start_mount_worker()` and `path_inaccessible_to_local_service()` in [`src/runtime/manager/manager_host.cpp`](src/runtime/manager/manager_host.cpp) so idempotent readiness polls hit existing `mount_workers_` first and reparse-point mount targets walk up to parent ACLs instead of misrouting Poll #2 to `LocalService` (fixing Explorer "Mount Next to File" and desktop/temp temporary & persistent mounts).
- **Service Pinned Carrier Leaf & `AUTO` Runtime Fallback**: Updated `MountWorkerHost::activate_mount()` in [`src/runtime/worker/mount_worker.cpp`](src/runtime/worker/mount_worker.cpp) to skip WinFsp in `AUTO` mode on open-handle pinned v2 carrier leaves (`bound_state_->active`) and cleanly fall back across remaining `AUTO` frontend candidates if `mount()` or `wait_ready()` fails.
- **System Config Readability for Non-Admin Users**: Granted non-inheriting `FILE_TRAVERSE | FILE_READ_ATTRIBUTES` to `BUILTIN\Users` on top-level `C:\ProgramData\PlyFS` (keeping `logs/`, `service/`, and `recovery/` strictly protected) and read-only `Users`/`LocalService` ACLs on `C:\ProgramData\PlyFS\config.toml` so normal users and `PlyFS Settings` can read system settings ([`src/runtime/service/service_installation.cpp`](src/runtime/service/service_installation.cpp), [`src/runtime/config/plyfs_config.cpp`](src/runtime/config/plyfs_config.cpp)).
- **Dokany 2 & WinFsp Frontend Hardening (`plyfs-plugins-gpl`)**: Disabled `DOKAN_OPTION_ALLOW_IPC_BATCHING` by default (avoiding `dokany#1340`), raised default Dokany timeout to 60s, serialized `DokanRemoveMountPoint` with a cross-process named mutex (`dokany#1335`), and replaced unsafe `LoadLibraryA("winfsp-x64.dll")` probing with preloaded-module / HKLM `InstallDir` checks.

## [0.3.3] - 2026-12-07 (CowGit Dogfooding Polish: WinFsp Git Compatibility, MSYS2 Path Normalization & CLI/MCP UX)

### Added
- **Cross-Platform `cowgit doctor` Command**: Added `cowgit doctor [--json]` checking Git availability/version, platform COW mount engine readiness (`Dokany 2` / `WinFsp` / `FUSE3` / `macOS APFS`), and enclosing Git repository detection ([`src/cowgit/cowgit_main.cpp`](src/cowgit/cowgit_main.cpp), [`src/cowgit/cowgit_engine.h`](src/cowgit/cowgit_engine.h)).
- **Wave-2 `plyfs env` / `plyfs dev` Design Spec**: Documented composite single-mountpoint dependency layering, `PlyPack` CAS store evolution, pre-implementation feasibility spikes, and L0–L3 dogfooding methodology in [`docs/wave2/PLYFS_ENV_AND_DEV.md`](docs/wave2/PLYFS_ENV_AND_DEV.md).

### Fixed
- **WinFsp `git diff` Work-Tree Failure & Exact Filename Casing (`plyfs-plugins-gpl` + `plyfs`)**:
  - Updated WinFsp `CbGetDirInfoByName` (`plyfs-plugins-gpl`) to resolve exact on-disk filename casing via `FindFirstFileExW` on NTFS upper/lower layers (preventing WinFsp uppercased query names such as `BLD-L3` from leaking into CMake/Ninja/Git).
  - Automatically wrote `core.symlinks = false` into private WinFsp sandbox/clone `.git/config` on Windows (preventing Git for Windows from misclassifying WinFsp's `\Device\Volume{...}` directory mountpoint as a symlink during `git diff`) and pre-loaded `winfsp-x64.dll` from `%ProgramFiles(x86)%\WinFsp\bin` so `--frontend winfsp` works without adding WinFsp to `PATH`.
- **MSYS2 / Cygwin POSIX Drive Path Normalization on Windows**: Translated `/d/...` and `/cygdrive/d/...` paths returned by MSYS2 `usr\bin\git.exe` into `D:/...` inside `normalize_abs_path()` and `detect_base_repo()` ([`src/cowgit/cowgit_store.cpp`](src/cowgit/cowgit_store.cpp), [`src/cowgit/cowgit_git.cpp`](src/cowgit/cowgit_git.cpp)), preventing bogus `D:/d/...` store creation when MSYS2 precedes Git for Windows on `PATH`.
- **CowGit CLI, MCP & Shim Ergonomics**:
  - Handled `--help` / `-h` cleanly in `cowgit run`, `sandbox`, `worktree`, and `status` (no longer launching a sandbox when running `cowgit run --help`).
  - Defaulted `cowgit status` (without arguments) to listing all entries in the nearest `.cowgit/` store.
  - Added `pid`, `mountpoint`, and `active` fields to MCP `sandbox_create` / `sandbox_list` / `worktree_add` / `worktree_list` responses, and added an `uncommitted_changes` count + warning in `sandbox_promote` when promoting a sandbox with uncommitted COW edits whose `HEAD` has not moved.
  - Extended `cowgit shim` (`run_git_shim_dispatch`) to parse leading `-C <dir>` options for `git -C <repo> worktree add/remove` and `clone`.
  - Passed `COWGIT_VERSION_STRING="${PROJECT_VERSION}"` in [`cmake/plyfs-fuse-only/CMakeLists.txt`](cmake/plyfs-fuse-only/CMakeLists.txt) so Linux `cowgit --version` no longer prints `-dev`.

## [0.3.2] - 2026-12-07 (Performance Wave, Seekable Zstd, VHDX Tooling & Dual-OS Live Image Matrix CI)

### Added
- **Seekable Zstd Block Container (`SeekableZstdBlockImagePort`) & Wave-2 Engineering Spec**:
  - Implemented `SeekableZstdBlockImagePort` in `plyfs-backends` (`virtual_disk_container.{h,cpp}`, `partition_container.cpp`, `posix_image_factory.cpp`) and integrated it into Stage-2 container probing ([`src/runtime/mount_plan/container_probe_stage2.cpp`](src/runtime/mount_plan/container_probe_stage2.cpp)) for zero-extraction random-access mounting of multi-frame `.zst` seekable images (with lock-free 64 MiB frame LRU caching, checksum-flag support, hardening guards, and container chaining such as `.vhdx.zst#part=1` / `.ext2.zst`), covered by [`tests/test_fa14_10.cpp`](tests/test_fa14_10.cpp).
  - Added Wave-2 architecture & FSKit engineering spec at [`docs/wave2/FSKIT_AND_SEEKABLE_ZSTD.md`](docs/wave2/FSKIT_AND_SEEKABLE_ZSTD.md) detailing `SeekableZstdBlockImagePort` and macOS 15.4+ kext-less Apple `FSKit` (`FSUnaryFileSystem`/`FSVolume`) integration over `libplyfs.dylib`.
- **Shared Bounded LRU Cache & FUSE3 Caching Controls**:
  - Added generic `plyfs::BoundedLruCache` ([`src/vfsbridge/bounded_lru_cache.h`](src/vfsbridge/bounded_lru_cache.h)) and refactored `CachedPosixFsOps` onto it (shared across POSIX/Windows VFS backends and Linux FUSE3 image lower layers via `PosixImageLowerSource`).
  - Added FUSE3 kernel dentry/attr/negative cache TTL configuration (`--cache-timeout <sec>` on `plyfs-fuse-ro` and `PLYFS_FUSE_CACHE_TIMEOUT_SEC`, defaulting to `0.0`) plus configurable image data cache size (`PLYFS_FUSE_IMAGE_DATA_CACHE_MB`).
  - Added unit/concurrency test [`tests/test_overlay_meta_cache.cpp`](tests/test_overlay_meta_cache.cpp) covering the shared WinFsp/Dokany `OverlayMetaCache` in `plyfs-plugins-gpl` (capacity eviction, directory prefetch, subtree prefix invalidation, negative caching, idle trim, and multi-threaded stress).
- **Unified Multi-Format Image Packaging (`tools/mkfs-tool`) & Dual-OS Live Mount CI (`tools/verify_image_matrix`)**:
  - Added [`tools/mkfs-tool.py`](tools/mkfs-tool.py) with `.bat` and `.ps1` wrappers supporting 15 target formats across Windows native tools, MSYS2, and WSL — including `vhdx-ext4` (zero-admin WSL `mkfs.ext4` + `qemu-img` dynamic VHDX), `vhdx-ntfs`, and native differencing VHDX creation (`diff-vhdx <parent> <output>`) — with automatic `plyfs inspect --json` verification.
  - Added [`tools/verify_image_matrix.py`](tools/verify_image_matrix.py) (with `.ps1`/`.bat` wrappers, `--pack-only` native Linux packing, `--images-dir` zero-WSL artifact consumption, and Linux FUSE3 `-f fuse3` live verification) plus weekly/manual GitHub Actions workflow [`.github/workflows/image-matrix.yml`](.github/workflows/image-matrix.yml) (`pack-linux` -> `verify-linux-fuse3` + `verify-windows-winfsp`).

### Performance
- **Chunked Large-File Cache & Core Hot-Path Optimizations**:
  - Upgraded `CachedPosixFsOps` (`src/vfsbridge/cached_posix_fs_ops.cpp`) with 256 KiB aligned chunked LRU caching for files larger than `whole_file_preload_max` (including `>32 MiB` large files), avoiding full-file stalls on partial reads and eliminating redundant `CachedPosixFsOps` double-wrapping in Linux FUSE3 `PosixImageLowerSource`.
  - Removed temporary `std::vector` heap allocation in `sanitize_relative_vfs_path()` (`src/vfsbridge/plyfs_path.cpp`).
  - Added `OverlayFs` empty-RO-upper fast path, single-stat `find_lower()` + `LookupResult::lower_index`, lock-free `sparse_handle_count_` bypass in `read()`/`write()`/`close_at()`, and zero-`std::set` single-lower `readdir()` fast path (`src/unionfs/overlayfs.cpp`).
  - Tuned Windows frontends (`plyfs-plugins-gpl`): cached `is_sparse_cow` on WinFsp handles, raised default RO WinFsp `FileInfoTimeout`/`DirInfoTimeout` to `30s` (`PLYFS_WINFSP_META_TIMEOUT_MS`), persisted lazily opened Dokany read handles across `cb_read`, and moved `OverlayMetaCache::put_dir_entries` normalization outside `mu_`.
  - Optimized high-traffic image backends (`plyfs-backends`):
    - **WIM / EROFS / ISO9660**: added 16 MiB WIM chunk-offset-table LRU cache and decoupled coarse read locks from `read()` paths (with thread-safe `shared_ptr` extent caching in `ErofsFs`).
    - **SquashFS / Ext2 / exFAT**: added `O(1)` SquashFS `dir_children_` index + per-handle `sqfs_inode` + 16-block `DATA_CACHED_BLKS`, Ext2/exFAT contiguous block/cluster coalesced direct `pread` + read-only inode/FAT-chain caching, and lock-free POSIX `FileBlockImagePort::pread`.
    - **ArchiveBasic / Btrfs / DynamicVHD**: added 4-slot LRU cursor pools for ZIP/TAR/libarchive (`7z`/`RAR`) concurrent reads, cached `Btrfs` `OpenFile::extents` with `O(log N)` binary search, and 128-entry `DynamicVhdBlockImagePort` bitmap LRU cache with contiguous sector coalescing.

### Fixed
- **Writable COW Overlay on Read-Only Lower Images (`WIM`/`ISO`/`ZIP`)**: Stripped `FILE_ATTRIBUTE_READONLY` from non-protected `Layer::Lower` entries in `OverlayFs::lookup()` and `readdir()` when mounted with a writable upper layer (matching `copy_up()`), fixing Windows `ACCESS_DENIED` failures on overwrite/delete before copy-up or whiteout could run.
- **WinFsp Empty Subdirectory Enumeration (`plyfs-plugins-gpl`)**: Cleared `readdir_cache` on enumeration restart and synthesized `.` and `..` entries for non-root directories in `CbReadDirectory`, fixing `ERROR_FILE_NOT_FOUND` when listing empty lower subdirectories on WinFsp.
- **Windows Full-Build Hygiene**: Gated stale `carrier_bootstrap_fixture.h`-dependent CTest targets in [`cmake/modules/ctest_registration.cmake`](cmake/modules/ctest_registration.cmake) when the removed fixture header is absent so full `cmake --build build` succeeds cleanly with exit 0.
- **OverlayFS Directory Whiteout & Opaque Semantics**: Updated `OverlayFs::mkdir()`, `delete_path()`, and `rename()` in [`src/unionfs/overlayfs.cpp`](src/unionfs/overlayfs.cpp) to mark recreated directories over lower layers with `.opaque`, write `.wh` whiteouts on lower directory deletion/rename so removed directories disappear cleanly from the merged view, and clean internal `.wh`/`.opaque`/`.cowtmp` markers before `rmdir`.
- **CowGit Shim, Frontend Detection & Sandbox Gitdir Fixes**:
  - Added `COWGIT_SHIM_BYPASS=1` recursion guard on internal `git` invocations, explicit `--cowgit-cli` dispatch for Windows file-copy shims, automatic `.cowgit/` exclusion in `.git/info/exclude`, `--frontend` override for `cowgit clone`/`import`, automatic Dokany/WinFsp fallback detection on Windows, and sandbox `git_dir_abs` lower mounting.
  - Extended [`tests/test_cowgit_posix_e2e.sh`](tests/test_cowgit_posix_e2e.sh) with end-to-end `git` shim interception and passthrough verification.
- **CLI Frontend Error Reporting**: Printed `frontend->last_error()` to `stderr` when `frontend->run()` exits non-zero in [`src/cli/main.cpp`](src/cli/main.cpp).

## [0.3.1] - 2026-12-06 (CowGit MCP Server Expansion: 11 Sandbox & Worktree Tools + Cross-CWD Resolution)

### Added
- **Expanded CowGit MCP Server (`cowgit mcp`, 7 -> 11 Tools)**:
  - `sandbox_list`: Lists active and unmounted COW sandboxes (with `id`, `name`, `base_repo`, `mountpoint`, `active`, `pid`, `frontend`, `created_at`) so AI agents can reliably recover sandbox handles after context compaction or session resume.
  - `worktree_add`: Creates clean-`HEAD` COW Git worktrees via MCP with optional `branch`, `create_branch`, `start_ref`, `path`, `frontend`, and `share_ignored` (merged with `.cowgit.toml` and workspace config).
  - `worktree_list`: Lists all registered COW worktrees and their mount state.
  - `worktree_remove`: Unmounts, prunes Git worktree metadata, cleans external mount directories (including macOS APFS clones), and removes store/registry entries.
- **Cross-CWD `base_repo` Resolution Across All MCP Tools**: Added optional `base_repo` parameter to `sandbox_list`, `sandbox_snapshot`, `sandbox_reset`, `sandbox_diff`, `sandbox_apply`, `sandbox_promote`, `sandbox_destroy`, `worktree_add`, `worktree_list`, and `worktree_remove` so IDEs and CLI harnesses launching `cowgit mcp` from `$HOME` or `/` resolve target repositories cleanly without requiring a repo-local CWD.

### Fixed
- **macOS APFS External Worktree Cleanup**: Updated `destroy_entry_impl()` on macOS (`__APPLE__`) to remove external APFS worktree directories cleanly via `remove_all_force()`.
- **Cross-Platform 11-Tool MCP E2E Coverage**: Updated [`tests/test_cowgit_posix_e2e.sh`](tests/test_cowgit_posix_e2e.sh) Section 6 to launch `cowgit mcp` from `/tmp` and exercise all 11 tools end-to-end (including `.cowgit.toml` / `share_ignored`, worktree commits, and `git fsck --full`).

## [0.3.0] - 2026-12-06 (CowGit: Cross-Platform Copy-on-Write Git Sandboxes, Worktrees & MCP Server)

### Added
- **CowGit Unified CLI & `git cow` Plugin (`cowgit` / `git-cow`, Pure MIT)**:
  - **Dual-Format Support**: Works zero-touch on existing native Git repositories (storing metadata in `.cowgit/` with zero `.gitignore` pollution) as well as unified `.cowgit/` managed workspaces (`workspace init`, `clone`, `import`, opt-in transactional `convert --in-place` with CWD guard, `mount`/`unmount` with zero-panic `_COWGIT_NOT_MOUNTED.txt` sentinel, `restore`, `list`, `prune`).
  - **Instant COW Sandboxes (`cowgit sandbox` & `cowgit run`)**: Zero-pack-copy sandboxes via `.git/objects/info/alternates` that inherit uncommitted edits and gitignored dependencies (`node_modules`, `.venv`, `target`, `.env`), supporting `snapshot`/`reset` checkpoints, `diff`/`apply` back to base, `promote --branch`, and `run --on-exit ask|apply|discard|keep`.
  - **Standard-Semantics COW Worktrees (`cowgit worktree`)**: Preserves native `git worktree` clean `HEAD` semantics while selectively sharing gitignored dependencies via `.cowgit.toml` (`[worktree] share_ignored = [...]`) or `--share-ignored`.
  - **Cross-Platform Engines**:
    - **Linux**: FUSE3 `plyfs-fuse-overlay` (`--exclude-top`, `--extra-lower`/`--extra-include`, `--cow-lower`, `--symlink-policy raw` for `.venv`/external symlinks).
    - **Windows**: Dokany 2 (primary) and WinFsp (secondary, explicit ProjFS rejection for writable mounts) with `CREATE_BREAKAWAY_FROM_JOB` fallback and `create_filtered_overlay` support.
    - **macOS (`13.0+` Universal `arm64` + `x86_64`)**: Native zero-kext APFS `clonefile(2)` engine with automatic `copyfile(3)` fallback.
  - **AI Agent MCP Server (`cowgit mcp`)**: Built-in stdio JSON-RPC 2.0 MCP server exposing 7 sandbox lifecycle tools (`sandbox_create`, `sandbox_snapshot`, `sandbox_reset`, `sandbox_diff`, `sandbox_apply`, `sandbox_promote`, `sandbox_destroy`).
  - **Opt-In Reversible Git PATH Shim (`cowgit shim enable|disable|status`)**: Intercepts only `git clone` / `git worktree add` when explicitly enabled, cleanly passing through all other Git commands and safely uninstalling in Inno Setup `usUninstall`.
- **Cross-Platform E2E & Release Integration**:
  - Added [`tests/test_cowgit_posix_e2e.sh`](tests/test_cowgit_posix_e2e.sh) (7 full scenarios including 8 MiB mid-file binary patch, snapshot/reset, `.cowgit.toml` worktree, 3 concurrent sandboxes, nested managed repos, real Python `.venv` symlink execution, and 7-tool MCP JSON-RPC 2.0) wired into CI on `macos-latest` (`Darwin arm64`) and verified on Linux FUSE3.
  - Added `cowgit` & `git-cow` symlinks to `install.sh`, Scoop manifest, Linux `.deb`/`.rpm`/`.apk`, macOS Universal `.tar.gz`, and Windows Inno Setup / ZIP packages.
  - Added comprehensive design specification at [`docs/cowgit/DESIGN.md`](docs/cowgit/DESIGN.md).

### Fixed
- **Windows >4 MiB Sparse COW (`.cowmap`) Integrity**:
  - Hydrated partially overwritten boundary 64 KiB blocks from `lower` in `OverlayFs::write()` before marking `.cowmap` dirty.
  - Routed sparse COW reads/writes through `OverlayFs` in both `dokany-frontend.dll` and `winfsp-frontend.dll` (`plyfs-plugins-gpl`).
  - Materialized `.cowmap` sparse files atomically by merging dirty upper blocks with base blocks during `cowgit sandbox apply`.
- **Linked Worktree `commondir` Resolution**: Added Git linked-worktree `commondir` support in `GitObjectStore` (`plyfs-backends`).

## [0.2.5] - 2026-12-05 (Cross-Platform Compatibility Wave 1: Linux `glibc <= 2.28`, Distro-Agnostic Static Bundles & macOS 13+ Universal CLI)

### Added
- **Linux `glibc <= 2.28` Compatibility (`COMPAT-01`)**: Moved `linux-mit-glibc` (`x86_64` & `aarch64`) release builds from `ubuntu-24.04` (`GLIBC_2.38`) to `almalinux:8` + `gcc-toolset-12` with automated `readelf -V` symbol gates (`GLIBC_* <= 2.28` and `GLIBCXX_* <= 3.4.25`; verified actual max `GLIBC_2.14`/`2.17` & `GLIBCXX_3.4.22`), covering RHEL/Alma/Rocky 8–10, Ubuntu 20.04–24.04+, Debian 11–13, Fedora, and Arch.
- **True Zero-Dependency Distro-Agnostic Linux Static Bundles (`COMPAT-02`)**: Upgraded static Linux builds (`plyfs-linux-mit-0.2.5-{x86_64,aarch64}-static.tar.gz` & `.apk`) to link `musl`, `libstdc++`, `libplyfs.a`, `libz.a`, `libzstd.a`, and `libfuse3.a` statically (`0` `.so` runtime dependencies enforced by `PT_INTERP` CI gate; verified end-to-end inside bare `busybox:latest`). Replaced POSIX `dlopen("libz.so.1")` / `dlopen("libzstd.so.1")` paths in QCOW2/DMG/F2FS with direct linked calls.
- **macOS `13.0+` Universal Binary + Zero-FUSE CLI (`COMPAT-03`)**: Upgraded macOS releases to Universal Fat Binaries (`arm64` + `x86_64`, `minos 13.0` enforced by `lipo` & `vtool` CI gates) bundling `bin/plyfs`, `bin/plyfs-inspect`, `libplyfs.dylib`, and C/C++ SDK headers, with native macOS support in `install.sh`.
- **Cross-Platform Zero-FUSE CLI & POSIX UX Polish (`COMPAT-05`)**:
  - Added pure-MIT `plyfs-inspect` (`plyfs inspect [--json]`, `plyfs ls`, `plyfs cat`) for Linux & macOS without requiring FUSE or elevated privileges.
  - Added `plyfs doctor [--json]` and `plyfs unmount` (`umount`) to `tools/posix/plyfs`.
  - Wired `btrfs` and `xfs` into `plyfs-backends` POSIX image factory (`12` filesystems + `6` chained containers across Linux/macOS).
  - Auto-selects the first recognizable partition when `#part=`/`#slot=` is omitted, and auto-creates nonexistent mountpoints via `mkdir -p` in `plyfs mount`.
- **Installer Ergonomics & Environment Guards**:
  - `install.sh` now supports both Linux & macOS, automatically falls back to the distro-agnostic `-static.tar.gz` bundle on `musl`, `glibc < 2.28`, or hosts without `libfuse3.so.3`, and guides Windows Git Bash/MSYS2/Cygwin users to the native PowerShell installers.
  - Added `install-full.ps1` (downloads & SHA-256 verifies `plyfs-setup-<ver>-x64.exe` and launches it with `/MERGETASKS="gplplugins,installdokany"` for one-line UAC global install) and eliminated double-download overhead in `install.ps1` (`$env:PLYFS_EDITION='full'`).
  - Added `wine_get_version` detection in `plyfs-setup.iss` to cleanly guide Wine/Proton users to the native Linux FUSE3 / macOS build instead of installing non-functional Windows kernel drivers inside a Wine prefix.

### Fixed & Changed
- Fixed symlinked musl invocation failure caused by dynamic `$ORIGIN/../lib` resolution (now eliminated by static linking).
- Removed an internal legacy name leaked in Linux `plyfs-fuse-overlay` unsupported-archive error output and `THIRD_PARTY_NOTICES.linux.txt`.
- Updated 4-language `README*.md` with explicit OS support matrices, accurate per-format platform columns, and removal of the closed WinGet PR reference.

## [0.2.4] - 2026-12-05 (Windows Service Upgrade Sync & RedirectionGuard Hotfix)

### Fixed
- **Windows Service Reproducible-Build Upgrade Sync**: Wiped the staged `C:\Program Files\Common Files\PlyFS\service` directory before mirroring in `plyfs-setup.iss` and `download-gpl-plugins.ps1` (and added `/IS /IT` to `robocopy`). Reproducible builds pin all packaged timestamps to `1970-01-01` (pre-DOS epoch), causing Windows `robocopy` to silently skip updated files whose byte size remained unchanged (such as `plugins.manifest` and PE-aligned DLLs/EXEs), leaving a mismatched service runtime where `PluginLoader` rejected `dokany-frontend.dll` on service-owned mounts.
- **Installer `RedirectionGuard` Inheritance (`ERROR_UNTRUSTED_MOUNT_POINT`)**: Added `packaging/windows/restart-explorer.ps1` to detach both Explorer restarts and post-install `plyfs-manager.exe` launches from Inno Setup 6.4+'s `RedirectionGuard` (`EnforceRedirectionTrust=1`) process tree via a short-lived interactive Task Scheduler task (`TASK_LOGON_INTERACTIVE_TOKEN`, `TASK_RUNLEVEL_LUA`, `ExecutionTimeLimit=PT0S`), preventing `ERROR_UNTRUSTED_MOUNT_POINT` (448) when browsing user-owned Dokan/ProjFS mount points.
- **`plyfs doctor` Plugin Manifest Integrity Check**: Extended `plyfs doctor` (text & `--json`) to query the registered `PlyFS` service binary path and verify `plugins.manifest` file sizes and SHA-256 digests against DLLs on disk, surfacing `service_plugins_healthy` / `service_plugins_mismatches` immediately if a service staging mismatch ever occurs.

## [0.2.3] - 2026-12-05 (Dokany BSOD & Service Startup Hotfix)

### Fixed
- **Dokany 2 Concurrent Unmount BSOD (`dokan-dev/dokany#1335`)**: Added `DokanUnmountGuard` lifecycle state machine and process-wide serialized `DokanRemoveMountPoint` dispatch in `plyfs-plugins-gpl` (`dokany-frontend.dll`) plus 10,000-iteration multi-threaded concurrency regression coverage (`test_dokany_unmount_guard`), ensuring `FSCTL_EVENT_RELEASE` is sent at most once per mount and never races between `stop()` and `cb_mounted()`.
- **Worker Frontend Ready Timeout Decoupling**: Decoupled `MountWorkerHost::activate_mount()` frontend `wait_ready()` timeout from the short `connect_timeout_ms` (`3000ms` -> minimum `15000ms`), and aligned user-owned worker launch `--timeout-ms` in `ManagerHost` from `3000` to `15000` to prevent premature teardown during cold volume mount.
- **Immediate Boot Availability for `PlyFS` Windows Service**: Switched `PlyFS` service installation from `AUTO_START (DELAYED)` to standard `AUTO_START` (`fDelayedAutostart = FALSE`), eliminating the ~2-minute post-reboot window where Explorer context-menu mounts reported the service as not running.

## [0.2.2] - 2026-12-05 (`M2.6` SFTP `--rw` Writable Mount, Pure-C99 FUSE3 Port & Core Architecture Deduplication)

### Added
- **Opt-In Writable SFTP/SSHFS (`--rw` / `-o rw`)**: Extended `sftp-backend` (`SftpFs` + `SftpUriSpec::read_only`, default strictly read-only) and CLI (`plyfs sshfs --rw`, `plyfs-sshfs --rw`, `plyfs mount -d --rw sftp://...`) with full write lifecycle (`create`, `write`, `flush`, `fsync`, `truncate`, `ftruncate`, `mkdir`, `unlink`, `rmdir`, SFTP v3 `rename` overwrite fallback, `chmod`, `utimens`), cross-session idle handle eviction, per-path metadata/dir/block cache invalidation, and non-idempotent mutation retry guards. Strictly requires Dokany 2 or WinFsp (ProjFS & Service-managed mounts remain read-only).
- **Dokany 2 & WinFsp Non-NTFS Writable `upper_` Support**: Added `Backend::truncate()` and `Backend::flush()` to the vfsbridge `Backend` interface and guarded Win32 `HANDLE` / local-path casts in `dokany-frontend` and `winfsp-frontend` so non-NTFS single-layer writable backends (`sftp`, `ext2`, `exfat`, `fat`) work natively end-to-end.
- **Hardened FUSE2/FUSE3 Compatibility Shim (`FUSE-02`) & Pure-C99 `tarfs` Port**:
  - Made `vfsbridge/fuse_compat.h` 100% pure-C99/C11 + C++17 dual-compatible (zero C++ or Win32 headers required for C FUSE filesystems).
  - Extended `PosixFsOps`, `CachedPosixFsOps`, and `FuseOpsAdapter` with `ftruncate`, `flush`, `fsync`, `opendir`/`releasedir` handle bracketing, `chmod`, `chown`, `utimens` (`UTIME_NOW`/`UTIME_OMIT`), `statfs`, `access`, and opt-in `serialize_calls` thread-safety lock.
  - Added `examples/fuse-tarfs-port/` (`tarfs_fuse.c`): a real pure-C99 POSIX ustar TAR FUSE3 filesystem with zero Win32 code, verified cross-platform on Windows, Linux (`x86_64`/`arm64`), and macOS (`arm64`).

### Refactored (`ARCH-01`..`ARCH-04`)
- **`ARCH-01` Manifest & Plugin Loader Deduplication**: Consolidated duplicate `plugins.manifest` parsing and filename safety checks in `plugin_loader.cpp` onto `fastfs::manifest::*` while keeping `fastfs-plugin-manifest` zero-extra-dependency for the Shell static closure.
- **`ARCH-02` Shared Stage 2 Container & Crypto Probing**: Extracted `container_probe_stage2.{h,cpp}` in `fastfs-format-probe` so `format_probe` and `container_inspect` share `Sparse -> VHDX/QCOW2/VHD/DMG` unwrapping and LUKS2/BitLocker detection.
- **`ARCH-03` Frontend-Aware Probing**: Removed hardcoded `is_projfs = true` assumptions in `plyfs probe` / Control SDK and added `--frontend` to `plyfs probe` while preserving `fastfsctl` REL-1 compatibility.
- **`ARCH-04` Shared Read-Only Null Upper Backend**: Deduplicated `NullReadOnlyUpperBackend` across `dokany-frontend` and `winfsp-frontend` in `plyfs-plugins-gpl`.

## [0.2.1] - 2026-12-05 (`M2.5` SFTP/SSHFS, `FuseOpsAdapter` Shim & Core Normalization)

### Added
- **Pure-MIT `sftp-backend` (`libssh2`)**: Added read-only SFTP/SSHFS backend in `plyfs-backends` supporting `sftp://user@host[:port]/path`, `~/.ssh/config`, `~/.ssh/known_hosts` (default `accept-new` TOFU), `ssh-agent` / private key / password auth, connection pooling & automatic reconnect, block-aligned ranged LRU cache, and TTL metadata cache.
- **Linux `sshfs`-Compatible CLI (`plyfs sshfs` & `plyfs-sshfs.exe`)**: Added drop-in `sshfs`-style entrypoint (`[user@]host:[dir] <drive-or-dir>`, `-p`, `-i`, `-o`, `-f`, `--dry-run`) so existing Linux/Windows `sshfs` users can migrate seamlessly.
- **Built-in ProjFS Automatic Drive Letters (`X:`)**: Mounting onto a drive letter with ProjFS (`-f projfs` or automatic fallback) now creates a managed staging directory under `%LOCALAPPDATA%\PlyFS\projfs-drives\`, binds via `DefineDosDeviceW`, and cleanly unbinds & removes staging placeholders on exit — no manual `subst` required.
- **Linux `fuse_operations -> plyfs::PosixFsOps` Compatibility Shim**: Added `vfsbridge/fuse_compat.h` and `vfsbridge/fuse_ops_adapter.{h,cpp}` (`FuseOpsAdapter`) with `plyfs::sanitize_relative_vfs_path` containment, thread-local `fuse_get_context()`, and full FUSE2/FUSE3 `filler` / `open` / `readdir` / `readlink` / mutation mapping so upstream Linux FUSE filesystems can be ported cleanly to Windows/macOS/Linux.
- **Frontend Priority & `-f/--frontend` Selector**: Aligned default Windows frontend priority to **Dokany 2 primary > Windows ProjFS driverless fallback > WinFsp** (drive letters: Dokany 2 > WinFsp > ProjFS auto-drive) and exposed `-f/--frontend` across `plyfs mount` and `plyfs sshfs`.

### Fixed & Normalized
- **ProjFS Tombstone Reparse Tag Fix**: Fixed a real constant mismatch (`0x90000020` -> Windows SDK `IO_REPARSE_TAG_PROJFS_TOMBSTONE = 0xA0000022u`) and deduplicated reparse constants into `volume_mount_reparse.h`.
- **Cache Governance Plumbing**: Wired `configure_cache()` end-to-end through `PosixFsOps -> PosixBackendAdapter -> CachedPosixFsOps / SftpFs`, prevented caching short reads in `CachedPosixFsOps::read`, and fixed `SftpFs::trim_idle_caches(0)` to drop idle sessions immediately.
- **Plugin Export & Manifest Hygiene**: Removed `VFSBRIDGE_API` `dllimport` conflict on `vfsbridge_plugin_init()`, added cross-platform `VFSBRIDGE_PLUGIN_EXPORT`, added 6 `MANIFEST_CAP_* == BACKEND_CAP_*` `static_assert`s, unified `0.2.1` version macros across CMake targets, and restored post-split layer-boundary & install-gate checks.

## [0.1.2-rc1] - 2026-11-29 (`M2.4` Streaming Archives, East Asian Encoding & Installer Polish)

### Added
- **Unbounded O(1)-RAM Streaming in Pure-MIT `archive-basic`**: Removed the 256 MiB hard caps on `.tar.{gz,zst,xz,bz2}` and compressed ZIP (`Deflate`/`BZip2`/`Zstd`). Archives `<= 64 MiB` stay fast in RAM; larger compressed TAR streams seamlessly switch to a stateful forward streaming cursor + 16 MiB bounded small-file LRU with zero temp-disk extraction and instant non-TAR rejection.
- **East Asian ZIP Filename Compatibility**: Added strict UTF-8 → `CP_ACP` / codepage fallback (GBK CP936, Shift-JIS CP932, CP949) and Info-ZIP `0x7075` Unicode Path Extra Field decoding with CRC32 validation.
- **Soft Format Performance Advisories**: Added one-time `stderr` guidance with ready-to-copy conversion commands (`mksquashfs`, `mkfs.erofs`, `mkdwarfs`, `7z a -tzip -mx=0`, `tar -cf`) for large compressed streams and solid archives.
- **Opt-In Driver Prerequisite Installer**: Added `packaging/windows/install-driver-prereq.ps1` and opt-in SHA-256-verified online install tasks for official WinFsp / Dokany 2 MSIs in `plyfs-setup.iss`, plus WinFsp/Dokany detection and `winget` hints in `plyfs doctor`.
- **4-Language Documentation (`EN / ZH / JA / KO`)**: Added `README.ja.md` and `README.ko.md` with archive performance expectations and format guidance across all four languages.

### Fixed
- Fixed `plyfs inspect` recommended mount command prefix (`plyfs mount` instead of legacy `fastfsctl mount`).
- Fixed `download-gpl-plugins.ps1` to install the matching SHA-256-verified `full-gpl` bundle so optional GPL/LGPL plugins and `plugins.manifest` activate cleanly together.
- Updated `SECURITY.md`, website, and READMEs to reflect unsigned public GitHub Actions builds with `.sha256` sidecars accurately.

## [0.1.1] - 2026-11-29 (`M2.3` Standard Installers & Multi-Distro Release)

### Added
- **RC / Draft Release Gate**: Pre-release tags (`v*-rc.*` / `v*-beta.*`) automatically publish GitHub Pre-releases, while stable tags (`vX.Y.Z`) stage Draft Releases for post-verification promotion (verified live via `v0.1.1-rc.1`).
- **Linux Multi-Distro & Alpine `musl` Packaging**: Added `packaging/linux/nfpm.yaml.in` and `tools/posix/build_linux_packages.sh` to emit `.deb`, `.rpm`, and `.apk` alongside `glibc` and `musl` `.tar.gz` archives.
- **Windows Inno Setup `.exe` Installer**: Added `packaging/windows/plyfs-setup.iss` and `packaging/windows/download-gpl-plugins.ps1` for wizard-guided `PATH`, Explorer context menu registration, optional `PlyFS` Windows Service, and SHA-256-verified optional GPL plugin downloads.
- **Automated `windows-full-gpl` Release CI**: Connected `windows-full-gpl` (`UNIONFS_ENABLE_ARCFMT=OFF`) in `.github/workflows/release.yml`, plus vertical SEO pages on `plyfs.github.io`.

## [0.1.0] - 2026-11-29 (Open-Source Wave-1 Release)

### Added
- **Unified `PlyFS` / `plyfs` Naming & Three-Repo Export (`tools/export_public_repos.py`)**：History-free whitelist export and automated leak/license-boundary verification for the three public repositories: `plyfs`, `plyfs-backends`, and `plyfs-plugins-gpl`.
- **Unified Windows & Linux Product Binaries**：Consolidated user-facing Windows CLI/Service/Runtime binaries onto `plyfs.exe` (with in-process `mount --direct`), `plyfs-service.exe`, `plyfs-manager.exe`, `plyfs-worker.exe`, `plyfs-shell-*.exe/dll`, `plyfs-control-sdk.dll`, `plyfs.dll`, and `plyfs-overlay.dll`, plus `PlyFS` service/directory/Shell registrations and `plyfs doctor` / `cleanup-shadow` / `inspect` / `probe`.
- **Wave-1 Distribution & Package Managers**：
  - Linux `.tar.gz` + standard `.deb` (`dpkg-deb`) packaging via `tools/posix/package_linux_release.sh --mit-only --deb` and `tools/posix/build_linux_deb.sh`.
  - Windows split packaging (`plyfs-windows-x64-mit-<ver>.zip` + `plyfs-plugins-gpl-windows-x64-<ver>.zip` + `plyfs-windows-x64-full-gpl-<ver>.zip` + SHA-256) via `tools/release/package-windows-wave1.ps1`.
  - WinGet (`packaging/winget/` `PlyFS.PlyFS`) and Scoop (`packaging/scoop/plyfs.json`) package manifests.
- **50-Line Custom FS Plugin Template**：Added `examples/custom-fs-plugin/minimal_fs_plugin.cpp` consuming `plyfs::plyfs` via `find_package(plyfs REQUIRED)`.
- **Community Docs & Format Matrix**：Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and bilingual public repo templates with the 28-item format/license/maturity matrix.

### Security & Hardening
- **5 Defense Locks & 20M LibFuzzer Verification**：Hardened `CachedPosixFsOps::readdir()` path sanitization, enforced `RejectEscape` symlink policy in `DirLowerSource`, added HTTP Range / L2 `.bmp` size caps and CRLF checks, fixed EROFS `mtime` signed overflow and 4 GiB `readlink()` OOM (`f2fs`/`btrfs`/`udf` companion `mtime` fixes included), and passed 20 targets × 1,000,000 Clang 19 libFuzzer runs with zero crashes/UB.
- **Clean Pure-MIT Decoupling**：Introduced `-DUNIONFS_ENABLE_ARCFMT=OFF`, `-DUNIONFS_BUILD_INJECT`, and normalized cross-repo `vfsbridge/...` includes across `src/backends/`.

### Removed / Cleaned
- Removed hardcoded local paths across scripts and CMake helpers, deleted dev elevation helpers, and moved 12 large deterministic test fixtures out of git tracking into on-demand generation (`tests/gen_archive_fixtures.py --ensure-synthesizable`).
