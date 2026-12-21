# PlyFS CLI & Explorer Guide

[English](CLI.md) | [中文](CLI.zh-CN.md)

`plyfs` mounts archives, disk images, and 28+ filesystems on demand without extracting them to disk.

---

## 1. Quick Start (60 Seconds)

```powershell
# 1. Check version and driver readiness
plyfs -v
plyfs doctor

# 2. Inspect any archive or compound disk image (zero drivers, zero admin needed)
plyfs inspect demo.zip
plyfs inspect assets/demo-qcow2-iso.qcow2

# 3. Mount immediately in the foreground (no Windows Service required)
mkdir C:\Temp\mnt-demo
plyfs mount -d demo.zip C:\Temp\mnt-demo
# Press Ctrl+C in the terminal to unmount cleanly

# 4. Managed background mount (requires PlyFS Windows Service)
plyfs mount demo.zip
plyfs ls
plyfs umount <mount-id>
```

---

## 2. Built-in 3-Level Help (Git-Style)

`plyfs` auto-detects your Windows UI language (Chinese / English). Set `PLYFS_LANG=en` or `PLYFS_LANG=zh` to override.

| Level | Example | What It Shows |
|---|---|---|
| **Level 1 (Overview)** | `plyfs -h` / `plyfs help` | Grouped command summary & topic index |
| **Level 2 (Command)** | `plyfs help mount` / `plyfs mount -h` | Full flags, short options, and examples for one command |
| **Level 3 (Deep Topic)** | `plyfs help mount direct` | Service-free direct mount walkthrough |
| **Level 3 (Topics)** | `plyfs help examples`<br>`plyfs help sshfs`<br>`plyfs help drive-letter`<br>`plyfs help shell`<br>`plyfs help formats` | Real-world recipes, SFTP/SSHFS mounting, drive letters (Dokany/WinFsp & built-in ProjFS auto-drive), Explorer context menu troubleshooting, and MIT vs optional GPL format boundaries |

---

## 3. Common Short Options & Aliases

| Short / Alias | Full Form | Supported Commands |
|---|---|---|
| `-h`, `-?` | `--help` | Top-level & every subcommand |
| `-v`, `-V` | `--version` | Top-level |
| `-j` | `--json` | Every subcommand |
| `-d` | `--direct` | `mount` |
| `-f <frontend>` | `--frontend <frontend>` | `mount` (`auto`/`dokan`/`projfs`/`winfsp`) |
| `-m <dir>` | `--mount-point <dir>` | `mount`, `run` |
| `-b <name>` | `--backend <name>` | `mount`, `probe` |
| `-o <k=v>` | `--opt <k=v>` | `mount`, `probe` |
| `-s <N>` | `--slot <N>` | `inspect` |
| `-n` | `--dry-run` | `cleanup-shadow` |
| `ls` | `list` | Top-level alias |
| `umount` | `unmount` | Top-level alias |

---

## 4. Command Reference

### `plyfs inspect <source> [-s <N>] [--allow-remote] [--stats] [-j]`
Driverless, unprivileged read-only inspection of archives, container chains (`HTTP -> QCOW2/VHDX/DMG -> GPT/MBR`), WIM images, and nested filesystems. Outputs the structure tree and ready-to-paste mount commands.

```powershell
plyfs inspect disk.qcow2
plyfs inspect install.wim -s 1
plyfs inspect --allow-remote https://example.com/image.qcow2
```

### `plyfs mount <source> [<dir-or-drive> | -m <dir-or-drive>] [-d] [-f <frontend>] [-b <name>] [-o <k=v>]... [-j]`
Mounts a read-only virtual folder or drive-letter view (supports local archives/images and `sftp://user@host[:port]/path` remote trees).

- **Service-free direct mode (`-d` / `--direct`)**: Runs in the current user process in the foreground; requires no Administrator privileges and no PlyFS Windows Service. Press `Ctrl+C` to unmount.
- **Managed service mode (default without `-d`)**: Delegates to the PlyFS Windows Service; persists in the background until `plyfs unmount <mount-id>`. If `<dir>` is omitted, PlyFS allocates a temporary directory automatically.
- **Frontend selector (`-f` / `--frontend`)**: Choose `auto` (default: Dokany 2 primary > Windows ProjFS driverless fallback > WinFsp), `dokan`, `projfs`, or `winfsp`.
- **Compound source selectors**: Append `#part=<N>` (1-based GPT/MBR partition), `#wim=<index>` (WIM image slot), or `#backend=<name>` directly to `<source>`.

```powershell
# Foreground direct mount (empty folder or direct drive letter X:)
plyfs mount -d archive.zip C:\Temp\mnt-zip
plyfs mount -d archive.zip X:
plyfs mount -d disk.qcow2#part=1 C:\Temp\mnt-p1
plyfs mount -d sftp://alice@server.example.com/srv/data X:

# Driverless ProjFS auto-drive mount (no Dokany/WinFsp needed; unbinds automatically on exit)
plyfs mount -d -f projfs sftp://alice@server.example.com/srv/data X:

# Background managed mount (requires PlyFS Windows Service)
plyfs mount archive.zip
plyfs mount archive.zip -m C:\Temp\mnt-zip
```

### `plyfs sshfs [user@]host:[dir] <drive-or-dir> [-p <port>] [-i <key>] [-o <sshfs-opt>]... [-f <frontend>] [--dry-run]`
Linux `sshfs`-compatible convenience wrapper (also shipped as standalone `plyfs-sshfs.exe`), backed by the pure-MIT `sftp-backend` (`libssh2`):

- Reads `~/.ssh/config` (`Host`/`HostName`/`User`/`Port`/`IdentityFile`/`StrictHostKeyChecking`) and `~/.ssh/known_hosts` (defaults to `accept-new` TOFU with persistence).
- Authentication order: `ssh-agent` (OpenSSH Agent / Pageant) -> explicit or default private keys (`~/.ssh/id_ed25519` / `id_ecdsa` / `id_rsa`) -> password option/env.
- Recognizes common `-o` options: `port=`, `IdentityFile=`, `StrictHostKeyChecking=`, `UserKnownHostsFile=`, `cache_timeout=`, `dcache_timeout=`, `reconnect`, `password_stdin`, `ro`, and more.

```powershell
# Drop-in replacement for Linux sshfs workflows (drive letter or folder)
plyfs sshfs alice@devbox:/srv/app X:
plyfs-sshfs -p 2222 -i ~/.ssh/id_ed25519 prod-alias:/var/log C:\Temp\mnt-log
plyfs sshfs alice@devbox:/srv/app X: -f projfs   # Driverless ProjFS auto-drive
```

### `plyfs doctor [--fix|--smoke] [-j]`
Checks Windows ProjFS (`Client-ProjFS` / `prjflt`) readiness and detects optional fallback drivers (`WinFsp`, `Dokany 2`).

- Run `plyfs doctor --fix` in an **Administrator** terminal to enable built-in Windows ProjFS via DISM without leaving the CLI.
- Run `plyfs doctor --smoke [-j]` for a lightweight, zero-driver, zero-service startup sanity check (exits non-zero on failure; mutually exclusive with `--fix`). Used by the Windows installer post-upgrade gate to trigger automatic rollback from `prev-version/`.
- `plyfs` never triggers surprise UAC popups or downloads installers automatically from normal commands.

### `plyfs cleanup-shadow <dir> [-n|--dry-run] [-j]`
Cleans stale unhydrated ProjFS placeholders and the root reparse point left behind if a mount process was forcibly terminated (`taskkill /F`, power loss). User-created full files are preserved.

```powershell
plyfs cleanup-shadow C:\Temp\mnt-zip -n   # Preview only
plyfs cleanup-shadow C:\Temp\mnt-zip      # Clean up
```

### `plyfs probe <source> [-b <name>] [-o <k=v>]... [-f|--frontend <auto|dokan|projfs|winfsp>] [--rw] [--allow-remote] [-j]`
Runs 4-stage format detection and reports the chosen backend plugin without starting a mount or service.

### `plyfs sshfs [options] [user@]host[:/path] <dir|X:>` (`v0.2.1+`, `--rw` in `v0.2.2+`)
Mounts a remote SFTP directory via OpenSSH-compatible flags (`-p`, `-i`, `-F`, `-o`, `-f`, `--dry-run`). Mounts are **read-only by default**; pass `--rw` or `-o rw` to enable writable SFTP mounts on Dokany 2 or WinFsp (ProjFS rejects `--rw`).

### `plyfs list` (`ls`) / `status` / `unmount` (`umount`) / `cancel`
Manage active background mounts owned by the PlyFS Windows Service (`unmount` is strictly separate from `Uninstall` and never deletes user write layers):

```powershell
plyfs ls
plyfs status <32-hex-mount-id>
plyfs umount <32-hex-mount-id>
plyfs umount <mount-id-or-dir> --dump-to D:\Backup\ram-dump   # Export RAM-backed mount before unmount
plyfs umount <mount-id-or-dir> -f                               # Skip confirmation prompt
```

- For RAM-backed mounts (`mem://`, `ram://`, `ramdisk://`, `tmpfs://`, or `upper_mode=ram|mem|tmpfs`), `unmount` prompts interactively before discarding data and cancels safely in non-interactive sessions unless `--dump-to <dir>` or `-f`/`--force` is specified. `--dump-to` cannot be combined with `--all`.

### `plyfs cow` & Standalone `plyfs-rescue` (Driver-Free Recovery)
Inspect, salvage, and review unmount history (`%LOCALAPPDATA%\PlyFS\unmount-history.jsonl` on Windows; `$XDG_STATE_HOME/plyfs/unmount-history.jsonl` on POSIX) for local CoW directories (`--upper local`) and `PLYSLAB3` (`.slab`, `--upper slab`) overlays without any driver or service:

```powershell
plyfs cow status <cow_path> [--json]
plyfs cow diff <cow_path> [--json]                         # alias: list
plyfs cow salvage <cow_path> -o <out_dir> [--repair] [--json]
plyfs cow history [--limit N] [--json]

# Standalone portable MIT binary (works even without PlyFS installed):
plyfs-rescue status <cow_path> [--json]
plyfs-rescue diff <cow_path> [--json]
plyfs-rescue salvage <cow_path> -o <out_dir> [--repair] [--json]
plyfs-rescue history [--limit N] [--json]
```

In **PlyFS Settings** (Windows native GUI), the **Unmount History & Recovery** section displays recent entries newest-first (timestamp, type `cow`/`cowgit`/`ramdisk`, source, and overlay paths) with **Refresh**, **Remount** (runs `remount_cmd`), and **Salvage...** (`plyfs cow salvage`, falling back to `plyfs-rescue.exe` if `plyfs.exe` is absent) actions.

### `plyfs run <source> -m <dir> --mode readonly --wait-ready [-j] -- <absolute-exe> [arg]`
Mounts a read-only view, runs one target executable against it, waits for exit, and unmounts automatically.

### `plyfs backends` / `stats` / `system-dirs`
- `plyfs backends [-j]`: Lists backends declared in `plugins.manifest` without loading DLLs.
- `plyfs stats [-j]`: Shows control-plane and I/O diagnostic counters.
- `plyfs system-dirs [-j]`: Shows resolved runtime, config, log, and cache directories.

---

## 5. Drive Letters & Driver Architecture (Dokany 2 / ProjFS Auto-Drive / WinFsp)

Frontend selection depends on the mount type, installed plugins and configured preference. Use `-f` to request a particular frontend. Writable CowGit workspaces prefer WinFsp, then Dokany 2, and do not use ProjFS.

1. **Dokany 2 (LGPL-3.0)**
   - Natively mounts onto drive letters (`X:`) or empty folders with strict zero disk writes on partial reads — ideal for large images and active SFTP/SSHFS trees.
   - Requires the optional Full GPL/LGPL plugin pack (`dokany-frontend.dll`) and the Dokany 2 system driver.
2. **Windows ProjFS (Built-in, Pure MIT, Driverless Fallback + Auto-Drive)**
   - Built into Windows 10 (1809+) and Windows 11; requires no third-party kernel driver or Administrator privileges.
   - **Built-in automatic drive letters (`v0.2.1+`)**: Passing a drive letter directly (`plyfs mount -d -f projfs demo.zip X:` or `plyfs sshfs user@host:/dir X:`) creates a managed staging folder under `%LOCALAPPDATA%\PlyFS\projfs-drives\`, binds `X:` via `DefineDosDeviceW`, and unbinds & cleans up automatically on `Ctrl+C` — no manual `subst` required.
3. **WinFsp (GPL-3.0 + FLOSS)**
   - Native drive-letter support for environments with WinFsp installed (`winfsp-frontend.dll`); select explicitly with `-f winfsp`.

---

## 6. Windows Explorer Context Menu

When installed in **Administrator mode** (the default for `plyfs-setup-*-x64.exe`):
1. The installer enables `Client-ProjFS` (if not already enabled), installs & starts the **PlyFS Windows Service**, and registers **"Open as Folder with PlyFS"** in File Explorer.
2. Right-click any supported archive or disk image (`.zip`, `.tar.*`, `.iso`, `.qcow2`, `.vhdx`, `.dmg`, `.wim`, `.squashfs`, `.erofs`, etc.) and choose **"Open as Folder with PlyFS"**.
3. **Important rules**:
   - **No symbolic link / junction install directories**: Install PlyFS onto a real physical drive path (e.g., `C:\Program Files\PlyFS` or `D:\Programs\PlyFS`). For security, the PlyFS Windows Service rejects worker binaries under symlink/junction paths.
   - **User-mode installs** (`Current user only`): Intended for CLI usage (`plyfs inspect`, `plyfs probe`, `plyfs mount -d`). Explorer context menu requires the Windows Service and is only registered during Administrator installs.

---

## 7. Linux FUSE3 CLI Quick Reference

On Linux, the unified `plyfs` wrapper dispatches directly to FUSE3:

```bash
plyfs -v
plyfs mount assets/demo-qcow2-iso.qcow2#part=1 /tmp/plyfs-mnt
plyfs mount ./game-dir /tmp/game-mnt --ro
plyfs mount ./archive.squashfs /tmp/mnt --upper /tmp/cow-upper
```

For direct FUSE3 binaries (`plyfs-fuse-ro` / `plyfs-fuse-overlay`), kernel metadata caching and read-only image data caching can be tuned via:
- `--cache-timeout <sec>` (on `plyfs-fuse-ro`) or `PLYFS_FUSE_CACHE_TIMEOUT_SEC=<sec>` (default `0`, keeping external lower changes immediately visible; set e.g. `60` for static read-only trees).
- `PLYFS_FUSE_IMAGE_DATA_CACHE_MB=<MiB>` (0–2048 MiB) to size the bounded LRU data cache for read-only image lower layers.

---

## 8. CowGit (`cowgit` / `git-cow`) & AI Agent MCP (`v0.3.1+`)

`cowgit` (also callable via `git cow <subcommand>`) provides Copy-on-Write Git sandboxes and worktrees across Windows (Dokany 2 / WinFsp), Linux (FUSE3), and macOS (native APFS `clonefile(2)`):

```bash
# Run an experiment safely and choose apply / branch / discard on exit
cowgit run -- npm test

# Explicit sandbox lifecycle with snapshots and promotion
cowgit sandbox create --name exp-1
cowgit sandbox snapshot <id> --label before-refactor
cowgit sandbox diff <id>
cowgit sandbox promote <id> --branch feat/exp-1   # or: cowgit sandbox apply <id>
cowgit sandbox destroy <id>

# Standard clean-HEAD worktree sharing gitignored dependencies (.cowgit.toml or --share-ignored)

> **Parallel multi-branch builds**: `--share-ignored target` is ideal for reusing build caches on the same branch; when compiling *different* branches concurrently across worktrees, isolate `CARGO_TARGET_DIR` (or per-worktree build directories) to avoid cache fingerprint thrashing.
cowgit worktree add ../feat-x -b feat/x --share-ignored node_modules
cowgit worktree list
cowgit worktree remove <id>

# Start stdio JSON-RPC 2.0 MCP server (19 sandbox, worktree, env & plyfs tools), check status, or auto-register in AI agents
cowgit mcp
cowgit setup                    # Inspect 5 AI clients + engine/plyfs/env readiness (alias for `cowgit mcp status`)
cowgit setup --all              # Antigravity, Claude Code, Codex CLI, Cursor, Gemini CLI (or --agy/--claude/--codex/--cursor/--gemini)
cowgit mcp uninstall --all --dry-run

# Optional: override mount frontend on clone/import, or manage opt-in git PATH shim
cowgit clone <repo-url> <dest> --frontend winfsp
cowgit shim status              # enable | disable | status (bypassed automatically via COWGIT_SHIM_BYPASS=1)
```

**Experimental FSMonitor (Windows).** In a repository that already has `extensions.worktreeConfig=true`, create a detached WinFsp worktree without shares or submounts. Ordinary Git can then query CowGit for changes without a PATH shim or per-command options.

```powershell
cowgit worktree add ../review --frontend winfsp --fsmonitor
git -C ../review status
cowgit worktree unmount ../review
cowgit worktree mount ../review --fsmonitor
```

The option applies to one mount. Unmount removes only the hook CowGit installed. Omit `--fsmonitor` to remount normally. If the worktree is ineligible or Git already has monitor settings, CowGit warns and leaves those settings alone. See [eligibility and fallback](wave2/WORKSPACE_PERFORMANCE.md#p15--ordinary-git-in-one-worktree).

For repeated `git status` calls, see [Git's untracked cache](wave2/WORKSPACE_PERFORMANCE.md#p16--untracked-discovery). The first query still scans directories. Git can retain the cache in the worktree index even after CowGit removes the hook.

Add `.cowgit.toml` at the repository root to auto-share gitignored dependencies across worktrees or customize the mount directory (e.g., non-dot `mount_base` for Node/Express servers):

```toml
mount_base = "../_cowgit_mounts"

[worktree]
share_ignored = ["node_modules", ".venv", ".env"]
```

### Dependency Environment Snapshots (`cowgit env`)

Seal dependency directories such as `node_modules` into deduplicated indexed DwarFS snapshots (`.plyenv`) and mount them as COW submounts inside sandboxes and worktrees without keeping loose copies in the base repository:

```powershell
# Seal a dependency directory and bind .cowgit.toml [env.node_modules]
cowgit env seal ./node_modules --bind .

# List sealed snapshots and shared DwarFS segment usage
cowgit env snapshots

# Fast-reset private COW edits inside an env submount (preserves source edits & shared snapshot)
cowgit env reset <sandbox_or_worktree_id> [--mount node_modules]

# Drop obsolete snapshots and garbage-collect unreferenced .dwarfs segments
cowgit env prune --drop <snapshot_key> [--dry-run]
```

### Self-Healing `PLYSLAB3` Upper Layer (`cowgit slab`) & Offline Recovery (`cowgit salvage`, `v0.5.0+`)

On Windows WinFsp (default) and Linux FUSE3 (`--upper slab`), CowGit stores workspace edits in a single log-structured **`PLYSLAB3`** file (`cow/upper.slab`, with `> 8 MiB` large files separated into `cow/upper.blobs/`) protected by a 128 B Dual-Slot Superblock, interleaved `RS(255,223)` Index Footer ECC (~14.3% footer overhead), and streaming RAID-6 `P+Q` data stripes (default `K=64, P=2`, ~3.125% overhead; configurable via `PLYFS_SLAB_DATA_ECC=off|3|6`):

```bash
# Create a worktree explicitly using single-file PLYSLAB3 on Linux FUSE3 (default on Windows WinFsp)
cowgit worktree add ../feat-x -b feat/x --upper slab

# Inspect slab live bytes, LZ4 ratio, external blobs, and ECC stripe/repair counters
cowgit slab stats <id|path|upper.slab> [--json]

# Full-slab ECC integrity verification (non-zero exit code on corruption) and in-place self-healing
cowgit slab verify <id|path|upper.slab> [--json]
cowgit slab repair <id|path|upper.slab> [--json]

# Online compaction: reclaim dead WAL space, rewrite RS Footer, and GC orphan >8MiB blobs
cowgit slab compact <id|path|upper.slab> [--json]

# Driver-free offline salvage (works even without WinFsp/FUSE3; best-effort on missing blobs; >260-char Win32 paths supported)
cowgit salvage <id|path|upper.slab> --out ./salvaged --patch ./salvaged.patch [--json]

# Recover all unmounted / crashed workspaces across global .cowgit stores
cowgit recover --all [--frontend winfsp|dokan|fuse3]
```

See [CowGit Design Specification](cowgit/DESIGN.md), [PLYSLAB3 ECC & Fuzz Report](wave2/SLAB_ECC_AND_FUZZ_REPORT.md), [PlyFS Env & Dev Design](wave2/PLYFS_ENV_AND_DEV.md), and the cross-harness [`plyfs-cowgit` Agent Plugin](../plugins/plyfs-cowgit/README.md) (Antigravity, Codex CLI, Claude Code, Grok Build, Cursor, etc.).

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Explorer shows **"The device is not ready"** on right-click | PlyFS Windows Service not running, or stale legacy registration | Re-run installer as Administrator (choose a non-symlink physical directory), or run `plyfs doctor` |
| `plyfs mount` fails with service/pipe error | Installed in user mode or service stopped | Use `plyfs mount -d <source> <dir>` for service-free mounting, or start the `PlyFS` service |
| `Client-ProjFS` not ready | Windows optional feature disabled | Run `plyfs doctor --fix` in an Administrator terminal |
| Leftover virtual folder after crash | Process was killed before clean unmount | Run `plyfs cleanup-shadow <dir>` |
| Garbled characters in older terminals | Console code page mismatch | Upgrade to `v0.1.2+` (CLI sets UTF-8 automatically) or set `PLYFS_LANG=en` |

---

## 10. Multi-Format Image Packaging Helper (`tools/mkfs-tool`)

For local testing and benchmarking across image formats on Windows (bridging Windows native tools, MSYS2, and WSL), use `tools/mkfs-tool.ps1` / `tools/mkfs-tool.bat` (wrappers around `tools/mkfs-tool.py`):

```powershell
# Inspect detected packaging tools (Windows / MSYS2 / WSL) and plyfs inspect readiness
.\tools\mkfs-tool.ps1 doctor

# List all 15 supported formats (dwarfs, squashfs-lz4/zstd, erofs-lz4/lz4hc/raw, wim-lzx/xpress, iso, ext4/ext2, vhdx-ext4/vhdx-ntfs, 7z, zip)
.\tools\mkfs-tool.ps1 formats

# Pack one directory and auto-verify with `plyfs inspect --json`
.\tools\mkfs-tool.ps1 pack C:\path\to\app -t dwarfs
.\tools\mkfs-tool.ps1 pack C:\path\to\app -t vhdx-ext4   # Zero-admin WSL ext4 + qemu-img dynamic VHDX

# Create a native Windows differencing VHDX backed by a read-only parent VHDX
.\tools\mkfs-tool.ps1 diff-vhdx base.vhdx diff.vhdx

# Pack into multiple formats and print a size / ratio / elapsed matrix
.\tools\mkfs-tool.ps1 matrix C:\path\to\app -t fast

# Run automated end-to-end RO + COW mount regression & micro-benchmark matrix across Dokany & WinFsp
.\tools\verify-image-matrix.ps1 -t fast -f dokan,winfsp --mode all

# Zero-WSL CI handoff: pack natively on Linux (--pack-only), then verify pre-packed artifact on Windows (--images-dir)
python3 tools/verify_image_matrix.py --pack-only --out-dir ./matrix-images -t squashfs-lz4,erofs,wim-xpress,ext4,iso,zip --strict
.\tools\verify-image-matrix.ps1 --images-dir .\matrix-images -f winfsp --mode all --strict
```

Set `PLYFS_MKFS_WSL_DISTRO` (default `Alpine`) to choose the WSL distro for Linux-only builders (`mkfs.erofs`, `mke2fs`, etc.), `PLYFS_MKFS_TOOL_DIRS` to prepend custom Windows tool directories, and `PLYFS_WINFSP_META_TIMEOUT_MS` to tune WinFsp kernel metadata TTL (defaults to `30000` ms on read-only mounts and `1000` ms on writable overlays).
