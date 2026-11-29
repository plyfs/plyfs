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
| **Level 3 (Topics)** | `plyfs help examples`<br>`plyfs help drive-letter`<br>`plyfs help shell`<br>`plyfs help formats` | Real-world recipes, drive letters (`subst` vs WinFsp/Dokany), Explorer context menu troubleshooting, and MIT vs optional GPL format boundaries |

---

## 3. Common Short Options & Aliases

| Short / Alias | Full Form | Supported Commands |
|---|---|---|
| `-h`, `-?` | `--help` | Top-level & every subcommand |
| `-v`, `-V` | `--version` | Top-level |
| `-j` | `--json` | Every subcommand |
| `-d` | `--direct` | `mount` |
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

### `plyfs mount <source> [<dir> | -m <dir>] [-d] [-b <name>] [-o <k=v>]... [-j]`
Mounts a read-only virtual folder view.

- **Service-free direct mode (`-d` / `--direct`)**: Runs in the current user process in the foreground; requires no Administrator privileges and no PlyFS Windows Service. Press `Ctrl+C` to unmount.
- **Managed service mode (default without `-d`)**: Delegates to the PlyFS Windows Service; persists in the background until `plyfs unmount <mount-id>`. If `<dir>` is omitted, PlyFS allocates a temporary directory automatically.
- **Compound source selectors**: Append `#part=<N>` (1-based GPT/MBR partition), `#wim=<index>` (WIM image slot), or `#backend=<name>` directly to `<source>`.

```powershell
# Foreground direct mount (user-mode friendly)
plyfs mount -d archive.zip C:\Temp\mnt-zip
plyfs mount -d disk.qcow2#part=1 C:\Temp\mnt-p1

# Background managed mount (requires PlyFS Windows Service)
plyfs mount archive.zip
plyfs mount archive.zip -m C:\Temp\mnt-zip
```

### `plyfs doctor [--fix] [-j]`
Checks Windows ProjFS (`Client-ProjFS` / `prjflt`) readiness and detects optional fallback drivers (`WinFsp`, `Dokany 2`).

- Run `plyfs doctor --fix` in an **Administrator** terminal to enable built-in Windows ProjFS via DISM without leaving the CLI.
- `plyfs` never triggers surprise UAC popups or downloads installers automatically from normal commands.

### `plyfs cleanup-shadow <dir> [-n|--dry-run] [-j]`
Cleans stale unhydrated ProjFS placeholders and the root reparse point left behind if a mount process was forcibly terminated (`taskkill /F`, power loss). User-created full files are preserved.

```powershell
plyfs cleanup-shadow C:\Temp\mnt-zip -n   # Preview only
plyfs cleanup-shadow C:\Temp\mnt-zip      # Clean up
```

### `plyfs probe <source> [-b <name>] [-o <k=v>]... [--rw] [--allow-remote] [-j]`
Runs 4-stage format detection and reports the chosen backend plugin without starting a mount or service.

### `plyfs list` (`ls`) / `status` / `unmount` (`umount`) / `cancel`
Manage active background mounts owned by the PlyFS Windows Service:

```powershell
plyfs ls
plyfs status <32-hex-mount-id>
plyfs umount <32-hex-mount-id>
```

### `plyfs run <source> -m <dir> --mode readonly --wait-ready [-j] -- <absolute-exe> [arg]`
Mounts a read-only view, runs one target executable against it, waits for exit, and unmounts automatically.

### `plyfs backends` / `stats` / `system-dirs`
- `plyfs backends [-j]`: Lists backends declared in `plugins.manifest` without loading DLLs.
- `plyfs stats [-j]`: Shows control-plane and I/O diagnostic counters.
- `plyfs system-dirs [-j]`: Shows resolved runtime, config, log, and cache directories.

---

## 5. Drive Letters & Driver Architecture (ProjFS vs WinFsp / Dokany 2)

1. **Windows ProjFS (Built-in, Recommended, Pure MIT)**
   - Built into Windows 10 (1809+) and Windows 11; requires no third-party kernel driver.
   - Mounts onto any empty NTFS directory.
   - Need a drive letter (such as `M:\`)? Map the mounted directory with Windows' built-in `subst`:
     ```powershell
     plyfs mount -d archive.zip C:\Temp\mnt-zip
     subst M: C:\Temp\mnt-zip
     # Remove drive letter when done:
     subst M: /D
     ```
2. **WinFsp / Dokany 2 (Optional Fallback Drivers)**
   - Designed primarily as **fallback drivers** for Windows editions/environments where `Client-ProjFS` is unavailable (e.g., stripped enterprise builds or older systems), or when you specifically need a native drive-letter filesystem frontend.
   - Both require the optional Full GPL/LGPL plugin pack (`winfsp-frontend.dll` / `dokany-frontend.dll`) in addition to the driver itself.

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

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Explorer shows **"The device is not ready"** on right-click | PlyFS Windows Service not running, or stale legacy registration | Re-run installer as Administrator (choose a non-symlink physical directory), or run `plyfs doctor` |
| `plyfs mount` fails with service/pipe error | Installed in user mode or service stopped | Use `plyfs mount -d <source> <dir>` for service-free mounting, or start the `PlyFS` service |
| `Client-ProjFS` not ready | Windows optional feature disabled | Run `plyfs doctor --fix` in an Administrator terminal |
| Leftover virtual folder after crash | Process was killed before clean unmount | Run `plyfs cleanup-shadow <dir>` |
| Garbled characters in older terminals | Console code page mismatch | Upgrade to `v0.1.2+` (CLI sets UTF-8 automatically) or set `PLYFS_LANG=en` |
