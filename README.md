# plyfs

> **Cross-platform multi-FS VFS, Windows FUSE (`ProjFS` / `WinFsp` / `Dokany`) & Linux `FUSE3` CLI — mount archives, disk images, and 28+ filesystems without extracting (MIT Core + Optional Full-GPL Releases)**

[Website](https://plyfs.github.io) | [中文文档](README.zh-CN.md) | [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

> **Install in 10 seconds** (or download MIT / Full-GPLv3 builds from [**Releases**](https://github.com/plyfs/plyfs/releases)):
> - Windows (PowerShell): `irm https://plyfs.github.io/install.ps1 | iex`
> - Linux (FUSE3): `curl -fsSL https://plyfs.github.io/install.sh | sh`
> - Windows (Scoop): `scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`
> - Ubuntu / Debian: `sudo apt install ./plyfs_0.1.0_amd64.deb`

![plyfs Wave-1 Live Demo](assets/demo-wave1.gif)

`plyfs` provides a cross-platform multi-FS VFS abstraction layer (`plyfs::plyfs`), unified Windows FUSE (`ProjFS` / optional `WinFsp` / `Dokany`) & Linux `FUSE3` CLI (`plyfs` / `plyfs.exe`) for archive and disk-image mounting (`ZIP`, `TAR`, `ISO`, `DMG`, `QCOW2`, `VHDX`, `APFS`, `Ext4`, `SquashFS`, optional `DwarFS`), stable C11 ABI (`plyfs_c.h`), dynamic backend plugin loading, path sanitization (`is_safe_vfs_entry_name` / `sanitize_relative_vfs_path`), symlink containment (`RejectEscape`), and three-tier read-only LRU caching (`CachedPosixFsOps`).

## Three Editions (Clean License Boundaries)

| Edition | License | Distribution Channel | Highlights |
|---|---|---|---|
| **`plyfs` Open Source (MIT)** | MIT / Permissive | GitHub Releases (`-mit-0.1.0`), Scoop, WinGet (*Pending PR*), `.deb` | Pure-MIT SDK + CLI (`plyfs`) + Windows ProjFS / Linux FUSE3 + 25+ MIT engines (`plyfs-backends`) |
| **`plyfs` Open Source (Full GPLv3)** | GPLv3 / GPLv2+ / LGPLv3 | GitHub Releases (`-full-gpl-0.1.0` & plugin pack) | Assembled in Release CI from `plyfs-plugins-gpl` (no GPL `.gitmodules` in `plyfs`!): WinFsp, Dokany 2, DwarFS, `ntfs-3g`, `fuse2fs` |
| **`PlyFS Official` (Free / Pro)** *(Coming in Wave-3)* | Proprietary Commercial | Official Website / Microsoft Store *(never in OSS Releases)* | Signed GUI + enhanced `plyfs` CLI sharing one license key, unlocking `arcfmt` solid-archive acceleration |

## 28+ Format & Plugin Ecosystem Overview

`plyfs` stays 100% pure MIT with zero GPL git submodules. Engine repositories: [`plyfs-backends`](https://github.com/plyfs/plyfs-backends) (MIT) and [`plyfs-plugins-gpl`](https://github.com/plyfs/plyfs-plugins-gpl) (copyleft):

| Format / Protocol | Package / Engine | License | Platforms | Maturity |
|---|---|---|---|---|
| VFS Path Sanitizer | `plyfs` | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Apple APFS | `plyfs-backends` (`apfs`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Linux EROFS | `plyfs-backends` (`erofs`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Linux F2FS | `plyfs-backends` (`f2fs`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Linux Btrfs | `plyfs-backends` (`btrfs`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Linux XFS | `plyfs-backends` (`xfs`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Linux Ext2 / Ext3 / Ext4-ro | `plyfs-backends` (`ext2`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| exFAT | `plyfs-backends` (`exfat`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| ISO 9660 / Joliet / Rock Ridge | `plyfs-backends` (`iso`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| UDF 1.02–2.60 | `plyfs-backends` (`udf`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Windows WIM | `plyfs-backends` (`wim`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Electron ASAR | `plyfs-backends` (`asar`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Apple UDIF DMG | `plyfs-backends` (`dmg_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| QEMU QCOW2 | `plyfs-backends` (`virtual_disk_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| VHD Fixed & Dynamic | `plyfs-backends` (`virtual_disk_container`) | MIT | Win / Linux / macOS | **Fuzzed** (2×1M libFuzzer) |
| VHDX | `plyfs-backends` (`virtual_disk_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| GPT / MBR Partition Tables | `plyfs-backends` (`partition_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Android Sparse Image | `plyfs-backends` (`android_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Android `super` Dynamic Partition | `plyfs-backends` (`android_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| FAT32 / FAT16 (writable) | `plyfs-backends` (`fat`) | MIT | Win / Linux / macOS | Beta |
| SquashFS | `plyfs-backends` (`squashfs` + `libsquash`) | MIT + BSD-2-Clause / Unlicense | Win / Linux / macOS | Beta |
| Basic ZIP / TAR | `plyfs-backends` (`archive_basic`) | MIT | Win / Linux / macOS | Beta |
| HTTP/HTTPS Range Remote Block | `plyfs-backends` (`http_range_port`) | MIT | Win / Linux / macOS | Beta |
| LUKS2 / BitLocker / VeraCrypt | `plyfs-backends` (`encrypted_container`) | MIT (+ optional OpenSSL) | Win / Linux / macOS | Experimental |
| Git Object / Pack Tree | `plyfs-backends` (`git-backend`) | MIT | Win / Linux | Beta |
| DwarFS (`.dwarfs`) | `plyfs-plugins-gpl` (`dwarfs-backend`) | MIT bridge + GPL-3.0-or-later `dwarfs.dll` | Win | Beta |
| NTFS (`ntfs-3g`) | `plyfs-plugins-gpl` (`ntfs-backend`) | GPL-2.0-or-later | Win | Beta |
| Ext4 (`fuse2fs` / `e2fsprogs`) | `plyfs-plugins-gpl` (`fuse2fs-backend`) | GPL-2.0-or-later | Win | Beta |
| WinFsp / Dokany Frontends | `plyfs-plugins-gpl` | GPL-3.0 + FLOSS / LGPL-3.0 | Win | Beta |

> **Maturity criteria**: **Fuzzed** marks parsers that passed 1,000,000 Clang 19 `libFuzzer + ASan/UBSan` mutations without crashes or UB (`20M` total runs).

## Build & Install

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix /usr/local
```

Runtime packages (MIT & Full-GPL builds available in [**Releases**](https://github.com/plyfs/plyfs/releases)):
- **Windows (MIT)**: `irm https://plyfs.github.io/install.ps1 | iex`, `scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`, portable `plyfs-windows-x64-mit-0.1.0.zip`, or `winget install PlyFS.PlyFS` (*Pending winget-pkgs PR*)
- **Windows (Full GPLv3)**: `plyfs-windows-x64-full-gpl-0.1.0.zip` (or optional `plyfs-plugins-gpl-windows-x64-0.1.0.zip`)
- **Linux (MIT)**: portable `plyfs-linux-mit-0.1.0-x86_64-glibc.tar.gz` or `sudo apt install ./plyfs_0.1.0_amd64.deb`

## 2-Line Compound Image Playground (14 KB Demo)

This repo bundles [`assets/demo-qcow2-iso.qcow2`](assets/demo-qcow2-iso.qcow2) (`QCOW2 v3 -> GPT -> ISO9660`). With `plyfs` installed:

```bash
plyfs inspect assets/demo-qcow2-iso.qcow2                     # Windows (no driver/admin needed)
plyfs mount assets/demo-qcow2-iso.qcow2#part=1 /tmp/plyfs-mnt # Linux FUSE3
```

## Write a 50-Line Custom VFS Backend

Implement `plyfs::PosixFsOps` (UTF-8 `/` paths, zero platform boilerplate) and wrap it in `plyfs::PosixBackendAdapter`. See the complete standalone CMake example in [`examples/custom-fs-plugin/`](examples/custom-fs-plugin/minimal_fs_plugin.cpp).

## Vote on the Wave-2 Roadmap

Should we prioritize **PlyFS Desktop (GUI + Pro CLI)** or **CowGit (zero-copy APFS `clonefile` / ProjFS / OverlayFS workspaces + MCP Server)**? Join the pinned poll in GitHub Discussions!
