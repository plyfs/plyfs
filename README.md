# plyfs

> **Cross-platform multi-FS VFS, Windows FUSE (`ProjFS` / `WinFsp` / `Dokany`) & Linux `FUSE3` CLI — mount archives, disk images, and 28+ filesystems without extracting (MIT Core + Optional Full-GPL Releases)**

[Website](https://plyfs.github.io) | [中文文档](README.zh-CN.md) | [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

> **Install in 10 seconds** (or download MIT / Full-GPLv3 builds from [**Releases**](https://github.com/plyfs/plyfs/releases)):
> - Windows (PowerShell): `irm https://plyfs.github.io/install.ps1 | iex`
> - Linux (FUSE3): `curl -fsSL https://plyfs.github.io/install.sh | sh`
> - Windows (Scoop): `scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`
> - Windows (Installer): download `plyfs-setup-0.1.1-x64.exe` from [**Releases**](https://github.com/plyfs/plyfs/releases)
> - Ubuntu / Debian / RHEL / Alpine: `sudo apt install ./plyfs_0.1.1_amd64.deb` / `sudo dnf install ./plyfs-0.1.1-1.x86_64.rpm` / `sudo apk add --allow-untrusted ./plyfs-0.1.1-x86_64.apk`

![plyfs Live Demo (Animated WebP)](assets/demo-wave1.webp)

`plyfs` provides a cross-platform multi-FS VFS abstraction layer (`plyfs::plyfs`), unified Windows FUSE (`ProjFS` / optional `WinFsp` / `Dokany`) & Linux `FUSE3` CLI (`plyfs` / `plyfs.exe`) for archive and disk-image mounting (`ZIP`, `TAR`, `ISO`, `DMG`, `QCOW2`, `VHDX`, `APFS`, `Ext4`, `SquashFS`, optional `DwarFS`), stable C11 ABI (`plyfs_c.h`), dynamic backend plugin loading, path sanitization (`is_safe_vfs_entry_name` / `sanitize_relative_vfs_path`), symlink containment (`RejectEscape`), and three-tier read-only LRU caching (`CachedPosixFsOps`).

## Architecture & Comparison

```mermaid
flowchart LR
    App["App / Explorer / plyfs CLI"] --> Core["PlyFS VFS Layer + COW Overlay"]
    Core --> Win["Windows: ProjFS (MIT) / WinFsp (GPL) / Dokany 2 (LGPL)"]
    Core --> Posix["Linux FUSE3 + macOS Native Core"]
    Core --> Chain["Chained Containers: HTTP Range -> QCOW2 / VHDX / DMG -> GPT / MBR"]
    Chain --> FS["28+ Engines: APFS / Ext2-4 / EROFS / Btrfs / XFS / WIM / ISO / SquashFS / ZIP"]
```

| Solution | Zero-Extract Mount | Built-in Formats (28+) | Chained Disk + Partition | License Separation | Platforms |
|---|---|---|---|---|---|
| **`plyfs`** | Yes (on-demand block/file reads) | **Yes** (`APFS`, `QCOW2`, `DMG`, `WIM`, `EROFS`, `SquashFS`, `ZIP`, …) | **Yes** (`HTTP -> QCOW2 -> GPT -> FS`) | **Yes** (`MIT` core vs isolated `GPL` plugins) | Win / Linux / macOS |
| `7-Zip` / `WinRAR` | No (must extract to temp files) | Archive/image unpack only | Partial (manual steps) | Proprietary / LGPL | Windows / CLI |
| Raw `WinFsp` / `Dokany` | SDK only (you write each FS) | No | No | `GPLv3+FLOSS` / `LGPLv3` | Windows only |
| `WSL2` / `libguestfs` | Heavy VM / root loopback needed | Linux kernel dependent | Manual `qemu-nbd` + `losetup` | Mixed (`GPLv2` VM) | Linux / WSL2 |
| `DwarFS` | Yes (`.dwarfs` only) | Single custom archive format | No | `GPLv3` | Linux / Win / macOS |

## Three Editions (Clean License Boundaries)

| Edition | License | Distribution Channel | Highlights |
|---|---|---|---|
| **`plyfs` Open Source (MIT)** | MIT / Permissive | GitHub Releases (`.exe` / `-mit-0.1.1`), Scoop, WinGet (*Pending PR*), `.deb`/`.rpm`/`.apk` | Pure-MIT SDK + CLI (`plyfs`) + Windows ProjFS / Linux FUSE3 + 25+ MIT engines (`plyfs-backends`) |
| **`plyfs` Open Source (Full GPLv3)** | GPLv3 / GPLv2+ / LGPLv3 | GitHub Releases (`-full-gpl-0.1.1` & plugin pack) | Assembled in Release CI from `plyfs-plugins-gpl` (no GPL `.gitmodules` in `plyfs`!): WinFsp, Dokany 2, DwarFS, `ntfs-3g`, `fuse2fs` |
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
- **Windows (MIT)**: `plyfs-setup-0.1.1-x64.exe` wizard installer, `irm https://plyfs.github.io/install.ps1 | iex`, `scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`, portable `plyfs-windows-x64-mit-0.1.1.zip`, or `winget install PlyFS.PlyFS` (*Pending winget-pkgs PR*)
- **Windows (Full GPLv3)**: `plyfs-windows-x64-full-gpl-0.1.1.zip` (or optional `plyfs-plugins-gpl-windows-x64-0.1.1.zip`, opt-in selectable in `plyfs-setup-0.1.1-x64.exe`)
- **Linux (MIT)**: `curl -fsSL https://plyfs.github.io/install.sh | sh` (auto-detects `glibc`/`musl`), `.deb` / `.rpm` / `.apk`, or portable `plyfs-linux-mit-0.1.1-x86_64-{glibc,musl}.tar.gz`

## 2-Line Compound Image Playground (14 KB Demo)

This repo bundles [`assets/demo-qcow2-iso.qcow2`](assets/demo-qcow2-iso.qcow2) (`QCOW2 v3 -> GPT -> ISO9660`). With `plyfs` installed:

```bash
plyfs inspect assets/demo-qcow2-iso.qcow2                     # Windows (no driver/admin needed)
plyfs mount assets/demo-qcow2-iso.qcow2#part=1 /tmp/plyfs-mnt # Linux FUSE3
```

## Developer Guide (3 Ways to Embed or Extend)

### 1. Custom Read-Only Filesystem in ~50 Lines (C++17)

Implement `plyfs::PosixFsOps` (UTF-8 `/` paths, zero Win32 boilerplate), wrap it with `plyfs::PosixBackendAdapter`, and link `plyfs::plyfs` via `find_package(plyfs REQUIRED)` (full runnable template: [`examples/custom-fs-plugin/minimal_fs_plugin.cpp`](examples/custom-fs-plugin/minimal_fs_plugin.cpp)):

```cpp
#include <vfsbridge/posix_backend_adapter.h>

class MyRoFs final : public plyfs::PosixFsOps {
public:
    int stat(const char *path, plyfs::PosixStat *out) override;
    int open(const char *path, bool writable, void **fh) override;
    int read(void *fh, void *buf, size_t n, uint64_t off, size_t *got) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override;
    // ... create/write/mkdir/unlink/rmdir/rename return EROFS; is_readonly() -> true
};

plyfs::PosixBackendAdapter adapter(std::make_unique<MyRoFs>());
```

```cmake
find_package(plyfs REQUIRED CONFIG)
add_executable(my_vfs_plugin minimal_fs_plugin.cpp)
target_link_libraries(my_vfs_plugin PRIVATE plyfs::plyfs)
```

### 2. Pure C11 / Rust / Go / Python FFI (`<vfsbridge/plyfs_c.h>`)

Zero C++ or `<windows.h>` dependency — open registered implementations cleanly with struct-size & ABI negotiation:

```c
#include <vfsbridge/plyfs_c.h>

uint32_t abi = plyfs_abi_version();
plyfs_open_request_t req = {sizeof(req), abi, "my_impl", 0u, 0u, NULL};
plyfs_instance_t *inst = NULL;
if (plyfs_open_instance(&req, &inst) == PLYFS_OK) {
    /* use negotiated instance ... */
    plyfs_instance_close(inst);
    plyfs_instance_release(inst);
}
```

### 3. Control Plane SDK for GUIs & Agents (`fastfs_control_sdk.h`)

Inspect containers/images and drive mounts via `plyfs-control-sdk.dll` (`fastfs_ctrl_*` C ABI):

```c
#include "control_sdk/fastfs_control_sdk.h"

fastfs_ctrl_client_config cfg;
fastfs_ctrl_client_config_init(&cfg);
fastfs_ctrl_client *client = fastfs_ctrl_client_create(&cfg);
char *json = NULL;
if (fastfs_ctrl_inspect(client, "assets/demo-qcow2-iso.qcow2", NULL, &json) == FASTFS_CTRL_OK) {
    /* parse inspect JSON */
    fastfs_ctrl_string_free(json);
}
fastfs_ctrl_client_destroy(client);
```

## Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(SignPath Foundation enrollment in progress for upcoming signed MIT Windows releases; existing `v0.1.1` builds include `.sha256` sidecars)*.

- **Committers and reviewers**: [PlyFS Members](https://github.com/orgs/plyfs/people) (`@nieyuanhong`)
- **Approvers**: [PlyFS Owners](https://github.com/orgs/plyfs/people?query=role%3Aowner) (`@nieyuanhong`)
- **Privacy policy**: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. Full policy: [SECURITY.md#code-signing-policy](SECURITY.md#code-signing-policy).

## Vote on the Wave-2 Roadmap

Should we prioritize **PlyFS Desktop (GUI + Pro CLI)** or **CowGit (zero-copy APFS `clonefile` / ProjFS / OverlayFS workspaces + MCP Server)**? Join the pinned poll in GitHub Discussions!
