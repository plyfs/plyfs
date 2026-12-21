# plyfs

> **Cross-platform multi-FS VFS, Windows FUSE (`ProjFS` / `WinFsp` / `Dokany`) & Linux `FUSE3` CLI — mount archives, disk images, and 28+ filesystems without extracting (MIT Core + Optional Full-GPL Releases)**

[English](README.md) | [中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

[Website](https://plyfs.github.io) | [CLI Guide](docs/CLI.md) | [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

> **Install in 10 seconds** (or download MIT / Full-GPLv3 builds from [**Releases**](https://github.com/plyfs/plyfs/releases)):
> - Windows 10 1809+ / 11 (Full Desktop — UAC global setup, WinFsp 2.2 primary engine + optional Dokany 2 & DwarFS/NTFS/Ext4 GPL plugins + Explorer menu & Native Settings UI): `irm https://plyfs.github.io/install-full.ps1 | iex`
> - Windows 10 1809+ / 11 (Pure-MIT user-space CLI, no UAC): `irm https://plyfs.github.io/install.ps1 | iex`
> - Linux (`glibc >= 2.28` / distro-agnostic `static`) & macOS `13.0+` Universal: `curl -fsSL https://plyfs.github.io/install.sh | sh`
> - macOS / Linuxbrew (Homebrew): `brew install plyfs/tap/plyfs` (or `brew install plyfs/tap/cowgit`)
> - Windows (Scoop): `scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`
> - Windows (Installer): download `plyfs-setup-0.5.5-x64.exe` from [**Releases**](https://github.com/plyfs/plyfs/releases)
> - Ubuntu / Debian / RHEL / Alpine: `sudo apt install ./plyfs_0.5.5_amd64.deb` / `sudo dnf install ./plyfs-0.5.5-1.x86_64.rpm` / `sudo apk add --allow-untrusted ./plyfs-0.5.5-x86_64.apk`

![plyfs Live Demo (Animated WebP)](assets/demo-wave1.webp)

## Pick Your Use Case (10-Second Entry)

One lightweight VFS engine (`plyfs`), with dedicated scenario guides, real examples, and benchmarks:

| Use Case | Status | One-Line Example | Dedicated Guide |
|---|---|---|---|
| **Large Games & Modpack Zero-Extract Mount** (local or remote HTTP(S) `.zip` / `.iso` / `.dwarfs` / `.squashfs`, 3-tier sparse cache + COW saves) | **Ready (`v0.4.0`)** | `plyfs mount https://host/game.zip X: --cow ./save --http-cache sparse` | [**Gaming Guide**](https://plyfs.github.io/gaming/) |
| **Android ROM & `super.img` Unpack-Free Mount** (Sparse / `super` / EROFS / Ext4 / F2FS, no root) | **Ready (`v0.4.0`)** | `plyfs inspect super.img` | [**Android ROM Guide**](https://plyfs.github.io/android/) |
| **Archives & Chained Disk Images** (`HTTP Range -> ZipFs / Seekable Zstd / QCOW2 / VHDX / DMG -> GPT -> APFS / Ext4 / ISO / WIM`) | **Ready (`v0.4.0`)** | `plyfs mount disk.qcow2#part=1 ./mnt` | [**Archive & Disk Guide**](https://plyfs.github.io/archive-mount/) |
| **Modern SFTP / SSHFS for Windows** (`plyfs sshfs` / `plyfs-sshfs`, WinFsp / Dokany + driverless ProjFS auto-drive `X:`, optional `--rw`, OpenSSH 9+ ready) | **Ready (`v0.4.0`)** | `plyfs sshfs user@host:/app X:` | [**SSHFS Guide**](https://plyfs.github.io/sshfs/) |
| **CowGit, Self-Healing `PLYSLAB3` & AI Agent Sandboxes** (`cowgit` / `git-cow`, single-file `PLYSLAB3` with RS(255,223)+RAID-6 ECC, O(1) virtual `switch`/`reset`/`clean`, offline `salvage`, WinFsp FSMonitor v2, Linux FUSE3 `--upper slab`, `.plyenv` DwarFS snapshots, 19-tool MCP + `cowgit setup`) | **Ready (`v0.5.0`)** | `cowgit worktree add ../feat -b feat && cowgit slab verify ../feat` | [**CowGit Guide**](https://plyfs.github.io/agents/) · [**Design**](docs/cowgit/DESIGN.md) · [**PLYSLAB3 Report**](docs/wave2/SLAB_ECC_AND_FUZZ_REPORT.md) |
| **Cross-Platform VFS / FUSE SDK & Python Bindings** (C11 `plyfs_vfs_c.h`, drop-in `<fuse3/fuse.h>`/`<fuse.h>` + L2 `/dev/fuse` wire bridge, zero-compiler `bindings/python`) | **Ready (`v0.4.0`)** | `with plyfs.open("demo.qcow2") as fs:` | [**FUSE SDK Guide**](https://plyfs.github.io/windows-fuse/) · [**Python SDK**](bindings/python/README.md) |

> **v0.5.5 OS Support Matrix & Platform Readiness**:
> - **Windows 10 1809+ / Windows 11 (`x64`)**: Full desktop release (wizard installer with smart driver detection, Native Win32 Settings UI `plyfs settings` / `plyfs config`, Explorer context menu with **Mount Next to File**, unified **`WinFsp 2.2 > Dokany 2 > ProjFS`** priority with trusted driver DLL verification, MIT & Full-GPL builds with bundled static MSVC `dwarfs.dll`). *Windows 7 / 8 / 8.1 are not supported.*
> - **Linux (`x86_64` / `arm64`)**:
>   - **`glibc >= 2.28`** (built on AlmaLinux 8; covers RHEL/Alma/Rocky 8–10, Ubuntu 20.04–24.04+, Debian 11–13, Fedora, Arch; `.tar.gz`/`.deb`/`.rpm`).
>   - **Distro-agnostic `static`** (`*-static.tar.gz`, statically linked with `musl`, 0 `.so` runtime dependencies, verified on bare `busybox` & WSL2 Alpine; `install.sh` auto-selects it on older `glibc < 2.28` or systems without `libfuse3.so.3`; `.tar.gz`/`.apk`).
>   - Includes FUSE3 mounting (`plyfs mount` / `unmount` with auto-partition & COW overlay), full `cowgit` FUSE3 sandboxes & worktrees (unprivileged non-root verified), plus zero-FUSE `plyfs inspect` / `ls` / `cat` / `doctor`. *(Unprivileged FUSE3 mounting requires kernel `/dev/fuse` + `fusermount3`; `inspect`/`ls`/`cat` need no FUSE.)*
> - **macOS `13.0+` (`Universal`: Apple Silicon `arm64` + Intel `x86_64`)**: Full native APFS `clonefile(2)` `cowgit` sandboxes & worktrees + 19-tool MCP (CI-verified on Apple Silicon), zero-FUSE CLI (`plyfs inspect` / `ls` / `cat` / `doctor`), and C/C++ SDK (`libplyfs.dylib` + pure-MIT backends). *(Kext-less Apple `FSKit` system mount planned for Wave-2.)*

`plyfs` provides a cross-platform multi-FS VFS abstraction layer (`plyfs::plyfs`) backed by **26,000+ LOC of from-scratch pure-MIT C++17 container & filesystem parsers** (zero `libguestfs` or external archive-CLI wrapping), unified Windows FUSE (`WinFsp` / `Dokany 2` / driverless `ProjFS`) & Linux `FUSE3` CLI (`plyfs` / `plyfs.exe`), stable C11 ABI (`plyfs_c.h`), dynamic backend plugin loading, path sanitization (`is_safe_vfs_entry_name` / `sanitize_relative_vfs_path`), symlink containment (`RejectEscape`), and chunked LRU caching (`CachedPosixFsOps`).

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
| **`plyfs` Open Source (MIT)** | MIT / Permissive | GitHub Releases (`.exe` / `-mit-0.5.5`), Scoop, `.deb`/`.rpm`/`.apk`, macOS Universal `.tar.gz` | Pure-MIT SDK + CLI (`plyfs` / `plyfs-inspect` / `plyfs-sshfs` / `cowgit` / `git-cow`) + `FuseOpsAdapter` + Windows ProjFS (auto-drive `X:`) / Linux FUSE3 + 26+ MIT engines (`plyfs-backends`) |
| **`plyfs` Open Source (Full GPLv3)** | GPLv3 / GPLv2+ / LGPLv3 | GitHub Releases (`-full-gpl-0.5.5` & plugin pack) | Assembled in Release CI from `plyfs-plugins-gpl` (no GPL `.gitmodules` in `plyfs`!): WinFsp, Dokany 2, static MSVC `dwarfs.dll`, `ntfs-3g`, `fuse2fs` |
| **Desktop GUI & Solid-Archive Engine** *(In Development)* | Roadmap | Website / Releases *(upcoming)* | Visual mount manager and fast random-read engine for large solid archives (7z / RAR5 / Zstd seekable) |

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
| Seekable Zstd (`.zst` random-access block) | `plyfs-backends` (`virtual_disk_container`) | MIT | Win / Linux / macOS | Beta |
| GPT / MBR Partition Tables | `plyfs-backends` (`partition_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Android Sparse Image | `plyfs-backends` (`android_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| Android `super` Dynamic Partition | `plyfs-backends` (`android_container`) | MIT | Win / Linux / macOS | **Fuzzed** (1M libFuzzer) |
| FAT32 / FAT16 (writable) | `plyfs-backends` (`fat`) | MIT | Win | Beta |
| SquashFS | `plyfs-backends` (`squashfs` + `libsquash`) | MIT + BSD-2-Clause / Unlicense | Win | Beta |
| ZIP (`Store`/`Deflate` lazy checkpoints/`Zstd`, ZIP64, `0x7075` UTF-8) | `plyfs-backends` (`zip_fs`) | MIT | Win / Linux / macOS | Beta |
| TAR / `.tar.{gz,zst,xz,bz2}` / BZip2-ZIP | `plyfs-backends` (`archive_basic`) | MIT | Win | Beta |
| SFTP / SSHFS (`sftp://`, `plyfs sshfs`) | `plyfs-backends` (`sftp-backend` + `libssh2`) | MIT (+ BSD-3-Clause `libssh2` / Apache-2.0 OpenSSL) | Win (CLI) / POSIX (SDK) | Beta |
| HTTP/HTTPS Range Remote Block (3-tier `sparse`/`none`/`full` cache) | `plyfs-backends` (`http_range_port`) | MIT | Win / Linux / macOS | Beta |
| LUKS2 / BitLocker / VeraCrypt | `plyfs-backends` (`encrypted_container`) | MIT (+ optional OpenSSL) | Win | Experimental |
| Git Object / Pack Tree | `plyfs-backends` (`git-backend`) | MIT | Win / Linux | Beta |
| DwarFS (`.dwarfs`) | `plyfs-plugins-gpl` (`dwarfs-backend`) | MIT bridge + GPL-3.0-or-later `dwarfs.dll` | Win | Beta |
| NTFS (`ntfs-3g`) | `plyfs-plugins-gpl` (`ntfs-backend`) | GPL-2.0-or-later | Win | Beta |
| Ext4 (`fuse2fs` / `e2fsprogs`) | `plyfs-plugins-gpl` (`fuse2fs-backend`) | GPL-2.0-or-later | Win | Beta |
| WinFsp / Dokany Frontends | `plyfs-plugins-gpl` | GPL-3.0 + FLOSS / LGPL-3.0 | Win | Beta |

> **Maturity criteria**: **Fuzzed** marks parsers that passed 1,000,000 Clang 19 `libFuzzer + ASan/UBSan` mutations without crashes or UB (`20M` total runs).

### Archive Performance Expectations & Format Guidance

- **Random-read performance hierarchy**: Native block/filesystem images (`SquashFS`, `EROFS`, `ISO9660`, `WIM`, `QCOW2`, `VHDX`, `DMG`, `DwarFS`) ≈ native disk random access `>>` uncompressed `TAR` / `Store ZIP` `>` `Deflate ZIP` (on-demand lazy checkpoints in `ZipFs`, local or over HTTP Range) `>` solid streams (`.tar.gz` / `.tar.zst` / `.tar.xz` / `.tar.bz2`).
- **3-tier HTTP(S) cache & O(1) memory**: Remote HTTP(S) ZIPs and disk images default to `--http-cache sparse` (caches only touched byte ranges with `If-Range` / head-tail validation and hole-punching), `--http-cache none` (strict zero disk writes for fast LANs), or `--http-cache full` / `--fallback-download` for servers without HTTP Range. Local `.tar.{gz,zst,xz,bz2}` `<= 64 MiB` cache in bounded memory, while larger solid streams switch automatically to O(1)-memory sequential streaming.
- **Convert large or solid archives for instant random reads**:
```bash
mksquashfs <dir> out.squashfs -comp zstd     # Recommended pure-MIT compressed random-read FS
mkfs.erofs -zlz4hc out.erofs <dir>           # Alternative pure-MIT read-only compressed FS
mkdwarfs -i <dir> -o out.dwarfs              # High compression + random access (Full-GPL build)
7z a -tzip -mx=0 out.zip <dir>               # Uncompressed Store ZIP (instant random seeks)
tar -cf out.tar -C <dir> .                   # Uncompressed TAR (instant random seeks)
```

## Build & Install

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix /usr/local
```

Runtime packages (MIT & Full-GPL builds available in [**Releases**](https://github.com/plyfs/plyfs/releases)):

> **Which Windows edition should I pick?** Choose **MIT** for zero-driver `inspect`/`ls`/`cat` and built-in Windows ProjFS read-only directory mounts (SquashFS, EROFS, ISO, WIM, Ext2/3/4 RO, ZIP, VHDX, etc.). Choose **Full Desktop (GPLv3)** if you need `--cow` / `--rw` mounts, WinFsp / Dokany 2 drive-letter frontends, or `.dwarfs`, `ntfs-3g`, and writable `ext4` (`fuse2fs`) plugins.

- **Windows 10 1809+ / 11 (MIT)**: `plyfs-setup-0.5.5-x64.exe` wizard installer, `irm https://plyfs.github.io/install.ps1 | iex`, `scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`, or portable `plyfs-windows-x64-mit-0.5.5.zip`
- **Windows 10 1809+ / 11 (Full Desktop / GPLv3)**: `irm https://plyfs.github.io/install-full.ps1 | iex` (launches `plyfs-setup-0.5.5-x64.exe` with WinFsp 2.2 + GPL plugins pre-selected), or portable `plyfs-windows-x64-full-gpl-0.5.5.zip` (with static MSVC `dwarfs.dll`)
- **Linux (`glibc >= 2.28` / `static`, MIT)**: `curl -fsSL https://plyfs.github.io/install.sh | sh` (auto-detects `glibc` or falls back to `static`), `.deb` / `.rpm` / `.apk`, or portable `plyfs-linux-mit-0.5.5-{x86_64,aarch64}-{glibc,static}.tar.gz`
- **macOS `13.0+` Universal (`arm64` + `x86_64`, MIT)**: `brew install plyfs/tap/plyfs` (or `plyfs/tap/cowgit`), `curl -fsSL https://plyfs.github.io/install.sh | sh`, or `plyfs-macos-mit-0.5.5-universal.tar.gz`

## 2-Line Compound Image Playground (14 KB Demo)

This repo bundles [`assets/demo-qcow2-iso.qcow2`](assets/demo-qcow2-iso.qcow2) (`QCOW2 v3 -> GPT -> ISO9660`). With `plyfs` installed:

```bash
plyfs inspect assets/demo-qcow2-iso.qcow2           # Windows / Linux / macOS (zero driver/FUSE needed)
plyfs mount assets/demo-qcow2-iso.qcow2 /tmp/mnt    # Linux FUSE3 (auto-creates mountpoint & picks #part=1)
```

## Developer Guide (5 Ways to Embed or Extend)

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

### 4. Python SDK (`bindings/python`, Zero-Compiler `ctypes`)

Read 28+ formats directly without drivers (`plyfs.open`) or mount custom filesystems (`plyfs.SimpleFS` / `fusepy` compat) and remote HTTP ZIPs (`plyfs.mount`) across Windows (`WinFsp` / `Dokan` / `ProjFS`) and Linux (`FUSE3`) via the unified UTF-8 C11 ABI (`<vfsbridge/plyfs_vfs_c.h>`). See [`bindings/python/README.md`](bindings/python/README.md):

```python
import plyfs

with plyfs.open("https://example.com/dataset.zip", cache="sparse") as vfs:
    print(vfs.listdir("/"), vfs.read_text("/readme.txt"))
```

### 5. Drop-in Linux FUSE2/FUSE3 & Userspace `/dev/fuse` 7.31 (`plyfs::fuse3` / `pkg-config fuse3`)

Compile standard C99/C++ Linux FUSE filesystems (High-level FUSE3 `<fuse3/fuse.h>`, legacy FUSE2 `FUSE_USE_VERSION 26`, and Low-level `<fuse3/fuse_lowlevel.h>`) with zero `#ifdef _WIN32` and mount them across Windows (`WinFsp` / `Dokan` / `ProjFS`), Linux (`FUSE3`), and macOS (kext-less loopback `NFSv3`), or attach any external `/dev/fuse` 7.31 wire daemon via `fusewire://host:port`. See [`examples/fuse3-dropin/README.md`](examples/fuse3-dropin/README.md):

```cmake
find_package(plyfs-sdk REQUIRED CONFIG)
add_executable(my_fuse_fs main.c)
target_link_libraries(my_fuse_fs PRIVATE plyfs::fuse3)
```

```bash
PKG_CONFIG_PATH="<prefix>/lib/pkgconfig" pkg-config --cflags --libs fuse3   # or `fuse` for FUSE2
```

## Release verification & Code signing policy

Official releases are built publicly via GitHub Actions from tagged commits and include `.sha256` verification sidecars. **Windows binaries are currently unsigned** (Windows SmartScreen may display an "Unknown publisher" notice on first run; you can verify `.sha256` checksums against the CI logs or build from source). We plan to reapply for free OSS code signing once the project reaches broader community adoption.

- **Committers and reviewers**: [PlyFS Members](https://github.com/orgs/plyfs/people) (`@nieyuanhong`)
- **Approvers**: [PlyFS Owners](https://github.com/orgs/plyfs/people?query=role%3Aowner) (`@nieyuanhong`)
- **Privacy policy**: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. Full policy: [SECURITY.md](SECURITY.md#code-signing--release-verification-policy).

## Vote on the Wave-2 Roadmap

With **CowGit + 11-tool Agent MCP**, **Native Win32 Settings UI**, **Seekable Zstd**, and **Modern SFTP/SSHFS** now shipped in **`v0.4.0`**, what should we prioritize next: **PlyFS Desktop GUI**, **macOS kext-less Apple `FSKit` mounting**, **solid-archive (`7z` / `RAR5`) fast random-read**, or **more writable filesystems**? Join the pinned polls in GitHub Discussions!
