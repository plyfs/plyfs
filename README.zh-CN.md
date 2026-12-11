# plyfs（中文文档）

> 全平台多文件系统 VFS、Windows FUSE（`ProjFS` / `WinFsp` / `Dokany`）与 Linux `FUSE3` 统一入口 —— 压缩包、磁盘镜像与 28+ 文件系统免解压直接挂载

[English](README.md) | [中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

[官网](https://plyfs.github.io) | [命令行指南](docs/CLI.zh-CN.md) | [安全策略](SECURITY.md) | [贡献指南](CONTRIBUTING.md) | [更新日志](CHANGELOG.md)

当前下载版为 [v0.3.4](https://github.com/plyfs/plyfs/releases/latest)。0.3.5 候选版增加了可写镜像、C/Python SDK 和 13 工具 CowGit MCP 服务。

> **10 秒快速安装**（或直接前往 [**Releases**](https://github.com/plyfs/plyfs/releases) 同页下载 **MIT 纯净版** 与 **Full GPLv3 全能版**）：
> - Windows 10 1809+ / 11（完整桌面版，推荐：UAC 全局安装 + 预选 WinFsp 2.2 主引擎与 DwarFS/NTFS/Ext4 插件 + 右键“同目录挂载”与原生设置界面）：`irm https://plyfs.github.io/install-full.ps1 | iex`
> - Windows 10 1809+ / 11（纯 MIT 免 UAC 命令行版）：`irm https://plyfs.github.io/install.ps1 | iex`
> - Linux（`glibc >= 2.28` / 全静态 `static`）与 macOS `13.0+` Universal：`curl -fsSL https://plyfs.github.io/install.sh | sh`
> - macOS / Linuxbrew（Homebrew）：`brew install plyfs/tap/plyfs`（或 `brew install plyfs/tap/cowgit`）
> - Windows（Scoop）：`scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`
> - Windows（向导安装包）：下载 [**Releases**](https://github.com/plyfs/plyfs/releases) 中的 `plyfs-setup-0.3.4-x64.exe`
> - Ubuntu / Debian / RHEL / Alpine：`sudo apt install ./plyfs_0.3.4_amd64.deb` / `sudo dnf install ./plyfs-0.3.4-1.x86_64.rpm` / `sudo apk add --allow-untrusted ./plyfs-0.3.4-x86_64.apk`

![plyfs 实机演示（Animated WebP）](assets/demo-wave1.webp)

## 按场景直达（10 秒找到你的入口）

同一套轻量 VFS 内核，按具体使用场景提供专属页面、真实命令案例与实测对比：

| 使用场景 | 状态 | 一行示例命令 | 专属页面 |
|---|---|---|---|
| **大游戏与 Mod 整合包免解压挂载**（本地或远程 HTTP(S) `.zip` / `.iso` / `.dwarfs` / `.squashfs`，三档稀疏缓存 + COW 存档隔离） | **0.3.5 候选版** | `plyfs mount https://host/game.zip X: --cow ./save --http-cache sparse` | [**游戏挂载专题页**](https://plyfs.github.io/gaming/) |
| **Android 刷机包 / `super.img` 免解包直挂**（Sparse / `super` / EROFS / Ext4 / F2FS，无需 root） | **已就绪（`v0.3.4`）** | `plyfs inspect super.img` | [**Android ROM 专题页**](https://plyfs.github.io/android/) |
| **压缩包与虚拟机磁盘级联直挂**（`HTTP Range -> ZipFs / Seekable Zstd / QCOW2 / VHDX / DMG -> GPT -> APFS / Ext4 / ISO / WIM`） | **0.3.5 候选版** | `plyfs mount disk.qcow2#part=1 ./mnt` | [**镜像与归档专题页**](https://plyfs.github.io/archive-mount/) |
| **Windows 现代 SSHFS（`sftp://` / `plyfs sshfs`）**（WinFsp / Dokany + ProjFS 免驱自动盘符 `X:`，可选 `--rw` 可写，原生兼容 OpenSSH 9+） | **已就绪（`v0.3.4`）** | `plyfs sshfs user@host:/app X:` | [**SSHFS 使用指南**](https://plyfs.github.io/sshfs/) |
| **CowGit / AI Agent 零拷贝 CoW 沙盒与 Worktree**（`cowgit` / `git-cow`：跨 Win / Linux FUSE3 / macOS APFS 零拷贝共享 `node_modules`/`.venv` + 快照回滚 + 11 工具 MCP + `plyfs-cowgit` 插件） | **已就绪（`v0.3.4`）** | `cowgit run -- npm test` | [**CowGit 专题页**](https://plyfs.github.io/agents/) · [**设计文档**](docs/cowgit/DESIGN.md) · [**Agent 插件**](plugins/plyfs-cowgit/README.md) |
| **跨平台 VFS / FUSE SDK 与 Python 绑定**（统一 UTF-8 C11 ABI `plyfs_vfs_c.h`、Linux `PosixFsOps -> FUSE3` 桥、免编译 `bindings/python`：`plyfs.open` / `mount` / `SimpleFS` / `fusepy`） | **0.3.5 候选版** | `with plyfs.open("demo.qcow2") as fs:` | [**FUSE SDK 专题页**](https://plyfs.github.io/windows-fuse/) · [**Python SDK**](bindings/python/README.md) |

> **`v0.3.4` 系统支持矩阵与三端成熟度**：
> - **Windows 10 1809+ / Windows 11（`x64`）**：完整桌面可用版（智能驱动版本检测安装向导、原生 Win32 **PlyFS Settings** 设置面板 `plyfs settings` / `plyfs config`、资源管理器右键**同目录挂载**、统一 **`WinFsp 2.2 > Dokany 2 > ProjFS`** 优先级与受信任驱动 DLL 验签，提供 MIT 纯净版与内置静态 MSVC `dwarfs.dll` 的 Full-GPL 版）。*不支持 Windows 7 / 8 / 8.1。*
> - **Linux（`x86_64` / `arm64`）**：
>   - **`glibc >= 2.28`**（AlmaLinux 8 构建，覆盖 RHEL/Alma/Rocky 8–10、Ubuntu 20.04–24.04+、Debian 11–13、Fedora、Arch；提供 `.tar.gz`/`.deb`/`.rpm`）。
>   - **全发行版通用全静态版 `static`**（`*-static.tar.gz`，基于 `musl` 静态链接，`0` 个 `.so` 运行时依赖，实测可在裸 `busybox` 与 WSL2 Alpine 运行；`install.sh` 在老 `glibc < 2.28` 或缺少 `libfuse3.so.3` 时自动回退；提供 `.tar.gz`/`.apk`）。
>   - 内置 FUSE3 挂载（`plyfs mount`/`unmount`，自动选分区、自动建挂载点与 COW 覆盖层）、完整 `cowgit` FUSE3 沙盒与 Worktree（非 root 普通用户实测全通），以及免 FUSE 的 `plyfs inspect`/`ls`/`cat`/`doctor`。*注：非 root FUSE3 挂载仍需内核 `/dev/fuse` 与 `fusermount3`；`inspect`/`ls`/`cat` 无需任何 FUSE 依赖。*
> - **macOS `13.0+`（`Universal`：Apple Silicon `arm64` + Intel `x86_64`）**：完整原生 APFS `clonefile(2)` `cowgit` 沙盒/Worktree 与 11 工具 MCP（Apple Silicon CI 全通）、免 FUSE 命令行工具（`plyfs inspect`/`ls`/`cat`/`doctor`）+ C/C++ SDK（`libplyfs.dylib` + 纯 MIT 后端库）。*（免内核扩展的 Apple `FSKit` 系统挂载前端规划于 Wave-2。）*

`plyfs` 提供全平台多文件系统纯 MIT VFS 抽象层（`plyfs::plyfs`），底层由 **26,000+ 行从零自研的纯 MIT C++17 容器与文件系统解析器**驱动（非 `libguestfs` 或外部压缩命令行套壳），统一提供 Windows FUSE（`WinFsp` / `Dokany 2` / 免驱 `ProjFS`）与 Linux `FUSE3` 命令行（`plyfs` / `plyfs.exe`）、稳定 C11 ABI（`plyfs_c.h`）、动态插件加载器、路径安全净化（`is_safe_vfs_entry_name` / `sanitize_relative_vfs_path`）、Symlink 越狱拦截（`RejectEscape`）及分块 LRU 缓存（`CachedPosixFsOps`）。

## 架构分层与同类方案对比

```mermaid
flowchart LR
    App["应用 / 资源管理器 / plyfs CLI"] --> Core["PlyFS VFS 抽象层 + COW Overlay"]
    Core --> Win["Windows: ProjFS (MIT) / WinFsp (GPL) / Dokany 2 (LGPL)"]
    Core --> Posix["Linux FUSE3 + macOS 原生核心"]
    Core --> Chain["级联容器解析: HTTP Range -> QCOW2 / VHDX / DMG -> GPT / MBR"]
    Chain --> FS["28+ 引擎: APFS / Ext2-4 / EROFS / Btrfs / XFS / WIM / ISO / SquashFS / ZIP"]
```

| 方案 | 免解压直挂 | 内置 28+ 格式引擎 | 容器 + 分区级联穿透 | 许可物理隔离 | 支持平台 |
|---|---|---|---|---|---|
| **`plyfs`** | 是（按块/文件按需读） | **是**（`APFS` / `QCOW2` / `DMG` / `WIM` / `EROFS` / `SquashFS` / `ZIP`…） | **是**（`HTTP -> QCOW2 -> GPT -> FS`） | **是**（`MIT` 核心 vs 独立 `GPL` 插件） | Win / Linux / macOS |
| `7-Zip` / `WinRAR` | 否（依赖解包到临时盘） | 仅解压浏览 | 仅部分支持且需手工步进 | 闭源 / LGPL | Windows / CLI |
| 原生 `WinFsp` / `Dokany` | 仅驱动与 SDK（需自研 FS） | 否 | 否 | `GPLv3+FLOSS` / `LGPLv3` | 仅 Windows |
| `WSL2` / `libguestfs` | 需重型 VM 或 root loopback | 依赖 Linux 内核驱动 | 需手工拼 `qemu-nbd` + `losetup` | 混合（`GPLv2` VM） | Linux / WSL2 |
| `DwarFS` | 是（仅限 `.dwarfs` 格式） | 单一自定义压缩格式 | 否 | `GPLv3` | Linux / Win / macOS |

## 三类发行版边界说明

| 发行版 | 许可证 | 发布渠道 | 核心定位 |
|---|---|---|---|
| **`plyfs` 开源纯 MIT 版** | MIT / Permissive | GitHub Releases（`.exe` / `-mit-0.3.4`）、Scoop、`.deb`/`.rpm`/`.apk`、macOS Universal `.tar.gz` | 纯 MIT SDK + 统一 CLI（`plyfs` / `plyfs-inspect` / `plyfs-sshfs` / `cowgit` / `git-cow`）+ `FuseOpsAdapter` + ProjFS（自动盘符 `X:`）/ FUSE3 + 26+ 纯 MIT 引擎 |
| **`plyfs` 开源全能版（Full）** | GPLv3 / GPLv2+ / LGPLv3 | GitHub Releases（`-full-gpl-0.3.4` 与独立插件包） | 发布流水线按 tag 拉取 `plyfs-plugins-gpl` 拼装（**主仓无 `.gitmodules` 污染**）：含 WinFsp / Dokany 2 / 静态 MSVC `dwarfs.dll` / `ntfs-3g` / `fuse2fs` |
| **桌面管理界面与固实归档随机读** *(内部开发中)* | 路线规划 | 即将推出 | 图形化挂载管理及面向大体积固实压缩包（7z / RAR5 / Zstd seekable）的高速随机读引擎，正在开发中 |

## 28+ 格式与生态支持矩阵

| 格式 / 协议 | 所属仓 / 引擎 | 许可证 | 支持平台 | 成熟度 |
|---|---|---|---|---|
| VFS 路径净化与边界校验 | `plyfs` | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Apple APFS | `plyfs-backends`（`apfs`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Linux EROFS | `plyfs-backends`（`erofs`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Linux F2FS | `plyfs-backends`（`f2fs`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Linux Btrfs | `plyfs-backends`（`btrfs`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Linux XFS | `plyfs-backends`（`xfs`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Linux Ext2 / Ext3 / Ext4 只读 | `plyfs-backends`（`ext2`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| exFAT | `plyfs-backends`（`exfat`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| ISO 9660 / Joliet / Rock Ridge | `plyfs-backends`（`iso`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| UDF 1.02–2.60 | `plyfs-backends`（`udf`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Windows WIM | `plyfs-backends`（`wim`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Electron ASAR | `plyfs-backends`（`asar`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Apple UDIF DMG | `plyfs-backends`（`dmg_container`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| QEMU QCOW2 | `plyfs-backends`（`virtual_disk_container`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| VHD Fixed / Dynamic | `plyfs-backends`（`virtual_disk_container`） | MIT | Win / Linux / macOS | **Fuzzed**（2×1M libFuzzer） |
| VHDX | `plyfs-backends`（`virtual_disk_container`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Seekable Zstd（`.zst` 随机读块容器） | `plyfs-backends`（`virtual_disk_container`） | MIT | Win / Linux / macOS | Beta |
| GPT / MBR 分区表 | `plyfs-backends`（`partition_container`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Android Sparse 镜像 | `plyfs-backends`（`android_container`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| Android `super` 动态分区 | `plyfs-backends`（`android_container`） | MIT | Win / Linux / macOS | **Fuzzed**（1M libFuzzer） |
| FAT32 / FAT16（可写） | `plyfs-backends`（`fat`） | MIT | Windows | Beta |
| SquashFS | `plyfs-backends`（`squashfs` + `libsquash`） | MIT + BSD-2-Clause / Unlicense | Windows | Beta |
| ZIP（`Store` / `Deflate` 惰性检查点 / `Zstd`，ZIP64，`0x7075` UTF-8） | `plyfs-backends`（`zip_fs`） | MIT | Win / Linux / macOS | Beta |
| TAR / `.tar.{gz,zst,xz,bz2}` / BZip2-ZIP | `plyfs-backends`（`archive_basic`） | MIT | Windows | Beta |
| SFTP / SSHFS（`sftp://`、`plyfs sshfs`） | `plyfs-backends`（`sftp-backend` + `libssh2`） | MIT（+ BSD-3-Clause `libssh2` / Apache-2.0 OpenSSL） | Windows（CLI）/ POSIX（SDK） | Beta |
| HTTP/HTTPS Range 远程块设备（`sparse`/`none`/`full` 三档缓存） | `plyfs-backends`（`http_range_port`） | MIT | Win / Linux / macOS | Beta |
| LUKS2 / BitLocker / VeraCrypt | `plyfs-backends`（`encrypted_container`） | MIT（可选 OpenSSL） | Windows | Experimental |
| Git 对象/Pack 虚拟树 | `plyfs-backends`（`git-backend`） | MIT | Win / Linux | Beta |
| DwarFS（`.dwarfs`） | `plyfs-plugins-gpl`（`dwarfs-backend`） | MIT 桥接 + GPL-3.0 `dwarfs.dll` | Windows | Beta |
| NTFS（`ntfs-3g`） | `plyfs-plugins-gpl`（`ntfs-backend`） | GPL-2.0-or-later | Windows | Beta |
| Ext4（`fuse2fs`） | `plyfs-plugins-gpl`（`fuse2fs-backend`） | GPL-2.0-or-later | Windows | Beta |
| WinFsp / Dokan 挂载前端 | `plyfs-plugins-gpl` | GPL-3.0+FLOSS / LGPL-3.0 | Windows | Beta |

> **成熟度说明**：**Fuzzed** 仅授予实际完成 1,000,000 次 Clang 19 `libFuzzer + ASan/UBSan` 变异且 0 崩溃/0 UB 的解析器；其余按实测覆盖标为 `Beta` 或 `Experimental`。

### 压缩包性能预期与格式建议（物理边界说明）

- **随机读性能梯度**：原生块/文件系统镜像（`SquashFS` / `EROFS` / `ISO9660` / `WIM` / `QCOW2` / `VHDX` / `DMG` / `DwarFS`）≈ 原生磁盘随机读写 `>>` 未压缩 `TAR` / `Store ZIP` `>` `Deflate ZIP`（`ZipFs` 按需惰性检查点随机跳读，本地与 HTTP Range 均适用）`>` 固实流式 `.tar.{gz,zst,xz,bz2}`。
- **HTTP(S) 三档缓存与 O(1) 内存**：远程 HTTP(S) ZIP 与磁盘镜像默认 `--http-cache sparse`（仅按需稀疏缓存实际读取字节，带 `If-Range`/首尾指纹失效校验与空洞回收），也支持 `--http-cache none`（局域网严格 0 落盘）与 `--http-cache full` / `--fallback-download`（对不支持 Range 的服务器自动整包下载后挂载）。本地 `<= 64 MiB` 压缩 TAR 缓存于有界内存，超大固实流式归档自动切至 O(1) 内存顺序流式读取。
- **大包高频随机读推荐转换命令**：
```bash
mksquashfs <dir> out.squashfs -comp zstd     # 推荐：纯 MIT 高压缩比、接近原生随机读
mkfs.erofs -zlz4hc out.erofs <dir>           # 可选：纯 MIT 只读压缩文件系统镜像
mkdwarfs -i <dir> -o out.dwarfs              # 极高压缩比随机读（Full-GPL 版支持）
7z a -tzip -mx=0 out.zip <dir>               # 零压缩 Store ZIP（O(1) 并发随机读）
tar -cf out.tar -C <dir> .                   # 未压缩 TAR（O(1) 并发随机读）
```

## 构建与安装

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build && ctest --test-dir build --output-on-failure
cmake --install build --prefix /usr/local
```

完整运行时安装（[**Releases**](https://github.com/plyfs/plyfs/releases) 同页提供 MIT 与 Full-GPL 版）：
- **Windows 10 1809+ / 11（纯 MIT）**：安装向导 `plyfs-setup-0.3.4-x64.exe`、PowerShell（`irm https://plyfs.github.io/install.ps1 | iex`）、Scoop（`scoop bucket add plyfs https://github.com/plyfs/scoop-bucket && scoop install plyfs`）或便携包 `plyfs-windows-x64-mit-0.3.4.zip`；
- **Windows 10 1809+ / 11（Full GPLv3 全能版）**：`irm https://plyfs.github.io/install-full.ps1 | iex`（自动下载校验 `plyfs-setup-0.3.4-x64.exe` 并预选 WinFsp 2.2 + GPL 插件），或便携包 `plyfs-windows-x64-full-gpl-0.3.4.zip`（内置静态 MSVC `dwarfs.dll`）；
- **Linux（`glibc >= 2.28` / 全静态 `static`，纯 MIT）**：`curl -fsSL https://plyfs.github.io/install.sh | sh`（自动识别 `glibc` 或回退 `static`）、`.deb` / `.rpm` / `.apk` 或可重定位 `plyfs-linux-mit-0.3.4-{x86_64,aarch64}-{glibc,static}.tar.gz`；
- **macOS `13.0+` Universal（`arm64` + `x86_64`，纯 MIT）**：`brew install plyfs/tap/plyfs`（或 `plyfs/tap/cowgit`）、`curl -fsSL https://plyfs.github.io/install.sh | sh` 或 `plyfs-macos-mit-0.3.4-universal.tar.gz`。

## 两行命令体验复合镜像（仅 14 KB 示例包）

仓库自带 [`assets/demo-qcow2-iso.qcow2`](assets/demo-qcow2-iso.qcow2)（`QCOW2 v3 -> GPT -> ISO9660` 复合镜像），安装 `plyfs` 后即可零门槛试玩：

```bash
plyfs inspect assets/demo-qcow2-iso.qcow2           # Windows / Linux / macOS（免驱动/免 FUSE）
plyfs mount assets/demo-qcow2-iso.qcow2 /tmp/mnt    # Linux FUSE3（自动建目录并自动选 #part=1）
```

## 二次开发指引（5 种接入方式）

### 1. 50 行接入自定义只读文件系统（C++17）

继承 `plyfs::PosixFsOps`（仅用 UTF-8 `/` 路径，无需任何 Win32 类型），交给 `plyfs::PosixBackendAdapter` 适配并用 `find_package(plyfs REQUIRED)` 链接 `plyfs::plyfs`（完整可编译示例见 [`examples/custom-fs-plugin/minimal_fs_plugin.cpp`](examples/custom-fs-plugin/minimal_fs_plugin.cpp)）：

```cpp
#include <vfsbridge/posix_backend_adapter.h>

class MyRoFs final : public plyfs::PosixFsOps {
public:
    int stat(const char *path, plyfs::PosixStat *out) override;
    int open(const char *path, bool writable, void **fh) override;
    int read(void *fh, void *buf, size_t n, uint64_t off, size_t *got) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override;
    // 其余写接口返回 EROFS；is_readonly() 返回 true
};

plyfs::PosixBackendAdapter adapter(std::make_unique<MyRoFs>());
```

```cmake
find_package(plyfs REQUIRED CONFIG)
add_executable(my_vfs_plugin minimal_fs_plugin.cpp)
target_link_libraries(my_vfs_plugin PRIVATE plyfs::plyfs)
```

### 2. 纯 C11 / Rust / Go / Python FFI 嵌入（`<vfsbridge/plyfs_c.h>`）

零 C++ / `<windows.h>` 依赖，使用 `struct_size` + 版本协商安全打开注册实现：

```c
#include <vfsbridge/plyfs_c.h>

uint32_t abi = plyfs_abi_version();
plyfs_open_request_t req = {sizeof(req), abi, "my_impl", 0u, 0u, NULL};
plyfs_instance_t *inst = NULL;
if (plyfs_open_instance(&req, &inst) == PLYFS_OK) {
    /* 调用已协商能力的实例 */
    plyfs_instance_close(inst);
    plyfs_instance_release(inst);
}
```

### 3. 外部 GUI / Agent 控制面 SDK（`fastfs_control_sdk.h`）

链接 `plyfs-control-sdk.dll` 使用纯 C ABI 探测镜像层级或编排挂载生命周期：

```c
#include "control_sdk/fastfs_control_sdk.h"

fastfs_ctrl_client_config cfg;
fastfs_ctrl_client_config_init(&cfg);
fastfs_ctrl_client *client = fastfs_ctrl_client_create(&cfg);
char *json = NULL;
if (fastfs_ctrl_inspect(client, "assets/demo-qcow2-iso.qcow2", NULL, &json) == FASTFS_CTRL_OK) {
    /* 解析 inspect JSON */
    fastfs_ctrl_string_free(json);
}
fastfs_ctrl_client_destroy(client);
```

### 4. Python SDK（`bindings/python`，免编译 `ctypes`）

基于统一 UTF-8 C11 VFS/Mount ABI（`<vfsbridge/plyfs_vfs_c.h>`）与 Linux `PosixFsOps -> FUSE3` 桥接，提供免驱直读 28+ 格式（`plyfs.open`）、远程 HTTP ZIP / 本地镜像挂载（`plyfs.mount`）及 10 行自定义跨平台虚拟盘（`plyfs.SimpleFS` / `fusepy` 兼容层）。详见 [`bindings/python/README.md`](bindings/python/README.md)：

```python
import plyfs

with plyfs.open("https://example.com/dataset.zip", cache="sparse") as vfs:
    print(vfs.listdir("/"), vfs.read_text("/readme.txt"))
```

### 5. Linux FUSE2/FUSE3 无缝源码编译与用户态 `/dev/fuse` 7.31 引擎（`plyfs::fuse3` / `pkg-config fuse3`）

零 `#ifdef _WIN32` 直接编译标准 C99/C++ Linux FUSE 文件系统（High-level FUSE3 `<fuse3/fuse.h>`、FUSE2 `FUSE_USE_VERSION 26` 及 Low-level `<fuse3/fuse_lowlevel.h>`），一套源码直接挂载到 Windows（`WinFsp` / `Dokan` / `ProjFS`）、Linux（`FUSE3`）与 macOS（免 kext 本地 `NFSv3`），并支持通过 `fusewire://host:port` 接入 Go/Rust/Python 外部 `/dev/fuse` 7.31 协议守护进程。详见 [`examples/fuse3-dropin/README.md`](examples/fuse3-dropin/README.md)：

```cmake
find_package(plyfs-sdk REQUIRED CONFIG)
add_executable(my_fuse_fs main.c)
target_link_libraries(my_fuse_fs PRIVATE plyfs::fuse3)
```

```bash
PKG_CONFIG_PATH="<prefix>/lib/pkgconfig" pkg-config --cflags --libs fuse3   # FUSE2 项目使用 `fuse`
```

## 发行校验与代码签名策略

所有正式发行包均由公开 GitHub Actions 工作流从源码标签自动构建，并附带 `.sha256` 校验文件。**当前 Windows 二进制尚未加装代码签名**（首次运行可能触发 Windows SmartScreen“未知发布者”提示；你可以对照公开 CI 日志校验 `.sha256` 或直接从源码编译）。待社区规模进一步成长后，我们将再次申请开源代码签名。

- **Committers and reviewers**: [PlyFS Members](https://github.com/orgs/plyfs/people)（`@nieyuanhong`）
- **Approvers**: [PlyFS Owners](https://github.com/orgs/plyfs/people?query=role%3Aowner)（`@nieyuanhong`）
- **Privacy policy**：本程序不会向任何其他网络系统传输任何信息，除非由用户或安装/操作人员明确主动发起（例如用户显式传入 `http(s)://` 远程镜像地址，或在安装向导中主动勾选联网下载可选插件/驱动）。完整策略见 [SECURITY.md](SECURITY.md#code-signing--release-verification-policy)。

## 投票决定 Wave-2 优先方向

随着 **CowGit + 11 工具 Agent MCP**、**原生 Win32 设置面板**、**Seekable Zstd** 与 **现代 SFTP/SSHFS** 均已在 **`v0.3.4`** 正式落地，下一波你最希望优先推进 **PlyFS 桌面端 GUI**、**macOS 免内核扩展 Apple `FSKit` 原生挂载**、**固实压缩包（7z / RAR5）高速随机读**，还是更多可写文件系统支持？欢迎在 GitHub Discussions 置顶投票中表态！
