# PlyFS 可写后端与虚拟 Linux FUSE 实机压测与场景组合报告

> 测试环境：Windows x64（WinFsp + Dokany 2 + Windows ProjFS 实机驱动同时可用；Full 模式启用 `fuse2fs-backend.dll` 与 `ntfs-backend.dll`）  
> 测试脚本：[`tools/verify_rw_and_fuse_stress_matrix.py`](../../tools/verify_rw_and_fuse_stress_matrix.py)（支持 `--only M6-NTFS` 等分组筛选）  
> 结论：**31 / 31 实机压测、ext4/NTFS 可写镜像、崩溃恢复与排列组合场景全部通过**，累计在实机压测与上游原版 FUSE3 实战编译中捕获并根因修复 **5 类真实生产缺陷 / 头文件缺口**。

---

## 1. 复现方式

```powershell
# 若使用 MSYS2 MinGW64 构建，将 MinGW bin 注入 PATH 或设置 PLYFS_MINGW_BIN
$env:PLYFS_MINGW_BIN = "C:\DevTools\Tools\msys64\mingw64\bin"
python tools/verify_rw_and_fuse_stress_matrix.py
```

同步回归的核心 CTest 用例（7/7 通过）：

```powershell
ctest --test-dir build --output-on-failure -R "test_overlay_meta_cache|fastfs_layer_boundary|test_writable_backends_and_vhdx|test_fat_backend|test_zip_deflate_checkpoint|test_fuse_wire_engine|test_fuse3_dropin_abi"
```

---

## 2. 场景排列组合维度

测试覆盖了 **前端 × 后端 × 挂载模式 × 真实应用负载** 四个正交维度：

1. **Windows 挂载前端**：`winfsp`、`dokan`（Dokany 2）、`projfs`（Windows Projected File System）
2. **后端与协议**：
   - 可写归档：纯 MIT 可写 `ZipFs`（含已有条目读写、0 条目空 ZIP 创建与写回、ZIP 完整性校验）
   - 可写虚拟磁盘 + 文件系统：动态 VHDX 1.0 容器内嵌 FAT32（`fat32_in_vhdx_rw`）、原生可写 ext4（`ext4_rw`，`fuse2fs-backend.dll`）、动态 VHDX 内嵌 ext4（`ext4_in_vhdx_rw`）、原生可写 NTFS 镜像（`ntfs_rw`，`ntfs-backend.dll`）及动态 VHDX 内嵌 NTFS（`ntfs_in_vhdx_rw`），均含卸载后二次挂载持久化验证
   - Drop-in Linux FUSE 3 / FUSE 2：`passthrough_fuse3`（高阶 API）、`memfs_ll_fuse3`（低阶多线程 API）、`hello_fuse2`（FUSE2 兼容层）
   - 跨进程 FUSE Wire 协议：`plyfs mount --direct --rw fusewire://...` 驱动纯 Python Linux FUSE 守护进程
3. **挂载模式与护栏**：`--rw`（直接落盘）、`--cow`（下层隔离、上层写）、默认只读（阻断写入）、只读容器 `qcow2` 的 `--rw` 快速拒绝护栏
4. **真实业务负载**：
   - **Unicode 文件名与嵌套目录**：中文 / 日文 / emoji / 空格路径读写与重命名
   - **SQLite3 真实事务**：建表、批量写入、事务回滚/提交、`PRAGMA integrity_check`（172 行校验）
   - **Git 真实仓库全流程**：在挂载目录子目录 `repo/` 内执行 `git init` → `git add` → 2 次 `git commit` → `git diff` → `git status`
   - **多线程并发 I/O**：4 线程 / 6 线程混合创建、写入、读取、删除
   - **大文件吞吐与完整性**：2 MiB / 4 MiB / 8 MiB 连续读写测速 + SHA-256 端到端校验

   - **破坏性崩溃恢复与规模压测**：写入风暴中途 `TerminateProcess`（`kill -9`）强杀（ZIP 5 轮连杀 + 残留临时文件自清理、VHDX+FAT32 写 2 MiB 中途强杀、ext4 写 2 MiB + 30 文件中途强杀），以及 `zip_rw` 1,000 小文件 / 20 目录提交压测

---

## 3. 31 组实机测试结果明细

### 3.1 基础读写、虚拟 FUSE 与隔离矩阵（M1–M3，16 / 16 通过）

| 分组 | 测试场景 | 耗时 | 实测数据与验证结果 | 状态 |
| :--- | :--- | ---: | :--- | :---: |
| M1-RW | `zip_rw[winfsp]` (Unicode+SQLite+Git+2MiB) | 1.75s | `entries=66 testzip=OK`；SQLite `rows=172 integrity=ok`；Git 2 commits + diff；2MiB 写 `592.2 MB/s` / 读 `36.9 MB/s` | PASS |
| M1-RW | `zip_rw[dokan]` (Unicode+SQLite+Git+2MiB) | 5.07s | `entries=66 testzip=OK`；SQLite `rows=172 integrity=ok`；Git 2 commits + diff；2MiB 写 `29.7 MB/s` / 读 `603.5 MB/s` | PASS |
| M1-RW | `empty_zip_rw[winfsp]` | 0.24s | 0 条目空 ZIP 写入、卸载并重新校验通过 | PASS |
| M1-RW | `empty_zip_rw[dokan]` | 4.13s | 0 条目空 ZIP 写入、卸载并重新校验通过 | PASS |
| M1-RW | `fat32_in_vhdx_rw[winfsp]` (4MiB+remount) | 1.34s | 卸载重挂持久化 + SHA-256 一致；4MiB 写 `14.0 MB/s` / 读 `39.8 MB/s` | PASS |
| M1-RW | `fat32_in_vhdx_rw[dokan]` (4MiB+remount) | 10.80s | 卸载重挂持久化 + SHA-256 一致；4MiB 写 `10.1 MB/s` / 读 `24.9 MB/s` | PASS |
| M1-FUSE | `passthrough_fuse3[winfsp]` (SQLite+Git+8MiB) | 2.57s | SQLite `rows=172 integrity=ok`；Git 2 commits + diff；8MiB 写 `1173.1 MB/s` / 读 `991.1 MB/s` | PASS |
| M1-FUSE | `passthrough_fuse3[dokan]` (SQLite+Git+8MiB) | 4.49s | SQLite `rows=172 integrity=ok`；Git 2 commits + diff；8MiB 写 `586.4 MB/s` / 读 `670.3 MB/s` | PASS |
| M1-FUSE | `memfs_ll_fuse3[winfsp]` (6T MT + 2MiB) | 0.65s | 6T 180 ops (`358 ops/s`)；2MiB 写 `196.5 MB/s` / 读 `330.3 MB/s` | PASS |
| M1-FUSE | `memfs_ll_fuse3[dokan]` (6T MT + 2MiB) | 4.28s | 6T 180 ops (`1216 ops/s`)；2MiB 写 `207.7 MB/s` / 读 `276.7 MB/s` | PASS |
| M1-WIRE | `plyfs_cli_fusewire[winfsp]` (4T + 4MiB) | 0.48s | 4T 100 ops (`328 ops/s`)；4MiB 写 `67.1 MB/s` / 读 `166.2 MB/s` | PASS |
| M1-WIRE | `plyfs_cli_fusewire[dokan]` (4T + 4MiB) | 4.69s | 4T 100 ops (`1038 ops/s`)；4MiB 写 `165.2 MB/s` / 读 `365.2 MB/s` | PASS |
| M2-STRESS | `zip_rw_concurrent_4T[winfsp]` | 0.53s | 4T 100 ops (`223 ops/s`)；`committed_entries=22 testzip=OK` | PASS |
| M3-MATRIX | `zip RO vs COW isolation [winfsp]` | 0.16s | RO 阻断写入；COW 隔离到 upper；原 ZIP SHA-256 零变动 | PASS |
| M3-MATRIX | `qcow2 --rw guard vs --cow [winfsp]` | 0.11s | `--rw` 快速拒绝；`--cow` 正常挂载与隔离 | PASS |
| M3-MATRIX | `hello_fuse2` across `[winfsp, dokan, projfs]` | 5.67s | 同一 FUSE2 可执行程序跨三前端挂载读取全通过 | PASS |

### 3.2 原生 ext4 与 VHDX 内嵌 ext4 实机可写验证（M4-EXT4，5 / 5 通过）

| 分组 | 测试场景 | 耗时 | 实测数据与验证结果 | 状态 |
| :--- | :--- | ---: | :--- | :---: |
| M4-EXT4 | `ext4_rw[winfsp]` (Unicode+SQLite+Git+4MiB+remount) | 3.11s | 卸载重挂持久化 + SQLite 复检 `ok`；Git 2 commits + diff；4MiB 写 `48.4 MB/s` / 读 `107.8 MB/s` | PASS |
| M4-EXT4 | `ext4_in_vhdx_rw[winfsp]` (4MiB+remount) | 1.17s | 动态 VHDX+ext4 重挂持久化 + SHA-256 一致；4MiB 写 `49.6 MB/s` / 读 `90.8 MB/s` | PASS |
| M4-EXT4 | `ext4_rw[dokan]` (Unicode+SQLite+Git+4MiB+remount) | 13.40s | 卸载重挂持久化 + SQLite 复检 `ok`；Git 2 commits + diff；4MiB 写 `35.5 MB/s` / 读 `71.7 MB/s` | PASS |
| M4-EXT4 | `ext4_in_vhdx_rw[dokan]` (4MiB+remount) | 12.25s | 动态 VHDX+ext4 重挂持久化 + SHA-256 一致；4MiB 写 `51.6 MB/s` / 读 `87.5 MB/s` | PASS |
| M4-EXT4 | `ext4 RO vs COW isolation [winfsp]` | 3.19s | RO 阻断写入；COW 隔离到 upper；原 `.ext4` 镜像 SHA-256 零变动 | PASS |

### 3.3 破坏性崩溃恢复与千文件压测（M5-CRASH，4 / 4 通过）

| 分组 | 测试场景 | 耗时 | 实测数据与验证结果 | 状态 |
| :--- | :--- | ---: | :--- | :---: |
| M5-CRASH | `zip_rw 5x kill -9 storm + stale tmp sweep` | 2.70s | 5 轮并发写入中途 `TerminateProcess`（79 次写入），每轮 `testzip=OK` 且基线完好；重挂后自动清理残留 `.plyfs-tmp.*` 至 `0` | PASS |
| M5-CRASH | `zip_rw 1000 small files stress [winfsp]` | 27.85s | 1,000 个小文件 / 20 目录提交 `testzip=OK`（逐关闭立即落盘保障强一致，批量写入后续可按需加防抖提交） | PASS |
| M5-CRASH | `fat32_in_vhdx_rw mid-write kill -9 recovery` | 2.10s | 写 2 MiB 中途 `kill -9` 后重挂：已提交 1 MiB SHA-256 完好，崩溃后新写入可正常持久化 | PASS |
| M5-CRASH | `ext4_rw mid-write kill -9 recovery` | 0.97s | 写 2 MiB + 30 文件中途 `kill -9` 后重挂：已提交 1 MiB SHA-256 完好，崩溃后新写入可正常持久化 | PASS |

### 3.4 原生 NTFS 镜像与 VHDX 内嵌 NTFS 实机可写验证（M6-NTFS，6 / 6 通过）

| 分组 | 测试场景 | 实测数据与验证结果 | 状态 |
| :--- | :--- | :--- | :---: |
| M6-NTFS | `ntfs_rw[winfsp]` (Unicode+SQLite+Git+4MiB+remount) | 重挂后 SQLite `integrity=ok`；Git 2 commits + diff；4MiB 写 `1505.1 MB/s` / 读 `1121.9 MB/s` | PASS |
| M6-NTFS | `ntfs_rw[dokan]` (Unicode+SQLite+Git+4MiB+remount) | 重挂后 SQLite `integrity=ok`；Git 2 commits + diff；4MiB 写 `539.7 MB/s` / 读 `752.1 MB/s` | PASS |
| M6-NTFS | `ntfs_in_vhdx_rw[winfsp]` (4MiB+remount) | 动态 VHDX+NTFS 重挂持久化 + SHA-256 一致；4MiB 写 `717.3 MB/s` / 读 `1045.0 MB/s` | PASS |
| M6-NTFS | `ntfs_in_vhdx_rw[dokan]` (4MiB+remount) | 动态 VHDX+NTFS 重挂持久化 + SHA-256 一致；4MiB 写 `469.1 MB/s` / 读 `811.0 MB/s` | PASS |
| M6-NTFS | `ntfs RO vs COW isolation [winfsp]` | RO 阻断写入；COW 隔离到 upper；原 `.ntfs` 镜像 SHA-256 零变动 | PASS |
| M6-NTFS | `ntfs_rw mid-write kill -9 recovery` | 写 2 MiB 中途 `kill -9` 后重挂：已提交 1 MiB SHA-256 完好，崩溃后新写入正常持久化 | PASS |

---

## 4. 压测捕获并修复的 4 个生产缺陷

首轮压测结果为 `12 / 16`，直接暴露出 3 个隐藏在真实驱动交互中的高价值缺陷，全部完成根因定位与修复后达到 `16 / 16`：

### 缺陷 1：WinFsp `CbFlush` 未回填 `file_info` + `CbRead` 未返回 `STATUS_END_OF_FILE`
- **现象**：SQLite3 在 `zip_rw[winfsp]` 与 `passthrough_fuse3[winfsp]` 上触发 `DatabaseError: database disk image is malformed`（Dokany 正常）。
- **根因**：WinFsp 内核在 `FlushFileBuffers` 回调 `CbFlush` 时将 `[out] FSP_FSCTL_FILE_INFO *file_info` 清零传入并写回 FCB 缓存；此前 `CbFlush` 直接返回 `STATUS_SUCCESS` 未回填，导致文件刷新后内核记录的 `FileSize` 归零。同时 `CbRead` 读至 EOF 返回 `STATUS_SUCCESS + 0 bytes` 而非 `STATUS_END_OF_FILE`。
- **修复仓库**：`plyfs-plugins-gpl`（`src/frontends/winfsp/winfsp_adapter.cpp`）。

### 缺陷 2：动态 VHDX 扩容写入后卸载前立即回读越界
- **现象**：`fat32_in_vhdx_rw` 在 WinFsp 与 Dokany 上写入 4 MiB 后立即读取失败（`Errno 22` / `Errno 13`）。
- **根因**：`FileBlockImagePort::pwrite()` 超越当前 EOF 写入后未更新缓存的 `size_`，而 `VhdxBlockImagePort::pread()` 用旧 `inner_->size()` 做越界检查，拦截了新分配的动态块。
- **修复仓库**：`plyfs-backends`（`src/backends/common/block_image_port.cpp`、`src/backends/common/virtual_disk_container.cpp`）。

### 缺陷 3：WinFsp `CaseSensitiveSearch=0` 卷上子目录 CWD 相对路径在大小写敏感后端失效
- **现象**：在 `zip_rw[winfsp]` 的小写子目录 `repo/` 内执行 `git status` 报错 `fatal: unknown error occurred while reading the configuration files`、`cmd /c type .git\config` 与 `os.stat(".git")` 均报找不到文件，但在挂载根或全大写目录 `REPO/` 内正常。
- **根因**：WinFsp 驱动在 `CaseSensitiveSearch=0` 卷上会将进程 CWD（`RelatedFileObject`）拼出的路径前缀大写化（如 `\REPO\.git\config`），而 `ZipFs` / `TarFs` / `Ext4` / `MemFs` 等大小写敏感后端无法命中 `REPO`，且 RO 模式下还会污染 `OverlayMetaCache` 负缓存。
- **修复仓库**：`plyfs-plugins-gpl`（`src/frontends/common/overlay_meta_cache.h`、`src/frontends/winfsp/winfsp_adapter.h`、`src/frontends/winfsp/winfsp_adapter.cpp`），为存在非 NTFS 后端的挂载实例增加带 `dir_case_cache` O(1) 前缀缓存的大小写无关路径还原（纯 NTFS 卷零额外开销）。

### 缺陷 4：可写 `ZipFs` 崩溃后遗留 `.plyfs-tmp.*` 临时大文件 + Windows 替换瞬态共享冲突
- **现象**：在 5 轮并发写入中途 `kill -9` 压测中，虽然目标 `.zip` 始终保持原子完整（`testzip=OK`），但进程被强杀在临时包写入阶段时，会永久遗留与整个压缩包等大的 `<name>.zip.plyfs-tmp.<seq>` 孤儿文件；同时纯序数命名存在跨进程碰撞风险，Windows 下 `MoveFileExW` 若遇杀软/索引器瞬态占用也会直接失败。
- **修复仓库**：`plyfs-backends`（`src/backends/zip/zip_fs.cpp`），改为 `.<pid>.<seq>` 命名隔离、可写打开时自动清扫上一次崩溃遗留的可删除 `.plyfs-tmp.*` 孤儿文件，并为 Windows `MoveFileExW` 增加针对 `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED` 的有界退避重试。

---

## 5. 真实上游 Linux FUSE 源码“0 改动编译 + 实机挂载”检验

使用上游原版 `libfuse 3.16.2`（`example/*.c`，零行改动）及 2 个第三方 GitHub 开源 FUSE 仓库，仅传入 `-I include/plyfs_fuse3 -I src libplyfs-sdk.dll.a` 直接用 MinGW `gcc` 编译并在 Windows 上实机挂载：

| 上游源码 / 外部仓库 | 0 改动编译 | 实机 Windows 挂载 | 说明与暴露的边界 |
| :--- | :---: | :---: | :--- |
| `libfuse 3.16.2 / example/hello.c` | **PASS** | **PASS** | 读出 `'Hello World!'` |
| `libfuse 3.16.2 / example/hello_ll.c` | **PASS** | **PASS** | 低阶 FUSE3 API，读出 `'Hello World!'` |
| `libfuse 3.16.2 / example/passthrough.c` | **PASS** | **PASS** | 配合 `PLYFS_POSIX_ROOT` 实现真实读写透传（创建/目录/写回宿主机全通） |
| `libfuse 3.16.2 / example/passthrough_fh.c` | **PASS** | 1 行 LLP64 后 **PASS** | 0 改动直接编译通过；上游第 133 行写了 Linux LP64 假定 `fi->fh = (unsigned long) d;`（Windows LLP64 下 32 位截断堆指针），仅将该强转改为 `(uintptr_t)` 后 `opendir`/`readdir`/`read_buf`/`write_buf`（`fuse_bufvec`）实机读写全通 |
| `libfuse 3.16.2 / example/notify_inval_inode.c` | **PASS** | **PASS** | 读出实时 `'The current time is ...'` |
| `libfuse 3.16.2 / example/null.c` | **PASS** | — | 首轮暴露 `#define stat plyfs_fuse_stat` 函数调用宏冲突与 `getuid/getgid` 缺失，修复头文件后 0 改动编过 |
| `libfuse 3.16.2 / example/printcap.c` | **PASS** | — | 首轮暴露缺失部分 `FUSE_CAP_*` 能力常量，补齐 `fuse_common.h` 后 0 改动编过 |
| 外部仓库 `fntlnz/fuse-example`（FUSE2） | **PASS** | **PASS** | 第三方 GitHub FUSE2 源码 0 改动编译并实机读出文件内容 |
| `libfuse 3.16.2 / example/notify_inval_entry.c` | **PASS** | **PASS** | 补齐 `SIGPIPE` 安全信号垫片后 0 改动编译，WinFsp 实机挂载目录项实时刷新（`Time_is_17h_37m_20s -> 22s`） |
| `libfuse 3.16.2 / example/invalidate_path.c` | **PASS** | **PASS** | 补齐 High-level 手动生命周期（`fuse_new`/`fuse_mount`/`fuse_loop`/`fuse_invalidate_path`）后 0 改动编译，WinFsp 实机挂载实时刷新 |
| `libfuse 3.16.2 / example/passthrough_ll.c` | **PASS** | **PASS** | 补齐统一 FD 表（`O_PATH`/`/proc/self/fd`/`AT_EMPTY_PATH`/`fdopendir`/`d_off`）、Low-level `write_buf` 与 `include/plyfs_linux_compat/` 后 **10/10 全线 0 改动编译**，WinFsp 实机读写/建目录/重命名落盘全通 |
| 外部仓库 `vasi/squashfuse 0.5.2`（`squashfuse_ll` + `squashfuse`） | **PASS** | **PASS** | 官方原版 tarball 0 行源码改动（`./configure` 自动识别 `fuse3 >= 3.2` / `pread` / `makedev` / `zstd`），双双编出 Low-level 多线程与 High-level 可执行文件，WinFsp 实机挂载真实 2 MiB Zstd `.squashfs` 镜像（UTF-8 中文路径 + SHA-256 逐字节一致） |
| 外部仓库 `mpartel/bindfs`（92 KB 中型项目） | 待验证 | — | 需补齐少量剩余 Autotools/POSIX 检查（下一阶段按需跟进） |

**实战中顺手修复的 3 处纯 FUSE3 头文件缺口**：
1. `include/plyfs_fuse3/plyfs_posix_win32.h`：补齐 `plyfs_fuse_stat(path, st)` 内联封装（修复 `#define stat plyfs_fuse_stat` 导致调用 `stat()` 报错）以及 `getuid`/`geteuid`/`getgid`/`getegid` 内联辅助。
2. `include/plyfs_fuse3/fuse3/fuse_common.h`：补齐标准 `libfuse3` 完整 `FUSE_CAP_*` 能力位宏定义。
3. `include/plyfs_fuse3/fuse3/fuse_lowlevel.h`：补齐 `fuse_lowlevel_notify_expire_entry`（4 参）转发。

