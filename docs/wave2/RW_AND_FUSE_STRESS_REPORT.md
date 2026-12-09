# PlyFS 可写后端与虚拟 Linux FUSE 实机压测与场景组合报告

> 测试环境：Windows x64（WinFsp + Dokany 2 + Windows ProjFS 实机驱动同时可用）  
> 测试脚本：[`tools/verify_rw_and_fuse_stress_matrix.py`](../../tools/verify_rw_and_fuse_stress_matrix.py)  
> 结论：**16 / 16 实机压测与排列组合场景全部通过**，并在首轮压测中暴露并根因修复了 **3 个单元测试未覆盖的真实生产缺陷**。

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
   - 可写虚拟磁盘 + 文件系统：动态 VHDX 1.0 容器内嵌 FAT32（`fat32_in_vhdx_rw`，含卸载后二次挂载持久化验证）
   - Drop-in Linux FUSE 3 / FUSE 2：`passthrough_fuse3`（高阶 API）、`memfs_ll_fuse3`（低阶多线程 API）、`hello_fuse2`（FUSE2 兼容层）
   - 跨进程 FUSE Wire 协议：`plyfs mount --direct --rw fusewire://...` 驱动纯 Python Linux FUSE 守护进程
3. **挂载模式与护栏**：`--rw`（直接落盘）、`--cow`（下层隔离、上层写）、默认只读（阻断写入）、只读容器 `qcow2` 的 `--rw` 快速拒绝护栏
4. **真实业务负载**：
   - **Unicode 文件名与嵌套目录**：中文 / 日文 / emoji / 空格路径读写与重命名
   - **SQLite3 真实事务**：建表、批量写入、事务回滚/提交、`PRAGMA integrity_check`（172 行校验）
   - **Git 真实仓库全流程**：在挂载目录子目录 `repo/` 内执行 `git init` → `git add` → 2 次 `git commit` → `git diff` → `git status`
   - **多线程并发 I/O**：4 线程 / 6 线程混合创建、写入、读取、删除
   - **大文件吞吐与完整性**：2 MiB / 4 MiB / 8 MiB 连续读写测速 + SHA-256 端到端校验

---

## 3. 16 组实机测试结果明细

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

---

## 4. 压测捕获并修复的 3 个生产缺陷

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
