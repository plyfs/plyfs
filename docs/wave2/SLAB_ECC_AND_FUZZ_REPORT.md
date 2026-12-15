# PLYSLAB3 自愈纠错架构与 CowGit 全栈 Fuzz / 混沌测试报告

> 测试环境：Windows x64（WinFsp 实盘驱动 + MSYS2 MinGW64 GCC 16 / LLD 22）及 GitHub Actions 四平台 CI（`windows-latest`、`ubuntu-24.04`、`ubuntu-24.04-arm`、`macos-latest`）  
> 核心实现：[`src/unionfs/slab_ecc.h`](../../src/unionfs/slab_ecc.h)、[`src/unionfs/slab_backend.h`](../../src/unionfs/slab_backend.h)、[`src/unionfs/slab_backend.cpp`](../../src/unionfs/slab_backend.cpp)、[`src/cowgit/cowgit_main.cpp`](../../src/cowgit/cowgit_main.cpp)  
> 自动化测试：[`tests/test_slab_fuzz.cpp`](../../tests/test_slab_fuzz.cpp)、[`tests/test_slab_backend.cpp`](../../tests/test_slab_backend.cpp)、[`tools/verify_slab_ecc_and_cowgit_fuzz.py`](../../tools/verify_slab_ecc_and_cowgit_fuzz.py)  
> 结论：C++ 内核 Fuzz **69,160 / 69,160 项检查全过（0 失败，2.68s）**；10,000 文件 / `107.4 MiB` 规模与高死空间并发 Compact 浸泡压测 **14,988 / 14,988 项全过（6.21s，冷启动快 60.7x，81.1% 死空间在线回收零错误）**；Linux x64 & ARM64 **ASan + UBSan + LSan / TSan** 全程 **0 越界、0 泄漏、0 UB、0 数据竞争**；Windows 实盘 E2E Fuzz **Suite A+B / C / D / E / F（含 4 路并发工作树与 L2 `> 8 MiB` 大文件）全部通过**；四平台 GitHub Actions CI **4 / 4 全部绿灯**。

---

## 1. PLYSLAB3 自愈冗余架构与开销概览

| 保护层 | 物理位置与机制 | 容错上限 | 空间/性能开销 |
| :--- | :--- | :--- | :--- |
| **双槽位超级块** | 文件头 `128 B`：`Slot A [0..63]` 与 `Slot B [64..127]` 交替写入，各含魔数 `PLYSLAB3`、单调代次 `generation`、最新 Footer 偏移/长度、ECC 条带参数与独立 CRC32；带**防误清空安全阀**（拒绝盲目截断非空损坏 slab） | 任意单槽位全毁或半写撕裂，无损回退另一有效槽位；完整向后只读兼容 `PLYSLAB2` | 固定 `128 B`（较 v2 仅增 64 B） |
| **索引 Footer 交织 RS 纠错** | `kFooterVersionV2`：在 Footer 正文后紧邻追加交织系统缩短码 **`RS(255,223)`** 校验段（按 Footer 体积自适应 `1..64` 路交织，独立 `GF(2^8)` `0x11D` 纯 MIT 实现） | 单块容忍最多 **1,024 B 连续突发损坏**；结合超级块元数据同时自愈 `RecordHeader`、`footer_body`、`rs_parity` 与 `FooterTrailer` | ~**14.3%** Footer 体积；**健康热路径零 RS 解码 CPU 开销** |
| **数据区 RAID-6 `P+Q` 条带** | 流式按 4 KiB 页分条带写入 `kOpEccStripe (op=12)` 双奇偶校验（`P` 异或 + `Q` 伽罗瓦域加权和）；支持 `PLYFS_SLAB_DATA_ECC=off\|3\|6`（默认 `6` 即 `K=64, P=2`） | 单个 `256 KiB` 条带内任意 **1~2 个 4 KiB 扇区（连续 8 KiB）全毁**可 100% 精确重建；支持 `read()` LZ4 失败实时自愈、`replay` 恢复自愈及离线只读/读写 `scrub` | 默认仅 **3.125%**（每 256 KiB 数据附加 8 KiB `P+Q`） |
| **超限坏道重同步（Resync）** | 当物理坏道超过 `P+Q` 纠错极限（如 `>= 16 KiB` 连续擦除）时，WAL 扫描器按 `SLB2` 记录魔数 + 头部合法性 + 负载 CRC32 自动重同步 | 自动跳过不可恢复坏洞，无损抢救后续全部完整记录 | 仅在超限损坏时触发 |
| **运维 CLI** | `cowgit slab verify <id\|path>`、`cowgit slab repair <id\|path>`、`cowgit slab stats <id\|path>` | 支持传入工作树 ID、cow 目录或裸 `upper.slab` 文件路径；校验失败返回非零退出码 | 无常驻后台开销 |

---

## 2. 复现方式

### 2.1 C++ 内核单元测试与 Fuzz 套件（CTest）

```powershell
$env:PATH = "C:\DevTools\Tools\msys64\mingw64\bin;$env:PATH"
ctest --test-dir build --output-on-failure -R "^(test_slab_backend|test_slab_fuzz|test_cowgit_submount_isolation|test_fuse3_dropin_abi)$"
```

### 2.2 实盘 WinFsp / FUSE3 + CowGit + ECC 修复 + 混沌强杀 E2E Fuzz

```powershell
$env:PLYFS_MINGW_BIN = "C:\DevTools\Tools\msys64\mingw64\bin"
python tools/verify_slab_ecc_and_cowgit_fuzz.py
# 也可按分组单独运行：--only suite_a | suite_c | suite_d
```

---

## 3. 测试数据明细

### 3.1 C++ 内核 Fuzz 套件（`test_slab_fuzz`，69,160 / 69,160 通过，2.68s）

| 阶段 | 测试维度与负载 | 校验次数 | 失败数 | 状态 |
| :--- | :--- | ---: | ---: | :---: |
| **Part 1** | **ECC 编解码数学穷举**：500 组 `RS(255,223)` 1..16 字节随机翻转 + 50 组超限（17..32 字节）必拒验证 + 80 组 64 路交织连续突发擦除 + 200 组 RAID-6 `P+Q` 4 KiB 单扇区 / 8 KiB 双扇区擦除恢复 | 981 | 0 | PASS |
| **Part 2** | **2,500 步状态机差分 Oracle**：随机混合创建/随机偏移覆写/LZ4 压缩/稀疏写/截断/`chmod`/符号链接/目录重命名/Checkpoint/Rollback/在线 Compact/冷重启 reopen，全程对比内存 Oracle（峰值 437 节点） | 67,713 | 0 | PASS |
| **Part 3** | **定向磁盘破坏与抗畸形 Fuzz**：擦除 Slot A / Slot B / 双槽全毁；Footer 160 B 连续 XOR 突发 + 砸毁 `RecordHeader` 与 `FooterTrailer`；8 KiB（2×4 KiB）扇区全零擦除（只读内存覆盖自愈 + 读写就地修复）；`read()` LZ4 失败实时自愈；16 KiB 超限坏洞 `SLB2` 重同步；100 组随机畸形二进制截断/位翻转（零崩溃） | 418 | 0 | PASS |
| **Part 4** | **5 线程并发压力测试**：多线程并发读写、热路径查询与后台 `compact` / `write_footer` / `scrub` 交错执行 | 7 | 0 | PASS |
| **Part 5** | **L2 外部大文件 Blob（`> 8 MiB`）全生命周期**：跨 8 MiB 阈值增量晋升（`9.125 MiB` + `8.5 MiB`）、3 MiB 处中段覆写、`truncate` 截断、**Checkpoint + 删除大文件 + 新建 `8.25 MiB` 大文件 → Rollback 恢复原 Blob 并自动 GC 孤儿 Blob**、删除 + `compact` 孤儿回收、Footer 冷重启、以及移除 `upper.blobs/` 后大文件 cleanly 返回 `EIO` 且内联小文件 100% 可读 | 41 | 0 | PASS |
| **合计** | `test_slab_fuzz.exe`（Windows x64 Release，单次运行 `2.68s`） | **69,160** | **0** | **PASS** |

### 3.2 Windows 实盘 E2E Fuzz 套件（`tools/verify_slab_ecc_and_cowgit_fuzz.py`，47.6s）

| 套件 | 真实场景与注入故障 | 核心验证指标与实测结果 | 状态 |
| :--- | :--- | :--- | :---: |
| **Suite A+B** | **原生 Git vs CowGit+PLYSLAB3+FSMonitor+Shim 差分 Fuzz**：25 轮随机混合跟踪文件修改、未跟踪文件、忽略文件、删除、`clean -fd`/`-fdx`、`reset --hard`、`switch --detach`、`commit`，外加 Shim CLI 路径参数（`checkout -- <path>`）与 dry-run（`clean -nfd`）安全护栏 | 每一步严格对比：`git status`（FSMonitor 开启 vs `core.fsmonitor=false`）**0 漂移**；与原生 `git worktree` 整树文件 SHA-256 哈希 **25/25 轮 0 差异**；`clean -nfd` 零误删 | PASS |
| **Suite C** | **三重磁盘损坏自愈与离线抢救**：写入 37 个文件（含改写、删除、36 个 12 KiB 混合压缩/不可压缩二进制块，生成 `> 260 KiB` 多条带 `upper.slab`），卸载后同时注入：① 抹除超级块 Slot A `[0..63]`；② 连续 8 KiB（2×4 KiB）坏扇区清零；③ 砸毁 Footer 内部 128 B 连续字节 | `cowgit slab verify` 准确返回非零退出码并检出 `corrupted_pages=2`；`cowgit slab repair` 100% 自愈（`healthy=true, repaired_pages=2, unrecoverable_pages=0`）；`cowgit salvage` 无驱动离线导出全部 37 个文件 + 删除记录 + patch，**逐字节 100% 一致** | PASS |
| **Suite D** | **8 轮连续 `kill -9` 混沌强杀 + 自动恢复**：每轮在挂载点写入新文件，读取 `cowgit list --tsv` 守护进程 PID 后直接 `taskkill /F` 强杀 WinFsp 挂载进程，随后调用 `cowgit recover` 自动拉起恢复 | **8 / 8 轮强杀恢复全部通过**，历史与当轮全部文件 **0 丢失、0 损坏**，恢复后 FSMonitor 与全量扫描 **0 漂移** | PASS |
| **Suite E** | **L2 外部大文件 Blob（`> 8 MiB`）实盘全生命周期**：写入 `9.5 MiB` + `8.5 MiB` 双大文件与小文件 → 卸载核验 `upper.blobs/`（2 文件 / `18 MiB`）与全量 `salvage` SHA-256 一致 → 重挂执行 4 MiB 处 64 KiB 覆写 + 删除第 2 个大文件 + `slab compact` 孤儿回收（缩减为 1 文件）→ 删空 `upper.blobs/` 测 `cowgit salvage` 降级抢救 | `5.5s` 全部通过：双大文件 `salvage` 逐字节一致；`compact` 精确回收孤儿 Blob；删空 `upper.blobs/` 后 `salvage` 准确告警 `files_failed=1`、清理半截输出、`SALVAGE_MANIFEST.txt` 标记 `[FAILED]`，且 **100% 无损抢救全部健康小文件与 `.patch`** | PASS |
| **Suite F** | **4 路并发 `cowgit worktree` 实盘 WinFsp 多工作树压测**：4 线程同时并发 `worktree add --fsmonitor`、各写 120 个文件（共 480 文件）、核验 FSMonitor、`git commit` 到共享 `.git`、卸载并执行 `cowgit slab verify`、最后并发 `worktree remove --force` | `4.1s` 全部通过：4 路分支均完整提交、`registry.json` 归零无泄漏、基线仓工作区 100% 未受污染、4 个 `upper.slab` ECC 全部健康 | PASS |
| **Suite G** | **极端边界组合（Unicode + `>270` 超长路径 + `ENOSPC` 半写截断 + WinFsp ↔ Dokany 2 跨前端互通）**：写入中/日文/空格路径及 `>270` 字符嵌套路径并离线 `salvage` 核验；尾部追加截断 `SLB2` 模拟 `ENOSPC` 验证防误清空安全阀；将同一 `upper.slab` 依次在 **WinFsp → Dokany 2 → WinFsp** 间切换挂载读写 | `16.3s` 全部通过：Unicode 与 `>270` 字符超长路径 100% 读写与 `salvage` 导出；半写尾记录不触发误清空且新写正常；WinFsp 与 Dokany 2 跨前端挂载同一 `upper.slab` 双向读写逐字节一致、ECC 校验健康 | PASS |
| **Suite H** | **Linux FUSE3 + `PLYSLAB3` POSIX 符号链接与 `chmod 0755` 持久化**（Linux x86_64 & ARM64 CI 实盘挂载运行）：创建 `scripts/run.sh`（`0755`）与 `links/sym_a -> ../src/a.txt`，卸载后冷重启重挂 + 离线 `cowgit salvage` 验证 | Run `49614965442` 实测：**Linux x86_64 全套 A–H 仅 `8.5s` 全过（4 并发工作树 `0.7s`）**、**Linux ARM64 全套 A–H 仅 `8.4s` 全过（4 并发工作树 `0.8s`）**，符号链接与 `0755` 权限跨冷重启及离线 `salvage` 100% 保留 | PASS |

### 3.5 大规模 10,000 文件 / `> 100 MiB` 冷启动对比与 82% 死空间在线 Compact 并发浸泡（`bench_slab_scale_soak`）

复现命令：`cmake --build build --target bench_slab_scale_soak && .\build\bench_slab_scale_soak.exe`（源码：[`tests/bench_slab_scale_soak.cpp`](../../tests/bench_slab_scale_soak.cpp)，Windows x64 Release 实测 `14,988 / 14,988` 通过、`0` 失败，总耗时 `6.21s`，进程峰值 RSS `245.8 MiB`）：

| 基准项 | 负载规模与操作 | 实测关键指标 | 状态 |
| :--- | :--- | :--- | :---: |
| **10k 文件写入与条带布局** | 100 目录 / 10,000 文件（80% 源码可压 + 20% 48 KiB 不可压），逻辑 `164.1 MiB` | `1.27s`（**7,850 files/s**，**128.8 MiB/s** 逻辑吞吐）；落盘 `107.4 MiB`（`8,000` 个 LZ4 块、`401` 个 `K=64` RAID-6 `P+Q` 条带） | PASS |
| **冷启动路径 A（健康 Footer）** | 10,000 文件 / `107.4 MiB` slab 走 RS Footer 快路径（3 次中位数） | **`9.52 ms`**（500/500 抽样哈希 100% 一致） | PASS |
| **冷启动路径 B（Footer 256 B 突发损坏）** | 砸毁 10,000 节点 Footer 内部连续 256 B → `RS(255,223)` 自动自愈 | **`80.93 ms`**（`repaired_bytes=256`，500/500 抽样哈希 100% 一致） | PASS |
| **冷启动路径 C（双槽超级块 + Footer 全毁）** | 同时擦除 `[0..127]` 双槽超级块与整个 Footer → 全量 WAL/`SLB2` 重放 | **`578.00 ms`**（比 Footer 快路径慢 **60.7x**；10,000 文件全量找回，500/500 抽样一致） | PASS |
| **107.4 MiB 全盘 Scrub & 中段坏道自愈** | 在 `~49.15 MiB` 处抹除 1 个非对齐 4 KiB 物理扇区（跨越 2 个逻辑页） | 全盘校验 `428.0 ms`（**251 MiB/s**）；就地自愈 `451.7 ms`（`repaired_pages=2, unrecoverable=0`） | PASS |
| **82% 死空间 + 4 线程在线 Compact 浸泡** | 5 轮覆写删除制造 `103.9 MiB` slab / `18.8 MiB` 活数据（**82.0% 死空间**），2 连续校验读线程 + 2 写线程全速轰炸期间连续执行 3 次在线 `compact()` | 首次在线 `compact` **`160.8 ms`**，空间从 `103.9 MiB` 降至 `19.7 MiB`（**回收 81.1%**）；并发期间 **`1,024` 次哈希校验读（0 错误）+ `1,354` 次写校验（0 错误）**，冷重启全部 200 活文件 100% 一致 | PASS |
| **Linux Alpine 交叉对照（GCC 14 + `_GLIBCXX_ASSERTIONS`）** | 同套 10k 文件 / `107.4 MiB` + 82% 死空间并发 Compact（总耗时 `5.08s`，`14,988/14,988`） | 健康 Footer 冷启动 **`7.25 ms`**、256 B RS 自愈 **`74.52 ms`**、全量 WAL 重放 **`328.78 ms`**（45.4x）；全盘 Scrub **`362 MiB/s`**；并发读 `2,332` 次 + 写 `1,283` 次 **0 错误** | PASS |

### 3.3 四平台 GitHub Actions CI 验证（Run `49614965442`）

| 平台 Job | 耗时 | 关键验证覆盖范围 | 状态 |
| :--- | ---: | :--- | :---: |
| `windows` (`windows-latest`) | 5m58s | MSYS2 MinGW64 + LLD 构建全套运行时/SDK/CowGit；10/10 CTest（含 `test_slab_backend`、`test_slab_fuzz` 5 部分、`test_cowgit_submount_isolation`、`test_plyfs_sdk_c11`、`test_fuse3_dropin_abi` 等）+ Python SDK 测试 | PASS |
| `posix (ubuntu-24.04)` | 3m06s | 核心库、后端、`plyfs-fuse-overlay`（Linux FUSE3 + `SlabUpper`）、`test_slab_fuzz` + **ASan/UBSan/LSan + TSan**、`cowgit` + 实盘 FUSE3 Python E2E + **全套 Suite A–H（`8.5s`）** | PASS |
| `posix (ubuntu-24.04-arm)` | 2m52s | ARM64 Linux 全套构建、FUSE3 实盘挂载、`test_slab_fuzz` + **ASan/UBSan/LSan + TSan** + Python E2E + **全套 Suite A–H（`8.4s`）** | PASS |
| `posix (macos-latest)` | 2m27s | AppleClang ARM64 核心/SDK/Drop-in FUSE ABI、`cowgit`（含 `slab_backend.cpp` + `slab_ecc.h`）、`test_cowgit_posix_e2e.sh`（14 工具 MCP 校验）与 Python 测试 | PASS |

### 3.4 Sanitizer 内存、未定义行为与并发竞争验证（已纳入 Linux CI 长期门禁）

| 检测套件 | 架构 / 编译器 | 编译与运行选项 | 校验结果与耗时 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **ASan + UBSan + LSan** | Linux x86_64（GCC 13.3.0） | `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all`；`detect_leaks=1:strict_string_checks=1:halt_on_error=1` | `69,119 / 69,119` 通过，0 越界、0 泄漏、0 UB（`2.69s`） | PASS |
| **TSan（并发竞争 + 死锁图）** | Linux x86_64（GCC 13.3.0） | `-O1 -g -fsanitize=thread -fno-sanitize-recover=all`；`halt_on_error=1:second_deadlock_stack=1` | `69,119 / 69,119` 通过，0 数据竞争、0 锁序反转（`12.77s`） | PASS |
| **ASan + UBSan + LSan** | Linux ARM64（GCC 13.3.0） | 同上 | `69,119 / 69,119` 通过，0 越界、0 泄漏、0 UB（`10.42s`） | PASS |
| **TSan（并发竞争 + 死锁图）** | Linux ARM64（GCC 13.3.0） | 同上 | `69,119 / 69,119` 通过，0 数据竞争、0 锁序反转（`15.15s`） | PASS |
| **STL 边界断言（musl）** | Alpine Linux x64（GCC 14.2.0） | `-O2 -g -D_GLIBCXX_ASSERTIONS` | `69,119 / 69,119` 通过，0 断言触发（`1.83s`） | PASS |

---

## 4. 本轮压测与跨平台 CI 捕获并修复的问题清单

1. **Python ctypes ABI 结构体漂移**（[`bindings/python/plyfs/_native.py`](../../bindings/python/plyfs/_native.py)）：补齐缺失的 `OP_MKNOD` / `mknod` 字段，消除 `PlyfsFuseOperations` `232 != 224` 字节布局错位。
2. **Linux `cowgit doctor` 发现路径统一**（[`src/cowgit/cowgit_engine_linux.cpp`](../../src/cowgit/cowgit_engine_linux.cpp)、[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)）：`find_overlay_binary()` 新增识别 `PLYFS_FUSE_OVERLAY_BIN` 并在 CI 中将 `plyfs-fuse-overlay` 同步安装到 `$STG/bin`。
3. **POSIX `-std=c99` 与 macOS Xcode 26 libc++ 头文件兼容**（[`include/plyfs_fuse3/fuse3/fuse.h`](../../include/plyfs_fuse3/fuse3/fuse.h)、[`examples/fuse3-dropin/passthrough_fuse3.c`](../../examples/fuse3-dropin/passthrough_fuse3.c)、[`tests/test_fuse3_dropin_abi.cpp`](../../tests/test_fuse3_dropin_abi.cpp)）：补全 `_POSIX_C_SOURCE`/`_DARWIN_C_SOURCE` 与 `st_atimespec` 适配，并调整 C++ 标准头顺序避免 `timespec` 宏污染 `<__thread/support/pthread.h>`。
4. **Windows CI 链接稳定性与环境隔离**（[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)）：MSYS2 引入 `mingw-w64-x86_64-lld`（`-fuse-ld=lld`）消除 GNU `ld` 链接 `--export-all-symbols` 导入库偶发退出码 `67` 的问题；为 `test_cowgit_submount_isolation` 补充 Git 路径；修正 Windows 无驱动 Runner 与 macOS NFSv3 测试跳过条件。
5. **`SlabBackend::read()` 与在线 `compact()` 并发锁竞争修复**（[`src/unionfs/slab_backend.cpp`](../../src/unionfs/slab_backend.cpp)）：`read()` 改为在 extent 磁盘读取循环全程持有 `shared_lock<shared_mutex>(mu_)`（仅触发 LZ4 实时自愈升级写锁时释放），并校验 `file_size`/`last_write_time`/`has_pending` 后再写回 `hot_cache_`，根除了与并发 `compact()` 切换 `fd_` 及重排 `slab_offset` 的竞态（并经 Linux x64/ARM64 TSan 实测零竞争通过）。
6. **L2 外部 Blob 在 Checkpoint 存在时被过早物理删除**（[`src/unionfs/slab_backend.cpp`](../../src/unionfs/slab_backend.cpp)）：`close()`、`unlink()` 与 `rename()` 覆盖目标时仅在 `checkpoints_.empty()` 才立即删除 `upper.blobs/<id>.bin`，避免先打 Checkpoint 再删大文件后执行 `rollback` 导致节点复活但 Blob 文件缺失；孤儿 Blob 统一由 `rollback` / `compact` 的 `prune_orphan_blobs_locked()` 精确回收。
7. **`cowgit salvage` 单 Blob 缺失导致整盘抢救中断**（[`src/cowgit/cowgit_diff.h`](../../src/cowgit/cowgit_diff.h)、[`src/cowgit/cowgit_diff.cpp`](../../src/cowgit/cowgit_diff.cpp)、[`src/cowgit/cowgit_main.cpp`](../../src/cowgit/cowgit_main.cpp)）：改为尽力而为（best-effort）降级导出——读取失败时自动清理半截残片文件、记录 `files_failed` 与 `warnings`、在 `SALVAGE_MANIFEST.txt` 标记 `! <path> [FAILED: ...]` 并继续抢救其余全部健康小文件与 `.patch`。
8. **`cowgit salvage` Windows `> 260` 字符超长路径导出失败**（[`src/cowgit/cowgit_diff.cpp`](../../src/cowgit/cowgit_diff.cpp)）：MinGW64 libstdc++ 的 `fs::create_directories` / `std::ofstream` 存在 `MAX_PATH` 限制；改为在 `_WIN32` 下使用 `\\?\` 规范化路径 + 原生 `CreateDirectoryW` 逐级建目录与 `CreateFileW`/`WriteFile` 导出，原生支持最高 32,767 字符路径。
9. **Linux `cowgit unmount` 与 `plyfs-fuse-overlay` 卸载落盘信号竞态**（[`src/cowgit/cowgit_engine_linux.cpp`](../../src/cowgit/cowgit_engine_linux.cpp)、[`src/frontends/fuse3/plyfs_fuse_overlay_main.cpp`](../../src/frontends/fuse3/plyfs_fuse_overlay_main.cpp)）：`fusermount3 -u` 触发退出后，`plyfs-fuse-overlay` 先调用 `fuse_remove_signal_handlers()` 恢复 `SIGTERM` 默认杀进程再执行 `store.close()` 落盘 `P+Q` 条带与 RS Footer，而 `engine_unmount` 立即补发 `SIGTERM` 将其打断。已双重根治：`engine_unmount` 先等待最多 3s 让进程自然退出落盘，同时 `plyfs-fuse-overlay` 在 teardown 阶段屏蔽 `SIGTERM`/`SIGINT` 保护 `store.close()` 完整落盘。
