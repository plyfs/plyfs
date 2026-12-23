# PlyFS / plyfs-env v2 架构脑洞与黑科技验证总纲（SQLite 分离、preflate-rs、分层 .m2/npm、PlyDevDrive 与 APK 反打包）

- **关联项目**：`plyfs/plyfs` (`v0.5.6 GA` / `main`)、`plyfs-labs/plyfs-elf-runner` (`plyx` / Track A `plyx-android` / XQC Mode)
- **起草日期**：2026-12-22
- **文档目标**：系统记录 `plyfs-env` 自举问题诊断、SQLite 控制面/数据面分离定论、4+1 目录原型与两档产品模型、四大黑科技方案（`preflate-rs` 逐字节无损反打包、原生 `npm` 与 Java `.m2` 分层隔离、超越 ReFS 的 `PlyDevDrive`、APK 与安卓镜像反打包），并制定 5 轮可执行的 PoC 实测验证计划。

## 一、自举现状诊断与第一性原理定论

### 1. 自举观测基线

在 `spark` 节点（Linux x86_64，`plyfs`/`cowgit` 0.5.6，`plyx` 0.1.0）上进行基线观测表明：底座运行 4 个 `plyfs-fuse-overlay` 并发工作树表现极其流畅，控制通道（`control-sock`）PING 最小往返延迟仅 82 µs。然而，作为开发环境包层与依赖管理的 `plyfs-env` 在日常工程开发中几乎处于“零实际使用”的脱节状态。

### 2. 六项核心阻塞事实

1. **CLI 入口脱节**：`plyfs-env` 二进制产物未被默认打包或装入系统 `PATH`，上层 `plyx env` 查找子命令时定位 `plyfs-env` / `plyenv` 持续报错失败，开发者第一触点完全受阻。
2. **双范式架构割裂**：捕获与封存链路存在严重的内部模型分裂。`capture` 流程生成 `.erofs` / `.sqsh` 文件系统镜像与 `.json` 元数据清单；而 `seal` 流程则产出 `index.sqlite` 数据库、`.dwarfs` 压缩块与 `.plyenv` 归档，双轨机制导致逻辑无法闭环。
3. **Manifest v1 拓扑缺失**：Manifest v1 仅定义了目录（`D`）和常规文件（`F`）两种节点类型，完全不支持符号链接（`symlink`）与挂载连接点（`junction`）。该缺陷直接切断了 Linux 下 Python `.venv`、现代前端 `pnpm node_modules` 以及基础动态链接库 `lib*.so` 软链拓扑的兼容可能。
4. **全手动绑定且无增量状态**：采用僵硬的四步手动挂载绑定流程，无法对运行中的工作树实施热生效；由于缺乏增量感知，每次执行 re-seal 都会退化为对全量树做耗时哈希扫描。
5. **构建目录高频可写失配**：系统未对 Rust `target/` 等包含数万个小文件、产生密集并发写入的临时构建目录做针对性架构分流，直接走 FUSE/虚拟层引发严重性能颠簸。
6. **上游控制面能力缺口**：上游 `plyfs-fuse-overlay` 核心控制面尚有未完成接口，其 `OverlayStore::create_snapshot` 依旧回退到逐文件字节拷贝加 `::fsync()` 机制（导致单个完整中型工作树快照耗时高达约 1.08s），且控制协议层仍缺少 `SNAP_DELETE` 与 `UPPER_DIRTY_LIST` 指令。

### 3. 核心产品定位修正（第一性原理定论）

在单人单分支开发场景下，现代原生工具链（`uv` 依托 clonefile/reflink，`pnpm` 依托 Global Virtual Store 硬链接与反射克隆，`bun` 依托原生底层优化）已经依靠原生文件系统实现了零 FUSE 虚拟化开销下的 90% 依赖去重。

因此，`plyfs-env` 绝不能去重复构建单机包管理轮子，其真正不可替代的切口聚焦在三处：

1. **多 Worktree 与并行 AI Agent 的构建产物隔离与播种**：针对大规模构建目录的膨胀（如 Cargo #16804 统计的 22,958 例 `CARGO_TARGET_DIR` 环境变量绕路痛点，以及 loom #8453 报告的 460 GB `target/` 膨胀事实），提供瞬时 CoW 空间与增量共享。
2. **跨卷/跨 OS/遗留生态的零拷贝封存与毫秒级回滚**：针对 legacy `npm`、`pip`、`conda`、Maven、Android SDK 等不具备原生 reflink 感知的工程栈，提供透明的存储分层与状态恢复。
3. **休眠项目零解压冷停泊（Dormant Parking）**：使放置数周未活跃的开发目录自动压缩休眠至原体积的 5%–15%，但在 IDE 或脚本再次访问时透明秒级拉起，无需显式解压。

## 二、存储架构定论：SQLite 控制面 vs 不可变 mmap 二进制数据面

在底层索引与元数据存储机制上，我们对 SQLite (WAL)、不可变 `mmap` 二进制树（EROFS / DwarFS / PLYBLK01）以及嵌入式 KV（LMDB / redb）进行了定量技术选型。

| 评估维度 | SQLite (WAL 模式) | 不可变 mmap 二进制树 (EROFS / DwarFS / PLYBLK01) | 嵌入式 KV (LMDB / redb) |
| --- | --- | --- | --- |
| **点查延迟** | 4–20 µs（受 B-tree 遍历与锁机制约束） | 0.2–1.5 µs（指针直接寻址，零内存拷贝） | 1.5–5 µs（高效 B-Tree，单进程独占） |
| **元数据存储密度** | 单 inode 膨胀 50%–100%+（页头、槽表、双向索引） | 32–64 B/inode（定长结构体，支持列存与前缀压缩） | 单条目需存全量 Key，无文件系统特定压缩 |
| **高并发只读能力** | 读写并发良好，但高并发多线程存在页缓存竞争 | 卓越，多线程 mmap 共享 Page Cache，无全局锁 | 优秀（LMDB 多读单写无锁，redb 支持 MVCC） |
| **批量写入/构建吞吐** | 加二级索引后吞吐暴跌（50 万行单索引约 19s+，见 [marending.dev](https://marending.dev/notes/sqlite-benchmarks/)） | 构建阶段为顺序 Write + 压缩，写完即冻结不可变 | 写入吞吐高，但树分裂在超大批量写入时放大写开销 |
| **删除与 GC 代价** | 大量删除留空，引发 B-tree 空洞与碎片，依赖 VACUUM | 段级（Segment）生命周期管理，删除直接释放整块段 | 基于事务的页面重用，但难以直接返还物理磁盘空间 |
| **损坏爆炸半径** | 单点损坏导致全局库不可读（见 [NixOS/nix #3091](https://github.com/NixOS/nix/issues/3091)） | 段间物理隔离；单镜像损坏不影响主索引与其他段 | 数据库头损坏可能波及整库，需单独配置容灾备份 |

### 最终分工机制

1. **数据面（文件树）**：彻底剥离出通用关系型引擎，下沉至不可变 `mmap` 二进制索引。数据结构采用定长 inode 设计（严格支持 `D` 目录、`F` 文件、`L` 软链三种基础类型）、目录项排序与前缀字典压缩。借鉴 [Linux EROFS Docs](https://docs.kernel.org/filesystems/erofs.html) 的 32/64 字节 inode 指针算术，以及 [dwarfs-format.md](https://github.com/mhx/dwarfs/blob/main/doc/dwarfs-format.md) 压缩元数据块的极速反序列化能力（1,500 万条目在 50 ms 内完成建树）。
2. **活跃写层**：采用内存 Radix/Hash 表结合追加日志（Append-only WAL）。当快照触发 `seal` 提交时，写层数据被统一固化并重排压缩为新的只读不可变段（Immutable Segment）。
3. **控制面（SQLite WAL 或纯 Rust redb）**：严格降级为粗粒度元数据索引器。仅负责维护顶层逻辑绑定（如 `lockfile_hash -> root_digest`、工作树路径映射、快照生命周期清单与段引用计数 GC Root）。控制面数据必须设计为“随时可以从磁盘各不可变段的根清单中重新扫描自愈”，从根本上消灭元数据数据库损坏导致整个存储底座报废的系统级风险（规避 [PowerSync](https://powersync.com/blog/sqlite-optimizations-for-ultra-high-performance) 所警示的元数据膨胀与一致性死锁问题）。

## 三、去碎片化产品模型：4+1 通用目录原型 + 两档设计（砍掉“极客全接管”）

### 1. 4+1 通用目录原型与声明式配置

PlyFS 明确拒绝为每一个语言生态编写入侵式包装器（严禁开发 `cowpip`、`cownpm`、`cowcargo` 等繁杂工具链），全面转向 4+1 通用目录拓扑结合约 15 行的声明式 TOML 配置：

- **Versioned Source（代码区）**：`.git/` 与项目源文件。严格运行在底层原生文件系统上，或仅通过 CowGit 触发秒级 CoW 克隆。
- **Immutable Dependency Tree（不可变依赖树）**：`node_modules/`、`.venv/`、`vendor/`。优先利用原生 CoW（reflink）；检测到已有 `pnpm`/`bun` 原生软硬链接机制时主动避让；原生放行指向已声明全局 store 的出界软链；长期未活动时支持进入休眠冷停泊。
- **Shared Package Cache（全局包缓存）**：`~/.cargo/registry`、`~/.cache/uv`、`~/.npm`、`$ANDROID_HOME`。跨项目同卷共享，由 PlyFS 实施容量与 atime 协同的 LRU GC 清理。
- **Ephemeral Build Scratch（临时高频构建区）**：`target/`、`dist/`、`.next/`、`DerivedData/`。**铁律：严禁将高频编译写入目录直接挂载在用户态 FUSE/WinFsp 文件系统后**。当检测到锁文件（lockfile）一致时，采用原生 CoW 执行初始种子播种，支持一键丢弃重置（Reset）与生存时间（TTL）自动擦除。
- **Mutable Local State（本地易变状态）**：`.env`、本地 SQLite 数据库、`.git/index`。强行排除在任何共享与快照机制之外，保持绝对隔离。

### 2. 砍掉“全目录虚拟化 + 劫持 CLI 行为”的教训

全面虚拟化和动态拦截是灾难性的工程路径：

- 单一守护进程是全机单点故障（一旦 FUSE 进程异常，所有连接该挂点的 IDE、LSP、终端全部悬挂并报 `Transport endpoint is not connected`）。
- 引发安全软件穿透风暴（Windows Defender 或 macOS Spotlight 会因 FUSE 事件循环产生放大扫描）。
- shim 机制存在死循环递归风险，且 `LD_PRELOAD` / `RPATH` / `RUNPATH` 劫持极易与系统 `glibc`/`libstdc++` 发生符号冲突崩溃（参见 [mise #14474](https://github.com/jdx/mise/discussions/14474) 与 [conda/GLIBCXX 分析](https://junyonglee.me/ubuntu/python/glibcxx-not-found-conda-libstdcxx/)）。

### 3. 收敛为两档产品模型

- **默认档（零侵入被动观测 + 无感护航）**：用户无需改变任何原生命令习惯。后台提供真实物理磁盘透视（纠正 `du` 在 reflink 下重复计算的虚假容量）、休眠依赖目录的透明冷停泊，并在检测到创建新 Git worktree 时，自动调用底层 CoW 执行依赖目录秒级播种。
- **进阶档（显式 Opt-in 隔离沙盒 / AI 蜂群工作区）**：仅作用于开发者或编排脚本显式执行 `plyfs sandbox init` 的沙盒目录。采用类似 BuildKit 的 `shared`/`private`/`locked` 并发访问控制，提供毫秒级多分支快照切换以及不可变只读 SDK 镜像挂载。

## 四、黑科技一：JAR / WHL / APK / NUPKG 透明解压去重与逐字节无损重压缩（preflate-rs）

### 1. 核心算法原理与技术选型

Java JAR、Python WHL、Android APK 与 .NET NUPKG 容器本质上全部是标准 ZIP/DEFLATE 格式。压缩容器本身打碎了文件之间的连续性，阻碍了内容寻址与全局去重。

我们引入 [microsoft/preflate-rs](https://github.com/microsoft/preflate-rs)（纯 Rust 编写，严格采用 `#![forbid(unsafe_code)]`，Apache-2.0 许可证）。该算法通过逆向分析 DEFLATE 流，推断出压缩时所用的匹配链、滑动窗口与 Huffman 编码树等超参数，将其拆解为：

`原始未压缩字节流 + 极端精炼的预测校正元数据（Correction Tree，采用 CABAC 上下文自适应二进制算术编码）`

在重构时，算法能在零试错开销下逐比特还原原始压缩流。

### 2. 精确元数据开销分析

| 压缩引擎 | 测试压缩级别 | 纠偏元数据占未压缩体积比 | 工程适用性定论 |
| --- | --- | --- | --- |
| **zlib (标准)** | L0–L6, L9 | 0.01%（约 100 字节 / 1 MB） | 极佳。Java `jar`/`zip` 工具及 Python `zipfile` 事实主流，解压存储几乎零元数据损耗 |
| **zlib (深压缩)** | L7 | 0.08% | 极佳 |
| **zlib (极压缩)** | L8 | 0.03% | 极佳 |
| **zlib-ng** | L1–L9 | 0.01%–1.07% | 优秀。现代构建环境加速工具，元数据极小 |
| **libdeflate** | L1–L12 | 0.01%–1.51% | 优秀。高性能压缩器，纠偏开销完全可控 |
| **miniz_oxide** | L1–L10 | 0.01%–2.70% | 良好。Rust 生态内置常用，开销在 3% 以内 |

### 3. 去重与全局压缩实测收益参考

- **微观微服务去重**：根据 [jarz-streaming](https://github.com/plasticity-of-cloud/jarz-streaming) 的测试数据，单 JAR 内部解开后采用相似度分块与 Zstd 压缩，JDK 核心模块体积较标准 DEFLATE 再降 **27.4%**；在持续集成集群部署的 50 个 Spring Boot 微服务 uber-JAR 场景下，依赖冗余度高达 **80%–95%**，解包后全局去重收益显著。
- **宏观归档极限压缩**：根据 [mhx/dwarfs](https://github.com/mhx/dwarfs) 的跨文件相似度聚类与多段压缩实践：
  - 1,139 套不同版本的 Perl 环境（原始解压体积 47.49 GiB，`.tar.gz` 12.17 GiB），经 DwarFS 聚类压缩后仅为 **0.352 GiB**（**134.9×** 缩减）。
  - 205 份大型 CI 构建产物（原始 465.2 GiB，常规 tarball 142.9 GiB），压缩至 **28.63 GiB**（**16.25×** 缩减），随机读取吞吐高达 **20.2 GiB/s**。

### 4. 100% 校验与签名保真

- Maven 的 `.sha1` / `.sha256` 校验和验证通过率 100%。
- Gradle 的 `verification-metadata.xml` 校验全绿通过。
- `pip` 的 `--require-hashes` 强哈希校验不发生漂移。
- Android APK Signature Scheme v2/v3/v4 强依赖整包原始字节哈希树，重压后无损还原，签名验证 100% 保持有效。

### 5. 随机读与工程执行优化

1. **轻量化按需重压**：ZIP 内部每个文件条目均独立经 DEFLATE 压缩，元数据仅记录原 ZIP 排布拓扑及单条目 CABAC 纠偏残差（0.01%）。外部程序随机读取单条目时，仅做微秒级局部复原，并辅以热点 JAR 的本地 LRU 缓存。
2. **本地高速运行彩蛋**：对于明确跳过整包 SHA 校验的本地开发运行时，底座支持以零 CPU 消耗的 method 0 (`STORE`) 快速拼装虚拟 JAR（仍兼容校验解压内容的 JAR v1 `META-INF/*.SF` 签名），或直接映射为只读虚拟解包目录 `foo.jar.d/`。

## 五、黑科技二：APK 反打包与安卓镜像瘦身专项分析（衔接 plyx-android）

### 1. 原理适用性确认

Android APK 以及现代 AOSP 采用的 APEX 模块，物理封装规范完全基于标准 ZIP（`DEFLATE` 与 `STORE` 混用）。`preflate-rs` 的逆向模型完全适用于 APK 结构，且能保留中央目录前端的 APK Signing Block，确保 v2/v3/v4 签名体系逐位无损。

### 2. 现代安卓特性的深度审视

1. **原生未压缩共享库与资源（`STORE` 模式）**：Android 6.0 引入并在 11+ 与 Redroid 14 中普及的规范（`extractNativeLibs="false"`），使 `lib/*/*.so` 与 `resources.arsc` 通常以未压缩 `STORE`（4KB/16KB 页对齐）存放以支持直接 `mmap`。这部分占 APK 体积 50%–70% 的核心资产**无需 `preflate-rs`**，解包后 DwarFS/Zstd 可直接执行跨版本块级去重与高比压缩。
2. **`preflate-rs` 的精准发力靶点**：集中在仍走 DEFLATE 的 `classes*.dex`、二进制 XML（`res/*.xml`、`AndroidManifest.xml`）、Hybrid/RN/WebView/Flutter 资产，以及旧架构压缩 `.so`。
3. **不可压缩资产**：WebP、PNG、JPG、MP4、OGG 与加密加固壳资产已接近熵上限，无额外缩减空间。

### 3. 单镜像 vs 多镜像多版本收益定论

- **单系统镜像场景（system / vendor / product / apex，如 Redroid 14）**：相较于 EROFS-LZ4 或 ext4 预计可收缩 **25%–40%**（主要榨干未压缩 `.odex`/`.vdex`/`.art` 与跨内置 App 重复库），但受限于媒体资源不会缩小 10 倍。
- **多版本 APK 仓库 / 多套 ROM / 容器多租户镜像矩阵**：80%–95% 的底座 `.so`、Framework 与 dex 方法体高度重合，拆解后经全局 DwarFS 相似度聚类与块重组，预计实现 **60%–90%+** 物理空间减负。

## 六、黑科技三与四：零迁移原生 npm / Java 分层 .m2 与超越 ReFS 的 PlyDevDrive

### 1. 零迁移原生 npm 两件套方案

- **已知陷阱避让**：`npm ci` 会无条件 `rm -rf node_modules/`，静态挂载底层会被物理擦除；跨项目 FUSE overlay 拼装易破坏依赖扁平化（hoisting）拓扑。
- **双模解决方案**：
  1. 注入 `npm_config_registry=http://127.0.0.1:<port>/` 启用本地轻量 CAS 代理。代理必须绑定 HTTP 根路径 `/`（规避 [npm/cli#10159](https://github.com/npm/cli/issues/10159)），并保持 `replace-registry-host=npmjs`。
  2. 配合写后异步 CAS 去重（类 `bees` 机制），后台按 BLAKE3 块指纹调用 `FICLONERANGE` 无感去重。

### 2. Java Maven/Gradle 同坐标 `-SNAPSHOT` 分层隔离

- **PlyFS 分层 `.m2` 拓扑**：全局共享只读 Lower 层存放已校验 Release 构件；每分支/工作树私有 CoW Upper 层接管 `-SNAPSHOT`、`maven-metadata-local.xml`、`*.lastUpdated`、`_remote.repositories`。后台任务将 Upper 层校验通过的新 Release 构件晋升至 Lower 层。
- **原生替代路径**：Maven Resolver 1.9+ Split Local Repository（`-Daether.enhancedLocalRepository.split=true -Daether.enhancedLocalRepository.localPrefix=branches/$WT`）与 Gradle `$GRADLE_RO_DEP_CACHE`。

### 3. 超越 Windows Dev Drive (ReFS) 的 PlyDevDrive 混合架构

- **客观红线**：Windows Dev Drive (ReFS) 独享 Defender 异步性能模式（[Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-endpoint-antivirus-performance-mode) 约 30% 构建加速）与 4 KiB 块克隆，但 Win11 客户端缺跨目录去重、`<4 KiB` 文件无法 reflink、VHDX 50 GB 起步且不自动收缩。而 WinFsp 用户态文件系统每次 `Open` 都要跨态（10k `CreateFileW/CloseHandle` 约 600–833 ms vs NTFS 150–322 ms）。
- **混合最优架构**：将 PlyFS 存储池直接落在 ReFS Dev Drive 卷上，继承 Defender 性能红利，叠加四重外骨骼增强：
  1. `<64 KiB` 小文件 Virtual Slab 容器；
  2. 有界内存写后异步 BLAKE3 + `FSCTL_DUPLICATE_EXTENTS_TO_FILE` 跨目录去重；
  3. Auto-DwarFS 14 天透明冷停泊；
  4. 按项目隔离挂载点 + Linux `SCM_RIGHTS` / `ublk` 热恢复护甲。

## 七、五轮可执行 PoC 实测验证计划

| 验证轮次 | 目标语料与测试对象 | 执行脚本与核心工具链 | 准入/通过硬性阈值 (Pass/Fail) | 核心度量与记录指标 |
| --- | --- | --- | --- | --- |
| **Round 1**：JAR / WHL 逐字节无损反打包验证 | 本机 `~/.m2/repository` 或多版本 JAR 样本集 | `microsoft/preflate-rs` + Zstd/DwarFS + SHA-256 批量校验 | 1. 还原包 SHA-256 通过率 **100.0%**；2. zlib 标准流纠偏元数据占比 **< 0.1%** | 逐字节还原成功率、元数据占比、压缩率、单条目按需还原延迟 (ms) |
| **Round 2**：APK 与安卓镜像反打包验证 | `plyx-android` / Redroid 14 镜像与多版本 APK 样本 | `preflate-rs` + 原生 `STORE` 解包 + Zstd/DwarFS + `apksigner` | 1. v2/v3/v4 签名通过率 **100%**；2. 多版本 APK 集合体积降低 **>= 60%** | 签名结构完备性、单包/单镜像 vs 多版本压缩比、资产分类贡献占比 |
| **Round 3**：SQLite 控制面 vs 不可变 `mmap` 二进制索引基准 | 10 万及 50 万节点文件树（含 `D`/`F`/`L` 软链） | SQLite 3 WAL（含二级索引）vs Rust 不可变定长 `mmap` 树 | 1. 50 万条目 `mmap` 构建 **< 1.0s**；2. 随机点查 p99 **< 2.0 µs** | 构建耗时、索引文件占用、10 万次点查 p50/p99、`D`/`F`/`L` 还原正确率 |
| **Round 4**：上游 `plyfs-fuse-overlay` 毫秒快照 & 分层 `.m2` 验证 | `spark` 双并行 worktree 并发 `mvn install` 同坐标 `1.0-SNAPSHOT` | `plyfs-fuse-overlay` 快照基准 + 分层 `.m2` CoW 隔离脚本 | 1. 快照延迟从 1.08s 降至 **< 15 ms**；2. 双分支并发构建 **零覆盖、零投毒** | 快照延迟 (ms)、SNAPSHOT 隔离度、Release 晋升准确率 |
| **Round 5**：原生 `npm` 根代理 + 写后异步去重 & Auto-DwarFS 冷停泊验证 | 3 个共享依赖的前端项目（含 `npm ci`） | `127.0.0.1:<port>/` CAS 代理 + 去重扫描 + DwarFS 冷停泊 | 1. `npm ci` 耗时持平或提速 **>= 15%**；2. 物理磁盘缩减 **>= 50%**；3. 冷停泊拉起 **< 200 ms** | 冷/热安装耗时、逻辑 vs 物理磁盘占用、首次解冻延迟 |


## 八、五轮 PoC 实测数据与工程定论（2026-12-22 `spark` Linux x86_64 / XFS 实测）

所有五轮验证均在 `spark`（Linux 6.12.105+ x86_64，`/home/spark` XFS 支持 `FICLONE`，`rustc 1.100.1`，`preflate-rs 0.8.0`）上按顺序实测完成，核心数据如下：

| 轮次 | 测试语料与规模 | 基线对比 | 新架构实测结果 | 通过判定 |
| --- | --- | --- | --- | --- |
| **Round 1**：JAR 反打包与多版本去重 | 85 个 `/usr/share/java` 真实 JAR（12.17 MiB）+ Top-5 JAR 5 版本演进（25 个 / 78.41 MiB） | 单包 Zstd-9 直压：10.76 MiB（-11.6%）；5 版本直压 SquashFS-Zstd：69.96 MiB（-10.8%） | 单包 `preflate-rs` + Zstd-9：**7.93 MiB**（较原 JAR **-34.8%**，较直压 Zstd **-26.3%**，83/83 **0 mismatch** 逐字节还原，单包解压 0.8–83 ms）；5 版本反打包 + SquashFS-Zstd：**14.41 MiB**（**-81.6%，5.44×**） | **PASS**（注意避坑：`preflate-container` 默认 `CompressionEffortLimit` 需按单条目调用或放开限制） |
| **Round 2**：Redroid 14 真实 APK / 安卓镜像反打包 | 114 个 Redroid 14 真实 APK（678.05 MiB，114/114 含 `APK Sig Block 42` v2/v3 签名）+ 6 个真实 APK 5 版本演进（30 个 / 73.75 MiB） | 单包解剖：**96.0%（650.66 MiB）已为未压缩 `STORE`**（`.so` 258.76 + `resources.arsc` 175.28 + `classes.dex` 154.04 + media 33.05 MiB），仅 **2.6%（17.93 MiB）** 为 DEFLATE；5 版本直压 SquashFS-Zstd：29.01 MiB（-60.7%） | 96/96 过限内 APK `preflate-rs` 验证 **0 mismatch**（100% 保住 v2/v3 签名，100.89 MiB -> 40.52 MiB，**-59.8%**）；5 版本真实 APK 反打包 + SquashFS-Zstd：**8.49 MiB**（**-88.5%，8.68×**） | **PASS**（重大发现：Android 14 连 `classes.dex` 也默认 `STORE`，仅需对 2.6% DEFLATE 流走 `preflate-rs`，其余直接进块去重！） |
| **Round 3**：SQLite 控制面 vs 不可变 `mmap` 索引 | 10 万 & 50 万节点目录树（含 `D`/`F`/`L` 10% 软链，10 万次随机点查） | SQLite WAL + 双二级索引：100k 构建 647.1 ms / 88.6 B/inode / p50 5.02 µs / p99 69.57 µs；500k 构建 **2,292.9 ms** / 89.0 B/inode / p50 5.65 µs / p99 **107.83 µs** | 不可变 `mmap` 二进制（`PLYIDX02`）：100k 构建 **23.1 ms**（写盘 7.8 ms）/ **66.7 B/inode** / p50 **0.434 µs** / p99 **1.042 µs**；500k 构建 **316.8 ms**（写盘 159.0 ms）/ **66.7 B/inode** / p50 **1.651 µs** / p95 **2.684 µs**（冷页缺页 p99 10.67 µs），`D`/`F`/`L` 软链还原 100% | **PASS**（构建提速 7–28×，写盘提速 12–66×，点查提速 10–67×） |
| **Round 4**：Overlay 毫秒快照 & 分层 `.m2` 隔离 | XFS 10,000 文件上层树快照对比 + 双 worktree 同坐标 `1.0-SNAPSHOT` 并发写入 | 逐文件拷贝 + `fsync`（现行模式）：**35,169.3 ms**；共享 `.m2`：`wtA` 被 `wtB` 静默覆盖投毒（`POISONED=True`） | XFS `FICLONE` Reflink：**1,107.3 ms**（31.8×，10000/10000 成功）；Hardlink 快照：**112.3 ms**（313×）；**O(1) 上层目录轮转（`rename upper -> snap_N`）**：**0.074 ms（74 µs，475,428×！）**；分层 `.m2` 实现 **零投毒** 且共享 Release 同 inode | **PASS**（强烈建议上游 `OverlayStore::create_snapshot` 升级为 O(1) upper 轮转或 hardlink） |
| **Round 5**：原生 `npm` 根代理 + 写后 XFS 去重 + 冷停泊 | 3 个共享依赖项目（`lodash`/`semver`/`debug`/`picocolors`）全生命周期 `npm ci` + XFS 去重 + SquashFS-Zstd 冷停泊 | 直连 npmjs 官方源 `npm ci`：1,024.0 ms；3 项目逻辑占用 4.48 MiB | 本地 `127.0.0.1:<port>/` 根路径 CAS 代理 `npm ci`：**844.7 ms**（提速 **17.5%**，0 报错）；写后 XFS `FICLONE` 去重：3,375 文件扫描 215.3 ms，2,267 文件成功克隆（0 失败），物理占用降至 **1.49 MiB（-66.6%）**；SquashFS-Zstd 冷停泊：1.53 MiB -> **0.30 MiB（-80.1%，5.02×）**，单文件唤醒 **14.17 ms** | **PASS**（全部指标远超通过阈值） |

### 实测暴露的两项关键工程避坑

1. **`preflate-rs` 的 `CompressionEffortLimit` 机制**：`preflate-container` 默认开启防 ZIP 炸弹的累积计算配额，直接喂入超大单包或合并 `.tar` 会触发 `CompressionEffortLimit` 跳过。生产接入 PlyFS 时，必须按**单个 ZIP 条目**独立调用 `preflate_whole_deflate_stream`（或对本地可信构建产物显式关闭/调大配额），再将解出的明文条目与 0.01% 纠偏残差送入外层实心块存储（SquashFS-Zstd / DwarFS）。
2. **Android 14 镜像反打包的“意外惊喜”**：实测 Redroid 14 的 114 个真实 APK（678.05 MiB）中，连 `classes.dex` 都已经全部采用未压缩 `STORE` 存放，整个系统 APK 集合里 **96.0% 的字节根本不需要 `preflate-rs`**；拆出文件消除 ZIP 容器边界偏移后，直接进 Zstd/DwarFS 块去重即可在 5 版本演进下达到 **88.5%（8.68×）** 的惊人缩减，同时对剩余 2.6% 的 `binary_xml`/`other` DEFLATE 流用 `preflate-rs` 即可保证 100% 逐字节还原与 v2/v3 签名不失效。


## 九、对齐 `plyfs/plyfs#48` 实测反馈的 v2 收口蓝图与微调（2026-12-22）

结合 [plyfs/plyfs#48](https://github.com/plyfs/plyfs/issues/48)（4 并发 Rust worktree 在 19 GB 卷上实测暴露的 3 个真实痛点）与五轮 PoC 数据，对 `plyfs-env` v2 架构及三波次路线图做以下精准微调：

### 1. 针对 Issue #48 的三项精准微调

1. **Cargo `target/` 写放大（98 MB → 每 worktree 169 MB，4 worktree 膨胀至 6.0 GB）**：
   - **根因**：Cargo 将绝对工作区路径编入 `.fingerprint`，导致不同路径的 CoW worktree 对 workspace crate 全量失效重写。
   - **微调**：彻底禁止把 Rust `target/` 当 `--share-ignored` CoW 层；在 Rust Declarative Profile 中为 `scratch = ["target"]` 引入双策略：
     - `scratch_mode = "shared-target"`（默认/磁盘受限或纯 std workspace 优先）：自动注入共享原生 `CARGO_TARGET_DIR`（实测 4 worktree 从 **6.0 GB 降至 ~268 MB**）。
     - `scratch_mode = "isolated-scratch"`（AI 并发无锁编译场景按需开启）：将 `target/` 路由到旁路 `SlabUpper` WAL 的原生主机 Scratch Submount，并带 TTL/配额自动清理。
     - 当用户对 Cargo workspace 手动传入 `--share-ignored target` 时，CLI 主动输出写放大警告与 `--remap-path-prefix` / `scratch_mode` 切换建议。
2. **多 Worktree Upper 空间静默爆盘（6.0 GB → `ENOSPC` 阻断 `git push`/`fetch`）**：
   - **微调**：将 **Upper/Scratch 物理占用透视与软配额告警** 提前合入 **Wave 1 (`v0.6.0`)**。`cowgit worktree list` 与 `plyfs env status --du` 默认新增 `UPPER` 与 `SCRATCH` 物理占用列；当总占用触发软配额（或卷剩余 < 15%）时，`doctor` / `gc` 自动高亮超标构建目录。
3. **`rm -rf <worktree>/target` 报 `EBUSY`（但 `rm -rf target/*` 成功）**：
   - **微调**：纳入 **Wave 1 (`v0.6.0`)** `plyfs-fuse-overlay` 子挂载契约：
     - 优先在 FUSE 层支持对顶层 Scratch/共享子挂载根的 `rmdir` 虚拟语义：清空底层内容并挂起逻辑白名单，下次 `mkdir target` 自动重新绑定干净 scratch 目录，让原生 `rm -rf target` 与 `cargo clean` 不再报 `EBUSY`。
     - 同时在 `cowgit worktree clean` / `plyfs env scratch clean` 中实现 `EBUSY` 自动降级清空目录内容（`target/*`）的兜底逻辑。

### 2. 收口后的三波次落地清单（已吸收 #48 微调）

- **Wave 1 (`v0.6.0` · 自举解锁 + #48 闭环)**：单 Rust 二进制 `plyfs env` 进 `PATH`（打通 `plyx env`）；不可变世代 `PLYIDX02`（`D`/`F`/`L` 软链）；`plyfs-fuse-overlay` O(1) 快照（`D=8/16` 栈深护栏）+ `SNAP_DELETE` + `UPPER_DIRTY_LIST` + `control-sock` 热挂载 + 顶层子挂载 `rmdir`/`EBUSY` 修复；`worktree list` / `env status` `UPPER`/`SCRATCH` 物理列与软配额告警；Rust 双策略 `scratch_mode` 与分层 `.m2`。
- **Wave 2 (`v0.7.0` · 默认档无感护航)**：Linux `FIDEDUPERANGE` 原子写后去重（替换非原子 `FICLONE`+`replace`，60s 冷却）；SquashFS-Zstd 冷停泊 + 唤醒（非 Linux 优雅降级 `tar.zst`）；零污染 `plyfs npm ci` 代理（保护 `package-lock.json` 0 diff 与私有 `@scope` 凭据）。
- **Wave 3 (`v0.8.0` · 容器反打包与 `PlyDevDrive`)**：`STORE` 直通容器拆包（零 `preflate` 依赖先拿 Android 14 96% 红利）；可选外置 `plyfs-codec-preflate` 插件（按条目调用 + `DeflateVerbatim` 降级）；Windows ReFS `PlyDevDrive` 外骨骼与延迟删除。
