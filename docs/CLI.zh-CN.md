# PlyFS 命令行与右键菜单使用指南

[English](CLI.md) | [中文](CLI.zh-CN.md)

`plyfs` 支持将压缩包、磁盘镜像与 28+ 种文件系统免解压按需挂载为虚拟文件夹。

---

## 1. 60 秒快速上手

```powershell
# 1. 查看版本与驱动就绪状态
plyfs -v
plyfs doctor

# 2. 免驱动、免管理员查看任意压缩包或复合磁盘镜像内部结构
plyfs inspect demo.zip
plyfs inspect assets/demo-qcow2-iso.qcow2

# 3. 免 Windows 服务在前台直接挂载（按 Ctrl+C 优雅卸载）
mkdir C:\Temp\mnt-demo
plyfs mount -d demo.zip C:\Temp\mnt-demo

# 4. 服务托管后台挂载（需管理员安装 PlyFS Windows 服务）
plyfs mount demo.zip
plyfs ls
plyfs umount <mount-id>
```

---

## 2. 内置三级分级帮助（类似 `git help`）

`plyfs` 会自动探测系统语言（中文 / 英文），也可通过环境变量 `PLYFS_LANG=zh` 或 `PLYFS_LANG=en` 强制切换。

| 层级 | 示例命令 | 输出内容 |
|---|---|---|
| **一级（总览）** | `plyfs -h` / `plyfs help` | 按场景分组的命令速查表与专题入口 |
| **二级（子命令）** | `plyfs help mount` / `plyfs mount -h` | 单个子命令的完整参数、短选项与示例 |
| **三级（深度专题）** | `plyfs help mount direct` | 免服务前台直挂模式详细说明 |
| **三级（其他专题）** | `plyfs help examples`<br>`plyfs help sshfs`<br>`plyfs help drive-letter`<br>`plyfs help shell`<br>`plyfs help formats` | 常见场景示例、SFTP/SSHFS 挂载、盘符映射（Dokany/WinFsp 与 ProjFS 自动盘符）、右键菜单排错、MIT 与可选 GPL 格式边界 |

---

## 3. 常用短选项与命令别名

| 短选项 / 别名 | 完整写法 | 适用命令 |
|---|---|---|
| `-h`, `-?` | `--help` | 顶层及所有子命令 |
| `-v`, `-V` | `--version` | 顶层 |
| `-j` | `--json` | 所有子命令 |
| `-d` | `--direct` | `mount` |
| `-f <前端>` | `--frontend <前端>` | `mount`（`auto`/`dokan`/`projfs`/`winfsp`） |
| `-m <目录>` | `--mount-point <目录>` | `mount`, `run` |
| `-b <名称>` | `--backend <名称>` | `mount`, `probe` |
| `-o <k=v>` | `--opt <k=v>` | `mount`, `probe` |
| `-s <N>` | `--slot <N>` | `inspect` |
| `-n` | `--dry-run` | `cleanup-shadow` |
| `ls` | `list` | 顶层别名 |
| `umount` | `unmount` | 顶层别名 |

---

## 4. 命令参考

### `plyfs inspect <源路径> [-s <N>] [--allow-remote] [--stats] [-j]`
**零驱动、零特权**只读穿透解析压缩包、级联容器（`HTTP -> QCOW2/VHDX/DMG -> GPT/MBR`）、WIM 镜像与嵌套文件系统，输出结构树与可直接复制的挂载命令。

```powershell
plyfs inspect disk.qcow2
plyfs inspect install.wim -s 1
plyfs inspect --allow-remote https://example.com/image.qcow2
```

### `plyfs mount <源路径> [<目录或盘符> | -m <目录或盘符>] [-d] [-f <前端>] [-b <名称>] [-o <k=v>]... [-j]`
挂载只读虚拟文件夹或盘符视图（支持本地归档/镜像与 `sftp://user@host[:port]/path` 远程目录）。

- **前台免服务直挂（`-d` / `--direct`）**：直接在当前用户进程中运行，**无需管理员权限，也不依赖 PlyFS Windows 服务**；在终端按 `Ctrl+C` 即可优雅卸载。
- **后台服务托管（默认，不加 `-d`）**：交由 PlyFS Windows 服务在后台常驻挂载，可通过 `plyfs ls` / `plyfs umount <id>` 管理；省略 `<目录>` 时自动分配临时挂载目录。
- **前端选择（`-f` / `--frontend`）**：支持 `auto`（默认：Dokany 2 主引擎 > Windows 内置 ProjFS 免驱兜底 > WinFsp）、`dokan`、`projfs`、`winfsp`。
- **复合容器选择器**：可在源路径后直接附加 `#part=<N>`（1-based 分区号）、`#wim=<序号>`（WIM 镜像索引）或 `#backend=<名称>`。

```powershell
# 免服务前台直挂（支持空目录或直接指定盘符 X:）
plyfs mount -d archive.zip C:\Temp\mnt-zip
plyfs mount -d archive.zip X:
plyfs mount -d disk.qcow2#part=1 C:\Temp\mnt-p1
plyfs mount -d sftp://alice@server.example.com/srv/data X:

# 强制指定免驱 ProjFS 挂载为盘符（无需 Dokany/WinFsp，自动绑定并在退出时清理）
plyfs mount -d -f projfs sftp://alice@server.example.com/srv/data X:

# 服务托管后台挂载（需 PlyFS Windows 服务）
plyfs mount archive.zip
plyfs mount archive.zip -m C:\Temp\mnt-zip
```

### `plyfs sshfs [user@]host:[dir] <盘符或空目录> [-p <端口>] [-i <私钥>] [-o <sshfs选项>]... [-f <前端>] [--dry-run]`
类 Linux `sshfs` 便捷入口（同时也随包提供独立二进制 `plyfs-sshfs.exe`），基于纯 MIT `sftp-backend`（`libssh2`）实现：

- 自动读取 `~/.ssh/config`（`Host`/`HostName`/`User`/`Port`/`IdentityFile`/`StrictHostKeyChecking`）与 `~/.ssh/known_hosts`（默认 `accept-new` 首次信任并持久化）。
- 认证顺序：`ssh-agent`（OpenSSH Agent / Pageant）→ 指定或默认私钥（`~/.ssh/id_ed25519` / `id_ecdsa` / `id_rsa`）→ 环境变量/选项密码。
- 兼容常见 `-o` 选项：`port=`、`IdentityFile=`、`StrictHostKeyChecking=`、`UserKnownHostsFile=`、`cache_timeout=`、`dcache_timeout=`、`reconnect`、`password_stdin`、`ro` 等。

```powershell
# 无缝复用 Linux sshfs 习惯（挂载到盘符或空目录）
plyfs sshfs alice@devbox:/srv/app X:
plyfs-sshfs -p 2222 -i ~/.ssh/id_ed25519 prod-alias:/var/log C:\Temp\mnt-log
plyfs sshfs alice@devbox:/srv/app X: -f projfs   # 免驱 ProjFS 自动盘符
```

### `plyfs doctor [--fix|--smoke] [-j]`
检查 Windows 内置 ProjFS（`Client-ProjFS` / `prjflt`）就绪状态，并探测可选备选驱动（`WinFsp`、`Dokany 2`）。

- 在**管理员终端**运行 `plyfs doctor --fix` 可直接调用 DISM 启用内置 ProjFS。
- 运行 `plyfs doctor --smoke [-j]` 可执行轻量、零驱动、零服务的启动自检（失败返回非零退出码，与 `--fix` 互斥），用于 Windows 安装器升级后校验与 `prev-version/` 自动回滚。
- 普通命令绝不会擅自弹出 UAC 框或静默下载安装包，缺少前置时只给出清晰报错与一行修复命令。

### `plyfs cleanup-shadow <目录> [-n|--dry-run] [-j]`
当挂载进程异常崩溃或被强杀后，清理目录中残留的未水合 ProjFS 占位符与根重解析标记，同时保留用户已写入的实体文件。

```powershell
plyfs cleanup-shadow C:\Temp\mnt-zip -n   # 仅预览
plyfs cleanup-shadow C:\Temp\mnt-zip      # 执行清理
```

### `plyfs probe <源路径> [-b <名称>] [-o <k=v>]... [-f|--frontend <auto|dokan|projfs|winfsp>] [--rw] [--allow-remote] [-j]`
执行四级分层格式探测并输出命中的后端插件信息，不启动服务或挂载。

### `plyfs sshfs [选项] [user@]host[:/path] <目录|X:>`（`v0.2.1+`，`v0.2.2+` 支持 `--rw`）
以 OpenSSH / `sshfs` 兼容语法挂载远程 SFTP（支持 `-p`、`-i`、`-F`、`-o`、`-f`、`--dry-run`）。**默认只读**；传入 `--rw` 或 `-o rw` 可在 Dokany 2 / WinFsp 前端下开启可写挂载（ProjFS 保持只读）。

### `plyfs list`（`ls`）/ `status` / `unmount`（`umount`）/ `cancel`
管理由 PlyFS Windows 服务托管的后台挂载（`unmount` 与 `Uninstall` 严格分离，绝不删除用户写层）：

```powershell
plyfs ls
plyfs status <32位十六进制-mount-id>
plyfs umount <32位十六进制-mount-id>
plyfs umount <mount-id-or-dir> --dump-to D:\Backup\ram-dump   # 卸载前导出 RAM 盘内容
plyfs umount <mount-id-or-dir> -f                               # 跳过确认提示
```

- 对 RAM 盘挂载（`mem://`、`ram://`、`ramdisk://`、`tmpfs://` 或 `upper_mode=ram|mem|tmpfs`），交互模式下会提示是否先导出或继续卸载；非交互模式下未指定 `--dump-to <dir>` 或 `-f`/`--force` 时将安全取消。`--dump-to` 不能与 `--all` 同时使用。

### `plyfs cow` 与独立免驱动工具 `plyfs-rescue`
无需任何驱动或服务即可检查、抢救导出本地 CoW 目录（`--upper local`）与 `PLYSLAB3`（`.slab`，`--upper slab`）叠加层，并查看卸载历史（Windows：`%LOCALAPPDATA%\PlyFS\unmount-history.jsonl`；POSIX：`$XDG_STATE_HOME/plyfs/unmount-history.jsonl`）：

```powershell
plyfs cow status <cow_path> [--json]
plyfs cow diff <cow_path> [--json]                         # 别名: list
plyfs cow salvage <cow_path> -o <out_dir> [--repair] [--json]
plyfs cow history [--limit N] [--json]

# 独立便携版 MIT 救援工具（即使未安装 PlyFS 也可直接使用）：
plyfs-rescue status <cow_path> [--json]
plyfs-rescue diff <cow_path> [--json]
plyfs-rescue salvage <cow_path> -o <out_dir> [--repair] [--json]
plyfs-rescue history [--limit N] [--json]
```

在 Windows 原生 **PlyFS 设置（PlyFS Settings）** 界面中，**卸载历史与一键重挂** 区域按时间倒序展示记录（时间戳、`cow`/`cowgit`/`ramdisk` 类型、源路径与 overlay 路径），提供 **刷新历史**、**一键重挂**（执行 `remount_cmd`）和 **免驱动导出...**（调用 `plyfs cow salvage`，若缺少 `plyfs.exe` 则自动回退 `plyfs-rescue.exe`）。

### `plyfs run <源路径> -m <目录> --mode readonly --wait-ready [-j] -- <程序绝对路径> [参数]`
挂载只读视图并在其中启动指定程序，等待程序退出后自动卸载。

### `plyfs backends` / `stats` / `system-dirs`
- `plyfs backends [-j]`：零加载读取 `plugins.manifest` 中声明的后端与选项定义。
- `plyfs stats [-j]`：查看控制面与底层 I/O 诊断统计。
- `plyfs system-dirs [-j]`：查看解析后的运行目录、配置、日志与缓存位置。

---

## 5. 驱动架构与盘符映射（Dokany 2 / ProjFS 自动盘符 / WinFsp）

PlyFS 根据挂载类型、已安装的插件和首选配置选择前端，可用 `-f` 显式指定。CowGit 可写工作区默认优先使用 WinFsp，其次是 Dokany 2，不使用 ProjFS。

1. **Dokany 2（LGPL-3.0）**
   - 原生支持盘符（如 `X:`）与空目录挂载，局部读取严格零盘写入，适合大型压缩镜像与高频访问的 SFTP/SSHFS 目录。
   - 需搭配 Full GPL/LGPL 插件包（`dokany-frontend.dll`）及系统安装 Dokany 2 驱动。
2. **Windows 内置 ProjFS（纯 MIT 免驱兜底，自动盘符）**
   - Windows 10 (1809+) 与 Windows 11 系统自带，无需安装任何第三方内核驱动或管理员权限即可挂载。
   - **内置自动盘符绑定（`v0.2.1+`）**：直接传入 `X:`（例如 `plyfs mount -d -f projfs demo.zip X:` 或 `plyfs sshfs user@host:/dir X:`）时，PlyFS 会自动在 `%LOCALAPPDATA%\PlyFS\projfs-drives\` 下创建暂存目录、通过 `DefineDosDeviceW` 绑定为 `X:`，并在按 `Ctrl+C` 退出时自动解绑与清理，无需手动执行 `subst`。
3. **WinFsp（GPL-3.0 + FLOSS）**
   - 支持原生盘符挂载（需 `winfsp-frontend.dll`），可通过 `-f winfsp` 显式指定。

---

## 6. Windows 资源管理器右键菜单

以**管理员模式**（`plyfs-setup-*-x64.exe` 默认模式）安装时：
1. 安装程序会自动检测并启用内置 `Client-ProjFS`（如未启用）、安装并启动 **PlyFS Windows 服务**，并注册资源管理器右键菜单 **“Open as Folder with PlyFS”**（同时自动迁移旧版遗留注册项）。
2. 在资源管理器中右键任意支持的压缩包或磁盘镜像（`.zip`、`.tar.*`、`.iso`、`.qcow2`、`.vhdx`、`.dmg`、`.wim`、`.squashfs`、`.erofs` 等），点击即可作为虚拟文件夹打开。
3. **注意事项**：
   - **禁止安装到符号链接 / 目录联接路径**：请直接选择真实物理盘路径（如 `C:\Program Files\PlyFS` 或 `D:\Programs\PlyFS`）。出于安全校验要求，PlyFS Windows 服务会拒绝从符号链接/联接路径拉起 worker。
   - **用户态安装（仅当前用户）**：面向纯 CLI 使用（`plyfs inspect`、`plyfs probe`、`plyfs mount -d`）。右键菜单依赖 Windows 服务，仅在管理员模式下注册。

---

## 7. Linux FUSE3 命令行速查

在 Linux 上，统一的 `plyfs` 入口直接调度 FUSE3：

```bash
plyfs -v
plyfs mount assets/demo-qcow2-iso.qcow2#part=1 /tmp/plyfs-mnt
plyfs mount ./game-dir /tmp/game-mnt --ro
plyfs mount ./archive.squashfs /tmp/mnt --upper /tmp/cow-upper
```

直接调用 FUSE3 二进制（`plyfs-fuse-ro` / `plyfs-fuse-overlay`）时，可按需调整内核元数据缓存与只读镜像数据缓存：
- `--cache-timeout <秒>`（`plyfs-fuse-ro`）或环境变量 `PLYFS_FUSE_CACHE_TIMEOUT_SEC=<秒>`（默认 `0`，保证底层目录外部变更立即可见；挂载静态只读树时可设为如 `60`）。
- `PLYFS_FUSE_IMAGE_DATA_CACHE_MB=<MiB>`（0–2048 MiB），用于控制只读镜像底层有界 LRU 数据缓存容量。

---

## 8. CowGit（`cowgit` / `git-cow`）与 AI Agent MCP（`v0.3.1+`）

`cowgit`（安装后也可直接使用 `git cow <子命令>`）基于 Windows Dokany 2 / WinFsp、Linux FUSE3 与 macOS 原生 APFS `clonefile(2)`，通过写时复制隔离 Git 沙箱和工作树：

```bash
# 在隔离沙箱中运行高风险命令，退出后按提示选择 apply / branch / discard
cowgit run -- npm test

# 手动控制沙箱生命周期（快照检查点 / diff / 回写 / 合入分支 / 销毁）
cowgit sandbox create --name exp-1
cowgit sandbox snapshot <id> --label before-refactor
cowgit sandbox diff <id>
cowgit sandbox promote <id> --branch feat/exp-1   # 或回写工作区: cowgit sandbox apply <id>
cowgit sandbox destroy <id>

# 标准 clean-HEAD Worktree，通过 .cowgit.toml 或 --share-ignored 共享 node_modules/.venv

> **多分支并行编译提示**：`--share-ignored target` 适合同分支复用构建缓存；若多个工作树在不同分支上并发编译，建议为各工作树设置独立 `CARGO_TARGET_DIR`（或独立构建目录），避免共享缓存指纹互相踩踏触发重编。
cowgit worktree add ../feat-x -b feat/x --share-ignored node_modules
cowgit worktree list
cowgit worktree remove <id>

# 启动 stdio JSON-RPC 2.0 MCP 服务（暴露 19 个沙箱、worktree、环境与 plyfs 工具），检查状态或一键写入 Agent 配置
cowgit mcp
cowgit setup                    # 检查 5 个 AI 客户端与引擎/plyfs/env 就绪状态（等价于 `cowgit mcp status`）
cowgit setup --all              # 自动配置 Antigravity、Claude Code、Codex CLI、Cursor、Gemini CLI（或指定 --agy/--claude/--codex/--cursor/--gemini）
cowgit mcp uninstall --all --dry-run

# 可选：clone/import 时显式指定前端，或管理可选 git PATH Shim
cowgit clone <repo-url> <dest> --frontend winfsp
cowgit shim status              # enable | disable | status（内部调用自动通过 COWGIT_SHIM_BYPASS=1 旁路）
```

**实验性 FSMonitor（Windows）**：如果仓库已启用 `extensions.worktreeConfig=true`，可新建一个不带共享目录和子挂载的 WinFsp 分离头工作树。之后直接运行原生 Git 即可查询变更，无需启用 PATH shim 或每次传入 `-c`。

```powershell
cowgit worktree add ../review --frontend winfsp --fsmonitor
git -C ../review status
cowgit worktree unmount ../review
cowgit worktree mount ../review --fsmonitor
```

选项只对本次挂载生效。卸载时，CowGit 仅移除自己写入的钩子；再次挂载时省略 `--fsmonitor` 即可恢复普通模式。如果工作树不符合条件或 Git 已有监控配置，CowGit 会给出警告并保留原设置。详见[启用条件与回退行为](wave2/WORKSPACE_PERFORMANCE.md#p15--ordinary-git-in-one-worktree)。

如果经常在同一工作树执行 `git status`，可参考[未跟踪文件缓存实验](wave2/WORKSPACE_PERFORMANCE.md#p16--untracked-discovery)。首次查询仍需遍历目录。Git 可将缓存保留在该工作树的索引里，卸载监控钩子不会自动清除缓存。

在仓库根目录添加 `.cowgit.toml` 可为所有 worktree 自动共享被 gitignore 忽略的重型依赖，或指定无前导 `.` 的挂载根目录（如适配 Node/Express 静态文件服务）：

```toml
mount_base = "../_cowgit_mounts"

[worktree]
share_ignored = ["node_modules", ".venv", ".env"]
```

### 依赖环境快照（`cowgit env`）

将 `node_modules` 等依赖目录封存为索引化只读 DwarFS 快照（`.plyenv`），并在不保留松散副本的情况下按子挂载接入沙箱或工作树：

```powershell
# 封存依赖目录并自动写入仓库的 .cowgit.toml [env.node_modules]
cowgit env seal ./node_modules --bind .

# 查看已封存快照与共享 DwarFS 存储占用
cowgit env snapshots

# 快速清空某个沙箱/工作树内环境子挂载的私有写层（保留源码改动与共享快照）
cowgit env reset <sandbox_or_worktree_id> [--mount node_modules]

# 删除不再需要的快照并回收无引用的 .dwarfs 分段与索引记录
cowgit env prune --drop <snapshot_key> [--dry-run]
```

### 自愈 `PLYSLAB3` 单文件写层（`cowgit slab`）与离线抢救（`cowgit salvage`，`v0.5.0+`）

在 Windows WinFsp（默认开启）与 Linux FUSE3（`--upper slab`）下，CowGit 将工作区修改存入单文件日志结构 **`PLYSLAB3`**（`cow/upper.slab`，超过 `8 MiB` 的大文件自动外置到 `cow/upper.blobs/`），内置 128 B 双槽超级块、交织 `RS(255,223)` 索引 Footer 纠错（约 14.3% Footer 冗余）与流式 RAID-6 `P+Q` 数据条带（默认 `K=64, P=2` 仅约 3.125% 开销，可通过 `PLYFS_SLAB_DATA_ECC=off|3|6` 调节）：

```bash
# 在 Linux FUSE3 上启用单文件 PLYSLAB3（Windows WinFsp 已默认启用）
cowgit worktree add ../feat-x -b feat/x --upper slab

# 查看上层体积、LZ4 压缩率、外置大文件 Blob 与 ECC 条带/自愈统计
cowgit slab stats <id|path|upper.slab> [--json]

# 全盘 ECC 完整性巡检（受损返回非零退出码）与就地自愈修复
cowgit slab verify <id|path|upper.slab> [--json]
cowgit slab repair <id|path|upper.slab> [--json]

# 在线压缩整理：回收死空间、重写 RS Footer 并清理孤儿 >8MiB Blob
cowgit slab compact <id|path|upper.slab> [--json]

# 免驱动离线抢救（无需 WinFsp/FUSE3；单 Blob 缺失自动降级告警并抢救其余文件；支持 Windows >260 超长路径）
cowgit salvage <id|path|upper.slab> --out ./salvaged --patch ./salvaged.patch [--json]

# 一键恢复全局 .cowgit 仓库下所有未挂载或异常退出的工作区
cowgit recover --all [--frontend winfsp|dokan|fuse3]
```

完整设计见 [CowGit 设计文档](cowgit/DESIGN.md)、[PLYSLAB3 自愈纠错与压测报告](wave2/SLAB_ECC_AND_FUZZ_REPORT.md)、[Env 快照与依赖存储文档](wave2/PLYFS_ENV_AND_DEV.md)，AI 编码助手一键插件接入见 [`plyfs-cowgit` Agent Plugin](../plugins/plyfs-cowgit/README.md)（支持 Antigravity、Codex CLI、Claude Code、Grok Build、Cursor 等）。

---

## 9. 常见问题排错

| 现象 | 常见原因 | 解决方案 |
|---|---|---|
| 右键打开弹窗报错 **“设备未就绪”** | PlyFS Windows 服务未运行，或存在旧版遗留注册项 / 安装在符号链接目录 | 以管理员重新运行安装包（选择非符号链接的物理目录），或运行 `plyfs doctor` 排查 |
| `plyfs mount` 提示服务/管道连接失败 | 当前为用户态安装或服务未启动 | 使用免服务前台直挂 `plyfs mount -d <源路径> <空目录>`，或启动 `PlyFS` 服务 |
| `Client-ProjFS` 未就绪 | Windows 可选功能未开启 | 以管理员打开终端运行 `plyfs doctor --fix` |
| 异常崩溃后挂载目录残留占位符 | 进程被强杀未正常卸载 | 运行 `plyfs cleanup-shadow <目录>` 清理 |
| 旧版终端中文显示乱码 | 控制台代码页不匹配 | 升级至 `v0.1.2+`（CLI 自动切换 UTF-8），或设置 `PLYFS_LANG=en` |

---

## 10. 多格式镜像制作脚手架（`tools/mkfs-tool`）

在 Windows 上需要跨 Windows 原生工具、MSYS2 与 WSL 统一制作多格式测试镜像并做横向对比时，可使用 `tools/mkfs-tool.ps1` / `tools/mkfs-tool.bat`（底层调用 `tools/mkfs-tool.py`）：

```powershell
# 检查本机 Windows / MSYS2 / WSL 打包工具与 plyfs inspect 就绪状态
.\tools\mkfs-tool.ps1 doctor

# 查看全部 15 种支持格式（dwarfs、squashfs-lz4/zstd、erofs-lz4/lz4hc/raw、wim-lzx/xpress、iso、ext4/ext2、vhdx-ext4/vhdx-ntfs、7z、zip）
.\tools\mkfs-tool.ps1 formats

# 打包单个目录并自动运行 `plyfs inspect --json` 校验
.\tools\mkfs-tool.ps1 pack C:\path\to\app -t dwarfs
.\tools\mkfs-tool.ps1 pack C:\path\to\app -t vhdx-ext4   # 免管理员 WSL ext4 + qemu-img 动态 VHDX

# 基于只读父 VHDX 创建 Windows 原生差分 VHDX
.\tools\mkfs-tool.ps1 diff-vhdx base.vhdx diff.vhdx

# 一键打包多格式镜像并输出体积 / 压缩比 / 耗时对比矩阵
.\tools\mkfs-tool.ps1 matrix C:\path\to\app -t fast

# 一键运行多格式端到端实挂回归与微基准矩阵（覆盖 Dokany + WinFsp 双前端只读校验与 6 项 COW 隔离校验）
.\tools\verify-image-matrix.ps1 -t fast -f dokan,winfsp --mode all

# 免 WSL 的 CI 两段式交接：Linux 原生打包（--pack-only）-> Windows 消费产物直接实挂校验（--images-dir）
python3 tools/verify_image_matrix.py --pack-only --out-dir ./matrix-images -t squashfs-lz4,erofs,wim-xpress,ext4,iso,zip --strict
.\tools\verify-image-matrix.ps1 --images-dir .\matrix-images -f winfsp --mode all --strict
```

可通过 `PLYFS_MKFS_WSL_DISTRO`（默认 `Alpine`）指定用于 Linux 镜像工具（`mkfs.erofs`、`mke2fs` 等）的 WSL 发行版，通过 `PLYFS_MKFS_TOOL_DIRS` 追加自定义 Windows 工具目录，并通过 `PLYFS_WINFSP_META_TIMEOUT_MS` 调整 WinFsp 内核元数据缓存超时（只读挂载默认 `30000` ms，读写叠加默认 `1000` ms）。
