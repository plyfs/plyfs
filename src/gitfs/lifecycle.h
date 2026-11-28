/**
 * @file lifecycle.h
 *
 * fastgit 生命周期：convert / stop / repair（MIT）。
 *
 * 数据布局定案（docs/FastGit.md §8.1/§8.5）：
 *
 *   <repo>/                虚拟挂载点（convert 后为空目录，M2 挂载）
 *   <repo>.fastgit/        数据根 = 标准仓库
 *   ├── .git/              原 repo/.git 原样移入
 *   ├── cow/               未提交修改 + 未跟踪（whiteout <name>.wh 标记）
 *   ├── meta/state.json    挂载点/数据根/状态
 *   └── repair.sh          两级恢复脚本（fastgit 在→调；不在→静态恢复）
 *
 * convert 核心思路（2026-08-12 定案）：不解析 git status，而是把原工作树整体
 * rename 到数据根 .old/（同盘原子秒级），再逐文件判断：
 *   - HEAD 可重建（GitObjectStore::resolve_path 命中 blob）→ 受管文件 → 删除
 *     （"删除已在 .git 的文件"，对象可重建是删除前提，AGENTS.md 高危规则）
 *   - 不可重建（ENOENT 等）→ 用户文件 → rename 移动进 cow/（保留成果）
 * 天然覆盖 M/A/R/C/untracked/中文/子目录，无 status 解析错误面。
 *
 * restore 回传统 git（§8.5）：清 skip-worktree → checkout 重建受管文件到挂载点
 * （--git-dir 指向数据根）→ cow 应用（普通覆盖 / .wh 删除防复活）→ .git 移回
 * → 数据根进回收站。
 *
 * M4-0 命名变更（消除歧义）：
 *   enable → convert（"装 fastgit 到仓库"——全局行为，更明确）
 *   stop   → restore（恢复传统 git 仓库）+ 新增 unmount（仅停止挂载保留数据根）
 *   新增   status（仅打印状态，等价 repair 只读模式）
 *   兼容   enable/stop 在 1-2 版本内保留为别名 + 强 warn 提示 deprecated
 */

#pragma once
#include "git_process.h"
#include <string>
#include <vector>

namespace gitfs {

/// convert 结果统计
struct EnableResult {
    std::wstring mount_point;   // 挂载点（原仓库路径）
    std::wstring data_root;     // 当前档位的数据根
    int removed_files = 0;      // 删除的受管文件数（HEAD 可重建）
    int cow_files = 0;          // 移动进 cow 的用户文件数
};

/// 数据根状态（repair 检测用）
enum class FastgitState {
    NormalRepo,         // 传统 git 仓库（无数据根）
    Enabled,            // fastgit 布局完整（.git + meta 存在 + HEAD 可解析）
    Mounted,            // 布局完整且挂载中（meta/mounted.json + pid 存活）
    Partial,            // 布局损坏（.git/meta 缺失 或 HEAD 不可解析）
};

/// 数据根路径推导：<repo>.fastgit（兄弟位置）
std::wstring data_root_for(const std::wstring &repo);

/// 数据根位置解析（Z 的生命周期入口另作映射 / 冲突校验）：
///   1) CLI --data-dir <path>（一次性；之后由指针文件接管）
///   2) Z 项目内 <repo>/.fastgit 指向 layout=z 的既有根
///   3) 项目级：兄弟位置 <repo>.fastgit 是**文本指针文件** → 内容 = 真实数据根
///   4) 项目级：兄弟位置 <repo>.fastgit 是**目录且含 meta/state.json**
///      → 数据根本体（X 档默认位置；新默认 W 下也必须能找回已有 X 仓库）
///   5) 已存在的 W-in-.git 数据根 <p>/.git/fastgit
///   6) 全局默认：环境变量 FASTGIT_DATA_DIR\<repo-id>/（Z 使用新 ID）
///   7) 内置默认：W → <p>/.git/fastgit；X → <repo>.fastgit；Z → 用户集中目录
/// 指针文件与 git worktree 的 .git 文件同构（内容 = 真实路径 ✓）。
std::wstring resolve_data_root(const std::wstring &repo,
                               const std::wstring &cli_data_dir = L"");

/// 生命周期命令定位既有数据根；显式根必须存在且 state 中的项目 / 根映射匹配。
/// Z 的自动发现也核对映射及指针归属；W/X 保留历史发现规则。本函数只读。
bool resolve_existing_data_root(const std::wstring &repo,
                                const std::wstring &cli_data_dir,
                                std::wstring *data_root, std::string *err,
                                bool allow_missing_pointer = false);

/// 按落盘档位选择指针：Z 在项目内，W/X 在兄弟位置。
std::wstring data_root_pointer_path(const std::wstring &repo,
                                   const std::wstring &data_root);

/// Z 始终写项目内指针；W/X 非默认根才写兄弟指针。
bool write_data_root_pointer(const std::wstring &repo, const std::wstring &data_root);

/// 删 W/X 兄弟指针文件（Z 的归属检查 / 删除在 restore 内完成）。
void remove_data_root_pointer(const std::wstring &repo);

/// 两个路径是否在同一卷（按最近既存父目录解析；非 W 的跨卷转换拒绝）。
bool same_volume(const std::wstring &a, const std::wstring &b);

// ------------------------------------------------------------------
// 布局（2026-10-22 定案 D-1/D-2）
//
//   **数据根位置**（元数据容器 cow/meta/upper）与**仓库位置**（真实 .git）
//   是两个独立概念，布局档位决定后者：
//
//     W-in-.git ：仓库原地不动 <p>/.git；数据根 <p>/.git/fastgit/（默认）
//     X（兄弟） ：仓库搬进数据根 <data_root>/.git（旧默认）
//     Z（集中） ：仓库搬进数据根，项目内 .fastgit 指针；overlay 挂载时经 upper 暴露
//
//   enable 时把档位写进 meta/state.json("layout")；读取时以它为准，
//   老仓库（无该字段）按"数据根是否在 <p>/.git 之下"回退推导。
// ------------------------------------------------------------------

/// 布局档位（enable 时选择；之后由 state.json 记录）
enum class LayoutPolicy {
    WinGit,    // W-in-.git：仓库原地不动
    Sibling,   // X：兄弟目录，仓库搬进数据根
    Centralized, // Z：集中数据根，项目内 .fastgit 指针
};

/// 迁移规划中待更新控制文件的原始快照；A1 仅读取，不建立磁盘备份。
struct RelocationControlFile {
    std::wstring path;
    std::string bytes;
};

struct DataRootRelocationPlan {
    std::wstring project, old_root, new_root;
    LayoutPolicy layout = LayoutPolicy::Centralized;
    bool same_path = false;
    std::string head;
    std::wstring hook_cli;
    std::vector<RelocationControlFile> controls;
    std::wstring upper_git_target; // 已确认的旧 .git 联接目标；空表示不存在。
};

/// 只读规划 Z→Z 同卷迁移；成功 / 失败均不创建目录、不清残留、不调用 Git CLI。
/// 失败清空 out，成功也不执行迁移。
int plan_data_root_relocation(const std::wstring &project, const std::wstring &new_root,
                              DataRootRelocationPlan *out, std::string *err);

/// 已卸载 Z 同卷迁移；只发布已验证的引用，观察到错误时按本次备份回滚。
int fastgit_relocate(const std::wstring &project, const std::wstring &new_root, std::string *err);
#ifdef FASTGIT_RELOCATION_TEST
/// 仅独立探针构建开放，不安装到产品；返回 true 模拟该阶段失败。
int fastgit_relocate_for_test(const std::wstring &project, const std::wstring &new_root,
                             std::string *err, bool (*fail)(const char *stage));
#endif

/// 档位选择：环境变量 FASTGIT_LAYOUT=w|x|z；默认 W-in-.git。
LayoutPolicy layout_policy();

/// 默认数据根位置（按档位推导；无指针文件/环境变量时使用）
std::wstring default_data_root(const std::wstring &repo);

/// 该仓库是否 W-in-.git 布局（读 state.json；缺失时按路径推导）
bool layout_is_w(const std::wstring &repo, const std::wstring &data_root);

/// 只按 state 的显式 layout=z 判定，不能从环境变量推断已有根的档位。
bool layout_is_z(const std::wstring &data_root);

/// Z 控制指针：缺失可补建；已有内容必须匹配，不覆盖用户改写。目录须已存在。
bool ensure_z_pointer_at(const std::wstring &directory, const std::wstring &data_root,
                          std::string *err);
bool remove_z_pointer_at(const std::wstring &directory, const std::wstring &data_root,
                          std::string *err);

/// 已确认未挂载后检查 Z 物理 / upper 控制文件，去掉控制文件的删除记账。
/// 改写指针或同名目录冲突时停止；只操作已校验映射的 Z 根。
bool prepare_z_control_cleanup(const std::wstring &repo, const std::wstring &data_root,
                                std::string *err);

/// 真实 git 仓库（.git 目录）位置
std::wstring repo_git_dir(const std::wstring &repo, const std::wstring &data_root);

/// git 命令的操作目录（能解析到 .git 的目录）：
///   W → repo（<p>/.git 在项目内）；X/Z → data_root（<data_root>/.git）
std::wstring git_op_dir(const std::wstring &repo, const std::wstring &data_root);

/// 数据根相对仓库根的路径（守卫 hook 用，正斜杠；无法相对时返回 "."）
std::wstring data_root_rel(const std::wstring &repo, const std::wstring &data_root);

/// fastgit convert：传统 git 仓库 → 数据根布局。
/// 前置条件：repo/.git 是标准目录、HEAD 可解析、目标未占用；Z 还须无控制文件冲突且同卷。
/// @return 0 成功；-1 失败（err 附原因；失败时布局可能已部分转换，可 repair）
int fastgit_enable(const std::wstring &repo, EnableResult *out, std::string *err,
                   const std::wstring &cli_data_dir = L"");

/// fastgit convert：等价 fastgit_enable（M4-0 改名 + alias 包装）
int fastgit_convert(const std::wstring &repo, EnableResult *out, std::string *err,
                    const std::wstring &cli_data_dir = L"");

/// fastgit stop：旧名 = restore（恢复传统 git 仓库，销毁数据根）——M4-0 保留为
/// fastgit_restore 的别名 + warn "deprecated, use restore/unmount"。
int fastgit_stop(const std::wstring &target, std::string *err,
                 const std::wstring &cli_data_dir = L"");

/// fastgit restore：数据根布局 → 传统 git 仓库（物化 cow + 重建工作树）。
/// @param target 仓库路径 或 数据根路径（自动识别）
/// @param cli_data_dir 非空时 target 必须是项目路径，数据根按 state 双向映射校验。
/// @return 0 成功；-1 失败
int fastgit_restore(const std::wstring &target, std::string *err,
                    const std::wstring &cli_data_dir = L"");

/// fastgit unmount：仅停止挂载进程 + 清理挂载残留，数据根保留
/// （skip-worktree 位保留，下次 mount 直接生效）。Z 未挂载时也核对并补回物理指针。
int fastgit_unmount(const std::wstring &repo, std::string *err,
                    const std::wstring &cli_data_dir = L"");

/// fastgit repair：检测数据根状态（FastgitState）；损坏时尝试补全标记。
/// M1 范围：只检测报告，不自动恢复（自动恢复依赖 daemon，M2）。
int fastgit_repair(const std::wstring &repo, FastgitState *state, std::string *err,
                   const std::wstring &cli_data_dir = L"");

/// fastgit status：等价 fastgit_repair 只读模式（仅打印状态，名字更直白）
int fastgit_status(const std::wstring &repo, std::string *err,
                   const std::wstring &cli_data_dir = L"");

/// 受控宿主清理与收尾使用的私有 Git 旁路环境（不修改父进程环境）。
std::vector<ProcessEnvironmentEdit> fastgit_git_bypass_environment();

/// FG-N4.2b：清理带合法 .fastgit-trash-marker 的 convert 临时待删垃圾目录（fail-closed）。
int fastgit_reap_trash(const std::wstring &trash_dir, std::string *err = nullptr);

struct SandboxCreateOptions {
    std::wstring ref;       // 可选分支/tag/SHA；默认 HEAD
    std::wstring branch;    // 可选新建工作分支名（如 fastgit/agent-1）
    std::wstring data_dir;  // 显式集中数据根路径（省略则自动落到 Z 根）
};

struct SandboxInfo {
    std::wstring sandbox_path;
    std::wstring data_root;
    std::wstring base_git_dir;
    std::string head_commit;
    std::string base_commit;
    std::string branch;
    bool mounted = false;
    std::vector<std::string> snapshots;
};

/// FG-N5.2：基于既有仓库（传统 / bare / FastGit W/X/Z）零 checkout 秒级创建 COW Agent 沙盒。
int fastgit_sandbox_create(const std::wstring &sandbox_path, const std::wstring &base_repo,
                           const SandboxCreateOptions &opts, SandboxInfo *out, std::string *err);

/// FG-N5.2：克隆已创建的 COW 沙盒为新沙盒（COW 复制 cow/ + tombstone + 当前 HEAD/refs + alternates）。
int fastgit_sandbox_fork(const std::wstring &dst_sandbox_path, const std::wstring &src_sandbox_path,
                         const SandboxCreateOptions &opts, SandboxInfo *out, std::string *err);

/// FG-N5.2：在未挂载沙盒内创建命名轻量级 COW 快照。
int fastgit_sandbox_snapshot(const std::wstring &sandbox_path, const std::wstring &snap_name,
                             const std::wstring &cli_data_dir, std::string *err);

/// FG-N5.2：将未挂载沙盒回滚到指定快照或 --base（重建全量 CE_SKIP_WORKTREE index）。
int fastgit_sandbox_reset(const std::wstring &sandbox_path, const std::wstring &target_ref,
                          bool to_base, const std::wstring &cli_data_dir, std::string *err);

/// FG-N5.2：列出共享同一 base 或位于指定数据根目录下的 COW 沙盒。
int fastgit_sandbox_list(const std::wstring &base_or_data_root,
                         std::vector<SandboxInfo> *out, std::string *err);

/// FG-N5.2：安全销毁未挂载的 COW 沙盒（fail-closed，拒绝挂载中或非沙盒目标）。
int fastgit_sandbox_destroy(const std::wstring &sandbox_path, bool force,
                            const std::wstring &cli_data_dir, std::string *err);

} // namespace gitfs
