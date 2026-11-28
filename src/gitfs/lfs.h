/**
 * @file lfs.h
 *
 * git-lfs 适配薄包装（M4-4，MIT）。策略：方案 E 外置调度（见
 * docs/FastGit.md §9.7 计划）——fastgit 负责在合适时机调 git-lfs，
 * 不自行实现 smudge / fetch 协议，全部委托 git-lfs 3.7+ 自身。
 *
 * 关键事实（2026-08-14 调研）：
 *   - 仓库必须先 `git lfs install --local` 装 filter + 4 hooks 到 .git/config
 *     ——新 clone 的 LFS 仓库默认 filter 没装（仅系统级 /etc/gitconfig 有，
 *     仓库级 .git/config 缺），smudge 不触发
 *   - 数据根内 `git lfs` 子命令会触发 pre-command hook 拦截 → 用 BYPASS
 *     逃生门（lifecycle.cpp 的 HookBypassScope 模式，本类复用）
 *   - 挂载点 .git = junction 透传到数据根 .git → 数据根装 filter 即可，
 *     挂载点 .git/config 同步可见
 *   - lfs checkout 写工作树 = 实体存在挂载点（脱离虚拟化）；这是方案 E
 *     的代价，方案 A（GitBackend smudge）才能保持按需 lazy（P36 调研）
 */

#pragma once
#include <string>

namespace gitfs {

/// LFS 仓库检测：HEAD 树有 .gitattributes 含 `filter=lfs` 行
/// @return true = 是 LFS 仓库（需走 lfs install / pull / checkout）
bool is_lfs_repo(const std::wstring &repo);

/// 装 filter + 4 hooks 到 .git/config（`git lfs install --local`）。
/// 内部用 FASTGIT_HOOK_BYPASS=1 放行 pre-command hook。
/// @return 0 成功；-1 失败（err 附原因；常见：git-lfs 未安装 / 装失败）
int lfs_install_local(const std::wstring &repo, std::string *err);

/// 仓库是否已装 LFS filter（config 里有 `filter.lfs.smudge`）。
/// 为什么要单独判：未装 filter 时 `git lfs pull` / `git lfs checkout` 会
/// **exit 0 但 no-op**（只打印 "Git LFS is not installed for this repository"）
/// → 调用方收不到失败信号，视图会静默停在指针。显式判定并转成失败，
/// 让"静默 no-op"变成可观测告警（FG-W3 D3-c，2026-10-19）。
bool lfs_filter_installed(const std::wstring &repo, std::string *err);

/// 拉 LFS blob（`git lfs fetch --all`）。full=false 留空（按需 lazy）。
int lfs_fetch(const std::wstring &repo, bool full, std::string *err);

/// 把 .git/lfs/objects/ 已 fetch 的对象**写出**到工作树（`git lfs checkout`）。
/// 不下载；只物化已有。
int lfs_checkout(const std::wstring &repo, std::string *err);

/// fetch + checkout 组合（`git lfs pull`）。切分支后调。
int lfs_pull(const std::wstring &repo, std::string *err);

} // namespace gitfs
