/**
 * @file checkout.h
 *
 * fastgit checkout 拦截（M3-3，MIT）。
 *
 * 背景（mount.h + docs/FastGit.md §8.8）：ms-git 的
 * verify_uptodate_1 对 skip-worktree 文件仍查工作树 stat（"CE_VALID and
 * CE_SKIP_WORKTREE cheat, we better check again"），ProjFS 虚拟视图文件
 * stat 与 index 不符 → 挂载点原生 checkout/switch 必被拒。wrapper 在
 * CLI 层拦截（gitfs checkout <repo> <target> [--force]）：
 *
 *   Mounted 前置校验 → rev-parse 校验 target → diff 变化集（HEAD→target）
 *   → 水合修改检测（dirty ∩ 变化集；--force 跳过）→ 删变化集虚拟文件
 *   （ProjFS tombstone）→ 清变化集 skip → 真实 git checkout → 重设 skip
 *   （新 HEAD 全树，恢复 dirty 文件的 skip 位——水合修改保持 status 可见）
 */

#pragma once
#include <string>

namespace gitfs {

/// fastgit checkout 拦截（M3-3）。repo = 挂载点（必须 Mounted 态）。
/// @param target 分支名/commit（rev-parse 校验）
/// @param force 丢弃变化集内未提交修改（默认拒绝）
/// @return 0 成功；-1 失败（err 附原因；checkout 失败时 skip 已回滚）
int fastgit_checkout(const std::wstring &repo, const std::wstring &target,
                     bool force, std::string *err,
                     const std::wstring &cli_data_dir = L"");

/// 受控模式 checkout --supervised：经 G 查询活宿主端点后获取代际迁移协调租约，
/// 在已绑定 Custody 租约内执行视图切分支并刷新宿主 CoordinationEndpoint::content_generation。
int fastgit_checkout_supervised(const std::wstring &repo, const std::wstring &target,
                                bool force, const std::wstring &supervisor_pipe,
                                const std::wstring &cli_data_dir, std::string *err);

} // namespace gitfs
