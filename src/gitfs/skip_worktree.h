/**
 * @file skip_worktree.h
 *
 * SkipWorktreeManager — skip-worktree 位管理（fast-git 的"虚拟化开关"，MIT）。
 *
 * M1 核心机制（docs/FastGit.md §5.3）：git index 条目的 skip-worktree
 * 位（0x4000）置位后，git 内置 ce_match_stat / checkout_worktree 等短路逻辑
 * 自动跳过该文件的 stat 与写入。本类封装位的全量设置/清除/增量操作：
 *
 *   set_all  → enable 时：index 全部条目置位（虚拟化工作树）
 *   clear_all→ stop/repair 回传统 git 前：全部复位
 *   set_paths→ checkout 切分支后：投影区外的路径重设（防新分支文件漏网）
 *
 * 组合 GitCli（ls-files 取全量 + update-index -z --stdin 批量），不解析 index
 * 二进制格式（路线 A 决策：用 plumbing 而非自写 index 解析器）。
 */

#pragma once
#include "git_cli.h"
#include <string>
#include <utility>
#include <vector>

namespace gitfs {

class SkipWorktreeManager {
public:
    /// @param repo_dir 仓库根（工作树根 或 .git）
    explicit SkipWorktreeManager(const std::wstring &repo_dir, GitCliOptions options = {})
        : cli_(repo_dir, bypass_options(std::move(options))) {}

    /// 全量设置：index 所有 stage-0 条目 → skip-worktree。
    /// @return 0 成功；-1 git 不可用/调用失败（err 附 stderr）
    int set_all(std::string *err = nullptr);

    /// 全量清除：所有 skip-worktree 位复位（回传统 git 前必须）。
    int clear_all(std::string *err = nullptr);

    /// 增量设置/清除指定路径（相对路径，UTF-8）。
    int set_paths(const std::vector<std::string> &paths, bool set,
                  std::string *err = nullptr);

    /// 当前 skip-worktree 文件数（ls-files -v 统计 "S " 前缀行）。
    /// @return >=0 数量；-1 失败
    int count_skip(std::string *err = nullptr);

private:
    static GitCliOptions bypass_options(GitCliOptions options);
    GitCli cli_;
};

/// 检测"被 skip-worktree 遮蔽的工作树修改"（FG-W3 D1）。
///
/// 背景：skip 位让 git status/diff/checkout 的 stat 短路，用户对虚拟文件的
/// 写入在 index 看来不可见（未清 skip 前 `git diff` 为空）。破坏性操作
/// （checkout 预删变化集、merge 水合覆盖）之前必须用它 fail-closed，
/// 与原生 `git checkout` 在同等状态下的 verify_uptodate 拒绝对齐。
///
/// 判定（内容哈希，不做 stat 猜测——ProjFS 占位符的 stat 不可靠）：
///   - 候选路径在挂载点为实体文件（非 reparse/目录）→ 哈希该文件；
///   - 否则数据根 cow 内有实体文件（上一轮挂载遗留的水合内容）→ 哈希该文件；
///   - 占位符 / 缺失 / 白障 / 目录 → 无本地内容或删除语义，不报（与原生
///     git ENOENT 放行一致）。
///   - index 无该路径条目但有实体文件（未跟踪文件将被覆盖）→ 报出。
/// 哈希用 `git hash-object`（`--path` / `--stdin-paths`），应用与 index
/// 相同的 filter 链（autocrlf / eol / clean filter），避免误报。
///
/// @param repo 挂载点（工作树根，挂载态）
/// @param data_root 数据根（`data_root_for(repo)`）
/// @param paths 候选相对路径（UTF-8；调用方负责去重）
/// @param out 内容与 index 不一致（或未跟踪）的相对路径
/// @return 0 扫描完成；-1 失败（调用方必须 fail-closed）
int scan_masked_modifications(const std::wstring &repo,
                              const std::wstring &data_root,
                              const std::vector<std::string> &paths,
                              std::vector<std::string> *out,
                              std::string *err = nullptr);

} // namespace gitfs
