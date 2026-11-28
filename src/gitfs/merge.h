/**
 * @file merge.h
 *
 * fastgit merge 拦截（M4-2，MIT）。
 *
 * 背景（2026-08-12 真挂载实测 + 源码确认）：挂载态下 merge **不能纯透传**。
 * git merge 的 unpack-trees verify_uptodate_1 对 skip-worktree 文件**忽略
 * skip 位照常 lstat + ie_match_stat 真实校验**（unpack-trees.c 注释
 * "CE_VALID and CE_SKIP_WORKTREE cheat, we better check again"），而虚拟
 * 视图 placeholder 的 stat 与 enable 时全零的 index stat 不一致 → merge
 * 要写的工作树文件若为虚拟文件（无实体）→ 报
 * "error: Your local changes to the following files would be overwritten"
 * 拒绝。skip 短路只保护 status/diff/add 的 ce_match_stat 入口，不保护
 * merge 的写入校验。
 *
 * 拦截策略 = 迭代水合（实测验证）：
 *   1. 透传 merge → 失败且 stderr 报 "would be overwritten" → 解析文件
 *      清单（unpack-trees 收集全部 rejected paths 一次报全，实测 b/d 同列）
 *   2. 逐文件 清 skip + checkout-index -f 实体化（内容=index blob）
 *      + update-index --refresh（stat 对齐，否则 stat 校验仍失败）
 *   3. 重试 merge，循环直至成功 / 非此错误类失败（冲突等如实上报）
 * 成功后 set_all 重设全树 skip（虚拟化开关复位；merge 新增文件/水合过的
 * 文件全部回虚拟化）。失败（冲突）保留工作树由用户解决——水合文件保持
 * 实体（用户需要编辑），index unmerged，**不 set_all 不回滚**。
 *
 * --abort 特判透传：abort 恢复 pre-merge index（skip 位原状），set_all
 * 会把用户 merge 前的水合修改（skip=0）误设为 skip → 禁止干预。
 */

#pragma once
#include <string>
#include <vector>

namespace gitfs {

/// fastgit merge 拦截：迭代水合重试 + 成功后全树 skip 重设。
/// @param repo 挂载点（须 Mounted 态）
/// @param args git merge 参数原样透传（不含 repo；可为空 = 合并上游）
/// @return 0 成功（merge 已完成且 skip 重设）；-1 失败（err 附原因；
///         冲突场景工作树保留，err 含 git stderr）
int fastgit_merge(const std::wstring &repo,
                  const std::vector<std::wstring> &args, std::string *err);

} // namespace gitfs
