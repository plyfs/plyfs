/**
 * @file clone.h
 *
 * fastgit clone 流程（M3-4 + M4-1 partial 集成，MIT）。
 *
 * 定位：`gitfs clone <url> [<dir>] [--full]` —— 一步完成"克隆 + 虚拟化启用"，
 * 之后由 CLI 自动挂载。步骤：
 *
 *   git clone [--filter=blob:none] --no-checkout <url> <dir>
 *                                         （M4-1：默认 partial——blob 按需
 *                                           下载；--full 全量；远程走系统
 *                                           git：https 凭证/本地路径直接支持）
 *   git -C <dir> read-tree HEAD            （clone --no-checkout 后 index
 *                                          为空；skip-worktree 全量设置
 *                                          需要 index 条目）
 *   fastgit_enable(dir)                    （工作树为空 → 无用户文件，
 *                                          纯布局转换 + skip 全设）
 *
 * partial 语义（M4-1）：clone 默认 `--filter=blob:none`（tree/commit 全量、
 * blob 按需）。虚拟视图读取缺失 blob 时 GitObjectStore 回退 `git cat-file`
 * 触发 lazy fetch（见 git_object_store.h）。弱网提示由 CLI 打印。
 */

#pragma once
#include <string>

namespace gitfs {

/// fastgit clone：克隆（--no-checkout）+ 填充 index + 启用虚拟化。
/// @param url 远程地址（https/file/本地路径；本地路径直接用系统 git 语义）
/// @param dir 目标目录（不存在或已存在且为空；成功后为挂载点）
/// @param full true = 全量克隆（不带 --filter）；false = partial
///        （--filter=blob:none，blob 按需下载，默认）
/// @return 0 成功（数据根 <dir>.fastgit 就绪，repair = Enabled）；
///         -1 失败（err 附原因；失败时 dir 可能残留，可删除重试）
int fastgit_clone(const std::wstring &url, const std::wstring &dir, bool full,
                  std::string *err, const std::wstring &data_dir = L"");

} // namespace gitfs
