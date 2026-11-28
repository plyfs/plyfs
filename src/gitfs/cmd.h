/**
 * @file cmd.h
 *
 * fastgit 子命令入口。参数语法由 cmd_parse 纯解析层负责，执行层只消费
 * 已校验的 GitfsCommandPlan。
 *
 * 命令形态（M3-2 定案，见 docs/FastGit.md §9.2）：
 *   gitfs enable  <repo>           传统仓库 → fastgit 布局
 *   gitfs stop    <repo>           数据根 → 传统仓库
 *   gitfs repair  <repo>           检测布局状态
 *   gitfs mount   <repo>           挂载虚拟视图（阻塞）
 *   gitfs checkout <repo> <target> [--force]   切分支（M3-3 拦截实现）
 *   gitfs clone   <url> [<dir>]                克隆 + 启用 + 挂载（M3-4）
 *
 * 解析规则与纯 parser 的接口见 cmd_parse.h；本入口保留 Git/文件系统/挂载
 * 的副作用执行。解析层可独立单测，确保非法参数在任何外部 I/O 之前失败。
 */

#pragma once

namespace gitfs {

/// fastgit 子命令分发（参数解析 + 执行）。argv 不含 "gitfs"。
/// @return 0 成功；非 0 失败（1 = 参数/用法错误）
int run_gitfs_cmd(int argc, wchar_t **argv);

} // namespace gitfs
