/**
 * @file cmd_parse.h
 *
 * fastgit CLI 的纯参数解析层。这里不得调用 Git、文件系统、挂载或网络 API。
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace gitfs {

struct GitfsCommandPlan {
    std::wstring subcommand;
    std::vector<std::wstring> positional;
    std::vector<std::wstring> passthrough;
    bool force = false;
    bool full = false;
    /// --data-dir <path>：convert/clone/config 的目标位置，或生命周期命令的既有根。
    std::wstring data_dir;
    /// --supervised：强制经由机器单槽监督门控执行（未初始化部署即 fail-closed）。
    bool supervised = false;
    /// checkout --supervised 可选显式监督者管道（仅测试/受控隔离夹具传入；缺省走生产管道）。
    std::wstring supervisor_pipe;
    /// host-run 受控挂载宿主参数
    uint64_t gate_epoch = 0;
    std::string request_id;
    bool no_barrier = false;
    std::wstring custody_spec_pipe;
    std::wstring ready_file;
    /// supervisor-run 独立监督者可选受控停止事件名与多槽模式参数（FG-N5.1）
    std::wstring shutdown_event;
    bool multi_slot = false;
    uint32_t max_slots = 0;
    /// supervisor-init 显式确认在 ProgramData\FastGit 执行一次性管理员初始化
    bool confirm_production_init = false;
    /// supervisor-reset 显式归档阻塞账本并确认在 ProgramData\FastGit 执行受控复位
    bool archive_blocked = false;
    bool confirm_production_reset = false;
    /// sandbox 子命令参数（FG-N5.2）
    std::wstring sandbox_action;
    std::wstring sandbox_ref;
    std::wstring sandbox_branch;
    std::wstring reset_to;
    bool reset_base = false;
    /// cache-run / cache-status / cache-stop 参数（FG-N6 / AS-2）
    std::wstring cache_dir;
    std::wstring cache_pipe;
    uint64_t cache_budget_mb = 0;
    bool cache_budget_set = false;
};

/// 解析 argv（argv[0] 是 gitfs 子命令），只做语法、flag 和参数数量校验。
/// merge 的 repo 后参数原样保存在 passthrough，不解释其中的 git flags。
bool parse_gitfs_command(const std::vector<std::wstring> &args,
                         GitfsCommandPlan *plan,
                         std::wstring *error);

/// 按 git clone 规则从 URL 推导默认目录名；纯字符串操作，不访问文件系统。
std::wstring clone_dir_from_url(const std::wstring &url);

} // namespace gitfs
