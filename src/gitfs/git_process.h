// SL-4.11 / 4.12：独立Windows进程边界；旧调用者尚未迁移。
#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace gitfs {
struct ProcessEnvironmentEdit {
    std::wstring key;
    std::optional<std::wstring> value; // nullopt删除；空串保留为空值。
};
struct ProcessRequest {
    std::wstring executable, cwd; // 均须绝对路径，直接启动，不经shell或PATH搜索。
    std::vector<std::wstring> arguments; // 不含argv[0]。
    std::vector<ProcessEnvironmentEdit> environment; // 大小写等价的重复edit明确拒绝。
    std::string input;
    uint32_t timeout_ms = 60000;
    size_t output_limit = 64u * 1024u * 1024u; // stdout / stderr各自上限；超限不算完整。
};
struct ProcessResult {
    bool started = false, exited = false, exit_code_valid = false, timed_out = false;
    bool stdin_complete = false, stdout_complete = false, stderr_complete = false;
    bool cleanup_complete = false;
    bool job_assigned = false, tree_complete = false, tree_terminated = false;
    uint32_t pid = 0, exit_code = 0;
    uint32_t prepare_error = 0, start_error = 0, wait_error = 0, internal_error = 0;
    uint32_t stdin_error = 0, stdout_error = 0, stderr_error = 0, cleanup_error = 0;
    uint32_t job_error = 0;
    size_t stdin_written = 0; // 已完成的管道提交字节，不等于子进程已消费。
    std::string out, err;

    bool complete() const {
        return started && exited && exit_code_valid && !timed_out && stdin_complete &&
            stdout_complete && stderr_complete && cleanup_complete && !prepare_error &&
            !start_error && !wait_error && !internal_error && !stdin_error && !stdout_error &&
            !stderr_error && !cleanup_error && job_assigned && tree_complete && !job_error;
    }
    bool success() const { return complete() && exit_code == 0; }
};

// 每次调用复制继承环境，再仅在私有block中编辑；不修改父环境。调用者须自行协调
// 其他代码修改父环境的时机。本组件不定义Git环境、仓库身份或跨CLI/index协议。
// 工作期限覆盖准备、启动后的进程及IO等待；同步系统调用不可抢占，超时后另做必要
// 终止 / 取消并取得IO最终结果再释放资源，不承诺硬实时返回。Windows 10+创建时
// 通过JOB_LIST加入本次Job，无breakaway；完整成功还要求Job活跃进程归零。
// 失败 / 超时终止本次Job并核对归零。Job不覆盖WMI等外部代理启动，不接受不可信
// 可执行程序的隔离边界；Git调用者须另外隔离配置和隐式程序来源。失败不重试。
ProcessResult run_process(const ProcessRequest &request);
} // namespace gitfs
