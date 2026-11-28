/**
 * @file process_launch_policy.h
 *
 * FA05-I02B-6D Token/Job/继承策略的纯策略契约。
 *
 * 本文件只描述 Normal Mount Process Runner 的安全启动前提，不打开 Token、创建 Job、
 * 启动进程或保存 HANDLE。真实 runner 必须先通过本策略，再按同一事实执行 Windows API。
 */

#ifndef FASTFS_PROCESS_LAUNCH_POLICY_H
#define FASTFS_PROCESS_LAUNCH_POLICY_H

#include <windows.h>

#include <cstdint>
#include <string>

namespace fastfs::worker {

enum class WorkerProcessTokenSource : uint32_t {
    CurrentProcess = 1,
};

enum class WorkerChildPropagation : uint32_t {
    JobObject = 1,
};

struct WorkerProcessLaunchPolicy final {
    WorkerProcessTokenSource token_source =
        WorkerProcessTokenSource::CurrentProcess;
    WorkerChildPropagation child_propagation =
        WorkerChildPropagation::JobObject;
    bool job_required = true;
    bool kill_on_job_close = true;
    bool allow_breakaway = false;
    bool inherit_handles = false;
    bool allow_token_override = false;
    bool allow_system_token = false;

    static WorkerProcessLaunchPolicy normal_mount_default() noexcept
    {
        return WorkerProcessLaunchPolicy();
    }

    bool is_valid(std::string *error = nullptr) const
    {
        auto fail = [error](const char *message) {
            if (error != nullptr) *error = message == nullptr ? "" : message;
            return false;
        };
        if (token_source != WorkerProcessTokenSource::CurrentProcess) {
            return fail("Normal Mount runner requires the current process token");
        }
        if (child_propagation != WorkerChildPropagation::JobObject) {
            return fail("child propagation must use the session Job Object");
        }
        if (!job_required || !kill_on_job_close) {
            return fail("the session Job Object and KILL_ON_JOB_CLOSE are required");
        }
        if (allow_breakaway) {
            return fail("Job breakaway is forbidden");
        }
        if (inherit_handles) {
            return fail("target handle inheritance is forbidden");
        }
        if (allow_token_override) {
            return fail("token override is forbidden");
        }
        if (allow_system_token) {
            return fail("SYSTEM token is forbidden");
        }
        if (error != nullptr) error->clear();
        return true;
    }

    DWORD process_creation_flags() const noexcept
    {
        /* CREATE_SUSPENDED 允许 runner 先完成 Job/identity/bootstrap 门禁；
         * 不返回 CREATE_BREAKAWAY_FROM_JOB，也不依赖 CREATE_NEW_PROCESS_GROUP。 */
        return CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
    }

    DWORD job_limit_flags() const noexcept
    {
        return JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
};

} // namespace fastfs::worker

#endif /* FASTFS_PROCESS_LAUNCH_POLICY_H */
