/**
 * FA05-I02B-6D Token/Job/继承策略专项。
 *
 * 只验证 Normal Mount runner 的纯策略契约；不创建 Token、Job 或目标进程。
 */

#include "runtime/worker/process_launch_policy.h"

#include <cstdio>
#include <string>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

} // namespace

int main()
{
    using fastfs::worker::WorkerChildPropagation;
    using fastfs::worker::WorkerProcessLaunchPolicy;
    using fastfs::worker::WorkerProcessTokenSource;

    std::printf("==== FA05-I02B-6D Worker Token/Job/继承策略 ====\n");
    WorkerProcessLaunchPolicy policy =
        WorkerProcessLaunchPolicy::normal_mount_default();
    std::string error;
    CHECK("Normal Mount 默认策略有效",
          policy.is_valid(&error) && error.empty());
    CHECK("默认 Token 来源为 Worker 当前进程安全上下文",
          policy.token_source == WorkerProcessTokenSource::CurrentProcess);
    CHECK("默认子进程传播仅使用 session Job Object",
          policy.child_propagation == WorkerChildPropagation::JobObject);
    CHECK("默认 Job 必须启用并设置 KILL_ON_JOB_CLOSE",
          policy.job_required && policy.kill_on_job_close &&
          policy.job_limit_flags() == JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE);
    CHECK("默认目标进程不继承句柄且不允许 breakaway",
          !policy.inherit_handles && !policy.allow_breakaway);
    CHECK("默认创建 flags 允许挂 Job 前暂停且不含危险继承",
          (policy.process_creation_flags() & CREATE_SUSPENDED) != 0 &&
          (policy.process_creation_flags() & CREATE_UNICODE_ENVIRONMENT) != 0 &&
          (policy.process_creation_flags() & CREATE_BREAKAWAY_FROM_JOB) == 0 &&
          (policy.process_creation_flags() & CREATE_NEW_CONSOLE) == 0);

    WorkerProcessLaunchPolicy invalid = policy;
    invalid.job_required = false;
    CHECK("关闭 Job 时 fail-closed",
          !invalid.is_valid(&error) && !error.empty());
    invalid = policy;
    invalid.kill_on_job_close = false;
    CHECK("关闭 KILL_ON_JOB_CLOSE 时 fail-closed",
          !invalid.is_valid(&error) && !error.empty());
    invalid = policy;
    invalid.allow_breakaway = true;
    CHECK("允许 Job breakaway 时拒绝",
          !invalid.is_valid(&error) && !error.empty());
    invalid = policy;
    invalid.inherit_handles = true;
    CHECK("允许目标句柄继承时拒绝",
          !invalid.is_valid(&error) && !error.empty());
    invalid = policy;
    invalid.allow_token_override = true;
    CHECK("允许外部 Token override 时拒绝",
          !invalid.is_valid(&error) && !error.empty());
    invalid = policy;
    invalid.allow_system_token = true;
    CHECK("允许 SYSTEM Token 时拒绝",
          !invalid.is_valid(&error) && !error.empty());
    invalid = policy;
    invalid.token_source = static_cast<WorkerProcessTokenSource>(99);
    CHECK("未知 Token 来源时拒绝",
          !invalid.is_valid(&error) && !error.empty());

    std::printf("==== Worker Process Policy: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
