/** FA05-I02B-6D：Normal Mount runner 私有 Process/Job lifecycle 专项。 */

#include "runtime/worker/normal_process_runner.h"

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <string>

namespace {
int g_tests = 0;
int g_failures = 0;

#define CHECK(label, condition) do { \
    ++g_tests; \
    if (!(condition)) { \
        ++g_failures; \
        std::printf("FAIL: %s\n", label); \
    } \
} while (0)

std::wstring system_path(const wchar_t *leaf)
{
    wchar_t buffer[MAX_PATH]{};
    const UINT size = GetSystemDirectoryW(buffer, MAX_PATH);
    if (size == 0 || size >= MAX_PATH) return {};
    std::wstring path(buffer, size);
    path += L"\\";
    path += leaf;
    return path;
}

std::wstring self_executable_path()
{
    wchar_t buffer[MAX_PATH]{};
    const DWORD size = GetModuleFileNameW(nullptr, buffer, MAX_PATH);
    return size == 0 || size >= MAX_PATH ? std::wstring()
                                         : std::wstring(buffer, size);
}

struct FaultContext final {
    fastfs::worker::NormalProcessLaunchStep step;
    DWORD created_process_id = 0;
};

bool should_fail(fastfs::worker::NormalProcessLaunchStep step, void *opaque)
{
    const auto *context = static_cast<const FaultContext *>(opaque);
    return context != nullptr && context->step == step;
}

void process_created(DWORD process_id, void *opaque)
{
    auto *context = static_cast<FaultContext *>(opaque);
    if (context != nullptr) context->created_process_id = process_id;
}

bool process_is_gone(DWORD process_id)
{
    if (process_id == 0) return true;
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                 FALSE, process_id);
    if (process == nullptr) return true;
    const DWORD wait = WaitForSingleObject(process, 2000);
    CloseHandle(process);
    return wait == WAIT_OBJECT_0;
}
}

int main(int argc, char **argv)
{
    /* 由父测试进程启动的同一 binary：验证 bInheritHandles=FALSE。 */
    if (argc == 3 && std::string(argv[1]) == "--probe-handle") {
        char *end = nullptr;
        const unsigned long long raw = std::strtoull(argv[2], &end, 0);
        if (end == argv[2] || *end != '\0' || raw == 0) return 2;
        const HANDLE candidate = reinterpret_cast<HANDLE>(
            static_cast<uintptr_t>(raw));
        /* 只有继承了父 Event 的同一个对象，SetEvent 才会成功并影响父侧状态。 */
        return SetEvent(candidate) ? 7 : 0;
    }

    using fastfs::worker::NormalProcessLaunchSpec;
    using fastfs::worker::NormalProcessSession;

    const std::wstring cmd = system_path(L"cmd.exe");
    const std::wstring system_dir = system_path(L"").substr(
        0, system_path(L"").find_last_of(L'\\'));
    CHECK("解析绝对 cmd.exe 路径", !cmd.empty());
    CHECK("解析系统工作目录", !system_dir.empty());

    NormalProcessLaunchSpec exit_spec;
    exit_spec.executable_path = cmd;
    exit_spec.working_directory = system_dir;
    exit_spec.arguments = {L"/c", L"exit 7"};
    std::unique_ptr<NormalProcessSession> session;
    std::string error;
    CHECK("创建挂起进程并完成 Job/Token/Resume gate",
          NormalProcessSession::launch(exit_spec, &session, &error) &&
          session != nullptr && session->running());
    if (session) {
        CHECK("目标进程有非零身份事实",
              session->process_id() != 0 &&
              session->process_creation_time() != 0);
        CHECK("TokenUser/TokenSessionId 与 Worker 一致",
              session->token_matches_current(&error));
        CHECK("目标进程属于 session Job",
              session->is_in_session_job(&error));
        CHECK("Job 仅启用 KILL_ON_JOB_CLOSE",
              session->job_has_kill_on_close_only(&error));
        uint32_t active = 0;
        CHECK("启动后 Job 至少有根进程",
              session->query_active_processes(&active, &error) && active >= 1);
        uint32_t exit_code = 0;
        CHECK("自然退出和退出码可观察",
              session->wait(5000, &exit_code, &error) && exit_code == 7 &&
              session->stopped());
        CHECK("已停止 session 可幂等 stop",
              session->stop(1000, &error));
    }

    NormalProcessLaunchSpec long_spec;
    long_spec.executable_path = cmd;
    long_spec.working_directory = system_dir;
    long_spec.arguments = {L"/c", L"ping -n 30 127.0.0.1 > nul"};
    session.reset();
    CHECK("启动可停止的长进程树",
          NormalProcessSession::launch(long_spec, &session, &error) &&
          session != nullptr && session->running());
    if (session) {
        bool saw_child = false;
        for (int attempt = 0; attempt != 100; ++attempt) {
            uint32_t active = 0;
            if (session->query_active_processes(&active, &error) && active >= 2) {
                saw_child = true;
                break;
            }
            Sleep(10);
        }
        CHECK("子进程加入同一 session Job",
              saw_child);
        CHECK("stop 终止 Job 进程树并收口句柄",
              session->stop(5000, &error) && session->stopped());
    }

    SECURITY_ATTRIBUTES inheritable_attributes{};
    inheritable_attributes.nLength = sizeof(inheritable_attributes);
    inheritable_attributes.bInheritHandle = TRUE;
    HANDLE parent_only = CreateEventW(&inheritable_attributes, TRUE, FALSE,
                                      nullptr);
    const std::wstring self = self_executable_path();
    NormalProcessLaunchSpec handle_spec;
    handle_spec.executable_path = self;
    handle_spec.arguments = {
        L"--probe-handle",
        std::to_wstring(reinterpret_cast<uintptr_t>(parent_only)),
    };
    session.reset();
    uint32_t handle_probe_exit = 99;
    CHECK("显式可继承句柄未传入目标进程",
          parent_only != nullptr && !self.empty() &&
          NormalProcessSession::launch(handle_spec, &session, &error) &&
          session != nullptr && session->wait(5000, &handle_probe_exit, &error) &&
          handle_probe_exit == 0 &&
          WaitForSingleObject(parent_only, 0) == WAIT_TIMEOUT);
    if (parent_only != nullptr) CloseHandle(parent_only);
    session.reset();

    NormalProcessLaunchSpec invalid = exit_spec;
    invalid.executable_path = L"C:\\does-not-exist\\fastfs-runner.exe";
    session.reset();
    CHECK("不存在 executable 在创建 Job 前 fail-closed",
          !NormalProcessSession::launch(invalid, &session, &error) &&
          session == nullptr && !error.empty());

    const fastfs::worker::NormalProcessLaunchStep fault_steps[] = {
        fastfs::worker::NormalProcessLaunchStep::CreateJob,
        fastfs::worker::NormalProcessLaunchStep::ConfigureJob,
        fastfs::worker::NormalProcessLaunchStep::CreateProcess,
        fastfs::worker::NormalProcessLaunchStep::AssignProcess,
        fastfs::worker::NormalProcessLaunchStep::TokenValidation,
        fastfs::worker::NormalProcessLaunchStep::JobMembershipValidation,
        fastfs::worker::NormalProcessLaunchStep::JobLimitValidation,
        fastfs::worker::NormalProcessLaunchStep::Resume,
    };
    for (const auto step : fault_steps) {
        FaultContext context{step};
        const fastfs::worker::NormalProcessLaunchHooks hooks{
            should_fail, process_created, &context};
        session.reset();
        error.clear();
        CHECK("Create/Assign/验证/Resume 故障注入 fail-closed",
              !NormalProcessSession::launch(
                  exit_spec, &session, &error, &hooks) &&
              session == nullptr && !error.empty() &&
              process_is_gone(context.created_process_id));
    }

    std::printf("==== Worker Process Runner: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
