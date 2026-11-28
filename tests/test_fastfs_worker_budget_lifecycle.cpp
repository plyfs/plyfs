/**
 * FA05-PROD-03B Worker budget lifecycle 专项。
 *
 * 该测试启动构建树 Worker 与同进程 ServicePipeServer，验证真实 Worker
 * 在 verified descriptor 生命周期中完成 reserve/commit/usage/release：
 * 第一 Worker 占满 hard limit，第二 Worker 必须在 READY 前收到 BUSY；
 * 第一 Worker graceful stop 释放额度后，第三 Worker 才能 READY。
 * 测试不安装 SCM、不启用 production capability、不传输文件数据。
 */

#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_generation_authority.h"
#include "runtime/worker/mount_worker.h"

#include <windows.h>

#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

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
    std::fflush(stdout);                                                  \
} while (0)

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    const std::wstring path(buffer, length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::wstring real_squashfs_fixture()
{
#ifdef UNIONFS_REAL_SOURCE_DIR
    const char *utf8 = UNIONFS_REAL_SOURCE_DIR
        "/tests/fixtures/archive-random/test.squashfs";
    const int length = MultiByteToWideChar(CP_UTF8, 0, utf8, -1,
                                           nullptr, 0);
    if (length <= 1) return {};
    std::wstring path(static_cast<size_t>(length), L'\0');
    if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, path.data(), length) !=
        length) return {};
    path.pop_back();
    return path;
#else
    return {};
#endif
}

bool ensure_directory(const std::wstring &path)
{
    if (path.empty()) return false;
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return true;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

class ScopedEnvironment final {
public:
    ScopedEnvironment(const wchar_t *name, const std::wstring &value)
        : name_(name == nullptr ? L"" : name)
    {
        wchar_t buffer[32768] = {};
        const DWORD length = GetEnvironmentVariableW(
            name_.c_str(), buffer,
            static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
        had_value_ = length != 0 &&
                     length < sizeof(buffer) / sizeof(buffer[0]);
        if (had_value_) old_value_.assign(buffer, length);
        changed_ = !name_.empty() &&
                   SetEnvironmentVariableW(name_.c_str(), value.c_str()) != FALSE;
    }

    ~ScopedEnvironment()
    {
        if (!changed_) return;
        SetEnvironmentVariableW(name_.c_str(),
                                had_value_ ? old_value_.c_str() : nullptr);
    }

    bool changed() const noexcept { return changed_; }

private:
    std::wstring name_;
    std::wstring old_value_;
    bool had_value_ = false;
    bool changed_ = false;
};

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

bool wide_to_utf8(const std::wstring &value, std::string *out)
{
    if (out == nullptr || value.empty() || value.size() > INT_MAX) return false;
    const int size = static_cast<int>(value.size());
    const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                             value.data(), size, nullptr, 0,
                                             nullptr, nullptr);
    if (required <= 0) return false;
    std::string converted(static_cast<size_t>(required), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                            value.data(), size, converted.data(), required,
                            nullptr, nullptr) != required) return false;
    *out = std::move(converted);
    return true;
}

fastfs::worker::MountWorkerPlan make_plan(const std::wstring &source,
                                          const std::wstring &mount_point,
                                          uint8_t seed,
                                          uint64_t requested_bytes)
{
    fastfs::worker::MountWorkerPlan plan;
    plan.request_key.struct_size = static_cast<uint32_t>(sizeof(plan.request_key));
    plan.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&plan.request_key.client_id);
    fastfs_runtime_id_init(&plan.request_key.request_id);
    fastfs_runtime_id_init(&plan.worker_id);
    fastfs_runtime_id_init(&plan.mount_id);
    fastfs_runtime_id_init(&plan.view_id);
    fastfs_runtime_id_init(&plan.generation_id);
    make_id(&plan.request_key.client_id, seed);
    make_id(&plan.request_key.request_id, static_cast<uint8_t>(seed + 20));
    make_id(&plan.worker_id, static_cast<uint8_t>(seed + 40));
    make_id(&plan.mount_id, static_cast<uint8_t>(seed + 60));
    plan.frontend = FASTFS_FRONTEND_AUTO;
    plan.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    plan.requested_budget_bytes = requested_bytes;
    plan.supported_capabilities = FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR;
    plan.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    (void)wide_to_utf8(source, &plan.source);
    (void)wide_to_utf8(mount_point, &plan.mount_point);
    return plan;
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (WriteFile(pipe, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (ReadFile(pipe, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

HANDLE create_control_server(const std::wstring &name)
{
    return CreateNamedPipeW(
        name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1, 64 * 1024, 64 * 1024, 0, nullptr);
}

bool accept_control(HANDLE pipe)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE) return false;
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;
    OVERLAPPED overlapped{};
    overlapped.hEvent = event;
    const BOOL connected = ConnectNamedPipe(pipe, &overlapped);
    if (connected != FALSE || GetLastError() == ERROR_PIPE_CONNECTED) {
        CloseHandle(event);
        return true;
    }
    if (GetLastError() != ERROR_IO_PENDING ||
        WaitForSingleObject(event, 5000) != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &overlapped);
        CloseHandle(event);
        return false;
    }
    DWORD transferred = 0;
    const bool result = GetOverlappedResult(pipe, &overlapped,
                                            &transferred, FALSE) != FALSE;
    CloseHandle(event);
    return result;
}

bool read_status(HANDLE pipe, fastfs_worker_status *out)
{
    if (out == nullptr) return false;
    fastfs_ipc_frame_header header{};
    if (!read_all(pipe, &header, sizeof(header)) ||
        header.message_type != FASTFS_WORKER_MESSAGE_STATUS ||
        (header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        header.payload_size != sizeof(*out) ||
        !fastfs_ipc_frame_is_valid(&header,
                                   sizeof(header) + header.payload_size,
                                   FASTFS_IPC_MAX_PAYLOAD_DEFAULT) ||
        !read_all(pipe, out, sizeof(*out)) ||
        !fastfs_worker_status_is_valid(out)) return false;
    return true;
}

bool expect_status(HANDLE pipe,
                   uint32_t expected_state,
                   uint32_t expected_phase,
                   fastfs_status_t expected_status,
                   bool expected_registration,
                   bool expected_ready,
                   fastfs_worker_status *out)
{
    if (!read_status(pipe, out)) return false;
    return out->state == expected_state && out->phase == expected_phase &&
           out->status == expected_status &&
           out->registration_valid == (expected_registration ? 1u : 0u) &&
           out->ready == (expected_ready ? 1u : 0u);
}

bool wait_ready(HANDLE pipe, fastfs_worker_status *out)
{
    return expect_status(pipe, FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                         FASTFS_WORKER_PHASE_PLAN, FASTFS_STATUS_OK,
                         false, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_REGISTERING,
                         FASTFS_WORKER_PHASE_SERVICE, FASTFS_STATUS_OK,
                         false, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_REGISTERED,
                         FASTFS_WORKER_PHASE_SERVICE, FASTFS_STATUS_OK,
                         true, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_REGISTERED,
                         FASTFS_WORKER_PHASE_BACKEND, FASTFS_STATUS_OK,
                         true, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_REGISTERED,
                         FASTFS_WORKER_PHASE_FRONTEND, FASTFS_STATUS_OK,
                         true, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_READY,
                         FASTFS_WORKER_PHASE_FRONTEND, FASTFS_STATUS_OK,
                         true, true, out) &&
           out->view_id_valid == 1 && out->generation_id_valid == 1 &&
           !fastfs_runtime_id_is_zero(&out->view_id) &&
           !fastfs_runtime_id_is_zero(&out->generation_id) &&
           fastfs_worker_descriptor_ref_is_valid(&out->descriptor);
}

bool expect_budget_failure(HANDLE pipe, fastfs_worker_status *out)
{
    return expect_status(pipe, FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                         FASTFS_WORKER_PHASE_PLAN, FASTFS_STATUS_OK,
                         false, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_REGISTERING,
                         FASTFS_WORKER_PHASE_SERVICE, FASTFS_STATUS_OK,
                         false, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_REGISTERED,
                         FASTFS_WORKER_PHASE_SERVICE, FASTFS_STATUS_OK,
                         true, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_REGISTERED,
                         FASTFS_WORKER_PHASE_BACKEND, FASTFS_STATUS_OK,
                         true, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_REGISTERED,
                         FASTFS_WORKER_PHASE_FRONTEND, FASTFS_STATUS_OK,
                         true, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_FAILED,
                         FASTFS_WORKER_PHASE_FRONTEND, FASTFS_STATUS_BUSY,
                         false, false, out);
}

bool send_stop(HANDLE pipe, uint8_t seed, fastfs_worker_status *out)
{
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = FASTFS_WORKER_MESSAGE_STOP;
    header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    make_id(&header.request_id, seed);
    return write_all(pipe, &header, sizeof(header)) &&
           expect_status(pipe, FASTFS_WORKER_STATE_DRAINING,
                         FASTFS_WORKER_PHASE_CONTROL, FASTFS_STATUS_OK,
                         true, false, out) &&
           expect_status(pipe, FASTFS_WORKER_STATE_STOPPED,
                         FASTFS_WORKER_PHASE_CONTROL, FASTFS_STATUS_OK,
                         false, false, out);
}

bool launch_worker(const std::wstring &worker_path,
                   const std::wstring &plan_path,
                   const std::wstring &control_pipe,
                   const std::wstring &service_pipe,
                   PROCESS_INFORMATION *out)
{
    if (out == nullptr) return false;
    std::memset(out, 0, sizeof(*out));
    /* 必须显式给 --service-pipe：省略时 Worker 回落到固定生产 pipe
     * （mount_worker.cpp 的默认 FASTFS_SERVICE_PIPE_NAME），请求会打到运行中的
     * 固定 Service，而不是本进程内的隔离 Server。 */
    const std::wstring command =
        L"\"" + worker_path + L"\" --plan \"" + plan_path +
        L"\" --control-pipe \"" + control_pipe + L"\" --service-pipe \"" +
        service_pipe + L"\" --timeout-ms 1500";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    return CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, FALSE,
                          CREATE_NO_WINDOW, nullptr, module_directory().c_str(),
                          &startup, out) != FALSE;
}

bool wait_exit(PROCESS_INFORMATION *process, DWORD expected_code)
{
    if (process == nullptr || process->hProcess == nullptr ||
        WaitForSingleObject(process->hProcess, 10000) != WAIT_OBJECT_0) {
        return false;
    }
    DWORD code = 1;
    return GetExitCodeProcess(process->hProcess, &code) != FALSE &&
           code == expected_code;
}

void terminate_if_running(PROCESS_INFORMATION *process)
{
    if (process == nullptr || process->hProcess == nullptr) return;
    if (WaitForSingleObject(process->hProcess, 0) != WAIT_OBJECT_0) {
        TerminateProcess(process->hProcess, 137);
        WaitForSingleObject(process->hProcess, 5000);
    }
}

void close_process(PROCESS_INFORMATION *process)
{
    if (process == nullptr) return;
    if (process->hThread != nullptr) CloseHandle(process->hThread);
    if (process->hProcess != nullptr) CloseHandle(process->hProcess);
    *process = PROCESS_INFORMATION{};
}

} // namespace

int main()
{
    using namespace fastfs::service;
    using namespace fastfs::worker;
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("==== FA05-PROD-03B Worker budget lifecycle ====\n");

    const std::wstring module_dir = module_directory();
    const std::wstring root = module_dir + L"\\test-work\\fa05-worker-budget-" +
                              std::to_wstring(GetCurrentProcessId()) + L"-" +
                              std::to_wstring(GetTickCount64());
    const std::wstring runtime_root = root + L"\\runtime";
    const std::wstring recovery_root = root + L"\\recovery";
    const std::wstring source = root + L"\\source.squashfs";
    const std::wstring mount1 = root + L"\\mount1";
    const std::wstring mount2 = root + L"\\mount2";
    const std::wstring mount3 = root + L"\\mount3";
    /* mount root **不预创建**：FA06.11 §6.1 的目录 identity 契约要求"没有 identity
     * 事实时只能挂载尚不存在的挂载点（由 provider 创建）"，预创建会被 Worker 以
     * ACCESS_DENIED 拒绝。这也与 2026-10-14 回归收口的方向一致（挂载根由 Worker
     * 创建的测试夹具不再预创建 mount root）。 */
    CHECK("隔离 Worker budget 根目录可创建",
          ensure_directory(module_dir + L"\\test-work") &&
          ensure_directory(root) && ensure_directory(runtime_root) &&
          ensure_directory(recovery_root));
    const std::wstring fixture = real_squashfs_fixture();
    CHECK("复制隔离真实 SquashFS fixture",
          !fixture.empty() && CopyFileW(fixture.c_str(), source.c_str(), FALSE));
    ScopedEnvironment runtime_environment(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                          runtime_root);
    CHECK("Worker 使用隔离 runtime 根", runtime_environment.changed());

    const std::wstring worker_path = module_dir + L"\\plyfs-worker.exe";
    CHECK("构建树 Worker 可执行文件存在",
          GetFileAttributesW(worker_path.c_str()) != INVALID_FILE_ATTRIBUTES);

    ServiceLifecycle lifecycle;
    CHECK("Service lifecycle 可启动", lifecycle.start());
    /* 隔离 pipe：固定生产 pipe 可能被运行中的固定 Service 持有。 */
    const std::wstring service_pipe =
        std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"worker-budget-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    ServicePipeServer server(lifecycle, service_pipe);
    ServiceGenerationAuthorityRegistry authority(server.service_epoch());
    server.bind_generation_authority(&authority, recovery_root);
    CHECK("Object hard budget 固定为 64 字节",
          server.set_resource_limit(ResourceCategory::Object, 64, 64));
    CHECK("Service pipe server 可启动", server.start());

    MountWorkerPlan plan1 = make_plan(source, mount1, 10, 64);
    MountWorkerPlan plan2 = make_plan(source, mount2, 20, 1);
    MountWorkerPlan plan3 = make_plan(source, mount3, 30, 1);
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    const std::wstring plan_path1 = root + L"\\worker1.fplan";
    const std::wstring plan_path2 = root + L"\\worker2.fplan";
    const std::wstring plan_path3 = root + L"\\worker3.fplan";
    CHECK("三个 budget plan 均通过 bounded 原子发布",
          write_mount_worker_plan(plan_path1, plan1, &plan_status, &plan_error) &&
          write_mount_worker_plan(plan_path2, plan2, &plan_status, &plan_error) &&
          write_mount_worker_plan(plan_path3, plan3, &plan_status, &plan_error));

    PROCESS_INFORMATION worker1{};
    const std::wstring control_name1 =
        L"\\\\.\\pipe\\fastfs-mount-budget-" +
        std::to_wstring(GetCurrentProcessId()) + L"-1";
    HANDLE control1 = create_control_server(control_name1);
    const bool worker1_started =
        control1 != INVALID_HANDLE_VALUE &&
        launch_worker(worker_path, plan_path1, control_name1, service_pipe, &worker1) &&
        accept_control(control1);
    fastfs_worker_status status{};
    bool worker1_ready = worker1_started && wait_ready(control1, &status);
    CHECK("第一 Worker 完成 reserve/commit/usage 后才 READY",
          worker1_ready && status.service_epoch != 0 &&
          status.registration_valid == 1);

    PROCESS_INFORMATION worker2{};
    const std::wstring control_name2 =
        L"\\\\.\\pipe\\fastfs-mount-budget-" +
        std::to_wstring(GetCurrentProcessId()) + L"-2";
    HANDLE control2 = create_control_server(control_name2);
    const bool worker2_started =
        control2 != INVALID_HANDLE_VALUE &&
        launch_worker(worker_path, plan_path2, control_name2, service_pipe, &worker2) &&
        accept_control(control2);
    fastfs_worker_status status2{};
    const bool worker2_failed = worker2_started &&
        expect_budget_failure(control2, &status2);
    CHECK("第二 Worker 在 hard limit 下 READY 前收到 BUSY",
          worker2_failed && wait_exit(&worker2,
                                      static_cast<DWORD>(FASTFS_STATUS_BUSY)));

    CHECK("第一 Worker graceful stop 完成 release",
          worker1_ready && send_stop(control1, 41, &status) &&
          wait_exit(&worker1, static_cast<DWORD>(FASTFS_STATUS_OK)));

    PROCESS_INFORMATION worker3{};
    const std::wstring control_name3 =
        L"\\\\.\\pipe\\fastfs-mount-budget-" +
        std::to_wstring(GetCurrentProcessId()) + L"-3";
    HANDLE control3 = create_control_server(control_name3);
    const bool worker3_started =
        control3 != INVALID_HANDLE_VALUE &&
        launch_worker(worker_path, plan_path3, control_name3, service_pipe, &worker3) &&
        accept_control(control3);
    fastfs_worker_status status3{};
    const bool worker3_ready = worker3_started && wait_ready(control3, &status3);
    CHECK("release 后第三 Worker 可重新获得额度并 READY",
          worker3_ready && send_stop(control3, 42, &status3) &&
          wait_exit(&worker3, static_cast<DWORD>(FASTFS_STATUS_OK)));

    terminate_if_running(&worker1);
    terminate_if_running(&worker2);
    terminate_if_running(&worker3);
    close_process(&worker1);
    close_process(&worker2);
    close_process(&worker3);
    if (control1 != INVALID_HANDLE_VALUE) CloseHandle(control1);
    if (control2 != INVALID_HANDLE_VALUE) CloseHandle(control2);
    if (control3 != INVALID_HANDLE_VALUE) CloseHandle(control3);
    lifecycle.request_stop();
    server.stop();
    lifecycle.finish();

    std::printf("==== FA05-PROD-03B Worker budget lifecycle: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
