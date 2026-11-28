#include "../src/runtime/service/service_worker_gated_recovery_probe.h"

#include <windows.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

namespace {

using fastfs::service::ServiceWorkerGatedRecoveryProbe;
using fastfs::service::probe_service_worker_gated_recovery;

unsigned checks = 0;
unsigned failures = 0;

void check(const char *name, bool condition)
{
    ++checks;
    if (!condition) ++failures;
    std::printf("[%s] %s\n", condition ? "PASS" : "FAIL", name);
}

void close_handle(HANDLE &handle) noexcept
{
    if (handle != nullptr && handle != INVALID_HANDLE_VALUE)
        CloseHandle(handle);
    handle = nullptr;
}

std::wstring handle_text(HANDLE handle)
{
    return std::to_wstring(static_cast<unsigned long long>(
        reinterpret_cast<uintptr_t>(handle)));
}

void add_hex(std::wstring *text, uint64_t value, unsigned digits)
{
    constexpr wchar_t hex[] = L"0123456789abcdef";
    for (unsigned index = 0; index < digits; ++index) {
        const unsigned shift = (digits - index - 1) * 4;
        text->push_back(hex[(value >> shift) & 0xf]);
    }
}

std::wstring unique_token()
{
    static uint32_t sequence = 0;
    std::wstring token;
    token.reserve(32);
    add_hex(&token, GetCurrentProcessId(), 8);
    add_hex(&token, GetTickCount64(), 16);
    add_hex(&token, ++sequence, 8);
    return token;
}

uint64_t creation_time(HANDLE process)
{
    FILETIME creation{}, exit_time{}, kernel_time{}, user_time{};
    if (GetProcessTimes(process, &creation, &exit_time,
                        &kernel_time, &user_time) == FALSE) return 0;
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    return value.QuadPart;
}

int child_main(const wchar_t *job_text, const wchar_t *gate_text,
               const wchar_t *exit_text)
{
    auto parse = [](const wchar_t *value) -> HANDLE {
        if (value == nullptr || *value == L'\0') return nullptr;
        wchar_t *end = nullptr;
        const auto number = std::wcstoull(value, &end, 10);
        if (end == value || *end != L'\0' || number == 0 ||
            number > UINTPTR_MAX) return nullptr;
        const auto handle = reinterpret_cast<HANDLE>(
            static_cast<uintptr_t>(number));
        DWORD flags = 0;
        return GetHandleInformation(handle, &flags) != FALSE &&
                       SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) !=
                           FALSE
                   ? handle : nullptr;
    };
    HANDLE job = parse(job_text);
    HANDLE gate = std::wcscmp(gate_text, L"0") == 0
        ? nullptr : parse(gate_text);
    HANDLE exit_event = parse(exit_text);
    if (job == nullptr || exit_event == nullptr ||
        (std::wcscmp(gate_text, L"0") != 0 && gate == nullptr)) return 3;
    const DWORD gate_wait = gate == nullptr
        ? WAIT_OBJECT_0 : WaitForSingleObject(gate, 20000);
    const DWORD exit_wait = gate_wait == WAIT_OBJECT_0
        ? WaitForSingleObject(exit_event, 20000) : WAIT_FAILED;
    close_handle(gate);
    close_handle(job);
    close_handle(exit_event);
    return exit_wait == WAIT_OBJECT_0 ? 0 : 4;
}

struct Fixture final {
    std::wstring token;
    std::wstring pipe_name;
    std::wstring gate_name;
    HANDLE job = nullptr;
    HANDLE gate = nullptr;
    HANDLE exit_event = nullptr;
    std::vector<HANDLE> children;
    DWORD first_pid = 0;
    uint64_t first_creation_time = 0;

    Fixture() = default;
    Fixture(const Fixture &) = delete;
    Fixture &operator=(const Fixture &) = delete;
    ~Fixture()
    {
        if (exit_event != nullptr) SetEvent(exit_event);
        if (gate != nullptr) SetEvent(gate);
        else if (!gate_name.empty()) {
            HANDLE reopened = OpenEventW(EVENT_MODIFY_STATE, FALSE,
                                         gate_name.c_str());
            if (reopened != nullptr) {
                SetEvent(reopened);
                CloseHandle(reopened);
            }
        }
        for (HANDLE &child : children) {
            if (child != nullptr && WaitForSingleObject(child, 5000) !=
                                        WAIT_OBJECT_0) {
                TerminateProcess(child, 5);
                WaitForSingleObject(child, 5000);
            }
            close_handle(child);
        }
        close_handle(exit_event);
        close_handle(gate);
        close_handle(job);
    }

    bool create(unsigned process_limit = 1, bool with_gate = true)
    {
        token = unique_token();
        pipe_name = L"\\\\.\\pipe\\fastfs-mount-" + token;
        const std::wstring job_name =
            L"Local\\FastFS.ServiceWorker.Job." + token;
        gate_name = L"Local\\FastFS.ServiceWorker.Gate." + token;
        SetLastError(ERROR_SUCCESS);
        job = CreateJobObjectW(nullptr, job_name.c_str());
        if (job == nullptr || GetLastError() == ERROR_ALREADY_EXISTS)
            return false;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = process_limit;
        if (SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                    &limits, sizeof(limits)) == FALSE)
            return false;
        if (with_gate) {
            SetLastError(ERROR_SUCCESS);
            gate = CreateEventW(nullptr, TRUE, FALSE, gate_name.c_str());
            if (gate == nullptr || GetLastError() == ERROR_ALREADY_EXISTS)
                return false;
        }
        exit_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        return exit_event != nullptr;
    }

    bool launch_child()
    {
        if (job == nullptr || exit_event == nullptr) return false;
        HANDLE child_job = nullptr;
        HANDLE child_gate = nullptr;
        HANDLE child_exit = nullptr;
        const bool duplicates =
            DuplicateHandle(GetCurrentProcess(), job, GetCurrentProcess(),
                            &child_job, JOB_OBJECT_QUERY, TRUE, 0) != FALSE &&
            (gate == nullptr ||
             DuplicateHandle(GetCurrentProcess(), gate, GetCurrentProcess(),
                             &child_gate, SYNCHRONIZE, TRUE, 0) != FALSE) &&
            DuplicateHandle(GetCurrentProcess(), exit_event, GetCurrentProcess(),
                            &child_exit, SYNCHRONIZE, TRUE, 0) != FALSE;
        if (!duplicates) {
            close_handle(child_job);
            close_handle(child_gate);
            close_handle(child_exit);
            return false;
        }
        HANDLE inherited[3] = {child_job, child_exit, child_gate};
        const size_t inherited_count = child_gate == nullptr ? 2 : 3;
        HANDLE job_list[1] = {job};
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 2, 0, &bytes);
        std::vector<uint8_t> storage(bytes);
        auto *attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
            storage.data());
        const bool initialized = bytes != 0 &&
            InitializeProcThreadAttributeList(attrs, 2, 0, &bytes) != FALSE;
        bool attribute_set = initialized &&
            UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                      inherited,
                                      inherited_count * sizeof(HANDLE),
                                      nullptr, nullptr) != FALSE &&
            UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                      job_list, sizeof(job_list),
                                      nullptr, nullptr) != FALSE;

        std::array<wchar_t, 32768> image{};
        const DWORD length = GetModuleFileNameW(
            nullptr, image.data(), static_cast<DWORD>(image.size()));
        std::wstring command;
        if (attribute_set && length > 0 && length < image.size()) {
            command = L"\"" + std::wstring(image.data(), length) +
                L"\" --gated-probe-child " + handle_text(child_job) + L" " +
                (child_gate == nullptr ? L"0" : handle_text(child_gate)) +
                L" " + handle_text(child_exit);
        }
        std::vector<wchar_t> mutable_command(command.begin(), command.end());
        mutable_command.push_back(L'\0');
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.lpAttributeList = attrs;
        PROCESS_INFORMATION process{};
        const bool spawned = !command.empty() &&
            CreateProcessW(image.data(), mutable_command.data(), nullptr,
                           nullptr, TRUE,
                           CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                           nullptr, nullptr, &startup.StartupInfo,
                           &process) != FALSE;
        if (initialized) DeleteProcThreadAttributeList(attrs);
        close_handle(child_job);
        close_handle(child_gate);
        close_handle(child_exit);
        if (!spawned) return false;
        CloseHandle(process.hThread);
        children.push_back(process.hProcess);
        const bool alive = WaitForSingleObject(process.hProcess, 0) ==
            WAIT_TIMEOUT;
        const uint64_t created = creation_time(process.hProcess);
        if (first_pid == 0) {
            first_pid = process.dwProcessId;
            first_creation_time = created;
        }
        return alive && created != 0;
    }

    /* 模拟旧 Service 的 Job/gate 句柄释放，子进程仍独立 pin 命名对象。 */
    void close_parent_objects() noexcept
    {
        close_handle(job);
        close_handle(gate);
    }
};

void exercise_exact_reopen()
{
    Fixture fixture;
    const bool ready = fixture.create() && fixture.launch_child();
    check("隔离 Job/gate 子进程在未放行时存活", ready);
    if (!ready) return;
    fixture.close_parent_objects();

    DWORD error = 0;
    ServiceWorkerGatedRecoveryProbe pin;
    const bool reopened = probe_service_worker_gated_recovery(
        fixture.pipe_name, fixture.first_pid,
        fixture.first_creation_time, &pin, &error);
    check("旧创建方关闭 Job/gate 后按 durable pipe token 重开精确对象",
          reopened && pin.valid() && pin.process_id() == fixture.first_pid &&
              pin.creation_time() == fixture.first_creation_time &&
              error == ERROR_SUCCESS);
    check("再次核验 pinned Job 唯一成员与未触发 gate",
          reopened && pin.revalidate(&error) && error == ERROR_SUCCESS);

    ServiceWorkerGatedRecoveryProbe wrong_pid;
    const bool mismatched_pid = probe_service_worker_gated_recovery(
        fixture.pipe_name, GetCurrentProcessId(),
        fixture.first_creation_time, &wrong_pid, &error);
    check("Journal PID 错配不通过 Job 唯一成员核验",
          !mismatched_pid && !wrong_pid.valid());
    ServiceWorkerGatedRecoveryProbe wrong_time;
    const bool mismatched_time = probe_service_worker_gated_recovery(
        fixture.pipe_name, fixture.first_pid,
        fixture.first_creation_time + 1, &wrong_time, &error);
    check("Journal PID 相同但创建时间错配 fail-closed",
          !mismatched_time && !wrong_time.valid() &&
              error == ERROR_ACCESS_DENIED);

    HANDLE mutable_gate = OpenEventW(EVENT_MODIFY_STATE, FALSE,
                                     fixture.gate_name.c_str());
    const bool fired = mutable_gate != nullptr && SetEvent(mutable_gate) != FALSE;
    close_handle(mutable_gate);
    ServiceWorkerGatedRecoveryProbe premature;
    const bool accepted_signaled = probe_service_worker_gated_recovery(
        fixture.pipe_name, fixture.first_pid,
        fixture.first_creation_time, &premature, &error);
    check("gate 已提前触发时拒绝按未启动状态接管",
          fired && !accepted_signaled && !premature.valid() &&
              error == ERROR_INVALID_STATE);
    check("原有 pinned 证据在 gate 状态变化后也不能被复用",
          fired && !pin.revalidate(&error) && error == ERROR_INVALID_STATE);
}

void exercise_missing_and_multiple()
{
    Fixture missing_job;
    const bool missing_job_ready = missing_job.create() &&
        missing_job.launch_child();
    check("准备缺失 Job 的隔离实例", missing_job_ready);
    if (missing_job_ready) {
        DWORD error = 0;
        ServiceWorkerGatedRecoveryProbe proof;
        const std::wstring absent =
            L"\\\\.\\pipe\\fastfs-mount-" + unique_token();
        const bool accepted = probe_service_worker_gated_recovery(
            absent, missing_job.first_pid,
            missing_job.first_creation_time, &proof, &error);
        check("命名 Job 不存在时 fail-closed", !accepted && !proof.valid() &&
              (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND));
    }

    Fixture missing_gate;
    const bool missing_gate_ready = missing_gate.create(1, false) &&
        missing_gate.launch_child();
    check("准备有 Job 但无 gate 的隔离实例", missing_gate_ready);
    if (missing_gate_ready) {
        DWORD error = 0;
        ServiceWorkerGatedRecoveryProbe proof;
        const bool accepted = probe_service_worker_gated_recovery(
            missing_gate.pipe_name, missing_gate.first_pid,
            missing_gate.first_creation_time, &proof, &error);
        check("命名 gate 不存在时 fail-closed", !accepted && !proof.valid() &&
              (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND));
    }

    Fixture multiple;
    const bool multiple_ready = multiple.create(2) &&
        multiple.launch_child() && multiple.launch_child();
    check("准备同一 Job 中的两个活进程", multiple_ready);
    if (multiple_ready) {
        DWORD error = 0;
        ServiceWorkerGatedRecoveryProbe proof;
        const bool accepted = probe_service_worker_gated_recovery(
            multiple.pipe_name, multiple.first_pid,
            multiple.first_creation_time, &proof, &error);
        check("Job 有多个成员时拒绝接管一个看似正确的 PID",
              !accepted && !proof.valid() && error == ERROR_INVALID_DATA);
    }
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    if (argc == 5 && std::wcscmp(argv[1], L"--gated-probe-child") == 0)
        return child_main(argv[2], argv[3], argv[4]);
    if (argc != 1) return 2;
    exercise_exact_reopen();
    exercise_missing_and_multiple();
    std::printf("==== Service Worker Gated Recovery Probe: %u/%u passed ====\n",
                checks - failures, checks);
    return failures == 0 ? 0 : 1;
}
