#include "service_worker_gated_recovery_probe.h"

#include <algorithm>
#include <cwchar>
#include <new>
#include <utility>

namespace fastfs::service {
namespace {

constexpr wchar_t k_pipe_prefix[] = L"\\\\.\\pipe\\fastfs-mount-";
constexpr wchar_t k_job_prefix[] = L"Local\\FastFS.ServiceWorker.Job.";
constexpr wchar_t k_gate_prefix[] = L"Local\\FastFS.ServiceWorker.Gate.";

bool reject(DWORD code, DWORD *error) noexcept
{
    if (error != nullptr) *error = code;
    SetLastError(code);
    return false;
}

bool valid_pipe_token(const std::wstring &name) noexcept
{
    const size_t prefix_length = std::wcslen(k_pipe_prefix);
    if (name.size() != prefix_length + 32 || name.size() >= 256 ||
        name.compare(0, prefix_length, k_pipe_prefix) != 0) return false;
    return std::all_of(name.begin() + prefix_length, name.end(),
                       [](wchar_t ch) {
                           return (ch >= L'0' && ch <= L'9') ||
                                  (ch >= L'a' && ch <= L'f');
                       });
}

bool exact_alive_process(HANDLE process, DWORD expected_pid,
                         uint64_t expected_creation_time,
                         DWORD *error) noexcept
{
    if (process == nullptr || process == INVALID_HANDLE_VALUE ||
        expected_pid == 0 || expected_creation_time == 0)
        return reject(ERROR_INVALID_PARAMETER, error);
    const DWORD observed_pid = GetProcessId(process);
    if (observed_pid == 0) return reject(GetLastError(), error);
    if (observed_pid != expected_pid)
        return reject(ERROR_ACCESS_DENIED, error);
    FILETIME creation{}, exit_time{}, kernel_time{}, user_time{};
    if (GetProcessTimes(process, &creation, &exit_time,
                        &kernel_time, &user_time) == FALSE)
        return reject(GetLastError(), error);
    ULARGE_INTEGER observed{};
    observed.LowPart = creation.dwLowDateTime;
    observed.HighPart = creation.dwHighDateTime;
    if (observed.QuadPart != expected_creation_time)
        return reject(ERROR_ACCESS_DENIED, error);
    const DWORD wait = WaitForSingleObject(process, 0);
    if (wait == WAIT_OBJECT_0)
        return reject(ERROR_PROCESS_ABORTED, error);
    if (wait != WAIT_TIMEOUT)
        return reject(GetLastError() == ERROR_SUCCESS
                          ? ERROR_INVALID_HANDLE : GetLastError(), error);
    return true;
}

bool exact_job_member(HANDLE job, HANDLE process, DWORD expected_pid,
                      DWORD *error) noexcept
{
    JOBOBJECT_BASIC_PROCESS_ID_LIST ids{};
    DWORD bytes = 0;
    if (QueryInformationJobObject(job, JobObjectBasicProcessIdList,
                                  &ids, sizeof(ids), &bytes) == FALSE) {
        const DWORD failure = GetLastError();
        /* 本对象只容纳一个 PID；溢出恰好也是不可接管的多成员状态。 */
        return reject(failure == ERROR_MORE_DATA
                          ? ERROR_INVALID_DATA : failure, error);
    }
    if (ids.NumberOfAssignedProcesses != 1 ||
        ids.NumberOfProcessIdsInList != 1 ||
        ids.ProcessIdList[0] != expected_pid)
        return reject(ERROR_INVALID_DATA, error);
    BOOL member = FALSE;
    if (IsProcessInJob(process, job, &member) == FALSE)
        return reject(GetLastError(), error);
    if (member == FALSE) return reject(ERROR_ACCESS_DENIED, error);
    return true;
}

bool gate_still_closed(HANDLE gate, DWORD *error) noexcept
{
    const DWORD wait = WaitForSingleObject(gate, 0);
    if (wait == WAIT_TIMEOUT) return true;
    if (wait == WAIT_OBJECT_0)
        return reject(ERROR_INVALID_STATE, error);
    return reject(GetLastError() == ERROR_SUCCESS
                      ? ERROR_INVALID_HANDLE : GetLastError(), error);
}

} // namespace

ServiceWorkerGatedRecoveryProbe::~ServiceWorkerGatedRecoveryProbe()
{
    reset();
}

ServiceWorkerGatedRecoveryProbe::ServiceWorkerGatedRecoveryProbe(
    ServiceWorkerGatedRecoveryProbe &&other) noexcept
{
    *this = std::move(other);
}

ServiceWorkerGatedRecoveryProbe &
ServiceWorkerGatedRecoveryProbe::operator=(
    ServiceWorkerGatedRecoveryProbe &&other) noexcept
{
    if (this != &other) {
        reset();
        job_ = std::exchange(other.job_, nullptr);
        gate_ = std::exchange(other.gate_, nullptr);
        process_ = std::exchange(other.process_, nullptr);
        expected_pid_ = std::exchange(other.expected_pid_, 0);
        expected_creation_time_ = std::exchange(other.expected_creation_time_, 0);
    }
    return *this;
}

bool ServiceWorkerGatedRecoveryProbe::valid() const noexcept
{
    return job_ != nullptr && job_ != INVALID_HANDLE_VALUE &&
        gate_ != nullptr && gate_ != INVALID_HANDLE_VALUE &&
        process_ != nullptr && process_ != INVALID_HANDLE_VALUE &&
        expected_pid_ != 0 && expected_creation_time_ != 0;
}

bool ServiceWorkerGatedRecoveryProbe::revalidate(DWORD *error) const noexcept
{
    if (!valid()) return reject(ERROR_INVALID_STATE, error);
    if (!exact_alive_process(process_, expected_pid_, expected_creation_time_,
                             error) ||
        !exact_job_member(job_, process_, expected_pid_, error) ||
        !gate_still_closed(gate_, error) ||
        !exact_job_member(job_, process_, expected_pid_, error) ||
        !exact_alive_process(process_, expected_pid_, expected_creation_time_,
                             error) ||
        !gate_still_closed(gate_, error)) return false;
    if (error != nullptr) *error = ERROR_SUCCESS;
    SetLastError(ERROR_SUCCESS);
    return true;
}

void ServiceWorkerGatedRecoveryProbe::reset() noexcept
{
    if (job_ != nullptr && job_ != INVALID_HANDLE_VALUE) CloseHandle(job_);
    if (gate_ != nullptr && gate_ != INVALID_HANDLE_VALUE) CloseHandle(gate_);
    if (process_ != nullptr && process_ != INVALID_HANDLE_VALUE)
        CloseHandle(process_);
    job_ = nullptr;
    gate_ = nullptr;
    process_ = nullptr;
    expected_pid_ = 0;
    expected_creation_time_ = 0;
}

bool probe_service_worker_gated_recovery(
    const std::wstring &control_pipe_name,
    DWORD expected_pid,
    uint64_t expected_creation_time,
    ServiceWorkerGatedRecoveryProbe *out,
    DWORD *error)
{
    if (out == nullptr || !valid_pipe_token(control_pipe_name) ||
        expected_pid == 0 || expected_creation_time == 0)
        return reject(ERROR_INVALID_PARAMETER, error);
    out->reset();
    try {
        const std::wstring token = control_pipe_name.substr(
            std::wcslen(k_pipe_prefix));
        const std::wstring job_name = k_job_prefix + token;
        const std::wstring gate_name = k_gate_prefix + token;

        ServiceWorkerGatedRecoveryProbe candidate;
        candidate.job_ = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, job_name.c_str());
        if (candidate.job_ == nullptr) return reject(GetLastError(), error);
        candidate.process_ = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, expected_pid);
        if (candidate.process_ == nullptr) return reject(GetLastError(), error);
        candidate.gate_ = OpenEventW(SYNCHRONIZE, FALSE, gate_name.c_str());
        if (candidate.gate_ == nullptr) return reject(GetLastError(), error);
        candidate.expected_pid_ = expected_pid;
        candidate.expected_creation_time_ = expected_creation_time;
        if (!candidate.revalidate(error)) return false;
        *out = std::move(candidate);
        if (error != nullptr) *error = ERROR_SUCCESS;
        SetLastError(ERROR_SUCCESS);
        return true;
    } catch (const std::bad_alloc &) {
        return reject(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return reject(ERROR_GEN_FAILURE, error);
    }
}

} // namespace fastfs::service
