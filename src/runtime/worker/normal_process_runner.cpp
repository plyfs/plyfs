#include "normal_process_runner.h"

#include "normal_process_command.h"

#include <algorithm>
#include <cerrno>
#include <limits>
#include <new>
#include <thread>
#include <utility>

namespace fastfs::worker {
namespace {

constexpr uint32_t kPollIntervalMs = 10;
constexpr uint32_t kCleanupWaitMs = 2000;

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

void set_win_error(std::string *error, const char *message, DWORD detail)
{
    if (error == nullptr) return;
    *error = message == nullptr ? std::string() : message;
    *error += " (win32=" + std::to_string(detail) + ")";
}

bool is_absolute_windows_path(const std::wstring &path)
{
    if (path.size() >= 3 &&
        ((path[0] >= L'A' && path[0] <= L'Z') ||
         (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) {
        return true;
    }
    return path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\';
}

bool query_token_bytes(HANDLE token,
                       TOKEN_INFORMATION_CLASS kind,
                       std::vector<uint8_t> *bytes,
                       std::string *error)
{
    if (token == nullptr || bytes == nullptr) {
        set_error(error, "token query arguments are invalid");
        return false;
    }
    DWORD required = 0;
    GetTokenInformation(token, kind, nullptr, 0, &required);
    if (required == 0) {
        set_win_error(error, "query token information size failed", GetLastError());
        return false;
    }
    try {
        bytes->assign(required, 0);
    } catch (...) {
        set_error(error, "allocate token information failed");
        return false;
    }
    if (!GetTokenInformation(token, kind, bytes->data(), required, &required)) {
        set_win_error(error, "query token information failed", GetLastError());
        bytes->clear();
        return false;
    }
    bytes->resize(required);
    return true;
}

bool query_token_session_id(HANDLE token, DWORD *session_id, std::string *error)
{
    if (token == nullptr || session_id == nullptr) {
        set_error(error, "token session query arguments are invalid");
        return false;
    }
    DWORD bytes = 0;
    if (!GetTokenInformation(token, TokenSessionId, session_id,
                             sizeof(*session_id), &bytes)) {
        set_win_error(error, "query token session id failed", GetLastError());
        return false;
    }
    return true;
}

bool query_process_creation_time(HANDLE process, uint64_t *value, std::string *error)
{
    if (process == nullptr || value == nullptr) {
        set_error(error, "process time query arguments are invalid");
        return false;
    }
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel{};
    FILETIME user{};
    if (!GetProcessTimes(process, &creation, &exit_time, &kernel, &user)) {
        set_win_error(error, "query process creation time failed", GetLastError());
        return false;
    }
    ULARGE_INTEGER combined{};
    combined.LowPart = creation.dwLowDateTime;
    combined.HighPart = creation.dwHighDateTime;
    *value = combined.QuadPart;
    if (*value == 0) {
        set_error(error, "process creation time is zero");
        return false;
    }
    return true;
}

} // namespace

bool NormalProcessSession::launch(const NormalProcessLaunchSpec &spec,
                                  std::unique_ptr<NormalProcessSession> *out,
                                  std::string *error,
                                  const NormalProcessLaunchHooks *hooks)
{
    if (out == nullptr) {
        set_error(error, "session output is null");
        return false;
    }
    out->reset();
    auto candidate = std::unique_ptr<NormalProcessSession>(
        new (std::nothrow) NormalProcessSession());
    if (!candidate) {
        set_error(error, "allocate process session failed");
        return false;
    }
    if (!candidate->start(spec, error, hooks)) return false;
    *out = std::move(candidate);
    if (error != nullptr) error->clear();
    return true;
}

NormalProcessSession::~NormalProcessSession()
{
    std::string ignored;
    stop(kCleanupWaitMs, &ignored);
    close_handles();
}

bool NormalProcessSession::start(const NormalProcessLaunchSpec &spec,
                                 std::string *error,
                                 const NormalProcessLaunchHooks *hooks)
{
    hooks_ = hooks;
    if (!is_absolute_windows_path(spec.executable_path)) {
        set_error(error, "executable path must be absolute");
        state_ = NormalProcessSessionState::Failed;
        return false;
    }
    const DWORD executable_attributes =
        GetFileAttributesW(spec.executable_path.c_str());
    if (executable_attributes == INVALID_FILE_ATTRIBUTES ||
        (executable_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        set_win_error(error, "executable path is not a file", GetLastError());
        state_ = NormalProcessSessionState::Failed;
        return false;
    }
    if (!spec.working_directory.empty()) {
        if (!is_absolute_windows_path(spec.working_directory)) {
            set_error(error, "working directory must be absolute");
            state_ = NormalProcessSessionState::Failed;
            return false;
        }
        const DWORD directory_attributes =
            GetFileAttributesW(spec.working_directory.c_str());
        if (directory_attributes == INVALID_FILE_ATTRIBUTES ||
            (directory_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            set_win_error(error, "working directory is invalid", GetLastError());
            state_ = NormalProcessSessionState::Failed;
            return false;
        }
    }

    std::vector<wchar_t> command_line;
    if (!normal_process_build_command_line(
            spec.executable_path, spec.arguments, &command_line, error)) {
        state_ = NormalProcessSessionState::Failed;
        return false;
    }

    if (should_fail(NormalProcessLaunchStep::CreateJob)) {
        set_error(error, "injected CreateJobObject failure");
        state_ = NormalProcessSessionState::Failed;
        hooks_ = nullptr;
        return false;
    }
    job_ = CreateJobObjectW(nullptr, nullptr);
    if (job_ == nullptr) {
        set_win_error(error, "create session job failed", GetLastError());
        state_ = NormalProcessSessionState::Failed;
        return false;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (should_fail(NormalProcessLaunchStep::ConfigureJob)) {
        set_error(error, "injected SetInformationJobObject failure");
        cleanup_failed();
        return false;
    }
    if (!SetInformationJobObject(job_, JobObjectExtendedLimitInformation,
                                 &limits, sizeof(limits))) {
        set_win_error(error, "configure session job failed", GetLastError());
        cleanup_failed();
        return false;
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process_info{};
    const DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    if (should_fail(NormalProcessLaunchStep::CreateProcess)) {
        set_error(error, "injected CreateProcess failure");
        cleanup_failed();
        return false;
    }
    if (!CreateProcessW(spec.executable_path.c_str(), command_line.data(),
                        nullptr, nullptr, FALSE, flags, nullptr,
                        spec.working_directory.empty()
                            ? nullptr : spec.working_directory.c_str(),
                        &startup, &process_info)) {
        set_win_error(error, "create suspended process failed", GetLastError());
        cleanup_failed();
        return false;
    }
    process_ = process_info.hProcess;
    thread_ = process_info.hThread;
    process_id_ = process_info.dwProcessId;
    notify_process_created();
    if (should_fail(NormalProcessLaunchStep::AssignProcess)) {
        set_error(error, "injected AssignProcessToJobObject failure");
        cleanup_failed();
        return false;
    }
    if (!AssignProcessToJobObject(job_, process_)) {
        set_win_error(error, "assign process to session job failed", GetLastError());
        cleanup_failed();
        return false;
    }
    process_assigned_to_job_ = true;
    if (!query_process_creation_time(process_, &process_creation_time_, error)) {
        cleanup_failed();
        return false;
    }
    if (should_fail(NormalProcessLaunchStep::TokenValidation)) {
        set_error(error, "injected Token validation failure");
        cleanup_failed();
        return false;
    }
    if (!token_matches_current(error)) {
        cleanup_failed();
        return false;
    }
    if (should_fail(NormalProcessLaunchStep::JobMembershipValidation)) {
        set_error(error, "injected Job membership validation failure");
        cleanup_failed();
        return false;
    }
    if (!is_in_session_job(error)) {
        cleanup_failed();
        return false;
    }
    if (should_fail(NormalProcessLaunchStep::JobLimitValidation)) {
        set_error(error, "injected Job limit validation failure");
        cleanup_failed();
        return false;
    }
    if (!job_has_kill_on_close_only(error)) {
        cleanup_failed();
        return false;
    }
    if (should_fail(NormalProcessLaunchStep::Resume)) {
        set_error(error, "injected ResumeThread failure");
        cleanup_failed();
        return false;
    }
    if (ResumeThread(thread_) == static_cast<DWORD>(-1)) {
        set_win_error(error, "resume process failed", GetLastError());
        cleanup_failed();
        return false;
    }
    state_ = NormalProcessSessionState::Running;
    hooks_ = nullptr;
    return true;
}

bool NormalProcessSession::should_fail(NormalProcessLaunchStep step) const
{
    return hooks_ != nullptr && hooks_->should_fail != nullptr &&
           hooks_->should_fail(step, hooks_->context);
}

void NormalProcessSession::notify_process_created()
{
    if (hooks_ != nullptr && hooks_->process_created != nullptr)
        hooks_->process_created(process_id_, hooks_->context);
}

bool NormalProcessSession::query_active_processes(uint32_t *active,
                                                  std::string *error) const
{
    if (active == nullptr || job_ == nullptr) {
        set_error(error, "session job is unavailable");
        return false;
    }
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
    if (!QueryInformationJobObject(job_, JobObjectBasicAccountingInformation,
                                   &accounting, sizeof(accounting), nullptr)) {
        set_win_error(error, "query session job accounting failed", GetLastError());
        return false;
    }
    *active = accounting.ActiveProcesses;
    if (error != nullptr) error->clear();
    return true;
}

bool NormalProcessSession::refresh_state(std::string *error)
{
    if (state_ == NormalProcessSessionState::Failed ||
        state_ == NormalProcessSessionState::Stopped) {
        return true;
    }
    if (process_ == nullptr || job_ == nullptr) {
        set_error(error, "session handles are unavailable");
        state_ = NormalProcessSessionState::Failed;
        return false;
    }
    const DWORD process_wait = WaitForSingleObject(process_, 0);
    if (process_wait == WAIT_FAILED) {
        set_win_error(error, "query process state failed", GetLastError());
        state_ = NormalProcessSessionState::Failed;
        return false;
    }
    uint32_t active = 0;
    if (!query_active_processes(&active, error)) {
        state_ = NormalProcessSessionState::Failed;
        return false;
    }
    if (process_wait == WAIT_OBJECT_0 && active == 0)
        state_ = NormalProcessSessionState::Stopped;
    return true;
}

bool NormalProcessSession::wait(uint32_t timeout_ms,
                                uint32_t *exit_code,
                                std::string *error)
{
    if (process_ == nullptr) {
        set_error(error, "process handle is unavailable");
        return false;
    }
    const DWORD timeout = timeout_ms == std::numeric_limits<uint32_t>::max()
        ? INFINITE : timeout_ms;
    const DWORD result = WaitForSingleObject(process_, timeout);
    if (result == WAIT_TIMEOUT) {
        set_error(error, "process wait timed out");
        return false;
    }
    if (result != WAIT_OBJECT_0) {
        set_win_error(error, "wait process failed", GetLastError());
        state_ = NormalProcessSessionState::Failed;
        return false;
    }
    DWORD code = 0;
    if (!GetExitCodeProcess(process_, &code)) {
        set_win_error(error, "query process exit code failed", GetLastError());
        state_ = NormalProcessSessionState::Failed;
        return false;
    }
    if (exit_code != nullptr) *exit_code = code;
    const bool refreshed = refresh_state(error);
    if (refreshed && error != nullptr) error->clear();
    return refreshed;
}

bool NormalProcessSession::wait_job_empty(uint32_t timeout_ms, std::string *error)
{
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    for (;;) {
        uint32_t active = 0;
        if (!query_active_processes(&active, error)) return false;
        if (active == 0) {
            if (error != nullptr) error->clear();
            return true;
        }
        if (GetTickCount64() >= deadline) {
            set_error(error, "session job did not drain before timeout");
            return false;
        }
        Sleep(kPollIntervalMs);
    }
}

bool NormalProcessSession::stop(uint32_t timeout_ms, std::string *error)
{
    if (process_ == nullptr && job_ == nullptr) {
        state_ = NormalProcessSessionState::Stopped;
        return true;
    }
    state_ = NormalProcessSessionState::Starting;
    bool terminated = true;
    if (job_ != nullptr && process_assigned_to_job_) {
        terminated = TerminateJobObject(job_, ERROR_CANCELLED) != FALSE;
    } else if (process_ != nullptr) {
        terminated = TerminateProcess(process_, ERROR_CANCELLED) != FALSE;
    }
    if (!terminated) {
        set_win_error(error, "terminate session failed", GetLastError());
    }
    const bool drained = wait_job_empty(timeout_ms, error);
    if (!drained && process_ != nullptr)
        WaitForSingleObject(process_, kCleanupWaitMs);
    close_handles();
    state_ = terminated && drained ? NormalProcessSessionState::Stopped
                                   : NormalProcessSessionState::Failed;
    if (terminated && drained && error != nullptr) error->clear();
    return terminated && drained;
}

bool NormalProcessSession::token_matches_current(std::string *error) const
{
    if (process_ == nullptr) {
        set_error(error, "process handle is unavailable");
        return false;
    }
    HANDLE current_token = nullptr;
    HANDLE child_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &current_token) ||
        !OpenProcessToken(process_, TOKEN_QUERY, &child_token)) {
        const DWORD detail = GetLastError();
        if (current_token) CloseHandle(current_token);
        if (child_token) CloseHandle(child_token);
        set_win_error(error, "open process token failed", detail);
        return false;
    }
    std::vector<uint8_t> current_user;
    std::vector<uint8_t> child_user;
    DWORD current_session = 0;
    DWORD child_session = 0;
    const bool ok =
        query_token_bytes(current_token, TokenUser, &current_user, error) &&
        query_token_bytes(child_token, TokenUser, &child_user, error) &&
        query_token_session_id(current_token, &current_session, error) &&
        query_token_session_id(child_token, &child_session, error);
    bool same = false;
    if (ok && current_user.size() >= sizeof(TOKEN_USER) &&
        child_user.size() >= sizeof(TOKEN_USER)) {
        const auto *left = reinterpret_cast<const TOKEN_USER *>(current_user.data());
        const auto *right = reinterpret_cast<const TOKEN_USER *>(child_user.data());
        same = EqualSid(left->User.Sid, right->User.Sid) != FALSE &&
               current_session == child_session;
    }
    CloseHandle(current_token);
    CloseHandle(child_token);
    if (!same) set_error(error, "process token user or session does not match worker");
    else if (error != nullptr) error->clear();
    return same;
}

bool NormalProcessSession::is_in_session_job(std::string *error) const
{
    if (process_ == nullptr || job_ == nullptr) {
        set_error(error, "session process or job is unavailable");
        return false;
    }
    BOOL in_job = FALSE;
    if (!IsProcessInJob(process_, job_, &in_job)) {
        set_win_error(error, "query process job membership failed", GetLastError());
        return false;
    }
    if (!in_job) set_error(error, "process is not in session job");
    else if (error != nullptr) error->clear();
    return in_job != FALSE;
}

bool NormalProcessSession::job_has_kill_on_close_only(std::string *error) const
{
    if (job_ == nullptr) {
        set_error(error, "session job is unavailable");
        return false;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    if (!QueryInformationJobObject(job_, JobObjectExtendedLimitInformation,
                                   &limits, sizeof(limits), nullptr)) {
        set_win_error(error, "query session job limits failed", GetLastError());
        return false;
    }
    const DWORD expected = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (limits.BasicLimitInformation.LimitFlags != expected) {
        set_error(error, "session job has unexpected limit flags");
        return false;
    }
    if (error != nullptr) error->clear();
    return true;
}

void NormalProcessSession::cleanup_failed()
{
    if (job_ != nullptr && process_assigned_to_job_) {
        TerminateJobObject(job_, ERROR_CANCELLED);
    } else if (process_ != nullptr) {
        TerminateProcess(process_, ERROR_CANCELLED);
    }
    if (process_ != nullptr) WaitForSingleObject(process_, kCleanupWaitMs);
    close_handles();
    process_id_ = 0;
    process_creation_time_ = 0;
    process_assigned_to_job_ = false;
    hooks_ = nullptr;
    state_ = NormalProcessSessionState::Failed;
}

void NormalProcessSession::close_handles()
{
    if (thread_ != nullptr) CloseHandle(thread_);
    if (process_ != nullptr) CloseHandle(process_);
    if (job_ != nullptr) CloseHandle(job_);
    thread_ = nullptr;
    process_ = nullptr;
    job_ = nullptr;
    process_assigned_to_job_ = false;
}

} // namespace fastfs::worker
