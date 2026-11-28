/**
 * FA05-I02B-5 Manager session claim/lease 专项。
 *
 * 只使用构建树下隔离 runtime 根和当前用户身份。测试验证独立 marker 的固定宽度事实、
 * 独占获取、冲突、DELETE_ON_CLOSE 释放/重获以及 reparse fail-closed；不安装 SCM、
 * 不打开 source、不执行文件数据 I/O。
 */

#include "runtime/manager/manager_session_claim.h"
#include "runtime/manager/manager_runtime.h"
#include "runtime/worker/worker_session.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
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

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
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

bool write_all(HANDLE file, const void *data, size_t size)
{
    if (file == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (WriteFile(file, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool write_bytes(const std::wstring &path, const std::vector<uint8_t> &bytes)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const bool ok = write_all(file, bytes.data(), bytes.size()) &&
                    FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

bool create_junction(const std::wstring &link, const std::wstring &target)
{
    std::wstring command = L"cmd.exe /c mklink /J \"" + link + L"\" \"" +
                           target + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                       &process) == FALSE) return false;
    WaitForSingleObject(process.hProcess, 10000);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    const DWORD attributes = GetFileAttributesW(link.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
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

uint64_t current_process_creation_time()
{
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (GetProcessTimes(GetCurrentProcess(), &creation, &exit_time,
                        &kernel_time, &user_time) == FALSE) return 0;
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    return value.QuadPart;
}

std::string sid_ascii(const std::wstring &sid)
{
    std::string result;
    for (const wchar_t value : sid) result.push_back(static_cast<char>(value));
    return result;
}

} // namespace

int main()
{
    std::printf("==== FA05-I02B-5 Manager session claim ====\n");
    wchar_t module[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, module, static_cast<DWORD>(sizeof(module) / sizeof(module[0])));
    const std::wstring executable(module, length);
    const size_t slash = executable.find_last_of(L"\\/");
    const std::wstring module_dir = slash == std::wstring::npos
        ? std::wstring() : executable.substr(0, slash);
    const std::wstring root = module_dir + L"\\test-work\\fa05-manager-claim-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    CHECK("隔离 claim runtime 根可创建", ensure_directory(root));
    ScopedEnvironment runtime_root(L"FASTFS_MANAGER_RUNTIME_ROOT", root);
    CHECK("claim 使用构建树隔离 runtime 根", runtime_root.changed());

    fastfs::manager::UserSessionIdentity identity;
    CHECK("可捕获当前用户 SID/session",
          fastfs::manager::capture_current_user_session(&identity) &&
          identity.is_valid());
    fastfs::manager::ManagerRuntimePaths runtime_paths;
    std::string error;
    CHECK("runtime/session 根可安全创建",
          fastfs::manager::resolve_manager_runtime_paths(&runtime_paths, &error) &&
          fastfs::manager::ensure_manager_runtime_paths(runtime_paths, &error));

    fastfs_mount_id mount_id;
    fastfs_worker_id worker_id;
    fastfs_manager_id manager_id;
    make_id(&mount_id, 11);
    make_id(&worker_id, 51);
    make_id(&manager_id, 91);
    fastfs::worker::WorkerSessionPaths session_paths;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    CHECK("claim 所属 Worker session 可创建",
          fastfs::worker::resolve_worker_session_paths(
              mount_id, &session_paths, &status, &error) &&
          fastfs::worker::ensure_worker_session_paths(
              session_paths, &status, &error) &&
          fastfs::worker::write_worker_session_state(
              session_paths, mount_id, worker_id,
              L"\\\\.\\pipe\\fastfs-mount-claim-test",
              FASTFS_WORKER_STATE_READY, FASTFS_WORKER_PHASE_FRONTEND,
              FASTFS_STATUS_OK, true, 301, &error));

    const uint64_t worker_creation_time = current_process_creation_time();
    fastfs::manager::ManagerSessionClaim first;
    CHECK("首次 claim 以当前 owner/Worker/epoch 成功",
          first.acquire(session_paths.session_root,
                        identity, manager_id, mount_id, worker_id,
                        GetCurrentProcessId(), worker_creation_time, 301,
                        &status, &error) &&
          status == FASTFS_STATUS_OK && first.active());
    const std::wstring claim_path = first.path();
    CHECK("claim marker 独立于 worker.json 且实际存在",
          claim_path == fastfs::manager::manager_session_claim_path(
              session_paths.session_root) &&
          GetFileAttributesW(claim_path.c_str()) != INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesW(session_paths.worker_state_path.c_str()) !=
              INVALID_FILE_ATTRIBUTES);

    fastfs::manager::ManagerSessionClaimRecord record;
    const bool first_read = fastfs::manager::read_manager_session_claim(
        claim_path, &record, &status, &error);
    CHECK("claim marker 可 bounded 读取并核对 owner/Worker/epoch",
          first_read &&
          record.is_valid() &&
          fastfs_runtime_id_equal(&record.manager_id, &manager_id) &&
          fastfs_runtime_id_equal(&record.mount_id, &mount_id) &&
          fastfs_runtime_id_equal(&record.worker_id, &worker_id) &&
          record.manager_process_id == GetCurrentProcessId() &&
          record.worker_process_id == GetCurrentProcessId() &&
          record.service_epoch == 301 &&
          record.user_sid == sid_ascii(identity.user_sid_text) &&
          !fastfs_runtime_id_is_zero(&record.lease_id));

    fastfs::manager::ManagerSessionClaim conflict;
    const bool conflict_acquire = !conflict.acquire(
        session_paths.session_root,
                            identity, manager_id, mount_id, worker_id,
                            GetCurrentProcessId(), worker_creation_time, 301,
                            &status, &error);
    CHECK("同一 session 的第二个 claim 返回 ALREADY_EXISTS 且不覆盖",
          conflict_acquire &&
          status == FASTFS_STATUS_ALREADY_EXISTS &&
          fastfs::manager::read_manager_session_claim(
              claim_path, &record, &status, &error) &&
          fastfs_runtime_id_equal(&record.lease_id, &first.record().lease_id));

    first.release();
    CHECK("释放 claim 后 DELETE_ON_CLOSE marker 消失",
          GetFileAttributesW(claim_path.c_str()) == INVALID_FILE_ATTRIBUTES);
    CHECK("释放后同一 session 可重新 claim",
          conflict.acquire(session_paths.session_root,
                           identity, manager_id, mount_id, worker_id,
                           GetCurrentProcessId(), worker_creation_time, 302,
                           &status, &error) &&
          status == FASTFS_STATUS_OK && conflict.record().service_epoch == 302);
    conflict.release();

    const std::vector<uint8_t> invalid_marker = {0x01, 0x02, 0x03};
    CHECK("损坏 marker 不会被 acquire 覆盖",
          write_bytes(claim_path, invalid_marker) &&
          !first.acquire(session_paths.session_root,
                         identity, manager_id, mount_id, worker_id,
                         GetCurrentProcessId(), worker_creation_time, 303,
                         &status, &error) &&
          status == FASTFS_STATUS_ALREADY_EXISTS);
    CHECK("损坏 marker 读取失败且仍保留现场",
          !fastfs::manager::read_manager_session_claim(
              claim_path, &record, &status, &error) &&
          status == FASTFS_STATUS_PROTOCOL &&
          GetFileAttributesW(claim_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    DeleteFileW(claim_path.c_str());

    const std::wstring outside = root + L"\\claim-outside-sentinel";
    const std::wstring reparse_root = root + L"\\reparse-session";
    CHECK("reparse session claim fail-closed 且不触碰外部 sentinel",
          ensure_directory(outside) && create_junction(reparse_root, outside));
    if (GetFileAttributesW(reparse_root.c_str()) != INVALID_FILE_ATTRIBUTES &&
        (GetFileAttributesW(reparse_root.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        fastfs::manager::ManagerSessionClaim reparse_claim;
        const bool claimed = reparse_claim.acquire(
            reparse_root, identity, manager_id, mount_id, worker_id,
            GetCurrentProcessId(), worker_creation_time, 304,
            &status, &error);
        CHECK("reparse session 被拒绝且外部目录仍存在",
              !claimed && status == FASTFS_STATUS_INVALID_ARGUMENT &&
              GetFileAttributesW(outside.c_str()) != INVALID_FILE_ATTRIBUTES);
        RemoveDirectoryW(reparse_root.c_str());
    } else {
        std::printf("  SKIP: 当前环境不能创建 claim reparse session junction\n");
    }

    std::printf("==== FA05-I02B-5 Manager session claim: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
