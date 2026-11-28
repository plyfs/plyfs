/**
 * FA05-I02B Manager session 扫描和 mount state 投影专项。
 *
 * 只扫描构建树下隔离 runtime 根，不创建 Worker，不发送 reconnect/claim 控制命令，
 * 不删除正常、Dead、Orphaned 或 Untrusted session。
 */

#include "runtime/manager/manager_mount_state.h"
#include "runtime/manager/manager_registry_policy.h"
#include "runtime/worker/worker_session.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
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

std::wstring runtime_id_hex(const fastfs_runtime_id &value)
{
    static const wchar_t hex[] = L"0123456789abcdef";
    std::wstring result;
    result.reserve(sizeof(value.bytes) * 2);
    for (uint8_t byte : value.bytes) {
        result.push_back(hex[(byte >> 4) & 0x0f]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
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
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(file, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE file, void *data, size_t size)
{
    if (file == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(file, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool write_text(const std::wstring &path, const std::string &text)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const bool ok = write_all(file, text.data(), text.size()) &&
                    FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

std::string read_text(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) == FALSE || size.QuadPart < 0 ||
        size.QuadPart > 1024 * 1024) {
        CloseHandle(file);
        return {};
    }
    std::string text(static_cast<size_t>(size.QuadPart), '\0');
    const bool ok = text.empty() || read_all(file, text.data(), text.size());
    CloseHandle(file);
    return ok ? text : std::string();
}

bool replace_json_number(std::string *json,
                         const char *key,
                         const char *replacement)
{
    if (json == nullptr || key == nullptr || replacement == nullptr) return false;
    const std::string prefix = std::string("\"") + key + "\": ";
    const size_t begin = json->find(prefix);
    if (begin == std::string::npos) return false;
    size_t value_begin = begin + prefix.size();
    size_t value_end = value_begin;
    while (value_end < json->size() &&
           (*json)[value_end] >= '0' && (*json)[value_end] <= '9') {
        ++value_end;
    }
    if (value_begin == value_end) return false;
    json->replace(value_begin, value_end - value_begin, replacement);
    return true;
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

const fastfs::manager::ManagerMountRecord *find_mount(
    const std::vector<fastfs::manager::ManagerMountRecord> &records,
    const fastfs_mount_id &mount_id)
{
    for (const auto &record : records) {
        if (record.mount_id_valid &&
            fastfs_runtime_id_equal(&record.mount_id, &mount_id)) return &record;
    }
    return nullptr;
}

} // namespace

int main()
{
    std::printf("==== FA05-I02B Manager mount state scan ====\n");
    wchar_t module[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, module, static_cast<DWORD>(sizeof(module) / sizeof(module[0])));
    const std::wstring executable(module, length);
    const size_t slash = executable.find_last_of(L"\\/");
    const std::wstring module_dir = slash == std::wstring::npos
        ? std::wstring() : executable.substr(0, slash);
    const std::wstring root = module_dir + L"\\test-work\\fa05-manager-mount-state-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    CHECK("隔离 Manager mount state 根目录可创建", ensure_directory(root));
    ScopedEnvironment runtime_root(L"FASTFS_MANAGER_RUNTIME_ROOT", root);
    CHECK("扫描使用构建树隔离 runtime 根", runtime_root.changed());

    fastfs::manager::UserSessionIdentity identity;
    CHECK("可捕获当前用户 SID/session",
          fastfs::manager::capture_current_user_session(&identity) &&
          identity.is_valid());
    fastfs::manager::ManagerRuntimePaths runtime_paths;
    std::string error;
    CHECK("Manager runtime/session 根可安全解析",
          fastfs::manager::resolve_manager_runtime_paths(&runtime_paths, &error) &&
          fastfs::manager::ensure_manager_runtime_paths(runtime_paths, &error));

    fastfs_mount_id running_mount;
    fastfs_worker_id running_worker;
    make_id(&running_mount, 11);
    make_id(&running_worker, 42);
    fastfs::worker::WorkerSessionPaths running_paths;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    CHECK("Ready Worker session 可创建",
          fastfs::worker::resolve_worker_session_paths(
              running_mount, &running_paths, &status, &error) &&
          fastfs::worker::ensure_worker_session_paths(
              running_paths, &status, &error) &&
          fastfs::worker::write_worker_session_state(
              running_paths, running_mount, running_worker,
              L"\\\\.\\pipe\\fastfs-mount-running",
              FASTFS_WORKER_STATE_READY, FASTFS_WORKER_PHASE_FRONTEND,
              FASTFS_STATUS_OK, true, 88, &error));

    std::vector<fastfs::manager::ManagerMountRecord> records;
    CHECK("扫描直接 session 子项并投影 Ready",
          fastfs::manager::scan_manager_mount_sessions(
              runtime_paths, identity, &records, &error) &&
          find_mount(records, running_mount) != nullptr &&
          find_mount(records, running_mount)->mount_state == FASTFS_MOUNT_STATE_READY &&
          find_mount(records, running_mount)->inspection.process_identity_match &&
          find_mount(records, running_mount)->inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Running);

    const std::wstring plan_path = runtime_paths.sessions_root + L"\\.plan-v1-" +
        runtime_id_hex(running_mount) + L".fplan";
    CHECK("规范 immutable mount plan 不被投影为伪造 mount 记录",
          write_text(plan_path, "immutable plan") &&
          [&] {
              records.clear();
              return fastfs::manager::scan_manager_mount_sessions(
                         runtime_paths, identity, &records, &error) &&
                     records.size() == 1 &&
                     find_mount(records, running_mount) != nullptr;
          }());
    DeleteFileW(plan_path.c_str());

    fastfs_mount_id dead_mount;
    fastfs_worker_id dead_worker;
    make_id(&dead_mount, 51);
    make_id(&dead_worker, 82);
    fastfs::worker::WorkerSessionPaths dead_paths;
    CHECK("Dead Worker session 可建立并写入测试事实",
          fastfs::worker::resolve_worker_session_paths(
              dead_mount, &dead_paths, &status, &error) &&
          fastfs::worker::ensure_worker_session_paths(
              dead_paths, &status, &error) &&
          fastfs::worker::write_worker_session_state(
              dead_paths, dead_mount, dead_worker,
              L"\\\\.\\pipe\\fastfs-mount-dead",
              FASTFS_WORKER_STATE_READY, FASTFS_WORKER_PHASE_FRONTEND,
              FASTFS_STATUS_OK, true, 89, &error));
    std::string dead_json = read_text(dead_paths.worker_state_path);
    CHECK("Dead PID 测试事实可原子替换",
          replace_json_number(&dead_json, "process_id", "4294967295") &&
          write_text(dead_paths.worker_state_path, dead_json));
    records.clear();
    const auto *dead_record = static_cast<const fastfs::manager::ManagerMountRecord *>(nullptr);
    CHECK("扫描将死 PID 保守投影为 Failed/Dead",
          fastfs::manager::scan_manager_mount_sessions(
              runtime_paths, identity, &records, &error) &&
          (dead_record = find_mount(records, dead_mount)) != nullptr &&
          dead_record->mount_state == FASTFS_MOUNT_STATE_FAILED &&
          dead_record->inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Dead);

    const std::wstring unknown = runtime_paths.sessions_root + L"\\unknown-entry";
    const std::wstring sentinel = unknown + L"\\sentinel.txt";
    CHECK("未知 session 目录和外部 sentinel 可建立",
          ensure_directory(unknown) && write_text(sentinel, "sentinel"));
    records.clear();
    CHECK("未知 session 项保留为 Untrusted 而不递归清理",
          fastfs::manager::scan_manager_mount_sessions(
              runtime_paths, identity, &records, &error) &&
          read_text(sentinel) == "sentinel" &&
          std::any_of(records.begin(), records.end(),
                      [](const auto &record) {
                          return !record.mount_id_valid &&
                              record.inspection.disposition ==
                                  fastfs::worker::WorkerSessionDisposition::Untrusted;
                      }));

    const std::wstring outside = root + L"\\outside-session";
    const std::wstring reparse = runtime_paths.sessions_root + L"\\v1-" +
        L"a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
    const bool reparse_created = ensure_directory(outside) &&
        create_junction(reparse, outside);
    if (reparse_created) {
        records.clear();
        CHECK("外部 session junction 被标为 Untrusted 且不跟随",
              fastfs::manager::scan_manager_mount_sessions(
                  runtime_paths, identity, &records, &error) &&
              std::any_of(records.begin(), records.end(),
                          [](const auto &record) {
                              return record.mount_id_valid &&
                                  record.inspection.disposition ==
                                      fastfs::worker::WorkerSessionDisposition::Untrusted;
                          }) &&
              GetFileAttributesW(outside.c_str()) != INVALID_FILE_ATTRIBUTES);
        RemoveDirectoryW(reparse.c_str());
    } else {
        std::printf("  SKIP: 当前环境不能创建 session junction\n");
    }

    std::vector<fastfs::manager::ManagerRegistryEvictionCandidate> candidates = {
        {true, true, FASTFS_MOUNT_STATE_STOPPED, 7},
        {false, true, FASTFS_MOUNT_STATE_STOPPED, 1},
        {true, false, FASTFS_MOUNT_STATE_FAILED, 2},
        {true, true, FASTFS_MOUNT_STATE_READY, 3},
        {true, true, FASTFS_MOUNT_STATE_FAILED, 5},
        {true, true, FASTFS_MOUNT_STATE_STOPPED, 5},
        {true, true, FASTFS_MOUNT_STATE_FAILED, 9},
    };
    const size_t selected =
        fastfs::manager::select_oldest_manager_registry_candidate(candidates);
    CHECK("registry 只选择 reclaimed 且已完成的 STOPPED/FAILED",
          selected == 4);
    CHECK("registry 淘汰按 terminal_sequence 从老到新",
          selected != std::numeric_limits<size_t>::max() &&
          candidates[selected].terminal_sequence == 5);
    candidates[4].terminal_sequence = 0;
    CHECK("缺失 terminal_sequence 的终态不进入淘汰候选",
          fastfs::manager::select_oldest_manager_registry_candidate(candidates) == 5);
    candidates[0].reclaimed = false;
    candidates[5].reclaimed = false;
    candidates[6].mount_state = FASTFS_MOUNT_STATE_DRAINING;
    CHECK("无合法终态候选时返回无选择",
          fastfs::manager::select_oldest_manager_registry_candidate(candidates) ==
              std::numeric_limits<size_t>::max());

    std::printf("==== FA05-I02B Manager mount state: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
