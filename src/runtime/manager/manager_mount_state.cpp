#include "manager_mount_state.h"

#include <windows.h>

#include <algorithm>
#include <cctype>

namespace fastfs::manager {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool directory_is_safe(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    HANDLE directory = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool valid = GetFileInformationByHandle(directory, &info) != FALSE &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(directory);
    return valid;
}

int hex_digit(wchar_t value)
{
    if (value >= L'0' && value <= L'9') return value - L'0';
    if (value >= L'a' && value <= L'f') return value - L'a' + 10;
    if (value >= L'A' && value <= L'F') return value - L'A' + 10;
    return -1;
}

bool parse_mount_directory_name(const std::wstring &name,
                                fastfs_mount_id *out)
{
    if (out == nullptr || name.size() != 35 || name.compare(0, 3, L"v1-") != 0) {
        return false;
    }
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        const int high = hex_digit(name[3 + index * 2]);
        const int low = hex_digit(name[3 + index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out->bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return fastfs_runtime_id_is_valid(out) &&
           !fastfs_runtime_id_is_zero(out);
}

bool is_regular_mount_plan_file(const WIN32_FIND_DATAW &entry)
{
    static const std::wstring prefix = L".plan-v1-";
    static const std::wstring suffix = L".fplan";
    const std::wstring name(entry.cFileName);
    fastfs_mount_id mount_id;
    fastfs_runtime_id_init(&mount_id);
    if (name.size() != prefix.size() + sizeof(mount_id.bytes) * 2 +
                            suffix.size() ||
        name.compare(0, prefix.size(), prefix) != 0 ||
        name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0 ||
        (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    for (size_t index = 0; index != sizeof(mount_id.bytes); ++index) {
        const int high = hex_digit(name[prefix.size() + index * 2]);
        const int low = hex_digit(name[prefix.size() + index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        mount_id.bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return fastfs_runtime_id_is_valid(&mount_id) &&
           !fastfs_runtime_id_is_zero(&mount_id);
}

std::string sid_ascii(const std::wstring &sid)
{
    std::string result;
    result.reserve(sid.size());
    for (const wchar_t value : sid) {
        if (value < L'0' || value > L'9') {
            if (value != L'S' && value != L'-') return {};
        }
        result.push_back(static_cast<char>(value));
    }
    return result;
}

uint32_t mount_state_for(const fastfs::worker::WorkerSessionInspection &inspection)
{
    using fastfs::worker::WorkerSessionDisposition;
    if (inspection.disposition == WorkerSessionDisposition::Orphaned ||
        inspection.disposition == WorkerSessionDisposition::Untrusted ||
        inspection.disposition == WorkerSessionDisposition::Dead) {
        return FASTFS_MOUNT_STATE_FAILED;
    }
    switch (inspection.snapshot.state) {
    case FASTFS_WORKER_STATE_READY: return FASTFS_MOUNT_STATE_READY;
    case FASTFS_WORKER_STATE_DRAINING: return FASTFS_MOUNT_STATE_DRAINING;
    case FASTFS_WORKER_STATE_STOPPED: return FASTFS_MOUNT_STATE_STOPPED;
    case FASTFS_WORKER_STATE_FAILED: return FASTFS_MOUNT_STATE_FAILED;
    default: return FASTFS_MOUNT_STATE_STARTING;
    }
}

void append_untrusted(const WIN32_FIND_DATAW &entry,
                      const std::wstring &sessions_root,
                      std::vector<ManagerMountRecord> *out)
{
    if (out == nullptr) return;
    ManagerMountRecord record;
    record.directory_name = entry.cFileName;
    record.session_root = sessions_root + L"\\" + entry.cFileName;
    record.mount_state = FASTFS_MOUNT_STATE_FAILED;
    record.inspection.disposition =
        fastfs::worker::WorkerSessionDisposition::Untrusted;
    out->push_back(std::move(record));
}

} // namespace

bool scan_manager_mount_sessions(const ManagerRuntimePaths &runtime_paths,
                                 const UserSessionIdentity &identity,
                                 std::vector<ManagerMountRecord> *out,
                                 std::string *error)
{
    if (out == nullptr || !runtime_paths.is_valid() || !identity.is_valid()) {
        set_error(error, "Manager mount scan arguments are invalid");
        return false;
    }
    out->clear();
    if (!directory_is_safe(runtime_paths.root) ||
        !directory_is_safe(runtime_paths.sessions_root)) {
        set_error(error, "Manager sessions root is missing, reparse or unsafe");
        return false;
    }
    const std::wstring pattern = runtime_paths.sessions_root + L"\\*";
    WIN32_FIND_DATAW entry{};
    HANDLE finder = FindFirstFileW(pattern.c_str(), &entry);
    if (finder == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return true;
        set_error(error, "Manager sessions enumeration failed");
        return false;
    }
    const std::string expected_sid = sid_ascii(identity.user_sid_text);
    if (expected_sid.empty()) {
        FindClose(finder);
        set_error(error, "Manager user SID is not ASCII-safe");
        return false;
    }
    do {
        const std::wstring name(entry.cFileName);
        if (name == L"." || name == L"..") continue;
        /* immutable plan 是 Manager 的恢复锚点，不是 Worker session 记录；
         * 只有规范普通 plan 文件被忽略，reparse/畸形同名项仍保留为 Untrusted。 */
        if (is_regular_mount_plan_file(entry)) continue;
        fastfs_mount_id mount_id;
        if (!parse_mount_directory_name(name, &mount_id) ||
            (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            append_untrusted(entry, runtime_paths.sessions_root, out);
            continue;
        }
        ManagerMountRecord record;
        record.mount_id_valid = true;
        record.mount_id = mount_id;
        record.directory_name = name;
        record.session_root = runtime_paths.sessions_root + L"\\" + name;
        fastfs::worker::WorkerSessionPaths worker_paths;
        worker_paths.runtime_root = runtime_paths.root;
        worker_paths.sessions_root = runtime_paths.sessions_root;
        worker_paths.session_root = record.session_root;
        worker_paths.worker_state_path = record.session_root + L"\\worker.json";
        const bool inspected = fastfs::worker::inspect_worker_session(
            worker_paths, mount_id, expected_sid, identity.session_id,
            &record.inspection, nullptr, nullptr);
        if (!inspected) {
            record.inspection.disposition =
                fastfs::worker::WorkerSessionDisposition::Untrusted;
        }
        record.mount_state = mount_state_for(record.inspection);
        out->push_back(std::move(record));
    } while (FindNextFileW(finder, &entry) != FALSE);
    const DWORD enumeration_error = GetLastError();
    FindClose(finder);
    if (enumeration_error != ERROR_NO_MORE_FILES) {
        set_error(error, "Manager sessions enumeration was interrupted");
        return false;
    }
    return true;
}

} // namespace fastfs::manager
