#include "worker_session.h"

#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <limits>
#include <vector>

namespace fastfs::worker {
namespace {

constexpr wchar_t k_runtime_root_env[] = L"FASTFS_MANAGER_RUNTIME_ROOT";
constexpr wchar_t k_local_app_data_env[] = L"LOCALAPPDATA";

void set_result(fastfs_status_t status,
                const char *message,
                fastfs_status_t *out_status,
                std::string *error)
{
    if (out_status != nullptr) *out_status = status;
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

std::wstring environment_value(const wchar_t *name)
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    return std::wstring(buffer, length);
}

bool is_absolute_path(const std::wstring &path)
{
    if (path.size() >= 3 &&
        std::iswalpha(static_cast<wint_t>(path[0])) != 0 &&
        path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) {
        return true;
    }
    return path.size() >= 3 && path[0] == L'\\' && path[1] == L'\\' &&
           path[2] != L'.';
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
        path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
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

std::wstring parent_path(const std::wstring &path)
{
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    if (slash == 2 && path.size() >= 3 && path[1] == L':') {
        return path.substr(0, slash + 1);
    }
    return path.substr(0, slash);
}

bool ensure_directory_tree(const std::wstring &path)
{
    if (!is_absolute_path(path) || path.size() <= 3 || path.size() > 32000 ||
        path.find(L"..") != std::wstring::npos) {
        return false;
    }
    if (directory_is_safe(path)) return true;
    const DWORD existing = GetFileAttributesW(path.c_str());
    if (existing != INVALID_FILE_ATTRIBUTES &&
        (existing & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) {
        return directory_is_safe(path);
    }
    const DWORD create_error = GetLastError();
    if (create_error != ERROR_PATH_NOT_FOUND &&
        create_error != ERROR_FILE_NOT_FOUND &&
        create_error != ERROR_ALREADY_EXISTS) {
        return false;
    }
    const std::wstring parent = parent_path(path);
    if (parent.empty() || parent == path || parent.size() <= 3) return false;
    if (!ensure_directory_tree(parent)) return false;
    if (CreateDirectoryW(path.c_str(), nullptr) == FALSE &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    return directory_is_safe(path);
}

std::string runtime_id_hex(const fastfs_runtime_id &value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(value.bytes) * 2);
    for (const uint8_t byte : value.bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}

std::string digest_hex(const fastfs_object_digest &value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    if (value.algorithm != FASTFS_DIGEST_SHA256 || value.length != 32)
        return result;
    result.reserve(64);
    for (size_t index = 0; index < 32; ++index) {
        const uint8_t byte = value.bytes[index];
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}

bool wide_to_utf8(const std::wstring &value, std::string *out)
{
    if (out == nullptr || value.empty() ||
        value.size() > static_cast<size_t>(INT_MAX)) return false;
    const int input_size = static_cast<int>(value.size());
    const int required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), input_size,
        nullptr, 0, nullptr, nullptr);
    if (required <= 0) return false;
    std::string converted(static_cast<size_t>(required), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                            value.data(), input_size, converted.data(),
                            required, nullptr, nullptr) != required) {
        return false;
    }
    *out = std::move(converted);
    return true;
}

std::string json_escape(const std::string &value)
{
    std::string result;
    result.reserve(value.size() + 8);
    for (const unsigned char byte : value) {
        switch (byte) {
        case '\\': result += "\\\\"; break;
        case '"': result += "\\\""; break;
        case '\b': result += "\\b"; break;
        case '\f': result += "\\f"; break;
        case '\n': result += "\\n"; break;
        case '\r': result += "\\r"; break;
        case '\t': result += "\\t"; break;
        default:
            if (byte < 0x20) {
                static constexpr char digits[] = "0123456789abcdef";
                result += "\\u00";
                result.push_back(digits[byte >> 4]);
                result.push_back(digits[byte & 0x0f]);
            } else {
                result.push_back(static_cast<char>(byte));
            }
            break;
        }
    }
    return result;
}

const char *state_name(uint32_t state)
{
    switch (state) {
    case FASTFS_WORKER_STATE_STARTING: return "starting";
    case FASTFS_WORKER_STATE_PLAN_ACCEPTED: return "plan_accepted";
    case FASTFS_WORKER_STATE_REGISTERING: return "registering";
    case FASTFS_WORKER_STATE_REGISTERED: return "registered";
    case FASTFS_WORKER_STATE_READY: return "ready";
    case FASTFS_WORKER_STATE_DRAINING: return "draining";
    case FASTFS_WORKER_STATE_STOPPED: return "stopped";
    case FASTFS_WORKER_STATE_FAILED: return "failed";
    default: return "unknown";
    }
}

uint64_t process_creation_time()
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

struct ProcessIdentity final {
    std::string sid;
    DWORD session_id = 0;
    std::wstring executable_path;
    DWORD executable_volume_serial = 0;
    uint64_t executable_file_id = 0;
};

bool capture_process_identity(ProcessIdentity *out)
{
    if (out == nullptr) return false;
    *out = ProcessIdentity{};
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
        return false;
    }
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    if (required == 0) {
        CloseHandle(token);
        return false;
    }
    std::vector<uint8_t> buffer(required, 0);
    if (GetTokenInformation(token, TokenUser, buffer.data(), required,
                            &required) == FALSE) {
        CloseHandle(token);
        return false;
    }
    const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
    LPWSTR sid_text = nullptr;
    const bool sid_ok = IsValidSid(user->User.Sid) != FALSE &&
        ConvertSidToStringSidW(user->User.Sid, &sid_text) != FALSE &&
        sid_text != nullptr;
    if (sid_ok) {
        std::string sid_utf8;
        const bool sid_utf8_ok = wide_to_utf8(
            std::wstring(sid_text), &sid_utf8);
        LocalFree(sid_text);
        if (!sid_utf8_ok) {
            CloseHandle(token);
            return false;
        }
        out->sid = std::move(sid_utf8);
    }
    DWORD returned = 0;
    const bool session_ok = GetTokenInformation(
        token, TokenSessionId, &out->session_id,
        sizeof(out->session_id), &returned) != FALSE &&
        returned == sizeof(out->session_id);
    CloseHandle(token);
    if (!sid_ok || !session_ok) return false;

    wchar_t executable[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, executable, static_cast<DWORD>(sizeof(executable) /
                                                 sizeof(executable[0])));
    if (length == 0 || length >= sizeof(executable) / sizeof(executable[0])) {
        return false;
    }
    out->executable_path.assign(executable, length);
    HANDLE file = CreateFileW(
        out->executable_path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool file_ok = GetFileInformationByHandle(file, &info) != FALSE;
    CloseHandle(file);
    if (!file_ok) return false;
    out->executable_volume_serial = info.dwVolumeSerialNumber;
    out->executable_file_id =
        (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
        static_cast<uint64_t>(info.nFileIndexLow);
    return true;
}

bool write_all(HANDLE file, const char *data, size_t size)
{
    if (file == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) {
        return false;
    }
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(file, data + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

} // namespace

bool WorkerSessionPaths::is_valid() const noexcept
{
    return !runtime_root.empty() && !sessions_root.empty() &&
           !session_root.empty() && !worker_state_path.empty();
}

bool resolve_worker_session_paths(const fastfs_mount_id &mount_id,
                                  WorkerSessionPaths *out,
                                  fastfs_status_t *status,
                                  std::string *error)
{
    if (out == nullptr || !fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "mount_id is invalid", status, error);
        return false;
    }
    std::wstring root = environment_value(k_runtime_root_env);
    if (root.empty()) {
        const std::wstring local_app_data = environment_value(k_local_app_data_env);
        if (local_app_data.empty()) {
            set_result(FASTFS_STATUS_ACCESS_DENIED,
                       "LOCALAPPDATA is unavailable", status, error);
            return false;
        }
        root = local_app_data + L"\\PlyFS\\runtime";
    }
    return resolve_worker_session_paths(root, mount_id, out, status, error);
}

bool resolve_worker_session_paths(const std::wstring &runtime_root,
                                  const fastfs_mount_id &mount_id,
                                  WorkerSessionPaths *out,
                                  fastfs_status_t *status,
                                  std::string *error)
{
    if (out == nullptr || !fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "mount_id is invalid", status, error);
        return false;
    }
    std::wstring root = runtime_root;
    while (root.size() > 3 && (root.back() == L'\\' || root.back() == L'/')) {
        root.pop_back();
    }
    if (!is_absolute_path(root) || root.size() <= 3 || root.size() > 32000 ||
        root.find(L"..") != std::wstring::npos) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "runtime root is not a safe absolute path", status, error);
        return false;
    }
    const std::string mount_hex = runtime_id_hex(mount_id);
    out->runtime_root = root;
    out->sessions_root = root + L"\\sessions";
    out->session_root = out->sessions_root + L"\\v1-" +
        std::wstring(mount_hex.begin(), mount_hex.end());
    out->worker_state_path = out->session_root + L"\\worker.json";
    set_result(FASTFS_STATUS_OK, "", status, error);
    return out->is_valid();
}

bool ensure_worker_session_paths(const WorkerSessionPaths &paths,
                                 fastfs_status_t *status,
                                 std::string *error)
{
    if (!paths.is_valid() || !ensure_directory_tree(paths.runtime_root) ||
        !ensure_directory_tree(paths.sessions_root)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "runtime/session root is missing, reparse or unsafe",
                   status, error);
        return false;
    }
    const DWORD existing = GetFileAttributesW(paths.session_root.c_str());
    if (existing != INVALID_FILE_ATTRIBUTES) {
        set_result((existing & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                       ? FASTFS_STATUS_ACCESS_DENIED
                       : FASTFS_STATUS_ALREADY_EXISTS,
                   "Worker session already exists and needs recovery",
                   status, error);
        return false;
    }
    if (CreateDirectoryW(paths.session_root.c_str(), nullptr) == FALSE) {
        set_result(GetLastError() == ERROR_ALREADY_EXISTS
                       ? FASTFS_STATUS_ALREADY_EXISTS
                       : FASTFS_STATUS_IO,
                   "Worker session directory create failed", status, error);
        return false;
    }
    if (!directory_is_safe(paths.session_root)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "Worker session directory identity rejected", status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

namespace {

bool valid_session_directory_name(const WorkerSessionPaths &paths)
{
    const std::wstring prefix = paths.sessions_root + L"\\v1-";
    if (paths.session_root.size() != prefix.size() + 32 ||
        paths.session_root.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    for (size_t index = prefix.size(); index != paths.session_root.size(); ++index) {
        const wchar_t value = paths.session_root[index];
        if (!((value >= L'0' && value <= L'9') ||
              (value >= L'a' && value <= L'f') ||
              (value >= L'A' && value <= L'F'))) {
            return false;
        }
    }
    return true;
}

bool retire_directory_tree(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return GetLastError() == ERROR_FILE_NOT_FOUND ||
               GetLastError() == ERROR_PATH_NOT_FOUND;
    }
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
        return DeleteFileW(path.c_str()) != FALSE;

    const std::wstring pattern = path + L"\\*";
    WIN32_FIND_DATAW item{};
    HANDLE raw_find = FindFirstFileW(pattern.c_str(), &item);
    if (raw_find == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_NOT_FOUND ||
               GetLastError() == ERROR_PATH_NOT_FOUND;
    }
    bool ok = true;
    do {
        const std::wstring name(item.cFileName);
        if (name == L"." || name == L"..") continue;
        if (name.find_first_of(L"\\/:<>\"|?*") != std::wstring::npos) {
            ok = false;
            break;
        }
        const std::wstring child = path + L"\\" + name;
        if ((item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !retire_directory_tree(child)) {
            ok = false;
            break;
        }
    } while (FindNextFileW(raw_find, &item) != FALSE);
    const DWORD enumeration_error = GetLastError();
    FindClose(raw_find);
    if (!ok || (enumeration_error != ERROR_NO_MORE_FILES &&
                enumeration_error != ERROR_FILE_NOT_FOUND)) return false;
    return RemoveDirectoryW(path.c_str()) != FALSE ||
           GetLastError() == ERROR_PATH_NOT_FOUND ||
           GetLastError() == ERROR_FILE_NOT_FOUND;
}

} // namespace

bool retire_worker_session_after_exact_death(
    const WorkerSessionPaths &paths,
    fastfs_status_t *status,
    std::string *error)
{
    if (!paths.is_valid() || !valid_session_directory_name(paths) ||
        !directory_is_safe(paths.runtime_root) ||
        !directory_is_safe(paths.sessions_root)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "runtime/session parent is missing, reparse or unsafe",
                   status, error);
        return false;
    }

    const DWORD attributes = GetFileAttributesW(paths.session_root.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD missing_error = GetLastError();
        if (missing_error == ERROR_FILE_NOT_FOUND ||
            missing_error == ERROR_PATH_NOT_FOUND) {
            set_result(FASTFS_STATUS_OK, "", status, error);
            return true;
        }
        set_result(FASTFS_STATUS_IO, "cannot inspect old Worker session",
                   status, error);
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "old Worker session is not a regular directory",
                   status, error);
        return false;
    }
    if (!retire_directory_tree(paths.session_root) &&
        GetFileAttributesW(paths.session_root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        set_result(FASTFS_STATUS_IO,
                   "old Worker session could not be retired",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool write_worker_session_state(const WorkerSessionPaths &paths,
                                const fastfs_mount_id &mount_id,
                                const fastfs_worker_id &worker_id,
                                const std::wstring &control_pipe_name,
                                uint32_t state,
                                uint32_t phase,
                                fastfs_status_t status,
                                bool registration_valid,
                                uint64_t service_epoch,
                                const WorkerViewIdentity *view_identity,
                                std::string *error)
{
    WorkerViewIdentity view{};
    if (view_identity != nullptr) view = *view_identity;
    const bool view_zero = fastfs_runtime_id_is_zero(&view.view_id);
    const bool generation_zero =
        fastfs_runtime_id_is_zero(&view.generation_id);
    const bool descriptor_zero =
        fastfs_worker_descriptor_ref_is_zero(&view.descriptor);
    const bool view_identity_valid =
        view.valid && !view_zero && !generation_zero &&
        fastfs_runtime_id_is_valid(&view.view_id) &&
        fastfs_runtime_id_is_valid(&view.generation_id) &&
        fastfs_worker_descriptor_ref_is_valid(&view.descriptor);
    if (!paths.is_valid() || !directory_is_safe(paths.runtime_root) ||
        !directory_is_safe(paths.sessions_root) ||
        !directory_is_safe(paths.session_root) ||
        !fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id) ||
        !fastfs_runtime_id_is_valid(&worker_id) ||
        fastfs_runtime_id_is_zero(&worker_id) ||
        fastfs_runtime_id_equal(&mount_id, &worker_id) ||
        !fastfs_worker_state_is_valid(state) ||
        !fastfs_worker_phase_is_valid(phase) ||
        status > FASTFS_STATUS_PROTOCOL ||
        (registration_valid && service_epoch == 0) ||
        (!registration_valid && service_epoch != 0) ||
        (view.valid != view_identity_valid) ||
        (view_identity_valid &&
         (!fastfs_runtime_id_equal(&view.descriptor.view_id, &view.view_id) ||
          !fastfs_runtime_id_equal(&view.descriptor.generation_id,
                                   &view.generation_id))) ||
        (!view.valid && (!view_zero || !generation_zero || !descriptor_zero))) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "Worker session state input is invalid", nullptr, error);
        return false;
    }
    const DWORD final_attributes = GetFileAttributesW(
        paths.worker_state_path.c_str());
    if (final_attributes != INVALID_FILE_ATTRIBUTES &&
        (final_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "worker.json reparse point rejected", nullptr, error);
        return false;
    }

    ProcessIdentity identity;
    std::string executable_utf8;
    if (!capture_process_identity(&identity) ||
        !wide_to_utf8(identity.executable_path, &executable_utf8)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "Worker process identity capture failed", nullptr, error);
        return false;
    }
    const std::string mount_hex = runtime_id_hex(mount_id);
    const std::string worker_hex = runtime_id_hex(worker_id);
    const std::wstring temporary = paths.worker_state_path +
        L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const DWORD temporary_attributes = GetFileAttributesW(temporary.c_str());
    if (temporary_attributes != INVALID_FILE_ATTRIBUTES &&
        (temporary_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "worker.json temporary reparse point rejected", nullptr, error);
        return false;
    }

    std::string pipe_utf8;
    if (!wide_to_utf8(control_pipe_name, &pipe_utf8)) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "Worker control pipe is not valid UTF-8", nullptr, error);
        return false;
    }
    char file_id_hex[17] = {};
    std::snprintf(file_id_hex, sizeof(file_id_hex), "%016llx",
                  static_cast<unsigned long long>(identity.executable_file_id));
    std::string json = "{\n";
    json += "  \"schema_version\": 1,\n";
    json += "  \"layout_version\": 1,\n";
    json += "  \"mount_id\": \"" + mount_hex + "\",\n";
    json += "  \"worker_id\": \"" + worker_hex + "\",\n";
    json += "  \"process_id\": " +
        std::to_string(static_cast<unsigned long long>(GetCurrentProcessId())) + ",\n";
    json += "  \"process_creation_time\": " +
        std::to_string(static_cast<unsigned long long>(process_creation_time())) + ",\n";
    json += "  \"user_sid\": \"" + json_escape(identity.sid) + "\",\n";
    json += "  \"session_id\": " +
        std::to_string(static_cast<unsigned long long>(identity.session_id)) + ",\n";
    json += "  \"executable_path\": \"" + json_escape(executable_utf8) + "\",\n";
    json += "  \"executable_volume_serial\": " +
        std::to_string(static_cast<unsigned long long>(identity.executable_volume_serial)) + ",\n";
    json += "  \"executable_file_id\": \"" +
        std::string(file_id_hex) + "\",\n";
    json += "  \"control_pipe\": \"" + json_escape(pipe_utf8) + "\",\n";
    json += "  \"protocol_version\": " +
        std::to_string(static_cast<unsigned long long>(FASTFS_RUNTIME_SCHEMA_VERSION)) + ",\n";
    json += "  \"state\": \"" + std::string(state_name(state)) + "\",\n";
    json += "  \"phase\": " + std::to_string(static_cast<unsigned long long>(phase)) + ",\n";
    json += "  \"status\": " + std::to_string(static_cast<unsigned long long>(status)) + ",\n";
    json += "  \"registration_valid\": " +
        std::to_string(registration_valid ? 1 : 0) + ",\n";
    json += "  \"service_epoch\": " +
        std::to_string(static_cast<unsigned long long>(service_epoch)) + ",\n";
    json += "  \"view_id_valid\": " +
        std::to_string(view.valid ? 1 : 0) + ",\n";
    json += "  \"view_id\": \"" +
        (view.valid ? runtime_id_hex(view.view_id) : std::string()) +
        "\",\n";
    json += "  \"generation_id_valid\": " +
        std::to_string(view.valid ? 1 : 0) + ",\n";
    json += "  \"generation_id\": \"" +
        (view.valid ? runtime_id_hex(view.generation_id) : std::string()) +
        "\",\n";
    json += "  \"descriptor_valid\": " +
        std::to_string(view_identity_valid ? 1 : 0) + ",\n";
    json += "  \"descriptor_schema_version\": " +
        std::to_string(view_identity_valid ?
                           view.descriptor.descriptor_schema_version : 0) +
        ",\n";
    json += "  \"provenance_schema_version\": " +
        std::to_string(view_identity_valid ?
                           view.descriptor.provenance_schema_version : 0) +
        ",\n";
    json += "  \"source_generation\": " +
        std::to_string(view_identity_valid ?
                           view.descriptor.source_generation : 0) + ",\n";
    json += "  \"descriptor_view_id\": \"" +
        (view_identity_valid ? runtime_id_hex(view.descriptor.view_id) :
                               std::string()) +
        "\",\n";
    json += "  \"descriptor_generation_id\": \"" +
        (view_identity_valid ? runtime_id_hex(view.descriptor.generation_id) :
                               std::string()) +
        "\",\n";
    json += "  \"snapshot_id\": \"" +
        (view_identity_valid ? runtime_id_hex(view.descriptor.snapshot_id) :
                               std::string()) +
        "\",\n";
    json += "  \"source_digest\": \"" +
        (view_identity_valid ? digest_hex(view.descriptor.source_digest) :
                               std::string()) +
        "\",\n";
    json += "  \"backend_digest\": \"" +
        (view_identity_valid ? digest_hex(view.descriptor.backend_digest) :
                               std::string()) +
        "\",\n";
    json += "  \"layer_digest\": \"" +
        (view_identity_valid ? digest_hex(view.descriptor.layer_digest) :
                               std::string()) +
        "\",\n";
    json += "  \"policy_digest\": \"" +
        (view_identity_valid ? digest_hex(view.descriptor.policy_digest) :
                               std::string()) +
        "\",\n";
    json += "  \"manifest_digest\": \"" +
        (view_identity_valid ? digest_hex(view.descriptor.manifest_digest) :
                               std::string()) +
        "\",\n";
    json += "  \"artifact_digest\": \"" +
        (view_identity_valid ? digest_hex(view.descriptor.artifact_digest) :
                               std::string()) +
        "\",\n";
    json += "  \"entry_count\": " +
        std::to_string(view_identity_valid ? view.descriptor.entry_count : 0) +
        ",\n";
    json += "  \"payload_size\": " +
        std::to_string(view_identity_valid ? view.descriptor.payload_size : 0) +
        "\n";
    json += "}\n";

    HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        set_result(FASTFS_STATUS_IO,
                   "worker.json temporary file create failed", nullptr, error);
        return false;
    }
    const bool written = write_all(file, json.data(), json.size()) &&
                         FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    if (!written || MoveFileExW(temporary.c_str(),
                                paths.worker_state_path.c_str(),
                                MOVEFILE_REPLACE_EXISTING |
                                    MOVEFILE_WRITE_THROUGH) == FALSE) {
        DeleteFileW(temporary.c_str());
        set_result(FASTFS_STATUS_IO,
                   "worker.json atomic replace failed", nullptr, error);
        return false;
    }
    return true;
}

} // namespace fastfs::worker
