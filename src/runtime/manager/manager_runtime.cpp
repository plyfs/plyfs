#include "manager_runtime.h"

#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

namespace fastfs::manager {
namespace {

constexpr wchar_t k_runtime_root_env[] = L"FASTFS_MANAGER_RUNTIME_ROOT";
constexpr wchar_t k_local_app_data_env[] = L"LOCALAPPDATA";

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool is_absolute_path(const std::wstring &path)
{
    return path.size() >= 3 &&
           ((path[0] >= L'A' && path[0] <= L'Z') ||
            (path[0] >= L'a' && path[0] <= L'z')) &&
           path[1] == L':' && (path[2] == L'\\' || path[2] == L'/');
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
    if (!is_absolute_path(path) || path.size() > 32700) return false;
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
    if (parent.empty() || parent == path ||
        (parent.size() == 3 && parent[1] == L':')) {
        return false;
    }
    if (!ensure_directory_tree(parent)) return false;
    if (CreateDirectoryW(path.c_str(), nullptr) == FALSE &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    return directory_is_safe(path);
}

std::wstring environment_value(const wchar_t *name)
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    return std::wstring(buffer, length);
}

std::string runtime_id_hex(const fastfs_runtime_id &value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(value.bytes) * 2);
    for (uint8_t byte : value.bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}

const char *state_name(uint32_t state)
{
    switch (state) {
    case FASTFS_MANAGER_STATE_STARTING: return "starting";
    case FASTFS_MANAGER_STATE_READY: return "ready";
    case FASTFS_MANAGER_STATE_DRAINING: return "draining";
    case FASTFS_MANAGER_STATE_STOPPED: return "stopped";
    case FASTFS_MANAGER_STATE_FAILED: return "failed";
    default: return "unknown";
    }
}

uint64_t current_process_creation_time()
{
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (GetProcessTimes(GetCurrentProcess(),
                        &creation,
                        &exit_time,
                        &kernel_time,
                        &user_time) == FALSE) {
        return 0;
    }
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    return value.QuadPart;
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
        if (WriteFile(file,
                      data + offset,
                      requested,
                      &written,
                      nullptr) == FALSE ||
            written == 0) {
            return false;
        }
        offset += written;
    }
    return true;
}

} // namespace

bool ManagerRuntimePaths::is_valid() const noexcept
{
    return !root.empty() && !sessions_root.empty() &&
           !manager_state_path.empty();
}

bool resolve_manager_runtime_paths(ManagerRuntimePaths *out,
                                   std::string *error)
{
    if (out == nullptr) {
        set_error(error, "runtime path output is null");
        return false;
    }
    *out = ManagerRuntimePaths{};
    std::wstring root = environment_value(k_runtime_root_env);
    if (root.empty()) {
        const std::wstring local_app_data = environment_value(k_local_app_data_env);
        if (local_app_data.empty()) {
            set_error(error, "LOCALAPPDATA is unavailable");
            return false;
        }
        root = local_app_data + L"\\PlyFS\\runtime";
    }
    while (root.size() > 3 && (root.back() == L'\\' || root.back() == L'/')) {
        root.pop_back();
    }
    if (!is_absolute_path(root) || root.find(L"..") != std::wstring::npos ||
        root.size() > 32000) {
        set_error(error, "runtime root must be an absolute non-parent path");
        return false;
    }
    out->root = root;
    out->sessions_root = root + L"\\sessions";
    out->manager_state_path = root + L"\\manager.json";
    return out->is_valid();
}

/*
 * FA06.07 恢复门禁要求 runtime 根的 owner 与 DACL 不含其它用户的写 ACE。
 * 根目录若按父目录继承 ACL，会把宽松 ACE 带进来（例如共享工作目录的
 * Everyone:F、Authenticated Users:M），恢复路径随即 fail closed。
 * 因此这里只在**新建**根目录时写显式受保护 DACL；已存在的根一律不修复，
 * 保留门禁对"根被替换/篡改"的 fail closed 语义。
 * 继承位 OI|CI 必须保留：sessions/ 与 manager.json 要继承同一组安全主体。
 */
bool create_protected_runtime_root(const std::wstring &path,
                                   const UserSessionIdentity &identity)
{
    if (path.empty() || !identity.is_valid()) return false;
    const std::wstring sddl = L"O:" + identity.user_sid_text +
        L"D:P(A;OICI;GA;;;" + identity.user_sid_text + L")"
        L"(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr) == FALSE ||
        descriptor == nullptr) {
        return false;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    const BOOL created = CreateDirectoryW(path.c_str(), &attributes);
    const DWORD create_error = created ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    if (created == FALSE && create_error != ERROR_ALREADY_EXISTS) return false;
    return directory_is_safe(path);
}

bool ensure_manager_runtime_paths(const ManagerRuntimePaths &paths,
                                  std::string *error)
{
    if (!paths.is_valid()) {
        set_error(error, "runtime path is invalid");
        return false;
    }
    const std::wstring parent = parent_path(paths.root);
    if (parent.empty() || parent == paths.root ||
        (parent.size() == 3 && parent[1] == L':')) {
        set_error(error, "runtime root has no usable parent");
        return false;
    }
    /* 父树保持继承 ACL；只有 runtime 根本身收口。 */
    if (!ensure_directory_tree(parent)) {
        set_error(error, "runtime parent directory is missing, reparse or unsafe");
        return false;
    }
    const DWORD existing = GetFileAttributesW(paths.root.c_str());
    if (existing != INVALID_FILE_ATTRIBUTES) {
        if ((existing & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (existing & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            set_error(error, "runtime root is a reparse point or not a directory");
            return false;
        }
    } else {
        UserSessionIdentity identity;
        if (!capture_current_user_session(&identity)) {
            set_error(error, "runtime root owner identity is unavailable");
            return false;
        }
        if (!create_protected_runtime_root(paths.root, identity)) {
            set_error(error, "runtime root cannot be created with a protected DACL");
            return false;
        }
    }
    if (!ensure_directory_tree(paths.sessions_root)) {
        set_error(error, "runtime/session directory is missing, reparse or unsafe");
        return false;
    }
    return true;
}

bool write_manager_state(const ManagerRuntimePaths &paths,
                         const UserSessionIdentity &identity,
                         const fastfs_manager_id &manager_id,
                         uint32_t state,
                         bool registration_valid,
                         uint64_t service_epoch,
                         fastfs_status_t registration_status,
                         std::string *error)
{
    if (!paths.is_valid() || !identity.is_valid() ||
        !fastfs_runtime_id_is_valid(&manager_id) ||
        fastfs_runtime_id_is_zero(&manager_id) ||
        !fastfs_manager_state_is_valid(state)) {
        set_error(error, "invalid manager state input");
        return false;
    }
    if (!directory_is_safe(paths.root) ||
        !directory_is_safe(paths.sessions_root)) {
        set_error(error, "runtime/session directory identity rejected");
        return false;
    }
    const DWORD final_attributes = GetFileAttributesW(
        paths.manager_state_path.c_str());
    if (final_attributes != INVALID_FILE_ATTRIBUTES &&
        (final_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_error(error, "manager.json reparse point rejected");
        return false;
    }

    const std::string manager_hex = runtime_id_hex(manager_id);
    const std::string pipe_name = ""; /* 只写固定诊断字段，避免跨编码依赖。 */
    (void)pipe_name;
    std::string json = "{\n";
    json += "  \"schema_version\": 1,\n";
    json += "  \"manager_id\": \"" + manager_hex + "\",\n";
    json += "  \"user_sid\": \"";
    json.append(identity.user_sid_text.begin(), identity.user_sid_text.end());
    json += "\",\n";
    json += "  \"session_id\": " +
        std::to_string(static_cast<unsigned long long>(identity.session_id)) + ",\n";
    json += "  \"process_id\": " +
        std::to_string(static_cast<unsigned long long>(GetCurrentProcessId())) + ",\n";
    json += "  \"process_creation_time\": " +
        std::to_string(static_cast<unsigned long long>(current_process_creation_time())) + ",\n";
    json += "  \"state\": \"" + std::string(state_name(state)) + "\",\n";
    json += "  \"registration_valid\": " +
        std::to_string(registration_valid ? 1 : 0) + ",\n";
    json += "  \"service_epoch\": " +
        std::to_string(static_cast<unsigned long long>(service_epoch)) + ",\n";
    json += "  \"registration_status\": " +
        std::to_string(static_cast<unsigned long long>(registration_status)) + "\n";
    json += "}\n";

    const std::wstring temporary = paths.manager_state_path +
        L".tmp." + std::wstring(manager_hex.begin(), manager_hex.end());
    const DWORD temp_attributes = GetFileAttributesW(temporary.c_str());
    if (temp_attributes != INVALID_FILE_ATTRIBUTES &&
        (temp_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_error(error, "manager.json temporary reparse point rejected");
        return false;
    }
    HANDLE file = CreateFileW(temporary.c_str(),
                              GENERIC_WRITE,
                              0,
                              nullptr,
                              CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "manager.json temporary file create failed");
        return false;
    }
    bool ok = write_all(file, json.data(), json.size()) &&
              FlushFileBuffers(file) != FALSE;
    const DWORD write_error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (!ok || MoveFileExW(temporary.c_str(),
                           paths.manager_state_path.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == FALSE) {
        if (ok) (void)write_error;
        DeleteFileW(temporary.c_str());
        set_error(error, "manager.json atomic replace failed");
        return false;
    }
    return true;
}

} // namespace fastfs::manager
