#include "service_installation.h"

#include "service_pipe_security.h"
#include "service_worker_bundle_trust.h"

#include <aclapi.h>
#include <shlobj.h>

#include <cwchar>
#include <iterator>
#include <vector>

namespace fastfs::service {
namespace {

constexpr wchar_t k_service_display_name[] = L"PlyFS Windows Service";
constexpr wchar_t k_service_description[] =
    L"PlyFS machine control service for local authorization, recovery and resource coordination.";
constexpr wchar_t k_service_binary_name[] = L"plyfs-service.exe";
constexpr wchar_t k_service_account[] = L"NT AUTHORITY\\LocalService";
constexpr DWORD k_service_access =
    SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS |
    SERVICE_START | SERVICE_STOP | DELETE;
constexpr DWORD k_service_wait_timeout_ms = 30000;

void set_error(DWORD value, DWORD *error)
{
    if (error != nullptr) *error = value;
}

bool is_directory_without_reparse(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool is_regular_file_without_reparse(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool make_well_known_sid(WELL_KNOWN_SID_TYPE type,
                         std::vector<uint8_t> *out,
                         DWORD *error)
{
    if (out == nullptr) {
        set_error(ERROR_INVALID_PARAMETER, error);
        return false;
    }
    DWORD length = 0;
    CreateWellKnownSid(type, nullptr, nullptr, &length);
    if (length == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        set_error(GetLastError(), error);
        return false;
    }
    try {
        out->assign(length, 0);
    } catch (...) {
        set_error(ERROR_NOT_ENOUGH_MEMORY, error);
        return false;
    }
    if (CreateWellKnownSid(type, nullptr, out->data(), &length) == FALSE ||
        !IsValidSid(out->data())) {
        set_error(GetLastError(), error);
        return false;
    }
    out->resize(length);
    return true;
}

bool secure_directory(const std::wstring &path,
                      bool allow_user_traverse,
                      DWORD *error)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        set_error(GetLastError(), error);
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_error(ERROR_INVALID_REPARSE_DATA, error);
        return false;
    }

    ServicePipeSecurityDescriptor pipe_security;
    if (!pipe_security.build() || pipe_security.service_sid().empty()) {
        set_error(pipe_security.last_error() == ERROR_SUCCESS
                      ? ERROR_INVALID_SID
                      : pipe_security.last_error(),
                  error);
        return false;
    }
    std::vector<uint8_t> system_sid;
    std::vector<uint8_t> administrators_sid;
    std::vector<uint8_t> users_sid;
    if (!make_well_known_sid(WinLocalSystemSid, &system_sid, error) ||
        !make_well_known_sid(WinBuiltinAdministratorsSid,
                             &administrators_sid,
                             error) ||
        (allow_user_traverse &&
         !make_well_known_sid(WinBuiltinUsersSid, &users_sid, error))) {
        return false;
    }

    EXPLICIT_ACCESSW entries[4]{};
    const std::vector<uint8_t> *sids[] = {
        &system_sid, &administrators_sid, &pipe_security.service_sid()};
    for (size_t index = 0; index != 3; ++index) {
        entries[index].grfAccessPermissions = GENERIC_ALL;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance =
            SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[index].Trustee.ptstrName = reinterpret_cast<LPWSTR>(
            const_cast<uint8_t *>(sids[index]->data()));
    }
    ULONG entry_count = 3;
    if (allow_user_traverse) {
        /* 顶层 C:\ProgramData\PlyFS 允许普通用户非继承穿透以只读打开
         * config.toml；子目录 logs/service/recovery 仍由 PROTECTED_DACL 隔离。 */
        entries[3].grfAccessPermissions = FILE_TRAVERSE | FILE_READ_ATTRIBUTES;
        entries[3].grfAccessMode = SET_ACCESS;
        entries[3].grfInheritance = NO_INHERITANCE;
        entries[3].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[3].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        entries[3].Trustee.ptstrName = reinterpret_cast<LPWSTR>(users_sid.data());
        entry_count = 4;
    }

    PACL dacl = nullptr;
    DWORD result = SetEntriesInAclW(entry_count, entries, nullptr, &dacl);
    if (result != ERROR_SUCCESS || dacl == nullptr) {
        set_error(result, error);
        return false;
    }
    result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        dacl,
        nullptr);
    LocalFree(dacl);
    if (result != ERROR_SUCCESS) {
        set_error(result, error);
        return false;
    }
    result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()),
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION,
        administrators_sid.data(),
        nullptr,
        nullptr,
        nullptr);
    if (result != ERROR_SUCCESS) {
        set_error(result, error);
        return false;
    }
    return true;
}

bool prepare_runtime_directories(DWORD *error)
{
    PWSTR known_program_data = nullptr;
    const HRESULT known_folder = SHGetKnownFolderPath(
        FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &known_program_data);
    if (FAILED(known_folder) || known_program_data == nullptr) {
        if (known_program_data != nullptr) CoTaskMemFree(known_program_data);
        set_error(static_cast<DWORD>(known_folder), error);
        return false;
    }
    const std::wstring root(known_program_data);
    CoTaskMemFree(known_program_data);
    const std::wstring fastfs = root + L"\\PlyFS";
    const std::wstring logs = fastfs + L"\\logs";
    const std::wstring service = fastfs + L"\\service";
    const std::wstring recovery = service + L"\\recovery";
    const std::wstring paths[] = {fastfs, logs, service, recovery};
    for (const std::wstring &path : paths) {
        const int result = SHCreateDirectoryExW(nullptr, path.c_str(), nullptr);
        if (result != ERROR_SUCCESS && result != ERROR_ALREADY_EXISTS &&
            result != ERROR_FILE_EXISTS) {
            set_error(static_cast<DWORD>(result), error);
            return false;
        }
        if (!is_directory_without_reparse(path)) {
            set_error(ERROR_INVALID_REPARSE_DATA, error);
            return false;
        }
        const bool is_top_root = (path == fastfs);
        if (!secure_directory(path, is_top_root, error)) return false;
    }
    return true;
}

SC_HANDLE open_scm(DWORD access, DWORD *error)
{
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, access);
    if (manager == nullptr) set_error(GetLastError(), error);
    return manager;
}

SC_HANDLE open_fastfs_service(SC_HANDLE manager, DWORD *error,
                             DWORD access = k_service_access)
{
    if (manager == nullptr) {
        set_error(ERROR_INVALID_HANDLE, error);
        return nullptr;
    }
    SC_HANDLE service = OpenServiceW(
        manager, FASTFS_SERVICE_NAME, access);
    if (service == nullptr) set_error(GetLastError(), error);
    return service;
}

bool query_config(SC_HANDLE service,
                  std::wstring *image_path,
                  DWORD *start_type,
                  DWORD *error)
{
    if (service == nullptr) {
        set_error(ERROR_INVALID_HANDLE, error);
        return false;
    }
    DWORD required = 0;
    QueryServiceConfigW(service, nullptr, 0, &required);
    if (required == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        set_error(GetLastError(), error);
        return false;
    }
    std::vector<uint8_t> buffer;
    try {
        buffer.assign(required, 0);
    } catch (...) {
        set_error(ERROR_NOT_ENOUGH_MEMORY, error);
        return false;
    }
    auto *config = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(buffer.data());
    DWORD returned = 0;
    if (QueryServiceConfigW(service,
                            config,
                            required,
                            &returned) == FALSE ||
        config->lpBinaryPathName == nullptr) {
        set_error(GetLastError(), error);
        return false;
    }
    if (image_path != nullptr) *image_path = config->lpBinaryPathName;
    if (start_type != nullptr) *start_type = config->dwStartType;
    return true;
}

bool query_status(SC_HANDLE service, SERVICE_STATUS_PROCESS *out, DWORD *error)
{
    if (service == nullptr || out == nullptr) {
        set_error(ERROR_INVALID_PARAMETER, error);
        return false;
    }
    DWORD returned = 0;
    if (QueryServiceStatusEx(service,
                             SC_STATUS_PROCESS_INFO,
                             reinterpret_cast<LPBYTE>(out),
                             sizeof(*out),
                             &returned) == FALSE ||
        returned < sizeof(*out)) {
        set_error(GetLastError(), error);
        return false;
    }
    return true;
}

bool wait_for_state(SC_HANDLE service,
                    DWORD expected,
                    DWORD *error)
{
    const ULONGLONG deadline = GetTickCount64() + k_service_wait_timeout_ms;
    for (;;) {
        SERVICE_STATUS_PROCESS status{};
        if (!query_status(service, &status, error)) return false;
        if (status.dwCurrentState == expected) return true;
        if (status.dwCurrentState != SERVICE_START_PENDING &&
            status.dwCurrentState != SERVICE_STOP_PENDING &&
            status.dwCurrentState != SERVICE_CONTINUE_PENDING &&
            status.dwCurrentState != SERVICE_PAUSE_PENDING) {
            set_error(status.dwWin32ExitCode == ERROR_SUCCESS
                          ? ERROR_SERVICE_REQUEST_TIMEOUT
                          : status.dwWin32ExitCode,
                      error);
            return false;
        }
        if (GetTickCount64() >= deadline) {
            set_error(ERROR_SERVICE_REQUEST_TIMEOUT, error);
            return false;
        }
        Sleep(100);
    }
}

bool configure_service(SC_HANDLE service,
                       const ServiceInstallConfiguration &configuration,
                       DWORD *error)
{
    if (ChangeServiceConfigW(
            service,
            configuration.service_type,
            configuration.start_type,
            configuration.error_control,
            configuration.image_path.c_str(),
            nullptr,
            nullptr,
            nullptr,
            k_service_account,
            nullptr,
            configuration.display_name.c_str()) == FALSE) {
        set_error(GetLastError(), error);
        return false;
    }

    SERVICE_SID_INFO sid_info{};
    sid_info.dwServiceSidType = configuration.service_sid_unrestricted
        ? SERVICE_SID_TYPE_UNRESTRICTED
        : SERVICE_SID_TYPE_NONE;
    if (ChangeServiceConfig2W(service,
                              SERVICE_CONFIG_SERVICE_SID_INFO,
                              &sid_info) == FALSE) {
        set_error(GetLastError(), error);
        return false;
    }

    SC_ACTION actions[3]{};
    for (SC_ACTION &action : actions) {
        action.Type = SC_ACTION_RESTART;
        action.Delay = configuration.failure_restart_delay_ms;
    }
    SERVICE_FAILURE_ACTIONSW failure_actions{};
    failure_actions.dwResetPeriod = configuration.failure_reset_period_seconds;
    failure_actions.cActions = 3;
    failure_actions.lpsaActions = actions;
    if (ChangeServiceConfig2W(service,
                              SERVICE_CONFIG_FAILURE_ACTIONS,
                              &failure_actions) == FALSE) {
        set_error(GetLastError(), error);
        return false;
    }

    SERVICE_FAILURE_ACTIONS_FLAG failure_flag{};
    failure_flag.fFailureActionsOnNonCrashFailures = TRUE;
    if (ChangeServiceConfig2W(service,
                              SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                              &failure_flag) == FALSE) {
        set_error(GetLastError(), error);
        return false;
    }

    SERVICE_DESCRIPTIONW description{};
    description.lpDescription = const_cast<LPWSTR>(k_service_description);
    if (ChangeServiceConfig2W(service,
                              SERVICE_CONFIG_DESCRIPTION,
                              &description) == FALSE) {
        set_error(GetLastError(), error);
        return false;
    }

    SERVICE_DELAYED_AUTO_START_INFO delayed{};
    delayed.fDelayedAutostart = configuration.delayed_auto_start ? TRUE : FALSE;
    if (ChangeServiceConfig2W(service,
                              SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                              &delayed) == FALSE) {
        set_error(GetLastError(), error);
        return false;
    }
    return true;
}

ServiceOperationResult failure(DWORD error)
{
    ServiceOperationResult result;
    result.error = error == ERROR_SUCCESS ? ERROR_GEN_FAILURE : error;
    return result;
}

} // namespace

bool current_module_path(std::wstring *out, DWORD *error)
{
    if (out == nullptr) {
        set_error(ERROR_INVALID_PARAMETER, error);
        return false;
    }
    std::vector<wchar_t> buffer;
    try {
        buffer.assign(32768, L'\0');
    } catch (...) {
        set_error(ERROR_NOT_ENOUGH_MEMORY, error);
        return false;
    }
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        set_error(length == 0 ? GetLastError() : ERROR_FILENAME_EXCED_RANGE,
                  error);
        return false;
    }
    out->assign(buffer.data(), length);
    if (!is_regular_file_without_reparse(*out)) {
        set_error(GetLastError() == ERROR_SUCCESS
                      ? ERROR_INVALID_NAME
                      : GetLastError(),
                  error);
        out->clear();
        return false;
    }
    return true;
}

bool quote_service_image_path(const std::wstring &path,
                              std::wstring *out,
                              DWORD *error)
{
    if (out == nullptr || path.empty() || path.find(L'"') != std::wstring::npos) {
        set_error(ERROR_INVALID_NAME, error);
        return false;
    }
    *out = L"\"" + path + L"\"";
    return true;
}

bool build_service_install_configuration(
    const std::wstring &executable_path,
    ServiceInstallConfiguration *out,
    DWORD *error)
{
    if (out == nullptr || executable_path.empty()) {
        set_error(ERROR_INVALID_PARAMETER, error);
        return false;
    }
    /* 安装位置不能随启动时的当前目录变化，包括 C:foo 这种盘符相对路径。 */
    const bool absolute_drive = executable_path.size() >= 3 &&
        ((executable_path[0] >= L'A' && executable_path[0] <= L'Z') ||
         (executable_path[0] >= L'a' && executable_path[0] <= L'z')) &&
        executable_path[1] == L':' &&
        (executable_path[2] == L'\\' || executable_path[2] == L'/');
    const bool unc_or_device = executable_path.size() >= 2 &&
        executable_path[0] == L'\\' && executable_path[1] == L'\\';
    if (!absolute_drive && !unc_or_device) {
        set_error(ERROR_BAD_PATHNAME, error);
        return false;
    }
    if (executable_path.find(L'"') != std::wstring::npos ||
        !is_regular_file_without_reparse(executable_path)) {
        set_error(GetLastError() == ERROR_SUCCESS
                      ? ERROR_FILE_NOT_FOUND
                      : GetLastError(),
                  error);
        return false;
    }

    wchar_t full_path[32768] = {};
    const DWORD length = GetFullPathNameW(
        executable_path.c_str(),
        static_cast<DWORD>(std::size(full_path)),
        full_path,
        nullptr);
    if (length == 0 || length >= std::size(full_path)) {
        set_error(length == 0 ? GetLastError() : ERROR_FILENAME_EXCED_RANGE,
                  error);
        return false;
    }
    std::wstring full(full_path, length);
    const size_t slash = full.find_last_of(L"\\/");
    const std::wstring file_name = slash == std::wstring::npos
        ? full
        : full.substr(slash + 1);
    if (_wcsicmp(file_name.c_str(), k_service_binary_name) != 0) {
        set_error(ERROR_INVALID_NAME, error);
        return false;
    }

    ServiceInstallConfiguration configuration;
    configuration.service_name = FASTFS_SERVICE_NAME;
    configuration.display_name = k_service_display_name;
    configuration.account_name = k_service_account;
    if (!quote_service_image_path(full, &configuration.image_path, error)) {
        return false;
    }
    *out = std::move(configuration);
    return true;
}

bool validate_service_installation_root(const std::wstring &executable_path,
                                       DWORD *error)
{
    ServiceInstallConfiguration configuration;
    DWORD local_error = ERROR_SUCCESS;
    if (!build_service_install_configuration(executable_path,
                                             &configuration,
                                             &local_error)) {
        set_error(local_error, error);
        return false;
    }

    /*
     * The installer accepts only the complete, fixed package layout.  Reusing
     * the production verifier here keeps the installer and ServiceHost from
     * having two subtly different owner/DACL/reparse policies.  The verifier
     * pins the whole ancestor chain and the package files for the duration of
     * this read-only check, then releases them with TrustedWorkerBundle's RAII.
     */
    const std::wstring full = configuration.image_path.size() >= 2 &&
            configuration.image_path.front() == L'"' &&
            configuration.image_path.back() == L'"'
        ? configuration.image_path.substr(1,
                                         configuration.image_path.size() - 2)
        : configuration.image_path;
    const size_t slash = full.find_last_of(L'\\');
    if (slash == std::wstring::npos || slash + 1 >= full.size()) {
        set_error(ERROR_BAD_PATHNAME, error);
        return false;
    }
    const std::wstring worker_path =
        full.substr(0, slash + 1) + L"plyfs-worker.exe";

    TrustedWorkerBundle bundle;
    if (!verify_service_worker_bundle(full, worker_path, &bundle,
                                      &local_error) || !bundle.valid()) {
        set_error(local_error == ERROR_SUCCESS ? ERROR_ACCESS_DENIED
                                                : local_error,
                  error);
        return false;
    }
    set_error(ERROR_SUCCESS, error);
    return true;
}

ServiceOperationResult install_service(const std::wstring &executable_path)
{
    ServiceInstallConfiguration configuration;
    DWORD error = ERROR_SUCCESS;
    if (!build_service_install_configuration(executable_path,
                                             &configuration,
                                             &error)) {
        return failure(error);
    }
    if (!validate_service_installation_root(executable_path, &error)) {
        return failure(error);
    }

    SC_HANDLE manager = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
                                 &error);
    if (manager == nullptr) return failure(error);

    SC_HANDLE service = OpenServiceW(manager,
                                     FASTFS_SERVICE_NAME,
                                     k_service_access);
    bool created = false;
    if (service != nullptr) {
        std::wstring current_image;
        if (!query_config(service, &current_image, nullptr, &error)) {
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            return failure(error);
        }
        if (_wcsicmp(current_image.c_str(),
                     configuration.image_path.c_str()) != 0) {
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            return failure(ERROR_ALREADY_EXISTS);
        }
    } else {
        error = GetLastError();
        if (error != ERROR_SERVICE_DOES_NOT_EXIST) {
            CloseServiceHandle(manager);
            return failure(error);
        }
        service = CreateServiceW(
            manager,
            FASTFS_SERVICE_NAME,
            configuration.display_name.c_str(),
            k_service_access,
            configuration.service_type,
            configuration.start_type,
            configuration.error_control,
            configuration.image_path.c_str(),
            nullptr,
            nullptr,
            nullptr,
            k_service_account,
            nullptr);
        if (service == nullptr) {
            error = GetLastError();
            CloseServiceHandle(manager);
            return failure(error);
        }
        created = true;
    }

    if (!prepare_runtime_directories(&error) ||
        !configure_service(service, configuration, &error)) {
        if (created) DeleteService(service);
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    ServiceOperationResult result;
    result.success = true;
    result.changed = created;
    return result;
}

ServiceOperationResult start_service()
{
    DWORD error = ERROR_SUCCESS;
    SC_HANDLE manager = open_scm(SC_MANAGER_CONNECT, &error);
    if (manager == nullptr) return failure(error);
    SC_HANDLE service = open_fastfs_service(manager, &error);
    if (service == nullptr) {
        CloseServiceHandle(manager);
        return failure(error);
    }
    SERVICE_STATUS_PROCESS status{};
    if (!query_status(service, &status, &error)) {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    if (status.dwCurrentState == SERVICE_RUNNING) {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return ServiceOperationResult{true, false, ERROR_SUCCESS};
    }
    if (StartServiceW(service, 0, nullptr) == FALSE &&
        GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        error = GetLastError();
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    if (!wait_for_state(service, SERVICE_RUNNING, &error)) {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return ServiceOperationResult{true, true, ERROR_SUCCESS};
}

ServiceOperationResult stop_service()
{
    DWORD error = ERROR_SUCCESS;
    SC_HANDLE manager = open_scm(SC_MANAGER_CONNECT, &error);
    if (manager == nullptr) return failure(error);
    SC_HANDLE service = open_fastfs_service(manager, &error);
    if (service == nullptr) {
        CloseServiceHandle(manager);
        return failure(error);
    }
    SERVICE_STATUS_PROCESS status{};
    if (!query_status(service, &status, &error)) {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    if (status.dwCurrentState == SERVICE_STOPPED) {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return ServiceOperationResult{true, false, ERROR_SUCCESS};
    }
    SERVICE_STATUS ignored{};
    if (ControlService(service, SERVICE_CONTROL_STOP, &ignored) == FALSE &&
        GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
        error = GetLastError();
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    if (!wait_for_state(service, SERVICE_STOPPED, &error)) {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return ServiceOperationResult{true, true, ERROR_SUCCESS};
}

ServiceOperationResult uninstall_service()
{
    DWORD error = ERROR_SUCCESS;
    SC_HANDLE manager = open_scm(SC_MANAGER_CONNECT, &error);
    if (manager == nullptr) return failure(error);
    SC_HANDLE service = open_fastfs_service(manager, &error);
    if (service == nullptr) {
        CloseServiceHandle(manager);
        return failure(error);
    }

    SERVICE_STATUS_PROCESS status{};
    if (!query_status(service, &status, &error)) {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    if (status.dwCurrentState != SERVICE_STOPPED) {
        SERVICE_STATUS ignored{};
        if (ControlService(service, SERVICE_CONTROL_STOP, &ignored) == FALSE &&
            GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
            error = GetLastError();
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            return failure(error);
        }
        if (!wait_for_state(service, SERVICE_STOPPED, &error)) {
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            return failure(error);
        }
    }
    if (DeleteService(service) == FALSE) {
        error = GetLastError();
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return failure(error);
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return ServiceOperationResult{true, true, ERROR_SUCCESS};
}

bool query_service_status(ServiceStatusSnapshot *out, DWORD *error)
{
    if (out == nullptr) {
        set_error(ERROR_INVALID_PARAMETER, error);
        return false;
    }
    DWORD local_error = ERROR_SUCCESS;
    SC_HANDLE manager = open_scm(SC_MANAGER_CONNECT, &local_error);
    if (manager == nullptr) {
        set_error(local_error, error);
        return false;
    }
    /* 状态查询只申请读权限，遵循 SCM DACL 对普通用户的既有授权。 */
    SC_HANDLE service = open_fastfs_service(
        manager, &local_error, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (service == nullptr) {
        CloseServiceHandle(manager);
        set_error(local_error, error);
        return false;
    }
    SERVICE_STATUS_PROCESS status{};
    const bool result = query_status(service, &status, &local_error) &&
        query_config(service,
                     &out->image_path,
                     &out->start_type,
                     &local_error);
    if (result) {
        out->current_state = status.dwCurrentState;
        out->win32_exit_code = status.dwWin32ExitCode;
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    set_error(result ? ERROR_SUCCESS : local_error, error);
    return result;
}

} // namespace fastfs::service
