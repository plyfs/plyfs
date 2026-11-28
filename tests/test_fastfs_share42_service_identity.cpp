#include "runtime/service/service_worker_bundle_trust.h"

#include <windows.h>
#include <shlobj.h>
#include <sddl.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {
std::wstring g_service_name;
std::wstring g_bundle_root;
std::wstring g_result_path;
SERVICE_STATUS_HANDLE g_status_handle = nullptr;
SERVICE_STATUS g_status{};

std::wstring sid_to_string(PSID sid)
{
    if (sid == nullptr || IsValidSid(sid) == FALSE) return {};
    LPWSTR value = nullptr;
    if (ConvertSidToStringSidW(sid, &value) == FALSE) return {};
    std::wstring result(value);
    LocalFree(value);
    return result;
}

bool token_identity(bool *is_local_service, bool *service_sid_enabled,
                    std::wstring *user_sid_text,
                    std::wstring *service_sid_text)
{
    if (is_local_service == nullptr || service_sid_enabled == nullptr ||
        user_sid_text == nullptr || service_sid_text == nullptr) return false;
    *is_local_service = false;
    *service_sid_enabled = false;
    user_sid_text->clear();
    service_sid_text->clear();

    HANDLE raw_token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token) == FALSE)
        return false;

    DWORD required = 0;
    GetTokenInformation(raw_token, TokenUser, nullptr, 0, &required);
    if (required == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        CloseHandle(raw_token);
        return false;
    }
    std::vector<uint8_t> user_storage(required);
    if (GetTokenInformation(raw_token, TokenUser, user_storage.data(), required,
                            &required) == FALSE) {
        CloseHandle(raw_token);
        return false;
    }
    const auto *user = reinterpret_cast<const TOKEN_USER *>(user_storage.data());
    *user_sid_text = sid_to_string(user->User.Sid);

    std::array<uint8_t, SECURITY_MAX_SID_SIZE> local_service_storage{};
    DWORD local_service_size =
        static_cast<DWORD>(local_service_storage.size());
    if (CreateWellKnownSid(WinLocalServiceSid, nullptr,
                           local_service_storage.data(),
                           &local_service_size) == FALSE) {
        CloseHandle(raw_token);
        return false;
    }
    *is_local_service = EqualSid(user->User.Sid,
                                 local_service_storage.data()) != FALSE;

    required = 0;
    GetTokenInformation(raw_token, TokenGroups, nullptr, 0, &required);
    if (required == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        CloseHandle(raw_token);
        return false;
    }
    std::vector<uint8_t> group_storage(required);
    if (GetTokenInformation(raw_token, TokenGroups, group_storage.data(), required,
                            &required) == FALSE) {
        CloseHandle(raw_token);
        return false;
    }
    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(
        group_storage.data());
    DWORD enabled_service_sid_count = 0;
    for (DWORD index = 0; index < groups->GroupCount; ++index) {
        const auto &group = groups->Groups[index];
        if ((group.Attributes & SE_GROUP_ENABLED) == 0) continue;
        const std::wstring group_sid = sid_to_string(group.Sid);
        if (group_sid.rfind(L"S-1-5-80-", 0) != 0) continue;
        size_t hyphens = 0;
        for (const wchar_t ch : group_sid)
            if (ch == L'-') ++hyphens;
        /* NT SERVICE\All Services is S-1-5-80-0; a concrete Service SID
         * has five service-name hash subauthorities. */
        if (hyphens != 8) continue;
        ++enabled_service_sid_count;
        *service_sid_text = group_sid;
    }
    *service_sid_enabled = enabled_service_sid_count == 1;

    CloseHandle(raw_token);
    return !user_sid_text->empty();
}

bool write_result_file(const std::wstring &contents)
{
    HANDLE file = CreateFileW(g_result_path.c_str(), GENERIC_WRITE,
                              FILE_SHARE_READ, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const DWORD bytes = static_cast<DWORD>(contents.size() * sizeof(wchar_t));
    const BOOL ok = WriteFile(file, contents.data(), bytes, &written, nullptr);
    const bool complete = ok != FALSE && written == bytes;
    CloseHandle(file);
    return complete;
}

void set_status(DWORD state, DWORD win32_exit_code)
{
    if (g_status_handle == nullptr) return;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwControlsAccepted = state == SERVICE_RUNNING
        ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    g_status.dwWin32ExitCode = win32_exit_code;
    g_status.dwServiceSpecificExitCode = 0;
    g_status.dwCheckPoint = 0;
    g_status.dwWaitHint = state == SERVICE_START_PENDING ? 5000 : 0;
    SetServiceStatus(g_status_handle, &g_status);
}

DWORD WINAPI control_handler(DWORD control, DWORD, LPVOID, LPVOID)
{
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        set_status(SERVICE_STOP_PENDING, NO_ERROR);
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI service_main(DWORD, LPWSTR *)
{
    g_status_handle = RegisterServiceCtrlHandlerExW(
        g_service_name.c_str(), control_handler, nullptr);
    if (g_status_handle == nullptr) return;
    set_status(SERVICE_START_PENDING, NO_ERROR);
    set_status(SERVICE_RUNNING, NO_ERROR);

    bool local_service = false;
    bool service_sid_enabled = false;
    std::wstring user_sid;
    std::wstring service_sid;
    DWORD session_id = MAXDWORD;
    const bool identity_read = token_identity(
        &local_service, &service_sid_enabled, &user_sid, &service_sid);
    const bool session_read = ProcessIdToSessionId(GetCurrentProcessId(),
                                                    &session_id) != FALSE;

    fastfs::service::TrustedWorkerBundle bundle;
    DWORD verifier_error = ERROR_SUCCESS;
    const bool bundle_verified =
        fastfs::service::verify_service_worker_bundle(
            g_bundle_root + L"\\plyfs-service.exe",
            g_bundle_root + L"\\plyfs-worker.exe", &bundle,
            &verifier_error);

    const bool passed = identity_read && local_service &&
        service_sid_enabled && session_read && session_id == 0 &&
        bundle_verified && bundle.valid();
    std::wstring result;
    result += passed ? L"STATUS=PASS\n" : L"STATUS=FAIL\n";
    result += L"TOKEN_USER_SID=" + user_sid + L"\n";
    result += L"LOCAL_SERVICE=" + std::wstring(local_service ? L"1\n" : L"0\n");
    result += L"SERVICE_SID=" + service_sid + L"\n";
    result += L"SERVICE_SID_ENABLED=" +
        std::wstring(service_sid_enabled ? L"1\n" : L"0\n");
    result += L"SESSION_ID=" +
        std::to_wstring(session_read ? session_id : MAXDWORD) + L"\n";
    result += L"BUNDLE_VERIFIER=" +
        std::wstring(bundle_verified ? L"PASS\n" : L"FAIL\n");
    result += L"BUNDLE_ERROR=" + std::to_wstring(verifier_error) + L"\n";
    result += L"RETAINED_HANDLES=" +
        std::to_wstring(bundle.retained_handle_count()) + L"\n";
    const bool result_written = write_result_file(result);
    set_status(SERVICE_STOPPED,
               passed && result_written ? NO_ERROR : ERROR_ACCESS_DENIED);
}

bool initialize_paths_from_image()
{
    std::vector<wchar_t> image_storage(32768, L'\0');
    const DWORD image_length = GetModuleFileNameW(
        nullptr, image_storage.data(), static_cast<DWORD>(image_storage.size()));
    if (image_length == 0 || image_length >= image_storage.size()) return false;
    std::wstring image_path(image_storage.data(), image_length);
    const size_t separator = image_path.find_last_of(L"\\/");
    if (separator == std::wstring::npos) return false;
    g_bundle_root = image_path.substr(0, separator);
    std::wstring image_name = image_path.substr(separator + 1);
    const size_t dot = image_name.find_last_of(L'.');
    if (dot != std::wstring::npos) image_name.resize(dot);
    if (image_name.rfind(L"FastFSShare42Probe", 0) != 0 || image_name.empty())
        return false;
    for (const wchar_t ch : image_name) {
        if ((ch < L'A' || ch > L'Z') && (ch < L'a' || ch > L'z') &&
            (ch < L'0' || ch > L'9')) return false;
    }
    g_service_name = image_name;

    PWSTR program_data = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT,
                                    nullptr, &program_data))) return false;
    g_result_path = std::wstring(program_data) +
        L"\\FastFS\\fa10-share42-probe-" + g_service_name +
        L"\\service-identity.txt";
    CoTaskMemFree(program_data);
    return true;
}
} // namespace

int wmain()
{
    if (!initialize_paths_from_image()) {
        std::fwprintf(stderr, L"Service identity probe path initialization failed.\n");
        return 2;
    }

    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(g_service_name.c_str()), service_main},
        {nullptr, nullptr}
    };
    if (StartServiceCtrlDispatcherW(table) == FALSE) {
        const DWORD error = GetLastError();
        std::fwprintf(stderr, L"StartServiceCtrlDispatcherW failed: %lu\n",
                      static_cast<unsigned long>(error));
        return static_cast<int>(error);
    }
    return 0;
}
