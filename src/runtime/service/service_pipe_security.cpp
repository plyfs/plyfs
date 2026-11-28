#include "service_pipe_security.h"

#include "service_protocol.h"

#include <aclapi.h>

#include <array>
#include <cstddef>
#include <cwchar>
#include <vector>

namespace fastfs::service {
namespace {

struct NativeUnicodeString final {
    USHORT length;
    USHORT maximum_length;
    PWSTR buffer;
};

bool create_well_known_sid(WELL_KNOWN_SID_TYPE type,
                           std::vector<uint8_t> *out,
                           DWORD *error)
{
    if (out == nullptr) return false;
    DWORD length = 0;
    CreateWellKnownSid(type, nullptr, nullptr, &length);
    if (length == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        if (error != nullptr) *error = GetLastError();
        return false;
    }
    try {
        out->assign(length, 0);
    } catch (...) {
        if (error != nullptr) *error = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    if (CreateWellKnownSid(type,
                           nullptr,
                           out->data(),
                           &length) == FALSE ||
        !IsValidSid(out->data())) {
        if (error != nullptr) *error = GetLastError();
        return false;
    }
    out->resize(length);
    return true;
}

bool derive_service_sid(std::vector<uint8_t> *out, DWORD *error)
{
    if (out == nullptr) return false;
    HMODULE module = GetModuleHandleW(L"advapi32.dll");
    if (module == nullptr) module = LoadLibraryW(L"advapi32.dll");
    if (module == nullptr) {
        if (error != nullptr) *error = GetLastError();
        return false;
    }

    using DeriveServiceSidFromNameWProc = DWORD(WINAPI *)(LPCWSTR,
                                                           PSID,
                                                           DWORD *);
    auto *derive = reinterpret_cast<DeriveServiceSidFromNameWProc>(
        GetProcAddress(module, "DeriveServiceSidFromNameW"));
    if (derive == nullptr) {
        /* 某些受限/兼容 Windows 环境不导出 advapi32 wrapper；使用同一
         * Windows Service SID 机制的 native API，而不是回退为无 Service SID。 */
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll == nullptr) ntdll = LoadLibraryW(L"ntdll.dll");
        using RtlCreateServiceSidProc = LONG(NTAPI *)(
            NativeUnicodeString *, PSID, ULONG *);
        auto *create = ntdll == nullptr ? nullptr :
            reinterpret_cast<RtlCreateServiceSidProc>(
                GetProcAddress(ntdll, "RtlCreateServiceSid"));
        if (create == nullptr) {
            if (error != nullptr) *error = ERROR_CALL_NOT_IMPLEMENTED;
            return false;
        }
        std::array<uint8_t, SECURITY_MAX_SID_SIZE> buffer{};
        NativeUnicodeString service_name{};
        service_name.buffer = const_cast<PWSTR>(FASTFS_SERVICE_NAME);
        service_name.length = static_cast<USHORT>(
            std::wcslen(FASTFS_SERVICE_NAME) * sizeof(wchar_t));
        service_name.maximum_length = service_name.length;
        ULONG buffer_length = static_cast<ULONG>(buffer.size());
        const LONG status = create(&service_name,
                                   buffer.data(),
                                   &buffer_length);
        if (status < 0 || !IsValidSid(buffer.data())) {
            if (error != nullptr) *error = status < 0
                ? static_cast<DWORD>(status) : ERROR_INVALID_SID;
            return false;
        }
        const DWORD length = GetLengthSid(buffer.data());
        try {
            out->assign(buffer.begin(), buffer.begin() + length);
        } catch (...) {
            if (error != nullptr) *error = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
        return true;
    }

    DWORD length = 0;
    DWORD result = derive(FASTFS_SERVICE_NAME, nullptr, &length);
    if (result != ERROR_INSUFFICIENT_BUFFER || length == 0) {
        if (error != nullptr) *error = result;
        return false;
    }
    try {
        out->assign(length, 0);
    } catch (...) {
        if (error != nullptr) *error = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    result = derive(FASTFS_SERVICE_NAME, out->data(), &length);
    if (result != ERROR_SUCCESS || !IsValidSid(out->data())) {
        if (error != nullptr) *error = result == ERROR_SUCCESS
            ? ERROR_INVALID_SID : result;
        return false;
    }
    out->resize(length);
    return true;
}

struct AceSpec final {
    PSID sid = nullptr;
    DWORD permissions = 0;
    TRUSTEE_TYPE trustee_type = TRUSTEE_IS_UNKNOWN;
};

bool add_ace_specs(const std::array<AceSpec, 4> &specs,
                   PACL *out_acl,
                   DWORD *error)
{
    if (out_acl == nullptr) return false;
    *out_acl = nullptr;
    std::array<EXPLICIT_ACCESSW, 4> entries{};
    for (size_t index = 0; index < specs.size(); ++index) {
        if (specs[index].sid == nullptr || !IsValidSid(specs[index].sid)) {
            if (error != nullptr) *error = ERROR_INVALID_SID;
            return false;
        }
        entries[index].grfAccessPermissions = specs[index].permissions;
        entries[index].grfAccessMode = GRANT_ACCESS;
        entries[index].grfInheritance = NO_INHERITANCE;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = specs[index].trustee_type;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(specs[index].sid);
    }
    const DWORD result = SetEntriesInAclW(
        static_cast<ULONG>(entries.size()), entries.data(), nullptr, out_acl);
    if (result != ERROR_SUCCESS || *out_acl == nullptr) {
        if (error != nullptr) *error = result;
        return false;
    }
    return true;
}

} // namespace

bool derive_fastfs_service_sid(std::vector<uint8_t> *out, DWORD *error)
{
    return derive_service_sid(out, error);
}

bool capture_fastfs_service_owner_sid(std::vector<uint8_t> *out, DWORD *error)
{
    return capture_fastfs_service_process_owner_sid(GetCurrentProcess(), out, error);
}

bool capture_fastfs_service_process_owner_sid(HANDLE process,
    std::vector<uint8_t> *out, DWORD *error)
{
    if (out == nullptr) {
        if (error != nullptr) *error = ERROR_INVALID_PARAMETER;
        return false;
    }
    out->clear();

    HANDLE thread_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token)) {
        CloseHandle(thread_token);
        if (error != nullptr) *error = ERROR_ACCESS_DENIED;
        return false;
    }
    const DWORD thread_error = GetLastError();
    if (thread_error != ERROR_NO_TOKEN) {
        if (error != nullptr) *error = thread_error;
        return false;
    }

    HANDLE process_token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &process_token)) {
        if (error != nullptr) *error = GetLastError();
        return false;
    }

    DWORD user_bytes = 0;
    GetTokenInformation(process_token, TokenUser, nullptr, 0, &user_bytes);
    DWORD result_error = GetLastError();
    std::vector<uint8_t> user_buffer;
    bool ok = result_error == ERROR_INSUFFICIENT_BUFFER &&
        user_bytes >= sizeof(TOKEN_USER) && user_bytes <= 65536;
    if (ok) {
        try { user_buffer.resize(user_bytes); }
        catch (...) { ok = false; result_error = ERROR_NOT_ENOUGH_MEMORY; }
    }
    if (ok && !GetTokenInformation(process_token, TokenUser,
                                   user_buffer.data(), user_bytes,
                                   &user_bytes)) {
        ok = false;
        result_error = GetLastError();
    }
    if (ok) {
        const auto *user = reinterpret_cast<const TOKEN_USER *>(
            user_buffer.data());
        if (user->User.Sid == nullptr || !IsValidSid(user->User.Sid) ||
            !IsWellKnownSid(user->User.Sid, WinLocalServiceSid)) {
            ok = false;
            result_error = ERROR_ACCESS_DENIED;
        }
    }

    DWORD group_bytes = 0;
    if (ok) {
        GetTokenInformation(process_token, TokenGroups, nullptr, 0,
                            &group_bytes);
        result_error = GetLastError();
        ok = result_error == ERROR_INSUFFICIENT_BUFFER &&
            group_bytes >= offsetof(TOKEN_GROUPS, Groups) &&
            group_bytes <= 65536;
    }
    std::vector<uint8_t> groups_buffer;
    if (ok) {
        try { groups_buffer.resize(group_bytes); }
        catch (...) { ok = false; result_error = ERROR_NOT_ENOUGH_MEMORY; }
    }
    if (ok && !GetTokenInformation(process_token, TokenGroups,
                                   groups_buffer.data(), group_bytes,
                                   &group_bytes)) {
        ok = false;
        result_error = GetLastError();
    }
    CloseHandle(process_token);
    if (!ok) {
        if (error != nullptr) *error = result_error == ERROR_SUCCESS
            ? ERROR_INVALID_DATA : result_error;
        return false;
    }

    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(
        groups_buffer.data());
    const size_t header_bytes = offsetof(TOKEN_GROUPS, Groups);
    if (group_bytes < header_bytes ||
        groups->GroupCount > (group_bytes - header_bytes) /
            sizeof(SID_AND_ATTRIBUTES)) {
        if (error != nullptr) *error = ERROR_INVALID_DATA;
        return false;
    }

    std::vector<uint8_t> expected_sid;
    if (!derive_fastfs_service_sid(&expected_sid, &result_error)) {
        if (error != nullptr) *error = result_error;
        return false;
    }
    bool found = false;
    for (DWORD index = 0; index < groups->GroupCount; ++index) {
        const SID_AND_ATTRIBUTES &group = groups->Groups[index];
        if (group.Sid == nullptr || !IsValidSid(group.Sid) ||
            !EqualSid(expected_sid.data(), group.Sid)) continue;
        if (found ||
            (group.Attributes & (SE_GROUP_ENABLED | SE_GROUP_OWNER)) !=
                (SE_GROUP_ENABLED | SE_GROUP_OWNER)) {
            if (error != nullptr) *error = ERROR_ACCESS_DENIED;
            return false;
        }
        found = true;
    }
    if (!found) {
        if (error != nullptr) *error = ERROR_ACCESS_DENIED;
        return false;
    }
    *out = std::move(expected_sid);
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

ServicePipeSecurityDescriptor::~ServicePipeSecurityDescriptor()
{
    clear();
}

void ServicePipeSecurityDescriptor::clear() noexcept
{
    if (dacl_ != nullptr) {
        LocalFree(dacl_);
        dacl_ = nullptr;
    }
    if (descriptor_ != nullptr) {
        LocalFree(descriptor_);
        descriptor_ = nullptr;
    }
    attributes_ = SECURITY_ATTRIBUTES{};
    service_sid_.clear();
}

bool ServicePipeSecurityDescriptor::build()
{
    clear();
    last_error_ = ERROR_SUCCESS;

    std::vector<uint8_t> local_system_sid;
    std::vector<uint8_t> local_service_sid;
    std::vector<uint8_t> authenticated_users_sid;
    if (!create_well_known_sid(WinLocalSystemSid,
                               &local_system_sid,
                               &last_error_) ||
        !create_well_known_sid(WinLocalServiceSid,
                               &local_service_sid,
                               &last_error_) ||
        !create_well_known_sid(WinAuthenticatedUserSid,
                               &authenticated_users_sid,
                               &last_error_) ||
        !derive_service_sid(&service_sid_, &last_error_)) {
        clear();
        return false;
    }

    descriptor_ = static_cast<PSECURITY_DESCRIPTOR>(
        LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH));
    if (descriptor_ == nullptr) {
        last_error_ = ERROR_NOT_ENOUGH_MEMORY;
        clear();
        return false;
    }
    if (InitializeSecurityDescriptor(
            descriptor_, SECURITY_DESCRIPTOR_REVISION) == FALSE) {
        last_error_ = GetLastError();
        clear();
        return false;
    }

    const std::array<AceSpec, 4> specs = {{
        {local_system_sid.data(), GENERIC_ALL, TRUSTEE_IS_USER},
        {local_service_sid.data(), GENERIC_ALL, TRUSTEE_IS_USER},
        {service_sid_.data(), GENERIC_ALL, TRUSTEE_IS_USER},
        {authenticated_users_sid.data(),
         GENERIC_READ | GENERIC_WRITE,
         TRUSTEE_IS_WELL_KNOWN_GROUP}
    }};
    if (!add_ace_specs(specs, &dacl_, &last_error_) ||
        SetSecurityDescriptorDacl(descriptor_, TRUE, dacl_, FALSE) == FALSE ||
        SetSecurityDescriptorControl(descriptor_,
                                      SE_DACL_PROTECTED,
                                      SE_DACL_PROTECTED) == FALSE ||
        !IsValidSecurityDescriptor(descriptor_)) {
        last_error_ = GetLastError();
        if (last_error_ == ERROR_SUCCESS) last_error_ = ERROR_INVALID_SECURITY_DESCR;
        clear();
        return false;
    }

    attributes_.nLength = sizeof(attributes_);
    attributes_.lpSecurityDescriptor = descriptor_;
    attributes_.bInheritHandle = FALSE;
    return true;
}

} // namespace fastfs::service
