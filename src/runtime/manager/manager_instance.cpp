#include "manager_instance.h"

#include <bcrypt.h>
#include <sddl.h>

#include <cwchar>

namespace fastfs::manager {
namespace {

bool query_token_information(HANDLE token,
                             TOKEN_INFORMATION_CLASS information_class,
                             std::vector<uint8_t> *out)
{
    if (token == nullptr || token == INVALID_HANDLE_VALUE || out == nullptr) {
        return false;
    }
    DWORD required = 0;
    GetTokenInformation(token, information_class, nullptr, 0, &required);
    if (required == 0) return false;
    try {
        out->assign(required, 0);
    } catch (...) {
        return false;
    }
    return GetTokenInformation(token,
                               information_class,
                               out->data(),
                               required,
                               &required) != FALSE;
}

bool fill_user_session_from_token(HANDLE token, UserSessionIdentity *out)
{
    if (token == nullptr || token == INVALID_HANDLE_VALUE || out == nullptr) {
        return false;
    }
    std::vector<uint8_t> user_buffer;
    if (!query_token_information(token, TokenUser, &user_buffer)) return false;
    const auto *user = reinterpret_cast<const TOKEN_USER *>(user_buffer.data());
    if (!IsValidSid(user->User.Sid)) return false;
    const DWORD sid_length = GetLengthSid(user->User.Sid);
    if (sid_length == 0) return false;
    try {
        out->user_sid.assign(
            reinterpret_cast<const uint8_t *>(user->User.Sid),
            reinterpret_cast<const uint8_t *>(user->User.Sid) + sid_length);
    } catch (...) {
        return false;
    }

    DWORD session_id = 0;
    DWORD returned = 0;
    if (GetTokenInformation(token,
                            TokenSessionId,
                            &session_id,
                            sizeof(session_id),
                            &returned) == FALSE ||
        returned != sizeof(session_id)) {
        return false;
    }
    out->session_id = session_id;

    LPWSTR sid_text = nullptr;
    if (ConvertSidToStringSidW(user->User.Sid, &sid_text) == FALSE ||
        sid_text == nullptr) {
        return false;
    }
    out->user_sid_text.assign(sid_text);
    LocalFree(sid_text);
    return out->is_valid();
}

bool capture_process_user_session(DWORD process_id,
                                  UserSessionIdentity *out)
{
    if (process_id == 0 || out == nullptr) return false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                 FALSE,
                                 process_id);
    if (process == nullptr) return false;
    HANDLE token = nullptr;
    const bool opened = OpenProcessToken(process, TOKEN_QUERY, &token) != FALSE;
    const bool result = opened && fill_user_session_from_token(token, out);
    if (token != nullptr) CloseHandle(token);
    CloseHandle(process);
    return result;
}

bool random_manager_id(fastfs_manager_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    return BCryptGenRandom(nullptr,
                           out->bytes,
                           static_cast<ULONG>(sizeof(out->bytes)),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(out);
}

bool valid_instance_namespace_suffix(const std::wstring &suffix)
{
    if (suffix.empty()) return true;
    if (suffix.size() > 64) return false;
    for (wchar_t character : suffix) {
        if (!((character >= L'a' && character <= L'z') ||
              (character >= L'A' && character <= L'Z') ||
              (character >= L'0' && character <= L'9') ||
              character == L'-' || character == L'_' || character == L'.')) {
            return false;
        }
    }
    return true;
}

bool same_user_session(const UserSessionIdentity &left,
                       const UserSessionIdentity &right)
{
    return left.is_valid() && right.is_valid() &&
           left.session_id == right.session_id &&
           EqualSid(const_cast<uint8_t *>(left.user_sid.data()),
                    const_cast<uint8_t *>(right.user_sid.data())) != FALSE;
}

} // namespace

bool manager_instance_namespace_suffix_is_valid(const std::wstring &suffix)
{
    return valid_instance_namespace_suffix(suffix);
}

bool UserSessionIdentity::is_valid() const noexcept
{
    return !user_sid.empty() &&
           IsValidSid(const_cast<uint8_t *>(user_sid.data())) != FALSE &&
           !user_sid_text.empty() && session_id != static_cast<DWORD>(-1);
}

bool capture_current_user_session(UserSessionIdentity *out)
{
    if (out == nullptr) return false;
    *out = UserSessionIdentity{};
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
        return false;
    }
    const bool result = fill_user_session_from_token(token, out);
    CloseHandle(token);
    return result;
}

std::wstring manager_pipe_name_for(
    const UserSessionIdentity &identity,
    const std::wstring &instance_namespace_suffix)
{
    if (!identity.is_valid() ||
        !valid_instance_namespace_suffix(instance_namespace_suffix)) return {};
    std::wstring result = std::wstring(FASTFS_MANAGER_PIPE_PREFIX) +
        identity.user_sid_text + L"-" +
        std::to_wstring(static_cast<unsigned long long>(identity.session_id));
    if (!instance_namespace_suffix.empty()) {
        result += L"-" + instance_namespace_suffix;
    }
    return result;
}

std::wstring manager_mutex_name_for(
    const UserSessionIdentity &identity,
    const std::wstring &instance_namespace_suffix)
{
    if (!identity.is_valid() ||
        !valid_instance_namespace_suffix(instance_namespace_suffix)) return {};
    std::wstring result = L"Local\\PlyFS.Manager.v1." +
        identity.user_sid_text + L"." +
        std::to_wstring(static_cast<unsigned long long>(identity.session_id));
    if (!instance_namespace_suffix.empty()) {
        result += L"." + instance_namespace_suffix;
    }
    return result;
}

bool build_user_security_attributes(const UserSessionIdentity &identity,
                                    SECURITY_ATTRIBUTES *attributes,
                                    PSECURITY_DESCRIPTOR *descriptor,
                                    DWORD *last_error)
{
    if (attributes == nullptr || descriptor == nullptr ||
        !identity.is_valid()) {
        if (last_error != nullptr) *last_error = ERROR_INVALID_PARAMETER;
        return false;
    }
    *descriptor = nullptr;
    *attributes = SECURITY_ATTRIBUTES{};
    const std::wstring sddl = L"D:P(A;;GA;;;" + identity.user_sid_text + L")";
    PSECURITY_DESCRIPTOR native = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(),
            SDDL_REVISION_1,
            &native,
            nullptr) == FALSE ||
        native == nullptr) {
        if (last_error != nullptr) *last_error = GetLastError();
        return false;
    }
    attributes->nLength = sizeof(*attributes);
    attributes->lpSecurityDescriptor = native;
    attributes->bInheritHandle = FALSE;
    *descriptor = native;
    return true;
}

ManagerInstance::~ManagerInstance()
{
    release();
}

fastfs_status_t ManagerInstance::acquire(
    std::string *error,
    const std::wstring &instance_namespace_suffix)
{
    release();
    last_error_ = ERROR_SUCCESS;
    if (!valid_instance_namespace_suffix(instance_namespace_suffix)) {
        last_error_ = ERROR_INVALID_NAME;
        if (error != nullptr) *error = "Manager namespace suffix 无效";
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    if (!capture_current_user_session(&identity_)) {
        last_error_ = GetLastError();
        if (error != nullptr) *error = "无法捕获当前用户 SID/session";
        return FASTFS_STATUS_ACCESS_DENIED;
    }
    const std::wstring name = manager_mutex_name_for(
        identity_, instance_namespace_suffix);
    SECURITY_ATTRIBUTES attributes{};
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!build_user_security_attributes(identity_, &attributes, &descriptor,
                                        &last_error_)) {
        if (error != nullptr) *error = "无法构造 Manager 用户 ACL";
        return FASTFS_STATUS_ACCESS_DENIED;
    }
    SetLastError(ERROR_SUCCESS);
    HANDLE mutex = CreateMutexW(&attributes, TRUE, name.c_str());
    const DWORD create_error = GetLastError();
    LocalFree(descriptor);
    if (mutex == nullptr) {
        last_error_ = create_error;
        if (error != nullptr) *error = "无法创建 Manager 单实例锁";
        return FASTFS_STATUS_IO;
    }
    if (create_error == ERROR_ALREADY_EXISTS) {
        CloseHandle(mutex);
        last_error_ = create_error;
        if (error != nullptr) *error = "当前用户 session 已有 Manager";
        return FASTFS_STATUS_ALREADY_EXISTS;
    }
    if (!random_manager_id(&manager_id_)) {
        last_error_ = GetLastError();
        CloseHandle(mutex);
        if (error != nullptr) *error = "无法生成 Manager ID";
        return FASTFS_STATUS_INTERNAL;
    }
    mutex_ = mutex;
    return FASTFS_STATUS_OK;
}

void ManagerInstance::release() noexcept
{
    if (mutex_ != nullptr) {
        CloseHandle(mutex_);
        mutex_ = nullptr;
    }
    identity_ = UserSessionIdentity{};
    fastfs_runtime_id_init(&manager_id_);
}

bool ManagerInstance::pipe_peer_matches(HANDLE pipe) const
{
    if (!acquired() || pipe == nullptr || pipe == INVALID_HANDLE_VALUE) {
        return false;
    }
    ULONG process_id = 0;
    if (GetNamedPipeClientProcessId(pipe, &process_id) == FALSE ||
        process_id == 0) {
        return false;
    }
    UserSessionIdentity actual;
    return capture_process_user_session(static_cast<DWORD>(process_id),
                                        &actual) &&
           same_user_session(identity_, actual);
}

} // namespace fastfs::manager
