#include "readonly_mount_root.h"
#include "volume_mount_reparse.h"
#include "mount_policy.h"
#include "../contracts/mount_directory_identity.h"
#include "../service/service_protocol.h"

#include <aclapi.h>
#include <winioctl.h>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace fastfs::security {
namespace {
constexpr DWORD kDataWrite = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
    FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE;
constexpr DWORD kProjfsTag = 0x9000001cu;
bool reject(std::string *error, const char *message)
{
    if (error) *error = message;
    return false;
}

// 仅失败路径转换文本；原生错误必须在清理 HANDLE 前捕获。
bool reject_open(std::string *error, const char *stage,
                 const std::wstring &path, DWORD code)
{
    if (error) {
        const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            path.data(), static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr);
        std::string text(size > 0 ? size : 0, '\0');
        if (size <= 0 || !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                path.data(), static_cast<int>(path.size()), text.data(), size, nullptr, nullptr))
            text = "<invalid UTF-16 path>";
        *error = std::string("open/pin readonly carrier path failed; stage=") + stage +
            "; win32=" + std::to_string(code) + "; path=" + text;
    }
    return false;
}

DWORD specific_mask(DWORD mask)
{
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                            FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    MapGenericMask(&mask, &mapping);
    return mask;
}

bool fixed_provider_sid(std::vector<unsigned char> *sid)
{
    if (!sid) return false;
    sid->clear();
    unsigned char buf[SECURITY_MAX_SID_SIZE]{};
    HMODULE advapi = GetModuleHandleW(L"advapi32.dll");
    if (!advapi) advapi = LoadLibraryW(L"advapi32.dll");
    using DeriveFn = DWORD(WINAPI *)(LPCWSTR, PSID, DWORD *);
    auto *derive = advapi ? reinterpret_cast<DeriveFn>(
        GetProcAddress(advapi, "DeriveServiceSidFromNameW")) : nullptr;
    if (derive) {
        DWORD sz = sizeof(buf);
        if (derive(FASTFS_SERVICE_NAME, buf, &sz) == ERROR_SUCCESS && IsValidSid(buf)) {
            const DWORD len = GetLengthSid(buf);
            sid->assign(buf, buf + len);
            return true;
        }
    }
    struct UnicodeStr { USHORT len; USHORT max_len; PWSTR buf; };
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) ntdll = LoadLibraryW(L"ntdll.dll");
    using RtlFn = LONG(NTAPI *)(UnicodeStr *, PSID, ULONG *);
    auto *rtl = ntdll ? reinterpret_cast<RtlFn>(
        GetProcAddress(ntdll, "RtlCreateServiceSid")) : nullptr;
    if (rtl) {
        UnicodeStr u{};
        u.buf = const_cast<PWSTR>(FASTFS_SERVICE_NAME);
        u.len = static_cast<USHORT>(std::wcslen(FASTFS_SERVICE_NAME) * sizeof(wchar_t));
        u.max_len = u.len;
        ULONG sz = sizeof(buf);
        if (rtl(&u, buf, &sz) >= 0 && IsValidSid(buf)) {
            const DWORD len = GetLengthSid(buf);
            sid->assign(buf, buf + len);
            return true;
        }
    }
    DWORD bytes = 0, domain_size = 0;
    SID_NAME_USE use{};
    const std::wstring acct = std::wstring(L"NT SERVICE\\") + FASTFS_SERVICE_NAME;
    LookupAccountNameW(nullptr, acct.c_str(), nullptr, &bytes,
                       nullptr, &domain_size, &use);
    if (bytes == 0 || bytes > SECURITY_MAX_SID_SIZE) return false;
    sid->resize(bytes);
    std::vector<wchar_t> domain(domain_size);
    return LookupAccountNameW(nullptr, acct.c_str(), sid->data(),
        &bytes, domain.data(), &domain_size, &use) && IsValidSid(sid->data());
}

bool service_sid_shape(PSID sid)
{
    if (sid == nullptr || !IsValidSid(sid)) return false;
    const SID_IDENTIFIER_AUTHORITY *authority = GetSidIdentifierAuthority(sid);
    const UCHAR *count = GetSidSubAuthorityCount(sid);
    const SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    return authority != nullptr && count != nullptr && *count == 6 &&
        std::memcmp(authority, &nt_authority, sizeof(nt_authority)) == 0 &&
        GetSidSubAuthority(sid, 0) != nullptr &&
        *GetSidSubAuthority(sid, 0) == 80; // SECURITY_SERVICE_ID_BASE_RID
}

bool current_service_provider_sid(std::vector<unsigned char> *sid)
{
    if (sid == nullptr) return false;
    sid->clear();

    // Service-owned Worker 不应带 impersonation token；否则不能把被冒充
    // 的 caller 身份当作载体 ACL 的 provider 证明。
    HANDLE thread_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token)) {
        CloseHandle(thread_token);
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN) return false;

    HANDLE process_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &process_token))
        return false;

    bool ok = true;
    DWORD user_bytes = 0;
    GetTokenInformation(process_token, TokenUser, nullptr, 0, &user_bytes);
    ok = GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
        user_bytes >= sizeof(TOKEN_USER) && user_bytes <= 65536;
    std::vector<unsigned char> user_buffer;
    if (ok) {
        try { user_buffer.resize(user_bytes); }
        catch (...) { ok = false; }
    }
    if (ok && !GetTokenInformation(process_token, TokenUser,
                                   user_buffer.data(), user_bytes,
                                   &user_bytes)) ok = false;
    if (ok) {
        const auto *user = reinterpret_cast<const TOKEN_USER *>(
            user_buffer.data());
        ok = user->User.Sid != nullptr && IsValidSid(user->User.Sid) &&
            IsWellKnownSid(user->User.Sid, WinLocalServiceSid);
    }

    DWORD group_bytes = 0;
    if (ok) {
        GetTokenInformation(process_token, TokenGroups, nullptr, 0,
                            &group_bytes);
        ok = GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
            group_bytes >= offsetof(TOKEN_GROUPS, Groups) &&
            group_bytes <= 65536;
    }
    std::vector<unsigned char> groups_buffer;
    if (ok) {
        try { groups_buffer.resize(group_bytes); }
        catch (...) { ok = false; }
    }
    if (ok && !GetTokenInformation(process_token, TokenGroups,
                                   groups_buffer.data(), group_bytes,
                                   &group_bytes)) ok = false;
    CloseHandle(process_token);
    if (!ok) return false;

    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(
        groups_buffer.data());
    const size_t header_bytes = offsetof(TOKEN_GROUPS, Groups);
    if (group_bytes < header_bytes ||
        groups->GroupCount > (group_bytes - header_bytes) /
            sizeof(SID_AND_ATTRIBUTES)) return false;

    std::vector<unsigned char> candidate;
    for (DWORD index = 0; index < groups->GroupCount; ++index) {
        const SID_AND_ATTRIBUTES &group = groups->Groups[index];
        if (!service_sid_shape(group.Sid)) continue;
        if ((group.Attributes & (SE_GROUP_ENABLED | SE_GROUP_OWNER)) !=
                (SE_GROUP_ENABLED | SE_GROUP_OWNER) || !candidate.empty())
            return false;
        const DWORD length = GetLengthSid(group.Sid);
        if (length == 0 || length > SECURITY_MAX_SID_SIZE) return false;
        try {
            const auto *bytes = static_cast<const unsigned char *>(group.Sid);
            candidate.assign(bytes, bytes + length);
        } catch (...) { return false; }
    }
    if (candidate.empty()) return false;
    *sid = std::move(candidate);
    return true;
}

bool trusted_writer(PSID sid, const std::vector<unsigned char> &provider)
{
    return IsValidSid(sid) &&
        (EqualSid(sid, const_cast<unsigned char *>(provider.data())) ||
         IsWellKnownSid(sid, WinLocalSystemSid) ||
         IsWellKnownSid(sid, WinBuiltinAdministratorsSid));
}

bool regular_or_projfs(HANDLE handle, bool require_directory)
{
    FILE_ATTRIBUTE_TAG_INFO info{};
    return GetFileInformationByHandleEx(handle, FileAttributeTagInfo,
               &info, sizeof(info)) &&
        (!require_directory || (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) &&
        (!(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
         info.ReparseTag == kProjfsTag);
}

// 是否为非 ProjFS 的普通 reparse（junction/symlink/mount point 等）。
bool plain_reparse(HANDLE handle)
{
    FILE_ATTRIBUTE_TAG_INFO info{};
    return GetFileInformationByHandleEx(handle, FileAttributeTagInfo,
               &info, sizeof(info)) &&
        (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        info.ReparseTag != kProjfsTag;
}

// 解析 reparse/普通句柄的最终规范路径。返回 false 表示无法拿到稳定锚点，
// 这时 warn 也必须拒绝，否则 revalidate()/ACL pin 会失去依据。
bool canonical_path_of(HANDLE handle, std::wstring *out)
{
    if (out == nullptr) return false;
    const DWORD length = GetFinalPathNameByHandleW(
        handle, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0 || length > 32768) return false;
    std::vector<wchar_t> buffer(length + 1, L'\0');
    const DWORD written = GetFinalPathNameByHandleW(
        handle, buffer.data(), static_cast<DWORD>(buffer.size()),
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (written == 0 || written >= buffer.size()) return false;
    std::wstring resolved(buffer.data(), written);
    constexpr const wchar_t *kPrefix = L"\\\\?\\";
    if (resolved.rfind(kPrefix, 0) == 0) resolved.erase(0, 4);
    // 只接受盘符绝对路径；UNC/device 解析结果不在只读载体语义内。
    if (resolved.size() < 3 || resolved[1] != L':' ||
        (resolved[2] != L'\\' && resolved[2] != L'/')) return false;
    std::replace(resolved.begin(), resolved.end(), L'/', L'\\');
    *out = std::move(resolved);
    return true;
}

bool process_can_write(PSECURITY_DESCRIPTOR sd)
{
    HANDLE primary = nullptr, token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &primary))
        return false;
    const bool duplicated = DuplicateToken(primary, SecurityImpersonation, &token) != FALSE;
    CloseHandle(primary);
    if (!duplicated) return false;
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                            FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    std::vector<unsigned char> privileges(sizeof(PRIVILEGE_SET) + 16 * sizeof(LUID_AND_ATTRIBUTES));
    DWORD bytes = static_cast<DWORD>(privileges.size()), granted = 0;
    BOOL allowed = FALSE;
    const bool checked = AccessCheck(sd, token,
        FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_WRITE_ATTRIBUTES,
        &mapping, reinterpret_cast<PRIVILEGE_SET *>(privileges.data()),
        &bytes, &granted, &allowed) != FALSE;
    CloseHandle(token);
    return checked && allowed;
}

/*
 * FA10 第 2 票（warn 跟随 target）：跟随一个 reparse 子项的 target。
 *
 * 做法：不用 FILE_FLAG_OPEN_REPARSE_POINT 打开该子项，由 Windows 自己解析整条
 * reparse 链并给出**最终 target 句柄**；再用 canonical_path_of() 取得该 target
 * 的规范本地路径作为稳定锚点。target 句柄随后接受与其它条目**完全相同**的
 * 类型合法性与逐项 DACL/可写审计，安全线不放松。
 *
 * 拒绝条件（warn 下也拒绝，绝不静默降级）：
 * - target 无法解析出本地盘符规范路径；
 * - 跟随后的句柄仍标记为 reparse（链式跟随会扩大可达范围，交给显式决策）；
 * - target 已在本次审计的祖先链上（防环，由调用方检查）。
 */
bool open_reparse_target(const std::wstring &child,
                         std::wstring *target_path,
                         HANDLE *target_handle)
{
    if (target_path == nullptr || target_handle == nullptr) return false;
    *target_path = std::wstring();
    *target_handle = INVALID_HANDLE_VALUE;
    HANDLE handle = CreateFileW(child.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    // 跟随后的句柄**不是** reparse（Windows 已解析整条链），因此这里不能按
    // REPARSE_POINT 位判断；调用方用未跟随的 link 句柄判定"这是 reparse"。
    std::wstring resolved;
    if (!canonical_path_of(handle, &resolved)) {
        CloseHandle(handle);
        return false;
    }
    *target_path = std::move(resolved);
    *target_handle = handle;
    return true;
}

bool is_projfs_reparse_handle(HANDLE handle)
{
    // Windows prjflt.sys 在活动 ProjFS 虚拟化根上会隐藏 FileAttributeTagInfo 中的
    // FILE_ATTRIBUTE_REPARSE_POINT 与 ReparseTag（返回 0x0），必须通过
    // FSCTL_GET_REPARSE_POINT 读取真实 reparse tag 才能识别活动挂载根。
    alignas(DWORD) unsigned char buf[1024]{};
    DWORD bytes = 0;
    if (DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, nullptr, 0,
                        buf, sizeof(buf), &bytes, nullptr)) {
        if (bytes < sizeof(DWORD)) return false;
        DWORD tag = 0;
        std::memcpy(&tag, buf, sizeof(tag));
        return tag == kProjfsTag;
    }
    const DWORD err = GetLastError();
    if (err != ERROR_MORE_DATA && err != ERROR_INSUFFICIENT_BUFFER) {
        return false;
    }
    std::vector<unsigned char> large(16384, 0);
    if (!DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, nullptr, 0,
                         large.data(), static_cast<DWORD>(large.size()),
                         &bytes, nullptr) ||
        bytes < sizeof(DWORD)) {
        return false;
    }
    DWORD tag = 0;
    std::memcpy(&tag, large.data(), sizeof(tag));
    return tag == kProjfsTag;
}

std::wstring to_win32_long_path(const std::wstring &path)
{
    if (path.size() < 240 || path.rfind(L"\\\\?\\", 0) == 0) return path;
    if (path.size() >= 3 && path[1] == L':' && path[2] == L'\\') {
        return L"\\\\?\\" + path;
    }
    return path;
}

bool path_already_visited(const std::vector<std::wstring> *visited,
                           const std::wstring &path)
{
    if (visited == nullptr) return false;
    for (const auto &entry : *visited) {
        if (entry.size() == path.size() &&
            _wcsicmp(entry.c_str(), path.c_str()) == 0) {
            return true;
        }
    }
    return false;
}
} // namespace

ReadonlyMountRoot::~ReadonlyMountRoot() { reset(); }

void ReadonlyMountRoot::reset() noexcept
{
    for (auto it = handles_.rbegin(); it != handles_.rend(); ++it) CloseHandle(*it);
    handles_.clear();
    path_.clear();
    provider_sid_.clear();
}

bool ReadonlyMountRoot::audit_handle(HANDLE handle, std::string *error) const
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    PACL acl = nullptr;
    const DWORD result = GetSecurityInfo(handle, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
        nullptr, nullptr, &acl, nullptr, &sd);
    if (result != ERROR_SUCCESS || !sd || !acl) {
        if (sd) LocalFree(sd);
        return reject(error, "readonly carrier requires a non-null readable DACL");
    }
    bool ok = IsValidAcl(acl) != FALSE;
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    // 根形成显式的只读继承边界；子项继承该根，不要求子项保护 DACL。
    if (!handles_.empty() && handle == handles_.back()) {
        ok = ok && GetSecurityDescriptorControl(sd, &control, &revision) &&
            (control & SE_DACL_PROTECTED);
    }
    for (DWORD index = 0; ok && index < acl->AceCount; ++index) {
        void *entry = nullptr;
        ok = GetAce(acl, index, &entry) != FALSE;
        if (!ok) break;
        const auto *header = static_cast<const ACE_HEADER *>(entry);
        // 条件/object ACE 不猜测语义，暂时拒绝；不转换成更宽授权。
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE &&
            header->AceType != ACCESS_DENIED_ACE_TYPE) { ok = false; break; }
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(entry);
        PSID sid = const_cast<DWORD *>(&ace->SidStart);
        ok = header->AceSize >= offsetof(ACCESS_ALLOWED_ACE, SidStart) + 8 &&
            IsValidSid(sid) && GetLengthSid(sid) <=
                header->AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart);
        if (ok && header->AceType == ACCESS_ALLOWED_ACE_TYPE &&
            (specific_mask(ace->Mask) & kDataWrite) &&
            !trusted_writer(sid, provider_sid_)) ok = false;
    }
    if (ok && require_provider_write_) ok = process_can_write(sd);
    LocalFree(sd);
    return ok || reject(error, "readonly carrier has writable/unsupported ACL or provider lacks write access; existing ACL was not changed");
}

bool ReadonlyMountRoot::create_carrier(HANDLE parent, const std::wstring &path,
                                     std::string *error)
{
    PSECURITY_DESCRIPTOR parent_sd = nullptr, inherited_sd = nullptr;
    HANDLE token = nullptr;
    const DWORD result = GetSecurityInfo(parent, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &parent_sd);
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                            FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    PACL parent_acl = nullptr;
    BOOL parent_present = FALSE, parent_defaulted = FALSE;
    bool ok = result == ERROR_SUCCESS && parent_sd &&
        GetSecurityDescriptorDacl(parent_sd, &parent_present, &parent_acl, &parent_defaulted) &&
        parent_present && parent_acl && IsValidAcl(parent_acl) &&
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token) &&
        CreatePrivateObjectSecurityEx(parent_sd, nullptr, &inherited_sd,
            nullptr, TRUE, SEF_DACL_AUTO_INHERIT, token, &mapping);
    if (token) CloseHandle(token);
    if (parent_sd) LocalFree(parent_sd);
    PACL inherited_acl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    ok = ok && GetSecurityDescriptorDacl(inherited_sd, &present, &inherited_acl, &defaulted) &&
        present && inherited_acl && IsValidAcl(inherited_acl);
    std::vector<unsigned char> acl_bytes;
    if (ok) {
        const size_t size = inherited_acl->AclSize + sizeof(ACCESS_ALLOWED_ACE) + provider_sid_.size();
        ok = size <= 65535;
        if (ok) acl_bytes.resize(size);
    }
    auto *acl = reinterpret_cast<PACL>(acl_bytes.data());
    if (ok) ok = InitializeAcl(acl, static_cast<DWORD>(acl_bytes.size()), ACL_REVISION) != FALSE;
    for (DWORD i = 0; ok && i < inherited_acl->AceCount; ++i) {
        void *entry = nullptr;
        ok = GetAce(inherited_acl, i, &entry) != FALSE;
        if (!ok) break;
        const auto *header = static_cast<const ACE_HEADER *>(entry);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE &&
            header->AceType != ACCESS_DENIED_ACE_TYPE) { ok = false; break; }
        std::vector<unsigned char> copy(header->AceSize);
        std::memcpy(copy.data(), entry, copy.size());
        auto *ace = reinterpret_cast<ACCESS_ALLOWED_ACE *>(copy.data());
        // 继承计算由 Windows 完成；固化到新根，再把同一读范围向子项传播。
        ace->Header.AceFlags &= ~INHERITED_ACE;
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            ace->Mask = specific_mask(ace->Mask);
            if (!trusted_writer(&ace->SidStart, provider_sid_)) ace->Mask &= ~kDataWrite;
        }
        ok = AddAce(acl, ACL_REVISION, MAXDWORD, ace, ace->Header.AceSize) != FALSE;
    }
    if (ok) ok = AddAccessAllowedAceEx(acl, ACL_REVISION,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, FILE_ALL_ACCESS,
        provider_sid_.data()) != FALSE;
    SECURITY_DESCRIPTOR sd{};
    ok = ok && InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE) &&
        SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
    if (ok) {
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), &sd, FALSE};
        ok = CreateDirectoryW(path.c_str(), &attributes) != FALSE;
        // 并发者已经创建：只接受后面的只读核查，绝不修改它的 DACL。
        if (!ok && GetLastError() == ERROR_ALREADY_EXISTS) ok = true;
    }
    if (inherited_sd) DestroyPrivateObjectSecurity(&inherited_sd);
    return ok || reject(error, "create dedicated readonly carrier failed; no existing ACL was changed");
}

ReparsePolicy ReadonlyMountRoot::effective_reparse_policy() const
{
    if (reparse_policy_ < 0) return mount_audit_policy().reparse;
    switch (reparse_policy_) {
        case 0: return ReparsePolicy::kFail;
        case 1: return ReparsePolicy::kWarn;
        case 2: return ReparsePolicy::kIgnore;
        default: break;
    }
    return mount_audit_policy().reparse;
}

bool ReadonlyMountRoot::audit_existing_children(const std::wstring &path,
    size_t *remaining, std::string *error, unsigned depth,
    std::vector<std::wstring> *visited) const
{
    const auto &policy = mount_audit_policy();
    const ReparsePolicy reparse = effective_reparse_policy();
    const unsigned max_depth = policy.max_scan_depth == 0 ? 64u : policy.max_scan_depth;
    if (depth >= max_depth) {
        // 超深不再整单拒绝：停止递归并告警（绝不静默降级）。
        report_policy_event(reparse,
            "readonly carrier scan stopped at depth limit " +
            std::to_string(max_depth) +
            "; deeper entries were not audited (path preserved as evidence)");
        return true;
    }
    WIN32_FIND_DATAW data{};
    const std::wstring find_pattern = to_win32_long_path(path + L"\\*");
    HANDLE find = FindFirstFileW(find_pattern.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return reject(error, "enumerate readonly carrier failed");
    bool ok = true;
    do {
        if (!wcscmp(data.cFileName, L".") || !wcscmp(data.cFileName, L"..")) continue;
        const bool count_limited = policy.max_existing_entries != 0;
        if (count_limited) {
            if (*remaining == 0) { ok = false; break; }
            --*remaining;
        }
        ++scanned_entries_;
        const std::wstring child = path + L"\\" + data.cFileName;
        const std::wstring child_open = to_win32_long_path(child);
        HANDLE handle = CreateFileW(child_open.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle == INVALID_HANDLE_VALUE) { ok = false; break; }
        const bool directory = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        const bool type_ok = regular_or_projfs(handle, directory);
        if (!type_ok && reparse != ReparsePolicy::kFail && plain_reparse(handle)) {
            CloseHandle(handle);
            // warn/ignore：跟随 target 读取。二者只在"是否报告"上不同：
            // ignore 沿用 report_policy_event 的静默，但**不跳过检查**。
            // target 必须解析出稳定的本地锚点，并接受与其它条目完全相同的
            // 类型/DACL 审计；解析不出稳定目标时仍拒绝。
            std::wstring target_path;
            HANDLE target = INVALID_HANDLE_VALUE;
            if (!open_reparse_target(child, &target_path, &target)) {
                report_policy_event(reparse,
                    "readonly carrier could not resolve a stable reparse target "
                    "during audit; entry refused (target not followed)");
                ok = false;
                break;
            }
            if (path_already_visited(visited, target_path)) {
                report_policy_event(reparse,
                    "readonly carrier reparse target is already on the audited "
                    "path chain; entry refused (cycle guard)");
                CloseHandle(target);
                ok = false;
                break;
            }
            const bool target_directory = true;
            const bool target_type_ok = regular_or_projfs(target, target_directory);
            if (!target_type_ok || !audit_handle(target, error)) {
                report_policy_event(reparse,
                    "readonly carrier reparse target failed the same type/DACL "
                    "audit as a regular entry; entry refused");
                CloseHandle(target);
                ok = false;
                break;
            }
            report_policy_event(reparse,
                "readonly carrier followed a reparse child entry to its target "
                "during audit; target was audited with the same rules");
            if (visited != nullptr) visited->push_back(target_path);
            ok = audit_existing_children(target_path, remaining, error,
                                        depth + 1, visited);
            if (visited != nullptr && !visited->empty()) visited->pop_back();
            CloseHandle(target);
            if (!ok) break;
            continue;
        }
        // 即使不会走 disk 通道，也必须逐项检查 DACL/可写：这是严格只读语义本身。
        ok = type_ok && audit_handle(handle, error);
        if (ok && directory) {
            if (visited != nullptr) visited->push_back(child);
            ok = audit_existing_children(child, remaining, error, depth + 1, visited);
            if (visited != nullptr && !visited->empty()) visited->pop_back();
        }
        CloseHandle(handle);
        if (!ok) break;
    } while (FindNextFileW(find, &data));
    const DWORD enumeration_error = GetLastError();
    FindClose(find);
    return (ok && enumeration_error == ERROR_NO_MORE_FILES) ||
        reject(error, "readonly carrier contains writable/unsupported entries or exceeds bounded scan");
}

bool ReadonlyMountRoot::open(const std::wstring &input, bool allow_create,
    bool require_provider_write, std::string *error,
    bool use_current_service_provider,
    const int *reparse_policy_override,
    bool skip_children_if_projfs_root)
{
    reset();
    if (error) error->clear();
    std::wstring parent;
    if (!readonly_mount_parent(input, &parent))
        return reject(error, "readonly carrier requires a local canonical path");
    const bool provider_ready = use_current_service_provider
        ? current_service_provider_sid(&provider_sid_)
        : fixed_provider_sid(&provider_sid_);
    if (!provider_ready)
        return reject(error, use_current_service_provider
            ? "readonly carrier requires a local canonical path and current Service SID owner"
            : "readonly carrier requires a local canonical path and fixed FastFS Service SID");
    path_ = input;
    std::replace(path_.begin(), path_.end(), L'/', L'\\');
    while (path_.size() > 3 && path_.back() == L'\\') path_.pop_back();
    require_provider_write_ = require_provider_write;
    const auto &policy = mount_audit_policy();
    // FA10 第 2 票：per-mount 覆盖优先于机器级默认；未指定时沿用机器级。
    reparse_policy_ = reparse_policy_override != nullptr
        ? *reparse_policy_override
        : static_cast<int>(policy.reparse);
    const ReparsePolicy reparse = effective_reparse_policy();
    bool root_is_projfs = false;
    size_t end = 2;
    while (true) {
        const std::wstring component = end == 2 ? path_.substr(0, 3) : path_.substr(0, end);
        const bool final = component == path_;
        // 纯属性/READ_CONTROL 句柄不参与 NTFS 数据访问共享检查；必须实际
        // 申请 LIST_DIRECTORY 才能用不分享 DELETE 的句柄阻止根被替换。
        HANDLE handle = CreateFileW(component.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        DWORD open_error = handle == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        if (handle == INVALID_HANDLE_VALUE && final && allow_create &&
            (open_error == ERROR_FILE_NOT_FOUND || open_error == ERROR_PATH_NOT_FOUND) &&
            !handles_.empty()) {
            // 创建失败沿用 create_carrier 的原因，不能冒充为刚才的路径缺失码。
            if (!create_carrier(handles_.back(), path_, error)) { reset(); return false; }
            handle = CreateFileW(path_.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            open_error = handle == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        }
        if (handle == INVALID_HANDLE_VALUE) {
            reset();
            return reject_open(error, final ? "root_open" : "ancestor_open", component, open_error);
        }
        FILE_ATTRIBUTE_TAG_INFO info{};
        const bool queried = GetFileInformationByHandleEx(handle, FileAttributeTagInfo,
            &info, sizeof(info)) != FALSE;
        const bool is_reparse = queried && (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
        const bool directory = queried && (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY);
        if (!directory) {
            CloseHandle(handle); reset();
            return reject(error, "readonly carrier rejects non-directory path components");
        }
        if (is_reparse) {
            const bool managed_root_ok = final &&
                is_managed_mount_root_reparse_handle(handle);
            if (managed_root_ok) root_is_projfs = true;
            if (!managed_root_ok && reparse == ReparsePolicy::kFail) {
                CloseHandle(handle); reset();
                return reject(error, "readonly carrier rejects reparse ancestors or unmanaged reparse root");
            }
            if (!managed_root_ok) {
                // warn/ignore：解析并固定 canonical target，重写剩余路径，让 pin 与
                // revalidate()/ACL 核查都锚定在解析后的真实目录上。
                std::wstring resolved;
                if (!canonical_path_of(handle, &resolved)) {
                    CloseHandle(handle); reset();
                    return reject(error, "readonly carrier reparse has no stable canonical target");
                }
                report_policy_event(policy.reparse,
                    "readonly carrier resolved a reparse " +
                    std::string(final ? "root" : "ancestor") +
                    " to its canonical target (pin follows the resolved path)");
                if (final) {
                    path_ = resolved;
                } else {
                    const size_t suffix = path_.find(L'\\', end + 1);
                    path_ = resolved + (suffix == std::wstring::npos
                        ? std::wstring() : path_.substr(suffix));
                }
                // 目标句柄已由 canonical_path_of 的语义锚定；按需重开以沿用
                // 同一 pin 契约（不带 OPEN_REPARSE_POINT）。
                CloseHandle(handle);
                handle = CreateFileW(resolved.c_str(),
                    READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS, nullptr);
                if (handle == INVALID_HANDLE_VALUE) {
                    const DWORD target_error = GetLastError();
                    reset();
                    return reject_open(error, "resolved_open", resolved, target_error);
                }
            }
        }
        if (final && skip_children_if_projfs_root && !root_is_projfs) {
            root_is_projfs = is_managed_mount_root_reparse_handle(handle);
        }
        handles_.push_back(handle);
        if (final) break;
        end = path_.find(L'\\', end + 1);
        if (end == std::wstring::npos) end = path_.size();
    }
    size_t remaining = policy.max_existing_entries;
    scanned_entries_ = 0;
    // 审计链：用于 reparse target 的防环判定。
    // 当该目录已作为活动 ProjFS 虚拟化根（IO_REPARSE_TAG_PROJFS）进入 revalidate 时，
    // 绝不递归调用 FindFirstFileW 遍历虚拟目录树——否则会触发 Provider 枚举整个镜像、
    // 批量实体化海量占位文件，并在深路径/大型镜像（如 7GB 游戏包）上超时或触发 MAX_PATH 失败。
    // 根及全祖先句柄 pin、身份与受保护只读 DACL 仍严格完整校验。
    std::vector<std::wstring> visited;
    visited.push_back(path_);
    if (!audit_handle(handles_.back(), error) ||
        (!(skip_children_if_projfs_root && root_is_projfs) &&
         !audit_existing_children(path_, &remaining, error, 0, &visited))) {
        reset();
        return false;
    }
    if (policy.warn_entry_threshold > 0 &&
        scanned_entries_ >= policy.warn_entry_threshold) {
        // 软告警：扫描量达到阈值，便于后续性能验收取数；不改变判定结果。
        report_policy_event(policy.reparse,
            "readonly carrier audited " + std::to_string(scanned_entries_) +
            " existing entries (>= warn threshold " +
            std::to_string(policy.warn_entry_threshold) + ")");
    }
    return true;
}

bool ReadonlyMountRoot::revalidate(std::string *error) const
{
    if (handles_.empty()) return reject(error, "readonly carrier is not pinned");
    return audit_handle(handles_.back(), error);
}

bool ReadonlyMountRoot::directory_identity(
    fastfs_mount_directory_identity_v1 *out) const
{
    if (out == nullptr) return false;
    fastfs_mount_directory_identity_v1_clear(out);
    if (handles_.empty()) return false;
    std::string error;
    if (!fastfs::contracts::capture_mount_directory_identity_from_handle(
            handles_.back(), out, &error, true)) {
        fastfs_mount_directory_identity_v1_clear(out);
        return false;
    }
    return true;
}
} // namespace fastfs::security
