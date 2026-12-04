#include "carrier_namespace.h"
#include "volume_mount_reparse.h"
#include "../contracts/mount_directory_identity.h"
#include <aclapi.h>
#include <sddl.h>
#include <algorithm>
#include <cstddef>
#include <cstring>

namespace fastfs::security {
namespace {
bool fail(std::string *error, const char *message)
{
    if (error) *error = message;
    return false;
}
struct LocalSid final {
    PSID value = nullptr;
    ~LocalSid() { if (value) LocalFree(value); }
};
struct LocalDescriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    ~LocalDescriptor() { if (value) LocalFree(value); }
};
// 仅检查 service SID 形状；真实 provider 绑定由调用方认证合同负责。
bool service_sid_shape(PSID sid)
{
    const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    return IsValidSid(sid) && *GetSidSubAuthorityCount(sid) == 6 &&
        std::memcmp(GetSidIdentifierAuthority(sid), &nt, sizeof(nt)) == 0 &&
        *GetSidSubAuthority(sid, 0) == 80;
}
bool canonical_sid(const std::wstring &text, LocalSid &sid)
{
    if (text.empty() || text.find(L'\0') != std::wstring::npos ||
        !ConvertStringSidToSidW(text.c_str(), &sid.value) || !IsValidSid(sid.value)) return false;
    LPWSTR canonical = nullptr;
    if (!ConvertSidToStringSidW(sid.value, &canonical)) return false;
    const bool ok = text == canonical;
    LocalFree(canonical);
    return ok;
}
bool principals(const std::wstring &user, const std::wstring &provider)
{
    LocalSid u, p;
    if (!canonical_sid(user, u) || !canonical_sid(provider, p) ||
        !service_sid_shape(p.value) || service_sid_shape(u.value) || EqualSid(u.value, p.value)) return false;
    for (auto type : {WinWorldSid, WinAuthenticatedUserSid, WinLocalSystemSid,
                      WinLocalServiceSid, WinNetworkServiceSid, WinBuiltinAdministratorsSid})
        if (IsWellKnownSid(u.value, type)) return false;
    return true;
}
bool normalize(const std::wstring &input, std::wstring *out)
{
    if (input.size() < 4 || input.size() >= 32767 ||
        !((input[0] >= L'A' && input[0] <= L'Z') || (input[0] >= L'a' && input[0] <= L'z')) ||
        input[1] != L':' || (input[2] != L'\\' && input[2] != L'/')) return false;
    std::wstring path = input;
    std::replace(path.begin(), path.end(), L'/', L'\\');
    while (path.size() > 3 && path.back() == L'\\') path.pop_back();
    if (path.size() <= 3) return false;
    for (size_t start = 3; start < path.size();) {
        const auto end = path.find(L'\\', start);
        const auto part = path.substr(start, end == std::wstring::npos ? end : end - start);
        if (part.empty() || part == L"." || part == L".." || part.back() == L'.' || part.back() == L' ' ||
            part.find_first_of(L":*?\"<>|") != std::wstring::npos ||
            std::any_of(part.begin(), part.end(), [](wchar_t c) { return c < 32; })) return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    *out = std::move(path);
    return true;
}
constexpr DWORD kProjfsTag = 0x9000001cu;

bool regular_directory(HANDLE handle)
{
    FILE_ATTRIBUTE_TAG_INFO info{};
    return GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof(info)) &&
        (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
}
bool regular_or_projfs_leaf_directory(HANDLE handle)
{
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof(info)) ||
        (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }
    if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
        return true;
    return is_managed_mount_root_reparse_handle(handle);
}
bool canonical_path(HANDLE handle, std::wstring *out)
{
    const DWORD size = GetFinalPathNameByHandleW(handle, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!size || size > 32768) return false;
    std::vector<wchar_t> buffer(size + 1);
    const DWORD written = GetFinalPathNameByHandleW(handle, buffer.data(), static_cast<DWORD>(buffer.size()),
                                                   FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!written || written >= buffer.size()) return false;
    std::wstring path(buffer.data(), written);
    if (path.rfind(L"\\\\?\\", 0) == 0) path.erase(0, 4);
    return normalize(path, out);
}
std::wstring hex(const fastfs_mount_id &id)
{
    const wchar_t digits[] = L"0123456789abcdef";
    std::wstring text;
    for (auto byte : id.bytes) { text.push_back(digits[byte >> 4]); text.push_back(digits[byte & 15]); }
    return text;
}
bool same_path(const std::wstring &a, const std::wstring &b) { return _wcsicmp(a.c_str(), b.c_str()) == 0; }
} // namespace

bool normalize_carrier_namespace_path(const std::wstring &input, std::wstring *out)
{
    if (!out) return false;
    out->clear(); return normalize(input, out);
}

bool build_carrier_namespace_security(CarrierNamespaceRole role,
    const std::wstring &user, const std::wstring &provider,
    std::vector<unsigned char> *descriptor, std::string *error)
{
    if (error) error->clear();
    if (!descriptor) return fail(error, "namespace descriptor output is absent");
    descriptor->clear();
    const bool global = role == CarrierNamespaceRole::MachineAnchor || role == CarrierNamespaceRole::InstallationParent;
    LocalSid service;
    if (!(global && user.empty() ? canonical_sid(provider, service) && service_sid_shape(service.value) : principals(user, provider)))
        return fail(error, "namespace SID roles are invalid or noncanonical");
    if (role != CarrierNamespaceRole::MachineAnchor && role != CarrierNamespaceRole::UserControl &&
        role != CarrierNamespaceRole::Leaf && role != CarrierNamespaceRole::InstallationParent) return fail(error, "unknown namespace role");
    const bool leaf = role == CarrierNamespaceRole::Leaf;
    const std::wstring owner = role == CarrierNamespaceRole::InstallationParent ? L"BA" : leaf ? user : provider;
    std::wstring sddl = L"O:" + owner + L"D:P(A;OICI;FA;;;" + provider +
        L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    if (global) sddl += L"(A;OICI;FRFX;;;AU)";
    else sddl += L"(A;OICI;" + std::wstring(leaf ? L"0x001e00a9" : L"FA") + L";;;" + user + L")";
    LocalDescriptor sd;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd.value, nullptr))
        return fail(error, "namespace descriptor conversion failed");
    const auto *bytes = static_cast<const unsigned char *>(sd.value);
    descriptor->assign(bytes, bytes + GetSecurityDescriptorLength(sd.value));
    return true;
}

bool validate_carrier_namespace_security(CarrierNamespaceRole role,
    const std::wstring &user, const std::wstring &provider,
    PSECURITY_DESCRIPTOR sd, std::string *error)
{
    std::vector<unsigned char> expected;
    if (!build_carrier_namespace_security(role, user, provider, &expected, error)) return false;
    if (!sd || !IsValidSecurityDescriptor(sd)) return fail(error, "namespace security descriptor is invalid");
    PSID owner = nullptr, expected_owner = nullptr;
    BOOL ignored = FALSE, present = FALSE;
    SECURITY_DESCRIPTOR_CONTROL control{}; DWORD revision = 0;
    PACL acl = nullptr, wanted = nullptr;
    if (!GetSecurityDescriptorOwner(sd, &owner, &ignored) || !owner || !IsValidSid(owner) ||
        !GetSecurityDescriptorOwner(expected.data(), &expected_owner, &ignored) || !EqualSid(owner, expected_owner) ||
        !GetSecurityDescriptorControl(sd, &control, &revision) || !(control & SE_DACL_PROTECTED) ||
        !GetSecurityDescriptorDacl(sd, &present, &acl, &ignored) || !present || !acl || !IsValidAcl(acl) ||
        !GetSecurityDescriptorDacl(expected.data(), &present, &wanted, &ignored) || acl->AceCount != wanted->AceCount)
        return fail(error, "namespace owner/protected DACL does not match role");
    std::vector<bool> matched(wanted->AceCount, false);
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void *raw = nullptr;
        if (!GetAce(acl, i, &raw)) return fail(error, "namespace ACE cannot be read");
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ace->Header.AceFlags != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) ||
            ace->Header.AceSize < offsetof(ACCESS_ALLOWED_ACE, SidStart) + 8)
            return fail(error, "namespace ACE type/flags do not match role");
        PSID sid = const_cast<DWORD *>(&ace->SidStart);
        // 已确认至少 8 字节 SID 头；先从有界头部取 count，再让 SID API 读取完整 SID。
        const auto count = static_cast<const unsigned char *>(sid)[1];
        if (count > SID_MAX_SUB_AUTHORITIES ||
            ace->Header.AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart) < 8u + 4u * count ||
            !IsValidSid(sid)) return fail(error, "namespace ACE SID is invalid");
        bool found = false;
        for (DWORD j = 0; j < wanted->AceCount; ++j) {
            void *item = nullptr;
            if (!GetAce(wanted, j, &item)) return fail(error, "namespace expected ACE cannot be read");
            const auto *other = static_cast<const ACCESS_ALLOWED_ACE *>(item);
            if (!matched[j] && ace->Mask == other->Mask && EqualSid(sid, const_cast<DWORD *>(&other->SidStart))) {
                matched[j] = true; found = true; break;
            }
        }
        if (!found) return fail(error, "namespace ACE principal/rights do not match role");
    }
    return true;
}

CarrierNamespaceAnchor::~CarrierNamespaceAnchor() { reset(); }
void CarrierNamespaceAnchor::reset() noexcept
{
    for (auto it = handles_.rbegin(); it != handles_.rend(); ++it) CloseHandle(*it);
    handles_.clear(); path_.clear(); identity_ = {};
}
bool CarrierNamespaceAnchor::open(const std::wstring &input,
    const fastfs_mount_directory_identity_v1 &expected, std::string *error)
{
    reset();
    if (error) error->clear();
    std::wstring path;
    if (!normalize(input, &path) || expected.struct_size != sizeof(expected) ||
        !fastfs_mount_directory_identity_v1_is_valid(&expected))
        return fail(error, "namespace anchor path/expected identity is invalid");
    for (size_t end = 2;;) {
        const auto part = end == 2 ? path.substr(0, 3) : path.substr(0, end);
        HANDLE handle = CreateFileW(part.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const DWORD code = GetLastError();
            reset();
            if (error) *error = "namespace component open failed; win32=" + std::to_string(code);
            return false;
        }
        if (!regular_directory(handle)) {
            CloseHandle(handle); reset();
            return fail(error, "namespace anchor chain contains reparse/non-directory component");
        }
        handles_.push_back(handle);
        if (same_path(part, path)) break;
        end = path.find(L'\\', end + 1);
        if (end == std::wstring::npos) end = path.size();
    }
    std::wstring real;
    if (!canonical_path(handles_.back(), &real) || !same_path(real, path) ||
        !fastfs::contracts::capture_mount_directory_identity_from_handle(handles_.back(), &identity_, error) ||
        !fastfs_mount_directory_identity_v1_equal(&identity_, &expected)) {
        reset();
        return fail(error, "namespace anchor canonical path/identity mismatch");
    }
    path_ = std::move(real);
    return true;
}

bool CarrierNamespaceAnchor::plan(const std::wstring &user, const std::wstring &provider,
    uint32_t version, const fastfs_mount_id &mount, CarrierNamespacePathPlan *out, std::string *error) const
{
    if (error) error->clear();
    if (!out) return fail(error, "namespace plan output is absent");
    *out = {};
    if (handles_.empty() || version != kCarrierNamespaceVersion || !principals(user, provider) ||
        !fastfs_runtime_id_is_valid(&mount) || mount.struct_size != sizeof(mount) || fastfs_runtime_id_is_zero(&mount))
        return fail(error, "namespace plan requires pinned anchor, supported version, SID roles and mount ID");
    CarrierNamespacePathPlan value;
    value.version = version; value.anchor = path_; value.user_sid = user; value.provider_sid = provider;
    value.mount_id = mount; value.anchor_identity = identity_;
    value.user_root = path_ + L"\\" + user;
    value.mount_root = value.user_root + L"\\mounts";
    value.leaf = value.mount_root + L"\\" + hex(mount);
    if (value.leaf.size() >= 32767) return fail(error, "namespace plan exceeds local path limit");
    *out = std::move(value);
    return true;
}

bool CarrierNamespaceAnchor::validate_anchor(const CarrierNamespacePathPlan &value,
    const std::wstring &user, const std::wstring &provider, std::string *error) const
{
    CarrierNamespacePathPlan expected;
    if (!plan(user, provider, value.version, value.mount_id, &expected, error)) return false;
    if (value.anchor != expected.anchor || value.user_root != expected.user_root ||
        value.mount_root != expected.mount_root || value.leaf != expected.leaf || value.user_sid != user ||
        value.provider_sid != provider || value.anchor_identity.struct_size != sizeof(value.anchor_identity) ||
        !fastfs_mount_directory_identity_v1_equal(&value.anchor_identity, &identity_))
        return fail(error, "namespace plan binding mismatch");
    return validate_object(CarrierNamespaceRole::MachineAnchor, user, provider, error);
}

bool CarrierNamespaceAnchor::validate_object(CarrierNamespaceRole role, const std::wstring &user,
    const std::wstring &provider, std::string *error) const
{
    if (handles_.empty()) return fail(error, "namespace object is not pinned");
    for (size_t i = 0; i != handles_.size(); ++i) {
        const HANDLE handle = handles_[i];
        const bool projfs_leaf = (role == CarrierNamespaceRole::Leaf && i + 1 == handles_.size());
        if (!(projfs_leaf ? regular_or_projfs_leaf_directory(handle) : regular_directory(handle))) {
            return fail(error, "namespace pinned chain type changed");
        }
    }
    fastfs_mount_directory_identity_v1 observed{};
    if (!fastfs::contracts::capture_mount_directory_identity_from_handle(
            handles_.back(), &observed, error,
            role == CarrierNamespaceRole::Leaf) ||
        !fastfs_mount_directory_identity_v1_equal(&observed, &identity_))
        return fail(error, "namespace pinned anchor identity changed");
    LocalDescriptor sd;
    if (GetSecurityInfo(handles_.back(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        nullptr, nullptr, nullptr, nullptr, &sd.value) != ERROR_SUCCESS)
        return fail(error, "namespace anchor security cannot be read");
    return validate_carrier_namespace_security(role, user, provider, sd.value, error);
}
} // namespace fastfs::security
