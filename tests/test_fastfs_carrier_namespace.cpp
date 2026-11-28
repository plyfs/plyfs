// FA07.11：独立 namespace 基础；普通令牌、新对象初始 ACL，保留全部现场。
// 不连接 Service，不修改已有 ACL，不以纯描述符成功代替真实 provider 准入。
#include "runtime/security/carrier_namespace.h"
#include "runtime/contracts/mount_directory_identity.h"
#include <aclapi.h>
#include <sddl.h>
#include <winioctl.h>
#include <cstdio>
#include <cstring>

using namespace fastfs::security;
namespace {
unsigned passed = 0, failed = 0;
void check(const char *name, bool ok)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    ok ? ++passed : ++failed;
}
struct Descriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    ~Descriptor() { if (value) LocalFree(value); }
    bool parse(const std::wstring &text) {
        return ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1, &value, nullptr);
    }
    bool read(const std::wstring &path) {
        return GetNamedSecurityInfoW(const_cast<wchar_t *>(path.c_str()), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &value) == ERROR_SUCCESS;
    }
};
std::wstring current_user()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD bytes = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
    std::vector<unsigned char> buffer(bytes);
    const bool ok = bytes && GetTokenInformation(token, TokenUser, buffer.data(), bytes, &bytes);
    CloseHandle(token);
    LPWSTR text = nullptr;
    if (!ok || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid, &text)) return {};
    std::wstring result = text;
    LocalFree(text);
    return result;
}
std::wstring security_text(PSECURITY_DESCRIPTOR sd)
{
    LPWSTR text = nullptr;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text, nullptr)) return {};
    std::wstring result = text;
    LocalFree(text);
    return result;
}
std::wstring owner_text(PSECURITY_DESCRIPTOR sd)
{
    PSID sid = nullptr; BOOL ignored = FALSE; LPWSTR text = nullptr;
    if (!GetSecurityDescriptorOwner(sd, &sid, &ignored) || !sid || !ConvertSidToStringSidW(sid, &text)) return {};
    std::wstring result = text;
    LocalFree(text);
    return result;
}
DWORD allowed_mask(PSECURITY_DESCRIPTOR sd, const std::wstring &principal)
{
    PACL acl = nullptr; BOOL present = FALSE, ignored = FALSE; DWORD mask = 0;
    if (!GetSecurityDescriptorDacl(sd, &present, &acl, &ignored) || !present || !acl) return 0;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void *raw = nullptr;
        if (!GetAce(acl, i, &raw)) return 0;
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        LPWSTR text = nullptr;
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            !ConvertSidToStringSidW(const_cast<DWORD *>(&ace->SidStart), &text)) continue;
        if (principal == text) mask |= ace->Mask;
        LocalFree(text);
    }
    return mask;
}
bool create_directory(const std::wstring &path, PSECURITY_DESCRIPTOR sd = nullptr)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    return CreateDirectoryW(path.c_str(), sd ? &sa : nullptr) != FALSE;
}
DWORD open_result(const std::wstring &path, DWORD access)
{
    HANDLE h = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    CloseHandle(h);
    return ERROR_SUCCESS;
}
bool sentinel(const std::wstring &path, bool create)
{
    HANDLE h = CreateFileW(path.c_str(), create ? GENERIC_WRITE : GENERIC_READ, FILE_SHARE_READ,
        nullptr, create ? CREATE_NEW : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const char expected[] = "FA07.11 preserve";
    char buffer[sizeof(expected)]{}; DWORD bytes = 0;
    const bool ok = create ? WriteFile(h, expected, sizeof(expected), &bytes, nullptr) != FALSE :
        ReadFile(h, buffer, sizeof(buffer), &bytes, nullptr) && std::memcmp(buffer, expected, sizeof(buffer)) == 0;
    CloseHandle(h);
    return ok && bytes == sizeof(expected);
}
bool junction(const std::wstring &path, const std::wstring &target)
{
    // 仅为本进程新建目录设置初始 junction；格式见 Microsoft REPARSE_DATA_BUFFER。
    // https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_reparse_data_buffer
    if (!create_directory(path)) return false;
    const std::wstring substitute = L"\\??\\" + target;
    const USHORT sub_bytes = static_cast<USHORT>(substitute.size() * sizeof(wchar_t));
    const USHORT print_bytes = static_cast<USHORT>(target.size() * sizeof(wchar_t));
    struct Header { DWORD tag; USHORT length, reserved, sub_offset, sub_length, print_offset, print_length; };
    static_assert(sizeof(Header) == 16);
    Header header{IO_REPARSE_TAG_MOUNT_POINT, static_cast<USHORT>(8 + sub_bytes + print_bytes + 4),
        0, 0, sub_bytes, static_cast<USHORT>(sub_bytes + 2), print_bytes};
    std::vector<unsigned char> data(8 + header.length, 0);
    std::memcpy(data.data(), &header, sizeof(header));
    std::memcpy(data.data() + sizeof(header), substitute.data(), sub_bytes);
    std::memcpy(data.data() + sizeof(header) + sub_bytes + 2, target.data(), print_bytes);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD bytes = 0;
    const bool ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, data.data(), static_cast<DWORD>(data.size()),
        nullptr, 0, &bytes, nullptr) != FALSE;
    CloseHandle(h);
    return ok;
}
fastfs_mount_id mount_id(unsigned seed)
{
    fastfs_mount_id id;
    fastfs_runtime_id_init(&id);
    for (unsigned i = 0; i < sizeof(id.bytes); ++i) id.bytes[i] = static_cast<unsigned char>(seed + i);
    return id;
}
} // namespace

int main()
{
    BYTE admin_buffer[SECURITY_MAX_SID_SIZE]{}; DWORD admin_size = sizeof(admin_buffer); BOOL admin = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin_buffer, &admin_size) ||
        !CheckTokenMembership(nullptr, admin_buffer, &admin)) return 1;
    if (admin) { std::puts("SKIP ordinary token required"); return 77; }
    const auto user = current_user();
    // 第二个 SID 仅为纯策略向量，不表示该用户已通过认证。
    const std::wstring other = L"S-1-5-21-1-2-3-4567";
    const std::wstring provider = L"S-1-5-80-2434787754-3302995952-3315394311-2716174706-655953403";
    std::string error;
    std::vector<unsigned char> anchor_sd, control_sd, leaf_sd;
    check("build three role descriptors", !user.empty() &&
        build_carrier_namespace_security(CarrierNamespaceRole::MachineAnchor, user, provider, &anchor_sd, &error) &&
        build_carrier_namespace_security(CarrierNamespaceRole::UserControl, user, provider, &control_sd, &error) &&
        build_carrier_namespace_security(CarrierNamespaceRole::Leaf, user, provider, &leaf_sd, &error));
    if (failed) return 1;
    check("machine owner/provider full; authenticated users read/execute only",
        owner_text(anchor_sd.data()) == provider && allowed_mask(anchor_sd.data(), provider) == FILE_ALL_ACCESS &&
        allowed_mask(anchor_sd.data(), L"S-1-5-11") == (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE));
    check("user control owner/provider and user full",
        owner_text(control_sd.data()) == provider && allowed_mask(control_sd.data(), user) == FILE_ALL_ACCESS);
    check("leaf user owner; user exact metadata rights without data write",
        owner_text(leaf_sd.data()) == user && allowed_mask(leaf_sd.data(), user) == 0x001e00a9 &&
        !(allowed_mask(leaf_sd.data(), user) & 0x00010156) &&
        allowed_mask(leaf_sd.data(), provider) == FILE_ALL_ACCESS);
    check("validate all pure descriptor roles",
        validate_carrier_namespace_security(CarrierNamespaceRole::MachineAnchor, user, provider, anchor_sd.data(), &error) &&
        validate_carrier_namespace_security(CarrierNamespaceRole::UserControl, user, provider, control_sd.data(), &error) &&
        validate_carrier_namespace_security(CarrierNamespaceRole::Leaf, user, provider, leaf_sd.data(), &error));
    check("writable control rejected as leaf",
        !validate_carrier_namespace_security(CarrierNamespaceRole::Leaf, user, provider, control_sd.data(), &error));
    std::vector<unsigned char> scratch;
    check("unknown role and SID aliases/path injection rejected",
        !build_carrier_namespace_security(static_cast<CarrierNamespaceRole>(99), user, provider, &scratch, &error) &&
        !build_carrier_namespace_security(CarrierNamespaceRole::Leaf, L"SY", provider, &scratch, &error) &&
        !build_carrier_namespace_security(CarrierNamespaceRole::Leaf, user + L"\\escape", provider, &scratch, &error) &&
        !build_carrier_namespace_security(CarrierNamespaceRole::Leaf, user, L"S-1-5-18", &scratch, &error));
    const std::wstring base = L"O:" + user + L"D:P(A;OICI;FA;;;" + provider +
        L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x001e00a9;;;" + user + L")";
    const std::vector<std::wstring> invalid{
        L"O:" + provider + base.substr(2 + user.size()), // 错误 owner
        L"O:" + user + L"D:NO_ACCESS_CONTROL", // NULL DACL
        L"O:" + user + L"D:" + base.substr(base.find(L"(A;")), // 非 protected
        base + L"(A;OICI;FA;;;WD)", // 额外 writer
        base + L"(A;OICI;0x001e00a9;;;" + user + L")", // 重复 ACE
        L"O:" + user + L"D:P(D;OICI;FA;;;WD)" + base.substr(base.find(L"(A;")),
        base.substr(0, base.find(L"0x001e00a9")) + L"FA" + base.substr(base.find(L"0x001e00a9") + 10)
    };
    for (size_t i = 0; i < invalid.size(); ++i) {
        Descriptor bad;
        check(("reject malformed role policy " + std::to_string(i)).c_str(), bad.parse(invalid[i]) &&
            !validate_carrier_namespace_security(CarrierNamespaceRole::Leaf, user, provider, bad.value, &error));
    }
    auto broken = leaf_sd;
    PACL acl = nullptr; BOOL present = FALSE, ignored = FALSE; void *raw = nullptr;
    GetSecurityDescriptorDacl(broken.data(), &present, &acl, &ignored);
    GetAce(acl, 0, &raw);
    static_cast<ACE_HEADER *>(raw)->AceSize = sizeof(ACE_HEADER);
    check("truncated ACE rejected without reading SID", !validate_carrier_namespace_security(
        CarrierNamespaceRole::Leaf, user, provider, broken.data(), &error));
    broken = leaf_sd;
    GetSecurityDescriptorDacl(broken.data(), &present, &acl, &ignored);
    GetAce(acl, 0, &raw);
    reinterpret_cast<unsigned char *>(&static_cast<ACCESS_ALLOWED_ACE *>(raw)->SidStart)[1] = 16;
    check("invalid SID count rejected", !validate_carrier_namespace_security(
        CarrierNamespaceRole::Leaf, user, provider, broken.data(), &error));

    wchar_t temp[32768]{};
    const DWORD length = GetTempPathW(32768, temp);
    if (!length || length >= 32768) return 1;
    const std::wstring root = std::wstring(temp, length) + L"fastfs-carrier-namespace-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const auto parent = root + L"\\parent", anchor_path = parent + L"\\anchor", other_path = root + L"\\other";
    const auto marker = anchor_path + L"\\sentinel.txt";
    Descriptor initial;
    check("create fresh nonempty ordinary-user anchor",
        initial.parse(L"O:" + user + L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") &&
        create_directory(root, initial.value) && create_directory(parent) && create_directory(anchor_path) &&
        create_directory(other_path) && sentinel(marker, true));
    std::printf("EVIDENCE_ROOT=%ls\n", root.c_str());
    if (failed) return 1;
    fastfs_mount_directory_identity_v1 identity{}, other_identity{};
    Descriptor before;
    check("capture anchor identity and initial security",
        fastfs::contracts::capture_mount_directory_identity(anchor_path, &identity, &error) &&
        fastfs::contracts::capture_mount_directory_identity(other_path, &other_identity, &error) && before.read(anchor_path));
    if (failed) return 1;
    const auto before_text = security_text(before.value);
    CarrierNamespaceAnchor anchor;
    CarrierNamespacePathPlan plan, second;
    const auto id = mount_id(1);
    check("unopened anchor cannot plan", !anchor.plan(user, provider, 2, id, &plan, &error));
    check("wrong real directory identity rejected", !anchor.open(anchor_path, other_identity, &error));
    check("absent identity rejected", !anchor.open(anchor_path, {}, &error));
    auto bad_identity = identity;
    bad_identity.struct_size += 4;
    check("oversized identity rejected", !anchor.open(anchor_path, bad_identity, &error));
    bad_identity = identity; bad_identity.file_id[15] ^= 1;
    check("high file ID byte participates", !anchor.open(anchor_path, bad_identity, &error));
    bad_identity = identity; ++bad_identity.abi_version;
    check("unknown identity ABI rejected", !anchor.open(anchor_path, bad_identity, &error));
    check("ambiguous and remote paths rejected",
        !anchor.open(anchor_path + L"\\..\\anchor", identity, &error) &&
        !anchor.open(L"\\\\server\\share\\anchor", identity, &error));
    check("pin complete real directory chain", anchor.open(anchor_path, identity, &error));
    check("anchor and parent DELETE opens blocked while pinned",
        open_result(anchor_path, DELETE) == ERROR_SHARING_VIOLATION &&
        open_result(parent, DELETE) == ERROR_SHARING_VIOLATION);
    check("derive isolated user and mount paths",
        anchor.plan(user, provider, 2, id, &plan, &error) &&
        anchor.plan(other, provider, 2, mount_id(2), &second, &error) &&
        plan.anchor == anchor_path && plan.user_root == anchor_path + L"\\" + user &&
        plan.mount_root == plan.user_root + L"\\mounts" &&
        plan.leaf == plan.mount_root + L"\\0102030405060708090a0b0c0d0e0f10" &&
        plan.user_root != second.user_root && plan.leaf != second.leaf);
    auto zero = id; std::memset(zero.bytes, 0, sizeof(zero.bytes));
    check("unknown version and zero mount rejected with empty output",
        !anchor.plan(user, provider, 1, id, &second, &error) && second.leaf.empty() &&
        !anchor.plan(user, provider, 3, id, &second, &error) &&
        !anchor.plan(user, provider, 2, zero, &second, &error));
    auto tampered = plan; tampered.leaf = other_path;
    check("plan path tamper rejected before ACL gate", !anchor.validate_anchor(tampered, user, provider, &error) &&
        error == "namespace plan binding mismatch");
    tampered = plan; tampered.anchor_identity = other_identity;
    check("plan identity tamper rejected", !anchor.validate_anchor(tampered, user, provider, &error) &&
        error == "namespace plan binding mismatch");
    check("independent expected user binds returned plan", !anchor.validate_anchor(plan, other, provider, &error) &&
        error == "namespace plan binding mismatch");
    tampered = plan; tampered.provider_sid = L"S-1-5-80-1-2-3-4-5";
    check("provider field tamper rejected", !anchor.validate_anchor(tampered, user, provider, &error) &&
        error == "namespace plan binding mismatch");
    check("ordinary anchor planning does not imply anchor admission",
        !anchor.validate_anchor(plan, user, provider, &error) &&
        error == "namespace owner/protected DACL does not match role");
    check("planning creates no namespace", GetFileAttributesW(plan.user_root.c_str()) == INVALID_FILE_ATTRIBUTES &&
        GetLastError() == ERROR_FILE_NOT_FOUND);

    const auto leaf = root + L"\\leaf-role";
    Descriptor actual_leaf;
    check("fresh leaf accepts exact role descriptor",
        create_directory(leaf, leaf_sd.data()) && actual_leaf.read(leaf) &&
        validate_carrier_namespace_security(CarrierNamespaceRole::Leaf, user, provider, actual_leaf.value, &error));
    check("ordinary reader can inspect leaf; cannot add file/directory",
        open_result(leaf, READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY) == ERROR_SUCCESS &&
        open_result(leaf, FILE_ADD_FILE) == ERROR_ACCESS_DENIED &&
        open_result(leaf, FILE_ADD_SUBDIRECTORY) == ERROR_ACCESS_DENIED);
    const auto parent_link = root + L"\\parent-link", leaf_link = root + L"\\leaf-link";
    check("create two fresh junction rejection fixtures", junction(parent_link, parent) && junction(leaf_link, anchor_path));
    CarrierNamespaceAnchor rejected;
    check("reparse ancestor rejected", !rejected.open(parent_link + L"\\anchor", identity, &error) &&
        error == "namespace anchor chain contains reparse/non-directory component");
    check("reparse leaf rejected", !rejected.open(leaf_link, identity, &error) &&
        error == "namespace anchor chain contains reparse/non-directory component");
    const auto denied_parent = root + L"\\denied-parent", reachable_child = denied_parent + L"\\child";
    Descriptor denied;
    fastfs_mount_directory_identity_v1 reachable_identity{};
    check("create fresh parent denying list and independently readable child",
        denied.parse(L"O:" + user + L"D:P(D;;0x1;;;" + user + L")(A;;FA;;;" + user + L")") &&
        create_directory(denied_parent, denied.value) && create_directory(reachable_child, initial.value) &&
        fastfs::contracts::capture_mount_directory_identity(reachable_child, &reachable_identity, &error) &&
        open_result(reachable_child, READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY) == ERROR_SUCCESS);
    check("inaccessible parent rejects directly readable child",
        !rejected.open(reachable_child, reachable_identity, &error) &&
        error == "namespace component open failed; win32=5");
    Descriptor after; fastfs_mount_directory_identity_v1 observed{};
    check("rejection preserves nonempty anchor identity/security/content",
        after.read(anchor_path) && security_text(after.value) == before_text && !before_text.empty() &&
        fastfs::contracts::capture_mount_directory_identity(anchor_path, &observed, &error) &&
        fastfs_mount_directory_identity_v1_equal(&observed, &identity) && sentinel(marker, false));
    anchor.reset();
    check("reset releases parent pin and invalidates old plan",
        open_result(parent, DELETE) == ERROR_SUCCESS && !anchor.validate_anchor(plan, user, provider, &error));
    std::printf("RESULT %u PASS / %u FAIL; ordinary token; no Service/bootstrap/provider admission\n", passed, failed);
    return failed ? 1 : 0;
}
