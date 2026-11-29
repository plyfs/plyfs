// SHARE-145：真实 Windows ACL/文件操作专项。仅当前普通令牌和唯一临时目录，
// 不连接 SCM/固定 pipe，不递归删除证据；管理员运行不能代表普通读者验证。
#include "runtime/security/readonly_mount_root.h"
#include <aclapi.h>
#include <sddl.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {
unsigned passed = 0, failed = 0;
void check(const char *label, bool ok)
{
    std::printf("%s %s (win32=%lu)\n", ok ? "PASS" : "FAIL", label, GetLastError());
    ok ? ++passed : ++failed;
}
std::wstring user_sid()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD bytes = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
    std::vector<unsigned char> buffer(bytes);
    const bool ok = GetTokenInformation(token, TokenUser, buffer.data(), bytes, &bytes) != FALSE;
    CloseHandle(token);
    LPWSTR string = nullptr;
    if (!ok || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid, &string)) return {};
    std::wstring result = string;
    LocalFree(string);
    return result;
}
bool set_acl(const std::wstring &path, const std::wstring &sddl)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    PACL acl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    const bool ok = GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted) &&
        SetNamedSecurityInfoW(const_cast<wchar_t *>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
    LocalFree(sd);
    return ok;
}
std::wstring dacl_text(const std::wstring &path)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(const_cast<wchar_t *>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS) return {};
    LPWSTR text = nullptr;
    std::wstring result;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
        DACL_SECURITY_INFORMATION, &text, nullptr)) { result = text; LocalFree(text); }
    LocalFree(sd);
    return result;
}
DWORD effective(const std::wstring &path, const std::wstring &sid_text)
{
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(sid_text.c_str(), &sid)) return 0;
    PSECURITY_DESCRIPTOR sd = nullptr;
    PACL acl = nullptr;
    DWORD access = 0;
    if (GetNamedSecurityInfoW(const_cast<wchar_t *>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr, &sd) == ERROR_SUCCESS) {
        TRUSTEE_W trustee{};
        BuildTrusteeWithSidW(&trustee, sid);
        if (GetEffectiveRightsFromAclW(acl, &trustee, &access) != ERROR_SUCCESS) access = 0;
        LocalFree(sd);
    }
    LocalFree(sid);
    return access;
}
std::wstring service_sid()
{
    unsigned char sid[SECURITY_MAX_SID_SIZE]{};
    LPWSTR text = nullptr;
    HMODULE advapi = GetModuleHandleW(L"advapi32.dll");
    if (!advapi) advapi = LoadLibraryW(L"advapi32.dll");
    using DeriveFn = DWORD(WINAPI *)(LPCWSTR, PSID, DWORD *);
    auto *derive = advapi ? reinterpret_cast<DeriveFn>(
        GetProcAddress(advapi, "DeriveServiceSidFromNameW")) : nullptr;
    DWORD sz = sizeof(sid);
    if (derive && derive(L"PlyFS", sid, &sz) == ERROR_SUCCESS && ConvertSidToStringSidW(sid, &text)) {
        std::wstring result = text;
        LocalFree(text);
        return result;
    }
    DWORD bytes = SECURITY_MAX_SID_SIZE, domain_length = 256;
    wchar_t domain[256]{};
    SID_NAME_USE use{};
    if (!LookupAccountNameW(nullptr, L"NT SERVICE\\PlyFS", sid, &bytes,
        domain, &domain_length, &use) || !ConvertSidToStringSidW(sid, &text)) return {};
    std::wstring result = text;
    LocalFree(text);
    return result;
}
bool can_open(const std::wstring &path, DWORD access)
{
    HANDLE file = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    CloseHandle(file);
    return true;
}
bool create_with_acl(const std::wstring &path, const std::wstring &sddl)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd, FALSE};
    const bool ok = CreateDirectoryW(path.c_str(), &attributes) != FALSE;
    LocalFree(sd);
    return ok;
}
std::string utf8(const std::wstring &path)
{
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
        static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string result(size, '\0');
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
        static_cast<int>(path.size()), result.data(), size, nullptr, nullptr) ? result : std::string{};
}
} // namespace

int main()
{
    BOOL admin = FALSE;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID administrators = nullptr;
    AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &administrators);
    if (administrators) { CheckTokenMembership(nullptr, administrators, &admin); FreeSid(administrators); }
    if (admin) { std::puts("SKIP: ordinary reader token required"); return 77; }
    wchar_t temp[32768]{};
    const DWORD length = GetTempPathW(32768, temp);
    const std::wstring root = length && length < 32768 ? std::wstring(temp, length) +
        L"fastfs-share145-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) : L"";
    const std::wstring user = user_sid(), provider = service_sid();
    const bool setup = !root.empty() && !user.empty() && !provider.empty() && CreateDirectoryW(root.c_str(), nullptr) &&
        set_acl(root, L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;FRFX;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    check("独立父目录具有普通用户写权限和 Users 读范围", setup);
    if (!setup) return 1;
    std::printf("EVIDENCE_ROOT=%ls\n", root.c_str());
    const std::wstring carrier_path = root + L"\\readonly";
    std::string error;
    fastfs::security::ReadonlyMountRoot carrier;
    const bool ready = carrier.open(carrier_path, true, false, &error);
    check("新根原子创建后通过严格 ACL 核查", ready);
    if (!ready) { std::printf("CARRIER_ERROR=%s\n", error.c_str()); return 1; }
    const DWORD data_write = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE;
    check("保留已有 Users 读权限而不是 caller-only 隔离", (effective(carrier_path, L"S-1-5-32-545") & FILE_GENERIC_READ) == FILE_GENERIC_READ);
    check("不凭空增加 Everyone 读权限", effective(carrier_path, L"S-1-1-0") == 0);
    check("固定 Service SID 保留 provider 数据写权限", (effective(carrier_path, provider) & data_write) == data_write);
    // GetEffectiveRightsFromAcl 会合并用户的 Administrators 组；它不代表
    // UAC 普通令牌中 deny-only 的组状态，因此这里用实际 token 打开验证。
    check("当前普通令牌没有根的数据写权限", !can_open(carrier_path, data_write));
    check("普通读者实际可读取目录", can_open(carrier_path, FILE_GENERIC_READ));
    check("挂载控制者仍能打开 WRITE_DAC", can_open(carrier_path, WRITE_DAC | READ_CONTROL));
    HANDLE created = CreateFileW((carrier_path + L"\\native.txt").c_str(), GENERIC_WRITE,
        0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    check("原生 CREATE_NEW 实际拒绝且无文件残留", created == INVALID_HANDLE_VALUE &&
        GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesW((carrier_path + L"\\native.txt").c_str()) == INVALID_FILE_ATTRIBUTES);
    if (created != INVALID_HANDLE_VALUE) CloseHandle(created);
    check("原生创建子目录实际拒绝", !CreateDirectoryW((carrier_path + L"\\native-dir").c_str(), nullptr) && GetLastError() == ERROR_ACCESS_DENIED);
    check("根目录不可被替换/删除（路径锚点仍存活）", !MoveFileExW(carrier_path.c_str(), (root + L"\\replacement").c_str(), 0));
    check("同一根重新核查有效", carrier.revalidate(&error));
    fastfs::security::ReadonlyMountRoot no_provider;
    check("普通读者不能冒充有写权限的 provider", !no_provider.open(carrier_path, false, true, &error));
    const std::wstring before = dacl_text(carrier_path);
    fastfs::security::ReadonlyMountRoot reopened;
    check("恢复入口重新接受同一原生只读根", reopened.open(carrier_path, false, false, &error));
    check("恢复核查不修改已有 ACL", before == dacl_text(carrier_path));
    reopened.reset();
    // FA07.09：只在全新夹具中拒绝祖先枚举，leaf 本身仍可读；不修改真实 profile/carrier。
    const std::wstring blocked_parent = root + L"\\ancestor-\u8bca\u65ad";
    const std::wstring readable_leaf = blocked_parent + L"\\readonly-leaf";
    const bool blocked_ready = create_with_acl(blocked_parent,
        L"D:P(D;;0x1;;;" + user + L")(A;OICI;FA;;;" + user +
        L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") &&
        create_with_acl(readable_leaf, L"D:P(A;OICI;FRFXWDWO;;;" + user +
        L")(A;OICI;FA;;;" + provider + L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    const std::wstring parent_before = dacl_text(blocked_parent), leaf_before = dacl_text(readable_leaf);
    check("隔离拒绝祖先枚举但 leaf 直接读取仍成功", blocked_ready &&
        can_open(readable_leaf, READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY));
    fastfs::security::ReadonlyMountRoot blocked;
    error.clear();
    const bool blocked_rejected = blocked_ready && !blocked.open(readable_leaf, false, false, &error);
    std::printf("ANCESTOR_DIAGNOSTIC=%s\n", error.c_str());
    check("载体拒绝定位首个祖先及准确 UTF-8 路径和 Win32 5", blocked_rejected &&
        error.find("stage=ancestor_open; win32=5; path=" + utf8(blocked_parent)) != std::string::npos);
    check("祖先拒绝后两级 DACL 与目录均保留", !parent_before.empty() && !leaf_before.empty() &&
        parent_before == dacl_text(blocked_parent) && leaf_before == dacl_text(readable_leaf) &&
        GetFileAttributesW(blocked_parent.c_str()) != INVALID_FILE_ATTRIBUTES &&
        GetFileAttributesW(readable_leaf.c_str()) != INVALID_FILE_ATTRIBUTES);
    fastfs_mount_directory_identity_v1 blocked_identity{};
    check("祖先打开失败不留下已 pin 载体身份", !blocked.directory_identity(&blocked_identity));
    const std::wstring absent_leaf = root + L"\\missing-leaf";
    error.clear();
    const bool absent_rejected = !blocked.open(absent_leaf, false, false, &error);
    check("缺失 leaf 与祖先失败分阶段且不创建目录", absent_rejected &&
        error.find("stage=root_open; win32=2; path=" + utf8(absent_leaf)) != std::string::npos &&
        GetFileAttributesW(absent_leaf.c_str()) == INVALID_FILE_ATTRIBUTES);
    const std::wstring writable = root + L"\\existing-writable";
    const bool writable_created = CreateDirectoryW(writable.c_str(), nullptr) != FALSE;
    const std::wstring writable_acl = dacl_text(writable);
    fastfs::security::ReadonlyMountRoot existing;
    check("已有可写目录明确拒绝", writable_created && !existing.open(writable, true, false, &error));
    check("拒绝后已有目录的 DACL 原样保留", !writable_acl.empty() && writable_acl == dacl_text(writable));
    check("已有可写目录的数据权限仍由 OS 管理", can_open(writable, FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY));
    HANDLE native = CreateFileW((writable + L"\\ordinary.txt").c_str(), GENERIC_WRITE,
        0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    check("显式可写目录不受只读核查副作用影响", native != INVALID_HANDLE_VALUE);
    if (native != INVALID_HANDLE_VALUE) CloseHandle(native);
    const std::wstring mixed = root + L"\\readonly-with-writable-child";
    const std::wstring mixed_file = mixed + L"\\private-override.txt";
    bool mixed_ready = CreateDirectoryW(mixed.c_str(), nullptr) != FALSE;
    HANDLE mixed_handle = mixed_ready ? CreateFileW(mixed_file.c_str(), GENERIC_WRITE,
        0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr) : INVALID_HANDLE_VALUE;
    mixed_ready = mixed_ready && mixed_handle != INVALID_HANDLE_VALUE;
    if (mixed_handle != INVALID_HANDLE_VALUE) CloseHandle(mixed_handle);
    mixed_ready = mixed_ready && set_acl(mixed_file, L"D:P(A;;FA;;;" + user + L")") &&
        set_acl(mixed, L"D:P(A;OICI;FRFXWDWO;;;" + user +
            L")(A;OICI;FA;;;" + provider + L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    const std::wstring mixed_acl = dacl_text(mixed_file);
    check("已有根只读也不能漏掉子项的独立可写 ACL", mixed_ready &&
        !existing.open(mixed, false, false, &error));
    check("子项核查失败不改写私有 DACL", !mixed_acl.empty() && mixed_acl == dacl_text(mixed_file));
    const std::wstring null_acl = root + L"\\null-dacl";
    const bool null_ready = CreateDirectoryW(null_acl.c_str(), nullptr) &&
        SetNamedSecurityInfoW(const_cast<wchar_t *>(null_acl.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
    const std::wstring null_before = dacl_text(null_acl);
    check("已有 NULL DACL 明确拒绝，不当作空只读 ACL", null_ready && !existing.open(null_acl, false, false, &error));
    check("NULL DACL 拒绝后权限保持不变", !null_before.empty() && null_before == dacl_text(null_acl));
    // 用原生 ACL 管理权改变权限，模拟恢复前外部变化；重验必须拒绝，不修复回旧 ACL。
    check("ACL 管理者能按 Windows 规则主动调整权限", set_acl(carrier_path,
        L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;FA;;;" + provider + L")"));
    const std::wstring changed = dacl_text(carrier_path);
    check("运行边界重验拒绝后来变成可写的根", !carrier.revalidate(&error));
    check("恢复入口拒绝变更后的可写根", !existing.open(carrier_path, false, false, &error));
    check("恢复失败不静默覆盖外部 ACL 修改", changed == dacl_text(carrier_path));
    std::wstring parent;
    check("拒绝 dotdot/ADS/UNC/盘符根及尾部歧义路径",
        !fastfs::security::readonly_mount_parent(L"C:\\a\\..\\b", &parent) &&
        !fastfs::security::readonly_mount_parent(L"C:\\a:stream", &parent) &&
        !fastfs::security::readonly_mount_parent(L"\\\\server\\share\\root", &parent) &&
        !fastfs::security::readonly_mount_parent(L"C:\\", &parent) &&
        !fastfs::security::readonly_mount_parent(L"C:\\ambiguous.\\root", &parent));
    std::printf("==== SHARE-145 readonly carrier: %u/%u PASS ====\n", passed, passed + failed);
    return failed ? 1 : 0;
}
