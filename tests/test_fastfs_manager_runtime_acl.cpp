/**
 * FA10 收口专项：Manager runtime 根的 owner/DACL 门禁回归。
 *
 * FA06.07 的启动恢复门禁要求 runtime 根的 owner 是当前用户，且 DACL 不含其它用户的
 * 写 ACE。根目录若按父目录**继承** ACL（共享工作目录常见 Everyone:F、
 * Authenticated Users:M），恢复路径会 fail closed，ManagerHost::start() 随之失败，
 * 所有依赖 Manager 启动的隔离测试一起变红。
 *
 * 本专项断言三件事：
 * - 新建 runtime 根写显式受保护 DACL：owner=当前用户，安全主体只有
 *   当前用户 / SYSTEM / Administrators，并保留 OI|CI 继承位；
 * - 该根能通过**真实**恢复门禁（recover_all_manager_mount_request_records）；
 * - 已存在的根**不被修复**：被改成宽松 DACL 的既有根仍被门禁拒绝，
 *   保留"根被替换/篡改"的 fail closed 语义。
 *
 * 只使用构建树下的唯一临时目录，不连接 SCM / 固定 Service pipe / Worker。
 */

#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_runtime.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
    std::fflush(stdout);                                                  \
} while (0)

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    const std::wstring path(buffer, length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

bool ensure_directory(const std::wstring &path)
{
    if (path.empty()) return false;
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return true;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

/* 写入显式受保护 DACL。owner 保持创建者（当前用户），不改写。 */
bool set_directory_dacl(const std::wstring &path, const std::wstring &sddl)
{
    if (path.empty() || sddl.empty()) return false;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr) == FALSE ||
        descriptor == nullptr) {
        return false;
    }
    BOOL dacl_present = FALSE;
    PACL dacl = nullptr;
    BOOL defaulted = FALSE;
    const bool extracted =
        GetSecurityDescriptorDacl(descriptor, &dacl_present, &dacl, &defaulted) != FALSE &&
        dacl_present != FALSE && dacl != nullptr;
    DWORD result = ERROR_INVALID_PARAMETER;
    if (extracted) {
        result = SetNamedSecurityInfoW(
            const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, dacl, nullptr);
    }
    LocalFree(descriptor);
    return result == ERROR_SUCCESS;
}

struct AclSummary final {
    bool readable = false;
    bool owner_is_current_user = false;
    bool protected_dacl = false;
    bool foreign_write_ace = false;   /* 其它主体持有写权限 */
    uint32_t ace_count = 0;
};

/*
 * 与 FA06.07 门禁同口径：owner 必须是当前用户；任何 ACCESS_ALLOWED 且带写位的
 * ACE，其主体必须是当前用户 / SYSTEM / Administrators，否则视为不安全。
 */
AclSummary read_acl_summary(const std::wstring &path,
                            const std::vector<uint8_t> &user_sid)
{
    AclSummary summary;
    HANDLE directory = CreateFileW(path.c_str(),
        FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (directory == INVALID_HANDLE_VALUE) return summary;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL acl = nullptr;
    if (GetSecurityInfo(directory, SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &acl, nullptr, &descriptor) == ERROR_SUCCESS &&
        owner != nullptr && acl != nullptr && descriptor != nullptr) {
        summary.readable = true;
        summary.owner_is_current_user =
            EqualSid(owner, const_cast<uint8_t *>(user_sid.data())) != FALSE;
        SECURITY_DESCRIPTOR_CONTROL control{};
        DWORD revision = 0;
        if (GetSecurityDescriptorControl(descriptor, &control, &revision)) {
            summary.protected_dacl = (control & SE_DACL_PROTECTED) != 0;
        }
        summary.ace_count = acl->AceCount;
        GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                                 FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
        constexpr DWORD writes = FILE_WRITE_DATA | FILE_APPEND_DATA |
            FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE |
            WRITE_DAC | WRITE_OWNER;
        for (DWORD index = 0; index < acl->AceCount; ++index) {
            void *raw = nullptr;
            if (!GetAce(acl, index, &raw) || raw == nullptr) continue;
            const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
            if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
            PSID sid = const_cast<DWORD *>(&ace->SidStart);
            if (!IsValidSid(sid)) continue;
            DWORD mask = ace->Mask;
            MapGenericMask(&mask, &mapping);
            const bool user =
                EqualSid(sid, const_cast<uint8_t *>(user_sid.data())) != FALSE;
            if ((mask & writes) && !user &&
                !IsWellKnownSid(sid, WinLocalSystemSid) &&
                !IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) {
                summary.foreign_write_ace = true;
            }
        }
    }
    if (descriptor != nullptr) LocalFree(descriptor);
    CloseHandle(directory);
    return summary;
}

struct ScopedEnvironment final {
    std::wstring name;
    std::wstring previous;
    bool had_previous = false;

    explicit ScopedEnvironment(const wchar_t *variable) : name(variable)
    {
        wchar_t buffer[32768] = {};
        SetLastError(ERROR_SUCCESS);
        const DWORD length = GetEnvironmentVariableW(
            name.c_str(), buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
        if (length != 0 && length < sizeof(buffer) / sizeof(buffer[0])) {
            previous.assign(buffer, length);
            had_previous = true;
        }
    }
    ~ScopedEnvironment()
    {
        SetEnvironmentVariableW(name.c_str(),
                                had_previous ? previous.c_str() : nullptr);
    }
    void set(const std::wstring &value)
    {
        SetEnvironmentVariableW(name.c_str(), value.c_str());
    }
};

fastfs::manager::ManagerRuntimePaths runtime_paths_for(const std::wstring &root)
{
    fastfs::manager::ManagerRuntimePaths paths;
    paths.root = root;
    paths.sessions_root = root + L"\\sessions";
    paths.manager_state_path = root + L"\\manager.json";
    return paths;
}

} // namespace

int main()
{
    using fastfs::manager::ManagerMountRequestRecovery;
    using fastfs::manager::ManagerRuntimePaths;
    using fastfs::manager::UserSessionIdentity;

    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("==== FA10 Manager runtime 根 ACL 门禁回归 ====\n");

    UserSessionIdentity identity;
    if (!fastfs::manager::capture_current_user_session(&identity)) {
        std::printf("  FAIL: 无法捕获当前用户 identity\n");
        return 1;
    }

    const std::wstring module_dir = module_directory();
    const std::wstring base = module_dir + L"\\test-work\\fa10-mgr-acl-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring permissive = base + L"\\permissive";
    CHECK("建立唯一临时根", ensure_directory(base) && ensure_directory(permissive));

    /*
     * 宽松父目录：显式给 Everyone/BUILTIN\Users 完全控制，并带 OI|CI，
     * 使"按父目录继承 ACL"的子目录同样是宽松的——这正是共享工作目录的形状。
     */
    const std::wstring permissive_sddl =
        L"O:" + identity.user_sid_text +
        L"D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;BU)(A;OICI;FA;;;SY)";
    CHECK("父目录设置为宽松 DACL",
          set_directory_dacl(permissive, permissive_sddl));

    ScopedEnvironment runtime_root_env(L"FASTFS_MANAGER_RUNTIME_ROOT");

    /* --- 情形 A：新建根必须写显式受保护 DACL，并通过真实恢复门禁 --- */
    const std::wstring fresh_root = permissive + L"\\rt-new";
    runtime_root_env.set(fresh_root);
    ManagerRuntimePaths fresh_paths = runtime_paths_for(fresh_root);
    std::string error;
    const bool fresh_ok =
        fastfs::manager::ensure_manager_runtime_paths(fresh_paths, &error);
    CHECK("新建 runtime 根成功", fresh_ok);
    if (!fresh_ok) std::printf("    error: %s\n", error.c_str());

    const AclSummary fresh_summary = read_acl_summary(fresh_root, identity.user_sid);
    CHECK("新建根可读 DACL", fresh_summary.readable);
    CHECK("新建根 owner 是当前用户", fresh_summary.owner_is_current_user);
    CHECK("新建根 DACL 受保护（不继承父目录）", fresh_summary.protected_dacl);
    CHECK("新建根不含其它主体的写 ACE", !fresh_summary.foreign_write_ace);
    CHECK("sessions 目录已建立",
          ensure_directory(fresh_paths.sessions_root) &&
          GetFileAttributesW(fresh_paths.sessions_root.c_str()) !=
              INVALID_FILE_ATTRIBUTES);

    ManagerMountRequestRecovery recovery;
    std::string recovery_error;
    const fastfs_status_t recovery_status =
        fastfs::manager::recover_all_manager_mount_request_records(
            fresh_paths, identity, &recovery, &recovery_error);
    CHECK("新建根通过真实恢复门禁", recovery_status == FASTFS_STATUS_OK);
    if (recovery_status != FASTFS_STATUS_OK) {
        std::printf("    error: %s\n", recovery_error.c_str());
    }

    /* --- 情形 B：已存在的宽松根不被修复，且仍被门禁拒绝 --- */
    const std::wstring tampered_root = permissive + L"\\rt-tampered";
    CHECK("建立已存在的宽松根",
          ensure_directory(tampered_root) &&
          set_directory_dacl(tampered_root, permissive_sddl));
    runtime_root_env.set(tampered_root);
    ManagerRuntimePaths tampered_paths = runtime_paths_for(tampered_root);
    const bool tampered_ensure =
        fastfs::manager::ensure_manager_runtime_paths(tampered_paths, &error);
    CHECK("已存在的根不被判为路径错误", tampered_ensure);
    const AclSummary tampered_summary =
        read_acl_summary(tampered_root, identity.user_sid);
    CHECK("已存在的宽松根未被静默修复", tampered_summary.foreign_write_ace);

    ManagerMountRequestRecovery tampered_recovery;
    std::string tampered_error;
    const fastfs_status_t tampered_status =
        fastfs::manager::recover_all_manager_mount_request_records(
            tampered_paths, identity, &tampered_recovery, &tampered_error);
    CHECK("被篡改的既有根仍被恢复门禁拒绝",
          tampered_status != FASTFS_STATUS_OK);

    std::printf("==== FA10 Manager runtime 根 ACL 门禁: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
