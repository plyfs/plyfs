// FA10 OBS-02：机器级挂载审计策略 + reparse 三态 + 数量/深度分场景专项；
// 第 2 票：per-mount reparse 策略覆盖（wire flag bit 4/5）。
// 仅当前普通令牌与一个唯一临时目录；不连接 SCM/固定 pipe，不递归删除证据。
#include "contracts/fastfs_runtime_contract.h"
#include "runtime/manager/manager_protocol.h"
#include "runtime/security/mount_policy.h"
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

std::string collected_warnings;
void collect_warning(const std::string &message)
{
    collected_warnings += message;
    collected_warnings += '\n';
}

fastfs_runtime_id make_runtime_id(uint8_t seed)
{
    fastfs_runtime_id id;
    fastfs_runtime_id_init(&id);
    for (size_t index = 0; index != sizeof(id.bytes); ++index) {
        id.bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
    return id;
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

// 只读载体可接受的 DACL：Users 读、provider/系统/管理员全权。普通用户只保留读
// 范围，因此夹具必须在收紧 ACL 之前把子项建好。
std::wstring readonly_sddl(const std::wstring &user, const std::wstring &provider)
{
    return L"D:P(A;OICI;FRFX;;;" + user + L")(A;OICI;FA;;;" + provider +
        L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
}

// 普通用户可写的父目录：用于在其下建立夹具。
std::wstring writable_sddl(const std::wstring &user)
{
    return L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;FRFX;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
}

bool create_dir_with_acl(const std::wstring &path, const std::wstring &sddl)
{
    if (!CreateDirectoryW(path.c_str(), nullptr)) return false;
    return set_acl(path, sddl);
}

std::wstring make_temp_root()
{
    static unsigned counter = 0;
    wchar_t temp[32768]{};
    const DWORD length = GetTempPathW(32768, temp);
    if (!length || length >= 32768) return {};
    return std::wstring(temp, length) + L"fastfs-policy-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(counter++);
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

    using fastfs::security::MountAuditPolicy;
    using fastfs::security::ReparsePolicy;
    using fastfs::security::ReadonlyMountRoot;

    check("默认策略为 warn / 不限条目 / 深度 64 / 阈值 10000",
        fastfs::security::mount_audit_policy().reparse == ReparsePolicy::kWarn &&
        fastfs::security::mount_audit_policy().max_existing_entries == 0 &&
        fastfs::security::mount_audit_policy().max_scan_depth == 64 &&
        fastfs::security::mount_audit_policy().warn_entry_threshold == 10000);
    check("三态名称稳定", !std::strcmp(fastfs::security::reparse_policy_name(ReparsePolicy::kFail), "fail") &&
        !std::strcmp(fastfs::security::reparse_policy_name(ReparsePolicy::kWarn), "warn") &&
        !std::strcmp(fastfs::security::reparse_policy_name(ReparsePolicy::kIgnore), "ignore"));

    // ---- 第 2 票：per-mount wire flag 解析 ----
    {
        using fastfs::security::reparse_policy_from_mount_flags;
        ReparsePolicy parsed = ReparsePolicy::kWarn;
        check("未指定策略：解析返回 false（用机器级默认）",
            !reparse_policy_from_mount_flags(0, &parsed));
        check("flag=fail 解析为 fail",
            reparse_policy_from_mount_flags(
                FASTFS_MOUNT_FLAG_REPARSE_POLICY_FAIL, &parsed) &&
            parsed == ReparsePolicy::kFail);
        check("flag=warn 解析为 warn",
            reparse_policy_from_mount_flags(
                FASTFS_MOUNT_FLAG_REPARSE_POLICY_WARN, &parsed) &&
            parsed == ReparsePolicy::kWarn);
        check("flag=ignore 解析为 ignore",
            reparse_policy_from_mount_flags(
                FASTFS_MOUNT_FLAG_REPARSE_POLICY_IGNORE, &parsed) &&
            parsed == ReparsePolicy::kIgnore);
        check("shared-base 路径不接受 per-mount 覆盖，一律 fail",
            reparse_policy_from_mount_flags(
                FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION |
                    FASTFS_MOUNT_FLAG_REPARSE_POLICY_IGNORE, &parsed) &&
            parsed == ReparsePolicy::kFail);
        check("flag 编码与解码自洽",
            fastfs_mount_flags_reparse_policy(
                FASTFS_MOUNT_FLAG_REPARSE_POLICY_FAIL) == 1 &&
            fastfs_mount_flags_reparse_policy(
                FASTFS_MOUNT_FLAG_REPARSE_POLICY_WARN) == 2 &&
            fastfs_mount_flags_reparse_policy(
                FASTFS_MOUNT_FLAG_REPARSE_POLICY_IGNORE) == 3 &&
            fastfs_mount_flags_reparse_policy(0) == 0);
    }

    // ---- 第 2 票：4 处 flag 白名单接受策略位，且旧记录（flags=0）仍合法 ----
    {
        const uint64_t policy_flags = FASTFS_MOUNT_FLAG_READ_ONLY |
            FASTFS_MOUNT_FLAG_REPARSE_POLICY_IGNORE;
        fastfs_mount_request request;
        std::memset(&request, 0, sizeof(request));
        request.struct_size = static_cast<uint32_t>(sizeof(request));
        request.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        request.request_key.struct_size =
            static_cast<uint32_t>(sizeof(request.request_key));
        request.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        request.request_key.client_id = make_runtime_id(0x10);
        request.request_key.request_id = make_runtime_id(0x11);
        fastfs_wire_span_init(&request.source, sizeof(request), 1);
        fastfs_wire_span_init(&request.mount_point, sizeof(request) + 1, 1);
        fastfs_wire_span_init(&request.upper_path, 0, 0);
        request.flags = policy_flags;
        check("mount request 白名单接受 per-mount 策略位",
            fastfs_mount_request_is_valid(&request, sizeof(request) + 2) != 0);
        fastfs_manager_mount_request manager_request;
        fastfs_manager_mount_request_init(&manager_request);
        manager_request.request_key.struct_size =
            static_cast<uint32_t>(sizeof(manager_request.request_key));
        manager_request.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        manager_request.request_key.client_id = make_runtime_id(0x12);
        manager_request.request_key.request_id = make_runtime_id(0x13);
        fastfs_wire_span_init(&manager_request.source, sizeof(manager_request), 1);
        fastfs_wire_span_init(&manager_request.mount_point,
            sizeof(manager_request) + 1, 1);
        fastfs_wire_span_init(&manager_request.upper_path, 0, 0);
        manager_request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        manager_request.flags = policy_flags;
        check("manager mount request 白名单接受 per-mount 策略位",
            fastfs_manager_mount_request_is_valid(
                &manager_request, sizeof(manager_request) + 2) != 0);
        fastfs_mount_request legacy;
        std::memset(&legacy, 0, sizeof(legacy));
        legacy.struct_size = static_cast<uint32_t>(sizeof(legacy));
        legacy.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        legacy.request_key.struct_size =
            static_cast<uint32_t>(sizeof(legacy.request_key));
        legacy.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        legacy.request_key.client_id = make_runtime_id(0x14);
        legacy.request_key.request_id = make_runtime_id(0x15);
        fastfs_wire_span_init(&legacy.source, sizeof(legacy), 1);
        fastfs_wire_span_init(&legacy.mount_point, sizeof(legacy) + 1, 1);
        fastfs_wire_span_init(&legacy.upper_path, 0, 0);
        legacy.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        check("旧记录 flags=0 仍合法（无需升 schema）",
            fastfs_mount_request_is_valid(&legacy, sizeof(legacy) + 2) != 0);
    }

    // ---- ini 解析：缺省键保持默认，未知值回退 warn ----
    {
        const std::wstring policy_dir = make_temp_root();
        CreateDirectoryW(policy_dir.c_str(), nullptr);
        const std::wstring policy_path = policy_dir + L"\\policy.ini";
        HANDLE file = CreateFileW(policy_path.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        const char *content =
            "; FastFS mount policy\r\n"
            "reparse_policy = fail\r\n"
            "max_existing_entries = 250\r\n"
            "max_scan_depth = 8\r\n"
            "warn_entry_threshold = 32\r\n";
        DWORD written = 0;
        const bool wrote = file != INVALID_HANDLE_VALUE &&
            WriteFile(file, content, static_cast<DWORD>(strlen(content)), &written, nullptr) != FALSE;
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        MountAuditPolicy parsed;
        const bool loaded = wrote &&
            fastfs::security::load_mount_audit_policy_from_file_for_test(policy_path, &parsed);
        check("ini 解析全部键", loaded &&
            parsed.reparse == ReparsePolicy::kFail &&
            parsed.max_existing_entries == 250 &&
            parsed.max_scan_depth == 8 &&
            parsed.warn_entry_threshold == 32);

        const std::wstring partial_path = policy_dir + L"\\partial.ini";
        HANDLE partial = CreateFileW(partial_path.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        const char *partial_content = "reparse_policy = ignore\r\n";
        if (partial != INVALID_HANDLE_VALUE) {
            WriteFile(partial, partial_content,
                static_cast<DWORD>(strlen(partial_content)), &written, nullptr);
            CloseHandle(partial);
        }
        MountAuditPolicy partial_parsed;
        const bool partial_loaded =
            fastfs::security::load_mount_audit_policy_from_file_for_test(
                partial_path, &partial_parsed);
        check("ini 缺省键保持默认", partial_loaded &&
            partial_parsed.reparse == ReparsePolicy::kIgnore &&
            partial_parsed.max_existing_entries == 0 &&
            partial_parsed.max_scan_depth == 64 &&
            partial_parsed.warn_entry_threshold == 10000);

        const std::wstring bad_path = policy_dir + L"\\bad.ini";
        HANDLE bad = CreateFileW(bad_path.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        const char *bad_content = "reparse_policy = whatever\r\nmax_scan_depth = notanumber\r\n";
        if (bad != INVALID_HANDLE_VALUE) {
            WriteFile(bad, bad_content, static_cast<DWORD>(strlen(bad_content)), &written, nullptr);
            CloseHandle(bad);
        }
        MountAuditPolicy bad_parsed;
        const bool bad_loaded = fastfs::security::load_mount_audit_policy_from_file_for_test(
            bad_path, &bad_parsed);
        check("ini 未知值回退安全默认", bad_loaded &&
            bad_parsed.reparse == ReparsePolicy::kWarn &&
            bad_parsed.max_scan_depth == 64);

        MountAuditPolicy restored;
        fastfs::security::set_mount_audit_policy_for_test(MountAuditPolicy{});
        (void)restored;
    }

    fastfs::security::set_policy_warning_sink(&collect_warning);

    const std::wstring root = make_temp_root();
    const std::wstring user = user_sid(), provider = service_sid();
    if (root.empty() || user.empty() || provider.empty() ||
        !create_dir_with_acl(root, writable_sddl(user))) {
        check("夹具父目录建立", false);
        return 1;
    }
    std::printf("EVIDENCE_ROOT=%ls\n", root.c_str());

    // ---- 数量：默认不限，超过阈值只告警 ----
    {
        const std::wstring carrier_path = root + L"\\count-unlimited";
        bool ready = false;
        ReadonlyMountRoot carrier;
        std::string error;
        MountAuditPolicy policy;
        policy.reparse = ReparsePolicy::kWarn;
        policy.max_existing_entries = 0;      // 不限
        policy.warn_entry_threshold = 8;      // 触发软告警
        fastfs::security::set_mount_audit_policy_for_test(policy);
        // 先用 allow_create 建立只读载体，再以可写身份临时补子项，最后收紧只读 ACL。
        ready = carrier.open(carrier_path, true, false, &error);
        if (ready) {
            ready = set_acl(carrier_path, writable_sddl(user));
            for (int i = 0; i < 12 && ready; ++i) {
                HANDLE file = CreateFileW((carrier_path + L"\\f" + std::to_wstring(i)).c_str(),
                    GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
                ready = file != INVALID_HANDLE_VALUE;
                if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
            }
            ready = ready && set_acl(carrier_path, readonly_sddl(user, provider));
        }
        check("建立只读载体", ready);
        collected_warnings.clear();
        ReadonlyMountRoot reopened;
        const bool ok = reopened.open(carrier_path, false, false, &error);
        check("默认不限：小载体不再被计数拒绝", ok);
        check("超阈值输出软告警", collected_warnings.find("audited") != std::string::npos);
        check("扫描计数可见", reopened.scanned_entries() >= 12);
    }

    // ---- 数量：显式配置上界时仍拒绝 ----
    {
        const std::wstring carrier_path = root + L"\\count-bounded";
        bool ready = false;
        ReadonlyMountRoot seed;
        std::string error;
        MountAuditPolicy policy;
        policy.reparse = ReparsePolicy::kFail;
        policy.max_existing_entries = 0;
        fastfs::security::set_mount_audit_policy_for_test(policy);
        ready = seed.open(carrier_path, true, false, &error);
        if (ready) {
            ready = set_acl(carrier_path, writable_sddl(user));
            for (int i = 0; i < 6 && ready; ++i) {
                HANDLE file = CreateFileW((carrier_path + L"\\f" + std::to_wstring(i)).c_str(),
                    GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
                ready = file != INVALID_HANDLE_VALUE;
                if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
            }
            ready = ready && set_acl(carrier_path, readonly_sddl(user, provider));
        }
        policy.max_existing_entries = 3;      // 显式收紧
        policy.reparse = ReparsePolicy::kFail;
        fastfs::security::set_mount_audit_policy_for_test(policy);
        ReadonlyMountRoot carrier;
        check("建立有界载体", ready);
        check("显式上界仍拒绝超量载体", !carrier.open(carrier_path, false, false, &error));
    }

    // ---- reparse 三态：载体子项 reparse ----
    {
        const std::wstring target = root + L"\\reparse-target";
        const std::wstring carrier_path = root + L"\\reparse-child";
        const std::wstring link = carrier_path + L"\\link";
        bool ready = create_dir_with_acl(target, writable_sddl(user));
        // 载体：先建立并补 junction 子项，再收紧只读 ACL。
        {
            ReadonlyMountRoot seed;
            std::string error;
            MountAuditPolicy open_policy;
            open_policy.reparse = ReparsePolicy::kWarn;
            open_policy.max_existing_entries = 0;
            fastfs::security::set_mount_audit_policy_for_test(open_policy);
            ready = ready && seed.open(carrier_path, true, false, &error);
        }
        if (ready) ready = set_acl(carrier_path, writable_sddl(user));
        // 用目录 junction（mklink /J）不依赖管理员；先建目标再建链接。
        if (ready) {
            std::wstring command = L"cmd /c mklink /J \"" + link + L"\" \"" + target + L"\" >nul";
            STARTUPINFOW si{sizeof(si)};
            PROCESS_INFORMATION pi{};
            std::vector<wchar_t> buffer(command.begin(), command.end());
            buffer.push_back(L'\0');
            ready = CreateProcessW(nullptr, buffer.data(), nullptr, nullptr, FALSE,
                CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi) != FALSE;
            if (ready) { WaitForSingleObject(pi.hProcess, 10000); DWORD code = 1;
                GetExitCodeProcess(pi.hProcess, &code); ready = code == 0;
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        }
        if (ready) ready = set_acl(carrier_path, readonly_sddl(user, provider));
        // target 必须是只读的：warn 跟随 target 后，target 要接受与其它条目
        // 完全相同的 DACL/可写审计。
        if (ready) ready = set_acl(target, readonly_sddl(user, provider));
        check("建立含 reparse 子项的载体", ready);

        MountAuditPolicy fail_policy;
        fail_policy.reparse = ReparsePolicy::kFail;
        fail_policy.max_existing_entries = 0;
        fastfs::security::set_mount_audit_policy_for_test(fail_policy);
        ReadonlyMountRoot fail_carrier;
        std::string error;
        const bool fail_rejected = !fail_carrier.open(carrier_path, false, false, &error);

        MountAuditPolicy warn_policy;
        warn_policy.reparse = ReparsePolicy::kWarn;
        warn_policy.max_existing_entries = 0;
        fastfs::security::set_mount_audit_policy_for_test(warn_policy);
        collected_warnings.clear();
        ReadonlyMountRoot warn_carrier;
        const bool warn_ok = warn_carrier.open(carrier_path, false, false, &error);
        check("fail 态：reparse 子项仍拒绝整单", fail_rejected);
        check("warn 态：reparse 子项跟随 target，不阻断并告警", warn_ok &&
            collected_warnings.find("followed a reparse child entry to its target") !=
                std::string::npos);

        // 第 2 票：per-mount 覆盖优先于机器级默认。
        {
            MountAuditPolicy machine_fail;
            machine_fail.reparse = ReparsePolicy::kFail;
            machine_fail.max_existing_entries = 0;
            fastfs::security::set_mount_audit_policy_for_test(machine_fail);
            collected_warnings.clear();
            ReadonlyMountRoot override_warn;
            std::string error;
            const int warn_value = static_cast<int>(ReparsePolicy::kWarn);
            const bool override_ok = override_warn.open(
                carrier_path, false, false, &error, false, &warn_value);
            check("per-mount 覆盖 warn 覆盖机器级 fail：不阻断并告警", override_ok &&
                collected_warnings.find("followed a reparse child entry to its target") !=
                    std::string::npos);

            MountAuditPolicy machine_warn;
            machine_warn.reparse = ReparsePolicy::kWarn;
            machine_warn.max_existing_entries = 0;
            fastfs::security::set_mount_audit_policy_for_test(machine_warn);
            collected_warnings.clear();
            ReadonlyMountRoot override_fail;
            const int fail_value = static_cast<int>(ReparsePolicy::kFail);
            const bool override_rejected = !override_fail.open(
                carrier_path, false, false, &error, false, &fail_value);
            check("per-mount 覆盖 fail 覆盖机器级 warn：仍拒绝整单",
                override_rejected);

            MountAuditPolicy machine_warn2;
            machine_warn2.reparse = ReparsePolicy::kWarn;
            machine_warn2.max_existing_entries = 0;
            fastfs::security::set_mount_audit_policy_for_test(machine_warn2);
            collected_warnings.clear();
            ReadonlyMountRoot no_override;
            const bool default_ok = no_override.open(
                carrier_path, false, false, &error);
            check("未指定覆盖时沿用机器级默认（warn）", default_ok &&
                collected_warnings.find("followed a reparse child entry to its target") !=
                    std::string::npos);
        }

        MountAuditPolicy ignore_policy;
        ignore_policy.reparse = ReparsePolicy::kIgnore;
        ignore_policy.max_existing_entries = 0;
        fastfs::security::set_mount_audit_policy_for_test(ignore_policy);
        collected_warnings.clear();
        ReadonlyMountRoot ignore_carrier;
        const bool ignore_ok = ignore_carrier.open(carrier_path, false, false, &error);
        check("ignore 态：跟随 target 但不报告（不跳过检查）",
            ignore_ok && collected_warnings.empty());
    }

    // ---- warn 跟随 target：target 的 DACL 安全线不放松 ----
    {
        const std::wstring writable_target = root + L"\\writable-target";
        const std::wstring carrier_path = root + L"\\writable-child";
        const std::wstring link = carrier_path + L"\\link";
        bool ready = create_dir_with_acl(writable_target, writable_sddl(user));
        {
            ReadonlyMountRoot seed;
            std::string error;
            MountAuditPolicy open_policy;
            open_policy.reparse = ReparsePolicy::kWarn;
            open_policy.max_existing_entries = 0;
            fastfs::security::set_mount_audit_policy_for_test(open_policy);
            ready = ready && seed.open(carrier_path, true, false, &error);
        }
        if (ready) ready = set_acl(carrier_path, writable_sddl(user));
        if (ready) {
            std::wstring command = L"cmd /c mklink /J \"" + link + L"\" \"" +
                writable_target + L"\" >nul";
            STARTUPINFOW si{sizeof(si)};
            PROCESS_INFORMATION pi{};
            std::vector<wchar_t> buffer(command.begin(), command.end());
            buffer.push_back(L'\0');
            ready = CreateProcessW(nullptr, buffer.data(), nullptr, nullptr, FALSE,
                CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi) != FALSE;
            if (ready) { WaitForSingleObject(pi.hProcess, 10000); DWORD code = 1;
                GetExitCodeProcess(pi.hProcess, &code); ready = code == 0;
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        }
        if (ready) ready = set_acl(carrier_path, readonly_sddl(user, provider));
        // target 保持可写 ACL（writable_sddl）
        check("建立指向可写 target 的 reparse 载体", ready);

        MountAuditPolicy warn_policy;
        warn_policy.reparse = ReparsePolicy::kWarn;
        warn_policy.max_existing_entries = 0;
        fastfs::security::set_mount_audit_policy_for_test(warn_policy);
        collected_warnings.clear();
        ReadonlyMountRoot carrier;
        std::string error;
        const bool rejected = !carrier.open(carrier_path, false, false, &error);
        check("warn 跟随 target：target 可写时仍拒绝（安全线不放松）", rejected);

        MountAuditPolicy ignore_policy;
        ignore_policy.reparse = ReparsePolicy::kIgnore;
        ignore_policy.max_existing_entries = 0;
        fastfs::security::set_mount_audit_policy_for_test(ignore_policy);
        collected_warnings.clear();
        ReadonlyMountRoot ignore_carrier;
        const bool ignore_rejected =
            !ignore_carrier.open(carrier_path, false, false, &error);
        check("ignore 只是不报告，仍拒绝可写 target（不是跳过检查）",
            ignore_rejected && collected_warnings.empty());
    }

    // ---- 深度：超深只告警不整单拒绝 ----
    {
        const std::wstring carrier_path = root + L"\\depth";
        std::wstring deep = carrier_path;
        bool ready = false;
        {
            ReadonlyMountRoot seed;
            std::string error;
            MountAuditPolicy open_policy;
            open_policy.reparse = ReparsePolicy::kWarn;
            open_policy.max_existing_entries = 0;
            fastfs::security::set_mount_audit_policy_for_test(open_policy);
            ready = seed.open(carrier_path, true, false, &error);
        }
        ready = ready && set_acl(carrier_path, writable_sddl(user));
        for (int i = 0; i < 5 && ready; ++i) {
            deep += L"\\d" + std::to_wstring(i);
            ready = CreateDirectoryW(deep.c_str(), nullptr) != FALSE;
        }
        ready = ready && set_acl(carrier_path, readonly_sddl(user, provider));
        check("建立超深载体", ready);
        MountAuditPolicy policy;
        policy.reparse = ReparsePolicy::kWarn;
        policy.max_existing_entries = 0;
        policy.max_scan_depth = 3;
        fastfs::security::set_mount_audit_policy_for_test(policy);
        collected_warnings.clear();
        ReadonlyMountRoot carrier;
        std::string error;
        const bool ok = carrier.open(carrier_path, false, false, &error);
        check("超深不再整单拒绝", ok);
        check("超深给出可观察告警", collected_warnings.find("depth limit") != std::string::npos);
    }

    std::printf("==== FA10 mount policy: %u/%u PASS ====\n", passed, passed + failed);
    return failed ? 1 : 0;
}
