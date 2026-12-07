/**
 * @file test_trusted_driver_dll.cpp
 *
 * 统一外部驱动 DLL 准入校验器（WinFsp / Dokany 2）与系统级配置安全边界单元测试。
 */

#include "runtime/config/plyfs_config.h"
#include "runtime/security/trusted_driver_dll.h"
#include "runtime/worker/service_owned_frontend_policy.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char *name, const std::string &detail = {}) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s%s%s\n", name,
                    detail.empty() ? "" : " :: ",
                    detail.c_str());
    }
}

#ifdef _WIN32
struct ScopedEnvVar final {
    std::wstring name;
    bool had_old = false;
    std::wstring old_val;

    ScopedEnvVar(const wchar_t *n, const std::wstring &v) : name(n) {
        wchar_t buf[4096]{};
        SetLastError(ERROR_SUCCESS);
        const DWORD len = GetEnvironmentVariableW(n, buf, 4096);
        if (len > 0 || GetLastError() == ERROR_SUCCESS) {
            had_old = true;
            old_val.assign(buf, len);
        }
        SetEnvironmentVariableW(n, v.c_str());
    }
    ~ScopedEnvVar() {
        SetEnvironmentVariableW(name.c_str(), had_old ? old_val.c_str() : nullptr);
    }
};
#endif

} // namespace

int main() {
    using namespace fastfs::security;
    using namespace fastfs::worker;
    using namespace plyfs::config;

    std::printf("==== Trusted Driver DLL & Service-Owned Policy Tests ====\n");

    // 1. Unified service_owned frontend policy assertions
    check(service_owned_frontend_request_allowed(FASTFS_FRONTEND_AUTO),
          "service_owned allows Auto");
    check(service_owned_frontend_request_allowed(FASTFS_FRONTEND_WINFSP),
          "service_owned allows WinFsp");
    check(service_owned_frontend_request_allowed(FASTFS_FRONTEND_DOKAN),
          "service_owned allows Dokan");
    check(service_owned_frontend_request_allowed(FASTFS_FRONTEND_PROJFS),
          "service_owned allows ProjFS");
    check(!service_owned_frontend_request_allowed(99u),
          "service_owned rejects unknown frontend ID 99");
    check(service_owned_auto_frontend_candidate_allowed(FASTFS_FRONTEND_WINFSP) &&
          service_owned_auto_frontend_candidate_allowed(FASTFS_FRONTEND_DOKAN) &&
          service_owned_auto_frontend_candidate_allowed(FASTFS_FRONTEND_PROJFS),
          "service_owned Auto allows WinFsp, Dokan, ProjFS");

#ifdef _WIN32
    // 2. Signed System32 non-driver DLL (version.dll) passes ACL + signature,
    //    but MUST be rejected by required driver export check (run BEFORE loading
    //    real winfsp-x64.dll / dokan2.dll into this process).
    {
        wchar_t sys_dir[MAX_PATH + 1]{};
        const UINT n = GetSystemDirectoryW(sys_dir, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            const std::wstring version_dll = std::wstring(sys_dir, n) + L"\\version.dll";
            TrustedDriverDllOptions opts{};
            const auto r_wf = verify_and_load_trusted_driver_dll_at_path(
                version_dll, DriverDllKind::WinFsp, opts);
            check(!r_wf.ok && r_wf.acl_verified && r_wf.signature_verified &&
                  r_wf.reason == "required_driver_exports_missing",
                  "signed System32\\version.dll rejected as WinFsp due to missing exports",
                  r_wf.reason);

            const auto r_dk = verify_and_load_trusted_driver_dll_at_path(
                version_dll, DriverDllKind::Dokan, opts);
            check(!r_dk.ok && r_dk.acl_verified && r_dk.signature_verified &&
                  r_dk.reason == "required_driver_exports_missing",
                  "signed System32\\version.dll rejected as Dokan due to missing exports",
                  r_dk.reason);
        }
    }

    // 3. Real host WinFsp DLL verification (if installed on host, incl. WinFsp 2.2 SxS junction)
    const std::wstring winfsp_path = resolve_driver_dll_path(DriverDllKind::WinFsp);
    if (!winfsp_path.empty()) {
        TrustedDriverDllOptions opts{};
        const auto res = verify_and_load_trusted_driver_dll(DriverDllKind::WinFsp, opts);
        check(res.ok && res.acl_verified && res.signature_verified && res.module != nullptr,
              "real host winfsp-x64.dll passes SxS-safe ACL + offline Authenticode + export check",
              res.reason);
        check(probe_trusted_winfsp_runtime(false),
              "probe_trusted_winfsp_runtime(false) succeeds on signed host WinFsp");
        // Re-verifying already-loaded trusted module must succeed cleanly
        const auto res2 = verify_and_load_trusted_driver_dll(DriverDllKind::WinFsp, opts);
        check(res2.ok && res2.already_loaded && res2.module == res.module,
              "re-verifying already-loaded winfsp-x64.dll succeeds and reuses HMODULE",
              res2.reason);
    } else {
        std::printf("[SKIP] host has no winfsp-x64.dll installed\n");
    }

    // 4. Real host Dokan2 DLL verification (DLL trust only; does NOT start/probe kernel service)
    const std::wstring dokan_path = resolve_driver_dll_path(DriverDllKind::Dokan);
    if (!dokan_path.empty()) {
        TrustedDriverDllOptions opts{};
        const auto res = verify_and_load_trusted_driver_dll(DriverDllKind::Dokan, opts);
        check(res.ok && res.acl_verified && res.signature_verified && res.module != nullptr,
              "real host System32\\dokan2.dll passes ACL + offline Authenticode + export check",
              res.reason);
    } else {
        std::printf("[SKIP] host has no System32\\dokan2.dll installed\n");
    }

    // 5. Temp workspace for negative tests (writable dir, unsigned DLL, reparse junction, config)
    const auto tmp_base = std::filesystem::temp_directory_path() /
        ("plyfs-test-trusted-driver-" + std::to_string(GetCurrentProcessId()));
    std::error_code ec;
    std::filesystem::remove_all(tmp_base, ec);
    std::filesystem::create_directories(tmp_base, ec);

    // 5a. Unsigned dummy DLL in user-writable temp dir -> rejected by ACL and Authenticode
    const auto fake_dll = tmp_base / "winfsp-x64.dll";
    {
        std::ofstream ofs(fake_dll, std::ios::binary);
        ofs << "MZ_NOT_A_SIGNED_DRIVER";
    }
    {
        TrustedDriverDllOptions opts_strict{};
        const auto r = verify_and_load_trusted_driver_dll_at_path(
            fake_dll.wstring(), DriverDllKind::WinFsp, opts_strict);
        check(!r.ok && !r.acl_verified,
              "user-writable temp DLL rejected by admin ACL check",
              r.reason);

        TrustedDriverDllOptions opts_no_acl{};
        opts_no_acl.require_admin_acl = false;
        opts_no_acl.require_authenticode = true;
        opts_no_acl.load_into_process = false;
        const auto r_sig = verify_and_load_trusted_driver_dll_at_path(
            fake_dll.wstring(), DriverDllKind::WinFsp, opts_no_acl);
        check(!r_sig.ok && r_sig.reason == "authenticode_verification_failed",
              "unsigned temp DLL rejected by offline Authenticode check",
              r_sig.reason);
    }

    // 5b. Relative path / missing path rejected
    {
        const auto r_rel = verify_and_load_trusted_driver_dll_at_path(
            L"winfsp-x64.dll", DriverDllKind::WinFsp);
        check(!r_rel.ok && r_rel.reason == "driver_dll_path_not_absolute",
              "relative driver DLL path rejected",
              r_rel.reason);

        const auto r_miss = verify_and_load_trusted_driver_dll_at_path(
            (tmp_base / "nonexistent.dll").wstring(), DriverDllKind::WinFsp);
        check(!r_miss.ok && r_miss.file_missing,
              "missing driver DLL reports file_missing=true",
              r_miss.reason);
    }

    // 5c. Junction/reparse point ancestor pointing to real WinFsp bin dir -> MUST be rejected!
    if (!winfsp_path.empty()) {
        const auto real_dir = std::filesystem::path(winfsp_path).parent_path();
        const auto junction_dir = tmp_base / "winfsp-junction";
        const std::wstring cmd = L"cmd.exe /c mklink /J \"" + junction_dir.wstring() +
                                 L"\" \"" + real_dir.wstring() + L"\" >nul 2>&1";
        const int mk_rc = _wsystem(cmd.c_str());
        if (mk_rc == 0) {
            const auto via_junction = (junction_dir / "winfsp-x64.dll").wstring();
            TrustedDriverDllOptions opts{};
            opts.require_admin_acl = false; // isolate reparse point rejection
            opts.load_into_process = false;
            const auto r_j = verify_and_load_trusted_driver_dll_at_path(
                via_junction, DriverDllKind::WinFsp, opts);
            check(!r_j.ok && r_j.reason == "untrusted_reparse_point_ancestor_rejected",
                  "user-writable reparse/junction ancestor pointing to real WinFsp is rejected",
                  r_j.reason);
            // Remove junction safely (RemoveDirectoryW removes junction itself, never target)
            RemoveDirectoryW(junction_dir.c_str());
        } else {
            std::printf("[SKIP] could not create test NTFS junction (rc=%d)\n", mk_rc);
        }
    }

    // 6. System vs User config security boundary for allow_unsigned_driver_dll & default_frontend
    {
        const auto sys_cfg = tmp_base / "system-config.toml";
        const auto usr_cfg = tmp_base / "user-config.toml";
        {
            std::ofstream s(sys_cfg);
            s << "[mount]\ndefault_frontend = \"winfsp\"\n"
              << "[security]\nallow_unsigned_driver_dll = false\n";
        }
        {
            std::ofstream u(usr_cfg);
            u << "[security]\nallow_unsigned_driver_dll = true\n";
        }
        ScopedEnvVar e_sys(L"PLYFS_SYSTEM_CONFIG_FILE", sys_cfg.wstring());
        ScopedEnvVar e_usr(L"PLYFS_CONFIG_FILE", usr_cfg.wstring());
        ScopedEnvVar e_fe(L"PLYFS_DEFAULT_FRONTEND", L"");

        const auto non_svc = load_effective_config(false);
        check(non_svc.config.default_frontend == "winfsp",
              "config loads default_frontend=winfsp");
        check(!non_svc.config.allow_unsigned_driver_dll,
              "user config CANNOT elevate allow_unsigned_driver_dll to true");

        {
            std::ofstream s(sys_cfg);
            s << "[mount]\ndefault_frontend = \"winfsp\"\n"
              << "[security]\nallow_unsigned_driver_dll = true\n";
        }
        const auto svc = load_effective_config(true);
        check(svc.config.allow_unsigned_driver_dll,
              "system config CAN enable allow_unsigned_driver_dll in service_owned");
        check(svc.config.default_frontend == "winfsp",
              "service_owned loads default_frontend=winfsp from system config");
    }

    std::filesystem::remove_all(tmp_base, ec);
#endif

    std::printf("==== Summary: %d passed, %d failed ====\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
