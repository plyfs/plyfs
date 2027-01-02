/**
 * @file test_settings_and_adjacent_mount.cpp
 *
 * 单元测试：
 *   1. 右键「挂载到旁边」compute_adjacent_mount_path() 命名与冲突避让
 *   2. 设置页面驱动探测 probe_settings_driver_summary()（绝不启动禁用驱动）
 *   3. plyfs::config save/get/set 与 --apply-system-config 提权辅助回写
 */

#include "runtime/config/plyfs_config.h"
#include "shell/settings_dialog.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

#include <windows.h>
#include <commctrl.h>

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

} // namespace

int main() {
    using namespace fastfs::shell;
    using namespace plyfs::config;
    namespace fs = std::filesystem;

    std::printf("==== Settings Dialog, Config CLI & Adjacent Mount Tests ====\n");

    const fs::path tmp = fs::temp_directory_path() /
        ("plyfs-test-settings-" + std::to_string(GetCurrentProcessId()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    // 1. compute_adjacent_mount_path tests
    {
        const fs::path src1 = tmp / "game.dwarfs";
        { std::ofstream f(src1); f << "x"; }
        const std::wstring dst1 = compute_adjacent_mount_path(src1.wstring());
        check(dst1 == (tmp / "game").wstring(),
              "single extension stripped to sibling folder name");

        const fs::path src2 = tmp / "bundle.tar.zst";
        { std::ofstream f(src2); f << "x"; }
        const std::wstring dst2 = compute_adjacent_mount_path(src2.wstring());
        check(dst2 == (tmp / "bundle").wstring(),
              "compound .tar.zst extension stripped cleanly");

        const fs::path src3 = tmp / "logs.tar.gz";
        { std::ofstream f(src3); f << "x"; }
        const std::wstring dst3 = compute_adjacent_mount_path(src3.wstring());
        check(dst3 == (tmp / "logs").wstring(),
              "compound .tar.gz extension stripped cleanly");

        // Create collision on `game` -> expect `game (mounted)`
        fs::create_directories(tmp / "game", ec);
        const std::wstring dst_col1 = compute_adjacent_mount_path(src1.wstring());
        check(dst_col1 == (tmp / "game (mounted)").wstring(),
              "collision on sibling folder falls back to '<stem> (mounted)'");

        // Create collision on `game (mounted)` -> expect `game (mounted 2)`
        fs::create_directories(tmp / "game (mounted)", ec);
        const std::wstring dst_col2 = compute_adjacent_mount_path(src1.wstring());
        check(dst_col2 == (tmp / "game (mounted 2)").wstring(),
              "second collision falls back to '<stem> (mounted 2)'");

        // Extensionless file -> collides with itself, falls back to '<name> (mounted)'
        const fs::path src_noext = tmp / "rawimage";
        { std::ofstream f(src_noext); f << "x"; }
        const std::wstring dst_noext = compute_adjacent_mount_path(src_noext.wstring());
        check(dst_noext == (tmp / "rawimage (mounted)").wstring(),
              "extensionless file avoids self-collision with ' (mounted)'");
    }

    // 2. Driver summary probe (non-invasive, never starts disabled services)
    {
        const auto d = probe_settings_driver_summary();
        if (d.winfsp_installed) {
            check(d.winfsp_trusted && !d.winfsp_version.empty(),
                  "probe_settings_driver_summary reports signed WinFsp version");
        }
        if (d.dokan_installed) {
            check(!d.dokan_version.empty(),
                  "probe_settings_driver_summary reports Dokany 2 version");
            check(!(d.dokan_service_disabled && d.dokan_service_running),
                  "disabled Dokany 2 service is not reported as running");
        }
    }

    // 3. Config get/set/save & elevated --apply-system-config helper
    {
        PlyfsConfig cfg;
        apply_memory_profile_defaults(MemoryProfile::Balanced, &cfg);
        std::string err;

        check(!set_config_key_value("allow_unsigned_driver_dll", "true", &cfg, false, &err),
              "user scope rejects allow_unsigned_driver_dll=true", err);
        check(!cfg.allow_unsigned_driver_dll,
              "allow_unsigned_driver_dll remains false after rejected user set");

        check(set_config_key_value("default_frontend", "smb3", &cfg, false, &err) &&
              cfg.default_frontend == "smb",
              "set_config_key_value normalizes default_frontend=smb3 to smb", err);
        check(set_config_key_value("default_frontend", "winfsp", &cfg, false, &err),
              "set_config_key_value accepts default_frontend=winfsp", err);
        check(set_config_key_value("memory_profile", "performance", &cfg, false, &err),
              "set_config_key_value accepts memory_profile=performance", err);
        check(set_config_key_value("disk_cache_budget_mb", "2048", &cfg, false, &err),
              "set_config_key_value accepts disk_cache_budget_mb=2048", err);

        std::string val;
        check(get_config_key_string(cfg, "default_frontend", &val) && val == "winfsp",
              "get_config_key_string reads default_frontend=winfsp");
        check(get_config_key_string(cfg, "memory_profile", &val) && val == "performance",
              "get_config_key_string reads memory_profile=performance");
        check(get_config_key_string(cfg, "disk_cache_budget_mb", &val) && val == "2048",
              "get_config_key_string reads disk_cache_budget_mb=2048");

        // System scope allows allow_unsigned_driver_dll=true & apply_system_config_from_temp_file
        check(set_config_key_value("allow_unsigned_driver_dll", "true", &cfg, true, &err),
              "system scope accepts allow_unsigned_driver_dll=true", err);

        const fs::path sys_target = tmp / "ProgramData" / "PlyFS" / "config.toml";
        const fs::path temp_toml = tmp / "pending-syscfg.toml";
        check(save_config_file(temp_toml.string(), cfg, &err),
              "save_config_file writes temp TOML cleanly", err);

        ScopedEnvVar e_sys(L"PLYFS_SYSTEM_CONFIG_FILE", sys_target.wstring());
        check(apply_system_config_from_temp_file(temp_toml.wstring(), &err),
              "apply_system_config_from_temp_file applies and commits system config", err);
        check(!fs::exists(temp_toml),
              "apply_system_config_from_temp_file cleans up temp TOML");

        const auto reloaded = load_effective_config(true);
        check(reloaded.loaded_system_file &&
              reloaded.config.default_frontend == "winfsp" &&
              reloaded.config.memory_profile == MemoryProfile::Performance &&
              reloaded.config.disk_cache_budget_mb == 2048ULL &&
              reloaded.config.allow_unsigned_driver_dll,
              "reloaded system config matches all applied fields");
    }

    // 4. Update check JSON parser & runtime summary probe
    {
        UpdateCheckResult r1;
        const std::string j_up =
            "warning: something\n"
            "{\"ok\":true,\"command\":\"update\",\"decision\":\"up_to_date\","
            "\"current_version\":\"0.5.8\",\"latest_version\":\"0.5.8\","
            "\"verified_key_id\":\"release-2026\",\"requires_driver_upgrade\":false,"
            "\"release_notes_url\":\"https://github.com/ply-labs/plyfs/releases/tag/v0.5.8\"}\n";
        check(parse_update_check_json(j_up, &r1) &&
              r1.ok && r1.decision == "up_to_date" &&
              r1.current_version == "0.5.8" &&
              r1.verified_key_id == "release-2026" &&
              !r1.requires_driver_upgrade,
              "parse_update_check_json handles up_to_date with leading warning");

        UpdateCheckResult r2;
        const std::string j_avail =
            "{\"ok\":true,\"command\":\"update\",\"decision\":\"update_available\","
            "\"current_version\":\"0.5.8\",\"latest_version\":\"0.7.0\","
            "\"verified_key_id\":\"release-2026\",\"requires_driver_upgrade\":true,"
            "\"release_notes_url\":\"https://github.com/ply-labs/plyfs/releases/tag/v0.7.0\"}";
        check(parse_update_check_json(j_avail, &r2) &&
              r2.ok && r2.decision == "update_available" &&
              r2.latest_version == "0.7.0" &&
              r2.requires_driver_upgrade &&
              r2.release_notes_url == "https://github.com/ply-labs/plyfs/releases/tag/v0.7.0",
              "parse_update_check_json parses update_available and driver flag");

        UpdateCheckResult r3;
        const std::string j_rej =
            "{\"ok\":false,\"command\":\"update\",\"decision\":\"rejected\","
            "\"reason\":\"signature mismatch\"}";
        check(parse_update_check_json(j_rej, &r3) &&
              !r3.ok && r3.decision == "rejected" && r3.reason == "signature mismatch",
              "parse_update_check_json parses rejected decision and reason");

        const fs::path fake_root = tmp / "fake-install";
        const fs::path fake_bin = fake_root / "bin";
        fs::create_directories(fake_bin, ec);
        {
            std::ofstream mf(fake_root / "install-meta.json");
            mf << "{\"schema_version\":1,\"elevated_updater_registered\":true}\n";
        }
        const auto rt = probe_settings_runtime_summary(fake_bin.wstring());
        check(rt.autoupdate_task_registered,
              "probe_settings_runtime_summary detects elevated_updater_registered from install-meta.json");

        // 4b. CLI error JSON contract matrix (must never leak raw JSON to UI)
        UpdateCheckResult r_nokeys;
        const std::string j_nokeys =
            "{\"ok\":false,\"command\":\"update\",\"error\":\"no_trusted_keys\","
            "\"message\":\"\xe5\xbd\x93\xe5\x89\x8d\xe6\x9e\x84\xe5\xbb\xba\xe6\x9c\xaa\xe5\x86\x85\xe7\xbd\xae\xe5\x8f\x91\xe5\xb8\x83\xe9\xaa\x8c\xe7\xad\xbe\xe5\x85\xac\xe9\x92\xa5\xef\xbc\x88PLYFS_UPDATE_RELEASE_PUBKEY_HEX\xef\xbc\x89\"}\n";
        check(parse_update_check_json(j_nokeys, &r_nokeys) &&
              !r_nokeys.ok && r_nokeys.decision == "error" &&
              !r_nokeys.reason.empty() && r_nokeys.reason[0] != '{' &&
              r_nokeys.reason.find("PLYFS_UPDATE_RELEASE_PUBKEY_HEX") != std::string::npos,
              "parse_update_check_json extracts readable message for no_trusted_keys without raw JSON");

        UpdateCheckResult r_fetch;
        const std::string j_fetch =
            "{\"ok\":false,\"command\":\"update\",\"error\":\"fetch_failed\","
            "\"message\":\"WinHttpSendRequest failed (12007)\"}";
        check(parse_update_check_json(j_fetch, &r_fetch) &&
              !r_fetch.ok && r_fetch.decision == "error" &&
              r_fetch.reason == "WinHttpSendRequest failed (12007)",
              "parse_update_check_json extracts readable message for fetch_failed");

        UpdateCheckResult r_erronly;
        const std::string j_erronly =
            "{\"ok\":false,\"command\":\"update\",\"error\":\"invalid_manifest_url\"}";
        check(parse_update_check_json(j_erronly, &r_erronly) &&
              !r_erronly.ok && r_erronly.decision == "error" &&
              r_erronly.reason == "invalid_manifest_url",
              "parse_update_check_json falls back to error code when message is absent");
    }

    // 5. Headless Win32 WC_TABCONTROLW Unicode readback self-test (catches ANSI TCM_INSERTITEMA garbling)
    {
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_TAB_CLASSES};
        InitCommonControlsEx(&icc);
        const auto verify_tabs = [&](bool zh, const wchar_t *expected[4], const char *label) {
            HWND htab = CreateWindowExW(
                0, WC_TABCONTROLW, L"", WS_POPUP,
                0, 0, 400, 300, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
            check(htab != nullptr, (std::string("CreateWindowExW(WC_TABCONTROLW) succeeded: ") + label).c_str());
            if (!htab) return;
            check(populate_settings_tab_headers(htab, zh),
                  (std::string("populate_settings_tab_headers returned true: ") + label).c_str());
            const int count = static_cast<int>(SendMessageW(htab, TCM_GETITEMCOUNT, 0, 0));
            check(count == 4, (std::string("Tab control has 4 items: ") + label).c_str());
            for (int i = 0; i < 4; ++i) {
                wchar_t buf[128]{};
                TCITEMW got{};
                got.mask = TCIF_TEXT;
                got.pszText = buf;
                got.cchTextMax = 128;
                const BOOL ok = static_cast<BOOL>(SendMessageW(
                    htab, TCM_GETITEMW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&got)));
                check(ok && std::wstring(buf) == expected[i],
                      (std::string("Tab ") + std::to_string(i) + " Unicode readback exact match: " + label).c_str());
            }
            DestroyWindow(htab);
        };
        const wchar_t *zh_exp[4] = {
            L"\u5e38\u89c4\u4e0e\u5f15\u64ce",
            L"\u7f13\u5b58\u4e0e\u5386\u53f2",
            L"\u66f4\u65b0\u4e0e\u5b89\u5168",
            L"\u6d3b\u8dc3\u6302\u8f7d",
        };
        const wchar_t *en_exp[4] = {
            L"General && Engine",
            L"Cache && History",
            L"Updates && Security",
            L"Active Mounts",
        };
        verify_tabs(true, zh_exp, "zh-CN");
        verify_tabs(false, en_exp, "en-US");
    }

    fs::remove_all(tmp, ec);
    std::printf("==== Summary: %d passed, %d failed ====\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
