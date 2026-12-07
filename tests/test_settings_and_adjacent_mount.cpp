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

    fs::remove_all(tmp, ec);
    std::printf("==== Summary: %d passed, %d failed ====\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
