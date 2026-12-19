#include "cli/doctor_smoke.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

namespace {

int g_failures = 0;

void expect(bool cond, const char *msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

void test_smoke_pass() {
    namespace fs = std::filesystem;
    const fs::path tmp_exe = fs::temp_directory_path() / "plyfs_test_doctor_smoke_dummy.bin";
    {
        std::ofstream ofs(tmp_exe, std::ios::binary | std::ios::trunc);
        ofs << "dummy";
    }

    const auto rep = plyfs_cli::smoke::run_smoke_checks(tmp_exe, "0.5.2");
    expect(rep.ok, "valid exe + version + temp dir should pass");
    expect(rep.version == "0.5.2", "report preserves version string");
    expect(rep.checks.size() == 4, "expected 4 checks in smoke report");
    for (const auto &c : rep.checks) {
        expect(c.ok, c.name.c_str());
    }

    const std::string json = plyfs_cli::smoke::format_smoke_json(rep);
    expect(json.find("\"ok\":true") != std::string::npos, "json ok:true");
    expect(json.find("\"command\":\"doctor\"") != std::string::npos, "json command:doctor");
    expect(json.find("\"smoke\":true") != std::string::npos, "json smoke:true");
    expect(json.find("\"version\":\"0.5.2\"") != std::string::npos, "json version");

    const std::string en = plyfs_cli::smoke::format_smoke_text(rep, false);
    expect(en.find("[PASS] executable_path:") != std::string::npos, "en text PASS marker");
    expect(en.find("status: ok") != std::string::npos, "en text status ok");

    const std::string zh = plyfs_cli::smoke::format_smoke_text(rep, true);
    expect(zh.find("[PASS] version_metadata:") != std::string::npos, "zh text PASS marker");

    std::error_code ec;
    fs::remove(tmp_exe, ec);
}

void test_smoke_missing_exe() {
    const std::filesystem::path missing =
        std::filesystem::temp_directory_path() / "plyfs_does_not_exist_123456.exe";
    const auto rep = plyfs_cli::smoke::run_smoke_checks(missing, "0.5.2");
    expect(!rep.ok, "missing exe should fail smoke check");
    expect(!rep.checks.empty() && rep.checks[0].name == "executable_path" && !rep.checks[0].ok,
           "executable_path check should fail");
    const std::string json = plyfs_cli::smoke::format_smoke_json(rep);
    expect(json.find("\"ok\":false") != std::string::npos, "json ok:false on missing exe");
}

void test_smoke_empty_version() {
    namespace fs = std::filesystem;
    const fs::path tmp_exe = fs::temp_directory_path() / "plyfs_test_doctor_smoke_ver.bin";
    {
        std::ofstream ofs(tmp_exe, std::ios::binary | std::ios::trunc);
        ofs << "dummy";
    }
    const auto rep = plyfs_cli::smoke::run_smoke_checks(tmp_exe, "");
    expect(!rep.ok, "empty version should fail smoke check");
    bool found_ver_fail = false;
    for (const auto &c : rep.checks) {
        if (c.name == "version_metadata" && !c.ok) {
            found_ver_fail = true;
        }
    }
    expect(found_ver_fail, "version_metadata check should fail when empty");
    std::error_code ec;
    fs::remove(tmp_exe, ec);
}

void test_smoke_force_fail_hook() {
    namespace fs = std::filesystem;
    const fs::path tmp_exe = fs::temp_directory_path() / "plyfs_test_doctor_smoke_hook.bin";
    {
        std::ofstream ofs(tmp_exe, std::ios::binary | std::ios::trunc);
        ofs << "dummy";
    }
    plyfs_cli::smoke::SmokeOptions opts;
    opts.force_fail = true;
    opts.force_fail_reason = "simulated startup fault";
    const auto rep = plyfs_cli::smoke::run_smoke_checks(tmp_exe, "0.5.2", opts);
    expect(!rep.ok, "force_fail option should fail smoke check");
    const std::string txt = plyfs_cli::smoke::format_smoke_text(rep, false);
    expect(txt.find("[FAIL] self_check: simulated startup fault") != std::string::npos,
           "text output contains failure detail");
    std::error_code ec;
    fs::remove(tmp_exe, ec);
}

}  // namespace

int main() {
    test_smoke_pass();
    test_smoke_missing_exe();
    test_smoke_empty_version();
    test_smoke_force_fail_hook();
    if (g_failures != 0) {
        std::fprintf(stderr, "test_doctor_smoke: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_doctor_smoke: all tests passed\n");
    return 0;
}
