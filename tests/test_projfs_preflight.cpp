#include "runtime/security/projfs_preflight.h"

#include <windows.h>

#include <cstdio>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_fails = 0;

void check(bool cond, const char *msg) {
    ++g_checks;
    if (!cond) {
        ++g_fails;
        std::fprintf(stderr, "FAIL: %s\n", msg);
    }
}

std::wstring exe_dir() {
    wchar_t buf[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, 32768);
    if (n == 0 || n >= 32768) return {};
    std::wstring p(buf, n);
    const size_t pos = p.find_last_of(L"\\/");
    return pos == std::wstring::npos ? std::wstring() : p.substr(0, pos);
}

bool run_proc_capture(const std::wstring &cmd, DWORD *exit_code, std::string *stdout_out) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE r_pipe = nullptr, w_pipe = nullptr;
    if (!CreatePipe(&r_pipe, &w_pipe, &sa, 0)) return false;
    SetHandleInformation(r_pipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = w_pipe;
    si.hStdError = w_pipe;
    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = cmd;
    mutable_cmd.push_back(L'\0');
    const BOOL ok = CreateProcessW(
        nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(w_pipe);
    if (!ok) {
        CloseHandle(r_pipe);
        return false;
    }
    stdout_out->clear();
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(r_pipe, buf, sizeof(buf), &got, nullptr) && got > 0) {
        stdout_out->append(buf, buf + got);
    }
    CloseHandle(r_pipe);
    WaitForSingleObject(pi.hProcess, 15000);
    GetExitCodeProcess(pi.hProcess, exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return true;
}

} // namespace

int main() {
    // 1) 环境探测 + 禁用态提示文案
    const auto live = fastfs::security::probe_projfs_environment();
    check(!live.dll_path.empty() && !live.driver_path.empty(),
          "probe_projfs_environment resolves system paths");

    fastfs::security::ProjFsPreflightReport disabled{};
    const std::string hint = fastfs::security::format_projfs_remediation_hint(disabled);
    check(hint.find("Client-ProjFS") != std::string::npos &&
          hint.find("Enable-WindowsOptionalFeature") != std::string::npos,
          "remediation hint includes Client-ProjFS PowerShell command");

    // 2) cleanup_stale_projfs_shadow 安全拒绝测试
    fastfs::security::ProjFsShadowCleanupReport rep{};
    std::string err;
    check(!fastfs::security::cleanup_stale_projfs_shadow(L"C:\\", false, &rep, &err),
          "cleanup rejects drive root");
    check(!fastfs::security::cleanup_stale_projfs_shadow(L"C:\\Windows", false, &rep, &err),
          "cleanup rejects top-level OS directory");
    check(!fastfs::security::cleanup_stale_projfs_shadow(L"relative\\path", false, &rep, &err),
          "cleanup rejects relative path");
    check(!fastfs::security::cleanup_stale_projfs_shadow(L"\\\\server\\share\\x", false, &rep, &err),
          "cleanup rejects UNC path");

    // 3) 真实普通目录 + 实体文件保留 + 幂等清理
    std::error_code ec;
    const fs::path work = fs::temp_directory_path(ec) /
        (L"fastfs_projfs_preflight_" + std::to_wstring(GetCurrentProcessId()));
    fs::remove_all(work, ec);
    const fs::path normal_dir = work / L"normal";
    fs::create_directories(normal_dir / L"sub", ec);
    {
        const fs::path full_file = normal_dir / L"sub" / L"user_keep.txt";
        FILE *f = _wfopen(full_file.c_str(), L"wb");
        check(f != nullptr, "create user full file");
        if (f) {
            std::fwrite("hello-user", 1, 10, f);
            std::fclose(f);
        }
    }

    check(fastfs::security::cleanup_stale_projfs_shadow(normal_dir.wstring(), false, &rep, &err),
          "cleanup on normal directory succeeds idempotently");
    check(rep.preserved_full_files == 1 && rep.removed_placeholders == 0,
          "cleanup preserves normal user files without deleting them");
    check(fs::exists(normal_dir / L"sub" / L"user_keep.txt", ec),
          "user file still exists on disk");

    // 4) 黑盒验证同目录 fastfsctl doctor / cleanup-shadow --dry-run
    const fs::path ctl = fs::path(exe_dir()) / L"fastfsctl.exe";
    if (fs::exists(ctl, ec)) {
        DWORD code = 999;
        std::string out;
        check(run_proc_capture(L"\"" + ctl.wstring() + L"\" doctor --json", &code, &out),
              "run fastfsctl doctor --json");
        check((code == 0 || code == 1) &&
              out.find("\"command\":\"doctor\"") != std::string::npos &&
              out.find("\"projfs_ready\":") != std::string::npos,
              "fastfsctl doctor JSON output valid");

        code = 999;
        out.clear();
        check(run_proc_capture(
                  L"\"" + ctl.wstring() + L"\" cleanup-shadow \"" +
                  normal_dir.wstring() + L"\" --dry-run --json",
                  &code, &out),
              "run fastfsctl cleanup-shadow --dry-run --json");
        check(code == 0 &&
              out.find("\"command\":\"cleanup-shadow\"") != std::string::npos &&
              out.find("\"preserved_full_files\":1") != std::string::npos,
              "fastfsctl cleanup-shadow JSON output valid");
    }

    fs::remove_all(work, ec);
    std::printf("test_projfs_preflight: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
