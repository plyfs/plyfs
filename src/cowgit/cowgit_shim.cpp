/**
 * @file cowgit_shim.cpp
 *
 * Reversible, opt-in PATH Git shim (`cowgit shim enable|disable|status`).
 * Pure MIT.
 */

#include "cowgit_shim.h"

#include "cowgit_config.h"
#include "cowgit_git.h"
#include "cowgit_json.h"
#include "cowgit_store.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

namespace cowgit {

namespace {

namespace fs = std::filesystem;

constexpr const char *kRcBegin = "# >>> cowgit shim >>>";
constexpr const char *kRcEnd   = "# <<< cowgit shim <<<";

std::string to_lower_ascii(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

fs::path get_self_exe_path() {
#ifdef _WIN32
    std::wstring buf(1024, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, &buf[0], static_cast<DWORD>(buf.size()));
        if (n == 0) return {};
        if (n < buf.size() - 1) {
            buf.resize(n);
            return fs::path(buf);
        }
        buf.resize(buf.size() * 2);
    }
#elif defined(__APPLE__)
    uint32_t sz = 0;
    _NSGetExecutablePath(nullptr, &sz);
    std::string buf(sz, '\0');
    if (_NSGetExecutablePath(&buf[0], &sz) == 0) {
        return normalize_abs_path(buf.c_str());
    }
    return {};
#else
    char buf[4096]{};
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        return normalize_abs_path(buf);
    }
    return {};
#endif
}

fs::path get_shim_dir() {
#ifdef _WIN32
    if (const char *la = std::getenv("LOCALAPPDATA"); la && *la) {
        return normalize_abs_path(fs::path(la) / "CowGit" / "shim");
    }
    if (const char *up = std::getenv("USERPROFILE"); up && *up) {
        return normalize_abs_path(fs::path(up) / "AppData" / "Local" / "CowGit" / "shim");
    }
    return normalize_abs_path(fs::temp_directory_path() / "CowGit" / "shim");
#else
    if (const char *xdg = std::getenv("XDG_DATA_HOME"); xdg && *xdg) {
        return normalize_abs_path(fs::path(xdg) / "cowgit" / "shim");
    }
    if (const char *home = std::getenv("HOME"); home && *home) {
        return normalize_abs_path(fs::path(home) / ".local" / "share" / "cowgit" / "shim");
    }
    return normalize_abs_path(fs::path("/tmp/cowgit-shim"));
#endif
}

fs::path get_shim_binary_path() {
#ifdef _WIN32
    return get_shim_dir() / "git.exe";
#else
    return get_shim_dir() / "git";
#endif
}

bool paths_same_dir(const fs::path &a, const fs::path &b) {
    std::error_code ec;
    if (fs::exists(a, ec) && fs::exists(b, ec) && fs::equivalent(a, b, ec)) return true;
    const std::string sa = to_generic_string(normalize_abs_path(a));
    const std::string sb = to_generic_string(normalize_abs_path(b));
#ifdef _WIN32
    return to_lower_ascii(sa) == to_lower_ascii(sb);
#else
    return sa == sb;
#endif
}

fs::path find_real_git(const fs::path &skip_dir, const fs::path &extra_skip_dir = {}) {
    const char *path_env = std::getenv("PATH");
    if (!path_env) return {};
#ifdef _WIN32
    const char sep = ';';
    const std::vector<std::string> names = {"git.exe", "git.cmd"};
#else
    const char sep = ':';
    const std::vector<std::string> names = {"git"};
#endif
    std::string all(path_env);
    std::size_t pos = 0;
    std::error_code ec;
    while (pos <= all.size()) {
        const std::size_t next = all.find(sep, pos);
        const std::string item = (next == std::string::npos) ? all.substr(pos) : all.substr(pos, next - pos);
        pos = (next == std::string::npos) ? (all.size() + 1) : (next + 1);
        if (item.empty()) continue;
        const fs::path dir(item);
        if (!skip_dir.empty() && paths_same_dir(dir, skip_dir)) continue;
        if (!extra_skip_dir.empty() && paths_same_dir(dir, extra_skip_dir)) continue;
        for (const auto &n : names) {
            const fs::path cand = dir / n;
            if (fs::is_regular_file(cand, ec)) {
#ifndef _WIN32
                if (::access(cand.c_str(), X_OK) != 0) continue;
#endif
                return cand;
            }
        }
    }
    return {};
}

bool is_shim_dir_in_path(const fs::path &shim_dir) {
    const char *path_env = std::getenv("PATH");
    if (!path_env) return false;
#ifdef _WIN32
    const char sep = ';';
#else
    const char sep = ':';
#endif
    std::string all(path_env);
    std::size_t pos = 0;
    while (pos <= all.size()) {
        const std::size_t next = all.find(sep, pos);
        const std::string item = (next == std::string::npos) ? all.substr(pos) : all.substr(pos, next - pos);
        pos = (next == std::string::npos) ? (all.size() + 1) : (next + 1);
        if (!item.empty() && paths_same_dir(fs::path(item), shim_dir)) return true;
    }
    return false;
}

#ifdef _WIN32
bool update_windows_user_path(const fs::path &shim_dir, bool add, std::string *err_out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Environment", 0, KEY_READ | KEY_WRITE, &hKey) != ERROR_SUCCESS) {
        if (err_out) *err_out = "failed opening HKCU\\Environment";
        return false;
    }
    DWORD type = REG_EXPAND_SZ;
    DWORD cb = 0;
    RegQueryValueExA(hKey, "Path", nullptr, &type, nullptr, &cb);
    std::string cur;
    if (cb > 0) {
        cur.resize(cb, '\0');
        RegQueryValueExA(hKey, "Path", nullptr, &type, reinterpret_cast<LPBYTE>(&cur[0]), &cb);
        while (!cur.empty() && cur.back() == '\0') cur.pop_back();
    }

    std::vector<std::string> parts;
    std::size_t pos = 0;
    while (pos <= cur.size()) {
        const std::size_t next = cur.find(';', pos);
        const std::string item = (next == std::string::npos) ? cur.substr(pos) : cur.substr(pos, next - pos);
        pos = (next == std::string::npos) ? (cur.size() + 1) : (next + 1);
        if (item.empty()) continue;
        if (paths_same_dir(fs::path(item), shim_dir)) continue;
        parts.push_back(item);
    }

    std::string shim_str = shim_dir.string();
    std::ostringstream os;
    if (add) {
        os << shim_str;
        for (const auto &p : parts) os << ";" << p;
    } else {
        for (std::size_t i = 0; i < parts.size(); ++i) {
            if (i > 0) os << ";";
            os << parts[i];
        }
    }
    const std::string updated = os.str();
    const LONG rc = RegSetValueExA(
        hKey, "Path", 0, REG_EXPAND_SZ,
        reinterpret_cast<const BYTE *>(updated.c_str()),
        static_cast<DWORD>(updated.size() + 1));
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS) {
        if (err_out) *err_out = "failed writing HKCU\\Environment\\Path";
        return false;
    }
    SendMessageTimeoutA(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
                        reinterpret_cast<LPARAM>("Environment"),
                        SMTO_ABORTIFHUNG, 1000, nullptr);
    return true;
}
#else
void update_posix_rc_file(const fs::path &rc_path, const fs::path &shim_dir, bool add) {
    std::error_code ec;
    std::string content;
    if (fs::is_regular_file(rc_path, ec)) {
        read_text_file(rc_path, &content);
    } else if (!add) {
        return;
    }

    // Strip any existing managed block
    std::ostringstream cleaned;
    std::istringstream is(content);
    std::string line;
    bool in_block = false;
    while (std::getline(is, line)) {
        if (line == kRcBegin) { in_block = true; continue; }
        if (line == kRcEnd) { in_block = false; continue; }
        if (!in_block) cleaned << line << "\n";
    }
    std::string result = cleaned.str();
    if (add) {
        if (!result.empty() && result.back() != '\n') result.push_back('\n');
        result += std::string(kRcBegin) + "\n";
        result += "export PATH=\"" + to_generic_string(shim_dir) + ":$PATH\"\n";
        result += std::string(kRcEnd) + "\n";
    }
    write_text_file_atomic(rc_path, result);
}
#endif

bool current_dir_is_workspace_root() {
    std::error_code ec;
    const fs::path cfg = fs::current_path(ec) / ".cowgit" / "config.json";
    std::string raw;
    if (!read_text_file(cfg, &raw)) return false;
    bool is_ws = false;
    return json::get_bool(raw, "workspace_root", &is_ws) && is_ws;
}

bool repo_has_cowgit_opt_in() {
    std::error_code ec;
    const fs::path cwd = fs::current_path(ec);
    if (fs::is_regular_file(cwd / ".cowgit.toml", ec)) return true;
    if (fs::is_regular_file(cwd / ".cursor" / "worktrees.json", ec)) return true;
    bool found_store = false;
    resolve_cowgit_root(cwd, "", &found_store, false);
    return found_store;
}

int exec_passthrough(const fs::path &real_git, int argc, char **argv) {
#ifdef _WIN32
    std::vector<std::string> cmd;
    cmd.push_back(real_git.string());
    for (int i = 1; i < argc; ++i) cmd.push_back(argv[i]);
    // Inherit stdin/stdout/stderr directly
    auto quote = [](const std::string &a) {
        if (!a.empty() && a.find_first_of(" \t\n\v\"") == std::string::npos) return a;
        std::string o = "\"";
        for (char c : a) {
            if (c == '"') o += "\\\"";
            else o.push_back(c);
        }
        o.push_back('"');
        return o;
    };
    std::string line;
    for (std::size_t i = 0; i < cmd.size(); ++i) {
        if (i > 0) line.push_back(' ');
        line += quote(cmd[i]);
    }
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<char> buf(line.begin(), line.end());
    buf.push_back('\0');
    if (!CreateProcessA(real_git.string().c_str(), buf.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) {
        std::fprintf(stderr, "cowgit shim: failed launching real git (%s)\n", real_git.string().c_str());
        return 127;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
#else
    std::vector<char *> cargv;
    cargv.reserve(static_cast<std::size_t>(argc) + 1);
    std::string gstr = real_git.string();
    cargv.push_back(const_cast<char *>(gstr.c_str()));
    for (int i = 1; i < argc; ++i) cargv.push_back(argv[i]);
    cargv.push_back(nullptr);
    ::execv(gstr.c_str(), cargv.data());
    std::fprintf(stderr, "cowgit shim: execv failed for %s\n", gstr.c_str());
    return 127;
#endif
}

} // namespace

bool invoked_as_git_shim(const char *argv0) {
    if (!argv0 || !*argv0) return false;
    const std::string base = to_lower_ascii(fs::path(argv0).filename().string());
    return base == "git" || base == "git.exe";
}

int run_git_shim_dispatch(int argc, char **argv) {
    const fs::path shim_dir = get_shim_dir();
    const fs::path self_dir = get_self_exe_path().parent_path();
    const fs::path real_git = find_real_git(shim_dir, self_dir);
    if (real_git.empty()) {
        std::fprintf(stderr, "cowgit shim: unable to locate real git binary in PATH\n");
        return 127;
    }

    // Honor explicit bypass escape hatch
    if (const char *bypass = std::getenv("COWGIT_SHIM_BYPASS"); bypass && std::string(bypass) == "1") {
        return exec_passthrough(real_git, argc, argv);
    }

    // Intercept ONLY:
    //  1. `git worktree add ...` when repo has .cowgit.toml / .cursor/worktrees.json / enclosing .cowgit/
    //  2. `git clone ...` ONLY inside a `cowgit workspace init` managed root
    if (argc >= 3 && std::string(argv[1]) == "worktree" && std::string(argv[2]) == "add" &&
        repo_has_cowgit_opt_in()) {
        std::vector<std::string> args = {get_self_exe_path().string(), "worktree", "add"};
        for (int i = 3; i < argc; ++i) args.push_back(argv[i]);
        auto r = run_process(args, fs::current_path());
        if (!r.stdout_str.empty()) std::fwrite(r.stdout_str.data(), 1, r.stdout_str.size(), stdout);
        if (!r.stderr_str.empty()) std::fwrite(r.stderr_str.data(), 1, r.stderr_str.size(), stderr);
        return r.exit_code;
    }

    if (argc >= 3 && std::string(argv[1]) == "clone" && current_dir_is_workspace_root()) {
        std::vector<std::string> args = {get_self_exe_path().string(), "clone"};
        for (int i = 2; i < argc; ++i) args.push_back(argv[i]);
        auto r = run_process(args, fs::current_path());
        if (!r.stdout_str.empty()) std::fwrite(r.stdout_str.data(), 1, r.stdout_str.size(), stdout);
        if (!r.stderr_str.empty()) std::fwrite(r.stderr_str.data(), 1, r.stderr_str.size(), stderr);
        return r.exit_code;
    }

    return exec_passthrough(real_git, argc, argv);
}

int cmd_shim(const std::vector<std::string> &args, bool as_json) {
    const std::string sub = args.empty() ? "status" : args[0];
    const fs::path shim_dir = get_shim_dir();
    const fs::path shim_bin = get_shim_binary_path();
    const fs::path real_git = find_real_git(shim_dir);
    std::error_code ec;

    if (sub == "status") {
        const bool installed = fs::exists(shim_bin, ec);
        const bool in_path = is_shim_dir_in_path(shim_dir);
        if (as_json) {
            std::printf("{\"ok\":true,\"enabled\":%s,\"in_path\":%s,\"shim_dir\":%s,\"real_git\":%s}\n",
                        installed ? "true" : "false",
                        in_path ? "true" : "false",
                        json::quote(to_generic_string(shim_dir)).c_str(),
                        json::quote(to_generic_string(real_git)).c_str());
        } else {
            std::printf("CowGit Git Shim : %s\n  shim dir : %s\n  in PATH  : %s\n  real git : %s\n",
                        installed ? "enabled" : "disabled",
                        to_generic_string(shim_dir).c_str(),
                        in_path ? "yes" : "no (open a new shell)",
                        real_git.empty() ? "(not found)" : to_generic_string(real_git).c_str());
        }
        return 0;
    }

    if (sub == "enable") {
        if (real_git.empty()) {
            const std::string msg = "cannot enable shim: real git executable not found in PATH";
            if (as_json) std::printf("{\"ok\":false,\"error\":%s}\n", json::quote(msg).c_str());
            else std::fprintf(stderr, "cowgit: %s\n", msg.c_str());
            return 1;
        }
        const fs::path self_exe = get_self_exe_path();
        if (self_exe.empty()) {
            const std::string msg = "cannot resolve current cowgit binary path";
            if (as_json) std::printf("{\"ok\":false,\"error\":%s}\n", json::quote(msg).c_str());
            else std::fprintf(stderr, "cowgit: %s\n", msg.c_str());
            return 1;
        }
        fs::create_directories(shim_dir, ec);
        fs::remove(shim_bin, ec);
#ifdef _WIN32
        fs::copy_file(self_exe, shim_bin, fs::copy_options::overwrite_existing, ec);
        if (ec) {
            const std::string msg = "failed installing git.exe shim: " + ec.message();
            if (as_json) std::printf("{\"ok\":false,\"error\":%s}\n", json::quote(msg).c_str());
            else std::fprintf(stderr, "cowgit: %s\n", msg.c_str());
            return 1;
        }
        std::string err;
        if (!update_windows_user_path(shim_dir, true, &err)) {
            if (as_json) std::printf("{\"ok\":false,\"error\":%s}\n", json::quote(err).c_str());
            else std::fprintf(stderr, "cowgit: %s\n", err.c_str());
            return 1;
        }
#else
        fs::create_symlink(self_exe, shim_bin, ec);
        if (ec) {
            const std::string msg = "failed creating git shim symlink: " + ec.message();
            if (as_json) std::printf("{\"ok\":false,\"error\":%s}\n", json::quote(msg).c_str());
            else std::fprintf(stderr, "cowgit: %s\n", msg.c_str());
            return 1;
        }
        if (const char *home = std::getenv("HOME"); home && *home) {
            update_posix_rc_file(fs::path(home) / ".profile", shim_dir, true);
            if (fs::exists(fs::path(home) / ".bashrc", ec)) {
                update_posix_rc_file(fs::path(home) / ".bashrc", shim_dir, true);
            }
            if (fs::exists(fs::path(home) / ".zshrc", ec)) {
                update_posix_rc_file(fs::path(home) / ".zshrc", shim_dir, true);
            }
        }
#endif
        if (as_json) {
            std::printf("{\"ok\":true,\"enabled\":true,\"shim_dir\":%s,\"real_git\":%s}\n",
                        json::quote(to_generic_string(shim_dir)).c_str(),
                        json::quote(to_generic_string(real_git)).c_str());
        } else {
            std::printf("Enabled reversible CowGit Git shim at %s\n"
                        "  real git : %s\n"
                        "  bypass   : COWGIT_SHIM_BYPASS=1 git ...\n"
                        "  disable  : cowgit shim disable\n"
                        "Open a new shell for PATH updates to take effect.\n",
                        to_generic_string(shim_dir).c_str(),
                        to_generic_string(real_git).c_str());
        }
        return 0;
    }

    if (sub == "disable") {
        fs::remove_all(shim_dir, ec);
#ifdef _WIN32
        std::string err;
        update_windows_user_path(shim_dir, false, &err);
#else
        if (const char *home = std::getenv("HOME"); home && *home) {
            update_posix_rc_file(fs::path(home) / ".profile", shim_dir, false);
            update_posix_rc_file(fs::path(home) / ".bashrc", shim_dir, false);
            update_posix_rc_file(fs::path(home) / ".zshrc", shim_dir, false);
        }
#endif
        if (as_json) {
            std::printf("{\"ok\":true,\"enabled\":false,\"shim_dir\":%s}\n",
                        json::quote(to_generic_string(shim_dir)).c_str());
        } else {
            std::printf("Disabled CowGit Git shim and restored PATH.\n");
        }
        return 0;
    }

    const std::string msg = "usage: cowgit shim <enable|disable|status>";
    if (as_json) std::printf("{\"ok\":false,\"error\":%s}\n", json::quote(msg).c_str());
    else std::fprintf(stderr, "cowgit: %s\n", msg.c_str());
    return 2;
}

} // namespace cowgit
