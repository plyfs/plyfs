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
#include <io.h>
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

bool paths_same_file(const fs::path &a, const fs::path &b) {
    if (a.empty() || b.empty()) return false;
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

bool is_valid_git_binary(const fs::path &cand,
                         const fs::path &skip_dir,
                         const fs::path &self_exe) {
    if (cand.empty()) return false;
    std::error_code ec;
    if (!fs::is_regular_file(cand, ec)) return false;
    if (!skip_dir.empty() && paths_same_dir(cand.parent_path(), skip_dir)) return false;
    if (!self_exe.empty() && paths_same_file(cand, self_exe)) return false;
#ifndef _WIN32
    if (::access(cand.c_str(), X_OK) != 0) return false;
#endif
    return true;
}

fs::path resolve_cowgit_cli_exe(const fs::path &shim_dir, const fs::path &self_exe) {
    std::string recorded;
    if (read_text_file(shim_dir / "cowgit.path", &recorded)) {
        while (!recorded.empty() && (recorded.back() == '\n' || recorded.back() == '\r' || recorded.back() == ' ')) {
            recorded.pop_back();
        }
        if (!recorded.empty()) {
            const fs::path cand(recorded);
            std::error_code ec;
            if (fs::is_regular_file(cand, ec) && !paths_same_dir(cand.parent_path(), shim_dir)) {
                return cand;
            }
        }
    }
    const char *path_env = std::getenv("PATH");
#ifdef _WIN32
    const char sep = ';';
    const std::string bin_name = "cowgit.exe";
#else
    const char sep = ':';
    const std::string bin_name = "cowgit";
#endif
    if (path_env) {
        std::string all(path_env);
        std::size_t pos = 0;
        std::error_code ec;
        while (pos <= all.size()) {
            const std::size_t next = all.find(sep, pos);
            const std::string item = (next == std::string::npos) ? all.substr(pos) : all.substr(pos, next - pos);
            pos = (next == std::string::npos) ? (all.size() + 1) : (next + 1);
            if (item.empty()) continue;
            const fs::path dir(item);
            if (!shim_dir.empty() && paths_same_dir(dir, shim_dir)) continue;
            const fs::path cand = dir / bin_name;
            if (fs::is_regular_file(cand, ec)) {
                return cand;
            }
        }
    }
    return self_exe;
}

fs::path find_real_git(const fs::path &skip_dir, const fs::path &self_exe = {}) {
    if (const char *override_git = std::getenv("COWGIT_REAL_GIT"); override_git && *override_git) {
        const fs::path cand(override_git);
        if (is_valid_git_binary(cand, skip_dir, self_exe)) {
            return cand;
        }
    }

    const fs::path self_dir = self_exe.empty() ? fs::path{} : self_exe.parent_path();
    // Prefer an explicit co-located git-real binary (L3 binary replacement) before scanning PATH
    // so Git-for-Windows cmd/git.exe wrappers earlier in PATH cannot loop back into self_dir.
    if (!self_dir.empty()) {
#ifdef _WIN32
        const fs::path sibling_real = self_dir / "git-real.exe";
#else
        const fs::path sibling_real = self_dir / "git-real";
#endif
        if (is_valid_git_binary(sibling_real, skip_dir, self_exe)) {
            return sibling_real;
        }
    }

    const char *path_env = std::getenv("PATH");
#ifdef _WIN32
    const char sep = ';';
    const std::vector<std::string> names = {"git.exe", "git.cmd"};
    fs::path git_root_to_skip_wrappers;
    if (!self_dir.empty() && to_lower_ascii(self_dir.filename().string()) == "bin" &&
        !self_dir.parent_path().empty() &&
        to_lower_ascii(self_dir.parent_path().filename().string()).rfind("mingw", 0) == 0) {
        git_root_to_skip_wrappers = self_dir.parent_path().parent_path();
    }
#else
    const char sep = ':';
    const std::vector<std::string> names = {"git"};
#endif
    if (path_env) {
        std::string all(path_env);
        std::size_t pos = 0;
        while (pos <= all.size()) {
            const std::size_t next = all.find(sep, pos);
            const std::string item = (next == std::string::npos) ? all.substr(pos) : all.substr(pos, next - pos);
            pos = (next == std::string::npos) ? (all.size() + 1) : (next + 1);
            if (item.empty()) continue;
            const fs::path dir(item);
            if (!skip_dir.empty() && paths_same_dir(dir, skip_dir)) continue;
            if (!self_dir.empty() && paths_same_dir(dir, self_dir)) continue;
#ifdef _WIN32
            if (!git_root_to_skip_wrappers.empty()) {
                const std::string leaf = to_lower_ascii(dir.filename().string());
                if ((leaf == "cmd" || leaf == "bin") &&
                    paths_same_dir(dir.parent_path(), git_root_to_skip_wrappers)) {
                    continue;
                }
            }
#endif
            for (const auto &n : names) {
                const fs::path cand = dir / n;
                if (is_valid_git_binary(cand, skip_dir, self_exe)) {
                    return cand;
                }
            }
        }
    }

    // Fallback probes for geek binary-replacement setups where real git lives in git-core or mingw64.
    std::vector<fs::path> fallbacks;
#ifdef _WIN32
    if (!self_dir.empty() && !self_dir.parent_path().empty()) {
        const fs::path root = self_dir.parent_path();
        fallbacks.push_back(root / "mingw64" / "bin" / "git.exe");
        fallbacks.push_back(root / "mingw64" / "libexec" / "git-core" / "git.exe");
    }
    if (const char *pf = std::getenv("ProgramFiles"); pf && *pf) {
        fallbacks.push_back(fs::path(pf) / "Git" / "mingw64" / "bin" / "git.exe");
        fallbacks.push_back(fs::path(pf) / "Git" / "mingw64" / "libexec" / "git-core" / "git.exe");
    }
    if (const char *pf86 = std::getenv("ProgramFiles(x86)"); pf86 && *pf86) {
        fallbacks.push_back(fs::path(pf86) / "Git" / "mingw64" / "bin" / "git.exe");
        fallbacks.push_back(fs::path(pf86) / "Git" / "mingw64" / "libexec" / "git-core" / "git.exe");
    }
#else
    fallbacks.push_back("/usr/lib/git-core/git");
    fallbacks.push_back("/usr/libexec/git-core/git");
#endif
    for (const auto &cand : fallbacks) {
        if (is_valid_git_binary(cand, skip_dir, self_exe)) {
            return cand;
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

bool current_dir_is_workspace_root(const fs::path &dir) {
    const fs::path cg_root = dir / kCowgitDirName;
    WorkspaceConfig wcfg;
    return load_workspace_config(cg_root, &wcfg) && wcfg.is_workspace;
}

fs::path find_enclosing_git_root(const fs::path &start_dir) {
    std::error_code ec;
    fs::path cur = normalize_abs_path(start_dir);
    for (int depth = 0; depth < 32 && !cur.empty(); ++depth) {
        if (fs::exists(cur / ".git", ec)) return cur;
        const fs::path parent = cur.parent_path();
        if (parent == cur) break;
        cur = parent;
    }
    return start_dir;
}

bool repo_is_explicitly_disabled(const fs::path &dir) {
    const fs::path root = find_enclosing_git_root(dir);
    const RepoCowgitConfig rcfg = load_repo_config(root);
    return rcfg.enabled_set && !rcfg.enabled;
}

bool repo_has_cowgit_opt_in(const fs::path &dir) {
    const fs::path root = find_enclosing_git_root(dir);
    const RepoCowgitConfig rcfg = load_repo_config(root);
    if (rcfg.enabled_set) return rcfg.enabled;
    std::error_code ec;
    if (!rcfg.local_source_file.empty()) return true;
    if (fs::is_regular_file(root / ".cowgit.toml", ec)) return true;
    if (fs::is_regular_file(root / ".cursor" / "worktrees.json", ec)) return true;
    if (is_dir_in_global_shim_dirs(root)) return true;
    bool found_store = false;
    resolve_cowgit_root(root, "", &found_store, false);
    return found_store;
}

bool is_tty_interactive() {
#ifdef _WIN32
    return _isatty(_fileno(stdin)) != 0 && _isatty(_fileno(stderr)) != 0;
#else
    return ::isatty(STDIN_FILENO) != 0 && ::isatty(STDERR_FILENO) != 0;
#endif
}

bool is_inside_native_work_tree(const fs::path &real_git, const fs::path &dir) {
    if (real_git.empty()) return false;
    auto r = run_process({real_git.string(), "rev-parse", "--is-inside-work-tree"}, dir);
    if (r.exit_code != 0) return false;
    std::string out = r.stdout_str;
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) out.pop_back();
    return out == "true";
}

bool is_compatible_cowgit_worktree_add(int argc, char **argv, int start_idx) {
    int positional = 0;
    for (int i = start_idx; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "-b" || a == "--base" || a == "--frontend" || a == "--share-ignored") {
            if (i + 1 >= argc) return false;
            ++i;
            continue;
        }
        if (!a.empty() && a[0] == '-') {
            // Passthrough unsupported native flags (-B, -d/--detach, --orphan, --no-checkout, -f, -h, etc.)
            return false;
        }
        ++positional;
    }
    return positional >= 1 && positional <= 2;
}

bool should_intercept_clone(int argc, char **argv, int start_idx, const fs::path &dir) {
    if (!current_dir_is_workspace_root(dir)) return false;
    int positional = 0;
    for (int i = start_idx; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--full") continue;
        if (!a.empty() && a[0] == '-') {
            // Passthrough --bare, --mirror, --depth, -b, --recursive, etc.
            return false;
        }
        ++positional;
    }
    return positional >= 1 && positional <= 2;
}

bool parse_managed_worktree_remove(int argc, char **argv, int start_idx, const fs::path &dir,
                                   std::string *target_out, bool *force_out) {
    bool force = false;
    std::string target;
    for (int i = start_idx; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "-f" || a == "--force") {
            force = true;
            continue;
        }
        if (!a.empty() && a[0] == '-') {
            return false;
        }
        if (!target.empty()) return false;
        target = a;
    }
    if (target.empty()) return false;

    std::error_code ec;
    const fs::path cwd = normalize_abs_path(dir);
    std::vector<fs::path> candidates;
    candidates.push_back(resolve_cowgit_root(target, ""));
    candidates.push_back(resolve_cowgit_root(cwd, ""));
    candidates.push_back(cwd / kCowgitDirName);

    StoreEntry entry;
    for (const auto &root : candidates) {
        if (fs::is_directory(root, ec) && find_registry_entry(root, target, &entry)) {
            if (entry.kind == EntryKind::Worktree) {
                if (target_out) *target_out = entry.id;
                if (force_out) *force_out = force;
                return true;
            }
        }
    }
    return false;
}

bool find_enclosing_managed_entry(const fs::path &dir, fs::path *cg_root_out, StoreEntry *entry_out) {
    std::error_code ec;
    const fs::path norm_dir = normalize_abs_path(dir);
    std::string dir_s = to_generic_string(norm_dir);
#ifdef _WIN32
    dir_s = to_lower_ascii(dir_s);
#endif
    std::vector<fs::path> roots;
    auto push_root = [&](const fs::path &r) {
        if (!r.empty() && fs::is_directory(r, ec)) {
            roots.push_back(r);
        }
    };
    push_root(resolve_cowgit_root(norm_dir, ""));
    push_root(norm_dir / kCowgitDirName);
    // Also check if `.git` file points inside a `.cowgit` or shared repo with a sibling `.cowgit`
    for (const auto &root : roots) {
        std::vector<StoreEntry> entries;
        if (!load_registry(root, &entries)) continue;
        for (const auto &e : entries) {
            if (e.kind != EntryKind::Worktree && e.kind != EntryKind::Repo) continue;
            if (e.mount_point_abs.empty()) continue;
            std::string mp = to_generic_string(normalize_abs_path(e.mount_point_abs));
#ifdef _WIN32
            mp = to_lower_ascii(mp);
#endif
            if (dir_s == mp ||
                (dir_s.size() > mp.size() && dir_s.compare(0, mp.size(), mp) == 0 && dir_s[mp.size()] == '/')) {
                if (cg_root_out) *cg_root_out = root;
                if (entry_out) *entry_out = e;
                return true;
            }
        }
    }
    return false;
}

bool build_virtual_switch_or_reset_args(const fs::path &cowgit_cli,
                                        const fs::path &cg_root,
                                        const StoreEntry &entry,
                                        const fs::path &target_cwd,
                                        const std::string &git_cmd,
                                        int argc, char **argv, int start_idx,
                                        std::vector<std::string> *args_out) {
    if (git_cmd == "reset") {
        bool saw_hard = false;
        std::string ref;
        for (int i = start_idx; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--hard") {
                saw_hard = true;
            } else if (!a.empty() && a[0] == '-') {
                return false; // --soft, --mixed, -q, --, etc. pass through
            } else if (ref.empty()) {
                ref = a;
            } else {
                return false; // pathspec reset passes through
            }
        }
        if (!saw_hard) return false;
        *args_out = {cowgit_cli.string(), "--cowgit-cli", "--store-dir", cg_root.string(),
                     "worktree", "reset", entry.id, "--hard"};
        if (!ref.empty()) args_out->push_back(ref);
        return true;
    }

    if (git_cmd == "switch" || git_cmd == "checkout") {
        std::string new_branch;
        std::string target_ref;
        bool detach = false;
        bool force = false;
        for (int i = start_idx; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--") return false; // file checkout passes through
            if (((git_cmd == "switch" && (a == "-c" || a == "--create")) ||
                 (git_cmd == "checkout" && a == "-b")) && i + 1 < argc) {
                if (!new_branch.empty()) return false;
                new_branch = argv[++i];
            } else if (a == "-d" || a == "--detach") {
                detach = true;
            } else if (a == "-f" || a == "--force") {
                force = true;
            } else if (!a.empty() && a[0] == '-') {
                return false; // unsupported flag (-B, -C, -m, --orphan, -t, etc.) passes through
            } else if (target_ref.empty()) {
                target_ref = a;
            } else {
                return false; // multiple positionals (e.g. `git checkout ref file.txt`) pass through
            }
        }
        if (target_ref.empty() && new_branch.empty()) return false;
        if (git_cmd == "checkout" && new_branch.empty() && !target_ref.empty()) {
            // Never intercept `git checkout <existing-file>`!
            std::error_code ec;
            if (fs::exists(target_cwd / fs::u8path(target_ref), ec)) return false;
        }
        *args_out = {cowgit_cli.string(), "--cowgit-cli", "--store-dir", cg_root.string(),
                     "worktree", "switch", entry.id};
        if (!target_ref.empty()) args_out->push_back(target_ref);
        if (!new_branch.empty()) {
            args_out->push_back("-c");
            args_out->push_back(new_branch);
        }
        if (detach) args_out->push_back("--detach");
        if (force) args_out->push_back("--force");
        return true;
    }

    if (git_cmd == "clean") {
        bool has_action = false;
        std::vector<std::string> pass_flags;
        for (int i = start_idx; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--force") {
                has_action = true;
                pass_flags.push_back(a);
            } else if (a == "--dry-run") {
                has_action = true;
                pass_flags.push_back(a);
            } else if (a.size() >= 2 && a[0] == '-' && a[1] != '-') {
                for (std::size_t k = 1; k < a.size(); ++k) {
                    if (a[k] == 'f' || a[k] == 'n') has_action = true;
                    else if (a[k] != 'd' && a[k] != 'x') return false; // -i, -e, -X, -q pass through
                }
                pass_flags.push_back(a);
            } else {
                return false; // pathspecs or unsupported flags pass through to real git
            }
        }
        if (!has_action) return false;
        *args_out = {cowgit_cli.string(), "--cowgit-cli", "--store-dir", cg_root.string(),
                     "worktree", "clean", entry.id};
        for (const auto &f : pass_flags) args_out->push_back(f);
        return true;
    }
    return false;
}

int exec_passthrough(const fs::path &real_git, int argc, char **argv, int next_hop) {
    // Preserve basename "git"/"git.exe" for argv[0] even when real_git is named git-real[.exe],
    // because native git inspects argv[0] for multicall `git-<builtin>` dispatch.
    const std::string next_hop_str = std::to_string(next_hop);
#ifdef _WIN32
    SetEnvironmentVariableA("COWGIT_SHIM_HOP", next_hop_str.c_str());
    const fs::path argv0_path =
        real_git.parent_path().empty() ? fs::path("git.exe") : (real_git.parent_path() / "git.exe");
    std::vector<std::string> cmd;
    cmd.push_back(argv0_path.string());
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
    ::setenv("COWGIT_SHIM_HOP", next_hop_str.c_str(), 1);
    const fs::path argv0_path =
        real_git.parent_path().empty() ? fs::path("git") : (real_git.parent_path() / "git");
    std::vector<char *> cargv;
    cargv.reserve(static_cast<std::size_t>(argc) + 1);
    std::string gstr = real_git.string();
    std::string argv0_str = argv0_path.string();
    cargv.push_back(const_cast<char *>(argv0_str.c_str()));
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
    int hop = 0;
    if (const char *hop_env = std::getenv("COWGIT_SHIM_HOP"); hop_env && *hop_env) {
        hop = std::atoi(hop_env);
        if (hop >= 8) {
            std::fprintf(stderr,
                         "cowgit shim: passthrough recursion detected (hop=%d); "
                         "set COWGIT_REAL_GIT=/path/to/real/git or place git-real beside replaced git\n",
                         hop);
            return 127;
        }
    }

    const fs::path shim_dir = get_shim_dir();
    const fs::path self_exe = get_self_exe_path();
    const fs::path cowgit_cli = resolve_cowgit_cli_exe(shim_dir, self_exe);
    const fs::path real_git = find_real_git(shim_dir, self_exe);
    if (real_git.empty()) {
        std::fprintf(stderr,
                     "cowgit shim: unable to locate real git binary in PATH (set COWGIT_REAL_GIT=/path/to/git)\n");
        return 127;
    }

    // Honor explicit bypass escape hatch
    if (const char *bypass = std::getenv("COWGIT_SHIM_BYPASS"); bypass && std::string(bypass) == "1") {
        return exec_passthrough(real_git, argc, argv, hop + 1);
    }

    // Parse leading `-C <dir>` options so `git -C <repo> worktree add/remove` and `clone` work too.
    std::error_code cwd_ec;
    fs::path target_cwd = normalize_abs_path(fs::current_path(cwd_ec));
    int cmd_idx = 1;
    while (cmd_idx + 1 < argc && std::string(argv[cmd_idx]) == "-C") {
        const fs::path next_dir(path_from_utf8(argv[cmd_idx + 1]));
        target_cwd = normalize_abs_path(next_dir.is_absolute() ? next_dir : (target_cwd / next_dir));
        cmd_idx += 2;
    }

    // 0. Zero-overhead on-demand auto-remount for non-systemd containers / post-reboot shells:
    //    Only triggers when walking up from target_cwd finds NO `.git` (meaning the FUSE/CoW
    //    worktree would otherwise fail with "fatal: not a git repository").
    {
        bool found_dot_git = false;
        fs::path cur = target_cwd;
        std::error_code gec;
        for (int depth = 0; depth < 64 && !cur.empty(); ++depth) {
            if (fs::exists(cur / ".git", gec)) {
                found_dot_git = true;
                break;
            }
            const fs::path parent = cur.parent_path();
            if (parent == cur) break;
            cur = parent;
        }
        if (!found_dot_git && !cowgit_cli.empty()) {
            std::string cwd_g = to_generic_string(target_cwd);
            while (cwd_g.size() > 1 && cwd_g.back() == '/') cwd_g.pop_back();
#ifdef _WIN32
            const std::string cwd_cmp = to_lower_ascii(cwd_g);
#else
            const std::string cwd_cmp = cwd_g;
#endif
            const auto roots = load_global_cowgit_roots();
            bool matched = false;
            for (const auto &r : roots) {
                std::vector<StoreEntry> entries;
                load_registry(r, &entries);
                for (const auto &e : entries) {
                    if (e.kind != EntryKind::Worktree) continue;
                    if (e.desired_state == "unmounted") continue;
                    if (e.mount_point_abs.empty()) continue;
                    std::string mp_g = to_generic_string(normalize_abs_path(path_from_utf8(e.mount_point_abs)));
                    while (mp_g.size() > 1 && mp_g.back() == '/') mp_g.pop_back();
#ifdef _WIN32
                    const std::string mp_cmp = to_lower_ascii(mp_g);
#else
                    const std::string mp_cmp = mp_g;
#endif
                    const bool is_under = (cwd_cmp == mp_cmp) ||
                                          (cwd_cmp.size() > mp_cmp.size() &&
                                           cwd_cmp.compare(0, mp_cmp.size(), mp_cmp) == 0 &&
                                           cwd_cmp[mp_cmp.size()] == '/');
                    if (is_under) {
                        auto mr = run_process({to_generic_string(cowgit_cli), "--cowgit-cli", "worktree", "mount", e.id, "--quiet"});
                        if (mr.exit_code == 0) {
                            if (!std::getenv("COWGIT_QUIET")) {
                                std::fprintf(stderr, "[cowgit] auto-remounted '%s' at '%s'\n",
                                             e.id.c_str(), e.mount_point_abs.c_str());
                            }
                        } else if (!std::getenv("COWGIT_QUIET")) {
                            std::fprintf(stderr,
                                         "[cowgit] worktree '%s' at '%s' is unmounted and auto-remount failed: %s\n"
                                         "hint: run 'cowgit worktree remount \"%s\" --adopt-stray' to preserve stray files and remount.\n",
                                         e.id.c_str(), e.mount_point_abs.c_str(),
                                         mr.stderr_str.empty() ? "mount failed" : mr.stderr_str.c_str(),
                                         e.mount_point_abs.c_str());
                        }
                        matched = true;
                        break;
                    }
                }
                if (matched) break;
            }
        }
    }

    // 1. Intercept compatible `git [-C <dir>] worktree add ...`:
    //    - Active in opt-in repos (.cowgit.toml, .cursor/worktrees.json, enclosing .cowgit/)
    //    - AND for ordinary native work trees when shim is enabled (using base repo read-only without convert)
    //    - Unsupported flags (-B, --detach, --orphan, --no-checkout, etc.) cleanly pass through to real git.
    if (cmd_idx + 1 < argc && std::string(argv[cmd_idx]) == "worktree" &&
        std::string(argv[cmd_idx + 1]) == "add" &&
        is_compatible_cowgit_worktree_add(argc, argv, cmd_idx + 2)) {
        const bool disabled = repo_is_explicitly_disabled(target_cwd);
        const bool opt_in = !disabled && repo_has_cowgit_opt_in(target_cwd);
        if (!disabled && (opt_in || is_inside_native_work_tree(real_git, target_cwd))) {
            std::vector<std::string> args = {cowgit_cli.string(), "--cowgit-cli", "worktree", "add"};
            for (int i = cmd_idx + 2; i < argc; ++i) args.push_back(argv[i]);
            auto r = run_process(args, target_cwd);
            if (!r.stdout_str.empty()) std::fwrite(r.stdout_str.data(), 1, r.stdout_str.size(), stdout);
            if (!r.stderr_str.empty()) std::fwrite(r.stderr_str.data(), 1, r.stderr_str.size(), stderr);
            if (r.exit_code == 0 && !opt_in && is_tty_interactive() && !std::getenv("COWGIT_QUIET")) {
                std::fprintf(stderr,
                             "cowgit: mounted COW worktree over native repo (base repo untouched; add .cowgit.toml to share node_modules/target/.env)\n");
            }
            return r.exit_code;
        }
    }

    // 2. Symmetric cleanup: `git [-C <dir>] worktree remove <target>` routes CowGit worktrees through `cowgit worktree remove`
    //    so active mounts are unmounted before removal; native git worktrees pass straight through.
    if (cmd_idx + 2 < argc && std::string(argv[cmd_idx]) == "worktree" &&
        std::string(argv[cmd_idx + 1]) == "remove") {
        std::string wt_id;
        bool force = false;
        if (parse_managed_worktree_remove(argc, argv, cmd_idx + 2, target_cwd, &wt_id, &force)) {
            std::vector<std::string> args = {cowgit_cli.string(), "--cowgit-cli", "worktree", "remove", wt_id};
            if (force) args.push_back("--force");
            auto r = run_process(args, target_cwd);
            if (!r.stdout_str.empty()) std::fwrite(r.stdout_str.data(), 1, r.stdout_str.size(), stdout);
            if (!r.stderr_str.empty()) std::fwrite(r.stderr_str.data(), 1, r.stderr_str.size(), stderr);
            return r.exit_code;
        }
    }

    // 3. Intercept `git [-C <dir>] clone ...` ONLY inside a `cowgit workspace init` managed root (passthrough --bare/--mirror/etc.)
    if (cmd_idx + 1 < argc && std::string(argv[cmd_idx]) == "clone" &&
        should_intercept_clone(argc, argv, cmd_idx + 1, target_cwd)) {
        std::vector<std::string> args = {cowgit_cli.string(), "--cowgit-cli", "clone"};
        for (int i = cmd_idx + 1; i < argc; ++i) args.push_back(argv[i]);
        auto r = run_process(args, target_cwd);
        if (!r.stdout_str.empty()) std::fwrite(r.stdout_str.data(), 1, r.stdout_str.size(), stdout);
        if (!r.stderr_str.empty()) std::fwrite(r.stderr_str.data(), 1, r.stderr_str.size(), stderr);
        return r.exit_code;
    }

    // 4. O(1) virtual lower hot-swap / clean for `git switch`, branch-only `git checkout`,
    //    `git reset --hard`, and `git clean -fd[x]` inside a managed CowGit worktree or repo.
    //    Exit code 3 triggers transparent fallback to real git.
    if (cmd_idx < argc) {
        const std::string git_cmd = argv[cmd_idx];
        if (git_cmd == "switch" || git_cmd == "checkout" || git_cmd == "reset" || git_cmd == "clean") {
            fs::path cg_root;
            StoreEntry entry;
            std::vector<std::string> vargs;
            if (find_enclosing_managed_entry(target_cwd, &cg_root, &entry) &&
                build_virtual_switch_or_reset_args(cowgit_cli, cg_root, entry, target_cwd,
                                                   git_cmd, argc, argv, cmd_idx + 1, &vargs)) {
                // Run cowgit from outside the mountpoint so quiesce/remount never invalidates its CWD.
                const fs::path safe_cwd = cg_root.has_parent_path() ? cg_root.parent_path() : fs::path{};
                auto r = run_process(vargs, safe_cwd);
                if (r.exit_code != 3) {
                    if (!r.stdout_str.empty()) std::fwrite(r.stdout_str.data(), 1, r.stdout_str.size(), stdout);
                    if (!r.stderr_str.empty()) std::fwrite(r.stderr_str.data(), 1, r.stderr_str.size(), stderr);
                    return r.exit_code;
                }
            }
        }
    }

    return exec_passthrough(real_git, argc, argv, hop + 1);
}

int cmd_shim(const std::vector<std::string> &args, bool as_json) {
    const std::string sub = args.empty() ? "status" : args[0];
    const fs::path shim_dir = get_shim_dir();
    const fs::path shim_bin = get_shim_binary_path();
    const fs::path real_git = find_real_git(shim_dir, get_self_exe_path());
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
        write_text_file_atomic(shim_dir / "cowgit.path", to_generic_string(self_exe) + "\n", nullptr);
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
