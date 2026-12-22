/**
 * @file cowgit_store.cpp
 */

#include "cowgit_store.h"
#include "cowgit_json.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <thread>

#ifndef _WIN32
#include <fcntl.h>
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#else
#include <windows.h>
#endif

namespace cowgit {

namespace {

class ScopedFileLock {
public:
    ScopedFileLock() = default;
    ~ScopedFileLock() { unlock(); }
    ScopedFileLock(const ScopedFileLock &) = delete;
    ScopedFileLock &operator=(const ScopedFileLock &) = delete;

    bool lock(const fs::path &lock_path, int timeout_ms, std::string *err_out) {
        std::error_code ec;
        if (lock_path.has_parent_path()) {
            fs::create_directories(lock_path.parent_path(), ec);
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
#ifdef _WIN32
        const std::wstring wpath = lock_path.wstring();
        for (;;) {
            HANDLE h = CreateFileW(
                wpath.c_str(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                h_ = h;
                break;
            }
            const DWORD gle = GetLastError();
            if ((gle != ERROR_SHARING_VIOLATION && gle != ERROR_ACCESS_DENIED) ||
                std::chrono::steady_clock::now() >= deadline) {
                if (err_out) *err_out = "failed opening lock file " + lock_path.string() + " (gle=" + std::to_string(gle) + ")";
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        for (;;) {
            OVERLAPPED ov{};
            if (LockFileEx(h_, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, MAXDWORD, MAXDWORD, &ov)) {
                locked_ = true;
                return true;
            }
            const DWORD gle = GetLastError();
            if (gle != ERROR_LOCK_VIOLATION || std::chrono::steady_clock::now() >= deadline) {
                if (err_out) *err_out = "timed out acquiring lock " + lock_path.string() + " (gle=" + std::to_string(gle) + ")";
                unlock();
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
#else
        fd_ = ::open(lock_path.c_str(), O_CREAT | O_RDWR, 0644);
        if (fd_ < 0) {
            if (err_out) *err_out = "failed opening lock file " + lock_path.string();
            return false;
        }
        for (;;) {
            if (::flock(fd_, LOCK_EX | LOCK_NB) == 0) {
                locked_ = true;
                return true;
            }
            if ((errno != EWOULDBLOCK && errno != EINTR) || std::chrono::steady_clock::now() >= deadline) {
                if (err_out) *err_out = "timed out acquiring lock " + lock_path.string();
                unlock();
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
#endif
    }

    void unlock() {
#ifdef _WIN32
        if (h_ != INVALID_HANDLE_VALUE) {
            if (locked_) {
                OVERLAPPED ov{};
                UnlockFileEx(h_, 0, MAXDWORD, MAXDWORD, &ov);
                locked_ = false;
            }
            CloseHandle(h_);
            h_ = INVALID_HANDLE_VALUE;
        }
#else
        if (fd_ >= 0) {
            if (locked_) {
                ::flock(fd_, LOCK_UN);
                locked_ = false;
            }
            ::close(fd_);
            fd_ = -1;
        }
#endif
    }

private:
#ifdef _WIN32
    HANDLE h_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
    bool locked_ = false;
};

bool is_same_volume(const fs::path &a, const fs::path &b) {
#ifdef _WIN32
    const std::string ra = a.root_name().string();
    const std::string rb = b.root_name().string();
    if (ra.size() != rb.size()) return false;
    for (std::size_t i = 0; i < ra.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(ra[i])) !=
            std::tolower(static_cast<unsigned char>(rb[i]))) {
            return false;
        }
    }
    return true;
#else
    struct stat sa{}, sb{};
    fs::path pa = a;
    while (!pa.empty() && ::stat(pa.c_str(), &sa) != 0) {
        fs::path par = pa.parent_path();
        if (par == pa) return false;
        pa = par;
    }
    fs::path pb = b;
    while (!pb.empty() && ::stat(pb.c_str(), &sb) != 0) {
        fs::path par = pb.parent_path();
        if (par == pb) return false;
        pb = par;
    }
    return sa.st_dev == sb.st_dev;
#endif
}

fs::path get_home_dir() {
#ifdef _WIN32
    const char *p = std::getenv("USERPROFILE");
    if (!p || !*p) p = std::getenv("HOME");
#else
    const char *p = std::getenv("HOME");
#endif
    if (!p || !*p) return {};
    return normalize_abs_path(fs::path(p));
}

std::string iso_utc_now() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &t);
#else
    gmtime_r(&t, &tm_utc);
#endif
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return buf;
}

std::string serialize_entry_json(const StoreEntry &e) {
    std::ostringstream os;
    os << "{\n"
       << "  \"kind\": " << json::quote(entry_kind_name(e.kind)) << ",\n"
       << "  \"id\": " << json::quote(e.id) << ",\n"
       << "  \"name\": " << json::quote(e.name) << ",\n"
       << "  \"base_repo\": " << json::quote(e.base_repo) << ",\n"
       << "  \"store_dir_rel\": " << json::quote(e.store_dir_rel) << ",\n"
       << "  \"store_dir_abs\": " << json::quote(e.store_dir_abs) << ",\n"
       << "  \"mount_point_rel\": " << json::quote(e.mount_point_rel) << ",\n"
       << "  \"mount_point_abs\": " << json::quote(e.mount_point_abs) << ",\n"
       << "  \"git_dir_abs\": " << json::quote(e.git_dir_abs) << ",\n"
       << "  \"cow_dir_abs\": " << json::quote(e.cow_dir_abs) << ",\n"
       << "  \"snapshots_dir_abs\": " << json::quote(e.snapshots_dir_abs) << ",\n"
       << "  \"meta_dir_abs\": " << json::quote(e.meta_dir_abs) << ",\n"
       << "  \"branch\": " << json::quote(e.branch) << ",\n"
       << "  \"base_commit\": " << json::quote(e.base_commit) << ",\n"
       << "  \"frontend\": " << json::quote(e.frontend) << ",\n"
       << "  \"upper_backend\": " << json::quote(e.upper_backend) << ",\n"
       << "  \"fsmonitor\": " << (e.fsmonitor ? "true" : "false") << ",\n"
       << "  \"include_dirty\": " << (e.include_dirty ? "true" : "false") << ",\n"
       << "  \"share_ignored\": " << json::string_array(e.share_ignored) << ",\n"
       << "  \"env_submounts\": " << json::string_array(e.env_submounts) << ",\n"
       << "  \"scratch_submounts\": " << json::string_array(e.scratch_submounts) << ",\n"
       << "  \"active_profiles\": " << json::string_array(e.active_profiles) << ",\n"
       << "  \"desired_state\": " << json::quote(e.desired_state.empty() ? "mounted" : e.desired_state) << ",\n"
       << "  \"created_at\": " << json::quote(e.created_at.empty() ? iso_utc_now() : e.created_at) << "\n"
       << "}";
    return os.str();
}

bool deserialize_entry_json(const std::string &obj, StoreEntry *out) {
    if (!out) return false;
    StoreEntry e;
    std::string k;
    if (!json::get_string(obj, "kind", &k) || !parse_entry_kind(k, &e.kind)) {
        return false;
    }
    if (!json::get_string(obj, "id", &e.id) || e.id.empty()) return false;
    json::get_string(obj, "name", &e.name);
    json::get_string(obj, "base_repo", &e.base_repo);
    json::get_string(obj, "store_dir_rel", &e.store_dir_rel);
    json::get_string(obj, "store_dir_abs", &e.store_dir_abs);
    json::get_string(obj, "mount_point_rel", &e.mount_point_rel);
    json::get_string(obj, "mount_point_abs", &e.mount_point_abs);
    json::get_string(obj, "git_dir_abs", &e.git_dir_abs);
    json::get_string(obj, "cow_dir_abs", &e.cow_dir_abs);
    json::get_string(obj, "snapshots_dir_abs", &e.snapshots_dir_abs);
    json::get_string(obj, "meta_dir_abs", &e.meta_dir_abs);
    json::get_string(obj, "branch", &e.branch);
    json::get_string(obj, "base_commit", &e.base_commit);
    json::get_string(obj, "frontend", &e.frontend);
    json::get_string(obj, "upper_backend", &e.upper_backend);
    json::get_bool(obj, "fsmonitor", &e.fsmonitor);
    json::get_bool(obj, "include_dirty", &e.include_dirty);
    json::get_string_array(obj, "share_ignored", &e.share_ignored);
    json::get_string_array(obj, "env_submounts", &e.env_submounts);
    json::get_string_array(obj, "scratch_submounts", &e.scratch_submounts);
    json::get_string_array(obj, "active_profiles", &e.active_profiles);
    if (!json::get_string(obj, "desired_state", &e.desired_state) || e.desired_state.empty()) {
        e.desired_state = "mounted";
    }
    json::get_string(obj, "created_at", &e.created_at);
    *out = std::move(e);
    return true;
}

} // namespace

const char *entry_kind_name(EntryKind k) noexcept {
    switch (k) {
        case EntryKind::Repo: return "repo";
        case EntryKind::Worktree: return "worktree";
        case EntryKind::Sandbox: return "sandbox";
    }
    return "sandbox";
}

bool parse_entry_kind(const std::string &s, EntryKind *out) noexcept {
    if (!out) return false;
    if (s == "repo") { *out = EntryKind::Repo; return true; }
    if (s == "worktree") { *out = EntryKind::Worktree; return true; }
    if (s == "sandbox") { *out = EntryKind::Sandbox; return true; }
    return false;
}

fs::path path_from_utf8(const std::string &s) {
#ifdef _WIN32
    if (s.empty()) return {};
    int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                                   static_cast<int>(s.size()), nullptr, 0);
    if (need > 0) {
        std::wstring w(static_cast<std::size_t>(need), L'\0');
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                            static_cast<int>(s.size()), &w[0], need);
        return fs::path(w);
    }
    need = MultiByteToWideChar(CP_ACP, 0, s.data(),
                               static_cast<int>(s.size()), nullptr, 0);
    if (need > 0) {
        std::wstring w(static_cast<std::size_t>(need), L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.data(),
                            static_cast<int>(s.size()), &w[0], need);
        return fs::path(w);
    }
    return {};
#else
    return fs::path(s);
#endif
}

std::string to_generic_string(const fs::path &p) {
#ifdef _WIN32
    const std::wstring w = p.generic_wstring();
    std::string s;
    if (!w.empty()) {
        int need = WideCharToMultiByte(CP_UTF8, 0, w.data(),
                                       static_cast<int>(w.size()),
                                       nullptr, 0, nullptr, nullptr);
        if (need > 0) {
            s.resize(static_cast<std::size_t>(need));
            WideCharToMultiByte(CP_UTF8, 0, w.data(),
                                static_cast<int>(w.size()),
                                &s[0], need, nullptr, nullptr);
        }
    }
#else
    std::string s = p.generic_string();
#endif
    while (s.size() > 1 && s.back() == '/') {
        if (s.size() == 3 && s[1] == ':') break; // keep "D:/"
        s.pop_back();
    }
    return s;
}

fs::path normalize_abs_path(const fs::path &p) {
    fs::path input = p;
#ifdef _WIN32
    // Translate MSYS2 / Git-Bash (`/d/foo`) and Cygwin (`/cygdrive/d/foo`) drive paths
    // so `msys64/usr/bin/git.exe` output doesn't become `D:/d/foo`.
    std::string raw = to_generic_string(p);
    if (raw.size() >= 11 && raw.compare(0, 10, "/cygdrive/") == 0 &&
        std::isalpha(static_cast<unsigned char>(raw[10])) &&
        (raw.size() == 11 || raw[11] == '/')) {
        const char drive = static_cast<char>(std::toupper(static_cast<unsigned char>(raw[10])));
        raw = std::string(1, drive) + ":" + (raw.size() == 11 ? "/" : raw.substr(11));
        input = path_from_utf8(raw);
    } else if (raw.size() >= 2 && raw[0] == '/' &&
               std::isalpha(static_cast<unsigned char>(raw[1])) &&
               (raw.size() == 2 || raw[2] == '/')) {
        const char drive = static_cast<char>(std::toupper(static_cast<unsigned char>(raw[1])));
        raw = std::string(1, drive) + ":" + (raw.size() == 2 ? "/" : raw.substr(2));
        input = path_from_utf8(raw);
    }
#endif
    std::error_code ec;
    fs::path abs = fs::absolute(input, ec);
    if (ec) abs = input;
    fs::path wk = fs::weakly_canonical(abs, ec);
    if (!ec && !wk.empty()) return wk;
    return abs.lexically_normal();
}

std::string generate_short_id(const std::string &seed) {
    static std::atomic<uint64_t> s_seq{1};
    const auto now_ns = std::chrono::steady_clock::now().time_since_epoch().count();
    const uint64_t seq = s_seq.fetch_add(1, std::memory_order_relaxed);
    uint64_t h = 14695981039346656037ull;
    auto mix = [&](uint64_t v) {
        h ^= v;
        h *= 1099511628211ull;
    };
    for (unsigned char c : seed) mix(c);
    mix(static_cast<uint64_t>(now_ns));
    mix(seq);
#ifdef _WIN32
    mix(static_cast<uint64_t>(GetCurrentProcessId()));
    mix(static_cast<uint64_t>(GetCurrentThreadId()));
#else
    mix(static_cast<uint64_t>(::getpid()));
#endif
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08x", static_cast<unsigned>(h & 0xffffffffu));
    return buf;
}

std::string sanitize_slug(const std::string &raw, const std::string &fallback) {
    std::string out;
    for (unsigned char c : raw) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.') {
            out.push_back(static_cast<char>(c));
        } else if (c == '/' || c == '\\' || c == ' ') {
            if (!out.empty() && out.back() != '-') out.push_back('-');
        }
    }
    while (!out.empty() && (out.front() == '.' || out.front() == '-')) out.erase(out.begin());
    while (!out.empty() && out.back() == '-') out.pop_back();
    if (out.empty()) return fallback;
    if (out.size() > 40) out.resize(40);
    return out;
}

fs::path resolve_cowgit_root(const fs::path &target_path,
                             const std::string &explicit_store_dir,
                             bool *found_existing_out,
                             bool check_self_first) {
    if (found_existing_out) *found_existing_out = false;
    if (!explicit_store_dir.empty()) {
        fs::path p = normalize_abs_path(explicit_store_dir);
        if (found_existing_out) *found_existing_out = fs::is_directory(p);
        return p;
    }
    if (const char *env = std::getenv("COWGIT_STORE_DIR"); env && *env) {
        fs::path p = normalize_abs_path(env);
        if (found_existing_out) *found_existing_out = fs::is_directory(p);
        return p;
    }

    const fs::path abs_target = normalize_abs_path(target_path);
    if (check_self_first) {
        std::error_code ec;
        const fs::path self_cand = abs_target / kCowgitDirName;
        if (fs::is_directory(self_cand, ec)) {
            if (found_existing_out) *found_existing_out = true;
            return self_cand;
        }
    }
    fs::path start_parent = abs_target.parent_path();
    if (start_parent.empty()) start_parent = abs_target;

    const fs::path home = get_home_dir();
    fs::path cur = start_parent;
    while (!cur.empty()) {
        const fs::path parent = cur.parent_path();
        if (parent == cur) break; // stop before filesystem root ("/" or "D:\")
        if (!is_same_volume(start_parent, cur)) break;

        const fs::path candidate = cur / kCowgitDirName;
        std::error_code ec;
        if (fs::is_directory(candidate, ec)) {
            if (found_existing_out) *found_existing_out = true;
            return candidate;
        }
        if (!home.empty() && cur == home) break; // do not climb above $HOME
        cur = parent;
    }

    return start_parent / kCowgitDirName;
}

bool write_text_file_atomic(const fs::path &path,
                            const std::string &content,
                            std::string *err_out) {
    std::error_code ec;
    if (path.has_parent_path()) {
        fs::create_directories(path.parent_path(), ec);
        if (ec) {
            if (err_out) *err_out = "create_directories failed: " + ec.message();
            return false;
        }
    }
    fs::path tmp = path;
    tmp += ".tmp." + generate_short_id(to_generic_string(path));
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            if (err_out) *err_out = "failed opening temp file: " + tmp.string();
            return false;
        }
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs) {
            if (err_out) *err_out = "failed writing temp file: " + tmp.string();
            return false;
        }
    }
#ifdef _WIN32
    const std::wstring wtmp = tmp.wstring();
    const std::wstring wdst = path.wstring();
    DWORD last_err = 0;
    bool moved = false;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (MoveFileExW(wtmp.c_str(), wdst.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            moved = true;
            break;
        }
        last_err = GetLastError();
        if (last_err != ERROR_SHARING_VIOLATION && last_err != ERROR_ACCESS_DENIED) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (!moved) {
        std::error_code ec2;
        fs::remove(tmp, ec2);
        if (err_out) *err_out = "atomic rename failed (gle=" + std::to_string(last_err) + ")";
        return false;
    }
#else
    fs::rename(tmp, path, ec);
    if (ec) {
        std::error_code ec2;
        fs::remove(tmp, ec2);
        if (err_out) *err_out = "atomic rename failed: " + ec.message();
        return false;
    }
#endif
    return true;
}

bool read_text_file(const fs::path &path, std::string *out) {
    if (!out) return false;
#ifdef _WIN32
    for (int attempt = 0; attempt < 10; ++attempt) {
        std::ifstream ifs(path, std::ios::binary);
        if (ifs) {
            std::ostringstream ss;
            ss << ifs.rdbuf();
            *out = ss.str();
            return true;
        }
        std::error_code ec;
        if (!fs::exists(path, ec)) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return false;
#else
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream ss;
    ss << ifs.rdbuf();
    *out = ss.str();
    return true;
#endif
}

bool ensure_cowgit_root(const fs::path &cowgit_root,
                        bool mark_as_workspace,
                        std::string *err_out) {
    std::error_code ec;
    for (const char *sub : {"", "cache", "repos", "worktrees", "sandboxes"}) {
        fs::path d = (*sub) ? (cowgit_root / sub) : cowgit_root;
        fs::create_directories(d, ec);
        if (ec) {
            if (err_out) *err_out = "failed creating " + d.string() + ": " + ec.message();
            return false;
        }
    }

    const fs::path readme = cowgit_root / "README.txt";
    if (!fs::exists(readme, ec)) {
        const std::string body =
            "CowGit Store Directory (powered by PlyFS)\n"
            "=========================================\n\n"
            "Your code, .git metadata, and Copy-on-Write edits are safely stored here:\n"
            "  - repos/      : Managed repositories (`cowgit clone` / `import` / `convert`)\n"
            "  - worktrees/  : Copy-on-Write Git worktrees (`cowgit worktree add`)\n"
            "  - sandboxes/  : Isolated AI Agent / experiment sandboxes (`cowgit run` / `sandbox`)\n"
            "  - cache/      : Shared read-only Git object cache\n\n"
            "Useful recovery commands:\n"
            "  cowgit list                 # List all workspaces and their status\n"
            "  cowgit mount <path>         # Remount a workspace\n"
            "  cowgit restore <path>       # Convert a managed repo back to standard Git\n";
        if (!write_text_file_atomic(readme, body, err_out)) return false;
    }

    const fs::path cfg_path = cowgit_root / "config.json";
    if (!fs::exists(cfg_path, ec)) {
        WorkspaceConfig cfg;
        cfg.is_workspace = mark_as_workspace;
        if (!save_workspace_config(cowgit_root, cfg, err_out)) return false;
    } else if (mark_as_workspace) {
        WorkspaceConfig cfg;
        load_workspace_config(cowgit_root, &cfg);
        if (!cfg.is_workspace) {
            cfg.is_workspace = true;
            if (!save_workspace_config(cowgit_root, cfg, err_out)) return false;
        }
    }

    const fs::path reg_path = cowgit_root / "registry.json";
    if (!fs::exists(reg_path, ec)) {
        if (!write_text_file_atomic(reg_path, "{\n  \"version\": 1,\n  \"entries\": []\n}\n", err_out)) {
            return false;
        }
    }
    (void)register_global_cowgit_root(cowgit_root);
    return true;
}

bool load_workspace_config(const fs::path &cowgit_root, WorkspaceConfig *out) {
    if (!out) return false;
    std::string txt;
    if (!read_text_file(cowgit_root / "config.json", &txt)) return false;
    json::get_bool(txt, "is_workspace", &out->is_workspace);
    json::get_string(txt, "default_frontend", &out->default_frontend);
    json::get_string_array(txt, "default_share_ignored", &out->default_share_ignored);
    return true;
}

bool save_workspace_config(const fs::path &cowgit_root,
                           const WorkspaceConfig &cfg,
                           std::string *err_out) {
    std::ostringstream os;
    os << "{\n"
       << "  \"version\": 1,\n"
       << "  \"is_workspace\": " << (cfg.is_workspace ? "true" : "false") << ",\n"
       << "  \"default_frontend\": " << json::quote(cfg.default_frontend) << ",\n"
       << "  \"default_share_ignored\": " << json::string_array(cfg.default_share_ignored) << "\n"
       << "}\n";
    return write_text_file_atomic(cowgit_root / "config.json", os.str(), err_out);
}

bool write_entry_state(const StoreEntry &entry, std::string *err_out) {
    return write_text_file_atomic(fs::path(entry.meta_dir_abs) / "state.json",
                                  serialize_entry_json(entry) + "\n",
                                  err_out);
}

bool read_entry_state(const fs::path &state_json, StoreEntry *out) {
    std::string txt;
    if (!read_text_file(state_json, &txt)) return false;
    return deserialize_entry_json(txt, out);
}

bool load_registry(const fs::path &cowgit_root, std::vector<StoreEntry> *out) {
    if (!out) return false;
    out->clear();
    std::string txt;
    if (!read_text_file(cowgit_root / "registry.json", &txt)) return true;
    const auto objs = json::split_object_array(txt, "entries");
    for (const auto &obj : objs) {
        StoreEntry e;
        if (deserialize_entry_json(obj, &e)) {
            out->push_back(std::move(e));
        }
    }
    return true;
}

bool save_registry(const fs::path &cowgit_root,
                   const std::vector<StoreEntry> &entries,
                   std::string *err_out) {
    std::ostringstream os;
    os << "{\n  \"version\": 1,\n  \"entries\": [\n";
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) os << ",\n";
        os << serialize_entry_json(entries[i]);
    }
    os << "\n  ]\n}\n";
    return write_text_file_atomic(cowgit_root / "registry.json", os.str(), err_out);
}

bool upsert_registry_entry(const fs::path &cowgit_root,
                           const StoreEntry &entry,
                           std::string *err_out) {
    ScopedFileLock lk;
    if (!lk.lock(cowgit_root / "registry.lock", 10000, err_out)) {
        return false;
    }
    std::vector<StoreEntry> entries;
    load_registry(cowgit_root, &entries);
    bool updated = false;
    for (auto &e : entries) {
        if (e.id == entry.id) {
            e = entry;
            updated = true;
            break;
        }
    }
    if (!updated) entries.push_back(entry);
    const bool ok = save_registry(cowgit_root, entries, err_out);
    lk.unlock();
    if (ok) (void)register_global_cowgit_root(cowgit_root);
    return ok;
}

bool remove_registry_entry(const fs::path &cowgit_root,
                           const std::string &id,
                           std::string *err_out) {
    ScopedFileLock lk;
    if (!lk.lock(cowgit_root / "registry.lock", 10000, err_out)) {
        return false;
    }
    std::vector<StoreEntry> entries;
    load_registry(cowgit_root, &entries);
    entries.erase(std::remove_if(entries.begin(), entries.end(),
                                 [&](const StoreEntry &e) { return e.id == id; }),
                  entries.end());
    return save_registry(cowgit_root, entries, err_out);
}

fs::path global_workspace_index_path() {
    if (const char *ov = std::getenv("COWGIT_GLOBAL_INDEX"); ov && *ov) {
        return fs::path(ov);
    }
#ifdef _WIN32
    if (const char *la = std::getenv("LOCALAPPDATA"); la && *la) {
        return fs::path(la) / "PlyFS" / "cowgit-workspaces.v1.tsv";
    }
    const fs::path home = get_user_home_dir();
    if (!home.empty()) {
        return home / "AppData" / "Local" / "PlyFS" / "cowgit-workspaces.v1.tsv";
    }
    return {};
#else
    if (const char *xdg = std::getenv("XDG_STATE_HOME"); xdg && *xdg) {
        return fs::path(xdg) / "plyfs" / "cowgit-workspaces.v1.tsv";
    }
    const fs::path home = get_user_home_dir();
    if (!home.empty()) {
        return home / ".local" / "state" / "plyfs" / "cowgit-workspaces.v1.tsv";
    }
    return {};
#endif
}

std::vector<fs::path> load_global_cowgit_roots() {
    std::vector<fs::path> out;
    const fs::path idx = global_workspace_index_path();
    if (idx.empty()) return out;
    std::string raw;
    if (!read_text_file(idx, &raw)) return out;

    auto key_of = [](const std::string &s) {
#ifdef _WIN32
        std::string low = s;
        for (char &c : low) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return low;
#else
        return s;
#endif
    };

    std::vector<std::string> seen;
    std::istringstream iss(raw);
    std::string line;
    std::error_code ec;
    while (std::getline(iss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ' || line.back() == '\t')) {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#') continue;
        const fs::path p = normalize_abs_path(fs::path(line));
        if (!fs::is_directory(p, ec)) continue;
        const std::string k = key_of(to_generic_string(p));
        if (std::find(seen.begin(), seen.end(), k) == seen.end()) {
            seen.push_back(k);
            out.push_back(p);
        }
    }
    return out;
}

bool register_global_cowgit_root(const fs::path &cowgit_root) {
    const fs::path idx = global_workspace_index_path();
    if (idx.empty()) return false;
    ScopedFileLock lk;
    fs::path lk_path = idx;
    lk_path += ".lock";
    if (!lk.lock(lk_path, 5000, nullptr)) {
        return false;
    }
    const fs::path norm = normalize_abs_path(cowgit_root);
    const std::string norm_s = to_generic_string(norm);
    if (norm_s.empty()) return false;

    auto key_of = [](const std::string &s) {
#ifdef _WIN32
        std::string low = s;
        for (char &c : low) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return low;
#else
        return s;
#endif
    };

    std::vector<fs::path> roots = load_global_cowgit_roots();
    const std::string target_key = key_of(norm_s);
    bool exists = false;
    for (const auto &r : roots) {
        if (key_of(to_generic_string(r)) == target_key) {
            exists = true;
            break;
        }
    }
    if (!exists) roots.push_back(norm);

    std::ostringstream os;
    os << "# cowgit global workspace index v1\n";
    for (const auto &r : roots) {
        os << to_generic_string(r) << "\n";
    }
    return write_text_file_atomic(idx, os.str());
}

bool find_registry_entry(const fs::path &cowgit_root,
                         const std::string &id_or_path,
                         StoreEntry *out) {
    if (!out) return false;
    std::vector<StoreEntry> entries;
    load_registry(cowgit_root, &entries);
    const std::string norm_q = to_generic_string(normalize_abs_path(path_from_utf8(id_or_path)));
    for (const auto &e : entries) {
        if (e.id == id_or_path || e.name == id_or_path) {
            *out = e;
            return true;
        }
        if (!e.mount_point_abs.empty() &&
            to_generic_string(normalize_abs_path(path_from_utf8(e.mount_point_abs))) == norm_q) {
            *out = e;
            return true;
        }
    }
    return false;
}

bool write_unmounted_sentinel(const StoreEntry &entry, std::string *err_out) {
    if (entry.mount_point_abs.empty()) return true;
    const fs::path mp(entry.mount_point_abs);
    std::error_code ec;
    fs::create_directories(mp, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating mountpoint for sentinel: " + ec.message();
        return false;
    }
    const fs::path cow_dir(entry.cow_dir_abs);
    const fs::path slab_path = cow_dir / "upper.slab";
    const bool has_slab = !entry.cow_dir_abs.empty() && fs::is_regular_file(slab_path, ec);
    const std::string salvage_out = entry.mount_point_abs + ".salvaged";

    std::ostringstream os;
    os << "================================================================\n"
       << "  CowGit Virtual Workspace (Not Currently Mounted)\n"
       << "================================================================\n\n"
       << "DON'T PANIC - Your code and uncommitted edits are 100% SAFE!\n\n"
       << "  Kind           : " << entry_kind_name(entry.kind) << "\n"
       << "  ID             : " << entry.id << "\n"
       << "  Git metadata   : " << entry.git_dir_abs << "\n"
       << "  Upper storage  : " << (has_slab ? "SlabUpper (upper.slab WAL + CRC32)" : "Loose upper directory") << "\n"
       << "  Your edits/COW : " << (has_slab ? to_generic_string(slab_path) : entry.cow_dir_abs) << "\n\n"
       << "1) To remount the live workspace:\n"
       << "   cowgit mount \"" << entry.mount_point_abs << "\"\n"
       << "   (or recover all disconnected workspaces: cowgit recover)\n\n"
       << "2) Driver-free offline data salvage (works even if WinFsp/FUSE is unavailable):\n"
       << "   cowgit salvage \"" << entry.id << "\" --out \"" << salvage_out << "\"\n"
       << "   cowgit salvage \"" << (has_slab ? to_generic_string(slab_path) : entry.cow_dir_abs)
       << "\" --out \"" << salvage_out << "\"\n";
    if (entry.kind == EntryKind::Repo) {
        os << "\n3) To convert back to a standard standalone Git repository:\n"
           << "   cowgit restore \"" << entry.mount_point_abs << "\"\n";
    }
    os << "================================================================\n";
    return write_text_file_atomic(mp / kSentinelFileName, os.str(), err_out);
}

bool prepare_mountpoint_for_mount(const fs::path &mount_point,
                                  bool remove_dir_for_mount,
                                  std::string *err_out) {
    std::error_code ec;
    if (!fs::exists(mount_point, ec)) {
        if (!remove_dir_for_mount) {
            fs::create_directories(mount_point, ec);
            if (ec) {
                if (err_out) *err_out = "failed creating mountpoint: " + ec.message();
                return false;
            }
        }
        return true;
    }
    if (!fs::is_directory(mount_point, ec)) {
        if (err_out) *err_out = "mountpoint exists and is not a directory: " + mount_point.string();
        return false;
    }
    bool saw_sentinel = false;
    for (const auto &it : fs::directory_iterator(mount_point, ec)) {
        if (ec) {
            if (err_out) *err_out = "failed scanning mountpoint: " + ec.message();
            return false;
        }
        const std::string fname = it.path().filename().string();
        if (fname == kSentinelFileName) {
            saw_sentinel = true;
        } else {
            if (err_out) {
                *err_out = "refusing to mount onto non-empty directory containing '" +
                           fname + "': " + to_generic_string(mount_point) +
                           " (re-run with '--adopt-stray' to migrate files written while unmounted into the upper layer, or move/remove them first)";
            }
            return false;
        }
    }
    if (saw_sentinel) {
        fs::remove(mount_point / kSentinelFileName, ec);
        if (ec) {
            if (err_out) *err_out = "failed removing unmounted sentinel: " + ec.message();
            return false;
        }
    }
    if (remove_dir_for_mount) {
        fs::remove(mount_point, ec);
        if (ec) {
            if (err_out) *err_out = "failed removing empty mountpoint for driver: " + ec.message();
            return false;
        }
    }
    return true;
}

std::uintmax_t remove_all_force(const fs::path &path, std::error_code &ec) {
    ec.clear();
#ifdef _WIN32
    auto clear_readonly = [](const fs::path &p) {
        const std::wstring wp = p.wstring();
        const DWORD attrs = GetFileAttributesW(wp.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
            SetFileAttributesW(wp.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
        }
    };
    std::error_code walk_ec;
    if (fs::exists(path, walk_ec)) {
        clear_readonly(path);
        for (const auto &it : fs::recursive_directory_iterator(
                 path, fs::directory_options::skip_permission_denied, walk_ec)) {
            clear_readonly(it.path());
        }
    }
    std::uintmax_t n = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {
        ec.clear();
        n = fs::remove_all(path, ec);
        if (!ec) return n;
        Sleep(100);
    }
    return n;
#else
    return fs::remove_all(path, ec);
#endif
}

fs::path get_user_home_dir() {
    return get_home_dir();
}

fs::path current_executable_path() {
#ifdef _WIN32
    std::wstring buf(1024, L'\0');
    for (;;) {
        const DWORD n = GetModuleFileNameW(nullptr, &buf[0], static_cast<DWORD>(buf.size()));
        if (n == 0) return {};
        if (n < buf.size() - 1) {
            buf.resize(n);
            return normalize_abs_path(fs::path(buf));
        }
        buf.resize(buf.size() * 2);
    }
#elif defined(__APPLE__)
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    if (size == 0) return {};
    std::string buf(size, '\0');
    if (_NSGetExecutablePath(&buf[0], &size) != 0) return {};
    return normalize_abs_path(fs::path(buf.c_str()));
#else
    std::error_code ec;
    const fs::path p = fs::read_symlink("/proc/self/exe", ec);
    if (ec || p.empty()) return {};
    return normalize_abs_path(p);
#endif
}

fs::path resolve_env_tool_script(const fs::path &exe_dir,
                                 const std::string &override_path) {
    std::error_code ec;
    std::string ov = override_path;
    if (ov.empty()) {
        if (const char *env_ov = std::getenv("PLYFS_ENV_TOOL"); env_ov && *env_ov) {
            ov = env_ov;
        }
    }
    if (!ov.empty()) {
        const fs::path p = normalize_abs_path(fs::path(ov));
        if (fs::is_regular_file(p, ec)) return p;
        return {};
    }

    fs::path dir = exe_dir;
    if (dir.empty()) {
        const fs::path self = current_executable_path();
        if (!self.empty()) dir = self.parent_path();
    }
    if (dir.empty()) return {};

    std::error_code cwd_ec;
    const fs::path cwd_path = fs::current_path(cwd_ec);
    const fs::path candidates[] = {
        dir / ".." / "share" / "plyfs" / "tools" / "plyfs-env.py",
        dir / "tools" / "plyfs-env.py",
        dir / ".." / "tools" / "plyfs-env.py",
        dir / ".." / ".." / "tools" / "plyfs-env.py",
        dir / ".." / ".." / ".." / "tools" / "plyfs-env.py",
        cwd_ec ? fs::path() : (cwd_path / "tools" / "plyfs-env.py"),
    };
    for (const auto &cand : candidates) {
        if (cand.empty()) continue;
        ec.clear();
        const fs::path norm = normalize_abs_path(cand);
        if (fs::is_regular_file(norm, ec)) {
            return norm;
        }
    }
    return {};
}

void cleanup_external_mountpoint(const StoreEntry &entry) {
    if (entry.mount_point_abs.empty()) return;
    std::error_code ec;
    const fs::path mp(entry.mount_point_abs);
    if (!fs::is_directory(mp, ec)) return;
    if (!entry.store_dir_abs.empty()) {
        std::string mp_s = to_generic_string(normalize_abs_path(mp));
        std::string st_s = to_generic_string(normalize_abs_path(entry.store_dir_abs));
#ifdef _WIN32
        auto low = [](std::string s) {
            for (char &c : s) {
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            }
            return s;
        };
        mp_s = low(mp_s);
        st_s = low(st_s);
#endif
        const std::string st_prefix = (st_s.back() == '/') ? st_s : (st_s + "/");
        if (mp_s == st_s || mp_s.rfind(st_prefix, 0) == 0) {
            return; // Inside store_dir_abs; caller's remove_all_force(store_dir_abs) handles it
        }
    }
#ifdef __APPLE__
    remove_all_force(mp, ec);
#else
    prepare_mountpoint_for_mount(mp, true);
#endif
}

namespace {

bool copy_stray_tree_into(const fs::path &src_root,
                          const fs::path &dst_root,
                          std::string *err_out) {
    std::error_code ec;
    fs::create_directories(dst_root, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating directory " + to_generic_string(dst_root) + ": " + ec.message();
        return false;
    }
    for (auto it = fs::recursive_directory_iterator(src_root, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator();
         it.increment(ec)) {
        const fs::path rel = it->path().lexically_relative(src_root);
        if (rel.empty() || rel == ".") continue;
        const fs::path dst = dst_root / rel;
        std::error_code st_ec;
        const fs::file_status st = fs::symlink_status(it->path(), st_ec);
        if (st_ec) continue;
        if (fs::is_symlink(st)) {
            const fs::path target = fs::read_symlink(it->path(), st_ec);
            if (!st_ec) {
                fs::create_directories(dst.parent_path(), st_ec);
                fs::remove(dst, st_ec);
                fs::create_symlink(target, dst, st_ec);
                if (st_ec && err_out) {
                    *err_out = "failed adopting symlink '" + to_generic_string(rel) + "': " + st_ec.message();
                    return false;
                }
            }
        } else if (fs::is_directory(st)) {
            fs::create_directories(dst, st_ec);
            if (st_ec && err_out) {
                *err_out = "failed creating adopted dir '" + to_generic_string(rel) + "': " + st_ec.message();
                return false;
            }
        } else if (fs::is_regular_file(st)) {
            fs::create_directories(dst.parent_path(), st_ec);
            fs::copy_file(it->path(), dst, fs::copy_options::overwrite_existing, st_ec);
            if (st_ec) {
                if (err_out) *err_out = "failed adopting file '" + to_generic_string(rel) + "': " + st_ec.message();
                return false;
            }
        }
    }
    if (ec) {
        if (err_out) *err_out = "failed scanning stray staging directory: " + ec.message();
        return false;
    }
    return true;
}

bool move_or_copy_entry(const fs::path &src, const fs::path &dst, std::string *err_out) {
    std::error_code ec;
    fs::create_directories(dst.parent_path(), ec);
    fs::rename(src, dst, ec);
    if (!ec) return true;
    ec.clear();
    const fs::file_status st = fs::symlink_status(src, ec);
    if (fs::is_directory(st)) {
        if (!copy_stray_tree_into(src, dst, err_out)) return false;
        remove_all_force(src, ec);
        return true;
    }
    if (fs::is_symlink(st)) {
        const fs::path target = fs::read_symlink(src, ec);
        if (ec) {
            if (err_out) *err_out = "failed reading symlink " + to_generic_string(src) + ": " + ec.message();
            return false;
        }
        fs::remove(dst, ec);
        fs::create_symlink(target, dst, ec);
        if (ec) {
            if (err_out) *err_out = "failed staging symlink " + to_generic_string(src) + ": " + ec.message();
            return false;
        }
        fs::remove(src, ec);
        return true;
    }
    fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        if (err_out) *err_out = "failed staging file " + to_generic_string(src) + ": " + ec.message();
        return false;
    }
    fs::remove(src, ec);
    return true;
}

} // namespace

bool stage_stray_mountpoint_files(const StoreEntry &entry,
                                  fs::path *stage_dir_out,
                                  std::size_t *count_out,
                                  std::string *err_out) {
    if (stage_dir_out) stage_dir_out->clear();
    if (count_out) *count_out = 0;

    const fs::path mp = path_from_utf8(entry.mount_point_abs);
    std::error_code ec;
    if (!fs::exists(mp, ec) || !fs::is_directory(mp, ec)) {
        return true;
    }

    std::vector<fs::path> stray;
    for (const auto &it : fs::directory_iterator(mp, ec)) {
        if (ec) {
            if (err_out) *err_out = "failed scanning mountpoint for stray files: " + ec.message();
            return false;
        }
        if (it.path().filename().string() == kSentinelFileName) continue;
        stray.push_back(it.path());
    }
    if (stray.empty()) return true;

    const fs::path meta = path_from_utf8(entry.meta_dir_abs);
    fs::path stage_dir;
    for (int attempt = 0; attempt < 16; ++attempt) {
        const fs::path cand = meta / ("stray-adopt-" + std::to_string(static_cast<long long>(std::time(nullptr))) +
                                      (attempt == 0 ? "" : ("-" + std::to_string(attempt))));
        ec.clear();
        if (!fs::exists(cand, ec)) {
            stage_dir = cand;
            break;
        }
    }
    if (stage_dir.empty()) {
        if (err_out) *err_out = "failed allocating stray staging directory under " + to_generic_string(meta);
        return false;
    }
    fs::create_directories(stage_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating stray staging directory: " + ec.message();
        return false;
    }

    std::vector<fs::path> moved_names;
    for (const auto &src : stray) {
        const fs::path name = src.filename();
        std::string merr;
        if (!move_or_copy_entry(src, stage_dir / name, &merr)) {
            // Roll back already-moved entries so no stray file is left stranded.
            for (const auto &mn : moved_names) {
                (void)move_or_copy_entry(stage_dir / mn, mp / mn, nullptr);
            }
            remove_all_force(stage_dir, ec);
            if (err_out) *err_out = merr;
            return false;
        }
        moved_names.push_back(name);
    }

    if (stage_dir_out) *stage_dir_out = stage_dir;
    if (count_out) *count_out = moved_names.size();
    return true;
}

bool apply_staged_stray_files(const fs::path &stage_dir,
                              const fs::path &mount_point,
                              std::string *err_out) {
    if (stage_dir.empty()) return true;
    std::error_code ec;
    if (!fs::exists(stage_dir, ec)) return true;
    if (!copy_stray_tree_into(stage_dir, mount_point, err_out)) {
        return false;
    }
    remove_all_force(stage_dir, ec);
    return true;
}

void rollback_staged_stray_files(const fs::path &stage_dir,
                                 const fs::path &mount_point) {
    if (stage_dir.empty()) return;
    std::error_code ec;
    if (!fs::exists(stage_dir, ec)) return;
    fs::create_directories(mount_point, ec);
    for (const auto &it : fs::directory_iterator(stage_dir, ec)) {
        if (ec) break;
        (void)move_or_copy_entry(it.path(), mount_point / it.path().filename(), nullptr);
    }
    remove_all_force(stage_dir, ec);
}

} // namespace cowgit
