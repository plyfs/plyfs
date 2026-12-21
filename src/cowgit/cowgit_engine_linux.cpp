/**
 * @file cowgit_engine_linux.cpp
 *
 * Linux FUSE3 engine implementation for CowGit backed by `plyfs-fuse-overlay`.
 */

#if defined(__linux__)

#include "cowgit_engine.h"
#include "cowgit_git.h"
#include "cowgit_json.h"

#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace cowgit {

namespace {

std::string find_overlay_binary() {
    for (const char *var : {"COWGIT_OVERLAY_BIN", "PLYFS_FUSE_OVERLAY_BIN"}) {
        if (const char *env = std::getenv(var); env && *env) {
            if (::access(env, X_OK) == 0) return env;
        }
    }
    char self_buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", self_buf, sizeof(self_buf) - 1);
    if (n > 0) {
        self_buf[n] = '\0';
        const fs::path sibling = fs::path(self_buf).parent_path() / "plyfs-fuse-overlay";
        if (::access(sibling.c_str(), X_OK) == 0) return sibling.string();
    }
    return "plyfs-fuse-overlay";
}

// /proc/mounts encodes spaces (\040), tabs (\011), newlines (\012), and backslashes (\134) as 3-digit octal escapes.
std::string unescape_proc_mount_field(const std::string &raw) {
    std::string out;
    out.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 3 < raw.size() &&
            raw[i + 1] >= '0' && raw[i + 1] <= '7' &&
            raw[i + 2] >= '0' && raw[i + 2] <= '7' &&
            raw[i + 3] >= '0' && raw[i + 3] <= '7') {
            const unsigned val =
                static_cast<unsigned>(raw[i + 1] - '0') * 64u +
                static_cast<unsigned>(raw[i + 2] - '0') * 8u +
                static_cast<unsigned>(raw[i + 3] - '0');
            out.push_back(static_cast<char>(val & 0xffu));
            i += 3;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

bool is_mounted_in_proc(const fs::path &mount_point) {
    const std::string want = to_generic_string(normalize_abs_path(mount_point));
    std::ifstream ifs("/proc/mounts");
    if (!ifs) return false;
    std::string line;
    while (std::getline(ifs, line)) {
        std::istringstream iss(line);
        std::string src, mp;
        if (iss >> src >> mp) {
            if (unescape_proc_mount_field(mp) == want) return true;
        }
    }
    return false;
}

bool is_mountpoint_enotconn(const fs::path &mount_point) {
    struct stat st{};
    return ::lstat(mount_point.c_str(), &st) != 0 && errno == ENOTCONN;
}

bool read_proc_stat_fields(long long pid, char *state_out, long long *start_ticks_out) {
    if (pid <= 0) return false;
    std::string stat_txt;
    if (!read_text_file(fs::path("/proc") / std::to_string(pid) / "stat", &stat_txt)) {
        return false;
    }
    const std::size_t rparen = stat_txt.rfind(')');
    if (rparen == std::string::npos || rparen + 2 >= stat_txt.size()) return false;
    std::istringstream iss(stat_txt.substr(rparen + 2));
    std::string tok;
    // Field 3 (state) is token index 0; field 22 (starttime) is token index 19.
    for (int idx = 0; idx <= 19; ++idx) {
        if (!(iss >> tok)) return false;
        if (idx == 0 && state_out && !tok.empty()) {
            *state_out = tok[0];
        }
        if (idx == 19 && start_ticks_out) {
            try {
                *start_ticks_out = std::stoll(tok);
            } catch (...) {
                return false;
            }
        }
    }
    return true;
}

bool proc_cmdline_is_overlay_worker(long long pid) {
    if (pid <= 0) return false;
    std::ifstream ifs(fs::path("/proc") / std::to_string(pid) / "cmdline", std::ios::binary);
    if (!ifs) return false;
    std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (raw.empty()) return false;
    return raw.find("plyfs-fuse-overlay") != std::string::npos;
}

bool read_mounted_info(const fs::path &meta_dir, long long *pid_out, long long *start_ticks_out) {
    if (pid_out) *pid_out = -1;
    if (start_ticks_out) *start_ticks_out = -1;
    std::string txt;
    if (!read_text_file(meta_dir / "mounted.json", &txt)) return false;
    long long pid = -1;
    if (!json::get_int64(txt, "pid", &pid) || pid <= 0) return false;
    if (pid_out) *pid_out = pid;
    long long ticks = -1;
    if (start_ticks_out && json::get_int64(txt, "start_ticks", &ticks) && ticks > 0) {
        *start_ticks_out = ticks;
    }
    return true;
}

// Verify PID is alive, non-zombie, matches recorded start_ticks (if any), and is actually plyfs-fuse-overlay.
// Prevents killing an innocent process after host reboot or PID wrap-around.
bool worker_pid_alive(long long pid, long long expected_start_ticks) {
    if (pid <= 0) return false;
    if (::kill(static_cast<pid_t>(pid), 0) != 0 && errno != EPERM) return false;
    char state = '\0';
    long long cur_ticks = -1;
    if (!read_proc_stat_fields(pid, &state, &cur_ticks)) return false;
    if (state == 'Z' || state == 'X') return false;
    if (expected_start_ticks > 0 && cur_ticks != expected_start_ticks) return false;
    return proc_cmdline_is_overlay_worker(pid);
}

bool detach_stale_linux_mount(const fs::path &mp) {
    if (!is_mounted_in_proc(mp) && !is_mountpoint_enotconn(mp)) return true;
    const std::string mp_s = mp.string();
    auto r = run_process({"fusermount3", "-u", mp_s});
    if (r.exit_code != 0) r = run_process({"fusermount", "-u", mp_s});
    if (r.exit_code != 0) r = run_process({"umount", mp_s});
    if (is_mounted_in_proc(mp) || is_mountpoint_enotconn(mp)) {
        // Worker is confirmed dead; lazy-detach stale ENOTCONN mount so remount/cleanup can proceed.
        r = run_process({"fusermount3", "-uz", mp_s});
        if (r.exit_code != 0) r = run_process({"fusermount", "-uz", mp_s});
        if (r.exit_code != 0) r = run_process({"umount", "-l", mp_s});
    }
    for (int i = 0; i < 20; ++i) {
        if (!is_mounted_in_proc(mp) && !is_mountpoint_enotconn(mp)) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return !is_mounted_in_proc(mp) && !is_mountpoint_enotconn(mp);
}

bool path_is_under_mount(const std::string &candidate, const std::string &mp_generic) {
    if (candidate.empty() || mp_generic.empty()) return false;
    std::string c = candidate;
    const std::string deleted_suffix = " (deleted)";
    if (c.size() > deleted_suffix.size() &&
        c.compare(c.size() - deleted_suffix.size(), deleted_suffix.size(), deleted_suffix) == 0) {
        c.resize(c.size() - deleted_suffix.size());
    }
    while (c.size() > 1 && c.back() == '/') c.pop_back();
    if (c == mp_generic) return true;
    if (mp_generic == "/") return !c.empty() && c[0] == '/';
    return c.size() > mp_generic.size() &&
           c.compare(0, mp_generic.size(), mp_generic) == 0 &&
           c[mp_generic.size()] == '/';
}

std::string read_proc_link_target(const fs::path &p) {
    char buf[4096];
    const ssize_t n = ::readlink(p.c_str(), buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf, static_cast<std::size_t>(n));
}

std::string tail_file(const fs::path &p, std::size_t max_chars = 600) {
    std::string txt;
    if (!read_text_file(p, &txt) || txt.empty()) return {};
    if (txt.size() > max_chars) return txt.substr(txt.size() - max_chars);
    return txt;
}

// Keep Unix domain control socket path well under Linux sun_path limit (108 bytes)
// even when the worktree/repo path is deeply nested.
fs::path resolve_linux_control_sock(const StoreEntry &entry) {
    uint64_t h = 14695981039346656037ull;
    const std::string key = !entry.meta_dir_abs.empty() ? entry.meta_dir_abs : entry.mount_point_abs;
    for (unsigned char c : key) {
        h ^= c;
        h *= 10995981039346656037ull;
        h ^= (h >> 33);
    }
    char hex[32];
    std::snprintf(hex, sizeof(hex), "cg-%016llx.sock", static_cast<unsigned long long>(h));

    std::error_code ec;
    fs::path base_dir;
    if (const char *xdg = std::getenv("XDG_RUNTIME_DIR"); xdg && *xdg && std::strlen(xdg) <= 64) {
        fs::path cand = fs::path(xdg) / "plyfs";
        fs::create_directories(cand, ec);
        if (!ec && ::access(cand.c_str(), W_OK | X_OK) == 0) {
            base_dir = cand;
        }
    }
    if (base_dir.empty()) {
        base_dir = fs::path("/tmp") / ("plyfs-uid-" + std::to_string(static_cast<unsigned long long>(::geteuid())));
        ec.clear();
        fs::create_directories(base_dir, ec);
        ::chmod(base_dir.c_str(), 0700);
    }
    return base_dir / hex;
}

} // namespace

const char *default_platform_frontend() noexcept {
    return "fuse3";
}

EngineDoctorInfo engine_doctor() {
    EngineDoctorInfo info;
    info.platform = "linux";
    info.default_frontend = "fuse3";
    const bool fuse_dev = (::access("/dev/fuse", R_OK | W_OK) == 0);
    const std::string ovl_bin = find_overlay_binary();
    bool bin_ok = (ovl_bin.find('/') != std::string::npos) ? (::access(ovl_bin.c_str(), X_OK) == 0) : false;
    if (!bin_ok) {
        auto r = run_process({ovl_bin, "--version"});
        bin_ok = (r.exit_code == 0);
    }
    if (fuse_dev && bin_ok) {
        info.available_frontends.push_back("fuse3");
        info.ready = true;
        info.detail = "FUSE3 (/dev/fuse) and " + ovl_bin + " ready";
    } else if (!fuse_dev) {
        info.detail = "/dev/fuse is not accessible (install fuse3 or add user to fuse group)";
    } else {
        info.detail = "plyfs-fuse-overlay binary not found alongside cowgit or on PATH";
    }
    return info;
}

MountStatus engine_status(const StoreEntry &entry) {
    MountStatus st;
    st.frontend = "fuse3";
    const fs::path meta(entry.meta_dir_abs);
    const fs::path mp(entry.mount_point_abs);
    long long pid = -1;
    long long start_ticks = -1;
    const bool has_pid = read_mounted_info(meta, &pid, &start_ticks);
    const bool alive = has_pid && worker_pid_alive(pid, start_ticks);
    const bool enotconn = is_mountpoint_enotconn(mp);
    const bool proc_m = is_mounted_in_proc(mp) || enotconn;
    st.pid = alive ? pid : -1;
    st.mounted = alive && proc_m && !enotconn;
    if (st.mounted) {
        st.detail = "mounted";
    } else if (proc_m && (!alive || enotconn)) {
        st.detail = "stale mount (worker dead)";
    } else {
        st.detail = "unmounted";
    }
    return st;
}

bool engine_mount(const StoreEntry &entry,
                  const MountOptions &opts,
                  std::string *err_out) {
    if (opts.frontend != "auto" && opts.frontend != "fuse3") {
        if (err_out) *err_out = "unsupported Linux frontend '" + opts.frontend + "' (use auto or fuse3)";
        return false;
    }
    if (::access("/dev/fuse", R_OK | W_OK) != 0) {
        if (err_out) *err_out = "/dev/fuse is not accessible (ensure fuse3 is installed and permitted)";
        return false;
    }

    const MountStatus cur = engine_status(entry);
    if (cur.mounted) return true;

    const fs::path mp(entry.mount_point_abs);
    const fs::path meta(entry.meta_dir_abs);
    std::error_code ec;
    fs::create_directories(entry.cow_dir_abs, ec);
    fs::create_directories(entry.snapshots_dir_abs, ec);
    fs::create_directories(meta, ec);

    // Clean any stale / ENOTCONN mount left behind by SIGKILL or OOM before preparing mountpoint
    if (is_mounted_in_proc(mp) || is_mountpoint_enotconn(mp)) {
        if (!detach_stale_linux_mount(mp)) {
            if (err_out) {
                *err_out = "failed detaching stale FUSE mount at " + mp.string() +
                           " (try: fusermount3 -uz \"" + mp.string() + "\")";
            }
            return false;
        }
    }

    if (!prepare_mountpoint_for_mount(mp, false, err_out)) {
        return false;
    }

    const fs::path ready_file = meta / "ready";
    const fs::path control_sock = resolve_linux_control_sock(entry);
    const fs::path log_file = meta / "mount.log";
    fs::remove(ready_file, ec);
    fs::remove(control_sock, ec);

    const std::string overlay_bin = find_overlay_binary();
    std::vector<std::string> argv = {overlay_bin};

    if (entry.kind == EntryKind::Sandbox) {
        if (entry.git_dir_abs.empty()) {
            // Non-Git general directory sandbox (Phase 3): plain 1:1 CoW directory lower.
            argv.insert(argv.end(), {
                "--lower", entry.base_repo,
                "--lower-type", "dir",
            });
        } else if (entry.include_dirty && !opts.base_is_managed_repo) {
            // Native repo 1:1 filtered directory lower (inherits dirty edits + node_modules/target)
            // with top-level `.git` excluded and virtual read-only `/.git` redirected to sandbox/.git!
            argv.insert(argv.end(), {
                "--lower", entry.base_repo,
                "--lower-type", "dir",
                "--exclude-top", ".git",
                "--gitfile-target", entry.git_dir_abs,
            });
        } else {
            // Clean HEAD git lower (+ optional selective ignored dirs from base_repo)
            argv.insert(argv.end(), {
                "--lower", entry.git_dir_abs,
                "--lower-type", "git",
            });
            if (entry.include_dirty && !opts.base_repo_cow_dir.empty() &&
                fs::is_directory(opts.base_repo_cow_dir, ec)) {
                argv.insert(argv.end(), {"--cow-lower", opts.base_repo_cow_dir});
            }
            if (!entry.share_ignored.empty() && !entry.base_repo.empty()) {
                argv.insert(argv.end(), {"--extra-lower", entry.base_repo});
                for (const auto &inc : entry.share_ignored) {
                    argv.insert(argv.end(), {"--extra-include", inc});
                }
            }
        }
    } else if (entry.kind == EntryKind::Worktree) {
        // Standard git worktree: clean HEAD tree from worktree gitdir + optional COW ignored deps
        argv.insert(argv.end(), {
            "--lower", entry.git_dir_abs,
            "--lower-type", "git",
        });
        if (!entry.share_ignored.empty() && !entry.base_repo.empty()) {
            argv.insert(argv.end(), {"--extra-lower", entry.base_repo});
            for (const auto &inc : entry.share_ignored) {
                argv.insert(argv.end(), {"--extra-include", inc});
            }
        }
    } else {
        // Managed Repo (clone / import / convert)
        argv.insert(argv.end(), {
            "--lower", entry.git_dir_abs,
            "--lower-type", "git",
        });
    }

    for (const auto &sm : entry.env_submounts) {
        argv.insert(argv.end(), {"--submount", sm});
    }
    if (!entry.scratch_submounts.empty()) {
        static std::string cached_bin;
        static bool cached_supports_scratch = false;
        const std::string &bin_s = overlay_bin;
        if (cached_bin != bin_s) {
            cached_bin = bin_s;
            auto hr = run_process({bin_s, "--help"});
            const std::string combined = hr.stdout_str + "\n" + hr.stderr_str;
            cached_supports_scratch = (combined.find("--scratch") != std::string::npos);
        }
        if (cached_supports_scratch) {
            for (const auto &sc : entry.scratch_submounts) {
                argv.insert(argv.end(), {"--scratch", sc});
            }
        }
    }

    std::string upper_backend = "auto";
    if (entry.upper_backend == "slab") {
        upper_backend = "slab";
    } else if (entry.upper_backend == "posix" || entry.upper_backend == "ntfs" ||
               entry.upper_backend == "dir") {
        upper_backend = "posix";
    } else if (const char *env_ub = std::getenv("COWGIT_UPPER_BACKEND"); env_ub && *env_ub) {
        const std::string ev(env_ub);
        if (ev == "slab") upper_backend = "slab";
        else if (ev == "posix" || ev == "ntfs" || ev == "dir") upper_backend = "posix";
    }

    argv.insert(argv.end(), {
        "--upper", entry.cow_dir_abs,
        "--upper-backend", upper_backend,
        "--snapshots", entry.snapshots_dir_abs,
        "--mount", entry.mount_point_abs,
        "--ready-file", ready_file.string(),
        "--control-sock", control_sock.string(),
        "--symlink-policy", "raw",
    });

    const pid_t pid = ::fork();
    if (pid < 0) {
        if (err_out) *err_out = "fork failed: " + std::string(std::strerror(errno));
        return false;
    }
    if (pid == 0) {
        ::setsid();
        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            if (devnull > 2) ::close(devnull);
        }
        const int logfd = ::open(log_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (logfd >= 0) {
            ::dup2(logfd, STDOUT_FILENO);
            ::dup2(logfd, STDERR_FILENO);
            if (logfd > 2) ::close(logfd);
        }
        std::vector<char *> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto &a : argv) cargv.push_back(const_cast<char *>(a.c_str()));
        cargv.push_back(nullptr);
        ::execvp(cargv[0], cargv.data());
        std::fprintf(stderr, "exec %s failed: %s\n", cargv[0], std::strerror(errno));
        _exit(127);
    }

    // Wait for ready_file or premature child exit
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(opts.timeout_ms);
    bool ready = false;
    while (std::chrono::steady_clock::now() < deadline) {
        if (fs::exists(ready_file, ec)) {
            ready = true;
            break;
        }
        int wstatus = 0;
        const pid_t w = ::waitpid(pid, &wstatus, WNOHANG);
        if (w == pid) {
            if (err_out) {
                const std::string log_tail = tail_file(log_file);
                *err_out = "plyfs-fuse-overlay exited prematurely" +
                           (log_tail.empty() ? "" : (": " + log_tail));
            }
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }

    if (!ready) {
        ::kill(pid, SIGTERM);
        if (err_out) {
            const std::string log_tail = tail_file(log_file);
            *err_out = "timed out waiting for FUSE3 mount readiness" +
                       (log_tail.empty() ? "" : (": " + log_tail));
        }
        return false;
    }

    long long start_ticks = -1;
    read_proc_stat_fields(static_cast<long long>(pid), nullptr, &start_ticks);

    std::ostringstream mj;
    mj << "{\n"
       << "  \"pid\": " << static_cast<long long>(pid) << ",\n";
    if (start_ticks > 0) {
        mj << "  \"start_ticks\": " << start_ticks << ",\n";
    }
    mj << "  \"frontend\": \"fuse3\",\n"
       << "  \"mount_point\": " << json::quote(entry.mount_point_abs) << ",\n"
       << "  \"control_sock\": " << json::quote(control_sock.string()) << "\n"
       << "}\n";
    write_text_file_atomic(meta / "mounted.json", mj.str());
    return true;
}

bool engine_unmount(const StoreEntry &entry,
                    bool write_sentinel,
                    std::string *err_out) {
    const fs::path mp(entry.mount_point_abs);
    const fs::path meta(entry.meta_dir_abs);

    long long pid = -1;
    long long start_ticks = -1;
    const bool has_pid = read_mounted_info(meta, &pid, &start_ticks);
    const bool alive = has_pid && worker_pid_alive(pid, start_ticks);

    if (is_mounted_in_proc(mp) || is_mountpoint_enotconn(mp)) {
        if (!alive || is_mountpoint_enotconn(mp)) {
            if (!detach_stale_linux_mount(mp)) {
                if (err_out) {
                    *err_out = "failed to detach stale mount " + mp.string() +
                               " (try: fusermount3 -uz \"" + mp.string() + "\")";
                }
                return false;
            }
        } else {
            auto r = run_process({"fusermount3", "-u", mp.string()});
            if (r.exit_code != 0) {
                r = run_process({"fusermount", "-u", mp.string()});
            }
            if (r.exit_code != 0) {
                r = run_process({"umount", mp.string()});
            }
            if (r.exit_code != 0 && is_mounted_in_proc(mp)) {
                // Check for active lock holders BEFORE signaling the worker so we never
                // kill a healthy FUSE daemon and strand live shells with ENOTCONN.
                const auto holders = engine_list_lock_holders(mp);
                if (!holders.empty()) {
                    if (err_out) {
                        std::ostringstream os;
                        os << "failed to unmount " << mp.string() << " (directory is busy; held by ";
                        for (std::size_t i = 0; i < holders.size(); ++i) {
                            if (i > 0) os << ", ";
                            os << holders[i].app_name << " [PID " << holders[i].pid << "]";
                        }
                        os << ")";
                        *err_out = os.str();
                    }
                    return false;
                }
                if (worker_pid_alive(pid, start_ticks)) {
                    ::kill(static_cast<pid_t>(pid), SIGTERM);
                    for (int i = 0; i < 40 && is_mounted_in_proc(mp); ++i) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                }
            }
            if (is_mounted_in_proc(mp)) {
                if (err_out) {
                    const auto holders = engine_list_lock_holders(mp);
                    std::ostringstream os;
                    os << "failed to unmount " << mp.string() << " (directory is busy";
                    if (!holders.empty()) {
                        os << "; held by ";
                        for (std::size_t i = 0; i < holders.size(); ++i) {
                            if (i > 0) os << ", ";
                            os << holders[i].app_name << " [PID " << holders[i].pid << "]";
                        }
                    }
                    os << ")";
                    *err_out = os.str();
                }
                return false;
            }
        }
    }

    if (alive && worker_pid_alive(pid, start_ticks)) {
        // Wait for graceful exit after fusermount3 -u so SlabUpper finishes flushing P+Q stripes & RS Footer
        for (int i = 0; i < 60 && worker_pid_alive(pid, start_ticks); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if (worker_pid_alive(pid, start_ticks)) {
            ::kill(static_cast<pid_t>(pid), SIGTERM);
            for (int i = 0; i < 40 && worker_pid_alive(pid, start_ticks); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        }
    }

    std::error_code ec;
    std::string mj_txt, recorded_sock;
    if (read_text_file(meta / "mounted.json", &mj_txt) &&
        json::get_string(mj_txt, "control_sock", &recorded_sock) && !recorded_sock.empty()) {
        fs::remove(fs::path(recorded_sock), ec);
    }
    fs::remove(resolve_linux_control_sock(entry), ec);
    fs::remove(meta / "mounted.json", ec);
    fs::remove(meta / "ready", ec);
    fs::remove(meta / "control.sock", ec);

    if (write_sentinel) {
        write_unmounted_sentinel(entry);
    }
    return true;
}

bool engine_preflight_inplace_convert(const fs::path &repo_path,
                                      std::string *err_out) {
    std::error_code ec;
    const fs::path cwd = normalize_abs_path(fs::current_path(ec));
    const fs::path target = normalize_abs_path(repo_path);
    const std::string cwd_s = to_generic_string(cwd);
    const std::string tgt_s = to_generic_string(target);
    if (cwd_s == tgt_s ||
        (cwd_s.size() > tgt_s.size() &&
         cwd_s.compare(0, tgt_s.size(), tgt_s) == 0 &&
         cwd_s[tgt_s.size()] == '/')) {
        if (err_out) {
            *err_out = "Cannot convert in-place while your shell is inside " + target.string() +
                       ".\nPlease step up one directory and run:\n  cd .. && cowgit convert --in-place \"" +
                       target.filename().string() + "\"";
        }
        return false;
    }
    return true;
}

int engine_run_worker(const std::vector<std::string> &) {
    return 2;
}

DokanQuarantineInfo engine_check_dokan_quarantine(const fs::path &,
                                                  const std::vector<StoreEntry> &) {
    return {};
}

std::vector<LockHolderInfo> engine_list_lock_holders(const fs::path &mount_point) {
    std::vector<LockHolderInfo> holders;
    if (mount_point.empty()) return holders;
    const std::string mp_generic = to_generic_string(normalize_abs_path(mount_point));
    if (mp_generic.empty()) return holders;

    const long long self_pid = static_cast<long long>(::getpid());
    std::error_code ec;
    for (const auto &proc_ent : fs::directory_iterator("/proc", ec)) {
        if (ec) break;
        const std::string name = proc_ent.path().filename().string();
        if (name.empty() || !std::isdigit(static_cast<unsigned char>(name[0]))) continue;
        bool all_digits = true;
        for (char c : name) {
            if (!std::isdigit(static_cast<unsigned char>(c))) {
                all_digits = false;
                break;
            }
        }
        if (!all_digits) continue;
        long long pid = -1;
        try {
            pid = std::stoll(name);
        } catch (...) {
            continue;
        }
        if (pid <= 0 || pid == self_pid) continue;
        if (proc_cmdline_is_overlay_worker(pid)) continue;

        bool matched = false;
        const std::string cwd_target = read_proc_link_target(proc_ent.path() / "cwd");
        if (path_is_under_mount(cwd_target, mp_generic)) {
            matched = true;
        } else {
            std::error_code fd_ec;
            const fs::path fd_dir = proc_ent.path() / "fd";
            for (const auto &fd_ent : fs::directory_iterator(fd_dir, fd_ec)) {
                if (fd_ec) break;
                const std::string fd_target = read_proc_link_target(fd_ent.path());
                if (path_is_under_mount(fd_target, mp_generic)) {
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) continue;

        std::string comm;
        read_text_file(proc_ent.path() / "comm", &comm);
        while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\r')) comm.pop_back();
        if (comm.empty()) comm = "pid-" + name;
        holders.push_back(LockHolderInfo{pid, comm});
        if (holders.size() >= 16) break;
    }
    return holders;
}

std::string engine_last_mount_warning() {
    return {};
}

void engine_clear_dokan_quarantine(const fs::path &) {}

bool engine_cleanup_dangling_entry(const StoreEntry &entry,
                                   bool write_sentinel,
                                   std::string *err_out) {
    const fs::path mp(entry.mount_point_abs);
    if (!mp.empty() && (is_mounted_in_proc(mp) || is_mountpoint_enotconn(mp))) {
        detach_stale_linux_mount(mp);
    }
    if (write_sentinel) {
        return write_unmounted_sentinel(entry, err_out);
    }
    return true;
}

} // namespace cowgit

#endif // __linux__
