/**
 * @file plyfs_fuse_overlay_main.cpp
 *
 * FA12 LNX-4：Linux FUSE3 可写 Overlay + Snapshot/Rollback + 归档 lower 挂载入口。
 *
 * 用法：
 *   plyfs-fuse-overlay --lower <dir|archive> [--lower-type auto|dir|zip|tar|tar.gz|tar.zst]
 *                      --upper <dir> --mount <dir>
 *                      [--snapshots <dir>] [--cache-dir <dir>]
 *                      [--symlink-policy reject-escape|raw]
 *                      [--ready-file <path>] [--control-sock <path>]
 *                      [--allow-other] [--single-thread] [--debug]
 */

#ifdef PLYFS_FUSE_HAS_ARCFMT
#include "arcfmt_lower.h"
#endif
#include "control/control_protocol.h"
#include "control/uds_auth.h"
#include "fuse3_overlay_ops.h"
#include "git_lower.h"
#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
#include "image_lower.h"
#include <common/http_range_port.h>
#endif
#include "lower_source.h"
#include "overlay_store.h"
#include "plyidx02_index.h"
#include "readonly_lower.h"
#include "stacked_lower.h"

#include <atomic>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <cstdlib>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

std::wstring utf8_to_wstring_cli(const std::string &s) {
    std::wstring ws;
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char b0 = static_cast<unsigned char>(s[i]);
        uint32_t cp = b0;
        size_t adv = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            adv = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            adv = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
            adv = 4;
        }
        ws.push_back(static_cast<wchar_t>(cp));
        i += adv;
    }
    return ws;
}

void print_usage(const char *prog) {
    std::fprintf(
        stderr,
        "Usage: %s --lower <dir|archive|gitdir|image_or_url> [--lower-type "
        "auto|dir|git|zip|tar|tar.gz|tar.zst|image|iso|udf|asar|wim|ext2|ext4|exfat|erofs|f2fs|apfs|btrfs|xfs] "
        "--upper <dir> [--upper-backend auto|posix|slab] [--scratch <prefix=dir>] --mount <dir> "
        "[--snapshots <dir>] [--cache-dir <dir>] [--cache-file <path>] "
        "[--http-cache sparse|none|full] [--fallback-download] "
        "[--exclude-top <name>] [--extra-lower <dir>] [--extra-include <relpath>] "
        "[--cow-lower <dir>] [--gitfile-target <gitdir>] "
        "[--symlink-policy reject-escape|raw] [--allow-remote] "
        "[--ready-file <path>] [--control-sock <path>] "
        "[--allow-other] [--single-thread] [--max-threads <N>] [--cache-timeout <sec>] [--daemon-sock <path>] [--exit-when-empty] [--debug]\n",
        prog ? prog : "plyfs-fuse-overlay");
}

class OverlayControlThread {
public:
    OverlayControlThread(std::string sock_path,
                         std::string snapshots_dir,
                         std::string mount_dir,
                         std::shared_ptr<plyfs_fuse::LowerSource> lower,
                         plyfs_fuse::OverlayStore *store)
        : sock_path_(std::move(sock_path)),
          snapshots_dir_(std::move(snapshots_dir)),
          mount_dir_(std::move(mount_dir)),
          lower_(std::move(lower)),
          store_(store) {}

    ~OverlayControlThread() { stop(); }

    void set_fuse(struct fuse *f) { fuse_.store(f, std::memory_order_release); }

    int listen_fd() const { return listen_fd_; }

    bool bind_only(std::string *err_out) {
        if (sock_path_.empty()) return true;
        struct sockaddr_un addr{};
        if (sock_path_.size() >= sizeof(addr.sun_path)) {
            if (err_out) *err_out = "control-sock path too long";
            return false;
        }
        struct stat sst{};
        if (::lstat(sock_path_.c_str(), &sst) == 0) {
            if (!S_ISSOCK(sst.st_mode)) {
                if (err_out) *err_out = "control-sock exists and is not socket";
                return false;
            }
            ::unlink(sock_path_.c_str());
        }
        listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) {
            if (err_out) *err_out = std::strerror(errno);
            return false;
        }
        std::memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, sock_path_.data(), sock_path_.size());

        const mode_t old_um = ::umask(0177);
        const int brc = ::bind(
            listen_fd_, reinterpret_cast<const struct sockaddr *>(&addr),
            sizeof(addr));
        const int berr = errno;
        ::umask(old_um);
        if (brc != 0) {
            if (err_out) *err_out = std::strerror(berr);
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        ::chmod(sock_path_.c_str(), 0600);
        if (::listen(listen_fd_, 16) != 0) {
            if (err_out) *err_out = std::strerror(errno);
            ::close(listen_fd_);
            ::unlink(sock_path_.c_str());
            listen_fd_ = -1;
            return false;
        }
        return true;
    }

    bool start(std::string *err_out) {
        if (sock_path_.empty()) return true;
        if (!bind_only(err_out)) return false;
        if (::pipe2(wake_pipe_, O_NONBLOCK | O_CLOEXEC) != 0) {
            if (err_out) *err_out = std::strerror(errno);
            ::close(listen_fd_);
            ::unlink(sock_path_.c_str());
            listen_fd_ = -1;
            return false;
        }
        th_ = std::thread(&OverlayControlThread::run, this);
        return true;
    }

    void accept_and_handle_one() {
        if (listen_fd_ < 0) return;
        const int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd >= 0) {
            handle_client(cfd);
            ::close(cfd);
        }
    }

    void stop() {
        stop_.store(true);
        if (wake_pipe_[1] >= 0) {
            const char c = 'x';
            const ssize_t ignored = ::write(wake_pipe_[1], &c, 1);
            (void)ignored;
        }
        if (th_.joinable()) {
            th_.join();
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            ::unlink(sock_path_.c_str());
        }
        if (wake_pipe_[0] >= 0) {
            ::close(wake_pipe_[0]);
            wake_pipe_[0] = -1;
        }
        if (wake_pipe_[1] >= 0) {
            ::close(wake_pipe_[1]);
            wake_pipe_[1] = -1;
        }
    }

private:
    void run() {
        while (!stop_.load()) {
            struct pollfd fds[2]{};
            fds[0].fd = listen_fd_;
            fds[0].events = POLLIN;
            fds[1].fd = wake_pipe_[0];
            fds[1].events = POLLIN;
            const int pr = ::poll(fds, 2, 250);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (fds[1].revents & POLLIN) {
                char buf[32];
                while (::read(wake_pipe_[0], buf, sizeof(buf)) > 0) {
                }
            }
            if (stop_.load()) break;
            if (fds[0].revents & POLLIN) {
                const int cfd =
                    ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd >= 0) {
                    handle_client(cfd);
                    ::close(cfd);
                }
            }
        }
    }

    void handle_client(int cfd) {
        using namespace plyfs_fuse::control;
        set_socket_timeouts(cfd, 5000);
        PeerIdentity peer;
        if (!query_peer_credentials(cfd, &peer) || !peer.same_uid) {
            ControlResponse err;
            err.ok = false;
            err.error_code = "EACCES";
            err.error_errno = EACCES;
            err.message = "peer_uid_mismatch";
            send_response(cfd, err);
            return;
        }
        ControlRequest req;
        if (!recv_request(cfd, &req)) {
            ControlResponse err;
            err.ok = false;
            err.error_code = "EINVAL";
            err.error_errno = EINVAL;
            err.message = "invalid_request";
            send_response(cfd, err);
            return;
        }

        ControlResponse resp;
        resp.ok = true;
        resp.error_code = "OK";
        if (req.cmd == "PING") {
            resp.fields["lower_kind"] = lower_->kind_name();
            resp.fields["upper_backend"] = store_->upper_backend_name();
            resp.fields["mount"] = mount_dir_;
            resp.fields["snapshots_dir"] = snapshots_dir_;
            resp.fields["sidecar_loaded"] = lower_->sidecar_loaded() ? "1" : "0";
            resp.fields["sidecar_saved"] = lower_->sidecar_saved() ? "1" : "0";
            resp.fields["recovered_temps"] =
                std::to_string(store_->recovered_temp_files_cleaned());
            const std::string hc = lower_->head_commit();
            if (!hc.empty()) resp.fields["head_commit"] = hc;
        } else if (req.cmd == "SNAP_CREATE") {
            const std::string name = req.fields["name"];
            const int rc = store_->create_snapshot(snapshots_dir_, name);
            if (rc != 0) {
                resp.ok = false;
                resp.error_errno = -rc;
                resp.error_code = "ERR";
                resp.message = std::strerror(-rc);
            } else {
                resp.fields["name"] = name;
            }
        } else if (req.cmd == "SNAP_LIST") {
            std::vector<std::string> names;
            const int rc = store_->list_snapshots(snapshots_dir_, &names);
            if (rc != 0) {
                resp.ok = false;
                resp.error_errno = -rc;
                resp.error_code = "ERR";
                resp.message = std::strerror(-rc);
            } else {
                resp.fields["count"] = std::to_string(names.size());
                for (std::size_t i = 0; i < names.size(); ++i) {
                    resp.fields["s." + std::to_string(i)] = names[i];
                }
            }
        } else if (req.cmd == "SNAP_ROLLBACK") {
            const std::string name = req.fields["name"];
#if defined(FUSE_MAJOR_VERSION) && (FUSE_MAJOR_VERSION > 3 || (FUSE_MAJOR_VERSION == 3 && FUSE_MINOR_VERSION >= 2))
            std::vector<plyfs_fuse::OverlayStore::UpperDirtyEntry> before_dirty;
            struct fuse *f = fuse_.load(std::memory_order_acquire);
            if (f) {
                store_->list_upper_dirty(&before_dirty, 65536, nullptr, nullptr);
            }
#endif
            const int rc = store_->rollback_snapshot(snapshots_dir_, name);
            if (rc != 0) {
                resp.ok = false;
                resp.error_errno = -rc;
                resp.error_code = "ERR";
                resp.message = std::strerror(-rc);
            } else {
#if defined(FUSE_MAJOR_VERSION) && (FUSE_MAJOR_VERSION > 3 || (FUSE_MAJOR_VERSION == 3 && FUSE_MINOR_VERSION >= 2))
                if (f) {
                    std::vector<plyfs_fuse::OverlayStore::UpperDirtyEntry> after_dirty;
                    store_->list_upper_dirty(&after_dirty, 65536, nullptr, nullptr);
                    std::set<std::string> inv_paths;
                    inv_paths.insert("/");
                    auto add_with_ancestors = [&](const std::string &raw) {
                        if (raw.empty()) return;
                        std::string p = (raw[0] == '/') ? raw : ("/" + raw);
                        while (p.size() > 1 && p.back() == '/') p.pop_back();
                        while (!p.empty()) {
                            inv_paths.insert(p);
                            if (p == "/") break;
                            const std::size_t slash = p.rfind('/');
                            if (slash == std::string::npos || slash == 0) {
                                inv_paths.insert("/");
                                break;
                            }
                            p.resize(slash);
                        }
                    };
                    for (const auto &e : before_dirty) add_with_ancestors(e.path);
                    for (const auto &e : after_dirty) add_with_ancestors(e.path);
                    for (const auto &p : inv_paths) {
                        ::fuse_invalidate_path(f, p.c_str());
                    }
                }
#endif
                resp.fields["name"] = name;
            }
        } else if (req.cmd == "SNAP_DELETE") {
            const std::string name = req.fields["name"];
            const int rc = store_->delete_snapshot(snapshots_dir_, name);
            if (rc != 0) {
                resp.ok = false;
                resp.error_errno = -rc;
                resp.error_code = "ERR";
                resp.message = std::strerror(-rc);
            } else {
                resp.fields["name"] = name;
            }
        } else if (req.cmd == "UPPER_DIRTY_LIST") {
            std::size_t limit = 1024;
            auto lit = req.fields.find("limit");
            if (lit != req.fields.end() && !lit->second.empty()) {
                try {
                    const unsigned long v = std::stoul(lit->second);
                    if (v > 0 && v <= 65536) limit = static_cast<std::size_t>(v);
                } catch (...) {}
            }
            std::vector<plyfs_fuse::OverlayStore::UpperDirtyEntry> entries;
            std::size_t total = 0;
            uint64_t total_bytes = 0;
            const int rc = store_->list_upper_dirty(&entries, limit, &total, &total_bytes);
            if (rc != 0) {
                resp.ok = false;
                resp.error_errno = -rc;
                resp.error_code = "ERR";
                resp.message = std::strerror(-rc);
            } else {
                resp.fields["count"] = std::to_string(entries.size());
                resp.fields["total"] = std::to_string(total);
                resp.fields["total_bytes"] = std::to_string(total_bytes);
                for (std::size_t i = 0; i < entries.size(); ++i) {
                    resp.fields["e." + std::to_string(i)] =
                        std::string(1, entries[i].kind) + "|" +
                        std::to_string(entries[i].bytes) + "|" +
                        entries[i].path;
                }
            }
        } else {
            resp.ok = false;
            resp.error_code = "EINVAL";
            resp.error_errno = EINVAL;
            resp.message = "unknown_cmd";
        }
        send_response(cfd, resp);
    }

    std::string sock_path_;
    std::string snapshots_dir_;
    std::string mount_dir_;
    std::shared_ptr<plyfs_fuse::LowerSource> lower_;
    plyfs_fuse::OverlayStore *store_ = nullptr;
    std::atomic<struct fuse *> fuse_{nullptr};
    int listen_fd_ = -1;
    int wake_pipe_[2]{-1, -1};
    std::atomic<bool> stop_{false};
    std::thread th_;
};

} // namespace

struct OverlayMountArgs {
    std::string lower_path;
    std::string lower_type = "auto";
    std::string upper_dir;
    std::string upper_backend = "auto";
    std::string mount_dir;
    std::string snapshots_dir;
    std::string cache_dir;
    std::string cache_file;
    std::string http_cache_mode;
    bool fallback_download = false;
    std::string ready_file;
    std::string control_sock;
    std::vector<std::string> exclude_top;
    std::vector<std::string> extra_lowers;
    std::vector<std::string> extra_includes;
    std::vector<std::string> submount_specs;
    std::vector<std::string> scratch_specs;
    std::vector<std::string> cow_lowers;
    std::string gitfile_target;
    std::string lower_index_path;
    plyfs_fuse::SymlinkPolicy symlink_policy =
        plyfs_fuse::SymlinkPolicy::RejectEscape;
    bool allow_remote = false;
    bool allow_other = false;
    bool single_thread = false;
    bool single_thread_explicit = false;
    int max_threads = 0;
    double cache_timeout_sec = -1.0;
    std::string daemon_sock;
    bool exit_when_empty = false;
    bool debug = false;
};

static bool parse_overlay_args(const std::vector<std::string> &args,
                               OverlayMountArgs *out,
                               std::string *err_out,
                               bool *help_out) {
    if (help_out) *help_out = false;
    OverlayMountArgs cfg;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string &arg = args[i];
        auto need_val = [&]() -> bool { return i + 1 < args.size(); };
        if (arg == "--lower" && need_val()) {
            cfg.lower_path = args[++i];
        } else if (arg == "--lower-type" && need_val()) {
            cfg.lower_type = args[++i];
        } else if (arg == "--upper" && need_val()) {
            cfg.upper_dir = args[++i];
        } else if (arg == "--upper-backend" && need_val()) {
            cfg.upper_backend = args[++i];
        } else if (arg == "--mount" && need_val()) {
            cfg.mount_dir = args[++i];
        } else if (arg == "--snapshots" && need_val()) {
            cfg.snapshots_dir = args[++i];
        } else if (arg == "--cache-dir" && need_val()) {
            cfg.cache_dir = args[++i];
        } else if (arg == "--cache-file" && need_val()) {
            cfg.cache_file = args[++i];
        } else if (arg == "--http-cache" && need_val()) {
            cfg.http_cache_mode = args[++i];
        } else if (arg == "--fallback-download") {
            cfg.fallback_download = true;
        } else if (arg == "--ready-file" && need_val()) {
            cfg.ready_file = args[++i];
        } else if (arg == "--control-sock" && need_val()) {
            cfg.control_sock = args[++i];
        } else if (arg == "--exclude-top" && need_val()) {
            cfg.exclude_top.emplace_back(args[++i]);
        } else if (arg == "--extra-lower" && need_val()) {
            cfg.extra_lowers.emplace_back(args[++i]);
        } else if (arg == "--extra-include" && need_val()) {
            cfg.extra_includes.emplace_back(args[++i]);
        } else if (arg == "--submount" && need_val()) {
            cfg.submount_specs.emplace_back(args[++i]);
        } else if (arg == "--scratch" && need_val()) {
            cfg.scratch_specs.emplace_back(args[++i]);
        } else if (arg == "--cow-lower" && need_val()) {
            cfg.cow_lowers.emplace_back(args[++i]);
        } else if (arg == "--gitfile-target" && need_val()) {
            cfg.gitfile_target = args[++i];
        } else if (arg == "--lower-index" && need_val()) {
            cfg.lower_index_path = args[++i];
        } else if (arg == "--symlink-policy" && need_val()) {
            const std::string &v = args[++i];
            if (v == "reject-escape") {
                cfg.symlink_policy = plyfs_fuse::SymlinkPolicy::RejectEscape;
            } else if (v == "raw") {
                cfg.symlink_policy = plyfs_fuse::SymlinkPolicy::Raw;
            } else {
                if (err_out) *err_out = "Invalid --symlink-policy: " + v;
                return false;
            }
        } else if (arg == "--allow-remote") {
            cfg.allow_remote = true;
        } else if (arg == "--allow-other") {
            cfg.allow_other = true;
        } else if (arg == "--single-thread") {
            cfg.single_thread = true;
            cfg.single_thread_explicit = true;
        } else if (arg == "--max-threads" && need_val()) {
            const int v = std::atoi(args[++i].c_str());
            if (v < 0) {
                if (err_out) *err_out = "Invalid --max-threads value";
                return false;
            }
            cfg.max_threads = v;
            if (v == 1) {
                cfg.single_thread = true;
                cfg.single_thread_explicit = true;
            }
        } else if (arg == "--cache-timeout" && need_val()) {
            const std::string &v = args[++i];
            char *end = nullptr;
            const double parsed = std::strtod(v.c_str(), &end);
            if (!end || end == v.c_str() || *end != '\0' || !std::isfinite(parsed) || parsed < 0.0) {
                if (err_out) *err_out = "Invalid --cache-timeout value: " + v;
                return false;
            }
            cfg.cache_timeout_sec = parsed;
        } else if (arg == "--daemon-sock" && need_val()) {
            cfg.daemon_sock = args[++i];
        } else if (arg == "--exit-when-empty") {
            cfg.exit_when_empty = true;
        } else if (arg == "--debug") {
            cfg.debug = true;
        } else if (arg == "-h" || arg == "--help") {
            if (help_out) *help_out = true;
            return true;
        } else {
            if (err_out) *err_out = "Unknown argument: " + arg;
            return false;
        }
    }
    *out = std::move(cfg);
    return true;
}

static int run_overlay_fuse_loop(struct fuse *fuse, bool single_thread, int max_threads) {
    if (single_thread || max_threads == 1) {
        return fuse_loop(fuse);
    }
    return fuse_loop_mt(fuse, 0);
}

struct MountedOverlayInstance {
    std::string mount_dir;
    bool single_thread = false;
    int max_threads = 0;
    std::shared_ptr<plyfs_fuse::LowerSource> lower;
    std::unique_ptr<plyfs_fuse::OverlayStore> store;
    std::unique_ptr<OverlayControlThread> ctl;
    plyfs_fuse::FuseOverlayContext ctx{};
    struct fuse *fuse = nullptr;
    std::thread loop_thread;
    std::atomic<bool> exited{false};
    int loop_rc = 0;

    ~MountedOverlayInstance() { stop_and_close(); }

    bool open_and_mount(const OverlayMountArgs &cfg,
                        const char *prog_name,
                        std::string *err_out,
                        bool spawn_ctl_thread = true) {
        if (cfg.lower_path.empty() || cfg.upper_dir.empty() || cfg.mount_dir.empty()) {
            if (err_out) *err_out = "missing required --lower, --upper, or --mount";
            return false;
        }
        mount_dir = cfg.mount_dir;
        single_thread = cfg.single_thread;
        max_threads = cfg.max_threads;

        auto starts_with_ci = [](const std::string &s, const char *prefix) -> bool {
            const size_t n = std::strlen(prefix);
            if (s.size() < n) return false;
            for (size_t i = 0; i < n; ++i) {
                if (std::tolower(static_cast<unsigned char>(s[i])) !=
                    std::tolower(static_cast<unsigned char>(prefix[i]))) {
                    return false;
                }
            }
            return true;
        };
        const bool is_http_src =
            starts_with_ci(cfg.lower_path, "http://") || starts_with_ci(cfg.lower_path, "https://") ||
            starts_with_ci(cfg.lower_path, "s3://") || starts_with_ci(cfg.lower_path, "dav://") ||
            starts_with_ci(cfg.lower_path, "davs://") || starts_with_ci(cfg.lower_path, "webdav://") ||
            starts_with_ci(cfg.lower_path, "webdavs://") || starts_with_ci(cfg.lower_path, "ftp://") ||
            starts_with_ci(cfg.lower_path, "ftps://");
        if (is_http_src && !cfg.allow_remote) {
            if (err_out) *err_out = "remote network lower requires explicit --allow-remote";
            return false;
        }

        const bool has_specifier =
            (cfg.lower_path.find("#part=") != std::string::npos ||
             cfg.lower_path.find("#slot=") != std::string::npos ||
             cfg.lower_path.find("#img=") != std::string::npos);

        struct stat lower_st{};
        bool lower_is_dir = false;
        if (!is_http_src && !has_specifier) {
            if (::stat(cfg.lower_path.c_str(), &lower_st) != 0) {
                if (err_out) *err_out = std::string("stat lower failed: ") + std::strerror(errno);
                return false;
            }
            lower_is_dir = S_ISDIR(lower_st.st_mode);
        }

#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
        auto has_archive_ext = [](const std::string &p) -> bool {
            auto ends_ci = [&](const char *sfx) -> bool {
                const size_t n = std::strlen(sfx);
                if (p.size() < n) return false;
                for (size_t i = 0; i < n; ++i) {
                    const char a = static_cast<char>(std::tolower(static_cast<unsigned char>(p[p.size() - n + i])));
                    if (a != sfx[i]) return false;
                }
                return true;
            };
            return ends_ci(".tar") || ends_ci(".tar.gz") ||
                   ends_ci(".tgz") || ends_ci(".tar.zst") || ends_ci(".tzst");
        };
#endif

        std::string lower_err;
        const bool use_git = (cfg.lower_type == "git");
        const bool use_dir =
            !use_git && ((cfg.lower_type == "dir") || (cfg.lower_type == "auto" && lower_is_dir));
        const bool use_explicit_arcfmt =
#ifndef PLYFS_FUSE_HAS_FA14_BACKENDS
            (cfg.lower_type == "zip" || cfg.lower_type == "tar" ||
             cfg.lower_type == "tar.gz" || cfg.lower_type == "tar.zst");
#else
            (cfg.lower_type == "tar" || cfg.lower_type == "tar.gz" || cfg.lower_type == "tar.zst");
#endif
#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
        const bool use_image =
            !use_git && !use_dir && !use_explicit_arcfmt &&
            (plyfs_fuse::PosixImageLowerSource::is_supported_format_hint(cfg.lower_type) ||
             (cfg.lower_type == "auto" && (is_http_src || has_specifier || !has_archive_ext(cfg.lower_path))));
#else
        [[maybe_unused]] const bool use_image = false;
        (void)utf8_to_wstring_cli;
#endif
        if (use_git) {
            auto git_low = std::make_shared<plyfs_fuse::GitLowerSource>();
            git_low->set_symlink_policy(cfg.symlink_policy);
            if (!git_low->open(cfg.lower_path, &lower_err)) {
                if (err_out) *err_out = "open git lower failed: " + lower_err;
                return false;
            }
            lower = git_low;
        } else if (use_dir) {
            auto dir_low = std::make_shared<plyfs_fuse::ReadonlyLower>();
            if (!dir_low->open_root(cfg.lower_path, &lower_err)) {
                if (err_out) *err_out = "open dir lower failed: " + lower_err;
                return false;
            }
            lower = std::make_shared<plyfs_fuse::DirLowerSource>(dir_low);
            if (!cfg.lower_index_path.empty()) {
                auto idx = std::make_shared<plyfs_fuse::PlyIdx02Index>();
                if (!idx->open(cfg.lower_index_path, true, &lower_err)) {
                    if (err_out) *err_out = "open --lower-index failed: " + lower_err;
                    return false;
                }
                lower = std::make_shared<plyfs_fuse::IndexedLowerSource>(lower, idx);
            }
#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
        } else if (use_image) {
            unionfs_backends::HttpRangeOptions http_opts =
                unionfs_backends::HttpRangeBlockImagePort::default_options_from_env();
            if (!cfg.http_cache_mode.empty()) {
                unionfs_backends::HttpCacheMode parsed_mode = http_opts.cache_mode;
                if (!unionfs_backends::HttpRangeBlockImagePort::parse_cache_mode(cfg.http_cache_mode, &parsed_mode)) {
                    if (err_out) *err_out = "Invalid --http-cache value: " + cfg.http_cache_mode;
                    return false;
                }
                http_opts.cache_mode = parsed_mode;
            }
            if (!cfg.cache_file.empty()) http_opts.sparse_cache_path = utf8_to_wstring_cli(cfg.cache_file);
            if (!cfg.cache_dir.empty()) http_opts.cache_dir = utf8_to_wstring_cli(cfg.cache_dir);
            if (cfg.fallback_download) http_opts.fallback_download = true;
            if (http_opts.cache_mode == unionfs_backends::HttpCacheMode::Full) {
                http_opts.fallback_download = true;
            } else if (http_opts.cache_mode == unionfs_backends::HttpCacheMode::Sparse &&
                       http_opts.sparse_cache_path.empty() && http_opts.cache_dir.empty() &&
                       is_http_src) {
                http_opts.cache_dir = unionfs_backends::HttpRangeBlockImagePort::default_cache_directory();
            }
            auto img_low = std::make_shared<plyfs_fuse::PosixImageLowerSource>();
            img_low->set_symlink_policy(cfg.symlink_policy);
            if (!img_low->open(cfg.lower_path, cfg.lower_type, &lower_err, &http_opts)) {
                if (err_out) *err_out = "open image lower failed: " + lower_err;
                return false;
            }
            lower = img_low;
#endif
        } else {
#ifdef PLYFS_FUSE_HAS_ARCFMT
            plyfs_fuse::ArchiveKind ak = plyfs_fuse::ArchiveKind::Auto;
            if (cfg.lower_type == "zip") ak = plyfs_fuse::ArchiveKind::Zip;
            else if (cfg.lower_type == "tar") ak = plyfs_fuse::ArchiveKind::Tar;
            else if (cfg.lower_type == "tar.gz") ak = plyfs_fuse::ArchiveKind::TarGz;
            else if (cfg.lower_type == "tar.zst") ak = plyfs_fuse::ArchiveKind::TarZst;
            else if (cfg.lower_type != "auto") {
                if (err_out) *err_out = "Unsupported --lower-type: " + cfg.lower_type;
                return false;
            }
            auto arc_low = std::make_shared<plyfs_fuse::ArcfmtLowerSource>();
            arc_low->set_symlink_policy(cfg.symlink_policy);
            if (!arc_low->open(cfg.lower_path, ak, cfg.cache_dir, &lower_err)) {
                if (err_out) *err_out = "open archive lower failed: " + lower_err;
                return false;
            }
            lower = arc_low;
#else
            if (err_out) *err_out = "Unsupported --lower-type: " + cfg.lower_type;
            return false;
#endif
        }

        if (!cfg.exclude_top.empty()) {
            lower = std::make_shared<plyfs_fuse::ExcludeTopLowerSource>(
                std::move(lower), cfg.exclude_top);
        }
        if (!cfg.submount_specs.empty()) {
            std::vector<std::string> sm_prefixes;
            std::vector<std::pair<std::string, std::string>> sm_pairs;
            for (const auto &spec : cfg.submount_specs) {
                const std::size_t eq = spec.find('=');
                if (eq == std::string::npos || eq == 0 || eq + 1 >= spec.size()) {
                    if (err_out) *err_out = "invalid --submount spec: " + spec;
                    return false;
                }
                const std::string prefix = spec.substr(0, eq);
                const std::string src = spec.substr(eq + 1);
                sm_prefixes.push_back(prefix);
                sm_pairs.emplace_back(prefix, src);
            }
            lower = std::make_shared<plyfs_fuse::ExcludePrefixLowerSource>(
                std::move(lower), sm_prefixes);

            std::vector<std::shared_ptr<plyfs_fuse::LowerSource>> layers;
            for (const auto &kv : sm_pairs) {
                struct stat st{};
                std::shared_ptr<plyfs_fuse::LowerSource> sm_src;
                if (::stat(kv.second.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
                    auto dir_low = std::make_shared<plyfs_fuse::ReadonlyLower>();
                    if (!dir_low->open_root(kv.second, &lower_err)) {
                        if (err_out) *err_out = "open submount dir failed (" + kv.second + "): " + lower_err;
                        return false;
                    }
                    dir_low->set_symlink_policy(cfg.symlink_policy);
                    sm_src = std::make_shared<plyfs_fuse::DirLowerSource>(dir_low);
                } else {
#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
                    auto img_low = std::make_shared<plyfs_fuse::PosixImageLowerSource>();
                    img_low->set_symlink_policy(cfg.symlink_policy);
                    if (!img_low->open(kv.second, "image", &lower_err)) {
                        if (err_out) *err_out = "open submount image failed (" + kv.second + "): " + lower_err;
                        return false;
                    }
                    sm_src = std::move(img_low);
#else
                    if (err_out) *err_out = "submount image requires plyfs-backends (" + kv.second + ")";
                    return false;
#endif
                }
                layers.push_back(std::make_shared<plyfs_fuse::SubmountLowerSource>(
                    std::move(sm_src), kv.first));
            }
            layers.push_back(std::move(lower));
            lower = std::make_shared<plyfs_fuse::StackedLowerSource>(std::move(layers));
        }
        if (!cfg.extra_lowers.empty()) {
            std::vector<std::shared_ptr<plyfs_fuse::LowerSource>> layers;
            layers.push_back(std::move(lower));
            for (const auto &edir : cfg.extra_lowers) {
                auto dir_low = std::make_shared<plyfs_fuse::ReadonlyLower>();
                if (!dir_low->open_root(edir, &lower_err)) {
                    if (err_out) *err_out = "open extra lower failed (" + edir + "): " + lower_err;
                    return false;
                }
                dir_low->set_symlink_policy(cfg.symlink_policy);
                std::shared_ptr<plyfs_fuse::LowerSource> extra_src =
                    std::make_shared<plyfs_fuse::DirLowerSource>(dir_low);
                if (!cfg.extra_includes.empty()) {
                    extra_src = std::make_shared<plyfs_fuse::IncludePrefixLowerSource>(
                        std::move(extra_src), cfg.extra_includes);
                } else if (!cfg.exclude_top.empty()) {
                    extra_src = std::make_shared<plyfs_fuse::ExcludeTopLowerSource>(
                        std::move(extra_src), cfg.exclude_top);
                }
                layers.push_back(std::move(extra_src));
            }
            lower = std::make_shared<plyfs_fuse::StackedLowerSource>(std::move(layers));
        }
        for (const auto &cdir : cfg.cow_lowers) {
            auto cow_low = std::make_shared<plyfs_fuse::OverlayLowerSource>(
                std::move(lower), cdir, cfg.symlink_policy);
            std::string cow_err;
            if (!cow_low->open(&cow_err)) {
                if (err_out) *err_out = "open cow lower failed (" + cdir + "): " + cow_err;
                return false;
            }
            lower = std::move(cow_low);
        }
        if (!cfg.gitfile_target.empty()) {
            lower = std::make_shared<plyfs_fuse::VirtualGitfileLowerSource>(
                std::move(lower), cfg.gitfile_target);
        }

        store = std::make_unique<plyfs_fuse::OverlayStore>();
        std::string store_err;
        if (!store->open(lower, cfg.upper_dir, cfg.symlink_policy, &store_err, false, cfg.upper_backend)) {
            if (err_out) *err_out = "open OverlayStore failed: " + store_err;
            store.reset();
            return false;
        }
        for (const auto &spec : cfg.scratch_specs) {
            const std::size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 >= spec.size()) {
                if (err_out) *err_out = "invalid --scratch spec: " + spec;
                store->close();
                store.reset();
                return false;
            }
            std::string sc_err;
            if (!store->add_scratch_mount(spec.substr(0, eq), spec.substr(eq + 1), &sc_err)) {
                if (err_out) *err_out = "add scratch mount failed (" + spec + "): " + sc_err;
                store->close();
                store.reset();
                return false;
            }
        }

        ctl = std::make_unique<OverlayControlThread>(
            cfg.control_sock, cfg.snapshots_dir, cfg.mount_dir, lower, store.get());
        std::string ctl_err;
        const bool ctl_ok = spawn_ctl_thread ? ctl->start(&ctl_err) : ctl->bind_only(&ctl_err);
        if (!ctl_ok) {
            if (err_out) *err_out = "control socket start failed: " + ctl_err;
            ctl.reset();
            store->close();
            store.reset();
            return false;
        }

        ctx.store = store.get();
        ctx.ready_file_path = cfg.ready_file;
        ctx.kernel_cache_timeout_sec = cfg.cache_timeout_sec;

        struct fuse_operations ops{};
        plyfs_fuse::fill_overlay_fuse_operations(&ops);

        struct fuse_args fargs = FUSE_ARGS_INIT(0, nullptr);
        fuse_opt_add_arg(&fargs, prog_name ? prog_name : "plyfs-fuse-overlay");
        std::string opts = "rw,default_permissions,fsname=plyfs-fuse-overlay";
        if (cfg.allow_other) opts += ",allow_other";
        fuse_opt_add_arg(&fargs, "-o");
        fuse_opt_add_arg(&fargs, opts.c_str());
        if (cfg.debug) fuse_opt_add_arg(&fargs, "-d");

        fuse = fuse_new(&fargs, &ops, sizeof(ops), &ctx);
        fuse_opt_free_args(&fargs);
        if (!fuse || fuse_mount(fuse, cfg.mount_dir.c_str()) != 0) {
            if (err_out) *err_out = "fuse_mount failed for " + cfg.mount_dir;
            if (fuse) {
                fuse_destroy(fuse);
                fuse = nullptr;
            }
            ctl->stop();
            ctl.reset();
            store->close();
            store.reset();
            return false;
        }
        if (ctl) {
            ctl->set_fuse(fuse);
        }
        return true;
    }

    void start_loop_thread() {
        loop_thread = std::thread([this]() {
            loop_rc = run_overlay_fuse_loop(fuse, single_thread, max_threads);
            exited.store(true);
        });
    }

    void stop_and_close() {
        if (ctl) {
            ctl->set_fuse(nullptr);
        }
        if (fuse) {
            fuse_exit(fuse);
            fuse_unmount(fuse);
        }
        if (loop_thread.joinable()) {
            loop_thread.join();
        }
        if (fuse) {
            fuse_destroy(fuse);
            fuse = nullptr;
        }
        if (ctl) {
            ctl->stop();
            ctl.reset();
        }
        if (store) {
            store->close();
            store.reset();
        }
        lower.reset();
    }
};

static std::atomic<bool> g_multi_daemon_stop{false};

static void multi_daemon_sig_handler(int) {
    g_multi_daemon_stop.store(true);
}

static int run_multi_mount_daemon(const OverlayMountArgs &daemon_cfg, const char *prog_name) {
    using namespace plyfs_fuse::control;

    struct sockaddr_un addr{};
    if (daemon_cfg.daemon_sock.size() >= sizeof(addr.sun_path)) {
        std::fprintf(stderr, "daemon-sock path too long: %s\n", daemon_cfg.daemon_sock.c_str());
        return 2;
    }
    struct stat sst{};
    if (::lstat(daemon_cfg.daemon_sock.c_str(), &sst) == 0) {
        if (!S_ISSOCK(sst.st_mode)) {
            std::fprintf(stderr, "daemon-sock exists and is not socket: %s\n", daemon_cfg.daemon_sock.c_str());
            return 1;
        }
        ::unlink(daemon_cfg.daemon_sock.c_str());
    }

    const int listen_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        std::fprintf(stderr, "daemon socket() failed: %s\n", std::strerror(errno));
        return 1;
    }
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, daemon_cfg.daemon_sock.data(), daemon_cfg.daemon_sock.size());

    const mode_t old_um = ::umask(0177);
    const int brc = ::bind(listen_fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr));
    const int berr = errno;
    ::umask(old_um);
    if (brc != 0) {
        std::fprintf(stderr, "daemon bind(%s) failed: %s\n", daemon_cfg.daemon_sock.c_str(), std::strerror(berr));
        ::close(listen_fd);
        return 1;
    }
    ::chmod(daemon_cfg.daemon_sock.c_str(), 0600);
    if (::listen(listen_fd, 32) != 0) {
        std::fprintf(stderr, "daemon listen() failed: %s\n", std::strerror(errno));
        ::close(listen_fd);
        ::unlink(daemon_cfg.daemon_sock.c_str());
        return 1;
    }

    g_multi_daemon_stop.store(false);
    std::signal(SIGTERM, multi_daemon_sig_handler);
    std::signal(SIGINT, multi_daemon_sig_handler);
    std::signal(SIGPIPE, SIG_IGN);

    // Default to single-thread per mount in multi-mount daemon mode unless explicitly configured.
    const bool default_single_thread = daemon_cfg.single_thread_explicit
        ? daemon_cfg.single_thread
        : (daemon_cfg.max_threads <= 1);
    const int default_max_threads = daemon_cfg.max_threads;
    const double default_cache_timeout_sec = daemon_cfg.cache_timeout_sec;

    std::map<std::string, std::unique_ptr<MountedOverlayInstance>> mounts;
    bool ever_mounted = false;

    auto reap_exited_mounts = [&]() {
        for (auto it = mounts.begin(); it != mounts.end(); ) {
            if (it->second->exited.load()) {
                it->second->stop_and_close();
                it = mounts.erase(it);
            } else {
                ++it;
            }
        }
    };

    while (!g_multi_daemon_stop.load()) {
        reap_exited_mounts();
        if (daemon_cfg.exit_when_empty && ever_mounted && mounts.empty()) {
            break;
        }
        // Multiplex daemon RPC socket + all per-mount control sockets in this single thread (1 + N threads total).
        std::vector<struct pollfd> pfds;
        std::vector<OverlayControlThread *> ctl_ptrs;
        pfds.reserve(1 + mounts.size());
        ctl_ptrs.reserve(mounts.size());
        pfds.push_back(struct pollfd{listen_fd, POLLIN, 0});
        for (const auto &kv : mounts) {
            if (kv.second && kv.second->ctl && kv.second->ctl->listen_fd() >= 0) {
                pfds.push_back(struct pollfd{kv.second->ctl->listen_fd(), POLLIN, 0});
                ctl_ptrs.push_back(kv.second->ctl.get());
            }
        }
        const int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            continue;
        }
        for (std::size_t i = 1; i < pfds.size(); ++i) {
            if (pfds[i].revents & POLLIN) {
                ctl_ptrs[i - 1]->accept_and_handle_one();
            }
        }
        if (!(pfds[0].revents & POLLIN)) {
            continue;
        }
        const int cfd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) continue;

        set_socket_timeouts(cfd, 15000);
        PeerIdentity peer;
        if (!query_peer_credentials(cfd, &peer) || !peer.same_uid) {
            ControlResponse err;
            err.ok = false;
            err.error_code = "EACCES";
            err.error_errno = EACCES;
            err.message = "peer_uid_mismatch";
            send_response(cfd, err);
            ::close(cfd);
            continue;
        }
        ControlRequest req;
        if (!recv_request(cfd, &req)) {
            ControlResponse err;
            err.ok = false;
            err.error_code = "EINVAL";
            err.error_errno = EINVAL;
            err.message = "invalid_request";
            send_response(cfd, err);
            ::close(cfd);
            continue;
        }

        reap_exited_mounts();
        ControlResponse resp;
        resp.ok = true;
        resp.error_code = "OK";

        if (req.cmd == "PING") {
            resp.fields["pid"] = std::to_string(static_cast<long long>(::getpid()));
            resp.fields["mounts"] = std::to_string(mounts.size());
            resp.fields["mode"] = "multi-mount";
        } else if (req.cmd == "LIST") {
            resp.fields["pid"] = std::to_string(static_cast<long long>(::getpid()));
            resp.fields["count"] = std::to_string(mounts.size());
            std::size_t idx = 0;
            for (const auto &kv : mounts) {
                resp.fields["m." + std::to_string(idx++)] = kv.first;
            }
        } else if (req.cmd == "MOUNT") {
            int m_argc = 0;
            auto it_argc = req.fields.find("argc");
            if (it_argc != req.fields.end()) {
                m_argc = std::atoi(it_argc->second.c_str());
            }
            if (m_argc <= 0 || m_argc > 256) {
                resp.ok = false;
                resp.error_code = "EINVAL";
                resp.error_errno = EINVAL;
                resp.message = "invalid mount argc";
            } else {
                std::vector<std::string> m_args;
                m_args.reserve(static_cast<std::size_t>(m_argc));
                for (int i = 0; i < m_argc; ++i) {
                    auto it = req.fields.find("arg." + std::to_string(i));
                    if (it == req.fields.end()) break;
                    m_args.push_back(it->second);
                }
                OverlayMountArgs m_cfg;
                std::string parse_err;
                bool help_flag = false;
                if (!parse_overlay_args(m_args, &m_cfg, &parse_err, &help_flag) || help_flag) {
                    resp.ok = false;
                    resp.error_code = "EINVAL";
                    resp.error_errno = EINVAL;
                    resp.message = parse_err.empty() ? "invalid mount args" : parse_err;
                } else {
                    if (!m_cfg.single_thread_explicit && m_cfg.max_threads == 0) {
                        m_cfg.single_thread = default_single_thread;
                        m_cfg.max_threads = default_max_threads;
                    }
                    if (m_cfg.cache_timeout_sec < 0.0 && default_cache_timeout_sec >= 0.0) {
                        m_cfg.cache_timeout_sec = default_cache_timeout_sec;
                    }
                    auto existing = mounts.find(m_cfg.mount_dir);
                    if (existing != mounts.end() && !existing->second->exited.load()) {
                        resp.fields["pid"] = std::to_string(static_cast<long long>(::getpid()));
                        resp.fields["mount"] = m_cfg.mount_dir;
                        resp.fields["already_mounted"] = "1";
                    } else {
                        if (existing != mounts.end()) {
                            existing->second->stop_and_close();
                            mounts.erase(existing);
                        }
                        auto inst_ptr = std::make_unique<MountedOverlayInstance>();
                        std::string m_err;
                        if (!inst_ptr->open_and_mount(m_cfg, prog_name, &m_err, /*spawn_ctl_thread=*/false)) {
                            resp.ok = false;
                            resp.error_code = "EIO";
                            resp.error_errno = EIO;
                            resp.message = m_err;
                        } else {
                            inst_ptr->start_loop_thread();
                            const std::string mp = m_cfg.mount_dir;
                            mounts[mp] = std::move(inst_ptr);
                            ever_mounted = true;
                            resp.fields["pid"] = std::to_string(static_cast<long long>(::getpid()));
                            resp.fields["mount"] = mp;
                            resp.fields["mounts"] = std::to_string(mounts.size());
                        }
                    }
                }
            }
        } else if (req.cmd == "UNMOUNT") {
            const std::string mp = req.fields["mount"];
            auto it = mounts.find(mp);
            if (it == mounts.end()) {
                resp.fields["not_found"] = "1";
            } else {
                it->second->stop_and_close();
                mounts.erase(it);
                resp.fields["unmounted"] = mp;
            }
            resp.fields["mounts"] = std::to_string(mounts.size());
        } else if (req.cmd == "STOP") {
            g_multi_daemon_stop.store(true);
            resp.fields["stopping"] = "1";
        } else {
            resp.ok = false;
            resp.error_code = "EINVAL";
            resp.error_errno = EINVAL;
            resp.message = "unknown_cmd";
        }

        send_response(cfd, resp);
        ::close(cfd);
    }

    // Shield graceful teardown (SlabUpper Footer/ECC flush & fsync) from follow-up signals
    std::signal(SIGTERM, SIG_IGN);
    std::signal(SIGINT, SIG_IGN);
    for (auto &kv : mounts) {
        kv.second->stop_and_close();
    }
    mounts.clear();
    ::close(listen_fd);
    ::unlink(daemon_cfg.daemon_sock.c_str());
    return 0;
}

int main(int argc, char **argv) {
    std::vector<std::string> raw_args;
    raw_args.reserve(argc > 1 ? static_cast<std::size_t>(argc - 1) : 0u);
    for (int i = 1; i < argc; ++i) {
        raw_args.emplace_back(argv[i]);
    }
    OverlayMountArgs cfg;
    std::string parse_err;
    bool show_help = false;
    if (!parse_overlay_args(raw_args, &cfg, &parse_err, &show_help)) {
        std::fprintf(stderr, "%s\n", parse_err.c_str());
        print_usage(argv[0]);
        return 2;
    }
    if (show_help) {
        print_usage(argv[0]);
        return 0;
    }

    if (cfg.daemon_sock.empty() &&
        (cfg.lower_path.empty() || cfg.upper_dir.empty() || cfg.mount_dir.empty())) {
        print_usage(argv[0]);
        return 2;
    }

    if (plyfs_abi_version() != PLYFS_ABI_VERSION_CURRENT) {
        std::fprintf(stderr, "plyfs ABI mismatch\n");
        return 1;
    }

    const plyfs_error_t reg_err =
        plyfs_fuse::register_plyfs_fuse_overlay_impl();
    if (reg_err != PLYFS_OK && reg_err != PLYFS_ERR_ALREADY_EXISTS) {
        std::fprintf(stderr, "plyfs_register_implementation failed: %s\n",
                     plyfs_error_name(reg_err));
        return 1;
    }

    plyfs_open_request_t req{};
    req.struct_size = sizeof(req);
    req.version = 1u;
    req.explicit_name = plyfs_fuse::kPlyfsFuseOverlayImplName;
    req.required_capabilities =
        PLYFS_IMPL_CAP_READONLY | PLYFS_IMPL_CAP_WRITABLE;
    req.optional_capabilities = PLYFS_IMPL_CAP_SYMLINK;

    plyfs_instance_t *inst = nullptr;
    if (plyfs_open_instance(&req, &inst) != PLYFS_OK || !inst) {
        std::fprintf(stderr, "plyfs_open_instance failed\n");
        plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
        return 1;
    }

    int exit_rc = 0;
    if (!cfg.daemon_sock.empty()) {
        exit_rc = run_multi_mount_daemon(cfg, argv[0]);
    } else {
        MountedOverlayInstance single;
        std::string open_err;
        if (!single.open_and_mount(cfg, argv[0], &open_err)) {
            std::fprintf(stderr, "%s\n", open_err.c_str());
            exit_rc = (open_err.find("--allow-remote") != std::string::npos) ? 2 : 1;
        } else {
            struct fuse_session *se = fuse_get_session(single.fuse);
            const bool sig_ok = (se != nullptr && fuse_set_signal_handlers(se) == 0);
            const int loop_rc = run_overlay_fuse_loop(single.fuse, single.single_thread, single.max_threads);
            if (sig_ok) fuse_remove_signal_handlers(se);
            // Shield graceful teardown (SlabUpper Footer/ECC flush & fsync) from follow-up SIGTERM/SIGINT
            std::signal(SIGTERM, SIG_IGN);
            std::signal(SIGINT, SIG_IGN);
            single.stop_and_close();
            exit_rc = (loop_rc == 0) ? 0 : 1;
        }
    }

    plyfs_instance_close(inst);
    plyfs_instance_release(inst);
    plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
    return exit_rc;
}
