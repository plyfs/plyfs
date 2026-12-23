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
#include <thread>
#include <unistd.h>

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
        "[--allow-other] [--single-thread] [--debug]\n",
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

    bool start(std::string *err_out) {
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
            const int rc = store_->rollback_snapshot(snapshots_dir_, name);
            if (rc != 0) {
                resp.ok = false;
                resp.error_errno = -rc;
                resp.error_code = "ERR";
                resp.message = std::strerror(-rc);
            } else {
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
    int listen_fd_ = -1;
    int wake_pipe_[2]{-1, -1};
    std::atomic<bool> stop_{false};
    std::thread th_;
};

} // namespace

int main(int argc, char **argv) {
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
    bool debug = false;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (std::strcmp(arg, "--lower") == 0 && i + 1 < argc) {
            lower_path = argv[++i];
        } else if (std::strcmp(arg, "--lower-type") == 0 && i + 1 < argc) {
            lower_type = argv[++i];
        } else if (std::strcmp(arg, "--upper") == 0 && i + 1 < argc) {
            upper_dir = argv[++i];
        } else if (std::strcmp(arg, "--upper-backend") == 0 && i + 1 < argc) {
            upper_backend = argv[++i];
        } else if (std::strcmp(arg, "--mount") == 0 && i + 1 < argc) {
            mount_dir = argv[++i];
        } else if (std::strcmp(arg, "--snapshots") == 0 && i + 1 < argc) {
            snapshots_dir = argv[++i];
        } else if (std::strcmp(arg, "--cache-dir") == 0 && i + 1 < argc) {
            cache_dir = argv[++i];
        } else if (std::strcmp(arg, "--cache-file") == 0 && i + 1 < argc) {
            cache_file = argv[++i];
        } else if (std::strcmp(arg, "--http-cache") == 0 && i + 1 < argc) {
            http_cache_mode = argv[++i];
        } else if (std::strcmp(arg, "--fallback-download") == 0) {
            fallback_download = true;
        } else if (std::strcmp(arg, "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
        } else if (std::strcmp(arg, "--control-sock") == 0 && i + 1 < argc) {
            control_sock = argv[++i];
        } else if (std::strcmp(arg, "--exclude-top") == 0 && i + 1 < argc) {
            exclude_top.emplace_back(argv[++i]);
        } else if (std::strcmp(arg, "--extra-lower") == 0 && i + 1 < argc) {
            extra_lowers.emplace_back(argv[++i]);
        } else if (std::strcmp(arg, "--extra-include") == 0 && i + 1 < argc) {
            extra_includes.emplace_back(argv[++i]);
        } else if (std::strcmp(arg, "--submount") == 0 && i + 1 < argc) {
            submount_specs.emplace_back(argv[++i]);
        } else if (std::strcmp(arg, "--scratch") == 0 && i + 1 < argc) {
            scratch_specs.emplace_back(argv[++i]);
        } else if (std::strcmp(arg, "--cow-lower") == 0 && i + 1 < argc) {
            cow_lowers.emplace_back(argv[++i]);
        } else if (std::strcmp(arg, "--gitfile-target") == 0 && i + 1 < argc) {
            gitfile_target = argv[++i];
        } else if (std::strcmp(arg, "--lower-index") == 0 && i + 1 < argc) {
            lower_index_path = argv[++i];
        } else if (std::strcmp(arg, "--symlink-policy") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (std::strcmp(v, "reject-escape") == 0) {
                symlink_policy = plyfs_fuse::SymlinkPolicy::RejectEscape;
            } else if (std::strcmp(v, "raw") == 0) {
                symlink_policy = plyfs_fuse::SymlinkPolicy::Raw;
            } else {
                std::fprintf(stderr, "Invalid --symlink-policy: %s\n", v);
                return 2;
            }
        } else if (std::strcmp(arg, "--allow-remote") == 0) {
            allow_remote = true;
        } else if (std::strcmp(arg, "--allow-other") == 0) {
            allow_other = true;
        } else if (std::strcmp(arg, "--single-thread") == 0) {
            single_thread = true;
        } else if (std::strcmp(arg, "--debug") == 0) {
            debug = true;
        } else if (std::strcmp(arg, "-h") == 0 ||
                   std::strcmp(arg, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", arg);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (lower_path.empty() || upper_dir.empty() || mount_dir.empty()) {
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
        starts_with_ci(lower_path, "http://") || starts_with_ci(lower_path, "https://") ||
        starts_with_ci(lower_path, "s3://") || starts_with_ci(lower_path, "dav://") ||
        starts_with_ci(lower_path, "davs://") || starts_with_ci(lower_path, "webdav://") ||
        starts_with_ci(lower_path, "webdavs://") || starts_with_ci(lower_path, "ftp://") ||
        starts_with_ci(lower_path, "ftps://");
    if (is_http_src && !allow_remote) {
        std::fprintf(stderr,
                     "remote network lower (http(s)://, s3://, dav(s)://, webdav(s)://, ftp://) requires explicit --allow-remote\n");
        plyfs_instance_close(inst);
        plyfs_instance_release(inst);
        plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
        return 2;
    }

    const bool has_specifier =
        (lower_path.find("#part=") != std::string::npos ||
         lower_path.find("#slot=") != std::string::npos ||
         lower_path.find("#img=") != std::string::npos);

    struct stat lower_st{};
    bool lower_is_dir = false;
    if (!is_http_src && !has_specifier) {
        if (::stat(lower_path.c_str(), &lower_st) != 0) {
            std::fprintf(stderr, "stat lower failed: %s\n", std::strerror(errno));
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 1;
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

    std::shared_ptr<plyfs_fuse::LowerSource> lower;
    std::string lower_err;
    const bool use_git = (lower_type == "git");
    const bool use_dir =
        !use_git && ((lower_type == "dir") || (lower_type == "auto" && lower_is_dir));
    const bool use_explicit_arcfmt =
#ifndef PLYFS_FUSE_HAS_FA14_BACKENDS
        (lower_type == "zip" || lower_type == "tar" ||
         lower_type == "tar.gz" || lower_type == "tar.zst");
#else
        (lower_type == "tar" || lower_type == "tar.gz" || lower_type == "tar.zst");
#endif
#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
    const bool use_image =
        !use_git && !use_dir && !use_explicit_arcfmt &&
        (plyfs_fuse::PosixImageLowerSource::is_supported_format_hint(lower_type) ||
         (lower_type == "auto" && (is_http_src || has_specifier || !has_archive_ext(lower_path))));
#else
    [[maybe_unused]] const bool use_image = false;
    (void)utf8_to_wstring_cli;
    (void)cache_file;
    (void)http_cache_mode;
    (void)fallback_download;
#endif
    if (use_git) {
        auto git_low = std::make_shared<plyfs_fuse::GitLowerSource>();
        git_low->set_symlink_policy(symlink_policy);
        if (!git_low->open(lower_path, &lower_err)) {
            std::fprintf(stderr, "open git lower failed: %s\n",
                         lower_err.c_str());
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 1;
        }
        lower = git_low;
    } else if (use_dir) {
        auto dir_low = std::make_shared<plyfs_fuse::ReadonlyLower>();
        if (!dir_low->open_root(lower_path, &lower_err)) {
            std::fprintf(stderr, "open dir lower failed: %s\n",
                         lower_err.c_str());
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 1;
        }
        lower = std::make_shared<plyfs_fuse::DirLowerSource>(dir_low);
        if (!lower_index_path.empty()) {
            auto idx = std::make_shared<plyfs_fuse::PlyIdx02Index>();
            if (!idx->open(lower_index_path, true, &lower_err)) {
                std::fprintf(stderr, "open --lower-index failed: %s\n", lower_err.c_str());
                plyfs_instance_close(inst);
                plyfs_instance_release(inst);
                plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
                return 1;
            }
            lower = std::make_shared<plyfs_fuse::IndexedLowerSource>(lower, idx);
        }
#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
    } else if (use_image) {
        unionfs_backends::HttpRangeOptions http_opts =
            unionfs_backends::HttpRangeBlockImagePort::default_options_from_env();
        if (!http_cache_mode.empty()) {
            unionfs_backends::HttpCacheMode parsed_mode = http_opts.cache_mode;
            if (!unionfs_backends::HttpRangeBlockImagePort::parse_cache_mode(http_cache_mode, &parsed_mode)) {
                std::fprintf(stderr, "Invalid --http-cache value '%s' (expected sparse|none|full)\n",
                             http_cache_mode.c_str());
                plyfs_instance_close(inst);
                plyfs_instance_release(inst);
                plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
                return 2;
            }
            http_opts.cache_mode = parsed_mode;
        }
        if (!cache_file.empty()) http_opts.sparse_cache_path = utf8_to_wstring_cli(cache_file);
        if (!cache_dir.empty()) http_opts.cache_dir = utf8_to_wstring_cli(cache_dir);
        if (fallback_download) http_opts.fallback_download = true;
        if (http_opts.cache_mode == unionfs_backends::HttpCacheMode::Full) {
            http_opts.fallback_download = true;
        } else if (http_opts.cache_mode == unionfs_backends::HttpCacheMode::Sparse &&
                   http_opts.sparse_cache_path.empty() && http_opts.cache_dir.empty() &&
                   is_http_src) {
            http_opts.cache_dir = unionfs_backends::HttpRangeBlockImagePort::default_cache_directory();
        }
        auto img_low = std::make_shared<plyfs_fuse::PosixImageLowerSource>();
        img_low->set_symlink_policy(symlink_policy);
        if (!img_low->open(lower_path, lower_type, &lower_err, &http_opts)) {
            std::fprintf(stderr, "open image lower failed: %s\n",
                         lower_err.c_str());
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 1;
        }
        lower = img_low;
#endif
    } else {
#ifdef PLYFS_FUSE_HAS_ARCFMT
        plyfs_fuse::ArchiveKind ak = plyfs_fuse::ArchiveKind::Auto;
        if (lower_type == "zip") ak = plyfs_fuse::ArchiveKind::Zip;
        else if (lower_type == "tar") ak = plyfs_fuse::ArchiveKind::Tar;
        else if (lower_type == "tar.gz") ak = plyfs_fuse::ArchiveKind::TarGz;
        else if (lower_type == "tar.zst") ak = plyfs_fuse::ArchiveKind::TarZst;
        else if (lower_type != "auto") {
            std::fprintf(stderr, "Unsupported --lower-type: %s\n",
                         lower_type.c_str());
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 2;
        }

        auto arc_low = std::make_shared<plyfs_fuse::ArcfmtLowerSource>();
        arc_low->set_symlink_policy(symlink_policy);
        if (!arc_low->open(lower_path, ak, cache_dir, &lower_err)) {
            std::fprintf(stderr, "open archive lower failed: %s\n",
                         lower_err.c_str());
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 1;
        }
        lower = arc_low;
#else
        if (lower_type != "auto" && !use_explicit_arcfmt) {
            std::fprintf(stderr, "Unsupported --lower-type: %s\n",
                         lower_type.c_str());
        } else {
            std::fprintf(stderr,
                         "TAR archives (.tar/.tar.gz/.tar.zst) are not yet supported by the Linux FUSE3 CLI; "
                         "supported types: dir, git"
#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
                         ", zip, image/iso/udf/asar/wim/ext2/ext4/exfat/erofs/f2fs/apfs/btrfs/xfs"
#endif
                         "\n");
        }
        plyfs_instance_close(inst);
        plyfs_instance_release(inst);
        plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
        return 2;
#endif
    }

    if (!exclude_top.empty()) {
        lower = std::make_shared<plyfs_fuse::ExcludeTopLowerSource>(
            std::move(lower), exclude_top);
    }
    if (!submount_specs.empty()) {
        std::vector<std::string> sm_prefixes;
        std::vector<std::pair<std::string, std::string>> sm_pairs;
        for (const auto &spec : submount_specs) {
            const std::size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 >= spec.size()) {
                std::fprintf(stderr, "invalid --submount spec (expected prefix=source): %s\n",
                             spec.c_str());
                plyfs_instance_close(inst);
                plyfs_instance_release(inst);
                plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
                return 2;
            }
            const std::string prefix = spec.substr(0, eq);
            const std::string src = spec.substr(eq + 1);
            sm_prefixes.push_back(prefix);
            sm_pairs.emplace_back(prefix, src);
        }
        lower = std::make_shared<plyfs_fuse::ExcludePrefixLowerSource>(
            std::move(lower), sm_prefixes);

        std::vector<std::shared_ptr<plyfs_fuse::LowerSource>> layers;
        // Higher priority submounts first in StackedLowerSource (index 0 = highest)
        for (const auto &kv : sm_pairs) {
            struct stat st{};
            std::shared_ptr<plyfs_fuse::LowerSource> sm_src;
            if (::stat(kv.second.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
                auto dir_low = std::make_shared<plyfs_fuse::ReadonlyLower>();
                if (!dir_low->open_root(kv.second, &lower_err)) {
                    std::fprintf(stderr, "open submount dir failed (%s): %s\n",
                                 kv.second.c_str(), lower_err.c_str());
                    plyfs_instance_close(inst);
                    plyfs_instance_release(inst);
                    plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
                    return 1;
                }
                dir_low->set_symlink_policy(symlink_policy);
                sm_src = std::make_shared<plyfs_fuse::DirLowerSource>(dir_low);
            } else {
#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
                auto img_low = std::make_shared<plyfs_fuse::PosixImageLowerSource>();
                img_low->set_symlink_policy(symlink_policy);
                if (!img_low->open(kv.second, "image", &lower_err)) {
                    std::fprintf(stderr, "open submount image failed (%s): %s\n",
                                 kv.second.c_str(), lower_err.c_str());
                    plyfs_instance_close(inst);
                    plyfs_instance_release(inst);
                    plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
                    return 1;
                }
                sm_src = std::move(img_low);
#else
                std::fprintf(stderr, "submount image requires plyfs-backends (%s)\n",
                             kv.second.c_str());
                plyfs_instance_close(inst);
                plyfs_instance_release(inst);
                plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
                return 2;
#endif
            }
            layers.push_back(std::make_shared<plyfs_fuse::SubmountLowerSource>(
                std::move(sm_src), kv.first));
        }
        layers.push_back(std::move(lower));
        lower = std::make_shared<plyfs_fuse::StackedLowerSource>(std::move(layers));
    }
    if (!extra_lowers.empty()) {
        std::vector<std::shared_ptr<plyfs_fuse::LowerSource>> layers;
        layers.push_back(std::move(lower));
        for (const auto &edir : extra_lowers) {
            auto dir_low = std::make_shared<plyfs_fuse::ReadonlyLower>();
            if (!dir_low->open_root(edir, &lower_err)) {
                std::fprintf(stderr, "open extra lower failed (%s): %s\n",
                             edir.c_str(), lower_err.c_str());
                plyfs_instance_close(inst);
                plyfs_instance_release(inst);
                plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
                return 1;
            }
            dir_low->set_symlink_policy(symlink_policy);
            std::shared_ptr<plyfs_fuse::LowerSource> extra_src =
                std::make_shared<plyfs_fuse::DirLowerSource>(dir_low);
            if (!extra_includes.empty()) {
                extra_src = std::make_shared<plyfs_fuse::IncludePrefixLowerSource>(
                    std::move(extra_src), extra_includes);
            } else if (!exclude_top.empty()) {
                extra_src = std::make_shared<plyfs_fuse::ExcludeTopLowerSource>(
                    std::move(extra_src), exclude_top);
            }
            layers.push_back(std::move(extra_src));
        }
        lower = std::make_shared<plyfs_fuse::StackedLowerSource>(std::move(layers));
    }
    for (const auto &cdir : cow_lowers) {
        auto cow_low = std::make_shared<plyfs_fuse::OverlayLowerSource>(
            std::move(lower), cdir, symlink_policy);
        std::string cow_err;
        if (!cow_low->open(&cow_err)) {
            std::fprintf(stderr, "open cow lower failed (%s): %s\n",
                         cdir.c_str(), cow_err.c_str());
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 1;
        }
        lower = std::move(cow_low);
    }
    if (!gitfile_target.empty()) {
        lower = std::make_shared<plyfs_fuse::VirtualGitfileLowerSource>(
            std::move(lower), gitfile_target);
    }

    plyfs_fuse::OverlayStore store;
    std::string store_err;
    if (!store.open(lower, upper_dir, symlink_policy, &store_err, false, upper_backend)) {
        std::fprintf(stderr, "open OverlayStore failed: %s\n",
                     store_err.c_str());
        plyfs_instance_close(inst);
        plyfs_instance_release(inst);
        plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
        return 1;
    }
    for (const auto &spec : scratch_specs) {
        const std::size_t eq = spec.find('=');
        if (eq == std::string::npos || eq == 0 || eq + 1 >= spec.size()) {
            std::fprintf(stderr, "invalid --scratch spec (expected prefix=host_dir): %s\n", spec.c_str());
            store.close();
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 2;
        }
        std::string sc_err;
        if (!store.add_scratch_mount(spec.substr(0, eq), spec.substr(eq + 1), &sc_err)) {
            std::fprintf(stderr, "add scratch mount failed (%s): %s\n", spec.c_str(), sc_err.c_str());
            store.close();
            plyfs_instance_close(inst);
            plyfs_instance_release(inst);
            plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
            return 1;
        }
    }

    OverlayControlThread ctl(control_sock, snapshots_dir, mount_dir, lower,
                             &store);
    std::string ctl_err;
    if (!ctl.start(&ctl_err)) {
        std::fprintf(stderr, "control socket start failed: %s\n",
                     ctl_err.c_str());
        store.close();
        plyfs_instance_close(inst);
        plyfs_instance_release(inst);
        plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
        return 1;
    }

    plyfs_fuse::FuseOverlayContext ctx;
    ctx.store = &store;
    ctx.ready_file_path = ready_file;

    struct fuse_operations ops{};
    plyfs_fuse::fill_overlay_fuse_operations(&ops);

    struct fuse_args args = FUSE_ARGS_INIT(0, nullptr);
    fuse_opt_add_arg(&args, argv[0]);
    std::string opts = "rw,default_permissions,fsname=plyfs-fuse-overlay";
    if (allow_other) opts += ",allow_other";
    fuse_opt_add_arg(&args, "-o");
    fuse_opt_add_arg(&args, opts.c_str());
    if (debug) fuse_opt_add_arg(&args, "-d");

    struct fuse *fuse = fuse_new(&args, &ops, sizeof(ops), &ctx);
    fuse_opt_free_args(&args);
    if (!fuse || fuse_mount(fuse, mount_dir.c_str()) != 0) {
        if (fuse) fuse_destroy(fuse);
        ctl.stop();
        store.close();
        plyfs_instance_close(inst);
        plyfs_instance_release(inst);
        plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
        return 1;
    }

    struct fuse_session *se = fuse_get_session(fuse);
    const bool sig_ok = (se != nullptr && fuse_set_signal_handlers(se) == 0);
    const int loop_rc = single_thread ? fuse_loop(fuse) : fuse_loop_mt(fuse, 0);
    if (sig_ok) fuse_remove_signal_handlers(se);
    // Shield graceful teardown (SlabUpper Footer/ECC flush & fsync) from follow-up SIGTERM/SIGINT
    std::signal(SIGTERM, SIG_IGN);
    std::signal(SIGINT, SIG_IGN);
    fuse_unmount(fuse);
    fuse_destroy(fuse);

    ctl.stop();
    store.close();
    plyfs_instance_close(inst);
    plyfs_instance_release(inst);
    plyfs_fuse::unregister_plyfs_fuse_overlay_impl();
    return loop_rc == 0 ? 0 : 1;
}
