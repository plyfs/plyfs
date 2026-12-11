/**
 * @file daemon_server.cpp
 *
 * FA12 LNX-3：Linux user daemon 控制面服务器实现。
 */

#include "daemon_server.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace plyfs_fuse::control {

namespace {

std::string normalize_abs_path(const std::string &p) {
    if (p.size() <= 1) return p;
    std::size_t end = p.size();
    while (end > 1 && p[end - 1] == '/') {
        --end;
    }
    return p.substr(0, end);
}

bool is_real_directory(const std::string &p, int *errno_out) {
    struct stat st{};
    if (::lstat(p.c_str(), &st) != 0) {
        if (errno_out) *errno_out = errno;
        return false;
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        if (errno_out) *errno_out = ENOTDIR;
        return false;
    }
    return true;
}

bool write_ready_atomic(const std::string &path) {
    if (path.empty()) return true;
    const std::string tmp = path + ".tmp." + std::to_string(::getpid());
    const int fd = ::open(
        tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
        0600);
    if (fd < 0) return false;
    static constexpr char kReady[] = "READY\n";
    const ssize_t ignored = ::write(fd, kReady, sizeof(kReady) - 1);
    (void)ignored;
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

ControlResponse make_error_response(const std::string &code,
                                    int err,
                                    const std::string &msg) {
    ControlResponse resp;
    resp.ok = false;
    resp.error_code = code;
    resp.error_errno = err;
    resp.message = msg;
    return resp;
}

bool is_worker_process_alive(pid_t pid, uint64_t expected_starttime) {
    if (pid <= 0) return false;
    if (::kill(pid, 0) != 0 && errno == ESRCH) {
        return false;
    }
    uint64_t actual_st = 0;
    if (!read_proc_starttime(pid, &actual_st)) {
        return false;
    }
    return expected_starttime == 0 || actual_st == expected_starttime;
}

uint64_t parse_mount_seq_suffix(const std::string &id) {
    if (id.rfind("mnt-", 0) != 0) return 0;
    char *end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(id.c_str() + 4, &end, 10);
    if (errno != 0 || end == id.c_str() + 4 || *end != '\0') return 0;
    return static_cast<uint64_t>(v);
}

} // namespace

PlyfsDaemonServer::PlyfsDaemonServer(DaemonConfig config)
    : config_(std::move(config)) {}

PlyfsDaemonServer::~PlyfsDaemonServer() {
    stop_and_cleanup();
}

bool PlyfsDaemonServer::start(std::string *err_out, int *errno_out) {
    if (config_.runtime_dir.empty()) {
        if (err_out) *err_out = "runtime_dir is required";
        if (errno_out) *errno_out = EINVAL;
        return false;
    }

    const std::string base = normalize_abs_path(config_.runtime_dir);
    config_.runtime_dir = base;
    lock_path_ = base + "/daemon.lock";
    sock_path_ = base + "/control.sock";
    state_path_ = base + "/state.db";
    ready_path_ = config_.ready_file_path.empty() ? (base + "/daemon.ready")
                                                  : config_.ready_file_path;
    self_mnt_ns_ = read_proc_mnt_ns(0);

    if (!ensure_secure_runtime_dir(base, err_out)) {
        if (errno_out) *errno_out = EACCES;
        return false;
    }

    int lock_err = 0;
    if (!acquire_daemon_lock(lock_path_, &lock_fd_, &lock_err, err_out)) {
        if (errno_out) *errno_out = lock_err;
        return false;
    }

    if (!ready_path_.empty()) {
        ::unlink(ready_path_.c_str());
    }

    // 在持有排他锁的前提下清理上一实例崩溃遗留的 socket 文件（仅允许 S_ISSOCK）
    struct stat sock_st{};
    if (::lstat(sock_path_.c_str(), &sock_st) == 0) {
        if (!S_ISSOCK(sock_st.st_mode)) {
            if (err_out) *err_out = "existing control.sock is not a socket";
            if (errno_out) *errno_out = EEXIST;
            close_fds_and_unlink_runtime(false);
            return false;
        }
        if (::unlink(sock_path_.c_str()) != 0) {
            if (errno_out) *errno_out = errno;
            if (err_out) {
                *err_out = std::string("unlink stale control.sock failed: ") +
                           std::strerror(errno);
            }
            close_fds_and_unlink_runtime(false);
            return false;
        }
    }

    recover_state_on_startup();

    struct sockaddr_un addr{};
    if (sock_path_.size() >= sizeof(addr.sun_path)) {
        if (err_out) *err_out = "control.sock path exceeds sun_path limit";
        if (errno_out) *errno_out = ENAMETOOLONG;
        close_fds_and_unlink_runtime(false);
        return false;
    }

    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        if (errno_out) *errno_out = errno;
        if (err_out) {
            *err_out = std::string("socket(AF_UNIX) failed: ") +
                       std::strerror(errno);
        }
        close_fds_and_unlink_runtime(false);
        return false;
    }

    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path_.data(), sock_path_.size());

    const mode_t target_mode =
        config_.test_allow_relaxed_socket_mode ? 0666 : 0600;
    const mode_t old_umask =
        ::umask(config_.test_allow_relaxed_socket_mode ? 0000 : 0177);
    const int bind_rc = ::bind(
        listen_fd_, reinterpret_cast<const struct sockaddr *>(&addr),
        sizeof(addr));
    const int bind_err = errno;
    ::umask(old_umask);

    if (bind_rc != 0) {
        if (errno_out) *errno_out = bind_err;
        if (err_out) {
            *err_out = std::string("bind control.sock failed: ") +
                       std::strerror(bind_err);
        }
        close_fds_and_unlink_runtime(false);
        return false;
    }

    if (::chmod(sock_path_.c_str(), target_mode) != 0) {
        if (errno_out) *errno_out = errno;
        if (err_out) {
            *err_out = std::string("chmod control.sock failed: ") +
                       std::strerror(errno);
        }
        close_fds_and_unlink_runtime(false);
        return false;
    }

    if (::listen(listen_fd_, 32) != 0) {
        if (errno_out) *errno_out = errno;
        if (err_out) {
            *err_out = std::string("listen control.sock failed: ") +
                       std::strerror(errno);
        }
        close_fds_and_unlink_runtime(false);
        return false;
    }

    if (::pipe2(wake_pipe_, O_NONBLOCK | O_CLOEXEC) != 0) {
        if (errno_out) *errno_out = errno;
        if (err_out) {
            *err_out = std::string("pipe2 failed: ") + std::strerror(errno);
        }
        close_fds_and_unlink_runtime(false);
        return false;
    }

    if (!write_ready_atomic(ready_path_)) {
        if (errno_out) *errno_out = errno;
        if (err_out) *err_out = "failed to write daemon ready file";
        close_fds_and_unlink_runtime();
        return false;
    }

    return true;
}

void PlyfsDaemonServer::recover_state_on_startup() {
    mounts_.clear();
    recovered_adopted_count_ = 0;
    recovered_cleaned_count_ = 0;
    next_mount_seq_ = 0;

    std::vector<ManagedMountRecord> loaded;
    std::string err;
    if (!load_mount_state(state_path_, &loaded, &err)) {
        return;
    }

    for (auto &rec : loaded) {
        const uint64_t seq = parse_mount_seq_suffix(rec.mount_id);
        if (seq > next_mount_seq_) {
            next_mount_seq_ = seq;
        }

        const bool alive =
            is_worker_process_alive(rec.worker_pid, rec.worker_starttime);
        const bool healthy = is_fuse_mount_healthy(rec.mount_path);
        if (alive && healthy) {
            rec.adopted = true;
            mounts_.push_back(std::move(rec));
            ++recovered_adopted_count_;
        } else {
            if (is_path_mounted_in_proc_mounts(rec.mount_path)) {
                unmount_fuse_path(rec.mount_path);
            }
            if (alive) {
                ::kill(rec.worker_pid, SIGTERM);
                wait_worker_exit(rec.worker_pid, rec.worker_starttime, 1000);
            }
            ++recovered_cleaned_count_;
        }
    }

    save_mount_state_atomic(state_path_, mounts_);
}

void PlyfsDaemonServer::reap_and_cleanup_dead_workers() {
    for (;;) {
        int st = 0;
        const pid_t reaped = ::waitpid(-1, &st, WNOHANG);
        if (reaped <= 0) break;
    }

    bool changed = false;
    std::vector<ManagedMountRecord> alive_list;
    alive_list.reserve(mounts_.size());

    for (const auto &rec : mounts_) {
        const bool alive =
            is_worker_process_alive(rec.worker_pid, rec.worker_starttime);
        const bool healthy = is_fuse_mount_healthy(rec.mount_path);
        if (alive && healthy) {
            alive_list.push_back(rec);
            continue;
        }
        if (is_path_mounted_in_proc_mounts(rec.mount_path)) {
            unmount_fuse_path(rec.mount_path);
        }
        if (alive) {
            ::kill(rec.worker_pid, SIGTERM);
            wait_worker_exit(rec.worker_pid, rec.worker_starttime, 1000);
        }
        changed = true;
    }

    if (changed) {
        mounts_ = std::move(alive_list);
        save_mount_state_atomic(state_path_, mounts_);
    }
}

void PlyfsDaemonServer::request_stop() {
    stop_requested_.store(true);
    if (wake_pipe_[1] >= 0) {
        const char b = 'q';
        const ssize_t ignored = ::write(wake_pipe_[1], &b, 1);
        (void)ignored;
    }
}

void PlyfsDaemonServer::request_detach_stop() {
    detach_on_stop_.store(true);
    request_stop();
}

int PlyfsDaemonServer::run() {
    if (listen_fd_ < 0) return 1;

    while (!stop_requested_.load()) {
        struct pollfd fds[2]{};
        fds[0].fd = listen_fd_;
        fds[0].events = POLLIN;
        fds[1].fd = wake_pipe_[0];
        fds[1].events = POLLIN;

        const int pr = ::poll(fds, 2, 200);
        if (pr < 0) {
            if (errno == EINTR) {
                reap_and_cleanup_dead_workers();
                continue;
            }
            break;
        }

        if (fds[1].revents & POLLIN) {
            char drain[64];
            while (::read(wake_pipe_[0], drain, sizeof(drain)) > 0) {
            }
        }

        reap_and_cleanup_dead_workers();

        if (stop_requested_.load()) {
            break;
        }

        if (fds[0].revents & POLLIN) {
            for (;;) {
                const int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                handle_client(cfd);
                ::close(cfd);
                break;
            }
        }
    }

    if (detach_on_stop_.load()) {
        // Control-plane upgrade/restart: keep live FUSE workers running and persist state.db
        // so the restarted plyfs-daemon seamlessly adopts them without dropping mounts.
        save_mount_state_atomic(state_path_, mounts_);
        close_fds_and_unlink_runtime(/*unlink_state=*/false);
    } else {
        unmount_all_managed();
        close_fds_and_unlink_runtime(/*unlink_state=*/true);
    }
    return 0;
}

void PlyfsDaemonServer::handle_client(int client_fd) {
    set_socket_timeouts(client_fd, 5000);

    PeerIdentity peer;
    std::string cred_err;
    if (!query_peer_credentials(client_fd, &peer, &cred_err)) {
        send_response(client_fd,
                      make_error_response("EACCES", EACCES, cred_err));
        return;
    }

    if (!peer.same_uid) {
        send_response(client_fd,
                      make_error_response("EACCES", EACCES, "peer_uid_mismatch"));
        return;
    }

    ControlRequest req;
    int req_err = 0;
    if (!recv_request(client_fd, &req, &req_err)) {
        send_response(client_fd,
                      make_error_response("EINVAL", req_err ? req_err : EPROTO,
                                          "invalid_control_request"));
        return;
    }

    bool should_shutdown = false;
    const ControlResponse resp =
        dispatch_request(req, peer, &should_shutdown);
    send_response(client_fd, resp);
    if (should_shutdown) {
        request_stop();
    }
}

ControlResponse PlyfsDaemonServer::dispatch_request(const ControlRequest &req,
                                                    const PeerIdentity &peer,
                                                    bool *should_shutdown) {
    if (req.cmd == "PING") {
        return handle_ping(peer);
    }
    if (req.cmd == "MOUNT") {
        return handle_mount(req, peer);
    }
    if (req.cmd == "LIST") {
        return handle_list();
    }
    if (req.cmd == "UNMOUNT") {
        return handle_unmount(req);
    }
    if (req.cmd == "SHUTDOWN") {
        *should_shutdown = true;
        return handle_shutdown();
    }
    return make_error_response("EINVAL", EINVAL, "unknown_command: " + req.cmd);
}

ControlResponse PlyfsDaemonServer::handle_ping(const PeerIdentity &peer) {
    reap_and_cleanup_dead_workers();

    ControlResponse resp;
    resp.ok = true;
    resp.error_code = "OK";
    resp.error_errno = 0;
    resp.message = "pong";
    resp.fields["daemon_pid"] = std::to_string(::getpid());
    resp.fields["daemon_uid"] = std::to_string(::geteuid());
    resp.fields["daemon_gid"] = std::to_string(::getegid());
    resp.fields["daemon_mnt_ns"] = self_mnt_ns_;
    resp.fields["client_pid"] = std::to_string(peer.pid);
    resp.fields["client_uid"] = std::to_string(peer.uid);
    resp.fields["client_gid"] = std::to_string(peer.gid);
    resp.fields["client_mnt_ns"] = peer.mnt_ns;
    resp.fields["same_mnt_ns"] = peer.same_mnt_ns ? "1" : "0";
    resp.fields["mount_count"] = std::to_string(mounts_.size());
    resp.fields["recovered_adopted_count"] =
        std::to_string(recovered_adopted_count_);
    resp.fields["recovered_cleaned_count"] =
        std::to_string(recovered_cleaned_count_);
    resp.fields["session_scope"] = "same-uid-single-ns";
    return resp;
}

ControlResponse PlyfsDaemonServer::handle_mount(const ControlRequest &req,
                                                const PeerIdentity &peer) {
    auto it_l = req.fields.find("lower");
    auto it_m = req.fields.find("mount");
    if (it_l == req.fields.end() || it_m == req.fields.end() ||
        it_l->second.empty() || it_m->second.empty()) {
        return make_error_response("EINVAL", EINVAL, "lower and mount required");
    }

    const std::string lower_path = normalize_abs_path(it_l->second);
    const std::string mount_path = normalize_abs_path(it_m->second);
    if (lower_path[0] != '/' || mount_path[0] != '/') {
        return make_error_response("EINVAL", EINVAL,
                                   "lower and mount must be absolute paths");
    }

    std::string symlink_policy = "reject-escape";
    if (auto it_sp = req.fields.find("symlink_policy");
        it_sp != req.fields.end() && !it_sp->second.empty()) {
        symlink_policy = it_sp->second;
    }
    if (symlink_policy != "reject-escape" && symlink_policy != "raw") {
        return make_error_response("EINVAL", EINVAL, "invalid symlink_policy");
    }

    bool allow_cross_ns = false;
    if (auto it_ns = req.fields.find("allow_cross_ns");
        it_ns != req.fields.end() && it_ns->second == "1") {
        allow_cross_ns = true;
    }
    if (!peer.same_mnt_ns && !allow_cross_ns) {
        return make_error_response("EXDEV", EXDEV,
                                   "cross_mount_namespace_denied");
    }

    int dir_err = 0;
    if (!is_real_directory(lower_path, &dir_err)) {
        return make_error_response(
            dir_err == ENOENT ? "ENOENT" : "ENOTDIR",
            dir_err ? dir_err : ENOTDIR,
            "lower must be an existing directory");
    }
    if (!is_real_directory(mount_path, &dir_err)) {
        return make_error_response(
            dir_err == ENOENT ? "ENOENT" : "ENOTDIR",
            dir_err ? dir_err : ENOTDIR,
            "mount must be an existing real directory");
    }

    if (config_.worker_binary_path.empty() ||
        ::access(config_.worker_binary_path.c_str(), X_OK) != 0) {
        return make_error_response("ENOENT", ENOENT,
                                   "worker binary not executable");
    }

    reap_and_cleanup_dead_workers();

    for (const auto &rec : mounts_) {
        if (rec.mount_path == mount_path) {
            return make_error_response("EBUSY", EBUSY,
                                       "mount point already managed");
        }
    }
    if (is_path_mounted_in_proc_mounts(mount_path)) {
        return make_error_response("EBUSY", EBUSY,
                                   "mount point already active in /proc/mounts");
    }

    const std::string mount_id = "mnt-" + std::to_string(++next_mount_seq_);
    const std::string worker_ready =
        config_.runtime_dir + "/" + mount_id + ".ready";
    ::unlink(worker_ready.c_str());

    const pid_t child = ::fork();
    if (child < 0) {
        const int saved = errno;
        return make_error_response("EIO", saved, "fork worker failed");
    }

    if (child == 0) {
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            if (devnull > 2) ::close(devnull);
        }
        const char *const argv[] = {
            config_.worker_binary_path.c_str(),
            "--lower",
            lower_path.c_str(),
            "--mount",
            mount_path.c_str(),
            "--ready-file",
            worker_ready.c_str(),
            "--symlink-policy",
            symlink_policy.c_str(),
            nullptr,
        };
        ::execv(config_.worker_binary_path.c_str(),
                const_cast<char *const *>(argv));
        ::_exit(127);
    }

    bool ready = false;
    for (int i = 0; i < 100; ++i) {
        int wst = 0;
        const pid_t wr = ::waitpid(child, &wst, WNOHANG);
        if (wr == child) {
            break;
        }
        struct stat r_st{};
        if (::lstat(worker_ready.c_str(), &r_st) == 0 &&
            is_fuse_mount_healthy(mount_path)) {
            ready = true;
            break;
        }
        ::usleep(50 * 1000);
    }
    ::unlink(worker_ready.c_str());

    if (!ready) {
        ::kill(child, SIGKILL);
        int wst = 0;
        ::waitpid(child, &wst, 0);
        if (is_path_mounted_in_proc_mounts(mount_path)) {
            unmount_fuse_path(mount_path);
        }
        return make_error_response("EIO", EIO, "worker mount failed or timed out");
    }

    uint64_t start_ticks = 0;
    read_proc_starttime(child, &start_ticks);

    ManagedMountRecord rec;
    rec.mount_id = mount_id;
    rec.lower_path = lower_path;
    rec.mount_path = mount_path;
    rec.worker_pid = child;
    rec.worker_starttime = start_ticks;
    rec.symlink_policy = symlink_policy;
    rec.mount_ns = read_proc_mnt_ns(child);
    rec.owner_uid = ::geteuid();
    rec.adopted = false;

    mounts_.push_back(rec);
    save_mount_state_atomic(state_path_, mounts_);

    ControlResponse resp;
    resp.ok = true;
    resp.error_code = "OK";
    resp.error_errno = 0;
    resp.message = "mounted";
    resp.fields["mount_id"] = rec.mount_id;
    resp.fields["worker_pid"] = std::to_string(rec.worker_pid);
    resp.fields["symlink_policy"] = rec.symlink_policy;
    resp.fields["mnt_ns"] = rec.mount_ns;
    return resp;
}

ControlResponse PlyfsDaemonServer::handle_list() {
    reap_and_cleanup_dead_workers();

    ControlResponse resp;
    resp.ok = true;
    resp.error_code = "OK";
    resp.error_errno = 0;
    resp.message = "ok";
    resp.mounts.reserve(mounts_.size());
    for (const auto &r : mounts_) {
        MountInfoView m;
        m.mount_id = r.mount_id;
        m.lower_path = r.lower_path;
        m.mount_path = r.mount_path;
        m.worker_pid = r.worker_pid;
        m.symlink_policy = r.symlink_policy;
        m.mount_ns = r.mount_ns;
        m.owner_uid = r.owner_uid;
        m.adopted = r.adopted;
        resp.mounts.push_back(std::move(m));
    }
    return resp;
}

bool PlyfsDaemonServer::wait_worker_exit(pid_t pid,
                                         uint64_t expected_starttime,
                                         int timeout_ms) {
    const int step_ms = 50;
    int waited = 0;
    while (waited <= timeout_ms) {
        int wst = 0;
        ::waitpid(pid, &wst, WNOHANG);
        if (!is_worker_process_alive(pid, expected_starttime)) {
            return true;
        }
        ::usleep(step_ms * 1000);
        waited += step_ms;
    }
    return !is_worker_process_alive(pid, expected_starttime);
}

ControlResponse PlyfsDaemonServer::handle_unmount(const ControlRequest &req) {
    reap_and_cleanup_dead_workers();

    std::string by_id;
    std::string by_mount;
    if (auto it = req.fields.find("mount_id"); it != req.fields.end()) {
        by_id = it->second;
    }
    if (auto it = req.fields.find("mount"); it != req.fields.end()) {
        by_mount = normalize_abs_path(it->second);
    }
    if (by_id.empty() && by_mount.empty()) {
        return make_error_response("EINVAL", EINVAL,
                                   "mount_id or mount required");
    }

    std::size_t match_idx = mounts_.size();
    for (std::size_t i = 0; i < mounts_.size(); ++i) {
        if ((!by_id.empty() && mounts_[i].mount_id == by_id) ||
            (!by_mount.empty() && mounts_[i].mount_path == by_mount)) {
            match_idx = i;
            break;
        }
    }
    if (match_idx == mounts_.size()) {
        return make_error_response("ENOENT", ENOENT, "mount not found");
    }

    const ManagedMountRecord rec = mounts_[match_idx];
    std::string um_err;
    if (!unmount_fuse_path(rec.mount_path, &um_err)) {
        return make_error_response("EIO", EIO, um_err);
    }

    if (!wait_worker_exit(rec.worker_pid, rec.worker_starttime, 3000)) {
        ::kill(rec.worker_pid, SIGTERM);
        if (!wait_worker_exit(rec.worker_pid, rec.worker_starttime, 1000)) {
            ::kill(rec.worker_pid, SIGKILL);
            wait_worker_exit(rec.worker_pid, rec.worker_starttime, 500);
        }
    }

    mounts_.erase(mounts_.begin() + static_cast<std::ptrdiff_t>(match_idx));
    save_mount_state_atomic(state_path_, mounts_);

    ControlResponse resp;
    resp.ok = true;
    resp.error_code = "OK";
    resp.error_errno = 0;
    resp.message = "unmounted";
    resp.fields["mount_id"] = rec.mount_id;
    return resp;
}

ControlResponse PlyfsDaemonServer::handle_shutdown() {
    unmount_all_managed();

    ControlResponse resp;
    resp.ok = true;
    resp.error_code = "OK";
    resp.error_errno = 0;
    resp.message = "shutting_down";
    return resp;
}

void PlyfsDaemonServer::unmount_all_managed() {
    for (const auto &rec : mounts_) {
        if (is_path_mounted_in_proc_mounts(rec.mount_path)) {
            unmount_fuse_path(rec.mount_path);
        }
        if (!wait_worker_exit(rec.worker_pid, rec.worker_starttime, 2000)) {
            ::kill(rec.worker_pid, SIGTERM);
            if (!wait_worker_exit(rec.worker_pid, rec.worker_starttime, 1000)) {
                ::kill(rec.worker_pid, SIGKILL);
                wait_worker_exit(rec.worker_pid, rec.worker_starttime, 500);
            }
        }
    }
    mounts_.clear();
}

void PlyfsDaemonServer::stop_and_cleanup() {
    if (listen_fd_ >= 0) {
        unmount_all_managed();
    }
    close_fds_and_unlink_runtime();
}

void PlyfsDaemonServer::close_fds_and_unlink_runtime(bool unlink_state) noexcept {
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        if (!sock_path_.empty()) {
            ::unlink(sock_path_.c_str());
        }
    }
    if (lock_fd_ >= 0 && !ready_path_.empty()) {
        ::unlink(ready_path_.c_str());
    }
    if (unlink_state && !state_path_.empty() && lock_fd_ >= 0) {
        ::unlink(state_path_.c_str());
    }
    if (wake_pipe_[0] >= 0) {
        ::close(wake_pipe_[0]);
        wake_pipe_[0] = -1;
    }
    if (wake_pipe_[1] >= 0) {
        ::close(wake_pipe_[1]);
        wake_pipe_[1] = -1;
    }
    if (lock_fd_ >= 0) {
        if (!lock_path_.empty()) {
            ::unlink(lock_path_.c_str());
        }
        ::close(lock_fd_);
        lock_fd_ = -1;
    }
}

} // namespace plyfs_fuse::control
