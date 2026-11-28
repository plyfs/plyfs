/**
 * @file daemon_client.cpp
 *
 * FA12 LNX-3：Unix Domain Socket 控制面客户端实现。
 */

#include "daemon_client.h"

#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace plyfs_fuse::control {

DaemonClient::DaemonClient(std::string runtime_dir) {
    while (runtime_dir.size() > 1 && runtime_dir.back() == '/') {
        runtime_dir.pop_back();
    }
    sock_path_ = runtime_dir + "/control.sock";
}

bool DaemonClient::call(const ControlRequest &req,
                        ControlResponse *resp_out,
                        int *errno_out,
                        std::string *err_out) const {
    if (!resp_out) {
        if (errno_out) *errno_out = EINVAL;
        if (err_out) *err_out = "resp_out is null";
        return false;
    }

    struct sockaddr_un addr{};
    if (sock_path_.empty() || sock_path_.size() >= sizeof(addr.sun_path)) {
        if (errno_out) *errno_out = ENAMETOOLONG;
        if (err_out) *err_out = "invalid control.sock path length";
        return false;
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        const int saved = errno;
        if (errno_out) *errno_out = saved;
        if (err_out) *err_out = std::strerror(saved);
        return false;
    }

    set_socket_timeouts(fd, 10000);

    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path_.data(), sock_path_.size());

    if (::connect(fd, reinterpret_cast<const struct sockaddr *>(&addr),
                  sizeof(addr)) != 0) {
        const int saved = errno;
        ::close(fd);
        if (errno_out) *errno_out = saved;
        if (err_out) {
            *err_out = std::string("connect failed: ") + std::strerror(saved);
        }
        return false;
    }

    int io_err = 0;
    const bool ok = send_request(fd, req, &io_err) &&
                    recv_response(fd, resp_out, &io_err);
    ::close(fd);
    if (!ok) {
        if (errno_out) *errno_out = io_err;
        if (err_out) {
            *err_out = std::string("control I/O failed: ") +
                       std::strerror(io_err ? io_err : EIO);
        }
        return false;
    }
    if (!resp_out->ok && errno_out) {
        *errno_out = resp_out->error_errno;
    }
    return true;
}

bool DaemonClient::ping(ControlResponse *resp_out,
                        int *errno_out,
                        std::string *err_out) const {
    ControlRequest req;
    req.cmd = "PING";
    return call(req, resp_out, errno_out, err_out);
}

bool DaemonClient::mount(const std::string &lower_dir,
                         const std::string &mount_dir,
                         const std::string &symlink_policy,
                         bool allow_cross_ns,
                         ControlResponse *resp_out,
                         int *errno_out,
                         std::string *err_out) const {
    ControlRequest req;
    req.cmd = "MOUNT";
    req.fields["lower"] = lower_dir;
    req.fields["mount"] = mount_dir;
    if (!symlink_policy.empty()) {
        req.fields["symlink_policy"] = symlink_policy;
    }
    if (allow_cross_ns) {
        req.fields["allow_cross_ns"] = "1";
    }
    return call(req, resp_out, errno_out, err_out);
}

bool DaemonClient::list(ControlResponse *resp_out,
                        int *errno_out,
                        std::string *err_out) const {
    ControlRequest req;
    req.cmd = "LIST";
    return call(req, resp_out, errno_out, err_out);
}

bool DaemonClient::unmount_by_id(const std::string &mount_id,
                                 ControlResponse *resp_out,
                                 int *errno_out,
                                 std::string *err_out) const {
    ControlRequest req;
    req.cmd = "UNMOUNT";
    req.fields["mount_id"] = mount_id;
    return call(req, resp_out, errno_out, err_out);
}

bool DaemonClient::unmount_by_path(const std::string &mount_dir,
                                   ControlResponse *resp_out,
                                   int *errno_out,
                                   std::string *err_out) const {
    ControlRequest req;
    req.cmd = "UNMOUNT";
    req.fields["mount"] = mount_dir;
    return call(req, resp_out, errno_out, err_out);
}

bool DaemonClient::shutdown(ControlResponse *resp_out,
                            int *errno_out,
                            std::string *err_out) const {
    ControlRequest req;
    req.cmd = "SHUTDOWN";
    return call(req, resp_out, errno_out, err_out);
}

} // namespace plyfs_fuse::control
