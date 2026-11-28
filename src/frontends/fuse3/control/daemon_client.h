/**
 * @file daemon_client.h
 *
 * FA12 LNX-3：Unix Domain Socket 控制面客户端。
 */

#pragma once

#include "control_protocol.h"

#include <string>

namespace plyfs_fuse::control {

class DaemonClient {
public:
    explicit DaemonClient(std::string runtime_dir);

    const std::string &socket_path() const noexcept { return sock_path_; }

    bool call(const ControlRequest &req,
              ControlResponse *resp_out,
              int *errno_out = nullptr,
              std::string *err_out = nullptr) const;

    bool ping(ControlResponse *resp_out,
              int *errno_out = nullptr,
              std::string *err_out = nullptr) const;

    bool mount(const std::string &lower_dir,
               const std::string &mount_dir,
               const std::string &symlink_policy,
               bool allow_cross_ns,
               ControlResponse *resp_out,
               int *errno_out = nullptr,
               std::string *err_out = nullptr) const;

    bool list(ControlResponse *resp_out,
              int *errno_out = nullptr,
              std::string *err_out = nullptr) const;

    bool unmount_by_id(const std::string &mount_id,
                       ControlResponse *resp_out,
                       int *errno_out = nullptr,
                       std::string *err_out = nullptr) const;

    bool unmount_by_path(const std::string &mount_dir,
                         ControlResponse *resp_out,
                         int *errno_out = nullptr,
                         std::string *err_out = nullptr) const;

    bool shutdown(ControlResponse *resp_out,
                  int *errno_out = nullptr,
                  std::string *err_out = nullptr) const;

private:
    std::string sock_path_;
};

} // namespace plyfs_fuse::control
