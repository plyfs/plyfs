#pragma once

#include "env_common.h"

namespace plyfs_env {

std::map<std::string, std::string> control_sock_rpc(
    const std::string &sock_path,
    const std::string &cmd,
    const std::map<std::string, std::string> &fields = {},
    double timeout_sec = 10.0);

Json handle_snapshot_cmd(
    const std::string &sock_path,
    const std::string &action,
    const std::string &name);

}  // namespace plyfs_env
