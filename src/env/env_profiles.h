#pragma once

#include "env_common.h"

namespace plyfs_env {

fs::path bind_cowgit_toml(
    const fs::path &repo_root,
    const std::string &env_name,
    const std::string &mount_rel,
    const fs::path &image_path);

Json detect_ecosystem_profile(const fs::path &repo_root);
fs::path apply_profile_to_cowgit_toml(const fs::path &repo_root, const Json &prof);

Json compute_status(
    const fs::path &target_path,
    const fs::path &store_root,
    bool with_du,
    const std::string &sock_path,
    int limit);

}  // namespace plyfs_env
