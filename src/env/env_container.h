#pragma once

#include "env_common.h"

namespace plyfs_env {

std::optional<fs::path> find_preflate_bin();

Json container_unpack(
    const fs::path &archive_path,
    const fs::path &out_dir,
    const std::string &codec = "store");

Json container_repack(
    const fs::path &unpacked_dir,
    const fs::path &out_archive);

Json container_verify_preflate(
    const fs::path &target,
    int level = 9);

}  // namespace plyfs_env
