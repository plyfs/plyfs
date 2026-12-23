#pragma once

#include "env_common.h"
#include <set>

namespace plyfs_env {

const std::set<std::string> &default_park_candidate_names();

Json park_directory(
    const fs::path &source,
    const std::optional<fs::path> &out_override,
    const fs::path &store_root,
    bool keep_source,
    bool force_tar);

Json wake_archive(
    const fs::path &archive,
    const fs::path &dest,
    const std::string &single_file);

struct ParkScanOptions {
    fs::path root;
    double idle_days = 14.0;
    int max_depth = 4;
    std::set<std::string> names;
    bool all_dirs = false;
    bool dry_run = false;
    bool apply = false;
    bool force_tar = false;
    bool keep_source = false;
};

Json park_scan(const ParkScanOptions &opts, const fs::path &store_root);

}  // namespace plyfs_env
