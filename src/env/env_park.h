#pragma once

#include "env_common.h"
#include <set>
#include <vector>

namespace plyfs_env {

const std::set<std::string> &default_park_candidate_names();

struct ActiveGuardResult {
    bool active = false;
    std::string reason;
    std::vector<int> pids;
    double idle_sec = 0.0;
};

ActiveGuardResult check_active_directory(const fs::path &dir, double min_idle_sec = 0.0);

struct PruneIncOptions {
    fs::path target;
    int keep = 1;
    bool dry_run = false;
    bool apply = false;
    bool check_active = true;
    double min_idle_sec = 0.0;
    bool force = false;
};

Json prune_incremental_cache(const PruneIncOptions &opts);

struct ParkOptions {
    std::optional<fs::path> out_override;
    bool keep_source = false;
    bool force_tar = false;
    int zstd_level = 3;
    bool check_active = true;
    double min_idle_sec = 0.0;
    bool force = false;
    bool prune_inc = false;
    int keep_inc = 1;
};

Json park_directory(
    const fs::path &source,
    const ParkOptions &opts,
    const fs::path &store_root);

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
    int zstd_level = 3;
    double min_idle_sec = 0.0;
    bool force = false;
    bool prune_inc = false;
    int keep_inc = 1;
};

Json park_scan(const ParkScanOptions &opts, const fs::path &store_root);

}  // namespace plyfs_env
