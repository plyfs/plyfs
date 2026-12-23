#pragma once

#include "env_common.h"

namespace plyfs_env {

struct CaptureOptions {
    fs::path source;
    std::string format = "dwarfs";
    std::string lockfile;
    std::string name;
    std::string mount;
    std::string bind_repo;
    bool force = false;
    bool no_inspect = false;
};

int cmd_capture(const CaptureOptions &opts, const fs::path &store_root);

struct SealOptions {
    fs::path source;
    std::string bind_repo;
    std::string mount;
    std::string name;
};

Json seal_snapshot(const SealOptions &opts, const fs::path &store_root);
Json list_snapshots(const fs::path &store_root);
Json prune_snapshots(
    const fs::path &store_root,
    const std::vector<std::string> &drop_keys,
    bool dry_run,
    double orphan_age_sec = 300.0);

Json list_envs(const fs::path &store_root);
Json stats_envs(const fs::path &store_root);
int cmd_gc(const fs::path &store_root, bool all, bool dry_run);

}  // namespace plyfs_env
