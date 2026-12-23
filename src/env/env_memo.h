#pragma once

#include "env_common.h"

#include <cstdint>
#include <string>
#include <vector>

namespace plyfs_env {

struct MemoOptions {
    fs::path workdir;
    std::vector<std::string> argv;
    std::vector<std::string> allow_env;
    uint64_t max_cached_blob_bytes = 64ULL * 1024ULL * 1024ULL;
    bool strict_verify = true;
};

/// Compute deterministic SHA-256 hash of a directory tree (sorted relative paths + file SHA-256).
std::string compute_tree_sha256(const fs::path &dir);

/// Opt-in command memoization backed by plyfs-cas.
/// Caches `(tree_sha256, argv, filtered_env)` -> FS diff + stdout/stderr + exit code.
Json run_memoized_command(const MemoOptions &opts, const fs::path &store_root);

}  // namespace plyfs_env
