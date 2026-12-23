#pragma once

#include "env_common.h"

namespace plyfs_env {

constexpr uint32_t kFsctlDuplicateExtentsToFile = 0x00098344u;
constexpr uint32_t kFsctlSetSparse = 0x000900C4u;
constexpr uint64_t kDedupMaxChunkBytes = 16ULL * 1024ULL * 1024ULL;

struct DuplicateExtentsData {
    void *file_handle = nullptr;
    int64_t source_file_offset = 0;
    int64_t target_file_offset = 0;
    int64_t byte_count = 0;
};

std::vector<std::pair<uint64_t, uint64_t>> compute_refs_aligned_chunks(
    uint64_t file_size,
    uint64_t cluster_size,
    uint64_t max_chunk = kDedupMaxChunkBytes);

struct DedupOptions {
    fs::path target;
    double cooldown_sec = 60.0;
    uint64_t min_size = 4096;
    bool dry_run = false;
};

Json dedup_directory(const DedupOptions &opts);

}  // namespace plyfs_env
