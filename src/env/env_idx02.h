#pragma once

#include "env_common.h"

namespace plyfs_env {

constexpr uint32_t kPlyIdx02Version = 2;
constexpr uint32_t kPlyIdx02FlagHasSymlinks = 1u << 0;
constexpr size_t kPlyIdx02HeaderSize = 48;
constexpr size_t kPlyIdx02EntrySize = 32;

Json build_plyidx02(const fs::path &source, const fs::path &out_dir, bool hash_files = true);
Json lookup_plyidx02(const fs::path &index_or_dir, const std::string &rel_path);

}  // namespace plyfs_env
