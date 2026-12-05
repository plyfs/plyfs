/**
 * @file cowgit_config.h
 *
 * Parses repository-level `.cowgit.toml` and `.cursor/worktrees.json`
 * to determine `.gitignore`'d environment paths (`node_modules`, `target`, `.env`, etc.)
 * to inherit via Copy-on-Write in `cowgit worktree`.
 */

#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace cowgit {

namespace fs = std::filesystem;

struct RepoCowgitConfig {
    std::vector<std::string> share_ignored;
    std::string source_file;
};

/// Load `.cowgit.toml` (preferred) or `.cursor/worktrees.json` (fallback) from `repo_root`.
RepoCowgitConfig load_repo_config(const fs::path &repo_root);

/// Merge & deduplicate relative path prefixes (filtering out `.git` and path escapes).
std::vector<std::string> normalize_share_ignored(const std::vector<std::string> &raw_paths,
                                                 const fs::path &base_repo);

} // namespace cowgit
