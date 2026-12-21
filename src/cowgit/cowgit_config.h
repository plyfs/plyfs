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
    std::vector<std::string> env_submounts; // Normalized "<rel_prefix>=<abs_source_path>" from [env.*]
    std::vector<std::string> scratch_paths; // Relative paths routed to Scratch/Ephemeral Submounts
    bool no_profile = false;                // Explicit opt-out of declarative ecosystem profiles
    std::string mount_base; // Optional non-dot mount root (relative to repo_root or absolute)
    std::string upper_mode; // Optional "auto" | "slab" | "ntfs"
    std::string frontend;   // Optional default frontend ("auto" | "fuse3" | "winfsp" | "dokan" | "apfs")
    bool enabled_set = false; // True when `.git/cowgit.toml` or `.cowgit.toml` sets `enabled = true|false`
    bool enabled = false;     // Explicit opt-in / opt-out value when `enabled_set` is true
    std::string source_file;
    std::string local_source_file;
    std::string global_source_file;
};

struct GlobalUserConfig {
    std::string mount_base;
    std::string upper_mode;
    std::string frontend;
    std::vector<std::string> shim_dirs;
    std::string source_file;
};

/// Path to machine-local global user config (`$PLYFS_CONFIG`, `$XDG_CONFIG_HOME/plyfs/config.toml`,
/// `~/.config/plyfs/config.toml`, or `%APPDATA%/PlyFS/config.toml`).
fs::path global_user_config_path();

/// Load machine-local global user preferences from `global_user_config_path()`.
GlobalUserConfig load_global_user_config();

/// Resolve path to the untracked per-repo machine-local config (`.git/cowgit.toml`, or `<common_git_dir>/cowgit.toml`).
fs::path resolve_local_repo_config_path(const fs::path &repo_root);

/// Check whether `dir` is covered by any entry in global `shim_dirs`.
bool is_dir_in_global_shim_dirs(const fs::path &dir);

/// Resolve effective upper backend ("slab" | "ntfs" | "") from CLI/MCP > env > .cowgit.toml > smart default.
std::string resolve_upper_backend(const std::string &explicit_opt,
                                  const std::string &repo_cfg_mode,
                                  const std::string &resolved_frontend);

/// Normalize & validate "<rel_prefix>=<source_path>" specs (expanding `~` and resolving relative paths).
std::vector<std::string> normalize_env_submounts(const std::vector<std::string> &raw_specs,
                                                 const fs::path &base_repo);

/// Load `.cowgit.toml` (preferred) or `.cursor/worktrees.json` (fallback) from `repo_root`.
RepoCowgitConfig load_repo_config(const fs::path &repo_root);

/// Merge & deduplicate relative path prefixes (filtering out `.git` and path escapes).
std::vector<std::string> normalize_share_ignored(const std::vector<std::string> &raw_paths,
                                                 const fs::path &base_repo);

/// Resolve mountpoint for a sandbox or worktree honoring explicit path > `.cowgit.toml` `mount_base` > store default.
/// Rejects `mount_base` paths inside `base_repo` to prevent recursive overlay self-mounting.
bool resolve_entry_mount_point(const fs::path &base_repo,
                               const fs::path &default_store_mount,
                               const RepoCowgitConfig &rcfg,
                               const std::string &entry_id,
                               const std::string &explicit_path,
                               fs::path *mount_point_out,
                               std::string *err_out = nullptr);

} // namespace cowgit
