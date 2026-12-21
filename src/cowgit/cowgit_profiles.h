/**
 * @file cowgit_profiles.h
 *
 * Declarative Ecosystem Profiles & Lockfile-Hash Env Index (Phase 2 & Phase 3 of
 * RFC: Orthogonal Architecture for `plyfs env`, Sandbox, and `cowgit`).
 *
 * Data-driven, language-agnostic outside the VFS kernel: translates ecosystem
 * conventions (Rust, Node/TS, Python, CMake, Go) into Layer 1 primitives
 * (Scratch/Ephemeral Submounts, lockfile -> immutable env submounts, runtime env vars).
 * Always transparent (`cowgit env inspect` / `cowgit env resolve`) and opt-outable (`--no-profile`).
 */

#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace cowgit {

namespace fs = std::filesystem;

struct EnvBindingHint {
    std::string profile_name;
    std::string lockfile;     // e.g. "package-lock.json", "uv.lock"
    std::string mount_target; // e.g. "node_modules", ".venv"
    bool lockfile_present = false;
};

struct ProfileDetectionResult {
    bool disabled = false;
    std::vector<std::string> matched_profiles;              // e.g. ["rust", "node"]
    std::vector<std::string> scratch_paths;                 // e.g. ["target", ".next"]
    std::vector<EnvBindingHint> env_bindings;               // Lockfile -> env mount hints
    std::vector<std::pair<std::string, std::string>> env_vars; // Injected runtime env vars
};

struct LockfileEnvMatch {
    std::string profile_name;
    std::string lockfile;        // e.g. "package-lock.json"
    std::string lockfile_sha256; // 64-char lowercase hex SHA-256 of lockfile bytes
    std::string mount_target;    // e.g. "node_modules"
    std::string source_path;     // matched env image or host dir path (empty if miss)
    std::string env_name;        // friendly env name from index (if any)
    bool matched = false;
};

/// Detect applicable built-in declarative ecosystem profiles for `repo_root`.
/// When `disabled` is true (`--no-profile`), returns an empty result with `disabled = true`.
ProfileDetectionResult detect_ecosystem_profiles(const fs::path &repo_root,
                                                 bool disabled = false);

/// Normalize & deduplicate relative scratch prefixes (filtering out `.git` and `..`).
std::vector<std::string> normalize_scratch_prefixes(const std::vector<std::string> &raw_prefixes);

/// Materialize "<rel_prefix>=<store_dir>/scratch/<sanitized_prefix>" specs and create host dirs.
std::vector<std::string> materialize_scratch_submounts(const std::vector<std::string> &prefixes,
                                                       const fs::path &store_dir);

/// Pure-C++ FIPS 180-4 SHA-256 hex digest helpers (lowercase 64-char hex).
std::string sha256_hex_bytes(const void *data, std::size_t len);
bool sha256_hex_file(const fs::path &path, std::string *hex_out);

/// Default PlyFS env store root (`$PLYFS_ENV_STORE` if set, else `~/.plyfs/store/env`).
fs::path default_env_store_root();

/// Register an env image or directory in `<env_store>/lockindex/<sha256>.json` keyed by
/// the exact SHA-256 of `lockfile_path`.
bool register_lockfile_env(const fs::path &source_path,
                           const fs::path &lockfile_path,
                           const std::string &mount_target,
                           const std::string &name,
                           std::string *sha256_out = nullptr,
                           fs::path *index_file_out = nullptr,
                           std::string *err_out = nullptr);

/// Resolve lockfile-hash matches in `<env_store>` for `repo_root`.
/// When `git_common_dir` and `git_ref` (non-empty and != "HEAD") are provided, reads lockfile
/// contents from `git --git-dir <git_common_dir> show <git_ref>:<lockfile>` so worktrees on
/// divergent branches NEVER silently mount mismatched dependencies from another branch.
std::vector<LockfileEnvMatch> resolve_auto_env_matches(const fs::path &repo_root,
                                                       const std::string &git_common_dir = "",
                                                       const std::string &git_ref = "",
                                                       bool disabled = false);

} // namespace cowgit
