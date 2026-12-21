/**
 * @file cowgit_profiles.h
 *
 * Declarative Ecosystem Profiles (Phase 2 of RFC: Orthogonal Architecture for
 * `plyfs env`, Sandbox, and `cowgit`).
 *
 * Data-driven, language-agnostic outside the VFS kernel: translates ecosystem
 * conventions (Rust, Node/TS, Python, CMake, Go) into Layer 1 primitives
 * (Scratch/Ephemeral Submounts, lockfile -> env bindings, runtime env vars).
 * Always transparent (`cowgit env inspect`) and opt-outable (`--no-profile`).
 */

#pragma once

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

/// Detect applicable built-in declarative ecosystem profiles for `repo_root`.
/// When `disabled` is true (`--no-profile`), returns an empty result with `disabled = true`.
ProfileDetectionResult detect_ecosystem_profiles(const fs::path &repo_root,
                                                 bool disabled = false);

/// Normalize & deduplicate relative scratch prefixes (filtering out `.git` and `..`).
std::vector<std::string> normalize_scratch_prefixes(const std::vector<std::string> &raw_prefixes);

/// Materialize "<rel_prefix>=<store_dir>/scratch/<sanitized_prefix>" specs and create host dirs.
std::vector<std::string> materialize_scratch_submounts(const std::vector<std::string> &prefixes,
                                                       const fs::path &store_dir);

} // namespace cowgit
