/**
 * @file cowgit_store.h
 *
 * Unified `.cowgit/` store discovery, layout bootstrap, registry management,
 * and zero-panic unmounted sentinel file handling.
 */

#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace cowgit {

namespace fs = std::filesystem;

inline constexpr const char *kCowgitDirName = ".cowgit";
inline constexpr const char *kSentinelFileName = "_COWGIT_NOT_MOUNTED.txt";

enum class EntryKind {
    Repo = 0,
    Worktree = 1,
    Sandbox = 2,
};

const char *entry_kind_name(EntryKind k) noexcept;
bool parse_entry_kind(const std::string &s, EntryKind *out) noexcept;

struct StoreEntry {
    EntryKind kind = EntryKind::Sandbox;
    std::string id;
    std::string name;
    std::string base_repo;
    std::string store_dir_rel;
    std::string store_dir_abs;
    std::string mount_point_rel;
    std::string mount_point_abs;
    std::string git_dir_abs;
    std::string cow_dir_abs;
    std::string snapshots_dir_abs;
    std::string meta_dir_abs;
    std::string branch;
    std::string base_commit;
    std::string frontend;
    std::string upper_backend; // "" / "ntfs" | "slab"
    bool fsmonitor = false;    // remember --fsmonitor across mount/recover/reboot
    bool include_dirty = true;
    std::vector<std::string> share_ignored;
    std::vector<std::string> env_submounts;     // "<rel_prefix>=<abs_source_path>"
    std::vector<std::string> scratch_submounts; // "<rel_prefix>=<abs_host_scratch_dir>"
    std::vector<std::string> active_profiles;   // Detected ecosystem profiles (e.g. "rust", "node")
    std::string desired_state = "mounted"; // "mounted" | "unmounted"
    std::string created_at;
};

struct WorkspaceConfig {
    bool is_workspace = false;
    std::string default_frontend = "auto";
    std::vector<std::string> default_share_ignored;
};

/// Construct a filesystem path from a UTF-8 string safely on all platforms
/// (uses MultiByteToWideChar(CP_UTF8) on Windows so non-ASCII paths never throw
/// under MinGW libstdc++ "C" locale).
fs::path path_from_utf8(const std::string &s);

/// Normalize a path string using forward slashes for portable JSON/gitfile output.
std::string to_generic_string(const fs::path &p);

/// Resolve a canonical-like absolute path even if leaf does not yet exist.
fs::path normalize_abs_path(const fs::path &p);

/// Generate a short hex ID (8 chars) suitable for `<name>-<id>`.
std::string generate_short_id(const std::string &seed);

/// Sanitize a name component for directory names (`a-zA-Z0-9._-`).
std::string sanitize_slug(const std::string &raw, const std::string &fallback = "item");

/// Same-volume upward discovery for `.cowgit/` starting from `parent_dir`.
/// Returns an existing `.cowgit` path if found, or `<parent_dir>/.cowgit` if not.
/// Honors `explicit_store_dir` or `COWGIT_STORE_DIR` when provided.
fs::path resolve_cowgit_root(const fs::path &target_path,
                             const std::string &explicit_store_dir = "",
                             bool *found_existing_out = nullptr,
                             bool check_self_first = false);

/// Ensure `.cowgit/` exists with README.txt, config.json, registry.json, and subdirectories.
bool ensure_cowgit_root(const fs::path &cowgit_root,
                        bool mark_as_workspace,
                        std::string *err_out = nullptr);

/// Read/write workspace config (`<cowgit_root>/config.json`).
bool load_workspace_config(const fs::path &cowgit_root, WorkspaceConfig *out);
bool save_workspace_config(const fs::path &cowgit_root,
                           const WorkspaceConfig &cfg,
                           std::string *err_out = nullptr);

/// Read/write per-entry `<meta>/state.json`.
bool write_entry_state(const StoreEntry &entry, std::string *err_out = nullptr);
bool read_entry_state(const fs::path &state_json, StoreEntry *out);

/// Registry operations (`<cowgit_root>/registry.json`).
bool load_registry(const fs::path &cowgit_root, std::vector<StoreEntry> *out);
bool save_registry(const fs::path &cowgit_root,
                   const std::vector<StoreEntry> &entries,
                   std::string *err_out = nullptr);
bool upsert_registry_entry(const fs::path &cowgit_root,
                           const StoreEntry &entry,
                           std::string *err_out = nullptr);
bool remove_registry_entry(const fs::path &cowgit_root,
                           const std::string &id,
                           std::string *err_out = nullptr);

/// Lookup an entry by exact id, name, or mount_point path.
bool find_registry_entry(const fs::path &cowgit_root,
                         const std::string &id_or_path,
                         StoreEntry *out);

/// Machine-wide index of known `.cowgit/` roots for upgrade/uninstall disaster recovery.
/// Path defaults to `%LOCALAPPDATA%/PlyFS/cowgit-workspaces.v1.tsv` (Windows) or
/// `$XDG_STATE_HOME/plyfs/cowgit-workspaces.v1.tsv` / `~/.local/state/plyfs/cowgit-workspaces.v1.tsv` (POSIX),
/// overridable via `COWGIT_GLOBAL_INDEX`.
fs::path global_workspace_index_path();
bool register_global_cowgit_root(const fs::path &cowgit_root);
std::vector<fs::path> load_global_cowgit_roots();

/// Zero-panic unmounted sentinel file helpers.
bool write_unmounted_sentinel(const StoreEntry &entry, std::string *err_out = nullptr);

/// Check mountpoint before mounting:
/// - If non-existent: creates empty dir (unless `remove_dir_for_mount` is true, e.g. WinFsp).
/// - If existing & empty OR contains ONLY `_COWGIT_NOT_MOUNTED.txt`: clears sentinel
///   (and removes empty dir when `remove_dir_for_mount` is true).
/// - If existing & contains ANY other file: fails closed without deleting anything!
bool prepare_mountpoint_for_mount(const fs::path &mount_point,
                                  bool remove_dir_for_mount,
                                  std::string *err_out = nullptr);

/// Stage any stray files/directories written into an unmounted mountpoint (ignoring
/// `_COWGIT_NOT_MOUNTED.txt`) into a temporary staging directory under `entry.meta_dir_abs`
/// so mounting can proceed without shadowing or losing them.
bool stage_stray_mountpoint_files(const StoreEntry &entry,
                                  fs::path *stage_dir_out,
                                  std::size_t *count_out = nullptr,
                                  std::string *err_out = nullptr);

/// Merge staged stray files into a freshly mounted worktree and remove `stage_dir`.
bool apply_staged_stray_files(const fs::path &stage_dir,
                              const fs::path &mount_point,
                              std::string *err_out = nullptr);

/// Roll back staged stray files to `mount_point` if mounting failed.
void rollback_staged_stray_files(const fs::path &stage_dir,
                                 const fs::path &mount_point);

/// Atomic text file write helper.
bool write_text_file_atomic(const fs::path &path,
                            const std::string &content,
                            std::string *err_out = nullptr);
bool read_text_file(const fs::path &path, std::string *out);

/// Return current user's home directory (`USERPROFILE` / `HOME`).
fs::path get_user_home_dir();

/// Return the absolute path of the running executable (empty on failure).
fs::path current_executable_path();

/// Resolve the installed or in-tree `plyfs-env.py` helper script path.
/// Search order:
///   1. `override_path` (or `PLYFS_ENV_TOOL` env var when `override_path` is empty)
///   2. `<exe_dir>/../share/plyfs/tools/plyfs-env.py` (standard install layout)
///   3. `<exe_dir>/tools/plyfs-env.py` (portable side-by-side layout)
///   4. `<exe_dir>/../tools/plyfs-env.py` (single-config build directory)
///   5. `<exe_dir>/../../tools/plyfs-env.py` (multi-config build directory)
/// Returns empty path if not found.
fs::path resolve_env_tool_script(const fs::path &exe_dir = {},
                                 const std::string &override_path = "");

/// Remove an external mountpoint directory if `mount_point_abs` lies outside `store_dir_abs`.
void cleanup_external_mountpoint(const StoreEntry &entry);

/// Remove a directory tree forcefully (clears Windows ReadOnly attributes such
/// as Git loose objects before calling `fs::remove_all`).
std::uintmax_t remove_all_force(const fs::path &path, std::error_code &ec);

} // namespace cowgit
