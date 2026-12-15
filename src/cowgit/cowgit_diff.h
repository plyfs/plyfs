/**
 * @file cowgit_diff.h
 *
 * Copy-on-Write upper layer (`cow/`) change scanning, diff generation,
 * safe apply back to base directory, and instant snapshot / reset.
 */

#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace cowgit {

namespace fs = std::filesystem;

enum class ChangeKind {
    Added = 0,
    Modified = 1,
    Deleted = 2,
};

const char *change_kind_name(ChangeKind k) noexcept;

struct CowChange {
    std::string rel_path;
    ChangeKind kind = ChangeKind::Modified;
    uint64_t size = 0;
};

struct SnapshotInfo {
    std::string id;
    std::string label;
    std::string created_at;
    std::string head_commit;
};

/// Extract normalized relative mount prefixes (e.g. "node_modules", "packages/web/node_modules")
/// from `env_submounts` entries formatted as "<rel_prefix>=<abs_source_path>" or bare prefixes.
std::vector<std::string> extract_submount_prefixes(const std::vector<std::string> &env_submounts);

/// Return true if `rel_path` equals any prefix in `submount_prefixes` or lies strictly underneath it
/// on a path-segment boundary (case-insensitive on Windows, case-sensitive on POSIX).
bool is_under_submount_prefix(const std::string &rel_path,
                              const std::vector<std::string> &submount_prefixes);

/// Return true if `cow_dir` holds a block-level overlay image (e.g. `.plyfs-overlay.cowblk`)
/// rather than loose per-file upper entries, so diff/apply must read through the mounted view.
bool is_block_overlay_cow(const fs::path &cow_dir);

/// Stage changes from a mounted block-overlay view into `stage_dir` before unmounting for `restore`.
bool stage_view_changes_for_restore(const fs::path &base_dir,
                                    const fs::path &cow_dir,
                                    const fs::path &stage_dir,
                                    std::vector<CowChange> *changes_out,
                                    std::string *err_out = nullptr,
                                    const std::vector<std::string> &exclude_prefixes = {});

/// Replay previously staged restore changes onto `target_dir` after `git checkout -f HEAD`.
bool apply_staged_restore_changes(const fs::path &stage_dir,
                                  const std::vector<CowChange> &changes,
                                  const fs::path &target_dir,
                                  std::string *err_out = nullptr);

/// Scan `cow_dir` (interpreting `.wh.<name>` and `.wh..opq` whiteouts) against `base_dir`.
/// Always ignores any accidental `.git` entry and any configured env submount prefixes.
bool scan_cow_changes(const fs::path &base_dir,
                      const fs::path &cow_dir,
                      std::vector<CowChange> *out,
                      std::string *err_out = nullptr,
                      const std::vector<std::string> &exclude_prefixes = {});

/// Format human-readable stat summary and (when `!stat_only`) unified diff text.
bool format_cow_diff(const fs::path &base_dir,
                     const fs::path &cow_dir,
                     bool stat_only,
                     std::vector<CowChange> *changes_out,
                     std::string *diff_text_out,
                     std::string *err_out = nullptr,
                     const std::vector<std::string> &exclude_prefixes = {});

/// Detect paths in `cow_dir` whose counterpart in `target_dir` was modified after
/// `baseline_marker_file` (typically `<sandbox>/meta/state.json`) was written.
bool detect_apply_conflicts(const fs::path &base_dir,
                            const fs::path &cow_dir,
                            const fs::path &target_dir,
                            const fs::path &baseline_marker_file,
                            std::vector<std::string> *conflicts_out,
                            std::string *err_out = nullptr,
                            const std::vector<std::string> &exclude_prefixes = {});

/// Apply `cow_dir` changes (adds, modifications, whiteout deletions) safely to `target_dir`.
/// Never modifies `<target_dir>/.git` or paths under excluded env submount prefixes.
bool apply_cow_changes(const fs::path &base_dir,
                       const fs::path &cow_dir,
                       const fs::path &target_dir,
                       bool dry_run,
                       std::vector<CowChange> *applied_out,
                       std::string *err_out = nullptr,
                       const std::vector<std::string> &exclude_prefixes = {});

/// Create an instant point-in-time snapshot of `cow_dir` (and current `HEAD` commit).
bool create_cow_snapshot(const fs::path &cow_dir,
                         const fs::path &snapshots_dir,
                         const fs::path &git_dir,
                         const std::string &label,
                         SnapshotInfo *out,
                         std::string *err_out = nullptr);

/// List snapshots sorted chronologically.
bool list_cow_snapshots(const fs::path &snapshots_dir,
                        std::vector<SnapshotInfo> *out);

/// Reset `cow_dir` to a named snapshot (or empty initial state when `snapshot_id` is empty).
bool reset_cow_to_snapshot(const fs::path &cow_dir,
                           const fs::path &snapshots_dir,
                           const fs::path &git_dir,
                           const std::string &snapshot_id,
                           std::string *err_out = nullptr,
                           bool restore_head = true);

/// Delete a named snapshot (by ID or label) from `snapshots_dir`.
bool delete_cow_snapshot(const fs::path &snapshots_dir,
                         const std::string &snapshot_id,
                         std::string *err_out = nullptr);

struct SubmountResetResult {
    std::vector<std::string> reset_prefixes;
    bool had_changes = false;
    fs::path reclaim_dir;
    double stage_ms = 0.0;
};

/// Check whether one (or all, when `mount_prefix` is empty) configured env submount has
/// private upper-layer entries or whiteouts in `cow_dir`.
/// Fails closed if `cow_dir` is a block-overlay, has no env submounts, or `mount_prefix` is unknown.
bool inspect_env_submount_upper(const fs::path &cow_dir,
                                const std::vector<std::string> &env_submounts,
                                const std::string &mount_prefix,
                                std::vector<std::string> *targets_out,
                                bool *had_changes_out,
                                std::string *err_out = nullptr);

/// Detach private upper-layer state for one (or all, when `mount_prefix` is empty) configured
/// env submount(s) by O(1) rename into a sibling `.reclaim/` staging directory.
/// Leaves unrelated files in `cow_dir` and shared env snapshots untouched.
bool detach_env_submount_upper(const fs::path &cow_dir,
                               const std::vector<std::string> &env_submounts,
                               const std::string &mount_prefix,
                               SubmountResetResult *out,
                               std::string *err_out = nullptr);

/// Physically remove a previously detached `.reclaim/` staging directory and report elapsed ms.
bool reclaim_detached_submount(const fs::path &reclaim_dir,
                               double *reclaim_ms_out = nullptr,
                               std::string *err_out = nullptr);

struct SalvageResult {
    std::string backend_kind;          // "slab", "ntfs", or "empty"
    bool loaded_from_footer = false;   // true when SlabUpper fast-loaded from Tail Index Footer
    uint64_t files_exported = 0;
    uint64_t files_failed = 0;
    uint64_t total_bytes = 0;
    uint64_t deletions_recorded = 0;
    bool patch_written = false;
    fs::path out_dir;
    fs::path patch_file;
    fs::path manifest_file;
    std::vector<CowChange> changes;
    std::vector<std::string> warnings;
};

/// Driver-free offline recovery from a CowGit upper layer (`cow/` dir or raw `upper.slab` file).
/// Never touches the VFS mountpoint or WinFsp/FUSE driver. Exports Added/Modified files to
/// `out_dir` (when non-empty), writes `SALVAGE_MANIFEST.txt`, and optionally writes a unified
/// diff to `patch_file`. When both `out_dir` and `patch_file` are empty, performs a read-only
/// inspection and populates `out->changes`.
bool salvage_cow_changes(const fs::path &base_dir,
                         const fs::path &cow_or_slab_path,
                         const fs::path &out_dir,
                         const fs::path &patch_file,
                         bool include_submounts,
                         SalvageResult *out,
                         std::string *err_out = nullptr,
                         const std::vector<std::string> &exclude_prefixes = {});

/// Remove specific relative file paths (plus their whiteout markers `.wh.<name>` / `<name>.wh`
/// and `.cowmap` sidecars, and any newly empty parent directories) from an unmounted `cow_dir`
/// (`upper.slab` or loose NTFS/POSIX directory) without touching untracked files or submounts.
bool prune_upper_paths(const fs::path &cow_dir,
                       const std::vector<std::string> &rel_paths,
                       std::size_t *removed_count_out = nullptr,
                       std::string *err_out = nullptr);

/// O(1) wipe of an unmounted `cow_dir` (`upper.slab` + `upper.blobs/` or loose directory contents).
bool wipe_upper_fast(const fs::path &cow_dir,
                     std::string *err_out = nullptr);

} // namespace cowgit
