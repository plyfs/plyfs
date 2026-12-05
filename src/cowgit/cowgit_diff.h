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

/// Scan `cow_dir` (interpreting `.wh.<name>` and `.wh..opq` whiteouts) against `base_dir`.
/// Always ignores any accidental `.git` entry.
bool scan_cow_changes(const fs::path &base_dir,
                      const fs::path &cow_dir,
                      std::vector<CowChange> *out,
                      std::string *err_out = nullptr);

/// Format human-readable stat summary and (when `!stat_only`) unified diff text.
bool format_cow_diff(const fs::path &base_dir,
                     const fs::path &cow_dir,
                     bool stat_only,
                     std::vector<CowChange> *changes_out,
                     std::string *diff_text_out,
                     std::string *err_out = nullptr);

/// Apply `cow_dir` changes (adds, modifications, whiteout deletions) safely to `target_dir`.
/// Never modifies `<target_dir>/.git`.
bool apply_cow_changes(const fs::path &base_dir,
                       const fs::path &cow_dir,
                       const fs::path &target_dir,
                       bool dry_run,
                       std::vector<CowChange> *applied_out,
                       std::string *err_out = nullptr);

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
                           std::string *err_out = nullptr);

} // namespace cowgit
