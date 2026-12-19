#pragma once

/**
 * @file cow_cli.h
 * @brief Driver-free CoW overlay inspection, diff, salvage, and unmount history CLI (MIT).
 *
 * Works completely in user-space without WinFsp, Dokany, or FUSE drivers on both:
 *   - `slab`  (PLYSLAB3 single-file self-healing overlay, `<path>.slab` or `<dir>/upper.slab`)
 *   - `local` (host directory upper layer)
 */

#include "unionfs/slab_backend.h"

#include <cstdint>
#include <string>
#include <vector>

namespace plyfs::cow_cli {

struct CowEntry {
    std::string rel_path;   // UTF-8, '/' separated
    std::string kind;       // "file" | "dir" | "whiteout" | "opaque"
    uint64_t size = 0;
};

struct CowOverlaySummary {
    std::string mode;       // "slab" | "local"
    std::string cow_path;   // UTF-8
    uint64_t files = 0;
    uint64_t dirs = 0;
    uint64_t whiteouts = 0;
    uint64_t opaque_dirs = 0;
    uint64_t total_bytes = 0;
    bool has_slab_stats = false;
    SlabStats slab_stats{};
};

struct CowSalvageReport {
    std::string mode;
    std::string cow_path;
    std::string output_dir;
    std::string manifest_path;
    uint64_t files_exported = 0;
    uint64_t dirs_created = 0;
    uint64_t whiteouts_recorded = 0;
    uint64_t bytes_exported = 0;
    bool has_scrub = false;
    SlabScrubReport scrub{};
    std::vector<std::string> failed_files;
};

/// Inspect a `slab` or `local` CoW upper layer completely driver-free.
bool inspect_cow_overlay(const std::wstring &cow_path,
                         CowOverlaySummary *summary_out,
                         std::vector<CowEntry> *entries_out,
                         std::string *err_out);

/// Driver-free best-effort salvage & export of all live files in a `slab` or `local` upper layer.
/// Never aborts on a single corrupted file; writes `<out_dir>/SALVAGE_MANIFEST.txt`.
bool salvage_cow_overlay(const std::wstring &cow_path,
                         const std::wstring &out_dir,
                         bool repair_ecc,
                         CowSalvageReport *report_out,
                         std::string *err_out);

/// Entry point for `plyfs cow <status|diff|list|salvage|history> ...`.
int run_cow_subcommand(const std::vector<std::wstring> &args,
                       const char *cli_name = "plyfs");

} // namespace plyfs::cow_cli
