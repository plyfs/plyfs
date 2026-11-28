#pragma once

#include "plyfs_error.h"
#include "plyfs_path.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace plyfs {

enum class ViewEntryKind : std::uint8_t {
    File = 0,
    Directory = 1,
    Symlink = 2,
    Other = 3,
};

struct ViewEntry {
    std::string name;
    ViewEntryKind kind = ViewEntryKind::File;
    std::uint64_t size = 0;
    std::int64_t mtime_ns = 0;
    std::string link_target;
    bool has_data = false;
    bool is_whiteout = false;
    std::vector<std::uint8_t> data;
};

struct ViewLayerSnapshot {
    std::string layer_name;
    std::vector<ViewEntry> entries;
    std::vector<std::string> whiteouts;
    bool opaque = false;
};

struct OverlayMergeOptions {
    CasePolicy case_policy = CasePolicy::Sensitive;
    HostPlatform host_platform = HostPlatform::Posix;
    bool filter_other_kinds = true;
    // Candidate overlay semantics (V-OVL-011/012); disabled by default.
    bool enable_candidate_whiteout_opaque = false;
};

struct MergeDirectoryResult {
    std::vector<ViewEntry> entries;
    std::size_t filtered_other_count = 0;
    std::size_t conflict_directory_wins_count = 0;
    std::size_t shadowed_count = 0;
};

struct DiagnosticError {
    Error code = Error::Ok;
    std::int64_t platform_code = 0;
    std::string message;
};

// Merges directory snapshots from bottom layer (index 0) to top layer.
VFSBRIDGE_API Error merge_directory_layers(
    const std::vector<ViewLayerSnapshot> &layers_bottom_to_top,
    const OverlayMergeOptions &options, MergeDirectoryResult *out);

// Validates whether a write/mutate operation is allowed on the view.
VFSBRIDGE_API Error validate_readonly_view_write(bool is_readonly_view);

// Reads [offset, offset + length) from a file ViewEntry, zero-filling sparse holes.
VFSBRIDGE_API Error read_view_entry_bytes(const ViewEntry &entry,
                                          std::uint64_t offset,
                                          std::size_t length,
                                          std::vector<std::uint8_t> *out_bytes);

// Reads the raw symlink target stored in a Symlink ViewEntry without host resolution.
VFSBRIDGE_API Error read_view_entry_symlink(const ViewEntry &entry,
                                            std::string *out_target);

// Constructs a portable DiagnosticError preserving the raw platform code.
VFSBRIDGE_API DiagnosticError make_diagnostic_error(Error code,
                                                  std::int64_t platform_code,
                                                  const char *message = nullptr);

VFSBRIDGE_API DiagnosticError make_win32_diagnostic_error(
    std::uint32_t win32_err, const char *message = nullptr);

VFSBRIDGE_API DiagnosticError make_posix_diagnostic_error(
    int posix_errno, const char *message = nullptr);

} // namespace plyfs
