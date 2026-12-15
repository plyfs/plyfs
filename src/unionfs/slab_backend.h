/**
 * @file slab_backend.h
 *
 * SlabBackend v2 — Single-file log-structured writable Upper backend (MIT).
 *
 * Architecture:
 *   - Inode-based directory tree (O(1) directory rename, compact RAM footprint)
 *   - L0 bounded hot-read LRU cache (default 64 MiB) + per-file write coalescing
 *   - L1 append-only CRC32-verified WAL (`upper.slab`) with adaptive LZ4 (>= 4 KiB),
 *     Tail Index Footer (fast cold reopen), and online Compaction
 *   - L2 large-file blob separation (`upper.blobs/<id>.bin` for files > 8 MiB)
 *   - O(1) whole-upper checkpoint / rollback / destroy
 */

#pragma once

#include "vfsbridge/backend.h"
#include <cstdint>
#include <memory>
#include <string>

namespace plyfs {

/// Create a SlabBackend rooted at `path`.
/// If `path` is a directory (or does not end with `.slab`), stores `<path>/upper.slab`.
/// If `path` ends with `.slab`, uses it directly as the slab file path.
std::unique_ptr<Backend> make_slab_backend(const std::wstring &path);

/// Create a read-only SlabBackend view over an existing `<path>/upper.slab` (or `.slab` file)
/// without truncating or modifying the slab file (safe while a live mount holds it open).
std::unique_ptr<Backend> make_slab_backend_readonly(const std::wstring &path);

/// Runtime type check without modifying Backend vtable ABI.
bool slab_backend_is_slab(const Backend *backend);

/// O(1)-depth case-preserving exact relative path and leaf basename lookup for SlabBackend.
/// Returns true if `rel` exists in the slab backend.
bool slab_backend_exact_path(Backend *backend,
                             const std::wstring &rel,
                             std::wstring *out_exact_path,
                             std::wstring *out_exact_basename = nullptr);

/// O(1) whole-upper checkpoint (records current slab log offset).
bool slab_backend_checkpoint(Backend *backend,
                             const std::wstring &name,
                             uint64_t *out_offset = nullptr);

/// Roll back the entire slab upper to a previously recorded checkpoint.
bool slab_backend_rollback(Backend *backend, const std::wstring &name);

/// Flush buffered writes to OS page cache + disk (FlushFileBuffers / fsync).
bool slab_backend_sync(Backend *backend);

/// Append a CRC32-verified Tail Index Footer for O(live_nodes) fast cold reopen.
bool slab_backend_write_footer(Backend *backend);

/// Online compaction: rewrites live extents into a fresh compacted slab + Tail Index Footer,
/// atomically swaps it in, and reclaims unreferenced large-file blobs.
bool slab_backend_compact(Backend *backend);

/// Attribute bit conventions shared between Windows WinFsp and Linux/POSIX FUSE3.
/// Upper 16 bits carry optional POSIX mode bits (07777) when `kSlabAttrHasPosixMode` is set,
/// remaining 100% backward-compatible with existing Windows PLYSLAB2 slabs.
constexpr uint32_t kSlabAttrDirectory = 0x10u;
constexpr uint32_t kSlabAttrArchive = 0x20u;
constexpr uint32_t kSlabAttrSymlink = 0x0400u;         // matches Win32 FILE_ATTRIBUTE_REPARSE_POINT
constexpr uint32_t kSlabAttrHasPosixMode = 0x80000000u;

inline uint32_t slab_encode_posix_attrs(uint32_t base_attrs, uint32_t posix_mode) noexcept {
    return (base_attrs & 0x0000FFFFu) | kSlabAttrHasPosixMode | ((posix_mode & 07777u) << 16);
}

inline bool slab_has_posix_mode(uint32_t attrs) noexcept {
    return (attrs & kSlabAttrHasPosixMode) != 0;
}

inline uint32_t slab_decode_posix_mode(uint32_t attrs, bool is_dir) noexcept {
    if ((attrs & kSlabAttrHasPosixMode) != 0) {
        return (attrs >> 16) & 07777u;
    }
    return is_dir ? 0755u : 0644u;
}

inline bool slab_is_symlink_attrs(uint32_t attrs) noexcept {
    return (attrs & kSlabAttrSymlink) != 0;
}

/// Update attributes and/or FILETIME timestamps on an existing slab node (durable WAL record).
/// Returns 0 on success or POSIX errno (ENOENT/EROFS/EINVAL/EIO).
int slab_backend_set_attrs(Backend *backend,
                           const std::wstring &path,
                           bool update_attrs, uint32_t attrs,
                           bool update_mtime, uint64_t mtime_ft,
                           bool update_atime, uint64_t atime_ft);

/// Create a durable symlink node inside SlabBackend (stored with `kSlabAttrSymlink` and UTF-8 target payload).
/// Returns 0 on success or POSIX errno.
int slab_backend_create_symlink(Backend *backend,
                                const std::wstring &path,
                                const std::string &target);

/// Read the UTF-8 symlink target of a symlink node inside SlabBackend.
/// Returns 0 on success or POSIX errno (EINVAL if not a symlink, ENOENT if missing).
int slab_backend_read_symlink(Backend *backend,
                              const std::wstring &path,
                              std::string *target_out);

/// Diagnostic counters for benchmarking and inspection.
struct SlabStats {
    uint64_t slab_bytes = 0;
    uint64_t live_bytes = 0;
    uint64_t file_count = 0;
    uint64_t dir_count = 0;
    uint64_t record_count = 0;
    uint64_t checkpoint_count = 0;
    uint64_t hot_cache_bytes = 0;
    uint64_t hot_cache_hits = 0;
    uint64_t hot_cache_misses = 0;
    uint64_t compressed_chunks = 0;
    uint64_t compressed_raw_bytes = 0;
    uint64_t compressed_stored_bytes = 0;
    uint64_t external_blob_count = 0;
    uint64_t external_blob_bytes = 0;
    uint64_t compactions = 0;
    bool     loaded_from_footer = false;
    uint32_t format_version = 3;
    uint32_t ecc_stripe_k = 64;
    uint64_t ecc_stripes = 0;
    uint64_t ecc_repaired_bytes = 0;
    uint64_t ecc_repaired_pages = 0;
    uint64_t ecc_repaired_footers = 0;
    uint64_t ecc_repaired_superblocks = 0;
};

bool slab_backend_stats(const Backend *backend, SlabStats *out);

/// Result of full-slab ECC scrub and self-healing repair (`slab_backend_scrub_and_repair`).
struct SlabScrubReport {
    uint64_t stripes_checked = 0;
    uint64_t pages_checked = 0;
    uint64_t corrupted_pages = 0;
    uint64_t repaired_pages = 0;
    uint64_t unrecoverable_pages = 0;
    uint64_t footer_repaired_bytes = 0;
    bool     superblock_repaired = false;
    bool     healthy = true;
};

/// Verify all ECC data stripes, superblock slots, and index footer; when `repair` is true
/// (and backend is writable), automatically repair damaged pages/superblock/footer in place.
bool slab_backend_scrub_and_repair(Backend *backend,
                                   SlabScrubReport *out,
                                   bool repair = true);

} // namespace plyfs
