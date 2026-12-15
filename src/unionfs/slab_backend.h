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
};

bool slab_backend_stats(const Backend *backend, SlabStats *out);

} // namespace plyfs
