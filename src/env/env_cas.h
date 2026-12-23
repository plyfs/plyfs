#pragma once

#include "env_common.h"

#include <cstdint>
#include <optional>
#include <string>

namespace plyfs_env {

/// Unified content-addressed store under `<store_root>/cas/`:
///   - `blobs/sha256/<hex>`
///   - `manifests/<ns>/<key>.json`
fs::path cas_root_dir(const fs::path &store_root);
fs::path cas_blob_path(const fs::path &store_root, const std::string &sha256_hex);
fs::path cas_manifest_path(const fs::path &store_root, const std::string &ns, const std::string &key);

/// Put raw bytes or a file into CAS. Returns lowercase 64-char SHA-256 hex.
std::string cas_put_bytes(const fs::path &store_root, const void *data, size_t len);
std::string cas_put_file(const fs::path &store_root, const fs::path &src_file);

/// Read blob bytes from CAS with optional read-time SHA-256 tamper verification (fail-closed).
std::string cas_get_bytes(const fs::path &store_root,
                          const std::string &sha256_hex,
                          bool verify_sha256 = true);

/// Store and retrieve JSON manifests in `<store_root>/cas/manifests/<ns>/<key>.json`.
void cas_put_manifest(const fs::path &store_root,
                      const std::string &ns,
                      const std::string &key,
                      const Json &manifest);
std::optional<Json> cas_get_manifest(const fs::path &store_root,
                                     const std::string &ns,
                                     const std::string &key);

/// Garbage-collect unreferenced blobs older than `grace_ms`.
Json cas_gc(const fs::path &store_root, int64_t grace_ms, bool dry_run);

/// LRU-evict oldest blobs (by mtime) until total blob size <= `budget_bytes`.
Json cas_evict(const fs::path &store_root, uint64_t budget_bytes, bool dry_run);

}  // namespace plyfs_env
