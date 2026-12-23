#pragma once

#include "env_common.h"

#include <string>
#include <vector>

namespace plyfs_env {

constexpr int kCacheSchemaVersion = 2;

struct HostEnvelope {
    std::string os;
    std::string arch;
    std::string fs_type;
    bool reflink_support = false;
    std::string fuse_backend;
    int cache_schema_ver = kCacheSchemaVersion;
    std::string config_hash;
};

/// Zero-execution static probe of the host OS, arch, filesystem, reflink, and mount backend.
HostEnvelope probe_host_envelope(const fs::path &probe_path);
Json host_envelope_to_json(const HostEnvelope &env);

/// Explicit clone strategy fallback chain: overlay -> reflink -> copy.
enum class CloneStrategy {
    Overlay,
    Reflink,
    Copy,
};

const char *clone_strategy_name(CloneStrategy s) noexcept;
std::vector<CloneStrategy> recommended_clone_chain(const HostEnvelope &env);

/// Clone a single file using explicit fallback chain (reflink -> copy).
/// Records which strategy succeeded in `used_strategy_out`.
bool clone_file_with_fallback(const fs::path &src,
                              const fs::path &dst,
                              CloneStrategy *used_strategy_out,
                              std::string *err_out = nullptr);

/// SHA-256 invariant guard for cache/blob integrity checks.
/// When `strict` is true, throws EnvError on mismatch (fail-closed).
bool verify_file_sha256_invariant(const fs::path &file_path,
                                  const std::string &expected_sha256_hex,
                                  bool strict = true,
                                  std::string *actual_hex_out = nullptr);

}  // namespace plyfs_env
