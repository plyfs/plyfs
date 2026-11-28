/**
 * FA10D readonly ViewGeneration artifact v1 codec.
 *
 * ContentId is an opaque logical content reference supplied by VfsViewSource.
 * It is deliberately not treated as a digest of file bytes.
 */
#pragma once

#include "contracts/fastfs_runtime_contract.h"
#include "vfsbridge/view_source.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::view_generation {

using Sha256 = std::array<uint8_t, 32>;

struct SnapshotDescriptor {
    uint32_t schema_version = 1;
    fastfs_view_id view_id{};
    fastfs_generation_id generation_id{};
    fastfs_snapshot_id snapshot_id{};
    uint64_t entry_count = 0;
    uint64_t payload_size = 0;
    ViewSnapshotProvenance provenance{};
    Sha256 manifest_digest{};
    Sha256 artifact_digest{};
};

struct Artifact {
    SnapshotDescriptor descriptor{};
    std::vector<ViewEntry> entries;
};

bool sha256(const uint8_t *data, size_t size, Sha256 *output,
            std::string *error = nullptr);
bool canonicalize_entries(const std::vector<ViewEntry> &input,
                          std::vector<ViewEntry> *output,
                          std::string *error = nullptr);
bool encode_artifact(const SnapshotDescriptor &descriptor,
                     const std::vector<ViewEntry> &entries,
                     std::vector<uint8_t> *output,
                     SnapshotDescriptor *verified_descriptor,
                     std::string *error = nullptr);
bool decode_artifact(const void *data, size_t size, Artifact *output,
                     std::string *error = nullptr);

bool publish_generation_artifact(const std::wstring &store_root,
                                 const SnapshotDescriptor &descriptor,
                                 const std::vector<uint8_t> &artifact,
                                 std::wstring *artifact_path,
                                 std::string *error = nullptr);
/// current.vgp 是可丢失的 locator hint，不能在 immutable artifact 之前发布。
bool publish_current_locator(const std::wstring &store_root,
                             const SnapshotDescriptor &descriptor,
                             std::string *error = nullptr);
/// 仅当 locator 仍精确指向 expected 时才撤回；绝不删除 immutable .vgs。
bool revoke_current_locator_if_matches(const std::wstring &store_root,
                                       const SnapshotDescriptor &expected,
                                       bool *revoked = nullptr,
                                       std::string *error = nullptr);
bool open_verified_artifact(const std::wstring &artifact_path,
                            Artifact *output, std::string *error = nullptr);

std::wstring runtime_id_hex(const fastfs_runtime_id &id);

} // namespace fastfs::view_generation
