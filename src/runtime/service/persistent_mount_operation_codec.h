#pragma once
#include "persistent_mount_catalog.h"

// FA07.23：从 catalog 机械提取的既有纯 codec，不扩展版本或产品准入。
namespace fastfs::service::operation_codec {
constexpr size_t kMaximumRetryHistory = 8;
constexpr size_t kOperationMaximumPipeBytes = 256;
bool valid_operation_pipe_name(const std::string &name);
bool compute_operation_intent_digest(const fastfs_request_key &key,
    const std::vector<uint8_t> &subject_sid, uint64_t expected_catalog_revision,
    const std::vector<uint8_t> &canonical_definition, std::array<uint8_t, 32> *out);
bool uncommitted_temporary_removed(const PersistentMountOperationRecord &record);
PersistentMountDefinition digest_canonical_definition(PersistentMountDefinition definition);
bool operation_record_valid(const PersistentMountOperationRecord &record);
bool encode_operation_record(const PersistentMountOperationRecord &record, std::vector<uint8_t> *out);
bool decode_operation_record(const std::vector<uint8_t> &bytes, PersistentMountOperationRecord *out);
}
