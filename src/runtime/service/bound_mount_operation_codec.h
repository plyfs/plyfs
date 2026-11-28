#pragma once
#include "bound_mount_definition_codec.h"

namespace fastfs::service {
// 仅为待核验的历史来源数据；没有 token/句柄，不构成当前授权或认证上下文。
struct UserAdmissionFacts final {
    uint32_t schema_version = 1;
    uint64_t accepted_service_epoch = 0;
    std::array<uint8_t, 16> manager_id{};
    uint32_t manager_pid = 0;
    uint64_t manager_creation_time = 0;
    uint32_t logon_luid_low = 0, logon_luid_high = 0;
    uint32_t session_id = 0, integrity_rid = 0;
    std::vector<uint8_t> user_sid, logon_sid;
};
// 组合类型防止完整 bound 对象隐式传入旧 operation encoder；不创建产品 caller。
struct BoundMountOperation final {
    PersistentMountOperationRecord operation;
    manager::CarrierBinding binding;
    UserAdmissionFacts user_facts;
};
struct BoundMountOperationCodecOptions final { bool enabled = false; };
constexpr uint32_t kBoundMountOperationSchema = 10;
constexpr size_t kBoundMountOperationMaxBytes = 128 * 1024;
constexpr size_t kUserAdmissionFactsMaxBytes = 208;

bool validate_user_admission_facts(const UserAdmissionFacts &value) noexcept;
bool encode_user_admission_facts(const UserAdmissionFacts &value, std::vector<uint8_t> *out,
    const BoundMountOperationCodecOptions &options = {});
bool decode_user_admission_facts(const std::vector<uint8_t> &bytes, UserAdmissionFacts *out,
    const BoundMountOperationCodecOptions &options = {});
// digest 绑定完整 v4 definition，不含实时 epoch/registration/nonce 或历史来源字段。
bool compute_bound_mount_operation_intent_digest(const BoundMountOperation &value,
    std::array<uint8_t, 32> *out, const BoundMountOperationCodecOptions &options = {});
bool validate_bound_mount_operation(const BoundMountOperation &value);
bool encode_bound_mount_operation(const BoundMountOperation &value, std::vector<uint8_t> *out,
    const BoundMountOperationCodecOptions &options = {});
bool decode_bound_mount_operation(const std::vector<uint8_t> &bytes, BoundMountOperation *out,
    const BoundMountOperationCodecOptions &options = {});
} // namespace fastfs::service
