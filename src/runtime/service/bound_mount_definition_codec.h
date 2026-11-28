#pragma once

#include "persistent_mount_catalog.h"
#include "../manager/manager_carrier_binding.h"

namespace fastfs::service {

// FA07.22：独立待核验数据，使用组合而非继承，不能隐式传给 legacy encoder。
// 不认证用户/provider，不读取机器记录，不证明目录存在、ACL、pin 或产品准入。
struct BoundMountDefinition final {
    PersistentMountDefinition definition;
    manager::CarrierBinding binding;
};
struct BoundMountDefinitionCodecOptions final {
    bool enabled = false;
};
constexpr uint32_t kBoundMountDefinitionSchema = 4;
constexpr size_t kBoundMountDefinitionMaxBytes = 128 * 1024;

// 纯形状与 mount/path/leaf identity 交叉校验；不能替代运行时 OS 身份证明。
bool validate_bound_mount_definition(const BoundMountDefinition &value);
// 无 I/O，默认关闭；任何失败清空输出。旧 encode/decode 继续仅接受 v1/v2/v3。
bool encode_bound_mount_definition(const BoundMountDefinition &value, std::vector<uint8_t> *out,
    const BoundMountDefinitionCodecOptions &options = {});
bool decode_bound_mount_definition(const std::vector<uint8_t> &bytes, BoundMountDefinition *out,
    const BoundMountDefinitionCodecOptions &options = {});
bool compute_carrier_binding_sha256(const manager::CarrierBinding &binding,
    std::array<uint8_t, 32> *out) noexcept;

} // namespace fastfs::service
