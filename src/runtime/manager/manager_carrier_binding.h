#pragma once

#include "../../contracts/fastfs_runtime_contract.h"
#include <array>
#include <optional>
#include <string>
#include <vector>

namespace fastfs::manager {

struct MountDirectoryIdentity final {
    uint64_t volume_serial = 0;
    std::array<uint8_t, 16> file_id{};
    bool operator==(const MountDirectoryIdentity &other) const noexcept;
};

// FA07.14：完整持久绑定，只是待核验事实，不能认证 caller/provider 或自证 bootstrap。
// config/bootstrap ID 必须在后续接线中与独立可信记录核对，不能从用户 journal 建立信任。
struct CarrierBinding final {
    uint32_t schema_version = 1;
    uint32_t namespace_version = 2;
    uint32_t layout_version = 2;
    uint32_t role_policy_version = 1;
    fastfs_runtime_id installation_config_id{}, bootstrap_id{};
    std::wstring installation_parent, anchor, user_sid, provider_sid, leaf_path;
    MountDirectoryIdentity parent_identity, anchor_identity, user_identity, mounts_identity, leaf_identity;
    fastfs_mount_id mount_id{};
    bool operator==(const CarrierBinding &other) const noexcept;
};
constexpr size_t kCarrierBindingMaxBytes = 12 * 1024;
// 纯形状/派生路径校验与 canonical 编解码；无目录、ACL、token、bootstrap 或 Known Folder I/O。
bool validate_carrier_binding(const CarrierBinding &binding);
bool encode_carrier_binding(const CarrierBinding &binding, std::vector<uint8_t> *out);
bool decode_carrier_binding(const std::vector<uint8_t> &bytes, CarrierBinding *out);
// absent 明确表示 legacy；present 必须完整，且与记录中的用户/mount/path/leaf identity 一致。
bool carrier_binding_matches(const std::optional<CarrierBinding> &binding,
    const std::vector<uint8_t> &user_sid, const fastfs_mount_id &mount,
    const std::wstring &path, const MountDirectoryIdentity &directory);

} // namespace fastfs::manager
