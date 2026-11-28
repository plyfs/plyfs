#pragma once

#include "carrier_namespace.h"
#include <optional>

namespace fastfs::security {

enum class CarrierBootstrapDomain : uint32_t { Production = 1, Fixture = 2 };
enum class CarrierBootstrapLayer : uint32_t { InstallationParent = 1, MachineAnchor = 2, UserRoot = 3, MountControl = 4 };
struct CarrierBootstrapRecord final {
    uint32_t schema_version = 1, namespace_version = 2, role_policy_version = 1;
    CarrierBootstrapDomain domain = CarrierBootstrapDomain::Production;
    CarrierBootstrapLayer layer = CarrierBootstrapLayer::InstallationParent;
    fastfs_runtime_id installation_config_id{}, bootstrap_id{};
    std::wstring installation_parent, object_path, user_sid, provider_sid;
    fastfs_mount_directory_identity_v1 parent_identity{}, object_identity{};
};
constexpr size_t kCarrierBootstrapRecordMaxBytes = 16 * 1024;
// 调用者显式指定独立 domain；不从记录字节选择信任域，不认证 config/provider 来源。
bool encode_carrier_bootstrap_record(const CarrierBootstrapRecord &record, std::vector<uint8_t> *out);
bool decode_carrier_bootstrap_record(CarrierBootstrapDomain expected_domain,
    const std::vector<uint8_t> &bytes, CarrierBootstrapRecord *out);
bool carrier_bootstrap_parent_matches(const CarrierBootstrapRecord &child, const CarrierBootstrapRecord &parent);

enum class CarrierBootstrapObjectState { Missing, Verified, Unavailable };
enum class CarrierBootstrapDecision { RejectPreserve, CreateMissing, ReopenRecorded };
// 纯决策，Verified 必须由调用者在持有父链 pin 时验证，不能用 path/record 自报替代 OS 事实。
// nullopt 是记录不存在；空/截断/不可读记录应传 present empty，必须拒绝。
// CreateMissing 的 intent 必须没有 object_identity；已知旧 identity 不能在双缺失时被重建。
// 其余字段与可信父级事实仍须完整。
CarrierBootstrapDecision decide_carrier_bootstrap(const CarrierBootstrapRecord &intent,
    CarrierBootstrapObjectState object, const std::optional<std::vector<uint8_t>> &record);

// 只读角色/identity/pin 事实，不认证用户 journal、记录来源、Service 或安装配置 authority。
// 只接受 Production domain；fixture 不能进入该路径。无创建、修复、令牌或特权操作。
class CarrierBootstrapObjectPin final {
public:
    bool open(const CarrierBootstrapRecord &record, std::string *error);
    void reset() noexcept { object_.reset(); }
private:
    CarrierNamespaceAnchor object_;
};
} // namespace fastfs::security
