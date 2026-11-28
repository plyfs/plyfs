#pragma once

#include "../../contracts/fastfs_runtime_contract.h"
#include <windows.h>
#include <string>
#include <vector>

namespace fastfs::security {

constexpr uint32_t kCarrierNamespaceVersion = 2;
enum class CarrierNamespaceRole { MachineAnchor, UserControl, Leaf, InstallationParent };

// 纯文本规则，供版本化记录复用；不是 OS canonical path/对象或身份验证。
bool normalize_carrier_namespace_path(const std::wstring &input, std::wstring *out);

// 候选规划，不是 caller 认证、namespace admission 或 provider-ready 证明。
struct CarrierNamespacePathPlan final {
    uint32_t version = 0;
    std::wstring anchor, user_root, mount_root, leaf;
    std::wstring user_sid, provider_sid;
    fastfs_mount_id mount_id{};
    fastfs_mount_directory_identity_v1 anchor_identity{};
};

// 纯描述符策略：SID 必须来自可信调用者；本模块不认证 pipe peer，不应用 ACL。
bool build_carrier_namespace_security(CarrierNamespaceRole role,
    const std::wstring &user_sid, const std::wstring &provider_sid,
    std::vector<unsigned char> *descriptor, std::string *error);
// descriptor 必须为有效内存中的 Windows SD，不接受 wire 字节或不可信指针。
bool validate_carrier_namespace_security(CarrierNamespaceRole role,
    const std::wstring &user_sid, const std::wstring &provider_sid,
    PSECURITY_DESCRIPTOR descriptor, std::string *error);

// 只读 pin/规划基础。没有创建、修复、接管、令牌或特权操作。
// open() 只证明当前进程可达且 identity 匹配，不证明 Service/bootstrap 身份。
class CarrierNamespaceAnchor final {
public:
    CarrierNamespaceAnchor() = default;
    ~CarrierNamespaceAnchor();
    CarrierNamespaceAnchor(const CarrierNamespaceAnchor &) = delete;
    CarrierNamespaceAnchor &operator=(const CarrierNamespaceAnchor &) = delete;
    bool open(const std::wstring &path,
              const fastfs_mount_directory_identity_v1 &expected,
              std::string *error);
    void reset() noexcept;
    bool plan(const std::wstring &authenticated_user_sid,
              const std::wstring &provider_sid, uint32_t version,
              const fastfs_mount_id &mount_id, CarrierNamespacePathPlan *out,
              std::string *error) const;
    // expected SID 由调用方另行提供，不信任回传 plan 中的 SID/path/identity。
    // 成功也仅证明 anchor 当前对象策略，不证明子目录/内容或真实 provider 准入。
    bool validate_anchor(const CarrierNamespacePathPlan &plan,
                         const std::wstring &authenticated_user_sid,
                         const std::wstring &provider_sid,
                         std::string *error) const;
    // 复核当前 pinned 对象的 identity 和角色策略；不证明 bootstrap 记录来源或 provider 身份。
    bool validate_object(CarrierNamespaceRole role, const std::wstring &user_sid,
                         const std::wstring &provider_sid, std::string *error) const;
private:
    std::wstring path_;
    fastfs_mount_directory_identity_v1 identity_{};
    std::vector<HANDLE> handles_;
};

} // namespace fastfs::security
