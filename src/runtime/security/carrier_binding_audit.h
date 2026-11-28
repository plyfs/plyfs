#pragma once
#include "carrier_bootstrap.h"
#include "mount_policy.h"
#include "../manager/manager_carrier_binding.h"
#include <memory>

namespace fastfs::security {
struct CarrierBindingAuditOptions final {
    bool enabled = false;
    std::optional<ReparsePolicy> reparse;
};
struct CarrierBindingAuditSnapshot final {
    CarrierBootstrapDomain domain = CarrierBootstrapDomain::Production;
    manager::CarrierBinding binding;
    size_t scanned_entries = 0;
};
// 独立边界审计器；单线程使用，没有 Host/wire/default route。
// authenticated_user_token 须由上层从实际已认证 peer 取得；本层只查询/持有该 OS token，
// 不认证 pipe、Manager/Worker registration、epoch、source/options 或操作所有权。
// 生产入口无 root/provider/config 参数，要求当前实际固定 Service provider。
class CarrierBindingAudit final {
public:
    CarrierBindingAudit();
    ~CarrierBindingAudit();
    CarrierBindingAudit(const CarrierBindingAudit &) = delete;
    CarrierBindingAudit &operator=(const CarrierBindingAudit &) = delete;
    fastfs_status_t open(const manager::CarrierBinding &, const fastfs_mount_id &expected_mount,
        HANDLE authenticated_user_token, const CarrierBindingAuditOptions & = {}, std::string *error = nullptr);
    // 每次重查 provider、机器记录、五层绑定/角色和递归只读内容；失败使快照不可用但保留 pin。
    fastfs_status_t revalidate(std::string *error = nullptr);
    // 最近一次成功边界的缓存事实，不是 watcher/READY 或后续持续有效的证明。
    const CarrierBindingAuditSnapshot *snapshot() const noexcept;
    void reset() noexcept;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    // 独立测试域：只读 root 中现有 Fixture 记录，跳过真实 provider/写权限证明。
    fastfs_status_t open_fixture(const std::wstring &root, const manager::CarrierBinding &,
        const fastfs_mount_id &expected_mount, HANDLE authenticated_user_token,
        const CarrierBindingAuditOptions &, std::string *error = nullptr);
#endif
private:
    struct State;
    std::unique_ptr<State> state_;
};
} // namespace fastfs::security
