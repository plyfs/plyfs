#pragma once

#include "bound_mount_plan_codec.h"
#include "../security/mount_policy.h"
#include "../security/worker_carrier_bootstrap_readonly.h"
#include "../service/carrier_user_facts_exchange.h"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fastfs::worker {

struct WorkerCarrierBindingAuditOptions final {
    bool enabled = false;
    std::optional<security::ReparsePolicy> reparse;
};

struct WorkerCarrierBindingAuditFailure final {
    fastfs_status_t status = FASTFS_STATUS_UNSUPPORTED;
    DWORD win32_error = ERROR_SUCCESS;
    const char *stage = "disabled";
    std::string detail;
};

struct WorkerCarrierBindingAuditSnapshot final {
    security::CarrierBootstrapDomain domain = security::CarrierBootstrapDomain::Production;
    manager::CarrierBinding binding;
    fastfs_request_key request_key{};
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    uint64_t service_epoch = 0;
    uint64_t record_revision = 0;
    std::array<uint8_t, 32> intent_digest{};
    std::array<uint8_t, 32> target_definition_digest{};
    std::array<uint8_t, 32> plan_digest{};
    DWORD server_pid = 0;
    uint64_t server_creation_time = 0;
    size_t scanned_entries = 0;
};

// FA07.38：Worker 侧独立默认关闭的 v2 载体审计器。
// 仅消费来自 CarrierUserFactsWorkerVerifier 的私有 VerifiedCarrierUserFacts
// 与 WorkerCarrierBootstrapReadonly；单线程使用，不改变既有 CarrierBindingAudit
// token 契约，不接 MountWorkerHost 启动队列或前端 READY 发布路径。
class WorkerCarrierBindingAudit final {
public:
    WorkerCarrierBindingAudit();
    ~WorkerCarrierBindingAudit();

    WorkerCarrierBindingAudit(const WorkerCarrierBindingAudit &) = delete;
    WorkerCarrierBindingAudit &operator=(const WorkerCarrierBindingAudit &) = delete;

    fastfs_status_t open(
        const BoundMountWorkerPlan &plan,
        const std::vector<uint8_t> &canonical_plan_bytes,
        std::unique_ptr<service::VerifiedCarrierUserFacts> verified_facts,
        const WorkerCarrierBindingAuditOptions &options = {},
        WorkerCarrierBindingAuditFailure *failure = nullptr) noexcept;

    // 边界复核必须传入新的在线 VerifiedCarrierUserFacts；连续性核对后重读 4 层只读记录并新开
    // ReadonlyMountRoot 递归内容扫描。在线不可信则永久锁闭；仅本地漂移则保留本地 pin 供修正后恢复。
    fastfs_status_t revalidate(
        std::unique_ptr<service::VerifiedCarrierUserFacts> refreshed_facts,
        WorkerCarrierBindingAuditFailure *failure = nullptr) noexcept;

    bool can_activate_frontend(WorkerCarrierBindingAuditFailure *failure = nullptr) noexcept;
    void notify_online_trust_lost() noexcept;

    const WorkerCarrierBindingAuditSnapshot *snapshot() const noexcept;
    void reset() noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    fastfs_status_t open_fixture(
        const std::wstring &root,
        const BoundMountWorkerPlan &plan,
        const std::vector<uint8_t> &canonical_plan_bytes,
        std::unique_ptr<service::VerifiedCarrierUserFacts> verified_facts,
        const WorkerCarrierBindingAuditOptions &options = {},
        WorkerCarrierBindingAuditFailure *failure = nullptr) noexcept;
#endif

private:
    fastfs_status_t open_impl(
        security::CarrierBootstrapDomain domain,
        const std::wstring &fixture_root,
        const BoundMountWorkerPlan &plan,
        const std::vector<uint8_t> &canonical_plan_bytes,
        std::unique_ptr<service::VerifiedCarrierUserFacts> verified_facts,
        const WorkerCarrierBindingAuditOptions &options,
        WorkerCarrierBindingAuditFailure *failure) noexcept;

    struct State;
    std::unique_ptr<State> state_;
};

} // namespace fastfs::worker
