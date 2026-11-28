#ifndef FASTFS_BOUND_WORKER_LAUNCH_SESSION_H
#define FASTFS_BOUND_WORKER_LAUNCH_SESSION_H

#include "bound_mount_worker_plan_builder.h"
#include "carrier_user_facts_exchange.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace fastfs::service {

struct BoundWorkerLaunchSessionOptions final {
    bool enabled = false;
};

struct BoundWorkerLaunchFailure final {
    fastfs_status_t status = FASTFS_STATUS_UNSUPPORTED;
    const char *stage = "disabled";
    std::string detail;
};

/* FA07.39 Service 侧受绑启动会话候选编排（默认关闭）：
 * 将表内 BoundMountOperationCoordinator 活准入 + 受绑 v11/v12 plan 推导 +
 * CarrierUserFactsServiceIssuer 绑定在单个不可拷贝/移动的启动会话对象上。
 * 未接入产品 ServicePipeServer 或 ServiceHost 启动器。 */
class BoundWorkerLaunchSession final {
public:
    ~BoundWorkerLaunchSession();

    BoundWorkerLaunchSession(const BoundWorkerLaunchSession &) = delete;
    BoundWorkerLaunchSession &operator=(const BoundWorkerLaunchSession &) = delete;
    BoundWorkerLaunchSession(BoundWorkerLaunchSession &&) = delete;
    BoundWorkerLaunchSession &operator=(BoundWorkerLaunchSession &&) = delete;

    static std::unique_ptr<BoundWorkerLaunchSession> create(
        std::shared_ptr<const ServiceSecurityRegistry> security_registry,
        const BoundMountOperationCoordinator *coordinator,
        const BoundMountOperation &accepted_operation,
        const PeerIdentity &expected_worker_peer,
        const BoundWorkerLaunchSessionOptions &options = {},
        BoundWorkerLaunchFailure *failure = nullptr) noexcept;

    const worker::BoundMountWorkerPlan &plan() const noexcept;
    const std::vector<uint8_t> &canonical_plan_bytes() const noexcept;
    const std::array<uint8_t, 32> &target_definition_digest() const noexcept;
    const std::array<uint8_t, 32> &plan_digest() const noexcept;

    CarrierUserFactsIssueOutcome handle_facts_request(
        HANDLE worker_pipe,
        const std::vector<uint8_t> &wire_request) noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    CarrierUserFactsIssueOutcome handle_facts_request_fixture(
        HANDLE worker_pipe,
        const std::vector<uint8_t> &wire_request) noexcept;
#endif

    bool is_admission_live(BoundAdmissionContextFailure *failure = nullptr) const noexcept;
    void invalidate() noexcept;

private:
    struct Impl;
    explicit BoundWorkerLaunchSession(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

} // namespace fastfs::service

#endif /* FASTFS_BOUND_WORKER_LAUNCH_SESSION_H */
