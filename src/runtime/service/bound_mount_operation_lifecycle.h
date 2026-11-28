#ifndef FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_H
#define FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_H

#include "bound_mount_operation_coordinator.h"
#include "bound_mount_operation_lifecycle_protocol.h"
#include "bound_worker_launch_session.h"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace fastfs::service {

struct BoundMountOperationLifecycleWireOptions final {
    bool enabled = false;
};

/* 默认关闭：规范编码 CarrierBinding 并计算 SHA-256 摘要；失败清零输出。 */
bool compute_carrier_binding_digest(
    const manager::CarrierBinding &binding,
    std::array<uint8_t, 32> *out,
    const BoundMountOperationLifecycleWireOptions &options = {}) noexcept;

bool encode_bound_mount_operation_ref_request(
    const fastfs_service_bound_mount_operation_ref_request &request,
    std::vector<uint8_t> *out,
    const BoundMountOperationLifecycleWireOptions &options = {});

bool decode_bound_mount_operation_ref_request(
    const std::vector<uint8_t> &payload,
    fastfs_service_bound_mount_operation_ref_request *out,
    const BoundMountOperationLifecycleWireOptions &options = {});

bool encode_bound_mount_operation_lifecycle_reply(
    const fastfs_service_bound_mount_operation_lifecycle_reply &reply,
    std::vector<uint8_t> *out,
    const BoundMountOperationLifecycleWireOptions &options = {});

bool decode_bound_mount_operation_lifecycle_reply(
    const std::vector<uint8_t> &payload,
    fastfs_service_bound_mount_operation_lifecycle_reply *out,
    const BoundMountOperationLifecycleWireOptions &options = {});

bool encode_bound_mount_operation_terminal_reply(
    const fastfs_service_bound_mount_operation_terminal_reply &reply,
    std::vector<uint8_t> *out,
    const BoundMountOperationLifecycleWireOptions &options = {});

bool decode_bound_mount_operation_terminal_reply(
    const std::vector<uint8_t> &payload,
    fastfs_service_bound_mount_operation_terminal_reply *out,
    const BoundMountOperationLifecycleWireOptions &options = {});

enum class BoundTerminalDecisionReason : uint32_t {
    Eligible = 0,
    ProjectionUnavailable = 1,
    StaleEpoch = 2,
    NotTerminal = 3,
    RevisionMismatch = 4,
    BindingReferenceMismatch = 5,
    ProofIncomplete = 6,
};

struct BoundMountReleaseProof final {
    bool worker_exited = false;
    bool claim_released = false;
    bool owner_joined = false;
    bool frontend_stopped = false;
    bool directory_retained = false;
    bool binding_verified = false;

    bool complete() const noexcept
    {
        return worker_exited && claim_released && owner_joined &&
               frontend_stopped && directory_retained && binding_verified;
    }
};

struct BoundTerminalDecisionFacts final {
    bool projection_available = false;
    fastfs_service_bound_mount_operation_terminal_reply reply{};
    fastfs_request_key expected_request_key{};
    fastfs_mount_id expected_mount_id{};
    std::array<uint8_t, 32> expected_intent_digest{};
    std::array<uint8_t, 32> expected_target_definition_digest{};
    std::array<uint8_t, 32> expected_binding_digest{};
    bool admission_revision_known = false;
    uint64_t admitted_revision = 0;
    bool observation_revision_known = false;
    uint64_t observed_revision = 0;
    bool frontend_stopped = false;
    bool directory_retained = false;
};

struct BoundTerminalDecision final {
    BoundTerminalDecisionReason reason = BoundTerminalDecisionReason::ProjectionUnavailable;
    BoundMountReleaseProof proof;

    bool eligible() const noexcept
    {
        return reason == BoundTerminalDecisionReason::Eligible;
    }
};

/* FA07.40 纯函数 v2 受绑五项释放证明 + 三重绑定引用决策（绝不做部分填写）。 */
BoundTerminalDecision decide_bound_mount_terminal(const BoundTerminalDecisionFacts &facts) noexcept;
const char *bound_terminal_decision_reason_text(BoundTerminalDecisionReason reason) noexcept;

struct BoundMountOperationLifecycleOptions final {
    bool enabled = false;
};

struct BoundMountOperationLifecycleOutcome final {
    fastfs_status_t status = FASTFS_STATUS_UNSUPPORTED;
    const char *stage = "disabled";
    std::string detail;
    fastfs_service_bound_mount_operation_lifecycle_reply reply{};
    std::vector<uint8_t> reply_bytes;
};

struct BoundMountOperationTerminalOutcome final {
    fastfs_status_t status = FASTFS_STATUS_UNSUPPORTED;
    const char *stage = "disabled";
    std::string detail;
    fastfs_service_bound_mount_operation_terminal_reply reply{};
    std::vector<uint8_t> reply_bytes;
};

/* FA07.40 受绑操作生命周期协同扩展（默认关闭）：
 * 围绕 BoundMountOperationCoordinator 跟踪受绑 Worker 阶段推进、LaunchSession 失效与
 * 精确死亡证明，响应 STATUS / CANCEL / REMOVE / TERMINAL 请求。未接入产品 PipeServer。 */
class BoundMountOperationLifecycleCoordinator final {
public:
    BoundMountOperationLifecycleCoordinator(
        std::shared_ptr<const ServiceSecurityRegistry> registry = {},
        BoundMountOperationCoordinator *coordinator = nullptr,
        const BoundMountOperationLifecycleOptions &options = {}) noexcept;
    ~BoundMountOperationLifecycleCoordinator();

    BoundMountOperationLifecycleCoordinator(const BoundMountOperationLifecycleCoordinator &) = delete;
    BoundMountOperationLifecycleCoordinator &operator=(
        const BoundMountOperationLifecycleCoordinator &) = delete;

    bool attach_launch_session(
        const fastfs_request_key &key,
        BoundWorkerLaunchSession *session,
        const PeerIdentity &worker_peer,
        std::string *error = nullptr) noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    bool attach_launch_session_fixture(
        const fastfs_request_key &key,
        BoundWorkerLaunchSession *session,
        const RegistrationLease &worker_lease,
        const PeerIdentity &worker_peer,
        std::string *error = nullptr) noexcept;
#endif

    bool mark_worker_ready(
        const fastfs_request_key &key,
        std::string *error = nullptr) noexcept;

    bool mark_worker_failed(
        const fastfs_request_key &key,
        std::string *error = nullptr) noexcept;

    BoundMountOperationLifecycleOutcome handle_status_wire(
        HANDLE manager_pipe,
        const RegistrationLease &lease,
        const std::vector<uint8_t> &wire_request) noexcept;

    BoundMountOperationLifecycleOutcome handle_cancel_wire(
        HANDLE manager_pipe,
        const RegistrationLease &lease,
        const std::vector<uint8_t> &wire_request) noexcept;

    BoundMountOperationLifecycleOutcome handle_remove_wire(
        HANDLE manager_pipe,
        const RegistrationLease &lease,
        const std::vector<uint8_t> &wire_request,
        uint64_t current_service_epoch,
        HANDLE observed_worker_process = nullptr) noexcept;

    BoundMountOperationTerminalOutcome handle_terminal_wire(
        HANDLE manager_pipe,
        const RegistrationLease &lease,
        const std::vector<uint8_t> &wire_request,
        uint64_t current_service_epoch,
        HANDLE observed_worker_process = nullptr) noexcept;

private:
    struct RequestKeyLess final {
        bool operator()(const fastfs_request_key &a, const fastfs_request_key &b) const noexcept;
    };

    struct TrackedEntry final {
        BoundMountOperation op;
        std::array<uint8_t, 32> target_definition_digest{};
        std::array<uint8_t, 32> binding_digest{};
        BoundWorkerLaunchSession *launch_session = nullptr;
        PeerIdentity worker_peer;
        bool has_worker = false;
        bool launch_failed = false;
        bool owner_released = false;
        bool claim_released = false;
        uint32_t last_worker_observation = FASTFS_OPERATION_WORKER_UNKNOWN;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        bool fixture_worker = false;
        RegistrationLease fixture_worker_lease;
#endif
    };

    void sync_table_locked();
    TrackedEntry *find_authorized_entry_locked(
        const fastfs_service_bound_mount_operation_ref_request &req,
        const PeerIdentity &manager_peer,
        fastfs_status_t *error_status,
        const char **error_stage);
    bool is_worker_registration_live_locked(const TrackedEntry &entry) const noexcept;
    uint32_t observe_worker_handle(
        const TrackedEntry &entry,
        HANDLE observed_worker_process) const noexcept;
    bool attach_impl(
        const fastfs_request_key &key,
        BoundWorkerLaunchSession *session,
        const PeerIdentity &worker_peer,
        bool fixture_mode,
        const RegistrationLease *fixture_lease,
        std::string *error) noexcept;

    const bool enabled_;
    const std::shared_ptr<const ServiceSecurityRegistry> registry_;
    BoundMountOperationCoordinator *const coordinator_;
    mutable std::mutex mutex_;
    std::map<fastfs_request_key, TrackedEntry, RequestKeyLess> entries_;
};

} // namespace fastfs::service

#endif /* FASTFS_BOUND_MOUNT_OPERATION_LIFECYCLE_H */
