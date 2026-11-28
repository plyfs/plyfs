#ifndef FASTFS_BOUND_WORKER_ACTIVATION_GATE_H
#define FASTFS_BOUND_WORKER_ACTIVATION_GATE_H

#include "bound_mount_plan_codec.h"
#include "worker_carrier_binding_audit.h"
#include "../service/carrier_user_facts_exchange.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fastfs::worker {

struct BoundWorkerActivationGateOptions final {
    bool enabled = false;
    std::optional<security::ReparsePolicy> reparse;
};

struct BoundWorkerActivationFailure final {
    fastfs_status_t status = FASTFS_STATUS_UNSUPPORTED;
    DWORD win32_error = ERROR_SUCCESS;
    const char *stage = "disabled";
    std::string detail;
};

/* FA07.39 Worker 侧受绑激活与边界复核门禁候选编排（默认关闭）：
 * 单线程封装 Worker 在线取证请求构造（含 fresh CSPRNG nonce）、CarrierUserFactsWorkerVerifier
 * 验证与 WorkerCarrierBindingAudit 持有/边界重扫。未接入 MountWorkerHost 或前端 READY。 */
class BoundWorkerActivationGate final {
public:
    explicit BoundWorkerActivationGate(
        const BoundWorkerActivationGateOptions &options = {});
    ~BoundWorkerActivationGate();

    BoundWorkerActivationGate(const BoundWorkerActivationGate &) = delete;
    BoundWorkerActivationGate &operator=(const BoundWorkerActivationGate &) = delete;

    bool prepare_facts_request(
        const std::vector<uint8_t> &canonical_plan_bytes,
        const fastfs_worker_id &worker_id,
        uint64_t service_epoch,
        const fastfs_runtime_id &registration_token,
        fastfs_service_carrier_user_facts_request *request_out,
        std::vector<uint8_t> *wire_request_out,
        BoundWorkerActivationFailure *failure = nullptr) noexcept;

    fastfs_status_t admit_for_activation(
        const std::vector<uint8_t> &canonical_plan_bytes,
        HANDLE server_process,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const service::PeerIdentity &local_worker_peer,
        BoundWorkerActivationFailure *failure = nullptr) noexcept;

    fastfs_status_t revalidate_boundary(
        HANDLE server_process,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const service::PeerIdentity &local_worker_peer,
        BoundWorkerActivationFailure *failure = nullptr) noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    fastfs_status_t admit_for_activation_fixture(
        const std::wstring &carrier_fixture_root,
        const std::vector<uint8_t> &canonical_plan_bytes,
        HANDLE server_process,
        const service::PeerIdentity &expected_server_peer,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const service::PeerIdentity &local_worker_peer,
        BoundWorkerActivationFailure *failure = nullptr) noexcept;

    fastfs_status_t revalidate_boundary_fixture(
        HANDLE server_process,
        const service::PeerIdentity &expected_server_peer,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const service::PeerIdentity &local_worker_peer,
        BoundWorkerActivationFailure *failure = nullptr) noexcept;
#endif

    bool can_activate_frontend(BoundWorkerActivationFailure *failure = nullptr) noexcept;
    void notify_control_disconnect() noexcept;

    const WorkerCarrierBindingAuditSnapshot *snapshot() const noexcept;
    const BoundMountWorkerPlan *loaded_plan() const noexcept;
    void reset() noexcept;

private:
    fastfs_status_t admit_impl(
        bool fixture,
        const std::wstring &fixture_root,
        const std::vector<uint8_t> &canonical_plan_bytes,
        HANDLE server_process,
        const service::PeerIdentity *expected_fixture_server,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const service::PeerIdentity &local_worker_peer,
        BoundWorkerActivationFailure *failure) noexcept;

    fastfs_status_t revalidate_impl(
        bool fixture,
        HANDLE server_process,
        const service::PeerIdentity *expected_fixture_server,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const service::PeerIdentity &local_worker_peer,
        BoundWorkerActivationFailure *failure) noexcept;

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace fastfs::worker

#endif /* FASTFS_BOUND_WORKER_ACTIVATION_GATE_H */
