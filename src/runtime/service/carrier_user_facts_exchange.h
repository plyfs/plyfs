#ifndef FASTFS_CARRIER_USER_FACTS_EXCHANGE_H
#define FASTFS_CARRIER_USER_FACTS_EXCHANGE_H

#include "bound_mount_operation_coordinator.h"
#include "carrier_user_facts_protocol.h"
#include "../worker/bound_mount_plan_codec.h"

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace fastfs::service {

struct CarrierUserFactsWireOptions final {
    bool enabled = false;
};

struct CarrierUserFactsDecodedReply final {
    fastfs_service_carrier_user_facts_reply header{};
    manager::CarrierBinding binding;
    UserAdmissionFacts user_facts;
};

/* 默认关闭、无副作用的在线 carrier-user-facts v1 请求/回复编解码。 */
bool encode_carrier_user_facts_request(
    const fastfs_service_carrier_user_facts_request &request,
    std::vector<uint8_t> *out,
    const CarrierUserFactsWireOptions &options = {});

bool decode_carrier_user_facts_request(
    const std::vector<uint8_t> &payload,
    fastfs_service_carrier_user_facts_request *out,
    const CarrierUserFactsWireOptions &options = {});

bool encode_carrier_user_facts_reply(
    const fastfs_service_carrier_user_facts_reply &header,
    const manager::CarrierBinding &binding,
    const UserAdmissionFacts &user_facts,
    std::vector<uint8_t> *out,
    const CarrierUserFactsWireOptions &options = {});

bool decode_carrier_user_facts_reply(
    const std::vector<uint8_t> &payload,
    CarrierUserFactsDecodedReply *out,
    const CarrierUserFactsWireOptions &options = {});

struct CarrierUserFactsFailure final {
    DWORD error = ERROR_SUCCESS;
    const char *stage = "disabled";
    std::string detail;
};

struct CarrierUserFactsIssuerOptions final {
    bool enabled = false;
};

/* Service 为本次受绑启动构造的不可变绑定快照；回复严格来自本地保留操作/计划/摘要，绝不回显请求值。 */
struct CarrierUserFactsLaunchBinding final {
    BoundMountOperation operation;
    worker::BoundMountWorkerPlan plan;
    std::vector<uint8_t> canonical_plan_bytes;
    std::array<uint8_t, 32> target_definition_digest{};
    PeerIdentity expected_worker_peer;
};

struct CarrierUserFactsIssueOutcome final {
    fastfs_status_t status = FASTFS_STATUS_UNSUPPORTED;
    const char *stage = "disabled";
    std::string detail;
    fastfs_service_carrier_user_facts_reply reply_header{};
    std::vector<uint8_t> reply_bytes;
};

/* FA07.37 Service 侧默认关闭发证器：捕获实际 Worker pipe peer、核对活跃 Worker 注册、
 * 核对 BoundMountOperationCoordinator 关联的 BoundAdmissionContext 仍活跃、强制单次 nonce，
 * 并仅从 Service 自身保留的操作与 plan 摘要签发回复。未接入产品 ServicePipeServer。 */
class CarrierUserFactsServiceIssuer final {
public:
    CarrierUserFactsServiceIssuer(
        std::shared_ptr<const ServiceSecurityRegistry> security_registry,
        const BoundMountOperationCoordinator *coordinator,
        CarrierUserFactsLaunchBinding launch_binding,
        const CarrierUserFactsIssuerOptions &options = {}) noexcept;
    ~CarrierUserFactsServiceIssuer();

    CarrierUserFactsServiceIssuer(const CarrierUserFactsServiceIssuer &) = delete;
    CarrierUserFactsServiceIssuer &operator=(const CarrierUserFactsServiceIssuer &) = delete;

    CarrierUserFactsIssueOutcome issue_reply(
        HANDLE worker_pipe,
        const std::vector<uint8_t> &wire_request) noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    CarrierUserFactsIssueOutcome issue_reply_fixture(
        HANDLE worker_pipe,
        const std::vector<uint8_t> &wire_request) noexcept;
#endif

private:
    CarrierUserFactsIssueOutcome issue_reply_impl(
        HANDLE worker_pipe,
        const std::vector<uint8_t> &wire_request,
        bool require_service_owned_worker) noexcept;

    const bool enabled_;
    const std::shared_ptr<const ServiceSecurityRegistry> security_registry_;
    const BoundMountOperationCoordinator *const coordinator_;
    const CarrierUserFactsLaunchBinding launch_binding_;
    mutable std::mutex mutex_;
    std::vector<fastfs_runtime_id> consumed_nonces_;
};

class CarrierUserFactsWorkerVerifier;

/* 仅能由 CarrierUserFactsWorkerVerifier 在完整端点证明与关联校验通过后私有构造。
 * 不可默认构造、不可拷贝/移动、不可从持久化字段/POD/SID 自造。 */
class VerifiedCarrierUserFacts final {
public:
    ~VerifiedCarrierUserFacts();
    VerifiedCarrierUserFacts(const VerifiedCarrierUserFacts &) = delete;
    VerifiedCarrierUserFacts &operator=(const VerifiedCarrierUserFacts &) = delete;
    VerifiedCarrierUserFacts(VerifiedCarrierUserFacts &&) = delete;
    VerifiedCarrierUserFacts &operator=(VerifiedCarrierUserFacts &&) = delete;

    const manager::CarrierBinding &carrier_binding() const noexcept;
    const UserAdmissionFacts &user_admission_facts() const noexcept;
    const fastfs_request_key &request_key() const noexcept;
    const fastfs_mount_id &mount_id() const noexcept;
    const fastfs_worker_id &worker_id() const noexcept;
    uint64_t service_epoch() const noexcept;
    uint64_t record_revision() const noexcept;
    const std::array<uint8_t, 32> &intent_digest() const noexcept;
    const std::array<uint8_t, 32> &target_definition_digest() const noexcept;
    const std::array<uint8_t, 32> &plan_digest() const noexcept;
    DWORD server_pid() const noexcept;
    uint64_t server_creation_time() const noexcept;
    /* 借用句柄，仅 PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE 且不可继承；调用方不得关闭。 */
    HANDLE server_process_handle() const noexcept;

    bool is_current(CarrierUserFactsFailure *failure = nullptr) noexcept;
    void invalidate() noexcept;

private:
    friend class CarrierUserFactsWorkerVerifier;
    struct Impl;
    explicit VerifiedCarrierUserFacts(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

struct CarrierUserFactsVerifierOptions final {
    bool enabled = false;
};

/* Worker 侧默认关闭核验器：独立核对非本进程的真实 Service server 进程 HANDLE、
 * 重新计算本地规范 plan SHA-256 并比对回执、核对单调 revision、单次 nonce 与完整 binding。 */
class CarrierUserFactsWorkerVerifier final {
public:
    explicit CarrierUserFactsWorkerVerifier(
        const CarrierUserFactsVerifierOptions &options = {}) noexcept;
    ~CarrierUserFactsWorkerVerifier();

    CarrierUserFactsWorkerVerifier(const CarrierUserFactsWorkerVerifier &) = delete;
    CarrierUserFactsWorkerVerifier &operator=(const CarrierUserFactsWorkerVerifier &) = delete;

    std::unique_ptr<VerifiedCarrierUserFacts> verify_and_accept(
        HANDLE server_process,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const worker::BoundMountWorkerPlan &local_plan,
        const std::vector<uint8_t> &local_canonical_plan_bytes,
        const PeerIdentity &local_worker_peer,
        CarrierUserFactsFailure *failure = nullptr) noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    std::unique_ptr<VerifiedCarrierUserFacts> verify_and_accept_fixture(
        HANDLE server_process,
        const PeerIdentity &expected_server_peer,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const worker::BoundMountWorkerPlan &local_plan,
        const std::vector<uint8_t> &local_canonical_plan_bytes,
        const PeerIdentity &local_worker_peer,
        CarrierUserFactsFailure *failure = nullptr) noexcept;
#endif

private:
    std::unique_ptr<VerifiedCarrierUserFacts> verify_impl(
        HANDLE server_process,
        const PeerIdentity *expected_fixture_server,
        const fastfs_service_carrier_user_facts_request &sent_request,
        const std::vector<uint8_t> &wire_reply,
        const worker::BoundMountWorkerPlan &local_plan,
        const std::vector<uint8_t> &local_canonical_plan_bytes,
        const PeerIdentity &local_worker_peer,
        CarrierUserFactsFailure *failure) noexcept;

    const bool enabled_;
    mutable std::mutex mutex_;
    std::vector<fastfs_runtime_id> consumed_nonces_;
};

} // namespace fastfs::service

#endif /* FASTFS_CARRIER_USER_FACTS_EXCHANGE_H */
