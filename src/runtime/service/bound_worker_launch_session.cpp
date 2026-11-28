#include "bound_worker_launch_session.h"

#include <cstring>

namespace fastfs::service {
namespace {

std::unique_ptr<BoundWorkerLaunchSession> fail_create(
    BoundWorkerLaunchFailure *failure,
    fastfs_status_t status,
    const char *stage,
    const std::string &detail = {}) noexcept
{
    if (failure != nullptr) {
        failure->status = status;
        failure->stage = stage;
        try {
            failure->detail = detail;
        } catch (...) {
            failure->detail.clear();
        }
    }
    return nullptr;
}

CarrierUserFactsIssueOutcome make_invalidated_outcome() noexcept
{
    CarrierUserFactsIssueOutcome out;
    out.status = FASTFS_STATUS_ACCESS_DENIED;
    out.stage = "launch-session-invalidated";
    fastfs_service_carrier_user_facts_reply_init(&out.reply_header);
    out.reply_header.status = FASTFS_STATUS_ACCESS_DENIED;
    try {
        out.reply_bytes.resize(sizeof(out.reply_header));
        std::memcpy(out.reply_bytes.data(), &out.reply_header, sizeof(out.reply_header));
    } catch (...) {
        out.reply_bytes.clear();
    }
    return out;
}

bool matches_installed_operation(
    const BoundMountOperationCoordinator &coordinator,
    const BoundMountOperation &accepted)
{
    const auto snapshot = coordinator.table_snapshot();
    const auto &acc_op = accepted.operation;
    for (const auto &entry : snapshot) {
        const auto *bound = std::get_if<BoundMountOperation>(&entry);
        if (bound == nullptr) continue;
        const auto &cur = bound->operation;
        if (!fastfs_request_key_equal(&cur.request_key, &acc_op.request_key)) continue;
        return cur.intent_digest == acc_op.intent_digest &&
               cur.record_revision == acc_op.record_revision &&
               cur.phase == acc_op.phase &&
               fastfs_runtime_id_equal(&cur.target_definition.mount_id,
                                       &acc_op.target_definition.mount_id) &&
               fastfs_runtime_id_equal(&cur.worker_id, &acc_op.worker_id) &&
               bound->binding == accepted.binding;
    }
    return false;
}

} // namespace

struct BoundWorkerLaunchSession::Impl final {
    const BoundMountOperationCoordinator *coordinator = nullptr;
    fastfs_request_key request_key{};
    worker::BoundMountWorkerPlan plan;
    std::vector<uint8_t> canonical_plan_bytes;
    std::array<uint8_t, 32> target_definition_digest{};
    std::array<uint8_t, 32> plan_digest{};
    std::unique_ptr<CarrierUserFactsServiceIssuer> issuer;
    std::atomic<bool> invalidated{false};
};

BoundWorkerLaunchSession::BoundWorkerLaunchSession(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl))
{
}

BoundWorkerLaunchSession::~BoundWorkerLaunchSession() = default;

std::unique_ptr<BoundWorkerLaunchSession> BoundWorkerLaunchSession::create(
    std::shared_ptr<const ServiceSecurityRegistry> security_registry,
    const BoundMountOperationCoordinator *coordinator,
    const BoundMountOperation &accepted_operation,
    const PeerIdentity &expected_worker_peer,
    const BoundWorkerLaunchSessionOptions &options,
    BoundWorkerLaunchFailure *failure) noexcept
try {
    if (failure != nullptr) *failure = BoundWorkerLaunchFailure{};
    if (!options.enabled) {
        return fail_create(failure, FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (!security_registry || coordinator == nullptr) {
        return fail_create(failure, FASTFS_STATUS_INVALID_ARGUMENT, "invalid-dependencies");
    }
    if (!expected_worker_peer.is_valid()) {
        return fail_create(failure, FASTFS_STATUS_INVALID_ARGUMENT, "invalid-worker-peer");
    }

    BoundAdmissionContextFailure adm_fail;
    if (!coordinator->is_admission_context_live(accepted_operation.operation.request_key, &adm_fail)) {
        return fail_create(failure, FASTFS_STATUS_ACCESS_DENIED, "admission-not-live", adm_fail.detail);
    }

    if (!matches_installed_operation(*coordinator, accepted_operation)) {
        return fail_create(failure, FASTFS_STATUS_ALREADY_EXISTS, "operation-not-in-table");
    }

    BoundMountWorkerPlanBuildResult built;
    fastfs_status_t build_status = FASTFS_STATUS_INTERNAL;
    std::string build_error;
    if (!build_bound_mount_worker_plan(accepted_operation, &built, &build_status, &build_error, {true})) {
        return fail_create(failure,
                           build_status == FASTFS_STATUS_OK ? FASTFS_STATUS_INVALID_DATA : build_status,
                           "plan-build-failed",
                           build_error);
    }

    CarrierUserFactsLaunchBinding lb;
    lb.operation = accepted_operation;
    lb.plan = built.plan;
    lb.canonical_plan_bytes = built.canonical_plan_bytes;
    lb.target_definition_digest = built.target_definition_digest;
    lb.expected_worker_peer = expected_worker_peer;

    auto issuer = std::make_unique<CarrierUserFactsServiceIssuer>(
        std::move(security_registry),
        coordinator,
        std::move(lb),
        CarrierUserFactsIssuerOptions{true});

    if (!coordinator->is_admission_context_live(accepted_operation.operation.request_key, &adm_fail)) {
        return fail_create(failure, FASTFS_STATUS_ACCESS_DENIED, "admission-not-live", adm_fail.detail);
    }

    auto impl = std::make_unique<Impl>();
    impl->coordinator = coordinator;
    impl->request_key = accepted_operation.operation.request_key;
    impl->plan = std::move(built.plan);
    impl->canonical_plan_bytes = std::move(built.canonical_plan_bytes);
    impl->target_definition_digest = built.target_definition_digest;
    impl->plan_digest = built.plan_digest;
    impl->issuer = std::move(issuer);

    if (failure != nullptr) {
        failure->status = FASTFS_STATUS_OK;
        failure->stage = "ok";
        failure->detail.clear();
    }
    return std::unique_ptr<BoundWorkerLaunchSession>(new BoundWorkerLaunchSession(std::move(impl)));
} catch (const std::bad_alloc &) {
    return fail_create(failure, FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    return fail_create(failure, FASTFS_STATUS_INTERNAL, "exception");
}

const worker::BoundMountWorkerPlan &BoundWorkerLaunchSession::plan() const noexcept
{
    return impl_->plan;
}

const std::vector<uint8_t> &BoundWorkerLaunchSession::canonical_plan_bytes() const noexcept
{
    return impl_->canonical_plan_bytes;
}

const std::array<uint8_t, 32> &BoundWorkerLaunchSession::target_definition_digest() const noexcept
{
    return impl_->target_definition_digest;
}

const std::array<uint8_t, 32> &BoundWorkerLaunchSession::plan_digest() const noexcept
{
    return impl_->plan_digest;
}

CarrierUserFactsIssueOutcome BoundWorkerLaunchSession::handle_facts_request(
    HANDLE worker_pipe,
    const std::vector<uint8_t> &wire_request) noexcept
{
    if (impl_->invalidated.load(std::memory_order_acquire)) {
        return make_invalidated_outcome();
    }
    auto outcome = impl_->issuer->issue_reply(worker_pipe, wire_request);
    if (impl_->invalidated.load(std::memory_order_acquire)) {
        return make_invalidated_outcome();
    }
    return outcome;
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
CarrierUserFactsIssueOutcome BoundWorkerLaunchSession::handle_facts_request_fixture(
    HANDLE worker_pipe,
    const std::vector<uint8_t> &wire_request) noexcept
{
    if (impl_->invalidated.load(std::memory_order_acquire)) {
        return make_invalidated_outcome();
    }
    auto outcome = impl_->issuer->issue_reply_fixture(worker_pipe, wire_request);
    if (impl_->invalidated.load(std::memory_order_acquire)) {
        return make_invalidated_outcome();
    }
    return outcome;
}
#endif

bool BoundWorkerLaunchSession::is_admission_live(BoundAdmissionContextFailure *failure) const noexcept
{
    if (impl_->invalidated.load(std::memory_order_acquire)) {
        if (failure != nullptr) {
            *failure = {};
            failure->error = ERROR_ACCESS_DENIED;
            failure->stage = "launch-session-invalidated";
        }
        return false;
    }
    return impl_->coordinator->is_admission_context_live(impl_->request_key, failure);
}

void BoundWorkerLaunchSession::invalidate() noexcept
{
    impl_->invalidated.store(true, std::memory_order_release);
}

} // namespace fastfs::service
