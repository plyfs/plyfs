#include "bound_worker_activation_gate.h"

#include <bcrypt.h>

namespace fastfs::worker {
namespace {

bool fail_bool(
    BoundWorkerActivationFailure *failure,
    fastfs_status_t status,
    const char *stage,
    const std::string &detail = {},
    DWORD win32_error = ERROR_SUCCESS) noexcept
{
    if (failure != nullptr) {
        failure->status = status;
        failure->win32_error = win32_error;
        failure->stage = stage;
        try {
            failure->detail = detail;
        } catch (...) {
            failure->detail.clear();
        }
    }
    return false;
}

fastfs_status_t fail_status(
    BoundWorkerActivationFailure *failure,
    fastfs_status_t status,
    const char *stage,
    const std::string &detail = {},
    DWORD win32_error = ERROR_SUCCESS) noexcept
{
    (void)fail_bool(failure, status, stage, detail, win32_error);
    return status;
}

bool generate_nonzero_nonce(fastfs_runtime_id *out) noexcept
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (BCryptGenRandom(nullptr, out->bytes, sizeof(out->bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
            fastfs_runtime_id_is_valid(out) &&
            !fastfs_runtime_id_is_zero(out)) {
            return true;
        }
    }
    fastfs_runtime_id_init(out);
    return false;
}

} // namespace

struct BoundWorkerActivationGate::Impl final {
    explicit Impl(const BoundWorkerActivationGateOptions &opts) noexcept
        : options(opts)
    {
        verifier.emplace(service::CarrierUserFactsVerifierOptions{opts.enabled});
    }

    const BoundWorkerActivationGateOptions options;
    std::optional<service::CarrierUserFactsWorkerVerifier> verifier;
    WorkerCarrierBindingAudit audit;
    BoundMountWorkerPlan loaded_plan;
    std::vector<uint8_t> canonical_plan_bytes;
    bool admitted = false;
};

BoundWorkerActivationGate::BoundWorkerActivationGate(
    const BoundWorkerActivationGateOptions &options)
    : impl_(std::make_unique<Impl>(options))
{
}

BoundWorkerActivationGate::~BoundWorkerActivationGate() = default;

bool BoundWorkerActivationGate::prepare_facts_request(
    const std::vector<uint8_t> &canonical_plan_bytes,
    const fastfs_worker_id &worker_id,
    uint64_t service_epoch,
    const fastfs_runtime_id &registration_token,
    fastfs_service_carrier_user_facts_request *request_out,
    std::vector<uint8_t> *wire_request_out,
    BoundWorkerActivationFailure *failure) noexcept
try {
    if (request_out != nullptr) fastfs_service_carrier_user_facts_request_init(request_out);
    if (wire_request_out != nullptr) wire_request_out->clear();
    if (failure != nullptr) *failure = BoundWorkerActivationFailure{};

    if (!impl_->options.enabled) {
        return fail_bool(failure, FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (request_out == nullptr || wire_request_out == nullptr) {
        return fail_bool(failure, FASTFS_STATUS_INVALID_ARGUMENT, "invalid-output");
    }
    if (!fastfs_runtime_id_is_valid(&worker_id) ||
        fastfs_runtime_id_is_zero(&worker_id) ||
        !fastfs_runtime_id_is_valid(&registration_token) ||
        fastfs_runtime_id_is_zero(&registration_token) ||
        service_epoch == 0) {
        return fail_bool(failure, FASTFS_STATUS_INVALID_ARGUMENT, "invalid-lease");
    }

    BoundMountWorkerPlan decoded;
    if (!decode_bound_mount_worker_plan(canonical_plan_bytes, &decoded, nullptr, {true})) {
        return fail_bool(failure, FASTFS_STATUS_INVALID_ARGUMENT, "plan-invalid");
    }
    if (!fastfs_runtime_id_equal(&decoded.inner_plan.worker_id, &worker_id)) {
        return fail_bool(failure, FASTFS_STATUS_ACCESS_DENIED, "worker-id-mismatch");
    }

    fastfs_runtime_id nonce{};
    if (!generate_nonzero_nonce(&nonce)) {
        return fail_bool(failure, FASTFS_STATUS_INTERNAL, "nonce-generation");
    }

    fastfs_service_carrier_user_facts_request req;
    fastfs_service_carrier_user_facts_request_init(&req);
    req.worker_id = worker_id;
    req.service_epoch = service_epoch;
    req.registration_token = registration_token;
    req.request_nonce = nonce;
    req.request_key = decoded.inner_plan.request_key;
    req.mount_id = decoded.inner_plan.mount_id;

    std::vector<uint8_t> wire;
    if (!service::encode_carrier_user_facts_request(req, &wire, {true})) {
        return fail_bool(failure, FASTFS_STATUS_INVALID_DATA, "request-wire-encode");
    }

    *request_out = req;
    wire_request_out->swap(wire);
    if (failure != nullptr) {
        failure->status = FASTFS_STATUS_OK;
        failure->win32_error = ERROR_SUCCESS;
        failure->stage = "ok";
        failure->detail.clear();
    }
    return true;
} catch (const std::bad_alloc &) {
    if (request_out != nullptr) fastfs_service_carrier_user_facts_request_init(request_out);
    if (wire_request_out != nullptr) wire_request_out->clear();
    return fail_bool(failure, FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    if (request_out != nullptr) fastfs_service_carrier_user_facts_request_init(request_out);
    if (wire_request_out != nullptr) wire_request_out->clear();
    return fail_bool(failure, FASTFS_STATUS_INTERNAL, "exception");
}

fastfs_status_t BoundWorkerActivationGate::admit_for_activation(
    const std::vector<uint8_t> &canonical_plan_bytes,
    HANDLE server_process,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const service::PeerIdentity &local_worker_peer,
    BoundWorkerActivationFailure *failure) noexcept
{
    return admit_impl(
        false, {}, canonical_plan_bytes, server_process, nullptr,
        sent_request, wire_reply, local_worker_peer, failure);
}

fastfs_status_t BoundWorkerActivationGate::revalidate_boundary(
    HANDLE server_process,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const service::PeerIdentity &local_worker_peer,
    BoundWorkerActivationFailure *failure) noexcept
{
    return revalidate_impl(
        false, server_process, nullptr,
        sent_request, wire_reply, local_worker_peer, failure);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
fastfs_status_t BoundWorkerActivationGate::admit_for_activation_fixture(
    const std::wstring &carrier_fixture_root,
    const std::vector<uint8_t> &canonical_plan_bytes,
    HANDLE server_process,
    const service::PeerIdentity &expected_server_peer,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const service::PeerIdentity &local_worker_peer,
    BoundWorkerActivationFailure *failure) noexcept
{
    return admit_impl(
        true, carrier_fixture_root, canonical_plan_bytes, server_process, &expected_server_peer,
        sent_request, wire_reply, local_worker_peer, failure);
}

fastfs_status_t BoundWorkerActivationGate::revalidate_boundary_fixture(
    HANDLE server_process,
    const service::PeerIdentity &expected_server_peer,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const service::PeerIdentity &local_worker_peer,
    BoundWorkerActivationFailure *failure) noexcept
{
    return revalidate_impl(
        true, server_process, &expected_server_peer,
        sent_request, wire_reply, local_worker_peer, failure);
}
#endif

fastfs_status_t BoundWorkerActivationGate::admit_impl(
    bool fixture,
    const std::wstring &fixture_root,
    const std::vector<uint8_t> &canonical_plan_bytes,
    HANDLE server_process,
    const service::PeerIdentity *expected_fixture_server,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const service::PeerIdentity &local_worker_peer,
    BoundWorkerActivationFailure *failure) noexcept
try {
    if (failure != nullptr) *failure = BoundWorkerActivationFailure{};
    if (!impl_->options.enabled) {
        return fail_status(failure, FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (impl_->admitted) {
        return fail_status(failure, FASTFS_STATUS_BUSY, "already-admitted");
    }

    BoundMountWorkerPlan decoded_plan;
    if (!decode_bound_mount_worker_plan(canonical_plan_bytes, &decoded_plan, nullptr, {true})) {
        return fail_status(failure, FASTFS_STATUS_INVALID_ARGUMENT, "plan-invalid");
    }
    std::vector<uint8_t> plan_bytes_copy = canonical_plan_bytes;

    service::CarrierUserFactsFailure facts_fail;
    std::unique_ptr<service::VerifiedCarrierUserFacts> verified;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (fixture) {
        if (expected_fixture_server == nullptr) {
            return fail_status(failure, FASTFS_STATUS_INVALID_ARGUMENT, "fixture-server-null");
        }
        verified = impl_->verifier->verify_and_accept_fixture(
            server_process, *expected_fixture_server, sent_request, wire_reply,
            decoded_plan, canonical_plan_bytes, local_worker_peer, &facts_fail);
    } else
#endif
    {
        (void)fixture;
        (void)expected_fixture_server;
        verified = impl_->verifier->verify_and_accept(
            server_process, sent_request, wire_reply,
            decoded_plan, canonical_plan_bytes, local_worker_peer, &facts_fail);
    }
    if (verified == nullptr) {
        return fail_status(
            failure, FASTFS_STATUS_ACCESS_DENIED,
            facts_fail.stage != nullptr ? facts_fail.stage : "verify-failed",
            facts_fail.detail, facts_fail.error);
    }

    WorkerCarrierBindingAuditFailure audit_fail;
    const WorkerCarrierBindingAuditOptions audit_opts{true, impl_->options.reparse};
    fastfs_status_t open_status = FASTFS_STATUS_INTERNAL;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (fixture) {
        open_status = impl_->audit.open_fixture(
            fixture_root, decoded_plan, canonical_plan_bytes, std::move(verified), audit_opts, &audit_fail);
    } else
#endif
    {
        (void)fixture_root;
        open_status = impl_->audit.open(
            decoded_plan, canonical_plan_bytes, std::move(verified), audit_opts, &audit_fail);
    }
    if (open_status != FASTFS_STATUS_OK) {
        return fail_status(
            failure, open_status,
            audit_fail.stage != nullptr ? audit_fail.stage : "audit-open-failed",
            audit_fail.detail, audit_fail.win32_error);
    }

    impl_->loaded_plan = std::move(decoded_plan);
    impl_->canonical_plan_bytes = std::move(plan_bytes_copy);
    impl_->admitted = true;
    if (failure != nullptr) {
        failure->status = FASTFS_STATUS_OK;
        failure->win32_error = ERROR_SUCCESS;
        failure->stage = "ok";
        failure->detail.clear();
    }
    return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    return fail_status(failure, FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    return fail_status(failure, FASTFS_STATUS_INTERNAL, "exception");
}

fastfs_status_t BoundWorkerActivationGate::revalidate_impl(
    bool fixture,
    HANDLE server_process,
    const service::PeerIdentity *expected_fixture_server,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const service::PeerIdentity &local_worker_peer,
    BoundWorkerActivationFailure *failure) noexcept
try {
    if (failure != nullptr) *failure = BoundWorkerActivationFailure{};
    if (!impl_->options.enabled) {
        return fail_status(failure, FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (!impl_->admitted) {
        return fail_status(failure, FASTFS_STATUS_BUSY, "not-admitted");
    }

    service::CarrierUserFactsFailure facts_fail;
    std::unique_ptr<service::VerifiedCarrierUserFacts> refreshed;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (fixture) {
        if (expected_fixture_server == nullptr) {
            impl_->audit.notify_online_trust_lost();
            return fail_status(failure, FASTFS_STATUS_INVALID_ARGUMENT, "fixture-server-null");
        }
        refreshed = impl_->verifier->verify_and_accept_fixture(
            server_process, *expected_fixture_server, sent_request, wire_reply,
            impl_->loaded_plan, impl_->canonical_plan_bytes, local_worker_peer, &facts_fail);
    } else
#endif
    {
        (void)fixture;
        (void)expected_fixture_server;
        refreshed = impl_->verifier->verify_and_accept(
            server_process, sent_request, wire_reply,
            impl_->loaded_plan, impl_->canonical_plan_bytes, local_worker_peer, &facts_fail);
    }
    if (refreshed == nullptr) {
        impl_->audit.notify_online_trust_lost();
        return fail_status(
            failure, FASTFS_STATUS_ACCESS_DENIED,
            facts_fail.stage != nullptr ? facts_fail.stage : "verify-failed",
            facts_fail.detail, facts_fail.error);
    }

    WorkerCarrierBindingAuditFailure audit_fail;
    const fastfs_status_t st = impl_->audit.revalidate(std::move(refreshed), &audit_fail);
    if (st != FASTFS_STATUS_OK) {
        return fail_status(
            failure, st,
            audit_fail.stage != nullptr ? audit_fail.stage : "audit-revalidate-failed",
            audit_fail.detail, audit_fail.win32_error);
    }

    if (failure != nullptr) {
        failure->status = FASTFS_STATUS_OK;
        failure->win32_error = ERROR_SUCCESS;
        failure->stage = "ok";
        failure->detail.clear();
    }
    return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    impl_->audit.notify_online_trust_lost();
    return fail_status(failure, FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    impl_->audit.notify_online_trust_lost();
    return fail_status(failure, FASTFS_STATUS_INTERNAL, "exception");
}

bool BoundWorkerActivationGate::can_activate_frontend(BoundWorkerActivationFailure *failure) noexcept
{
    if (failure != nullptr) *failure = BoundWorkerActivationFailure{};
    if (!impl_->options.enabled) {
        return fail_bool(failure, FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (!impl_->admitted) {
        return fail_bool(failure, FASTFS_STATUS_BUSY, "not-admitted");
    }
    WorkerCarrierBindingAuditFailure audit_fail;
    if (!impl_->audit.can_activate_frontend(&audit_fail)) {
        return fail_bool(
            failure, audit_fail.status,
            audit_fail.stage != nullptr ? audit_fail.stage : "audit-not-ready",
            audit_fail.detail, audit_fail.win32_error);
    }
    if (failure != nullptr) {
        failure->status = FASTFS_STATUS_OK;
        failure->win32_error = ERROR_SUCCESS;
        failure->stage = "ok";
        failure->detail.clear();
    }
    return true;
}

void BoundWorkerActivationGate::notify_control_disconnect() noexcept
{
    impl_->audit.notify_online_trust_lost();
}

const WorkerCarrierBindingAuditSnapshot *BoundWorkerActivationGate::snapshot() const noexcept
{
    return impl_->audit.snapshot();
}

const BoundMountWorkerPlan *BoundWorkerActivationGate::loaded_plan() const noexcept
{
    return impl_->admitted ? &impl_->loaded_plan : nullptr;
}

void BoundWorkerActivationGate::reset() noexcept
{
    impl_->audit.reset();
    impl_->loaded_plan = BoundMountWorkerPlan{};
    impl_->canonical_plan_bytes.clear();
    impl_->admitted = false;
    impl_->verifier.emplace(service::CarrierUserFactsVerifierOptions{impl_->options.enabled});
}

} // namespace fastfs::worker
