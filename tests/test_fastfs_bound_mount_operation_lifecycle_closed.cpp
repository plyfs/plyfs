#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
#error "test_fastfs_bound_mount_operation_lifecycle_closed must link production library without FASTFS_CARRIER_BOOTSTRAP_FIXTURE"
#endif

#include "runtime/service/bound_mount_operation_lifecycle.h"

#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

using namespace fastfs::service;
using fastfs::manager::CarrierBinding;

namespace {
unsigned passes = 0, failures = 0;

void check(bool ok, const char *name)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    std::fflush(stdout);
    ok ? ++passes : ++failures;
}

bool no_token()
{
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token);
        return false;
    }
    return GetLastError() == ERROR_NO_TOKEN;
}

fastfs_runtime_id rt_id(uint8_t b)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = b;
    return id;
}

CarrierBinding sample_binding()
{
    CarrierBinding b;
    b.installation_config_id = rt_id(10);
    b.bootstrap_id = rt_id(11);
    b.mount_id = rt_id(6);
    b.installation_parent = L"D:\\ProgramData\\FastFS-MountCarriers";
    b.anchor = b.installation_parent + L"\\v2";
    b.user_sid = L"S-1-5-21-1-2-3-1001";
    b.provider_sid = L"S-1-5-80-1-2-3-4-5";
    b.leaf_path = b.anchor + L"\\" + b.user_sid + L"\\mounts\\06000000000000000000000000000000";
    uint8_t idx = 1;
    for (auto *o : {&b.parent_identity, &b.anchor_identity, &b.user_identity,
                    &b.mounts_identity, &b.leaf_identity}) {
        o->volume_serial = 7;
        o->file_id[0] = idx++;
    }
    return b;
}

BoundTerminalDecisionFacts sample_eligible_facts()
{
    BoundTerminalDecisionFacts f;
    f.projection_available = true;
    f.expected_request_key.struct_size = sizeof(f.expected_request_key);
    f.expected_request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    f.expected_request_key.client_id = rt_id(4);
    f.expected_request_key.request_id = rt_id(5);
    f.expected_mount_id = rt_id(6);
    f.expected_intent_digest.fill(0x11);
    f.expected_target_definition_digest.fill(0x22);
    f.expected_binding_digest.fill(0x33);
    f.admission_revision_known = true;
    f.admitted_revision = 1;
    f.observation_revision_known = true;
    f.observed_revision = 2;
    f.frontend_stopped = true;
    f.directory_retained = true;

    fastfs_service_bound_mount_operation_terminal_reply_init(&f.reply);
    f.reply.status = FASTFS_STATUS_OK;
    f.reply.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVED;
    f.reply.operation_phase = static_cast<uint32_t>(PersistentMountOperationPhase::Removed);
    f.reply.worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
    f.reply.owner_disposition = FASTFS_OPERATION_OWNER_NONE;
    f.reply.owner_released = 1;
    f.reply.claim_released = 1;
    f.reply.record_service_epoch = 10;
    f.reply.current_service_epoch = 10;
    f.reply.registration_epoch = 10;
    f.reply.owner_fence_service_epoch = 10;
    f.reply.record_revision = 4;
    f.reply.request_key = f.expected_request_key;
    f.reply.mount_id = f.expected_mount_id;
    std::memcpy(f.reply.intent_digest, f.expected_intent_digest.data(), 32);
    std::memcpy(f.reply.target_definition_digest, f.expected_target_definition_digest.data(), 32);
    std::memcpy(f.reply.binding_digest, f.expected_binding_digest.data(), 32);
    return f;
}

void run()
{
    check(no_token(), "entry thread has no impersonation token");

    // 1. Cap bit 39 remains off in default service capability macros
    check((FASTFS_SERVICE_CAPABILITIES & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1) == 0 &&
          (FASTFS_SERVICE_SUPPORTED_CAPABILITIES & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1) == 0,
          "terminal capability bit 39 remains disabled in default capability sets");

    // 2. compute_carrier_binding_digest & wire codecs default off + strict edge validation
    const auto binding = sample_binding();
    std::array<uint8_t, 32> bd{};
    bd.fill(0xAA);
    check(!compute_carrier_binding_digest(binding, &bd) && bd[0] == 0 &&
          compute_carrier_binding_digest(binding, &bd, {true}) && bd[0] != 0,
          "compute_carrier_binding_digest defaults off and clears output");

    fastfs_service_bound_mount_operation_ref_request req;
    fastfs_service_bound_mount_operation_ref_request_init(&req);
    req.manager_id = rt_id(1);
    req.service_epoch = 10;
    req.registration_token = rt_id(2);
    req.request_key.client_id = rt_id(4);
    req.request_key.request_id = rt_id(5);
    req.mount_id = rt_id(6);
    req.intent_digest[0] = 0x11;
    req.target_definition_digest[0] = 0x22;
    req.binding_digest[0] = 0x33;

    std::vector<uint8_t> req_wire{1, 2};
    fastfs_service_bound_mount_operation_ref_request dec_req;
    check(!encode_bound_mount_operation_ref_request(req, &req_wire) && req_wire.empty() &&
          encode_bound_mount_operation_ref_request(req, &req_wire, {true}) &&
          !decode_bound_mount_operation_ref_request(req_wire, &dec_req) &&
          decode_bound_mount_operation_ref_request(req_wire, &dec_req, {true}) &&
          dec_req.service_epoch == 10,
          "ref request codec defaults off and round-trips when enabled");

    auto trailing = req_wire;
    trailing.push_back(0);
    check(!decode_bound_mount_operation_ref_request(trailing, &dec_req, {true}),
          "ref request rejects trailing byte");

    fastfs_service_bound_mount_operation_lifecycle_reply bad_lrep;
    fastfs_service_bound_mount_operation_lifecycle_reply_init(&bad_lrep);
    bad_lrep.status = FASTFS_STATUS_ACCESS_DENIED;
    bad_lrep.request_key.client_id.struct_size = 0;
    check(fastfs_service_bound_mount_operation_lifecycle_reply_is_valid(&bad_lrep) == 0,
          "non-OK lifecycle reply rejects corrupted nested runtime_id header");

    fastfs_service_bound_mount_operation_terminal_reply bad_trep;
    fastfs_service_bound_mount_operation_terminal_reply_init(&bad_trep);
    bad_trep.status = FASTFS_STATUS_NOT_FOUND;
    bad_trep.mount_id.abi_version = 0;
    check(fastfs_service_bound_mount_operation_terminal_reply_is_valid(&bad_trep) == 0,
          "non-OK terminal reply rejects corrupted nested mount_id header");

    // 3. Exhaustive pure decide_bound_mount_terminal verification
    const auto good = sample_eligible_facts();
    const auto d_good = decide_bound_mount_terminal(good);
    check(d_good.eligible() && d_good.proof.complete(),
          "decide_bound_mount_terminal approves complete v2 5-proof + binding ref");

    {
        auto f = good;
        f.projection_available = false;
        const auto d = decide_bound_mount_terminal(f);
        check(d.reason == BoundTerminalDecisionReason::ProjectionUnavailable && !d.proof.binding_verified,
              "unavailable projection rejected with zero partial proof");
    }
    {
        auto f = good;
        f.reply.binding_digest[0] ^= 0x80;
        const auto d = decide_bound_mount_terminal(f);
        check(d.reason == BoundTerminalDecisionReason::BindingReferenceMismatch && !d.proof.complete(),
              "mismatched binding_digest rejected at BindingReferenceMismatch");
    }
    {
        auto f = good;
        f.reply.intent_digest[0] ^= 0x80;
        check(decide_bound_mount_terminal(f).reason == BoundTerminalDecisionReason::BindingReferenceMismatch,
              "mismatched intent_digest rejected at BindingReferenceMismatch");
    }
    {
        auto f = good;
        f.reply.terminal_state = FASTFS_OPERATION_TERMINAL_STALE_EPOCH;
        check(decide_bound_mount_terminal(f).reason == BoundTerminalDecisionReason::StaleEpoch,
              "STALE_EPOCH projection rejected");
    }
    {
        auto f = good;
        f.reply.record_service_epoch = 9;
        check(decide_bound_mount_terminal(f).reason == BoundTerminalDecisionReason::StaleEpoch,
              "record/current epoch mismatch rejected");
    }
    {
        auto f = good;
        f.reply.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVING;
        check(decide_bound_mount_terminal(f).reason == BoundTerminalDecisionReason::NotTerminal,
              "non-REMOVED REMOVING state rejected at NotTerminal");
    }
    {
        auto f = good;
        f.reply.record_revision = 1;
        f.observed_revision = 2;
        check(decide_bound_mount_terminal(f).reason == BoundTerminalDecisionReason::RevisionMismatch,
              "regressed record_revision rejected at RevisionMismatch");
    }
    unsigned missing_proof_rejected = 0;
    for (int i = 0; i < 5; ++i) {
        auto f = good;
        if (i == 0) f.reply.worker_observation = FASTFS_OPERATION_WORKER_EXACT_ALIVE;
        if (i == 1) f.reply.claim_released = 0;
        if (i == 2) f.reply.owner_released = 0;
        if (i == 3) f.frontend_stopped = false;
        if (i == 4) f.directory_retained = false;
        const auto d = decide_bound_mount_terminal(f);
        if (d.reason == BoundTerminalDecisionReason::ProofIncomplete && !d.proof.binding_verified) {
            ++missing_proof_rejected;
        }
    }
    check(missing_proof_rejected == 5,
          "all 5 individual missing release proofs rejected with zero partial proof");

    // 4. Coordinator defaults off cleanly
    BoundMountOperationLifecycleCoordinator lc_off(nullptr, nullptr, {});
    RegistrationLease empty_lease;
    check(lc_off.handle_status_wire(nullptr, empty_lease, req_wire).status == FASTFS_STATUS_UNSUPPORTED &&
          lc_off.handle_cancel_wire(nullptr, empty_lease, req_wire).status == FASTFS_STATUS_UNSUPPORTED &&
          lc_off.handle_remove_wire(nullptr, empty_lease, req_wire, 10, nullptr).status ==
              FASTFS_STATUS_UNSUPPORTED &&
          lc_off.handle_terminal_wire(nullptr, empty_lease, req_wire, 10, nullptr).status ==
              FASTFS_STATUS_UNSUPPORTED,
          "lifecycle coordinator handlers default off cleanly");

    check(no_token(), "all paths preserve original thread identity");
}
} // namespace

int main()
{
    try {
        run();
    } catch (const std::exception &error) {
        std::printf("FATAL %s\n", error.what());
        ++failures;
    }
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
