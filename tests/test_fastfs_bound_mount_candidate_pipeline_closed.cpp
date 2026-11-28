#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
#error "test_fastfs_bound_mount_candidate_pipeline_closed must link production library without FASTFS_CARRIER_BOOTSTRAP_FIXTURE"
#endif

#include "runtime/service/bound_mount_worker_plan_builder.h"
#include "runtime/service/bound_worker_launch_session.h"
#include "runtime/worker/bound_worker_activation_gate.h"

#include <sddl.h>

#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

using namespace fastfs::service;
using namespace fastfs::worker;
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

std::vector<uint8_t> sid_bytes(const wchar_t *text)
{
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(text, &sid) || sid == nullptr) return {};
    const DWORD len = GetLengthSid(sid);
    std::vector<uint8_t> out(len);
    std::memcpy(out.data(), sid, len);
    LocalFree(sid);
    return out;
}

std::string utf8_from_wide(const std::wstring &w)
{
    const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(),
                                      static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(),
                            static_cast<int>(w.size()), out.data(), n, nullptr, nullptr) != n) {
        return {};
    }
    return out;
}

BoundMountOperation sample_bound_operation(MountLifetime lifetime)
{
    BoundMountOperation op;
    auto &r = op.operation;
    r.request_key.struct_size = sizeof(r.request_key);
    r.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    r.request_key.client_id = rt_id(4);
    r.request_key.request_id = rt_id(5);
    r.service_epoch = 10;
    r.record_revision = 2;
    r.expected_catalog_revision = (lifetime == MountLifetime::Temporary) ? 0 : 6;
    r.phase = PersistentMountOperationPhase::Accepted;
    r.launch_protocol = PersistentMountLaunchProtocol::None;
    r.owner_disposition = PersistentMountOwnerDisposition::NoOwner;
    r.subject_sid = sid_bytes(L"S-1-5-21-1-2-3-1001");

    auto &def = r.target_definition;
    def.mount_id = rt_id(6);
    def.revision = (lifetime == MountLifetime::Temporary) ? 1 : 7;
    def.maximum_recovery_attempts = (lifetime == MountLifetime::Temporary) ? 1 : 3;
    def.frontend = FASTFS_FRONTEND_PROJFS;
    def.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    def.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    def.lifetime = lifetime;
    def.source = "D:\\carrier\\source.bin";

    auto &b = op.binding;
    b.installation_config_id = rt_id(10);
    b.bootstrap_id = rt_id(11);
    b.mount_id = def.mount_id;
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
    def.mount_point = utf8_from_wide(b.leaf_path);
    fastfs_mount_directory_identity_v1_init(&def.directory_identity);
    def.directory_identity.volume_serial = b.leaf_identity.volume_serial;
    std::memcpy(def.directory_identity.file_id, b.leaf_identity.file_id.data(), 16);

    persistent_mount_worker_id(def.mount_id, &r.worker_id);

    op.user_facts.schema_version = 1;
    op.user_facts.accepted_service_epoch = 10;
    op.user_facts.manager_id[0] = 9;
    op.user_facts.manager_pid = 777;
    op.user_facts.manager_creation_time = 888;
    op.user_facts.integrity_rid = 0x2000;
    op.user_facts.user_sid = r.subject_sid;
    op.user_facts.logon_sid = sid_bytes(L"S-1-5-5-1-2");

    (void)compute_bound_mount_operation_intent_digest(op, &r.intent_digest, {true});
    return op;
}

void run()
{
    check(no_token(), "entry thread has no impersonation token");

    const auto op_perm = sample_bound_operation(MountLifetime::Persistent);
    const auto op_temp = sample_bound_operation(MountLifetime::Temporary);

    BoundMountWorkerPlanBuildResult built;
    built.target_definition_digest.fill(0xAA);
    fastfs_status_t st = FASTFS_STATUS_OK;
    std::string err;

    check(!build_bound_mount_worker_plan(op_perm, &built, &st, &err, {}) &&
          st == FASTFS_STATUS_UNSUPPORTED && built.canonical_plan_bytes.empty(),
          "build_bound_mount_worker_plan defaults off and clears output");

    check(build_bound_mount_worker_plan(op_perm, &built, &st, &err, {true}) &&
          st == FASTFS_STATUS_OK &&
          built.plan.schema_version == kBoundMountPlanSchemaPersistent &&
          !built.plan.inner_plan.stop_on_control_disconnect &&
          !built.canonical_plan_bytes.empty(),
          "build_bound_mount_worker_plan derives canonical Persistent v11 plan");

    BoundMountWorkerPlanBuildResult built_temp;
    check(build_bound_mount_worker_plan(op_temp, &built_temp, &st, &err, {true}) &&
          st == FASTFS_STATUS_OK &&
          built_temp.plan.schema_version == kBoundMountPlanSchemaTemporary &&
          built_temp.plan.inner_plan.stop_on_control_disconnect,
          "build_bound_mount_worker_plan derives canonical Temporary v12 plan with stop flag");

    auto term_op = op_perm;
    term_op.operation.phase = PersistentMountOperationPhase::Cancelled;
    check(!build_bound_mount_worker_plan(term_op, &built, &st, &err, {true}) &&
          st == FASTFS_STATUS_CANCELLED && built.canonical_plan_bytes.empty(),
          "build_bound_mount_worker_plan refuses terminal Cancelled operation");

    auto cow_op = op_perm;
    cow_op.operation.target_definition.flags |= FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    check(!build_bound_mount_worker_plan(cow_op, &built, &st, &err, {true}) &&
          st == FASTFS_STATUS_INVALID_DATA,
          "build_bound_mount_worker_plan refuses COPY_ON_WRITE operation");

    auto shared_op = op_perm;
    shared_op.operation.target_definition.shared_base_section = true;
    check(!build_bound_mount_worker_plan(shared_op, &built, &st, &err, {true}) &&
          st == FASTFS_STATUS_INVALID_DATA,
          "build_bound_mount_worker_plan refuses shared_base_section operation");

    auto budget_op = op_perm;
    budget_op.operation.target_definition.requested_budget_bytes = 4096;
    (void)compute_bound_mount_operation_intent_digest(budget_op, &budget_op.operation.intent_digest, {true});
    check(!build_bound_mount_worker_plan(budget_op, &built, &st, &err, {true}) &&
          st == FASTFS_STATUS_UNSUPPORTED,
          "build_bound_mount_worker_plan refuses nonzero requested_budget_bytes");

    auto wrong_worker = op_perm;
    wrong_worker.operation.worker_id.bytes[15] ^= 0x01;
    check(!build_bound_mount_worker_plan(wrong_worker, &built, &st, &err, {true}) &&
          st == FASTFS_STATUS_INVALID_DATA,
          "build_bound_mount_worker_plan refuses mismatched derived worker_id");

    // Source padding > 32 KiB pushes total bound v11 plan payload over 64 KiB budget.
    auto huge_op = op_perm;
    huge_op.operation.target_definition.source =
        "D:\\carrier\\" + std::string(40 * 1024, 'x') + ".bin";
    check(!build_bound_mount_worker_plan(huge_op, &built, &st, &err, {true}) &&
          st != FASTFS_STATUS_OK && built.canonical_plan_bytes.empty(),
          "build_bound_mount_worker_plan refuses bound plan exceeding 64 KiB payload budget");

    PeerIdentity self_peer;
    if (!capture_current_process_identity(&self_peer)) throw std::runtime_error("self peer");
    auto registry = std::make_shared<ServiceSecurityRegistry>();
    BoundMountOperationCoordinator coord(registry, {true});
    BoundWorkerLaunchFailure launch_fail;
    check(BoundWorkerLaunchSession::create(registry, &coord, op_perm, self_peer, {}, &launch_fail) == nullptr &&
          launch_fail.status == FASTFS_STATUS_UNSUPPORTED &&
          std::strcmp(launch_fail.stage, "disabled") == 0,
          "BoundWorkerLaunchSession::create defaults off cleanly");
    check(BoundWorkerLaunchSession::create(registry, &coord, op_perm, self_peer, {true}, &launch_fail) == nullptr &&
          launch_fail.status == FASTFS_STATUS_ACCESS_DENIED &&
          std::strcmp(launch_fail.stage, "admission-not-live") == 0,
          "BoundWorkerLaunchSession::create refuses unadmitted operation without live context");

    BoundWorkerActivationGate gate_off({});
    BoundWorkerActivationFailure gate_fail;
    fastfs_service_carrier_user_facts_request req{};
    std::vector<uint8_t> wire_req;
    check(!gate_off.prepare_facts_request(built_temp.canonical_plan_bytes, op_temp.operation.worker_id,
                                          10, rt_id(2), &req, &wire_req, &gate_fail) &&
          std::strcmp(gate_fail.stage, "disabled") == 0 && wire_req.empty(),
          "BoundWorkerActivationGate defaults off cleanly");

    BoundWorkerActivationGate gate_on({true, std::nullopt});
    std::vector<uint8_t> legacy_v9;
    check(encode_mount_worker_plan(built_temp.plan.inner_plan, &legacy_v9, nullptr, nullptr) &&
          !gate_on.prepare_facts_request(legacy_v9, op_temp.operation.worker_id,
                                         10, rt_id(2), &req, &wire_req, &gate_fail) &&
          std::strcmp(gate_fail.stage, "plan-invalid") == 0 && wire_req.empty(),
          "BoundWorkerActivationGate refuses legacy v9/v10 plan bytes");

    check(!gate_on.can_activate_frontend(&gate_fail) &&
          std::strcmp(gate_fail.stage, "not-admitted") == 0,
          "BoundWorkerActivationGate refuses frontend activation before admission");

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
