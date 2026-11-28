#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
#error "test_fastfs_worker_carrier_binding_audit_closed must link production library without FASTFS_CARRIER_BOOTSTRAP_FIXTURE"
#endif

#include "runtime/worker/worker_carrier_binding_audit.h"
#include "runtime/security/worker_carrier_bootstrap_readonly.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace fastfs::worker;
using namespace fastfs::security;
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

BoundMountWorkerPlan sample_bound_plan(std::vector<uint8_t> *out_bytes)
{
    BoundMountWorkerPlan plan;
    plan.schema_version = kBoundMountPlanSchemaPersistent;
    plan.accepted_record_revision = 1;
    plan.intent_digest.fill(0x11);
    plan.target_definition_digest.fill(0x22);
    plan.inner_plan.mount_id = rt_id(6);
    plan.inner_plan.worker_id = rt_id(1);
    plan.inner_plan.request_key.struct_size = sizeof(plan.inner_plan.request_key);
    plan.inner_plan.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    plan.inner_plan.request_key.client_id = rt_id(4);
    plan.inner_plan.request_key.request_id = rt_id(5);
    plan.inner_plan.frontend = FASTFS_FRONTEND_PROJFS;
    plan.inner_plan.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    plan.inner_plan.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    plan.inner_plan.required_capabilities = FASTFS_RUNTIME_CAP_MOUNT_PLAN;
    plan.inner_plan.supported_capabilities = FASTFS_RUNTIME_CAP_MOUNT_PLAN;
    plan.inner_plan.source = "D:\\carrier\\source.bin";
    fastfs_runtime_id_init(&plan.inner_plan.view_id);
    fastfs_runtime_id_init(&plan.inner_plan.generation_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_cache_domain_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_view_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_generation_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_pin_request_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_unpin_request_id);
    fastfs_runtime_id_init(&plan.inner_plan.shared_grant_id);
    plan.binding.installation_config_id = rt_id(10);
    plan.binding.bootstrap_id = rt_id(11);
    plan.binding.mount_id = plan.inner_plan.mount_id;
    plan.binding.installation_parent = L"D:\\ProgramData\\FastFS-MountCarriers";
    plan.binding.anchor = plan.binding.installation_parent + L"\\v2";
    plan.binding.user_sid = L"S-1-5-21-1-2-3-1001";
    plan.binding.provider_sid = L"S-1-5-80-1-2-3-4-5";
    plan.binding.leaf_path = plan.binding.anchor + L"\\" + plan.binding.user_sid +
                             L"\\mounts\\06000000000000000000000000000000";
    uint8_t idx = 1;
    for (auto *o : {&plan.binding.parent_identity, &plan.binding.anchor_identity,
                    &plan.binding.user_identity, &plan.binding.mounts_identity, &plan.binding.leaf_identity}) {
        o->volume_serial = 7;
        o->file_id[0] = idx++;
    }
    plan.inner_plan.mount_point.assign(plan.binding.leaf_path.begin(), plan.binding.leaf_path.end());
    fastfs_mount_directory_identity_v1_init(&plan.inner_plan.directory_identity);
    plan.inner_plan.directory_identity.volume_serial = 7;
    plan.inner_plan.directory_identity.file_id[0] = 5;
    (void)encode_bound_mount_worker_plan(plan, out_bytes, nullptr, {true});
    return plan;
}

void run()
{
    check(no_token(), "entry thread has no impersonation token");

    std::vector<uint8_t> plan_bytes;
    const auto plan = sample_bound_plan(&plan_bytes);
    check(!plan_bytes.empty(), "sample canonical bound plan constructed");

    WorkerCarrierBindingAudit audit;
    WorkerCarrierBindingAuditFailure fail;

    check(audit.open(plan, plan_bytes, nullptr, {}, &fail) == FASTFS_STATUS_UNSUPPORTED &&
          std::strcmp(fail.stage, "disabled") == 0 &&
          audit.snapshot() == nullptr,
          "worker carrier binding audit defaults off cleanly");

    WorkerCarrierBindingAuditOptions enabled_opt{true, std::nullopt};
    WorkerCarrierBindingAuditOptions bad_reparse{true, static_cast<ReparsePolicy>(99)};
    check(audit.open(plan, plan_bytes, nullptr, bad_reparse, &fail) == FASTFS_STATUS_INVALID_ARGUMENT &&
          std::strcmp(fail.stage, "reparse-policy") == 0 &&
          audit.snapshot() == nullptr,
          "invalid reparse policy override rejected");

    std::vector<uint8_t> legacy_v9_bytes;
    check(encode_mount_worker_plan(plan.inner_plan, &legacy_v9_bytes, nullptr, nullptr) &&
          audit.open(plan, legacy_v9_bytes, nullptr, enabled_opt, &fail) == FASTFS_STATUS_INVALID_ARGUMENT &&
          std::strcmp(fail.stage, "plan-invalid") == 0 &&
          audit.snapshot() == nullptr,
          "legacy v9 plan bytes rejected before online or OS I/O");

    check(audit.open(plan, plan_bytes, nullptr, enabled_opt, &fail) == FASTFS_STATUS_ACCESS_DENIED &&
          std::strcmp(fail.stage, "online-facts-invalid") == 0 &&
          audit.snapshot() == nullptr,
          "nullptr VerifiedCarrierUserFacts rejected cleanly");

    check(audit.revalidate(nullptr, &fail) == FASTFS_STATUS_BUSY &&
          std::strcmp(fail.stage, "not-open") == 0,
          "unopened revalidate returns FASTFS_STATUS_BUSY");

    check(!audit.can_activate_frontend(&fail) &&
          std::strcmp(fail.stage, "not-open") == 0,
          "can_activate_frontend returns false when unopened");

    WorkerCarrierBootstrapReadonly reader;
    std::string reader_err;
    CarrierBootstrapRecord rec;
    check(!reader.open_service(&reader_err) &&
          !reader_err.empty() &&
          !reader.installation_record(&rec),
          "production WorkerCarrierBootstrapReadonly rejects non-LocalService process");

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
