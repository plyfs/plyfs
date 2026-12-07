#include "runtime/service/persistent_mount_worker_plan.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

int failures = 0;
int checks = 0;

bool make_shared_descriptor(const fastfs_runtime_id &cache_domain,
                            std::vector<uint8_t> *encoded)
{
    using namespace fastfs::shared_content_store;
    if (encoded == nullptr) return false;
    static const uint8_t bytes[] = {'s', 'h', 'r', 'd'};
    ObjectDescriptor descriptor{};
    descriptor.cache_domain_id = cache_domain;
    descriptor.object_domain = ObjectDomain::RawFile;
    descriptor.logical_size = sizeof(bytes);
    descriptor.stored_size = sizeof(bytes);
    descriptor.producer = "fastfs-plan-test/v1";
    descriptor.reader_compat_version = 1;
    return compute_object_digest(ObjectDomain::RawFile, bytes, sizeof(bytes),
                                 &descriptor.object_digest) &&
        encode_object_descriptor(descriptor, encoded);
}

bool make_test_peer(
    fastfs::shared_content_store::OwnerPinPeerIdentity *peer)
{
    if (peer == nullptr) return false;
    *peer = {};
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID user_sid = nullptr;
    PSID logon_sid = nullptr;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0,
                                  &user_sid) ||
        !AllocateAndInitializeSid(&authority, 3, SECURITY_LOGON_IDS_RID, 1,
                                  2, 0, 0, 0, 0, 0, &logon_sid)) {
        if (user_sid != nullptr) FreeSid(user_sid);
        if (logon_sid != nullptr) FreeSid(logon_sid);
        return false;
    }
    const DWORD user_size = GetLengthSid(user_sid);
    const DWORD logon_size = GetLengthSid(logon_sid);
    peer->user_sid.assign(static_cast<uint8_t *>(user_sid),
                          static_cast<uint8_t *>(user_sid) + user_size);
    peer->logon_sid.assign(static_cast<uint8_t *>(logon_sid),
                           static_cast<uint8_t *>(logon_sid) + logon_size);
    FreeSid(user_sid);
    FreeSid(logon_sid);
    peer->logon_session_low = 1;
    peer->session_id = 1;
    peer->integrity_rid = SECURITY_MANDATORY_MEDIUM_RID;
    peer->process_id = GetCurrentProcessId();
    peer->process_creation_time = 1;
    peer->image_path = L"persistent-plan-test.exe";
    return peer->valid();
}

void check(const char *name, bool passed)
{
    ++checks;
    if (!passed) {
        ++failures;
        std::cerr << "FAIL: " << name << '\n';
    }
}

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index < sizeof(out->bytes); ++index)
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
}

fastfs::service::PersistentMountOperationRecord make_operation()
{
    using namespace fastfs::service;
    PersistentMountOperationRecord operation;
    make_id(&operation.request_key.client_id, 11);
    make_id(&operation.request_key.request_id, 31);
    make_id(&operation.target_definition.mount_id, 51);
    operation.target_definition.revision = 7;
    operation.target_definition.frontend = FASTFS_FRONTEND_AUTO;
    operation.target_definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    operation.target_definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    operation.target_definition.requested_budget_bytes = 0;
    operation.target_definition.source = "C:\\FastFS-test\\source";
    operation.target_definition.mount_point = "C:\\FastFS-test\\mount";
    return operation;
}

bool rejected_with(fastfs::service::PersistentMountOperationRecord operation,
                   fastfs_status_t expected_status)
{
    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t status = FASTFS_STATUS_OK;
    std::string error;
    const bool built = fastfs::service::build_persistent_mount_worker_plan(
        operation, &plan, &status, &error);
    return !built && status == expected_status &&
           fastfs_runtime_id_is_zero(&plan.mount_id) &&
           fastfs_runtime_id_is_zero(&plan.worker_id);
}

} // namespace

int main()
{
    using namespace fastfs::service;

    PersistentMountOperationRecord operation = make_operation();
    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    const bool valid = build_persistent_mount_worker_plan(
        operation, &plan, &status, &error);
    fastfs_worker_id expected_worker_id{};
    const bool derived = persistent_mount_worker_id(
        operation.target_definition.mount_id, &expected_worker_id);
    check("只读非共享定义可纯函数构造且复制持久字段",
          valid && status == FASTFS_STATUS_OK && derived &&
              fastfs_runtime_id_equal(&plan.mount_id,
                                      &operation.target_definition.mount_id) &&
              fastfs_runtime_id_equal(&plan.worker_id, &expected_worker_id) &&
              fastfs_request_key_equal(&plan.request_key,
                                       &operation.request_key) &&
              plan.frontend == operation.target_definition.frontend &&
              plan.flags == FASTFS_MOUNT_FLAG_READ_ONLY &&
              plan.requested_budget_bytes == 0 &&
              plan.required_capabilities == 0 &&
              plan.supported_capabilities == 0 &&
              plan.source == operation.target_definition.source &&
              plan.mount_point == operation.target_definition.mount_point &&
              plan.upper_path.empty() && !plan.shared_base_section &&
              !plan.stop_on_control_disconnect);

    fastfs::worker::MountWorkerPlan repeated_plan;
    check("Worker ID 跨重复构造稳定且与 mount ID 分域",
          build_persistent_mount_worker_plan(operation, &repeated_plan,
                                              &status, &error) &&
              fastfs_runtime_id_equal(&plan.worker_id,
                                      &repeated_plan.worker_id) &&
              !fastfs_runtime_id_equal(&plan.worker_id, &plan.mount_id));

    PersistentMountOperationRecord matching_worker = operation;
    auto temporary = operation;
    temporary.target_definition.lifetime = MountLifetime::Temporary;
    temporary.target_definition.maximum_recovery_attempts = 1;
    std::vector<uint8_t> temporary_bytes, persistent_bytes;
    PersistentMountDefinition decoded_temporary, decoded_persistent;
    check("临时定义 v2 往返明确生命周期和一次首启上限",
          encode_persistent_mount_definition(temporary.target_definition, &temporary_bytes) &&
          temporary_bytes[8] == 2 &&
          decode_persistent_mount_definition(temporary_bytes, &decoded_temporary) &&
          decoded_temporary.lifetime == MountLifetime::Temporary &&
          decoded_temporary.maximum_recovery_attempts == 1);
    check("持久定义保持 v1 canonical 字节和默认生命周期",
          encode_persistent_mount_definition(operation.target_definition, &persistent_bytes) &&
          persistent_bytes[8] == 1 &&
          decode_persistent_mount_definition(persistent_bytes, &decoded_persistent) &&
          decoded_persistent.lifetime == MountLifetime::Persistent);
    auto invalid_temporary = temporary;
    invalid_temporary.target_definition.maximum_recovery_attempts = 2;
    check("临时定义不能声明替代恢复预算",
          rejected_with(invalid_temporary, FASTFS_STATUS_INVALID_DATA));
    fastfs_mount_id temporary_id{}, repeated_id{}, other_id{};
    auto other_key = operation.request_key;
    other_key.client_id.bytes[0] ^= 1;
    check("临时 mount ID 按完整 key 稳定派生并与其他域分开",
          temporary_mount_id(operation.request_key, &temporary_id) &&
          temporary_mount_id(operation.request_key, &repeated_id) &&
          temporary_mount_id(other_key, &other_id) &&
          fastfs_runtime_id_equal(&temporary_id, &repeated_id) &&
          !fastfs_runtime_id_equal(&temporary_id, &other_id) &&
          !fastfs_runtime_id_equal(&temporary_id, &operation.request_key.request_id));
    fastfs::worker::MountWorkerPlan temporary_plan;
    check("临时定义可构造相同 Service-owned readonly plan",
          build_persistent_mount_worker_plan(temporary, &temporary_plan, &status, &error) &&
          temporary_plan.flags == FASTFS_MOUNT_FLAG_READ_ONLY &&
          temporary_plan.source == temporary.target_definition.source &&
          temporary_plan.stop_on_control_disconnect);
    std::vector<uint8_t> temporary_worker_bytes, persistent_worker_bytes;
    check("临时 Worker plan 独立 v6；持久 Worker plan 保持原 v5 字节合同",
          fastfs::worker::encode_mount_worker_plan(temporary_plan, &temporary_worker_bytes, &status, &error) &&
          fastfs::worker::encode_mount_worker_plan(plan, &persistent_worker_bytes, &status, &error) &&
          reinterpret_cast<const fastfs_mount_plan_file_header *>(temporary_worker_bytes.data())->schema_version ==
              FASTFS_MOUNT_PLAN_SCHEMA_VERSION_TEMPORARY &&
          reinterpret_cast<const fastfs_mount_plan_file_header *>(persistent_worker_bytes.data())->schema_version ==
              FASTFS_MOUNT_PLAN_SCHEMA_VERSION);
    auto unsupported_disconnect_plan = temporary_plan;
    unsupported_disconnect_plan.exposure_mode = FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW;
    check("临时控制断线合同不扩张到尚未准入的进程视图",
          !fastfs::worker::validate_mount_worker_plan(unsupported_disconnect_plan, &status, &error) &&
          status == FASTFS_STATUS_UNSUPPORTED);
    matching_worker.worker_id = expected_worker_id;
    fastfs::worker::MountWorkerPlan matching_plan;
    check("与 mount_id 派生值一致的非零记录 Worker ID 可接受",
          build_persistent_mount_worker_plan(matching_worker,
                                              &matching_plan,
                                              &status, &error) &&
              fastfs_runtime_id_equal(&matching_plan.worker_id,
                                      &expected_worker_id));

    PersistentMountOperationRecord mismatched_worker = operation;
    make_id(&mismatched_worker.worker_id, 111);
    check("非零且不匹配的记录 Worker ID 被拒绝",
          rejected_with(mismatched_worker, FASTFS_STATUS_INVALID_DATA));

    PersistentMountOperationRecord shared = operation;
    shared.target_definition.shared_base_section = true;
    shared.target_definition.frontend = FASTFS_FRONTEND_PROJFS;
    shared.target_definition.flags =
        FASTFS_MOUNT_FLAG_READ_ONLY | FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    shared.target_definition.required_capabilities =
        FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    shared.target_definition.source.clear();
    make_id(&shared.target_definition.shared_cache_domain_id, 71);
    make_id(&shared.target_definition.shared_view_id, 91);
    make_id(&shared.target_definition.shared_generation_id, 111);
    const bool descriptor_ready = make_shared_descriptor(
        shared.target_definition.shared_cache_domain_id,
        &shared.target_definition.shared_object_descriptor);
    shared.owner_disposition = PersistentMountOwnerDisposition::OwnerPinRequired;
    shared.worker_id = expected_worker_id;
    shared.worker_pid = GetCurrentProcessId();
    shared.worker_creation_time = 1;
    fastfs::worker::MountWorkerPlan shared_plan;
    const bool shared_plan_ok = descriptor_ready &&
        build_persistent_mount_worker_plan(shared, &shared_plan, &status, &error);
    fastfs_runtime_id derived_pin{};
    fastfs_runtime_id derived_unpin{};
    check("shared-base 持久记录可重建完整只读 section plan 与稳定 pin/unpin ID",
          shared_plan_ok && status == FASTFS_STATUS_OK &&
              shared_plan.shared_base_section &&
              shared_plan.supported_capabilities ==
                  FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION &&
              derive_persistent_shared_owner_pin_ids(
                  shared, &derived_pin, &derived_unpin) &&
              fastfs_runtime_id_equal(&shared_plan.shared_pin_request_id,
                                      &derived_pin) &&
              fastfs_runtime_id_equal(&shared_plan.shared_unpin_request_id,
                                      &derived_unpin) &&
              !fastfs_runtime_id_equal(&derived_pin, &derived_unpin));
    fastfs::shared_content_store::ObjectDescriptor shared_descriptor;
    const bool decoded_shared_descriptor = shared_plan_ok &&
        fastfs::shared_content_store::decode_object_descriptor(
            shared_plan.shared_object_descriptor.data(),
            shared_plan.shared_object_descriptor.size(), &shared_descriptor);
    fastfs::shared_content_store::OwnerPinPeerIdentity peer;
    fastfs::shared_content_store::OwnerPinIntent intent;
    intent.client_id = shared_plan.worker_id;
    intent.view_id = shared_plan.shared_view_id;
    intent.pin_request_id = shared_plan.shared_pin_request_id;
    intent.unpin_request_id = shared_plan.shared_unpin_request_id;
    intent.holder_id = shared_plan.mount_id;
    intent.generation_id = shared_plan.shared_generation_id;
    intent.descriptor = shared_descriptor;
    const bool peer_ready = make_test_peer(&peer);
    intent.worker_identity = peer;
    shared.phase = PersistentMountOperationPhase::Ready;
    check(".fmo OwnerPinRequired、受保护 plan 与 OwnerPinIntent 可精确 cross-bind",
          decoded_shared_descriptor && peer_ready &&
              validate_persistent_shared_owner_pin_intent(
                  shared, shared_plan, intent, peer, &error));
    auto removing = shared;
    removing.phase = PersistentMountOperationPhase::Removing;
    check("Removing 阶段默认仍拒绝 PIN/claim OwnerPin cross-bind",
          !validate_persistent_shared_owner_pin_intent(
              removing, shared_plan, intent, peer, &error));
    check("只有 release-only 参数允许 Removing 阶段 OwnerPin cross-bind",
          validate_persistent_shared_owner_pin_intent(
              removing, shared_plan, intent, peer, &error, true));
    auto wrong_pin_intent = intent;
    wrong_pin_intent.pin_request_id = wrong_pin_intent.unpin_request_id;
    check("错误 pin request ID 不得通过 shared OwnerPin cross-bind",
          !validate_persistent_shared_owner_pin_intent(
              shared, shared_plan, wrong_pin_intent, peer, &error));
    auto wrong_peer_intent = intent;
    wrong_peer_intent.worker_identity.process_creation_time++;
    check("错误 Worker process identity 不得通过 shared OwnerPin cross-bind",
           !validate_persistent_shared_owner_pin_intent(
               shared, shared_plan, wrong_peer_intent, peer, &error));
    auto wrong_durable_worker = shared;
    wrong_durable_worker.worker_creation_time++;
    check(".fmo durable Worker creation-time 不匹配时拒绝 shared OwnerPin",
           !validate_persistent_shared_owner_pin_intent(
               wrong_durable_worker, shared_plan, intent, peer, &error));

    PersistentMountOperationRecord capability = operation;
    capability.target_definition.required_capabilities =
        FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR;
    check("缺少持久 supported-capability 证据时拒绝能力声明",
          rejected_with(capability, FASTFS_STATUS_UNSUPPORTED));

    PersistentMountOperationRecord nonzero_budget = operation;
    nonzero_budget.target_definition.requested_budget_bytes = 4096;
    check("当前 Worker capability 闭包不支持非零资源预算，必须在 arm 前拒绝",
          rejected_with(nonzero_budget, FASTFS_STATUS_UNSUPPORTED));

    PersistentMountOperationRecord unknown_capability = operation;
    unknown_capability.target_definition.required_capabilities =
        (static_cast<fastfs_runtime_capabilities_t>(1) << 63);
    check("未知 capability 按无效目标拒绝",
          rejected_with(unknown_capability, FASTFS_STATUS_INVALID_DATA));

    PersistentMountOperationRecord writable = operation;
    writable.target_definition.flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    writable.target_definition.upper_path = "C:\\FastFS-test\\upper";
    check("可写 target 不属于当前持久 Worker plan 子集",
          rejected_with(writable, FASTFS_STATUS_UNSUPPORTED));

    PersistentMountOperationRecord winfsp = operation;
    winfsp.target_definition.frontend = FASTFS_FRONTEND_WINFSP;
    {
        fastfs::worker::MountWorkerPlan winfsp_plan;
        fastfs_status_t winfsp_status = FASTFS_STATUS_INTERNAL;
        std::string winfsp_error;
        check("Service-owned 持久挂载支持显式 WinFsp（Worker 启动时执行受控 DLL + 签名校验）",
              build_persistent_mount_worker_plan(
                  winfsp, &winfsp_plan, &winfsp_status, &winfsp_error) &&
              winfsp_status == FASTFS_STATUS_OK &&
              winfsp_plan.frontend == FASTFS_FRONTEND_WINFSP);
    }

    PersistentMountOperationRecord unknown_fe = operation;
    unknown_fe.target_definition.frontend = 99u;
    check("Service-owned 持久挂载拒绝未知前端 ID",
          rejected_with(unknown_fe, FASTFS_STATUS_INVALID_DATA));

    PersistentMountOperationRecord bad_source = operation;
    bad_source.target_definition.source =
        std::string("C:\\FastFS-test\\") + "\xC3\x28";
    check("非法 UTF-8 source 路径拒绝",
          rejected_with(bad_source, FASTFS_STATUS_INVALID_DATA));

    PersistentMountOperationRecord bad_mountpoint = operation;
    bad_mountpoint.target_definition.mount_point = "relative\\mount";
    check("非绝对 mount-point 拒绝",
          rejected_with(bad_mountpoint, FASTFS_STATUS_INVALID_DATA));

    PersistentMountOperationRecord invalid_plan_ids = operation;
    invalid_plan_ids.target_definition.mount_id =
        invalid_plan_ids.request_key.client_id;
    check("Worker plan ID 域冲突由 plan validator 拒绝",
          rejected_with(invalid_plan_ids, FASTFS_STATUS_INVALID_ARGUMENT));

    PersistentMountOperationRecord bad_upper = operation;
    bad_upper.target_definition.flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    bad_upper.target_definition.upper_path = "relative\\upper";
    check("非法 upper 路径的 target 拒绝",
          rejected_with(bad_upper, FASTFS_STATUS_INVALID_DATA));

    PersistentMountOperationRecord missing_request_id = operation;
    fastfs_runtime_id_init(&missing_request_id.request_key.request_id);
    check("缺失 request ID 拒绝",
          rejected_with(missing_request_id, FASTFS_STATUS_INVALID_ARGUMENT));

    PersistentMountOperationRecord malformed_worker_id = operation;
    malformed_worker_id.worker_id.abi_version = 0;
    malformed_worker_id.worker_id.bytes[0] = 1;
    check("结构无效的非零记录 Worker ID 拒绝",
          rejected_with(malformed_worker_id, FASTFS_STATUS_INVALID_ARGUMENT));

    std::cout << "persistent_mount_worker_plan: " << (checks - failures)
              << '/' << checks << " PASS\n";
    return failures == 0 ? 0 : 1;
}
