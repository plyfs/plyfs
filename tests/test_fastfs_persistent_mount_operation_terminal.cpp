/**
 * FA06.11 §6.2：逐 operation 终态投影专项。
 *
 * 只验证纯投影规则与 wire 编码：终态、Worker 观察、owner/claim 释放事实、
 * 旧 epoch 标记。不启动 Service、不连接任何 pipe、不触碰固定实例。
 */
#include "runtime/service/persistent_mount_operation_terminal.h"

#include <cstdio>
#include <string>

namespace {

unsigned passed = 0;
unsigned failed = 0;

void check(const char *label, bool ok)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", label);
    ok ? ++passed : ++failed;
}

fastfs::service::PersistentMountOperationRecord make_record(
    fastfs::service::PersistentMountOperationPhase phase,
    uint64_t record_epoch)
{
    fastfs::service::PersistentMountOperationRecord record{};
    record.request_key.struct_size =
        static_cast<uint32_t>(sizeof(record.request_key));
    record.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&record.request_key.client_id);
    fastfs_runtime_id_init(&record.request_key.request_id);
    for (size_t index = 0; index < sizeof(record.request_key.client_id.bytes);
         ++index) {
        record.request_key.client_id.bytes[index] =
            static_cast<uint8_t>(index + 1);
        record.request_key.request_id.bytes[index] =
            static_cast<uint8_t>(index + 33);
    }
    record.record_revision = 7;
    record.service_epoch = record_epoch;
    record.phase = phase;
    record.owner_disposition =
        fastfs::service::PersistentMountOwnerDisposition::NoOwner;
    return record;
}

} // namespace

int main()
{
    using namespace fastfs::service;
    constexpr uint64_t k_epoch = 42;

    /* 1. READY 需要 Service 侧的 READY 证明。 */
    {
        PersistentMountOperationTerminalProjection projection{};
        const auto record = make_record(PersistentMountOperationPhase::Ready,
                                        k_epoch);
        check("Ready + READY 证明投影为 READY",
              project_persistent_mount_operation_terminal(
                  record, true, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.terminal_state == FASTFS_OPERATION_TERMINAL_READY);
        check("Ready 无 READY 证明投影为 PENDING",
              project_persistent_mount_operation_terminal(
                  record, false, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.terminal_state == FASTFS_OPERATION_TERMINAL_PENDING);
    }

    /* 2. 其余 durable phase 的终态映射。 */
    {
        PersistentMountOperationTerminalProjection projection{};
        const auto removing =
            make_record(PersistentMountOperationPhase::Removing, k_epoch);
        const auto removed =
            make_record(PersistentMountOperationPhase::Removed, k_epoch);
        const auto cancelled =
            make_record(PersistentMountOperationPhase::Cancelled, k_epoch);
        const auto accepted =
            make_record(PersistentMountOperationPhase::Accepted, k_epoch);
        check("Removing 投影为 REMOVING",
              project_persistent_mount_operation_terminal(
                  removing, false, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.terminal_state == FASTFS_OPERATION_TERMINAL_REMOVING);
        check("Removed 投影为 REMOVED",
              project_persistent_mount_operation_terminal(
                  removed, false, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.terminal_state == FASTFS_OPERATION_TERMINAL_REMOVED);
        check("Cancelled 投影为 CANCELLED",
              project_persistent_mount_operation_terminal(
                  cancelled, false, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.terminal_state ==
                      FASTFS_OPERATION_TERMINAL_CANCELLED);
        check("Accepted 投影为 PENDING",
              project_persistent_mount_operation_terminal(
                  accepted, false, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.terminal_state == FASTFS_OPERATION_TERMINAL_PENDING);
    }

    /* 3. 旧 epoch 显式标记，不投影成当前终态。 */
    {
        PersistentMountOperationTerminalProjection projection{};
        const auto record = make_record(PersistentMountOperationPhase::Ready,
                                        k_epoch - 1);
        check("旧 epoch 记录投影为 STALE_EPOCH",
              project_persistent_mount_operation_terminal(
                  record, true, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.terminal_state ==
                      FASTFS_OPERATION_TERMINAL_STALE_EPOCH);
        check("旧 epoch 仍保留原 phase",
              projection.operation_phase ==
                  static_cast<uint32_t>(PersistentMountOperationPhase::Ready));
        check("旧 epoch 仍记录 record epoch",
              projection.record_service_epoch == k_epoch - 1 &&
                  projection.current_service_epoch == k_epoch);
    }

    /* 4. 过期临时挂载投影为 FAILED。 */
    {
        PersistentMountOperationTerminalProjection projection{};
        const auto record = make_record(PersistentMountOperationPhase::Ready,
                                        k_epoch);
        check("过期临时挂载投影为 FAILED",
              project_persistent_mount_operation_terminal(
                  record, true, true, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.terminal_state == FASTFS_OPERATION_TERMINAL_FAILED);
    }

    /* 5. Worker 观察与 claim/owner 释放事实。 */
    {
        PersistentMountOperationTerminalProjection projection{};
        PersistentMountRemovalWorkerSnapshot snapshot{};
        snapshot.worker = PersistentMountOperationWorkerObservation::ExactAlive;
        snapshot.registration_epoch = k_epoch;
        snapshot.registration_matches = true;
        snapshot.registration_cleared = false;
        const auto record = make_record(PersistentMountOperationPhase::Ready,
                                        k_epoch);
        check("ExactAlive 投影为 WORKER_EXACT_ALIVE",
              project_persistent_mount_operation_terminal(
                  record, true, false, snapshot, true, k_epoch, &projection) &&
                  projection.worker_observation ==
                      FASTFS_OPERATION_WORKER_EXACT_ALIVE);
        check("registration 未清除时 claim 未释放", !projection.claim_released);
        check("NoOwner 视为 owner 已释放", projection.owner_released);

        snapshot.worker = PersistentMountOperationWorkerObservation::ExactDead;
        snapshot.registration_cleared = true;
        check("ExactDead 投影为 WORKER_EXACT_DEAD",
              project_persistent_mount_operation_terminal(
                  record, false, false, snapshot, true, k_epoch, &projection) &&
                  projection.worker_observation ==
                      FASTFS_OPERATION_WORKER_EXACT_DEAD);
        check("registration 清除后 claim 已释放", projection.claim_released);

        snapshot.worker = PersistentMountOperationWorkerObservation::IdentityMismatch;
        check("IdentityMismatch 投影为 WORKER_IDENTITY_MISMATCH",
              project_persistent_mount_operation_terminal(
                  record, false, false, snapshot, true, k_epoch, &projection) &&
                  projection.worker_observation ==
                      FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH);

        check("未观察 Worker 时投影为 UNKNOWN",
              project_persistent_mount_operation_terminal(
                  record, false, false, PersistentMountRemovalWorkerSnapshot{},
                  false, k_epoch, &projection) &&
                  projection.worker_observation ==
                      FASTFS_OPERATION_WORKER_UNKNOWN);
    }

    /* 6. OwnerPinRequired 的终态才释放 owner。 */
    {
        PersistentMountOperationTerminalProjection projection{};
        auto record = make_record(PersistentMountOperationPhase::Ready, k_epoch);
        record.owner_disposition =
            PersistentMountOwnerDisposition::OwnerPinRequired;
        check("OwnerPinRequired 在非终态不释放 owner",
              project_persistent_mount_operation_terminal(
                  record, true, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  !projection.owner_released);
        record.phase = PersistentMountOperationPhase::Removed;
        check("OwnerPinRequired 在 Removed 终态释放 owner",
              project_persistent_mount_operation_terminal(
                  record, false, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.owner_released);
    }

    /* 6b. 当前 epoch 的 owner fence 是 owner 已释放的精确证明。 */
    {
        PersistentMountOperationTerminalProjection projection{};
        auto record = make_record(PersistentMountOperationPhase::Ready, k_epoch);
        record.owner_disposition =
            PersistentMountOwnerDisposition::OwnerPinRequired;
        PersistentMountRetryAudit audit{};
        audit.attempt = 1;
        audit.owner_fence_service_epoch = k_epoch;
        record.retry_history.push_back(audit);
        check("当前 epoch 的 owner fence 释放 owner",
              project_persistent_mount_operation_terminal(
                  record, false, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  projection.owner_released &&
                  projection.owner_fence_service_epoch == k_epoch);
        audit.owner_fence_service_epoch = k_epoch - 1;
        record.retry_history.back() = audit;
        check("旧 epoch 的 owner fence 不释放 owner",
              project_persistent_mount_operation_terminal(
                  record, false, false, PersistentMountRemovalWorkerSnapshot{},
                  true, k_epoch, &projection) &&
                  !projection.owner_released);
    }

    /* 7. wire 编码：合法 reply 通过，越界/非零错误字段被拒绝。 */
    {
        fastfs_service_persistent_mount_operation_terminal_reply reply{};
        fastfs_service_persistent_mount_operation_terminal_reply_init(&reply);
        reply.status = FASTFS_STATUS_OK;
        reply.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVED;
        reply.operation_phase = 8;
        reply.worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
        reply.owner_disposition = FASTFS_OPERATION_OWNER_NONE;
        reply.owner_released = 1;
        reply.claim_released = 1;
        reply.record_service_epoch = k_epoch;
        reply.current_service_epoch = k_epoch;
        reply.registration_epoch = k_epoch;
        reply.record_revision = 7;
        check("合法终态 reply 通过 wire 校验",
              fastfs_service_persistent_mount_operation_terminal_reply_is_valid(
                  &reply));
        reply.terminal_state = FASTFS_OPERATION_TERMINAL_STALE_EPOCH + 1;
        check("越界终态被 wire 校验拒绝",
              !fastfs_service_persistent_mount_operation_terminal_reply_is_valid(
                  &reply));
        reply.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVED;
        reply.status = FASTFS_STATUS_NOT_FOUND;
        reply.record_service_epoch = k_epoch;
        check("非 OK reply 必须不携带终态字段",
              !fastfs_service_persistent_mount_operation_terminal_reply_is_valid(
                  &reply));
    }

    /* 8. 请求编码：请求必须携带有效 Manager 身份与 request key。 */
    {
        fastfs_service_persistent_mount_operation_terminal_request request{};
        fastfs_service_persistent_mount_operation_terminal_request_init(&request);
        check("空请求不被接受",
              !fastfs_service_persistent_mount_operation_terminal_request_is_valid(
                  &request));
    }

    std::printf("==== FA06.11 terminal projection: %u/%u PASS ====\n", passed,
                passed + failed);
    return failed ? 1 : 0;
}
