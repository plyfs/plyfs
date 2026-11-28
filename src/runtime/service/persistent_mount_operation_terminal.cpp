/**
 * @file persistent_mount_operation_terminal.cpp
 *
 * FA06.11 §6.2：逐 operation 终态投影实现（纯函数）。
 */

#include "persistent_mount_operation_terminal.h"

namespace fastfs::service {
namespace {

uint32_t worker_observation_value(
    PersistentMountOperationWorkerObservation observation) noexcept
{
    switch (observation) {
    case PersistentMountOperationWorkerObservation::None:
        return FASTFS_OPERATION_WORKER_NONE;
    case PersistentMountOperationWorkerObservation::ExactAlive:
        return FASTFS_OPERATION_WORKER_EXACT_ALIVE;
    case PersistentMountOperationWorkerObservation::ExactDead:
        return FASTFS_OPERATION_WORKER_EXACT_DEAD;
    case PersistentMountOperationWorkerObservation::IdentityMismatch:
        return FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH;
    case PersistentMountOperationWorkerObservation::Unknown:
    default:
        return FASTFS_OPERATION_WORKER_UNKNOWN;
    }
}

uint32_t owner_disposition_value(
    PersistentMountOwnerDisposition disposition) noexcept
{
    switch (disposition) {
    case PersistentMountOwnerDisposition::NoOwner:
        return FASTFS_OPERATION_OWNER_NONE;
    case PersistentMountOwnerDisposition::OwnerPinRequired:
        return FASTFS_OPERATION_OWNER_PIN_REQUIRED;
    case PersistentMountOwnerDisposition::Unknown:
    default:
        return FASTFS_OPERATION_OWNER_UNKNOWN;
    }
}

uint32_t terminal_state_for_phase(PersistentMountOperationPhase phase,
                                   bool ready_proven) noexcept
{
    switch (phase) {
    case PersistentMountOperationPhase::Ready:
        return ready_proven ? FASTFS_OPERATION_TERMINAL_READY
                            : FASTFS_OPERATION_TERMINAL_PENDING;
    case PersistentMountOperationPhase::Removing:
        return FASTFS_OPERATION_TERMINAL_REMOVING;
    case PersistentMountOperationPhase::Removed:
        return FASTFS_OPERATION_TERMINAL_REMOVED;
    case PersistentMountOperationPhase::Cancelled:
        return FASTFS_OPERATION_TERMINAL_CANCELLED;
    case PersistentMountOperationPhase::Accepted:
    case PersistentMountOperationPhase::LaunchArmed:
    case PersistentMountOperationPhase::WorkerIdentified:
    case PersistentMountOperationPhase::WorkerStartArmed:
    case PersistentMountOperationPhase::CatalogCommitted:
        return FASTFS_OPERATION_TERMINAL_PENDING;
    default:
        return FASTFS_OPERATION_TERMINAL_UNKNOWN;
    }
}

} // namespace

bool project_persistent_mount_operation_terminal(
    const PersistentMountOperationRecord &operation,
    bool ready_proven,
    bool expired,
    const PersistentMountRemovalWorkerSnapshot &worker,
    bool worker_observed,
    uint64_t current_service_epoch,
    PersistentMountOperationTerminalProjection *out)
{
    if (out == nullptr || current_service_epoch == 0 ||
        operation.record_revision == 0 || operation.service_epoch == 0) {
        return false;
    }
    PersistentMountOperationTerminalProjection projection{};
    projection.record_service_epoch = operation.service_epoch;
    projection.current_service_epoch = current_service_epoch;
    projection.record_revision = operation.record_revision;
    projection.operation_phase = static_cast<uint32_t>(operation.phase);
    projection.owner_disposition = owner_disposition_value(
        operation.owner_disposition);

    if (worker_observed) {
        projection.worker_observation = worker_observation_value(worker.worker);
        projection.registration_epoch = worker.registration_epoch;
        projection.claim_released = worker.registration_cleared;
    } else {
        projection.worker_observation = FASTFS_OPERATION_WORKER_UNKNOWN;
        projection.registration_epoch = 0;
        projection.claim_released = false;
    }

    const bool owner_without_pin =
        operation.owner_disposition == PersistentMountOwnerDisposition::NoOwner;
    const bool terminal_phase =
        operation.phase == PersistentMountOperationPhase::Removed ||
        operation.phase == PersistentMountOperationPhase::Cancelled;
    /*
     * The durable record keeps the owner fence epoch in the retry audit.
     * A fence that belongs to the current Service epoch is the exact
     * proof that the owner pin of this Worker was released.
     */
    if (!operation.retry_history.empty()) {
        const auto &latest = operation.retry_history.back();
        projection.owner_fence_service_epoch = latest.owner_fence_service_epoch;
    }
    const bool fenced_in_current_epoch =
        projection.owner_fence_service_epoch != 0 &&
        projection.owner_fence_service_epoch == current_service_epoch;
    projection.owner_released =
        owner_without_pin || terminal_phase || fenced_in_current_epoch;

    if (operation.service_epoch != current_service_epoch) {
        /* 旧 epoch 的事实只作为历史保留，不投影成当前终态。 */
        projection.terminal_state =
            FASTFS_OPERATION_TERMINAL_STALE_EPOCH;
    } else if (expired) {
        projection.terminal_state = FASTFS_OPERATION_TERMINAL_FAILED;
    } else {
        projection.terminal_state = terminal_state_for_phase(operation.phase,
                                                              ready_proven);
    }
    *out = projection;
    return true;
}

} // namespace fastfs::service
