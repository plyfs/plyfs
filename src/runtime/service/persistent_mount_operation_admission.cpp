#include "persistent_mount_operation_admission.h"
#include "persistent_mount_worker_plan.h"

#include <limits>
#include <utility>

namespace fastfs::service {

PersistentMountOperationAdmissionResult
PersistentMountOperationAdmission::submit(
    uint64_t service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    const PersistentMountDefinition &definition,
    uint64_t expected_catalog_revision,
    ServiceWorkerLaunchQueue::Task task,
    ServiceWorkerLaunchQueue::OnDiscard on_discard)
{
    PersistentMountOperationAdmissionResult result;
    if (!task) return result;
    try {
        return submit_with_operation(
            service_epoch, request_key, subject_sid, definition,
            expected_catalog_revision,
            [task = std::move(task)](
                const PersistentMountOperationRecord &) mutable {
                return task;
            },
            std::move(on_discard));
    } catch (...) {
        result.journal_result = PersistentMountOperationJournalResult::Io;
        result.queue_status = FASTFS_STATUS_INTERNAL;
        return result;
    }
}

PersistentMountOperationAdmissionResult
PersistentMountOperationAdmission::submit_with_operation(
    uint64_t service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    const PersistentMountDefinition &definition,
    uint64_t expected_catalog_revision,
    TaskFactory task_factory,
    ServiceWorkerLaunchQueue::OnDiscard on_discard)
{
    PersistentMountOperationAdmissionResult result;
    if (!task_factory) return result;

    /* The durable journal schema accepts a broader definition than the
     * currently implemented Service-owned Worker plan. Check the exact launch
     * subset before reserving capacity or writing Accepted, so unsupported
     * requests cannot become durable work that no Worker can consume. */
    if (expected_catalog_revision == std::numeric_limits<uint64_t>::max()) {
        result.journal_result = PersistentMountOperationJournalResult::Invalid;
        result.queue_status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    PersistentMountOperationRecord preflight{};
    preflight.request_key = request_key;
    preflight.subject_sid = subject_sid;
    preflight.expected_catalog_revision = expected_catalog_revision;
    preflight.target_definition = definition;
    preflight.target_definition.revision = expected_catalog_revision + 1;
    if (!persistent_mount_worker_id(preflight.target_definition.mount_id,
                                    &preflight.worker_id)) {
        result.journal_result = PersistentMountOperationJournalResult::Invalid;
        result.queue_status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    fastfs::worker::MountWorkerPlan preflight_plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    if (!build_persistent_mount_worker_plan(
            preflight, &preflight_plan, &plan_status, &plan_error)) {
        result.journal_result = PersistentMountOperationJournalResult::Invalid;
        result.queue_status = plan_status;
        return result;
    }

    /* 查询在 reserve 前进行，保证满载时同意图重放仍为无副作用 Replay。 */
    PersistentMountOperationRecord existing;
    const PersistentMountOperationJournalResult lookup = journal_.lookup(
        request_key, subject_sid, &existing, nullptr);
    if (lookup == PersistentMountOperationJournalResult::Found) {
        result.journal_result = journal_.accept(
            service_epoch, request_key, subject_sid, definition,
            expected_catalog_revision, &result.operation, nullptr);
        if (result.journal_result ==
            PersistentMountOperationJournalResult::Replay) {
            result.durable_accepted = true;
            result.queue_status = FASTFS_STATUS_OK;
        } else if (result.journal_result ==
                   PersistentMountOperationJournalResult::Cancelled) {
            /* 终态重放不是受理；不得重新占槽、重排队或伪报 Accepted。 */
            result.queue_status = FASTFS_STATUS_BUSY;
        } else if (result.journal_result ==
                       PersistentMountOperationJournalResult::RemovalInProgress ||
                   result.journal_result ==
                       PersistentMountOperationJournalResult::Removed) {
            /* 终态/移除 fence 不得被同 key MOUNT 重放成一次新受理。 */
            result.queue_status = FASTFS_STATUS_BUSY;
        } else if (result.journal_result !=
                   PersistentMountOperationJournalResult::Created) {
            /* 不把冲突 key 对应的另一个 subject/intent 回传给调用方。 */
            result.operation = PersistentMountOperationRecord{};
        }
        return result;
    }
    if (lookup != PersistentMountOperationJournalResult::NotFound) {
        result.journal_result = lookup;
        return result;
    }

    ServiceWorkerLaunchQueue::Reservation reservation;
    result.queue_status = queue_.reserve(&reservation);
    if (result.queue_status != FASTFS_STATUS_OK) {
        result.journal_result = result.queue_status == FASTFS_STATUS_BUSY
            ? PersistentMountOperationJournalResult::Busy
            : PersistentMountOperationJournalResult::Invalid;
        return result;
    }

    result.journal_result = journal_.accept(
        service_epoch, request_key, subject_sid, definition,
        expected_catalog_revision, &result.operation, nullptr);
    if (result.journal_result != PersistentMountOperationJournalResult::Created) {
        reservation.reset();
        if (result.journal_result ==
            PersistentMountOperationJournalResult::Replay) {
            result.durable_accepted = true;
            result.queue_status = FASTFS_STATUS_OK;
        } else if (result.journal_result ==
                   PersistentMountOperationJournalResult::Cancelled) {
            /* 即使 reserve 与 durable CANCEL 并发竞争，也不能复活终态。 */
            result.queue_status = FASTFS_STATUS_BUSY;
        } else if (result.journal_result ==
                       PersistentMountOperationJournalResult::RemovalInProgress ||
                   result.journal_result ==
                       PersistentMountOperationJournalResult::Removed) {
            result.queue_status = FASTFS_STATUS_BUSY;
        } else {
            result.operation = PersistentMountOperationRecord{};
        }
        return result;
    }

    ServiceWorkerLaunchQueue::Task task;
    try {
        task = task_factory(result.operation);
    } catch (...) {
        reservation.reset();
        result.journal_result = PersistentMountOperationJournalResult::Io;
        result.queue_status = FASTFS_STATUS_INTERNAL;
        return result;
    }
    if (!task) {
        reservation.reset();
        result.journal_result = PersistentMountOperationJournalResult::Invalid;
        result.queue_status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    result.durable_accepted = true;
    result.queue_status = reservation.commit(
        std::move(task), std::move(on_discard));
    result.queued = result.queue_status == FASTFS_STATUS_OK;
    return result;
}

} // namespace fastfs::service
