/**
 * @file persistent_mount_operation_admission.h
 *
 * Service-internal bounded admission bridge for durable persistent mounts.
 */

#ifndef FASTFS_PERSISTENT_MOUNT_OPERATION_ADMISSION_H
#define FASTFS_PERSISTENT_MOUNT_OPERATION_ADMISSION_H

#include "persistent_mount_catalog.h"
#include "service_worker_launch_queue.h"

#include <functional>

namespace fastfs::service {

struct PersistentMountOperationAdmissionResult final {
    PersistentMountOperationJournalResult journal_result =
        PersistentMountOperationJournalResult::Invalid;
    fastfs_status_t queue_status = FASTFS_STATUS_INTERNAL;
    PersistentMountOperationRecord operation;
    bool durable_accepted = false;
    bool queued = false;
};

/*
 * Coordinates only the in-process order of bounded queue capacity and the
 * durable Accepted journal record. It deliberately does not expose a pipe or
 * advertise a Service capability. A caller must retain a recovery dispatcher
 * for durable_accepted && !queued outcomes before reporting them as accepted.
 */
class PersistentMountOperationAdmission final {
public:
    using TaskFactory = std::function<ServiceWorkerLaunchQueue::Task(
        const PersistentMountOperationRecord &accepted)>;

    PersistentMountOperationAdmission(
        PersistentMountOperationJournal &journal,
        ServiceWorkerLaunchQueue &queue) noexcept
        : journal_(journal), queue_(queue) {}

    PersistentMountOperationAdmissionResult submit(
        uint64_t service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        const PersistentMountDefinition &definition,
        uint64_t expected_catalog_revision,
        ServiceWorkerLaunchQueue::Task task,
        ServiceWorkerLaunchQueue::OnDiscard on_discard =
            ServiceWorkerLaunchQueue::OnDiscard{});

    /*
     * 与 submit 相同的 durable 顺序，但允许队列任务拿到本次 exact
     * Accepted record。这样 Accepted dispatcher 可以在同一个已预留 slot
     * 中执行，不必先提交一个 trampoline 再二次 enqueue，避免容量竞争。
     */
    PersistentMountOperationAdmissionResult submit_with_operation(
        uint64_t service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        const PersistentMountDefinition &definition,
        uint64_t expected_catalog_revision,
        TaskFactory task_factory,
        ServiceWorkerLaunchQueue::OnDiscard on_discard =
            ServiceWorkerLaunchQueue::OnDiscard{});

private:
    PersistentMountOperationJournal &journal_;
    ServiceWorkerLaunchQueue &queue_;
};

} // namespace fastfs::service

#endif /* FASTFS_PERSISTENT_MOUNT_OPERATION_ADMISSION_H */
