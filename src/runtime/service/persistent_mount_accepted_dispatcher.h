/**
 * @file persistent_mount_accepted_dispatcher.h
 *
 * Service-internal dispatch of durable Accepted persistent-mount operations.
 */

#ifndef FASTFS_PERSISTENT_MOUNT_ACCEPTED_DISPATCHER_H
#define FASTFS_PERSISTENT_MOUNT_ACCEPTED_DISPATCHER_H

#include "persistent_mount_catalog.h"
#include "service_worker_launch_queue.h"

#include <functional>
#include <string>

namespace fastfs::service {

/*
 * A launcher may report NoWorkerCreated only after it proves that no child or
 * cleanup HANDLE remains and any pre-Resume admission was rolled back. Every
 * other result deliberately preserves the durable LaunchArmed (or later)
 * state; uncertainty is never converted back to Accepted.
 */
enum class PersistentMountWorkerLaunchOutcome : uint32_t {
    NotInvoked = 0,
    NoWorkerCreated = 1,
    WorkerMayExist = 2
};

struct PersistentMountAcceptedDispatchResult final {
    PersistentMountOperationJournalResult journal_result =
        PersistentMountOperationJournalResult::Invalid;
    PersistentMountOperationJournalResult rollback_result =
        PersistentMountOperationJournalResult::Invalid;
    PersistentMountWorkerLaunchOutcome launch_outcome =
        PersistentMountWorkerLaunchOutcome::NotInvoked;
    PersistentMountOperationRecord operation;
    std::wstring worker_plan_path;
    std::string worker_control_pipe;
    std::string error;
    bool launcher_invoked = false;
    bool returned_to_accepted = false;
};

class PersistentMountAcceptedDispatcher final {
public:
    using LaunchAttempt = std::function<PersistentMountWorkerLaunchOutcome(
        const PersistentMountOperationRecord &armed_operation,
        const std::wstring &worker_plan_path,
        const std::string &worker_control_pipe,
        HANDLE stop_event)>;
    using Completion = std::function<void(
        const PersistentMountAcceptedDispatchResult &result)>;

    PersistentMountAcceptedDispatcher(
        PersistentMountOperationJournal &journal,
        ServiceWorkerLaunchQueue &queue,
        uint64_t service_epoch,
        PersistentMountLaunchProtocol launch_protocol =
            PersistentMountLaunchProtocol::LegacyUnpinned) noexcept
        : journal_(journal), queue_(queue), service_epoch_(service_epoch),
          launch_protocol_(launch_protocol) {}

    /*
     * Enqueue one previously durable Accepted snapshot. The task re-reads the
     * .fmo by request key/SID and revision before strict arm_launch; stale or
     * cancelled snapshots therefore cannot start a Worker. If queue shutdown
     * discards the task, the durable operation remains Accepted for recovery.
     * The dispatcher, journal and queue must outlive all accepted tasks.
     */
    fastfs_status_t enqueue(
        const PersistentMountOperationRecord &accepted_snapshot,
        LaunchAttempt launch_attempt,
        Completion completion = Completion{},
        const fastfs_runtime_id *shared_grant_id = nullptr,
        uint64_t shared_grant_revision = 0);

    /*
     * 在调用方已经持有 ServiceWorkerLaunchQueue slot 时执行一次 dispatch。
     * 仅供 PersistentMountOperationAdmission 的单 slot 接线使用；普通
     * 调用应继续使用 enqueue，避免绕过有界队列。
     */
    PersistentMountAcceptedDispatchResult dispatch_inline(
        const PersistentMountOperationRecord &accepted_snapshot,
        HANDLE stop_event,
        LaunchAttempt launch_attempt,
        const fastfs_runtime_id *shared_grant_id = nullptr,
        uint64_t shared_grant_revision = 0);

private:
    PersistentMountAcceptedDispatchResult dispatch(
        const PersistentMountOperationRecord &accepted_snapshot,
        HANDLE stop_event,
        const LaunchAttempt &launch_attempt,
        const fastfs_runtime_id *shared_grant_id,
        uint64_t shared_grant_revision);

    PersistentMountOperationJournal &journal_;
    ServiceWorkerLaunchQueue &queue_;
    uint64_t service_epoch_ = 0;
    PersistentMountLaunchProtocol launch_protocol_ =
        PersistentMountLaunchProtocol::LegacyUnpinned;
};

} // namespace fastfs::service

#endif /* FASTFS_PERSISTENT_MOUNT_ACCEPTED_DISPATCHER_H */
