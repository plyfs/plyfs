/**
 * @file persistent_mount_removal_coordinator.h
 *
 * FA10 SHARE-81：Service-owned durable REMOVE 状态机。该类型自身不注册 pipe route、
 * 不启动/强杀进程；operation-key wire 由 ServiceHost 在锁外调用它，平台绑定必须
 * 使用精确 Worker/registration/owner proof。
 */

#ifndef FASTFS_PERSISTENT_MOUNT_REMOVAL_COORDINATOR_H
#define FASTFS_PERSISTENT_MOUNT_REMOVAL_COORDINATOR_H

#include "persistent_mount_catalog.h"

#include <cstdint>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace fastfs::service {

struct PersistentMountRemovalWorkerSnapshot final {
    PersistentMountOperationWorkerObservation worker =
        PersistentMountOperationWorkerObservation::Unknown;
    fastfs_worker_id worker_id{};
    uint32_t worker_pid = 0;
    uint64_t worker_creation_time = 0;
    bool registration_matches = false;
    bool registration_cleared = false;
    uint64_t registration_epoch = 0;
    bool worker_control_ready = false;

    PersistentMountRemovalWorkerSnapshot() noexcept
    {
        fastfs_runtime_id_init(&worker_id);
    }
};

/*
 * Proof returned only after the Service-side owner protocol positively confirms
 * Released (or positively proves that no owner pin was ever established).
 */
struct PersistentMountRemovalOwnerFence final {
    bool fenced = false;
    fastfs_worker_id worker_id{};
    uint32_t worker_pid = 0;
    uint64_t worker_creation_time = 0;
    uint64_t service_epoch = 0;
    uint64_t proof_revision = 0;

    PersistentMountRemovalOwnerFence() noexcept
    {
        fastfs_runtime_id_init(&worker_id);
    }
};

/*
 * Production implementation belongs to ServiceHost/ServicePipeServer wiring.
 * Every callback is synchronous and fail closed. In particular:
 * - observe_worker returns process identity from a pinned process HANDLE (or a
 *   verified current-epoch Worker reconnect), not PID existence alone;
 * - request_graceful_stop_and_wait may issue only cooperative STOP and returns
 *   true only after exact original-process-handle exit; it must never Terminate;
 * - revoke_shared_grant_or_confirm_revoking runs after durable Removing and
 *   before STOP, so new shared claims are fenced before the Worker closes;
 * - deactivate_participant and clear_registration are idempotent and return true
 *   only after exact revocation or positive proof that the current epoch is clear;
 * - release_owner_and_prove_fence returns true only after exact Released/no-owner
 *   proof and a nonzero proof revision for this exact Worker and Service epoch;
 * - remove_shared_grant_or_confirm_absent runs only after that owner fence.
 *
 * Implementations must not hold the pipe dispatch/catalog mutex while calling OS,
 * Worker-control, registry, ResourceCoordinator, or Store operations.
 */
class PersistentMountRemovalRuntime {
public:
    virtual ~PersistentMountRemovalRuntime() = default;

    /* Production providers must bind ServiceHost/queue shutdown here. Once
     * cancellation is observed, the coordinator leaves durable state for retry. */
    virtual bool cancellation_requested() const noexcept = 0;

    virtual bool observe_worker(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch,
        PersistentMountRemovalWorkerSnapshot *out) noexcept = 0;

    virtual bool request_graceful_stop_and_wait(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept = 0;

    virtual bool revoke_shared_grant_or_confirm_revoking(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept = 0;

    virtual bool deactivate_participant_or_confirm_inactive(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept = 0;

    virtual bool clear_registration_or_confirm_absent(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept = 0;

    virtual bool release_owner_and_prove_fence(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch,
        PersistentMountRemovalOwnerFence *out) noexcept = 0;

    virtual bool remove_shared_grant_or_confirm_absent(
        const PersistentMountOperationRecord &operation,
        uint64_t current_service_epoch) noexcept = 0;
};

enum class PersistentMountRemovalCode : uint32_t {
    Removed = 1,
    Pending = 2,
    Busy = 3,
    NotFound = 4,
    Conflict = 5,
    Io = 6,
    Invalid = 7
};

struct PersistentMountRemovalResult final {
    PersistentMountRemovalCode code = PersistentMountRemovalCode::Invalid;
    PersistentMountOperationPhase phase = PersistentMountOperationPhase::Accepted;
    uint64_t record_revision = 0;
    bool stop_attempted = false;
    bool catalog_finalized = false;
};

/*
 * Durable order:
 * Ready -> journal Removing fence -> cooperative STOP/exact death -> participant
 * deactivate -> registration clear -> exact owner fence -> journal Removed ->
 * .fpm finalizer. Any ambiguity leaves the durable operation at Removing and
 * leaves .fpm intact. Process-wide concurrent operations for one stable Worker ID fail Busy,
 * including calls made through accidentally duplicated coordinator objects.
 */
class PersistentMountRemovalCoordinator final {
public:
    PersistentMountRemovalCoordinator(
        PersistentMountOperationJournal &journal,
        PersistentMountRemovalRuntime &runtime,
        uint64_t current_service_epoch) noexcept
        : journal_(journal), runtime_(runtime),
          current_service_epoch_(current_service_epoch) {}

    PersistentMountRemovalCoordinator(
        const PersistentMountRemovalCoordinator &) = delete;
    PersistentMountRemovalCoordinator &operator=(
        const PersistentMountRemovalCoordinator &) = delete;

    PersistentMountRemovalResult remove(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &original_subject_sid,
        std::string *error = nullptr) noexcept;

private:
    struct WorkerIdLess final {
        bool operator()(const fastfs_worker_id &left,
                        const fastfs_worker_id &right) const noexcept;
    };

    static bool claim_worker(const fastfs_worker_id &worker_id) noexcept;
    static void release_worker(const fastfs_worker_id &worker_id) noexcept;
    PersistentMountRemovalResult run(
        PersistentMountOperationRecord operation,
        std::string *error);
    PersistentMountRemovalResult finalize(
        const PersistentMountOperationRecord &operation,
        std::string *error) noexcept;

    PersistentMountOperationJournal &journal_;
    PersistentMountRemovalRuntime &runtime_;
    const uint64_t current_service_epoch_;
    /* Process-wide: two accidentally constructed coordinators cannot STOP one Worker twice. */
    static std::mutex in_flight_mutex_;
    static std::set<fastfs_worker_id, WorkerIdLess> in_flight_workers_;
};

} // namespace fastfs::service

#endif /* FASTFS_PERSISTENT_MOUNT_REMOVAL_COORDINATOR_H */
