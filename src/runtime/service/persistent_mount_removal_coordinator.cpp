#include "persistent_mount_removal_coordinator.h"

#include <cstring>
#include <limits>
#include <utility>

namespace fastfs::service {
namespace {

void set_error_safe(std::string *out, const char *value) noexcept
{
    if (out == nullptr) return;
    try {
        *out = value == nullptr ? "" : value;
    } catch (...) {
    }
}

bool same_worker_identity(
    const PersistentMountOperationRecord &operation,
    const PersistentMountRemovalWorkerSnapshot &snapshot) noexcept
{
    return operation.worker_pid != 0 && operation.worker_creation_time != 0 &&
        fastfs_runtime_id_equal(&operation.worker_id, &snapshot.worker_id) &&
        snapshot.worker_pid == operation.worker_pid &&
        snapshot.worker_creation_time == operation.worker_creation_time;
}

bool current_ready_snapshot(
    const PersistentMountOperationRecord &operation,
    const PersistentMountRemovalWorkerSnapshot &snapshot,
    uint64_t current_service_epoch) noexcept
{
    return snapshot.worker == PersistentMountOperationWorkerObservation::ExactAlive &&
        same_worker_identity(operation, snapshot) &&
        snapshot.registration_matches && !snapshot.registration_cleared &&
        snapshot.registration_epoch == current_service_epoch &&
        snapshot.worker_control_ready;
}

bool current_dead_snapshot(
    const PersistentMountOperationRecord &operation,
    const PersistentMountRemovalWorkerSnapshot &snapshot,
    uint64_t current_service_epoch) noexcept
{
    return snapshot.worker == PersistentMountOperationWorkerObservation::ExactDead &&
        same_worker_identity(operation, snapshot) &&
        !snapshot.registration_matches && snapshot.registration_cleared &&
        snapshot.registration_epoch == current_service_epoch &&
        !snapshot.worker_control_ready;
}

PersistentMountOperationRecoveryEvidence ready_evidence(
    const PersistentMountOperationRecord &operation,
    const PersistentMountRemovalWorkerSnapshot &snapshot,
    uint64_t current_service_epoch) noexcept
{
    PersistentMountOperationRecoveryEvidence evidence{};
    evidence.current_service_epoch = current_service_epoch;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
    evidence.observed_worker_id = snapshot.worker_id;
    evidence.observed_worker_pid = snapshot.worker_pid;
    evidence.observed_worker_creation_time = snapshot.worker_creation_time;
    evidence.worker_registration_matches = true;
    evidence.registration_epoch = snapshot.registration_epoch;
    evidence.worker_control_ready = true;
    evidence.catalog =
        PersistentMountOperationCatalogObservation::ExactTargetCommitted;
    evidence.observed_catalog_revision =
        operation.target_definition.revision;
    return evidence;
}

PersistentMountRemovalResult result_for(
    PersistentMountRemovalCode code,
    const PersistentMountOperationRecord &operation) noexcept
{
    PersistentMountRemovalResult result{};
    result.code = code;
    result.phase = operation.phase;
    result.record_revision = operation.record_revision;
    return result;
}

PersistentMountRemovalCode code_for_journal_result(
    PersistentMountOperationJournalResult result) noexcept
{
    switch (result) {
    case PersistentMountOperationJournalResult::NotFound:
        return PersistentMountRemovalCode::NotFound;
    case PersistentMountOperationJournalResult::Conflict:
        return PersistentMountRemovalCode::Conflict;
    case PersistentMountOperationJournalResult::Busy:
        return PersistentMountRemovalCode::Busy;
    case PersistentMountOperationJournalResult::Io:
        return PersistentMountRemovalCode::Io;
    case PersistentMountOperationJournalResult::Invalid:
        return PersistentMountRemovalCode::Invalid;
    default:
        return PersistentMountRemovalCode::Pending;
    }
}

} // namespace

std::mutex PersistentMountRemovalCoordinator::in_flight_mutex_;
std::set<fastfs_worker_id,
         PersistentMountRemovalCoordinator::WorkerIdLess>
    PersistentMountRemovalCoordinator::in_flight_workers_;

bool PersistentMountRemovalCoordinator::WorkerIdLess::operator()(
    const fastfs_worker_id &left,
    const fastfs_worker_id &right) const noexcept
{
    return std::memcmp(left.bytes, right.bytes, sizeof(left.bytes)) < 0;
}

bool PersistentMountRemovalCoordinator::claim_worker(
    const fastfs_worker_id &worker_id) noexcept
{
    try {
        std::lock_guard<std::mutex> lock(in_flight_mutex_);
        return in_flight_workers_.insert(worker_id).second;
    } catch (...) {
        return false;
    }
}

void PersistentMountRemovalCoordinator::release_worker(
    const fastfs_worker_id &worker_id) noexcept
{
    try {
        std::lock_guard<std::mutex> lock(in_flight_mutex_);
        in_flight_workers_.erase(worker_id);
    } catch (...) {
    }
}

PersistentMountRemovalResult PersistentMountRemovalCoordinator::remove(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &original_subject_sid,
    std::string *error) noexcept
{
    if (current_service_epoch_ == 0 ||
        !fastfs_request_key_is_valid(&request_key)) {
        set_error_safe(error, "persistent REMOVE identity or Service epoch is invalid");
        return {};
    }

    PersistentMountOperationRecord initial{};
    try {
        const auto lookup = journal_.lookup(
            request_key, original_subject_sid, &initial, error);
        if (lookup == PersistentMountOperationJournalResult::NotFound) {
            set_error_safe(error, "persistent REMOVE operation was not found");
            return result_for(PersistentMountRemovalCode::NotFound, initial);
        }
        if (lookup != PersistentMountOperationJournalResult::Found) {
            set_error_safe(error, "persistent REMOVE journal lookup failed");
            return result_for(code_for_journal_result(lookup), initial);
        }
        if (initial.phase != PersistentMountOperationPhase::Ready &&
            initial.phase != PersistentMountOperationPhase::Removing &&
            initial.phase != PersistentMountOperationPhase::Removed) {
            set_error_safe(error, "persistent REMOVE requires Ready, Removing, or Removed");
            return result_for(PersistentMountRemovalCode::Busy, initial);
        }
        const bool scoped_no_pid_terminal =
            initial.phase == PersistentMountOperationPhase::Removed &&
            initial.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1 &&
            initial.target_definition.lifetime == MountLifetime::Temporary &&
            !initial.target_definition.shared_base_section &&
            initial.owner_disposition == PersistentMountOwnerDisposition::NoOwner &&
            initial.worker_pid == 0 && initial.worker_creation_time == 0 &&
            initial.committed_catalog_revision == 0 && initial.expected_catalog_revision == 0;
        if (!scoped_no_pid_terminal && (initial.worker_pid == 0 || initial.worker_creation_time == 0)) {
            set_error_safe(error, "persistent REMOVE lacks exact durable Worker identity");
            return result_for(PersistentMountRemovalCode::Invalid, initial);
        }
        fastfs_worker_id zero_worker{};
        fastfs_runtime_id_init(&zero_worker);
        if (fastfs_runtime_id_equal(&initial.worker_id, &zero_worker)) {
            set_error_safe(error, "persistent REMOVE has an invalid stable Worker ID");
            return result_for(PersistentMountRemovalCode::Invalid, initial);
        }
    } catch (...) {
        set_error_safe(error, "persistent REMOVE journal lookup raised an exception");
        return result_for(PersistentMountRemovalCode::Io, initial);
    }

    const fastfs_worker_id worker_id = initial.worker_id;
    if (!claim_worker(worker_id)) {
        set_error_safe(error, "another REMOVE coordinator owns this stable Worker ID");
        return result_for(PersistentMountRemovalCode::Busy, initial);
    }

    PersistentMountRemovalResult result{};
    try {
        result = run(std::move(initial), error);
    } catch (...) {
        set_error_safe(error, "persistent REMOVE coordinator failed closed after an exception");
        result = result_for(PersistentMountRemovalCode::Pending, initial);
    }
    release_worker(worker_id);
    return result;
}

PersistentMountRemovalResult PersistentMountRemovalCoordinator::finalize(
    const PersistentMountOperationRecord &operation,
    std::string *error) noexcept
{
    PersistentMountRemovalResult result = result_for(
        PersistentMountRemovalCode::Pending, operation);
    if (operation.phase != PersistentMountOperationPhase::Removed ||
        operation.record_revision == 0) {
        set_error_safe(error, "catalog finalizer requires an exact Removed tombstone");
        return result;
    }

    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    try {
        status = journal_.finalize_removed_mount(
            operation.request_key, operation.subject_sid,
            operation.record_revision, error);
    } catch (...) {
        set_error_safe(error, "Removed catalog finalizer raised an exception");
        return result;
    }
    if (status == FASTFS_STATUS_OK) {
        result.code = PersistentMountRemovalCode::Removed;
        result.catalog_finalized = true;
        set_error_safe(error, "");
    } else if (status == FASTFS_STATUS_BUSY) {
        result.code = PersistentMountRemovalCode::Busy;
        set_error_safe(error, "Removed catalog finalizer lost its revision or mount-ID fence");
    } else {
        result.code = PersistentMountRemovalCode::Pending;
        set_error_safe(error, "durable Removed tombstone remains pending catalog finalization");
    }
    return result;
}

PersistentMountRemovalResult PersistentMountRemovalCoordinator::run(
    PersistentMountOperationRecord operation,
    std::string *error)
{
    /* Lookup again after acquiring the in-flight Worker slot. A request-key
     * replay or another local caller may have advanced the durable record. */
    PersistentMountOperationRecord current{};
    PersistentMountOperationJournalResult lookup =
        PersistentMountOperationJournalResult::Io;
    try {
        lookup = journal_.lookup(
            operation.request_key, operation.subject_sid, &current, error);
    } catch (...) {
        set_error_safe(error, "persistent REMOVE refresh raised an exception");
        return result_for(PersistentMountRemovalCode::Io, operation);
    }
    if (lookup != PersistentMountOperationJournalResult::Found) {
        set_error_safe(error, "persistent REMOVE operation changed before coordination");
        return result_for(code_for_journal_result(lookup), operation);
    }
    if (!fastfs_runtime_id_equal(&current.worker_id, &operation.worker_id)) {
        set_error_safe(error, "persistent REMOVE stable Worker identity changed");
        return result_for(PersistentMountRemovalCode::Conflict, current);
    }
    operation = std::move(current);

    const auto cancelled_result = [&](const PersistentMountOperationRecord &record,
                                      bool stop_attempted) {
        set_error_safe(error,
            "persistent REMOVE coordinator cancelled; durable phase is retained");
        PersistentMountRemovalResult result = result_for(
            PersistentMountRemovalCode::Pending, record);
        result.stop_attempted = stop_attempted;
        return result;
    };
    if (runtime_.cancellation_requested()) return cancelled_result(operation, false);

    if (operation.phase == PersistentMountOperationPhase::Removed)
        return finalize(operation, error);

    if (operation.phase == PersistentMountOperationPhase::Ready) {
        PersistentMountRemovalWorkerSnapshot snapshot{};
        if (!runtime_.observe_worker(operation, current_service_epoch_, &snapshot) ||
            !current_ready_snapshot(operation, snapshot, current_service_epoch_)) {
            set_error_safe(error, "exact current-epoch Worker READY proof is unavailable");
            return result_for(PersistentMountRemovalCode::Pending, operation);
        }
        if (runtime_.cancellation_requested()) return cancelled_result(operation, false);

        const PersistentMountOperationRecoveryEvidence evidence = ready_evidence(
            operation, snapshot, current_service_epoch_);
        PersistentMountOperationRecord removing{};
        PersistentMountOperationJournalResult begun =
            PersistentMountOperationJournalResult::Io;
        try {
            begun = journal_.begin_removal(
                current_service_epoch_, operation.request_key,
                operation.subject_sid, operation.record_revision,
                evidence, &removing, error);
        } catch (...) {
            set_error_safe(error, "durable Removing publication raised an exception");
            return result_for(PersistentMountRemovalCode::Pending, operation);
        }
        if (begun == PersistentMountOperationJournalResult::Io) {
            /* The atomic replace may have reached disk before an I/O report. */
            PersistentMountOperationRecord recovered{};
            try {
                if (journal_.lookup(operation.request_key, operation.subject_sid,
                        &recovered, error) == PersistentMountOperationJournalResult::Found &&
                    (recovered.phase == PersistentMountOperationPhase::Removing ||
                     recovered.phase == PersistentMountOperationPhase::Removed)) {
                    removing = std::move(recovered);
                    begun = removing.phase == PersistentMountOperationPhase::Removed
                        ? PersistentMountOperationJournalResult::Removed
                        : PersistentMountOperationJournalResult::RemovalInProgress;
                }
            } catch (...) {
                set_error_safe(error, "Removing publication could not be reloaded by key");
            }
        }
        if (begun == PersistentMountOperationJournalResult::Removed) {
            if (runtime_.cancellation_requested()) return cancelled_result(removing, false);
            return finalize(removing, error);
        }
        if (begun == PersistentMountOperationJournalResult::RemovalInProgress) {
            operation = std::move(removing);
        } else if (begun == PersistentMountOperationJournalResult::Updated) {
            operation = std::move(removing);
        } else {
            set_error_safe(error, "journal refused the Ready-to-Removing transition");
            return result_for(code_for_journal_result(begun), operation);
        }
    }

    if (operation.phase != PersistentMountOperationPhase::Removing) {
        set_error_safe(error, "persistent REMOVE operation is not durably Removing");
        return result_for(PersistentMountRemovalCode::Pending, operation);
    }
    if (runtime_.cancellation_requested()) return cancelled_result(operation, false);

    /* Fence the durable admission before asking the Worker to close.  A
     * retry may observe Revoking and confirm the same exact revision. */
    if (!runtime_.revoke_shared_grant_or_confirm_revoking(
            operation, current_service_epoch_)) {
        set_error_safe(error,
            "shared grant could not be fenced to Revoking before STOP");
        return result_for(PersistentMountRemovalCode::Pending, operation);
    }
    if (runtime_.cancellation_requested()) return cancelled_result(operation, false);

    PersistentMountRemovalWorkerSnapshot snapshot{};
    if (!runtime_.observe_worker(operation, current_service_epoch_, &snapshot) ||
        !same_worker_identity(operation, snapshot)) {
        set_error_safe(error, "exact Service-owned Worker process proof is unavailable");
        return result_for(PersistentMountRemovalCode::Pending, operation);
    }

    PersistentMountRemovalResult progress = result_for(
        PersistentMountRemovalCode::Pending, operation);
    if (snapshot.worker == PersistentMountOperationWorkerObservation::ExactAlive) {
        if (!current_ready_snapshot(operation, snapshot, current_service_epoch_)) {
            set_error_safe(error,
                "live Worker lacks a current-epoch READY registration; REMOVE remains fenced");
            return progress;
        }
        if (runtime_.cancellation_requested()) return cancelled_result(operation, false);
        progress.stop_attempted = true;
        if (!runtime_.request_graceful_stop_and_wait(
                operation, current_service_epoch_)) {
            set_error_safe(error,
                "cooperative STOP did not prove exact process exit; no force termination was attempted");
            return progress;
        }
        if (runtime_.cancellation_requested()) return cancelled_result(operation, true);
        snapshot = PersistentMountRemovalWorkerSnapshot{};
        if (!runtime_.observe_worker(operation, current_service_epoch_, &snapshot) ||
            snapshot.worker != PersistentMountOperationWorkerObservation::ExactDead ||
            !same_worker_identity(operation, snapshot)) {
            set_error_safe(error, "STOP reply did not lead to exact original-process-handle death");
            return progress;
        }
    } else if (snapshot.worker !=
               PersistentMountOperationWorkerObservation::ExactDead) {
        set_error_safe(error, "Worker state is unknown or identity-mismatched; REMOVE remains fenced");
        return progress;
    }
    if (runtime_.cancellation_requested()) return cancelled_result(operation, progress.stop_attempted);

    /* Keep the registration available until ResourceCoordinator has consumed its
     * exact lease. Both operations are idempotent so a crash/retry may repeat them. */
    if (!runtime_.deactivate_participant_or_confirm_inactive(
            operation, current_service_epoch_)) {
        set_error_safe(error, "Worker participant could not be revoked or proven inactive");
        return progress;
    }
    if (runtime_.cancellation_requested()) return cancelled_result(operation, progress.stop_attempted);
    if (!runtime_.clear_registration_or_confirm_absent(
            operation, current_service_epoch_)) {
        set_error_safe(error, "current-epoch Worker registration could not be cleared or proven absent");
        return progress;
    }
    if (runtime_.cancellation_requested()) return cancelled_result(operation, progress.stop_attempted);

    PersistentMountRemovalOwnerFence owner_fence{};
    if (!runtime_.release_owner_and_prove_fence(
            operation, current_service_epoch_, &owner_fence) ||
        !owner_fence.fenced || owner_fence.service_epoch != current_service_epoch_ ||
        owner_fence.proof_revision == 0 ||
        !fastfs_runtime_id_equal(&owner_fence.worker_id, &operation.worker_id) ||
        owner_fence.worker_pid != operation.worker_pid ||
        owner_fence.worker_creation_time != operation.worker_creation_time) {
        set_error_safe(error, "exact current-epoch Store owner release fence is unavailable");
        return progress;
    }
    if (runtime_.cancellation_requested()) return cancelled_result(operation, progress.stop_attempted);

    snapshot = PersistentMountRemovalWorkerSnapshot{};
    if (!runtime_.observe_worker(operation, current_service_epoch_, &snapshot) ||
        !current_dead_snapshot(operation, snapshot, current_service_epoch_)) {
        set_error_safe(error, "final exact-dead and registration-clear proof is unavailable");
        return progress;
    }
    if (runtime_.cancellation_requested()) return cancelled_result(operation, progress.stop_attempted);
    if (!runtime_.remove_shared_grant_or_confirm_absent(
            operation, current_service_epoch_)) {
        set_error_safe(error,
            "shared grant could not be removed after the exact owner fence");
        return progress;
    }
    if (runtime_.cancellation_requested()) return cancelled_result(operation, progress.stop_attempted);

    PersistentMountOperationRecoveryEvidence evidence{};
    evidence.current_service_epoch = current_service_epoch_;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactDead;
    evidence.observed_worker_id = snapshot.worker_id;
    evidence.observed_worker_pid = snapshot.worker_pid;
    evidence.observed_worker_creation_time = snapshot.worker_creation_time;
    evidence.worker_registration_cleared = true;
    evidence.registration_epoch = snapshot.registration_epoch;
    evidence.owner_fenced = true;
    evidence.fenced_worker_id = owner_fence.worker_id;
    evidence.fenced_worker_pid = owner_fence.worker_pid;
    evidence.fenced_worker_creation_time = owner_fence.worker_creation_time;
    evidence.owner_fence_service_epoch = owner_fence.service_epoch;
    evidence.owner_fence_revision = owner_fence.proof_revision;

    PersistentMountOperationRecord removed{};
    PersistentMountOperationJournalResult completed =
        PersistentMountOperationJournalResult::Io;
    try {
        completed = journal_.complete_removal(
            current_service_epoch_, operation.request_key,
            operation.subject_sid, operation.record_revision,
            evidence, &removed, error);
    } catch (...) {
        set_error_safe(error, "durable Removed publication raised an exception");
        return progress;
    }
    if (completed == PersistentMountOperationJournalResult::Io) {
        /* Recover the post-replace/pre-reply crash window by key; finalization is
         * still gated on the exact durable Removed revision. */
        PersistentMountOperationRecord recovered{};
        try {
            if (journal_.lookup(operation.request_key, operation.subject_sid,
                    &recovered, error) == PersistentMountOperationJournalResult::Found &&
                recovered.phase == PersistentMountOperationPhase::Removed) {
                removed = std::move(recovered);
                completed = PersistentMountOperationJournalResult::Removed;
            }
        } catch (...) {
            set_error_safe(error, "Removed publication could not be reloaded by key");
        }
    }
    if (completed == PersistentMountOperationJournalResult::Updated ||
        completed == PersistentMountOperationJournalResult::Removed) {
        if (runtime_.cancellation_requested()) return cancelled_result(removed, progress.stop_attempted);
        PersistentMountRemovalResult result = finalize(removed, error);
        result.stop_attempted = progress.stop_attempted;
        return result;
    }

    set_error_safe(error, "journal refused durable Removed transition; .fpm remains intact");
    progress.code = code_for_journal_result(completed);
    return progress;
}

} // namespace fastfs::service
