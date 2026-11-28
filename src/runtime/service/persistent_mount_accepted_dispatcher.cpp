#include "persistent_mount_accepted_dispatcher.h"

#include "service_worker_supervisor.h"

#include <algorithm>
#include <utility>

namespace fastfs::service {
namespace {

bool stop_requested(HANDLE stop_event) noexcept
{
    if (stop_event == nullptr) return false;
    const DWORD state = WaitForSingleObject(stop_event, 0);
    /* WAIT_FAILED is not proof that dispatch is still authorized. */
    return state != WAIT_TIMEOUT;
}

bool control_pipe_to_utf8(const std::wstring &wide,
                          std::string *utf8) noexcept
{
    if (utf8 == nullptr) return false;
    utf8->clear();
    try {
        utf8->reserve(wide.size());
        for (wchar_t ch : wide) {
            if (ch < 0 || ch > 0x7f) {
                utf8->clear();
                return false;
            }
            utf8->push_back(static_cast<char>(ch));
        }
    } catch (...) {
        utf8->clear();
        return false;
    }
    return true;
}

bool snapshot_matches(const PersistentMountOperationRecord &expected,
                      const PersistentMountOperationRecord &actual) noexcept
{
    return expected.phase == PersistentMountOperationPhase::Accepted &&
           actual.phase == PersistentMountOperationPhase::Accepted &&
           expected.record_revision == actual.record_revision &&
           expected.expected_catalog_revision ==
               actual.expected_catalog_revision &&
           fastfs_request_key_equal(&expected.request_key,
                                    &actual.request_key) &&
           expected.subject_sid == actual.subject_sid &&
           expected.intent_digest == actual.intent_digest &&
           fastfs_runtime_id_equal(&expected.target_definition.mount_id,
                                   &actual.target_definition.mount_id) &&
           fastfs_runtime_id_equal(&expected.worker_id, &actual.worker_id);
}

PersistentMountOperationRecoveryEvidence no_worker_at_expected_catalog(
    uint64_t service_epoch,
    const PersistentMountOperationRecord &operation) noexcept
{
    PersistentMountOperationRecoveryEvidence evidence;
    evidence.current_service_epoch = service_epoch;
    evidence.worker = PersistentMountOperationWorkerObservation::None;
    evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    evidence.observed_catalog_revision =
        operation.expected_catalog_revision;
    return evidence;
}

} // namespace

fastfs_status_t PersistentMountAcceptedDispatcher::enqueue(
    const PersistentMountOperationRecord &accepted_snapshot,
    LaunchAttempt launch_attempt,
    Completion completion,
    const fastfs_runtime_id *shared_grant_id,
    uint64_t shared_grant_revision)
{
    if (service_epoch_ == 0 ||
        (accepted_snapshot.target_definition.lifetime == MountLifetime::Temporary &&
         accepted_snapshot.service_epoch != service_epoch_) ||
        accepted_snapshot.phase != PersistentMountOperationPhase::Accepted ||
        accepted_snapshot.record_revision == 0 ||
        !fastfs_request_key_is_valid(&accepted_snapshot.request_key) ||
        accepted_snapshot.subject_sid.empty() || !launch_attempt) {
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }

    fastfs_runtime_id grant_id{};
    if (shared_grant_id != nullptr) grant_id = *shared_grant_id;
    try {
        return queue_.submit(
            [this, accepted_snapshot, launch_attempt = std::move(launch_attempt),
             completion = std::move(completion), grant_id,
             shared_grant_revision](HANDLE stop_event) mutable {
                PersistentMountAcceptedDispatchResult result;
                try {
                    result = dispatch(accepted_snapshot, stop_event,
                                      launch_attempt,
                                      fastfs_runtime_id_is_zero(&grant_id)
                                          ? nullptr : &grant_id,
                                      shared_grant_revision);
                } catch (...) {
                    /* Any exception after durable arm is outcome-unknown. */
                    result.operation = accepted_snapshot;
                    result.journal_result =
                        PersistentMountOperationJournalResult::Io;
                    result.launch_outcome =
                        PersistentMountWorkerLaunchOutcome::WorkerMayExist;
                    result.error = "accepted Worker dispatch raised an exception; durable state retained";
                }
                if (completion) {
                    try { completion(result); }
                    catch (...) { /* Diagnostics must not unwind the queue. */ }
                }
            });
    } catch (...) {
        return FASTFS_STATUS_INTERNAL;
    }
}

PersistentMountAcceptedDispatchResult
PersistentMountAcceptedDispatcher::dispatch_inline(
    const PersistentMountOperationRecord &accepted_snapshot,
    HANDLE stop_event,
    LaunchAttempt launch_attempt,
    const fastfs_runtime_id *shared_grant_id,
    uint64_t shared_grant_revision)
{
    PersistentMountAcceptedDispatchResult result;
    try {
        result = dispatch(accepted_snapshot, stop_event, launch_attempt,
                          shared_grant_id, shared_grant_revision);
    } catch (...) {
        result.operation = accepted_snapshot;
        result.journal_result = PersistentMountOperationJournalResult::Io;
        result.launch_outcome =
            PersistentMountWorkerLaunchOutcome::WorkerMayExist;
        result.error =
            "inline Accepted Worker dispatch raised an exception; durable state retained";
    }
    return result;
}

PersistentMountAcceptedDispatchResult
PersistentMountAcceptedDispatcher::dispatch(
    const PersistentMountOperationRecord &accepted_snapshot,
    HANDLE stop_event,
    const LaunchAttempt &launch_attempt,
    const fastfs_runtime_id *shared_grant_id,
    uint64_t shared_grant_revision)
{
    PersistentMountAcceptedDispatchResult result;
    result.operation = accepted_snapshot;
    if (service_epoch_ == 0 || !launch_attempt ||
        (accepted_snapshot.target_definition.lifetime == MountLifetime::Temporary &&
         accepted_snapshot.service_epoch != service_epoch_) ||
        accepted_snapshot.phase != PersistentMountOperationPhase::Accepted ||
        accepted_snapshot.record_revision == 0 ||
        !fastfs_request_key_is_valid(&accepted_snapshot.request_key) ||
        accepted_snapshot.subject_sid.empty()) {
        result.error = "invalid Accepted dispatch snapshot";
        return result;
    }
    if (stop_requested(stop_event)) {
        result.journal_result = PersistentMountOperationJournalResult::Busy;
        result.error = "Service stop requested before Accepted dispatch";
        return result;
    }

    PersistentMountOperationRecord current;
    std::string journal_error;
    const PersistentMountOperationJournalResult lookup = journal_.lookup(
        accepted_snapshot.request_key, accepted_snapshot.subject_sid,
        &current, &journal_error);
    if (lookup != PersistentMountOperationJournalResult::Found) {
        result.journal_result = lookup;
        result.error = std::move(journal_error);
        return result;
    }
    if (!snapshot_matches(accepted_snapshot, current)) {
        result.journal_result = PersistentMountOperationJournalResult::Busy;
        result.operation = std::move(current);
        result.error = "Accepted dispatch snapshot is stale or no longer Accepted";
        return result;
    }

    DWORD pipe_error = ERROR_SUCCESS;
    std::wstring control_pipe_wide;
    if (!ServiceWorkerSupervisor::generate_control_pipe_name(
            &control_pipe_wide, &pipe_error) ||
        !control_pipe_to_utf8(control_pipe_wide,
                              &result.worker_control_pipe)) {
        result.journal_result = PersistentMountOperationJournalResult::Invalid;
        result.error = "cannot generate a valid Worker control pipe name; error=" +
            std::to_string(pipe_error);
        return result;
    }

    auto evidence = no_worker_at_expected_catalog(service_epoch_, current);
    PersistentMountOperationRecord armed;
    const PersistentMountOperationJournalResult arm_result =
        journal_.arm_launch_with_worker_plan(
            service_epoch_, current.request_key, current.subject_sid,
            current.record_revision, evidence, result.worker_control_pipe,
            &result.worker_plan_path, &armed, &journal_error,
            launch_protocol_ == PersistentMountLaunchProtocol::LegacyUnpinned &&
                persistent_mount_supports_temporary_job_scope(current)
                ? PersistentMountLaunchProtocol::TemporaryJobScopedV1 : launch_protocol_,
            shared_grant_id, shared_grant_revision);
    result.journal_result = arm_result;
    if (arm_result != PersistentMountOperationJournalResult::Updated ||
        armed.phase != PersistentMountOperationPhase::LaunchArmed ||
        armed.worker_control_pipe != result.worker_control_pipe ||
        result.worker_plan_path.empty()) {
        result.operation = std::move(armed);
        result.error = std::move(journal_error);
        return result;
    }
    result.operation = armed;

    /* No child has been requested yet, so a stop fence here can safely undo arm. */
    if (stop_requested(stop_event)) {
        result.launch_outcome =
            PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
    } else {
        result.launcher_invoked = true;
        try {
            result.launch_outcome = launch_attempt(
                armed, result.worker_plan_path,
                result.worker_control_pipe, stop_event);
        } catch (...) {
            /* Once invoked, a thrown launcher is outcome-unknown by default. */
            result.launch_outcome =
                PersistentMountWorkerLaunchOutcome::WorkerMayExist;
            result.error = "Worker launcher threw; durable LaunchArmed state retained";
        }
    }

    if (result.launch_outcome ==
        PersistentMountWorkerLaunchOutcome::NoWorkerCreated) {
        PersistentMountOperationRecord returned;
        const auto no_worker_evidence =
            no_worker_at_expected_catalog(service_epoch_, armed);
        result.rollback_result =
            journal_.return_launch_to_accepted_without_worker(
                service_epoch_, armed.request_key, armed.record_revision,
                result.worker_control_pipe, no_worker_evidence,
                &returned, &journal_error);
        result.returned_to_accepted =
            result.rollback_result ==
                PersistentMountOperationJournalResult::Updated &&
            returned.phase == PersistentMountOperationPhase::Accepted;
        if (result.returned_to_accepted) {
            result.operation = std::move(returned);
        } else {
            result.operation = std::move(returned);
            PersistentMountOperationRecord latest;
            const auto latest_result = journal_.lookup(
                armed.request_key, armed.subject_sid, &latest,
                &journal_error);
            if (latest_result == PersistentMountOperationJournalResult::Found)
                result.operation = std::move(latest);
            if (result.error.empty()) result.error = std::move(journal_error);
        }
    } else {
        /* A worker may exist: observe durable progress, but never roll it back. */
        PersistentMountOperationRecord latest;
        const auto latest_result = journal_.lookup(
            armed.request_key, armed.subject_sid, &latest, &journal_error);
        if (latest_result == PersistentMountOperationJournalResult::Found)
            result.operation = std::move(latest);
        else if (result.error.empty())
            result.error = std::move(journal_error);
    }
    return result;
}

} // namespace fastfs::service
