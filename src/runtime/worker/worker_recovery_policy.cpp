#include "worker_recovery_policy.h"

namespace fastfs::worker {

WorkerRecoveryAdmission evaluate_worker_recovery_admission(
    const WorkerRecoveryEvidence &evidence) noexcept
{
    if (evidence.mode == MountRecoveryMode::Temporary) {
        return WorkerRecoveryAdmission::TemporaryMount;
    }
    if (evidence.mode != MountRecoveryMode::ServiceOwnedPersistent ||
        evidence.previous_worker == nullptr ||
        !fastfs_runtime_id_is_valid(&evidence.expected_mount_id) ||
        fastfs_runtime_id_is_zero(&evidence.expected_mount_id)) {
        return WorkerRecoveryAdmission::InvalidEvidence;
    }
    if (!evidence.protected_configuration_verified) {
        return WorkerRecoveryAdmission::ProtectedConfigurationUnverified;
    }
    const WorkerSessionInspection &previous = *evidence.previous_worker;
    if (!previous.snapshot.is_valid() ||
        !fastfs_runtime_id_equal(&previous.snapshot.mount_id,
                                 &evidence.expected_mount_id) ||
        previous.snapshot.process_id == 0 ||
        previous.snapshot.process_creation_time == 0) {
        return WorkerRecoveryAdmission::InvalidEvidence;
    }
    if (previous.disposition != WorkerSessionDisposition::Dead ||
        previous.process_identity_match) {
        return WorkerRecoveryAdmission::PreviousWorkerNotProvenDead;
    }
    if (!evidence.previous_owner_fenced) {
        return WorkerRecoveryAdmission::OwnerFenceNotProven;
    }
    /* 重试上限有界，防止损坏配置触发无限重启风暴。 */
    if (evidence.maximum_attempts == 0 ||
        evidence.maximum_attempts > 16) {
        return WorkerRecoveryAdmission::RetryLimitInvalid;
    }
    if (evidence.attempts_already_made >= evidence.maximum_attempts) {
        return WorkerRecoveryAdmission::RetryLimitReached;
    }
    return WorkerRecoveryAdmission::Allowed;
}

const char *worker_recovery_admission_name(
    WorkerRecoveryAdmission admission) noexcept
{
    switch (admission) {
    case WorkerRecoveryAdmission::Allowed: return "allowed";
    case WorkerRecoveryAdmission::TemporaryMount: return "temporary-mount";
    case WorkerRecoveryAdmission::InvalidEvidence: return "invalid-evidence";
    case WorkerRecoveryAdmission::ProtectedConfigurationUnverified:
        return "protected-configuration-unverified";
    case WorkerRecoveryAdmission::PreviousWorkerNotProvenDead:
        return "previous-worker-not-proven-dead";
    case WorkerRecoveryAdmission::OwnerFenceNotProven:
        return "owner-fence-not-proven";
    case WorkerRecoveryAdmission::RetryLimitInvalid: return "retry-limit-invalid";
    case WorkerRecoveryAdmission::RetryLimitReached: return "retry-limit-reached";
    default: return "unknown";
    }
}

} // namespace fastfs::worker
