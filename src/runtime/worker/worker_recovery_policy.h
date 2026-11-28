/**
 * @file worker_recovery_policy.h
 *
 * FA10 S2：新 PID 恢复的 fail-closed admission policy。
 *
 * 本模块只作准入判定，不创建进程、不更改 Store lease，也不自行声称
 * protected configuration 或 owner fencing 已验证；调用者必须传入这些
 * 独立证据。临时挂载永不进入新 PID 自动恢复路径。
 */

#ifndef FASTFS_WORKER_RECOVERY_POLICY_H
#define FASTFS_WORKER_RECOVERY_POLICY_H

#include "worker_session_inspector.h"

#include <cstdint>

namespace fastfs::worker {

enum class MountRecoveryMode : uint32_t {
    Temporary = 1,
    ServiceOwnedPersistent = 2
};

enum class WorkerRecoveryAdmission : uint32_t {
    Allowed = 1,
    TemporaryMount = 2,
    InvalidEvidence = 3,
    ProtectedConfigurationUnverified = 4,
    PreviousWorkerNotProvenDead = 5,
    OwnerFenceNotProven = 6,
    RetryLimitInvalid = 7,
    RetryLimitReached = 8
};

struct WorkerRecoveryEvidence final {
    MountRecoveryMode mode = MountRecoveryMode::Temporary;
    bool protected_configuration_verified = false;
    bool previous_owner_fenced = false;
    uint32_t attempts_already_made = 0;
    uint32_t maximum_attempts = 0;
    fastfs_mount_id expected_mount_id{};
    const WorkerSessionInspection *previous_worker = nullptr;
};

/*
 * 只有 Service-owned persistent 配置、精确 session snapshot、旧 PID 明确
 * Dead、owner proof 已 fencing 且 retry budget 未耗尽时才允许新 PID。
 * Running/Terminal/Orphaned/Untrusted 全部拒绝；Terminal 是用户主动卸载，
 * 不得被解释成需要恢复。
 */
WorkerRecoveryAdmission evaluate_worker_recovery_admission(
    const WorkerRecoveryEvidence &evidence) noexcept;

const char *worker_recovery_admission_name(
    WorkerRecoveryAdmission admission) noexcept;

} // namespace fastfs::worker

#endif /* FASTFS_WORKER_RECOVERY_POLICY_H */
