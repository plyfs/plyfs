#include "runtime/worker/worker_recovery_policy.h"

#include <cstdio>
#include <cstring>

namespace {

unsigned g_passed = 0;
unsigned g_failed = 0;

void check(const char *name, bool passed)
{
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    if (passed) ++g_passed;
    else ++g_failed;
}

void make_id(fastfs_runtime_id *id, uint8_t seed)
{
    fastfs_runtime_id_init(id);
    for (size_t index = 0; index != sizeof(id->bytes); ++index) {
        id->bytes[index] = static_cast<uint8_t>(seed + index);
    }
}

fastfs::worker::WorkerSessionInspection dead_worker()
{
    using namespace fastfs::worker;
    WorkerSessionInspection worker{};
    worker.snapshot.schema_version = 1;
    worker.snapshot.layout_version = 1;
    make_id(&worker.snapshot.mount_id, 11);
    make_id(&worker.snapshot.worker_id, 51);
    worker.snapshot.process_id = 32001;
    worker.snapshot.process_creation_time = 987654321;
    worker.snapshot.user_sid = "S-1-5-21-1-2-3-1001";
    worker.snapshot.session_id = 2;
    worker.snapshot.executable_path = L"C:\\PlyFS\\plyfs-worker.exe";
    worker.snapshot.executable_volume_serial = 1;
    worker.snapshot.executable_file_id = 99;
    worker.snapshot.control_pipe = L"\\\\.\\pipe\\fastfs-mount-test";
    worker.snapshot.protocol_version = FASTFS_RUNTIME_SCHEMA_VERSION;
    worker.snapshot.state = FASTFS_WORKER_STATE_READY;
    worker.snapshot.phase = FASTFS_WORKER_PHASE_FRONTEND;
    worker.snapshot.status = FASTFS_STATUS_OK;
    worker.disposition = WorkerSessionDisposition::Dead;
    return worker;
}

} // namespace

int main()
{
    using namespace fastfs::worker;
    WorkerSessionInspection previous = dead_worker();
    WorkerRecoveryEvidence evidence{};
    evidence.mode = MountRecoveryMode::ServiceOwnedPersistent;
    evidence.protected_configuration_verified = true;
    evidence.previous_owner_fenced = true;
    evidence.maximum_attempts = 3;
    evidence.expected_mount_id = previous.snapshot.mount_id;
    evidence.previous_worker = &previous;

    check("旧 Worker 的 session 事实结构有效",
          previous.snapshot.is_valid());
    check("只在持久配置、Dead、owner fencing 与预算俱全时准入",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::Allowed);

    evidence.mode = MountRecoveryMode::Temporary;
    check("临时挂载即使其余证据齐全也不自动恢复",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::TemporaryMount);
    evidence.mode = MountRecoveryMode::ServiceOwnedPersistent;

    evidence.protected_configuration_verified = false;
    check("未验证受保护配置时拒绝",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::ProtectedConfigurationUnverified);
    evidence.protected_configuration_verified = true;

    evidence.previous_owner_fenced = false;
    check("旧 owner 未 fencing 时拒绝",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::OwnerFenceNotProven);
    evidence.previous_owner_fenced = true;

    const WorkerSessionDisposition rejected_states[] = {
        WorkerSessionDisposition::Running,
        WorkerSessionDisposition::Terminal,
        WorkerSessionDisposition::Orphaned,
        WorkerSessionDisposition::Untrusted};
    for (const auto state : rejected_states) {
        previous.disposition = state;
        check("Running/Terminal/Orphaned/Untrusted 均不作新 PID 恢复依据",
              evaluate_worker_recovery_admission(evidence) ==
                  WorkerRecoveryAdmission::PreviousWorkerNotProvenDead);
    }
    previous.disposition = WorkerSessionDisposition::Dead;

    previous.process_identity_match = true;
    check("Dead 事实仍标记原身份存活时拒绝",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::PreviousWorkerNotProvenDead);
    previous.process_identity_match = false;

    previous.snapshot.process_creation_time = 0;
    check("缺少原进程创建时间时拒绝 PID 重用歧义",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::InvalidEvidence);
    previous.snapshot.process_creation_time = 987654321;

    evidence.maximum_attempts = 0;
    check("零重试上限作为损坏配置拒绝",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::RetryLimitInvalid);
    evidence.maximum_attempts = 17;
    check("超过硬上限的恢复重试策略拒绝",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::RetryLimitInvalid);
    evidence.maximum_attempts = 3;
    evidence.attempts_already_made = 3;
    check("恢复预算耗尽后拒绝",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::RetryLimitReached);
    evidence.attempts_already_made = 2;
    check("最后一次配置的恢复尝试仍可准入",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::Allowed);

    evidence.expected_mount_id = previous.snapshot.worker_id;
    check("mount ID 与旧 session 不匹配时拒绝",
          evaluate_worker_recovery_admission(evidence) ==
              WorkerRecoveryAdmission::InvalidEvidence);

    std::printf("SUMMARY pass=%u fail=%u\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
