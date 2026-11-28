#include "manager_mount_terminal_decision.h"

namespace fastfs::manager {

ManagerTerminalDecision decide_manager_mount_terminal(const ManagerTerminalFacts &facts)
{
    ManagerTerminalDecision decision;

    /* 1. 投影不可得：终态字段一律保持 UNKNOWN，不得用本地状态、租约状态或时间推断终态。 */
    if (!facts.projection_available) {
        decision.reason = ManagerTerminalDecisionReason::ProjectionUnavailable;
        return decision;
    }

    /* 2. epoch 口径：记录属于更早的 epoch，或 epoch 不明，都不能当作当前终态。 */
    if (facts.terminal_state == FASTFS_OPERATION_TERMINAL_STALE_EPOCH ||
        facts.record_service_epoch == 0 || facts.current_service_epoch == 0 ||
        facts.record_service_epoch != facts.current_service_epoch) {
        decision.reason = ManagerTerminalDecisionReason::StaleEpoch;
        return decision;
    }

    /* 3. durable 终态：只有 REMOVED 才是精确终态证据；活观察不能充当终态事实。 */
    if (facts.terminal_state != FASTFS_OPERATION_TERMINAL_REMOVED) {
        decision.reason = ManagerTerminalDecisionReason::NotTerminal;
        return decision;
    }

    /*
     * 4. revision 单调性：投影不得比 Manager 已知的基线更旧。
     *    - 准入 revision 不可知 → 不放行（fail closed，占用保留）；
     *    - 投影 revision 比准入 revision 更小 → operation 被重建/事实被改写 → 不放行；
     *    - 投影 revision 比同期的 STATUS/REMOVE 观察更小 → 投影落后于已知事实 → 不放行。
     */
    if (!facts.admission_revision_known || facts.admitted_revision == 0 ||
        facts.record_revision == 0) {
        decision.reason = ManagerTerminalDecisionReason::RevisionMismatch;
        return decision;
    }
    if (facts.record_revision < facts.admitted_revision) {
        decision.reason = ManagerTerminalDecisionReason::RevisionMismatch;
        return decision;
    }
    if (facts.observation_revision_known && facts.observed_revision != 0 &&
        facts.record_revision < facts.observed_revision) {
        decision.reason = ManagerTerminalDecisionReason::RevisionMismatch;
        return decision;
    }

    /* 5. 五项释放证明：缺一不可，缺项即保留占用。 */
    MountPointReleaseProof proof;
    proof.frontend_stopped = facts.frontend_stopped;
    proof.worker_exited =
        facts.worker_observation == FASTFS_OPERATION_WORKER_EXACT_DEAD;
    proof.owner_joined = facts.owner_released;
    proof.claim_released = facts.claim_released;
    proof.directory_retained = facts.directory_retained;
    if (!proof.frontend_stopped || !proof.worker_exited || !proof.owner_joined ||
        !proof.claim_released || !proof.directory_retained) {
        decision.reason = ManagerTerminalDecisionReason::ProofIncomplete;
        return decision;
    }

    decision.reason = ManagerTerminalDecisionReason::Eligible;
    decision.proof = proof;
    return decision;
}

const char *manager_terminal_decision_reason_text(ManagerTerminalDecisionReason reason)
{
    switch (reason) {
    case ManagerTerminalDecisionReason::Eligible:
        return "eligible";
    case ManagerTerminalDecisionReason::NoOccupancy:
        return "no-occupancy";
    case ManagerTerminalDecisionReason::ProjectionUnavailable:
        return "projection-unavailable";
    case ManagerTerminalDecisionReason::StaleEpoch:
        return "stale-epoch";
    case ManagerTerminalDecisionReason::NotTerminal:
        return "not-terminal";
    case ManagerTerminalDecisionReason::RevisionMismatch:
        return "revision-mismatch";
    case ManagerTerminalDecisionReason::ProofIncomplete:
        return "proof-incomplete";
    default:
        return "unknown";
    }
}

} // namespace fastfs::manager
