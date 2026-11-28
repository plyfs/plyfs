#pragma once

#include "manager_mount_point_lease.h"

#include "../../contracts/fastfs_runtime_contract.h"

#include <cstdint>

namespace fastfs::manager {

/*
 * FA06.16：终态决策（终态投影 → 判定 → 五项释放证明）。
 *
 * 这是**纯函数**：不读文件、不发 wire、不改任何状态、不调用任何 Service/Worker。
 * 调用方负责提供三类事实：
 *   - 投影侧（Service durable 视图）：终态、Worker 观察、owner/claim 释放、revision、epoch；
 *   - 准入侧（Manager 自己记录的受理事实）：受理时 Service 分配的 revision；
 *   - 租约侧（Manager 自己的事实）：前端是否已停、目录是否仍被精确 identity 保护。
 *
 * 判定口径来自 CONTRACT-02 §7（主线冻结的充分组合规则）。本模块只做**收紧**不做放宽：
 * 投影不可得、epoch 不明、revision 不可比对、五项不齐——任何一项缺失都返回"保留占用"。
 */
enum class ManagerTerminalDecisionReason : uint32_t {
    Eligible = 0,              // 满足充要条件，可以写终态退役事实
    NoOccupancy = 1,           // 没有占用（不存在或已退役）
    ProjectionUnavailable = 2, // 投影不可得（Service 未公告 bit 35 / 未安装接线）
    StaleEpoch = 3,            // 记录属于更早的 Service epoch，或 epoch 不明
    NotTerminal = 4,           // durable 终态不是 REMOVED
    RevisionMismatch = 5,      // revision 不可比对或与准入事实不一致
    ProofIncomplete = 6,       // 五项释放证明不齐
};

struct ManagerTerminalFacts final {
    /* 投影侧：Service durable 视图。projection_available=false 时其余字段一律忽略。 */
    bool projection_available = false;
    uint32_t terminal_state = FASTFS_OPERATION_TERMINAL_UNKNOWN;
    uint32_t worker_observation = FASTFS_OPERATION_WORKER_UNKNOWN;
    bool owner_released = false;
    bool claim_released = false;
    uint64_t record_revision = 0;
    uint64_t record_service_epoch = 0;
    uint64_t current_service_epoch = 0;
    /* 准入侧：Manager 记录的受理事实。不可比对时不允许退役。 */
    bool admission_revision_known = false;
    uint64_t admitted_revision = 0;
    /*
     * 同一次判定期内从 Service 回复（STATUS/REMOVE）观察到的 operation revision。
     * 0 或 known=false 表示没有同期观察。
     */
    bool observation_revision_known = false;
    uint64_t observed_revision = 0;
    /* 租约侧：Manager 自己的事实。 */
    bool frontend_stopped = false;
    bool directory_retained = false;
};

struct ManagerTerminalDecision final {
    ManagerTerminalDecisionReason reason = ManagerTerminalDecisionReason::ProjectionUnavailable;
    /* 仅在 eligible() 为真时五项齐全；否则保持全 false，不做部分填写。 */
    MountPointReleaseProof proof;
    bool eligible() const noexcept
    {
        return reason == ManagerTerminalDecisionReason::Eligible;
    }
};

/*
 * 判定顺序（任一步不成立即返回对应原因并保留占用）：
 *   1. 投影不可得                      → ProjectionUnavailable
 *   2. epoch 不明或与当前 epoch 不一致 → StaleEpoch
 *   3. durable 终态不是 REMOVED        → NotTerminal
 *   4. 投影 revision 不得比已知事实更旧 → RevisionMismatch
 *   5. 五项释放证明不齐                 → ProofIncomplete
 *   6. 否则                             → Eligible
 *
 * revision 口径（FA06.16 修订，偏离 CONTRACT-02 §7.2 第 3 条的字面读法）：
 * Service 的 operation record 在**每次阶段推进时递增** revision
 * （`persistent_mount_catalog.cpp` 的 `++next.record_revision`，创建时为 1），
 * 因此"投影 revision == 准入时 revision"在真实流程里永远不成立（受理与 REMOVED 之间
 * 至少隔着 LaunchArmed/WorkerIdentified/WorkerStartArmed/CatalogCommitted/Ready/Removing）。
 * 这里改为**单调**判定：投影的 revision 不得比 Manager 已知的基线更旧。基线取
 *   - 准入时 Service 分配的 revision（`admitted_revision`），以及
 *   - 同一次判定期内从 STATUS/REMOVE 回复观察到的 revision（`observed_revision`）。
 * revision 回退（变小）意味着 operation 被重建或事实被改写，此时不写终态、保留占用。
 *
 * 五项证明的来源（CONTRACT-02 §7.3）：
 *   worker_exited     ← worker_observation == EXACT_DEAD（REMOVED 的 durable 顺序已含精确死亡）
 *   claim_released    ← 投影 claim_released
 *   owner_joined      ← 投影 owner_released
 *   frontend_stopped  ← 租约侧事实（Manager 自己是否还有该 key 的前端在跑）
 *   directory_retained← 租约侧事实（目录是否仍被准入期 identity 精确保护）
 */
ManagerTerminalDecision decide_manager_mount_terminal(const ManagerTerminalFacts &facts);

/* 稳定的原因文本（用于日志与诊断，不参与判定）。 */
const char *manager_terminal_decision_reason_text(ManagerTerminalDecisionReason reason);

} // namespace fastfs::manager
