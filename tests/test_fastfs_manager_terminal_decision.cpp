/**
 * FA06.16：终态决策（投影 → 判定 → 五项释放证明）的纯判定门禁。
 *
 * 只覆盖纯函数：不启动 Service/Worker，不读文件，不发 wire。
 * 判定口径来自 CONTRACT-02 §7；任何证据缺失都必须落在"保留占用"一侧。
 */
#include "runtime/manager/manager_mount_terminal_decision.h"

#include <cstdio>

namespace {
namespace fm = fastfs::manager;
unsigned g_tests = 0, g_failures = 0;
void check(const char *name, bool ok)
{
    ++g_tests;
    if (!ok) ++g_failures;
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    std::fflush(stdout);
}

// 一份"全部成立"的事实；各用例只改动自己关心的字段。
fm::ManagerTerminalFacts complete_facts()
{
    fm::ManagerTerminalFacts facts;
    facts.projection_available = true;
    facts.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVED;
    facts.worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
    facts.owner_released = true;
    facts.claim_released = true;
    facts.record_revision = 42;
    facts.record_service_epoch = 7;
    facts.current_service_epoch = 7;
    facts.admission_revision_known = true;
    facts.admitted_revision = 42;
    facts.frontend_stopped = true;
    facts.directory_retained = true;
    return facts;
}

bool reason_is(const fm::ManagerTerminalFacts &facts,
               fm::ManagerTerminalDecisionReason expected)
{
    return fm::decide_manager_mount_terminal(facts).reason == expected;
}
} // namespace

int main()
{
    using Reason = fm::ManagerTerminalDecisionReason;

    { // P1：证据齐全 → 可退役，且五项证明齐全。
        const auto facts = complete_facts();
        const auto decision = fm::decide_manager_mount_terminal(facts);
        check("P1 证据齐全时可退役",
              decision.eligible() && decision.reason == Reason::Eligible);
        check("P1 五项释放证明齐全",
              decision.proof.frontend_stopped && decision.proof.worker_exited &&
              decision.proof.owner_joined && decision.proof.claim_released &&
              decision.proof.directory_retained);
        check("P1 判定是纯函数：重复判定结果一致",
              fm::decide_manager_mount_terminal(facts).reason == decision.reason);
    }

    { // P2：投影不可得 → 保留占用，且不得给出任何证明。
        auto facts = complete_facts();
        facts.projection_available = false;
        const auto decision = fm::decide_manager_mount_terminal(facts);
        check("P2 投影不可得 → 保留占用",
              !decision.eligible() && decision.reason == Reason::ProjectionUnavailable);
        check("P2 投影不可得时不填写任何释放证明",
              !decision.proof.frontend_stopped && !decision.proof.worker_exited &&
              !decision.proof.owner_joined && !decision.proof.claim_released &&
              !decision.proof.directory_retained);
    }

    { // P3：epoch 口径 —— 旧 epoch、epoch 不明都保留占用。
        auto stale = complete_facts();
        stale.terminal_state = FASTFS_OPERATION_TERMINAL_STALE_EPOCH;
        check("P3 投影标记旧 epoch → 保留占用", reason_is(stale, Reason::StaleEpoch));
        auto mismatched = complete_facts();
        mismatched.record_service_epoch = 6;
        check("P3 记录 epoch 与当前不一致 → 保留占用",
              reason_is(mismatched, Reason::StaleEpoch));
        auto unknown_record = complete_facts();
        unknown_record.record_service_epoch = 0;
        check("P3 记录 epoch 不明 → 保留占用", reason_is(unknown_record, Reason::StaleEpoch));
        auto unknown_current = complete_facts();
        unknown_current.current_service_epoch = 0;
        check("P3 当前 epoch 不明 → 保留占用",
              reason_is(unknown_current, Reason::StaleEpoch));
    }

    { // P4：durable 终态必须是 REMOVED；活观察不算终态事实。
        const uint32_t others[] = {
            FASTFS_OPERATION_TERMINAL_UNKNOWN,
            FASTFS_OPERATION_TERMINAL_PENDING,
            FASTFS_OPERATION_TERMINAL_READY,
            FASTFS_OPERATION_TERMINAL_REMOVING,
            FASTFS_OPERATION_TERMINAL_FAILED,
            FASTFS_OPERATION_TERMINAL_CANCELLED,
        };
        bool all_not_terminal = true;
        for (const uint32_t state : others) {
            auto facts = complete_facts();
            facts.terminal_state = state;
            all_not_terminal =
                all_not_terminal && reason_is(facts, Reason::NotTerminal);
        }
        check("P4 durable 终态不是 REMOVED 时保留占用", all_not_terminal);
        auto alive = complete_facts();
        alive.worker_observation = FASTFS_OPERATION_WORKER_EXACT_ALIVE;
        check("P4 Worker 活观察不能顶替终态事实",
              reason_is(alive, Reason::ProofIncomplete));
    }

    { // P5：revision 单调性——投影不得比已知事实更旧；准入 revision 不可知即不放行。
        auto unknown = complete_facts();
        unknown.admission_revision_known = false;
        check("P5 准入 revision 不可比对 → 保留占用",
              reason_is(unknown, Reason::RevisionMismatch));
        auto older = complete_facts();
        older.admitted_revision = 43;
        older.record_revision = 42;
        check("P5 投影 revision 比准入 revision 更旧 → 保留占用",
              reason_is(older, Reason::RevisionMismatch));
        auto zero = complete_facts();
        zero.record_revision = 0;
        check("P5 投影 revision 缺失 → 保留占用",
              reason_is(zero, Reason::RevisionMismatch));
        auto zero_admitted = complete_facts();
        zero_admitted.admitted_revision = 0;
        check("P5 准入 revision 缺失 → 保留占用",
              reason_is(zero_admitted, Reason::RevisionMismatch));
        /*
         * Service 的 operation revision 在每次阶段推进时递增（受理到 REMOVED 之间至少
         * 经过六次推进），所以"投影 revision 等于准入 revision"在真实流程里不成立；
         * 判定必须是单调的：投影 revision 新于准入 revision 属于正常推进。
         */
        auto newer = complete_facts();
        newer.record_revision = 48;
        check("P5 投影 revision 新于准入 revision（正常阶段推进）→ 仍可退役",
              fm::decide_manager_mount_terminal(newer).eligible());
        auto behind = complete_facts();
        behind.observation_revision_known = true;
        behind.observed_revision = 50;
        check("P5 投影 revision 比同期的 STATUS/REMOVE 观察更旧 → 保留占用",
              reason_is(behind, Reason::RevisionMismatch));
        auto not_behind = complete_facts();
        not_behind.observation_revision_known = true;
        not_behind.observed_revision = 40;
        check("P5 投影 revision 不旧于同期观察 → 可退役",
              fm::decide_manager_mount_terminal(not_behind).eligible());
    }

    { // P6：五项释放证明缺一不可。
        auto no_frontend = complete_facts();
        no_frontend.frontend_stopped = false;
        check("P6 frontend 未停 → 保留占用", reason_is(no_frontend, Reason::ProofIncomplete));
        auto no_worker = complete_facts();
        no_worker.worker_observation = FASTFS_OPERATION_WORKER_UNKNOWN;
        check("P6 Worker 未精确死亡 → 保留占用",
              reason_is(no_worker, Reason::ProofIncomplete));
        auto no_owner = complete_facts();
        no_owner.owner_released = false;
        check("P6 owner 未释放 → 保留占用", reason_is(no_owner, Reason::ProofIncomplete));
        auto no_claim = complete_facts();
        no_claim.claim_released = false;
        check("P6 claim 未释放 → 保留占用", reason_is(no_claim, Reason::ProofIncomplete));
        auto no_directory = complete_facts();
        no_directory.directory_retained = false;
        check("P6 目录不再被 identity 保护 → 保留占用",
              reason_is(no_directory, Reason::ProofIncomplete));
    }

    { // P7：判定只收紧不放宽 —— 任何一项缺失都不会得到 Eligible。
        bool never_eligible = true;
        for (int drop = 0; drop < 5; ++drop) {
            auto facts = complete_facts();
            switch (drop) {
            case 0: facts.frontend_stopped = false; break;
            case 1: facts.worker_observation = FASTFS_OPERATION_WORKER_NONE; break;
            case 2: facts.owner_released = false; break;
            case 3: facts.claim_released = false; break;
            default: facts.directory_retained = false; break;
            }
            never_eligible = never_eligible && !fm::decide_manager_mount_terminal(facts).eligible();
        }
        check("P7 任一证据缺失都不会得到可退役", never_eligible);
        check("P7 原因文本稳定可读",
              std::string(fm::manager_terminal_decision_reason_text(Reason::Eligible)) ==
                  "eligible" &&
              std::string(fm::manager_terminal_decision_reason_text(
                  Reason::ProjectionUnavailable)) == "projection-unavailable");
    }

    std::printf("SUMMARY %u PASS / %u FAIL; pure decision only; no Service/Worker\n",
        g_tests - g_failures, g_failures);
    return g_failures == 0 ? 0 : 1;
}
