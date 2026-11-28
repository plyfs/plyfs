/**
 * @file manager_run_ledger.h
 *
 * FA10D 2-P0.3：Manager public RUN 的 bounded 幂等/结果 ledger。
 *
 * 该对象只保存 Manager 已验证的 public RUN payload 和 typed reply，不执行
 * IPC、Process/Job 或句柄操作。调用方必须在对应 MountRuntime 的 state_mutex
 * 内串行调用，以便把 RUN admission 与 STOP/UNMOUNT 状态放进同一个临界区。
 */

#ifndef FASTFS_MANAGER_RUN_LEDGER_H
#define FASTFS_MANAGER_RUN_LEDGER_H

#include "manager_protocol.h"

#include <cstdint>
#include <vector>

namespace fastfs::manager {

enum class ManagerRunLedgerState : uint32_t {
    Empty = 0,
    InFlight = 1,
    Completed = 2,
    Failed = 3
};

struct ManagerRunLedgerDecision final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    bool start = false;
    bool replay = false;
};

class ManagerRunLedger final {
public:
    ManagerRunLedger() = default;

    ManagerRunLedger(const ManagerRunLedger &) = delete;
    ManagerRunLedger &operator=(const ManagerRunLedger &) = delete;

    /* 调用方须先完成 Manager public RUN schema/UTF-8/span 校验。 */
    ManagerRunLedgerDecision admit(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &payload,
        fastfs_manager_run_reply *replay_reply);

    /* 只接受与当前 public request key 一致且结构合法的最终 reply。 */
    bool complete(const fastfs_manager_run_reply &reply);

    bool bind_private_request_id(
        const fastfs_runtime_id &private_request_id);

    bool bind_worker_payload(const std::vector<uint8_t> &payload);

    ManagerRunLedgerState state() const noexcept { return state_; }
    bool has_result() const noexcept { return result_valid_; }
    const fastfs_request_key &request_key() const noexcept
    {
        return request_key_;
    }
    const fastfs_runtime_id &private_request_id() const noexcept
    {
        return private_request_id_;
    }
    const std::vector<uint8_t> &worker_payload() const noexcept
    {
        return worker_payload_;
    }
    const fastfs_manager_run_reply &result() const noexcept
    {
        return result_;
    }

private:
    ManagerRunLedgerState state_ = ManagerRunLedgerState::Empty;
    fastfs_request_key request_key_{};
    fastfs_runtime_id private_request_id_{};
    std::vector<uint8_t> payload_;
    std::vector<uint8_t> worker_payload_;
    fastfs_manager_run_reply result_{};
    bool result_valid_ = false;
};

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_RUN_LEDGER_H */
