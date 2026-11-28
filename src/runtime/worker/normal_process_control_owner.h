/**
 * @file normal_process_control_owner.h
 *
 * Normal Mount RUN 的 Worker 控制面 owner 策略。
 *
 * 本模块只编排 admission、进程 identity、STOP/UNMOUNT、断线和终态观察；
 * 不持有 Process/Job HANDLE，不启动进程，也不承载控制 pipe。MountWorkerHost
 * 必须把这里的事实与 NormalProcessOwner 的实际 Process/Job 生命周期逐一对应，
 * 不能把策略状态当成已启动证明。
 */

#ifndef FASTFS_NORMAL_PROCESS_CONTROL_OWNER_H
#define FASTFS_NORMAL_PROCESS_CONTROL_OWNER_H

#include "normal_process_admission.h"

#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::worker {

enum class NormalProcessControlState : uint32_t {
    Empty = 1,
    Starting = 2,
    Running = 3,
    Disconnected = 4,
    Stopping = 5,
    Stopped = 6,
    Failed = 7,
};

enum class NormalProcessStopReason : uint32_t {
    Stop = 1,
    Unmount = 2,
};

class NormalProcessControlOwner final {
public:
    explicit NormalProcessControlOwner(
        const NormalProcessAdmissionConfig &config);

    NormalProcessControlOwner(const NormalProcessControlOwner &) = delete;
    NormalProcessControlOwner &operator=(const NormalProcessControlOwner &) = delete;

    NormalProcessAdmissionDecision admit(
        const fastfs_worker_run_request &request,
        const std::vector<uint8_t> &payload,
        std::string *error);

    /* 由真实 runner 在 ResumeThread 成功后提交 process identity。 */
    bool mark_process_started(uint32_t process_id,
                              uint64_t process_creation_time,
                              std::string *error);

    /* STOP/UNMOUNT 共享同一 owner；第一次请求决定停止原因，重复同原因幂等。 */
    bool request_stop(NormalProcessStopReason reason, std::string *error);

    /* 控制 pipe 断线只改变观察状态，不取消 stop/unmount 或已受理 RUN。 */
    bool mark_control_disconnected(std::string *error);

    /* 只有 identity 完全匹配时才允许恢复观察。 */
    bool mark_reconnected(uint32_t process_id,
                          uint64_t process_creation_time,
                          std::string *error);

    /* 只接受 STOPPED/FAILED；终态单调且不可被覆盖。 */
    bool mark_terminal(uint32_t process_state, std::string *error);

    NormalProcessControlState state() const noexcept { return state_; }
    bool has_process_identity() const noexcept { return process_started_; }
    uint32_t process_id() const noexcept { return process_id_; }
    uint64_t process_creation_time() const noexcept
    {
        return process_creation_time_;
    }
    bool stop_requested() const noexcept { return stop_requested_; }
    bool has_record() const noexcept { return admission_.has_record(); }
    bool unmount_requested() const noexcept
    {
        return stop_reason_ == NormalProcessStopReason::Unmount;
    }

private:
    void set_error(const char *message, std::string *error) const;
    bool identity_matches(uint32_t process_id,
                          uint64_t process_creation_time) const noexcept;

    NormalProcessAdmissionLedger admission_;
    NormalProcessControlState state_ = NormalProcessControlState::Empty;
    NormalProcessStopReason stop_reason_ = NormalProcessStopReason::Stop;
    bool stop_requested_ = false;
    bool disconnected_ = false;
    bool process_started_ = false;
    uint32_t process_id_ = 0;
    uint64_t process_creation_time_ = 0;
};

} // namespace fastfs::worker

#endif /* FASTFS_NORMAL_PROCESS_CONTROL_OWNER_H */
