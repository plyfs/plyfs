/**
 * @file normal_process_admission.h
 *
 * Normal Mount RUN 的本地 request-key/身份/断线 admission ledger。
 *
 * 本模块只记录已经通过 Worker wire 校验的 bounded 请求和生命周期观察事实；
 * 不创建进程、Job 或 HANDLE，也不承载 IPC。MountWorkerHost 在调用它之前必须满足
 * view/generation/capability 契约。
 */

#ifndef FASTFS_NORMAL_PROCESS_ADMISSION_H
#define FASTFS_NORMAL_PROCESS_ADMISSION_H

#include "mount_worker_protocol.h"

#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::worker {

struct NormalProcessAdmissionConfig final {
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    fastfs_view_id view_id{};
    fastfs_generation_id generation_id{};
    uint64_t service_epoch = 0;
    fastfs_runtime_capabilities_t supported_capabilities = 0;
    bool process_plane_enabled = false;
};

enum class NormalProcessAdmissionState : uint32_t {
    Empty = 1,
    Accepted = 2,
    Disconnected = 3,
    Stopped = 4,
    Failed = 5,
};

struct NormalProcessAdmissionDecision final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    bool start = false;
    bool replay = false;
    bool preserve_on_disconnect = false;
};

class NormalProcessAdmissionLedger final {
public:
    explicit NormalProcessAdmissionLedger(
        const NormalProcessAdmissionConfig &config);

    NormalProcessAdmissionDecision admit(
        const fastfs_worker_run_request &request,
        const std::vector<uint8_t> &payload,
        std::string *error);

    /* 控制 pipe 断线只改变观察状态，不取消已受理请求。 */
    bool mark_control_disconnected(std::string *error);

    /* 只接受 STOPPED/FAILED 终态；终态后不得隐式重启新 key。 */
    bool mark_terminal(uint32_t process_state, std::string *error);

    NormalProcessAdmissionState state() const noexcept { return state_; }
    bool has_record() const noexcept { return state_ != NormalProcessAdmissionState::Empty; }
    const fastfs_request_key &request_key() const noexcept { return request_key_; }

private:
    bool identity_matches(const fastfs_worker_run_request &request) const;
    NormalProcessAdmissionDecision reject(fastfs_status_t status,
                                          const char *message,
                                          std::string *error) const;

    NormalProcessAdmissionConfig config_{};
    NormalProcessAdmissionState state_ = NormalProcessAdmissionState::Empty;
    fastfs_request_key request_key_{};
    std::vector<uint8_t> request_payload_;
};

} // namespace fastfs::worker

#endif /* FASTFS_NORMAL_PROCESS_ADMISSION_H */
