/**
 * @file normal_process_owner.h
 *
 * Normal Mount runner 的单活动 session owner。它只约束本地生命周期，不承载
 * request key、mount/generation 或 IPC；这些绑定由 Worker admission/control owner 接入。
 */

#ifndef FASTFS_NORMAL_PROCESS_OWNER_H
#define FASTFS_NORMAL_PROCESS_OWNER_H

#include "normal_process_runner.h"

#include <cstdint>
#include <memory>
#include <string>

namespace fastfs::worker {

enum class NormalProcessOwnerState : uint32_t {
    Empty = 1,
    Running = 2,
    Stopping = 3,
    Stopped = 4,
    Failed = 5,
};

class NormalProcessOwner final {
public:
    NormalProcessOwner() = default;
    ~NormalProcessOwner();

    NormalProcessOwner(const NormalProcessOwner &) = delete;
    NormalProcessOwner &operator=(const NormalProcessOwner &) = delete;

    bool launch(const NormalProcessLaunchSpec &spec, std::string *error);
    bool wait(uint32_t timeout_ms, uint32_t *exit_code, std::string *error);
    bool stop(uint32_t timeout_ms, std::string *error);

    NormalProcessOwnerState state() const noexcept { return state_; }
    bool running() const noexcept {
        return state_ == NormalProcessOwnerState::Running;
    }
    DWORD process_id() const noexcept {
        return session_ == nullptr ? 0 : session_->process_id();
    }
    uint64_t process_creation_time() const noexcept {
        return session_ == nullptr ? 0 : session_->process_creation_time();
    }

private:
    std::unique_ptr<NormalProcessSession> session_;
    NormalProcessOwnerState state_ = NormalProcessOwnerState::Empty;
};

} // namespace fastfs::worker

#endif /* FASTFS_NORMAL_PROCESS_OWNER_H */
