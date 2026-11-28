#include "normal_process_control_owner.h"

namespace fastfs::worker {

NormalProcessControlOwner::NormalProcessControlOwner(
    const NormalProcessAdmissionConfig &config)
    : admission_(config)
{
}

void NormalProcessControlOwner::set_error(const char *message,
                                          std::string *error) const
{
    if (error != nullptr)
        *error = message == nullptr ? std::string() : message;
}

bool NormalProcessControlOwner::identity_matches(
    uint32_t process_id,
    uint64_t process_creation_time) const noexcept
{
    return process_started_ && process_id != 0 &&
           process_creation_time != 0 && process_id_ == process_id &&
           process_creation_time_ == process_creation_time;
}

NormalProcessAdmissionDecision NormalProcessControlOwner::admit(
    const fastfs_worker_run_request &request,
    const std::vector<uint8_t> &payload,
    std::string *error)
{
    const NormalProcessAdmissionDecision decision =
        admission_.admit(request, payload, error);
    if (decision.start) {
        if (state_ != NormalProcessControlState::Empty) {
            set_error("control owner state is not empty", error);
            NormalProcessAdmissionDecision rejected = decision;
            rejected.status = FASTFS_STATUS_INTERNAL;
            rejected.start = false;
            return rejected;
        }
        state_ = NormalProcessControlState::Starting;
        stop_requested_ = false;
        disconnected_ = false;
        process_started_ = false;
        process_id_ = 0;
        process_creation_time_ = 0;
    }
    return decision;
}

bool NormalProcessControlOwner::mark_process_started(
    uint32_t process_id,
    uint64_t process_creation_time,
    std::string *error)
{
    if (process_id == 0 || process_creation_time == 0) {
        set_error("invalid process identity", error);
        return false;
    }
    if (state_ == NormalProcessControlState::Stopped ||
        state_ == NormalProcessControlState::Failed) {
        set_error("terminal owner cannot accept process identity", error);
        return false;
    }
    if (process_started_) {
        if (identity_matches(process_id, process_creation_time)) {
            if (error != nullptr) error->clear();
            return true;
        }
        set_error("process identity conflicts with existing owner", error);
        return false;
    }
    if (state_ != NormalProcessControlState::Starting &&
        state_ != NormalProcessControlState::Stopping &&
        state_ != NormalProcessControlState::Disconnected) {
        set_error("process identity is not expected in current state", error);
        return false;
    }
    process_started_ = true;
    process_id_ = process_id;
    process_creation_time_ = process_creation_time;
    state_ = stop_requested_
        ? NormalProcessControlState::Stopping
        : (disconnected_ ? NormalProcessControlState::Disconnected
                          : NormalProcessControlState::Running);
    if (error != nullptr) error->clear();
    return true;
}

bool NormalProcessControlOwner::request_stop(
    NormalProcessStopReason reason,
    std::string *error)
{
    if (state_ == NormalProcessControlState::Empty) {
        set_error("no accepted Worker RUN session", error);
        return false;
    }
    if (state_ == NormalProcessControlState::Stopped ||
        state_ == NormalProcessControlState::Failed) {
        if (error != nullptr) error->clear();
        return true;
    }
    if (stop_requested_) {
        if (stop_reason_ != reason) {
            set_error("STOP and UNMOUNT reasons conflict", error);
            return false;
        }
        if (error != nullptr) error->clear();
        return true;
    }
    stop_requested_ = true;
    stop_reason_ = reason;
    state_ = NormalProcessControlState::Stopping;
    if (error != nullptr) error->clear();
    return true;
}

bool NormalProcessControlOwner::mark_control_disconnected(
    std::string *error)
{
    if (state_ == NormalProcessControlState::Empty) {
        set_error("no accepted Worker RUN session", error);
        return false;
    }
    if (state_ == NormalProcessControlState::Stopped ||
        state_ == NormalProcessControlState::Failed) {
        if (error != nullptr) error->clear();
        return true;
    }
    if (!admission_.mark_control_disconnected(error)) return false;
    disconnected_ = true;
    state_ = NormalProcessControlState::Disconnected;
    if (error != nullptr) error->clear();
    return true;
}

bool NormalProcessControlOwner::mark_reconnected(
    uint32_t process_id,
    uint64_t process_creation_time,
    std::string *error)
{
    if (state_ != NormalProcessControlState::Disconnected &&
        !(state_ == NormalProcessControlState::Stopping && disconnected_)) {
        set_error("control owner is not disconnected", error);
        return false;
    }
    if (!identity_matches(process_id, process_creation_time)) {
        set_error("reconnect process identity mismatch", error);
        return false;
    }
    disconnected_ = false;
    state_ = stop_requested_ ? NormalProcessControlState::Stopping
                             : NormalProcessControlState::Running;
    if (error != nullptr) error->clear();
    return true;
}

bool NormalProcessControlOwner::mark_terminal(uint32_t process_state,
                                              std::string *error)
{
    if (state_ == NormalProcessControlState::Empty) {
        set_error("no accepted Worker RUN session", error);
        return false;
    }
    if (state_ == NormalProcessControlState::Stopped ||
        state_ == NormalProcessControlState::Failed) {
        set_error("Worker RUN terminal state already recorded", error);
        return false;
    }
    if (process_state == FASTFS_WORKER_RUN_STATE_STOPPED &&
        !process_started_) {
        set_error("STOPPED requires a recorded process identity", error);
        return false;
    }
    if (process_state != FASTFS_WORKER_RUN_STATE_STOPPED &&
        process_state != FASTFS_WORKER_RUN_STATE_FAILED) {
        set_error("invalid Worker RUN terminal state", error);
        return false;
    }
    if (!admission_.mark_terminal(process_state, error)) return false;
    state_ = process_state == FASTFS_WORKER_RUN_STATE_STOPPED
        ? NormalProcessControlState::Stopped
        : NormalProcessControlState::Failed;
    if (error != nullptr) error->clear();
    return true;
}

} // namespace fastfs::worker
