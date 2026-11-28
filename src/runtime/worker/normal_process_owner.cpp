#include "normal_process_owner.h"

namespace fastfs::worker {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

} // namespace

NormalProcessOwner::~NormalProcessOwner()
{
    std::string ignored;
    stop(2000, &ignored);
}

bool NormalProcessOwner::launch(const NormalProcessLaunchSpec &spec,
                                std::string *error)
{
    if (state_ != NormalProcessOwnerState::Empty) {
        set_error(error, "process owner already has a terminal or active session");
        return false;
    }
    std::unique_ptr<NormalProcessSession> session;
    if (!NormalProcessSession::launch(spec, &session, error)) {
        state_ = NormalProcessOwnerState::Failed;
        return false;
    }
    session_ = std::move(session);
    state_ = NormalProcessOwnerState::Running;
    if (error != nullptr) error->clear();
    return true;
}

bool NormalProcessOwner::wait(uint32_t timeout_ms,
                              uint32_t *exit_code,
                              std::string *error)
{
    if (session_ == nullptr) {
        set_error(error, "process owner has no session");
        return false;
    }
    const bool waited = session_->wait(timeout_ms, exit_code, error);
    if (session_->stopped()) state_ = NormalProcessOwnerState::Stopped;
    else if (session_->state() == NormalProcessSessionState::Failed)
        state_ = NormalProcessOwnerState::Failed;
    return waited;
}

bool NormalProcessOwner::stop(uint32_t timeout_ms, std::string *error)
{
    if (session_ == nullptr ||
        state_ == NormalProcessOwnerState::Stopped ||
        state_ == NormalProcessOwnerState::Failed) {
        if (state_ == NormalProcessOwnerState::Empty && error != nullptr)
            error->clear();
        return true;
    }
    state_ = NormalProcessOwnerState::Stopping;
    const bool stopped = session_->stop(timeout_ms, error);
    state_ = stopped ? NormalProcessOwnerState::Stopped
                     : NormalProcessOwnerState::Failed;
    return stopped;
}

} // namespace fastfs::worker
