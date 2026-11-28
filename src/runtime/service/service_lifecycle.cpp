#include "service_lifecycle.h"

namespace fastfs::service {

ServiceLifecycle::ServiceLifecycle()
    : stop_event_(CreateEventW(nullptr, TRUE, FALSE, nullptr))
{
    if (stop_event_ == nullptr) {
        state_ = LifecycleState::Failed;
        last_platform_error_ = GetLastError();
    }
}

ServiceLifecycle::~ServiceLifecycle()
{
    if (stop_event_ != nullptr) {
        CloseHandle(stop_event_);
        stop_event_ = nullptr;
    }
}

bool ServiceLifecycle::start()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == LifecycleState::Running ||
        state_ == LifecycleState::Starting) {
        return true;
    }
    if (state_ != LifecycleState::Created || stop_event_ == nullptr) {
        return false;
    }
    ResetEvent(stop_event_);
    state_ = LifecycleState::Starting;
    state_ = LifecycleState::Running;
    return true;
}

bool ServiceLifecycle::request_stop()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == LifecycleState::Draining ||
        state_ == LifecycleState::Stopped) {
        return true;
    }
    if (state_ != LifecycleState::Running &&
        state_ != LifecycleState::Starting) {
        return false;
    }
    state_ = LifecycleState::Draining;
    if (stop_event_ != nullptr) SetEvent(stop_event_);
    return true;
}

bool ServiceLifecycle::finish()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == LifecycleState::Stopped) return true;
    if (state_ != LifecycleState::Running &&
        state_ != LifecycleState::Starting &&
        state_ != LifecycleState::Draining &&
        state_ != LifecycleState::Failed) {
        return false;
    }
    state_ = LifecycleState::Stopped;
    if (stop_event_ != nullptr) SetEvent(stop_event_);
    return true;
}

void ServiceLifecycle::fail(DWORD platform_error)
{
    std::lock_guard<std::mutex> lock(mutex_);
    last_platform_error_ = platform_error;
    state_ = LifecycleState::Failed;
    if (stop_event_ != nullptr) SetEvent(stop_event_);
}

void ServiceLifecycle::wait_for_stop() const
{
    if (stop_event_ != nullptr) {
        WaitForSingleObject(stop_event_, INFINITE);
    }
}

LifecycleState ServiceLifecycle::state() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

uint32_t ServiceLifecycle::wire_state() const
{
    switch (state()) {
    case LifecycleState::Starting: return FASTFS_SERVICE_STATE_STARTING;
    case LifecycleState::Running: return FASTFS_SERVICE_STATE_RUNNING;
    case LifecycleState::Draining: return FASTFS_SERVICE_STATE_DRAINING;
    case LifecycleState::Stopped: return FASTFS_SERVICE_STATE_STOPPED;
    case LifecycleState::Failed: return FASTFS_SERVICE_STATE_FAILED;
    case LifecycleState::Created: return FASTFS_SERVICE_STATE_STOPPED;
    }
    return FASTFS_SERVICE_STATE_FAILED;
}

DWORD ServiceLifecycle::last_platform_error() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return last_platform_error_;
}

} // namespace fastfs::service
