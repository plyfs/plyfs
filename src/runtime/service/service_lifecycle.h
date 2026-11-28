/**
 * @file service_lifecycle.h
 *
 * FA03A Service Host 的可测试生命周期核心。
 */

#ifndef FASTFS_SERVICE_LIFECYCLE_H
#define FASTFS_SERVICE_LIFECYCLE_H

#include "service_protocol.h"

#include <windows.h>

#include <cstdint>
#include <mutex>

namespace fastfs::service {

enum class LifecycleState : uint32_t {
    Created = 0,
    Starting = FASTFS_SERVICE_STATE_STARTING,
    Running = FASTFS_SERVICE_STATE_RUNNING,
    Draining = FASTFS_SERVICE_STATE_DRAINING,
    Stopped = FASTFS_SERVICE_STATE_STOPPED,
    Failed = FASTFS_SERVICE_STATE_FAILED
};

enum class ExitCode : int {
    Success = 0,
    Usage = 2,
    StartFailed = 3,
    ProtocolFailed = 4,
    ScmFailed = 5
};

class ServiceLifecycle final {
public:
    ServiceLifecycle();
    ~ServiceLifecycle();

    ServiceLifecycle(const ServiceLifecycle &) = delete;
    ServiceLifecycle &operator=(const ServiceLifecycle &) = delete;

    /* Created -> Running；重复 start 不会重复初始化。 */
    bool start();

    /* Running -> Draining；Draining/Stopped 重复调用幂等。 */
    bool request_stop();

    /* 结束工作线程并进入 Stopped；重复调用幂等。 */
    bool finish();

    /* 启动失败进入 Failed，并唤醒 waiters。 */
    void fail(DWORD platform_error);

    void wait_for_stop() const;
    HANDLE stop_event() const noexcept { return stop_event_; }

    LifecycleState state() const;
    uint32_t wire_state() const;
    DWORD last_platform_error() const;

private:
    mutable std::mutex mutex_;
    HANDLE stop_event_ = nullptr;
    LifecycleState state_ = LifecycleState::Created;
    DWORD last_platform_error_ = ERROR_SUCCESS;
};

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_LIFECYCLE_H */
