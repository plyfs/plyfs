#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

namespace fastfs::service {

/* 只读、瞬时的跨 epoch Job/gate 身份证据。它持有对象引用，防止名字在调用方
 * 检查期间被销毁后复用；但不拥有 gate 放行权限，也不代表 Worker 已注册或 READY。 */
class ServiceWorkerGatedRecoveryProbe final {
public:
    ServiceWorkerGatedRecoveryProbe() = default;
    ~ServiceWorkerGatedRecoveryProbe();
    ServiceWorkerGatedRecoveryProbe(const ServiceWorkerGatedRecoveryProbe &) = delete;
    ServiceWorkerGatedRecoveryProbe &operator=(
        const ServiceWorkerGatedRecoveryProbe &) = delete;
    ServiceWorkerGatedRecoveryProbe(
        ServiceWorkerGatedRecoveryProbe &&other) noexcept;
    ServiceWorkerGatedRecoveryProbe &operator=(
        ServiceWorkerGatedRecoveryProbe &&other) noexcept;

    /* valid() 仅表示本对象持有三类 pin，绝不代替当前状态 revalidate()。 */
    bool valid() const noexcept;
    DWORD process_id() const noexcept { return expected_pid_; }
    uint64_t creation_time() const noexcept { return expected_creation_time_; }
    /* 只能重新核验，不能借旧的成功结果跳过当前 gate/Job 状态。 */
    bool revalidate(DWORD *error = nullptr) const noexcept;
    void reset() noexcept;

private:
    friend bool probe_service_worker_gated_recovery(
        const std::wstring &, DWORD, uint64_t,
        ServiceWorkerGatedRecoveryProbe *, DWORD *);

    HANDLE job_ = nullptr;
    HANDLE gate_ = nullptr;
    HANDLE process_ = nullptr;
    DWORD expected_pid_ = 0;
    uint64_t expected_creation_time_ = 0;
};

/* 与 Supervisor gated launch 使用相同的受限 pipe token 派生规则。仅在精确
 * Job 单成员、PID/create-time 存活、gate 存在且尚未触发时返回 true。
 * missing/多成员/错身份/提前触发/观察不确定一律 fail-closed；不放行 gate、
 * 不提交 journal，也不让 ServiceHost 当前 ERROR_NOT_SUPPORTED 分支变为正向恢复。 */
bool probe_service_worker_gated_recovery(
    const std::wstring &control_pipe_name,
    DWORD expected_pid,
    uint64_t expected_creation_time,
    ServiceWorkerGatedRecoveryProbe *out,
    DWORD *error = nullptr);

} // namespace fastfs::service
