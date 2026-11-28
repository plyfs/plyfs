#ifndef FASTFS_MANAGER_REGISTRATION_BINDING_H
#define FASTFS_MANAGER_REGISTRATION_BINDING_H

#include "service_peer_capture.h"

#include <atomic>

namespace fastfs::service {

struct ManagerRegistrationBindingOptions final {
    bool enabled = false;
};

struct ManagerRegistrationBindingFailure final {
    DWORD error = ERROR_SUCCESS;
    const char *stage = "disabled";
};

class RegisteredManagerPeer;
namespace detail { class SourceOwnerCompositionAccess; }

/* FA07.27：消费 capture，失败也关闭其句柄。registry 必须为 Service 正在使用的实例，
 * lease/id/epoch 为 Service 请求上下文中的待核验关联值；不能用 wire/journal 自建 registry。
 * lease/POD 本身不是证明，必须与该 registry 的 active exact record 及实际 capture 相符。
 * Service 外层须以同步生命周期门禁保证自身及 registry ready；is_active 仅复核 active record，
 * 本候选不能替代该门禁，也不对无锁 ready() 与并发 restart 作原子性承诺。
 * 此处仅绑定 registration 的精确 peer；不代表 operation 的临时 owner 或完整准入。 */
std::unique_ptr<RegisteredManagerPeer> bind_manager_registration(
    std::unique_ptr<CapturedManagerPeer> capture,
    std::shared_ptr<const ServiceSecurityRegistry> registry,
    const RegistrationLease &lease, const SecurityId &expected_manager_id,
    uint64_t expected_epoch, const ManagerRegistrationBindingOptions &options = {},
    ManagerRegistrationBindingFailure *failure = nullptr) noexcept;

class RegisteredManagerPeer final {
public:
    ~RegisteredManagerPeer() = default;
    RegisteredManagerPeer(const RegisteredManagerPeer &) = delete;
    RegisteredManagerPeer &operator=(const RegisteredManagerPeer &) = delete;
    RegisteredManagerPeer(RegisteredManagerPeer &&) = delete;
    RegisteredManagerPeer &operator=(RegisteredManagerPeer &&) = delete;

    const CapturedManagerPeer &peer() const noexcept { return *capture_; }
    const SecurityId &manager_id() const noexcept { return lease_.stable_id; }
    uint64_t service_epoch() const noexcept { return lease_.service_epoch; }
    /* 使用前实时复查固定的原 registry/lease/capture；观察到失败后永久失效。
     * 返回值仅为当次观察，不能跨越 registry/进程变化用于原子受理；不订阅未观察到的撤销。 */
    bool is_current(ManagerRegistrationBindingFailure *failure = nullptr) const noexcept;
    /* FA07.28：OS 原 pin 复查前后使用单锁 ready/epoch/active/exact 门禁。
     * 与 is_current 共用永久失效状态；仍只是当次观察，不锁住之后的注册/进程状态。 */
    bool is_current_synchronized(ManagerRegistrationBindingFailure *failure = nullptr) const noexcept;

private:
    friend class TemporaryOwnerRegistry;
    friend class detail::SourceOwnerCompositionAccess;
    RegisteredManagerPeer(std::unique_ptr<CapturedManagerPeer> capture,
                         std::shared_ptr<const ServiceSecurityRegistry> registry,
                         const RegistrationLease &lease);
    friend std::unique_ptr<RegisteredManagerPeer> bind_manager_registration(
        std::unique_ptr<CapturedManagerPeer>, std::shared_ptr<const ServiceSecurityRegistry>,
        const RegistrationLease &, const SecurityId &, uint64_t,
        const ManagerRegistrationBindingOptions &, ManagerRegistrationBindingFailure *) noexcept;

    const std::unique_ptr<CapturedManagerPeer> capture_;
    const std::shared_ptr<const ServiceSecurityRegistry> registry_;
    const RegistrationLease lease_;
    mutable std::atomic<bool> invalidated_{false};
};

namespace detail {
class SourceOwnerCompositionAccess final {
public:
    static std::unique_ptr<RegisteredManagerPeer> bind_synchronized(
        std::unique_ptr<CapturedManagerPeer> capture,
        std::shared_ptr<const ServiceSecurityRegistry> registry,
        const RegistrationLease &lease, const SecurityId &expected_manager_id,
        uint64_t expected_epoch, ManagerRegistrationBindingFailure *failure) noexcept;
};
} // namespace detail

} // namespace fastfs::service
#endif
