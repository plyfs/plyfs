#ifndef FASTFS_TEMPORARY_OWNER_BINDING_H
#define FASTFS_TEMPORARY_OWNER_BINDING_H

#include "manager_registration_binding.h"

namespace fastfs::service {

struct TemporaryOwnerBindingOptions final { bool enabled = false; };
struct TemporaryOwnerBindingFailure final {
    DWORD error = ERROR_SUCCESS;
    const char *stage = "disabled";
};

/* 只能由原 table 产生的进程内 capability；不能从 key、SID/PID 或裸 HANDLE 构造。
 * key 是 Service 当前请求的关联输入，首次 bind 是显式建立候选 owner 记录，
 * 不是证明任意 operation/mount/source 的权限。 */
class BoundTemporaryOwner final {
public:
    ~BoundTemporaryOwner() = default;
    BoundTemporaryOwner(const BoundTemporaryOwner &) = delete;
    BoundTemporaryOwner &operator=(const BoundTemporaryOwner &) = delete;
    BoundTemporaryOwner(BoundTemporaryOwner &&) = delete;
    BoundTemporaryOwner &operator=(BoundTemporaryOwner &&) = delete;

    const fastfs_request_key &request_key() const noexcept { return request_key_; }
    const CapturedManagerPeer &peer() const noexcept { return registration_->peer(); }
    const SecurityId &manager_id() const noexcept { return registration_->manager_id(); }
    uint64_t service_epoch() const noexcept { return registration_->service_epoch(); }

private:
    friend class TemporaryOwnerRegistry;
    BoundTemporaryOwner(const fastfs_request_key &key, std::unique_ptr<RegisteredManagerPeer> registration);
    const fastfs_request_key request_key_;
    const std::unique_ptr<RegisteredManagerPeer> registration_;
};

enum class TemporaryOwnerBindDisposition { Created, Replayed };

/* FA07.32：只由原 table 的同次 bind 产生；来源是历史分类，不是 current/admission 许可。
 * 原 table 内的不可替换 owner 成员身份固定来源，不依赖 table 的可复用内存地址。
 * 析构仅释放本视图引用，不自动 revoke；借用 owner 可复制为原有只读 capability。 */
class TemporaryOwnerBindReceipt final {
public:
    ~TemporaryOwnerBindReceipt() = default;
    TemporaryOwnerBindReceipt(const TemporaryOwnerBindReceipt &) = delete;
    TemporaryOwnerBindReceipt &operator=(const TemporaryOwnerBindReceipt &) = delete;
    TemporaryOwnerBindReceipt(TemporaryOwnerBindReceipt &&) = delete;
    TemporaryOwnerBindReceipt &operator=(TemporaryOwnerBindReceipt &&) = delete;
    TemporaryOwnerBindDisposition disposition() const noexcept { return disposition_; }
    const fastfs_request_key &request_key() const noexcept { return owner_->request_key(); }
    const std::shared_ptr<const BoundTemporaryOwner> &owner() const noexcept { return owner_; }
private:
    friend class TemporaryOwnerRegistry;
    TemporaryOwnerBindReceipt(const std::shared_ptr<const BoundTemporaryOwner> &owner,
                              TemporaryOwnerBindDisposition disposition) noexcept;
    const std::shared_ptr<const BoundTemporaryOwner> owner_;
    const TemporaryOwnerBindDisposition disposition_;
};

/* FA07.28 独立默认关闭候选；必须由 Service 持有原实例，不接产品 Host/operation 表。
 * 只接收私有 registration binding，消费失败输入；不重开 PID、不接调用方裸 HANDLE。
 * 同 key 仅相同原 registry/Manager/token/epoch/exact peer 可重放，返回原 capability。
 * 撤销/观察到失效后保留 tombstone，直至 table 析构；不允许 key 转移或重新激活。
 * table 与返回的只读视图共同持有原 pin，最后引用析构才释放；上限 256 含 tombstone。
 * table 锁串行化 bind/query/revoke；registry/OS 检查依然不是跨对象原子受理。 */
class TemporaryOwnerRegistry final {
public:
    explicit TemporaryOwnerRegistry(std::shared_ptr<const ServiceSecurityRegistry> registry = {},
                                    const TemporaryOwnerBindingOptions &options = {}) noexcept;
    TemporaryOwnerRegistry(const TemporaryOwnerRegistry &) = delete;
    TemporaryOwnerRegistry &operator=(const TemporaryOwnerRegistry &) = delete;

    std::shared_ptr<const BoundTemporaryOwner> bind(
        const fastfs_request_key &key, std::unique_ptr<RegisteredManagerPeer> registration,
        TemporaryOwnerBindingFailure *failure = nullptr) noexcept;
    /* 同一锁内核验/分类；回执与 entry 所需分配均在发布前完成。失败无部分回执。
     * table 开关仍默认关闭；旧 bind 不分配回执，失败 stage 只作诊断。 */
    std::unique_ptr<TemporaryOwnerBindReceipt> bind_with_receipt(
        const fastfs_request_key &key, std::unique_ptr<RegisteredManagerPeer> registration,
        TemporaryOwnerBindingFailure *failure = nullptr) noexcept;
    /* 仅 Created 的原 table/key/capability 可补偿；Replayed 一律拒绝，不解析 stage。
     * 幂等标记 revoked，保留 tombstone/pins；不声明 operation 终态或 durable 撤销。
     * 原显式 revoke 仍按原规则授权，此接口只约束“本次新建”补偿来源。 */
    bool compensate_created(const TemporaryOwnerBindReceipt &receipt,
                            TemporaryOwnerBindingFailure *failure = nullptr) noexcept;
    bool is_current(const fastfs_request_key &key,
                    const std::shared_ptr<const BoundTemporaryOwner> &owner,
                    TemporaryOwnerBindingFailure *failure = nullptr) const noexcept;
    /* 仅候选表内显式撤销；要求原 key + capability，不以 SID/同用户代替。
     * 不宣称 operation 终态、移除、句柄已释放或 durable 发布结果。 */
    bool revoke(const fastfs_request_key &key,
                const std::shared_ptr<const BoundTemporaryOwner> &owner,
                TemporaryOwnerBindingFailure *failure = nullptr) noexcept;

private:
    std::shared_ptr<const BoundTemporaryOwner> bind_impl(
        const fastfs_request_key &key, std::unique_ptr<RegisteredManagerPeer> registration,
        std::unique_ptr<TemporaryOwnerBindReceipt> *receipt,
        TemporaryOwnerBindingFailure *failure) noexcept;
    struct Entry final {
        std::shared_ptr<const BoundTemporaryOwner> owner;
        mutable bool revoked = false;
    };
    const bool enabled_;
    const std::shared_ptr<const ServiceSecurityRegistry> registry_;
    mutable std::mutex mutex_;
    std::vector<Entry> entries_;
};

} // namespace fastfs::service
#endif
