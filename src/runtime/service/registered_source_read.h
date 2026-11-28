#ifndef FASTFS_REGISTERED_SOURCE_READ_H
#define FASTFS_REGISTERED_SOURCE_READ_H

#include "service_source_read_capture.h"

namespace fastfs::service {
struct RegisteredSourceReadOptions final { bool enabled = false; };
class RegisteredSourceRead;

// registry 必须由可信 Service 调用上下文给出原实例，不能从 wire/journal 自建替代实例。
// 一次工厂私有完成实际 pipe/用户 source 授权和同步注册绑定，不接受已捕获对象来拼接。
// 仅 Fixture 普通文件；不证明 owner、operation 或完整准入。pipe 独占前提同 FA07.26。
std::unique_ptr<RegisteredSourceRead> capture_registered_source_read(
    HANDLE pipe, const SourceReadFixtureRoot &root, const std::wstring &leaf,
    std::shared_ptr<const ServiceSecurityRegistry> registry, const RegistrationLease &lease,
    const SecurityId &expected_manager_id, uint64_t expected_epoch,
    RegisteredSourceReadOptions options = {}, ServicePeerCaptureFailure *failure = nullptr) noexcept;

class RegisteredSourceRead final {
public:
    ~RegisteredSourceRead();
    RegisteredSourceRead(const RegisteredSourceRead &) = delete;
    RegisteredSourceRead &operator=(const RegisteredSourceRead &) = delete;
    const SecurityId &manager_id() const noexcept { return manager_id_; }
    uint64_t service_epoch() const noexcept { return epoch_; }
    const PeerIdentity &peer_identity() const noexcept { return source_->peer_identity(); }
    const SourceObjectIdentity &source_identity() const noexcept { return source_->source_identity(); }
    // 借用句柄，不得关闭；不能拆出 CapturedSourceRead/CapturedManagerPeer 后重配。
    HANDLE query_token() const noexcept { return source_->query_token(); }
    HANDLE process_handle() const noexcept { return source_->process_handle(); }
    HANDLE root_metadata_pin() const noexcept { return source_->root_metadata_pin(); }
    HANDLE source_metadata_pin() const noexcept { return source_->source_metadata_pin(); }
    // 单线程、固定原 registry/lease/pins。观察失败永久失效，关闭本聚合自有句柄。
    // 单锁门禁只在每次查询内同步，不覆盖 OS 检查/后续动作，不是原子受理或 OS 证明。
    bool is_current(ServicePeerCaptureFailure *failure = nullptr) noexcept;
private:
    RegisteredSourceRead(std::unique_ptr<CapturedSourceRead>, const SecurityId &, uint64_t) noexcept;
    const std::unique_ptr<CapturedSourceRead> source_;
    const SecurityId manager_id_;
    const uint64_t epoch_;
    friend std::unique_ptr<RegisteredSourceRead> capture_registered_source_read(
        HANDLE, const SourceReadFixtureRoot &, const std::wstring &,
        std::shared_ptr<const ServiceSecurityRegistry>, const RegistrationLease &,
        const SecurityId &, uint64_t, RegisteredSourceReadOptions, ServicePeerCaptureFailure *) noexcept;
};
} // namespace fastfs::service
#endif
