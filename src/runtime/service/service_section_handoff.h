/**
 * FA10-SHARE：Service-owned、绑定当前 Worker registration 与活动 pin 的
 * 只读命名 section 原语；ServicePipeServer 在核验持久 owner proof 后调用。
 */
#pragma once

#include "runtime/resources/shared_content_store/reservation_index_adapter.h"
#include "runtime/service/service_security.h"

#include <memory>
#include <string>
#include <vector>

namespace fastfs::service {

enum class SectionHandoffNamespace {
    ProductionGlobal,
    TestLocal,
    TestGlobal,
};

class ServiceSectionHandoff final {
public:
    /**
     * 仅允许当前 Service epoch 中登记有效的 Worker 创建 handoff；pin 的
     * request client 必须等于 Worker registration stable ID，且 proof 必须
     * 是 ReservationIndexAdapter 中逐字段匹配的活动 pin。
     *
     * Service SID 必须由 Service 自身配置/令牌确定，绝不能来自 wire 参数。
     * 成功对象保留 verified final view 与 Service section HANDLE；section 名
     * 可交给该 Worker；owner proof 的持久化由调用方核验，wire/生命周期也由
     * ServicePipeServer 管理，本原语不自行释放 pin。
     */
    static bool create(
        shared_content_store::Store &store,
        const shared_content_store::ReservationIndexAdapter &pin_authority,
        const shared_content_store::PinLease &pin,
        const ServiceSecurityRegistry &security_registry,
        const RegistrationLease &worker,
        SectionHandoffNamespace section_namespace,
        std::unique_ptr<ServiceSectionHandoff> *output,
        std::string *error = nullptr,
        HANDLE authenticated_worker_process = nullptr);

    ~ServiceSectionHandoff();
    ServiceSectionHandoff(const ServiceSectionHandoff &) = delete;
    ServiceSectionHandoff &operator=(const ServiceSectionHandoff &) = delete;

    const std::wstring &name() const noexcept { return name_; }
    bool is_open() const noexcept { return section_ != nullptr; }

    /**
     * 调用方必须先证明 Worker reader、Backend 与 Frontend 均已停止并关闭。
     * 这里只关闭 Service section/file view，不会自动 unpin；不确定时应保留
     * pin proof 并走恢复/deferred，而不是由析构猜测资源已释放。
     */
    void close() noexcept;

private:
    ServiceSectionHandoff(std::wstring name,
                          HANDLE section,
                          std::unique_ptr<shared_content_store::VerifiedObjectView> view);

    std::wstring name_;
    HANDLE section_ = nullptr;
    std::unique_ptr<shared_content_store::VerifiedObjectView> view_;
};

} // namespace fastfs::service
