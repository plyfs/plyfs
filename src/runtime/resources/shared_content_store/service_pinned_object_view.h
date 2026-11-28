/**
 * FA10-SHARE-03：仅同安全域使用的 Service pin + Store readonly view 生命周期。
 * 未接入 Worker、机器共享域、DwarFS 或生产 capability。
 */
#pragma once

#include "runtime/resources/shared_content_store/service_store_client.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"

#include <memory>
#include <string>

namespace fastfs::shared_content_store {

class ServicePinnedObjectView final {
public:
    /**
     * 调用方持有已注册的同域 client、可信的 Store root，并负责持久记录 request IDs。
     * pin 响应不确定时返回 false、output=nullptr；调用方须用相同 request ID 重放。
     * pin 已确认但映射失败时返回 false、output!=nullptr；此时仍须 close/reconcile。
     * unpin_request_id 必须在打开前固定，重试不得变更。
     */
    static bool open(Store &store,
                     std::shared_ptr<ServiceStoreClient> client,
                     const ObjectDescriptor &descriptor,
                     const fastfs_runtime_id &pin_request_id,
                     const fastfs_runtime_id &holder_id,
                     const fastfs_runtime_id &generation_id,
                     const fastfs_runtime_id &unpin_request_id,
                     std::unique_ptr<ServicePinnedObjectView> *output,
                     std::string *error = nullptr);

    /** 测试阶段：先落 intent，再 pin；proof 落盘前不交付可读 view。 */
    static bool open_journaled(Store &store,
                               std::shared_ptr<ServiceStoreClient> client,
                               const OwnerPinIntent &intent,
                               OwnerPinJournal &journal,
                               std::unique_ptr<ServicePinnedObjectView> *output,
                               std::string *error = nullptr);

    ~ServicePinnedObjectView();
    ServicePinnedObjectView(const ServicePinnedObjectView &) = delete;
    ServicePinnedObjectView &operator=(const ServicePinnedObjectView &) = delete;

    const uint8_t *data() const { return view_ ? view_->data() : nullptr; }
    size_t size() const { return view_ ? view_->size() : 0; }
    /** 仅在 pin 生效且映射可用时交付同一 final 的只读映射副本。 */
    void *duplicate_readonly_file_mapping() const {
        return view_ && has_pending_pin() ?
            view_->duplicate_readonly_file_mapping() : nullptr;
    }
    bool mapped() const { return view_ != nullptr; }
    bool has_pending_pin() const { return lease_.state == PinState::Active; }
    const PinLease &lease() const { return lease_; }

    /** 先释放映射，后以同一 request ID unpin；失败保留 lease 供重试或重启恢复。 */
    bool close(std::string *error = nullptr);
    /** 释放只在 Service ACK 后记录，失败保留 journal proof 供重试。 */
    bool close_journaled(const OwnerPinIntent &intent, OwnerPinJournal &journal,
                         std::string *error = nullptr);

    /** 仅在 Service epoch 变化后，用同一 client_id 的新注册显式恢复 pin proof。 */
    bool reconcile_after_restart(std::shared_ptr<ServiceStoreClient> client,
                                 std::string *error = nullptr);
    /** 先核实旧 proof，重注册后持久追加新 epoch/revision proof。
     * 无法落盘时拒绝视作恢复完成；原 intent/旧 proof 保留供精确协调。 */
    bool reconcile_journaled_after_restart(
        std::shared_ptr<ServiceStoreClient> client,
        const OwnerPinIntent &intent, OwnerPinJournal &journal,
        std::string *error = nullptr);

private:
    ServicePinnedObjectView(std::shared_ptr<ServiceStoreClient> client,
                            PinLease lease,
                            fastfs_runtime_id unpin_request_id);

    // 析构仅释放进程映射；绝不默默声称远端 unpin 成功。调用方须显式 close，
    // 并在消亡前将 lease/request IDs 持久交给其恢复流程。
    std::shared_ptr<ServiceStoreClient> client_;
    PinLease lease_;
    fastfs_runtime_id unpin_request_id_{};
    std::unique_ptr<VerifiedObjectView> view_;
};

} // namespace fastfs::shared_content_store
