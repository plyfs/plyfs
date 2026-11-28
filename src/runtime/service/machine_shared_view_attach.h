/**
 * @file machine_shared_view_attach.h
 *
 * FA10 SHARE-152：通过已完成 claim proof 的 shared view attach 生命周期。
 *
 * 这是 ServiceStoreClient 上方的内部 orchestration：PIN 成功后才请求 section，
 * section 关闭后才执行 view-scoped UNPIN。它不分配 wire message，也不改变
 * public capability；调用方必须先完成 machine_shared_view_claim 校验。
 */
#ifndef FASTFS_MACHINE_SHARED_VIEW_ATTACH_H
#define FASTFS_MACHINE_SHARED_VIEW_ATTACH_H

#include "machine_shared_grant.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/resources/shared_content_store/service_store_client.h"

#include <memory>
#include <string>

namespace fastfs::service {

class MachineSharedViewAttachment final {
public:
    /*
     * grant 必须是同一次只读 claim proof 返回的精确记录；该函数不重新
     * 查询 registry。确定性的 section 拒绝会尝试立即撤销新 pin；pipe/ACK
     * 不确定时保留 attachment 供恢复，不伪造为已释放。
     */
    static bool open(
        fastfs::shared_content_store::ServiceStoreClient &client,
        const MachineSharedGrantV1 &grant,
        const fastfs::shared_content_store::OwnerPinIntent &intent,
        std::unique_ptr<MachineSharedViewAttachment> *output,
        std::string *error = nullptr);

    ~MachineSharedViewAttachment();
    MachineSharedViewAttachment(const MachineSharedViewAttachment &) = delete;
    MachineSharedViewAttachment &operator=(
        const MachineSharedViewAttachment &) = delete;

    const fastfs::shared_content_store::PinLease &pin() const noexcept
    {
        return pin_;
    }
    const fastfs::shared_content_store::ServiceStoreSectionResult &section()
        const noexcept
    {
        return section_;
    }

    /* 显式 close section → UNPIN；析构不猜测远端状态。 */
    bool close(std::string *error = nullptr);

private:
    MachineSharedViewAttachment(
        fastfs::shared_content_store::ServiceStoreClient &client,
        fastfs::shared_content_store::OwnerPinIntent intent,
        fastfs::shared_content_store::PinLease pin);

    fastfs::shared_content_store::ServiceStoreClient *client_ = nullptr;
    fastfs::shared_content_store::OwnerPinIntent intent_;
    fastfs::shared_content_store::PinLease pin_;
    fastfs::shared_content_store::ServiceStoreSectionResult section_;
    bool remote_section_open_ = false;
    bool section_state_uncertain_ = false;
    bool closed_ = false;
};

} // namespace fastfs::service

#endif /* FASTFS_MACHINE_SHARED_VIEW_ATTACH_H */
