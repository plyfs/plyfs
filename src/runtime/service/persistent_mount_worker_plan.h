/**
 * @file persistent_mount_worker_plan.h
 *
 * 从持久操作日志记录重建可验证的 Service-owned Worker plan。
 */

#ifndef FASTFS_PERSISTENT_MOUNT_WORKER_PLAN_H
#define FASTFS_PERSISTENT_MOUNT_WORKER_PLAN_H

#include "persistent_mount_catalog.h"
#include "../resources/shared_content_store/owner_pin_journal.h"
#include "../worker/mount_plan_codec.h"

namespace fastfs::service {

/*
 * 纯构造与验证，不读写文件或 wire，也不启动 Worker。
 * 只接受只读、Normal Mount；shared-base 还要求持久定义中的 canonical
 * descriptor、稳定 view/generation 与由 request key 域分离派生的 pin/unpin
 * request ID。失败时清空 out；error 仅用于本地诊断。
 */
bool build_persistent_mount_worker_plan(
    const PersistentMountOperationRecord &operation,
    fastfs::worker::MountWorkerPlan *out,
    fastfs_status_t *status = nullptr,
    std::string *error = nullptr);

/* 从 durable operation 的 request key 与 mount identity 派生 shared pin /
 * unpin request ID。它们不是访问凭据，只用于恢复时避免重新随机生成，且
 * pin/unpin 两个域始终不同。 */
bool derive_persistent_shared_owner_pin_ids(
    const PersistentMountOperationRecord &operation,
    fastfs_runtime_id *pin_request_id,
    fastfs_runtime_id *unpin_request_id);

/* 将 durable operation/plan 与来自 Service pipe 的 OwnerPinIntent 交叉绑定。
 * 该函数只读，不访问 Store/journal，不产生 pin 或 section；调用方仍须另行
 * 验证 journal phase、Store proof 与 registration 生命周期。只有 release
 * 路径可显式允许 Removing；PIN/claim 调用保持默认拒绝。 */
bool validate_persistent_shared_owner_pin_intent(
    const PersistentMountOperationRecord &operation,
    const fastfs::worker::MountWorkerPlan &plan,
    const fastfs::shared_content_store::OwnerPinIntent &intent,
    const fastfs::shared_content_store::OwnerPinPeerIdentity &expected_worker,
    std::string *error = nullptr,
    bool allow_removing_for_release = false);

} // namespace fastfs::service

#endif /* FASTFS_PERSISTENT_MOUNT_WORKER_PLAN_H */
