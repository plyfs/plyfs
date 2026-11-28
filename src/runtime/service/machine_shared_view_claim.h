/**
 * @file machine_shared_view_claim.h
 *
 * FA10 SHARE-152：shared view claim 的只读前置证明。
 *
 * 这里组合已认证的 caller token、受保护 grant、durable operation/plan 和
 * OwnerPinIntent；不分配 wire message，不写 Store pin，也不推进 grant 状态。
 */
#ifndef FASTFS_MACHINE_SHARED_VIEW_CLAIM_H
#define FASTFS_MACHINE_SHARED_VIEW_CLAIM_H

#include "machine_shared_grant.h"
#include "persistent_mount_worker_plan.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <string>

namespace fastfs::service {

/*
 * 只读核验 claim/attach 的输入。caller_impersonation_token 必须来自同一次
 * Service pipe peer authentication；mount-root 路径来自 Service-owned durable
 * operation，不接受客户端另传的 path。
 */
fastfs_status_t validate_machine_shared_view_claim(
    const MachineSharedGrantRegistry &grant_registry,
    const fastfs_runtime_id &grant_id,
    uint64_t expected_grant_revision,
    HANDLE caller_impersonation_token,
    const PersistentMountOperationRecord &operation,
    const fastfs::worker::MountWorkerPlan &plan,
    const fastfs::shared_content_store::OwnerPinIntent &intent,
    const fastfs::shared_content_store::OwnerPinPeerIdentity &expected_worker,
    MachineSharedGrantV1 *matched_grant = nullptr,
    std::string *error = nullptr,
    bool allow_revoking_for_existing_owner = false);

} // namespace fastfs::service

#endif /* FASTFS_MACHINE_SHARED_VIEW_CLAIM_H */
