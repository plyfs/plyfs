/**
 * @file persistent_mount_operation_terminal.h
 *
 * FA06.11 §6.2：逐 operation 终态投影。
 *
 * Service 侧已经拥有 durable phase、owner_disposition、service_epoch 与
 * recovery evidence；本模块把这些事实投影成 Manager 可读的终态事实：
 * 终态、Worker 观察、owner/claim 是否已释放，以及"旧 epoch"这一显式标记。
 *
 * 投影是纯函数：不读写文件、不发 wire、不访问 Store，也不放宽任何判定。
 * 调用方负责提供 record、当前 epoch 与实时 Worker 观察。
 */

#ifndef FASTFS_PERSISTENT_MOUNT_OPERATION_TERMINAL_H
#define FASTFS_PERSISTENT_MOUNT_OPERATION_TERMINAL_H

#include "persistent_mount_catalog.h"
#include "persistent_mount_removal_coordinator.h"
#include "service_protocol.h"

namespace fastfs::service {

struct PersistentMountOperationTerminalProjection final {
    uint32_t terminal_state = FASTFS_OPERATION_TERMINAL_UNKNOWN;
    uint32_t operation_phase = 0;
    uint32_t worker_observation = FASTFS_OPERATION_WORKER_UNKNOWN;
    uint32_t owner_disposition = FASTFS_OPERATION_OWNER_UNKNOWN;
    bool owner_released = false;
    bool claim_released = false;
    uint64_t record_service_epoch = 0;
    uint64_t current_service_epoch = 0;
    uint64_t registration_epoch = 0;
    uint64_t owner_fence_service_epoch = 0;
    uint64_t record_revision = 0;
};

/*
 * 投影规则：
 *   - record 与当前 Service epoch 不同 → STALE_EPOCH（旧 epoch 事实不当作当前事实）；
 *   - 临时挂载已过期 → FAILED；
 *   - Ready 只在 Service 侧 READY 证明成立时投影为 READY，否则 PENDING；
 *   - Removed 只来自 durable Removed 终态（Service 的精确终态证据）；
 *   - owner 未建立（NoOwner）或已进入 Removed/Cancelled 终态 → owner 已释放；
 *   - Worker registration 被清除 → claim 已释放。
 */
bool project_persistent_mount_operation_terminal(
    const PersistentMountOperationRecord &operation,
    bool ready_proven,
    bool expired,
    const PersistentMountRemovalWorkerSnapshot &worker,
    bool worker_observed,
    uint64_t current_service_epoch,
    PersistentMountOperationTerminalProjection *out);

} // namespace fastfs::service

#endif /* FASTFS_PERSISTENT_MOUNT_OPERATION_TERMINAL_H */
