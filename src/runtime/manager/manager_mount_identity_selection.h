/**
 * @file manager_mount_identity_selection.h
 *
 * FA06.11 §6.1：挂载点目录 identity 的**唯一**选择规则。
 *
 * 规则（顺序不可调换）：
 *   1. 租约命中（同一 mount id + request key）→ 用租约在**准入时**捕获的 identity。
 *      它是"准入时看到的目录"，能发现预留之后发生的替换。
 *   2. 没有租约 → 现采当前目录的 identity。它只能描述"此刻的目录"，
 *      发现不了提交之前就已经发生的替换。
 *   3. 目录不存在、不可打开或 identity 无法确认 → 显式 absent（struct_size == 0）：
 *      调用方必须显式拒绝或显式标记，**不得**把它当成"identity 校验通过"。
 *
 * 规则 1 优先于规则 2：即使请求里的路径与租约路径不一致，也以租约的准入期事实为准；
 * Service 受理时会用被 pin 的载体句柄再比对一次，不一致即拒绝受理。
 */

#ifndef FASTFS_MANAGER_MOUNT_IDENTITY_SELECTION_H
#define FASTFS_MANAGER_MOUNT_IDENTITY_SELECTION_H

#include "manager_mount_point_lease.h"
#include "../contracts/mount_directory_identity.h"

#include <string>

namespace fastfs::manager {

/*
 * 返回值：
 *   FASTFS_STATUS_OK + out 有效   → 有 identity 事实（准入期或现采）；
 *   FASTFS_STATUS_OK + out absent → 没有 identity 事实（目录不可用），由调用方显式处理；
 *   其它                          → 参数非法或租约查询失败。
 */
fastfs_status_t select_mount_directory_identity(
    const MountPointLeaseRegistry *leases,
    const fastfs_mount_id &mount,
    const fastfs_request_key &key,
    const std::wstring &mount_path,
    fastfs_mount_directory_identity_v1 *out,
    std::string *error);

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_MOUNT_IDENTITY_SELECTION_H */
