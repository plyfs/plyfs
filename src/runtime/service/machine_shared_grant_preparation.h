/**
 * @file machine_shared_grant_preparation.h
 *
 * FA10 SHARE-152：把 caller-token 源文件授权、machine Store 对象索引和
 * Prepared machine grant 的持久发布收口为一个 Service 内部 seam。
 *
 * 这里不分配 Service message ID，也不执行 pin、section handoff 或 Worker
 * attach。caller_impersonation_token 必须来自已认证的 Service pipe peer；
 * verified_view_root 必须由 Service 在单独完成 view/mount ACL 检查后打开，
 * 本 seam 只重新验证它是当前的非 reparse 目录并捕获文件身份。
 */
#ifndef FASTFS_MACHINE_SHARED_GRANT_PREPARATION_H
#define FASTFS_MACHINE_SHARED_GRANT_PREPARATION_H

#include "machine_shared_grant.h"
#include "runtime/resources/shared_content_store/reservation_index_adapter.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <string>

namespace fastfs::service {

struct MachineSharedGrantPreparationRequest final {
    /* 只作为 reservation/index 的 client scope，不替代认证 peer。 */
    fastfs_manager_id manager_id{};
    HANDLE caller_impersonation_token = nullptr;
    std::wstring source_path;
    /* Service 已核验 view/mount ACL 的目录句柄；不接受 wire path 或自报身份。 */
    HANDLE verified_view_root = INVALID_HANDLE_VALUE;
    fastfs_mount_id mount_id{};
    fastfs_view_id view_id{};
    fastfs_generation_id generation_id{};

    MachineSharedGrantPreparationRequest() noexcept
    {
        fastfs_runtime_id_init(&manager_id);
        fastfs_runtime_id_init(&mount_id);
        fastfs_runtime_id_init(&view_id);
        fastfs_runtime_id_init(&generation_id);
    }
};

/* 将已完成 caller-token 导入的 RawFile descriptor 记入 Service reservation/index。 */
fastfs_status_t index_imported_raw_object(
    fastfs::shared_content_store::ReservationIndexAdapter &authority,
    fastfs::shared_content_store::Store &store,
    const fastfs_runtime_id &manager_id,
    const fastfs::shared_content_store::BuildKey &build_key,
    const fastfs::shared_content_store::ObjectDescriptor &descriptor,
    std::string *error = nullptr);

/*
 * 只供 Service 进程内和隔离测试使用：
 *   authenticated caller token -> stable raw import -> canonical descriptor
 *   -> precise view identity -> Prepared grant CAS publish
 *
 * 失败时不会输出 grant。对象已成功索引而 grant 发布失败时，保留普通的
 * machine Store/index 结果是安全的；没有 Prepared 记录就不会产生共享 claim、
 * pin 或 section 权限。
 */
fastfs_status_t prepare_machine_shared_grant(
    MachineSharedGrantRegistry &grant_registry,
    fastfs::shared_content_store::ReservationIndexAdapter &authority,
    fastfs::shared_content_store::Store &machine_store,
    const MachineSharedGrantPreparationRequest &request,
    MachineSharedGrantV1 *output,
    std::string *error = nullptr);

} // namespace fastfs::service

#endif /* FASTFS_MACHINE_SHARED_GRANT_PREPARATION_H */
