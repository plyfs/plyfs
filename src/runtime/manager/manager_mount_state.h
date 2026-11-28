/**
 * @file manager_mount_state.h
 *
 * FA05-I02B Manager 对 Worker session 的只读扫描和状态投影。
 *
 * 该模块不启动/停止 Worker，不发送控制命令，不删除 session。扫描结果只能作为 Manager
 * 的事实投影；Orphaned/Untrusted 必须保留现场，后续 claim/reconnect 子项再处理。
 */

#ifndef FASTFS_MANAGER_MOUNT_STATE_H
#define FASTFS_MANAGER_MOUNT_STATE_H

#include "manager_runtime.h"
#include "../worker/worker_session_inspector.h"

#include <string>
#include <vector>

namespace fastfs::manager {

struct ManagerMountRecord final {
    bool mount_id_valid = false;
    fastfs_mount_id mount_id{};
    std::wstring directory_name;
    std::wstring session_root;
    uint32_t mount_state = FASTFS_MOUNT_STATE_FAILED;
    fastfs::worker::WorkerSessionInspection inspection;
};

/* 只遍历 sessions 的直接子项；不跟随 reparse，不修改任何目录。 */
bool scan_manager_mount_sessions(const ManagerRuntimePaths &runtime_paths,
                                 const UserSessionIdentity &identity,
                                 std::vector<ManagerMountRecord> *out,
                                 std::string *error);

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_MOUNT_STATE_H */
