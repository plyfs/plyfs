#ifndef FASTFS_MANAGER_MOUNT_CONTROL_INDEX_H
#define FASTFS_MANAGER_MOUNT_CONTROL_INDEX_H

#include "caller_mount_outbox.h"

namespace fastfs::manager {
/* 当前用户控制索引，状态不是本地事实；不启动 Worker、不写任何文件。 */
bool scan_manager_mount_controls(
    const ManagerRuntimePaths &paths, const UserSessionIdentity &identity,
    std::vector<CallerMountControl> *out, std::string *error,
    size_t limit = FASTFS_MANAGER_MAX_MOUNTS);
}
#endif
