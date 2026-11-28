/**
 * @file mount_state_store.h
 *
 * FA12 LNX-3：受管挂载状态持久化与 /proc/mounts 健康探针/卸载助手。
 */

#pragma once

#include <cstdint>
#include <string>
#include <sys/types.h>
#include <vector>

namespace plyfs_fuse::control {

struct ManagedMountRecord {
    std::string mount_id;
    std::string lower_path;
    std::string mount_path;
    pid_t worker_pid = -1;
    uint64_t worker_starttime = 0;
    std::string symlink_policy;
    std::string mount_ns;
    uid_t owner_uid = 0;
    bool adopted = false;
};

/// 从 <runtime-dir>/state.db 读取状态记录；文件不存在时返回 true 且清空 out。
bool load_mount_state(const std::string &state_path,
                      std::vector<ManagedMountRecord> *out,
                      std::string *err_out = nullptr);

/// 原子持久化状态记录（0600 临时文件 + fsync + rename）。
bool save_mount_state_atomic(const std::string &state_path,
                             const std::vector<ManagedMountRecord> &records,
                             std::string *err_out = nullptr);

/// 查询指定挂载点是否在 /proc/mounts 中活跃。
bool is_path_mounted_in_proc_mounts(const std::string &mount_path);

/// 探测挂载点是否在 /proc/mounts 且 lstat 可达（非 ENOTCONN 失效端点）。
bool is_fuse_mount_healthy(const std::string &mount_path);

/// 卸载 FUSE 挂载点（先 fusermount3 -u，残留失效端点再 umount -l，有界等待）。
bool unmount_fuse_path(const std::string &mount_path,
                       std::string *err_out = nullptr);

} // namespace plyfs_fuse::control
