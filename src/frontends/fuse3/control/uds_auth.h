/**
 * @file uds_auth.h
 *
 * FA12 LNX-3：运行目录权限校验、flock 单实例锁与 SO_PEERCRED / mount namespace 认证。
 */

#pragma once

#include <cstdint>
#include <string>
#include <sys/types.h>

namespace plyfs_fuse::control {

struct PeerIdentity {
    pid_t pid = -1;
    uid_t uid = static_cast<uid_t>(-1);
    gid_t gid = static_cast<gid_t>(-1);
    std::string mnt_ns;
    bool same_uid = false;
    bool same_mnt_ns = false;
};

/// 确保运行目录为绝对路径真实目录（非 symlink）、属主为当前 euid 且权限无 group/other 位（0700）。
bool ensure_secure_runtime_dir(const std::string &dir,
                               std::string *err_out = nullptr);

/// 获取排他非阻塞单实例文件锁（O_NOFOLLOW + flock(LOCK_EX | LOCK_NB)）。
/// 冲突时 errno_out 返回 EAGAIN。
bool acquire_daemon_lock(const std::string &lock_path,
                         int *lock_fd_out,
                         int *errno_out = nullptr,
                         std::string *err_out = nullptr);

/// 读取进程 mount namespace 标识（pid<=0 表示 /proc/self/ns/mnt）。
std::string read_proc_mnt_ns(pid_t pid);

/// 读取 /proc/<pid>/stat 第 22 字段 starttime（防止 PID 复用误认）。
bool read_proc_starttime(pid_t pid, uint64_t *starttime_out);

/// 查询内核 SO_PEERCRED 对端凭据，并对比当前进程 UID 与 mount namespace。
bool query_peer_credentials(int client_fd,
                            PeerIdentity *out,
                            std::string *err_out = nullptr);

} // namespace plyfs_fuse::control
