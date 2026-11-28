/**
 * @file manager_session_claim.h
 *
 * FA05-I02B-5 Manager 对 Worker session 的显式 claim/lease ownership。
 *
 * claim 是独立于 worker.json 的短生命周期 ownership marker。Manager 通过独占创建并
 * 持有 DELETE_ON_CLOSE 文件句柄获得 lease；marker 只记录可验证事实，不记录 token、
 * 密码、source 或原生 HANDLE。它不是 mount Ready，也不改变 Worker 的实际状态。
 */

#ifndef FASTFS_MANAGER_SESSION_CLAIM_H
#define FASTFS_MANAGER_SESSION_CLAIM_H

#include "manager_instance.h"

#include <windows.h>

#include <cstdint>
#include <string>

namespace fastfs::manager {

struct ManagerSessionClaimRecord final {
    uint32_t schema_version = 0;
    fastfs_manager_id manager_id{};
    DWORD manager_process_id = 0;
    uint64_t manager_process_creation_time = 0;
    std::string user_sid;
    DWORD session_id = static_cast<DWORD>(-1);
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    DWORD worker_process_id = 0;
    uint64_t worker_process_creation_time = 0;
    uint64_t service_epoch = 0;
    fastfs_runtime_id lease_id{};

    bool is_valid() const noexcept;
};

/* session_root 必须是已通过 Inspector 的普通目录；不跟随 reparse。 */
std::wstring manager_session_claim_path(const std::wstring &session_root);

/* 只读读取 bounded claim marker；不存在和损坏分别返回 NOT_FOUND/PROTOCOL。 */
bool read_manager_session_claim(const std::wstring &path,
                                ManagerSessionClaimRecord *out,
                                fastfs_status_t *status,
                                std::string *error);

class ManagerSessionClaim final {
public:
    ManagerSessionClaim() = default;
    ~ManagerSessionClaim();

    ManagerSessionClaim(const ManagerSessionClaim &) = delete;
    ManagerSessionClaim &operator=(const ManagerSessionClaim &) = delete;

    /* 只接受已经完成 reconnect proof 的 Worker 事实；不覆盖已有 marker。 */
    bool acquire(const std::wstring &session_root,
                 const UserSessionIdentity &identity,
                 const fastfs_manager_id &manager_id,
                 const fastfs_mount_id &mount_id,
                 const fastfs_worker_id &worker_id,
                 DWORD worker_process_id,
                 uint64_t worker_process_creation_time,
                 uint64_t service_epoch,
                 fastfs_status_t *status,
                 std::string *error);

    void release() noexcept;
    bool active() const noexcept
    {
        return handle_ != INVALID_HANDLE_VALUE;
    }
    const ManagerSessionClaimRecord &record() const noexcept
    {
        return record_;
    }
    const std::wstring &path() const noexcept
    {
        return path_;
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    std::wstring path_;
    ManagerSessionClaimRecord record_;
};

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_SESSION_CLAIM_H */
