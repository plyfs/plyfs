/**
 * @file manager_runtime.h
 *
 * FA05-I01 per-user Manager runtime/session 目录和 manager.json 原子状态。
 */

#ifndef FASTFS_MANAGER_RUNTIME_H
#define FASTFS_MANAGER_RUNTIME_H

#include "manager_instance.h"

#include <cstdint>
#include <string>

namespace fastfs::manager {

struct ManagerRuntimePaths final {
    std::wstring root;
    std::wstring sessions_root;
    std::wstring manager_state_path;

    bool is_valid() const noexcept;
};

/* FASTFS_MANAGER_RUNTIME_ROOT 只用于受控测试/部署；默认使用 LOCALAPPDATA。 */
bool resolve_manager_runtime_paths(ManagerRuntimePaths *out,
                                   std::string *error);
bool ensure_manager_runtime_paths(const ManagerRuntimePaths &paths,
                                  std::string *error);

/* 状态文件只保存可恢复诊断事实，不保存 registration token 或用户秘密。 */
bool write_manager_state(const ManagerRuntimePaths &paths,
                         const UserSessionIdentity &identity,
                         const fastfs_manager_id &manager_id,
                         uint32_t state,
                         bool registration_valid,
                         uint64_t service_epoch,
                         fastfs_status_t registration_status,
                         std::string *error);

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_RUNTIME_H */
