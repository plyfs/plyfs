#pragma once

#include "runtime/resources/shared_content_store/shared_content_store.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <string>
#include <vector>

namespace fastfs::shared_content_store {

// SHARE-08 隔离原型：调用方须先保护 parent，传入已从本机可信配置获得并
// 位于当前 broker Token 中的 Service SID。普通隔离测试可使用当前进程 SID；
// SHARE-37 SCM 测试使用经 TokenGroups 验证的专属 Service SID。句柄必须保留到
// Store 停止使用该根；测试 SID 不能用于正式机器根。
struct MachineStoreRoot final {
    std::wstring path;
    fastfs_runtime_id domain_id{};
    HANDLE parent = INVALID_HANDLE_VALUE;
    HANDLE directory = INVALID_HANDLE_VALUE;
    std::vector<HANDLE> ancestor_directories;

    ~MachineStoreRoot();
    MachineStoreRoot() = default;
    MachineStoreRoot(const MachineStoreRoot &) = delete;
    MachineStoreRoot &operator=(const MachineStoreRoot &) = delete;
    /** 只能由 open_machine_store_root 的完整权限/身份验证成功后设置。 */
    bool validated() const { return validated_; }

private:
    friend bool open_machine_store_root(const std::wstring &, PSID,
                                        MachineStoreRoot *, std::string *);
    bool validated_ = false;
};

bool open_machine_store_root(const std::wstring &parent,
                             PSID broker_sid,
                             MachineStoreRoot *out,
                             std::string *error = nullptr);

} // namespace fastfs::shared_content_store
