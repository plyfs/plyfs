/**
 * @file manager_instance.h
 *
 * FA05-I00 per-user/session Manager 单实例和 Windows 身份边界。
 */

#ifndef FASTFS_MANAGER_INSTANCE_H
#define FASTFS_MANAGER_INSTANCE_H

#include "manager_protocol.h"

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace fastfs::manager {

struct UserSessionIdentity final {
    std::vector<uint8_t> user_sid;
    std::wstring user_sid_text;
    DWORD session_id = 0;

    bool is_valid() const noexcept;
};

bool capture_current_user_session(UserSessionIdentity *out);
/* 空 suffix 表示产品默认；测试入口须另外拒绝空值。 */
bool manager_instance_namespace_suffix_is_valid(const std::wstring &suffix);
std::wstring manager_pipe_name_for(
    const UserSessionIdentity &identity,
    const std::wstring &instance_namespace_suffix = std::wstring());
std::wstring manager_mutex_name_for(
    const UserSessionIdentity &identity,
    const std::wstring &instance_namespace_suffix = std::wstring());

/* 为当前用户构造不可继承 DACL；调用方使用 LocalFree 释放 descriptor。 */
bool build_user_security_attributes(const UserSessionIdentity &identity,
                                    SECURITY_ATTRIBUTES *attributes,
                                    PSECURITY_DESCRIPTOR *descriptor,
                                    DWORD *last_error);

class ManagerInstance final {
public:
    ManagerInstance() = default;
    ~ManagerInstance();

    ManagerInstance(const ManagerInstance &) = delete;
    ManagerInstance &operator=(const ManagerInstance &) = delete;

    fastfs_status_t acquire(
        std::string *error,
        const std::wstring &instance_namespace_suffix = std::wstring());
    void release() noexcept;

    bool acquired() const noexcept { return mutex_ != nullptr; }
    HANDLE mutex() const noexcept { return mutex_; }
    DWORD last_platform_error() const noexcept { return last_error_; }
    const UserSessionIdentity &identity() const noexcept { return identity_; }
    const fastfs_manager_id &manager_id() const noexcept { return manager_id_; }

    /* 只核对 OS 捕获的 SID 和 session，不接受客户端自报身份。 */
    bool pipe_peer_matches(HANDLE pipe) const;

private:
    HANDLE mutex_ = nullptr;
    UserSessionIdentity identity_;
    fastfs_manager_id manager_id_{};
    DWORD last_error_ = ERROR_SUCCESS;
};

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_INSTANCE_H */
