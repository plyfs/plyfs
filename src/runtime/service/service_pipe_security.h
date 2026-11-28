/**
 * @file service_pipe_security.h
 *
 * FA03B 固定 Service pipe 的动态安全描述符。
 *
 * descriptor 是显式、不可继承 DACL：LocalSystem、LocalService 和由系统 API
 * 派生的 FastFS Service SID 拥有完全控制；Authenticated Users 只获得连接所需的
 *读写权限。Authenticated Users 不是授权结论，Service 仍必须 impersonate pipe
 * client 并核对 OS 捕获的 peer identity。
 */

#ifndef FASTFS_SERVICE_PIPE_SECURITY_H
#define FASTFS_SERVICE_PIPE_SECURITY_H

#include <windows.h>

#include <cstdint>
#include <vector>

namespace fastfs::service {

/* 从固定 FASTFS_SERVICE_NAME 通过 Windows Service SID API 派生真实 SID。 */
bool derive_fastfs_service_sid(std::vector<uint8_t> *out,
                               DWORD *error = nullptr);

/* 验证当前未 impersonate 的进程为 LocalService，且专属 Service SID 在
 * TokenGroups 中同时启用并可作为对象 owner；失败时不回退到 LocalService SID。 */
bool capture_fastfs_service_owner_sid(std::vector<uint8_t> *out,
                                      DWORD *error = nullptr);

/* 同一严格策略用于持有的实际 pipe server process HANDLE；只读查询，权限不足拒绝。
 * 不验证 pipe/SCM/PID 关联，调用方必须独立建立这些绑定并持有 process。 */
bool capture_fastfs_service_process_owner_sid(HANDLE process,
    std::vector<uint8_t> *out, DWORD *error = nullptr);

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
/* SHARE-37 SCM 测试：从当前 LocalService Token 验证并捕获本服务启用且可作 owner 的 SID。 */
inline bool capture_test_scm_service_sid(std::vector<uint8_t> *out,
                                         DWORD *error = nullptr)
{
    return capture_fastfs_service_owner_sid(out, error);
}
#endif

/* 创建参数集中定义，测试可直接验证远程客户端拒绝和 overlapped 约束。 */
constexpr DWORD k_service_pipe_open_mode =
    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
constexpr DWORD k_service_pipe_mode =
    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
    PIPE_REJECT_REMOTE_CLIENTS;

class ServicePipeSecurityDescriptor final {
public:
    ServicePipeSecurityDescriptor() = default;
    ~ServicePipeSecurityDescriptor();

    ServicePipeSecurityDescriptor(const ServicePipeSecurityDescriptor &) = delete;
    ServicePipeSecurityDescriptor &operator=(
        const ServicePipeSecurityDescriptor &) = delete;

    bool build();
    bool ready() const noexcept { return descriptor_ != nullptr; }
    DWORD last_error() const noexcept { return last_error_; }

    SECURITY_ATTRIBUTES *attributes() noexcept
    {
        return ready() ? &attributes_ : nullptr;
    }

    const SECURITY_ATTRIBUTES *attributes() const noexcept
    {
        return ready() ? &attributes_ : nullptr;
    }

    PSECURITY_DESCRIPTOR descriptor() const noexcept { return descriptor_; }
    PACL dacl() const noexcept { return dacl_; }
    const std::vector<uint8_t> &service_sid() const noexcept
    {
        return service_sid_;
    }

private:
    void clear() noexcept;

    SECURITY_ATTRIBUTES attributes_{};
    PSECURITY_DESCRIPTOR descriptor_ = nullptr;
    PACL dacl_ = nullptr;
    std::vector<uint8_t> service_sid_;
    DWORD last_error_ = ERROR_SUCCESS;
};

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_PIPE_SECURITY_H */
