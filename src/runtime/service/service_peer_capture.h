#ifndef FASTFS_SERVICE_PEER_CAPTURE_H
#define FASTFS_SERVICE_PEER_CAPTURE_H

#include "service_security.h"

#include <memory>

namespace fastfs::service {

struct ServicePeerCaptureOptions final {
    bool enabled = false;
};

struct ServicePeerCaptureFailure final {
    DWORD error = ERROR_SUCCESS;
    const char *stage = "disabled";
};

class CapturedManagerPeer;
namespace detail { class PeerCaptureAccess; }

/* FA07.26：独立候选入口。调用线程必须独占同一已连接 server pipe，已完整读取
 * 本次请求；捕获结束前不得读取下一请求、重连或交出 pipe。仅接受队列已排空的连接。
 * 对象仅保存本次 OS 观察和句柄 pin，不证明 Manager registration/epoch/exact owner，
 * 也不签发 UserAdmissionFacts / BoundAdmissionContext。不能由持久字段重建。
 * Win32 没有提供 pipe PID 查询与 OpenProcess 的原子绑定；前后核验不能排除所有
 * PID 重用/端点复制竞态，后续授权仍必须关联既有精确 registration/owner。 */
std::unique_ptr<CapturedManagerPeer> capture_manager_peer(
    HANDLE pipe, const ServicePeerCaptureOptions &options = {},
    ServicePeerCaptureFailure *failure = nullptr) noexcept;

class CapturedManagerPeer final {
public:
    ~CapturedManagerPeer();
    CapturedManagerPeer(CapturedManagerPeer &&other) noexcept;
    CapturedManagerPeer &operator=(CapturedManagerPeer &&other) noexcept;
    CapturedManagerPeer(const CapturedManagerPeer &) = delete;
    CapturedManagerPeer &operator=(const CapturedManagerPeer &) = delete;

    const PeerIdentity &identity() const noexcept { return identity_; }
    /* 借用句柄，生命周期受本对象约束；调用方不得关闭。token 只有 TOKEN_QUERY，
     * process 只有 PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE，均不可继承。 */
    HANDLE process_handle() const noexcept { return process_; }
    HANDLE query_token() const noexcept { return token_; }
    bool process_is_alive() const noexcept;
    /* 只复查原 query token 和原 process HANDLE；不重开 PID/token，不复活授权。 */
    bool matches_live_identity() const noexcept;

private:
    CapturedManagerPeer(PeerIdentity &&identity, HANDLE process, HANDLE token) noexcept;
    void close() noexcept;
    friend std::unique_ptr<CapturedManagerPeer> capture_manager_peer(
        HANDLE, const ServicePeerCaptureOptions &, ServicePeerCaptureFailure *) noexcept;
    friend class detail::PeerCaptureAccess;

    PeerIdentity identity_;
    HANDLE process_ = nullptr;
    HANDLE token_ = nullptr;
};

} // namespace fastfs::service
#endif
