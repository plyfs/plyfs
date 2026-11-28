#include "service_peer_capture.h"
#include "service_peer_capture_internal.h"

#include <exception>
#include <utility>

namespace fastfs::service {
namespace {

struct ScopedHandle final {
    HANDLE value = nullptr;
    ~ScopedHandle() { if (value != nullptr) CloseHandle(value); }
    HANDLE release() noexcept { return std::exchange(value, nullptr); }
};

struct PipeImpersonation final {
    bool active = false;
    void revert() noexcept {
        if (active) {
            // 无法撤销身份时不能继续以客户端身份执行；与既有 Service 捕获策略一致。
            if (!RevertToSelf()) std::terminate();
            active = false;
        }
    }
    ~PipeImpersonation() { revert(); }
};

bool query(HANDLE token, TOKEN_INFORMATION_CLASS kind, std::vector<uint8_t> &data)
{
    DWORD size = 0;
    GetTokenInformation(token, kind, nullptr, 0, &size);
    if (size == 0) return false;
    data.resize(size);
    return GetTokenInformation(token, kind, data.data(), size, &size) != FALSE;
}

bool copy_sid(PSID sid, std::vector<uint8_t> &out)
{
    if (sid == nullptr || !IsValidSid(sid)) return false;
    const DWORD size = GetLengthSid(sid);
    if (size == 0 || size > SECURITY_MAX_SID_SIZE) return false;
    const auto *bytes = static_cast<const uint8_t *>(sid);
    out.assign(bytes, bytes + size);
    return true;
}

// 只读取这一次 OpenThreadToken 返回的 QUERY 句柄；不向既有产品 API 增加 POD 工厂。
bool token_identity(HANDLE token, PeerIdentity &out)
{
    std::vector<uint8_t> data;
    if (!query(token, TokenUser, data) ||
        !copy_sid(reinterpret_cast<const TOKEN_USER *>(data.data())->User.Sid,
                  out.user_sid)) return false;
    if (!query(token, TokenGroups, data)) return false;
    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(data.data());
    bool found = false;
    for (DWORD i = 0; i < groups->GroupCount; ++i) {
        const auto &group = groups->Groups[i];
        if ((group.Attributes & SE_GROUP_LOGON_ID) != SE_GROUP_LOGON_ID) continue;
        if (found || !copy_sid(group.Sid, out.logon_sid) ||
            !is_valid_logon_sid(out.logon_sid)) return false;
        found = true;
    }
    if (!found) return false;
    DWORD returned = 0;
    if (!GetTokenInformation(token, TokenSessionId, &out.session_id,
                             sizeof(out.session_id), &returned) ||
        returned != sizeof(out.session_id)) return false;
    if (!query(token, TokenIntegrityLevel, data)) return false;
    PSID sid = reinterpret_cast<const TOKEN_MANDATORY_LABEL *>(data.data())->Label.Sid;
    if (sid == nullptr || !IsValidSid(sid)) return false;
    const UCHAR count = *GetSidSubAuthorityCount(sid);
    if (count == 0) return false;
    out.integrity_rid = *GetSidSubAuthority(sid, count - 1);
    if (!query(token, TokenStatistics, data)) return false;
    out.logon_session = reinterpret_cast<const TOKEN_STATISTICS *>(data.data())->AuthenticationId;
    return true;
}

bool drained_server_pipe(HANDLE pipe)
{
    DWORD flags = 0, available = 0;
    if (!GetNamedPipeInfo(pipe, &flags, nullptr, nullptr, nullptr)) return false;
    if ((flags & PIPE_SERVER_END) == 0) { SetLastError(ERROR_INVALID_HANDLE); return false; }
    if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) return false;
    if (available != 0) { SetLastError(ERROR_PIPE_BUSY); return false; }
    return true;
}

bool noninheritable(HANDLE handle)
{
    DWORD flags = 0;
    return GetHandleInformation(handle, &flags) && (flags & HANDLE_FLAG_INHERIT) == 0;
}

// 在原模拟窗口中读取同一 process pin 的 primary token，先交叉核验安全域，
// 再补齐进程标识。查询权限不足即拒绝，不以 PID 或 retained token 重开。
bool complete_process_fields(HANDLE process, PeerIdentity &peer)
{
    PeerIdentity original;
    if (!capture_process_identity_from_handle(process, &original)) return false;
    if (!identity_same_security_domain(peer, original)) { SetLastError(ERROR_ACCESS_DENIED); return false; }
    peer.process_creation_time = original.process_creation_time;
    peer.process_id = original.process_id;
    peer.image_path = std::move(original.image_path);
    return peer.is_valid() && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}

} // namespace

CapturedManagerPeer::CapturedManagerPeer(PeerIdentity &&identity, HANDLE process,
                                         HANDLE token) noexcept
    : identity_(std::move(identity)), process_(process), token_(token) {}

CapturedManagerPeer::~CapturedManagerPeer() { close(); }

void CapturedManagerPeer::close() noexcept
{
    if (token_ != nullptr) CloseHandle(std::exchange(token_, nullptr));
    if (process_ != nullptr) CloseHandle(std::exchange(process_, nullptr));
}

CapturedManagerPeer::CapturedManagerPeer(CapturedManagerPeer &&other) noexcept
    : identity_(std::move(other.identity_)),
      process_(std::exchange(other.process_, nullptr)),
      token_(std::exchange(other.token_, nullptr))
{ other.identity_ = {}; }

CapturedManagerPeer &CapturedManagerPeer::operator=(CapturedManagerPeer &&other) noexcept
{
    if (this != &other) {
        close();
        identity_ = std::move(other.identity_);
        process_ = std::exchange(other.process_, nullptr);
        token_ = std::exchange(other.token_, nullptr);
        other.identity_ = {};
    }
    return *this;
}

bool CapturedManagerPeer::process_is_alive() const noexcept
{
    return process_ != nullptr && WaitForSingleObject(process_, 0) == WAIT_TIMEOUT;
}

bool CapturedManagerPeer::matches_live_identity() const noexcept
{
    if (!identity_.is_valid() || !process_is_alive() || token_ == nullptr) return false;
    try {
        PeerIdentity token_peer;
        if (!token_identity(token_, token_peer) ||
            !identity_same_security_domain(identity_, token_peer) ||
            !noninheritable(token_) || !noninheritable(process_) ||
            GetProcessId(process_) != identity_.process_id) return false;
        FILETIME creation{}, exit{}, kernel{}, user{};
        if (!GetProcessTimes(process_, &creation, &exit, &kernel, &user)) return false;
        const uint64_t created = (static_cast<uint64_t>(creation.dwHighDateTime) << 32) |
                                 creation.dwLowDateTime;
        std::wstring image(32768, L'\0');
        DWORD size = static_cast<DWORD>(image.size());
        if (created != identity_.process_creation_time ||
            !QueryFullProcessImageNameW(process_, 0, image.data(), &size) || size == 0) return false;
        image.resize(size);
        return _wcsicmp(image.c_str(), identity_.image_path.c_str()) == 0 && process_is_alive();
    } catch (...) {
        return false;
    }
}

std::unique_ptr<CapturedManagerPeer> capture_manager_peer(
    HANDLE pipe, const ServicePeerCaptureOptions &options,
    ServicePeerCaptureFailure *failure) noexcept
{
    return detail::PeerCaptureAccess::run(pipe, options, nullptr, failure);
}

std::unique_ptr<CapturedManagerPeer> detail::PeerCaptureAccess::run(
    HANDLE pipe, const ServicePeerCaptureOptions &options, SourceReadWindow *source,
    ServicePeerCaptureFailure *failure) noexcept
{
    if (failure != nullptr) *failure = {};
    const auto reject = [failure](const char *stage, DWORD error) {
        if (failure != nullptr) *failure = {error == ERROR_SUCCESS ? ERROR_INVALID_DATA : error, stage};
        return std::unique_ptr<CapturedManagerPeer>{};
    };
    if (!options.enabled) return reject("disabled", ERROR_NOT_SUPPORTED);
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE)
        return reject("pipe-handle", ERROR_INVALID_HANDLE);
    try {
        ScopedHandle prior;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior.value))
            return reject("prior-thread-token", ERROR_BAD_IMPERSONATION_LEVEL);
        if (GetLastError() != ERROR_NO_TOKEN)
            return reject("prior-thread-token", GetLastError());
        if (!drained_server_pipe(pipe)) return reject("pipe-before", GetLastError());
        ULONG pid = 0;
        if (!GetNamedPipeClientProcessId(pipe, &pid) || pid == 0)
            return reject("pipe-pid", GetLastError());
        // 只对刚由此连接报告的 PID 开一次句柄；此后绝不以 PID 重开。
        // 若 Service (LocalService) 无法直接打开桌面用户进程，在 ImpersonateNamedPipeClient 窗口内以调用方身份重试一次。
        ScopedHandle process;
        process.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        const DWORD direct_open_err = process.value == nullptr ? GetLastError() : ERROR_SUCCESS;
        if (process.value == nullptr && direct_open_err != ERROR_ACCESS_DENIED) {
            return reject("process-open", direct_open_err);
        }

        PipeImpersonation impersonation;
        if (!ImpersonateNamedPipeClient(pipe)) return reject("pipe-impersonate", GetLastError());
        impersonation.active = true;
        if (process.value == nullptr) {
            process.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
            if (process.value == nullptr) return reject("process-open", GetLastError());
        }
        if (GetProcessId(process.value) != pid ||
            WaitForSingleObject(process.value, 0) != WAIT_TIMEOUT)
            return reject("process-before", ERROR_PROCESS_ABORTED);
        ScopedHandle token;
        // 不请求 DUPLICATE / IMPERSONATE / ADJUST，不保留可切换身份或调整权限的句柄。
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value))
            return reject("thread-token", GetLastError());
        SECURITY_IMPERSONATION_LEVEL level{};
        DWORD returned = 0;
        if (!GetTokenInformation(token.value, TokenImpersonationLevel, &level,
                                 sizeof(level), &returned) || returned != sizeof(level) ||
            level < SecurityImpersonation)
            return reject("impersonation-level", ERROR_BAD_IMPERSONATION_LEVEL);
        PeerIdentity caller;
        if (!token_identity(token.value, caller)) return reject("token-identity", GetLastError());
        const bool registered_source = source != nullptr && source->registration != nullptr;
        if (registered_source) {
            if (!complete_process_fields(process.value, caller))
                return reject("source-process-fields", GetLastError());
            if (!source->expected_user_sid.empty() &&
                (caller.user_sid.size() != source->expected_user_sid.size() ||
                 !EqualSid(const_cast<uint8_t *>(caller.user_sid.data()),
                           const_cast<uint8_t *>(source->expected_user_sid.data()))))
                return reject("source-binding-user-sid", ERROR_ACCESS_DENIED);
            if (!source_registration_current(*source, caller))
                return reject("source-registration-before", ERROR_ACCESS_DENIED);
        }
        // 只接受具体的 source-only 私有适配；仍在这一个原 pipe 模拟窗口中。
        if (source != nullptr && !authorize_source_read(*source, caller, failure)) return {};
        if (registered_source && !source_registration_current(*source, caller))
            return reject("source-registration-after", ERROR_ACCESS_DENIED);
        // 在撤销身份前同时读取线程 token 与原始进程 token/identity（LocalService 跨会话无权在 revert 后 OpenProcessToken）。
        PeerIdentity original;
        if (!capture_process_identity_from_handle(process.value, &original))
            return reject("process-identity", GetLastError());
        impersonation.revert();
        if (!identity_same_security_domain(caller, original))
            return reject("token-process-domain", ERROR_ACCESS_DENIED);
        if (registered_source && !identity_matches_exact_peer(caller, original))
            return reject("source-process-peer-after", ERROR_ACCESS_DENIED);
        caller.process_id = original.process_id;
        caller.process_creation_time = original.process_creation_time;
        caller.image_path = std::move(original.image_path);
        ULONG after_pid = 0;
        if (!drained_server_pipe(pipe) || !GetNamedPipeClientProcessId(pipe, &after_pid))
            return reject("pipe-after", GetLastError());
        if (after_pid != pid || caller.process_id != pid ||
            WaitForSingleObject(process.value, 0) != WAIT_TIMEOUT)
            return reject("process-after", ERROR_PROCESS_ABORTED);
        FILETIME creation{}, exit{}, kernel{}, user{};
        if (!GetProcessTimes(process.value, &creation, &exit, &kernel, &user))
            return reject("process-times-after", GetLastError());
        const uint64_t creation_time = (static_cast<uint64_t>(creation.dwHighDateTime) << 32) |
                                      creation.dwLowDateTime;
        if (creation_time != caller.process_creation_time)
            return reject("process-creation-after", ERROR_INVALID_DATA);
        if (!caller.is_valid() || !noninheritable(token.value) || !noninheritable(process.value))
            return reject("capture-shape", ERROR_INVALID_DATA);
        // 分配失败时两个 scoped handle 仍在；构造成功后才交出所有权。
        std::unique_ptr<CapturedManagerPeer> result(
            new CapturedManagerPeer(std::move(caller), process.value, token.value));
        process.release();
        token.release();
        if (failure != nullptr) *failure = {ERROR_SUCCESS, "captured"};
        return result;
    } catch (...) {
        return reject("capture-exception", ERROR_NOT_ENOUGH_MEMORY);
    }
}

} // namespace fastfs::service
