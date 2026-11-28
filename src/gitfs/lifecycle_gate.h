// SL-4.34：机器级单槽监督门控与 SHA-256 哈希链持久账本（OPEN_EXISTING、无自动恢复/重置接口）。
#pragma once
#include "client_job_registry.h"
#include "host_exit.h"
#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace gitfs {

enum class GateCode : uint32_t {
    Ok = 0,
    Unavailable = 1,
    Busy = 2,
    Blocked = 3,
    IdentityMismatch = 4,
    RoleViolation = 5,
    Protocol = 6,
    InvalidState = 7,
    Timeout = 8,
    Io = 9
};

enum class LedgerKind : uint32_t {
    Idle = 1,
    Pending = 2,
    Accepted = 3,
    Mounted = 4,
    RequesterBound = 5,
    Cancelled = 6,
    Blocked = 7,
    Closed = 8
};

enum class HandoffAction : uint32_t {
    None = 0,
    StartHost = 1,
    ExitHost = 2,
    FinishLocal = 3
};

struct GateResult {
    GateCode code = GateCode::Ok;
    uint32_t win32_error = 0;
    std::string detail;
    explicit operator bool() const noexcept { return code == GateCode::Ok; }
};

struct GateNamespace {
    std::wstring mutex_name;
    std::wstring ledger_path;
    std::wstring completion_event_name;
    uint32_t mutex_wait_ms = 50;
};

struct PhasePermit {
    uint64_t epoch = 0;
    std::string request_id;
    uint32_t requester_pid = 0;
    uint64_t requester_creation = 0;
    HandoffAction allowed_action = HandoffAction::None;
    uint64_t ledger_seq = 0;
    bool valid() const noexcept {
        return epoch > 0 && !request_id.empty() && requester_pid != 0 && requester_creation != 0;
    }
};

struct RequesterExitInfo {
    bool exited = false;
    bool exit_code_valid = false;
    uint32_t raw_exit_code = 0;
    uint32_t win32_error = 0;
};

struct GateSnapshot {
    LedgerKind state = LedgerKind::Idle;
    HandoffAction active_action = HandoffAction::None;
    uint64_t epoch = 0;
    uint64_t seq = 0;
    bool blocked = false;
    bool mounted = false;
    bool completed = false;
    bool completion_signaled = false;
    GateCode last_code = GateCode::Ok;
    uint32_t last_win32 = 0;
    std::array<uint8_t, 32> last_digest{};
    std::string active_request_id;
    std::string blocked_detail;
    std::string blocked_timestamp;
};

// 单槽监督门控：同一专用线程持有 OS mutex，只以 OPEN_EXISTING 打开已初始化持久账本。
// 不提供 force_unlock / reset / recover；半帧、哈希破坏、abandoned mutex 或失败事实一律保守保持 Blocked。
class LifecycleGate final {
public:
    ~LifecycleGate();
    LifecycleGate(const LifecycleGate &) = delete;
    LifecycleGate &operator=(const LifecycleGate &) = delete;

    // 只读核验账本路径零重解析点、SHA-256 哈希链与尾帧状态（不持 OS mutex，不创建/修改文件）。
    static GateResult verify_ledger_readonly(const std::wstring &ledger_path, GateSnapshot *snap_out = nullptr);

    // 显式初始化隔离/预配置账本并写入 seq=0 Idle 创世帧；不自动被 open_production / open_testing 调用。
    static GateResult initialize_ledger_explicit(const std::wstring &ledger_path, GateResult *out = nullptr);

    // 生产固定域：Global\FastGit.Lifecycle.Admission + ProgramData\FastGit\lifecycle\ledger（缺席即 Unavailable）。
    static GateResult open_production(std::unique_ptr<LifecycleGate> &out);

    // 测试显式域：仅打开调用方通过 initialize_ledger_explicit 预建的隔离账本，不从环境变量读路径。
    static GateResult open_testing(const GateNamespace &ns, std::unique_ptr<LifecycleGate> &out);

    GateResult acquire(HANDLE requester_process, const std::string &request_id,
                       const std::vector<std::wstring> &resources,
                       const std::vector<HANDLE> &concrete_client_jobs,
                       PhasePermit *permit_out);

    GateResult accept_handoff(const PhasePermit &permit, HandoffAction action, bool end_ok);

    GateResult observe_requester_exit(uint32_t timeout_ms, RequesterExitInfo *out);

    // 仅允许在 Pending（无 StartHost/ExitHost/FinishLocal 移交副作用）且 R1 原句柄已终态后撤回并释放。
    GateResult cancel_without_side_effect(uint32_t timeout_ms);

    GateResult attach_suspended_host(HANDLE host_process, HANDLE host_thread,
                                     uint32_t host_pid, uint64_t host_creation);

    GateResult resume_attached_host();

    GateResult bind_mounted_exit_request(HANDLE requester2_process, const std::string &new_request_id,
                                         PhasePermit *permit_out);

    GateResult observe_host_exit_and_finish(const HostIdentity &expected_host,
                                            const HostExitRequirements &requirements,
                                            uint32_t timeout_ms,
                                            jobs::CustodyReceiver *custody_receiver,
                                            HostExitObservation *obs_out);

    GateResult finish_local();

    GateResult mark_blocked(GateCode code, uint32_t win32_err, const std::string &detail);

    GateSnapshot query() const;

#ifdef FASTGIT_LIFECYCLE_GATE_TESTING
    enum class Fault : uint32_t {
        None = 0,
        ShortWritePending = 1,
        FlushFailPending = 2,
        FlushFailAccepted = 3,
        ShortWriteClosed = 4,
        FlushFailClosed = 5,
        SkipSignalClosed = 6
    };
    void test_fault(Fault fault);
#endif

private:
    struct State;
    explicit LifecycleGate(std::unique_ptr<State> state);
    std::unique_ptr<State> state_;
};

} // namespace gitfs
