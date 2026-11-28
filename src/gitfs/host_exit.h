// SL-4.21：独立退场观察；不授权生命周期后段写入，不证明真实来源屏障。
#pragma once
#include "mount_cleanup.h"
#include <array>
#include <memory>

namespace gitfs {
enum class HostFact { NotAttempted, NotRequired, Succeeded, Failed, Unverified, CalledAndReturned };
enum class HostStage { Frontend, Cleanup, Pointer, Run, Count };
enum class HostExitCode { Success, Unavailable, Missing, Protocol, IdentityMismatch, RequestFailed, Timeout, WaitFailed,
    ExitedUnverified, ReportFailed, StageFailed, ProcessFailed, MarkerRemaining };
enum class HostExitOp { None, Validate, Capture, OpenProcess, QueryProcess, ReadFile, CreateTemporary, WriteFile,
    FlushFile, CloseFile, Publish, RemoveMarker, Wait, ExitCode, Decode, Binding, ReportStages, ProcessExit };
enum class HostErrorDomain { None, Win32, Protocol, Stage, Process };
struct HostError {
    HostExitOp operation = HostExitOp::None;
    uint32_t error = 0;
    std::wstring path;
    HostErrorDomain domain = HostErrorDomain::None;
};
struct HostPathIdentity { std::wstring path; uint32_t volume = 0; uint64_t file_id = 0; };
struct HostIdentity {
    uint32_t version = 1, pid = 0;
    uint64_t creation_time = 0;
    std::string instance;
    HostPathIdentity executable, repo, data_root, mount_point;
    uint64_t gate_epoch = 0;
    std::string request_id;
};
struct HostFileResult {
    bool success = false, reused = false;
    HostError primary;
    std::vector<HostError> secondary;
    std::vector<std::wstring> retained_paths;
};
struct HostConsumerSummary {
    bool enabled = false, barrier_proven = false, drained = false, owner_closed = false, close_blocked = false;
    uint32_t consumer_failure = 0, owner_phase = 0, owner_failure = 0;
    uint64_t accepted = 0, acknowledged = 0, barrier_passes = 0;
    uint32_t custody_held = 0, custody_released = 0;
};
struct HostExitReport {
    HostIdentity identity;
    std::string reason;
    uint32_t run_result = 0;
    std::array<HostFact, static_cast<size_t>(HostStage::Count)> stages{};
    HostError primary;
    std::vector<HostError> secondary;
    MountCleanupResult cleanup;
    HostConsumerSummary consumer;
};
struct HostExitRequirements {
    // 接收方指定事实；不能由报告自行将必要阶段改成NotRequired。
    std::array<HostFact, static_cast<size_t>(HostStage::Count)> stages{
        HostFact::Succeeded, HostFact::Succeeded, HostFact::Succeeded, HostFact::Succeeded};
    uint64_t expected_gate_epoch = 0;
    std::string expected_request_id;
    bool require_consumer_drained = false;
    bool require_barrier_proven = false;
};
struct HostExitObservation {
    HostExitCode code = HostExitCode::Unavailable;
    HostIdentity expected, actual;
    bool identity_match = false, request_published = false, request_reused = false;
    bool exited = false, exit_code_valid = false, report_valid = false, marker_present = false;
    uint32_t process_opens = 0, raw_wait = 0xffffffffu, raw_exit_code = 0;
    HostError primary;
    std::vector<HostError> secondary;
    std::vector<std::wstring> retained_paths;
    HostExitReport report;
    bool success() const { return code == HostExitCode::Success && identity_match && exited && exit_code_valid &&
        raw_exit_code == 0 && report_valid && primary.domain == HostErrorDomain::None; }
};
// marker/request/report均为严格有界的版本1 JSON位置数组；路径和文本字段为UTF-8的hex。
// 文件名及实例号用于关联，不提供ACL/敌手并发路径替换隔离或断电持久性保证。
HostFileResult capture_host_identity(const std::wstring &repo, const std::wstring &data_root,
    const std::wstring &mount_point, HostIdentity *out);
HostFileResult capture_host_identity_bound(const std::wstring &repo, const std::wstring &data_root,
    const std::wstring &mount_point, uint64_t gate_epoch, const std::string &request_id, HostIdentity *out);
std::wstring host_marker_path(const HostIdentity &identity);
std::wstring host_request_path(const HostIdentity &identity);
std::wstring host_report_path(const HostIdentity &identity);
HostFileResult publish_host_identity(const HostIdentity &identity);
HostFileResult read_host_identity(const std::wstring &marker, HostIdentity *out);
HostFileResult publish_host_request(const HostIdentity &identity);
HostFileResult publish_host_report(const HostExitReport &report);
HostFileResult read_host_report(const HostIdentity &identity, HostExitReport *out);
HostFileResult remove_host_marker(const HostIdentity &identity);
class HostRequestGate {
public:
    explicit HostRequestGate(HostIdentity identity) : identity_(std::move(identity)) {}
    // 仅同实例有效请求首次返回execute=true；重复调用不再次执行清理。
    HostFileResult consume(bool *execute);
private:
    HostIdentity identity_;
    bool consumed_ = false;
};
class HostExitSession {
public:
    explicit HostExitSession(const HostIdentity &expected);
    ~HostExitSession();
    HostExitSession(const HostExitSession &) = delete;
    HostExitSession &operator=(const HostExitSession &) = delete;
    const HostExitObservation &identity() const;
    // 一次观察；从身份核验到请求、等待和退出码读取持有同一HANDLE，超时不kill。
    HostExitObservation observe(uint32_t timeout_ms, const HostExitRequirements &requirements);
private:
    struct State;
    std::unique_ptr<State> state_;
};
#ifdef FASTGIT_HOST_EXIT_TESTING
void host_exit_test_fault(HostExitOp operation, const std::wstring &path, uint32_t error);
void host_exit_test_clear();
// 暂存故障oracle：冻结待发布的真实输入字节，不进入生产对象。
std::string host_exit_test_report_bytes(const HostExitReport &report);
#endif
} // namespace gitfs
