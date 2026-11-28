// SL-4.13：独立本机协调协议；未接旧CLI、consumer或挂载。
#pragma once
#include "view_mutation_barrier.h"
#include "view_mutation_git.h"
#include <chrono>
#include <memory>
#ifdef FASTGIT_COORDINATION_TESTING
#include <functional>
#endif

namespace gitfs {
struct CoordinationProcessIdentity {
    uint32_t pid = 0;
    uint64_t creation_time = 0;
    bool operator==(const CoordinationProcessIdentity &other) const {
        return pid == other.pid && creation_time == other.creation_time;
    }
};
enum class CoordinationPhase { Starting, Running, Quiescing, Leased, Reconciling, Failed, Closing, Closed, Blocked };
enum class CoordinationCode {
    Ok, Busy, Binding, Stale, Identity, Protocol, Unavailable, Timeout,
    Abandoned, Transaction, Generation, AmbiguousInput, ClientFailed, Closed, Internal,
    SourceUnavailable
};
enum class CoordinationInputDomain {
    UnprovenSource, // 空队列或End不是源完成屏障，不能恢复正常能力。
    ControlledNoCallbacks, // 仅显式受控、无异步来源的独立调用域；不适用于ProjFS。
    ProvenSourceBarrier // 显式异步source完成屏障（须绑定有效ViewMutationSourceBarrier）。
};
enum class CoordinationAction { Begin = 1, End = 2, Fail = 3, Query = 4 };
struct CoordinationEndpoint {
    std::wstring pipe;
    CoordinationProcessIdentity owner;
    std::string repository, generation, content_generation;
};
struct CoordinationMessage {
    uint32_t version = 1;
    CoordinationAction action = CoordinationAction::Begin;
    CoordinationProcessIdentity client;
    std::string repository, generation, content_generation, operation, lease;
    uint64_t epoch = 0;
    bool writers_closed = false; // End/Fail前收齐本次命令；发送后不得再启动本租约写者。
    bool allow_generation_change = false;
};
struct CoordinationReply {
    CoordinationCode code = CoordinationCode::Unavailable;
    uint32_t system_error = 0;
    uint64_t epoch = 0, watermark = 0, acknowledged = 0;
    std::string lease, detail, content_generation;
    bool success() const { return code == CoordinationCode::Ok; }
};
enum class CoordinationInputState { Pending, Processing, Acknowledged, Quarantined, Failed };
struct CoordinationInput {
    uint64_t sequence = 0, epoch = 0;
    CoordinationInputState state = CoordinationInputState::Pending;
    ViewMutation event;
};
struct CoordinationGitRecord {
    std::string phase;
    MutationGitResult transaction;
    std::vector<MutationGitCommand> extra_commands;
};
struct CoordinationTrace {
    uint64_t sequence = 0, epoch = 0, watermark = 0;
    CoordinationProcessIdentity client;
    CoordinationCode code = CoordinationCode::Ok;
    std::string action, operation, lease;
};
struct CoordinationStatus {
    CoordinationPhase phase = CoordinationPhase::Starting;
    CoordinationCode failure = CoordinationCode::Ok;
    std::string detail;
    uint64_t accepted = 0, acknowledged = 0, begin_watermark = 0, epoch = 0;
    bool inflight = false, lease_active = false, worker_exited = true, server_exited = true;
    uint64_t assigned_client_jobs = 0, closed_client_jobs = 0;
    uint32_t client_job_error = 0;
    bool custody_enabled = false, close_blocked = false;
    uint64_t owner_sequence = 0, custody_epoch = 0, custody_revision = 0, custody_confirmed_revision = 0, active_job_id = 0;
    uint32_t custody_held_jobs = 0, custody_released_jobs = 0;
    uint64_t source_barrier_epoch = 0, last_source_barrier_seq = 0, last_source_delivered_count = 0;
    uint32_t source_barrier_passes = 0;
    std::vector<std::string> visible_paths, lease_visible_paths;
    std::vector<CoordinationInput> inputs; // 已ack、未处理及隔离输入分别保留。
    std::vector<CoordinationTrace> trace;
    std::vector<CoordinationGitRecord> git;
};
#ifdef FASTGIT_COORDINATION_TESTING
enum class CoordinationTestPoint {
    BeforeNormal, BeforeReconcile, BeforeNormalAck, BeforeBeginCapture, BeforeCustodyCommit,
    BeforeEndBarrier, BeforePostReconcileBarrier
};
#endif
struct CoordinationCustodyOptions {
    bool enabled = false;
    void *supervisor_process = nullptr, *supervisor_thread = nullptr;
    std::wstring control_pipe;
    uint32_t control_timeout_ms = 5000;
};
struct CoordinationOptions {
    MutationGitRequest git;
    CoordinationInputDomain input_domain = CoordinationInputDomain::UnprovenSource;
    uint32_t lease_timeout_ms = 10000;
    size_t input_limit = 1024;
    bool compact_acknowledged = false;
    uint32_t batch_coalesce_ms = 0;
    ViewMutationSourceBarrier *source_barrier = nullptr;
    uint32_t source_barrier_timeout_ms = 5000;
    CoordinationCustodyOptions custody;
#ifdef FASTGIT_COORDINATION_TESTING
    std::function<void(CoordinationTestPoint)> test_hook;
    uint32_t test_custody_fault = 0;
#endif
};
class ViewMutationCoordination final {
public:
    explicit ViewMutationCoordination(CoordinationOptions options);
    ~ViewMutationCoordination();
    ViewMutationCoordination(const ViewMutationCoordination &) = delete;
    ViewMutationCoordination &operator=(const ViewMutationCoordination &) = delete;
    // await_subscription期间只保留输入，普通事务/Begin须等confirm_subscription。
    bool start(bool await_subscription = false);
    bool confirm_subscription(); // 仅内存；订阅有效后激活，不恢复失败owner。
    CoordinationEndpoint endpoint() const;
    uint64_t accept(const ViewMutation &event); // 0=拒绝；管理期仍保存输入但不ack。
    bool wait_for_completion(uint64_t sequence, std::chrono::milliseconds timeout) const;
    bool wait_for_phase(CoordinationPhase phase, std::chrono::milliseconds timeout) const;
    CoordinationStatus status() const;
    void source_unavailable() noexcept; // callback仅记录失败/唤醒，不执行Git或生命周期。
    void close_management(); // 仅封Begin；订阅排空前仍允许callback入账。
    void request_close(); // 可并发，非阻塞封两类准入；close负责收齐写者。
    // start/close/析构须外部串行。关闭封两种准入，join worker/IPC；默认关闭模式等待
    // 活动客户端退场。启用custody模式时区分Closed与Blocked：仍有未收束保管项返回
    // Blocked且不强杀，析构将保管份额转入进程级保留链。
    CoordinationStatus close();
private:
    struct State;
    std::unique_ptr<State> state_;
};

CoordinationProcessIdentity coordination_current_process();
// 每次真实连接分别核验双方PID+创建时间；字段有界、版本固定，不通过消息自报身份授权。
CoordinationReply coordination_exchange(const CoordinationEndpoint &, const CoordinationMessage &, uint32_t timeout_ms = 10000);
CoordinationMessage coordination_begin_message(const CoordinationEndpoint &, const std::string &operation);
struct CoordinationSetAllResult {
    bool success = false, writers_closed = true;
    MutationGitResult preparation;
    std::vector<MutationGitCommand> commands;
    std::string detail;
};
// 只可在已确认租约内调用，调用者负责End/Fail。全量路径读取+置skip是两条私有Git
// 命令；不调用旧GuardBypass，不修改父环境。接口不自动协调原生Git/非协作写入。
CoordinationSetAllResult coordination_set_all(const MutationGitRequest &);
} // namespace gitfs
