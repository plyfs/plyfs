// SL-4.30：独立Job登记能力；尚未接入owner、gate或业务入口。
#pragma once
#include <windows.h>
#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <type_traits>
#include <vector>
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
#include <functional>
#endif

namespace gitfs::jobs {
constexpr std::uint32_t max_jobs = 32, protocol_version = 1;
enum class Code { Ok, Waiting, Busy, Identity, Phase, Stale, Unavailable, Blocked, Thread, Limit };
struct Result {
    Code code = Code::Ok;
    DWORD error = 0;
    std::string stage;
    explicit operator bool() const { return code == Code::Ok; }
};
struct Identity {
    DWORD pid = 0;
    std::uint64_t creation = 0;
    bool operator==(const Identity &rhs) const noexcept {
        return pid == rhs.pid && creation == rhs.creation;
    }
    bool operator!=(const Identity &rhs) const noexcept { return !(*this == rhs); }
};
enum class Phase : std::uint32_t { Prepared, Assigned, Retired, Draining, Failed };
struct ThreadIdentity {
    DWORD tid = 0;
    std::uint64_t creation = 0;
    bool operator==(const ThreadIdentity &rhs) const noexcept {
        return tid == rhs.tid && creation == rhs.creation;
    }
    bool operator!=(const ThreadIdentity &rhs) const noexcept { return !(*this == rhs); }
};
struct Item {
    std::uint64_t id = 0, remote_job = 0;
    Identity client;
    Phase phase = Phase::Prepared;
};
// 固定上限帧；传输使用目标进程中DuplicateHandle返回的值，不传本进程裸HANDLE。
struct Delivery {
    std::uint32_t version = protocol_version, count = 0, copied = 0;
    Identity owner, supervisor;
    ThreadIdentity supervisor_thread;
    std::uint64_t epoch = 0, revision = 0, ticket = 0;
    std::array<Item, max_jobs> items{};
};
struct Ack {
    std::uint32_t version = protocol_version, count = 0;
    Identity supervisor;
    ThreadIdentity supervisor_thread;
    std::uint64_t epoch = 0, revision = 0, ticket = 0;
    std::array<std::uint64_t, max_jobs> ids{};
};
struct Release { Ack binding; std::uint32_t closed = 0; bool all_closed = false; };
struct Row {
    std::uint64_t id = 0;
    Phase phase = Phase::Prepared;
    Identity client;
    std::uint32_t pins = 0;
    bool assigned = false;
};
struct Status {
    std::uint64_t epoch = 0, revision = 0, confirmed_revision = 0, pending_ticket = 0;
    std::uint32_t copied = 0;
    Result failure;
    std::vector<Row> rows;
};
Result identify(HANDLE, Identity &);

class Registry {
public:
    // G及其原线程为真实、仍活对象；只创建一次，失联后不能换绑恢复。
    static Result open(HANDLE supervisor, HANDLE original_thread, std::unique_ptr<Registry> &);
    ~Registry();
    Registry(const Registry &) = delete;
    Registry &operator=(const Registry &) = delete;
    Result prepare(HANDLE client, std::uint64_t &id);
    Result assign(std::uint64_t id);
    Result retire(std::uint64_t id);
    Result begin_drain(std::uint64_t id);
    // 仅轮询原HANDLE及accounting；不等待、不终止任何进程。
    Result try_collect(std::uint64_t id);
    Result export_proof(Delivery &);
    Result acknowledge(HANDLE actual_client_pipe, const Ack &);
    Result release_proof(HANDLE actual_client_pipe, const Release &);
    Result ready();
    Status inspect() const;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    enum class Fault { None, Create, Assign, Query, Duplicate };
    void test_fault(Fault);
    void test_after_pin(std::function<void()>);
    HANDLE test_job(std::uint64_t) const;
#endif
private:
    struct State;
    explicit Registry(std::unique_ptr<State>);
    std::unique_ptr<State> state_;
};

class Receiver {
public:
    // 每个owner/epoch持续使用一个原线程实例；重建实例不能恢复已消费ticket水位。
    Receiver();
    ~Receiver();
    Receiver(const Receiver &) = delete;
    Receiver &operator=(const Receiver &) = delete;
    Result adopt(HANDLE actual_server_pipe, const Delivery &);
    Result verify(Ack &);
    Result release(Release &);
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    void test_query_failure();
#endif
private:
    struct State;
    std::unique_ptr<State> state_;
};

// SL-4.31：显式构造才启用的保管协议，尚未接 owner；与普通 Registry/Receiver 分离。
struct CustodyBinding {
    std::uint32_t version = protocol_version;
    Identity owner, supervisor, client;
    ThreadIdentity supervisor_thread;
    std::uint64_t epoch = 0, id = 0, ticket = 0;
    bool operator==(const CustodyBinding &rhs) const noexcept {
        return version == rhs.version && owner == rhs.owner && supervisor == rhs.supervisor &&
               client == rhs.client && supervisor_thread == rhs.supervisor_thread &&
               epoch == rhs.epoch && id == rhs.id && ticket == rhs.ticket;
    }
    bool operator!=(const CustodyBinding &rhs) const noexcept { return !(*this == rhs); }
};
struct CustodyDelivery {
    CustodyBinding binding;
    std::uint64_t remote_job = 0, remote_client = 0;
    std::uint32_t copied = 0;
};
struct CustodyAck { CustodyBinding binding; };
struct CustodySeal { CustodyBinding binding; std::uint64_t sequence = 0; };
struct CustodyReleased { CustodySeal seal; };
struct CustodyProofItem {
    std::uint64_t id = 0, remote_job = 0;
    Identity client;
    bool assigned = false, retired = false, sealed = false;
};
struct CustodyProofDelivery {
    std::uint32_t version = protocol_version, count = 0, copied = 0;
    Identity owner, supervisor;
    ThreadIdentity supervisor_thread;
    std::uint64_t epoch = 0, revision = 0, proof_ticket = 0;
    std::array<CustodyProofItem, max_jobs> items{};
};
struct CustodyProofAck {
    std::uint32_t version = protocol_version, count = 0;
    Identity supervisor;
    ThreadIdentity supervisor_thread;
    std::uint64_t epoch = 0, revision = 0, proof_ticket = 0;
    std::array<std::uint64_t, max_jobs> ids{};
};
struct CustodyProofRelease {
    CustodyProofAck binding;
    std::uint32_t closed = 0;
    bool all_closed = false;
};
struct CustodyCommitResult {
    Code code = Code::Ok;
    DWORD error = 0;
    const char *stage = "";
    explicit operator bool() const noexcept { return code == Code::Ok; }
};
enum class CustodyControlOp : std::uint32_t {
    Hello = 1, Adopt = 2, VerifyProof = 3, ReleaseProof = 4, ReleaseCustody = 5, Shutdown = 6
};
struct CustodyControlFrame {
    std::uint32_t magic = 0x46474B31, version = protocol_version;
    CustodyControlOp op = CustodyControlOp::Hello;
    std::uint32_t code = 0, error = 0;
    CustodyDelivery delivery;
    CustodyAck ack;
    CustodyProofDelivery proof_delivery;
    CustodyProofAck proof_ack;
    CustodyProofRelease proof_release;
    CustodySeal seal;
    CustodyReleased released;
};
static_assert(std::is_trivially_copyable_v<CustodyControlFrame>);
struct CustodyStatus {
    std::uint32_t held = 0, released = 0;
    Result failure;
    std::uint64_t epoch = 0, revision = 0, confirmed_revision = 0;
    std::uint32_t pinned = 0;
};
class CustodyRegistry {
public:
    static Result open(HANDLE supervisor, HANDLE original_thread, std::unique_ptr<CustodyRegistry> &);
    ~CustodyRegistry();
    CustodyRegistry(const CustodyRegistry &) = delete;
    CustodyRegistry &operator=(const CustodyRegistry &) = delete;
    // 每项只投递一次；即使部分复制也返回原清单。禁止调用方再次关闭远端数值。
    Result prepare(HANDLE client, CustodyDelivery &);
    Result acknowledge(HANDLE actual_client_pipe, const CustodyAck &);
    Result assign(std::uint64_t id);
    Result retire(std::uint64_t id);
    Result export_proof(CustodyProofDelivery &);
    CustodyCommitResult commit_proof_for_begin(HANDLE actual_client_pipe, const CustodyProofAck &ack,
                                               std::uint64_t expected_revision,
                                               std::uint64_t expected_job_id) noexcept;
    Result release_proof(HANDLE actual_client_pipe, const CustodyProofRelease &);
    // seal先永久禁止Assign，再观察原R终态/Job0；失败或Waiting不得撤销封口。
    Result seal(std::uint64_t id, CustodySeal &);
    Result collect(HANDLE actual_client_pipe, const CustodyReleased &);
    Result check_active_count(std::uint64_t id, DWORD &active_out) const;
    Result is_client_live(std::uint64_t id, bool &live_out) const;
    bool wait_job_wakeup(std::uint64_t id, DWORD timeout_ms) const;
    CustodyStatus inspect() const;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    enum class Fault {
        None,
        CreateJob,
        ConfigureJob,
        PreAssignRoleQuery,
        Assign,
        PostAssignClientQuery,
        PostAssignRoleQuery,
        SealAccountingQuery,
        CollectAccountingQuery
    };
    void test_fault(Fault);
    // 只使下一次第二份DuplicateHandle用无效源失败；第一份真实复制照常保留。
    void test_fail_client_copy();
    // 借用数值用于自有专项查询；不复制、不增加Job份额。
    HANDLE test_job(std::uint64_t id) const;
#endif
private:
    struct State;
    explicit CustodyRegistry(std::unique_ptr<State>);
    std::unique_ptr<State> state_;
};
class CustodyReceiver {
public:
    CustodyReceiver();
    ~CustodyReceiver();
    CustodyReceiver(const CustodyReceiver &) = delete;
    CustodyReceiver &operator=(const CustodyReceiver &) = delete;
    Result adopt(HANDLE actual_server_pipe, const CustodyDelivery &, CustodyAck &);
    Result verify_proof(HANDLE actual_server_pipe, const CustodyProofDelivery &, CustodyProofAck &);
    Result release_proof(HANDLE actual_server_pipe, CustodyProofRelease &);
    Result release(HANDLE actual_server_pipe, const CustodySeal &, CustodyReleased &);
    // 仅原O HANDLE终态后可代替Seal；不依赖原协议线程仍活。
    Result collect_orphan(std::uint64_t id);
    CustodyStatus inspect() const;
#ifdef FASTGIT_CLIENT_JOB_REGISTRY_TESTING
    enum class Fault {
        None,
        AdoptPolicyQuery,
        AdoptRoleQuery,
        ReleaseAccountingQuery
    };
    void test_fault(Fault);
    // 借用远端Job HANDLE数值用于自有专项核验；不复制、不增加Job份额。
    HANDLE test_job(std::uint64_t id) const;
#endif
private:
    struct State;
    std::unique_ptr<State> state_;
};
} // namespace gitfs::jobs
