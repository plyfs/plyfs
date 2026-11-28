/**
 * @file service_worker_supervisor.h
 *
 * 固定 FastFS Service 创建的 Mount Worker 与私有控制管道所有权。
 */

#ifndef FASTFS_SERVICE_WORKER_SUPERVISOR_H
#define FASTFS_SERVICE_WORKER_SUPERVISOR_H

#include "service_security.h"
#include "service_worker_bundle_trust.h"
#include "../worker/mount_worker_protocol.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace fastfs::service {

class LaunchFailureGuard;

/* 只能由 Supervisor 的 OS 核查构造；默认对象不是证明，Manager 无法填写。 */
class TemporaryLaunchQuiescenceProof final {
public:
    bool matches(const std::string &pipe, DWORD pid, uint64_t created) const noexcept;
private:
    friend class ServiceWorkerSupervisor;
    std::wstring control_pipe_;
    DWORD launcher_pid_ = 0;
    uint64_t launcher_created_ = 0;
};

enum class ServiceOwnedWorkerProcessObservation : uint32_t {
    NotTracked = 0,
    Unknown = 1,
    ExactAlive = 2,
    ExactDead = 3,
    IdentityMismatch = 4
};

/*
 * Gated launch 只描述 ServiceOwnedWorker 内部的句柄所有权阶段。它不是
 * journal/public wire 状态；未连接 control pipe 的进程必须继续保留 exact
 * HANDLE，不能因为 valid()==false 就被当作可回滚或不存在。
 */
enum class ServiceOwnedWorkerLaunchPhase : uint32_t {
    None = 0,
    GatedAdmitted = 1,
    GatedStartReleased = 2,
    GatedControlConnected = 3,
    TemporarySuspended = 4,
    TemporaryStartReleased = 5,
    TemporaryControlConnected = 6
};

/*
 * 调用者持有该对象期间，Service 保留 CreateProcessW 原始进程句柄和
 * Service-created private control pipe。持久模式析构只关闭本地句柄；
 * 临时模式另持 Service-only kill-on-close Job，析构/Service 崩溃即关闭该 fence。
 */
class ServiceOwnedWorker final {
public:
    ServiceOwnedWorker() noexcept;
    ~ServiceOwnedWorker();

    ServiceOwnedWorker(const ServiceOwnedWorker &) = delete;
    ServiceOwnedWorker &operator=(const ServiceOwnedWorker &) = delete;
    ServiceOwnedWorker(ServiceOwnedWorker &&other) noexcept;
    ServiceOwnedWorker &operator=(ServiceOwnedWorker &&other) noexcept;

    bool valid() const noexcept;
    /* 启动失败但进程退出未能确认时为 true；调用者必须保留并显式收尾。 */
    bool needs_cleanup() const noexcept;
    DWORD process_id() const noexcept { return identity_.process_id; }
    uint64_t process_creation_time() const noexcept
    {
        return identity_.process_creation_time;
    }
    HANDLE process_handle() const noexcept { return process_; }
    HANDLE control_pipe() const noexcept { return control_pipe_; }
    const std::wstring &control_pipe_name() const noexcept
    {
        return control_pipe_name_;
    }
    const PeerIdentity &identity() const noexcept { return identity_; }
    ServiceOwnedWorkerLaunchPhase launch_phase() const noexcept
    {
        return launch_phase_;
    }
    bool gated_launch_pending() const noexcept
    {
        return launch_phase_ == ServiceOwnedWorkerLaunchPhase::GatedAdmitted;
    }
    bool gated_start_released() const noexcept
    {
        return launch_phase_ == ServiceOwnedWorkerLaunchPhase::GatedStartReleased;
    }
    const std::wstring &launch_job_name() const noexcept
    {
        return launch_job_name_;
    }
    const std::wstring &launch_gate_name() const noexcept
    {
        return launch_gate_name_;
    }
    bool matches_exact_peer(const PeerIdentity &peer) const noexcept;
    /*
     * 只观察 Supervisor 原始进程 HANDLE：把 journal 中的 PID/creation-time
     * 与创建时 OS 捕获并绑定到该 HANDLE 的身份比较，再用零超时 wait 判定
     * 此刻存活/已退出。此结果不证明 WorkerControl READY、registration 活跃、
     * catalog revision 或 owner fence；无句柄/查询失败返回 Unknown。
     */
    ServiceOwnedWorkerProcessObservation observe_process(
        DWORD expected_process_id,
        uint64_t expected_creation_time) const noexcept;
    /* 首次启动时消费 PLAN_ACCEPTED→REGISTERING→REGISTERED→READY 状态链，
     * 要求最终 epoch、Worker 身份和 descriptor 与受信 catalog 完全一致。 */
    bool observe_initial_ready(
        const fastfs_mount_id &expected_mount_id,
        const fastfs_worker_id &expected_worker_id,
        uint64_t expected_service_epoch,
        const fastfs_worker_descriptor_ref &expected_descriptor,
        HANDLE stop_event,
        DWORD timeout_ms,
        DWORD *error = nullptr);
    /*
     * 消费 Worker private-pipe reconnect hello/challenge/complete、发送
     * RECONNECT 并核对三帧 STATUS。必须先由 Service registry admission 此
     * 精确 peer；成功仅证明当前 epoch READY 且 descriptor 与期望值相同，
     * 不替代 catalog CAS 或 owner pin fence。失败会关闭失步 pipe 但保留
     * 原 process HANDLE/identity，调用者不可据此回滚仍存活进程的 admission。
     */
    bool complete_control_reconnect(
        const fastfs_runtime_id &expected_mount_id,
        const fastfs_runtime_id &expected_worker_id,
        uint64_t expected_service_epoch,
        const fastfs_worker_descriptor_ref &expected_descriptor,
        HANDLE stop_event,
        DWORD timeout_ms,
        DWORD *error = nullptr);
    /* 仅对本对象已在当前 epoch 完成 READY 握手的精确 mount/Worker 发 STOP；
     * 成功必须看到 DRAINING、STOPPED 和原进程句柄退出。失败不强杀 Worker，
     * 结果不确定时调用者必须保留 Removing 并另行检查 owner/pin proof。 */
    bool request_stop_and_wait(
        const fastfs_mount_id &expected_mount_id,
        const fastfs_worker_id &expected_worker_id,
        uint64_t expected_service_epoch,
        HANDLE stop_event,
        DWORD timeout_ms,
        DWORD *error = nullptr);
    /* 仅在原始进程仍 ExactAlive 且本对象持有当前 epoch READY 时，
     * 复制对应的进程内 Worker RegistrationLease。调用方可在 STOP 后用它
     * 向 registry 作精确清除；该凭据不得写入 wire、journal 或日志。 */
    bool copy_ready_registration_lease(RegistrationLease *out) const;
    bool control_ready_for_epoch(uint64_t service_epoch) const noexcept
    {
        return service_epoch != 0 &&
               control_ready_service_epoch_ == service_epoch;
    }
    /* 首次 READY 握手最后读到的 Worker 自报状态；只用于失败诊断，
     * 不构成 READY 或存活证据。 */
    fastfs_status_t last_reported_status() const noexcept
    {
        return last_reported_status_;
    }
    uint32_t last_reported_state() const noexcept
    {
        return last_reported_state_;
    }
    uint32_t last_reported_phase() const noexcept
    {
        return last_reported_phase_;
    }
    uint32_t last_reported_flags() const noexcept
    {
        return last_reported_flags_;
    }

private:
    friend class ServiceWorkerSupervisor;
    friend class LaunchFailureGuard;
    void reset() noexcept;

    HANDLE process_ = nullptr;
    HANDLE control_pipe_ = INVALID_HANDLE_VALUE;
    /* Gated launch 的 parent-side Job query / gate 句柄；Worker 自身另持有
     * 受限 duplicate。Job handle 保留到 Worker 对象析构，供后续 exact
     * membership 复核；gate 在 release 后关闭。 */
    HANDLE launch_job_ = nullptr;
    HANDLE launch_gate_ = nullptr;
    HANDLE launch_thread_ = nullptr; // 临时首启身份落盘前不 Resume。
    std::wstring control_pipe_name_;
    std::wstring launch_job_name_;
    std::wstring launch_gate_name_;
    PeerIdentity identity_;
    TrustedWorkerBundle image_bundle_;
    ServiceOwnedWorkerLaunchPhase launch_phase_ =
        ServiceOwnedWorkerLaunchPhase::None;
    /* 同一 gated 首启必须消费完整六帧 STATUS 后才允许改走 READY 重连；
     * pipe 已连而首启失败时不能把前半截 STATUS 当作可重播数据。 */
    bool gated_initial_ready_observed_ = false;
    uint64_t control_ready_service_epoch_ = 0;
    fastfs_mount_id control_mount_id_{};
    fastfs_worker_id control_worker_id_{};
    fastfs_worker_descriptor_ref control_descriptor_{};
    SecurityId control_registration_token_{};
    fastfs_status_t last_reported_status_ = FASTFS_STATUS_OK;
    uint32_t last_reported_state_ = 0;
    uint32_t last_reported_phase_ = 0;
    uint32_t last_reported_flags_ = 0;
};

/*
 * 单 Service 内按 stable Worker ID 托管 move-only Worker/原始 Process HANDLE。
 * Lease 保证调用期间 object 与 handle 存活；表本身不杀进程。只有精确 dead
 * 且无外部 lease 时才能移除；NotTracked 不代表 OS 上不存在对应进程。
 */
class ServiceOwnedWorkerTable final {
    using WorkerMap = std::map<SecurityId, std::shared_ptr<ServiceOwnedWorker>>;

public:
    class Lease final {
    public:
        Lease() = default;
        Lease(const Lease &) = delete;
        Lease &operator=(const Lease &) = delete;
        Lease(Lease &&) noexcept = default;
        Lease &operator=(Lease &&) noexcept = default;

        explicit operator bool() const noexcept
        {
            return worker_ != nullptr;
        }
        ServiceOwnedWorker *operator->() noexcept
        {
            return worker_.get();
        }
        ServiceOwnedWorker &operator*() noexcept
        {
            return *worker_;
        }
        const ServiceOwnedWorker *operator->() const noexcept
        {
            return worker_.get();
        }
        const ServiceOwnedWorker &operator*() const noexcept
        {
            return *worker_;
        }

    private:
        friend class ServiceOwnedWorkerTable;
        std::shared_ptr<ServiceOwnedWorker> worker_;
    };

    /*
     * 启动进程前预分配 table node、Worker 控制块并占住 stable ID。该对象
     * 必须短于所属 table 生命周期；ServiceHost 停队列并 join 后才销毁 table。
     */
    class AdoptionReservation final {
    public:
        AdoptionReservation() = default;
        ~AdoptionReservation();
        AdoptionReservation(const AdoptionReservation &) = delete;
        AdoptionReservation &operator=(const AdoptionReservation &) = delete;
        AdoptionReservation(AdoptionReservation &&other) noexcept;
        AdoptionReservation &operator=(AdoptionReservation &&other) noexcept;

        bool active() const noexcept { return owner_ != nullptr; }
        const SecurityId &stable_id() const noexcept { return stable_id_; }

    private:
        friend class ServiceOwnedWorkerTable;
        void reset() noexcept;

        ServiceOwnedWorkerTable *owner_ = nullptr;
        SecurityId stable_id_{};
        WorkerMap::node_type node_;
    };

    ServiceOwnedWorkerTable() = default;
    ServiceOwnedWorkerTable(const ServiceOwnedWorkerTable &) = delete;
    ServiceOwnedWorkerTable &operator=(const ServiceOwnedWorkerTable &) = delete;

    /* 启动前调用；预分配失败或 ID 已使用/预留时不改变 table。 */
    bool reserve_adoption(const SecurityId &stable_id,
                          AdoptionReservation *out) noexcept;
    /*
     * 仅接受本 table 对应的 reservation；无分配地发布预留 node 并移动
     * source。Supervisor 返回句柄后应立即调用，之后再做 journal/READY I/O。
     */
    bool adopt_reserved(AdoptionReservation *reservation,
                        ServiceOwnedWorker *source) noexcept;
    /* 兼容非 launch 调用；可能分配，Worker 创建后必须优先使用 adopt_reserved。 */
    bool adopt(const SecurityId &stable_id, ServiceOwnedWorker *source);
    bool acquire(const SecurityId &stable_id, Lease *out) const noexcept;
    ServiceOwnedWorkerProcessObservation observe(
        const SecurityId &stable_id,
        DWORD expected_process_id,
        uint64_t expected_creation_time,
        const PeerIdentity &expected_peer) const noexcept;
    /* 仅精确 dead 且无其它 Lease 时收口并关闭表持有的句柄。 */
    bool erase_if_exact_dead(const SecurityId &stable_id,
                             DWORD expected_process_id,
                             uint64_t expected_creation_time,
                             const PeerIdentity &expected_peer) noexcept;
    size_t size() const;

private:
    void release_adoption_reservation(const SecurityId &stable_id) noexcept;

    mutable std::mutex mutex_;
    WorkerMap workers_;
    std::set<SecurityId> reserved_ids_;
};

class ServiceWorkerSupervisor final {
public:
    using AdmitProcess = std::function<bool(
        HANDLE process,
        const PeerIdentity &identity,
        DWORD *error)>;
    using RollbackAdmission = std::function<void(
        const PeerIdentity &identity)>;

    ServiceWorkerSupervisor() = default;

    /* 只接受固定 FastFS Service SID，且要求该 SID 已在当前 Service Token 中启用。 */
    bool initialize(DWORD *error = nullptr);
    /* 不创建进程，仅复用正式 bundle verifier 校验 sibling Worker 与 DLL 闭包。 */
    bool validate_worker_bundle(DWORD *error = nullptr) const;

#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    /* 仅隔离测试：允许使用当前测试进程的 SID，生产 Service 不编译此入口。 */
    bool initialize_for_test(const std::vector<uint8_t> &worker_sid,
                             DWORD *error = nullptr);
    /* 仅隔离测试：明确指定本地 Worker image；不放宽或替代生产 bundle verifier。 */
    bool set_worker_executable_for_test(const std::wstring &path,
                                        DWORD *error = nullptr);
#endif

    bool ready() const noexcept { return ready_; }

    /*
     * 先创建 restricted-DACL private pipe，再以 CREATE_SUSPENDED 创建固定
     * fastfs-mount.exe；admit 必须在 ResumeThread 前记录 stable worker identity。
     * Supervisor 在整个调用期间保留原进程 HANDLE，成功时随 Worker 返回；退出
     * 未确认时也会转移到 out，避免仅靠 callback 遵守句柄生命周期约定。
     * Worker 只有在已连接该 pipe 后才会进行 Service registration，因此可先
     * 安装精确 PID/creation-time 注册门禁。失败时尝试结束尚未交付的子进程，
     * 只有原进程句柄明确 signaled 后才按身份调用 rollback；无法确认退出时
     * admission 必须继续保留，且原始 hProcess 会转移到 out（此时 launch 返回
     * false、out->needs_cleanup() 为 true），调用者必须保留该对象并显式收尾。
     * 成功后返回的原始 hProcess 可用于定向 DuplicateHandle。
     *
     * arguments 是调用者从已验证的内部 mount plan 生成的 argv 列表，不是
     * 原样复制的外部 wire 文本。pipe name 应预先生成并持久化，以供 Service
     * 重启后用同名 protected pipe 接回原 PID。
     */
    bool launch_worker(const std::vector<std::wstring> &arguments,
                       const std::wstring &control_pipe_name,
                       HANDLE stop_event,
                       DWORD timeout_ms,
                       const AdmitProcess &admit,
                       const RollbackAdmission &rollback,
                       ServiceOwnedWorker *out,
                       DWORD *error = nullptr);

    /* 原子 Job 关联 + CREATE_SUSPENDED；Job HANDLE 不继承给 Worker。
     * out 必须先被 Host 接管并持久记录 PID/create-time，再调用 release。 */
    bool create_admitted_temporary_worker(
        const std::vector<std::wstring> &arguments,
        const std::wstring &control_pipe_name,
        const AdmitProcess &admit, const RollbackAdmission &rollback,
        ServiceOwnedWorker *out, DWORD *error = nullptr);
    bool release_temporary_worker_start_and_connect(
        ServiceOwnedWorker *worker, HANDLE stop_event, DWORD timeout_ms,
        DWORD *error = nullptr);
    /* 只读证明：原启动者精确退出 AND 专用 Job 成功查询且确认无成员。
     * 启动者存活、创建时间不符、Job 查询/权限失败一律 false。 */
    bool prove_temporary_launch_quiescent(
        const std::wstring &control_pipe_name, DWORD launcher_pid,
        uint64_t launcher_creation_time, DWORD *error = nullptr,
        TemporaryLaunchQuiescenceProof *proof = nullptr) const;

    /*
     * 分阶段 Job/gate 启动：创建方在 child 进入 gate 前完成身份捕获和
     * admission，然后把 process-only 对象交给 Host。此函数不等待 pipe，
     * 也不写 journal；调用者必须先将 out 接管到自己的 Worker table。
     * gated API 不改变旧 launch_worker() 的行为。
     */
    bool create_admitted_gated_worker(
        const std::vector<std::wstring> &arguments,
        const std::wstring &control_pipe_name,
        const AdmitProcess &admit,
        const RollbackAdmission &rollback,
        ServiceOwnedWorker *out,
        DWORD *error = nullptr);

    /* 仅在 exact process 已由 Host 接管且 PID/create-time 已持久化后释放。 */
    bool release_gated_worker_start(ServiceOwnedWorker *worker,
                                    DWORD *error = nullptr);
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    /* 仅 SHARE-119：原子模拟“SetEvent 后旧 Host 尚未来得及建立
     * control listener”的崩溃切点。先关闭 parent listener，再释放 gate；
     * 不改变生产 launch API。 */
    bool release_gated_worker_start_without_control_listener_for_test(
        ServiceOwnedWorker *worker,
        DWORD *error = nullptr);
    bool create_gated_worker_control_listener_for_test(
        ServiceOwnedWorker *worker,
        DWORD *error = nullptr);
#endif

    /* gate 放行后才建立并认证初代 private pipe；成功后对象进入
     * GatedControlConnected，随后可复用 observe_initial_ready()。 */
    bool connect_gated_worker_control_pipe(
        ServiceOwnedWorker *worker,
        HANDLE stop_event,
        DWORD timeout_ms,
        DWORD *error = nullptr);

    /* 恢复 durable WorkerStartArmed：在同一 Job/精确 PID 下接受 gate
     * 仍关闭、已触发，或已因 Worker 消费而不存在三种可判定状态。返回
     * gate_released=true 时对象直接进入 GatedStartReleased；false 时保留
     * gate HANDLE 并进入 GatedAdmitted。所有路径都只重建 listener，不
     * 修改 journal、不宣称 READY。 */
    bool prepare_gated_worker_for_recovery(
        const std::wstring &control_pipe_name,
        DWORD expected_process_id,
        uint64_t expected_creation_time,
        bool *gate_released,
        ServiceOwnedWorker *out,
        DWORD *error = nullptr);

    /* 仅用于 WorkerIdentified 且 gate 尚未释放的候选恢复：复读 journal
     * 指定的原 PID/创建时间，按 pipe token 重开命名 Job/gate，校验 Job
     * 唯一成员、可信 Worker 身份及未触发的 gate，并重建受保护 listener。
     * 返回 GatedAdmitted process-only 对象；不会释放 gate、连接 pipe、
     * 修改 journal 或宣称 READY。Ready/已放行的 gate 不能走此入口。 */
    bool prepare_unreleased_gated_worker_for_recovery(
        const std::wstring &control_pipe_name,
        DWORD expected_process_id,
        uint64_t expected_creation_time,
        ServiceOwnedWorker *out,
        DWORD *error = nullptr);

    /*
     * Re-open and verify the exact journal-identified live Worker process, but
     * do not connect its control pipe yet. The returned process-only object is
     * intentionally needs_cleanup(); callers should reserve/adopt it into the
     * Worker table before calling reattach_tracked_worker_control_pipe().
     */
    bool prepare_existing_worker_for_reattach(
        const std::wstring &control_pipe_name,
        DWORD expected_process_id,
        uint64_t expected_creation_time,
        ServiceOwnedWorker *out,
        DWORD *error = nullptr);

    /* 只证明 journal 指定的原 PID/create-time 已精确退出；不创建或保留
     * 新 Worker HANDLE，不证明 catalog/owner/registration。调用者必须另行
     * 提供 owner fence 与有界 retry budget，才能启动替代 PID。 */
    bool prove_exact_worker_death(
        const std::wstring &control_pipe_name,
        DWORD expected_process_id,
        uint64_t expected_creation_time,
        DWORD *error = nullptr) const;

    /*
     * 新 Service epoch 在 journal PID/creation-time 指定的原进程仍存活时，
     * 以相同受保护 pipe name 等待该进程重连，并从 pipe client 同次捕获身份；
     * 成功只证明 pipe peer 与精确 process handle 匹配，不证明 reconnect
     * challenge、WorkerControl READY、registration 或 mount/owner 健康。
     */
    bool attach_existing_worker_control_pipe(
        const std::wstring &control_pipe_name,
        DWORD expected_process_id,
        uint64_t expected_creation_time,
        HANDLE stop_event,
        DWORD timeout_ms,
        ServiceOwnedWorker *out,
        DWORD *error = nullptr);

    /*
     * 在 table-owned Worker 上重建 private control pipe。除既有 READY
     * reconnect 外，也允许 gated start 已放行、首个 pipe 连接前 listener
     * 失效时原位重建；成功只恢复 transport，不宣称 initial READY。初次
     * pipe 已连接但尚未 READY 的 Worker 必须 fail closed，不重播半截状态链。
     */
    bool reattach_tracked_worker_control_pipe(
        ServiceOwnedWorker *worker,
        HANDLE stop_event,
        DWORD timeout_ms,
        DWORD *error = nullptr);

    static bool generate_control_pipe_name(std::wstring *out,
                                           DWORD *error = nullptr);

private:
    bool launch_worker_impl(
        const std::vector<std::wstring> &arguments,
        const std::wstring &control_pipe_name, HANDLE stop_event,
        DWORD timeout_ms, const AdmitProcess &admit,
        const RollbackAdmission &rollback, bool temporary_scoped,
        ServiceOwnedWorker *out, DWORD *error);
    bool initialize_with_sid(const std::vector<uint8_t> &worker_sid,
                             DWORD *error);

    std::vector<uint8_t> worker_sid_;
#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    std::wstring test_worker_executable_path_;
#endif
    bool ready_ = false;
};

#if defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
/* 仅测试：模拟 TerminateProcess 失败，验证未确认退出时不会回滚 admission。 */
void set_worker_supervisor_termination_failure_for_test(
    bool fail,
    DWORD wait_ms = 5000) noexcept;
#endif

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_WORKER_SUPERVISOR_H */
