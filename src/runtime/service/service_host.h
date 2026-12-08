/**
 * @file service_host.h
 *
 * FA03A Service Host：同一生命周期核心供 console 和 SCM 入口使用。
 */

#ifndef FASTFS_SERVICE_HOST_H
#define FASTFS_SERVICE_HOST_H

#include "service_lifecycle.h"
#include "service_generation_authority.h"
#include "service_pipe_server.h"
#include "persistent_mount_catalog.h"
#include "persistent_mount_operation_admission.h"
#include "persistent_mount_accepted_dispatcher.h"
#include "persistent_mount_removal_coordinator.h"
#include "service_worker_supervisor.h"
#include "service_extension_abi.h"
#include "runtime/plugin/plugin_loader.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include <atomic>
#include <thread>

namespace fastfs::shared_content_store {
struct MachineStoreRoot;
class Store;
}

namespace fastfs::service {

/** 测试 Service 的进程内 override；产品构建始终拒绝此入口。 */
bool configure_test_program_data_root(const std::wstring &root,
                                      std::string *error = nullptr);

class ServiceHost final {
public:
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    /* SHARE-167：仅隔离 test-core 可显式打开 admission capability；生产
     * Service 构造函数没有该 override，固定默认仍为 bits 32/33。 */
    explicit ServiceHost(
        const std::wstring &pipe_name = {},
        fastfs_runtime_capabilities_t capabilities = FASTFS_SERVICE_CAPABILITIES);
#else
    explicit ServiceHost(const std::wstring &pipe_name = {});
#endif
    ~ServiceHost();

    ServiceHost(const ServiceHost &) = delete;
    ServiceHost &operator=(const ServiceHost &) = delete;

    bool start();
    /** 仅 build-tree 独立测试 pipe 可配置；正式 SCM 入口不调用。 */
    bool configure_test_machine_store_parent(const std::wstring &parent,
                                             std::string *error = nullptr);
    /* 仅隔离 SCM/test Service：让 ServiceHost 自身走正式 machine-root
     * bootstrap；生产构建没有此入口，固定服务也不读测试 ProgramData。 */
    bool configure_test_formal_machine_store_root(
        std::string *error = nullptr);
    /* 仅隔离 formal SCM Service：在正式 catalog 根中写入一个合法的
     * Accepted `.fmo` fixture，随后由 start() 重新打开并全量读取；生产构建禁用。 */
    bool configure_test_formal_catalog_fixture(
        std::string *error = nullptr);
    bool configure_test_global_section_handoff(
        std::string *error = nullptr);
    /** 仅 SHARE-37 隔离 SCM Service 可启用真实 bundle verifier；不启动 Worker。 */
    bool configure_test_service_owned_worker_supervisor(
        std::string *error = nullptr);
    /** 仅隔离测试 Service 可注入当前测试 SID；生产构建固定派生 FastFS Service SID。 */
    bool configure_test_persistent_mount_catalog_broker_sid(
        const std::vector<uint8_t> &broker_sid,
        std::string *error = nullptr);
    /** 仅隔离 catalog/status 测试可跳过真实进程重接管；生产构建拒绝。 */
    bool configure_test_skip_persistent_worker_recovery(
        std::string *error = nullptr);
    bool configure_test_temporary_launch_barrier(
        const std::wstring &ready_event, const std::wstring &release_event,
        std::string *error = nullptr);
    /** 仅隔离 Worker-recovery 测试可用当前测试 SID 初始化 ServiceOwned supervisor。 */
    bool configure_test_persistent_worker_supervisor(
        std::string *error = nullptr,
        const std::wstring &child_exit_event_name = {},
        const std::wstring &worker_executable_path = {},
        const std::wstring &worker_runtime_root = {},
        const std::wstring &worker_ready_gate_event_name = {},
        bool gated_launch = false,
        const std::wstring &worker_release_gate_event_name = {},
        const std::wstring &worker_post_release_barrier_event_name = {},
        const std::wstring &worker_post_release_ready_event_name = {},
        const std::wstring &worker_initial_ready_barrier_event_name = {},
        const std::wstring &worker_initial_ready_release_event_name = {},
        bool synthetic_child = false);
    /** 仅 formal real-Worker 验收：Service stop 前发送精确 graceful STOP。 */
    bool configure_test_persistent_worker_stop_on_service_stop(
        std::string *error = nullptr);
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    /* 只允许隔离 test pipe 对已启动的本次 child 发 graceful STOP。 */
    bool stop_test_persistent_worker(const fastfs_mount_id &mount_id,
                                     DWORD timeout_ms = 15000,
                                     DWORD *error = nullptr);
    void stop_test_persistent_workers_for_service_shutdown() noexcept;
    /* 仅隔离测试：在 dispatch 锁外同步驱动已持有的 Removing coordinator；
     * 不注册 wire route，不改变生产 REMOVE=35 的旧合同。 */
    bool run_test_persistent_mount_remove(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        PersistentMountRemovalResult *out,
        std::string *error = nullptr);
    /* 仅隔离测试：启动后显式投递一个已经 durable Accepted 的 operation；
     * 不注册 public SUBMIT route，供 shared OwnerPin 生命周期 E2E 使用。 */
    bool dispatch_test_persistent_mount_accept(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        PersistentMountAcceptedDispatchResult *out,
        std::string *error = nullptr,
        const fastfs_runtime_id *shared_grant_id = nullptr,
        uint64_t shared_grant_revision = 0);
#endif
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    /* FA07.43：隔离 ServiceHost + 受绑 MountWorkerHost E2E 桥接；
     * 绝不写入 v1 .fmo/catalog，不放开生产 Host 或固定管。 */
    bool configure_test_bound_mount_routes(
        const ServicePipeServer::TestBoundMountRoutesConfig &config,
        std::string *error = nullptr);
    bool launch_test_bound_worker(
        const fastfs_request_key &request_key,
        std::string *error = nullptr,
        bool omit_fixture_args = false,
        DWORD override_expected_server_pid = 0);
    bool trigger_test_bound_worker_reconnect(
        const fastfs_request_key &request_key,
        uint32_t *final_state_out = nullptr,
        fastfs_status_t *final_status_out = nullptr,
        std::string *error = nullptr);
    bool invalidate_test_bound_worker_session(
        const fastfs_request_key &request_key,
        std::string *error = nullptr);
    bool disconnect_test_bound_worker_control_pipe(
        const fastfs_request_key &request_key,
        DWORD wait_exit_ms = 10000,
        std::string *error = nullptr);
    bool stop_test_bound_worker(
        const fastfs_request_key &request_key,
        DWORD timeout_ms = 15000,
        std::string *error = nullptr);
    void stop_test_bound_workers_for_service_shutdown() noexcept;
#endif
    bool request_stop();
    void wait_for_stop() const;
    void stop();

    LifecycleState state() const { return lifecycle_.state(); }
    uint32_t wire_state() const { return lifecycle_.wire_state(); }
    DWORD last_platform_error() const { return lifecycle_.last_platform_error(); }
    HANDLE stop_event() const noexcept { return lifecycle_.stop_event(); }
    uint64_t service_epoch() const noexcept { return pipe_server_.service_epoch(); }
    uint64_t authority_epoch() const noexcept
    {
        return authority_registry_.service_epoch();
    }
    bool authority_ready() const noexcept { return authority_registry_.ready(); }
    const std::wstring &log_path() const noexcept { return log_path_; }
    const std::wstring &authority_recovery_directory() const noexcept
    {
        return authority_recovery_directory_;
    }
    bool persistent_mount_catalog_ready() const noexcept
    {
        return persistent_mount_catalog_ready_;
    }

    /*
     * Service 内部的 operation-key SUBMIT bridge。调用方必须已经完成
     * Manager pipe peer/token 认证；该方法只负责把 canonical definition
     * 写成 durable Accepted，并把后续 launch 投递到有界 dispatcher。
     * 固定生产 Host 只公告受限 operation capability；shared-base 另有
     * OwnerPin admission 门禁。临时模式必须附认证 peer 的原始进程 HANDLE，
     * 不持久保存调用方 Token。该 bridge 不是独立的 caller 权限系统。
     */
    PersistentMountOperationAdmissionResult submit_persistent_mount_operation(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        const PersistentMountDefinition &definition,
        uint64_t expected_catalog_revision,
        const PeerIdentity *temporary_owner = nullptr,
        HANDLE temporary_owner_process = nullptr);

    /* Service 内部 operation-key REMOVE bridge。调用方必须已经完成
     * Manager lease/token 与 subject SID 认证；返回前只等待同一 bounded
     * launch queue 中的 coordinator 任务，任何 STOP/owner proof 歧义都
     * 保留 durable Removing 而不伪报 Removed。 */
    PersistentMountRemovalResult remove_persistent_mount_operation(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        std::string *error = nullptr);
    /*
     * 只读 STATUS bridge：返回本 SID 的 durable record，并单独给出当前
     * epoch exact Worker/registration/control READY proof。历史 Ready 没有
     * 这组 live proof 时只能向 wire 投影为 RECOVERY_PENDING。
     */
    /*
     * FA06.11 6.2: project the per-operation terminal facts (phase,
     * terminal state, Worker observation, owner/claim release, epoch)
     * so a Manager can read them per operation. Read only; it never
     * writes the journal and never relaxes a gate.
     */
    bool project_persistent_mount_operation_terminal(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        fastfs_service_persistent_mount_operation_terminal_reply *reply,
        std::string *error) const;

    PersistentMountOperationJournalResult query_persistent_mount_operation_status(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        PersistentMountOperationRecord *out,
        bool *ready_proven,
        std::string *error = nullptr) const;
    bool persistent_mount_operation_ready_proven(
        const PersistentMountOperationRecord &operation,
        std::string *error = nullptr) const;
    /* 仅临时模式：旧 epoch 未首启或精确死亡才投影 FAILED，不猜测超时。 */
    bool temporary_mount_operation_expired(
        const PersistentMountOperationRecord &operation) const;
    /* Service 内部终态通知：复读受保护 journal 后才释放临时 owner HANDLE。 */
    void release_terminal_temporary_mount_owner(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid);
    bool machine_store_root_ready() const noexcept
    {
        return machine_store_root_ready_;
    }
    size_t persistent_mount_count() const noexcept
    {
        std::lock_guard<std::mutex> lock(persistent_mount_definitions_mutex_);
        return persistent_mount_definitions_.size();
    }
    /* pipe 线程把准入失败诊断转发到同一 Service 日志；只写日志，不改判定。 */
    void append_diagnostic_log(const std::string &line) const
    {
        append_log(line.c_str());
    }

private:
    class PersistentMountRemovalRuntimeAdapter;
    /* 仅在既有 launch executor 中执行；不放宽通用 persistent/shared REMOVE。 */
    PersistentMountRemovalResult remove_expired_temporary_mount_or_coordinate(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid, std::string *error) noexcept;

    struct TemporaryMountOwner final {
        ~TemporaryMountOwner();
        fastfs_request_key request_key{};
        PeerIdentity peer;
        HANDLE process = nullptr;
        std::atomic<bool> removal_queued{false};
    };
    static constexpr size_t k_temporary_owner_capacity = 256;
    void monitor_temporary_mount_owners() noexcept;
    std::thread temporary_owner_monitor_;
    std::mutex temporary_owners_mutex_;
    std::vector<std::shared_ptr<TemporaryMountOwner>> temporary_owners_;

    void append_log(const char *message) const;
    void fence_authority() noexcept;
    bool recover_persisted_authority();
    bool initialize_machine_store_root();
    bool load_persistent_mount_catalog();
    bool recover_persistent_ready_workers(DWORD *error = nullptr);
    bool dispatch_persistent_accepted_workers(DWORD *error = nullptr);
    PersistentMountWorkerLaunchOutcome launch_persistent_accepted_worker(
        const PersistentMountOperationRecord &armed_operation,
        const std::wstring &worker_plan_path,
        const std::string &worker_control_pipe,
        HANDLE stop_event,
        bool retire_exact_dead_worker_session = false);
    static std::wstring default_log_path();
    static std::wstring default_authority_recovery_directory();
    static std::wstring default_persistent_mount_catalog_directory();
    static std::wstring default_bound_plans_directory();
    static std::wstring default_resource_ledger_path();
    static std::wstring default_store_ledger_path();
    static std::wstring default_store_domain_ledger_path();
    static std::wstring default_resource_configuration_path();
    static bool ensure_directory(const std::wstring &path);

    ServiceLifecycle lifecycle_;
    /* 唯一固定 Service 持有 Worker 原始句柄表与创建/reattach 能力；
     * 二者先于 pipe server 析构，避免 Host 生命周期内丢失进程 HANDLE。 */
    ServiceOwnedWorkerTable service_owned_workers_;
    ServiceWorkerSupervisor worker_supervisor_;
    ServicePipeServer pipe_server_;
    bool fixed_service_pipe_ = false;
    bool isolated_test_pipe_ = false;
    bool test_service_owned_worker_supervisor_enabled_ = false;
    bool test_formal_machine_store_root_enabled_ = false;
    bool test_skip_persistent_worker_recovery_ = false;
    bool test_persistent_worker_supervisor_enabled_ = false;
    bool test_persistent_worker_gated_launch_enabled_ = false;
    bool test_persistent_worker_synthetic_child_ = false;
    bool test_persistent_worker_stop_on_service_stop_ = false;
    ServiceGenerationAuthorityRegistry authority_registry_;
    std::wstring log_path_;
    std::wstring authority_recovery_directory_;
    std::wstring resource_ledger_path_;
    std::wstring store_ledger_path_;
    std::wstring store_domain_ledger_path_;
    std::wstring resource_configuration_path_;
    std::wstring persistent_mount_catalog_directory_;
    std::unique_ptr<PersistentMountCatalog> persistent_mount_catalog_;
    /* 必须先于 catalog 析构；journal 内部引用 catalog 的锁和受保护根。 */
    std::unique_ptr<PersistentMountOperationJournal>
        persistent_mount_operation_journal_;
    /* Dispatcher 先于 journal 与 pipe/queue 析构；Host stop 会先 join queue tasks。 */
    std::unique_ptr<PersistentMountAcceptedDispatcher>
        persistent_mount_accepted_dispatcher_;
    /* 唯一 Host-owned Removing runtime/coordinator；operation-key REMOVE
     * 通过 Service 内部 bridge 调用，旧 mount-ID catalog REMOVE 不经过它。 */
    std::unique_ptr<PersistentMountRemovalRuntimeAdapter>
        persistent_mount_removal_runtime_;
    std::unique_ptr<PersistentMountRemovalCoordinator>
        persistent_mount_removal_coordinator_;
    /* Store 先于 root 析构；即使当前 wire capability 关闭，也由 ServiceHost
     * 持有验证过的机器根与 Store 整个生命周期。 */
    std::shared_ptr<fastfs::shared_content_store::MachineStoreRoot>
        machine_store_root_;
    std::unique_ptr<fastfs::shared_content_store::Store> machine_store_;
    std::vector<PersistentMountDefinition> persistent_mount_definitions_;
    mutable std::mutex persistent_mount_definitions_mutex_;
    std::vector<uint8_t> test_catalog_broker_sid_;
    std::wstring test_worker_child_exit_event_name_;
    std::wstring test_worker_executable_path_;
    std::wstring test_worker_runtime_root_;
    std::wstring test_worker_ready_gate_event_name_;
    /* 仅 SHARE-118 隔离 E2E：在 .fmo WorkerIdentified 后、释放
     * JobPinnedGateV1 前暂停真实 Worker launch；生产配置永不设置。 */
    std::wstring test_worker_release_gate_event_name_;
    /* 仅 gated gate-open cutpoint：SetEvent 后、Host 首次 connect 前暂停；
     * 用于验证 WorkerStartArmed 的跨 epoch 接管，生产配置永不设置。 */
    std::wstring test_worker_post_release_barrier_event_name_;
    std::wstring test_worker_post_release_ready_event_name_;
    /* 仅 partial initial READY 隔离故障注入；正式配置永不设置。 */
    std::wstring test_worker_initial_ready_barrier_event_name_;
    std::wstring test_worker_initial_ready_release_event_name_;
    std::wstring test_temporary_launch_ready_event_;
    std::wstring test_temporary_launch_release_event_;
    /* 仅 formal SCM synthetic Worker：Host stop 前唤醒 child 的同 Session 事件。 */
    HANDLE test_worker_exit_event_ = nullptr;
    bool persistent_mount_catalog_ready_ = false;
    bool resource_ledger_loaded_ = false;
    bool store_ledger_loaded_ = false;
    bool store_domain_ledger_loaded_ = false;
    bool machine_store_root_ready_ = false;
    void queue_bound_worker_launch(const fastfs_request_key &request_key) noexcept;
    bool launch_bound_worker_impl(
        const fastfs_request_key &request_key,
        std::string *error,
        bool omit_fixture_args,
        DWORD override_expected_server_pid);
    bool stop_bound_worker(
        const fastfs_request_key &request_key,
        DWORD timeout_ms = 15000,
        std::string *error = nullptr);
    void stop_bound_workers_for_service_shutdown() noexcept;
    void start_service_extensions() noexcept;
    void stop_service_extensions() noexcept;

    struct LoadedServiceExtension final {
        std::wstring dll_name;
        void *handle = nullptr;
        FastfsServiceExtStopFn stop_fn = nullptr;
        FastfsServiceExtPowerResumeFn power_resume_fn = nullptr;
    };
    std::unique_ptr<fastfs::runtime::PluginLoader> service_ext_loader_;
    std::vector<LoadedServiceExtension> service_extensions_;

    struct BoundRequestKeyLess final {
        bool operator()(const fastfs_request_key &a,
                        const fastfs_request_key &b) const noexcept
        {
            const int c = std::memcmp(
                a.client_id.bytes, b.client_id.bytes, 16);
            if (c != 0) return c < 0;
            return std::memcmp(
                a.request_id.bytes, b.request_id.bytes, 16) < 0;
        }
    };
    struct BoundWorkerRecord final {
        fastfs_mount_id mount_id{};
        fastfs_worker_id worker_id{};
        SecurityId stable_id{};
        RegistrationLease latest_registration{};
        std::wstring plan_path;
        bool stopping = false;
    };
    std::mutex bound_workers_mutex_;
    std::map<fastfs_request_key, BoundWorkerRecord, BoundRequestKeyLess>
        bound_workers_;
    std::set<fastfs_request_key, BoundRequestKeyLess>
        bound_orphan_cleanups_;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && \
    defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) && \
    defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    bool test_bound_routes_configured_ = false;
    std::wstring test_bound_carrier_fixture_root_;
#endif
};

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_HOST_H */
