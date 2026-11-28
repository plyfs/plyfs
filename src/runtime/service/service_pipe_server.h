/**
 * @file service_pipe_server.h
 *
 * FastFS Service named pipe 的 bounded 控制 server 与显式 pin section broker。
 */

#ifndef FASTFS_SERVICE_PIPE_SERVER_H
#define FASTFS_SERVICE_PIPE_SERVER_H

#include "service_lifecycle.h"
#include "service_protocol.h"
#include "service_pipe_security.h"
#include "service_security.h"
#include "service_generation_authority.h"
#include "resource_coordinator.h"
#include "service_worker_launch_queue.h"
#include "runtime/resources/shared_content_store/reservation_index_adapter.h"

#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fastfs::shared_content_store {
struct MachineStoreRoot;
class Store;
struct OwnerPinIntent;
struct OwnerPinPeerIdentity;
struct OwnerPinRecord;
enum class OwnerPinReleaseProofState;
}

namespace fastfs::security { class CarrierBootstrapNative; }

namespace fastfs::service {

class ServiceHost;
class PersistentMountCatalog;
class PersistentMountOperationJournal;
class MachineSharedGrantRegistry;
class SourceReadFixtureRoot;
struct BoundMountOperation;
struct PersistentMountOperationRecord;

class ServicePipeServer final {
public:
    explicit ServicePipeServer(ServiceLifecycle &lifecycle,
                               const std::wstring &pipe_name = {},
                               fastfs_runtime_capabilities_t capabilities =
                                   FASTFS_SERVICE_CAPABILITIES);
    ~ServicePipeServer();

    ServicePipeServer(const ServicePipeServer &) = delete;
    ServicePipeServer &operator=(const ServicePipeServer &) = delete;

    /* ServiceHost 构造完 epoch authority 后绑定；必须在 start 前调用。 */
    void bind_generation_authority(
        ServiceGenerationAuthorityRegistry *registry,
        const std::wstring &recovery_directory);
    /* ServiceHost 在 catalog 完整加载后、pipe start 前绑定。 */
    void bind_persistent_mount_catalog(PersistentMountCatalog *catalog);
    /* 最近一次 Worker/Manager 注册被拒的可读原因；只转发诊断，不参与放行。 */
    std::string last_registration_denial() const
    {
        return security_registry_->last_registration_denial();
    }
    /* 与 catalog 同生命周期；ServiceHost 校验完 .fmo 后、pipe start 前绑定。 */
    void bind_persistent_mount_operation_journal(
        PersistentMountOperationJournal *journal);
    /* ServiceHost 绑定 operation-key admission bridge；必须在 start 前完成。 */
    void bind_persistent_mount_operation_host(ServiceHost *host);
    /* Persistent operation wire remains BUSY until Host startup recovery is proved. */
    void set_persistent_mount_recovery_ready(bool ready) noexcept;

    // FA07.44：仅固定生产 pipe (`\\.\pipe\fastfs-service-v1`) 在启动期确认
    // Worker supervisor 与 CarrierBootstrapNative::open_service() 双就绪后调用。
    struct BoundTemporaryRoutesConfig final {
        std::function<void(const fastfs_request_key &)> on_bound_submit_accepted;
        std::function<void(const fastfs_request_key &)> on_bound_remove_requested;
        std::function<void(const std::string &)> on_diag_log;
    };
    bool enable_production_bound_temporary_routes(
        const BoundTemporaryRoutesConfig &config,
        std::string *error = nullptr);
    bool bound_temporary_routes_active() const noexcept;
    bool lookup_bound_operation(
        const fastfs_request_key &request_key,
        BoundMountOperation *out,
        std::string *error = nullptr) const;
    bool prepare_bound_worker_launch_session(
        const fastfs_request_key &request_key,
        const PeerIdentity &worker_peer,
        HANDLE observed_worker_process,
        std::vector<uint8_t> *canonical_plan_bytes_out,
        std::string *error = nullptr);
    bool commit_bound_worker_ready(
        const fastfs_request_key &request_key,
        const PeerIdentity &worker_peer,
        std::string *error = nullptr);
    bool mark_bound_worker_failed(
        const fastfs_request_key &request_key,
        std::string *error = nullptr);
    bool rollback_bound_worker_launch_session(
        const fastfs_request_key &request_key,
        std::string *error = nullptr);
    bool invalidate_bound_worker_launch_session(
        const fastfs_request_key &request_key,
        std::string *error = nullptr);
    bool is_bound_admission_live(
        const fastfs_request_key &request_key,
        std::string *error = nullptr) const;
    std::vector<fastfs_request_key> list_live_bound_operation_keys() const;

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    // 仅显式 Fixture 变体：唯一 test pipe、capability 开启、start 前；不安装 P。
    bool configure_test_carrier_fixture(const std::wstring &root, std::string *error = nullptr);

    // FA07.42：仅隔离测试 pipe 默认关闭受绑路由（四重门禁，不写 v1 .fmo）。
    struct TestBoundMountRoutesConfig final {
        std::wstring carrier_fixture_root;
        const SourceReadFixtureRoot *source_root = nullptr;
        std::wstring source_leaf;
        bool temporary_only = false;
        bool allow_arbitrary_source = false;
        bool auto_launch_on_submit = false;
        std::function<void(const fastfs_request_key &)> on_bound_submit_accepted;
        // FA07.43：msg 49 (REMOVE) 进入 Removing 后在无锁状态通知 ServiceHost
        // 向有界队列投递异步 Worker graceful STOP。
        std::function<void(const fastfs_request_key &)> on_bound_remove_requested;
    };
    bool configure_test_bound_mount_routes(
        const TestBoundMountRoutesConfig &config,
        std::string *error = nullptr);
    bool attach_test_bound_worker_session(
        const fastfs_request_key &request_key,
        const RegistrationLease &worker_lease,
        const PeerIdentity &worker_peer,
        HANDLE observed_worker_process = nullptr,
        std::string *error = nullptr);
    bool mark_test_bound_worker_ready(
        const fastfs_request_key &request_key,
        std::string *error = nullptr);
    bool update_test_bound_worker_observed_process(
        const fastfs_request_key &request_key,
        HANDLE observed_worker_process,
        std::string *error = nullptr);
    // FA07.43：隔离 ServiceHost + 受绑 MountWorkerHost E2E 桥接（不写 v1 .fmo）。
    bool lookup_test_bound_operation(
        const fastfs_request_key &request_key,
        BoundMountOperation *out,
        std::string *error = nullptr) const;
    bool prepare_test_bound_worker_launch_session(
        const fastfs_request_key &request_key,
        const PeerIdentity &worker_peer,
        HANDLE observed_worker_process,
        std::vector<uint8_t> *canonical_plan_bytes_out,
        std::string *error = nullptr);
    bool commit_test_bound_worker_ready(
        const fastfs_request_key &request_key,
        const PeerIdentity &worker_peer,
        std::string *error = nullptr);
    bool rollback_test_bound_worker_launch_session(
        const fastfs_request_key &request_key,
        std::string *error = nullptr);
    bool invalidate_test_bound_worker_launch_session(
        const fastfs_request_key &request_key,
        std::string *error = nullptr);
#endif
    /* 仅 ServiceHost 进程内调用，不派发 wire。pipe 启动后才可预留 queue；
     * admission 会从原始挂起态 HANDLE 重新捕获身份，再由 registry 执行 Service 身份策略。 */
    fastfs_status_t reserve_worker_launch_queue_slot(
        ServiceWorkerLaunchQueue::Reservation *reservation);
    /* Stop-handler fence: reject queued launches and signal active work without joining it. */
    void request_worker_launch_queue_stop() noexcept;
    bool admit_service_owned_worker_process(
        const fastfs_worker_id &worker_id,
        HANDLE suspended_process,
        const PeerIdentity &expected_identity,
        DWORD *error = nullptr);
    bool rollback_service_owned_worker_process_admission(
        const fastfs_worker_id &worker_id,
        const PeerIdentity &expected_identity);
    bool is_service_owned_worker_registered(
        const fastfs_worker_id &worker_id,
        const PeerIdentity &expected_identity,
        uint64_t expected_service_epoch) const;
    /* Host 内部精确核验 READY 中复制出的 registration token；不是 wire API。 */
    bool is_service_owned_worker_registration_active(
        const RegistrationLease &registration) const;
    /* 旧临时 receipt 清理：正向查询当前 mode，拒绝任何 admission/注册记录。
     * 只证明本 Service 的状态；调用方另行证明 OS 精确进程死亡。 */
    bool service_owned_worker_absent_in_current_epoch(
        const fastfs_worker_id &worker_id, uint64_t expected_epoch) const;
    /* 只供已持久记录 PID/create-time 的 Accepted launch 完成 READY/receipt；
     * 允许 Service Draining，但不放宽普通 wire/admission 的 Running 门。 */
    bool is_service_owned_worker_registration_active_for_launch_commit(
        const RegistrationLease &registration,
        DWORD *error = nullptr) const;
    /** Removing coordinator 的 Service 内部 participant 收口桥；只接受
     * 当前 epoch 的 exact Worker registration，不是 wire capability。调用者
     * 必须已经在 dispatch 锁外证明原始 Worker HANDLE 为 ExactDead。 */
    bool deactivate_service_owned_worker_participant(
        const RegistrationLease &registration,
        std::string *error = nullptr);
    /** Removing coordinator 的终态 registration 清理桥；保留
     * Service-owned mode tombstone，不恢复旧 token，也不是 wire capability。 */
    bool clear_service_owned_worker_registration_after_exit(
        const RegistrationLease &registration,
        std::string *error = nullptr);

    /* 内部失败启动清理桥：调用方先用 retained HANDLE 证明 ExactDead。
     * 精确 peer/epoch、participant/token clear 和 admission rollback 后正向查询缺席。 */
    bool clear_failed_service_owned_worker_after_exit(
        const fastfs_worker_id &worker_id, const PeerIdentity &exact_peer,
        uint64_t expected_epoch, std::string *error = nullptr);
    /** 仅固定生产 Service 可绑定受保护机器根；测试 pipe 独立走 test hook。 */
    bool bind_machine_store_owner_proof_root(
        std::shared_ptr<const fastfs::shared_content_store::MachineStoreRoot> root);
    /** Service 进程内只读查询，不是 pipe capability，也不推进 REMOVE。 */
    bool query_machine_store_owner_release_proof(
        const fastfs_runtime_id &view_id,
        const fastfs_runtime_id &client_id,
        const fastfs_runtime_id &generation_id,
        const fastfs::shared_content_store::OwnerPinPeerIdentity &expected_worker,
        fastfs::shared_content_store::OwnerPinReleaseProofState *proof_state,
        fastfs::shared_content_store::OwnerPinRecord *record = nullptr,
        std::string *error = nullptr) const;
    /** 仅 Service 内部：按精确 Store Released 证据补写 owner journal；不是 pipe capability，
     * 不执行 UNPIN/Worker STOP，也不推进 REMOVE。 */
    bool complete_machine_store_owner_release_journal(
        const fastfs_runtime_id &view_id,
        const fastfs_runtime_id &client_id,
        const fastfs_runtime_id &generation_id,
        const fastfs::shared_content_store::OwnerPinPeerIdentity &expected_worker,
        fastfs::shared_content_store::OwnerPinReleaseProofState *proof_state,
        fastfs::shared_content_store::OwnerPinRecord *record = nullptr,
        std::string *error = nullptr) const;
    /** Service 内部 REMOVE provider：只使用本 Service 持有的受保护根与
     * reservation authority，并要求原始 Worker HANDLE。不是 pipe capability；
     * 调用者仍须在 dispatch 锁外完成 Removing cross-bind、participant/registration
     * revoke，并由唯一 coordinator 串行化 REMOVE 与 stop drain。 */
    bool release_machine_store_owner_pin_after_verified_worker_exit(
        HANDLE original_worker_process,
        const fastfs::shared_content_store::OwnerPinIntent &expected_intent,
        fastfs::shared_content_store::OwnerPinReleaseProofState *proof_state,
        fastfs::shared_content_store::OwnerPinRecord *record = nullptr,
        std::string *error = nullptr);
    /** Service 内部 REMOVE grant fence：先阻止新 claim；不注册 wire route。 */
    bool revoke_machine_shared_grant_for_removal(
        const PersistentMountOperationRecord &operation,
        std::string *error = nullptr);
    /** 仅在 exact OwnerPin/Worker fence 后删除 Revoking grant；幂等确认缺失记录。 */
    bool remove_machine_shared_grant_after_owner_fence(
        const PersistentMountOperationRecord &operation,
        std::string *error = nullptr);

    bool start();
    /* 返回前等待 accept loop 已提交首个 ConnectNamedPipe；这只证明 listener
     * 可接收连接，不代表任何 client 已认证或注册。 */
    bool wait_until_listening(DWORD timeout_ms,
                             DWORD *error = nullptr) noexcept;
    void stop();
    bool running() const noexcept { return running_.load(); }
    DWORD last_platform_error() const noexcept { return last_error_.load(); }
    /* 仅允许在 start 前配置；未配置的 category 保持 hard=0 并 fail closed。 */
    bool set_resource_limit(ResourceCategory category,
                            uint64_t soft_bytes,
                            uint64_t hard_bytes);
    bool load_resource_configuration(const std::wstring &path,
                                     bool *present = nullptr,
                                     std::string *error = nullptr);
    bool load_resource_ledger(const std::wstring &path,
                              std::string *error = nullptr);
    bool flush_resource_ledger(std::string *error = nullptr) const;
    bool load_store_ledger(const std::wstring &path,
                           std::string *error = nullptr);
    bool flush_store_ledger(std::string *error = nullptr) const;
    bool load_store_domain_ledger(const std::wstring &path,
                                  std::string *error = nullptr);
    bool flush_store_domain_ledger(std::string *error = nullptr) const;
    /** 仅隔离测试 Service 使用；固定生产 pipe 不接受路径注入。 */
    bool configure_test_machine_store_parent(const std::wstring &parent,
                                             std::string *error = nullptr);
    /** 仅测试 Service 可选：在 test pipe + 隔离 Store 下创建 Global test section。 */
    bool configure_test_global_section_handoff(
        std::string *error = nullptr);
    bool store_domain_ledger_present() const noexcept
    {
        return store_domain_registry_.persistent_ledger_present();
    }
    void fence_resource_control() noexcept;
    uint64_t service_epoch() const noexcept
    {
        return security_registry_->service_epoch();
    }

private:
    friend class ServiceHost;

    ServiceWorkerLaunchQueue &worker_launch_queue() noexcept
    {
        return worker_launch_queue_;
    }
    const std::wstring &configured_pipe_name() const noexcept
    {
        return pipe_name_;
    }

    void run();
    bool restore_persistent_worker_modes();
    void serve_client(HANDLE pipe, PeerIdentity initial_identity) noexcept;
    void release_client_pipe(HANDLE pipe) noexcept;
    bool create_and_connect(HANDLE *out_pipe);
    bool process_client(HANDLE pipe, const PeerIdentity &initial_identity);
    bool send_reply(HANDLE pipe,
                    const fastfs_ipc_frame_header &request,
                    fastfs_status_t status);
    bool send_registration_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_registration_reply &reply);
    bool send_generation_lease_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_generation_lease_reply &reply);
    bool send_budget_reservation_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_budget_reservation_reply &reply);
    bool send_budget_ack_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_budget_ack_reply &reply);
    bool send_budget_pressure_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_budget_pressure_reply &reply);
    bool send_store_reserve_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_store_reserve_reply &reply);
    bool send_store_lookup_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_store_lookup_reply &reply);
    bool send_store_builder_lease_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_store_builder_lease_reply &reply);
    bool send_store_operation_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_store_operation_reply &reply);
    bool send_store_pin_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_store_pin_reply &reply);
    bool send_store_open_section_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const std::vector<uint8_t> &payload);
    bool send_store_close_section_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_store_close_section_reply &reply);
    bool send_store_import_raw_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const std::vector<uint8_t> &payload);
    bool send_machine_shared_prepare_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_machine_shared_prepare_reply &reply);
    bool send_store_maintenance_plan_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const std::vector<uint8_t> &payload);
    bool send_store_maintenance_report_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_store_maintenance_report_reply &reply);
    bool send_persistent_mount_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_persistent_mount_reply &reply);
    bool send_persistent_mount_operation_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_persistent_mount_operation_reply &reply);

    bool send_persistent_mount_operation_terminal_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_service_persistent_mount_operation_terminal_reply &reply);
    bool send_raw_framed_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        fastfs_status_t status,
        const std::vector<uint8_t> &payload);

    static bool read_exact(HANDLE pipe,
                           HANDLE stop_event,
                           void *buffer,
                           size_t size);
    static bool write_exact(HANDLE pipe,
                            HANDLE stop_event,
                            const void *buffer,
                            size_t size);

    ServiceLifecycle &lifecycle_;
    std::wstring pipe_name_;
    /* 进程内配置只能缩小已实现能力；wire 客户端不能改变此值。 */
    fastfs_runtime_capabilities_t capabilities_;
    std::atomic<bool> running_{false};
    std::atomic<DWORD> last_error_{ERROR_SUCCESS};
    std::atomic<bool> persistent_mount_recovery_ready_{false};
    mutable std::mutex thread_mutex_;
    std::thread thread_;
    HANDLE listener_ready_event_ = nullptr;
    mutable std::mutex handles_mutex_;
    HANDLE listen_pipe_ = nullptr;
    mutable std::mutex clients_mutex_;
    std::condition_variable clients_drained_;
    std::vector<HANDLE> active_client_pipes_;
    size_t active_client_count_ = 0;
    /* 多连接保留各自 section handoff 状态；共享 Service 状态仍按请求串行派发。 */
    std::mutex dispatch_mutex_;
    std::unique_ptr<fastfs::security::CarrierBootstrapNative> carrier_bootstrap_;
    bool carrier_fixture_ = false;
    std::shared_ptr<ServiceSecurityRegistry> security_registry_;
    ServiceWorkerLaunchQueue worker_launch_queue_;
    StoreDomainRegistry store_domain_registry_;
    fastfs::shared_content_store::ReservationIndexAdapter store_authority_;
    std::shared_ptr<const fastfs::shared_content_store::MachineStoreRoot>
        machine_store_owner_proof_root_;
    std::shared_ptr<fastfs::shared_content_store::MachineStoreRoot>
        test_machine_store_root_;
    std::unique_ptr<fastfs::shared_content_store::Store> test_machine_store_;
    std::unique_ptr<MachineSharedGrantRegistry>
        machine_shared_grant_registry_;
    bool test_global_section_handoff_ = false;
    ResourceCoordinator resource_coordinator_;
    ServiceGenerationAuthorityRegistry *authority_registry_ = nullptr;
    std::wstring authority_recovery_directory_;
    PersistentMountCatalog *persistent_mount_catalog_ = nullptr;
    PersistentMountOperationJournal *persistent_mount_operation_journal_ = nullptr;
    ServiceHost *persistent_mount_operation_host_ = nullptr;
    struct BoundRoutesState;
    std::unique_ptr<BoundRoutesState> bound_routes_;
};

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_PIPE_SERVER_H */
