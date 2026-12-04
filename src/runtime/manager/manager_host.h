/**
 * @file manager_host.h
 *
 * FA05-I00 per-user Manager public named-pipe Host。
 */

#ifndef FASTFS_MANAGER_HOST_H
#define FASTFS_MANAGER_HOST_H

#include "manager_instance.h"
#include "manager_protocol.h"
#include "manager_open_mount_codec.h"
#include "manager_mount_state.h"
#include "manager_mount_request_journal.h"
#include "manager_run_ledger.h"
#include "manager_registry_policy.h"
#include "manager_runtime.h"
#include "manager_service_client.h"
#include "worker_control_owner.h"

#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fastfs::manager {

class ManagerCarrierBroker;
class ManagerCarrierLeafLeases;

enum class ManagerExitCode : int {
    Success = 0,
    Usage = 2,
    StartFailed = 3,
    ProtocolFailed = 4
};

/*
 * FA06.09：显式 MOUNT 与 OPEN 对 live lease/journal authority 的只读消费判定。
 * 只决定"回放 / 冲突 / 占用不明 / 无 authority"，不发布新记录、不创建目录、
 * 不改写现场，也不代表 READY、受理或恢复完成。
 */
enum class ManagerMountRequestAuthorityDecision : uint32_t {
    /* 无 authority 覆盖：交给既有 dispatch（行为不变）。 */
    NotCovered = 0,
    /* 同 key / 同消息类型 / 原始 payload 逐字节相同，且 identity 重验通过。 */
    Replay = 1,
    /* 同 key 跨类型、payload 改变，或不同 key 命中同一占用路径。 */
    AlreadyExists = 2,
    /* 有覆盖但 identity 不确定、占用不明或恢复未完成；fail closed。 */
    Busy = 3
};

class ManagerHost final {
public:
    explicit ManagerHost(
        const std::wstring &service_pipe_name = FASTFS_SERVICE_PIPE_NAME,
        fastfs_runtime_capabilities_t capabilities =
            FASTFS_MANAGER_CAPABILITIES,
        const std::wstring &instance_namespace_suffix = std::wstring(),
        const std::wstring &worker_runtime_directory = std::wstring());
    ~ManagerHost();

    ManagerHost(const ManagerHost &) = delete;
    ManagerHost &operator=(const ManagerHost &) = delete;

    bool start();
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    bool configure_test_carrier_fixture(const std::wstring &root,
                                        std::string *error = nullptr);
#endif
    /*
     * Service epoch 变化后，在不重启 Manager 进程的情况下重新取得
     * registration lease。旧 lease 会被废弃；失败时 Host 保持
     * fail-closed（registration_valid=false），调用方可稍后重试。
     */
    bool rebind_service_registration(
        uint32_t timeout_ms = 1000,
        std::string *error = nullptr);
    bool request_stop();
    void wait_for_stop() const;
    void stop();

    struct CanonicalSourceIdentity final {
        bool valid = false;
        DWORD volume_serial = 0;
        DWORD file_index_high = 0;
        DWORD file_index_low = 0;
        DWORD file_size_high = 0;
        DWORD file_size_low = 0;
        DWORD mtime_high = 0;
        DWORD mtime_low = 0;
        std::wstring fragment;
    };

    bool running() const noexcept { return running_.load(); }
    uint32_t state() const noexcept { return state_.load(); }
    DWORD last_platform_error() const noexcept { return last_error_.load(); }
    HANDLE stop_event() const noexcept { return stop_event_; }
    const ManagerInstance &instance() const noexcept { return instance_; }
    ManagerRegistrationLease registration() const;
    const ManagerRuntimePaths &runtime_paths() const noexcept
    {
        return runtime_paths_;
    }
    const std::vector<ManagerMountRecord> &mount_records() const noexcept
    {
        return mount_records_;
    }
    /* 仅用于诊断/专项测试：已创建的 per-session watcher 数量。 */
    size_t reconnect_watcher_count() const noexcept
    {
        std::lock_guard<std::mutex> lock(thread_mutex_);
        return reconnect_watcher_threads_.size();
    }
    /*
     * 仅用于诊断/专项测试：启动恢复门禁安装的 live 租约条目数。
     * 0 条既可能是"恢复成功但无记录"，也可能是"尚未启动"；调用方须先确认
     * running()/state，不能把计数当成 READY 或受理证明。
     */
    size_t mount_request_lease_count() const noexcept;
    std::wstring pipe_name() const;

    /*
     * FA06.09 仅用于诊断/专项测试：无副作用地求值一次 MOUNT/OPEN 对 live
     * authority 的消费判定。message_type 使用 FASTFS_MANAGER_MESSAGE_*；
     * mount_point 传空表示请求不携带客户端路径（OPEN）。结果不能当成受理、
     * READY、发布或恢复完成证明。
     */
    ManagerMountRequestAuthorityDecision mount_request_authority_decision_for_test(
        uint32_t message_type,
        const fastfs_request_key &key,
        const std::wstring &mount_point,
        const std::vector<uint8_t> &payload) const;

    /*
     * FA06.16 仅用于专项测试：登记一次受理事实（Service 分配的 revision 与 epoch）。
     *
     * 生产路径由发布腿在 Service 受理后自动登记；本入口只为在没有 Service 的隔离
     * 夹具里构造"revision 可比对"的终态判定/重放场景，不改变任何占用或释放语义。
     */
    void record_admitted_operation_for_test(const fastfs_request_key &key,
                                            uint64_t accepted_revision,
                                            uint64_t service_epoch);

    /*
     * FA06.12：把一个已终止的占用写成终态处置事实。
     *
     * 前置条件（缺一不可）：释放证明五项齐全、占用仍在 live registry、租约已迁移到
     * ReleasePending 并成功释放（目录仍被精确 identity 保护）。顺序是"先释放内存占用、
     * 再落盘终态事实"：中途崩溃只会让占用保守地重新恢复为 Reserved，不会 falsely 宣称
     * 已释放。终态事实落盘后该 key 不再占用路径，但同 key 的原始请求事实仍然保留：
     * 同 payload 重放返回 BUSY，改 payload 返回 ALREADY_EXISTS。
     *
     * 本方法不判定 Worker/Service 终态；事实来源由调用方（终态决策腿）提供。
     */
    /*
     * 发布腿第 1 步（预留）：在 Manager 的自动根下预留一个 carrier leaf，
     * 返回**准入时**捕获的目录 identity。幂等：同一 (mount, request key)
     * 重复调用返回 replayed=true 与同一目录。
     *
     * 调用方必须在构造 definition **之前**调用：否则 identity 只能退化为
     * 现采值，现采只描述"此刻的目录"，会掩盖预留之后发生的替换。
     */
    fastfs_status_t reserve_publish_mount_point(
        const fastfs_mount_id &mount,
        const fastfs_request_key &key,
        const std::vector<std::wstring> &excluded_paths,
        MountPointLeaseSnapshot *out,
        bool *replayed,
        std::string *error);

    bool retire_mount_request(const fastfs_mount_id &mount,
                              const fastfs_request_key &key,
                              const MountPointReleaseProof &proof,
                              std::string *error);
    size_t mount_request_retirement_count() const noexcept;

    /*
     * FA06.15：OPEN 自动根流程的发布腿（预留 → 构造 definition → 入账 → 提交）。
     * 只处理"无 authority 覆盖"的 OPEN；已被覆盖的请求由消费门禁先给出 typed 拒绝。
     * 详见实现处与 CONTRACT-01 §3.1 的顺序约束。
     */
    void publish_open_mount(const OpenMountRequest &open_request,
                             const std::vector<uint8_t> &open_payload,
                             OpenMountReply *reply);

    /*
     * FA06.16：终态决策腿。
     *
     * 读回 Service 的逐 operation 终态投影 → 按 CONTRACT-02 §7 判定 → 满足充要条件时
     * 释放占用并落盘终态处置事实。任一证据缺失都**保留占用**（不猜成功）。
     *
     * projection 非空表示调用方已经读回投影（例如 OPERATION_STATUS 路径），
     * 此时不再重复查询；为空则本方法自行查询一次。
     *
     * observed_revision 是调用方同一次 Service 回复里看到的 operation revision
     * （STATUS/REMOVE 回复的 journal_revision），0 表示没有同期观察。
     *
     * 返回 true 表示占用已被退役（终态事实已落盘）；false 表示保留占用，
     * reason 给出稳定的原因文本。
     */
    bool try_retire_mount_request_if_terminal(
        const fastfs_request_key &key,
        const fastfs_service_persistent_mount_operation_terminal_reply *projection,
        uint64_t observed_revision,
        std::string *reason);

    /*
     * FA06.16：从未受理的占用退役。
     *
     * Service 侧查无该 request key 的 operation（明确答复 NOT_FOUND），说明从未有
     * frontend/Worker/owner/claim 启动过 → 五项释放证明平凡成立 → 可直接退役。
     * 查询不成立（Service 不可达、答复不是 NOT_FOUND、epoch 已变）则保留占用。
     */
    bool retire_unaccepted_mount_request(const fastfs_request_key &key,
                                         std::string *reason);

private:
    bool replay_open_mount(const OpenMountRequest &open_request,
                           const std::vector<uint8_t> &open_payload,
                           OpenMountReply *reply);
    /*
     * FA06.16：受理事实（内存态）。
     *
     * 记录 Service 受理本次 operation 时分配的 revision 与当时的 Service epoch，
     * 供终态决策腿与 OPEN 重放比对；本表由发布腿及 FA06.17 受理事实恢复填充。
     * 缺少可比对的基线时按合同保留占用（BUSY），不猜测。
     */
    struct AdmittedMountOperation final {
        fastfs_request_key request_key{};
        uint64_t accepted_revision = 0;
        uint64_t service_epoch = 0;
        bool accepted = false; // Service 已受理
        bool rejected = false; // Service 明确拒绝（从未受理）
    };
    /*
     * FA06.17：落盘受理事实（准入期 revision 基线）。
     * 发布失败不改变调用方的应答语义：内存态基线仍然有效，只是重启后不可比对
     * → 终态腿按合同保留占用。
     */
    void publish_acceptance_fact(const fastfs_mount_id &mount,
                                  const fastfs_request_key &key,
                                  const std::wstring &path,
                                  const MountDirectoryIdentity &directory,
                                  MountRequestAcceptanceDisposition disposition,
                                  uint64_t accepted_revision,
                                  uint64_t service_epoch);
    /* 受理事实登记与查询（内存态，见 AdmittedMountOperation）。 */
    void record_admitted_operation(const fastfs_request_key &key,
                                   uint64_t accepted_revision,
                                   uint64_t service_epoch,
                                   bool accepted);
    bool find_admitted_operation(const fastfs_request_key &key,
                                 AdmittedMountOperation *out) const;
    struct MountRuntime;
    struct MountStopResult;

    enum class MountStopReason : uint32_t {
        None = 0,
        ExplicitUnmount = 1,
        BootstrapFailure = 2,
        MonitorFailure = 3,
        ManagerStop = 4
    };

    enum class MountStopPhase : uint32_t {
        None = 0,
        Queued = 1,
        Running = 2,
        Complete = 3
    };

    enum class MountStopOutcome : uint32_t {
        GracefulStopped = 1,
        ForcedTerminated = 2,
        AlreadyDead = 3,
        Failed = 4
    };

    void run();
    bool start_reconnect_watchers();
    /* FA06.07：公开 pipe/READY 前的整表 Reserved 恢复门禁与 live registry 安装。 */
    bool install_mount_request_recovery(std::string *error);
    void clear_mount_request_recovery();
    bool restore_active_mount(
        const ManagerMountRecord &record,
        std::shared_ptr<MountRuntime> *out_mount);
    void run_reconnect_watcher(
        ManagerMountRecord record,
        std::shared_ptr<MountRuntime> active_mount = nullptr);
    bool create_and_connect(HANDLE *out_pipe);
    bool process_client(HANDLE pipe);
    bool write_state(uint32_t state);
    ManagerRegistrationLease registration_snapshot() const;
    bool refresh_mount_state(std::string *error);
    bool send_reply(HANDLE pipe,
                    const fastfs_ipc_frame_header &request,
                    const fastfs_manager_reply &reply);
    bool send_payload_reply(HANDLE pipe,
                            const fastfs_ipc_frame_header &request,
                            const void *payload,
                            size_t payload_size,
                            bool error);
    bool send_mount_status_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_manager_mount_control_request &control_request);
    bool send_operation_status_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_manager_operation_status_request &status_request);
    bool send_operation_cancel_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_manager_operation_cancel_request &cancel_request);
    bool send_mount_unmount_reply(
        HANDLE pipe,
        const fastfs_ipc_frame_header &request,
        const fastfs_manager_mount_control_request &control_request);
    bool send_mount_list_reply(HANDLE pipe,
                               const fastfs_ipc_frame_header &request);
    bool send_run_reply(HANDLE pipe,
                        const fastfs_ipc_frame_header &request,
                        const fastfs_process_run_request &run_request,
                        const std::vector<uint8_t> &payload);
    bool build_worker_run_payload(
        const fastfs_process_run_request &request,
        const std::vector<uint8_t> &public_payload,
        const fastfs_worker_status &status,
        std::vector<uint8_t> *worker_payload) const;
    bool start_mount_worker(
        HANDLE requester_pipe,
        const fastfs_manager_mount_request &request,
        const std::vector<uint8_t> &payload,
        fastfs_manager_mount_reply *reply);
    bool start_local_mount_worker(
        HANDLE requester_pipe,
        const fastfs_manager_mount_request &request,
        const std::vector<uint8_t> &payload,
        const fastfs_mount_id *fixed_mount_id,
        const fastfs_mount_directory_identity_v1 *fixed_directory_identity,
        const std::wstring &user_mount_dir,
        bool temporary_session,
        fastfs_manager_mount_reply *reply,
        bool user_persistent = false);
    /*
     * FA06.09：显式 MOUNT / OPEN 共用的 authority 消费门禁。只读查表并重验
     * identity；不发布、不创建、不修改磁盘记录。mount_point 仅在请求携带
     * 可规范化的客户端路径时非空。
     */
    ManagerMountRequestAuthorityDecision decide_mount_request_authority(
        uint32_t message_type,
        const fastfs_request_key &key,
        const std::wstring *mount_point,
        const std::vector<uint8_t> &payload,
        std::string *error) const;
    std::wstring worker_executable_path() const;
    fastfs_manager_mount_reply snapshot_mount_reply(
        const std::shared_ptr<MountRuntime> &mount) const;
    bool claim_is_current(const std::shared_ptr<MountRuntime> &mount) const;
    bool reconnect_mount_worker(const std::shared_ptr<MountRuntime> &mount);
    void monitor_mount_worker(const std::shared_ptr<MountRuntime> &mount);
    /* P1-2：bootstrap 后台推进；monitor 只发布事实并提交停止任务。 */
    bool promote_ready_mount(const std::shared_ptr<MountRuntime> &mount,
                             const fastfs_worker_status &status);
    MountStopResult shutdown_worker_process(
        const std::shared_ptr<MountRuntime> &mount);
    void reclaim_mount_worker(const std::shared_ptr<MountRuntime> &mount);
    bool submit_mount_stop(const std::shared_ptr<MountRuntime> &mount,
                           MountStopReason reason,
                           bool wait_for_completion,
                           bool mark_explicit_unmount = false);
    bool start_mount_lifecycle();
    void run_mount_lifecycle();
    void stop_mount_lifecycle();
    void perform_mount_stop(const std::shared_ptr<MountRuntime> &mount);
    void stop_mount_workers();
    void stop_service_temporary_mounts();

    struct BoundTemporaryOperationRecord final {
        BoundOperationRef ref;
        uint64_t service_epoch = 0;
        std::wstring leaf_path;
        MountDirectoryIdentity leaf_identity;
        CanonicalSourceIdentity source_identity;
    };
    struct MountMetadataEntry final {
        std::string mount_id_hex;
        std::string request_key_hex;
        std::string source_utf8;
        std::string mount_point_utf8;
        std::string lifetime; // "temporary" or "persistent"
        uint32_t state = FASTFS_MOUNT_STATE_STARTING;
    };
    struct OpenKeyAlias final {
        fastfs_request_key alias_key{};
        fastfs_request_key target_key{};
        fastfs_mount_id target_mount_id{};
    };
    void record_mount_metadata(const fastfs_mount_id &mount_id,
                               const fastfs_request_key &key,
                               const std::string &source_utf8,
                               const std::string &mount_point_utf8,
                               bool persistent,
                               uint32_t state);
    void update_mount_metadata_state(const fastfs_mount_id &mount_id,
                                     uint32_t state);
    void remove_mount_metadata(const fastfs_mount_id &mount_id);
    void load_mount_metadata_store();
    void save_mount_metadata_store_locked() const;
    void write_active_mounts_snapshot(
        const std::vector<fastfs_manager_mount_record> *authoritative_records = nullptr);
    void sweep_orphan_user_mount_dirs();
    void sweep_orphan_carrier_mount_dirs();
    void queue_pending_retired_leaf_cleanup(const std::wstring &expected_parent,
                                            const std::wstring &leaf_path);
    void flush_pending_retired_leaf_cleanups(bool require_exclusive_probe);
    bool try_reuse_active_temporary_open(const std::wstring &wide_source,
                                         const fastfs_request_key &caller_key,
                                         OpenMountReply *reply);
    void save_user_persistent_mount(const fastfs_mount_id &mount_id,
                                    const fastfs_request_key &key,
                                    const std::string &source_utf8,
                                    const std::string &mount_point_utf8,
                                    uint32_t frontend,
                                    uint64_t flags);
    void remove_user_persistent_mount(const fastfs_mount_id &mount_id);
    void restore_user_persistent_mounts();
    void ensure_manager_autostart_registered();
    bool ensure_bound_carrier_ready(uint32_t timeout_ms, std::string *error);
    bool find_bound_temporary_operation(const fastfs_request_key &key,
                                        BoundTemporaryOperationRecord *out) const;
    bool find_bound_temporary_operation_by_mount(const fastfs_mount_id &mount_id,
                                                 BoundTemporaryOperationRecord *out) const;

    static bool read_exact(HANDLE pipe,
                           HANDLE stop_event,
                           void *buffer,
                           size_t size);
    static bool write_exact(HANDLE pipe,
                            HANDLE stop_event,
                            const void *buffer,
                            size_t size);
    static bool write_exact_until(HANDLE pipe,
                                  const void *buffer,
                                  size_t size,
                                  ULONGLONG deadline_ms);

    ManagerInstance instance_;
    /* 仅本 Manager 受理的临时 operation；不保存持久恢复配置或 Worker HANDLE。 */
    std::vector<fastfs_request_key> service_temporary_operations_;
    std::vector<BoundTemporaryOperationRecord> bound_temporary_operations_;
    fastfs_manager_id carrier_broker_manager_id_{};
    uint64_t carrier_broker_epoch_ = 0;
    std::unique_ptr<ManagerCarrierLeafLeases> carrier_leaf_leases_;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    std::wstring test_carrier_fixture_root_;
#endif
    /*
     * FA06.07：启动门禁恢复出的唯一原始请求/Reserved 租约 authority。
     * 只在 start() 成功安装一次、stop()/启动中止时整体销毁；显式 MOUNT 与
     * OPEN 入口共用这份表，不得各自复制或分叉（本次先安装，本票不开放受理）。
     */
    mutable std::mutex mount_request_mutex_;
    std::vector<ManagerMountRequestRecord> mount_request_records_;
    // FA06.12：终态处置事实；已退役的 key 不再占用路径，但原始请求事实仍保留。
    std::vector<MountRequestRetirement> mount_request_retirements_;
    std::unique_ptr<MountPointLeaseRegistry> mount_point_leases_;
    /* FA06.16：受理事实（内存态）；供终态判定/重放，结构定义见下方私有段。 */
    std::vector<AdmittedMountOperation> admitted_mount_operations_;
    /* 默认使用正式 Service pipe；可注入隔离 pipe 以验证注册失败的 fail-closed 语义。 */
    std::wstring service_pipe_name_;
    /* 非空时创建独立命名空间；用于同用户隔离 Manager 集成测试。 */
    std::wstring instance_namespace_suffix_;
    /* 可选隔离 Worker runtime，仅测试 ManagerHost 注入；产品默认空。 */
    std::wstring worker_runtime_directory_;
    /* Test hosts may inject an additional capability; product main uses default. */
    fastfs_runtime_capabilities_t capabilities_ = FASTFS_MANAGER_CAPABILITIES;
    ManagerRuntimePaths runtime_paths_;
    mutable std::mutex metadata_mutex_;
    std::vector<MountMetadataEntry> mount_metadata_;
    std::vector<OpenKeyAlias> open_key_aliases_;
    std::thread user_persistent_restore_thread_;
    ManagerRegistrationLease registration_;
    fastfs_status_t registration_status_ = FASTFS_STATUS_IO;
    mutable std::mutex registration_mutex_;
    mutable std::mutex registration_rebind_mutex_;
    HANDLE stop_event_ = nullptr;
    std::atomic<bool> running_{false};
    std::atomic<uint32_t> state_{FASTFS_MANAGER_STATE_STOPPED};
    std::atomic<DWORD> last_error_{ERROR_SUCCESS};
    mutable std::mutex thread_mutex_;
    std::thread thread_;
    std::vector<std::thread> reconnect_watcher_threads_;
    std::vector<ManagerMountRecord> mount_records_;
    mutable std::mutex handles_mutex_;
    HANDLE listen_pipe_ = nullptr;
    HANDLE client_pipe_ = nullptr;
    mutable std::mutex mount_mutex_;
    std::vector<std::shared_ptr<MountRuntime>> mount_workers_;
    mutable std::mutex lifecycle_mutex_;
    std::condition_variable lifecycle_cv_;
    std::deque<std::shared_ptr<MountRuntime>> lifecycle_queue_;
    std::thread lifecycle_thread_;
    bool lifecycle_accepting_ = false;
    bool lifecycle_stopping_ = false;
    std::atomic<uint64_t> terminal_sequence_{0};
    struct PendingLeafCleanup {
        std::wstring expected_parent;
        std::wstring leaf_path;
    };
    mutable std::mutex pending_leaf_cleanup_mutex_;
    std::vector<PendingLeafCleanup> pending_retired_leaf_cleanups_;
};

bool remove_retired_carrier_mount_dir(const std::wstring &expected_parent,
                                      const std::wstring &target_dir,
                                      bool allow_acl_unlock = true,
                                      bool require_exclusive_probe = false);

} // namespace fastfs::manager

#endif /* FASTFS_MANAGER_HOST_H */
