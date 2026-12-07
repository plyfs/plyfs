/**
 * @file mount_worker.h
 *
 * FA04-I00/I01 Mount Worker Host 的 Windows 进程边界与 Ready gate。
 */

#ifndef FASTFS_MOUNT_WORKER_H
#define FASTFS_MOUNT_WORKER_H

#include "mount_plan_codec.h"
#include "mount_worker_budget_state.h"
#include "normal_process_control_owner.h"
#include "normal_process_owner.h"
#include "service_owned_frontend_policy.h"
#include "worker_session.h"

#include "../mount_plan/format_probe.h"
#include "../plugin/plugin_loader.h"
#include "../view_generation/view_generation.h"
#include "runtime/resources/shared_content_store/service_store_client.h"
#include "../../vfsbridge/vfsbridge.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fastfs::worker {

struct MountWorkerConfig final {
    std::wstring plan_path;
    std::wstring control_pipe_name;
    std::wstring service_pipe_name;
    /* 非空时固定使用调用方提供的机器级/隔离 runtime root。 */
    std::wstring runtime_root;
    uint32_t connect_timeout_ms = 3000;
    /* 前端挂载就绪等待超时（0 表示至少 15000ms，与短管道连接超时解耦）。 */
    uint32_t frontend_ready_timeout_ms = 0;
    /* 由 Service supervisor 显式标记；启用受限的镜像/loader 准入策略。 */
    bool service_owned = false;
    /* 仅当启动方已经证明当前 token 是 Service SID provider 时设置；
     * 与 service_owned 分离，隔离 current-user Worker 仍使用固定 provider。 */
    bool service_owned_provider = false;
    /* 仅可由管理员可写的系统级 config.toml [security] allow_unsigned_driver_dll 启用。 */
    bool allow_unsigned_driver_dll = false;
    /* JobPinnedGateV1：仅由受信 Service supervisor 以继承句柄传入；
     * 两者必须成对出现。Worker 在 start() 读 plan/source/session 之前等待
     * start gate，并在整个生命周期保留 query-only Job pin。 */
    HANDLE start_gate_handle = nullptr;
    HANDLE job_pin_handle = nullptr;
#if defined(FASTFS_TEST_INITIAL_READY_BARRIER)
    /* 仅隔离故障注入 Worker：在首个 PLAN_ACCEPTED STATUS 后暂停，
     * 由测试 Host 显式释放；正式 fastfs-mount 不编译此 seam。 */
    std::wstring initial_ready_barrier_event_name;
    std::wstring initial_ready_release_event_name;
#endif
#if defined(FASTFS_TEST_BOUND_MOUNT_WORKER)
    /* FA07.43：仅隔离受绑测试 Worker 传入测试载体根与预期 Service 进程标识；
     * 正式 fastfs-mount 不编译此测试配置字段。 */
    std::wstring bound_carrier_fixture_root;
    DWORD bound_expected_server_pid = 0;
    uint64_t bound_expected_server_creation_time = 0;
#endif
};

struct WorkerRegistrationLease final {
    fastfs_worker_id worker_id{};
    uint64_t service_epoch = 0;
    uint64_t generation_fencing_revision = 0;
    fastfs_runtime_id registration_token{};
    fastfs_runtime_id generation_lease_id{};
    bool generation_lease_valid = false;
    bool valid = false;
};

/// verified snapshot 构建结果对本次挂载的处置方式。
enum class ViewGenerationOutcome {
    /// 构建成功：交付 descriptor 与 view identity。
    kDeliver,
    /// 该 source 不具备 verified snapshot 能力，且调用方没有要求
    /// descriptor 级能力：回退到 capability=0 的旧 READY。
    kFallbackLegacy,
    /// strict source 失效 / IO 失败，或调用方明确要求了 descriptor 级能力：
    /// fail closed，不得发布未经验证的 READY。
    kFailClosed,
};

/// 判定 verified snapshot 构建结果应如何处置。
///
/// 关键区分：`Status::Unsupported` 表示"该 source 不具备 verified snapshot
/// 能力"（例如没有 snapshot evidence 的 NTFS 目录 / DwarFS / Archive 源），
/// 与"strict source 已建立但当前失效"（AccessDenied）不是一回事。只有前者
/// 且调用方未要求 descriptor 级能力时才允许回退。
inline ViewGenerationOutcome classify_view_generation_outcome(
    fastfs::view_generation::Status build_status,
    fastfs_runtime_capabilities_t required_capabilities)
{
    using fastfs::view_generation::Status;
    if (build_status == Status::Ok) return ViewGenerationOutcome::kDeliver;
    const bool caller_requires_descriptor =
        (required_capabilities &
         (FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR |
          FASTFS_RUNTIME_CAP_PROCESS_PLAN)) != 0;
    if (build_status == Status::Unsupported && !caller_requires_descriptor)
        return ViewGenerationOutcome::kFallbackLegacy;
    return ViewGenerationOutcome::kFailClosed;
}

class MountWorkerHost final {
public:
    MountWorkerHost();
    ~MountWorkerHost();

    MountWorkerHost(const MountWorkerHost &) = delete;
    MountWorkerHost &operator=(const MountWorkerHost &) = delete;

    /* 同步完成 plan 校验、私有 pipe 建立和 Worker registration。 */
    fastfs_status_t start(const MountWorkerConfig &config);

    /* 处理父进程的 bounded stop/reconnect/ping 命令，直到停止或失败。 */
    bool run();

    uint32_t state() const noexcept { return state_; }
    fastfs_status_t last_status() const noexcept { return last_status_; }
    const MountWorkerPlan &plan() const noexcept { return plan_; }
    const WorkerRegistrationLease &registration() const noexcept
    {
        return registration_;
    }
    bool generation_lease_valid() const noexcept
    {
        return registration_.generation_lease_valid;
    }
    const BackendPlan &backend_plan() const noexcept { return backend_plan_; }
    const char *frontend_name() const noexcept;
    uint64_t mount_flags() const noexcept { return plan_.flags; }

private:
    enum class ControlReadResult : uint32_t {
        FrameReceived = 0,
        Disconnected = 1,
        ProtocolError = 2
    };

    bool connect_control_pipe();
    bool reconnect_control_pipe();
    bool complete_control_reconnect();
    bool connect_service_and_register(
        fastfs_status_t *status,
        const WorkerRegistrationLease *previous_registration = nullptr);
    bool acquire_generation_authority(fastfs_status_t *status);
    void release_generation_authority() noexcept;
    bool reserve_budget(const fastfs_worker_descriptor_ref &descriptor,
                        fastfs_status_t *status);
    bool commit_budget(fastfs_status_t *status);
    bool reconcile_budget(fastfs_status_t *status);
    bool report_budget_usage(fastfs_status_t *status);
    bool abort_or_release_budget() noexcept;
    bool send_status(uint32_t state,
                     uint32_t phase,
                     fastfs_status_t status,
                     bool registration_valid);
    bool send_control_frame(uint32_t message_type,
                            uint32_t flags,
                            const void *payload,
                            size_t payload_size);
    bool send_control_frame_with_request_id(
        uint32_t message_type,
        uint32_t flags,
        const fastfs_runtime_id &request_id,
        const void *payload,
        size_t payload_size);
    bool send_command_response(uint32_t message_type);
    bool send_run_reply(const fastfs_runtime_id &request_id,
                        const fastfs_worker_run_reply &reply);
    ControlReadResult read_command(uint32_t *message_type,
                                   fastfs_runtime_id *request_id,
                                   std::vector<uint8_t> *payload);
    bool handle_reconnect();
    bool attach_shared_store_client();
    /* 首次 PIN_VIEW 前完成 machine-shared grant admission；legacy shared
     * plan 没有 grant 引用时保持既有路径。 */
    bool admit_shared_view_for_start(fastfs_status_t *status);
    /* Shared Base 的最终 READY 必须由当前 registration、活动 pin、定向
     * section 和已就绪前端共同证明；不能把单个 open_section 成功当作 READY。 */
    bool shared_attachment_ready_for_worker_ready() const noexcept;
    bool activate_mount(fastfs_status_t *status);
    void acquire_source_read_lock(const std::wstring &raw_source) noexcept;
    void release_source_read_lock() noexcept;
    bool prepare_view_generation(fastfs_status_t *status);
    bool stop_mount();
    static fastfs_status_t status_from_errno(int value) noexcept;
    void close_handles();
    void clear_registration();
    void ensure_process_control_owner();
    bool stop_process_plane();
    void fail(fastfs_status_t status);
    bool try_load_bound_worker_plan(fastfs_status_t *status,
                                    std::string *error);
    bool exchange_and_verify_bound_carrier_facts(bool is_reconnect,
                                                 fastfs_status_t *status);

    MountWorkerConfig config_;
    MountWorkerPlan plan_;
    WorkerRegistrationLease registration_;
    BackendPlan backend_plan_{};
    std::unique_ptr<fastfs::runtime::PluginLoader> plugin_loader_;
    std::unique_ptr<VfsFrontend> frontend_;
    std::unique_ptr<fastfs::view_generation::ViewGenerationProvider>
        view_provider_;
    fastfs::view_generation::ViewGenerationProvider::Lease view_lease_;
    WorkerViewIdentity view_identity_{};
    uint64_t view_invalidation_epoch_ = 0;
    BudgetReservationState budget_reservation_{};
    WorkerSessionPaths session_paths_{};
    bool session_initialized_ = false;
    std::thread frontend_thread_;
    std::atomic<int> frontend_run_result_{0};
    std::atomic<bool> frontend_run_completed_{false};
    bool frontend_mounted_ = false;
    bool frontend_ready_ = false;
    std::wstring dokan_active_session_file_;
    std::unique_ptr<fastfs::shared_content_store::ServiceStoreClient>
        shared_store_client_;
    fastfs::shared_content_store::ObjectDescriptor shared_object_descriptor_;
    fastfs::shared_content_store::ServiceStoreSectionResult shared_section_;
    fastfs::shared_content_store::PinLease shared_pin_proof_;
    std::shared_ptr<Backend> shared_lower_backend_;
    bool shared_pin_active_ = false;
    bool shared_section_opened_ = false;
    bool shared_cleanup_complete_ = true;
    HANDLE control_pipe_ = INVALID_HANDLE_VALUE;
    HANDLE job_pin_handle_ = nullptr;
    HANDLE source_lock_handle_ = INVALID_HANDLE_VALUE;
    std::mutex control_write_mutex_;
    std::unique_ptr<NormalProcessControlOwner> process_control_owner_;
    NormalProcessOwner process_owner_;
    fastfs_process_id process_runtime_id_{};
    uint64_t process_owner_service_epoch_ = 0;
    uint32_t state_ = FASTFS_WORKER_STATE_STARTING;
    fastfs_status_t last_status_ = FASTFS_STATUS_OK;
    bool started_ = false;
    struct BoundWorkerState;
    std::unique_ptr<BoundWorkerState> bound_state_;
};

} // namespace fastfs::worker

#endif /* FASTFS_MOUNT_WORKER_H */
