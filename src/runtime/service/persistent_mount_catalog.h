/**
 * @file persistent_mount_catalog.h
 *
 * FA10 S2：Service-owned、受保护的声明式持久挂载目录及跨 epoch operation journal。
 * .fpm 仅保存可重建定义；并列 .fmo 记录保存请求进度与 PID/创建时间，均不保存进程句柄、Token 或凭据。
 */

#ifndef FASTFS_PERSISTENT_MOUNT_CATALOG_H
#define FASTFS_PERSISTENT_MOUNT_CATALOG_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "../../contracts/fastfs_runtime_contract.h"

#include <array>
#include <cstdint>
#include <cstddef>
#include <mutex>
#include <string>
#include <vector>

namespace fastfs::worker {
struct MountWorkerPlan;
}

namespace fastfs::service {

class MachineSharedGrantRegistry;
class TemporaryLaunchQuiescenceProof;

constexpr uint32_t kPersistentMountCatalogMaxAttempts = 16;
/* 产品恢复策略的暂定默认值；最终重试间隔/次数仍需由产品体验验收。 */
constexpr uint32_t kPersistentMountCatalogDefaultAttempts = 3;
constexpr size_t kPersistentMountCatalogMaxEntries = 4096;

enum class MountLifetime : uint32_t {
    Persistent = 1,
    Temporary = 2
};

struct PersistentMountDefinition final {
    fastfs_mount_id mount_id{};
    uint64_t revision = 0;
    uint32_t frontend = FASTFS_FRONTEND_AUTO;
    uint32_t exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    uint64_t flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    uint64_t requested_budget_bytes = 0;
    fastfs_runtime_capabilities_t required_capabilities = 0;
    uint32_t maximum_recovery_attempts = kPersistentMountCatalogDefaultAttempts;
    /* 临时定义仅作运行期 receipt/诊断，禁止跨 epoch 首启或替代恢复。 */
    MountLifetime lifetime = MountLifetime::Persistent;
    std::string source;
    std::string mount_point;
    std::string upper_path;

    /*
     * FA06.11 §6.1：挂载点目录 identity（128-bit FileIdInfo 形状）。
     * 由准入方（Manager 租约）捕获；struct_size == 0 表示"本记录没有 identity
     * 事实"，下游必须显式拒绝或显式标记，不得静默降级为不校验。
     */
    fastfs_mount_directory_identity_v1 directory_identity{};

    /* Shared Base declarative identity; no Worker pin/token/section is persisted. */
    bool shared_base_section = false;
    fastfs_runtime_id shared_cache_domain_id{};
    fastfs_view_id shared_view_id{};
    fastfs_generation_id shared_generation_id{};
    std::vector<uint8_t> shared_object_descriptor;

    PersistentMountDefinition() noexcept
    {
        fastfs_runtime_id_init(&mount_id);
        fastfs_runtime_id_init(&shared_cache_domain_id);
        fastfs_runtime_id_init(&shared_view_id);
        fastfs_runtime_id_init(&shared_generation_id);
    }
};

bool validate_persistent_mount_definition(
    const PersistentMountDefinition &definition,
    std::string *error = nullptr);

/*
 * FA06.11 §6.1：定义是否携带可用的目录 identity。
 * absent（struct_size == 0）与 invalid（版本/形状不对）是两种不同的失败，
 * 调用方都必须显式处理，不能把它们当成"校验通过"。
 */
bool persistent_mount_definition_has_directory_identity(
    const PersistentMountDefinition &definition) noexcept;

/* Stable bounded encoding shared by the catalog and authenticated Service wire. */
bool encode_persistent_mount_definition(
    const PersistentMountDefinition &definition,
    std::vector<uint8_t> *out);
bool decode_persistent_mount_definition(
    const std::vector<uint8_t> &bytes,
    PersistentMountDefinition *out);

/* 临时调用没有用户提供的持久 mount ID；按完整请求键域分离派生，不是凭据。 */
bool temporary_mount_id(const fastfs_request_key &key, fastfs_mount_id *out);

/*
 * 持久 Worker stable ID：对随机 mount ID 作 v1 域分离 SHA-256 派生。
 * 结果跨 Service 进程稳定，且按 Worker ID 域与 mount ID 分开；它不是授权凭据。
 */
bool persistent_mount_worker_id(const fastfs_mount_id &mount_id,
                                fastfs_worker_id *out);

enum class PersistentMountOperationPhase : uint32_t {
    Accepted = 1,
    LaunchArmed = 2,
    WorkerIdentified = 3,
    CatalogCommitted = 4,
    Ready = 5,
    Cancelled = 6,
    Removing = 7,
    Removed = 8,
    /* JobPinnedGateV1 的 release intent 已落盘；gate 可能仍关闭，或已
     * 在 Service 崩溃前打开。两种情况都必须以真实命名 gate 状态复核，
     * 不能把它当作普通 WorkerIdentified/Legacy reattach。 */
    WorkerStartArmed = 9
};

/* .fmo 明确记录启动协议。dispatcher 对限定临时首启选择 TemporaryJobScopedV1，
 * 其它既有路径保留 LegacyUnpinned；JobPinnedGateV1 只在隔离测试 seam 启用。
 * 不得由 pipe 名、PID 或旧版本记录推断一种历史上未记录的协议。 */
enum class PersistentMountLaunchProtocol : uint32_t {
    None = 0,
    LegacyUnpinned = 1,
    JobPinnedGateV1 = 2,
    /* 临时首启：原子 Job 关联、Service-only kill-on-close、身份落盘前挂起。 */
    TemporaryJobScopedV1 = 3
};

/*
 * Durable owner disposition for a Service-owned operation.  Unknown is kept
 * for v1-v3 records whose historical bytes did not carry this fact and must
 * never be upgraded to a no-owner proof.  NoOwner is currently emitted only
 * for the supported readonly, non-shared plan; OwnerPinRequired reserves the
 * shared-base path until a complete OwnerPinIntent cross-bind is persisted.
 */
enum class PersistentMountOwnerDisposition : uint32_t {
    Unknown = 0,
    NoOwner = 1,
    OwnerPinRequired = 2
};

/*
 * Retry 的最小 durable audit 记录。只保存旧 Worker 的进程身份和 fence
 * 元组，不保存 registration token 或用户数据；历史有界，避免 `.fmo`
 * 因重复崩溃无限增长。
 */
struct PersistentMountRetryAudit final {
    uint32_t attempt = 0;
    uint64_t source_record_revision = 0;
    uint64_t source_service_epoch = 0;
    uint64_t owner_fence_service_epoch = 0;
    uint64_t owner_fence_revision = 0;
    uint32_t worker_pid = 0;
    uint64_t worker_creation_time = 0;
    uint64_t target_catalog_revision = 0;
};

enum class PersistentMountOperationJournalResult : uint32_t {
    Created = 1,
    Replay = 2,
    Conflict = 3,
    Busy = 4,
    NotFound = 5,
    Invalid = 6,
    Io = 7,
    Updated = 8,
    Found = 9,
    Cancelled = 10,
    RemovalInProgress = 11,
    Removed = 12,
    CatalogPublished = 13
};

struct PersistentMountOperationRecord final {
    fastfs_request_key request_key{};
    std::array<uint8_t, 32> intent_digest{};
    std::vector<uint8_t> subject_sid;
    PersistentMountDefinition target_definition;
    fastfs_worker_id worker_id{};
    /* Explicit machine-shared admission binding.  Zero is retained for
     * legacy shared plans that predate the admission seam; a nonzero pair is
     * durable input for claim and REMOVE fencing. */
    fastfs_runtime_id shared_grant_id{};
    uint64_t shared_grant_revision = 0;
    uint64_t expected_catalog_revision = 0;
    uint64_t record_revision = 0;
    uint64_t service_epoch = 0;
    uint32_t launch_attempts = 0;
    PersistentMountOperationPhase phase = PersistentMountOperationPhase::Accepted;
    PersistentMountLaunchProtocol launch_protocol =
        PersistentMountLaunchProtocol::None;
    PersistentMountOwnerDisposition owner_disposition =
        PersistentMountOwnerDisposition::Unknown;
    std::string worker_control_pipe;
    uint32_t worker_pid = 0;
    uint64_t worker_creation_time = 0;
    uint64_t committed_catalog_revision = 0;
    uint32_t launcher_pid = 0;
    uint64_t launcher_creation_time = 0;
    std::vector<PersistentMountRetryAudit> retry_history;

    PersistentMountOperationRecord() noexcept
    {
        request_key.struct_size = static_cast<uint32_t>(sizeof(request_key));
        request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        fastfs_runtime_id_init(&request_key.client_id);
        fastfs_runtime_id_init(&request_key.request_id);
        fastfs_runtime_id_init(&worker_id);
        fastfs_runtime_id_init(&shared_grant_id);
    }
};

enum class PersistentMountOperationWorkerObservation : uint32_t {
    Unknown = 0,
    None = 1,
    ExactAlive = 2,
    ExactDead = 3,
    IdentityMismatch = 4
};

/* 自动选择与 durable codec 共用准入谓词；支持 ProjFS/Dokan/AUTO 只读临时挂载。
 * 它不验证 PID，也不提供任何恢复授权。 */
inline bool persistent_mount_supports_temporary_job_scope(
    const PersistentMountOperationRecord &record) noexcept
{
    const auto &d = record.target_definition;
    const bool supported_frontend =
        d.frontend == FASTFS_FRONTEND_PROJFS ||
        d.frontend == FASTFS_FRONTEND_DOKAN ||
        d.frontend == FASTFS_FRONTEND_AUTO;
    return d.lifetime == MountLifetime::Temporary && !d.shared_base_section &&
        supported_frontend &&
        d.exposure_mode == FASTFS_EXPOSURE_NORMAL_MOUNT &&
        d.flags == FASTFS_MOUNT_FLAG_READ_ONLY && d.upper_path.empty() &&
        d.requested_budget_bytes == 0 && d.required_capabilities == 0 &&
        d.maximum_recovery_attempts == 1 &&
        record.owner_disposition == PersistentMountOwnerDisposition::NoOwner;
}

enum class PersistentMountOperationCatalogObservation : uint32_t {
    Unknown = 0,
    AtExpectedRevision = 1,
    ExactTargetCommitted = 2,
    Conflict = 3,
    Absent = 4
};

struct PersistentMountOperationRecoveryEvidence final {
    uint64_t current_service_epoch = 0;
    PersistentMountOperationWorkerObservation worker =
        PersistentMountOperationWorkerObservation::Unknown;
    fastfs_worker_id observed_worker_id{};
    uint32_t observed_worker_pid = 0;
    uint64_t observed_worker_creation_time = 0;
    bool worker_registration_matches = false;
    /* Positive proof that the current epoch has no active registration for this Worker. */
    bool worker_registration_cleared = false;
    uint64_t registration_epoch = 0;
    bool worker_control_ready = false;
    bool owner_fenced = false;
    fastfs_worker_id fenced_worker_id{};
    uint32_t fenced_worker_pid = 0;
    uint64_t fenced_worker_creation_time = 0;
    uint64_t owner_fence_service_epoch = 0;
    uint64_t owner_fence_revision = 0;
    PersistentMountOperationCatalogObservation catalog =
        PersistentMountOperationCatalogObservation::Unknown;
    uint64_t observed_catalog_revision = 0;

    PersistentMountOperationRecoveryEvidence() noexcept
    {
        fastfs_runtime_id_init(&observed_worker_id);
        fastfs_runtime_id_init(&fenced_worker_id);
    }
};

enum class PersistentMountOperationRecoveryAction : uint32_t {
    Invalid = 0,
    StartNeverLaunched = 1,
    ReattachExistingWorker = 2,
    RetryAfterExactDeathAndFence = 3,
    ReadyByCurrentEvidence = 4,
    RecoveryPending = 5,
    CatalogCommitReceiptPending = 6,
    ReadyTransitionAdmissible = 7,
    Cancelled = 8,
    RemovalPending = 9,
    FinalizeRemovedCatalog = 10,
    Removed = 11
};

/*
 * Optional deterministic fault points for isolated journal durability tests.
 * Production construction leaves the injector null. Returning true simulates
 * process loss at that publication boundary; pre-replace points deliberately
 * leave the uncommitted temporary file behind.
 */
enum class PersistentMountOperationJournalWritePoint : uint32_t {
    AfterWriteBeforeFlush = 1,
    AfterFlushBeforeReplace = 2,
    AfterReplaceBeforeVerify = 3,
    /* 测试专用读快照 barrier；默认无 hook，不改变生产读路径。 */
    ReadSnapshotBeforeClose = 4
};

using PersistentMountOperationJournalFaultInjector = bool (*)(
    void *context,
    PersistentMountOperationJournalWritePoint point) noexcept;

/*
 * 纯恢复判定器：不产生副作用，也不把未知折叠为“未执行”。传入的证据必须由
 * Service 内部的精确进程身份、注册表、WorkerControl 和 catalog 查询构造，不能来自 Manager。
 */
PersistentMountOperationRecoveryAction reconcile_persistent_mount_operation(
    const PersistentMountOperationRecord &operation,
    const PersistentMountOperationRecoveryEvidence &evidence) noexcept;

class PersistentMountCatalog final {
public:
    explicit PersistentMountCatalog(std::wstring root_path);
    ~PersistentMountCatalog();

    PersistentMountCatalog(const PersistentMountCatalog &) = delete;
    PersistentMountCatalog &operator=(const PersistentMountCatalog &) = delete;

    /*
     * broker_sid 必须是当前 Service token 中启用的 NT SERVICE\FastFS SID。
     * 测试只能在独立目录传入测试身份。现存根 ACL/owner 不精确时 fail closed，
     * 不自动修复、不接管用户目录。
     */
    bool initialize(const std::vector<uint8_t> &broker_sid,
                    std::string *error = nullptr);

    /* 同 revision 的完全相同定义幂等；更新必须严格递增 revision。 */
    bool save(const PersistentMountDefinition &definition,
              std::string *error = nullptr);

    /* Revision-CAS mutation for Manager requests; Service assigns next revision. */
    fastfs_status_t save_next_revision(
        const PersistentMountDefinition &definition,
        uint64_t expected_revision,
        uint64_t *published_revision,
        std::string *error = nullptr);
    /* Low-level catalog CAS only; Service REMOVE must use the journal guard below. */
    fastfs_status_t remove(const fastfs_mount_id &mount_id,
                           uint64_t expected_revision,
                           std::string *error = nullptr);

    /* 任一记录损坏、ACL 不符或文件名/记录 ID 不一致时整体失败，不返回部分目录。 */
    bool load_all(std::vector<PersistentMountDefinition> *out,
                  std::string *error = nullptr) const;

    const std::wstring &root_path() const noexcept { return root_path_; }

private:
    friend class MachineSharedGrantRegistry;
    friend class PersistentMountOperationJournal;

    bool ensure_initialized_locked(std::string *error) const;
    bool verify_root_locked(std::string *error) const;
    bool verify_parent_locked(std::string *error) const;
    bool load_one_locked(const std::wstring &path,
                         PersistentMountDefinition *out,
                         std::string *error) const;
    bool save_one_locked(const PersistentMountDefinition &definition,
                         const std::vector<uint8_t> &encoded,
                         std::string *error) const;
    fastfs_status_t save_next_revision_locked(
        const PersistentMountDefinition &definition,
        uint64_t expected_revision,
        uint64_t *published_revision,
        std::string *error);
    fastfs_status_t remove_locked(const fastfs_mount_id &mount_id,
                                  uint64_t expected_revision,
                                  std::string *error);

    std::wstring root_path_;
    std::vector<uint8_t> broker_sid_;
    mutable std::mutex mutex_;
    /* 固定到初始化时验证过的父链，阻止后续把名字替换成 junction。 */
    std::vector<HANDLE> ancestor_handles_;
    HANDLE root_handle_ = INVALID_HANDLE_VALUE;
};

/*
 * 与声明 catalog 共用受保护根和 mutex 的单写者持久操作日志。
 * 只保存规范目标、调用者 SID、请求键/摘要、epoch 与精确 Worker 身份；不暴露 wire。
 */
class PersistentMountOperationJournal final {
public:
    static constexpr size_t kMaximumRecords = 128;

    explicit PersistentMountOperationJournal(
        PersistentMountCatalog &catalog,
        PersistentMountOperationJournalFaultInjector fault_injector = nullptr,
        void *fault_context = nullptr) noexcept;

    PersistentMountOperationJournal(const PersistentMountOperationJournal &) = delete;
    PersistentMountOperationJournal &operator=(
        const PersistentMountOperationJournal &) = delete;

    PersistentMountOperationJournalResult accept(
        uint64_t service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        const PersistentMountDefinition &definition,
        uint64_t expected_catalog_revision,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /*
     * Manager .fpm PUT must share the journal/catalog mutex with operation
     * admission and REMOVE fencing. Active operations own their target revision;
     * terminal Cancelled/Removed history does not. This prevents a PUT racing
     * lock-free Worker STOP from changing the declaration mid-removal.
     */
    fastfs_status_t save_mount_next_revision_if_no_active_operation(
        const PersistentMountDefinition &definition,
        uint64_t expected_catalog_revision,
        uint64_t *published_revision,
        std::string *error = nullptr);

    /*
     * 仅允许取消尚未 LaunchArmed 的 Accepted intent。取消与 arm_launch 共用
     * catalog mutex 和 record revision CAS；Cancelled 作为永久 tombstone 保留。
     * 已取消的重复请求幂等返回 Cancelled；其他阶段拒绝，不代表 Worker STOP。
     */
    PersistentMountOperationJournalResult cancel_accepted(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        uint64_t expected_record_revision,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /*
     * 只为已确认 Ready 的操作持久建立 removal fence；此调用不是 STOP，
     * 后续 STOP/退出与 Store owner 收口必须由唯一 Service coordinator 完成。
     */
    PersistentMountOperationJournalResult begin_removal(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /*
     * Removing 只有在精确旧 Worker 已退出、当前 epoch registration 已清除、
     * Store owner fence 精确匹配且 catalog 仍是原 target 后才能转为 Removed。
     */
    PersistentMountOperationJournalResult complete_removal(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /* 旧 epoch 的已知 PID 临时 NoOwner/Legacy 或 TemporaryJobScoped operation 专用：不伪造当前 READY，
     * 只凭精确死亡、当前 admission/registration 缺席与原 catalog CAS 发布 Removed。
     * 首启 WorkerIdentified/commit=0 只允许初始 catalog absent 或 exact target，
     * 终态保留 commit=0 并编码 v7（Legacy）/v8（JobScoped）。不支持持久、shared、未知 owner 或尚无 PID。 */
    PersistentMountOperationJournalResult complete_expired_temporary_mount(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /* 当前 epoch 临时只读首启在 READY 前失败的专用入口：仅 JobScoped、
     * WorkerIdentified/commit=0/expected=0/无 retry，仍需 exact-dead、
     * 当前 admission/registration 缺席、NoOwner 与 catalog CAS。 */
    PersistentMountOperationJournalResult complete_failed_temporary_mount(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /* 新协议旧 epoch、无 Worker PID 的 LaunchArmed 专用终态入口。
     * 只有原启动者/Job quiescent、当前注册缺席和初始 catalog 缺席才允许。 */
    PersistentMountOperationJournalResult complete_quiescent_temporary_launch(
        uint64_t current_service_epoch, const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid, uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        const TemporaryLaunchQuiescenceProof &proof,
        PersistentMountOperationRecord *out, std::string *error = nullptr);

    /* Removed tombstone durable 后才允许幂等清理残留 .fpm；tombstone 永不删除。 */
    fastfs_status_t finalize_removed_mount(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        uint64_t expected_record_revision,
        std::string *error = nullptr);

    /*
     * 兼容 journal seam：同样先发布受保护 plan 再原子落盘 LaunchArmed，
     * 但不返回 plan 路径且不绑定 subject SID；生产 launcher 不得使用此入口。
     */
    PersistentMountOperationJournalResult arm_launch(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        const std::string &worker_control_pipe,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /*
     * ServiceHost 专用完整 arm seam：在与 CANCEL 相同的 catalog 锁内重新读取
     * Accepted `.fmo`，从其中重建受限 plan，先原子发布带精确 Service DACL 的
     * plan 文件，再原子提交 LaunchArmed。返回路径只在两步均成功时提供；计划
     * 文件由 request key 确定性派生，崩溃后可重验，冲突/坏 ACL 不覆盖。
     */
    PersistentMountOperationJournalResult arm_launch_with_worker_plan(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        const std::string &worker_control_pipe,
        std::wstring *worker_plan_path,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr,
        PersistentMountLaunchProtocol launch_protocol =
            PersistentMountLaunchProtocol::LegacyUnpinned,
        const fastfs_runtime_id *shared_grant_id = nullptr,
        uint64_t shared_grant_revision = 0);

    /*
     * 仅在 exact Worker READY、当前 epoch registration 与 catalog expected
     * revision 同时成立时发布 target .fpm。发布与 journal 共用 catalog 锁；
     * 若前次已写入完全相同 target，则安全幂等返回 CatalogPublished。
     */
    PersistentMountOperationJournalResult publish_ready_worker_mount_target(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /*
     * 仅供 ServiceHost 在 launch_worker 明确失败、无 cleanup HANDLE 且
     * Supervisor 已完成 admission rollback 后调用；将无 PID 的 LaunchArmed
     * 恢复为可重试 Accepted，不把未知/存活进程折叠成“未启动”。
     */
    PersistentMountOperationJournalResult return_launch_to_accepted_without_worker(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        const std::string &expected_worker_control_pipe,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /*
     * 只有精确旧 Worker 已退出且 owner fence 位于当前 epoch 才能重试。
     * 若提供 worker_plan_path，则在同一 catalog 锁内先复用/发布受保护
     * Worker plan，再原子写入 LaunchArmed；路径只在两步均成功后返回。
     */
    PersistentMountOperationJournalResult retry_after_fenced_death(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        const std::string &worker_control_pipe,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr,
        std::wstring *worker_plan_path = nullptr,
        bool strict_ready_no_owner = false,
        bool strict_catalog_committed_no_owner = false);

    /* 产品 Host 使用的窄入口：只接受 Ready、明确 NoOwner、非 shared-base、
     * LegacyUnpinned 且已完成 exact-death/registration-clear/owner-fence 的
     * 当前 epoch 记录。与上面的兼容 reconciler seam 分名，避免调用方误把
     * 通用 retry 当成可直接发布 replacement Worker 的授权。 */
    PersistentMountOperationJournalResult
    retry_ready_no_owner_after_fenced_death(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        const std::string &worker_control_pipe,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr,
        std::wstring *worker_plan_path = nullptr);

    /* 产品 Host 使用的第二个窄入口：只接受
     * CatalogCommitted + NoOwner + 非 shared-base + LegacyUnpinned，且已完成
     * exact-death/registration-clear/owner-fence 的当前 epoch 记录。它保留
     * 已提交的 .fpm，不把“Ready receipt 尚未落盘”误当成可以重写 catalog。 */
    PersistentMountOperationJournalResult
    retry_catalog_committed_no_owner_after_fenced_death(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        const std::string &worker_control_pipe,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr,
        std::wstring *worker_plan_path = nullptr);

    /* 仅在 Supervisor 已捕获并核验真实 PID + 创建时间后持久化身份。 */
    PersistentMountOperationJournalResult record_worker_identity(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        uint32_t worker_pid,
        uint64_t worker_creation_time,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /* 仅 JobPinnedGateV1：在实际 SetEvent 前持久化 release intent。恢复方
     * 必须重新核对命名 Job/gate；此阶段尚未提交 catalog/READY。 */
    PersistentMountOperationJournalResult arm_worker_start_release(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        uint32_t worker_pid,
        uint64_t worker_creation_time,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /* 重新读取并精确比较实际 .fpm 后才记录 catalog commit。 */
    PersistentMountOperationJournalResult record_catalog_commit(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /* READY 是历史完成状态；写入前仍要求精确的当前存活/注册/READY 证据。 */
    PersistentMountOperationJournalResult confirm_ready(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr);

    /*
     * STATUS 查询必须携带由当前 OS Token 派生的 subject SID；不存在与
     * 属于其它 SID 的 request key 均返回 NotFound，并清空 out。
     */
    PersistentMountOperationJournalResult lookup(
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr) const;

    /* Service 内按稳定 mount ID 查找唯一非终态 operation；不构成调用者
     * 授权，外部可见性/删除权仍由当前 catalog 的 Windows ACL 决定。 */
    PersistentMountOperationJournalResult lookup_active_by_mount(
        const fastfs_mount_id &mount_id,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr) const;

    /* Service 内按稳定 Worker ID 查找唯一非终态 operation；结果只用于
     * Service-owned pin/owner policy，不能替代当前 registration/peer 授权。 */
    PersistentMountOperationJournalResult lookup_active_by_worker(
        const fastfs_worker_id &worker_id,
        PersistentMountOperationRecord *out,
        std::string *error = nullptr) const;

    /*
     * 原子拒绝仍被任何 durable operation 引用的挂载删除。
     * journal 与 catalog 共用同一 mutex，避免检查后又插入 operation 的竞态。
     */
    fastfs_status_t remove_mount_if_unreferenced(
        const fastfs_mount_id &mount_id,
        uint64_t expected_revision,
        std::string *error = nullptr);

    bool load_all(std::vector<PersistentMountOperationRecord> *out,
                  std::string *error = nullptr) const;

private:
    PersistentMountOperationJournalResult complete_dead_temporary_mount(
        bool failed_current_launch,
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> &subject_sid,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        PersistentMountOperationRecord *out,
        std::string *error);

    PersistentMountOperationJournalResult arm_launch_internal(
        uint64_t current_service_epoch,
        const fastfs_request_key &request_key,
        const std::vector<uint8_t> *subject_sid,
        uint64_t expected_record_revision,
        const PersistentMountOperationRecoveryEvidence &evidence,
        const std::string &worker_control_pipe,
        std::wstring *worker_plan_path,
        PersistentMountOperationRecord *out,
        std::string *error,
        PersistentMountLaunchProtocol launch_protocol =
            PersistentMountLaunchProtocol::LegacyUnpinned,
        const fastfs_runtime_id *shared_grant_id = nullptr,
        uint64_t shared_grant_revision = 0);

    bool load_all_locked(std::vector<PersistentMountOperationRecord> *out,
                         std::string *error) const;
    bool load_one_locked(const std::wstring &path,
                         PersistentMountOperationRecord *out,
                         std::string *error) const;
    bool save_one_locked(const PersistentMountOperationRecord &record,
                         std::string *error) const;
    bool catalog_matches_locked(
        const PersistentMountOperationRecord &record,
        PersistentMountOperationCatalogObservation observation,
        std::string *error) const;

    bool inject_fault(PersistentMountOperationJournalWritePoint point) const noexcept;

    PersistentMountCatalog &catalog_;
    PersistentMountOperationJournalFaultInjector fault_injector_ = nullptr;
    void *fault_context_ = nullptr;
};

} // namespace fastfs::service

#endif /* FASTFS_PERSISTENT_MOUNT_CATALOG_H */
