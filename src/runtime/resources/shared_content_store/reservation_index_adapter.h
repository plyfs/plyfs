/**
 * @file reservation_index_adapter.h
 *
 * FA10A.3：SharedContentStore 的 Service reservation/index/lease 控制面骨架。
 *
 * 该组件只保存规范化 BuildKey 的 single-flight 状态、已提交 descriptor 和 pin lease；
 * 不处理对象字节，不访问用户文件，也不进入逐 read 数据路径。持久化只写 Service-owned
 * ledger，不把用户 Store root 或对象字节带入控制面。
 */
#pragma once

#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <map>
#include <mutex>

namespace fastfs::shared_content_store {

struct ReservationRequestKey {
    fastfs_runtime_id client_id{};
    fastfs_runtime_id request_id{};

    bool valid() const;
};

bool operator==(const ReservationRequestKey &left,
                const ReservationRequestKey &right);
bool operator!=(const ReservationRequestKey &left,
                const ReservationRequestKey &right);

enum class ReservationDisposition : uint32_t {
    Rejected = 0,
    Build = 1,
    Wait = 2,
    Existing = 3,
};

enum class BuildLookupState : uint32_t {
    NotFound = 0,
    Building = 1,
    Committed = 2,
};

enum class ReservationState : uint32_t {
    Building = 1,
    Committed = 2,
};

struct ReservationResult {
    bool accepted = false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    ReservationDisposition disposition = ReservationDisposition::Rejected;
    fastfs_runtime_id reservation_id{};
    uint64_t service_epoch = 0;
    ObjectDescriptor descriptor;
    bool has_descriptor = false;
};

struct BuildLookupResult {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    BuildLookupState state = BuildLookupState::NotFound;
    fastfs_runtime_id reservation_id{};
    uint64_t service_epoch = 0;
    ObjectDescriptor descriptor;
    bool has_descriptor = false;
};

struct BuilderLease {
    fastfs_runtime_id lease_id{};
    fastfs_runtime_id reservation_id{};
    ReservationRequestKey request_key;
    uint64_t service_epoch = 0;
    uint64_t deadline_unix_ms = 0;
    uint64_t fencing_revision = 0;

    bool valid() const;
};

enum class PinState : uint32_t {
    Active = 1,
    RecoveryPending = 2,
    Released = 3,
};

struct PinLease {
    fastfs_runtime_id pin_id{};
    ReservationRequestKey request_key;
    ObjectDescriptor descriptor;
    fastfs_runtime_id holder_id{};
    fastfs_runtime_id generation_id{};
    uint64_t service_epoch = 0;
    uint64_t fencing_revision = 0;
    PinState state = PinState::Active;

    bool valid() const;
};

struct LeaseResult {
    bool accepted = false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    BuilderLease lease;
};

struct PinResult {
    bool accepted = false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    PinLease lease;
};

enum class MaintenanceDisposition : uint32_t {
    Removed = 1,
    Deferred = 2,
};

/**
 * Service-owned maintenance plan 请求。object_candidates 是 Worker 在自己的
 * Store index 中形成的有界投影，不是删除授权；Service 只会为自身已知且未被
 * retained root 保护的 descriptor 返回可执行候选。retained_objects 只会扩大
 * 保护集合，不能扩大删除范围。
 */
struct MaintenancePlanRequest {
    ReservationRequestKey request_key;
    fastfs_runtime_id cache_domain_id{};
    uint64_t service_epoch = 0;
    uint64_t now_unix_ms = 0;
    size_t max_object_candidates = 64;
    size_t max_retained_roots = 256;
    std::vector<ObjectDescriptor> object_candidates;
    std::vector<ObjectDescriptor> retained_objects;
};

struct MaintenancePlan {
    ReservationRequestKey request_key;
    fastfs_runtime_id cache_domain_id{};
    uint64_t service_epoch = 0;
    uint64_t fencing_revision = 0;
    std::vector<ObjectDescriptor> object_candidates;
    std::vector<ObjectDescriptor> retained_objects;
    std::vector<ObjectDescriptor> deferred_objects;
};

struct MaintenancePlanResult {
    bool accepted = false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    MaintenancePlan plan;
};

struct MaintenanceReportEntry {
    ObjectDescriptor descriptor;
    MaintenanceDisposition disposition = MaintenanceDisposition::Deferred;
};

/**
 * Store client 对某个完整 plan 的逐 descriptor 回报。必须覆盖 plan 返回的
 * 全部 object_candidates 和 deferred_objects；Service 预先判定的 deferred
 * descriptor 只能以 Deferred 回报。没有收到完整回报时，Service 不会将计划
 * 标记为完成。
 */
struct MaintenanceReportRequest {
    ReservationRequestKey request_key;
    ReservationRequestKey plan_request_key;
    fastfs_runtime_id cache_domain_id{};
    uint64_t service_epoch = 0;
    uint64_t plan_fencing_revision = 0;
    std::vector<MaintenanceReportEntry> entries;
};

struct MaintenanceReportResult {
    bool accepted = false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    uint64_t service_epoch = 0;
    uint64_t plan_fencing_revision = 0;
    uint64_t object_candidates = 0;
    uint64_t objects_removed = 0;
    uint64_t object_deferred = 0;
};

/**
 * Service 控制面的 BuildKey reservation/index/lease 状态机。
 *
 * reserve() 的返回值对应 build|wait|existing：
 * - Build：调用方获得唯一 builder reservation；
 * - Wait：同一 BuildKey 已有 builder，调用方只能查询状态，不能提交；
 * - Existing：BuildKey 已有已提交 descriptor，可直接由用户态 Store client 验证并打开。
 *
 * commit() 只验证协议字段的一致性，不读取对象文件。调用方必须先由同用户 Store client
 * 完成 verify_object()，真实 Service 适配时还要把该验证证明与认证 participant/reservation
 * 绑定；不能把本类的 bool 返回值当成跨用户授权或物理文件存在证明。
 */
class ReservationIndexAdapter final {
public:
    explicit ReservationIndexAdapter(uint64_t service_epoch = 1);

    ReservationIndexAdapter(const ReservationIndexAdapter &) = delete;
    ReservationIndexAdapter &operator=(const ReservationIndexAdapter &) = delete;

    uint64_t service_epoch() const;

    ReservationResult reserve(const ReservationRequestKey &request,
                              const BuildKey &key,
                              std::string *error = nullptr);

    BuildLookupResult lookup(const BuildKey &key,
                             std::string *error = nullptr) const;

    /** 只有当前 epoch、未过期的 builder lease 才能提交。 */
    LeaseResult acquire_builder_lease(
        const fastfs_runtime_id &reservation_id,
        const ReservationRequestKey &request,
        const BuildKey &key,
        uint64_t now_unix_ms,
        uint64_t lease_duration_ms,
        std::string *error = nullptr);

    LeaseResult reregister_builder_lease(
        const BuilderLease &old_lease,
        const ReservationRequestKey &request,
        const BuildKey &key,
        uint64_t now_unix_ms,
        uint64_t lease_duration_ms,
        std::string *error = nullptr);

    bool renew_builder_lease(const BuilderLease &lease,
                             const BuildKey &key,
                             uint64_t now_unix_ms,
                             uint64_t lease_duration_ms,
                             BuilderLease *output,
                             std::string *error = nullptr);

    bool commit(const BuilderLease &lease,
                const BuildKey &key,
                uint64_t now_unix_ms,
                const ObjectDescriptor &descriptor,
                std::string *error = nullptr);

    /** 只有当前 builder lease 可以取消；取消后同 BuildKey 可重新选出 builder。 */
    bool abort(const BuilderLease &lease,
               const BuildKey &key,
               uint64_t now_unix_ms,
               std::string *error = nullptr);

    PinResult pin(const ReservationRequestKey &request,
                  const ObjectDescriptor &descriptor,
                  const fastfs_runtime_id &holder_id,
                  const fastfs_runtime_id &generation_id,
                  std::string *error = nullptr);

    /** 只接受当前 epoch 中逐字段匹配的 Service-owned 活动 pin proof。 */
    bool is_active_pin(const PinLease &lease) const;

    /** 只读确认原 Active proof 已由指定 unpin request 精确持久释放。
     * 允许查询旧 Service epoch 的 Released 记录；不把它变回可操作 lease。 */
    bool is_durably_released_pin(
        const PinLease &active_proof,
        const ReservationRequestKey &unpin_request) const;

    bool unpin(const PinLease &lease,
               const ReservationRequestKey &request,
               std::string *error = nullptr);

    PinResult reregister_pin(const PinLease &old_lease,
                             std::string *error = nullptr);

    /** 仅供 Service 在已验证 durable view-owner reconcile intent 后调用。
     * 以 Store 当前 exact immutable pin 恢复，覆盖 pin 已轮换但 owner proof
     * 尚未落盘时再次发生 Service epoch 变更的崩溃窗口。 */
    PinResult reconcile_journaled_pin(const PinLease &journaled_old_proof,
                                      std::string *error = nullptr);

    /** 原应答丢失时，仅对同一已认证 domain 的原始 intent 显式恢复。 */
    PinResult recover_pin_intent(const ReservationRequestKey &request,
                                 const ObjectDescriptor &descriptor,
                                 const fastfs_runtime_id &holder_id,
                                 const fastfs_runtime_id &generation_id,
                                 std::string *error = nullptr);

    /**
     * 生成由当前 Service epoch/fencing 绑定的有界维护计划。未知 descriptor
     * 只能进入 deferred_objects，不能直接成为删除候选；active 和
     * recovery-pending pin 以及调用方 retained root 都只产生保护效果。
     */
    MaintenancePlanResult create_maintenance_plan(
        const MaintenancePlanRequest &request,
        std::string *error = nullptr);

    /**
     * 接受完整的逐对象维护回报。此层只记账，不代替用户 Token 删除文件；
     * 删除成功/失败由用户态 Store 验证后回报，过期 plan 或重复 request
     * 均 fail-closed。
     */
    MaintenanceReportResult report_maintenance(
        const MaintenanceReportRequest &request,
        std::string *error = nullptr);

    /**
     * 加载/刷新 Service-owned ledger。加载会把旧 epoch 的活动 builder/pin
     * 转为 recovery-pending；只有显式 re-register 才能恢复控制权。
     */
    bool load_persistent_ledger(const std::wstring &path,
                                uint64_t current_service_epoch,
                                std::string *error = nullptr);
    bool flush_persistent_ledger(std::string *error = nullptr) const;

    /** 模拟 Service epoch 切换：旧 builder/pin lease 进入 recovery_pending。 */
    bool restart(uint64_t new_service_epoch, std::string *error = nullptr);

private:
    struct BuildRecord {
        BuildKey key;
        ReservationRequestKey owner_request;
        fastfs_runtime_id reservation_id{};
        ReservationState state = ReservationState::Building;
        ObjectDescriptor descriptor;
        bool has_descriptor = false;
        BuilderLease builder_lease;
        bool has_builder_lease = false;
        bool builder_recovery_pending = false;
    };

    struct PinRecord {
        PinLease lease;
    };

    struct MaintenancePlanRecord {
        MaintenancePlan plan;
        std::string request_fingerprint;
        bool reported = false;
    };

    struct MaintenanceReportRecord {
        std::string request_fingerprint;
        MaintenanceReportResult result;
    };

    static bool random_id(fastfs_runtime_id *output);
    static bool request_equal(const ReservationRequestKey &left,
                              const ReservationRequestKey &right);
    static bool descriptor_compatible(const BuildKey &key,
                                      const ObjectDescriptor &descriptor,
                                      std::string *error);
    static bool builder_lease_equal(const BuilderLease &left,
                                    const BuilderLease &right);
    static bool pin_lease_equal(const PinLease &left,
                                const PinLease &right);
    static bool deadline_from_now(uint64_t now_unix_ms,
                                  uint64_t duration_ms,
                                  uint64_t *deadline);
    static std::string request_key_bytes(const ReservationRequestKey &request);
    static std::string reservation_key_bytes(const fastfs_runtime_id &id);
    static std::string object_key_bytes(const ObjectDescriptor &descriptor);
    static std::string maintenance_plan_fingerprint(
        const MaintenancePlanRequest &request);
    static std::string maintenance_report_fingerprint(
        const MaintenanceReportRequest &request);
    bool allocate_fencing_revision_locked(uint64_t *output);
    bool persist_locked(std::string *error = nullptr) const;

    mutable std::mutex mutex_;
    uint64_t service_epoch_ = 1;
    std::map<std::string, BuildRecord> builds_;
    std::map<std::string, std::string> request_to_build_;
    std::map<std::string, std::string> reservations_;
    std::map<std::string, ObjectDescriptor> objects_;
    std::map<std::string, PinRecord> pins_;
    std::map<std::string, std::string> pin_request_to_pin_;
    std::map<std::string, std::string> unpin_request_to_pin_;
    std::map<std::string, MaintenancePlanRecord> maintenance_plans_;
    std::map<std::string, MaintenanceReportRecord> maintenance_reports_;
    std::wstring ledger_path_;
    mutable uint64_t ledger_revision_ = 0;
    uint64_t fencing_revision_ = 0;
};

} // namespace fastfs::shared_content_store
