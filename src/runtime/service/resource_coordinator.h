/**
 * @file resource_coordinator.h
 *
 * FA03B Service 内部 Resource Coordinator skeleton。
 *
 * 只协调 participant、块状 reservation、usage 和 pressure；它不是 CAS、对象服务器或
 * decoder，也不进入文件数据热路径。Worker 在本地额度内分配，只有扩容/提交/释放/压力
 * 等控制面事件调用这里。
 */

#ifndef FASTFS_RESOURCE_COORDINATOR_H
#define FASTFS_RESOURCE_COORDINATOR_H

#include "service_security.h"
#include "../../contracts/fastfs_runtime_contract.h"

#include <cstdint>
#include <array>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace fastfs::service {

enum class ResourceCategory : uint32_t {
    Decoder = 1,
    Index = 2,
    Object = 3,
    Section = 4,
    Transient = 5
};

enum class ReservationState : uint32_t {
    Granted = 2,
    Committed = 3,
    Aborted = 4,
    Released = 5,
    RecoveryPending = 6
};

struct ResourceRequestKey final {
    SecurityId client_id{};
    SecurityId request_id{};

    bool is_valid() const noexcept;
    bool operator<(const ResourceRequestKey &other) const noexcept
    {
        if (client_id != other.client_id) return client_id < other.client_id;
        return request_id < other.request_id;
    }
};

struct ParticipantLease final {
    SecurityId participant_id{};
    SecurityId registration_token{};
    RegistrationRole role = RegistrationRole::Worker;
    uint64_t service_epoch = 0;
    PeerIdentity peer;

    bool is_valid() const noexcept;
};

struct BudgetLimit final {
    uint64_t soft_bytes = 0;
    uint64_t hard_bytes = 0;
};

struct ResourceBudgetConfiguration final {
    std::array<BudgetLimit, 5> limits{};
};

/**
 * 读取/写入 Service-owned 的固定预算配置。文件缺失不是解析成功的
 * 配置，调用方必须据此保持 hard=0；损坏文件永远不能部分覆盖内存配置。
 */
bool read_resource_budget_configuration(
    const std::wstring &path,
    ResourceBudgetConfiguration *output,
    bool *present,
    std::string *error = nullptr);
bool write_resource_budget_configuration(
    const std::wstring &path,
    const ResourceBudgetConfiguration &configuration,
    std::string *error = nullptr);

struct ReservationView final {
    SecurityId reservation_id{};
    SecurityId participant_id{};
    ResourceRequestKey request_key;
    ResourceCategory category = ResourceCategory::Transient;
    ReservationState state = ReservationState::Granted;
    uint64_t requested_bytes = 0;
    uint64_t granted_bytes = 0;
    uint64_t committed_bytes = 0;
    fastfs_build_key build_key{};
    uint64_t lease_deadline_unix_ms = 0;
    uint64_t service_epoch = 0;
    bool recovery_pending = false;
};

struct ReservationResult final {
    bool accepted = false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    ReservationView reservation;
};

struct UsageReport final {
    uint64_t reserved_bytes = 0;
    uint64_t committed_bytes = 0;
    uint64_t pinned_bytes = 0;
};

enum class PressureLevel : uint32_t {
    Normal = 1,
    Elevated = 2,
    Critical = 3
};

struct PressureView final {
    PressureLevel level = PressureLevel::Normal;
    uint64_t target_free_bytes = 0;
    uint64_t total_reserved_bytes = 0;
    uint64_t total_committed_bytes = 0;
    uint64_t total_soft_bytes = 0;
    uint64_t total_hard_bytes = 0;
};

/* Internal persistence fault seam for deterministic rollback tests. */
using ResourceCoordinatorPersistFaultInjector = bool (*)(
    void *context) noexcept;

class ResourceCoordinator final {
public:
    ResourceCoordinator() = default;
    explicit ResourceCoordinator(
        ResourceCoordinatorPersistFaultInjector persist_fault_injector,
        void *persist_fault_context = nullptr) noexcept;

    ResourceCoordinator(const ResourceCoordinator &) = delete;
    ResourceCoordinator &operator=(const ResourceCoordinator &) = delete;

    bool set_limit(ResourceCategory category,
                   uint64_t soft_bytes,
                   uint64_t hard_bytes);

    bool load_resource_budget_configuration(const std::wstring &path,
                                            bool *present = nullptr,
                                            std::string *error = nullptr);

    /**
     * 加载独立于 generation current record 的 reservation ledger。
     * ledger 中的活跃 reservation 会以 recovery_pending 状态重开，必须
     * 经过 reconcile 才能再次用于 Worker READY。
     */
    bool load_persistent_ledger(const std::wstring &path,
                                uint64_t current_service_epoch,
                                std::string *error = nullptr);
    bool flush_persistent_ledger(std::string *error = nullptr) const;

    bool register_participant(const RegistrationLease &registration,
                              ParticipantLease *out);
    bool reconnect_participant(const RegistrationLease &old_registration,
                               const RegistrationLease &new_registration,
                               ParticipantLease *out);
    bool participant_is_active(const ParticipantLease &participant) const;

    /** 精确终止当前 participant 的控制/数据面资格；幂等接受同一 lease 重试。
     * 不释放 reservation、不清 usage/额度账；调用者必须先独立证明进程终止。 */
    bool deactivate_participant(const ParticipantLease &participant);
    /**
     * 从 Service registry / Worker READY 侧持有的精确 RegistrationLease
     * 撤销同一 participant。稳定 ID、token、角色、epoch 与进程身份必须全部
     * 匹配当前 participant；不导出或重建额外凭据，也不释放预算债务。
     */
    bool deactivate_participant(const RegistrationLease &registration);

    void set_control_available(bool available);
    bool control_available() const noexcept;

    /* 控制面断开不改变已登记 Worker 的数据面继续运行策略。 */
    bool data_plane_may_continue(const ParticipantLease &participant) const;

    ReservationResult reserve(const ParticipantLease &participant,
                              const ResourceRequestKey &request_key,
                              ResourceCategory category,
                              uint64_t requested_bytes,
                              uint64_t now_unix_ms,
                              const fastfs_build_key *build_key = nullptr,
                              uint64_t lease_deadline_unix_ms = 0);

    bool commit(const ParticipantLease &participant,
                const SecurityId &reservation_id,
                uint64_t committed_bytes);
    bool abort(const ParticipantLease &participant,
               const SecurityId &reservation_id);
    bool release(const ParticipantLease &participant,
                 const SecurityId &reservation_id);

    bool reconcile(const ParticipantLease &participant,
                   const SecurityId &reservation_id,
                   const ResourceRequestKey &request_key,
                   ResourceCategory category,
                   const fastfs_build_key &build_key,
                   uint64_t requested_bytes,
                   uint64_t granted_bytes,
                   uint64_t committed_bytes,
                   uint64_t lease_deadline_unix_ms,
                   ReservationView *out = nullptr);

    bool report_usage(const ParticipantLease &participant,
                      const UsageReport &usage);
    PressureView pressure(uint64_t now_unix_ms) const;

    /* 模拟 Service 重启：保留 reservation/usage 记账，要求控制面重新登记。 */
    bool restart(uint64_t new_service_epoch);

    uint64_t reserved_bytes(ResourceCategory category) const;
    uint64_t committed_bytes(ResourceCategory category) const;
    bool get_reservation(const SecurityId &reservation_id,
                         ReservationView *out) const;

private:
    struct CategoryTotals final {
        BudgetLimit limit;
        uint64_t reserved_bytes = 0;
        uint64_t committed_bytes = 0;
    };

    struct ParticipantRecord final {
        ParticipantLease lease;
        bool active = false;
        bool data_plane_ready = false;
        UsageReport usage;
    };

    struct ReservationRecord final {
        ReservationView view;
        bool recovery_pending = false;
    };

    static bool valid_category(ResourceCategory category) noexcept;
    static bool add_without_overflow(uint64_t left,
                                     uint64_t right,
                                     uint64_t *out) noexcept;
    static bool subtract_without_underflow(uint64_t *value,
                                           uint64_t amount) noexcept;
    static bool random_id(SecurityId *out) noexcept;
    static uint64_t total_of(const std::map<ResourceCategory, CategoryTotals> &totals,
                             bool committed);

    bool find_active_participant_locked(const ParticipantLease &participant,
                                        ParticipantRecord **out);
    const ParticipantRecord *find_participant_locked(
        const ParticipantLease &participant) const;
    CategoryTotals &category_locked(ResourceCategory category);
    const CategoryTotals *category_locked(ResourceCategory category) const;
    bool reservation_owned_by_locked(const ParticipantLease &participant,
                                     ReservationRecord *reservation);
    static ReservationView copy_view(const ReservationRecord &record);
    bool persist_locked(std::string *error = nullptr) const;

    mutable std::mutex mutex_;
    bool control_available_ = true;
    uint64_t service_epoch_ = 0;
    std::map<ResourceCategory, CategoryTotals> categories_;
    std::map<SecurityId, ParticipantRecord> participants_;
    std::map<SecurityId, ReservationRecord> reservations_;
    std::map<ResourceRequestKey, SecurityId> request_results_;
    std::wstring ledger_path_;
    ResourceCoordinatorPersistFaultInjector persist_fault_injector_ = nullptr;
    void *persist_fault_context_ = nullptr;
};

} // namespace fastfs::service

#endif /* FASTFS_RESOURCE_COORDINATOR_H */
