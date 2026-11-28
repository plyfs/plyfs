/**
 * @file service_store_client.h
 *
 * Worker 到 Service 的 SharedContentStore 控制面 client。
 *
 * 本 client 只负责固定 pipe、Worker registration、Store 控制与只读 section 名称
 * 握手；对象字节经只读 section 映射，不穿过 pipe。本 client 不访问 Store root，
 * 也不进入 Archive/Dwarfs/Inject 热路径。
 */
#pragma once

#include "runtime/resources/shared_content_store/reservation_index_adapter.h"
#include "runtime/service/service_protocol.h"

#include <windows.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace fastfs::shared_content_store {

struct ServiceStoreClientOptions final {
    std::wstring service_pipe_name;
    fastfs_runtime_id client_id{};
    fastfs_runtime_id cache_domain_id{};
    uint32_t timeout_ms = 5000;

    ServiceStoreClientOptions();
};

struct ServiceStoreReserveResult final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    ReservationDisposition disposition = ReservationDisposition::Rejected;
    uint64_t service_epoch = 0;
    fastfs_runtime_id reservation_id{};
};

struct ServiceStoreLookupResult final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    BuildLookupState state = BuildLookupState::NotFound;
    uint64_t service_epoch = 0;
    fastfs_runtime_id reservation_id{};
};

struct ServiceStoreBuilderLeaseResult final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    uint64_t service_epoch = 0;
    BuilderLease lease;
};

struct ServiceStoreOperationResult final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    uint64_t service_epoch = 0;
    fastfs_runtime_id reservation_id{};
};

struct ServiceStorePinResult final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    PinLease lease;
};

/**
 * Service 按精确 owner proof 打开的只读 section。句柄由调用方 CloseHandle；
 * descriptor 是 Service journal 中的 canonical object identity。
 */
struct ServiceStoreSectionResult final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    uint64_t service_epoch = 0;
    ObjectDescriptor descriptor;
    std::string section_name;
    HANDLE section = INVALID_HANDLE_VALUE;

    ServiceStoreSectionResult() = default;
    ~ServiceStoreSectionResult();
    ServiceStoreSectionResult(const ServiceStoreSectionResult &) = delete;
    ServiceStoreSectionResult &operator=(const ServiceStoreSectionResult &) = delete;
    ServiceStoreSectionResult(ServiceStoreSectionResult &&other) noexcept;
    ServiceStoreSectionResult &operator=(ServiceStoreSectionResult &&other) noexcept;
};

struct ServiceStoreMaintenancePlanResult final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    MaintenancePlan plan;
};

struct ServiceStoreMaintenanceReportResult final {
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    uint64_t service_epoch = 0;
    uint64_t plan_fencing_revision = 0;
    uint64_t object_candidates = 0;
    uint64_t objects_removed = 0;
    uint64_t object_deferred = 0;
};

/**
 * 一个实例独占一条已完成 registration 的 Service pipe。
 *
 * reserve/lookup/acquire/pin/unpin 的 request ID 必须由调用方按重试语义稳定
 * 提供；client 不隐式替换 request key。client 只接受当前 protocol version
 * 的固定结构，传输失败或响应破坏后会关闭 pipe，后续调用统一失败。
 * Service 重启后的恢复不自动接管：调用方应以新 client registration 后，
 * 显式调用 reconcile_builder/reconcile_pin。
 */
class ServiceStoreClient final {
public:
    ~ServiceStoreClient();

    ServiceStoreClient(const ServiceStoreClient &) = delete;
    ServiceStoreClient &operator=(const ServiceStoreClient &) = delete;

    static std::unique_ptr<ServiceStoreClient> open(
        const ServiceStoreClientOptions &options,
        fastfs_status_t *status = nullptr,
        std::string *error = nullptr);

    /**
     * 同一 Service epoch、同一进程/peer 内，用上次注册 token 显式旋转 Worker 连接。
     * token 属于认证凭据；调用方不可写入普通日志或用 client_id/domain 代替。
     */
    static std::unique_ptr<ServiceStoreClient> reconnect(
        const ServiceStoreClientOptions &options,
        const fastfs_service_store_identity &previous_identity,
        fastfs_status_t *status = nullptr,
        std::string *error = nullptr);

    /** 在同一个已注册 Worker 进程中另开 Service pipe，沿用其活动 registration。
     * 不创建第二个 registration；所有请求仍由 Service 按当前 pipe peer/token 重认证。 */
    static std::unique_ptr<ServiceStoreClient> attach_worker_registration(
        const ServiceStoreClientOptions &options,
        const fastfs_service_store_identity &identity,
        fastfs_status_t *status = nullptr,
        std::string *error = nullptr);

    /** 同一 Service epoch 的 Worker registration token 轮换后更新 pipe 请求身份。 */
    bool refresh_worker_registration(
        const fastfs_service_store_identity &identity,
        std::string *error = nullptr);

    bool is_open() const noexcept;

    const fastfs_service_store_identity &identity() const noexcept
    {
        return identity_;
    }

    bool reserve(const BuildKey &key,
                 const fastfs_runtime_id &request_id,
                 ServiceStoreReserveResult *output,
                 std::string *error = nullptr);

    bool lookup(const BuildKey &key,
                const fastfs_runtime_id &request_id,
                ServiceStoreLookupResult *output,
                std::string *error = nullptr);

    bool acquire_builder(const fastfs_runtime_id &reservation_id,
                         const BuildKey &key,
                         const fastfs_runtime_id &request_id,
                         uint64_t now_unix_ms,
                         uint64_t lease_duration_ms,
                         ServiceStoreBuilderLeaseResult *output,
                         std::string *error = nullptr);

    bool renew_builder(const BuilderLease &lease,
                       const BuildKey &key,
                       uint64_t now_unix_ms,
                       uint64_t lease_duration_ms,
                       ServiceStoreBuilderLeaseResult *output,
                       std::string *error = nullptr);

    bool commit(const BuilderLease &lease,
                const BuildKey &key,
                uint64_t now_unix_ms,
                const ObjectDescriptor &descriptor,
                ServiceStoreOperationResult *output,
                std::string *error = nullptr);

    bool abort(const BuilderLease &lease,
               const BuildKey &key,
               uint64_t now_unix_ms,
               ServiceStoreOperationResult *output,
               std::string *error = nullptr);

    bool pin(const fastfs_runtime_id &request_id,
             const ObjectDescriptor &descriptor,
             const fastfs_runtime_id &holder_id,
             const fastfs_runtime_id &generation_id,
             ServiceStorePinResult *output,
             std::string *error = nullptr);

    /** Service 先 journal intent，再 pin/落 proof；Worker 不接触 owner journal 路径。 */
    bool pin_view(const fastfs_runtime_id &view_id,
                  const fastfs_runtime_id &generation_id,
                  const fastfs_runtime_id &pin_request_id,
                  const fastfs_runtime_id &unpin_request_id,
                  const fastfs_runtime_id &holder_id,
                  const ObjectDescriptor &descriptor,
                  ServiceStorePinResult *output,
                  std::string *error = nullptr);

    /**
     * Service-owned Worker 在首次 PIN_VIEW 前显式认领 machine-shared grant。
     * 请求只携带 opaque grant/view identity 与当前 registration proof；
     * descriptor、token 之外的 Store 凭据仍由 Service 从 journal 解析。
     */
    bool admit_machine_shared_view(
        const fastfs_request_key &request_key,
        const fastfs_runtime_id &grant_id,
        uint64_t grant_revision,
        const fastfs_mount_id &mount_id,
        const fastfs_view_id &view_id,
        const fastfs_generation_id &generation_id,
        fastfs_machine_shared_prepare_reply *output,
        std::string *error = nullptr);

    /** 原 Worker 在 Service epoch 换代后，按 Service owner journal 恢复
     * 当前 proof；请求不携带可伪造的 pin/descriptor 字段。 */
    bool reconcile_view(const fastfs_runtime_id &view_id,
                        const fastfs_runtime_id &generation_id,
                        const PinLease &old_proof,
                        ServiceStorePinResult *output,
                        std::string *error = nullptr);

    bool unpin(const PinLease &lease,
               const fastfs_runtime_id &request_id,
               ServiceStorePinResult *output,
               std::string *error = nullptr);

    /** 按本 Worker 的 view/generation journal proof 打开 Service 只读映射。 */
    bool open_section(const fastfs_runtime_id &view_id,
                      const fastfs_runtime_id &generation_id,
                      ServiceStoreSectionResult *output,
                      std::string *error = nullptr);
    /** Backend/Frontend 与 Worker section handle 均已关闭后再通知 Service。 */
    bool close_section(const fastfs_runtime_id &view_id,
                       const fastfs_runtime_id &generation_id,
                       fastfs_status_t *status = nullptr,
                       std::string *error = nullptr);

    /** 仅 Service journal 可解析的 owner proof 能释放该 view pin。 */
    bool unpin_view(const fastfs_runtime_id &view_id,
                    const PinLease &proof,
                    fastfs_status_t *status = nullptr,
                    std::string *error = nullptr);

    bool reconcile_builder(const BuilderLease &old_lease,
                           const BuildKey &key,
                           uint64_t now_unix_ms,
                           uint64_t lease_duration_ms,
                           ServiceStoreBuilderLeaseResult *output,
                           std::string *error = nullptr);

    bool reconcile_pin(const PinLease &old_lease,
                      ServiceStorePinResult *output,
                      std::string *error = nullptr);

    /** 旧 pin 应答丢失时按原 intent 恢复；仅限原已绑定安全域。 */
    bool recover_pin_intent(const fastfs_runtime_id &request_id,
                            const ObjectDescriptor &descriptor,
                            const fastfs_runtime_id &holder_id,
                            const fastfs_runtime_id &generation_id,
                            ServiceStorePinResult *output,
                            std::string *error = nullptr);

    /** 请求 Service 生成当前 domain 的有界 maintenance plan。 */
    bool maintenance_plan(
        const fastfs_runtime_id &request_id,
        uint64_t now_unix_ms,
        size_t max_object_candidates,
        size_t max_retained_roots,
        const std::vector<ObjectDescriptor> &object_candidates,
        const std::vector<ObjectDescriptor> &retained_objects,
        ServiceStoreMaintenancePlanResult *output,
        std::string *error = nullptr);

    /** 回报某个 plan 的全部候选结果；Store 删除动作仍发生在本地 Token 下。 */
    bool maintenance_report(
        const fastfs_runtime_id &request_id,
        const MaintenancePlan &plan,
        const std::vector<MaintenanceReportEntry> &entries,
        ServiceStoreMaintenanceReportResult *output,
        std::string *error = nullptr);

private:
    static std::unique_ptr<ServiceStoreClient> open_registration(
        const ServiceStoreClientOptions &options,
        const fastfs_service_store_identity *previous_identity,
        fastfs_status_t *status,
        std::string *error);

    ServiceStoreClient(HANDLE pipe,
                       fastfs_service_store_identity identity);

    bool transact_locked(uint32_t message_type,
                         const std::vector<uint8_t> &request_payload,
                         size_t expected_response_size,
                         std::vector<uint8_t> *response_payload,
                         std::string *error);

    bool decode_maintenance_plan_reply(
        const std::vector<uint8_t> &response,
        const fastfs_runtime_id &expected_request_id,
        ServiceStoreMaintenancePlanResult *output,
        std::string *error);

    bool make_store_request(uint32_t message_type,
                            const BuildKey &key,
                            const fastfs_runtime_id &request_id,
                            std::vector<uint8_t> *payload,
                            std::string *error) const;

    bool make_build_key_payload(const BuildKey &key,
                                size_t header_size,
                                fastfs_wire_span *span,
                                std::vector<uint8_t> *payload_tail,
                                std::string *error) const;

    bool make_descriptor_payload(const ObjectDescriptor &descriptor,
                                 size_t header_size,
                                 fastfs_wire_span *span,
                                 std::vector<uint8_t> *payload_tail,
                                 std::string *error) const;

    bool decode_builder_reply(const std::vector<uint8_t> &response,
                              const BuilderLease *expected_old,
                              const fastfs_runtime_id *expected_reservation,
                              const fastfs_runtime_id *expected_request_id,
                              bool require_new_proof,
                              ServiceStoreBuilderLeaseResult *output,
                              std::string *error);

    bool decode_operation_reply(const std::vector<uint8_t> &response,
                                const fastfs_runtime_id &expected_reservation,
                                ServiceStoreOperationResult *output,
                                std::string *error);

    bool decode_pin_reply(const std::vector<uint8_t> &response,
                          const PinLease &request_lease,
                          bool require_same_pin,
                          bool require_new_proof,
                          ServiceStorePinResult *output,
                          std::string *error);

    void invalidate_locked() noexcept;

    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    fastfs_service_store_identity identity_{};
    mutable std::mutex mutex_;
};

#if defined(FASTFS_TEST_DROP_PIN_REPLY)
// 仅独立客户端测试目标编译：Service 已确认 Active pin 后，丢弃一次 PIN 应答。
void set_test_drop_pin_reply_once(bool enabled);
#endif

} // namespace fastfs::shared_content_store
