#ifndef FASTFS_BOUND_MOUNT_OPERATION_COORDINATOR_H
#define FASTFS_BOUND_MOUNT_OPERATION_COORDINATOR_H

#include "bound_admission_context.h"
#include "bound_mount_operation_protocol.h"
#include "compatible_mount_operation_table.h"

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace fastfs::service {

struct BoundMountOperationWireOptions final {
    bool enabled = false;
};

struct BoundMountOperationSubmitRequest final {
    fastfs_service_bound_mount_operation_submit_request header{};
    BoundMountDefinition definition;
    std::vector<uint8_t> canonical_definition_bytes;
    std::array<uint8_t, 32> target_definition_digest{};
};

/* 默认关闭、无副作用的 CARRIER_BOUND_OPERATION_V1 SUBMIT 请求/回复 wire 编解码。 */
bool encode_bound_mount_operation_submit_request(
    const fastfs_service_bound_mount_operation_submit_request &header,
    const BoundMountDefinition &definition,
    std::vector<uint8_t> *out,
    const BoundMountOperationWireOptions &options = {});

bool decode_bound_mount_operation_submit_request(
    const std::vector<uint8_t> &payload,
    BoundMountOperationSubmitRequest *out,
    const BoundMountOperationWireOptions &options = {});

bool encode_bound_mount_operation_reply(
    const fastfs_service_bound_mount_operation_reply &reply,
    std::vector<uint8_t> *out,
    const BoundMountOperationWireOptions &options = {});

bool decode_bound_mount_operation_reply(
    const std::vector<uint8_t> &payload,
    fastfs_service_bound_mount_operation_reply *out,
    const BoundMountOperationWireOptions &options = {});

struct BoundMountOperationCoordinatorOptions final {
    bool enabled = false;
    std::optional<security::ReparsePolicy> reparse;
};

struct BoundMountOperationSubmitInput final {
    HANDLE pipe = nullptr;
    const SourceReadFixtureRoot *source_root = nullptr;
    std::wstring source_leaf;
    std::vector<uint8_t> wire_payload;
    RegistrationLease lease;
};

struct BoundMountOperationSubmitOutcome final {
    fastfs_status_t status = FASTFS_STATUS_UNSUPPORTED;
    const char *stage = "disabled";
    std::string detail;
    fastfs_service_bound_mount_operation_reply reply{};
    std::vector<uint8_t> reply_bytes;
    std::optional<BoundMountOperation> accepted_operation;
    std::vector<uint8_t> encoded_operation_v10;
};

/* FA07.36：默认关闭、独立封装 CompatibleMountOperationTable 与 BoundAdmissionContextRegistry
 * 的表内受绑操作协同器。先无锁完成 wire 解码、同次 OS 准入（source/mount/CarrierBindingAudit）
 * 与 v10 容器预算预检，再持表锁完成新旧键冲突、active mount 冲突与 128 容量校验；表内拒绝
 * 仅精确补偿本次 Created 的临时 owner，Replayed 绝不误撤。未接入产品 Host/pipe/Worker。 */
class BoundMountOperationCoordinator final {
public:
    explicit BoundMountOperationCoordinator(
        std::shared_ptr<const ServiceSecurityRegistry> registry = {},
        const BoundMountOperationCoordinatorOptions &options = {}) noexcept;
    ~BoundMountOperationCoordinator();

    BoundMountOperationCoordinator(const BoundMountOperationCoordinator &) = delete;
    BoundMountOperationCoordinator &operator=(const BoundMountOperationCoordinator &) = delete;

    bool seed_compatible_table(
        const std::vector<std::vector<uint8_t>> &raw_records,
        std::string *error = nullptr);

    BoundMountOperationSubmitOutcome submit_wire(
        const BoundMountOperationSubmitInput &input) noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    BoundMountOperationSubmitOutcome submit_wire_fixture(
        const std::wstring &carrier_fixture_root,
        const BoundMountOperationSubmitInput &input) noexcept;
#endif

    CompatibleMountOperationTable table_snapshot() const;

    bool is_admission_context_live(
        const fastfs_request_key &key,
        BoundAdmissionContextFailure *failure = nullptr) const noexcept;

    bool revoke_admission_context(
        const fastfs_request_key &key,
        BoundAdmissionContextFailure *failure = nullptr) noexcept;

private:
    struct InstalledEntry final {
        fastfs_request_key key{};
        mutable std::mutex ctx_mutex;
        std::shared_ptr<BoundAdmissionContext> ctx;
    };

    BoundMountOperationSubmitOutcome submit_wire_impl(
        const std::wstring *carrier_fixture_root,
        const BoundMountOperationSubmitInput &input) noexcept;

    const bool enabled_;
    BoundAdmissionContextRegistry admission_registry_;
    mutable std::mutex mutex_;
    CompatibleMountOperationTable operations_;
    std::vector<std::shared_ptr<InstalledEntry>> installed_;
};

} // namespace fastfs::service

#endif /* FASTFS_BOUND_MOUNT_OPERATION_COORDINATOR_H */
