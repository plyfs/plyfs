#ifndef FASTFS_SOURCE_OWNER_COMPOSITION_H
#define FASTFS_SOURCE_OWNER_COMPOSITION_H

#include "bound_mount_definition_codec.h"
#include "service_source_read_capture.h"
#include "temporary_owner_binding.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace fastfs::service {

struct SourceOwnerCompositionOptions final {
    bool enabled = false;
};

enum class CoveredPathRole : uint32_t {
    None = 0,
    SourceReadExistingFile = 1u << 0,
    MountControl = 1u << 1,
    MountParentPlacement = 1u << 2,
    UpperWrite = 1u << 3,
    CarrierBindingAudit = 1u << 4,
};

struct PathRoleCoverage final {
    bool source_read_existing_file = false;
    bool mount_control = false;
    bool mount_parent_placement = false;
    bool upper_write = false;
    bool carrier_binding_audit = false;
};

struct SourceOwnerCompositionFailure final {
    DWORD error = ERROR_SUCCESS;
    const char *stage = "disabled";
};

struct SourceOwnerCompositionInput final {
    HANDLE pipe = nullptr;
    const SourceReadFixtureRoot *root = nullptr;
    std::wstring leaf;
    fastfs_request_key request_key{};
    std::vector<uint8_t> definition_bytes;
    const fastfs_mount_id *expected_mount_id = nullptr;
    RegistrationLease lease;
    SecurityId expected_manager_id{};
    uint64_t expected_epoch = 0;
    uint32_t requested_roles = static_cast<uint32_t>(CoveredPathRole::SourceReadExistingFile);
};

class SourceOwnerRequestRegistry;

/* FA07.33/34：source-only 部分观察与原 TemporaryOwner 组合结果。
 * 私有构造，不可拷贝/移动，不签发 UserAdmissionFacts 或 BoundAdmissionContext。
 * is_current 限单线程调用；失败关闭自有 root_pin/source_pin 并永久拒绝，
 * 但绝不关闭表/视图共享的 process_handle/query_token。析构不自动 revoke 表项。 */
class SourceOwnerBoundRequest final {
public:
    ~SourceOwnerBoundRequest();
    SourceOwnerBoundRequest(const SourceOwnerBoundRequest &) = delete;
    SourceOwnerBoundRequest &operator=(const SourceOwnerBoundRequest &) = delete;
    SourceOwnerBoundRequest(SourceOwnerBoundRequest &&) = delete;
    SourceOwnerBoundRequest &operator=(SourceOwnerBoundRequest &&) = delete;

    const fastfs_request_key &request_key() const noexcept;
    const fastfs_mount_id &mount_id() const noexcept;
    const std::vector<uint8_t> &canonical_definition_bytes() const noexcept;
    PathRoleCoverage role_coverage() const noexcept;
    const std::wstring &root_path() const noexcept;
    const std::wstring &source_path() const noexcept;
    const SourceObjectIdentity &source_identity() const noexcept;
    const PeerIdentity &peer_identity() const noexcept;
    const SecurityId &manager_id() const noexcept;
    uint64_t service_epoch() const noexcept;
    TemporaryOwnerBindDisposition disposition() const noexcept;
    const std::shared_ptr<const BoundTemporaryOwner> &owner() const noexcept;

    // 借用句柄，调用方不得关闭；query_token 不可重模拟。
    HANDLE query_token() const noexcept;
    HANDLE process_handle() const noexcept;
    HANDLE root_metadata_pin() const noexcept;
    HANDLE source_metadata_pin() const noexcept;

    bool is_current(SourceOwnerCompositionFailure *failure = nullptr) noexcept;

private:
    friend class SourceOwnerRequestRegistry;
    struct Impl;
    explicit SourceOwnerBoundRequest(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

/* FA07.33/34：默认关闭、独立封装的 source-only 组合表（上限 256 项含 tombstone）。
 * 独占封装 TemporaryOwnerRegistry 与同锁 RequestMetadata，不接收已拆分 peer/source。 */
class SourceOwnerRequestRegistry final {
public:
    explicit SourceOwnerRequestRegistry(
        std::shared_ptr<const ServiceSecurityRegistry> registry = {},
        const SourceOwnerCompositionOptions &options = {}) noexcept;
    ~SourceOwnerRequestRegistry();
    SourceOwnerRequestRegistry(const SourceOwnerRequestRegistry &) = delete;
    SourceOwnerRequestRegistry &operator=(const SourceOwnerRequestRegistry &) = delete;

    std::unique_ptr<SourceOwnerBoundRequest> capture_and_bind(
        const SourceOwnerCompositionInput &input,
        SourceOwnerCompositionFailure *failure = nullptr) noexcept;
    bool is_current(const fastfs_request_key &key,
                    const std::shared_ptr<const BoundTemporaryOwner> &owner,
                    SourceOwnerCompositionFailure *failure = nullptr) const noexcept;
    bool revoke(const fastfs_request_key &key,
                const std::shared_ptr<const BoundTemporaryOwner> &owner,
                SourceOwnerCompositionFailure *failure = nullptr) noexcept;

private:
    friend class SourceOwnerBoundRequest;
    struct State;
    std::shared_ptr<State> state_;
};

std::unique_ptr<SourceOwnerBoundRequest> capture_and_bind_source_owner_request(
    SourceOwnerRequestRegistry &registry,
    const SourceOwnerCompositionInput &input,
    SourceOwnerCompositionFailure *failure = nullptr) noexcept;

} // namespace fastfs::service
#endif
