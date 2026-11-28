#ifndef FASTFS_BOUND_ADMISSION_CONTEXT_H
#define FASTFS_BOUND_ADMISSION_CONTEXT_H

#include "bound_mount_operation_codec.h"
#include "source_owner_composition.h"
#include "../security/carrier_binding_audit.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace fastfs::service {

struct BoundAdmissionContextOptions final {
    bool enabled = false;
    std::optional<security::ReparsePolicy> reparse;
};

struct BoundAdmissionContextFailure final {
    DWORD error = ERROR_SUCCESS;
    const char *stage = "disabled";
    std::string detail;
};

constexpr uint32_t kBoundAdmissionRequiredRoles =
    static_cast<uint32_t>(CoveredPathRole::SourceReadExistingFile) |
    static_cast<uint32_t>(CoveredPathRole::MountControl) |
    static_cast<uint32_t>(CoveredPathRole::CarrierBindingAudit);

struct BoundAdmissionContextInput final {
    HANDLE pipe = nullptr;
    const SourceReadFixtureRoot *root = nullptr;
    std::wstring leaf;
    fastfs_request_key request_key{};
    std::vector<uint8_t> definition_bytes;
    const fastfs_mount_id *expected_mount_id = nullptr;
    RegistrationLease lease;
    SecurityId expected_manager_id{};
    uint64_t expected_epoch = 0;
    uint32_t requested_roles = kBoundAdmissionRequiredRoles;
};

class BoundAdmissionContextRegistry;

/* FA07.35：独立默认关闭的完整在线准入上下文（source-read + readonly mount control +
 * CarrierBindingAudit + RegisteredManagerPeer + TemporaryOwner + UserAdmissionFacts v1）。
 * 私有构造，不可拷贝/移动，不可从持久 UserAdmissionFacts 重建；
 * is_current 限单线程使用，失败永久失效并关闭自有 root/source/mount pin 与 carrier audit，
 * 绝不越权关闭表/视图共享的 process_handle/query_token；析构不自动 revoke 表项。 */
class BoundAdmissionContext final {
public:
    ~BoundAdmissionContext();
    BoundAdmissionContext(const BoundAdmissionContext &) = delete;
    BoundAdmissionContext &operator=(const BoundAdmissionContext &) = delete;
    BoundAdmissionContext(BoundAdmissionContext &&) = delete;
    BoundAdmissionContext &operator=(BoundAdmissionContext &&) = delete;

    const fastfs_request_key &request_key() const noexcept;
    const fastfs_mount_id &mount_id() const noexcept;
    const std::vector<uint8_t> &canonical_definition_bytes() const noexcept;
    const manager::CarrierBinding &carrier_binding() const noexcept;
    PathRoleCoverage role_coverage() const noexcept;
    const std::wstring &root_path() const noexcept;
    const std::wstring &source_path() const noexcept;
    const std::wstring &mount_path() const noexcept;
    const SourceObjectIdentity &source_identity() const noexcept;
    const PeerIdentity &peer_identity() const noexcept;
    const SecurityId &manager_id() const noexcept;
    uint64_t service_epoch() const noexcept;
    TemporaryOwnerBindDisposition disposition() const noexcept;
    const std::shared_ptr<const BoundTemporaryOwner> &owner() const noexcept;
    const UserAdmissionFacts &user_admission_facts() const noexcept;
    const security::CarrierBindingAuditSnapshot *carrier_audit_snapshot() const noexcept;

    // 借用句柄，调用方不得关闭；query_token 不可重模拟。
    HANDLE query_token() const noexcept;
    HANDLE process_handle() const noexcept;
    HANDLE root_metadata_pin() const noexcept;
    HANDLE source_metadata_pin() const noexcept;
    HANDLE mount_metadata_pin() const noexcept;

    bool is_current(BoundAdmissionContextFailure *failure = nullptr) noexcept;

private:
    friend class BoundAdmissionContextRegistry;
    struct Impl;
    explicit BoundAdmissionContext(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

/* 默认关闭、独占封装 TemporaryOwnerRegistry 与同锁 MetadataEntry 表（上限 256 项含 tombstone）。 */
class BoundAdmissionContextRegistry final {
public:
    explicit BoundAdmissionContextRegistry(
        std::shared_ptr<const ServiceSecurityRegistry> registry = {},
        const BoundAdmissionContextOptions &options = {}) noexcept;
    ~BoundAdmissionContextRegistry();
    BoundAdmissionContextRegistry(const BoundAdmissionContextRegistry &) = delete;
    BoundAdmissionContextRegistry &operator=(const BoundAdmissionContextRegistry &) = delete;

    std::unique_ptr<BoundAdmissionContext> admit(
        const BoundAdmissionContextInput &input,
        BoundAdmissionContextFailure *failure = nullptr) noexcept;

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    std::unique_ptr<BoundAdmissionContext> admit_fixture(
        const std::wstring &carrier_fixture_root,
        const BoundAdmissionContextInput &input,
        BoundAdmissionContextFailure *failure = nullptr) noexcept;
#endif

    bool is_current(const fastfs_request_key &key,
                    const std::shared_ptr<const BoundTemporaryOwner> &owner,
                    BoundAdmissionContextFailure *failure = nullptr) const noexcept;
    bool revoke(const fastfs_request_key &key,
                const std::shared_ptr<const BoundTemporaryOwner> &owner,
                BoundAdmissionContextFailure *failure = nullptr) noexcept;

private:
    friend class BoundAdmissionContext;
    struct State;
    std::unique_ptr<BoundAdmissionContext> admit_impl(
        const std::wstring *carrier_fixture_root,
        const BoundAdmissionContextInput &input,
        BoundAdmissionContextFailure *failure) noexcept;
    std::shared_ptr<State> state_;
};

} // namespace fastfs::service
#endif
