#include "bound_admission_context.h"
#include "service_peer_capture_internal.h"

#include <sddl.h>

#include <cstring>
#include <mutex>
#include <utility>

namespace fastfs::service {
namespace {

constexpr size_t kMaxAdmissionEntries = 256;

void set_failure_impl(BoundAdmissionContextFailure *failure, const char *stage,
                      DWORD error, const std::string &detail) noexcept
{
    if (failure == nullptr) return;
    failure->error = (error == ERROR_SUCCESS) ? ERROR_INVALID_DATA : error;
    failure->stage = stage;
    try {
        failure->detail = detail;
    } catch (...) {
        failure->detail.clear();
    }
}

bool set_failure(BoundAdmissionContextFailure *failure, const char *stage,
                 DWORD error = ERROR_ACCESS_DENIED, const std::string &detail = {}) noexcept
{
    set_failure_impl(failure, stage, error, detail);
    return false;
}

void set_success(BoundAdmissionContextFailure *failure, const char *stage) noexcept
{
    if (failure != nullptr) *failure = {ERROR_SUCCESS, stage, {}};
}

bool valid_key(const fastfs_request_key &key) noexcept
{
    return fastfs_request_key_is_valid(&key) && key.struct_size == sizeof(key) &&
           key.client_id.struct_size == sizeof(key.client_id) &&
           key.request_id.struct_size == sizeof(key.request_id);
}

bool decode_utf8(const std::string &utf8, std::wstring *out)
{
    out->clear();
    if (utf8.empty()) return false;
    const int length = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (length <= 0) return false;
    std::wstring wide(static_cast<size_t>(length), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                            static_cast<int>(utf8.size()), wide.data(), length) != length) {
        return false;
    }
    *out = std::move(wide);
    return true;
}

bool parse_user_sid(const std::wstring &text, std::vector<uint8_t> *out)
{
    out->clear();
    if (text.empty()) return false;
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(text.c_str(), &sid) || sid == nullptr) return false;
    bool ok = false;
    if (IsValidSid(sid)) {
        const DWORD size = GetLengthSid(sid);
        if (size >= 8 && size <= SECURITY_MAX_SID_SIZE) {
            const auto *bytes = static_cast<const uint8_t *>(sid);
            out->assign(bytes, bytes + size);
            ok = true;
        }
    }
    LocalFree(sid);
    return ok;
}

bool file_id_equal(const FILE_ID_INFO &left, const FILE_ID_INFO &right) noexcept
{
    return left.VolumeSerialNumber == right.VolumeSerialNumber &&
           std::memcmp(left.FileId.Identifier, right.FileId.Identifier, 16) == 0;
}

FILE_ID_INFO to_file_id_info(const manager::MountDirectoryIdentity &identity) noexcept
{
    FILE_ID_INFO out{};
    out.VolumeSerialNumber = identity.volume_serial;
    std::memcpy(out.FileId.Identifier, identity.file_id.data(), 16);
    return out;
}

bool no_thread_token_present() noexcept
{
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token);
        return false;
    }
    return GetLastError() == ERROR_NO_TOKEN;
}

bool build_user_admission_facts(const PeerIdentity &peer, const SecurityId &manager_id,
                                uint64_t epoch, UserAdmissionFacts *out)
{
    UserAdmissionFacts facts;
    facts.schema_version = 1;
    facts.accepted_service_epoch = epoch;
    facts.manager_id = manager_id;
    facts.manager_pid = peer.process_id;
    facts.manager_creation_time = peer.process_creation_time;
    facts.logon_luid_low = peer.logon_session.LowPart;
    facts.logon_luid_high = static_cast<uint32_t>(peer.logon_session.HighPart);
    facts.session_id = peer.session_id;
    facts.integrity_rid = peer.integrity_rid;
    facts.user_sid = peer.user_sid;
    facts.logon_sid = peer.logon_sid;
    if (!validate_user_admission_facts(facts)) return false;
    *out = std::move(facts);
    return true;
}

struct MetadataEntry final {
    fastfs_request_key request_key{};
    fastfs_mount_id mount_id{};
    std::vector<uint8_t> canonical_definition_bytes;
    manager::CarrierBinding binding;
    uint32_t covered_roles = 0;
    std::wstring root_path;
    std::wstring source_path;
    std::wstring mount_path;
    FILE_ID_INFO root_identity{};
    SourceObjectIdentity source_identity{};
    FILE_ID_INFO mount_identity{};
    UserAdmissionFacts user_facts;
    std::shared_ptr<const BoundTemporaryOwner> owner;
    bool revoked = false;
};

bool metadata_matches(const MetadataEntry &recorded, const fastfs_mount_id &mount_id,
                      const std::vector<uint8_t> &canonical_definition_bytes,
                      uint32_t covered_roles, const detail::SourceReadWindow &window,
                      const SourceObjectIdentity &source_id) noexcept
{
    return fastfs_runtime_id_equal(&recorded.mount_id, &mount_id) &&
           recorded.canonical_definition_bytes == canonical_definition_bytes &&
           recorded.covered_roles == covered_roles &&
           recorded.root_path == window.root_path &&
           recorded.source_path == window.source_path &&
           recorded.mount_path == window.mount_path &&
           file_id_equal(recorded.root_identity, window.root_identity) &&
           recorded.source_identity.volume_serial == source_id.volume_serial &&
           recorded.source_identity.file_id == source_id.file_id &&
           file_id_equal(recorded.mount_identity, window.expected_mount_identity);
}

} // namespace

struct BoundAdmissionContextRegistry::State final {
    State(std::shared_ptr<const ServiceSecurityRegistry> registry,
          const BoundAdmissionContextOptions &options) noexcept
        : enabled(options.enabled),
          reparse(options.reparse),
          security_registry(std::move(registry)),
          owner_registry(security_registry, {options.enabled}) {}

    const bool enabled;
    const std::optional<security::ReparsePolicy> reparse;
    const std::shared_ptr<const ServiceSecurityRegistry> security_registry;
    mutable std::mutex mutex;
    TemporaryOwnerRegistry owner_registry;
    std::vector<std::shared_ptr<MetadataEntry>> entries;

    bool is_current_locked(const fastfs_request_key &key,
                           const std::shared_ptr<const BoundTemporaryOwner> &owner,
                           BoundAdmissionContextFailure *failure) const noexcept
    {
        for (const auto &entry : entries) {
            if (entry->owner != owner || !fastfs_request_key_equal(&entry->request_key, &key)) {
                continue;
            }
            if (entry->revoked) {
                return set_failure(failure, "owner-revoked", ERROR_ACCESS_DENIED);
            }
            TemporaryOwnerBindingFailure owner_failure;
            if (!owner_registry.is_current(key, owner, &owner_failure)) {
                entry->revoked = true;
                return set_failure(failure, owner_failure.stage, owner_failure.error);
            }
            set_success(failure, "current");
            return true;
        }
        return set_failure(failure, "owner-unrecognized", ERROR_ACCESS_DENIED);
    }
};

struct BoundAdmissionContext::Impl final {
    std::weak_ptr<BoundAdmissionContextRegistry::State> registry_state;
    std::shared_ptr<const MetadataEntry> metadata;
    std::shared_ptr<const BoundTemporaryOwner> owner;
    TemporaryOwnerBindDisposition disposition = TemporaryOwnerBindDisposition::Created;
    detail::SourceReadWindow window;
    SourceObjectIdentity source_identity{};
    std::unique_ptr<security::CarrierBindingAudit> carrier_audit;
    bool invalidated = false;

    void invalidate() noexcept
    {
        invalidated = true;
        if (window.mount_pin != nullptr) {
            CloseHandle(std::exchange(window.mount_pin, nullptr));
        }
        if (window.source_pin != nullptr) {
            CloseHandle(std::exchange(window.source_pin, nullptr));
        }
        if (window.root_pin != nullptr) {
            CloseHandle(std::exchange(window.root_pin, nullptr));
        }
        if (carrier_audit) {
            carrier_audit->reset();
        }
    }
};

BoundAdmissionContext::BoundAdmissionContext(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

BoundAdmissionContext::~BoundAdmissionContext() = default;

const fastfs_request_key &BoundAdmissionContext::request_key() const noexcept
{
    return impl_->metadata->request_key;
}

const fastfs_mount_id &BoundAdmissionContext::mount_id() const noexcept
{
    return impl_->metadata->mount_id;
}

const std::vector<uint8_t> &BoundAdmissionContext::canonical_definition_bytes() const noexcept
{
    return impl_->metadata->canonical_definition_bytes;
}

const manager::CarrierBinding &BoundAdmissionContext::carrier_binding() const noexcept
{
    return impl_->metadata->binding;
}

PathRoleCoverage BoundAdmissionContext::role_coverage() const noexcept
{
    PathRoleCoverage coverage{};
    coverage.source_read_existing_file =
        (impl_->metadata->covered_roles & static_cast<uint32_t>(CoveredPathRole::SourceReadExistingFile)) != 0;
    coverage.mount_control =
        (impl_->metadata->covered_roles & static_cast<uint32_t>(CoveredPathRole::MountControl)) != 0;
    coverage.carrier_binding_audit =
        (impl_->metadata->covered_roles & static_cast<uint32_t>(CoveredPathRole::CarrierBindingAudit)) != 0;
    return coverage;
}

const std::wstring &BoundAdmissionContext::root_path() const noexcept
{
    return impl_->metadata->root_path;
}

const std::wstring &BoundAdmissionContext::source_path() const noexcept
{
    return impl_->metadata->source_path;
}

const std::wstring &BoundAdmissionContext::mount_path() const noexcept
{
    return impl_->metadata->mount_path;
}

const SourceObjectIdentity &BoundAdmissionContext::source_identity() const noexcept
{
    return impl_->source_identity;
}

const PeerIdentity &BoundAdmissionContext::peer_identity() const noexcept
{
    return impl_->owner->peer().identity();
}

const SecurityId &BoundAdmissionContext::manager_id() const noexcept
{
    return impl_->owner->manager_id();
}

uint64_t BoundAdmissionContext::service_epoch() const noexcept
{
    return impl_->owner->service_epoch();
}

TemporaryOwnerBindDisposition BoundAdmissionContext::disposition() const noexcept
{
    return impl_->disposition;
}

const std::shared_ptr<const BoundTemporaryOwner> &BoundAdmissionContext::owner() const noexcept
{
    return impl_->owner;
}

const UserAdmissionFacts &BoundAdmissionContext::user_admission_facts() const noexcept
{
    return impl_->metadata->user_facts;
}

const security::CarrierBindingAuditSnapshot *BoundAdmissionContext::carrier_audit_snapshot() const noexcept
{
    if (impl_->invalidated || !impl_->carrier_audit) return nullptr;
    return impl_->carrier_audit->snapshot();
}

HANDLE BoundAdmissionContext::query_token() const noexcept
{
    return impl_->owner->peer().query_token();
}

HANDLE BoundAdmissionContext::process_handle() const noexcept
{
    return impl_->owner->peer().process_handle();
}

HANDLE BoundAdmissionContext::root_metadata_pin() const noexcept
{
    return impl_->window.root_pin;
}

HANDLE BoundAdmissionContext::source_metadata_pin() const noexcept
{
    return impl_->window.source_pin;
}

HANDLE BoundAdmissionContext::mount_metadata_pin() const noexcept
{
    return impl_->window.mount_pin;
}

bool BoundAdmissionContext::is_current(BoundAdmissionContextFailure *failure) noexcept
{
    if (failure != nullptr) *failure = {};
    if (impl_->invalidated) {
        return set_failure(failure, "admission-invalidated", ERROR_ACCESS_DENIED);
    }
    const auto fail_and_invalidate = [this, failure](const char *stage, DWORD error,
                                                     const std::string &detail = {}) {
        impl_->invalidate();
        return set_failure(failure, stage, error, detail);
    };
    try {
        auto state = impl_->registry_state.lock();
        if (!state) {
            return fail_and_invalidate("admission-registry-gone", ERROR_ACCESS_DENIED);
        }
        if (!no_thread_token_present()) {
            return fail_and_invalidate("prior-thread-token", ERROR_BAD_IMPERSONATION_LEVEL);
        }
        BoundAdmissionContextFailure table_failure;
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            if (!state->is_current_locked(impl_->metadata->request_key, impl_->owner, &table_failure)) {
                return fail_and_invalidate(table_failure.stage, table_failure.error, table_failure.detail);
            }
        }
        if (!detail::revalidate_source_read_pins(impl_->window)) {
            return fail_and_invalidate("path-pin-recheck", ERROR_ACCESS_DENIED);
        }
        std::string audit_error;
        if (!impl_->carrier_audit ||
            impl_->carrier_audit->revalidate(&audit_error) != FASTFS_STATUS_OK ||
            impl_->carrier_audit->snapshot() == nullptr) {
            return fail_and_invalidate("carrier-audit-revalidate", ERROR_ACCESS_DENIED, audit_error);
        }
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            if (!state->is_current_locked(impl_->metadata->request_key, impl_->owner, &table_failure)) {
                return fail_and_invalidate(table_failure.stage, table_failure.error, table_failure.detail);
            }
        }
        set_success(failure, "admission-current");
        return true;
    } catch (...) {
        return fail_and_invalidate("admission-query-exception", ERROR_ACCESS_DENIED);
    }
}

BoundAdmissionContextRegistry::BoundAdmissionContextRegistry(
    std::shared_ptr<const ServiceSecurityRegistry> registry,
    const BoundAdmissionContextOptions &options) noexcept
{
    try {
        state_ = std::make_shared<State>(std::move(registry), options);
    } catch (...) {
        state_.reset();
    }
}

BoundAdmissionContextRegistry::~BoundAdmissionContextRegistry() = default;

bool BoundAdmissionContextRegistry::is_current(
    const fastfs_request_key &key, const std::shared_ptr<const BoundTemporaryOwner> &owner,
    BoundAdmissionContextFailure *failure) const noexcept
{
    if (!state_ || !state_->enabled) {
        return set_failure(failure, "disabled", ERROR_NOT_SUPPORTED);
    }
    if (!valid_key(key) || !owner) {
        return set_failure(failure, "admission-input", ERROR_INVALID_PARAMETER);
    }
    try {
        std::lock_guard<std::mutex> lock(state_->mutex);
        return state_->is_current_locked(key, owner, failure);
    } catch (...) {
        return set_failure(failure, "admission-query-exception", ERROR_ACCESS_DENIED);
    }
}

bool BoundAdmissionContextRegistry::revoke(
    const fastfs_request_key &key, const std::shared_ptr<const BoundTemporaryOwner> &owner,
    BoundAdmissionContextFailure *failure) noexcept
{
    if (!state_ || !state_->enabled) {
        return set_failure(failure, "disabled", ERROR_NOT_SUPPORTED);
    }
    if (!valid_key(key) || !owner) {
        return set_failure(failure, "admission-input", ERROR_INVALID_PARAMETER);
    }
    try {
        std::lock_guard<std::mutex> lock(state_->mutex);
        for (auto &entry : state_->entries) {
            if (entry->owner != owner || !fastfs_request_key_equal(&entry->request_key, &key)) {
                continue;
            }
            TemporaryOwnerBindingFailure owner_failure;
            if (!state_->owner_registry.revoke(key, owner, &owner_failure)) {
                return set_failure(failure, owner_failure.stage, owner_failure.error);
            }
            entry->revoked = true;
            set_success(failure, "revoked");
            return true;
        }
        return set_failure(failure, "owner-unrecognized", ERROR_ACCESS_DENIED);
    } catch (...) {
        return set_failure(failure, "admission-revoke-exception", ERROR_ACCESS_DENIED);
    }
}

std::unique_ptr<BoundAdmissionContext> BoundAdmissionContextRegistry::admit(
    const BoundAdmissionContextInput &input,
    BoundAdmissionContextFailure *failure) noexcept
{
    return admit_impl(nullptr, input, failure);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
std::unique_ptr<BoundAdmissionContext> BoundAdmissionContextRegistry::admit_fixture(
    const std::wstring &carrier_fixture_root,
    const BoundAdmissionContextInput &input,
    BoundAdmissionContextFailure *failure) noexcept
{
    if (carrier_fixture_root.empty()) {
        set_failure(failure, "admission-fixture-root", ERROR_INVALID_PARAMETER);
        return {};
    }
    return admit_impl(&carrier_fixture_root, input, failure);
}
#endif

std::unique_ptr<BoundAdmissionContext> BoundAdmissionContextRegistry::admit_impl(
    const std::wstring *carrier_fixture_root,
    const BoundAdmissionContextInput &input,
    BoundAdmissionContextFailure *failure) noexcept
{
    if (failure != nullptr) *failure = {};
    const auto fail = [failure](const char *stage, DWORD error = ERROR_ACCESS_DENIED,
                                const std::string &detail = {}) {
        set_failure(failure, stage, error, detail);
        return std::unique_ptr<BoundAdmissionContext>{};
    };
    if (!state_ || !state_->enabled) return fail("disabled", ERROR_NOT_SUPPORTED);
    if (!state_->security_registry || input.pipe == nullptr || input.pipe == INVALID_HANDLE_VALUE ||
        (input.root == nullptr && !input.leaf.empty())) {
        return fail("admission-input", ERROR_INVALID_PARAMETER);
    }
    if (input.requested_roles != kBoundAdmissionRequiredRoles) {
        return fail("unsupported-role", ERROR_NOT_SUPPORTED);
    }
    if (!valid_key(input.request_key)) {
        return fail("request-key", ERROR_INVALID_PARAMETER);
    }
    if (!input.lease.is_valid() || input.lease.role != RegistrationRole::Manager ||
        !security_id_is_zero(input.lease.previous_registration_token)) {
        return fail("manager-lease");
    }
    if (security_id_is_zero(input.expected_manager_id) ||
        !security_id_equal(input.expected_manager_id, input.lease.stable_id)) {
        return fail("manager-id");
    }
    if (input.expected_epoch == 0 || input.expected_epoch != input.lease.service_epoch) {
        return fail("expected-epoch");
    }

    try {
        // 阶段 1：纯内存零副作用预检。
        if (input.root != nullptr && !detail::validate_source_leaf_shape(input.leaf)) {
            return fail("source-leaf-shape", ERROR_NOT_SUPPORTED);
        }
        BoundMountDefinition parsed;
        if (!decode_bound_mount_definition(input.definition_bytes, &parsed, {true})) {
            return fail("definition-codec", ERROR_INVALID_DATA);
        }
        if (!parsed.definition.upper_path.empty()) {
            return fail("unsupported-upper-role", ERROR_NOT_SUPPORTED);
        }
        if (input.expected_mount_id != nullptr &&
            (!fastfs_runtime_id_is_valid(input.expected_mount_id) ||
             !fastfs_runtime_id_equal(input.expected_mount_id, &parsed.definition.mount_id))) {
            return fail("mount-id-mismatch", ERROR_INVALID_DATA);
        }
        std::wstring decoded_source;
        if (!decode_utf8(parsed.definition.source, &decoded_source) ||
            (input.root != nullptr && decoded_source != input.root->path() + L"\\" + input.leaf)) {
            return fail("source-path-mismatch", ERROR_INVALID_DATA);
        }
        std::vector<uint8_t> expected_user_sid;
        if (!parse_user_sid(parsed.binding.user_sid, &expected_user_sid)) {
            return fail("binding-user-sid", ERROR_INVALID_DATA);
        }
        const FILE_ID_INFO expected_mount_identity = to_file_id_info(parsed.binding.leaf_identity);

        // 阶段 2：独占 pipe 同次捕获与 source-read + readonly-mount-control 授权（不持表锁）。
        auto impl = std::make_unique<BoundAdmissionContext::Impl>();
        auto registration = std::make_unique<const detail::SourceRegistration>(
            state_->security_registry, input.lease, input.expected_manager_id, input.expected_epoch);
        ServicePeerCaptureFailure capture_failure;
        const bool source_prepared =
            input.root != nullptr
                ? detail::prepare_source_read_window(
                      *input.root, input.leaf, std::move(registration), std::move(expected_user_sid),
                      impl->window, &capture_failure)
                : detail::prepare_production_source_read_window(
                      decoded_source, std::move(registration), std::move(expected_user_sid),
                      impl->window, &capture_failure);
        if (!source_prepared ||
            !detail::configure_readonly_mount_window(
                parsed.binding.leaf_path, expected_mount_identity, impl->window, &capture_failure)) {
            return fail(capture_failure.stage, capture_failure.error);
        }
        auto peer = detail::PeerCaptureAccess::run(input.pipe, {true}, &impl->window, &capture_failure);
        impl->window.original_root = nullptr;
        if (!peer) {
            return fail(capture_failure.stage, capture_failure.error);
        }

        // 阶段 3：Service 原身份（无 thread token）执行 CarrierBindingAudit（仍在表操作前，零 tombstone 污染）。
        impl->carrier_audit = std::make_unique<security::CarrierBindingAudit>();
        security::CarrierBindingAuditOptions audit_options{true, state_->reparse};
        std::string audit_error;
        fastfs_status_t audit_status = FASTFS_STATUS_UNSUPPORTED;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (carrier_fixture_root != nullptr) {
            audit_status = impl->carrier_audit->open_fixture(
                *carrier_fixture_root, parsed.binding, parsed.definition.mount_id,
                peer->query_token(), audit_options, &audit_error);
        } else {
            audit_status = impl->carrier_audit->open(
                parsed.binding, parsed.definition.mount_id,
                peer->query_token(), audit_options, &audit_error);
        }
#else
        (void)carrier_fixture_root;
        audit_status = impl->carrier_audit->open(
            parsed.binding, parsed.definition.mount_id,
            peer->query_token(), audit_options, &audit_error);
#endif
        if (audit_status != FASTFS_STATUS_OK || impl->carrier_audit->snapshot() == nullptr) {
            return fail("carrier-binding-audit", ERROR_ACCESS_DENIED, audit_error);
        }

        // 阶段 4：同步绑定 RegisteredManagerPeer、生成 UserAdmissionFacts v1 并完成输出/元数据预分配。
        ManagerRegistrationBindingFailure reg_failure;
        auto reg_peer = detail::SourceOwnerCompositionAccess::bind_synchronized(
            std::move(peer), state_->security_registry, input.lease,
            input.expected_manager_id, input.expected_epoch, &reg_failure);
        if (!reg_peer) {
            return fail(reg_failure.stage, reg_failure.error);
        }

        UserAdmissionFacts facts;
        if (!build_user_admission_facts(
                reg_peer->peer().identity(), input.expected_manager_id, input.expected_epoch, &facts)) {
            return fail("user-admission-facts", ERROR_INVALID_DATA);
        }

        impl->registry_state = state_;
        impl->source_identity.volume_serial = impl->window.source_identity.VolumeSerialNumber;
        std::memcpy(impl->source_identity.file_id.data(),
                    impl->window.source_identity.FileId.Identifier, 16);

        auto prepared_meta = std::make_shared<MetadataEntry>();
        prepared_meta->request_key = input.request_key;
        prepared_meta->mount_id = parsed.definition.mount_id;
        prepared_meta->canonical_definition_bytes = input.definition_bytes;
        prepared_meta->binding = std::move(parsed.binding);
        prepared_meta->covered_roles = input.requested_roles;
        prepared_meta->root_path = impl->window.root_path;
        prepared_meta->source_path = impl->window.source_path;
        prepared_meta->mount_path = impl->window.mount_path;
        prepared_meta->root_identity = impl->window.root_identity;
        prepared_meta->source_identity = impl->source_identity;
        prepared_meta->mount_identity = impl->window.expected_mount_identity;
        prepared_meta->user_facts = std::move(facts);

        auto result = std::unique_ptr<BoundAdmissionContext>(
            new BoundAdmissionContext(std::move(impl)));

        std::shared_ptr<MetadataEntry> existing;
        std::unique_ptr<TemporaryOwnerBindReceipt> receipt;
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            for (const auto &entry : state_->entries) {
                if (fastfs_request_key_equal(&entry->request_key, &input.request_key)) {
                    existing = entry;
                    break;
                }
            }
            if (existing) {
                if (existing->revoked) {
                    return fail("owner-revoked");
                }
                if (!metadata_matches(*existing, parsed.definition.mount_id, input.definition_bytes,
                                      input.requested_roles, result->impl_->window,
                                      result->impl_->source_identity)) {
                    return fail("request-conflict");
                }
            } else {
                if (state_->entries.size() >= kMaxAdmissionEntries) {
                    return fail("owner-capacity", ERROR_BUSY);
                }
                state_->entries.reserve(state_->entries.size() + 1);
            }

            // 阶段 5：同锁调用 bind_with_receipt 与 noexcept 发布。
            TemporaryOwnerBindingFailure owner_failure;
            receipt = state_->owner_registry.bind_with_receipt(
                input.request_key, std::move(reg_peer), &owner_failure);
            if (!receipt) {
                if (existing && std::strcmp(owner_failure.stage, "owner-revoked") == 0) {
                    existing->revoked = true;
                }
                return fail(owner_failure.stage, owner_failure.error);
            }

            const bool is_created = receipt->disposition() == TemporaryOwnerBindDisposition::Created;
            if (is_created != !existing) {
                if (is_created) {
                    (void)state_->owner_registry.compensate_created(*receipt);
                }
                return fail("admission-disposition-mismatch", ERROR_INTERNAL_ERROR);
            }
            if (is_created) {
                prepared_meta->owner = receipt->owner();
                state_->entries.push_back(prepared_meta);
                result->impl_->metadata = std::move(prepared_meta);
            } else {
                result->impl_->metadata = std::move(existing);
            }
            result->impl_->owner = receipt->owner();
            result->impl_->disposition = receipt->disposition();
        }

        // 阶段 6 & 7：释放表锁后执行返回前复核（不持表锁做磁盘 I/O）；失败仅 Created 精确补偿。
        const auto compensate_if_created = [&]() noexcept {
            if (receipt->disposition() != TemporaryOwnerBindDisposition::Created) return;
            std::lock_guard<std::mutex> comp_lock(state_->mutex);
            (void)state_->owner_registry.compensate_created(*receipt);
            for (auto &entry : state_->entries) {
                if (entry->owner == receipt->owner()) entry->revoked = true;
            }
        };
        BoundAdmissionContextFailure recheck_failure;
        if (!is_current(input.request_key, receipt->owner(), &recheck_failure)) {
            compensate_if_created();
            return fail(recheck_failure.stage, recheck_failure.error, recheck_failure.detail);
        }
        if (!detail::revalidate_source_read_pins(result->impl_->window)) {
            compensate_if_created();
            return fail("admission-post-bind-recheck");
        }
        std::string recheck_audit_error;
        fastfs_status_t recheck_audit_status = FASTFS_STATUS_INTERNAL;
        try {
            recheck_audit_status = result->impl_->carrier_audit->revalidate(&recheck_audit_error);
        } catch (...) {
            recheck_audit_status = FASTFS_STATUS_INTERNAL;
            recheck_audit_error.clear();
        }
        if (recheck_audit_status != FASTFS_STATUS_OK ||
            result->impl_->carrier_audit->snapshot() == nullptr) {
            compensate_if_created();
            return fail("admission-post-bind-carrier-audit", ERROR_ACCESS_DENIED, recheck_audit_error);
        }
        if (!is_current(input.request_key, receipt->owner(), &recheck_failure)) {
            compensate_if_created();
            return fail(recheck_failure.stage, recheck_failure.error, recheck_failure.detail);
        }

        set_success(failure, receipt->disposition() == TemporaryOwnerBindDisposition::Created
                                 ? "admitted-created"
                                 : "admitted-replayed");
        return result;
    } catch (...) {
        return fail("admission-exception", ERROR_NOT_ENOUGH_MEMORY);
    }
}

} // namespace fastfs::service
