#include "source_owner_composition.h"
#include "service_peer_capture_internal.h"

#include <sddl.h>

#include <cstring>
#include <mutex>
#include <utility>

namespace fastfs::service {
namespace {

constexpr size_t kMaxCompositionEntries = 256;

bool set_failure(SourceOwnerCompositionFailure *failure, const char *stage,
                 DWORD error = ERROR_ACCESS_DENIED) noexcept
{
    if (failure != nullptr) *failure = {error == ERROR_SUCCESS ? ERROR_INVALID_DATA : error, stage};
    return false;
}

void set_success(SourceOwnerCompositionFailure *failure, const char *stage) noexcept
{
    if (failure != nullptr) *failure = {ERROR_SUCCESS, stage};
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

bool no_thread_token_present() noexcept
{
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token);
        return false;
    }
    return GetLastError() == ERROR_NO_TOKEN;
}

struct MetadataEntry final {
    fastfs_request_key request_key{};
    fastfs_mount_id mount_id{};
    std::vector<uint8_t> canonical_definition_bytes;
    uint32_t covered_roles = 0;
    std::wstring root_path;
    std::wstring source_path;
    FILE_ID_INFO root_identity{};
    SourceObjectIdentity source_identity{};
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
           file_id_equal(recorded.root_identity, window.root_identity) &&
           recorded.source_identity.volume_serial == source_id.volume_serial &&
           recorded.source_identity.file_id == source_id.file_id;
}

} // namespace

struct SourceOwnerRequestRegistry::State final {
    State(std::shared_ptr<const ServiceSecurityRegistry> registry, bool is_enabled) noexcept
        : enabled(is_enabled),
          security_registry(std::move(registry)),
          owner_registry(security_registry, {is_enabled}) {}

    const bool enabled;
    const std::shared_ptr<const ServiceSecurityRegistry> security_registry;
    mutable std::mutex mutex;
    TemporaryOwnerRegistry owner_registry;
    std::vector<std::shared_ptr<MetadataEntry>> entries;

    bool is_current_locked(const fastfs_request_key &key,
                           const std::shared_ptr<const BoundTemporaryOwner> &owner,
                           SourceOwnerCompositionFailure *failure) const noexcept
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

struct SourceOwnerBoundRequest::Impl final {
    std::weak_ptr<SourceOwnerRequestRegistry::State> registry_state;
    std::shared_ptr<const MetadataEntry> metadata;
    std::shared_ptr<const BoundTemporaryOwner> owner;
    TemporaryOwnerBindDisposition disposition = TemporaryOwnerBindDisposition::Created;
    detail::SourceReadWindow window;
    SourceObjectIdentity source_identity{};
    bool invalidated = false;

    void invalidate() noexcept
    {
        invalidated = true;
        if (window.source_pin != nullptr) {
            CloseHandle(std::exchange(window.source_pin, nullptr));
        }
        if (window.root_pin != nullptr) {
            CloseHandle(std::exchange(window.root_pin, nullptr));
        }
    }
};

SourceOwnerBoundRequest::SourceOwnerBoundRequest(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

SourceOwnerBoundRequest::~SourceOwnerBoundRequest() = default;

const fastfs_request_key &SourceOwnerBoundRequest::request_key() const noexcept
{
    return impl_->metadata->request_key;
}

const fastfs_mount_id &SourceOwnerBoundRequest::mount_id() const noexcept
{
    return impl_->metadata->mount_id;
}

const std::vector<uint8_t> &SourceOwnerBoundRequest::canonical_definition_bytes() const noexcept
{
    return impl_->metadata->canonical_definition_bytes;
}

PathRoleCoverage SourceOwnerBoundRequest::role_coverage() const noexcept
{
    PathRoleCoverage coverage{};
    coverage.source_read_existing_file =
        impl_->metadata->covered_roles == static_cast<uint32_t>(CoveredPathRole::SourceReadExistingFile);
    return coverage;
}

const std::wstring &SourceOwnerBoundRequest::root_path() const noexcept
{
    return impl_->metadata->root_path;
}

const std::wstring &SourceOwnerBoundRequest::source_path() const noexcept
{
    return impl_->metadata->source_path;
}

const SourceObjectIdentity &SourceOwnerBoundRequest::source_identity() const noexcept
{
    return impl_->source_identity;
}

const PeerIdentity &SourceOwnerBoundRequest::peer_identity() const noexcept
{
    return impl_->owner->peer().identity();
}

const SecurityId &SourceOwnerBoundRequest::manager_id() const noexcept
{
    return impl_->owner->manager_id();
}

uint64_t SourceOwnerBoundRequest::service_epoch() const noexcept
{
    return impl_->owner->service_epoch();
}

TemporaryOwnerBindDisposition SourceOwnerBoundRequest::disposition() const noexcept
{
    return impl_->disposition;
}

const std::shared_ptr<const BoundTemporaryOwner> &SourceOwnerBoundRequest::owner() const noexcept
{
    return impl_->owner;
}

HANDLE SourceOwnerBoundRequest::query_token() const noexcept
{
    return impl_->owner->peer().query_token();
}

HANDLE SourceOwnerBoundRequest::process_handle() const noexcept
{
    return impl_->owner->peer().process_handle();
}

HANDLE SourceOwnerBoundRequest::root_metadata_pin() const noexcept
{
    return impl_->window.root_pin;
}

HANDLE SourceOwnerBoundRequest::source_metadata_pin() const noexcept
{
    return impl_->window.source_pin;
}

bool SourceOwnerBoundRequest::is_current(SourceOwnerCompositionFailure *failure) noexcept
{
    if (failure != nullptr) *failure = {};
    if (impl_->invalidated) {
        return set_failure(failure, "composition-invalidated", ERROR_ACCESS_DENIED);
    }
    const auto fail_and_invalidate = [this, failure](const char *stage, DWORD error) {
        impl_->invalidate();
        return set_failure(failure, stage, error);
    };
    try {
        auto state = impl_->registry_state.lock();
        if (!state) {
            return fail_and_invalidate("composition-registry-gone", ERROR_ACCESS_DENIED);
        }
        if (!no_thread_token_present()) {
            return fail_and_invalidate("prior-thread-token", ERROR_BAD_IMPERSONATION_LEVEL);
        }
        SourceOwnerCompositionFailure table_failure;
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            if (!state->is_current_locked(impl_->metadata->request_key, impl_->owner, &table_failure)) {
                return fail_and_invalidate(table_failure.stage, table_failure.error);
            }
        }
        if (!detail::revalidate_source_read_pins(impl_->window)) {
            return fail_and_invalidate("source-pin-recheck", ERROR_ACCESS_DENIED);
        }
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            if (!state->is_current_locked(impl_->metadata->request_key, impl_->owner, &table_failure)) {
                return fail_and_invalidate(table_failure.stage, table_failure.error);
            }
        }
        set_success(failure, "composition-current");
        return true;
    } catch (...) {
        return fail_and_invalidate("composition-query-exception", ERROR_ACCESS_DENIED);
    }
}

SourceOwnerRequestRegistry::SourceOwnerRequestRegistry(
    std::shared_ptr<const ServiceSecurityRegistry> registry,
    const SourceOwnerCompositionOptions &options) noexcept
{
    try {
        state_ = std::make_shared<State>(std::move(registry), options.enabled);
    } catch (...) {
        state_.reset();
    }
}

SourceOwnerRequestRegistry::~SourceOwnerRequestRegistry() = default;

bool SourceOwnerRequestRegistry::is_current(
    const fastfs_request_key &key, const std::shared_ptr<const BoundTemporaryOwner> &owner,
    SourceOwnerCompositionFailure *failure) const noexcept
{
    if (!state_ || !state_->enabled) {
        return set_failure(failure, "disabled", ERROR_NOT_SUPPORTED);
    }
    if (!valid_key(key) || !owner) {
        return set_failure(failure, "composition-input", ERROR_INVALID_PARAMETER);
    }
    try {
        std::lock_guard<std::mutex> lock(state_->mutex);
        return state_->is_current_locked(key, owner, failure);
    } catch (...) {
        return set_failure(failure, "composition-query-exception", ERROR_ACCESS_DENIED);
    }
}

bool SourceOwnerRequestRegistry::revoke(
    const fastfs_request_key &key, const std::shared_ptr<const BoundTemporaryOwner> &owner,
    SourceOwnerCompositionFailure *failure) noexcept
{
    if (!state_ || !state_->enabled) {
        return set_failure(failure, "disabled", ERROR_NOT_SUPPORTED);
    }
    if (!valid_key(key) || !owner) {
        return set_failure(failure, "composition-input", ERROR_INVALID_PARAMETER);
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
        return set_failure(failure, "composition-revoke-exception", ERROR_ACCESS_DENIED);
    }
}

std::unique_ptr<SourceOwnerBoundRequest> SourceOwnerRequestRegistry::capture_and_bind(
    const SourceOwnerCompositionInput &input,
    SourceOwnerCompositionFailure *failure) noexcept
{
    if (failure != nullptr) *failure = {};
    const auto fail = [failure](const char *stage, DWORD error = ERROR_ACCESS_DENIED) {
        set_failure(failure, stage, error);
        return std::unique_ptr<SourceOwnerBoundRequest>{};
    };
    if (!state_ || !state_->enabled) return fail("disabled", ERROR_NOT_SUPPORTED);
    if (!state_->security_registry || input.pipe == nullptr || input.pipe == INVALID_HANDLE_VALUE ||
        input.root == nullptr) {
        return fail("composition-input", ERROR_INVALID_PARAMETER);
    }
    if (input.requested_roles != static_cast<uint32_t>(CoveredPathRole::SourceReadExistingFile)) {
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
        if (!detail::validate_source_leaf_shape(input.leaf)) {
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
            decoded_source != input.root->path() + L"\\" + input.leaf) {
            return fail("source-path-mismatch", ERROR_INVALID_DATA);
        }
        std::vector<uint8_t> expected_user_sid;
        if (!parse_user_sid(parsed.binding.user_sid, &expected_user_sid)) {
            return fail("binding-user-sid", ERROR_INVALID_DATA);
        }

        // 阶段 2：独占 pipe 同次捕获与路径准备（不持表锁）。
        auto impl = std::make_unique<SourceOwnerBoundRequest::Impl>();
        auto registration = std::make_unique<const detail::SourceRegistration>(
            state_->security_registry, input.lease, input.expected_manager_id, input.expected_epoch);
        ServicePeerCaptureFailure capture_failure;
        if (!detail::prepare_source_read_window(
                *input.root, input.leaf, std::move(registration), std::move(expected_user_sid),
                impl->window, &capture_failure)) {
            return fail(capture_failure.stage, capture_failure.error);
        }
        auto peer = detail::PeerCaptureAccess::run(input.pipe, {true}, &impl->window, &capture_failure);
        impl->window.original_root = nullptr;
        if (!peer) {
            return fail(capture_failure.stage, capture_failure.error);
        }

        // 阶段 3：同步绑定 RegisteredManagerPeer 并完成全部输出/元数据预分配。
        ManagerRegistrationBindingFailure reg_failure;
        auto reg_peer = detail::SourceOwnerCompositionAccess::bind_synchronized(
            std::move(peer), state_->security_registry, input.lease,
            input.expected_manager_id, input.expected_epoch, &reg_failure);
        if (!reg_peer) {
            return fail(reg_failure.stage, reg_failure.error);
        }

        impl->registry_state = state_;
        impl->source_identity.volume_serial = impl->window.source_identity.VolumeSerialNumber;
        std::memcpy(impl->source_identity.file_id.data(),
                    impl->window.source_identity.FileId.Identifier, 16);

        auto prepared_meta = std::make_shared<MetadataEntry>();
        prepared_meta->request_key = input.request_key;
        prepared_meta->mount_id = parsed.definition.mount_id;
        prepared_meta->canonical_definition_bytes = input.definition_bytes;
        prepared_meta->covered_roles = input.requested_roles;
        prepared_meta->root_path = impl->window.root_path;
        prepared_meta->source_path = impl->window.source_path;
        prepared_meta->root_identity = impl->window.root_identity;
        prepared_meta->source_identity = impl->source_identity;

        auto result = std::unique_ptr<SourceOwnerBoundRequest>(
            new SourceOwnerBoundRequest(std::move(impl)));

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
                if (state_->entries.size() >= kMaxCompositionEntries) {
                    return fail("owner-capacity", ERROR_BUSY);
                }
                state_->entries.reserve(state_->entries.size() + 1);
            }

            // 阶段 4：同锁调用 bind_with_receipt（发布前完成回执与 entry 分配）。
            TemporaryOwnerBindingFailure owner_failure;
            receipt = state_->owner_registry.bind_with_receipt(
                input.request_key, std::move(reg_peer), &owner_failure);
            if (!receipt) {
                if (existing && std::strcmp(owner_failure.stage, "owner-revoked") == 0) {
                    existing->revoked = true;
                }
                return fail(owner_failure.stage, owner_failure.error);
            }

            // 阶段 5：noexcept 发布（防御性核对新建/重放与阶段 3 预期一致）。
            const bool is_created = receipt->disposition() == TemporaryOwnerBindDisposition::Created;
            if (is_created != !existing) {
                if (is_created) {
                    (void)state_->owner_registry.compensate_created(*receipt);
                }
                return fail("composition-disposition-mismatch", ERROR_INTERNAL_ERROR);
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

        // 阶段 6 & 7：释放表锁后执行返回前最终复核（不持表锁做磁盘 I/O）；失败仅 Created 精确补偿。
        const auto compensate_if_created = [&]() noexcept {
            if (receipt->disposition() != TemporaryOwnerBindDisposition::Created) return;
            std::lock_guard<std::mutex> comp_lock(state_->mutex);
            (void)state_->owner_registry.compensate_created(*receipt);
            for (auto &entry : state_->entries) {
                if (entry->owner == receipt->owner()) entry->revoked = true;
            }
        };
        SourceOwnerCompositionFailure recheck_failure;
        if (!is_current(input.request_key, receipt->owner(), &recheck_failure)) {
            compensate_if_created();
            return fail(recheck_failure.stage, recheck_failure.error);
        }
        if (!detail::revalidate_source_read_pins(result->impl_->window)) {
            compensate_if_created();
            return fail("source-post-bind-recheck");
        }
        if (!is_current(input.request_key, receipt->owner(), &recheck_failure)) {
            compensate_if_created();
            return fail(recheck_failure.stage, recheck_failure.error);
        }

        set_success(failure, receipt->disposition() == TemporaryOwnerBindDisposition::Created
                                 ? "composed-created"
                                 : "composed-replayed");
        return result;
    } catch (...) {
        return fail("composition-exception", ERROR_NOT_ENOUGH_MEMORY);
    }
}

std::unique_ptr<SourceOwnerBoundRequest> capture_and_bind_source_owner_request(
    SourceOwnerRequestRegistry &registry,
    const SourceOwnerCompositionInput &input,
    SourceOwnerCompositionFailure *failure) noexcept
{
    return registry.capture_and_bind(input, failure);
}

} // namespace fastfs::service
