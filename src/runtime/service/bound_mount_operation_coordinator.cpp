#include "bound_mount_operation_coordinator.h"

#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

namespace fastfs::service {
namespace {

constexpr BoundMountDefinitionCodecOptions kDefEnabled{true};
constexpr BoundMountOperationCodecOptions kOpEnabled{true};
constexpr CompatibleMountOperationTableOptions kTableEnabled{true};
constexpr BoundMountOperationWireOptions kWireEnabled{true};

bool sha256_bytes(const uint8_t *bytes, size_t size, std::array<uint8_t, 32> *out) noexcept
{
    if ((bytes == nullptr && size != 0) || out == nullptr || size > MAXDWORD) {
        return false;
    }
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD digest_size = 0;
    DWORD returned = 0;
    const bool ok =
        BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&digest_size), sizeof(digest_size),
                          &returned, 0) == 0 &&
        digest_size == out->size() &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        (size == 0 || BCryptHashData(hash, const_cast<PUCHAR>(bytes),
                                     static_cast<ULONG>(size), 0) == 0) &&
        BCryptFinishHash(hash, out->data(), digest_size, 0) == 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) out->fill(0);
    return ok;
}

int compare_keys(const fastfs_request_key &left, const fastfs_request_key &right) noexcept
{
    const int client = std::memcmp(left.client_id.bytes, right.client_id.bytes,
                                   sizeof(left.client_id.bytes));
    return client != 0
               ? client
               : std::memcmp(left.request_id.bytes, right.request_id.bytes,
                             sizeof(left.request_id.bytes));
}

const fastfs_request_key &entry_key(const CompatibleMountOperation &entry) noexcept
{
    return std::visit([](const auto &item) -> const fastfs_request_key & {
        return item.operation.request_key;
    }, entry);
}

const PersistentMountOperationRecord &entry_record(const CompatibleMountOperation &entry) noexcept
{
    return std::visit([](const auto &item) -> const PersistentMountOperationRecord & {
        return item.operation;
    }, entry);
}

bool operation_is_active_for_mount(const PersistentMountOperationRecord &op) noexcept
{
    return op.phase != PersistentMountOperationPhase::Cancelled &&
           op.phase != PersistentMountOperationPhase::Removed;
}

bool operation_is_terminal(PersistentMountOperationPhase phase) noexcept
{
    return phase == PersistentMountOperationPhase::Cancelled ||
           phase == PersistentMountOperationPhase::Removing ||
           phase == PersistentMountOperationPhase::Removed;
}

uint32_t phase_to_wire_state(PersistentMountOperationPhase phase) noexcept
{
    switch (phase) {
    case PersistentMountOperationPhase::Accepted:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED;
    case PersistentMountOperationPhase::LaunchArmed:
    case PersistentMountOperationPhase::WorkerIdentified:
    case PersistentMountOperationPhase::CatalogCommitted:
    case PersistentMountOperationPhase::WorkerStartArmed:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS;
    case PersistentMountOperationPhase::Ready:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY;
    case PersistentMountOperationPhase::Cancelled:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED;
    case PersistentMountOperationPhase::Removing:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING;
    case PersistentMountOperationPhase::Removed:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
    default:
        return 0;
    }
}

fastfs_status_t map_admission_failure_status(const BoundAdmissionContextFailure &failure) noexcept
{
    if (failure.stage == nullptr) return FASTFS_STATUS_ACCESS_DENIED;
    if (std::strcmp(failure.stage, "disabled") == 0 ||
        std::strcmp(failure.stage, "unsupported-role") == 0 ||
        std::strcmp(failure.stage, "unsupported-upper-role") == 0 ||
        std::strcmp(failure.stage, "source-leaf-shape") == 0) {
        return FASTFS_STATUS_UNSUPPORTED;
    }
    if (std::strcmp(failure.stage, "admission-input") == 0 ||
        std::strcmp(failure.stage, "admission-fixture-root") == 0 ||
        std::strcmp(failure.stage, "request-key") == 0 ||
        std::strcmp(failure.stage, "definition-codec") == 0 ||
        std::strcmp(failure.stage, "mount-id-mismatch") == 0 ||
        std::strcmp(failure.stage, "source-path-mismatch") == 0 ||
        std::strcmp(failure.stage, "binding-user-sid") == 0 ||
        std::strcmp(failure.stage, "mount-identity") == 0 ||
        std::strcmp(failure.stage, "mount-object") == 0 ||
        std::strcmp(failure.stage, "source-object") == 0) {
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    if (std::strcmp(failure.stage, "owner-capacity") == 0 ||
        std::strcmp(failure.stage, "owner-revoked") == 0) {
        return FASTFS_STATUS_BUSY;
    }
    if (std::strcmp(failure.stage, "request-conflict") == 0 ||
        std::strcmp(failure.stage, "owner-conflict") == 0) {
        return FASTFS_STATUS_ALREADY_EXISTS;
    }
    return FASTFS_STATUS_ACCESS_DENIED;
}

BoundMountOperationSubmitOutcome make_error_outcome(
    fastfs_status_t status, const char *stage, const std::string &detail = {}) noexcept
{
    BoundMountOperationSubmitOutcome out;
    out.status = status;
    out.stage = stage;
    try {
        out.detail = detail;
    } catch (...) {
        out.detail.clear();
    }
    fastfs_service_bound_mount_operation_reply_init(&out.reply);
    out.reply.status = status;
    (void)encode_bound_mount_operation_reply(out.reply, &out.reply_bytes, kWireEnabled);
    return out;
}

bool lease_matches_submit_header(
    const RegistrationLease &lease,
    const fastfs_service_bound_mount_operation_submit_request &header) noexcept
{
    return lease.is_valid() &&
           lease.role == RegistrationRole::Manager &&
           security_id_is_zero(lease.previous_registration_token) &&
           lease.service_epoch == header.service_epoch &&
           std::memcmp(lease.stable_id.data(), header.manager_id.bytes, 16) == 0 &&
           std::memcmp(lease.registration_token.data(), header.registration_token.bytes, 16) == 0;
}

} // namespace

bool encode_bound_mount_operation_submit_request(
    const fastfs_service_bound_mount_operation_submit_request &header,
    const BoundMountDefinition &definition,
    std::vector<uint8_t> *out,
    const BoundMountOperationWireOptions &options)
try {
    if (out != nullptr) out->clear();
    if (!options.enabled || out == nullptr) return false;
    if (!fastfs_struct_is_compatible(
            reinterpret_cast<const fastfs_struct_header *>(&header),
            static_cast<uint32_t>(sizeof(header))) ||
        header.struct_size != sizeof(header) ||
        header.abi_version != FASTFS_CONTRACT_ABI_VERSION ||
        header.schema_version != FASTFS_BOUND_MOUNT_OPERATION_WIRE_SCHEMA ||
        header.reserved != 0 ||
        header.reserved_flags != 0 ||
        header.requested_roles != kBoundAdmissionRequiredRoles ||
        !fastfs_runtime_id_is_valid(&header.manager_id) ||
        fastfs_runtime_id_is_zero(&header.manager_id) ||
        header.service_epoch == 0 ||
        !fastfs_runtime_id_is_valid(&header.registration_token) ||
        fastfs_runtime_id_is_zero(&header.registration_token) ||
        !fastfs_request_key_is_valid(&header.request_key) ||
        header.expected_catalog_revision == std::numeric_limits<uint64_t>::max()) {
        return false;
    }
    if (!definition.definition.upper_path.empty() ||
        definition.definition.revision != header.expected_catalog_revision + 1) {
        return false;
    }
    std::vector<uint8_t> def_bytes;
    if (!encode_bound_mount_definition(definition, &def_bytes, kDefEnabled)) {
        return false;
    }
    auto wire_hdr = header;
    fastfs_wire_span_init(&wire_hdr.definition, sizeof(wire_hdr), def_bytes.size());
    const size_t total = sizeof(wire_hdr) + def_bytes.size();
    if (!fastfs_service_bound_mount_operation_submit_request_is_valid(&wire_hdr, total)) {
        return false;
    }
    std::vector<uint8_t> payload(total);
    std::memcpy(payload.data(), &wire_hdr, sizeof(wire_hdr));
    std::memcpy(payload.data() + sizeof(wire_hdr), def_bytes.data(), def_bytes.size());
    out->swap(payload);
    return true;
} catch (...) {
    if (out != nullptr) out->clear();
    return false;
}

bool decode_bound_mount_operation_submit_request(
    const std::vector<uint8_t> &payload,
    BoundMountOperationSubmitRequest *out,
    const BoundMountOperationWireOptions &options)
try {
    if (out != nullptr) *out = BoundMountOperationSubmitRequest{};
    if (!options.enabled || out == nullptr) return false;
    if (payload.size() < sizeof(fastfs_service_bound_mount_operation_submit_request) ||
        payload.size() > sizeof(fastfs_service_bound_mount_operation_submit_request) +
                             kBoundMountDefinitionMaxBytes) {
        return false;
    }
    fastfs_service_bound_mount_operation_submit_request hdr{};
    std::memcpy(&hdr, payload.data(), sizeof(hdr));
    if (!fastfs_service_bound_mount_operation_submit_request_is_valid(&hdr, payload.size()) ||
        hdr.requested_roles != kBoundAdmissionRequiredRoles) {
        return false;
    }
    std::vector<uint8_t> def_slice(
        payload.begin() + static_cast<std::ptrdiff_t>(hdr.definition.offset),
        payload.end());
    BoundMountDefinition def;
    if (!decode_bound_mount_definition(def_slice, &def, kDefEnabled)) {
        return false;
    }
    if (!def.definition.upper_path.empty() ||
        def.definition.revision != hdr.expected_catalog_revision + 1) {
        return false;
    }
    std::vector<uint8_t> canonical;
    if (!encode_bound_mount_definition(def, &canonical, kDefEnabled) || canonical != def_slice) {
        return false;
    }
    std::array<uint8_t, 32> digest{};
    if (!sha256_bytes(canonical.data(), canonical.size(), &digest)) {
        return false;
    }
    out->header = hdr;
    out->definition = std::move(def);
    out->canonical_definition_bytes = std::move(canonical);
    out->target_definition_digest = digest;
    return true;
} catch (...) {
    if (out != nullptr) *out = BoundMountOperationSubmitRequest{};
    return false;
}

bool encode_bound_mount_operation_reply(
    const fastfs_service_bound_mount_operation_reply &reply,
    std::vector<uint8_t> *out,
    const BoundMountOperationWireOptions &options)
try {
    if (out != nullptr) out->clear();
    if (!options.enabled || out == nullptr ||
        !fastfs_service_bound_mount_operation_reply_is_valid(&reply)) {
        return false;
    }
    std::vector<uint8_t> bytes(sizeof(reply));
    std::memcpy(bytes.data(), &reply, sizeof(reply));
    out->swap(bytes);
    return true;
} catch (...) {
    if (out != nullptr) out->clear();
    return false;
}

bool decode_bound_mount_operation_reply(
    const std::vector<uint8_t> &payload,
    fastfs_service_bound_mount_operation_reply *out,
    const BoundMountOperationWireOptions &options)
try {
    if (out != nullptr) fastfs_service_bound_mount_operation_reply_init(out);
    if (!options.enabled || out == nullptr || payload.size() != sizeof(*out)) {
        return false;
    }
    fastfs_service_bound_mount_operation_reply candidate{};
    std::memcpy(&candidate, payload.data(), sizeof(candidate));
    if (!fastfs_service_bound_mount_operation_reply_is_valid(&candidate)) {
        return false;
    }
    *out = candidate;
    return true;
} catch (...) {
    if (out != nullptr) fastfs_service_bound_mount_operation_reply_init(out);
    return false;
}

BoundMountOperationCoordinator::BoundMountOperationCoordinator(
    std::shared_ptr<const ServiceSecurityRegistry> registry,
    const BoundMountOperationCoordinatorOptions &options) noexcept
    : enabled_(options.enabled),
      admission_registry_(std::move(registry), {options.enabled, options.reparse}) {}

BoundMountOperationCoordinator::~BoundMountOperationCoordinator() = default;

bool BoundMountOperationCoordinator::seed_compatible_table(
    const std::vector<std::vector<uint8_t>> &raw_records,
    std::string *error)
{
    if (!enabled_) {
        if (error != nullptr) *error = "coordinator is disabled";
        return false;
    }
    CompatibleMountOperationTable candidate;
    if (!read_compatible_mount_operation_table(raw_records, &candidate, kTableEnabled)) {
        if (error != nullptr) *error = "compatible mount operation table validation failed";
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!operations_.empty() || !installed_.empty()) {
        if (error != nullptr) *error = "cannot seed after live coordinator state is populated";
        return false;
    }
    operations_.swap(candidate);
    if (error != nullptr) error->clear();
    return true;
}

CompatibleMountOperationTable BoundMountOperationCoordinator::table_snapshot() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return operations_;
}

bool BoundMountOperationCoordinator::is_admission_context_live(
    const fastfs_request_key &key,
    BoundAdmissionContextFailure *failure) const noexcept
{
    if (!enabled_) {
        if (failure != nullptr) *failure = {ERROR_NOT_SUPPORTED, "disabled", {}};
        return false;
    }
    std::shared_ptr<InstalledEntry> found;
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &item : installed_) {
            if (compare_keys(item->key, key) == 0) {
                found = item;
                break;
            }
        }
    } catch (...) {
        if (failure != nullptr) *failure = {ERROR_ACCESS_DENIED, "coordinator-lookup-exception", {}};
        return false;
    }
    if (!found || !found->ctx) {
        if (failure != nullptr) *failure = {ERROR_NOT_FOUND, "coordinator-not-found", {}};
        return false;
    }
    try {
        std::lock_guard<std::mutex> ctx_lock(found->ctx_mutex);
        return found->ctx->is_current(failure);
    } catch (...) {
        if (failure != nullptr) *failure = {ERROR_ACCESS_DENIED, "coordinator-context-exception", {}};
        return false;
    }
}

bool BoundMountOperationCoordinator::revoke_admission_context(
    const fastfs_request_key &key,
    BoundAdmissionContextFailure *failure) noexcept
{
    if (!enabled_) {
        if (failure != nullptr) *failure = {ERROR_NOT_SUPPORTED, "disabled", {}};
        return false;
    }
    std::shared_ptr<InstalledEntry> found;
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &item : installed_) {
            if (compare_keys(item->key, key) == 0) {
                found = item;
                break;
            }
        }
    } catch (...) {
        if (failure != nullptr) *failure = {ERROR_ACCESS_DENIED, "coordinator-lookup-exception", {}};
        return false;
    }
    if (!found || !found->ctx) {
        if (failure != nullptr) *failure = {ERROR_NOT_FOUND, "coordinator-not-found", {}};
        return false;
    }
    try {
        std::lock_guard<std::mutex> ctx_lock(found->ctx_mutex);
        const bool revoked = admission_registry_.revoke(found->key, found->ctx->owner(), failure);
        (void)found->ctx->is_current();
        return revoked;
    } catch (...) {
        if (failure != nullptr) *failure = {ERROR_ACCESS_DENIED, "coordinator-revoke-exception", {}};
        return false;
    }
}

BoundMountOperationSubmitOutcome BoundMountOperationCoordinator::submit_wire(
    const BoundMountOperationSubmitInput &input) noexcept
{
    return submit_wire_impl(nullptr, input);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
BoundMountOperationSubmitOutcome BoundMountOperationCoordinator::submit_wire_fixture(
    const std::wstring &carrier_fixture_root,
    const BoundMountOperationSubmitInput &input) noexcept
{
    if (carrier_fixture_root.empty()) {
        return make_error_outcome(FASTFS_STATUS_INVALID_ARGUMENT, "admission-fixture-root");
    }
    return submit_wire_impl(&carrier_fixture_root, input);
}
#endif

BoundMountOperationSubmitOutcome BoundMountOperationCoordinator::submit_wire_impl(
    const std::wstring *carrier_fixture_root,
    const BoundMountOperationSubmitInput &input) noexcept
try {
    if (!enabled_) {
        return make_error_outcome(FASTFS_STATUS_UNSUPPORTED, "disabled");
    }

    // 1. 线协议无锁解码与 Manager lease 交叉校验（零 OS 打开、零锁）。
    BoundMountOperationSubmitRequest wire;
    if (!decode_bound_mount_operation_submit_request(input.wire_payload, &wire, kWireEnabled)) {
        return make_error_outcome(FASTFS_STATUS_INVALID_ARGUMENT, "wire-decode");
    }
    if (!lease_matches_submit_header(input.lease, wire.header)) {
        return make_error_outcome(FASTFS_STATUS_ACCESS_DENIED, "lease-wire-mismatch");
    }
    fastfs_worker_id derived_worker_id{};
    if (!persistent_mount_worker_id(wire.definition.definition.mount_id, &derived_worker_id)) {
        return make_error_outcome(FASTFS_STATUS_INVALID_ARGUMENT, "worker-id");
    }
    if (wire.canonical_definition_bytes.size() > kBoundMountOperationMaxBytes - 276) {
        return make_error_outcome(FASTFS_STATUS_INVALID_ARGUMENT, "operation-container-budget");
    }

    // 2. 无表锁完成同次 OS 身份/source/mount/CarrierBindingAudit 准入与 UserAdmissionFacts v1 签发。
    BoundAdmissionContextInput admit_in;
    admit_in.pipe = input.pipe;
    admit_in.root = input.source_root;
    admit_in.leaf = input.source_leaf;
    admit_in.request_key = wire.header.request_key;
    admit_in.definition_bytes = wire.canonical_definition_bytes;
    admit_in.expected_mount_id = &wire.definition.definition.mount_id;
    admit_in.lease = input.lease;
    std::memcpy(admit_in.expected_manager_id.data(), wire.header.manager_id.bytes, 16);
    admit_in.expected_epoch = wire.header.service_epoch;
    admit_in.requested_roles = wire.header.requested_roles;

    BoundAdmissionContextFailure admit_failure;
    std::unique_ptr<BoundAdmissionContext> raw_ctx;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (carrier_fixture_root != nullptr) {
        raw_ctx = admission_registry_.admit_fixture(*carrier_fixture_root, admit_in, &admit_failure);
    } else {
        raw_ctx = admission_registry_.admit(admit_in, &admit_failure);
    }
#else
    (void)carrier_fixture_root;
    raw_ctx = admission_registry_.admit(admit_in, &admit_failure);
#endif
    if (!raw_ctx) {
        return make_error_outcome(
            map_admission_failure_status(admit_failure),
            admit_failure.stage != nullptr ? admit_failure.stage : "admission-failed",
            admit_failure.detail);
    }

    std::shared_ptr<BoundAdmissionContext> ctx(std::move(raw_ctx));
    const auto compensate_if_created = [&]() noexcept {
        if (ctx->disposition() != TemporaryOwnerBindDisposition::Created) return;
        BoundAdmissionContextFailure ignored;
        (void)admission_registry_.revoke(ctx->request_key(), ctx->owner(), &ignored);
        (void)ctx->is_current();
    };
    struct ScopeCompensate final {
        decltype(compensate_if_created) &fn;
        bool armed = true;
        ~ScopeCompensate() {
            if (armed) fn();
        }
    } created_guard{compensate_if_created};

    // 3. 锁外构建候选 BoundMountOperation v10 并预检精确 128 KiB 容器预算。
    BoundMountOperation candidate;
    candidate.operation.request_key = ctx->request_key();
    candidate.operation.subject_sid = ctx->peer_identity().user_sid;
    candidate.operation.target_definition = wire.definition.definition;
    candidate.operation.worker_id = derived_worker_id;
    candidate.operation.expected_catalog_revision = wire.header.expected_catalog_revision;
    candidate.operation.record_revision = 1;
    candidate.operation.service_epoch = ctx->service_epoch();
    candidate.operation.launch_attempts = 0;
    candidate.operation.phase = PersistentMountOperationPhase::Accepted;
    candidate.operation.launch_protocol = PersistentMountLaunchProtocol::None;
    candidate.operation.owner_disposition = PersistentMountOwnerDisposition::NoOwner;
    candidate.binding = ctx->carrier_binding();
    candidate.user_facts = ctx->user_admission_facts();

    std::vector<uint8_t> encoded_candidate;
    if (!compute_bound_mount_operation_intent_digest(
            candidate, &candidate.operation.intent_digest, kOpEnabled) ||
        !validate_bound_mount_operation(candidate) ||
        !encode_bound_mount_operation(candidate, &encoded_candidate, kOpEnabled)) {
        compensate_if_created();
        return make_error_outcome(FASTFS_STATUS_INVALID_ARGUMENT, "operation-container-budget");
    }

    BoundAdmissionContextFailure live_failure;
    if (!ctx->is_current(&live_failure)) {
        compensate_if_created();
        return make_error_outcome(
            FASTFS_STATUS_ACCESS_DENIED,
            live_failure.stage != nullptr ? live_failure.stage : "admission-not-current",
            live_failure.detail);
    }

    // 4. 持表锁完成新旧操作兼容键冲突、active mount 冲突与 128 容量检查及有序插入。
    auto new_installed = std::make_shared<InstalledEntry>();
    new_installed->key = ctx->request_key();
    new_installed->ctx = ctx;

    BoundMountOperationSubmitOutcome outcome;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto pos = std::lower_bound(
            operations_.begin(), operations_.end(), wire.header.request_key,
            [](const CompatibleMountOperation &item, const fastfs_request_key &k) {
                return compare_keys(entry_key(item), k) < 0;
            });

        if (pos != operations_.end() && compare_keys(entry_key(*pos), wire.header.request_key) == 0) {
            if (std::holds_alternative<LegacyMountOperation>(*pos)) {
                compensate_if_created();
                return make_error_outcome(FASTFS_STATUS_ALREADY_EXISTS, "legacy-bound-key-conflict");
            }
            const auto &existing = std::get<BoundMountOperation>(*pos);
            std::vector<uint8_t> existing_def_bytes;
            if (existing.operation.intent_digest != candidate.operation.intent_digest ||
                !(existing.binding == candidate.binding) ||
                existing.operation.subject_sid != candidate.operation.subject_sid ||
                !encode_bound_mount_definition(
                    {existing.operation.target_definition, existing.binding},
                    &existing_def_bytes, kDefEnabled) ||
                existing_def_bytes != wire.canonical_definition_bytes) {
                compensate_if_created();
                return make_error_outcome(FASTFS_STATUS_ALREADY_EXISTS, "operation-intent-conflict");
            }
            if (operation_is_terminal(existing.operation.phase)) {
                compensate_if_created();
                return make_error_outcome(FASTFS_STATUS_BUSY, "operation-terminal");
            }
            if (existing.operation.service_epoch != ctx->service_epoch()) {
                compensate_if_created();
                return make_error_outcome(FASTFS_STATUS_BUSY, "stale-epoch-operation");
            }

            std::shared_ptr<InstalledEntry> prior_installed;
            for (const auto &item : installed_) {
                if (compare_keys(item->key, wire.header.request_key) == 0) {
                    prior_installed = item;
                    break;
                }
            }
            if (!prior_installed || !prior_installed->ctx ||
                prior_installed->ctx->owner() != ctx->owner() ||
                ctx->disposition() != TemporaryOwnerBindDisposition::Replayed) {
                compensate_if_created();
                return make_error_outcome(FASTFS_STATUS_ACCESS_DENIED, "admission-owner-mismatch");
            }

            std::vector<uint8_t> replay_v10;
            if (!encode_bound_mount_operation(existing, &replay_v10, kOpEnabled)) {
                return make_error_outcome(FASTFS_STATUS_INTERNAL, "operation-replay-encode");
            }
            const uint32_t op_state = phase_to_wire_state(existing.operation.phase);
            fastfs_service_bound_mount_operation_reply reply;
            fastfs_service_bound_mount_operation_reply_init(&reply);
            reply.status = FASTFS_STATUS_OK;
            reply.operation_state = op_state;
            reply.disposition = FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_REPLAYED;
            reply.service_epoch = existing.operation.service_epoch;
            reply.journal_revision = existing.operation.record_revision;
            reply.target_revision = existing.operation.target_definition.revision;
            reply.request_key = existing.operation.request_key;
            reply.mount_id = existing.operation.target_definition.mount_id;
            std::memcpy(reply.intent_digest, existing.operation.intent_digest.data(), 32);
            std::memcpy(reply.target_definition_digest, wire.target_definition_digest.data(), 32);

            std::vector<uint8_t> reply_bytes;
            if (!encode_bound_mount_operation_reply(reply, &reply_bytes, kWireEnabled)) {
                return make_error_outcome(FASTFS_STATUS_INTERNAL, "reply-encode");
            }
            outcome.status = FASTFS_STATUS_OK;
            outcome.stage = "replayed";
            outcome.reply = reply;
            outcome.reply_bytes = std::move(reply_bytes);
            outcome.accepted_operation = existing;
            outcome.encoded_operation_v10 = std::move(replay_v10);
            created_guard.armed = false;
            return outcome;
        }

        for (const auto &entry : operations_) {
            const auto &rec = entry_record(entry);
            if (operation_is_active_for_mount(rec) &&
                fastfs_runtime_id_equal(&rec.target_definition.mount_id,
                                        &candidate.operation.target_definition.mount_id)) {
                compensate_if_created();
                created_guard.armed = false;
                return make_error_outcome(FASTFS_STATUS_BUSY, "active-mount-conflict");
            }
        }
        if (operations_.size() >= kCompatibleMountOperationTableMaxRecords) {
            compensate_if_created();
            created_guard.armed = false;
            return make_error_outcome(FASTFS_STATUS_BUSY, "operation-table-capacity");
        }

        fastfs_service_bound_mount_operation_reply reply;
        fastfs_service_bound_mount_operation_reply_init(&reply);
        reply.status = FASTFS_STATUS_OK;
        reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED;
        reply.disposition = FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_CREATED;
        reply.service_epoch = candidate.operation.service_epoch;
        reply.journal_revision = candidate.operation.record_revision;
        reply.target_revision = candidate.operation.target_definition.revision;
        reply.request_key = candidate.operation.request_key;
        reply.mount_id = candidate.operation.target_definition.mount_id;
        std::memcpy(reply.intent_digest, candidate.operation.intent_digest.data(), 32);
        std::memcpy(reply.target_definition_digest, wire.target_definition_digest.data(), 32);

        std::vector<uint8_t> reply_bytes;
        if (!encode_bound_mount_operation_reply(reply, &reply_bytes, kWireEnabled)) {
            compensate_if_created();
            created_guard.armed = false;
            return make_error_outcome(FASTFS_STATUS_INTERNAL, "reply-encode");
        }

        outcome.status = FASTFS_STATUS_OK;
        outcome.stage = "created";
        outcome.reply = reply;
        outcome.reply_bytes = std::move(reply_bytes);
        outcome.accepted_operation = candidate;
        outcome.encoded_operation_v10 = std::move(encoded_candidate);

        const auto insert_index = static_cast<std::ptrdiff_t>(pos - operations_.begin());
        operations_.reserve(operations_.size() + 1);
        installed_.reserve(installed_.size() + 1);
        operations_.insert(operations_.begin() + insert_index, std::move(candidate));
        installed_.push_back(std::move(new_installed));
        created_guard.armed = false;
        return outcome;
    }
} catch (...) {
    return make_error_outcome(FASTFS_STATUS_OUT_OF_MEMORY, "coordinator-exception");
}

} // namespace fastfs::service
