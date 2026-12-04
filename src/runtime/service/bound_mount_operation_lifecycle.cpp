#include "bound_mount_operation_lifecycle.h"

#include "bound_mount_definition_codec.h"
#include "service_peer_capture.h"

#include <bcrypt.h>

#include <algorithm>
#include <cstring>

namespace fastfs::service {
namespace {

static_assert(sizeof(fastfs_service_bound_mount_operation_ref_request) == 248,
              "bound ref request header must be 248 bytes");
static_assert(sizeof(fastfs_service_bound_mount_operation_lifecycle_reply) == 224,
              "bound lifecycle reply must be 224 bytes");
static_assert(sizeof(fastfs_service_bound_mount_operation_terminal_reply) == 264,
              "bound terminal reply must be 264 bytes");

constexpr BoundMountOperationLifecycleWireOptions kWireEnabled{true};
constexpr BoundMountDefinitionCodecOptions kDefEnabled{true};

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

bool digest_is_zero(const std::array<uint8_t, 32> &d) noexcept
{
    return std::all_of(d.begin(), d.end(), [](uint8_t b) { return b == 0; });
}

bool compute_target_def_digest(
    const PersistentMountDefinition &def,
    const manager::CarrierBinding &binding,
    std::array<uint8_t, 32> *out) noexcept
{
    if (out == nullptr) return false;
    out->fill(0);
    std::vector<uint8_t> def_bytes;
    BoundMountDefinition bdef{def, binding};
    return encode_bound_mount_definition(bdef, &def_bytes, kDefEnabled) &&
           sha256_bytes(def_bytes.data(), def_bytes.size(), out);
}

BoundMountOperationLifecycleOutcome make_lifecycle_error(
    fastfs_status_t status,
    const char *stage,
    const std::string &detail = {}) noexcept
{
    BoundMountOperationLifecycleOutcome out;
    out.status = status;
    out.stage = stage;
    try {
        out.detail = detail;
    } catch (...) {
        out.detail.clear();
    }
    fastfs_service_bound_mount_operation_lifecycle_reply_init(&out.reply);
    out.reply.status = status;
    (void)encode_bound_mount_operation_lifecycle_reply(out.reply, &out.reply_bytes, kWireEnabled);
    return out;
}

BoundMountOperationTerminalOutcome make_terminal_error(
    fastfs_status_t status,
    const char *stage,
    const std::string &detail = {}) noexcept
{
    BoundMountOperationTerminalOutcome out;
    out.status = status;
    out.stage = stage;
    try {
        out.detail = detail;
    } catch (...) {
        out.detail.clear();
    }
    fastfs_service_bound_mount_operation_terminal_reply_init(&out.reply);
    out.reply.status = status;
    (void)encode_bound_mount_operation_terminal_reply(out.reply, &out.reply_bytes, kWireEnabled);
    return out;
}

uint32_t project_operation_state(
    PersistentMountOperationPhase phase,
    bool ready_live) noexcept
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
        return ready_live ? FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY
                          : FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS;
    case PersistentMountOperationPhase::Cancelled:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED;
    case PersistentMountOperationPhase::Removing:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING;
    case PersistentMountOperationPhase::Removed:
        return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
    }
    return FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED;
}

uint32_t project_terminal_state(
    PersistentMountOperationPhase phase,
    bool ready_live) noexcept
{
    switch (phase) {
    case PersistentMountOperationPhase::Ready:
        return ready_live ? FASTFS_OPERATION_TERMINAL_READY : FASTFS_OPERATION_TERMINAL_PENDING;
    case PersistentMountOperationPhase::Removing:
        return FASTFS_OPERATION_TERMINAL_REMOVING;
    case PersistentMountOperationPhase::Removed:
        return FASTFS_OPERATION_TERMINAL_REMOVED;
    case PersistentMountOperationPhase::Cancelled:
        return FASTFS_OPERATION_TERMINAL_CANCELLED;
    default:
        return FASTFS_OPERATION_TERMINAL_PENDING;
    }
}

bool authenticate_manager_pipe_and_lease(
    const std::shared_ptr<const ServiceSecurityRegistry> &registry,
    HANDLE manager_pipe,
    const RegistrationLease &lease,
    const fastfs_service_bound_mount_operation_ref_request &req,
    PeerIdentity *peer_out)
{
    if (!registry || manager_pipe == nullptr || manager_pipe == INVALID_HANDLE_VALUE ||
        peer_out == nullptr) {
        return false;
    }
    if (lease.role != RegistrationRole::Manager ||
        lease.service_epoch != req.service_epoch ||
        std::memcmp(req.manager_id.bytes, lease.stable_id.data(), 16) != 0 ||
        std::memcmp(req.registration_token.bytes, lease.registration_token.data(), 16) != 0 ||
        !registry->is_active(lease)) {
        return false;
    }
    ServicePeerCaptureFailure cap_fail;
    auto captured = capture_manager_peer(manager_pipe, ServicePeerCaptureOptions{true}, &cap_fail);
    if (!captured ||
        !registry->is_manager_registration_current(lease, captured->identity(), req.service_epoch)) {
        return false;
    }
    *peer_out = captured->identity();
    return true;
}

} // namespace

bool compute_carrier_binding_digest(
    const manager::CarrierBinding &binding,
    std::array<uint8_t, 32> *out,
    const BoundMountOperationLifecycleWireOptions &options) noexcept
{
    if (out != nullptr) out->fill(0);
    if (!options.enabled) return false;
    return compute_carrier_binding_sha256(binding, out);
}

bool encode_bound_mount_operation_ref_request(
    const fastfs_service_bound_mount_operation_ref_request &request,
    std::vector<uint8_t> *out,
    const BoundMountOperationLifecycleWireOptions &options)
try {
    if (out != nullptr) out->clear();
    if (!options.enabled || out == nullptr ||
        !fastfs_service_bound_mount_operation_ref_request_is_valid(&request)) {
        return false;
    }
    std::vector<uint8_t> bytes(sizeof(request));
    std::memcpy(bytes.data(), &request, sizeof(request));
    out->swap(bytes);
    return true;
} catch (...) {
    if (out != nullptr) out->clear();
    return false;
}

bool decode_bound_mount_operation_ref_request(
    const std::vector<uint8_t> &payload,
    fastfs_service_bound_mount_operation_ref_request *out,
    const BoundMountOperationLifecycleWireOptions &options)
try {
    if (out != nullptr) fastfs_service_bound_mount_operation_ref_request_init(out);
    if (!options.enabled || out == nullptr ||
        payload.size() != sizeof(fastfs_service_bound_mount_operation_ref_request)) {
        return false;
    }
    fastfs_service_bound_mount_operation_ref_request parsed{};
    std::memcpy(&parsed, payload.data(), sizeof(parsed));
    if (!fastfs_service_bound_mount_operation_ref_request_is_valid(&parsed)) {
        return false;
    }
    *out = parsed;
    return true;
} catch (...) {
    if (out != nullptr) fastfs_service_bound_mount_operation_ref_request_init(out);
    return false;
}

bool encode_bound_mount_operation_lifecycle_reply(
    const fastfs_service_bound_mount_operation_lifecycle_reply &reply,
    std::vector<uint8_t> *out,
    const BoundMountOperationLifecycleWireOptions &options)
try {
    if (out != nullptr) out->clear();
    if (!options.enabled || out == nullptr ||
        !fastfs_service_bound_mount_operation_lifecycle_reply_is_valid(&reply)) {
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

bool decode_bound_mount_operation_lifecycle_reply(
    const std::vector<uint8_t> &payload,
    fastfs_service_bound_mount_operation_lifecycle_reply *out,
    const BoundMountOperationLifecycleWireOptions &options)
try {
    if (out != nullptr) fastfs_service_bound_mount_operation_lifecycle_reply_init(out);
    if (!options.enabled || out == nullptr ||
        payload.size() != sizeof(fastfs_service_bound_mount_operation_lifecycle_reply)) {
        return false;
    }
    fastfs_service_bound_mount_operation_lifecycle_reply parsed{};
    std::memcpy(&parsed, payload.data(), sizeof(parsed));
    if (!fastfs_service_bound_mount_operation_lifecycle_reply_is_valid(&parsed)) {
        return false;
    }
    *out = parsed;
    return true;
} catch (...) {
    if (out != nullptr) fastfs_service_bound_mount_operation_lifecycle_reply_init(out);
    return false;
}

bool encode_bound_mount_operation_terminal_reply(
    const fastfs_service_bound_mount_operation_terminal_reply &reply,
    std::vector<uint8_t> *out,
    const BoundMountOperationLifecycleWireOptions &options)
try {
    if (out != nullptr) out->clear();
    if (!options.enabled || out == nullptr ||
        !fastfs_service_bound_mount_operation_terminal_reply_is_valid(&reply)) {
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

bool decode_bound_mount_operation_terminal_reply(
    const std::vector<uint8_t> &payload,
    fastfs_service_bound_mount_operation_terminal_reply *out,
    const BoundMountOperationLifecycleWireOptions &options)
try {
    if (out != nullptr) fastfs_service_bound_mount_operation_terminal_reply_init(out);
    if (!options.enabled || out == nullptr ||
        payload.size() != sizeof(fastfs_service_bound_mount_operation_terminal_reply)) {
        return false;
    }
    fastfs_service_bound_mount_operation_terminal_reply parsed{};
    std::memcpy(&parsed, payload.data(), sizeof(parsed));
    if (!fastfs_service_bound_mount_operation_terminal_reply_is_valid(&parsed)) {
        return false;
    }
    *out = parsed;
    return true;
} catch (...) {
    if (out != nullptr) fastfs_service_bound_mount_operation_terminal_reply_init(out);
    return false;
}

BoundTerminalDecision decide_bound_mount_terminal(const BoundTerminalDecisionFacts &facts) noexcept
{
    BoundTerminalDecision decision;
    const auto &r = facts.reply;

    // 1. 投影有效性检查。
    if (!facts.projection_available ||
        !fastfs_service_bound_mount_operation_terminal_reply_is_valid(&r) ||
        r.status != FASTFS_STATUS_OK) {
        decision.reason = BoundTerminalDecisionReason::ProjectionUnavailable;
        return decision;
    }

    // 2. v2 精确引用核对（key/mount_id 及 intent/target_definition/binding 三重摘要）。
    if (!fastfs_request_key_equal(&r.request_key, &facts.expected_request_key) ||
        !fastfs_runtime_id_equal(&r.mount_id, &facts.expected_mount_id) ||
        digest_is_zero(facts.expected_intent_digest) ||
        digest_is_zero(facts.expected_target_definition_digest) ||
        digest_is_zero(facts.expected_binding_digest) ||
        std::memcmp(r.intent_digest, facts.expected_intent_digest.data(), 32) != 0 ||
        std::memcmp(r.target_definition_digest,
                    facts.expected_target_definition_digest.data(), 32) != 0 ||
        std::memcmp(r.binding_digest, facts.expected_binding_digest.data(), 32) != 0) {
        decision.reason = BoundTerminalDecisionReason::BindingReferenceMismatch;
        return decision;
    }

    // 3. Service epoch 一致性检查。
    if (r.terminal_state == FASTFS_OPERATION_TERMINAL_STALE_EPOCH ||
        r.record_service_epoch == 0 ||
        r.current_service_epoch == 0 ||
        r.record_service_epoch != r.current_service_epoch) {
        decision.reason = BoundTerminalDecisionReason::StaleEpoch;
        return decision;
    }

    // 4. durable 终态必须精确为 REMOVED。
    if (r.terminal_state != FASTFS_OPERATION_TERMINAL_REMOVED) {
        decision.reason = BoundTerminalDecisionReason::NotTerminal;
        return decision;
    }

    // 5. record_revision 单调一致性检查。
    if (!facts.admission_revision_known ||
        facts.admitted_revision == 0 ||
        r.record_revision == 0 ||
        r.record_revision < facts.admitted_revision ||
        (facts.observation_revision_known &&
         (facts.observed_revision == 0 ||
          r.record_revision < facts.observed_revision))) {
        decision.reason = BoundTerminalDecisionReason::RevisionMismatch;
        return decision;
    }

    // 6. 五项释放证明 + v2 绑定证明缺一不可；未齐时保持全 false。
    BoundMountReleaseProof proof;
    proof.worker_exited = (r.worker_observation == FASTFS_OPERATION_WORKER_EXACT_DEAD);
    proof.claim_released = (r.claim_released == 1);
    proof.owner_joined = (r.owner_released == 1);
    proof.frontend_stopped = facts.frontend_stopped;
    proof.directory_retained = facts.directory_retained;
    proof.binding_verified = true;
    if (!proof.complete()) {
        decision.reason = BoundTerminalDecisionReason::ProofIncomplete;
        return decision;
    }

    decision.reason = BoundTerminalDecisionReason::Eligible;
    decision.proof = proof;
    return decision;
}

const char *bound_terminal_decision_reason_text(BoundTerminalDecisionReason reason) noexcept
{
    switch (reason) {
    case BoundTerminalDecisionReason::Eligible:
        return "eligible";
    case BoundTerminalDecisionReason::ProjectionUnavailable:
        return "projection-unavailable";
    case BoundTerminalDecisionReason::StaleEpoch:
        return "stale-epoch";
    case BoundTerminalDecisionReason::NotTerminal:
        return "not-terminal";
    case BoundTerminalDecisionReason::RevisionMismatch:
        return "revision-mismatch";
    case BoundTerminalDecisionReason::BindingReferenceMismatch:
        return "binding-reference-mismatch";
    case BoundTerminalDecisionReason::ProofIncomplete:
        return "proof-incomplete";
    default:
        return "unknown";
    }
}

bool BoundMountOperationLifecycleCoordinator::RequestKeyLess::operator()(
    const fastfs_request_key &a,
    const fastfs_request_key &b) const noexcept
{
    const int c = std::memcmp(a.client_id.bytes, b.client_id.bytes, sizeof(a.client_id.bytes));
    if (c != 0) return c < 0;
    return std::memcmp(a.request_id.bytes, b.request_id.bytes, sizeof(a.request_id.bytes)) < 0;
}

BoundMountOperationLifecycleCoordinator::BoundMountOperationLifecycleCoordinator(
    std::shared_ptr<const ServiceSecurityRegistry> registry,
    BoundMountOperationCoordinator *coordinator,
    const BoundMountOperationLifecycleOptions &options) noexcept
    : enabled_(options.enabled),
      registry_(std::move(registry)),
      coordinator_(coordinator)
{
}

BoundMountOperationLifecycleCoordinator::~BoundMountOperationLifecycleCoordinator() = default;

void BoundMountOperationLifecycleCoordinator::sync_table_locked()
{
    if (coordinator_ == nullptr) return;
    const auto snapshot = coordinator_->table_snapshot();
    for (const auto &item : snapshot) {
        const auto *bound = std::get_if<BoundMountOperation>(&item);
        if (bound == nullptr) continue;
        const auto &key = bound->operation.request_key;
        if (entries_.find(key) != entries_.end()) continue;
        std::array<uint8_t, 32> def_digest{};
        std::array<uint8_t, 32> bind_digest{};
        if (!compute_target_def_digest(bound->operation.target_definition, bound->binding, &def_digest) ||
            !compute_carrier_binding_digest(bound->binding, &bind_digest, kWireEnabled)) {
            continue;
        }
        TrackedEntry te;
        te.op = *bound;
        te.target_definition_digest = def_digest;
        te.binding_digest = bind_digest;
        const auto ph = bound->operation.phase;
        if (ph == PersistentMountOperationPhase::Cancelled ||
            ph == PersistentMountOperationPhase::Removed) {
            te.owner_released = true;
            te.claim_released = true;
            te.last_worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
        } else if (bound->operation.worker_pid != 0 &&
                   bound->operation.worker_creation_time != 0) {
            te.has_worker = true;
        }
        entries_.emplace(key, std::move(te));
    }
}

BoundMountOperationLifecycleCoordinator::TrackedEntry *
BoundMountOperationLifecycleCoordinator::find_authorized_entry_locked(
    const fastfs_service_bound_mount_operation_ref_request &req,
    const PeerIdentity &manager_peer,
    fastfs_status_t *error_status,
    const char **error_stage)
{
    auto it = entries_.find(req.request_key);
    if (it == entries_.end()) {
        *error_status = FASTFS_STATUS_NOT_FOUND;
        *error_stage = "operation-not-found";
        return nullptr;
    }
    auto &te = it->second;
    if (te.op.operation.subject_sid != manager_peer.user_sid) {
        // 跨 SID 请求与不存在不可区分。
        *error_status = FASTFS_STATUS_NOT_FOUND;
        *error_stage = "operation-not-found";
        return nullptr;
    }
    if (!fastfs_runtime_id_equal(&te.op.operation.target_definition.mount_id, &req.mount_id) ||
        std::memcmp(req.intent_digest, te.op.operation.intent_digest.data(), 32) != 0 ||
        std::memcmp(req.target_definition_digest, te.target_definition_digest.data(), 32) != 0 ||
        std::memcmp(req.binding_digest, te.binding_digest.data(), 32) != 0) {
        *error_status = FASTFS_STATUS_ALREADY_EXISTS;
        *error_stage = "ref-digest-mismatch";
        return nullptr;
    }
    return &te;
}

bool BoundMountOperationLifecycleCoordinator::is_worker_registration_live_locked(
    const TrackedEntry &entry) const noexcept
{
    if (!registry_ || !entry.has_worker || !entry.worker_peer.is_valid()) return false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (entry.fixture_worker) {
        return registry_->is_active(entry.fixture_worker_lease);
    }
#endif
    SecurityId worker_id{};
    std::memcpy(worker_id.data(), entry.op.operation.worker_id.bytes, 16);
    return registry_->is_service_owned_worker_registered(
        worker_id, entry.worker_peer, entry.op.operation.service_epoch);
}

uint32_t BoundMountOperationLifecycleCoordinator::observe_worker_handle(
    const TrackedEntry &entry,
    HANDLE observed_worker_process) const noexcept
{
    if (!entry.has_worker) {
        return (entry.launch_failed ||
                entry.op.operation.phase == PersistentMountOperationPhase::Cancelled ||
                entry.op.operation.phase == PersistentMountOperationPhase::Removed)
                   ? FASTFS_OPERATION_WORKER_EXACT_DEAD
                   : FASTFS_OPERATION_WORKER_NONE;
    }
    if (entry.owner_released && entry.claim_released) {
        return FASTFS_OPERATION_WORKER_EXACT_DEAD;
    }
    if (observed_worker_process == nullptr) {
        return FASTFS_OPERATION_WORKER_UNKNOWN;
    }
    // Windows 下 GetCurrentProcess() 伪句柄与 INVALID_HANDLE_VALUE 同为 (HANDLE)-1；
    // OpenProcess 失败返回 nullptr，因此 (HANDLE)-1 按自身进程句柄误传拒绝为 IDENTITY_MISMATCH。
    if (observed_worker_process == GetCurrentProcess()) {
        return FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH;
    }
    const DWORD wait_rc = WaitForSingleObject(observed_worker_process, 0);
    if (wait_rc == WAIT_OBJECT_0) {
        // 进程已退出时 OpenProcessToken 可能返回拒绝访问，因此通过未关闭进程句柄的
        // PID + FILETIME 创建时间核对精确进程身份。
        const DWORD pid = GetProcessId(observed_worker_process);
        FILETIME creation{};
        FILETIME exit_time{};
        FILETIME kernel_time{};
        FILETIME user_time{};
        if (pid == 0 ||
            GetProcessTimes(observed_worker_process, &creation, &exit_time,
                            &kernel_time, &user_time) == FALSE) {
            return FASTFS_OPERATION_WORKER_UNKNOWN;
        }
        ULARGE_INTEGER creation_ticks{};
        creation_ticks.LowPart = creation.dwLowDateTime;
        creation_ticks.HighPart = creation.dwHighDateTime;
        if (creation_ticks.QuadPart == 0) {
            return FASTFS_OPERATION_WORKER_UNKNOWN;
        }
        if (pid != entry.op.operation.worker_pid ||
            creation_ticks.QuadPart != entry.op.operation.worker_creation_time) {
            return FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH;
        }
        return FASTFS_OPERATION_WORKER_EXACT_DEAD;
    }
    if (wait_rc == WAIT_TIMEOUT) {
        PeerIdentity obs{};
        if (!capture_process_identity_from_handle(observed_worker_process, &obs) ||
            obs.process_id != entry.op.operation.worker_pid ||
            obs.process_creation_time != entry.op.operation.worker_creation_time) {
            return FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH;
        }
        return FASTFS_OPERATION_WORKER_EXACT_ALIVE;
    }
    return FASTFS_OPERATION_WORKER_UNKNOWN;
}

bool BoundMountOperationLifecycleCoordinator::attach_impl(
    const fastfs_request_key &key,
    BoundWorkerLaunchSession *session,
    const PeerIdentity &worker_peer,
    bool fixture_mode,
    const RegistrationLease *fixture_lease,
    std::string *error) noexcept
try {
    if (error != nullptr) error->clear();
    if (!enabled_ || !registry_ || coordinator_ == nullptr ||
        session == nullptr || !worker_peer.is_valid() ||
        worker_peer.process_id == 0 || worker_peer.process_creation_time == 0) {
        if (error != nullptr) *error = "invalid attach arguments or disabled";
        return false;
    }

    BoundAdmissionContextFailure adm_fail;
    if (!coordinator_->is_admission_context_live(key, &adm_fail) ||
        !session->is_admission_live(&adm_fail)) {
        if (error != nullptr) {
            *error = "admission context not live";
            if (adm_fail.stage != nullptr && adm_fail.stage[0] != '\0') {
                *error += " (stage=";
                *error += adm_fail.stage;
                if (!adm_fail.detail.empty()) {
                    *error += ": ";
                    *error += adm_fail.detail;
                }
                *error += ")";
            }
        }
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    sync_table_locked();
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        if (error != nullptr) *error = "operation not in table";
        return false;
    }
    auto &te = it->second;
    if (te.op.operation.phase != PersistentMountOperationPhase::Accepted) {
        if (error != nullptr) *error = "operation must be in Accepted phase";
        return false;
    }
    if (session->target_definition_digest() != te.target_definition_digest ||
        !fastfs_request_key_equal(&session->plan().inner_plan.request_key, &key)) {
        if (error != nullptr) *error = "launch session plan mismatch";
        return false;
    }

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (fixture_mode) {
        if (fixture_lease == nullptr ||
            fixture_lease->role != RegistrationRole::Worker ||
            std::memcmp(fixture_lease->stable_id.data(), te.op.operation.worker_id.bytes, 16) != 0 ||
            !registry_->is_active(*fixture_lease)) {
            if (error != nullptr) *error = "fixture worker lease inactive";
            return false;
        }
        te.fixture_worker = true;
        te.fixture_worker_lease = *fixture_lease;
    } else
#endif
    {
        (void)fixture_mode;
        (void)fixture_lease;
        SecurityId worker_id{};
        std::memcpy(worker_id.data(), te.op.operation.worker_id.bytes, 16);
        if (!registry_->is_service_owned_worker_registered(
                worker_id, worker_peer, te.op.operation.service_epoch)) {
            if (error != nullptr) *error = "service-owned worker registration inactive";
            return false;
        }
    }

    te.op.operation.phase = PersistentMountOperationPhase::LaunchArmed;
    ++te.op.operation.record_revision;
    te.op.operation.worker_pid = worker_peer.process_id;
    te.op.operation.worker_creation_time = worker_peer.process_creation_time;
    te.launch_session = session;
    te.worker_peer = worker_peer;
    te.has_worker = true;
    te.owner_released = false;
    te.claim_released = false;
    te.last_worker_observation = FASTFS_OPERATION_WORKER_EXACT_ALIVE;
    return true;
} catch (...) {
    if (error != nullptr) *error = "attach exception";
    return false;
}

bool BoundMountOperationLifecycleCoordinator::attach_launch_session(
    const fastfs_request_key &key,
    BoundWorkerLaunchSession *session,
    const PeerIdentity &worker_peer,
    std::string *error) noexcept
{
    return attach_impl(key, session, worker_peer, false, nullptr, error);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
bool BoundMountOperationLifecycleCoordinator::attach_launch_session_fixture(
    const fastfs_request_key &key,
    BoundWorkerLaunchSession *session,
    const RegistrationLease &worker_lease,
    const PeerIdentity &worker_peer,
    std::string *error) noexcept
{
    return attach_impl(key, session, worker_peer, true, &worker_lease, error);
}
#endif

bool BoundMountOperationLifecycleCoordinator::mark_worker_ready(
    const fastfs_request_key &key,
    std::string *error) noexcept
try {
    if (error != nullptr) error->clear();
    if (!enabled_ || coordinator_ == nullptr) {
        if (error != nullptr) *error = "disabled";
        return false;
    }
    BoundAdmissionContextFailure adm_fail;
    if (!coordinator_->is_admission_context_live(key, &adm_fail)) {
        if (error != nullptr) {
            *error = "admission context not live";
            if (adm_fail.stage != nullptr && adm_fail.stage[0] != '\0') {
                *error += " (stage=";
                *error += adm_fail.stage;
                if (!adm_fail.detail.empty()) {
                    *error += ": ";
                    *error += adm_fail.detail;
                }
                *error += ")";
            }
        }
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        if (error != nullptr) *error = "operation not found";
        return false;
    }
    auto &te = it->second;
    if (te.op.operation.phase != PersistentMountOperationPhase::LaunchArmed ||
        !te.has_worker ||
        (te.launch_session != nullptr && !te.launch_session->is_admission_live()) ||
        !is_worker_registration_live_locked(te)) {
        if (error != nullptr) *error = "worker or admission not ready for Ready transition";
        return false;
    }
    te.op.operation.phase = PersistentMountOperationPhase::Ready;
    ++te.op.operation.record_revision;
    return true;
} catch (...) {
    if (error != nullptr) *error = "exception";
    return false;
}

bool BoundMountOperationLifecycleCoordinator::mark_worker_failed(
    const fastfs_request_key &key,
    std::string *error) noexcept
try {
    if (error != nullptr) error->clear();
    if (!enabled_) {
        if (error != nullptr) *error = "disabled";
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    sync_table_locked();
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        if (error != nullptr) *error = "operation not found";
        return false;
    }
    auto &te = it->second;
    const auto ph = te.op.operation.phase;
    if (ph == PersistentMountOperationPhase::Cancelled ||
        ph == PersistentMountOperationPhase::Removed) {
        if (error != nullptr) *error = "operation already terminal";
        return false;
    }
    if (coordinator_ != nullptr) {
        BoundAdmissionContextFailure ignored;
        (void)coordinator_->revoke_admission_context(key, &ignored);
    }
    if (te.launch_session != nullptr) {
        te.launch_session->invalidate();
        te.launch_session = nullptr;
    }
    te.has_worker = false;
    te.launch_failed = true;
    te.owner_released = true;
    te.claim_released = true;
    te.last_worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
    ++te.op.operation.record_revision;
    return true;
} catch (...) {
    if (error != nullptr) *error = "exception";
    return false;
}

BoundMountOperationLifecycleOutcome BoundMountOperationLifecycleCoordinator::handle_status_wire(
    HANDLE manager_pipe,
    const RegistrationLease &lease,
    const std::vector<uint8_t> &wire_request) noexcept
try {
    if (!enabled_) {
        return make_lifecycle_error(FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    fastfs_service_bound_mount_operation_ref_request req{};
    if (!decode_bound_mount_operation_ref_request(wire_request, &req, kWireEnabled)) {
        return make_lifecycle_error(FASTFS_STATUS_PROTOCOL, "wire-decode");
    }
    PeerIdentity manager_peer;
    if (!authenticate_manager_pipe_and_lease(registry_, manager_pipe, lease, req, &manager_peer)) {
        return make_lifecycle_error(FASTFS_STATUS_ACCESS_DENIED, "manager-auth");
    }

    BoundMountOperationLifecycleOutcome out;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sync_table_locked();
        fastfs_status_t err_st = FASTFS_STATUS_NOT_FOUND;
        const char *err_stage = "operation-not-found";
        TrackedEntry *te = find_authorized_entry_locked(req, manager_peer, &err_st, &err_stage);
        if (te == nullptr) {
            return make_lifecycle_error(err_st, err_stage);
        }

        const bool adm_live =
            coordinator_ != nullptr &&
            coordinator_->is_admission_context_live(te->op.operation.request_key);
        const bool ready_live =
            te->op.operation.phase == PersistentMountOperationPhase::Ready &&
            adm_live &&
            is_worker_registration_live_locked(*te);

        fastfs_service_bound_mount_operation_lifecycle_reply_init(&out.reply);
        out.reply.status = FASTFS_STATUS_OK;
        out.reply.operation_state =
            te->launch_failed
                ? FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED
                : project_operation_state(te->op.operation.phase, ready_live);
        out.reply.service_epoch = te->op.operation.service_epoch;
        out.reply.journal_revision = te->op.operation.record_revision;
        out.reply.target_revision = te->op.operation.target_definition.revision;
        out.reply.request_key = te->op.operation.request_key;
        out.reply.mount_id = te->op.operation.target_definition.mount_id;
        std::memcpy(out.reply.intent_digest, te->op.operation.intent_digest.data(), 32);
        std::memcpy(out.reply.target_definition_digest, te->target_definition_digest.data(), 32);
        std::memcpy(out.reply.binding_digest, te->binding_digest.data(), 32);
    }

    if (!encode_bound_mount_operation_lifecycle_reply(out.reply, &out.reply_bytes, kWireEnabled)) {
        return make_lifecycle_error(FASTFS_STATUS_INTERNAL, "reply-encode");
    }
    out.status = FASTFS_STATUS_OK;
    out.stage = "ok";
    return out;
} catch (const std::bad_alloc &) {
    return make_lifecycle_error(FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    return make_lifecycle_error(FASTFS_STATUS_INTERNAL, "exception");
}

BoundMountOperationLifecycleOutcome BoundMountOperationLifecycleCoordinator::handle_cancel_wire(
    HANDLE manager_pipe,
    const RegistrationLease &lease,
    const std::vector<uint8_t> &wire_request) noexcept
try {
    if (!enabled_) {
        return make_lifecycle_error(FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    fastfs_service_bound_mount_operation_ref_request req{};
    if (!decode_bound_mount_operation_ref_request(wire_request, &req, kWireEnabled)) {
        return make_lifecycle_error(FASTFS_STATUS_PROTOCOL, "wire-decode");
    }
    PeerIdentity manager_peer;
    if (!authenticate_manager_pipe_and_lease(registry_, manager_pipe, lease, req, &manager_peer)) {
        return make_lifecycle_error(FASTFS_STATUS_ACCESS_DENIED, "manager-auth");
    }

    BoundMountOperationLifecycleOutcome out;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sync_table_locked();
        fastfs_status_t err_st = FASTFS_STATUS_NOT_FOUND;
        const char *err_stage = "operation-not-found";
        TrackedEntry *te = find_authorized_entry_locked(req, manager_peer, &err_st, &err_stage);
        if (te == nullptr) {
            return make_lifecycle_error(err_st, err_stage);
        }

        const auto ph = te->op.operation.phase;
        if (ph == PersistentMountOperationPhase::Accepted) {
            if (coordinator_ != nullptr) {
                BoundAdmissionContextFailure ignored;
                (void)coordinator_->revoke_admission_context(te->op.operation.request_key, &ignored);
            }
            if (te->launch_session != nullptr) {
                te->launch_session->invalidate();
                te->launch_session = nullptr;
            }
            te->op.operation.phase = PersistentMountOperationPhase::Cancelled;
            ++te->op.operation.record_revision;
            te->owner_released = true;
            te->claim_released = true;
            te->last_worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
        } else if (ph != PersistentMountOperationPhase::Cancelled) {
            return make_lifecycle_error(FASTFS_STATUS_BUSY, "cancel-past-accepted");
        }

        fastfs_service_bound_mount_operation_lifecycle_reply_init(&out.reply);
        out.reply.status = FASTFS_STATUS_OK;
        out.reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED;
        out.reply.service_epoch = te->op.operation.service_epoch;
        out.reply.journal_revision = te->op.operation.record_revision;
        out.reply.target_revision = te->op.operation.target_definition.revision;
        out.reply.request_key = te->op.operation.request_key;
        out.reply.mount_id = te->op.operation.target_definition.mount_id;
        std::memcpy(out.reply.intent_digest, te->op.operation.intent_digest.data(), 32);
        std::memcpy(out.reply.target_definition_digest, te->target_definition_digest.data(), 32);
        std::memcpy(out.reply.binding_digest, te->binding_digest.data(), 32);
    }

    if (!encode_bound_mount_operation_lifecycle_reply(out.reply, &out.reply_bytes, kWireEnabled)) {
        return make_lifecycle_error(FASTFS_STATUS_INTERNAL, "reply-encode");
    }
    out.status = FASTFS_STATUS_OK;
    out.stage = "ok";
    return out;
} catch (const std::bad_alloc &) {
    return make_lifecycle_error(FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    return make_lifecycle_error(FASTFS_STATUS_INTERNAL, "exception");
}

BoundMountOperationLifecycleOutcome BoundMountOperationLifecycleCoordinator::handle_remove_wire(
    HANDLE manager_pipe,
    const RegistrationLease &lease,
    const std::vector<uint8_t> &wire_request,
    uint64_t current_service_epoch,
    HANDLE observed_worker_process) noexcept
try {
    if (!enabled_) {
        return make_lifecycle_error(FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (current_service_epoch == 0) {
        return make_lifecycle_error(FASTFS_STATUS_INVALID_ARGUMENT, "invalid-service-epoch");
    }
    fastfs_service_bound_mount_operation_ref_request req{};
    if (!decode_bound_mount_operation_ref_request(wire_request, &req, kWireEnabled)) {
        return make_lifecycle_error(FASTFS_STATUS_PROTOCOL, "wire-decode");
    }
    PeerIdentity manager_peer;
    if (!authenticate_manager_pipe_and_lease(registry_, manager_pipe, lease, req, &manager_peer)) {
        return make_lifecycle_error(FASTFS_STATUS_ACCESS_DENIED, "manager-auth");
    }

    BoundMountOperationLifecycleOutcome out;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sync_table_locked();
        fastfs_status_t err_st = FASTFS_STATUS_NOT_FOUND;
        const char *err_stage = "operation-not-found";
        TrackedEntry *te = find_authorized_entry_locked(req, manager_peer, &err_st, &err_stage);
        if (te == nullptr) {
            return make_lifecycle_error(err_st, err_stage);
        }
        if (te->op.operation.service_epoch != current_service_epoch) {
            return make_lifecycle_error(FASTFS_STATUS_ACCESS_DENIED, "stale-epoch-remove");
        }

        const auto ph = te->op.operation.phase;
        if (ph != PersistentMountOperationPhase::Removed) {
            if (coordinator_ != nullptr) {
                BoundAdmissionContextFailure ignored;
                (void)coordinator_->revoke_admission_context(te->op.operation.request_key, &ignored);
            }
            if (te->launch_session != nullptr) {
                te->launch_session->invalidate();
                te->launch_session = nullptr;
            }
        }

        if (ph == PersistentMountOperationPhase::Removed) {
            te->owner_released = true;
            te->claim_released = true;
            te->last_worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
        } else if (!te->has_worker &&
                   (te->launch_failed ||
                    ph == PersistentMountOperationPhase::Accepted ||
                    ph == PersistentMountOperationPhase::Cancelled ||
                    (ph == PersistentMountOperationPhase::Removing &&
                     te->op.operation.worker_pid == 0))) {
            te->op.operation.phase = PersistentMountOperationPhase::Removed;
            ++te->op.operation.record_revision;
            te->launch_failed = false;
            te->owner_released = true;
            te->claim_released = true;
            te->last_worker_observation = FASTFS_OPERATION_WORKER_EXACT_DEAD;
        } else {
            if (ph != PersistentMountOperationPhase::Removing) {
                te->op.operation.phase = PersistentMountOperationPhase::Removing;
                ++te->op.operation.record_revision;
            }
            const uint32_t obs = observe_worker_handle(*te, observed_worker_process);
            te->last_worker_observation = obs;
            if (obs == FASTFS_OPERATION_WORKER_EXACT_DEAD) {
                te->op.operation.phase = PersistentMountOperationPhase::Removed;
                ++te->op.operation.record_revision;
                te->owner_released = true;
                te->claim_released = true;
            } else {
                te->owner_released = false;
                te->claim_released = false;
            }
        }

        fastfs_service_bound_mount_operation_lifecycle_reply_init(&out.reply);
        out.reply.status = FASTFS_STATUS_OK;
        out.reply.operation_state = project_operation_state(te->op.operation.phase, false);
        out.reply.service_epoch = te->op.operation.service_epoch;
        out.reply.journal_revision = te->op.operation.record_revision;
        out.reply.target_revision = te->op.operation.target_definition.revision;
        out.reply.request_key = te->op.operation.request_key;
        out.reply.mount_id = te->op.operation.target_definition.mount_id;
        std::memcpy(out.reply.intent_digest, te->op.operation.intent_digest.data(), 32);
        std::memcpy(out.reply.target_definition_digest, te->target_definition_digest.data(), 32);
        std::memcpy(out.reply.binding_digest, te->binding_digest.data(), 32);
    }

    if (!encode_bound_mount_operation_lifecycle_reply(out.reply, &out.reply_bytes, kWireEnabled)) {
        return make_lifecycle_error(FASTFS_STATUS_INTERNAL, "reply-encode");
    }
    out.status = FASTFS_STATUS_OK;
    out.stage = "ok";
    return out;
} catch (const std::bad_alloc &) {
    return make_lifecycle_error(FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    return make_lifecycle_error(FASTFS_STATUS_INTERNAL, "exception");
}

BoundMountOperationTerminalOutcome BoundMountOperationLifecycleCoordinator::handle_terminal_wire(
    HANDLE manager_pipe,
    const RegistrationLease &lease,
    const std::vector<uint8_t> &wire_request,
    uint64_t current_service_epoch,
    HANDLE observed_worker_process) noexcept
try {
    if (!enabled_) {
        return make_terminal_error(FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (current_service_epoch == 0) {
        return make_terminal_error(FASTFS_STATUS_INVALID_ARGUMENT, "invalid-service-epoch");
    }
    fastfs_service_bound_mount_operation_ref_request req{};
    if (!decode_bound_mount_operation_ref_request(wire_request, &req, kWireEnabled)) {
        return make_terminal_error(FASTFS_STATUS_PROTOCOL, "wire-decode");
    }
    PeerIdentity manager_peer;
    if (!authenticate_manager_pipe_and_lease(registry_, manager_pipe, lease, req, &manager_peer)) {
        return make_terminal_error(FASTFS_STATUS_ACCESS_DENIED, "manager-auth");
    }

    BoundMountOperationTerminalOutcome out;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sync_table_locked();
        fastfs_status_t err_st = FASTFS_STATUS_NOT_FOUND;
        const char *err_stage = "operation-not-found";
        TrackedEntry *te = find_authorized_entry_locked(req, manager_peer, &err_st, &err_stage);
        if (te == nullptr) {
            return make_terminal_error(err_st, err_stage);
        }

        fastfs_service_bound_mount_operation_terminal_reply_init(&out.reply);
        out.reply.status = FASTFS_STATUS_OK;
        out.reply.operation_phase = static_cast<uint32_t>(te->op.operation.phase);
        out.reply.record_service_epoch = te->op.operation.service_epoch;
        out.reply.current_service_epoch = current_service_epoch;
        out.reply.record_revision = te->op.operation.record_revision;
        out.reply.request_key = te->op.operation.request_key;
        out.reply.mount_id = te->op.operation.target_definition.mount_id;
        std::memcpy(out.reply.intent_digest, te->op.operation.intent_digest.data(), 32);
        std::memcpy(out.reply.target_definition_digest, te->target_definition_digest.data(), 32);
        std::memcpy(out.reply.binding_digest, te->binding_digest.data(), 32);

        if (te->op.operation.service_epoch != current_service_epoch) {
            out.reply.terminal_state = FASTFS_OPERATION_TERMINAL_STALE_EPOCH;
            out.reply.worker_observation = FASTFS_OPERATION_WORKER_UNKNOWN;
            out.reply.owner_disposition = te->has_worker
                                              ? FASTFS_OPERATION_OWNER_PIN_REQUIRED
                                              : FASTFS_OPERATION_OWNER_NONE;
            out.reply.owner_released = 0;
            out.reply.claim_released = 0;
            out.reply.registration_epoch = 0;
            out.reply.owner_fence_service_epoch = 0;
        } else {
            const bool adm_live =
                coordinator_ != nullptr &&
                coordinator_->is_admission_context_live(te->op.operation.request_key);
            const bool ready_live =
                te->op.operation.phase == PersistentMountOperationPhase::Ready &&
                adm_live &&
                is_worker_registration_live_locked(*te);

            out.reply.terminal_state = project_terminal_state(te->op.operation.phase, ready_live);
            const uint32_t obs = observe_worker_handle(*te, observed_worker_process);
            te->last_worker_observation = obs;
            out.reply.worker_observation = obs;
            out.reply.owner_disposition = (te->owner_released || !te->has_worker)
                                              ? FASTFS_OPERATION_OWNER_NONE
                                              : FASTFS_OPERATION_OWNER_PIN_REQUIRED;
            out.reply.owner_released = te->owner_released ? 1U : 0U;
            out.reply.claim_released = te->claim_released ? 1U : 0U;
            out.reply.registration_epoch = current_service_epoch;
            out.reply.owner_fence_service_epoch = te->owner_released ? current_service_epoch : 0ULL;
        }
    }

    if (!encode_bound_mount_operation_terminal_reply(out.reply, &out.reply_bytes, kWireEnabled)) {
        return make_terminal_error(FASTFS_STATUS_INTERNAL, "reply-encode");
    }
    out.status = FASTFS_STATUS_OK;
    out.stage = "ok";
    return out;
} catch (const std::bad_alloc &) {
    return make_terminal_error(FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    return make_terminal_error(FASTFS_STATUS_INTERNAL, "exception");
}

} // namespace fastfs::service
