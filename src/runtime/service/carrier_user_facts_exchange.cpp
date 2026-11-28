#include "carrier_user_facts_exchange.h"
#include "service_peer_capture.h"
#include "service_pipe_security.h"

#include <sddl.h>

#include <cstring>
#include <utility>

namespace fastfs::service {
namespace {

constexpr size_t kMaxConsumedNonces = 64;
constexpr BoundMountOperationCodecOptions kOpEnabled{true};
constexpr CarrierUserFactsWireOptions kWireEnabled{true};
constexpr worker::BoundMountPlanCodecOptions kPlanEnabled{true};

bool noninherit(HANDLE h) noexcept
{
    DWORD flags = 0;
    return h != nullptr && h != INVALID_HANDLE_VALUE &&
           GetHandleInformation(h, &flags) != FALSE &&
           (flags & HANDLE_FLAG_INHERIT) == 0;
}

uint64_t filetime_u64(const FILETIME &ft) noexcept
{
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
           static_cast<uint64_t>(ft.dwLowDateTime);
}

bool sid_to_text(const std::vector<uint8_t> &sid_bytes, std::wstring *out)
{
    if (out != nullptr) out->clear();
    if (out == nullptr || sid_bytes.empty()) return false;
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(const_cast<uint8_t *>(sid_bytes.data()), &text) ||
        text == nullptr) {
        return false;
    }
    try {
        out->assign(text);
    } catch (...) {
        LocalFree(text);
        out->clear();
        return false;
    }
    LocalFree(text);
    return !out->empty();
}

void set_failure(CarrierUserFactsFailure *failure, const char *stage,
                 DWORD error = ERROR_ACCESS_DENIED, const std::string &detail = {}) noexcept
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

void set_success(CarrierUserFactsFailure *failure, const char *stage) noexcept
{
    if (failure == nullptr) return;
    failure->error = ERROR_SUCCESS;
    failure->stage = stage;
    failure->detail.clear();
}

CarrierUserFactsIssueOutcome make_error_issue_outcome(
    fastfs_status_t status, const char *stage, const std::string &detail = {}) noexcept
{
    CarrierUserFactsIssueOutcome out;
    out.status = status;
    out.stage = stage;
    try {
        out.detail = detail;
    } catch (...) {
        out.detail.clear();
    }
    fastfs_service_carrier_user_facts_reply_init(&out.reply_header);
    out.reply_header.status = status;
    if (sizeof(out.reply_header) <= FASTFS_CARRIER_USER_FACTS_MAX_REPLY_BYTES) {
        try {
            out.reply_bytes.resize(sizeof(out.reply_header));
            std::memcpy(out.reply_bytes.data(), &out.reply_header, sizeof(out.reply_header));
        } catch (...) {
            out.reply_bytes.clear();
        }
    }
    return out;
}

bool binding_user_matches_sid(
    const manager::CarrierBinding &binding,
    const std::vector<uint8_t> &user_sid)
{
    if (user_sid.empty()) return false;
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(binding.user_sid.c_str(), &sid) || sid == nullptr) {
        return false;
    }
    const bool ok = IsValidSid(sid) != FALSE &&
                    GetLengthSid(sid) == user_sid.size() &&
                    EqualSid(sid, const_cast<uint8_t *>(user_sid.data())) != FALSE;
    LocalFree(sid);
    return ok;
}

bool validate_launch_binding(
    const CarrierUserFactsLaunchBinding &lb,
    std::array<uint8_t, 32> *plan_digest_out)
{
    if (plan_digest_out != nullptr) plan_digest_out->fill(0);
    if (!validate_bound_mount_operation(lb.operation) ||
        !worker::validate_bound_mount_worker_plan(lb.plan, nullptr, nullptr) ||
        !lb.expected_worker_peer.is_valid() ||
        lb.canonical_plan_bytes.empty()) {
        return false;
    }
    const auto &op = lb.operation.operation;
    const auto &pl = lb.plan.inner_plan;
    if (!fastfs_runtime_id_equal(&pl.worker_id, &op.worker_id) ||
        !fastfs_runtime_id_equal(&pl.mount_id, &op.target_definition.mount_id) ||
        !fastfs_runtime_id_equal(&pl.request_key.client_id, &op.request_key.client_id) ||
        !fastfs_runtime_id_equal(&pl.request_key.request_id, &op.request_key.request_id) ||
        !(lb.plan.binding == lb.operation.binding) ||
        lb.plan.accepted_record_revision != op.record_revision ||
        lb.plan.intent_digest != op.intent_digest ||
        lb.plan.target_definition_digest != lb.target_definition_digest) {
        return false;
    }
    std::vector<uint8_t> reencoded_plan;
    std::array<uint8_t, 32> digest{};
    if (!worker::encode_bound_mount_worker_plan(lb.plan, &reencoded_plan, &digest, kPlanEnabled) ||
        reencoded_plan != lb.canonical_plan_bytes) {
        return false;
    }
    worker::BoundMountWorkerPlan decoded_plan;
    std::array<uint8_t, 32> decoded_digest{};
    if (!worker::decode_bound_mount_worker_plan(
            lb.canonical_plan_bytes, &decoded_plan, &decoded_digest, kPlanEnabled) ||
        decoded_digest != digest) {
        return false;
    }
    if (plan_digest_out != nullptr) *plan_digest_out = digest;
    return true;
}

bool record_nonce_locked(
    std::vector<fastfs_runtime_id> &nonces,
    const fastfs_runtime_id &nonce,
    bool *replayed,
    bool *capacity_full)
{
    if (replayed != nullptr) *replayed = false;
    if (capacity_full != nullptr) *capacity_full = false;
    for (const auto &existing : nonces) {
        if (fastfs_runtime_id_equal(&existing, &nonce)) {
            if (replayed != nullptr) *replayed = true;
            return false;
        }
    }
    if (nonces.size() >= kMaxConsumedNonces) {
        if (capacity_full != nullptr) *capacity_full = true;
        return false;
    }
    nonces.push_back(nonce);
    return true;
}

} // namespace

bool encode_carrier_user_facts_request(
    const fastfs_service_carrier_user_facts_request &request,
    std::vector<uint8_t> *out,
    const CarrierUserFactsWireOptions &options)
try {
    if (out != nullptr) out->clear();
    if (!options.enabled || out == nullptr ||
        !fastfs_service_carrier_user_facts_request_is_valid(&request, sizeof(request))) {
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

bool decode_carrier_user_facts_request(
    const std::vector<uint8_t> &payload,
    fastfs_service_carrier_user_facts_request *out,
    const CarrierUserFactsWireOptions &options)
try {
    if (out != nullptr) fastfs_service_carrier_user_facts_request_init(out);
    if (!options.enabled || out == nullptr ||
        payload.size() != sizeof(fastfs_service_carrier_user_facts_request)) {
        return false;
    }
    fastfs_service_carrier_user_facts_request candidate{};
    std::memcpy(&candidate, payload.data(), sizeof(candidate));
    if (!fastfs_service_carrier_user_facts_request_is_valid(&candidate, payload.size())) {
        return false;
    }
    *out = candidate;
    return true;
} catch (...) {
    if (out != nullptr) fastfs_service_carrier_user_facts_request_init(out);
    return false;
}

bool encode_carrier_user_facts_reply(
    const fastfs_service_carrier_user_facts_reply &header,
    const manager::CarrierBinding &binding,
    const UserAdmissionFacts &user_facts,
    std::vector<uint8_t> *out,
    const CarrierUserFactsWireOptions &options)
try {
    if (out != nullptr) out->clear();
    if (!options.enabled || out == nullptr) return false;

    if (header.status != FASTFS_STATUS_OK) {
        if (!fastfs_service_carrier_user_facts_reply_is_valid(&header, sizeof(header))) {
            return false;
        }
        std::vector<uint8_t> bytes(sizeof(header));
        std::memcpy(bytes.data(), &header, sizeof(header));
        out->swap(bytes);
        return true;
    }

    if (!manager::validate_carrier_binding(binding) ||
        !validate_user_admission_facts(user_facts) ||
        user_facts.accepted_service_epoch != header.service_epoch ||
        !binding_user_matches_sid(binding, user_facts.user_sid) ||
        !fastfs_runtime_id_equal(&binding.mount_id, &header.mount_id)) {
        return false;
    }

    std::vector<uint8_t> binding_bytes;
    std::vector<uint8_t> facts_bytes;
    if (!manager::encode_carrier_binding(binding, &binding_bytes) ||
        !encode_user_admission_facts(user_facts, &facts_bytes, kOpEnabled)) {
        return false;
    }

    auto wire_hdr = header;
    fastfs_wire_span_init(&wire_hdr.binding, sizeof(wire_hdr), binding_bytes.size());
    fastfs_wire_span_init(&wire_hdr.user_facts, sizeof(wire_hdr) + binding_bytes.size(), facts_bytes.size());
    const size_t total = sizeof(wire_hdr) + binding_bytes.size() + facts_bytes.size();
    if (!fastfs_service_carrier_user_facts_reply_is_valid(&wire_hdr, total)) {
        return false;
    }

    std::vector<uint8_t> payload(total);
    std::memcpy(payload.data(), &wire_hdr, sizeof(wire_hdr));
    std::memcpy(payload.data() + wire_hdr.binding.offset, binding_bytes.data(), binding_bytes.size());
    std::memcpy(payload.data() + wire_hdr.user_facts.offset, facts_bytes.data(), facts_bytes.size());
    out->swap(payload);
    return true;
} catch (...) {
    if (out != nullptr) out->clear();
    return false;
}

bool decode_carrier_user_facts_reply(
    const std::vector<uint8_t> &payload,
    CarrierUserFactsDecodedReply *out,
    const CarrierUserFactsWireOptions &options)
try {
    if (out != nullptr) *out = CarrierUserFactsDecodedReply{};
    if (!options.enabled || out == nullptr ||
        payload.size() < sizeof(fastfs_service_carrier_user_facts_reply) ||
        payload.size() > FASTFS_CARRIER_USER_FACTS_MAX_REPLY_BYTES) {
        return false;
    }

    fastfs_service_carrier_user_facts_reply hdr{};
    std::memcpy(&hdr, payload.data(), sizeof(hdr));
    if (!fastfs_service_carrier_user_facts_reply_is_valid(&hdr, payload.size())) {
        return false;
    }
    if (hdr.status != FASTFS_STATUS_OK) {
        out->header = hdr;
        return true;
    }

    std::vector<uint8_t> binding_slice(
        payload.begin() + static_cast<std::ptrdiff_t>(hdr.binding.offset),
        payload.begin() + static_cast<std::ptrdiff_t>(hdr.binding.offset + hdr.binding.size));
    std::vector<uint8_t> facts_slice(
        payload.begin() + static_cast<std::ptrdiff_t>(hdr.user_facts.offset),
        payload.end());

    manager::CarrierBinding parsed_binding;
    UserAdmissionFacts parsed_facts;
    if (!manager::decode_carrier_binding(binding_slice, &parsed_binding) ||
        !decode_user_admission_facts(facts_slice, &parsed_facts, kOpEnabled) ||
        parsed_facts.accepted_service_epoch != hdr.service_epoch ||
        !binding_user_matches_sid(parsed_binding, parsed_facts.user_sid) ||
        !fastfs_runtime_id_equal(&parsed_binding.mount_id, &hdr.mount_id)) {
        return false;
    }

    std::vector<uint8_t> reencoded;
    if (!encode_carrier_user_facts_reply(hdr, parsed_binding, parsed_facts, &reencoded, kWireEnabled) ||
        reencoded != payload) {
        return false;
    }

    out->header = hdr;
    out->binding = std::move(parsed_binding);
    out->user_facts = std::move(parsed_facts);
    return true;
} catch (...) {
    if (out != nullptr) *out = CarrierUserFactsDecodedReply{};
    return false;
}

CarrierUserFactsServiceIssuer::CarrierUserFactsServiceIssuer(
    std::shared_ptr<const ServiceSecurityRegistry> security_registry,
    const BoundMountOperationCoordinator *coordinator,
    CarrierUserFactsLaunchBinding launch_binding,
    const CarrierUserFactsIssuerOptions &options) noexcept
    : enabled_(options.enabled),
      security_registry_(std::move(security_registry)),
      coordinator_(coordinator),
      launch_binding_(std::move(launch_binding)) {}

CarrierUserFactsServiceIssuer::~CarrierUserFactsServiceIssuer() = default;

CarrierUserFactsIssueOutcome CarrierUserFactsServiceIssuer::issue_reply(
    HANDLE worker_pipe,
    const std::vector<uint8_t> &wire_request) noexcept
{
    return issue_reply_impl(worker_pipe, wire_request, true);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
CarrierUserFactsIssueOutcome CarrierUserFactsServiceIssuer::issue_reply_fixture(
    HANDLE worker_pipe,
    const std::vector<uint8_t> &wire_request) noexcept
{
    return issue_reply_impl(worker_pipe, wire_request, false);
}
#endif

CarrierUserFactsIssueOutcome CarrierUserFactsServiceIssuer::issue_reply_impl(
    HANDLE worker_pipe,
    const std::vector<uint8_t> &wire_request,
    bool require_service_owned_worker) noexcept
try {
    if (!enabled_) {
        return make_error_issue_outcome(FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (!security_registry_ || coordinator_ == nullptr ||
        worker_pipe == nullptr || worker_pipe == INVALID_HANDLE_VALUE) {
        return make_error_issue_outcome(FASTFS_STATUS_INVALID_ARGUMENT, "issuer-input");
    }

    fastfs_service_carrier_user_facts_request req{};
    if (!decode_carrier_user_facts_request(wire_request, &req, kWireEnabled)) {
        return make_error_issue_outcome(FASTFS_STATUS_INVALID_ARGUMENT, "wire-decode");
    }

    std::array<uint8_t, 32> retained_plan_digest{};
    if (!validate_launch_binding(launch_binding_, &retained_plan_digest)) {
        return make_error_issue_outcome(FASTFS_STATUS_INVALID_DATA, "launch-binding-invalid");
    }

    const auto &op = launch_binding_.operation.operation;
    if (!fastfs_runtime_id_equal(&req.worker_id, &op.worker_id) ||
        req.service_epoch != op.service_epoch ||
        !fastfs_request_key_equal(&req.request_key, &op.request_key) ||
        !fastfs_runtime_id_equal(&req.mount_id, &op.target_definition.mount_id)) {
        return make_error_issue_outcome(FASTFS_STATUS_ACCESS_DENIED, "request-binding-mismatch");
    }

    ServicePeerCaptureFailure peer_failure;
    auto captured = capture_manager_peer(worker_pipe, {true}, &peer_failure);
    if (!captured) {
        return make_error_issue_outcome(
            FASTFS_STATUS_ACCESS_DENIED,
            peer_failure.stage != nullptr ? peer_failure.stage : "worker-peer-capture");
    }
    if (!identity_matches_exact_peer(launch_binding_.expected_worker_peer, captured->identity())) {
        return make_error_issue_outcome(FASTFS_STATUS_ACCESS_DENIED, "worker-peer-mismatch");
    }

    RegistrationLease worker_lease;
    std::memcpy(worker_lease.stable_id.data(), req.worker_id.bytes, 16);
    std::memcpy(worker_lease.registration_token.data(), req.registration_token.bytes, 16);
    worker_lease.role = RegistrationRole::Worker;
    worker_lease.service_epoch = req.service_epoch;
    worker_lease.peer = captured->identity();
    const bool reg_ok = require_service_owned_worker
        ? security_registry_->is_service_owned_worker_registration_active(worker_lease)
        : security_registry_->is_active(worker_lease);
    if (!reg_ok) {
        return make_error_issue_outcome(FASTFS_STATUS_ACCESS_DENIED, "worker-registration-inactive");
    }

    BoundAdmissionContextFailure ctx_failure;
    if (!coordinator_->is_admission_context_live(req.request_key, &ctx_failure)) {
        return make_error_issue_outcome(
            FASTFS_STATUS_ACCESS_DENIED,
            "admission-context-not-live",
            ctx_failure.detail);
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        bool replayed = false;
        bool full = false;
        if (!record_nonce_locked(consumed_nonces_, req.request_nonce, &replayed, &full)) {
            if (replayed) {
                return make_error_issue_outcome(FASTFS_STATUS_ALREADY_EXISTS, "nonce-replayed");
            }
            return make_error_issue_outcome(FASTFS_STATUS_BUSY, "nonce-capacity");
        }
    }

    fastfs_service_carrier_user_facts_reply hdr;
    fastfs_service_carrier_user_facts_reply_init(&hdr);
    hdr.status = FASTFS_STATUS_OK;
    hdr.worker_pid = captured->identity().process_id;
    hdr.worker_creation_time = captured->identity().process_creation_time;
    hdr.service_epoch = op.service_epoch;
    hdr.record_revision = op.record_revision;
    hdr.worker_id = op.worker_id;
    hdr.registration_token = req.registration_token;
    hdr.request_nonce = req.request_nonce;
    hdr.request_key = op.request_key;
    hdr.mount_id = op.target_definition.mount_id;
    std::memcpy(hdr.intent_digest, op.intent_digest.data(), 32);
    std::memcpy(hdr.target_definition_digest, launch_binding_.target_definition_digest.data(), 32);
    std::memcpy(hdr.plan_digest, retained_plan_digest.data(), 32);

    std::vector<uint8_t> reply_bytes;
    if (!encode_carrier_user_facts_reply(
            hdr, launch_binding_.operation.binding, launch_binding_.operation.user_facts,
            &reply_bytes, kWireEnabled)) {
        return make_error_issue_outcome(FASTFS_STATUS_INTERNAL, "reply-encode");
    }

    fastfs_service_carrier_user_facts_reply final_hdr{};
    std::memcpy(&final_hdr, reply_bytes.data(), sizeof(final_hdr));

    CarrierUserFactsIssueOutcome out;
    out.status = FASTFS_STATUS_OK;
    out.stage = "issued";
    out.reply_header = final_hdr;
    out.reply_bytes = std::move(reply_bytes);
    return out;
} catch (...) {
    return make_error_issue_outcome(FASTFS_STATUS_OUT_OF_MEMORY, "issuer-exception");
}

struct VerifiedCarrierUserFacts::Impl final {
    manager::CarrierBinding binding;
    UserAdmissionFacts user_facts;
    fastfs_request_key request_key{};
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    uint64_t service_epoch = 0;
    uint64_t record_revision = 0;
    std::array<uint8_t, 32> intent_digest{};
    std::array<uint8_t, 32> target_definition_digest{};
    std::array<uint8_t, 32> plan_digest{};
    DWORD server_pid = 0;
    uint64_t server_creation_time = 0;
    HANDLE server_process = nullptr;
    bool invalidated = false;

    void close() noexcept
    {
        if (server_process != nullptr && server_process != INVALID_HANDLE_VALUE) {
            CloseHandle(std::exchange(server_process, nullptr));
        }
    }

    void invalidate() noexcept
    {
        invalidated = true;
        close();
    }

    ~Impl() { close(); }
};

VerifiedCarrierUserFacts::VerifiedCarrierUserFacts(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

VerifiedCarrierUserFacts::~VerifiedCarrierUserFacts() = default;

const manager::CarrierBinding &VerifiedCarrierUserFacts::carrier_binding() const noexcept
{
    return impl_->binding;
}

const UserAdmissionFacts &VerifiedCarrierUserFacts::user_admission_facts() const noexcept
{
    return impl_->user_facts;
}

const fastfs_request_key &VerifiedCarrierUserFacts::request_key() const noexcept
{
    return impl_->request_key;
}

const fastfs_mount_id &VerifiedCarrierUserFacts::mount_id() const noexcept
{
    return impl_->mount_id;
}

const fastfs_worker_id &VerifiedCarrierUserFacts::worker_id() const noexcept
{
    return impl_->worker_id;
}

uint64_t VerifiedCarrierUserFacts::service_epoch() const noexcept
{
    return impl_->service_epoch;
}

uint64_t VerifiedCarrierUserFacts::record_revision() const noexcept
{
    return impl_->record_revision;
}

const std::array<uint8_t, 32> &VerifiedCarrierUserFacts::intent_digest() const noexcept
{
    return impl_->intent_digest;
}

const std::array<uint8_t, 32> &VerifiedCarrierUserFacts::target_definition_digest() const noexcept
{
    return impl_->target_definition_digest;
}

const std::array<uint8_t, 32> &VerifiedCarrierUserFacts::plan_digest() const noexcept
{
    return impl_->plan_digest;
}

DWORD VerifiedCarrierUserFacts::server_pid() const noexcept
{
    return impl_->server_pid;
}

uint64_t VerifiedCarrierUserFacts::server_creation_time() const noexcept
{
    return impl_->server_creation_time;
}

HANDLE VerifiedCarrierUserFacts::server_process_handle() const noexcept
{
    return impl_->server_process;
}

void VerifiedCarrierUserFacts::invalidate() noexcept
{
    impl_->invalidate();
}

bool VerifiedCarrierUserFacts::is_current(CarrierUserFactsFailure *failure) noexcept
{
    if (impl_->invalidated) {
        set_failure(failure, "carrier-facts-invalidated", ERROR_ACCESS_DENIED);
        return false;
    }
    if (impl_->server_process == nullptr ||
        WaitForSingleObject(impl_->server_process, 0) != WAIT_TIMEOUT) {
        impl_->invalidate();
        set_failure(failure, "server-process-exited", ERROR_ACCESS_DENIED);
        return false;
    }
    FILETIME created{}, exit_t{}, kernel_t{}, user_t{};
    if (GetProcessId(impl_->server_process) != impl_->server_pid ||
        GetProcessTimes(impl_->server_process, &created, &exit_t, &kernel_t, &user_t) == FALSE ||
        filetime_u64(created) != impl_->server_creation_time) {
        impl_->invalidate();
        set_failure(failure, "server-process-mismatch", ERROR_ACCESS_DENIED);
        return false;
    }
    set_success(failure, "current");
    return true;
}

CarrierUserFactsWorkerVerifier::CarrierUserFactsWorkerVerifier(
    const CarrierUserFactsVerifierOptions &options) noexcept
    : enabled_(options.enabled) {}

CarrierUserFactsWorkerVerifier::~CarrierUserFactsWorkerVerifier() = default;

std::unique_ptr<VerifiedCarrierUserFacts> CarrierUserFactsWorkerVerifier::verify_and_accept(
    HANDLE server_process,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const worker::BoundMountWorkerPlan &local_plan,
    const std::vector<uint8_t> &local_canonical_plan_bytes,
    const PeerIdentity &local_worker_peer,
    CarrierUserFactsFailure *failure) noexcept
{
    return verify_impl(
        server_process, nullptr, sent_request, wire_reply,
        local_plan, local_canonical_plan_bytes, local_worker_peer, failure);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
std::unique_ptr<VerifiedCarrierUserFacts> CarrierUserFactsWorkerVerifier::verify_and_accept_fixture(
    HANDLE server_process,
    const PeerIdentity &expected_server_peer,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const worker::BoundMountWorkerPlan &local_plan,
    const std::vector<uint8_t> &local_canonical_plan_bytes,
    const PeerIdentity &local_worker_peer,
    CarrierUserFactsFailure *failure) noexcept
{
    return verify_impl(
        server_process, &expected_server_peer, sent_request, wire_reply,
        local_plan, local_canonical_plan_bytes, local_worker_peer, failure);
}
#endif

std::unique_ptr<VerifiedCarrierUserFacts> CarrierUserFactsWorkerVerifier::verify_impl(
    HANDLE server_process,
    const PeerIdentity *expected_fixture_server,
    const fastfs_service_carrier_user_facts_request &sent_request,
    const std::vector<uint8_t> &wire_reply,
    const worker::BoundMountWorkerPlan &local_plan,
    const std::vector<uint8_t> &local_canonical_plan_bytes,
    const PeerIdentity &local_worker_peer,
    CarrierUserFactsFailure *failure) noexcept
{
    const auto fail = [failure](const char *stage, DWORD err = ERROR_ACCESS_DENIED,
                                const std::string &detail = {}) {
        set_failure(failure, stage, err, detail);
        return std::unique_ptr<VerifiedCarrierUserFacts>{};
    };

    if (!enabled_) return fail("disabled", ERROR_NOT_SUPPORTED);
    if (!fastfs_service_carrier_user_facts_request_is_valid(&sent_request, sizeof(sent_request)) ||
        !worker::validate_bound_mount_worker_plan(local_plan, nullptr, nullptr) ||
        !local_worker_peer.is_valid()) {
        return fail("verifier-input", ERROR_INVALID_PARAMETER);
    }
    if (server_process == nullptr || server_process == INVALID_HANDLE_VALUE ||
        server_process == GetCurrentProcess() ||
        GetProcessId(server_process) == 0 ||
        GetProcessId(server_process) == GetCurrentProcessId()) {
        return fail("server-endpoint-self", ERROR_ACCESS_DENIED);
    }

    try {
        // 1. 先独立完成 Service server OS 进程端点证明，再依赖任何回复字节。
        if (WaitForSingleObject(server_process, 0) != WAIT_TIMEOUT) {
            return fail("server-process-exited");
        }
        auto impl = std::make_unique<VerifiedCarrierUserFacts::Impl>();
        HANDLE dup_server = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), server_process, GetCurrentProcess(),
                             &dup_server, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                             FALSE, 0) ||
            !noninherit(dup_server)) {
            const DWORD dup_err = GetLastError();
            if (dup_server != nullptr) CloseHandle(dup_server);
            return fail("server-handle-duplicate", dup_err);
        }
        impl->server_process = dup_server;

        PeerIdentity server_peer;
        if (!capture_process_identity_from_handle(impl->server_process, &server_peer)) {
            return fail("server-endpoint-proof");
        }
        impl->server_pid = server_peer.process_id;
        impl->server_creation_time = server_peer.process_creation_time;

        if (expected_fixture_server != nullptr) {
            if (!expected_fixture_server->is_valid() ||
                !identity_matches_exact_peer(*expected_fixture_server, server_peer)) {
                return fail("server-endpoint-mismatch");
            }
        } else {
            std::vector<uint8_t> provider_sid;
            std::wstring provider_text;
            DWORD err = ERROR_SUCCESS;
            if (server_peer.session_id != 0 ||
                !capture_fastfs_service_process_owner_sid(impl->server_process, &provider_sid, &err) ||
                !sid_to_text(provider_sid, &provider_text) ||
                provider_text != local_plan.binding.provider_sid) {
                return fail("server-endpoint-proof", err);
            }
        }

        // 2. 从本地保留 canonical plan 独立重算 plan SHA-256，防脱离本地真实载体上下文。
        std::vector<uint8_t> reencoded_local;
        std::array<uint8_t, 32> local_plan_digest{};
        if (!worker::encode_bound_mount_worker_plan(
                local_plan, &reencoded_local, &local_plan_digest, kPlanEnabled) ||
            reencoded_local != local_canonical_plan_bytes) {
            return fail("local-plan-mismatch", ERROR_INVALID_DATA);
        }
        worker::BoundMountWorkerPlan decoded_local;
        std::array<uint8_t, 32> decoded_digest{};
        if (!worker::decode_bound_mount_worker_plan(
                local_canonical_plan_bytes, &decoded_local, &decoded_digest, kPlanEnabled) ||
            decoded_digest != local_plan_digest) {
            return fail("local-plan-mismatch", ERROR_INVALID_DATA);
        }

        // 3. 解码回执并核对双向关联、单调 revision 与 plan/intent/definition 摘要一致性。
        CarrierUserFactsDecodedReply decoded;
        if (!decode_carrier_user_facts_reply(wire_reply, &decoded, kWireEnabled)) {
            return fail("wire-reply-decode", ERROR_INVALID_DATA);
        }
        if (decoded.header.status != FASTFS_STATUS_OK) {
            return fail("reply-status-error");
        }

        const auto &rh = decoded.header;
        if (!fastfs_runtime_id_equal(&rh.request_nonce, &sent_request.request_nonce) ||
            rh.service_epoch != sent_request.service_epoch ||
            !fastfs_runtime_id_equal(&rh.worker_id, &sent_request.worker_id) ||
            !fastfs_runtime_id_equal(&rh.worker_id, &local_plan.inner_plan.worker_id) ||
            !fastfs_runtime_id_equal(&rh.registration_token, &sent_request.registration_token) ||
            !fastfs_request_key_equal(&rh.request_key, &sent_request.request_key) ||
            !fastfs_request_key_equal(&rh.request_key, &local_plan.inner_plan.request_key) ||
            !fastfs_runtime_id_equal(&rh.mount_id, &sent_request.mount_id) ||
            !fastfs_runtime_id_equal(&rh.mount_id, &local_plan.inner_plan.mount_id) ||
            rh.worker_pid != local_worker_peer.process_id ||
            rh.worker_creation_time != local_worker_peer.process_creation_time) {
            return fail("reply-correlation-mismatch");
        }
        if (rh.record_revision < local_plan.accepted_record_revision) {
            return fail("reply-revision-regressed");
        }
        if (std::memcmp(rh.intent_digest, local_plan.intent_digest.data(), 32) != 0 ||
            std::memcmp(rh.target_definition_digest, local_plan.target_definition_digest.data(), 32) != 0 ||
            std::memcmp(rh.plan_digest, local_plan_digest.data(), 32) != 0 ||
            !(decoded.binding == local_plan.binding)) {
            return fail("reply-digest-or-binding-mismatch");
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            bool replayed = false;
            bool full = false;
            if (!record_nonce_locked(consumed_nonces_, sent_request.request_nonce, &replayed, &full)) {
                return fail(replayed ? "nonce-replayed" : "nonce-capacity",
                            replayed ? ERROR_ALREADY_EXISTS : ERROR_BUSY);
            }
        }

        impl->binding = std::move(decoded.binding);
        impl->user_facts = std::move(decoded.user_facts);
        impl->request_key = rh.request_key;
        impl->mount_id = rh.mount_id;
        impl->worker_id = rh.worker_id;
        impl->service_epoch = rh.service_epoch;
        impl->record_revision = rh.record_revision;
        std::memcpy(impl->intent_digest.data(), rh.intent_digest, 32);
        std::memcpy(impl->target_definition_digest.data(), rh.target_definition_digest, 32);
        std::memcpy(impl->plan_digest.data(), rh.plan_digest, 32);

        auto result = std::unique_ptr<VerifiedCarrierUserFacts>(
            new VerifiedCarrierUserFacts(std::move(impl)));
        if (!result->is_current(failure)) {
            return {};
        }
        set_success(failure, "verified");
        return result;
    } catch (...) {
        return fail("verifier-exception", ERROR_NOT_ENOUGH_MEMORY);
    }
}

} // namespace fastfs::service
