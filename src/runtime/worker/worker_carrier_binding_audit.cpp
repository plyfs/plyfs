#include "worker_carrier_binding_audit.h"

#include "../security/readonly_mount_root.h"
#include "../service/service_pipe_security.h"

#include <sddl.h>

#include <cstring>

namespace fastfs::worker {
namespace {

fastfs_status_t fail_out(
    WorkerCarrierBindingAuditFailure *failure,
    fastfs_status_t status,
    const char *stage,
    const std::string &detail = {},
    DWORD win32_error = ERROR_SUCCESS) noexcept
{
    if (failure != nullptr) {
        failure->status = status;
        failure->win32_error = win32_error;
        failure->stage = stage;
        try {
            failure->detail = detail;
        } catch (...) {
            failure->detail.clear();
        }
    }
    return status;
}

bool no_impersonation()
{
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token);
        return false;
    }
    return GetLastError() == ERROR_NO_TOKEN;
}

std::wstring sid_text(PSID sid)
{
    LPWSTR text = nullptr;
    if (sid == nullptr || !IsValidSid(sid) || !ConvertSidToStringSidW(sid, &text)) return {};
    const std::wstring out(text);
    LocalFree(text);
    return out;
}

std::wstring binary_sid_to_text(const std::vector<uint8_t> &raw)
{
    if (raw.size() < 8 || raw.size() > SECURITY_MAX_SID_SIZE) return {};
    PSID psid = const_cast<uint8_t *>(raw.data());
    if (!IsValidSid(psid) || GetLengthSid(psid) != raw.size()) return {};
    return sid_text(psid);
}

bool same_identity(
    const manager::MountDirectoryIdentity &a,
    const fastfs_mount_directory_identity_v1 &b)
{
    return fastfs_mount_directory_identity_v1_is_valid(&b) &&
           a.volume_serial == b.volume_serial &&
           std::memcmp(a.file_id.data(), b.file_id, a.file_id.size()) == 0;
}

fastfs_mount_directory_identity_v1 wire_identity(const manager::MountDirectoryIdentity &source)
{
    fastfs_mount_directory_identity_v1 out;
    fastfs_mount_directory_identity_v1_init(&out);
    out.volume_serial = source.volume_serial;
    std::memcpy(out.file_id, source.file_id.data(), source.file_id.size());
    return out;
}

bool valid_reparse_override(const std::optional<security::ReparsePolicy> &reparse)
{
    if (!reparse.has_value()) return true;
    return *reparse == security::ReparsePolicy::kFail ||
           *reparse == security::ReparsePolicy::kWarn ||
           *reparse == security::ReparsePolicy::kIgnore;
}

bool facts_match_plan_and_digest(
    const service::VerifiedCarrierUserFacts &facts,
    const BoundMountWorkerPlan &plan,
    const std::array<uint8_t, 32> &plan_digest)
{
    const std::wstring user_text = binary_sid_to_text(facts.user_admission_facts().user_sid);
    return facts.service_epoch() != 0 &&
           facts.server_pid() != 0 &&
           facts.server_creation_time() != 0 &&
           !user_text.empty() &&
           user_text == plan.binding.user_sid &&
           facts.record_revision() >= plan.accepted_record_revision &&
           fastfs_request_key_equal(&facts.request_key(), &plan.inner_plan.request_key) &&
           fastfs_runtime_id_equal(&facts.mount_id(), &plan.inner_plan.mount_id) &&
           fastfs_runtime_id_equal(&facts.worker_id(), &plan.inner_plan.worker_id) &&
           facts.intent_digest() == plan.intent_digest &&
           facts.target_definition_digest() == plan.target_definition_digest &&
           facts.plan_digest() == plan_digest &&
           facts.carrier_binding() == plan.binding;
}

bool facts_match_continuity(
    const service::VerifiedCarrierUserFacts &refreshed,
    const WorkerCarrierBindingAuditSnapshot &observed,
    const char **mismatch_stage)
{
    if (refreshed.server_pid() != observed.server_pid ||
        refreshed.server_creation_time() != observed.server_creation_time) {
        *mismatch_stage = "server-identity-changed";
        return false;
    }
    if (refreshed.service_epoch() != observed.service_epoch) {
        *mismatch_stage = "service-epoch-changed";
        return false;
    }
    if (refreshed.record_revision() < observed.record_revision) {
        *mismatch_stage = "revision-regressed";
        return false;
    }
    const std::wstring user_text = binary_sid_to_text(refreshed.user_admission_facts().user_sid);
    if (user_text.empty() ||
        user_text != observed.binding.user_sid ||
        !fastfs_request_key_equal(&refreshed.request_key(), &observed.request_key) ||
        !fastfs_runtime_id_equal(&refreshed.mount_id(), &observed.mount_id) ||
        !fastfs_runtime_id_equal(&refreshed.worker_id(), &observed.worker_id) ||
        refreshed.intent_digest() != observed.intent_digest ||
        refreshed.target_definition_digest() != observed.target_definition_digest ||
        refreshed.plan_digest() != observed.plan_digest ||
        !(refreshed.carrier_binding() == observed.binding)) {
        *mismatch_stage = "online-continuity-mismatch";
        return false;
    }
    return true;
}

void invalidate_if_nonnull(const std::unique_ptr<service::VerifiedCarrierUserFacts> &facts) noexcept
{
    if (facts != nullptr) facts->invalidate();
}

} // namespace

struct WorkerCarrierBindingAudit::State final {
    WorkerCarrierBindingAuditSnapshot observed;
    WorkerCarrierBindingAuditOptions options;
    security::WorkerCarrierBootstrapReadonly reader;
    security::CarrierNamespaceAnchor leaf;
    std::unique_ptr<security::ReadonlyMountRoot> content;
    std::unique_ptr<service::VerifiedCarrierUserFacts> verified_facts;
    bool valid = false;
    bool permanently_invalidated = false;

    bool fixture() const noexcept
    {
        return observed.domain == security::CarrierBootstrapDomain::Fixture;
    }

    bool verify_provider(std::string *error) const
    {
        if (!no_impersonation()) {
            if (error != nullptr) *error = "v2 worker audit thread cannot impersonate";
            return false;
        }
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture()) return true;
#endif
        std::vector<uint8_t> actual;
        if (!service::capture_fastfs_service_owner_sid(&actual) ||
            sid_text(actual.data()) != observed.binding.provider_sid) {
            if (error != nullptr) *error = "v2 worker fixed Service provider mismatch";
            return false;
        }
        return true;
    }

    bool records_match(const std::vector<security::CarrierBootstrapRecord> &records) const
    {
        if (records.size() != 4) return false;
        const auto &b = observed.binding;
        for (size_t i = 0; i < records.size(); ++i) {
            std::vector<uint8_t> canonical;
            const auto &r = records[i];
            if (r.domain != observed.domain ||
                static_cast<uint32_t>(r.layer) != i + 1 ||
                !security::encode_carrier_bootstrap_record(r, &canonical) ||
                (i > 0 && !security::carrier_bootstrap_parent_matches(r, records[i - 1]))) {
                return false;
            }
        }
        return records[0].object_path == b.installation_parent &&
               records[1].object_path == b.anchor &&
               records[2].object_path == b.anchor + L"\\" + b.user_sid &&
               records[3].object_path == records[2].object_path + L"\\mounts" &&
               records[2].user_sid == b.user_sid &&
               records[3].user_sid == b.user_sid &&
               records[0].provider_sid == b.provider_sid &&
               fastfs_runtime_id_equal(&records[0].installation_config_id, &b.installation_config_id) &&
               fastfs_runtime_id_equal(&records[1].bootstrap_id, &b.bootstrap_id) &&
               same_identity(b.parent_identity, records[0].object_identity) &&
               same_identity(b.anchor_identity, records[1].object_identity) &&
               same_identity(b.user_identity, records[2].object_identity) &&
               same_identity(b.mounts_identity, records[3].object_identity);
    }

    fastfs_status_t audit_local_carrier(
        bool initial,
        service::VerifiedCarrierUserFacts &active_facts,
        WorkerCarrierBindingAuditFailure *failure)
    {
        std::string err;
        if (!verify_provider(&err)) {
            return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "provider-mismatch", err);
        }

        std::vector<security::CarrierBootstrapRecord> records;
        bool read_ok = false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture()) {
            read_ok = reader.read_verified_user_fixture(active_facts, &records, &err);
        } else
#endif
        {
            read_ok = reader.read_verified_user(active_facts, &records, &err);
        }
        if (!read_ok || !records_match(records)) {
            if (err.empty()) err = "v2 binding and machine records mismatch";
            return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "records-mismatch", err);
        }

        const auto &b = observed.binding;
        if ((initial && !leaf.open(b.leaf_path, wire_identity(b.leaf_identity), &err)) ||
            !leaf.validate_object(security::CarrierNamespaceRole::Leaf, b.user_sid, b.provider_sid, &err)) {
            return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "leaf-audit", err);
        }

        // revalidate 对普通目录保持完整递归审计；若 leaf 已处于活动 ProjFS 虚拟化根状态，
        // 跳过虚拟子树遍历以避免触发 Provider 枚举并批量实体化占位。
        auto fresh = std::make_unique<security::ReadonlyMountRoot>();
        const int policy = options.reparse.has_value() ? static_cast<int>(*options.reparse) : 0;
        const int *override_ptr = options.reparse.has_value() ? &policy : nullptr;
        if (!fresh->open(b.leaf_path, false, !fixture(), &err, !fixture(), override_ptr, !initial)) {
            return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "readonly-content-audit", err);
        }

        fastfs_mount_directory_identity_v1 actual{};
        if (!fresh->directory_identity(&actual) ||
            !same_identity(b.leaf_identity, actual) ||
            !leaf.validate_object(security::CarrierNamespaceRole::Leaf, b.user_sid, b.provider_sid, &err) ||
            !verify_provider(&err)) {
            return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "post-audit-recheck", err);
        }
        service::CarrierUserFactsFailure facts_fail;
        if (!active_facts.is_current(&facts_fail)) {
            return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "post-audit-recheck",
                            facts_fail.detail, facts_fail.error);
        }

        observed.scanned_entries = fresh->scanned_entries();
        content = std::move(fresh);
        return FASTFS_STATUS_OK;
    }
};

WorkerCarrierBindingAudit::WorkerCarrierBindingAudit() = default;
WorkerCarrierBindingAudit::~WorkerCarrierBindingAudit() = default;

void WorkerCarrierBindingAudit::reset() noexcept
{
    state_.reset();
}

const WorkerCarrierBindingAuditSnapshot *WorkerCarrierBindingAudit::snapshot() const noexcept
{
    return (state_ != nullptr && state_->valid && !state_->permanently_invalidated) ? &state_->observed : nullptr;
}

fastfs_status_t WorkerCarrierBindingAudit::open(
    const BoundMountWorkerPlan &plan,
    const std::vector<uint8_t> &canonical_plan_bytes,
    std::unique_ptr<service::VerifiedCarrierUserFacts> verified_facts,
    const WorkerCarrierBindingAuditOptions &options,
    WorkerCarrierBindingAuditFailure *failure) noexcept
{
    return open_impl(
        security::CarrierBootstrapDomain::Production,
        {},
        plan,
        canonical_plan_bytes,
        std::move(verified_facts),
        options,
        failure);
}

#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
fastfs_status_t WorkerCarrierBindingAudit::open_fixture(
    const std::wstring &root,
    const BoundMountWorkerPlan &plan,
    const std::vector<uint8_t> &canonical_plan_bytes,
    std::unique_ptr<service::VerifiedCarrierUserFacts> verified_facts,
    const WorkerCarrierBindingAuditOptions &options,
    WorkerCarrierBindingAuditFailure *failure) noexcept
{
    return open_impl(
        security::CarrierBootstrapDomain::Fixture,
        root,
        plan,
        canonical_plan_bytes,
        std::move(verified_facts),
        options,
        failure);
}
#endif

fastfs_status_t WorkerCarrierBindingAudit::open_impl(
    security::CarrierBootstrapDomain domain,
    const std::wstring &fixture_root,
    const BoundMountWorkerPlan &plan,
    const std::vector<uint8_t> &canonical_plan_bytes,
    std::unique_ptr<service::VerifiedCarrierUserFacts> verified_facts,
    const WorkerCarrierBindingAuditOptions &options,
    WorkerCarrierBindingAuditFailure *failure) noexcept
try {
    if (failure != nullptr) *failure = WorkerCarrierBindingAuditFailure{};
    if (state_ != nullptr) {
        invalidate_if_nonnull(verified_facts);
        return fail_out(failure, FASTFS_STATUS_BUSY, "already-open");
    }
    if (!options.enabled) {
        invalidate_if_nonnull(verified_facts);
        return fail_out(failure, FASTFS_STATUS_UNSUPPORTED, "disabled");
    }
    if (!valid_reparse_override(options.reparse)) {
        invalidate_if_nonnull(verified_facts);
        return fail_out(failure, FASTFS_STATUS_INVALID_ARGUMENT, "reparse-policy");
    }
    if (!no_impersonation()) {
        invalidate_if_nonnull(verified_facts);
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "thread-impersonating");
    }

    constexpr BoundMountPlanCodecOptions kPlanEnabled{true};
    std::vector<uint8_t> reencoded_plan;
    std::array<uint8_t, 32> plan_digest{};
    BoundMountWorkerPlan decoded_plan;
    std::array<uint8_t, 32> decoded_digest{};
    if (!encode_bound_mount_worker_plan(plan, &reencoded_plan, &plan_digest, kPlanEnabled) ||
        reencoded_plan != canonical_plan_bytes ||
        !decode_bound_mount_worker_plan(canonical_plan_bytes, &decoded_plan, &decoded_digest, kPlanEnabled) ||
        decoded_digest != plan_digest) {
        invalidate_if_nonnull(verified_facts);
        return fail_out(failure, FASTFS_STATUS_INVALID_ARGUMENT, "plan-invalid");
    }

    service::CarrierUserFactsFailure facts_fail;
    if (verified_facts == nullptr || !verified_facts->is_current(&facts_fail)) {
        invalidate_if_nonnull(verified_facts);
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "online-facts-invalid",
                        facts_fail.detail, facts_fail.error);
    }

    if (!facts_match_plan_and_digest(*verified_facts, plan, plan_digest)) {
        verified_facts->invalidate();
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "plan-facts-mismatch");
    }

    auto state = std::make_unique<State>();
    state->observed.domain = domain;
    state->observed.binding = plan.binding;
    state->observed.request_key = plan.inner_plan.request_key;
    state->observed.mount_id = plan.inner_plan.mount_id;
    state->observed.worker_id = plan.inner_plan.worker_id;
    state->observed.service_epoch = verified_facts->service_epoch();
    state->observed.record_revision = verified_facts->record_revision();
    state->observed.intent_digest = plan.intent_digest;
    state->observed.target_definition_digest = plan.target_definition_digest;
    state->observed.plan_digest = plan_digest;
    state->observed.server_pid = verified_facts->server_pid();
    state->observed.server_creation_time = verified_facts->server_creation_time();
    state->options = options;

    std::string err;
    if (!state->verify_provider(&err)) {
        verified_facts->invalidate();
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "provider-mismatch", err);
    }

    bool reader_opened = false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (domain == security::CarrierBootstrapDomain::Fixture) {
        reader_opened = state->reader.open_fixture(fixture_root, &err);
    } else
#endif
    {
        (void)fixture_root;
        reader_opened = state->reader.open_service(&err);
    }
    if (!reader_opened) {
        verified_facts->invalidate();
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "bootstrap-open", err);
    }

    const fastfs_status_t audit_status = state->audit_local_carrier(true, *verified_facts, failure);
    if (audit_status != FASTFS_STATUS_OK) {
        verified_facts->invalidate();
        return audit_status;
    }

    state->verified_facts = std::move(verified_facts);
    state->valid = true;
    state_ = std::move(state);
    if (failure != nullptr) {
        failure->status = FASTFS_STATUS_OK;
        failure->win32_error = ERROR_SUCCESS;
        failure->stage = "ok";
        failure->detail.clear();
    }
    return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    invalidate_if_nonnull(verified_facts);
    return fail_out(failure, FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    invalidate_if_nonnull(verified_facts);
    return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "exception");
}

fastfs_status_t WorkerCarrierBindingAudit::revalidate(
    std::unique_ptr<service::VerifiedCarrierUserFacts> refreshed_facts,
    WorkerCarrierBindingAuditFailure *failure) noexcept
try {
    if (failure != nullptr) *failure = WorkerCarrierBindingAuditFailure{};
    if (state_ == nullptr) {
        invalidate_if_nonnull(refreshed_facts);
        return fail_out(failure, FASTFS_STATUS_BUSY, "not-open");
    }

    state_->valid = false;

    if (state_->permanently_invalidated) {
        invalidate_if_nonnull(refreshed_facts);
        invalidate_if_nonnull(state_->verified_facts);
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "online-trust-permanently-lost");
    }

    if (!no_impersonation()) {
        invalidate_if_nonnull(refreshed_facts);
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "thread-impersonating");
    }

    service::CarrierUserFactsFailure facts_fail;
    if (refreshed_facts == nullptr || !refreshed_facts->is_current(&facts_fail)) {
        invalidate_if_nonnull(refreshed_facts);
        invalidate_if_nonnull(state_->verified_facts);
        state_->permanently_invalidated = true;
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "online-facts-invalid",
                        facts_fail.detail, facts_fail.error);
    }

    if (state_->verified_facts != nullptr && !state_->verified_facts->is_current(&facts_fail)) {
        invalidate_if_nonnull(refreshed_facts);
        state_->verified_facts->invalidate();
        state_->permanently_invalidated = true;
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "prior-online-facts-expired",
                        facts_fail.detail, facts_fail.error);
    }

    const char *mismatch_stage = nullptr;
    if (!facts_match_continuity(*refreshed_facts, state_->observed, &mismatch_stage)) {
        refreshed_facts->invalidate();
        invalidate_if_nonnull(state_->verified_facts);
        state_->permanently_invalidated = true;
        return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, mismatch_stage);
    }

    const fastfs_status_t audit_status = state_->audit_local_carrier(false, *refreshed_facts, failure);
    if (audit_status != FASTFS_STATUS_OK) {
        // 若服务器进程在本轮检查期间退出，永久锁闭；若是纯本地策略/ACL 漂移，保留本地 pin 并在释放旧
        // 在线回执后允许修正策略并以新一轮在线回执恢复 revalidate。
        if (!refreshed_facts->is_current()) {
            state_->permanently_invalidated = true;
        }
        refreshed_facts->invalidate();
        invalidate_if_nonnull(state_->verified_facts);
        state_->verified_facts.reset();
        return audit_status;
    }

    state_->observed.record_revision = refreshed_facts->record_revision();
    state_->verified_facts = std::move(refreshed_facts);
    state_->valid = true;
    if (failure != nullptr) {
        failure->status = FASTFS_STATUS_OK;
        failure->win32_error = ERROR_SUCCESS;
        failure->stage = "ok";
        failure->detail.clear();
    }
    return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    invalidate_if_nonnull(refreshed_facts);
    if (state_ != nullptr) {
        state_->valid = false;
        invalidate_if_nonnull(state_->verified_facts);
        state_->verified_facts.reset();
    }
    return fail_out(failure, FASTFS_STATUS_OUT_OF_MEMORY, "oom");
} catch (...) {
    invalidate_if_nonnull(refreshed_facts);
    if (state_ != nullptr) {
        state_->valid = false;
        invalidate_if_nonnull(state_->verified_facts);
        state_->verified_facts.reset();
    }
    return fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "exception");
}

bool WorkerCarrierBindingAudit::can_activate_frontend(WorkerCarrierBindingAuditFailure *failure) noexcept
{
    if (failure != nullptr) *failure = WorkerCarrierBindingAuditFailure{};
    if (state_ == nullptr) {
        fail_out(failure, FASTFS_STATUS_BUSY, "not-open");
        return false;
    }
    if (state_->permanently_invalidated) {
        state_->valid = false;
        invalidate_if_nonnull(state_->verified_facts);
        fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "online-trust-permanently-lost");
        return false;
    }
    if (!state_->valid || state_->verified_facts == nullptr) {
        fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "audit-not-valid");
        return false;
    }
    if (!no_impersonation()) {
        state_->valid = false;
        fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "thread-impersonating");
        return false;
    }
    service::CarrierUserFactsFailure facts_fail;
    if (!state_->verified_facts->is_current(&facts_fail)) {
        state_->verified_facts->invalidate();
        state_->valid = false;
        state_->permanently_invalidated = true;
        fail_out(failure, FASTFS_STATUS_ACCESS_DENIED, "online-facts-expired",
                 facts_fail.detail, facts_fail.error);
        return false;
    }
    if (failure != nullptr) {
        failure->status = FASTFS_STATUS_OK;
        failure->win32_error = ERROR_SUCCESS;
        failure->stage = "ok";
        failure->detail.clear();
    }
    return true;
}

void WorkerCarrierBindingAudit::notify_online_trust_lost() noexcept
{
    if (state_ == nullptr) return;
    state_->valid = false;
    state_->permanently_invalidated = true;
    invalidate_if_nonnull(state_->verified_facts);
}

} // namespace fastfs::worker
