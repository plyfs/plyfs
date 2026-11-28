#include "bound_mount_operation_codec.h"
#include "persistent_mount_operation_codec.h"
#include <bcrypt.h>
#include <sddl.h>
#include <algorithm>
#include <cstring>

namespace fastfs::service {
namespace {
constexpr BoundMountOperationCodecOptions kEnabled{true};
constexpr BoundMountDefinitionCodecOptions kDefinitionEnabled{true};
constexpr size_t kDigestBytes = 32;
constexpr uint8_t kMagic[]{'F','F','M','O','P','R','0','1'};
// 在调用 Windows SID 解析前验证确切缓冲区形状，拒绝短 buffer/伪造 subauthority count。
bool valid_sid(const std::vector<uint8_t> &sid) noexcept {
    return sid.size() >= 8 && sid.size() <= 68 && sid[0] == SID_REVISION &&
        sid[1] <= SID_MAX_SUB_AUTHORITIES && sid.size() == 8 + size_t(sid[1]) * 4 &&
        IsValidSid(const_cast<uint8_t *>(sid.data())) &&
        GetLengthSid(const_cast<uint8_t *>(sid.data())) == sid.size();
}
bool valid_logon_sid(const std::vector<uint8_t> &sid) noexcept {
    if (!valid_sid(sid) || sid.size() != 20) return false;
    const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    return !std::memcmp(GetSidIdentifierAuthority(const_cast<uint8_t *>(sid.data())), &nt, sizeof(nt)) &&
        *GetSidSubAuthority(const_cast<uint8_t *>(sid.data()), 0) == SECURITY_LOGON_IDS_RID;
}
void number(std::vector<uint8_t> &out, uint64_t n, size_t width = 4) {
    for (size_t i = 0; i < width; ++i) out.push_back(static_cast<uint8_t>(n >> (8 * i)));
}
void raw(std::vector<uint8_t> &out, const void *data, size_t size) {
    if (!size) return;
    const auto *p = static_cast<const uint8_t *>(data); out.insert(out.end(), p, p + size);
}
bool digest(const uint8_t *bytes, size_t size, uint8_t *out) {
    BCRYPT_ALG_HANDLE algorithm = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    const bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        BCryptHashData(hash, const_cast<PUCHAR>(bytes), static_cast<ULONG>(size), 0) == 0 &&
        BCryptFinishHash(hash, out, kDigestBytes, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}
struct Reader final {
    const std::vector<uint8_t> &bytes; size_t limit, offset = 0; bool ok = true;
    bool take(void *out, size_t count) {
        if (!ok || count > limit - offset) { ok = false; return false; }
        if (count) std::memcpy(out, bytes.data() + offset, count);
        offset += count; return true;
    }
    uint64_t number(size_t width = 4) {
        uint8_t b[8]{}; if (!take(b, width)) return 0;
        uint64_t result = 0; for (size_t i = 0; i < width; ++i) result |= uint64_t(b[i]) << (8 * i); return result;
    }
    bool blob(size_t count, std::vector<uint8_t> &out) {
        if (!ok || count > limit - offset) { ok = false; return false; }
        out.assign(bytes.begin() + offset, bytes.begin() + offset + count); offset += count; return true;
    }
};
BoundMountDefinition definition(const BoundMountOperation &v) { return {v.operation.target_definition, v.binding}; }
bool binding_user_matches(const BoundMountOperation &v) {
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(v.binding.user_sid.c_str(), &sid)) return false;
    const auto &user = v.user_facts.user_sid;
    const bool ok = GetLengthSid(sid) == user.size() && EqualSid(sid, const_cast<uint8_t *>(user.data()));
    LocalFree(sid); return ok;
}
bool encode_facts(const UserAdmissionFacts &v, std::vector<uint8_t> &out) {
    if (!validate_user_admission_facts(v)) return false;
    number(out, v.schema_version); number(out, 72 + v.user_sid.size() + v.logon_sid.size());
    number(out, v.accepted_service_epoch, 8); raw(out, v.manager_id.data(), v.manager_id.size());
    number(out, v.manager_pid); number(out, v.manager_creation_time, 8);
    number(out, v.logon_luid_low); number(out, v.logon_luid_high);
    number(out, v.session_id); number(out, v.integrity_rid);
    number(out, v.user_sid.size()); number(out, v.logon_sid.size()); number(out, 0);
    raw(out, v.user_sid.data(), v.user_sid.size()); raw(out, v.logon_sid.data(), v.logon_sid.size());
    return out.size() <= kUserAdmissionFactsMaxBytes;
}
bool encode_operation(const BoundMountOperation &v, std::vector<uint8_t> &bytes) {
    if (!validate_bound_mount_operation(v)) return false;
    std::vector<uint8_t> d, f;
    if (!encode_bound_mount_definition(definition(v), &d, kDefinitionEnabled) || !encode_facts(v.user_facts, f)) return false;
    const auto &r = v.operation;
    const size_t total = 276 + 56 * r.retry_history.size() + r.subject_sid.size() + d.size() + r.worker_control_pipe.size() + f.size();
    if (total > kBoundMountOperationMaxBytes) return false;
    raw(bytes, kMagic, sizeof(kMagic)); number(bytes, kBoundMountOperationSchema); number(bytes, total);
    number(bytes, r.record_revision, 8); number(bytes, r.service_epoch, 8);
    raw(bytes, &r.request_key.client_id, sizeof(fastfs_runtime_id)); raw(bytes, &r.request_key.request_id, sizeof(fastfs_runtime_id));
    raw(bytes, r.intent_digest.data(), r.intent_digest.size()); raw(bytes, &r.worker_id, sizeof(r.worker_id));
    number(bytes, r.expected_catalog_revision, 8); number(bytes, r.launch_attempts);
    number(bytes, uint32_t(r.phase)); number(bytes, uint32_t(r.launch_protocol)); number(bytes, uint32_t(r.owner_disposition));
    raw(bytes, &r.shared_grant_id, sizeof(r.shared_grant_id)); number(bytes, r.shared_grant_revision, 8);
    number(bytes, r.worker_pid); number(bytes, r.worker_creation_time, 8); number(bytes, r.committed_catalog_revision, 8);
    number(bytes, r.launcher_pid); number(bytes, r.launcher_creation_time, 8); number(bytes, r.retry_history.size());
    for (const auto &a : r.retry_history) {
        number(bytes, a.attempt); number(bytes, a.source_record_revision, 8); number(bytes, a.source_service_epoch, 8);
        number(bytes, a.owner_fence_service_epoch, 8); number(bytes, a.owner_fence_revision, 8);
        number(bytes, a.worker_pid); number(bytes, a.worker_creation_time, 8); number(bytes, a.target_catalog_revision, 8);
    }
    for (auto size : {r.subject_sid.size(), d.size(), r.worker_control_pipe.size(), f.size()}) number(bytes, size);
    raw(bytes, r.subject_sid.data(), r.subject_sid.size()); raw(bytes, d.data(), d.size());
    raw(bytes, r.worker_control_pipe.data(), r.worker_control_pipe.size()); raw(bytes, f.data(), f.size());
    std::array<uint8_t, kDigestBytes> hash{};
    if (bytes.size() + kDigestBytes != total || !digest(bytes.data(), bytes.size(), hash.data())) return false;
    raw(bytes, hash.data(), hash.size()); return true;
}
} // namespace

bool validate_user_admission_facts(const UserAdmissionFacts &v) noexcept {
    return v.schema_version == 1 && v.accepted_service_epoch && v.manager_pid && v.manager_creation_time &&
        std::any_of(v.manager_id.begin(), v.manager_id.end(), [](uint8_t b) { return b != 0; }) &&
        v.integrity_rid && valid_sid(v.user_sid) && valid_logon_sid(v.logon_sid);
    // session/LUID 沿用 PeerIdentity：零值本身不是非法；image 不属于持久来源格式。
}
bool encode_user_admission_facts(const UserAdmissionFacts &v, std::vector<uint8_t> *out,
    const BoundMountOperationCodecOptions &options)
try {
    if (!out) return false;
    std::vector<uint8_t> bytes;
    const bool ok = options.enabled && encode_facts(v, bytes);
    if (ok) out->swap(bytes); else out->clear(); return ok;
} catch (...) { if (out) out->clear(); return false; }

bool decode_user_admission_facts(const std::vector<uint8_t> &bytes, UserAdmissionFacts *out,
    const BoundMountOperationCodecOptions &options)
try {
    if (!out) return false; *out = {};
    if (!options.enabled || bytes.size() < 72 || bytes.size() > kUserAdmissionFactsMaxBytes) return false;
    Reader r{bytes, bytes.size()}; UserAdmissionFacts v;
    v.schema_version = r.number(); const auto total = r.number(); v.accepted_service_epoch = r.number(8);
    r.take(v.manager_id.data(), v.manager_id.size()); v.manager_pid = r.number(); v.manager_creation_time = r.number(8);
    v.logon_luid_low = r.number(); v.logon_luid_high = r.number(); v.session_id = r.number(); v.integrity_rid = r.number();
    const auto user_size = r.number(), logon_size = r.number(), reserved = r.number();
    if (total != bytes.size() || reserved || user_size > 68 || logon_size > 68 ||
        !r.blob(user_size, v.user_sid) || !r.blob(logon_size, v.logon_sid) || r.offset != bytes.size() ||
        !validate_user_admission_facts(v)) return false;
    std::vector<uint8_t> canonical;
    if (!encode_facts(v, canonical) || canonical != bytes) return false;
    *out = std::move(v); return true;
} catch (...) { return false; }

bool compute_bound_mount_operation_intent_digest(const BoundMountOperation &v,
    std::array<uint8_t, 32> *out, const BoundMountOperationCodecOptions &options)
try {
    if (!out) return false; out->fill(0);
    std::vector<uint8_t> d;
    if (!options.enabled || !valid_sid(v.operation.subject_sid) ||
        !encode_bound_mount_definition(definition(v), &d, kDefinitionEnabled)) return false;
    return operation_codec::compute_operation_intent_digest(v.operation.request_key, v.operation.subject_sid,
        v.operation.expected_catalog_revision, d, out);
} catch (...) { return false; }

bool validate_bound_mount_operation(const BoundMountOperation &v)
try {
    const auto &r = v.operation;
    if (!validate_user_admission_facts(v.user_facts) || r.subject_sid != v.user_facts.user_sid ||
        !validate_bound_mount_definition(definition(v)) || !binding_user_matches(v) ||
        !fastfs_runtime_id_is_valid(&r.shared_grant_id) || !fastfs_runtime_id_is_zero(&r.shared_grant_id) || r.shared_grant_revision)
        return false;
    std::array<uint8_t, 32> intent{};
    if (!compute_bound_mount_operation_intent_digest(v, &intent, kEnabled) || intent != r.intent_digest) return false;
    // 仅内部重算 legacy 意图用于复用既有 phase/protocol/owner/retry 纯规则。
    // 新意图已单独绑定完整 v4；投影不交付 caller，也不形成写盘或旧 SUBMIT 回退。
    auto legacy = r; std::vector<uint8_t> old_definition;
    return encode_persistent_mount_definition(operation_codec::digest_canonical_definition(r.target_definition), &old_definition) &&
        operation_codec::compute_operation_intent_digest(r.request_key, r.subject_sid, r.expected_catalog_revision,
            old_definition, &legacy.intent_digest) && operation_codec::operation_record_valid(legacy);
} catch (...) { return false; }

bool encode_bound_mount_operation(const BoundMountOperation &v, std::vector<uint8_t> *out,
    const BoundMountOperationCodecOptions &options)
try {
    if (!out) return false;
    std::vector<uint8_t> bytes;
    const bool ok = options.enabled && encode_operation(v, bytes);
    if (ok) out->swap(bytes); else out->clear(); return ok;
} catch (...) { if (out) out->clear(); return false; }

bool decode_bound_mount_operation(const std::vector<uint8_t> &bytes, BoundMountOperation *out,
    const BoundMountOperationCodecOptions &options)
try {
    if (!out) return false; *out = {};
    if (!options.enabled || bytes.size() < 276 || bytes.size() > kBoundMountOperationMaxBytes ||
        !std::equal(std::begin(kMagic), std::end(kMagic), bytes.begin())) return false;
    const size_t limit = bytes.size() - kDigestBytes;
    std::array<uint8_t, kDigestBytes> hash{};
    if (!digest(bytes.data(), limit, hash.data()) || !std::equal(hash.begin(), hash.end(), bytes.begin() + limit)) return false;
    Reader p{bytes, limit, 8}; BoundMountOperation v; auto &r = v.operation;
    if (p.number() != kBoundMountOperationSchema || p.number() != bytes.size()) return false;
    r.record_revision = p.number(8); r.service_epoch = p.number(8);
    p.take(&r.request_key.client_id, sizeof(fastfs_runtime_id)); p.take(&r.request_key.request_id, sizeof(fastfs_runtime_id));
    p.take(r.intent_digest.data(), r.intent_digest.size()); p.take(&r.worker_id, sizeof(r.worker_id));
    r.expected_catalog_revision = p.number(8); r.launch_attempts = p.number();
    r.phase = PersistentMountOperationPhase(p.number()); r.launch_protocol = PersistentMountLaunchProtocol(p.number());
    r.owner_disposition = PersistentMountOwnerDisposition(p.number());
    p.take(&r.shared_grant_id, sizeof(r.shared_grant_id)); r.shared_grant_revision = p.number(8);
    r.worker_pid = p.number(); r.worker_creation_time = p.number(8); r.committed_catalog_revision = p.number(8);
    r.launcher_pid = p.number(); r.launcher_creation_time = p.number(8); const auto retries = p.number();
    if (!p.ok || retries > operation_codec::kMaximumRetryHistory) return false;
    for (size_t i = 0; i < retries; ++i) {
        PersistentMountRetryAudit a; a.attempt = p.number(); a.source_record_revision = p.number(8); a.source_service_epoch = p.number(8);
        a.owner_fence_service_epoch = p.number(8); a.owner_fence_revision = p.number(8); a.worker_pid = p.number();
        a.worker_creation_time = p.number(8); a.target_catalog_revision = p.number(8); r.retry_history.push_back(a);
    }
    const auto s = p.number(), d = p.number(), pipe = p.number(), facts = p.number();
    if (!p.ok || s > 68 || d > kBoundMountDefinitionMaxBytes || pipe > operation_codec::kOperationMaximumPipeBytes || facts > kUserAdmissionFactsMaxBytes)
        return false;
    std::vector<uint8_t> db, pb, fb;
    if (!p.blob(s, r.subject_sid) || !p.blob(d, db) || !p.blob(pipe, pb) || !p.blob(facts, fb) || p.offset != limit) return false;
    BoundMountDefinition dv;
    if (!decode_bound_mount_definition(db, &dv, kDefinitionEnabled) || !decode_user_admission_facts(fb, &v.user_facts, kEnabled)) return false;
    r.target_definition = std::move(dv.definition); v.binding = std::move(dv.binding); r.worker_control_pipe.assign(pb.begin(), pb.end());
    std::vector<uint8_t> canonical;
    if (!encode_operation(v, canonical) || canonical != bytes) return false;
    *out = std::move(v); return true;
} catch (...) { return false; }
} // namespace fastfs::service
