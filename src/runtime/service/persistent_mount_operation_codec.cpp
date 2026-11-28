#include "persistent_mount_operation_codec.h"
#include <bcrypt.h>
#include <algorithm>
#include <cstring>
#include <limits>

namespace fastfs::service::operation_codec {
namespace {
constexpr size_t kDigestSize = 32;
constexpr size_t kMaximumRecordBytes = 128 * 1024;
constexpr std::array<uint8_t, 8> kOperationMagic =
    {{'F', 'F', 'M', 'O', 'P', 'R', '0', '1'}};
constexpr uint32_t kOperationSchemaVersionV1 = 1;
/* v2 为 Accepted-only Cancelled 增加显式、可持久识别的终态。 */
constexpr uint32_t kOperationSchemaVersionV2 = 2;
/* v3 将启动协议持久化；旧版本的已启动记录解码为 LegacyUnpinned。 */
constexpr uint32_t kOperationSchemaVersionV3 = 3;
/* v4 持久化 owner disposition；旧记录保持 Unknown，禁止推断 no-owner。 */
constexpr uint32_t kOperationSchemaVersionV4 = 4;
/* v5 增加 WorkerStartArmed：gated Worker 的 release intent 在 SetEvent
 * 前先落盘。布局与 v4 相同，但旧 reader 必须拒绝新的 phase，不能把它
 * 当成普通 WorkerIdentified 恢复。 */
constexpr uint32_t kOperationSchemaVersionV5 = 5;
/* v6 增加 bounded retry audit；没有 retry history 的普通记录仍保持 v4/v5。 */
constexpr uint32_t kOperationSchemaVersionV6 = 6;
/* v7 只标识临时首启未提交但已精确退出的 Removed；布局沿用 v4。
 * commit revision 保持 0，旧 reader 必须拒绝，不能伪造历史提交。 */
constexpr uint32_t kOperationSchemaVersionV7 = 7;
constexpr uint32_t kOperationSchemaVersionV8 = 8;
/* v9 persists the explicit machine-shared grant binding used by the
 * Service-owned Worker admission and normal REMOVE fence. */
constexpr uint32_t kOperationSchemaVersionV9 = 9;

bool valid_sid_bytes(const std::vector<uint8_t> &bytes)
{
    return !bytes.empty() && IsValidSid(const_cast<uint8_t *>(bytes.data())) != FALSE &&
           GetLengthSid(const_cast<uint8_t *>(bytes.data())) == bytes.size();
}

void append_u32(std::vector<uint8_t> *out, uint32_t value)
{
    for (unsigned shift = 0; shift != 32; shift += 8)
        out->push_back(static_cast<uint8_t>(value >> shift));
}

void append_u64(std::vector<uint8_t> *out, uint64_t value)
{
    for (unsigned shift = 0; shift != 64; shift += 8)
        out->push_back(static_cast<uint8_t>(value >> shift));
}

void append_id(std::vector<uint8_t> *out, const fastfs_runtime_id &value)
{
    const auto *bytes = reinterpret_cast<const uint8_t *>(&value);
    out->insert(out->end(), bytes, bytes + sizeof(value));
}

bool sha256(const uint8_t *bytes, size_t size, uint8_t *digest)
{
    if ((bytes == nullptr && size != 0) || digest == nullptr || size > MAXDWORD)
        return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD digest_size = 0;
    DWORD returned = 0;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                          nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&digest_size),
                          sizeof(digest_size), &returned, 0) == 0 &&
        digest_size == kDigestSize &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0;
    if (ok && size != 0)
        ok = BCryptHashData(hash, const_cast<PUCHAR>(bytes),
                            static_cast<ULONG>(size), 0) == 0;
    if (ok) ok = BCryptFinishHash(hash, digest, digest_size, 0) == 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

class Reader final {
public:
    Reader(const uint8_t *bytes, size_t size) : bytes_(bytes), size_(size) {}
    bool take(void *out, size_t count)
    {
        if (out == nullptr || count > size_ - offset_) return false;
        std::memcpy(out, bytes_ + offset_, count);
        offset_ += count;
        return true;
    }
    bool u32(uint32_t *out)
    {
        uint8_t bytes[4]{};
        if (out == nullptr || !take(bytes, sizeof(bytes))) return false;
        *out = static_cast<uint32_t>(bytes[0]) |
            (static_cast<uint32_t>(bytes[1]) << 8) |
            (static_cast<uint32_t>(bytes[2]) << 16) |
            (static_cast<uint32_t>(bytes[3]) << 24);
        return true;
    }
    bool u64(uint64_t *out)
    {
        uint8_t bytes[8]{};
        if (out == nullptr || !take(bytes, sizeof(bytes))) return false;
        *out = 0;
        for (unsigned index = 0; index != 8; ++index)
            *out |= static_cast<uint64_t>(bytes[index]) << (index * 8);
        return true;
    }
    bool text(uint32_t size, std::string *out)
    {
        if (out == nullptr || size > size_ - offset_) return false;
        try {
            out->assign(reinterpret_cast<const char *>(bytes_ + offset_), size);
        } catch (...) {
            return false;
        }
        offset_ += size;
        return true;
    }
    bool blob(uint32_t size, std::vector<uint8_t> *out)
    {
        if (out == nullptr || size > size_ - offset_) return false;
        try {
            out->assign(bytes_ + offset_, bytes_ + offset_ + size);
        } catch (...) {
            return false;
        }
        offset_ += size;
        return true;
    }
    size_t offset() const { return offset_; }
private:
    const uint8_t *bytes_;
    size_t size_;
    size_t offset_ = 0;
};

} // namespace

bool valid_operation_pipe_name(const std::string &name)
{
    static constexpr char prefix[] = "\\\\.\\pipe\\fastfs-mount-";
    if (name.size() != sizeof(prefix) - 1 + 32 ||
        name.compare(0, sizeof(prefix) - 1, prefix) != 0) return false;
    for (size_t index = sizeof(prefix) - 1; index < name.size(); ++index) {
        const char ch = name[index];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return false;
    }
    return true;
}

bool compute_operation_intent_digest(
    const fastfs_request_key &key,
    const std::vector<uint8_t> &subject_sid,
    uint64_t expected_catalog_revision,
    const std::vector<uint8_t> &canonical_definition,
    std::array<uint8_t, kDigestSize> *out)
{
    if (out == nullptr || !fastfs_request_key_is_valid(&key) ||
        !valid_sid_bytes(subject_sid) ||
        expected_catalog_revision == std::numeric_limits<uint64_t>::max() ||
        canonical_definition.empty() || canonical_definition.size() > UINT32_MAX)
        return false;
    static constexpr uint8_t domain[] = {
        'F', 'a', 's', 't', 'F', 'S', '.', 'M', 'o', 'u', 'n', 't',
        'O', 'p', 'e', 'r', 'a', 't', 'i', 'o', 'n', '.', 'I', 'n', 't',
        'e', 'n', 't', '.', 'v', '1', 0
    };
    std::vector<uint8_t> input;
    try {
        input.insert(input.end(), domain, domain + sizeof(domain));
        append_id(&input, key.client_id);
        append_id(&input, key.request_id);
        append_u64(&input, expected_catalog_revision);
        append_u32(&input, static_cast<uint32_t>(subject_sid.size()));
        input.insert(input.end(), subject_sid.begin(), subject_sid.end());
        append_u32(&input, static_cast<uint32_t>(canonical_definition.size()));
        input.insert(input.end(), canonical_definition.begin(),
                     canonical_definition.end());
    } catch (...) {
        return false;
    }
    return sha256(input.data(), input.size(), out->data());
}

bool uncommitted_temporary_removed(const PersistentMountOperationRecord &record)
{
    return record.phase == PersistentMountOperationPhase::Removed &&
        record.committed_catalog_revision == 0 &&
        record.expected_catalog_revision == 0 &&
        record.target_definition.lifetime == MountLifetime::Temporary &&
        !record.target_definition.shared_base_section &&
        record.owner_disposition == PersistentMountOwnerDisposition::NoOwner &&
        (record.launch_protocol == PersistentMountLaunchProtocol::LegacyUnpinned ||
         record.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1) &&
        record.retry_history.empty();
}

/*
 * intent digest 只覆盖调用方可控的 intent，不含受理时的挂载点观测：
 * directory_identity 由 provider 在受理后原子创建挂载点时才会出现，同 key 的
 * 重试会从"无 identity"变成"已捕获 identity"。若该观测参与 digest，合法重试
 * 会被判成 Conflict→BUSY。accept 与记录校验（写盘/加载）必须用同一份规范化，
 * 否则带 identity 的记录一写盘就会被判为无效（Io）。
 */
PersistentMountDefinition digest_canonical_definition(
    PersistentMountDefinition definition)
{
    definition.directory_identity = fastfs_mount_directory_identity_v1{};
    return definition;
}

bool operation_record_valid(const PersistentMountOperationRecord &record)
{
    const bool temporary_scoped = record.launch_protocol ==
        PersistentMountLaunchProtocol::TemporaryJobScopedV1;
    if (temporary_scoped) {
        if (!persistent_mount_supports_temporary_job_scope(record) ||
            !record.launcher_pid || !record.launcher_creation_time ||
            !record.retry_history.empty()) return false;
    } else if (record.launcher_pid || record.launcher_creation_time) return false;
    if (!fastfs_request_key_is_valid(&record.request_key) ||
        !valid_sid_bytes(record.subject_sid) || record.record_revision == 0 ||
        record.service_epoch == 0 ||
        record.expected_catalog_revision == std::numeric_limits<uint64_t>::max() ||
        record.target_definition.revision != record.expected_catalog_revision + 1 ||
        !validate_persistent_mount_definition(record.target_definition) ||
        !fastfs_runtime_id_is_valid(&record.worker_id) ||
        fastfs_runtime_id_is_zero(&record.worker_id)) return false;

    fastfs_worker_id expected_worker{};
    if (!persistent_mount_worker_id(record.target_definition.mount_id,
                                    &expected_worker) ||
        !fastfs_runtime_id_equal(&record.worker_id, &expected_worker)) return false;

    std::vector<uint8_t> encoded_definition;
    if (!encode_persistent_mount_definition(
            digest_canonical_definition(record.target_definition),
            &encoded_definition)) return false;
    std::array<uint8_t, kDigestSize> digest{};
    if (!compute_operation_intent_digest(
            record.request_key, record.subject_sid,
            record.expected_catalog_revision, encoded_definition, &digest) ||
        digest != record.intent_digest) return false;

    const uint32_t phase = static_cast<uint32_t>(record.phase);
    const uint32_t owner_disposition =
        static_cast<uint32_t>(record.owner_disposition);
    if (phase < static_cast<uint32_t>(PersistentMountOperationPhase::Accepted) ||
        phase > static_cast<uint32_t>(PersistentMountOperationPhase::WorkerStartArmed) ||
        owner_disposition > static_cast<uint32_t>(
            PersistentMountOwnerDisposition::OwnerPinRequired) ||
        (record.owner_disposition ==
             PersistentMountOwnerDisposition::NoOwner &&
         record.target_definition.shared_base_section) ||
        (record.owner_disposition ==
             PersistentMountOwnerDisposition::OwnerPinRequired &&
         !record.target_definition.shared_base_section) ||
        (!fastfs_runtime_id_is_zero(&record.shared_grant_id) &&
         (!record.target_definition.shared_base_section ||
          !fastfs_runtime_id_is_valid(&record.shared_grant_id) ||
          record.shared_grant_revision == 0)) ||
        (fastfs_runtime_id_is_zero(&record.shared_grant_id) &&
         record.shared_grant_revision != 0) ||
        record.launch_attempts > record.target_definition.maximum_recovery_attempts ||
        record.worker_control_pipe.size() > kOperationMaximumPipeBytes) return false;

    const bool never_launched =
        record.phase == PersistentMountOperationPhase::Accepted ||
        record.phase == PersistentMountOperationPhase::Cancelled;
    const bool cancelled =
        record.phase == PersistentMountOperationPhase::Cancelled;
    if (cancelled && record.record_revision < 2) return false;
    if (never_launched) {
        if (record.launch_attempts != 0 || !record.worker_control_pipe.empty() ||
            record.worker_pid != 0 || record.worker_creation_time != 0 ||
            record.committed_catalog_revision != 0 ||
            record.launch_protocol != PersistentMountLaunchProtocol::None)
            return false;
    } else if (record.launch_attempts == 0 ||
               !valid_operation_pipe_name(record.worker_control_pipe) ||
               (record.launch_protocol !=
                    PersistentMountLaunchProtocol::LegacyUnpinned &&
                record.launch_protocol !=
                    PersistentMountLaunchProtocol::JobPinnedGateV1 &&
                !temporary_scoped)) {
        return false;
    }

    /* Cancelled 虽在数值上位于 Ready 与 Removing 之间，但它没有 Worker 身份；
     * 阶段枚举的数值范围不能代替生命周期语义。 */
    const bool identified =
        record.phase == PersistentMountOperationPhase::WorkerIdentified ||
        record.phase == PersistentMountOperationPhase::CatalogCommitted ||
        record.phase == PersistentMountOperationPhase::Ready ||
        record.phase == PersistentMountOperationPhase::Removing ||
        record.phase == PersistentMountOperationPhase::Removed ||
        record.phase == PersistentMountOperationPhase::WorkerStartArmed;
    const bool scoped_no_pid_removed = temporary_scoped &&
        uncommitted_temporary_removed(record) &&
        record.worker_pid == 0 && record.worker_creation_time == 0;
    if (identified && !scoped_no_pid_removed) {
        if (record.worker_pid == 0 || record.worker_creation_time == 0) return false;
    } else if (!identified && (record.worker_pid != 0 || record.worker_creation_time != 0)) {
        return false;
    }

    if (record.phase == PersistentMountOperationPhase::WorkerStartArmed &&
        record.launch_protocol != PersistentMountLaunchProtocol::JobPinnedGateV1) {
        return false;
    }

    const bool commit_required =
        record.phase == PersistentMountOperationPhase::CatalogCommitted ||
        record.phase == PersistentMountOperationPhase::Ready ||
        record.phase == PersistentMountOperationPhase::Removing ||
        (record.phase == PersistentMountOperationPhase::Removed &&
         !uncommitted_temporary_removed(record));
    if ((commit_required && record.committed_catalog_revision !=
                            record.target_definition.revision) ||
        (record.committed_catalog_revision != 0 &&
         (record.committed_catalog_revision != record.target_definition.revision ||
          never_launched))) return false;
    if (record.retry_history.size() > kMaximumRetryHistory) return false;
    for (const PersistentMountRetryAudit &audit : record.retry_history) {
        if (audit.attempt == 0 ||
            audit.attempt > record.launch_attempts ||
            audit.source_record_revision == 0 ||
            audit.source_record_revision >= record.record_revision ||
            audit.source_service_epoch == 0 ||
            audit.owner_fence_service_epoch == 0 ||
            audit.owner_fence_revision == 0 ||
            audit.worker_pid == 0 ||
            audit.worker_creation_time == 0 ||
            audit.target_catalog_revision != record.target_definition.revision) {
            return false;
        }
    }
    return true;
}

bool encode_operation_record(const PersistentMountOperationRecord &record,
                             std::vector<uint8_t> *out)
{
    if (out == nullptr || !operation_record_valid(record)) return false;
    std::vector<uint8_t> definition;
    if (!encode_persistent_mount_definition(record.target_definition,
                                            &definition)) return false;
    if (record.subject_sid.size() > UINT32_MAX ||
        definition.size() > UINT32_MAX ||
        record.worker_control_pipe.size() > UINT32_MAX) return false;

    std::vector<uint8_t> bytes;
    try {
        bytes.insert(bytes.end(), kOperationMagic.begin(), kOperationMagic.end());
        /* 普通记录保持 v4；start gate 使用 v5，retry audit 使用 v6，
         * legacy 未提交临时 Removed 使用 v7，新临时 Job scope 使用 v8，
         * 显式 machine-shared grant binding 使用 v9。只给新语义加版本门禁，
         * 不重写既有记录；旧 reader 必须拒绝不认识的 receipt，不静默降级。 */
        append_u32(&bytes,
                   !fastfs_runtime_id_is_zero(&record.shared_grant_id)
                       ? kOperationSchemaVersionV9
                       : record.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1
                       ? kOperationSchemaVersionV8
                       : uncommitted_temporary_removed(record)
                       ? kOperationSchemaVersionV7
                       : (!record.retry_history.empty()
                              ? kOperationSchemaVersionV6
                              : (record.phase == PersistentMountOperationPhase::WorkerStartArmed
                                     ? kOperationSchemaVersionV5
                                     : kOperationSchemaVersionV4)));
        append_u32(&bytes, 0); // patched total byte count
        append_u64(&bytes, record.record_revision);
        append_u64(&bytes, record.service_epoch);
        append_id(&bytes, record.request_key.client_id);
        append_id(&bytes, record.request_key.request_id);
        bytes.insert(bytes.end(), record.intent_digest.begin(),
                     record.intent_digest.end());
        append_id(&bytes, record.worker_id);
        append_u64(&bytes, record.expected_catalog_revision);
        append_u32(&bytes, record.launch_attempts);
        append_u32(&bytes, static_cast<uint32_t>(record.phase));
        append_u32(&bytes, static_cast<uint32_t>(record.launch_protocol));
        append_u32(&bytes, static_cast<uint32_t>(record.owner_disposition));
        if (!fastfs_runtime_id_is_zero(&record.shared_grant_id)) {
            append_id(&bytes, record.shared_grant_id);
            append_u64(&bytes, record.shared_grant_revision);
        }
        append_u32(&bytes, record.worker_pid);
        append_u64(&bytes, record.worker_creation_time);
        append_u64(&bytes, record.committed_catalog_revision);
        if (record.launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1) {
            append_u32(&bytes, record.launcher_pid);
            append_u64(&bytes, record.launcher_creation_time);
        }
        if (!record.retry_history.empty() ||
            !fastfs_runtime_id_is_zero(&record.shared_grant_id)) {
            append_u32(&bytes,
                       static_cast<uint32_t>(record.retry_history.size()));
            for (const PersistentMountRetryAudit &audit : record.retry_history) {
                append_u32(&bytes, audit.attempt);
                append_u64(&bytes, audit.source_record_revision);
                append_u64(&bytes, audit.source_service_epoch);
                append_u64(&bytes, audit.owner_fence_service_epoch);
                append_u64(&bytes, audit.owner_fence_revision);
                append_u32(&bytes, audit.worker_pid);
                append_u64(&bytes, audit.worker_creation_time);
                append_u64(&bytes, audit.target_catalog_revision);
            }
        }
        append_u32(&bytes, static_cast<uint32_t>(record.subject_sid.size()));
        append_u32(&bytes, static_cast<uint32_t>(definition.size()));
        append_u32(&bytes,
                   static_cast<uint32_t>(record.worker_control_pipe.size()));
        bytes.insert(bytes.end(), record.subject_sid.begin(), record.subject_sid.end());
        bytes.insert(bytes.end(), definition.begin(), definition.end());
        bytes.insert(bytes.end(), record.worker_control_pipe.begin(),
                     record.worker_control_pipe.end());
        if (bytes.size() > kMaximumRecordBytes - kDigestSize ||
            bytes.size() > UINT32_MAX) return false;
        const uint32_t total = static_cast<uint32_t>(bytes.size() + kDigestSize);
        for (unsigned index = 0; index != 4; ++index)
            bytes[12 + index] = static_cast<uint8_t>(total >> (index * 8));
        std::array<uint8_t, kDigestSize> digest{};
        if (!sha256(bytes.data(), bytes.size(), digest.data())) return false;
        bytes.insert(bytes.end(), digest.begin(), digest.end());
    } catch (...) {
        return false;
    }
    out->swap(bytes);
    return true;
}

bool decode_operation_record(const std::vector<uint8_t> &bytes,
                             PersistentMountOperationRecord *out)
{
    if (out == nullptr || bytes.size() < kOperationMagic.size() + 16 + 32 +
            sizeof(fastfs_runtime_id) * 3 + kDigestSize ||
        bytes.size() > kMaximumRecordBytes) return false;
    const size_t content_size = bytes.size() - kDigestSize;
    std::array<uint8_t, kDigestSize> actual_digest{};
    if (!sha256(bytes.data(), content_size, actual_digest.data()) ||
        !std::equal(actual_digest.begin(), actual_digest.end(),
                    bytes.begin() + static_cast<std::ptrdiff_t>(content_size)))
        return false;

    Reader reader(bytes.data(), content_size);
    std::array<uint8_t, kOperationMagic.size()> magic{};
    uint32_t version = 0, total = 0, phase = 0, launch_protocol = 0,
             owner_disposition = 0;
    uint32_t sid_size = 0, definition_size = 0, pipe_size = 0,
             retry_count = 0;
    PersistentMountOperationRecord parsed{};
    if (!reader.take(magic.data(), magic.size()) || magic != kOperationMagic ||
        !reader.u32(&version) ||
         (version != kOperationSchemaVersionV1 &&
         version != kOperationSchemaVersionV2 &&
         version != kOperationSchemaVersionV3 &&
         version != kOperationSchemaVersionV4 &&
         version != kOperationSchemaVersionV5 &&
         version != kOperationSchemaVersionV6 &&
         version != kOperationSchemaVersionV7 &&
         version != kOperationSchemaVersionV8 &&
         version != kOperationSchemaVersionV9) ||
        !reader.u32(&total) || total != bytes.size() ||
        !reader.u64(&parsed.record_revision) ||
        !reader.u64(&parsed.service_epoch) ||
        !reader.take(&parsed.request_key.client_id,
                     sizeof(parsed.request_key.client_id)) ||
        !reader.take(&parsed.request_key.request_id,
                     sizeof(parsed.request_key.request_id)) ||
        !reader.take(parsed.intent_digest.data(), parsed.intent_digest.size()) ||
        !reader.take(&parsed.worker_id, sizeof(parsed.worker_id)) ||
        !reader.u64(&parsed.expected_catalog_revision) ||
        !reader.u32(&parsed.launch_attempts) || !reader.u32(&phase) ||
        phase < static_cast<uint32_t>(PersistentMountOperationPhase::Accepted) ||
        phase > (version >= kOperationSchemaVersionV5
            ? static_cast<uint32_t>(PersistentMountOperationPhase::WorkerStartArmed)
            : static_cast<uint32_t>(PersistentMountOperationPhase::Removed)))
        return false;
    if (version == kOperationSchemaVersionV3 ||
        version == kOperationSchemaVersionV4 ||
        version == kOperationSchemaVersionV5 ||
        version == kOperationSchemaVersionV6 ||
        version == kOperationSchemaVersionV7 ||
        version == kOperationSchemaVersionV8 ||
        version == kOperationSchemaVersionV9) {
        if (!reader.u32(&launch_protocol)) return false;
        parsed.launch_protocol =
            static_cast<PersistentMountLaunchProtocol>(launch_protocol);
        if (version == kOperationSchemaVersionV4 ||
            version == kOperationSchemaVersionV5 ||
            version == kOperationSchemaVersionV6 ||
            version == kOperationSchemaVersionV7 ||
            version == kOperationSchemaVersionV8 ||
            version == kOperationSchemaVersionV9) {
            if (!reader.u32(&owner_disposition)) return false;
            parsed.owner_disposition =
                static_cast<PersistentMountOwnerDisposition>(owner_disposition);
        }
    } else {
        parsed.launch_protocol =
            phase == static_cast<uint32_t>(PersistentMountOperationPhase::Accepted) ||
            phase == static_cast<uint32_t>(PersistentMountOperationPhase::Cancelled)
                ? PersistentMountLaunchProtocol::None
                : PersistentMountLaunchProtocol::LegacyUnpinned;
        parsed.owner_disposition = PersistentMountOwnerDisposition::Unknown;
    }
    if (version == kOperationSchemaVersionV9 &&
        (!reader.take(&parsed.shared_grant_id, sizeof(parsed.shared_grant_id)) ||
         !reader.u64(&parsed.shared_grant_revision))) return false;
    if (!reader.u32(&parsed.worker_pid) ||
        !reader.u64(&parsed.worker_creation_time) ||
        !reader.u64(&parsed.committed_catalog_revision)) return false;
    if (version == kOperationSchemaVersionV8 &&
        (!reader.u32(&parsed.launcher_pid) ||
         !reader.u64(&parsed.launcher_creation_time))) return false;
    if (version == kOperationSchemaVersionV6 ||
        version == kOperationSchemaVersionV9) {
        if (!reader.u32(&retry_count) || retry_count > kMaximumRetryHistory)
            return false;
        try {
            parsed.retry_history.reserve(retry_count);
            for (uint32_t index = 0; index < retry_count; ++index) {
                PersistentMountRetryAudit audit;
                if (!reader.u32(&audit.attempt) ||
                    !reader.u64(&audit.source_record_revision) ||
                    !reader.u64(&audit.source_service_epoch) ||
                    !reader.u64(&audit.owner_fence_service_epoch) ||
                    !reader.u64(&audit.owner_fence_revision) ||
                    !reader.u32(&audit.worker_pid) ||
                    !reader.u64(&audit.worker_creation_time) ||
                    !reader.u64(&audit.target_catalog_revision)) {
                    return false;
                }
                parsed.retry_history.push_back(audit);
            }
        } catch (...) {
            return false;
        }
    }
    if (!reader.u32(&sid_size) || !reader.u32(&definition_size) ||
        !reader.u32(&pipe_size) || pipe_size > kOperationMaximumPipeBytes ||
        !reader.blob(sid_size, &parsed.subject_sid)) return false;
    std::vector<uint8_t> definition_bytes;
    std::vector<uint8_t> pipe_bytes;
    if (!reader.blob(definition_size, &definition_bytes) ||
        !reader.blob(pipe_size, &pipe_bytes) || reader.offset() != content_size ||
        !decode_persistent_mount_definition(definition_bytes,
                                            &parsed.target_definition)) return false;
    try {
        parsed.worker_control_pipe.assign(pipe_bytes.begin(), pipe_bytes.end());
    } catch (...) {
        return false;
    }
    parsed.request_key.struct_size = static_cast<uint32_t>(sizeof(parsed.request_key));
    parsed.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    parsed.phase = static_cast<PersistentMountOperationPhase>(phase);
    if ((version == kOperationSchemaVersionV1 &&
         parsed.phase >= PersistentMountOperationPhase::Cancelled) ||
        (version == kOperationSchemaVersionV2 &&
         parsed.phase < PersistentMountOperationPhase::Cancelled)) return false;
    if (!operation_record_valid(parsed)) return false;
    /* v7 不是任意记录的新别名；旧 schema 也不能偷带无 commit 的终态。 */
    if ((version == kOperationSchemaVersionV7) !=
        (uncommitted_temporary_removed(parsed) && parsed.launch_protocol ==
            PersistentMountLaunchProtocol::LegacyUnpinned)) return false;
    if ((version == kOperationSchemaVersionV8) != (parsed.launch_protocol ==
            PersistentMountLaunchProtocol::TemporaryJobScopedV1)) return false;
    if ((version == kOperationSchemaVersionV9) ==
            (fastfs_runtime_id_is_zero(&parsed.shared_grant_id) != FALSE))
        return false;
    *out = std::move(parsed);
    return true;
}

} // namespace fastfs::service::operation_codec
