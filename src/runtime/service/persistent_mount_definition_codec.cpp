#include "persistent_mount_catalog.h"
#include "../worker/mount_worker_protocol.h"

#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cwctype>
#include <cstring>
#include <limits>

namespace fastfs::service {
namespace {

constexpr std::array<uint8_t, 8> kMagic =
    {{'F', 'F', 'P', 'M', 'N', 'T', '0', '1'}};
constexpr uint32_t kSchemaVersion = 1;
constexpr uint32_t kLifetimeSchemaVersion = 2;
/*
 * FA06.11 §6.1：v3 增加挂载点目录 identity（128-bit FileIdInfo 形状）。
 * v1/v2 继续按原样解码，identity 记为 absent；调用方必须显式拒绝或显式标记，
 * 不得把它当成"identity 校验通过"。
 */
constexpr uint32_t kIdentitySchemaVersion = 3;
constexpr size_t kDigestSize = 32;
constexpr size_t kMaximumRecordBytes = 128 * 1024;
constexpr uint64_t kKnownMountFlags =
    FASTFS_MOUNT_FLAG_READ_ONLY | FASTFS_MOUNT_FLAG_COPY_ON_WRITE |
    FASTFS_MOUNT_FLAG_ALLOW_REPARSE_LOWER |
    FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION |
    FASTFS_MOUNT_FLAG_REPARSE_POLICY_MASK;
constexpr fastfs_runtime_capabilities_t kKnownCapabilities =
    FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR |
    FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION |
    FASTFS_RUNTIME_CAP_MOUNTED_BYPASS |
    FASTFS_RUNTIME_CAP_DIRECT_PROCESS_VIEW |
    FASTFS_RUNTIME_CAP_PRESSURE_TRIM;

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "" : message;
}

bool absolute_safe_path(const std::string &utf8, std::wstring *wide)
{
    if (wide == nullptr || utf8.empty() || utf8.size() > 32 * 1024 ||
        utf8.find('\0') != std::string::npos || utf8.size() > INT_MAX) {
        return false;
    }
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                          utf8.data(),
                                          static_cast<int>(utf8.size()),
                                          nullptr, 0);
    if (count <= 0) return false;
    try {
        wide->resize(static_cast<size_t>(count));
    } catch (...) {
        return false;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                            utf8.data(), static_cast<int>(utf8.size()),
                            wide->data(), count) != count) return false;
    const bool drive_absolute = wide->size() >= 3 &&
        std::iswalpha(static_cast<wint_t>((*wide)[0])) != 0 &&
        (*wide)[1] == L':' && ((*wide)[2] == L'\\' || (*wide)[2] == L'/');
    const bool unc_absolute = wide->size() >= 3 && (*wide)[0] == L'\\' &&
        (*wide)[1] == L'\\' && (*wide)[2] != L'.';
    if (!drive_absolute && !unc_absolute) return false;
    if (wide->rfind(L"\\\\.\\", 0) == 0 ||
        wide->rfind(L"\\Device\\", 0) == 0 ||
        wide->rfind(L"\\\\?\\GLOBALROOT", 0) == 0) return false;
    for (wchar_t character : *wide) {
        if (character < 0x20 || character == L'?' || character == L'*')
            return false;
    }
    return true;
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

bool encode_definition(const PersistentMountDefinition &definition,
                       std::vector<uint8_t> *out)
{
    if (out == nullptr || !validate_persistent_mount_definition(definition))
        return false;
    std::vector<uint8_t> bytes;
    try {
        bytes.insert(bytes.end(), kMagic.begin(), kMagic.end());
        const bool identity_present =
            persistent_mount_definition_has_directory_identity(definition);
        // 持久定义保留 v1 的逐字节编码，避免改写已有 intent digest；
        // 只有携带目录 identity 的新定义才使用 v3。
        const uint32_t version = identity_present
            ? kIdentitySchemaVersion
            : (definition.lifetime == MountLifetime::Persistent
                   ? kSchemaVersion
                   : kLifetimeSchemaVersion);
        append_u32(&bytes, version);
        append_u32(&bytes, 0); // patched total byte count
        append_u64(&bytes, definition.revision);
        append_id(&bytes, definition.mount_id);
        append_u32(&bytes, definition.frontend);
        append_u32(&bytes, definition.exposure_mode);
        append_u64(&bytes, definition.flags);
        append_u64(&bytes, definition.requested_budget_bytes);
        append_u64(&bytes, definition.required_capabilities);
        append_u32(&bytes, definition.maximum_recovery_attempts);
        append_u32(&bytes, definition.shared_base_section ? 1u : 0u);
        append_u32(&bytes, static_cast<uint32_t>(definition.source.size()));
        append_u32(&bytes, static_cast<uint32_t>(definition.mount_point.size()));
        append_u32(&bytes, static_cast<uint32_t>(definition.upper_path.size()));
        append_u32(&bytes,
                   static_cast<uint32_t>(definition.shared_object_descriptor.size()));
        append_id(&bytes, definition.shared_cache_domain_id);
        append_id(&bytes, definition.shared_view_id);
        append_id(&bytes, definition.shared_generation_id);
        if (version != kSchemaVersion)
            append_u32(&bytes, static_cast<uint32_t>(definition.lifetime));
        bytes.insert(bytes.end(), definition.source.begin(), definition.source.end());
        bytes.insert(bytes.end(), definition.mount_point.begin(),
                     definition.mount_point.end());
        bytes.insert(bytes.end(), definition.upper_path.begin(),
                     definition.upper_path.end());
        bytes.insert(bytes.end(), definition.shared_object_descriptor.begin(),
                     definition.shared_object_descriptor.end());
        if (version == kIdentitySchemaVersion) {
            append_u32(&bytes, definition.directory_identity.identity_version);
            append_u64(&bytes, definition.directory_identity.volume_serial);
            bytes.insert(bytes.end(), definition.directory_identity.file_id,
                         definition.directory_identity.file_id +
                             sizeof(definition.directory_identity.file_id));
        }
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

bool decode_definition(const std::vector<uint8_t> &bytes,
                       PersistentMountDefinition *out)
{
    if (out == nullptr || bytes.size() < kMagic.size() + 8 + 8 +
            sizeof(fastfs_runtime_id) * 4 + 32 ||
        bytes.size() > kMaximumRecordBytes) return false;
    const size_t content_size = bytes.size() - kDigestSize;
    std::array<uint8_t, kDigestSize> digest{};
    if (!sha256(bytes.data(), content_size, digest.data()) ||
        !std::equal(digest.begin(), digest.end(),
                    bytes.begin() + static_cast<std::ptrdiff_t>(content_size))) {
        return false;
    }
    Reader reader(bytes.data(), content_size);
    std::array<uint8_t, kMagic.size()> magic{};
    uint32_t version = 0, total = 0, shared = 0;
    uint32_t source_size = 0, mount_size = 0, upper_size = 0, descriptor_size = 0;
    PersistentMountDefinition parsed{};
    if (!reader.take(magic.data(), magic.size()) || magic != kMagic ||
        !reader.u32(&version) ||
        (version != kSchemaVersion && version != kLifetimeSchemaVersion &&
         version != kIdentitySchemaVersion) ||
        !reader.u32(&total) || total != bytes.size() ||
        !reader.u64(&parsed.revision) ||
        !reader.take(&parsed.mount_id, sizeof(parsed.mount_id)) ||
        !reader.u32(&parsed.frontend) || !reader.u32(&parsed.exposure_mode) ||
        !reader.u64(&parsed.flags) ||
        !reader.u64(&parsed.requested_budget_bytes) ||
        !reader.u64(&parsed.required_capabilities) ||
        !reader.u32(&parsed.maximum_recovery_attempts) ||
        !reader.u32(&shared) || shared > 1 ||
        !reader.u32(&source_size) || !reader.u32(&mount_size) ||
        !reader.u32(&upper_size) || !reader.u32(&descriptor_size) ||
        descriptor_size > FASTFS_MOUNT_PLAN_SHARED_DESCRIPTOR_MAX_BYTES ||
        !reader.take(&parsed.shared_cache_domain_id,
                     sizeof(parsed.shared_cache_domain_id)) ||
        !reader.take(&parsed.shared_view_id, sizeof(parsed.shared_view_id)) ||
        !reader.take(&parsed.shared_generation_id,
                     sizeof(parsed.shared_generation_id))) return false;
    if (version == kLifetimeSchemaVersion) {
        uint32_t lifetime = 0;
        // v2 唯一 canonical 分支为 Temporary，Persistent 必须继续用 v1。
        if (!reader.u32(&lifetime) ||
            lifetime != static_cast<uint32_t>(MountLifetime::Temporary))
            return false;
        parsed.lifetime = MountLifetime::Temporary;
    } else if (version == kIdentitySchemaVersion) {
        uint32_t lifetime = 0;
        if (!reader.u32(&lifetime) ||
            (lifetime != static_cast<uint32_t>(MountLifetime::Persistent) &&
             lifetime != static_cast<uint32_t>(MountLifetime::Temporary)))
            return false;
        parsed.lifetime = lifetime == static_cast<uint32_t>(MountLifetime::Temporary)
            ? MountLifetime::Temporary
            : MountLifetime::Persistent;
    }
    if (!reader.text(source_size, &parsed.source) ||
        !reader.text(mount_size, &parsed.mount_point) ||
        !reader.text(upper_size, &parsed.upper_path) ||
        !reader.blob(descriptor_size, &parsed.shared_object_descriptor))
        return false;
    if (version == kIdentitySchemaVersion) {
        uint32_t identity_version = 0;
        uint64_t volume_serial = 0;
        if (!reader.u32(&identity_version) || !reader.u64(&volume_serial))
            return false;
        fastfs_mount_directory_identity_v1_init(&parsed.directory_identity);
        parsed.directory_identity.identity_version = identity_version;
        parsed.directory_identity.volume_serial = volume_serial;
        if (!reader.take(parsed.directory_identity.file_id,
                         sizeof(parsed.directory_identity.file_id)))
            return false;
        if (!fastfs_mount_directory_identity_v1_is_valid(
                &parsed.directory_identity)) {
            fastfs_mount_directory_identity_v1_clear(
                &parsed.directory_identity);
            return false;
        }
    } else {
        /* v1/v2 历史记录没有 identity 事实：显式保持 absent 形状。 */
        fastfs_mount_directory_identity_v1_clear(&parsed.directory_identity);
    }
    if (reader.offset() != content_size) return false;
    parsed.shared_base_section = shared != 0;
    if (!validate_persistent_mount_definition(parsed)) return false;
    *out = std::move(parsed);
    return true;
}

} // namespace

bool persistent_mount_definition_has_directory_identity(
    const PersistentMountDefinition &definition) noexcept
{
    return fastfs_mount_directory_identity_v1_is_valid(
        &definition.directory_identity);
}

bool validate_persistent_mount_definition(
    const PersistentMountDefinition &definition, std::string *error)
{
    std::wstring source, mount, upper;
    const bool shared = definition.shared_base_section;
    if (!fastfs_runtime_id_is_valid(&definition.mount_id) ||
        fastfs_runtime_id_is_zero(&definition.mount_id) ||
        definition.revision == 0 || definition.frontend > FASTFS_FRONTEND_DOKAN ||
        definition.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
        (definition.flags & ~kKnownMountFlags) != 0 ||
        (((definition.flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0) &&
         ((definition.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0)) ||
        (definition.required_capabilities & ~kKnownCapabilities) != 0 ||
        (definition.required_capabilities &
         (FASTFS_RUNTIME_CAP_DIRECT_PROCESS_VIEW |
          FASTFS_RUNTIME_CAP_MOUNTED_BYPASS)) != 0 ||
        ((definition.required_capabilities & FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION) != 0 &&
         !shared) || definition.maximum_recovery_attempts == 0 ||
        definition.maximum_recovery_attempts > kPersistentMountCatalogMaxAttempts ||
        (definition.lifetime != MountLifetime::Persistent &&
         definition.lifetime != MountLifetime::Temporary) ||
        (definition.lifetime == MountLifetime::Temporary &&
         (definition.maximum_recovery_attempts != 1 || shared)) ||
        !absolute_safe_path(definition.mount_point, &mount) ||
        (!definition.source.empty() && !absolute_safe_path(definition.source, &source)) ||
        (!definition.upper_path.empty() && !absolute_safe_path(definition.upper_path, &upper)) ||
        (!shared && definition.source.empty()) ||
        ((definition.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 &&
         definition.upper_path.empty())) {
        set_error(error, "persistent mount definition fields are invalid");
        return false;
    }
    if (!shared) {
        if (!fastfs_runtime_id_is_valid(&definition.shared_cache_domain_id) ||
            !fastfs_runtime_id_is_valid(&definition.shared_view_id) ||
            !fastfs_runtime_id_is_valid(&definition.shared_generation_id) ||
            !definition.shared_object_descriptor.empty() ||
            !fastfs_runtime_id_is_zero(&definition.shared_cache_domain_id) ||
            !fastfs_runtime_id_is_zero(&definition.shared_view_id) ||
            !fastfs_runtime_id_is_zero(&definition.shared_generation_id) ||
            (definition.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) != 0) {
            set_error(error, "non-shared mount contains shared-base identity");
            return false;
        }
    } else {
        const bool ids_valid =
            fastfs_runtime_id_is_valid(&definition.shared_cache_domain_id) &&
            !fastfs_runtime_id_is_zero(&definition.shared_cache_domain_id) &&
            fastfs_runtime_id_is_valid(&definition.shared_view_id) &&
            !fastfs_runtime_id_is_zero(&definition.shared_view_id) &&
            fastfs_runtime_id_is_valid(&definition.shared_generation_id) &&
            !fastfs_runtime_id_is_zero(&definition.shared_generation_id) &&
            !fastfs_runtime_id_equal(&definition.shared_view_id,
                                     &definition.shared_generation_id);
        if (!ids_valid || definition.shared_object_descriptor.empty() ||
            definition.shared_object_descriptor.size() >
                FASTFS_MOUNT_PLAN_SHARED_DESCRIPTOR_MAX_BYTES ||
            (definition.source.empty() &&
             (definition.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) == 0) ||
            definition.frontend != FASTFS_FRONTEND_PROJFS ||
            (definition.flags & FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION) == 0 ||
            (definition.flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
            (definition.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 ||
            !definition.upper_path.empty() ||
            (definition.required_capabilities &
             FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION) == 0 ||
            (definition.required_capabilities &
             (FASTFS_RUNTIME_CAP_DIRECT_PROCESS_VIEW |
              FASTFS_RUNTIME_CAP_MOUNTED_BYPASS)) != 0) {
            set_error(error, "shared-base persistent definition is invalid");
            return false;
        }
    }
    set_error(error, "");
    return true;
}

bool encode_persistent_mount_definition(
    const PersistentMountDefinition &definition, std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    try {
        return encode_definition(definition, out);
    } catch (...) {
        out->clear();
        return false;
    }
}

bool decode_persistent_mount_definition(
    const std::vector<uint8_t> &bytes, PersistentMountDefinition *out)
{
    if (out == nullptr) return false;
    try {
        return decode_definition(bytes, out);
    } catch (...) {
        return false;
    }
}

bool temporary_mount_id(const fastfs_request_key &key, fastfs_mount_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    if (!fastfs_request_key_is_valid(&key)) return false;
    constexpr char domain[] = "FastFS/temporary-mount/v1";
    std::array<uint8_t, sizeof(domain) + sizeof(key.client_id.bytes) +
                            sizeof(key.request_id.bytes)> bytes{};
    std::memcpy(bytes.data(), domain, sizeof(domain));
    std::memcpy(bytes.data() + sizeof(domain), key.client_id.bytes,
                sizeof(key.client_id.bytes));
    std::memcpy(bytes.data() + sizeof(domain) + sizeof(key.client_id.bytes),
                key.request_id.bytes, sizeof(key.request_id.bytes));
    std::array<uint8_t, kDigestSize> digest{};
    if (!sha256(bytes.data(), bytes.size(), digest.data())) return false;
    std::memcpy(out->bytes, digest.data(), sizeof(out->bytes));
    return !fastfs_runtime_id_is_zero(out);
}

bool persistent_mount_worker_id(const fastfs_mount_id &mount_id,
                                fastfs_worker_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    if (!fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id)) return false;
    // 原 v1 字节域保持不变；迁入轻量 codec，Manager 无需依赖 Service core。
    constexpr char domain[] = "FastFS.PersistentMount.WorkerId.v1";
    std::array<uint8_t, sizeof(domain) + sizeof(mount_id.bytes)> input{};
    std::memcpy(input.data(), domain, sizeof(domain));
    std::memcpy(input.data() + sizeof(domain), mount_id.bytes, sizeof(mount_id.bytes));
    std::array<uint8_t, kDigestSize> digest{};
    if (!sha256(input.data(), input.size(), digest.data())) return false;
    std::memcpy(out->bytes, digest.data(), sizeof(out->bytes));
    if (fastfs_runtime_id_is_zero(out) || fastfs_runtime_id_equal(&mount_id, out)) {
        fastfs_runtime_id_init(out);
        return false;
    }
    return true;
}

} // namespace fastfs::service
