#include "bound_mount_definition_codec.h"
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstring>

namespace fastfs::service {
namespace {
constexpr size_t kDigestBytes = 32;
constexpr size_t kPrefixBytes = 180;
constexpr size_t kIdentityBytes = 28;
constexpr std::array<uint8_t, 8> kMagic{{'F', 'F', 'P', 'M', 'N', 'T', '0', '1'}};

uint32_t u32(const std::vector<uint8_t> &bytes, size_t offset)
{
    uint32_t result = 0;
    for (unsigned i = 0; i < 4; ++i) result |= uint32_t(bytes[offset + i]) << (8 * i);
    return result;
}
void put_u32(std::vector<uint8_t> &bytes, size_t offset, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}
bool digest(const uint8_t *bytes, size_t size, uint8_t *out)
{
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        BCryptHashData(hash, const_cast<PUCHAR>(bytes), static_cast<ULONG>(size), 0) == 0 &&
        BCryptFinishHash(hash, out, kDigestBytes, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}
// 调用方保证记录在 128 KiB 内；先填 total，摘要包含 magic/version/total。
bool seal(std::vector<uint8_t> &bytes)
{
    put_u32(bytes, 12, static_cast<uint32_t>(bytes.size() + kDigestBytes));
    std::array<uint8_t, kDigestBytes> hash{};
    if (!digest(bytes.data(), bytes.size(), hash.data())) return false;
    bytes.insert(bytes.end(), hash.begin(), hash.end());
    return true;
}
}

bool validate_bound_mount_definition(const BoundMountDefinition &value)
try {
    const auto &d = value.definition;
    const auto &b = value.binding;
    if (!validate_persistent_mount_definition(d) || !manager::validate_carrier_binding(b) ||
        d.shared_base_section || !(d.flags & FASTFS_MOUNT_FLAG_READ_ONLY) ||
        (d.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) ||
        !persistent_mount_definition_has_directory_identity(d) ||
        !fastfs_runtime_id_equal(&d.mount_id, &b.mount_id) ||
        d.directory_identity.volume_serial != b.leaf_identity.volume_serial ||
        std::memcmp(d.directory_identity.file_id, b.leaf_identity.file_id.data(), b.leaf_identity.file_id.size()))
        return false;
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, d.mount_point.data(),
        static_cast<int>(d.mount_point.size()), nullptr, 0);
    if (length <= 0) return false;
    std::wstring mount(static_cast<size_t>(length), L'\0');
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, d.mount_point.data(),
        static_cast<int>(d.mount_point.size()), mount.data(), length) == length && mount == b.leaf_path;
} catch (...) { return false; }

bool encode_bound_mount_definition(const BoundMountDefinition &value, std::vector<uint8_t> *out,
    const BoundMountDefinitionCodecOptions &options)
try {
    if (!out) return false;
    // 先校验输入，防止 out 恰好指向非法输入的 descriptor 时清空后绕过拒绝。
    const bool valid = options.enabled && validate_bound_mount_definition(value);
    out->clear();
    if (!valid) return false;
    std::vector<uint8_t> bytes, binding;
    // 复用未改动的 v3 encoder 生成原字段，去掉旧摘要后附 binding；不修改 legacy API。
    if (!encode_persistent_mount_definition(value.definition, &bytes) || u32(bytes, 8) != 3 ||
        !manager::encode_carrier_binding(value.binding, &binding) || binding.empty() ||
        bytes.size() > kBoundMountDefinitionMaxBytes - 4 - binding.size()) return false;
    bytes.resize(bytes.size() - kDigestBytes);
    put_u32(bytes, 8, kBoundMountDefinitionSchema);
    const auto offset = bytes.size();
    bytes.resize(offset + 4);
    put_u32(bytes, offset, static_cast<uint32_t>(binding.size()));
    bytes.insert(bytes.end(), binding.begin(), binding.end());
    if (!seal(bytes)) return false;
    out->swap(bytes);
    return true;
} catch (...) { return false; }

bool decode_bound_mount_definition(const std::vector<uint8_t> &bytes, BoundMountDefinition *out,
    const BoundMountDefinitionCodecOptions &options)
try {
    if (!out) return false;
    *out = {};
    if (!options.enabled || bytes.size() < 244 || bytes.size() > kBoundMountDefinitionMaxBytes ||
        !std::equal(kMagic.begin(), kMagic.end(), bytes.begin()) ||
        u32(bytes, 8) != kBoundMountDefinitionSchema || u32(bytes, 12) != bytes.size()) return false;
    const size_t content_size = bytes.size() - kDigestBytes;
    std::array<uint8_t, kDigestBytes> hash{};
    if (!digest(bytes.data(), content_size, hash.data()) ||
        !std::equal(hash.begin(), hash.end(), bytes.begin() + content_size)) return false;
    size_t offset = kPrefixBytes + kIdentityBytes;
    for (size_t field : {88u, 92u, 96u, 100u}) {
        const auto length = u32(bytes, field);
        if (length > content_size - offset) return false;
        offset += length;
    }
    if (content_size - offset < 4) return false;
    const auto binding_size = u32(bytes, offset);
    if (!binding_size || binding_size > manager::kCarrierBindingMaxBytes ||
        binding_size != content_size - offset - 4) return false;
    BoundMountDefinition parsed;
    const std::vector<uint8_t> binding(bytes.begin() + offset + 4, bytes.begin() + content_size);
    if (!manager::decode_carrier_binding(binding, &parsed.binding)) return false;
    // 只在本函数内构造 v3 投影供旧纯校验，不向调用方交付丢失 binding 的部分结果。
    std::vector<uint8_t> legacy(bytes.begin(), bytes.begin() + offset);
    put_u32(legacy, 8, 3);
    if (!seal(legacy) || !decode_persistent_mount_definition(legacy, &parsed.definition) ||
        !validate_bound_mount_definition(parsed)) return false;
    std::vector<uint8_t> canonical;
    if (!encode_bound_mount_definition(parsed, &canonical, options) || canonical != bytes) return false;
    *out = std::move(parsed);
    return true;
} catch (...) { return false; }

bool compute_carrier_binding_sha256(const manager::CarrierBinding &binding,
    std::array<uint8_t, 32> *out) noexcept
{
    if (out != nullptr) out->fill(0);
    if (out == nullptr || !manager::validate_carrier_binding(binding)) return false;
    try {
        std::vector<uint8_t> bytes;
        return manager::encode_carrier_binding(binding, &bytes) &&
               !bytes.empty() &&
               digest(bytes.data(), bytes.size(), out->data());
    } catch (...) {
        out->fill(0);
        return false;
    }
}

} // namespace fastfs::service
