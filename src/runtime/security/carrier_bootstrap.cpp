#include "carrier_bootstrap.h"
#include "../contracts/mount_directory_identity.h"
#include <bcrypt.h>
#include <algorithm>
#include <cstring>

namespace fastfs::security {
namespace {
constexpr char kMagic[] = "FFSCBT01";
constexpr size_t kDigest = 32;
bool domain_valid(CarrierBootstrapDomain domain) {
    return domain == CarrierBootstrapDomain::Production || domain == CarrierBootstrapDomain::Fixture;
}
bool identity_valid(const fastfs_mount_directory_identity_v1 &id) {
    return id.struct_size == sizeof(id) && fastfs_mount_directory_identity_v1_is_valid(&id);
}
bool id_valid(const fastfs_runtime_id &id, bool zero = false) {
    return id.struct_size == sizeof(id) && fastfs_runtime_id_is_valid(&id) && (zero || !fastfs_runtime_id_is_zero(&id));
}
CarrierNamespaceRole role(CarrierBootstrapLayer layer) {
    if (layer == CarrierBootstrapLayer::InstallationParent) return CarrierNamespaceRole::InstallationParent;
    if (layer == CarrierBootstrapLayer::MachineAnchor) return CarrierNamespaceRole::MachineAnchor;
    return CarrierNamespaceRole::UserControl;
}
std::wstring parent_path(const std::wstring &path) {
    const auto end = path.find_last_of(L'\\');
    return end == 2 ? path.substr(0, 3) : path.substr(0, end);
}
bool valid(const CarrierBootstrapRecord &r, bool require_object) {
    if (r.schema_version != 1 || r.namespace_version != 2 || r.role_policy_version != 1 || !domain_valid(r.domain) ||
        !id_valid(r.installation_config_id) || !id_valid(r.bootstrap_id, true) || !identity_valid(r.parent_identity)) return false;
    std::wstring normalized;
    if (!normalize_carrier_namespace_path(r.installation_parent, &normalized) || normalized != r.installation_parent ||
        !normalize_carrier_namespace_path(r.object_path, &normalized) || normalized != r.object_path) return false;
    const auto anchor = r.installation_parent + L"\\v2", user = anchor + L"\\" + r.user_sid;
    switch (r.layer) {
    case CarrierBootstrapLayer::InstallationParent:
        if (!r.user_sid.empty() || !fastfs_runtime_id_is_zero(&r.bootstrap_id) || r.object_path != r.installation_parent) return false;
        break;
    case CarrierBootstrapLayer::MachineAnchor:
        if (!r.user_sid.empty() || fastfs_runtime_id_is_zero(&r.bootstrap_id) || r.object_path != anchor) return false;
        break;
    case CarrierBootstrapLayer::UserRoot:
    case CarrierBootstrapLayer::MountControl:
        if (r.user_sid.empty() || fastfs_runtime_id_is_zero(&r.bootstrap_id) ||
            r.object_path != user + (r.layer == CarrierBootstrapLayer::MountControl ? L"\\mounts" : L"")) return false;
        break;
    default: return false;
    }
    std::vector<unsigned char> descriptor;
    if (!build_carrier_namespace_security(role(r.layer), r.user_sid, r.provider_sid, &descriptor, nullptr)) return false;
    if (require_object || r.object_identity.struct_size) {
        if (!identity_valid(r.object_identity) || fastfs_mount_directory_identity_v1_equal(&r.parent_identity, &r.object_identity)) return false;
    } else if (r.object_identity.abi_version || r.object_identity.identity_version || r.object_identity.reserved ||
        r.object_identity.volume_serial || std::any_of(std::begin(r.object_identity.file_id), std::end(r.object_identity.file_id), [](uint8_t byte) { return byte != 0; })) return false;
    return true;
}
void number(std::vector<uint8_t> &bytes, uint64_t value, size_t width = 4) {
    for (size_t i = 0; i < width; ++i) bytes.push_back(static_cast<uint8_t>(value >> (8 * i)));
}
bool text(std::vector<uint8_t> &bytes, const std::wstring &wide) {
    if (wide.empty()) { number(bytes, 0); return true; }
    if (wide.size() > kCarrierBootstrapRecordMaxBytes) return false;
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0 || size > static_cast<int>(kCarrierBootstrapRecordMaxBytes)) return false;
    number(bytes, size); const auto start = bytes.size(); bytes.resize(start + size);
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()),
        reinterpret_cast<char *>(bytes.data() + start), size, nullptr, nullptr) == size;
}
struct Reader final {
    const std::vector<uint8_t> &bytes; size_t offset = 8; bool ok = true;
    uint64_t number(size_t width = 4) {
        if (!ok || width > bytes.size() - offset) { ok = false; return 0; }
        uint64_t value = 0; for (size_t i = 0; i < width; ++i) value |= uint64_t(bytes[offset++]) << (8 * i); return value;
    }
    void raw(uint8_t *out, size_t size) {
        if (!ok || size > bytes.size() - offset) { ok = false; return; }
        std::memcpy(out, bytes.data() + offset, size); offset += size;
    }
    std::wstring text() {
        const auto size = static_cast<size_t>(number());
        if (!ok || size > bytes.size() - offset) { ok = false; return {}; }
        if (!size) return {};
        const auto *data = reinterpret_cast<const char *>(bytes.data() + offset);
        const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data, static_cast<int>(size), nullptr, 0);
        if (count <= 0) { ok = false; return {}; }
        std::wstring out(count, 0); ok = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data, static_cast<int>(size), out.data(), count) == count;
        offset += size; return out;
    }
};
bool hash(const std::vector<uint8_t> &bytes, size_t size, uint8_t *out) {
    return BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(size), out, 32) == 0;
}
}
bool encode_carrier_bootstrap_record(const CarrierBootstrapRecord &r, std::vector<uint8_t> *out) {
    if (!out) return false; out->clear(); if (!valid(r, true)) return false;
    std::vector<uint8_t> bytes(kMagic, kMagic + 8);
    number(bytes, r.schema_version); number(bytes, static_cast<uint32_t>(r.domain)); number(bytes, r.namespace_version);
    number(bytes, r.role_policy_version); number(bytes, static_cast<uint32_t>(r.layer));
    for (const auto *id : {&r.installation_config_id, &r.bootstrap_id}) bytes.insert(bytes.end(), id->bytes, id->bytes + 16);
    for (const auto *id : {&r.parent_identity, &r.object_identity}) {
        number(bytes, id->volume_serial, 8); bytes.insert(bytes.end(), id->file_id, id->file_id + 16);
    }
    for (const auto *value : {&r.installation_parent, &r.object_path, &r.user_sid, &r.provider_sid}) if (!text(bytes, *value)) return false;
    if (bytes.size() + kDigest > kCarrierBootstrapRecordMaxBytes) return false;
    uint8_t digest[kDigest]{}; if (!hash(bytes, bytes.size(), digest)) return false;
    bytes.insert(bytes.end(), digest, digest + kDigest); *out = std::move(bytes); return true;
}
bool decode_carrier_bootstrap_record(CarrierBootstrapDomain expected, const std::vector<uint8_t> &bytes, CarrierBootstrapRecord *out) {
    if (!out) return false; *out = {};
    if (!domain_valid(expected) || bytes.size() < 156 || bytes.size() > kCarrierBootstrapRecordMaxBytes || std::memcmp(bytes.data(), kMagic, 8)) return false;
    uint8_t digest[kDigest]{};
    if (!hash(bytes, bytes.size() - kDigest, digest) || std::memcmp(digest, bytes.data() + bytes.size() - kDigest, kDigest)) return false;
    // Reader 只读 payload，不能把摘要当作字段或尾部。
    const std::vector<uint8_t> payload(bytes.begin(), bytes.end() - kDigest); Reader reader{payload}; CarrierBootstrapRecord r;
    r.schema_version = static_cast<uint32_t>(reader.number()); r.domain = static_cast<CarrierBootstrapDomain>(reader.number());
    r.namespace_version = static_cast<uint32_t>(reader.number()); r.role_policy_version = static_cast<uint32_t>(reader.number());
    r.layer = static_cast<CarrierBootstrapLayer>(reader.number());
    for (auto *id : {&r.installation_config_id, &r.bootstrap_id}) { fastfs_runtime_id_init(id); reader.raw(id->bytes, 16); }
    for (auto *id : {&r.parent_identity, &r.object_identity}) {
        fastfs_mount_directory_identity_v1_init(id); id->volume_serial = reader.number(8); reader.raw(id->file_id, 16);
    }
    for (auto *value : {&r.installation_parent, &r.object_path, &r.user_sid, &r.provider_sid}) *value = reader.text();
    std::vector<uint8_t> canonical;
    if (!reader.ok || reader.offset != payload.size() || r.domain != expected || !encode_carrier_bootstrap_record(r, &canonical) || canonical != bytes) return false;
    *out = std::move(r); return true;
}
bool carrier_bootstrap_parent_matches(const CarrierBootstrapRecord &child, const CarrierBootstrapRecord &parent) {
    if (!valid(child, true) || !valid(parent, true) || child.domain != parent.domain ||
        static_cast<uint32_t>(child.layer) != static_cast<uint32_t>(parent.layer) + 1 ||
        !fastfs_runtime_id_equal(&child.installation_config_id, &parent.installation_config_id) ||
        child.installation_parent != parent.installation_parent || child.provider_sid != parent.provider_sid ||
        parent_path(child.object_path) != parent.object_path ||
        !fastfs_mount_directory_identity_v1_equal(&child.parent_identity, &parent.object_identity)) return false;
    if (child.layer != CarrierBootstrapLayer::MachineAnchor && !fastfs_runtime_id_equal(&child.bootstrap_id, &parent.bootstrap_id)) return false;
    return child.layer != CarrierBootstrapLayer::MountControl || child.user_sid == parent.user_sid;
}
CarrierBootstrapDecision decide_carrier_bootstrap(const CarrierBootstrapRecord &intent,
    CarrierBootstrapObjectState object, const std::optional<std::vector<uint8_t>> &bytes) {
    if (!valid(intent, false)) return CarrierBootstrapDecision::RejectPreserve;
    if (!bytes) return object == CarrierBootstrapObjectState::Missing && !intent.object_identity.struct_size ?
        CarrierBootstrapDecision::CreateMissing : CarrierBootstrapDecision::RejectPreserve;
    if (object != CarrierBootstrapObjectState::Verified) return CarrierBootstrapDecision::RejectPreserve;
    CarrierBootstrapRecord saved; std::vector<uint8_t> expected;
    if (!decode_carrier_bootstrap_record(intent.domain, *bytes, &saved) || !encode_carrier_bootstrap_record(intent, &expected) || expected != *bytes)
        return CarrierBootstrapDecision::RejectPreserve;
    return CarrierBootstrapDecision::ReopenRecorded;
}
bool CarrierBootstrapObjectPin::open(const CarrierBootstrapRecord &r, std::string *error) {
    reset(); if (error) error->clear();
    if (r.domain != CarrierBootstrapDomain::Production || !valid(r, true)) {
        if (error) *error = "bootstrap domain/record invalid; fixture is not production evidence"; return false;
    }
    fastfs_mount_directory_identity_v1 parent{};
    if (!object_.open(r.object_path, r.object_identity, error) ||
        !contracts::capture_mount_directory_identity(parent_path(r.object_path), &parent, error) ||
        !fastfs_mount_directory_identity_v1_equal(&parent, &r.parent_identity) ||
        !object_.validate_object(role(r.layer), r.user_sid, r.provider_sid, error)) {
        reset(); if (error && error->empty()) *error = "bootstrap parent/object identity or role mismatch"; return false;
    }
    return true;
}
} // namespace fastfs::security
