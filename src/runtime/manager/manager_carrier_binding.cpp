#include "manager_carrier_binding.h"
#include "../security/local_mount_path.h"
#include <windows.h>
#include <sddl.h>
#include <algorithm>
#include <cstring>

namespace fastfs::manager {
namespace {
struct Sid final {
    PSID value = nullptr;
    ~Sid() { if (value) LocalFree(value); }
    bool parse(const std::wstring &text) {
        if (text.empty() || text.size() > 184 || text.find(L'\0') != std::wstring::npos ||
            !ConvertStringSidToSidW(text.c_str(), &value) || !IsValidSid(value)) return false;
        LPWSTR canonical = nullptr;
        if (!ConvertSidToStringSidW(value, &canonical)) return false;
        const bool ok = text == canonical; LocalFree(canonical); return ok;
    }
};
bool valid_id(const fastfs_runtime_id &id)
{
    return id.struct_size == sizeof(id) && fastfs_runtime_id_is_valid(&id) && !fastfs_runtime_id_is_zero(&id);
}
std::wstring hex(const fastfs_runtime_id &id)
{
    const wchar_t *digits = L"0123456789abcdef"; std::wstring out;
    for (auto byte : id.bytes) { out += digits[byte >> 4]; out += digits[byte & 15]; }
    return out;
}
bool canonical_path(const std::wstring &path)
{
    std::wstring normalized;
    return security::normalize_local_mount_path(path, &normalized) && path == normalized;
}
void number(std::vector<uint8_t> &out, uint64_t value, size_t width = 4)
{
    for (size_t i = 0; i < width; ++i) out.push_back(static_cast<uint8_t>(value >> (i * 8)));
}
struct Reader final {
    const std::vector<uint8_t> &bytes; size_t offset = 0; bool ok = true;
    uint64_t number(size_t width = 4) {
        if (!ok || width > bytes.size() - offset) { ok = false; return 0; }
        uint64_t value = 0;
        for (size_t i = 0; i < width; ++i) value |= uint64_t(bytes[offset++]) << (8 * i);
        return value;
    }
    void raw(uint8_t *out, size_t size) {
        if (!ok || size > bytes.size() - offset) { ok = false; return; }
        std::memcpy(out, bytes.data() + offset, size); offset += size;
    }
    std::wstring text() {
        const size_t size = static_cast<size_t>(number());
        if (!ok || !size || size > bytes.size() - offset) { ok = false; return {}; }
        const char *data = reinterpret_cast<const char *>(bytes.data() + offset);
        const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data, static_cast<int>(size), nullptr, 0);
        if (count <= 0) { ok = false; return {}; }
        std::wstring out(count, 0);
        ok = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data, static_cast<int>(size), out.data(), count) == count;
        offset += size; return out;
    }
};
bool text(std::vector<uint8_t> &out, const std::wstring &value)
{
    if (value.empty() || value.size() > kCarrierBindingMaxBytes) return false;
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0 || size > static_cast<int>(kCarrierBindingMaxBytes)) return false;
    number(out, size); const auto start = out.size(); out.resize(start + size);
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        reinterpret_cast<char *>(out.data() + start), size, nullptr, nullptr) == size;
}
}
bool MountDirectoryIdentity::operator==(const MountDirectoryIdentity &other) const noexcept
{
    return volume_serial == other.volume_serial && file_id == other.file_id;
}
bool CarrierBinding::operator==(const CarrierBinding &b) const noexcept
{
    return schema_version == b.schema_version && namespace_version == b.namespace_version &&
        layout_version == b.layout_version && role_policy_version == b.role_policy_version &&
        fastfs_runtime_id_equal(&installation_config_id, &b.installation_config_id) &&
        fastfs_runtime_id_equal(&bootstrap_id, &b.bootstrap_id) && fastfs_runtime_id_equal(&mount_id, &b.mount_id) &&
        installation_parent == b.installation_parent && anchor == b.anchor && user_sid == b.user_sid &&
        provider_sid == b.provider_sid && leaf_path == b.leaf_path && parent_identity == b.parent_identity &&
        anchor_identity == b.anchor_identity && user_identity == b.user_identity &&
        mounts_identity == b.mounts_identity && leaf_identity == b.leaf_identity;
}
bool validate_carrier_binding(const CarrierBinding &b)
{
    if (b.schema_version != 1 || b.namespace_version != 2 || b.layout_version != 2 || b.role_policy_version != 1 ||
        !valid_id(b.installation_config_id) || !valid_id(b.bootstrap_id) || !valid_id(b.mount_id) ||
        !canonical_path(b.installation_parent) || !canonical_path(b.anchor) || !canonical_path(b.leaf_path) ||
        b.anchor != b.installation_parent + L"\\v2" ||
        b.leaf_path != b.anchor + L"\\" + b.user_sid + L"\\mounts\\" + hex(b.mount_id)) return false;
    Sid user, provider;
    if (!user.parse(b.user_sid) || !provider.parse(b.provider_sid) || EqualSid(user.value, provider.value)) return false;
    const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (*GetSidSubAuthorityCount(provider.value) != 6 ||
        std::memcmp(GetSidIdentifierAuthority(provider.value), &nt, sizeof(nt)) ||
        *GetSidSubAuthority(provider.value, 0) != 80) return false;
    if (*GetSidSubAuthorityCount(user.value) && *GetSidSubAuthority(user.value, 0) == 80) return false;
    for (auto type : {WinWorldSid, WinAuthenticatedUserSid, WinLocalSystemSid, WinLocalServiceSid,
                      WinNetworkServiceSid, WinBuiltinAdministratorsSid})
        if (IsWellKnownSid(user.value, type)) return false;
    const MountDirectoryIdentity objects[]{b.parent_identity, b.anchor_identity, b.user_identity, b.mounts_identity, b.leaf_identity};
    for (size_t i = 0; i < 5; ++i) {
        if (!objects[i].volume_serial || !std::any_of(objects[i].file_id.begin(), objects[i].file_id.end(), [](uint8_t v) { return v != 0; })) return false;
        for (size_t j = 0; j < i; ++j) if (objects[i] == objects[j]) return false;
    }
    return true;
}
bool encode_carrier_binding(const CarrierBinding &b, std::vector<uint8_t> *out)
{
    if (!out) return false; out->clear();
    if (!validate_carrier_binding(b)) return false;
    std::vector<uint8_t> bytes;
    number(bytes, b.schema_version); number(bytes, b.namespace_version); number(bytes, b.layout_version); number(bytes, b.role_policy_version);
    for (const auto *id : {&b.installation_config_id, &b.bootstrap_id, &b.mount_id}) bytes.insert(bytes.end(), id->bytes, id->bytes + 16);
    for (const auto *object : {&b.parent_identity, &b.anchor_identity, &b.user_identity, &b.mounts_identity, &b.leaf_identity}) {
        number(bytes, object->volume_serial, 8); bytes.insert(bytes.end(), object->file_id.begin(), object->file_id.end());
    }
    for (const auto *value : {&b.installation_parent, &b.anchor, &b.user_sid, &b.provider_sid, &b.leaf_path})
        if (!text(bytes, *value)) return false;
    if (bytes.size() > kCarrierBindingMaxBytes) return false;
    *out = std::move(bytes); return true;
}
bool decode_carrier_binding(const std::vector<uint8_t> &bytes, CarrierBinding *out)
{
    if (!out) return false; *out = {};
    if (bytes.empty() || bytes.size() > kCarrierBindingMaxBytes) return false;
    Reader r{bytes}; CarrierBinding b;
    b.schema_version = static_cast<uint32_t>(r.number()); b.namespace_version = static_cast<uint32_t>(r.number());
    b.layout_version = static_cast<uint32_t>(r.number()); b.role_policy_version = static_cast<uint32_t>(r.number());
    for (auto *id : {&b.installation_config_id, &b.bootstrap_id, &b.mount_id}) { fastfs_runtime_id_init(id); r.raw(id->bytes, 16); }
    for (auto *object : {&b.parent_identity, &b.anchor_identity, &b.user_identity, &b.mounts_identity, &b.leaf_identity}) {
        object->volume_serial = r.number(8); r.raw(object->file_id.data(), 16);
    }
    for (auto *value : {&b.installation_parent, &b.anchor, &b.user_sid, &b.provider_sid, &b.leaf_path}) *value = r.text();
    std::vector<uint8_t> canonical;
    if (!r.ok || r.offset != bytes.size() || !encode_carrier_binding(b, &canonical) || canonical != bytes) return false;
    *out = std::move(b); return true;
}
bool carrier_binding_matches(const std::optional<CarrierBinding> &binding,
    const std::vector<uint8_t> &user_sid, const fastfs_mount_id &mount,
    const std::wstring &path, const MountDirectoryIdentity &directory)
{
    if (!binding) return true;
    if (!validate_carrier_binding(*binding) || !fastfs_runtime_id_equal(&binding->mount_id, &mount) ||
        binding->leaf_path != path || !(binding->leaf_identity == directory) || user_sid.empty()) return false;
    Sid user;
    return user.parse(binding->user_sid) && user_sid.size() == GetLengthSid(user.value) &&
        std::memcmp(user_sid.data(), user.value, user_sid.size()) == 0;
}
} // namespace fastfs::manager
