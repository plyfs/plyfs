#include "carrier_binding_audit.h"
#include "carrier_bootstrap_native.h"
#include "readonly_mount_root.h"
#include "../service/service_pipe_security.h"
#include <sddl.h>
#include <cstring>

namespace fastfs::security {
namespace {
struct File {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~File() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
fastfs_status_t fail(fastfs_status_t code, std::string *error, const char *message) {
    if (error) *error = message;
    return code;
}
bool no_impersonation() {
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) { CloseHandle(token); return false; }
    return GetLastError() == ERROR_NO_TOKEN;
}
std::wstring sid_text(PSID sid) {
    LPWSTR text = nullptr;
    if (!sid || !IsValidSid(sid) || !ConvertSidToStringSidW(sid, &text)) return {};
    const std::wstring out(text); LocalFree(text); return out;
}
std::wstring token_user(HANDLE token) {
    DWORD size = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < sizeof(TOKEN_USER) || size > 65536) return {};
    std::vector<uint8_t> bytes(size);
    if (!GetTokenInformation(token, TokenUser, bytes.data(), size, &size)) return {};
    return sid_text(reinterpret_cast<TOKEN_USER *>(bytes.data())->User.Sid);
}
bool same_identity(const manager::MountDirectoryIdentity &a, const fastfs_mount_directory_identity_v1 &b) {
    return fastfs_mount_directory_identity_v1_is_valid(&b) && a.volume_serial == b.volume_serial &&
        !std::memcmp(a.file_id.data(), b.file_id, a.file_id.size());
}
fastfs_mount_directory_identity_v1 wire_identity(const manager::MountDirectoryIdentity &source) {
    fastfs_mount_directory_identity_v1 out; fastfs_mount_directory_identity_v1_init(&out);
    out.volume_serial = source.volume_serial; std::memcpy(out.file_id, source.file_id.data(), source.file_id.size()); return out;
}
}
struct CarrierBindingAudit::State {
    CarrierBindingAuditSnapshot observed;
    CarrierBootstrapNative reader;
    CarrierNamespaceAnchor leaf;
    File user_token;
    std::unique_ptr<ReadonlyMountRoot> content;
    CarrierBindingAuditOptions options;
    bool valid = false;
    bool fixture() const { return observed.domain == CarrierBootstrapDomain::Fixture; }
    fastfs_status_t input(const manager::CarrierBinding &binding, const fastfs_mount_id &mount, HANDLE token,
        const CarrierBindingAuditOptions &selected, std::string *error) {
        if (!selected.enabled) return fail(FASTFS_STATUS_UNSUPPORTED, error, "v2 carrier auditor 默认关闭");
        if (!manager::validate_carrier_binding(binding) || !fastfs_runtime_id_equal(&mount, &binding.mount_id) ||
            (selected.reparse && *selected.reparse != ReparsePolicy::kFail && *selected.reparse != ReparsePolicy::kWarn && *selected.reparse != ReparsePolicy::kIgnore))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "v2 完整绑定/mount/策略无效");
        if (!no_impersonation() || !token || token == INVALID_HANDLE_VALUE ||
            !DuplicateHandle(GetCurrentProcess(), token, GetCurrentProcess(), &user_token.value, TOKEN_QUERY, FALSE, 0) ||
            token_user(user_token.value) != binding.user_sid)
            return fail(FASTFS_STATUS_ACCESS_DENIED, error, "v2 用户必须匹配已认证 OS token；不能 impersonate");
        observed.binding = binding; options = selected; return FASTFS_STATUS_OK;
    }
    bool provider(std::string *error) const {
        if (!no_impersonation()) { fail(FASTFS_STATUS_ACCESS_DENIED, error, "v2 审计线程不能 impersonate"); return false; }
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture()) return true;
#endif
        std::vector<uint8_t> actual;
        if (!service::capture_fastfs_service_owner_sid(&actual) || sid_text(actual.data()) != observed.binding.provider_sid) {
            fail(FASTFS_STATUS_ACCESS_DENIED, error, "v2 当前实际固定 Service provider 不匹配"); return false;
        }
        return true;
    }
    bool records_match(const std::vector<CarrierBootstrapRecord> &records) const {
        if (records.size() != 4) return false;
        const auto &b = observed.binding;
        for (size_t i = 0; i < records.size(); ++i) {
            std::vector<uint8_t> canonical;
            const auto &r = records[i];
            if (r.domain != observed.domain || static_cast<uint32_t>(r.layer) != i + 1 ||
                !encode_carrier_bootstrap_record(r, &canonical) ||
                (i && !carrier_bootstrap_parent_matches(r, records[i - 1]))) return false;
        }
        return records[0].object_path == b.installation_parent && records[1].object_path == b.anchor &&
            records[2].object_path == b.anchor + L"\\" + b.user_sid && records[3].object_path == records[2].object_path + L"\\mounts" &&
            records[2].user_sid == b.user_sid && records[3].user_sid == b.user_sid && records[0].provider_sid == b.provider_sid &&
            fastfs_runtime_id_equal(&records[0].installation_config_id, &b.installation_config_id) &&
            fastfs_runtime_id_equal(&records[1].bootstrap_id, &b.bootstrap_id) &&
            same_identity(b.parent_identity, records[0].object_identity) && same_identity(b.anchor_identity, records[1].object_identity) &&
            same_identity(b.user_identity, records[2].object_identity) && same_identity(b.mounts_identity, records[3].object_identity);
    }
    bool validate(bool initial, std::string *error) {
        if (!provider(error) || token_user(user_token.value) != observed.binding.user_sid) return false;
        std::vector<CarrierBootstrapRecord> records;
        bool read = false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture()) read = reader.read_fixture(user_token.value, &records, error);
        else
#endif
        read = reader.read_user(user_token.value, &records, error);
        if (!read || !records_match(records)) {
            if (error && error->empty()) *error = "v2 binding 与独立机器记录不匹配";
            return false;
        }
        const auto &b = observed.binding;
        if ((initial && !leaf.open(b.leaf_path, wire_identity(b.leaf_identity), error)) ||
            !leaf.validate_object(CarrierNamespaceRole::Leaf, b.user_sid, b.provider_sid, error)) return false;
        // revalidate 对普通目录保持完整递归审计；若 leaf 已处于活动 ProjFS 虚拟化根状态
        // （IO_REPARSE_TAG_PROJFS），跳过虚拟子树遍历以避免触发 Provider 枚举并批量实体化占位。
        auto fresh = std::make_unique<ReadonlyMountRoot>();
        int policy = options.reparse ? static_cast<int>(*options.reparse) : 0;
        const int *override = options.reparse ? &policy : nullptr;
        if (!fresh->open(b.leaf_path, false, !fixture(), error, !fixture(), override, !initial)) return false;
        fastfs_mount_directory_identity_v1 actual{};
        if (!fresh->directory_identity(&actual) || !same_identity(b.leaf_identity, actual) ||
            !leaf.validate_object(CarrierNamespaceRole::Leaf, b.user_sid, b.provider_sid, error) || !provider(error)) return false;
        observed.scanned_entries = fresh->scanned_entries(); content = std::move(fresh); return true;
    }
};
CarrierBindingAudit::CarrierBindingAudit() = default;
CarrierBindingAudit::~CarrierBindingAudit() = default;
void CarrierBindingAudit::reset() noexcept { state_.reset(); }
const CarrierBindingAuditSnapshot *CarrierBindingAudit::snapshot() const noexcept {
    return state_ && state_->valid ? &state_->observed : nullptr;
}
fastfs_status_t CarrierBindingAudit::open(const manager::CarrierBinding &binding, const fastfs_mount_id &mount,
    HANDLE token, const CarrierBindingAuditOptions &options, std::string *error)
try {
    if (error) error->clear();
    if (state_) return fail(FASTFS_STATUS_BUSY, error, "v2 auditor 已持有对象；先显式 reset");
    auto state = std::make_unique<State>();
    const auto status = state->input(binding, mount, token, options, error);
    if (status != FASTFS_STATUS_OK) return status;
    // 实际 provider 证明先于固定 Known Folder/机器文件 I/O；没有 caller 指定根的生产入口。
    if (!state->provider(error) || !state->reader.open_service(error) || !state->validate(true, error)) return FASTFS_STATUS_ACCESS_DENIED;
    state->valid = true; state_ = std::move(state); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) { return FASTFS_STATUS_OUT_OF_MEMORY; }
fastfs_status_t CarrierBindingAudit::revalidate(std::string *error)
try {
    if (error) error->clear();
    if (!state_) return fail(FASTFS_STATUS_BUSY, error, "v2 auditor 未打开");
    state_->valid = false;
    if (!state_->validate(false, error)) return FASTFS_STATUS_ACCESS_DENIED;
    state_->valid = true; return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) { return FASTFS_STATUS_OUT_OF_MEMORY; }
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
fastfs_status_t CarrierBindingAudit::open_fixture(const std::wstring &root, const manager::CarrierBinding &binding,
    const fastfs_mount_id &mount, HANDLE token, const CarrierBindingAuditOptions &options, std::string *error)
try {
    if (error) error->clear();
    if (state_) return fail(FASTFS_STATUS_BUSY, error, "fixture auditor 已持有对象；先显式 reset");
    auto state = std::make_unique<State>(); state->observed.domain = CarrierBootstrapDomain::Fixture;
    const auto status = state->input(binding, mount, token, options, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (!state->reader.open_fixture(root, error) || !state->validate(true, error)) return FASTFS_STATUS_ACCESS_DENIED;
    state->valid = true; state_ = std::move(state); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) { return FASTFS_STATUS_OUT_OF_MEMORY; }
#endif
} // namespace fastfs::security
