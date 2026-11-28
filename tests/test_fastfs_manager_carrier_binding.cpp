// FA07.14：纯 codec 与唯一 runtime 混合表拒绝；不创建候选 namespace，无 IPC/Service/挂载/删除。
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include "runtime/service/persistent_mount_catalog.h"
#include <sddl.h>
#include <bcrypt.h>
#include <cstdio>
#include <cstring>

namespace fm = fastfs::manager;
namespace {
int passed = 0, failed = 0;
void check(const char *name, bool ok) { std::printf("%s %s\n", ok ? "PASS" : "FAIL", name); ok ? ++passed : ++failed; }
fastfs_runtime_id id(uint8_t value) { fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = value; return out; }
fastfs_request_key key(uint8_t value) {
    fastfs_request_key out; fastfs_manager_open_key_init(&out); out.client_id = id(value); out.request_id = id(value + 1); return out;
}
std::string utf8(const std::wstring &wide) {
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(size, 0); WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), out.data(), size, nullptr, nullptr); return out;
}
struct Environment final {
    std::wstring old; bool present;
    explicit Environment(const std::wstring &value) {
        wchar_t buffer[32768]{}; SetLastError(0);
        const DWORD size = GetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", buffer, 32768);
        present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
        if (size < 32768) old.assign(buffer, size);
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", value.c_str());
    }
    ~Environment() { SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", present ? old.c_str() : nullptr); }
};
struct Descriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    Descriptor(const fm::UserSessionIdentity &identity, bool file) {
        const auto sddl = L"O:" + identity.user_sid_text + L"D:P(A;" + std::wstring(file ? L"" : L"OICI") +
            L";FA;;;" + identity.user_sid_text + L")" + (file ? L"" : L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &value, nullptr);
    }
    ~Descriptor() { if (value) LocalFree(value); }
};
bool directory(const std::wstring &path, const fm::UserSessionIdentity &identity) {
    Descriptor sd(identity, false); SECURITY_ATTRIBUTES sa{sizeof(sa), sd.value, FALSE};
    return sd.value && CreateDirectoryW(path.c_str(), &sa);
}
bool write_new(const std::wstring &path, const std::vector<uint8_t> &bytes, const fm::UserSessionIdentity &identity) {
    Descriptor sd(identity, true); SECURITY_ATTRIBUTES sa{sizeof(sa), sd.value, FALSE};
    if (!sd.value) return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD count = 0; const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
        count == bytes.size() && FlushFileBuffers(file); CloseHandle(file); return ok;
}
std::vector<uint8_t> read(const std::wstring &path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{}; std::vector<uint8_t> out; DWORD count = 0;
    if (GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart <= fm::kManagerMountRequestRecordMaxBytes) {
        out.resize(static_cast<size_t>(size.QuadPart));
        if (!ReadFile(file, out.data(), static_cast<DWORD>(out.size()), &count, nullptr) || count != out.size()) out.clear();
    }
    CloseHandle(file); return out;
}
void rehash(std::vector<uint8_t> &bytes) {
    BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size() - 32), bytes.data() + bytes.size() - 32, 32);
}
fm::ManagerRuntimePaths paths(const std::wstring &root) { return {root, root + L"\\sessions", root + L"\\manager.json"}; }
bool empty(const fm::ManagerMountRequestRecovery &out) {
    return out.records.empty() && out.retirements.empty() && out.acceptances.empty() && !out.leases;
}
fm::ManagerMountRequestRecord candidate(const fm::UserSessionIdentity &identity, const std::wstring &parent) {
    fm::ManagerMountRequestRecord record; record.request_kind = FASTFS_MANAGER_MESSAGE_OPEN_MOUNT;
    auto &lease = record.lease; lease.request_key = key(90);
    fastfs::service::temporary_mount_id(lease.request_key, &lease.mount_id);
    fm::CarrierBinding b; b.installation_config_id = id(120); b.bootstrap_id = id(121); b.mount_id = lease.mount_id;
    b.installation_parent = parent; b.anchor = parent + L"\\v2"; b.user_sid = identity.user_sid_text;
    // 合成 service SID，仅形状向量，不声称是实际 FastFS provider。
    b.provider_sid = L"S-1-5-80-1-2-3-4-5";
    uint8_t number = 1;
    for (auto *object : {&b.parent_identity, &b.anchor_identity, &b.user_identity, &b.mounts_identity, &b.leaf_identity}) {
        object->volume_serial = 7; object->file_id[0] = number++;
    }
    const wchar_t *digits = L"0123456789abcdef"; std::wstring mount;
    for (auto byte : lease.mount_id.bytes) { mount += digits[byte >> 4]; mount += digits[byte & 15]; }
    b.leaf_path = b.anchor + L"\\" + b.user_sid + L"\\mounts\\" + mount;
    lease.path = b.leaf_path; lease.directory = b.leaf_identity; lease.carrier_binding = b;
    fm::encode_open_mount_request(lease.request_key, utf8(parent + L"\\source.zip"), &record.original_payload); return record;
}
fm::MountRequestRetirement retirement(const fm::ManagerMountRequestRecord &r) {
    fm::MountRequestRetirement out; out.request_key = r.lease.request_key; out.mount_id = r.lease.mount_id;
    out.path = r.lease.path; out.directory = r.lease.directory; out.proof = {true, true, true, true, true};
    out.carrier_binding = r.lease.carrier_binding; return out;
}
fm::MountRequestAcceptance acceptance(const fm::ManagerMountRequestRecord &r) {
    fm::MountRequestAcceptance out; out.request_key = r.lease.request_key; out.mount_id = r.lease.mount_id;
    out.path = r.lease.path; out.directory = r.lease.directory; out.accepted_revision = 4; out.service_epoch = 8;
    out.carrier_binding = r.lease.carrier_binding; return out;
}
std::vector<uint8_t> mount_payload(const fm::ManagerMountRequestRecord &record) {
    fastfs_manager_mount_request request; fastfs_manager_mount_request_init(&request);
    request.request_key = record.lease.request_key; request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT; request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    const auto source = utf8(record.lease.carrier_binding->installation_parent + L"\\source.zip"), mount = utf8(record.lease.path);
    fastfs_wire_span_init(&request.source, sizeof(request), source.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + source.size(), mount.size());
    std::vector<uint8_t> bytes(sizeof(request) + source.size() + mount.size());
    std::memcpy(bytes.data(), &request, sizeof(request)); std::memcpy(bytes.data() + request.source.offset, source.data(), source.size());
    std::memcpy(bytes.data() + request.mount_point.offset, mount.data(), mount.size()); return bytes;
}
void codecs(const fm::UserSessionIdentity &identity, const fm::ManagerMountRequestRecord &record) {
    std::string error; std::vector<uint8_t> bytes, canonical; fm::CarrierBinding binding;
    const auto &b = *record.lease.carrier_binding;
    check("完整 binding canonical roundtrip", fm::encode_carrier_binding(b, &bytes) &&
        fm::decode_carrier_binding(bytes, &binding) && binding == b);
    const auto encoded_binding = bytes;
    for (int mutation = 0; mutation < 8; ++mutation) {
        auto changed = b;
        switch (mutation) {
        case 0: changed.schema_version = 99; break;
        case 1: changed.namespace_version = 99; break;
        case 2: changed.layout_version = 99; break;
        case 3: changed.role_policy_version = 99; break;
        case 4: changed.parent_identity.file_id.fill(0); break;
        case 5: changed.anchor_identity = changed.user_identity; break;
        case 6: changed.installation_config_id = {}; break;
        case 7: changed.leaf_path += L"\\other"; break;
        }
        check("未知版本/缺身份/派生路径错误拒绝编码", !fm::encode_carrier_binding(changed, &bytes) && bytes.empty());
    }
    for (size_t count : {size_t(0), size_t(15), encoded_binding.size() - 1}) {
        bytes.assign(encoded_binding.begin(), encoded_binding.begin() + count);
        check("截断 binding 拒绝", !fm::decode_carrier_binding(bytes, &binding));
    }
    bytes = encoded_binding; bytes.push_back(0);
    check("binding 未知尾部拒绝", !fm::decode_carrier_binding(bytes, &binding));
    check("bound request 新 envelope 完整 roundtrip", fm::encode_manager_mount_request_record(identity, record, &bytes, &error) == FASTFS_STATUS_OK &&
        !std::memcmp(bytes.data(), "FFSMRQ02", 8));
    const auto request_bytes = bytes; fm::ManagerMountRequestRecord loaded;
    check("request/lease 同一绑定与原始 payload 保持", fm::decode_manager_mount_request_record(identity, record.lease.request_key, bytes, &loaded, &error) == FASTFS_STATUS_OK &&
        loaded.lease.carrier_binding == record.lease.carrier_binding && loaded.original_payload == record.original_payload &&
        fm::encode_manager_mount_request_record(identity, loaded, &canonical, &error) == FASTFS_STATUS_OK && canonical == bytes);
    auto mount = record; mount.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT; mount.original_payload = mount_payload(mount);
    check("bound MOUNT 独立 kind 与完整绑定 roundtrip", fm::encode_manager_mount_request_record(identity, mount, &canonical, &error) == FASTFS_STATUS_OK &&
        fm::decode_manager_mount_request_record(identity, mount.lease.request_key, canonical, &loaded, &error) == FASTFS_STATUS_OK &&
        loaded.request_kind == FASTFS_MANAGER_MESSAGE_MOUNT && loaded.lease.carrier_binding == mount.lease.carrier_binding && loaded.original_payload == mount.original_payload);
    for (int mutation = 0; mutation < 5; ++mutation) {
        bytes = request_bytes;
        switch (mutation) {
        case 0: bytes[8] = 99; break;
        case 1: bytes[108] ^= 1; break;
        case 2: bytes[bytes.size() - 32 - encoded_binding.size()] = 99; break;
        case 3: bytes[7] = '1'; break;
        case 4: bytes.push_back(0); break;
        }
        rehash(bytes);
        check("重算摘要不能绕过 envelope/binding/version/长度", fm::decode_manager_mount_request_record(identity, record.lease.request_key, bytes, &loaded, &error) == FASTFS_STATUS_INVALID_ARGUMENT && !loaded.lease.carrier_binding && loaded.original_payload.empty());
    }
    auto changed = record; changed.lease.carrier_binding->leaf_identity.file_id[1] = 9;
    check("同 path/mount 不同 leaf identity 拒绝", fm::encode_manager_mount_request_record(identity, changed, &bytes, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    changed = record; auto &other = *changed.lease.carrier_binding;
    other.user_sid = L"S-1-5-21-9-8-7-60000";
    other.leaf_path = other.anchor + L"\\" + other.user_sid + L"\\mounts\\" + other.leaf_path.substr(other.leaf_path.find_last_of(L'\\') + 1);
    changed.lease.path = other.leaf_path;
    check("结构合法的另一用户仍与记录身份不匹配", fm::validate_carrier_binding(other) &&
        fm::encode_manager_mount_request_record(identity, changed, &bytes, &error) == FASTFS_STATUS_INVALID_ARGUMENT);
    auto ret = retirement(record); fm::MountRequestRetirement ret_out;
    check("retirement 完整绑定 roundtrip", fm::encode_manager_mount_retirement(identity, ret, &bytes, &error) == FASTFS_STATUS_OK &&
        !std::memcmp(bytes.data(), "FFSMTR02", 8) && fm::decode_manager_mount_retirement(identity, ret.request_key, bytes, &ret_out, &error) == FASTFS_STATUS_OK && ret_out.carrier_binding == ret.carrier_binding);
    bytes[8] = 99; rehash(bytes);
    check("retirement 未知 schema 拒绝且输出空", fm::decode_manager_mount_retirement(identity, ret.request_key, bytes, &ret_out, &error) == FASTFS_STATUS_INVALID_ARGUMENT && !ret_out.carrier_binding);
    auto acc = acceptance(record); fm::MountRequestAcceptance acc_out;
    check("acceptance 完整绑定 roundtrip", fm::encode_manager_mount_acceptance(identity, acc, &bytes, &error) == FASTFS_STATUS_OK &&
        !std::memcmp(bytes.data(), "FFSMAC02", 8) && fm::decode_manager_mount_acceptance(identity, acc.request_key, bytes, &acc_out, &error) == FASTFS_STATUS_OK && acc_out.carrier_binding == acc.carrier_binding);
    bytes[8] = 99; rehash(bytes);
    check("acceptance 未知 schema 拒绝且输出空", fm::decode_manager_mount_acceptance(identity, acc.request_key, bytes, &acc_out, &error) == FASTFS_STATUS_INVALID_ARGUMENT && !acc_out.carrier_binding);
}
bool mixed_table(const fm::UserSessionIdentity &identity, const std::wstring &root, int scenario) {
    if (!directory(root, identity) || !directory(root + L"\\runtime", identity) || !directory(root + L"\\source", identity)) return false;
    const auto runtime = root + L"\\runtime", source = root + L"\\source"; Environment env(runtime);
    const auto p = paths(runtime); std::string error; bool replayed = false;
    fm::ManagerMountRequestRecord legacy, loaded; legacy.request_kind = FASTFS_MANAGER_MESSAGE_OPEN_MOUNT;
    fastfs_mount_id legacy_mount; fastfs::service::temporary_mount_id(key(10), &legacy_mount);
    fm::MountPointLeaseRegistry registry(identity);
    if (registry.reserve_automatic({runtime, runtime + L"\\mounts-v1", true}, legacy_mount, key(10), {source}, &legacy.lease, &replayed, &error) != FASTFS_STATUS_OK ||
        !fm::encode_open_mount_request(key(10), utf8(source), &legacy.original_payload) ||
        fm::publish_manager_mount_request_record(p, identity, legacy, &loaded, &replayed, &error) != FASTFS_STATUS_OK) return false;
    const auto old_path = fm::manager_mount_request_record_path(p, key(10));
    const auto before = read(old_path);
    fm::ManagerMountRequestRecovery recovery;
    if (fm::recover_all_manager_mount_request_records(p, identity, &recovery, &error) != FASTFS_STATUS_OK || recovery.records.size() != 1 ||
        !recovery.leases || recovery.leases->size() != 1 || recovery.records[0].lease.carrier_binding) return false;
    recovery = {};
    const auto record = candidate(identity, root + L"\\uncreated-installation-parent");
    fm::MountPointLeaseSnapshot observed;
    if (registry.restore(record.lease, &observed, &replayed, &error) != FASTFS_STATUS_ACCESS_DENIED || observed.carrier_binding || replayed || registry.size() != 1) return false;
    const auto new_path = fm::manager_mount_request_record_path(p, key(90));
    if (fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) != FASTFS_STATUS_ACCESS_DENIED ||
        GetFileAttributesW(new_path.c_str()) != INVALID_FILE_ATTRIBUTES) return false;
    auto ret = retirement(record); auto acc = acceptance(record); fm::MountRequestRetirement ret_out; fm::MountRequestAcceptance acc_out;
    if (fm::publish_manager_mount_retirement(p, identity, ret, &ret_out, &replayed, &error) != FASTFS_STATUS_ACCESS_DENIED ||
        fm::publish_manager_mount_acceptance(p, identity, acc, &acc_out, &replayed, &error) != FASTFS_STATUS_ACCESS_DENIED) return false;
    std::vector<uint8_t> bytes;
    if (fm::encode_manager_mount_request_record(identity, record, &bytes, &error) != FASTFS_STATUS_OK) return false;
    if (scenario == 1) { bytes[8] = 99; rehash(bytes); }
    if (scenario == 2) { bytes[108] ^= 1; rehash(bytes); }
    if (!write_new(new_path, bytes, identity)) return false;
    const auto new_before = bytes;
    if (scenario == 3 || scenario == 4 || scenario == 5 || scenario == 7) {
        if (scenario == 3) ret.carrier_binding->anchor_identity.file_id[1] = 99;
        if (scenario == 5) ret.carrier_binding.reset();
        if (fm::encode_manager_mount_retirement(identity, ret, &bytes, &error) != FASTFS_STATUS_OK ||
            !write_new(fm::manager_mount_retirement_path(p, key(90)), bytes, identity)) return false;
    }
    if (scenario == 6 || scenario == 8) {
        if (scenario == 6) acc.carrier_binding->bootstrap_id = id(122);
        if (fm::encode_manager_mount_acceptance(identity, acc, &bytes, &error) != FASTFS_STATUS_OK ||
            !write_new(fm::manager_mount_acceptance_path(p, key(90)), bytes, identity)) return false;
    }
    fm::ManagerMountRequestRecoveryLimits limits;
    if (scenario >= 7) limits.max_bytes = before.size() + new_before.size();
    const auto status = fm::recover_all_manager_mount_request_records(p, identity, &recovery, &error, limits);
    const auto expected = scenario == 0 || scenario == 4 ? FASTFS_STATUS_ACCESS_DENIED :
        scenario == 1 || scenario == 2 ? FASTFS_STATUS_INVALID_ARGUMENT : scenario >= 7 ? FASTFS_STATUS_BUSY : FASTFS_STATUS_INVALID_DATA;
    return status == expected && empty(recovery) && read(old_path) == before && read(new_path) == new_before &&
        GetFileAttributesW(record.lease.carrier_binding->installation_parent.c_str()) == INVALID_FILE_ATTRIBUTES;
}
}
int main() {
    fm::UserSessionIdentity identity; if (!fm::capture_current_user_session(&identity)) return 1;
    wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768);
    const std::wstring image(module), build = image.substr(0, image.find_last_of(L"\\/"));
    const auto root = build + L"\\test-work\\fa07-carrier-binding-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    check("唯一 fixture 显式用户 owner，保留现场", directory(root, identity)); if (failed) return 1;
    codecs(identity, candidate(identity, root + L"\\query-only-parent"));
    const char *cases[]{"混合表缺 bootstrap 整表拒绝", "混合表未知 envelope 不交付 legacy 部分", "混合表损坏 binding 不交付部分",
        "同 key/leaf 不同 A identity 拒绝", "Released v2 仍需 authority 且保留原请求", "legacy retirement/v2 request 混搭拒绝", "acceptance bootstrap ID 不一致拒绝",
        "retirement 含 binding 字节计入整表预算", "acceptance 含 binding 字节计入整表预算"};
    for (int scenario = 0; scenario < 9; ++scenario)
        check(cases[scenario], mixed_table(identity, root + L"\\case-" + std::to_wstring(scenario), scenario));
    std::printf("SUMMARY %d PASS / %d FAIL; fixtures retained; no Service/Worker/pipe\n", passed, failed);
    return failed ? 1 : 0;
}
