// FA07.20：独立 Fixture 记录/leaf，普通 token；不接 pipe/SCM/生产路径，不删除现场。
#include "runtime/security/carrier_binding_audit.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "support/carrier_bootstrap_fixture.h"
#include <cstdio>

using namespace fastfs::security;
using namespace fastfs::tests;
using fastfs::manager::CarrierBinding;
using fastfs::manager::MountDirectoryIdentity;
namespace {
unsigned passed = 0, failed = 0, sequence = 20;
void check(const char *name, bool ok) {
    std::printf("%s %s (win32=%lu)\n", ok ? "PASS" : "FAIL", name, GetLastError()); ok ? ++passed : ++failed; std::fflush(stdout);
}
struct File { HANDLE value = INVALID_HANDLE_VALUE; ~File() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); } };
fastfs_runtime_id id() { fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = static_cast<uint8_t>(++sequence); return out; }
std::wstring hex(const fastfs_runtime_id &id) {
    const wchar_t *digits = L"0123456789abcdef"; std::wstring out;
    for (auto byte : id.bytes) { out += digits[byte >> 4]; out += digits[byte & 15]; } return out;
}
MountDirectoryIdentity identity(const fastfs_mount_directory_identity_v1 &value) {
    MountDirectoryIdentity out; out.volume_serial = value.volume_serial;
    std::memcpy(out.file_id.data(), value.file_id, out.file_id.size()); return out;
}
std::wstring user_sid(HANDLE token) {
    DWORD size = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &size); std::vector<uint8_t> bytes(size);
    if (!size || !GetTokenInformation(token, TokenUser, bytes.data(), size, &size)) return {};
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(bytes.data())->User.Sid, &text)) return {};
    const std::wstring out(text); LocalFree(text); return out;
}
bool exists(const std::wstring &path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }
bool set_dacl(const std::wstring &path, PSECURITY_DESCRIPTOR descriptor) {
    PACL acl = nullptr; BOOL present = FALSE, ignored = FALSE;
    return GetSecurityDescriptorDacl(descriptor, &present, &acl, &ignored) && present && acl &&
        SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
}
bool leaf_policy(const std::wstring &path, const CarrierBinding &binding) {
    std::vector<unsigned char> descriptor;
    return build_carrier_namespace_security(CarrierNamespaceRole::Leaf, binding.user_sid, binding.provider_sid, &descriptor, nullptr) && set_dacl(path, descriptor.data());
}
bool private_policy(const std::wstring &path, const std::wstring &user) {
    FixtureDescriptor descriptor(user, false); return descriptor.value && set_dacl(path, descriptor.value);
}
std::vector<uint8_t> bytes(const std::wstring &path) {
    File file; file.value = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    LARGE_INTEGER size{}; DWORD count = 0; std::vector<uint8_t> out;
    if (file.value != INVALID_HANDLE_VALUE && GetFileSizeEx(file.value, &size) && size.QuadPart > 0 && size.QuadPart < 16385) {
        out.resize(static_cast<size_t>(size.QuadPart));
        if (!ReadFile(file.value, out.data(), static_cast<DWORD>(out.size()), &count, nullptr) || count != out.size()) out.clear();
    } return out;
}
DWORD open_result(const std::wstring &path, DWORD access) {
    File file; file.value = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    return file.value == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
}
struct Fixture {
    std::wstring root, safe_child, nested_child;
    CarrierBinding binding;
    std::vector<CarrierBootstrapRecord> records;
};
bool create_fixture(const std::wstring &root, HANDLE token, const std::wstring &user, Fixture *out) {
    CarrierBootstrapNative native;
    if (!fixture_create_directory(root, user) || !native.install_fixture(root) || !native.prepare_fixture(token, &out->records)) return false;
    const auto &r = out->records; auto &b = out->binding;
    out->root = root; b.installation_config_id = r[0].installation_config_id; b.bootstrap_id = r[1].bootstrap_id;
    b.installation_parent = r[0].object_path; b.anchor = r[1].object_path; b.user_sid = user; b.provider_sid = r[0].provider_sid;
    b.parent_identity = identity(r[0].object_identity); b.anchor_identity = identity(r[1].object_identity);
    b.user_identity = identity(r[2].object_identity); b.mounts_identity = identity(r[3].object_identity);
    b.mount_id = id(); b.leaf_path = r[3].object_path + L"\\" + hex(b.mount_id);
    out->safe_child = b.leaf_path + L"\\safe.txt"; const auto directory = b.leaf_path + L"\\nested";
    out->nested_child = directory + L"\\safe.txt";
    if (!fixture_create_directory(b.leaf_path, user) || !fixture_write_new(out->safe_child, user, {1, 2, 3}) ||
        !fixture_create_directory(directory, user) || !fixture_write_new(out->nested_child, user, {4, 5, 6}) ||
        !leaf_policy(out->safe_child, b) || !leaf_policy(out->nested_child, b) || !leaf_policy(directory, b) || !leaf_policy(b.leaf_path, b)) return false;
    fastfs_mount_directory_identity_v1 actual{};
    if (!fastfs::contracts::capture_mount_directory_identity(b.leaf_path, &actual, nullptr)) return false;
    b.leaf_identity = identity(actual); return fastfs::manager::validate_carrier_binding(b);
}
}
int main() {
    BYTE admin[SECURITY_MAX_SID_SIZE]{}; DWORD size = sizeof(admin); BOOL member = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &size) || !CheckTokenMembership(nullptr, admin, &member)) return 1;
    if (member) { std::puts("SKIP ordinary token required"); return 77; }
    File token; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value)) return 1;
    const auto user = user_sid(token.value); wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768); const std::wstring exe(module);
    const auto root = exe.substr(0, exe.find_last_of(L"\\/")) + L"\\test-work\\fa07-binding-audit-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    check("unique private build-tree root", !user.empty() && fixture_create_directory(root, user)); if (failed) return 1;
    // 设置前不得调用 mount_audit_policy；测试 variant 的首次读取限定在本轮根。
    check("isolated policy path", SetEnvironmentVariableW(L"FASTFS_MOUNT_POLICY_FILE", (root + L"\\absent-policy.ini").c_str()));
    MountAuditPolicy policy; policy.reparse = ReparsePolicy::kFail; set_mount_audit_policy_for_test(policy);
    Fixture fixture; check("independent native records and readonly nested leaf", create_fixture(root + L"\\complete", token.value, user, &fixture)); if (failed) return 1;
    const auto &b = fixture.binding; CarrierBindingAuditOptions options; options.enabled = true;
    const auto record_file = b.installation_parent + L"\\anchor-v2.v1"; const auto record_before = bytes(record_file);
    CarrierBindingAudit audit; std::string error;
    check("default disabled before bootstrap I/O", audit.open_fixture(fixture.root, b, b.mount_id, token.value, {}) == FASTFS_STATUS_UNSUPPORTED && !audit.snapshot());
    check("actual ordinary process cannot enter production auditor", audit.open(b, b.mount_id, token.value, options, &error) == FASTFS_STATUS_ACCESS_DENIED && !audit.snapshot() && error.find("provider") != std::string::npos);
    check("invalid token cannot self-assert user SID", audit.open_fixture(fixture.root, b, b.mount_id, INVALID_HANDLE_VALUE, options) == FASTFS_STATUS_ACCESS_DENIED && !audit.snapshot());
    check("expected mount mismatch rejected", audit.open_fixture(fixture.root, b, id(), token.value, options) == FASTFS_STATUS_INVALID_ARGUMENT);
    auto absent = b; absent.leaf_identity = {};
    check("absent leaf identity is not legacy fallback", audit.open_fixture(fixture.root, absent, b.mount_id, token.value, options) == FASTFS_STATUS_INVALID_ARGUMENT);
    unsigned refused = 0;
    for (unsigned index = 0; index < 13; ++index) {
        auto changed = b;
        switch (index) {
        case 0: changed.schema_version = 2; break;
        case 1: changed.namespace_version = 1; break;
        case 2: changed.layout_version = 1; break;
        case 3: changed.role_policy_version = 2; break;
        case 4: changed.installation_config_id.bytes[0] ^= 0x80; break;
        case 5: changed.bootstrap_id.bytes[0] ^= 0x80; break;
        case 6: changed.parent_identity.file_id[0] ^= 0x80; break;
        case 7: changed.anchor_identity.file_id[0] ^= 0x80; break;
        case 8: changed.user_identity.file_id[0] ^= 0x80; break;
        case 9: changed.mounts_identity.file_id[0] ^= 0x80; break;
        case 10: changed.leaf_identity.file_id[0] ^= 0x80; break;
        case 11: changed.provider_sid = L"S-1-5-80-1-2-3-4-5"; break;
        case 12: changed.user_sid = L"S-1-5-21-1-2-3-9999"; changed.leaf_path = changed.anchor + L"\\" + changed.user_sid + L"\\mounts\\" + hex(changed.mount_id); break;
        }
        const auto status = audit.open_fixture(fixture.root, changed, changed.mount_id, token.value, options);
        std::printf("MUTATION=%u STATUS=%u\n", index, status);
        refused += status != FASTFS_STATUS_OK && !audit.snapshot();
    }
    check("all 13 version/config/bootstrap/identity/SID mutations refused", refused == 13);
    auto forged = b; forged.installation_parent += L"-caller"; forged.anchor = forged.installation_parent + L"\\v2";
    forged.leaf_path = forged.anchor + L"\\" + forged.user_sid + L"\\mounts\\" + hex(forged.mount_id);
    check("caller path cannot replace independent machine records", audit.open_fixture(fixture.root, forged, forged.mount_id, token.value, options) == FASTFS_STATUS_ACCESS_DENIED && !exists(forged.installation_parent));
    auto missing = b; missing.mount_id = id(); missing.leaf_path = fixture.records[3].object_path + L"\\" + hex(missing.mount_id);
    check("missing leaf not created or downgraded", audit.open_fixture(fixture.root, missing, missing.mount_id, token.value, options) == FASTFS_STATUS_ACCESS_DENIED && !exists(missing.leaf_path));
    const auto opened = audit.open_fixture(fixture.root, b, b.mount_id, token.value, options, &error);
    std::printf("OPEN_STATUS=%u ERROR=%s\n", opened, error.c_str());
    check("complete independent Fixture audit succeeds", opened == FASTFS_STATUS_OK && audit.snapshot()); if (opened != FASTFS_STATUS_OK) return 1;
    check("domain/full binding and recursive entries retained", audit.snapshot()->domain == CarrierBootstrapDomain::Fixture && audit.snapshot()->binding == b && audit.snapshot()->scanned_entries == 3);
    check("already open auditor requires explicit reset", audit.open_fixture(fixture.root, b, b.mount_id, token.value, options) == FASTFS_STATUS_BUSY && audit.snapshot());
    check("leaf and M cannot be deleted while pinned", open_result(b.leaf_path, DELETE) == ERROR_SHARING_VIOLATION && open_result(fixture.records[3].object_path, DELETE) == ERROR_SHARING_VIOLATION);
    check("machine record writer denied by independent pin", open_result(record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION);
    check("revalidation rescans all readonly entries", audit.revalidate(&error) == FASTFS_STATUS_OK && audit.snapshot()->scanned_entries == 3);
    check("only new nested fixture child made writable", private_policy(fixture.nested_child, user));
    check("nested writable content refused with snapshot invalidated", audit.revalidate(&error) == FASTFS_STATUS_ACCESS_DENIED && !audit.snapshot());
    check("failed audit retains leaf and record pins", open_result(b.leaf_path, DELETE) == ERROR_SHARING_VIOLATION && open_result(record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION);
    check("explicit retry after restoring only fixture policy", leaf_policy(fixture.nested_child, b) && audit.revalidate() == FASTFS_STATUS_OK && audit.snapshot());
    check("leaf role drift refused even with same identity", private_policy(b.leaf_path, user) && audit.revalidate() == FASTFS_STATUS_ACCESS_DENIED && !audit.snapshot());
    check("restore fixture leaf policy permits explicit recheck", leaf_policy(b.leaf_path, b) && audit.revalidate() == FASTFS_STATUS_OK);
    // Fixture M 原策略本来就是 user FA；增加 AU read ACE 形成真实角色差异。
    const auto extra = L"O:" + user + L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;FR;;;AU)";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const bool changed = ConvertStringSecurityDescriptorToSecurityDescriptorW(extra.c_str(), SDDL_REVISION_1, &descriptor, nullptr) && set_dacl(fixture.records[3].object_path, descriptor);
    if (descriptor) LocalFree(descriptor);
    check("changed M ACL refuses full record/object revalidation", changed && audit.revalidate() == FASTFS_STATUS_ACCESS_DENIED && !audit.snapshot());
    audit.reset();
    check("reset preserves files and record bytes", !audit.snapshot() && bytes(record_file) == record_before && bytes(fixture.safe_child) == std::vector<uint8_t>({1, 2, 3}) && exists(b.leaf_path));
    const auto incomplete = root + L"\\incomplete";
    CarrierBootstrapNative installation;
    check("separate P-only fixture", fixture_create_directory(incomplete, user) && installation.install_fixture(incomplete));
    check("incomplete chain refused without creating A", audit.open_fixture(incomplete, b, b.mount_id, token.value, options) == FASTFS_STATUS_ACCESS_DENIED && !exists(incomplete + L"\\FastFS-MountCarriers\\v2"));
    Fixture corrupt;
    check("separate recorded corruption fixture", create_fixture(root + L"\\corrupt", token.value, user, &corrupt));
    const auto corrupt_record = corrupt.binding.installation_parent + L"\\anchor-v2.v1";
    { File file; file.value = CreateFileW(corrupt_record.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      const uint8_t byte = 0; DWORD count = 0;
      check("corrupt only this run's new record", file.value != INVALID_HANDLE_VALUE && WriteFile(file.value, &byte, 1, &count, nullptr) && count == 1 && FlushFileBuffers(file.value)); }
    const auto corrupt_status = audit.open_fixture(corrupt.root, corrupt.binding, corrupt.binding.mount_id, token.value, options);
    const auto retained = bytes(corrupt_record);
    check("corrupt machine record refused and preserved", corrupt_status == FASTFS_STATUS_ACCESS_DENIED && !audit.snapshot() && !retained.empty() && retained.front() == 0);
    std::printf("RESULT %u PASS / %u FAIL; 13 mutation vectors\n", passed, failed); return failed ? 1 : 0;
}
