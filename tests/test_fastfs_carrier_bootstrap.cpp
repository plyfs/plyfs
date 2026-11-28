// FA07.15：纯生产策略/记录与独立 fixture domain；无 Service、IPC、生产创建或特权操作。
#include "support/carrier_bootstrap_fixture.h"
#include <bcrypt.h>
#include <cstdio>

using namespace fastfs::security;
using namespace fastfs::tests;
namespace {
unsigned passed = 0, failed = 0;
void check(const char *text, bool ok) { std::printf("%s %s (win32=%lu)\n", ok ? "PASS" : "FAIL", text, GetLastError()); ok ? ++passed : ++failed; }
std::wstring current_user() {
    HANDLE token = nullptr; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD size = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &size); std::vector<uint8_t> bytes(size);
    const bool ok = size && GetTokenInformation(token, TokenUser, bytes.data(), size, &size); CloseHandle(token);
    LPWSTR text = nullptr;
    if (!ok || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(bytes.data())->User.Sid, &text)) return {};
    const std::wstring user(text); LocalFree(text); return user;
}
fastfs_runtime_id id(uint8_t value) { fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = value; return out; }
bool capture(const std::wstring &path, fastfs_mount_directory_identity_v1 *out) {
    return fastfs::contracts::capture_mount_directory_identity(path, out, nullptr);
}
std::wstring owner(PSECURITY_DESCRIPTOR sd) {
    PSID sid = nullptr; BOOL ignored = FALSE; LPWSTR text = nullptr;
    if (!GetSecurityDescriptorOwner(sd, &sid, &ignored) || !sid || !ConvertSidToStringSidW(sid, &text)) return {};
    const std::wstring out(text); LocalFree(text); return out;
}
std::vector<uint8_t> raw(const std::wstring &path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{}; DWORD count = 0; std::vector<uint8_t> out;
    if (GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart <= kCarrierBootstrapRecordMaxBytes) {
        out.resize(static_cast<size_t>(size.QuadPart));
        if (!ReadFile(file, out.data(), static_cast<DWORD>(out.size()), &count, nullptr) || count != out.size()) out.clear();
    }
    CloseHandle(file); return out;
}
CarrierBootstrapRecord intent(const std::wstring &root, const std::wstring &provider,
    const fastfs_mount_directory_identity_v1 &parent, CarrierBootstrapDomain domain = CarrierBootstrapDomain::Fixture) {
    CarrierBootstrapRecord r; r.domain = domain; r.installation_parent = root + L"\\carrier"; r.object_path = r.installation_parent;
    r.installation_config_id = id(41); r.bootstrap_id = id(0); r.provider_sid = provider; r.parent_identity = parent; return r;
}
CarrierBootstrapRecord child(const CarrierBootstrapRecord &parent, const std::wstring &user) {
    auto r = parent; r.layer = static_cast<CarrierBootstrapLayer>(static_cast<uint32_t>(parent.layer) + 1);
    r.parent_identity = parent.object_identity; r.object_identity = {};
    if (r.layer == CarrierBootstrapLayer::MachineAnchor) { r.bootstrap_id = id(42); r.object_path += L"\\v2"; }
    if (r.layer == CarrierBootstrapLayer::UserRoot) { r.user_sid = user; r.object_path += L"\\" + user; }
    if (r.layer == CarrierBootstrapLayer::MountControl) r.object_path += L"\\mounts";
    return r;
}
void codecs(const CarrierBootstrapRecord &record) {
    std::vector<uint8_t> bytes, canonical; CarrierBootstrapRecord decoded;
    check("fixture record canonical roundtrip", encode_carrier_bootstrap_record(record, &bytes) &&
        decode_carrier_bootstrap_record(CarrierBootstrapDomain::Fixture, bytes, &decoded) &&
        encode_carrier_bootstrap_record(decoded, &canonical) && canonical == bytes);
    check("fixture bytes cannot enter production reader", !decode_carrier_bootstrap_record(CarrierBootstrapDomain::Production, bytes, &decoded) && decoded.object_path.empty());
    auto production = record; production.domain = CarrierBootstrapDomain::Production;
    check("production record has independent explicit domain", encode_carrier_bootstrap_record(production, &bytes) &&
        decode_carrier_bootstrap_record(CarrierBootstrapDomain::Production, bytes, &decoded) &&
        !decode_carrier_bootstrap_record(CarrierBootstrapDomain::Fixture, bytes, &decoded));
    const auto encoded = bytes;
    for (size_t offset : {size_t(8), size_t(12), size_t(16), size_t(20), size_t(24), size_t(108)}) {
        bytes = encoded; bytes[offset] = 99;
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size() - 32), bytes.data() + bytes.size() - 32, 32);
        check("rehashed unknown schema/domain/namespace/policy/layer/length rejected", !decode_carrier_bootstrap_record(CarrierBootstrapDomain::Production, bytes, &decoded) && decoded.object_path.empty());
    }
    bytes = encoded; bytes.pop_back();
    check("truncated record rejected", !decode_carrier_bootstrap_record(CarrierBootstrapDomain::Production, bytes, &decoded));
    bytes = encoded; bytes.push_back(0);
    check("unknown trailing bytes rejected", !decode_carrier_bootstrap_record(CarrierBootstrapDomain::Production, bytes, &decoded));
    auto changed = record; changed.object_identity.reserved = 1;
    check("noncanonical identity rejected", !encode_carrier_bootstrap_record(changed, &bytes) && bytes.empty());
    check("known old identity cannot be recreated when object/record both missing", decide_carrier_bootstrap(record,
        CarrierBootstrapObjectState::Missing, std::nullopt) == CarrierBootstrapDecision::RejectPreserve);
}
bool case_root(const std::wstring &path, const std::wstring &user, fastfs_mount_directory_identity_v1 *identity) {
    return fixture_create_directory(path, user) && capture(path, identity);
}
}
int main() {
    BYTE admin_sid[SECURITY_MAX_SID_SIZE]{}; DWORD admin_size = sizeof(admin_sid); BOOL admin = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin_sid, &admin_size) || !CheckTokenMembership(nullptr, admin_sid, &admin)) return 1;
    if (admin) { std::puts("SKIP ordinary token required"); return 77; }
    const auto user = current_user(); const std::wstring provider = L"S-1-5-80-1-2-3-4-5"; // 合成 SID，只用于形状/策略。
    std::vector<unsigned char> parent_sd, anchor_sd;
    check("P/A pure policy does not require an authenticated user yet", !user.empty() &&
        build_carrier_namespace_security(CarrierNamespaceRole::InstallationParent, L"", provider, &parent_sd, nullptr) &&
        build_carrier_namespace_security(CarrierNamespaceRole::MachineAnchor, L"", provider, &anchor_sd, nullptr));
    if (failed) return 1;
    check("P owner BA differs from A owner provider", owner(parent_sd.data()) == L"S-1-5-32-544" && owner(anchor_sd.data()) == provider);
    check("independent P policy accepts itself, rejects A and reverse", validate_carrier_namespace_security(CarrierNamespaceRole::InstallationParent, L"", provider, parent_sd.data(), nullptr) &&
        !validate_carrier_namespace_security(CarrierNamespaceRole::InstallationParent, L"", provider, anchor_sd.data(), nullptr) &&
        !validate_carrier_namespace_security(CarrierNamespaceRole::MachineAnchor, L"", provider, parent_sd.data(), nullptr));
    wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768);
    const std::wstring image(module), build = image.substr(0, image.find_last_of(L"\\/"));
    const auto root = build + L"\\test-work\\fa07-bootstrap-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    fastfs_mount_directory_identity_v1 root_identity{};
    check("unique build-tree fixture with explicit user owner", case_root(root, user, &root_identity)); if (failed) return 1;
    const auto full = root + L"\\complete"; fastfs_mount_directory_identity_v1 full_id{};
    check("fresh fixture root", case_root(full, user, &full_id)); if (failed) return 1;
    CarrierBootstrapRecord records[4];
    {
        CarrierBootstrapFixture fixture(full, user); check("explicit fixture ledger opened", fixture.open(full_id, true));
        auto request = intent(full, provider, full_id);
        for (size_t i = 0; i < 4; ++i) {
            check("new fixture layer and immutable record published", fixture.prepare(request, i ? &records[i - 1] : nullptr, &records[i]) == FixtureBootstrapResult::Created);
            if (failed) return 1;
            if (i) check("child record bound to exact parent/config/bootstrap", carrier_bootstrap_parent_matches(records[i], records[i - 1]));
            request = child(records[i], user);
        }
        codecs(records[0]);
        for (const auto &record : records) {
            std::vector<uint8_t> bytes; CarrierBootstrapRecord loaded;
            check("all four layer records persisted and canonical", encode_carrier_bootstrap_record(record, &bytes) && fixture.read(record) == std::optional<std::vector<uint8_t>>(bytes) &&
                decode_carrier_bootstrap_record(CarrierBootstrapDomain::Fixture, bytes, &loaded));
            CarrierBootstrapObjectPin actual;
            check("fixture record cannot become production object evidence", !actual.open(record, nullptr));
            auto claimed = record; claimed.domain = CarrierBootstrapDomain::Production;
            check("ordinary fixture owner rejected for actual P/A/U/M role", !actual.open(claimed, nullptr));
        }
        auto request_changed = intent(full, provider, full_id); request_changed.installation_config_id = id(99);
        CarrierBootstrapRecord out; const auto before = raw(fixture.record_path(records[0]));
        check("same path with different config rejected; record preserved", fixture.prepare(request_changed, nullptr, &out) == FixtureBootstrapResult::Rejected &&
            out.object_path.empty() && raw(fixture.record_path(records[0])) == before);
        HANDLE deletion = CreateFileW(records[0].object_path.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        const DWORD code = GetLastError(); if (deletion != INVALID_HANDLE_VALUE) CloseHandle(deletion);
        check("prepared fixture retains no-share-delete parent/object pins", deletion == INVALID_HANDLE_VALUE && code == ERROR_SHARING_VIOLATION);
    }
    {
        CarrierBootstrapFixture reopened(full, user); check("new fixture instance reopens existing protected ledger", reopened.open(full_id, false));
        for (size_t i = 0; i < 4; ++i) {
            CarrierBootstrapRecord out; auto request = records[i]; request.object_identity = {};
            check("existing exact record/identity safely reused", reopened.prepare(request, i ? &records[i - 1] : nullptr, &out) == FixtureBootstrapResult::Reused &&
                fastfs_mount_directory_identity_v1_equal(&out.object_identity, &records[i].object_identity));
        }
    }
    for (int scenario = 0; scenario < 7; ++scenario) {
        const auto path = root + L"\\reject-" + std::to_wstring(scenario); fastfs_mount_directory_identity_v1 parent{};
        if (!case_root(path, user, &parent)) { check("rejection case root", false); return 1; }
        CarrierBootstrapFixture fixture(path, user); if (!fixture.open(parent, true)) { check("rejection ledger", false); return 1; }
        auto request = intent(path, provider, parent); CarrierBootstrapRecord out;
        const auto file = fixture.record_path(request); std::vector<uint8_t> bytes;
        bool setup = true;
        if (scenario == 0 || scenario == 3 || scenario == 4) {
            setup = fixture_create_directory(request.object_path, user) && capture(request.object_path, &request.object_identity) &&
                fixture_write_new(request.object_path + L"\\sentinel", user, {1, 2, 3});
            if (scenario == 3) request.object_identity.file_id[0] ^= 0x80;
            if (scenario == 4) request.domain = CarrierBootstrapDomain::Production;
            if (scenario != 0) setup = setup && encode_carrier_bootstrap_record(request, &bytes) && fixture_write_new(file, user, bytes);
            request.domain = CarrierBootstrapDomain::Fixture; request.object_identity = {};
        }
        if (scenario == 1) setup = fixture_write_new(file + L".partial", user, {1, 2, 3});
        if (scenario == 2) {
            fastfs_mount_directory_identity_v1_init(&request.object_identity); request.object_identity.volume_serial = 7; request.object_identity.file_id[0] = 8;
            setup = encode_carrier_bootstrap_record(request, &bytes) && fixture_write_new(file, user, bytes); request.object_identity = {};
        }
        check("rejection fixture prepared without modifying old ACL", setup); if (!setup) return 1;
        const auto before = raw(file); const auto partial_before = raw(file + L".partial");
        const auto stop = scenario == 5 ? FixtureBootstrapStop::AfterObject : scenario == 6 ? FixtureBootstrapStop::BeforeRecordRename : FixtureBootstrapStop::None;
        check("missing record/partial/identity/domain/interruption rejects", fixture.prepare(request, nullptr, &out, stop) == FixtureBootstrapResult::Rejected && out.object_path.empty());
        check("retry cannot claim incomplete or mismatching existing state", fixture.prepare(request, nullptr, &out) == FixtureBootstrapResult::Rejected && out.object_path.empty());
        if (scenario == 0 || scenario == 3 || scenario == 4)
            check("nonempty object/sentinel/identity retained on rejection", raw(request.object_path + L"\\sentinel") == std::vector<uint8_t>({1, 2, 3}));
        if (scenario == 1 || scenario == 2)
            check("record or partial alone does not recreate an object", GetFileAttributesW(request.object_path.c_str()) == INVALID_FILE_ATTRIBUTES);
        if (scenario <= 4) check("original record/partial bytes retained", raw(file) == before && raw(file + L".partial") == partial_before);
        if (scenario >= 5) check("interrupted object retained with no final record", GetFileAttributesW(request.object_path.c_str()) != INVALID_FILE_ATTRIBUTES && raw(file).empty());
        if (scenario == 6) {
            const auto partial = raw(file + L".partial");
            check("flushed partial remains diagnostic fixture only", !partial.empty() && decode_carrier_bootstrap_record(CarrierBootstrapDomain::Fixture, partial, &out) &&
                !decode_carrier_bootstrap_record(CarrierBootstrapDomain::Production, partial, &out));
        }
    }
    std::printf("RESULT %u PASS / %u FAIL; fixture domain only; no production bootstrap/provider admission\n", passed, failed);
    return failed ? 1 : 0;
}
