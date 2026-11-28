// FA07.16：同源原生流程的显式 Fixture 域；普通令牌只执行生产入口的写前拒绝。
#include "runtime/security/carrier_bootstrap_native.h"
#include "support/carrier_bootstrap_fixture.h"
#include <bcrypt.h>
#include <cstdio>

using namespace fastfs::security;
using namespace fastfs::tests;
namespace {
unsigned passed = 0, failed = 0;
void check(const char *text, bool ok) {
    std::printf("%s %s (win32=%lu)\n", ok ? "PASS" : "FAIL", text, GetLastError()); ok ? ++passed : ++failed;
}
struct Handle final { HANDLE value = INVALID_HANDLE_VALUE; ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); } };
std::wstring user_sid(HANDLE token) {
    DWORD size = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &size); std::vector<uint8_t> bytes(size);
    if (!size || !GetTokenInformation(token, TokenUser, bytes.data(), size, &size)) return {};
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(bytes.data())->User.Sid, &sid)) return {};
    const std::wstring out(sid); LocalFree(sid); return out;
}
bool capture(const std::wstring &path, fastfs_mount_directory_identity_v1 *out) {
    return fastfs::contracts::capture_mount_directory_identity(path, out, nullptr);
}
std::vector<uint8_t> raw(const std::wstring &path) {
    Handle file; file.value = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    LARGE_INTEGER size{}; DWORD count = 0; std::vector<uint8_t> out;
    if (file.value != INVALID_HANDLE_VALUE && GetFileSizeEx(file.value, &size) && size.QuadPart > 0 && size.QuadPart <= kCarrierBootstrapRecordMaxBytes) {
        out.resize(static_cast<size_t>(size.QuadPart));
        if (!ReadFile(file.value, out.data(), static_cast<DWORD>(out.size()), &count, nullptr) || count != out.size()) out.clear();
    }
    return out;
}
std::wstring record_file(const CarrierBootstrapRecord &r) {
    const auto base = r.installation_parent + L"\\";
    if (r.layer == CarrierBootstrapLayer::InstallationParent) return base + L"installation.v1";
    if (r.layer == CarrierBootstrapLayer::MachineAnchor) return base + L"anchor-v2.v1";
    return base + (r.layer == CarrierBootstrapLayer::UserRoot ? L"user-" : L"mounts-") + r.user_sid + L".v1";
}
bool equal_records(const std::vector<CarrierBootstrapRecord> &a, const std::vector<CarrierBootstrapRecord> &b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        std::vector<uint8_t> left, right;
        if (!encode_carrier_bootstrap_record(a[i], &left) || !encode_carrier_bootstrap_record(b[i], &right) || left != right) return false;
    }
    return true;
}
bool loose_file(const std::wstring &path, const std::wstring &user, const std::vector<uint8_t> &bytes) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    const auto text = L"O:" + user + L"D:P(A;;FA;;;" + user + L")(A;;FW;;;WD)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE}; Handle file;
    file.value = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr); LocalFree(sd);
    DWORD count = 0;
    return file.value != INVALID_HANDLE_VALUE && WriteFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) && count == bytes.size();
}
}

int main() {
    BYTE admin[SECURITY_MAX_SID_SIZE]{}; DWORD admin_size = sizeof(admin); BOOL member = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &admin_size) || !CheckTokenMembership(nullptr, admin, &member)) return 1;
    if (member) { std::puts("SKIP ordinary token required; do not run production install"); return 77; }
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value)) return 1;
    const auto user = user_sid(token.value);
    if (user.empty()) return 1;
    std::string error; CarrierBootstrapNative unopened; CarrierBootstrapRecord empty;
    std::vector<CarrierBootstrapRecord> output(1);
    check("ordinary token installer rejects before ProgramData access", !unopened.install(&error) && error.find("no writes") != std::string::npos && !unopened.installation_record(&empty));
    check("ordinary token is not fixed Service/provider", !unopened.open_service(&error) && error.find("no writes") != std::string::npos);
    check("unopened authority cannot prepare", !unopened.prepare_user(token.value, &output) && output.empty());

    wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768); const std::wstring image(module);
    const auto root = image.substr(0, image.find_last_of(L"\\/")) + L"\\test-work\\fa07-native-bootstrap-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    check("new unique build-tree root with private current-user owner", fixture_create_directory(root, user)); if (failed) return 1;
    const auto complete = root + L"\\complete";
    check("fresh complete fixture root", fixture_create_directory(complete, user)); if (failed) return 1;
    std::vector<CarrierBootstrapRecord> original;
    {
        CarrierBootstrapNative native;
        check("explicit fixture installer creates only P and installation record", native.install_fixture(complete) && native.installation_record(&empty) &&
            empty.domain == CarrierBootstrapDomain::Fixture && fastfs_runtime_id_is_zero(&empty.bootstrap_id) &&
            !fastfs_runtime_id_is_zero(&empty.installation_config_id) && GetFileAttributesW((empty.object_path + L"\\v2").c_str()) == INVALID_FILE_ATTRIBUTES);
        if (failed) return 1;
        output.resize(1);
        check("read-only incomplete chain rejects without creating A", !native.read_fixture(token.value, &output) && output.empty() &&
            GetFileAttributesW((empty.object_path + L"\\v2").c_str()) == INVALID_FILE_ATTRIBUTES);
        check("invalid OS token rejects before creating A", !native.prepare_fixture(INVALID_HANDLE_VALUE, &output) && output.empty() &&
            GetFileAttributesW((empty.object_path + L"\\v2").c_str()) == INVALID_FILE_ATTRIBUTES);
        check("native fixture creates A/U/M and publishes complete records", native.prepare_fixture(token.value, &original) && original.size() == 4);
        if (failed) return 1;
        for (size_t i = 0; i < original.size(); ++i) {
            std::vector<uint8_t> bytes; CarrierBootstrapRecord decoded;
            check("persisted fixture record/domain/parent are complete", encode_carrier_bootstrap_record(original[i], &bytes) && raw(record_file(original[i])) == bytes &&
                decode_carrier_bootstrap_record(CarrierBootstrapDomain::Fixture, bytes, &decoded) &&
                !decode_carrier_bootstrap_record(CarrierBootstrapDomain::Production, bytes, &decoded) &&
                (!i || carrier_bootstrap_parent_matches(original[i], original[i - 1])));
        }
        check("repeat preparation reuses exact IDs and identities", native.prepare_fixture(token.value, &output) && equal_records(original, output));
        check("read-only complete chain returns same facts", native.read_fixture(token.value, &output) && equal_records(original, output));
        output.resize(1);
        check("fixture authority cannot enter production prepare/read", !native.prepare_user(token.value, &output) && output.empty() &&
            !native.read_user(token.value, &output) && output.empty());
        Handle writer; writer.value = CreateFileW(record_file(original[0]).c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        const DWORD write_error = GetLastError();
        check("live installation record pins reject writers", writer.value == INVALID_HANDLE_VALUE && write_error == ERROR_SHARING_VIOLATION);
        Handle deletion; deletion.value = CreateFileW(original[3].object_path.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        const DWORD delete_error = GetLastError();
        check("live namespace retains no-share-delete chain", deletion.value == INVALID_HANDLE_VALUE && delete_error == ERROR_SHARING_VIOLATION);
    }
    {
        CarrierBootstrapNative reader;
        check("new instance reopens independent installation record", reader.open_fixture(complete));
        check("new instance revalidates all four actual objects/records", reader.read_fixture(token.value, &output) && equal_records(original, output));
    }
    if (failed) return 1;

    for (int scenario = 0; scenario < 12; ++scenario) {
        const auto path = root + L"\\reject-p-" + std::to_wstring(scenario); auto record = original[0];
        record.installation_parent = path + L"\\FastFS-MountCarriers"; record.object_path = record.installation_parent;
        bool setup = fixture_create_directory(path, user) && capture(path, &record.parent_identity) &&
            fixture_create_directory(record.object_path, user) && capture(record.object_path, &record.object_identity) &&
            fixture_write_new(record.object_path + L"\\sentinel", user, {1, 2, 3});
        const auto actual_identity = record.object_identity;
        if (scenario == 2) record.domain = CarrierBootstrapDomain::Production;
        if (scenario == 3) record.object_identity.file_id[0] ^= 0x80;
        if (scenario == 4) record.parent_identity.file_id[0] ^= 0x80;
        if (scenario == 5) record.provider_sid = L"S-1-5-80-1-2-3-4-5";
        std::vector<uint8_t> bytes; setup = setup && encode_carrier_bootstrap_record(record, &bytes);
        if (scenario == 6) { bytes[20] = 99; BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size() - 32), bytes.data() + bytes.size() - 32, 32); }
        if (scenario == 10) bytes.back() ^= 0x80;
        if (scenario == 11) bytes.resize(8);
        const auto file = record_file(record);
        if (scenario == 1) setup = setup && fixture_write_new(file + L".partial", user, {1, 2, 3});
        else if (scenario == 7) setup = setup && loose_file(file, user, bytes);
        else if (scenario == 8) setup = setup && fixture_write_new(path + L"\\external-record", user, bytes) && CreateHardLinkW(file.c_str(), (path + L"\\external-record").c_str(), nullptr);
        else if (scenario == 9) setup = setup && fixture_create_directory(file, user);
        else if (scenario != 0) setup = setup && fixture_write_new(file, user, bytes);
        check("fresh malformed installation fixture prepared", setup); if (!setup) return 1;
        const auto before = raw(file), partial = raw(file + L".partial");
        CarrierBootstrapNative rejected;
        check("independent installation source rejects malformed/untrusted state", !rejected.open_fixture(path) && !rejected.installation_record(&empty));
        check("installer does not adopt or repair existing malformed installation", !rejected.install_fixture(path));
        fastfs_mount_directory_identity_v1 after{};
        check("rejection retains P identity/sentinel/record/partial and no A", capture(record.object_path, &after) &&
            fastfs_mount_directory_identity_v1_equal(&actual_identity, &after) && raw(record.object_path + L"\\sentinel") == std::vector<uint8_t>({1, 2, 3}) &&
            raw(file) == before && raw(file + L".partial") == partial && GetFileAttributesW((record.object_path + L"\\v2").c_str()) == INVALID_FILE_ATTRIBUTES);
    }

    for (size_t level = 1; level <= 3; ++level) {
        const auto path = root + L"\\reject-layer-" + std::to_wstring(level); CarrierBootstrapNative native; CarrierBootstrapRecord parent;
        bool setup = fixture_create_directory(path, user) && native.install_fixture(path) && native.installation_record(&parent);
        CarrierBootstrapRecord bad; std::vector<uint8_t> bad_bytes;
        for (size_t i = 1; setup && i <= level; ++i) {
            auto record = original[i]; record.installation_parent = parent.installation_parent;
            record.installation_config_id = parent.installation_config_id; record.parent_identity = parent.object_identity;
            record.object_path = parent.object_path + (i == 1 ? L"\\v2" : i == 2 ? L"\\" + user : L"\\mounts");
            setup = fixture_create_directory(record.object_path, user) && capture(record.object_path, &record.object_identity);
            if (i == level) {
                bad = record;
                if (i == 1) record.object_identity.file_id[0] ^= 0x80;
                if (i == 2) record.bootstrap_id.bytes[0] ^= 0x80;
                if (i == 3) record.installation_config_id.bytes[0] ^= 0x80;
                setup = setup && fixture_write_new(record.object_path + L"\\sentinel", user, {4, 5, 6});
            }
            std::vector<uint8_t> bytes;
            setup = setup && encode_carrier_bootstrap_record(record, &bytes) && fixture_write_new(record_file(record), user, bytes);
            if (i == level) bad_bytes = bytes;
            parent = std::move(record);
        }
        check("fresh bad A/U/M binding fixture prepared", setup); if (!setup) return 1;
        output.resize(1);
        check("actual layer identity/bootstrap/config mismatch rejects complete output", !native.prepare_fixture(token.value, &output) && output.empty());
        check("bad layer original record/sentinel retained", raw(record_file(bad)) == bad_bytes && raw(bad.object_path + L"\\sentinel") == std::vector<uint8_t>({4, 5, 6}));
    }

    for (int stage = 0; stage < 4; ++stage) {
        const auto path = root + L"\\interrupt-" + std::to_wstring(stage); CarrierBootstrapNative native;
        bool setup = fixture_create_directory(path, user); const bool installation = stage < 2;
        const auto stop = stage % 2 ? CarrierBootstrapFixtureStop::BeforeRecordRename : CarrierBootstrapFixtureStop::AfterDirectory;
        if (!installation) setup = setup && native.install_fixture(path);
        check("fresh native interruption fixture prepared", setup); if (!setup) return 1;
        output.resize(1);
        check("native interruption cannot return usable authority/chain", installation ? !native.install_fixture(path, stop) && !native.installation_record(&empty) :
            !native.prepare_fixture(token.value, &output, stop) && output.empty());
        const auto p = path + L"\\FastFS-MountCarriers";
        const auto file = p + (installation ? L"\\installation.v1" : L"\\anchor-v2.v1");
        const auto object = installation ? p : p + L"\\v2";
        const auto partial = raw(file + L".partial");
        check("interrupted directory and optional flushed partial retained", GetFileAttributesW(object.c_str()) != INVALID_FILE_ATTRIBUTES && raw(file).empty() &&
            (stage % 2 ? !partial.empty() : partial.empty()));
        check("retry rejects incomplete object without claiming it", installation ? !native.install_fixture(path) : !native.prepare_fixture(token.value, &output) && output.empty());
        check("retry preserves original partial bytes and directory", raw(file + L".partial") == partial && GetFileAttributesW(object.c_str()) != INVALID_FILE_ATTRIBUTES);
    }
    std::printf("RESULT %u PASS / %u FAIL; Fixture native engine; production writes gated, no Service/provider/READY admission\n", passed, failed);
    return failed ? 1 : 0;
}
