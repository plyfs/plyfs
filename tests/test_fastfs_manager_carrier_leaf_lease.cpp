// FA07.19：唯一 build-tree + 真实进程内隔离 ServicePipeServer；不运行 SCM/生产 namespace。
#include "runtime/manager/manager_carrier_leaf_lease.h"
#include "runtime/service/service_pipe_server.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "support/carrier_bootstrap_fixture.h"
#include <cstdio>
#include <thread>

using namespace fastfs::manager;
using namespace fastfs::service;
using namespace fastfs::security;
using namespace fastfs::tests;
namespace {
unsigned passed = 0, failed = 0, sequence = 10;
void check(const char *name, bool ok) {
    std::printf("%s %s (win32=%lu)\n", ok ? "PASS" : "FAIL", name, GetLastError());
    ok ? ++passed : ++failed; std::fflush(stdout);
}
fastfs_runtime_id id() { fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = static_cast<uint8_t>(++sequence); return out; }
fastfs_request_key key() {
    fastfs_request_key out{}; out.struct_size = sizeof(out); out.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    out.client_id = id(); out.request_id = id(); return out;
}
std::wstring hex(const fastfs_runtime_id &id) {
    const wchar_t *digits = L"0123456789abcdef"; std::wstring out;
    for (auto byte : id.bytes) { out += digits[byte >> 4]; out += digits[byte & 15]; } return out;
}
bool exists(const std::wstring &path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }
bool denied(const std::wstring &path, DWORD access) {
    const auto handle = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle != INVALID_HANDLE_VALUE) { CloseHandle(handle); return false; } return true;
}
std::wstring security_text(const std::wstring &path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &descriptor) != ERROR_SUCCESS) return {};
    const auto text = fixture_security_text(descriptor); LocalFree(descriptor); return text;
}
bool weaken_fixture_acl(const std::wstring &path, const std::wstring &user) {
    const auto sddl = L"O:" + user + L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;FR;;;AU)";
    PSECURITY_DESCRIPTOR descriptor = nullptr; PACL acl = nullptr; BOOL present = FALSE, ignored = FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) return false;
    const bool ok = GetSecurityDescriptorDacl(descriptor, &present, &acl, &ignored) && present &&
        SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
    LocalFree(descriptor); return ok;
}
}
int main() {
    BYTE admin[SECURITY_MAX_SID_SIZE]{}; DWORD admin_size = sizeof(admin); BOOL member = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &admin_size) || !CheckTokenMembership(nullptr, admin, &member)) return 1;
    if (member) { std::puts("SKIP ordinary token required"); return 77; }
    UserSessionIdentity user; wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768);
    const std::wstring exe(module);
    const auto unique = std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const auto root = exe.substr(0, exe.find_last_of(L"\\/")) + L"\\test-work\\fa07-carrier-leaf-" + unique;
    const auto pipe = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"carrier-leaf-" + unique;
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    CarrierBootstrapNative installation; std::string error;
    check("private P fixture", capture_current_user_session(&user) && fixture_create_directory(root, user.user_sid_text) && installation.install_fixture(root));
    if (failed) return 1;
    ServiceLifecycle lifecycle;
    ServicePipeServer server(lifecycle, pipe, FASTFS_SERVICE_CAPABILITIES | FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1);
    check("explicit isolated broker server", server.configure_test_carrier_fixture(root) && lifecycle.start() && server.start() && server.wait_until_listening(3000));
    if (failed) return 1;
    const auto self = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, GetCurrentProcessId());
    const auto session = [&]() {
        auto broker = std::make_unique<ManagerCarrierBroker>(); CarrierBrokerOptions options; options.enabled = true;
        if (!broker->open_fixture(root, pipe, self, id(), options, nullptr, &error) || !broker->prepare(nullptr, &error)) {
            std::printf("SESSION_ERROR=%s\n", error.c_str()); return std::unique_ptr<ManagerCarrierBroker>{};
        }
        return broker;
    };
    auto broker = session();
    check("prepared OS-authenticated Fixture candidate", broker && broker->prepared());
    if (!broker) { CloseHandle(self); return 1; }
    const auto records = broker->prepared()->records;
    const auto mounts = records[3].object_path;
    const std::vector<std::wstring> excluded{root + L"\\source", root + L"\\upper", root + L"\\cache"};
    auto leases = ManagerCarrierLeafLeases::fixture(user, std::move(broker), 2);
    const auto first = id(); const auto first_key = key(); const auto first_path = mounts + L"\\" + hex(first);
    CarrierLeafLeaseSnapshot out, original; bool replayed = true;
    {
        ManagerCarrierLeafLeases closed(user, session());
        check("production registry refuses Fixture before leaf creation", closed.reserve(first, first_key, excluded, &out, &replayed) == FASTFS_STATUS_ACCESS_DENIED && !exists(first_path) && !closed.size());
        auto unopened = ManagerCarrierLeafLeases::fixture(user, std::make_unique<ManagerCarrierBroker>());
        check("unprepared session cannot create leaf", unopened->reserve(first, first_key, excluded, &out, &replayed) == FASTFS_STATUS_ACCESS_DENIED && !exists(first_path));
        auto wrong = user; ++wrong.session_id;
        auto other = ManagerCarrierLeafLeases::fixture(wrong, session());
        check("wrong session rejected before write", other->reserve(first, first_key, excluded, &out, &replayed) == FASTFS_STATUS_ACCESS_DENIED && !exists(first_path));
    }
    fastfs_mount_id zero; fastfs_runtime_id_init(&zero);
    check("zero mount rejected", leases->reserve(zero, first_key, excluded, &out, &replayed) == FASTFS_STATUS_INVALID_ARGUMENT && !replayed);
    check("mount equal to request ID rejected", leases->reserve(first_key.request_id, first_key, excluded, &out, &replayed) == FASTFS_STATUS_INVALID_ARGUMENT);
    check("empty exclusion rejected", leases->reserve(first, first_key, {}, &out, &replayed) == FASTFS_STATUS_INVALID_ARGUMENT);
    check("recursive exclusion rejected without creation", leases->reserve(first, first_key, {mounts}, &out, &replayed) == FASTFS_STATUS_INVALID_ARGUMENT && !exists(first_path));
    check("ancestor exclusion rejected", leases->reserve(first, first_key, {root}, &out, &replayed) == FASTFS_STATUS_INVALID_ARGUMENT && !exists(first_path));
    auto status = leases->reserve(first, first_key, excluded, &out, &replayed, &error);
    std::printf("RESERVE_STATUS=%u ERROR=%s\n", status, error.c_str());
    check("new v2 leaf reserved once", status == FASTFS_STATUS_OK && !replayed && leases->size() == 1 && exists(first_path));
    if (status != FASTFS_STATUS_OK) { CloseHandle(self); return 1; }
    original = out;
    check("explicit Fixture domain and complete binding", out.domain == CarrierBootstrapDomain::Fixture && validate_carrier_binding(out.binding) && out.binding.leaf_path == first_path);
    const auto same_identity = [](const MountDirectoryIdentity &a, const fastfs_mount_directory_identity_v1 &b) {
        return a.volume_serial == b.volume_serial && !std::memcmp(a.file_id.data(), b.file_id, a.file_id.size());
    };
    check("all four identities/config/bootstrap match independent records", same_identity(out.binding.parent_identity, records[0].object_identity) &&
        same_identity(out.binding.anchor_identity, records[1].object_identity) && same_identity(out.binding.user_identity, records[2].object_identity) &&
        same_identity(out.binding.mounts_identity, records[3].object_identity) && fastfs_runtime_id_equal(&out.binding.installation_config_id, &records[0].installation_config_id) &&
        fastfs_runtime_id_equal(&out.binding.bootstrap_id, &records[1].bootstrap_id) &&
        fastfs_runtime_id_is_zero(&records[0].bootstrap_id) && out.binding.provider_sid == records[0].provider_sid);
    check("leaf data write denied for ordinary user", denied(first_path, FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_WRITE_ATTRIBUTES));
    check("leaf delete-open denied while pinned", denied(first_path, DELETE));
    check("M delete-open denied while full chain pinned", denied(mounts, DELETE));
    check("same key replays full binding", leases->reserve(first, first_key, excluded, &out, &replayed) == FASTFS_STATUS_OK && replayed && out.binding == original.binding && leases->size() == 1);
    check("replay rechecks exclusion", leases->reserve(first, first_key, {mounts}, &out, &replayed) == FASTFS_STATUS_INVALID_ARGUMENT && !replayed && leases->size() == 1);
    check("same mount different key rejected", leases->reserve(first, key(), excluded, &out, &replayed) == FASTFS_STATUS_ALREADY_EXISTS && !replayed);
    const auto second = id(); const auto second_key = key();
    check("same key different mount rejected before creation", leases->reserve(second, first_key, excluded, &out, &replayed) == FASTFS_STATUS_ALREADY_EXISTS && !exists(mounts + L"\\" + hex(second)));
    fastfs_status_t concurrent[2]{}; bool replay[2]{}; CarrierLeafLeaseSnapshot snapshots[2];
    std::thread a([&] { concurrent[0] = leases->reserve(second, second_key, excluded, &snapshots[0], &replay[0]); });
    std::thread b([&] { concurrent[1] = leases->reserve(second, second_key, excluded, &snapshots[1], &replay[1]); });
    a.join(); b.join();
    check("same key concurrent calls serialize one creation", concurrent[0] == FASTFS_STATUS_OK && concurrent[1] == FASTFS_STATUS_OK && replay[0] != replay[1] && snapshots[0].binding == snapshots[1].binding && leases->size() == 2);
    const auto third = id(); const auto third_key = key(); const auto third_path = mounts + L"\\" + hex(third);
    check("capacity checked before directory creation", leases->reserve(third, third_key, excluded, &out, &replayed) == FASTFS_STATUS_BUSY && !exists(third_path));
    check("live local broker/full chain revalidation", leases->revalidate(first, first_key) == FASTFS_STATUS_OK);
    {
        auto orphan_leases = ManagerCarrierLeafLeases::fixture(user, session());
        const auto orphan = id(); const auto orphan_key = key(); const auto orphan_path = mounts + L"\\" + hex(orphan);
        check("unrecorded nonempty fixture created", fixture_create_directory(orphan_path, user.user_sid_text) && fixture_write_new(orphan_path + L"\\sentinel", user.user_sid_text, {1, 2, 3}));
        const auto before = security_text(orphan_path);
        check("existing leaf never adopted or repaired", orphan_leases->reserve(orphan, orphan_key, excluded, &out, &replayed) == FASTFS_STATUS_ALREADY_EXISTS && !orphan_leases->size() && before == security_text(orphan_path) && exists(orphan_path + L"\\sentinel"));
        const auto interrupted = id(); const auto interrupted_key = key(); const auto interrupted_path = mounts + L"\\" + hex(interrupted);
        orphan_leases->fixture_stop_after_create_once();
        check("failure after atomic creation retains unrecorded leaf", orphan_leases->reserve(interrupted, interrupted_key, excluded, &out, &replayed) == FASTFS_STATUS_IO && exists(interrupted_path) && !orphan_leases->size() && out.binding.leaf_path.empty());
        check("interrupted retry refuses adoption", orphan_leases->reserve(interrupted, interrupted_key, excluded, &out, &replayed) == FASTFS_STATUS_ALREADY_EXISTS && !orphan_leases->size());
        std::printf("ORPHAN_LEAF=%ls\nINTERRUPTED_LEAF=%ls\n", orphan_path.c_str(), interrupted_path.c_str());
    }
    check("leaf policy mutation restricted to new fixture", weaken_fixture_acl(first_path, user.user_sid_text));
    check("leaf ACL drift refuses validation and keeps occupancy", leases->revalidate(first, first_key) == FASTFS_STATUS_BUSY && leases->size() == 2);
    check("leaf ACL drift refuses replay with cleared output", leases->reserve(first, first_key, excluded, &out, &replayed) == FASTFS_STATUS_BUSY && !replayed && out.binding.leaf_path.empty());
    check("failed lease still pinned and diagnostic snapshot retained", denied(first_path, DELETE) && leases->snapshot(first, first_key, &out) == FASTFS_STATUS_OK && out.binding == original.binding);
    check("parent policy mutation restricted to new fixture", weaken_fixture_acl(mounts, user.user_sid_text));
    check("parent drift invalidates other leaf through owned broker", leases->revalidate(second, second_key) == FASTFS_STATUS_BUSY && leases->size() == 2);
    check("invalidated broker cannot create a new leaf", leases->reserve(third, third_key, excluded, &out, &replayed) == FASTFS_STATUS_ACCESS_DENIED && !exists(third_path));
    leases.reset();
    check("destruction retains directories and sentinels", exists(first_path) && exists(mounts + L"\\" + hex(second)));
    CloseHandle(self); server.stop(); lifecycle.request_stop(); lifecycle.finish();
    std::printf("RESULT %u PASS / %u FAIL\n", passed, failed); return failed ? 1 : 0;
}
