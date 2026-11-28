#include "runtime/service/registered_source_read.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <bcrypt.h>
#include <winternl.h>
#include <new>
#include <type_traits>

using namespace fastfs::service;
using namespace fastfs::test::peer_capture_fixture;
static_assert(!std::is_default_constructible_v<RegisteredSourceRead>);
static_assert(!std::is_copy_constructible_v<RegisteredSourceRead>);
static_assert(!std::is_constructible_v<RegisteredSourceRead, CapturedSourceRead, RegistrationLease>);

namespace {
unsigned passes = 0, failures = 0, source_opens = 0;
std::wstring work, watched_root, watched_source;
bool fail_random = false, throw_duplicate = false, saw_authorization = false;
bool deny_primary_query = false, mismatch_primary = false, primary_fault_seen = false;
HANDLE watched_primary = nullptr;
HANDLE strong_source = nullptr, failed_pin = nullptr;
LUID authorization_token{};
enum class Hook { none, before_source, after_source, after_revert, during_use };
Hook hook = Hook::none;
ServiceSecurityRegistry *hook_registry = nullptr;
RegistrationLease hook_lease;
bool hook_ran = false, hook_ok = false;
RegistrationLease *mutate_lease = nullptr;
SecurityId *mutate_id = nullptr;

void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    value ? ++passes : ++failures;
}
bool no_token()
{
    Handle token;
    return !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) && GetLastError() == ERROR_NO_TOKEN;
}
bool closed(HANDLE value)
{
    DWORD flags = 0;
    return !GetHandleInformation(value, &flags) && GetLastError() == ERROR_INVALID_HANDLE;
}
bool access_is(HANDLE value, DWORD access)
{
    using Query = NTSTATUS (NTAPI *)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    const auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
    PUBLIC_OBJECT_BASIC_INFORMATION info{};
    ULONG bytes = 0;
    return query && query(value, ObjectBasicInformation, &info, sizeof(info), &bytes) >= 0 && info.GrantedAccess == access;
}
bool stats(HANDLE token, TOKEN_STATISTICS &value)
{
    DWORD bytes = 0;
    return GetTokenInformation(token, TokenStatistics, &value, sizeof(value), &bytes) && bytes == sizeof(value);
}
bool stage(const ServicePeerCaptureFailure &failure, const char *name)
{
    return failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, name) == 0;
}
SecurityId id(uint8_t byte) { SecurityId value{}; value[0] = byte; return value; }
RegistrationLease register_peer(ServiceSecurityRegistry &registry, const PeerIdentity &peer, SecurityId manager = id(1))
{
    RegistrationChallenge challenge;
    RegistrationLease lease;
    must(registry.begin_registration(manager, RegistrationRole::Manager, peer, &challenge), "begin only in-memory Fixture registration");
    must(registry.complete_registration(challenge, peer, &lease), "complete only in-memory Fixture registration");
    return lease;
}
void owned(const std::wstring &path)
{
    must(path.rfind(work + L"\\fa0730-", 0) == 0 && path.find(L"..") == std::wstring::npos,
         "mutation limited to new root under named test directory");
}
void file(const std::wstring &path)
{
    owned(path);
    Handle handle{CreateFileW(path.c_str(), FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(handle.value != INVALID_HANDLE_VALUE, "CREATE_NEW synthetic source only");
    const char bytes[] = "FA07.31 synthetic source";
    DWORD count = 0;
    must(WriteFile(handle.value, bytes, sizeof(bytes), &count, nullptr) && count == sizeof(bytes), "write only new source");
}
void rename_owned(const std::wstring &from, const std::wstring &to)
{
    owned(from); owned(to);
    must(GetFileAttributesW(from.c_str()) != INVALID_FILE_ATTRIBUTES &&
         GetFileAttributesW(to.c_str()) == INVALID_FILE_ATTRIBUTES, "verify exact rename source and absent target");
    must(MoveFileW(from.c_str(), to.c_str()), "rename new Fixture object without replacement");
}
void arm(Hook point, ServiceSecurityRegistry &registry, const RegistrationLease &lease)
{
    hook = point; hook_registry = &registry; hook_lease = lease; hook_ran = hook_ok = false;
}
void revoke()
{
    hook = Hook::none;
    hook_ran = true;
    hook_ok = hook_registry && hook_registry->rollback_registration(hook_lease);
}
struct Pins {
    HANDLE token, process, root, source;
    explicit Pins(const RegisteredSourceRead &value) : token(value.query_token()), process(value.process_handle()),
        root(value.root_metadata_pin()), source(value.source_metadata_pin()) {}
    bool all_closed() const { return closed(token) && closed(process) && closed(root) && closed(source); }
};
} // namespace

#ifdef FASTFS_TEST_WRAP_REGISTERED_SOURCE
// 仅本 EXE 的导入引用，正常路径转发真实 OS；无 DLL/系统补丁。
extern "C" {
NTSTATUS WINAPI __real_BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);
NTSTATUS WINAPI __wrap_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, PUCHAR buffer, ULONG size, ULONG flags)
{
    if (fail_random) return static_cast<NTSTATUS>(0xC0000001L);
    return __real_BCryptGenRandom(algorithm, buffer, size, flags);
}
}
namespace {
BOOL WINAPI wrapped_process_token(HANDLE process, DWORD access, PHANDLE token)
{
    using Function = decltype(&OpenProcessToken);
    static const auto real = reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "OpenProcessToken"));
    if (deny_primary_query && !no_token()) { primary_fault_seen = true; SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    const BOOL result = real(process, access, token);
    const DWORD error = GetLastError();
    if (result && mismatch_primary && !no_token()) watched_primary = *token;
    SetLastError(error);
    return result;
}
BOOL WINAPI wrapped_token_info(HANDLE token, TOKEN_INFORMATION_CLASS kind, LPVOID buffer, DWORD size, PDWORD returned)
{
    using Function = decltype(&GetTokenInformation);
    static const auto real = reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "GetTokenInformation"));
    const BOOL result = real(token, kind, buffer, size, returned);
    if (result && mismatch_primary && token == watched_primary && kind == TokenSessionId && size == sizeof(DWORD)) {
        ++*static_cast<DWORD *>(buffer); primary_fault_seen = true;
    }
    return result;
}
HANDLE WINAPI wrapped_create(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
    DWORD disposition, DWORD flags, HANDLE template_file)
{
    using Function = decltype(&CreateFileW);
    static const auto real = reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CreateFileW"));
    HANDLE result = real(name, access, share, sa, disposition, flags, template_file);
    const DWORD error = GetLastError();
    if (!watched_source.empty() && watched_source == name && access == FILE_GENERIC_READ) {
        ++source_opens;
        strong_source = result;
        Handle token;
        TOKEN_STATISTICS observed{};
        saw_authorization = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) &&
            stats(token.value, observed) && observed.ImpersonationLevel >= SecurityImpersonation;
        authorization_token = observed.TokenId;
        if (mutate_lease) { *mutate_lease = {}; *mutate_id = {}; mutate_lease = nullptr; mutate_id = nullptr; }
        if (hook == Hook::after_source) revoke();
    } else if (hook == Hook::before_source && watched_root == name && access == (READ_CONTROL | FILE_READ_ATTRIBUTES) && !no_token()) {
        revoke();
    } else if (hook == Hook::during_use && watched_source == name && access == (READ_CONTROL | FILE_READ_ATTRIBUTES) && no_token()) {
        revoke();
    }
    SetLastError(error);
    return result;
}
BOOL WINAPI wrapped_revert()
{
    using Function = decltype(&RevertToSelf);
    static const auto real = reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "RevertToSelf"));
    const BOOL result = real();
    const DWORD error = GetLastError();
    if (result && hook == Hook::after_revert) revoke();
    SetLastError(error);
    return result;
}
BOOL WINAPI wrapped_duplicate(HANDLE source_process, HANDLE source, HANDLE target_process, LPHANDLE target,
    DWORD access, BOOL inherit, DWORD options)
{
    using Function = decltype(&DuplicateHandle);
    static const auto real = reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "DuplicateHandle"));
    const BOOL result = real(source_process, source, target_process, target, access, inherit, options);
    if (result && throw_duplicate && source == strong_source && access == (READ_CONTROL | FILE_READ_ATTRIBUTES)) {
        failed_pin = *target;
        throw std::bad_alloc(); // 目标 pin 已由窗口接管后再抛出。
    }
    return result;
}
}
extern "C" {
decltype(&CreateFileW) __wrap___imp_CreateFileW = wrapped_create;
decltype(&RevertToSelf) __wrap___imp_RevertToSelf = wrapped_revert;
decltype(&DuplicateHandle) __wrap___imp_DuplicateHandle = wrapped_duplicate;
decltype(&OpenProcessToken) __wrap___imp_OpenProcessToken = wrapped_process_token;
decltype(&GetTokenInformation) __wrap___imp_GetTokenInformation = wrapped_token_info;
}
#endif

namespace {
void run()
{
    wchar_t cwd[32768]{};
    const DWORD size = GetCurrentDirectoryW(32768, cwd);
    must(size && size < 32768, "current directory");
    work.assign(cwd, size);
    must(work.find(L"\\test-work\\test_fastfs_registered_source_read") != std::wstring::npos,
         "run only named CTest working directory");
    check(no_token(), "entry has no thread token");
    auto root = create_source_read_fixture_root(work, {true});
    must(root != nullptr, "create only unique fresh Fixture root");
    watched_root = root->path();
    watched_source = watched_root + L"\\source.bin";
    std::printf("FIXTURE_ROOT %ls\n", watched_root.c_str());
    file(watched_source);
    Fixture fixture(L"fa0731");
    fixture.start(L"hold");
    PeerIdentity actual;
    must(capture_process_identity_from_handle(fixture.child.value, &actual), "independent actual child HANDLE identity");
    auto registry = std::make_shared<ServiceSecurityRegistry>();
    RegistrationLease lease = register_peer(*registry, actual);
    SecurityId manager = lease.stable_id;
    uint64_t epoch = lease.service_epoch;
    ServicePeerCaptureFailure failure;
    const auto capture = [&]() { return capture_registered_source_read(fixture.server.value, *root, L"source.bin",
        registry, lease, manager, epoch, {true}, &failure); };
    const auto rejected = [&](const std::shared_ptr<const ServiceSecurityRegistry> &r, const RegistrationLease &l,
                              SecurityId m, uint64_t e, const char *expected) {
        const unsigned before = source_opens;
        auto value = capture_registered_source_read(fixture.server.value, *root, L"source.bin", r, l, m, e, {true}, &failure);
        if (value || !stage(failure, expected)) std::printf("REJECTION_STAGE %s %lu expected %s\n", failure.stage, failure.error, expected);
        return !value && stage(failure, expected) && source_opens == before && no_token();
    };
    check(!capture_registered_source_read(nullptr, *root, L"source.bin", registry, lease, manager, epoch, {}, &failure) &&
          stage(failure, "disabled") && source_opens == 0, "default off rejects before pipe and source IO");
    check(rejected({}, lease, manager, epoch, "registered-source-input"), "missing original registry rejects before source IO");
    check(rejected(registry, {}, manager, epoch, "manager-lease"), "empty lease rejects before source IO");
    auto changed = lease; changed.role = RegistrationRole::Worker;
    check(rejected(registry, changed, manager, epoch, "manager-lease"), "Worker role rejects before source IO");
    changed = lease; changed.previous_registration_token = id(5);
    check(rejected(registry, changed, manager, epoch, "manager-lease"), "reconnect token rejects before source IO");
    check(rejected(registry, lease, {}, epoch, "manager-id"), "zero expected manager rejects before source IO");
    check(rejected(registry, lease, id(9), epoch, "manager-id"), "wrong expected manager rejects before source IO");
    check(rejected(registry, lease, manager, 0, "expected-epoch"), "zero epoch rejects before source IO");
    const uint64_t other_epoch = epoch == 1 ? 2 : 1;
    check(rejected(registry, lease, manager, other_epoch, "expected-epoch"), "wrong expected epoch rejects before source IO");
    changed = lease; changed.service_epoch = other_epoch;
    check(rejected(registry, changed, manager, other_epoch, "source-registration-before"), "forged matching input epochs checked against original registry before source IO");
    changed = lease; changed.registration_token[0] ^= 0x80;
    check(rejected(registry, changed, manager, epoch, "source-registration-before"), "forged token rejects before source IO");
    changed = lease; changed.stable_id = id(6);
    check(rejected(registry, changed, changed.stable_id, epoch, "source-registration-before"), "unknown stable id rejects before source IO");
    auto foreign = std::make_shared<ServiceSecurityRegistry>();
    const auto foreign_lease = register_peer(*foreign, actual);
    check(rejected(foreign, lease, manager, epoch, "source-registration-before"), "foreign registry cannot validate original lease before source IO");
    check(rejected(registry, foreign_lease, manager, foreign_lease.service_epoch, "source-registration-before"), "foreign lease cannot validate original registry before source IO");
    const auto peer_reject = [&](PeerIdentity wrong, const char *name) {
        auto l = lease; l.peer = std::move(wrong);
        check(rejected(registry, l, manager, epoch, "source-registration-before"), name);
    };
    auto wrong = actual; ++wrong.process_id; peer_reject(wrong, "wrong PID rejects before source IO");
    wrong = actual; ++wrong.process_creation_time; peer_reject(wrong, "wrong creation time rejects before source IO");
    wrong = actual; wrong.image_path += L".wrong"; peer_reject(wrong, "wrong image rejects before source IO");
    wrong = actual; wrong.user_sid.back() ^= 1; peer_reject(wrong, "wrong user SID rejects before source IO");
    wrong = actual; wrong.logon_sid.back() ^= 1; peer_reject(wrong, "wrong logon SID rejects before source IO");
    wrong = actual; wrong.logon_session.LowPart ^= 1; peer_reject(wrong, "wrong authentication LUID rejects before source IO");
    wrong = actual; ++wrong.session_id; peer_reject(wrong, "wrong session rejects before source IO");
    wrong = actual; ++wrong.integrity_rid; peer_reject(wrong, "wrong integrity rejects before source IO");
    Fixture other(L"fa0731"); other.start(L"hold");
    PeerIdentity other_actual;
    must(capture_process_identity_from_handle(other.child.value, &other_actual), "other actual child identity");
    const auto other_lease = register_peer(*registry, other_actual, id(7));
    check(rejected(registry, other_lease, other_lease.stable_id, epoch, "source-registration-before"), "valid other-process registration cannot authorize original pipe source IO");
    check(other.finish(), "other owned child exits normally");

    primary_fault_seen = false; deny_primary_query = true;
    const bool denied_primary = rejected(registry, lease, manager, epoch, "source-process-fields");
    deny_primary_query = false;
    check(denied_primary && primary_fault_seen, "original primary-token query denial rejects before source IO");
    primary_fault_seen = false; mismatch_primary = true;
    const bool wrong_primary = rejected(registry, lease, manager, epoch, "source-process-fields");
    mismatch_primary = false; watched_primary = nullptr;
    check(wrong_primary && primary_fault_seen, "pipe and original primary-token security-domain mismatch rejects before source IO");

    auto captured = capture();
    if (!captured) std::printf("CAPTURE_FAILURE %s %lu\n", failure.stage, failure.error);
    must(captured != nullptr, "positive original pipe registration and source");
    check(failure.error == ERROR_SUCCESS && std::strcmp(failure.stage, "registered-source-captured") == 0 && source_opens == 1,
          "same-call registered capture opens source exactly once");
    TOKEN_STATISTICS token{};
    check(saw_authorization && stats(captured->query_token(), token) && token.TokenId.LowPart == authorization_token.LowPart &&
          token.TokenId.HighPart == authorization_token.HighPart, "source authorization and retained query token are identical");
    check(identity_matches_exact_peer(actual, captured->peer_identity()) && security_id_equal(manager, captured->manager_id()) &&
          captured->service_epoch() == epoch, "aggregate binds actual process and fixed manager epoch");
    check(access_is(captured->query_token(), TOKEN_QUERY) && access_is(captured->process_handle(), PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) &&
          access_is(captured->root_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES) &&
          access_is(captured->source_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES), "registered aggregate retains only exact four pin rights");
    check(closed(strong_source) && no_token() && captured->is_current(), "strong source closed and Service identity restored before delivery");
    const Pins original_pins(*captured);
    check(registry->rollback_registration(lease), "revoke only original in-memory registration");
    check(!captured->is_current(&failure) && stage(failure, "registered-source-invalidated") && original_pins.all_closed(),
          "registration revoke permanently invalidates and closes four pins");
    lease = register_peer(*registry, actual);
    check(!captured->is_current() && !captured->query_token() && !captured->source_metadata_pin(), "new token for same manager cannot revive old aggregate");
    captured.reset();

    for (const auto point : {Hook::before_source, Hook::after_source, Hook::after_revert}) {
        arm(point, *registry, lease);
        const unsigned before = source_opens;
        auto failed = capture();
        const char *expected = point == Hook::before_source ? "source-registration-before-open" :
            point == Hook::after_source ? "source-registration-after" : "source-final-recheck";
        check(!failed && hook_ran && hook_ok && stage(failure, expected) &&
              source_opens == before + (point == Hook::before_source ? 0 : 1),
              point == Hook::before_source ? "root-open revoke stops source IO" :
              point == Hook::after_source ? "source-open revoke rejected inside original window" : "post-revert revoke rejected before delivery");
        check(no_token() && (point == Hook::before_source || closed(strong_source)), "interleaved rejection restores identity and closes strong source");
        lease = register_peer(*registry, actual);
    }

    DWORD before_handles = 0, after_handles = 0;
    must(GetProcessHandleCount(GetCurrentProcess(), &before_handles), "handle count before registered exception");
    const auto before_owners = registry.use_count();
    throw_duplicate = true;
    auto failed = capture();
    throw_duplicate = false;
    must(GetProcessHandleCount(GetCurrentProcess(), &after_handles), "handle count after registered exception");
    check(!failed && stage(failure, "capture-exception") && closed(strong_source) && closed(failed_pin) && no_token(),
          "exception after source pin creation reverts original window and closes handles");
    check(before_handles == after_handles && registry.use_count() == before_owners, "registered exception leaks no handles or registry owners");

    const auto saved_lease = lease;
    const auto saved_manager = manager;
    mutate_lease = &lease; mutate_id = &manager;
    captured = capture();
    must(captured != nullptr, "immutable inputs copied before source IO");
    check(!lease.is_valid() && security_id_is_zero(manager) && security_id_equal(captured->manager_id(), saved_manager) &&
          captured->is_current(), "caller lease and id mutation during source IO cannot alter fixed aggregate");
    lease = saved_lease; manager = saved_manager;
    arm(Hook::during_use, *registry, lease);
    const Pins use_pins(*captured);
    check(!captured->is_current() && hook_ran && hook_ok && use_pins.all_closed(), "use-time final registration gate catches metadata-query revoke and closes pins");
    lease = register_peer(*registry, actual);
    check(!captured->is_current(), "use-time revoke remains permanent after replacement registration");
    captured.reset();

    captured = capture(); must(captured != nullptr, "capture before not-ready transition");
    const Pins ready_pins(*captured);
    fail_random = true;
    const bool restarted = registry->restart();
    fail_random = false;
    check(!restarted && registry->is_active(lease), "failed RNG restart preserves historical active lease");
    check(rejected(registry, lease, manager, epoch, "source-registration-before"), "not-ready registry rejects source IO despite legacy active record");
    check(!captured->is_current() && ready_pins.all_closed(), "not-ready transition invalidates retained registration aggregate");
    must(registry->restart(), "recover only own in-memory registry");
    epoch = registry->service_epoch(); lease = register_peer(*registry, actual);
    check(!captured->is_current(), "new registry epoch cannot revive rejected aggregate"); captured.reset();

    captured = capture(); must(captured != nullptr, "capture before successful epoch restart");
    const Pins epoch_pins(*captured);
    must(registry->restart(), "restart only own registry with successful RNG");
    check(!captured->is_current() && epoch_pins.all_closed(), "successful registry restart invalidates previously current aggregate");
    check(rejected(registry, lease, manager, epoch, "source-registration-before"), "previous epoch lease rejects source IO after successful restart");
    epoch = registry->service_epoch(); lease = register_peer(*registry, actual); captured.reset();

    RegistrationChallenge pending;
    must(registry->begin_registration(id(8), RegistrationRole::Manager, actual, &pending), "own pending registration");
    changed = lease; changed.stable_id = pending.stable_id;
    check(rejected(registry, changed, changed.stable_id, epoch, "source-registration-before"), "pending-only registration is refused before source IO");
    captured = capture(); must(captured != nullptr, "capture before source replacement");
    const Pins replace_pins(*captured);
    const auto saved_source = watched_root + L"\\saved.bin";
    rename_owned(watched_source, saved_source); file(watched_source);
    check(registry->is_manager_registration_current(lease, actual, epoch) && !captured->is_current() && replace_pins.all_closed(),
          "current registration cannot preserve replaced source identity");
    rename_owned(watched_source, watched_root + L"\\replacement.bin"); rename_owned(saved_source, watched_source);
    check(!captured->is_current(), "restored original source path cannot revive invalidated aggregate"); captured.reset();

    captured = capture(); must(captured != nullptr, "capture before original owners released");
    std::weak_ptr<const ServiceSecurityRegistry> retained = registry;
    registry.reset(); foreign.reset(); root.reset();
    check(!retained.expired() && captured->is_current(), "aggregate independently retains original registry and root pin");
    DisconnectNamedPipe(fixture.server.value); fixture.server.close();
    check(captured->is_current(), "closed request pipe does not revoke still-live exact registration and source");
    check(fixture.finish(), "original owned child exits normally");
    const Pins exit_pins(*captured);
    check(!captured->is_current() && exit_pins.all_closed(), "original process exit invalidates source registration aggregate and closes pins");
    captured.reset();
    check(retained.expired() && no_token(), "aggregate destruction releases final original registry owner and restores thread");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    if (argc != 1) return 2; // 未识别的 child 参数不得再次进入父测试。
    try { run(); } catch (const std::exception &error) { std::printf("FATAL %s\n", error.what()); ++failures; }
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
