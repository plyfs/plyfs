#include "runtime/service/temporary_owner_binding.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <bcrypt.h>
#include <winternl.h>
#include <type_traits>
#include <thread>

// MinGW 链接包装仅改本 EXE 的函数引用，正常路径仍调用真实系统 BCrypt。
#ifdef FASTFS_TEST_WRAP_BCRYPT
namespace { bool fail_random = false; }
extern "C" {
NTSTATUS WINAPI __real_BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);
NTSTATUS WINAPI __wrap_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, PUCHAR buffer, ULONG size, ULONG flags)
{
    if (fail_random) return static_cast<NTSTATUS>(0xC0000001L);
    return __real_BCryptGenRandom(algorithm, buffer, size, flags);
}
}
#endif

using namespace fastfs::service;
using namespace fastfs::test::peer_capture_fixture;
static_assert(!std::is_default_constructible_v<BoundTemporaryOwner>);
static_assert(!std::is_copy_constructible_v<BoundTemporaryOwner>);
static_assert(!std::is_move_constructible_v<BoundTemporaryOwner>);
static_assert(!std::is_constructible_v<BoundTemporaryOwner, fastfs_request_key, PeerIdentity, HANDLE>);
static_assert(!std::is_copy_constructible_v<TemporaryOwnerRegistry>);
static_assert(std::is_same_v<decltype(std::declval<const BoundTemporaryOwner &>().peer()),
                             const CapturedManagerPeer &>);

namespace {
unsigned passes = 0, failures = 0, skips = 0;
void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    value ? ++passes : ++failures;
}
bool closed(HANDLE value)
{
    DWORD flags = 0;
    return !GetHandleInformation(value, &flags) && GetLastError() == ERROR_INVALID_HANDLE;
}
bool access_is(HANDLE value, ACCESS_MASK expected)
{
    using Query = NTSTATUS (NTAPI *)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    const auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
    PUBLIC_OBJECT_BASIC_INFORMATION info{};
    ULONG size = 0;
    return query && query(value, ObjectBasicInformation, &info, sizeof(info), &size) >= 0 &&
           info.GrantedAccess == expected;
}
bool noninherit(HANDLE value)
{
    DWORD flags = HANDLE_FLAG_INHERIT;
    return GetHandleInformation(value, &flags) && (flags & HANDLE_FLAG_INHERIT) == 0;
}
SecurityId id(uint8_t byte) { SecurityId value{}; value[0] = byte; return value; }
fastfs_request_key key(unsigned number)
{
    fastfs_request_key result{};
    result.struct_size = sizeof(result);
    result.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&result.client_id);
    result.client_id.bytes[0] = 1;
    result.request_id = result.client_id;
    result.request_id.bytes[0] = static_cast<uint8_t>(number);
    result.request_id.bytes[1] = static_cast<uint8_t>(number >> 8);
    return result;
}
std::unique_ptr<CapturedManagerPeer> capture(Fixture &fixture)
{
    auto result = capture_manager_peer(fixture.server.value, {true});
    must(result != nullptr, "capture actual FA07.28 Fixture peer");
    return result;
}
RegistrationLease register_peer(ServiceSecurityRegistry &registry, SecurityId stable_id,
                                const PeerIdentity &peer, RegistrationRole role = RegistrationRole::Manager)
{
    RegistrationChallenge challenge;
    RegistrationLease lease;
    must(registry.begin_registration(stable_id, role, peer, &challenge), "begin Fixture registration");
    must(registry.complete_registration(challenge, peer, &lease), "complete Fixture registration");
    return lease;
}
std::unique_ptr<RegisteredManagerPeer> bind_peer(Fixture &fixture,
    const std::shared_ptr<ServiceSecurityRegistry> &registry, const RegistrationLease &lease)
{
    auto result = bind_manager_registration(capture(fixture), registry, lease, lease.stable_id,
                                            lease.service_epoch, {true});
    must(result != nullptr, "private Fixture registration binding");
    return result;
}
bool stage(const TemporaryOwnerBindingFailure &failure, const char *expected)
{
    return failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, expected) == 0;
}
void run()
{
    Fixture fixture{L"fa0728"};
    fixture.start(L"hold");
    auto registry = std::make_shared<ServiceSecurityRegistry>();
    const auto actual = capture(fixture)->identity();
    const auto lease = register_peer(*registry, id(1), actual);
    const auto epoch = lease.service_epoch;
    check(registry->is_manager_registration_current(lease, actual, epoch),
          "single-lock gate accepts ready active exact Manager registration");
    check(!registry->is_manager_registration_current(lease, actual, 0) &&
          !registry->is_manager_registration_current(lease, actual, epoch == 1 ? 2 : 1),
          "single-lock gate rejects zero and wrong expected epoch");
    auto altered = lease;
    altered.registration_token[0] ^= 0x80;
    check(!registry->is_manager_registration_current(altered, actual, epoch), "forged token rejected");
    altered = lease; altered.previous_registration_token = id(9);
    check(!registry->is_manager_registration_current(altered, actual, epoch), "Manager reconnect not admitted");
    const auto worker = register_peer(*registry, id(2), actual, RegistrationRole::Worker);
    check(!registry->is_manager_registration_current(worker, actual, epoch), "active Worker cannot pass Manager gate");
    altered = lease; altered.stable_id = id(3);
    check(!registry->is_manager_registration_current(altered, actual, epoch), "unknown Manager id rejected");
    RegistrationChallenge pending;
    must(registry->begin_registration(id(4), RegistrationRole::Manager, actual, &pending), "pending Fixture registration");
    altered.stable_id = pending.stable_id;
    check(!registry->is_manager_registration_current(altered, actual, epoch), "pending Manager cannot pass gate");
    const auto wrong_peer = [&](const PeerIdentity &wrong, const char *name) {
        auto changed_lease = lease;
        changed_lease.peer = wrong;
        check(!registry->is_manager_registration_current(lease, wrong, epoch) &&
              !registry->is_manager_registration_current(changed_lease, wrong, epoch), name);
    };
    auto wrong = actual; ++wrong.process_id; wrong_peer(wrong, "exact PID checked in record lease and expected peer");
    wrong = actual; ++wrong.process_creation_time; wrong_peer(wrong, "exact creation time checked");
    wrong = actual; wrong.image_path += L".other"; wrong_peer(wrong, "exact image checked");
    wrong = actual; wrong.user_sid.back() ^= 1; wrong_peer(wrong, "exact user SID checked");
    wrong = actual; wrong.logon_sid.back() ^= 1; wrong_peer(wrong, "exact logon SID checked");
    wrong = actual; wrong.logon_session.LowPart ^= 1; wrong_peer(wrong, "exact authentication LUID checked");
    wrong = actual; wrong.session_id ^= 1; wrong_peer(wrong, "exact session checked");
    wrong = actual; wrong.integrity_rid ^= 1; wrong_peer(wrong, "exact integrity checked");

    const auto request = key(1);
    TemporaryOwnerBindingFailure failure;
    TemporaryOwnerRegistry disabled;
    auto input = bind_peer(fixture, registry, lease);
    const HANDLE disabled_process = input->peer().process_handle(), disabled_token = input->peer().query_token();
    check(!disabled.bind(request, std::move(input), &failure) && stage(failure, "disabled"), "owner table default off");
    check(closed(disabled_process) && closed(disabled_token), "disabled table consumes and releases binding pins");
    TemporaryOwnerRegistry no_registry{{}, {true}};
    check(!no_registry.bind(request, bind_peer(fixture, registry, lease), &failure) && stage(failure, "owner-input"),
          "enabled table requires original Service registry instance");
    TemporaryOwnerRegistry owners{registry, {true}};
    check(!owners.bind(request, {}, &failure) && stage(failure, "owner-input"), "raw key cannot create opaque owner");
    check(!owners.bind({}, bind_peer(fixture, registry, lease), &failure) && stage(failure, "owner-input"), "invalid key rejected");
    auto bad_key = request; ++bad_key.struct_size;
    check(!owners.bind(bad_key, bind_peer(fixture, registry, lease), &failure), "noncanonical key size rejected");
    auto owner = owners.bind(request, bind_peer(fixture, registry, lease), &failure);
    must(owner != nullptr, "positive owner binding");
    check(failure.error == ERROR_SUCCESS && std::strcmp(failure.stage, "bound") == 0 &&
          fastfs_request_key_equal(&owner->request_key(), &request) && owner->manager_id() == lease.stable_id &&
          owner->service_epoch() == epoch, "owner fixes Service key original registration and epoch");
    check(owners.is_current(request, owner), "owner query rechecks synchronized registration and original pin");
    check(access_is(owner->peer().process_handle(), PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) &&
          access_is(owner->peer().query_token(), TOKEN_QUERY), "retained owner pins have exact query and wait rights");
    check(noninherit(owner->peer().process_handle()) && noninherit(owner->peer().query_token()), "owner pins noninheritable");
    input = bind_peer(fixture, registry, lease);
    const HANDLE redundant_process = input->peer().process_handle(), redundant_token = input->peer().query_token();
    auto replay = owners.bind(request, std::move(input), &failure);
    check(replay == owner && std::strcmp(failure.stage, "replayed") == 0, "exact replay returns original opaque owner");
    check(closed(redundant_process) && closed(redundant_token), "replay closes redundant capture instead of replacing original pins");
    const auto second_id = register_peer(*registry, id(5), actual);
    check(!owners.bind(request, bind_peer(fixture, registry, second_id), &failure) && stage(failure, "owner-conflict"),
          "same process different Manager id cannot transfer key");
    auto other_registry = std::make_shared<ServiceSecurityRegistry>();
    const auto other_lease = register_peer(*other_registry, lease.stable_id, actual);
    check(!owners.bind(request, bind_peer(fixture, other_registry, other_lease), &failure) && stage(failure, "owner-registry"),
          "different original registry cannot transfer key");
    check(!owners.bind(key(8), bind_peer(fixture, other_registry, other_lease), &failure) && stage(failure, "owner-registry"),
          "even new key cannot select a substitute registry");
    Fixture another{L"fa0728"};
    another.start();
    const auto another_identity = capture(another)->identity();
    const auto another_lease = register_peer(*registry, id(6), another_identity);
    check(identity_same_security_domain(actual, another_identity) &&
          !owners.bind(request, bind_peer(another, registry, another_lease), &failure) && stage(failure, "owner-conflict"),
          "same-user different live Manager process cannot transfer key");
    check(another.finish(), "second Fixture child exits normally");
    check(owners.is_current(request, owner), "conflicting callers do not revoke original owner");

    TemporaryOwnerRegistry foreign{registry, {true}};
    auto foreign_owner = foreign.bind(request, bind_peer(fixture, registry, lease));
    must(foreign_owner != nullptr, "separate Fixture owner table");
    check(!owners.is_current(request, foreign_owner, &failure) && stage(failure, "owner-unrecognized"),
          "same key and registration cannot forge original table capability");
    check(!owners.revoke(request, foreign_owner, &failure) && stage(failure, "owner-unrecognized"),
          "foreign capability cannot revoke original owner");
    auto other_key = request; other_key.client_id.bytes[0] ^= 0x40;
    check(!owners.is_current(other_key, owner) && !owners.revoke(other_key, owner), "client id participates in exact key");
    other_key = request; other_key.request_id.bytes[0] ^= 0x40;
    check(!owners.is_current(other_key, owner) && !owners.revoke(other_key, owner), "request id participates in exact key");
    check(!disabled.is_current(request, owner) && !disabled.revoke(request, owner), "default-off query and revoke reject");
    check(owners.is_current(request, owner), "failed revoke candidates preserve original owner");
    const HANDLE original_process = owner->peer().process_handle();
    check(owners.revoke(request, owner), "explicit revoke requires original key and capability");
    bool after_revoke = true;
    std::thread query([&] { after_revoke = owners.is_current(request, owner); });
    query.join();
    check(!after_revoke && !owners.is_current(request, replay), "all shared views reject after synchronized revoke returns");
    check(owners.revoke(request, owner), "exact revocation is idempotent");
    check(!owners.bind(request, bind_peer(fixture, registry, lease), &failure) && stage(failure, "owner-revoked"),
          "same registration cannot reactivate revoked key tombstone");
    check(!closed(original_process) && WaitForSingleObject(original_process, 0) == WAIT_TIMEOUT,
          "revocation retains original query pin without claiming handle release");

    const auto revoked_lease = register_peer(*registry, id(7), actual);
    auto registration_owner = owners.bind(key(2), bind_peer(fixture, registry, revoked_lease));
    must(registration_owner != nullptr, "registration revoke owner fixture");
    check(registry->rollback_registration(revoked_lease) && !owners.is_current(key(2), registration_owner),
          "registry rollback permanently invalidates owner");
    const auto replacement = register_peer(*registry, revoked_lease.stable_id, actual);
    check(!owners.bind(key(2), bind_peer(fixture, registry, replacement), &failure) && stage(failure, "owner-conflict"),
          "same peer new token cannot replace original owner");
    check(!owners.is_current(key(2), registration_owner), "re-registration cannot revive old owner");

#ifdef FASTFS_TEST_WRAP_BCRYPT
    const auto fault_lease = register_peer(*registry, id(8), actual);
    auto fault_owner = owners.bind(key(3), bind_peer(fixture, registry, fault_lease));
    auto before_fault = bind_peer(fixture, registry, fault_lease);
    must(fault_owner != nullptr, "ready failure owner fixture");
    fail_random = true;
    const bool restarted = registry->restart();
    fail_random = false;
    check(!restarted && !registry->ready() && registry->is_active(fault_lease),
          "RNG fault leaves historical active record while registry not ready");
    check(!registry->is_manager_registration_current(fault_lease, actual, epoch),
          "single-lock ready gate rejects surviving active record");
    check(!before_fault->is_current_synchronized(), "synchronized binding rejects registry not ready");
    check(!owners.is_current(key(3), fault_owner), "owner gate rejects registry not ready");
    check(!owners.bind(key(7), bind_peer(fixture, registry, fault_lease), &failure) &&
          stage(failure, "registration-not-current"), "owner creation independently rejects nonready registry");
    check(registry->restart(), "test-only RNG forwarding restored for successful restart");
    check(!before_fault->is_current_synchronized() && !owners.is_current(key(3), fault_owner),
          "ready recovery cannot revive invalidated bindings or owner");
#else
    ++skips;
    std::printf("SKIP RNG import wrapping requires MinGW\n");
#endif

    // 重启前后的 owner 不共享代次；旧 key 在本表生命周期内不再使用。
    const auto epoch_lease = register_peer(*registry, id(9), actual);
    auto epoch_owner = owners.bind(key(4), bind_peer(fixture, registry, epoch_lease));
    must(epoch_owner != nullptr, "epoch owner fixture");
    check(registry->restart() && !owners.is_current(key(4), epoch_owner), "epoch restart invalidates original owner");
    const auto new_epoch_lease = register_peer(*registry, epoch_lease.stable_id, actual);
    check(!owners.bind(key(4), bind_peer(fixture, registry, new_epoch_lease), &failure) && stage(failure, "owner-conflict"),
          "new epoch cannot reassign existing request key");
    auto live_owner = owners.bind(key(5), bind_peer(fixture, registry, new_epoch_lease));
    must(live_owner != nullptr, "fresh request in fresh epoch");

    {
        std::shared_ptr<const BoundTemporaryOwner> retained;
        HANDLE process = nullptr, token = nullptr;
        {
            TemporaryOwnerRegistry local{registry, {true}};
            retained = local.bind(key(6), bind_peer(fixture, registry, new_epoch_lease));
            must(retained != nullptr, "owner lifetime fixture");
            process = retained->peer().process_handle(); token = retained->peer().query_token();
        }
        check(!closed(process) && !closed(token), "read-only owner view retains pins after table destruction");
        check(!owners.is_current(key(6), retained), "retained view alone cannot authorize through another table");
        retained.reset();
        check(closed(process) && closed(token), "last owner reference releases both original pins");
    }
    {
        TemporaryOwnerRegistry full{registry, {true}};
        bool filled = true;
        std::shared_ptr<const BoundTemporaryOwner> first;
        for (unsigned index = 1; index <= 256; ++index) {
            auto entry = full.bind(key(index), bind_peer(fixture, registry, new_epoch_lease));
            filled = filled && entry != nullptr;
            if (index == 1) first = entry;
        }
        check(filled && first && full.is_current(key(1), first), "bounded table accepts 256 original owner entries");
        check(!full.bind(key(257), bind_peer(fixture, registry, new_epoch_lease), &failure) &&
              stage(failure, "owner-capacity"), "full table rejects new key and retains existing entries");
        check(full.revoke(key(1), first) &&
              !full.bind(key(257), bind_peer(fixture, registry, new_epoch_lease), &failure) &&
              stage(failure, "owner-capacity"), "revoked tombstone still consumes capacity");
    }

    must(DisconnectNamedPipe(fixture.server.value), "close only Fixture request pipe");
    fixture.server.close();
    check(owners.is_current(key(5), live_owner), "request pipe close alone does not revoke live original owner");
    check(fixture.finish(), "held Fixture child exits through release event");
    check(registry->is_manager_registration_current(new_epoch_lease, actual, new_epoch_lease.service_epoch),
          "registry alone does not prove original process alive");
    check(!owners.is_current(key(5), live_owner), "original process exit permanently invalidates owner");
    check(!owners.is_current(key(5), live_owner), "owner exit cannot be revived by surviving active record");
    Handle thread_token;
    const BOOL impersonating = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token.value);
    check(!impersonating && GetLastError() == ERROR_NO_TOKEN, "all paths preserve original thread identity");
}
}

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    try { run(); }
    catch (const std::exception &error) { check(false, error.what()); }
    std::printf("%u PASS / %u FAIL / %u SKIP\n", passes, failures, skips);
    return failures == 0 ? 0 : 1;
}
