#include "runtime/service/manager_registration_binding.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <type_traits>

using namespace fastfs::service;
using namespace fastfs::test::peer_capture_fixture;
static_assert(!std::is_default_constructible_v<RegisteredManagerPeer>);
static_assert(!std::is_copy_constructible_v<RegisteredManagerPeer>);
static_assert(!std::is_move_assignable_v<RegisteredManagerPeer>);
static_assert(!std::is_constructible_v<RegisteredManagerPeer, RegistrationLease>);
static_assert(!std::is_constructible_v<RegisteredManagerPeer, PeerIdentity, HANDLE, HANDLE>);
static_assert(std::is_same_v<decltype(std::declval<const RegisteredManagerPeer &>().peer()),
                             const CapturedManagerPeer &>);

namespace {
unsigned passes = 0, failures = 0;
void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    value ? ++passes : ++failures;
}
bool closed(HANDLE handle)
{
    DWORD flags = 0;
    return !GetHandleInformation(handle, &flags) && GetLastError() == ERROR_INVALID_HANDLE;
}
bool no_thread_token()
{
    Handle token;
    const BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value);
    return !opened && GetLastError() == ERROR_NO_TOKEN;
}
SecurityId id(uint8_t value) { SecurityId result{}; result[0] = value; return result; }
std::unique_ptr<CapturedManagerPeer> capture(Fixture &fixture)
{
    ServicePeerCaptureFailure failure;
    auto result = capture_manager_peer(fixture.server.value, {true}, &failure);
    if (!result) std::printf("CAPTURE_FAILURE %s %lu\n", failure.stage, failure.error);
    must(result != nullptr, "capture actual Fixture peer");
    return result;
}
RegistrationLease register_peer(ServiceSecurityRegistry &registry, const SecurityId &stable_id,
                                const PeerIdentity &peer, RegistrationRole role = RegistrationRole::Manager)
{
    RegistrationChallenge challenge;
    RegistrationLease lease;
    must(registry.begin_registration(stable_id, role, peer, &challenge), "begin Fixture registration");
    must(registry.complete_registration(challenge, peer, &lease), "complete Fixture registration");
    return lease;
}
bool rejected(Fixture &fixture, const std::shared_ptr<const ServiceSecurityRegistry> &registry,
              const RegistrationLease &lease, const SecurityId &manager_id, uint64_t epoch,
              const char *stage)
{
    auto peer = capture(fixture);
    const HANDLE process = peer->process_handle(), token = peer->query_token();
    ManagerRegistrationBindingFailure failure;
    auto result = bind_manager_registration(std::move(peer), registry, lease, manager_id,
                                            epoch, {true}, &failure);
    return !result && failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, stage) == 0 &&
           closed(process) && closed(token);
}
void run()
{
    check(no_thread_token(), "entry has no thread token");
    Fixture fixture{L"fa0727"};
    fixture.start(L"hold");
    auto registry = std::make_shared<ServiceSecurityRegistry>();
    must(registry->ready(), "fresh in-memory Fixture registry ready");
    auto original = capture(fixture);
    const PeerIdentity actual = original->identity();
    const SecurityId manager_id = id(1);
    const RegistrationLease lease = register_peer(*registry, manager_id, actual);
    const uint64_t epoch = registry->service_epoch();
    check(registry->is_active(lease), "actual Fixture Manager lease active");
    check(original->matches_live_identity(), "retained query token and original process identity revalidate");

    const HANDLE disabled_process = original->process_handle(), disabled_token = original->query_token();
    ManagerRegistrationBindingFailure failure;
    auto disabled = bind_manager_registration(std::move(original), registry, lease, manager_id, epoch, {}, &failure);
    check(!disabled && failure.error == ERROR_NOT_SUPPORTED && std::strcmp(failure.stage, "disabled") == 0,
          "default-off binding rejects");
    check(closed(disabled_process) && closed(disabled_token), "disabled binding consumes and closes capture");
    check(!bind_manager_registration({}, registry, lease, manager_id, epoch, {true}, &failure) &&
          std::strcmp(failure.stage, "binding-input") == 0, "missing opaque capture cannot be rebuilt from lease");
    check(rejected(fixture, {}, lease, manager_id, epoch, "binding-input"), "null registry rejects and closes capture");
    check(rejected(fixture, registry, {}, manager_id, epoch, "manager-lease"), "empty lease rejected");

    RegistrationLease changed = lease;
    changed.registration_token = {};
    check(rejected(fixture, registry, changed, manager_id, epoch, "manager-lease"), "zero registration token rejected");
    const auto worker = register_peer(*registry, id(2), actual, RegistrationRole::Worker);
    check(registry->is_active(worker) && rejected(fixture, registry, worker, worker.stable_id,
          epoch, "manager-lease"), "active Worker lease cannot bind as Manager");
    changed = lease;
    changed.previous_registration_token = id(3);
    check(rejected(fixture, registry, changed, manager_id, epoch, "manager-lease"), "invented Manager reconnect token rejected");
    check(rejected(fixture, registry, lease, {}, epoch, "manager-id"), "zero expected Manager id rejected");
    check(rejected(fixture, registry, lease, id(4), epoch, "manager-id"), "wrong expected Manager id rejected");
    check(rejected(fixture, registry, lease, manager_id, 0, "expected-epoch"), "zero expected epoch rejected");
    check(rejected(fixture, registry, lease, manager_id, epoch == 1 ? 2 : 1, "expected-epoch"),
          "wrong expected epoch rejected");
    changed = lease;
    changed.registration_token[0] ^= 0x80;
    check(rejected(fixture, registry, changed, manager_id, epoch, "registration-inactive"), "forged token checked against actual registry");
    changed = lease;
    changed.stable_id = id(5);
    check(rejected(fixture, registry, changed, changed.stable_id, epoch, "registration-inactive"), "unknown stable id rejected by actual registry");
    auto other_registry = std::make_shared<ServiceSecurityRegistry>();
    check(rejected(fixture, other_registry, lease, manager_id, epoch, "registry-epoch"),
          "lease cannot select a different registry instance");
    RegistrationChallenge pending;
    must(registry->begin_registration(id(6), RegistrationRole::Manager, actual, &pending), "begin pending-only fixture");
    changed = lease;
    changed.stable_id = pending.stable_id;
    check(rejected(fixture, registry, changed, changed.stable_id, epoch, "registration-inactive"), "pending record is not active proof");

    // 所有 POD 更改都只是负例输入；没有用这些字段构造 capture。
    const auto peer_reject = [&](const PeerIdentity &wrong, const char *name) {
        RegistrationLease altered = lease;
        altered.peer = wrong;
        check(rejected(fixture, registry, altered, manager_id, epoch, "exact-peer"), name);
    };
    PeerIdentity wrong = actual;
    wrong.process_id = GetCurrentProcessId();
    peer_reject(wrong, "changed peer PID rejected");
    wrong = actual; ++wrong.process_creation_time;
    peer_reject(wrong, "changed peer creation time rejected");
    wrong = actual; wrong.image_path += L".different";
    peer_reject(wrong, "changed peer image rejected");
    wrong = actual; wrong.user_sid.back() ^= 1;
    peer_reject(wrong, "changed peer user SID rejected");
    wrong = actual; wrong.logon_sid.back() ^= 1;
    peer_reject(wrong, "changed peer logon SID rejected");
    wrong = actual; wrong.logon_session.LowPart ^= 1;
    peer_reject(wrong, "changed peer authentication LUID rejected");
    wrong = actual; wrong.session_id ^= 1;
    peer_reject(wrong, "changed peer session rejected");
    wrong = actual; wrong.integrity_rid ^= 1;
    peer_reject(wrong, "changed peer integrity rejected");
    Fixture another{L"fa0727"};
    another.start();
    auto another_peer = capture(another);
    const auto another_lease = register_peer(*registry, id(7), another_peer->identity());
    check(identity_same_security_domain(actual, another_peer->identity()) &&
          rejected(fixture, registry, another_lease, another_lease.stable_id, epoch, "exact-peer"),
          "same-user same-logon different live process cannot substitute peer");
    check(another.finish(), "second Fixture child exits normally");
    another_peer.reset();

    auto binding = bind_manager_registration(capture(fixture), registry, lease, manager_id, epoch, {true}, &failure);
    must(binding != nullptr, "positive binding required");
    check(failure.error == ERROR_SUCCESS && std::strcmp(failure.stage, "bound") == 0 &&
          binding->manager_id() == manager_id && binding->service_epoch() == epoch,
          "private binding fixes actual capture Manager id and epoch");
    check(binding->is_current(&failure) && std::strcmp(failure.stage, "current") == 0,
          "use-time validation checks retained registry and original capture");
    changed = lease;
    auto immutable = bind_manager_registration(capture(fixture), registry, changed, manager_id, epoch, {true});
    must(immutable != nullptr, "immutable-input fixture binding");
    changed = {};
    check(immutable->is_current(), "mutating caller lease copy cannot replace bound registration");

    {
        auto local_registry = std::make_shared<ServiceSecurityRegistry>();
        const auto local_lease = register_peer(*local_registry, id(8), actual);
        std::weak_ptr<const ServiceSecurityRegistry> weak = local_registry;
        auto retained = bind_manager_registration(capture(fixture), local_registry, local_lease,
            local_lease.stable_id, local_lease.service_epoch, {true});
        must(retained != nullptr, "retained-registry lifetime binding");
        const HANDLE process = retained->peer().process_handle(), token = retained->peer().query_token();
        local_registry.reset();
        check(!weak.expired() && retained->is_current(), "binding retains original registry lifetime");
        retained.reset();
        check(weak.expired() && closed(process) && closed(token), "binding destruction releases registry and both capture handles");
    }

    check(registry->rollback_registration(lease), "test revokes active Manager registration");
    check(!binding->is_current(&failure) && std::strcmp(failure.stage, "registration-inactive") == 0,
          "existing binding observes registration revocation");
    const auto replacement = register_peer(*registry, manager_id, actual);
    check(replacement.registration_token != lease.registration_token, "new registration receives different token");
    check(!binding->is_current(&failure) && std::strcmp(failure.stage, "binding-invalidated") == 0,
          "observed failed binding stays invalid after same-peer re-registration");
    check(!immutable->is_current(), "unobserved old binding rejects replaced active token");
    check(rejected(fixture, registry, lease, manager_id, epoch, "registration-inactive"), "old lease cannot create a new binding after replacement");
    auto before_restart = bind_manager_registration(capture(fixture), registry, replacement, manager_id, epoch, {true});
    must(before_restart != nullptr, "replacement binding before restart");
    check(registry->restart() && registry->service_epoch() != epoch, "Fixture registry restart changes epoch");
    check(!before_restart->is_current(&failure) && std::strcmp(failure.stage, "registry-epoch") == 0,
          "existing binding rejects epoch change");
    check(rejected(fixture, registry, replacement, manager_id, epoch, "registry-epoch"), "old epoch lease cannot rebuild binding");
    const auto current_lease = register_peer(*registry, manager_id, actual);
    auto current = bind_manager_registration(capture(fixture), registry, current_lease,
        manager_id, current_lease.service_epoch, {true});
    must(current != nullptr, "fresh epoch binding requires fresh capture and registration");
    check(current->is_current(), "fresh actual capture and current registration bind after restart");
    must(DisconnectNamedPipe(fixture.server.value), "close request pipe without ending registration");
    fixture.server.close();
    check(WaitForSingleObject(fixture.child.value, 0) == WAIT_TIMEOUT && current->is_current(),
          "closed request pipe alone does not revoke live registered peer");
    check(fixture.finish(), "held Fixture child exits through explicit release event");
    check(!current->peer().matches_live_identity(), "capture live check rejects exited original process");
    check(!current->is_current(&failure) && std::strcmp(failure.stage, "capture-not-live") == 0,
          "active registry alone cannot authorize exited original process");
    check(!current->is_current(&failure) && std::strcmp(failure.stage, "binding-invalidated") == 0,
          "peer-exit rejection permanently invalidates binding");
    check(no_thread_token(), "all binding paths preserve original thread identity");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0)
        return child_main(argv[2], argv[3]);
    try { run(); }
    catch (const std::exception &error) { check(false, error.what()); }
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures == 0 ? 0 : 1;
}
