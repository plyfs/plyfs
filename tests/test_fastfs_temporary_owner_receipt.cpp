#include "runtime/service/temporary_owner_binding.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <array>
#include <atomic>
#include <new>
#include <thread>
#include <type_traits>

using namespace fastfs::service;
using namespace fastfs::test::peer_capture_fixture;
using Receipt = TemporaryOwnerBindReceipt;
using Kind = TemporaryOwnerBindDisposition;
static_assert(!std::is_default_constructible_v<Receipt>);
static_assert(!std::is_copy_constructible_v<Receipt> && !std::is_move_constructible_v<Receipt>);
static_assert(!std::is_constructible_v<Receipt, std::shared_ptr<const BoundTemporaryOwner>, Kind>);
static_assert(std::is_same_v<decltype(std::declval<const Receipt &>().owner()),
                             const std::shared_ptr<const BoundTemporaryOwner> &>);

namespace {
unsigned passes = 0, failures = 0, skips = 0;
bool trace_allocations = false, injected = false;
size_t allocation_count = 0, fail_at = 0;
std::array<size_t, 128> allocation_sizes{};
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
bool no_token()
{
    Handle token;
    return !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) && GetLastError() == ERROR_NO_TOKEN;
}
bool stage(const TemporaryOwnerBindingFailure &failure, const char *name)
{
    return failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, name) == 0;
}
SecurityId id(uint8_t byte) { SecurityId value{}; value[0] = byte; return value; }
fastfs_request_key key(unsigned number)
{
    fastfs_request_key result{};
    result.struct_size = sizeof(result); result.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&result.client_id); result.client_id.bytes[0] = 1;
    result.request_id = result.client_id;
    result.request_id.bytes[0] = uint8_t(number); result.request_id.bytes[1] = uint8_t(number >> 8);
    return result;
}
RegistrationLease register_peer(ServiceSecurityRegistry &registry, const PeerIdentity &peer, SecurityId manager = id(1))
{
    RegistrationChallenge challenge;
    RegistrationLease lease;
    must(registry.begin_registration(manager, RegistrationRole::Manager, peer, &challenge), "begin only Fixture memory registration");
    must(registry.complete_registration(challenge, peer, &lease), "complete only Fixture memory registration");
    return lease;
}
std::unique_ptr<RegisteredManagerPeer> binding(Fixture &fixture,
    const std::shared_ptr<ServiceSecurityRegistry> &registry, const RegistrationLease &lease)
{
    auto capture = capture_manager_peer(fixture.server.value, {true});
    must(capture != nullptr, "capture actual original Fixture pipe peer");
    auto result = bind_manager_registration(std::move(capture), registry, lease, lease.stable_id, lease.service_epoch, {true});
    must(result != nullptr, "bind actual Fixture Manager registration");
    return result;
}
struct Pins {
    HANDLE process, token;
    explicit Pins(const RegisteredManagerPeer &value) : process(value.peer().process_handle()), token(value.peer().query_token()) {}
    explicit Pins(const BoundTemporaryOwner &value) : process(value.peer().process_handle()), token(value.peer().query_token()) {}
    bool all_closed() const { return closed(process) && closed(token); }
    bool both_live() const { return !closed(process) && !closed(token); }
};
struct TableStorage {
    alignas(TemporaryOwnerRegistry) unsigned char bytes[sizeof(TemporaryOwnerRegistry)];
    TemporaryOwnerRegistry *table = nullptr;
    ~TableStorage() { destroy(); }
    void destroy() { if (table) { auto *old = table; table = nullptr; old->~TemporaryOwnerRegistry(); } }
    void create(const std::shared_ptr<ServiceSecurityRegistry> &registry) {
        must(table == nullptr, "reuse only destroyed test table storage");
        table = new (bytes) TemporaryOwnerRegistry(registry, {true});
    }
};
void arm_allocations(size_t target = 0)
{
    allocation_count = 0; allocation_sizes.fill(0); injected = false; fail_at = target; trace_allocations = true;
}
} // namespace

#ifdef FASTFS_TEST_WRAP_OWNER_ALLOCATION
// 只包装本 EXE 的 C++ new 引用；正常分配仍转发运行库，无候选测试回调。
extern "C" void *__real__Znwy(size_t size);
extern "C" void *__wrap__Znwy(size_t size)
{
    if (trace_allocations) {
        ++allocation_count;
        if (allocation_count <= allocation_sizes.size()) allocation_sizes[allocation_count - 1] = size;
        if (fail_at && allocation_count == fail_at) { injected = true; throw std::bad_alloc(); }
    }
    return __real__Znwy(size);
}
#endif

namespace {
void run()
{
    check(no_token(), "entry has no impersonation token");
    Fixture fixture(L"fa0732"); fixture.start(L"hold");
    PeerIdentity actual;
    must(capture_process_identity_from_handle(fixture.child.value, &actual), "independent actual child HANDLE identity");
    auto registry = std::make_shared<ServiceSecurityRegistry>();
    auto lease = register_peer(*registry, actual);
    TemporaryOwnerBindingFailure failure;
    TemporaryOwnerRegistry disabled;
    auto input = binding(fixture, registry, lease);
    const Pins disabled_pins(*input);
    check(!disabled.bind_with_receipt(key(1), std::move(input), &failure) && stage(failure, "disabled") && disabled_pins.all_closed(),
          "default-off receipt bind consumes input and closes pins");
    TemporaryOwnerRegistry owners(registry, {true});
    check(!owners.bind_with_receipt(key(1), {}, &failure) && stage(failure, "owner-input"), "missing private binding yields no receipt");
    input = binding(fixture, registry, lease);
    const Pins invalid_pins(*input);
    auto bad_key = key(1); ++bad_key.struct_size;
    check(!owners.bind_with_receipt(bad_key, std::move(input), &failure) && stage(failure, "owner-input") && invalid_pins.all_closed(),
          "noncanonical key yields no partial receipt and closes input");
    auto request = key(1);
    auto created = owners.bind_with_receipt(request, binding(fixture, registry, lease), &failure);
    must(created != nullptr, "positive Created receipt");
    auto owner = created->owner();
    const Pins original_pins(*owner);
    check(created->disposition() == Kind::Created && failure.error == ERROR_SUCCESS &&
          fastfs_request_key_equal(&created->request_key(), &request) && owners.is_current(request, owner),
          "Created receipt fixes original table member key and capability");
    request.request_id.bytes[0] ^= 0x40;
    check(fastfs_request_key_equal(&created->request_key(), &owner->request_key()) && owners.is_current(key(1), owner),
          "mutating caller key cannot reconfigure receipt");
    input = binding(fixture, registry, lease);
    const Pins replay_input(*input);
    auto replayed = owners.bind_with_receipt(key(1), std::move(input), nullptr);
    must(replayed != nullptr, "positive Replayed receipt without diagnostic output");
    check(replayed->disposition() == Kind::Replayed && replayed->owner() == owner && original_pins.both_live(),
          "Replayed receipt retains exact original owner and pins");
    check(replay_input.all_closed(), "receipt replay closes redundant capture pins");
    failure = {ERROR_SUCCESS, "bound"};
    check(!owners.compensate_created(*replayed, &failure) && stage(failure, "receipt-replayed") && owners.is_current(key(1), owner),
          "forged diagnostic stage cannot grant compensation to replay receipt");
    check(!disabled.compensate_created(*created, &failure) && stage(failure, "disabled"), "compensation respects default-off table");
    TemporaryOwnerRegistry foreign(registry, {true});
    auto foreign_receipt = foreign.bind_with_receipt(key(1), binding(fixture, registry, lease));
    must(foreign_receipt != nullptr, "same key and registration in different original table");
    check(!owners.compensate_created(*foreign_receipt, &failure) && stage(failure, "receipt-unrecognized") &&
          owners.is_current(key(1), owner), "foreign table receipt cannot compensate original table");
    check(!foreign.compensate_created(*created) && foreign.is_current(key(1), foreign_receipt->owner()),
          "original receipt cannot compensate another table even with same key and peer");
    check(owners.compensate_created(*created, &failure) && failure.error == ERROR_SUCCESS,
          "Created receipt authorizes exact original owner compensation");
    check(!owners.is_current(key(1), owner) && !owners.is_current(key(1), replayed->owner()), "compensation invalidates all original shared views");
    check(owners.compensate_created(*created) && original_pins.both_live(), "Created compensation idempotently retains tombstone and original pins");
    check(!owners.bind_with_receipt(key(1), binding(fixture, registry, lease), &failure) && stage(failure, "owner-revoked"),
          "compensated key cannot be recreated or replayed");
    check(foreign.is_current(key(1), foreign_receipt->owner()), "compensation preserves independent table owner");

    auto legacy_owner = owners.bind(key(2), binding(fixture, registry, lease));
    must(legacy_owner != nullptr, "existing bind remains usable");
    auto legacy_replay = owners.bind_with_receipt(key(2), binding(fixture, registry, lease));
    must(legacy_replay != nullptr, "typed replay of legacy entry");
    check(legacy_replay->disposition() == Kind::Replayed && legacy_replay->owner() == legacy_owner &&
          !owners.compensate_created(*legacy_replay) && owners.is_current(key(2), legacy_owner), "legacy entry replay never gains Created compensation");
    check(owners.revoke(key(2), legacy_replay->owner()) && !owners.is_current(key(2), legacy_owner),
          "existing explicit key-capability revoke preserves its own authorization behavior");
    auto disposable = owners.bind_with_receipt(key(3), binding(fixture, registry, lease));
    must(disposable != nullptr, "receipt destruction fixture");
    auto disposable_owner = disposable->owner(); disposable.reset();
    check(owners.is_current(key(3), disposable_owner), "receipt destruction alone does not compensate original owner");
    auto explicitly_revoked = owners.bind_with_receipt(key(9), binding(fixture, registry, lease));
    must(explicitly_revoked != nullptr, "Created receipt before explicit revoke");
    const Pins revoked_pins(*explicitly_revoked->owner());
    check(owners.revoke(key(9), explicitly_revoked->owner()) && owners.compensate_created(*explicitly_revoked) &&
          !owners.is_current(key(9), explicitly_revoked->owner()) && revoked_pins.both_live(),
          "Created compensation after explicit revoke is idempotent and retains pins");

    {
        TableStorage storage; storage.create(registry);
        auto retained = storage.table->bind_with_receipt(key(4), binding(fixture, registry, lease));
        must(retained != nullptr, "retained receipt before table destruction");
        const Pins retained_pins(*retained->owner());
        const void *address = storage.table;
        storage.destroy();
        check(retained_pins.both_live(), "receipt retains original owner pins after table destruction");
        storage.create(registry);
        auto new_receipt = storage.table->bind_with_receipt(key(4), binding(fixture, registry, lease));
        must(new_receipt != nullptr, "new table at identical storage address");
        check(address == storage.table && new_receipt->owner() != retained->owner() &&
              !storage.table->compensate_created(*retained, &failure) && stage(failure, "receipt-unrecognized") &&
              storage.table->is_current(key(4), new_receipt->owner()), "table address reuse cannot authenticate old receipt or replace new owner");
        retained.reset();
        check(retained_pins.all_closed() && storage.table->is_current(key(4), new_receipt->owner()), "last old receipt releases only original table pins");
    }

#ifdef FASTFS_TEST_WRAP_OWNER_ALLOCATION
    {
        TemporaryOwnerRegistry trace(registry, {true});
        input = binding(fixture, registry, lease);
        arm_allocations();
        auto traced = trace.bind_with_receipt(key(5), std::move(input));
        trace_allocations = false;
        must(traced != nullptr && allocation_count >= 3 && allocation_count <= allocation_sizes.size(), "trace successful Created allocations");
        const size_t created_count = allocation_count;
        // 空 vector 的最后一次分配紧随回执；按本次真实调用记录定位，非硬编码全局序号。
        must(allocation_sizes[created_count - 2] == sizeof(Receipt), "locate receipt allocation before entry vector publication");
        std::printf("CREATED_ALLOCATION_TRACE count=%llu receipt=%llu entry=%llu\n",
            (unsigned long long)created_count, (unsigned long long)(created_count - 1), (unsigned long long)created_count);
        for (const size_t target : {created_count - 1, created_count}) {
            TemporaryOwnerRegistry fault(registry, {true});
            input = binding(fixture, registry, lease);
            const Pins fault_pins(*input);
            arm_allocations(target);
            auto failed = fault.bind_with_receipt(key(5), std::move(input), &failure);
            trace_allocations = false;
            check(!failed && injected && stage(failure, "owner-exception") && fault_pins.all_closed() && no_token(),
                  target == created_count - 1 ? "Created receipt allocation failure closes input with no output" : "entry publication allocation failure closes prepared receipt and pins");
            auto retry = fault.bind_with_receipt(key(5), binding(fixture, registry, lease));
            check(retry && retry->disposition() == Kind::Created && fault.is_current(key(5), retry->owner()), "failed publication leaves no hidden owner entry or lost Created provenance");
        }
        input = binding(fixture, registry, lease);
        arm_allocations();
        auto replay_trace = trace.bind_with_receipt(key(5), std::move(input));
        trace_allocations = false;
        must(replay_trace != nullptr && allocation_count && allocation_count <= allocation_sizes.size() &&
             allocation_sizes[allocation_count - 1] == sizeof(Receipt), "locate last replay receipt allocation");
        const size_t replay_count = allocation_count;
        input = binding(fixture, registry, lease);
        const Pins fault_pins(*input);
        arm_allocations(replay_count);
        auto failed = trace.bind_with_receipt(key(5), std::move(input), &failure);
        trace_allocations = false;
        check(!failed && injected && stage(failure, "owner-exception") && fault_pins.all_closed() &&
              trace.is_current(key(5), traced->owner()), "Replayed receipt allocation failure preserves original current entry and closes redundant pins");
        auto retry = trace.bind_with_receipt(key(5), binding(fixture, registry, lease));
        check(retry && retry->disposition() == Kind::Replayed && retry->owner() == traced->owner() &&
              !trace.compensate_created(*retry), "retry after replay allocation failure remains Replayed without compensation rights");
    }
#else
    ++skips; std::printf("SKIP allocation import wrapping requires MinGW\n");
#endif

    {
        TemporaryOwnerRegistry concurrent(registry, {true});
        std::array<std::unique_ptr<RegisteredManagerPeer>, 2> inputs;
        for (auto &value : inputs) value = binding(fixture, registry, lease); // 原 pipe 不并发读取/捕获。
        std::array<std::unique_ptr<Receipt>, 2> receipts;
        std::atomic<bool> go{false};
        const auto bind = [&](unsigned index) {
            while (!go.load()) SwitchToThread();
            receipts[index] = concurrent.bind_with_receipt(key(6), std::move(inputs[index]));
        };
        std::thread a(bind, 0), b(bind, 1);
        go.store(true); a.join(); b.join();
        must(receipts[0] && receipts[1], "both concurrent bind receipts returned");
        const unsigned creator = receipts[0]->disposition() == Kind::Created ? 0 : 1;
        check(receipts[creator]->disposition() == Kind::Created && receipts[1 - creator]->disposition() == Kind::Replayed &&
              receipts[0]->owner() == receipts[1]->owner(), "same-key concurrent bind emits exactly one Created and one Replayed for original owner");
        check(!concurrent.compensate_created(*receipts[1 - creator]) && concurrent.is_current(key(6), receipts[creator]->owner()),
              "concurrent replay cannot compensate creator owner");
        check(concurrent.compensate_created(*receipts[creator]) && !concurrent.is_current(key(6), receipts[1 - creator]->owner()),
              "creator compensation invalidates concurrent replay view through same table lock");
    }

    {
        TemporaryOwnerRegistry full(registry, {true});
        for (unsigned index = 1; index < 256; ++index)
            must(full.bind(key(index), binding(fixture, registry, lease)) != nullptr, "fill bounded test-only owner table");
        auto last = full.bind_with_receipt(key(256), binding(fixture, registry, lease));
        must(last != nullptr && last->disposition() == Kind::Created, "last capacity slot has Created receipt");
        check(full.compensate_created(*last) && !full.bind_with_receipt(key(257), binding(fixture, registry, lease), &failure) &&
              stage(failure, "owner-capacity"), "Created compensation preserves tombstone capacity and denies new receipt");
        auto existing = full.bind_with_receipt(key(1), binding(fixture, registry, lease));
        check(existing && existing->disposition() == Kind::Replayed && full.is_current(key(1), existing->owner()),
              "full table still replays existing current owner after another Created compensation");
    }

    auto before_revoke = owners.bind_with_receipt(key(7), binding(fixture, registry, lease));
    must(before_revoke != nullptr, "receipt before original registration revoke");
    must(registry->rollback_registration(lease), "revoke only own memory registration");
    check(!owners.is_current(key(7), before_revoke->owner()) && owners.compensate_created(*before_revoke),
          "historical Created receipt can compensate its invalidated entry without declaring current");
    lease = register_peer(*registry, actual);
    check(!owners.bind_with_receipt(key(7), binding(fixture, registry, lease), &failure) && stage(failure, "owner-conflict"),
          "new registration token cannot replace compensated original entry");
    auto exiting = owners.bind_with_receipt(key(8), binding(fixture, registry, lease));
    must(exiting != nullptr, "receipt before original process exit");
    must(DisconnectNamedPipe(fixture.server.value), "disconnect only own Fixture request pipe"); fixture.server.close();
    check(owners.is_current(key(8), exiting->owner()), "request pipe close alone does not revoke live original receipt owner");
    check(fixture.finish(), "owned Fixture child exits normally through release event");
    check(!owners.is_current(key(8), exiting->owner()) && owners.compensate_created(*exiting),
          "process exit denies current owner while Created compensation retains exact tombstone");
    check(no_token(), "all receipt paths preserve original thread identity");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    if (argc != 1) return 2;
    try { run(); }
    catch (const std::exception &error) { trace_allocations = false; check(false, error.what()); }
    std::printf("%u PASS / %u FAIL / %u SKIP\n", passes, failures, skips);
    return failures ? 1 : 0;
}
