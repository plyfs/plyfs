#include "runtime/service/service_peer_capture.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <winternl.h>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <type_traits>
#include <utility>

using namespace fastfs::service;
using namespace fastfs::test::peer_capture_fixture;
static_assert(!std::is_default_constructible_v<CapturedManagerPeer>);
static_assert(!std::is_copy_constructible_v<CapturedManagerPeer>);
static_assert(!std::is_copy_assignable_v<CapturedManagerPeer>);
static_assert(std::is_nothrow_move_constructible_v<CapturedManagerPeer>);
static_assert(std::is_nothrow_move_assignable_v<CapturedManagerPeer>);
static_assert(!std::is_constructible_v<CapturedManagerPeer, PeerIdentity>);
static_assert(!std::is_constructible_v<CapturedManagerPeer, PeerIdentity, HANDLE, HANDLE>);

namespace {
unsigned passes = 0, failures = 0;
void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    value ? ++passes : ++failures;
}
void require(bool value, const char *name)
{
    if (!value) throw std::runtime_error(name);
}
bool no_thread_token()
{
    Handle token;
    const BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value);
    return !opened && GetLastError() == ERROR_NO_TOKEN;
}
bool closed(HANDLE handle)
{
    DWORD flags = 0;
    return !GetHandleInformation(handle, &flags) && GetLastError() == ERROR_INVALID_HANDLE;
}
bool not_inherited(HANDLE handle)
{
    DWORD flags = 0;
    return GetHandleInformation(handle, &flags) && (flags & HANDLE_FLAG_INHERIT) == 0;
}
bool token_statistics(HANDLE token, TOKEN_STATISTICS &stats)
{
    DWORD size = 0;
    return GetTokenInformation(token, TokenStatistics, &stats, sizeof(stats), &size) &&
           size == sizeof(stats);
}
bool access_is(HANDLE handle, ACCESS_MASK expected)
{
    // 只在测试中动态查询实际 GrantedAccess；候选库不依赖 native API。
    using QueryObject = NTSTATUS (NTAPI *)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    const auto query = reinterpret_cast<QueryObject>(GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
    PUBLIC_OBJECT_BASIC_INFORMATION info{};
    ULONG returned = 0;
    return query != nullptr && query(handle, ObjectBasicInformation, &info, sizeof(info),
                                     &returned) >= 0 && info.GrantedAccess == expected;
}
bool rejected(HANDLE pipe, const char *stage)
{
    ServicePeerCaptureFailure failure;
    const auto result = capture_manager_peer(pipe, {true}, &failure);
    return !result && failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, stage) == 0;
}

void run()
{
    check(no_thread_token(), "entry thread has no impersonation");
    ServicePeerCaptureFailure failure;
    check(!capture_manager_peer(nullptr, {}, &failure) && failure.error == ERROR_NOT_SUPPORTED &&
          std::strcmp(failure.stage, "disabled") == 0, "default gate rejects before OS access");
    check(rejected(nullptr, "pipe-handle"), "null pipe rejected");
    check(rejected(INVALID_HANDLE_VALUE, "pipe-handle"), "invalid pipe rejected");
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    check(event.value != nullptr && rejected(event.value, "pipe-before"), "non-pipe handle rejected");

    Fixture fixture;
    fixture.start();
    auto captured = capture_manager_peer(fixture.server.value, {true}, &failure);
    check(captured && failure.error == ERROR_SUCCESS &&
          std::strcmp(failure.stage, "captured") == 0, "same-call live pipe capture succeeds");
    if (!captured) {
        std::printf("CAPTURE_FAILURE %s %lu\n", failure.stage, failure.error);
        throw std::runtime_error("positive capture required for lifetime checks");
    }
    check(no_thread_token(), "success restores thread identity");
    PeerIdentity expected;
    check(capture_process_identity_from_handle(fixture.child.value, &expected) &&
          identity_matches_exact_peer(expected, captured->identity()),
          "pipe identity equals independently held exact Fixture child identity");
    check(captured->identity().process_id == fixture.child_pid &&
          GetProcessId(captured->process_handle()) == fixture.child_pid,
          "PID comes from actual pipe child and retained process pin");
    check(captured->identity().process_creation_time != 0 && captured->identity().is_valid(),
          "captured creation time and complete token domain valid");
    check(captured->process_is_alive(), "original process pin supports nonblocking alive check");
    check(access_is(captured->process_handle(), PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
          "actual process GrantedAccess is exactly query-limited plus synchronize");
    check(access_is(captured->query_token(), TOKEN_QUERY), "actual token GrantedAccess is exactly TOKEN_QUERY");
    check(not_inherited(captured->process_handle()) && not_inherited(captured->query_token()),
          "both retained handles are noninheritable");
    TOKEN_STATISTICS stats{};
    check(token_statistics(captured->query_token(), stats) && stats.TokenType == TokenImpersonation &&
          stats.ImpersonationLevel >= SecurityImpersonation,
          "retained query token is same-call impersonation token");

    const HANDLE process = captured->process_handle(), token = captured->query_token();
    {
        CapturedManagerPeer moved(std::move(*captured));
        check(moved.process_handle() == process && moved.query_token() == token &&
              captured->process_handle() == nullptr && captured->query_token() == nullptr &&
              !captured->identity().is_valid() && !captured->process_is_alive(),
              "move construction transfers ownership and empties source");
        moved = std::move(moved);
        check(moved.process_handle() == process && moved.query_token() == token,
              "self move preserves owned handles");
        *captured = std::move(moved);
        check(captured->process_handle() == process && captured->query_token() == token &&
              moved.process_handle() == nullptr && moved.query_token() == nullptr,
              "move assignment transfers ownership and empties source");
    }
    check(!closed(process) && !closed(token), "moved-from destructor leaves transferred handles live");

    // 创建本测试自己的同用户 prior token；不调整任何特权，候选库必须拒绝且保持它。
    Handle primary, prior;
    require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &primary.value),
            "open own primary for prior-token fixture");
    require(DuplicateTokenEx(primary.value, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                            SecurityImpersonation, TokenImpersonation, &prior.value),
            "create own prior-token fixture");
    struct Revert final { bool active = false; ~Revert() { if (active && !RevertToSelf()) std::terminate(); } } revert;
    require(SetThreadToken(nullptr, prior.value), "set own prior-token fixture");
    revert.active = true;
    TOKEN_STATISTICS before{}, after{};
    Handle observed;
    require(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &observed.value) &&
            token_statistics(observed.value, before), "query own prior token");
    check(rejected(fixture.server.value, "prior-thread-token"), "preexisting impersonation rejected");
    observed.close();
    require(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &observed.value), "requery prior token");
    check(token_statistics(observed.value, after) && before.TokenId.LowPart == after.TokenId.LowPart &&
          before.TokenId.HighPart == after.TokenId.HighPart,
          "rejection preserves exact preexisting thread token");
    require(RevertToSelf(), "restore own prior-token fixture");
    revert.active = false;
    check(no_thread_token(), "test prior-token fixture restored");

    Fixture other;
    other.start();
    auto replacement = capture_manager_peer(other.server.value, {true});
    require(replacement != nullptr, "second capture for nonempty move assignment");
    const HANDLE replaced_process = replacement->process_handle(), replaced_token = replacement->query_token();
    *replacement = std::move(*captured);
    check(closed(replaced_process) && closed(replaced_token), "move assignment closes destination previous handles");
    check(replacement->process_handle() == process && replacement->query_token() == token,
          "nonempty move assignment keeps exact source handles");
    check(other.finish(), "second unique Fixture child exits through normal reply");
    check(fixture.finish(), "original unique Fixture child exits through normal reply");
    check(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0 && !replacement->process_is_alive(),
          "retained original process handle observes exit without PID reopen");
    check(token_statistics(token, stats), "query token remains historical snapshot after peer exit");
    replacement.reset();
    check(closed(process) && closed(token), "destructor closes process and query-token handles");

    Fixture identify;
    identify.start(L"identify");
    check(rejected(identify.server.value, "impersonation-level"), "identification-only client rejected after impersonation");
    check(no_thread_token(), "post-impersonation failure restores thread identity");
    check(identify.finish(), "identification Fixture child exits through normal reply");

    Fixture queued;
    queued.start(L"queued");
    // 子进程等回复前已完成第二次 Write；读第二个字节将破坏本负例，故轮询 Peek。
    DWORD available = 0;
    const ULONGLONG deadline = GetTickCount64() + 5000;
    while (available == 0 && GetTickCount64() < deadline) {
        require(PeekNamedPipe(queued.server.value, nullptr, 0, nullptr, &available, nullptr), "peek queued fixture");
        SwitchToThread();
    }
    require(available != 0, "queued request arrived");
    check(rejected(queued.server.value, "pipe-before"), "unread queued request rejected");
    check(no_thread_token(), "queued rejection leaves thread identity unchanged");
    check(queued.finish(), "queued Fixture child exits through normal reply");

    Fixture broken;
    broken.start(L"exit");
    check(WaitForSingleObject(broken.child.value, 5000) == WAIT_OBJECT_0,
          "exit-before-capture Fixture child exits normally");
    check(rejected(broken.server.value, "pipe-before"), "peer closed before capture rejected");
    // 一个新的唯一 server instance 尚未连接，不用已关闭的旧 HANDLE 值。
    Handle disconnected{CreateNamedPipeW((broken.name + L"-disconnected").c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS, 1, 1024, 1024, 0, nullptr)};
    check(disconnected.value != INVALID_HANDLE_VALUE && rejected(disconnected.value, "pipe-before"),
          "unconnected server pipe rejected");
    Handle client{CreateFileW((broken.name + L"-disconnected").c_str(), GENERIC_READ | GENERIC_WRITE,
                             0, nullptr, OPEN_EXISTING, 0, nullptr)};
    check(client.value != INVALID_HANDLE_VALUE && rejected(client.value, "pipe-before"),
          "client half cannot be used as server capture input");
    check(no_thread_token(), "all capture paths leave original thread identity");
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
