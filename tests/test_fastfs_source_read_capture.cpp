#include "runtime/service/service_source_read_capture.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <winternl.h>
#include <winioctl.h>
#include <sddl.h>
#include <new>
#include <type_traits>
#include <vector>

using namespace fastfs::service;
using namespace fastfs::test::peer_capture_fixture;
static_assert(!std::is_default_constructible_v<SourceReadFixtureRoot>);
static_assert(!std::is_copy_constructible_v<SourceReadFixtureRoot>);
static_assert(!std::is_constructible_v<SourceReadFixtureRoot, std::wstring, HANDLE>);
static_assert(!std::is_default_constructible_v<CapturedSourceRead>);
static_assert(!std::is_copy_constructible_v<CapturedSourceRead>);
static_assert(!std::is_constructible_v<CapturedSourceRead, CapturedManagerPeer, HANDLE>);

namespace {
unsigned passes = 0, failures = 0;
std::wstring work, watched;
bool saw_original_token = false, strong_access = false, saw_duplicate = false;
bool throw_duplicate = false, fail_duplicate = false, threw_under_token = false;
HANDLE temporary_source = nullptr, failed_pin = nullptr;
LUID authorization_token{};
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
bool stats(HANDLE token, TOKEN_STATISTICS &value)
{
    DWORD bytes = 0;
    return GetTokenInformation(token, TokenStatistics, &value, sizeof(value), &bytes) && bytes == sizeof(value);
}
bool access_is(HANDLE handle, DWORD access)
{
    using Query = NTSTATUS (NTAPI *)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    const auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
    PUBLIC_OBJECT_BASIC_INFORMATION info{};
    ULONG bytes = 0;
    return query && query(handle, ObjectBasicInformation, &info, sizeof(info), &bytes) >= 0 && info.GrantedAccess == access;
}
bool noninherit(HANDLE handle)
{
    DWORD flags = HANDLE_FLAG_INHERIT;
    return GetHandleInformation(handle, &flags) && (flags & HANDLE_FLAG_INHERIT) == 0;
}
bool closed(HANDLE handle)
{
    DWORD flags = 0;
    return !GetHandleInformation(handle, &flags) && GetLastError() == ERROR_INVALID_HANDLE;
}
void owned(const std::wstring &path)
{
    must(path.rfind(work + L"\\fa0730-", 0) == 0 && path.find(L"..") == std::wstring::npos,
         "mutation stays in new Fixture roots under exact test working directory");
}
std::unique_ptr<SourceReadFixtureRoot> new_root()
{
    ServicePeerCaptureFailure failure;
    auto root = create_source_read_fixture_root(work, {true}, &failure);
    if (!root) std::printf("ROOT_FAILURE %s %lu\n", failure.stage, failure.error);
    must(root != nullptr, "create only unique new Fixture root");
    owned(root->path());
    std::printf("FIXTURE_ROOT %ls\n", root->path().c_str());
    return root;
}
void file(const std::wstring &path, bool deny_read = false)
{
    owned(path);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    struct Free { PSECURITY_DESCRIPTOR &p; ~Free() { if (p) LocalFree(p); } } free{descriptor};
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, FALSE};
    if (deny_read) {
        // 仅给本次 CREATE_NEW 合成文件设置初始 DACL；不改任何既有文件或父目录。
        must(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(D;;0x1;;;WD)(A;;FA;;;WD)", SDDL_REVISION_1, &descriptor, nullptr), "new-file deny-read DACL");
        attributes.lpSecurityDescriptor = descriptor;
    }
    Handle handle{CreateFileW(path.c_str(), FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        deny_read ? &attributes : nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(handle.value != INVALID_HANDLE_VALUE, "CREATE_NEW only synthetic source");
    const char contents[] = "FA07.30 synthetic source";
    DWORD bytes = 0;
    must(WriteFile(handle.value, contents, sizeof(contents), &bytes, nullptr) && bytes == sizeof(contents),
         "write only new synthetic contents");
}
void rename_owned(const std::wstring &from, const std::wstring &to)
{
    owned(from); owned(to);
    must(GetFileAttributesW(from.c_str()) != INVALID_FILE_ATTRIBUTES &&
         GetFileAttributesW(to.c_str()) == INVALID_FILE_ATTRIBUTES, "verify exact rename source and absent target");
    must(MoveFileW(from.c_str(), to.c_str()), "rename only new Fixture object without replacement");
}
void junction(const std::wstring &path, const std::wstring &target)
{
    owned(path); owned(target);
    must(CreateDirectoryW(path.c_str(), nullptr), "new junction directory");
    const std::wstring substitute = L"\\??\\" + target;
    const USHORT a = USHORT(substitute.size() * 2), b = USHORT(target.size() * 2);
    struct Header { DWORD tag; USHORT length, reserved, sub_offset, sub_length, print_offset, print_length; };
    static_assert(sizeof(Header) == 16);
    const Header header{IO_REPARSE_TAG_MOUNT_POINT, USHORT(8 + a + b + 4), 0, 0, a, USHORT(a + 2), b};
    std::vector<uint8_t> data(8 + header.length, 0);
    std::memcpy(data.data(), &header, sizeof(header));
    std::memcpy(data.data() + sizeof(header), substitute.data(), a);
    std::memcpy(data.data() + sizeof(header) + a + 2, target.data(), b);
    Handle handle{CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    must(handle.value != INVALID_HANDLE_VALUE, "open only new junction for initial tag");
    DWORD bytes = 0;
    must(DeviceIoControl(handle.value, FSCTL_SET_REPARSE_POINT, data.data(), DWORD(data.size()),
                         nullptr, 0, &bytes, nullptr), "set initial junction tag on new Fixture directory");
}
bool stage(const ServicePeerCaptureFailure &failure, const char *value)
{
    return failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, value) == 0;
}
} // namespace

#ifdef FASTFS_TEST_WRAP_SOURCE_IO
namespace {
HANDLE WINAPI wrapped_create(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
    DWORD disposition, DWORD flags, HANDLE template_file)
{
    using Function = decltype(&CreateFileW);
    static const auto real = reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CreateFileW"));
    HANDLE result = real(name, access, share, sa, disposition, flags, template_file);
    const DWORD error = GetLastError();
    if (!watched.empty() && watched == name && access == FILE_GENERIC_READ) {
        Handle token;
        TOKEN_STATISTICS observed{};
        saw_original_token = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) &&
            stats(token.value, observed) && observed.ImpersonationLevel >= SecurityImpersonation;
        authorization_token = observed.TokenId;
        strong_access = result != INVALID_HANDLE_VALUE && access_is(result, FILE_GENERIC_READ) &&
            share == (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE) && sa == nullptr &&
            disposition == OPEN_EXISTING && (flags & FILE_FLAG_OPEN_REPARSE_POINT);
        temporary_source = result;
    }
    SetLastError(error);
    return result;
}
BOOL WINAPI wrapped_duplicate(HANDLE source_process, HANDLE source, HANDLE target_process, LPHANDLE target,
    DWORD access, BOOL inherit, DWORD options)
{
    using Function = decltype(&DuplicateHandle);
    static const auto real = reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "DuplicateHandle"));
    if (source == temporary_source && access == (READ_CONTROL | FILE_READ_ATTRIBUTES)) {
        saw_duplicate = !inherit && options == 0;
        if (fail_duplicate) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
        const BOOL result = real(source_process, source, target_process, target, access, inherit, options);
        const DWORD error = GetLastError();
        if (throw_duplicate && result) {
            failed_pin = *target;
            threw_under_token = !no_token();
            throw std::bad_alloc(); // 仅本 EXE 导入包装；检验原模拟窗口和已得 pin 的异常闭合。
        }
        SetLastError(error);
        return result;
    }
    return real(source_process, source, target_process, target, access, inherit, options);
}
}
extern "C" {
decltype(&CreateFileW) __wrap___imp_CreateFileW = wrapped_create;
decltype(&DuplicateHandle) __wrap___imp_DuplicateHandle = wrapped_duplicate;
}
#endif

namespace {
void run()
{
    wchar_t cwd[32768]{};
    const DWORD size = GetCurrentDirectoryW(32768, cwd);
    must(size != 0 && size < 32768, "current test working directory");
    work.assign(cwd, size);
    must(work.find(L"\\test-work\\test_fastfs_source_read_capture") != std::wstring::npos,
         "run only in named CTest working directory");
    check(no_token(), "entry thread has no token");
    ServicePeerCaptureFailure failure;
    check(!create_source_read_fixture_root(L"", {}, &failure) && stage(failure, "disabled"),
          "root factory defaults off before path or OS access");
    check(!create_source_read_fixture_root(L"relative", {true}, &failure) && stage(failure, "fixture-parent-shape"),
          "root factory rejects relative or imported root input");
    auto root = new_root();
    watched = root->path() + L"\\source.bin";
    file(watched);
    check(!capture_source_read(nullptr, *root, L"source.bin", {}, &failure) && stage(failure, "disabled"),
          "source factory defaults off before pipe access");
    check(!capture_source_read(nullptr, *root, L"..\\source.bin", {true}, &failure) && stage(failure, "source-leaf-shape"),
          "source rejects traversal instead of supporting arbitrary ancestor chain");
    check(!capture_source_read(nullptr, *root, L"CON.txt", {true}, &failure) && stage(failure, "source-leaf-shape"),
          "source rejects DOS device alias");
    check(!capture_source_read(nullptr, *root, L"source.bin:stream", {true}, &failure) && stage(failure, "source-leaf-shape"),
          "source rejects alternate streams");
    check(!capture_source_read(nullptr, *root, L"source.bin", {true}, &failure) && stage(failure, "pipe-handle"),
          "null pipe rejected without source authorization");
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    check(!capture_source_read(event.value, *root, L"source.bin", {true}, &failure) && stage(failure, "pipe-before"),
          "non-pipe rejected");

    Fixture fixture(L"fa0730");
    fixture.start(L"hold");
    auto captured = capture_source_read(fixture.server.value, *root, L"source.bin", {true}, &failure);
    if (!captured) std::printf("CAPTURE_FAILURE %s %lu\n", failure.stage, failure.error);
    must(captured != nullptr, "positive same-call source capture");
    check(failure.error == ERROR_SUCCESS && std::strcmp(failure.stage, "source-captured") == 0,
          "same-call source capture succeeds with structured stage");
    check(saw_original_token && strong_access && saw_duplicate, "actual source read occurs under original pipe token then explicit downgrade");
    TOKEN_STATISTICS token{};
    check(stats(captured->query_token(), token) && token.TokenId.LowPart == authorization_token.LowPart &&
          token.TokenId.HighPart == authorization_token.HighPart, "retained query token is exactly source authorization token");
    PeerIdentity expected;
    check(capture_process_identity_from_handle(fixture.child.value, &expected) &&
          identity_matches_exact_peer(expected, captured->peer_identity()), "capture binds independently pinned actual child identity");
    check(access_is(captured->source_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES) &&
          access_is(captured->root_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES), "root and source retained GrantedAccess exactly metadata only");
    check(access_is(captured->query_token(), TOKEN_QUERY) &&
          access_is(captured->process_handle(), PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE), "original peer token and process retain only query rights");
    check(noninherit(captured->source_metadata_pin()) && noninherit(captured->root_metadata_pin()) &&
          noninherit(captured->query_token()) && noninherit(captured->process_handle()), "all aggregate pins noninheritable");
    check(closed(temporary_source), "strong FILE_GENERIC_READ temporary handle closed before delivery");
    check(no_token() && captured->is_current(), "success restores original thread and current observation succeeds");
    FILE_ID_INFO identity{};
    check(GetFileInformationByHandleEx(captured->source_metadata_pin(), FileIdInfo, &identity, sizeof(identity)) &&
          identity.VolumeSerialNumber == captured->source_identity().volume_serial &&
          std::memcmp(identity.FileId.Identifier, captured->source_identity().file_id.data(), 16) == 0,
          "source identity uses volume serial plus full 128-bit file ID");

    file(root->path() + L"\\denied.bin", true);
    check(!capture_source_read(fixture.server.value, *root, L"denied.bin", {true}, &failure) &&
          stage(failure, "source-open") && failure.error == ERROR_ACCESS_DENIED, "new file DACL denies actual user FILE_GENERIC_READ");
    check(no_token() && captured->is_current(), "source access rejection restores identity and leaves existing aggregate valid");
    check(!capture_source_read(fixture.server.value, *root, L"absent.bin", {true}, &failure) &&
          stage(failure, "source-open") && failure.error == ERROR_FILE_NOT_FOUND, "missing source rejected without creation or parent placement");
    const auto directory = root->path() + L"\\directory";
    must(CreateDirectoryW(directory.c_str(), nullptr), "new ordinary source-directory negative fixture");
    check(!capture_source_read(fixture.server.value, *root, L"directory", {true}, &failure) && stage(failure, "source-object"),
          "source directory explicitly unsupported");
    junction(root->path() + L"\\junction", directory);
    check(!capture_source_read(fixture.server.value, *root, L"junction", {true}, &failure) && stage(failure, "source-object"),
          "source reparse object explicitly unsupported without target authorization");

    DWORD before = 0, after = 0;
    must(GetProcessHandleCount(GetCurrentProcess(), &before), "handle count before faults");
    fail_duplicate = true;
    auto failed = capture_source_read(fixture.server.value, *root, L"source.bin", {true}, &failure);
    fail_duplicate = false;
    check(!failed && stage(failure, "source-pin-copy") && failure.error == ERROR_ACCESS_DENIED,
          "explicit metadata duplicate failure yields no partial aggregate");
    check(closed(temporary_source) && no_token(), "copy failure closes authorization handle and reverts thread");
    throw_duplicate = true;
    failed = capture_source_read(fixture.server.value, *root, L"source.bin", {true}, &failure);
    throw_duplicate = false;
    check(!failed && stage(failure, "capture-exception") && threw_under_token, "allocation exception injected after pin creation inside original impersonation window");
    check(closed(temporary_source) && closed(failed_pin) && no_token(), "window exception closes strong and metadata handles and restores thread");
    must(GetProcessHandleCount(GetCurrentProcess(), &after), "handle count after faults");
    check(before == after, "API and window exception faults leak no process handles");

    Handle primary, prior;
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &primary.value), "own primary for prior fixture");
    must(DuplicateTokenEx(primary.value, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityImpersonation,
                         TokenImpersonation, &prior.value), "own prior token fixture");
    struct Revert { bool active = false; ~Revert() { if (active && !RevertToSelf()) std::terminate(); } } revert;
    must(SetThreadToken(nullptr, prior.value), "set own prior token");
    revert.active = true;
    TOKEN_STATISTICS prior_stats{}, after_stats{};
    Handle observed;
    must(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &observed.value) && stats(observed.value, prior_stats), "read prior token");
    check(!capture_source_read(fixture.server.value, *root, L"source.bin", {true}, &failure) && stage(failure, "prior-thread-token"), "prior impersonation rejected before source open");
    observed.close();
    must(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &observed.value), "read preserved prior token");
    check(stats(observed.value, after_stats) && prior_stats.TokenId.LowPart == after_stats.TokenId.LowPart &&
          prior_stats.TokenId.HighPart == after_stats.TokenId.HighPart, "rejection preserves exact original prior token");
    must(RevertToSelf(), "restore prior fixture");
    revert.active = false;

    auto destroy = capture_source_read(fixture.server.value, *root, L"source.bin", {true});
    must(destroy != nullptr, "destructor fixture capture");
    const HANDLE pins[] = {destroy->source_metadata_pin(), destroy->root_metadata_pin(), destroy->query_token(), destroy->process_handle()};
    destroy.reset();
    check(closed(pins[0]) && closed(pins[1]) && closed(pins[2]) && closed(pins[3]), "aggregate destructor closes exactly its own four pins");
    check(captured->is_current(), "other aggregate remains valid after independent aggregate destruction");

    rename_owned(watched, root->path() + L"\\source-moved.bin");
    file(watched);
    check(!captured->is_current() && captured->source_metadata_pin() == nullptr && captured->query_token() == nullptr,
          "same path replacement invalidates permanently and closes owned capture pins");
    rename_owned(watched, root->path() + L"\\replacement.bin");
    rename_owned(root->path() + L"\\source-moved.bin", watched);
    check(!captured->is_current(), "restoring exact original source cannot revive failed aggregate");

    // Windows 拒绝含打开子文件的目录重命名；在没有 live leaf pin 时实际替换根，
    // 验证工厂原锚不接受同路径新根。不把 rename 失败记成 identity 拒绝通过。
    const auto original_root = root->path();
    rename_owned(original_root, original_root + L"-moved");
    must(CreateDirectoryW(original_root.c_str(), nullptr), "new replacement root at original name");
    file(original_root + L"\\source.bin");
    check(!capture_source_read(fixture.server.value, *root, L"source.bin", {true}, &failure) && stage(failure, "source-root-identity"),
          "root factory anchor cannot be rebound to replacement path");
    rename_owned(original_root, original_root + L"-replacement");
    rename_owned(original_root + L"-moved", original_root);
    check(no_token(), "root replacement rejection restores original thread identity");

    auto live = capture_source_read(fixture.server.value, *root, L"source.bin", {true});
    must(live != nullptr, "pipe closure fixture capture");
    root.reset();
    check(live->is_current(), "aggregate owns root pin independently of root factory object lifetime");
    must(one_byte(fixture.server.value, true) && one_byte(fixture.server.value, false), "hold child handshake");
    must(DisconnectNamedPipe(fixture.server.value), "close only request pipe");
    fixture.server.close();
    check(live->is_current(), "normal request pipe close alone does not revoke live peer snapshot");
    check(fixture.finish(), "original Fixture child exits through own release event");
    check(!live->is_current() && !live->is_current(), "original process exit permanently invalidates without PID reopen");

    auto negative_root = new_root();
    file(negative_root->path() + L"\\source.bin");
    Fixture identify(L"fa0730"); identify.start(L"identify");
    check(!capture_source_read(identify.server.value, *negative_root, L"source.bin", {true}, &failure) &&
          stage(failure, "impersonation-level") && no_token(), "identification-only peer rejected and thread restored");
    check(identify.finish(), "identification child exits normally");
    Fixture queued(L"fa0730"); queued.start(L"queued");
    DWORD available = 0;
    const auto deadline = GetTickCount64() + 5000;
    while (!available && GetTickCount64() < deadline) {
        must(PeekNamedPipe(queued.server.value, nullptr, 0, nullptr, &available, nullptr), "queued source fixture peek");
        SwitchToThread();
    }
    must(available != 0, "second Fixture message queued");
    check(!capture_source_read(queued.server.value, *negative_root, L"source.bin", {true}, &failure) &&
          stage(failure, "pipe-before") && no_token(), "unread next message rejects same-call source capture");
    check(queued.finish(), "queued child exits normally");
    check(no_token(), "all success and rejection paths leave no thread token");
}
}
int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    try { run(); } catch (const std::exception &error) {
        ++failures; std::printf("FAIL exception %s win32=%lu\n", error.what(), GetLastError());
    }
    std::printf("SUMMARY %u PASS %u FAIL 0 SKIP\n", passes, failures);
    return failures == 0 ? 0 : 1;
}
