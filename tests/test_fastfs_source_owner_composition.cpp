#include "runtime/service/source_owner_composition.h"
#include "fixtures/fastfs_peer_capture_fixture.h"

#include <bcrypt.h>
#include <sddl.h>
#include <winternl.h>

#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <new>
#include <thread>
#include <type_traits>

using namespace fastfs::service;
using namespace fastfs::manager;
using namespace fastfs::test::peer_capture_fixture;

static_assert(!std::is_default_constructible_v<SourceOwnerBoundRequest>);
static_assert(!std::is_copy_constructible_v<SourceOwnerBoundRequest>);
static_assert(!std::is_move_constructible_v<SourceOwnerBoundRequest>);

namespace {
unsigned passes = 0, failures = 0, skips = 0, source_opens = 0;
std::wstring work, watched_root, watched_source;
HANDLE strong_source = nullptr;
bool fail_random = false;
bool deny_post_bind_metadata_source = false;
bool trace_allocations = false, injected = false;
size_t allocation_count = 0, fail_at = 0;
std::array<size_t, 256> allocation_sizes{};

void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    value ? ++passes : ++failures;
}

bool no_token()
{
    Handle token;
    return !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) &&
           GetLastError() == ERROR_NO_TOKEN;
}

bool closed(HANDLE value)
{
    DWORD flags = 0;
    return !GetHandleInformation(value, &flags) && GetLastError() == ERROR_INVALID_HANDLE;
}

bool noninherit(HANDLE value)
{
    DWORD flags = 0;
    return GetHandleInformation(value, &flags) && (flags & HANDLE_FLAG_INHERIT) == 0;
}

bool access_is(HANDLE value, DWORD access)
{
    using Query = NTSTATUS(NTAPI *)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    static const auto query =
        reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
    PUBLIC_OBJECT_BASIC_INFORMATION info{};
    ULONG bytes = 0;
    return query && query(value, ObjectBasicInformation, &info, sizeof(info), &bytes) >= 0 &&
           info.GrantedAccess == access;
}

bool stage(const SourceOwnerCompositionFailure &failure, const char *name)
{
    return failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, name) == 0;
}

SecurityId sec_id(uint8_t byte)
{
    SecurityId value{};
    value[0] = byte;
    return value;
}

fastfs_runtime_id rt_id(uint8_t byte)
{
    fastfs_runtime_id value{};
    fastfs_runtime_id_init(&value);
    value.bytes[0] = byte;
    return value;
}

fastfs_request_key make_key(unsigned number)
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

std::string utf8(const std::wstring &value)
{
    const int size = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    must(size > 0, "utf8 encode");
    std::string out(static_cast<size_t>(size), '\0');
    must(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                             static_cast<int>(value.size()), out.data(), size,
                             nullptr, nullptr) == size,
         "utf8 encode write");
    return out;
}

std::wstring sid_text(const std::vector<uint8_t> &sid_bytes)
{
    LPWSTR text = nullptr;
    must(ConvertSidToStringSidW(const_cast<uint8_t *>(sid_bytes.data()), &text) && text != nullptr,
         "ConvertSidToStringSidW");
    std::wstring result(text);
    LocalFree(text);
    return result;
}

std::vector<uint8_t> make_definition(const std::wstring &source_path,
                                     const std::wstring &user_sid_text,
                                     uint8_t mount_byte = 9,
                                     uint64_t revision = 7,
                                     const std::string &upper_path = {})
{
    BoundMountDefinition def;
    auto &d = def.definition;
    auto &b = def.binding;
    d.mount_id = rt_id(mount_byte);
    d.revision = revision;
    d.frontend = FASTFS_FRONTEND_PROJFS;
    d.requested_budget_bytes = 4096;
    d.source = utf8(source_path);
    d.upper_path = upper_path;
    fastfs_mount_directory_identity_v1_init(&d.directory_identity);
    d.directory_identity.volume_serial = 7;
    d.directory_identity.file_id[0] = 5;

    b.installation_config_id = rt_id(120);
    b.bootstrap_id = rt_id(121);
    b.mount_id = d.mount_id;
    b.installation_parent = L"D:\\carrier";
    b.anchor = b.installation_parent + L"\\v2";
    b.user_sid = user_sid_text;
    b.provider_sid = L"S-1-5-80-1-2-3-4-5";
    wchar_t leaf_hex[33]{};
    std::swprintf(leaf_hex, 33, L"%02x000000000000000000000000000000", mount_byte);
    b.leaf_path = b.anchor + L"\\" + b.user_sid + L"\\mounts\\" + leaf_hex;
    d.mount_point = utf8(b.leaf_path);
    uint8_t n = 1;
    for (auto *o : {&b.parent_identity, &b.anchor_identity, &b.user_identity,
                    &b.mounts_identity, &b.leaf_identity}) {
        o->volume_serial = 7;
        o->file_id[0] = n++;
    }
    std::vector<uint8_t> bytes;
    must(encode_bound_mount_definition(def, &bytes, {true}), "encode synthetic BoundMountDefinition");
    return bytes;
}

RegistrationLease register_peer(ServiceSecurityRegistry &registry, const PeerIdentity &peer,
                                SecurityId manager = sec_id(1))
{
    RegistrationChallenge challenge;
    RegistrationLease lease;
    must(registry.begin_registration(manager, RegistrationRole::Manager, peer, &challenge),
         "begin only in-memory registration");
    must(registry.complete_registration(challenge, peer, &lease),
         "complete only in-memory registration");
    return lease;
}

void owned(const std::wstring &path)
{
    must(path.rfind(work + L"\\fa0730-", 0) == 0 && path.find(L"..") == std::wstring::npos,
         "mutation limited to new root under named CTest directory");
}

std::unique_ptr<SourceReadFixtureRoot> new_root()
{
    ServicePeerCaptureFailure failure;
    auto root = create_source_read_fixture_root(work, {true}, &failure);
    must(root != nullptr, "create unique Fixture root");
    owned(root->path());
    std::printf("FIXTURE_ROOT %ls\n", root->path().c_str());
    return root;
}

void create_file(const std::wstring &path, bool deny_read = false)
{
    owned(path);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    struct Free final {
        PSECURITY_DESCRIPTOR &p;
        ~Free() { if (p) LocalFree(p); }
    } free{descriptor};
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, FALSE};
    if (deny_read) {
        must(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                 L"D:P(D;;0x1;;;WD)(A;;FA;;;WD)", SDDL_REVISION_1, &descriptor, nullptr),
             "new-file deny-read DACL");
        attributes.lpSecurityDescriptor = descriptor;
    }
    Handle handle{CreateFileW(
        path.c_str(), FILE_WRITE_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        deny_read ? &attributes : nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(handle.value != INVALID_HANDLE_VALUE, "CREATE_NEW synthetic source");
    const char bytes[] = "FA07.34 synthetic source";
    DWORD written = 0;
    must(WriteFile(handle.value, bytes, sizeof(bytes), &written, nullptr) && written == sizeof(bytes),
         "write synthetic source");
}

void rename_owned(const std::wstring &from, const std::wstring &to)
{
    owned(from);
    owned(to);
    must(GetFileAttributesW(from.c_str()) != INVALID_FILE_ATTRIBUTES &&
         GetFileAttributesW(to.c_str()) == INVALID_FILE_ATTRIBUTES,
         "verify exact rename source and absent target");
    must(MoveFileW(from.c_str(), to.c_str()), "rename owned Fixture object");
}

struct RequestPins final {
    HANDLE token, process, root, source;
    explicit RequestPins(const SourceOwnerBoundRequest &req)
        : token(req.query_token()), process(req.process_handle()),
          root(req.root_metadata_pin()), source(req.source_metadata_pin()) {}
    bool owned_closed() const { return closed(root) && closed(source); }
    bool shared_live() const { return !closed(token) && !closed(process); }
    bool shared_closed() const { return closed(token) && closed(process); }
    bool all_live() const { return owned_closed() == false && !closed(root) && !closed(source) && shared_live(); }
};

struct DualFixture final {
    Handle pipe1, pipe2, child, release;
    DWORD child_pid = 0;
    bool finished = false;
    ~DualFixture() {
        if (release.value != nullptr) SetEvent(release.value);
        if (pipe1.value != nullptr && pipe1.value != INVALID_HANDLE_VALUE) DisconnectNamedPipe(pipe1.value);
        if (pipe2.value != nullptr && pipe2.value != INVALID_HANDLE_VALUE) DisconnectNamedPipe(pipe2.value);
        pipe1.close();
        pipe2.close();
        if (child.value != nullptr && !finished) WaitForSingleObject(child.value, 5000);
    }
    void start() {
        static unsigned serial = 0;
        const std::wstring suffix = std::to_wstring(GetCurrentProcessId()) + L"-" +
                                    std::to_wstring(GetTickCount64()) + L"-" +
                                    std::to_wstring(++serial);
        const std::wstring name1 = L"\\\\.\\pipe\\fastfs-fa0734-d1-" + suffix;
        const std::wstring name2 = L"\\\\.\\pipe\\fastfs-fa0734-d2-" + suffix;
        const std::wstring ev_name = L"Local\\fastfs-fa0734-dual-" + suffix;
        const DWORD pmode = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
        const DWORD tmode = PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        pipe1.value = CreateNamedPipeW(name1.c_str(), pmode, tmode, 1, 1024, 1024, 0, nullptr);
        pipe2.value = CreateNamedPipeW(name2.c_str(), pmode, tmode, 1, 1024, 1024, 0, nullptr);
        release.value = CreateEventW(nullptr, TRUE, FALSE, ev_name.c_str());
        must(pipe1.value != INVALID_HANDLE_VALUE && pipe2.value != INVALID_HANDLE_VALUE &&
             release.value != nullptr && GetLastError() != ERROR_ALREADY_EXISTS,
             "create unique dual pipes and release event");
        Handle ev1{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        Handle ev2{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        OVERLAPPED ov1{}, ov2{};
        ov1.hEvent = ev1.value;
        ov2.hEvent = ev2.value;
        const BOOL c1 = ConnectNamedPipe(pipe1.value, &ov1);
        const DWORD e1 = c1 ? ERROR_SUCCESS : GetLastError();
        const BOOL c2 = ConnectNamedPipe(pipe2.value, &ov2);
        const DWORD e2 = c2 ? ERROR_SUCCESS : GetLastError();
        must((c1 || e1 == ERROR_IO_PENDING || e1 == ERROR_PIPE_CONNECTED) &&
             (c2 || e2 == ERROR_IO_PENDING || e2 == ERROR_PIPE_CONNECTED),
             "begin dual overlapped connect");
        wchar_t exe[32768]{};
        const DWORD len = GetModuleFileNameW(nullptr, exe, 32768);
        must(len != 0 && len < 32768, "self exe path");
        std::wstring cmd = L"\"" + std::wstring(exe, len) + L"\" --fixture-peer-dual \"" +
                           name1 + L"\" \"" + name2 + L"\" \"" + ev_name + L"\"";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        must(CreateProcessW(exe, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                            nullptr, nullptr, &si, &pi),
             "spawn dual fixture child");
        child.value = pi.hProcess;
        child_pid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        DWORD ignored = 0;
        if (!c1 && e1 == ERROR_IO_PENDING) {
            SetLastError(ERROR_IO_PENDING);
            must(complete_io(pipe1.value, ov1, FALSE, ignored), "complete dual pipe1 connect");
        }
        if (!c2 && e2 == ERROR_IO_PENDING) {
            SetLastError(ERROR_IO_PENDING);
            must(complete_io(pipe2.value, ov2, FALSE, ignored), "complete dual pipe2 connect");
        }
        must(one_byte(pipe1.value, false) && one_byte(pipe2.value, false),
             "drain dual pipe requests");
    }
    bool finish() {
        if (pipe1.value != nullptr) DisconnectNamedPipe(pipe1.value);
        if (pipe2.value != nullptr) DisconnectNamedPipe(pipe2.value);
        pipe1.close();
        pipe2.close();
        if (release.value != nullptr) SetEvent(release.value);
        finished = WaitForSingleObject(child.value, 5000) == WAIT_OBJECT_0;
        DWORD code = 99;
        return finished && GetExitCodeProcess(child.value, &code) && code == 0;
    }
};

int child_dual_main(const char *p1, const char *p2, const char *ev)
{
    const std::wstring w1(p1, p1 + std::strlen(p1));
    const std::wstring w2(p2, p2 + std::strlen(p2));
    const std::wstring wev(ev, ev + std::strlen(ev));
    const DWORD qos = SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION;
    Handle h1{CreateFileW(w1.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, qos, nullptr)};
    Handle h2{CreateFileW(w2.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, qos, nullptr)};
    Handle hev{OpenEventW(SYNCHRONIZE, FALSE, wev.c_str())};
    if (h1.value == INVALID_HANDLE_VALUE || h2.value == INVALID_HANDLE_VALUE || hev.value == nullptr) return 21;
    char b = 'd';
    DWORD cnt = 0;
    if (!WriteFile(h1.value, &b, 1, &cnt, nullptr) || cnt != 1) return 22;
    if (!WriteFile(h2.value, &b, 1, &cnt, nullptr) || cnt != 1) return 23;
    return WaitForSingleObject(hev.value, 5000) == WAIT_OBJECT_0 ? 0 : 24;
}

void arm_allocations(size_t target = 0)
{
    allocation_count = 0;
    allocation_sizes.fill(0);
    injected = false;
    fail_at = target;
    trace_allocations = true;
}

} // namespace

#ifdef FASTFS_TEST_WRAP_SOURCE_OWNER
namespace {
HANDLE WINAPI wrapped_create(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                             DWORD disposition, DWORD flags, HANDLE template_file)
{
    using Function = decltype(&CreateFileW);
    static const auto real =
        reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CreateFileW"));
    if (deny_post_bind_metadata_source && no_token() &&
        !watched_source.empty() && watched_source == name &&
        access == (READ_CONTROL | FILE_READ_ATTRIBUTES)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE result = real(name, access, share, sa, disposition, flags, template_file);
    const DWORD error = GetLastError();
    if (!watched_source.empty() && watched_source == name && access == FILE_GENERIC_READ) {
        ++source_opens;
        strong_source = result;
    }
    SetLastError(error);
    return result;
}
} // namespace

extern "C" {
decltype(&CreateFileW) __wrap___imp_CreateFileW = wrapped_create;

NTSTATUS WINAPI __real_BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);
NTSTATUS WINAPI __wrap_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, PUCHAR buffer, ULONG size, ULONG flags)
{
    if (fail_random) return static_cast<NTSTATUS>(0xC0000001L);
    return __real_BCryptGenRandom(algorithm, buffer, size, flags);
}

void *__real__Znwy(size_t size);
void *__wrap__Znwy(size_t size)
{
    if (trace_allocations) {
        ++allocation_count;
        if (allocation_count <= allocation_sizes.size()) allocation_sizes[allocation_count - 1] = size;
        if (fail_at != 0 && allocation_count == fail_at) {
            injected = true;
            throw std::bad_alloc();
        }
    }
    return __real__Znwy(size);
}
}
#endif

namespace {
void run()
{
    wchar_t cwd[32768]{};
    const DWORD cwd_len = GetCurrentDirectoryW(32768, cwd);
    must(cwd_len != 0 && cwd_len < 32768, "current test working directory");
    work.assign(cwd, cwd_len);
    must(work.find(L"\\test-work\\test_fastfs_source_owner_composition") != std::wstring::npos,
         "run only in isolated named CTest working directory");
    check(no_token(), "entry thread has no impersonation token");

    auto root = new_root();
    watched_root = root->path();
    watched_source = watched_root + L"\\source.bin";
    create_file(watched_source);
    const std::wstring denied_source = watched_root + L"\\denied.bin";
    create_file(denied_source, true);
    const std::wstring subdir_path = watched_root + L"\\subdir";
    must(CreateDirectoryW(subdir_path.c_str(), nullptr), "create synthetic subdir");

    Fixture fixture(L"fa0734");
    fixture.start(L"hold");
    PeerIdentity actual;
    must(capture_process_identity_from_handle(fixture.child.value, &actual),
         "capture independent actual child HANDLE identity");
    const std::wstring user_sid_str = sid_text(actual.user_sid);

    auto registry = std::make_shared<ServiceSecurityRegistry>();
    auto foreign_registry = std::make_shared<ServiceSecurityRegistry>();
    auto lease = register_peer(*registry, actual);
    auto foreign_lease = register_peer(*foreign_registry, actual);
    const SecurityId manager = sec_id(1);
    const uint64_t epoch = registry->service_epoch();
    const auto def_bytes = make_definition(watched_source, user_sid_str);

    const auto make_input = [&](const fastfs_request_key &k, const std::vector<uint8_t> &def,
                                const std::wstring &leaf = L"source.bin") {
        SourceOwnerCompositionInput in;
        in.pipe = fixture.server.value;
        in.root = root.get();
        in.leaf = leaf;
        in.request_key = k;
        in.definition_bytes = def;
        in.lease = lease;
        in.expected_manager_id = manager;
        in.expected_epoch = epoch;
        return in;
    };

    SourceOwnerCompositionFailure failure;
    SourceOwnerRequestRegistry disabled_table(registry);
    SourceOwnerRequestRegistry table(registry, {true});

    // 1. 阶段 1 纯内存零副作用拒绝（source_opens == 0）
    const unsigned opens_before_stage1 = source_opens;
    check(!disabled_table.capture_and_bind(make_input(make_key(1), def_bytes), &failure) &&
          stage(failure, "disabled"),
          "composition table defaults off before OS access");
    {
        auto bad_key = make_key(1);
        ++bad_key.struct_size;
        check(!table.capture_and_bind(make_input(bad_key, def_bytes), &failure) &&
              stage(failure, "request-key"),
              "malformed request key rejected in stage 1");
    }
    {
        std::vector<uint8_t> bad_def = def_bytes;
        bad_def[0] ^= 0xFF;
        check(!table.capture_and_bind(make_input(make_key(1), bad_def), &failure) &&
              stage(failure, "definition-codec"),
              "non-canonical or corrupted v4 definition rejected");
    }
    {
        const auto upper_def = make_definition(watched_source, user_sid_str, 9, 7, "D:\\upper");
        check(!table.capture_and_bind(make_input(make_key(1), upper_def), &failure) &&
              stage(failure, "unsupported-upper-role"),
              "non-empty upper_path rejected without skipping");
    }
    {
        auto role_in = make_input(make_key(1), def_bytes);
        role_in.requested_roles = static_cast<uint32_t>(CoveredPathRole::SourceReadExistingFile) |
                                  static_cast<uint32_t>(CoveredPathRole::MountControl);
        check(!table.capture_and_bind(role_in, &failure) && stage(failure, "unsupported-role"),
              "uncovered mount role rejected explicitly");
        role_in.requested_roles = 0;
        check(!table.capture_and_bind(role_in, &failure) && stage(failure, "unsupported-role"),
              "empty role set rejected explicitly");
    }
    {
        const fastfs_mount_id wrong_mount = rt_id(42);
        auto mount_in = make_input(make_key(1), def_bytes);
        mount_in.expected_mount_id = &wrong_mount;
        check(!table.capture_and_bind(mount_in, &failure) && stage(failure, "mount-id-mismatch"),
              "mismatched expected mount ID rejected");
    }
    {
        const auto wrong_src_def = make_definition(watched_root + L"\\other.bin", user_sid_str);
        check(!table.capture_and_bind(make_input(make_key(1), wrong_src_def), &failure) &&
              stage(failure, "source-path-mismatch"),
              "definition source path mismatch with Fixture root+leaf rejected");
    }
    check(!table.capture_and_bind(make_input(make_key(1), def_bytes, L"..\\source.bin"), &failure) &&
          stage(failure, "source-leaf-shape"),
          "invalid leaf traversal rejected");
    check(source_opens == opens_before_stage1, "all stage 1 rejections cause zero source opens");

    // 2. 阶段 2 IO=0 拒绝（SID 错配、注册未 ready/失效、foreign registry/lease、不同 child）
    {
        const auto foreign_sid_def = make_definition(watched_source, L"S-1-5-21-999-888-777-1001");
        const unsigned before = source_opens;
        check(!table.capture_and_bind(make_input(make_key(2), foreign_sid_def), &failure) &&
              stage(failure, "source-binding-user-sid") && source_opens == before,
              "OS caller user SID mismatch with binding.user_sid rejects before source IO");
    }
    {
        const unsigned before = source_opens;
        auto wrong_reg_in = make_input(make_key(2), def_bytes);
        wrong_reg_in.lease = foreign_lease;
        wrong_reg_in.expected_epoch = foreign_lease.service_epoch;
        check(!table.capture_and_bind(wrong_reg_in, &failure) &&
              stage(failure, "source-registration-before") && source_opens == before,
              "foreign registration lease rejects before source IO");

        auto bad_epoch_in = make_input(make_key(2), def_bytes);
        bad_epoch_in.expected_epoch = epoch + 1;
        check(!table.capture_and_bind(bad_epoch_in, &failure) &&
              stage(failure, "expected-epoch") && source_opens == before,
              "wrong expected epoch rejects before source IO");

        fail_random = true;
        const bool restarted = registry->restart();
        fail_random = false;
        must(!restarted, "simulated RNG restart failure makes registry not-ready");
        check(!table.capture_and_bind(make_input(make_key(2), def_bytes), &failure) &&
              stage(failure, "source-registration-before") && source_opens == before,
              "not-ready registry rejects before source IO despite legacy active record");
        must(registry->restart(), "recover test registry");
        // 更新 epoch 与 lease 到新 epoch
    }
    const uint64_t epoch2 = registry->service_epoch();
    lease = register_peer(*registry, actual);
    const auto make_input2 = [&](const fastfs_request_key &k, const std::vector<uint8_t> &def,
                                 const std::wstring &leaf = L"source.bin") {
        SourceOwnerCompositionInput in;
        in.pipe = fixture.server.value;
        in.root = root.get();
        in.leaf = leaf;
        in.request_key = k;
        in.definition_bytes = def;
        in.lease = lease;
        in.expected_manager_id = manager;
        in.expected_epoch = epoch2;
        return in;
    };

    // 另一进程有效注册不能授权本 pipe
    {
        Fixture other(L"fa0734");
        other.start(L"hold");
        PeerIdentity other_peer;
        must(capture_process_identity_from_handle(other.child.value, &other_peer), "other peer");
        const auto other_lease = register_peer(*registry, other_peer, sec_id(2));
        auto cross_in = make_input2(make_key(2), def_bytes);
        cross_in.lease = other_lease;
        cross_in.expected_manager_id = sec_id(2);
        const unsigned before = source_opens;
        check(!table.capture_and_bind(cross_in, &failure) &&
              stage(failure, "source-registration-before") && source_opens == before,
              "different process valid registration cannot authorize this pipe before source IO");
        must(other.finish(), "other child exits cleanly");
    }

    // source 缺失、目录、DACL 拒绝不污染 owner 表
    {
        const auto absent_def = make_definition(watched_root + L"\\missing.bin", user_sid_str);
        check(!table.capture_and_bind(make_input2(make_key(2), absent_def, L"missing.bin"), &failure) &&
              stage(failure, "source-open"),
              "missing source file rejected");
        const auto dir_def = make_definition(subdir_path, user_sid_str);
        check(!table.capture_and_bind(make_input2(make_key(2), dir_def, L"subdir"), &failure) &&
              stage(failure, "source-object"),
              "directory source rejected");
        const auto denied_def = make_definition(denied_source, user_sid_str);
        check(!table.capture_and_bind(make_input2(make_key(2), denied_def, L"denied.bin"), &failure) &&
              stage(failure, "source-open") && failure.error == ERROR_ACCESS_DENIED,
              "new file DACL denies FILE_GENERIC_READ without polluting table");
    }

    // 3. 首次 Created 成功与全部属性/权限/强类型角色检查
    const auto k10 = make_key(10);
    auto req1 = capture_and_bind_source_owner_request(table, make_input2(k10, def_bytes), &failure);
    must(req1 != nullptr, "positive Created composition request");
    const RequestPins pins1(*req1);
    const auto cov1 = req1->role_coverage();
    check(req1->disposition() == TemporaryOwnerBindDisposition::Created &&
          failure.error == ERROR_SUCCESS &&
          fastfs_request_key_equal(&req1->request_key(), &k10) &&
          req1->canonical_definition_bytes() == def_bytes &&
          cov1.source_read_existing_file && !cov1.mount_control &&
          !cov1.mount_parent_placement && !cov1.upper_write && !cov1.carrier_binding_audit &&
          access_is(req1->root_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES) &&
          access_is(req1->source_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES) &&
          access_is(req1->query_token(), TOKEN_QUERY) &&
          access_is(req1->process_handle(), PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) &&
          noninherit(req1->root_metadata_pin()) && noninherit(req1->source_metadata_pin()) &&
          noninherit(req1->query_token()) && noninherit(req1->process_handle()) &&
          closed(strong_source) && no_token() && req1->is_current(),
          "Created composition binds request/definition/source/owner with exact metadata pins and typed coverage");

    // 4. 同 key 一致重放 Replayed
    auto req1_replay = table.capture_and_bind(make_input2(make_key(10), def_bytes), &failure);
    must(req1_replay != nullptr, "positive Replayed composition request");
    check(req1_replay->disposition() == TemporaryOwnerBindDisposition::Replayed &&
          req1_replay->owner() == req1->owner() &&
          req1_replay->source_metadata_pin() != req1->source_metadata_pin() &&
          req1_replay->is_current() && req1->is_current(),
          "consistent same-key replay returns Replayed sharing original owner and distinct owned path pins");

    // 5. 同 key 冲突拒绝（改 definition / mount_id / 替换磁盘 source / 不同 child），原 entry 完好
    {
        const auto alt_def = make_definition(watched_source, user_sid_str, 9, 8);
        check(!table.capture_and_bind(make_input2(make_key(10), alt_def), &failure) &&
              stage(failure, "request-conflict") && req1->is_current(),
              "same-key changed canonical definition rejects as request-conflict preserving original");
        const auto alt_mount_def = make_definition(watched_source, user_sid_str, 15, 7);
        check(!table.capture_and_bind(make_input2(make_key(10), alt_mount_def), &failure) &&
              stage(failure, "request-conflict") && req1->is_current(),
              "same-key changed mount ID rejects as request-conflict preserving original");

        Fixture other(L"fa0734");
        other.start(L"hold");
        PeerIdentity other_peer;
        must(capture_process_identity_from_handle(other.child.value, &other_peer), "conflict child");
        const auto other_lease = register_peer(*registry, other_peer, sec_id(4));
        auto conflict_in = make_input2(make_key(10), def_bytes);
        conflict_in.pipe = other.server.value;
        conflict_in.lease = other_lease;
        conflict_in.expected_manager_id = sec_id(4);
        check(!table.capture_and_bind(conflict_in, &failure) &&
              stage(failure, "owner-conflict") && req1->is_current(),
              "same-key different exact peer rejects as owner-conflict preserving original");
        must(other.finish(), "conflict child exits");

        // 同路径替换为不同文件对象：重放必须因 SourceObjectIdentity 冲突拒绝，不破坏原 entry 占用记录
        const std::wstring alt_leaf = L"swap_source.bin";
        const std::wstring alt_path = watched_root + L"\\" + alt_leaf;
        const std::wstring alt_saved = watched_root + L"\\swap_saved.bin";
        create_file(alt_path);
        const auto swap_def = make_definition(alt_path, user_sid_str, 11, 7);
        auto swap_req = table.capture_and_bind(make_input2(make_key(11), swap_def, alt_leaf), &failure);
        must(swap_req != nullptr, "create request before same-path object swap");
        rename_owned(alt_path, alt_saved);
        create_file(alt_path);
        check(!table.capture_and_bind(make_input2(make_key(11), swap_def, alt_leaf), &failure) &&
              stage(failure, "request-conflict") &&
              table.is_current(make_key(11), swap_req->owner()),
              "same-key same-path replaced SourceObjectIdentity rejects as request-conflict without compensating original owner");
        check(!swap_req->is_current(), "replaced disk source invalidates original view");
    }

    // 6. 并发同 key 相同 exact peer bind（双 pipe 同子进程）
    {
        DualFixture dual;
        dual.start();
        PeerIdentity dual_peer;
        must(capture_process_identity_from_handle(dual.child.value, &dual_peer), "dual child identity");
        const auto dual_lease = register_peer(*registry, dual_peer, sec_id(3));
        std::array<std::unique_ptr<SourceOwnerBoundRequest>, 2> results;
        std::array<SourceOwnerCompositionFailure, 2> failures_arr{};
        std::atomic<bool> go{false};
        const auto worker = [&](unsigned idx, HANDLE p) {
            SourceOwnerCompositionInput in;
            in.pipe = p;
            in.root = root.get();
            in.leaf = L"source.bin";
            in.request_key = make_key(12);
            in.definition_bytes = def_bytes;
            in.lease = dual_lease;
            in.expected_manager_id = sec_id(3);
            in.expected_epoch = epoch2;
            while (!go.load()) SwitchToThread();
            results[idx] = table.capture_and_bind(in, &failures_arr[idx]);
        };
        std::thread t0(worker, 0, dual.pipe1.value);
        std::thread t1(worker, 1, dual.pipe2.value);
        go.store(true);
        t0.join();
        t1.join();
        must(results[0] != nullptr && results[1] != nullptr, "both concurrent same-peer binds succeed");
        const unsigned creator =
            results[0]->disposition() == TemporaryOwnerBindDisposition::Created ? 0 : 1;
        check(results[creator]->disposition() == TemporaryOwnerBindDisposition::Created &&
              results[1 - creator]->disposition() == TemporaryOwnerBindDisposition::Replayed &&
              results[0]->owner() == results[1]->owner() &&
              results[0]->is_current() && results[1]->is_current(),
              "concurrent same-key same-peer bind emits one Created and one Replayed sharing exact owner");
        must(dual.finish(), "dual child exits cleanly");
    }

#ifdef FASTFS_TEST_WRAP_SOURCE_OWNER
    // 7. 阶段 6 返回前复核失败：Created 精确补偿，Replayed 严禁补偿
    {
        deny_post_bind_metadata_source = true;
        auto failed_create = table.capture_and_bind(make_input2(make_key(13), def_bytes), &failure);
        deny_post_bind_metadata_source = false;
        check(!failed_create && stage(failure, "source-post-bind-recheck"),
              "post-bind metadata recheck failure rejects Created request");
        check(!table.capture_and_bind(make_input2(make_key(13), def_bytes), &failure) &&
              stage(failure, "owner-revoked"),
              "Created post-bind failure compensated entry as permanent revoked tombstone");

        deny_post_bind_metadata_source = true;
        auto failed_replay = table.capture_and_bind(make_input2(make_key(10), def_bytes), &failure);
        deny_post_bind_metadata_source = false;
        check(!failed_replay && stage(failure, "source-post-bind-recheck") &&
              req1->is_current() && req1_replay->is_current(),
              "Replayed post-bind metadata failure MUST NOT compensate existing live owner");
        auto replay_after = table.capture_and_bind(make_input2(make_key(10), def_bytes), &failure);
        check(replay_after && replay_after->disposition() == TemporaryOwnerBindDisposition::Replayed &&
              replay_after->owner() == req1->owner(),
              "subsequent same-key replay still succeeds after transient Replayed post-bind failure");
    }
#else
    ++skips;
    std::printf("SKIP CreateFileW import wrap requires MinGW\n");
#endif

    // 8. 寿命分离、显式 revoke、表先析构、断 pipe vs 进程退出
    {
        auto req_exp = table.capture_and_bind(make_input2(make_key(14), def_bytes), &failure);
        must(req_exp != nullptr, "request before explicit revoke");
        const RequestPins exp_pins(*req_exp);
        check(table.revoke(make_key(14), req_exp->owner(), &failure) &&
              !req_exp->is_current(&failure) && exp_pins.owned_closed() && exp_pins.shared_live(),
              "explicit revoke invalidates view, closes owned path pins, and retains shared owner pins");
        req_exp.reset();

        auto req_drop = table.capture_and_bind(make_input2(make_key(15), def_bytes), &failure);
        must(req_drop != nullptr, "request for destructor non-revoke check");
        auto kept_owner = req_drop->owner();
        req_drop.reset();
        check(table.is_current(make_key(15), kept_owner),
              "destroying view closes owned pins without revoking table entry");

        // 表先析构场景
        std::unique_ptr<SourceOwnerBoundRequest> orphan_view;
        {
            SourceOwnerRequestRegistry temp_table(registry, {true});
            orphan_view = temp_table.capture_and_bind(make_input2(make_key(16), def_bytes), &failure);
            must(orphan_view != nullptr, "request in short-lived registry");
        }
        const RequestPins orphan_pins(*orphan_view);
        check(!orphan_view->is_current(&failure) && stage(failure, "composition-registry-gone") &&
              orphan_pins.owned_closed() && orphan_pins.shared_live(),
              "destroyed registry invalidates view and closes owned pins while retaining shared owner pins until view destruction");
        orphan_view.reset();
        check(orphan_pins.shared_closed(), "final view destruction releases remaining shared owner pins");
    }

    // 9. 256 容量上限（含 tombstone）与已有重放
    {
        SourceOwnerRequestRegistry full_table(registry, {true});
        for (unsigned i = 1; i < 256; ++i) {
            must(full_table.capture_and_bind(make_input2(make_key(i), def_bytes), &failure) != nullptr,
                 "fill 255 slots of bounded composition table");
        }
        auto slot256 = full_table.capture_and_bind(make_input2(make_key(256), def_bytes), &failure);
        must(slot256 != nullptr, "fill 256th slot");
        must(full_table.revoke(make_key(256), slot256->owner()), "tombstone 256th slot");
        check(!full_table.capture_and_bind(make_input2(make_key(257), def_bytes), &failure) &&
              stage(failure, "owner-capacity") && failure.error == ERROR_BUSY,
              "full 256-entry table including tombstone rejects new key with ERROR_BUSY");
        auto full_replay = full_table.capture_and_bind(make_input2(make_key(1), def_bytes), &failure);
        check(full_replay != nullptr && full_replay->disposition() == TemporaryOwnerBindDisposition::Replayed,
              "full table still allows valid same-key replay");
    }

#ifdef FASTFS_TEST_WRAP_SOURCE_OWNER
    // 10. MinGW 动态分配轨迹故障注入（按当次实测序列定位 Stage 4 发布前分配，禁止硬套历史序号）
    {
        // Stage 6 两次 is_current() 的 token_identity() 位于序列尾部 8 次分配（44,28,460,20 各两次），
        // 其紧前即为 Stage 4 TemporaryOwnerBindReceipt 及 Created 的 BoundTemporaryOwner / entry 发布分配。
        const auto is_stage6_tail = [](size_t total) {
            return total >= 16 &&
                   allocation_sizes[total - 8] == 44 && allocation_sizes[total - 4] == 44 &&
                   allocation_sizes[total - 5] == 20 && allocation_sizes[total - 1] == 20;
        };

        SourceOwnerRequestRegistry trace_table(registry, {true});
        arm_allocations();
        auto traced = trace_table.capture_and_bind(make_input2(make_key(300), def_bytes), &failure);
        trace_allocations = false;
        must(traced != nullptr && allocation_count <= allocation_sizes.size() &&
             is_stage6_tail(allocation_count),
             "trace successful Created composition allocations");
        const size_t c_end = allocation_count - 8;
        const size_t c_start = c_end - 3;
        must(allocation_sizes[c_end - 2] == sizeof(TemporaryOwnerBindReceipt),
             "locate Created TemporaryOwnerBindReceipt allocation before entry publication");
        std::printf("COMPOSITION_CREATED_ALLOCS total=%llu stage4_pub=%llu..%llu\n",
                    (unsigned long long)allocation_count,
                    (unsigned long long)c_start,
                    (unsigned long long)c_end);
        bool all_faults_clean = true;
        for (size_t target = c_start; target <= c_end; ++target) {
            SourceOwnerRequestRegistry fault_table(registry, {true});
            arm_allocations(target);
            auto failed = fault_table.capture_and_bind(make_input2(make_key(301), def_bytes), &failure);
            trace_allocations = false;
            if (failed != nullptr || !injected || !no_token()) {
                all_faults_clean = false;
                break;
            }
            auto retry = fault_table.capture_and_bind(make_input2(make_key(301), def_bytes), &failure);
            if (!retry || retry->disposition() != TemporaryOwnerBindDisposition::Created ||
                !retry->is_current()) {
                all_faults_clean = false;
                break;
            }
        }
        check(all_faults_clean, "Stage 4 publication allocation failures leave zero orphan entries and allow clean Created retry");

        arm_allocations();
        auto replay_traced = trace_table.capture_and_bind(make_input2(make_key(300), def_bytes), &failure);
        trace_allocations = false;
        must(replay_traced != nullptr && allocation_count <= allocation_sizes.size() &&
             is_stage6_tail(allocation_count),
             "trace Replayed composition allocations");
        const size_t r_receipt = allocation_count - 8;
        must(allocation_sizes[r_receipt - 1] == sizeof(TemporaryOwnerBindReceipt),
             "locate Replayed TemporaryOwnerBindReceipt allocation");
        arm_allocations(r_receipt);
        auto replay_fault = trace_table.capture_and_bind(make_input2(make_key(300), def_bytes), &failure);
        trace_allocations = false;
        check(!replay_fault && injected && traced->is_current(),
              "Replayed receipt allocation failure preserves original current entry");
        auto replay_ok = trace_table.capture_and_bind(make_input2(make_key(300), def_bytes), &failure);
        check(replay_ok && replay_ok->disposition() == TemporaryOwnerBindDisposition::Replayed &&
              replay_ok->owner() == traced->owner(),
              "retry after Replayed allocation failure remains Replayed");
    }
#endif

    // 11. 仅断 pipe 不撤销；子进程正常退出后永久失效并关闭自有 pin
    DisconnectNamedPipe(fixture.server.value);
    fixture.server.close();
    check(req1->is_current() && req1_replay->is_current(),
          "closing single request pipe alone does not revoke live composition request");
    must(fixture.finish(), "original owned child exits cleanly");
    check(!req1->is_current(&failure) && pins1.owned_closed() && pins1.shared_live(),
          "child process exit invalidates request, closes owned pins, and retains shared owner pins until view release");
    req1.reset();
    req1_replay.reset();
    check(no_token(), "all paths restore original thread identity");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    if (argc == 5 && std::strcmp(argv[1], "--fixture-peer-dual") == 0) return child_dual_main(argv[2], argv[3], argv[4]);
    if (argc != 1) return 2;
    try { run(); }
    catch (const std::exception &error) {
        trace_allocations = false;
        std::printf("FATAL %s\n", error.what());
        ++failures;
    }
    std::printf("%u PASS / %u FAIL / %u SKIP\n", passes, failures, skips);
    return failures ? 1 : 0;
}
