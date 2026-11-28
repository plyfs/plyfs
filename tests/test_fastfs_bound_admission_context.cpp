#include "runtime/service/bound_admission_context.h"
#include "runtime/service/service_pipe_security.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "fixtures/fastfs_peer_capture_fixture.h"
#include "support/carrier_bootstrap_fixture.h"

#include <bcrypt.h>
#include <cstring>
#include <cwchar>
#include <sddl.h>
#include <winioctl.h>
#include <winternl.h>

#include <cstdio>
#include <cstring>
#include <type_traits>

using namespace fastfs::service;
using namespace fastfs::manager;
using namespace fastfs::security;
using namespace fastfs::tests;
using namespace fastfs::test::peer_capture_fixture;

static_assert(!std::is_default_constructible_v<BoundAdmissionContext>);
static_assert(!std::is_copy_constructible_v<BoundAdmissionContext>);
static_assert(!std::is_move_constructible_v<BoundAdmissionContext>);
static_assert(!std::is_constructible_v<BoundAdmissionContext, UserAdmissionFacts>);

namespace {
unsigned passes = 0, failures = 0, source_opens = 0, mount_opens = 0;
std::wstring work, watched_source, watched_mount;
HANDLE strong_source = nullptr, strong_mount = nullptr;
bool strong_source_closed = false, strong_mount_closed = false;
bool saw_mount_write_dac = false, mount_open_in_impersonation = false;
bool fail_random = false;
bool deny_post_bind_metadata = false;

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

bool stage(const BoundAdmissionContextFailure &failure, const char *name)
{
    return failure.error != ERROR_SUCCESS && std::strcmp(failure.stage, name) == 0;
}

SecurityId sec_id(uint8_t b)
{
    SecurityId id{};
    id[0] = b;
    return id;
}

fastfs_runtime_id rt_id(uint8_t b)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = b;
    return id;
}

fastfs_request_key make_key(unsigned n)
{
    fastfs_request_key k{};
    k.struct_size = sizeof(k);
    k.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&k.client_id);
    k.client_id.bytes[0] = 3;
    k.request_id = k.client_id;
    k.request_id.bytes[0] = static_cast<uint8_t>(n);
    k.request_id.bytes[1] = static_cast<uint8_t>(n >> 8);
    return k;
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
         "sid text");
    std::wstring result(text);
    LocalFree(text);
    return result;
}

std::wstring hex_id(const fastfs_runtime_id &id)
{
    const wchar_t *digits = L"0123456789abcdef";
    std::wstring out;
    for (auto byte : id.bytes) {
        out += digits[byte >> 4];
        out += digits[byte & 15];
    }
    return out;
}

MountDirectoryIdentity to_dir_id(const fastfs_mount_directory_identity_v1 &value)
{
    MountDirectoryIdentity out;
    out.volume_serial = value.volume_serial;
    std::memcpy(out.file_id.data(), value.file_id, out.file_id.size());
    return out;
}

bool set_dacl(const std::wstring &path, PSECURITY_DESCRIPTOR sd)
{
    PACL acl = nullptr;
    BOOL present = FALSE, ignored = FALSE;
    return GetSecurityDescriptorDacl(sd, &present, &acl, &ignored) && present && acl != nullptr &&
           SetNamedSecurityInfoW(
               const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
               DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
               nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
}

bool leaf_policy(const std::wstring &path, const std::wstring &user, const std::wstring &provider)
{
    std::vector<unsigned char> sd;
    return build_carrier_namespace_security(CarrierNamespaceRole::Leaf, user, provider, &sd, nullptr) &&
           set_dacl(path, sd.data());
}

bool private_policy(const std::wstring &path, const std::wstring &user)
{
    FixtureDescriptor sd(user, false);
    return sd.value != nullptr && set_dacl(path, sd.value);
}

bool deny_write_dac_policy(const std::wstring &path, const std::wstring &user)
{
    const std::wstring sddl = L"D:P(D;;0x40000;;;WD)(A;;0x20000;;;S-1-3-4)(A;;0x120089;;;" + user + L")";
    PSECURITY_DESCRIPTOR sd = nullptr;
    const bool ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) &&
                    set_dacl(path, sd);
    if (sd != nullptr) LocalFree(sd);
    return ok;
}

bool create_junction(const std::wstring &link_dir, const std::wstring &target_dir)
{
    if (!CreateDirectoryW(link_dir.c_str(), nullptr)) return false;
    Handle h{CreateFileW(link_dir.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (h.value == INVALID_HANDLE_VALUE) return false;
    const std::wstring subst = L"\\??\\" + target_dir;
    const uint16_t subst_bytes = static_cast<uint16_t>(subst.size() * sizeof(wchar_t));
    const uint16_t print_bytes = static_cast<uint16_t>(target_dir.size() * sizeof(wchar_t));
    const uint16_t path_bytes = static_cast<uint16_t>(subst_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t));
    const size_t total = 8 + 8 + path_bytes;
    std::vector<uint8_t> buf(total, 0);
    const auto put16 = [&](size_t off, uint16_t v) { std::memcpy(buf.data() + off, &v, 2); };
    const auto put32 = [&](size_t off, uint32_t v) { std::memcpy(buf.data() + off, &v, 4); };
    put32(0, IO_REPARSE_TAG_MOUNT_POINT);
    put16(4, static_cast<uint16_t>(8 + path_bytes));
    put16(8, 0);
    put16(10, subst_bytes);
    put16(12, static_cast<uint16_t>(subst_bytes + sizeof(wchar_t)));
    put16(14, print_bytes);
    std::memcpy(buf.data() + 16, subst.data(), subst_bytes);
    std::memcpy(buf.data() + 16 + subst_bytes + sizeof(wchar_t), target_dir.data(), print_bytes);
    DWORD returned = 0;
    return DeviceIoControl(h.value, FSCTL_SET_REPARSE_POINT, buf.data(), static_cast<DWORD>(buf.size()),
                           nullptr, 0, &returned, nullptr) != FALSE;
}

void create_source_file(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), FILE_WRITE_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "CREATE_NEW synthetic source");
    const char data[] = "FA07.35 synthetic source";
    DWORD written = 0;
    must(WriteFile(h.value, data, sizeof(data), &written, nullptr) && written == sizeof(data),
         "write synthetic source");
}

void rename_owned(const std::wstring &from, const std::wstring &to)
{
    must(MoveFileW(from.c_str(), to.c_str()), "rename owned file");
}

struct CarrierFixture final {
    std::wstring carrier_root;
    std::wstring leaf_path;
    std::wstring safe_child;
    std::wstring nested_dir;
    std::wstring nested_child;
    std::vector<CarrierBootstrapRecord> records;
    CarrierBinding base_binding;
};

CarrierFixture build_carrier_fixture(const std::wstring &carrier_root, HANDLE user_token,
                                     const std::wstring &user_sid, uint8_t mount_byte)
{
    CarrierFixture out;
    out.carrier_root = carrier_root;
    must(fixture_create_directory(carrier_root, user_sid), "create carrier fixture root");
    CarrierBootstrapNative native;
    must(native.install_fixture(carrier_root) && native.prepare_fixture(user_token, &out.records),
         "prepare native carrier fixture");
    const auto &r = out.records;
    auto &b = out.base_binding;
    b.installation_config_id = r[0].installation_config_id;
    b.bootstrap_id = r[1].bootstrap_id;
    b.installation_parent = r[0].object_path;
    b.anchor = r[1].object_path;
    b.user_sid = user_sid;
    b.provider_sid = r[0].provider_sid;
    b.parent_identity = to_dir_id(r[0].object_identity);
    b.anchor_identity = to_dir_id(r[1].object_identity);
    b.user_identity = to_dir_id(r[2].object_identity);
    b.mounts_identity = to_dir_id(r[3].object_identity);
    b.mount_id = rt_id(mount_byte);
    b.leaf_path = r[3].object_path + L"\\" + hex_id(b.mount_id);

    out.leaf_path = b.leaf_path;
    out.safe_child = b.leaf_path + L"\\safe.txt";
    out.nested_dir = b.leaf_path + L"\\nested";
    out.nested_child = out.nested_dir + L"\\safe.txt";

    must(fixture_create_directory(b.leaf_path, user_sid) &&
         fixture_write_new(out.safe_child, user_sid, {1, 2, 3}) &&
         fixture_create_directory(out.nested_dir, user_sid) &&
         fixture_write_new(out.nested_child, user_sid, {4, 5, 6}) &&
         leaf_policy(out.safe_child, b.user_sid, b.provider_sid) &&
         leaf_policy(out.nested_child, b.user_sid, b.provider_sid) &&
         leaf_policy(out.nested_dir, b.user_sid, b.provider_sid) &&
         leaf_policy(b.leaf_path, b.user_sid, b.provider_sid),
         "populate readonly carrier leaf subtree");
    fastfs_mount_directory_identity_v1 actual_leaf{};
    must(fastfs::contracts::capture_mount_directory_identity(b.leaf_path, &actual_leaf, nullptr),
         "capture leaf FileIdInfo");
    b.leaf_identity = to_dir_id(actual_leaf);
    must(validate_carrier_binding(b), "validate fixture CarrierBinding");
    return out;
}

std::vector<uint8_t> encode_def(const CarrierBinding &binding, const std::wstring &source_path,
                                uint64_t revision = 7, const std::string &upper_path = {})
{
    BoundMountDefinition def;
    def.definition.mount_id = binding.mount_id;
    def.definition.revision = revision;
    def.definition.frontend = FASTFS_FRONTEND_PROJFS;
    def.definition.requested_budget_bytes = 4096;
    def.definition.source = utf8(source_path);
    def.definition.mount_point = utf8(binding.leaf_path);
    def.definition.upper_path = upper_path;
    fastfs_mount_directory_identity_v1_init(&def.definition.directory_identity);
    def.definition.directory_identity.volume_serial = binding.leaf_identity.volume_serial;
    std::memcpy(def.definition.directory_identity.file_id,
                binding.leaf_identity.file_id.data(), 16);
    def.binding = binding;
    std::vector<uint8_t> bytes;
    must(encode_bound_mount_definition(def, &bytes, {true}), "encode v4 BoundMountDefinition");
    return bytes;
}

RegistrationLease register_peer(ServiceSecurityRegistry &registry, const PeerIdentity &peer,
                                SecurityId manager = sec_id(1))
{
    RegistrationChallenge challenge;
    RegistrationLease lease;
    must(registry.begin_registration(manager, RegistrationRole::Manager, peer, &challenge) &&
         registry.complete_registration(challenge, peer, &lease),
         "register in-memory peer");
    return lease;
}

struct ContextPins final {
    HANDLE token, process, root, source, mount;
    explicit ContextPins(const BoundAdmissionContext &ctx)
        : token(ctx.query_token()), process(ctx.process_handle()),
          root(ctx.root_metadata_pin()), source(ctx.source_metadata_pin()),
          mount(ctx.mount_metadata_pin()) {}
    bool owned_closed() const { return closed(root) && closed(source) && closed(mount); }
    bool shared_live() const { return !closed(token) && !closed(process); }
    bool shared_closed() const { return closed(token) && closed(process); }
};

} // namespace

#ifdef FASTFS_TEST_WRAP_BOUND_ADMISSION
namespace {
HANDLE WINAPI wrapped_create(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                             DWORD disposition, DWORD flags, HANDLE template_file)
{
    using Function = decltype(&CreateFileW);
    static const auto real =
        reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CreateFileW"));
    if (deny_post_bind_metadata && no_token() &&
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
        strong_source_closed = false;
    }
    if (!watched_mount.empty() && watched_mount == name &&
        access == (FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)) {
        ++mount_opens;
        strong_mount = result;
        strong_mount_closed = false;
        saw_mount_write_dac = true;
        mount_open_in_impersonation = !no_token();
    }
    SetLastError(error);
    return result;
}

BOOL WINAPI wrapped_close_handle(HANDLE handle)
{
    using CloseFn = decltype(&CloseHandle);
    static const auto real_close =
        reinterpret_cast<CloseFn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CloseHandle"));
    if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
        if (handle == strong_source) strong_source_closed = true;
        if (handle == strong_mount) strong_mount_closed = true;
    }
    return real_close(handle);
}
} // namespace

BOOL WINAPI wrapped_lookup_account_name(LPCWSTR system,
                                        LPCWSTR account,
                                        PSID sid,
                                        LPDWORD sid_bytes,
                                        LPWSTR domain,
                                        LPDWORD domain_chars,
                                        PSID_NAME_USE use)
{
    using LookupFn = decltype(&LookupAccountNameW);
    static LookupFn real_lookup = []() -> LookupFn {
        HMODULE advapi = ::GetModuleHandleW(L"advapi32.dll");
        if (!advapi) advapi = ::LoadLibraryW(L"advapi32.dll");
        return advapi
            ? reinterpret_cast<LookupFn>(::GetProcAddress(advapi, "LookupAccountNameW"))
            : nullptr;
    }();
    if (real_lookup && real_lookup(system, account, sid, sid_bytes, domain, domain_chars, use)) {
        return TRUE;
    }
    const DWORD real_err = ::GetLastError();
    if (real_err != ERROR_INSUFFICIENT_BUFFER && system == nullptr && account != nullptr &&
        ::_wcsicmp(account, L"NT SERVICE\\FastFS") == 0) {
        std::vector<uint8_t> derived;
        DWORD derive_err = ERROR_SUCCESS;
        if (!fastfs::service::derive_fastfs_service_sid(&derived, &derive_err) || derived.empty()) {
            ::SetLastError(derive_err != ERROR_SUCCESS ? derive_err : real_err);
            return FALSE;
        }
        if (!sid_bytes || !domain_chars) {
            ::SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        const DWORD needed_sid = static_cast<DWORD>(derived.size());
        static constexpr wchar_t kDomain[] = L"NT SERVICE";
        static constexpr DWORD kDomainCharsNoNul = 10;
        static constexpr DWORD kDomainCharsWithNul = 11;
        const bool need_more = (*sid_bytes < needed_sid) || (*domain_chars < kDomainCharsWithNul) ||
                               !sid || !domain;
        *sid_bytes = needed_sid;
        if (need_more) {
            *domain_chars = kDomainCharsWithNul;
            ::SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        std::memcpy(sid, derived.data(), needed_sid);
        std::memcpy(domain, kDomain, sizeof(kDomain));
        *domain_chars = kDomainCharsNoNul;
        if (use) *use = SidTypeWellKnownGroup;
        ::SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    ::SetLastError(real_err);
    return FALSE;
}

extern "C" {
decltype(&CreateFileW) __wrap___imp_CreateFileW = wrapped_create;
decltype(&CloseHandle) __wrap___imp_CloseHandle = wrapped_close_handle;
decltype(&LookupAccountNameW) __wrap___imp_LookupAccountNameW = wrapped_lookup_account_name;

NTSTATUS WINAPI __real_BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);
NTSTATUS WINAPI __wrap_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, PUCHAR buffer, ULONG size, ULONG flags)
{
    if (fail_random) return static_cast<NTSTATUS>(0xC0000001L);
    return __real_BCryptGenRandom(algorithm, buffer, size, flags);
}
}
#endif

namespace {
void run()
{
    wchar_t cwd[32768]{};
    const DWORD cwd_len = GetCurrentDirectoryW(32768, cwd);
    must(cwd_len != 0 && cwd_len < 32768, "cwd");
    work.assign(cwd, cwd_len);
    must(work.find(L"\\test-work\\test_fastfs_bound_admission_context") != std::wstring::npos,
         "isolated named CTest working directory");
    check(no_token(), "entry thread has no impersonation token");

    const std::wstring pid_tag = std::to_wstring(GetCurrentProcessId()) + L"-" +
                                 std::to_wstring(GetTickCount64() % 100000);
    const std::wstring policy_root = work + L"\\p" + pid_tag;
    must(CreateDirectoryW(policy_root.c_str(), nullptr), "create isolated test policy dir");
    must(SetEnvironmentVariableW(L"FASTFS_MOUNT_POLICY_FILE",
                                 (policy_root + L"\\absent-policy.ini").c_str()),
         "isolate policy path");
    MountAuditPolicy policy;
    policy.reparse = ReparsePolicy::kFail;
    set_mount_audit_policy_for_test(policy);

    auto src_root = create_source_read_fixture_root(work, {true});
    must(src_root != nullptr, "create unique source root");
    watched_source = src_root->path() + L"\\source.bin";
    create_source_file(watched_source);

    Fixture fixture(L"fa0735");
    fixture.start(L"hold");
    PeerIdentity actual;
    must(capture_process_identity_from_handle(fixture.child.value, &actual), "capture child peer");
    const std::wstring user_sid_str = sid_text(actual.user_sid);

    Handle proc_token;
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open process query token");
    const std::wstring carrier_root = work + L"\\c" + pid_tag;
    auto carrier = build_carrier_fixture(carrier_root, proc_token.value, user_sid_str, 9);
    watched_mount = carrier.leaf_path;
    const auto def_bytes = encode_def(carrier.base_binding, watched_source);

    auto registry = std::make_shared<ServiceSecurityRegistry>();
    auto foreign_registry = std::make_shared<ServiceSecurityRegistry>();
    auto lease = register_peer(*registry, actual);
    auto foreign_lease = register_peer(*foreign_registry, actual);
    const SecurityId manager = sec_id(1);
    const uint64_t epoch = registry->service_epoch();

    const auto make_input = [&](const fastfs_request_key &k, const std::vector<uint8_t> &def,
                                uint32_t roles = kBoundAdmissionRequiredRoles) {
        BoundAdmissionContextInput in;
        in.pipe = fixture.server.value;
        in.root = src_root.get();
        in.leaf = L"source.bin";
        in.request_key = k;
        in.definition_bytes = def;
        in.lease = lease;
        in.expected_manager_id = manager;
        in.expected_epoch = epoch;
        in.requested_roles = roles;
        return in;
    };

    BoundAdmissionContextFailure failure;
    BoundAdmissionContextRegistry disabled(registry);
    auto table_owner = std::make_unique<BoundAdmissionContextRegistry>(
        registry, BoundAdmissionContextOptions{true, ReparsePolicy::kFail});
    auto &table = *table_owner;

    // 1. 阶段 1 纯内存零副作用拒绝（source_opens == 0 && mount_opens == 0）
    const unsigned s0 = source_opens, m0 = mount_opens;
    check(!disabled.admit_fixture(carrier_root, make_input(make_key(1), def_bytes), &failure) &&
          stage(failure, "disabled"),
          "bound admission registry defaults off");
    check(!table.admit_fixture(carrier_root,
                               make_input(make_key(1), def_bytes,
                                          static_cast<uint32_t>(CoveredPathRole::SourceReadExistingFile)),
                               &failure) &&
          stage(failure, "unsupported-role"),
          "source-only role mask rejected for full BoundAdmissionContext");
    check(!table.admit_fixture(carrier_root,
                               make_input(make_key(1), def_bytes,
                                          kBoundAdmissionRequiredRoles |
                                          static_cast<uint32_t>(CoveredPathRole::UpperWrite)),
                               &failure) &&
          stage(failure, "unsupported-role"),
          "uncovered UpperWrite role rejected explicitly");
    check(!table.admit_fixture(carrier_root,
                               make_input(make_key(1), def_bytes,
                                          kBoundAdmissionRequiredRoles |
                                          static_cast<uint32_t>(CoveredPathRole::MountParentPlacement)),
                               &failure) &&
          stage(failure, "unsupported-role"),
          "uncovered MountParentPlacement role rejected explicitly");
    {
        const auto upper_def = encode_def(carrier.base_binding, watched_source, 7, "D:\\upper");
        check(!table.admit_fixture(carrier_root, make_input(make_key(1), upper_def), &failure) &&
              stage(failure, "unsupported-upper-role"),
              "non-empty upper_path rejected without skipping");
    }
    {
        std::vector<uint8_t> bad_def = def_bytes;
        bad_def[0] ^= 0xFF;
        check(!table.admit_fixture(carrier_root, make_input(make_key(1), bad_def), &failure) &&
              stage(failure, "definition-codec"),
              "corrupted v4 definition rejected");
    }
    {
        const fastfs_mount_id wrong_mount = rt_id(55);
        auto in = make_input(make_key(1), def_bytes);
        in.expected_mount_id = &wrong_mount;
        check(!table.admit_fixture(carrier_root, in, &failure) && stage(failure, "mount-id-mismatch"),
              "expected mount ID mismatch rejected");
    }
    {
        const auto wrong_src = encode_def(carrier.base_binding, src_root->path() + L"\\other.bin");
        check(!table.admit_fixture(carrier_root, make_input(make_key(1), wrong_src), &failure) &&
              stage(failure, "source-path-mismatch"),
              "source path mismatch rejected");
    }
#ifdef FASTFS_TEST_WRAP_BOUND_ADMISSION
    check(source_opens == s0 && mount_opens == m0, "all stage 1 rejections cause zero OS opens");
#endif

    // 2. 阶段 2 IO=0 拒绝（SID 错配、foreign lease、未 ready）
    {
        auto mismatch_b = carrier.base_binding;
        mismatch_b.user_sid = L"S-1-5-21-999-888-777-1001";
        mismatch_b.leaf_path = mismatch_b.anchor + L"\\" + mismatch_b.user_sid + L"\\mounts\\" + hex_id(mismatch_b.mount_id);
        const auto mismatch_def = encode_def(mismatch_b, watched_source);
        const unsigned bs = source_opens, bm = mount_opens;
        check(!table.admit_fixture(carrier_root, make_input(make_key(2), mismatch_def), &failure) &&
              stage(failure, "source-binding-user-sid") && source_opens == bs && mount_opens == bm,
              "OS user SID mismatch with binding rejects before source/mount IO");

        auto foreign_in = make_input(make_key(2), def_bytes);
        foreign_in.lease = foreign_lease;
        foreign_in.expected_epoch = foreign_lease.service_epoch;
        check(!table.admit_fixture(carrier_root, foreign_in, &failure) &&
              stage(failure, "source-registration-before") && source_opens == bs && mount_opens == bm,
              "foreign lease rejects before source/mount IO");

        fail_random = true;
        const bool restarted = registry->restart();
        fail_random = false;
        must(!restarted, "RNG restart fail");
        check(!table.admit_fixture(carrier_root, make_input(make_key(2), def_bytes), &failure) &&
              stage(failure, "source-registration-before") && source_opens == bs && mount_opens == bm,
              "not-ready registry rejects before source/mount IO");
        must(registry->restart(), "recover registry");
    }
    const uint64_t epoch2 = registry->service_epoch();
    lease = register_peer(*registry, actual);
    const auto make_input2 = [&](const fastfs_request_key &k, const std::vector<uint8_t> &def) {
        BoundAdmissionContextInput in;
        in.pipe = fixture.server.value;
        in.root = src_root.get();
        in.leaf = L"source.bin";
        in.request_key = k;
        in.definition_bytes = def;
        in.lease = lease;
        in.expected_manager_id = manager;
        in.expected_epoch = epoch2;
        return in;
    };

    // 3. 阶段 2 mount 控制探测拒绝（缺失 leaf、非目录 leaf、identity 错配）
    {
        auto missing_b = carrier.base_binding;
        missing_b.mount_id = rt_id(21);
        missing_b.leaf_path = carrier.records[3].object_path + L"\\" + hex_id(missing_b.mount_id);
        check(!table.admit_fixture(carrier_root, make_input2(make_key(3), encode_def(missing_b, watched_source)), &failure) &&
              stage(failure, "mount-open"),
              "missing mount leaf fails in stage 2 mount-open");

        auto file_b = carrier.base_binding;
        file_b.mount_id = rt_id(22);
        file_b.leaf_path = carrier.records[3].object_path + L"\\" + hex_id(file_b.mount_id);
        must(fixture_write_new(file_b.leaf_path, user_sid_str, {9}), "create file at leaf path");
        FILE_ID_INFO raw_file_id{};
        {
            Handle fh{CreateFileW(file_b.leaf_path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            must(fh.value != INVALID_HANDLE_VALUE &&
                 GetFileInformationByHandleEx(fh.value, FileIdInfo, &raw_file_id, sizeof(raw_file_id)),
                 "file id");
        }
        file_b.leaf_identity.volume_serial = raw_file_id.VolumeSerialNumber;
        std::memcpy(file_b.leaf_identity.file_id.data(), raw_file_id.FileId.Identifier, 16);
        check(!table.admit_fixture(carrier_root, make_input2(make_key(3), encode_def(file_b, watched_source)), &failure) &&
              stage(failure, "mount-object"),
              "non-directory mount target fails as mount-object");

        auto wrong_id_b = carrier.base_binding;
        wrong_id_b.leaf_identity.file_id[0] ^= 0x80;
        check(!table.admit_fixture(carrier_root, make_input2(make_key(3), encode_def(wrong_id_b, watched_source)), &failure) &&
              stage(failure, "mount-identity"),
              "mismatched mount FileIdInfo fails as mount-identity");

        auto no_wdac_b = carrier.base_binding;
        no_wdac_b.mount_id = rt_id(23);
        no_wdac_b.leaf_path = carrier.records[3].object_path + L"\\" + hex_id(no_wdac_b.mount_id);
        must(fixture_create_directory(no_wdac_b.leaf_path, user_sid_str), "create no-wdac dir");
        FILE_ID_INFO no_wdac_id{};
        {
            Handle nh{CreateFileW(no_wdac_b.leaf_path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            must(nh.value != INVALID_HANDLE_VALUE &&
                 GetFileInformationByHandleEx(nh.value, FileIdInfo, &no_wdac_id, sizeof(no_wdac_id)),
                 "no-wdac id");
        }
        no_wdac_b.leaf_identity.volume_serial = no_wdac_id.VolumeSerialNumber;
        std::memcpy(no_wdac_b.leaf_identity.file_id.data(), no_wdac_id.FileId.Identifier, 16);
        must(deny_write_dac_policy(no_wdac_b.leaf_path, user_sid_str), "deny WRITE_DAC on leaf");
        check(!table.admit_fixture(carrier_root, make_input2(make_key(3), encode_def(no_wdac_b, watched_source)), &failure) &&
              stage(failure, "mount-open") && failure.error == ERROR_ACCESS_DENIED,
              "read-only mount leaf missing WRITE_DAC fails as stage 2 mount-open");

        auto junc_b = carrier.base_binding;
        junc_b.mount_id = rt_id(24);
        junc_b.leaf_path = carrier.records[3].object_path + L"\\" + hex_id(junc_b.mount_id);
        const std::wstring junc_target = work + L"\\jt" + pid_tag;
        must(CreateDirectoryW(junc_target.c_str(), nullptr) && create_junction(junc_b.leaf_path, junc_target),
             "create non-ProjFS junction");
        FILE_ID_INFO junc_id{};
        {
            Handle jh{CreateFileW(junc_b.leaf_path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            must(jh.value != INVALID_HANDLE_VALUE &&
                 GetFileInformationByHandleEx(jh.value, FileIdInfo, &junc_id, sizeof(junc_id)),
                 "junction id");
        }
        junc_b.leaf_identity.volume_serial = junc_id.VolumeSerialNumber;
        std::memcpy(junc_b.leaf_identity.file_id.data(), junc_id.FileId.Identifier, 16);
        check(!table.admit_fixture(carrier_root, make_input2(make_key(3), encode_def(junc_b, watched_source)), &failure) &&
              stage(failure, "mount-object") && failure.error == ERROR_NOT_SUPPORTED,
              "non-ProjFS reparse junction fails as stage 2 mount-object");
    }

    // 4. 阶段 3 CarrierBindingAudit 拒绝（不污染 owner 表）
    {
        const std::wstring bad_carrier_root = work + L"\\b" + pid_tag;
        auto bad_carrier = build_carrier_fixture(bad_carrier_root, proc_token.value, user_sid_str, 31);
        must(private_policy(bad_carrier.nested_child, user_sid_str), "make nested carrier child writable");
        const auto bad_def = encode_def(bad_carrier.base_binding, watched_source);
        check(!table.admit_fixture(bad_carrier_root, make_input2(make_key(4), bad_def), &failure) &&
              stage(failure, "carrier-binding-audit") && !failure.detail.empty(),
              "writable nested carrier entry rejected at stage 3 before owner table touch");
        // 修复权限后同 key 仍可作为 Created（证明上面确实零 tombstone 污染）
        must(leaf_policy(bad_carrier.nested_child, bad_carrier.base_binding.user_sid,
                         bad_carrier.base_binding.provider_sid),
             "restore nested carrier child readonly ACL");
        auto after_fix = table.admit_fixture(bad_carrier_root, make_input2(make_key(4), bad_def), &failure);
        check(after_fix != nullptr && after_fix->disposition() == TemporaryOwnerBindDisposition::Created,
              "stage 3 audit failure left zero tombstone allowing clean Created after policy fix");

        auto mutated_parent_b = carrier.base_binding;
        mutated_parent_b.parent_identity.file_id[0] ^= 0x40;
        check(!table.admit_fixture(carrier_root, make_input2(make_key(5), encode_def(mutated_parent_b, watched_source)), &failure) &&
              stage(failure, "carrier-binding-audit"),
              "parent_identity mutation rejected at stage 3 CarrierBindingAudit");
    }

    // 5. 正向 Created 完整 BoundAdmissionContext + UserAdmissionFacts v1
    saw_mount_write_dac = false;
    mount_open_in_impersonation = false;
    const auto k10 = make_key(10);
    auto ctx1 = table.admit_fixture(carrier_root, make_input2(k10, def_bytes), &failure);
    must(ctx1 != nullptr, "positive Created BoundAdmissionContext");
    const ContextPins pins1(*ctx1);
    const auto cov1 = ctx1->role_coverage();
    const auto &facts1 = ctx1->user_admission_facts();
    std::vector<uint8_t> encoded_facts;
    const bool ok5 = ctx1->disposition() == TemporaryOwnerBindDisposition::Created &&
          failure.error == ERROR_SUCCESS &&
#ifdef FASTFS_TEST_WRAP_BOUND_ADMISSION
          saw_mount_write_dac && mount_open_in_impersonation &&
          strong_source_closed && strong_mount_closed &&
#endif
          no_token() &&
          cov1.source_read_existing_file && cov1.mount_control && cov1.carrier_binding_audit &&
          !cov1.mount_parent_placement && !cov1.upper_write &&
          access_is(ctx1->root_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES) &&
          access_is(ctx1->source_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES) &&
          access_is(ctx1->mount_metadata_pin(), READ_CONTROL | FILE_READ_ATTRIBUTES) &&
          access_is(ctx1->query_token(), TOKEN_QUERY) &&
          access_is(ctx1->process_handle(), PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) &&
          noninherit(ctx1->root_metadata_pin()) && noninherit(ctx1->source_metadata_pin()) &&
          noninherit(ctx1->mount_metadata_pin()) &&
          validate_user_admission_facts(facts1) &&
          encode_user_admission_facts(facts1, &encoded_facts, {true}) &&
          facts1.accepted_service_epoch == epoch2 &&
          facts1.manager_id == manager &&
          facts1.manager_pid == ctx1->peer_identity().process_id &&
          facts1.user_sid == ctx1->peer_identity().user_sid &&
          ctx1->carrier_audit_snapshot() != nullptr &&
          ctx1->carrier_audit_snapshot()->scanned_entries == 3 &&
          ctx1->is_current();
    check(ok5,
          "Created BoundAdmissionContext binds source/mount/carrier pins, audit snapshot, and UserAdmissionFacts v1");

    // 6. 同 key 一致重放 Replayed & 冲突保持原 entry
    auto ctx1_replay = table.admit_fixture(carrier_root, make_input2(k10, def_bytes), &failure);
    must(ctx1_replay != nullptr, "positive Replayed BoundAdmissionContext");
    check(ctx1_replay->disposition() == TemporaryOwnerBindDisposition::Replayed &&
          ctx1_replay->owner() == ctx1->owner() &&
          ctx1_replay->mount_metadata_pin() != ctx1->mount_metadata_pin() &&
          ctx1_replay->is_current() && ctx1->is_current(),
          "consistent same-key replay shares original owner and holds distinct owned pins");

    const auto alt_def = encode_def(carrier.base_binding, watched_source, 99);
    check(!table.admit_fixture(carrier_root, make_input2(k10, alt_def), &failure) &&
          stage(failure, "request-conflict") && ctx1->is_current(),
          "same-key changed definition rejected as request-conflict preserving original");

    {
        Fixture other(L"fa0735");
        other.start(L"hold");
        PeerIdentity other_peer;
        must(capture_process_identity_from_handle(other.child.value, &other_peer), "capture conflict peer");
        const auto other_lease = register_peer(*registry, other_peer, sec_id(4));
        auto other_in = make_input2(k10, def_bytes);
        other_in.pipe = other.server.value;
        other_in.lease = other_lease;
        other_in.expected_manager_id = sec_id(4);
        check(!table.admit_fixture(carrier_root, other_in, &failure) &&
              stage(failure, "owner-conflict") && ctx1->is_current(),
              "same-key different process rejected as owner-conflict preserving original");
        must(other.finish(), "conflict peer exits");
    }

    {
        auto scoped_ctx = table.admit_fixture(carrier_root, make_input2(make_key(16), def_bytes), &failure);
        must(scoped_ctx != nullptr && scoped_ctx->disposition() == TemporaryOwnerBindDisposition::Created,
             "create scoped BoundAdmissionContext");
        const auto scoped_owner = scoped_ctx->owner();
        scoped_ctx.reset();
        auto after_destroy = table.admit_fixture(carrier_root, make_input2(make_key(16), def_bytes), &failure);
        check(after_destroy != nullptr &&
              after_destroy->disposition() == TemporaryOwnerBindDisposition::Replayed &&
              after_destroy->owner() == scoped_owner &&
              after_destroy->is_current(),
              "destroying BoundAdmissionContext view does not auto-revoke table entry");
    }

    // 7. 阶段 6 返回前复核失败：Created 精确补偿，Replayed 严禁补偿
#ifdef FASTFS_TEST_WRAP_BOUND_ADMISSION
    {
        deny_post_bind_metadata = true;
        auto failed_create = table.admit_fixture(carrier_root, make_input2(make_key(11), def_bytes), &failure);
        deny_post_bind_metadata = false;
        check(!failed_create && stage(failure, "admission-post-bind-recheck"),
              "post-bind recheck failure rejects Created admission");
        check(!table.admit_fixture(carrier_root, make_input2(make_key(11), def_bytes), &failure) &&
              stage(failure, "owner-revoked"),
              "Created post-bind failure compensated entry as permanent revoked tombstone");

        deny_post_bind_metadata = true;
        auto failed_replay = table.admit_fixture(carrier_root, make_input2(k10, def_bytes), &failure);
        deny_post_bind_metadata = false;
        check(!failed_replay && stage(failure, "admission-post-bind-recheck") &&
              ctx1->is_current() && ctx1_replay->is_current(),
              "Replayed post-bind failure MUST NOT compensate existing live admission owner");
    }
#endif

    // 8. 交付后载体内容漂移（revalidate 失败 → 永久失效不复活）、source 替换、显式 revoke、断 pipe vs 进程退出
    {
        const std::wstring drift_root = work + L"\\d" + pid_tag;
        auto drift_c = build_carrier_fixture(drift_root, proc_token.value, user_sid_str, 41);
        const auto drift_def = encode_def(drift_c.base_binding, watched_source);
        auto drift_ctx = table.admit_fixture(drift_root, make_input2(make_key(12), drift_def), &failure);
        must(drift_ctx != nullptr, "admit before carrier drift");
        const ContextPins drift_pins(*drift_ctx);
        must(private_policy(drift_c.nested_child, user_sid_str), "drift nested child to writable");
        check(!drift_ctx->is_current(&failure) && stage(failure, "carrier-audit-revalidate") &&
              drift_ctx->carrier_audit_snapshot() == nullptr &&
              drift_pins.owned_closed() && drift_pins.shared_live(),
              "carrier ACL drift invalidates context, closes owned 3 pins, resets audit, and retains shared owner pins");
        must(leaf_policy(drift_c.nested_child, drift_c.base_binding.user_sid,
                         drift_c.base_binding.provider_sid),
             "restore drift policy");
        check(!drift_ctx->is_current(&failure) && stage(failure, "admission-invalidated"),
              "invalidated BoundAdmissionContext cannot be revived after policy restore");
        drift_ctx.reset();
    }

    {
        const std::wstring swap_leaf = L"swap_source.bin";
        const std::wstring swap_path = src_root->path() + L"\\" + swap_leaf;
        const std::wstring swap_saved = src_root->path() + L"\\swap_saved.bin";
        create_source_file(swap_path);
        const auto swap_def = encode_def(carrier.base_binding, swap_path);
        auto swap_in = make_input2(make_key(13), swap_def);
        swap_in.leaf = swap_leaf;
        auto swap_ctx = table.admit_fixture(carrier_root, swap_in, &failure);
        must(swap_ctx != nullptr, "admit before disk source swap");
        rename_owned(swap_path, swap_saved);
        create_source_file(swap_path);
        check(!table.admit_fixture(carrier_root, swap_in, &failure) &&
              stage(failure, "request-conflict") &&
              table.is_current(make_key(13), swap_ctx->owner()),
              "replaced source file rejects replay as request-conflict preserving owner");
        check(!swap_ctx->is_current(), "replaced disk source invalidates BoundAdmissionContext");
    }

    {
        auto rev_ctx = table.admit_fixture(carrier_root, make_input2(make_key(14), def_bytes), &failure);
        must(rev_ctx != nullptr, "admit before explicit revoke");
        const ContextPins rev_pins(*rev_ctx);
        check(table.revoke(make_key(14), rev_ctx->owner(), &failure) &&
              !rev_ctx->is_current(&failure) && rev_pins.owned_closed() && rev_pins.shared_live(),
              "explicit revoke invalidates context, closes owned 3 pins, and retains shared owner pins");
    }

    {
        std::unique_ptr<BoundAdmissionContext> orphan;
        {
            BoundAdmissionContextRegistry temp_table(registry, {true, ReparsePolicy::kFail});
            orphan = temp_table.admit_fixture(carrier_root, make_input2(make_key(15), def_bytes), &failure);
            must(orphan != nullptr, "admit in short-lived registry");
        }
        const ContextPins orphan_pins(*orphan);
        check(!orphan->is_current(&failure) && stage(failure, "admission-registry-gone") &&
              orphan_pins.owned_closed() && orphan_pins.shared_live(),
              "destroyed registry invalidates context and closes owned 3 pins until view release");
        orphan.reset();
        check(orphan_pins.shared_closed(), "final context destruction releases remaining shared owner pins");
    }

    DisconnectNamedPipe(fixture.server.value);
    fixture.server.close();
    check(ctx1->is_current() && ctx1_replay->is_current(),
          "closing single request pipe alone does not revoke live BoundAdmissionContext");
    must(fixture.finish(), "owned child exits cleanly");
    check(!ctx1->is_current(&failure) && pins1.owned_closed() && pins1.shared_live(),
          "child process exit invalidates BoundAdmissionContext and closes owned 3 pins");
    ctx1.reset();
    ctx1_replay.reset();
    table_owner.reset();
    check(pins1.shared_closed() && no_token(),
          "final release closes shared owner pins and preserves original thread identity");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    if (argc != 1) return 2;
    try { run(); }
    catch (const std::exception &error) {
        std::printf("FATAL %s\n", error.what());
        ++failures;
    }
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
