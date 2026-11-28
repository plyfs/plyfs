#include "runtime/service/bound_mount_operation_coordinator.h"
#include "runtime/service/persistent_mount_operation_codec.h"
#include "runtime/service/service_pipe_security.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "fixtures/fastfs_operation_golden.h"
#include "fixtures/fastfs_peer_capture_fixture.h"
#include "support/carrier_bootstrap_fixture.h"

#include <bcrypt.h>
#include <sddl.h>
#include <winternl.h>

#include <cstdio>
#include <cstring>
#include <cwchar>

using namespace fastfs::service;
using namespace fastfs::manager;
using namespace fastfs::security;
using namespace fastfs::tests;
using namespace fastfs::test::peer_capture_fixture;
namespace legacy = fastfs::service::operation_codec;

namespace {
unsigned passes = 0, failures = 0, source_opens = 0, mount_opens = 0;
std::wstring work, watched_source, watched_mount;
HANDLE strong_source = nullptr, strong_mount = nullptr;
bool strong_source_closed = false, strong_mount_closed = false;
bool fail_random = false;

void check(bool value, const char *name)
{
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    std::fflush(stdout);
    value ? ++passes : ++failures;
}

bool no_token()
{
    Handle token;
    return !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) &&
           GetLastError() == ERROR_NO_TOKEN;
}

bool stage_is(const BoundMountOperationSubmitOutcome &outcome, const char *expected)
{
    return outcome.stage != nullptr && std::strcmp(outcome.stage, expected) == 0;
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
    k.client_id.bytes[0] = 9;
    k.request_id = k.client_id;
    k.request_id.bytes[0] = static_cast<uint8_t>(n);
    return k;
}

std::string utf8(const std::wstring &value)
{
    const int size = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    must(size > 0, "utf8");
    std::string out(static_cast<size_t>(size), '\0');
    must(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                             static_cast<int>(value.size()), out.data(), size,
                             nullptr, nullptr) == size,
         "utf8 write");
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
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out;
    out.reserve(32);
    for (uint8_t b : id.bytes) {
        out += kHex[b >> 4];
        out += kHex[b & 15];
    }
    return out;
}

std::vector<uint8_t> unhex(const char *text)
{
    std::vector<uint8_t> out;
    auto digit = [](char c) -> uint8_t {
        return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10);
    };
    for (size_t i = 0; text[i] != '\0'; i += 2) {
        out.push_back(static_cast<uint8_t>((digit(text[i]) << 4) | digit(text[i + 1])));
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

void create_source_file(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), FILE_WRITE_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "CREATE_NEW synthetic source");
    const char data[] = "FA07.36 synthetic source";
    DWORD written = 0;
    must(WriteFile(h.value, data, sizeof(data), &written, nullptr) && written == sizeof(data),
         "write synthetic source");
}

struct CarrierFixture final {
    std::wstring carrier_root;
    std::wstring leaf_path;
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

    const std::wstring safe_child = b.leaf_path + L"\\safe.txt";
    must(fixture_create_directory(b.leaf_path, user_sid) &&
         fixture_write_new(safe_child, user_sid, {1, 2, 3}) &&
         leaf_policy(safe_child, b.user_sid, b.provider_sid) &&
         leaf_policy(b.leaf_path, b.user_sid, b.provider_sid),
         "populate readonly carrier leaf");
    fastfs_mount_directory_identity_v1 actual_leaf{};
    must(fastfs::contracts::capture_mount_directory_identity(b.leaf_path, &actual_leaf, nullptr),
         "capture leaf FileIdInfo");
    b.leaf_identity = to_dir_id(actual_leaf);
    must(validate_carrier_binding(b), "validate fixture CarrierBinding");
    return out;
}

BoundMountDefinition make_def(const CarrierBinding &binding, const std::wstring &source_path,
                              uint64_t revision = 7)
{
    BoundMountDefinition def;
    def.definition.mount_id = binding.mount_id;
    def.definition.revision = revision;
    def.definition.frontend = FASTFS_FRONTEND_PROJFS;
    def.definition.requested_budget_bytes = 4096;
    def.definition.source = utf8(source_path);
    def.definition.mount_point = utf8(binding.leaf_path);
    fastfs_mount_directory_identity_v1_init(&def.definition.directory_identity);
    def.definition.directory_identity.volume_serial = binding.leaf_identity.volume_serial;
    std::memcpy(def.definition.directory_identity.file_id, binding.leaf_identity.file_id.data(), 16);
    def.binding = binding;
    return def;
}

std::vector<uint8_t> make_wire_payload(const RegistrationLease &lease, const fastfs_request_key &key,
                                       uint64_t expected_rev, const BoundMountDefinition &def,
                                       uint32_t roles = kBoundAdmissionRequiredRoles)
{
    fastfs_service_bound_mount_operation_submit_request hdr;
    fastfs_service_bound_mount_operation_submit_request_init(&hdr);
    std::memcpy(hdr.manager_id.bytes, lease.stable_id.data(), 16);
    hdr.service_epoch = lease.service_epoch;
    std::memcpy(hdr.registration_token.bytes, lease.registration_token.data(), 16);
    hdr.request_key = key;
    hdr.expected_catalog_revision = expected_rev;
    hdr.requested_roles = roles;
    std::vector<uint8_t> payload;
    must(encode_bound_mount_operation_submit_request(hdr, def, &payload, {true}),
         "encode bound SUBMIT wire payload");
    return payload;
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

std::vector<uint8_t> make_seeded_legacy_bytes(const fastfs_request_key &key, const fastfs_mount_id &mount_id,
                                              const std::vector<uint8_t> &subject_sid, uint64_t epoch,
                                              PersistentMountOperationPhase phase)
{
    PersistentMountOperationRecord rec;
    rec.request_key = key;
    rec.subject_sid = subject_sid;
    rec.expected_catalog_revision = 6;
    rec.record_revision = (phase == PersistentMountOperationPhase::Accepted) ? 1 : 2;
    rec.service_epoch = epoch;
    rec.phase = phase;
    rec.owner_disposition = PersistentMountOwnerDisposition::NoOwner;
    rec.launch_protocol = (phase == PersistentMountOperationPhase::Accepted ||
                           phase == PersistentMountOperationPhase::Cancelled)
                              ? PersistentMountLaunchProtocol::None
                              : PersistentMountLaunchProtocol::LegacyUnpinned;
    if (rec.launch_protocol != PersistentMountLaunchProtocol::None) {
        rec.launch_attempts = 1;
        rec.worker_control_pipe = "\\\\.\\pipe\\fastfs-mount-00000000000000000000000000000001";
        rec.worker_pid = 4444;
        rec.worker_creation_time = 9999;
        rec.committed_catalog_revision = 7;
    }
    rec.target_definition.mount_id = mount_id;
    rec.target_definition.revision = 7;
    rec.target_definition.frontend = FASTFS_FRONTEND_PROJFS;
    rec.target_definition.source = "D:\\legacy\\source.bin";
    rec.target_definition.mount_point = "D:\\legacy\\mount";
    must(persistent_mount_worker_id(mount_id, &rec.worker_id), "worker id");
    std::vector<uint8_t> def_bytes;
    must(encode_persistent_mount_definition(rec.target_definition, &def_bytes), "encode legacy def");
    must(legacy::compute_operation_intent_digest(rec.request_key, rec.subject_sid,
                                                 rec.expected_catalog_revision, def_bytes,
                                                 &rec.intent_digest),
         "legacy intent");
    std::vector<uint8_t> out;
    must(legacy::encode_operation_record(rec, &out), "encode legacy op");
    return out;
}

std::vector<uint8_t> make_seeded_bound_v10_bytes(const fastfs_request_key &key, const BoundMountDefinition &def,
                                                 const PeerIdentity &peer, uint64_t epoch,
                                                 PersistentMountOperationPhase phase)
{
    BoundMountOperation op;
    auto &r = op.operation;
    r.request_key = key;
    r.subject_sid = peer.user_sid;
    r.target_definition = def.definition;
    must(persistent_mount_worker_id(def.definition.mount_id, &r.worker_id), "bound worker id");
    r.expected_catalog_revision = def.definition.revision - 1;
    r.record_revision = (phase == PersistentMountOperationPhase::Accepted) ? 1 : 2;
    r.service_epoch = epoch;
    r.phase = phase;
    r.owner_disposition = PersistentMountOwnerDisposition::NoOwner;
    if (phase != PersistentMountOperationPhase::Accepted && phase != PersistentMountOperationPhase::Cancelled) {
        r.launch_attempts = 1;
        r.launch_protocol = PersistentMountLaunchProtocol::LegacyUnpinned;
        r.worker_control_pipe = "\\\\.\\pipe\\fastfs-mount-00000000000000000000000000000002";
        r.worker_pid = 5555;
        r.worker_creation_time = 8888;
        if (phase == PersistentMountOperationPhase::Removed) {
            r.committed_catalog_revision = def.definition.revision;
        }
    }
    op.binding = def.binding;
    op.user_facts.schema_version = 1;
    op.user_facts.accepted_service_epoch = epoch;
    op.user_facts.manager_id[0] = 1;
    op.user_facts.manager_pid = peer.process_id;
    op.user_facts.manager_creation_time = peer.process_creation_time;
    op.user_facts.logon_luid_low = peer.logon_session.LowPart;
    op.user_facts.logon_luid_high = static_cast<uint32_t>(peer.logon_session.HighPart);
    op.user_facts.session_id = peer.session_id;
    op.user_facts.integrity_rid = peer.integrity_rid;
    op.user_facts.user_sid = peer.user_sid;
    op.user_facts.logon_sid = peer.logon_sid;
    must(compute_bound_mount_operation_intent_digest(op, &r.intent_digest, {true}), "bound intent");
    std::vector<uint8_t> out;
    must(encode_bound_mount_operation(op, &out, {true}), "encode seeded v10 op");
    return out;
}
} // namespace

#ifdef FASTFS_TEST_WRAP_BOUND_ADMISSION
namespace {
HANDLE WINAPI wrapped_create(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                             DWORD disposition, DWORD flags, HANDLE template_file)
{
    using Function = decltype(&CreateFileW);
    static const auto real =
        reinterpret_cast<Function>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CreateFileW"));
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

BOOL WINAPI wrapped_lookup_account_name(LPCWSTR system, LPCWSTR account, PSID sid, LPDWORD sid_bytes,
                                        LPWSTR domain, LPDWORD domain_chars, PSID_NAME_USE use)
{
    using LookupFn = decltype(&LookupAccountNameW);
    static LookupFn real_lookup = []() -> LookupFn {
        HMODULE advapi = ::GetModuleHandleW(L"advapi32.dll");
        if (!advapi) advapi = ::LoadLibraryW(L"advapi32.dll");
        return advapi ? reinterpret_cast<LookupFn>(::GetProcAddress(advapi, "LookupAccountNameW")) : nullptr;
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
} // namespace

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
    check(no_token(), "entry thread has no impersonation token");
    wchar_t cwd[32768]{};
    const DWORD cwd_len = GetCurrentDirectoryW(32768, cwd);
    must(cwd_len != 0 && cwd_len < 32768, "cwd");
    work.assign(cwd, cwd_len);
    must(work.find(L"\\test-work\\test_fastfs_bound_mount_operation_coordinator") != std::wstring::npos,
         "isolated working directory");

    const std::wstring run_tag = L"r" + std::to_wstring(GetCurrentProcessId() % 100) +
                                 L"_" + std::to_wstring(GetTickCount64() % 1000);
    const std::wstring policy_root = work + L"\\p" + run_tag;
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

    Fixture fixture(L"fa0736");
    fixture.start(L"hold");
    PeerIdentity actual;
    must(capture_process_identity_from_handle(fixture.child.value, &actual), "capture child peer");
    const std::wstring user_sid_str = sid_text(actual.user_sid);

    Handle proc_token;
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open process token");
    const std::wstring carrier_base = work + L"\\" + run_tag;
    must(CreateDirectoryW(carrier_base.c_str(), nullptr), "create carrier run base");
    const std::wstring carrier_root = carrier_base + L"\\c1";
    auto carrier = build_carrier_fixture(carrier_root, proc_token.value, user_sid_str, 9);
    watched_mount = carrier.leaf_path;
    const auto def = make_def(carrier.base_binding, watched_source, 7);

    auto registry = std::make_shared<ServiceSecurityRegistry>();
    auto lease = register_peer(*registry, actual);
    const auto k10 = make_key(10);
    const auto wire10 = make_wire_payload(lease, k10, 6, def);

    const auto make_in = [&](const std::vector<uint8_t> &wire) {
        BoundMountOperationSubmitInput in;
        in.pipe = fixture.server.value;
        in.source_root = src_root.get();
        in.source_leaf = L"source.bin";
        in.wire_payload = wire;
        in.lease = lease;
        return in;
    };

    // 1. 默认关闭与阶段 1 零 OS 打开拒绝（wire 畸形 / lease 与 wire 错配）
    {
        BoundMountOperationCoordinator disabled(registry);
        const auto d_out = disabled.submit_wire_fixture(carrier_root, make_in(wire10));
        check(d_out.status == FASTFS_STATUS_UNSUPPORTED && stage_is(d_out, "disabled") &&
              disabled.table_snapshot().empty(),
              "coordinator defaults off");
    }

    BoundMountOperationCoordinator coord(registry, {true, ReparsePolicy::kFail});
    {
        const unsigned s0 = source_opens, m0 = mount_opens;
        auto bad_wire = wire10;
        bad_wire.back() ^= 1;
        const auto w_out = coord.submit_wire_fixture(carrier_root, make_in(bad_wire));
        check(w_out.status == FASTFS_STATUS_INVALID_ARGUMENT && stage_is(w_out, "wire-decode"),
              "malformed SUBMIT wire rejected at wire-decode");

        auto mismatch_in = make_in(wire10);
        mismatch_in.lease.stable_id = sec_id(2);
        const auto l_out = coord.submit_wire_fixture(carrier_root, mismatch_in);
        check(l_out.status == FASTFS_STATUS_ACCESS_DENIED && stage_is(l_out, "lease-wire-mismatch"),
              "lease vs wire manager_id mismatch rejected before OS opens");
#ifdef FASTFS_TEST_WRAP_BOUND_ADMISSION
        check(source_opens == s0 && mount_opens == m0, "stage 1 wire rejections cause zero OS opens");
#endif
    }

    // 2. 正向 Created SUBMIT + v10 编码往返 + live context + 同 key Replayed + 同 key 冲突
    const auto out1 = coord.submit_wire_fixture(carrier_root, make_in(wire10));
    fastfs_service_bound_mount_operation_reply parsed_reply;
    CompatibleMountOperationTable roundtrip_table;
    std::array<uint8_t, 32> expected_intent{};
    if (out1.accepted_operation.has_value()) {
        must(compute_bound_mount_operation_intent_digest(*out1.accepted_operation, &expected_intent, {true}),
             "compute expected intent");
    }
    check(out1.status == FASTFS_STATUS_OK && stage_is(out1, "created") &&
          decode_bound_mount_operation_reply(out1.reply_bytes, &parsed_reply, {true}) &&
          parsed_reply.disposition == FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_CREATED &&
          parsed_reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
          parsed_reply.journal_revision == 1 && parsed_reply.target_revision == 7 &&
          out1.accepted_operation.has_value() &&
          std::memcmp(parsed_reply.intent_digest, expected_intent.data(), 32) == 0 &&
          read_compatible_mount_operation_table({out1.encoded_operation_v10}, &roundtrip_table, {true}) &&
          roundtrip_table.size() == 1 &&
          coord.is_admission_context_live(k10) &&
          coord.table_snapshot().size() == 1 &&
#ifdef FASTFS_TEST_WRAP_BOUND_ADMISSION
          strong_source_closed && strong_mount_closed &&
#endif
          no_token(),
          "positive Created bound SUBMIT populates v10 operation, wire reply, and live admission context");

    const auto out1_replay = coord.submit_wire_fixture(carrier_root, make_in(wire10));
    check(out1_replay.status == FASTFS_STATUS_OK && stage_is(out1_replay, "replayed") &&
          decode_bound_mount_operation_reply(out1_replay.reply_bytes, &parsed_reply, {true}) &&
          parsed_reply.disposition == FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_REPLAYED &&
          coord.table_snapshot().size() == 1 &&
          coord.is_admission_context_live(k10),
          "consistent same-key bound SUBMIT returns REPLAYED preserving table size and live context");

    {
        auto conflict_def = make_def(carrier.base_binding, watched_source, 8);
        const auto conflict_wire = make_wire_payload(lease, k10, 7, conflict_def);
        const auto c_out = coord.submit_wire_fixture(carrier_root, make_in(conflict_wire));
        check(c_out.status == FASTFS_STATUS_ALREADY_EXISTS &&
              stage_is(c_out, "request-conflict") &&
              coord.is_admission_context_live(k10) &&
              coord.table_snapshot().size() == 1,
              "same-key changed intent rejected without revoking live original admission");
    }

    // 3. 混合新旧表预加载与表内冲突/终态/跨 epoch/精确 Created-only 补偿
    {
        const std::wstring mixed_root = carrier_base + L"\\c2";
        auto mc = build_carrier_fixture(mixed_root, proc_token.value, user_sid_str, 40);
        const auto mc_def = make_def(mc.base_binding, watched_source, 7);

        BoundMountOperationCoordinator mixed(registry, {true, ReparsePolicy::kFail});
        std::string seed_err;
        check(!mixed.seed_compatible_table({{1, 2, 3}}, &seed_err) && mixed.table_snapshot().empty(),
              "seed rejects malformed raw record leaving empty table");

        const auto golden_l4 = unhex(golden::legacy4);
        const auto k_leg_active = make_key(20);
        const auto k_leg_mount_owner = make_key(21);
        const auto k_leg_removed = make_key(23);
        const auto k_term_v10 = make_key(25);
        const auto k_stale_v10 = make_key(26);
        const auto k_intent_v10 = make_key(27);
        const auto k_owner_mismatch_v10 = make_key(28);

        const auto m_leg_active = rt_id(50);
        const auto m_leg_removed = rt_id(51);

        auto c_term_root = build_carrier_fixture(carrier_base + L"\\c3", proc_token.value, user_sid_str, 52);
        auto c_stale_root = build_carrier_fixture(carrier_base + L"\\c4", proc_token.value, user_sid_str, 53);
        auto c_intent_root = build_carrier_fixture(carrier_base + L"\\c9", proc_token.value, user_sid_str, 55);
        auto c_mismatch_root = build_carrier_fixture(carrier_base + L"\\ca", proc_token.value, user_sid_str, 56);
        const auto term_def = make_def(c_term_root.base_binding, watched_source, 7);
        const auto stale_def = make_def(c_stale_root.base_binding, watched_source, 7);
        const auto intent_def = make_def(c_intent_root.base_binding, watched_source, 7);
        const auto mismatch_def = make_def(c_mismatch_root.base_binding, watched_source, 7);

        const std::vector<std::vector<uint8_t>> seed_rows{
            golden_l4,
            make_seeded_legacy_bytes(k_leg_active, rt_id(54), actual.user_sid, lease.service_epoch,
                                     PersistentMountOperationPhase::Accepted),
            make_seeded_legacy_bytes(k_leg_mount_owner, m_leg_active, actual.user_sid, lease.service_epoch,
                                     PersistentMountOperationPhase::Ready),
            make_seeded_legacy_bytes(k_leg_removed, m_leg_removed, actual.user_sid, lease.service_epoch,
                                     PersistentMountOperationPhase::Removed),
            make_seeded_bound_v10_bytes(k_term_v10, term_def, actual, lease.service_epoch,
                                        PersistentMountOperationPhase::Removed),
            make_seeded_bound_v10_bytes(k_stale_v10, stale_def, actual, lease.service_epoch - 1 ? lease.service_epoch - 1 : 999,
                                        PersistentMountOperationPhase::Accepted),
            make_seeded_bound_v10_bytes(k_intent_v10, make_def(c_intent_root.base_binding, watched_source, 8), actual,
                                        lease.service_epoch, PersistentMountOperationPhase::Accepted),
            make_seeded_bound_v10_bytes(k_owner_mismatch_v10, mismatch_def, actual,
                                        lease.service_epoch, PersistentMountOperationPhase::Accepted),
        };
        must(mixed.seed_compatible_table(seed_rows, &seed_err), "seed mixed legacy + v10 table");
        check(mixed.table_snapshot().size() == seed_rows.size(),
              "seeded table accepts golden legacy4 alongside active/terminal/stale rows");

        // 3a. 同 key 撞 legacy 记录 -> legacy-bound-key-conflict + 精确补偿 Created owner
        const auto leg_key_wire = make_wire_payload(lease, k_leg_active, 6, mc_def);
        const auto lk_out = mixed.submit_wire_fixture(mixed_root, make_in(leg_key_wire));
        const auto lk_retry = mixed.submit_wire_fixture(mixed_root, make_in(leg_key_wire));
        check(lk_out.status == FASTFS_STATUS_ALREADY_EXISTS &&
              stage_is(lk_out, "legacy-bound-key-conflict") &&
              lk_retry.status == FASTFS_STATUS_BUSY && stage_is(lk_retry, "owner-revoked") &&
              !mixed.is_admission_context_live(k_leg_active),
              "legacy key collision rejects and compensates Created temporary owner");

        // 3b. 不同 key 撞 active legacy mount -> active-mount-conflict + 精确补偿 Created owner
        auto m50_root = build_carrier_fixture(carrier_base + L"\\c5", proc_token.value, user_sid_str, 50);
        const auto m50_def = make_def(m50_root.base_binding, watched_source, 7);
        const auto m50_wire = make_wire_payload(lease, make_key(22), 6, m50_def);
        const auto am_out = mixed.submit_wire_fixture(m50_root.carrier_root, make_in(m50_wire));
        const auto am_retry = mixed.submit_wire_fixture(m50_root.carrier_root, make_in(m50_wire));
        check(am_out.status == FASTFS_STATUS_BUSY && stage_is(am_out, "active-mount-conflict") &&
              am_retry.status == FASTFS_STATUS_BUSY && stage_is(am_retry, "owner-revoked"),
              "active legacy mount collision rejects and compensates Created temporary owner");

        // 3c. 同 key 终态 v10 记录 -> operation-terminal + 补偿
        const auto term_wire = make_wire_payload(lease, k_term_v10, 6, term_def);
        const auto t_out = mixed.submit_wire_fixture(c_term_root.carrier_root, make_in(term_wire));
        const auto t_retry = mixed.submit_wire_fixture(c_term_root.carrier_root, make_in(term_wire));
        check(t_out.status == FASTFS_STATUS_BUSY && stage_is(t_out, "operation-terminal") &&
              t_retry.status == FASTFS_STATUS_BUSY && stage_is(t_retry, "owner-revoked"),
              "terminal v10 operation rejects replay and compensates Created owner");

        // 3d. 同 key 跨 epoch active v10 记录 -> stale-epoch-operation + 补偿
        const auto stale_wire = make_wire_payload(lease, k_stale_v10, 6, stale_def);
        const auto st_out = mixed.submit_wire_fixture(c_stale_root.carrier_root, make_in(stale_wire));
        const auto st_retry = mixed.submit_wire_fixture(c_stale_root.carrier_root, make_in(stale_wire));
        check(st_out.status == FASTFS_STATUS_BUSY && stage_is(st_out, "stale-epoch-operation") &&
              st_retry.status == FASTFS_STATUS_BUSY && stage_is(st_retry, "owner-revoked"),
              "stale-epoch active v10 rejects without auto-recovery and compensates Created owner");

        // 3d2. 同 key 活跃 v10 意图冲突 -> operation-intent-conflict + 补偿 Created owner
        const auto intent_wire = make_wire_payload(lease, k_intent_v10, 6, intent_def);
        const auto ic_out = mixed.submit_wire_fixture(c_intent_root.carrier_root, make_in(intent_wire));
        const auto ic_retry = mixed.submit_wire_fixture(c_intent_root.carrier_root, make_in(intent_wire));
        check(ic_out.status == FASTFS_STATUS_ALREADY_EXISTS && stage_is(ic_out, "operation-intent-conflict") &&
              ic_retry.status == FASTFS_STATUS_BUSY && stage_is(ic_retry, "owner-revoked"),
              "seeded active v10 intent conflict rejects and compensates Created owner");

        // 3d3. 同 key 同 epoch 同意图但表无 live admission owner -> admission-owner-mismatch + 补偿
        const auto mm_wire = make_wire_payload(lease, k_owner_mismatch_v10, 6, mismatch_def);
        const auto mm_out = mixed.submit_wire_fixture(c_mismatch_root.carrier_root, make_in(mm_wire));
        const auto mm_retry = mixed.submit_wire_fixture(c_mismatch_root.carrier_root, make_in(mm_wire));
        check(mm_out.status == FASTFS_STATUS_ACCESS_DENIED && stage_is(mm_out, "admission-owner-mismatch") &&
              mm_retry.status == FASTFS_STATUS_BUSY && stage_is(mm_retry, "owner-revoked"),
              "seeded v10 without installed live admission rejects as admission-owner-mismatch and compensates");

        // 3e. 终态 Removed legacy mount 上用新 key -> 允许接管新建
        auto m51_root = build_carrier_fixture(carrier_base + L"\\c6", proc_token.value, user_sid_str, 51);
        const auto m51_def = make_def(m51_root.base_binding, watched_source, 7);
        const auto k_new_m51 = make_key(24);
        const auto m51_out = mixed.submit_wire_fixture(
            m51_root.carrier_root, make_in(make_wire_payload(lease, k_new_m51, 6, m51_def)));
        check(m51_out.status == FASTFS_STATUS_OK && stage_is(m51_out, "created") &&
              mixed.is_admission_context_live(k_new_m51),
              "new key on terminal Removed mount_id succeeds cleanly");

        // 3f. 已受理之后禁止再次 seed
        check(!mixed.seed_compatible_table(seed_rows, &seed_err),
              "seed_compatible_table rejected after live coordinator activity");
    }

    // 4. 128 条操作表上限与精确 Created owner 补偿
    {
        auto cap_root = build_carrier_fixture(carrier_base + L"\\c7", proc_token.value, user_sid_str, 70);
        const auto cap_def = make_def(cap_root.base_binding, watched_source, 7);
        BoundMountOperationCoordinator cap_coord(registry, {true, ReparsePolicy::kFail});
        std::vector<std::vector<uint8_t>> full_rows;
        full_rows.reserve(kCompatibleMountOperationTableMaxRecords);
        for (unsigned i = 0; i < kCompatibleMountOperationTableMaxRecords; ++i) {
            fastfs_request_key rk = make_key(100);
            rk.request_id.bytes[0] = static_cast<uint8_t>((i + 1) & 0xFF);
            rk.request_id.bytes[2] = 0x77;
            rk.client_id.bytes[1] = 0xAA;
            fastfs_mount_id mid = rt_id(static_cast<uint8_t>((i % 200) + 1));
            mid.bytes[1] = static_cast<uint8_t>(i);
            mid.bytes[2] = 0x55;
            full_rows.push_back(make_seeded_legacy_bytes(rk, mid, actual.user_sid, lease.service_epoch,
                                                         PersistentMountOperationPhase::Accepted));
        }
        must(cap_coord.seed_compatible_table(full_rows), "seed 128 operation records");
        const auto k_cap = make_key(228);
        const auto cap_wire = make_wire_payload(lease, k_cap, 6, cap_def);
        const auto cap_out = cap_coord.submit_wire_fixture(cap_root.carrier_root, make_in(cap_wire));
        const auto cap_retry = cap_coord.submit_wire_fixture(cap_root.carrier_root, make_in(cap_wire));
        check(cap_out.status == FASTFS_STATUS_BUSY && stage_is(cap_out, "operation-table-capacity") &&
              cap_retry.status == FASTFS_STATUS_BUSY && stage_is(cap_retry, "owner-revoked") &&
              cap_coord.table_snapshot().size() == kCompatibleMountOperationTableMaxRecords,
              "128-entry operation table rejects 129th key and compensates Created owner");
    }

    // 5. 显式 revoke 与 child exit：context 失效同时保留 operation 记录
    {
        auto rev_root = build_carrier_fixture(carrier_base + L"\\c8", proc_token.value, user_sid_str, 71);
        const auto rev_def = make_def(rev_root.base_binding, watched_source, 7);
        const auto k_rev = make_key(30);
        const auto rev_out = coord.submit_wire_fixture(
            rev_root.carrier_root, make_in(make_wire_payload(lease, k_rev, 6, rev_def)));
        must(rev_out.status == FASTFS_STATUS_OK && coord.is_admission_context_live(k_rev),
             "admit before explicit revoke");
        BoundAdmissionContextFailure rev_fail;
        check(coord.revoke_admission_context(k_rev, &rev_fail) &&
              !coord.is_admission_context_live(k_rev, &rev_fail) &&
              coord.table_snapshot().size() == 2,
              "revoke invalidates live context while retaining operation table entry");
    }

    must(fixture.finish(), "owned child exits cleanly");
    BoundAdmissionContextFailure exit_fail;
    check(!coord.is_admission_context_live(k10, &exit_fail) &&
          coord.table_snapshot().size() == 2 &&
          no_token(),
          "child process exit invalidates live context while preserving operation table and thread identity");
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
