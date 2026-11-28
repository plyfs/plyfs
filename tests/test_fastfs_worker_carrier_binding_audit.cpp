#include "runtime/worker/worker_carrier_binding_audit.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "runtime/service/service_pipe_security.h"
#include "fixtures/fastfs_peer_capture_fixture.h"
#include "support/carrier_bootstrap_fixture.h"

#include <bcrypt.h>
#include <sddl.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace fastfs::service;
using namespace fastfs::worker;
using namespace fastfs::manager;
using namespace fastfs::security;
using namespace fastfs::tests;
using namespace fastfs::test::peer_capture_fixture;

namespace {
unsigned passes = 0, failures = 0;
std::wstring work;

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

bool stage_is(const WorkerCarrierBindingAuditFailure &f, const char *expected)
{
    return f.stage != nullptr && std::strcmp(f.stage, expected) == 0;
}

SecurityId sec_id(uint8_t b, uint8_t b1 = 0)
{
    SecurityId id{};
    id[0] = b;
    id[1] = b1;
    return id;
}

fastfs_runtime_id rt_id(uint8_t b, uint8_t b1 = 0)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = b;
    id.bytes[1] = b1;
    return id;
}

fastfs_request_key make_key(unsigned n)
{
    fastfs_request_key k{};
    k.struct_size = sizeof(k);
    k.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&k.client_id);
    k.client_id.bytes[0] = 11;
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

std::vector<uint8_t> read_file_bytes(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                         nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    LARGE_INTEGER size{};
    DWORD count = 0;
    std::vector<uint8_t> out;
    if (h.value != INVALID_HANDLE_VALUE && GetFileSizeEx(h.value, &size) &&
        size.QuadPart > 0 && size.QuadPart < 16385) {
        out.resize(static_cast<size_t>(size.QuadPart));
        if (!ReadFile(h.value, out.data(), static_cast<DWORD>(out.size()), &count, nullptr) ||
            count != out.size()) {
            out.clear();
        }
    }
    return out;
}

DWORD try_open(const std::wstring &path, DWORD access)
{
    Handle h{CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                         nullptr)};
    return h.value == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
}

bool file_exists(const std::wstring &path)
{
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

void create_source_file(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), FILE_WRITE_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "CREATE_NEW source");
    const char data[] = "FA07.38 source";
    DWORD w = 0;
    must(WriteFile(h.value, data, sizeof(data), &w, nullptr) && w == sizeof(data), "write source");
}

struct CarrierFixture final {
    std::wstring carrier_root;
    std::wstring safe_child;
    std::wstring nested_child;
    std::wstring anchor_record_file;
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

    out.safe_child = b.leaf_path + L"\\safe.txt";
    const std::wstring nested_dir = b.leaf_path + L"\\nested";
    out.nested_child = nested_dir + L"\\safe.txt";
    out.anchor_record_file = r[0].object_path + L"\\anchor-v2.v1";

    must(fixture_create_directory(b.leaf_path, user_sid) &&
         fixture_write_new(out.safe_child, user_sid, {1, 2, 3}) &&
         fixture_create_directory(nested_dir, user_sid) &&
         fixture_write_new(out.nested_child, user_sid, {4, 5, 6}) &&
         leaf_policy(out.safe_child, b.user_sid, b.provider_sid) &&
         leaf_policy(out.nested_child, b.user_sid, b.provider_sid) &&
         leaf_policy(nested_dir, b.user_sid, b.provider_sid) &&
         leaf_policy(b.leaf_path, b.user_sid, b.provider_sid),
         "populate readonly nested carrier leaf");
    fastfs_mount_directory_identity_v1 actual_leaf{};
    must(fastfs::contracts::capture_mount_directory_identity(b.leaf_path, &actual_leaf, nullptr),
         "capture leaf FileIdInfo");
    b.leaf_identity = to_dir_id(actual_leaf);
    must(validate_carrier_binding(b), "validate fixture CarrierBinding");
    return out;
}

BoundMountWorkerPlan build_bound_plan_from_operation(
    const BoundMountOperation &op,
    const std::array<uint8_t, 32> &target_def_digest)
{
    const auto &r = op.operation;
    BoundMountWorkerPlan p;
    p.schema_version = (r.target_definition.lifetime == MountLifetime::Temporary)
        ? kBoundMountPlanSchemaTemporary : kBoundMountPlanSchemaPersistent;
    p.accepted_record_revision = r.record_revision;
    p.intent_digest = r.intent_digest;
    p.target_definition_digest = target_def_digest;
    p.binding = op.binding;

    auto &in = p.inner_plan;
    in.mount_id = r.target_definition.mount_id;
    in.worker_id = r.worker_id;
    in.request_key = r.request_key;
    in.frontend = r.target_definition.frontend;
    in.flags = r.target_definition.flags;
    in.requested_budget_bytes = r.target_definition.requested_budget_bytes;
    in.exposure_mode = r.target_definition.exposure_mode;
    in.required_capabilities = FASTFS_RUNTIME_CAP_MOUNT_PLAN;
    in.supported_capabilities = FASTFS_RUNTIME_CAP_MOUNT_PLAN;
    in.stop_on_control_disconnect = (r.target_definition.lifetime == MountLifetime::Temporary);
    in.source = r.target_definition.source;
    in.mount_point = r.target_definition.mount_point;
    in.directory_identity = r.target_definition.directory_identity;
    fastfs_runtime_id_init(&in.view_id);
    fastfs_runtime_id_init(&in.generation_id);
    fastfs_runtime_id_init(&in.shared_cache_domain_id);
    fastfs_runtime_id_init(&in.shared_view_id);
    fastfs_runtime_id_init(&in.shared_generation_id);
    fastfs_runtime_id_init(&in.shared_pin_request_id);
    fastfs_runtime_id_init(&in.shared_unpin_request_id);
    fastfs_runtime_id_init(&in.shared_grant_id);
    return p;
}

fastfs_service_carrier_user_facts_request make_facts_req(
    const RegistrationLease &worker_lease,
    const fastfs_request_key &req_key,
    const fastfs_mount_id &mount_id,
    uint8_t nonce_byte)
{
    fastfs_service_carrier_user_facts_request r;
    fastfs_service_carrier_user_facts_request_init(&r);
    std::memcpy(r.worker_id.bytes, worker_lease.stable_id.data(), 16);
    r.service_epoch = worker_lease.service_epoch;
    std::memcpy(r.registration_token.bytes, worker_lease.registration_token.data(), 16);
    r.request_nonce = rt_id(0xB0, nonce_byte);
    r.request_key = req_key;
    r.mount_id = mount_id;
    return r;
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
    return real(name, access, share, sa, disposition, flags, template_file);
}

BOOL WINAPI wrapped_close_handle(HANDLE handle)
{
    using CloseFn = decltype(&CloseHandle);
    static const auto real_close =
        reinterpret_cast<CloseFn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CloseHandle"));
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
    must(work.find(L"\\test-work\\test_fastfs_worker_carrier_binding_audit") != std::wstring::npos,
         "isolated working directory");

    const std::wstring run_tag = L"r" + std::to_wstring(GetCurrentProcessId() % 1000) +
                                 L"_" + std::to_wstring(GetTickCount64() % 10000);
    const std::wstring policy_root = work + L"\\p" + run_tag;
    must(CreateDirectoryW(policy_root.c_str(), nullptr), "create isolated test policy dir");
    must(SetEnvironmentVariableW(L"FASTFS_MOUNT_POLICY_FILE",
                                 (policy_root + L"\\absent-policy.ini").c_str()),
         "isolate policy path");
    MountAuditPolicy policy;
    policy.reparse = ReparsePolicy::kFail;
    set_mount_audit_policy_for_test(policy);

    auto src_root = create_source_read_fixture_root(work, {true});
    must(src_root != nullptr, "create source root");
    const std::wstring src_path = src_root->path() + L"\\source.bin";
    create_source_file(src_path);

    Fixture manager_child(L"fa0738"), worker_child(L"fa0738"),
            server_child(L"fa0738"), server_child2(L"fa0738");
    manager_child.start(L"hold");
    worker_child.start(L"hold");
    server_child.start(L"hold");
    server_child2.start(L"hold");

    PeerIdentity mgr_peer, worker_peer, server_peer, server_peer2;
    must(capture_process_identity_from_handle(manager_child.child.value, &mgr_peer) &&
         capture_process_identity_from_handle(worker_child.child.value, &worker_peer) &&
         capture_process_identity_from_handle(server_child.child.value, &server_peer) &&
         capture_process_identity_from_handle(server_child2.child.value, &server_peer2),
         "capture four separate peer identities");

    const std::wstring user_sid_str = sid_text(mgr_peer.user_sid);
    Handle proc_token;
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open process token");
    const std::wstring carrier_base = work + L"\\" + run_tag;
    must(CreateDirectoryW(carrier_base.c_str(), nullptr), "create carrier base");
    auto carrier = build_carrier_fixture(carrier_base + L"\\c1", proc_token.value, user_sid_str, 12);
    const auto anchor_bytes_before = read_file_bytes(carrier.anchor_record_file);
    must(!anchor_bytes_before.empty(), "capture anchor record bytes");

    auto registry = std::make_shared<ServiceSecurityRegistry>();
    const SecurityId mgr_id = sec_id(1);
    RegistrationChallenge m_chal;
    RegistrationLease mgr_lease;
    must(registry->begin_registration(mgr_id, RegistrationRole::Manager, mgr_peer, &m_chal) &&
         registry->complete_registration(m_chal, mgr_peer, &mgr_lease),
         "register Manager");

    BoundMountDefinition def;
    def.definition.mount_id = carrier.base_binding.mount_id;
    def.definition.revision = 7;
    def.definition.frontend = FASTFS_FRONTEND_PROJFS;
    def.definition.source = utf8(src_path);
    def.definition.mount_point = utf8(carrier.base_binding.leaf_path);
    fastfs_mount_directory_identity_v1_init(&def.definition.directory_identity);
    def.definition.directory_identity.volume_serial = carrier.base_binding.leaf_identity.volume_serial;
    std::memcpy(def.definition.directory_identity.file_id,
                carrier.base_binding.leaf_identity.file_id.data(), 16);
    def.binding = carrier.base_binding;

    const auto k1 = make_key(1);
    fastfs_service_bound_mount_operation_submit_request sub_hdr;
    fastfs_service_bound_mount_operation_submit_request_init(&sub_hdr);
    std::memcpy(sub_hdr.manager_id.bytes, mgr_lease.stable_id.data(), 16);
    sub_hdr.service_epoch = mgr_lease.service_epoch;
    std::memcpy(sub_hdr.registration_token.bytes, mgr_lease.registration_token.data(), 16);
    sub_hdr.request_key = k1;
    sub_hdr.expected_catalog_revision = 6;
    sub_hdr.requested_roles = kBoundAdmissionRequiredRoles;
    std::vector<uint8_t> sub_wire;
    must(encode_bound_mount_operation_submit_request(sub_hdr, def, &sub_wire, {true}), "encode SUBMIT");

    BoundMountOperationCoordinator coord(registry, {true, ReparsePolicy::kFail});
    BoundMountOperationSubmitInput sub_in;
    sub_in.pipe = manager_child.server.value;
    sub_in.source_root = src_root.get();
    sub_in.source_leaf = L"source.bin";
    sub_in.wire_payload = sub_wire;
    sub_in.lease = mgr_lease;
    const auto accepted = coord.submit_wire_fixture(carrier.carrier_root, sub_in);
    must(accepted.status == FASTFS_STATUS_OK && accepted.accepted_operation.has_value(),
         "coordinator admits BoundMountOperation v10");

    std::array<uint8_t, 32> target_def_digest{};
    std::memcpy(target_def_digest.data(), accepted.reply.target_definition_digest, 32);

    const auto plan = build_bound_plan_from_operation(*accepted.accepted_operation, target_def_digest);
    std::vector<uint8_t> plan_bytes;
    std::array<uint8_t, 32> plan_digest{};
    must(encode_bound_mount_worker_plan(plan, &plan_bytes, &plan_digest, {true}),
         "encode v11 BoundMountWorkerPlan");

    SecurityId worker_sec_id{};
    std::memcpy(worker_sec_id.data(), accepted.accepted_operation->operation.worker_id.bytes, 16);
    RegistrationChallenge w_chal;
    RegistrationLease worker_lease;
    must(registry->begin_registration(worker_sec_id, RegistrationRole::Worker, worker_peer, &w_chal) &&
         registry->complete_registration(w_chal, worker_peer, &worker_lease),
         "register exact Worker");

    CarrierUserFactsLaunchBinding launch_binding{
        *accepted.accepted_operation, plan, plan_bytes, target_def_digest, worker_peer};
    CarrierUserFactsServiceIssuer issuer(registry, &coord, launch_binding, {true});
    CarrierUserFactsWorkerVerifier verifier({true});

    uint8_t next_nonce = 1;
    auto exchange_fresh = [&](HANDLE srv_proc, const PeerIdentity &srv_peer) -> std::unique_ptr<VerifiedCarrierUserFacts> {
        const auto req = make_facts_req(worker_lease, k1, def.definition.mount_id, next_nonce++);
        std::vector<uint8_t> req_wire;
        must(encode_carrier_user_facts_request(req, &req_wire, {true}), "encode req");
        const auto issued = issuer.issue_reply_fixture(worker_child.server.value, req_wire);
        must(issued.status == FASTFS_STATUS_OK, "issue reply ok");
        CarrierUserFactsFailure vf;
        return verifier.verify_and_accept_fixture(
            srv_proc, srv_peer, req, issued.reply_bytes, plan, plan_bytes, worker_peer, &vf);
    };

    // 1. WorkerCarrierBootstrapReadonly 只读 4 层链及失效 VerifiedCarrierUserFacts 拒绝
    {
        auto vf_ro = exchange_fresh(server_child.child.value, server_peer);
        must(vf_ro != nullptr, "exchange for readonly reader");
        WorkerCarrierBootstrapReadonly ro;
        std::string ro_err;
        std::vector<CarrierBootstrapRecord> recs;
        check(ro.open_fixture(carrier.carrier_root, &ro_err) &&
              ro.read_verified_user_fixture(*vf_ro, &recs, &ro_err) &&
              recs.size() == 4,
              "WorkerCarrierBootstrapReadonly opens and reads 4-layer fixture chain with live VerifiedCarrierUserFacts");

        vf_ro->invalidate();
        recs.clear();
        check(!ro.read_verified_user_fixture(*vf_ro, &recs, &ro_err) && recs.empty(),
              "WorkerCarrierBootstrapReadonly refuses invalidated VerifiedCarrierUserFacts");
    }

    // 2. open_fixture 默认关闭、篡改 plan 与不匹配拒绝（拒绝同时使传入 facts 失效）
    WorkerCarrierBindingAudit audit;
    WorkerCarrierBindingAuditFailure a_fail;
    const WorkerCarrierBindingAuditOptions opt_enabled{true, std::nullopt};
    {
        auto vf1 = exchange_fresh(server_child.child.value, server_peer);
        check(audit.open_fixture(carrier.carrier_root, plan, plan_bytes, std::move(vf1), {}, &a_fail) ==
                  FASTFS_STATUS_UNSUPPORTED &&
              stage_is(a_fail, "disabled") && audit.snapshot() == nullptr,
              "open_fixture defaults off cleanly");

        auto vf2 = exchange_fresh(server_child.child.value, server_peer);
        auto bad_plan_bytes = plan_bytes;
        bad_plan_bytes.back() ^= 0x01;
        check(audit.open_fixture(carrier.carrier_root, plan, bad_plan_bytes, std::move(vf2), opt_enabled, &a_fail) ==
                  FASTFS_STATUS_INVALID_ARGUMENT &&
              stage_is(a_fail, "plan-invalid") && audit.snapshot() == nullptr,
              "open_fixture rejects plan canonical/byte mismatch");

        auto vf3 = exchange_fresh(server_child.child.value, server_peer);
        auto mismatch_plan = plan;
        mismatch_plan.intent_digest[0] ^= 0x80;
        std::vector<uint8_t> mismatch_bytes;
        must(encode_bound_mount_worker_plan(mismatch_plan, &mismatch_bytes, nullptr, {true}),
             "encode mismatched plan");
        check(audit.open_fixture(carrier.carrier_root, mismatch_plan, mismatch_bytes,
                                 std::move(vf3), opt_enabled, &a_fail) == FASTFS_STATUS_ACCESS_DENIED &&
              stage_is(a_fail, "plan-facts-mismatch") && audit.snapshot() == nullptr,
              "open_fixture rejects mismatched plan vs VerifiedCarrierUserFacts");

        check(audit.open_fixture(carrier.carrier_root, plan, plan_bytes, nullptr, opt_enabled, &a_fail) ==
                  FASTFS_STATUS_ACCESS_DENIED &&
              stage_is(a_fail, "online-facts-invalid") && audit.snapshot() == nullptr,
              "open_fixture rejects nullptr VerifiedCarrierUserFacts");
    }

    // 3. 正向 open_fixture、pin 独占验证与 duplicate open BUSY
    auto vf_open = exchange_fresh(server_child.child.value, server_peer);
    must(audit.open_fixture(carrier.carrier_root, plan, plan_bytes, std::move(vf_open), opt_enabled, &a_fail) ==
             FASTFS_STATUS_OK,
         "open_fixture succeeds with VerifiedCarrierUserFacts and nested readonly leaf");
    check(audit.snapshot() != nullptr &&
          audit.snapshot()->domain == CarrierBootstrapDomain::Fixture &&
          audit.snapshot()->scanned_entries == 3 &&
          audit.snapshot()->plan_digest == plan_digest &&
          audit.can_activate_frontend(&a_fail),
          "snapshot records domain, 3 recursive entries, digests, and allows frontend activation");
    check(try_open(carrier.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION &&
          try_open(carrier.anchor_record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION,
          "open_fixture holds leaf DELETE and machine record WRITE pins");
    check(audit.open_fixture(carrier.carrier_root, plan, plan_bytes,
                             exchange_fresh(server_child.child.value, server_peer), opt_enabled, &a_fail) ==
              FASTFS_STATUS_BUSY &&
          stage_is(a_fail, "already-open"),
          "already open WorkerCarrierBindingAudit requires explicit reset");

    // 4. 正向边界 revalidate（必须传新在线 VerifiedCarrierUserFacts，并执行完整 3 项扫描）
    check(audit.revalidate(exchange_fresh(server_child.child.value, server_peer), &a_fail) == FASTFS_STATUS_OK &&
          audit.snapshot() != nullptr && audit.snapshot()->scanned_entries == 3 &&
          audit.can_activate_frontend(&a_fail),
          "revalidate succeeds with fresh online VerifiedCarrierUserFacts and full 3-entry rescan");

    // 5. 本地权限漂移失败清除 snapshot、禁止激活但保留 pins，修复后新一轮在线 exchange 可恢复
    auto vf_drift = exchange_fresh(server_child.child.value, server_peer);
    must(vf_drift != nullptr, "exchange valid online facts before local drift");
    must(private_policy(carrier.nested_child, user_sid_str), "make nested child writable");
    check(audit.revalidate(std::move(vf_drift), &a_fail) ==
              FASTFS_STATUS_ACCESS_DENIED &&
          stage_is(a_fail, "readonly-content-audit") &&
          audit.snapshot() == nullptr &&
          !audit.can_activate_frontend(&a_fail) &&
          try_open(carrier.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION &&
          try_open(carrier.anchor_record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION,
          "local writable drift fails revalidate, clears snapshot, blocks frontend, preserves pins");

    must(leaf_policy(carrier.nested_child, user_sid_str, carrier.base_binding.provider_sid),
         "restore nested child readonly policy");
    check(audit.revalidate(exchange_fresh(server_child.child.value, server_peer), &a_fail) == FASTFS_STATUS_OK &&
          audit.snapshot() != nullptr && audit.can_activate_frontend(&a_fail),
          "revalidate recovers after local policy restoration and fresh online exchange");

    // 6. 在线连续性违背（server identity 变化）或 notify_online_trust_lost 永久锁闭并保留 pins
    check(audit.revalidate(exchange_fresh(server_child2.child.value, server_peer2), &a_fail) ==
              FASTFS_STATUS_ACCESS_DENIED &&
          stage_is(a_fail, "server-identity-changed") &&
          audit.snapshot() == nullptr &&
          !audit.can_activate_frontend(&a_fail) &&
          try_open(carrier.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION &&
          try_open(carrier.anchor_record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION,
          "server identity change permanently locks audit while preserving pins");
    check(audit.revalidate(exchange_fresh(server_child.child.value, server_peer), &a_fail) ==
              FASTFS_STATUS_ACCESS_DENIED &&
          stage_is(a_fail, "online-trust-permanently-lost"),
          "permanently locked audit rejects subsequent revalidate even with valid facts");

    audit.reset();
    check(audit.snapshot() == nullptr &&
          read_file_bytes(carrier.anchor_record_file) == anchor_bytes_before &&
          file_exists(carrier.base_binding.leaf_path),
          "reset preserves record bytes and carrier leaf directory");

    // 7. notify_online_trust_lost 与 Server 进程退出立即失效并永久锁闭
    must(audit.open_fixture(carrier.carrier_root, plan, plan_bytes,
                            exchange_fresh(server_child.child.value, server_peer), opt_enabled, &a_fail) ==
             FASTFS_STATUS_OK,
         "reopen for notify_online_trust_lost test");
    audit.notify_online_trust_lost();
    check(audit.snapshot() == nullptr &&
          !audit.can_activate_frontend(&a_fail) &&
          stage_is(a_fail, "online-trust-permanently-lost") &&
          try_open(carrier.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION,
          "notify_online_trust_lost immediately blocks activation while preserving pins");
    audit.reset();

    must(audit.open_fixture(carrier.carrier_root, plan, plan_bytes,
                            exchange_fresh(server_child.child.value, server_peer), opt_enabled, &a_fail) ==
             FASTFS_STATUS_OK,
         "reopen for server-exit invalidation test");
    must(server_child.finish(), "server child exits");
    check(!audit.can_activate_frontend(&a_fail) &&
          stage_is(a_fail, "online-facts-expired") &&
          audit.snapshot() == nullptr &&
          try_open(carrier.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION &&
          try_open(carrier.anchor_record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION,
          "server process exit immediately fails can_activate_frontend and preserves pins");
    check(audit.revalidate(nullptr, &a_fail) == FASTFS_STATUS_ACCESS_DENIED &&
          stage_is(a_fail, "online-trust-permanently-lost"),
          "server exit permanently locks revalidate");

    audit.reset();
    must(server_child2.finish(), "server child 2 exits");
    must(worker_child.finish(), "worker child exits");
    must(manager_child.finish(), "manager child exits");
    check(read_file_bytes(carrier.anchor_record_file) == anchor_bytes_before && no_token(),
          "final cleanup preserves disk bytes and thread identity");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--fixture-peer") == 0) return child_main(argv[2], argv[3]);
    if (argc != 1) return 2;
    try {
        run();
    } catch (const std::exception &error) {
        std::printf("FATAL %s\n", error.what());
        ++failures;
    }
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
