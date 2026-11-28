#include "runtime/service/carrier_user_facts_exchange.h"
#include "runtime/service/service_pipe_security.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "fixtures/fastfs_peer_capture_fixture.h"
#include "support/carrier_bootstrap_fixture.h"

#include <bcrypt.h>
#include <sddl.h>
#include <winternl.h>

#include <cstdio>
#include <cstring>
#include <cwchar>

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

bool stage_is(const CarrierUserFactsFailure &f, const char *expected)
{
    return f.stage != nullptr && std::strcmp(f.stage, expected) == 0;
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

bool noninherit(HANDLE value)
{
    DWORD flags = 0;
    return GetHandleInformation(value, &flags) && (flags & HANDLE_FLAG_INHERIT) == 0;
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

void create_source_file(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), FILE_WRITE_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "CREATE_NEW source");
    const char data[] = "FA07.37 source";
    DWORD w = 0;
    must(WriteFile(h.value, data, sizeof(data), &w, nullptr) && w == sizeof(data), "write source");
}

struct CarrierFixture final {
    std::wstring carrier_root;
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
    r.request_nonce = rt_id(0xA0, nonce_byte);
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
    must(work.find(L"\\test-work\\test_fastfs_carrier_user_facts_exchange") != std::wstring::npos,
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
    must(src_root != nullptr, "create source root");
    const std::wstring src_path = src_root->path() + L"\\source.bin";
    create_source_file(src_path);

    // 三个独立进程角色：Manager、Worker、模拟 Service server 端点。
    Fixture manager_child(L"fa0737"), worker_child(L"fa0737"), server_child(L"fa0737");
    manager_child.start(L"hold");
    worker_child.start(L"hold");
    server_child.start(L"hold");

    PeerIdentity mgr_peer, worker_peer, server_peer;
    must(capture_process_identity_from_handle(manager_child.child.value, &mgr_peer) &&
         capture_process_identity_from_handle(worker_child.child.value, &worker_peer) &&
         capture_process_identity_from_handle(server_child.child.value, &server_peer),
         "capture three separate peer identities");

    const std::wstring user_sid_str = sid_text(mgr_peer.user_sid);
    Handle proc_token;
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open process token");
    const std::wstring carrier_base = work + L"\\" + run_tag;
    must(CreateDirectoryW(carrier_base.c_str(), nullptr), "create carrier base");
    auto carrier = build_carrier_fixture(carrier_base + L"\\c1", proc_token.value, user_sid_str, 9);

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
         "coordinator admits and produces BoundMountOperation v10");

    std::array<uint8_t, 32> target_def_digest{};
    std::memcpy(target_def_digest.data(), accepted.reply.target_definition_digest, 32);

    const auto plan = build_bound_plan_from_operation(*accepted.accepted_operation, target_def_digest);
    std::vector<uint8_t> plan_bytes;
    std::array<uint8_t, 32> plan_digest{};
    must(encode_bound_mount_worker_plan(plan, &plan_bytes, &plan_digest, {true}),
         "encode v11 BoundMountWorkerPlan");

    // 注册精确 worker_child（同时保留生产 issue_reply 对 LocalService Service-owned 强制拒绝的验证）。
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

    // 1. 正向：issuer_fixture + separate server endpoint + verifier -> VerifiedCarrierUserFacts
    const auto req1 = make_facts_req(worker_lease, k1, def.definition.mount_id, 1);
    std::vector<uint8_t> req1_wire;
    must(encode_carrier_user_facts_request(req1, &req1_wire, {true}), "encode req1");

    const auto prod_issue_denied = issuer.issue_reply(worker_child.server.value, req1_wire);
    check(prod_issue_denied.status == FASTFS_STATUS_ACCESS_DENIED &&
          std::strcmp(prod_issue_denied.stage, "worker-registration-inactive") == 0,
          "production issuer rejects non-LocalService Worker without Service-owned admission");

    const auto issue1 = issuer.issue_reply_fixture(worker_child.server.value, req1_wire);
    check(issue1.status == FASTFS_STATUS_OK &&
          std::memcmp(issue1.reply_header.plan_digest, plan_digest.data(), 32) == 0 &&
          no_token(),
          "service issuer captures worker peer, checks live admission, and seals digests");

    CarrierUserFactsFailure v_fail;
    auto verified = verifier.verify_and_accept_fixture(
        server_child.child.value, server_peer, req1, issue1.reply_bytes,
        plan, plan_bytes, worker_peer, &v_fail);
    must(verified != nullptr, "worker verifier accepts exact online facts");
    check(verified->is_current(&v_fail) &&
          verified->carrier_binding() == plan.binding &&
          verified->user_admission_facts().user_sid == mgr_peer.user_sid &&
          verified->record_revision() == 1 &&
          verified->plan_digest() == plan_digest &&
          verified->intent_digest() == accepted.accepted_operation->operation.intent_digest &&
          verified->target_definition_digest() == target_def_digest &&
          verified->server_pid() == server_peer.process_id &&
          access_is(verified->server_process_handle(),
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) &&
          noninherit(verified->server_process_handle()) &&
          no_token(),
          "VerifiedCarrierUserFacts binds verified endpoint handle, digests, and user facts");

    // 2. 单次 nonce 重放必须在 Issuer 与 Verifier 两端分别拒绝
    {
        const auto replay_issue = issuer.issue_reply_fixture(worker_child.server.value, req1_wire);
        check(replay_issue.status == FASTFS_STATUS_ALREADY_EXISTS &&
              std::strcmp(replay_issue.stage, "nonce-replayed") == 0,
              "issuer rejects replayed request_nonce");

        auto dup_verified = verifier.verify_and_accept_fixture(
            server_child.child.value, server_peer, req1, issue1.reply_bytes,
            plan, plan_bytes, worker_peer, &v_fail);
        check(!dup_verified && stage_is(v_fail, "nonce-replayed"),
              "verifier rejects replayed request_nonce");
    }

    // 3. Verifier 反向拒绝：self process、wrong server、tampered plan digest / revision regressed / tampered binding
    {
        const auto req2 = make_facts_req(worker_lease, k1, def.definition.mount_id, 2);
        std::vector<uint8_t> req2_wire;
        must(encode_carrier_user_facts_request(req2, &req2_wire, {true}), "encode req2");
        const auto issue2 = issuer.issue_reply_fixture(worker_child.server.value, req2_wire);
        must(issue2.status == FASTFS_STATUS_OK, "issue2 ok");

        check(!verifier.verify_and_accept_fixture(
                  GetCurrentProcess(), server_peer, req2, issue2.reply_bytes,
                  plan, plan_bytes, worker_peer, &v_fail) &&
              stage_is(v_fail, "server-endpoint-self"),
              "verifier rejects GetCurrentProcess as self endpoint");

        check(!verifier.verify_and_accept_fixture(
                  manager_child.child.value, server_peer, req2, issue2.reply_bytes,
                  plan, plan_bytes, worker_peer, &v_fail) &&
              stage_is(v_fail, "server-endpoint-mismatch"),
              "verifier rejects mismatched server process endpoint");

        auto tampered_plan = issue2.reply_bytes;
        const size_t plan_digest_off =
            offsetof(fastfs_service_carrier_user_facts_reply, plan_digest);
        tampered_plan[plan_digest_off] ^= 0x80;
        check(!verifier.verify_and_accept_fixture(
                  server_child.child.value, server_peer, req2, tampered_plan,
                  plan, plan_bytes, worker_peer, &v_fail) &&
              stage_is(v_fail, "reply-digest-or-binding-mismatch"),
              "verifier rejects tampered plan_digest");

        CarrierUserFactsDecodedReply decoded_issue2;
        must(decode_carrier_user_facts_reply(issue2.reply_bytes, &decoded_issue2, {true}),
             "decode issue2 for binding tamper");
        decoded_issue2.binding.parent_identity.volume_serial ^= 1;
        std::vector<uint8_t> tampered_binding_wire;
        must(encode_carrier_user_facts_reply(
                 decoded_issue2.header, decoded_issue2.binding, decoded_issue2.user_facts,
                 &tampered_binding_wire, {true}),
             "encode tampered binding reply");
        check(!verifier.verify_and_accept_fixture(
                  server_child.child.value, server_peer, req2, tampered_binding_wire,
                  plan, plan_bytes, worker_peer, &v_fail) &&
              stage_is(v_fail, "reply-digest-or-binding-mismatch"),
              "verifier rejects tampered binding");

        auto regressed_plan = plan;
        regressed_plan.accepted_record_revision = 9;
        std::vector<uint8_t> regressed_bytes;
        must(encode_bound_mount_worker_plan(regressed_plan, &regressed_bytes, nullptr, {true}),
             "encode regressed plan");
        check(!verifier.verify_and_accept_fixture(
                  server_child.child.value, server_peer, req2, issue2.reply_bytes,
                  regressed_plan, regressed_bytes, worker_peer, &v_fail) &&
              stage_is(v_fail, "reply-revision-regressed"),
              "verifier rejects regressed record_revision");

        // Fresh unconsumed req2 against valid reply succeeds proving failed attempts didn't consume nonce 2.
        auto v2 = verifier.verify_and_accept_fixture(
            server_child.child.value, server_peer, req2, issue2.reply_bytes,
            plan, plan_bytes, worker_peer, &v_fail);
        check(v2 != nullptr && v2->is_current(),
              "valid verification succeeds cleanly after rejected tampered attempts");

        // Local issuer/verifier nonce capacity check (64 consumed nonces -> 65th hits nonce-capacity).
        CarrierUserFactsServiceIssuer cap_issuer(registry, &coord, launch_binding, {true});
        CarrierUserFactsServiceIssuer cap_issuer2(registry, &coord, launch_binding, {true});
        CarrierUserFactsWorkerVerifier cap_verifier({true});
        bool cap_issued_64 = true;
        bool cap_verified_64 = true;
        for (uint8_t n = 10; n < 74; ++n) {
            const auto r_cap = make_facts_req(worker_lease, k1, def.definition.mount_id, n);
            std::vector<uint8_t> w_cap;
            must(encode_carrier_user_facts_request(r_cap, &w_cap, {true}), "encode cap req");
            const auto i_cap = cap_issuer.issue_reply_fixture(worker_child.server.value, w_cap);
            if (i_cap.status != FASTFS_STATUS_OK) {
                cap_issued_64 = false;
                break;
            }
            auto v_cap = cap_verifier.verify_and_accept_fixture(
                server_child.child.value, server_peer, r_cap, i_cap.reply_bytes,
                plan, plan_bytes, worker_peer, &v_fail);
            if (!v_cap) {
                cap_verified_64 = false;
                break;
            }
        }
        const auto r_65 = make_facts_req(worker_lease, k1, def.definition.mount_id, 75);
        std::vector<uint8_t> w_65;
        must(encode_carrier_user_facts_request(r_65, &w_65, {true}), "encode 65th cap req");
        const auto i_65 = cap_issuer.issue_reply_fixture(worker_child.server.value, w_65);
        const auto i_65_v = cap_issuer2.issue_reply_fixture(worker_child.server.value, w_65);
        auto v_65 = cap_verifier.verify_and_accept_fixture(
            server_child.child.value, server_peer, r_65, i_65_v.reply_bytes,
            plan, plan_bytes, worker_peer, &v_fail);
        check(cap_issued_64 && cap_verified_64 &&
              i_65.status == FASTFS_STATUS_BUSY && std::strcmp(i_65.stage, "nonce-capacity") == 0 &&
              v_65 == nullptr && stage_is(v_fail, "nonce-capacity"),
              "issuer and verifier reject 65th nonce at nonce-capacity without eviction");
    }

    // 4. Issuer 拒绝错 pipe peer（manager pipe冒充 worker）与失效 admission context
    {
        const auto req3 = make_facts_req(worker_lease, k1, def.definition.mount_id, 3);
        std::vector<uint8_t> req3_wire;
        must(encode_carrier_user_facts_request(req3, &req3_wire, {true}), "encode req3");

        const auto wrong_peer_issue = issuer.issue_reply_fixture(manager_child.server.value, req3_wire);
        check(wrong_peer_issue.status == FASTFS_STATUS_ACCESS_DENIED &&
              std::strcmp(wrong_peer_issue.stage, "worker-peer-mismatch") == 0,
              "issuer rejects non-matching pipe peer impersonating Worker");

        BoundAdmissionContextFailure rev_fail;
        must(coord.revoke_admission_context(k1, &rev_fail), "revoke Manager admission context");
        const auto dead_ctx_issue = issuer.issue_reply_fixture(worker_child.server.value, req3_wire);
        check(dead_ctx_issue.status == FASTFS_STATUS_ACCESS_DENIED &&
              std::strcmp(dead_ctx_issue.stage, "admission-context-not-live") == 0,
              "issuer refuses CarrierUserFacts once Manager admission context is revoked");
    }

    // 5. Server 进程退出使 VerifiedCarrierUserFacts 永久失效并关闭句柄
    const HANDLE retained_server = verified->server_process_handle();
    must(server_child.finish(), "server child exits");
    check(!verified->is_current(&v_fail) &&
          stage_is(v_fail, "server-process-exited"),
          "server exit permanently invalidates VerifiedCarrierUserFacts");
    DWORD flags = 0;
    check(!GetHandleInformation(retained_server, &flags) && GetLastError() == ERROR_INVALID_HANDLE &&
          !verified->is_current(&v_fail) && stage_is(v_fail, "carrier-facts-invalidated"),
          "invalidated VerifiedCarrierUserFacts closes server handle and never revives");

    must(worker_child.finish(), "worker child exits");
    must(manager_child.finish(), "manager child exits");
    check(no_token(), "all paths restore original thread identity");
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
