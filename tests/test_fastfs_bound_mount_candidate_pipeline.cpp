#include "runtime/service/bound_worker_launch_session.h"
#include "runtime/worker/bound_worker_activation_gate.h"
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

void create_source_file(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), FILE_WRITE_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "CREATE_NEW source");
    const char data[] = "FA07.39 source";
    DWORD w = 0;
    must(WriteFile(h.value, data, sizeof(data), &w, nullptr) && w == sizeof(data), "write source");
}

struct CarrierFixture final {
    std::wstring carrier_root;
    std::wstring safe_child;
    std::wstring nested_child;
    std::wstring anchor_record_file;
    CarrierBinding base_binding;
};

CarrierFixture build_carrier_fixture(const std::wstring &carrier_root, HANDLE user_token,
                                     const std::wstring &user_sid, uint8_t mount_byte)
{
    CarrierFixture out;
    out.carrier_root = carrier_root;
    must(fixture_create_directory(carrier_root, user_sid), "create carrier fixture root");
    CarrierBootstrapNative native;
    std::vector<CarrierBootstrapRecord> r;
    must(native.install_fixture(carrier_root) && native.prepare_fixture(user_token, &r),
         "prepare native carrier fixture");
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
    must(work.find(L"\\test-work\\test_fastfs_bound_mount_candidate_pipeline") != std::wstring::npos,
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

    Fixture manager_child(L"fa0739"), worker_child(L"fa0739"),
            worker_temp_child(L"fa0739"), server_child(L"fa0739");
    manager_child.start(L"hold");
    worker_child.start(L"hold");
    worker_temp_child.start(L"hold");
    server_child.start(L"hold");

    PeerIdentity mgr_peer, worker_peer, worker_temp_peer, server_peer;
    must(capture_process_identity_from_handle(manager_child.child.value, &mgr_peer) &&
         capture_process_identity_from_handle(worker_child.child.value, &worker_peer) &&
         capture_process_identity_from_handle(worker_temp_child.child.value, &worker_temp_peer) &&
         capture_process_identity_from_handle(server_child.child.value, &server_peer),
         "capture four separate peer identities");

    const std::wstring user_sid_str = sid_text(mgr_peer.user_sid);
    Handle proc_token;
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open process token");
    const std::wstring carrier_base = work + L"\\" + run_tag;
    must(CreateDirectoryW(carrier_base.c_str(), nullptr), "create carrier base");
    auto c_perm = build_carrier_fixture(carrier_base + L"\\c_perm", proc_token.value, user_sid_str, 21);
    auto c_temp = build_carrier_fixture(carrier_base + L"\\c_temp", proc_token.value, user_sid_str, 22);
    const auto perm_anchor_before = read_file_bytes(c_perm.anchor_record_file);
    must(!perm_anchor_before.empty(), "capture anchor record bytes");

    auto registry = std::make_shared<ServiceSecurityRegistry>();
    const SecurityId mgr_id = sec_id(1);
    RegistrationChallenge m_chal;
    RegistrationLease mgr_lease;
    must(registry->begin_registration(mgr_id, RegistrationRole::Manager, mgr_peer, &m_chal) &&
         registry->complete_registration(m_chal, mgr_peer, &mgr_lease),
         "register Manager");

    auto make_sub_wire = [&](const CarrierBinding &b, MountLifetime lifetime, const fastfs_request_key &k) {
        BoundMountDefinition def;
        def.definition.mount_id = b.mount_id;
        def.definition.revision = (lifetime == MountLifetime::Temporary) ? 1 : 7;
        def.definition.maximum_recovery_attempts = (lifetime == MountLifetime::Temporary) ? 1 : 3;
        def.definition.frontend = FASTFS_FRONTEND_PROJFS;
        def.definition.lifetime = lifetime;
        def.definition.source = utf8(src_path);
        def.definition.mount_point = utf8(b.leaf_path);
        fastfs_mount_directory_identity_v1_init(&def.definition.directory_identity);
        def.definition.directory_identity.volume_serial = b.leaf_identity.volume_serial;
        std::memcpy(def.definition.directory_identity.file_id, b.leaf_identity.file_id.data(), 16);
        def.binding = b;

        fastfs_service_bound_mount_operation_submit_request hdr;
        fastfs_service_bound_mount_operation_submit_request_init(&hdr);
        std::memcpy(hdr.manager_id.bytes, mgr_lease.stable_id.data(), 16);
        hdr.service_epoch = mgr_lease.service_epoch;
        std::memcpy(hdr.registration_token.bytes, mgr_lease.registration_token.data(), 16);
        hdr.request_key = k;
        hdr.expected_catalog_revision = (lifetime == MountLifetime::Temporary) ? 0 : 6;
        hdr.requested_roles = kBoundAdmissionRequiredRoles;
        std::vector<uint8_t> wire;
        must(encode_bound_mount_operation_submit_request(hdr, def, &wire, {true}), "encode SUBMIT");
        return wire;
    };

    BoundMountOperationCoordinator coord(registry, {true, ReparsePolicy::kFail});
    const auto k_perm = make_key(1);
    const auto k_temp = make_key(2);

    BoundMountOperationSubmitInput in_perm{
        manager_child.server.value, src_root.get(), L"source.bin",
        make_sub_wire(c_perm.base_binding, MountLifetime::Persistent, k_perm), mgr_lease};
    const auto acc_perm = coord.submit_wire_fixture(c_perm.carrier_root, in_perm);
    must(acc_perm.status == FASTFS_STATUS_OK && acc_perm.accepted_operation.has_value(),
         "coordinator admits Persistent operation");

    BoundMountOperationSubmitInput in_temp{
        manager_child.server.value, src_root.get(), L"source.bin",
        make_sub_wire(c_temp.base_binding, MountLifetime::Temporary, k_temp), mgr_lease};
    const auto acc_temp = coord.submit_wire_fixture(c_temp.carrier_root, in_temp);
    must(acc_temp.status == FASTFS_STATUS_OK && acc_temp.accepted_operation.has_value(),
         "coordinator admits Temporary operation");

    auto reg_worker = [&](const BoundMountOperation &op, const PeerIdentity &peer) {
        SecurityId w_id{};
        std::memcpy(w_id.data(), op.operation.worker_id.bytes, 16);
        RegistrationChallenge chal;
        RegistrationLease lease;
        must(registry->begin_registration(w_id, RegistrationRole::Worker, peer, &chal) &&
             registry->complete_registration(chal, peer, &lease),
             "register exact Worker");
        return lease;
    };
    const auto worker_lease_perm = reg_worker(*acc_perm.accepted_operation, worker_peer);
    const auto worker_lease_temp = reg_worker(*acc_temp.accepted_operation, worker_temp_peer);

    // 1. Forged revision operation rejected by BoundWorkerLaunchSession::create
    BoundWorkerLaunchFailure l_fail;
    auto forged_op = *acc_perm.accepted_operation;
    forged_op.operation.record_revision = 999;
    check(BoundWorkerLaunchSession::create(registry, &coord, forged_op, worker_peer, {true}, &l_fail) == nullptr &&
          l_fail.status == FASTFS_STATUS_ALREADY_EXISTS &&
          std::strcmp(l_fail.stage, "operation-not-in-table") == 0,
          "BoundWorkerLaunchSession refuses operation mismatching coordinator table");

    // 2. Temporary v12 完整候选链（build v12 + launch session + gate admit）
    {
        auto sess_temp = BoundWorkerLaunchSession::create(
            registry, &coord, *acc_temp.accepted_operation, worker_temp_peer, {true}, &l_fail);
        must(sess_temp != nullptr &&
             sess_temp->plan().schema_version == kBoundMountPlanSchemaTemporary &&
             sess_temp->plan().inner_plan.stop_on_control_disconnect,
             "Temporary launch session builds v12 plan with stop_on_control_disconnect=true");

        BoundWorkerActivationGate gate_temp({true, std::nullopt});
        BoundWorkerActivationFailure g_fail;
        fastfs_service_carrier_user_facts_request req_t{};
        std::vector<uint8_t> wire_req_t;
        fastfs_runtime_id reg_tok_t{};
        fastfs_runtime_id_init(&reg_tok_t);
        std::memcpy(reg_tok_t.bytes, worker_lease_temp.registration_token.data(), 16);
        must(gate_temp.prepare_facts_request(
                 sess_temp->canonical_plan_bytes(), acc_temp.accepted_operation->operation.worker_id,
                 worker_lease_temp.service_epoch, reg_tok_t, &req_t, &wire_req_t, &g_fail),
             "Temporary gate prepares facts request");

        const auto prod_denied = sess_temp->handle_facts_request(worker_temp_child.server.value, wire_req_t);
        check(prod_denied.status == FASTFS_STATUS_ACCESS_DENIED &&
              std::strcmp(prod_denied.stage, "worker-registration-inactive") == 0,
              "production handle_facts_request rejects non-LocalService Worker");

        const auto fx_reply_t = sess_temp->handle_facts_request_fixture(
            worker_temp_child.server.value, wire_req_t);
        must(fx_reply_t.status == FASTFS_STATUS_OK, "Temporary fixture issue ok");

        check(gate_temp.admit_for_activation_fixture(
                  c_temp.carrier_root, sess_temp->canonical_plan_bytes(),
                  server_child.child.value, server_peer, req_t, fx_reply_t.reply_bytes,
                  worker_temp_peer, &g_fail) == FASTFS_STATUS_OK &&
              gate_temp.can_activate_frontend(&g_fail) &&
              gate_temp.loaded_plan() != nullptr &&
              gate_temp.loaded_plan()->schema_version == kBoundMountPlanSchemaTemporary,
              "Temporary v12 candidate pipeline activates cleanly end-to-end");
        gate_temp.reset();
    }

    // 3. Persistent v11 完整候选链：启动会话 + 激活 + 边界复核 + 本地漂移恢复 + 会话失效与断连永久锁闭
    auto sess_perm = BoundWorkerLaunchSession::create(
        registry, &coord, *acc_perm.accepted_operation, worker_peer, {true}, &l_fail);
    must(sess_perm != nullptr &&
         sess_perm->plan().schema_version == kBoundMountPlanSchemaPersistent &&
         !sess_perm->plan().inner_plan.stop_on_control_disconnect,
         "Persistent launch session builds v11 plan with stop_on_control_disconnect=false");

    BoundWorkerActivationGate gate_perm({true, std::nullopt});
    BoundWorkerActivationFailure g_fail;
    fastfs_runtime_id reg_tok_p{};
    fastfs_runtime_id_init(&reg_tok_p);
    std::memcpy(reg_tok_p.bytes, worker_lease_perm.registration_token.data(), 16);

    auto exchange_step = [&](fastfs_service_carrier_user_facts_request *req_out,
                             CarrierUserFactsIssueOutcome *reply_out) {
        std::vector<uint8_t> wire_req;
        must(gate_perm.prepare_facts_request(
                 sess_perm->canonical_plan_bytes(), acc_perm.accepted_operation->operation.worker_id,
                 worker_lease_perm.service_epoch, reg_tok_p, req_out, &wire_req, &g_fail),
             "gate prepare_facts_request");
        *reply_out = sess_perm->handle_facts_request_fixture(worker_child.server.value, wire_req);
    };

    fastfs_service_carrier_user_facts_request req1{};
    CarrierUserFactsIssueOutcome rep1;
    exchange_step(&req1, &rep1);
    must(rep1.status == FASTFS_STATUS_OK, "Persistent initial facts issue ok");
    check(gate_perm.admit_for_activation_fixture(
              c_perm.carrier_root, sess_perm->canonical_plan_bytes(),
              server_child.child.value, server_peer, req1, rep1.reply_bytes,
              worker_peer, &g_fail) == FASTFS_STATUS_OK &&
          gate_perm.can_activate_frontend(&g_fail) &&
          gate_perm.snapshot() != nullptr &&
          gate_perm.snapshot()->scanned_entries == 3 &&
          try_open(c_perm.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION &&
          try_open(c_perm.anchor_record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION,
          "Persistent v11 candidate pipeline admits, scans 3 entries, and pins leaf/records");

    fastfs_service_carrier_user_facts_request req2{};
    CarrierUserFactsIssueOutcome rep2;
    exchange_step(&req2, &rep2);
    must(rep2.status == FASTFS_STATUS_OK, "Persistent boundary exchange ok");
    check(gate_perm.revalidate_boundary_fixture(
              server_child.child.value, server_peer, req2, rep2.reply_bytes,
              worker_peer, &g_fail) == FASTFS_STATUS_OK &&
          gate_perm.can_activate_frontend(&g_fail),
          "Persistent boundary revalidation succeeds with fresh exchange");

    // 本地漂移先取得合法在线回执再污染本地 ACL -> 保留 pin -> 修复恢复
    fastfs_service_carrier_user_facts_request req_drift{};
    CarrierUserFactsIssueOutcome rep_drift;
    exchange_step(&req_drift, &rep_drift);
    must(rep_drift.status == FASTFS_STATUS_OK, "exchange before drift ok");
    must(private_policy(c_perm.nested_child, user_sid_str), "make nested child writable");
    check(gate_perm.revalidate_boundary_fixture(
              server_child.child.value, server_peer, req_drift, rep_drift.reply_bytes,
              worker_peer, &g_fail) == FASTFS_STATUS_ACCESS_DENIED &&
          std::strcmp(g_fail.stage, "readonly-content-audit") == 0 &&
          !gate_perm.can_activate_frontend(&g_fail) &&
          gate_perm.snapshot() == nullptr &&
          try_open(c_perm.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION &&
          try_open(c_perm.anchor_record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION,
          "local writable drift blocks frontend activation while preserving carrier pins");

    must(leaf_policy(c_perm.nested_child, user_sid_str, c_perm.base_binding.provider_sid),
         "restore nested child readonly policy");
    fastfs_service_carrier_user_facts_request req_rec{};
    CarrierUserFactsIssueOutcome rep_rec;
    exchange_step(&req_rec, &rep_rec);
    must(rep_rec.status == FASTFS_STATUS_OK, "exchange after policy restore ok");
    check(gate_perm.revalidate_boundary_fixture(
              server_child.child.value, server_peer, req_rec, rep_rec.reply_bytes,
              worker_peer, &g_fail) == FASTFS_STATUS_OK &&
          gate_perm.can_activate_frontend(&g_fail),
          "gate recovers after local policy restoration and fresh launch session exchange");

    // LaunchSession invalidate 立即阻断后续事实签发，并使边界复核永久锁闭同时保留 pin
    sess_perm->invalidate();
    BoundAdmissionContextFailure adm_check;
    check(!sess_perm->is_admission_live(&adm_check) &&
          std::strcmp(adm_check.stage, "launch-session-invalidated") == 0,
          "invalidated launch session reports non-live admission");

    fastfs_service_carrier_user_facts_request req_inv{};
    CarrierUserFactsIssueOutcome rep_inv;
    exchange_step(&req_inv, &rep_inv);
    check(rep_inv.status == FASTFS_STATUS_ACCESS_DENIED &&
          std::strcmp(rep_inv.stage, "launch-session-invalidated") == 0,
          "invalidated launch session refuses facts issuance");
    check(gate_perm.revalidate_boundary_fixture(
              server_child.child.value, server_peer, req_inv, rep_inv.reply_bytes,
              worker_peer, &g_fail) == FASTFS_STATUS_ACCESS_DENIED &&
          !gate_perm.can_activate_frontend(&g_fail) &&
          try_open(c_perm.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION &&
          try_open(c_perm.anchor_record_file, GENERIC_WRITE) == ERROR_SHARING_VIOLATION,
          "rejected boundary revalidation permanently locks gate while preserving pins");

    // 新 gate 测 control disconnect 与 server exit 永久锁闭，且 revoke_admission_context 阻止发证
    gate_perm.reset();
    BoundAdmissionContextFailure rev_fail;
    must(coord.revoke_admission_context(k_temp, &rev_fail), "revoke Temp admission context");
    auto sess_rev = BoundWorkerLaunchSession::create(
        registry, &coord, *acc_temp.accepted_operation, worker_temp_peer, {true}, &l_fail);
    check(sess_rev == nullptr && std::strcmp(l_fail.stage, "admission-not-live") == 0,
          "revoked admission context blocks new BoundWorkerLaunchSession creation");

    auto sess_perm2 = BoundWorkerLaunchSession::create(
        registry, &coord, *acc_perm.accepted_operation, worker_peer, {true}, &l_fail);
    must(sess_perm2 != nullptr, "recreate launch session while admission live");
    fastfs_service_carrier_user_facts_request req_d1{};
    std::vector<uint8_t> w_d1;
    must(gate_perm.prepare_facts_request(
             sess_perm2->canonical_plan_bytes(), acc_perm.accepted_operation->operation.worker_id,
             worker_lease_perm.service_epoch, reg_tok_p, &req_d1, &w_d1, &g_fail),
         "prepare req_d1");
    const auto rep_d1 = sess_perm2->handle_facts_request_fixture(worker_child.server.value, w_d1);
    must(rep_d1.status == FASTFS_STATUS_OK &&
         gate_perm.admit_for_activation_fixture(
             c_perm.carrier_root, sess_perm2->canonical_plan_bytes(),
             server_child.child.value, server_peer, req_d1, rep_d1.reply_bytes,
             worker_peer, &g_fail) == FASTFS_STATUS_OK,
         "readmit gate_perm");
    gate_perm.notify_control_disconnect();
    check(!gate_perm.can_activate_frontend(&g_fail) &&
          std::strcmp(g_fail.stage, "online-trust-permanently-lost") == 0 &&
          try_open(c_perm.base_binding.leaf_path, DELETE) == ERROR_SHARING_VIOLATION,
          "notify_control_disconnect permanently locks gate while preserving pins");

    gate_perm.reset();
    must(server_child.finish(), "server child exits");
    must(worker_temp_child.finish(), "worker temp child exits");
    must(worker_child.finish(), "worker child exits");
    must(manager_child.finish(), "manager child exits");
    check(read_file_bytes(c_perm.anchor_record_file) == perm_anchor_before && no_token(),
          "final cleanup preserves record bytes and thread identity");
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
