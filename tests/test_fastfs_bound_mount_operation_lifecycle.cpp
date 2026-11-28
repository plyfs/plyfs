#include "runtime/service/bound_mount_operation_lifecycle.h"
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

void create_source_file(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), FILE_WRITE_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "CREATE_NEW source");
    const char data[] = "FA07.40 source";
    DWORD w = 0;
    must(WriteFile(h.value, data, sizeof(data), &w, nullptr) && w == sizeof(data), "write source");
}

struct CarrierFixture final {
    std::wstring carrier_root;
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

    const std::wstring safe_child = b.leaf_path + L"\\safe.txt";
    out.anchor_record_file = r[0].object_path + L"\\anchor-v2.v1";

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

std::vector<uint8_t> make_ref_wire(
    const RegistrationLease &lease,
    const BoundMountOperation &op,
    const std::array<uint8_t, 32> &target_def_digest,
    const std::array<uint8_t, 32> &binding_digest)
{
    fastfs_service_bound_mount_operation_ref_request req;
    fastfs_service_bound_mount_operation_ref_request_init(&req);
    std::memcpy(req.manager_id.bytes, lease.stable_id.data(), 16);
    req.service_epoch = lease.service_epoch;
    std::memcpy(req.registration_token.bytes, lease.registration_token.data(), 16);
    req.request_key = op.operation.request_key;
    req.mount_id = op.operation.target_definition.mount_id;
    std::memcpy(req.intent_digest, op.operation.intent_digest.data(), 32);
    std::memcpy(req.target_definition_digest, target_def_digest.data(), 32);
    std::memcpy(req.binding_digest, binding_digest.data(), 32);

    std::vector<uint8_t> wire;
    must(encode_bound_mount_operation_ref_request(req, &wire, {true}), "encode ref request");
    return wire;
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
    must(work.find(L"\\test-work\\test_fastfs_bound_mount_operation_lifecycle") != std::wstring::npos,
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

    Fixture manager_child(L"fa0740"), worker_child(L"fa0740"), other_child(L"fa0740");
    manager_child.start(L"hold");
    worker_child.start(L"hold");
    other_child.start(L"hold");

    PeerIdentity mgr_peer, worker_peer;
    must(capture_process_identity_from_handle(manager_child.child.value, &mgr_peer) &&
         capture_process_identity_from_handle(worker_child.child.value, &worker_peer),
         "capture manager and worker peer identities");

    const std::wstring user_sid_str = sid_text(mgr_peer.user_sid);
    Handle proc_token;
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open process token");
    const std::wstring carrier_base = work + L"\\" + run_tag;
    must(CreateDirectoryW(carrier_base.c_str(), nullptr), "create carrier base");
    auto c1 = build_carrier_fixture(carrier_base + L"\\c1", proc_token.value, user_sid_str, 31);
    auto c2 = build_carrier_fixture(carrier_base + L"\\c2", proc_token.value, user_sid_str, 32);
    const auto anchor_before = read_file_bytes(c1.anchor_record_file);
    must(!anchor_before.empty(), "capture anchor record bytes");

    auto registry = std::make_shared<ServiceSecurityRegistry>();
    const SecurityId mgr_id = sec_id(1);
    RegistrationChallenge m_chal;
    RegistrationLease mgr_lease;
    must(registry->begin_registration(mgr_id, RegistrationRole::Manager, mgr_peer, &m_chal) &&
         registry->complete_registration(m_chal, mgr_peer, &mgr_lease),
         "register Manager");

    auto submit_bound = [&](BoundMountOperationCoordinator &coord, const CarrierFixture &cf,
                            const fastfs_request_key &key) {
        BoundMountDefinition def;
        def.definition.mount_id = cf.base_binding.mount_id;
        def.definition.revision = 7;
        def.definition.frontend = FASTFS_FRONTEND_PROJFS;
        def.definition.source = utf8(src_path);
        def.definition.mount_point = utf8(cf.base_binding.leaf_path);
        fastfs_mount_directory_identity_v1_init(&def.definition.directory_identity);
        def.definition.directory_identity.volume_serial = cf.base_binding.leaf_identity.volume_serial;
        std::memcpy(def.definition.directory_identity.file_id,
                    cf.base_binding.leaf_identity.file_id.data(), 16);
        def.binding = cf.base_binding;

        fastfs_service_bound_mount_operation_submit_request hdr;
        fastfs_service_bound_mount_operation_submit_request_init(&hdr);
        std::memcpy(hdr.manager_id.bytes, mgr_lease.stable_id.data(), 16);
        hdr.service_epoch = mgr_lease.service_epoch;
        std::memcpy(hdr.registration_token.bytes, mgr_lease.registration_token.data(), 16);
        hdr.request_key = key;
        hdr.expected_catalog_revision = 6;
        hdr.requested_roles = kBoundAdmissionRequiredRoles;
        std::vector<uint8_t> wire;
        must(encode_bound_mount_operation_submit_request(hdr, def, &wire, {true}), "encode SUBMIT");
        BoundMountOperationSubmitInput in{
            manager_child.server.value, src_root.get(), L"source.bin", wire, mgr_lease};
        const auto out = coord.submit_wire_fixture(cf.carrier_root, in);
        must(out.status == FASTFS_STATUS_OK && out.accepted_operation.has_value(), "admit operation");
        return out;
    };

    BoundMountOperationCoordinator coord(registry, {true, ReparsePolicy::kFail});
    const auto k_cancel = make_key(1);
    const auto k_run = make_key(2);
    const auto acc_cancel = submit_bound(coord, c2, k_cancel);
    const auto acc_run = submit_bound(coord, c1, k_run);

    std::array<uint8_t, 32> def_digest_cancel{}, bind_digest_cancel{};
    std::memcpy(def_digest_cancel.data(), acc_cancel.reply.target_definition_digest, 32);
    must(compute_carrier_binding_digest(c2.base_binding, &bind_digest_cancel, {true}),
         "compute cancel binding digest");

    std::array<uint8_t, 32> def_digest_run{}, bind_digest_run{};
    std::memcpy(def_digest_run.data(), acc_run.reply.target_definition_digest, 32);
    must(compute_carrier_binding_digest(c1.base_binding, &bind_digest_run, {true}),
         "compute run binding digest");

    BoundMountOperationLifecycleCoordinator lifecycle(registry, &coord, {true});

    // 1. Wrong pipe peer & tampered binding digest rejected with valid wire error reply
    const auto ref_cancel = make_ref_wire(
        mgr_lease, *acc_cancel.accepted_operation, def_digest_cancel, bind_digest_cancel);
    {
        const auto wrong_peer = lifecycle.handle_status_wire(other_child.server.value, mgr_lease, ref_cancel);
        check(wrong_peer.status == FASTFS_STATUS_ACCESS_DENIED &&
              std::strcmp(wrong_peer.stage, "manager-auth") == 0 &&
              !wrong_peer.reply_bytes.empty(),
              "wrong pipe peer rejected with valid wire error reply");

        auto tampered_digest = bind_digest_cancel;
        tampered_digest[0] ^= 0x80;
        const auto bad_ref = make_ref_wire(
            mgr_lease, *acc_cancel.accepted_operation, def_digest_cancel, tampered_digest);
        const auto digest_err = lifecycle.handle_status_wire(manager_child.server.value, mgr_lease, bad_ref);
        check(digest_err.status == FASTFS_STATUS_ALREADY_EXISTS &&
              std::strcmp(digest_err.stage, "ref-digest-mismatch") == 0 &&
              !digest_err.reply_bytes.empty(),
              "mismatched binding_digest reference rejected with ref-digest-mismatch");
    }

    // 2. Accepted -> Cancel -> Remove -> Eligible terminal proof (without launched worker)
    {
        const auto st0 = lifecycle.handle_status_wire(manager_child.server.value, mgr_lease, ref_cancel);
        check(st0.status == FASTFS_STATUS_OK &&
              st0.reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED,
              "initial STATUS reports ACCEPTED");

        const auto can1 = lifecycle.handle_cancel_wire(manager_child.server.value, mgr_lease, ref_cancel);
        check(can1.status == FASTFS_STATUS_OK &&
              can1.reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED &&
              !coord.is_admission_context_live(k_cancel),
              "CANCEL from Accepted transitions to CANCELLED and revokes admission context");

        const auto rem_c = lifecycle.handle_remove_wire(
            manager_child.server.value, mgr_lease, ref_cancel, mgr_lease.service_epoch, nullptr);
        check(rem_c.status == FASTFS_STATUS_OK &&
              rem_c.reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
              rem_c.reply.journal_revision > can1.reply.journal_revision,
              "REMOVE from Cancelled transitions to REMOVED with monotonic revision");

        const auto term_c = lifecycle.handle_terminal_wire(
            manager_child.server.value, mgr_lease, ref_cancel, mgr_lease.service_epoch, nullptr);
        BoundTerminalDecisionFacts facts;
        facts.projection_available = true;
        facts.reply = term_c.reply;
        facts.expected_request_key = k_cancel;
        facts.expected_mount_id = c2.base_binding.mount_id;
        facts.expected_intent_digest = acc_cancel.accepted_operation->operation.intent_digest;
        facts.expected_target_definition_digest = def_digest_cancel;
        facts.expected_binding_digest = bind_digest_cancel;
        facts.admission_revision_known = true;
        facts.admitted_revision = acc_cancel.reply.journal_revision;
        facts.observation_revision_known = true;
        facts.observed_revision = rem_c.reply.journal_revision;
        facts.frontend_stopped = true;
        facts.directory_retained = true;
        const auto dec = decide_bound_mount_terminal(facts);
        check(term_c.status == FASTFS_STATUS_OK && dec.eligible() && dec.proof.complete(),
              "TERMINAL after Accepted->Cancelled->Removed satisfies all 5+1 release proofs");
    }

    // 3. Running Worker lifecycle: Accepted -> LaunchArmed -> Ready -> Removing -> Removed
    SecurityId worker_sec_id{};
    std::memcpy(worker_sec_id.data(), acc_run.accepted_operation->operation.worker_id.bytes, 16);
    RegistrationChallenge w_chal;
    RegistrationLease worker_lease;
    must(registry->begin_registration(worker_sec_id, RegistrationRole::Worker, worker_peer, &w_chal) &&
         registry->complete_registration(w_chal, worker_peer, &worker_lease),
         "register exact Worker");

    BoundWorkerLaunchFailure launch_fail;
    auto launch_session = BoundWorkerLaunchSession::create(
        registry, &coord, *acc_run.accepted_operation, worker_peer, {true}, &launch_fail);
    must(launch_session != nullptr, "create BoundWorkerLaunchSession");

    std::string lc_err;
    must(lifecycle.attach_launch_session_fixture(
             k_run, launch_session.get(), worker_lease, worker_peer, &lc_err),
         "attach launch session");

    const auto ref_run = make_ref_wire(
        mgr_lease, *acc_run.accepted_operation, def_digest_run, bind_digest_run);

    const auto st_armed = lifecycle.handle_status_wire(manager_child.server.value, mgr_lease, ref_run);
    check(st_armed.status == FASTFS_STATUS_OK &&
          st_armed.reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_IN_PROGRESS,
          "STATUS after attach_launch_session reports IN_PROGRESS");

    const auto cancel_denied = lifecycle.handle_cancel_wire(manager_child.server.value, mgr_lease, ref_run);
    check(cancel_denied.status == FASTFS_STATUS_BUSY &&
          std::strcmp(cancel_denied.stage, "cancel-past-accepted") == 0,
          "CANCEL past Accepted rejected");

    must(lifecycle.mark_worker_ready(k_run, &lc_err), "mark_worker_ready succeeds");
    const auto st_ready = lifecycle.handle_status_wire(manager_child.server.value, mgr_lease, ref_run);
    check(st_ready.status == FASTFS_STATUS_OK &&
          st_ready.reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY,
          "STATUS reports READY while live Worker & admission hold");

    // Stale epoch REMOVE refused; stale epoch TERMINAL returns STALE_EPOCH
    const auto rem_stale = lifecycle.handle_remove_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch + 1, worker_child.child.value);
    check(rem_stale.status == FASTFS_STATUS_ACCESS_DENIED &&
          std::strcmp(rem_stale.stage, "stale-epoch-remove") == 0,
          "stale epoch REMOVE refused");

    const auto term_stale = lifecycle.handle_terminal_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch + 1, worker_child.child.value);
    check(term_stale.status == FASTFS_STATUS_OK &&
          term_stale.reply.terminal_state == FASTFS_OPERATION_TERMINAL_STALE_EPOCH &&
          term_stale.reply.owner_released == 0 && term_stale.reply.claim_released == 0,
          "TERMINAL under newer epoch returns STALE_EPOCH with zero release proofs");

    // Wrong worker handle returns IDENTITY_MISMATCH; live worker REMOVE stays REMOVING & invalidates LaunchSession
    const auto term_wrong = lifecycle.handle_terminal_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch, other_child.child.value);
    check(term_wrong.status == FASTFS_STATUS_OK &&
          term_wrong.reply.worker_observation == FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH,
          "TERMINAL rejects wrong child HANDLE as IDENTITY_MISMATCH");

    const auto term_self = lifecycle.handle_terminal_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch, GetCurrentProcess());
    check(term_self.status == FASTFS_STATUS_OK &&
          term_self.reply.worker_observation == FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH,
          "TERMINAL rejects GetCurrentProcess as IDENTITY_MISMATCH");

    const auto rem_live = lifecycle.handle_remove_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch, worker_child.child.value);
    check(rem_live.status == FASTFS_STATUS_OK &&
          rem_live.reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING &&
          !launch_session->is_admission_live() &&
          !coord.is_admission_context_live(k_run),
          "REMOVE with live Worker enters REMOVING and invalidates BoundWorkerLaunchSession");

    const auto term_alive = lifecycle.handle_terminal_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch, worker_child.child.value);
    check(term_alive.status == FASTFS_STATUS_OK &&
          term_alive.reply.terminal_state == FASTFS_OPERATION_TERMINAL_REMOVING &&
          term_alive.reply.worker_observation == FASTFS_OPERATION_WORKER_EXACT_ALIVE &&
          term_alive.reply.owner_released == 0 &&
          term_alive.reply.claim_released == 0,
          "TERMINAL before Worker exit keeps REMOVING and incomplete proofs");

    // Exit Worker -> reset LaunchSession -> REMOVE proves EXACT_DEAD -> REMOVED -> Eligible 5+1 decision
    launch_session.reset();
    must(worker_child.finish(), "worker child exits");
    const auto rem_done = lifecycle.handle_remove_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch, worker_child.child.value);
    const auto rem_idem = lifecycle.handle_remove_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch, worker_child.child.value);
    check(rem_done.status == FASTFS_STATUS_OK &&
          rem_done.reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
          rem_done.reply.journal_revision > rem_live.reply.journal_revision &&
          rem_idem.status == FASTFS_STATUS_OK &&
          rem_idem.reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
          rem_idem.reply.journal_revision == rem_done.reply.journal_revision,
          "REMOVE after exact Worker exit & LaunchSession free transitions to REMOVED idempotently");

    const auto term_done = lifecycle.handle_terminal_wire(
        manager_child.server.value, mgr_lease, ref_run, mgr_lease.service_epoch, worker_child.child.value);
    BoundTerminalDecisionFacts run_facts;
    run_facts.projection_available = true;
    run_facts.reply = term_done.reply;
    run_facts.expected_request_key = k_run;
    run_facts.expected_mount_id = c1.base_binding.mount_id;
    run_facts.expected_intent_digest = acc_run.accepted_operation->operation.intent_digest;
    run_facts.expected_target_definition_digest = def_digest_run;
    run_facts.expected_binding_digest = bind_digest_run;
    run_facts.admission_revision_known = true;
    run_facts.admitted_revision = acc_run.reply.journal_revision;
    run_facts.observation_revision_known = true;
    run_facts.observed_revision = rem_done.reply.journal_revision;
    run_facts.frontend_stopped = true;
    run_facts.directory_retained = true;
    auto zero_obs_facts = run_facts;
    zero_obs_facts.observed_revision = 0;
    const auto zero_obs_dec = decide_bound_mount_terminal(zero_obs_facts);
    const auto run_dec = decide_bound_mount_terminal(run_facts);
    check(term_done.status == FASTFS_STATUS_OK &&
          term_done.reply.worker_observation == FASTFS_OPERATION_WORKER_EXACT_DEAD &&
          term_done.reply.owner_released == 1 &&
          term_done.reply.claim_released == 1 &&
          zero_obs_dec.reason == BoundTerminalDecisionReason::RevisionMismatch &&
          !zero_obs_dec.eligible() && !zero_obs_dec.proof.binding_verified &&
          run_dec.eligible() && run_dec.proof.complete(),
          "TERMINAL after Worker exit yields Eligible 5-proof + v2 binding decision");

    must(other_child.finish(), "other child exits");
    must(manager_child.finish(), "manager child exits");
    check(read_file_bytes(c1.anchor_record_file) == anchor_before && no_token(),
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
