#if !defined(FASTFS_TEST_STORE_PATH_HOOK) || !defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE) || \
    !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
#error "test_fastfs_bound_host_worker_e2e requires isolated e2e test core"
#endif

#include "runtime/contracts/mount_directory_identity.h"
#include "runtime/service/service_host.h"
#include "runtime/service/service_pipe_server.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/bound_mount_operation_protocol.h"
#include "runtime/service/bound_mount_operation_codec.h"
#include "runtime/service/bound_mount_worker_plan_builder.h"
#include "runtime/service/carrier_user_facts_protocol.h"
#include "runtime/service/carrier_user_facts_exchange.h"
#include "runtime/service/bound_mount_operation_lifecycle_protocol.h"
#include "runtime/service/bound_mount_operation_lifecycle.h"
#include "runtime/service/service_source_read_capture.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "support/carrier_bootstrap_fixture.h"

#include <aclapi.h>
#include <sddl.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace fastfs::service;
using namespace fastfs::manager;
using namespace fastfs::security;
using namespace fastfs::worker;
using namespace fastfs::tests;

namespace {
unsigned passes = 0, failures = 0, seq = 1;
std::wstring g_work;

void check(bool ok, const char *name)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    std::fflush(stdout);
    ok ? ++passes : ++failures;
}

void must(bool ok, const char *what)
{
    if (!ok) {
        std::printf("FATAL %s (err=%lu)\n", what, GetLastError());
        std::fflush(stdout);
        std::exit(1);
    }
}

struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    void close() noexcept
    {
        if (value != nullptr && value != INVALID_HANDLE_VALUE) {
            CloseHandle(value);
            value = INVALID_HANDLE_VALUE;
        }
    }
    ~Handle() { close(); }
};

fastfs_runtime_id rt_id(uint8_t b0, uint8_t b1 = 0)
{
    fastfs_runtime_id out{};
    fastfs_runtime_id_init(&out);
    out.bytes[0] = b0;
    out.bytes[1] = b1;
    out.bytes[15] = static_cast<uint8_t>(b0 ^ 0x43U);
    return out;
}

fastfs_request_key make_key(uint8_t req_byte)
{
    fastfs_request_key k{};
    k.struct_size = sizeof(k);
    k.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    k.client_id = rt_id(43);
    k.request_id = rt_id(43, req_byte);
    return k;
}

std::string utf8(const std::wstring &value)
{
    const int size = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    must(size > 0, "utf8 size");
    std::string out(static_cast<size_t>(size), '\0');
    must(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                             static_cast<int>(value.size()), out.data(), size,
                             nullptr, nullptr) == size,
         "utf8 convert");
    return out;
}

std::wstring sid_text(const std::vector<uint8_t> &sid_bytes)
{
    LPWSTR txt = nullptr;
    must(ConvertSidToStringSidW(const_cast<uint8_t *>(sid_bytes.data()), &txt) && txt != nullptr, "sid text");
    std::wstring res(txt);
    LocalFree(txt);
    return res;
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

std::wstring build_dir()
{
    wchar_t mod_buf[32768]{};
    const DWORD len = GetModuleFileNameW(nullptr, mod_buf, 32768);
    must(len > 0 && len < 32768, "module path");
    std::wstring module_path(mod_buf, len);
    return module_path.substr(0, module_path.find_last_of(L"\\/"));
}

MountDirectoryIdentity to_dir_id(const fastfs_mount_directory_identity_v1 &in)
{
    MountDirectoryIdentity out;
    out.volume_serial = in.volume_serial;
    std::memcpy(out.file_id.data(), in.file_id, out.file_id.size());
    return out;
}

bool set_service_parent_acl(const std::wstring &path, const std::vector<uint8_t> &broker_sid)
{
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> administrators(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD administrators_size = static_cast<DWORD>(administrators.size());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(), &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators.data(), &administrators_size)) {
        return false;
    }
    system.resize(system_size);
    administrators.resize(administrators_size);
    PSID principals[] = {system.data(), administrators.data(),
                         const_cast<uint8_t *>(broker_sid.data())};
    std::vector<EXPLICIT_ACCESSW> entries(3);
    for (size_t i = 0; i != 3; ++i) {
        entries[i].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[i].grfAccessMode = SET_ACCESS;
        entries[i].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(principals[i]);
    }
    PACL dacl = nullptr;
    if (SetEntriesInAclW(3, entries.data(), nullptr, &dacl) != ERROR_SUCCESS || dacl == nullptr) {
        return false;
    }
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, dacl, nullptr);
    LocalFree(dacl);
    return result == ERROR_SUCCESS;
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

std::vector<uint8_t> make_ustar_archive(const std::string &entry_name, const std::string &content)
{
    must(!entry_name.empty() && entry_name.size() < 100 && content.size() < 4096, "ustar bounds");
    const size_t data_blocks = (content.size() + 511) / 512;
    std::vector<uint8_t> out((1 + data_blocks + 2) * 512, 0);

    auto put_str = [&](size_t off, const std::string &s, size_t max_len) {
        std::memcpy(out.data() + off, s.data(), (std::min)(s.size(), max_len));
    };
    put_str(0, entry_name, 99);
    put_str(100, "0000644", 7);
    put_str(108, "0000000", 7);
    put_str(116, "0000000", 7);
    char sz_buf[16]{};
    std::snprintf(sz_buf, sizeof(sz_buf), "%011llo", static_cast<unsigned long long>(content.size()));
    put_str(124, sz_buf, 11);
    put_str(136, "14700000000", 11);
    std::memset(out.data() + 148, ' ', 8);
    out[156] = '0';
    put_str(257, "ustar", 5);
    out[262] = '\0';
    out[263] = '0';
    out[264] = '0';

    unsigned sum = 0;
    for (size_t i = 0; i < 512; ++i) sum += out[i];
    char chk_buf[16]{};
    std::snprintf(chk_buf, sizeof(chk_buf), "%06o", sum);
    std::memcpy(out.data() + 148, chk_buf, 6);
    out[154] = '\0';
    out[155] = ' ';

    if (!content.empty()) {
        std::memcpy(out.data() + 512, content.data(), content.size());
    }
    return out;
}

void write_bytes_new(const std::wstring &path, const std::vector<uint8_t> &bytes)
{
    Handle h{CreateFileW(path.c_str(), GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "create binary file");
    DWORD w = 0;
    must(WriteFile(h.value, bytes.data(), static_cast<DWORD>(bytes.size()), &w, nullptr) &&
             w == bytes.size(),
         "write binary file");
}

bool read_plain_file(const std::wstring &path, std::string *out)
{
    out->clear();
    Handle h{CreateFileW(path.c_str(), GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (h.value == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h.value, &sz) || sz.QuadPart < 0 || sz.QuadPart > 65536) return false;
    out->resize(static_cast<size_t>(sz.QuadPart));
    DWORD n = 0;
    return sz.QuadPart == 0 ||
           (ReadFile(h.value, out->data(), static_cast<DWORD>(out->size()), &n, nullptr) &&
            n == out->size());
}

bool dir_lacks_file(const std::wstring &dir, const std::wstring &filename)
{
    const std::wstring target = dir + L"\\" + filename;
    return GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES;
}

bool catalog_dir_has_no_v1_records(const std::wstring &prog_data)
{
    const std::wstring cat_dir = prog_data + L"\\PlyFS\\service\\persistent-mounts";
    if (GetFileAttributesW(cat_dir.c_str()) == INVALID_FILE_ATTRIBUTES) return true;
    WIN32_FIND_DATAW fd{};
    HANDLE fh = FindFirstFileW((cat_dir + L"\\*").c_str(), &fd);
    if (fh == INVALID_HANDLE_VALUE) return true;
    int entries = 0;
    do {
        if (std::wcscmp(fd.cFileName, L".") != 0 && std::wcscmp(fd.cFileName, L"..") != 0) {
            ++entries;
        }
    } while (FindNextFileW(fh, &fd));
    FindClose(fh);
    return entries == 0;
}

bool transfer(HANDLE pipe, void *buf, size_t size, bool write)
{
    auto *bytes = static_cast<uint8_t *>(buf);
    const ULONGLONG deadline = GetTickCount64() + 10000;
    Handle ev{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!ev.value) return false;
    for (size_t off = 0; off < size;) {
        OVERLAPPED ov{};
        ov.hEvent = ev.value;
        ResetEvent(ev.value);
        const DWORD len = static_cast<DWORD>(size - off);
        const BOOL ok = write ? WriteFile(pipe, bytes + off, len, nullptr, &ov)
                              : ReadFile(pipe, bytes + off, len, nullptr, &ov);
        if (!ok && GetLastError() != ERROR_IO_PENDING) return false;
        const ULONGLONG now = GetTickCount64();
        if (!ok && (now >= deadline ||
                    WaitForSingleObject(ev.value, static_cast<DWORD>(deadline - now)) != WAIT_OBJECT_0)) {
            CancelIoEx(pipe, &ov);
            DWORD ignored = 0;
            GetOverlappedResult(pipe, &ov, &ignored, TRUE);
            return false;
        }
        DWORD n = 0;
        if (!GetOverlappedResult(pipe, &ov, &n, FALSE) || n == 0) return false;
        off += n;
    }
    return true;
}

HANDLE connect_pipe(const std::wstring &pipe)
{
    if (!WaitNamedPipeW(pipe.c_str(), 5000)) return INVALID_HANDLE_VALUE;
    return CreateFileW(
        pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
}

bool transact(HANDLE pipe, uint32_t msg_type, const void *data, size_t size,
              std::vector<uint8_t> *out, bool *error_flag = nullptr)
{
    out->clear();
    fastfs_ipc_frame_header req{}, resp{};
    fastfs_ipc_frame_header_init(&req);
    req.message_type = msg_type;
    req.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    req.payload_size = size;
    req.request_id = rt_id(static_cast<uint8_t>(++seq), 0x88);
    if (!transfer(pipe, &req, sizeof(req), true) ||
        (size > 0 && !transfer(pipe, const_cast<void *>(data), size, true)) ||
        !transfer(pipe, &resp, sizeof(resp), false) ||
        !fastfs_ipc_frame_is_valid(&resp, sizeof(resp) + resp.payload_size, FASTFS_SERVICE_MAX_PAYLOAD) ||
        resp.message_type != msg_type ||
        !fastfs_runtime_id_equal(&resp.request_id, &req.request_id)) {
        return false;
    }
    if (error_flag) *error_flag = (resp.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    out->resize(static_cast<size_t>(resp.payload_size));
    return out->empty() || transfer(pipe, out->data(), out->size(), false);
}

bool register_manager(HANDLE pipe, const fastfs_runtime_id &stable_id,
                      uint64_t *epoch_out, fastfs_runtime_id *token_out)
{
    fastfs_service_registration_request reg{};
    fastfs_service_registration_request_init(&reg);
    reg.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    reg.client_id = stable_id;
    std::vector<uint8_t> bytes;
    if (!transact(pipe, FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER,
                  &reg, sizeof(reg), &bytes) ||
        bytes.size() != sizeof(fastfs_service_registration_reply)) {
        return false;
    }
    fastfs_service_registration_reply rep{};
    std::memcpy(&rep, bytes.data(), sizeof(rep));
    if (!fastfs_service_registration_reply_is_valid(&rep) || rep.status != FASTFS_STATUS_OK) return false;

    reg.service_epoch = rep.service_epoch;
    reg.challenge = rep.challenge;
    if (!transact(pipe, FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
                  &reg, sizeof(reg), &bytes) ||
        bytes.size() != sizeof(fastfs_service_registration_reply)) {
        return false;
    }
    std::memcpy(&rep, bytes.data(), sizeof(rep));
    if (!fastfs_service_registration_reply_is_valid(&rep) || rep.status != FASTFS_STATUS_OK) return false;
    *epoch_out = rep.service_epoch;
    *token_out = rep.registration_token;
    return true;
}

std::vector<uint8_t> make_submit_wire(
    uint64_t epoch,
    const fastfs_runtime_id &mgr_id,
    const fastfs_runtime_id &mgr_token,
    const fastfs_request_key &key,
    const BoundMountDefinition &def)
{
    fastfs_service_bound_mount_operation_submit_request hdr{};
    fastfs_service_bound_mount_operation_submit_request_init(&hdr);
    hdr.manager_id = mgr_id;
    hdr.service_epoch = epoch;
    hdr.registration_token = mgr_token;
    hdr.request_key = key;
    hdr.requested_roles = kBoundAdmissionRequiredRoles;
    std::vector<uint8_t> wire;
    must(encode_bound_mount_operation_submit_request(hdr, def, &wire, {true}), "encode SUBMIT wire");
    return wire;
}

std::vector<uint8_t> make_ref_wire(
    uint64_t epoch,
    const fastfs_runtime_id &mgr_id,
    const fastfs_runtime_id &mgr_token,
    const fastfs_request_key &key,
    const fastfs_mount_id &mount_id,
    const std::array<uint8_t, 32> &intent_digest,
    const std::array<uint8_t, 32> &target_def_digest,
    const std::array<uint8_t, 32> &binding_digest)
{
    fastfs_service_bound_mount_operation_ref_request req{};
    fastfs_service_bound_mount_operation_ref_request_init(&req);
    req.manager_id = mgr_id;
    req.service_epoch = epoch;
    req.registration_token = mgr_token;
    req.request_key = key;
    req.mount_id = mount_id;
    std::memcpy(req.intent_digest, intent_digest.data(), 32);
    std::memcpy(req.target_definition_digest, target_def_digest.data(), 32);
    std::memcpy(req.binding_digest, binding_digest.data(), 32);
    std::vector<uint8_t> wire;
    must(encode_bound_mount_operation_ref_request(req, &wire, {true}), "encode ref request");
    return wire;
}

void cleanup_dir_best_effort(const std::wstring &dir)
{
    if (dir.empty()) return;
    std::wstring cmd = L"cmd.exe /c rmdir /s /q \"" + dir + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

struct PreparedTarget final {
    fastfs_request_key key{};
    BoundMountDefinition def;
    std::array<uint8_t, 32> intent_digest{};
    std::array<uint8_t, 32> target_def_digest{};
    std::array<uint8_t, 32> binding_digest{};
    std::wstring leaf_path;
};

PreparedTarget make_target(
    const CarrierBinding &base_template,
    const std::wstring &mounts_dir,
    const std::wstring &user_sid,
    const PeerIdentity &self_peer,
    const fastfs_runtime_id &mgr_id,
    uint64_t mgr_epoch,
    const std::wstring &source_file,
    MountLifetime lifetime,
    uint8_t idx)
{
    PreparedTarget t;
    t.key = make_key(idx);
    CarrierBinding b = base_template;
    b.mount_id = rt_id(idx);
    b.leaf_path = mounts_dir + L"\\" + hex_id(b.mount_id);
    const std::wstring safe_child = b.leaf_path + L"\\safe.txt";
    must(fixture_create_directory(b.leaf_path, user_sid) &&
         fixture_write_new(safe_child, user_sid, {1, 2, 3}) &&
         leaf_policy(safe_child, b.user_sid, b.provider_sid) &&
         leaf_policy(b.leaf_path, b.user_sid, b.provider_sid),
         "populate carrier leaf");
    fastfs_mount_directory_identity_v1 leaf_id{};
    must(fastfs::contracts::capture_mount_directory_identity(b.leaf_path, &leaf_id, nullptr),
         "capture leaf FileIdInfo");
    b.leaf_identity = to_dir_id(leaf_id);
    must(validate_carrier_binding(b), "validate CarrierBinding");

    t.leaf_path = b.leaf_path;
    t.def.definition.mount_id = b.mount_id;
    t.def.definition.revision = 1;
    t.def.definition.frontend = FASTFS_FRONTEND_PROJFS;
    t.def.definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    t.def.definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    t.def.definition.maximum_recovery_attempts = 1;
    t.def.definition.lifetime = lifetime;
    t.def.definition.source = utf8(source_file);
    t.def.definition.mount_point = utf8(b.leaf_path);
    t.def.definition.directory_identity = leaf_id;
    t.def.binding = b;

    BoundMountOperation op;
    op.operation.request_key = t.key;
    op.operation.target_definition = t.def.definition;
    op.operation.expected_catalog_revision = 0;
    op.operation.record_revision = 1;
    op.operation.service_epoch = mgr_epoch;
    op.operation.phase = PersistentMountOperationPhase::Accepted;
    op.operation.subject_sid = self_peer.user_sid;
    op.operation.owner_disposition = PersistentMountOwnerDisposition::NoOwner;
    op.user_facts.schema_version = 1;
    op.user_facts.accepted_service_epoch = mgr_epoch;
    std::memcpy(op.user_facts.manager_id.data(), mgr_id.bytes, 16);
    op.user_facts.manager_pid = self_peer.process_id;
    op.user_facts.manager_creation_time = self_peer.process_creation_time;
    op.user_facts.logon_luid_low = static_cast<uint32_t>(self_peer.logon_session.LowPart);
    op.user_facts.logon_luid_high = static_cast<uint32_t>(self_peer.logon_session.HighPart);
    op.user_facts.session_id = self_peer.session_id;
    op.user_facts.integrity_rid = self_peer.integrity_rid;
    op.user_facts.user_sid = self_peer.user_sid;
    op.user_facts.logon_sid = self_peer.logon_sid;
    op.binding = t.def.binding;
    must(persistent_mount_worker_id(t.def.definition.mount_id, &op.operation.worker_id),
         "derive worker_id");
    must(compute_bound_mount_operation_intent_digest(op, &t.intent_digest, {true}),
         "compute intent digest");
    op.operation.intent_digest = t.intent_digest;
    BoundMountWorkerPlanBuildResult built{};
    fastfs_status_t st = FASTFS_STATUS_OK;
    std::string err;
    must(build_bound_mount_worker_plan(op, &built, &st, &err, {true}) &&
             compute_carrier_binding_digest(t.def.binding, &t.binding_digest, {true}),
         "compute digests");
    t.target_def_digest = built.target_definition_digest;
    return t;
}

bool remove_and_check_terminal_eligible(
    HANDLE mgr_pipe,
    uint64_t epoch,
    const fastfs_runtime_id &mgr_id,
    const fastfs_runtime_id &mgr_token,
    const PreparedTarget &t,
    uint64_t admitted_revision,
    bool cancel_first,
    bool *rejected_msg46_out = nullptr)
{
    const auto ref = make_ref_wire(
        epoch, mgr_id, mgr_token, t.key, t.def.definition.mount_id,
        t.intent_digest, t.target_def_digest, t.binding_digest);

    if (cancel_first) {
        std::vector<uint8_t> rep_b;
        bool err = false;
        fastfs_service_bound_mount_operation_lifecycle_reply rep{};
        if (!transact(mgr_pipe, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL,
                      ref.data(), ref.size(), &rep_b, &err) ||
            err || !decode_bound_mount_operation_lifecycle_reply(rep_b, &rep, {true}) ||
            rep.status != FASTFS_STATUS_OK ||
            rep.operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED) {
            return false;
        }
    }

    bool removed = false;
    uint64_t observed_revision = 0;
    for (int attempt = 0; attempt < 80; ++attempt) {
        std::vector<uint8_t> rep_b;
        bool err = false;
        fastfs_service_bound_mount_operation_lifecycle_reply rep{};
        if (!transact(mgr_pipe, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE,
                      ref.data(), ref.size(), &rep_b, &err) ||
            err || !decode_bound_mount_operation_lifecycle_reply(rep_b, &rep, {true}) ||
            rep.status != FASTFS_STATUS_OK) {
            return false;
        }
        if (attempt == 0 && rejected_msg46_out != nullptr) {
            fastfs_service_carrier_user_facts_request f_req{};
            fastfs_service_carrier_user_facts_request_init(&f_req);
            must(persistent_mount_worker_id(t.def.definition.mount_id, &f_req.worker_id), "worker id");
            f_req.service_epoch = epoch;
            f_req.registration_token = rt_id(0xEE, 0x01);
            f_req.request_nonce = rt_id(0xEE, 0x02);
            f_req.request_key = t.key;
            f_req.mount_id = t.def.definition.mount_id;
            std::vector<uint8_t> f_wire, f_rep;
            bool f_err = false;
            *rejected_msg46_out =
                encode_carrier_user_facts_request(f_req, &f_wire, {true}) &&
                transact(mgr_pipe, FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS,
                         f_wire.data(), f_wire.size(), &f_rep, &f_err) &&
                f_err;
        }
        if (rep.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED) {
            observed_revision = rep.journal_revision;
            removed = true;
            break;
        }
        Sleep(100);
    }
    if (!removed) return false;

    std::vector<uint8_t> term_b;
    bool term_err = false;
    fastfs_service_bound_mount_operation_terminal_reply term{};
    if (!transact(mgr_pipe, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL,
                  ref.data(), ref.size(), &term_b, &term_err) ||
        term_err || !decode_bound_mount_operation_terminal_reply(term_b, &term, {true}) ||
        term.status != FASTFS_STATUS_OK) {
        return false;
    }
    BoundTerminalDecisionFacts facts{};
    facts.projection_available = true;
    facts.reply = term;
    facts.expected_request_key = t.key;
    facts.expected_mount_id = t.def.definition.mount_id;
    facts.expected_intent_digest = t.intent_digest;
    facts.expected_target_definition_digest = t.target_def_digest;
    facts.expected_binding_digest = t.binding_digest;
    facts.admission_revision_known = true;
    facts.admitted_revision = admitted_revision;
    facts.observation_revision_known = true;
    facts.observed_revision = observed_revision;
    facts.frontend_stopped = true;
    facts.directory_retained =
        GetFileAttributesW(t.leaf_path.c_str()) != INVALID_FILE_ATTRIBUTES;
    const BoundTerminalDecision dec = decide_bound_mount_terminal(facts);
    return dec.eligible() && dec.proof.complete();
}

void run_tests()
{
    constexpr uint64_t kBoundBits =
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
        FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1;
    const std::wstring bdir = build_dir();
    const std::wstring bound_worker_exe = bdir + L"\\fastfs-mount-bound-test.exe";
    must(GetFileAttributesW(bound_worker_exe.c_str()) != INVALID_FILE_ATTRIBUTES,
         "fastfs-mount-bound-test.exe missing");

    const std::wstring tag = L"fa0743-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                             std::to_wstring(GetTickCount64());
    const std::wstring work_root = bdir + L"\\test-work\\" + tag;
    g_work = work_root;

    Handle proc_token{nullptr};
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open token");
    PeerIdentity self_peer;
    must(capture_current_process_identity(&self_peer), "capture current peer");
    const std::wstring user_sid = sid_text(self_peer.user_sid);

    const std::wstring prog_data = work_root + L"\\programdata";
    const std::wstring fastfs_dir = prog_data + L"\\FastFS";
    const std::wstring service_dir = fastfs_dir + L"\\service";
    const std::wstring runtime_dir = work_root + L"\\worker-runtime";
    const std::wstring carrier_root = work_root + L"\\carrier";
    const std::wstring src_parent = work_root + L"\\source";
    must(fixture_create_directory(work_root, user_sid) &&
         fixture_create_directory(prog_data, user_sid) &&
         fixture_create_directory(fastfs_dir, user_sid) &&
         fixture_create_directory(service_dir, user_sid) &&
         set_service_parent_acl(service_dir, self_peer.user_sid) &&
         fixture_create_directory(runtime_dir, user_sid) &&
         fixture_create_directory(carrier_root, user_sid) &&
         fixture_create_directory(src_parent, user_sid),
         "create FA07.43 sandbox dirs");

    ServicePeerCaptureFailure peer_fail{};
    auto source_root_ptr = create_source_read_fixture_root(src_parent, {true}, &peer_fail);
    must(source_root_ptr != nullptr, "create source fixture root");
    const SourceReadFixtureRoot &source_root = *source_root_ptr;
    const std::wstring leaf_name = L"proof.tar";
    const std::wstring source_file = source_root.path() + L"\\" + leaf_name;
    const std::string expected_proof = "FA0743-BOUND-PROJFS-OK";
    write_bytes_new(source_file, make_ustar_archive("proof.txt", expected_proof));

    CarrierBootstrapNative native;
    std::vector<CarrierBootstrapRecord> carrier_recs;
    must(native.install_fixture(carrier_root) && native.prepare_fixture(proc_token.value, &carrier_recs) &&
             carrier_recs.size() >= 4,
         "prepare carrier fixture");

    CarrierBinding base_template;
    base_template.installation_config_id = carrier_recs[0].installation_config_id;
    base_template.bootstrap_id = carrier_recs[1].bootstrap_id;
    base_template.installation_parent = carrier_recs[0].object_path;
    base_template.anchor = carrier_recs[1].object_path;
    base_template.user_sid = user_sid;
    base_template.provider_sid = carrier_recs[0].provider_sid;
    base_template.parent_identity = to_dir_id(carrier_recs[0].object_identity);
    base_template.anchor_identity = to_dir_id(carrier_recs[1].object_identity);
    base_template.user_identity = to_dir_id(carrier_recs[2].object_identity);
    base_template.mounts_identity = to_dir_id(carrier_recs[3].object_identity);
    const std::wstring mounts_dir = carrier_recs[3].object_path;

    std::string cfg_err;
    must(configure_test_program_data_root(prog_data, &cfg_err), "override ProgramData");

    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + tag;
    auto host = std::make_unique<ServiceHost>(pipe_name, FASTFS_SERVICE_CAPABILITIES | kBoundBits);
    ServicePipeServer::TestBoundMountRoutesConfig routes_cfg;
    routes_cfg.carrier_fixture_root = carrier_root;
    routes_cfg.source_root = &source_root;
    routes_cfg.source_leaf = leaf_name;
    must(host->configure_test_persistent_mount_catalog_broker_sid(self_peer.user_sid, &cfg_err) &&
         host->configure_test_persistent_worker_supervisor(
             &cfg_err, {}, bound_worker_exe, runtime_dir, {}, true) &&
         host->configure_test_bound_mount_routes(routes_cfg, &cfg_err) &&
         host->start(),
         "configure and start isolated ServiceHost");

    Handle mgr_pipe{connect_pipe(pipe_name)};
    must(mgr_pipe.value != INVALID_HANDLE_VALUE, "connect manager pipe");

    // Capabilities & HELLO
    {
        std::vector<uint8_t> bytes;
        bool err = false;
        fastfs_service_reply rep{};
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES, nullptr, 0, &bytes, &err) &&
                  !err && bytes.size() == sizeof(rep) &&
                  (std::memcpy(&rep, bytes.data(), sizeof(rep)), (rep.capabilities & kBoundBits) == kBoundBits),
              "isolated ServiceHost advertises bits 37..39");
        fastfs_service_hello hello{};
        fastfs_service_hello_init(&hello);
        hello.client_kind = FASTFS_SERVICE_CLIENT_MANAGER;
        hello.required_capabilities = kBoundBits;
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_HELLO, &hello, sizeof(hello), &bytes, &err) &&
                  !err && bytes.size() == sizeof(rep) &&
                  (std::memcpy(&rep, bytes.data(), sizeof(rep)), rep.status == FASTFS_STATUS_OK),
              "Manager HELLO requiring bits 37..39 succeeds");
    }

    const fastfs_runtime_id mgr_id = rt_id(0x71);
    uint64_t epoch = 0;
    fastfs_runtime_id mgr_token{};
    must(register_manager(mgr_pipe.value, mgr_id, &epoch, &mgr_token), "register Manager");

    auto submit_bound = [&](const PreparedTarget &t, uint64_t *admitted_rev_out = nullptr) -> bool {
        const auto wire = make_submit_wire(epoch, mgr_id, mgr_token, t.key, t.def);
        std::vector<uint8_t> rep_b;
        bool err = false;
        fastfs_service_bound_mount_operation_reply r{};
        const bool ok = transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
                                 wire.data(), wire.size(), &rep_b, &err) &&
                        !err && decode_bound_mount_operation_reply(rep_b, &r, {true}) &&
                        r.status == FASTFS_STATUS_OK &&
                        r.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
                        r.journal_revision > 0;
        if (ok && admitted_rev_out != nullptr) *admitted_rev_out = r.journal_revision;
        return ok;
    };

    // Scenario 1: Persistent v11 完整闭环 + 真实 ProjFS 读 + 在线 RECONNECT 复核 + REMOVE/STOP/5+1 Eligible
    {
        const auto t1 = make_target(base_template, mounts_dir, user_sid, self_peer,
                                    mgr_id, epoch, source_file, MountLifetime::Persistent, 0x31);
        uint64_t rev1 = 0;
        check(submit_bound(t1, &rev1) && catalog_dir_has_no_v1_records(prog_data),
              "S1 Persistent v11 msg 45 SUBMIT Accepted with zero v1 .fmo writes");

        std::string launch_err;
        check(host->launch_test_bound_worker(t1.key, &launch_err),
              "S1 launch real fastfs-mount-bound-test v11 (msg 46 + gate + ProjFS) reaches READY");

        const auto ref1 = make_ref_wire(
            epoch, mgr_id, mgr_token, t1.key, t1.def.definition.mount_id,
            t1.intent_digest, t1.target_def_digest, t1.binding_digest);
        {
            std::vector<uint8_t> st_b, c_b;
            bool st_err = false, c_err = false;
            fastfs_service_bound_mount_operation_lifecycle_reply st_rep{}, c_rep{};
            check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS,
                           ref1.data(), ref1.size(), &st_b, &st_err) &&
                      !st_err && decode_bound_mount_operation_lifecycle_reply(st_b, &st_rep, {true}) &&
                      st_rep.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
                      std::memcmp(st_rep.binding_digest, t1.binding_digest.data(), 32) == 0,
                  "S1 msg 47 STATUS projects READY with matching triple digest");
            check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL,
                           ref1.data(), ref1.size(), &c_b, &c_err) &&
                      c_err && decode_bound_mount_operation_lifecycle_reply(c_b, &c_rep, {true}) &&
                      c_rep.status == FASTFS_STATUS_BUSY,
                  "S1 msg 48 CANCEL rejected as BUSY once READY");
        }

        std::string content;
        check(read_plain_file(t1.leaf_path + L"\\proof.txt", &content) &&
                  content == expected_proof,
              "S1 ProjFS mounted file proof.txt reads exact Archive bytes");

        uint32_t rec_state = 0;
        fastfs_status_t rec_st = FASTFS_STATUS_INTERNAL;
        std::string rec_err;
        check(host->trigger_test_bound_worker_reconnect(t1.key, &rec_state, &rec_st, &rec_err) &&
                  rec_state == FASTFS_WORKER_STATE_READY && rec_st == FASTFS_STATUS_OK,
              "S1 Worker RECONNECT re-runs msg 46 + revalidate_boundary_fixture over live ProjFS leaf -> READY");

        std::string content2;
        check(read_plain_file(t1.leaf_path + L"\\proof.txt", &content2) &&
                  content2 == expected_proof,
              "S1 ProjFS mount remains readable after RECONNECT revalidation");

        bool msg46_rejected = false;
        const bool term_ok = remove_and_check_terminal_eligible(
            mgr_pipe.value, epoch, mgr_id, mgr_token, t1, rev1, false, &msg46_rejected);
        check(msg46_rejected, "S1 msg 46 rejected after REMOVE invalidates LaunchSession");
        check(term_ok && catalog_dir_has_no_v1_records(prog_data),
              "S1 REMOVE -> STOP -> REMOVED -> TERMINAL 5+1 proof Eligible with zero v1 .fmo pollution");
    }

    // Scenario 2: Persistent v11 重连在线信任丢失 -> 永久锁闭并停止前端
    {
        const auto t2 = make_target(base_template, mounts_dir, user_sid, self_peer,
                                    mgr_id, epoch, source_file, MountLifetime::Persistent, 0x32);
        std::string err;
        uint64_t rev2 = 0;
        must(submit_bound(t2, &rev2) && host->launch_test_bound_worker(t2.key, &err),
             "S2 Persistent v11 reaches READY");
        must(host->invalidate_test_bound_worker_session(t2.key, &err),
             "S2 invalidate BoundWorkerLaunchSession");

        uint32_t rec_state = 0;
        fastfs_status_t rec_st = FASTFS_STATUS_OK;
        const bool reconnected = host->trigger_test_bound_worker_reconnect(
            t2.key, &rec_state, &rec_st, &err);
        check(!reconnected && rec_state == FASTFS_WORKER_STATE_FAILED && rec_st != FASTFS_STATUS_OK,
              "S2 lost online trust on RECONNECT triggers permanent lockout and Worker FAILED exit");

        check(remove_and_check_terminal_eligible(
                  mgr_pipe.value, epoch, mgr_id, mgr_token, t2, rev2, false),
              "S2 locked-out Worker converges to REMOVED and TERMINAL Eligible");
    }

    // Scenario 3: Temporary v12 全链路 + 控制管断连自动停止退出
    {
        const auto t3 = make_target(base_template, mounts_dir, user_sid, self_peer,
                                    mgr_id, epoch, source_file, MountLifetime::Temporary, 0x33);
        std::string err;
        uint64_t rev3 = 0;
        check(submit_bound(t3, &rev3) && host->launch_test_bound_worker(t3.key, &err),
              "S3 Temporary v12 launches and reaches READY");

        std::string content;
        check(read_plain_file(t3.leaf_path + L"\\proof.txt", &content) &&
                  content == expected_proof,
              "S3 Temporary v12 ProjFS mount reads exact Archive bytes");

        check(host->disconnect_test_bound_worker_control_pipe(t3.key, 10000, &err),
              "S3 Temporary v12 stops mount and exits cleanly upon control pipe disconnect");

        check(remove_and_check_terminal_eligible(
                  mgr_pipe.value, epoch, mgr_id, mgr_token, t3, rev3, false),
              "S3 Temporary v12 converges to REMOVED and TERMINAL Eligible");
    }

    // Scenario 4: 激活期 Fail-Closed 拒绝（缺失 fixture 参数走生产端点 / 错误预期 Server PID）
    {
        const auto t4a = make_target(base_template, mounts_dir, user_sid, self_peer,
                                     mgr_id, epoch, source_file, MountLifetime::Persistent, 0x34);
        std::string err;
        uint64_t rev4a = 0;
        must(submit_bound(t4a, &rev4a), "S4a submit");
        check(!host->launch_test_bound_worker(t4a.key, &err, true, 0) &&
                  dir_lacks_file(t4a.leaf_path, L"proof.txt"),
              "S4a omitting fixture args enforces production Session-0 proof and refuses mount");
        check(remove_and_check_terminal_eligible(
                  mgr_pipe.value, epoch, mgr_id, mgr_token, t4a, rev4a, true),
              "S4a rejected launch remains Accepted and cancels to TERMINAL Eligible");

        const auto t4b = make_target(base_template, mounts_dir, user_sid, self_peer,
                                     mgr_id, epoch, source_file, MountLifetime::Persistent, 0x35);
        uint64_t rev4b = 0;
        must(submit_bound(t4b, &rev4b), "S4b submit");
        check(!host->launch_test_bound_worker(t4b.key, &err, false, 4) &&
                  dir_lacks_file(t4b.leaf_path, L"proof.txt"),
              "S4b wrong expected server PID fails verification and refuses mount");
        check(remove_and_check_terminal_eligible(
                  mgr_pipe.value, epoch, mgr_id, mgr_token, t4b, rev4b, true),
              "S4b rejected launch cancels to TERMINAL Eligible");
    }

    // Scenario 5: Accepted 阶段直接 CANCEL 收敛 CANCELLED + REMOVE -> REMOVED + TERMINAL Eligible
    {
        const auto t5 = make_target(base_template, mounts_dir, user_sid, self_peer,
                                    mgr_id, epoch, source_file, MountLifetime::Temporary, 0x36);
        uint64_t rev5 = 0;
        check(submit_bound(t5, &rev5) &&
                  remove_and_check_terminal_eligible(
                      mgr_pipe.value, epoch, mgr_id, mgr_token, t5, rev5, true),
              "S5 pre-launch Accepted CANCEL -> CANCELLED -> REMOVED + TERMINAL Eligible");
    }

    mgr_pipe.close();
    host->stop();
    host.reset();
    cleanup_dir_best_effort(work_root);
}

} // namespace

#ifdef FASTFS_TEST_WRAP_BOUND_LOOKUP
namespace {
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
decltype(&LookupAccountNameW) __wrap___imp_LookupAccountNameW = wrapped_lookup_account_name;
}
#endif

int wmain()
{
    run_tests();
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
