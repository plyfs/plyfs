#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_security.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/bound_mount_operation_protocol.h"
#include "runtime/service/bound_mount_operation_coordinator.h"
#include "runtime/service/carrier_user_facts_protocol.h"
#include "runtime/service/carrier_user_facts_exchange.h"
#include "runtime/service/bound_mount_operation_lifecycle_protocol.h"
#include "runtime/service/bound_mount_operation_lifecycle.h"
#include "runtime/service/bound_mount_worker_plan_builder.h"
#include "runtime/service/service_source_read_capture.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "runtime/worker/bound_mount_plan_codec.h"
#include "support/carrier_bootstrap_fixture.h"

#include <aclapi.h>
#include <bcrypt.h>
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

bool no_token()
{
    Handle token;
    token.value = nullptr;
    return !OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value) &&
           GetLastError() == ERROR_NO_TOKEN;
}

SecurityId sec_id(uint8_t b0, uint8_t b1 = 0)
{
    SecurityId out{};
    out[0] = b0;
    out[1] = b1;
    return out;
}

fastfs_runtime_id rt_id(uint8_t b0, uint8_t b1 = 0)
{
    fastfs_runtime_id out{};
    fastfs_runtime_id_init(&out);
    out.bytes[0] = b0;
    out.bytes[1] = b1;
    return out;
}

fastfs_request_key make_key(uint8_t req_byte)
{
    fastfs_request_key k{};
    k.struct_size = sizeof(k);
    k.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    k.client_id = rt_id(42);
    k.request_id = rt_id(42, req_byte);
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

std::vector<uint8_t> parse_hex_bytes(const std::wstring &hex)
{
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    auto nib = [](wchar_t ch) -> uint8_t {
        if (ch >= L'0' && ch <= L'9') return static_cast<uint8_t>(ch - L'0');
        if (ch >= L'a' && ch <= L'f') return static_cast<uint8_t>(10 + (ch - L'a'));
        if (ch >= L'A' && ch <= L'F') return static_cast<uint8_t>(10 + (ch - L'A'));
        return 0;
    };
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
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

bool set_service_parent_acl(const std::wstring &path,
                            const std::vector<uint8_t> &broker_sid)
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

void create_source_file(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), FILE_WRITE_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    must(h.value != INVALID_HANDLE_VALUE, "create source file");
    const char data[] = "FA07.42 pipe bound route source";
    DWORD w = 0;
    must(WriteFile(h.value, data, sizeof(data), &w, nullptr) && w == sizeof(data), "write source file");
}

std::vector<uint8_t> read_file_bytes(const std::wstring &path)
{
    Handle h{CreateFileW(path.c_str(), GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    LARGE_INTEGER size{};
    DWORD n = 0;
    std::vector<uint8_t> out;
    if (h.value != INVALID_HANDLE_VALUE && GetFileSizeEx(h.value, &size) &&
        size.QuadPart > 0 && size.QuadPart < 262144) {
        out.resize(static_cast<size_t>(size.QuadPart));
        if (!ReadFile(h.value, out.data(), static_cast<DWORD>(out.size()), &n, nullptr) ||
            n != out.size()) {
            out.clear();
        }
    }
    return out;
}

bool write_file_bytes(const std::wstring &path, const void *data, size_t size)
{
    Handle h{CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (h.value == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    return WriteFile(h.value, data, static_cast<DWORD>(size), &w, nullptr) && w == size;
}

bool transfer(HANDLE pipe, void *buf, size_t size, bool write)
{
    auto *bytes = static_cast<uint8_t *>(buf);
    const ULONGLONG deadline = GetTickCount64() + 5000;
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
    req.request_id = rt_id(static_cast<uint8_t>(++seq), 0x77);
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

bool register_over_pipe(HANDLE pipe, uint32_t role, const fastfs_runtime_id &stable_id,
                        uint64_t *epoch_out, fastfs_runtime_id *token_out)
{
    fastfs_service_registration_request reg{};
    fastfs_service_registration_request_init(&reg);
    reg.role = role;
    reg.client_id = stable_id;
    std::vector<uint8_t> bytes;
    if (!transact(pipe,
                  role == FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER
                      ? FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER
                      : FASTFS_SERVICE_MESSAGE_REGISTER_WORKER,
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

struct WorkerLeaseDisk final {
    uint64_t service_epoch = 0;
    fastfs_runtime_id registration_token{};
};

int worker_client_main(const std::wstring &pipe_name,
                       const std::wstring &worker_id_hex,
                       const std::wstring &key_client_hex,
                       const std::wstring &key_req_hex,
                       const std::wstring &mount_id_hex,
                       const std::wstring &plan_path,
                       const std::wstring &lease_path,
                       const std::wstring &ev_prefix)
{
    Handle ev_ready{OpenEventW(EVENT_MODIFY_STATE, FALSE, (ev_prefix + L"-ready").c_str())};
    Handle ev_attached{OpenEventW(SYNCHRONIZE, FALSE, (ev_prefix + L"-attached").c_str())};
    Handle ev_facts_ok{OpenEventW(EVENT_MODIFY_STATE, FALSE, (ev_prefix + L"-factsok").c_str())};
    Handle ev_retry{OpenEventW(SYNCHRONIZE, FALSE, (ev_prefix + L"-retry").c_str())};
    Handle ev_retry_ok{OpenEventW(EVENT_MODIFY_STATE, FALSE, (ev_prefix + L"-retryok").c_str())};
    Handle ev_exit{OpenEventW(SYNCHRONIZE, FALSE, (ev_prefix + L"-exit").c_str())};
    if (!ev_ready.value || !ev_attached.value || !ev_facts_ok.value ||
        !ev_retry.value || !ev_retry_ok.value || !ev_exit.value) {
        return 11;
    }

    Handle pipe{connect_pipe(pipe_name)};
    if (pipe.value == INVALID_HANDLE_VALUE) return 12;

    fastfs_worker_id worker_id{};
    fastfs_runtime_id_init(&worker_id);
    const auto wid_bytes = parse_hex_bytes(worker_id_hex);
    if (wid_bytes.size() != 16) return 13;
    std::memcpy(worker_id.bytes, wid_bytes.data(), 16);

    WorkerLeaseDisk disk{};
    if (!register_over_pipe(pipe.value, FASTFS_SERVICE_REGISTRATION_ROLE_WORKER,
                            worker_id, &disk.service_epoch, &disk.registration_token)) {
        return 14;
    }
    if (!write_file_bytes(lease_path, &disk, sizeof(disk))) return 15;
    if (!SetEvent(ev_ready.value)) return 16;

    if (WaitForSingleObject(ev_attached.value, 10000) != WAIT_OBJECT_0) return 17;

    const auto kc = parse_hex_bytes(key_client_hex);
    const auto kr = parse_hex_bytes(key_req_hex);
    const auto mi = parse_hex_bytes(mount_id_hex);
    if (kc.size() != 16 || kr.size() != 16 || mi.size() != 16) return 18;

    fastfs_service_carrier_user_facts_request req{};
    fastfs_service_carrier_user_facts_request_init(&req);
    req.worker_id = worker_id;
    req.service_epoch = disk.service_epoch;
    req.registration_token = disk.registration_token;
    req.request_nonce = rt_id(0x91, 0x33);
    std::memcpy(req.request_key.client_id.bytes, kc.data(), 16);
    std::memcpy(req.request_key.request_id.bytes, kr.data(), 16);
    std::memcpy(req.mount_id.bytes, mi.data(), 16);

    std::vector<uint8_t> req_wire;
    if (!encode_carrier_user_facts_request(req, &req_wire, {true})) return 19;

    std::vector<uint8_t> reply_wire;
    bool err_flag = false;
    if (!transact(pipe.value, FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS,
                  req_wire.data(), req_wire.size(), &reply_wire, &err_flag) ||
        err_flag) {
        return 20;
    }

    const auto plan_bytes = read_file_bytes(plan_path);
    BoundMountWorkerPlan decoded_plan;
    std::array<uint8_t, 32> decoded_plan_digest{};
    if (plan_bytes.empty() ||
        !decode_bound_mount_worker_plan(plan_bytes, &decoded_plan, &decoded_plan_digest, {true})) {
        return 21;
    }

    ULONG srv_pid = 0;
    if (!GetNamedPipeServerProcessId(pipe.value, &srv_pid) || srv_pid == 0) return 22;
    Handle srv_proc{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, srv_pid)};
    if (!srv_proc.value) return 23;
    PeerIdentity local_peer;
    PeerIdentity server_peer;
    if (!capture_current_process_identity(&local_peer) ||
        !capture_process_identity_from_handle(srv_proc.value, &server_peer)) {
        return 24;
    }

    CarrierUserFactsWorkerVerifier verifier({true});
    CarrierUserFactsFailure vfail;
    auto verified = verifier.verify_and_accept_fixture(
        srv_proc.value, server_peer, req, reply_wire, decoded_plan, plan_bytes, local_peer, &vfail);
    if (!verified || !verified->is_current(&vfail)) return 25;

    if (!SetEvent(ev_facts_ok.value)) return 26;
    if (WaitForSingleObject(ev_retry.value, 10000) != WAIT_OBJECT_0) return 27;

    req.request_nonce = rt_id(0x91, 0x44);
    if (!encode_carrier_user_facts_request(req, &req_wire, {true})) return 28;
    std::vector<uint8_t> retry_wire;
    bool retry_err = false;
    if (!transact(pipe.value, FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS,
                  req_wire.data(), req_wire.size(), &retry_wire, &retry_err) ||
        !retry_err) {
        return 29;
    }
    CarrierUserFactsDecodedReply decoded_retry;
    if (!decode_carrier_user_facts_reply(retry_wire, &decoded_retry, {true}) ||
        decoded_retry.header.status == FASTFS_STATUS_OK) {
        return 30;
    }
    if (!SetEvent(ev_retry_ok.value)) return 31;
    return WaitForSingleObject(ev_exit.value, 10000) == WAIT_OBJECT_0 ? 0 : 32;
}

struct CarrierFixture final {
    std::wstring carrier_root;
    CarrierBinding base_binding;
    CarrierBinding second_binding;
};

void populate_carrier_leaf(CarrierBinding *b, const std::wstring &mounts_dir,
                         const std::wstring &user_sid, uint8_t mount_byte)
{
    b->mount_id = rt_id(mount_byte);
    b->leaf_path = mounts_dir + L"\\" + hex_id(b->mount_id);
    const std::wstring safe_child = b->leaf_path + L"\\safe.txt";
    must(fixture_create_directory(b->leaf_path, user_sid) &&
         fixture_write_new(safe_child, user_sid, {1, 2, 3}) &&
         leaf_policy(safe_child, b->user_sid, b->provider_sid) &&
         leaf_policy(b->leaf_path, b->user_sid, b->provider_sid),
         "populate readonly carrier leaf");
    fastfs_mount_directory_identity_v1 actual_leaf{};
    must(fastfs::contracts::capture_mount_directory_identity(b->leaf_path, &actual_leaf, nullptr),
         "capture leaf FileIdInfo");
    b->leaf_identity = to_dir_id(actual_leaf);
    must(validate_carrier_binding(*b), "validate CarrierBinding");
}

CarrierFixture build_carrier_fixture(const std::wstring &carrier_root, HANDLE user_token,
                                     const std::wstring &user_sid, uint8_t mount_byte,
                                     uint8_t second_mount_byte = 0)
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
    populate_carrier_leaf(&b, r[3].object_path, user_sid, mount_byte);
    if (second_mount_byte != 0) {
        out.second_binding = b;
        populate_carrier_leaf(&out.second_binding, r[3].object_path, user_sid, second_mount_byte);
    }
    return out;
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

void run_tests()
{
    constexpr uint64_t kBoundBits =
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
        FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1;
    const std::wstring tag = L"fa0742-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                             std::to_wstring(GetTickCount64());
    wchar_t mod_buf[32768]{};
    must(GetModuleFileNameW(nullptr, mod_buf, 32768) > 0, "module path");
    const std::wstring module_path(mod_buf);
    const std::wstring work_root =
        module_path.substr(0, module_path.find_last_of(L"\\/")) + L"\\test-work\\" + tag;
    g_work = work_root;

    Handle proc_token{nullptr};
    must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc_token.value), "open token");
    PeerIdentity self_peer;
    must(capture_current_process_identity(&self_peer), "capture current peer");
    const std::wstring user_sid = sid_text(self_peer.user_sid);
    must(fixture_create_directory(work_root, user_sid), "create test root");

    const std::wstring src_dir = work_root + L"\\source";
    must(fixture_create_directory(src_dir, user_sid), "create source fixture parent");
    ServicePeerCaptureFailure peer_fail{};
    auto source_root_ptr = create_source_read_fixture_root(src_dir, {true}, &peer_fail);
    must(source_root_ptr != nullptr, "create source fixture root");
    const SourceReadFixtureRoot &source_root = *source_root_ptr;
    const std::wstring leaf_name = L"app.dwarfs";
    create_source_file(source_root.path() + L"\\" + leaf_name);

    const auto c_cancel = build_carrier_fixture(work_root + L"\\carrier-cancel", proc_token.value, user_sid, 0x31);
    const auto c_run = build_carrier_fixture(work_root + L"\\carrier-run", proc_token.value, user_sid, 0x32, 0x33);

    // 1. Four-layer gates
    {
        ServiceLifecycle lc;
        ServicePipeServer prod_pipe_srv(lc, FASTFS_SERVICE_PIPE_NAME, FASTFS_SERVICE_CAPABILITIES | kBoundBits);
        std::string err;
        ServicePipeServer::TestBoundMountRoutesConfig cfg{c_cancel.carrier_root, &source_root, leaf_name};
        check(!prod_pipe_srv.configure_test_bound_mount_routes(cfg, &err) &&
                  (prod_pipe_srv.service_epoch() != 0),
              "fixed production pipe rejects configure_test_bound_mount_routes");
        const std::wstring test_p = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"gate-" + tag;
        ServicePipeServer missing_dep(lc, test_p,
            FASTFS_SERVICE_CAPABILITIES | FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
            FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1);
        check(!missing_dep.configure_test_bound_mount_routes(cfg, &err),
              "bits 38/39 without bit 37 reject configure_test_bound_mount_routes");
        // 缺少依赖 bit 37 时，构造阶段也必须剥离 bit 38/39，使 HELLO 拒绝。
        ServiceLifecycle lc_dep;
        const std::wstring dep_p = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"dep-" + tag;
        ServicePipeServer missing_dep_srv(lc_dep, dep_p,
            FASTFS_SERVICE_CAPABILITIES | FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
            FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1);
        must(lc_dep.start() && missing_dep_srv.start() && missing_dep_srv.wait_until_listening(3000),
             "start missing-dep pipe");
        {
            Handle dep_cli{connect_pipe(dep_p)};
            must(dep_cli.value != INVALID_HANDLE_VALUE, "connect missing-dep pipe");
            fastfs_service_hello h{};
            fastfs_service_hello_init(&h);
            h.client_kind = FASTFS_SERVICE_CLIENT_TEST;
            h.required_capabilities = FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1;
            std::vector<uint8_t> hb;
            bool herr = false;
            fastfs_service_reply hr{};
            check(transact(dep_cli.value, FASTFS_SERVICE_MESSAGE_HELLO, &h, sizeof(h), &hb, &herr) &&
                      herr && hb.size() == sizeof(hr) &&
                      (std::memcpy(&hr, hb.data(), sizeof(hr)), hr.status == FASTFS_STATUS_UNSUPPORTED),
                  "HELLO requiring bit 38 rejected when bit 37 absent");
        }
        missing_dep_srv.stop();
        lc_dep.request_stop();
        lc_dep.finish();

        ServicePipeServer unconfigured(lc, test_p, FASTFS_SERVICE_CAPABILITIES | kBoundBits);
        must(lc.start() && unconfigured.start() && unconfigured.wait_until_listening(3000),
             "start unconfigured test pipe");
        check(!unconfigured.configure_test_bound_mount_routes(cfg, &err),
              "configure_test_bound_mount_routes rejected after start()");
        Handle cli{connect_pipe(test_p)};
        must(cli.value != INVALID_HANDLE_VALUE, "connect unconfigured pipe");
        std::vector<uint8_t> rep_bytes;
        bool err_flag = false;
        const uint8_t probe[8] = {1};
        check(transact(cli.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT, probe, sizeof(probe), &rep_bytes, &err_flag) &&
                  err_flag && rep_bytes.size() == sizeof(fastfs_service_reply),
              "unconfigured FastFS.Test. pipe rejects bound SUBMIT before configuration");
        cli.close();
        unconfigured.stop();
        lc.request_stop();
        lc.finish();
    }

    // 2. Full E2E over isolated FastFS.Test. pipe + read-only v1 catalog conflict check
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"e2e-" + tag;
    ServiceLifecycle lc;
    ServicePipeServer server(lc, pipe_name, FASTFS_SERVICE_CAPABILITIES | kBoundBits);
    ServicePipeServer::TestBoundMountRoutesConfig cfg{c_run.carrier_root, &source_root, leaf_name};
    std::string cfg_err;
    must(server.configure_test_bound_mount_routes(cfg, &cfg_err), "configure E2E bound routes");

    // Seed read-only v1 catalog + journal with conflicting mount_id = rt_id(77)
    const std::wstring v1_parent = work_root + L"\\v1-parent";
    const std::wstring v1_cat_dir = v1_parent + L"\\catalog";
    must((CreateDirectoryW(v1_parent.c_str(), nullptr) != FALSE || GetLastError() == ERROR_ALREADY_EXISTS) &&
         set_service_parent_acl(v1_parent, self_peer.user_sid),
         "prepare protected v1 parent");
    PersistentMountCatalog v1_catalog(v1_cat_dir);
    must(v1_catalog.initialize(self_peer.user_sid, &cfg_err), "initialize v1 catalog");
    PersistentMountOperationJournal v1_journal(v1_catalog);
    PersistentMountDefinition v1_def;
    v1_def.mount_id = c_cancel.base_binding.mount_id;
    v1_def.revision = 1;
    v1_def.frontend = FASTFS_FRONTEND_PROJFS;
    v1_def.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    v1_def.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    v1_def.lifetime = MountLifetime::Persistent;
    v1_def.source = utf8(source_root.path() + L"\\" + leaf_name);
    v1_def.mount_point = utf8(c_cancel.base_binding.leaf_path);
    fastfs_mount_directory_identity_v1 v1_dir_id{};
    must(fastfs::contracts::capture_mount_directory_identity(c_cancel.base_binding.leaf_path, &v1_dir_id, nullptr),
         "capture v1 dir id");
    v1_def.directory_identity = v1_dir_id;
    uint64_t v1_rev = 0;
    must(v1_catalog.save_next_revision(v1_def, 0, &v1_rev, &cfg_err) == FASTFS_STATUS_OK, "save v1 catalog");
    server.bind_persistent_mount_catalog(&v1_catalog);
    server.bind_persistent_mount_operation_journal(&v1_journal);
    server.set_persistent_mount_recovery_ready(true);

    must(lc.start() && server.start() && server.wait_until_listening(3000), "start E2E server");
    Handle mgr_pipe{connect_pipe(pipe_name)};
    must(mgr_pipe.value != INVALID_HANDLE_VALUE, "connect manager pipe");

    // GET_CAPABILITIES + HELLO
    {
        std::vector<uint8_t> bytes;
        bool err = false;
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES, nullptr, 0, &bytes, &err) &&
                  !err && bytes.size() == sizeof(fastfs_service_reply),
              "GET_CAPABILITIES returns valid reply");
        fastfs_service_reply rep{};
        std::memcpy(&rep, bytes.data(), sizeof(rep));
        check((rep.capabilities & kBoundBits) == kBoundBits,
              "FastFS.Test. pipe advertises bits 37..39");

        fastfs_service_hello hello{};
        fastfs_service_hello_init(&hello);
        hello.client_kind = FASTFS_SERVICE_CLIENT_MANAGER;
        hello.required_capabilities = kBoundBits;
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_HELLO, &hello, sizeof(hello), &bytes, &err) &&
                  !err && bytes.size() == sizeof(fastfs_service_reply),
              "HELLO requiring bits 37..39 succeeds");
    }

    const fastfs_runtime_id mgr_id = rt_id(9);
    uint64_t mgr_epoch = 0;
    fastfs_runtime_id mgr_token{};
    must(register_over_pipe(mgr_pipe.value, FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER,
                            mgr_id, &mgr_epoch, &mgr_token),
         "register Manager over pipe");

    // Cross-track v1 conflict check on msg 45
    {
        BoundMountDefinition conflict_def;
        conflict_def.definition.mount_id = c_cancel.base_binding.mount_id;
        conflict_def.definition.revision = 1;
        conflict_def.definition.frontend = FASTFS_FRONTEND_PROJFS;
        conflict_def.definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        conflict_def.definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        conflict_def.definition.lifetime = MountLifetime::Persistent;
        conflict_def.definition.source = utf8(source_root.path() + L"\\" + leaf_name);
        conflict_def.definition.mount_point = utf8(c_cancel.base_binding.leaf_path);
        conflict_def.definition.directory_identity = v1_dir_id;
        conflict_def.binding = c_cancel.base_binding;

        const auto wire = make_submit_wire(mgr_epoch, mgr_id, mgr_token, make_key(77), conflict_def);
        std::vector<uint8_t> rep_bytes;
        bool err = false;
        fastfs_service_bound_mount_operation_reply dec{};
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
                       wire.data(), wire.size(), &rep_bytes, &err) &&
                  err && decode_bound_mount_operation_reply(rep_bytes, &dec, {true}) &&
                  dec.status == FASTFS_STATUS_ALREADY_EXISTS,
              "msg 45 rejects v1 catalog mount_id conflict read-only");
    }

    // Path A (mount_id=0x33, second leaf under same carrier_fixture_root):
    auto fill_facts = [&](UserAdmissionFacts *f) {
        f->schema_version = 1;
        f->accepted_service_epoch = mgr_epoch;
        std::memcpy(f->manager_id.data(), mgr_id.bytes, 16);
        f->manager_pid = self_peer.process_id;
        f->manager_creation_time = self_peer.process_creation_time;
        f->logon_luid_low = static_cast<uint32_t>(self_peer.logon_session.LowPart);
        f->logon_luid_high = static_cast<uint32_t>(self_peer.logon_session.HighPart);
        f->session_id = self_peer.session_id;
        f->integrity_rid = self_peer.integrity_rid;
        f->user_sid = self_peer.user_sid;
        f->logon_sid = self_peer.logon_sid;
    };
    const fastfs_request_key k_cancel = make_key(1);
    BoundMountDefinition def_cancel;
    def_cancel.definition.mount_id = c_run.second_binding.mount_id;
    def_cancel.definition.revision = 1;
    def_cancel.definition.frontend = FASTFS_FRONTEND_PROJFS;
    def_cancel.definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    def_cancel.definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    def_cancel.definition.maximum_recovery_attempts = 1;
    def_cancel.definition.lifetime = MountLifetime::Temporary;
    def_cancel.definition.source = utf8(source_root.path() + L"\\" + leaf_name);
    def_cancel.definition.mount_point = utf8(c_run.second_binding.leaf_path);
    fastfs_mount_directory_identity_v1 cancel_dir_id{};
    must(fastfs::contracts::capture_mount_directory_identity(c_run.second_binding.leaf_path, &cancel_dir_id, nullptr),
         "capture c_run second leaf dir id");
    def_cancel.definition.directory_identity = cancel_dir_id;
    def_cancel.binding = c_run.second_binding;

    std::array<uint8_t, 32> intent_digest_cancel{};
    std::array<uint8_t, 32> def_digest_cancel{};
    std::array<uint8_t, 32> bind_digest_cancel{};
    {
        BoundMountOperation op_c;
        op_c.operation.request_key = k_cancel;
        op_c.operation.target_definition = def_cancel.definition;
        op_c.operation.expected_catalog_revision = 0;
        op_c.operation.record_revision = 1;
        op_c.operation.service_epoch = mgr_epoch;
        op_c.operation.phase = PersistentMountOperationPhase::Accepted;
        op_c.operation.subject_sid = self_peer.user_sid;
        op_c.operation.owner_disposition = PersistentMountOwnerDisposition::NoOwner;
        fill_facts(&op_c.user_facts);
        op_c.binding = def_cancel.binding;
        must(persistent_mount_worker_id(def_cancel.definition.mount_id, &op_c.operation.worker_id),
             "derive cancel worker_id");
        must(compute_bound_mount_operation_intent_digest(op_c, &intent_digest_cancel, {true}),
             "compute cancel intent digest");
        op_c.operation.intent_digest = intent_digest_cancel;
        BoundMountWorkerPlanBuildResult c_plan{};
        fastfs_status_t c_st = FASTFS_STATUS_OK;
        std::string c_err;
        must(build_bound_mount_worker_plan(op_c, &c_plan, &c_st, &c_err, {true}) &&
                 compute_carrier_binding_digest(def_cancel.binding, &bind_digest_cancel, {true}),
             "compute cancel digests");
        def_digest_cancel = c_plan.target_definition_digest;
    }

    // Path A: msg 45 SUBMIT -> msg 47 STATUS -> msg 48 CANCEL -> msg 49 REMOVE -> msg 50 TERMINAL (5+1 Eligible)
    {
        const auto wire = make_submit_wire(mgr_epoch, mgr_id, mgr_token, k_cancel, def_cancel);
        std::vector<uint8_t> rep1, rep2;
        bool err1 = true, err2 = true;
        fastfs_service_bound_mount_operation_reply r1{}, r2{};
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
                       wire.data(), wire.size(), &rep1, &err1) &&
                  !err1 && decode_bound_mount_operation_reply(rep1, &r1, {true}) &&
                  r1.status == FASTFS_STATUS_OK &&
                  r1.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
                  transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
                           wire.data(), wire.size(), &rep2, &err2) &&
                  !err2 && decode_bound_mount_operation_reply(rep2, &r2, {true}) &&
                  r2.journal_revision == r1.journal_revision,
              "msg 45 SUBMIT accepts bound Temporary mount and replays idempotently");

        const auto ref_c = make_ref_wire(
            mgr_epoch, mgr_id, mgr_token, k_cancel, c_run.second_binding.mount_id,
            intent_digest_cancel, def_digest_cancel, bind_digest_cancel);

        std::vector<uint8_t> st_bytes, can_bytes, rem_bytes, term_bytes;
        bool e_st = true, e_can = true, e_rem = true, e_term = true;
        fastfs_service_bound_mount_operation_lifecycle_reply st_r{}, can_r{}, rem_r{};
        fastfs_service_bound_mount_operation_terminal_reply term_r{};
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS,
                       ref_c.data(), ref_c.size(), &st_bytes, &e_st) &&
                  !e_st && decode_bound_mount_operation_lifecycle_reply(st_bytes, &st_r, {true}) &&
                  st_r.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
                  transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL,
                           ref_c.data(), ref_c.size(), &can_bytes, &e_can) &&
                  !e_can && decode_bound_mount_operation_lifecycle_reply(can_bytes, &can_r, {true}) &&
                  can_r.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED &&
                  transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE,
                           ref_c.data(), ref_c.size(), &rem_bytes, &e_rem) &&
                  !e_rem && decode_bound_mount_operation_lifecycle_reply(rem_bytes, &rem_r, {true}) &&
                  rem_r.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
                  transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL,
                           ref_c.data(), ref_c.size(), &term_bytes, &e_term) &&
                  !e_term && decode_bound_mount_operation_terminal_reply(term_bytes, &term_r, {true}),
              "msgs 47->48->49->50 drive Accepted->Cancelled->Removed->Terminal over pipe");

        BoundTerminalDecisionFacts facts;
        facts.projection_available = true;
        facts.reply = term_r;
        facts.expected_request_key = k_cancel;
        facts.expected_mount_id = c_run.second_binding.mount_id;
        facts.expected_intent_digest = intent_digest_cancel;
        facts.expected_target_definition_digest = def_digest_cancel;
        facts.expected_binding_digest = bind_digest_cancel;
        facts.admission_revision_known = true;
        facts.admitted_revision = r1.journal_revision;
        facts.observation_revision_known = true;
        facts.observed_revision = rem_r.journal_revision;
        facts.frontend_stopped = true;
        facts.directory_retained = true;
        const auto dec = decide_bound_mount_terminal(facts);
        check(dec.eligible() && dec.proof.complete(),
              "Cancelled->Removed path yields Eligible 5+1 release proofs");
    }

    // Path B (mount_id=0x32): Persistent mount with live Worker process over real named pipe (msg 45, 46, 47, 48, 49, 50)
    const fastfs_request_key k_run = make_key(2);
    BoundMountDefinition def_run = def_cancel;
    def_run.definition.mount_id = c_run.base_binding.mount_id;
    def_run.definition.lifetime = MountLifetime::Persistent;
    def_run.definition.revision = 1;
    def_run.definition.mount_point = utf8(c_run.base_binding.leaf_path);
    fastfs_mount_directory_identity_v1 run_dir_id{};
    must(fastfs::contracts::capture_mount_directory_identity(c_run.base_binding.leaf_path, &run_dir_id, nullptr),
         "capture c_run base leaf dir id");
    def_run.definition.directory_identity = run_dir_id;
    def_run.binding = c_run.base_binding;
    std::array<uint8_t, 32> bind_digest_run{};
    must(compute_carrier_binding_digest(def_run.binding, &bind_digest_run, {true}),
         "compute run binding digest");
    fastfs_worker_id expected_worker_id{};
    must(persistent_mount_worker_id(c_run.base_binding.mount_id, &expected_worker_id), "derive worker_id");
    BoundMountOperation temp_op_for_plan;
    temp_op_for_plan.operation.request_key = k_run;
    temp_op_for_plan.operation.subject_sid = self_peer.user_sid;
    temp_op_for_plan.operation.target_definition = def_run.definition;
    temp_op_for_plan.operation.worker_id = expected_worker_id;
    temp_op_for_plan.operation.expected_catalog_revision = 0;
    temp_op_for_plan.operation.service_epoch = mgr_epoch;
    temp_op_for_plan.operation.phase = PersistentMountOperationPhase::Accepted;
    temp_op_for_plan.operation.owner_disposition = PersistentMountOwnerDisposition::NoOwner;
    fill_facts(&temp_op_for_plan.user_facts);
    temp_op_for_plan.binding = c_run.base_binding;
    std::array<uint8_t, 32> intent_digest_run{};
    must(compute_bound_mount_operation_intent_digest(temp_op_for_plan, &intent_digest_run, {true}),
         "compute run intent digest");
    temp_op_for_plan.operation.intent_digest = intent_digest_run;

    const auto sub_run_wire = make_submit_wire(mgr_epoch, mgr_id, mgr_token, k_run, def_run);
    std::vector<uint8_t> sub_run_bytes;
    bool sub_run_err = true;
    fastfs_service_bound_mount_operation_reply sub_run_rep{};
    must(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
                  sub_run_wire.data(), sub_run_wire.size(), &sub_run_bytes, &sub_run_err) &&
             !sub_run_err && decode_bound_mount_operation_reply(sub_run_bytes, &sub_run_rep, {true}) &&
             sub_run_rep.status == FASTFS_STATUS_OK,
         "msg 45 SUBMIT accepts Persistent bound mount");

    temp_op_for_plan.operation.record_revision = sub_run_rep.journal_revision;
    BoundMountWorkerPlanBuildResult plan_res{};
    fastfs_status_t plan_st = FASTFS_STATUS_OK;
    std::string plan_err;
    must(build_bound_mount_worker_plan(temp_op_for_plan, &plan_res, &plan_st, &plan_err, {true}),
         "build bound worker plan");
    const std::array<uint8_t, 32> def_digest_run = plan_res.target_definition_digest;

    const std::wstring plan_path = work_root + L"\\worker-plan.bin";
    const std::wstring lease_path = work_root + L"\\worker-lease.bin";
    must(write_file_bytes(plan_path, plan_res.canonical_plan_bytes.data(), plan_res.canonical_plan_bytes.size()),
         "write worker plan");

    const std::wstring ev_prefix = L"Local\\fa0742-w-" + tag;
    Handle ev_ready{CreateEventW(nullptr, TRUE, FALSE, (ev_prefix + L"-ready").c_str())};
    Handle ev_attached{CreateEventW(nullptr, TRUE, FALSE, (ev_prefix + L"-attached").c_str())};
    Handle ev_facts_ok{CreateEventW(nullptr, TRUE, FALSE, (ev_prefix + L"-factsok").c_str())};
    Handle ev_retry{CreateEventW(nullptr, TRUE, FALSE, (ev_prefix + L"-retry").c_str())};
    Handle ev_retry_ok{CreateEventW(nullptr, TRUE, FALSE, (ev_prefix + L"-retryok").c_str())};
    Handle ev_exit{CreateEventW(nullptr, TRUE, FALSE, (ev_prefix + L"-exit").c_str())};
    must(ev_ready.value && ev_attached.value && ev_facts_ok.value &&
         ev_retry.value && ev_retry_ok.value && ev_exit.value, "create worker events");

    const std::wstring other_ev_name = ev_prefix + L"-other-exit";
    Handle ev_other_exit{CreateEventW(nullptr, TRUE, FALSE, other_ev_name.c_str())};
    must(ev_other_exit.value != nullptr, "create other event");

    auto spawn = [&](const std::wstring &args) -> PROCESS_INFORMATION {
        std::wstring cmd = L"\"" + module_path + L"\" " + args;
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        must(CreateProcessW(module_path.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi),
             "spawn child");
        CloseHandle(pi.hThread);
        return pi;
    };

    const std::wstring worker_args =
        L"--worker-client \"" + pipe_name + L"\" " + hex_id(expected_worker_id) + L" " +
        hex_id(k_run.client_id) + L" " + hex_id(k_run.request_id) + L" " +
        hex_id(c_run.base_binding.mount_id) + L" \"" + plan_path + L"\" \"" +
        lease_path + L"\" \"" + ev_prefix + L"\"";
    PROCESS_INFORMATION worker_pi = spawn(worker_args);
    Handle worker_proc{worker_pi.hProcess};
    PROCESS_INFORMATION other_pi = spawn(L"--other-client \"" + other_ev_name + L"\"");
    Handle other_proc{other_pi.hProcess};

    check(WaitForSingleObject(ev_ready.value, 10000) == WAIT_OBJECT_0,
          "Worker child completes REGISTER_WORKER + COMPLETE_REGISTRATION over pipe");

    const auto lease_bytes = read_file_bytes(lease_path);
    must(lease_bytes.size() == sizeof(WorkerLeaseDisk), "read worker lease");
    WorkerLeaseDisk disk{};
    std::memcpy(&disk, lease_bytes.data(), sizeof(disk));
    RegistrationLease worker_lease;
    std::memcpy(worker_lease.stable_id.data(), expected_worker_id.bytes, 16);
    std::memcpy(worker_lease.registration_token.data(), disk.registration_token.bytes, 16);
    worker_lease.role = RegistrationRole::Worker;
    worker_lease.service_epoch = disk.service_epoch;

    PeerIdentity worker_peer;
    must(capture_process_identity_from_handle(worker_proc.value, &worker_peer), "capture worker peer");
    worker_lease.peer = worker_peer;

    std::string attach_err;
    must(server.attach_test_bound_worker_session(
             k_run, worker_lease, worker_peer, worker_proc.value, &attach_err),
         "attach test bound worker session");
    must(SetEvent(ev_attached.value) != FALSE, "signal worker attached");
    check(WaitForSingleObject(ev_facts_ok.value, 10000) == WAIT_OBJECT_0,
          "Worker receives & verifies msg 46 CARRIER_USER_FACTS over real pipe");

    // Verify msg 46 unknown key returns NOT_FOUND structured reply
    {
        fastfs_service_carrier_user_facts_request bad_req{};
        fastfs_service_carrier_user_facts_request_init(&bad_req);
        bad_req.worker_id = expected_worker_id;
        bad_req.service_epoch = mgr_epoch;
        bad_req.registration_token = disk.registration_token;
        bad_req.request_nonce = rt_id(0x88, 0x01);
        bad_req.request_key = make_key(99);
        bad_req.mount_id = c_run.base_binding.mount_id;
        std::vector<uint8_t> w, rw;
        bool err = false;
        CarrierUserFactsDecodedReply dec{};
        check(encode_carrier_user_facts_request(bad_req, &w, {true}) &&
                  transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS,
                           w.data(), w.size(), &rw, &err) &&
                  err && decode_carrier_user_facts_reply(rw, &dec, {true}) &&
                  dec.header.status == FASTFS_STATUS_NOT_FOUND,
              "msg 46 unknown key returns NOT_FOUND");
    }

    must(server.mark_test_bound_worker_ready(k_run, &attach_err), "mark worker Ready");
    const auto ref_run = make_ref_wire(
        mgr_epoch, mgr_id, mgr_token, k_run, c_run.base_binding.mount_id,
        intent_digest_run, def_digest_run, bind_digest_run);

    {
        std::vector<uint8_t> rep_b;
        bool err = true;
        fastfs_service_bound_mount_operation_lifecycle_reply st_r{};
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS,
                       ref_run.data(), ref_run.size(), &rep_b, &err) &&
                  !err && decode_bound_mount_operation_lifecycle_reply(rep_b, &st_r, {true}) &&
                  st_r.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY,
              "msg 47 STATUS reports READY over pipe");

        fastfs_service_bound_mount_operation_lifecycle_reply can_r{};
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL,
                       ref_run.data(), ref_run.size(), &rep_b, &err) &&
                  err && decode_bound_mount_operation_lifecycle_reply(rep_b, &can_r, {true}) &&
                  can_r.status == FASTFS_STATUS_BUSY,
              "msg 48 CANCEL past Accepted rejected as BUSY");
    }

    // Wrong child handle + GetCurrentProcess() observation rejected as IDENTITY_MISMATCH
    must(server.update_test_bound_worker_observed_process(k_run, other_proc.value, &attach_err),
         "set wrong observed worker handle");
    {
        std::vector<uint8_t> tb;
        bool err = true;
        fastfs_service_bound_mount_operation_terminal_reply tr{};
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL,
                       ref_run.data(), ref_run.size(), &tb, &err) &&
                  !err && decode_bound_mount_operation_terminal_reply(tb, &tr, {true}) &&
                  tr.worker_observation == FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH,
              "msg 50 rejects wrong child handle as IDENTITY_MISMATCH");

        must(server.update_test_bound_worker_observed_process(k_run, GetCurrentProcess(), &attach_err),
             "set GetCurrentProcess observed handle");
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL,
                       ref_run.data(), ref_run.size(), &tb, &err) &&
                  !err && decode_bound_mount_operation_terminal_reply(tb, &tr, {true}) &&
                  tr.worker_observation == FASTFS_OPERATION_WORKER_IDENTITY_MISMATCH,
              "msg 50 rejects GetCurrentProcess as IDENTITY_MISMATCH");
    }
    must(server.update_test_bound_worker_observed_process(k_run, worker_proc.value, &attach_err),
         "restore real worker handle");

    // Live REMOVE enters REMOVING & invalidates BoundWorkerLaunchSession -> child msg 46 retry fails
    std::vector<uint8_t> rem_live_b;
    bool rem_live_err = true;
    fastfs_service_bound_mount_operation_lifecycle_reply rem_live_r{};
    check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE,
                   ref_run.data(), ref_run.size(), &rem_live_b, &rem_live_err) &&
              !rem_live_err &&
              decode_bound_mount_operation_lifecycle_reply(rem_live_b, &rem_live_r, {true}) &&
              rem_live_r.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING,
          "msg 49 REMOVE while Worker alive transitions to REMOVING");

    must(SetEvent(ev_retry.value) != FALSE, "signal worker retry");
    check(WaitForSingleObject(ev_retry_ok.value, 10000) == WAIT_OBJECT_0,
          "invalidated BoundWorkerLaunchSession rejects subsequent msg 46 over pipe");

    // Exit Worker cleanly -> msg 49 REMOVED idempotently -> msg 50 TERMINAL Eligible 5+1
    must(SetEvent(ev_exit.value) != FALSE, "signal worker exit");
    must(WaitForSingleObject(worker_proc.value, 10000) == WAIT_OBJECT_0, "wait worker exit");
    DWORD worker_rc = 99;
    must(GetExitCodeProcess(worker_proc.value, &worker_rc) && worker_rc == 0, "worker exit code 0");

    std::vector<uint8_t> rem_done_b, rem_idem_b, term_done_b;
    bool e_rd = true, e_ri = true, e_td = true;
    fastfs_service_bound_mount_operation_lifecycle_reply rem_done_r{}, rem_idem_r{};
    fastfs_service_bound_mount_operation_terminal_reply term_done_r{};
    check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE,
                   ref_run.data(), ref_run.size(), &rem_done_b, &e_rd) &&
              !e_rd && decode_bound_mount_operation_lifecycle_reply(rem_done_b, &rem_done_r, {true}) &&
              rem_done_r.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
              transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE,
                       ref_run.data(), ref_run.size(), &rem_idem_b, &e_ri) &&
              !e_ri && decode_bound_mount_operation_lifecycle_reply(rem_idem_b, &rem_idem_r, {true}) &&
              rem_idem_r.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
              rem_idem_r.journal_revision == rem_done_r.journal_revision &&
              transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL,
                       ref_run.data(), ref_run.size(), &term_done_b, &e_td) &&
              !e_td && decode_bound_mount_operation_terminal_reply(term_done_b, &term_done_r, {true}),
          "msg 49 transitions to REMOVED idempotently and msg 50 returns terminal reply");

    BoundTerminalDecisionFacts run_facts;
    run_facts.projection_available = true;
    run_facts.reply = term_done_r;
    run_facts.expected_request_key = k_run;
    run_facts.expected_mount_id = c_run.base_binding.mount_id;
    run_facts.expected_intent_digest = intent_digest_run;
    run_facts.expected_target_definition_digest = def_digest_run;
    run_facts.expected_binding_digest = bind_digest_run;
    run_facts.admission_revision_known = true;
    run_facts.admitted_revision = sub_run_rep.journal_revision;
    run_facts.observation_revision_known = true;
    run_facts.observed_revision = rem_done_r.journal_revision;
    run_facts.frontend_stopped = true;
    run_facts.directory_retained = true;
    const auto run_dec = decide_bound_mount_terminal(run_facts);
    check(run_dec.eligible() && run_dec.proof.complete() &&
              term_done_r.worker_observation == FASTFS_OPERATION_WORKER_EXACT_DEAD &&
              term_done_r.owner_released == 1 && term_done_r.claim_released == 1,
          "running Worker E2E yields Eligible 5+1 release proofs");

    // Negative digest mismatch + bad registration token
    {
        std::array<uint8_t, 32> bad_digest = bind_digest_run;
        bad_digest[0] ^= 0xFFU;
        const auto bad_ref = make_ref_wire(
            mgr_epoch, mgr_id, mgr_token, k_run, c_run.base_binding.mount_id,
            intent_digest_run, def_digest_run, bad_digest);
        std::vector<uint8_t> b;
        bool err = false;
        fastfs_service_bound_mount_operation_lifecycle_reply r{};
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS,
                       bad_ref.data(), bad_ref.size(), &b, &err) &&
                  err && decode_bound_mount_operation_lifecycle_reply(b, &r, {true}) &&
                  r.status == FASTFS_STATUS_ALREADY_EXISTS,
              "msg 47 digest mismatch rejected as ALREADY_EXISTS");

        const auto unauth_ref = make_ref_wire(
            mgr_epoch, mgr_id, rt_id(0xEE), k_run, c_run.base_binding.mount_id,
            intent_digest_run, def_digest_run, bind_digest_run);
        check(transact(mgr_pipe.value, FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS,
                       unauth_ref.data(), unauth_ref.size(), &b, &err) &&
                  err && decode_bound_mount_operation_lifecycle_reply(b, &r, {true}) &&
                  r.status == FASTFS_STATUS_ACCESS_DENIED,
              "msg 47 bad manager registration token rejected as ACCESS_DENIED");
    }

    must(SetEvent(ev_other_exit.value) != FALSE, "signal other exit");
    must(WaitForSingleObject(other_proc.value, 5000) == WAIT_OBJECT_0, "wait other exit");

    mgr_pipe.close();
    server.stop();
    lc.request_stop();
    lc.finish();

    check(no_token(), "no residual thread impersonation token");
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

int wmain(int argc, wchar_t **argv)
{
    if (argc == 3 && std::wstring(argv[1]) == L"--other-client") {
        Handle ev{OpenEventW(SYNCHRONIZE, FALSE, argv[2])};
        return ev.value && WaitForSingleObject(ev.value, 15000) == WAIT_OBJECT_0 ? 0 : 2;
    }
    if (argc == 10 && std::wstring(argv[1]) == L"--worker-client") {
        return worker_client_main(argv[2], argv[3], argv[4], argv[5],
                                  argv[6], argv[7], argv[8], argv[9]);
    }
    if (argc != 1) return 2;
    run_tests();
    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
