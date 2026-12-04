#include "manager_carrier_broker.h"
#include "../security/carrier_bootstrap_native.h"
#include "../service/service_pipe_security.h"
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shellapi.h>
#include <algorithm>
#include <cstring>

namespace fastfs::manager {
namespace {
using namespace service;
struct File final {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~File() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct Scm final { SC_HANDLE value = nullptr; ~Scm() { if (value) CloseServiceHandle(value); } };
bool fail(fastfs_status_t code, const char *text, fastfs_status_t *status, std::string *error) {
    if (status) *status = code; if (error) *error = text; return false;
}
bool no_impersonation() {
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) { CloseHandle(token); return false; }
    return GetLastError() == ERROR_NO_TOKEN;
}
uint64_t creation(HANDLE process) {
    FILETIME start{}, end{}, kernel{}, user{};
    if (!GetProcessTimes(process, &start, &end, &kernel, &user)) return 0;
    return (uint64_t(start.dwHighDateTime) << 32) | start.dwLowDateTime;
}
std::wstring sid_text(PSID sid) {
    LPWSTR text = nullptr; if (!sid || !IsValidSid(sid) || !ConvertSidToStringSidW(sid, &text)) return {};
    const std::wstring out(text); LocalFree(text); return out;
}
bool token_info(HANDLE token, TOKEN_INFORMATION_CLASS kind, std::vector<uint8_t> *out, size_t minimum) {
    DWORD size = 0; GetTokenInformation(token, kind, nullptr, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < minimum || size > 65536) return false;
    out->resize(size); return GetTokenInformation(token, kind, out->data(), size, &size) && size >= minimum;
}
bool current_client(HANDLE token, CarrierBrokerClient *out) {
    *out = {}; if (!no_impersonation()) return false;
    std::vector<uint8_t> user, session, statistics, integrity;
    if (!token_info(token, TokenUser, &user, sizeof(TOKEN_USER)) ||
        !token_info(token, TokenSessionId, &session, sizeof(DWORD)) ||
        !token_info(token, TokenStatistics, &statistics, sizeof(TOKEN_STATISTICS)) ||
        !token_info(token, TokenIntegrityLevel, &integrity, sizeof(TOKEN_MANDATORY_LABEL))) return false;
    out->user_sid = sid_text(reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid);
    const auto *label = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(integrity.data());
    if (!IsValidSid(label->Label.Sid) || !*GetSidSubAuthorityCount(label->Label.Sid)) return false;
    const auto luid = reinterpret_cast<TOKEN_STATISTICS *>(statistics.data())->AuthenticationId;
    out->peer.process_id = GetCurrentProcessId(); out->peer.process_creation_time = creation(GetCurrentProcess());
    out->peer.session_id = *reinterpret_cast<DWORD *>(session.data());
    out->peer.logon_session = (uint64_t(static_cast<uint32_t>(luid.HighPart)) << 32) | luid.LowPart;
    out->peer.integrity_rid = *GetSidSubAuthority(label->Label.Sid, *GetSidSubAuthorityCount(label->Label.Sid) - 1);
    return !out->user_sid.empty() && out->peer.process_creation_time && out->peer.logon_session && out->peer.integrity_rid;
}
bool new_id(fastfs_runtime_id *out) {
    fastfs_runtime_id_init(out);
    return BCryptGenRandom(nullptr, out->bytes, sizeof(out->bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 && !fastfs_runtime_id_is_zero(out);
}
bool transfer(HANDLE pipe, void *buffer, size_t size, bool write, ULONGLONG deadline) {
    File event; event.value = CreateEventW(nullptr, TRUE, FALSE, nullptr); if (!event.value) return false;
    auto *bytes = static_cast<uint8_t *>(buffer);
    for (size_t offset = 0; offset < size;) {
        const auto now = GetTickCount64(); if (now >= deadline) { SetLastError(ERROR_TIMEOUT); return false; }
        OVERLAPPED io{}; io.hEvent = event.value; ResetEvent(event.value);
        const DWORD length = static_cast<DWORD>(std::min<size_t>(size - offset, MAXDWORD));
        const BOOL ready = write ? WriteFile(pipe, bytes + offset, length, nullptr, &io) : ReadFile(pipe, bytes + offset, length, nullptr, &io);
        if (!ready && GetLastError() != ERROR_IO_PENDING) return false;
        if (!ready && WaitForSingleObject(event.value, static_cast<DWORD>(deadline - now)) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &io); DWORD ignored = 0; GetOverlappedResult(pipe, &io, &ignored, TRUE);
            SetLastError(ERROR_TIMEOUT); return false;
        }
        DWORD count = 0; if (!GetOverlappedResult(pipe, &io, &count, FALSE) || !count) return false;
        offset += count;
    }
    return true;
}
bool connect(const std::wstring &name, File &pipe, ULONGLONG deadline) {
    for (;;) {
        if (GetTickCount64() >= deadline) { SetLastError(ERROR_TIMEOUT); return false; }
        // 首条写入前完成 endpoint proof；同一连接保留 native 所需的 impersonation level。
        pipe.value = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
        if (pipe.value != INVALID_HANDLE_VALUE) return true;
        const DWORD code = GetLastError(); if (code != ERROR_PIPE_BUSY && code != ERROR_FILE_NOT_FOUND) return false;
        const auto now = GetTickCount64(); if (now >= deadline) { SetLastError(ERROR_TIMEOUT); return false; }
        if (code == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), static_cast<DWORD>(std::min<ULONGLONG>(25, deadline - now)));
        else Sleep(static_cast<DWORD>(std::min<ULONGLONG>(10, deadline - now)));
    }
}
bool scm_matches(HANDLE process, DWORD pid) {
    Scm scm; scm.value = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT); if (!scm.value) return false;
    Scm service; service.value = OpenServiceW(scm.value, FASTFS_SERVICE_NAME, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!service.value) return false;
    SERVICE_STATUS_PROCESS status{}; DWORD size = 0;
    if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&status), sizeof(status), &size) ||
        status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId != pid || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS) return false;
    QueryServiceConfigW(service.value, nullptr, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < sizeof(QUERY_SERVICE_CONFIGW) || size > 65536) return false;
    std::vector<uint8_t> config(size); if (!QueryServiceConfigW(service.value, reinterpret_cast<QUERY_SERVICE_CONFIGW *>(config.data()), size, &size)) return false;
    int argc = 0; auto *argv = CommandLineToArgvW(reinterpret_cast<QUERY_SERVICE_CONFIGW *>(config.data())->lpBinaryPathName, &argc);
    if (!argv) return false;
    wchar_t image[32768]{}; DWORD count = 32768;
    const bool ok = argc > 0 && QueryFullProcessImageNameW(process, 0, image, &count) && count && !_wcsicmp(image, argv[0]);
    LocalFree(argv); return ok;
}
bool pipe_owner_is_trusted_service(HANDLE pipe, const std::wstring &provider_sid) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                        &owner, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS) {
        return false;
    }
    const std::wstring text = sid_text(owner);
    if (sd != nullptr) LocalFree(sd);
    return !text.empty() && (text == L"S-1-5-19" || text == provider_sid);
}
bool scm_matches_non_elevated(DWORD pid, const std::wstring &provider_sid, bool verify_config) {
    Scm scm; scm.value = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT); if (!scm.value) return false;
    const DWORD access = verify_config ? (SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG) : SERVICE_QUERY_STATUS;
    Scm service; service.value = OpenServiceW(scm.value, FASTFS_SERVICE_NAME, access);
    if (!service.value) return false;
    SERVICE_STATUS_PROCESS status{}; DWORD size = 0;
    if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&status), sizeof(status), &size) ||
        status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId != pid || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS) {
        return false;
    }
    if (!verify_config) return true;
    std::vector<uint8_t> derived;
    if (!derive_fastfs_service_sid(&derived) || sid_text(derived.data()) != provider_sid) return false;
    QueryServiceConfigW(service.value, nullptr, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < sizeof(QUERY_SERVICE_CONFIGW) || size > 65536) return false;
    std::vector<uint8_t> config_buf(size);
    if (!QueryServiceConfigW(service.value, reinterpret_cast<QUERY_SERVICE_CONFIGW *>(config_buf.data()), size, &size)) return false;
    const auto *cfg = reinterpret_cast<const QUERY_SERVICE_CONFIGW *>(config_buf.data());
    if (!cfg->lpBinaryPathName || !*cfg->lpBinaryPathName ||
        !cfg->lpServiceStartName || _wcsicmp(cfg->lpServiceStartName, L"NT AUTHORITY\\LocalService") != 0) {
        return false;
    }
    SERVICE_SID_INFO sid_info{};
    if (!QueryServiceConfig2W(service.value, SERVICE_CONFIG_SERVICE_SID_INFO,
                              reinterpret_cast<BYTE *>(&sid_info), sizeof(sid_info), &size) ||
        sid_info.dwServiceSidType != SERVICE_SID_TYPE_UNRESTRICTED) {
        return false;
    }
    return true;
}
bool equal_records(const std::vector<security::CarrierBootstrapRecord> &a, const std::vector<security::CarrierBootstrapRecord> &b) {
    if (a.size() != 4 || b.size() != 4) return false;
    for (size_t i = 0; i < 4; ++i) {
        std::vector<uint8_t> left, right;
        if (!security::encode_carrier_bootstrap_record(a[i], &left) || !security::encode_carrier_bootstrap_record(b[i], &right) || left != right) return false;
    }
    return true;
}
}

struct ManagerCarrierBroker::State final {
    File pipe, process, token;
    DWORD pid = 0; uint64_t process_creation = 0; uint32_t timeout = 0;
    security::CarrierBootstrapNative reader;
    security::CarrierBootstrapRecord installation;
    CarrierBrokerClient client;
    fastfs_service_carrier_prepare_request request{};
    CarrierBrokerResult result{};
    bool usable = true;
    bool scm_verified_only = false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    bool fixture = false;
#endif
    bool endpoint(bool first, HANDLE expected = nullptr) {
        if (!no_impersonation()) return false;
        ULONG actual = 0;
        if (!GetNamedPipeServerProcessId(pipe.value, &actual) || !actual) return false;
        if (first) {
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
            if (fixture) {
                if (!expected || expected == INVALID_HANDLE_VALUE || GetProcessId(expected) != actual ||
                    !DuplicateHandle(GetCurrentProcess(), expected, GetCurrentProcess(), &process.value,
                        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) return false;
                pid = GetProcessId(process.value); process_creation = creation(process.value);
                scm_verified_only = false;
            } else
#endif
            {
                process.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, actual);
                if (process.value && process.value != INVALID_HANDLE_VALUE) {
                    pid = GetProcessId(process.value); process_creation = creation(process.value);
                    scm_verified_only = false;
                } else if (GetLastError() == ERROR_ACCESS_DENIED) {
                    // 非提权用户进程无法 OpenProcess(Session 0 LocalService)；
                    // 通过内核管道 Owner SID (S-1-5-19 / NT SERVICE\PlyFS) + SCM 权威状态/配置完成闭环证明。
                    if (!pipe_owner_is_trusted_service(pipe.value, installation.provider_sid) ||
                        !scm_matches_non_elevated(actual, installation.provider_sid, true)) {
                        return false;
                    }
                    pid = actual;
                    scm_verified_only = true;
                    return true;
                } else {
                    return false;
                }
            }
        }
        if (scm_verified_only) {
            return pid == actual &&
                pipe_owner_is_trusted_service(pipe.value, installation.provider_sid) &&
                scm_matches_non_elevated(pid, installation.provider_sid, false);
        }
        if (pid != actual || !process_creation || creation(process.value) != process_creation || WaitForSingleObject(process.value, 0) != WAIT_TIMEOUT) return false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture) return true;
#endif
        // 先 token proof，普通测试进程在调用 SCM 之前即拒绝。
        std::vector<uint8_t> provider; DWORD session = MAXDWORD;
        return capture_fastfs_service_process_owner_sid(process.value, &provider) &&
            sid_text(provider.data()) == installation.provider_sid && ProcessIdToSessionId(pid, &session) && session == 0 && scm_matches(process.value, pid);
    }
    bool exchange(uint32_t type, const void *input, size_t size, size_t maximum, ULONGLONG deadline,
        std::vector<uint8_t> *output, bool *error_flag) {
        output->clear(); if (!usable || !endpoint(false)) return false;
        fastfs_ipc_frame_header sent, received; fastfs_ipc_frame_header_init(&sent);
        sent.message_type = type; sent.flags = FASTFS_IPC_FRAME_FLAG_REQUEST; sent.payload_size = size;
        if (!new_id(&sent.request_id) || !transfer(pipe.value, &sent, sizeof(sent), true, deadline) ||
            !transfer(pipe.value, const_cast<void *>(input), size, true, deadline) || !transfer(pipe.value, &received, sizeof(received), false, deadline) ||
            received.struct_size != sizeof(received) || received.payload_size > maximum ||
            !fastfs_ipc_frame_is_valid(&received, sizeof(received) + received.payload_size, maximum) ||
            received.message_type != type || !fastfs_runtime_id_equal(&sent.request_id, &received.request_id) ||
            (received.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE && received.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR))) return false;
        output->resize(static_cast<size_t>(received.payload_size));
        *error_flag = (received.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
        return transfer(pipe.value, output->data(), output->size(), false, deadline) && endpoint(false);
    }
    bool handshake(const fastfs_manager_id &manager, fastfs_status_t *status, std::string *error, ULONGLONG deadline) {
        fastfs_service_hello hello; fastfs_service_hello_init(&hello); hello.client_kind = FASTFS_SERVICE_CLIENT_MANAGER;
        hello.required_capabilities = FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1;
        std::vector<uint8_t> bytes; bool flagged = false; fastfs_service_reply capabilities;
        if (!exchange(FASTFS_SERVICE_MESSAGE_HELLO, &hello, sizeof(hello), sizeof(capabilities), deadline, &bytes, &flagged) || bytes.size() != sizeof(capabilities))
            return fail(FASTFS_STATUS_PROTOCOL, "carrier HELLO transport/header failed", status, error);
        std::memcpy(&capabilities, bytes.data(), sizeof(capabilities));
        if (capabilities.struct_size != sizeof(capabilities) || !fastfs_service_reply_is_valid(&capabilities) || capabilities.reserved ||
            capabilities.status > FASTFS_STATUS_PROTOCOL || flagged != (capabilities.status != FASTFS_STATUS_OK))
            return fail(FASTFS_STATUS_PROTOCOL, "carrier HELLO invalid", status, error);
        if (capabilities.status != FASTFS_STATUS_OK) return fail(capabilities.status, "carrier capability refused", status, error);
        if (capabilities.service_state != FASTFS_SERVICE_STATE_RUNNING || !(capabilities.capabilities & FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1))
            return fail(FASTFS_STATUS_UNSUPPORTED, "carrier capability unavailable", status, error);
        fastfs_service_registration_request registration; fastfs_service_registration_request_init(&registration);
        registration.client_id = manager; registration.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
        for (const auto type : {FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER, FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION}) {
            fastfs_service_registration_reply reply;
            if (!exchange(type, &registration, sizeof(registration), sizeof(reply), deadline, &bytes, &flagged) || bytes.size() != sizeof(reply))
                return fail(FASTFS_STATUS_PROTOCOL, "carrier registration transport/header failed", status, error);
            std::memcpy(&reply, bytes.data(), sizeof(reply));
            if (reply.struct_size != sizeof(reply) || !fastfs_service_registration_reply_is_valid(&reply) || flagged != (reply.status != FASTFS_STATUS_OK))
                return fail(FASTFS_STATUS_PROTOCOL, "carrier registration invalid", status, error);
            if (reply.status != FASTFS_STATUS_OK) return fail(reply.status, "carrier registration refused", status, error);
            if (reply.role != registration.role || !fastfs_runtime_id_equal(&reply.client_id, &manager) ||
                (type == FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER ?
                    fastfs_runtime_id_is_zero(&reply.challenge) || !fastfs_runtime_id_is_zero(&reply.registration_token) :
                    reply.service_epoch != registration.service_epoch || !fastfs_runtime_id_is_zero(&reply.challenge) || fastfs_runtime_id_is_zero(&reply.registration_token)))
                return fail(FASTFS_STATUS_PROTOCOL, "carrier registration binding mismatch", status, error);
            if (type == FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER) { registration.service_epoch = reply.service_epoch; registration.challenge = reply.challenge; }
            else {
                fastfs_service_carrier_prepare_request_init(&request); request.manager_id = manager;
                request.service_epoch = reply.service_epoch; request.registration_token = reply.registration_token;
            }
        }
        return true;
    }
    bool local_records(std::vector<security::CarrierBootstrapRecord> *out, std::string *error) {
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
        if (fixture) return reader.read_fixture(token.value, out, error);
#endif
        return reader.read_user(token.value, out, error);
    }
    bool initialize(const fastfs_manager_id &manager, HANDLE expected, fastfs_status_t *status, std::string *error, ULONGLONG deadline) {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) || !current_client(token.value, &client))
            return fail(FASTFS_STATUS_ACCESS_DENIED, "carrier current OS identity unavailable", status, error);
        if (!endpoint(true, expected)) return fail(FASTFS_STATUS_ACCESS_DENIED, "carrier actual Service endpoint not trusted", status, error);
        return handshake(manager, status, error, deadline);
    }
};

ManagerCarrierBroker::ManagerCarrierBroker() = default;
ManagerCarrierBroker::~ManagerCarrierBroker() = default;
void ManagerCarrierBroker::reset() noexcept { state_.reset(); }
const service::CarrierBrokerResult *ManagerCarrierBroker::prepared() const noexcept {
    return state_ && state_->result.records.size() == 4 ? &state_->result : nullptr;
}
bool ManagerCarrierBroker::open(const fastfs_manager_id &manager, const CarrierBrokerOptions &options, fastfs_status_t *status, std::string *error) {
    reset(); if (error) error->clear(); if (status) *status = FASTFS_STATUS_INTERNAL;
    if (!options.enabled) return fail(FASTFS_STATUS_UNSUPPORTED, "carrier broker is disabled", status, error);
    if (!options.timeout_ms || options.timeout_ms > 30000 || !fastfs_carrier_id_valid(&manager) || fastfs_runtime_id_is_zero(&manager) || !no_impersonation())
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, "carrier options/Manager identity invalid", status, error);
    auto state = std::make_unique<State>(); state->timeout = options.timeout_ms;
    if (!state->reader.open_reader(error) || !state->reader.installation_record(&state->installation)) {
        if (status) *status = FASTFS_STATUS_ACCESS_DENIED; return false;
    }
    const auto deadline = GetTickCount64() + options.timeout_ms;
    if (!connect(FASTFS_SERVICE_PIPE_NAME, state->pipe, deadline)) return fail(FASTFS_STATUS_BUSY, "carrier fixed pipe unavailable", status, error);
    if (!state->initialize(manager, nullptr, status, error, deadline)) return false;
    state_ = std::move(state); if (status) *status = FASTFS_STATUS_OK; return true;
}
bool ManagerCarrierBroker::prepare(fastfs_status_t *status, std::string *error) {
    if (error) error->clear(); if (status) *status = FASTFS_STATUS_INTERNAL;
    if (!state_) return fail(FASTFS_STATUS_BUSY, "carrier session is not open", status, error);
    state_->result = {}; CarrierBrokerClient current; File current_token;
    if (!state_->usable || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &current_token.value) ||
        !current_client(current_token.value, &current) || current.user_sid != state_->client.user_sid ||
        std::memcmp(&current.peer, &state_->client.peer, sizeof(current.peer)) || !new_id(&state_->request.prepare_id))
        return fail(FASTFS_STATUS_ACCESS_DENIED, "carrier session/OS identity no longer valid", status, error);
    std::vector<uint8_t> bytes; bool flagged = false; CarrierBrokerResult decoded;
    if (!state_->exchange(FASTFS_SERVICE_MESSAGE_CARRIER_PREPARE, &state_->request, sizeof(state_->request),
        sizeof(fastfs_service_carrier_prepare_reply) + 4 * FASTFS_CARRIER_PREPARE_RECORD_MAX,
        GetTickCount64() + state_->timeout, &bytes, &flagged)) {
        state_->usable = false; return fail(FASTFS_STATUS_PROTOCOL, "carrier prepare transport/header failed; no retry/fallback", status, error);
    }
    bool valid = false;
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (state_->fixture) valid = decode_carrier_prepare_fixture_reply(state_->request, state_->client, bytes, &decoded);
    else
#endif
    valid = decode_carrier_prepare_reply(state_->request, state_->client, bytes, &decoded);
    if (!valid || flagged != (decoded.header.status != FASTFS_STATUS_OK)) {
        state_->usable = false; return fail(FASTFS_STATUS_PROTOCOL, "carrier prepare reply binding invalid", status, error);
    }
    if (decoded.header.status != FASTFS_STATUS_OK) return fail(decoded.header.status, "carrier prepare refused", status, error);
    std::vector<security::CarrierBootstrapRecord> actual;
    if (!state_->local_records(&actual, error) || !equal_records(actual, decoded.records) || !state_->endpoint(false))
        return fail(FASTFS_STATUS_ACCESS_DENIED, "carrier independent local records/objects mismatch", status, error);
    state_->result = std::move(decoded); if (status) *status = FASTFS_STATUS_OK; return true;
}
bool ManagerCarrierBroker::revalidate(std::string *error) {
    if (error) error->clear();
    std::vector<security::CarrierBootstrapRecord> actual; DWORD available = 0;
    if (state_ && prepared() && no_impersonation() && state_->endpoint(false) &&
        PeekNamedPipe(state_->pipe.value, nullptr, 0, nullptr, &available, nullptr) && !available &&
        state_->local_records(&actual, error) && equal_records(actual, state_->result.records)) return true;
    if (state_) state_->result = {};
    if (error && error->empty()) *error = "carrier endpoint/local proof no longer valid";
    return false;
}
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
bool ManagerCarrierBroker::open_fixture(const std::wstring &root, const std::wstring &pipe, HANDLE expected,
    const fastfs_manager_id &manager, const CarrierBrokerOptions &options, fastfs_status_t *status, std::string *error) {
    reset(); if (error) error->clear(); if (status) *status = FASTFS_STATUS_INTERNAL;
    if (!options.enabled) return fail(FASTFS_STATUS_UNSUPPORTED, "carrier fixture is disabled", status, error);
    const std::wstring prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (!options.timeout_ms || options.timeout_ms > 30000 || !fastfs_carrier_id_valid(&manager) || fastfs_runtime_id_is_zero(&manager) ||
        pipe.size() <= prefix.size() || pipe.compare(0, prefix.size(), prefix) || !no_impersonation())
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, "carrier fixture requires unique test pipe/valid options", status, error);
    auto state = std::make_unique<State>(); state->timeout = options.timeout_ms; state->fixture = true;
    if (!state->reader.open_fixture(root, error) || !state->reader.installation_record(&state->installation)) {
        if (status) *status = FASTFS_STATUS_ACCESS_DENIED; return false;
    }
    const auto deadline = GetTickCount64() + options.timeout_ms;
    if (!connect(pipe, state->pipe, deadline)) return fail(FASTFS_STATUS_BUSY, "carrier fixture pipe unavailable", status, error);
    if (!state->initialize(manager, expected, status, error, deadline)) return false;
    state_ = std::move(state); if (status) *status = FASTFS_STATUS_OK; return true;
}
bool ManagerCarrierBroker::reject_fixture_as_production_endpoint(HANDLE pipe) {
    State state;
    // 先验证实际 TokenUser；普通 test server 在访问 SCM 前拒绝。
    std::vector<uint8_t> provider; if (!derive_fastfs_service_sid(&provider)) return false;
    state.installation.provider_sid = sid_text(provider.data());
    if (!DuplicateHandle(GetCurrentProcess(), pipe, GetCurrentProcess(), &state.pipe.value, 0, FALSE, DUPLICATE_SAME_ACCESS)) return false;
    return !state.endpoint(true);
}
#endif
} // namespace fastfs::manager
