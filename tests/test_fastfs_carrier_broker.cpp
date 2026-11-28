// FA07.17：唯一 test pipe + Fixture bootstrap；不接固定 Service/SCM/挂载。
#include "runtime/service/carrier_broker_codec.h"
#include "runtime/service/service_pipe_server.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "support/carrier_bootstrap_fixture.h"
#include <cstdio>
#include <cstring>

using namespace fastfs::service;
using namespace fastfs::security;
using namespace fastfs::tests;
namespace {
unsigned passed = 0, failed = 0, sequence = 1;
void check(const char *name, bool ok) { std::printf("%s %s\n", ok ? "PASS" : "FAIL", name); ok ? ++passed : ++failed; }
struct Handle { HANDLE value = INVALID_HANDLE_VALUE; ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); } };
fastfs_runtime_id id(unsigned seed) { fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = static_cast<uint8_t>(seed); return out; }
bool transfer(HANDLE pipe, void *buffer, size_t size, bool write) {
    auto *bytes = static_cast<uint8_t *>(buffer); const ULONGLONG end = GetTickCount64() + 5000;
    Handle event; event.value = CreateEventW(nullptr, TRUE, FALSE, nullptr); if (!event.value) return false;
    for (size_t offset = 0; offset < size;) {
        OVERLAPPED io{}; io.hEvent = event.value; ResetEvent(event.value);
        const DWORD length = static_cast<DWORD>(size - offset);
        const BOOL ready = write ? WriteFile(pipe, bytes + offset, length, nullptr, &io) : ReadFile(pipe, bytes + offset, length, nullptr, &io);
        if (!ready && GetLastError() != ERROR_IO_PENDING) return false;
        const ULONGLONG now = GetTickCount64();
        if (!ready && (now >= end || WaitForSingleObject(event.value, static_cast<DWORD>(end - now)) != WAIT_OBJECT_0)) {
            CancelIoEx(pipe, &io); DWORD ignored = 0; GetOverlappedResult(pipe, &io, &ignored, TRUE); return false;
        }
        DWORD count = 0; if (!GetOverlappedResult(pipe, &io, &count, FALSE) || !count) return false;
        offset += count;
    }
    return true;
}
bool transact(HANDLE pipe, uint32_t type, const void *data, size_t size, std::vector<uint8_t> *out) {
    out->clear(); fastfs_ipc_frame_header request, reply; fastfs_ipc_frame_header_init(&request);
    request.message_type = type; request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST; request.payload_size = size; request.request_id = id(++sequence);
    if (!transfer(pipe, &request, sizeof(request), true) || !transfer(pipe, const_cast<void *>(data), size, true) || !transfer(pipe, &reply, sizeof(reply), false) ||
        !fastfs_ipc_frame_is_valid(&reply, sizeof(reply) + reply.payload_size, FASTFS_SERVICE_MAX_PAYLOAD) || reply.payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        reply.message_type != type || !fastfs_runtime_id_equal(&reply.request_id, &request.request_id) ||
        (reply.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE && reply.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR))) return false;
    out->resize(static_cast<size_t>(reply.payload_size)); if (!transfer(pipe, out->data(), out->size(), false)) return false;
    if (type == FASTFS_SERVICE_MESSAGE_CARRIER_PREPARE && out->size() >= sizeof(fastfs_service_carrier_prepare_reply)) {
        fastfs_service_carrier_prepare_reply h; std::memcpy(&h, out->data(), sizeof(h));
        if ((h.status == FASTFS_STATUS_OK) != !(reply.flags & FASTFS_IPC_FRAME_FLAG_ERROR)) return false;
    }
    return true;
}
HANDLE connect(const std::wstring &pipe) {
    if (!WaitNamedPipeW(pipe.c_str(), 3000)) return INVALID_HANDLE_VALUE;
    return CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
}
CarrierBrokerClient current_client() {
    PeerIdentity peer; CarrierBrokerClient client;
    if (!capture_current_process_identity(&peer)) return client;
    client.peer.process_id = peer.process_id; client.peer.session_id = peer.session_id;
    client.peer.process_creation_time = peer.process_creation_time; client.peer.integrity_rid = peer.integrity_rid;
    client.peer.logon_session = (uint64_t(static_cast<uint32_t>(peer.logon_session.HighPart)) << 32) | peer.logon_session.LowPart;
    LPWSTR text = nullptr;
    if (ConvertSidToStringSidW(peer.user_sid.data(), &text)) { client.user_sid = text; LocalFree(text); }
    return client;
}
bool registration(HANDLE pipe, fastfs_service_carrier_prepare_request *request, bool complete = true) {
    fastfs_service_registration_request begin; fastfs_service_registration_request_init(&begin);
    begin.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER; begin.client_id = request->manager_id;
    std::vector<uint8_t> bytes; fastfs_service_registration_reply reply;
    if (!transact(pipe, FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER, &begin, sizeof(begin), &bytes) || bytes.size() != sizeof(reply)) return false;
    std::memcpy(&reply, bytes.data(), sizeof(reply));
    if (!fastfs_service_registration_reply_is_valid(&reply) || reply.status != FASTFS_STATUS_OK) return false;
    request->service_epoch = reply.service_epoch;
    if (!complete) return true;
    begin.service_epoch = reply.service_epoch; begin.challenge = reply.challenge;
    if (!transact(pipe, FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION, &begin, sizeof(begin), &bytes) || bytes.size() != sizeof(reply)) return false;
    std::memcpy(&reply, bytes.data(), sizeof(reply));
    if (!fastfs_service_registration_reply_is_valid(&reply) || reply.status != FASTFS_STATUS_OK) return false;
    request->registration_token = reply.registration_token; return true;
}
bool broker(HANDLE pipe, const fastfs_service_carrier_prepare_request &request, const CarrierBrokerClient &client,
    fastfs_status_t expected, std::vector<uint8_t> *wire = nullptr) {
    std::vector<uint8_t> bytes; CarrierBrokerResult result;
    const bool ok = transact(pipe, FASTFS_SERVICE_MESSAGE_CARRIER_PREPARE, &request, sizeof(request), &bytes) &&
        decode_carrier_prepare_fixture_reply(request, client, bytes, &result) && result.header.status == expected &&
        (expected == FASTFS_STATUS_OK ? result.records.size() == 4 : result.records.empty());
    if (wire) *wire = std::move(bytes); return ok;
}
std::wstring pipe_name(unsigned index) {
    return std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"carrier-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(index);
}
struct RunningServer {
    ServiceLifecycle lifecycle; ServicePipeServer server;
    RunningServer(const std::wstring &pipe, uint64_t caps) : server(lifecycle, pipe, caps) {}
    bool start() { return lifecycle.start() && server.start() && server.wait_until_listening(3000); }
    ~RunningServer() { server.stop(); lifecycle.request_stop(); lifecycle.finish(); }
};
bool foreign_attempt(const std::wstring &module, const std::wstring &pipe, const std::wstring &file) {
    std::wstring command = L"\"" + module + L"\" --foreign-peer \"" + pipe + L"\" \"" + file + L"\"";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION process{};
    if (!CreateProcessW(module.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) return false;
    Handle owner; owner.value = process.hProcess; CloseHandle(process.hThread); DWORD code = 1;
    return WaitForSingleObject(owner.value, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(owner.value, &code) && code == 0;
}
}
int wmain(int argc, wchar_t **argv) {
    if (argc == 4 && std::wstring(argv[1]) == L"--foreign-peer") {
        Handle file; file.value = CreateFileW(argv[3], GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        fastfs_service_carrier_prepare_request request{}; DWORD count = 0;
        if (file.value == INVALID_HANDLE_VALUE || !ReadFile(file.value, &request, sizeof(request), &count, nullptr) || count != sizeof(request)) return 2;
        Handle pipe; pipe.value = connect(argv[2]);
        return pipe.value != INVALID_HANDLE_VALUE && broker(pipe.value, request, current_client(), FASTFS_STATUS_ACCESS_DENIED) ? 0 : 3;
    }
    BYTE admin[SECURITY_MAX_SID_SIZE]{}; DWORD admin_size = sizeof(admin); BOOL member = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &admin_size) || !CheckTokenMembership(nullptr, admin, &member)) return 1;
    if (member) { std::puts("SKIP ordinary token required"); return 77; }
    const auto client = current_client(); wchar_t module_buffer[32768]{}; GetModuleFileNameW(nullptr, module_buffer, 32768); const std::wstring module(module_buffer);
    const auto root = module.substr(0, module.find_last_of(L"\\/")) + L"\\test-work\\fa07-carrier-broker-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    check("new private build-tree fixture", !client.user_sid.empty() && fixture_create_directory(root, client.user_sid)); if (failed) return 1;
    CarrierBootstrapNative installer; CarrierBootstrapRecord installation;
    check("explicit fixture installer creates independent P", installer.install_fixture(root) && installer.installation_record(&installation)); if (failed) return 1;
    fastfs_service_carrier_prepare_request request; fastfs_service_carrier_prepare_request_init(&request);
    request.manager_id = id(11); request.prepare_id = id(17); request.registration_token = id(21); request.service_epoch = 1;
    check("new IDs/bit do not change default capabilities", FASTFS_SERVICE_MESSAGE_CARRIER_PREPARE == 44 &&
        !(FASTFS_SERVICE_CAPABILITIES & FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1) &&
        sizeof(request) == 104 && sizeof(fastfs_service_carrier_prepare_reply) == 240);
    {
        const auto name = pipe_name(0); RunningServer disabled(name, FASTFS_SERVICE_CAPABILITIES);
        check("closed capability refuses fixture configuration", !disabled.server.configure_test_carrier_fixture(root));
        check("default server on unique pipe starts", disabled.start()); Handle pipe; pipe.value = connect(name);
        check("disabled broker returns empty UNSUPPORTED before authentication", pipe.value != INVALID_HANDLE_VALUE && broker(pipe.value, request, client, FASTFS_STATUS_UNSUPPORTED));
    }
    const auto a_path = installation.object_path + L"\\v2";
    std::vector<uint8_t> success; CarrierBrokerResult accepted;
    {
        const auto name = pipe_name(1); RunningServer enabled(name, FASTFS_SERVICE_CAPABILITIES | FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1);
        check("explicit capability/test pipe accepts fixture P before start", enabled.server.configure_test_carrier_fixture(root));
        check("enabled isolated server starts", enabled.start()); Handle pipe; pipe.value = connect(name); if (pipe.value == INVALID_HANDLE_VALUE) return 1;
        check("runtime fixture reconfiguration rejected", !enabled.server.configure_test_carrier_fixture(root));
        check("unregistered Manager rejects without A creation", broker(pipe.value, request, client, FASTFS_STATUS_ACCESS_DENIED) && GetFileAttributesW(a_path.c_str()) == INVALID_FILE_ATTRIBUTES);
        check("Manager OS peer challenge/complete succeeds", registration(pipe.value, &request)); if (failed) return 1;
        for (unsigned scenario = 0; scenario < 9; ++scenario) {
            auto bad = request;
            if (scenario == 0) ++bad.schema_version;
            if (scenario == 1) ++bad.namespace_version;
            if (scenario == 2) ++bad.role_policy_version;
            if (scenario == 3) bad.reserved = 1;
            if (scenario == 4) bad.prepare_id.bytes[0] = 0;
            if (scenario == 5) ++bad.service_epoch;
            if (scenario == 6) bad.registration_token.bytes[0] ^= 0x80;
            if (scenario == 7) bad.manager_id.bytes[0] ^= 0x80;
            if (scenario == 8) ++bad.registration_token.struct_size;
            check("schema/version/key/registration/epoch mismatch refuses before creation", broker(pipe.value, bad, client,
                scenario < 5 || scenario == 8 ? FASTFS_STATUS_PROTOCOL : FASTFS_STATUS_ACCESS_DENIED) && GetFileAttributesW(a_path.c_str()) == INVALID_FILE_ATTRIBUTES);
        }
        std::vector<uint8_t> extra(sizeof(request) + 1, 0); std::memcpy(extra.data(), &request, sizeof(request)); std::vector<uint8_t> reply;
        check("request cannot append authority/path/SID data", transact(pipe.value, FASTFS_SERVICE_MESSAGE_CARRIER_PREPARE, extra.data(), extra.size(), &reply) &&
            decode_carrier_prepare_fixture_reply(request, client, reply, &accepted) && accepted.header.status == FASTFS_STATUS_PROTOCOL && accepted.records.empty());
        const std::vector<uint8_t> secret(reinterpret_cast<const uint8_t *>(&request), reinterpret_cast<const uint8_t *>(&request) + sizeof(request));
        const auto foreign = root + L"\\foreign-request";
        check("second real process cannot reuse original Manager token/epoch", fixture_write_new(foreign, client.user_sid, secret) && foreign_attempt(module, name, foreign));
        check("authenticated preparation creates complete four-layer Fixture response", broker(pipe.value, request, client, FASTFS_STATUS_OK, &success) &&
            decode_carrier_prepare_fixture_reply(request, client, success, &accepted) && fastfs_runtime_id_equal(&accepted.records[0].installation_config_id, &installation.installation_config_id));
        if (failed) return 1;
        std::vector<uint8_t> again;
        check("same exchange safely reuses exact records/identities", broker(pipe.value, request, client, FASTFS_STATUS_OK, &again) && success == again);
        CarrierBrokerResult rejected;
        check("production reply decoder rejects Fixture facts", !decode_carrier_prepare_reply(request, client, success, &rejected) && rejected.records.empty());
        auto next = request; next.prepare_id = id(29);
        check("next exchange has independent reply binding", broker(pipe.value, next, client, FASTFS_STATUS_OK, &again) &&
            !decode_carrier_prepare_fixture_reply(request, client, again, &rejected) && rejected.records.empty());
        for (unsigned scenario = 0; scenario < 14; ++scenario) {
            auto bytes = success; fastfs_service_carrier_prepare_reply h; std::memcpy(&h, bytes.data(), sizeof(h));
            if (scenario == 0) ++h.schema_version;
            if (scenario == 1) ++h.service_epoch;
            if (scenario == 2) h.manager_id.bytes[0] ^= 0x80;
            if (scenario == 3) h.registration_token.bytes[0] ^= 0x80;
            if (scenario == 4) h.prepare_id.bytes[0] ^= 0x80;
            if (scenario == 5) ++h.peer.process_id;
            if (scenario == 6) ++h.peer.process_creation_time;
            if (scenario == 7) ++h.peer.logon_session;
            if (scenario == 8) ++h.peer.session_id;
            if (scenario == 9) ++h.records[1].offset;
            if (scenario == 10) h.status = FASTFS_STATUS_ACCESS_DENIED;
            if (scenario == 11) h.record_count = 3;
            std::memcpy(bytes.data(), &h, sizeof(h));
            if (scenario == 12) bytes.push_back(0);
            if (scenario == 13) bytes.pop_back();
            rejected.records.resize(1);
            check("reply binding/peer/schema/span/trailing mismatch rejects whole output", !decode_carrier_prepare_fixture_reply(request, client, bytes, &rejected) && rejected.records.empty());
        }
        auto production = accepted.records; for (auto &r : production) r.domain = CarrierBootstrapDomain::Production;
        check("pure Production codec roundtrip is separate from object admission", encode_carrier_prepare_reply(request, client, FASTFS_STATUS_OK, production, &again) &&
            decode_carrier_prepare_reply(request, client, again, &rejected) && !decode_carrier_prepare_fixture_reply(request, client, again, &rejected));
        check("production encoder refuses Fixture and empty success", !encode_carrier_prepare_reply(request, client, FASTFS_STATUS_OK, accepted.records, &again) && again.empty() &&
            !encode_carrier_prepare_reply(request, client, FASTFS_STATUS_OK, {}, &again) && again.empty());
    }
    const auto bad_root = root + L"\\incomplete"; CarrierBootstrapNative bad_installer; CarrierBootstrapRecord bad_p;
    check("fresh incomplete native fixture", fixture_create_directory(bad_root, client.user_sid) && bad_installer.install_fixture(bad_root) && bad_installer.installation_record(&bad_p) &&
        fixture_create_directory(bad_p.object_path + L"\\v2", client.user_sid) && fixture_write_new(bad_p.object_path + L"\\v2\\sentinel", client.user_sid, {1}));
    {
        const auto name = pipe_name(2); RunningServer restarted(name, FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1);
        check("new Service epoch isolated fixture starts", restarted.server.configure_test_carrier_fixture(bad_root) && restarted.start());
        Handle pipe; pipe.value = connect(name);
        check("prior Service registration/epoch cannot cross restart", pipe.value != INVALID_HANDLE_VALUE && restarted.server.service_epoch() != request.service_epoch && broker(pipe.value, request, client, FASTFS_STATUS_ACCESS_DENIED));
        check("current epoch Manager reauthenticates", registration(pipe.value, &request));
        check("native incomplete A failure returns no partial facts and preserves sentinel", broker(pipe.value, request, client, FASTFS_STATUS_ACCESS_DENIED) &&
            GetFileAttributesW((bad_p.object_path + L"\\v2\\sentinel").c_str()) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW((bad_p.object_path + L"\\anchor-v2.v1").c_str()) == INVALID_FILE_ATTRIBUTES);
    }
    std::printf("RESULT %u PASS / %u FAIL; isolated pipe/Fixture only; no production provider/READY admission\n", passed, failed);
    return failed ? 1 : 0;
}
