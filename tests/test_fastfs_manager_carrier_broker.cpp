// FA07.18：真实隔离子进程 broker + 独立本地 reader；所有对象保留在 build-tree。
#include "runtime/manager/manager_carrier_broker.h"
#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_pipe_security.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "support/carrier_bootstrap_fixture.h"
#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>

using namespace fastfs::manager;
using namespace fastfs::service;
using namespace fastfs::security;
using namespace fastfs::tests;
namespace {
unsigned passed = 0, failed = 0, sequence = 10;
void check(const char *name, bool ok) { std::printf("%s %s\n", ok ? "PASS" : "FAIL", name); ok ? ++passed : ++failed; }
struct File { HANDLE value = INVALID_HANDLE_VALUE; ~File() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); } };
fastfs_runtime_id id() { fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = static_cast<uint8_t>(++sequence); return out; }
std::wstring unique(const wchar_t *prefix) {
    return std::wstring(prefix) + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(++sequence);
}
std::wstring pipe_name() { return unique(FASTFS_SERVICE_TEST_PIPE_PREFIX L"manager-carrier-"); }
CarrierBrokerClient current_client() {
    PeerIdentity peer; CarrierBrokerClient client;
    if (!capture_current_process_identity(&peer)) return client;
    client.peer.process_id = peer.process_id; client.peer.session_id = peer.session_id;
    client.peer.process_creation_time = peer.process_creation_time; client.peer.integrity_rid = peer.integrity_rid;
    client.peer.logon_session = (uint64_t(static_cast<uint32_t>(peer.logon_session.HighPart)) << 32) | peer.logon_session.LowPart;
    LPWSTR text = nullptr; if (ConvertSidToStringSidW(peer.user_sid.data(), &text)) { client.user_sid = text; LocalFree(text); }
    return client;
}
bool io(HANDLE pipe, void *buffer, size_t size, bool write) {
    File event; event.value = CreateEventW(nullptr, TRUE, FALSE, nullptr); if (!event.value) return false;
    auto *bytes = static_cast<uint8_t *>(buffer);
    for (size_t offset = 0; offset < size;) {
        OVERLAPPED operation{}; operation.hEvent = event.value; ResetEvent(event.value);
        const DWORD length = static_cast<DWORD>(size - offset);
        const BOOL ready = write ? WriteFile(pipe, bytes + offset, length, nullptr, &operation) : ReadFile(pipe, bytes + offset, length, nullptr, &operation);
        if (!ready && GetLastError() != ERROR_IO_PENDING) return false;
        if (!ready && WaitForSingleObject(event.value, 3000) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &operation); DWORD ignored = 0; GetOverlappedResult(pipe, &operation, &ignored, TRUE); return false;
        }
        DWORD count = 0; if (!GetOverlappedResult(pipe, &operation, &count, FALSE) || !count) return false;
        offset += count;
    }
    return true;
}
struct Child {
    File process, ready, stop; std::wstring pipe;
    bool start(const std::wstring &module, const std::wstring &root, bool enabled) {
        pipe = pipe_name(); const auto ready_name = unique(L"Local\\FA07.Carrier.Ready."); const auto stop_name = unique(L"Local\\FA07.Carrier.Stop.");
        ready.value = CreateEventW(nullptr, TRUE, FALSE, ready_name.c_str()); stop.value = CreateEventW(nullptr, TRUE, FALSE, stop_name.c_str());
        if (!ready.value || !stop.value) return false;
        auto command = L"\"" + module + L"\" --server \"" + root + L"\" \"" + pipe + L"\" \"" + ready_name + L"\" \"" + stop_name + L"\" " + (enabled ? L"1" : L"0");
        STARTUPINFOW startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION child{};
        if (!CreateProcessW(module.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child)) return false;
        process.value = child.hProcess; CloseHandle(child.hThread);
        HANDLE events[]{ready.value, process.value}; return WaitForMultipleObjects(2, events, FALSE, 3000) == WAIT_OBJECT_0;
    }
    bool finish() {
        if (!process.value || process.value == INVALID_HANDLE_VALUE) return true;
        SetEvent(stop.value); DWORD code = 1;
        return WaitForSingleObject(process.value, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(process.value, &code) && code == 0;
    }
    ~Child() { if (process.value && process.value != INVALID_HANDLE_VALUE && WaitForSingleObject(process.value, 0) == WAIT_TIMEOUT) finish(); }
};
enum class Fault { NoCapability, SilentHello, WrongFrame, Epoch, RegistrationKey, ReplyKey, Config, Object, Domain, SilentPrepare };
struct Fake {
    File pipe; std::thread thread; std::atomic<unsigned> messages{0}; std::wstring name = pipe_name();
    Fake(Fault fault, const std::vector<CarrierBootstrapRecord> &records) {
        pipe.value = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, nullptr);
        if (pipe.value == INVALID_HANDLE_VALUE) return;
        thread = std::thread([this, fault, records] {
            File event; event.value = CreateEventW(nullptr, TRUE, FALSE, nullptr); OVERLAPPED connect{}; connect.hEvent = event.value;
            if (!ConnectNamedPipe(pipe.value, &connect)) {
                const DWORD code = GetLastError();
                if (code != ERROR_PIPE_CONNECTED) {
                    DWORD ignored = 0;
                    if (code != ERROR_IO_PENDING) return;
                    if (WaitForSingleObject(event.value, 3000) != WAIT_OBJECT_0) { CancelIoEx(pipe.value, &connect); GetOverlappedResult(pipe.value, &connect, &ignored, TRUE); return; }
                    if (!GetOverlappedResult(pipe.value, &connect, &ignored, FALSE)) return;
                }
            }
            for (unsigned stage = 0; stage < 4; ++stage) {
                fastfs_ipc_frame_header request;
                if (!io(pipe.value, &request, sizeof(request), false) || request.payload_size > 1024) return;
                std::vector<uint8_t> input(static_cast<size_t>(request.payload_size)); if (!io(pipe.value, input.data(), input.size(), false)) return;
                ++messages;
                if ((stage == 0 && fault == Fault::SilentHello) || (stage == 3 && fault == Fault::SilentPrepare)) { Sleep(180); return; }
                std::vector<uint8_t> output;
                if (stage == 0) {
                    fastfs_service_reply reply; fastfs_service_reply_init(&reply);
                    if (fault != Fault::NoCapability) reply.capabilities |= FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1;
                    output.assign(reinterpret_cast<uint8_t *>(&reply), reinterpret_cast<uint8_t *>(&reply) + sizeof(reply));
                } else if (stage < 3) {
                    if (input.size() != sizeof(fastfs_service_registration_request)) return;
                    fastfs_service_registration_request registration; std::memcpy(&registration, input.data(), sizeof(registration));
                    fastfs_service_registration_reply reply; fastfs_service_registration_reply_init(&reply);
                    reply.client_id = registration.client_id; reply.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER; reply.service_epoch = 9001;
                    if (stage == 1) reply.challenge.bytes[0] = 7; else reply.registration_token.bytes[0] = 8;
                    if (stage == 2 && fault == Fault::Epoch) ++reply.service_epoch;
                    if (stage == 2 && fault == Fault::RegistrationKey) reply.client_id.bytes[0] ^= 0x80;
                    output.assign(reinterpret_cast<uint8_t *>(&reply), reinterpret_cast<uint8_t *>(&reply) + sizeof(reply));
                } else {
                    if (input.size() != sizeof(fastfs_service_carrier_prepare_request)) return;
                    fastfs_service_carrier_prepare_request prepare; std::memcpy(&prepare, input.data(), sizeof(prepare));
                    if (fault == Fault::ReplyKey) prepare.prepare_id.bytes[0] ^= 0x80;
                    auto changed = records;
                    if (fault == Fault::Config) for (auto &r : changed) r.installation_config_id.bytes[0] ^= 0x80;
                    if (fault == Fault::Object) changed[3].object_identity.file_id[0] ^= 0x80;
                    if (fault == Fault::Domain) {
                        for (auto &r : changed) r.domain = CarrierBootstrapDomain::Production;
                        if (!encode_carrier_prepare_reply(prepare, current_client(), FASTFS_STATUS_OK, changed, &output)) return;
                    } else if (!encode_carrier_prepare_fixture_reply(prepare, current_client(), FASTFS_STATUS_OK, changed, &output)) return;
                }
                fastfs_ipc_frame_header response; fastfs_ipc_frame_header_init(&response);
                response.message_type = request.message_type; response.request_id = request.request_id; response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE; response.payload_size = output.size();
                if (fault == Fault::WrongFrame) response.request_id.bytes[0] ^= 0x80;
                if (!io(pipe.value, &response, sizeof(response), true) || !io(pipe.value, output.data(), output.size(), true)) return;
                if (fault == Fault::NoCapability || fault == Fault::WrongFrame || (stage == 2 && (fault == Fault::Epoch || fault == Fault::RegistrationKey))) return;
            }
        });
    }
    ~Fake() { CancelIoEx(pipe.value, nullptr); if (thread.joinable()) thread.join(); }
};
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 7 && std::wstring(argv[1]) == L"--server") {
        File ready, stop; ready.value = OpenEventW(EVENT_MODIFY_STATE, FALSE, argv[4]); stop.value = OpenEventW(SYNCHRONIZE, FALSE, argv[5]);
        if (!ready.value || !stop.value) return 2;
        ServiceLifecycle lifecycle;
        const bool enabled = std::wstring(argv[6]) == L"1";
        ServicePipeServer server(lifecycle, argv[3], FASTFS_SERVICE_CAPABILITIES | (enabled ? FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1 : 0));
        if ((enabled && !server.configure_test_carrier_fixture(argv[2])) || !lifecycle.start() || !server.start() || !server.wait_until_listening(3000)) return 3;
        SetEvent(ready.value);
        const bool stopped = WaitForSingleObject(stop.value, 15000) == WAIT_OBJECT_0;
        server.stop(); lifecycle.request_stop(); lifecycle.finish(); return stopped ? 0 : 4;
    }
    BYTE admin[SECURITY_MAX_SID_SIZE]{}; DWORD admin_size = sizeof(admin); BOOL member = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &admin_size) || !CheckTokenMembership(nullptr, admin, &member)) return 1;
    if (member) { std::puts("SKIP ordinary token required"); return 77; }
    const auto client = current_client(); wchar_t module_buffer[32768]{}; GetModuleFileNameW(nullptr, module_buffer, 32768); const std::wstring module(module_buffer);
    const auto root = module.substr(0, module.find_last_of(L"\\/")) + L"\\test-work\\" + unique(L"fa07-manager-carrier-");
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    CarrierBootstrapNative installation; File self;
    self.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, GetCurrentProcessId());
    check("private independent P fixture", self.value && !client.user_sid.empty() && fixture_create_directory(root, client.user_sid) && installation.install_fixture(root)); if (failed) return 1;
    CarrierBrokerOptions options; options.enabled = true;
    ManagerCarrierBroker broker; fastfs_status_t status = FASTFS_STATUS_OK; std::string error;
    check("default production client rejects before machine root/SCM/pipe", !broker.open(id(), {}, &status) && status == FASTFS_STATUS_UNSUPPORTED && !broker.prepared());
    check("Fixture cannot select fixed Service pipe", !broker.open_fixture(root, FASTFS_SERVICE_PIPE_NAME, self.value, id(), options, &status) && status == FASTFS_STATUS_INVALID_ARGUMENT);
    std::vector<uint8_t> ordinary;
    check("actual ordinary process cannot prove production provider", !capture_fastfs_service_process_owner_sid(GetCurrentProcess(), &ordinary) && ordinary.empty());
    std::vector<CarrierBootstrapRecord> records;
    {
        Child child; check("hidden actual child Service fixture starts", child.start(module, root, true)); if (failed) return 1;
        check("wrong retained process handle refuses actual pipe server", !broker.open_fixture(root, child.pipe, self.value, id(), options, &status) && status == FASTFS_STATUS_ACCESS_DENIED && !broker.prepared());
        check("actual child handle and same-connection HELLO/registration accepted", broker.open_fixture(root, child.pipe, child.process.value, id(), options, &status, &error));
        if (!error.empty()) std::printf("OPEN_DETAIL=%s\n", error.c_str());
        check("no candidate before native prepare/local verification", !broker.prepared());
        check("actual child native prepare plus independent local reader succeeds", broker.prepare(&status, &error) && broker.prepared());
        if (!error.empty()) std::printf("PREPARE_DETAIL=%s\n", error.c_str());
        if (failed) return 1;
        records = broker.prepared()->records;
        const auto first_id = broker.prepared()->header.prepare_id;
        check("candidate has four records and Fixture domain only", records.size() == 4 && records[0].domain == CarrierBootstrapDomain::Fixture && records[3].user_sid == client.user_sid);
        check("fresh exchange reuses pinned identities with new prepare ID", broker.prepare(&status) && broker.prepared() &&
            !fastfs_runtime_id_equal(&first_id, &broker.prepared()->header.prepare_id) && fastfs_mount_directory_identity_v1_equal(&records[3].object_identity, &broker.prepared()->records[3].object_identity));
        check("explicit local revalidation retains complete candidate", broker.revalidate(&error) && broker.prepared());
        File writer; writer.value = CreateFileW((records[0].installation_parent + L"\\installation.v1").c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        check("reader pin blocks record writer without modifying file", writer.value == INVALID_HANDLE_VALUE);
        File deleter; deleter.value = CreateFileW(records[3].object_path.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        check("directory pin blocks DELETE handle without deleting", deleter.value == INVALID_HANDLE_VALUE);
        check("child exits through explicit stop event", child.finish());
        check("dead retained server process clears candidate", !broker.revalidate() && !broker.prepared());
        check("dead session cannot prepare or fallback", !broker.prepare(&status) && !broker.prepared());
        broker.reset();
    }
    {
        Child disabled; check("capability-off child starts", disabled.start(module, root, false));
        check("capability-off child refuses before registration/prepare", !broker.open_fixture(root, disabled.pipe, disabled.process.value, id(), options, &status) && status == FASTFS_STATUS_UNSUPPORTED && !broker.prepared());
        check("capability-off child exits normally", disabled.finish());
    }
    for (const auto fault : {Fault::NoCapability, Fault::SilentHello, Fault::WrongFrame, Fault::Epoch, Fault::RegistrationKey,
        Fault::ReplyKey, Fault::Config, Fault::Object, Fault::Domain, Fault::SilentPrepare}) {
        Fake fake(fault, records); CarrierBrokerOptions bounded = options; bounded.timeout_ms = 100;
        const auto start = GetTickCount64();
        const bool opened = broker.open_fixture(root, fake.name, self.value, id(), bounded, &status);
        const bool later = fault == Fault::ReplyKey || fault == Fault::Config || fault == Fault::Object || fault == Fault::Domain || fault == Fault::SilentPrepare;
        const bool accepted = opened && broker.prepare(&status);
        const auto elapsed = GetTickCount64() - start;
        const unsigned expected = later ? 4 : (fault == Fault::Epoch || fault == Fault::RegistrationKey ? 3 : 1);
        check("malformed/foreign facts or silent peer refuses whole candidate without fallback", !accepted && !broker.prepared() && opened == later && fake.messages == expected && elapsed < 2000);
        std::printf("FAULT=%u messages=%u elapsed_ms=%llu status=%u\n", static_cast<unsigned>(fault), fake.messages.load(), static_cast<unsigned long long>(elapsed), status);
        broker.reset();
    }
    {
        Fake fake(Fault::NoCapability, records); File pipe;
        pipe.value = CreateFileW(fake.name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
        check("actual ordinary pipe server is refused as production endpoint before any write", pipe.value != INVALID_HANDLE_VALUE &&
            ManagerCarrierBroker::reject_fixture_as_production_endpoint(pipe.value) && fake.messages == 0);
    }
    {
        Child child; check("new child epoch for local ACL revalidation", child.start(module, root, true));
        check("new child epoch prepares independent candidate", broker.open_fixture(root, child.pipe, child.process.value, id(), options, &status) && broker.prepare(&status));
        PSECURITY_DESCRIPTOR bad = nullptr; PACL dacl = nullptr; BOOL present = FALSE, defaulted = FALSE;
        const auto sddl = L"O:" + client.user_sid + L"D:P(A;OICI;FA;;;" + client.user_sid + L")(A;;FR;;;AU)";
        const bool changed = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &bad, nullptr) &&
            GetSecurityDescriptorDacl(bad, &present, &dacl, &defaulted) && present &&
            SetNamedSecurityInfoW(const_cast<LPWSTR>(records[3].object_path.c_str()), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
        if (bad) LocalFree(bad);
        check("private fixture ACL difference clears previously valid candidate", changed && !broker.revalidate(&error) && !broker.prepared());
        check("ACL rejection retains original directory and records", GetFileAttributesW(records[3].object_path.c_str()) != INVALID_FILE_ATTRIBUTES &&
            GetFileAttributesW((records[0].installation_parent + L"\\anchor-v2.v1").c_str()) != INVALID_FILE_ATTRIBUTES);
        broker.reset(); check("last child exits normally", child.finish());
    }
    std::printf("RESULT %u PASS / %u FAIL; isolated actual child/Fixture only; no production endpoint/bootstrap/READY admission\n", passed, failed);
    return failed ? 1 : 0;
}
