/**
 * FA05-I02B Worker reconnect wire 专项。
 *
 * 该测试只使用当前用户、构建树内的临时 named pipe。它验证 Manager 侧
 * reconnect proof 的身份字段、一次性 challenge 和最终新 registration 事实；
 * 不安装 SCM、不打开 source、不执行 claim，也不触碰真实用户缓存。
 */

#include "runtime/manager/worker_reconnect_server.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
    std::fflush(stdout);                                                  \
} while (0)

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    const std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::string sid_ascii(const std::wstring &value)
{
    std::string result;
    result.reserve(value.size());
    for (wchar_t character : value) {
        if ((character < L'0' || character > L'9') &&
            character != L'S' && character != L'-') return {};
        result.push_back(static_cast<char>(character));
    }
    return result;
}

bool read_exact(HANDLE pipe, void *buffer, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (ReadFile(pipe, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool write_exact(HANDLE pipe, const void *buffer, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (WriteFile(pipe, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_frame(HANDLE pipe,
                fastfs_ipc_frame_header *header,
                std::vector<uint8_t> *payload)
{
    if (header == nullptr || payload == nullptr ||
        !read_exact(pipe, header, sizeof(*header)) ||
        header->header_size != sizeof(*header) ||
        header->payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT ||
        !fastfs_ipc_frame_is_valid(
            header,
            sizeof(*header) + header->payload_size,
            FASTFS_IPC_MAX_PAYLOAD_DEFAULT)) return false;
    payload->assign(static_cast<size_t>(header->payload_size), 0);
    return read_exact(pipe, payload->data(), payload->size());
}

bool send_frame(HANDLE pipe,
                uint32_t message_type,
                uint32_t flags,
                const fastfs_runtime_id &request_id,
                const void *payload,
                size_t payload_size)
{
    if ((payload == nullptr && payload_size != 0) ||
        payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT) return false;
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = flags;
    header.payload_size = payload_size;
    header.request_id = request_id;
    return write_exact(pipe, &header, sizeof(header)) &&
           write_exact(pipe, payload, payload_size);
}

HANDLE connect_client(const std::wstring &name)
{
    for (size_t attempt = 0; attempt != 100; ++attempt) {
        HANDLE pipe = CreateFileW(
            name.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            nullptr);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY) return pipe;
        Sleep(10);
    }
    return INVALID_HANDLE_VALUE;
}

fastfs::worker::WorkerSessionSnapshot make_snapshot(
    const fastfs::manager::UserSessionIdentity &identity,
    const std::wstring &pipe_name,
    const fastfs_mount_id &mount_id,
    const fastfs_worker_id &worker_id,
    uint64_t process_creation_time)
{
    fastfs::worker::WorkerSessionSnapshot snapshot;
    snapshot.schema_version = 1;
    snapshot.layout_version = 1;
    snapshot.mount_id = mount_id;
    snapshot.worker_id = worker_id;
    snapshot.process_id = GetCurrentProcessId();
    snapshot.process_creation_time = process_creation_time;
    snapshot.user_sid = sid_ascii(identity.user_sid_text);
    snapshot.session_id = identity.session_id;
    snapshot.executable_path = module_directory() + L"\\test-fastfs-worker-reconnect.exe";
    snapshot.executable_volume_serial = 1;
    snapshot.executable_file_id = 1;
    snapshot.control_pipe = pipe_name;
    snapshot.protocol_version = FASTFS_RUNTIME_SCHEMA_VERSION;
    snapshot.state = FASTFS_WORKER_STATE_READY;
    snapshot.phase = FASTFS_WORKER_PHASE_FRONTEND;
    snapshot.status = FASTFS_STATUS_OK;
    snapshot.registration_valid = true;
    snapshot.service_epoch = 19;
    return snapshot;
}

enum class CaseKind {
    Success,
    PeerPidMismatch,
    IdentityMismatch,
    ProcessCreationMismatch,
    ChallengeMismatch,
    NonceMismatch
};

bool run_case(const fastfs::manager::UserSessionIdentity &identity,
              uint32_t sequence,
              CaseKind kind)
{
    fastfs_mount_id mount_id;
    fastfs_worker_id worker_id;
    make_id(&mount_id, static_cast<uint8_t>(20 + sequence));
    make_id(&worker_id, static_cast<uint8_t>(80 + sequence));
    const std::wstring pipe_name =
        L"\\\\.\\pipe\\fastfs-mount-reconnect-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" +
        std::to_wstring(sequence);
    const uint64_t creation_time = 0x100000000ull + sequence;
    auto snapshot = make_snapshot(identity,
                                  pipe_name,
                                  mount_id,
                                  worker_id,
                                  creation_time);
    if (kind == CaseKind::PeerPidMismatch) {
        snapshot.process_id = GetCurrentProcessId() + 1;
    }

    HANDLE stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE handshake_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (stop_event == nullptr || handshake_event == nullptr) {
        if (stop_event != nullptr) CloseHandle(stop_event);
        if (handshake_event != nullptr) CloseHandle(handshake_event);
        return false;
    }
    fastfs::manager::WorkerReconnectServerResult result;
    std::string server_error;
    HANDLE accepted_control_pipe = INVALID_HANDLE_VALUE;
    std::thread server([&] {
        fastfs::manager::run_worker_reconnect_server(
            snapshot,
            identity,
            stop_event,
            handshake_event,
            &result,
            &server_error,
            nullptr,
            kind == CaseKind::Success ? &accepted_control_pipe : nullptr);
    });

    HANDLE client = connect_client(pipe_name);
    if (client == INVALID_HANDLE_VALUE) {
        SetEvent(stop_event);
        server.join();
        CloseHandle(stop_event);
        CloseHandle(handshake_event);
        return false;
    }

    bool client_result = true;
    fastfs_runtime_id request_id;
    make_id(&request_id, static_cast<uint8_t>(120 + sequence));
    fastfs_worker_reconnect_hello hello;
    fastfs_worker_reconnect_hello_init(&hello);
    hello.mount_id = mount_id;
    hello.worker_id = worker_id;
    hello.process_creation_time = creation_time;
    make_id(&hello.nonce, static_cast<uint8_t>(150 + sequence));
    if (kind == CaseKind::IdentityMismatch) {
        make_id(&hello.worker_id, static_cast<uint8_t>(200 + sequence));
    } else if (kind == CaseKind::ProcessCreationMismatch) {
        ++hello.process_creation_time;
    }
    client_result = send_frame(client,
                               FASTFS_WORKER_MESSAGE_RECONNECT_HELLO,
                               FASTFS_IPC_FRAME_FLAG_REQUEST,
                               request_id,
                               &hello,
                               sizeof(hello));

    fastfs_worker_reconnect_challenge challenge;
    fastfs_ipc_frame_header response{};
    std::vector<uint8_t> payload;
    if (client_result && kind != CaseKind::PeerPidMismatch &&
        kind != CaseKind::IdentityMismatch &&
        kind != CaseKind::ProcessCreationMismatch) {
        client_result = read_frame(client, &response, &payload) &&
                        response.message_type == FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE &&
                        fastfs_runtime_id_equal(&response.request_id, &request_id) &&
                        payload.size() == sizeof(challenge);
        if (client_result) {
            std::memcpy(&challenge, payload.data(), sizeof(challenge));
            client_result = fastfs_worker_reconnect_challenge_is_valid(&challenge);
        }
    }

    if (client_result && kind != CaseKind::PeerPidMismatch &&
        kind != CaseKind::IdentityMismatch &&
        kind != CaseKind::ProcessCreationMismatch) {
        fastfs_worker_reconnect_complete complete;
        fastfs_worker_reconnect_complete_init(&complete);
        complete.mount_id = mount_id;
        complete.worker_id = worker_id;
        complete.nonce = hello.nonce;
        complete.challenge = challenge.challenge;
        if (kind == CaseKind::ChallengeMismatch) {
            make_id(&complete.challenge, 220);
        } else if (kind == CaseKind::NonceMismatch) {
            make_id(&complete.nonce, 221);
        }
        fastfs_runtime_id complete_request_id;
        make_id(&complete_request_id, static_cast<uint8_t>(230 + sequence));
        client_result = send_frame(client,
                                   FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE,
                                   FASTFS_IPC_FRAME_FLAG_REQUEST,
                                   complete_request_id,
                                   &complete,
                                   sizeof(complete));
        if (client_result && kind == CaseKind::Success) {
            payload.clear();
            client_result = read_frame(client, &response, &payload) &&
                            response.message_type == FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE &&
                            fastfs_runtime_id_equal(&response.request_id,
                                                    &complete_request_id) &&
                            payload.size() == sizeof(fastfs_worker_reconnect_challenge);
            if (client_result) {
                fastfs_worker_reconnect_challenge acknowledgement;
                std::memcpy(&acknowledgement, payload.data(), sizeof(acknowledgement));
                client_result = fastfs_worker_reconnect_challenge_is_valid(&acknowledgement) &&
                                fastfs_runtime_id_equal(&acknowledgement.challenge,
                                                        &challenge.challenge);
            }
        }
    }

    /* Worker 已在新 pipe 上先发布一次 registering，随后才接收 RECONNECT。 */
    if (client_result && kind == CaseKind::Success) {
        /* server 尚未发送 RECONNECT 前，先发送真实 Worker 的第一帧状态。 */
        fastfs_worker_status first;
        fastfs_worker_status_init(&first);
        first.state = FASTFS_WORKER_STATE_REGISTERING;
        first.phase = FASTFS_WORKER_PHASE_SERVICE;
        first.status = FASTFS_STATUS_OK;
        first.worker_id = worker_id;
        first.process_id = GetCurrentProcessId();
        first.process_creation_time = creation_time;
        if (!fastfs_worker_status_is_valid(&first) ||
            !send_frame(client,
                        FASTFS_WORKER_MESSAGE_STATUS,
                        FASTFS_IPC_FRAME_FLAG_RESPONSE,
                        request_id,
                        &first,
                        sizeof(first))) {
            client_result = false;
        }
    }

    if (client_result && kind == CaseKind::Success) {
        fastfs_ipc_frame_header command{};
        payload.clear();
        client_result = read_frame(client, &command, &payload) &&
                        command.message_type == FASTFS_WORKER_MESSAGE_RECONNECT &&
                        payload.empty();
        if (client_result) {
            for (size_t index = 0; index != 2; ++index) {
                fastfs_worker_status status;
                fastfs_worker_status_init(&status);
                status.state = index == 0
                    ? FASTFS_WORKER_STATE_REGISTERING
                    : FASTFS_WORKER_STATE_READY;
                status.phase = FASTFS_WORKER_PHASE_SERVICE;
                status.status = FASTFS_STATUS_OK;
                status.worker_id = worker_id;
                status.service_epoch = index == 1 ? 19 : 0;
                status.process_id = GetCurrentProcessId();
                status.process_creation_time = creation_time;
                status.registration_valid = index == 1 ? 1u : 0u;
                status.ready = index == 1 ? 1u : 0u;
                if (status.registration_valid != 0) make_id(&status.registration_token, 245);
                const bool status_valid = fastfs_worker_status_is_valid(&status);
                const bool status_sent = status_valid &&
                    send_frame(client,
                               FASTFS_WORKER_MESSAGE_STATUS,
                               FASTFS_IPC_FRAME_FLAG_RESPONSE,
                               command.request_id,
                               &status,
                               sizeof(status));
                if (!status_valid || !status_sent) {
                    client_result = false;
                    break;
                }
            }
        }
        WaitForSingleObject(handshake_event, 2000);
        SetEvent(stop_event);
    }

    CloseHandle(client);
    server.join();
    const bool handoff_ok = accepted_control_pipe != INVALID_HANDLE_VALUE;
    if (accepted_control_pipe != INVALID_HANDLE_VALUE) {
        DisconnectNamedPipe(accepted_control_pipe);
        CloseHandle(accepted_control_pipe);
        accepted_control_pipe = INVALID_HANDLE_VALUE;
    }
    CloseHandle(stop_event);
    CloseHandle(handshake_event);

    if (kind == CaseKind::Success) {
        return client_result && result.pipe_connected && result.handshake_completed &&
               handoff_ok &&
               result.status == FASTFS_STATUS_OK &&
               result.final_status.state == FASTFS_WORKER_STATE_READY &&
               result.final_status.ready == 1 &&
               result.final_status.registration_valid == 1 &&
               !fastfs_runtime_id_is_zero(&result.final_status.registration_token);
    }
    return result.status == (kind == CaseKind::ChallengeMismatch ||
                             kind == CaseKind::NonceMismatch ||
                             kind == CaseKind::IdentityMismatch ||
                             kind == CaseKind::ProcessCreationMismatch ||
                             kind == CaseKind::PeerPidMismatch
                                 ? FASTFS_STATUS_ACCESS_DENIED
                                 : FASTFS_STATUS_PROTOCOL);
}

} // namespace

int main()
{
    std::printf("==== FA05-I02B Worker reconnect wire ====\n");
    fastfs::manager::UserSessionIdentity identity;
    CHECK("可捕获当前用户 SID/session",
          fastfs::manager::capture_current_user_session(&identity) &&
          identity.is_valid() && !sid_ascii(identity.user_sid_text).empty());

    CHECK("正确 peer/身份/challenge 可完成 reconnect",
          run_case(identity, 1, CaseKind::Success));
    CHECK("peer PID 不符时拒绝 reconnect",
          run_case(identity, 2, CaseKind::PeerPidMismatch));
    CHECK("mount/Worker ID 不符时拒绝 reconnect",
          run_case(identity, 3, CaseKind::IdentityMismatch));
    CHECK("进程创建时间不符时拒绝 reconnect",
          run_case(identity, 4, CaseKind::ProcessCreationMismatch));
    CHECK("challenge 不符时拒绝 reconnect",
          run_case(identity, 5, CaseKind::ChallengeMismatch));
    CHECK("nonce 不符时拒绝 reconnect",
          run_case(identity, 6, CaseKind::NonceMismatch));

    std::printf("==== FA05-I02B Worker reconnect wire: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
