#include "worker_reconnect_server.h"

#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace fastfs::manager {
namespace {

constexpr DWORD k_pipe_open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
constexpr DWORD k_pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                              PIPE_REJECT_REMOTE_CLIENTS;

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

class CompletionSignal final {
public:
    explicit CompletionSignal(HANDLE event) : event_(event) {}
    ~CompletionSignal()
    {
        if (event_ != nullptr) SetEvent(event_);
    }

private:
    HANDLE event_ = nullptr;
};

bool random_id(fastfs_runtime_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    return BCryptGenRandom(nullptr, out->bytes,
                           static_cast<ULONG>(sizeof(out->bytes)),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(out);
}

bool stop_requested(HANDLE stop_event)
{
    return stop_event != nullptr &&
           WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0;
}

bool wait_overlapped(HANDLE pipe,
                     HANDLE stop_event,
                     OVERLAPPED *overlapped,
                     DWORD *transferred)
{
    HANDLE events[2] = {stop_event, overlapped->hEvent};
    const DWORD count = stop_event == nullptr ? 1 : 2;
    const DWORD result = WaitForMultipleObjects(
        count,
        stop_event == nullptr ? events + 1 : events,
        FALSE,
        INFINITE);
    if (stop_event != nullptr && result == WAIT_OBJECT_0) {
        CancelIoEx(pipe, overlapped);
        WaitForSingleObject(overlapped->hEvent, INFINITE);
        return false;
    }
    if (result != (stop_event == nullptr ? WAIT_OBJECT_0 : WAIT_OBJECT_0 + 1)) {
        return false;
    }
    return GetOverlappedResult(pipe, overlapped, transferred, TRUE) != FALSE;
}

bool connect_pipe(HANDLE pipe, HANDLE stop_event)
{
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;
    OVERLAPPED overlapped{};
    overlapped.hEvent = event;
    const BOOL connected = ConnectNamedPipe(pipe, &overlapped);
    if (connected != FALSE) {
        CloseHandle(event);
        return true;
    }
    const DWORD detail = GetLastError();
    if (detail == ERROR_PIPE_CONNECTED) {
        CloseHandle(event);
        return true;
    }
    if (detail != ERROR_IO_PENDING) {
        CloseHandle(event);
        return false;
    }
    DWORD transferred = 0;
    const bool result = wait_overlapped(pipe, stop_event, &overlapped, &transferred);
    CloseHandle(event);
    return result;
}

bool read_exact(HANDLE pipe, HANDLE stop_event, void *buffer, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (buffer == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        const BOOL result = ReadFile(pipe, bytes + offset, requested, nullptr,
                                     &overlapped);
        bool ok = result != FALSE;
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            ok = wait_overlapped(pipe, stop_event, &overlapped, &received);
        } else if (ok) {
            ok = GetOverlappedResult(pipe, &overlapped, &received, TRUE) != FALSE;
        }
        CloseHandle(event);
        if (!ok || received == 0) return false;
        offset += received;
    }
    return true;
}

bool write_exact(HANDLE pipe, HANDLE stop_event, const void *buffer, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (buffer == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        const BOOL result = WriteFile(pipe, bytes + offset, requested, nullptr,
                                      &overlapped);
        bool ok = result != FALSE;
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            ok = wait_overlapped(pipe, stop_event, &overlapped, &written);
        } else if (ok) {
            ok = GetOverlappedResult(pipe, &overlapped, &written, TRUE) != FALSE;
        }
        CloseHandle(event);
        if (!ok || written == 0) return false;
        offset += written;
    }
    return true;
}

bool wait_for_client_disconnect(HANDLE pipe, HANDLE stop_event)
{
    while (!stop_requested(stop_event)) {
        DWORD available = 0;
        if (PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr) == FALSE) {
            const DWORD detail = GetLastError();
            if (detail == ERROR_BROKEN_PIPE ||
                detail == ERROR_NO_DATA ||
                detail == ERROR_PIPE_NOT_CONNECTED) {
                return true;
            }
            return false;
        }
        Sleep(25);
    }
    return true;
}

bool read_frame(HANDLE pipe,
                HANDLE stop_event,
                fastfs_ipc_frame_header *header,
                std::vector<uint8_t> *payload)
{
    if (header == nullptr || payload == nullptr ||
        !read_exact(pipe, stop_event, header, sizeof(*header)) ||
        header->header_size != sizeof(*header) ||
        header->payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT ||
        !fastfs_ipc_frame_is_valid(
            header,
            sizeof(*header) + header->payload_size,
            FASTFS_IPC_MAX_PAYLOAD_DEFAULT)) return false;
    try {
        payload->assign(static_cast<size_t>(header->payload_size), 0);
    } catch (...) {
        return false;
    }
    return read_exact(pipe, stop_event, payload->data(), payload->size());
}

bool send_frame(HANDLE pipe,
                HANDLE stop_event,
                uint32_t message_type,
                uint32_t flags,
                const fastfs_runtime_id &request_id,
                const void *payload,
                size_t payload_size)
{
    if (payload == nullptr || payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT) {
        return false;
    }
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = flags;
    header.payload_size = payload_size;
    header.request_id = request_id;
    return write_exact(pipe, stop_event, &header, sizeof(header)) &&
           write_exact(pipe, stop_event, payload, payload_size);
}

bool make_pipe(const std::wstring &name,
               const UserSessionIdentity &identity,
               HANDLE *out,
               PSECURITY_DESCRIPTOR *descriptor,
               std::string *error)
{
    if (out == nullptr || descriptor == nullptr ||
        name.rfind(L"\\\\.\\pipe\\fastfs-mount-", 0) != 0 ||
        name.size() >= 256) {
        set_error(error, "Worker reconnect pipe name is invalid");
        return false;
    }
    SECURITY_ATTRIBUTES attributes{};
    DWORD security_error = ERROR_SUCCESS;
    if (!build_user_security_attributes(identity,
                                        &attributes,
                                        descriptor,
                                        &security_error)) {
        set_error(error, "Worker reconnect pipe ACL construction failed");
        return false;
    }
    *out = CreateNamedPipeW(
        name.c_str(), k_pipe_open_mode, k_pipe_mode, 1,
        static_cast<DWORD>(FASTFS_IPC_MAX_PAYLOAD_DEFAULT),
        static_cast<DWORD>(FASTFS_IPC_MAX_PAYLOAD_DEFAULT), 0, &attributes);
    LocalFree(*descriptor);
    *descriptor = nullptr;
    if (*out == INVALID_HANDLE_VALUE) {
        set_error(error, "Worker reconnect pipe creation failed");
        return false;
    }
    return true;
}

bool send_reconnect_command(HANDLE pipe,
                            HANDLE stop_event,
                            fastfs_worker_status *out_status)
{
    fastfs_runtime_id request_id;
    if (!random_id(&request_id)) return false;
    if (!send_frame(pipe, stop_event, FASTFS_WORKER_MESSAGE_RECONNECT,
                    FASTFS_IPC_FRAME_FLAG_REQUEST, request_id,
                    &request_id, 0)) {
        return false;
    }
    /*
     * Worker 在重新连接新控制 pipe 后会先发布一次“已连回但尚未登记”的
     * registering；收到本命令后又发布一次 registering，最后才发布新的
     * registration/Ready 事实。三帧都必须消费，避免把第三帧留在 pipe 中，
     * 也避免把中间状态误当作重连完成。
     */
    fastfs_worker_status final_status;
    fastfs_worker_status_init(&final_status);
    for (size_t index = 0; index != 3; ++index) {
        fastfs_ipc_frame_header header;
        std::vector<uint8_t> payload;
        if (!read_frame(pipe, stop_event, &header, &payload) ||
            header.message_type != FASTFS_WORKER_MESSAGE_STATUS ||
            (header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
            payload.size() != sizeof(fastfs_worker_status)) return false;
        fastfs_worker_status status;
        std::memcpy(&status, payload.data(), sizeof(status));
        if (!fastfs_worker_status_is_valid(&status)) return false;
        if (index == 2) final_status = status;
        if (out_status != nullptr) *out_status = status;
    }
    return final_status.status == FASTFS_STATUS_OK &&
           final_status.state == FASTFS_WORKER_STATE_READY &&
           final_status.registration_valid == 1 &&
           final_status.ready == 1 &&
           final_status.service_epoch != 0 &&
           !fastfs_runtime_id_is_zero(&final_status.registration_token);
}

} // namespace

bool run_worker_reconnect_server(
    const fastfs::worker::WorkerSessionSnapshot &snapshot,
    const UserSessionIdentity &identity,
    HANDLE stop_event,
    HANDLE handshake_event,
    WorkerReconnectServerResult *out,
    std::string *error,
    HANDLE completion_event,
    HANDLE *accepted_control_pipe)
{
    if (accepted_control_pipe != nullptr) {
        *accepted_control_pipe = INVALID_HANDLE_VALUE;
    }
    if (out == nullptr || !snapshot.is_valid() || !identity.is_valid() ||
        stop_event == nullptr) {
        set_error(error, "Worker reconnect server arguments are invalid");
        return false;
    }
    *out = WorkerReconnectServerResult{};
    out->status = FASTFS_STATUS_BUSY;
    CompletionSignal completion(completion_event);
    HANDLE pipe = INVALID_HANDLE_VALUE;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!make_pipe(snapshot.control_pipe, identity, &pipe, &descriptor, error)) {
        out->status = FASTFS_STATUS_IO;
        return false;
    }
    if (!connect_pipe(pipe, stop_event)) {
        CloseHandle(pipe);
        set_error(error, stop_requested(stop_event)
                            ? "Worker reconnect server stopped before connect"
                            : "Worker reconnect pipe connect failed");
        out->status = stop_requested(stop_event)
            ? FASTFS_STATUS_CANCELLED : FASTFS_STATUS_IO;
        return false;
    }
    out->pipe_connected = true;
    ULONG process_id = 0;
    if (GetNamedPipeClientProcessId(pipe, &process_id) == FALSE ||
        process_id != snapshot.process_id) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        out->status = FASTFS_STATUS_ACCESS_DENIED;
        set_error(error, "Worker reconnect pipe peer PID mismatch");
        return false;
    }
    fastfs_ipc_frame_header request;
    std::vector<uint8_t> payload;
    if (!read_frame(pipe, stop_event, &request, &payload) ||
        request.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_HELLO ||
        (request.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) == 0 ||
        payload.size() != sizeof(fastfs_worker_reconnect_hello)) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        out->status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "Worker reconnect hello wire invalid");
        return false;
    }
    fastfs_worker_reconnect_hello hello;
    std::memcpy(&hello, payload.data(), sizeof(hello));
    if (!fastfs_worker_reconnect_hello_is_valid(&hello) ||
        !fastfs_runtime_id_equal(&hello.mount_id, &snapshot.mount_id) ||
        !fastfs_runtime_id_equal(&hello.worker_id, &snapshot.worker_id) ||
        hello.process_creation_time != snapshot.process_creation_time) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        out->status = FASTFS_STATUS_ACCESS_DENIED;
        set_error(error, "Worker reconnect hello identity mismatch");
        return false;
    }
    fastfs_worker_reconnect_challenge challenge;
    fastfs_worker_reconnect_challenge_init(&challenge);
    challenge.mount_id = snapshot.mount_id;
    challenge.worker_id = snapshot.worker_id;
    challenge.nonce = hello.nonce;
    if (!random_id(&challenge.challenge) ||
        !send_frame(pipe, stop_event,
                    FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE,
                    FASTFS_IPC_FRAME_FLAG_RESPONSE,
                    request.request_id,
                    &challenge, sizeof(challenge))) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        out->status = FASTFS_STATUS_IO;
        set_error(error, "Worker reconnect challenge send failed");
        return false;
    }
    fastfs_ipc_frame_header complete_request;
    payload.clear();
    if (!read_frame(pipe, stop_event, &complete_request, &payload) ||
        complete_request.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE ||
        (complete_request.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) == 0 ||
        payload.size() != sizeof(fastfs_worker_reconnect_complete)) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        out->status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "Worker reconnect complete wire invalid");
        return false;
    }
    fastfs_worker_reconnect_complete complete;
    std::memcpy(&complete, payload.data(), sizeof(complete));
    if (!fastfs_worker_reconnect_complete_is_valid(&complete) ||
        !fastfs_runtime_id_equal(&complete.mount_id, &snapshot.mount_id) ||
        !fastfs_runtime_id_equal(&complete.worker_id, &snapshot.worker_id) ||
        !fastfs_runtime_id_equal(&complete.nonce, &hello.nonce) ||
        !fastfs_runtime_id_equal(&complete.challenge, &challenge.challenge)) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        out->status = FASTFS_STATUS_ACCESS_DENIED;
        set_error(error, "Worker reconnect challenge mismatch");
        return false;
    }
    if (!send_frame(pipe, stop_event,
                    FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE,
                    FASTFS_IPC_FRAME_FLAG_RESPONSE,
                    complete_request.request_id,
                    &challenge, sizeof(challenge)) ||
        !send_reconnect_command(pipe, stop_event, &out->final_status) ||
        !fastfs_runtime_id_equal(&out->final_status.worker_id,
                                 &snapshot.worker_id) ||
        out->final_status.process_id != snapshot.process_id ||
        out->final_status.process_creation_time !=
            snapshot.process_creation_time) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        out->status = FASTFS_STATUS_ACCESS_DENIED;
        set_error(error, "Worker reconnect command/status failed");
        return false;
    }
    out->handshake_completed = true;
    out->process_id = process_id;
    out->status = FASTFS_STATUS_OK;
    if (handshake_event != nullptr) SetEvent(handshake_event);
    if (accepted_control_pipe != nullptr) {
        /* proof 后只把同一条已校验管道移交；不再启动第二个 reader。 */
        *accepted_control_pipe = pipe;
        pipe = INVALID_HANDLE_VALUE;
        set_error(error, "");
        return true;
    }
    const bool disconnected = wait_for_client_disconnect(pipe, stop_event);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    if (!disconnected && !stop_requested(stop_event)) {
        set_error(error, "Worker reconnect pipe disconnect probe failed");
        return false;
    }
    set_error(error, "");
    return true;
}

} // namespace fastfs::manager
