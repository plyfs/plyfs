#include "manager_service_client.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <exception>
#include <limits>
#include <vector>

namespace fastfs::manager {
namespace {

void set_result(fastfs_status_t value, const char *message,
                fastfs_status_t *status, std::string *error)
{
    if (status != nullptr) *status = value;
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(pipe, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(pipe, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool random_request_id(fastfs_request_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    return BCryptGenRandom(nullptr,
                           out->bytes,
                           static_cast<ULONG>(sizeof(out->bytes)),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(out);
}

bool connect_pipe_with_timeout(const std::wstring &name,
                               uint32_t timeout_ms,
                               HANDLE *out,
                               DWORD additional_flags = 0)
{
    if (out == nullptr || name.empty()) return false;
    *out = INVALID_HANDLE_VALUE;
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    for (;;) {
        HANDLE pipe = CreateFileW(name.c_str(),
                                  GENERIC_READ | GENERIC_WRITE,
                                  0,
                                  nullptr,
                                  OPEN_EXISTING,
                                  SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION | additional_flags,
                                  nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            if (SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr) == FALSE) {
                CloseHandle(pipe);
                return false;
            }
            *out = pipe;
            return true;
        }
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY) return false;
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) { SetLastError(ERROR_TIMEOUT); return false; }
        if (detail == ERROR_PIPE_BUSY)
            WaitNamedPipeW(name.c_str(), static_cast<DWORD>(std::min<ULONGLONG>(50, deadline - now)));
        const ULONGLONG after_wait = GetTickCount64();
        if (after_wait >= deadline) { SetLastError(ERROR_TIMEOUT); return false; }
        Sleep(static_cast<DWORD>(std::min<ULONGLONG>(25, deadline - after_wait)));
    }
}

bool transact(HANDLE pipe,
              uint32_t message_type,
              const fastfs_service_registration_request &request,
              fastfs_service_registration_reply *reply)
{
    if (reply == nullptr) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = sizeof(request);
    if (!random_request_id(&frame.request_id)) {
        return false;
    }
    const fastfs_request_id request_id = frame.request_id;
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, &request, sizeof(request)) ||
        !read_all(pipe, &frame, sizeof(frame))) {
        return false;
    }
    if (frame.payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        frame.message_type != message_type ||
        (frame.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        !fastfs_ipc_frame_is_valid(&frame,
                                   sizeof(frame) + frame.payload_size,
                                   FASTFS_SERVICE_MAX_PAYLOAD)) {
        return false;
    }
    std::vector<uint8_t> payload;
    try {
        payload.resize(static_cast<size_t>(frame.payload_size));
    } catch (...) {
        return false;
    }
    if (!read_all(pipe, payload.data(), payload.size()) ||
        payload.size() != sizeof(*reply)) return false;
    std::memcpy(reply, payload.data(), sizeof(*reply));
    return fastfs_service_registration_reply_is_valid(reply);
}

bool wide_path_to_utf8(const std::wstring &path, std::string *output)
{
    if (output == nullptr || path.size() < 3 || path.size() > 32767 ||
        path.find(L'\0') != std::wstring::npos) return false;
    const int source_length = static_cast<int>(path.size());
    const int byte_count = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), source_length,
        nullptr, 0, nullptr, nullptr);
    if (byte_count <= 0 || byte_count > 128 * 1024) return false;
    try { output->resize(static_cast<size_t>(byte_count)); }
    catch (...) { return false; }
    return WideCharToMultiByte(
               CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), source_length,
               output->data(), byte_count, nullptr, nullptr) == byte_count;
}

bool valid_caller_token(HANDLE token)
{
    if (token == nullptr || token == INVALID_HANDLE_VALUE) return false;
    TOKEN_TYPE type{};
    SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
    DWORD returned = 0;
    return GetTokenInformation(token, TokenType, &type, sizeof(type),
                               &returned) != FALSE &&
           returned == sizeof(type) && type == TokenImpersonation &&
           GetTokenInformation(token, TokenImpersonationLevel, &level,
                               sizeof(level), &returned) != FALSE &&
           returned == sizeof(level) && level >= SecurityImpersonation;
}

bool transact_import_raw(HANDLE pipe,
                         const fastfs_service_store_import_raw_request &request,
                         const std::vector<uint8_t> &request_payload,
                         std::vector<uint8_t> *reply_payload)
{
    if (pipe == INVALID_HANDLE_VALUE || reply_payload == nullptr ||
        request_payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = FASTFS_SERVICE_MESSAGE_STORE_IMPORT_RAW;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = request_payload.size();
    if (!random_request_id(&frame.request_id)) return false;
    const fastfs_request_id request_id = frame.request_id;
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, request_payload.data(), request_payload.size()) ||
        !read_all(pipe, &frame, sizeof(frame))) return false;
    if (frame.message_type != FASTFS_SERVICE_MESSAGE_STORE_IMPORT_RAW ||
        (frame.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        frame.payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        !fastfs_ipc_frame_is_valid(
            &frame, sizeof(frame) + frame.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD)) return false;
    try { reply_payload->resize(static_cast<size_t>(frame.payload_size)); }
    catch (...) { return false; }
    return read_all(pipe, reply_payload->data(), reply_payload->size());
}

bool transact_persistent_mount(
    HANDLE pipe, uint32_t message_type, const std::vector<uint8_t> &payload,
    fastfs_service_persistent_mount_reply *reply)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload.size();
    if (!random_request_id(&frame.request_id)) return false;
    const fastfs_request_id request_id = frame.request_id;
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, payload.data(), payload.size()) ||
        !read_all(pipe, &frame, sizeof(frame)) ||
        frame.message_type != message_type ||
        (frame.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        frame.payload_size != sizeof(*reply) ||
        !fastfs_ipc_frame_is_valid(
            &frame, sizeof(frame) + frame.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        !read_all(pipe, reply, sizeof(*reply)) ||
        !fastfs_service_persistent_mount_reply_is_valid(reply)) return false;
    const bool frame_error =
        (frame.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return frame_error == (reply->status != FASTFS_STATUS_OK);
}

bool transfer_capability_bytes(HANDLE pipe, void *buffer, size_t size,
                                bool write, ULONGLONG deadline);

uint32_t deadline_timeout(ULONGLONG deadline)
{
    const ULONGLONG now = GetTickCount64();
    return now >= deadline ? 0 : static_cast<uint32_t>(
        std::min<ULONGLONG>(deadline - now, MAXDWORD - 1));
}

bool transact_persistent_mount_operation_status(
    HANDLE pipe,
    const std::vector<uint8_t> &payload,
    fastfs_service_persistent_mount_operation_reply *reply,
    ULONGLONG deadline)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type =
        FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_STATUS;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload.size();
    if (!random_request_id(&frame.request_id)) return false;
    const fastfs_request_id request_id = frame.request_id;
    if (!transfer_capability_bytes(pipe, &frame, sizeof(frame), true, deadline) ||
        !transfer_capability_bytes(pipe, const_cast<uint8_t *>(payload.data()), payload.size(), true, deadline) ||
        !transfer_capability_bytes(pipe, &frame, sizeof(frame), false, deadline) ||
        frame.message_type !=
            FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_STATUS ||
        (frame.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE &&
         frame.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR)) ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        frame.payload_size != sizeof(*reply) ||
        !fastfs_ipc_frame_is_valid(
            &frame, sizeof(frame) + frame.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        !transfer_capability_bytes(pipe, reply, sizeof(*reply), false, deadline) ||
        !fastfs_service_persistent_mount_operation_reply_is_valid(reply))
        return false;
    const bool frame_error =
        (frame.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return frame_error == (reply->status != FASTFS_STATUS_OK);
}

bool transact_persistent_mount_operation_terminal(
    HANDLE pipe,
    const std::vector<uint8_t> &payload,
    fastfs_service_persistent_mount_operation_terminal_reply *reply,
    ULONGLONG deadline)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type =
        FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_TERMINAL;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload.size();
    if (!random_request_id(&frame.request_id)) return false;
    const fastfs_request_id request_id = frame.request_id;
    if (!transfer_capability_bytes(pipe, &frame, sizeof(frame), true, deadline) ||
        !transfer_capability_bytes(pipe, const_cast<uint8_t *>(payload.data()), payload.size(), true, deadline) ||
        !transfer_capability_bytes(pipe, &frame, sizeof(frame), false, deadline) ||
        frame.message_type !=
            FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_TERMINAL ||
        (frame.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE &&
         frame.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR)) ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        frame.payload_size != sizeof(*reply) ||
        !fastfs_ipc_frame_is_valid(
            &frame, sizeof(frame) + frame.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        !transfer_capability_bytes(pipe, reply, sizeof(*reply), false, deadline) ||
        !fastfs_service_persistent_mount_operation_terminal_reply_is_valid(reply))
        return false;
    const bool frame_error =
        (frame.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return frame_error == (reply->status != FASTFS_STATUS_OK);
}

bool transact_persistent_mount_operation_submit(
    HANDLE pipe,
    const std::vector<uint8_t> &payload,
    fastfs_service_persistent_mount_operation_reply *reply,
    ULONGLONG deadline)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type =
        FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_SUBMIT;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload.size();
    if (!random_request_id(&frame.request_id)) return false;
    const fastfs_request_id request_id = frame.request_id;
    if (!transfer_capability_bytes(pipe, &frame, sizeof(frame), true, deadline) ||
        !transfer_capability_bytes(pipe, const_cast<uint8_t *>(payload.data()), payload.size(), true, deadline) ||
        !transfer_capability_bytes(pipe, &frame, sizeof(frame), false, deadline) ||
        frame.message_type !=
            FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_SUBMIT ||
        (frame.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE &&
         frame.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR)) ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        frame.payload_size != sizeof(*reply) ||
        !fastfs_ipc_frame_is_valid(
            &frame, sizeof(frame) + frame.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        !transfer_capability_bytes(pipe, reply, sizeof(*reply), false, deadline) ||
        !fastfs_service_persistent_mount_operation_reply_is_valid(reply))
        return false;
    const bool frame_error =
        (frame.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return frame_error == (reply->status != FASTFS_STATUS_OK);
}

bool transact_persistent_mount_operation_cancel(
    HANDLE pipe,
    const std::vector<uint8_t> &payload,
    fastfs_service_persistent_mount_operation_reply *reply,
    ULONGLONG deadline)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type =
        FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_CANCEL;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload.size();
    if (!random_request_id(&frame.request_id)) return false;
    const fastfs_request_id request_id = frame.request_id;
    if (!transfer_capability_bytes(pipe, &frame, sizeof(frame), true, deadline) ||
        !transfer_capability_bytes(pipe, const_cast<uint8_t *>(payload.data()), payload.size(), true, deadline) ||
        !transfer_capability_bytes(pipe, &frame, sizeof(frame), false, deadline) ||
        frame.message_type !=
            FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_CANCEL ||
        (frame.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE &&
         frame.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR)) ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        frame.payload_size != sizeof(*reply) ||
        !fastfs_ipc_frame_is_valid(
            &frame, sizeof(frame) + frame.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        !transfer_capability_bytes(pipe, reply, sizeof(*reply), false, deadline) ||
        !fastfs_service_persistent_mount_operation_reply_is_valid(reply))
        return false;
    const bool frame_error =
        (frame.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return frame_error == (reply->status != FASTFS_STATUS_OK);
}

bool transact_persistent_mount_operation_remove(
    HANDLE pipe,
    const std::vector<uint8_t> &payload,
    fastfs_service_persistent_mount_operation_reply *reply,
    ULONGLONG deadline)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type =
        FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_REMOVE;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload.size();
    if (!random_request_id(&frame.request_id)) return false;
    const fastfs_request_id request_id = frame.request_id;
    if (!transfer_capability_bytes(pipe, &frame, sizeof(frame), true, deadline) ||
        !transfer_capability_bytes(pipe, const_cast<uint8_t *>(payload.data()), payload.size(), true, deadline) ||
        !transfer_capability_bytes(pipe, &frame, sizeof(frame), false, deadline) ||
        frame.message_type !=
            FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_REMOVE ||
        (frame.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE &&
         frame.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR)) ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        frame.payload_size != sizeof(*reply) ||
        !fastfs_ipc_frame_is_valid(
            &frame, sizeof(frame) + frame.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        !transfer_capability_bytes(pipe, reply, sizeof(*reply), false, deadline) ||
        !fastfs_service_persistent_mount_operation_reply_is_valid(reply))
        return false;
    const bool frame_error =
        (frame.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return frame_error == (reply->status != FASTFS_STATUS_OK);
}

bool valid_manager_registration(const ManagerRegistrationLease &registration)
{
    return registration.valid && registration.service_epoch != 0 &&
        fastfs_runtime_id_is_valid(&registration.manager_id) &&
        !fastfs_runtime_id_is_zero(&registration.manager_id) &&
        fastfs_runtime_id_is_valid(&registration.registration_token) &&
        !fastfs_runtime_id_is_zero(&registration.registration_token);
}

bool transfer_capability_bytes(HANDLE pipe, void *buffer, size_t size,
                                bool write, ULONGLONG deadline)
{
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t offset = 0;
    while (offset < size) {
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            CloseHandle(event);
            SetLastError(ERROR_TIMEOUT);
            return false;
        }
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        ResetEvent(event);
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        const BOOL started = write
            ? WriteFile(pipe, bytes + offset, requested, nullptr, &overlapped)
            : ReadFile(pipe, bytes + offset, requested, nullptr, &overlapped);
        DWORD failure = started ? ERROR_SUCCESS : GetLastError();
        if (!started && failure == ERROR_IO_PENDING) {
            const DWORD remaining = static_cast<DWORD>(
                std::min<ULONGLONG>(deadline - now, MAXDWORD - 1));
            const DWORD waited = WaitForSingleObject(event, remaining);
            if (waited != WAIT_OBJECT_0) {
                failure = waited == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
                // 必须收完取消，才能释放 OVERLAPPED/event/buffer。
                CancelIoEx(pipe, &overlapped);
                DWORD ignored = 0;
                GetOverlappedResult(pipe, &overlapped, &ignored, TRUE);
                CloseHandle(event);
                SetLastError(failure);
                return false;
            }
            failure = ERROR_SUCCESS;
        }
        DWORD transferred = 0;
        if (failure == ERROR_SUCCESS &&
            !GetOverlappedResult(pipe, &overlapped, &transferred, FALSE))
            failure = GetLastError();
        if (failure != ERROR_SUCCESS || transferred == 0) {
            CloseHandle(event);
            SetLastError(failure == ERROR_SUCCESS ? ERROR_BROKEN_PIPE : failure);
            return false;
        }
        offset += transferred;
    }
    CloseHandle(event);
    return true;
}

bool require_persistent_operation_capability(
    const std::wstring &pipe_name, uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *operation_reply,
    fastfs_status_t *status, std::string *error)
{
    fastfs_service_reply service_reply{};
    fastfs_status_t query_status = FASTFS_STATUS_INTERNAL;
    if (!query_service_capabilities_with_service(
            pipe_name, timeout_ms, &service_reply, &query_status, error)) {
        operation_reply->status = query_status;
        if (status != nullptr) *status = query_status;
        return false;
    }
    if (!fastfs_capabilities_satisfy(
            service_reply.capabilities,
            FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1, nullptr)) {
        operation_reply->status = FASTFS_STATUS_UNSUPPORTED;
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   "Service does not advertise persistent mount operations",
                   status, error);
        return false;
    }
    if (service_reply.service_state != FASTFS_SERVICE_STATE_RUNNING) {
        operation_reply->status = FASTFS_STATUS_BUSY;
        set_result(FASTFS_STATUS_BUSY, "Service is not running", status, error);
        return false;
    }
    return true;
}

template <typename ReplyT, typename ValidFn>
bool transact_bound_frame(HANDLE pipe,
                          uint32_t message_type,
                          const std::vector<uint8_t> &payload,
                          ReplyT *reply,
                          ValidFn validator,
                          ULONGLONG deadline)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) {
        return false;
    }
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload.size();
    if (!random_request_id(&frame.request_id)) return false;
    const fastfs_request_id request_id = frame.request_id;
    if (!transfer_capability_bytes(pipe, &frame, sizeof(frame), true, deadline) ||
        !transfer_capability_bytes(pipe, const_cast<uint8_t *>(payload.data()),
                                   payload.size(), true, deadline) ||
        !transfer_capability_bytes(pipe, &frame, sizeof(frame), false, deadline) ||
        frame.message_type != message_type ||
        (frame.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE &&
         frame.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR)) ||
        !fastfs_runtime_id_equal(&request_id, &frame.request_id) ||
        frame.payload_size != sizeof(*reply) ||
        !fastfs_ipc_frame_is_valid(
            &frame, sizeof(frame) + frame.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        !transfer_capability_bytes(pipe, reply, sizeof(*reply), false, deadline) ||
        !validator(reply)) {
        return false;
    }
    const bool frame_error = (frame.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return frame_error == (reply->status != FASTFS_STATUS_OK);
}

bool require_bound_capabilities(const std::wstring &pipe_name,
                                uint32_t timeout_ms,
                                fastfs_runtime_capabilities_t required_caps,
                                fastfs_status_t *reply_status,
                                fastfs_status_t *status,
                                std::string *error)
{
    fastfs_service_reply service_reply{};
    fastfs_status_t query_status = FASTFS_STATUS_INTERNAL;
    if (!query_service_capabilities_with_service(
            pipe_name, timeout_ms, &service_reply, &query_status, error)) {
        if (reply_status != nullptr) *reply_status = query_status;
        if (status != nullptr) *status = query_status;
        return false;
    }
    if ((service_reply.capabilities & required_caps) != required_caps) {
        if (reply_status != nullptr) *reply_status = FASTFS_STATUS_UNSUPPORTED;
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   "Service does not advertise required bound carrier capabilities",
                   status, error);
        return false;
    }
    if (service_reply.service_state != FASTFS_SERVICE_STATE_RUNNING) {
        if (reply_status != nullptr) *reply_status = FASTFS_STATUS_BUSY;
        set_result(FASTFS_STATUS_BUSY, "Service is not running", status, error);
        return false;
    }
    return true;
}

template <typename ReplyT, typename InitFn, typename ValidFn>
bool execute_bound_ref_request(const std::wstring &service_pipe_name,
                               const ManagerRegistrationLease &registration,
                               const BoundOperationRef &ref,
                               uint32_t message_type,
                               uint32_t timeout_ms,
                               ReplyT *reply,
                               InitFn init_fn,
                               ValidFn valid_fn,
                               fastfs_status_t *status,
                               std::string *error)
{
    if (reply != nullptr) init_fn(reply);
    if (reply == nullptr || !valid_manager_registration(registration) ||
        service_pipe_name.empty() || timeout_ms == 0 ||
        !fastfs_request_key_is_valid(&ref.request_key) ||
        !fastfs_runtime_id_is_valid(&ref.mount_id) ||
        fastfs_runtime_id_is_zero(&ref.mount_id) ||
        fastfs_bound_wire_digest_is_zero(ref.intent_digest) ||
        fastfs_bound_wire_digest_is_zero(ref.target_definition_digest) ||
        fastfs_bound_wire_digest_is_zero(ref.binding_digest)) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid bound mount operation ref input", status, error);
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    if (!require_bound_capabilities(
            service_pipe_name, deadline_timeout(deadline),
            FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
                FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1,
            &reply->status, status, error)) {
        return false;
    }

    fastfs_service_bound_mount_operation_ref_request request;
    fastfs_service_bound_mount_operation_ref_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.request_key = ref.request_key;
    request.mount_id = ref.mount_id;
    std::memcpy(request.intent_digest, ref.intent_digest, 32);
    std::memcpy(request.target_definition_digest, ref.target_definition_digest, 32);
    std::memcpy(request.binding_digest, ref.binding_digest, 32);
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, deadline_timeout(deadline), &pipe,
                                   FILE_FLAG_OVERLAPPED)) {
        reply->status = FASTFS_STATUS_IO;
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable", status, error);
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    const bool exchanged = transact_bound_frame(
        pipe, message_type, payload, reply, valid_fn, deadline);
    const DWORD exchange_error = exchanged ? ERROR_SUCCESS : GetLastError();
    CloseHandle(pipe);
    if (!exchanged) {
        init_fn(reply);
        reply->status = exchange_error == ERROR_TIMEOUT || exchange_error == ERROR_BROKEN_PIPE
            ? FASTFS_STATUS_IO : FASTFS_STATUS_PROTOCOL;
        set_result(reply->status, "bound mount operation reply wire invalid", status, error);
        return false;
    }
    if (reply->status != FASTFS_STATUS_OK) {
        set_result(reply->status, "Service rejected bound mount operation request",
                   status, error);
        return false;
    }
    if (!fastfs_request_key_equal(&reply->request_key, &ref.request_key) ||
        !fastfs_runtime_id_equal(&reply->mount_id, &ref.mount_id) ||
        std::memcmp(reply->intent_digest, ref.intent_digest, 32) != 0 ||
        std::memcmp(reply->target_definition_digest, ref.target_definition_digest, 32) != 0 ||
        std::memcmp(reply->binding_digest, ref.binding_digest, 32) != 0) {
        init_fn(reply);
        reply->status = FASTFS_STATUS_PROTOCOL;
        set_result(FASTFS_STATUS_PROTOCOL,
                   "bound mount operation reply identity/digest mismatch",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

} // namespace

bool query_service_capabilities_with_service(
    const std::wstring &service_pipe_name, uint32_t timeout_ms,
    fastfs_service_reply *reply, fastfs_status_t *status, std::string *error)
{
    if (reply != nullptr) *reply = fastfs_service_reply{};
    if (reply == nullptr || service_pipe_name.empty() || timeout_ms == 0) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid Service capability query", status, error);
        return false;
    }
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    while (GetTickCount64() < deadline) {
        pipe = CreateFileW(service_pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            nullptr);
        if (pipe != INVALID_HANDLE_VALUE) break;
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY) break;
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) break;
        Sleep(static_cast<DWORD>(std::min<ULONGLONG>(25, deadline - now)));
    }
    if (pipe == INVALID_HANDLE_VALUE) {
        set_result(FASTFS_STATUS_IO, "Service capability pipe unavailable",
                   status, error);
        return false;
    }
    fastfs_ipc_frame_header request{};
    fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = 0;
    fastfs_ipc_frame_header response{};
    fastfs_service_reply decoded{};
    bool io_ok = random_request_id(&request.request_id) &&
        transfer_capability_bytes(pipe, &request, sizeof(request), true, deadline) &&
        transfer_capability_bytes(pipe, &response, sizeof(response), false, deadline);
    const bool header_ok = io_ok &&
        fastfs_ipc_frame_is_valid(&response, sizeof(response) + sizeof(decoded),
                                   FASTFS_SERVICE_MAX_PAYLOAD) &&
        response.header_size == sizeof(response) &&
        response.payload_size == sizeof(decoded) &&
        response.message_type == request.message_type &&
        fastfs_runtime_id_equal(&request.request_id, &response.request_id) &&
        (response.flags == FASTFS_IPC_FRAME_FLAG_RESPONSE ||
         response.flags == (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR));
    if (header_ok)
        io_ok = transfer_capability_bytes(pipe, &decoded, sizeof(decoded), false, deadline);
    CloseHandle(pipe);
    if (!io_ok) {
        set_result(FASTFS_STATUS_IO, "Service capability query I/O failed", status, error);
        return false;
    }
    if (!header_ok || !fastfs_service_reply_is_valid(&decoded) ||
        decoded.reserved != 0 ||
        ((response.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0) !=
            (decoded.status != FASTFS_STATUS_OK)) {
        set_result(FASTFS_STATUS_PROTOCOL, "Service capability reply invalid", status, error);
        return false;
    }
    *reply = decoded;
    set_result(decoded.status,
               decoded.status == FASTFS_STATUS_OK ? "" : "Service rejected capability query",
               status, error);
    return decoded.status == FASTFS_STATUS_OK;
}

ManagerRegistrationLease::ManagerRegistrationLease()
{
    fastfs_runtime_id_init(&manager_id);
    fastfs_runtime_id_init(&registration_token);
}

bool register_manager_with_service(const std::wstring &service_pipe_name,
                                   const fastfs_manager_id &manager_id,
                                   uint32_t timeout_ms,
                                   ManagerRegistrationLease *out,
                                   fastfs_status_t *status,
                                   std::string *error)
{
    if (out == nullptr || !fastfs_runtime_id_is_valid(&manager_id) ||
        fastfs_runtime_id_is_zero(&manager_id) || service_pipe_name.empty() ||
        timeout_ms == 0) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid Manager registration input", status, error);
        return false;
    }
    *out = ManagerRegistrationLease{};
    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, timeout_ms, &pipe)) {
        set_result(FASTFS_STATUS_IO,
                   "FastFS Service pipe unavailable", status, error);
        return false;
    }

    fastfs_service_registration_request begin;
    fastfs_service_registration_request_init(&begin);
    begin.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    begin.client_id = manager_id;
    fastfs_service_registration_reply challenge;
    fastfs_service_registration_reply_init(&challenge);
    bool ok = transact(pipe,
                       FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER,
                       begin,
                       &challenge);
    if (!ok) {
        CloseHandle(pipe);
        set_result(FASTFS_STATUS_PROTOCOL,
                   "Manager registration challenge wire invalid", status, error);
        return false;
    }
    if (challenge.status != FASTFS_STATUS_OK ||
        challenge.role != FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER ||
        challenge.service_epoch == 0 ||
        !fastfs_runtime_id_equal(&challenge.client_id, &manager_id) ||
        fastfs_runtime_id_is_zero(&challenge.challenge) ||
        !fastfs_runtime_id_is_zero(&challenge.registration_token)) {
        const fastfs_status_t result = challenge.status == FASTFS_STATUS_OK
            ? FASTFS_STATUS_ACCESS_DENIED : challenge.status;
        CloseHandle(pipe);
        set_result(result,
                   "Manager registration challenge rejected", status, error);
        return false;
    }

    fastfs_service_registration_request complete;
    fastfs_service_registration_request_init(&complete);
    complete.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    complete.client_id = manager_id;
    complete.service_epoch = challenge.service_epoch;
    complete.challenge = challenge.challenge;
    fastfs_service_registration_reply lease;
    fastfs_service_registration_reply_init(&lease);
    ok = transact(pipe,
                  FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
                  complete,
                  &lease);
    CloseHandle(pipe);
    if (!ok) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "Manager registration lease wire invalid", status, error);
        return false;
    }
    if (lease.status != FASTFS_STATUS_OK ||
        lease.role != FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER ||
        lease.service_epoch != challenge.service_epoch ||
        !fastfs_runtime_id_equal(&lease.client_id, &manager_id) ||
        fastfs_runtime_id_is_zero(&lease.registration_token) ||
        !fastfs_runtime_id_is_zero(&lease.challenge)) {
        const fastfs_status_t result = lease.status == FASTFS_STATUS_OK
            ? FASTFS_STATUS_ACCESS_DENIED : lease.status;
        set_result(result,
                   "Manager registration lease rejected", status, error);
        return false;
    }
    out->manager_id = manager_id;
    out->service_epoch = lease.service_epoch;
    out->registration_token = lease.registration_token;
    out->valid = true;
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool import_raw_source_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    HANDLE caller_impersonation_token,
    const std::wstring &source_path,
    uint32_t timeout_ms,
    fastfs_runtime_id *cache_domain_id,
    std::vector<uint8_t> *encoded_descriptor,
    fastfs_status_t *status,
    std::string *error)
{
    if (cache_domain_id != nullptr) fastfs_runtime_id_init(cache_domain_id);
    if (encoded_descriptor != nullptr) encoded_descriptor->clear();
    std::string source_utf8;
    if (!registration.valid || registration.service_epoch == 0 ||
        !fastfs_runtime_id_is_valid(&registration.manager_id) ||
        fastfs_runtime_id_is_zero(&registration.manager_id) ||
        !fastfs_runtime_id_is_valid(&registration.registration_token) ||
        fastfs_runtime_id_is_zero(&registration.registration_token) ||
        !valid_caller_token(caller_impersonation_token) ||
        service_pipe_name.empty() || timeout_ms == 0 ||
        cache_domain_id == nullptr || encoded_descriptor == nullptr ||
        !wide_path_to_utf8(source_path, &source_utf8)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid Manager source import input", status, error);
        return false;
    }

    HANDLE prior_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior_token)) {
        CloseHandle(prior_token);
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "source import cannot replace a thread identity", status, error);
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN ||
        !ImpersonateLoggedOnUser(caller_impersonation_token)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "cannot impersonate Manager pipe caller", status, error);
        return false;
    }

    HANDLE pipe = INVALID_HANDLE_VALUE;
    bool succeeded = false;
    fastfs_status_t result_status = FASTFS_STATUS_IO;
    std::string diagnostic;
    if (!connect_pipe_with_timeout(service_pipe_name, timeout_ms, &pipe)) {
        diagnostic = "FastFS Service import pipe unavailable";
    } else {
        fastfs_service_store_import_raw_request request;
        fastfs_service_store_import_raw_request_init(&request);
        request.manager_id = registration.manager_id;
        request.service_epoch = registration.service_epoch;
        request.registration_token = registration.registration_token;
        request.source_path.offset = sizeof(request);
        request.source_path.size = source_utf8.size();
        std::vector<uint8_t> request_payload;
        std::vector<uint8_t> reply_payload;
        bool payload_ready = false;
        try {
            request_payload.resize(sizeof(request) + source_utf8.size());
            std::memcpy(request_payload.data(), &request, sizeof(request));
            std::memcpy(request_payload.data() + sizeof(request),
                        source_utf8.data(), source_utf8.size());
            payload_ready = true;
        } catch (...) {
            result_status = FASTFS_STATUS_OUT_OF_MEMORY;
            diagnostic = "cannot allocate bounded import request";
        }
        if (payload_ready && transact_import_raw(
                pipe, request, request_payload, &reply_payload)) {
            if (reply_payload.size() <
                sizeof(fastfs_service_store_import_raw_reply)) {
                result_status = FASTFS_STATUS_PROTOCOL;
                diagnostic = "Service import reply is truncated";
            } else {
                fastfs_service_store_import_raw_reply reply;
                std::memcpy(&reply, reply_payload.data(), sizeof(reply));
                if (!fastfs_service_store_import_raw_reply_is_valid(
                        &reply, reply_payload.size()) ||
                    (reply.status == FASTFS_STATUS_OK &&
                     (reply.descriptor.offset != sizeof(reply) ||
                      reply.descriptor.size !=
                          reply_payload.size() - sizeof(reply)))) {
                    result_status = FASTFS_STATUS_PROTOCOL;
                    diagnostic = "Service import reply is invalid";
                } else if (reply.status != FASTFS_STATUS_OK) {
                    result_status = reply.status;
                    diagnostic = "Service rejected caller-authorized source import";
                } else {
                    const uint8_t *bytes = fastfs_wire_span_data(
                        reply_payload.data(), reply_payload.size(),
                        &reply.descriptor);
                    if (bytes == nullptr) {
                        result_status = FASTFS_STATUS_PROTOCOL;
                        diagnostic = "Service import descriptor span is invalid";
                    } else {
                        try {
                            encoded_descriptor->assign(
                                bytes, bytes + reply.descriptor.size);
                            *cache_domain_id = reply.cache_domain_id;
                            result_status = FASTFS_STATUS_OK;
                            succeeded = true;
                        } catch (...) {
                            result_status = FASTFS_STATUS_OUT_OF_MEMORY;
                            diagnostic = "cannot retain imported descriptor";
                        }
                    }
                }
            }
        } else if (payload_ready) {
            result_status = FASTFS_STATUS_PROTOCOL;
            diagnostic = "Service import wire failed";
        }
        CloseHandle(pipe);
    }

    if (RevertToSelf() == FALSE) std::terminate();
    if (!succeeded) {
        fastfs_runtime_id_init(cache_domain_id);
        encoded_descriptor->clear();
    }
    set_result(result_status, diagnostic.c_str(), status, error);
    return succeeded;
}

bool put_persistent_mount_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const std::vector<uint8_t> &encoded_definition,
    uint64_t expected_revision,
    uint32_t timeout_ms,
    uint64_t *published_revision,
    fastfs_status_t *status,
    std::string *error)
{
    if (published_revision != nullptr) *published_revision = 0;
    if (!valid_manager_registration(registration) || service_pipe_name.empty() ||
        timeout_ms == 0 || encoded_definition.empty() ||
        encoded_definition.size() > UINT64_C(128) * UINT64_C(1024) ||
        expected_revision == std::numeric_limits<uint64_t>::max() ||
        published_revision == nullptr) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid persistent mount PUT input", status, error);
        return false;
    }
    fastfs_service_persistent_mount_put_request request;
    fastfs_service_persistent_mount_put_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.expected_revision = expected_revision;
    request.definition.offset = sizeof(request);
    request.definition.size = encoded_definition.size();
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + encoded_definition.size());
    } catch (...) {
        set_result(FASTFS_STATUS_OUT_OF_MEMORY,
                   "cannot allocate persistent mount PUT frame", status, error);
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request), encoded_definition.data(),
                encoded_definition.size());

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, timeout_ms, &pipe)) {
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable",
                   status, error);
        return false;
    }
    fastfs_service_persistent_mount_reply reply;
    fastfs_service_persistent_mount_reply_init(&reply);
    const bool exchanged = transact_persistent_mount(
        pipe, FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_PUT, payload, &reply);
    CloseHandle(pipe);
    if (!exchanged) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "persistent mount PUT reply wire invalid", status, error);
        return false;
    }
    if (reply.status != FASTFS_STATUS_OK) {
        set_result(reply.status, "Service rejected persistent mount PUT",
                   status, error);
        return false;
    }
    if (reply.revision != expected_revision + 1) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "persistent mount PUT revision mismatch", status, error);
        return false;
    }
    *published_revision = reply.revision;
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool submit_persistent_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &encoded_definition,
    uint64_t expected_catalog_revision,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    if (reply != nullptr)
        fastfs_service_persistent_mount_operation_reply_init(reply);
    if (reply == nullptr || !valid_manager_registration(registration) ||
        service_pipe_name.empty() || timeout_ms == 0 ||
        !fastfs_request_key_is_valid(&request_key) ||
        encoded_definition.empty() ||
        encoded_definition.size() >
            FASTFS_SERVICE_PERSISTENT_MOUNT_DEFINITION_MAX_BYTES ||
        expected_catalog_revision == std::numeric_limits<uint64_t>::max()) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid persistent mount operation SUBMIT input",
                   status, error);
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    if (!require_persistent_operation_capability(
            service_pipe_name, deadline_timeout(deadline), reply, status, error)) return false;
    fastfs_service_persistent_mount_operation_submit_request request;
    fastfs_service_persistent_mount_operation_submit_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.request_key = request_key;
    request.expected_catalog_revision = expected_catalog_revision;
    request.definition.offset = sizeof(request);
    request.definition.size = encoded_definition.size();
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + encoded_definition.size());
    } catch (...) {
        reply->status = FASTFS_STATUS_OUT_OF_MEMORY;
        set_result(FASTFS_STATUS_OUT_OF_MEMORY,
                   "cannot allocate persistent operation SUBMIT frame",
                   status, error);
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request), encoded_definition.data(),
                encoded_definition.size());

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, deadline_timeout(deadline), &pipe,
                                   FILE_FLAG_OVERLAPPED)) {
        reply->status = FASTFS_STATUS_IO;
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable",
                   status, error);
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    const bool exchanged = transact_persistent_mount_operation_submit(
        pipe, payload, reply, deadline);
    const DWORD exchange_error = exchanged ? ERROR_SUCCESS : GetLastError();
    CloseHandle(pipe);
    if (!exchanged) {
        fastfs_service_persistent_mount_operation_reply_init(reply);
        reply->status = exchange_error == ERROR_TIMEOUT || exchange_error == ERROR_BROKEN_PIPE
            ? FASTFS_STATUS_IO : FASTFS_STATUS_PROTOCOL;
        set_result(reply->status,
                   "persistent mount operation SUBMIT reply wire invalid",
                   status, error);
        return false;
    }
    if (reply->status != FASTFS_STATUS_OK) {
        set_result(reply->status,
                   "Service rejected persistent mount operation SUBMIT",
                   status, error);
        return false;
    }
    if (!fastfs_request_key_equal(&reply->request_key, &request_key) ||
        !fastfs_runtime_id_is_valid(&reply->mount_id) ||
        fastfs_runtime_id_is_zero(&reply->mount_id)) {
        fastfs_service_persistent_mount_operation_reply_init(reply);
        reply->status = FASTFS_STATUS_PROTOCOL;
        set_result(FASTFS_STATUS_PROTOCOL,
                   "persistent operation SUBMIT identity mismatch",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool remove_persistent_mount_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_mount_id &mount_id,
    uint64_t expected_revision,
    uint32_t timeout_ms,
    fastfs_status_t *status,
    std::string *error)
{
    if (!valid_manager_registration(registration) || service_pipe_name.empty() ||
        timeout_ms == 0 || !fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id) || expected_revision == 0) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid persistent mount REMOVE input", status, error);
        return false;
    }
    fastfs_service_persistent_mount_remove_request request;
    fastfs_service_persistent_mount_remove_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.mount_id = mount_id;
    request.expected_revision = expected_revision;
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, timeout_ms, &pipe)) {
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable",
                   status, error);
        return false;
    }
    fastfs_service_persistent_mount_reply reply;
    fastfs_service_persistent_mount_reply_init(&reply);
    const bool exchanged = transact_persistent_mount(
        pipe, FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_REMOVE,
        payload, &reply);
    CloseHandle(pipe);
    if (!exchanged) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "persistent mount REMOVE reply wire invalid", status, error);
        return false;
    }
    if (reply.status != FASTFS_STATUS_OK) {
        set_result(reply.status, "Service rejected persistent mount REMOVE",
                   status, error);
        return false;
    }
    if (!fastfs_runtime_id_equal(&reply.mount_id, &mount_id) ||
        reply.revision != expected_revision) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "persistent mount REMOVE reply identity mismatch",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool query_persistent_mount_operation_status_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    if (reply != nullptr)
        fastfs_service_persistent_mount_operation_reply_init(reply);
    if (reply == nullptr || !valid_manager_registration(registration) ||
        service_pipe_name.empty() || timeout_ms == 0 ||
        !fastfs_request_key_is_valid(&request_key)) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid persistent mount operation STATUS input",
                   status, error);
        return false;
    }
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    if (!require_persistent_operation_capability(
            service_pipe_name, deadline_timeout(deadline), reply, status, error)) return false;
    fastfs_service_persistent_mount_operation_status_request request;
    fastfs_service_persistent_mount_operation_status_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.request_key = request_key;
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, deadline_timeout(deadline), &pipe,
                                   FILE_FLAG_OVERLAPPED)) {
        reply->status = FASTFS_STATUS_IO;
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable",
                   status, error);
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    const bool exchanged =
        transact_persistent_mount_operation_status(pipe, payload, reply, deadline);
    const DWORD exchange_error = exchanged ? ERROR_SUCCESS : GetLastError();
    CloseHandle(pipe);
    if (!exchanged) {
        fastfs_service_persistent_mount_operation_reply_init(reply);
        reply->status = exchange_error == ERROR_TIMEOUT || exchange_error == ERROR_BROKEN_PIPE
            ? FASTFS_STATUS_IO : FASTFS_STATUS_PROTOCOL;
        set_result(reply->status,
                   "persistent mount operation STATUS reply wire invalid",
                   status, error);
        return false;
    }
    if (reply->status != FASTFS_STATUS_OK) {
        set_result(reply->status,
                   "Service rejected persistent mount operation STATUS",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool query_persistent_mount_operation_terminal_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_terminal_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    if (reply != nullptr)
        fastfs_service_persistent_mount_operation_terminal_reply_init(reply);
    if (reply == nullptr || !valid_manager_registration(registration) ||
        service_pipe_name.empty() || timeout_ms == 0 ||
        !fastfs_request_key_is_valid(&request_key)) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid persistent mount operation terminal input",
                   status, error);
        return false;
    }
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    fastfs_service_reply service_reply{};
    fastfs_status_t query_status = FASTFS_STATUS_INTERNAL;
    if (!query_service_capabilities_with_service(
            service_pipe_name, deadline_timeout(deadline), &service_reply,
            &query_status, error)) {
        reply->status = query_status;
        if (status != nullptr) *status = query_status;
        return false;
    }
    if (!fastfs_capabilities_satisfy(
            service_reply.capabilities,
            FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1,
            nullptr)) {
        reply->status = FASTFS_STATUS_UNSUPPORTED;
        set_result(FASTFS_STATUS_UNSUPPORTED,
                   "Service does not advertise the terminal state projection",
                   status, error);
        return false;
    }
    if (service_reply.service_state != FASTFS_SERVICE_STATE_RUNNING) {
        reply->status = FASTFS_STATUS_BUSY;
        set_result(FASTFS_STATUS_BUSY, "Service is not running", status, error);
        return false;
    }
    fastfs_service_persistent_mount_operation_terminal_request request;
    fastfs_service_persistent_mount_operation_terminal_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.request_key = request_key;
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, deadline_timeout(deadline),
                                   &pipe, FILE_FLAG_OVERLAPPED)) {
        reply->status = FASTFS_STATUS_IO;
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable",
                   status, error);
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    const bool exchanged = transact_persistent_mount_operation_terminal(
        pipe, payload, reply, deadline);
    const DWORD exchange_error = exchanged ? ERROR_SUCCESS : GetLastError();
    CloseHandle(pipe);
    if (!exchanged) {
        fastfs_service_persistent_mount_operation_terminal_reply_init(reply);
        reply->status = exchange_error == ERROR_TIMEOUT ||
                                exchange_error == ERROR_BROKEN_PIPE
            ? FASTFS_STATUS_IO : FASTFS_STATUS_PROTOCOL;
        set_result(reply->status,
                   "persistent mount operation terminal reply wire invalid",
                   status, error);
        return false;
    }
    if (reply->status != FASTFS_STATUS_OK) {
        set_result(reply->status,
                   "Service rejected the terminal state projection",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool cancel_persistent_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    if (reply != nullptr)
        fastfs_service_persistent_mount_operation_reply_init(reply);
    if (reply == nullptr || !valid_manager_registration(registration) ||
        service_pipe_name.empty() || timeout_ms == 0 ||
        !fastfs_request_key_is_valid(&request_key)) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid persistent mount operation CANCEL input",
                   status, error);
        return false;
    }
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    if (!require_persistent_operation_capability(
            service_pipe_name, deadline_timeout(deadline), reply, status, error)) return false;
    fastfs_service_persistent_mount_operation_cancel_request request;
    fastfs_service_persistent_mount_operation_cancel_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.request_key = request_key;
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, deadline_timeout(deadline), &pipe,
                                   FILE_FLAG_OVERLAPPED)) {
        reply->status = FASTFS_STATUS_IO;
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable",
                   status, error);
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    const bool exchanged =
        transact_persistent_mount_operation_cancel(pipe, payload, reply, deadline);
    const DWORD exchange_error = exchanged ? ERROR_SUCCESS : GetLastError();
    CloseHandle(pipe);
    if (!exchanged) {
        fastfs_service_persistent_mount_operation_reply_init(reply);
        reply->status = exchange_error == ERROR_TIMEOUT || exchange_error == ERROR_BROKEN_PIPE
            ? FASTFS_STATUS_IO : FASTFS_STATUS_PROTOCOL;
        set_result(reply->status,
                   "persistent mount operation CANCEL reply wire invalid",
                   status, error);
        return false;
    }
    if (reply->status != FASTFS_STATUS_OK) {
        set_result(reply->status,
                   "Service rejected persistent mount operation CANCEL",
                   status, error);
        return false;
    }
    if (reply->operation_state !=
            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED ||
        !fastfs_request_key_equal(&reply->request_key, &request_key)) {
        fastfs_service_persistent_mount_operation_reply_init(reply);
        reply->status = FASTFS_STATUS_PROTOCOL;
        set_result(FASTFS_STATUS_PROTOCOL,
                   "persistent mount operation CANCEL identity/state mismatch",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool remove_persistent_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    uint32_t timeout_ms,
    fastfs_service_persistent_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    if (reply != nullptr)
        fastfs_service_persistent_mount_operation_reply_init(reply);
    if (reply == nullptr || !valid_manager_registration(registration) ||
        service_pipe_name.empty() || timeout_ms == 0 ||
        !fastfs_request_key_is_valid(&request_key)) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid persistent mount operation REMOVE input",
                   status, error);
        return false;
    }
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    if (!require_persistent_operation_capability(
            service_pipe_name, deadline_timeout(deadline), reply, status, error)) return false;
    fastfs_service_persistent_mount_operation_remove_request request;
    fastfs_service_persistent_mount_operation_remove_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.request_key = request_key;
    std::vector<uint8_t> payload(sizeof(request));
    std::memcpy(payload.data(), &request, sizeof(request));

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, deadline_timeout(deadline), &pipe,
                                   FILE_FLAG_OVERLAPPED)) {
        reply->status = FASTFS_STATUS_IO;
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable",
                   status, error);
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    const bool exchanged =
        transact_persistent_mount_operation_remove(pipe, payload, reply, deadline);
    const DWORD exchange_error = exchanged ? ERROR_SUCCESS : GetLastError();
    CloseHandle(pipe);
    if (!exchanged) {
        fastfs_service_persistent_mount_operation_reply_init(reply);
        reply->status = exchange_error == ERROR_TIMEOUT || exchange_error == ERROR_BROKEN_PIPE
            ? FASTFS_STATUS_IO : FASTFS_STATUS_PROTOCOL;
        set_result(reply->status,
                   "persistent mount operation REMOVE reply wire invalid",
                   status, error);
        return false;
    }
    if (reply->status != FASTFS_STATUS_OK) {
        set_result(reply->status,
                   "Service rejected persistent mount operation REMOVE",
                   status, error);
        return false;
    }
    if (!fastfs_request_key_equal(&reply->request_key, &request_key)) {
        fastfs_service_persistent_mount_operation_reply_init(reply);
        reply->status = FASTFS_STATUS_PROTOCOL;
        set_result(FASTFS_STATUS_PROTOCOL,
                   "persistent mount operation REMOVE identity mismatch",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool submit_bound_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &encoded_bound_definition,
    uint64_t expected_catalog_revision,
    uint32_t requested_roles,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    if (reply != nullptr)
        fastfs_service_bound_mount_operation_reply_init(reply);
    if (reply == nullptr || !valid_manager_registration(registration) ||
        service_pipe_name.empty() || timeout_ms == 0 ||
        !fastfs_request_key_is_valid(&request_key) ||
        encoded_bound_definition.empty() ||
        encoded_bound_definition.size() >
            FASTFS_SERVICE_PERSISTENT_MOUNT_DEFINITION_MAX_BYTES ||
        expected_catalog_revision == std::numeric_limits<uint64_t>::max() ||
        requested_roles == 0) {
        if (reply != nullptr) reply->status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "invalid bound mount operation SUBMIT input",
                   status, error);
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    if (!require_bound_capabilities(
            service_pipe_name, deadline_timeout(deadline),
            FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1,
            &reply->status, status, error)) {
        return false;
    }

    fastfs_service_bound_mount_operation_submit_request request;
    fastfs_service_bound_mount_operation_submit_request_init(&request);
    request.manager_id = registration.manager_id;
    request.service_epoch = registration.service_epoch;
    request.registration_token = registration.registration_token;
    request.request_key = request_key;
    request.expected_catalog_revision = expected_catalog_revision;
    request.requested_roles = requested_roles;
    request.definition.offset = sizeof(request);
    request.definition.size = encoded_bound_definition.size();
    std::vector<uint8_t> payload;
    try {
        payload.resize(sizeof(request) + encoded_bound_definition.size());
    } catch (...) {
        reply->status = FASTFS_STATUS_OUT_OF_MEMORY;
        set_result(FASTFS_STATUS_OUT_OF_MEMORY,
                   "cannot allocate bound operation SUBMIT frame",
                   status, error);
        return false;
    }
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + sizeof(request),
                encoded_bound_definition.data(),
                encoded_bound_definition.size());

    HANDLE pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(service_pipe_name, deadline_timeout(deadline), &pipe,
                                   FILE_FLAG_OVERLAPPED)) {
        reply->status = FASTFS_STATUS_IO;
        set_result(FASTFS_STATUS_IO, "FastFS Service pipe unavailable", status, error);
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    const bool exchanged = transact_bound_frame(
        pipe,
        FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
        payload,
        reply,
        fastfs_service_bound_mount_operation_reply_is_valid,
        deadline);
    const DWORD exchange_error = exchanged ? ERROR_SUCCESS : GetLastError();
    CloseHandle(pipe);
    if (!exchanged) {
        fastfs_service_bound_mount_operation_reply_init(reply);
        reply->status = exchange_error == ERROR_TIMEOUT || exchange_error == ERROR_BROKEN_PIPE
            ? FASTFS_STATUS_IO : FASTFS_STATUS_PROTOCOL;
        set_result(reply->status, "bound mount operation SUBMIT reply wire invalid",
                   status, error);
        return false;
    }
    if (reply->status != FASTFS_STATUS_OK) {
        set_result(reply->status, "Service rejected bound mount operation SUBMIT",
                   status, error);
        return false;
    }
    if (!fastfs_request_key_equal(&reply->request_key, &request_key) ||
        !fastfs_runtime_id_is_valid(&reply->mount_id) ||
        fastfs_runtime_id_is_zero(&reply->mount_id) ||
        fastfs_bound_wire_digest_is_zero(reply->intent_digest) ||
        fastfs_bound_wire_digest_is_zero(reply->target_definition_digest)) {
        fastfs_service_bound_mount_operation_reply_init(reply);
        reply->status = FASTFS_STATUS_PROTOCOL;
        set_result(FASTFS_STATUS_PROTOCOL,
                   "bound operation SUBMIT identity mismatch",
                   status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool query_bound_mount_operation_status_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const BoundOperationRef &ref,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_lifecycle_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    return execute_bound_ref_request(
        service_pipe_name,
        registration,
        ref,
        FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS,
        timeout_ms,
        reply,
        fastfs_service_bound_mount_operation_lifecycle_reply_init,
        fastfs_service_bound_mount_operation_lifecycle_reply_is_valid,
        status,
        error);
}

bool cancel_bound_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const BoundOperationRef &ref,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_lifecycle_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    if (!execute_bound_ref_request(
            service_pipe_name,
            registration,
            ref,
            FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL,
            timeout_ms,
            reply,
            fastfs_service_bound_mount_operation_lifecycle_reply_init,
            fastfs_service_bound_mount_operation_lifecycle_reply_is_valid,
            status,
            error)) {
        return false;
    }
    if (reply->operation_state != FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED) {
        fastfs_service_bound_mount_operation_lifecycle_reply_init(reply);
        reply->status = FASTFS_STATUS_PROTOCOL;
        set_result(FASTFS_STATUS_PROTOCOL,
                   "bound operation CANCEL state mismatch", status, error);
        return false;
    }
    return true;
}

bool remove_bound_mount_operation_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const BoundOperationRef &ref,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_lifecycle_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    return execute_bound_ref_request(
        service_pipe_name,
        registration,
        ref,
        FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE,
        timeout_ms,
        reply,
        fastfs_service_bound_mount_operation_lifecycle_reply_init,
        fastfs_service_bound_mount_operation_lifecycle_reply_is_valid,
        status,
        error);
}

bool query_bound_mount_operation_terminal_with_service(
    const std::wstring &service_pipe_name,
    const ManagerRegistrationLease &registration,
    const BoundOperationRef &ref,
    uint32_t timeout_ms,
    fastfs_service_bound_mount_operation_terminal_reply *reply,
    fastfs_status_t *status,
    std::string *error)
{
    return execute_bound_ref_request(
        service_pipe_name,
        registration,
        ref,
        FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL,
        timeout_ms,
        reply,
        fastfs_service_bound_mount_operation_terminal_reply_init,
        fastfs_service_bound_mount_operation_terminal_reply_is_valid,
        status,
        error);
}

} // namespace fastfs::manager
