#include "mount_worker.h"

#include "../security/dokany_crash_guard.h"
#include "../security/trusted_driver_dll.h"
#include "../security/mount_policy.h"
#include "../security/volume_mount_reparse.h"
#include "../contracts/mount_directory_identity.h"
#include "../service/service_protocol.h"
#include "normal_process_command.h"
#include "bound_mount_plan_codec.h"
#include "bound_worker_activation_gate.h"
#include "../service/carrier_user_facts_protocol.h"
#include "../service/service_peer_capture.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cerrno>
#include <cwctype>
#include <cstring>
#include <limits>
#include <memory>
#include <thread>
#include <utility>
#include <vector>

namespace fastfs::worker {
namespace {

void set_result(fastfs_status_t status,
                const char *message,
                fastfs_status_t *out_status,
                std::string *error)
{
    if (out_status != nullptr) *out_status = status;
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool write_all(HANDLE handle, const void *data, size_t size)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) {
        return false;
    }
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(handle,
                      bytes + offset,
                      requested,
                      &written,
                      nullptr) == FALSE ||
            written == 0) {
            return false;
        }
        offset += written;
    }
    return true;
}

bool read_all(HANDLE handle, void *data, size_t size)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) {
        return false;
    }
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(handle,
                     bytes + offset,
                     requested,
                     &received,
                     nullptr) == FALSE ||
            received == 0) {
            return false;
        }
        offset += received;
    }
    return true;
}

bool is_control_pipe_disconnected(DWORD error)
{
    return error == ERROR_BROKEN_PIPE ||
           error == ERROR_PIPE_NOT_CONNECTED ||
           error == ERROR_NO_DATA ||
           error == ERROR_HANDLE_EOF;
}

bool random_runtime_id(fastfs_runtime_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    if (BCryptGenRandom(nullptr,
                        out->bytes,
                        static_cast<ULONG>(sizeof(out->bytes)),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return false;
    }
    return !fastfs_runtime_id_is_zero(out);
}

bool descriptor_reference_from_snapshot(
    const fastfs::view_generation::SnapshotDescriptor &descriptor,
    fastfs_worker_descriptor_ref *out)
{
    if (out == nullptr) return false;
    fastfs_worker_descriptor_ref_init(out);
    out->descriptor_schema_version = descriptor.schema_version;
    out->provenance_schema_version = descriptor.provenance.schema_version;
    out->source_generation = descriptor.provenance.source_generation;
    out->view_id = descriptor.view_id;
    out->generation_id = descriptor.generation_id;
    out->snapshot_id = descriptor.snapshot_id;
    out->entry_count = descriptor.entry_count;
    out->payload_size = descriptor.payload_size;
    out->source_digest.algorithm = FASTFS_DIGEST_SHA256;
    out->source_digest.length = 32;
    std::memcpy(out->source_digest.bytes,
                descriptor.provenance.source_digest.data(), 32);
    out->backend_digest.algorithm = FASTFS_DIGEST_SHA256;
    out->backend_digest.length = 32;
    std::memcpy(out->backend_digest.bytes,
                descriptor.provenance.backend_digest.data(), 32);
    out->layer_digest.algorithm = FASTFS_DIGEST_SHA256;
    out->layer_digest.length = 32;
    std::memcpy(out->layer_digest.bytes,
                descriptor.provenance.layer_digest.data(), 32);
    out->policy_digest.algorithm = FASTFS_DIGEST_SHA256;
    out->policy_digest.length = 32;
    std::memcpy(out->policy_digest.bytes,
                descriptor.provenance.policy_digest.data(), 32);
    out->manifest_digest.algorithm = FASTFS_DIGEST_SHA256;
    out->manifest_digest.length = 32;
    std::memcpy(out->manifest_digest.bytes,
                descriptor.manifest_digest.data(), 32);
    out->artifact_digest.algorithm = FASTFS_DIGEST_SHA256;
    out->artifact_digest.length = 32;
    std::memcpy(out->artifact_digest.bytes,
                descriptor.artifact_digest.data(), 32);
    return fastfs_worker_descriptor_ref_is_valid(out);
}

bool validate_source_for_start(const MountWorkerPlan &plan,
                               fastfs_status_t *status,
                               std::string *error)
{
    std::wstring source;
    std::wstring mount_point;
    std::wstring upper;
    if ((!plan.shared_base_section && !path_is_safe(plan.source, &source)) ||
        !path_is_safe(plan.mount_point, &mount_point) ||
        (!plan.upper_path.empty() && !path_is_safe(plan.upper_path, &upper))) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "plan path is not a safe absolute Windows path",
                   status,
                   error);
        return false;
    }

    if (!plan.shared_base_section) {
        const DWORD source_attributes = GetFileAttributesW(source.c_str());
        if (source_attributes == INVALID_FILE_ATTRIBUTES) {
            set_result(FASTFS_STATUS_NOT_FOUND,
                       "source does not exist",
                       status,
                       error);
            return false;
        }
        if ((source_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
            (plan.flags & FASTFS_MOUNT_FLAG_ALLOW_REPARSE_LOWER) == 0) {
            const auto &policy = fastfs::security::mount_audit_policy();
            if (policy.reparse == fastfs::security::ReparsePolicy::kFail) {
                set_result(FASTFS_STATUS_ACCESS_DENIED,
                           "source reparse point requires explicit opt-in",
                           status,
                           error);
                return false;
            }
            // warn/ignore：不阻断，但留下可观察告警（共享基区不适用本分支）。
            fastfs::security::report_policy_event(policy.reparse,
                "mount source root is a reparse point; continuing without the "
                "explicit ALLOW_REPARSE_LOWER opt-in (source is not a shared base section)");
        }
    }

    const DWORD mount_attributes = GetFileAttributesW(mount_point.c_str());
    if (mount_attributes != INVALID_FILE_ATTRIBUTES &&
        (mount_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "mount point is an existing file",
                   status,
                   error);
        return false;
    }

    if ((plan.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0) {
        const DWORD upper_attributes = GetFileAttributesW(upper.c_str());
        if (upper_attributes == INVALID_FILE_ATTRIBUTES ||
            (upper_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (upper_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            set_result(FASTFS_STATUS_ACCESS_DENIED,
                       "COW upper must be an existing non-reparse directory",
                       status,
                       error);
            return false;
        }
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

bool worker_run_text_fields_are_valid(
    const fastfs_worker_run_request &request,
    const std::vector<uint8_t> &payload)
{
    const fastfs_wire_span *const spans[] = {
        &request.executable_path,
        &request.working_directory,
        &request.argument_blob,
    };
    for (const fastfs_wire_span *span : spans) {
        if (span == nullptr || span->size == 0) continue;
        const uint8_t *const data = fastfs_wire_span_data(
            payload.data(), payload.size(), span);
        if (data == nullptr ||
            span->size > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
            return false;
        }
        for (uint64_t index = 0; index != span->size; ++index) {
            if (data[index] == 0) return false;
        }
        if (MultiByteToWideChar(
                CP_UTF8,
                MB_ERR_INVALID_CHARS,
                reinterpret_cast<const char *>(data),
                static_cast<int>(span->size),
                nullptr,
                0) <= 0) {
            return false;
        }
    }
    return true;
}

bool make_request_id(fastfs_runtime_id *out)
{
    return random_runtime_id(out);
}

bool send_frame_with_request_id_unlocked(
    HANDLE pipe,
    uint32_t message_type,
    uint32_t flags,
    const fastfs_runtime_id *request_id,
    const void *payload,
    size_t payload_size)
{
    if (request_id == nullptr ||
        !fastfs_runtime_id_is_valid(request_id) ||
        payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT) return false;
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = flags;
    header.payload_size = payload_size;
    header.request_id = *request_id;
    if (!write_all(pipe, &header, sizeof(header)) ||
        !write_all(pipe, payload, payload_size)) {
        return false;
    }
    return true;
}

bool send_frame_unlocked(HANDLE pipe,
                         uint32_t message_type,
                         uint32_t flags,
                         const void *payload,
                         size_t payload_size)
{
    if (payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT) return false;
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = flags;
    header.payload_size = payload_size;
    if (!make_request_id(&header.request_id) ||
        !write_all(pipe, &header, sizeof(header)) ||
        !write_all(pipe, payload, payload_size)) {
        return false;
    }
    return true;
}

bool read_frame(HANDLE pipe,
                fastfs_ipc_frame_header *header,
                std::vector<uint8_t> *payload)
{
    if (header == nullptr || payload == nullptr ||
        !read_all(pipe, header, sizeof(*header)) ||
        header->header_size != sizeof(*header) ||
        header->payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT ||
        !fastfs_ipc_frame_is_valid(header,
                                   sizeof(*header) + header->payload_size,
                                   FASTFS_IPC_MAX_PAYLOAD_DEFAULT)) {
        return false;
    }
    try {
        payload->assign(static_cast<size_t>(header->payload_size), 0);
    } catch (...) {
        return false;
    }
    return read_all(pipe, payload->data(), payload->size());
}

bool connect_pipe_with_timeout(const std::wstring &name,
                               DWORD flags,
                               uint32_t timeout_ms,
                               HANDLE *out)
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
                                  flags,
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
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY) {
            return false;
        }
        if (detail == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 50);
        if (GetTickCount64() >= deadline) return false;
        Sleep(25);
    }
}

bool read_service_reply(HANDLE pipe,
                        uint32_t expected_message,
                        const fastfs_runtime_id &request_id,
                        fastfs_service_registration_reply *reply)
{
    if (reply == nullptr) return false;
    fastfs_ipc_frame_header response;
    std::vector<uint8_t> payload;
    if (!read_frame(pipe, &response, &payload) ||
        response.message_type != expected_message ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&response.request_id, &request_id) ||
        payload.size() != sizeof(*reply)) {
        return false;
    }
    std::memcpy(reply, payload.data(), sizeof(*reply));
    return fastfs_service_registration_reply_is_valid(reply);
}

bool read_generation_lease_reply(
    HANDLE pipe,
    uint32_t expected_message,
    const fastfs_runtime_id &request_id,
    fastfs_service_generation_lease_reply *reply)
{
    if (reply == nullptr) return false;
    fastfs_ipc_frame_header response;
    std::vector<uint8_t> payload;
    if (!read_frame(pipe, &response, &payload) ||
        response.message_type != expected_message ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&response.request_id, &request_id) ||
        payload.size() != sizeof(*reply)) {
        return false;
    }
    std::memcpy(reply, payload.data(), sizeof(*reply));
    return fastfs_service_generation_lease_reply_is_valid(reply);
}

bool read_budget_reservation_reply(
    HANDLE pipe,
    uint32_t expected_message,
    const fastfs_runtime_id &request_id,
    fastfs_service_budget_reservation_reply *reply)
{
    if (reply == nullptr) return false;
    fastfs_ipc_frame_header response;
    std::vector<uint8_t> payload;
    if (!read_frame(pipe, &response, &payload) ||
        response.message_type != expected_message ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&response.request_id, &request_id) ||
        payload.size() != sizeof(*reply)) {
        return false;
    }
    std::memcpy(reply, payload.data(), sizeof(*reply));
    return fastfs_service_budget_reservation_reply_is_valid(reply);
}

bool read_budget_ack_reply(HANDLE pipe,
                           uint32_t expected_message,
                           const fastfs_runtime_id &request_id,
                           fastfs_service_budget_ack_reply *reply)
{
    if (reply == nullptr) return false;
    fastfs_ipc_frame_header response;
    std::vector<uint8_t> payload;
    if (!read_frame(pipe, &response, &payload) ||
        response.message_type != expected_message ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&response.request_id, &request_id) ||
        payload.size() != sizeof(*reply)) {
        return false;
    }
    std::memcpy(reply, payload.data(), sizeof(*reply));
    return fastfs_service_budget_ack_reply_is_valid(reply);
}

bool transact_registration_payload(HANDLE pipe,
                                   uint32_t message_type,
                                   const void *payload,
                                   size_t payload_size,
                                   fastfs_service_registration_reply *reply)
{
    if (reply == nullptr || payload == nullptr ||
        payload_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload_size;
    if (!make_request_id(&frame.request_id) ||
        !write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, payload, payload_size)) {
        return false;
    }
    return read_service_reply(pipe, message_type, frame.request_id, reply);
}

bool transact_generation_payload(
    HANDLE pipe,
    uint32_t message_type,
    const void *payload,
    size_t payload_size,
    fastfs_service_generation_lease_reply *reply)
{
    if (reply == nullptr || payload == nullptr ||
        payload_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload_size;
    if (!make_request_id(&frame.request_id) ||
        !write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, payload, payload_size)) {
        return false;
    }
    return read_generation_lease_reply(
        pipe, message_type, frame.request_id, reply);
}

bool transact_budget_reservation_payload(
    HANDLE pipe,
    uint32_t message_type,
    const void *payload,
    size_t payload_size,
    fastfs_service_budget_reservation_reply *reply)
{
    if (reply == nullptr || payload == nullptr ||
        payload_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload_size;
    if (!make_request_id(&frame.request_id) ||
        !write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, payload, payload_size)) {
        return false;
    }
    return read_budget_reservation_reply(
        pipe, message_type, frame.request_id, reply);
}

bool transact_budget_ack_payload(
    HANDLE pipe,
    uint32_t message_type,
    const void *payload,
    size_t payload_size,
    fastfs_service_budget_ack_reply *reply)
{
    if (reply == nullptr || payload == nullptr ||
        payload_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = payload_size;
    if (!make_request_id(&frame.request_id) ||
        !write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, payload, payload_size)) {
        return false;
    }
    return read_budget_ack_reply(
        pipe, message_type, frame.request_id, reply);
}

bool transact_registration(HANDLE pipe,
                           uint32_t message_type,
                           const fastfs_service_registration_request &request,
                           fastfs_service_registration_reply *reply)
{
    return transact_registration_payload(pipe,
                                         message_type,
                                         &request,
                                         sizeof(request),
                                         reply);
}

bool transact_worker_reconnect_registration(
    HANDLE pipe,
    const fastfs_service_worker_reconnect_request &request,
    fastfs_service_registration_reply *reply)
{
    return transact_registration_payload(
        pipe,
        FASTFS_SERVICE_MESSAGE_RECONNECT_WORKER,
        &request,
        sizeof(request),
        reply);
}

bool valid_pipe_name(const std::wstring &name,
                     const wchar_t *prefix)
{
    return !name.empty() && name.size() < 256 &&
           name.rfind(prefix, 0) == 0;
}

uint64_t current_unix_ms()
{
    FILETIME file_time{};
    GetSystemTimeAsFileTime(&file_time);
    ULARGE_INTEGER value{};
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    constexpr uint64_t k_windows_epoch_ms = UINT64_C(11644473600000);
    const uint64_t milliseconds = value.QuadPart / UINT64_C(10000);
    return milliseconds > k_windows_epoch_ms
        ? milliseconds - k_windows_epoch_ms
        : 0;
}

uint64_t current_process_creation_time()
{
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel{};
    FILETIME user{};
    if (GetProcessTimes(GetCurrentProcess(),
                        &creation,
                        &exit_time,
                        &kernel,
                        &user) == FALSE) {
        return 0;
    }
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    return value.QuadPart;
}

} // namespace

struct MountWorkerHost::BoundWorkerState final {
    bool active = false;
    BoundMountWorkerPlan bound_plan;
    std::vector<uint8_t> canonical_plan_bytes;
    std::unique_ptr<BoundWorkerActivationGate> gate;
};

MountWorkerHost::MountWorkerHost()
{
    fastfs_runtime_id_init(&registration_.worker_id);
    fastfs_runtime_id_init(&registration_.registration_token);
    fastfs_runtime_id_init(&process_runtime_id_);
    budget_reservation_.clear();
}

MountWorkerHost::~MountWorkerHost()
{
    stop_mount();
    close_handles();
}

const char *MountWorkerHost::frontend_name() const noexcept
{
    return frontend_ ? frontend_->name() : "";
}

void MountWorkerHost::clear_registration()
{
    release_generation_authority();
    registration_.service_epoch = 0;
    registration_.generation_fencing_revision = 0;
    fastfs_runtime_id_init(&registration_.registration_token);
    fastfs_runtime_id_init(&registration_.generation_lease_id);
    registration_.generation_lease_valid = false;
    registration_.valid = false;
    if (fastfs_runtime_id_is_valid(&plan_.worker_id)) {
        registration_.worker_id = plan_.worker_id;
    }
}

bool MountWorkerHost::acquire_generation_authority(fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_BUSY;
    if (!view_identity_.valid) {
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    }
    if (!registration_.valid || config_.service_pipe_name.empty()) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    fastfs_service_generation_acquire_request request;
    fastfs_service_generation_acquire_request_init(&request);
    request.client_id = plan_.worker_id;
    request.mount_id = plan_.mount_id;
    request.view_id = view_identity_.view_id;
    request.generation_id = view_identity_.generation_id;
    request.service_epoch = registration_.service_epoch;
    request.registration_token = registration_.registration_token;
    std::memcpy(request.artifact_digest,
                view_identity_.descriptor.artifact_digest.bytes,
                sizeof(request.artifact_digest));
    if (!fastfs_service_generation_acquire_request_is_valid(&request)) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    HANDLE service_pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(config_.service_pipe_name,
                                   SECURITY_SQOS_PRESENT |
                                       SECURITY_IMPERSONATION,
                                   config_.connect_timeout_ms,
                                   &service_pipe)) {
        if (status != nullptr) *status = FASTFS_STATUS_BUSY;
        return false;
    }
    fastfs_service_generation_lease_reply reply;
    fastfs_service_generation_lease_reply_init(&reply);
    const bool exchanged = transact_generation_payload(
        service_pipe,
        FASTFS_SERVICE_MESSAGE_ACQUIRE_GENERATION,
        &request,
        sizeof(request),
        &reply);
    CloseHandle(service_pipe);
    if (!exchanged || reply.status != FASTFS_STATUS_OK ||
        !fastfs_service_generation_lease_reply_is_valid(&reply) ||
        reply.service_epoch != registration_.service_epoch ||
        reply.fencing_revision == 0 ||
        !fastfs_runtime_id_equal(&reply.client_id, &plan_.worker_id) ||
        !fastfs_runtime_id_equal(&reply.mount_id, &plan_.mount_id) ||
        !fastfs_runtime_id_equal(&reply.view_id, &view_identity_.view_id) ||
        !fastfs_runtime_id_equal(&reply.generation_id,
                                 &view_identity_.generation_id) ||
        fastfs_runtime_id_is_zero(&reply.generation_lease_id)) {
        if (status != nullptr) {
            *status = exchanged && reply.status != FASTFS_STATUS_OK
                ? reply.status
                : FASTFS_STATUS_ACCESS_DENIED;
        }
        return false;
    }
    registration_.generation_lease_id = reply.generation_lease_id;
    registration_.generation_fencing_revision = reply.fencing_revision;
    registration_.generation_lease_valid = true;
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

void MountWorkerHost::release_generation_authority() noexcept
{
    if (!registration_.generation_lease_valid) return;
    fastfs_service_generation_release_request request;
    fastfs_service_generation_release_request_init(&request);
    request.client_id = registration_.worker_id;
    request.mount_id = plan_.mount_id;
    request.view_id = view_identity_.valid
        ? view_identity_.view_id : plan_.view_id;
    request.generation_id = view_identity_.valid
        ? view_identity_.generation_id : plan_.generation_id;
    request.service_epoch = registration_.service_epoch;
    request.fencing_revision = registration_.generation_fencing_revision;
    request.registration_token = registration_.registration_token;
    request.generation_lease_id = registration_.generation_lease_id;
    if (fastfs_service_generation_release_request_is_valid(&request)) {
        HANDLE service_pipe = INVALID_HANDLE_VALUE;
        if (connect_pipe_with_timeout(config_.service_pipe_name,
                                      SECURITY_SQOS_PRESENT |
                                          SECURITY_IMPERSONATION,
                                      config_.connect_timeout_ms,
                                      &service_pipe)) {
            fastfs_service_generation_lease_reply reply;
            fastfs_service_generation_lease_reply_init(&reply);
            (void)transact_generation_payload(
                service_pipe,
                FASTFS_SERVICE_MESSAGE_RELEASE_GENERATION,
                &request,
                sizeof(request),
                &reply);
            CloseHandle(service_pipe);
        }
    }
    fastfs_runtime_id_init(&registration_.generation_lease_id);
    registration_.generation_lease_valid = false;
}

bool MountWorkerHost::reserve_budget(
    const fastfs_worker_descriptor_ref &descriptor,
    fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_BUSY;
    if (plan_.requested_budget_bytes == 0) {
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    }
    if (!registration_.valid || !fastfs_worker_descriptor_ref_is_valid(
                                    &descriptor)) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    const uint64_t now = current_unix_ms();
    constexpr uint64_t k_budget_lease_ms = UINT64_C(5) * UINT64_C(60) *
                                           UINT64_C(1000);
    if (now == 0 || now > UINT64_MAX - k_budget_lease_ms) {
        if (status != nullptr) *status = FASTFS_STATUS_IO;
        return false;
    }

    fastfs_service_budget_reserve_request request;
    fastfs_service_budget_reserve_request_init(&request);
    request.identity.client_id = registration_.worker_id;
    request.identity.service_epoch = registration_.service_epoch;
    request.identity.registration_token = registration_.registration_token;
    request.request_key = plan_.request_key;
    /* 预算申请由 Worker 执行；保留 manager request_id 作为稳定操作键，
     * 但将 client_id 收敛到实际 participant，避免 Manager 代替 Worker
     * 成为 reservation owner。 */
    request.request_key.client_id = registration_.worker_id;
    request.build_key.struct_size = static_cast<uint32_t>(
        sizeof(request.build_key));
    request.build_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    request.build_key.source_digest = descriptor.source_digest;
    request.build_key.source_kind = static_cast<uint32_t>(backend_plan_.backend) +
                                    UINT32_C(1);
    request.build_key.decoder_schema = 1;
    request.build_key.logical_size = descriptor.payload_size;
    request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    request.requested_bytes = plan_.requested_budget_bytes;
    request.lease_deadline_unix_ms = now + k_budget_lease_ms;
    if (!fastfs_service_budget_reserve_request_is_valid(&request)) {
        if (status != nullptr) *status = FASTFS_STATUS_INVALID_ARGUMENT;
        return false;
    }

    HANDLE service_pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(config_.service_pipe_name,
                                   SECURITY_SQOS_PRESENT |
                                       SECURITY_IMPERSONATION,
                                   config_.connect_timeout_ms,
                                   &service_pipe)) {
        if (status != nullptr) *status = FASTFS_STATUS_BUSY;
        return false;
    }
    fastfs_service_budget_reservation_reply reply;
    fastfs_service_budget_reservation_reply_init(&reply);
    const bool exchanged = transact_budget_reservation_payload(
        service_pipe,
        FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET,
        &request,
        sizeof(request),
        &reply);
    CloseHandle(service_pipe);
    if (!exchanged || reply.status != FASTFS_STATUS_OK ||
        !fastfs_runtime_id_equal(&reply.client_id,
                                 &registration_.worker_id) ||
        reply.service_epoch != registration_.service_epoch ||
        !fastfs_request_key_equal(&reply.request_key,
                                  &request.request_key) ||
        reply.category != FASTFS_BUDGET_CATEGORY_OBJECT ||
        reply.state != FASTFS_RESERVATION_GRANTED ||
        reply.granted_bytes == 0 ||
        !fastfs_runtime_id_equal(&reply.participant_id,
                                 &registration_.worker_id) ||
        !fastfs_runtime_id_is_valid(&reply.reservation_id) ||
        fastfs_runtime_id_is_zero(&reply.reservation_id) ||
        !fastfs_build_key_is_valid(&reply.build_key) ||
        reply.lease_deadline_unix_ms != request.lease_deadline_unix_ms) {
        if (status != nullptr) {
            *status = exchanged && reply.status != FASTFS_STATUS_OK
                ? reply.status
                : FASTFS_STATUS_ACCESS_DENIED;
        }
        return false;
    }
    budget_reservation_.reservation_id = reply.reservation_id;
    budget_reservation_.service_epoch = reply.service_epoch;
    budget_reservation_.request_key = request.request_key;
    budget_reservation_.build_key = request.build_key;
    budget_reservation_.requested_bytes = request.requested_bytes;
    budget_reservation_.reserved_bytes = reply.granted_bytes;
    budget_reservation_.committed_bytes = 0;
    budget_reservation_.lease_deadline_unix_ms =
        request.lease_deadline_unix_ms;
    budget_reservation_.valid = true;
    budget_reservation_.committed = false;
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

bool MountWorkerHost::commit_budget(fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_BUSY;
    if (!budget_reservation_.valid) {
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    }
    if (budget_reservation_.committed) {
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    }
    if (!registration_.valid ||
        registration_.service_epoch != budget_reservation_.service_epoch ||
        budget_reservation_.reserved_bytes == 0) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    fastfs_service_budget_reservation_request request;
    fastfs_service_budget_reservation_request_init(&request);
    request.identity.client_id = registration_.worker_id;
    request.identity.service_epoch = registration_.service_epoch;
    request.identity.registration_token = registration_.registration_token;
    request.reservation_id = budget_reservation_.reservation_id;
    request.committed_bytes = budget_reservation_.reserved_bytes;
    HANDLE service_pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(config_.service_pipe_name,
                                   SECURITY_SQOS_PRESENT |
                                       SECURITY_IMPERSONATION,
                                   config_.connect_timeout_ms,
                                   &service_pipe)) {
        if (status != nullptr) *status = FASTFS_STATUS_BUSY;
        return false;
    }
    fastfs_service_budget_reservation_reply reply;
    fastfs_service_budget_reservation_reply_init(&reply);
    const bool exchanged = transact_budget_reservation_payload(
        service_pipe,
        FASTFS_SERVICE_MESSAGE_COMMIT_BUDGET,
        &request,
        sizeof(request),
        &reply);
    CloseHandle(service_pipe);
    if (!exchanged || reply.status != FASTFS_STATUS_OK ||
        reply.service_epoch != registration_.service_epoch ||
        !fastfs_runtime_id_equal(&reply.client_id,
                                 &registration_.worker_id) ||
        !fastfs_runtime_id_equal(&reply.reservation_id,
                                 &budget_reservation_.reservation_id) ||
        reply.state != FASTFS_RESERVATION_COMMITTED ||
        reply.committed_bytes != budget_reservation_.reserved_bytes) {
        if (status != nullptr) {
            *status = exchanged && reply.status != FASTFS_STATUS_OK
                ? reply.status
                : FASTFS_STATUS_ACCESS_DENIED;
        }
        return false;
    }
    budget_reservation_.committed_bytes = reply.committed_bytes;
    budget_reservation_.committed = true;
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

bool MountWorkerHost::reconcile_budget(fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_BUSY;
    if (!budget_reservation_.valid) {
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    }
    if (!registration_.valid ||
        !fastfs_request_key_is_valid(&budget_reservation_.request_key) ||
        !fastfs_build_key_is_valid(&budget_reservation_.build_key) ||
        budget_reservation_.requested_bytes == 0 ||
        budget_reservation_.reserved_bytes == 0 ||
        budget_reservation_.reserved_bytes >
            budget_reservation_.requested_bytes ||
        budget_reservation_.committed_bytes >
            budget_reservation_.reserved_bytes ||
        budget_reservation_.lease_deadline_unix_ms == 0) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }
    fastfs_service_budget_reconcile_request request;
    fastfs_service_budget_reconcile_request_init(&request);
    request.identity.client_id = registration_.worker_id;
    request.identity.service_epoch = registration_.service_epoch;
    request.identity.registration_token = registration_.registration_token;
    request.reservation_id = budget_reservation_.reservation_id;
    request.request_key = budget_reservation_.request_key;
    request.build_key = budget_reservation_.build_key;
    request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    request.requested_bytes = budget_reservation_.requested_bytes;
    request.granted_bytes = budget_reservation_.reserved_bytes;
    request.committed_bytes = budget_reservation_.committed_bytes;
    request.lease_deadline_unix_ms =
        budget_reservation_.lease_deadline_unix_ms;
    if (!fastfs_service_budget_reconcile_request_is_valid(&request)) {
        if (status != nullptr) *status = FASTFS_STATUS_INVALID_ARGUMENT;
        return false;
    }
    HANDLE service_pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(config_.service_pipe_name,
                                   SECURITY_SQOS_PRESENT |
                                       SECURITY_IMPERSONATION,
                                   config_.connect_timeout_ms,
                                   &service_pipe)) {
        if (status != nullptr) *status = FASTFS_STATUS_BUSY;
        return false;
    }
    fastfs_service_budget_reservation_reply reply;
    fastfs_service_budget_reservation_reply_init(&reply);
    const bool exchanged = transact_budget_reservation_payload(
        service_pipe,
        FASTFS_SERVICE_MESSAGE_RECONCILE_BUDGET,
        &request,
        sizeof(request),
        &reply);
    CloseHandle(service_pipe);
    if (!exchanged || reply.status != FASTFS_STATUS_OK ||
        !fastfs_runtime_id_equal(&reply.client_id,
                                 &registration_.worker_id) ||
        reply.service_epoch != registration_.service_epoch ||
        !fastfs_runtime_id_equal(&reply.reservation_id,
                                 &budget_reservation_.reservation_id) ||
        !fastfs_request_key_equal(&reply.request_key,
                                  &budget_reservation_.request_key) ||
        reply.category != FASTFS_BUDGET_CATEGORY_OBJECT ||
        reply.recovery_pending != 0 ||
        (budget_reservation_.committed &&
         reply.state != FASTFS_RESERVATION_COMMITTED) ||
        (!budget_reservation_.committed &&
         reply.state != FASTFS_RESERVATION_GRANTED) ||
        reply.requested_bytes != budget_reservation_.requested_bytes ||
        reply.granted_bytes != budget_reservation_.reserved_bytes ||
        reply.committed_bytes != budget_reservation_.committed_bytes ||
        reply.lease_deadline_unix_ms !=
            budget_reservation_.lease_deadline_unix_ms ||
        std::memcmp(&reply.build_key,
                    &budget_reservation_.build_key,
                    sizeof(budget_reservation_.build_key)) != 0) {
        if (status != nullptr) {
            *status = exchanged && reply.status != FASTFS_STATUS_OK
                ? reply.status
                : FASTFS_STATUS_ACCESS_DENIED;
        }
        return false;
    }
    budget_reservation_.service_epoch = reply.service_epoch;
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

bool MountWorkerHost::report_budget_usage(fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_BUSY;
    if (!budget_reservation_.valid) {
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    }
    if (!budget_reservation_.committed || !registration_.valid ||
        registration_.service_epoch != budget_reservation_.service_epoch) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    fastfs_service_budget_usage_request request;
    fastfs_service_budget_usage_request_init(&request);
    request.identity.client_id = registration_.worker_id;
    request.identity.service_epoch = registration_.service_epoch;
    request.identity.registration_token = registration_.registration_token;
    request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    request.reserved_bytes = budget_reservation_.reserved_bytes;
    request.committed_bytes = budget_reservation_.committed_bytes;
    request.pinned_bytes = 0;
    if (!fastfs_service_budget_usage_request_is_valid(&request)) {
        if (status != nullptr) *status = FASTFS_STATUS_INVALID_ARGUMENT;
        return false;
    }
    HANDLE service_pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(config_.service_pipe_name,
                                   SECURITY_SQOS_PRESENT |
                                       SECURITY_IMPERSONATION,
                                   config_.connect_timeout_ms,
                                   &service_pipe)) {
        if (status != nullptr) *status = FASTFS_STATUS_BUSY;
        return false;
    }
    fastfs_service_budget_ack_reply reply;
    fastfs_service_budget_ack_reply_init(&reply);
    const bool exchanged = transact_budget_ack_payload(
        service_pipe,
        FASTFS_SERVICE_MESSAGE_REPORT_USAGE,
        &request,
        sizeof(request),
        &reply);
    CloseHandle(service_pipe);
    if (!exchanged || reply.status != FASTFS_STATUS_OK ||
        reply.service_epoch != registration_.service_epoch ||
        !fastfs_runtime_id_equal(&reply.client_id,
                                 &registration_.worker_id)) {
        if (status != nullptr) {
            *status = exchanged && reply.status != FASTFS_STATUS_OK
                ? reply.status
                : FASTFS_STATUS_ACCESS_DENIED;
        }
        return false;
    }
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

bool MountWorkerHost::abort_or_release_budget() noexcept
{
    if (!budget_reservation_.valid) return true;
    if (!registration_.valid || registration_.service_epoch !=
                                    budget_reservation_.service_epoch) {
        return false;
    }

    fastfs_service_budget_reservation_request request;
    fastfs_service_budget_reservation_request_init(&request);
    request.identity.client_id = registration_.worker_id;
    request.identity.service_epoch = registration_.service_epoch;
    request.identity.registration_token = registration_.registration_token;
    request.reservation_id = budget_reservation_.reservation_id;
    HANDLE service_pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(config_.service_pipe_name,
                                   SECURITY_SQOS_PRESENT |
                                       SECURITY_IMPERSONATION,
                                   config_.connect_timeout_ms,
                                   &service_pipe)) {
        return false;
    }

    fastfs_service_budget_reservation_reply reply;
    fastfs_service_budget_reservation_reply_init(&reply);
    const bool exchanged = transact_budget_reservation_payload(
        service_pipe,
        budget_reservation_.committed
            ? FASTFS_SERVICE_MESSAGE_RELEASE_BUDGET
            : FASTFS_SERVICE_MESSAGE_ABORT_BUDGET,
        &request,
        sizeof(request),
        &reply);
    CloseHandle(service_pipe);
    return clear_budget_reservation_after_exchange(
        budget_reservation_, exchanged, reply, registration_.worker_id,
        registration_.service_epoch);
}

void MountWorkerHost::close_handles()
{
    release_source_read_lock();
    std::lock_guard<std::mutex> lock(control_write_mutex_);
    if (control_pipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(control_pipe_);
        control_pipe_ = INVALID_HANDLE_VALUE;
    }
    if (job_pin_handle_ != nullptr && job_pin_handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(job_pin_handle_);
        job_pin_handle_ = nullptr;
    }
}

fastfs_status_t MountWorkerHost::status_from_errno(int value) noexcept
{
    switch (value) {
    case 0: return FASTFS_STATUS_OK;
    case EINVAL: return FASTFS_STATUS_INVALID_ARGUMENT;
    case ENOENT: return FASTFS_STATUS_NOT_FOUND;
    case EACCES:
    case EPERM: return FASTFS_STATUS_ACCESS_DENIED;
    case ENOTSUP:
    case EOPNOTSUPP: return FASTFS_STATUS_UNSUPPORTED;
    case ETIMEDOUT: return FASTFS_STATUS_BUSY;
    case ENOMEM: return FASTFS_STATUS_OUT_OF_MEMORY;
    default: return FASTFS_STATUS_IO;
    }
}

bool MountWorkerHost::stop_mount()
{
    bool cleanup_ok = true;
    stop_process_plane();
    release_generation_authority();
    /* Provider/lease 先于 Frontend 卸载释放，避免 source 的回调悬挂在
     * 已经开始销毁 lower/cache 的前端对象上。旧 .vgs 工件由 provider
     * 的 expected-descriptor 撤回逻辑保留，不在 Worker stop 中删除。 */
    (void)view_lease_.release();
    view_provider_.reset();
    view_identity_ = WorkerViewIdentity{};
    view_invalidation_epoch_ = 0;
    if (frontend_ != nullptr) {
        frontend_->stop();
    }
    if (frontend_thread_.joinable()) {
        frontend_thread_.join();
    }
    if (frontend_ != nullptr) {
        frontend_->unmount();
        frontend_.reset();
    }
    if (!dokan_active_session_file_.empty()) {
        fastfs::security::clear_dokan_active_session(
            std::filesystem::path(dokan_active_session_file_));
        dokan_active_session_file_.clear();
    }
    release_source_read_lock();
    frontend_mounted_ = false;
    frontend_ready_ = false;
    frontend_run_completed_ = false;
    /* Frontend/Backend/reader 先消亡，Worker section HANDLE 随后关闭；
     * Service CLOSE 和 owner UNPIN 必须严格位于这之后。 */
    shared_lower_backend_.reset();
    shared_section_ =
        fastfs::shared_content_store::ServiceStoreSectionResult{};

    if (shared_section_opened_) {
        fastfs_status_t close_status = FASTFS_STATUS_INTERNAL;
        bool closed = attach_shared_store_client() &&
            shared_store_client_->close_section(
                plan_.shared_view_id,
                plan_.shared_generation_id,
                &close_status,
                nullptr) && close_status == FASTFS_STATUS_OK;
        /* Lost reply is retried over a fresh pipe using the same authenticated
         * Worker registration. Service CLOSE is idempotent for this exact view. */
        if (!closed && attach_shared_store_client()) {
            close_status = FASTFS_STATUS_INTERNAL;
            closed = shared_store_client_->close_section(
                         plan_.shared_view_id,
                         plan_.shared_generation_id,
                         &close_status,
                         nullptr) && close_status == FASTFS_STATUS_OK;
        }
        if (closed) shared_section_opened_ = false;
        else cleanup_ok = false;
    }
    if (shared_pin_active_ && !shared_section_opened_) {
        fastfs_status_t unpin_status = FASTFS_STATUS_INTERNAL;
        bool unpinned = attach_shared_store_client() &&
            shared_store_client_->unpin_view(
                plan_.shared_view_id,
                shared_pin_proof_,
                &unpin_status,
                nullptr) && unpin_status == FASTFS_STATUS_OK;
        /* Lost UNPIN ACK is resolved only by replaying the stable owner proof;
         * the Service journal and store request key make this exact retry safe. */
        if (!unpinned && attach_shared_store_client()) {
            unpin_status = FASTFS_STATUS_INTERNAL;
            unpinned = shared_store_client_->unpin_view(
                           plan_.shared_view_id,
                           shared_pin_proof_,
                           &unpin_status,
                           nullptr) && unpin_status == FASTFS_STATUS_OK;
        }
        if (unpinned) shared_pin_active_ = false;
        else cleanup_ok = false;
    }
    shared_cleanup_complete_ = cleanup_ok && !shared_section_opened_ &&
                               !shared_pin_active_;
    if (shared_cleanup_complete_) {
        shared_store_client_.reset();
        shared_pin_proof_ =
            fastfs::shared_content_store::PinLease{};
        shared_object_descriptor_ =
            fastfs::shared_content_store::ObjectDescriptor{};
    } else {
        cleanup_ok = false;
    }
    /* Frontend/Backend 对象已经销毁后，才允许卸载其注册函数所在的 DLL。 */
    plugin_loader_.reset();
    backend_plan_ = BackendPlan{};
    /* 只有实际资源销毁后才释放已 committed 的预算；构建中途失败则
     * 由同一入口 abort 未完成 reservation。Service 失联时保留其
     * recovery 语义，不在 Worker 侧伪造 released。 */
    if (!abort_or_release_budget()) cleanup_ok = false;
    return cleanup_ok;
}

bool MountWorkerHost::attach_shared_store_client()
{
    if (!registration_.valid || !plan_.shared_base_section ||
        config_.service_pipe_name.empty()) {
        return false;
    }
    fastfs_service_store_identity identity;
    fastfs_service_store_identity_init(&identity);
    identity.client_id = plan_.worker_id;
    identity.service_epoch = registration_.service_epoch;
    identity.registration_token = registration_.registration_token;
    identity.cache_domain_id = plan_.shared_cache_domain_id;
    if (shared_store_client_ && shared_store_client_->is_open()) {
        if (shared_store_client_->refresh_worker_registration(
                identity, nullptr)) {
            return true;
        }
        /* 旧 pipe 可能仍有 HANDLE、但已是 broken pipe；丢弃后以当前
         * Worker registration 建立新 ServiceStoreClient。 */
        shared_store_client_.reset();
    }
    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.service_pipe_name = config_.service_pipe_name;
    options.client_id = plan_.worker_id;
    options.cache_domain_id = plan_.shared_cache_domain_id;
    options.timeout_ms = config_.connect_timeout_ms;
    fastfs_status_t attach_status = FASTFS_STATUS_INTERNAL;
    std::string ignored_error;
    shared_store_client_ =
        fastfs::shared_content_store::ServiceStoreClient::
            attach_worker_registration(
                options, identity, &attach_status, &ignored_error);
    return shared_store_client_ != nullptr &&
           attach_status == FASTFS_STATUS_OK;
}

bool MountWorkerHost::admit_shared_view_for_start(fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_INTERNAL;
    if (!plan_.shared_base_section) {
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    }
    const bool grant_id_zero =
        fastfs_runtime_id_is_zero(&plan_.shared_grant_id) != FALSE;
    if (grant_id_zero && plan_.shared_grant_revision == 0) {
        /* 旧 shared plan 没有 admission 引用，继续由既有 PIN_VIEW
         * Active gate 约束；新 Service-owned plan 必须带完整 pair。 */
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    }
    if (grant_id_zero || plan_.shared_grant_revision == 0 ||
        !fastfs_runtime_id_is_valid(&plan_.shared_grant_id)) {
        if (status != nullptr) *status = FASTFS_STATUS_INVALID_DATA;
        return false;
    }
    if (!attach_shared_store_client()) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    fastfs_machine_shared_prepare_reply reply;
    fastfs_machine_shared_prepare_reply_init(&reply);
    std::string error;
    if (!shared_store_client_->admit_machine_shared_view(
            plan_.request_key, plan_.shared_grant_id,
            plan_.shared_grant_revision, plan_.mount_id,
            plan_.shared_view_id, plan_.shared_generation_id, &reply,
            &error) || reply.status != FASTFS_STATUS_OK ||
        reply.grant_revision == 0 ||
        !fastfs_runtime_id_equal(&reply.grant_id, &plan_.shared_grant_id) ||
        !fastfs_runtime_id_equal(&reply.mount_id, &plan_.mount_id) ||
        !fastfs_runtime_id_equal(&reply.view_id, &plan_.shared_view_id) ||
        !fastfs_runtime_id_equal(&reply.generation_id,
                                 &plan_.shared_generation_id)) {
        if (status != nullptr) {
            *status = reply.status == FASTFS_STATUS_OK
                ? FASTFS_STATUS_ACCESS_DENIED : reply.status;
        }
        return false;
    }
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

bool MountWorkerHost::shared_attachment_ready_for_worker_ready() const noexcept
{
    if (!plan_.shared_base_section) return true;
    if (!registration_.valid || registration_.service_epoch == 0 ||
        !shared_store_client_ || !shared_store_client_->is_open() ||
        !shared_pin_active_ || !shared_pin_proof_.valid() ||
        shared_pin_proof_.state !=
            fastfs::shared_content_store::PinState::Active ||
        !shared_section_opened_ ||
        shared_section_.status != FASTFS_STATUS_OK ||
        shared_section_.section == nullptr ||
        shared_section_.section == INVALID_HANDLE_VALUE ||
        /* 同 PID 跨 Service epoch reconnect 保留旧 section HANDLE；当前
         * pin/client proof 仍须属于新 registration epoch。 */
        shared_section_.service_epoch == 0 ||
        shared_section_.descriptor != shared_object_descriptor_ ||
        shared_lower_backend_ == nullptr || !frontend_mounted_ ||
        !frontend_ready_ || frontend_run_completed_.load()) {
        return false;
    }

    const auto &identity = shared_store_client_->identity();
    return fastfs_runtime_id_equal(&identity.client_id,
                                   &plan_.worker_id) != FALSE &&
        fastfs_runtime_id_equal(&identity.registration_token,
                                &registration_.registration_token) != FALSE &&
        identity.service_epoch == registration_.service_epoch &&
        fastfs_runtime_id_equal(&identity.cache_domain_id,
                                &plan_.shared_cache_domain_id) != FALSE &&
        fastfs_runtime_id_equal(
            &shared_pin_proof_.request_key.client_id,
            &plan_.worker_id) != FALSE &&
        fastfs_runtime_id_equal(
            &shared_pin_proof_.request_key.request_id,
            &plan_.shared_pin_request_id) != FALSE &&
        fastfs_runtime_id_equal(&shared_pin_proof_.holder_id,
                                &plan_.mount_id) != FALSE &&
        fastfs_runtime_id_equal(&shared_pin_proof_.generation_id,
                                &plan_.shared_generation_id) != FALSE &&
        shared_pin_proof_.service_epoch == registration_.service_epoch &&
        shared_pin_proof_.descriptor == shared_object_descriptor_;
}

void MountWorkerHost::ensure_process_control_owner()
{
    if (registration_.service_epoch == 0) return;
    if (process_control_owner_ != nullptr &&
        process_control_owner_->has_record()) {
        return;
    }
    NormalProcessAdmissionConfig admission;
    admission.mount_id = plan_.mount_id;
    admission.worker_id = plan_.worker_id;
    admission.view_id = view_identity_.valid
        ? view_identity_.view_id : plan_.view_id;
    admission.generation_id = view_identity_.valid
        ? view_identity_.generation_id : plan_.generation_id;
    admission.service_epoch = registration_.service_epoch;
    admission.supported_capabilities = plan_.supported_capabilities;
    admission.process_plane_enabled =
        plan_.exposure_mode == FASTFS_EXPOSURE_NORMAL_MOUNT &&
        (plan_.supported_capabilities & FASTFS_RUNTIME_CAP_PROCESS_PLAN) != 0 &&
        view_identity_.valid &&
        fastfs_runtime_id_is_valid(&admission.view_id) &&
        fastfs_runtime_id_is_valid(&admission.generation_id) &&
        !fastfs_runtime_id_is_zero(&admission.view_id) &&
        !fastfs_runtime_id_is_zero(&admission.generation_id);
    process_control_owner_ =
        std::make_unique<NormalProcessControlOwner>(admission);
    process_owner_service_epoch_ = registration_.service_epoch;
}

bool MountWorkerHost::stop_process_plane()
{
    if (process_control_owner_ == nullptr ||
        !process_control_owner_->has_record()) {
        return true;
    }
    std::string error;
    if (!process_control_owner_->request_stop(
            NormalProcessStopReason::Stop, &error)) {
        return false;
    }
    const bool stopped = process_owner_.stop(3000, &error);
    const uint32_t terminal_state = stopped
        ? FASTFS_WORKER_RUN_STATE_STOPPED
        : FASTFS_WORKER_RUN_STATE_FAILED;
    if (!process_control_owner_->mark_terminal(terminal_state, &error)) {
        /* 已经记录终态时保持幂等；其他失败不伪造 STOPPED。 */
        return process_control_owner_->state() ==
                   NormalProcessControlState::Stopped ||
               process_control_owner_->state() ==
                   NormalProcessControlState::Failed;
    }
    return stopped;
}

void MountWorkerHost::release_source_read_lock() noexcept
{
    if (source_lock_handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(source_lock_handle_);
        source_lock_handle_ = INVALID_HANDLE_VALUE;
    }
}

void MountWorkerHost::acquire_source_read_lock(const std::wstring &raw_source) noexcept
{
    release_source_read_lock();
    if (raw_source.empty()) return;
    if (raw_source.find(L"://") != std::wstring::npos) return;
    std::wstring path = raw_source;
    const size_t hash_pos = path.find(L'#');
    if (hash_pos != std::wstring::npos) {
        path.resize(hash_pos);
    }
    if (path.empty()) return;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return;
    }
    // 持有只读共享锁（仅 FILE_SHARE_READ，禁用 FILE_SHARE_WRITE 与 FILE_SHARE_DELETE）：
    // 防止挂载期间源文件被原地覆写导致索引/缓存错乱，或被删除/移入回收站。
    HANDLE handle = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
        source_lock_handle_ = handle;
    }
}

bool MountWorkerHost::activate_mount(fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_INTERNAL;

    std::wstring source;
    std::wstring mount_point;
    std::wstring upper;
    if ((!plan_.shared_base_section &&
         !utf8_to_wide(plan_.source, &source)) ||
        !utf8_to_wide(plan_.mount_point, &mount_point) ||
        (!plan_.upper_path.empty() && !utf8_to_wide(plan_.upper_path, &upper))) {
        if (status != nullptr) *status = FASTFS_STATUS_INVALID_DATA;
        return false;
    }

    /*
     * FA06.11 6.1: reopen the mount point and compare the 128-bit
     * directory identity right before the frontend mount. A replaced
     * mount point, a reparse point or a mismatching identity refuses
     * the mount. Without an identity fact the Worker may only mount a
     * mount point that does not exist yet (the provider creates it);
     * "no identity" is never treated as "nothing to verify".
     */
    {
        std::string identity_error;
        if (!fastfs_mount_directory_identity_v1_is_absent(
                &plan_.directory_identity)) {
            if (!fastfs::contracts::verify_mount_directory_identity(
                    mount_point, plan_.directory_identity, &identity_error)) {
                if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
                return false;
            }
        } else {
            const DWORD attributes = GetFileAttributesW(mount_point.c_str());
            if (attributes != INVALID_FILE_ATTRIBUTES) {
                if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
                return false;
            }
        }
    }

    const std::wstring plugin_dir =
        fastfs::runtime::PluginLoader::executable_plugin_directory();
    if (plugin_dir.empty()) {
        if (status != nullptr) *status = FASTFS_STATUS_IO;
        return false;
    }

    std::string probe_error;
    if (plan_.shared_base_section) {
        backend_plan_ = BackendPlan{};
        backend_plan_.backend = BackendType::Dwarfs;
        backend_plan_.backend_name = "dwarfs";
        backend_plan_.plugin_dll = L"dwarfs-backend.dll";
    } else {
        FormatProbeOptions probe_options;
        probe_options.plugins_dir = plugin_dir;
        probe_options.want_writable =
            (plan_.flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0;
        probe_options.is_projfs =
            plan_.frontend == FASTFS_FRONTEND_PROJFS;
        probe_options.allow_remote_http = false;
        probe_options.service_or_shell_context =
            config_.service_owned || config_.service_owned_provider;
        if (!fastfs_resolve_backend_ex(source, probe_options, &backend_plan_,
                                       &probe_error)) {
            if (status != nullptr) *status = FASTFS_STATUS_INVALID_DATA;
            return false;
        }
        acquire_source_read_lock(source);
    }
    if (plan_.shared_base_section) {
        if (backend_plan_.backend != BackendType::Dwarfs ||
            !fastfs::shared_content_store::decode_object_descriptor(
                plan_.shared_object_descriptor.data(),
                plan_.shared_object_descriptor.size(),
                &shared_object_descriptor_, nullptr) ||
            !shared_object_descriptor_.valid() ||
            shared_object_descriptor_.object_domain !=
                fastfs::shared_content_store::ObjectDomain::RawFile ||
            !fastfs_runtime_id_equal(
                &shared_object_descriptor_.cache_domain_id,
                &plan_.shared_cache_domain_id) ||
            shared_object_descriptor_.stored_size == 0) {
            if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
            return false;
        }
        std::vector<uint8_t> canonical;
        if (!fastfs::shared_content_store::encode_object_descriptor(
                shared_object_descriptor_, &canonical, nullptr) ||
            canonical != plan_.shared_object_descriptor) {
            if (status != nullptr) *status = FASTFS_STATUS_INVALID_DATA;
            return false;
        }
    }

    plugin_loader_ = std::make_unique<fastfs::runtime::PluginLoader>(plugin_dir);

    std::wstring backend_plugin_storage;
    const wchar_t *backend_plugin = nullptr;
    if (!backend_plan_.plugin_dll.empty()) {
        backend_plugin_storage = backend_plan_.plugin_dll;
        backend_plugin = backend_plugin_storage.c_str();
    } else {
        backend_plugin = vfsbridge_backend_plugin_name(backend_plan_.backend);
    }
    if (backend_plugin != nullptr) {
        fastfs::runtime::PluginLoadResult result;
        std::string plugin_error;
        if (!plugin_loader_->load_fixed(backend_plugin, false, &result,
                                        &plugin_error)) {
            if (status != nullptr) {
                *status = plugin_loader_->is_manifest_allowed_name(backend_plugin)
                    ? FASTFS_STATUS_IO
                    : FASTFS_STATUS_UNSUPPORTED;
            }
            return false;
        }
    }

    auto frontend_plugin_name = [](uint32_t frontend) -> const wchar_t * {
        switch (frontend) {
        case FASTFS_FRONTEND_PROJFS: return L"projfs-frontend.dll";
        case FASTFS_FRONTEND_WINFSP: return L"winfsp-frontend.dll";
        case FASTFS_FRONTEND_DOKAN: return L"dokany-frontend.dll";
        default: return nullptr;
        }
    };

    const bool auto_requires_projfs =
        plan_.shared_base_section ||
        ((plan_.supported_capabilities | plan_.required_capabilities) &
         (FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR |
          FASTFS_RUNTIME_CAP_PROCESS_PLAN)) != 0;
    uint32_t effective_frontend = plan_.frontend;
    if (effective_frontend == FASTFS_FRONTEND_AUTO && auto_requires_projfs) {
        /* verified OBJECT_DESCRIPTOR / PROCESS_PLAN / shared_base_section
         * 依赖 ProjFsViewSource::snapshot_evidence() 与 ProjFS 专用契约，
         * Auto 模式下固定路由到 ProjFS。 */
        effective_frontend = FASTFS_FRONTEND_PROJFS;
    }

    auto prepare_external_driver_dll = [&](uint32_t fe_id,
                                           bool explicit_request,
                                           fastfs_status_t *out_status) -> bool {
        if (fe_id != FASTFS_FRONTEND_WINFSP && fe_id != FASTFS_FRONTEND_DOKAN) {
            return true;
        }
        const auto kind = (fe_id == FASTFS_FRONTEND_WINFSP)
            ? fastfs::security::DriverDllKind::WinFsp
            : fastfs::security::DriverDllKind::Dokan;
        fastfs::security::TrustedDriverDllOptions opts{};
        opts.require_authenticode = config_.service_owned && !config_.allow_unsigned_driver_dll;
        opts.require_admin_acl = config_.service_owned;
        opts.load_into_process = true;
        opts.check_required_export = true;
        const auto tr =
            fastfs::security::verify_and_load_trusted_driver_dll(kind, opts);
        if (!tr.ok) {
            if (config_.service_owned && !tr.file_missing) {
                std::fprintf(
                    stderr,
                    "plyfs-worker: refused untrusted %s driver DLL (%s)\n",
                    fe_id == FASTFS_FRONTEND_WINFSP ? "winfsp-x64.dll" : "dokan2.dll",
                    tr.reason.c_str());
            }
            if (explicit_request && out_status != nullptr) {
                *out_status = tr.file_missing
                    ? FASTFS_STATUS_NOT_FOUND
                    : FASTFS_STATUS_ACCESS_DENIED;
            }
            return false;
        }
        if (fe_id == FASTFS_FRONTEND_DOKAN &&
            !fastfs::security::probe_dokany_runtime().ready()) {
            if (explicit_request && out_status != nullptr) {
                *out_status = FASTFS_STATUS_NOT_FOUND;
            }
            return false;
        }
        return true;
    };

    struct FrontendCandidate final {
        const wchar_t *plugin = nullptr;
        FrontendType type = FrontendType::Auto;
        uint32_t id = FASTFS_FRONTEND_AUTO;
        std::string custom_name;
        std::wstring custom_plugin_storage;
    };
    std::vector<FrontendCandidate> activation_candidates;
    const bool explicit_frontend_mode = (effective_frontend != FASTFS_FRONTEND_AUTO);
    if (explicit_frontend_mode) {
        const wchar_t *plugin = frontend_plugin_name(effective_frontend);
        if (plugin == nullptr ||
            !fastfs::runtime::PluginLoader::is_allowed_name(plugin)) {
            if (status != nullptr) *status = FASTFS_STATUS_UNSUPPORTED;
            return false;
        }
        if (!prepare_external_driver_dll(effective_frontend, true, status)) {
            return false;
        }
        fastfs::runtime::PluginLoadResult result;
        std::string plugin_error;
        if (!plugin_loader_->load_fixed(plugin, false, &result, &plugin_error)) {
            if (status != nullptr) *status = FASTFS_STATUS_NOT_FOUND;
            return false;
        }
        const FrontendType explicit_type =
            effective_frontend == FASTFS_FRONTEND_PROJFS
                ? FrontendType::ProjFs
                : effective_frontend == FASTFS_FRONTEND_WINFSP
                    ? FrontendType::WinFsp
                    : FrontendType::Dokan;
        activation_candidates.push_back({plugin, explicit_type, effective_frontend, {}, {}});
    } else {
        /* 按统一优先级逐个尝试：默认 WinFsp > Dokan > ProjFS
         * （CLI / CowGit / Service 三端一致；ProjFS 仅作为兜底/技术验证可选项；
         * 若显式设置了 PLYFS_DEFAULT_FRONTEND，则把指定前端排到首位，含已签清单外部前端插件）。 */
        activation_candidates = {
            {L"winfsp-frontend.dll", FrontendType::WinFsp, FASTFS_FRONTEND_WINFSP, {}, {}},
            {L"dokany-frontend.dll", FrontendType::Dokan, FASTFS_FRONTEND_DOKAN, {}, {}},
            {L"projfs-frontend.dll", FrontendType::ProjFs, FASTFS_FRONTEND_PROJFS, {}, {}},
        };
        const std::string ext_preferred =
            resolve_configured_external_frontend_name();
        const uint32_t env_preferred =
            resolve_configured_default_frontend_id(true);
        if (!ext_preferred.empty()) {
            FrontendCandidate ext_cand;
            ext_cand.custom_name = ext_preferred;
            ext_cand.custom_plugin_storage.assign(ext_preferred.begin(), ext_preferred.end());
            ext_cand.custom_plugin_storage += L"-frontend.dll";
            ext_cand.plugin = nullptr;
            ext_cand.type = FrontendType::Auto;
            ext_cand.id = FASTFS_FRONTEND_AUTO;
            activation_candidates.insert(activation_candidates.begin(), std::move(ext_cand));
        } else if (env_preferred == FASTFS_FRONTEND_PROJFS ||
                   env_preferred == FASTFS_FRONTEND_WINFSP ||
                   env_preferred == FASTFS_FRONTEND_DOKAN) {
            for (size_t i = 0; i < activation_candidates.size(); ++i) {
                if (activation_candidates[i].id == env_preferred && i > 0) {
                    FrontendCandidate first = activation_candidates[i];
                    activation_candidates.erase(
                        activation_candidates.begin() +
                        static_cast<std::ptrdiff_t>(i));
                    activation_candidates.insert(
                        activation_candidates.begin(), first);
                    break;
                }
            }
        }
    }

    if (plan_.shared_base_section) {
        if (!attach_shared_store_client()) {
            if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
            return false;
        }
        std::string store_error;

        fastfs::shared_content_store::ServiceStorePinResult pin_result;
        if (!shared_store_client_->pin_view(
                plan_.shared_view_id,
                plan_.shared_generation_id,
                plan_.shared_pin_request_id,
                plan_.shared_unpin_request_id,
                plan_.mount_id,
                shared_object_descriptor_,
                &pin_result,
                &store_error) ||
            pin_result.status != FASTFS_STATUS_OK ||
            !pin_result.lease.valid() ||
            pin_result.lease.state !=
                fastfs::shared_content_store::PinState::Active) {
            if (status != nullptr) {
                *status = pin_result.status == FASTFS_STATUS_OK
                    ? FASTFS_STATUS_ACCESS_DENIED : pin_result.status;
            }
            return false;
        }
        shared_pin_proof_ = pin_result.lease;
        shared_pin_active_ = true;

        fastfs::shared_content_store::ServiceStoreSectionResult section;
        if (!shared_store_client_->open_section(
                plan_.shared_view_id, plan_.shared_generation_id,
                &section, &store_error) ||
            section.status != FASTFS_STATUS_OK ||
            section.descriptor != shared_object_descriptor_ ||
            section.section == INVALID_HANDLE_VALUE ||
            section.service_epoch != registration_.service_epoch) {
            if (status != nullptr) {
                *status = section.status == FASTFS_STATUS_OK
                    ? FASTFS_STATUS_ACCESS_DENIED : section.status;
            }
            return false;
        }
        shared_section_ = std::move(section);
        shared_section_opened_ = true;

        using CreateSectionBackend = Backend *(*)(void *, uint64_t);
        using DestroySectionBackend = void (*)(Backend *);
        const auto create_section = reinterpret_cast<CreateSectionBackend>(
            plugin_loader_->loaded_export(
                L"dwarfs-backend.dll",
                "vfsbridge_create_dwarfs_section_backend"));
        const auto destroy_section = reinterpret_cast<DestroySectionBackend>(
            plugin_loader_->loaded_export(
                L"dwarfs-backend.dll",
                "vfsbridge_destroy_dwarfs_section_backend"));
        if (create_section == nullptr || destroy_section == nullptr) {
            if (status != nullptr) *status = FASTFS_STATUS_UNSUPPORTED;
            return false;
        }
        Backend *backend = create_section(
            shared_section_.section,
            shared_object_descriptor_.stored_size);
        if (backend == nullptr) {
            if (status != nullptr) *status = FASTFS_STATUS_INVALID_DATA;
            return false;
        }
        try {
            shared_lower_backend_ = std::shared_ptr<Backend>(
                backend, [destroy_section](Backend *value) {
                    if (value != nullptr) destroy_section(value);
                });
        } catch (...) {
            /* shared_ptr 的构造失败会调用提供的 deleter。 */
            if (status != nullptr) *status = FASTFS_STATUS_OUT_OF_MEMORY;
            return false;
        }
    }

    FrontendConfig config;
    config.upper_path = upper;
    config.lower_path = source;
    config.mount_point = mount_point;
    config.mount_flags = plan_.flags &
        ~FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    config.preopened_readonly_lower = shared_lower_backend_;
    config.service_owned_provider = config_.service_owned_provider &&
        config_.service_owned && registration_.valid;

    const uint32_t ready_timeout = config_.frontend_ready_timeout_ms != 0
        ? std::max<uint32_t>(
              1000, std::min<uint32_t>(30000, config_.frontend_ready_timeout_ms))
        : std::max<uint32_t>(
              15000, std::min<uint32_t>(30000, config_.connect_timeout_ms));

    auto cleanup_failed_frontend = [&]() {
        if (frontend_ != nullptr && frontend_mounted_) {
            frontend_->stop();
        }
        if (frontend_thread_.joinable()) {
            frontend_thread_.join();
        }
        if (frontend_ != nullptr) {
            if (frontend_mounted_) {
                frontend_->unmount();
            }
            frontend_.reset();
        }
        frontend_mounted_ = false;
        frontend_ready_ = false;
        frontend_run_completed_ = false;
        frontend_run_result_ = 0;
    };

    const bool pinned_bound_carrier_leaf =
        bound_state_ != nullptr && bound_state_->active;
    FrontendType selected_frontend_type = FrontendType::Auto;
    fastfs_status_t last_attempt_status = FASTFS_STATUS_UNSUPPORTED;
    bool activated = false;

    for (const FrontendCandidate &candidate : activation_candidates) {
        if (!explicit_frontend_mode) {
            if (pinned_bound_carrier_leaf &&
                candidate.type == FrontendType::WinFsp) {
                /*
                 * Bound carrier leaf 由 Manager 持有打开的目录句柄并 Pin 了
                 * 128-bit NTFS File ID；WinFsp 的目录挂载会 RemoveDirectoryW +
                 * 重建 reparse point，在句柄打开期间必然触发 STATUS_DELETE_PENDING
                 * 并污染该叶子目录。AUTO 模式下跳过 WinFsp，由原地挂载前端
                 * （Dokan / ProjFS）承接。
                 */
                std::fprintf(
                    stderr,
                    "plyfs-worker: skipping WinFsp in AUTO mode for pinned "
                    "bound carrier leaf (requires in-place mount frontend)\n");
                continue;
            }
            const bool is_custom_ext = !candidate.custom_name.empty();
            const wchar_t *plugin_name = is_custom_ext
                ? candidate.custom_plugin_storage.c_str()
                : candidate.plugin;
            if (!is_custom_ext && config_.service_owned &&
                !service_owned_auto_frontend_candidate_allowed(candidate.id)) {
                continue;
            }
            if (!is_custom_ext &&
                !fastfs::runtime::PluginLoader::is_allowed_name(plugin_name)) {
                continue;
            }
            if (!is_custom_ext &&
                (candidate.type == FrontendType::WinFsp ||
                 candidate.type == FrontendType::Dokan) &&
                !prepare_external_driver_dll(candidate.id, false, nullptr)) {
                continue;
            }
            fastfs::runtime::PluginLoadResult result;
            std::string plugin_error;
            if (!plugin_loader_->load_fixed(plugin_name, true, &result,
                                            &plugin_error)) {
                if (is_custom_ext) continue;
                if (status != nullptr) *status = FASTFS_STATUS_IO;
                return false;
            }
            if (result == fastfs::runtime::PluginLoadResult::Missing) {
                continue;
            }
            const bool avail = is_custom_ext
                ? vfsbridge_frontend_name_available(candidate.custom_name.c_str())
                : vfsbridge_available(candidate.type);
            if (!avail) {
                continue;
            }
        }

        std::string frontend_error;
        frontend_ = !candidate.custom_name.empty()
            ? create_vfsbridge_by_name(candidate.custom_name.c_str(), config, &frontend_error)
            : create_vfsbridge(candidate.type, config, &frontend_error);
        if (frontend_ == nullptr) {
            last_attempt_status = FASTFS_STATUS_UNSUPPORTED;
            if (explicit_frontend_mode) break;
            continue;
        }

        if (pinned_bound_carrier_leaf) {
            BoundWorkerActivationFailure gate_fail{};
            if (!bound_state_->gate ||
                !bound_state_->gate->can_activate_frontend(&gate_fail)) {
                cleanup_failed_frontend();
                if (status != nullptr) {
                    *status = gate_fail.status == FASTFS_STATUS_OK
                                  ? FASTFS_STATUS_ACCESS_DENIED
                                  : gate_fail.status;
                }
                return false;
            }
        }

        if (frontend_->mount() != 0) {
            /* mount() 的现有 C++ 前端接口只约定非零失败，没有稳定 errno。 */
            cleanup_failed_frontend();
            last_attempt_status = FASTFS_STATUS_IO;
            if (explicit_frontend_mode) break;
            std::fprintf(
                stderr,
                "plyfs-worker: AUTO frontend id=%u mount() failed; trying next candidate\n",
                static_cast<unsigned>(candidate.id));
            continue;
        }
        frontend_mounted_ = true;
        frontend_run_result_ = 0;
        frontend_run_completed_ = false;
        try {
            frontend_thread_ = std::thread([this] {
                const int result = frontend_->run();
                frontend_run_result_ = result;
                frontend_run_completed_ = true;
            });
        } catch (...) {
            cleanup_failed_frontend();
            if (status != nullptr) *status = FASTFS_STATUS_OUT_OF_MEMORY;
            return false;
        }

        const int ready_result = frontend_->wait_ready(ready_timeout);
        if (ready_result != 0) {
            cleanup_failed_frontend();
            last_attempt_status = ready_result == ETIMEDOUT
                ? FASTFS_STATUS_BUSY
                : status_from_errno(ready_result);
            if (explicit_frontend_mode) break;
            std::fprintf(
                stderr,
                "plyfs-worker: AUTO frontend id=%u wait_ready() failed (%d); trying next candidate\n",
                static_cast<unsigned>(candidate.id),
                ready_result);
            continue;
        }
        if (frontend_run_completed_) {
            cleanup_failed_frontend();
            last_attempt_status = FASTFS_STATUS_IO;
            if (explicit_frontend_mode) break;
            std::fprintf(
                stderr,
                "plyfs-worker: AUTO frontend id=%u exited prematurely; trying next candidate\n",
                static_cast<unsigned>(candidate.id));
            continue;
        }

        selected_frontend_type = candidate.type;
        activated = true;
        break;
    }

    if (!activated) {
        if (status != nullptr) *status = last_attempt_status;
        return false;
    }
    if (!prepare_view_generation(status)) {
        return false;
    }
    frontend_ready_ = true;
    if (selected_frontend_type == FrontendType::Dokan &&
        !config_.runtime_root.empty()) {
        static constexpr wchar_t kHexW[] = L"0123456789abcdef";
        std::wstring id_hex;
        id_hex.reserve(32);
        for (uint8_t b : plan_.mount_id.bytes) {
            id_hex.push_back(kHexW[(b >> 4) & 0xF]);
            id_hex.push_back(kHexW[b & 0xF]);
        }
        dokan_active_session_file_ =
            config_.runtime_root + L"\\dokan-sessions\\" + id_hex + L".session";
        std::string id_ascii(id_hex.begin(), id_hex.end());
        std::string mp_utf8;
        int need = WideCharToMultiByte(CP_UTF8, 0, mount_point.data(),
                                       static_cast<int>(mount_point.size()),
                                       nullptr, 0, nullptr, nullptr);
        if (need > 0) {
            mp_utf8.resize(static_cast<size_t>(need));
            WideCharToMultiByte(CP_UTF8, 0, mount_point.data(),
                                static_cast<int>(mount_point.size()),
                                &mp_utf8[0], need, nullptr, nullptr);
        }
        const auto snap = fastfs::security::capture_dokan_boot_snapshot();
        fastfs::security::DokanActiveSessionRecord rec{};
        rec.pid = static_cast<uint64_t>(GetCurrentProcessId());
        rec.boot_wall_sec = snap.boot_wall_sec;
        rec.uptime_ms = snap.uptime_ms;
        rec.started_unix_sec = snap.now_unix_sec;
        rec.entry_id = id_ascii;
        rec.mount_point = mp_utf8;
        (void)fastfs::security::write_dokan_active_session(
            std::filesystem::path(dokan_active_session_file_), rec);
    }
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

bool MountWorkerHost::prepare_view_generation(fastfs_status_t *status)
{
    view_identity_ = WorkerViewIdentity{};
    view_lease_ = fastfs::view_generation::ViewGenerationProvider::Lease{};
    view_provider_.reset();

    const fastfs_runtime_capabilities_t descriptor_capabilities =
        FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR |
        FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    const bool descriptor_required =
        (plan_.supported_capabilities & descriptor_capabilities) != 0;
    /* capability=0 的 legacy Worker 不把普通 merged source 试探性地
     * 升格为 verified source；否则 ProjFsViewSource 的 generic
     * "不具备严格来源" 返回会与 strict source 的失效返回混淆。 */
    if (!descriptor_required) {
        if (plan_.requested_budget_bytes != 0) {
            if (status != nullptr) *status = FASTFS_STATUS_UNSUPPORTED;
            return false;
        }
        return true;
    }
    if (frontend_ == nullptr) {
        if (status != nullptr)
            *status = FASTFS_STATUS_UNSUPPORTED;
        return false;
    }

    std::shared_ptr<VfsViewSource> source = frontend_->view_source();
    if (!source) {
        if (status != nullptr)
            *status = FASTFS_STATUS_UNSUPPORTED;
        return false;
    }

    std::wstring store_root = session_paths_.session_root + L"\\view";
    std::unique_ptr<fastfs::view_generation::ViewGenerationProvider> provider;
    try {
        provider = std::make_unique<
            fastfs::view_generation::ViewGenerationProvider>(
                std::move(source), std::move(store_root));
    } catch (...) {
        if (status != nullptr) *status = FASTFS_STATUS_OUT_OF_MEMORY;
        return false;
    }

    std::string error;
    const auto build_status = provider->build(&error);
    if (build_status != fastfs::view_generation::Status::Ok) {
        /* Unsupported 表示"该 source 不具备 verified snapshot 能力"（例如
         * NTFS 目录 / DwarFS / Archive 这类没有 snapshot evidence 的源），
         * 不等于 strict source 失效。调用方没有要求 descriptor 级能力时，
         * 回退到 capability=0 的旧 READY，并如实清掉 Worker 实际未交付的
         * OBJECT_DESCRIPTOR；调用方明确要求时报告 UNSUPPORTED，不交付半成品。
         * strict source 的失效（AccessDenied）与 IO 错误仍然 fail closed。 */
        if (classify_view_generation_outcome(build_status,
                plan_.required_capabilities) ==
            ViewGenerationOutcome::kFallbackLegacy) {
            plan_.supported_capabilities &=
                ~static_cast<fastfs_runtime_capabilities_t>(
                    FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR);
            return true;
        }
        if (status != nullptr) {
            switch (build_status) {
            case fastfs::view_generation::Status::AccessDenied:
                *status = FASTFS_STATUS_ACCESS_DENIED;
                break;
            case fastfs::view_generation::Status::IoError:
                *status = FASTFS_STATUS_IO;
                break;
            default:
                *status = FASTFS_STATUS_UNSUPPORTED;
                break;
            }
        }
        return false;
    }

    fastfs::view_generation::ViewGenerationProvider::Lease lease;
    if (provider->pin_current(&lease, &error) !=
            fastfs::view_generation::Status::Ok ||
        !lease.valid()) {
        if (descriptor_required && status != nullptr)
            *status = FASTFS_STATUS_ACCESS_DENIED;
        return !descriptor_required;
    }

    const fastfs::view_generation::SnapshotDescriptor &descriptor =
        lease.descriptor();
    if (!fastfs_runtime_id_is_valid(&descriptor.view_id) ||
        fastfs_runtime_id_is_zero(&descriptor.view_id) ||
        !fastfs_runtime_id_is_valid(&descriptor.generation_id) ||
        fastfs_runtime_id_is_zero(&descriptor.generation_id)) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    /* Lease::valid 只表示 provider 的内存 pin；READY 前还要从固定路径
     * reopen 并复核 artifact 身份/provenance，不能只发布内存中的 ID。 */
    fastfs::view_generation::Artifact artifact;
    if (!lease.open_verified(&artifact, &error) ||
        !artifact.descriptor.provenance.valid() ||
        !fastfs_runtime_id_equal(&artifact.descriptor.view_id,
                                 &descriptor.view_id) ||
        !fastfs_runtime_id_equal(&artifact.descriptor.generation_id,
                                 &descriptor.generation_id) ||
        !fastfs_runtime_id_equal(&artifact.descriptor.snapshot_id,
                                 &descriptor.snapshot_id)) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    fastfs_worker_descriptor_ref descriptor_reference{};
    fastfs_worker_descriptor_ref artifact_reference{};
    if (!descriptor_reference_from_snapshot(descriptor,
                                            &descriptor_reference) ||
        !descriptor_reference_from_snapshot(artifact.descriptor,
                                            &artifact_reference) ||
        !fastfs_worker_descriptor_ref_equal(&descriptor_reference,
                                            &artifact_reference)) {
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    /* Budget reservation 绑定 verified descriptor 的 source digest；在
     * descriptor 尚未完成 reopen/provenance 校验前，不得用路径或请求 ID
     * 伪造 BuildKey。reservation 成功后才允许把已 pin 的对象发布给 READY。 */
    if (!reserve_budget(descriptor_reference, status) ||
        !commit_budget(status) ||
        !report_budget_usage(status)) {
        return false;
    }

    view_identity_.valid = true;
    view_identity_.view_id = descriptor.view_id;
    view_identity_.generation_id = descriptor.generation_id;
    view_identity_.descriptor = descriptor_reference;
    view_invalidation_epoch_ = provider->invalidation_epoch();
    view_lease_ = std::move(lease);
    view_provider_ = std::move(provider);
    /* PROCESS_PLAN 是 staged capability：初始 plan 只携带 descriptor
     * support，待 immutable view/generation 已完成 reopen/provenance
     * 校验后，Worker 才把 process plane 交给 READY/owner。 */
    if ((plan_.frontend == FASTFS_FRONTEND_PROJFS ||
         (plan_.frontend == FASTFS_FRONTEND_AUTO &&
          frontend_ != nullptr &&
          std::strcmp(frontend_->name(), "ProjFS") == 0)) &&
        plan_.exposure_mode == FASTFS_EXPOSURE_NORMAL_MOUNT &&
        (plan_.required_capabilities & FASTFS_RUNTIME_CAP_PROCESS_PLAN) != 0) {
        plan_.supported_capabilities |= FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    }
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

bool MountWorkerHost::connect_control_pipe()
{
    if (!valid_pipe_name(config_.control_pipe_name,
                         L"\\\\.\\pipe\\fastfs-mount-") ||
        !connect_pipe_with_timeout(config_.control_pipe_name,
                                   0,
                                   config_.connect_timeout_ms,
                                   &control_pipe_)) {
        return false;
    }
    return true;
}

bool MountWorkerHost::complete_control_reconnect()
{
    if (control_pipe_ == INVALID_HANDLE_VALUE) return false;
    fastfs_worker_reconnect_hello hello;
    fastfs_worker_reconnect_hello_init(&hello);
    hello.mount_id = plan_.mount_id;
    hello.worker_id = plan_.worker_id;
    hello.process_creation_time = current_process_creation_time();
    if (hello.process_creation_time == 0 || !random_runtime_id(&hello.nonce)) {
        return false;
    }

    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_WORKER_MESSAGE_RECONNECT_HELLO;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = sizeof(hello);
    if (!random_runtime_id(&request.request_id) ||
        !send_control_frame_with_request_id(
            request.message_type,
            request.flags,
            request.request_id,
            &hello,
            sizeof(hello))) {
        return false;
    }

    fastfs_ipc_frame_header response;
    std::vector<uint8_t> response_bytes;
    if (!read_frame(control_pipe_, &response, &response_bytes) ||
        response.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&request.request_id, &response.request_id) ||
        response_bytes.size() != sizeof(fastfs_worker_reconnect_challenge)) {
        return false;
    }
    fastfs_worker_reconnect_challenge challenge;
    std::memcpy(&challenge, response_bytes.data(), sizeof(challenge));
    if (!fastfs_worker_reconnect_challenge_is_valid(&challenge) ||
        challenge.status != FASTFS_STATUS_OK ||
        !fastfs_runtime_id_equal(&challenge.mount_id, &hello.mount_id) ||
        !fastfs_runtime_id_equal(&challenge.worker_id, &hello.worker_id) ||
        !fastfs_runtime_id_equal(&challenge.nonce, &hello.nonce)) {
        return false;
    }

    fastfs_worker_reconnect_complete complete;
    fastfs_worker_reconnect_complete_init(&complete);
    complete.mount_id = hello.mount_id;
    complete.worker_id = hello.worker_id;
    complete.nonce = hello.nonce;
    complete.challenge = challenge.challenge;
    fastfs_ipc_frame_header complete_request;
    fastfs_ipc_frame_header_init(&complete_request);
    complete_request.message_type = FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE;
    complete_request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    complete_request.payload_size = sizeof(complete);
    if (!random_runtime_id(&complete_request.request_id) ||
        !send_control_frame_with_request_id(
            complete_request.message_type,
            complete_request.flags,
            complete_request.request_id,
            &complete,
            sizeof(complete))) {
        return false;
    }
    response_bytes.clear();
    if (!read_frame(control_pipe_, &response, &response_bytes) ||
        response.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&complete_request.request_id,
                                 &response.request_id) ||
        response_bytes.size() != sizeof(fastfs_worker_reconnect_challenge)) {
        return false;
    }
    fastfs_worker_reconnect_challenge acknowledgement;
    std::memcpy(&acknowledgement, response_bytes.data(), sizeof(acknowledgement));
    return fastfs_worker_reconnect_challenge_is_valid(&acknowledgement) &&
           acknowledgement.status == FASTFS_STATUS_OK &&
           fastfs_runtime_id_equal(&acknowledgement.mount_id, &hello.mount_id) &&
           fastfs_runtime_id_equal(&acknowledgement.worker_id, &hello.worker_id) &&
           fastfs_runtime_id_equal(&acknowledgement.nonce, &hello.nonce) &&
           fastfs_runtime_id_equal(&acknowledgement.challenge,
                                   &challenge.challenge);
}

bool MountWorkerHost::reconnect_control_pipe()
{
    if (control_pipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(control_pipe_);
        control_pipe_ = INVALID_HANDLE_VALUE;
    }
    for (;;) {
        if (connect_pipe_with_timeout(config_.control_pipe_name,
                                      0,
                                      config_.connect_timeout_ms,
                                      &control_pipe_) &&
            complete_control_reconnect()) {
            state_ = FASTFS_WORKER_STATE_REGISTERING;
            last_status_ = FASTFS_STATUS_OK;
            return send_status(state_, FASTFS_WORKER_PHASE_SERVICE,
                               FASTFS_STATUS_OK, false);
        }
        if (control_pipe_ != INVALID_HANDLE_VALUE) {
            CloseHandle(control_pipe_);
            control_pipe_ = INVALID_HANDLE_VALUE;
        }
        Sleep(100);
    }
}

bool MountWorkerHost::connect_service_and_register(
    fastfs_status_t *status,
    const WorkerRegistrationLease *previous_registration)
{
    if (status != nullptr) *status = FASTFS_STATUS_BUSY;
    clear_registration();
    auto accept_lease = [&](const fastfs_service_registration_reply &lease,
                            uint64_t expected_epoch) {
        if (lease.status != FASTFS_STATUS_OK ||
            lease.role != FASTFS_SERVICE_REGISTRATION_ROLE_WORKER ||
            lease.service_epoch != expected_epoch ||
            !fastfs_runtime_id_equal(&lease.client_id,
                                     &plan_.worker_id) ||
            fastfs_runtime_id_is_zero(&lease.registration_token) ||
            !fastfs_runtime_id_is_zero(&lease.challenge)) {
            if (status != nullptr) {
                *status = lease.status == FASTFS_STATUS_OK
                    ? FASTFS_STATUS_ACCESS_DENIED
                    : lease.status;
            }
            return false;
        }
        registration_.worker_id = lease.client_id;
        registration_.service_epoch = lease.service_epoch;
        registration_.registration_token = lease.registration_token;
        registration_.valid = true;
        if (status != nullptr) *status = FASTFS_STATUS_OK;
        return true;
    };

    HANDLE service_pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(config_.service_pipe_name,
                                   SECURITY_SQOS_PRESENT |
                                       SECURITY_IMPERSONATION,
                                   config_.connect_timeout_ms,
                                   &service_pipe)) {
        return false;
    }

    if (previous_registration != nullptr && previous_registration->valid) {
        fastfs_service_worker_reconnect_request reconnect;
        fastfs_service_worker_reconnect_request_init(&reconnect);
        reconnect.client_id = previous_registration->worker_id;
        reconnect.service_epoch = previous_registration->service_epoch;
        reconnect.previous_registration_token =
            previous_registration->registration_token;
        fastfs_service_registration_reply challenge;
        fastfs_service_registration_reply_init(&challenge);
        const bool reconnect_wire = transact_worker_reconnect_registration(
            service_pipe, reconnect, &challenge);
        if (!reconnect_wire) {
            if (status != nullptr) *status = FASTFS_STATUS_PROTOCOL;
            CloseHandle(service_pipe);
            return false;
        }
        if (challenge.status == FASTFS_STATUS_OK) {
            if (challenge.role != FASTFS_SERVICE_REGISTRATION_ROLE_WORKER ||
                !fastfs_runtime_id_equal(&challenge.client_id,
                                         &plan_.worker_id) ||
                challenge.service_epoch == 0 ||
                fastfs_runtime_id_is_zero(&challenge.challenge) ||
                !fastfs_runtime_id_is_zero(&challenge.registration_token)) {
                if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
                CloseHandle(service_pipe);
                return false;
            }
            fastfs_service_registration_request complete;
            fastfs_service_registration_request_init(&complete);
            complete.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
            complete.client_id = plan_.worker_id;
            complete.service_epoch = challenge.service_epoch;
            complete.challenge = challenge.challenge;
            fastfs_service_registration_reply lease;
            fastfs_service_registration_reply_init(&lease);
            const bool complete_wire = transact_registration(
                service_pipe,
                FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
                complete,
                &lease);
            CloseHandle(service_pipe);
            if (!complete_wire) {
                if (status != nullptr) *status = FASTFS_STATUS_PROTOCOL;
                return false;
            }
            return accept_lease(lease, challenge.service_epoch);
        }
        if (challenge.status != FASTFS_STATUS_ACCESS_DENIED) {
            if (status != nullptr) *status = challenge.status;
            CloseHandle(service_pipe);
            return false;
        }
        /* Service epoch 已变化时，旧 token 只作为失败 proof；新 epoch
         * 没有旧 active record，接下来走普通两阶段 registration。 */
        CloseHandle(service_pipe);
        service_pipe = INVALID_HANDLE_VALUE;
        if (!connect_pipe_with_timeout(config_.service_pipe_name,
                                       SECURITY_SQOS_PRESENT |
                                           SECURITY_IMPERSONATION,
                                       config_.connect_timeout_ms,
                                       &service_pipe)) {
            return false;
        }
    }

    fastfs_service_registration_request begin;
    fastfs_service_registration_request_init(&begin);
    begin.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    begin.client_id = plan_.worker_id;
    fastfs_service_registration_reply challenge;
    fastfs_service_registration_reply_init(&challenge);
    bool ok = transact_registration(service_pipe,
                                    FASTFS_SERVICE_MESSAGE_REGISTER_WORKER,
                                    begin,
                                    &challenge);
    if (!ok) {
        if (status != nullptr) *status = FASTFS_STATUS_PROTOCOL;
        CloseHandle(service_pipe);
        return false;
    }
    if (challenge.status != FASTFS_STATUS_OK ||
        challenge.role != FASTFS_SERVICE_REGISTRATION_ROLE_WORKER ||
        !fastfs_runtime_id_equal(&challenge.client_id,
                                 &plan_.worker_id) ||
        challenge.service_epoch == 0 ||
        fastfs_runtime_id_is_zero(&challenge.challenge) ||
        !fastfs_runtime_id_is_zero(&challenge.registration_token)) {
        if (status != nullptr) {
            *status = challenge.status == FASTFS_STATUS_OK
                ? FASTFS_STATUS_ACCESS_DENIED
                : challenge.status;
        }
        CloseHandle(service_pipe);
        return false;
    }

    fastfs_service_registration_request complete;
    fastfs_service_registration_request_init(&complete);
    complete.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    complete.client_id = plan_.worker_id;
    complete.service_epoch = challenge.service_epoch;
    complete.challenge = challenge.challenge;
    fastfs_service_registration_reply lease;
    fastfs_service_registration_reply_init(&lease);
    ok = transact_registration(service_pipe,
                               FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
                               complete,
                               &lease);
    CloseHandle(service_pipe);
    if (!ok) {
        if (status != nullptr) *status = FASTFS_STATUS_PROTOCOL;
        return false;
    }
    return accept_lease(lease, challenge.service_epoch);
}

bool MountWorkerHost::send_status(uint32_t state,
                                   uint32_t phase,
                                   fastfs_status_t status,
                                   bool registration_valid)
{
    if (state == FASTFS_WORKER_STATE_READY &&
        !shared_attachment_ready_for_worker_ready()) {
        return false;
    }
    if (control_pipe_ == INVALID_HANDLE_VALUE) return false;
    if (session_initialized_ &&
        !write_worker_session_state(session_paths_,
                                    plan_.mount_id,
                                    plan_.worker_id,
                                    config_.control_pipe_name,
                                    state,
                                    phase,
                                    status,
                                    registration_valid && registration_.valid,
                                    registration_valid && registration_.valid
                                        ? registration_.service_epoch
                                        : 0,
                                    &view_identity_,
                                    nullptr)) {
        return false;
    }
    fastfs_worker_status payload;
    fastfs_worker_status_init(&payload);
    payload.state = state;
    payload.phase = phase;
    payload.status = status;
    payload.worker_id = plan_.worker_id;
    payload.process_id = GetCurrentProcessId();
    payload.process_creation_time = current_process_creation_time();
    if (registration_valid && registration_.valid) {
        payload.service_epoch = registration_.service_epoch;
        payload.registration_token = registration_.registration_token;
        payload.registration_valid = 1;
    }
    payload.ready = (state == FASTFS_WORKER_STATE_READY &&
                     registration_valid && registration_.valid) ? 1u : 0u;
    payload.view_id_valid = view_identity_.valid ? 1u : 0u;
    payload.generation_id_valid = view_identity_.valid ? 1u : 0u;
    if (view_identity_.valid) {
        payload.view_id = view_identity_.view_id;
        payload.generation_id = view_identity_.generation_id;
        payload.descriptor = view_identity_.descriptor;
    }
    if (!fastfs_worker_status_is_valid(&payload)) return false;
    const bool sent = send_control_frame(FASTFS_WORKER_MESSAGE_STATUS,
                                         FASTFS_IPC_FRAME_FLAG_RESPONSE,
                                         &payload,
                                         sizeof(payload));
    return sent;
}

bool MountWorkerHost::send_control_frame(uint32_t message_type,
                                          uint32_t flags,
                                          const void *payload,
                                          size_t payload_size)
{
    std::lock_guard<std::mutex> lock(control_write_mutex_);
    return send_frame_unlocked(control_pipe_, message_type, flags, payload,
                               payload_size);
}

bool MountWorkerHost::send_control_frame_with_request_id(
    uint32_t message_type,
    uint32_t flags,
    const fastfs_runtime_id &request_id,
    const void *payload,
    size_t payload_size)
{
    std::lock_guard<std::mutex> lock(control_write_mutex_);
    return send_frame_with_request_id_unlocked(
        control_pipe_, message_type, flags, &request_id, payload, payload_size);
}

bool MountWorkerHost::send_command_response(uint32_t message_type)
{
    (void)message_type;
    return send_status(state_,
                       FASTFS_WORKER_PHASE_CONTROL,
                       last_status_,
                       registration_.valid);
}

bool MountWorkerHost::send_run_reply(
    const fastfs_runtime_id &request_id,
    const fastfs_worker_run_reply &reply)
{
    if (control_pipe_ == INVALID_HANDLE_VALUE ||
        !fastfs_worker_run_reply_is_valid(&reply)) {
        return false;
    }
    return send_control_frame_with_request_id(
        FASTFS_WORKER_MESSAGE_RUN,
        FASTFS_IPC_FRAME_FLAG_RESPONSE |
            (reply.status == FASTFS_STATUS_OK
                 ? 0u
                 : FASTFS_IPC_FRAME_FLAG_ERROR),
        request_id,
        &reply,
        sizeof(reply));
}

MountWorkerHost::ControlReadResult MountWorkerHost::read_command(
    uint32_t *message_type,
    fastfs_runtime_id *request_id,
    std::vector<uint8_t> *payload)
{
    if (message_type == nullptr || request_id == nullptr ||
        payload == nullptr || control_pipe_ == INVALID_HANDLE_VALUE) {
        return ControlReadResult::ProtocolError;
    }
    fastfs_ipc_frame_header header{};
    if (!read_all(control_pipe_, &header, sizeof(header))) {
        return is_control_pipe_disconnected(GetLastError())
            ? ControlReadResult::Disconnected
            : ControlReadResult::ProtocolError;
    }
    if (header.header_size != sizeof(header) ||
        header.payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT ||
        !fastfs_ipc_frame_is_valid(
            &header,
            sizeof(header) + header.payload_size,
            FASTFS_IPC_MAX_PAYLOAD_DEFAULT)) {
        return ControlReadResult::ProtocolError;
    }
    const bool is_empty_command =
        header.message_type == FASTFS_WORKER_MESSAGE_STOP ||
        header.message_type == FASTFS_WORKER_MESSAGE_RECONNECT ||
        header.message_type == FASTFS_WORKER_MESSAGE_PING;
    const bool is_known_command =
        is_empty_command || header.message_type == FASTFS_WORKER_MESSAGE_RUN;
    /* 先验证 header 中的 Worker 专属边界，再读取声称存在的 body；
     * 否则对端可以用一个超大 RUN 长度把 fail-closed 路径阻塞在
     * ReadFile，无法区分 malformed frame 与正常断线。 */
    if ((header.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) == 0 ||
        (header.flags & (FASTFS_IPC_FRAME_FLAG_RESPONSE |
                         FASTFS_IPC_FRAME_FLAG_ERROR)) != 0 ||
        !is_known_command ||
        (is_empty_command && header.payload_size != 0) ||
        (header.message_type == FASTFS_WORKER_MESSAGE_RUN &&
         header.payload_size > FASTFS_WORKER_RUN_MAX_PAYLOAD_BYTES)) {
        return ControlReadResult::ProtocolError;
    }
    try {
        payload->assign(static_cast<size_t>(header.payload_size), 0);
    } catch (...) {
        return ControlReadResult::ProtocolError;
    }
    if (!read_all(control_pipe_, payload->data(), payload->size())) {
        return is_control_pipe_disconnected(GetLastError())
            ? ControlReadResult::Disconnected
            : ControlReadResult::ProtocolError;
    }
    *message_type = header.message_type;
    *request_id = header.request_id;
    return ControlReadResult::FrameReceived;
}

bool MountWorkerHost::handle_reconnect()
{
    if (view_provider_ != nullptr &&
        view_provider_->invalidation_epoch() != view_invalidation_epoch_) {
        /* 断开期间 source 失效时，不能用旧 lease/identity 恢复 READY。 */
        fail(FASTFS_STATUS_ACCESS_DENIED);
        return false;
    }
    /* reconnect_control_pipe() 为了报告控制面重连会先把 state_ 置为
     * REGISTERING；是否能恢复 Ready 必须依据仍存活的前端数据面事实，
     * 不能再读取已经被控制面状态覆盖的 state_。 */
    const bool was_ready = frontend_ready_;
    const bool process_was_disconnected =
        process_control_owner_ != nullptr &&
        process_control_owner_->state() ==
            NormalProcessControlState::Disconnected;
    const WorkerRegistrationLease previous_registration = registration_;
    /* ServicePipeServer 当前按连接串行处理；不能在旧 Store pipe 仍占用
     * listener 时请求 Worker reconnect。关闭控制连接不影响 Worker 已开的
     * section HANDLE、Backend reader 或 durable owner pin。 */
    if (plan_.shared_base_section && shared_pin_active_) {
        shared_store_client_.reset();
    }
    clear_registration();
    state_ = FASTFS_WORKER_STATE_REGISTERING;
    last_status_ = FASTFS_STATUS_OK;
    if (!send_status(state_, FASTFS_WORKER_PHASE_SERVICE,
                     FASTFS_STATUS_OK, false)) {
        return false;
    }
    fastfs_status_t status = FASTFS_STATUS_BUSY;
    std::string error;
    if (!connect_service_and_register(
            &status,
            previous_registration.valid ? &previous_registration : nullptr)) {
        if (bound_state_ && bound_state_->active && bound_state_->gate) {
            bound_state_->gate->notify_control_disconnect();
            (void)stop_mount();
            last_status_ = status;
            state_ = FASTFS_WORKER_STATE_FAILED;
            (void)send_status(state_, FASTFS_WORKER_PHASE_SERVICE,
                              status, false);
            return false;
        }
        last_status_ = status;
        state_ = was_ready ? FASTFS_WORKER_STATE_READY
                           : FASTFS_WORKER_STATE_REGISTERED;
        const bool sent = send_status(state_, FASTFS_WORKER_PHASE_SERVICE,
                                      status, false);
        return sent;
    }
    auto fail_reconnected_mount = [&](fastfs_status_t failure) {
        if (!stop_mount()) failure = FASTFS_STATUS_IO;
        last_status_ = failure;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return send_status(state_, FASTFS_WORKER_PHASE_SERVICE,
                           failure, false);
    };
    if (bound_state_ && bound_state_->active) {
        if (!exchange_and_verify_bound_carrier_facts(true, &status)) {
            if (bound_state_->gate) {
                bound_state_->gate->notify_control_disconnect();
            }
            (void)fail_reconnected_mount(
                status == FASTFS_STATUS_OK ? FASTFS_STATUS_ACCESS_DENIED : status);
            return false;
        }
    }
    if (plan_.shared_base_section && shared_pin_active_) {
        if (!previous_registration.valid) {
            return fail_reconnected_mount(FASTFS_STATUS_ACCESS_DENIED);
        }
        if (!attach_shared_store_client()) {
            return fail_reconnected_mount(FASTFS_STATUS_ACCESS_DENIED);
        }
        if (registration_.service_epoch != previous_registration.service_epoch) {
            /* 旧只读 section HANDLE 仍由本 Worker 持有；Service 只需按其
             * durable owner journal 为同一 OS Worker 身份轮换 pin proof。
             * 新 Service 不重开映射，也不让新 PID 接管此 view。 */
            fastfs::shared_content_store::ServiceStorePinResult reconciled;
            if (!shared_store_client_->reconcile_view(
                    plan_.shared_view_id, plan_.shared_generation_id,
                    shared_pin_proof_, &reconciled, &error) ||
                reconciled.status != FASTFS_STATUS_OK ||
                !reconciled.lease.valid() ||
                reconciled.lease.state !=
                    fastfs::shared_content_store::PinState::Active ||
                reconciled.lease.descriptor != shared_object_descriptor_ ||
                !fastfs_runtime_id_equal(
                    &reconciled.lease.holder_id, &plan_.mount_id) ||
                !fastfs_runtime_id_equal(
                    &reconciled.lease.generation_id,
                    &plan_.shared_generation_id)) {
                const fastfs_status_t reconcile_status =
                    reconciled.status == FASTFS_STATUS_OK
                        ? FASTFS_STATUS_ACCESS_DENIED : reconciled.status;
                return fail_reconnected_mount(reconcile_status);
            }
            shared_pin_proof_ = reconciled.lease;
        }
    }
    if (!acquire_generation_authority(&status)) {
        return fail_reconnected_mount(status);
    }
    if (budget_reservation_.valid &&
        (!reconcile_budget(&status) || !report_budget_usage(&status))) {
        return fail_reconnected_mount(status);
    }
    if (process_control_owner_ != nullptr &&
        process_control_owner_->has_record() &&
        process_owner_service_epoch_ != registration_.service_epoch) {
        return fail_reconnected_mount(FASTFS_STATUS_ACCESS_DENIED);
    }
    if (process_was_disconnected && process_control_owner_ != nullptr) {
        if (!process_control_owner_->mark_reconnected(
                process_owner_.process_id(),
                process_owner_.process_creation_time(),
                &error)) {
            return fail_reconnected_mount(FASTFS_STATUS_ACCESS_DENIED);
        }
    }
    ensure_process_control_owner();
    last_status_ = FASTFS_STATUS_OK;
    state_ = was_ready ? FASTFS_WORKER_STATE_READY
                       : FASTFS_WORKER_STATE_REGISTERED;
    return send_status(state_, FASTFS_WORKER_PHASE_SERVICE,
                       FASTFS_STATUS_OK, true);
}

void MountWorkerHost::fail(fastfs_status_t status)
{
    if (!stop_mount()) status = FASTFS_STATUS_IO;
    last_status_ = status;
    state_ = FASTFS_WORKER_STATE_FAILED;
    send_status(state_, FASTFS_WORKER_PHASE_CONTROL, status,
                registration_.valid);
}

bool MountWorkerHost::try_load_bound_worker_plan(fastfs_status_t *status,
                                                 std::string *error)
{
    bound_state_.reset();
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    if (error != nullptr) error->clear();

    HANDLE file = CreateFileW(
        config_.plan_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    struct AutoHandle final {
        HANDLE handle = INVALID_HANDLE_VALUE;
        ~AutoHandle()
        {
            if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
                CloseHandle(handle);
            }
        }
    } auto_file{file};

    LARGE_INTEGER file_size{};
    constexpr size_t kMaxFileBytes =
        sizeof(fastfs_mount_plan_file_header) + FASTFS_MOUNT_PLAN_MAX_BYTES;
    if (GetFileType(file) != FILE_TYPE_DISK ||
        GetFileSizeEx(file, &file_size) == FALSE ||
        file_size.QuadPart < static_cast<LONGLONG>(sizeof(fastfs_mount_plan_file_header)) ||
        file_size.QuadPart > static_cast<LONGLONG>(kMaxFileBytes)) {
        return false;
    }

    std::vector<uint8_t> raw_bytes(static_cast<size_t>(file_size.QuadPart));
    if (!read_all(file, raw_bytes.data(), raw_bytes.size())) {
        return false;
    }

    fastfs_mount_plan_file_header header{};
    std::memcpy(&header, raw_bytes.data(), sizeof(header));
    if (header.magic != FASTFS_MOUNT_PLAN_MAGIC) {
        return false;
    }
#if !defined(FASTFS_TEST_BOUND_MOUNT_WORKER)
    if (header.schema_version == kBoundMountPlanSchemaPersistent) {
        if (status != nullptr) *status = FASTFS_STATUS_UNSUPPORTED;
        if (error != nullptr) *error = "production fastfs-mount only supports bound Temporary v12 plans";
        return false;
    }
    if (header.schema_version != kBoundMountPlanSchemaTemporary) {
        return false;
    }
#else
    if (header.schema_version != kBoundMountPlanSchemaPersistent &&
        header.schema_version != kBoundMountPlanSchemaTemporary) {
        return false;
    }
#endif

    auto state = std::make_unique<BoundWorkerState>();
    std::array<uint8_t, 32> ignored_digest{};
    if (!decode_bound_mount_worker_plan(
            raw_bytes, &state->bound_plan, &ignored_digest, {true})) {
        if (status != nullptr) *status = FASTFS_STATUS_INVALID_DATA;
        if (error != nullptr) *error = "bound mount worker plan decode failed";
        return false;
    }
    fastfs_status_t val_status = FASTFS_STATUS_INVALID_DATA;
    if (!validate_bound_mount_worker_plan(state->bound_plan, &val_status, error)) {
        if (status != nullptr) {
            *status = val_status == FASTFS_STATUS_OK
                          ? FASTFS_STATUS_INVALID_DATA
                          : val_status;
        }
        return false;
    }
    state->canonical_plan_bytes = std::move(raw_bytes);
    state->gate = std::make_unique<BoundWorkerActivationGate>(
        BoundWorkerActivationGateOptions{true});
    state->active = true;
    plan_ = state->bound_plan.inner_plan;
    bound_state_ = std::move(state);
    return true;
}

bool MountWorkerHost::exchange_and_verify_bound_carrier_facts(
    bool is_reconnect,
    fastfs_status_t *status)
{
    if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
    if (!bound_state_ || !bound_state_->active || !bound_state_->gate ||
        !registration_.valid) {
        return false;
    }

    auto mark_disconnect_if_reconnect = [&]() {
        if (is_reconnect && bound_state_ && bound_state_->gate) {
            bound_state_->gate->notify_control_disconnect();
        }
    };

    fastfs_service_carrier_user_facts_request sent_req{};
    std::vector<uint8_t> wire_req;
    BoundWorkerActivationFailure gate_fail{};
    if (!bound_state_->gate->prepare_facts_request(
            bound_state_->canonical_plan_bytes,
            registration_.worker_id,
            registration_.service_epoch,
            registration_.registration_token,
            &sent_req,
            &wire_req,
            &gate_fail)) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) {
            *status = gate_fail.status == FASTFS_STATUS_OK
                          ? FASTFS_STATUS_ACCESS_DENIED
                          : gate_fail.status;
        }
        return false;
    }

    HANDLE service_pipe = INVALID_HANDLE_VALUE;
    if (!connect_pipe_with_timeout(
            config_.service_pipe_name,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            config_.connect_timeout_ms,
            &service_pipe)) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) *status = FASTFS_STATUS_BUSY;
        return false;
    }
    struct AutoClose final {
        HANDLE handle = INVALID_HANDLE_VALUE;
        void close() noexcept
        {
            if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
                CloseHandle(handle);
                handle = INVALID_HANDLE_VALUE;
            }
        }
        ~AutoClose() { close(); }
    };
    AutoClose pipe_guard{service_pipe};

    ULONG server_pid = 0;
    if (GetNamedPipeServerProcessId(service_pipe, &server_pid) == FALSE ||
        server_pid == 0 ||
        server_pid == GetCurrentProcessId()) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }
    AutoClose server_proc{
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    FALSE, server_pid)};
    if (server_proc.handle == nullptr) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    fastfs_runtime_id req_id{};
    fastfs_runtime_id_init(&req_id);
    if (!make_request_id(&req_id) ||
        !send_frame_with_request_id_unlocked(
            service_pipe,
            FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            &req_id,
            wire_req.data(),
            wire_req.size())) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) *status = FASTFS_STATUS_IO;
        return false;
    }

    fastfs_ipc_frame_header resp_hdr{};
    std::vector<uint8_t> resp_payload;
    if (!read_frame(service_pipe, &resp_hdr, &resp_payload) ||
        resp_hdr.message_type != FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS ||
        (resp_hdr.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&resp_hdr.request_id, &req_id)) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) *status = FASTFS_STATUS_PROTOCOL;
        return false;
    }
    pipe_guard.close();

    if ((resp_hdr.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    service::PeerIdentity local_worker_peer;
    if (!service::capture_current_process_identity(&local_worker_peer)) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }

    fastfs_status_t gate_status = FASTFS_STATUS_ACCESS_DENIED;
#if defined(FASTFS_TEST_BOUND_MOUNT_WORKER) && defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (!config_.bound_carrier_fixture_root.empty()) {
        service::PeerIdentity expected_server_peer;
        if (!service::capture_process_identity_from_handle(
                server_proc.handle, &expected_server_peer) ||
            !service::identity_same_security_domain(
                local_worker_peer, expected_server_peer) ||
            expected_server_peer.process_id != config_.bound_expected_server_pid ||
            expected_server_peer.process_creation_time !=
                config_.bound_expected_server_creation_time) {
            mark_disconnect_if_reconnect();
            if (status != nullptr) *status = FASTFS_STATUS_ACCESS_DENIED;
            return false;
        }
        gate_status = is_reconnect
            ? bound_state_->gate->revalidate_boundary_fixture(
                  server_proc.handle,
                  expected_server_peer,
                  sent_req,
                  resp_payload,
                  local_worker_peer,
                  &gate_fail)
            : bound_state_->gate->admit_for_activation_fixture(
                  config_.bound_carrier_fixture_root,
                  bound_state_->canonical_plan_bytes,
                  server_proc.handle,
                  expected_server_peer,
                  sent_req,
                  resp_payload,
                  local_worker_peer,
                  &gate_fail);
    } else
#endif
    {
        gate_status = is_reconnect
            ? bound_state_->gate->revalidate_boundary(
                  server_proc.handle,
                  sent_req,
                  resp_payload,
                  local_worker_peer,
                  &gate_fail)
            : bound_state_->gate->admit_for_activation(
                  bound_state_->canonical_plan_bytes,
                  server_proc.handle,
                  sent_req,
                  resp_payload,
                  local_worker_peer,
                  &gate_fail);
    }

    if (gate_status != FASTFS_STATUS_OK ||
        !bound_state_->gate->can_activate_frontend(&gate_fail)) {
        mark_disconnect_if_reconnect();
        if (status != nullptr) {
            *status = gate_status != FASTFS_STATUS_OK
                          ? gate_status
                          : (gate_fail.status == FASTFS_STATUS_OK
                                 ? FASTFS_STATUS_ACCESS_DENIED
                                 : gate_fail.status);
        }
        return false;
    }
    if (status != nullptr) *status = FASTFS_STATUS_OK;
    return true;
}

fastfs_status_t MountWorkerHost::start(const MountWorkerConfig &config)
{
    if (started_) return FASTFS_STATUS_BUSY;
    config_ = config;
    if (config_.service_pipe_name.empty()) {
        config_.service_pipe_name = FASTFS_SERVICE_PIPE_NAME;
    }
    if (config_.plan_path.empty() ||
        !valid_pipe_name(config_.control_pipe_name,
                         L"\\\\.\\pipe\\fastfs-mount-") ||
        config_.connect_timeout_ms == 0 ||
        config_.connect_timeout_ms > 30000) {
        last_status_ = FASTFS_STATUS_INVALID_ARGUMENT;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    const bool has_start_gate = config_.start_gate_handle != nullptr;
    const bool has_job_pin = config_.job_pin_handle != nullptr;
    if (has_start_gate != has_job_pin ||
        (has_start_gate && !config_.service_owned)) {
        if (config_.start_gate_handle != nullptr &&
            config_.start_gate_handle != INVALID_HANDLE_VALUE)
            CloseHandle(config_.start_gate_handle);
        if (config_.job_pin_handle != nullptr &&
            config_.job_pin_handle != INVALID_HANDLE_VALUE)
            CloseHandle(config_.job_pin_handle);
        config_.start_gate_handle = nullptr;
        config_.job_pin_handle = nullptr;
        last_status_ = FASTFS_STATUS_INVALID_ARGUMENT;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    if (has_start_gate) {
        DWORD gate_flags = 0;
        DWORD job_flags = 0;
        if (GetHandleInformation(config_.start_gate_handle, &gate_flags) ==
                FALSE ||
            GetHandleInformation(config_.job_pin_handle, &job_flags) == FALSE ||
            SetHandleInformation(config_.start_gate_handle,
                                 HANDLE_FLAG_INHERIT, 0) == FALSE ||
            SetHandleInformation(config_.job_pin_handle,
                                 HANDLE_FLAG_INHERIT, 0) == FALSE) {
            CloseHandle(config_.start_gate_handle);
            CloseHandle(config_.job_pin_handle);
            config_.start_gate_handle = nullptr;
            config_.job_pin_handle = nullptr;
            last_status_ = FASTFS_STATUS_ACCESS_DENIED;
            state_ = FASTFS_WORKER_STATE_FAILED;
            return last_status_;
        }
        job_pin_handle_ = config_.job_pin_handle;
        config_.job_pin_handle = nullptr;
        const DWORD gate_wait = WaitForSingleObject(
            config_.start_gate_handle, config_.connect_timeout_ms);
        CloseHandle(config_.start_gate_handle);
        config_.start_gate_handle = nullptr;
        if (gate_wait != WAIT_OBJECT_0) {
            last_status_ = gate_wait == WAIT_TIMEOUT
                ? FASTFS_STATUS_BUSY : FASTFS_STATUS_INTERNAL;
            state_ = FASTFS_WORKER_STATE_FAILED;
            return last_status_;
        }
    }
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    status = FASTFS_STATUS_OK;
    if (try_load_bound_worker_plan(&status, &error)) {
        // Bound Temporary v12 (or test v11) plan loaded into bound_state_ and plan_.
    } else if (status != FASTFS_STATUS_OK) {
        last_status_ = status;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return status;
    } else
    if (!read_mount_worker_plan(config_.plan_path,
                                &plan_,
                                &status,
                                &error)) {
        last_status_ = status;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return status;
    }
    registration_.worker_id = plan_.worker_id;
    clear_registration();
    if (plan_.exposure_mode == FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW) {
        last_status_ = FASTFS_STATUS_UNSUPPORTED;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    if (plan_.frontend == FASTFS_FRONTEND_FUSE3 ||
        plan_.frontend == FASTFS_FRONTEND_MACOS) {
        last_status_ = FASTFS_STATUS_UNSUPPORTED;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    if (config_.service_owned &&
        !service_owned_frontend_request_allowed(plan_.frontend)) {
        /* 外部 WinFsp runtime 尚未纳入受信 bundle/pin，拒绝路径选择。 */
        last_status_ = FASTFS_STATUS_UNSUPPORTED;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    if (!validate_source_for_start(plan_, &status, &error)) {
        last_status_ = status;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return status;
    }
    const bool session_paths_resolved = config_.runtime_root.empty()
        ? resolve_worker_session_paths(plan_.mount_id,
                                       &session_paths_,
                                       &status,
                                       &error)
        : resolve_worker_session_paths(config_.runtime_root,
                                       plan_.mount_id,
                                       &session_paths_,
                                       &status,
                                       &error);
    if (!session_paths_resolved ||
        !ensure_worker_session_paths(session_paths_, &status, &error)) {
        last_status_ = status;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return status;
    }
    session_initialized_ = true;
    state_ = FASTFS_WORKER_STATE_STARTING;
    if (!connect_control_pipe()) {
        last_status_ = FASTFS_STATUS_BUSY;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    if (!send_status(FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                     FASTFS_WORKER_PHASE_PLAN,
                     FASTFS_STATUS_OK,
                     false)) {
        close_handles();
        last_status_ = FASTFS_STATUS_IO;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
#if defined(FASTFS_TEST_INITIAL_READY_BARRIER)
    if (!config_.initial_ready_barrier_event_name.empty()) {
        HANDLE barrier = OpenEventW(EVENT_MODIFY_STATE, FALSE,
                                     config_.initial_ready_barrier_event_name.c_str());
        HANDLE release = OpenEventW(SYNCHRONIZE, FALSE,
                                    config_.initial_ready_release_event_name.c_str());
        if (barrier == nullptr || release == nullptr || SetEvent(barrier) == FALSE) {
            if (barrier != nullptr) CloseHandle(barrier);
            if (release != nullptr) CloseHandle(release);
            close_handles();
            last_status_ = FASTFS_STATUS_IO;
            state_ = FASTFS_WORKER_STATE_FAILED;
            return last_status_;
        }
        const DWORD release_wait = WaitForSingleObject(
            release, config_.connect_timeout_ms);
        CloseHandle(barrier);
        CloseHandle(release);
        if (release_wait != WAIT_OBJECT_0) {
            close_handles();
            last_status_ = release_wait == WAIT_TIMEOUT
                ? FASTFS_STATUS_BUSY : FASTFS_STATUS_IO;
            state_ = FASTFS_WORKER_STATE_FAILED;
            return last_status_;
        }
    }
#endif
    state_ = FASTFS_WORKER_STATE_REGISTERING;
    if (!send_status(state_, FASTFS_WORKER_PHASE_SERVICE,
                     FASTFS_STATUS_OK, false)) {
        close_handles();
        last_status_ = FASTFS_STATUS_IO;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    if (!connect_service_and_register(&status)) {
        last_status_ = status;
        send_status(FASTFS_WORKER_STATE_FAILED,
                    FASTFS_WORKER_PHASE_SERVICE,
                    status,
                    false);
        close_handles();
        state_ = FASTFS_WORKER_STATE_FAILED;
        return status;
    }
    state_ = FASTFS_WORKER_STATE_REGISTERED;
    last_status_ = FASTFS_STATUS_OK;
    if (!send_status(state_, FASTFS_WORKER_PHASE_SERVICE,
                     FASTFS_STATUS_OK, true)) {
        close_handles();
        last_status_ = FASTFS_STATUS_IO;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }

    if (bound_state_ && bound_state_->active) {
        if (!exchange_and_verify_bound_carrier_facts(false, &status)) {
            if (status == FASTFS_STATUS_OK) status = FASTFS_STATUS_ACCESS_DENIED;
            last_status_ = status;
            send_status(FASTFS_WORKER_STATE_FAILED,
                        FASTFS_WORKER_PHASE_SERVICE,
                        status,
                        true);
            close_handles();
            state_ = FASTFS_WORKER_STATE_FAILED;
            return status;
        }
    }

    if (!admit_shared_view_for_start(&status)) {
        last_status_ = status;
        send_status(FASTFS_WORKER_STATE_FAILED,
                    FASTFS_WORKER_PHASE_SERVICE,
                    status,
                    true);
        close_handles();
        state_ = FASTFS_WORKER_STATE_FAILED;
        return status;
    }

    state_ = FASTFS_WORKER_STATE_REGISTERED;
    if (!send_status(state_, FASTFS_WORKER_PHASE_BACKEND,
                     FASTFS_STATUS_OK, true)) {
        (void)stop_mount();
        close_handles();
        last_status_ = FASTFS_STATUS_IO;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    state_ = FASTFS_WORKER_STATE_REGISTERED;
    if (!send_status(state_, FASTFS_WORKER_PHASE_FRONTEND,
                     FASTFS_STATUS_OK, true)) {
        (void)stop_mount();
        close_handles();
        last_status_ = FASTFS_STATUS_IO;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    if (!activate_mount(&status)) {
        if (!stop_mount()) status = FASTFS_STATUS_IO;
        last_status_ = status;
        send_status(FASTFS_WORKER_STATE_FAILED,
                    FASTFS_WORKER_PHASE_FRONTEND,
                    status,
                    false);
        close_handles();
        state_ = FASTFS_WORKER_STATE_FAILED;
        return status;
    }
    if (!acquire_generation_authority(&status)) {
        if (!stop_mount()) status = FASTFS_STATUS_IO;
        last_status_ = status;
        send_status(FASTFS_WORKER_STATE_FAILED,
                    FASTFS_WORKER_PHASE_SERVICE,
                    status,
                    false);
        close_handles();
        state_ = FASTFS_WORKER_STATE_FAILED;
        return status;
    }
    /* Provider 已完成 build/pin 并更新真实 descriptor 后，才创建
     * Process admission owner；它不能捕获 plan 中未经 Worker 证实的旧 ID。 */
    ensure_process_control_owner();
    state_ = FASTFS_WORKER_STATE_READY;
    last_status_ = FASTFS_STATUS_OK;
    if (!send_status(state_, FASTFS_WORKER_PHASE_FRONTEND,
                     FASTFS_STATUS_OK, true)) {
        (void)stop_mount();
        close_handles();
        last_status_ = FASTFS_STATUS_IO;
        state_ = FASTFS_WORKER_STATE_FAILED;
        return last_status_;
    }
    started_ = true;
    return FASTFS_STATUS_OK;
}

bool MountWorkerHost::run()
{
    if (!started_ || control_pipe_ == INVALID_HANDLE_VALUE ||
        state_ != FASTFS_WORKER_STATE_READY) {
        return false;
    }
    for (;;) {
        uint32_t command = 0;
        fastfs_runtime_id request_id;
        fastfs_runtime_id_init(&request_id);
        std::vector<uint8_t> command_payload;
        const ControlReadResult read_result =
            read_command(&command, &request_id, &command_payload);
        if (read_result == ControlReadResult::Disconnected) {
            if (plan_.stop_on_control_disconnect) {
                if (bound_state_ && bound_state_->active && bound_state_->gate) {
                    bound_state_->gate->notify_control_disconnect();
                }
                // 临时投影不恢复；fail() 停止 mount，随后释放 provider/控制资源。
                fail(FASTFS_STATUS_IO);
                close_handles();
                return false;
            }
            /* 保留内存中的旧 lease 到新控制 pipe 收到 RECONNECT 为止；
             * reconnect_control_pipe() 对外仍以 registration_valid=false
             * 发布中间状态，但 Service lease rotation 需要 old-token proof。 */
            if (process_control_owner_ != nullptr &&
                process_control_owner_->has_record()) {
                std::string owner_error;
                if (!process_control_owner_->mark_control_disconnected(
                        &owner_error)) {
                    fail(FASTFS_STATUS_PROTOCOL);
                    close_handles();
                    return false;
                }
            }
            if (!reconnect_control_pipe()) {
                fail(FASTFS_STATUS_PROTOCOL);
                close_handles();
                return false;
            }
            continue;
        }
        if (read_result == ControlReadResult::ProtocolError) {
            /* 坏 frame 不是可重连的对端断线；否则 malformed/unknown
             * command 会被错误地带入新的 registration 生命周期。 */
            fail(FASTFS_STATUS_PROTOCOL);
            close_handles();
            return false;
        }
        if (view_provider_ != nullptr &&
            view_provider_->invalidation_epoch() != view_invalidation_epoch_) {
            /* provider 已撤回 current；在处理任何新命令前终止本次
             * pinned session，避免旧 descriptor 穿过控制面继续使用。 */
            fail(FASTFS_STATUS_ACCESS_DENIED);
            close_handles();
            return false;
        }
        if (process_control_owner_ != nullptr &&
            process_control_owner_->has_process_identity() &&
            process_owner_.running()) {
            uint32_t ignored_exit = 0;
            std::string ignored_error;
            if (process_owner_.wait(0, &ignored_exit, &ignored_error)) {
                process_control_owner_->mark_terminal(
                    FASTFS_WORKER_RUN_STATE_STOPPED, &ignored_error);
            }
        }
        if (command == FASTFS_WORKER_MESSAGE_RUN) {
            /* RUN 必须先通过 bounded wire、mount/worker/epoch、immutable
             * view/generation 和 capability gates，之后才允许触碰真实
             * Process/Job。任一前置不完整都保持 typed fail-closed。 */
            if (command_payload.size() < sizeof(fastfs_worker_run_request)) {
                if (!send_status(state_, FASTFS_WORKER_PHASE_CONTROL,
                                 FASTFS_STATUS_PROTOCOL,
                                 registration_.valid)) {
                    close_handles();
                    return false;
                }
                continue;
            }
            fastfs_worker_run_request run_request;
            std::memcpy(&run_request,
                        command_payload.data(),
                        sizeof(run_request));
            if (!fastfs_worker_run_request_is_valid(
                    &run_request, command_payload.size()) ||
                !worker_run_text_fields_are_valid(run_request,
                                                  command_payload)) {
                if (!send_status(state_, FASTFS_WORKER_PHASE_CONTROL,
                                 FASTFS_STATUS_INVALID_ARGUMENT,
                                 registration_.valid)) {
                    close_handles();
                    return false;
                }
                continue;
            }
            fastfs_worker_run_reply run_reply;
            fastfs_worker_run_reply_init(&run_reply);
            run_reply.request_key = run_request.request_key;
            run_reply.mount_id = run_request.mount_id;
            run_reply.worker_id = run_request.worker_id;
            run_reply.view_id = run_request.view_id;
            run_reply.generation_id = run_request.generation_id;
            run_reply.service_epoch = registration_.service_epoch;
            run_reply.worker_state = state_;
            run_reply.process_state = FASTFS_WORKER_RUN_STATE_FAILED;

            const bool view_identity_matches = view_identity_.valid
                ? fastfs_runtime_id_equal(&run_request.view_id,
                                          &view_identity_.view_id) &&
                  fastfs_runtime_id_equal(&run_request.generation_id,
                                          &view_identity_.generation_id)
                : fastfs_runtime_id_equal(&run_request.view_id,
                                          &plan_.view_id) &&
                  fastfs_runtime_id_equal(&run_request.generation_id,
                                          &plan_.generation_id);
            const bool identity_matches =
                fastfs_runtime_id_equal(&run_request.mount_id,
                                        &plan_.mount_id) &&
                fastfs_runtime_id_equal(&run_request.worker_id,
                                        &plan_.worker_id) &&
                view_identity_matches &&
                run_request.service_epoch == registration_.service_epoch;
            const bool process_plane_ready =
                plan_.exposure_mode == FASTFS_EXPOSURE_NORMAL_MOUNT &&
                (plan_.supported_capabilities &
                 FASTFS_RUNTIME_CAP_PROCESS_PLAN) != 0 &&
                view_identity_.valid &&
                fastfs_runtime_id_is_valid(&view_identity_.view_id) &&
                fastfs_runtime_id_is_valid(&view_identity_.generation_id) &&
                !fastfs_runtime_id_is_zero(&view_identity_.view_id) &&
                !fastfs_runtime_id_is_zero(&view_identity_.generation_id);

            if (!identity_matches) {
                run_reply.status = FASTFS_STATUS_ACCESS_DENIED;
            } else if (!process_plane_ready ||
                       process_control_owner_ == nullptr) {
                run_reply.status = FASTFS_STATUS_UNSUPPORTED;
            } else {
                std::string process_error;
                const NormalProcessAdmissionDecision decision =
                    process_control_owner_->admit(run_request,
                                                  command_payload,
                                                  &process_error);
                run_reply.status = decision.status;

                auto fill_terminal_reply = [&] {
                    switch (process_control_owner_->state()) {
                    case NormalProcessControlState::Stopped:
                        run_reply.status = FASTFS_STATUS_OK;
                        run_reply.process_state = FASTFS_WORKER_RUN_STATE_STOPPED;
                        run_reply.process_id = process_runtime_id_;
                        break;
                    case NormalProcessControlState::Failed:
                        run_reply.status = FASTFS_STATUS_IO;
                        run_reply.process_state = FASTFS_WORKER_RUN_STATE_FAILED;
                        fastfs_runtime_id_init(&run_reply.process_id);
                        break;
                    default:
                        run_reply.status = FASTFS_STATUS_OK;
                        run_reply.process_state = FASTFS_WORKER_RUN_STATE_RUNNING;
                        run_reply.process_id = process_runtime_id_;
                        break;
                    }
                };

                if (decision.status == FASTFS_STATUS_OK && decision.replay) {
                    fill_terminal_reply();
                } else if (decision.status == FASTFS_STATUS_OK && decision.start) {
                    const auto decode_span = [&](const fastfs_wire_span &span,
                                                 size_t max_bytes,
                                                 std::wstring *out) {
                        if (out == nullptr) return false;
                        if (span.size == 0) {
                            out->clear();
                            return true;
                        }
                        const uint8_t *data = fastfs_wire_span_data(
                            command_payload.data(), command_payload.size(), &span);
                        return data != nullptr &&
                               normal_process_utf8_to_wide(data,
                                                           static_cast<size_t>(span.size),
                                                           max_bytes,
                                                           out,
                                                           &process_error);
                    };
                    NormalProcessLaunchSpec launch_spec;
                    const bool decoded =
                        decode_span(run_request.executable_path,
                                    FASTFS_WORKER_RUN_MAX_PATH_BYTES,
                                    &launch_spec.executable_path) &&
                        decode_span(run_request.working_directory,
                                    FASTFS_WORKER_RUN_MAX_PATH_BYTES,
                                    &launch_spec.working_directory);
                    std::wstring argument;
                    const bool argument_decoded =
                        decoded &&
                        decode_span(run_request.argument_blob,
                                    FASTFS_WORKER_RUN_MAX_ARGUMENT_BYTES,
                                    &argument);
                    if (argument_decoded && !argument.empty()) {
                        launch_spec.arguments.push_back(std::move(argument));
                    }

                    auto fail_process = [&](fastfs_status_t status) {
                        std::string ignored;
                        process_owner_.stop(3000, &ignored);
                        process_control_owner_->mark_terminal(
                            FASTFS_WORKER_RUN_STATE_FAILED, &ignored);
                        run_reply.status = status;
                        run_reply.process_state = FASTFS_WORKER_RUN_STATE_FAILED;
                        fastfs_runtime_id_init(&run_reply.process_id);
                        run_reply.exit_code_valid = 0;
                    };

                    if (!decoded || !argument_decoded) {
                        fail_process(FASTFS_STATUS_INVALID_ARGUMENT);
                    } else if (!process_owner_.launch(launch_spec,
                                                      &process_error)) {
                        fail_process(FASTFS_STATUS_IO);
                    } else {
                        const DWORD process_id = process_owner_.process_id();
                        const uint64_t creation_time =
                            process_owner_.process_creation_time();
                        if (process_id == 0 || creation_time == 0 ||
                            !random_runtime_id(&process_runtime_id_) ||
                            !process_control_owner_->mark_process_started(
                                process_id, creation_time, &process_error)) {
                            fail_process(FASTFS_STATUS_INTERNAL);
                        } else if ((run_request.flags &
                                    FASTFS_PROCESS_FLAG_WAIT_FOR_EXIT) != 0) {
                            uint32_t exit_code = 0;
                            if (!process_owner_.wait(UINT32_MAX,
                                                     &exit_code,
                                                     &process_error) ||
                                !process_control_owner_->mark_terminal(
                                    FASTFS_WORKER_RUN_STATE_STOPPED,
                                    &process_error)) {
                                fail_process(FASTFS_STATUS_IO);
                            } else {
                                run_reply.status = FASTFS_STATUS_OK;
                                run_reply.process_state =
                                    FASTFS_WORKER_RUN_STATE_STOPPED;
                                run_reply.process_id = process_runtime_id_;
                                run_reply.exit_code = exit_code;
                                run_reply.exit_code_valid = 1;
                            }
                        } else {
                            run_reply.status = FASTFS_STATUS_OK;
                            run_reply.process_state =
                                FASTFS_WORKER_RUN_STATE_RUNNING;
                            run_reply.process_id = process_runtime_id_;
                        }
                    }
                }
            }
            if (!send_run_reply(request_id, run_reply)) {
                close_handles();
                return false;
            }
            continue;
        }
        if (command == FASTFS_WORKER_MESSAGE_STOP) {
            state_ = FASTFS_WORKER_STATE_DRAINING;
            last_status_ = FASTFS_STATUS_OK;
            if (!send_status(state_, FASTFS_WORKER_PHASE_CONTROL,
                             FASTFS_STATUS_OK, registration_.valid)) {
                close_handles();
                return false;
            }
            const bool process_stopped = stop_process_plane();
            const bool mount_stopped = stop_mount();
            clear_registration();
            const bool stopped = process_stopped && mount_stopped;
            state_ = stopped ? FASTFS_WORKER_STATE_STOPPED
                             : FASTFS_WORKER_STATE_FAILED;
            last_status_ = stopped ? FASTFS_STATUS_OK
                                   : FASTFS_STATUS_IO;
            const bool sent = send_status(state_, FASTFS_WORKER_PHASE_CONTROL,
                                          last_status_, false);
            close_handles();
            return sent;
        }
        if (command == FASTFS_WORKER_MESSAGE_RECONNECT) {
            if (!handle_reconnect()) {
                close_handles();
                return false;
            }
            continue;
        }
        if (command == FASTFS_WORKER_MESSAGE_PING &&
            !send_command_response(command)) {
            close_handles();
            return false;
        }
    }
}

} // namespace fastfs::worker
