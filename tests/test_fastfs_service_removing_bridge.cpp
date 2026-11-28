/**
 * FA10 SHARE-109：Removing 内部 bridge 负向门禁。
 *
 * 使用隔离 FastFS.Test pipe 与当前用户 registration，证明普通
 * user-owned Worker lease 不能冒充 Service-owned Removing coordinator 的
 * participant/registration 收口凭据。不启动 Worker、不连接固定生产 pipe。
 */

#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_protocol.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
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
} while (0)

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index)
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
}

std::wstring isolated_pipe()
{
    return std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64()) + L".109";
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        if (WriteFile(pipe, bytes + offset,
                      static_cast<DWORD>(size - offset),
                      &written, nullptr) == FALSE || written == 0) {
            return false;
        }
        offset += written;
    }
    return true;
}

bool read_all(HANDLE pipe, void *data, size_t size)
{
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        if (ReadFile(pipe, bytes + offset,
                     static_cast<DWORD>(size - offset),
                     &received, nullptr) == FALSE || received == 0) {
            return false;
        }
        offset += received;
    }
    return true;
}

HANDLE connect_pipe(const std::wstring &name)
{
    for (int attempt = 0; attempt != 200; ++attempt) {
        HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE,
                                  0, nullptr, OPEN_EXISTING,
                                  SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                                  nullptr);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY)
            return nullptr;
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 50);
        Sleep(10);
    }
    return nullptr;
}

bool transact(HANDLE pipe,
              uint32_t message_type,
              const void *request_payload,
              size_t request_size,
              uint8_t request_seed,
              std::vector<uint8_t> *response_payload)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        request_payload == nullptr || response_payload == nullptr ||
        request_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = message_type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = request_size;
    make_id(&request.request_id, request_seed);
    fastfs_ipc_frame_header reply{};
    if (!write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, request_payload, request_size) ||
        !read_all(pipe, &reply, sizeof(reply)) ||
        reply.message_type != message_type ||
        (reply.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&reply.request_id, &request.request_id) ||
        !fastfs_ipc_frame_is_valid(
            &reply, sizeof(reply) + reply.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD)) return false;
    response_payload->resize(reply.payload_size);
    return read_all(pipe, response_payload->data(), response_payload->size());
}

} // namespace

int main()
{
    using namespace fastfs::service;
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("==== FA10 SHARE-109 Removing bridge ====" "\n");

    ServiceLifecycle lifecycle;
    const std::wstring pipe_name = isolated_pipe();
    ServicePipeServer server(lifecycle, pipe_name);
    CHECK("隔离 Service lifecycle 与 pipe 启动",
          lifecycle.start() && server.start());
    DWORD listener_error = ERROR_SUCCESS;
    CHECK("隔离 listener ready", server.wait_until_listening(5000,
                                                              &listener_error));

    HANDLE pipe = connect_pipe(pipe_name);
    CHECK("当前测试进程可连接隔离 pipe", pipe != nullptr);

    fastfs_runtime_id worker_id{};
    make_id(&worker_id, 109);
    fastfs_service_registration_request request;
    fastfs_service_registration_request_init(&request);
    request.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    request.client_id = worker_id;
    std::vector<uint8_t> response;
    const bool challenged = pipe != nullptr &&
        transact(pipe, FASTFS_SERVICE_MESSAGE_REGISTER_WORKER,
                 &request, sizeof(request), 1, &response) &&
        response.size() == sizeof(fastfs_service_registration_reply);
    fastfs_service_registration_reply challenge{};
    if (challenged) std::memcpy(&challenge, response.data(), sizeof(challenge));
    CHECK("普通 user-owned Worker registration 返回 challenge",
          challenged && fastfs_service_registration_reply_is_valid(&challenge) &&
          challenge.status == FASTFS_STATUS_OK);

    fastfs_service_registration_request complete;
    fastfs_service_registration_request_init(&complete);
    complete.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    complete.client_id = worker_id;
    complete.service_epoch = challenge.service_epoch;
    complete.challenge = challenge.challenge;
    response.clear();
    const bool completed = challenged &&
        transact(pipe, FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
                 &complete, sizeof(complete), 2, &response) &&
        response.size() == sizeof(fastfs_service_registration_reply);
    fastfs_service_registration_reply wire_lease{};
    if (completed) std::memcpy(&wire_lease, response.data(), sizeof(wire_lease));
    CHECK("普通 user-owned Worker registration 完成",
          completed && fastfs_service_registration_reply_is_valid(&wire_lease) &&
          wire_lease.status == FASTFS_STATUS_OK &&
          !fastfs_runtime_id_is_zero(&wire_lease.registration_token));

    RegistrationLease lease;
    PeerIdentity peer;
    SecurityId stable_id;
    SecurityId registration_token;
    const bool lease_ready = completed &&
        capture_current_process_identity(&peer) &&
        security_id_from_runtime_id(worker_id, &stable_id) &&
        security_id_from_runtime_id(wire_lease.registration_token,
                                    &registration_token);
    if (lease_ready) {
        lease.stable_id = stable_id;
        lease.registration_token = registration_token;
        lease.role = RegistrationRole::Worker;
        lease.service_epoch = wire_lease.service_epoch;
        lease.peer = peer;
    }
    std::string error;
    CHECK("participant bridge 拒绝普通 user-owned lease",
          lease_ready &&
          !server.deactivate_service_owned_worker_participant(lease, &error) &&
          !error.empty());
    error.clear();
    CHECK("registration bridge 拒绝普通 user-owned lease",
          lease_ready &&
          !server.clear_service_owned_worker_registration_after_exit(
              lease, &error) && !error.empty());

    if (pipe != nullptr && pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
    server.stop();
    lifecycle.request_stop();
    lifecycle.finish();
    std::printf("==== FA10 SHARE-109 Removing bridge: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
