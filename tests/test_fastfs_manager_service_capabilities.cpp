/** SHARE-144：唯一 test pipe 的能力公告/拒绝/协商；不连接 SCM 或生产 Store。 */
#include "runtime/manager/manager_service_client.h"
#include "runtime/service/service_pipe_server.h"

#include <cstdio>
#include <atomic>
#include <thread>

namespace {
unsigned passed = 0;
unsigned failed = 0;
void check(const char *name, bool ok)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (ok) ++passed; else ++failed;
}
std::wstring unique_pipe(unsigned index)
{
    return std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"share144-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(index);
}
void make_id(fastfs_runtime_id *id, unsigned seed)
{
    fastfs_runtime_id_init(id);
    for (size_t i = 0; i != sizeof(id->bytes); ++i)
        id->bytes[i] = static_cast<uint8_t>(seed + i + 1);
}
bool raw_disabled_operation(const std::wstring &name, uint32_t type)
{
    HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
        nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return false;
    fastfs_ipc_frame_header request{}, response{};
    fastfs_ipc_frame_header_init(&request);
    request.message_type = type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = 0;
    make_id(&request.request_id, 17);
    fastfs_service_persistent_mount_operation_reply reply{};
    DWORD size = 0;
    const bool ok = WriteFile(pipe, &request, sizeof(request), &size, nullptr) &&
        size == sizeof(request) &&
        ReadFile(pipe, &response, sizeof(response), &size, nullptr) &&
        size == sizeof(response) && response.payload_size == sizeof(reply) &&
        response.flags == (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR) &&
        ReadFile(pipe, &reply, sizeof(reply), &size, nullptr) && size == sizeof(reply) &&
        fastfs_service_persistent_mount_operation_reply_is_valid(&reply) &&
        reply.status == FASTFS_STATUS_UNSUPPORTED;
    CloseHandle(pipe);
    return ok;
}
void test_closed_server()
{
    using namespace fastfs::service;
    const std::wstring name = unique_pipe(0);
    ServiceLifecycle lifecycle;
    ServicePipeServer server(lifecycle, name, 0);
    const bool started = lifecycle.start() && server.start() && server.wait_until_listening(3000);
    check("能力关闭 Service 启动于独立 pipe", started);
    if (!started) return;
    fastfs_service_reply reply{};
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    check("GET_CAPABILITIES 公告实际关闭值", fastfs::manager::query_service_capabilities_with_service(
        name, 1000, &reply, &status, &error) && reply.capabilities == 0);
    for (uint32_t type = FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_SUBMIT;
         type <= FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_REMOVE; ++type) {
        check("未协商客户端也不能绕过关闭的 operation gate", raw_disabled_operation(name, type));
    }
    fastfs::manager::ManagerRegistrationLease registration;
    registration.valid = true;
    registration.service_epoch = 1;
    make_id(&registration.manager_id, 1);
    make_id(&registration.registration_token, 33);
    fastfs_request_key key{};
    key.struct_size = sizeof(key);
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, 55);
    make_id(&key.request_id, 77);
    fastfs_service_persistent_mount_operation_reply operation{};
    check("Manager SUBMIT 未公告能力时不发送持久 intent",
        !fastfs::manager::submit_persistent_mount_operation_with_service(
            name, registration, key, std::vector<uint8_t>{1}, 0, 1000,
            &operation, &status, &error) && status == FASTFS_STATUS_UNSUPPORTED &&
            operation.status == FASTFS_STATUS_UNSUPPORTED);
    check("Manager STATUS 未公告能力时拒绝", !fastfs::manager::query_persistent_mount_operation_status_with_service(
        name, registration, key, 1000, &operation, &status, &error) && status == FASTFS_STATUS_UNSUPPORTED);
    check("Manager CANCEL 未公告能力时拒绝", !fastfs::manager::cancel_persistent_mount_operation_with_service(
        name, registration, key, 1000, &operation, &status, &error) && status == FASTFS_STATUS_UNSUPPORTED);
    check("Manager REMOVE 未公告能力时拒绝", !fastfs::manager::remove_persistent_mount_operation_with_service(
        name, registration, key, 1000, &operation, &status, &error) && status == FASTFS_STATUS_UNSUPPORTED);
    server.stop();
    lifecycle.request_stop();
    lifecycle.finish();
}
void test_enabled_server()
{
    using namespace fastfs::service;
    const std::wstring name = unique_pipe(1);
    ServiceLifecycle lifecycle;
    // 注入多余位也不能把未实现的 shared-base/GC 数据面公告出来。
    ServicePipeServer server(lifecycle, name, UINT64_MAX);
    const bool started = lifecycle.start() && server.start() && server.wait_until_listening(3000);
    check("能力启用 Service 启动于独立 pipe", started);
    fastfs_service_reply reply{};
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    // 注入多余位也不能把未实现的 shared-base/GC 数据面公告出来：Server 必须把
    // 能力掩到当前实现的 SUPPORTED 集合（含 bit 34 admission seam 与 bit 35
    // 终态投影），不多不少。
    check("协商只返回受限持久操作位", started &&
        fastfs::manager::query_service_capabilities_with_service(name, 1000, &reply, &status, &error) &&
        reply.capabilities == FASTFS_SERVICE_SUPPORTED_CAPABILITIES);
    server.stop();
    lifecycle.request_stop();
    lifecycle.finish();
}
void test_fault(unsigned index)
{
    const std::wstring name = unique_pipe(index + 2);
    HANDLE pipe = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, nullptr);
    check("故障能力端点创建", pipe != INVALID_HANDLE_VALUE);
    if (pipe == INVALID_HANDLE_VALUE) return;
    std::thread peer([pipe, index] {
        if (ConnectNamedPipe(pipe, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED) {
            fastfs_ipc_frame_header frame{};
            DWORD size = 0;
            if (ReadFile(pipe, &frame, sizeof(frame), &size, nullptr) && size == sizeof(frame)) {
                if (index == 0) {
                    Sleep(250); // 客户端应在 80ms deadline 取消，不等本端关闭。
                } else {
                    frame.flags = index == 1 ? (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_REQUEST)
                        : (FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR);
                    frame.payload_size = sizeof(fastfs_service_reply);
                    fastfs_service_reply reply;
                    fastfs_service_reply_init(&reply); // index=2：ERROR + OK 不合法。
                    WriteFile(pipe, &frame, sizeof(frame), &size, nullptr);
                    WriteFile(pipe, &reply, sizeof(reply), &size, nullptr);
                    // 等待客户端消费；DisconnectNamedPipe 会丢弃尚未读取的数据。
                    FlushFileBuffers(pipe);
                }
            }
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    });
    fastfs_service_reply reply{};
    fastfs_status_t status = FASTFS_STATUS_OK;
    std::string error;
    const ULONGLONG began = GetTickCount64();
    const bool ok = fastfs::manager::query_service_capabilities_with_service(
        name, index == 0 ? 80 : 1000, &reply, &status, &error);
    const ULONGLONG elapsed = GetTickCount64() - began;
    check(index == 0 ? "静默能力端点有界取消且不返回能力" : "畸形能力响应拒绝",
        !ok && reply.capabilities == 0 &&
        status == (index == 0 ? FASTFS_STATUS_IO : FASTFS_STATUS_PROTOCOL) &&
        (index != 0 || elapsed < 200));
    peer.join();
}
bool peer_transfer(HANDLE pipe, void *buffer, DWORD length, bool write)
{
    OVERLAPPED io{};
    io.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!io.hEvent) return false;
    DWORD transferred = 0;
    const BOOL started = write ? WriteFile(pipe, buffer, length, &transferred, &io)
                               : ReadFile(pipe, buffer, length, &transferred, &io);
    bool ok = started != FALSE;
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        ok = WaitForSingleObject(io.hEvent, 1500) == WAIT_OBJECT_0;
        if (!ok) CancelIoEx(pipe, &io);
        const bool drained = GetOverlappedResult(pipe, &io, &transferred, TRUE) != FALSE;
        ok = ok && drained;
    }
    CloseHandle(io.hEvent);
    return ok && transferred == length;
}

void test_operation_deadline(unsigned index)
{
    const auto name = unique_pipe(20 + index);
    HANDLE pipe = CreateNamedPipeW(name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, nullptr);
    check("operation 静默端点使用独立测试 pipe", pipe != INVALID_HANDLE_VALUE);
    if (pipe == INVALID_HANDLE_VALUE) return;
    std::atomic<bool> operation_received{false};
    std::thread peer([&] {
        for (unsigned phase = 0; phase != 2; ++phase) {
            OVERLAPPED connection{};
            connection.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!connection.hEvent) break;
            const BOOL connected = ConnectNamedPipe(pipe, &connection);
            const DWORD detail = connected ? ERROR_SUCCESS : GetLastError();
            bool ok = connected || detail == ERROR_PIPE_CONNECTED;
            if (!ok && detail == ERROR_IO_PENDING) {
                ok = WaitForSingleObject(connection.hEvent, 1500) == WAIT_OBJECT_0;
                if (!ok) CancelIoEx(pipe, &connection);
                DWORD ignored = 0;
                const bool drained = GetOverlappedResult(pipe, &connection, &ignored, TRUE) != FALSE;
                ok = ok && drained;
            }
            CloseHandle(connection.hEvent);
            fastfs_ipc_frame_header frame{};
            if (!ok || !peer_transfer(pipe, &frame, sizeof(frame), false)) break;
            if (phase == 0) {
                fastfs_service_reply reply;
                fastfs_service_reply_init(&reply);
                reply.service_state = FASTFS_SERVICE_STATE_RUNNING;
                frame.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
                frame.payload_size = sizeof(reply);
                if (!peer_transfer(pipe, &frame, sizeof(frame), true) ||
                    !peer_transfer(pipe, &reply, sizeof(reply), true)) break;
                FlushFileBuffers(pipe);
                DisconnectNamedPipe(pipe);
            } else {
                if (frame.payload_size > 4096) break;
                std::vector<uint8_t> payload(static_cast<size_t>(frame.payload_size));
                if (!peer_transfer(pipe, payload.data(), static_cast<DWORD>(payload.size()), false)) break;
                operation_received.store(true);
                Sleep(350); // 不答复；客户端必须按整个 operation 的 deadline 取消。
            }
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    });
    fastfs::manager::ManagerRegistrationLease registration;
    registration.valid = true;
    registration.service_epoch = 1;
    make_id(&registration.manager_id, 1);
    make_id(&registration.registration_token, 33);
    fastfs_request_key key{};
    key.struct_size = sizeof(key);
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, 55);
    make_id(&key.request_id, 77);
    fastfs_service_persistent_mount_operation_reply reply;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    const ULONGLONG began = GetTickCount64();
    bool ok = false;
    using namespace fastfs::manager;
    if (index == 0) ok = submit_persistent_mount_operation_with_service(
        name, registration, key, std::vector<uint8_t>{1}, 0, 150, &reply, &status, &error);
    if (index == 1) ok = query_persistent_mount_operation_status_with_service(
        name, registration, key, 150, &reply, &status, &error);
    if (index == 2) ok = cancel_persistent_mount_operation_with_service(
        name, registration, key, 150, &reply, &status, &error);
    if (index == 3) ok = remove_persistent_mount_operation_with_service(
        name, registration, key, 150, &reply, &status, &error);
    const ULONGLONG elapsed = GetTickCount64() - began;
    check("SUBMIT/STATUS/CANCEL/REMOVE 静默响应按统一 deadline 取消且保留未知结果",
          !ok && operation_received.load() && status == FASTFS_STATUS_IO &&
          reply.journal_revision == 0 && elapsed < 300);
    peer.join();
}

} // namespace
int main()
{
    test_closed_server();
    test_enabled_server();
    for (unsigned index = 0; index != 3; ++index) test_fault(index);
    for (unsigned index = 0; index != 4; ++index) test_operation_deadline(index);
    std::printf("==== SHARE-144 capabilities: %u/%u PASS ====\n", passed, passed + failed);
    return failed == 0 ? 0 : 1;
}
