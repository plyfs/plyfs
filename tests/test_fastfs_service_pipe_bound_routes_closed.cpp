#if defined(FASTFS_TEST_STORE_PATH_HOOK) || defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
#error "test_fastfs_service_pipe_bound_routes_closed must link production fastfs-service-core without test/fixture hooks"
#endif

#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_protocol.h"
#include "runtime/service/bound_mount_operation_protocol.h"
#include "runtime/service/carrier_user_facts_protocol.h"
#include "runtime/service/bound_mount_operation_lifecycle_protocol.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace fastfs::service;

namespace {
unsigned passes = 0, failures = 0, seq = 1;

void check(bool ok, const char *name)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    std::fflush(stdout);
    ok ? ++passes : ++failures;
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

fastfs_runtime_id make_id(unsigned s)
{
    fastfs_runtime_id id{};
    fastfs_runtime_id_init(&id);
    id.bytes[0] = static_cast<uint8_t>(s);
    id.bytes[15] = static_cast<uint8_t>(s ^ 0x5AU);
    return id;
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

bool send_req(HANDLE pipe, uint32_t msg_type, const void *data, size_t size,
              fastfs_service_reply *reply_out, bool *error_flag)
{
    fastfs_ipc_frame_header req{}, resp{};
    fastfs_ipc_frame_header_init(&req);
    req.message_type = msg_type;
    req.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    req.payload_size = size;
    req.request_id = make_id(++seq);
    if (!transfer(pipe, &req, sizeof(req), true) ||
        (size > 0 && !transfer(pipe, const_cast<void *>(data), size, true)) ||
        !transfer(pipe, &resp, sizeof(resp), false) ||
        !fastfs_ipc_frame_is_valid(&resp, sizeof(resp) + resp.payload_size, FASTFS_SERVICE_MAX_PAYLOAD) ||
        resp.message_type != msg_type ||
        !fastfs_runtime_id_equal(&resp.request_id, &req.request_id) ||
        resp.payload_size != sizeof(fastfs_service_reply)) {
        return false;
    }
    if (error_flag) *error_flag = (resp.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0;
    return transfer(pipe, reply_out, sizeof(*reply_out), false) &&
           fastfs_service_reply_is_valid(reply_out);
}

bool send_hello(HANDLE pipe, uint64_t required_caps, fastfs_status_t *status_out)
{
    fastfs_service_hello hello{};
    fastfs_service_hello_init(&hello);
    hello.client_kind = FASTFS_SERVICE_CLIENT_TEST;
    hello.required_capabilities = required_caps;
    fastfs_service_reply reply{};
    bool err = false;
    if (!send_req(pipe, FASTFS_SERVICE_MESSAGE_HELLO, &hello, sizeof(hello), &reply, &err)) {
        return false;
    }
    if (status_out) *status_out = reply.status;
    return true;
}

} // namespace

int wmain()
{
    constexpr uint64_t kBoundBits =
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
        FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
        FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1;
    check((FASTFS_SERVICE_CAPABILITIES & kBoundBits) == 0,
          "FASTFS_SERVICE_CAPABILITIES excludes bits 37..39");
    check((FASTFS_SERVICE_SUPPORTED_CAPABILITIES & kBoundBits) == 0,
          "FASTFS_SERVICE_SUPPORTED_CAPABILITIES excludes bits 37..39");

    const std::wstring pipe =
        std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"fa0742-closed-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());

    ServiceLifecycle lifecycle;
    // Even if test-like name + bits 37..39 are passed into production core ctor, they MUST be stripped.
    ServicePipeServer server(lifecycle, pipe, FASTFS_SERVICE_CAPABILITIES | kBoundBits);
    const bool started = lifecycle.start() && server.start() && server.wait_until_listening(3000);
    check(started, "production core ServicePipeServer starts on isolated test pipe");
    if (!started) {
        server.stop();
        lifecycle.request_stop();
        lifecycle.finish();
        return 1;
    }

    Handle client{INVALID_HANDLE_VALUE};
    if (WaitNamedPipeW(pipe.c_str(), 3000)) {
        client.value = CreateFileW(
            pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
    }
    check(client.value != INVALID_HANDLE_VALUE, "client connects to production core pipe");
    if (client.value != INVALID_HANDLE_VALUE) {
        fastfs_service_reply cap_reply{};
        bool err = false;
        check(send_req(client.value, FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES, nullptr, 0, &cap_reply, &err) &&
                  !err && cap_reply.status == FASTFS_STATUS_OK &&
                  cap_reply.capabilities == FASTFS_SERVICE_CAPABILITIES &&
                  (cap_reply.capabilities & kBoundBits) == 0,
              "GET_CAPABILITIES strips bits 37..39 in production core");

        fastfs_status_t hello_st = FASTFS_STATUS_OK;
        check(send_hello(client.value, FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1, &hello_st) &&
                  hello_st == FASTFS_STATUS_UNSUPPORTED,
              "HELLO requiring bit 37 rejected as UNSUPPORTED");
        check(send_hello(client.value, FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1, &hello_st) &&
                  hello_st == FASTFS_STATUS_UNSUPPORTED,
              "HELLO requiring bit 38 rejected as UNSUPPORTED");
        check(send_hello(client.value, FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1, &hello_st) &&
                  hello_st == FASTFS_STATUS_UNSUPPORTED,
              "HELLO requiring bit 39 rejected as UNSUPPORTED");

        const uint8_t dummy[16] = {1, 2, 3, 4};
        const uint32_t msgs[] = {
            FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT,
            FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS,
            FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS,
            FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL,
            FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE,
            FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL,
        };
        for (uint32_t msg : msgs) {
            fastfs_service_reply r{};
            bool r_err = false;
            const bool ok = send_req(client.value, msg, dummy, sizeof(dummy), &r, &r_err) &&
                            r_err && r.status == FASTFS_STATUS_UNSUPPORTED;
            char label[96];
            std::snprintf(label, sizeof(label), "bound msg %u rejected as UNSUPPORTED in prod core", msg);
            check(ok, label);
        }

        fastfs_service_reply health{};
        bool h_err = true;
        check(send_req(client.value, FASTFS_SERVICE_MESSAGE_HEALTH, nullptr, 0, &health, &h_err) &&
                  !h_err && health.status == FASTFS_STATUS_OK,
              "pipe server remains healthy after bound msg rejections");
    }

    client.close();
    server.stop();
    lifecycle.request_stop();
    lifecycle.finish();

    std::printf("%u PASS / %u FAIL / 0 SKIP\n", passes, failures);
    return failures ? 1 : 0;
}
