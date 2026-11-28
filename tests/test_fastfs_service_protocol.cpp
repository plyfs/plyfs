/**
 * FA03A Service Host named-pipe 专项。
 *
 * 该测试只启动构建树中的 --console 子进程，使用构建树 test-work 下的隔离
 * ProgramData 和 Local\FastFS.Test.* 控制事件；默认不安装 SCM 服务、不连接真实
 * FastFS 服务、不加载插件、不打开 source。显式 `--production-probe` 只对真实
 * 固定 pipe 发送 HELLO/HEALTH/GET_CAPABILITIES 只读请求。
 */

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
constexpr DWORD k_io_timeout_ms = 5000;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    std::wstring path(buffer, length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::wstring environment_value(const wchar_t *name, bool *present)
{
    if (present != nullptr) *present = false;
    if (name == nullptr) return {};
    wchar_t buffer[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0) return {};
    if (length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    if (present != nullptr) *present = true;
    return std::wstring(buffer, length);
}

bool ensure_directory(const std::wstring &path)
{
    if (path.empty()) return false;
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return true;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

/* 取消后等待 I/O 完成，再释放栈上的 OVERLAPPED 和缓冲区。 */
bool transfer_all(HANDLE handle, void *data, size_t size, bool write,
                  ULONGLONG deadline)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;
    auto *bytes = static_cast<uint8_t *>(data);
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
            ? WriteFile(handle, bytes + offset, requested, nullptr, &overlapped)
            : ReadFile(handle, bytes + offset, requested, nullptr, &overlapped);
        DWORD error = started ? ERROR_SUCCESS : GetLastError();
        if (!started && error == ERROR_IO_PENDING) {
            const DWORD remaining = static_cast<DWORD>(
                std::min<ULONGLONG>(deadline - now, MAXDWORD - 1));
            const DWORD waited = WaitForSingleObject(event, remaining);
            if (waited != WAIT_OBJECT_0) {
                error = waited == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
                CancelIoEx(handle, &overlapped);
                DWORD ignored = 0;
                GetOverlappedResult(handle, &overlapped, &ignored, TRUE);
                CloseHandle(event);
                SetLastError(error);
                return false;
            }
            error = ERROR_SUCCESS;
        }
        DWORD transferred = 0;
        if (error == ERROR_SUCCESS &&
            !GetOverlappedResult(handle, &overlapped, &transferred, FALSE)) {
            error = GetLastError();
        }
        if (error != ERROR_SUCCESS || transferred == 0) {
            CloseHandle(event);
            SetLastError(error == ERROR_SUCCESS ? ERROR_BROKEN_PIPE : error);
            return false;
        }
        offset += transferred;
    }
    CloseHandle(event);
    return true;
}

bool write_all(HANDLE handle, const void *data, size_t size)
{
    return transfer_all(handle, const_cast<void *>(data), size, true,
                        GetTickCount64() + k_io_timeout_ms);
}

struct ServiceResponse {
    fastfs_ipc_frame_header header{};
    fastfs_service_reply reply{};
};

bool make_request_id(fastfs_request_id *request_id, uint64_t sequence)
{
    if (request_id == nullptr) return false;
    fastfs_runtime_id_init(request_id);
    for (size_t i = 0; i < sizeof(request_id->bytes); ++i) {
        request_id->bytes[i] = static_cast<uint8_t>(
            (sequence + (i * UINT64_C(37))) & UINT64_C(0xff));
    }
    return true;
}

bool transact(HANDLE pipe,
              uint32_t message_type,
              uint32_t flags,
              uint64_t declared_payload_size,
              const void *payload,
              size_t payload_bytes,
              uint64_t sequence,
              ServiceResponse *out,
              DWORD timeout_ms = k_io_timeout_ms)
{
    if (out == nullptr || declared_payload_size > FASTFS_SERVICE_MAX_FRAME ||
        payload_bytes > declared_payload_size) return false;

    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = message_type;
    request.flags = flags;
    request.payload_size = declared_payload_size;
    if (!make_request_id(&request.request_id, sequence)) return false;

    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    if (!transfer_all(pipe, &request, sizeof(request), true, deadline) ||
        !transfer_all(pipe, const_cast<void *>(payload), payload_bytes, true,
                      deadline) ||
        !transfer_all(pipe, &out->header, sizeof(out->header), false, deadline)) {
        return false;
    }
    /* 完整校验固定响应头后才读 payload，错误方向和超额长度不进入等待。 */
    if (!fastfs_ipc_frame_is_valid(
            &out->header, sizeof(out->header) + sizeof(out->reply),
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        out->header.header_size != sizeof(out->header) ||
        (out->header.flags != FASTFS_IPC_FRAME_FLAG_RESPONSE &&
         out->header.flags != (FASTFS_IPC_FRAME_FLAG_RESPONSE |
                               FASTFS_IPC_FRAME_FLAG_ERROR)) ||
        out->header.message_type != message_type ||
        out->header.payload_size != sizeof(out->reply) ||
        !fastfs_runtime_id_equal(&request.request_id, &out->header.request_id)) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }

    if (!transfer_all(pipe, &out->reply, sizeof(out->reply), false, deadline))
        return false;
    if (!fastfs_service_reply_is_valid(&out->reply) ||
        (out->reply.status == FASTFS_STATUS_OK &&
         (out->header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0)) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    return true;
}

HANDLE connect_pipe(const std::wstring &pipe_name)
{
    if (pipe_name.empty()) return nullptr;
    const ULONGLONG deadline = GetTickCount64() + k_io_timeout_ms;
    while (GetTickCount64() < deadline) {
        HANDLE pipe = CreateFileW(
            pipe_name.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            if (SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr) != FALSE) {
                return pipe;
            }
            CloseHandle(pipe);
            return nullptr;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) return nullptr;
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe_name.c_str(), 50);
        Sleep(25);
    }
    SetLastError(ERROR_TIMEOUT);
    return nullptr;
}

bool pipe_already_exists(const std::wstring &pipe_name)
{
    if (pipe_name.empty()) return false;
    HANDLE pipe = CreateFileW(
        pipe_name.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
        nullptr);
    if (pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe);
        return true;
    }
    const DWORD error = GetLastError();
    return error != ERROR_FILE_NOT_FOUND;
}

bool create_child(const std::wstring &service_path,
                  const std::wstring &event_name,
                  const std::wstring &pipe_name,
                  const std::wstring &program_data,
                  PROCESS_INFORMATION *out_process)
{
    if (out_process == nullptr) return false;
    std::memset(out_process, 0, sizeof(*out_process));
    const std::wstring command =
        L"\"" + service_path + L"\" --console --stop-event \"" +
        event_name + L"\" --pipe-name \"" + pipe_name + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    bool had_program_data = false;
    const std::wstring old_program_data =
        environment_value(L"ProgramData", &had_program_data);
    if (SetEnvironmentVariableW(L"ProgramData", program_data.c_str()) == FALSE) {
        return false;
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    const std::wstring working_directory = module_directory();
    const BOOL created = CreateProcessW(
        nullptr,
        command_line.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW,
        nullptr,
        working_directory.empty() ? nullptr : working_directory.c_str(),
        &startup,
        out_process);
    if (had_program_data) {
        SetEnvironmentVariableW(L"ProgramData", old_program_data.c_str());
    } else {
        SetEnvironmentVariableW(L"ProgramData", nullptr);
    }
    return created != FALSE;
}

bool wait_for_process_exit(PROCESS_INFORMATION *process, DWORD timeout)
{
    if (process == nullptr || process->hProcess == nullptr) return false;
    const DWORD result = WaitForSingleObject(process->hProcess, timeout);
    if (result != WAIT_OBJECT_0) return false;
    DWORD exit_code = 1;
    if (GetExitCodeProcess(process->hProcess, &exit_code) == FALSE) return false;
    return exit_code == 0;
}

struct TestPipePair {
    HANDLE server = INVALID_HANDLE_VALUE;
    HANDLE client = nullptr;

    ~TestPipePair()
    {
        if (client != nullptr) CloseHandle(client);
        if (server != INVALID_HANDLE_VALUE) CloseHandle(server);
    }

    bool open()
    {
        static unsigned sequence = 0;
        const std::wstring name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
            L"probe-fault." + std::to_wstring(GetCurrentProcessId()) + L"." +
            std::to_wstring(++sequence);
        server = CreateNamedPipeW(
            name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS,
            1, 4096, 4096, 0, nullptr);
        if (server == INVALID_HANDLE_VALUE) return false;
        client = connect_pipe(name);
        if (client == nullptr) return false;
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED connection{};
        connection.hEvent = event;
        const BOOL connected = ConnectNamedPipe(server, &connection);
        const DWORD error = connected ? ERROR_SUCCESS : GetLastError();
        if (error == ERROR_IO_PENDING) {
            CancelIoEx(server, &connection);
            DWORD ignored = 0;
            GetOverlappedResult(server, &connection, &ignored, TRUE);
        }
        CloseHandle(event);
        return connected || error == ERROR_PIPE_CONNECTED;
    }
};

ServiceResponse test_response(uint64_t sequence)
{
    ServiceResponse response{};
    fastfs_ipc_frame_header_init(&response.header);
    response.header.message_type = FASTFS_SERVICE_MESSAGE_HEALTH;
    response.header.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    response.header.payload_size = sizeof(response.reply);
    make_request_id(&response.header.request_id, sequence);
    fastfs_service_reply_init(&response.reply);
    response.reply.status = FASTFS_STATUS_OK;
    response.reply.service_state = FASTFS_SERVICE_STATE_RUNNING;
    return response;
}

void exercise_probe_faults()
{
    TestPipePair silent;
    CHECK("只读探针故障夹具使用唯一测试管道", silent.open());
    if (silent.client != nullptr) {
        ServiceResponse response{};
        const ULONGLONG began = GetTickCount64();
        const bool completed = transact(
            silent.client, FASTFS_SERVICE_MESSAGE_HEALTH,
            FASTFS_IPC_FRAME_FLAG_REQUEST, 0, nullptr, 0, 2001, &response, 75);
        const DWORD error = GetLastError();
        CHECK("无响应在请求截止时间内退出并取消 I/O",
              !completed && error == ERROR_TIMEOUT &&
              GetTickCount64() - began < 2000);
        const ServiceResponse valid = test_response(2002);
        CHECK("超时取消后下一响应不被旧 ReadFile 消费",
              write_all(silent.server, &valid.header, sizeof(valid.header)) &&
              write_all(silent.server, &valid.reply, sizeof(valid.reply)) &&
              transact(silent.client, FASTFS_SERVICE_MESSAGE_HEALTH,
                       FASTFS_IPC_FRAME_FLAG_REQUEST, 0, nullptr, 0, 2002,
                       &response));
    }

    TestPipePair partial;
    CHECK("半截响应故障夹具可连接", partial.open());
    if (partial.client != nullptr) {
        const ServiceResponse valid = test_response(2003);
        ServiceResponse response{};
        const bool written = write_all(
            partial.server, &valid.header, sizeof(valid.header) / 2);
        const bool completed = written && transact(
            partial.client, FASTFS_SERVICE_MESSAGE_HEALTH,
            FASTFS_IPC_FRAME_FLAG_REQUEST, 0, nullptr, 0, 2003, &response, 75);
        CHECK("半截响应超时不会拼成成功",
              written && !completed && GetLastError() == ERROR_TIMEOUT);
    }

    const uint32_t invalid_flags[] = {
        FASTFS_IPC_FRAME_FLAG_REQUEST,
        FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_REQUEST,
        FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_MORE,
        FASTFS_IPC_FRAME_FLAG_RESPONSE | UINT32_C(0x80000000)};
    for (uint32_t flags : invalid_flags) {
        TestPipePair malformed;
        const bool opened = malformed.open();
        ServiceResponse fake = test_response(2004);
        fake.header.flags = flags;
        ServiceResponse response{};
        const bool written = opened && write_all(
            malformed.server, &fake.header, sizeof(fake.header));
        const bool completed = written && transact(
            malformed.client, FASTFS_SERVICE_MESSAGE_HEALTH,
            FASTFS_IPC_FRAME_FLAG_REQUEST, 0, nullptr, 0, 2004, &response, 75);
        CHECK("非法响应方向/扩展标志在读取 payload 前拒绝",
              written && !completed && GetLastError() == ERROR_INVALID_DATA);
    }

    TestPipePair error_frame;
    const bool opened = error_frame.open();
    ServiceResponse fake = test_response(2005);
    fake.header.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    ServiceResponse response{};
    CHECK("带 ERROR 标志的 OK 响应不能通过探针",
          opened && write_all(error_frame.server, &fake.header, sizeof(fake.header)) &&
          write_all(error_frame.server, &fake.reply, sizeof(fake.reply)) &&
          !transact(error_frame.client, FASTFS_SERVICE_MESSAGE_HEALTH,
                    FASTFS_IPC_FRAME_FLAG_REQUEST, 0, nullptr, 0, 2005, &response));
}

} // namespace

int run_production_probe()
{
    std::printf("==== FA10 fixed FastFS Service read-only probe ====\n");
    HANDLE pipe = connect_pipe(FASTFS_SERVICE_PIPE_NAME);
    if (pipe == nullptr) {
        std::printf("FAIL: fixed Service pipe is not reachable (error=%lu)\n",
                    static_cast<unsigned long>(GetLastError()));
        return 1;
    }

    int failures = 0;
    fastfs_service_hello hello;
    fastfs_service_hello_init(&hello);
    hello.client_kind = FASTFS_SERVICE_CLIENT_TEST;
    ServiceResponse response{};
    const bool hello_ok = transact(
        pipe, FASTFS_SERVICE_MESSAGE_HELLO,
        FASTFS_IPC_FRAME_FLAG_REQUEST,
        sizeof(hello), &hello, sizeof(hello), 1001, &response);
    if (hello_ok && response.reply.status == FASTFS_STATUS_OK &&
        response.reply.service_state == FASTFS_SERVICE_STATE_RUNNING &&
        response.reply.capabilities == FASTFS_SERVICE_CAPABILITIES) {
        std::printf("PASS: fixed Service HELLO reports Running/capabilities=%llu\n",
                    static_cast<unsigned long long>(response.reply.capabilities));
    } else {
        /*
         * The probe compares the fixed instance with the capabilities of
         * THIS build. When the build gained a capability and the fixed
         * instance has not been redeployed, the observed set differs by
         * design; that is a build/instance difference, not a fixed
         * instance fault. Print both sets so the difference is explicit.
         */
        std::printf("FAIL: fixed Service HELLO did not report the expected state"
                    " (observed capabilities=%llu, this build expects=%llu;"
                    " a difference means the fixed instance still runs an"
                    " older build)\n",
                    static_cast<unsigned long long>(response.reply.capabilities),
                    static_cast<unsigned long long>(FASTFS_SERVICE_CAPABILITIES));
        ++failures;
    }

    response = ServiceResponse{};
    const bool health_ok = hello_ok && transact(
        pipe, FASTFS_SERVICE_MESSAGE_HEALTH,
        FASTFS_IPC_FRAME_FLAG_REQUEST,
        0, nullptr, 0, 1002, &response);
    if (health_ok && response.reply.status == FASTFS_STATUS_OK) {
        std::printf("PASS: fixed Service HEALTH returned OK\n");
    } else {
        std::printf("FAIL: fixed Service HEALTH did not return OK\n");
        ++failures;
    }

    response = ServiceResponse{};
    const bool capabilities_ok = health_ok && transact(
        pipe, FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES,
        FASTFS_IPC_FRAME_FLAG_REQUEST,
        0, nullptr, 0, 1003, &response);
    if (capabilities_ok && response.reply.status == FASTFS_STATUS_OK &&
        response.reply.capabilities == FASTFS_SERVICE_CAPABILITIES) {
        /* durable SUBMIT 的前置能力查询读的就是 GET_CAPABILITIES 的 service_state，
         * 与 HELLO 分开打印，避免"HELLO Running"掩盖该字段缺失。 */
        std::printf("PASS: fixed Service GET_CAPABILITIES returned %llu (service_state=%u)\n",
                    static_cast<unsigned long long>(response.reply.capabilities),
                    static_cast<unsigned>(response.reply.service_state));
    } else {
        std::printf("FAIL: fixed Service GET_CAPABILITIES does not match this build"
                    " (observed=%llu, this build expects=%llu; the fixed"
                    " instance has not been redeployed with this build)\n",
                    static_cast<unsigned long long>(response.reply.capabilities),
                    static_cast<unsigned long long>(FASTFS_SERVICE_CAPABILITIES));
        ++failures;
    }

    CloseHandle(pipe);
    std::printf("==== FA10 fixed Service probe: %d/3 passed ====\n",
                3 - failures);
    return failures == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && std::strcmp(argv[1], "--production-probe") == 0)
        return run_production_probe();
    if (argc != 1) {
        std::fprintf(stderr,
                     "usage: test_fastfs_service_protocol [--production-probe]\n");
        return 2;
    }

    std::printf("==== FA03A FastFS Service named-pipe protocol ====\n");
    exercise_probe_faults();
    const std::wstring module_dir = module_directory();
    const std::wstring service_path =
        module_dir + L"\\fastfs-service-reconcile-test.exe";
    const std::wstring work_root = [] {
        bool present = false;
        const std::wstring configured = environment_value(
            L"UNIONFS_TEST_WORK_ROOT", &present);
        return present && !configured.empty() ? configured :
            module_directory() + L"\\test-work";
    }();
    const std::wstring sandbox = work_root + L"\\fa03a-protocol-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring event_name = L"Local\\FastFS.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring pipe_name =
        std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());

    CHECK("测试沙箱目录可创建", ensure_directory(sandbox));
    CHECK("隔离 Service 可执行文件存在",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    CHECK("隔离 pipe 在启动前不存在", !pipe_already_exists(pipe_name));

    HANDLE stop_event = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
    CHECK("测试控制事件可创建", stop_event != nullptr);
    if (stop_event == nullptr || module_dir.empty()) {
        if (stop_event != nullptr) CloseHandle(stop_event);
        std::printf("==== FA03A protocol: %d/%d passed ====\n",
                    g_tests - g_failures, g_tests);
        return 1;
    }

    PROCESS_INFORMATION process{};
    const bool child_created = create_child(
        service_path, event_name, pipe_name, sandbox, &process);
    CHECK("隔离 console Service 子进程启动", child_created);
    if (!child_created) {
        CloseHandle(stop_event);
        std::printf("==== FA03A protocol: %d/%d passed ====\n",
                    g_tests - g_failures, g_tests);
        return 1;
    }

    HANDLE pipe = connect_pipe(pipe_name);
    CHECK("普通客户端可连接隔离 pipe", pipe != nullptr);
    if (pipe != nullptr) {
        fastfs_service_hello hello;
        fastfs_service_hello_init(&hello);
        hello.client_kind = FASTFS_SERVICE_CLIENT_TEST;
        ServiceResponse response;
        const bool hello_ok = transact(
            pipe, FASTFS_SERVICE_MESSAGE_HELLO,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            sizeof(hello), &hello, sizeof(hello), 1, &response);
        CHECK("合法 hello 返回 OK/Running/无数据面 capability",
              hello_ok && response.reply.status == FASTFS_STATUS_OK &&
              response.reply.service_state == FASTFS_SERVICE_STATE_RUNNING &&
              response.reply.capabilities == FASTFS_SERVICE_CAPABILITIES &&
              (response.header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) != 0);

        response = ServiceResponse{};
        const bool health_ok = transact(
            pipe, FASTFS_SERVICE_MESSAGE_HEALTH,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            0, nullptr, 0, 2, &response);
        CHECK("health 空 payload 返回 OK", health_ok &&
              response.reply.status == FASTFS_STATUS_OK);

        response = ServiceResponse{};
        const bool capabilities_ok = transact(
            pipe, FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            0, nullptr, 0, 3, &response);
        CHECK("get_capabilities 返回确定的受限控制面 capability", capabilities_ok &&
              response.reply.status == FASTFS_STATUS_OK &&
              response.reply.capabilities == FASTFS_SERVICE_CAPABILITIES);

        response = ServiceResponse{};
        const bool unknown_ok = transact(
            pipe, UINT32_C(999), FASTFS_IPC_FRAME_FLAG_REQUEST,
            0, nullptr, 0, 4, &response);
        CHECK("未知 message type 返回 UNSUPPORTED/ERROR",
              unknown_ok && response.reply.status == FASTFS_STATUS_UNSUPPORTED &&
              (response.header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        hello.protocol_version++;
        response = ServiceResponse{};
        const bool bad_version_ok = transact(
            pipe, FASTFS_SERVICE_MESSAGE_HELLO,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            sizeof(hello), &hello, sizeof(hello), 5, &response);
        CHECK("未知 hello protocol version 返回 PROTOCOL",
              bad_version_ok && response.reply.status == FASTFS_STATUS_PROTOCOL);

        response = ServiceResponse{};
        const bool oversized_ok = transact(
            pipe, FASTFS_SERVICE_MESSAGE_HEALTH,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            FASTFS_SERVICE_MAX_PAYLOAD + 1, nullptr, 0, 6, &response);
        CHECK("超额 payload 在分配前被拒绝",
              oversized_ok && response.reply.status == FASTFS_STATUS_PROTOCOL);

        response = ServiceResponse{};
        const bool wrong_direction_ok = transact(
            pipe, FASTFS_SERVICE_MESSAGE_HEALTH,
            FASTFS_IPC_FRAME_FLAG_RESPONSE,
            0, nullptr, 0, 7, &response);
        CHECK("response frame 不能冒充 request", wrong_direction_ok &&
              response.reply.status == FASTFS_STATUS_PROTOCOL);
        CloseHandle(pipe);

        HANDLE truncated_pipe = connect_pipe(pipe_name);
        CHECK("截断测试可重新连接 pipe", truncated_pipe != nullptr);
        if (truncated_pipe != nullptr) {
            fastfs_ipc_frame_header truncated;
            fastfs_ipc_frame_header_init(&truncated);
            truncated.message_type = FASTFS_SERVICE_MESSAGE_HEALTH;
            truncated.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
            make_request_id(&truncated.request_id, 8);
            const bool partial_write = write_all(
                truncated_pipe, &truncated, sizeof(truncated) - 1);
            CHECK("客户端可发送截断 frame", partial_write);
            CloseHandle(truncated_pipe);
        }

        HANDLE recovery_pipe = connect_pipe(pipe_name);
        CHECK("截断客户端断开后服务仍可接受连接", recovery_pipe != nullptr);
        if (recovery_pipe != nullptr) {
            response = ServiceResponse{};
            const bool recovery_ok = transact(
                recovery_pipe, FASTFS_SERVICE_MESSAGE_HEALTH,
                FASTFS_IPC_FRAME_FLAG_REQUEST,
                0, nullptr, 0, 9, &response);
            CHECK("截断后后续 health 仍返回 OK", recovery_ok &&
                  response.reply.status == FASTFS_STATUS_OK);
            CloseHandle(recovery_pipe);
        }
    }

    SetEvent(stop_event);
    const bool stopped = wait_for_process_exit(&process, 5000);
    if (!stopped) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 2000);
    }
    CHECK("测试控制事件触发有界优雅停止", stopped);

    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    CloseHandle(stop_event);

    std::printf("==== FA03A protocol: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
