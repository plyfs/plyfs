/**
 * FA05-I00/I02B-6A FastFS per-user Manager public pipe / 单实例专项。
 *
 * 只启动构建树中的 console Manager 子进程。当前测试不安装 SCM 服务、不加载插件、
 * 不打开 source、不创建 Worker；空 payload MOUNT 保留 UNSUPPORTED 兼容行为，
 * 合法 MOUNT 在无 Service 时按 FA05-I02B-6B 定案返回 typed BUSY。
 */

#include "runtime/manager/manager_instance.h"
#include "runtime/service/service_protocol.h"
#include "runtime/manager/manager_protocol.h"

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

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    const std::wstring path(buffer, length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

bool write_all(HANDLE handle, const void *data, size_t size)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (WriteFile(handle, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE handle, void *data, size_t size)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (ReadFile(handle, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

std::wstring environment_value(const wchar_t *name, bool *present)
{
    if (present != nullptr) *present = false;
    wchar_t buffer[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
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
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

std::string read_text(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) == FALSE || size.QuadPart < 0 ||
        size.QuadPart > 1024 * 1024) {
        CloseHandle(file);
        return {};
    }
    std::string result(static_cast<size_t>(size.QuadPart), '\0');
    const bool ok = result.empty() || read_all(file, result.data(), result.size());
    CloseHandle(file);
    return ok ? result : std::string();
}

bool make_request_id(fastfs_request_id *out, uint64_t sequence)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(
            (sequence + index * UINT64_C(29)) & UINT64_C(0xff));
    }
    return true;
}

bool make_mount_payload(const std::string &source,
                        const std::string &mount_point,
                        const std::string &upper,
                        uint64_t flags,
                        uint32_t exposure_mode,
                        uint32_t frontend,
                        fastfs_runtime_capabilities_t required_capabilities,
                        std::vector<uint8_t> *payload,
                        fastfs_request_key *request_key)
{
    if (payload == nullptr || request_key == nullptr) return false;
    fastfs_manager_mount_request request;
    fastfs_manager_mount_request_init(&request);
    if (!make_request_id(&request.request_key.client_id, 0x91) ||
        !make_request_id(&request.request_key.request_id, 0xb1)) {
        return false;
    }
    request.frontend = frontend;
    request.exposure_mode = exposure_mode;
    request.flags = flags;
    request.required_capabilities = required_capabilities;
    const size_t source_offset = sizeof(request);
    const size_t mount_offset = source_offset + source.size();
    const size_t upper_offset = mount_offset + mount_point.size();
    payload->resize(upper_offset + upper.size());
    fastfs_wire_span_init(&request.source,
                          source_offset,
                          source.size());
    fastfs_wire_span_init(&request.mount_point,
                          mount_offset,
                          mount_point.size());
    fastfs_wire_span_init(&request.upper_path,
                          upper.empty() ? 0 : upper_offset,
                          upper.size());
    std::memcpy(payload->data(), &request, sizeof(request));
    if (!source.empty()) {
        std::memcpy(payload->data() + source_offset,
                    source.data(),
                    source.size());
    }
    if (!mount_point.empty()) {
        std::memcpy(payload->data() + mount_offset,
                    mount_point.data(),
                    mount_point.size());
    }
    if (!upper.empty()) {
        std::memcpy(payload->data() + upper_offset,
                    upper.data(),
                    upper.size());
    }
    *request_key = request.request_key;
    return true;
}

bool make_run_payload(const std::string &executable,
                      const std::string &arguments,
                      std::vector<uint8_t> *payload,
                      fastfs_request_key *request_key)
{
    if (payload == nullptr || request_key == nullptr) return false;
    fastfs_process_run_request request{};
    request.struct_size = sizeof(request);
    request.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    request.request_key.struct_size = sizeof(request.request_key);
    request.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    if (!make_request_id(&request.request_key.client_id, 0x41) ||
        !make_request_id(&request.request_key.request_id, 0x81) ||
        !make_request_id(&request.mount_id, 0xa1) ||
        !make_request_id(&request.view_id, 0xb1) ||
        !make_request_id(&request.generation_id, 0xc1)) {
        return false;
    }
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                    FASTFS_PROCESS_FLAG_NO_FALLBACK;
    request.required_capabilities = 0;
    const size_t executable_offset = sizeof(request);
    const size_t argument_offset = executable_offset + executable.size();
    fastfs_wire_span_init(&request.executable_path,
                          executable_offset, executable.size());
    fastfs_wire_span_init(&request.working_directory, 0, 0);
    fastfs_wire_span_init(&request.argument_blob,
                          argument_offset, arguments.size());
    try {
        payload->assign(argument_offset + arguments.size(), 0);
    } catch (...) {
        return false;
    }
    std::memcpy(payload->data(), &request, sizeof(request));
    std::memcpy(payload->data() + executable_offset,
                executable.data(), executable.size());
    std::memcpy(payload->data() + argument_offset,
                arguments.data(), arguments.size());
    *request_key = request.request_key;
    return true;
}

struct Response final {
    fastfs_ipc_frame_header header{};
    fastfs_manager_reply reply{};
};

bool transact(HANDLE pipe,
              uint32_t message_type,
              uint32_t flags,
              const void *payload,
              size_t payload_size,
              uint64_t sequence,
              Response *out)
{
    if (out == nullptr || payload_size > FASTFS_MANAGER_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = message_type;
    request.flags = flags;
    request.payload_size = payload_size;
    if (!make_request_id(&request.request_id, sequence) ||
        !write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, payload, payload_size) ||
        !read_all(pipe, &out->header, sizeof(out->header))) {
        return false;
    }
    if (out->header.payload_size > FASTFS_MANAGER_MAX_PAYLOAD) return false;
    std::vector<uint8_t> response_payload;
    try {
        response_payload.resize(static_cast<size_t>(out->header.payload_size));
    } catch (...) {
        return false;
    }
    if (!read_all(pipe, response_payload.data(), response_payload.size()) ||
        !fastfs_ipc_frame_is_valid(
            &out->header,
            sizeof(out->header) + response_payload.size(),
            FASTFS_MANAGER_MAX_PAYLOAD) ||
        out->header.message_type != message_type ||
        out->header.payload_size != sizeof(out->reply) ||
        !fastfs_runtime_id_equal(&request.request_id,
                                 &out->header.request_id) ||
        response_payload.size() != sizeof(out->reply)) {
        return false;
    }
    std::memcpy(&out->reply, response_payload.data(), sizeof(out->reply));
    return fastfs_manager_reply_is_valid(&out->reply);
}

bool transact_raw(HANDLE pipe,
                  uint32_t message_type,
                  const void *payload,
                  size_t payload_size,
                  uint64_t sequence,
                  fastfs_ipc_frame_header *response_header,
                  std::vector<uint8_t> *response_payload)
{
    if (response_header == nullptr || response_payload == nullptr ||
        payload_size > FASTFS_MANAGER_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = message_type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = payload_size;
    if (!make_request_id(&request.request_id, sequence) ||
        !write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, payload, payload_size) ||
        !read_all(pipe, response_header, sizeof(*response_header)) ||
        response_header->payload_size > FASTFS_MANAGER_MAX_PAYLOAD ||
        response_header->message_type != message_type ||
        !fastfs_runtime_id_equal(&request.request_id,
                                 &response_header->request_id)) {
        return false;
    }
    try {
        response_payload->assign(
            static_cast<size_t>(response_header->payload_size), 0);
    } catch (...) {
        return false;
    }
    return read_all(pipe,
                    response_payload->data(),
                    response_payload->size()) &&
           fastfs_ipc_frame_is_valid(
               response_header,
               sizeof(*response_header) + response_payload->size(),
               FASTFS_MANAGER_MAX_PAYLOAD);
}

HANDLE connect_pipe(const std::wstring &name)
{
    for (int attempt = 0; attempt != 200; ++attempt) {
        HANDLE pipe = CreateFileW(
            name.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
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
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 50);
        Sleep(25);
    }
    return nullptr;
}

bool create_child(const std::wstring &path,
                  const std::wstring &event_name,
                  const std::wstring &service_pipe,
                  PROCESS_INFORMATION *out)
{
    if (out == nullptr) return false;
    std::memset(out, 0, sizeof(*out));
    /* 必须给 --service-pipe：省略时 Manager 连固定生产 Service pipe，且占用
     * 产品 public pipe/mutex 名；显式给隔离 test pipe 会同时隔离 public pipe
     * 与单实例锁（manager_main.cpp 的 test_namespace 派生）。 */
    const std::wstring command = L"\"" + path +
        L"\" --console --stop-event \"" + event_name + L"\"" +
        (service_pipe.empty() ? std::wstring()
                              : L" --service-pipe \"" + service_pipe + L"\"");
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    return CreateProcessW(nullptr,
                          command_line.data(),
                          nullptr,
                          nullptr,
                          FALSE,
                          CREATE_NO_WINDOW,
                          nullptr,
                          module_directory().c_str(),
                          &startup,
                          out) != FALSE;
}

bool wait_exit(PROCESS_INFORMATION *process, DWORD timeout, DWORD *code)
{
    if (process == nullptr || process->hProcess == nullptr ||
        WaitForSingleObject(process->hProcess, timeout) != WAIT_OBJECT_0) {
        return false;
    }
    DWORD exit_code = 1;
    if (GetExitCodeProcess(process->hProcess, &exit_code) == FALSE) return false;
    if (code != nullptr) *code = exit_code;
    return true;
}

} // namespace

int main()
{
    std::printf("==== FA05-I00 FastFS Manager public pipe ====" "\n");

    fastfs::manager::UserSessionIdentity identity;
    CHECK("可捕获当前用户 SID/session",
          fastfs::manager::capture_current_user_session(&identity) &&
          identity.is_valid());
    const std::wstring pipe_name = fastfs::manager::manager_pipe_name_for(identity);
    CHECK("Manager pipe 名包含受控用户/session 作用域",
          !pipe_name.empty() &&
          pipe_name.find(L"plyfs-manager-v1-") != std::wstring::npos);
    /* 隔离 Service pipe：固定生产 pipe 可能被运行中的固定 Service 持有，且
     * 产品 public pipe/mutex 名不应被测试占用。manager_main.cpp 用
     * "service_pipe_name + 前缀长度" 派生 test namespace，测试侧必须同口径。 */
    const std::wstring service_pipe =
        std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"manager-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring namespace_suffix =
        std::wstring(service_pipe.c_str() +
                     (sizeof(FASTFS_SERVICE_TEST_PIPE_PREFIX) / sizeof(wchar_t)) - 1);
    const std::wstring isolated_pipe_name =
        fastfs::manager::manager_pipe_name_for(identity, namespace_suffix);
    CHECK("隔离 Manager public pipe 名可派生",
          !isolated_pipe_name.empty());

    SECURITY_ATTRIBUTES attributes{};
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    DWORD security_error = ERROR_SUCCESS;
    const bool acl_ok =
        fastfs::manager::build_user_security_attributes(
            identity, &attributes, &descriptor, &security_error);
    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = FALSE;
    PACL dacl = nullptr;
    const bool dacl_ok = acl_ok &&
        GetSecurityDescriptorDacl(attributes.lpSecurityDescriptor,
                                   &dacl_present,
                                   &dacl,
                                   &dacl_defaulted) != FALSE &&
        dacl_present != FALSE && dacl != nullptr;
    CHECK("Manager 用户 ACL 非空且显式可读", dacl_ok);
    if (descriptor != nullptr) LocalFree(descriptor);

    fastfs::manager::ManagerInstance first;
    std::string acquire_error;
    const fastfs_status_t first_status = first.acquire(&acquire_error);
    CHECK("同一 session 首个 Manager 单实例锁可获得",
          first_status == FASTFS_STATUS_OK && first.acquired());
    fastfs::manager::ManagerInstance second;
    const fastfs_status_t second_status = second.acquire(&acquire_error);
    CHECK("同一 session 第二个 Manager 被拒绝且不覆盖锁",
          second_status == FASTFS_STATUS_ALREADY_EXISTS && !second.acquired());
    first.release();

    const std::wstring module_dir = module_directory();
    const std::wstring manager_path = module_dir + L"\\plyfs-manager.exe";
    CHECK("Manager 可执行文件存在",
          GetFileAttributesW(manager_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    const std::wstring runtime_root = module_dir + L"\\test-work\\fa05-manager-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    /* runtime 根**不预创建**：FA06.07 恢复门禁要求根的 owner/DACL 不含其它用户
     * 的写 ACE，而按父目录继承的 ACL 会把共享工作目录的 Everyone:F 带进来；
     * 已存在且 DACL 不安全的根按设计 fail closed（不静默修复）。让 Manager
     * 子进程自己新建根，它会写显式受保护 DACL。 */
    CHECK("隔离 Manager runtime 根的父目录可创建",
          ensure_directory(module_dir + L"\\test-work"));
    bool had_runtime_root = false;
    const std::wstring old_runtime_root = environment_value(
        L"FASTFS_MANAGER_RUNTIME_ROOT", &had_runtime_root);
    CHECK("测试进程切换到隔离 Manager runtime 根目录",
          SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                  runtime_root.c_str()) != FALSE);
    HANDLE stop_event = CreateEventW(
        nullptr,
        TRUE,
        FALSE,
        (L"Local\\FastFS.Manager.Test." +
         std::to_wstring(GetCurrentProcessId()) + L"." +
         std::to_wstring(GetTickCount64())).c_str());
    CHECK("隔离测试停止事件可创建", stop_event != nullptr);

    std::wstring event_name = L"Local\\FastFS.Manager.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    if (stop_event != nullptr) {
        /* 上面的临时名字用于确保命名空间可用；测试子进程使用稳定变量。 */
        CloseHandle(stop_event);
        stop_event = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
    }

    PROCESS_INFORMATION process{};
    const bool child_created = stop_event != nullptr &&
        create_child(manager_path, event_name, service_pipe, &process);
    CHECK("隔离 Manager 子进程启动", child_created);

    HANDLE pipe = child_created ? connect_pipe(isolated_pipe_name) : nullptr;
    CHECK("同用户客户端可连接 public pipe", pipe != nullptr);
    if (pipe != nullptr) {
        const std::string manager_state = read_text(runtime_root + L"\\manager.json");
        CHECK("Manager 先创建 sessions 根和原子 manager.json",
              GetFileAttributesW((runtime_root + L"\\sessions").c_str()) !=
                  INVALID_FILE_ATTRIBUTES &&
              manager_state.find("\"schema_version\": 1") != std::string::npos &&
              manager_state.find("\"state\": \"ready\"") != std::string::npos &&
              manager_state.find("registration_token") == std::string::npos);
        fastfs_manager_hello hello;
        fastfs_manager_hello_init(&hello);
        hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
        hello.client_instance_id.bytes[0] = 0x41;
        CHECK("本地 hello 结构先通过协议校验",
              fastfs_manager_hello_is_valid(&hello));
        Response response;
        const bool hello_ok = transact(
            pipe,
            FASTFS_MANAGER_MESSAGE_HELLO,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            &hello,
            sizeof(hello),
            1,
            &response);
        CHECK("合法 hello 返回 READY/Manager ID", hello_ok &&
              response.reply.status == FASTFS_STATUS_OK &&
              response.reply.manager_state == FASTFS_MANAGER_STATE_READY &&
              !fastfs_runtime_id_is_zero(&response.reply.manager_id));

        response = Response{};
        const bool capabilities_ok = transact(
            pipe,
            FASTFS_MANAGER_MESSAGE_GET_CAPABILITIES,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            nullptr,
            0,
            2,
            &response);
        CHECK("get_capabilities 返回受限 Process Plane capability", capabilities_ok &&
              response.reply.status == FASTFS_STATUS_OK &&
              response.reply.capabilities == FASTFS_MANAGER_CAPABILITIES);

        fastfs_ipc_frame_header list_header{};
        std::vector<uint8_t> list_payload;
        const bool list_ok = transact_raw(
            pipe,
            FASTFS_MANAGER_MESSAGE_LIST,
            nullptr,
            0,
            25,
            &list_header,
            &list_payload);
        fastfs_manager_mount_list_reply list_reply{};
        if (list_payload.size() == sizeof(list_reply)) {
            std::memcpy(&list_reply, list_payload.data(), sizeof(list_reply));
        }
        CHECK("LIST 返回有界 mount state 列表而非 UNSUPPORTED",
              list_ok && list_payload.size() >= sizeof(list_reply) &&
              fastfs_manager_mount_list_reply_is_valid(&list_reply) &&
              list_reply.status == FASTFS_STATUS_OK &&
              list_reply.record_count == 0 &&
              list_payload.size() == sizeof(list_reply) &&
              (list_header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) != 0);

        fastfs_manager_mount_control_request status_request{};
        status_request.struct_size = sizeof(status_request);
        status_request.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        status_request.request_key.struct_size = sizeof(status_request.request_key);
        status_request.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_request_id(&status_request.request_key.client_id, 0x31);
        make_request_id(&status_request.request_key.request_id, 0x71);
        make_request_id(&status_request.mount_id, 0xa1);
        fastfs_ipc_frame_header status_header{};
        std::vector<uint8_t> status_payload;
        const bool status_ok = transact_raw(
            pipe,
            FASTFS_MANAGER_MESSAGE_STATUS,
            &status_request,
            sizeof(status_request),
            26,
            &status_header,
            &status_payload);
        fastfs_manager_mount_status_reply status_reply{};
        if (status_payload.size() == sizeof(status_reply)) {
            std::memcpy(&status_reply, status_payload.data(), sizeof(status_reply));
        }
        CHECK("STATUS 对未知 mount 返回可验证 NOT_FOUND/事实记录",
              status_ok && status_payload.size() == sizeof(status_reply) &&
              fastfs_manager_mount_status_reply_is_valid(&status_reply) &&
              status_reply.status == FASTFS_STATUS_NOT_FOUND &&
              fastfs_runtime_id_equal(&status_reply.record.mount_id,
                                      &status_request.mount_id) &&
              status_reply.record.observation ==
                  FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED &&
              (status_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        fastfs_ipc_frame_header malformed_unmount_header{};
        std::vector<uint8_t> malformed_unmount_payload;
        const bool malformed_unmount_sent = transact_raw(
            pipe,
            FASTFS_MANAGER_MESSAGE_UNMOUNT,
            nullptr,
            0,
            27,
            &malformed_unmount_header,
            &malformed_unmount_payload);
        fastfs_manager_reply malformed_unmount_reply{};
        if (malformed_unmount_payload.size() == sizeof(malformed_unmount_reply)) {
            std::memcpy(&malformed_unmount_reply,
                        malformed_unmount_payload.data(),
                        sizeof(malformed_unmount_reply));
        }
        CHECK("UNMOUNT malformed payload 返回 INVALID_ARGUMENT",
              malformed_unmount_sent &&
              malformed_unmount_payload.size() == sizeof(malformed_unmount_reply) &&
              fastfs_manager_reply_is_valid(&malformed_unmount_reply) &&
              malformed_unmount_reply.status == FASTFS_STATUS_INVALID_ARGUMENT &&
              (malformed_unmount_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        Response malformed_run_response;
        const bool malformed_run_sent = transact(
            pipe,
            FASTFS_MANAGER_MESSAGE_RUN,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            nullptr,
            0,
            28,
            &malformed_run_response);
        CHECK("RUN malformed payload 返回 INVALID_ARGUMENT",
              malformed_run_sent &&
              malformed_run_response.reply.status == FASTFS_STATUS_INVALID_ARGUMENT &&
              (malformed_run_response.header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        std::vector<uint8_t> run_payload;
        fastfs_request_key run_key{};
        const bool run_built = make_run_payload(
            "C:/Windows/System32/notepad.exe",
            "--fastfs-test",
            &run_payload,
            &run_key);
        if (run_built) {
            auto *run_request = reinterpret_cast<fastfs_process_run_request *>(
                run_payload.data());
            run_request->required_capabilities = FASTFS_RUNTIME_CAP_MOUNT_PLAN;
        }
        fastfs_ipc_frame_header run_header{};
        std::vector<uint8_t> run_response_payload;
        const bool run_sent = run_built && transact_raw(
            pipe,
            FASTFS_MANAGER_MESSAGE_RUN,
            run_payload.data(),
            run_payload.size(),
            29,
            &run_header,
            &run_response_payload);
        fastfs_manager_run_reply run_reply{};
        if (run_response_payload.size() == sizeof(run_reply)) {
            std::memcpy(&run_reply,
                        run_response_payload.data(),
                        sizeof(run_reply));
        }
        CHECK("合法 RUN 要求未声明能力时返回 typed UNSUPPORTED 且不启动进程",
              run_sent &&
              run_response_payload.size() == sizeof(run_reply) &&
              fastfs_manager_run_reply_is_valid(&run_reply) &&
              run_reply.status == FASTFS_STATUS_UNSUPPORTED &&
              run_reply.process_state == FASTFS_MANAGER_RUN_STATE_FAILED &&
              fastfs_runtime_id_is_zero(&run_reply.process_id) &&
              fastfs_request_key_equal(&run_reply.request_key, &run_key) &&
              (run_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        hello.required_capabilities = FASTFS_RUNTIME_CAP_MOUNT_PLAN;
        response = Response{};
        const bool required_rejected = transact(
            pipe,
            FASTFS_MANAGER_MESSAGE_HELLO,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            &hello,
            sizeof(hello),
            3,
            &response);
        CHECK("未知 required capability 返回 UNSUPPORTED", required_rejected &&
              response.reply.status == FASTFS_STATUS_UNSUPPORTED &&
              (response.header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        response = Response{};
        const bool mount_not_ready = transact(
            pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            nullptr,
            0,
            4,
            &response);
        CHECK("FA05-I00 mount 尚未接 Worker 且明确返回 UNSUPPORTED",
              mount_not_ready && response.reply.status == FASTFS_STATUS_UNSUPPORTED);

        std::vector<uint8_t> mount_payload;
        fastfs_request_key mount_key{};
        const bool mount_payload_built = make_mount_payload(
            "C:/nonexistent-fastfs-source.zip",
            "C:/fastfs-test-mount",
            "",
            FASTFS_MOUNT_FLAG_READ_ONLY,
            FASTFS_EXPOSURE_NORMAL_MOUNT,
            FASTFS_FRONTEND_AUTO,
            0,
            &mount_payload,
            &mount_key);
        CHECK("可构造合法非空 MOUNT payload",
              mount_payload_built &&
              mount_payload.size() > sizeof(fastfs_manager_mount_request));
        fastfs_ipc_frame_header mount_header{};
        std::vector<uint8_t> mount_response_payload;
        const bool typed_mount = mount_payload_built && transact_raw(
            pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            mount_payload.data(),
            mount_payload.size(),
            41,
            &mount_header,
            &mount_response_payload);
        fastfs_manager_mount_reply mount_reply{};
        if (mount_response_payload.size() == sizeof(mount_reply)) {
            std::memcpy(&mount_reply,
                        mount_response_payload.data(),
                        sizeof(mount_reply));
        }
        /*
         * FA05-I02B-6B 定案：Manager 未注册 Service（本测试环境无 Service）
         * 时，合法 MOUNT 返回 typed BUSY——Service 暂不可用是临时态而非
         * 能力缺失；bootstrap 未开始，不创建任何 mount 对象或 ID。
         */
        CHECK("无 Service 时合法 MOUNT 返回 typed BUSY 且不伪造 ID",
              typed_mount &&
              mount_response_payload.size() == sizeof(mount_reply) &&
              fastfs_manager_mount_reply_is_valid(&mount_reply) &&
              mount_reply.status == FASTFS_STATUS_BUSY &&
              mount_reply.mount_state == FASTFS_MOUNT_STATE_FAILED &&
              fastfs_request_key_equal(&mount_reply.request_key,
                                       &mount_key) &&
              fastfs_runtime_id_is_zero(&mount_reply.mount_id) &&
              mount_reply.view_id_valid == 0 &&
              mount_reply.generation_id_valid == 0 &&
              fastfs_runtime_id_is_zero(&mount_reply.view_id) &&
              fastfs_runtime_id_is_zero(&mount_reply.generation_id) &&
              (mount_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        fastfs_ipc_frame_header retry_header{};
        std::vector<uint8_t> retry_payload;
        const bool retry_ok = mount_payload_built && transact_raw(
            pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            mount_payload.data(),
            mount_payload.size(),
            42,
            &retry_header,
            &retry_payload);
        CHECK("相同 request key 重试不创建第二个 mount 且结果稳定",
              retry_ok && retry_payload.size() == sizeof(mount_reply) &&
              std::memcmp(retry_payload.data(),
                          &mount_reply,
                          sizeof(mount_reply)) == 0);

        std::vector<uint8_t> nul_mount_payload;
        fastfs_request_key nul_mount_key{};
        const bool nul_built = make_mount_payload(
            std::string("C:/source\0x", 11),
            "C:/fastfs-test-mount",
            "",
            FASTFS_MOUNT_FLAG_READ_ONLY,
            FASTFS_EXPOSURE_NORMAL_MOUNT,
            FASTFS_FRONTEND_AUTO,
            0,
            &nul_mount_payload,
            &nul_mount_key);
        Response nul_response;
        const bool nul_rejected = nul_built && transact(
            pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            nul_mount_payload.data(),
            nul_mount_payload.size(),
            43,
            &nul_response);
        CHECK("MOUNT 内嵌 NUL 被 bounded UTF-8 层拒绝",
              nul_rejected &&
              nul_response.reply.status == FASTFS_STATUS_INVALID_ARGUMENT &&
              (nul_response.header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        std::vector<uint8_t> invalid_utf8_payload;
        fastfs_request_key invalid_utf8_key{};
        const bool invalid_utf8_built = make_mount_payload(
            std::string("C:/source\xc0\xaf", 11),
            "C:/fastfs-test-mount",
            "",
            FASTFS_MOUNT_FLAG_READ_ONLY,
            FASTFS_EXPOSURE_NORMAL_MOUNT,
            FASTFS_FRONTEND_AUTO,
            0,
            &invalid_utf8_payload,
            &invalid_utf8_key);
        Response invalid_utf8_response;
        const bool invalid_utf8_rejected = invalid_utf8_built && transact(
            pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            FASTFS_IPC_FRAME_FLAG_REQUEST,
            invalid_utf8_payload.data(),
            invalid_utf8_payload.size(),
            44,
            &invalid_utf8_response);
        CHECK("MOUNT 非法 UTF-8 被 bounded 解码层拒绝",
              invalid_utf8_rejected &&
              invalid_utf8_response.reply.status ==
                  FASTFS_STATUS_INVALID_ARGUMENT &&
              (invalid_utf8_response.header.flags &
               FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        response = Response{};
        const bool wrong_direction = transact(
            pipe,
            FASTFS_MANAGER_MESSAGE_HELLO,
            FASTFS_IPC_FRAME_FLAG_RESPONSE,
            &hello,
            sizeof(hello),
            5,
            &response);
        CHECK("response frame 不能冒充 Manager request", wrong_direction &&
              response.reply.status == FASTFS_STATUS_PROTOCOL);
        CloseHandle(pipe);
    }

    PROCESS_INFORMATION duplicate{};
    const bool duplicate_created = stop_event != nullptr &&
        create_child(manager_path, event_name, service_pipe, &duplicate);
    DWORD duplicate_exit = 0;
    const bool duplicate_finished = duplicate_created &&
        wait_exit(&duplicate, 5000, &duplicate_exit);
    CHECK("同一 session 第二个 Manager 进程有界失败",
          duplicate_finished && duplicate_exit != 0);
    if (duplicate_created) {
        CloseHandle(duplicate.hThread);
        CloseHandle(duplicate.hProcess);
    }

    if (stop_event != nullptr) SetEvent(stop_event);
    DWORD child_exit = 1;
    const bool stopped = child_created && wait_exit(&process, 5000, &child_exit);
    CHECK("停止事件触发 Manager 有界退出", stopped && child_exit == 0);
    if (child_created) {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    if (stop_event != nullptr) CloseHandle(stop_event);
    if (had_runtime_root) {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                old_runtime_root.c_str());
    } else {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
    }

    std::printf("==== FA05-I01 Manager: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
