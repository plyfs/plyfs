/**
 * FA05-I01 Manager -> Service registration 与 manager.json 状态专项。
 *
 * 使用构建树 console Service/Manager 子进程和唯一 sandbox；不安装 SCM、不打开 source、
 * 不创建 Worker。测试验证的是 registration wire 和 Manager 状态事实，不是完整挂载恢复。
 */

#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_protocol.h"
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

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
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

bool read_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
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

HANDLE connect_pipe(const wchar_t *name, DWORD security_flags)
{
    if (name == nullptr) return nullptr;
    for (int attempt = 0; attempt != 240; ++attempt) {
        HANDLE pipe = CreateFileW(name,
                                  GENERIC_READ | GENERIC_WRITE,
                                  0,
                                  nullptr,
                                  OPEN_EXISTING,
                                  security_flags,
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
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(name, 50);
        Sleep(25);
    }
    return nullptr;
}

bool create_child(const std::wstring &path,
                  const std::wstring &event_name,
                  const wchar_t *environment_name,
                  const std::wstring &environment_value_text,
                  PROCESS_INFORMATION *out)
{
    if (out == nullptr) return false;
    std::memset(out, 0, sizeof(*out));
    const std::wstring command = L"\"" + path +
        L"\" --console --stop-event \"" + event_name + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');

    bool had_value = false;
    const std::wstring old_value = environment_value(environment_name, &had_value);
    if (SetEnvironmentVariableW(environment_name,
                                environment_value_text.c_str()) == FALSE) {
        return false;
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    const std::wstring cwd = module_directory();
    const BOOL created = CreateProcessW(nullptr,
                                        command_line.data(),
                                        nullptr,
                                        nullptr,
                                        FALSE,
                                        CREATE_NO_WINDOW,
                                        nullptr,
                                        cwd.c_str(),
                                        &startup,
                                        out);
    if (had_value) {
        SetEnvironmentVariableW(environment_name, old_value.c_str());
    } else {
        SetEnvironmentVariableW(environment_name, nullptr);
    }
    return created != FALSE;
}

bool wait_exit(PROCESS_INFORMATION *process, DWORD timeout, DWORD expected_code)
{
    if (process == nullptr || process->hProcess == nullptr ||
        WaitForSingleObject(process->hProcess, timeout) != WAIT_OBJECT_0) {
        return false;
    }
    DWORD code = 1;
    return GetExitCodeProcess(process->hProcess, &code) != FALSE &&
           code == expected_code;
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
    std::string text(static_cast<size_t>(size.QuadPart), '\0');
    const bool ok = text.empty() || read_all(file, text.data(), text.size());
    CloseHandle(file);
    return ok ? text : std::string();
}

struct Response final {
    fastfs_ipc_frame_header header{};
    fastfs_manager_reply reply{};
};

bool transact_hello(HANDLE pipe, Response *out)
{
    if (pipe == INVALID_HANDLE_VALUE || out == nullptr) return false;
    fastfs_manager_hello hello;
    fastfs_manager_hello_init(&hello);
    hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
    hello.client_instance_id.bytes[0] = 0x62;

    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_MANAGER_MESSAGE_HELLO;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = sizeof(hello);
    fastfs_runtime_id_init(&request.request_id);
    request.request_id.bytes[0] = 0x73;
    if (!write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, &hello, sizeof(hello)) ||
        !read_all(pipe, &out->header, sizeof(out->header))) return false;
    if (out->header.payload_size > FASTFS_MANAGER_MAX_PAYLOAD ||
        out->header.payload_size != sizeof(out->reply) ||
        !fastfs_ipc_frame_is_valid(&out->header,
                                   sizeof(out->header) + out->header.payload_size,
                                   FASTFS_MANAGER_MAX_PAYLOAD)) return false;
    std::vector<uint8_t> payload(static_cast<size_t>(out->header.payload_size));
    if (!read_all(pipe, payload.data(), payload.size())) return false;
    std::memcpy(&out->reply, payload.data(), sizeof(out->reply));
    return fastfs_manager_reply_is_valid(&out->reply) &&
           fastfs_runtime_id_equal(&request.request_id, &out->header.request_id);
}

} // namespace

int main()
{
    std::printf("==== FA05-I01 Manager registration ====" "\n");
    const std::wstring module_dir = module_directory();
    const std::wstring root = module_dir + L"\\test-work\\fa05-manager-registration-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring program_data = root + L"\\programdata";
    CHECK("Manager registration sandbox 根目录可创建", ensure_directory(root));
    CHECK("隔离 ProgramData 目录可创建", ensure_directory(program_data));

    const std::wstring service_event = L"Local\\FastFS.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring manager_event = L"Local\\FastFS.Manager.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    HANDLE service_stop = CreateEventW(nullptr, TRUE, FALSE, service_event.c_str());
    HANDLE manager_stop = CreateEventW(nullptr, TRUE, FALSE, manager_event.c_str());
    CHECK("Service/Manager 隔离停止事件可创建",
          service_stop != nullptr && manager_stop != nullptr);

    const std::wstring service_path = module_dir + L"\\plyfs-service.exe";
    const std::wstring manager_path = module_dir + L"\\plyfs-manager.exe";
    CHECK("构建树 Service/Manager 可执行文件存在",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesW(manager_path.c_str()) != INVALID_FILE_ATTRIBUTES);

    PROCESS_INFORMATION service_process{};
    const bool service_created = service_stop != nullptr &&
        create_child(service_path,
                     service_event,
                     L"ProgramData",
                     program_data,
                     &service_process);
    CHECK("隔离 console Service 子进程启动", service_created);
    HANDLE service_pipe = service_created
        ? connect_pipe(FASTFS_SERVICE_PIPE_NAME,
                       SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION)
        : nullptr;
    CHECK("Manager registration 前 Service pipe 可用", service_pipe != nullptr);
    if (service_pipe != nullptr) CloseHandle(service_pipe);

    bool had_runtime_root = false;
    const std::wstring old_runtime_root = environment_value(
        L"FASTFS_MANAGER_RUNTIME_ROOT", &had_runtime_root);
    const bool runtime_env_set = SetEnvironmentVariableW(
        L"FASTFS_MANAGER_RUNTIME_ROOT", root.c_str()) != FALSE;
    CHECK("Manager 子进程使用隔离 runtime 根", runtime_env_set);
    PROCESS_INFORMATION manager_process{};
    const bool manager_created = runtime_env_set && manager_stop != nullptr &&
        create_child(manager_path,
                     manager_event,
                     L"FASTFS_MANAGER_RUNTIME_ROOT",
                     root,
                     &manager_process);
    CHECK("隔离 console Manager 子进程启动", manager_created);

    fastfs::manager::UserSessionIdentity identity;
    CHECK("可捕获当前用户 SID/session",
          fastfs::manager::capture_current_user_session(&identity) &&
          identity.is_valid());
    const std::wstring manager_pipe_name =
        fastfs::manager::manager_pipe_name_for(identity);
    HANDLE manager_pipe = manager_created
        ? connect_pipe(manager_pipe_name.c_str(),
                       SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION)
        : nullptr;
    CHECK("Manager public pipe 在 registration 后可用", manager_pipe != nullptr);

    if (manager_pipe != nullptr) {
        Response response;
        const bool hello_ok = transact_hello(manager_pipe, &response);
        CHECK("Manager hello 返回 registration_valid=1 和非零 epoch",
              hello_ok && response.reply.status == FASTFS_STATUS_OK &&
              response.reply.registration_valid == 1 &&
              response.reply.service_epoch != 0);
        CloseHandle(manager_pipe);
    }

    const std::string manager_state = read_text(root + L"\\manager.json");
    CHECK("manager.json 记录 ready/registration/epoch 且不含 token",
          manager_state.find("\"state\": \"ready\"") != std::string::npos &&
          manager_state.find("\"registration_valid\": 1") != std::string::npos &&
          manager_state.find("\"service_epoch\": 0") == std::string::npos &&
          manager_state.find("registration_token") == std::string::npos);

    if (manager_stop != nullptr) SetEvent(manager_stop);
    const bool manager_stopped = manager_created &&
        wait_exit(&manager_process, 5000, 0);
    CHECK("Manager registration 子进程有界退出", manager_stopped);
    if (manager_created) {
        CloseHandle(manager_process.hThread);
        CloseHandle(manager_process.hProcess);
    }
    if (service_stop != nullptr) SetEvent(service_stop);
    const bool service_stopped = service_created &&
        wait_exit(&service_process, 5000, 0);
    CHECK("Service 子进程有界退出", service_stopped);
    if (service_created) {
        CloseHandle(service_process.hThread);
        CloseHandle(service_process.hProcess);
    }
    if (had_runtime_root) {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                old_runtime_root.c_str());
    } else {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
    }
    if (service_stop != nullptr) CloseHandle(service_stop);
    if (manager_stop != nullptr) CloseHandle(manager_stop);

    std::printf("==== FA05-I01 Manager registration: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
