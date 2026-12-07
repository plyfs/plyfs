/**
 * FA04-I01 Mount Worker Ready gate 与 FA10 SHARE-35 共享挂载隔离专项。
 *
 * 测试只在构建树下启动隔离的 fastfs-service-reconcile-test/fastfs-mount
 * 子进程，并为每轮 Service/Manager 使用唯一隔离 endpoint：
 * - 不安装 SCM 服务；
 * - 常规 Worker 生命周期验证 BackendPlan、插件、Backend/Frontend 和控制协议；
 * - SHARE-35 另验证 caller-token source import、Service section handoff、真实
 *   MountWorker 与 Manager MOUNT/UNMOUNT 的 readonly ProjFS 生命周期；
 * - 不访问真实用户缓存；
 * - 不连接固定生产 Service pipe，不代表 SCM/跨用户/生产 capability 准入。
 */

#include "runtime/worker/mount_worker.h"
#include "runtime/manager/manager_host.h"
#include "runtime/manager/worker_reconnect_server.h"
#include "runtime/manager/manager_service_client.h"
#include "runtime/manager/manager_protocol.h"
#include "runtime/service/service_protocol.h"
#include "runtime/resources/shared_content_store/service_store_client.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/mount_plan/format_probe.h"
#include "runtime/contracts/mount_directory_identity.h"
#include "vfsbridge/vfsbridge.h"

#include <windows.h>
#include <aclapi.h>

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
std::wstring g_test_service_pipe_name;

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

std::wstring environment_path(const wchar_t *name)
{
    if (name == nullptr || *name == L'\0') return {};
    wchar_t buffer[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        name, buffer, static_cast<DWORD>(std::size(buffer)));
    if (length == 0 || length >= std::size(buffer)) return {};
    return std::wstring(buffer, length);
}

std::wstring real_squashfs_fixture()
{
#ifdef UNIONFS_REAL_SOURCE_DIR
    const char *utf8 = UNIONFS_REAL_SOURCE_DIR
        "/tests/fixtures/archive-random/test.squashfs";
    const int length = MultiByteToWideChar(CP_UTF8, 0, utf8, -1,
                                           nullptr, 0);
    if (length <= 1) return {};
    std::wstring path(static_cast<size_t>(length), L'\0');
    if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, path.data(), length) !=
        length) return {};
    path.pop_back();
    return path;
#else
    return {};
#endif
}

std::wstring real_dwarfs_fixture()
{
#ifdef UNIONFS_REAL_SOURCE_DIR
    const char *utf8 = UNIONFS_REAL_SOURCE_DIR
        "/tests/fixtures/nested.dwarfs";
    const int length = MultiByteToWideChar(CP_UTF8, 0, utf8, -1,
                                           nullptr, 0);
    if (length <= 1) return {};
    std::wstring path(static_cast<size_t>(length), L'\0');
    if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, path.data(), length) !=
        length) return {};
    path.pop_back();
    return path;
#else
    return {};
#endif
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

bool copy_directory_tree(const std::wstring &source,
                         const std::wstring &destination)
{
    const DWORD source_attributes = GetFileAttributesW(source.c_str());
    if (source_attributes == INVALID_FILE_ATTRIBUTES ||
        (source_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (source_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !CreateDirectoryW(destination.c_str(), nullptr)) return false;
    const std::wstring pattern = source + L"\\*";
    WIN32_FIND_DATAW entry{};
    HANDLE search = FindFirstFileW(pattern.c_str(), &entry);
    if (search == INVALID_HANDLE_VALUE) return false;
    bool ok = true;
    do {
        if (wcscmp(entry.cFileName, L".") == 0 ||
            wcscmp(entry.cFileName, L"..") == 0) continue;
        if ((entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            ok = false;
            break;
        }
        const std::wstring from = source + L"\\" + entry.cFileName;
        const std::wstring to = destination + L"\\" + entry.cFileName;
        if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            ok = copy_directory_tree(from, to);
        } else {
            ok = CopyFileW(from.c_str(), to.c_str(), TRUE) != FALSE;
        }
        if (!ok) break;
    } while (FindNextFileW(search, &entry));
    const DWORD end_error = GetLastError();
    FindClose(search);
    return ok && end_error == ERROR_NO_MORE_FILES;
}

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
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

class ScopedEnvironment final {
public:
    ScopedEnvironment(const wchar_t *name, const std::wstring &value)
        : name_(name == nullptr ? L"" : name)
    {
        wchar_t buffer[32768] = {};
        const DWORD length = GetEnvironmentVariableW(
            name_.c_str(), buffer,
            static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
        had_value_ = length != 0 &&
                     length < sizeof(buffer) / sizeof(buffer[0]);
        if (had_value_) old_value_.assign(buffer, length);
        changed_ = !name_.empty() &&
                   SetEnvironmentVariableW(name_.c_str(), value.c_str()) != FALSE;
    }

    ~ScopedEnvironment()
    {
        if (!changed_) return;
        SetEnvironmentVariableW(name_.c_str(),
                                had_value_ ? old_value_.c_str() : nullptr);
    }

    bool changed() const noexcept { return changed_; }

private:
    std::wstring name_;
    std::wstring old_value_;
    bool had_value_ = false;
    bool changed_ = false;
};

bool wide_to_utf8(const std::wstring &value, std::string *out)
{
    if (out == nullptr || value.empty() ||
        value.size() > static_cast<size_t>(INT_MAX)) {
        return false;
    }
    const int input_size = static_cast<int>(value.size());
    const int required = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        value.data(),
        input_size,
        nullptr,
        0,
        nullptr,
        nullptr);
    if (required <= 0) return false;
    std::string converted(static_cast<size_t>(required), '\0');
    if (WideCharToMultiByte(CP_UTF8,
                            WC_ERR_INVALID_CHARS,
                            value.data(),
                            input_size,
                            converted.data(),
                            required,
                            nullptr,
                            nullptr) != required) {
        return false;
    }
    *out = std::move(converted);
    return true;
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
        if (WriteFile(handle,
                      bytes + offset,
                      requested,
                      &written,
                      nullptr) == FALSE ||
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
        if (ReadFile(handle,
                     bytes + offset,
                     requested,
                     &received,
                     nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool write_fixture_file(const std::wstring &path, const char *text)
{
    if (text == nullptr) return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const DWORD size = static_cast<DWORD>(std::strlen(text));
    DWORD written = 0;
    const bool ok = WriteFile(file, text, size, &written, nullptr) != FALSE &&
                    written == size && FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

HANDLE create_control_server(const std::wstring &name)
{
    return CreateNamedPipeW(
        name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1,
        64 * 1024,
        64 * 1024,
        0,
        nullptr);
}

bool accept_control(HANDLE pipe)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE) return false;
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
    if (detail != ERROR_IO_PENDING ||
        WaitForSingleObject(event, 4000) != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &overlapped);
        CloseHandle(event);
        return false;
    }
    DWORD transferred = 0;
    const bool result = GetOverlappedResult(
        pipe, &overlapped, &transferred, FALSE) != FALSE;
    CloseHandle(event);
    return result;
}

bool read_worker_status(HANDLE pipe, fastfs_worker_status *out)
{
    if (out == nullptr) return false;
    fastfs_ipc_frame_header header;
    if (!read_all(pipe, &header, sizeof(header))) {
        std::printf("  worker status header read failed err=%lu\n",
                    static_cast<unsigned long>(GetLastError()));
        return false;
    }
    if (header.header_size != sizeof(header) ||
        header.payload_size != sizeof(fastfs_worker_status) ||
        !fastfs_ipc_frame_is_valid(
            &header,
            sizeof(header) + header.payload_size,
            FASTFS_IPC_MAX_PAYLOAD_DEFAULT) ||
        header.message_type != FASTFS_WORKER_MESSAGE_STATUS ||
        (header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0) {
        std::printf("  worker status header invalid type=%u flags=%u header=%u payload=%llu magic=%08x\n",
                    header.message_type,
                    header.flags,
                    header.header_size,
                    static_cast<unsigned long long>(header.payload_size),
                    header.magic);
        return false;
    }
    if (!read_all(pipe, out, sizeof(*out))) {
        std::printf("  worker status payload read failed err=%lu\n",
                    static_cast<unsigned long>(GetLastError()));
        return false;
    }
    if (!fastfs_worker_status_is_valid(out)) {
        std::printf("  worker status payload invalid state=%u phase=%u status=%u reg=%u ready=%u epoch=%llu\n",
                    out->state, out->phase, out->status,
                    out->registration_valid, out->ready,
                    static_cast<unsigned long long>(out->service_epoch));
        return false;
    }
    return true;
}

bool send_worker_command(HANDLE pipe, uint32_t message_type, uint8_t seed)
{
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    make_id(&header.request_id, seed);
    return write_all(pipe, &header, sizeof(header));
}

bool send_worker_malformed_frame(HANDLE pipe, uint8_t seed)
{
    const size_t payload_size = static_cast<size_t>(
        FASTFS_WORKER_RUN_MAX_PAYLOAD_BYTES + 1);
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = FASTFS_WORKER_MESSAGE_RUN;
    header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    header.payload_size = payload_size;
    make_id(&header.request_id, seed);
    /* 只发送坏 header，不发送声称存在的超大 body，避免对端在
     * fail-closed 后停止读取时让测试写端阻塞。 */
    return write_all(pipe, &header, sizeof(header));
}

bool send_worker_run(HANDLE pipe,
                     const fastfs::worker::MountWorkerPlan &plan,
                     uint64_t service_epoch,
                     uint8_t seed,
                     bool wrong_worker,
                     fastfs_worker_run_reply *out)
{
    if (out == nullptr) return false;
    const std::string executable = "C:/Windows/System32/notepad.exe";
    const std::string working_directory = "C:/Windows";
    const std::string arguments = "--fastfs-test";
    fastfs_worker_run_request request;
    fastfs_worker_run_request_init(&request);
    make_id(&request.request_key.client_id, static_cast<uint8_t>(seed + 1));
    make_id(&request.request_key.request_id, static_cast<uint8_t>(seed + 2));
    request.mount_id = plan.mount_id;
    request.worker_id = plan.worker_id;
    request.view_id = plan.view_id;
    request.generation_id = plan.generation_id;
    if (wrong_worker) make_id(&request.worker_id, static_cast<uint8_t>(seed + 3));
    request.service_epoch = service_epoch;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                    FASTFS_PROCESS_FLAG_NO_FALLBACK;
    const size_t executable_offset = sizeof(request);
    const size_t working_offset = executable_offset + executable.size();
    const size_t arguments_offset = working_offset + working_directory.size();
    const size_t payload_size = arguments_offset + arguments.size();
    std::vector<uint8_t> payload(payload_size, 0);
    request.executable_path.offset = executable_offset;
    request.executable_path.size = executable.size();
    request.working_directory.offset = working_offset;
    request.working_directory.size = working_directory.size();
    request.argument_blob.offset = arguments_offset;
    request.argument_blob.size = arguments.size();
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + executable_offset,
                executable.data(), executable.size());
    std::memcpy(payload.data() + working_offset,
                working_directory.data(), working_directory.size());
    std::memcpy(payload.data() + arguments_offset,
                arguments.data(), arguments.size());

    fastfs_ipc_frame_header request_header;
    fastfs_ipc_frame_header_init(&request_header);
    request_header.message_type = FASTFS_WORKER_MESSAGE_RUN;
    request_header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request_header.payload_size = payload.size();
    make_id(&request_header.request_id, seed);
    if (!write_all(pipe, &request_header, sizeof(request_header)) ||
        !write_all(pipe, payload.data(), payload.size())) {
        return false;
    }

    fastfs_ipc_frame_header response_header;
    if (!read_all(pipe, &response_header, sizeof(response_header)) ||
        response_header.message_type != FASTFS_WORKER_MESSAGE_RUN ||
        (response_header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        (response_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) == 0 ||
        !fastfs_runtime_id_equal(&response_header.request_id,
                                 &request_header.request_id) ||
        response_header.payload_size != sizeof(*out) ||
        !fastfs_ipc_frame_is_valid(
            &response_header,
            sizeof(response_header) + response_header.payload_size,
            FASTFS_IPC_MAX_PAYLOAD_DEFAULT) ||
        !read_all(pipe, out, sizeof(*out))) {
        return false;
    }
    return fastfs_worker_run_reply_is_valid(out);
}

bool send_worker_process_run(HANDLE pipe,
                             const fastfs::worker::MountWorkerPlan &plan,
                             uint64_t service_epoch,
                             uint8_t seed,
                             fastfs_worker_run_reply *out)
{
    if (out == nullptr) return false;
    const std::string executable = "C:/Windows/System32/cmd.exe";
    const std::string working_directory = "C:/Windows";
    const std::string arguments = "/c";
    fastfs_worker_run_request request;
    fastfs_worker_run_request_init(&request);
    make_id(&request.request_key.client_id, static_cast<uint8_t>(seed + 1));
    make_id(&request.request_key.request_id, static_cast<uint8_t>(seed + 2));
    request.mount_id = plan.mount_id;
    request.worker_id = plan.worker_id;
    request.view_id = plan.view_id;
    request.generation_id = plan.generation_id;
    request.service_epoch = service_epoch;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                    FASTFS_PROCESS_FLAG_WAIT_FOR_EXIT |
                    FASTFS_PROCESS_FLAG_NO_FALLBACK;
    request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    const size_t executable_offset = sizeof(request);
    const size_t working_offset = executable_offset + executable.size();
    const size_t arguments_offset = working_offset + working_directory.size();
    const size_t payload_size = arguments_offset + arguments.size();
    std::vector<uint8_t> payload(payload_size, 0);
    request.executable_path.offset = executable_offset;
    request.executable_path.size = executable.size();
    request.working_directory.offset = working_offset;
    request.working_directory.size = working_directory.size();
    request.argument_blob.offset = arguments_offset;
    request.argument_blob.size = arguments.size();
    std::memcpy(payload.data(), &request, sizeof(request));
    std::memcpy(payload.data() + executable_offset,
                executable.data(), executable.size());
    std::memcpy(payload.data() + working_offset,
                working_directory.data(), working_directory.size());
    std::memcpy(payload.data() + arguments_offset,
                arguments.data(), arguments.size());

    fastfs_ipc_frame_header request_header;
    fastfs_ipc_frame_header_init(&request_header);
    request_header.message_type = FASTFS_WORKER_MESSAGE_RUN;
    request_header.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request_header.payload_size = payload.size();
    make_id(&request_header.request_id, seed);
    if (!write_all(pipe, &request_header, sizeof(request_header)) ||
        !write_all(pipe, payload.data(), payload.size())) {
        return false;
    }

    fastfs_ipc_frame_header response_header;
    return read_all(pipe, &response_header, sizeof(response_header)) &&
           response_header.message_type == FASTFS_WORKER_MESSAGE_RUN &&
           (response_header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) != 0 &&
           (response_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) == 0 &&
           fastfs_runtime_id_equal(&response_header.request_id,
                                   &request_header.request_id) &&
           response_header.payload_size == sizeof(*out) &&
           fastfs_ipc_frame_is_valid(
               &response_header,
               sizeof(response_header) + response_header.payload_size,
               FASTFS_IPC_MAX_PAYLOAD_DEFAULT) &&
           read_all(pipe, out, sizeof(*out)) &&
           fastfs_worker_run_reply_is_valid(out);
}

bool create_service_child(const std::wstring &service_path,
                          const std::wstring &event_name,
                          const std::wstring &program_data,
                          PROCESS_INFORMATION *out,
                          const std::wstring &test_store_parent = {})
{
    if (out == nullptr || g_test_service_pipe_name.empty()) return false;
    std::memset(out, 0, sizeof(*out));
    std::wstring command =
        L"\"" + service_path + L"\" --console --stop-event \"" +
        event_name + L"\" --pipe-name \"" + g_test_service_pipe_name +
        L"\"";
    if (!test_store_parent.empty()) {
        command += L" --test-store-parent \"" + test_store_parent + L"\"";
    }
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');

    bool had_program_data = false;
    wchar_t old_buffer[32768] = {};
    const DWORD old_length = GetEnvironmentVariableW(
        L"ProgramData",
        old_buffer,
        static_cast<DWORD>(sizeof(old_buffer) / sizeof(old_buffer[0])));
    had_program_data = old_length != 0 &&
                       old_length < sizeof(old_buffer) / sizeof(old_buffer[0]);
    bool had_trace_path = false;
    wchar_t old_trace_buffer[32768] = {};
    const DWORD old_trace_length = GetEnvironmentVariableW(
        L"FASTFS_TEST_SERVICE_TRACE_FILE", old_trace_buffer,
        static_cast<DWORD>(std::size(old_trace_buffer)));
    had_trace_path = old_trace_length != 0 &&
                     old_trace_length < std::size(old_trace_buffer);
    const std::wstring trace_path = program_data +
        L"\\PlyFS\\logs\\plyfs-service.log";
    if (SetEnvironmentVariableW(L"ProgramData", program_data.c_str()) == FALSE) {
        return false;
    }
    if (SetEnvironmentVariableW(L"FASTFS_TEST_SERVICE_TRACE_FILE",
                                trace_path.c_str()) == FALSE) {
        if (had_program_data) SetEnvironmentVariableW(L"ProgramData", old_buffer);
        else SetEnvironmentVariableW(L"ProgramData", nullptr);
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
        out);
    if (had_program_data) {
        SetEnvironmentVariableW(L"ProgramData", old_buffer);
    } else {
        SetEnvironmentVariableW(L"ProgramData", nullptr);
    }
    if (had_trace_path) {
        SetEnvironmentVariableW(L"FASTFS_TEST_SERVICE_TRACE_FILE",
                                old_trace_buffer);
    } else {
        SetEnvironmentVariableW(L"FASTFS_TEST_SERVICE_TRACE_FILE", nullptr);
    }
    return created != FALSE;
}

bool launch_worker(const std::wstring &worker_path,
                   const std::wstring &plan_path,
                   const std::wstring &control_pipe,
                   PROCESS_INFORMATION *out)
{
    if (out == nullptr || g_test_service_pipe_name.empty()) return false;
    std::memset(out, 0, sizeof(*out));
    const std::wstring command =
        L"\"" + worker_path + L"\" --plan \"" + plan_path +
        L"\" --control-pipe \"" + control_pipe + L"\" --service-pipe \"" +
        g_test_service_pipe_name + L"\" --timeout-ms 1200";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    const std::wstring working_directory = module_directory();
    return CreateProcessW(
        nullptr,
        command_line.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW,
        nullptr,
        working_directory.empty() ? nullptr : working_directory.c_str(),
        &startup,
        out) != FALSE;
}

bool wait_exit(PROCESS_INFORMATION *process,
               DWORD timeout,
               DWORD expected_code,
               DWORD *out_code)
{
    if (process == nullptr || process->hProcess == nullptr ||
        WaitForSingleObject(process->hProcess, timeout) != WAIT_OBJECT_0) {
        return false;
    }
    DWORD code = 1;
    if (GetExitCodeProcess(process->hProcess, &code) == FALSE) return false;
    if (out_code != nullptr) *out_code = code;
    return code == expected_code;
}

bool stop_service(PROCESS_INFORMATION *process, HANDLE stop_event)
{
    if (process == nullptr || process->hProcess == nullptr ||
        stop_event == nullptr) return false;
    SetEvent(stop_event);
    if (WaitForSingleObject(process->hProcess, 5000) != WAIT_OBJECT_0) {
        TerminateProcess(process->hProcess, 1);
        WaitForSingleObject(process->hProcess, 2000);
        return false;
    }
    return true;
}

fastfs::worker::MountWorkerPlan make_plan(const std::wstring &source,
                                          const std::wstring &mount_point,
                                          uint8_t seed,
                                          uint32_t mode =
                                              FASTFS_EXPOSURE_NORMAL_MOUNT)
{
    fastfs::worker::MountWorkerPlan plan;
    plan.request_key.struct_size =
        static_cast<uint32_t>(sizeof(plan.request_key));
    plan.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&plan.request_key.client_id);
    fastfs_runtime_id_init(&plan.request_key.request_id);
    fastfs_runtime_id_init(&plan.worker_id);
    fastfs_runtime_id_init(&plan.mount_id);
    make_id(&plan.request_key.client_id, seed);
    make_id(&plan.request_key.request_id, static_cast<uint8_t>(seed + 40));
    make_id(&plan.worker_id, static_cast<uint8_t>(seed + 70));
    make_id(&plan.mount_id, static_cast<uint8_t>(seed + 100));
    make_id(&plan.view_id, static_cast<uint8_t>(seed + 130));
    make_id(&plan.generation_id, static_cast<uint8_t>(seed + 160));
    plan.frontend = FASTFS_FRONTEND_AUTO;
    plan.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    plan.exposure_mode = mode;
    plan.required_capabilities = mode == FASTFS_EXPOSURE_MOUNTED_BYPASS
        ? FASTFS_RUNTIME_CAP_MOUNTED_BYPASS
        : 0;
    wide_to_utf8(source, &plan.source);
    wide_to_utf8(mount_point, &plan.mount_point);
    /*
     * FA06.11 6.1: the plan carries the 128-bit identity of the mount
     * point directory. When the directory does not exist yet the plan
     * keeps the explicit absent shape and the Worker refuses to mount
     * an existing directory it cannot verify.
     */
    fastfs_mount_directory_identity_v1 identity{};
    std::string identity_error;
    if (fastfs::contracts::capture_mount_directory_identity(
            mount_point, &identity, &identity_error)) {
        plan.directory_identity = identity;
    }
    return plan;
}

bool start_service(const std::wstring &service_path,
                   const std::wstring &sandbox,
                   uint8_t seed,
                   PROCESS_INFORMATION *process,
                   HANDLE *stop_event,
                   const std::wstring &test_store_parent = {})
{
    if (process == nullptr || stop_event == nullptr) return false;
    if (g_test_service_pipe_name.empty()) {
        g_test_service_pipe_name =
            std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
            L"mount-worker-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(seed);
    }
    const std::wstring event_name =
        L"Local\\FastFS.Test.FA04." + std::to_wstring(GetCurrentProcessId()) +
        L"." + std::to_wstring(GetTickCount64()) + L"." +
        std::to_wstring(seed);
    *stop_event = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
    if (*stop_event == nullptr) return false;
    if (!create_service_child(service_path,
                              event_name,
                              sandbox,
                              process,
                              test_store_parent)) {
        CloseHandle(*stop_event);
        *stop_event = nullptr;
        return false;
    }
    return true;
}

bool read_expected_status(HANDLE pipe,
                          uint32_t state,
                          fastfs_status_t status,
                          bool registered,
                          fastfs_worker_status *out,
                          uint32_t expected_phase = UINT32_MAX,
                          uint32_t expected_ready = 0)
{
    if (!read_worker_status(pipe, out)) {
        std::printf("  worker status frame invalid\n");
        return false;
    }
    const bool matched =
        out->state == state &&
        out->status == status &&
        (expected_phase == UINT32_MAX || out->phase == expected_phase) &&
        out->registration_valid == (registered ? 1u : 0u) &&
        out->ready == expected_ready;
    if (!matched) {
        std::printf("  worker status actual state=%u status=%u phase=%u reg=%u ready=%u epoch=%llu\n",
                    out->state,
                    out->status,
                    out->phase,
                    out->registration_valid,
                    out->ready,
                    static_cast<unsigned long long>(out->service_epoch));
    }
    return matched;
}

namespace sc = fastfs::shared_content_store;

bool current_user_sid(std::vector<uint8_t> *sid)
{
    if (sid == nullptr) return false;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE)
        return false;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    std::vector<uint8_t> storage(required <= 4096 ? required : 0);
    const bool queried = !storage.empty() &&
        GetTokenInformation(token, TokenUser, storage.data(), required,
                            &required) != FALSE;
    CloseHandle(token);
    if (!queried) return false;
    PSID user = reinterpret_cast<TOKEN_USER *>(storage.data())->User.Sid;
    if (!IsValidSid(user)) return false;
    std::vector<uint8_t> compact(GetLengthSid(user));
    if (!CopySid(static_cast<DWORD>(compact.size()), compact.data(), user))
        return false;
    sid->swap(compact);
    return true;
}

HANDLE current_user_impersonation_token()
{
    HANDLE primary = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE,
                         &primary) == FALSE) return nullptr;
    HANDLE impersonation = nullptr;
    const bool duplicated = DuplicateTokenEx(
        primary, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
        SecurityImpersonation, TokenImpersonation, &impersonation) != FALSE;
    CloseHandle(primary);
    return duplicated ? impersonation : nullptr;
}

bool protect_machine_store_parent(const std::wstring &path, PSID broker_sid)
{
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> admins(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD admins_size = static_cast<DWORD>(admins.size());
    if (broker_sid == nullptr || !IsValidSid(broker_sid) ||
        !CreateWellKnownSid(WinLocalSystemSid, nullptr,
                            system.data(), &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                            admins.data(), &admins_size)) return false;
    PSID principals[] = {system.data(), admins.data(), broker_sid};
    EXPLICIT_ACCESSW entries[3]{};
    for (size_t index = 0; index != 3; ++index) {
        entries[index].grfAccessPermissions = GENERIC_ALL;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    PACL acl = nullptr;
    if (SetEntriesInAclW(3, entries, nullptr, &acl) != ERROR_SUCCESS ||
        acl == nullptr) return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}

bool read_one_projected_byte(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    char byte = 0;
    DWORD received = 0;
    const bool ok = ReadFile(file, &byte, 1, &received, nullptr) != FALSE &&
                    received == 1;
    CloseHandle(file);
    return ok;
}

HANDLE connect_manager_public_pipe(const std::wstring &name)
{
    for (int attempt = 0; attempt != 200; ++attempt) {
        HANDLE pipe = CreateFileW(
            name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            if (SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr) != FALSE)
                return pipe;
            CloseHandle(pipe);
            return INVALID_HANDLE_VALUE;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY)
            return INVALID_HANDLE_VALUE;
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 50);
        Sleep(25);
    }
    return INVALID_HANDLE_VALUE;
}

bool transact_manager_public_pipe(
    HANDLE pipe,
    uint32_t message_type,
    const void *payload,
    size_t payload_size,
    uint8_t request_seed,
    fastfs_ipc_frame_header *response_header,
    std::vector<uint8_t> *response_payload)
{
    if (pipe == INVALID_HANDLE_VALUE || response_header == nullptr ||
        response_payload == nullptr ||
        payload_size > FASTFS_MANAGER_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = message_type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = payload_size;
    make_id(&request.request_id, request_seed);
    if (!write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, payload, payload_size) ||
        !read_all(pipe, response_header, sizeof(*response_header)) ||
        response_header->message_type != message_type ||
        (response_header->flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        (response_header->flags & FASTFS_IPC_FRAME_FLAG_REQUEST) != 0 ||
        !fastfs_runtime_id_equal(&request.request_id,
                                 &response_header->request_id) ||
        response_header->payload_size > FASTFS_MANAGER_MAX_PAYLOAD) {
        return false;
    }
    try {
        response_payload->assign(
            static_cast<size_t>(response_header->payload_size), 0);
    } catch (...) {
        return false;
    }
    return read_all(pipe, response_payload->data(), response_payload->size()) &&
        fastfs_ipc_frame_is_valid(
            response_header,
            sizeof(*response_header) + response_payload->size(),
            FASTFS_MANAGER_MAX_PAYLOAD);
}

bool make_shared_manager_mount_payload(
    const std::wstring &source,
    const std::wstring &mount_point,
    uint8_t seed,
    std::vector<uint8_t> *payload,
    fastfs_request_key *request_key)
{
    if (payload == nullptr || request_key == nullptr) return false;
    std::string source_utf8;
    std::string mount_utf8;
    if (!wide_to_utf8(source, &source_utf8) ||
        !wide_to_utf8(mount_point, &mount_utf8)) return false;
    fastfs_manager_mount_request request;
    fastfs_manager_mount_request_init(&request);
    make_id(&request.request_key.client_id, seed);
    make_id(&request.request_key.request_id,
            static_cast<uint8_t>(seed + 1));
    request.source.offset = sizeof(request);
    request.source.size = source_utf8.size();
    request.mount_point.offset = sizeof(request) + source_utf8.size();
    request.mount_point.size = mount_utf8.size();
    request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
                    FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    request.required_capabilities =
        FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    try {
        payload->assign(sizeof(request) + source_utf8.size() +
                        mount_utf8.size(), 0);
    } catch (...) {
        return false;
    }
    std::memcpy(payload->data(), &request, sizeof(request));
    std::memcpy(payload->data() + request.source.offset,
                source_utf8.data(), source_utf8.size());
    std::memcpy(payload->data() + request.mount_point.offset,
                mount_utf8.data(), mount_utf8.size());
    *request_key = request.request_key;
    return fastfs_manager_mount_request_is_valid(
        reinterpret_cast<const fastfs_manager_mount_request *>(payload->data()),
        payload->size()) != 0;
}

bool run_shared_base_manager_mount_e2e(
    const std::wstring &service_pipe,
    const std::wstring &source,
    const std::wstring &mount_point,
    const std::wstring &runtime_root,
    const std::wstring &worker_runtime_directory)
{
    using fastfs::manager::ManagerHost;
    const fastfs_runtime_capabilities_t test_capabilities =
        FASTFS_MANAGER_CAPABILITIES |
        FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    const std::wstring instance_suffix = L"test-share35-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    ScopedEnvironment manager_runtime_environment(
        L"FASTFS_MANAGER_RUNTIME_ROOT", runtime_root);
    ManagerHost manager(service_pipe, test_capabilities, instance_suffix,
                        worker_runtime_directory);
    const bool started = manager_runtime_environment.changed() &&
                         manager.start();
    CHECK("S1 ManagerHost 使用隔离命名空间和 runtime 启动",
          started && manager.registration().valid);
    if (!started) {
        manager.stop();
        return false;
    }

    HANDLE pipe = connect_manager_public_pipe(manager.pipe_name());
    CHECK("S1 客户端连接 ManagerHost 独立 public pipe",
          pipe != INVALID_HANDLE_VALUE);
    if (pipe == INVALID_HANDLE_VALUE) {
        manager.stop();
        return false;
    }

    fastfs_manager_hello hello;
    fastfs_manager_hello_init(&hello);
    hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
    hello.required_capabilities = FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    make_id(&hello.client_instance_id, 0xB1);
    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> response;
    const bool hello_wire = transact_manager_public_pipe(
        pipe, FASTFS_MANAGER_MESSAGE_HELLO, &hello, sizeof(hello), 0xB2,
        &header, &response) && response.size() == sizeof(fastfs_manager_reply);
    fastfs_manager_reply hello_reply{};
    if (hello_wire) std::memcpy(&hello_reply, response.data(), sizeof(hello_reply));
    const bool hello_ok = hello_wire &&
        fastfs_manager_reply_is_valid(&hello_reply) &&
        hello_reply.status == FASTFS_STATUS_OK &&
        hello_reply.registration_valid != 0 &&
        (hello_reply.capabilities & FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION) != 0;
    CHECK("S1 Manager 只在隔离测试实例显式声明 shared-base capability",
          hello_ok);

    fastfs_manager_operation_status_request operation_status_request;
    fastfs_manager_operation_status_request_init(&operation_status_request);
    make_id(&operation_status_request.request_key.client_id, 0xA1);
    make_id(&operation_status_request.request_key.request_id, 0xA2);
    fastfs_manager_operation_status_reply operation_status_reply{};
    const bool operation_status_wire = hello_ok &&
        transact_manager_public_pipe(
            pipe, FASTFS_MANAGER_MESSAGE_OPERATION_STATUS,
            &operation_status_request, sizeof(operation_status_request), 0xA3,
            &header, &response) &&
        response.size() == sizeof(operation_status_reply);
    if (operation_status_wire) {
        std::memcpy(&operation_status_reply, response.data(),
                    sizeof(operation_status_reply));
    }
    const bool operation_status_ok = operation_status_wire &&
        fastfs_manager_operation_status_reply_is_valid(
            &operation_status_reply) &&
        operation_status_reply.status == FASTFS_STATUS_UNSUPPORTED &&
        (header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0 &&
        operation_status_reply.operation_state == 0 &&
        operation_status_reply.journal_revision == 0 &&
        operation_status_reply.target_revision == 0 &&
        fastfs_runtime_id_is_zero(&operation_status_reply.request_key.client_id) &&
        fastfs_runtime_id_is_zero(&operation_status_reply.request_key.request_id) &&
        fastfs_runtime_id_is_zero(&operation_status_reply.mount_id);
    if (!operation_status_ok) {
        std::printf("  operation STATUS detail wire=%u size=%zu status=%u valid=%u flags=%u manager_state=%u operation_state=%u revisions=%llu/%llu\n",
                    operation_status_wire ? 1U : 0U,
                    response.size(),
                    static_cast<unsigned>(operation_status_reply.status),
                    fastfs_manager_operation_status_reply_is_valid(
                        &operation_status_reply) ? 1U : 0U,
                    header.flags,
                    operation_status_reply.manager_state,
                    operation_status_reply.operation_state,
                    static_cast<unsigned long long>(
                        operation_status_reply.journal_revision),
                    static_cast<unsigned long long>(
                        operation_status_reply.target_revision));
    }
    CHECK("Manager operation STATUS 经活动 Service registration 转发并在 journal 不可用时 fail closed",
          operation_status_ok);

    std::vector<uint8_t> mount_payload;
    fastfs_request_key mount_key{};
    // 最终 mount root 由 Worker 的 ReadonlyMountRoot 创建并固化受保护
    // ACL；Manager 只提交路径，不预创建带继承 ACL 的普通目录。
    const bool payload_ready = hello_ok &&
        make_shared_manager_mount_payload(source, mount_point, 0xB3,
                                          &mount_payload, &mount_key);
    CHECK("S1 构造受约束的 ProjFS Normal readonly shared MOUNT",
          payload_ready);

    bool persistent_rejected = false;
    if (payload_ready) {
        std::vector<uint8_t> persistent_payload = mount_payload;
        fastfs_manager_mount_request persistent_request{};
        std::memcpy(&persistent_request,
                    persistent_payload.data(),
                    sizeof(persistent_request));
        persistent_request.lifetime_mode =
            FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
        persistent_request.persistent_mount_id.bytes[0] = 0xE1;
        std::memcpy(persistent_payload.data(),
                    &persistent_request,
                    sizeof(persistent_request));
        fastfs_manager_mount_reply persistent_reply{};
        const bool schema_valid =
            fastfs_manager_mount_request_is_valid(
                reinterpret_cast<const fastfs_manager_mount_request *>(
                    persistent_payload.data()),
                persistent_payload.size()) != 0;
        const bool reply_received = schema_valid &&
            transact_manager_public_pipe(
                pipe, FASTFS_MANAGER_MESSAGE_MOUNT,
                persistent_payload.data(), persistent_payload.size(), 0xE0,
                &header, &response) &&
            response.size() == sizeof(persistent_reply);
        if (reply_received) {
            std::memcpy(&persistent_reply,
                        response.data(),
                        sizeof(persistent_reply));
            persistent_rejected =
                fastfs_manager_mount_reply_is_valid(&persistent_reply) &&
                persistent_reply.status == FASTFS_STATUS_UNSUPPORTED &&
                persistent_reply.mount_state == FASTFS_MOUNT_STATE_FAILED &&
                fastfs_runtime_id_is_zero(&persistent_reply.mount_id);
        }
    }
    CHECK("显式持久 shared MOUNT 在导入源/启动 Worker 前 fail closed",
          persistent_rejected);

    fastfs_manager_mount_reply mount_reply{};
    bool mount_ready = false;
    if (payload_ready) {
        for (uint32_t attempt = 0; attempt != 300; ++attempt) {
            if (!transact_manager_public_pipe(
                    pipe, FASTFS_MANAGER_MESSAGE_MOUNT,
                    mount_payload.data(), mount_payload.size(),
                    static_cast<uint8_t>(0xB4 + (attempt % 60)),
                    &header, &response) ||
                response.size() != sizeof(mount_reply)) break;
            std::memcpy(&mount_reply, response.data(), sizeof(mount_reply));
            if (!fastfs_manager_mount_reply_is_valid(&mount_reply) ||
                mount_reply.status != FASTFS_STATUS_OK ||
                mount_reply.mount_state == FASTFS_MOUNT_STATE_FAILED) break;
            if (mount_reply.mount_state == FASTFS_MOUNT_STATE_READY) {
                mount_ready = true;
                break;
            }
            Sleep(100);
        }
    }
    if (!mount_ready) {
        std::printf("  Manager shared MOUNT detail status=%u state=%u header_flags=%u last_error=%lu\n",
                    static_cast<unsigned>(mount_reply.status),
                    mount_reply.mount_state,
                    header.flags,
                    static_cast<unsigned long>(manager.last_platform_error()));
        if (!fastfs_runtime_id_is_zero(&mount_reply.mount_id)) {
            fastfs_manager_mount_control_request status_request;
            fastfs_manager_mount_control_request_init(&status_request);
            status_request.request_key = mount_key;
            status_request.mount_id = mount_reply.mount_id;
            fastfs_manager_mount_status_reply status_reply{};
            if (transact_manager_public_pipe(
                    pipe, FASTFS_MANAGER_MESSAGE_STATUS,
                    &status_request, sizeof(status_request), 0xEF,
                    &header, &response) &&
                response.size() == sizeof(status_reply)) {
                std::memcpy(&status_reply, response.data(), sizeof(status_reply));
                if (fastfs_manager_mount_status_reply_is_valid(&status_reply)) {
                    std::printf("  Manager Worker observation state=%u phase=%u status=%u observation=%u pid=%u\n",
                                status_reply.record.worker_state,
                                status_reply.record.worker_phase,
                                static_cast<unsigned>(
                                    status_reply.record.worker_status),
                                status_reply.record.observation,
                                status_reply.record.process_id);
                }
            }
        }
    }
    CHECK("S1 Manager MOUNT 经 caller-token 导入后由真实 Worker 达到 READY",
          mount_ready &&
          fastfs_request_key_equal(&mount_reply.request_key, &mount_key) &&
          !fastfs_runtime_id_is_zero(&mount_reply.mount_id));

    const std::wstring held_source = source + L".manager-held";
    const bool source_held = mount_ready &&
        MoveFileExW(source.c_str(), held_source.c_str(),
                    MOVEFILE_WRITE_THROUGH) != FALSE;
    CHECK("Manager READY 后原始压缩包路径可隔离",
          source_held);
    const bool projected_read = source_held &&
        read_one_projected_byte(mount_point + L"\\b.txt");
    CHECK("Manager Worker 只通过 Service readonly section 提供 ProjFS 内容",
          projected_read);

    fastfs_manager_mount_control_request unmount_request;
    fastfs_manager_mount_control_request_init(&unmount_request);
    unmount_request.request_key = mount_key;
    unmount_request.mount_id = mount_reply.mount_id;
    bool unmounted = false;
    if (mount_ready) {
        for (uint32_t attempt = 0; attempt != 200; ++attempt) {
            if (!transact_manager_public_pipe(
                    pipe, FASTFS_MANAGER_MESSAGE_UNMOUNT,
                    &unmount_request, sizeof(unmount_request),
                    static_cast<uint8_t>(0xF0 + (attempt % 15)),
                    &header, &response) ||
                response.size() != sizeof(mount_reply)) break;
            std::memcpy(&mount_reply, response.data(), sizeof(mount_reply));
            if (mount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED &&
                mount_reply.status == FASTFS_STATUS_OK) {
                unmounted = true;
                break;
            }
            if (mount_reply.mount_state == FASTFS_MOUNT_STATE_FAILED &&
                mount_reply.status != FASTFS_STATUS_BUSY) break;
            Sleep(100);
        }
    }
    CHECK("Manager UNMOUNT 完成 Worker STOP/section close/pin release",
          unmounted);
    CloseHandle(pipe);
    manager.stop();
    const bool source_restored = !source_held ||
        MoveFileExW(held_source.c_str(), source.c_str(),
                    MOVEFILE_WRITE_THROUGH) != FALSE;
    CHECK("Manager shared mount 测试恢复隔离压缩包路径",
          source_restored);
    return started && hello_ok && payload_ready && mount_ready &&
           source_held && projected_read && unmounted && source_restored;
}

bool run_shared_base_mount_worker_e2e(const std::wstring &service_path,
                                      const std::wstring &worker_path,
                                      const std::wstring &sandbox,
                                      const std::wstring &test_root,
                                      const std::wstring &external_service_pipe = {})
{
    using namespace fastfs::worker;
    const bool external_service = !external_service_pipe.empty();
    const std::wstring service_test_prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (external_service &&
        (external_service_pipe.size() <= service_test_prefix.size() ||
         external_service_pipe.compare(0, service_test_prefix.size(),
                                       service_test_prefix) != 0 ||
         environment_path(L"FASTFS_TEST_SHARE37_STORE_PARENT").empty() ||
         environment_path(L"FASTFS_TEST_SHARE36_INSTALL_BIN").empty())) {
        std::printf("  SHARE-37 external test requires unique FastFS.Test pipe, Store parent and opt-in package bin\n");
        return false;
    }
    const std::wstring base = test_root + L"\\test-work\\s35-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring machine_store_base =
        test_root + L"\\test-machine-store\\s35-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring store_parent = external_service
        ? environment_path(L"FASTFS_TEST_SHARE37_STORE_PARENT")
        : machine_store_base + L"\\machine-parent";
    const std::wstring mount = base + L"\\mount";
    const std::wstring plan_path = base + L"\\shared.fplan";
    const std::wstring source = base + L"\\image.dwarfs";
    const std::wstring held_source = source + L".share35-held";
    const std::wstring worker_runtime = base + L"\\worker-runtime";
    const std::wstring isolated_worker = worker_runtime + L"\\plyfs-worker.exe";
    const std::wstring isolated_plugins = worker_runtime + L"\\plugins";
    const std::wstring package_bin =
        environment_path(L"FASTFS_TEST_SHARE36_INSTALL_BIN");
    const std::wstring section_reader =
        test_root + L"\\test-work\\fa10-share16-reader\\dwarfs.dll";
    const DWORD external_store_attributes = store_parent.empty()
        ? INVALID_FILE_ATTRIBUTES : GetFileAttributesW(store_parent.c_str());
    const bool external_store_ready = !external_service ||
        (external_store_attributes != INVALID_FILE_ATTRIBUTES &&
         (external_store_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
         (external_store_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0);
    const bool directories = external_service
        ? ensure_directory(base) && external_store_ready
        : ensure_directory(test_root + L"\\test-machine-store") &&
              ensure_directory(machine_store_base) && ensure_directory(base) &&
              ensure_directory(store_parent);
    CHECK("S1 Worker 隔离 Store parent/base 目录已创建，挂载根交给只读 carrier 创建", directories);
    if (!directories) return false;
    const std::wstring fixture = real_dwarfs_fixture();
    const bool fixture_copied = !fixture.empty() &&
        CopyFileW(fixture.c_str(), source.c_str(), FALSE) != FALSE;
    CHECK("S1 Worker 使用隔离复制的真实 DwarFS fixture", fixture_copied);
    if (!fixture_copied) return false;
    const bool worker_runtime_ready = external_service
        ? (!package_bin.empty() &&
           copy_directory_tree(package_bin, worker_runtime))
        : (ensure_directory(worker_runtime) &&
           CopyFileW(worker_path.c_str(), isolated_worker.c_str(), TRUE) != FALSE &&
           copy_directory_tree(test_root + L"\\plugins", isolated_plugins) &&
           CopyFileW(section_reader.c_str(),
                     (worker_runtime + L"\\dwarfs.dll").c_str(), TRUE) != FALSE);
    CHECK(external_service
              ? "SCM Worker 使用 SHARE-36 安装包 runtime 闭包的隔离副本"
              : "S1 Worker 运行时使用隔离插件副本和新版 section reader，不覆盖 build DLL",
          worker_runtime_ready);
    if (!worker_runtime_ready) return false;
    if (external_service)
        std::puts("SHARE37_INSTALLED_WORKER_RUNTIME_COPIED=1");

    std::vector<uint8_t> user_sid;
    const bool have_sid = current_user_sid(&user_sid);
    CHECK("S1 Worker 捕获当前 TokenUser SID", have_sid);
    if (!have_sid) return false;
    const bool parent_acl_ready = external_service ||
        protect_machine_store_parent(store_parent,
                                     reinterpret_cast<PSID>(user_sid.data()));
    CHECK(external_service
              ? "SCM machine parent 由 wrapper 预置独立 Service SID DACL"
              : "S1 Worker 测试 machine parent 写入受保护 DACL",
          parent_acl_ready);

    std::shared_ptr<sc::MachineStoreRoot> machine_root;
    std::string store_error;
    bool root_open = external_service;
    if (!external_service) {
        try { machine_root = std::make_shared<sc::MachineStoreRoot>(); }
        catch (...) {}
        root_open = machine_root && sc::open_machine_store_root(
            store_parent, user_sid.data(), machine_root.get(), &store_error);
        if (!root_open) {
            std::printf("  isolated machine root: %s\n", store_error.c_str());
        }
    }
    CHECK(external_service
              ? "SCM Service machine Store parent 是唯一、存在且非 reparse 的测试路径"
              : "S1 Worker 测试 machine Store 只在隔离 protected root 打开",
          root_open && (external_service || machine_root->validated()));
    if (!root_open) return false;

    BackendPlan shared_source_backend;
    std::string backend_error;
    const bool shared_source_resolved = vfsbridge_resolve_backend(
        source, &shared_source_backend, &backend_error);
    if (!shared_source_resolved ||
        shared_source_backend.backend != BackendType::Dwarfs) {
        std::printf("  shared source backend detail resolved=%d backend=%u error=%s\n",
                    shared_source_resolved ? 1 : 0,
                    static_cast<unsigned>(shared_source_backend.backend),
                    backend_error.c_str());
    }
    CHECK("S1 shared section fixture 被本机 BackendPlan 识别为 DwarFS",
          shared_source_resolved &&
          shared_source_backend.backend == BackendType::Dwarfs);

    g_test_service_pipe_name = external_service
        ? external_service_pipe
        : std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"share35-worker-" +
              std::to_wstring(GetCurrentProcessId()) + L"-" +
              std::to_wstring(GetTickCount64());
    PROCESS_INFORMATION service{};
    HANDLE service_stop = nullptr;
    const bool service_started = external_service || start_service(
        service_path, sandbox, 91, &service, &service_stop, store_parent);
    CHECK(external_service
              ? "S1 Worker 连接 wrapper 已核验的唯一 SCM test Service pipe"
              : "S1 Worker 唯一测试 pipe + 隔离 machine root Service 启动",
          service_started);
    if (!service_started) {
        g_test_service_pipe_name.clear();
        return false;
    }

    bool unbound_pin_rejected = external_service;
    if (!external_service) {
        fastfs_runtime_id probe_client_id, probe_view_id, probe_generation_id;
        fastfs_runtime_id probe_pin_id, probe_unpin_id, probe_holder_id;
        make_id(&probe_client_id, 0x61);
        make_id(&probe_view_id, 0x62);
        make_id(&probe_generation_id, 0x63);
        make_id(&probe_pin_id, 0x64);
        make_id(&probe_unpin_id, 0x65);
        make_id(&probe_holder_id, 0x66);
        sc::ServiceStoreClientOptions probe_options;
        probe_options.service_pipe_name = g_test_service_pipe_name;
        probe_options.client_id = probe_client_id;
        probe_options.cache_domain_id = machine_root->domain_id;
        probe_options.timeout_ms = 5000;
        fastfs_status_t probe_status = FASTFS_STATUS_INTERNAL;
        std::string probe_error;
        auto probe_client = sc::ServiceStoreClient::open(
            probe_options, &probe_status, &probe_error);
        sc::ObjectDescriptor absent_descriptor;
        absent_descriptor.cache_domain_id = machine_root->domain_id;
        absent_descriptor.object_domain = sc::ObjectDomain::RawFile;
        const char probe_bytes[] = "unpublished-fa10-pin-probe";
        absent_descriptor.logical_size = sizeof(probe_bytes) - 1;
        absent_descriptor.stored_size = sizeof(probe_bytes) - 1;
        absent_descriptor.producer = "fa10.share.s2/unbound-pin-probe";
        absent_descriptor.reader_compat_version = 1;
        const bool probe_digest = sc::compute_object_digest(
            sc::ObjectDomain::RawFile, probe_bytes, sizeof(probe_bytes) - 1,
            &absent_descriptor.object_digest, &probe_error);
        sc::ServiceStorePinResult probe_result;
        const bool probe_rpc = probe_client && probe_status == FASTFS_STATUS_OK &&
            probe_digest && probe_client->pin_view(
                probe_view_id, probe_generation_id, probe_pin_id,
                probe_unpin_id, probe_holder_id, absent_descriptor,
                &probe_result, &probe_error);
        unbound_pin_rejected = probe_rpc &&
            probe_result.status == FASTFS_STATUS_ACCESS_DENIED;
        if (!unbound_pin_rejected) {
            std::printf("  unbound PIN_VIEW detail open=%d status=%u rpc=%d reply=%u error=%s\n",
                        probe_client ? 1 : 0,
                        static_cast<unsigned>(probe_status),
                        probe_rpc ? 1 : 0,
                        static_cast<unsigned>(probe_result.status),
                        probe_error.c_str());
        }
        CHECK("未绑定 machine domain 的无对象 PIN_VIEW 在对象查询前被拒绝",
              unbound_pin_rejected);
        probe_client.reset();
        sc::OwnerPinJournal probe_journal(machine_root, probe_view_id);
        sc::OwnerPinRecord probe_owner;
        const bool probe_left_no_owner_state = probe_journal.load(
                &probe_owner, &probe_error) &&
            probe_owner.phase == sc::OwnerPinPhase::Missing;
        unbound_pin_rejected = unbound_pin_rejected &&
            probe_left_no_owner_state;
        CHECK("拒绝未绑定 pin 后没有写入 owner pin journal",
              probe_left_no_owner_state);
    }

    fastfs::manager::ManagerRegistrationLease manager_registration;
    fastfs_runtime_id manager_id{};
    make_id(&manager_id, 90);
    fastfs_status_t manager_registration_status = FASTFS_STATUS_INTERNAL;
    const bool manager_registered =
        fastfs::manager::register_manager_with_service(
            g_test_service_pipe_name, manager_id, 5000,
            &manager_registration, &manager_registration_status, &store_error) &&
        manager_registration_status == FASTFS_STATUS_OK;
    CHECK("S1 唯一测试 Service 为 Manager 建立认证 registration",
          manager_registered);
    HANDLE caller_token = current_user_impersonation_token();
    CHECK("S1 源导入使用 OS 当前用户的 impersonation token", caller_token != nullptr);
    fastfs_runtime_id imported_domain{};
    fastfs_runtime_id_init(&imported_domain);
    std::vector<uint8_t> imported_descriptor_bytes;
    fastfs_status_t import_status = FASTFS_STATUS_INTERNAL;
    const bool imported = manager_registered && caller_token != nullptr &&
        fastfs::manager::import_raw_source_with_service(
            g_test_service_pipe_name, manager_registration, caller_token,
            source, 5000, &imported_domain, &imported_descriptor_bytes,
            &import_status, &store_error) && import_status == FASTFS_STATUS_OK;
    if (caller_token != nullptr) CloseHandle(caller_token);
    sc::ObjectDescriptor descriptor;
    const bool descriptor_decoded = imported &&
        sc::decode_object_descriptor(imported_descriptor_bytes.data(),
                                     imported_descriptor_bytes.size(),
                                     &descriptor, &store_error) &&
        fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                &imported_domain);
    if (!descriptor_decoded) {
        std::printf("  Manager source import detail status=%u error=%s\n",
                    static_cast<unsigned>(import_status), store_error.c_str());
    }
    CHECK("S1 Manager→Service 以 caller Token 导入并提交 canonical descriptor",
          descriptor_decoded && descriptor.valid() && unbound_pin_rejected);

    MountWorkerPlan plan = make_plan(source, mount, 92);
    plan.frontend = FASTFS_FRONTEND_PROJFS;
    plan.flags |= FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    plan.required_capabilities = FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    plan.supported_capabilities = FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    plan.shared_base_section = true;
    plan.shared_cache_domain_id = imported_domain;
    make_id(&plan.shared_view_id, 93);
    make_id(&plan.shared_generation_id, 94);
    make_id(&plan.shared_pin_request_id, 95);
    make_id(&plan.shared_unpin_request_id, 96);
    std::vector<uint8_t> encoded_descriptor;
    const bool descriptor_encoded = descriptor_decoded &&
        sc::encode_object_descriptor(descriptor, &encoded_descriptor,
                                     &store_error);
    plan.shared_object_descriptor = encoded_descriptor;
    plan.source.clear();
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    const bool plan_written = descriptor_encoded &&
        write_mount_worker_plan(plan_path, plan, &plan_status, &plan_error) &&
        plan_status == FASTFS_STATUS_OK;
    if (!plan_written) {
        std::printf("  shared plan detail status=%u descriptor=%zu canonical=%d win32=%lu error=%s\n",
                    static_cast<unsigned>(plan_status),
                    plan.shared_object_descriptor.size(),
                    descriptor_encoded ? 1 : 0,
                    static_cast<unsigned long>(GetLastError()),
                    plan_error.c_str());
    }
    CHECK("S1 shared ProjFS plan 携带唯一对象 descriptor 与 pin 身份",
          plan_written);

    const std::wstring control_name = L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-share35";
    HANDLE control = create_control_server(control_name);
    CHECK("S1 Worker 私有 control pipe 创建", control != INVALID_HANDLE_VALUE);
    PROCESS_INFORMATION worker{};
    const bool worker_launched = plan_written && control != INVALID_HANDLE_VALUE &&
        launch_worker(isolated_worker, plan_path, control_name, &worker);
    CHECK("S1 Worker 子进程启动 shared plan", worker_launched);
    DWORD manager_session = MAXDWORD;
    DWORD worker_session = MAXDWORD;
    const bool worker_cross_session = !external_service ||
        (ProcessIdToSessionId(GetCurrentProcessId(), &manager_session) != FALSE &&
         ProcessIdToSessionId(worker.dwProcessId, &worker_session) != FALSE &&
         manager_session != 0 && worker_session == manager_session);
    if (external_service) {
        std::printf("  cross-session proof manager_session=%lu worker_session=%lu service_session=0 (checked by SCM wrapper)\n",
                    static_cast<unsigned long>(manager_session),
                    static_cast<unsigned long>(worker_session));
    }
    CHECK("S1 交互会话 Worker 与 Session 0 SCM Service 处于不同 Windows session",
          worker_launched && worker_cross_session);
    const bool control_connected = worker_launched && accept_control(control);
    CHECK("S1 Worker 接入独立 control pipe", control_connected);

    fastfs_worker_status status{};
    bool ready = false;
    if (control_connected) {
        ready =
            read_expected_status(control, FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                                 FASTFS_STATUS_OK, false, &status) &&
            read_expected_status(control, FASTFS_WORKER_STATE_REGISTERING,
                                 FASTFS_STATUS_OK, false, &status) &&
            read_expected_status(control, FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK, true, &status) &&
            read_expected_status(control, FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK, true, &status,
                                 FASTFS_WORKER_PHASE_BACKEND, 0) &&
            read_expected_status(control, FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK, true, &status,
                                 FASTFS_WORKER_PHASE_FRONTEND, 0) &&
            read_expected_status(control, FASTFS_WORKER_STATE_READY,
                                 FASTFS_STATUS_OK, true, &status,
                                 FASTFS_WORKER_PHASE_FRONTEND, 1);
    }
    CHECK("S1 Worker 只有完成 PIN→SECTION→ProjFS wait_ready 后报告 READY",
          ready);

    bool source_held = false;
    if (ready) {
        source_held = MoveFileExW(source.c_str(), held_source.c_str(),
                                  MOVEFILE_WRITE_THROUGH) != FALSE;
    }
    CHECK("READY 后隔离原始压缩包路径，验证挂载不再回退路径读取",
          ready && source_held);
    const bool section_read = source_held &&
        read_one_projected_byte(mount + L"\\b.txt");
    CHECK("原始路径不可用时仍可从 Service readonly section 读取 ProjFS 文件",
          section_read);
    if (external_service && section_read)
        std::puts("SHARE37_GLOBAL_SECTION_PROJFS_READ=1");

    const uint64_t pre_reconnect_epoch = status.service_epoch;
    const fastfs_runtime_id pre_reconnect_token = status.registration_token;
    const bool shared_reconnected = section_read &&
        send_worker_command(control, FASTFS_WORKER_MESSAGE_RECONNECT, 99) &&
        read_expected_status(control, FASTFS_WORKER_STATE_REGISTERING,
                             FASTFS_STATUS_OK, false, &status,
                             FASTFS_WORKER_PHASE_SERVICE, 0) &&
        read_expected_status(control, FASTFS_WORKER_STATE_READY,
                             FASTFS_STATUS_OK, true, &status,
                             FASTFS_WORKER_PHASE_SERVICE, 1) &&
        status.service_epoch == pre_reconnect_epoch &&
        !fastfs_runtime_id_equal(&status.registration_token,
                                 &pre_reconnect_token);
    CHECK("S1 Worker 关闭旧 Store pipe 后同 epoch 轮换 registration，section 挂载继续可读",
          shared_reconnected &&
          read_one_projected_byte(mount + L"\\b.txt"));

    bool shared_epoch_recovered = external_service;
    if (external_service) {
        std::puts("SHARE_S2_SAME_PID_RESTART=SKIP_EXTERNAL_SCM_SERVICE");
    } else if (shared_reconnected) {
        sc::OwnerPinJournal owner_journal(machine_root, plan.shared_view_id);
        sc::OwnerPinRecord owner_before_restart;
        const bool owner_before = owner_journal.load(
            &owner_before_restart, &store_error) &&
            owner_before_restart.phase == sc::OwnerPinPhase::Proof &&
            owner_before_restart.proof.service_epoch == pre_reconnect_epoch;
        const uint64_t old_fencing_revision = owner_before
            ? owner_before_restart.proof.fencing_revision : 0;
        CHECK("同 PID 重启 fixture 已保存当前 owner proof 基线",
              owner_before && old_fencing_revision != 0);

        const bool old_service_stopped =
            owner_before && stop_service(&service, service_stop);
        CHECK("只停止唯一 FA10 隔离测试 Service，为同 pipe 重启建立新 epoch",
              old_service_stopped);
        if (old_service_stopped) {
            if (service_stop != nullptr) {
                CloseHandle(service_stop);
                service_stop = nullptr;
            }
            if (service.hThread != nullptr) CloseHandle(service.hThread);
            if (service.hProcess != nullptr) CloseHandle(service.hProcess);
            service = PROCESS_INFORMATION{};
        }

        const bool replacement_service_started = old_service_stopped &&
            start_service(service_path, sandbox, 92, &service, &service_stop,
                          store_parent);
        CHECK("同一隔离 Store/pipe 重启 Service，不操作固定 FastFS",
              replacement_service_started);
        bool worker_rebound = false;
        if (replacement_service_started) {
            worker_rebound = send_worker_command(
                    control, FASTFS_WORKER_MESSAGE_RECONNECT, 100) &&
                read_expected_status(control, FASTFS_WORKER_STATE_REGISTERING,
                                     FASTFS_STATUS_OK, false, &status,
                                     FASTFS_WORKER_PHASE_SERVICE, 0) &&
                read_expected_status(control, FASTFS_WORKER_STATE_READY,
                                     FASTFS_STATUS_OK, true, &status,
                                     FASTFS_WORKER_PHASE_SERVICE, 1) &&
                status.service_epoch != pre_reconnect_epoch &&
                worker.dwProcessId != 0 &&
                WaitForSingleObject(worker.hProcess, 0) == WAIT_TIMEOUT &&
                read_one_projected_byte(mount + L"\\b.txt");
        }
        CHECK("原 Worker PID 跨 Service epoch 重绑 proof，旧 section 继续投影读取",
              worker_rebound);
        sc::OwnerPinRecord owner_after_restart;
        const bool owner_rotated = worker_rebound &&
            owner_journal.load(&owner_after_restart, &store_error) &&
            owner_after_restart.phase == sc::OwnerPinPhase::Proof &&
            owner_after_restart.proof.service_epoch == status.service_epoch &&
            owner_after_restart.proof.fencing_revision > old_fencing_revision &&
            owner_after_restart.intent.worker_identity.process_id ==
                worker.dwProcessId &&
            owner_after_restart.intent.worker_identity.process_creation_time != 0;
        CHECK("Service owner journal 与 Store 新 epoch/fencing proof 一致并保持原 PID",
              owner_rotated);
        shared_epoch_recovered = worker_rebound && owner_rotated;
    }
    CHECK("S2 同 PID Service epoch 恢复：本地隔离 Service 已实测；SCM 场景明确留待后续",
          shared_epoch_recovered);

    const uint64_t release_ledger_epoch = status.service_epoch;
    bool graceful_stop = false;
    if (control_connected && worker.hProcess != nullptr &&
        WaitForSingleObject(worker.hProcess, 0) == WAIT_TIMEOUT) {
        graceful_stop = send_worker_command(
            control, FASTFS_WORKER_MESSAGE_STOP, 97) &&
            read_expected_status(control, FASTFS_WORKER_STATE_DRAINING,
                                 FASTFS_STATUS_OK, true, &status,
                                 FASTFS_WORKER_PHASE_CONTROL, 0) &&
            read_expected_status(control, FASTFS_WORKER_STATE_STOPPED,
                                 FASTFS_STATUS_OK, false, &status,
                                 FASTFS_WORKER_PHASE_CONTROL, 0);
        DWORD worker_exit = STILL_ACTIVE;
        graceful_stop = graceful_stop &&
            wait_exit(&worker, 8000, 0, &worker_exit);
    }
    CHECK("S1 graceful STOP 完成 Frontend→CLOSE_SECTION→UNPIN_VIEW",
          graceful_stop);

    bool released = graceful_stop;
    sc::OwnerPinRecord released_record;
    if (!external_service) {
        sc::OwnerPinJournal journal(machine_root, plan.shared_view_id);
        released = journal.load(&released_record, &store_error) &&
            released_record.phase == sc::OwnerPinPhase::Released &&
            fastfs_runtime_id_equal(&released_record.intent.client_id,
                                    &plan.worker_id) &&
            released_record.intent.descriptor == descriptor;
        if (!released) {
            std::printf("  owner pin journal detail phase=%u error=%s\n",
                        static_cast<unsigned>(released_record.phase),
                        store_error.c_str());
        }
    }
    CHECK(external_service
              ? "SCM Worker STOP 成功确认 Service section close/unpin wire 完成"
          : "Service owner journal 以 Worker 身份精确记录 pin 已 Released",
          released);

    sc::ReservationIndexAdapter durable_store_authority(release_ledger_epoch);
    const std::wstring store_ledger_path =
        sandbox + L"\\PlyFS\\service\\store-ledger.fsl";
    const bool durable_store_ledger_loaded = external_service ||
        (released && durable_store_authority.load_persistent_ledger(
            store_ledger_path, release_ledger_epoch, &store_error));
    if (!durable_store_ledger_loaded && !external_service) {
        std::printf("  store ledger reload path=%ls epoch=%llu error=%s\n",
                    store_ledger_path.c_str(),
                    static_cast<unsigned long long>(release_ledger_epoch),
                    store_error.c_str());
    }
    CHECK(external_service
              ? "SCM 外部服务路径不读取其生产 Store ledger"
              : "隔离 Service Store ledger 可独立重载用于只读交叉验证",
          durable_store_ledger_loaded);

    sc::OwnerPinReleaseProofState release_proof_state =
        sc::OwnerPinReleaseProofState::Unproven;
    sc::OwnerPinRecord verified_release_record;
    const bool release_proof_verified = external_service ||
        (durable_store_ledger_loaded &&
         sc::query_owner_pin_release_proof(
             machine_root, durable_store_authority, plan.shared_view_id,
             plan.worker_id, released_record.intent.generation_id,
             released_record.intent.worker_identity, &release_proof_state,
             &verified_release_record, &store_error) &&
         release_proof_state == sc::OwnerPinReleaseProofState::Released &&
         verified_release_record.phase == sc::OwnerPinPhase::Released);
    CHECK(external_service
              ? "SCM 外部服务不推断未执行的机器 Store proof query"
              : "只读 provider 以 machine root、exact Worker、view 與 Store ledger 共同证明 Released",
          release_proof_verified);

    bool wrong_worker_rejected = external_service;
    if (!external_service && released) {
        auto wrong_worker = released_record.intent.worker_identity;
        ++wrong_worker.process_creation_time;
        sc::OwnerPinReleaseProofState rejected_state =
            sc::OwnerPinReleaseProofState::Unproven;
        wrong_worker_rejected = !sc::query_owner_pin_release_proof(
            machine_root, durable_store_authority, plan.shared_view_id,
            plan.worker_id, released_record.intent.generation_id,
            wrong_worker, &rejected_state, nullptr, &store_error) &&
            rejected_state == sc::OwnerPinReleaseProofState::Unproven;
    }
    CHECK(external_service
              ? "SCM 外部服务不以当前进程伪造 Worker identity 负测"
              : "同 PID 但不同 process creation time 的 Worker 不能消费 Released proof",
          wrong_worker_rejected);

    bool wrong_generation_rejected = external_service;
    if (!external_service && released) {
        fastfs_runtime_id wrong_generation =
            released_record.intent.generation_id;
        wrong_generation.bytes[0] ^= 0x5a;
        sc::OwnerPinReleaseProofState rejected_state =
            sc::OwnerPinReleaseProofState::Unproven;
        wrong_generation_rejected = !sc::query_owner_pin_release_proof(
            machine_root, durable_store_authority, plan.shared_view_id,
            plan.worker_id, wrong_generation,
            released_record.intent.worker_identity, &rejected_state,
            nullptr, &store_error) &&
            rejected_state == sc::OwnerPinReleaseProofState::Unproven;
    }
    CHECK(external_service
              ? "SCM 外部服务不构造生产 generation 负测"
              : "同 Worker 的另一 generation 不能消费 Released proof",
          wrong_generation_rejected);

    bool old_epoch_release_proof_survives = external_service;
    if (!external_service && released &&
        release_ledger_epoch != UINT64_MAX) {
        const std::wstring old_epoch_ledger_copy =
            base + L"\\old-epoch-release-ledger.fsl";
        const bool ledger_copied = CopyFileW(
            store_ledger_path.c_str(), old_epoch_ledger_copy.c_str(), TRUE) !=
            FALSE;
        sc::ReservationIndexAdapter old_epoch_authority(
            release_ledger_epoch);
        const bool old_epoch_reloaded = ledger_copied &&
            old_epoch_authority.load_persistent_ledger(
                old_epoch_ledger_copy, release_ledger_epoch, &store_error) &&
            old_epoch_authority.restart(release_ledger_epoch + 1,
                                        &store_error);
        sc::OwnerPinReleaseProofState old_epoch_state =
            sc::OwnerPinReleaseProofState::Unproven;
        old_epoch_release_proof_survives = old_epoch_reloaded &&
            sc::query_owner_pin_release_proof(
                machine_root, old_epoch_authority, plan.shared_view_id,
                plan.worker_id, released_record.intent.generation_id,
                released_record.intent.worker_identity, &old_epoch_state,
                nullptr, &store_error) &&
            old_epoch_state == sc::OwnerPinReleaseProofState::Released;
    }
    CHECK(external_service
              ? "SCM 外部服务不复制生产 Store ledger 模拟 epoch 轮换"
              : "新 epoch 保留原 Service epoch 的精确 Released ledger/journal 证明",
          old_epoch_release_proof_survives);

    bool split_release_window_recognized = external_service;
    bool completed_release_window_recognized = external_service;
    bool active_store_not_completed = external_service;
    if (!external_service && released) {
        const std::wstring pending_ledger_path =
            base + L"\\pending-owner-release-ledger.fsl";
        /* These crash-window cases use their own synthetic ledger epoch. They
         * must not inherit release_ledger_epoch from the live Worker probe:
         * if the ProjFS prerequisite fails, that observation is intentionally
         * zero and is not a valid Store epoch for the independent journal test. */
        constexpr uint64_t pending_test_epoch = 1;
        sc::ReservationIndexAdapter pending_authority(pending_test_epoch);
        sc::OwnerPinIntent pending_intent;
        make_id(&pending_intent.client_id, 0x31);
        make_id(&pending_intent.view_id, 0x32);
        make_id(&pending_intent.pin_request_id, 0x33);
        make_id(&pending_intent.unpin_request_id, 0x34);
        make_id(&pending_intent.holder_id, 0x35);
        make_id(&pending_intent.generation_id, 0x36);
        pending_intent.descriptor = descriptor;
        pending_intent.worker_identity = released_record.intent.worker_identity;

        sc::BuildKey pending_key;
        pending_key.cache_domain_id = descriptor.cache_domain_id;
        pending_key.object_domain = descriptor.object_domain;
        pending_key.producer = descriptor.producer;
        pending_key.reader_compat_version = descriptor.reader_compat_version;
        pending_key.source_identity = {0x31, 0x32, 0x33};
        pending_key.logical_selector = "owner-release-proof/pending-v1";
        pending_key.logical_size = descriptor.logical_size;
        for (size_t index = 0; index < pending_key.options_digest.size(); ++index)
            pending_key.options_digest[index] =
                static_cast<uint8_t>(0xa0 + index);

        sc::ReservationRequestKey build_request;
        build_request.client_id = pending_intent.client_id;
        make_id(&build_request.request_id, 0x37);
        const bool empty_ledger_ready = pending_authority.load_persistent_ledger(
            pending_ledger_path, pending_test_epoch, &store_error);
        const auto reservation = pending_authority.reserve(
            build_request, pending_key, &store_error);
        const auto builder = reservation.accepted
            ? pending_authority.acquire_builder_lease(
                  reservation.reservation_id, build_request, pending_key,
                  1, 1000, &store_error)
            : sc::LeaseResult{};
        const bool descriptor_ready = empty_ledger_ready &&
            reservation.accepted && builder.accepted &&
            pending_authority.commit(builder.lease, pending_key, 2,
                                     pending_intent.descriptor, &store_error);
        sc::ReservationRequestKey pending_pin_request;
        pending_pin_request.client_id = pending_intent.client_id;
        pending_pin_request.request_id = pending_intent.pin_request_id;
        const auto pending_pin = descriptor_ready
            ? pending_authority.pin(pending_pin_request,
                                    pending_intent.descriptor,
                                    pending_intent.holder_id,
                                    pending_intent.generation_id,
                                    &store_error)
            : sc::PinResult{};
        sc::OwnerPinJournal pending_journal(machine_root,
                                            pending_intent.view_id);
        const bool pending_journal_ready = pending_pin.accepted &&
            pending_journal.persist_intent(pending_intent, &store_error) &&
            pending_journal.persist_proof(pending_intent, pending_pin.lease,
                                          &store_error);
        sc::OwnerPinReleaseProofState active_release_state =
            sc::OwnerPinReleaseProofState::Unproven;
        sc::OwnerPinRecord active_release_record;
        active_store_not_completed = pending_journal_ready &&
            !sc::complete_owner_pin_release_journal_from_store_proof(
                machine_root, pending_authority, pending_intent.view_id,
                pending_intent.client_id, pending_intent.generation_id,
                pending_intent.worker_identity, &active_release_state,
                &active_release_record, &store_error) &&
            active_release_state ==
                sc::OwnerPinReleaseProofState::Unproven &&
            pending_journal.load(&active_release_record, &store_error) &&
            active_release_record.phase == sc::OwnerPinPhase::Proof;
        sc::ReservationRequestKey pending_unpin_request;
        pending_unpin_request.client_id = pending_intent.client_id;
        pending_unpin_request.request_id = pending_intent.unpin_request_id;
        const bool store_release_only = pending_journal_ready &&
            pending_authority.unpin(pending_pin.lease,
                                    pending_unpin_request, &store_error);
        sc::OwnerPinReleaseProofState pending_proof_state =
            sc::OwnerPinReleaseProofState::Unproven;
        sc::OwnerPinRecord pending_record;
        split_release_window_recognized = store_release_only &&
            sc::query_owner_pin_release_proof(
                machine_root, pending_authority, pending_intent.view_id,
                pending_intent.client_id, pending_intent.generation_id,
                pending_intent.worker_identity, &pending_proof_state,
                &pending_record, &store_error) &&
            pending_proof_state ==
                sc::OwnerPinReleaseProofState::StoreReleasedJournalPending &&
            pending_record.phase == sc::OwnerPinPhase::Proof;

        sc::OwnerPinPeerIdentity wrong_pending_worker =
            pending_intent.worker_identity;
        ++wrong_pending_worker.process_creation_time;
        sc::OwnerPinReleaseProofState rejected_pending_state =
            sc::OwnerPinReleaseProofState::Unproven;
        const bool wrong_pending_peer_rejected =
            split_release_window_recognized &&
            !sc::complete_owner_pin_release_journal_from_store_proof(
                machine_root, pending_authority, pending_intent.view_id,
                pending_intent.client_id, pending_intent.generation_id,
                wrong_pending_worker, &rejected_pending_state, nullptr,
                &store_error) &&
            rejected_pending_state ==
                sc::OwnerPinReleaseProofState::Unproven;
        sc::OwnerPinReleaseProofState completion_state =
            sc::OwnerPinReleaseProofState::Unproven;
        const bool journal_release_completed = wrong_pending_peer_rejected &&
            sc::complete_owner_pin_release_journal_from_store_proof(
                machine_root, pending_authority, pending_intent.view_id,
                pending_intent.client_id, pending_intent.generation_id,
                pending_intent.worker_identity, &completion_state,
                &pending_record, &store_error) &&
            completion_state == sc::OwnerPinReleaseProofState::Released &&
            sc::complete_owner_pin_release_journal_from_store_proof(
                machine_root, pending_authority, pending_intent.view_id,
                pending_intent.client_id, pending_intent.generation_id,
                pending_intent.worker_identity, &completion_state,
                &pending_record, &store_error);
        pending_proof_state = sc::OwnerPinReleaseProofState::Unproven;
        completed_release_window_recognized = journal_release_completed &&
            sc::query_owner_pin_release_proof(
                machine_root, pending_authority, pending_intent.view_id,
                pending_intent.client_id, pending_intent.generation_id,
                pending_intent.worker_identity, &pending_proof_state,
                &pending_record, &store_error) &&
            pending_proof_state == sc::OwnerPinReleaseProofState::Released &&
            pending_record.phase == sc::OwnerPinPhase::Released;

        sc::OwnerPinIntent exited_worker_intent;
        make_id(&exited_worker_intent.client_id, 0x41);
        make_id(&exited_worker_intent.view_id, 0x42);
        make_id(&exited_worker_intent.pin_request_id, 0x43);
        make_id(&exited_worker_intent.unpin_request_id, 0x44);
        make_id(&exited_worker_intent.holder_id, 0x45);
        make_id(&exited_worker_intent.generation_id, 0x46);
        exited_worker_intent.descriptor = descriptor;
        exited_worker_intent.worker_identity = released_record.intent.worker_identity;
        sc::ReservationRequestKey exited_pin_request;
        exited_pin_request.client_id = exited_worker_intent.client_id;
        exited_pin_request.request_id = exited_worker_intent.pin_request_id;
        const auto exited_worker_pin = pending_authority.pin(
            exited_pin_request, exited_worker_intent.descriptor,
            exited_worker_intent.holder_id,
            exited_worker_intent.generation_id, &store_error);
        sc::OwnerPinJournal exited_worker_journal(
            machine_root, exited_worker_intent.view_id);
        const bool exited_worker_pin_journaled =
            exited_worker_pin.accepted &&
            exited_worker_journal.persist_intent(
                exited_worker_intent, &store_error) &&
            exited_worker_journal.persist_proof(
                exited_worker_intent, exited_worker_pin.lease, &store_error);
        sc::OwnerPinReleaseProofState wrong_process_handle_state =
            sc::OwnerPinReleaseProofState::Unproven;
        sc::OwnerPinRecord before_wrong_process_handle;
        const bool wrong_process_handle_rejected =
            exited_worker_pin_journaled &&
            !sc::release_owner_pin_after_verified_worker_exit(
                machine_root, pending_authority, GetCurrentProcess(),
                exited_worker_intent, &wrong_process_handle_state,
                nullptr, &store_error) &&
            wrong_process_handle_state ==
                sc::OwnerPinReleaseProofState::Unproven &&
            pending_authority.is_active_pin(exited_worker_pin.lease) &&
            exited_worker_journal.load(
                &before_wrong_process_handle, &store_error) &&
            before_wrong_process_handle.phase == sc::OwnerPinPhase::Proof;
        const bool original_worker_exact_dead = worker.hProcess != nullptr &&
            WaitForSingleObject(worker.hProcess, 0) == WAIT_OBJECT_0 &&
            worker.dwProcessId ==
                exited_worker_intent.worker_identity.process_id &&
            exited_worker_intent.worker_identity.process_creation_time != 0;
        const uint64_t removal_service_epoch = pending_test_epoch + 1;
        const bool removal_epoch_started = wrong_process_handle_rejected &&
            original_worker_exact_dead &&
            pending_authority.restart(removal_service_epoch, &store_error);
        sc::OwnerPinIntent wrong_exited_worker_intent = exited_worker_intent;
        ++wrong_exited_worker_intent.worker_identity.process_creation_time;
        sc::OwnerPinReleaseProofState wrong_exited_worker_state =
            sc::OwnerPinReleaseProofState::Unproven;
        const bool wrong_exited_worker_rejected = removal_epoch_started &&
            !sc::release_owner_pin_after_verified_worker_exit(
                machine_root, pending_authority, worker.hProcess,
                wrong_exited_worker_intent,
                &wrong_exited_worker_state, nullptr, &store_error) &&
            wrong_exited_worker_state ==
                sc::OwnerPinReleaseProofState::Unproven;
        sc::OwnerPinReleaseProofState exited_worker_release_state =
            sc::OwnerPinReleaseProofState::Unproven;
        sc::OwnerPinRecord exited_worker_release_record;
        const bool exited_worker_pin_released = wrong_exited_worker_rejected &&
            sc::release_owner_pin_after_verified_worker_exit(
                machine_root, pending_authority, worker.hProcess,
                exited_worker_intent,
                &exited_worker_release_state,
                &exited_worker_release_record, &store_error) &&
            exited_worker_release_state ==
                sc::OwnerPinReleaseProofState::Released &&
            exited_worker_release_record.phase == sc::OwnerPinPhase::Released &&
            exited_worker_release_record.proof.service_epoch ==
                removal_service_epoch;
        const auto released_after_first_remove =
            exited_worker_release_record.proof;
        const bool exited_worker_release_replay = exited_worker_pin_released &&
            sc::release_owner_pin_after_verified_worker_exit(
                machine_root, pending_authority, worker.hProcess,
                exited_worker_intent,
                &exited_worker_release_state,
                &exited_worker_release_record, &store_error) &&
            exited_worker_release_state ==
                sc::OwnerPinReleaseProofState::Released &&
            exited_worker_release_record.phase == sc::OwnerPinPhase::Released &&
            fastfs_runtime_id_equal(
                &exited_worker_release_record.proof.pin_id,
                &released_after_first_remove.pin_id) &&
            exited_worker_release_record.proof.fencing_revision ==
                released_after_first_remove.fencing_revision;
        CHECK("Service 在精确旧 Worker 已退出后可跨 epoch reconcile 并按原 key 释放 OwnerPin",
              exited_worker_pin_released);
        CHECK("错误/仍存活的进程句柄在任何 owner proof 变更前均被拒绝",
              wrong_process_handle_rejected);
        CHECK("错误 Worker 创建时间不能释放 OwnerPin，精确 identity 重试幂等",
              wrong_exited_worker_rejected && exited_worker_release_replay);
        CHECK("Owner journal 补写要求精确 Worker 创建时间，失败不触碰 pending 证明",
              wrong_pending_peer_rejected);
    }
    CHECK(external_service
              ? "SCM 外部服务不在生产根合成崩溃窗口"
              : "Store ledger 已 Released、journal 仍为 Proof 时只读识别 pending 窗口",
          split_release_window_recognized);
        CHECK(external_service
                  ? "SCM 外部服务不在生产根合成后续 journal 写入"
                  : "journal 后续追加 Released 后 provider 返回完整 Released 状态",
              completed_release_window_recognized);
        CHECK(external_service
                  ? "SCM 外部服务不测试 active pin 的 journal 完成"
                  : "Store 仍 Active 时拒绝补写 Released 且原 journal 保持 Proof",
              active_store_not_completed);

    if (worker.hProcess != nullptr &&
        WaitForSingleObject(worker.hProcess, 0) == WAIT_TIMEOUT) {
        if (control_connected) {
            (void)send_worker_command(control, FASTFS_WORKER_MESSAGE_STOP, 98);
        }
        if (WaitForSingleObject(worker.hProcess, 5000) != WAIT_OBJECT_0) {
            /* 仅测试子进程兜底；run-dir/reparse evidence 保留，不清理。 */
            TerminateProcess(worker.hProcess, 1);
            WaitForSingleObject(worker.hProcess, 2000);
        }
    }
    const bool source_restored = !source_held ||
        MoveFileExW(held_source.c_str(), source.c_str(),
                    MOVEFILE_WRITE_THROUGH) != FALSE;
    if (!source_restored) {
        std::printf("  retained isolated source at .share35-held (win32=%lu)\n",
                    static_cast<unsigned long>(GetLastError()));
    }
    CHECK("S1 Worker 退出后恢复测试压缩包路径",
          source_restored);

    const std::wstring manager_mount = base + L"\\manager-mount";
    const std::wstring manager_runtime = base + L"\\manager-runtime";
    const bool manager_mount_e2e = run_shared_base_manager_mount_e2e(
        g_test_service_pipe_name, source, manager_mount, manager_runtime,
        worker_runtime);
    if (external_service && manager_mount_e2e)
        std::puts("SHARE37_MANAGER_MOUNT_READ_UNMOUNT=1");

    if (control != INVALID_HANDLE_VALUE) CloseHandle(control);
    if (worker.hThread != nullptr) CloseHandle(worker.hThread);
    if (worker.hProcess != nullptr) CloseHandle(worker.hProcess);
    const bool service_stopped = external_service ||
        stop_service(&service, service_stop);
    CHECK(external_service
              ? "SCM test Service 留给 wrapper 在本轮核验后停止"
              : "S1 隔离测试 Service 在 Worker 生命周期结束后停止",
          service_stopped);
    if (service_stop != nullptr) CloseHandle(service_stop);
    if (service.hThread != nullptr) CloseHandle(service.hThread);
    if (service.hProcess != nullptr) CloseHandle(service.hProcess);
    g_test_service_pipe_name.clear();
    return directories && have_sid && root_open && service_started &&
           descriptor_decoded && unbound_pin_rejected && plan_written && worker_launched &&
           control_connected && ready && source_held && section_read &&
           shared_epoch_recovered && graceful_stop && released && source_restored && manager_mount_e2e &&
           service_stopped;
}

} // namespace

int main()
{
    using namespace fastfs::worker;
    std::printf("==== FA04-I01 FastFS Mount Worker Ready gate ====\n");

    CHECK("Service-owned Auto 保留候选策略入口",
          service_owned_frontend_request_allowed(FASTFS_FRONTEND_AUTO));
    CHECK("Service-owned 可显式使用 WinFsp/Dokan/ProjFS",
          service_owned_frontend_request_allowed(FASTFS_FRONTEND_WINFSP) &&
          service_owned_frontend_request_allowed(FASTFS_FRONTEND_DOKAN) &&
          service_owned_frontend_request_allowed(FASTFS_FRONTEND_PROJFS));
    CHECK("Service-owned 拒绝未知前端 ID",
          !service_owned_frontend_request_allowed(99u));
    CHECK("Service-owned Auto 允许统一检查 WinFsp/Dokan/ProjFS",
          service_owned_auto_frontend_candidate_allowed(
              FASTFS_FRONTEND_WINFSP) &&
          service_owned_auto_frontend_candidate_allowed(
              FASTFS_FRONTEND_DOKAN) &&
          service_owned_auto_frontend_candidate_allowed(
              FASTFS_FRONTEND_PROJFS));

    const std::wstring module_dir = module_directory();
    /* 每轮使用唯一根；若前一轮被强制终止，不能触碰残留的 ProjFS reparse 根。 */
    const std::wstring root = module_dir + L"\\test-work\\test_fastfs_mount_worker-" +
                              std::to_wstring(GetCurrentProcessId()) + L"-" +
                              std::to_wstring(GetTickCount64());
    const std::wstring sandbox = root + L"\\program-data";
    const std::wstring runtime_root = root + L"\\runtime";
    const std::wstring source = root + L"\\source";
    const std::wstring upper = root + L"\\upper";
    const std::wstring mount_point = root + L"\\mount";
    const std::wstring forced_source = root + L"\\forced-source";
    const std::wstring forced_mount = root + L"\\forced-mount";
    const std::wstring failed_source = root + L"\\failed-source";
    const std::wstring failed_mount = root + L"\\failed-mount";
    const std::wstring reconnect_source = root + L"\\reconnect-source";
    const std::wstring reconnect_mount = root + L"\\reconnect-mount";
    const std::wstring process_source = root + L"\\process-source";
    const std::wstring process_mount = root + L"\\process-mount";
    CHECK("隔离 Worker 工作目录可创建",
          ensure_directory(root) &&
          ensure_directory(sandbox) &&
          ensure_directory(upper) &&
          ensure_directory(forced_source) &&
          ensure_directory(failed_source) &&
          ensure_directory(reconnect_source));
    const std::wstring source_fixture = real_squashfs_fixture();
    CHECK("descriptor Worker 使用隔离真实 SquashFS fixture",
          !source_fixture.empty() &&
          CopyFileW(source_fixture.c_str(), source.c_str(), FALSE) != FALSE);
    const std::wstring process_fixture = real_squashfs_fixture();
    CHECK("process plane 使用隔离真实 SquashFS fixture",
          !process_fixture.empty() &&
          CopyFileW(process_fixture.c_str(), process_source.c_str(), FALSE) !=
              FALSE);
    ScopedEnvironment runtime_root_environment(
        L"FASTFS_MANAGER_RUNTIME_ROOT", runtime_root);
    CHECK("Worker 使用构建树隔离 runtime 根",
          runtime_root_environment.changed());
    std::fflush(stderr);

    const std::wstring service_path =
        module_dir + L"\\fastfs-service-reconcile-test.exe";
    const std::wstring worker_path = module_dir + L"\\plyfs-worker.exe";
    CHECK("构建树 Service/Worker 可执行文件存在",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesW(worker_path.c_str()) != INVALID_FILE_ATTRIBUTES);

    wchar_t share35_only[2]{};
    if (GetEnvironmentVariableW(L"FASTFS_TEST_SHARE35_ONLY",
                                share35_only,
                                static_cast<DWORD>(std::size(share35_only))) != 0) {
        const bool result = run_shared_base_mount_worker_e2e(
            service_path, worker_path, sandbox, module_dir);
        std::printf("==== FA10 SHARE-35 isolated Worker: %s ====\n",
                    result ? "PASS" : "FAIL");
        return result ? 0 : 1;
    }

    const std::wstring share37_scm_pipe =
        environment_path(L"FASTFS_TEST_SHARE37_SCM_PIPE");
    if (!share37_scm_pipe.empty()) {
        const bool result = run_shared_base_mount_worker_e2e(
            service_path, worker_path, sandbox, module_dir,
            share37_scm_pipe);
        std::printf("==== FA10 SHARE-37 SCM Global handoff: %s ====\n",
                    result ? "PASS" : "FAIL");
        return result ? 0 : 1;
    }

    const bool shared_worker_e2e = run_shared_base_mount_worker_e2e(
        service_path, worker_path, sandbox, module_dir);
    CHECK("FA10 S1：MountWorker 实际消费 pinned readonly section 并精确释放",
          shared_worker_e2e);

    // verified snapshot 构建结果的处置判定：只有"source 不具备该能力"且调用方
    // 未要求 descriptor 级能力时才回退 legacy READY；strict source 失效、IO
    // 失败或调用方明确要求时一律 fail closed。
    using fastfs::view_generation::Status;
    using fastfs::worker::ViewGenerationOutcome;
    CHECK("verified snapshot 成功即交付 descriptor",
          fastfs::worker::classify_view_generation_outcome(
              Status::Ok, 0) == ViewGenerationOutcome::kDeliver);
    CHECK("source 不具备 verified snapshot 能力且调用方未要求时回退 legacy READY",
          fastfs::worker::classify_view_generation_outcome(
              Status::Unsupported, 0) == ViewGenerationOutcome::kFallbackLegacy);
    CHECK("调用方明确要求 descriptor 能力时不支持即 fail closed",
          fastfs::worker::classify_view_generation_outcome(
              Status::Unsupported, FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR) ==
              ViewGenerationOutcome::kFailClosed &&
          fastfs::worker::classify_view_generation_outcome(
              Status::Unsupported, FASTFS_RUNTIME_CAP_PROCESS_PLAN) ==
              ViewGenerationOutcome::kFailClosed);
    CHECK("strict source 失效与 IO 失败一律 fail closed",
          fastfs::worker::classify_view_generation_outcome(
              Status::AccessDenied, 0) == ViewGenerationOutcome::kFailClosed &&
          fastfs::worker::classify_view_generation_outcome(
              Status::IoError, 0) == ViewGenerationOutcome::kFailClosed);

    MountWorkerPlan normal = make_plan(source, mount_point, 10);
    normal.supported_capabilities = FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR;
    fastfs_runtime_id_init(&normal.view_id);
    fastfs_runtime_id_init(&normal.generation_id);
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    const std::wstring plan_path = root + L"\\normal.fplan";
    CHECK("Normal Mount plan 原子写入",
          write_mount_worker_plan(plan_path,
                                  normal,
                                  &plan_status,
                                  &plan_error) &&
          plan_status == FASTFS_STATUS_OK);
    MountWorkerPlan parsed;
    const bool parsed_ok = read_mount_worker_plan(
        plan_path, &parsed, &plan_status, &plan_error);
    if (!parsed_ok) {
        std::printf("  plan read status=%u error=%s\n",
                    static_cast<unsigned>(plan_status),
                    plan_error.c_str());
    }
    CHECK("Normal Mount plan bounded 读取和字段还原",
          parsed_ok &&
          fastfs_runtime_id_equal(&parsed.mount_id, &normal.mount_id) &&
          !fastfs_runtime_id_equal(&parsed.mount_id,
                                   &parsed.request_key.client_id) &&
          parsed.source == normal.source &&
          parsed.mount_point == normal.mount_point &&
          parsed.exposure_mode == FASTFS_EXPOSURE_NORMAL_MOUNT);

    MountWorkerPlan shared_base = normal;
    shared_base.frontend = FASTFS_FRONTEND_PROJFS;
    shared_base.required_capabilities =
        FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    shared_base.supported_capabilities =
        FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    shared_base.flags |= FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    shared_base.shared_base_section = true;
    make_id(&shared_base.shared_cache_domain_id, 11);
    make_id(&shared_base.shared_view_id, 21);
    make_id(&shared_base.shared_generation_id, 31);
    make_id(&shared_base.shared_pin_request_id, 41);
    make_id(&shared_base.shared_unpin_request_id, 51);
    shared_base.shared_object_descriptor = {0x53, 0x43, 0x44, 0x01};
    const std::wstring shared_plan_path = root + L"\\shared-base.fplan";
    MountWorkerPlan shared_parsed;
    CHECK("shared immutable lower plan 带独立 cache/view/generation/pin 身份并可往返",
          write_mount_worker_plan(shared_plan_path,
                                  shared_base,
                                  &plan_status,
                                  &plan_error) &&
          read_mount_worker_plan(shared_plan_path,
                                 &shared_parsed,
                                 &plan_status,
                                 &plan_error) &&
          shared_parsed.shared_base_section &&
          fastfs_runtime_id_equal(&shared_parsed.shared_cache_domain_id,
                                  &shared_base.shared_cache_domain_id) &&
          fastfs_runtime_id_equal(&shared_parsed.shared_view_id,
                                  &shared_base.shared_view_id) &&
          fastfs_runtime_id_equal(&shared_parsed.shared_generation_id,
                                  &shared_base.shared_generation_id) &&
          fastfs_runtime_id_equal(&shared_parsed.shared_pin_request_id,
                                  &shared_base.shared_pin_request_id) &&
          fastfs_runtime_id_equal(&shared_parsed.shared_unpin_request_id,
                                  &shared_base.shared_unpin_request_id) &&
          shared_parsed.shared_object_descriptor ==
              shared_base.shared_object_descriptor &&
          shared_parsed.source == shared_base.source);
    MountWorkerPlan shared_missing_descriptor = shared_base;
    shared_missing_descriptor.shared_object_descriptor.clear();
    CHECK("shared lower 缺 descriptor 时不允许回退源路径",
          !validate_mount_worker_plan(shared_missing_descriptor,
                                      &plan_status,
                                      &plan_error));
    MountWorkerPlan shared_writable = shared_base;
    shared_writable.flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    shared_writable.upper_path = shared_base.mount_point;
    CHECK("当前 shared section 计划拒绝尚未接通的可写 overlay",
          !validate_mount_worker_plan(shared_writable,
                                      &plan_status,
                                      &plan_error));
    MountWorkerPlan shared_wrong_frontend = shared_base;
    shared_wrong_frontend.frontend = FASTFS_FRONTEND_WINFSP;
    CHECK("当前 shared section 计划仅允许 ProjFS 前端",
          !validate_mount_worker_plan(shared_wrong_frontend,
                                      &plan_status,
                                      &plan_error));

    MountWorkerPlan bypass = normal;
    bypass.exposure_mode = FASTFS_EXPOSURE_MOUNTED_BYPASS;
    bypass.required_capabilities = FASTFS_RUNTIME_CAP_MOUNTED_BYPASS;
    const bool bypass_valid = validate_mount_worker_plan(
        bypass, &plan_status, &plan_error);
    CHECK("Mounted Bypass plan 需要显式 capability 且可通过 schema",
          bypass_valid &&
          plan_status == FASTFS_STATUS_OK);
    bypass.required_capabilities = 0;
    const bool bypass_invalid = validate_mount_worker_plan(
        bypass, &plan_status, &plan_error);
    CHECK("Mounted Bypass 缺少 capability 时拒绝",
          !bypass_invalid &&
          plan_status == FASTFS_STATUS_UNSUPPORTED);
    MountWorkerPlan colliding_ids = normal;
    colliding_ids.mount_id = normal.request_key.client_id;
    CHECK("mount_id 不得冒充 Worker/client 或 request ID",
          !validate_mount_worker_plan(colliding_ids,
                                      &plan_status,
                                      &plan_error) &&
          plan_status == FASTFS_STATUS_INVALID_ARGUMENT);
    MountWorkerPlan direct = normal;
    direct.exposure_mode = FASTFS_EXPOSURE_DIRECT_PROCESS_VIEW;
    direct.required_capabilities = FASTFS_RUNTIME_CAP_DIRECT_PROCESS_VIEW;
    CHECK("Direct Process View 仅允许进入版本化 plan schema",
          validate_mount_worker_plan(direct, &plan_status, &plan_error) &&
          write_mount_worker_plan(root + L"\\direct.fplan",
                                  direct,
                                  &plan_status,
                                  &plan_error));

    MountWorkerPlan forced = make_plan(forced_source, forced_mount, 50);
    const std::wstring forced_plan = root + L"\\forced.fplan";
    CHECK("强制终止专项使用独立 mount_id plan",
          write_mount_worker_plan(forced_plan,
                                  forced,
                                  &plan_status,
                                  &plan_error) &&
          plan_status == FASTFS_STATUS_OK &&
          !fastfs_runtime_id_equal(&forced.mount_id, &normal.mount_id));

    MountWorkerPlan malformed = make_plan(forced_source, forced_mount, 55);
    const std::wstring malformed_plan = root + L"\\malformed.fplan";
    CHECK("malformed control frame 专项使用独立 plan",
          write_mount_worker_plan(malformed_plan,
                                  malformed,
                                  &plan_status,
                                  &plan_error) &&
          plan_status == FASTFS_STATUS_OK &&
          !fastfs_runtime_id_equal(&malformed.mount_id, &forced.mount_id));

    MountWorkerPlan failed = make_plan(failed_source, failed_mount, 60);
    const std::wstring failed_plan = root + L"\\failed.fplan";
    CHECK("Service 不可用专项使用独立 mount_id plan",
          write_mount_worker_plan(failed_plan,
                                  failed,
                                  &plan_status,
                                  &plan_error) &&
          plan_status == FASTFS_STATUS_OK &&
          !fastfs_runtime_id_equal(&failed.mount_id, &normal.mount_id) &&
           !fastfs_runtime_id_equal(&failed.mount_id, &forced.mount_id));

    MountWorkerPlan process_plan = make_plan(process_source, process_mount, 65);
    process_plan.supported_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    const std::wstring process_plan_path = root + L"\\process.fplan";
    CHECK("真实 process plane plan 带 capability/view/generation 前置",
          write_mount_worker_plan(process_plan_path,
                                  process_plan,
                                  &plan_status,
                                  &plan_error) &&
          plan_status == FASTFS_STATUS_OK);
    MountWorkerPlan process_without_generation = process_plan;
    fastfs_runtime_id_init(&process_without_generation.generation_id);
    CHECK("PROCESS_PLAN 缺少 generation 时 fail-closed",
          !validate_mount_worker_plan(process_without_generation,
                                      &plan_status,
                                      &plan_error) &&
          plan_status == FASTFS_STATUS_UNSUPPORTED);
    MountWorkerPlan staged_process_plan = process_plan;
    staged_process_plan.frontend = FASTFS_FRONTEND_PROJFS;
    staged_process_plan.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    staged_process_plan.supported_capabilities =
        FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR;
    fastfs_runtime_id_init(&staged_process_plan.view_id);
    fastfs_runtime_id_init(&staged_process_plan.generation_id);
    CHECK("ProjFS Normal staged PROCESS_PLAN 允许 Worker 先建立 descriptor",
          validate_mount_worker_plan(staged_process_plan,
                                     &plan_status,
                                     &plan_error) &&
          plan_status == FASTFS_STATUS_OK);

    PROCESS_INFORMATION service1{};
    HANDLE service_stop1 = nullptr;
    CHECK("隔离 Service 子进程启动",
          start_service(service_path, sandbox, 31, &service1, &service_stop1));

    const std::wstring control1 =
        L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-1";
    HANDLE control_server1 = create_control_server(control1);
    CHECK("Worker 私有控制 pipe 可创建", control_server1 != INVALID_HANDLE_VALUE);

    PROCESS_INFORMATION worker1{};
    CHECK("Worker 以当前用户进程启动",
          launch_worker(worker_path, plan_path, control1, &worker1));
    const bool accepted1 = accept_control(control_server1);
    CHECK("Worker 连接私有控制 pipe", accepted1);
    if (!accepted1) {
        DWORD failed_exit = STILL_ACTIVE;
        WaitForSingleObject(worker1.hProcess, 2000);
        GetExitCodeProcess(worker1.hProcess, &failed_exit);
        std::printf("  Worker 未连接控制 pipe，退出码=%lu\n",
                    static_cast<unsigned long>(failed_exit));
        if (worker1.hThread != nullptr) CloseHandle(worker1.hThread);
        if (worker1.hProcess != nullptr) CloseHandle(worker1.hProcess);
        CloseHandle(control_server1);
        if (service_stop1 != nullptr) {
            stop_service(&service1, service_stop1);
            CloseHandle(service_stop1);
        }
        return 1;
    }

    fastfs_worker_status status{};
    CHECK("Worker 先报告 plan accepted",
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                               FASTFS_STATUS_OK,
                               false,
                               &status) &&
          status.process_id != 0);
    CHECK("Worker registration 进入 bounded registering",
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_REGISTERING,
                               FASTFS_STATUS_OK,
                               false,
                               &status));
    CHECK("Worker registration 成功但尚未伪造 Mount Ready",
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_REGISTERED,
                               FASTFS_STATUS_OK,
                               true,
                               &status) &&
          status.service_epoch != 0 &&
          !fastfs_runtime_id_is_zero(&status.registration_token) &&
          status.ready == 0);

    CHECK("BackendPlan/Backend 阶段完成后仍未提前发布 Ready",
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_REGISTERED,
                               FASTFS_STATUS_OK,
                               true,
                               &status,
                               FASTFS_WORKER_PHASE_BACKEND,
                               0));
    CHECK("Frontend 创建和 wait_ready 阶段完成后才发布 Ready",
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_REGISTERED,
                               FASTFS_STATUS_OK,
                               true,
                               &status,
                               FASTFS_WORKER_PHASE_FRONTEND,
                               0) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_READY,
                               FASTFS_STATUS_OK,
                               true,
                               &status,
                               FASTFS_WORKER_PHASE_FRONTEND,
                               1) &&
          status.view_id_valid == 1 &&
           status.generation_id_valid == 1 &&
           !fastfs_runtime_id_is_zero(&status.view_id) &&
           !fastfs_runtime_id_is_zero(&status.generation_id) &&
           fastfs_worker_descriptor_ref_is_valid(&status.descriptor) &&
           status.descriptor.entry_count != 0 &&
           status.descriptor.payload_size != 0);
    const uint64_t first_epoch = status.service_epoch;
    fastfs_runtime_id first_token = status.registration_token;
    normal.view_id = status.view_id;
    normal.generation_id = status.generation_id;

    fastfs::worker::WorkerSessionPaths normal_session_paths;
    fastfs::worker::WorkerSessionSnapshot normal_snapshot;
    fastfs_status_t normal_session_status = FASTFS_STATUS_INTERNAL;
    std::string normal_session_error;
    const bool normal_session_read =
        fastfs::worker::resolve_worker_session_paths(
            normal.mount_id, &normal_session_paths, &normal_session_status,
            &normal_session_error) &&
        fastfs::worker::read_worker_session_state(
            normal_session_paths, normal.mount_id, &normal_snapshot,
            &normal_session_status, &normal_session_error);
    CHECK("Worker status 与 worker.json 发布同一 verified descriptor",
          normal_session_read && normal_session_status == FASTFS_STATUS_OK &&
          normal_snapshot.view_id_valid &&
          normal_snapshot.generation_id_valid &&
           fastfs_runtime_id_equal(&status.view_id, &normal_snapshot.view_id) &&
           fastfs_runtime_id_equal(&status.generation_id,
                                  &normal_snapshot.generation_id) &&
           fastfs_worker_descriptor_ref_equal(&status.descriptor,
                                              &normal_snapshot.descriptor));
    fastfs_status_t descriptor_status = FASTFS_STATUS_INTERNAL;
    std::string descriptor_error;
    CHECK("另一个进程可按 session root 重开并核对完整 descriptor artifact",
          normal_session_read &&
          fastfs::worker::verify_worker_descriptor_reference(
              normal_session_paths, normal_snapshot, &descriptor_status,
              &descriptor_error) &&
          descriptor_status == FASTFS_STATUS_OK);
    if (normal_session_read) {
        auto tampered_snapshot = normal_snapshot;
        tampered_snapshot.descriptor.artifact_digest.bytes[0] ^= 0x01;
        CHECK("篡改 descriptor reference 时跨进程校验 fail-closed",
              !fastfs::worker::verify_worker_descriptor_reference(
                  normal_session_paths, tampered_snapshot, &descriptor_status,
                  &descriptor_error) &&
              descriptor_status == FASTFS_STATUS_ACCESS_DENIED);
    }

    CHECK("Worker ping 返回同一 registration lease",
          send_worker_command(control_server1,
                              FASTFS_WORKER_MESSAGE_PING,
                              80) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_READY,
                               FASTFS_STATUS_OK,
                               true,
                               &status,
                               UINT32_MAX,
                               1) &&
          status.service_epoch == first_epoch &&
          fastfs_runtime_id_equal(&status.registration_token, &first_token));

    CHECK("Worker 对空 RUN payload 返回协议错误且不创建进程",
          send_worker_command(control_server1,
                              FASTFS_WORKER_MESSAGE_RUN,
                              83) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_READY,
                               FASTFS_STATUS_PROTOCOL,
                               true,
                               &status,
                               FASTFS_WORKER_PHASE_CONTROL,
                               1));
    fastfs_worker_run_reply run_reply{};
    CHECK("Worker RUN 合法请求按原 request_id 回复 UNSUPPORTED",
          send_worker_run(control_server1,
                          normal,
                          first_epoch,
                          85,
                          false,
                          &run_reply) &&
          run_reply.status == FASTFS_STATUS_UNSUPPORTED &&
          run_reply.process_state == FASTFS_WORKER_RUN_STATE_FAILED &&
          fastfs_runtime_id_is_zero(&run_reply.process_id) &&
          fastfs_runtime_id_equal(&run_reply.mount_id, &normal.mount_id) &&
          fastfs_runtime_id_equal(&run_reply.worker_id, &normal.worker_id) &&
          run_reply.service_epoch == first_epoch);
    CHECK("Worker RUN 拒绝错误 Worker 身份且仍不创建进程",
          send_worker_run(control_server1,
                          normal,
                          first_epoch,
                          86,
                          true,
                          &run_reply) &&
          run_reply.status == FASTFS_STATUS_ACCESS_DENIED &&
          run_reply.process_state == FASTFS_WORKER_RUN_STATE_FAILED &&
          fastfs_runtime_id_is_zero(&run_reply.process_id));
    CHECK("Worker RUN 拒绝旧 Service epoch 且仍不创建进程",
          send_worker_run(control_server1,
                          normal,
                          first_epoch == UINT64_MAX
                              ? first_epoch - 1
                              : first_epoch + 1,
                          87,
                          false,
                          &run_reply) &&
          run_reply.status == FASTFS_STATUS_ACCESS_DENIED &&
          run_reply.process_state == FASTFS_WORKER_RUN_STATE_FAILED &&
          fastfs_runtime_id_is_zero(&run_reply.process_id));

    // 普通目录源（没有 snapshot evidence → 不具备 verified snapshot 能力）：
    // plan 声明了 OBJECT_DESCRIPTOR 时，Worker 必须回退 capability=0 的旧
    // READY 而不是把"能力不存在"当成"source 失效"报 ACCESS_DENIED。
    {
        const std::wstring directory_source = root + L"\\dir-source";
        const std::wstring directory_mount = root + L"\\dir-mount";
        bool directory_ready = ensure_directory(directory_source) &&
            ensure_directory(directory_mount);
        for (int i = 0; i < 3 && directory_ready; ++i) {
            const std::wstring file = directory_source + L"\\f" +
                std::to_wstring(i) + L".txt";
            HANDLE handle = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr,
                CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            directory_ready = handle != INVALID_HANDLE_VALUE;
            if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        }
        MountWorkerPlan directory_plan = make_plan(directory_source,
                                                   directory_mount, 12);
        directory_plan.supported_capabilities =
            FASTFS_RUNTIME_CAP_OBJECT_DESCRIPTOR;
        fastfs_runtime_id_init(&directory_plan.view_id);
        fastfs_runtime_id_init(&directory_plan.generation_id);
        const std::wstring directory_plan_path = root + L"\\directory.fplan";
        fastfs_status_t directory_plan_status = FASTFS_STATUS_INTERNAL;
        std::string directory_plan_error;
        const bool directory_plan_written =
            write_mount_worker_plan(directory_plan_path, directory_plan,
                                    &directory_plan_status, &directory_plan_error) &&
            directory_plan_status == FASTFS_STATUS_OK;
        const std::wstring directory_control =
            L"\\\\.\\pipe\\fastfs-mount-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64()) + L"-dir";
        HANDLE directory_server = create_control_server(directory_control);
        PROCESS_INFORMATION directory_worker{};
        fastfs_worker_status directory_status{};
        bool directory_accepted = false;
        if (directory_plan_written && directory_server != INVALID_HANDLE_VALUE &&
            launch_worker(worker_path, directory_plan_path, directory_control,
                          &directory_worker)) {
            directory_accepted = accept_control(directory_server);
        }
        CHECK("普通目录源 Worker 连接私有控制 pipe", directory_accepted);
        bool directory_reached_ready = false;
        bool directory_failed = false;
        if (directory_accepted) {
            // Worker 的状态帧序列长度随阶段不同而不同（plan/registration/
            // backend/frontend），逐帧读取直到 READY 或 FAILED。
            for (int frame = 0; frame < 24; ++frame) {
                if (!read_worker_status(directory_server, &directory_status)) break;
                if (directory_status.state == FASTFS_WORKER_STATE_READY) {
                    directory_reached_ready =
                        directory_status.status == FASTFS_STATUS_OK &&
                        directory_status.ready == 1;
                    break;
                }
                if (directory_status.state == FASTFS_WORKER_STATE_FAILED) {
                    directory_failed = true;
                    std::printf("  directory source worker failed state=%u status=%u phase=%u\n",
                                directory_status.state,
                                directory_status.status,
                                directory_status.phase);
                    break;
                }
            }
        }
        (void)directory_failed;
        CHECK("普通目录源在声明 descriptor 能力时仍回退到旧 READY 而不是拒绝挂载",
              directory_reached_ready);
        CHECK("回退后不发布未经验证的 view identity/descriptor",
              directory_reached_ready &&
              directory_status.view_id_valid == 0 &&
              directory_status.generation_id_valid == 0);
        if (directory_worker.hProcess != nullptr) {
            TerminateProcess(directory_worker.hProcess, 1);
            WaitForSingleObject(directory_worker.hProcess, 5000);
            if (directory_worker.hThread != nullptr) CloseHandle(directory_worker.hThread);
            CloseHandle(directory_worker.hProcess);
        }
        if (directory_server != INVALID_HANDLE_VALUE) CloseHandle(directory_server);
    }

    CHECK("Service 停止后 Worker 重连有界失败且不复用旧 token",
          stop_service(&service1, service_stop1) &&
          (CloseHandle(service_stop1), service_stop1 = nullptr, true) &&
          send_worker_command(control_server1,
                              FASTFS_WORKER_MESSAGE_RECONNECT,
                              81) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_REGISTERING,
                               FASTFS_STATUS_OK,
                               false,
                               &status) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_READY,
                               FASTFS_STATUS_BUSY,
                               false,
                               &status));
    {
        DWORD reconnect_exit = STILL_ACTIVE;
        if (GetExitCodeProcess(worker1.hProcess, &reconnect_exit) != FALSE &&
            reconnect_exit != STILL_ACTIVE) {
            std::printf("  reconnect 后 Worker 已退出，退出码=%lu\n",
                        static_cast<unsigned long>(reconnect_exit));
        }
    }

    PROCESS_INFORMATION service2{};
    HANDLE service_stop2 = nullptr;
    CHECK("Service 重启后 Worker 可重新登记",
          start_service(service_path, sandbox, 32, &service2, &service_stop2) &&
          send_worker_command(control_server1,
                              FASTFS_WORKER_MESSAGE_RECONNECT,
                              82) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_REGISTERING,
                               FASTFS_STATUS_OK,
                               false,
                               &status) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_READY,
                               FASTFS_STATUS_OK,
                               true,
                               &status,
                               UINT32_MAX,
                               1) &&
          status.service_epoch != 0 &&
          !fastfs_runtime_id_is_zero(&status.registration_token) &&
          status.ready == 1);
    CHECK("Service 重启后的 epoch/token 不沿用旧 lease",
          status.service_epoch != first_epoch &&
          !fastfs_runtime_id_equal(&status.registration_token, &first_token));

    /* 6D Host 接线：具备真实 capability/view/generation 的第二个 Worker
     * 才允许进入 Normal Process plane；Manager 产生的零能力 plan 仍在
     * 上面的 Worker1 中保持 UNSUPPORTED。 */
    const std::wstring process_pipe =
        L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-process";
    HANDLE process_control = create_control_server(process_pipe);
    PROCESS_INFORMATION process_worker{};
    const bool process_started =
        process_control != INVALID_HANDLE_VALUE &&
        launch_worker(worker_path,
                      process_plan_path,
                      process_pipe,
                      &process_worker) &&
        accept_control(process_control);
    fastfs_worker_status process_status{};
    bool process_ready = process_started;
    if (process_ready) {
        process_ready =
            read_expected_status(process_control,
                                 FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                                 FASTFS_STATUS_OK,
                                 false,
                                 &process_status) &&
            read_expected_status(process_control,
                                 FASTFS_WORKER_STATE_REGISTERING,
                                 FASTFS_STATUS_OK,
                                 false,
                                 &process_status) &&
            read_expected_status(process_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &process_status) &&
            read_expected_status(process_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &process_status,
                                 FASTFS_WORKER_PHASE_BACKEND,
                                 0) &&
            read_expected_status(process_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &process_status,
                                 FASTFS_WORKER_PHASE_FRONTEND,
                                 0) &&
            read_expected_status(process_control,
                                 FASTFS_WORKER_STATE_READY,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &process_status,
                                 FASTFS_WORKER_PHASE_FRONTEND,
                                 1) &&
            process_status.view_id_valid == 1 &&
            process_status.generation_id_valid == 1 &&
            !fastfs_runtime_id_is_zero(&process_status.view_id) &&
            !fastfs_runtime_id_is_zero(&process_status.generation_id);
    }
    CHECK("真实 Host process plan 完成 Ready gate",
          process_ready && process_status.service_epoch != 0);
    if (process_ready) {
        /* Worker 在 Frontend Ready 后才生成 descriptor；RUN 使用刚刚由
         * status/worker.json 发布并可复核的同一对 ID。 */
        process_plan.view_id = process_status.view_id;
        process_plan.generation_id = process_status.generation_id;
    }
    fastfs_worker_run_reply process_reply{};
    const bool process_run = process_ready &&
        send_worker_process_run(process_control,
                                 process_plan,
                                 process_status.service_epoch,
                                 201,
                                 &process_reply);
    CHECK("真实 Host RUN 启动 Normal Process 并等待终态",
          process_run && process_reply.status == FASTFS_STATUS_OK &&
          process_reply.process_state == FASTFS_WORKER_RUN_STATE_STOPPED &&
          process_reply.exit_code_valid == 1 &&
          !fastfs_runtime_id_is_zero(&process_reply.process_id));
    CHECK("真实 Host RUN 同 key replay 不重复启动",
          process_run &&
          send_worker_process_run(process_control,
                                  process_plan,
                                  process_status.service_epoch,
                                  201,
                                  &process_reply) &&
          process_reply.status == FASTFS_STATUS_OK &&
          process_reply.process_state == FASTFS_WORKER_RUN_STATE_STOPPED);
    CHECK("真实 Host process plane STOP/UNMOUNT owner 收口",
          process_ready &&
          send_worker_command(process_control,
                              FASTFS_WORKER_MESSAGE_STOP,
                              202) &&
          read_expected_status(process_control,
                               FASTFS_WORKER_STATE_DRAINING,
                               FASTFS_STATUS_OK,
                               true,
                               &process_status) &&
          read_expected_status(process_control,
                               FASTFS_WORKER_STATE_STOPPED,
                               FASTFS_STATUS_OK,
                               false,
                               &process_status));
    if (process_worker.hProcess != nullptr) {
        DWORD process_exit = 1;
        CHECK("真实 process Worker graceful stop 返回 0",
              wait_exit(&process_worker, 5000, FASTFS_STATUS_OK,
                        &process_exit));
    }
    if (process_worker.hThread != nullptr) CloseHandle(process_worker.hThread);
    if (process_worker.hProcess != nullptr) CloseHandle(process_worker.hProcess);
    if (process_control != INVALID_HANDLE_VALUE) CloseHandle(process_control);

    /* I02B-3：真实 Worker 控制 pipe 断开后，数据面保持存活并完成一次性 reconnect。 */
    MountWorkerPlan reconnect_plan = make_plan(
        reconnect_source, reconnect_mount, 90);
    const std::wstring reconnect_plan_path = root + L"\\reconnect.fplan";
    CHECK("真实 reconnect Worker plan 可原子发布",
          write_mount_worker_plan(reconnect_plan_path,
                                  reconnect_plan,
                                  &plan_status,
                                  &plan_error) &&
          plan_status == FASTFS_STATUS_OK);
    const std::wstring reconnect_pipe =
        L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-6";
    HANDLE reconnect_control = create_control_server(reconnect_pipe);
    PROCESS_INFORMATION reconnect_worker{};
    CHECK("真实 reconnect Worker 可启动并连接旧控制 pipe",
          reconnect_control != INVALID_HANDLE_VALUE &&
          launch_worker(worker_path,
                        reconnect_plan_path,
                        reconnect_pipe,
                        &reconnect_worker) &&
          accept_control(reconnect_control));
    fastfs_worker_status reconnect_status{};
    bool reconnect_started = reconnect_worker.hProcess != nullptr;
    if (reconnect_started) {
        reconnect_started =
            read_expected_status(reconnect_control,
                                  FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                                  FASTFS_STATUS_OK,
                                  false,
                                  &reconnect_status) &&
            read_expected_status(reconnect_control,
                                 FASTFS_WORKER_STATE_REGISTERING,
                                 FASTFS_STATUS_OK,
                                 false,
                                 &reconnect_status) &&
            read_expected_status(reconnect_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &reconnect_status) &&
            read_expected_status(reconnect_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &reconnect_status,
                                 FASTFS_WORKER_PHASE_BACKEND,
                                 0) &&
            read_expected_status(reconnect_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &reconnect_status,
                                 FASTFS_WORKER_PHASE_FRONTEND,
                                 0) &&
            read_expected_status(reconnect_control,
                                 FASTFS_WORKER_STATE_READY,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &reconnect_status,
                                 FASTFS_WORKER_PHASE_FRONTEND,
                                 1);
    }
    const fastfs_runtime_id reconnect_old_token =
        reconnect_status.registration_token;
    fastfs::manager::UserSessionIdentity reconnect_identity;
    fastfs::worker::WorkerSessionPaths reconnect_session_paths;
    fastfs::worker::WorkerSessionInspection reconnect_inspection;
    fastfs_status_t reconnect_session_status = FASTFS_STATUS_INTERNAL;
    std::string reconnect_session_error;
    const bool reconnect_identity_captured =
        fastfs::manager::capture_current_user_session(&reconnect_identity);
    const std::string expected_sid = reconnect_identity_captured
        ? sid_ascii(reconnect_identity.user_sid_text)
        : std::string();
    const bool session_inspected =
        fastfs::worker::resolve_worker_session_paths(
            reconnect_plan.mount_id,
            &reconnect_session_paths,
            &reconnect_session_status,
            &reconnect_session_error) &&
        fastfs::worker::inspect_worker_session(
            reconnect_session_paths,
            reconnect_plan.mount_id,
            expected_sid,
            reconnect_identity.session_id,
            &reconnect_inspection,
            &reconnect_session_status,
            &reconnect_session_error);
    CHECK("reconnect 前 worker.json 可验证当前 Worker 身份",
          reconnect_started && reconnect_identity_captured && session_inspected &&
          reconnect_inspection.process_identity_match &&
          reconnect_inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Running);

    if (reconnect_control != INVALID_HANDLE_VALUE) {
        CloseHandle(reconnect_control);
        reconnect_control = INVALID_HANDLE_VALUE;
    }
    HANDLE reconnect_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE reconnect_handshake = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    fastfs::manager::WorkerReconnectServerResult reconnect_result;
    std::string reconnect_error;
    std::thread reconnect_server;
    if (reconnect_started && reconnect_stop != nullptr &&
        reconnect_handshake != nullptr) {
        reconnect_server = std::thread([&] {
            fastfs::manager::run_worker_reconnect_server(
                reconnect_inspection.snapshot,
                reconnect_identity,
                reconnect_stop,
                reconnect_handshake,
                &reconnect_result,
                &reconnect_error);
        });
    }
    const bool handshake_observed = reconnect_handshake != nullptr &&
        WaitForSingleObject(reconnect_handshake, 5000) == WAIT_OBJECT_0;
    if (reconnect_stop != nullptr) SetEvent(reconnect_stop);
    if (reconnect_server.joinable()) reconnect_server.join();
    CHECK("控制 pipe 断开后 reconnect challenge 可在有界时间内完成",
          handshake_observed && reconnect_result.pipe_connected &&
          reconnect_result.handshake_completed &&
          reconnect_result.status == FASTFS_STATUS_OK);
    CHECK("reconnect 发布新的 Ready registration 且不复用旧 token",
          handshake_observed &&
          reconnect_result.final_status.state == FASTFS_WORKER_STATE_READY &&
          reconnect_result.final_status.ready == 1 &&
          reconnect_result.final_status.registration_valid == 1 &&
          reconnect_result.final_status.service_epoch != 0 &&
          !fastfs_runtime_id_is_zero(&reconnect_result.final_status.registration_token) &&
          !fastfs_runtime_id_equal(&reconnect_result.final_status.registration_token,
                                   &reconnect_old_token));
    DWORD reconnect_code = STILL_ACTIVE;
    CHECK("Manager reconnect server 短暂持有 pipe 时 Worker 未立即退出",
          reconnect_worker.hProcess != nullptr &&
          GetExitCodeProcess(reconnect_worker.hProcess, &reconnect_code) != FALSE &&
          reconnect_code == STILL_ACTIVE);
    if (reconnect_worker.hProcess != nullptr) {
        TerminateProcess(reconnect_worker.hProcess, 137);
        WaitForSingleObject(reconnect_worker.hProcess, 5000);
    }
    if (reconnect_worker.hThread != nullptr) CloseHandle(reconnect_worker.hThread);
    if (reconnect_worker.hProcess != nullptr) CloseHandle(reconnect_worker.hProcess);
    if (reconnect_stop != nullptr) CloseHandle(reconnect_stop);
    if (reconnect_handshake != nullptr) CloseHandle(reconnect_handshake);

    CHECK("Worker graceful stop 先 draining 后 stopped",
          send_worker_command(control_server1,
                              FASTFS_WORKER_MESSAGE_STOP,
                              83) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_DRAINING,
                               FASTFS_STATUS_OK,
                               true,
                               &status) &&
          read_expected_status(control_server1,
                               FASTFS_WORKER_STATE_STOPPED,
                               FASTFS_STATUS_OK,
                               false,
                               &status));
    DWORD worker_exit = 1;
    CHECK("Worker graceful stop 返回 0",
          wait_exit(&worker1, 5000, FASTFS_STATUS_OK, &worker_exit));
    CloseHandle(control_server1);
    CloseHandle(worker1.hThread);
    CloseHandle(worker1.hProcess);

    /* 2-P0.1：坏 control frame 必须 fail-closed，不能被当成断线而
     * 进入 reconnect；使用独立 Worker，避免改变后续 graceful/forced
     * 生命周期专项的控制 pipe。 */
    const std::wstring malformed_pipe =
        L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-malformed";
    HANDLE malformed_control = create_control_server(malformed_pipe);
    PROCESS_INFORMATION malformed_worker{};
    bool malformed_ready =
        malformed_control != INVALID_HANDLE_VALUE &&
        launch_worker(worker_path,
                      malformed_plan,
                      malformed_pipe,
                      &malformed_worker) &&
        accept_control(malformed_control);
    fastfs_worker_status malformed_status{};
    if (malformed_ready) {
        malformed_ready =
            read_expected_status(malformed_control,
                                 FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                                 FASTFS_STATUS_OK,
                                 false,
                                 &malformed_status) &&
            read_expected_status(malformed_control,
                                 FASTFS_WORKER_STATE_REGISTERING,
                                 FASTFS_STATUS_OK,
                                 false,
                                 &malformed_status) &&
            read_expected_status(malformed_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &malformed_status) &&
            read_expected_status(malformed_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &malformed_status,
                                 FASTFS_WORKER_PHASE_BACKEND,
                                 0) &&
            read_expected_status(malformed_control,
                                 FASTFS_WORKER_STATE_REGISTERED,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &malformed_status,
                                 FASTFS_WORKER_PHASE_FRONTEND,
                                 0) &&
            read_expected_status(malformed_control,
                                 FASTFS_WORKER_STATE_READY,
                                 FASTFS_STATUS_OK,
                                 true,
                                 &malformed_status,
                                 FASTFS_WORKER_PHASE_FRONTEND,
                                 1);
    }
    CHECK("malformed control frame Worker 启动序列完整",
          malformed_ready);
    const bool malformed_sent =
        malformed_ready && send_worker_malformed_frame(malformed_control, 211);
    CHECK("坏 control frame 已发送", malformed_sent);
    const bool malformed_failed =
        malformed_sent &&
        read_expected_status(malformed_control,
                             FASTFS_WORKER_STATE_FAILED,
                             FASTFS_STATUS_PROTOCOL,
                             true,
                             &malformed_status,
                             FASTFS_WORKER_PHASE_CONTROL,
                             0);
    CHECK("坏 control frame 不进入 reconnect 而 fail-closed",
          malformed_failed);
    if (malformed_worker.hProcess != nullptr) {
        if (WaitForSingleObject(malformed_worker.hProcess, 5000) !=
            WAIT_OBJECT_0) {
            TerminateProcess(malformed_worker.hProcess, 1);
            WaitForSingleObject(malformed_worker.hProcess, 2000);
        }
        CHECK("坏 control frame Worker 以协议错误退出",
              GetExitCodeProcess(malformed_worker.hProcess, &worker_exit) !=
                  FALSE &&
              worker_exit == FASTFS_STATUS_PROTOCOL);
        CloseHandle(malformed_worker.hThread);
        CloseHandle(malformed_worker.hProcess);
    }
    if (malformed_control != INVALID_HANDLE_VALUE) {
        CloseHandle(malformed_control);
    }

    PROCESS_INFORMATION forced_worker{};
    const std::wstring control2 =
        L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-2";
    HANDLE control_server2 = create_control_server(control2);
    CHECK("强制终止专项控制 pipe 可创建",
          control_server2 != INVALID_HANDLE_VALUE &&
          launch_worker(worker_path, forced_plan, control2, &forced_worker) &&
          accept_control(control_server2));
    if (forced_worker.hProcess != nullptr) {
        fastfs_worker_status ignored{};
        read_worker_status(control_server2, &ignored);
        read_worker_status(control_server2, &ignored);
        read_worker_status(control_server2, &ignored);
        TerminateProcess(forced_worker.hProcess, 137);
        CHECK("强制终止 Worker 有界退出且不报告 graceful stopped",
              WaitForSingleObject(forced_worker.hProcess, 5000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(forced_worker.hProcess, &worker_exit) != FALSE &&
              worker_exit == 137);
        CloseHandle(forced_worker.hThread);
        CloseHandle(forced_worker.hProcess);
    }
    CloseHandle(control_server2);

    CHECK("无 Service 时 Worker 报告失败而非假 Ready",
          stop_service(&service2, service_stop2) &&
          (CloseHandle(service_stop2), service_stop2 = nullptr, true));
    PROCESS_INFORMATION failed_worker{};
    const std::wstring control3 =
        L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-3";
    HANDLE control_server3 = create_control_server(control3);
    CHECK("Service 不可用 Worker 控制 pipe 可建立",
          control_server3 != INVALID_HANDLE_VALUE &&
          launch_worker(worker_path, failed_plan, control3, &failed_worker) &&
          accept_control(control_server3));
    if (failed_worker.hProcess != nullptr) {
        CHECK("Service 不可用先报告 registering",
              read_expected_status(control_server3,
                                   FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                                   FASTFS_STATUS_OK,
                                   false,
                                   &status) &&
              read_expected_status(control_server3,
                                   FASTFS_WORKER_STATE_REGISTERING,
                                   FASTFS_STATUS_OK,
                                   false,
                                   &status));
        CHECK("Service 不可用报告 bounded BUSY failure",
              read_expected_status(control_server3,
                                   FASTFS_WORKER_STATE_FAILED,
                                   FASTFS_STATUS_BUSY,
                                   false,
                                   &status));
        CHECK("Service 不可用 Worker 以 BUSY 退出",
              wait_exit(&failed_worker,
                        5000,
                        FASTFS_STATUS_BUSY,
                        &worker_exit));
        CloseHandle(failed_worker.hThread);
        CloseHandle(failed_worker.hProcess);
    }
    CloseHandle(control_server3);

    PROCESS_INFORMATION direct_worker{};
    const std::wstring control4 =
        L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-4";
    HANDLE control_server4 = create_control_server(control4);
    const bool direct_launched = launch_worker(worker_path,
                                               root + L"\\direct.fplan",
                                               control4,
                                               &direct_worker);
    DWORD direct_exit = 1;
    CHECK("Direct Process View 明确返回 UNSUPPORTED",
          direct_launched &&
          wait_exit(&direct_worker,
                    5000,
                    FASTFS_STATUS_UNSUPPORTED,
                    &direct_exit));
    if (direct_worker.hThread != nullptr) CloseHandle(direct_worker.hThread);
    if (direct_worker.hProcess != nullptr) CloseHandle(direct_worker.hProcess);
    CloseHandle(control_server4);

    const std::wstring invalid_source = root + L"\\invalid.squashfs";
    const std::wstring invalid_mount = root + L"\\invalid-mount";
    CHECK("损坏 SquashFS fixture 可在隔离根生成",
          ensure_directory(invalid_mount) &&
          write_fixture_file(invalid_source, "not-a-squashfs-image"));
    MountWorkerPlan invalid_backend = make_plan(
        invalid_source, invalid_mount, 71);
    const std::wstring invalid_plan = root + L"\\invalid-backend.fplan";
    CHECK("损坏 Backend plan 可原子发布",
          write_mount_worker_plan(invalid_plan,
                                  invalid_backend,
                                  &plan_status,
                                  &plan_error) &&
          plan_status == FASTFS_STATUS_OK);

    PROCESS_INFORMATION service3{};
    HANDLE service_stop3 = nullptr;
    CHECK("Backend 失败专项隔离 Service 启动",
          start_service(service_path, sandbox, 33, &service3, &service_stop3));
    PROCESS_INFORMATION invalid_worker{};
    const std::wstring control5 =
        L"\\\\.\\pipe\\fastfs-mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-5";
    HANDLE control_server5 = create_control_server(control5);
    const bool invalid_launched =
        control_server5 != INVALID_HANDLE_VALUE &&
        launch_worker(worker_path, invalid_plan, control5, &invalid_worker) &&
        accept_control(control_server5);
    CHECK("损坏 Backend 在 Ready 前失败",
          invalid_launched);
    if (invalid_launched) {
        CHECK("损坏 Backend 仍先完成 plan/registration 门禁",
              read_expected_status(control_server5,
                                   FASTFS_WORKER_STATE_PLAN_ACCEPTED,
                                   FASTFS_STATUS_OK,
                                   false,
                                   &status) &&
              read_expected_status(control_server5,
                                   FASTFS_WORKER_STATE_REGISTERING,
                                   FASTFS_STATUS_OK,
                                   false,
                                   &status) &&
              read_expected_status(control_server5,
                                   FASTFS_WORKER_STATE_REGISTERED,
                                   FASTFS_STATUS_OK,
                                   true,
                                   &status));
        CHECK("损坏 Backend 经过 BackendPlan/Frontend 阶段后报告失败且不 Ready",
              read_expected_status(control_server5,
                                   FASTFS_WORKER_STATE_REGISTERED,
                                   FASTFS_STATUS_OK,
                                   true,
                                   &status,
                                   FASTFS_WORKER_PHASE_BACKEND,
                                   0) &&
              read_expected_status(control_server5,
                                   FASTFS_WORKER_STATE_REGISTERED,
                                   FASTFS_STATUS_OK,
                                   true,
                                   &status,
                                   FASTFS_WORKER_PHASE_FRONTEND,
                                   0) &&
              read_expected_status(control_server5,
                                   FASTFS_WORKER_STATE_FAILED,
                                   FASTFS_STATUS_IO,
                                   false,
                                   &status,
                                   FASTFS_WORKER_PHASE_FRONTEND,
                                   0));
        CHECK("损坏 Backend Worker 以 IO 失败退出",
              wait_exit(&invalid_worker,
                        5000,
                        FASTFS_STATUS_IO,
                        &worker_exit));
    }
    if (invalid_worker.hThread != nullptr) CloseHandle(invalid_worker.hThread);
    if (invalid_worker.hProcess != nullptr) CloseHandle(invalid_worker.hProcess);
    if (control_server5 != INVALID_HANDLE_VALUE) CloseHandle(control_server5);
    if (service_stop3 != nullptr) {
        stop_service(&service3, service_stop3);
        CloseHandle(service_stop3);
    }

    if (service_stop1 != nullptr) CloseHandle(service_stop1);
    if (service_stop2 != nullptr) CloseHandle(service_stop2);
    std::printf("==== FA04-I01 Mount Worker: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
