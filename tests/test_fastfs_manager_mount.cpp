/**
 * FA05-I02B-6B Manager -> Mount Worker bootstrap 三进程专项。
 *
 * 在构建树唯一 sandbox 中启动隔离 console Service、Manager 和真实
 * plyfs-worker.exe Worker，覆盖合法 readonly MOUNT 的完整 bootstrap：
 * OK + READY + 显式 view/generation 缺失标志、STATUS 投影、request-key
 * 幂等/冲突、UNMOUNT 生命周期和 Manager stop 的有界清理。
 * 不安装 SCM、不访问用户默认 runtime/cache；身份链抢连等对抗场景
 * 留给后续扩展，不在本专项虚报覆盖。
 */

#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_protocol.h"
#include "runtime/service/service_protocol.h"
#include "runtime/worker/worker_session_inspector.h"

#include <windows.h>
#include <tlhelp32.h>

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

bool environment_flag_enabled(const wchar_t *name)
{
    bool present = false;
    const std::wstring value = environment_value(name, &present);
    return present &&
           (value == L"1" || value == L"true" || value == L"TRUE");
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
            std::printf("  connect_pipe SetNamedPipeHandleState err=%lu\n",
                        static_cast<unsigned long>(GetLastError()));
            CloseHandle(pipe);
            return nullptr;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) {
            std::printf("  connect_pipe %ls err=%lu (attempt %d)\n",
                        name,
                        static_cast<unsigned long>(error),
                        attempt);
            return nullptr;
        }
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(name, 50);
        Sleep(25);
    }
    std::printf("  connect_pipe %ls timeout after 240 attempts\n", name);
    return nullptr;
}

bool create_child(const std::wstring &path,
                  const std::wstring &event_name,
                  const wchar_t *environment_name,
                  const std::wstring &environment_value_text,
                  const std::wstring &extra_arguments,
                  PROCESS_INFORMATION *out)
{
    if (out == nullptr) return false;
    std::memset(out, 0, sizeof(*out));
    std::wstring command = L"\"" + path +
        L"\" --console --stop-event \"" + event_name + L"\"";
    if (!extra_arguments.empty()) command += L" " + extra_arguments;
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

    ScopedEnvironment(const ScopedEnvironment &) = delete;
    ScopedEnvironment &operator=(const ScopedEnvironment &) = delete;

    bool changed() const noexcept { return changed_; }

private:
    std::wstring name_;
    std::wstring old_value_;
    bool had_value_ = false;
    bool changed_ = false;
};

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

std::wstring session_root_for(const std::wstring &runtime_root,
                             const fastfs_runtime_id &mount_id)
{
    std::wstring hex;
    hex.reserve(sizeof(mount_id) * 2);
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    for (uint8_t byte : mount_id.bytes) {
        hex.push_back(digits[byte >> 4]);
        hex.push_back(digits[byte & 0x0f]);
    }
    return runtime_root + L"\\sessions\\v1-" + hex;
}

/*
 * 构造合法 MOUNT payload。client_seed 区分客户端作用域；request_sequence
 * 区分同客户端内的请求。source/mount_point 必须是绝对 Windows 路径文本。
 */
bool make_mount_payload(const std::string &source,
                        const std::string &mount_point,
                        uint64_t flags,
                        uint32_t exposure_mode,
                        uint32_t frontend,
                        uint64_t client_seed,
                        uint64_t request_sequence,
                        std::vector<uint8_t> *payload,
                        fastfs_request_key *request_key)
{
    if (payload == nullptr || request_key == nullptr) return false;
    fastfs_manager_mount_request request;
    fastfs_manager_mount_request_init(&request);
    if (!make_request_id(&request.request_key.client_id, client_seed) ||
        !make_request_id(&request.request_key.request_id, request_sequence)) {
        return false;
    }

    const size_t base = sizeof(request);
    const uint64_t source_offset = base;
    const uint64_t mount_offset = base + source.size();
    request.source.offset = source_offset;
    request.source.size = source.size();
    request.mount_point.offset = mount_offset;
    request.mount_point.size = mount_point.size();
    fastfs_wire_span_init(&request.upper_path, 0, 0);
    request.frontend = frontend;
    request.exposure_mode = exposure_mode;
    request.flags = flags;

    try {
        payload->assign(base + source.size() + mount_point.size(), 0);
    } catch (...) {
        return false;
    }
    std::memcpy(payload->data(), &request, sizeof(request));
    std::memcpy(payload->data() + source_offset,
                source.data(),
                source.size());
    std::memcpy(payload->data() + mount_offset,
                mount_point.data(),
                mount_point.size());
    *request_key = request.request_key;
    return true;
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

bool suspend_process_threads(DWORD process_id, std::vector<HANDLE> *threads)
{
    if (process_id == 0 || threads == nullptr) return false;
    threads->clear();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    bool ok = Thread32First(snapshot, &entry) != FALSE;
    while (ok) {
        if (entry.th32OwnerProcessID == process_id) {
            HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                                       FALSE,
                                       entry.th32ThreadID);
            if (thread == nullptr || SuspendThread(thread) == static_cast<DWORD>(-1)) {
                if (thread != nullptr) CloseHandle(thread);
                ok = false;
                break;
            }
            threads->push_back(thread);
        }
        entry.dwSize = sizeof(entry);
        ok = Thread32Next(snapshot, &entry) != FALSE;
    }
    CloseHandle(snapshot);
    if (!ok && GetLastError() != ERROR_NO_MORE_FILES) {
        for (HANDLE thread : *threads) {
            ResumeThread(thread);
            CloseHandle(thread);
        }
        threads->clear();
        return false;
    }
    if (threads->empty()) return false;
    return true;
}

void close_suspended_threads(std::vector<HANDLE> *threads)
{
    if (threads == nullptr) return;
    for (HANDLE thread : *threads) {
        if (thread != nullptr) {
            ResumeThread(thread);
            CloseHandle(thread);
        }
    }
    threads->clear();
}

} // namespace

int main()
{
    std::printf("==== FA05-I02B-6C Manager mount/unmount ====\n");
    if (environment_flag_enabled(L"FASTFS_TEST_EXTERNAL_SERVICE")) {
        CHECK("Manager mount 测试拒绝外部/SCM Service", false);
        std::printf("FASTFS_TEST_EXTERNAL_SERVICE 已设置；拒绝启动测试，未创建 sandbox 或连接 pipe。\n");
        return 1;
    }

    const std::wstring module_dir = module_directory();
    /* 每轮唯一根：失败残留的 ProjFS reparse 根不得被下一轮复用。 */
    const std::wstring root = module_dir +
        L"\\test-work\\test_fastfs_manager_mount-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring program_data = root + L"\\programdata";
    const std::wstring runtime_root = root + L"\\runtime";
    const std::wstring source = root + L"\\source";
    const std::wstring mount_point = root + L"\\mount";
    const std::wstring descriptor_source = root + L"\\descriptor-source.squashfs";
    const std::wstring descriptor_mount_point = root + L"\\descriptor-mount";
    const std::wstring second_source = root + L"\\source-b";
    const std::wstring second_mount = root + L"\\mount-b";
    const std::wstring third_source = root + L"\\source-c";
    const std::wstring third_mount = root + L"\\mount-c";
    const std::wstring fourth_source = root + L"\\source-d";
    const std::wstring fourth_mount = root + L"\\mount-d";
    CHECK("隔离 mount bootstrap sandbox 可创建",
          ensure_directory(root) &&
          ensure_directory(program_data) &&
          ensure_directory(runtime_root) &&
          ensure_directory(source) &&
          ensure_directory(mount_point) &&
          ensure_directory(descriptor_mount_point) &&
          ensure_directory(second_source) &&
          ensure_directory(second_mount) &&
          ensure_directory(third_source) &&
          ensure_directory(third_mount) &&
          ensure_directory(fourth_source) &&
          ensure_directory(fourth_mount));
    const std::wstring descriptor_fixture = real_squashfs_fixture();
    CHECK("Manager descriptor slice 使用隔离真实 SquashFS fixture",
          !descriptor_fixture.empty() &&
          CopyFileW(descriptor_fixture.c_str(), descriptor_source.c_str(),
                    FALSE) != FALSE);

    bool had_runtime_root = false;
    const std::wstring old_runtime_root = environment_value(
        L"FASTFS_MANAGER_RUNTIME_ROOT", &had_runtime_root);
    ScopedEnvironment runtime_environment(
        L"FASTFS_MANAGER_RUNTIME_ROOT", runtime_root);
    CHECK("Manager/Worker 使用构建树隔离 runtime 根",
          runtime_environment.changed());

    const std::wstring service_path = module_dir + L"\\plyfs-service.exe";
    const std::wstring manager_path = module_dir + L"\\plyfs-manager.exe";
    const std::wstring worker_path = module_dir + L"\\plyfs-worker.exe";
    CHECK("构建树 Service/Manager/Worker 可执行文件存在",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesW(manager_path.c_str()) != INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesW(worker_path.c_str()) != INVALID_FILE_ATTRIBUTES);

    const std::wstring service_event = L"Local\\FastFS.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring manager_event = L"Local\\FastFS.Manager.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring test_service_pipe =
        std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring service_pipe_argument =
        L"--pipe-name \"" + test_service_pipe + L"\"";
    const std::wstring manager_pipe_argument =
        L"--service-pipe \"" + test_service_pipe + L"\"";
    std::printf("隔离 Service pipe: %ls\n", test_service_pipe.c_str());
    /*
     * Service/Manager 的 --console --stop-event 使用 OpenEventW 打开事件，
     * 事件不存在时子进程立即有界失败退出；必须先创建 nonsignaled 事件。
     */
    HANDLE service_stop = CreateEventW(nullptr, TRUE, FALSE, service_event.c_str());
    HANDLE manager_stop = CreateEventW(nullptr, TRUE, FALSE, manager_event.c_str());
    CHECK("唯一 Service pipe 与固定生产 pipe 不同",
          test_service_pipe != FASTFS_SERVICE_PIPE_NAME);
    CHECK("Service/Manager 隔离停止事件可创建",
          service_stop != nullptr && manager_stop != nullptr);

    PROCESS_INFORMATION service_process{};
    const bool service_process_created = service_stop != nullptr &&
        create_child(service_path,
                     service_event,
                     L"ProgramData",
                     program_data,
                     service_pipe_argument,
                     &service_process);
    const bool service_available = service_process_created;
    CHECK("隔离 console Service 子进程启动", service_available);
    HANDLE service_pipe = service_available
        ? connect_pipe(test_service_pipe.c_str(),
                       SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION)
        : nullptr;
    CHECK("唯一隔离 Service pipe 可用", service_pipe != nullptr);
    if (service_pipe != nullptr) CloseHandle(service_pipe);

    PROCESS_INFORMATION manager_process{};
    const bool manager_created = service_available && manager_stop != nullptr &&
        create_child(manager_path,
                     manager_event,
                     L"FASTFS_MANAGER_RUNTIME_ROOT",
                     runtime_root,
                     manager_pipe_argument,
                     &manager_process);
    CHECK("隔离 console Manager 子进程启动", manager_created);

    fastfs::manager::UserSessionIdentity identity;
    CHECK("可捕获当前用户 SID/session",
          fastfs::manager::capture_current_user_session(&identity) &&
          identity.is_valid());
    HANDLE manager_pipe = manager_created
        ? connect_pipe(
              fastfs::manager::manager_pipe_name_for(identity).c_str(),
              SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION)
        : nullptr;
    CHECK("Manager public pipe 可用", manager_pipe != nullptr);

    fastfs_request_key mount_key{};
    fastfs_ipc_frame_header mount_header{};
    std::vector<uint8_t> mount_payload;
    std::vector<uint8_t> mount_response;
    fastfs_manager_mount_reply mount_reply{};
    fastfs_manager_mount_reply second_reply{};
    fastfs_manager_mount_reply third_reply{};
    fastfs_request_key third_key{};
    fastfs_manager_mount_reply fourth_reply{};
    fastfs_request_key fourth_key{};
    bool claim_inactive_verified = false;
    bool fourth_unmount_accepted = false;
    bool manager_stop_triggered = false;
    bool manager_restart_recovered = false;
    bool forced_failed = false;
    bool forced_status_dead = false;

    if (manager_pipe != nullptr) {
        Response hello;
        CHECK("Manager hello 返回 registration_valid=1",
              transact_hello(manager_pipe, &hello) &&
              hello.reply.status == FASTFS_STATUS_OK &&
              hello.reply.registration_valid == 1);

        /*
         * 场景 1：合法 readonly MOUNT 走完整 bootstrap（plan -> Worker ->
         * Service registration -> ProjFS Ready -> session inspection ->
         * claim），返回 OK + READY + 非零 mount_id + 显式缺失标志。
         */
        const std::string source_a(source.begin(), source.end());
        const std::string mount_a(mount_point.begin(), mount_point.end());
        const bool built = make_mount_payload(source_a,
                                              mount_a,
                                              FASTFS_MOUNT_FLAG_READ_ONLY,
                                              FASTFS_EXPOSURE_NORMAL_MOUNT,
                                              FASTFS_FRONTEND_AUTO,
                                              0xA1,
                                              0x11,
                                              &mount_payload,
                                              &mount_key);
        CHECK("可构造合法 MOUNT payload", built);
        const bool mounted = built && transact_raw(manager_pipe,
                                                   FASTFS_MANAGER_MESSAGE_MOUNT,
                                                   mount_payload.data(),
                                                   mount_payload.size(),
                                                   50,
                                                   &mount_header,
                                                   &mount_response);
        if (mounted && mount_response.size() == sizeof(mount_reply)) {
            std::memcpy(&mount_reply,
                        mount_response.data(),
                        sizeof(mount_reply));
        }
        CHECK("合法 MOUNT 短事务受理为 STARTING 且分配真实 ID",
              mounted &&
              mount_response.size() == sizeof(mount_reply) &&
              fastfs_manager_mount_reply_is_valid(&mount_reply) &&
              mount_reply.status == FASTFS_STATUS_OK &&
              mount_reply.mount_state == FASTFS_MOUNT_STATE_STARTING &&
              fastfs_request_key_equal(&mount_reply.request_key,
                                       &mount_key) &&
              !fastfs_runtime_id_is_zero(&mount_reply.mount_id) &&
              mount_reply.view_id_valid == 0 &&
              mount_reply.generation_id_valid == 0 &&
              fastfs_runtime_id_is_zero(&mount_reply.view_id) &&
              fastfs_runtime_id_is_zero(&mount_reply.generation_id) &&
              (mount_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) == 0);

        /*
         * 场景 1b：相同 request key 轮询推进——bootstrap 完成后同一
         * key 返回 READY 最终事实，不启动第二个 Worker。
         */
        fastfs_ipc_frame_header poll_header{};
        std::vector<uint8_t> poll_response;
        bool ready_observed = false;
        for (int attempt = 0; attempt != 60; ++attempt) {
            Sleep(500);
            if (!transact_raw(manager_pipe,
                              FASTFS_MANAGER_MESSAGE_MOUNT,
                              mount_payload.data(),
                              mount_payload.size(),
                              static_cast<uint64_t>(60 + attempt),
                              &poll_header,
                              &poll_response)) {
                break;
            }
            if (poll_response.size() != sizeof(mount_reply)) break;
            fastfs_manager_mount_reply poll_reply{};
            std::memcpy(&poll_reply, poll_response.data(), sizeof(poll_reply));
            if (poll_reply.mount_state == FASTFS_MOUNT_STATE_READY &&
                poll_reply.status == FASTFS_STATUS_OK) {
                ready_observed = true;
                mount_reply = poll_reply;
                mount_response = poll_response;
                break;
            }
            if (poll_reply.mount_state == FASTFS_MOUNT_STATE_FAILED ||
                poll_reply.status != FASTFS_STATUS_OK) {
                break;
            }
        }
        CHECK("同 key 轮询推进到 OK+READY 且不伪造 ID",
              ready_observed &&
              fastfs_manager_mount_reply_is_valid(&mount_reply) &&
              !fastfs_runtime_id_is_zero(&mount_reply.mount_id) &&
              mount_reply.view_id_valid == 0 &&
              mount_reply.generation_id_valid == 0);

        /* 场景 1c：非优雅终止 Manager，保留 Worker/immutable plan，
         * 再由新 Manager 通过旧 control pipe 完成 reconnect proof，重建
         * active MountRuntime/owner。这个场景不走 Manager stop，因为正常
         * stop 的合同就是主动停止其拥有的 Worker。 */
        if (ready_observed && manager_process.hProcess != nullptr) {
            const bool killed = TerminateProcess(manager_process.hProcess, 0xe1) != FALSE &&
                WaitForSingleObject(manager_process.hProcess, 10000) == WAIT_OBJECT_0;
            CHECK("可有界终止旧 Manager 以模拟崩溃窗口", killed);
            if (manager_process.hThread != nullptr) {
                CloseHandle(manager_process.hThread);
                manager_process.hThread = nullptr;
            }
            if (manager_process.hProcess != nullptr) {
                CloseHandle(manager_process.hProcess);
                manager_process.hProcess = nullptr;
            }
            if (manager_stop != nullptr) {
                CloseHandle(manager_stop);
                manager_stop = nullptr;
            }
            const std::wstring restarted_event = L"Local\\FastFS.Manager.Test.Restart." +
                std::to_wstring(GetCurrentProcessId()) + L"." +
                std::to_wstring(GetTickCount64());
            manager_stop = CreateEventW(nullptr, TRUE, FALSE, restarted_event.c_str());
            std::memset(&manager_process, 0, sizeof(manager_process));
            const bool restarted_created = manager_stop != nullptr &&
                create_child(manager_path,
                             restarted_event,
                             L"FASTFS_MANAGER_RUNTIME_ROOT",
                             runtime_root,
                             manager_pipe_argument,
                             &manager_process);
            CHECK("新 Manager 可在旧进程非优雅退出后启动", restarted_created);
            if (manager_pipe != nullptr) {
                CloseHandle(manager_pipe);
                manager_pipe = nullptr;
            }
            if (restarted_created) {
                manager_pipe = connect_pipe(
                    fastfs::manager::manager_pipe_name_for(identity).c_str(),
                    SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION);
                Response restarted_hello;
                const bool hello_ok = manager_pipe != nullptr &&
                    transact_hello(manager_pipe, &restarted_hello) &&
                    restarted_hello.reply.status == FASTFS_STATUS_OK &&
                    restarted_hello.reply.registration_valid == 1;
                CHECK("新 Manager 完成当前 Service registration", hello_ok);

                fastfs_manager_mount_control_request recovered_status_request;
                fastfs_manager_mount_control_request_init(&recovered_status_request);
                recovered_status_request.request_key = mount_key;
                recovered_status_request.mount_id = mount_reply.mount_id;
                fastfs_manager_mount_status_reply recovered_status_reply{};
                for (int attempt = 0; attempt != 80 && hello_ok; ++attempt) {
                    Sleep(100);
                    fastfs_ipc_frame_header recovered_header{};
                    std::vector<uint8_t> recovered_response;
                    if (!transact_raw(
                            manager_pipe,
                            FASTFS_MANAGER_MESSAGE_STATUS,
                            &recovered_status_request,
                            sizeof(recovered_status_request),
                            static_cast<uint64_t>(70 + attempt),
                            &recovered_header,
                            &recovered_response) ||
                        recovered_response.size() != sizeof(recovered_status_reply)) {
                        break;
                    }
                    std::memcpy(&recovered_status_reply,
                                recovered_response.data(),
                                sizeof(recovered_status_reply));
                    if (recovered_status_reply.status == FASTFS_STATUS_OK &&
                        recovered_status_reply.record.mount_state ==
                            FASTFS_MOUNT_STATE_READY &&
                        recovered_status_reply.record.observation ==
                            FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING &&
                        recovered_status_reply.record.worker_state == 5) {
                        manager_restart_recovered = true;
                        break;
                    }
                }
                CHECK("新 Manager 重建 active mount owner 后恢复 READY/Running",
                      manager_restart_recovered);

                fastfs_ipc_frame_header replay_header{};
                std::vector<uint8_t> replay_response;
                fastfs_manager_mount_reply replay_reply{};
                const bool replay_sent = manager_restart_recovered &&
                    transact_raw(manager_pipe,
                                 FASTFS_MANAGER_MESSAGE_MOUNT,
                                 mount_payload.data(),
                                 mount_payload.size(),
                                 71,
                                 &replay_header,
                                 &replay_response);
                if (replay_response.size() == sizeof(replay_reply)) {
                    std::memcpy(&replay_reply,
                                replay_response.data(),
                                sizeof(replay_reply));
                }
                CHECK("重启后同 key MOUNT 回放原始 mount 事实",
                      replay_sent && replay_reply.status == FASTFS_STATUS_OK &&
                      replay_reply.mount_state == FASTFS_MOUNT_STATE_READY &&
                      fastfs_runtime_id_equal(&replay_reply.mount_id,
                                              &mount_reply.mount_id));
            }
        }

        /*
         * 场景 2：STATUS 投影该 mount 为 Running/Ready，且 worker.json
         * 事实与 MOUNT reply 的 mount_id 同源。
         */
        fastfs_manager_mount_control_request status_request;
        fastfs_manager_mount_control_request_init(&status_request);
        status_request.request_key = mount_key;
        status_request.mount_id = mount_reply.mount_id;
        fastfs_ipc_frame_header status_header{};
        std::vector<uint8_t> status_response;
        const bool status_ok = transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_STATUS,
            &status_request,
            sizeof(status_request),
            51,
            &status_header,
            &status_response);
        fastfs_manager_mount_status_reply status_reply{};
        if (status_ok && status_response.size() == sizeof(status_reply)) {
            std::memcpy(&status_reply,
                        status_response.data(),
                        sizeof(status_reply));
        }
        CHECK("STATUS 投影 Running/Ready 且 mount_id 一致",
              status_ok &&
              status_response.size() == sizeof(status_reply) &&
              fastfs_manager_mount_status_reply_is_valid(&status_reply) &&
              status_reply.status == FASTFS_STATUS_OK &&
              status_reply.record.observation ==
                  FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING &&
              status_reply.record.worker_state == 5 /* READY */ &&
              status_reply.record.mount_id_valid == 1 &&
              fastfs_runtime_id_equal(&status_reply.record.mount_id,
                                      &mount_reply.mount_id));

        /* 场景 2b：显式 ProjFS readonly 请求只开启 Worker descriptor
         * proof，不开启 PROCESS_PLAN；Manager 必须在 READY 前完成
         * worker.json -> .vgs 的独立复核，而 public mount reply 仍不发布
         * descriptor ID。 */
        std::vector<uint8_t> descriptor_payload;
        fastfs_request_key descriptor_key{};
        const bool descriptor_built = make_mount_payload(
            std::string(descriptor_source.begin(), descriptor_source.end()),
            std::string(descriptor_mount_point.begin(),
                        descriptor_mount_point.end()),
            FASTFS_MOUNT_FLAG_READ_ONLY,
            FASTFS_EXPOSURE_NORMAL_MOUNT,
            FASTFS_FRONTEND_PROJFS,
            0xA2,
            0x12,
            &descriptor_payload,
            &descriptor_key);
        fastfs_ipc_frame_header descriptor_header{};
        std::vector<uint8_t> descriptor_response;
        const bool descriptor_sent = descriptor_built && transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            descriptor_payload.data(),
            descriptor_payload.size(),
            55,
            &descriptor_header,
            &descriptor_response);
        fastfs_manager_mount_reply descriptor_reply{};
        if (descriptor_response.size() == sizeof(descriptor_reply)) {
            std::memcpy(&descriptor_reply,
                        descriptor_response.data(),
                        sizeof(descriptor_reply));
        }
        bool descriptor_ready = false;
        for (int attempt = 0; attempt != 60 && descriptor_sent; ++attempt) {
            Sleep(500);
            fastfs_ipc_frame_header descriptor_poll_header{};
            std::vector<uint8_t> descriptor_poll_response;
            if (!transact_raw(
                    manager_pipe,
                    FASTFS_MANAGER_MESSAGE_MOUNT,
                    descriptor_payload.data(),
                    descriptor_payload.size(),
                    static_cast<uint64_t>(155 + attempt),
                    &descriptor_poll_header,
                    &descriptor_poll_response) ||
                descriptor_poll_response.size() != sizeof(descriptor_reply)) {
                break;
            }
            std::memcpy(&descriptor_reply,
                        descriptor_poll_response.data(),
                        sizeof(descriptor_reply));
            if (descriptor_reply.status == FASTFS_STATUS_OK &&
                descriptor_reply.mount_state == FASTFS_MOUNT_STATE_READY) {
                descriptor_ready = true;
                break;
            }
            if (descriptor_reply.status != FASTFS_STATUS_OK) break;
        }
        CHECK("Manager descriptor promotion 成功但 public reply 仍保持 zero ID",
              descriptor_ready &&
              fastfs_manager_mount_reply_is_valid(&descriptor_reply) &&
              descriptor_reply.view_id_valid == 0 &&
              descriptor_reply.generation_id_valid == 0 &&
              fastfs_runtime_id_is_zero(&descriptor_reply.view_id) &&
              fastfs_runtime_id_is_zero(&descriptor_reply.generation_id));
        if (descriptor_ready) {
            fastfs::worker::WorkerSessionPaths descriptor_paths;
            fastfs::worker::WorkerSessionSnapshot descriptor_snapshot;
            fastfs_status_t descriptor_status = FASTFS_STATUS_INTERNAL;
            std::string descriptor_error;
            const bool descriptor_session =
                fastfs::worker::resolve_worker_session_paths(
                    descriptor_reply.mount_id,
                    &descriptor_paths,
                    &descriptor_status,
                    &descriptor_error) &&
                fastfs::worker::read_worker_session_state(
                    descriptor_paths,
                    descriptor_reply.mount_id,
                    &descriptor_snapshot,
                    &descriptor_status,
                    &descriptor_error);
            CHECK("Manager READY 对应 session 发布完整 descriptor reference",
                  descriptor_session && descriptor_snapshot.view_id_valid &&
                  descriptor_snapshot.generation_id_valid &&
                  fastfs_worker_descriptor_ref_is_valid(
                      &descriptor_snapshot.descriptor));
            CHECK("Manager promotion 前后可独立复核 descriptor artifact",
                  descriptor_session &&
                  fastfs::worker::verify_worker_descriptor_reference(
                      descriptor_paths,
                      descriptor_snapshot,
                      &descriptor_status,
                      &descriptor_error) &&
                  descriptor_status == FASTFS_STATUS_OK);
        }

        /*
         * 场景 3：bootstrap 完成后相同 request key 重试返回稳定的
         * READY 事实，不启动第二个 Worker。
         */
        fastfs_ipc_frame_header retry_header{};
        std::vector<uint8_t> retry_response;
        const bool retried = transact_raw(manager_pipe,
                                          FASTFS_MANAGER_MESSAGE_MOUNT,
                                          mount_payload.data(),
                                          mount_payload.size(),
                                          52,
                                          &retry_header,
                                          &retry_response);
        CHECK("相同 request key 重试返回同一 mount 事实",
              retried &&
              retry_response.size() == mount_response.size() &&
              std::memcmp(retry_response.data(),
                          mount_response.data(),
                          mount_response.size()) == 0);

        /*
         * 场景 4：相同 key 不同参数返回确定性 ALREADY_EXISTS 冲突，
         * 不创建第二个对象。
         */
        std::vector<uint8_t> conflict_payload;
        fastfs_request_key conflict_key{};
        const std::string source_b(second_source.begin(), second_source.end());
        const bool conflict_built = make_mount_payload(source_b,
                                                       mount_a,
                                                       FASTFS_MOUNT_FLAG_READ_ONLY,
                                                       FASTFS_EXPOSURE_NORMAL_MOUNT,
                                                       FASTFS_FRONTEND_AUTO,
                                                       0xA1,
                                                       0x11,
                                                       &conflict_payload,
                                                       &conflict_key);
        fastfs_ipc_frame_header conflict_header{};
        std::vector<uint8_t> conflict_response;
        const bool conflict_sent = conflict_built && transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            conflict_payload.data(),
            conflict_payload.size(),
            53,
            &conflict_header,
            &conflict_response);
        fastfs_manager_mount_reply conflict_reply{};
        if (conflict_sent &&
            conflict_response.size() == sizeof(conflict_reply)) {
            std::memcpy(&conflict_reply,
                        conflict_response.data(),
                        sizeof(conflict_reply));
        }
        CHECK("相同 key 不同参数确定性冲突",
              conflict_sent &&
              conflict_response.size() == sizeof(conflict_reply) &&
              conflict_reply.status == FASTFS_STATUS_ALREADY_EXISTS &&
              fastfs_request_key_equal(&conflict_reply.request_key,
                                       &conflict_key));

        /*
         * 场景 5：不同 client 的相同 request ID 不冲突——新 client 可以
         * 创建自己的挂载事实。
         */
        std::vector<uint8_t> second_payload;
        fastfs_request_key second_key{};
        const std::string mount_b(second_mount.begin(), second_mount.end());
        const bool second_built = make_mount_payload(source_b,
                                                     mount_b,
                                                     FASTFS_MOUNT_FLAG_READ_ONLY,
                                                     FASTFS_EXPOSURE_NORMAL_MOUNT,
                                                     FASTFS_FRONTEND_AUTO,
                                                     0xB2,
                                                     0x11,
                                                     &second_payload,
                                                     &second_key);
        fastfs_ipc_frame_header second_header{};
        std::vector<uint8_t> second_response;
        const bool second_sent = second_built && transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            second_payload.data(),
            second_payload.size(),
            54,
            &second_header,
            &second_response);
        if (second_sent && second_response.size() == sizeof(second_reply)) {
            std::memcpy(&second_reply,
                        second_response.data(),
                        sizeof(second_reply));
        }
        CHECK("不同 client 相同 request ID 受理为独立 STARTING 事实",
              second_sent &&
              second_response.size() == sizeof(second_reply) &&
              second_reply.status == FASTFS_STATUS_OK &&
              second_reply.mount_state == FASTFS_MOUNT_STATE_STARTING &&
              !fastfs_runtime_id_is_zero(&second_reply.mount_id) &&
              !fastfs_runtime_id_equal(&second_reply.mount_id,
                                       &mount_reply.mount_id));

        bool starting_unmount_checked =
            !second_sent || second_reply.mount_state != FASTFS_MOUNT_STATE_STARTING;
        if (second_sent &&
            second_reply.mount_state == FASTFS_MOUNT_STATE_STARTING) {
            fastfs_manager_mount_control_request starting_unmount_request;
            fastfs_manager_mount_control_request_init(&starting_unmount_request);
            starting_unmount_request.request_key = second_key;
            starting_unmount_request.mount_id = second_reply.mount_id;
            fastfs_ipc_frame_header starting_unmount_header{};
            std::vector<uint8_t> starting_unmount_response;
            const bool starting_unmount_sent = transact_raw(
                manager_pipe,
                FASTFS_MANAGER_MESSAGE_UNMOUNT,
                &starting_unmount_request,
                sizeof(starting_unmount_request),
                541,
                &starting_unmount_header,
                &starting_unmount_response);
            fastfs_manager_mount_reply starting_unmount_reply{};
            if (starting_unmount_response.size() == sizeof(starting_unmount_reply)) {
                std::memcpy(&starting_unmount_reply,
                            starting_unmount_response.data(),
                            sizeof(starting_unmount_reply));
            }
            starting_unmount_checked =
                starting_unmount_sent &&
                starting_unmount_response.size() == sizeof(starting_unmount_reply) &&
                starting_unmount_reply.status == FASTFS_STATUS_BUSY &&
                starting_unmount_reply.mount_state == FASTFS_MOUNT_STATE_STARTING;
        }
        CHECK("STARTING 阶段 UNMOUNT 返回 BUSY 且不发送 STOP",
              starting_unmount_checked);

        /* 场景 5b：第二个 mount 同 key 轮询推进到 READY。 */
        bool second_ready = false;
        for (int attempt = 0; attempt != 60 && second_sent; ++attempt) {
            Sleep(500);
            fastfs_ipc_frame_header poll2_header{};
            std::vector<uint8_t> poll2_response;
            if (!transact_raw(manager_pipe,
                              FASTFS_MANAGER_MESSAGE_MOUNT,
                              second_payload.data(),
                              second_payload.size(),
                              static_cast<uint64_t>(130 + attempt),
                              &poll2_header,
                              &poll2_response)) {
                break;
            }
            if (poll2_response.size() != sizeof(second_reply)) break;
            fastfs_manager_mount_reply poll2_reply{};
            std::memcpy(&poll2_reply, poll2_response.data(), sizeof(poll2_reply));
            if (poll2_reply.mount_state == FASTFS_MOUNT_STATE_READY &&
                poll2_reply.status == FASTFS_STATUS_OK) {
                second_ready = true;
                break;
            }
            if (poll2_reply.mount_state == FASTFS_MOUNT_STATE_FAILED ||
                poll2_reply.status != FASTFS_STATUS_OK) {
                break;
            }
        }
        CHECK("不同 client 的挂载可独立完成 bootstrap",
              second_ready);

        /* 场景 5c：暂停真实 Worker 的全部线程，再发 UNMOUNT，验证
         * grace 超时后的强杀只投影 FAILED/Dead，不伪造 STOPPED。 */
        fastfs_manager_mount_control_request second_status_request;
        fastfs_manager_mount_control_request_init(&second_status_request);
        second_status_request.request_key = second_key;
        second_status_request.mount_id = second_reply.mount_id;
        fastfs_ipc_frame_header second_status_header{};
        std::vector<uint8_t> second_status_response;
        const bool second_status_sent = second_ready && transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_STATUS,
            &second_status_request,
            sizeof(second_status_request),
            642,
            &second_status_header,
            &second_status_response);
        fastfs_manager_mount_status_reply second_status_reply{};
        if (second_status_response.size() == sizeof(second_status_reply)) {
            std::memcpy(&second_status_reply,
                        second_status_response.data(),
                        sizeof(second_status_reply));
        }
        const DWORD second_pid = second_status_reply.record.process_id;
        std::vector<HANDLE> suspended_threads;
        const bool second_status_valid =
            second_status_sent &&
            second_status_response.size() == sizeof(second_status_reply) &&
            fastfs_manager_mount_status_reply_is_valid(&second_status_reply) &&
            second_status_reply.status == FASTFS_STATUS_OK &&
            second_status_reply.record.process_id != 0;
        CHECK("STATUS 暴露第二个 Worker 的真实 PID",
              second_status_valid);
        const bool suspended = second_status_valid &&
            suspend_process_threads(second_pid, &suspended_threads);
        CHECK("可暂停第二个真实 Worker 的全部线程",
              suspended);

        fastfs_manager_mount_reply forced_unmount_reply{};
        bool forced_unmount_sent = false;
        if (suspended) {
            fastfs_manager_mount_control_request forced_request;
            fastfs_manager_mount_control_request_init(&forced_request);
            forced_request.request_key = second_key;
            forced_request.mount_id = second_reply.mount_id;
            fastfs_ipc_frame_header forced_header{};
            std::vector<uint8_t> forced_response;
            forced_unmount_sent = transact_raw(
                manager_pipe,
                FASTFS_MANAGER_MESSAGE_UNMOUNT,
                &forced_request,
                sizeof(forced_request),
                643,
                &forced_header,
                &forced_response);
            if (forced_response.size() == sizeof(forced_unmount_reply)) {
                std::memcpy(&forced_unmount_reply,
                            forced_response.data(),
                            sizeof(forced_unmount_reply));
            }
            CHECK("暂停 Worker 的 UNMOUNT 仍立即返回 DRAINING",
                  forced_unmount_sent &&
                  forced_response.size() == sizeof(forced_unmount_reply) &&
                  forced_unmount_reply.status == FASTFS_STATUS_OK &&
                  (forced_unmount_reply.mount_state == FASTFS_MOUNT_STATE_DRAINING ||
                   forced_unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED));

            /* transact_raw 在收到控制应答后不再持有 public pipe；显式关闭
             * 本连接并重新连接，验证客户端断开不会撤销已入队的 stop。 */
            if (forced_unmount_sent && manager_pipe != nullptr) {
                CloseHandle(manager_pipe);
                manager_pipe = nullptr;
                const std::wstring public_pipe_name =
                    fastfs::manager::manager_pipe_name_for(identity);
                manager_pipe = connect_pipe(
                    public_pipe_name.c_str(),
                    SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION);
            }
            CHECK("UNMOUNT 应答后客户端断开仍可重新连接 Manager",
                  forced_unmount_sent && manager_pipe != nullptr);

            fastfs_manager_mount_control_request forced_request_again;
            fastfs_manager_mount_control_request_init(&forced_request_again);
            forced_request_again.request_key = second_key;
            forced_request_again.mount_id = second_reply.mount_id;
            for (int attempt = 0; attempt != 90 && forced_unmount_sent; ++attempt) {
                Sleep(100);
                fastfs_ipc_frame_header forced_poll_header{};
                std::vector<uint8_t> forced_poll_response;
                if (!transact_raw(manager_pipe,
                                  FASTFS_MANAGER_MESSAGE_UNMOUNT,
                                  &forced_request_again,
                                  sizeof(forced_request_again),
                                  static_cast<uint64_t>(700 + attempt),
                                  &forced_poll_header,
                                  &forced_poll_response) ||
                    forced_poll_response.size() != sizeof(forced_unmount_reply)) {
                    break;
                }
                std::memcpy(&forced_unmount_reply,
                            forced_poll_response.data(),
                            sizeof(forced_unmount_reply));
                if (forced_unmount_reply.mount_state == FASTFS_MOUNT_STATE_FAILED &&
                    forced_unmount_reply.status != FASTFS_STATUS_OK) {
                    forced_failed = true;
                    break;
                }
            }
            CHECK("暂停 Worker 触发有界强杀并投影 FAILED",
                  forced_failed &&
                  forced_unmount_reply.mount_state == FASTFS_MOUNT_STATE_FAILED &&
                  forced_unmount_reply.status == FASTFS_STATUS_IO);
            close_suspended_threads(&suspended_threads);

            if (forced_failed && manager_pipe != nullptr) {
                for (int attempt = 0; attempt != 20; ++attempt) {
                    fastfs_ipc_frame_header forced_status_header{};
                    std::vector<uint8_t> forced_status_response;
                    if (!transact_raw(manager_pipe,
                                      FASTFS_MANAGER_MESSAGE_STATUS,
                                      &second_status_request,
                                      sizeof(second_status_request),
                                      static_cast<uint64_t>(900 + attempt),
                                      &forced_status_header,
                                      &forced_status_response) ||
                        forced_status_response.size() !=
                            sizeof(fastfs_manager_mount_status_reply)) {
                        break;
                    }
                    fastfs_manager_mount_status_reply forced_status_reply{};
                    std::memcpy(&forced_status_reply,
                                forced_status_response.data(),
                                sizeof(forced_status_reply));
                    if (forced_status_reply.status == FASTFS_STATUS_OK &&
                        forced_status_reply.record.mount_state ==
                            FASTFS_MOUNT_STATE_FAILED &&
                        forced_status_reply.record.observation ==
                            FASTFS_MANAGER_MOUNT_OBSERVATION_DEAD) {
                        forced_status_dead = true;
                        break;
                    }
                    Sleep(100);
                }
            }
            CHECK("客户端断开后 STATUS 仍观察为 DEAD/FAILED 而非 STOPPED",
                  forced_status_dead);
        }
        if (!suspended && second_ready) {
            /* 环境无法暂停线程时仍显式卸载，避免把测试进程留成脏现场。 */
            fastfs_manager_mount_control_request cleanup_request;
            fastfs_manager_mount_control_request_init(&cleanup_request);
            cleanup_request.request_key = second_key;
            cleanup_request.mount_id = second_reply.mount_id;
            fastfs_ipc_frame_header cleanup_header{};
            std::vector<uint8_t> cleanup_response;
            (void)transact_raw(manager_pipe,
                               FASTFS_MANAGER_MESSAGE_UNMOUNT,
                               &cleanup_request,
                               sizeof(cleanup_request),
                               644,
                               &cleanup_header,
                               &cleanup_response);
        }

        /* 场景 6：key/ID 双绑定和未知对象 fail closed。 */
        fastfs_manager_mount_control_request wrong_id_request;
        fastfs_manager_mount_control_request_init(&wrong_id_request);
        wrong_id_request.request_key = mount_key;
        wrong_id_request.mount_id = mount_reply.mount_id;
        wrong_id_request.mount_id.bytes[0] ^= 0xff;
        if (fastfs_runtime_id_is_zero(&wrong_id_request.mount_id)) {
            wrong_id_request.mount_id.bytes[0] = 1;
        }
        fastfs_ipc_frame_header wrong_id_header{};
        std::vector<uint8_t> wrong_id_response;
        const bool wrong_id_sent = transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_UNMOUNT,
            &wrong_id_request,
            sizeof(wrong_id_request),
            55,
            &wrong_id_header,
            &wrong_id_response);
        fastfs_manager_mount_reply wrong_id_reply{};
        if (wrong_id_response.size() == sizeof(wrong_id_reply)) {
            std::memcpy(&wrong_id_reply,
                        wrong_id_response.data(),
                        sizeof(wrong_id_reply));
        }
        CHECK("key 存在但 mount_id 不同返回 ALREADY_EXISTS",
              wrong_id_sent &&
              wrong_id_response.size() == sizeof(wrong_id_reply) &&
              wrong_id_reply.status == FASTFS_STATUS_ALREADY_EXISTS &&
              wrong_id_reply.mount_state == FASTFS_MOUNT_STATE_READY &&
              (wrong_id_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        fastfs_manager_mount_control_request unknown_request;
        fastfs_manager_mount_control_request_init(&unknown_request);
        make_request_id(&unknown_request.request_key.client_id, 0xc1);
        make_request_id(&unknown_request.request_key.request_id, 0xc2);
        unknown_request.mount_id = mount_reply.mount_id;
        fastfs_ipc_frame_header unknown_header{};
        std::vector<uint8_t> unknown_response;
        const bool unknown_sent = transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_UNMOUNT,
            &unknown_request,
            sizeof(unknown_request),
            56,
            &unknown_header,
            &unknown_response);
        fastfs_manager_mount_reply unknown_reply{};
        if (unknown_response.size() == sizeof(unknown_reply)) {
            std::memcpy(&unknown_reply,
                        unknown_response.data(),
                        sizeof(unknown_reply));
        }
        CHECK("未知 request key 返回 NOT_FOUND/零 mount_id",
              unknown_sent && unknown_response.size() == sizeof(unknown_reply) &&
              fastfs_manager_mount_reply_is_valid(&unknown_reply) &&
              unknown_reply.status == FASTFS_STATUS_NOT_FOUND &&
              fastfs_runtime_id_is_zero(&unknown_reply.mount_id) &&
              (unknown_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

        /* 场景 7：READY -> DRAINING 的 UNMOUNT 立即受理，重复请求只回放
         * 同一个 registry 事实，不创建第二个 Worker。 */
        fastfs_manager_mount_control_request unmount_request;
        fastfs_manager_mount_control_request_init(&unmount_request);
        unmount_request.request_key = mount_key;
        unmount_request.mount_id = mount_reply.mount_id;
        fastfs_ipc_frame_header unmount_header{};
        std::vector<uint8_t> unmount_response;
        const ULONGLONG unmount_start = GetTickCount64();
        const bool unmount_sent = transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_UNMOUNT,
            &unmount_request,
            sizeof(unmount_request),
            57,
            &unmount_header,
            &unmount_response);
        fastfs_manager_mount_reply unmount_reply{};
        if (unmount_response.size() == sizeof(unmount_reply)) {
            std::memcpy(&unmount_reply,
                        unmount_response.data(),
                        sizeof(unmount_reply));
        }
        const bool unmount_accepted =
            unmount_sent && unmount_response.size() == sizeof(unmount_reply) &&
            fastfs_manager_mount_reply_is_valid(&unmount_reply) &&
            unmount_reply.status == FASTFS_STATUS_OK &&
            (unmount_reply.mount_state == FASTFS_MOUNT_STATE_DRAINING ||
             unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED) &&
            fastfs_runtime_id_equal(&unmount_reply.mount_id,
                                    &mount_reply.mount_id);
        CHECK("READY UNMOUNT 立即返回 OK+DRAINING/STOPPED",
              unmount_accepted &&
              GetTickCount64() - unmount_start < 1000 &&
              (unmount_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) == 0);

        fastfs_ipc_frame_header duplicate_unmount_header{};
        std::vector<uint8_t> duplicate_unmount_response;
        const bool duplicate_unmount_sent = transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_UNMOUNT,
            &unmount_request,
            sizeof(unmount_request),
            58,
            &duplicate_unmount_header,
            &duplicate_unmount_response);
        fastfs_manager_mount_reply duplicate_unmount_reply{};
        if (duplicate_unmount_response.size() == sizeof(duplicate_unmount_reply)) {
            std::memcpy(&duplicate_unmount_reply,
                        duplicate_unmount_response.data(),
                        sizeof(duplicate_unmount_reply));
        }
        CHECK("DRAINING 重复 UNMOUNT 只回放同一 mount 事实",
              duplicate_unmount_sent &&
              duplicate_unmount_response.size() == sizeof(duplicate_unmount_reply) &&
              duplicate_unmount_reply.status == FASTFS_STATUS_OK &&
              (duplicate_unmount_reply.mount_state == FASTFS_MOUNT_STATE_DRAINING ||
               duplicate_unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED) &&
              fastfs_runtime_id_equal(&duplicate_unmount_reply.mount_id,
                                      &mount_reply.mount_id));

        bool stopped_observed = false;
        fastfs_manager_mount_reply stopped_reply{};
        for (int attempt = 0; attempt != 50; ++attempt) {
            Sleep(100);
            fastfs_ipc_frame_header poll_unmount_header{};
            std::vector<uint8_t> poll_unmount_response;
            if (!transact_raw(manager_pipe,
                              FASTFS_MANAGER_MESSAGE_UNMOUNT,
                              &unmount_request,
                              sizeof(unmount_request),
                              static_cast<uint64_t>(590 + attempt),
                              &poll_unmount_header,
                              &poll_unmount_response) ||
                poll_unmount_response.size() != sizeof(stopped_reply)) {
                break;
            }
            std::memcpy(&stopped_reply,
                        poll_unmount_response.data(),
                        sizeof(stopped_reply));
            if (stopped_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED &&
                stopped_reply.status == FASTFS_STATUS_OK) {
                stopped_observed = true;
                break;
            }
            if (stopped_reply.status != FASTFS_STATUS_OK) break;
        }
        CHECK("UNMOUNT 最终推进到 OK+STOPPED",
              stopped_observed &&
              fastfs_manager_mount_reply_is_valid(&stopped_reply) &&
              fastfs_runtime_id_equal(&stopped_reply.mount_id,
                                      &mount_reply.mount_id));

        status_request.request_key = mount_key;
        status_request.mount_id = mount_reply.mount_id;
        fastfs_ipc_frame_header stopped_status_header{};
        std::vector<uint8_t> stopped_status_response;
        const bool stopped_status_sent = transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_STATUS,
            &status_request,
            sizeof(status_request),
            640,
            &stopped_status_header,
            &stopped_status_response);
        fastfs_manager_mount_status_reply stopped_status_reply{};
        if (stopped_status_response.size() == sizeof(stopped_status_reply)) {
            std::memcpy(&stopped_status_reply,
                        stopped_status_response.data(),
                        sizeof(stopped_status_reply));
        }
        CHECK("STATUS 将合法 stopped 快照投影为 Terminal/STOPPED",
              stopped_status_sent &&
              stopped_status_response.size() == sizeof(stopped_status_reply) &&
              fastfs_manager_mount_status_reply_is_valid(&stopped_status_reply) &&
              stopped_status_reply.status == FASTFS_STATUS_OK &&
              stopped_status_reply.record.observation ==
                  FASTFS_MANAGER_MOUNT_OBSERVATION_TERMINAL &&
              stopped_status_reply.record.mount_state == FASTFS_MOUNT_STATE_STOPPED &&
              stopped_status_reply.record.worker_state == 7 /* STOPPED */);

        fastfs_ipc_frame_header remount_header{};
        std::vector<uint8_t> remount_response;
        const bool remount_sent = transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            mount_payload.data(),
            mount_payload.size(),
            641,
            &remount_header,
            &remount_response);
        fastfs_manager_mount_reply remount_reply{};
        if (remount_response.size() == sizeof(remount_reply)) {
            std::memcpy(&remount_reply,
                        remount_response.data(),
                        sizeof(remount_reply));
        }
        CHECK("UNMOUNT 后同 key MOUNT 不重启 Worker",
              remount_sent && remount_response.size() == sizeof(remount_reply) &&
              remount_reply.status == FASTFS_STATUS_OK &&
              remount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED &&
              fastfs_runtime_id_equal(&remount_reply.mount_id,
                                      &mount_reply.mount_id));

        /* 场景 8：第三个挂载注入 claim marker 缺失，验证 READY 但 claim
         * 事实不可用时 fail closed；此对象随后由 Manager stop 清理。 */
        std::vector<uint8_t> third_payload;
        const bool third_built = make_mount_payload(
            std::string(third_source.begin(), third_source.end()),
            std::string(third_mount.begin(), third_mount.end()),
            FASTFS_MOUNT_FLAG_READ_ONLY,
            FASTFS_EXPOSURE_NORMAL_MOUNT,
            FASTFS_FRONTEND_AUTO,
            0xC3,
            0x11,
            &third_payload,
            &third_key);
        fastfs_ipc_frame_header third_header{};
        std::vector<uint8_t> third_response;
        const bool third_sent = third_built && transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            third_payload.data(),
            third_payload.size(),
            810,
            &third_header,
            &third_response);
        if (third_response.size() == sizeof(third_reply)) {
            std::memcpy(&third_reply,
                        third_response.data(),
                        sizeof(third_reply));
        }
        bool third_ready = false;
        for (int attempt = 0; attempt != 60 && third_sent; ++attempt) {
            Sleep(100);
            fastfs_ipc_frame_header third_poll_header{};
            std::vector<uint8_t> third_poll_response;
            if (!transact_raw(manager_pipe,
                              FASTFS_MANAGER_MESSAGE_MOUNT,
                              third_payload.data(),
                              third_payload.size(),
                              static_cast<uint64_t>(820 + attempt),
                              &third_poll_header,
                              &third_poll_response) ||
                third_poll_response.size() != sizeof(third_reply)) {
                break;
            }
            std::memcpy(&third_reply,
                        third_poll_response.data(),
                        sizeof(third_reply));
            if (third_reply.status == FASTFS_STATUS_OK &&
                third_reply.mount_state == FASTFS_MOUNT_STATE_READY) {
                third_ready = true;
                break;
            }
            if (third_reply.status != FASTFS_STATUS_OK) break;
        }
        CHECK("第三个挂载可进入 READY 以注入 claim 失效",
              third_ready);
        if (third_ready) {
            const std::wstring third_claim_path =
                session_root_for(runtime_root, third_reply.mount_id) +
                L"\\manager.claim.v1";
            const bool claim_marker_deleted =
                DeleteFileW(third_claim_path.c_str()) != FALSE;
            CHECK("可在隔离 session 中删除第三个挂载 claim marker",
                  claim_marker_deleted &&
                  GetFileAttributesW(third_claim_path.c_str()) ==
                      INVALID_FILE_ATTRIBUTES);

            fastfs_manager_mount_control_request third_unmount_request;
            fastfs_manager_mount_control_request_init(&third_unmount_request);
            third_unmount_request.request_key = third_key;
            third_unmount_request.mount_id = third_reply.mount_id;
            fastfs_ipc_frame_header third_unmount_header{};
            std::vector<uint8_t> third_unmount_response;
            const bool third_unmount_sent = transact_raw(
                manager_pipe,
                FASTFS_MANAGER_MESSAGE_UNMOUNT,
                &third_unmount_request,
                sizeof(third_unmount_request),
                890,
                &third_unmount_header,
                &third_unmount_response);
            fastfs_manager_mount_reply third_unmount_reply{};
            if (third_unmount_response.size() == sizeof(third_unmount_reply)) {
                std::memcpy(&third_unmount_reply,
                            third_unmount_response.data(),
                            sizeof(third_unmount_reply));
            }
            claim_inactive_verified =
                third_unmount_sent &&
                third_unmount_response.size() == sizeof(third_unmount_reply) &&
                third_unmount_reply.status == FASTFS_STATUS_ACCESS_DENIED &&
                third_unmount_reply.mount_state == FASTFS_MOUNT_STATE_READY;
            CHECK("claim marker 缺失时 UNMOUNT 返回 ACCESS_DENIED 且不发送 STOP",
                  claim_inactive_verified);
        }

        /* 场景 9：第四个挂载用来覆盖 UNMOUNT 与 Manager stop 的交错。
         * 先把 UNMOUNT 提交到 lifecycle queue，再立刻触发 Manager stop；
         * stop_mount_workers 必须等待同一 executor，不得 double join。 */
        std::vector<uint8_t> fourth_payload;
        const bool fourth_built = make_mount_payload(
            std::string(fourth_source.begin(), fourth_source.end()),
            std::string(fourth_mount.begin(), fourth_mount.end()),
            FASTFS_MOUNT_FLAG_READ_ONLY,
            FASTFS_EXPOSURE_NORMAL_MOUNT,
            FASTFS_FRONTEND_AUTO,
            0xD4,
            0x11,
            &fourth_payload,
            &fourth_key);
        fastfs_ipc_frame_header fourth_header{};
        std::vector<uint8_t> fourth_response;
        const bool fourth_sent = fourth_built && transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            fourth_payload.data(),
            fourth_payload.size(),
            910,
            &fourth_header,
            &fourth_response);
        if (fourth_response.size() == sizeof(fourth_reply)) {
            std::memcpy(&fourth_reply,
                        fourth_response.data(),
                        sizeof(fourth_reply));
        }
        bool fourth_ready = false;
        for (int attempt = 0; attempt != 60 && fourth_sent; ++attempt) {
            Sleep(100);
            fastfs_ipc_frame_header fourth_poll_header{};
            std::vector<uint8_t> fourth_poll_response;
            if (!transact_raw(manager_pipe,
                              FASTFS_MANAGER_MESSAGE_MOUNT,
                              fourth_payload.data(),
                              fourth_payload.size(),
                              static_cast<uint64_t>(920 + attempt),
                              &fourth_poll_header,
                              &fourth_poll_response) ||
                fourth_poll_response.size() != sizeof(fourth_reply)) {
                break;
            }
            std::memcpy(&fourth_reply,
                        fourth_poll_response.data(),
                        sizeof(fourth_reply));
            if (fourth_reply.status == FASTFS_STATUS_OK &&
                fourth_reply.mount_state == FASTFS_MOUNT_STATE_READY) {
                fourth_ready = true;
                break;
            }
            if (fourth_reply.status != FASTFS_STATUS_OK) break;
        }
        CHECK("第四个挂载可进入 READY 以覆盖 stop 交错",
              fourth_ready);
        if (fourth_ready) {
            fastfs_manager_mount_control_request fourth_unmount_request;
            fastfs_manager_mount_control_request_init(&fourth_unmount_request);
            fourth_unmount_request.request_key = fourth_key;
            fourth_unmount_request.mount_id = fourth_reply.mount_id;
            fastfs_ipc_frame_header fourth_unmount_header{};
            std::vector<uint8_t> fourth_unmount_response;
            const bool fourth_unmount_sent = transact_raw(
                manager_pipe,
                FASTFS_MANAGER_MESSAGE_UNMOUNT,
                &fourth_unmount_request,
                sizeof(fourth_unmount_request),
                990,
                &fourth_unmount_header,
                &fourth_unmount_response);
            fastfs_manager_mount_reply fourth_unmount_reply{};
            if (fourth_unmount_response.size() == sizeof(fourth_unmount_reply)) {
                std::memcpy(&fourth_unmount_reply,
                            fourth_unmount_response.data(),
                            sizeof(fourth_unmount_reply));
            }
            fourth_unmount_accepted =
                fourth_unmount_sent &&
                fourth_unmount_response.size() == sizeof(fourth_unmount_reply) &&
                fourth_unmount_reply.status == FASTFS_STATUS_OK &&
                (fourth_unmount_reply.mount_state == FASTFS_MOUNT_STATE_DRAINING ||
                 fourth_unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED);
            CHECK("UNMOUNT 入队后并发 Manager stop 仍返回控制应答",
                  fourth_unmount_accepted);
            if (fourth_unmount_accepted) {
                manager_stop_triggered =
                    manager_stop != nullptr && SetEvent(manager_stop) != FALSE;
            }
        }
    }

    if (manager_pipe != nullptr) CloseHandle(manager_pipe);

    /*
     * 场景 7：Manager stop 有界退出，并停止其启动的 Worker；
     * claim marker 随 DELETE_ON_CLOSE 句柄消失，worker.json 保留
     * 最后的 stopped 快照。
     */
    const bool manager_stopped = manager_created &&
        manager_stop != nullptr &&
        (manager_stop_triggered || SetEvent(manager_stop) != FALSE) &&
        wait_exit(&manager_process, 15000, 0);
    CHECK("Manager stop 有界退出并回收 Worker", manager_stopped);

    if (manager_stopped && !fastfs_runtime_id_is_zero(&mount_reply.mount_id)) {
        std::wstring hex;
        hex.reserve(sizeof(fastfs_runtime_id) * 2);
        static constexpr wchar_t digits[] = L"0123456789abcdef";
        for (uint8_t byte : mount_reply.mount_id.bytes) {
            hex.push_back(digits[byte >> 4]);
            hex.push_back(digits[byte & 0x0f]);
        }
        const std::wstring session_root = runtime_root +
            L"\\sessions\\v1-" + hex;
        const std::string worker_json = read_text(session_root +
                                                  L"\\worker.json");
        CHECK("Manager stop 后 worker.json 保留 stopped 快照",
              worker_json.find("\"state\": \"stopped\"") != std::string::npos);
        CHECK("Manager stop 后 claim marker 已释放",
              GetFileAttributesW((session_root + L"\\manager.claim.v1")
                                    .c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND);
    }

    if (manager_stopped && forced_failed &&
        !fastfs_runtime_id_is_zero(&second_reply.mount_id)) {
        std::wstring hex;
        hex.reserve(sizeof(fastfs_runtime_id) * 2);
        static constexpr wchar_t digits[] = L"0123456789abcdef";
        for (uint8_t byte : second_reply.mount_id.bytes) {
            hex.push_back(digits[byte >> 4]);
            hex.push_back(digits[byte & 0x0f]);
        }
        const std::wstring session_root = runtime_root +
            L"\\sessions\\v1-" + hex;
        const std::string worker_json = read_text(session_root +
                                                  L"\\worker.json");
        CHECK("强杀后 session/worker.json 保留现场且不伪造 stopped",
              !worker_json.empty() &&
              worker_json.find("\"state\": \"stopped\"") == std::string::npos);
        CHECK("强杀后 claim marker 已释放",
              GetFileAttributesW((session_root + L"\\manager.claim.v1")
                                    .c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND);
    }

    if (manager_stopped && claim_inactive_verified &&
        !fastfs_runtime_id_is_zero(&third_reply.mount_id)) {
        const std::wstring session_root =
            session_root_for(runtime_root, third_reply.mount_id);
        const std::string worker_json = read_text(session_root +
                                                  L"\\worker.json");
        CHECK("claim 失效对象经 Manager stop 后保留 stopped 快照",
              worker_json.find("\"state\": \"stopped\"") != std::string::npos);
        CHECK("claim 失效对象经 Manager stop 后 claim marker 已释放",
              GetFileAttributesW((session_root + L"\\manager.claim.v1")
                                    .c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND);
    }

    if (manager_stopped && fourth_unmount_accepted &&
        !fastfs_runtime_id_is_zero(&fourth_reply.mount_id)) {
        const std::wstring session_root =
            session_root_for(runtime_root, fourth_reply.mount_id);
        const std::string worker_json = read_text(session_root +
                                                  L"\\worker.json");
        CHECK("UNMOUNT/Manager stop 交错后保留 stopped 快照",
              worker_json.find("\"state\": \"stopped\"") != std::string::npos);
        CHECK("UNMOUNT/Manager stop 交错后 claim marker 已释放",
              GetFileAttributesW((session_root + L"\\manager.claim.v1")
                                    .c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND);
    }

    if (manager_created) {
        if (manager_process.hThread != nullptr) {
            CloseHandle(manager_process.hThread);
        }
        if (manager_process.hProcess != nullptr) {
            CloseHandle(manager_process.hProcess);
        }
    }
    if (manager_stop != nullptr) CloseHandle(manager_stop);

    if (service_process_created) {
        if (service_stop != nullptr) SetEvent(service_stop);
        /* Service 停止只要求有界退出；Worker 已随 Manager 停止。 */
        (void)wait_exit(&service_process, 5000, 0);
        if (service_process.hThread != nullptr) {
            CloseHandle(service_process.hThread);
        }
        if (service_process.hProcess != nullptr) {
            CloseHandle(service_process.hProcess);
        }
    }
    if (service_stop != nullptr) CloseHandle(service_stop);
    if (had_runtime_root) {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                old_runtime_root.c_str());
    } else {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
    }

    std::printf("==== FA05-I02B-6C Manager mount/unmount: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
