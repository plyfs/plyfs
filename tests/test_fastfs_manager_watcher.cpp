/**
 * FA05-I02B-4/6E-P0.2/P0.4/P0.5 Manager per-session reconnect watcher 专项。
 *
 * 测试只使用构建树下隔离 runtime 根和当前用户进程身份。它验证 Manager 只为
 * Inspector 判定为 Running 的 session 创建 watcher，客户端断开后 private pipe
 * 可以重建，停止时所有 watcher 有界退出；descriptor-enabled session 在 immutable
 * artifact 无法重开时只保留事实、不创建 watcher；Dead/Terminal/Orphaned/Untrusted/
 * reparse session 也只保留事实；持久化旧 Service epoch 只作为候选，必须在最终 STATUS
 * 切换到当前 epoch 后才能建立 claim。测试在 registration-unavailable 场景不启动 Service，
 * 在后续 Service 可用场景仅启动构建树 console Service；不安装 SCM、不打开 source，也不触碰
 * 真实缓存或文件数据热路径；已有有效 claim 遇合法 reconnect proof 时只验证冲突保留，
 * 不测试 owner 接管。
 */

#include "runtime/manager/manager_host.h"
#include "runtime/manager/manager_session_claim.h"
#include "runtime/worker/worker_session.h"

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
    std::fflush(stdout);                                                  \
} while (0)

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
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

bool write_all(HANDLE file, const void *data, size_t size)
{
    if (file == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) {
        return false;
    }
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (WriteFile(file, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool write_text(const std::wstring &path, const std::string &text)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const bool ok = write_all(file, text.data(), text.size()) &&
                    FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

std::string read_text(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING,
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
    DWORD received = 0;
    const bool ok = result.empty() ||
        (ReadFile(file, result.data(), static_cast<DWORD>(result.size()),
                  &received, nullptr) != FALSE &&
         received == result.size());
    CloseHandle(file);
    return ok ? result : std::string();
}

bool replace_number(std::string *json,
                    const char *key,
                    const char *replacement)
{
    if (json == nullptr || key == nullptr || replacement == nullptr) return false;
    const std::string prefix = std::string("\"") + key + "\": ";
    const size_t begin = json->find(prefix);
    if (begin == std::string::npos) return false;
    size_t value_begin = begin + prefix.size();
    size_t value_end = value_begin;
    while (value_end < json->size() &&
           (*json)[value_end] >= '0' && (*json)[value_end] <= '9') {
        ++value_end;
    }
    if (value_begin == value_end) return false;
    json->replace(value_begin, value_end - value_begin, replacement);
    return true;
}

bool replace_string(std::string *json,
                    const char *key,
                    const std::string &replacement)
{
    if (json == nullptr || key == nullptr) return false;
    const std::string prefix = std::string("\"") + key + "\": \"";
    const size_t begin = json->find(prefix);
    if (begin == std::string::npos) return false;
    const size_t value_begin = begin + prefix.size();
    const size_t value_end = json->find('"', value_begin);
    if (value_end == std::string::npos) return false;
    json->replace(value_begin, value_end - value_begin, replacement);
    return true;
}

std::string hex_bytes(uint8_t seed, size_t count)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(count * 2);
    for (size_t index = 0; index != count; ++index) {
        const uint8_t value = static_cast<uint8_t>(seed + index);
        result.push_back(digits[value >> 4]);
        result.push_back(digits[value & 0x0f]);
    }
    return result;
}

bool make_descriptor_session_without_artifact(
    const fastfs::worker::WorkerSessionPaths &paths)
{
    std::string json = read_text(paths.worker_state_path);
    if (json.empty()) return false;
    bool ok = true;
    ok = ok && replace_number(&json, "view_id_valid", "1");
    ok = ok && replace_string(&json, "view_id", hex_bytes(7, 16));
    ok = ok && replace_number(&json, "generation_id_valid", "1");
    ok = ok && replace_string(&json, "generation_id", hex_bytes(27, 16));
    ok = ok && replace_number(&json, "descriptor_valid", "1");
    ok = ok && replace_number(&json, "descriptor_schema_version", "1");
    ok = ok && replace_number(&json, "provenance_schema_version", "1");
    ok = ok && replace_number(&json, "source_generation", "1");
    ok = ok && replace_string(&json, "descriptor_view_id", hex_bytes(7, 16));
    ok = ok && replace_string(&json, "descriptor_generation_id", hex_bytes(27, 16));
    ok = ok && replace_string(&json, "snapshot_id", hex_bytes(47, 16));
    ok = ok && replace_string(&json, "source_digest", hex_bytes(67, 32));
    ok = ok && replace_string(&json, "backend_digest", hex_bytes(99, 32));
    ok = ok && replace_string(&json, "layer_digest", hex_bytes(131, 32));
    ok = ok && replace_string(&json, "policy_digest", hex_bytes(163, 32));
    ok = ok && replace_string(&json, "manifest_digest", hex_bytes(195, 32));
    ok = ok && replace_string(&json, "artifact_digest", hex_bytes(227, 32));
    ok = ok && replace_number(&json, "entry_count", "1");
    ok = ok && replace_number(&json, "payload_size", "1");
    return ok && write_text(paths.worker_state_path, json);
}

bool create_junction(const std::wstring &link, const std::wstring &target)
{
    std::wstring command = L"cmd.exe /c mklink /J \"" + link + L"\" \"" +
                           target + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                       &process) == FALSE) return false;
    WaitForSingleObject(process.hProcess, 10000);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    const DWORD attributes = GetFileAttributesW(link.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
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

bool create_child(const std::wstring &path,
                  const std::wstring &event_name,
                  PROCESS_INFORMATION *out)
{
    if (out == nullptr) return false;
    std::memset(out, 0, sizeof(*out));
    const std::wstring command = L"\"" + path +
        L"\" --console --stop-event \"" + event_name + L"\"";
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
                          nullptr,
                          &startup,
                          out) != FALSE;
}

bool create_session(const fastfs_mount_id &mount_id,
                    const fastfs_worker_id &worker_id,
                    const std::wstring &pipe_name,
                    uint32_t state,
                    bool registration_valid,
                    uint64_t service_epoch,
                    fastfs::worker::WorkerSessionPaths *out_paths)
{
    if (out_paths == nullptr) return false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    return fastfs::worker::resolve_worker_session_paths(
               mount_id, out_paths, &status, &error) &&
           fastfs::worker::ensure_worker_session_paths(
               *out_paths, &status, &error) &&
           fastfs::worker::write_worker_session_state(
               *out_paths, mount_id, worker_id, pipe_name, state,
               FASTFS_WORKER_PHASE_FRONTEND, FASTFS_STATUS_OK,
               registration_valid, service_epoch, &error);
}

HANDLE connect_pipe_once(const std::wstring &name)
{
    return CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                       nullptr, OPEN_EXISTING,
                       SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                       nullptr);
}

HANDLE connect_pipe_retry(const std::wstring &name, DWORD timeout_ms)
{
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    for (;;) {
        HANDLE pipe = connect_pipe_once(name);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY) {
            return INVALID_HANDLE_VALUE;
        }
        if (GetTickCount64() >= deadline) return INVALID_HANDLE_VALUE;
        if (detail == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 25);
        Sleep(10);
    }
}

bool pipe_write_all(HANDLE pipe, const void *data, size_t size)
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

bool pipe_read_all(HANDLE pipe, void *data, size_t size)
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

bool read_frame(HANDLE pipe,
                fastfs_ipc_frame_header *header,
                std::vector<uint8_t> *payload)
{
    if (header == nullptr || payload == nullptr ||
        !pipe_read_all(pipe, header, sizeof(*header)) ||
        header->payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT ||
        !fastfs_ipc_frame_is_valid(
            header,
            sizeof(*header) + header->payload_size,
            FASTFS_IPC_MAX_PAYLOAD_DEFAULT)) return false;
    try {
        payload->assign(static_cast<size_t>(header->payload_size), 0);
    } catch (...) {
        return false;
    }
    return pipe_read_all(pipe, payload->data(), payload->size());
}

bool send_frame(HANDLE pipe,
                uint32_t message_type,
                uint32_t flags,
                const fastfs_runtime_id &request_id,
                const void *payload,
                size_t payload_size)
{
    if ((payload == nullptr && payload_size != 0) ||
        payload_size > FASTFS_IPC_MAX_PAYLOAD_DEFAULT) return false;
    fastfs_ipc_frame_header header;
    fastfs_ipc_frame_header_init(&header);
    header.message_type = message_type;
    header.flags = flags;
    header.payload_size = payload_size;
    header.request_id = request_id;
    return pipe_write_all(pipe, &header, sizeof(header)) &&
           pipe_write_all(pipe, payload, payload_size);
}

uint64_t current_process_creation_time()
{
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (GetProcessTimes(GetCurrentProcess(), &creation, &exit_time,
                        &kernel_time, &user_time) == FALSE) return 0;
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    return value.QuadPart;
}

bool fake_successful_reconnect(const std::wstring &pipe_name,
                               const fastfs_mount_id &mount_id,
                               const fastfs_worker_id &worker_id,
                               uint64_t process_creation_time,
                               uint64_t service_epoch,
                               HANDLE *out_pipe)
{
    if (out_pipe == nullptr) return false;
    *out_pipe = INVALID_HANDLE_VALUE;
    HANDLE pipe = connect_pipe_retry(pipe_name, 3000);
    if (pipe == INVALID_HANDLE_VALUE) return false;

    fastfs_runtime_id request_id;
    make_id(&request_id, 41);
    fastfs_worker_reconnect_hello hello;
    fastfs_worker_reconnect_hello_init(&hello);
    hello.mount_id = mount_id;
    hello.worker_id = worker_id;
    hello.process_creation_time = process_creation_time;
    make_id(&hello.nonce, 61);
    if (!send_frame(pipe,
                    FASTFS_WORKER_MESSAGE_RECONNECT_HELLO,
                    FASTFS_IPC_FRAME_FLAG_REQUEST,
                    request_id,
                    &hello,
                    sizeof(hello))) {
        CloseHandle(pipe);
        return false;
    }
    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> payload;
    fastfs_worker_reconnect_challenge challenge;
    if (!read_frame(pipe, &header, &payload) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_CHALLENGE ||
        (header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        payload.size() != sizeof(challenge)) {
        CloseHandle(pipe);
        return false;
    }
    std::memcpy(&challenge, payload.data(), sizeof(challenge));
    if (!fastfs_worker_reconnect_challenge_is_valid(&challenge) ||
        challenge.status != FASTFS_STATUS_OK ||
        !fastfs_runtime_id_equal(&challenge.mount_id, &mount_id) ||
        !fastfs_runtime_id_equal(&challenge.worker_id, &worker_id) ||
        !fastfs_runtime_id_equal(&challenge.nonce, &hello.nonce)) {
        CloseHandle(pipe);
        return false;
    }
    fastfs_worker_reconnect_complete complete;
    fastfs_worker_reconnect_complete_init(&complete);
    complete.mount_id = mount_id;
    complete.worker_id = worker_id;
    complete.nonce = hello.nonce;
    complete.challenge = challenge.challenge;
    fastfs_runtime_id complete_request_id;
    make_id(&complete_request_id, 81);
    if (!send_frame(pipe,
                    FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE,
                    FASTFS_IPC_FRAME_FLAG_REQUEST,
                    complete_request_id,
                    &complete,
                    sizeof(complete)) ||
        !read_frame(pipe, &header, &payload) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT_COMPLETE ||
        (header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        payload.size() != sizeof(challenge)) {
        CloseHandle(pipe);
        return false;
    }

    fastfs_worker_status first;
    fastfs_worker_status_init(&first);
    first.state = FASTFS_WORKER_STATE_REGISTERING;
    first.phase = FASTFS_WORKER_PHASE_SERVICE;
    first.status = FASTFS_STATUS_OK;
    first.worker_id = worker_id;
    first.process_id = GetCurrentProcessId();
    first.process_creation_time = process_creation_time;
    if (!send_frame(pipe,
                    FASTFS_WORKER_MESSAGE_STATUS,
                    FASTFS_IPC_FRAME_FLAG_RESPONSE,
                    request_id,
                    &first,
                    sizeof(first)) ||
        !read_frame(pipe, &header, &payload) ||
        header.message_type != FASTFS_WORKER_MESSAGE_RECONNECT ||
        (header.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) == 0 ||
        !payload.empty()) {
        CloseHandle(pipe);
        return false;
    }
    fastfs_worker_status registering;
    fastfs_worker_status_init(&registering);
    registering.state = FASTFS_WORKER_STATE_REGISTERING;
    registering.phase = FASTFS_WORKER_PHASE_SERVICE;
    registering.status = FASTFS_STATUS_OK;
    registering.worker_id = worker_id;
    registering.process_id = GetCurrentProcessId();
    registering.process_creation_time = process_creation_time;
    if (!send_frame(pipe,
                    FASTFS_WORKER_MESSAGE_STATUS,
                    FASTFS_IPC_FRAME_FLAG_RESPONSE,
                    header.request_id,
                    &registering,
                    sizeof(registering))) {
        CloseHandle(pipe);
        return false;
    }
    fastfs_worker_status ready;
    fastfs_worker_status_init(&ready);
    ready.state = FASTFS_WORKER_STATE_READY;
    ready.phase = FASTFS_WORKER_PHASE_SERVICE;
    ready.status = FASTFS_STATUS_OK;
    ready.worker_id = worker_id;
    ready.service_epoch = service_epoch;
    make_id(&ready.registration_token, 101);
    ready.registration_valid = 1;
    ready.ready = 1;
    ready.process_id = GetCurrentProcessId();
    ready.process_creation_time = process_creation_time;
    if (!send_frame(pipe,
                    FASTFS_WORKER_MESSAGE_STATUS,
                    FASTFS_IPC_FRAME_FLAG_RESPONSE,
                    header.request_id,
                    &ready,
                    sizeof(ready))) {
        CloseHandle(pipe);
        return false;
    }
    *out_pipe = pipe;
    return true;
}

bool wait_for_file(const std::wstring &path, DWORD timeout_ms)
{
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    while (GetTickCount64() < deadline) {
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
        Sleep(10);
    }
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool wait_for_claim_epoch(const std::wstring &path,
                          uint64_t service_epoch,
                          DWORD timeout_ms)
{
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    while (GetTickCount64() < deadline) {
        fastfs::manager::ManagerSessionClaimRecord record;
        fastfs_status_t status = FASTFS_STATUS_INTERNAL;
        std::string error;
        if (fastfs::manager::read_manager_session_claim(
                path, &record, &status, &error) &&
            record.service_epoch == service_epoch) return true;
        Sleep(10);
    }
    return false;
}

bool claim_record_equal(
    const fastfs::manager::ManagerSessionClaimRecord &left,
    const fastfs::manager::ManagerSessionClaimRecord &right)
{
    return left.schema_version == right.schema_version &&
           fastfs_runtime_id_equal(&left.manager_id, &right.manager_id) &&
           left.manager_process_id == right.manager_process_id &&
           left.manager_process_creation_time ==
               right.manager_process_creation_time &&
           left.user_sid == right.user_sid &&
           left.session_id == right.session_id &&
           fastfs_runtime_id_equal(&left.mount_id, &right.mount_id) &&
           fastfs_runtime_id_equal(&left.worker_id, &right.worker_id) &&
           left.worker_process_id == right.worker_process_id &&
           left.worker_process_creation_time ==
               right.worker_process_creation_time &&
           left.service_epoch == right.service_epoch &&
           fastfs_runtime_id_equal(&left.lease_id, &right.lease_id);
}

} // namespace

int main()
{
    std::printf("==== FA05-I02B-6E-P0.5 existing claim marker conflict ====\n");
    wchar_t module[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, module, static_cast<DWORD>(sizeof(module) / sizeof(module[0])));
    const std::wstring executable(module, length);
    const size_t slash = executable.find_last_of(L"\\/");
    const std::wstring module_dir = slash == std::wstring::npos
        ? std::wstring() : executable.substr(0, slash);
    const std::wstring root = module_dir + L"\\test-work\\fa05-manager-watcher-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    CHECK("隔离 Manager watcher runtime 根可创建", ensure_directory(root));
    ScopedEnvironment runtime_root(L"FASTFS_MANAGER_RUNTIME_ROOT", root);
    CHECK("watcher 使用构建树隔离 runtime 根", runtime_root.changed());

    /* 6E-P0.4：用不存在的隔离 Service pipe 验证注册失败不会触发恢复动作。
     * 该场景使用独立 runtime 根，避免与后续 Service 可用的 watcher 场景混合。 */
    const std::wstring unavailable_root = root + L"\\registration-unavailable";
    CHECK("registration unavailable 隔离 runtime 根可创建",
          ensure_directory(unavailable_root));
    {
        ScopedEnvironment unavailable_runtime(
            L"FASTFS_MANAGER_RUNTIME_ROOT", unavailable_root);
        CHECK("registration unavailable 使用独立 runtime 根",
              unavailable_runtime.changed());

        fastfs_mount_id unavailable_mount;
        fastfs_worker_id unavailable_worker;
        make_id(&unavailable_mount, 241);
        make_id(&unavailable_worker, 251);
        const std::wstring unavailable_pipe =
            L"\\\\.\\pipe\\fastfs-mount-registration-unavailable-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
        fastfs::worker::WorkerSessionPaths unavailable_paths;
        CHECK("Service 不可用时 Running session 事实可创建",
              create_session(unavailable_mount, unavailable_worker,
                             unavailable_pipe, FASTFS_WORKER_STATE_READY,
                             false, 0, &unavailable_paths));
        const std::wstring unavailable_claim_path =
            fastfs::manager::manager_session_claim_path(
                unavailable_paths.session_root);
        const std::wstring unavailable_service_pipe =
            L"\\\\.\\pipe\\fastfs-service-unavailable-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
        fastfs::manager::ManagerHost unavailable_host(
            unavailable_service_pipe);
        const bool unavailable_started = unavailable_host.start();
        CHECK("Service registration 不可用时 Manager 仍可启动只读事实面",
              unavailable_started && !unavailable_host.registration().valid &&
                  unavailable_host.registration().service_epoch == 0 &&
                  unavailable_host.mount_records().size() == 1);
        CHECK("Service registration 不可用时为零 watcher、零 claim 且现场保留",
              unavailable_host.reconnect_watcher_count() == 0 &&
                  connect_pipe_once(unavailable_pipe) == INVALID_HANDLE_VALUE &&
                  GetFileAttributesW(unavailable_claim_path.c_str()) ==
                      INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(unavailable_paths.worker_state_path.c_str()) !=
                      INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(unavailable_paths.session_root.c_str()) !=
                      INVALID_FILE_ATTRIBUTES);
        unavailable_host.stop();
        CHECK("停止后 registration unavailable 仍无 claim 且 watcher 已回收",
              unavailable_host.reconnect_watcher_count() == 0 &&
                  GetFileAttributesW(unavailable_claim_path.c_str()) ==
                      INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(unavailable_paths.worker_state_path.c_str()) !=
                      INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(unavailable_paths.session_root.c_str()) !=
                      INVALID_FILE_ATTRIBUTES);
    }

    const std::wstring program_data = root + L"\\programdata";
    CHECK("隔离 console Service ProgramData 根可创建",
          ensure_directory(program_data));
    ScopedEnvironment service_program_data(L"ProgramData", program_data);
    CHECK("console Service 使用隔离 ProgramData 根",
          service_program_data.changed());
    const std::wstring service_event = L"Local\\FastFS.Test.Watcher." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    HANDLE service_stop = CreateEventW(nullptr, TRUE, FALSE,
                                       service_event.c_str());
    CHECK("隔离 console Service 停止事件可创建", service_stop != nullptr);
    const std::wstring service_path = module_dir + L"\\plyfs-service.exe";
    PROCESS_INFORMATION service_process{};
    const bool service_created = service_stop != nullptr &&
        create_child(service_path, service_event, &service_process);
    CHECK("隔离 console Service 可启动", service_created);
    HANDLE service_pipe = service_created
        ? connect_pipe_retry(FASTFS_SERVICE_PIPE_NAME, 3000)
        : INVALID_HANDLE_VALUE;
    CHECK("watcher 测试的 Service registration pipe 可用",
          service_pipe != INVALID_HANDLE_VALUE);
    if (service_pipe != INVALID_HANDLE_VALUE) CloseHandle(service_pipe);

    fastfs_manager_id epoch_probe_id;
    make_id(&epoch_probe_id, 241);
    fastfs::manager::ManagerRegistrationLease epoch_probe;
    fastfs_status_t epoch_probe_status = FASTFS_STATUS_INTERNAL;
    std::string epoch_probe_error;
    CHECK("可从 console Service 获取当前 registration epoch",
          fastfs::manager::register_manager_with_service(
              FASTFS_SERVICE_PIPE_NAME,
              epoch_probe_id,
              3000,
              &epoch_probe,
              &epoch_probe_status,
              &epoch_probe_error) &&
          epoch_probe.valid && epoch_probe.service_epoch != 0);
    const uint64_t service_epoch = epoch_probe.service_epoch;

    fastfs::manager::UserSessionIdentity identity;
    CHECK("可捕获当前用户 SID/session",
          fastfs::manager::capture_current_user_session(&identity) &&
          identity.is_valid());

    fastfs_mount_id running_mount;
    fastfs_worker_id running_worker;
    make_id(&running_mount, 11);
    make_id(&running_worker, 41);
    const std::wstring running_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-running-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    fastfs::worker::WorkerSessionPaths running_paths;
    CHECK("持久化旧 Service epoch 的 Running session 可创建",
          create_session(running_mount, running_worker, running_pipe,
                         FASTFS_WORKER_STATE_READY, true, service_epoch + 1,
                         &running_paths));

    fastfs_mount_id conflict_mount;
    fastfs_worker_id conflict_worker;
    make_id(&conflict_mount, 71);
    make_id(&conflict_worker, 81);
    const std::wstring conflict_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-claim-conflict-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    fastfs::worker::WorkerSessionPaths conflict_paths;
    CHECK("预存 claim 冲突 session 测试事实可创建",
          create_session(conflict_mount, conflict_worker, conflict_pipe,
                         FASTFS_WORKER_STATE_READY, true, service_epoch,
                         &conflict_paths));
    fastfs_manager_id conflict_manager;
    make_id(&conflict_manager, 91);
    fastfs::manager::ManagerSessionClaim conflict_owner;
    fastfs_status_t conflict_claim_status = FASTFS_STATUS_INTERNAL;
    std::string conflict_claim_error;
    CHECK("预先持有有效外部 claim marker",
          conflict_owner.acquire(
              conflict_paths.session_root, identity, conflict_manager,
              conflict_mount, conflict_worker, GetCurrentProcessId(),
              current_process_creation_time(), service_epoch,
              &conflict_claim_status, &conflict_claim_error) &&
          conflict_claim_status == FASTFS_STATUS_OK && conflict_owner.active());
    const std::wstring conflict_claim_path =
        fastfs::manager::manager_session_claim_path(
            conflict_paths.session_root);
    const std::string conflict_marker_before =
        read_text(conflict_claim_path);
    const DWORD conflict_attributes_before =
        GetFileAttributesW(conflict_claim_path.c_str());
    const fastfs::manager::ManagerSessionClaimRecord conflict_record_before =
        conflict_owner.record();
    CHECK("预存 claim marker 的完整字节和属性可读取",
          !conflict_marker_before.empty() &&
          conflict_attributes_before != INVALID_FILE_ATTRIBUTES &&
          (conflict_attributes_before & FILE_ATTRIBUTE_HIDDEN) != 0 &&
          (conflict_attributes_before & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
          (conflict_attributes_before & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
          conflict_record_before.is_valid());

    fastfs_mount_id descriptor_mount;
    fastfs_worker_id descriptor_worker;
    make_id(&descriptor_mount, 171);
    make_id(&descriptor_worker, 201);
    const std::wstring descriptor_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-descriptor-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    fastfs::worker::WorkerSessionPaths descriptor_paths;
    CHECK("descriptor-enabled session 测试事实可创建",
          create_session(descriptor_mount, descriptor_worker, descriptor_pipe,
                         FASTFS_WORKER_STATE_READY, true, service_epoch,
                         &descriptor_paths));
    CHECK("descriptor-enabled session 缺少 artifact 时仍可保留现场",
          make_descriptor_session_without_artifact(descriptor_paths));

    fastfs_mount_id mismatch_mount;
    fastfs_worker_id mismatch_worker;
    make_id(&mismatch_mount, 131);
    make_id(&mismatch_worker, 161);
    const std::wstring mismatch_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-mismatch-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    fastfs::worker::WorkerSessionPaths mismatch_paths;
    CHECK("初始 epoch 匹配的 mismatch session 测试事实可创建",
          create_session(mismatch_mount, mismatch_worker, mismatch_pipe,
                         FASTFS_WORKER_STATE_READY, true, service_epoch,
                         &mismatch_paths));

    fastfs_mount_id dead_mount;
    fastfs_worker_id dead_worker;
    make_id(&dead_mount, 61);
    make_id(&dead_worker, 91);
    const std::wstring dead_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-dead-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    fastfs::worker::WorkerSessionPaths dead_paths;
    CHECK("Dead session 测试事实可创建",
          create_session(dead_mount, dead_worker, dead_pipe,
                         FASTFS_WORKER_STATE_READY, true, 102,
                         &dead_paths));
    std::string dead_json = read_text(dead_paths.worker_state_path);
    CHECK("Dead session PID 可改为不存在的进程",
          replace_number(&dead_json, "process_id", "4294967295") &&
          write_text(dead_paths.worker_state_path, dead_json));

    fastfs_mount_id terminal_mount;
    fastfs_worker_id terminal_worker;
    make_id(&terminal_mount, 111);
    make_id(&terminal_worker, 141);
    const std::wstring terminal_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-terminal-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    fastfs::worker::WorkerSessionPaths terminal_paths;
    CHECK("Terminal session 测试事实可创建",
          create_session(terminal_mount, terminal_worker, terminal_pipe,
                         FASTFS_WORKER_STATE_STOPPED, false, 0,
                         &terminal_paths));

    fastfs_mount_id orphan_mount;
    fastfs_worker_id orphan_worker;
    make_id(&orphan_mount, 161);
    make_id(&orphan_worker, 191);
    const std::wstring orphan_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-orphan-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    fastfs::worker::WorkerSessionPaths orphan_paths;
    CHECK("Orphan session 测试事实可创建",
          create_session(orphan_mount, orphan_worker, orphan_pipe,
                         FASTFS_WORKER_STATE_READY, true, 103,
                         &orphan_paths));
    std::string orphan_json = read_text(orphan_paths.worker_state_path);
    const std::string other_sid = identity.user_sid_text == L"S-1-5-18"
        ? "S-1-5-19" : "S-1-5-18";
    CHECK("Orphan session SID 可改为其他用户事实",
          replace_string(&orphan_json, "user_sid", other_sid) &&
          write_text(orphan_paths.worker_state_path, orphan_json));

    fastfs_mount_id untrusted_mount;
    fastfs_worker_id untrusted_worker;
    make_id(&untrusted_mount, 211);
    make_id(&untrusted_worker, 231);
    fastfs::worker::WorkerSessionPaths untrusted_paths;
    CHECK("Untrusted session 目录可创建",
          fastfs::worker::resolve_worker_session_paths(
              untrusted_mount, &untrusted_paths, nullptr, nullptr) &&
          fastfs::worker::ensure_worker_session_paths(
              untrusted_paths, nullptr, nullptr) &&
          write_text(untrusted_paths.worker_state_path, "{}"));
    const std::wstring untrusted_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-untrusted-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());

    const std::wstring outside = root + L"\\outside-sentinel";
    const std::wstring reparse_mount_name =
        L"v1-a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
    const std::wstring reparse_path =
        root + L"\\sessions\\" + reparse_mount_name;
    const std::wstring reparse_pipe =
        L"\\\\.\\pipe\\fastfs-mount-watcher-reparse-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const bool reparse_ready = ensure_directory(outside) &&
        create_junction(reparse_path, outside);

    fastfs::manager::ManagerHost host;
    const bool host_started = host.start();
    const uint64_t current_service_epoch = host.registration().service_epoch;
    CHECK("Manager 启动并接入 per-session watcher",
          host_started && host.registration().valid &&
          current_service_epoch == service_epoch &&
          host.reconnect_watcher_count() == 3);

    CHECK("缺少 immutable artifact 的 descriptor session 不启动 watcher",
          connect_pipe_once(descriptor_pipe) == INVALID_HANDLE_VALUE);

    HANDLE mismatch_proof_pipe = INVALID_HANDLE_VALUE;
    const std::wstring mismatch_claim_path =
        fastfs::manager::manager_session_claim_path(mismatch_paths.session_root);
    const bool mismatch_proof_ok = fake_successful_reconnect(
        mismatch_pipe,
        mismatch_mount,
        mismatch_worker,
        current_process_creation_time(),
        current_service_epoch + 1,
        &mismatch_proof_pipe);
    CHECK("最终旧 Service epoch 完成握手但不建立 claim",
          mismatch_proof_ok &&
          GetFileAttributesW(mismatch_claim_path.c_str()) == INVALID_FILE_ATTRIBUTES);
    if (mismatch_proof_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(mismatch_proof_pipe);
        mismatch_proof_pipe = INVALID_HANDLE_VALUE;
    }

    HANDLE first = connect_pipe_retry(running_pipe, 2000);
    CHECK("持久化旧 Service epoch 仍可创建并连接 watcher",
          first != INVALID_HANDLE_VALUE);
    if (first != INVALID_HANDLE_VALUE) CloseHandle(first);

    HANDLE second = connect_pipe_retry(running_pipe, 2000);
    CHECK("客户端提前关闭后 watcher 可释放并重建 private pipe",
          second != INVALID_HANDLE_VALUE);
    if (second != INVALID_HANDLE_VALUE) CloseHandle(second);

    HANDLE proof_pipe = INVALID_HANDLE_VALUE;
    const bool proof_client_ok = fake_successful_reconnect(
        running_pipe,
        running_mount,
        running_worker,
        current_process_creation_time(),
        current_service_epoch,
        &proof_pipe);
    const std::wstring running_claim_path =
        fastfs::manager::manager_session_claim_path(running_paths.session_root);
    CHECK("完成 peer/challenge/Ready proof 后 watcher 获取 claim",
          proof_client_ok && wait_for_file(running_claim_path, 2000));
    fastfs::manager::ManagerSessionClaimRecord running_claim;
    fastfs_status_t running_claim_status = FASTFS_STATUS_INTERNAL;
    std::string running_claim_error;
    CHECK("claim 绑定 reconnect 后的 Worker 和 Service epoch",
          fastfs::manager::read_manager_session_claim(
              running_claim_path,
              &running_claim,
              &running_claim_status,
              &running_claim_error) &&
          running_claim_status == FASTFS_STATUS_OK &&
          fastfs_runtime_id_equal(&running_claim.mount_id, &running_mount) &&
          fastfs_runtime_id_equal(&running_claim.worker_id, &running_worker) &&
          running_claim.worker_process_id == GetCurrentProcessId() &&
          running_claim.service_epoch == current_service_epoch);

    if (proof_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(proof_pipe);
        proof_pipe = INVALID_HANDLE_VALUE;
    }
    HANDLE rotated_proof_pipe = INVALID_HANDLE_VALUE;
    const bool rotated_proof_ok = fake_successful_reconnect(
        running_pipe,
        running_mount,
        running_worker,
        current_process_creation_time(),
        current_service_epoch,
        &rotated_proof_pipe);
    CHECK("同一 Service epoch 的重连可继续复用 claim",
          rotated_proof_ok &&
          wait_for_claim_epoch(running_claim_path, current_service_epoch, 2000));
    if (rotated_proof_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(rotated_proof_pipe);
        rotated_proof_pipe = INVALID_HANDLE_VALUE;
    }

    const fastfs::manager::ManagerSessionClaimRecord claim_before_failure =
        running_claim;
    HANDLE failed_epoch_pipe = INVALID_HANDLE_VALUE;
    const bool failed_epoch_ok = fake_successful_reconnect(
        running_pipe,
        running_mount,
        running_worker,
        current_process_creation_time(),
        current_service_epoch + 1,
        &failed_epoch_pipe);
    fastfs::manager::ManagerSessionClaimRecord claim_after_failure;
    fastfs_status_t claim_after_failure_status = FASTFS_STATUS_INTERNAL;
    std::string claim_after_failure_error;
    CHECK("已有 claim 遇错误最终 epoch 时保持完整不变",
          failed_epoch_ok &&
          fastfs::manager::read_manager_session_claim(
              running_claim_path,
              &claim_after_failure,
              &claim_after_failure_status,
              &claim_after_failure_error) &&
          claim_after_failure_status == FASTFS_STATUS_OK &&
          claim_record_equal(claim_before_failure, claim_after_failure) &&
          GetFileAttributesW(running_paths.worker_state_path.c_str()) !=
              INVALID_FILE_ATTRIBUTES);
    if (failed_epoch_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(failed_epoch_pipe);
        failed_epoch_pipe = INVALID_HANDLE_VALUE;
    }

    HANDLE conflict_proof_pipe = INVALID_HANDLE_VALUE;
    const bool conflict_proof_ok = fake_successful_reconnect(
        conflict_pipe,
        conflict_mount,
        conflict_worker,
        current_process_creation_time(),
        current_service_epoch,
        &conflict_proof_pipe);
    if (conflict_proof_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(conflict_proof_pipe);
        conflict_proof_pipe = INVALID_HANDLE_VALUE;
    }
    HANDLE conflict_retry_pipe = INVALID_HANDLE_VALUE;
    const bool conflict_retry_ready = conflict_proof_ok &&
        ((conflict_retry_pipe = connect_pipe_retry(conflict_pipe, 2000)) !=
         INVALID_HANDLE_VALUE);
    fastfs::manager::ManagerSessionClaimRecord conflict_record_after;
    fastfs_status_t conflict_after_status = FASTFS_STATUS_INTERNAL;
    std::string conflict_after_error;
    const std::string conflict_marker_after =
        read_text(conflict_claim_path);
    const DWORD conflict_attributes_after =
        GetFileAttributesW(conflict_claim_path.c_str());
    CHECK("合法 reconnect proof 遇已有 claim 时 fail-closed 且 marker 完整不变",
          conflict_proof_ok && conflict_retry_ready && conflict_owner.active() &&
          fastfs::manager::read_manager_session_claim(
              conflict_claim_path, &conflict_record_after,
              &conflict_after_status, &conflict_after_error) &&
          conflict_after_status == FASTFS_STATUS_OK &&
          conflict_marker_after == conflict_marker_before &&
          conflict_attributes_after == conflict_attributes_before &&
          claim_record_equal(conflict_record_before, conflict_record_after) &&
          GetFileAttributesW(conflict_paths.worker_state_path.c_str()) !=
              INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesW(conflict_paths.session_root.c_str()) !=
              INVALID_FILE_ATTRIBUTES);
    if (conflict_retry_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(conflict_retry_pipe);
        conflict_retry_pipe = INVALID_HANDLE_VALUE;
    }

    CHECK("Dead session 不启动 reconnect watcher",
          connect_pipe_once(dead_pipe) == INVALID_HANDLE_VALUE);
    CHECK("Terminal session 不启动 reconnect watcher",
          connect_pipe_once(terminal_pipe) == INVALID_HANDLE_VALUE);
    CHECK("Orphaned session 不启动 reconnect watcher",
          connect_pipe_once(orphan_pipe) == INVALID_HANDLE_VALUE);
    CHECK("Untrusted session 不启动 reconnect watcher",
          connect_pipe_once(untrusted_pipe) == INVALID_HANDLE_VALUE);
    if (reparse_ready) {
        CHECK("reparse session 不启动 watcher 且不跟随外部 sentinel",
              connect_pipe_once(reparse_pipe) == INVALID_HANDLE_VALUE &&
              GetFileAttributesW(outside.c_str()) != INVALID_FILE_ATTRIBUTES &&
              GetFileAttributesW(reparse_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    }

    const ULONGLONG stop_begin = GetTickCount64();
    host.stop();
    if (rotated_proof_pipe != INVALID_HANDLE_VALUE) CloseHandle(rotated_proof_pipe);
    if (proof_pipe != INVALID_HANDLE_VALUE) CloseHandle(proof_pipe);
    const ULONGLONG stop_elapsed = GetTickCount64() - stop_begin;
    CHECK("Manager stop 有界取消并 join 所有 watcher",
          stop_elapsed <= 2000 && host.reconnect_watcher_count() == 0);
    CHECK("Manager stop 释放 session claim lease",
          GetFileAttributesW(running_claim_path.c_str()) == INVALID_FILE_ATTRIBUTES);
    CHECK("Manager stop 不释放外部 claim marker",
          conflict_owner.active() &&
          GetFileAttributesW(conflict_claim_path.c_str()) !=
              INVALID_FILE_ATTRIBUTES &&
          read_text(conflict_claim_path) == conflict_marker_before &&
          GetFileAttributesW(conflict_paths.worker_state_path.c_str()) !=
              INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesW(conflict_paths.session_root.c_str()) !=
              INVALID_FILE_ATTRIBUTES);
    conflict_owner.release();
    CHECK("只有外部 claim lease 释放后 marker 才消失",
          !conflict_owner.active() &&
          GetFileAttributesW(conflict_claim_path.c_str()) ==
              INVALID_FILE_ATTRIBUTES);

    if (service_stop != nullptr) SetEvent(service_stop);
    const bool service_stopped = service_created &&
        service_process.hProcess != nullptr &&
        WaitForSingleObject(service_process.hProcess, 5000) == WAIT_OBJECT_0;
    CHECK("隔离 console Service 有界停止", service_stopped);
    if (service_created) {
        CloseHandle(service_process.hThread);
        CloseHandle(service_process.hProcess);
    }
    if (service_stop != nullptr) CloseHandle(service_stop);

    if (reparse_ready) {
        RemoveDirectoryW(reparse_path.c_str());
    } else {
        std::printf("  SKIP: 当前环境不能创建 watcher reparse session junction\n");
    }

    std::printf("==== FA05-I02B-6E-P0.5 existing claim marker conflict: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
