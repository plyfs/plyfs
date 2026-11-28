/**
 * FA05-I02A/I02B Worker session、worker.json 原子事实和身份检查专项。
 *
 * 该测试只验证 session 身份事实；退出路径使用同 Token 的受控测试子进程，
 * 不启动 Service/生产 Worker，也不执行恢复或 orphan 清理。
 */

#include "runtime/worker/worker_session_inspector.h"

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
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

void make_digest(fastfs_object_digest *out, uint8_t seed)
{
    std::memset(out, 0, sizeof(*out));
    out->struct_size = (uint32_t)sizeof(*out);
    out->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    out->algorithm = FASTFS_DIGEST_SHA256;
    out->length = 32;
    for (size_t index = 0; index != 32; ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

void make_descriptor_ref(fastfs_worker_descriptor_ref *out, uint8_t seed)
{
    fastfs_worker_descriptor_ref_init(out);
    make_id(&out->view_id, static_cast<uint8_t>(seed + 3));
    make_id(&out->generation_id, static_cast<uint8_t>(seed + 4));
    make_id(&out->snapshot_id, seed);
    make_digest(&out->source_digest, static_cast<uint8_t>(seed + 1));
    make_digest(&out->backend_digest, static_cast<uint8_t>(seed + 2));
    make_digest(&out->layer_digest, static_cast<uint8_t>(seed + 5));
    make_digest(&out->policy_digest, static_cast<uint8_t>(seed + 6));
    make_digest(&out->manifest_digest, static_cast<uint8_t>(seed + 7));
    make_digest(&out->artifact_digest, static_cast<uint8_t>(seed + 8));
    out->source_generation = 77;
    out->entry_count = 4;
    out->payload_size = 512;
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

bool read_all(HANDLE file, void *data, size_t size)
{
    if (file == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) {
        return false;
    }
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (ReadFile(file, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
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
    const bool ok = result.empty() || read_all(file, result.data(), result.size());
    CloseHandle(file);
    return ok ? result : std::string();
}

bool write_text(const std::wstring &path, const std::string &text)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const bool ok = write_all(file, text.data(), text.size()) &&
                    FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

bool replace_json_number(std::string *json,
                         const char *key,
                         const std::string &replacement)
{
    if (json == nullptr || key == nullptr || replacement.empty()) return false;
    const std::string prefix = std::string("\"") + key + "\": ";
    const size_t begin = json->find(prefix);
    if (begin == std::string::npos) return false;
    size_t value_begin = begin + prefix.size();
    size_t value_end = value_begin;
    while (value_end < json->size() &&
           (*json)[value_end] >= '0' && (*json)[value_end] <= '9') {
        ++value_end;
    }
    if (value_end == value_begin) return false;
    json->replace(value_begin, value_end - value_begin, replacement);
    return true;
}

bool create_junction(const std::wstring &link, const std::wstring &target)
{
    if (link.empty() || target.empty() ||
        GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return false;
    }
    std::wstring command = L"cmd.exe /c mklink /J \"" + link + L"\" \"" +
                           target + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                       &process) == FALSE) {
        return false;
    }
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

class ChildWorkerProcess final {
public:
    ChildWorkerProcess() = default;
    ChildWorkerProcess(const ChildWorkerProcess &) = delete;
    ChildWorkerProcess &operator=(const ChildWorkerProcess &) = delete;

    ~ChildWorkerProcess() { stop(); }

    bool start(const std::wstring &executable)
    {
        const std::wstring suffix = L"-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
        const std::wstring ready_name =
            L"Local\\fa10-worker-session-ready" + suffix;
        const std::wstring release_name =
            L"Local\\fa10-worker-session-release" + suffix;
        ready_event_ = CreateEventW(nullptr, TRUE, FALSE, ready_name.c_str());
        release_event_ = CreateEventW(nullptr, TRUE, FALSE, release_name.c_str());
        if (ready_event_ == nullptr || release_event_ == nullptr) return false;

        std::wstring command = L"\"" + executable + L"\" --hold \"" +
                               ready_name + L"\" \"" + release_name + L"\"";
        std::vector<wchar_t> command_line(command.begin(), command.end());
        command_line.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (CreateProcessW(executable.c_str(), command_line.data(), nullptr,
                           nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                           &startup, &process) == FALSE) {
            return false;
        }
        process_ = process.hProcess;
        thread_ = process.hThread;
        process_id_ = process.dwProcessId;

        FILETIME creation{};
        FILETIME exit{};
        FILETIME kernel{};
        FILETIME user{};
        if (GetProcessTimes(process_, &creation, &exit, &kernel, &user) == FALSE) {
            return false;
        }
        creation_time_ = (static_cast<uint64_t>(creation.dwHighDateTime) << 32) |
                         creation.dwLowDateTime;
        if (WaitForSingleObject(ready_event_, 10000) != WAIT_OBJECT_0) {
            return false;
        }
        CloseHandle(thread_);
        thread_ = nullptr;
        return process_id_ != 0 && creation_time_ != 0;
    }

    bool release_and_wait()
    {
        if (release_event_ == nullptr || process_ == nullptr ||
            SetEvent(release_event_) == FALSE) {
            return false;
        }
        return WaitForSingleObject(process_, 10000) == WAIT_OBJECT_0;
    }

    DWORD process_id() const noexcept { return process_id_; }
    uint64_t creation_time() const noexcept { return creation_time_; }

private:
    void stop() noexcept
    {
        if (release_event_ != nullptr) SetEvent(release_event_);
        if (process_ != nullptr) {
            if (WaitForSingleObject(process_, 5000) != WAIT_OBJECT_0) {
                TerminateProcess(process_, ERROR_CANCELLED);
                WaitForSingleObject(process_, 5000);
            }
        }
        if (thread_ != nullptr) CloseHandle(thread_);
        if (process_ != nullptr) CloseHandle(process_);
        if (ready_event_ != nullptr) CloseHandle(ready_event_);
        if (release_event_ != nullptr) CloseHandle(release_event_);
        thread_ = nullptr;
        process_ = nullptr;
        ready_event_ = nullptr;
        release_event_ = nullptr;
    }

    HANDLE process_ = nullptr;
    HANDLE thread_ = nullptr;
    HANDLE ready_event_ = nullptr;
    HANDLE release_event_ = nullptr;
    DWORD process_id_ = 0;
    uint64_t creation_time_ = 0;
};

} // namespace

int main(int argc, char **argv)
{
    if (argc == 4 && std::strcmp(argv[1], "--hold") == 0) {
        HANDLE ready_event = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE release_event = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        if (ready_event == nullptr || release_event == nullptr) {
            if (ready_event != nullptr) CloseHandle(ready_event);
            if (release_event != nullptr) CloseHandle(release_event);
            return 2;
        }
        const bool signaled = SetEvent(ready_event) != FALSE;
        const DWORD wait = signaled
            ? WaitForSingleObject(release_event, 30000) : WAIT_FAILED;
        CloseHandle(ready_event);
        CloseHandle(release_event);
        return wait == WAIT_OBJECT_0 ? 0 : 3;
    }

    std::printf("==== FA05-I02A Worker session ====" "\n");
    wchar_t module[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, module, static_cast<DWORD>(sizeof(module) / sizeof(module[0])));
    const std::wstring executable(module, length);
    const size_t slash = executable.find_last_of(L"\\/");
    const std::wstring module_dir = slash == std::wstring::npos
        ? std::wstring() : executable.substr(0, slash);
    const std::wstring root = module_dir + L"\\test-work\\fa05-worker-session-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    CHECK("隔离 session 测试根目录可创建", ensure_directory(root));
    ScopedEnvironment runtime_root(L"FASTFS_MANAGER_RUNTIME_ROOT", root);
    CHECK("测试使用构建树隔离 runtime 根", runtime_root.changed());

    fastfs_mount_id mount_id;
    fastfs_worker_id worker_id;
    make_id(&mount_id, 11);
    make_id(&worker_id, 42);

    fastfs::worker::WorkerSessionPaths paths;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    CHECK("mount_id 可解析为版本化 session 路径",
          fastfs::worker::resolve_worker_session_paths(
              mount_id, &paths, &status, &error) &&
          status == FASTFS_STATUS_OK && paths.is_valid() &&
          paths.session_root.find(L"\\v1-") != std::wstring::npos &&
          paths.worker_state_path.size() >= 12 &&
          paths.worker_state_path.compare(
              paths.worker_state_path.size() - 12, 12, L"\\worker.json") == 0);
    const std::wstring service_runtime_root = root + L"\\service-runtime";
    fastfs::worker::WorkerSessionPaths service_paths;
    CHECK("Service-owned Worker 可显式解析独立机器级 runtime root",
          fastfs::worker::resolve_worker_session_paths(
              service_runtime_root, mount_id, &service_paths, &status, &error) &&
          status == FASTFS_STATUS_OK &&
          service_paths.runtime_root == service_runtime_root &&
          service_paths.session_root.find(service_runtime_root + L"\\sessions\\v1-") ==
              0 &&
          service_paths.session_root != paths.session_root);
    fastfs::worker::WorkerSessionPaths escaped_service_paths;
    CHECK("显式 runtime root 含父目录跳转时拒绝解析",
          !fastfs::worker::resolve_worker_session_paths(
              service_runtime_root + L"\\..\\escape",
              mount_id,
              &escaped_service_paths,
              &status,
              &error) &&
          status == FASTFS_STATUS_INVALID_DATA);
    CHECK("Worker session 根目录首次创建",
          fastfs::worker::ensure_worker_session_paths(
              paths, &status, &error) && status == FASTFS_STATUS_OK);

    fastfs_worker_status incomplete_status;
    fastfs_worker_status_init(&incomplete_status);
    incomplete_status.state = FASTFS_WORKER_STATE_READY;
    incomplete_status.phase = FASTFS_WORKER_PHASE_FRONTEND;
    incomplete_status.worker_id = worker_id;
    incomplete_status.view_id_valid = 1;
    incomplete_status.generation_id_valid = 1;
    make_id(&incomplete_status.view_id, 101);
    make_id(&incomplete_status.generation_id, 131);
    CHECK("STATUS 有 ID pair 但缺 descriptor reference 时拒绝",
          !fastfs_worker_status_is_valid(&incomplete_status));

    CHECK("初始 worker.json 原子发布",
          fastfs::worker::write_worker_session_state(
              paths, mount_id, worker_id,
              L"\\\\.\\pipe\\fastfs-mount-test",
              FASTFS_WORKER_STATE_REGISTERING,
              FASTFS_WORKER_PHASE_SERVICE,
              FASTFS_STATUS_OK,
              false,
              0,
              &error));
    const std::string registering = read_text(paths.worker_state_path);
    CHECK("worker.json 记录独立 mount/worker 身份和进程事实",
          registering.find("\"mount_id\"") != std::string::npos &&
          registering.find("\"worker_id\"") != std::string::npos &&
          registering.find("\"process_id\":") != std::string::npos &&
          registering.find("\"process_creation_time\":") != std::string::npos &&
          registering.find("\"user_sid\": \"S-") != std::string::npos &&
          registering.find("\"state\": \"registering\"") != std::string::npos);
    CHECK("worker.json 不写 registration token 且明确 view/generation 缺失",
          registering.find("registration_token") == std::string::npos &&
          registering.find("\"view_id_valid\": 0") != std::string::npos &&
          registering.find("\"generation_id_valid\": 0") != std::string::npos &&
          GetFileAttributesW((paths.worker_state_path + L".tmp").c_str()) ==
              INVALID_FILE_ATTRIBUTES);

    fastfs::worker::WorkerViewIdentity view_identity{};
    make_id(&view_identity.view_id, 101);
    make_id(&view_identity.generation_id, 131);
    make_descriptor_ref(&view_identity.descriptor, 161);
    view_identity.descriptor.view_id = view_identity.view_id;
    view_identity.descriptor.generation_id = view_identity.generation_id;
    view_identity.valid = true;
    incomplete_status.descriptor = view_identity.descriptor;
    CHECK("STATUS 补齐完整 descriptor reference 后可验证",
          fastfs_worker_status_is_valid(&incomplete_status));
    auto mismatched_status = incomplete_status;
    mismatched_status.descriptor.source_digest.bytes[32] = 0x01;
    CHECK("STATUS provenance 摘要尾部越界字节时拒绝",
          !fastfs_worker_status_is_valid(&mismatched_status));
    auto mismatched_view = view_identity;
    make_id(&mismatched_view.descriptor.view_id, 201);
    CHECK("worker.json 拒绝 descriptor 与外层 view 不一致",
          !fastfs::worker::write_worker_session_state(
              paths, mount_id, worker_id,
              L"\\\\.\\pipe\\fastfs-mount-test",
              FASTFS_WORKER_STATE_READY,
              FASTFS_WORKER_PHASE_FRONTEND,
              FASTFS_STATUS_OK,
              true,
              77,
              &mismatched_view,
              &error));
    CHECK("Ready 状态要求非零 service epoch 并原子替换",
          fastfs::worker::write_worker_session_state(
              paths, mount_id, worker_id,
              L"\\\\.\\pipe\\fastfs-mount-test",
              FASTFS_WORKER_STATE_READY,
              FASTFS_WORKER_PHASE_FRONTEND,
              FASTFS_STATUS_OK,
              true,
              77,
              &view_identity,
              &error));
    const std::string ready = read_text(paths.worker_state_path);
    CHECK("worker.json Ready 事实可读且不落盘 token",
          ready.find("\"state\": \"ready\"") != std::string::npos &&
          ready.find("\"registration_valid\": 1") != std::string::npos &&
          ready.find("\"service_epoch\": 77") != std::string::npos &&
          ready.find("\"view_id_valid\": 1") != std::string::npos &&
          ready.find("\"generation_id_valid\": 1") != std::string::npos &&
          ready.find("\"descriptor_schema_version\": 1") != std::string::npos &&
          ready.find("\"provenance_schema_version\": 1") != std::string::npos &&
          ready.find("\"source_generation\": 77") != std::string::npos &&
          ready.find("\"source_digest\": \"\",") == std::string::npos &&
          ready.find("\"backend_digest\": \"\",") == std::string::npos &&
          ready.find("\"layer_digest\": \"\",") == std::string::npos &&
          ready.find("\"policy_digest\": \"\",") == std::string::npos &&
          ready.find("registration_token") == std::string::npos);

    fastfs::worker::WorkerSessionSnapshot snapshot;
    const bool snapshot_read = fastfs::worker::read_worker_session_state(
        paths, mount_id, &snapshot, &status, &error);
    if (!snapshot_read) {
        std::printf("  worker.json read status=%u error=%s\n",
                    static_cast<unsigned>(status), error.c_str());
    }
    CHECK("worker.json 可有界读取并还原所有身份字段",
          snapshot_read &&
          status == FASTFS_STATUS_OK &&
          snapshot.process_id == GetCurrentProcessId() &&
          snapshot.process_creation_time != 0 &&
          snapshot.user_sid.rfind("S-", 0) == 0 &&
          snapshot.session_id != static_cast<DWORD>(-1) &&
          !snapshot.executable_path.empty() &&
          snapshot.executable_file_id != 0 &&
          snapshot.state == FASTFS_WORKER_STATE_READY &&
           snapshot.view_id_valid && snapshot.generation_id_valid &&
           fastfs_runtime_id_equal(&snapshot.view_id, &view_identity.view_id) &&
           fastfs_runtime_id_equal(&snapshot.generation_id,
                                   &view_identity.generation_id) &&
           fastfs_worker_descriptor_ref_equal(&snapshot.descriptor,
                                              &view_identity.descriptor));

    fastfs::worker::WorkerSessionInspection inspection;
    CHECK("当前 Worker 进程创建时间/Token/SID/EXE 身份可匹配",
          fastfs::worker::inspect_worker_session(
              paths, mount_id, snapshot.user_sid, snapshot.session_id,
              &inspection, &status, &error) &&
          status == FASTFS_STATUS_OK &&
          inspection.process_identity_match &&
          inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Running);
    CHECK("期望用户 SID 不匹配时保守标记 Orphaned",
          fastfs::worker::inspect_worker_session(
              paths, mount_id, "S-1-0-0", snapshot.session_id,
              &inspection, &status, &error) &&
          inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Orphaned &&
          !inspection.process_identity_match);

    std::string missing_process = ready;
    CHECK("不存在的 PID 事实仍可识别为 Dead",
          replace_json_number(&missing_process, "process_id", "4294967295") &&
          write_text(paths.worker_state_path, missing_process) &&
          fastfs::worker::inspect_worker_session(
              paths, mount_id, snapshot.user_sid, snapshot.session_id,
              &inspection, &status, &error) &&
          inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Dead);
    CHECK("缺失 PID 分支后恢复真实 Worker 事实",
          fastfs::worker::write_worker_session_state(
              paths, mount_id, worker_id,
              L"\\\\.\\pipe\\fastfs-mount-test",
              FASTFS_WORKER_STATE_READY,
              FASTFS_WORKER_PHASE_FRONTEND,
              FASTFS_STATUS_OK,
              true,
              77,
              &view_identity,
              &error));

    ChildWorkerProcess child_worker;
    const bool child_started = child_worker.start(executable);
    CHECK("真实测试 Worker 子进程启动并完成 Ready 握手", child_started);
    std::string child_ready = ready;
    const bool child_session_written = child_started &&
        replace_json_number(&child_ready, "process_id",
                            std::to_string(child_worker.process_id())) &&
        replace_json_number(&child_ready, "process_creation_time",
                            std::to_string(child_worker.creation_time())) &&
        write_text(paths.worker_state_path, child_ready);
    CHECK("worker.json 绑定真实子进程 PID 和创建时间",
          child_session_written);
    CHECK("同 Token 的真实运行子进程被识别为 Running",
          child_session_written &&
          fastfs::worker::inspect_worker_session(
              paths, mount_id, snapshot.user_sid, snapshot.session_id,
              &inspection, &status, &error) &&
          status == FASTFS_STATUS_OK && inspection.process_identity_match &&
          inspection.snapshot.process_id == child_worker.process_id() &&
          inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Running);
    std::string mismatched_child_creation = child_ready;
    const bool child_creation_mutated = child_session_written &&
        replace_json_number(&mismatched_child_creation,
                            "process_creation_time", "1") &&
        write_text(paths.worker_state_path, mismatched_child_creation);
    CHECK("真实存活子进程 PID 相同但创建时间不符时拒绝为 Orphaned",
          child_creation_mutated &&
          fastfs::worker::inspect_worker_session(
              paths, mount_id, snapshot.user_sid, snapshot.session_id,
              &inspection, &status, &error) &&
          inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Orphaned &&
          !inspection.process_identity_match);
    CHECK("恢复真实子进程创建时间后身份重新匹配",
          child_session_written &&
          write_text(paths.worker_state_path, child_ready) &&
          fastfs::worker::inspect_worker_session(
              paths, mount_id, snapshot.user_sid, snapshot.session_id,
              &inspection, &status, &error) &&
          inspection.process_identity_match &&
          inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Running);
    const bool child_exited = child_started && child_worker.release_and_wait();
    CHECK("测试 Worker 子进程收到释放信号并真实退出", child_exited);
    CHECK("Ready 快照对应的真实退出进程被识别为 Dead",
          child_exited &&
          fastfs::worker::inspect_worker_session(
              paths, mount_id, snapshot.user_sid, snapshot.session_id,
              &inspection, &status, &error) &&
          status == FASTFS_STATUS_OK &&
          inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Dead);
    const bool stopped_state_written =
        fastfs::worker::write_worker_session_state(
            paths, mount_id, worker_id,
            L"\\\\.\\pipe\\fastfs-mount-test",
            FASTFS_WORKER_STATE_STOPPED,
            FASTFS_WORKER_PHASE_CONTROL,
            FASTFS_STATUS_OK,
            false,
            0,
            &view_identity,
            &error);
    std::string stopped_child = read_text(paths.worker_state_path);
    const bool stopped_child_identity_written = stopped_state_written &&
        replace_json_number(&stopped_child, "process_id",
                            std::to_string(child_worker.process_id())) &&
        replace_json_number(&stopped_child, "process_creation_time",
                            std::to_string(child_worker.creation_time())) &&
        write_text(paths.worker_state_path, stopped_child);
    CHECK("真实退出进程的干净 STOPPED 快照分类为 Terminal",
          stopped_child_identity_written &&
          fastfs::worker::inspect_worker_session(
              paths, mount_id, snapshot.user_sid, snapshot.session_id,
              &inspection, &status, &error) &&
          status == FASTFS_STATUS_OK &&
          inspection.disposition ==
              fastfs::worker::WorkerSessionDisposition::Terminal);
    CHECK("恢复真实 Worker 事实后仍可再次匹配",
          fastfs::worker::write_worker_session_state(
              paths, mount_id, worker_id,
              L"\\\\.\\pipe\\fastfs-mount-test",
              FASTFS_WORKER_STATE_READY,
              FASTFS_WORKER_PHASE_FRONTEND,
              FASTFS_STATUS_OK,
              true,
              77,
              &error));

    CHECK("子进程生命周期测试后恢复父 Worker 事实",
          fastfs::worker::write_worker_session_state(
              paths, mount_id, worker_id,
              L"\\\\.\\pipe\\fastfs-mount-test",
              FASTFS_WORKER_STATE_READY,
              FASTFS_WORKER_PHASE_FRONTEND,
              FASTFS_STATUS_OK,
              true,
              77,
              &error));

    fastfs_worker_id colliding_worker = mount_id;
    CHECK("worker session 拒绝把 mount_id 当作 Worker ID",
          !fastfs::worker::write_worker_session_state(
              paths, mount_id, colliding_worker,
              L"\\\\.\\pipe\\fastfs-mount-test",
              FASTFS_WORKER_STATE_REGISTERING,
              FASTFS_WORKER_PHASE_SERVICE,
              FASTFS_STATUS_OK,
              false,
              0,
              &error) &&
          error.find("invalid") != std::string::npos);

    const std::wstring outside = root + L"\\outside-sentinel.txt";
    CHECK("reparse sentinel 目标文件可生成",
          write_text(outside, "outside-sentinel"));
    const DWORD symlink_flags = 0x2; /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */
    DeleteFileW(paths.worker_state_path.c_str());
    const BOOL linked = CreateSymbolicLinkW(
        paths.worker_state_path.c_str(), outside.c_str(), symlink_flags);
    if (linked != FALSE) {
        CHECK("worker.json 外部 reparse sentinel 被保守拒绝",
              !fastfs::worker::inspect_worker_session(
                  paths, mount_id, snapshot.user_sid, snapshot.session_id,
                  &inspection, &status, &error) &&
              inspection.disposition ==
                  fastfs::worker::WorkerSessionDisposition::Untrusted &&
              read_text(outside) == "outside-sentinel");
        DeleteFileW(paths.worker_state_path.c_str());
        CHECK("reparse sentinel 移除后可恢复 worker.json",
              fastfs::worker::write_worker_session_state(
                  paths, mount_id, worker_id,
                  L"\\\\.\\pipe\\fastfs-mount-test",
                  FASTFS_WORKER_STATE_READY,
                  FASTFS_WORKER_PHASE_FRONTEND,
                  FASTFS_STATUS_OK,
                  true,
                  77,
                  &error));
    } else {
        const DWORD link_error = GetLastError();
        std::printf("  SKIP: 当前环境不能创建 unprivileged reparse sentinel err=%lu\n",
                    static_cast<unsigned long>(link_error));
        const std::wstring outside_dir = root + L"\\outside-session";
        const bool junction_ready = ensure_directory(outside_dir) &&
            RemoveDirectoryW(paths.session_root.c_str()) != FALSE &&
            create_junction(paths.session_root, outside_dir);
        if (junction_ready) {
            CHECK("session 根外部 junction 被保守拒绝且不触碰 sentinel",
                  !fastfs::worker::inspect_worker_session(
                      paths, mount_id, snapshot.user_sid, snapshot.session_id,
                      &inspection, &status, &error) &&
                  inspection.disposition ==
                      fastfs::worker::WorkerSessionDisposition::Untrusted &&
                  GetFileAttributesW(outside_dir.c_str()) != INVALID_FILE_ATTRIBUTES);
            RemoveDirectoryW(paths.session_root.c_str());
            CHECK("junction 移除后恢复普通 session 根和 worker.json",
                  ensure_directory(paths.session_root) &&
                  fastfs::worker::write_worker_session_state(
                      paths, mount_id, worker_id,
                      L"\\\\.\\pipe\\fastfs-mount-test",
                      FASTFS_WORKER_STATE_READY,
                      FASTFS_WORKER_PHASE_FRONTEND,
                      FASTFS_STATUS_OK,
                      true,
                      77,
                      &error));
        } else {
            CHECK("reparse sentinel 创建失败后恢复 worker.json",
                  fastfs::worker::write_worker_session_state(
                      paths, mount_id, worker_id,
                      L"\\\\.\\pipe\\fastfs-mount-test",
                      FASTFS_WORKER_STATE_READY,
                      FASTFS_WORKER_PHASE_FRONTEND,
                      FASTFS_STATUS_OK,
                      true,
                      77,
                      &error));
        }
    }

    fastfs::worker::WorkerSessionPaths same_paths;
    CHECK("同一 mount_id 第二次未经恢复创建被拒绝",
          fastfs::worker::resolve_worker_session_paths(
              mount_id, &same_paths, &status, &error) &&
          !fastfs::worker::ensure_worker_session_paths(
              same_paths, &status, &error) &&
          status == FASTFS_STATUS_ALREADY_EXISTS);

    fastfs_mount_id zero_mount;
    fastfs_runtime_id_init(&zero_mount);
    CHECK("零 mount_id 被拒绝且不创建路径",
          !fastfs::worker::resolve_worker_session_paths(
              zero_mount, &same_paths, &status, &error) &&
          status == FASTFS_STATUS_INVALID_ARGUMENT);

    const std::wstring blocked = root + L"\\blocked";
    const char marker[] = "file";
    HANDLE blocked_file = CreateFileW(blocked.c_str(), GENERIC_WRITE, 0,
                                      nullptr, CREATE_NEW,
                                      FILE_ATTRIBUTE_NORMAL, nullptr);
    const bool blocked_created = blocked_file != INVALID_HANDLE_VALUE &&
        write_all(blocked_file, marker, sizeof(marker) - 1);
    if (blocked_file != INVALID_HANDLE_VALUE) CloseHandle(blocked_file);
    CHECK("runtime 根被普通文件占用时拒绝 session 创建",
          blocked_created &&
          SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                  blocked.c_str()) != FALSE &&
          fastfs::worker::resolve_worker_session_paths(
              mount_id, &same_paths, &status, &error) &&
          !fastfs::worker::ensure_worker_session_paths(
              same_paths, &status, &error));

    std::printf("==== FA05-I02A Worker session: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
