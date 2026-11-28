/**
 * FA05-I02B-6C 真实 registry 满载 admission 专项。
 *
 * 测试副本的 Manager registry 容量固定为 4；产品 fastfs-manager 仍为 1024。
 * 本测试启动真实 Service、测试容量 Manager 和 fastfs-mount Worker，证明：
 * 1. 四个活动挂载占满 registry 后，第五个请求有界返回 BUSY，且活动 STATUS 仍在；
 * 2. 一个挂载完成 STOPPED + reclaim 后，下一次 MOUNT 才能淘汰最老终态并重新接纳；
 * 3. 新挂载继续走真实 Worker bootstrap，而不是纯策略或假记录。
 */

#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_protocol.h"
#include "runtime/service/service_protocol.h"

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

HANDLE connect_pipe(const wchar_t *name)
{
    if (name == nullptr) return nullptr;
    for (int attempt = 0; attempt != 240; ++attempt) {
        HANDLE pipe = CreateFileW(name,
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
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(name, 50);
        Sleep(25);
    }
    return nullptr;
}

bool create_child(const std::wstring &path,
                  const std::wstring &event_name,
                  const wchar_t *environment_name,
                  const std::wstring &environment_value,
                  PROCESS_INFORMATION *out)
{
    if (out == nullptr) return false;
    std::memset(out, 0, sizeof(*out));
    const std::wstring command = L"\"" + path +
        L"\" --console --stop-event \"" + event_name + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');

    wchar_t old_buffer[32768] = {};
    const DWORD old_length = GetEnvironmentVariableW(
        environment_name, old_buffer,
        static_cast<DWORD>(sizeof(old_buffer) / sizeof(old_buffer[0])));
    const bool had_value = old_length != 0 &&
                           old_length < sizeof(old_buffer) / sizeof(old_buffer[0]);
    if (SetEnvironmentVariableW(environment_name, environment_value.c_str()) == FALSE) {
        return false;
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    const BOOL created = CreateProcessW(nullptr,
                                        command_line.data(),
                                        nullptr,
                                        nullptr,
                                        FALSE,
                                        CREATE_NO_WINDOW,
                                        nullptr,
                                        module_directory().c_str(),
                                        &startup,
                                        out);
    if (had_value) {
        SetEnvironmentVariableW(environment_name, old_buffer);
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
                                       FALSE, entry.th32ThreadID);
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
    return !threads->empty();
}

void resume_process_threads(std::vector<HANDLE> *threads)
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
    request.source.offset = base;
    request.source.size = source.size();
    request.mount_point.offset = base + source.size();
    request.mount_point.size = mount_point.size();
    fastfs_wire_span_init(&request.upper_path, 0, 0);
    request.frontend = FASTFS_FRONTEND_AUTO;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    try {
        payload->assign(base + source.size() + mount_point.size(), 0);
    } catch (...) {
        return false;
    }
    std::memcpy(payload->data(), &request, sizeof(request));
    std::memcpy(payload->data() + request.source.offset,
                source.data(), source.size());
    std::memcpy(payload->data() + request.mount_point.offset,
                mount_point.data(), mount_point.size());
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
        !fastfs_runtime_id_equal(&request.request_id, &response_header->request_id)) {
        return false;
    }
    response_payload->assign(static_cast<size_t>(response_header->payload_size), 0);
    return read_all(pipe, response_payload->data(), response_payload->size()) &&
           fastfs_ipc_frame_is_valid(
               response_header,
               sizeof(*response_header) + response_payload->size(),
               FASTFS_MANAGER_MAX_PAYLOAD);
}

bool transact_hello(HANDLE pipe)
{
    fastfs_manager_hello hello;
    fastfs_manager_hello_init(&hello);
    hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
    hello.client_instance_id.bytes[0] = 0x6c;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_MANAGER_MESSAGE_HELLO;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = sizeof(hello);
    request.request_id.bytes[0] = 0x71;
    fastfs_ipc_frame_header response{};
    if (!write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, &hello, sizeof(hello)) ||
        !read_all(pipe, &response, sizeof(response)) ||
        response.payload_size != sizeof(fastfs_manager_reply)) return false;
    std::vector<uint8_t> payload(static_cast<size_t>(response.payload_size));
    if (!read_all(pipe, payload.data(), payload.size())) return false;
    fastfs_manager_reply reply{};
    std::memcpy(&reply, payload.data(), sizeof(reply));
    return fastfs_manager_reply_is_valid(&reply) &&
           reply.status == FASTFS_STATUS_OK && reply.registration_valid == 1;
}

struct MountFact final {
    std::vector<uint8_t> payload;
    fastfs_request_key key{};
    fastfs_manager_mount_reply reply{};
};

bool decode_mount(const std::vector<uint8_t> &payload,
                  fastfs_manager_mount_reply *reply)
{
    if (reply == nullptr || payload.size() != sizeof(*reply)) return false;
    std::memcpy(reply, payload.data(), sizeof(*reply));
    return fastfs_manager_mount_reply_is_valid(reply);
}

bool mount_and_wait_ready(HANDLE pipe,
                          const std::wstring &source,
                          const std::wstring &mount_point,
                          uint64_t seed,
                          uint64_t sequence,
                          uint64_t wire_sequence,
                          MountFact *out)
{
    if (out == nullptr) return false;
    out->payload.clear();
    if (!make_mount_payload(std::string(source.begin(), source.end()),
                            std::string(mount_point.begin(), mount_point.end()),
                            seed, sequence, &out->payload, &out->key)) {
        return false;
    }
    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> response;
    if (!transact_raw(pipe,
                      FASTFS_MANAGER_MESSAGE_MOUNT,
                      out->payload.data(), out->payload.size(),
                      wire_sequence, &header, &response) ||
        !decode_mount(response, &out->reply) ||
        out->reply.status != FASTFS_STATUS_OK) return false;
    for (int attempt = 0; attempt != 80; ++attempt) {
        if (out->reply.mount_state == FASTFS_MOUNT_STATE_READY) return true;
        Sleep(250);
        if (!transact_raw(pipe,
                          FASTFS_MANAGER_MESSAGE_MOUNT,
                          out->payload.data(), out->payload.size(),
                          wire_sequence + static_cast<uint64_t>(attempt) + 1,
                          &header, &response) ||
            !decode_mount(response, &out->reply) ||
            out->reply.status != FASTFS_STATUS_OK) return false;
    }
    return false;
}

bool send_control(HANDLE pipe,
                  uint32_t message_type,
                  const MountFact &mount,
                  uint64_t sequence,
                  fastfs_manager_mount_reply *reply)
{
    fastfs_manager_mount_control_request request;
    fastfs_manager_mount_control_request_init(&request);
    request.request_key = mount.key;
    request.mount_id = mount.reply.mount_id;
    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> response;
    return transact_raw(pipe,
                        message_type,
                        &request,
                        sizeof(request),
                        sequence,
                        &header,
                        &response) &&
           decode_mount(response, reply);
}

bool send_status(HANDLE pipe,
                 const MountFact &mount,
                 uint64_t sequence,
                 fastfs_manager_mount_status_reply *reply)
{
    if (reply == nullptr) return false;
    fastfs_manager_mount_control_request request;
    fastfs_manager_mount_control_request_init(&request);
    request.request_key = mount.key;
    request.mount_id = mount.reply.mount_id;
    fastfs_ipc_frame_header header{};
    std::vector<uint8_t> response;
    if (!transact_raw(pipe,
                      FASTFS_MANAGER_MESSAGE_STATUS,
                      &request,
                      sizeof(request),
                      sequence,
                      &header,
                      &response) ||
        response.size() != sizeof(*reply)) return false;
    std::memcpy(reply, response.data(), sizeof(*reply));
    return fastfs_manager_mount_status_reply_is_valid(reply);
}

bool wait_terminal(HANDLE pipe,
                   const MountFact &mount,
                   uint64_t sequence,
                   fastfs_manager_mount_status_reply *out)
{
    fastfs_manager_mount_control_request request;
    fastfs_manager_mount_control_request_init(&request);
    request.request_key = mount.key;
    request.mount_id = mount.reply.mount_id;
    for (int attempt = 0; attempt != 80; ++attempt) {
        fastfs_ipc_frame_header header{};
        std::vector<uint8_t> response;
        if (!transact_raw(pipe,
                          FASTFS_MANAGER_MESSAGE_STATUS,
                          &request,
                          sizeof(request),
                          sequence + static_cast<uint64_t>(attempt),
                          &header,
                          &response) ||
            response.size() != sizeof(*out)) return false;
        std::memcpy(out, response.data(), sizeof(*out));
        if (out->status == FASTFS_STATUS_OK &&
            out->record.observation == FASTFS_MANAGER_MOUNT_OBSERVATION_TERMINAL &&
            (out->record.mount_state == FASTFS_MOUNT_STATE_STOPPED ||
             out->record.mount_state == FASTFS_MOUNT_STATE_FAILED)) {
            return true;
        }
        Sleep(250);
    }
    return false;
}

} // namespace

int main()
{
    std::printf("==== FA05-I02B-6C real registry capacity admission ====\n");
    const std::wstring module_dir = module_directory();
    const std::wstring root = module_dir +
        L"\\test-work\\test_fastfs_manager_capacity-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring program_data = root + L"\\programdata";
    const std::wstring runtime_root = root + L"\\runtime";
    CHECK("隔离容量专项 sandbox 可创建", ensure_directory(root) &&
          ensure_directory(program_data) && ensure_directory(runtime_root));

    std::vector<std::wstring> sources;
    std::vector<std::wstring> mount_points;
    for (int index = 0; index != 5; ++index) {
        const std::wstring suffix = L"\\s" + std::to_wstring(index);
        sources.push_back(root + suffix);
        mount_points.push_back(root + L"\\m" + std::to_wstring(index));
        CHECK("容量专项 source/mount 目录可创建",
              ensure_directory(sources.back()) && ensure_directory(mount_points.back()));
    }

    const std::wstring service_path = module_dir + L"\\plyfs-service.exe";
    const std::wstring manager_path = module_dir + L"\\fastfs-manager-capacity-test.exe";
    const std::wstring service_event = L"Local\\FastFS.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64());
    const std::wstring manager_event = L"Local\\FastFS.Manager.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64());
    HANDLE service_stop = CreateEventW(nullptr, TRUE, FALSE, service_event.c_str());
    HANDLE manager_stop = CreateEventW(nullptr, TRUE, FALSE, manager_event.c_str());
    CHECK("容量专项停止事件可创建", service_stop != nullptr && manager_stop != nullptr);

    PROCESS_INFORMATION service_process{};
    const bool service_created = service_stop != nullptr &&
        create_child(service_path, service_event, L"ProgramData", program_data,
                     &service_process);
    CHECK("容量专项隔离 Service 启动", service_created);
    HANDLE service_pipe = service_created ? connect_pipe(FASTFS_SERVICE_PIPE_NAME) : nullptr;
    CHECK("容量专项 Service pipe 可用", service_pipe != nullptr);
    if (service_pipe != nullptr) CloseHandle(service_pipe);

    PROCESS_INFORMATION manager_process{};
    const bool manager_created = service_created && manager_stop != nullptr &&
        create_child(manager_path, manager_event, L"FASTFS_MANAGER_RUNTIME_ROOT",
                     runtime_root, &manager_process);
    CHECK("容量专项测试 Manager 启动", manager_created);

    fastfs::manager::UserSessionIdentity identity;
    const bool identity_ok = fastfs::manager::capture_current_user_session(&identity) &&
                             identity.is_valid();
    CHECK("容量专项当前 SID/session 可捕获", identity_ok);
    HANDLE manager_pipe = manager_created && identity_ok
        ? connect_pipe(fastfs::manager::manager_pipe_name_for(identity).c_str())
        : nullptr;
    CHECK("容量专项 Manager public pipe 可用", manager_pipe != nullptr);
    CHECK("容量专项 hello registration_valid=1", manager_pipe != nullptr &&
          transact_hello(manager_pipe));

    std::vector<MountFact> active(4);
    if (manager_pipe != nullptr) {
        for (size_t index = 0; index != active.size(); ++index) {
            const bool mounted = mount_and_wait_ready(
                manager_pipe,
                sources[index],
                mount_points[index],
                UINT64_C(0x6000) + index,
                UINT64_C(0x100) + index,
                UINT64_C(1000) + index * 100,
                &active[index]);
            CHECK("真实 Worker bootstrap 到 READY", mounted);
        }

        std::vector<uint8_t> fifth_payload;
        fastfs_request_key fifth_key{};
        const bool fifth_built = make_mount_payload(
            std::string(sources[4].begin(), sources[4].end()),
            std::string(mount_points[4].begin(), mount_points[4].end()),
            UINT64_C(0x6004), UINT64_C(0x104), &fifth_payload, &fifth_key);
        fastfs_ipc_frame_header fifth_header{};
        std::vector<uint8_t> fifth_response;
        fastfs_manager_mount_reply fifth_reply{};
        const bool fifth_sent = fifth_built && transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            fifth_payload.data(), fifth_payload.size(),
            1500, &fifth_header, &fifth_response);
        const bool fifth_decoded = fifth_sent && decode_mount(fifth_response, &fifth_reply);
        CHECK("四个活动记录满载时第五个 MOUNT 有界返回 BUSY",
              fifth_decoded && fifth_reply.status == FASTFS_STATUS_BUSY);

        fastfs_manager_mount_status_reply status_reply{};
        const bool status_sent = send_status(manager_pipe, active[0], 1510, &status_reply);
        CHECK("满载拒绝后既有活动 STATUS 仍为 Running/READY",
              status_sent &&
              status_reply.status == FASTFS_STATUS_OK &&
              status_reply.record.observation == FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING &&
              status_reply.record.mount_state == FASTFS_MOUNT_STATE_READY &&
              status_reply.record.worker_state == 5);

        /* 将第二个真实 Worker 暂停在 DRAINING 受理前后，确保容量策略没有
         * 把“停止中但尚未 reclaim”的记录误当成可淘汰终态。 */
        fastfs_manager_mount_status_reply draining_status{};
        const bool draining_status_sent =
            send_status(manager_pipe, active[1], 1511, &draining_status);
        std::vector<HANDLE> suspended_threads;
        const bool suspended = draining_status_sent &&
            suspend_process_threads(draining_status.record.process_id,
                                    &suspended_threads);
        CHECK("可暂停第二个真实 Worker 以固定 DRAINING 窗口", suspended);

        fastfs_manager_mount_reply draining_unmount_reply{};
        const bool draining_unmount_sent = send_control(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_UNMOUNT,
            active[1],
            1512,
            &draining_unmount_reply);
        CHECK("暂停 Worker 后 UNMOUNT 仍进入 DRAINING",
              draining_unmount_sent &&
              draining_unmount_reply.status == FASTFS_STATUS_OK &&
              draining_unmount_reply.mount_state == FASTFS_MOUNT_STATE_DRAINING);

        fastfs_ipc_frame_header draining_fifth_header{};
        std::vector<uint8_t> draining_fifth_response;
        fastfs_manager_mount_reply draining_fifth_reply{};
        const bool draining_fifth_sent = fifth_built && transact_raw(
            manager_pipe,
            FASTFS_MANAGER_MESSAGE_MOUNT,
            fifth_payload.data(), fifth_payload.size(),
            1513,
            &draining_fifth_header,
            &draining_fifth_response);
        const bool draining_fifth_decoded = draining_fifth_sent &&
            decode_mount(draining_fifth_response, &draining_fifth_reply);
        CHECK("DRAINING 记录占满容量时第五个 MOUNT 仍返回 BUSY",
              draining_fifth_decoded && draining_fifth_reply.status == FASTFS_STATUS_BUSY);
        resume_process_threads(&suspended_threads);

        fastfs_manager_mount_reply unmount_reply{};
        const bool unmount_sent = send_control(
            manager_pipe, FASTFS_MANAGER_MESSAGE_UNMOUNT, active[0], 1520, &unmount_reply);
        CHECK("满载中的最老活动挂载可受理 UNMOUNT",
              unmount_sent && unmount_reply.status == FASTFS_STATUS_OK &&
              (unmount_reply.mount_state == FASTFS_MOUNT_STATE_DRAINING ||
               unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED));

        fastfs_manager_mount_status_reply draining_terminal_status{};
        const bool draining_terminal = draining_unmount_sent &&
            wait_terminal(manager_pipe, active[1], 1525, &draining_terminal_status);
        CHECK("DRAINING Worker 恢复后完成 terminal/reclaim",
              draining_terminal &&
              (draining_terminal_status.record.mount_state == FASTFS_MOUNT_STATE_STOPPED ||
               draining_terminal_status.record.mount_state == FASTFS_MOUNT_STATE_FAILED));

        fastfs_manager_mount_status_reply terminal_status{};
        const bool terminal = unmount_sent &&
            wait_terminal(manager_pipe, active[0], 1530, &terminal_status);
        CHECK("最老挂载完成 STOPPED/terminal 并可回收",
              terminal && terminal_status.record.mount_state == FASTFS_MOUNT_STATE_STOPPED);

        MountFact fifth;
        const bool admitted_after_reclaim = mount_and_wait_ready(
            manager_pipe,
            sources[4],
            mount_points[4],
            UINT64_C(0x6004), UINT64_C(0x104), 1600, &fifth);
        CHECK("终态 reclaim 后新 MOUNT 淘汰最老记录并进入 READY",
              admitted_after_reclaim);
        if (admitted_after_reclaim) active.push_back(std::move(fifth));
    }

    if (manager_pipe != nullptr) CloseHandle(manager_pipe);
    const bool manager_stopped = manager_created && manager_stop != nullptr &&
        SetEvent(manager_stop) != FALSE && wait_exit(&manager_process, 20000, 0);
    CHECK("容量专项 Manager 停止并回收剩余真实 Worker", manager_stopped);
    if (service_created && service_stop != nullptr) SetEvent(service_stop);
    const bool service_stopped = !service_created ||
        wait_exit(&service_process, 10000, 0);
    CHECK("容量专项 Service 有界停止", service_stopped);

    if (manager_process.hThread != nullptr) CloseHandle(manager_process.hThread);
    if (manager_process.hProcess != nullptr) CloseHandle(manager_process.hProcess);
    if (service_process.hThread != nullptr) CloseHandle(service_process.hThread);
    if (service_process.hProcess != nullptr) CloseHandle(service_process.hProcess);
    if (manager_stop != nullptr) CloseHandle(manager_stop);
    if (service_stop != nullptr) CloseHandle(service_stop);

    std::printf("RESULT=%s (%d/%d)\n",
                g_failures == 0 ? "FASTFS_MANAGER_CAPACITY_PASSED" : "FAILED",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
