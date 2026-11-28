/**
 * FA03B/FA10A Manager/Worker registration、Store reservation 和 builder lease wire 专项。
 *
 * 测试只启动构建树中的 --console 子进程，使用隔离 ProgramData 和 Local 事件；
 * 不安装 SCM 服务、不做跨用户提权、不加载 Backend/Frontend/decoder。
 */

#include "runtime/service/service_protocol.h"
#include "runtime/service/service_generation_authority.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"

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

std::wstring environment_value(const wchar_t *name, bool *present)
{
    if (present != nullptr) *present = false;
    wchar_t buffer[32768] = {};
    if (name == nullptr) return {};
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
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool write_all(HANDLE handle, const void *data, size_t size)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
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
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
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

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index < sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

HANDLE connect_pipe(const wchar_t *pipe_name, DWORD security_flags)
{
    if (pipe_name == nullptr) return nullptr;
    for (int attempt = 0; attempt != 200; ++attempt) {
        HANDLE pipe = CreateFileW(
            pipe_name,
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
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe_name, 50);
        Sleep(25);
    }
    return nullptr;
}

bool pipe_already_exists(const wchar_t *pipe_name)
{
    HANDLE pipe = connect_pipe(
        pipe_name, SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION);
    if (pipe == nullptr) {
        const DWORD error = GetLastError();
        return error != ERROR_FILE_NOT_FOUND && error != ERROR_ACCESS_DENIED;
    }
    CloseHandle(pipe);
    return true;
}

bool create_child(const std::wstring &service_path,
                  const std::wstring &event_name,
                  const std::wstring &program_data,
                  const std::wstring &pipe_name,
                  PROCESS_INFORMATION *out)
{
    if (out == nullptr) return false;
    std::memset(out, 0, sizeof(*out));
    const std::wstring command =
        L"\"" + service_path + L"\" --console --stop-event \"" +
        event_name + L"\" --pipe-name \"" + pipe_name + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');

    bool had_program_data = false;
    const std::wstring old_program_data = environment_value(
        L"ProgramData", &had_program_data);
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
        out);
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
    if (WaitForSingleObject(process->hProcess, timeout) != WAIT_OBJECT_0) {
        return false;
    }
    DWORD exit_code = 1;
    return GetExitCodeProcess(process->hProcess, &exit_code) != FALSE &&
           exit_code == 0;
}

struct WireResponse final {
    fastfs_ipc_frame_header header{};
    fastfs_service_registration_reply reply{};
};

struct GenerationWireResponse final {
    fastfs_ipc_frame_header header{};
    fastfs_service_generation_lease_reply reply{};
};

bool transact_registration(HANDLE pipe,
                           uint32_t message_type,
                           const fastfs_service_registration_request &request,
                           uint64_t sequence,
                           WireResponse *out)
{
    if (out == nullptr) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = sizeof(request);
    make_id(&frame.request_id, static_cast<uint8_t>(sequence));
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, &request, sizeof(request)) ||
        !read_all(pipe, &out->header, sizeof(out->header))) {
        return false;
    }
    if (out->header.payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        out->header.message_type != message_type ||
        (out->header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_ipc_frame_is_valid(&out->header,
                                   sizeof(out->header) +
                                       out->header.payload_size,
                                   FASTFS_SERVICE_MAX_PAYLOAD) ||
        out->header.request_id.bytes[0] != frame.request_id.bytes[0]) {
        return false;
    }
    std::vector<uint8_t> payload;
    try {
        payload.resize(static_cast<size_t>(out->header.payload_size));
    } catch (...) {
        return false;
    }
    if (!read_all(pipe, payload.data(), payload.size()) ||
        payload.size() != sizeof(out->reply)) {
        return false;
    }
    std::memcpy(&out->reply, payload.data(), sizeof(out->reply));
    return fastfs_service_registration_reply_is_valid(&out->reply);
}

bool transact_generation(HANDLE pipe,
                         uint32_t message_type,
                         const void *request,
                         size_t request_size,
                         uint64_t sequence,
                         GenerationWireResponse *out)
{
    if (out == nullptr || request == nullptr || request_size == 0 ||
        request_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = static_cast<uint32_t>(request_size);
    make_id(&frame.request_id, static_cast<uint8_t>(sequence));
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, request, request_size) ||
        !read_all(pipe, &out->header, sizeof(out->header))) {
        return false;
    }
    if (out->header.payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        out->header.message_type != message_type ||
        (out->header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_ipc_frame_is_valid(
            &out->header,
            sizeof(out->header) + out->header.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        out->header.request_id.bytes[0] != frame.request_id.bytes[0]) {
        return false;
    }
    std::vector<uint8_t> payload;
    try {
        payload.resize(static_cast<size_t>(out->header.payload_size));
    } catch (...) {
        return false;
    }
    if (!read_all(pipe, payload.data(), payload.size()) ||
        payload.size() != sizeof(out->reply)) return false;
    std::memcpy(&out->reply, payload.data(), sizeof(out->reply));
    return fastfs_service_generation_lease_reply_is_valid(&out->reply);
}

bool transact_store(HANDLE pipe,
                    uint32_t message_type,
                    const void *request,
                    size_t request_size,
                    const void *extra,
                    size_t extra_size,
                    uint64_t sequence,
                    void *reply,
                    size_t reply_size,
                    fastfs_ipc_frame_header *out_header)
{
    if (out_header == nullptr || reply == nullptr || request == nullptr ||
        request_size == 0 || reply_size == 0 ||
        request_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        extra_size > FASTFS_SERVICE_MAX_PAYLOAD - request_size) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = request_size + extra_size;
    make_id(&frame.request_id, static_cast<uint8_t>(sequence));
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, request, request_size) ||
        !write_all(pipe, extra, extra_size) ||
        !read_all(pipe, out_header, sizeof(*out_header))) return false;
    if (out_header->payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        out_header->message_type != message_type ||
        (out_header->flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_ipc_frame_is_valid(
            out_header,
            sizeof(*out_header) + out_header->payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD) ||
        out_header->request_id.bytes[0] != frame.request_id.bytes[0]) {
        return false;
    }
    std::vector<uint8_t> payload;
    try {
        payload.resize(static_cast<size_t>(out_header->payload_size));
    } catch (...) {
        return false;
    }
    if (!read_all(pipe, payload.data(), payload.size()) ||
        payload.size() != reply_size) return false;
    std::memcpy(reply, payload.data(), reply_size);
    return true;
}

bool complete_registration(HANDLE pipe,
                           uint32_t message_type,
                           uint32_t role,
                           const fastfs_runtime_id &client_id,
                           uint64_t epoch,
                           const fastfs_runtime_id &challenge,
                           uint64_t sequence,
                           WireResponse *out)
{
    fastfs_service_registration_request request;
    fastfs_service_registration_request_init(&request);
    request.role = role;
    request.client_id = client_id;
    request.service_epoch = epoch;
    request.challenge = challenge;
    return transact_registration(pipe,
                                 message_type,
                                 request,
                                 sequence,
                                 out);
}

bool transact_worker_reconnect(HANDLE pipe,
                               const fastfs_service_worker_reconnect_request &request,
                               uint64_t sequence,
                               WireResponse *out)
{
    if (out == nullptr) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = FASTFS_SERVICE_MESSAGE_RECONNECT_WORKER;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = sizeof(request);
    make_id(&frame.request_id, static_cast<uint8_t>(sequence));
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, &request, sizeof(request)) ||
        !read_all(pipe, &out->header, sizeof(out->header))) return false;
    if (out->header.payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        out->header.message_type != FASTFS_SERVICE_MESSAGE_RECONNECT_WORKER ||
        (out->header.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_ipc_frame_is_valid(
            &out->header,
            sizeof(out->header) + out->header.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD)) return false;
    std::vector<uint8_t> payload;
    payload.resize(static_cast<size_t>(out->header.payload_size));
    if (!read_all(pipe, payload.data(), payload.size()) ||
        payload.size() != sizeof(out->reply)) return false;
    std::memcpy(&out->reply, payload.data(), sizeof(out->reply));
    return fastfs_service_registration_reply_is_valid(&out->reply);
}

} // namespace

int main()
{
    std::printf("==== FA03B FastFS Service registration wire ====\n");
    const std::wstring module_dir = module_directory();
    const std::wstring service_path =
        module_dir + L"\\fastfs-service-reconcile-test.exe";
    bool present = false;
    const std::wstring configured_root = environment_value(
        L"UNIONFS_TEST_WORK_ROOT", &present);
    const std::wstring work_root = present && !configured_root.empty()
        ? configured_root : module_dir + L"\\test-work";
    const std::wstring sandbox = work_root + L"\\fa03b-registration-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring event_name = L"Local\\FastFS.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());

    CHECK("隔离 ProgramData 沙箱可创建", ensure_directory(sandbox));
    CHECK("构建树 Service 可执行文件存在",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    CHECK("隔离 test pipe 启动前不存在",
          !pipe_already_exists(pipe_name.c_str()));

    HANDLE stop_event = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
    CHECK("隔离 stop event 可创建", stop_event != nullptr);
    if (stop_event == nullptr || module_dir.empty()) {
        if (stop_event != nullptr) CloseHandle(stop_event);
        return 1;
    }

    PROCESS_INFORMATION process{};
    const bool child_created = create_child(
        service_path, event_name, sandbox, pipe_name, &process);
    CHECK("隔离 console Service 子进程启动", child_created);

    HANDLE pipe = nullptr;
    if (child_created) {
        pipe = connect_pipe(
            pipe_name.c_str(), SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION);
    }
    CHECK("带 SecurityImpersonation QoS 的客户端可连接", pipe != nullptr);

    if (pipe != nullptr) {
        fastfs_runtime_id worker_id;
        make_id(&worker_id, 20);
        fastfs_service_registration_request begin_worker;
        fastfs_service_registration_request_init(&begin_worker);
        begin_worker.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
        begin_worker.client_id = worker_id;
        WireResponse worker_challenge;
        const bool worker_begin = transact_registration(
            pipe,
            FASTFS_SERVICE_MESSAGE_REGISTER_WORKER,
            begin_worker,
            1,
            &worker_challenge);
        CHECK("Worker registration 返回一次性 challenge",
              worker_begin && worker_challenge.reply.status == FASTFS_STATUS_OK &&
              worker_challenge.reply.role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
              worker_challenge.reply.service_epoch != 0 &&
              fastfs_runtime_id_equal(&worker_challenge.reply.client_id,
                                      &worker_id) &&
              !fastfs_runtime_id_is_zero(&worker_challenge.reply.challenge) &&
              fastfs_runtime_id_is_zero(&worker_challenge.reply.registration_token));

        WireResponse worker_lease;
        const bool worker_complete = worker_begin && complete_registration(
            pipe,
            FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
            FASTFS_SERVICE_REGISTRATION_ROLE_WORKER,
            worker_id,
            worker_challenge.reply.service_epoch,
            worker_challenge.reply.challenge,
            2,
            &worker_lease);
        CHECK("Worker registration challenge 完成并返回 lease token",
              worker_complete && worker_lease.reply.status == FASTFS_STATUS_OK &&
              !fastfs_runtime_id_is_zero(&worker_lease.reply.registration_token) &&
              fastfs_runtime_id_is_zero(&worker_lease.reply.challenge));

        /* FA10A：Store wire 先经过 Worker peer/registration 认证，再进入
         * Service-owned ReservationIndexAdapter；对象字节仍不进入 Service。 */
        fastfs_service_store_reserve_request store_request;
        fastfs_service_store_reserve_request_init(&store_request);
        store_request.identity.client_id = worker_id;
        store_request.identity.service_epoch = worker_lease.reply.service_epoch;
        store_request.identity.registration_token =
            worker_lease.reply.registration_token;
        make_id(&store_request.identity.cache_domain_id, 90);
        store_request.request_key.client_id = worker_id;
        make_id(&store_request.request_key.request_id, 91);
        fastfs::shared_content_store::BuildKey build_key;
        build_key.cache_domain_id = store_request.identity.cache_domain_id;
        build_key.object_domain =
            fastfs::shared_content_store::ObjectDomain::DecodedFile;
        build_key.producer = "fa10-service-registration";
        build_key.reader_compat_version = 1;
        build_key.source_identity = {0x01, 0x02, 0x03, 0x04};
        build_key.logical_selector = "registration-wire";
        for (size_t index = 0; index != build_key.options_digest.size(); ++index) {
            build_key.options_digest[index] = static_cast<uint8_t>(index + 1);
        }
        build_key.logical_size = 4;
        std::vector<uint8_t> canonical_build_key;
        std::string build_key_error;
        const bool canonical_build_key_ok =
            fastfs::shared_content_store::encode_build_key(
                build_key, &canonical_build_key, &build_key_error);
        CHECK("Store BuildKey 使用 canonical 编码",
              canonical_build_key_ok && !canonical_build_key.empty());
        fastfs_wire_span_init(&store_request.build_key,
                              sizeof(store_request),
                              canonical_build_key.size());
        fastfs_service_store_reserve_reply store_reply;
        fastfs_ipc_frame_header store_header;
        const bool store_build = worker_complete && canonical_build_key_ok &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_RESERVE,
                &store_request,
                sizeof(store_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                16,
                &store_reply,
                sizeof(store_reply),
                &store_header) &&
            fastfs_service_store_reserve_reply_is_valid(&store_reply);
        CHECK("合法 Store reserve 返回唯一 builder reservation",
              store_build &&
              store_reply.status == FASTFS_STATUS_OK &&
              store_reply.disposition == FASTFS_SERVICE_STORE_DISPOSITION_BUILD &&
              store_reply.service_epoch == worker_lease.reply.service_epoch &&
              !fastfs_runtime_id_is_zero(&store_reply.reservation_id));

        fastfs_service_store_reserve_reply idempotent_reply;
        fastfs_ipc_frame_header idempotent_header;
        const bool store_idempotent = store_build &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_RESERVE,
                &store_request,
                sizeof(store_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                17,
                &idempotent_reply,
                sizeof(idempotent_reply),
                &idempotent_header) &&
            fastfs_service_store_reserve_reply_is_valid(&idempotent_reply);
        CHECK("相同 request key 的 Store reserve 幂等返回原 reservation",
              store_idempotent &&
              idempotent_reply.status == FASTFS_STATUS_OK &&
              idempotent_reply.disposition ==
                  FASTFS_SERVICE_STORE_DISPOSITION_BUILD &&
              fastfs_runtime_id_equal(&idempotent_reply.reservation_id,
                                      &store_reply.reservation_id));

        fastfs_service_store_reserve_request waiter_request = store_request;
        make_id(&waiter_request.request_key.request_id, 93);
        fastfs_service_store_reserve_reply waiter_reply;
        fastfs_ipc_frame_header waiter_header;
        const bool store_wait = store_build &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_RESERVE,
                &waiter_request,
                sizeof(waiter_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                18,
                &waiter_reply,
                sizeof(waiter_reply),
                &waiter_header) &&
            fastfs_service_store_reserve_reply_is_valid(&waiter_reply);
        CHECK("不同 request key 的同 BuildKey 请求进入 wait",
              store_wait &&
              waiter_reply.status == FASTFS_STATUS_OK &&
              waiter_reply.disposition == FASTFS_SERVICE_STORE_DISPOSITION_WAIT &&
              fastfs_runtime_id_equal(&waiter_reply.reservation_id,
                                      &store_reply.reservation_id));

        fastfs_service_store_lookup_reply lookup_reply;
        fastfs_ipc_frame_header lookup_header;
        const bool store_lookup = store_build &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_LOOKUP,
                &waiter_request,
                sizeof(waiter_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                19,
                &lookup_reply,
                sizeof(lookup_reply),
                &lookup_header) &&
            fastfs_service_store_lookup_reply_is_valid(&lookup_reply);
        CHECK("Store lookup 返回当前 Building reservation",
              store_lookup &&
              lookup_reply.status == FASTFS_STATUS_OK &&
              lookup_reply.state == 1 &&
              fastfs_runtime_id_equal(&lookup_reply.reservation_id,
                                      &store_reply.reservation_id));

        fastfs_service_store_acquire_builder_request acquire_request;
        fastfs_service_store_acquire_builder_request_init(&acquire_request);
        acquire_request.identity = store_request.identity;
        acquire_request.request_key = store_request.request_key;
        acquire_request.reservation_id = store_reply.reservation_id;
        acquire_request.now_unix_ms = 1000;
        acquire_request.lease_duration_ms = 60000;
        fastfs_wire_span_init(&acquire_request.build_key,
                              sizeof(acquire_request),
                              canonical_build_key.size());
        fastfs_service_store_builder_lease_reply acquire_reply;
        fastfs_ipc_frame_header acquire_header;
        const bool store_acquire = store_build &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_ACQUIRE_BUILDER,
                &acquire_request,
                sizeof(acquire_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                22,
                &acquire_reply,
                sizeof(acquire_reply),
                &acquire_header) &&
            fastfs_service_store_builder_lease_reply_is_valid(&acquire_reply);
        CHECK("Store acquire 返回当前 builder lease",
              store_acquire &&
              acquire_reply.status == FASTFS_STATUS_OK &&
              acquire_reply.service_epoch == worker_lease.reply.service_epoch &&
              fastfs_runtime_id_equal(&acquire_reply.lease.reservation_id,
                                      &store_reply.reservation_id) &&
              fastfs_runtime_id_equal(&acquire_reply.lease.request_key.request_id,
                                      &store_request.request_key.request_id));

        fastfs_service_store_renew_builder_request renew_request;
        fastfs_service_store_renew_builder_request_init(&renew_request);
        renew_request.identity = store_request.identity;
        renew_request.lease = acquire_reply.lease;
        renew_request.now_unix_ms = 1001;
        renew_request.lease_duration_ms = 60000;
        fastfs_wire_span_init(&renew_request.build_key,
                              sizeof(renew_request),
                              canonical_build_key.size());
        fastfs_service_store_builder_lease_reply renew_reply;
        fastfs_ipc_frame_header renew_header;
        const bool store_renew = store_acquire &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_RENEW_BUILDER,
                &renew_request,
                sizeof(renew_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                23,
                &renew_reply,
                sizeof(renew_reply),
                &renew_header) &&
            fastfs_service_store_builder_lease_reply_is_valid(&renew_reply);
        CHECK("Store renew 延长当前 builder lease",
              store_renew &&
              renew_reply.status == FASTFS_STATUS_OK &&
              fastfs_runtime_id_equal(&renew_reply.lease.lease_id,
                                      &acquire_reply.lease.lease_id) &&
              renew_reply.lease.deadline_unix_ms >
                  acquire_reply.lease.deadline_unix_ms);

        fastfs_service_store_renew_builder_request stale_epoch_renew =
            renew_request;
        stale_epoch_renew.identity.service_epoch =
            renew_request.identity.service_epoch - 1;
        fastfs_service_store_builder_lease_reply stale_epoch_renew_reply;
        fastfs_ipc_frame_header stale_epoch_renew_header;
        const bool stale_epoch_renew_wire = transact_store(
            pipe,
            FASTFS_SERVICE_MESSAGE_STORE_RENEW_BUILDER,
            &stale_epoch_renew,
            sizeof(stale_epoch_renew),
            canonical_build_key.data(),
            canonical_build_key.size(),
            30,
            &stale_epoch_renew_reply,
            sizeof(stale_epoch_renew_reply),
            &stale_epoch_renew_header) &&
            fastfs_service_store_builder_lease_reply_is_valid(
                &stale_epoch_renew_reply);
        CHECK("Store renew 的 stale epoch 返回 ACCESS_DENIED",
              stale_epoch_renew_wire &&
              stale_epoch_renew_reply.status == FASTFS_STATUS_ACCESS_DENIED);

        fastfs_service_store_renew_builder_request stale_token_renew =
            renew_request;
        make_id(&stale_token_renew.identity.registration_token, 91);
        fastfs_service_store_builder_lease_reply stale_token_renew_reply;
        fastfs_ipc_frame_header stale_token_renew_header;
        const bool stale_token_renew_wire = transact_store(
            pipe,
            FASTFS_SERVICE_MESSAGE_STORE_RENEW_BUILDER,
            &stale_token_renew,
            sizeof(stale_token_renew),
            canonical_build_key.data(),
            canonical_build_key.size(),
            31,
            &stale_token_renew_reply,
            sizeof(stale_token_renew_reply),
            &stale_token_renew_header) &&
            fastfs_service_store_builder_lease_reply_is_valid(
                &stale_token_renew_reply);
        CHECK("Store renew 的 stale registration token 返回 ACCESS_DENIED",
              stale_token_renew_wire &&
              stale_token_renew_reply.status == FASTFS_STATUS_ACCESS_DENIED);

        fastfs_service_store_renew_builder_request stale_lease_renew =
            renew_request;
        make_id(&stale_lease_renew.lease.lease_id, 90);
        fastfs_service_store_builder_lease_reply stale_lease_renew_reply;
        fastfs_ipc_frame_header stale_lease_renew_header;
        const bool stale_lease_renew_wire = transact_store(
            pipe,
            FASTFS_SERVICE_MESSAGE_STORE_RENEW_BUILDER,
            &stale_lease_renew,
            sizeof(stale_lease_renew),
            canonical_build_key.data(),
            canonical_build_key.size(),
            32,
            &stale_lease_renew_reply,
            sizeof(stale_lease_renew_reply),
            &stale_lease_renew_header) &&
            fastfs_service_store_builder_lease_reply_is_valid(
                &stale_lease_renew_reply);
        CHECK("Store renew 的 stale builder token 返回 ACCESS_DENIED",
              stale_lease_renew_wire &&
              stale_lease_renew_reply.status == FASTFS_STATUS_ACCESS_DENIED);

        const uint8_t descriptor_bytes[] = {0x10, 0x20, 0x30, 0x40};
        fastfs::shared_content_store::ObjectDescriptor descriptor;
        descriptor.cache_domain_id = build_key.cache_domain_id;
        descriptor.object_domain = build_key.object_domain;
        descriptor.logical_size = build_key.logical_size;
        descriptor.stored_size = sizeof(descriptor_bytes);
        descriptor.producer = build_key.producer;
        descriptor.reader_compat_version = build_key.reader_compat_version;
        std::string descriptor_error;
        const bool descriptor_ready =
            fastfs::shared_content_store::compute_object_digest(
                descriptor.object_domain,
                descriptor_bytes,
                sizeof(descriptor_bytes),
                &descriptor.object_digest,
                &descriptor_error);
        std::vector<uint8_t> canonical_descriptor;
        const bool canonical_descriptor_ok = descriptor_ready &&
            fastfs::shared_content_store::encode_object_descriptor(
                descriptor, &canonical_descriptor, &descriptor_error);
        fastfs::shared_content_store::ObjectDescriptor decoded_descriptor;
        const bool descriptor_roundtrip = canonical_descriptor_ok &&
            fastfs::shared_content_store::decode_object_descriptor(
                canonical_descriptor.data(),
                canonical_descriptor.size(),
                &decoded_descriptor,
                &descriptor_error);
        if (!descriptor_roundtrip) {
            std::printf("    descriptor wire diagnostic: ready=%d encoded=%d error=%s\n",
                        descriptor_ready ? 1 : 0,
                        canonical_descriptor_ok ? 1 : 0,
                        descriptor_error.c_str());
        } else if (decoded_descriptor != descriptor) {
            std::printf("    descriptor wire diagnostic: decoded fields differ\n");
        }
        CHECK("commit descriptor 使用可解码的 canonical 编码",
              descriptor_roundtrip && decoded_descriptor == descriptor);
        std::vector<uint8_t> commit_extra;
        if (canonical_descriptor_ok) {
            commit_extra.reserve(canonical_build_key.size() +
                                 canonical_descriptor.size());
            commit_extra.insert(commit_extra.end(),
                                canonical_build_key.begin(),
                                canonical_build_key.end());
            commit_extra.insert(commit_extra.end(),
                                canonical_descriptor.begin(),
                                canonical_descriptor.end());
        }
        fastfs_service_store_commit_request commit_request;
        fastfs_service_store_commit_request_init(&commit_request);
        commit_request.identity = store_request.identity;
        commit_request.lease = renew_reply.lease;
        commit_request.now_unix_ms = 1002;
        fastfs_wire_span_init(&commit_request.build_key,
                              sizeof(commit_request),
                              canonical_build_key.size());
        fastfs_wire_span_init(&commit_request.descriptor,
                              sizeof(commit_request) + canonical_build_key.size(),
                              canonical_descriptor.size());
        fastfs_service_store_operation_reply commit_reply;
        fastfs_ipc_frame_header commit_header;
        const bool commit_wire_shape =
            fastfs_service_store_commit_request_is_valid(
                &commit_request,
                sizeof(commit_request) + commit_extra.size());
        CHECK("commit request 的 descriptor/build key span 在本地有界",
              commit_wire_shape);

        fastfs_service_store_commit_request descriptor_conflict_request =
            commit_request;
        descriptor_conflict_request.lease = renew_reply.lease;
        std::vector<uint8_t> conflicting_descriptor = canonical_descriptor;
        if (!conflicting_descriptor.empty())
            conflicting_descriptor.back() ^= 0x01;
        std::vector<uint8_t> conflict_extra = canonical_build_key;
        conflict_extra.insert(conflict_extra.end(),
                              conflicting_descriptor.begin(),
                              conflicting_descriptor.end());
        fastfs_wire_span_init(&descriptor_conflict_request.descriptor,
                              sizeof(descriptor_conflict_request) +
                                  canonical_build_key.size(),
                              conflicting_descriptor.size());
        fastfs_service_store_operation_reply descriptor_conflict_reply;
        fastfs_ipc_frame_header descriptor_conflict_header;
        const bool descriptor_conflict_wire =
            store_renew && canonical_descriptor_ok &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_COMMIT,
                &descriptor_conflict_request,
                sizeof(descriptor_conflict_request),
                conflict_extra.data(),
                conflict_extra.size(),
                33,
                &descriptor_conflict_reply,
                sizeof(descriptor_conflict_reply),
                &descriptor_conflict_header) &&
            fastfs_service_store_operation_reply_is_valid(
                &descriptor_conflict_reply);
        CHECK("Store commit 的 descriptor conflict 被拒绝",
              descriptor_conflict_wire &&
              (descriptor_conflict_reply.status == FASTFS_STATUS_ACCESS_DENIED ||
               descriptor_conflict_reply.status == FASTFS_STATUS_PROTOCOL));

        fastfs_service_store_commit_request build_key_conflict_request =
            commit_request;
        std::vector<uint8_t> conflicting_build_key = canonical_build_key;
        if (!conflicting_build_key.empty()) conflicting_build_key.back() ^= 0x01;
        std::vector<uint8_t> build_key_conflict_extra = conflicting_build_key;
        build_key_conflict_extra.insert(build_key_conflict_extra.end(),
                                        canonical_descriptor.begin(),
                                        canonical_descriptor.end());
        fastfs_wire_span_init(&build_key_conflict_request.build_key,
                              sizeof(build_key_conflict_request),
                              conflicting_build_key.size());
        fastfs_wire_span_init(&build_key_conflict_request.descriptor,
                              sizeof(build_key_conflict_request) +
                                  conflicting_build_key.size(),
                              canonical_descriptor.size());
        fastfs_service_store_operation_reply build_key_conflict_reply;
        fastfs_ipc_frame_header build_key_conflict_header;
        const bool build_key_conflict_wire =
            store_renew && canonical_descriptor_ok &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_COMMIT,
                &build_key_conflict_request,
                sizeof(build_key_conflict_request),
                build_key_conflict_extra.data(),
                build_key_conflict_extra.size(),
                34,
                &build_key_conflict_reply,
                sizeof(build_key_conflict_reply),
                &build_key_conflict_header) &&
            fastfs_service_store_operation_reply_is_valid(
                &build_key_conflict_reply);
        CHECK("Store commit 的 BuildKey conflict 返回 ACCESS_DENIED 或 PROTOCOL",
              build_key_conflict_wire &&
              (build_key_conflict_reply.status == FASTFS_STATUS_ACCESS_DENIED ||
               build_key_conflict_reply.status == FASTFS_STATUS_PROTOCOL));

        const bool store_commit = store_renew && descriptor_ready &&
            canonical_descriptor_ok &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_COMMIT,
                &commit_request,
                sizeof(commit_request),
                commit_extra.data(),
                commit_extra.size(),
                24,
                &commit_reply,
                sizeof(commit_reply),
                &commit_header) &&
            fastfs_service_store_operation_reply_is_valid(&commit_reply);
        CHECK("Store commit 接受当前 lease 的 descriptor",
              store_commit &&
              commit_reply.status == FASTFS_STATUS_OK &&
              commit_reply.service_epoch == worker_lease.reply.service_epoch &&
              fastfs_runtime_id_equal(&commit_reply.reservation_id,
                                      &store_reply.reservation_id));

        fastfs_service_store_lookup_reply committed_lookup_reply;
        fastfs_ipc_frame_header committed_lookup_header;
        const bool committed_lookup = store_commit &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_LOOKUP,
                &waiter_request,
                sizeof(waiter_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                25,
                &committed_lookup_reply,
                sizeof(committed_lookup_reply),
                &committed_lookup_header) &&
            fastfs_service_store_lookup_reply_is_valid(&committed_lookup_reply);
        CHECK("Store lookup 在 commit 后返回 committed reservation",
              committed_lookup &&
              committed_lookup_reply.status == FASTFS_STATUS_OK &&
              committed_lookup_reply.state == 2 &&
              fastfs_runtime_id_equal(&committed_lookup_reply.reservation_id,
                                      &store_reply.reservation_id));

        fastfs_service_store_pin_request pin_request;
        fastfs_service_store_pin_request_init(&pin_request);
        pin_request.identity = store_request.identity;
        pin_request.request_key.client_id = pin_request.identity.client_id;
        make_id(&pin_request.request_key.request_id, 96);
        make_id(&pin_request.holder_id, 97);
        make_id(&pin_request.generation_id, 98);
        fastfs_wire_span_init(&pin_request.descriptor,
                              sizeof(pin_request),
                              canonical_descriptor.size());
        fastfs_service_store_pin_reply pin_reply;
        fastfs_service_store_pin_reply_init(&pin_reply);
        fastfs_ipc_frame_header pin_header;
        const bool pin_request_shape =
            fastfs_service_store_pin_request_is_valid(
                &pin_request,
                sizeof(pin_request) + canonical_descriptor.size());
        const bool store_pin = store_commit && canonical_descriptor_ok &&
            pin_request_shape &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_PIN,
                &pin_request,
                sizeof(pin_request),
                canonical_descriptor.data(),
                canonical_descriptor.size(),
                35,
                &pin_reply,
                sizeof(pin_reply),
                &pin_header) &&
            fastfs_service_store_pin_reply_is_valid(&pin_reply);
        CHECK("Store pin 接受已提交 descriptor 并返回 pin lease",
              store_pin && pin_reply.status == FASTFS_STATUS_OK &&
              pin_reply.state == FASTFS_SERVICE_STORE_PIN_ACTIVE &&
              !fastfs_runtime_id_is_zero(&pin_reply.pin_id) &&
              pin_reply.fencing_revision != 0 &&
              fastfs_runtime_id_equal(&pin_reply.holder_id,
                                      &pin_request.holder_id));

        fastfs_service_store_pin_reply pin_replay_reply;
        fastfs_service_store_pin_reply_init(&pin_replay_reply);
        fastfs_ipc_frame_header pin_replay_header;
        const bool pin_replay = store_pin && transact_store(
            pipe,
            FASTFS_SERVICE_MESSAGE_STORE_PIN,
            &pin_request,
            sizeof(pin_request),
            canonical_descriptor.data(),
            canonical_descriptor.size(),
            36,
            &pin_replay_reply,
            sizeof(pin_replay_reply),
            &pin_replay_header) &&
            fastfs_service_store_pin_reply_is_valid(&pin_replay_reply);
        CHECK("Store pin 相同 request key 幂等返回原 pin",
              pin_replay && pin_replay_reply.status == FASTFS_STATUS_OK &&
              fastfs_runtime_id_equal(&pin_replay_reply.pin_id,
                                      &pin_reply.pin_id));

        fastfs_service_store_unpin_request unpin_request;
        fastfs_service_store_unpin_request_init(&unpin_request);
        unpin_request.identity = store_request.identity;
        unpin_request.request_key.client_id = unpin_request.identity.client_id;
        make_id(&unpin_request.request_key.request_id, 99);
        unpin_request.pin_request_key = pin_request.request_key;
        unpin_request.pin_id = pin_reply.pin_id;
        unpin_request.holder_id = pin_request.holder_id;
        unpin_request.generation_id = pin_request.generation_id;
        unpin_request.fencing_revision = pin_reply.fencing_revision;
        fastfs_wire_span_init(&unpin_request.descriptor,
                              sizeof(unpin_request),
                              canonical_descriptor.size());
        fastfs_service_store_unpin_request stale_unpin_request = unpin_request;
        make_id(&stale_unpin_request.request_key.request_id, 100);
        make_id(&stale_unpin_request.pin_request_key.request_id, 101);
        fastfs_service_store_pin_reply stale_unpin_reply;
        fastfs_service_store_pin_reply_init(&stale_unpin_reply);
        fastfs_ipc_frame_header stale_unpin_header;
        const bool stale_unpin = transact_store(
            pipe,
            FASTFS_SERVICE_MESSAGE_STORE_UNPIN,
            &stale_unpin_request,
            sizeof(stale_unpin_request),
            canonical_descriptor.data(),
            canonical_descriptor.size(),
            37,
            &stale_unpin_reply,
            sizeof(stale_unpin_reply),
            &stale_unpin_header) &&
            fastfs_service_store_pin_reply_is_valid(&stale_unpin_reply);
        CHECK("Store unpin 的旧 pin request proof 被拒绝",
              stale_unpin &&
              stale_unpin_reply.status == FASTFS_STATUS_ACCESS_DENIED);

        fastfs_service_store_pin_reply unpin_reply;
        fastfs_service_store_pin_reply_init(&unpin_reply);
        fastfs_ipc_frame_header unpin_header;
        const bool store_unpin = pin_replay && transact_store(
            pipe,
            FASTFS_SERVICE_MESSAGE_STORE_UNPIN,
            &unpin_request,
            sizeof(unpin_request),
            canonical_descriptor.data(),
            canonical_descriptor.size(),
            38,
            &unpin_reply,
            sizeof(unpin_reply),
            &unpin_header) &&
            fastfs_service_store_pin_reply_is_valid(&unpin_reply);
        CHECK("Store unpin 释放当前 pin",
              store_unpin && unpin_reply.status == FASTFS_STATUS_OK &&
              unpin_reply.state == FASTFS_SERVICE_STORE_PIN_RELEASED &&
              fastfs_runtime_id_equal(&unpin_reply.pin_id, &pin_reply.pin_id));

        fastfs_service_store_pin_reply unpin_replay_reply;
        fastfs_service_store_pin_reply_init(&unpin_replay_reply);
        fastfs_ipc_frame_header unpin_replay_header;
        const bool unpin_replay = store_unpin && transact_store(
            pipe,
            FASTFS_SERVICE_MESSAGE_STORE_UNPIN,
            &unpin_request,
            sizeof(unpin_request),
            canonical_descriptor.data(),
            canonical_descriptor.size(),
            39,
            &unpin_replay_reply,
            sizeof(unpin_replay_reply),
            &unpin_replay_header) &&
            fastfs_service_store_pin_reply_is_valid(&unpin_replay_reply);
        CHECK("Store unpin 相同 request key 幂等重放",
              unpin_replay && unpin_replay_reply.status == FASTFS_STATUS_OK &&
              unpin_replay_reply.state == FASTFS_SERVICE_STORE_PIN_RELEASED);

        fastfs::shared_content_store::BuildKey abort_key = build_key;
        abort_key.logical_selector = "registration-abort-wire";
        std::vector<uint8_t> canonical_abort_key;
        std::string abort_key_error;
        const bool canonical_abort_key_ok =
            fastfs::shared_content_store::encode_build_key(
                abort_key, &canonical_abort_key, &abort_key_error);
        fastfs_service_store_reserve_request abort_reserve_request = store_request;
        make_id(&abort_reserve_request.request_key.request_id, 95);
        fastfs_wire_span_init(&abort_reserve_request.build_key,
                              sizeof(abort_reserve_request),
                              canonical_abort_key.size());
        fastfs_service_store_reserve_reply abort_reserve_reply;
        fastfs_ipc_frame_header abort_reserve_header;
        const bool abort_reserved = canonical_abort_key_ok &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_RESERVE,
                &abort_reserve_request,
                sizeof(abort_reserve_request),
                canonical_abort_key.data(),
                canonical_abort_key.size(),
                26,
                &abort_reserve_reply,
                sizeof(abort_reserve_reply),
                &abort_reserve_header) &&
            fastfs_service_store_reserve_reply_is_valid(&abort_reserve_reply);
        CHECK("第二个 BuildKey 可建立待 abort reservation",
              abort_reserved &&
              abort_reserve_reply.status == FASTFS_STATUS_OK &&
              abort_reserve_reply.disposition ==
                  FASTFS_SERVICE_STORE_DISPOSITION_BUILD);

        fastfs_service_store_acquire_builder_request abort_acquire_request;
        fastfs_service_store_acquire_builder_request_init(&abort_acquire_request);
        abort_acquire_request.identity = abort_reserve_request.identity;
        abort_acquire_request.request_key = abort_reserve_request.request_key;
        abort_acquire_request.reservation_id = abort_reserve_reply.reservation_id;
        abort_acquire_request.now_unix_ms = 2000;
        abort_acquire_request.lease_duration_ms = 60000;
        fastfs_wire_span_init(&abort_acquire_request.build_key,
                              sizeof(abort_acquire_request),
                              canonical_abort_key.size());
        fastfs_service_store_builder_lease_reply abort_acquire_reply;
        fastfs_ipc_frame_header abort_acquire_header;
        const bool abort_acquired = abort_reserved &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_ACQUIRE_BUILDER,
                &abort_acquire_request,
                sizeof(abort_acquire_request),
                canonical_abort_key.data(),
                canonical_abort_key.size(),
                27,
                &abort_acquire_reply,
                sizeof(abort_acquire_reply),
                &abort_acquire_header) &&
            fastfs_service_store_builder_lease_reply_is_valid(&abort_acquire_reply);
        CHECK("abort reservation 可获得 builder lease",
              abort_acquired && abort_acquire_reply.status == FASTFS_STATUS_OK);

        fastfs_service_store_abort_request abort_request;
        fastfs_service_store_abort_request_init(&abort_request);
        abort_request.identity = abort_reserve_request.identity;
        abort_request.lease = abort_acquire_reply.lease;
        abort_request.now_unix_ms = 2001;
        fastfs_wire_span_init(&abort_request.build_key,
                              sizeof(abort_request),
                              canonical_abort_key.size());
        fastfs_service_store_operation_reply abort_reply;
        fastfs_ipc_frame_header abort_header;
        const bool store_abort = abort_acquired &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_ABORT,
                &abort_request,
                sizeof(abort_request),
                canonical_abort_key.data(),
                canonical_abort_key.size(),
                28,
                &abort_reply,
                sizeof(abort_reply),
                &abort_header) &&
            fastfs_service_store_operation_reply_is_valid(&abort_reply);
        CHECK("Store abort 删除当前 builder reservation",
              store_abort && abort_reply.status == FASTFS_STATUS_OK &&
              fastfs_runtime_id_equal(&abort_reply.reservation_id,
                                      &abort_reserve_reply.reservation_id));

        fastfs_service_store_lookup_reply aborted_lookup_reply;
        fastfs_ipc_frame_header aborted_lookup_header;
        const bool aborted_lookup_wire = store_abort &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_LOOKUP,
                &abort_reserve_request,
                sizeof(abort_reserve_request),
                canonical_abort_key.data(),
                canonical_abort_key.size(),
                29,
                &aborted_lookup_reply,
                sizeof(aborted_lookup_reply),
                &aborted_lookup_header);
        const bool aborted_lookup_valid = aborted_lookup_wire &&
            fastfs_service_store_lookup_reply_is_valid(&aborted_lookup_reply);
        const bool aborted_lookup = store_abort && aborted_lookup_valid;
        CHECK("Store abort 后 lookup 返回 NOT_FOUND",
              aborted_lookup &&
              aborted_lookup_reply.status == FASTFS_STATUS_NOT_FOUND &&
              aborted_lookup_reply.state == 0);

        fastfs_service_store_reserve_request mismatched_domain_request =
            store_request;
        make_id(&mismatched_domain_request.identity.cache_domain_id, 94);
        fastfs_service_store_reserve_reply mismatched_domain_reply;
        fastfs_ipc_frame_header mismatched_domain_header;
        const bool mismatched_domain = store_build &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_RESERVE,
                &mismatched_domain_request,
                sizeof(mismatched_domain_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                20,
                &mismatched_domain_reply,
                sizeof(mismatched_domain_reply),
                &mismatched_domain_header) &&
            fastfs_service_store_reserve_reply_is_valid(&mismatched_domain_reply);
        CHECK("BuildKey 与认证 cache domain 不一致时拒绝",
              mismatched_domain &&
              mismatched_domain_reply.status == FASTFS_STATUS_ACCESS_DENIED);

        fastfs_service_store_reserve_reply malformed_store_reply;
        fastfs_ipc_frame_header malformed_store_header;
        const bool malformed_store = worker_complete && canonical_build_key_ok &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_RESERVE,
                &store_request,
                sizeof(store_request),
                nullptr,
                0,
                20,
                &malformed_store_reply,
                sizeof(malformed_store_reply),
                &malformed_store_header) &&
            fastfs_service_store_reserve_reply_is_valid(&malformed_store_reply);
        CHECK("Store reserve 的越界 BuildKey span 返回 PROTOCOL",
              malformed_store &&
              malformed_store_reply.status == FASTFS_STATUS_PROTOCOL);

        fastfs_service_store_reserve_request stale_store_request = store_request;
        make_id(&stale_store_request.identity.registration_token, 92);
        fastfs_service_store_lookup_reply stale_store_reply;
        fastfs_ipc_frame_header stale_store_header;
        const bool stale_store = worker_complete && canonical_build_key_ok &&
            transact_store(
                pipe,
                FASTFS_SERVICE_MESSAGE_STORE_LOOKUP,
                &stale_store_request,
                sizeof(stale_store_request),
                canonical_build_key.data(),
                canonical_build_key.size(),
                21,
                &stale_store_reply,
                sizeof(stale_store_reply),
                &stale_store_header) &&
            fastfs_service_store_lookup_reply_is_valid(&stale_store_reply);
        CHECK("Store lookup 的旧 registration token 返回 ACCESS_DENIED",
              stale_store &&
              stale_store_reply.status == FASTFS_STATUS_ACCESS_DENIED);

        fastfs_service_generation_acquire_request generation_request;
        fastfs_service_generation_acquire_request_init(&generation_request);
        generation_request.client_id = worker_id;
        make_id(&generation_request.mount_id, 40);
        make_id(&generation_request.view_id, 50);
        make_id(&generation_request.generation_id, 60);
        generation_request.service_epoch = worker_lease.reply.service_epoch;
        generation_request.registration_token =
            worker_lease.reply.registration_token;
        for (size_t index = 0;
             index != sizeof(generation_request.artifact_digest);
             ++index) {
            generation_request.artifact_digest[index] =
                static_cast<uint8_t>(index + 1);
        }
        GenerationWireResponse generation_first;
        const bool generation_acquired = worker_complete &&
            transact_generation(
                pipe,
                FASTFS_SERVICE_MESSAGE_ACQUIRE_GENERATION,
                &generation_request,
                sizeof(generation_request),
                11,
                &generation_first);
        CHECK("Worker registration 后可获取 generation lease",
              generation_acquired &&
              generation_first.reply.status == FASTFS_STATUS_OK &&
              generation_first.reply.service_epoch ==
                  generation_request.service_epoch &&
              generation_first.reply.fencing_revision != 0 &&
              fastfs_runtime_id_equal(&generation_first.reply.mount_id,
                                      &generation_request.mount_id) &&
              fastfs_runtime_id_equal(&generation_first.reply.view_id,
                                      &generation_request.view_id) &&
              fastfs_runtime_id_equal(&generation_first.reply.generation_id,
                                      &generation_request.generation_id) &&
              !fastfs_runtime_id_is_zero(
                  &generation_first.reply.generation_lease_id));

        GenerationWireResponse generation_second;
        const bool generation_reacquired = generation_acquired &&
            transact_generation(
                pipe,
                FASTFS_SERVICE_MESSAGE_ACQUIRE_GENERATION,
                &generation_request,
                sizeof(generation_request),
                12,
                &generation_second);
        CHECK("同一 current generation 可获得独立第二个 lease",
              generation_reacquired &&
              generation_second.reply.status == FASTFS_STATUS_OK &&
              !fastfs_runtime_id_equal(
                  &generation_first.reply.generation_lease_id,
                  &generation_second.reply.generation_lease_id));

        fastfs_service_generation_release_request release_request;
        fastfs_service_generation_release_request_init(&release_request);
        release_request.client_id = worker_id;
        release_request.mount_id = generation_request.mount_id;
        release_request.view_id = generation_request.view_id;
        release_request.generation_id = generation_request.generation_id;
        release_request.service_epoch = generation_request.service_epoch;
        release_request.fencing_revision =
            generation_first.reply.fencing_revision;
        release_request.registration_token =
            generation_request.registration_token;
        release_request.generation_lease_id =
            generation_first.reply.generation_lease_id;
        GenerationWireResponse generation_released;
        const bool generation_release = generation_acquired &&
            transact_generation(
                pipe,
                FASTFS_SERVICE_MESSAGE_RELEASE_GENERATION,
                &release_request,
                sizeof(release_request),
                13,
                &generation_released);
        CHECK("generation lease 可由同一 Worker registration 释放",
              generation_release &&
              generation_released.reply.status == FASTFS_STATUS_OK);

        fastfs_service_generation_release_request release_second =
            release_request;
        release_second.generation_lease_id =
            generation_second.reply.generation_lease_id;
        GenerationWireResponse generation_released_second;
        const bool generation_release_second = generation_reacquired &&
            transact_generation(
                pipe,
                FASTFS_SERVICE_MESSAGE_RELEASE_GENERATION,
                &release_second,
                sizeof(release_second),
                14,
                &generation_released_second);
        CHECK("第二个 generation lease 也可释放",
              generation_release_second &&
              generation_released_second.reply.status == FASTFS_STATUS_OK);

        fastfs_service_generation_acquire_request mismatched_generation =
            generation_request;
        make_id(&mismatched_generation.generation_id, 61);
        GenerationWireResponse mismatched_reply;
        const bool mismatched_wire = generation_acquired &&
            transact_generation(
                pipe,
                FASTFS_SERVICE_MESSAGE_ACQUIRE_GENERATION,
                &mismatched_generation,
                sizeof(mismatched_generation),
                15,
                &mismatched_reply);
        CHECK("generation ID 与 persisted current 不一致时拒绝",
              mismatched_wire &&
              mismatched_reply.reply.status == FASTFS_STATUS_ACCESS_DENIED);

        const fastfs::service::GenerationAuthorityKey authority_key{
            generation_request.mount_id, generation_request.view_id};
        std::wstring authority_path;
        fastfs::service::VerifiedGenerationAuthorityRecord authority_record;
        const std::wstring recovery_directory =
            sandbox + L"\\PlyFS\\service\\recovery";
        const bool persisted_current =
            fastfs::service::generation_authority_record_path(
                recovery_directory, authority_key, &authority_path) &&
            fastfs::service::read_verified_generation_authority_manifest(
                authority_path, &authority_record) &&
            authority_record.manifest().state ==
                fastfs::service::GenerationAuthorityState::Active &&
            fastfs_runtime_id_equal(
                &authority_record.manifest().current_generation_id,
                &generation_request.generation_id) &&
            authority_record.manifest().revision == 1;
        CHECK("首次获取同时落下 canonical persisted current record",
              persisted_current);

        WireResponse replay;
        const bool replay_wire = worker_begin && complete_registration(
            pipe,
            FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
            FASTFS_SERVICE_REGISTRATION_ROLE_WORKER,
            worker_id,
            worker_challenge.reply.service_epoch,
            worker_challenge.reply.challenge,
            3,
            &replay);
        CHECK("Worker challenge 重放返回 ACCESS_DENIED",
              replay_wire && replay.reply.status == FASTFS_STATUS_ACCESS_DENIED);

        fastfs_service_worker_reconnect_request reconnect_request;
        fastfs_service_worker_reconnect_request_init(&reconnect_request);
        reconnect_request.client_id = worker_id;
        reconnect_request.service_epoch = worker_lease.reply.service_epoch;
        reconnect_request.previous_registration_token =
            worker_lease.reply.registration_token;
        CloseHandle(pipe);
        pipe = nullptr;
        HANDLE reconnect_pipe = connect_pipe(
            pipe_name.c_str(),
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION);
        WireResponse reconnect_challenge;
        const bool reconnect_begin = transact_worker_reconnect(
            reconnect_pipe, reconnect_request, 8, &reconnect_challenge);
        CHECK("Worker 同 epoch old token proof 返回 reconnect challenge",
              reconnect_begin && reconnect_challenge.reply.status == FASTFS_STATUS_OK &&
              reconnect_challenge.reply.role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
              reconnect_challenge.reply.service_epoch ==
                  worker_lease.reply.service_epoch &&
              !fastfs_runtime_id_is_zero(&reconnect_challenge.reply.challenge) &&
              fastfs_runtime_id_is_zero(&reconnect_challenge.reply.registration_token));
        WireResponse reconnect_lease;
        const bool reconnect_complete = reconnect_begin && complete_registration(
            reconnect_pipe,
            FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
            FASTFS_SERVICE_REGISTRATION_ROLE_WORKER,
            worker_id,
            reconnect_challenge.reply.service_epoch,
            reconnect_challenge.reply.challenge,
            9,
            &reconnect_lease);
        CHECK("Worker reconnect 返回新的 registration token",
              reconnect_complete && reconnect_lease.reply.status == FASTFS_STATUS_OK &&
              !fastfs_runtime_id_is_zero(&reconnect_lease.reply.registration_token) &&
              !fastfs_runtime_id_equal(&reconnect_lease.reply.registration_token,
                                       &worker_lease.reply.registration_token));
        if (reconnect_pipe != nullptr) CloseHandle(reconnect_pipe);
        pipe = connect_pipe(
            pipe_name.c_str(), SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION);
        WireResponse old_token_replay;
        const bool old_token_replay_wire = transact_worker_reconnect(
            pipe, reconnect_request, 10, &old_token_replay);
        CHECK("Worker reconnect 不接受已旋转的旧 registration token",
              old_token_replay_wire &&
              old_token_replay.reply.status == FASTFS_STATUS_ACCESS_DENIED);
        WireResponse duplicate_begin;
        const bool duplicate_begin_wire = transact_registration(
            pipe,
            FASTFS_SERVICE_MESSAGE_REGISTER_WORKER,
            begin_worker,
            7,
            &duplicate_begin);
        CHECK("已绑定 Worker 拒绝相同 stable ID 的重复 registration",
              duplicate_begin_wire &&
              duplicate_begin.reply.status == FASTFS_STATUS_ACCESS_DENIED);

        fastfs_runtime_id manager_id;
        make_id(&manager_id, 80);
        fastfs_service_registration_request begin_manager;
        fastfs_service_registration_request_init(&begin_manager);
        begin_manager.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
        begin_manager.client_id = manager_id;
        WireResponse manager_challenge;
        const bool manager_begin = transact_registration(
            pipe,
            FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER,
            begin_manager,
            4,
            &manager_challenge);
        CHECK("Manager registration 返回独立 challenge",
              manager_begin && manager_challenge.reply.status == FASTFS_STATUS_OK &&
              manager_challenge.reply.role == FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER &&
              fastfs_runtime_id_equal(&manager_challenge.reply.client_id,
                                      &manager_id) &&
              !fastfs_runtime_id_is_zero(&manager_challenge.reply.challenge));

        WireResponse manager_lease;
        const bool manager_complete = manager_begin && complete_registration(
            pipe,
            FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
            FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER,
            manager_id,
            manager_challenge.reply.service_epoch,
            manager_challenge.reply.challenge,
            5,
            &manager_lease);
        CHECK("Manager registration challenge 完成",
              manager_complete && manager_lease.reply.status == FASTFS_STATUS_OK &&
              !fastfs_runtime_id_is_zero(&manager_lease.reply.registration_token));
        CloseHandle(pipe);
    }

    /* 无 SecurityImpersonation QoS 的连接必须在进入协议处理前被 Service 丢弃。 */
    HANDLE no_qos_pipe = child_created ? connect_pipe(pipe_name.c_str(), 0) : nullptr;
    bool no_qos_rejected = no_qos_pipe == nullptr;
    if (no_qos_pipe != nullptr) {
        fastfs_ipc_frame_header health;
        fastfs_ipc_frame_header_init(&health);
        health.message_type = FASTFS_SERVICE_MESSAGE_HEALTH;
        health.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
        health.payload_size = 0;
        make_id(&health.request_id, 6);
        if (!write_all(no_qos_pipe, &health, sizeof(health))) {
            no_qos_rejected = true;
        } else {
            uint8_t response_byte = 0;
            DWORD received = 0;
            no_qos_rejected = ReadFile(no_qos_pipe,
                                       &response_byte,
                                       sizeof(response_byte),
                                       &received,
                                       nullptr) == FALSE ||
                              received == 0;
        }
        CloseHandle(no_qos_pipe);
    }
    CHECK("无 impersonation QoS 的客户端不进入协议处理", no_qos_rejected);

    if (child_created) SetEvent(stop_event);
    const bool stopped = child_created && wait_for_process_exit(&process, 5000);
    if (child_created && !stopped) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 2000);
    }
    CHECK("注册专项 Service 子进程有界退出", stopped);
    if (child_created) {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    CloseHandle(stop_event);

    std::printf("==== FA03B/FA10A registration wire: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
