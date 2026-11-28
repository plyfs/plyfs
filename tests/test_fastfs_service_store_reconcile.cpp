/**
 * @file test_fastfs_service_store_reconcile.cpp
 *
 * FA10A：跨 Service 进程验证 Service-owned ledger 加载、新 epoch/token
 * fencing 和显式 STORE_RECONCILE。测试使用专用 service executable 名称、
 * ProgramData 沙箱和 test pipe，不触碰 SCM FastFS 服务。
 */
#include "runtime/resources/shared_content_store/shared_content_store.h"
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
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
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
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(handle, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index)
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
}

fastfs::shared_content_store::BuildKey make_key(uint8_t selector)
{
    fastfs::shared_content_store::BuildKey key;
    make_id(&key.cache_domain_id, 90);
    key.object_domain = fastfs::shared_content_store::ObjectDomain::DecodedFile;
    key.producer = "fa10a.reconcile.test/v1";
    key.reader_compat_version = 12;
    key.source_identity = {0x31, selector, 0x42};
    key.logical_selector = "entry/" + std::to_string(selector) + ".bin";
    for (size_t index = 0; index != key.options_digest.size(); ++index)
        key.options_digest[index] = static_cast<uint8_t>(0x20 + index);
    key.logical_size = 11;
    return key;
}

fastfs::shared_content_store::ObjectDescriptor make_descriptor(
    const fastfs::shared_content_store::BuildKey &key)
{
    const std::string payload = "hello world";
    fastfs::shared_content_store::ObjectDescriptor descriptor;
    descriptor.cache_domain_id = key.cache_domain_id;
    descriptor.object_domain = key.object_domain;
    descriptor.logical_size = key.logical_size;
    descriptor.stored_size = payload.size();
    descriptor.producer = key.producer;
    descriptor.reader_compat_version = key.reader_compat_version;
    std::string error;
    if (!fastfs::shared_content_store::compute_object_digest(
            key.object_domain, payload.data(), payload.size(),
            &descriptor.object_digest, &error)) {
        std::printf("    descriptor fixture error: %s\n", error.c_str());
    }
    return descriptor;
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
    if (SetEnvironmentVariableW(L"ProgramData", program_data.c_str()) == FALSE)
        return false;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    const std::wstring working_directory = module_directory();
    const BOOL created = CreateProcessW(
        nullptr, command_line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
        nullptr, working_directory.empty() ? nullptr : working_directory.c_str(),
        &startup, out);
    if (had_program_data)
        SetEnvironmentVariableW(L"ProgramData", old_program_data.c_str());
    else
        SetEnvironmentVariableW(L"ProgramData", nullptr);
    return created != FALSE;
}

HANDLE connect_pipe(const std::wstring &pipe_name)
{
    for (int attempt = 0; attempt != 240; ++attempt) {
        HANDLE pipe = CreateFileW(
            pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            if (SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr) != FALSE)
                return pipe;
            CloseHandle(pipe);
            return nullptr;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) return nullptr;
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe_name.c_str(), 50);
        Sleep(25);
    }
    return nullptr;
}

bool transact_registration(HANDLE pipe,
                           uint32_t message_type,
                           const fastfs_service_registration_request &request,
                           uint8_t sequence,
                           fastfs_service_registration_reply *reply)
{
    if (reply == nullptr) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = sizeof(request);
    make_id(&frame.request_id, sequence);
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, &request, sizeof(request))) return false;
    fastfs_ipc_frame_header response{};
    if (!read_all(pipe, &response, sizeof(response)) ||
        response.message_type != message_type ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        response.payload_size != sizeof(*reply) ||
        !fastfs_ipc_frame_is_valid(
            &response, sizeof(response) + response.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD)) return false;
    std::vector<uint8_t> payload(static_cast<size_t>(response.payload_size));
    if (!read_all(pipe, payload.data(), payload.size())) return false;
    std::memcpy(reply, payload.data(), sizeof(*reply));
    return fastfs_service_registration_reply_is_valid(reply);
}

bool complete_worker(HANDLE pipe,
                     const fastfs_runtime_id &client_id,
                     uint64_t epoch,
                     const fastfs_runtime_id &challenge,
                     uint8_t sequence,
                     fastfs_service_registration_reply *reply)
{
    fastfs_service_registration_request request;
    fastfs_service_registration_request_init(&request);
    request.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    request.client_id = client_id;
    request.service_epoch = epoch;
    request.challenge = challenge;
    return transact_registration(
        pipe, FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION, request,
        sequence, reply);
}

bool transact_store(HANDLE pipe,
                    const void *request,
                    size_t request_size,
                    const void *extra,
                    size_t extra_size,
                    uint8_t sequence,
                    uint32_t message_type,
                    void *reply,
                    size_t reply_size)
{
    if (request == nullptr || reply == nullptr || request_size == 0 ||
        reply_size == 0 || request_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        extra_size > FASTFS_SERVICE_MAX_PAYLOAD - request_size) return false;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = message_type;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = request_size + extra_size;
    make_id(&frame.request_id, sequence);
    if (!write_all(pipe, &frame, sizeof(frame)) ||
        !write_all(pipe, request, request_size) ||
        !write_all(pipe, extra, extra_size)) return false;
    fastfs_ipc_frame_header response{};
    if (!read_all(pipe, &response, sizeof(response)) ||
        response.message_type != message_type ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        response.payload_size != reply_size ||
        !fastfs_ipc_frame_is_valid(
            &response, sizeof(response) + response.payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD)) return false;
    std::vector<uint8_t> payload(static_cast<size_t>(response.payload_size));
    if (!read_all(pipe, payload.data(), payload.size())) return false;
    std::memcpy(reply, payload.data(), reply_size);
    return true;
}

void fill_identity(fastfs_service_store_identity *identity,
                   const fastfs_runtime_id &client_id,
                   uint64_t epoch,
                   const fastfs_runtime_id &token)
{
    fastfs_service_store_identity_init(identity);
    identity->client_id = client_id;
    identity->service_epoch = epoch;
    identity->registration_token = token;
    make_id(&identity->cache_domain_id, 90);
}

bool stop_child(PROCESS_INFORMATION *process, HANDLE stop_event)
{
    if (process == nullptr || process->hProcess == nullptr || stop_event == nullptr)
        return false;
    SetEvent(stop_event);
    const bool exited = WaitForSingleObject(process->hProcess, 5000) == WAIT_OBJECT_0;
    if (!exited) {
        TerminateProcess(process->hProcess, 1);
        WaitForSingleObject(process->hProcess, 2000);
    }
    DWORD exit_code = 1;
    const bool clean = exited &&
        GetExitCodeProcess(process->hProcess, &exit_code) != FALSE && exit_code == 0;
    CloseHandle(process->hThread);
    CloseHandle(process->hProcess);
    process->hThread = nullptr;
    process->hProcess = nullptr;
    return clean;
}

bool register_worker(HANDLE pipe,
                     const fastfs_runtime_id &worker_id,
                     uint8_t sequence,
                     fastfs_service_registration_reply *lease)
{
    fastfs_service_registration_request request;
    fastfs_service_registration_request_init(&request);
    request.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    request.client_id = worker_id;
    fastfs_service_registration_reply challenge;
    if (!transact_registration(
            pipe, FASTFS_SERVICE_MESSAGE_REGISTER_WORKER, request,
            sequence, &challenge) || challenge.status != FASTFS_STATUS_OK)
        return false;
    return complete_worker(
        pipe, worker_id, challenge.service_epoch, challenge.challenge,
        static_cast<uint8_t>(sequence + 1), lease) &&
        lease->status == FASTFS_STATUS_OK;
}

bool make_build_reserve_request(
    fastfs_service_store_reserve_request *request,
    const fastfs_runtime_id &worker_id,
    uint64_t epoch,
    const fastfs_runtime_id &token,
    uint8_t request_seed,
    const fastfs::shared_content_store::BuildKey &key,
    std::vector<uint8_t> *payload)
{
    if (request == nullptr || payload == nullptr) return false;
    fastfs_service_store_reserve_request_init(request);
    fill_identity(&request->identity, worker_id, epoch, token);
    request->request_key.client_id = worker_id;
    make_id(&request->request_key.request_id, request_seed);
    std::vector<uint8_t> encoded;
    if (!fastfs::shared_content_store::encode_build_key(key, &encoded, nullptr))
        return false;
    request->build_key.offset = sizeof(*request);
    request->build_key.size = encoded.size();
    payload->resize(sizeof(*request) + encoded.size());
    std::memcpy(payload->data(), request, sizeof(*request));
    std::memcpy(payload->data() + sizeof(*request), encoded.data(), encoded.size());
    return true;
}

bool make_acquire_request(
    fastfs_service_store_acquire_builder_request *request,
    const fastfs_runtime_id &worker_id,
    uint64_t epoch,
    const fastfs_runtime_id &token,
    uint8_t request_seed,
    const fastfs_runtime_id &reservation_id,
    const fastfs::shared_content_store::BuildKey &key,
    std::vector<uint8_t> *payload)
{
    if (request == nullptr || payload == nullptr) return false;
    fastfs_service_store_acquire_builder_request_init(request);
    fill_identity(&request->identity, worker_id, epoch, token);
    request->request_key.client_id = worker_id;
    make_id(&request->request_key.request_id, request_seed);
    request->reservation_id = reservation_id;
    request->now_unix_ms = 1000;
    request->lease_duration_ms = 100000;
    std::vector<uint8_t> encoded;
    if (!fastfs::shared_content_store::encode_build_key(key, &encoded, nullptr))
        return false;
    request->build_key.offset = sizeof(*request);
    request->build_key.size = encoded.size();
    payload->resize(sizeof(*request) + encoded.size());
    std::memcpy(payload->data(), request, sizeof(*request));
    std::memcpy(payload->data() + sizeof(*request), encoded.data(), encoded.size());
    return true;
}

void test_cross_process_reconcile()
{
    const std::wstring module_dir = module_directory();
    const std::wstring service_path = module_dir + L"\\fastfs-service-reconcile-test.exe";
    const std::wstring sandbox = module_dir + L"\\test-work\\fa10a-reconcile-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"Reconcile." + std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    CHECK("reconcile Service sandbox is created", ensure_directory(sandbox));
    CHECK("reconcile Service test executable exists",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    if (module_dir.empty() || GetFileAttributesW(service_path.c_str()) == INVALID_FILE_ATTRIBUTES)
        return;

    fastfs_runtime_id worker_id;
    make_id(&worker_id, 20);
    PROCESS_INFORMATION first_process{};
    const std::wstring first_event = L"Local\\FastFS.Test.Reconcile." +
        std::to_wstring(GetCurrentProcessId()) + L".1";
    HANDLE first_stop = CreateEventW(nullptr, TRUE, FALSE, first_event.c_str());
    CHECK("first Service stop event is created", first_stop != nullptr);
    const bool first_created = first_stop != nullptr && create_child(
        service_path, first_event, sandbox, pipe_name, &first_process);
    CHECK("first Service process starts", first_created);
    HANDLE first_pipe = first_created ? connect_pipe(pipe_name) : nullptr;
    CHECK("first Service pipe accepts authenticated client", first_pipe != nullptr);
    if (first_pipe == nullptr) {
        if (first_created) stop_child(&first_process, first_stop);
        else if (first_stop != nullptr) CloseHandle(first_stop);
        return;
    }

    fastfs_service_registration_reply first_worker;
    const bool first_registered = register_worker(first_pipe, worker_id, 1,
                                                  &first_worker);
    CHECK("first Worker registration returns epoch and token",
          first_registered && first_worker.service_epoch != 0 &&
              !fastfs_runtime_id_is_zero(&first_worker.registration_token));
    const uint64_t old_epoch = first_worker.service_epoch;
    const fastfs_runtime_id old_token = first_worker.registration_token;

    const auto builder_key = make_key(1);
    const auto committed_key = make_key(2);
    const auto committed_descriptor = make_descriptor(committed_key);
    fastfs_service_store_reserve_request reserve_builder;
    std::vector<uint8_t> reserve_builder_payload;
    const bool reserve_builder_ready = make_build_reserve_request(
        &reserve_builder, worker_id, old_epoch, old_token, 91, builder_key,
        &reserve_builder_payload);
    fastfs_service_store_reserve_reply reserve_builder_reply;
    fastfs_service_store_reserve_reply_init(&reserve_builder_reply);
    const bool reserved_builder = reserve_builder_ready && transact_store(
        first_pipe, &reserve_builder, sizeof(reserve_builder),
        reserve_builder_payload.data() + sizeof(reserve_builder),
        reserve_builder_payload.size() - sizeof(reserve_builder), 3,
        FASTFS_SERVICE_MESSAGE_STORE_RESERVE, &reserve_builder_reply,
        sizeof(reserve_builder_reply));
    CHECK("first process creates an active builder reservation",
          reserved_builder && reserve_builder_reply.status == FASTFS_STATUS_OK &&
              reserve_builder_reply.disposition == FASTFS_SERVICE_STORE_DISPOSITION_BUILD);

    fastfs_service_store_acquire_builder_request acquire_builder;
    std::vector<uint8_t> acquire_builder_payload;
    const bool acquire_builder_ready = make_acquire_request(
        &acquire_builder, worker_id, old_epoch, old_token, 91,
        reserve_builder_reply.reservation_id, builder_key,
        &acquire_builder_payload);
    fastfs_service_store_builder_lease_reply old_builder_reply;
    fastfs_service_store_builder_lease_reply_init(&old_builder_reply);
    const bool acquired_builder = acquire_builder_ready && transact_store(
        first_pipe, &acquire_builder, sizeof(acquire_builder),
        acquire_builder_payload.data() + sizeof(acquire_builder),
        acquire_builder_payload.size() - sizeof(acquire_builder), 4,
        FASTFS_SERVICE_MESSAGE_STORE_ACQUIRE_BUILDER, &old_builder_reply,
        sizeof(old_builder_reply));
    CHECK("first process obtains an active builder lease",
          acquired_builder && old_builder_reply.status == FASTFS_STATUS_OK &&
              fastfs_service_store_builder_lease_is_valid(&old_builder_reply.lease));

    fastfs_service_store_reserve_request reserve_committed;
    std::vector<uint8_t> reserve_committed_payload;
    const bool reserve_committed_ready = make_build_reserve_request(
        &reserve_committed, worker_id, old_epoch, old_token, 92, committed_key,
        &reserve_committed_payload);
    fastfs_service_store_reserve_reply reserve_committed_reply;
    fastfs_service_store_reserve_reply_init(&reserve_committed_reply);
    const bool reserved_committed = reserve_committed_ready && transact_store(
        first_pipe, &reserve_committed, sizeof(reserve_committed),
        reserve_committed_payload.data() + sizeof(reserve_committed),
        reserve_committed_payload.size() - sizeof(reserve_committed), 5,
        FASTFS_SERVICE_MESSAGE_STORE_RESERVE, &reserve_committed_reply,
        sizeof(reserve_committed_reply));
    fastfs_service_store_acquire_builder_request acquire_committed;
    std::vector<uint8_t> acquire_committed_payload;
    const bool acquire_committed_ready = make_acquire_request(
        &acquire_committed, worker_id, old_epoch, old_token, 92,
        reserve_committed_reply.reservation_id, committed_key,
        &acquire_committed_payload);
    fastfs_service_store_builder_lease_reply old_committed_lease;
    fastfs_service_store_builder_lease_reply_init(&old_committed_lease);
    const bool acquired_committed = acquire_committed_ready && transact_store(
        first_pipe, &acquire_committed, sizeof(acquire_committed),
        acquire_committed_payload.data() + sizeof(acquire_committed),
        acquire_committed_payload.size() - sizeof(acquire_committed), 6,
        FASTFS_SERVICE_MESSAGE_STORE_ACQUIRE_BUILDER, &old_committed_lease,
        sizeof(old_committed_lease));
    std::vector<uint8_t> descriptor_bytes;
    const bool descriptor_ready = fastfs::shared_content_store::encode_object_descriptor(
        committed_descriptor, &descriptor_bytes, nullptr);
    fastfs_service_store_commit_request commit_request;
    fastfs_service_store_commit_request_init(&commit_request);
    fill_identity(&commit_request.identity, worker_id, old_epoch, old_token);
    commit_request.lease = old_committed_lease.lease;
    commit_request.now_unix_ms = 1100;
    std::vector<uint8_t> committed_key_bytes;
    const bool committed_key_ready = fastfs::shared_content_store::encode_build_key(
        committed_key, &committed_key_bytes, nullptr);
    std::vector<uint8_t> commit_payload(sizeof(commit_request) +
                                        committed_key_bytes.size() +
                                        descriptor_bytes.size());
    commit_request.build_key.offset = sizeof(commit_request);
    commit_request.build_key.size = committed_key_bytes.size();
    commit_request.descriptor.offset = sizeof(commit_request) +
        committed_key_bytes.size();
    commit_request.descriptor.size = descriptor_bytes.size();
    std::memcpy(commit_payload.data(), &commit_request, sizeof(commit_request));
    std::memcpy(commit_payload.data() + commit_request.build_key.offset,
                committed_key_bytes.data(), committed_key_bytes.size());
    std::memcpy(commit_payload.data() + commit_request.descriptor.offset,
                descriptor_bytes.data(), descriptor_bytes.size());
    fastfs_service_store_operation_reply commit_reply;
    fastfs_service_store_operation_reply_init(&commit_reply);
    const bool committed = reserved_committed && acquired_committed &&
        descriptor_ready && committed_key_ready && transact_store(
            first_pipe, commit_payload.data(), sizeof(commit_request),
            commit_payload.data() + sizeof(commit_request),
            commit_payload.size() - sizeof(commit_request), 7,
            FASTFS_SERVICE_MESSAGE_STORE_COMMIT, &commit_reply,
            sizeof(commit_reply));
    CHECK("first process commits the pin target descriptor",
          committed && commit_reply.status == FASTFS_STATUS_OK);

    fastfs_service_store_pin_request pin_request;
    fastfs_service_store_pin_request_init(&pin_request);
    fill_identity(&pin_request.identity, worker_id, old_epoch, old_token);
    pin_request.request_key.client_id = worker_id;
    make_id(&pin_request.request_key.request_id, 93);
    make_id(&pin_request.holder_id, 101);
    make_id(&pin_request.generation_id, 102);
    pin_request.descriptor.offset = sizeof(pin_request);
    pin_request.descriptor.size = descriptor_bytes.size();
    std::vector<uint8_t> pin_payload(sizeof(pin_request) + descriptor_bytes.size());
    std::memcpy(pin_payload.data(), &pin_request, sizeof(pin_request));
    std::memcpy(pin_payload.data() + sizeof(pin_request),
                descriptor_bytes.data(), descriptor_bytes.size());
    fastfs_service_store_pin_reply old_pin_reply;
    fastfs_service_store_pin_reply_init(&old_pin_reply);
    const bool pinned = committed && transact_store(
        first_pipe, pin_payload.data(), sizeof(pin_request),
        pin_payload.data() + sizeof(pin_request),
        pin_payload.size() - sizeof(pin_request), 8,
        FASTFS_SERVICE_MESSAGE_STORE_PIN, &old_pin_reply,
        sizeof(old_pin_reply));
    CHECK("first process creates an active pin", pinned &&
          old_pin_reply.status == FASTFS_STATUS_OK &&
          old_pin_reply.state == FASTFS_SERVICE_STORE_PIN_ACTIVE);
    CloseHandle(first_pipe);
    const bool first_stopped = stop_child(&first_process, first_stop);
    CloseHandle(first_stop);
    CHECK("first Service flushes active ledger state on clean stop", first_stopped);

    const std::wstring second_event = L"Local\\FastFS.Test.Reconcile." +
        std::to_wstring(GetCurrentProcessId()) + L".2";
    HANDLE second_stop = CreateEventW(nullptr, TRUE, FALSE, second_event.c_str());
    PROCESS_INFORMATION second_process{};
    const bool second_created = second_stop != nullptr && create_child(
        service_path, second_event, sandbox, pipe_name, &second_process);
    CHECK("second Service process starts from the same Service root", second_created);
    HANDLE second_pipe = second_created ? connect_pipe(pipe_name) : nullptr;
    CHECK("second Service pipe accepts the reconnecting Worker", second_pipe != nullptr);
    if (second_pipe == nullptr) {
        if (second_created) stop_child(&second_process, second_stop);
        else if (second_stop != nullptr) CloseHandle(second_stop);
        return;
    }
    fastfs_service_registration_reply second_worker;
    const bool second_registered = register_worker(
        second_pipe, worker_id, 11, &second_worker);
    CHECK("second Worker receives a new Service epoch and token",
          second_registered && second_worker.service_epoch != 0 &&
              second_worker.service_epoch != old_epoch &&
              !fastfs_runtime_id_is_zero(&second_worker.registration_token) &&
              !fastfs_runtime_id_equal(&second_worker.registration_token, &old_token));

    fastfs_service_store_reconcile_request builder_reconcile;
    fastfs_service_store_reconcile_request_init(&builder_reconcile);
    fill_identity(&builder_reconcile.identity, worker_id,
                  second_worker.service_epoch, second_worker.registration_token);
    builder_reconcile.kind = FASTFS_SERVICE_STORE_RECONCILE_BUILDER;
    builder_reconcile.builder_lease = old_builder_reply.lease;
    builder_reconcile.now_unix_ms = 2000;
    builder_reconcile.lease_duration_ms = 100000;
    std::vector<uint8_t> builder_key_bytes;
    fastfs::shared_content_store::encode_build_key(
        builder_key, &builder_key_bytes, nullptr);
    builder_reconcile.build_key.offset = sizeof(builder_reconcile);
    builder_reconcile.build_key.size = builder_key_bytes.size();
    std::vector<uint8_t> builder_reconcile_payload(
        sizeof(builder_reconcile) + builder_key_bytes.size());
    std::memcpy(builder_reconcile_payload.data(), &builder_reconcile,
                sizeof(builder_reconcile));
    std::memcpy(builder_reconcile_payload.data() + sizeof(builder_reconcile),
                builder_key_bytes.data(), builder_key_bytes.size());
    fastfs_service_store_builder_lease_reply builder_reconcile_reply;
    fastfs_service_store_builder_lease_reply_init(&builder_reconcile_reply);
    const bool builder_reconciled = transact_store(
        second_pipe, builder_reconcile_payload.data(), sizeof(builder_reconcile),
        builder_reconcile_payload.data() + sizeof(builder_reconcile),
        builder_reconcile_payload.size() - sizeof(builder_reconcile), 12,
        FASTFS_SERVICE_MESSAGE_STORE_RECONCILE, &builder_reconcile_reply,
        sizeof(builder_reconcile_reply));
    CHECK("new Worker explicitly reconciles the recovered builder lease",
          builder_reconciled && builder_reconcile_reply.status == FASTFS_STATUS_OK &&
              builder_reconcile_reply.lease.service_epoch == second_worker.service_epoch &&
              builder_reconcile_reply.lease.fencing_revision != 0 &&
              builder_reconcile_reply.lease.fencing_revision !=
                  old_builder_reply.lease.fencing_revision &&
              !fastfs_runtime_id_equal(&builder_reconcile_reply.lease.lease_id,
                                       &old_builder_reply.lease.lease_id));

    fastfs_service_store_reconcile_request pin_reconcile;
    fastfs_service_store_reconcile_request_init(&pin_reconcile);
    fill_identity(&pin_reconcile.identity, worker_id,
                  second_worker.service_epoch, second_worker.registration_token);
    pin_reconcile.kind = FASTFS_SERVICE_STORE_RECONCILE_PIN;
    pin_reconcile.pin_request_key = pin_request.request_key;
    pin_reconcile.pin_id = old_pin_reply.pin_id;
    pin_reconcile.holder_id = old_pin_reply.holder_id;
    pin_reconcile.generation_id = old_pin_reply.generation_id;
    pin_reconcile.old_service_epoch = old_epoch;
    pin_reconcile.fencing_revision = old_pin_reply.fencing_revision;
    pin_reconcile.descriptor.offset = sizeof(pin_reconcile);
    pin_reconcile.descriptor.size = descriptor_bytes.size();
    std::vector<uint8_t> pin_reconcile_payload(
        sizeof(pin_reconcile) + descriptor_bytes.size());
    std::memcpy(pin_reconcile_payload.data(), &pin_reconcile,
                sizeof(pin_reconcile));
    std::memcpy(pin_reconcile_payload.data() + sizeof(pin_reconcile),
                descriptor_bytes.data(), descriptor_bytes.size());
    fastfs_service_store_pin_reply pin_reconcile_reply;
    fastfs_service_store_pin_reply_init(&pin_reconcile_reply);
    const bool pin_reconciled = transact_store(
        second_pipe, pin_reconcile_payload.data(), sizeof(pin_reconcile),
        pin_reconcile_payload.data() + sizeof(pin_reconcile),
        pin_reconcile_payload.size() - sizeof(pin_reconcile), 13,
        FASTFS_SERVICE_MESSAGE_STORE_RECONCILE, &pin_reconcile_reply,
        sizeof(pin_reconcile_reply));
    CHECK("new Worker explicitly reconciles the recovered pin",
          pin_reconciled && pin_reconcile_reply.status == FASTFS_STATUS_OK &&
              pin_reconcile_reply.state == FASTFS_SERVICE_STORE_PIN_ACTIVE &&
              pin_reconcile_reply.service_epoch == second_worker.service_epoch &&
              pin_reconcile_reply.fencing_revision != 0 &&
              pin_reconcile_reply.fencing_revision != old_pin_reply.fencing_revision);

    fastfs_service_store_reconcile_request stale_token = builder_reconcile;
    stale_token.identity.service_epoch = second_worker.service_epoch;
    stale_token.identity.registration_token = old_token;
    std::vector<uint8_t> stale_token_payload(
        sizeof(stale_token) + builder_key_bytes.size());
    std::memcpy(stale_token_payload.data(), &stale_token, sizeof(stale_token));
    std::memcpy(stale_token_payload.data() + sizeof(stale_token),
                builder_key_bytes.data(), builder_key_bytes.size());
    fastfs_service_store_builder_lease_reply stale_token_reply;
    fastfs_service_store_builder_lease_reply_init(&stale_token_reply);
    const bool stale_token_wire = transact_store(
        second_pipe, stale_token_payload.data(), sizeof(stale_token),
        stale_token_payload.data() + sizeof(stale_token),
        stale_token_payload.size() - sizeof(stale_token), 14,
        FASTFS_SERVICE_MESSAGE_STORE_RECONCILE, &stale_token_reply,
        sizeof(stale_token_reply));
    CHECK("old registration token cannot perform reconcile",
          stale_token_wire && stale_token_reply.status == FASTFS_STATUS_ACCESS_DENIED);

    fastfs_service_store_reconcile_request stale_epoch = builder_reconcile;
    stale_epoch.identity.service_epoch = old_epoch;
    stale_epoch.identity.registration_token = old_token;
    std::vector<uint8_t> stale_epoch_payload(
        sizeof(stale_epoch) + builder_key_bytes.size());
    std::memcpy(stale_epoch_payload.data(), &stale_epoch, sizeof(stale_epoch));
    std::memcpy(stale_epoch_payload.data() + sizeof(stale_epoch),
                builder_key_bytes.data(), builder_key_bytes.size());
    fastfs_service_store_builder_lease_reply stale_epoch_reply;
    fastfs_service_store_builder_lease_reply_init(&stale_epoch_reply);
    const bool stale_epoch_wire = transact_store(
        second_pipe, stale_epoch_payload.data(), sizeof(stale_epoch),
        stale_epoch_payload.data() + sizeof(stale_epoch),
        stale_epoch_payload.size() - sizeof(stale_epoch), 15,
        FASTFS_SERVICE_MESSAGE_STORE_RECONCILE, &stale_epoch_reply,
        sizeof(stale_epoch_reply));
    CHECK("old Service epoch cannot be reused as current reconcile identity",
          stale_epoch_wire && stale_epoch_reply.status == FASTFS_STATUS_PROTOCOL);

    CloseHandle(second_pipe);
    const bool second_stopped = stop_child(&second_process, second_stop);
    CloseHandle(second_stop);
    CHECK("second Service exits cleanly after reconcile", second_stopped);
}

} // namespace

int main()
{
    std::printf("FA10A Service store reconcile E2E\n");
    test_cross_process_reconcile();
    std::printf("Summary: %d total, %d failed\n", g_tests, g_failures);
    return g_failures == 0 ? 0 : 1;
}
