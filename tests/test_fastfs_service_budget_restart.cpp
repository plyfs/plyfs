/**
 * FA05-PROD-03C Service 进程级预算恢复专项。
 *
 * 默认启动两次隔离 fastfs-service-reconcile-test.exe console host，跨进程验证 ledger、epoch
 * fencing 和显式 reconciliation。测试不安装 SCM、不使用跨用户权限、不
 * 启动 Worker/Frontend，也不打开 production capability。
 */

#include "runtime/service/resource_coordinator.h"
#include "runtime/service/service_protocol.h"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <type_traits>
#include <vector>

namespace {

int g_tests = 0;
int g_failures = 0;

constexpr uint32_t kExternalBudgetStateMagic = UINT32_C(0x31425346);
constexpr uint32_t kExternalBudgetStateVersion = UINT32_C(1);

enum class ExternalBudgetStatePhase : uint32_t {
    Prepared = 1,
    Committed = 2,
    Reconciled = 3
};

struct ExternalBudgetState final {
    uint32_t magic = kExternalBudgetStateMagic;
    uint32_t version = kExternalBudgetStateVersion;
    uint32_t phase = static_cast<uint32_t>(ExternalBudgetStatePhase::Prepared);
    uint32_t reserved = 0;
    fastfs_service_budget_identity first_identity{};
    fastfs_runtime_id reservation_id{};
    fastfs_request_key request_key{};
    fastfs_build_key build_key{};
    uint32_t category = FASTFS_BUDGET_CATEGORY_OBJECT;
    uint32_t reserved2 = 0;
    uint64_t requested_bytes = 0;
    uint64_t granted_bytes = 0;
    uint64_t committed_bytes = 0;
    uint64_t lease_deadline_unix_ms = 0;
};

static_assert(std::is_trivially_copyable<ExternalBudgetState>::value,
              "external budget state must be a plain persisted fixture");

std::wstring module_directory();
bool write_all(HANDLE pipe, const void *data, size_t size);
bool read_all(HANDLE pipe, void *data, size_t size);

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

fastfs_request_key make_request_key(uint8_t seed)
{
    fastfs_request_key result{};
    result.struct_size = static_cast<uint32_t>(sizeof(result));
    result.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&result.client_id, seed);
    make_id(&result.request_id, static_cast<uint8_t>(seed + 30));
    return result;
}

fastfs_build_key make_build_key(uint8_t seed)
{
    fastfs_build_key result{};
    result.struct_size = static_cast<uint32_t>(sizeof(result));
    result.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    result.source_digest.struct_size =
        static_cast<uint32_t>(sizeof(result.source_digest));
    result.source_digest.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    result.source_digest.algorithm = FASTFS_DIGEST_SHA256;
    result.source_digest.length = 32;
    for (size_t index = 0; index != 32; ++index) {
        result.source_digest.bytes[index] =
            static_cast<uint8_t>(seed + index + 1);
    }
    result.source_kind = 1;
    result.decoder_schema = 1;
    result.logical_size = 4096;
    return result;
}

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

std::wstring default_program_data()
{
    wchar_t buffer[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(
        L"ProgramData", buffer,
        static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length != 0 && length < sizeof(buffer) / sizeof(buffer[0]))
        return buffer;
    return L"C:\\ProgramData";
}

std::wstring external_state_path(const char *argument)
{
    if (argument != nullptr && *argument != '\0') {
        std::wstring result;
        for (const unsigned char value : std::string(argument)) {
            if (value > 0x7f) return {};
            result.push_back(static_cast<wchar_t>(value));
        }
        return result;
    }
    return module_directory() + L"\\fastfs-service-budget-scm.state";
}

bool regular_file_path(const std::wstring &path, bool *present)
{
    if (present == nullptr || path.empty()) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            *present = false;
            return true;
        }
        return false;
    }
    *present = true;
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool write_external_state(const std::wstring &path,
                          const ExternalBudgetState &state)
{
    bool present = false;
    if (!regular_file_path(path, &present) || path.empty()) return false;
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
        present ? CREATE_ALWAYS : CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const bool written = write_all(file, &state, sizeof(state)) &&
                         FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return written;
}

bool read_external_state(const std::wstring &path,
                         ExternalBudgetState *state)
{
    if (state == nullptr) return false;
    bool present = false;
    if (!regular_file_path(path, &present) || !present) return false;
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    const bool sized = GetFileSizeEx(file, &size) != FALSE &&
                       size.QuadPart == static_cast<LONGLONG>(sizeof(*state));
    const bool read = sized && read_all(file, state, sizeof(*state));
    CloseHandle(file);
    return read && state->magic == kExternalBudgetStateMagic &&
           state->version == kExternalBudgetStateVersion &&
           state->reserved == 0 && state->reserved2 == 0;
}

bool remove_external_file(const std::wstring &path)
{
    bool present = false;
    if (!regular_file_path(path, &present)) return false;
    return !present || DeleteFileW(path.c_str()) != FALSE ||
           GetLastError() == ERROR_FILE_NOT_FOUND;
}

bool external_budget_paths(std::wstring *config_path,
                           std::wstring *ledger_path)
{
    if (config_path == nullptr || ledger_path == nullptr) return false;
    const std::wstring root = default_program_data();
    const std::wstring fastfs = root + L"\\FastFS";
    const std::wstring service = fastfs + L"\\service";
    *config_path = service + L"\\resource-budget.cfg";
    *ledger_path = service + L"\\resource-ledger.frl";
    return ensure_directory(fastfs) && ensure_directory(service);
}

int external_budget_prepare(const std::wstring &state_path)
{
    std::wstring config_path;
    std::wstring ledger_path;
    CHECK("解析固定 ProgramData/FastFS/service 根",
          external_budget_paths(&config_path, &ledger_path));
    bool config_present = false;
    bool ledger_present = false;
    bool state_present = false;
    CHECK("拒绝覆盖既有预算配置、账本或状态工件",
          regular_file_path(config_path, &config_present) &&
          regular_file_path(ledger_path, &ledger_present) &&
          regular_file_path(state_path, &state_present) &&
          !config_present && !ledger_present && !state_present);
    if (g_failures != 0) return 1;

    fastfs::service::ResourceBudgetConfiguration configuration;
    configuration.limits[FASTFS_BUDGET_CATEGORY_OBJECT -
                          FASTFS_BUDGET_CATEGORY_DECODER] =
        fastfs::service::BudgetLimit{64, 96};
    std::string error;
    CHECK("写入 SCM Service 将读取的固定 budget config",
          fastfs::service::write_resource_budget_configuration(
              config_path, configuration, &error));
    ExternalBudgetState state;
    fastfs_service_budget_identity_init(&state.first_identity);
    fastfs_runtime_id_init(&state.reservation_id);
    if (g_failures == 0) {
        CHECK("写入外部 SCM budget 状态标记",
              write_external_state(state_path, state));
    }
    if (g_failures != 0) {
        remove_external_file(config_path);
        remove_external_file(state_path);
        return 1;
    }
    std::printf("==== external SCM budget prepare: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return 0;
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(
            size - offset, MAXDWORD));
        if (WriteFile(pipe, bytes + offset, chunk, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(
            size - offset, MAXDWORD));
        if (ReadFile(pipe, bytes + offset, chunk, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

HANDLE connect_pipe(const std::wstring &pipe_name)
{
    for (int attempt = 0; attempt != 300; ++attempt) {
        HANDLE pipe = CreateFileW(
            pipe_name.c_str(),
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
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe_name.c_str(), 50);
        Sleep(10);
    }
    return nullptr;
}

bool transact(HANDLE pipe,
              uint32_t message_type,
              const void *request_payload,
              size_t request_size,
              uint8_t request_seed,
              std::vector<uint8_t> *response_payload,
              fastfs_ipc_frame_header *response_header)
{
    if (response_payload == nullptr || response_header == nullptr ||
        request_payload == nullptr || request_size > FASTFS_SERVICE_MAX_PAYLOAD) {
        return false;
    }
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = message_type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = request_size;
    make_id(&request.request_id, request_seed);
    if (!write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, request_payload, request_size) ||
        !read_all(pipe, response_header, sizeof(*response_header))) return false;
    if (response_header->message_type != message_type ||
        (response_header->flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&response_header->request_id,
                                 &request.request_id) ||
        !fastfs_ipc_frame_is_valid(
            response_header,
            sizeof(*response_header) + response_header->payload_size,
            FASTFS_SERVICE_MAX_PAYLOAD)) return false;
    response_payload->resize(response_header->payload_size);
    return read_all(pipe, response_payload->data(), response_payload->size());
}

template <typename T>
bool copy_reply(const std::vector<uint8_t> &payload, T *out)
{
    if (out == nullptr || payload.size() != sizeof(*out)) return false;
    std::memcpy(out, payload.data(), sizeof(*out));
    return true;
}

bool start_service_process(const std::wstring &service_path,
                           const std::wstring &program_data,
                           const std::wstring &event_name,
                           const std::wstring &pipe_name,
                           PROCESS_INFORMATION *out,
                           HANDLE *event_out)
{
    if (out == nullptr || event_out == nullptr) return false;
    std::memset(out, 0, sizeof(*out));
    *event_out = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
    if (*event_out == nullptr) return false;
    const std::wstring command =
        L"\"" + service_path + L"\" --console --stop-event \"" +
        event_name + L"\" --pipe-name \"" + pipe_name + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    wchar_t old_buffer[MAX_PATH] = {};
    const DWORD old_length = GetEnvironmentVariableW(
        L"ProgramData", old_buffer, MAX_PATH);
    const bool had_old = old_length != 0 && old_length < MAX_PATH;
    const std::wstring old_value(old_buffer, had_old ? old_length : 0);
    const bool environment_set =
        SetEnvironmentVariableW(L"ProgramData", program_data.c_str()) != FALSE;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    const std::wstring working_directory = module_directory();
    const BOOL created = environment_set && CreateProcessW(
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
    if (had_old) {
        SetEnvironmentVariableW(L"ProgramData", old_value.c_str());
    } else {
        SetEnvironmentVariableW(L"ProgramData", nullptr);
    }
    if (created == FALSE) {
        CloseHandle(*event_out);
        *event_out = nullptr;
        return false;
    }
    return true;
}

bool stop_service_process(PROCESS_INFORMATION *process, HANDLE event)
{
    if (event != nullptr) SetEvent(event);
    if (process == nullptr || process->hProcess == nullptr ||
        WaitForSingleObject(process->hProcess, 10000) != WAIT_OBJECT_0) {
        return false;
    }
    DWORD exit_code = 1;
    const bool success = GetExitCodeProcess(process->hProcess, &exit_code) != FALSE &&
                         exit_code == 0;
    CloseHandle(process->hThread);
    CloseHandle(process->hProcess);
    process->hThread = nullptr;
    process->hProcess = nullptr;
    if (event != nullptr) CloseHandle(event);
    return success;
}

bool registration(HANDLE pipe,
                  const fastfs_runtime_id &worker_id,
                  uint8_t seed,
                  fastfs_service_registration_reply *lease)
{
    fastfs_service_registration_request begin;
    fastfs_service_registration_request_init(&begin);
    begin.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    begin.client_id = worker_id;
    std::vector<uint8_t> response;
    fastfs_ipc_frame_header header{};
    if (!transact(pipe,
                  FASTFS_SERVICE_MESSAGE_REGISTER_WORKER,
                  &begin,
                  sizeof(begin),
                  seed,
                  &response,
                  &header)) return false;
    fastfs_service_registration_reply challenge;
    fastfs_service_registration_reply_init(&challenge);
    if (!copy_reply(response, &challenge) ||
        !fastfs_service_registration_reply_is_valid(&challenge) ||
        challenge.status != FASTFS_STATUS_OK ||
        fastfs_runtime_id_is_zero(&challenge.challenge)) return false;
    fastfs_service_registration_request complete;
    fastfs_service_registration_request_init(&complete);
    complete.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    complete.client_id = worker_id;
    complete.service_epoch = challenge.service_epoch;
    complete.challenge = challenge.challenge;
    response.clear();
    if (!transact(pipe,
                  FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
                  &complete,
                  sizeof(complete),
                  static_cast<uint8_t>(seed + 1),
                  &response,
                  &header) || lease == nullptr ||
        !copy_reply(response, lease) ||
        !fastfs_service_registration_reply_is_valid(lease)) return false;
    return lease->status == FASTFS_STATUS_OK &&
           fastfs_runtime_id_equal(&lease->client_id, &worker_id) &&
           lease->service_epoch == challenge.service_epoch &&
           !fastfs_runtime_id_is_zero(&lease->registration_token);
}

int external_budget_before(const std::wstring &state_path)
{
    ExternalBudgetState state;
    CHECK("读取 SCM budget prepare 状态",
          read_external_state(state_path, &state) &&
          state.phase == static_cast<uint32_t>(ExternalBudgetStatePhase::Prepared));
    if (g_failures != 0) return 1;

    HANDLE pipe = connect_pipe(FASTFS_SERVICE_PIPE_NAME);
    CHECK("连接 SCM Service pipe（budget before）", pipe != nullptr);
    if (pipe == nullptr) return 1;

    fastfs_runtime_id worker_id{};
    make_id(&worker_id, 10);
    fastfs_service_registration_reply lease;
    fastfs_service_registration_reply_init(&lease);
    CHECK("SCM Service budget registration", registration(pipe, worker_id, 1, &lease));
    if (g_failures != 0) {
        CloseHandle(pipe);
        return 1;
    }

    fastfs_service_budget_reserve_request reserve_request;
    fastfs_service_budget_reserve_request_init(&reserve_request);
    fastfs_service_budget_identity_init(&reserve_request.identity);
    reserve_request.identity.client_id = worker_id;
    reserve_request.identity.service_epoch = lease.service_epoch;
    reserve_request.identity.registration_token = lease.registration_token;
    reserve_request.request_key = make_request_key(40);
    reserve_request.build_key = make_build_key(70);
    reserve_request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    reserve_request.requested_bytes = 32;
    reserve_request.lease_deadline_unix_ms = UINT64_C(4102444800000);

    std::vector<uint8_t> response;
    fastfs_ipc_frame_header header{};
    const bool reserve_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET,
        &reserve_request,
        sizeof(reserve_request),
        3,
        &response,
        &header);
    fastfs_service_budget_reservation_reply reservation;
    fastfs_service_budget_reservation_reply_init(&reservation);
    CHECK("SCM Service 将 reservation 写入 ledger",
          reserve_sent && copy_reply(response, &reservation) &&
          fastfs_service_budget_reservation_reply_is_valid(&reservation) &&
          reservation.status == FASTFS_STATUS_OK &&
          reservation.state == FASTFS_RESERVATION_GRANTED &&
          reservation.granted_bytes == 32);
    if (g_failures != 0) {
        CloseHandle(pipe);
        return 1;
    }

    fastfs_service_budget_reservation_request commit_request;
    fastfs_service_budget_reservation_request_init(&commit_request);
    commit_request.identity = reserve_request.identity;
    commit_request.reservation_id = reservation.reservation_id;
    commit_request.committed_bytes = 24;
    response.clear();
    const bool commit_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_COMMIT_BUDGET,
        &commit_request,
        sizeof(commit_request),
        4,
        &response,
        &header);
    fastfs_service_budget_reservation_reply committed;
    fastfs_service_budget_reservation_reply_init(&committed);
    CHECK("SCM Service 将 committed usage 写入 ledger",
          commit_sent && copy_reply(response, &committed) &&
          fastfs_service_budget_reservation_reply_is_valid(&committed) &&
          committed.status == FASTFS_STATUS_OK &&
          committed.state == FASTFS_RESERVATION_COMMITTED &&
          committed.committed_bytes == 24);
    if (g_failures == 0) {
        state.first_identity = reserve_request.identity;
        state.reservation_id = reservation.reservation_id;
        state.request_key = reserve_request.request_key;
        state.build_key = reserve_request.build_key;
        state.category = reserve_request.category;
        state.requested_bytes = reservation.requested_bytes;
        state.granted_bytes = reservation.granted_bytes;
        state.committed_bytes = committed.committed_bytes;
        state.lease_deadline_unix_ms = reservation.lease_deadline_unix_ms;
        state.phase = static_cast<uint32_t>(ExternalBudgetStatePhase::Committed);
        CHECK("持久化 SCM budget before 状态工件", write_external_state(state_path, state));
    }
    CloseHandle(pipe);
    std::printf("==== external SCM budget before: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}

int external_budget_after(const std::wstring &state_path)
{
    ExternalBudgetState state;
    CHECK("读取 SCM budget committed 状态",
          read_external_state(state_path, &state) &&
          state.phase == static_cast<uint32_t>(ExternalBudgetStatePhase::Committed) &&
          fastfs_service_budget_identity_is_valid(&state.first_identity) &&
          !fastfs_runtime_id_is_zero(&state.reservation_id));
    if (g_failures != 0) return 1;

    HANDLE pipe = connect_pipe(FASTFS_SERVICE_PIPE_NAME);
    CHECK("连接恢复后的 SCM Service pipe（budget after）", pipe != nullptr);
    if (pipe == nullptr) return 1;

    fastfs_service_budget_usage_request stale_usage;
    fastfs_service_budget_usage_request_init(&stale_usage);
    stale_usage.identity = state.first_identity;
    stale_usage.category = state.category;
    stale_usage.reserved_bytes = state.granted_bytes;
    stale_usage.committed_bytes = state.committed_bytes;
    std::vector<uint8_t> response;
    fastfs_ipc_frame_header header{};
    const bool stale_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_REPORT_USAGE,
        &stale_usage,
        sizeof(stale_usage),
        5,
        &response,
        &header);
    fastfs_service_budget_ack_reply stale_reply;
    fastfs_service_budget_ack_reply_init(&stale_reply);
    CHECK("SCM 重启后拒绝旧 epoch/token usage",
          stale_sent && copy_reply(response, &stale_reply) &&
          stale_reply.status == FASTFS_STATUS_ACCESS_DENIED);

    fastfs_runtime_id worker_id{};
    make_id(&worker_id, 10);
    fastfs_service_registration_reply lease;
    fastfs_service_registration_reply_init(&lease);
    CHECK("恢复后的 SCM Service 发放新 registration",
          registration(pipe, worker_id, 20, &lease) &&
          lease.service_epoch != state.first_identity.service_epoch &&
          !fastfs_runtime_id_equal(&lease.registration_token,
                                   &state.first_identity.registration_token));
    if (g_failures != 0) {
        CloseHandle(pipe);
        return 1;
    }

    fastfs_service_budget_identity current_identity;
    fastfs_service_budget_identity_init(&current_identity);
    current_identity.client_id = worker_id;
    current_identity.service_epoch = lease.service_epoch;
    current_identity.registration_token = lease.registration_token;

    fastfs_service_budget_usage_request pending_usage = stale_usage;
    pending_usage.identity = current_identity;
    response.clear();
    const bool pending_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_REPORT_USAGE,
        &pending_usage,
        sizeof(pending_usage),
        21,
        &response,
        &header);
    fastfs_service_budget_ack_reply pending_reply;
    fastfs_service_budget_ack_reply_init(&pending_reply);
    CHECK("新 registration 在 reconciliation 前拒绝 usage",
          pending_sent && copy_reply(response, &pending_reply) &&
          pending_reply.status == FASTFS_STATUS_ACCESS_DENIED);

    fastfs_service_budget_reconcile_request reconcile_request;
    fastfs_service_budget_reconcile_request_init(&reconcile_request);
    reconcile_request.identity = current_identity;
    reconcile_request.reservation_id = state.reservation_id;
    reconcile_request.request_key = state.request_key;
    reconcile_request.build_key = state.build_key;
    reconcile_request.category = state.category;
    reconcile_request.requested_bytes = state.requested_bytes;
    reconcile_request.granted_bytes = state.granted_bytes;
    reconcile_request.committed_bytes = state.committed_bytes;
    reconcile_request.lease_deadline_unix_ms = state.lease_deadline_unix_ms;
    response.clear();
    const bool reconcile_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RECONCILE_BUDGET,
        &reconcile_request,
        sizeof(reconcile_request),
        22,
        &response,
        &header);
    fastfs_service_budget_reservation_reply reconciled;
    fastfs_service_budget_reservation_reply_init(&reconciled);
    CHECK("新 registration 显式 reconciliation 后恢复 pending usage",
          reconcile_sent && copy_reply(response, &reconciled) &&
          fastfs_service_budget_reservation_reply_is_valid(&reconciled) &&
          reconciled.status == FASTFS_STATUS_OK &&
          reconciled.recovery_pending == 0 &&
          reconciled.service_epoch == lease.service_epoch &&
          reconciled.committed_bytes == state.committed_bytes);

    fastfs_service_budget_reservation_request release_request;
    fastfs_service_budget_reservation_request_init(&release_request);
    release_request.identity = current_identity;
    release_request.reservation_id = state.reservation_id;
    response.clear();
    const bool release_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RELEASE_BUDGET,
        &release_request,
        sizeof(release_request),
        23,
        &response,
        &header);
    fastfs_service_budget_reservation_reply released;
    fastfs_service_budget_reservation_reply_init(&released);
    CHECK("reconciliation 后释放 SCM committed 额度",
          release_sent && copy_reply(response, &released) &&
          fastfs_service_budget_reservation_reply_is_valid(&released) &&
          released.status == FASTFS_STATUS_OK &&
          released.state == FASTFS_RESERVATION_RELEASED);

    if (g_failures == 0) {
        state.phase = static_cast<uint32_t>(ExternalBudgetStatePhase::Reconciled);
        CHECK("持久化 SCM budget after 状态工件", write_external_state(state_path, state));
    }
    CloseHandle(pipe);
    std::printf("==== external SCM budget after: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}

int external_budget_cleanup(const std::wstring &state_path)
{
    ExternalBudgetState state;
    CHECK("读取 SCM budget cleanup 状态",
          read_external_state(state_path, &state) &&
          (state.phase == static_cast<uint32_t>(ExternalBudgetStatePhase::Prepared) ||
           state.phase == static_cast<uint32_t>(ExternalBudgetStatePhase::Committed) ||
           state.phase == static_cast<uint32_t>(ExternalBudgetStatePhase::Reconciled)));
    if (g_failures != 0) return 1;

    HANDLE pipe = connect_pipe(FASTFS_SERVICE_PIPE_NAME);
    if (pipe != nullptr) {
        CloseHandle(pipe);
        CHECK("cleanup 前 SCM Service 已停止", false);
        return 1;
    }

    std::wstring config_path;
    std::wstring ledger_path;
    CHECK("解析 SCM budget cleanup 固定路径",
          external_budget_paths(&config_path, &ledger_path));
    if (g_failures == 0) {
        CHECK("仅移除本轮创建的 budget config/ledger/state",
              remove_external_file(config_path) &&
              remove_external_file(ledger_path) &&
              remove_external_file(state_path));
    }
    std::printf("==== external SCM budget cleanup: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char **argv)
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc >= 2) {
        const std::wstring state_path = external_state_path(
            argc >= 3 ? argv[2] : nullptr);
        if (state_path.empty()) {
            std::printf("FAIL: external budget state path must be ASCII\n");
            return 1;
        }
        if (std::strcmp(argv[1], "--external-scm-prepare") == 0)
            return external_budget_prepare(state_path);
        if (std::strcmp(argv[1], "--external-scm-before") == 0)
            return external_budget_before(state_path);
        if (std::strcmp(argv[1], "--external-scm-after") == 0)
            return external_budget_after(state_path);
        if (std::strcmp(argv[1], "--external-scm-cleanup") == 0)
            return external_budget_cleanup(state_path);
        std::printf("FAIL: unknown external budget mode: %s\n", argv[1]);
        return 1;
    }
    std::printf("==== FA05-PROD-03C Service budget process restart ====\n");
    const std::wstring module = module_directory();
    wchar_t current_directory[MAX_PATH] = {};
    const DWORD current_length = GetCurrentDirectoryW(
        MAX_PATH, current_directory);
    const std::wstring root =
        (current_length != 0 && current_length < MAX_PATH
             ? std::wstring(current_directory, current_length) + L"\\"
             : std::wstring()) +
        L"p0.3c-service-budget-restart-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring service_root = root + L"\\PlyFS\\service";
    CHECK("创建隔离 ProgramData/service 根",
          !module.empty() && ensure_directory(root) &&
          ensure_directory(root + L"\\FastFS") &&
          ensure_directory(service_root));

    fastfs::service::ResourceBudgetConfiguration configuration;
    configuration.limits[2] = fastfs::service::BudgetLimit{64, 96};
    std::string error;
    CHECK("写入真实 Service 将读取的预算配置",
          fastfs::service::write_resource_budget_configuration(
              service_root + L"\\resource-budget.cfg",
              configuration,
              &error));

    const std::wstring service_path =
        module + L"\\fastfs-service-reconcile-test.exe";
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"budget-restart." + std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring event_prefix = L"Local\\FastFS.Test." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    PROCESS_INFORMATION first_process{};
    HANDLE first_event = nullptr;
    CHECK("启动第一次真实 Service console 进程",
          start_service_process(service_path,
                                root,
                                event_prefix + L".1",
                                pipe_name,
                                &first_process,
                                &first_event));
    HANDLE first_pipe = connect_pipe(pipe_name);
    CHECK("第一次 Service pipe 可连接",
          first_pipe != nullptr);

    fastfs_runtime_id worker_id{};
    make_id(&worker_id, 10);
    fastfs_service_registration_reply first_lease;
    fastfs_service_registration_reply_init(&first_lease);
    CHECK("第一次 Service 完成 Worker registration",
          first_pipe != nullptr &&
          registration(first_pipe, worker_id, 1, &first_lease));

    fastfs_service_budget_reserve_request reserve_request;
    fastfs_service_budget_reserve_request_init(&reserve_request);
    reserve_request.identity.client_id = worker_id;
    reserve_request.identity.service_epoch = first_lease.service_epoch;
    reserve_request.identity.registration_token = first_lease.registration_token;
    reserve_request.request_key = make_request_key(40);
    reserve_request.build_key = make_build_key(70);
    reserve_request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    reserve_request.requested_bytes = 32;
    reserve_request.lease_deadline_unix_ms = UINT64_C(4102444800000);
    std::vector<uint8_t> response;
    fastfs_ipc_frame_header header{};
    const bool reserve_sent = first_pipe != nullptr && transact(
        first_pipe,
        FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET,
        &reserve_request,
        sizeof(reserve_request),
        3,
        &response,
        &header);
    fastfs_service_budget_reservation_reply reservation;
    fastfs_service_budget_reservation_reply_init(&reservation);
    CHECK("第一次 Service 将 reservation 写入 ledger",
          reserve_sent && copy_reply(response, &reservation) &&
          fastfs_service_budget_reservation_reply_is_valid(&reservation) &&
          reservation.status == FASTFS_STATUS_OK &&
          reservation.state == FASTFS_RESERVATION_GRANTED);

    fastfs_service_budget_reservation_request commit_request;
    fastfs_service_budget_reservation_request_init(&commit_request);
    commit_request.identity = reserve_request.identity;
    commit_request.reservation_id = reservation.reservation_id;
    commit_request.committed_bytes = 24;
    response.clear();
    const bool commit_sent = first_pipe != nullptr && transact(
        first_pipe,
        FASTFS_SERVICE_MESSAGE_COMMIT_BUDGET,
        &commit_request,
        sizeof(commit_request),
        4,
        &response,
        &header);
    fastfs_service_budget_reservation_reply committed;
    fastfs_service_budget_reservation_reply_init(&committed);
    CHECK("第一次 Service 将 committed 状态持久化",
          commit_sent && copy_reply(response, &committed) &&
          committed.status == FASTFS_STATUS_OK &&
          committed.state == FASTFS_RESERVATION_COMMITTED &&
          committed.committed_bytes == 24);
    if (first_pipe != nullptr) CloseHandle(first_pipe);
    CHECK("第一次 Service 优雅停止并 flush ledger",
          stop_service_process(&first_process, first_event));
    first_event = nullptr;

    PROCESS_INFORMATION second_process{};
    HANDLE second_event = nullptr;
    CHECK("使用同一 ProgramData 启动第二次 Service",
          start_service_process(service_path,
                                root,
                                event_prefix + L".2",
                                pipe_name,
                                &second_process,
                                &second_event));
    HANDLE second_pipe = connect_pipe(pipe_name);
    CHECK("第二次 Service pipe 可连接",
          second_pipe != nullptr);

    fastfs_service_budget_usage_request stale_usage;
    fastfs_service_budget_usage_request_init(&stale_usage);
    stale_usage.identity = reserve_request.identity;
    stale_usage.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    stale_usage.reserved_bytes = 32;
    stale_usage.committed_bytes = 24;
    response.clear();
    const bool stale_sent = second_pipe != nullptr && transact(
        second_pipe,
        FASTFS_SERVICE_MESSAGE_REPORT_USAGE,
        &stale_usage,
        sizeof(stale_usage),
        5,
        &response,
        &header);
    fastfs_service_budget_ack_reply stale_reply;
    fastfs_service_budget_ack_reply_init(&stale_reply);
    CHECK("旧 Service epoch/token 在新进程被拒",
          stale_sent && copy_reply(response, &stale_reply) &&
          stale_reply.status == FASTFS_STATUS_ACCESS_DENIED);

    fastfs_service_registration_reply second_lease;
    fastfs_service_registration_reply_init(&second_lease);
    CHECK("第二次 Service 为同一 Worker 发放新 registration",
          second_pipe != nullptr &&
          registration(second_pipe, worker_id, 20, &second_lease) &&
          second_lease.service_epoch != first_lease.service_epoch &&
          !fastfs_runtime_id_equal(&second_lease.registration_token,
                                   &first_lease.registration_token));

    fastfs_service_budget_usage_request pending_usage = stale_usage;
    pending_usage.identity.service_epoch = second_lease.service_epoch;
    pending_usage.identity.registration_token = second_lease.registration_token;
    response.clear();
    const bool pending_sent = second_pipe != nullptr && transact(
        second_pipe,
        FASTFS_SERVICE_MESSAGE_REPORT_USAGE,
        &pending_usage,
        sizeof(pending_usage),
        21,
        &response,
        &header);
    fastfs_service_budget_ack_reply pending_reply;
    fastfs_service_budget_ack_reply_init(&pending_reply);
    CHECK("新 registration 在 reconciliation 前不能报告 usage",
          pending_sent && copy_reply(response, &pending_reply) &&
          pending_reply.status == FASTFS_STATUS_ACCESS_DENIED);

    fastfs_service_budget_reconcile_request reconcile_request;
    fastfs_service_budget_reconcile_request_init(&reconcile_request);
    reconcile_request.identity = pending_usage.identity;
    reconcile_request.reservation_id = reservation.reservation_id;
    reconcile_request.request_key = reserve_request.request_key;
    reconcile_request.build_key = reserve_request.build_key;
    reconcile_request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    reconcile_request.requested_bytes = reservation.requested_bytes;
    reconcile_request.granted_bytes = reservation.granted_bytes;
    reconcile_request.committed_bytes = committed.committed_bytes;
    reconcile_request.lease_deadline_unix_ms = reservation.lease_deadline_unix_ms;
    response.clear();
    const bool reconcile_sent = second_pipe != nullptr && transact(
        second_pipe,
        FASTFS_SERVICE_MESSAGE_RECONCILE_BUDGET,
        &reconcile_request,
        sizeof(reconcile_request),
        22,
        &response,
        &header);
    fastfs_service_budget_reservation_reply reconciled;
    fastfs_service_budget_reservation_reply_init(&reconciled);
    CHECK("新 registration 必须显式 reconciliation 后才恢复",
          reconcile_sent && copy_reply(response, &reconciled) &&
          reconciled.status == FASTFS_STATUS_OK &&
          reconciled.recovery_pending == 0 &&
          reconciled.service_epoch == second_lease.service_epoch);

    fastfs_service_budget_reservation_request release_request;
    fastfs_service_budget_reservation_request_init(&release_request);
    release_request.identity = pending_usage.identity;
    release_request.reservation_id = reservation.reservation_id;
    response.clear();
    const bool release_sent = second_pipe != nullptr && transact(
        second_pipe,
        FASTFS_SERVICE_MESSAGE_RELEASE_BUDGET,
        &release_request,
        sizeof(release_request),
        23,
        &response,
        &header);
    fastfs_service_budget_reservation_reply released;
    fastfs_service_budget_reservation_reply_init(&released);
    CHECK("reconciliation 后释放 committed 额度",
          release_sent && copy_reply(response, &released) &&
          released.status == FASTFS_STATUS_OK &&
          released.state == FASTFS_RESERVATION_RELEASED);
    if (second_pipe != nullptr) CloseHandle(second_pipe);
    CHECK("第二次 Service 优雅停止",
          stop_service_process(&second_process, second_event));
    second_event = nullptr;

    std::printf("==== FA05-PROD-03C Service budget process restart: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
