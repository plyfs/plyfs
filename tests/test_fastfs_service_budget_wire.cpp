/**
 * FA05-PROD-03 Service budget wire 专项。
 *
 * 在当前用户进程内启动真实 ServicePipeServer，验证 Worker registration
 * 绑定后的 reserve/commit/release/usage/pressure 控制消息。测试不创建
 * 文件数据 RPC、不启动 Worker/Frontend，也不触碰 SCM。
 */

#include "runtime/service/service_pipe_server.h"
#include "runtime/service/service_protocol.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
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

uint64_t current_unix_ms()
{
    FILETIME file_time{};
    GetSystemTimeAsFileTime(&file_time);
    ULARGE_INTEGER value{};
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    constexpr uint64_t k_windows_epoch_ms = UINT64_C(11644473600000);
    const uint64_t milliseconds = value.QuadPart / UINT64_C(10000);
    return milliseconds > k_windows_epoch_ms
        ? milliseconds - k_windows_epoch_ms
        : 0;
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD request = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (WriteFile(pipe, bytes + offset, request, &written, nullptr) == FALSE ||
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
        const DWORD request = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (ReadFile(pipe, bytes + offset, request, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

/*
 * 本专项必须在**唯一隔离 pipe** 上跑：固定生产 pipe（\\.\pipe\plyfs-service-v1）
 * 可能被运行中的固定 FastFS Service 持有，请求会打到另一进程的旧二进制，
 * 表现为注册链路第一步即被拒。隔离 pipe 前缀是既有的测试约定。
 */
std::wstring unique_pipe()
{
    return std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"budget-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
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
    try {
        response_payload->resize(response_header->payload_size);
    } catch (...) {
        return false;
    }
    return read_all(pipe,
                    response_payload->data(),
                    response_payload->size());
}

bool copy_registration_reply(const std::vector<uint8_t> &payload,
                             fastfs_service_registration_reply *out)
{
    if (out == nullptr || payload.size() != sizeof(*out)) return false;
    std::memcpy(out, payload.data(), sizeof(*out));
    return fastfs_service_registration_reply_is_valid(out);
}

bool copy_reservation_reply(const std::vector<uint8_t> &payload,
                            fastfs_service_budget_reservation_reply *out)
{
    if (out == nullptr || payload.size() != sizeof(*out)) return false;
    std::memcpy(out, payload.data(), sizeof(*out));
    return fastfs_service_budget_reservation_reply_is_valid(out);
}

} // namespace

int main()
{
    using namespace fastfs::service;
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("==== FA05-PROD-03 FastFS Service budget wire ====\n");

    ServiceLifecycle lifecycle;
    CHECK("Service lifecycle 可启动", lifecycle.start());
    const std::wstring pipe_name = unique_pipe();
    ServicePipeServer server(lifecycle, pipe_name);
    CHECK("仅为 Object category 配置测试 hard budget",
          server.set_resource_limit(ResourceCategory::Object, 64, 96));
    CHECK("启动真实 Service pipe server", server.start());

    HANDLE pipe = connect_pipe(pipe_name);
    CHECK("Worker 可连接隔离 Service pipe", pipe != nullptr);

    fastfs_runtime_id worker_id{};
    make_id(&worker_id, 10);
    fastfs_service_registration_request registration_request;
    fastfs_service_registration_request_init(&registration_request);
    registration_request.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    registration_request.client_id = worker_id;
    std::vector<uint8_t> response;
    fastfs_ipc_frame_header response_header{};
    const bool registered = pipe != nullptr &&
        transact(pipe,
                 FASTFS_SERVICE_MESSAGE_REGISTER_WORKER,
                 &registration_request,
                 sizeof(registration_request),
                 1,
                 &response,
                 &response_header);
    fastfs_service_registration_reply challenge{};
    CHECK("Worker registration 返回 challenge",
          registered && copy_registration_reply(response, &challenge) &&
          challenge.status == FASTFS_STATUS_OK &&
          challenge.service_epoch != 0 &&
          fastfs_runtime_id_equal(&challenge.client_id, &worker_id) &&
          !fastfs_runtime_id_is_zero(&challenge.challenge) &&
          fastfs_runtime_id_is_zero(&challenge.registration_token));

    fastfs_service_registration_request complete_request;
    fastfs_service_registration_request_init(&complete_request);
    complete_request.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    complete_request.client_id = worker_id;
    complete_request.service_epoch = challenge.service_epoch;
    complete_request.challenge = challenge.challenge;
    response.clear();
    const bool completed = registered &&
        transact(pipe,
                 FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION,
                 &complete_request,
                 sizeof(complete_request),
                 2,
                 &response,
                 &response_header);
    fastfs_service_registration_reply lease{};
    CHECK("Worker registration 完成并绑定 participant",
          completed && copy_registration_reply(response, &lease) &&
          lease.status == FASTFS_STATUS_OK &&
          lease.service_epoch == challenge.service_epoch &&
          fastfs_runtime_id_equal(&lease.client_id, &worker_id) &&
          fastfs_runtime_id_is_zero(&lease.challenge) &&
          !fastfs_runtime_id_is_zero(&lease.registration_token));

    fastfs_service_budget_reserve_request reserve_request;
    fastfs_service_budget_reserve_request_init(&reserve_request);
    reserve_request.identity.client_id = worker_id;
    reserve_request.identity.service_epoch = lease.service_epoch;
    reserve_request.identity.registration_token = lease.registration_token;
    reserve_request.request_key = make_request_key(40);
    reserve_request.build_key = make_build_key(70);
    reserve_request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    reserve_request.requested_bytes = 64;
    reserve_request.lease_deadline_unix_ms = current_unix_ms() + 60000;
    response.clear();
    const bool reserved = completed &&
        transact(pipe,
                 FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET,
                 &reserve_request,
                 sizeof(reserve_request),
                 3,
                 &response,
                 &response_header);
    fastfs_service_budget_reservation_reply reservation_reply{};
    CHECK("合法 reserve 返回固定 reservation 事实",
          reserved && copy_reservation_reply(response, &reservation_reply) &&
          reservation_reply.status == FASTFS_STATUS_OK &&
          reservation_reply.service_epoch == lease.service_epoch &&
          reservation_reply.category == FASTFS_BUDGET_CATEGORY_OBJECT &&
          reservation_reply.state == FASTFS_RESERVATION_GRANTED &&
          reservation_reply.requested_bytes == 64 &&
          reservation_reply.granted_bytes == 64 &&
          reservation_reply.committed_bytes == 0 &&
          fastfs_build_key_is_valid(&reservation_reply.build_key));

    response.clear();
    const bool duplicate = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET,
        &reserve_request,
        sizeof(reserve_request),
        4,
        &response,
        &response_header);
    fastfs_service_budget_reservation_reply duplicate_reply{};
    CHECK("相同 budget request key 重放同一 reservation",
          duplicate && copy_reservation_reply(response, &duplicate_reply) &&
          duplicate_reply.status == FASTFS_STATUS_OK &&
          fastfs_runtime_id_equal(&duplicate_reply.reservation_id,
                                  &reservation_reply.reservation_id));

    fastfs_service_budget_reserve_request conflict_request = reserve_request;
    conflict_request.requested_bytes = 32;
    response.clear();
    const bool conflict = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET,
        &conflict_request,
        sizeof(conflict_request),
        5,
        &response,
        &response_header);
    fastfs_service_budget_reservation_reply conflict_reply{};
    CHECK("相同 budget key 的不同参数返回 protocol 冲突",
          conflict && copy_reservation_reply(response, &conflict_reply) &&
          conflict_reply.status == FASTFS_STATUS_PROTOCOL);

    fastfs_service_budget_reserve_request over_budget = reserve_request;
    over_budget.request_key = make_request_key(41);
    over_budget.requested_bytes = 40;
    response.clear();
    const bool over_budget_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET,
        &over_budget,
        sizeof(over_budget),
        6,
        &response,
        &response_header);
    fastfs_service_budget_reservation_reply over_budget_reply{};
    CHECK("超过 hard budget 的 reserve 返回 BUSY",
          over_budget_sent &&
          copy_reservation_reply(response, &over_budget_reply) &&
          over_budget_reply.status == FASTFS_STATUS_BUSY);

    fastfs_service_budget_reservation_request commit_request;
    fastfs_service_budget_reservation_request_init(&commit_request);
    commit_request.identity = reserve_request.identity;
    commit_request.reservation_id = reservation_reply.reservation_id;
    commit_request.committed_bytes = 32;
    response.clear();
    const bool committed = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_COMMIT_BUDGET,
        &commit_request,
        sizeof(commit_request),
        7,
        &response,
        &response_header);
    fastfs_service_budget_reservation_reply committed_reply{};
    CHECK("commit 返回 committed 记账且不超过 granted",
          committed && copy_reservation_reply(response, &committed_reply) &&
          committed_reply.status == FASTFS_STATUS_OK &&
          committed_reply.state == FASTFS_RESERVATION_COMMITTED &&
          committed_reply.committed_bytes == 32);

    fastfs_service_budget_usage_request usage_request;
    fastfs_service_budget_usage_request_init(&usage_request);
    usage_request.identity = reserve_request.identity;
    usage_request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    usage_request.reserved_bytes = 32;
    usage_request.committed_bytes = 32;
    usage_request.pinned_bytes = 16;
    response.clear();
    const bool usage_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_REPORT_USAGE,
        &usage_request,
        sizeof(usage_request),
        8,
        &response,
        &response_header);
    fastfs_service_budget_ack_reply usage_reply{};
    if (response.size() == sizeof(usage_reply)) {
        std::memcpy(&usage_reply, response.data(), sizeof(usage_reply));
    }
    CHECK("usage report 返回当前 participant ack",
          usage_sent && response.size() == sizeof(usage_reply) &&
          fastfs_service_budget_ack_reply_is_valid(&usage_reply) &&
          usage_reply.status == FASTFS_STATUS_OK);

    fastfs_service_budget_reconcile_request reconcile_request;
    fastfs_service_budget_reconcile_request_init(&reconcile_request);
    reconcile_request.identity = reserve_request.identity;
    reconcile_request.reservation_id = reservation_reply.reservation_id;
    reconcile_request.request_key = reserve_request.request_key;
    reconcile_request.build_key = reserve_request.build_key;
    reconcile_request.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    reconcile_request.requested_bytes = reserve_request.requested_bytes;
    reconcile_request.granted_bytes = reservation_reply.granted_bytes;
    reconcile_request.committed_bytes = committed_reply.committed_bytes;
    reconcile_request.lease_deadline_unix_ms =
        reservation_reply.lease_deadline_unix_ms;
    response.clear();
    const bool reconciled = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RECONCILE_BUDGET,
        &reconcile_request,
        sizeof(reconcile_request),
        81,
        &response,
        &response_header);
    fastfs_service_budget_reservation_reply reconciled_reply{};
    CHECK("显式 reconciliation wire 返回完整 reservation 事实",
          reconciled && copy_reservation_reply(response, &reconciled_reply) &&
          reconciled_reply.status == FASTFS_STATUS_OK &&
          reconciled_reply.recovery_pending == 0 &&
          reconciled_reply.state == FASTFS_RESERVATION_COMMITTED &&
          fastfs_runtime_id_equal(&reconciled_reply.reservation_id,
                                  &reservation_reply.reservation_id));

    fastfs_service_budget_pressure_request pressure_request;
    fastfs_service_budget_pressure_request_init(&pressure_request);
    pressure_request.identity = reserve_request.identity;
    response.clear();
    const bool pressure_sent = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_GET_PRESSURE,
        &pressure_request,
        sizeof(pressure_request),
        9,
        &response,
        &response_header);
    fastfs_service_budget_pressure_reply pressure_reply{};
    if (response.size() == sizeof(pressure_reply)) {
        std::memcpy(&pressure_reply, response.data(), sizeof(pressure_reply));
    }
    CHECK("pressure 返回固定总额和 committed 视图",
          pressure_sent && response.size() == sizeof(pressure_reply) &&
          fastfs_service_budget_pressure_reply_is_valid(&pressure_reply) &&
          pressure_reply.status == FASTFS_STATUS_OK &&
          pressure_reply.total_committed_bytes == 32 &&
          pressure_reply.total_hard_bytes == 96);

    fastfs_service_budget_reservation_request release_request;
    fastfs_service_budget_reservation_request_init(&release_request);
    release_request.identity = reserve_request.identity;
    release_request.reservation_id = reservation_reply.reservation_id;
    response.clear();
    const bool released = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RELEASE_BUDGET,
        &release_request,
        sizeof(release_request),
        10,
        &response,
        &response_header);
    fastfs_service_budget_reservation_reply released_reply{};
    CHECK("release 释放 committed 记账并返回 Released",
          released && copy_reservation_reply(response, &released_reply) &&
          released_reply.status == FASTFS_STATUS_OK &&
          released_reply.state == FASTFS_RESERVATION_RELEASED);

    response.clear();
    const bool duplicate_release = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RELEASE_BUDGET,
        &release_request,
        sizeof(release_request),
        11,
        &response,
        &response_header);
    fastfs_service_budget_reservation_reply duplicate_release_reply{};
    CHECK("重复 release 保持幂等",
          duplicate_release &&
          copy_reservation_reply(response, &duplicate_release_reply) &&
          duplicate_release_reply.status == FASTFS_STATUS_OK &&
          duplicate_release_reply.state == FASTFS_RESERVATION_RELEASED);

    fastfs_service_budget_reserve_request forged_request = reserve_request;
    forged_request.request_key = make_request_key(42);
    make_id(&forged_request.identity.registration_token, 90);
    response.clear();
    const bool forged = transact(
        pipe,
        FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET,
        &forged_request,
        sizeof(forged_request),
        12,
        &response,
        &response_header);
    fastfs_service_budget_reservation_reply forged_reply{};
    CHECK("伪造 registration token 被 Service 拒绝",
          forged && copy_reservation_reply(response, &forged_reply) &&
          forged_reply.status == FASTFS_STATUS_ACCESS_DENIED &&
          (response_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);

    if (pipe != nullptr) CloseHandle(pipe);
    lifecycle.request_stop();
    server.stop();
    lifecycle.finish();

    std::printf("==== FA05-PROD-03 Service budget wire: %d/%d passed ====\n",
                g_tests - g_failures,
                g_tests);
    return g_failures == 0 ? 0 : 1;
}
