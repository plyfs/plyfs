/**
 * FA03A Service Host 普通用户专项：生命周期和控制协议。
 *
 * 不安装/启动 SCM 服务，不创建固定生产 named pipe；内部队列桥接只使用唯一 test pipe，
 * 不加载插件、不打开 source，也不启动 Worker。
 */

#include "runtime/service/service_lifecycle.h"
#include "runtime/service/service_host.h"
#include "runtime/service/service_protocol.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"

#include <windows.h>

#include <cstdio>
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

std::wstring unique_test_root()
{
    return L"p0.10-service-host-" + std::to_wstring(GetCurrentProcessId()) +
           L"-" + std::to_wstring(GetTickCount64());
}

bool make_directory(const std::wstring &path)
{
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
           GetLastError() == ERROR_ALREADY_EXISTS;
}

std::wstring isolated_service_pipe(unsigned index)
{
    return std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64()) + L"." + std::to_wstring(index);
}

bool write_bytes(const std::wstring &path, const std::vector<uint8_t> &bytes)
{
    HANDLE file = CreateFileW(path.c_str(),
                              GENERIC_WRITE,
                              0,
                              nullptr,
                              CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool result = WriteFile(file,
                                  bytes.data(),
                                  static_cast<DWORD>(bytes.size()),
                                  &written,
                                  nullptr) != FALSE &&
                        written == bytes.size();
    CloseHandle(file);
    return result;
}

fastfs_runtime_id make_id(uint8_t seed)
{
    fastfs_runtime_id result;
    fastfs_runtime_id_init(&result);
    for (size_t index = 0; index != sizeof(result.bytes); ++index) {
        result.bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
    return result;
}

fastfs::service::GenerationAuthorityManifest make_manifest()
{
    using namespace fastfs::service;
    GenerationAuthorityManifest result;
    result.mount_id = make_id(140);
    result.view_id = make_id(160);
    result.current_generation_id = make_id(180);
    result.revision = 1;
    result.service_epoch = 77;
    result.owner_lease_id = make_id(200);
    result.state = GenerationAuthorityState::Active;
    for (size_t index = 0; index != result.artifact_digest.size(); ++index) {
        result.artifact_digest[index] = static_cast<uint8_t>(index + 11);
    }
    return result;
}

} // namespace

int main()
{
    using namespace fastfs::service;
    std::printf("==== FA03A FastFS Service Host contract ====\n");

    fastfs::service::ServiceHost host;
    CHECK("ServiceHost 与 Service security 共享同一非零 epoch",
          host.service_epoch() != 0 &&
          host.service_epoch() == host.authority_epoch() &&
          host.authority_ready());
    std::string recovery_test_error;
    CHECK("production Service core 不允许跳过持久 Worker 启动恢复",
          !host.configure_test_skip_persistent_worker_recovery(
              &recovery_test_error));
    host.stop();
    CHECK("ServiceHost stop 对 authority 做幂等 fence 并保留不可用状态",
          !host.authority_ready() &&
          host.service_epoch() == host.authority_epoch());

    fastfs::service::ServiceLifecycle lifecycle;
    CHECK("初始状态为 Created",
          lifecycle.state() == fastfs::service::LifecycleState::Created);
    CHECK("start 进入 Running",
          lifecycle.start() &&
          lifecycle.state() == fastfs::service::LifecycleState::Running &&
          lifecycle.wire_state() == FASTFS_SERVICE_STATE_RUNNING);
    CHECK("重复 start 幂等",
          lifecycle.start() &&
          lifecycle.state() == fastfs::service::LifecycleState::Running);
    CHECK("stop 从 Running 进入 Draining",
          lifecycle.request_stop() &&
          lifecycle.state() == fastfs::service::LifecycleState::Draining &&
          lifecycle.wire_state() == FASTFS_SERVICE_STATE_DRAINING);
    CHECK("重复 stop 幂等",
          lifecycle.request_stop() &&
          lifecycle.state() == fastfs::service::LifecycleState::Draining);
    CHECK("finish 进入 Stopped",
          lifecycle.finish() &&
          lifecycle.state() == fastfs::service::LifecycleState::Stopped &&
          lifecycle.wire_state() == FASTFS_SERVICE_STATE_STOPPED);
    CHECK("重复 finish 幂等",
          lifecycle.finish() &&
          lifecycle.state() == fastfs::service::LifecycleState::Stopped);

    fastfs_service_hello hello;
    fastfs_service_hello_init(&hello);
    hello.client_kind = FASTFS_SERVICE_CLIENT_TEST;
    CHECK("hello 默认版本和 client kind 有效",
          fastfs_service_hello_is_valid(&hello));
    hello.protocol_version++;
    CHECK("未知 hello protocol version 被拒绝",
          !fastfs_service_hello_is_valid(&hello));

    fastfs_service_reply reply;
    fastfs_service_reply_init(&reply);
    reply.service_state = FASTFS_SERVICE_STATE_RUNNING;
    CHECK("reply 状态和版本有效",
          fastfs_service_reply_is_valid(&reply) &&
          reply.status == FASTFS_STATUS_OK &&
          reply.capabilities == FASTFS_SERVICE_CAPABILITIES);
    reply.service_state = 99;
    CHECK("未知 service state 被拒绝",
          !fastfs_service_reply_is_valid(&reply));

    CHECK("FA03A 固定 pipe 名称和 bounded payload 已定义",
          FASTFS_SERVICE_PIPE_NAME[0] == L'\\' &&
          FASTFS_SERVICE_MAX_PAYLOAD <= FASTFS_IPC_MAX_PAYLOAD_DEFAULT &&
          FASTFS_SERVICE_MAX_FRAME > FASTFS_SERVICE_MAX_PAYLOAD);
    CHECK("Service 只公告受限持久控制面，不公告数据面 capability",
          FASTFS_SERVICE_CAPABILITIES ==
              (FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1 |
               FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1 |
               FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1));

    ServiceLifecycle worker_queue_lifecycle;
    const std::wstring worker_queue_pipe_name = isolated_service_pipe(91);
    ServicePipeServer worker_queue_server(
        worker_queue_lifecycle, worker_queue_pipe_name);
    HANDLE worker_task_done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    DWORD listener_before_start_error = ERROR_SUCCESS;
    const bool listener_wait_before_start =
        worker_queue_server.wait_until_listening(
            50, &listener_before_start_error);
    const bool worker_queue_started = worker_task_done != nullptr &&
        worker_queue_lifecycle.start() && worker_queue_server.start();
    DWORD listener_error = ERROR_SUCCESS;
    const bool worker_listener_ready = worker_queue_started &&
        worker_queue_server.wait_until_listening(5000, &listener_error);
    CHECK("未启动的 Service pipe 不报告 listener ready",
          !listener_wait_before_start &&
          listener_before_start_error != ERROR_SUCCESS);
    CHECK("唯一 test pipe 启动 queue 且 bounded listener 已就绪",
          worker_queue_started && worker_listener_ready);
    ServiceWorkerLaunchQueue::Reservation worker_queue_reservation;
    const fastfs_status_t reservation_status = worker_listener_ready
        ? worker_queue_server.reserve_worker_launch_queue_slot(
              &worker_queue_reservation)
        : FASTFS_STATUS_INTERNAL;
    CHECK("ServiceHost 内部桥接可预留 Worker launch queue capacity",
          reservation_status == FASTFS_STATUS_OK &&
          worker_queue_reservation.active());
    fastfs_status_t queued_status = FASTFS_STATUS_INTERNAL;
    if (reservation_status == FASTFS_STATUS_OK) {
        queued_status = worker_queue_reservation.commit(
            [worker_task_done](HANDLE) { SetEvent(worker_task_done); });
    }
    CHECK("reserved task 经同一有界 executor 执行且不需要 wire handler",
          queued_status == FASTFS_STATUS_OK &&
          WaitForSingleObject(worker_task_done, 5000) == WAIT_OBJECT_0);

    PeerIdentity invalid_worker_identity;
    HANDLE non_process_handle = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    fastfs_worker_id unadmitted_worker_id = make_id(0xa5);
    DWORD admission_error = ERROR_SUCCESS;
    const bool unadmitted_process_accepted = worker_listener_ready &&
        worker_queue_server.admit_service_owned_worker_process(
            unadmitted_worker_id, non_process_handle,
            invalid_worker_identity, &admission_error);
    CHECK("非进程 HANDLE/无效身份不能进入 Worker admission",
          non_process_handle != nullptr && !unadmitted_process_accepted &&
          !worker_queue_server.is_service_owned_worker_registered(
              unadmitted_worker_id, invalid_worker_identity,
              worker_queue_server.service_epoch()) &&
          !worker_queue_server.rollback_service_owned_worker_process_admission(
              unadmitted_worker_id, invalid_worker_identity));
    RegistrationLease missing_worker_registration;
    CHECK("缺失 READY token 的 registration lease fail closed",
          !worker_queue_server.is_service_owned_worker_registration_active(
              missing_worker_registration));
    if (non_process_handle != nullptr) CloseHandle(non_process_handle);
    worker_queue_server.stop();
    worker_queue_lifecycle.request_stop();
    worker_queue_lifecycle.finish();
    if (worker_task_done != nullptr) CloseHandle(worker_task_done);

    ServiceLifecycle owner_provider_lifecycle;
    ServicePipeServer owner_provider(
        owner_provider_lifecycle, isolated_service_pipe(90));
    fastfs::shared_content_store::OwnerPinIntent unbound_owner_intent;
    auto owner_release_state = fastfs::shared_content_store::
        OwnerPinReleaseProofState::Released;
    std::string owner_provider_error;
    CHECK("OwnerPin REMOVE provider 未启动且无隔离 Store 时 fail closed",
          !owner_provider.release_machine_store_owner_pin_after_verified_worker_exit(
              nullptr, unbound_owner_intent, &owner_release_state, nullptr,
              &owner_provider_error) &&
          owner_release_state == fastfs::shared_content_store::
              OwnerPinReleaseProofState::Unproven &&
          !owner_provider_error.empty());

    const std::wstring program_data_root = unique_test_root();
    const std::wstring fastfs_root = program_data_root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring recovery_root = service_root + L"\\recovery";
    CHECK("ServiceHost recovery 测试目录创建成功",
          make_directory(program_data_root) &&
          make_directory(fastfs_root) &&
          make_directory(service_root) &&
          make_directory(recovery_root));
    const std::wstring old_program_data = [] {
        wchar_t buffer[MAX_PATH] = {};
        const DWORD length = GetEnvironmentVariableW(
            L"ProgramData", buffer, MAX_PATH);
        return std::wstring(buffer, length);
    }();
    const bool had_program_data = GetEnvironmentVariableW(
        L"ProgramData", nullptr, 0) != 0;
    SetEnvironmentVariableW(L"ProgramData", program_data_root.c_str());
    const auto persisted = make_manifest();
    const GenerationAuthorityKey persisted_key{
        persisted.mount_id, persisted.view_id};
    std::wstring persisted_path;
    CHECK("ServiceHost recovery record 规范路径生成成功",
          generation_authority_record_path(recovery_root,
                                            persisted_key,
                                            &persisted_path) &&
          publish_generation_authority_manifest(persisted_path,
                                                persisted,
                                                0,
                                                persisted.service_epoch));
    ServiceHost recovered_host(isolated_service_pipe(1));
    CHECK("ServiceHost 只消费固定 recovery 目录",
          recovered_host.authority_recovery_directory() == recovery_root);
    CHECK("ServiceHost 启动前恢复 verified current 并完成新 epoch rebind",
          recovered_host.start() &&
          recovered_host.authority_ready() &&
          recovered_host.authority_epoch() != persisted.service_epoch);
    VerifiedGenerationAuthorityRecord recovered_record;
    CHECK("ServiceHost recovery 持久化新 epoch/revision 且 record 可重开",
          read_verified_generation_authority_manifest(
              persisted_path, &recovered_record) &&
          recovered_record.manifest().revision == persisted.revision + 1 &&
          recovered_record.manifest().service_epoch ==
              recovered_host.authority_epoch() &&
          !fastfs_runtime_id_equal(
              &recovered_record.manifest().owner_lease_id,
              &persisted.owner_lease_id));
    recovered_host.request_stop();
    recovered_host.stop();
    std::vector<uint8_t> recovered_bytes;
    CHECK("非规范同 key recovery candidate fail-closed 且保留现场",
          encode_generation_authority_manifest(
              recovered_record.manifest(), &recovered_bytes) &&
          write_bytes(recovery_root + L"\\duplicate.fga", recovered_bytes) &&
          [&] {
              ServiceHost duplicate_host(isolated_service_pipe(2));
              const bool failed = !duplicate_host.start() &&
                                  !duplicate_host.authority_ready();
              const DWORD attributes = GetFileAttributesW(
                  (recovery_root + L"\\duplicate.fga").c_str());
              return failed && attributes != INVALID_FILE_ATTRIBUTES;
          }());
    const std::wstring corrupt_program_data_root = unique_test_root();
    const std::wstring corrupt_fastfs_root =
        corrupt_program_data_root + L"\\FastFS";
    const std::wstring corrupt_service_root = corrupt_fastfs_root + L"\\service";
    const std::wstring corrupt_recovery_root = corrupt_service_root + L"\\recovery";
    CHECK("损坏 record 测试目录创建成功",
          make_directory(corrupt_program_data_root) &&
          make_directory(corrupt_fastfs_root) &&
          make_directory(corrupt_service_root) &&
          make_directory(corrupt_recovery_root));
    SetEnvironmentVariableW(L"ProgramData", corrupt_program_data_root.c_str());
    const std::wstring broken_path = corrupt_recovery_root + L"\\broken.fga";
    CHECK("ServiceHost 对损坏 recovery record fail-closed 且保留现场",
          write_bytes(broken_path, std::vector<uint8_t>{0x46, 0x41}) &&
          [&] {
              ServiceHost failed_host(isolated_service_pipe(3));
              const bool failed = !failed_host.start() &&
                                  !failed_host.authority_ready();
              const DWORD attributes = GetFileAttributesW(broken_path.c_str());
              return failed && attributes != INVALID_FILE_ATTRIBUTES;
          }());
    if (had_program_data) {
        SetEnvironmentVariableW(L"ProgramData", old_program_data.c_str());
    } else {
        SetEnvironmentVariableW(L"ProgramData", nullptr);
    }

    std::printf("==== FA05-I02B-6E-P0.10 ServiceHost recovery: %d/%d passed ====\n",
                g_tests - g_failures,
                g_tests);
    return g_failures == 0 ? 0 : 1;
}
