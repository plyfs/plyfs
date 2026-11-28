/**
 * FA05-PROD-03C Service 预算配置与 reservation ledger 专项。
 *
 * 证明固定格式、摘要校验、原子账本重开和显式 reconciliation；不宣称
 * SCM、跨用户或真实挂载 E2E，也不打开任何生产 capability。
 */

#include "runtime/service/resource_coordinator.h"

#include <windows.h>

#include <cstdio>
#include <cstring>

namespace {

int g_tests = 0;
int g_failures = 0;

struct PersistFaultState final {
    bool fail_next = false;
};

bool fail_next_persist(void *context) noexcept
{
    auto *state = static_cast<PersistFaultState *>(context);
    if (state == nullptr || !state->fail_next) return false;
    state->fail_next = false;
    return true;
}

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

fastfs::service::SecurityId make_id(uint8_t seed)
{
    fastfs::service::SecurityId result{};
    for (size_t index = 0; index < result.size(); ++index) {
        result[index] = static_cast<uint8_t>(seed + index + 1);
    }
    return result;
}

fastfs::service::ResourceRequestKey make_key(uint8_t seed)
{
    fastfs::service::ResourceRequestKey result;
    result.client_id = make_id(seed);
    result.request_id = make_id(static_cast<uint8_t>(seed + 40));
    return result;
}

fastfs_build_key make_build_key(uint8_t seed)
{
    fastfs_build_key result{};
    result.struct_size = (uint32_t)sizeof(result);
    result.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    result.source_digest.struct_size = (uint32_t)sizeof(result.source_digest);
    result.source_digest.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    result.source_digest.algorithm = FASTFS_DIGEST_SHA256;
    result.source_digest.length = 32;
    for (size_t index = 0; index < result.source_digest.length; ++index) {
        result.source_digest.bytes[index] =
            static_cast<uint8_t>(seed + index + 3);
    }
    result.source_kind = 1;
    result.decoder_schema = 1;
    result.logical_size = 64;
    return result;
}

std::wstring test_root()
{
    wchar_t buffer[MAX_PATH] = {};
    const DWORD length = GetTempPathW(MAX_PATH, buffer);
    if (length == 0 || length >= MAX_PATH) return L"";
    return std::wstring(buffer) + L"fastfs-resource-persistence-" +
           std::to_wstring(GetCurrentProcessId()) + L"-" +
           std::to_wstring(GetTickCount64());
}

} // namespace

int main()
{
    using namespace fastfs::service;
    std::printf("==== FA05-PROD-03C Resource persistence ====" "\n");

    const std::wstring root = test_root();
    const std::wstring config_path = root + L"\\resource-budget.cfg";
    const std::wstring ledger_path = root + L"\\resource-ledger.frl";
    CHECK("创建隔离的固定 Service 数据目录",
          !root.empty() && CreateDirectoryW(root.c_str(), nullptr) != FALSE);

    ResourceBudgetConfiguration configuration;
    configuration.limits[2] = BudgetLimit{64, 96};
    std::string error;
    CHECK("写入固定长度、带摘要的 budget config",
          write_resource_budget_configuration(config_path,
                                              configuration,
                                              &error));
    ResourceBudgetConfiguration parsed_configuration;
    bool present = false;
    CHECK("重新打开并校验 budget config",
          read_resource_budget_configuration(config_path,
                                              &parsed_configuration,
                                              &present,
                                              &error) &&
          present && parsed_configuration.limits[2].hard_bytes == 96);

    ResourceBudgetConfiguration missing_configuration;
    bool missing = true;
    CHECK("配置缺失时返回 absent 而不是伪造默认额度",
          read_resource_budget_configuration(root + L"\\missing.cfg",
                                              &missing_configuration,
                                              &missing,
                                              &error) && !missing &&
          missing_configuration.limits[2].hard_bytes == 0);

    ResourceCoordinator coordinator;
    CHECK("Service 内存配置只接受完整、可校验的配置",
          coordinator.load_resource_budget_configuration(
              config_path, &present, &error) && present &&
          coordinator.pressure(0).total_hard_bytes == 96);

    PeerIdentity peer;
    ServiceSecurityRegistry security_registry;
    RegistrationChallenge challenge;
    RegistrationLease registration;
    CHECK("建立当前进程 Worker registration proof",
          capture_current_process_identity(&peer) &&
          security_registry.begin_registration(make_id(1),
                                               RegistrationRole::Worker,
                                               peer,
                                               &challenge) &&
          security_registry.complete_registration(challenge,
                                                  peer,
                                                  &registration));
    ParticipantLease participant;
    CHECK("加载空账本并登记 participant",
          coordinator.load_persistent_ledger(
              ledger_path, registration.service_epoch, &error) &&
          coordinator.register_participant(registration, &participant));

    const ResourceRequestKey request_key = make_key(10);
    const fastfs_build_key build_key = make_build_key(10);
    const ReservationResult reservation = coordinator.reserve(
        participant,
        request_key,
        ResourceCategory::Object,
        32,
        1000,
        &build_key,
        10000);
    CHECK("带 BuildKey 的 reservation 自动落盘",
          reservation.accepted && coordinator.committed_bytes(
              ResourceCategory::Object) == 0);
    CHECK("commit 与 usage 都保留独立账本记录",
          coordinator.commit(participant,
                             reservation.reservation.reservation_id,
                             24) &&
          coordinator.report_usage(participant, UsageReport{32, 24, 0}) &&
          coordinator.flush_persistent_ledger(&error));

    ResourceCoordinator recovered;
    CHECK("新 Service 实例读取 ledger 后保留 committed 记账",
          recovered.load_persistent_ledger(
              ledger_path,
              registration.service_epoch + 1,
              &error) &&
          recovered.committed_bytes(ResourceCategory::Object) == 24);
    ReservationView pending;
    CHECK("重开账本将 reservation 标记为 recovery_pending",
          recovered.get_reservation(reservation.reservation.reservation_id,
                                    &pending) && pending.recovery_pending &&
          pending.state == ReservationState::Committed);

    RegistrationLease new_registration = registration;
    new_registration.registration_token = make_id(80);
    new_registration.service_epoch = registration.service_epoch + 1;
    ParticipantLease new_participant;
    CHECK("新 token 可以登记但不能隐式认领旧 reservation",
          recovered.register_participant(new_registration,
                                         &new_participant) &&
          !recovered.report_usage(new_participant, UsageReport{32, 24, 0}) &&
          !recovered.release(new_participant,
                             reservation.reservation.reservation_id));
    CHECK("完整 reconciliation 后才恢复 reservation owner",
          recovered.reconcile(
              new_participant,
              reservation.reservation.reservation_id,
              request_key,
              ResourceCategory::Object,
              build_key,
              32,
              32,
              24,
              10000,
              &pending) && !pending.recovery_pending &&
          pending.service_epoch == new_registration.service_epoch);
    CHECK("reconciliation 后允许释放并更新 ledger",
          recovered.release(new_participant,
                            reservation.reservation.reservation_id) &&
          recovered.committed_bytes(ResourceCategory::Object) == 0);

    PersistFaultState persist_fault;
    ResourceCoordinator zero_commit_coordinator(
        fail_next_persist, &persist_fault);
    const std::wstring zero_commit_ledger =
        root + L"\\zero-commit-release.frl";
    CHECK("建立独立账本以注入 release 持久化失败",
          zero_commit_coordinator.load_persistent_ledger(
              zero_commit_ledger, registration.service_epoch, &error) &&
          zero_commit_coordinator.set_limit(
              ResourceCategory::Object, 32, 32));
    ParticipantLease zero_commit_participant;
    CHECK("零提交 fixture participant 可登记",
          zero_commit_coordinator.register_participant(
              registration, &zero_commit_participant));
    const fastfs_build_key zero_commit_build_key = make_build_key(33);
    const ReservationResult zero_commit_reservation =
        zero_commit_coordinator.reserve(
            zero_commit_participant,
            make_key(33),
            ResourceCategory::Object,
            16,
            2000,
            &zero_commit_build_key,
            20000);
    CHECK("建立可恢复的 Granted reservation",
          zero_commit_reservation.accepted &&
          zero_commit_reservation.reservation.state ==
              ReservationState::Granted);
    CHECK("commit(0) 仍保留 Committed 终态",
          zero_commit_coordinator.commit(
              zero_commit_participant,
              zero_commit_reservation.reservation.reservation_id,
              0));
    persist_fault.fail_next = true;
    CHECK("release 落盘失败时返回 false",
          !zero_commit_coordinator.release(
              zero_commit_participant,
              zero_commit_reservation.reservation.reservation_id));
    ReservationView zero_commit_after_failure;
    CHECK("失败 rollback 精确保留原 Committed 状态与额度",
          zero_commit_coordinator.get_reservation(
              zero_commit_reservation.reservation.reservation_id,
              &zero_commit_after_failure) &&
          zero_commit_after_failure.state == ReservationState::Committed &&
          zero_commit_after_failure.committed_bytes == 0 &&
          zero_commit_after_failure.granted_bytes == 16 &&
          zero_commit_coordinator.reserved_bytes(ResourceCategory::Object) ==
              0 &&
          zero_commit_coordinator.committed_bytes(
              ResourceCategory::Object) == 0);
    ResourceCoordinator zero_commit_recovered;
    ReservationView zero_commit_durable;
    CHECK("失败 release 未覆盖磁盘上的 Committed(0) 账目",
          zero_commit_recovered.load_persistent_ledger(
              zero_commit_ledger,
              registration.service_epoch + 1,
              &error) &&
          zero_commit_recovered.get_reservation(
              zero_commit_reservation.reservation.reservation_id,
              &zero_commit_durable) &&
          zero_commit_durable.state == ReservationState::Committed &&
          zero_commit_durable.committed_bytes == 0);

    const fastfs_build_key abort_build_key = make_build_key(34);
    const ReservationResult abort_reservation =
        zero_commit_coordinator.reserve(
            zero_commit_participant,
            make_key(34),
            ResourceCategory::Object,
            8,
            3000,
            &abort_build_key,
            30000);
    CHECK("建立用于 abort 回滚的 Granted reservation",
          abort_reservation.accepted &&
          abort_reservation.reservation.state == ReservationState::Granted);
    persist_fault.fail_next = true;
    CHECK("abort 落盘失败时返回 false",
          !zero_commit_coordinator.abort(
              zero_commit_participant,
              abort_reservation.reservation.reservation_id));
    ReservationView abort_after_failure;
    CHECK("失败 abort 精确保留 Granted 状态与 reserved totals",
          zero_commit_coordinator.get_reservation(
              abort_reservation.reservation.reservation_id,
              &abort_after_failure) &&
          abort_after_failure.state == ReservationState::Granted &&
          zero_commit_coordinator.reserved_bytes(ResourceCategory::Object) ==
              8 &&
          zero_commit_coordinator.committed_bytes(
              ResourceCategory::Object) == 0);
    ResourceCoordinator abort_recovered;
    ReservationView abort_durable;
    CHECK("失败 abort 未覆盖磁盘上的 Granted 账目",
          abort_recovered.load_persistent_ledger(
              zero_commit_ledger,
              registration.service_epoch + 1,
              &error) &&
          abort_recovered.get_reservation(
              abort_reservation.reservation.reservation_id,
              &abort_durable) &&
          abort_durable.state == ReservationState::Granted);

    std::printf("==== FA05-PROD-03C Resource persistence: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
