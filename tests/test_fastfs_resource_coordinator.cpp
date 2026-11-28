/**
 * FA03B Resource Coordinator 专项。
 *
 * 这是 Service 内部状态机测试：只验证块状 reservation/usage/pressure 和重启记账，
 * 不创建 CAS、共享对象、decoder 或逐 read IPC。
 */

#include "runtime/service/resource_coordinator.h"

#include <cstdio>
#include <cstring>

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

fastfs::service::SecurityId make_id(uint8_t seed)
{
    fastfs::service::SecurityId result{};
    for (size_t i = 0; i < result.size(); ++i) {
        result[i] = static_cast<uint8_t>(seed + i + 1);
    }
    return result;
}

fastfs::service::ResourceRequestKey make_key(uint8_t seed)
{
    fastfs::service::ResourceRequestKey result;
    result.client_id = make_id(seed);
    result.request_id = make_id(static_cast<uint8_t>(seed + 30));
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
            static_cast<uint8_t>(seed + index + 1);
    }
    result.source_kind = 1;
    result.decoder_schema = 1;
    result.logical_size = 16;
    return result;
}

} // namespace

int main()
{
    using namespace fastfs::service;
    std::printf("==== FA03B FastFS Resource Coordinator ====\n");

    PeerIdentity peer;
    CHECK("当前 OS peer 可用于 resource participant",
          capture_current_process_identity(&peer) && peer.is_valid());
    if (!peer.is_valid()) {
        std::printf("==== FA03B resource: %d/%d passed ====\n",
                    g_tests - g_failures, g_tests);
        return 1;
    }

    ServiceSecurityRegistry security_registry;
    RegistrationChallenge security_challenge;
    RegistrationLease registration;
    CHECK("ServiceSecurityRegistry 生成可绑定的 Worker lease",
          security_registry.begin_registration(make_id(1),
                                               RegistrationRole::Worker,
                                               peer,
                                               &security_challenge) &&
          security_registry.complete_registration(security_challenge,
                                                  peer,
                                                  &registration) &&
          registration.is_valid());
    if (!registration.is_valid()) {
        std::printf("==== FA03B resource: %d/%d passed ====\n",
                    g_tests - g_failures, g_tests);
        return 1;
    }

    ResourceCoordinator coordinator;
    CHECK("设置 soft/hard budget", coordinator.set_limit(
              ResourceCategory::Object, 64, 96));
    CHECK("拒绝 soft 大于 hard", !coordinator.set_limit(
              ResourceCategory::Index, 97, 96));

    ParticipantLease participant;
    CHECK("注册 Worker cache participant",
          coordinator.register_participant(registration, &participant) &&
          participant.is_valid() &&
          coordinator.participant_is_active(participant));
    ParticipantLease duplicate_participant;
    CHECK("相同 epoch/token/peer 的重复 participant 注册幂等",
          coordinator.register_participant(registration,
                                           &duplicate_participant) &&
          duplicate_participant.participant_id == participant.participant_id &&
          duplicate_participant.registration_token ==
              participant.registration_token &&
          duplicate_participant.service_epoch == participant.service_epoch &&
          identity_matches_exact_peer(duplicate_participant.peer,
                                      participant.peer) &&
          coordinator.participant_is_active(duplicate_participant));
    RegistrationLease active_token_mismatch = registration;
    active_token_mismatch.registration_token = make_id(60);
    ParticipantLease rejected_active_token;
    CHECK("active participant 拒绝同 epoch 的不同 token 覆盖",
          !coordinator.register_participant(active_token_mismatch,
                                            &rejected_active_token));

    const ResourceRequestKey first_key = make_key(10);
    ReservationResult first = coordinator.reserve(
        participant, first_key, ResourceCategory::Object, 64, 1000);
    CHECK("64 字节 fixture 作为单块 reservation 一次授予",
          first.accepted && first.status == FASTFS_STATUS_OK &&
          first.reservation.granted_bytes == 64 &&
          first.reservation.state == ReservationState::Granted);

    ReservationResult duplicate = coordinator.reserve(
        participant, first_key, ResourceCategory::Object, 64, 1001);
    CHECK("相同 client/request key 重放返回同一 reservation",
          duplicate.accepted && duplicate.reservation.reservation_id ==
              first.reservation.reservation_id);

    ReservationResult conflicting = coordinator.reserve(
        participant, first_key, ResourceCategory::Object, 32, 1002);
    CHECK("相同 request key 的不同语义被拒绝",
          !conflicting.accepted && conflicting.status == FASTFS_STATUS_PROTOCOL);

    ReservationResult over_budget = coordinator.reserve(
        participant, make_key(11), ResourceCategory::Object, 40, 1003);
    CHECK("超过 hard budget 的块 reservation 被拒绝",
          !over_budget.accepted && over_budget.status == FASTFS_STATUS_BUSY);

    CHECK("commit 只能提交不超过 granted",
          coordinator.commit(participant,
                             first.reservation.reservation_id,
                             32));
    CHECK("commit 后 reserved 转为 committed",
          coordinator.reserved_bytes(ResourceCategory::Object) == 0 &&
          coordinator.committed_bytes(ResourceCategory::Object) == 32);
    CHECK("重复 commit 幂等", coordinator.commit(
              participant, first.reservation.reservation_id, 32));
    CHECK("不同 committed 结果不能覆盖既有状态", !coordinator.commit(
              participant, first.reservation.reservation_id, 31));

    PressureView normal_pressure = coordinator.pressure(1004);
    CHECK("低于 soft limit 时 pressure 为 Normal",
          normal_pressure.level == PressureLevel::Normal);

    ReservationResult second = coordinator.reserve(
        participant, make_key(12), ResourceCategory::Object, 64, 1005);
    CHECK("已有 committed 后仍可精确使用剩余 hard 配额",
          second.accepted && second.reservation.granted_bytes == 64);
    CHECK("达到 hard limit 时 pressure 为 Critical",
          coordinator.commit(participant,
                             second.reservation.reservation_id,
                             64) &&
          coordinator.pressure(1006).level == PressureLevel::Critical);
    CHECK("release committed reservation 释放真实记账",
          coordinator.release(participant, second.reservation.reservation_id) &&
          coordinator.committed_bytes(ResourceCategory::Object) == 32);
    CHECK("重复 release 幂等", coordinator.release(
              participant, second.reservation.reservation_id));

    CHECK("拒绝 pinned 大于 committed 的 usage",
          !coordinator.report_usage(participant, UsageReport{32, 32, 33}));
    CHECK("接受合法 usage 快照",
          coordinator.report_usage(participant, UsageReport{32, 32, 16}));

    coordinator.set_control_available(false);
    ReservationResult unavailable = coordinator.reserve(
        participant, make_key(13), ResourceCategory::Object, 8, 1007);
    CHECK("Service 控制面不可用时拒绝新 reservation",
          !unavailable.accepted && unavailable.status == FASTFS_STATUS_BUSY);
    CHECK("控制面短时不可用不使已有数据面逐 read 失败",
          coordinator.data_plane_may_continue(participant) &&
          coordinator.participant_is_active(participant));
    coordinator.set_control_available(true);

    const fastfs_build_key recovery_build_key = make_build_key(14);
    ReservationResult recovery_reservation = coordinator.reserve(
        participant,
        make_key(14),
        ResourceCategory::Object,
        16,
        1008,
        &recovery_build_key,
        10000);
    CHECK("重启前创建待恢复 reservation",
          recovery_reservation.accepted && coordinator.commit(
              participant,
              recovery_reservation.reservation.reservation_id,
              8));
    const uint64_t before_restart =
        coordinator.committed_bytes(ResourceCategory::Object);

    CHECK("Service restart 保留 epoch 之外的真实额度记账",
          coordinator.restart(200) &&
          coordinator.committed_bytes(ResourceCategory::Object) == before_restart &&
          coordinator.data_plane_may_continue(participant) &&
          !coordinator.participant_is_active(participant));

    ReservationView pending;
    CHECK("旧 reservation 进入 recovery_pending 而非伪造 released",
          coordinator.get_reservation(
              recovery_reservation.reservation.reservation_id,
              &pending) && pending.recovery_pending &&
          pending.state == ReservationState::Committed);

    ParticipantLease stale_epoch_participant;
    CHECK("Service restart 后旧 epoch lease 不能重新绑定 participant",
          !coordinator.register_participant(registration,
                                            &stale_epoch_participant));

    RegistrationLease mismatched = registration;
    mismatched.registration_token = make_id(70);
    mismatched.service_epoch = 200;
    PeerIdentity fake_peer = peer;
    ++fake_peer.process_id;
    mismatched.peer = fake_peer;
    ParticipantLease rejected_participant;
    CHECK("重登拒绝 SID 相同但进程身份不同的 participant",
          !coordinator.register_participant(mismatched,
                                            &rejected_participant));

    RegistrationLease reconnected = registration;
    reconnected.registration_token = make_id(71);
    reconnected.service_epoch = 200;
    ParticipantLease new_participant;
    CHECK("同一身份以新 token 重登并恢复 participant",
          coordinator.register_participant(reconnected, &new_participant) &&
          coordinator.participant_is_active(new_participant));
    CHECK("重登只重新建立 participant，不自动清除 recovery 标记",
          coordinator.get_reservation(
              recovery_reservation.reservation.reservation_id,
              &pending) && pending.recovery_pending &&
          pending.state == ReservationState::Committed &&
          coordinator.committed_bytes(ResourceCategory::Object) == before_restart);
    CHECK("显式 reconciliation 后才清除 recovery 标记",
          coordinator.reconcile(
              new_participant,
              recovery_reservation.reservation.reservation_id,
              recovery_reservation.reservation.request_key,
              ResourceCategory::Object,
              recovery_build_key,
              recovery_reservation.reservation.requested_bytes,
              recovery_reservation.reservation.granted_bytes,
              8,
              recovery_reservation.reservation.lease_deadline_unix_ms,
              &pending) && !pending.recovery_pending &&
              pending.service_epoch == 200 &&
              pending.state == ReservationState::Committed);

    CHECK("旧 token 不能继续申请控制面资源",
          !coordinator.reserve(participant,
                               make_key(15),
                               ResourceCategory::Object,
                               1,
                               1009).accepted);
    CHECK("新 registration 可释放恢复后的 reservation",
          coordinator.release(new_participant,
                              recovery_reservation.reservation.reservation_id));

    const uint64_t committed_before_deactivate =
        coordinator.committed_bytes(ResourceCategory::Object);
    const uint64_t reserved_before_deactivate =
        coordinator.reserved_bytes(ResourceCategory::Object);
    ParticipantLease wrong_deactivation = new_participant;
    wrong_deactivation.registration_token = make_id(88);
    CHECK("错误 token 不能撤销 participant",
          !coordinator.deactivate_participant(wrong_deactivation) &&
          coordinator.participant_is_active(new_participant));
    wrong_deactivation = new_participant;
    wrong_deactivation.service_epoch += 1;
    CHECK("错误 epoch 不能撤销 participant",
          !coordinator.deactivate_participant(wrong_deactivation) &&
          coordinator.participant_is_active(new_participant));
    wrong_deactivation = new_participant;
    ++wrong_deactivation.peer.process_id;
    CHECK("错误进程身份不能撤销 participant",
          !coordinator.deactivate_participant(wrong_deactivation) &&
          coordinator.participant_is_active(new_participant));

    RegistrationLease wrong_registration = reconnected;
    wrong_registration.registration_token = make_id(90);
    CHECK("错误 registration token 不能撤销 participant",
          !coordinator.deactivate_participant(wrong_registration) &&
          coordinator.participant_is_active(new_participant));
    wrong_registration = reconnected;
    ++wrong_registration.service_epoch;
    CHECK("错误 registration epoch 不能撤销 participant",
          !coordinator.deactivate_participant(wrong_registration) &&
          coordinator.participant_is_active(new_participant));
    wrong_registration = reconnected;
    ++wrong_registration.peer.process_id;
    CHECK("错误 registration 进程身份不能撤销 participant",
          !coordinator.deactivate_participant(wrong_registration) &&
          coordinator.participant_is_active(new_participant));
    wrong_registration = reconnected;
    wrong_registration.role = RegistrationRole::Manager;
    CHECK("Manager registration 不能撤销 Worker participant",
          !coordinator.deactivate_participant(wrong_registration) &&
          coordinator.participant_is_active(new_participant));

    CHECK("精确 RegistrationLease 关闭 participant 控制面和数据面资格",
          coordinator.deactivate_participant(reconnected) &&
          !coordinator.participant_is_active(new_participant) &&
          !coordinator.data_plane_may_continue(new_participant));
    CHECK("相同精确 RegistrationLease 的 deactivation 重试幂等",
          coordinator.deactivate_participant(reconnected));
    CHECK("保存的精确 ParticipantLease 也可幂等确认已撤销状态",
          coordinator.deactivate_participant(new_participant));
    ReservationView retained_debt;
    CHECK("deactivation 不释放/清零既存预算债务与 reservation 状态",
          coordinator.committed_bytes(ResourceCategory::Object) ==
              committed_before_deactivate &&
          coordinator.reserved_bytes(ResourceCategory::Object) ==
              reserved_before_deactivate &&
          coordinator.get_reservation(first.reservation.reservation_id,
                                       &retained_debt) &&
          retained_debt.state == ReservationState::Committed &&
          retained_debt.recovery_pending);
    CHECK("deactivated participant 不能伪造 release 或提交新 usage",
          !coordinator.release(new_participant,
                               first.reservation.reservation_id) &&
          !coordinator.report_usage(new_participant, UsageReport{0, 0, 0}));
    CHECK("deactivated participant 不能申请新额度",
          !coordinator.reserve(new_participant, make_key(17),
                               ResourceCategory::Object, 1, 1010).accepted);
    RegistrationLease different_process = reconnected;
    different_process.registration_token = make_id(89);
    ++different_process.peer.process_id;
    ParticipantLease replacement_process;
    CHECK("仅 deactivation 不授权不同 PID 接管 stable participant ID",
          !coordinator.register_participant(different_process,
                                            &replacement_process));

    std::printf("==== FA03B resource: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
