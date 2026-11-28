/**
 * FA03B Windows 身份与注册 challenge 专项。
 *
 * 测试只读取当前测试进程的 OS token，不安装 SCM 服务、不创建真实 Service pipe，
 * 也不把客户端自报的 SID/PID 当作身份事实。
 */

#include "runtime/service/service_security.h"

#include <cstdio>
#include <string>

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

} // namespace

int main()
{
    using namespace fastfs::service;
    std::printf("==== FA03B FastFS Service security ====\n");

    PeerIdentity current;
    CHECK("从当前 OS token 捕获完整 PeerIdentity",
          capture_current_process_identity(&current) && current.is_valid());
    CHECK("PeerIdentity 从真实 token group 捕获 S-1-5-5 Logon SID",
          is_valid_logon_sid(current.logon_sid) &&
          current.logon_sid.size() == 8 + 3 * sizeof(DWORD));
    if (!current.is_valid()) {
        std::printf("==== FA03B security: %d/%d passed ====\n",
                    g_tests - g_failures, g_tests);
        return 1;
    }

    PeerIdentity fake_sid = current;
    fake_sid.user_sid.back() ^= 0x01;
    CHECK("伪造 SID 不通过安全域匹配",
          !identity_same_security_domain(current, fake_sid) &&
          !identity_matches_exact_peer(current, fake_sid));

    PeerIdentity fake_logon_sid = current;
    fake_logon_sid.logon_sid.back() ^= 0x01;
    CHECK("伪造的 Logon SID 不通过安全域匹配",
          is_valid_logon_sid(fake_logon_sid.logon_sid) &&
          !identity_same_security_domain(current, fake_logon_sid) &&
          !identity_matches_exact_peer(current, fake_logon_sid));

    PeerIdentity missing_logon_sid = current;
    missing_logon_sid.logon_sid.clear();
    CHECK("缺失 Logon SID 的身份不能用于注册",
          !missing_logon_sid.is_valid());

    PeerIdentity fake_pid = current;
    ++fake_pid.process_id;
    CHECK("伪造 PID 不通过 exact peer 匹配",
          identity_same_security_domain(current, fake_pid) &&
          !identity_matches_exact_peer(current, fake_pid));

    PeerIdentity fake_creation = current;
    ++fake_creation.process_creation_time;
    CHECK("伪造 process creation time 不通过匹配",
          !identity_matches_exact_peer(current, fake_creation));

    CHECK("Service 固定为受限安全策略",
          ServiceSecurityPolicy::service_sid_required &&
          !ServiceSecurityPolicy::network_access_allowed &&
          !ServiceSecurityPolicy::arbitrary_launcher_allowed &&
          ServiceSecurityPolicy::pipe_impersonation_required);

    ServiceSecurityRegistry registry;
    CHECK("Service security registry 可生成随机 epoch", registry.ready() &&
          registry.service_epoch() != 0);

    const SecurityId stable_id = make_id(10);
    RegistrationChallenge challenge;
    CHECK("首次 Manager/Worker 注册返回 challenge",
          registry.begin_registration(stable_id,
                                      RegistrationRole::Worker,
                                      current,
                                      &challenge) &&
          challenge.is_valid());

    RegistrationLease lease;
    CHECK("当前 OS peer 可一次性完成 challenge",
          registry.complete_registration(challenge, current, &lease) &&
          lease.is_valid() && registry.is_active(lease));
    CHECK("challenge 重放被拒绝", !registry.complete_registration(
              challenge, current, &lease));

    RegistrationChallenge stolen_worker;
    CHECK("同 epoch 的新 Worker 进程不能沿用已注册稳定 ID",
          !registry.begin_registration(stable_id,
                                       RegistrationRole::Worker,
                                       fake_pid, &stolen_worker));
    CHECK("即使知道旧 token，跨进程也不能重连 Worker 注册",
          !registry.begin_reconnect_registration(
              stable_id, RegistrationRole::Worker,
              lease.registration_token, lease.service_epoch,
              fake_pid, &stolen_worker));

    const SecurityId second_id = make_id(90);
    RegistrationChallenge second_challenge;
    CHECK("第二个注册 challenge 可建立",
          registry.begin_registration(second_id,
                                      RegistrationRole::Manager,
                                      current,
                                      &second_challenge));
    CHECK("challenge 完成时重新捕获的伪造 PID 被拒绝",
          !registry.complete_registration(second_challenge,
                                          fake_pid,
                                          &lease));
    CHECK("伪造 peer 失败不消耗 challenge",
          registry.complete_registration(second_challenge,
                                         current,
                                         &lease) &&
          registry.is_active(lease));

    const uint64_t old_epoch = registry.service_epoch();
    CHECK("Service restart 生成新 epoch", registry.restart() &&
          registry.service_epoch() != 0 &&
          registry.service_epoch() != old_epoch);
    CHECK("旧 registration lease 在 restart 后失效",
          !registry.is_active(lease));

    RegistrationChallenge reauth_challenge;
    RegistrationLease reauth_lease;
    CHECK("同一稳定 ID 可在新 epoch 重新 challenge",
          registry.begin_registration(second_id,
                                      RegistrationRole::Manager,
                                      current,
                                      &reauth_challenge) &&
          registry.complete_registration(reauth_challenge,
                                         current,
                                         &reauth_lease) &&
          registry.is_active(reauth_lease));

    PeerIdentity mismatched_reconnect = current;
    mismatched_reconnect.process_creation_time += 7;
    CHECK("重登不接受同 SID 的伪造进程代际",
          !registry.begin_registration(second_id,
                                       RegistrationRole::Manager,
                                       mismatched_reconnect,
                                       &reauth_challenge));

    RegistrationChallenge manager_worker_reauth;
    RegistrationLease manager_worker_reauth_lease;
    CHECK("restart 保留 Manager-owned Worker 的 exact-peer 重登",
          registry.begin_registration(stable_id,
                                      RegistrationRole::Worker,
                                      current,
                                      &manager_worker_reauth) &&
          registry.complete_registration(manager_worker_reauth,
                                         current,
                                         &manager_worker_reauth_lease) &&
          registry.is_active(manager_worker_reauth_lease));
    CHECK("Manager-owned Worker restart 后仍拒绝不同 PID 接管",
          !registry.begin_registration(stable_id,
                                       RegistrationRole::Worker,
                                       fake_pid,
                                       &manager_worker_reauth));

    std::array<uint8_t, SECURITY_MAX_SID_SIZE> local_service_sid{};
    DWORD local_service_sid_size =
        static_cast<DWORD>(local_service_sid.size());
    const bool have_local_service_sid = CreateWellKnownSid(
        WinLocalServiceSid, nullptr, local_service_sid.data(),
        &local_service_sid_size) != FALSE;
    CHECK("测试能取得 Windows LocalService well-known SID",
          have_local_service_sid);

    PeerIdentity service_owned_worker = current;
    if (have_local_service_sid) {
        service_owned_worker.user_sid.assign(
            local_service_sid.begin(),
            local_service_sid.begin() + local_service_sid_size);
    }
    ++service_owned_worker.process_id;
    ++service_owned_worker.process_creation_time;
    service_owned_worker.session_id = 0;
    service_owned_worker.image_path =
        L"C:\\Program Files\\PlyFS\\plyfs-worker.exe";

    ServiceSecurityRegistry restored_mode_registry;
    const SecurityId restored_worker_id = make_id(204);
    RegistrationChallenge restored_challenge;
    CHECK("fresh registry 可在接收注册前恢复持久 Service-owned 模式",
          restored_mode_registry.restore_service_owned_worker_mode(
              restored_worker_id));
    CHECK("恢复模式重放幂等且不授予普通用户 Worker 注册权",
          restored_mode_registry.restore_service_owned_worker_mode(
              restored_worker_id) &&
          !restored_mode_registry.begin_registration(
              restored_worker_id, RegistrationRole::Worker,
              current, &restored_challenge));
    CHECK("fresh registry 仍要求 LocalService Worker 的精确新 admission",
          !restored_mode_registry.begin_registration(
              restored_worker_id, RegistrationRole::Worker,
              service_owned_worker, &restored_challenge) &&
          restored_mode_registry.admit_service_owned_worker(
              restored_worker_id, service_owned_worker) &&
          restored_mode_registry.begin_registration(
              restored_worker_id, RegistrationRole::Worker,
              service_owned_worker, &restored_challenge) &&
          restored_mode_registry.rollback_service_owned_worker_admission(
              restored_worker_id, service_owned_worker));

    ServiceSecurityRegistry reserved_mode_registry;
    const SecurityId reserved_worker_id = make_id(207);
    bool mode_inserted = false;
    CHECK("catalog PUT 可预占此前未见的 Service-owned Worker ID",
          reserved_mode_registry.reserve_service_owned_worker_mode(
              reserved_worker_id, &mode_inserted) && mode_inserted);
    CHECK("运行中预占立即拒绝普通 Worker 且重复预占不重复插入",
          reserved_mode_registry.reserve_service_owned_worker_mode(
              reserved_worker_id, &mode_inserted) && !mode_inserted &&
          !reserved_mode_registry.begin_registration(
              reserved_worker_id, RegistrationRole::Worker,
              current, &restored_challenge));
    CHECK("确定未发布的 PUT 失败可回滚新模式预占",
          reserved_mode_registry.rollback_service_owned_worker_mode(
              reserved_worker_id) &&
          reserved_mode_registry.begin_registration(
              reserved_worker_id, RegistrationRole::Worker,
              current, &restored_challenge));

    ServiceSecurityRegistry occupied_id_registry;
    const SecurityId occupied_worker_id = make_id(208);
    RegistrationChallenge occupied_challenge;
    CHECK("已有普通 Worker registration 占用的 ID 不得转为持久模式",
          occupied_id_registry.begin_registration(
              occupied_worker_id, RegistrationRole::Worker,
              current, &occupied_challenge) &&
          !occupied_id_registry.reserve_service_owned_worker_mode(
              occupied_worker_id, &mode_inserted) && !mode_inserted);

    ServiceSecurityRegistry supervised_registry;
    const SecurityId supervised_worker_id = make_id(205);
    RegistrationChallenge supervised_challenge;
    RegistrationLease supervised_lease;
    CHECK("未经 supervisor admission 的 LocalService Worker 不可注册",
          have_local_service_sid && service_owned_worker.is_valid() &&
          !supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              service_owned_worker, &supervised_challenge));
    CHECK("互動使用者身份不能冒充 Service-owned admission",
          !supervised_registry.admit_service_owned_worker(
              supervised_worker_id, current));
    CHECK("Supervisor admission 接受精確 LocalService Worker 身份",
          supervised_registry.admit_service_owned_worker(
              supervised_worker_id, service_owned_worker) &&
          supervised_registry.is_service_owned_worker_admitted(
              supervised_worker_id, service_owned_worker));
    CHECK("同一 admission 不可被重复创建",
          !supervised_registry.admit_service_owned_worker(
              supervised_worker_id, service_owned_worker));

    PeerIdentity different_service_process = service_owned_worker;
    ++different_service_process.process_id;
    ++different_service_process.process_creation_time;
    CHECK("相同 LocalService SID 的其他进程不能借用 admission",
          !supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              different_service_process, &supervised_challenge));
    CHECK("LocalService 进程不能注册为 Manager",
          !supervised_registry.begin_registration(
              make_id(206), RegistrationRole::Manager,
              service_owned_worker, &supervised_challenge));
    CHECK("已 admission 的 Worker 可开始一次注册 challenge",
          supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              service_owned_worker, &supervised_challenge));
    CHECK("challenge 完成时仍拒绝错误 creation-time",
          !supervised_registry.complete_registration(
              supervised_challenge, different_service_process,
              &supervised_lease));
    CHECK("原始 PID/creation-time peer 可完成注册",
          supervised_registry.complete_registration(
              supervised_challenge, service_owned_worker,
              &supervised_lease) &&
          supervised_registry.is_active(supervised_lease) &&
          supervised_registry.is_service_owned_worker_registration_active(
              supervised_lease));
    RegistrationLease forged_supervised_lease = supervised_lease;
    forged_supervised_lease.registration_token[0] ^= 0xff;
    CHECK("Service-owned active proof 精确绑定 READY registration token",
          !supervised_registry
               .is_service_owned_worker_registration_active(
                   forged_supervised_lease));
    CHECK("active registration 阻止回滚 Service-owned admission",
          !supervised_registry.rollback_service_owned_worker_admission(
              supervised_worker_id, service_owned_worker));

    const uint64_t supervised_old_epoch =
        supervised_registry.service_epoch();
    CHECK("Service-owned Worker restart 轮换 epoch 并撤销旧 lease",
          supervised_registry.restart() &&
          supervised_registry.service_epoch() != supervised_old_epoch &&
          !supervised_registry.is_active(supervised_lease) &&
          !supervised_registry
               .is_service_owned_worker_registration_active(
                   supervised_lease));
    CHECK("restart 清除旧精确 admission，原 PID 不能直接重登",
          !supervised_registry.is_service_owned_worker_admitted(
              supervised_worker_id, service_owned_worker) &&
          !supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              service_owned_worker, &supervised_challenge));
    CHECK("Service-owned stable ID 墓碑阻止普通 Worker 模式降级",
          !supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              current, &supervised_challenge));
    CHECK("新 epoch 经新进程 admission 后可重建精确 Worker peer",
          supervised_registry.admit_service_owned_worker(
              supervised_worker_id, different_service_process) &&
          supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              different_service_process, &supervised_challenge));
    CHECK("新 epoch challenge 仍拒绝错误 creation-time",
          !supervised_registry.complete_registration(
              supervised_challenge, service_owned_worker,
              &supervised_lease));
    CHECK("新 epoch 的 admission peer 可完成重新注册",
          supervised_registry.complete_registration(
              supervised_challenge, different_service_process,
              &supervised_lease) &&
          supervised_registry.is_active(supervised_lease));
    CHECK("确认 participant 回滚后可释放新 epoch exact admission",
          supervised_registry.rollback_registration(supervised_lease) &&
          supervised_registry.rollback_service_owned_worker_admission(
              supervised_worker_id, different_service_process) &&
          !supervised_registry.is_service_owned_worker_admitted(
              supervised_worker_id, different_service_process));
    CHECK("确认启动失败后可由新 PID 复用 stable worker ID",
          !supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              service_owned_worker, &supervised_challenge) &&
          supervised_registry.admit_service_owned_worker(
              supervised_worker_id, different_service_process) &&
          supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              different_service_process, &supervised_challenge) &&
          supervised_registry.rollback_service_owned_worker_admission(
              supervised_worker_id, different_service_process) &&
          !supervised_registry.begin_registration(
              supervised_worker_id, RegistrationRole::Worker,
              different_service_process, &supervised_challenge));

    ServiceSecurityRegistry snapshot_registry;
    const SecurityId snapshot_worker_id = make_id(221);
    ServiceOwnedWorkerRegistrationSnapshot worker_snapshot;
    RegistrationChallenge snapshot_challenge;
    RegistrationLease snapshot_lease;
    CHECK("未知 Service-owned stable ID 返回 Unknown 而非空 Worker 证据",
          !snapshot_registry.query_service_owned_worker_registration(
              snapshot_worker_id, &worker_snapshot));
    CHECK("恢复持久模式后快照仅表示 registry 无 admission/registration",
          snapshot_registry.restore_service_owned_worker_mode(
              snapshot_worker_id) &&
          snapshot_registry.query_service_owned_worker_registration(
              snapshot_worker_id, &worker_snapshot) &&
          worker_snapshot.service_owned_mode &&
          !worker_snapshot.admission_present &&
          !worker_snapshot.registration_record_present &&
          !worker_snapshot.registration_active);
    CHECK("admission 快照绑定 Supervisor 捕获的精确身份但不冒充 READY",
          snapshot_registry.admit_service_owned_worker(
              snapshot_worker_id, service_owned_worker) &&
          snapshot_registry.query_service_owned_worker_registration(
              snapshot_worker_id, &worker_snapshot) &&
          worker_snapshot.admission_present &&
          identity_matches_exact_peer(worker_snapshot.admitted_peer,
                                      service_owned_worker) &&
          !worker_snapshot.registration_record_present &&
          !worker_snapshot.registration_active);
    CHECK("pending challenge 在快照中与 exact admission 区分",
          snapshot_registry.begin_registration(
              snapshot_worker_id, RegistrationRole::Worker,
              service_owned_worker, &snapshot_challenge) &&
          snapshot_registry.query_service_owned_worker_registration(
              snapshot_worker_id, &worker_snapshot) &&
          worker_snapshot.registration_record_present &&
          worker_snapshot.registration_pending &&
          !worker_snapshot.registration_active &&
          worker_snapshot.registration_current_epoch &&
          worker_snapshot.registration_matches_admission);
    CHECK("active registration 快照精确绑定当前 epoch 与 admitted peer",
          snapshot_registry.complete_registration(
              snapshot_challenge, service_owned_worker, &snapshot_lease) &&
          snapshot_registry.query_service_owned_worker_registration(
              snapshot_worker_id, &worker_snapshot) &&
          worker_snapshot.registration_active &&
          worker_snapshot.registration_current_epoch &&
          worker_snapshot.registration_matches_admission &&
          worker_snapshot.registration_epoch ==
              snapshot_registry.service_epoch() &&
          identity_matches_exact_peer(worker_snapshot.registered_peer,
                                      service_owned_worker));
    CHECK("ready-check 只接受当前 epoch 的精确 admission 与 active registration",
          snapshot_registry.is_service_owned_worker_registered(
              snapshot_worker_id, service_owned_worker,
              snapshot_registry.service_epoch()));
    PeerIdentity other_registered_peer = service_owned_worker;
    ++other_registered_peer.process_creation_time;
    CHECK("ready-check 拒绝不同 creation-time 的身份冒用",
          !snapshot_registry.is_service_owned_worker_registered(
              snapshot_worker_id, other_registered_peer,
              snapshot_registry.service_epoch()));
    CHECK("ready-check 拒绝期望 epoch 与 registry 不同",
          !snapshot_registry.is_service_owned_worker_registered(
              snapshot_worker_id, service_owned_worker,
              snapshot_registry.service_epoch() + 1));
    const uint64_t snapshot_old_epoch = snapshot_registry.service_epoch();
    CHECK("Service 重启后快照保留旧记录但标记 inactive/stale，而非确认进程死亡",
          snapshot_registry.restart() &&
          snapshot_registry.query_service_owned_worker_registration(
              snapshot_worker_id, &worker_snapshot) &&
          worker_snapshot.service_epoch != snapshot_old_epoch &&
          !worker_snapshot.admission_present &&
          worker_snapshot.registration_record_present &&
          !worker_snapshot.registration_pending &&
          !worker_snapshot.registration_active &&
          !worker_snapshot.registration_current_epoch &&
          worker_snapshot.registration_epoch == snapshot_old_epoch &&
          !worker_snapshot.registered_peer.is_valid());
    CHECK("旧 epoch 的 registration 不得通过当前 ready-check",
          !snapshot_registry.is_service_owned_worker_registered(
              snapshot_worker_id, service_owned_worker,
              snapshot_registry.service_epoch()));

    ServiceSecurityRegistry exit_gate_registry;
    const SecurityId exit_gate_worker_id = make_id(238);
    RegistrationLease exit_gate_lease;
    bool exit_gate_inserted = false;
    CHECK("registration 完成前不能复制 Service-owned exit lease",
          exit_gate_registry.reserve_service_owned_worker_mode(
              exit_gate_worker_id, &exit_gate_inserted) && exit_gate_inserted &&
          !exit_gate_registry.copy_service_owned_worker_registration_for_exit(
              exit_gate_worker_id, service_owned_worker,
              exit_gate_registry.service_epoch(), &exit_gate_lease) &&
          exit_gate_lease.registration_token == SecurityId{});
    RegistrationChallenge exit_gate_challenge;
    RegistrationLease exit_gate_issued_lease;
    CHECK("pending registration challenge 不能复制 Service-owned exit lease",
          exit_gate_registry.admit_service_owned_worker(
              exit_gate_worker_id, service_owned_worker) &&
          exit_gate_registry.begin_registration(
              exit_gate_worker_id, RegistrationRole::Worker,
              service_owned_worker, &exit_gate_challenge) &&
          !exit_gate_registry.copy_service_owned_worker_registration_for_exit(
              exit_gate_worker_id, service_owned_worker,
              exit_gate_registry.service_epoch(), &exit_gate_lease) &&
          exit_gate_lease.registration_token == SecurityId{});
    CHECK("active registration 可复制原 issued exit lease",
          exit_gate_registry.complete_registration(
              exit_gate_challenge, service_owned_worker, &exit_gate_issued_lease) &&
          exit_gate_registry.copy_service_owned_worker_registration_for_exit(
              exit_gate_worker_id, service_owned_worker,
              exit_gate_registry.service_epoch(), &exit_gate_lease) &&
          exit_gate_lease.service_epoch == exit_gate_registry.service_epoch() &&
          exit_gate_lease.registration_token ==
              exit_gate_issued_lease.registration_token &&
          exit_gate_lease.registration_token != SecurityId{} &&
          exit_gate_registry.is_active(exit_gate_lease));
    PeerIdentity exit_gate_wrong_peer = service_owned_worker;
    exit_gate_wrong_peer.user_sid.back() ^= 0x01;
    PeerIdentity exit_gate_wrong_creation = service_owned_worker;
    ++exit_gate_wrong_creation.process_creation_time;
    RegistrationLease exit_gate_rejected = exit_gate_issued_lease;
    CHECK("exit lease 复制拒绝 wrong peer/epoch 且清空输出",
          !exit_gate_registry.copy_service_owned_worker_registration_for_exit(
              exit_gate_worker_id, exit_gate_wrong_peer,
              exit_gate_registry.service_epoch(), &exit_gate_rejected) &&
          exit_gate_rejected.registration_token == SecurityId{} &&
          !exit_gate_registry.copy_service_owned_worker_registration_for_exit(
              exit_gate_worker_id, exit_gate_wrong_creation,
              exit_gate_registry.service_epoch(), &exit_gate_rejected) &&
          exit_gate_rejected.registration_token == SecurityId{} &&
          !exit_gate_registry.copy_service_owned_worker_registration_for_exit(
              exit_gate_worker_id, service_owned_worker,
              exit_gate_registry.service_epoch() + 1, &exit_gate_rejected) &&
          exit_gate_rejected.registration_token == SecurityId{});
    CHECK("clear registration 后不能复制 exit lease",
          exit_gate_registry.clear_service_owned_worker_registration_after_exit(
              exit_gate_lease) &&
          !exit_gate_registry.copy_service_owned_worker_registration_for_exit(
              exit_gate_worker_id, service_owned_worker,
              exit_gate_registry.service_epoch(), &exit_gate_rejected) &&
          exit_gate_rejected.registration_token == SecurityId{});
    const uint64_t exit_gate_old_epoch = exit_gate_registry.service_epoch();
    CHECK("Service epoch 重启后不能复制旧 exit lease",
          exit_gate_registry.restart() &&
          exit_gate_registry.service_epoch() != exit_gate_old_epoch &&
          !exit_gate_registry.copy_service_owned_worker_registration_for_exit(
              exit_gate_worker_id, service_owned_worker,
              exit_gate_registry.service_epoch(), &exit_gate_rejected) &&
          exit_gate_rejected.registration_token == SecurityId{});

    ServiceSecurityRegistry exit_registry;
    const SecurityId exit_worker_id = make_id(239);
    RegistrationChallenge exit_challenge;
    RegistrationLease exit_initial_lease;
    const bool exit_challenge_started =
        exit_registry.admit_service_owned_worker(
            exit_worker_id, service_owned_worker) &&
        exit_registry.begin_registration(
            exit_worker_id, RegistrationRole::Worker,
            service_owned_worker, &exit_challenge);
    RegistrationLease cleanup_lease;
    CHECK("CONTRACT-04 pending challenge 不得复制 exit lease",
          exit_challenge_started &&
          !exit_registry.copy_service_owned_worker_registration_for_exit(
              exit_worker_id, service_owned_worker, exit_registry.service_epoch(), &cleanup_lease) &&
          !cleanup_lease.is_valid());
    const bool exit_worker_admitted = exit_challenge_started &&
        exit_registry.complete_registration(
            exit_challenge, service_owned_worker, &exit_initial_lease);
    RegistrationChallenge reconnect_challenge;
    const bool exit_worker_reconnected = exit_worker_admitted &&
        exit_registry.begin_reconnect_registration(
            exit_worker_id, RegistrationRole::Worker,
            exit_initial_lease.registration_token,
            exit_registry.service_epoch(), service_owned_worker,
            &reconnect_challenge);
    RegistrationLease exit_current_lease;
    const bool exit_current_lease_ready = exit_worker_reconnected &&
        exit_registry.complete_registration(
            reconnect_challenge, service_owned_worker,
            &exit_current_lease) &&
        exit_current_lease.previous_registration_token ==
            exit_initial_lease.registration_token;
    CHECK("终态清理 fixture 包含已轮换 current token 和旧 previous token",
          exit_current_lease_ready &&
          exit_registry.is_active(exit_current_lease));
    CHECK("CONTRACT-04 exit lease 复制当前 registry 真实 token",
          exit_registry.copy_service_owned_worker_registration_for_exit(
              exit_worker_id, service_owned_worker, exit_registry.service_epoch(), &cleanup_lease) &&
          cleanup_lease.registration_token == exit_current_lease.registration_token &&
          identity_matches_exact_peer(cleanup_lease.peer, service_owned_worker));
    auto cleanup_wrong_peer = service_owned_worker;
    ++cleanup_wrong_peer.process_creation_time;
    CHECK("CONTRACT-04 exit lease 拒绝不同 peer/epoch 并清空输出",
          !exit_registry.copy_service_owned_worker_registration_for_exit(
              exit_worker_id, cleanup_wrong_peer, exit_registry.service_epoch(), &cleanup_lease) &&
          !cleanup_lease.is_valid() &&
          !exit_registry.copy_service_owned_worker_registration_for_exit(
              exit_worker_id, service_owned_worker, exit_registry.service_epoch() + 1, &cleanup_lease) &&
          !cleanup_lease.is_valid());
    RegistrationLease forged_exit_lease = exit_current_lease;
    forged_exit_lease.registration_token = make_id(240);
    CHECK("终态 registration clear 拒绝错误 token 且不回滚旧 lease",
          !exit_registry.clear_service_owned_worker_registration_after_exit(
              forged_exit_lease) &&
          exit_registry.is_active(exit_current_lease) &&
          !exit_registry.is_active(exit_initial_lease));
    CHECK("ExactDead 后终态 clear 清当前 token 而非恢复 previous token",
          exit_registry.clear_service_owned_worker_registration_after_exit(
              exit_current_lease) &&
          !exit_registry.is_active(exit_current_lease) &&
          !exit_registry.is_active(exit_initial_lease));
    CHECK("CONTRACT-04 inactive registration 不得复制 exit lease",
          !exit_registry.copy_service_owned_worker_registration_for_exit(
              exit_worker_id, service_owned_worker, exit_registry.service_epoch(), &cleanup_lease) &&
          !cleanup_lease.is_valid());
    ServiceOwnedWorkerRegistrationSnapshot exit_snapshot;
    CHECK("registration clear 精确重试幂等且保留 Service-owned mode/admission",
          exit_registry.clear_service_owned_worker_registration_after_exit(
              exit_current_lease) &&
          exit_registry.query_service_owned_worker_registration(
              exit_worker_id, &exit_snapshot) &&
          exit_snapshot.service_owned_mode &&
          exit_snapshot.admission_present &&
          exit_snapshot.registration_record_present &&
          !exit_snapshot.registration_active &&
          exit_snapshot.registration_current_epoch &&
          exit_snapshot.registration_matches_admission);
    CHECK("清除 admission 后保留 mode tombstone，不给旧 peer 自动重登",
          exit_registry.rollback_service_owned_worker_admission(
              exit_worker_id, service_owned_worker) &&
          exit_registry.query_service_owned_worker_registration(
              exit_worker_id, &exit_snapshot) &&
          exit_snapshot.service_owned_mode &&
          !exit_snapshot.admission_present &&
          !exit_registry.begin_registration(
              exit_worker_id, RegistrationRole::Worker,
              service_owned_worker, &exit_challenge));

    const SecurityId domain_id = make_id(140);
    StoreDomainRegistry domain_registry;
    CHECK("首次合法 reserve 可绑定 Store domain owner",
          domain_registry.bind_or_authorize(
              domain_id, current, true) &&
          domain_registry.binding_count() == 1);

    PeerIdentity same_domain_process = current;
    ++same_domain_process.process_id;
    ++same_domain_process.process_creation_time;
    same_domain_process.image_path = L"C:\\other\\worker.exe";
    CHECK("同一安全域的不同 Worker 进程可复用 domain",
          identity_same_security_domain(current, same_domain_process) &&
          domain_registry.bind_or_authorize(
              domain_id, same_domain_process, false));

    PeerIdentity foreign_sid = current;
    foreign_sid.user_sid.back() ^= 0x01;
    CHECK("不同 SID 不得使用既有 Store domain",
          !domain_registry.bind_or_authorize(domain_id, foreign_sid, false));

    PeerIdentity foreign_logon = current;
    ++foreign_logon.logon_session.LowPart;
    CHECK("不同 logon session 不得使用既有 Store domain",
          !domain_registry.bind_or_authorize(domain_id, foreign_logon, false));

    PeerIdentity foreign_session = current;
    ++foreign_session.session_id;
    CHECK("不同 Windows session 不得使用既有 Store domain",
          !domain_registry.bind_or_authorize(domain_id, foreign_session, false));

    PeerIdentity foreign_integrity = current;
    ++foreign_integrity.integrity_rid;
    CHECK("不同完整性级别不得使用既有 Store domain",
          !domain_registry.bind_or_authorize(
              domain_id, foreign_integrity, false));

    const SecurityId unbound_domain = make_id(180);
    CHECK("lookup/lease 等只读路径不得抢先绑定未知 domain",
          !domain_registry.bind_or_authorize(
              unbound_domain, current, false) &&
          domain_registry.binding_count() == 1);

    wchar_t temp_buffer[MAX_PATH] = {};
    const DWORD temp_length = GetTempPathW(MAX_PATH, temp_buffer);
    const std::wstring ledger_path = temp_length != 0 &&
            temp_length < MAX_PATH
        ? std::wstring(temp_buffer) + L"fastfs-store-domain-" +
              std::to_wstring(GetCurrentProcessId()) + L"-" +
              std::to_wstring(GetTickCount64()) + L".fdl"
        : std::wstring();
    StoreDomainRegistry persisted_registry;
    StoreDomainRegistry reloaded_registry;
    bool persistence_ok = !ledger_path.empty() &&
        persisted_registry.load_persistent_ledger(ledger_path) &&
        persisted_registry.bind_or_authorize(domain_id, current, true) &&
        persisted_registry.persistent_ledger_present() &&
        reloaded_registry.load_persistent_ledger(ledger_path) &&
        reloaded_registry.persistent_ledger_present() &&
        reloaded_registry.bind_or_authorize(domain_id, current, false) &&
        reloaded_registry.binding_count() == 1;
    CHECK("Store domain owner ledger 可持久化并在重启后恢复",
          persistence_ok);
    if (!ledger_path.empty()) DeleteFileW(ledger_path.c_str());

    std::printf("==== FA03B security: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
