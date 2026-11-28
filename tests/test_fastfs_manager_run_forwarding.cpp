/**
 * FA10D 2-P0.3/3：Manager RUN ledger 与 public→Worker 转发前置专项。
 *
 * 本专项只验证 Manager 侧 bounded ledger 的幂等/冲突/失败回放合同；
 * 真实 public RUN E2E 由产品入口专项和独立 SCM transcript 证明，本测试不重复启动外部服务。
 */

#include "runtime/manager/manager_run_ledger.h"

#include <cstdint>
#include <cstdio>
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
    std::fflush(stdout);                                                  \
} while (0)

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

fastfs_request_key make_key(uint8_t seed)
{
    fastfs_request_key key;
    key.struct_size = sizeof(key);
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, seed);
    make_id(&key.request_id, static_cast<uint8_t>(seed + 1));
    return key;
}

fastfs_manager_run_reply make_success(const fastfs_request_key &key)
{
    fastfs_manager_run_reply reply;
    fastfs_manager_run_reply_init(&reply);
    reply.request_key = key;
    reply.status = FASTFS_STATUS_OK;
    reply.process_state = FASTFS_MANAGER_RUN_STATE_STOPPED;
    make_id(&reply.process_id, 71);
    reply.exit_code = 0;
    reply.exit_code_valid = 1;
    return reply;
}

fastfs_manager_run_reply make_failure(const fastfs_request_key &key)
{
    fastfs_manager_run_reply reply;
    fastfs_manager_run_reply_init(&reply);
    reply.request_key = key;
    reply.status = FASTFS_STATUS_ACCESS_DENIED;
    reply.process_state = FASTFS_MANAGER_RUN_STATE_FAILED;
    return reply;
}

} // namespace

int main()
{
    std::printf("==== FA10D 2-P0.3/3 Manager RUN ledger ====\n");

    const fastfs_request_key first_key = make_key(11);
    const fastfs_request_key second_key = make_key(31);
    const std::vector<uint8_t> first_payload = {1, 2, 3, 4};
    const std::vector<uint8_t> changed_payload = {1, 2, 3, 5};
    fastfs::manager::ManagerRunLedger ledger;
    fastfs_manager_run_reply replay;

    const auto first = ledger.admit(first_key, first_payload, &replay);
    CHECK("首个 public RUN key 进入 InFlight 且只允许 start",
          first.status == FASTFS_STATUS_OK && first.start && !first.replay &&
          ledger.state() == fastfs::manager::ManagerRunLedgerState::InFlight);

    fastfs_runtime_id private_id;
    make_id(&private_id, 51);
    CHECK("ledger 绑定独立 private frame request_id",
          ledger.bind_private_request_id(private_id) &&
          fastfs_runtime_id_equal(&ledger.private_request_id(), &private_id));

    const fastfs_manager_run_reply success = make_success(first_key);
    CHECK("合法 Worker 映射后的 public reply 可完成 ledger",
          ledger.complete(success) &&
          ledger.state() == fastfs::manager::ManagerRunLedgerState::Completed);

    const auto same = ledger.admit(first_key, first_payload, &replay);
    CHECK("同 key + 同 payload 只回放同一结果",
          same.replay && same.status == FASTFS_STATUS_OK &&
          fastfs_runtime_id_equal(&replay.process_id, &success.process_id) &&
          replay.exit_code_valid == success.exit_code_valid);

    const auto conflict = ledger.admit(first_key, changed_payload, &replay);
    CHECK("同 key + 不同 payload 返回 ALREADY_EXISTS",
          !conflict.start && !conflict.replay &&
          conflict.status == FASTFS_STATUS_ALREADY_EXISTS);

    const auto busy = ledger.admit(second_key, first_payload, &replay);
    CHECK("不同 key 不绕过单 mount ledger 二次启动",
          !busy.start && !busy.replay && busy.status == FASTFS_STATUS_BUSY);

    fastfs::manager::ManagerRunLedger failed_ledger;
    const auto failure_start = failed_ledger.admit(
        second_key, first_payload, nullptr);
    const fastfs_manager_run_reply failure = make_failure(second_key);
    CHECK("Worker failure reply 可被 ledger 固定保存",
          failure_start.start && failed_ledger.complete(failure) &&
          failed_ledger.state() ==
              fastfs::manager::ManagerRunLedgerState::Failed);
    const auto failure_replay = failed_ledger.admit(
        second_key, first_payload, &replay);
    CHECK("失败结果也只能按同 key + 同 payload 回放",
          failure_replay.replay &&
          failure_replay.status == FASTFS_STATUS_ACCESS_DENIED &&
          replay.status == FASTFS_STATUS_ACCESS_DENIED &&
          fastfs_runtime_id_is_zero(&replay.process_id));

    const fastfs_request_key wrong_key = make_key(91);
    const fastfs_manager_run_reply wrong_key_reply = make_success(wrong_key);
    CHECK("不同 public key 的 Worker reply 不得完成当前 ledger",
          !failed_ledger.complete(wrong_key_reply));

    fastfs_request_key zero_key{};
    const auto invalid = ledger.admit(zero_key, first_payload, &replay);
    CHECK("非法 request key 在 ledger admission 前拒绝",
          !invalid.start && !invalid.replay &&
          invalid.status == FASTFS_STATUS_INVALID_ARGUMENT);

    std::printf("==== FA10D 2-P0.3/3 Manager RUN ledger: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
