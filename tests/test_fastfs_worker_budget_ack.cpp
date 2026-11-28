/**
 * Mount Worker budget terminal ACK validation.
 *
 * This test exercises the exact local state transition used after ABORT/RELEASE;
 * it requires no named pipe, Service process, mount, or production resource.
 */

#include "runtime/worker/mount_worker_budget_state.h"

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

void make_id(fastfs_runtime_id *out, uint8_t seed)
{
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index < sizeof(out->bytes); ++index) {
        out->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    }
}

fastfs::worker::BudgetReservationState make_state(bool committed)
{
    fastfs::worker::BudgetReservationState state;
    state.clear();
    make_id(&state.reservation_id, 10);
    state.service_epoch = 42;
    state.request_key.struct_size =
        static_cast<uint32_t>(sizeof(state.request_key));
    state.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&state.request_key.client_id, 20);
    make_id(&state.request_key.request_id, 30);
    state.build_key.struct_size = static_cast<uint32_t>(sizeof(state.build_key));
    state.build_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    state.build_key.source_digest.struct_size =
        static_cast<uint32_t>(sizeof(state.build_key.source_digest));
    state.build_key.source_digest.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    state.build_key.source_digest.algorithm = FASTFS_DIGEST_SHA256;
    state.build_key.source_digest.length = 32;
    for (size_t index = 0; index < 32; ++index) {
        state.build_key.source_digest.bytes[index] =
            static_cast<uint8_t>(index + 1);
    }
    state.build_key.source_kind = 1;
    state.build_key.decoder_schema = 1;
    state.build_key.logical_size = 4096;
    state.requested_bytes = 64;
    state.reserved_bytes = 32;
    state.committed_bytes = committed ? 32 : 0;
    state.lease_deadline_unix_ms = 9000;
    state.valid = true;
    state.committed = committed;
    return state;
}

fastfs_service_budget_reservation_reply make_reply(
    const fastfs::worker::BudgetReservationState &state,
    const fastfs_runtime_id &client_id,
    uint32_t terminal_state)
{
    fastfs_service_budget_reservation_reply reply;
    fastfs_service_budget_reservation_reply_init(&reply);
    reply.status = FASTFS_STATUS_OK;
    reply.service_epoch = state.service_epoch;
    reply.client_id = client_id;
    reply.participant_id = client_id;
    reply.reservation_id = state.reservation_id;
    reply.request_key = state.request_key;
    reply.build_key = state.build_key;
    reply.category = FASTFS_BUDGET_CATEGORY_OBJECT;
    reply.state = terminal_state;
    reply.requested_bytes = state.requested_bytes;
    reply.granted_bytes = state.reserved_bytes;
    reply.committed_bytes = state.committed_bytes;
    reply.lease_deadline_unix_ms = state.lease_deadline_unix_ms;
    return reply;
}

bool state_unchanged(const fastfs::worker::BudgetReservationState &before,
                     const fastfs::worker::BudgetReservationState &after)
{
    return after.valid == before.valid && after.committed == before.committed &&
           after.service_epoch == before.service_epoch &&
           fastfs_runtime_id_equal(&after.reservation_id,
                                   &before.reservation_id) &&
           fastfs_request_key_equal(&after.request_key, &before.request_key) &&
           std::memcmp(&after.build_key, &before.build_key,
                       sizeof(before.build_key)) == 0 &&
           after.requested_bytes == before.requested_bytes &&
           after.reserved_bytes == before.reserved_bytes &&
           after.committed_bytes == before.committed_bytes &&
           after.lease_deadline_unix_ms == before.lease_deadline_unix_ms;
}

} // namespace

int main()
{
    std::printf("==== FastFS Worker budget terminal ACK ====" "\n");
    fastfs_runtime_id worker_id{};
    make_id(&worker_id, 20);

    auto committed = make_state(true);
    const auto committed_before = committed;
    auto released = make_reply(committed, worker_id,
                               FASTFS_RESERVATION_RELEASED);
    CHECK("精确 RELEASED ACK 才清除 committed reservation",
          committed.clear_after_terminal_reply(released, worker_id, 42) &&
          !committed.valid && !committed.committed &&
          fastfs_runtime_id_is_zero(&committed.reservation_id) &&
          committed.service_epoch == 0 && committed.requested_bytes == 0 &&
          committed.reserved_bytes == 0 && committed.committed_bytes == 0);

    auto denied_state = make_state(true);
    const auto denied_before = denied_state;
    auto denied = make_reply(denied_state, worker_id,
                             FASTFS_RESERVATION_RELEASED);
    denied.status = FASTFS_STATUS_ACCESS_DENIED;
    CHECK("拒绝响应保留 reservation 重试凭据",
          !denied_state.clear_after_terminal_reply(denied, worker_id, 42) &&
          state_unchanged(denied_before, denied_state));

    auto lost_ack_state = make_state(true);
    const auto lost_ack_before = lost_ack_state;
    auto lost_ack_reply = make_reply(lost_ack_state, worker_id,
                                     FASTFS_RESERVATION_RELEASED);
    CHECK("事务/ACK 丢失不清除 reservation 重试凭据",
          !fastfs::worker::clear_budget_reservation_after_exchange(
              lost_ack_state, false, lost_ack_reply, worker_id, 42) &&
          state_unchanged(lost_ack_before, lost_ack_state));

    auto wrong_id_state = make_state(true);
    const auto wrong_id_before = wrong_id_state;
    auto wrong_id = make_reply(wrong_id_state, worker_id,
                               FASTFS_RESERVATION_RELEASED);
    make_id(&wrong_id.reservation_id, 90);
    CHECK("错误 reservation ID 的 ACK 不清本地状态",
          !wrong_id_state.clear_after_terminal_reply(
              wrong_id, worker_id, 42) &&
          state_unchanged(wrong_id_before, wrong_id_state));

    auto wrong_epoch_state = make_state(true);
    const auto wrong_epoch_before = wrong_epoch_state;
    auto wrong_epoch = make_reply(wrong_epoch_state, worker_id,
                                  FASTFS_RESERVATION_RELEASED);
    ++wrong_epoch.service_epoch;
    CHECK("旧或错误 Service epoch 的 ACK 保留本地状态",
          !wrong_epoch_state.clear_after_terminal_reply(
              wrong_epoch, worker_id, 42) &&
          state_unchanged(wrong_epoch_before, wrong_epoch_state));

    auto wrong_amount_state = make_state(true);
    const auto wrong_amount_before = wrong_amount_state;
    auto wrong_amount = make_reply(wrong_amount_state, worker_id,
                                   FASTFS_RESERVATION_RELEASED);
    ++wrong_amount.granted_bytes;
    CHECK("账目不匹配的 ACK 保留本地状态",
          !wrong_amount_state.clear_after_terminal_reply(
              wrong_amount, worker_id, 42) &&
          state_unchanged(wrong_amount_before, wrong_amount_state));

    auto aborted_state = make_state(false);
    const auto aborted_before = aborted_state;
    auto aborted = make_reply(aborted_state, worker_id,
                              FASTFS_RESERVATION_ABORTED);
    CHECK("精确 ABORTED ACK 才清除未提交 reservation",
          aborted_state.clear_after_terminal_reply(aborted, worker_id, 42) &&
          !aborted_state.valid && !aborted_state.committed &&
          fastfs_runtime_id_is_zero(&aborted_state.reservation_id) &&
          aborted_before.valid);

    std::printf("==== Worker budget ACK: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
