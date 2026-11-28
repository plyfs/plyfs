/**
 * @file mount_worker_budget_state.h
 *
 * Mount Worker 本地预算 reservation 的终态确认规则。
 */

#ifndef FASTFS_MOUNT_WORKER_BUDGET_STATE_H
#define FASTFS_MOUNT_WORKER_BUDGET_STATE_H

#include "../service/service_protocol.h"

#include <cstring>

namespace fastfs::worker {

struct BudgetReservationState final {
    fastfs_runtime_id reservation_id{};
    uint64_t service_epoch = 0;
    fastfs_request_key request_key{};
    fastfs_build_key build_key{};
    uint64_t requested_bytes = 0;
    uint64_t reserved_bytes = 0;
    uint64_t committed_bytes = 0;
    uint64_t lease_deadline_unix_ms = 0;
    bool valid = false;
    bool committed = false;

    void clear() noexcept
    {
        fastfs_runtime_id_init(&reservation_id);
        service_epoch = 0;
        std::memset(&request_key, 0, sizeof(request_key));
        std::memset(&build_key, 0, sizeof(build_key));
        requested_bytes = 0;
        reserved_bytes = 0;
        committed_bytes = 0;
        lease_deadline_unix_ms = 0;
        valid = false;
        committed = false;
    }

    /*
     * 只有 Service 对同一 reservation、同一 Worker/epoch 和完整账目返回
     * 预期终态时才清除本地重试凭据。连接失败、丢 ACK 或未知响应均保留原状态。
     */
    bool clear_after_terminal_reply(
        const fastfs_service_budget_reservation_reply &reply,
        const fastfs_runtime_id &client_id,
        uint64_t expected_service_epoch) noexcept
    {
        const uint32_t expected_state = committed
            ? FASTFS_RESERVATION_RELEASED
            : FASTFS_RESERVATION_ABORTED;
        if (!valid || !fastfs_service_budget_reservation_reply_is_valid(&reply) ||
            reply.status != FASTFS_STATUS_OK ||
            reply.service_epoch != expected_service_epoch ||
            expected_service_epoch != service_epoch ||
            !fastfs_runtime_id_equal(&reply.client_id, &client_id) ||
            !fastfs_runtime_id_equal(&reply.participant_id, &client_id) ||
            !fastfs_runtime_id_equal(&reply.reservation_id, &reservation_id) ||
            !fastfs_request_key_equal(&reply.request_key, &request_key) ||
            reply.category != FASTFS_BUDGET_CATEGORY_OBJECT ||
            reply.state != expected_state || reply.recovery_pending != 0 ||
            reply.requested_bytes != requested_bytes ||
            reply.granted_bytes != reserved_bytes ||
            reply.committed_bytes != committed_bytes ||
            reply.lease_deadline_unix_ms != lease_deadline_unix_ms ||
            std::memcmp(&reply.build_key, &build_key, sizeof(build_key)) != 0) {
            return false;
        }
        clear();
        return true;
    }
};

inline bool clear_budget_reservation_after_exchange(
    BudgetReservationState &reservation,
    bool exchange_succeeded,
    const fastfs_service_budget_reservation_reply &reply,
    const fastfs_runtime_id &client_id,
    uint64_t expected_service_epoch) noexcept
{
    return exchange_succeeded && reservation.clear_after_terminal_reply(
                                    reply,
                                    client_id,
                                    expected_service_epoch);
}

} // namespace fastfs::worker

#endif /* FASTFS_MOUNT_WORKER_BUDGET_STATE_H */
