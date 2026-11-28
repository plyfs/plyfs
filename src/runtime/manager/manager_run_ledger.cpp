#include "manager_run_ledger.h"

namespace fastfs::manager {

ManagerRunLedgerDecision ManagerRunLedger::admit(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &payload,
    fastfs_manager_run_reply *replay_reply)
{
    ManagerRunLedgerDecision decision;
    if (replay_reply != nullptr) fastfs_manager_run_reply_init(replay_reply);
    if (!fastfs_request_key_is_valid(&request_key) ||
        payload.size() > FASTFS_MANAGER_MAX_PAYLOAD) {
        decision.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return decision;
    }

    if (state_ == ManagerRunLedgerState::Empty) {
        try {
            payload_ = payload;
        } catch (...) {
            decision.status = FASTFS_STATUS_OUT_OF_MEMORY;
            return decision;
        }
        request_key_ = request_key;
        fastfs_runtime_id_init(&private_request_id_);
        worker_payload_.clear();
        state_ = ManagerRunLedgerState::InFlight;
        result_valid_ = false;
        decision.status = FASTFS_STATUS_OK;
        decision.start = true;
        return decision;
    }

    if (!fastfs_request_key_equal(&request_key_, &request_key)) {
        decision.status = FASTFS_STATUS_BUSY;
        return decision;
    }
    if (payload != payload_) {
        decision.status = FASTFS_STATUS_ALREADY_EXISTS;
        return decision;
    }
    if (result_valid_ && replay_reply != nullptr) {
        *replay_reply = result_;
        decision.status = result_.status;
        decision.replay = true;
        return decision;
    }
    decision.status = FASTFS_STATUS_BUSY;
    return decision;
}

bool ManagerRunLedger::complete(const fastfs_manager_run_reply &reply)
{
    if (state_ != ManagerRunLedgerState::InFlight ||
        !fastfs_manager_run_reply_is_valid(&reply) ||
        !fastfs_request_key_equal(&reply.request_key, &request_key_)) {
        return false;
    }
    result_ = reply;
    result_valid_ = true;
    state_ = reply.status == FASTFS_STATUS_OK
        ? ManagerRunLedgerState::Completed
        : ManagerRunLedgerState::Failed;
    return true;
}

bool ManagerRunLedger::bind_private_request_id(
    const fastfs_runtime_id &private_request_id)
{
    if (state_ != ManagerRunLedgerState::InFlight ||
        !fastfs_runtime_id_is_valid(&private_request_id) ||
        fastfs_runtime_id_is_zero(&private_request_id) ||
        !fastfs_runtime_id_is_zero(&private_request_id_)) {
        return false;
    }
    private_request_id_ = private_request_id;
    return true;
}

bool ManagerRunLedger::bind_worker_payload(
    const std::vector<uint8_t> &payload)
{
    if (state_ != ManagerRunLedgerState::InFlight ||
        payload.empty() || payload.size() > FASTFS_MANAGER_MAX_PAYLOAD ||
        !worker_payload_.empty()) {
        return false;
    }
    try {
        worker_payload_ = payload;
    } catch (...) {
        return false;
    }
    return true;
}

} // namespace fastfs::manager
