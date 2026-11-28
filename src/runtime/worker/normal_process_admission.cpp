#include "normal_process_admission.h"

#include <cstring>

namespace fastfs::worker {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool valid_identity(const fastfs_runtime_id &value)
{
    return fastfs_runtime_id_is_valid(&value) &&
           !fastfs_runtime_id_is_zero(&value);
}

} // namespace

NormalProcessAdmissionLedger::NormalProcessAdmissionLedger(
    const NormalProcessAdmissionConfig &config)
    : config_(config)
{
}

NormalProcessAdmissionDecision NormalProcessAdmissionLedger::reject(
    fastfs_status_t status,
    const char *message,
    std::string *error) const
{
    set_error(error, message);
    NormalProcessAdmissionDecision decision;
    decision.status = status;
    return decision;
}

bool NormalProcessAdmissionLedger::identity_matches(
    const fastfs_worker_run_request &request) const
{
    return valid_identity(config_.mount_id) &&
           valid_identity(config_.worker_id) &&
           valid_identity(config_.view_id) &&
           valid_identity(config_.generation_id) &&
           config_.service_epoch != 0 &&
           fastfs_runtime_id_equal(&request.mount_id, &config_.mount_id) &&
           fastfs_runtime_id_equal(&request.worker_id, &config_.worker_id) &&
           fastfs_runtime_id_equal(&request.view_id, &config_.view_id) &&
           fastfs_runtime_id_equal(&request.generation_id,
                                   &config_.generation_id) &&
           request.service_epoch == config_.service_epoch;
}

NormalProcessAdmissionDecision NormalProcessAdmissionLedger::admit(
    const fastfs_worker_run_request &request,
    const std::vector<uint8_t> &payload,
    std::string *error)
{
    if (!fastfs_worker_run_request_is_valid(&request, payload.size()) ||
        std::memcmp(payload.data(), &request, sizeof(request)) != 0) {
        return reject(FASTFS_STATUS_INVALID_ARGUMENT,
                      "invalid Worker RUN request", error);
    }
    if (request.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT) {
        return reject(FASTFS_STATUS_UNSUPPORTED,
                      "Normal Mount admission rejects non-Normal exposure",
                      error);
    }
    if (!identity_matches(request)) {
        return reject(FASTFS_STATUS_ACCESS_DENIED,
                      "Worker RUN identity or service epoch mismatch", error);
    }
    if (!config_.process_plane_enabled ||
        !fastfs_capabilities_satisfy(
            config_.supported_capabilities,
            request.required_capabilities,
            nullptr)) {
        return reject(FASTFS_STATUS_UNSUPPORTED,
                      "Normal Mount process capability is disabled", error);
    }

    if (state_ == NormalProcessAdmissionState::Empty) {
        try {
            request_payload_ = payload;
        } catch (...) {
            return reject(FASTFS_STATUS_OUT_OF_MEMORY,
                          "store Worker RUN request failed", error);
        }
        request_key_ = request.request_key;
        state_ = NormalProcessAdmissionState::Accepted;
        if (error != nullptr) error->clear();
        NormalProcessAdmissionDecision decision;
        decision.status = FASTFS_STATUS_OK;
        decision.start = true;
        return decision;
    }

    if (!fastfs_request_key_equal(&request.request_key, &request_key_)) {
        return reject(FASTFS_STATUS_BUSY,
                      "Normal Mount owner already has another request", error);
    }
    if (payload != request_payload_) {
        return reject(FASTFS_STATUS_ALREADY_EXISTS,
                      "same request key has different payload", error);
    }
    if (error != nullptr) error->clear();
    NormalProcessAdmissionDecision decision;
    decision.status = FASTFS_STATUS_OK;
    decision.replay = true;
    decision.preserve_on_disconnect =
        state_ == NormalProcessAdmissionState::Disconnected;
    return decision;
}

bool NormalProcessAdmissionLedger::mark_control_disconnected(
    std::string *error)
{
    if (state_ == NormalProcessAdmissionState::Empty) {
        set_error(error, "no accepted Worker RUN session");
        return false;
    }
    if (state_ == NormalProcessAdmissionState::Accepted)
        state_ = NormalProcessAdmissionState::Disconnected;
    if (error != nullptr) error->clear();
    return true;
}

bool NormalProcessAdmissionLedger::mark_terminal(uint32_t process_state,
                                                 std::string *error)
{
    if (state_ == NormalProcessAdmissionState::Empty) {
        set_error(error, "no accepted Worker RUN session");
        return false;
    }
    if (state_ == NormalProcessAdmissionState::Stopped ||
        state_ == NormalProcessAdmissionState::Failed) {
        set_error(error, "Worker RUN terminal state already recorded");
        return false;
    }
    if (process_state == FASTFS_WORKER_RUN_STATE_STOPPED) {
        state_ = NormalProcessAdmissionState::Stopped;
    } else if (process_state == FASTFS_WORKER_RUN_STATE_FAILED) {
        state_ = NormalProcessAdmissionState::Failed;
    } else {
        set_error(error, "invalid Worker RUN terminal state");
        return false;
    }
    if (error != nullptr) error->clear();
    return true;
}

} // namespace fastfs::worker
