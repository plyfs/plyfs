#include "service_mount_operation_ledger.h"

#include <algorithm>
#include <cstring>
#include <utility>

namespace fastfs::service {

ServiceMountOperationLedger::ServiceMountOperationLedger(
    uint64_t service_epoch) noexcept
    : service_epoch_(service_epoch)
{
}

ServiceMountOperationAcceptResult ServiceMountOperationLedger::reserve(
    uint64_t service_epoch,
    const fastfs_request_key &request_key,
    const std::array<uint8_t, 32> &intent_digest,
    ServiceMountOperationSnapshot *out)
{
    if (out != nullptr) *out = ServiceMountOperationSnapshot{};
    OperationKey key{};
    if (service_epoch_ == 0 || service_epoch == 0 ||
        !make_key(request_key, &key) ||
        !digest_is_nonzero(intent_digest) || out == nullptr) {
        return ServiceMountOperationAcceptResult::Invalid;
    }
    if (service_epoch != service_epoch_)
        return ServiceMountOperationAcceptResult::StaleEpoch;

    std::lock_guard<std::mutex> lock(mutex_);
    const auto existing = records_.find(key);
    if (existing != records_.end()) {
        if (existing->second.snapshot.intent_digest != intent_digest)
            return ServiceMountOperationAcceptResult::Conflict;
        *out = existing->second.snapshot;
        return ServiceMountOperationAcceptResult::Replay;
    }
    if (records_.size() >= kMaximumRecordsPerEpoch ||
        pending_count_locked() >= kMaximumPending) {
        return ServiceMountOperationAcceptResult::Busy;
    }

    Record record;
    record.snapshot.service_epoch = service_epoch_;
    record.snapshot.request_key = request_key;
    record.snapshot.intent_digest = intent_digest;
    try {
        const auto inserted = records_.emplace(key, std::move(record));
        if (!inserted.second) return ServiceMountOperationAcceptResult::Busy;
        *out = inserted.first->second.snapshot;
    } catch (...) {
        return ServiceMountOperationAcceptResult::Busy;
    }
    return ServiceMountOperationAcceptResult::Created;
}

bool ServiceMountOperationLedger::mark_starting(
    uint64_t service_epoch,
    const fastfs_request_key &request_key)
{
    if (service_epoch_ == 0 || service_epoch == 0 ||
        service_epoch != service_epoch_) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    std::map<OperationKey, Record>::iterator found;
    if (!find_locked(request_key, &found) ||
        found->second.snapshot.state != ServiceMountOperationState::Accepted) {
        return false;
    }
    found->second.snapshot.state = ServiceMountOperationState::Starting;
    return true;
}

bool ServiceMountOperationLedger::mark_failed(
    uint64_t service_epoch,
    const fastfs_request_key &request_key,
    fastfs_status_t failure)
{
    if (service_epoch_ == 0 || service_epoch == 0 ||
        service_epoch != service_epoch_ || failure == FASTFS_STATUS_OK ||
        failure == FASTFS_STATUS_CANCELLED ||
        failure > FASTFS_STATUS_PROTOCOL) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    std::map<OperationKey, Record>::iterator found;
    if (!find_locked(request_key, &found) ||
        (found->second.snapshot.state != ServiceMountOperationState::Accepted &&
         found->second.snapshot.state != ServiceMountOperationState::Starting)) {
        return false;
    }
    found->second.snapshot.state = ServiceMountOperationState::Failed;
    found->second.snapshot.result = failure;
    return true;
}

bool ServiceMountOperationLedger::cancel_accepted(
    uint64_t service_epoch,
    const fastfs_request_key &request_key)
{
    if (service_epoch_ == 0 || service_epoch == 0 ||
        service_epoch != service_epoch_) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    std::map<OperationKey, Record>::iterator found;
    if (!find_locked(request_key, &found) ||
        found->second.snapshot.state != ServiceMountOperationState::Accepted) {
        return false;
    }
    found->second.snapshot.state = ServiceMountOperationState::Cancelled;
    found->second.snapshot.result = FASTFS_STATUS_CANCELLED;
    return true;
}

bool ServiceMountOperationLedger::abandon_unqueued(
    uint64_t service_epoch,
    const fastfs_request_key &request_key)
{
    if (service_epoch_ == 0 || service_epoch == 0 ||
        service_epoch != service_epoch_) return false;
    OperationKey key{};
    if (!make_key(request_key, &key)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = records_.find(key);
    if (found == records_.end() ||
        found->second.snapshot.state != ServiceMountOperationState::Accepted) {
        return false;
    }
    records_.erase(found);
    return true;
}

ServiceMountOperationLookupResult ServiceMountOperationLedger::query(
    uint64_t service_epoch,
    const fastfs_request_key &request_key,
    ServiceMountOperationSnapshot *out) const
{
    if (out != nullptr) *out = ServiceMountOperationSnapshot{};
    if (out == nullptr || service_epoch_ == 0 || service_epoch == 0 ||
        !fastfs_request_key_is_valid(&request_key))
        return ServiceMountOperationLookupResult::Invalid;
    if (service_epoch != service_epoch_)
        return ServiceMountOperationLookupResult::StaleEpoch;
    std::lock_guard<std::mutex> lock(mutex_);
    std::map<OperationKey, Record>::const_iterator found;
    if (!find_locked(request_key, &found))
        return ServiceMountOperationLookupResult::NotFound;
    *out = found->second.snapshot;
    return ServiceMountOperationLookupResult::Found;
}

std::size_t ServiceMountOperationLedger::record_count() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return records_.size();
}

std::size_t ServiceMountOperationLedger::pending_count() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return pending_count_locked();
}

bool ServiceMountOperationLedger::make_key(
    const fastfs_request_key &request_key,
    OperationKey *out) noexcept
{
    if (out == nullptr || !fastfs_request_key_is_valid(&request_key))
        return false;
    OperationKey key{};
    std::memcpy(key.first.data(), request_key.client_id.bytes,
                key.first.size());
    std::memcpy(key.second.data(), request_key.request_id.bytes,
                key.second.size());
    *out = key;
    return true;
}

bool ServiceMountOperationLedger::digest_is_nonzero(
    const std::array<uint8_t, 32> &digest) noexcept
{
    return std::any_of(digest.begin(), digest.end(),
                       [](uint8_t byte) { return byte != 0; });
}

bool ServiceMountOperationLedger::find_locked(
    const fastfs_request_key &request_key,
    std::map<OperationKey, Record>::iterator *out)
{
    if (out == nullptr) return false;
    OperationKey key{};
    if (!make_key(request_key, &key)) return false;
    const auto found = records_.find(key);
    if (found == records_.end()) return false;
    *out = found;
    return true;
}

bool ServiceMountOperationLedger::find_locked(
    const fastfs_request_key &request_key,
    std::map<OperationKey, Record>::const_iterator *out) const
{
    if (out == nullptr) return false;
    OperationKey key{};
    if (!make_key(request_key, &key)) return false;
    const auto found = records_.find(key);
    if (found == records_.end()) return false;
    *out = found;
    return true;
}

std::size_t ServiceMountOperationLedger::pending_count_locked() const noexcept
{
    std::size_t count = 0;
    for (const auto &entry : records_) {
        const ServiceMountOperationState state = entry.second.snapshot.state;
        if (state == ServiceMountOperationState::Accepted ||
            state == ServiceMountOperationState::Starting) {
            ++count;
        }
    }
    return count;
}

} // namespace fastfs::service
