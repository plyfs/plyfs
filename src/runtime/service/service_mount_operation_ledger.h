/**
 * @file service_mount_operation_ledger.h
 *
 * FA10 S2：单个 Service epoch 内异步 MOUNT operation 的有界状态账本原语。
 */

#ifndef FASTFS_SERVICE_MOUNT_OPERATION_LEDGER_H
#define FASTFS_SERVICE_MOUNT_OPERATION_LEDGER_H

#include "../../contracts/fastfs_runtime_contract.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <utility>

namespace fastfs::service {

enum class ServiceMountOperationState : uint32_t {
    Accepted = 1,
    Starting = 2,
    Ready = 3,
    Failed = 4,
    Cancelled = 5
};

enum class ServiceMountOperationAcceptResult : uint32_t {
    Created = 1,
    Replay = 2,
    Conflict = 3,
    Busy = 4,
    StaleEpoch = 5,
    Invalid = 6
};

enum class ServiceMountOperationLookupResult : uint32_t {
    Found = 1,
    NotFound = 2,
    StaleEpoch = 3,
    Invalid = 4
};

struct ServiceMountOperationSnapshot final {
    uint64_t service_epoch = 0;
    fastfs_request_key request_key{};
    std::array<uint8_t, 32> intent_digest{};
    ServiceMountOperationState state = ServiceMountOperationState::Accepted;
    fastfs_status_t result = FASTFS_STATUS_BUSY;
    fastfs_mount_id mount_id{};
    uint64_t catalog_revision = 0;

    ServiceMountOperationSnapshot() noexcept
    {
        request_key.struct_size = static_cast<uint32_t>(sizeof(request_key));
        request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        fastfs_runtime_id_init(&request_key.client_id);
        fastfs_runtime_id_init(&request_key.request_id);
        fastfs_runtime_id_init(&mount_id);
    }
};

/*
 * The ledger is intentionally volatile and scoped to one Service epoch. It is
 * not yet wired to a MOUNT protocol or worker launch. The caller supplies an
 * already canonicalized 32-byte intent digest; this class only compares it and
 * does not hash or authenticate the request. Callers reserve before queue
 * submit, abandon only on a definite submit failure, and expose Accepted only
 * after submit succeeds. A replay never authorizes a second queue submit.
 *
 * There is no Ready transition API yet: a future caller must add one that can
 * only consume proof of exact Worker registration + WorkerControl READY +
 * durable catalog commit. This prevents a generic task callback from claiming
 * mount readiness.
 */
class ServiceMountOperationLedger final {
public:
    static constexpr std::size_t kMaximumRecordsPerEpoch = 128;
    static constexpr std::size_t kMaximumPending = 65; /* 64 queued + 1 running */

    explicit ServiceMountOperationLedger(uint64_t service_epoch) noexcept;

    ServiceMountOperationAcceptResult reserve(
        uint64_t service_epoch,
        const fastfs_request_key &request_key,
        const std::array<uint8_t, 32> &intent_digest,
        ServiceMountOperationSnapshot *out);

    bool mark_starting(uint64_t service_epoch,
                       const fastfs_request_key &request_key);
    bool mark_failed(uint64_t service_epoch,
                     const fastfs_request_key &request_key,
                     fastfs_status_t failure);
    /* Queue OnDiscard callback: only an operation still Accepted can cancel. */
    bool cancel_accepted(uint64_t service_epoch,
                         const fastfs_request_key &request_key);
    /* Remove a reservation only after a definite queue-submit failure. */
    bool abandon_unqueued(uint64_t service_epoch,
                          const fastfs_request_key &request_key);

    ServiceMountOperationLookupResult query(
        uint64_t service_epoch,
        const fastfs_request_key &request_key,
        ServiceMountOperationSnapshot *out) const;

    uint64_t service_epoch() const noexcept { return service_epoch_; }
    std::size_t record_count() const noexcept;
    std::size_t pending_count() const noexcept;

private:
    using IdBytes = std::array<uint8_t, 16>;
    using OperationKey = std::pair<IdBytes, IdBytes>;

    struct Record final {
        ServiceMountOperationSnapshot snapshot;
    };

    static bool make_key(const fastfs_request_key &request_key,
                         OperationKey *out) noexcept;
    static bool digest_is_nonzero(
        const std::array<uint8_t, 32> &digest) noexcept;
    bool find_locked(const fastfs_request_key &request_key,
                     std::map<OperationKey, Record>::iterator *out);
    bool find_locked(const fastfs_request_key &request_key,
                     std::map<OperationKey, Record>::const_iterator *out) const;
    std::size_t pending_count_locked() const noexcept;

    const uint64_t service_epoch_;
    mutable std::mutex mutex_;
    std::map<OperationKey, Record> records_;
};

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_MOUNT_OPERATION_LEDGER_H */
