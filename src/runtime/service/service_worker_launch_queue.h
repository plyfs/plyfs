/**
 * @file service_worker_launch_queue.h
 *
 * Service-owned bounded executor for future mount Worker launch/recovery work.
 */

#ifndef FASTFS_SERVICE_WORKER_LAUNCH_QUEUE_H
#define FASTFS_SERVICE_WORKER_LAUNCH_QUEUE_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "../../contracts/fastfs_contract.h"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

namespace fastfs::service {

/*
 * Serial, bounded launch-work executor owned by the single machine Service.
 * A running task must observe stop_event and finish in bounded time. Queued
 * tasks have not been accepted as mounts and are discarded when the queue stops.
 */
class ServiceWorkerLaunchQueue final {
    struct ReservationLifetime;

public:
    static constexpr std::size_t kCapacity = 64;
    using Task = std::function<void(HANDLE stop_event)>;
    using OnDiscard = std::function<void()>;

    /*
     * A capacity claim held across a caller's durable journal write. It does
     * not itself accept or persist a mount. Dropping it releases the slot;
     * stop/restart invalidates it and commit then returns BUSY. The weak
     * lifetime link makes a reservation safe to destroy after the queue.
     */
    class Reservation final {
    public:
        Reservation() = default;
        ~Reservation();
        Reservation(const Reservation &) = delete;
        Reservation &operator=(const Reservation &) = delete;
        Reservation(Reservation &&other) noexcept;
        Reservation &operator=(Reservation &&other) noexcept;

        /* True while this object still owns a token; commit validates epoch. */
        bool active() const noexcept { return generation_ != 0; }
        fastfs_status_t commit(Task task,
                               OnDiscard on_discard = OnDiscard{});
        void reset() noexcept;

    private:
        friend class ServiceWorkerLaunchQueue;
        void clear() noexcept;

        std::weak_ptr<ReservationLifetime> lifetime_;
        uint64_t generation_ = 0;
    };

    ServiceWorkerLaunchQueue();
    ~ServiceWorkerLaunchQueue();

    ServiceWorkerLaunchQueue(const ServiceWorkerLaunchQueue &) = delete;
    ServiceWorkerLaunchQueue &operator=(const ServiceWorkerLaunchQueue &) = delete;

    /* Idempotent while running; may be started again after a completed stop. */
    bool start();
    /* Reserve one pending slot before publishing durable acceptance. */
    fastfs_status_t reserve(Reservation *reservation);
    /* on_discard runs once, outside the queue lock, if the task never starts. */
    fastfs_status_t submit(Task task,
                           OnDiscard on_discard = OnDiscard{});
    /* Nonblocking admission fence: signal running work and defer discard callbacks to stop(). */
    void request_stop() noexcept;
    void stop();

    bool running() const noexcept;
    std::size_t pending_count() const noexcept;
    std::size_t reserved_count() const noexcept;
    DWORD last_error() const noexcept { return last_error_.load(); }

private:
    struct ReservationLifetime final {
        std::mutex mutex;
        ServiceWorkerLaunchQueue *owner = nullptr;
    };

    struct PendingTask final {
        Task run;
        OnDiscard on_discard;
    };

    void run();
    void enqueue_locked(Task &&task, OnDiscard &&on_discard) noexcept;
    void reset_stopped_state_locked();
    void advance_generation_locked() noexcept;
    fastfs_status_t commit_reservation(Reservation &reservation,
                                       Task &&task,
                                       OnDiscard &&on_discard);
    void release_reservation(uint64_t generation) noexcept;

    mutable std::mutex mutex_;
    std::mutex join_mutex_;
    std::condition_variable condition_;
    /* 固定存储保证 slot reserve 后的 publication 不再分配队列节点。 */
    std::array<PendingTask, kCapacity> pending_{};
    std::size_t pending_head_ = 0;
    std::size_t pending_count_ = 0;
    std::array<PendingTask, kCapacity> deferred_discarded_{};
    std::size_t deferred_discarded_count_ = 0;
    std::shared_ptr<ReservationLifetime> reservation_lifetime_;
    std::thread thread_;
    HANDLE stop_event_ = nullptr;
    bool ever_started_ = false;
    bool accepting_ = false;
    bool stopping_ = false;
    std::size_t reserved_count_ = 0;
    uint64_t generation_ = 0;
    std::atomic<DWORD> worker_thread_id_{0};
    std::atomic<DWORD> last_error_{ERROR_SUCCESS};
};

} // namespace fastfs::service

#endif // FASTFS_SERVICE_WORKER_LAUNCH_QUEUE_H
