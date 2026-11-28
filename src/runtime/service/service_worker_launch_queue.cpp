#include "service_worker_launch_queue.h"

#include <utility>

namespace fastfs::service {

ServiceWorkerLaunchQueue::ServiceWorkerLaunchQueue()
    : reservation_lifetime_(std::make_shared<ReservationLifetime>())
{
    reservation_lifetime_->owner = this;
}

ServiceWorkerLaunchQueue::Reservation::~Reservation()
{
    reset();
}

ServiceWorkerLaunchQueue::Reservation::Reservation(Reservation &&other) noexcept
    : lifetime_(std::move(other.lifetime_)),
      generation_(other.generation_)
{
    other.clear();
}

ServiceWorkerLaunchQueue::Reservation &
ServiceWorkerLaunchQueue::Reservation::operator=(Reservation &&other) noexcept
{
    if (this == &other) return *this;
    reset();
    lifetime_ = std::move(other.lifetime_);
    generation_ = other.generation_;
    other.clear();
    return *this;
}

void ServiceWorkerLaunchQueue::Reservation::clear() noexcept
{
    lifetime_.reset();
    generation_ = 0;
}

void ServiceWorkerLaunchQueue::Reservation::reset() noexcept
{
    if (generation_ == 0) return;
    const std::shared_ptr<ReservationLifetime> lifetime = lifetime_.lock();
    if (lifetime != nullptr) {
        std::lock_guard<std::mutex> lifetime_lock(lifetime->mutex);
        if (lifetime->owner != nullptr)
            lifetime->owner->release_reservation(generation_);
    }
    clear();
}

fastfs_status_t ServiceWorkerLaunchQueue::Reservation::commit(
    Task task,
    OnDiscard on_discard)
{
    if (generation_ == 0 || !task) return FASTFS_STATUS_INVALID_ARGUMENT;
    const std::shared_ptr<ReservationLifetime> lifetime = lifetime_.lock();
    if (lifetime == nullptr) {
        clear();
        return FASTFS_STATUS_BUSY;
    }
    std::lock_guard<std::mutex> lifetime_lock(lifetime->mutex);
    if (lifetime->owner == nullptr) {
        clear();
        return FASTFS_STATUS_BUSY;
    }
    return lifetime->owner->commit_reservation(
        *this, std::move(task), std::move(on_discard));
}

ServiceWorkerLaunchQueue::~ServiceWorkerLaunchQueue()
{
    stop();
    if (reservation_lifetime_ != nullptr) {
        std::lock_guard<std::mutex> lifetime_lock(
            reservation_lifetime_->mutex);
        reservation_lifetime_->owner = nullptr;
    }
    std::lock_guard<std::mutex> join_lock(join_mutex_);
    std::lock_guard<std::mutex> lock(mutex_);
    reset_stopped_state_locked();
}

bool ServiceWorkerLaunchQueue::start()
{
    std::lock_guard<std::mutex> join_lock(join_mutex_);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (ever_started_ && accepting_ && !stopping_) return true;
        if (ever_started_ && !stopping_) return false;
    }

    if (thread_.joinable()) thread_.join();

    {
        std::lock_guard<std::mutex> lock(mutex_);
        reset_stopped_state_locked();
        advance_generation_locked();
        stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (stop_event_ == nullptr) {
            last_error_.store(GetLastError());
            return false;
        }
        stopping_ = false;
        try {
            thread_ = std::thread(&ServiceWorkerLaunchQueue::run, this);
        } catch (...) {
            last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
            return false;
        }
        ever_started_ = true;
        accepting_ = true;
    }
    last_error_.store(ERROR_SUCCESS);
    return true;
}

fastfs_status_t ServiceWorkerLaunchQueue::reserve(Reservation *reservation)
{
    if (reservation == nullptr || reservation->active())
        return FASTFS_STATUS_INVALID_ARGUMENT;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ever_started_ || !accepting_ || stopping_)
        return FASTFS_STATUS_BUSY;
    if (pending_count_ + reserved_count_ >= kCapacity)
        return FASTFS_STATUS_BUSY;
    ++reserved_count_;
    reservation->lifetime_ = reservation_lifetime_;
    reservation->generation_ = generation_;
    return FASTFS_STATUS_OK;
}

fastfs_status_t ServiceWorkerLaunchQueue::submit(
    Task task,
    OnDiscard on_discard)
{
    if (!task) return FASTFS_STATUS_INVALID_ARGUMENT;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!ever_started_ || !accepting_ || stopping_)
            return FASTFS_STATUS_BUSY;
        if (pending_count_ + reserved_count_ >= kCapacity)
            return FASTFS_STATUS_BUSY;
        enqueue_locked(std::move(task), std::move(on_discard));
    }
    condition_.notify_one();
    return FASTFS_STATUS_OK;
}

fastfs_status_t ServiceWorkerLaunchQueue::commit_reservation(
    Reservation &reservation,
    Task &&task,
    OnDiscard &&on_discard)
{
    if (!task) return FASTFS_STATUS_INVALID_ARGUMENT;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (reservation.generation_ != generation_ ||
            reserved_count_ == 0) {
            reservation.clear();
            return FASTFS_STATUS_BUSY;
        }
        if (!ever_started_ || !accepting_ || stopping_) {
            --reserved_count_;
            reservation.clear();
            return FASTFS_STATUS_BUSY;
        }
        enqueue_locked(std::move(task), std::move(on_discard));
        --reserved_count_;
        reservation.clear();
    }
    condition_.notify_one();
    return FASTFS_STATUS_OK;
}

void ServiceWorkerLaunchQueue::release_reservation(
    uint64_t generation) noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (generation == generation_ && reserved_count_ != 0)
        --reserved_count_;
}

void ServiceWorkerLaunchQueue::request_stop() noexcept
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!ever_started_) return;
        if (!stopping_) {
            accepting_ = false;
            stopping_ = true;
            advance_generation_locked();
            reserved_count_ = 0;
            while (pending_count_ != 0) {
                PendingTask &front = pending_[pending_head_];
                deferred_discarded_[deferred_discarded_count_++] =
                    std::move(front);
                front = PendingTask{};
                pending_head_ = (pending_head_ + 1) % kCapacity;
                --pending_count_;
            }
            pending_head_ = 0;
        }
        /* Keep the event protected by mutex_ until SetEvent has completed;
         * stop() may close it only after taking the same lock. */
        if (stop_event_ != nullptr) SetEvent(stop_event_);
    }
    condition_.notify_all();
}

void ServiceWorkerLaunchQueue::stop()
{
    const bool called_from_worker =
        worker_thread_id_.load() == GetCurrentThreadId();
    std::unique_lock<std::mutex> join_lock(join_mutex_, std::defer_lock);
    if (!called_from_worker) join_lock.lock();

    request_stop();
    std::array<PendingTask, kCapacity> discarded{};
    std::size_t discarded_count = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        discarded_count = deferred_discarded_count_;
        for (std::size_t index = 0; index != discarded_count; ++index) {
            discarded[index] = std::move(deferred_discarded_[index]);
            deferred_discarded_[index] = PendingTask{};
        }
        deferred_discarded_count_ = 0;
    }
    for (std::size_t index = 0; index != discarded_count; ++index) {
        PendingTask &task = discarded[index];
        if (!task.on_discard) continue;
        try { task.on_discard(); }
        catch (...) { /* cancellation reporting cannot break Service stop */ }
    }

    if (called_from_worker) return;
    if (thread_.joinable()) thread_.join();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        reset_stopped_state_locked();
    }
}

bool ServiceWorkerLaunchQueue::running() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return ever_started_ && accepting_ && !stopping_;
}

std::size_t ServiceWorkerLaunchQueue::pending_count() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return pending_count_;
}

std::size_t ServiceWorkerLaunchQueue::reserved_count() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return reserved_count_;
}

void ServiceWorkerLaunchQueue::run()
{
    worker_thread_id_.store(GetCurrentThreadId());
    for (;;) {
        PendingTask task;
        HANDLE stop_event = nullptr;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            condition_.wait(lock, [this] {
                return stopping_ || pending_count_ != 0;
            });
            if (stopping_) break;
            task = std::move(pending_[pending_head_]);
            pending_[pending_head_] = PendingTask{};
            pending_head_ = (pending_head_ + 1) % kCapacity;
            --pending_count_;
            stop_event = stop_event_;
        }

        try {
            task.run(stop_event);
        } catch (...) {
            /* A failed task must not terminate the Service executor thread. */
        }
    }
    worker_thread_id_.store(0);
}

void ServiceWorkerLaunchQueue::enqueue_locked(
    Task &&task,
    OnDiscard &&on_discard) noexcept
{
    const std::size_t tail = (pending_head_ + pending_count_) % kCapacity;
    pending_[tail].run = std::move(task);
    pending_[tail].on_discard = std::move(on_discard);
    ++pending_count_;
}

void ServiceWorkerLaunchQueue::reset_stopped_state_locked()
{
    for (PendingTask &task : pending_) task = PendingTask{};
    for (PendingTask &task : deferred_discarded_) task = PendingTask{};
    pending_head_ = 0;
    pending_count_ = 0;
    deferred_discarded_count_ = 0;
    reserved_count_ = 0;
    accepting_ = false;
    stopping_ = false;
    ever_started_ = false;
    if (stop_event_ != nullptr) {
        CloseHandle(stop_event_);
        stop_event_ = nullptr;
    }
}

void ServiceWorkerLaunchQueue::advance_generation_locked() noexcept
{
    ++generation_;
    if (generation_ == 0) ++generation_;
}

} // namespace fastfs::service
