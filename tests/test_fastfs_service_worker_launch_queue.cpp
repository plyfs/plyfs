/** FA10 S2：Service-owned asynchronous Worker launch queue contract. */

#include "runtime/service/service_worker_launch_queue.h"

#include <array>
#include <atomic>
#include <cstdio>
#include <memory>
#include <thread>

namespace {
int g_tests = 0;
int g_failures = 0;

#define CHECK(label, condition) do { \
    ++g_tests; \
    if (!(condition)) { \
        ++g_failures; \
        std::printf("FAIL: %s\n", label); \
    } \
} while (0)

class ScopedEvent final {
public:
    ScopedEvent() : handle_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~ScopedEvent()
    {
        if (handle_ != nullptr) CloseHandle(handle_);
    }
    ScopedEvent(const ScopedEvent &) = delete;
    ScopedEvent &operator=(const ScopedEvent &) = delete;
    HANDLE get() const noexcept { return handle_; }
    bool valid() const noexcept { return handle_ != nullptr; }

private:
    HANDLE handle_ = nullptr;
};

bool signaled(HANDLE event, DWORD timeout_ms = 5000)
{
    return event != nullptr &&
           WaitForSingleObject(event, timeout_ms) == WAIT_OBJECT_0;
}
}

int main()
{
    using fastfs::service::ServiceWorkerLaunchQueue;

    ServiceWorkerLaunchQueue queue;
    ScopedEvent first_started;
    ScopedEvent after_exception;
    ScopedEvent blocked_started;
    ScopedEvent blocked_finished;
    ScopedEvent release_blocked;
    CHECK("测试事件创建成功", first_started.valid() && after_exception.valid() &&
          blocked_started.valid() && blocked_finished.valid() &&
          release_blocked.valid());

    CHECK("空任务被拒绝",
          queue.submit(ServiceWorkerLaunchQueue::Task{}) ==
              FASTFS_STATUS_INVALID_ARGUMENT);
    CHECK("未启动队列不接收任务",
          queue.submit([](HANDLE) {}) == FASTFS_STATUS_BUSY);
    CHECK("队列启动成功", queue.start());
    CHECK("重复 start 幂等", queue.start());

    std::atomic<DWORD> callback_thread_id{0};
    CHECK("合法任务排队成功",
          queue.submit([&](HANDLE) {
              callback_thread_id.store(GetCurrentThreadId());
              SetEvent(first_started.get());
          }) == FASTFS_STATUS_OK);
    CHECK("任务在后台线程执行", signaled(first_started.get()) &&
          callback_thread_id.load() != GetCurrentThreadId());

    CHECK("抛异常的任务仍可入队",
          queue.submit([](HANDLE) { throw 1; }) == FASTFS_STATUS_OK);
    CHECK("异常后的后续任务仍可执行",
          queue.submit([&](HANDLE) { SetEvent(after_exception.get()); }) ==
              FASTFS_STATUS_OK && signaled(after_exception.get()));

    std::atomic<bool> active_task_observed_stop{false};
    std::atomic<std::size_t> queued_task_runs{0};
    std::atomic<std::size_t> discarded_notifications{0};
    std::atomic<bool> discard_callback_reentered_queue{false};
    CHECK("可取消任务入队",
          queue.submit([&](HANDLE stop_event) {
              SetEvent(blocked_started.get());
              HANDLE waits[] = {stop_event, release_blocked.get()};
              const DWORD result = WaitForMultipleObjects(
                  2, waits, FALSE, 10000);
              active_task_observed_stop.store(result == WAIT_OBJECT_0);
              SetEvent(blocked_finished.get());
          }) == FASTFS_STATUS_OK);
    CHECK("运行任务已进入等待", signaled(blocked_started.get()));

    bool all_pending_accepted = true;
    for (std::size_t index = 0;
         index != ServiceWorkerLaunchQueue::kCapacity; ++index) {
        const fastfs_status_t status = queue.submit([&](HANDLE) {
            queued_task_runs.fetch_add(1);
        }, index == 0 ? ServiceWorkerLaunchQueue::OnDiscard([&] {
            discarded_notifications.fetch_add(1);
            discard_callback_reentered_queue.store(
                queue.pending_count() == 0);
        }) : ServiceWorkerLaunchQueue::OnDiscard{});
        all_pending_accepted = all_pending_accepted &&
                               status == FASTFS_STATUS_OK;
    }
    CHECK("最多接收 64 个等待任务", all_pending_accepted &&
          queue.pending_count() == ServiceWorkerLaunchQueue::kCapacity);
    CHECK("超出容量时返回 BUSY",
          queue.submit([](HANDLE) {}) == FASTFS_STATUS_BUSY);

    queue.stop();
    CHECK("停机信号使活动任务有界退出", signaled(blocked_finished.get()) &&
          active_task_observed_stop.load());
    CHECK("未启动的排队任务在停机时被丢弃",
          queued_task_runs.load() == 0 && queue.pending_count() == 0);
    CHECK("每个被丢弃任务恰好发出一次锁外取消回执",
          discarded_notifications.load() == 1 &&
          discard_callback_reentered_queue.load());
    CHECK("停止后不再接收任务", !queue.running() &&
          queue.submit([](HANDLE) {}) == FASTFS_STATUS_BUSY);
    queue.stop();
    CHECK("重复 stop 安全且不会重发丢弃回执",
          !queue.running() && discarded_notifications.load() == 1);
    CHECK("完整 stop 后可重新启动", queue.start() && queue.running());
    queue.stop();

    ServiceWorkerLaunchQueue fenced_queue;
    ScopedEvent fenced_task_started;
    ScopedEvent release_fenced_task;
    ScopedEvent fenced_task_finished;
    ScopedEvent fence_returned;
    std::atomic<std::size_t> deferred_discard_callbacks{0};
    CHECK("非阻塞停机 fence 测试事件创建成功",
          fenced_task_started.valid() && release_fenced_task.valid() &&
          fenced_task_finished.valid() && fence_returned.valid());
    CHECK("非阻塞停机 fence 队列启动", fenced_queue.start());
    CHECK("不观察 stop event 的任务已入队",
          fenced_queue.submit([&](HANDLE) {
              SetEvent(fenced_task_started.get());
              WaitForSingleObject(release_fenced_task.get(), 10000);
              SetEvent(fenced_task_finished.get());
          }) == FASTFS_STATUS_OK && signaled(fenced_task_started.get()));
    CHECK("停机 fence 丢弃任务已入队",
          fenced_queue.submit([](HANDLE) {}, [&] {
              deferred_discard_callbacks.fetch_add(1);
          }) == FASTFS_STATUS_OK);
    std::thread request_fence([&] {
        fenced_queue.request_stop();
        SetEvent(fence_returned.get());
    });
    const bool returned_without_join = signaled(fence_returned.get(), 1000);
    CHECK("request_stop 立即返回且不等待活动任务 join",
          returned_without_join &&
          !signaled(fenced_task_finished.get(), 0));
    CHECK("request_stop 立即关闭 admission 并发出 active stop event",
          !fenced_queue.running() && fenced_queue.pending_count() == 0 &&
          deferred_discard_callbacks.load() == 0);
    SetEvent(release_fenced_task.get());
    request_fence.join();
    CHECK("完整 stop 执行恰好一次延迟 discard 回执",
          signaled(fenced_task_finished.get()) &&
          (fenced_queue.stop(), deferred_discard_callbacks.load() == 1));

    ScopedEvent reservation_blocked_started;
    ScopedEvent reservation_blocked_finished;
    CHECK("预留容量测试事件创建成功",
          reservation_blocked_started.valid() &&
          reservation_blocked_finished.valid());
    CHECK("容量预留测试队列启动", queue.start());
    CHECK("容量预留测试阻塞任务入队",
          queue.submit([&](HANDLE stop_event) {
              SetEvent(reservation_blocked_started.get());
              WaitForSingleObject(stop_event, 10000);
              SetEvent(reservation_blocked_finished.get());
          }) == FASTFS_STATUS_OK);
    CHECK("容量预留测试任务已运行",
          signaled(reservation_blocked_started.get()));

    ServiceWorkerLaunchQueue::Reservation abandoned;
    CHECK("可预留一个等待槽", queue.reserve(&abandoned) == FASTFS_STATUS_OK &&
          abandoned.active() && queue.reserved_count() == 1);
    abandoned.reset();
    CHECK("放弃预留会释放容量", !abandoned.active() &&
          queue.reserved_count() == 0);

    ServiceWorkerLaunchQueue::Reservation durable_acceptance;
    CHECK("持久接受前可再次预留", queue.reserve(&durable_acceptance) ==
          FASTFS_STATUS_OK && queue.reserved_count() == 1);
    bool filled_around_reservation = true;
    for (std::size_t index = 0;
         index != ServiceWorkerLaunchQueue::kCapacity - 1; ++index) {
        filled_around_reservation = filled_around_reservation &&
            queue.submit([](HANDLE) {}) == FASTFS_STATUS_OK;
    }
    CHECK("普通入队为预留槽保留容量", filled_around_reservation &&
          queue.pending_count() == ServiceWorkerLaunchQueue::kCapacity - 1 &&
          queue.reserved_count() == 1 &&
          queue.submit([](HANDLE) {}) == FASTFS_STATUS_BUSY);
    CHECK("持久接受后提交预留任务不超容量",
          durable_acceptance.commit([](HANDLE) {}) == FASTFS_STATUS_OK &&
          !durable_acceptance.active() &&
          queue.pending_count() == ServiceWorkerLaunchQueue::kCapacity &&
          queue.reserved_count() == 0);
    queue.stop();
    CHECK("停止时容量预留批次有界取消",
          signaled(reservation_blocked_finished.get()) &&
          queue.pending_count() == 0 && queue.reserved_count() == 0);

    ServiceWorkerLaunchQueue::Reservation stale_after_restart;
    CHECK("可为停机栅栏测试预留容量",
          queue.start() && queue.reserve(&stale_after_restart) ==
              FASTFS_STATUS_OK);
    queue.stop();
    ServiceWorkerLaunchQueue::Reservation current_generation;
    CHECK("重启后旧代际预留不能提交",
          queue.start() &&
          queue.reserve(&current_generation) == FASTFS_STATUS_OK &&
          stale_after_restart.commit([](HANDLE) {}) == FASTFS_STATUS_BUSY &&
          queue.pending_count() == 0 && queue.reserved_count() == 1);
    stale_after_restart.reset();
    CHECK("旧代际释放不影响新代际容量",
          queue.reserved_count() == 1);
    current_generation.reset();
    CHECK("新代际预留可正常释放", queue.reserved_count() == 0);
    queue.stop();

    ServiceWorkerLaunchQueue::Reservation outlives_queue;
    {
        std::unique_ptr<ServiceWorkerLaunchQueue> short_lived_queue(
            new ServiceWorkerLaunchQueue());
        CHECK("短生命周期队列可启动", short_lived_queue->start());
        CHECK("可持有跨越队列析构的预留",
              short_lived_queue->reserve(&outlives_queue) ==
                  FASTFS_STATUS_OK);
    }
    CHECK("预留对象可安全晚于队列析构",
          outlives_queue.commit([](HANDLE) {}) == FASTFS_STATUS_BUSY);
    outlives_queue.reset();

    ServiceWorkerLaunchQueue reservation_race_queue;
    std::array<ServiceWorkerLaunchQueue::Reservation, 128> racing_reservations;
    std::array<std::thread, 8> reservers;
    std::atomic<std::size_t> successful_reservations{0};
    std::atomic<std::size_t> busy_reservations{0};
    CHECK("并发预留测试队列启动", reservation_race_queue.start());
    for (std::size_t worker = 0; worker != reservers.size(); ++worker) {
        reservers[worker] = std::thread([&, worker] {
            const std::size_t begin = worker * 16;
            for (std::size_t index = begin; index != begin + 16; ++index) {
                const fastfs_status_t status = reservation_race_queue.reserve(
                    &racing_reservations[index]);
                if (status == FASTFS_STATUS_OK)
                    successful_reservations.fetch_add(1);
                else if (status == FASTFS_STATUS_BUSY)
                    busy_reservations.fetch_add(1);
            }
        });
    }
    for (std::thread &reserver : reservers) reserver.join();
    CHECK("并发 admission 只能占用 64 个独立槽",
          successful_reservations.load() == ServiceWorkerLaunchQueue::kCapacity &&
          busy_reservations.load() ==
              racing_reservations.size() - ServiceWorkerLaunchQueue::kCapacity &&
          reservation_race_queue.reserved_count() ==
              ServiceWorkerLaunchQueue::kCapacity);
    for (ServiceWorkerLaunchQueue::Reservation &reservation :
         racing_reservations) {
        reservation.reset();
    }
    CHECK("并发 reservation 全释放后容量归零",
          reservation_race_queue.reserved_count() == 0);
    reservation_race_queue.stop();

    std::printf("==== Service Worker Launch Queue: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
