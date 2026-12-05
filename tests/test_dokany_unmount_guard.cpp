/**
 * @file test_dokany_unmount_guard.cpp
 *
 * DokanUnmountGuard 确定性状态机 + 高并发竞态压测（回归 dokan-dev/dokany#1335）。
 *
 * 纯用户态验证：不加载 dokan2.sys，覆盖：
 *   1. 正常生命周期：Mounted -> stop() 恰好下发 1 次；后续 unmount()/析构重入 0 次；
 *   2. Starting 竞态（核心 BSOD 根因）：stop() 在 cb_mounted 前到来时不抢先下发，
 *      由 cb_mounted() 唯一触发 1 次；
 *   3. Idle 提前 stop()：begin_start() 直接拒绝启动，0 次下发；
 *   4. 驱动自发卸载（cb_unmounted 先于 stop()）：stop() 抑制补发，0 次下发；
 *   5. DokanMain 异常退出（无 cb_mounted）：on_run_exited() 封口，0 次下发；
 *   6. 10,000 次多线程并发竞态压测（on_mounted 与 4 条并发 stop() 线程对撞），
 *      严格验证每次挂载周期 remove 次数 == 1（绝不出现 >= 2 并发/重复下发）。
 */

#include "frontends/dokany/dokany_unmount_guard.h"

#include <atomic>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

namespace {

using plyfs::frontends::dokany::DokanMountLifecycleState;
using plyfs::frontends::dokany::DokanUnmountGuard;

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expr) do {                                                \
    ++g_tests;                                                                \
    if (expr) {                                                               \
        std::printf("  PASS: %s\n", name);                                    \
    } else {                                                                  \
        std::printf("  FAIL: %s\n", name);                                    \
        ++g_failures;                                                         \
    }                                                                         \
} while (0)

} // namespace

int main() {
    std::printf("==== DokanUnmountGuard regression & concurrency tests ====\n");

    // 1. 正常挂载 -> stop -> unmount -> 析构：严格 1 次
    {
        DokanUnmountGuard g;
        g.reset();
        const bool started = g.begin_start(L"C:\\mnt\\test-1");
        std::wstring mp;
        const bool mounted_remove = g.on_mounted(L"C:\\mnt\\test-1", &mp);
        std::wstring stop1, stop2, stop3;
        const bool r1 = g.request_stop(&stop1);
        g.on_unmounted();
        g.on_run_exited();
        const bool r2 = g.request_stop(&stop2);
        const bool r3 = g.request_stop(&stop3);
        CHECK("正常周期仅首次 stop 触发卸载，后续 unmount/析构为 0",
              started && !mounted_remove && r1 && stop1 == L"C:\\mnt\\test-1" &&
              !r2 && !r3 && g.state() == DokanMountLifecycleState::Stopped);
    }

    // 2. Starting 阶段 stop() 抢先到来（wait_ready 超时场景）：由 on_mounted 唯一触发 1 次
    {
        DokanUnmountGuard g;
        g.reset();
        const bool started = g.begin_start(L"C:\\mnt\\test-2");
        std::wstring s1, s2, m1;
        const bool r1 = g.request_stop(&s1);
        const bool r2 = g.request_stop(&s2);
        const bool mounted_remove = g.on_mounted(L"Z:\\", &m1);
        std::wstring s3;
        const bool r3 = g.request_stop(&s3);
        g.on_run_exited();
        CHECK("Starting 阶段 stop 不抢先调用驱动，由 on_mounted 使用最新挂载点唯一触发 1 次",
              started && !r1 && !r2 && mounted_remove && m1 == L"Z:\\" && !r3);
    }

    // 3. Idle 阶段即收到 stop()：begin_start 直接返回 false 跳过 DokanMain
    {
        DokanUnmountGuard g;
        g.reset();
        std::wstring s1;
        const bool r1 = g.request_stop(&s1);
        const bool started = g.begin_start(L"C:\\mnt\\test-3");
        std::wstring s2;
        const bool r2 = g.request_stop(&s2);
        CHECK("Idle 提前 stop 时跳过 DokanMain，全程 0 次卸载调用",
              !r1 && !started && !r2 &&
              g.state() == DokanMountLifecycleState::Stopped);
    }

    // 4. 驱动自发卸载（cb_unmounted 先到）：后续 stop() 不得补发
    {
        DokanUnmountGuard g;
        g.reset();
        g.begin_start(L"C:\\mnt\\test-4");
        std::wstring m1;
        g.on_mounted(L"C:\\mnt\\test-4", &m1);
        g.on_unmounted();
        std::wstring s1;
        const bool r1 = g.request_stop(&s1);
        g.on_run_exited();
        CHECK("驱动自发 on_unmounted 后抑制 stop 补发",
              !r1 && g.remove_dispatched());
    }

    // 5. DokanMain 启动失败直接退出（未触发 cb_mounted）：0 次下发
    {
        DokanUnmountGuard g;
        g.reset();
        g.begin_start(L"C:\\mnt\\test-5");
        g.on_run_exited();
        std::wstring s1;
        const bool r1 = g.request_stop(&s1);
        CHECK("DokanMain 启动失败直接退出后 0 次卸载调用",
              !r1 && g.state() == DokanMountLifecycleState::Stopped);
    }

    // 6. 10,000 次多线程高并发竞态压测：on_mounted 与 4 条 stop 线程同刻对撞
    {
        constexpr int kIterations = 10000;
        bool all_exactly_one = true;
        int worst_count = 0;

        for (int iter = 0; iter < kIterations; ++iter) {
            DokanUnmountGuard g;
            g.reset();
            if (!g.begin_start(L"C:\\mnt\\race")) {
                all_exactly_one = false;
                break;
            }

            std::atomic<bool> go{false};
            std::atomic<int> remove_calls{0};
            std::atomic<int> ready_threads{0};

            auto stop_worker = [&]() {
                ready_threads.fetch_add(1, std::memory_order_release);
                while (!go.load(std::memory_order_acquire)) {}
                std::wstring mp;
                if (g.request_stop(&mp)) {
                    remove_calls.fetch_add(1, std::memory_order_relaxed);
                }
            };

            std::thread mount_cb([&]() {
                ready_threads.fetch_add(1, std::memory_order_release);
                while (!go.load(std::memory_order_acquire)) {}
                std::wstring mp;
                if (g.on_mounted(L"C:\\mnt\\race", &mp)) {
                    remove_calls.fetch_add(1, std::memory_order_relaxed);
                }
            });

            std::thread s1(stop_worker);
            std::thread s2(stop_worker);
            std::thread s3(stop_worker);
            std::thread s4(stop_worker);

            while (ready_threads.load(std::memory_order_acquire) < 5) {}
            go.store(true, std::memory_order_release);

            mount_cb.join();
            s1.join();
            s2.join();
            s3.join();
            s4.join();
            g.on_run_exited();

            // 模拟 unmount() 与 ~DokanFrontend() 额外重入
            std::wstring late;
            if (g.request_stop(&late)) {
                remove_calls.fetch_add(1, std::memory_order_relaxed);
            }

            const int count = remove_calls.load(std::memory_order_relaxed);
            if (count > worst_count) worst_count = count;
            if (count != 1) {
                all_exactly_one = false;
                std::printf("    race failure at iter=%d: remove_calls=%d\n", iter, count);
                break;
            }
        }

        CHECK("10,000 次 5 线程并发竞态压测每次严格触发 1 次卸载（绝无双发）",
              all_exactly_one && worst_count == 1);
    }

    std::printf("==== DokanUnmountGuard: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
