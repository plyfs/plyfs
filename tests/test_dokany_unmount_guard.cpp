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
#include "runtime/security/dokany_crash_guard.h"

#include <atomic>
#include <cstdio>
#include <filesystem>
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

    // -------------------------------------------------------------------------
    // Dokany 蓝屏/异常重启熔断守卫（dokany_crash_guard.h）确定性测试
    // -------------------------------------------------------------------------
    std::printf("==== Dokany crash-guard (BSOD escape) tests ====\n");
    {
        namespace fs = std::filesystem;
        namespace sec = fastfs::security;
        const fs::path tmp_root =
            fs::temp_directory_path() / "plyfs_dokany_crash_guard_test";
        std::error_code ec;
        fs::remove_all(tmp_root, ec);
        fs::create_directories(tmp_root, ec);

        const fs::path session_file = tmp_root / "dokan.active_session";
        const fs::path quarantine_file = tmp_root / "dokan.quarantine";

        // 7. 正常卸载清除 active session -> 下次开机不触发熔断
        {
            sec::DokanActiveSessionRecord rec{};
            rec.pid = 4242;
            rec.boot_wall_sec = 1700000000;
            rec.uptime_ms = 600000;
            rec.started_unix_sec = 1700000600;
            rec.entry_id = "sb-clean";
            rec.mount_point = "C:/work/sb-clean";
            const bool wrote = sec::write_dokan_active_session(session_file, rec);
            sec::clear_dokan_active_session(session_file);

            sec::DokanBootSnapshot next_boot{1700001000, 1700000950, 50000};
            const auto r = sec::inspect_dokan_active_session_and_trip(
                session_file, quarantine_file, next_boot, [](uint64_t) { return false; });
            const auto q = sec::read_dokan_quarantine(quarantine_file);
            CHECK("正常卸载清除会话后，下次重启不触发 Dokany 熔断",
                  wrote && !r.session_found && !r.unclean_reboot_detected && !q.tripped);
        }

        // 8. 活跃期蓝屏后快速重启（uptime 倒退）-> 触发熔断并清理残留标记
        {
            sec::DokanActiveSessionRecord rec{};
            rec.pid = 7777;
            rec.boot_wall_sec = 1700000000;
            rec.uptime_ms = 900000;
            rec.started_unix_sec = 1700000900;
            rec.entry_id = "sb-bsod-fast";
            rec.mount_point = "C:/work/sb-bsod-fast";
            sec::write_dokan_active_session(session_file, rec);

            // 模拟刚重启 30s（即使系统时钟尚未同步，boot_wall_sec 接近，uptime 倒退必命中）
            sec::DokanBootSnapshot after_bsod{1700000980, 1700000950, 30000};
            const auto r = sec::inspect_dokan_active_session_and_trip(
                session_file, quarantine_file, after_bsod, [](uint64_t) { return false; });
            const auto q = sec::read_dokan_quarantine(quarantine_file);
            CHECK("Dokany 活跃期蓝屏后快速重启（uptime 倒退）准确触发熔断",
                  r.session_found && r.unclean_reboot_detected &&
                  !fs::exists(session_file) && q.tripped &&
                  q.reason == "unclean_reboot_while_dokan_mounted" &&
                  q.entry_id == "sb-bsod-fast" && q.mount_point == "C:/work/sb-bsod-fast");
            sec::clear_dokan_quarantine(quarantine_file);
        }

        // 9. 活跃期蓝屏后新系统已运行更久（boot_wall_sec 偏移 > 120s）-> 同样触发熔断
        {
            sec::DokanActiveSessionRecord rec{};
            rec.pid = 8888;
            rec.boot_wall_sec = 1700000000;
            rec.uptime_ms = 120000;
            rec.started_unix_sec = 1700000120;
            rec.entry_id = "sb-bsod-long";
            rec.mount_point = "C:/work/sb-bsod-long";
            sec::write_dokan_active_session(session_file, rec);

            sec::DokanBootSnapshot later_boot{1700010000, 1700005000, 5000000};
            const auto r = sec::inspect_dokan_active_session_and_trip(
                session_file, quarantine_file, later_boot, [](uint64_t) { return false; });
            const auto q = sec::read_dokan_quarantine(quarantine_file);
            CHECK("Dokany 活跃期蓝屏后长时间开机（boot_wall_sec 偏移）准确触发熔断",
                  r.session_found && r.unclean_reboot_detected && q.tripped &&
                  q.entry_id == "sb-bsod-long");
            sec::clear_dokan_quarantine(quarantine_file);
        }

        // 10. 同一开机周期内 worker 仍存活 -> 保留会话，不误触发熔断
        {
            sec::DokanActiveSessionRecord rec{};
            rec.pid = 9999;
            rec.boot_wall_sec = 1700000000;
            rec.uptime_ms = 500000;
            rec.started_unix_sec = 1700000500;
            rec.entry_id = "sb-live";
            rec.mount_point = "C:/work/sb-live";
            sec::write_dokan_active_session(session_file, rec);

            // 允许轻微 NTP 漂移（<= 120s）
            sec::DokanBootSnapshot same_boot{1700000805, 1700000005, 800000};
            const auto r = sec::inspect_dokan_active_session_and_trip(
                session_file, quarantine_file, same_boot, [](uint64_t p) { return p == 9999; });
            const auto q = sec::read_dokan_quarantine(quarantine_file);
            CHECK("同一开机周期存活 worker 保留会话且不触发熔断",
                  r.session_found && r.session_live && !r.unclean_reboot_detected &&
                  fs::exists(session_file) && !q.tripped);
            sec::clear_dokan_active_session(session_file);
        }

        // 11. 同一开机周期内 worker 异常退出（未重启）-> 仅清理过期标记，不误判蓝屏
        {
            sec::DokanActiveSessionRecord rec{};
            rec.pid = 10101;
            rec.boot_wall_sec = 1700000000;
            rec.uptime_ms = 500000;
            rec.started_unix_sec = 1700000500;
            rec.entry_id = "sb-proc-crash";
            rec.mount_point = "C:/work/sb-proc-crash";
            sec::write_dokan_active_session(session_file, rec);

            sec::DokanBootSnapshot same_boot{1700000700, 1700000000, 700000};
            const auto r = sec::inspect_dokan_active_session_and_trip(
                session_file, quarantine_file, same_boot, [](uint64_t) { return false; });
            const auto q = sec::read_dokan_quarantine(quarantine_file);
            CHECK("同开机周期普通进程退出仅清理标记，不误报蓝屏熔断",
                  r.session_found && !r.session_live && !r.unclean_reboot_detected &&
                  r.stale_same_boot_cleaned && !fs::exists(session_file) && !q.tripped);
        }

        // 12. 显式 clear_dokan_quarantine 解除熔断
        {
            sec::DokanQuarantineState q{};
            q.tripped = true;
            q.reason = "unclean_reboot_while_dokan_mounted";
            q.entry_id = "sb-clear";
            sec::write_dokan_quarantine(quarantine_file, q);
            const bool before = sec::read_dokan_quarantine(quarantine_file).tripped;
            sec::clear_dokan_quarantine(quarantine_file);
            const bool after = sec::read_dokan_quarantine(quarantine_file).tripped;
            CHECK("clear_dokan_quarantine 正确解除熔断状态", before && !after);
        }

        fs::remove_all(tmp_root, ec);
    }

    std::printf("==== DokanUnmountGuard + CrashGuard: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}
