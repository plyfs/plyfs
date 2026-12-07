#pragma once

/**
 * @file dokany_crash_guard.h
 *
 * Dokany 2 蓝屏/异常重启熔断与逃生守卫（Boot-Epoch Dirty-Shutdown Circuit Breaker）。
 *
 * 解决“用户仅安装 Dokany 2（无 WinFsp）”时的核心风险：
 *   当 Dokany 挂载活跃期间发生系统蓝屏（如 dokan-dev/dokany#1335）或硬重启时，
 *   若下次开机/登录后自动恢复持久化挂载或无保护执行 recover，很容易在开机 I/O 风暴
 *   与安全软件扫描叠加下再次触发连环蓝屏。
 *
 * 机制：
 *   1. 每个活跃的 Dokany 挂载在就绪后写入 active-session 标记文件（含 pid、OS boot
 *      wall-clock 估算值与启动时 GetTickCount64() uptime_ms）；
 *   2. 正常卸载/退出时删除该标记文件；
 *   3. 下次启动/恢复时检测残留标记：若 pid 已死且发生过 OS 重启（uptime 倒退或 boot
 *      时间戳偏移 > 120s），则判定“Dokany 活跃期发生非正常重启/蓝屏”，自动熔断并写入
 *      quarantine 文件；
 *   4. 熔断期间：自动恢复必须跳过 Dokany 挂载（仍安全清理悬空重解析点），只读挂载优先回退
 *      WinFsp / 内置 ProjFS；仅 Dokany 的可写场景保持安全未挂载状态，用户可直接访问未受损的
 *      upper/git_dir，或在系统平稳后显式执行 `--resume-dokan` 解除熔断并串行恢复。
 */

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace fastfs::security {

struct DokanBootSnapshot final {
    int64_t now_unix_sec = 0;
    int64_t boot_wall_sec = 0;
    uint64_t uptime_ms = 0;
};

struct DokanActiveSessionRecord final {
    uint64_t pid = 0;
    int64_t boot_wall_sec = 0;
    uint64_t uptime_ms = 0;
    int64_t started_unix_sec = 0;
    std::string entry_id;
    std::string mount_point;
};

struct DokanQuarantineState final {
    bool tripped = false;
    int64_t tripped_unix_sec = 0;
    int64_t prior_boot_wall_sec = 0;
    int64_t detected_boot_wall_sec = 0;
    std::string reason;
    std::string entry_id;
    std::string mount_point;
};

struct DokanDirtyCheckResult final {
    bool session_found = false;
    bool session_live = false;
    bool unclean_reboot_detected = false;
    bool stale_same_boot_cleaned = false;
    DokanActiveSessionRecord record{};
};

inline DokanBootSnapshot capture_dokan_boot_snapshot() noexcept {
    DokanBootSnapshot snap{};
#ifdef _WIN32
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    // Windows FILETIME epoch (1601-01-01) -> Unix epoch (1970-01-01)
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    const uint64_t unix_100ns =
        (uli.QuadPart > kEpochDiff100ns) ? (uli.QuadPart - kEpochDiff100ns) : 0ULL;
    snap.now_unix_sec = static_cast<int64_t>(unix_100ns / 10000000ULL);
    snap.uptime_ms = static_cast<uint64_t>(GetTickCount64());
    snap.boot_wall_sec = snap.now_unix_sec - static_cast<int64_t>(snap.uptime_ms / 1000ULL);
#endif
    return snap;
}

inline bool dokan_reboot_occurred_since(int64_t saved_boot_wall_sec,
                                        uint64_t saved_uptime_ms,
                                        const DokanBootSnapshot &now) noexcept {
    // 1. 最可靠判据：系统 uptime 倒退（蓝屏后很快重启必命中，不受 NTP 时钟漂移影响）
    if (saved_uptime_ms > 0 && now.uptime_ms < saved_uptime_ms) {
        return true;
    }
    // 2. 兜底判据：新启动运行时间已超过上次蓝屏前，通过 boot wall-clock 偏移（>120s）识别
    if (saved_boot_wall_sec > 0 && now.boot_wall_sec > 0) {
        const int64_t diff = (now.boot_wall_sec >= saved_boot_wall_sec)
            ? (now.boot_wall_sec - saved_boot_wall_sec)
            : (saved_boot_wall_sec - now.boot_wall_sec);
        if (diff > 120) {
            return true;
        }
    }
    return false;
}

inline bool default_dokan_pid_alive(uint64_t pid) noexcept {
    if (pid == 0) return false;
#ifdef _WIN32
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
    if (!h) return false;
    DWORD code = 0;
    const BOOL ok = GetExitCodeProcess(h, &code);
    CloseHandle(h);
    return ok != FALSE && code == STILL_ACTIVE;
#else
    return false;
#endif
}

inline std::string sanitize_kv_value(std::string v) {
    for (char &c : v) {
        if (c == '\r' || c == '\n') c = ' ';
    }
    return v;
}

inline bool write_kv_file_atomic(const std::filesystem::path &path, const std::string &content) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    const std::filesystem::path tmp = path.string() + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return false;
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs.good()) return false;
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::filesystem::remove(path, ec);
        ec.clear();
        std::filesystem::rename(tmp, path, ec);
        if (ec) {
            std::filesystem::remove(tmp, ec);
            return false;
        }
    }
    return true;
}

inline bool read_kv_file(const std::filesystem::path &path,
                         std::vector<std::pair<std::string, std::string>> *out_pairs) {
    if (!out_pairs) return false;
    out_pairs->clear();
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return false;
    std::string line;
    while (std::getline(ifs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        out_pairs->emplace_back(line.substr(0, eq), line.substr(eq + 1));
    }
    return !out_pairs->empty();
}

inline bool write_dokan_active_session(const std::filesystem::path &session_file,
                                       const DokanActiveSessionRecord &rec) {
    std::ostringstream os;
    os << "pid=" << rec.pid << "\n"
       << "boot_wall_sec=" << rec.boot_wall_sec << "\n"
       << "uptime_ms=" << rec.uptime_ms << "\n"
       << "started_unix_sec=" << rec.started_unix_sec << "\n"
       << "entry_id=" << sanitize_kv_value(rec.entry_id) << "\n"
       << "mount_point=" << sanitize_kv_value(rec.mount_point) << "\n";
    return write_kv_file_atomic(session_file, os.str());
}

inline bool read_dokan_active_session(const std::filesystem::path &session_file,
                                      DokanActiveSessionRecord *out) {
    if (!out) return false;
    *out = DokanActiveSessionRecord{};
    std::vector<std::pair<std::string, std::string>> pairs;
    if (!read_kv_file(session_file, &pairs)) return false;
    for (const auto &kv : pairs) {
        if (kv.first == "pid") out->pid = std::strtoull(kv.second.c_str(), nullptr, 10);
        else if (kv.first == "boot_wall_sec") out->boot_wall_sec = std::strtoll(kv.second.c_str(), nullptr, 10);
        else if (kv.first == "uptime_ms") out->uptime_ms = std::strtoull(kv.second.c_str(), nullptr, 10);
        else if (kv.first == "started_unix_sec") out->started_unix_sec = std::strtoll(kv.second.c_str(), nullptr, 10);
        else if (kv.first == "entry_id") out->entry_id = kv.second;
        else if (kv.first == "mount_point") out->mount_point = kv.second;
    }
    return out->pid != 0 || out->boot_wall_sec != 0 || out->uptime_ms != 0;
}

inline void clear_dokan_active_session(const std::filesystem::path &session_file) noexcept {
    std::error_code ec;
    std::filesystem::remove(session_file, ec);
}

inline bool write_dokan_quarantine(const std::filesystem::path &quarantine_file,
                                   const DokanQuarantineState &st) {
    std::ostringstream os;
    os << "tripped=" << (st.tripped ? 1 : 0) << "\n"
       << "tripped_unix_sec=" << st.tripped_unix_sec << "\n"
       << "prior_boot_wall_sec=" << st.prior_boot_wall_sec << "\n"
       << "detected_boot_wall_sec=" << st.detected_boot_wall_sec << "\n"
       << "reason=" << sanitize_kv_value(st.reason) << "\n"
       << "entry_id=" << sanitize_kv_value(st.entry_id) << "\n"
       << "mount_point=" << sanitize_kv_value(st.mount_point) << "\n";
    return write_kv_file_atomic(quarantine_file, os.str());
}

inline DokanQuarantineState read_dokan_quarantine(const std::filesystem::path &quarantine_file) {
    DokanQuarantineState st{};
    std::vector<std::pair<std::string, std::string>> pairs;
    if (!read_kv_file(quarantine_file, &pairs)) return st;
    for (const auto &kv : pairs) {
        if (kv.first == "tripped") st.tripped = (kv.second == "1" || kv.second == "true");
        else if (kv.first == "tripped_unix_sec") st.tripped_unix_sec = std::strtoll(kv.second.c_str(), nullptr, 10);
        else if (kv.first == "prior_boot_wall_sec") st.prior_boot_wall_sec = std::strtoll(kv.second.c_str(), nullptr, 10);
        else if (kv.first == "detected_boot_wall_sec") st.detected_boot_wall_sec = std::strtoll(kv.second.c_str(), nullptr, 10);
        else if (kv.first == "reason") st.reason = kv.second;
        else if (kv.first == "entry_id") st.entry_id = kv.second;
        else if (kv.first == "mount_point") st.mount_point = kv.second;
    }
    return st;
}

inline void clear_dokan_quarantine(const std::filesystem::path &quarantine_file) noexcept {
    std::error_code ec;
    std::filesystem::remove(quarantine_file, ec);
}

/**
 * 检查单个 Dokany 活跃会话标记：
 * - 若标记存在且对应进程在本开机周期仍存活：不动；
 * - 若标记存在、进程已退出、且发生过 OS 重启：触发熔断（写入 quarantine_file）并删除过期标记；
 * - 若标记存在、进程已退出、但仍在同一开机周期：仅清理过期标记（不误判为蓝屏）。
 */
inline DokanDirtyCheckResult inspect_dokan_active_session_and_trip(
    const std::filesystem::path &session_file,
    const std::filesystem::path &quarantine_file,
    const DokanBootSnapshot &now,
    const std::function<bool(uint64_t)> &pid_alive_fn = default_dokan_pid_alive) {
    DokanDirtyCheckResult res{};
    DokanActiveSessionRecord rec{};
    if (!read_dokan_active_session(session_file, &rec)) {
        return res;
    }
    res.session_found = true;
    res.record = rec;

    const bool rebooted = dokan_reboot_occurred_since(rec.boot_wall_sec, rec.uptime_ms, now);
    if (!rebooted && pid_alive_fn && pid_alive_fn(rec.pid)) {
        res.session_live = true;
        return res;
    }

    clear_dokan_active_session(session_file);
    if (rebooted) {
        res.unclean_reboot_detected = true;
        DokanQuarantineState q{};
        q.tripped = true;
        q.tripped_unix_sec = now.now_unix_sec;
        q.prior_boot_wall_sec = rec.boot_wall_sec;
        q.detected_boot_wall_sec = now.boot_wall_sec;
        q.reason = "unclean_reboot_while_dokan_mounted";
        q.entry_id = rec.entry_id;
        q.mount_point = rec.mount_point;
        (void)write_dokan_quarantine(quarantine_file, q);
    } else {
        res.stale_same_boot_cleaned = true;
    }
    return res;
}

} // namespace fastfs::security
