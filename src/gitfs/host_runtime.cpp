// SL-4.33：受控挂载宿主运行时；编排 frontend、source 屏障、consumer 协调与 host_exit 完整报告。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "host_runtime.h"
#include <windows.h>
#include <sddl.h>
#include <shlobj.h>
#include <fcntl.h>
#include <io.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <ctime>
#include <deque>
#include <list>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace gitfs {
namespace {

bool fsmonitor_disabled_env() {
    wchar_t buf[16]{};
    const DWORD n = GetEnvironmentVariableW(L"FASTGIT_FSMONITOR", buf, 16);
    return (n > 0 && wcscmp(buf, L"0") == 0);
}

std::wstring normalize_fsmonitor_repo_path(const std::wstring &raw) {
    if (raw.empty()) return {};
    DWORD cap = MAX_PATH;
    std::wstring full(cap, L'\0');
    DWORD n = GetFullPathNameW(raw.c_str(), cap, full.data(), nullptr);
    if (n >= cap) {
        cap = n + 1;
        full.assign(cap, L'\0');
        n = GetFullPathNameW(raw.c_str(), cap, full.data(), nullptr);
    }
    std::wstring w = (n > 0 && n < cap) ? full.substr(0, n) : raw;

    std::wstring lng(std::max<DWORD>(MAX_PATH, static_cast<DWORD>(w.size()) + 16), L'\0');
    DWORD ln = GetLongPathNameW(w.c_str(), lng.data(), static_cast<DWORD>(lng.size()));
    if (ln >= lng.size()) {
        lng.assign(ln + 1, L'\0');
        ln = GetLongPathNameW(w.c_str(), lng.data(), static_cast<DWORD>(lng.size()));
    }
    if (ln > 0 && ln < lng.size()) w.assign(lng.data(), ln);

    for (wchar_t &c : w) if (c == L'/') c = L'\\';
    while (w.size() > 3 && w.back() == L'\\') w.pop_back();
    if (!w.empty()) CharLowerBuffW(w.data(), static_cast<DWORD>(w.size()));
    return w;
}

std::string fsm_wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

void scan_dirty_dir_recursive(const std::wstring &dir, const std::wstring &rel_prefix,
                              bool skip_git_root_entries, std::set<std::string> *out) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW((dir + L"\\*").c_str(), FindExInfoBasic, &fd,
                                FindExSearchNameMatch, nullptr,
                                FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (skip_git_root_entries && rel_prefix.empty() &&
            (_wcsicmp(fd.cFileName, L".git") == 0 || _wcsicmp(fd.cFileName, L".fastgit") == 0))
            continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        std::wstring rel = rel_prefix.empty() ? fd.cFileName : (rel_prefix + L"/" + fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                std::string u8 = fsm_wide_to_utf8(rel);
                if (!u8.empty()) {
                    u8.push_back('/');
                    out->insert(std::move(u8));
                }
            } else {
                scan_dirty_dir_recursive(full, rel, false, out);
            }
        } else {
            std::string u8 = fsm_wide_to_utf8(rel);
            if (!u8.empty()) out->insert(std::move(u8));
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

class FsmonitorServer final {
public:
    FsmonitorServer(std::wstring repo, std::wstring data_root, bool overlay_frontend)
        : repo_(std::move(repo)),
          data_root_(std::move(data_root)),
          overlay_frontend_(overlay_frontend),
          pipe_name_(fastgit_fsmonitor_pipe_name(repo_)) {
        token_prefix_ = "fg:" + std::to_string(GetCurrentProcessId()) + ":" +
                        std::to_string(GetTickCount64()) + ":";
    }
    ~FsmonitorServer() { stop(); }

    void capture_initial_dirty() {
        std::set<std::string> dirty;
        if (!data_root_.empty()) {
            scan_dirty_dir_recursive(data_root_ + L"\\cow", L"", false, &dirty);
            scan_dirty_dir_recursive(data_root_ + L"\\meta\\deleted", L"", false, &dirty);
        }
        if (!overlay_frontend_ && !repo_.empty()) {
            scan_dirty_dir_recursive(repo_, L"", true, &dirty);
        }
        std::lock_guard<std::mutex> lock(mu_);
        initial_dirty_.assign(dirty.begin(), dirty.end());
    }

    void record_mutation(const ViewMutation &m) {
        auto norm_rel = [](const std::wstring &raw, bool dir_hint) -> std::string {
            std::wstring clean = raw;
            for (wchar_t &c : clean) if (c == L'\\') c = L'/';
            while (!clean.empty() && clean.front() == L'/') clean.erase(clean.begin());
            while (clean.size() > 1 && clean.back() == L'/') clean.pop_back();
            if (clean.empty()) return {};
            std::string u8 = fsm_wide_to_utf8(clean);
            if (u8.empty()) return {};
            if (dir_hint && u8.back() != '/') u8.push_back('/');
            return u8;
        };
        const std::string p1 = norm_rel(m.relative_path, m.scope == ViewMutationScope::Subtree);
        std::string p2;
        if (m.kind == ViewMutationKind::Renamed && !m.destination_path.empty()) {
            p2 = norm_rel(m.destination_path, m.destination_scope == ViewMutationScope::Subtree);
        }
        if (p1.empty() && p2.empty()) return;
        std::lock_guard<std::mutex> lock(mu_);
        auto push_entry = [&](std::string p) {
            if (p.empty()) return;
            journal_.push_back({++seq_, std::move(p)});
            while (journal_.size() > 65536u) {
                min_seq_ = journal_.front().seq;
                journal_.pop_front();
            }
        };
        push_entry(p1);
        if (!p2.empty() && p2 != p1) push_entry(p2);
    }

    bool start() {
        if (running_.load() || pipe_name_.empty()) return false;
        stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stop_event_) return false;
        HANDLE first_pipe = create_pipe_instance();
        if (first_pipe == INVALID_HANDLE_VALUE) {
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
            return false;
        }
        running_.store(true);
        worker_ = std::thread([this, first_pipe]() { server_loop(first_pipe); });
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        if (stop_event_) SetEvent(stop_event_);
        if (worker_.joinable()) worker_.join();
        if (stop_event_) {
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
        }
    }

private:
    HANDLE create_pipe_instance() const {
        PSECURITY_DESCRIPTOR sd = nullptr;
        SECURITY_ATTRIBUTES sa{};
        SECURITY_ATTRIBUTES *sa_ptr = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;;GRGW;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;IU)(A;;GA;;;OW)",
                SDDL_REVISION_1, &sd, nullptr)) {
            sa.nLength = sizeof(sa);
            sa.lpSecurityDescriptor = sd;
            sa.bInheritHandle = FALSE;
            sa_ptr = &sa;
        }
        HANDLE h = CreateNamedPipeW(
            pipe_name_.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536, 65536, 50, sa_ptr);
        if (sd) LocalFree(sd);
        return h;
    }

    std::string build_response(const std::string &req_token) {
        std::lock_guard<std::mutex> lock(mu_);
        std::string resp = token_prefix_ + std::to_string(seq_);
        resp.push_back('\0');

        bool valid_inc = false;
        uint64_t client_seq = 0;
        if (req_token.rfind(token_prefix_, 0) == 0) {
            const std::string tail = req_token.substr(token_prefix_.size());
            if (!tail.empty()) {
                bool digits_ok = true;
                uint64_t parsed = 0;
                for (unsigned char ch : tail) {
                    if (ch < '0' || ch > '9') { digits_ok = false; break; }
                    parsed = parsed * 10u + static_cast<uint64_t>(ch - '0');
                }
                if (digits_ok && parsed >= min_seq_ && parsed <= seq_) {
                    valid_inc = true;
                    client_seq = parsed;
                }
            }
        }

        if (valid_inc) {
            std::unordered_set<std::string> seen;
            for (const auto &entry : journal_) {
                if (entry.seq > client_seq && seen.insert(entry.path).second) {
                    resp.append(entry.path);
                    resp.push_back('\0');
                }
            }
            return resp;
        }
        if (req_token == "fg:seed:0" && min_seq_ == 0) {
            std::unordered_set<std::string> seen;
            for (const auto &p : initial_dirty_) {
                if (seen.insert(p).second) {
                    resp.append(p);
                    resp.push_back('\0');
                }
            }
            for (const auto &entry : journal_) {
                if (seen.insert(entry.path).second) {
                    resp.append(entry.path);
                    resp.push_back('\0');
                }
            }
            return resp;
        }
        resp.append("/\0", 2);
        return resp;
    }

    void handle_client(HANDLE pipe) {
        char buf[4096];
        std::string req;
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (ov.hEvent) {
            while (req.size() < 4096) {
                DWORD got = 0;
                ResetEvent(ov.hEvent);
                BOOL ok = ReadFile(pipe, buf, sizeof(buf), &got, &ov);
                if (!ok) {
                    const DWORD err = GetLastError();
                    if (err == ERROR_IO_PENDING) {
                        HANDLE hs[2] = {ov.hEvent, stop_event_};
                        DWORD wr = WaitForMultipleObjects(2, hs, FALSE, 2000);
                        if (wr != WAIT_OBJECT_0 || !GetOverlappedResult(pipe, &ov, &got, FALSE)) {
                            CancelIo(pipe);
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if (got == 0) break;
                req.append(buf, got);
                // 请求格式："2\0<token>\0"
                const size_t n1 = req.find('\0');
                if (n1 != std::string::npos && req.find('\0', n1 + 1) != std::string::npos)
                    break;
            }
            const size_t n1 = req.find('\0');
            const size_t n2 = (n1 == std::string::npos) ? std::string::npos : req.find('\0', n1 + 1);
            if (n1 != std::string::npos && n2 != std::string::npos && req.compare(0, n1, "2") == 0) {
                const std::string token = req.substr(n1 + 1, n2 - (n1 + 1));
                const std::string resp = build_response(token);
                size_t off = 0;
                while (off < resp.size()) {
                    DWORD put = 0;
                    ResetEvent(ov.hEvent);
                    const DWORD chunk = static_cast<DWORD>(std::min<size_t>(resp.size() - off, 65536u));
                    BOOL ok = WriteFile(pipe, resp.data() + off, chunk, &put, &ov);
                    if (!ok) {
                        const DWORD err = GetLastError();
                        if (err == ERROR_IO_PENDING) {
                            HANDLE hs[2] = {ov.hEvent, stop_event_};
                            DWORD wr = WaitForMultipleObjects(2, hs, FALSE, 5000);
                            if (wr != WAIT_OBJECT_0 || !GetOverlappedResult(pipe, &ov, &put, FALSE)) {
                                CancelIo(pipe);
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    if (put == 0) break;
                    off += put;
                }
            }
            CloseHandle(ov.hEvent);
        }
        CloseHandle(pipe);
    }

    void server_loop(HANDLE cur_pipe) {
        HANDLE ov_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov_ev) {
            CloseHandle(cur_pipe);
            return;
        }
        while (running_.load() && cur_pipe != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov{};
            ov.hEvent = ov_ev;
            ResetEvent(ov_ev);
            BOOL connected = ConnectNamedPipe(cur_pipe, &ov);
            if (!connected) {
                const DWORD err = GetLastError();
                if (err == ERROR_PIPE_CONNECTED) {
                    connected = TRUE;
                } else if (err == ERROR_IO_PENDING) {
                    HANDLE hs[2] = {stop_event_, ov_ev};
                    DWORD wr = WaitForMultipleObjects(2, hs, FALSE, INFINITE);
                    if (wr == WAIT_OBJECT_0 || !running_.load()) {
                        CancelIo(cur_pipe);
                        CloseHandle(cur_pipe);
                        cur_pipe = INVALID_HANDLE_VALUE;
                        break;
                    }
                    DWORD dummy = 0;
                    connected = GetOverlappedResult(cur_pipe, &ov, &dummy, FALSE);
                } else {
                    CloseHandle(cur_pipe);
                    cur_pipe = create_pipe_instance();
                    continue;
                }
            }
            if (!running_.load()) {
                CloseHandle(cur_pipe);
                cur_pipe = INVALID_HANDLE_VALUE;
                break;
            }
            // 先创建下一个监听实例再服务当前连接，彻底消除 ERROR_FILE_NOT_FOUND 窗口。
            HANDLE next_pipe = create_pipe_instance();
            handle_client(cur_pipe);
            cur_pipe = next_pipe;
        }
        if (cur_pipe != INVALID_HANDLE_VALUE) CloseHandle(cur_pipe);
        CloseHandle(ov_ev);
    }

    std::wstring repo_;
    std::wstring data_root_;
    bool overlay_frontend_ = false;
    std::wstring pipe_name_;
    std::string token_prefix_;
    std::mutex mu_;
    uint64_t seq_ = 0;
    uint64_t min_seq_ = 0;
    struct JournalItem {
        uint64_t seq;
        std::string path;
    };
    std::deque<JournalItem> journal_;
    std::vector<std::string> initial_dirty_;
    HANDLE stop_event_ = nullptr;
    std::thread worker_;
    std::atomic<bool> running_{false};
};

bool missing_request_error(const HostError &e) {
    return e.domain == HostErrorDomain::Win32 &&
           (e.error == ERROR_FILE_NOT_FOUND || e.error == ERROR_PATH_NOT_FOUND);
}

void record_host_error(HostExitReport &report, HostExitOp op, uint32_t error,
                       const std::wstring &path, HostErrorDomain domain) {
    HostError err{op, error, path, domain};
    if (report.primary.domain == HostErrorDomain::None) report.primary = std::move(err);
    else report.secondary.push_back(std::move(err));
}

bool is_internal_git_path(const std::wstring &path) {
    size_t start = 0;
    while (start < path.size()) {
        const size_t sep = path.find_first_of(L"/\\", start);
        const size_t len = (sep == std::wstring::npos) ? (path.size() - start) : (sep - start);
        if (len == 4 && CompareStringOrdinal(path.data() + start, 4, L".git", 4, TRUE) == CSTR_EQUAL) {
            return true;
        }
        if (sep == std::wstring::npos) break;
        start = sep + 1;
    }
    return false;
}

// 将 VfsFrontend::mutation_source()（如 ProjFsMutationBridge）转发到宿主自有 BarrieredViewMutationSource。
// 正常关停时先调用 sub->stop()，再由 frontend.unmount() 关闭底层 dispatcher，避免误报 SourceUnavailable。
class HostMutationForwarder final : private ViewMutationSink {
public:
    explicit HostMutationForwarder(FsmonitorServer *fsmonitor = nullptr)
        : barrier_(std::make_unique<BarrieredViewMutationSource>()),
          fsmonitor_(fsmonitor) {}
    ~HostMutationForwarder() override { close(); }

    bool start(ViewMutationSource *upstream) {
        if (!upstream) return false;
        try {
            sub_ = upstream->subscribe(*this);
        } catch (...) {
            sub_.reset();
            return false;
        }
        return sub_ != nullptr;
    }

    void detach_upstream() {
        if (sub_) {
            sub_->stop();
            sub_.reset();
        }
    }

    void close() {
        detach_upstream();
        if (barrier_) barrier_->close();
    }

    BarrieredViewMutationSource *barrier() const { return barrier_.get(); }

private:
    void on_mutation(const ViewMutation &mutation) override {
        const bool src_git = is_internal_git_path(mutation.relative_path);
        const bool pure_git = (mutation.kind == ViewMutationKind::Renamed)
                                  ? (src_git && is_internal_git_path(mutation.destination_path))
                                  : src_git;
        if (pure_git) return;
        if (fsmonitor_) fsmonitor_->record_mutation(mutation);
        if (barrier_) barrier_->publish(mutation);
    }
    void source_unavailable() override {
        if (barrier_) barrier_->close();
    }

    std::unique_ptr<BarrieredViewMutationSource> barrier_;
    FsmonitorServer *fsmonitor_ = nullptr;
    std::unique_ptr<ViewMutationSubscription> sub_;
};

void drain_consumer_before_stop(ViewMutationConsumer &consumer, uint32_t timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const auto st = consumer.status();
        const auto &c = st.coordination;
        if (!st.active() || (!c.inflight && c.accepted == c.acknowledged)) return;
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return;
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        const auto step = rem > std::chrono::milliseconds(100) ? std::chrono::milliseconds(100) : rem;
        if (c.accepted > c.acknowledged) {
            consumer.wait_for_completion(c.accepted, step);
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
}

void fill_consumer_summary(const MutationConsumerStatus &st, HostConsumerSummary &out) {
    const auto &c = st.coordination;
    out.enabled = true;
    out.barrier_proven = c.source_barrier_epoch != 0 && c.source_barrier_passes >= 1;
    out.drained = st.drained();
    out.owner_closed = c.phase == CoordinationPhase::Closed;
    out.close_blocked = c.close_blocked;
    out.consumer_failure = static_cast<uint32_t>(st.failure);
    out.owner_phase = static_cast<uint32_t>(c.phase);
    out.owner_failure = static_cast<uint32_t>(c.failure);
    out.accepted = c.accepted;
    out.acknowledged = c.acknowledged;
    out.barrier_passes = c.source_barrier_passes;
    out.custody_held = c.custody_held_jobs;
    out.custody_released = c.custody_released_jobs;
}

bool cleanup_all_stages_succeeded(const MountCleanupResult &cleanup) {
    if (!cleanup.complete()) return false;
    for (const auto stage : cleanup.stages) {
        if (stage != CleanupState::Succeeded) return false;
    }
    return true;
}

} // namespace

int run_controlled_mount_host(VfsFrontend &frontend, const ControlledHostConfig &config,
                              ControlledHostResult *out, std::string *err) {
    if (err) err->clear();
    ControlledHostResult res;
    auto finish = [&](int code, const std::string &msg) -> int {
        res.exit_code = code;
        if (err && !msg.empty() && err->empty()) *err = msg;
        if (out) *out = std::move(res);
        return code;
    };

    if (config.repo.empty() || config.data_root.empty() || config.mount_point.empty() ||
        !config.cleanup || (config.centralized_pointer && !config.restore_pointer) ||
        config.poll_interval_ms < 5 || config.poll_interval_ms > 1000 ||
        config.ready_timeout_ms < 100 || config.ready_timeout_ms > 60000 ||
        config.drain_timeout_ms < 100 || config.drain_timeout_ms > 60000 ||
        (config.gate_epoch != 0) != !config.request_id.empty()) {
        return finish(-1, "controlled host config invalid");
    }
    if (config.require_source_barrier && (!config.enable_consumer || !config.use_source_barrier)) {
        return finish(-1, "require_source_barrier demands enable_consumer and use_source_barrier");
    }

    HostFileResult cap = config.gate_epoch > 0
        ? capture_host_identity_bound(config.repo, config.data_root, config.mount_point,
                                      config.gate_epoch, config.request_id, &res.identity)
        : capture_host_identity(config.repo, config.data_root, config.mount_point, &res.identity);
    if (!cap.success) {
        return finish(-1, "capture_host_identity failed err=" + std::to_string(cap.primary.error));
    }

    const bool fsm_enabled = !fsmonitor_disabled_env();
    std::unique_ptr<FsmonitorServer> fsm_server;
    if (fsm_enabled) {
        fsm_server = std::make_unique<FsmonitorServer>(config.repo, config.data_root, config.overlay_frontend);
        fsm_server->capture_initial_dirty();
    }

    if (frontend.mount() != 0) {
        std::string msg = "frontend mount failed: " + frontend.last_error();
        frontend.unmount();
        MountCleanupResult mc{};
        std::string cerr;
        config.cleanup(&mc, &cerr);
        if (config.centralized_pointer) {
            std::string perr;
            config.restore_pointer(&perr);
        }
        return finish(-1, msg);
    }
    res.mounted = true;

    std::thread runner;
    std::atomic<int> running_result{0};
    if (config.overlay_frontend) {
        runner = std::thread([&frontend, &running_result] {
            running_result.store(frontend.run());
        });
        const int ready = frontend.wait_ready(config.ready_timeout_ms);
        if (ready != 0) {
            std::string msg = "frontend wait_ready failed ready=" + std::to_string(ready) + ": " + frontend.last_error();
            frontend.stop();
            if (runner.joinable()) runner.join();
            frontend.unmount();
            MountCleanupResult mc{};
            std::string cerr;
            config.cleanup(&mc, &cerr);
            if (config.centralized_pointer) {
                std::string perr;
                config.restore_pointer(&perr);
            }
            return finish(-1, msg);
        }
        // Dokan/WinFsp 在 wait_ready 后挂载点转为内核卷重解析点，刷新身份以匹配真实挂载点。
        HostFileResult cap_overlay = config.gate_epoch > 0
            ? capture_host_identity_bound(config.repo, config.data_root, config.mount_point,
                                          config.gate_epoch, config.request_id, &res.identity)
            : capture_host_identity(config.repo, config.data_root, config.mount_point, &res.identity);
        if (!cap_overlay.success) {
            std::string msg = "capture_host_identity (post-ready overlay) failed err=" +
                              std::to_string(cap_overlay.primary.error);
            frontend.stop();
            if (runner.joinable()) runner.join();
            frontend.unmount();
            MountCleanupResult mc{};
            std::string cerr;
            config.cleanup(&mc, &cerr);
            if (config.centralized_pointer) {
                std::string perr;
                config.restore_pointer(&perr);
            }
            return finish(-1, msg);
        }
    }

    auto rollback_mounted_pre_marker = [&](const std::string &msg) -> int {
        if (fsm_server) fsm_server->stop();
        if (config.overlay_frontend) {
            frontend.stop();
            if (runner.joinable()) runner.join();
        }
        frontend.unmount();
        MountCleanupResult mc{};
        std::string cerr;
        config.cleanup(&mc, &cerr);
        if (config.centralized_pointer) {
            std::string perr;
            config.restore_pointer(&perr);
        }
        return finish(-1, msg);
    };

    std::unique_ptr<HostMutationForwarder> forwarder;
    std::unique_ptr<ViewMutationConsumer> consumer;
    std::shared_ptr<ViewMutationSource> frontend_source;
    if (config.enable_consumer) {
        ViewMutationSource *subscribe_target = nullptr;
        ViewMutationSourceBarrier *barrier_ptr = nullptr;
        if (config.direct_barrier_source) {
            subscribe_target = config.direct_barrier_source;
            barrier_ptr = config.use_source_barrier ? config.direct_barrier_source : nullptr;
        } else {
            frontend_source = frontend.mutation_source();
            if (!frontend_source) {
                if (config.require_source_barrier) {
                    return rollback_mounted_pre_marker("frontend missing mutation_source while barrier required");
                }
                return rollback_mounted_pre_marker("frontend missing mutation_source for consumer");
            }
            if (config.use_source_barrier) {
                forwarder = std::make_unique<HostMutationForwarder>(fsm_server.get());
                if (!forwarder->start(frontend_source.get())) {
                    forwarder.reset();
                    return rollback_mounted_pre_marker("HostMutationForwarder subscribe failed");
                }
                subscribe_target = forwarder->barrier();
                barrier_ptr = forwarder->barrier();
            } else {
                // 不伪造 ProvenSourceBarrier；使用单参构造保持 UnprovenSource。
                subscribe_target = frontend_source.get();
                barrier_ptr = nullptr;
            }
        }

        consumer = barrier_ptr
            ? std::make_unique<ViewMutationConsumer>(config.coordination, barrier_ptr)
            : std::make_unique<ViewMutationConsumer>(config.coordination);

        if (!consumer->start(subscribe_target)) {
            res.consumer_status = consumer->status();
            if (forwarder) forwarder->detach_upstream();
            consumer->stop();
            consumer.reset();
            forwarder.reset();
            return rollback_mounted_pre_marker("ViewMutationConsumer start failed");
        }
        res.endpoint = consumer->endpoint();
        if (res.endpoint.pipe.empty()) {
            res.consumer_status = consumer->status();
            if (forwarder) forwarder->detach_upstream();
            consumer->stop();
            consumer.reset();
            forwarder.reset();
            return rollback_mounted_pre_marker("ViewMutationConsumer endpoint not ready");
        }
    }

    if (fsm_server) fsm_server->start();

    const HostFileResult marker_pub = publish_host_identity(res.identity);
    if (!marker_pub.success) {
        if (forwarder) forwarder->detach_upstream();
        if (consumer) {
            res.consumer_status = consumer->stop();
            consumer.reset();
        }
        forwarder.reset();
        return rollback_mounted_pre_marker("publish_host_identity failed err=" +
                                           std::to_string(marker_pub.primary.error));
    }
    res.marker_published = true;

    if (config.on_ready) {
        config.on_ready(res.identity, res.endpoint);
    }

    HostRequestGate gate(res.identity);
    HostError request_error{};
    HANDLE abort_h = static_cast<HANDLE>(config.abort_event);
    std::wstring wake_name = L"Local\\fastgit-host-req-";
    for (char ch : res.identity.instance) wake_name.push_back(static_cast<wchar_t>(ch));
    HANDLE wake_ev = CreateEventW(nullptr, TRUE, FALSE, wake_name.c_str());
    for (;;) {
        bool execute = false;
        const auto gate_res = gate.consume(&execute);
        if (gate_res.success && execute) {
            res.request_consumed = true;
            break;
        }
        if (!gate_res.success && !missing_request_error(gate_res.primary)) {
            request_error = gate_res.primary;
            break;
        }
        if (abort_h && WaitForSingleObject(abort_h, 0) == WAIT_OBJECT_0) {
            break;
        }
        HANDLE wait_handles[2] = {nullptr, nullptr};
        DWORD wait_count = 0;
        if (wake_ev) wait_handles[wait_count++] = wake_ev;
        if (abort_h) wait_handles[wait_count++] = abort_h;
        if (wait_count > 0) {
            const DWORD wr = WaitForMultipleObjects(wait_count, wait_handles, FALSE, config.poll_interval_ms);
            if (abort_h && wr == WAIT_OBJECT_0 + (wake_ev ? 1u : 0u)) {
                break;
            }
            if (wake_ev && wr == WAIT_OBJECT_0) {
                ResetEvent(wake_ev);
            }
        } else {
            Sleep(config.poll_interval_ms);
        }
    }
    if (wake_ev) CloseHandle(wake_ev);

    HostExitReport &report = res.report;
    report.identity = res.identity;
    report.reason = config.stop_reason;

    if (config.overlay_frontend) {
        frontend.stop();
        if (runner.joinable()) runner.join();
        const int run_rc = running_result.load();
        report.run_result = static_cast<uint32_t>(run_rc);
        report.stages[static_cast<size_t>(HostStage::Run)] =
            run_rc == 0 ? HostFact::Succeeded : HostFact::Failed;
        if (run_rc != 0) {
            record_host_error(report, HostExitOp::ProcessExit, static_cast<uint32_t>(run_rc),
                              {}, HostErrorDomain::Process);
        }
    } else {
        report.run_result = 0;
        report.stages[static_cast<size_t>(HostStage::Run)] = HostFact::Succeeded;
    }

    // 在 frontend.unmount() 之前摘除转发订阅并停 consumer，防止 ProjFsMutationBridge::close() 误毒化正常退场。
    if (forwarder) {
        forwarder->detach_upstream();
    }
    if (consumer) {
        drain_consumer_before_stop(*consumer, config.drain_timeout_ms);
        res.consumer_status = consumer->stop();
        consumer.reset();
    }
    forwarder.reset();
    if (fsm_server) {
        fsm_server->stop();
        fsm_server.reset();
    }

    frontend.unmount();
    report.stages[static_cast<size_t>(HostStage::Frontend)] = HostFact::CalledAndReturned;

    std::string cleanup_err;
    const int cleanup_rc = config.cleanup(&report.cleanup, &cleanup_err);
    if (cleanup_rc == 0 && cleanup_all_stages_succeeded(report.cleanup)) {
        report.stages[static_cast<size_t>(HostStage::Cleanup)] = HostFact::Succeeded;
    } else {
        report.stages[static_cast<size_t>(HostStage::Cleanup)] = HostFact::Failed;
        const uint32_t c_err = report.cleanup.error ? report.cleanup.error : ERROR_GEN_FAILURE;
        record_host_error(report, HostExitOp::ReportStages, c_err,
                          report.cleanup.failure_path, HostErrorDomain::Stage);
    }

    if (config.centralized_pointer) {
        std::string ptr_err;
        if (config.restore_pointer(&ptr_err)) {
            report.stages[static_cast<size_t>(HostStage::Pointer)] = HostFact::Succeeded;
        } else {
            report.stages[static_cast<size_t>(HostStage::Pointer)] = HostFact::Failed;
            record_host_error(report, HostExitOp::ReportStages, ERROR_GEN_FAILURE,
                              config.repo, HostErrorDomain::Stage);
        }
    } else {
        report.stages[static_cast<size_t>(HostStage::Pointer)] = HostFact::NotRequired;
    }

    if (res.identity.version == 2 && config.enable_consumer) {
        fill_consumer_summary(res.consumer_status, report.consumer);
        const auto &cs = report.consumer;
        const bool consumer_ok = cs.enabled && cs.drained && cs.owner_closed && !cs.close_blocked &&
                                 cs.consumer_failure == 0 && cs.owner_failure == 0 &&
                                 cs.accepted == cs.acknowledged && cs.custody_held == 0 &&
                                 (!config.require_source_barrier || cs.barrier_proven);
        if (!consumer_ok) {
            const uint32_t reason_err = cs.owner_failure ? cs.owner_failure :
                                        (cs.consumer_failure ? cs.consumer_failure : ERROR_INVALID_STATE);
            record_host_error(report, HostExitOp::ReportStages, reason_err,
                              {}, HostErrorDomain::Stage);
        }
    }

    if (!res.request_consumed) {
        if (request_error.domain != HostErrorDomain::None) {
            record_host_error(report, request_error.operation, request_error.error,
                              request_error.path, request_error.domain);
        } else {
            record_host_error(report, HostExitOp::Binding, ERROR_CANCELLED,
                              {}, HostErrorDomain::Stage);
        }
    }

    const HostFileResult report_pub = publish_host_report(report);
    res.report_published = report_pub.success;
    if (!report_pub.success) {
        record_host_error(report, report_pub.primary.operation, report_pub.primary.error,
                          report_pub.primary.path, report_pub.primary.domain);
    }

    const HostFileResult marker_rem = remove_host_marker(res.identity);
    res.marker_removed = marker_rem.success;
    if (!marker_rem.success) {
        record_host_error(report, marker_rem.primary.operation, marker_rem.primary.error,
                          marker_rem.primary.path, marker_rem.primary.domain);
    }

    const bool pointer_ok = !config.centralized_pointer ||
                            report.stages[static_cast<size_t>(HostStage::Pointer)] == HostFact::Succeeded;
    const bool all_ok = res.request_consumed &&
                        report.primary.domain == HostErrorDomain::None &&
                        report.secondary.empty() &&
                        res.report_published &&
                        res.marker_removed &&
                        report.run_result == 0 &&
                        report.stages[static_cast<size_t>(HostStage::Cleanup)] == HostFact::Succeeded &&
                        pointer_ok;
    int final_code = 0;
    std::string diag;
    if (!all_ok) {
        if (!res.report_published) final_code = 55;
        else if (!res.marker_removed) final_code = 53;
        else if (report.run_result != 0) final_code = static_cast<int>(report.run_result);
        else final_code = 2;
        if (final_code == 0) final_code = 2;
        diag = "final_code=" + std::to_string(final_code) +
               " req_consumed=" + std::to_string(res.request_consumed ? 1 : 0) +
               " report_pub=" + std::to_string(res.report_published ? 1 : 0) +
               "(" + std::to_string(static_cast<int>(report_pub.primary.operation)) +
               ":" + std::to_string(report_pub.primary.error) +
               ":" + std::to_string(static_cast<int>(report_pub.primary.domain)) + ")" +
               " marker_rem=" + std::to_string(res.marker_removed ? 1 : 0) +
               "(" + std::to_string(static_cast<int>(marker_rem.primary.operation)) +
               ":" + std::to_string(marker_rem.primary.error) + ")" +
               " primary=" + std::to_string(static_cast<int>(report.primary.operation)) +
               ":" + std::to_string(report.primary.error) +
               ":" + std::to_string(static_cast<int>(report.primary.domain)) +
               " cleanup_rc=" + std::to_string(cleanup_rc) +
               " cleanup_ok=" + std::to_string(report.cleanup.complete() ? 1 : 0) +
               "(" + std::to_string(static_cast<int>(report.cleanup.stage)) +
               ":" + std::to_string(static_cast<int>(report.cleanup.operation)) +
               ":" + std::to_string(report.cleanup.error) + ")" +
               " consumer={en=" + std::to_string(report.consumer.enabled ? 1 : 0) +
               ",dr=" + std::to_string(report.consumer.drained ? 1 : 0) +
               ",oc=" + std::to_string(report.consumer.owner_closed ? 1 : 0) +
               ",cb=" + std::to_string(report.consumer.close_blocked ? 1 : 0) +
               ",bp=" + std::to_string(report.consumer.barrier_proven ? 1 : 0) +
               ",bpass=" + std::to_string(report.consumer.barrier_passes) +
               ",acc=" + std::to_string(report.consumer.accepted) +
               ",ack=" + std::to_string(report.consumer.acknowledged) +
               ",cf=" + std::to_string(report.consumer.consumer_failure) +
               ",of=" + std::to_string(report.consumer.owner_failure) +
               ",ch=" + std::to_string(report.consumer.custody_held) +
               ",detail=" + res.consumer_status.coordination.detail + "}";
    }
    return finish(final_code, diag);
}

std::wstring fastgit_fsmonitor_pipe_name(const std::wstring &repo_path) {
    const std::wstring norm = normalize_fsmonitor_repo_path(repo_path);
    if (norm.empty()) return {};
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 0x9E3779B97F4A7C15ULL;
    for (wchar_t c : norm) {
        const unsigned char lo = static_cast<unsigned char>(c & 0xFFu);
        const unsigned char hi = static_cast<unsigned char>((c >> 8) & 0xFFu);
        h1 ^= lo; h1 *= 1099511628211ULL;
        h1 ^= hi; h1 *= 1099511628211ULL;
        h2 ^= hi; h2 *= 1099511628211ULL;
        h2 ^= lo; h2 *= 1099511628211ULL;
    }
    wchar_t buf[64]{};
    std::swprintf(buf, sizeof(buf) / sizeof(buf[0]),
                  L"\\\\.\\pipe\\fastgit-fsm-%016llx%016llx",
                  static_cast<unsigned long long>(h1),
                  static_cast<unsigned long long>(h2));
    return std::wstring(buf);
}

int fastgit_fsmonitor_hook_main(int argc, wchar_t **argv) {
    if (fsmonitor_disabled_env()) return 1;
    if (argc != 3 || !argv || !argv[1] || !argv[2] || wcscmp(argv[1], L"2") != 0)
        return 1;
    const std::string token = fsm_wide_to_utf8(argv[2]);
    if (token.empty() || token.find('\0') != std::string::npos) return 1;

    DWORD cap = GetCurrentDirectoryW(0, nullptr);
    if (cap == 0) return 1;
    std::wstring cwd(cap, L'\0');
    const DWORD n = GetCurrentDirectoryW(cap, cwd.data());
    if (n == 0 || n >= cap) return 1;
    cwd.resize(n);

    const std::wstring pipe_name = fastgit_fsmonitor_pipe_name(cwd);
    if (pipe_name.empty()) return 1;

    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 5; ++attempt) {
        h = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY) return 1;
        if (!WaitNamedPipeW(pipe_name.c_str(), 200)) return 1;
    }
    if (h == INVALID_HANDLE_VALUE) return 1;

    std::string req = "2";
    req.push_back('\0');
    req.append(token);
    req.push_back('\0');
    size_t sent = 0;
    while (sent < req.size()) {
        DWORD put = 0;
        if (!WriteFile(h, req.data() + sent, static_cast<DWORD>(req.size() - sent), &put, nullptr) ||
            put == 0) {
            CloseHandle(h);
            return 1;
        }
        sent += put;
    }

    std::string resp;
    char buf[16384];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf, sizeof(buf), &got, nullptr)) {
            const DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE) break;
            if (err == ERROR_MORE_DATA && got > 0) {
                resp.append(buf, got);
                continue;
            }
            CloseHandle(h);
            return 1;
        }
        if (got == 0) break;
        resp.append(buf, got);
    }
    CloseHandle(h);

    if (resp.find('\0') == std::string::npos) return 1;
    _setmode(_fileno(stdout), _O_BINARY);
    if (fwrite(resp.data(), 1, resp.size(), stdout) != resp.size()) return 1;
    fflush(stdout);
    return 0;
}

// ==================================================================
// FG-N6 (AS-2)：节点级共享对象缓存存储引擎与 Named Pipe 服务端实现
// ==================================================================

namespace {

bool fgoc_has_reparse(const std::wstring &p) {
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::wstring fgoc_trim_slashes(std::wstring p) {
    for (wchar_t &c : p) if (c == L'/') c = L'\\';
    while (p.size() > 3 && p.back() == L'\\') p.pop_back();
    return p;
}

bool fgoc_validate_cache_dir(const std::wstring &raw, std::wstring *norm_out, std::string *err) {
    if (raw.empty() || raw.find(L'\0') != std::wstring::npos) {
        if (err) *err = "共享缓存根目录不能为空";
        return false;
    }
    DWORD need = GetFullPathNameW(raw.c_str(), 0, nullptr, nullptr);
    if (need == 0) {
        if (err) *err = "无法规范化共享缓存根目录";
        return false;
    }
    std::wstring full(need, L'\0');
    DWORD got = GetFullPathNameW(raw.c_str(), need, &full[0], nullptr);
    if (got == 0 || got >= need) {
        if (err) *err = "规范化共享缓存根目录失败";
        return false;
    }
    full.resize(got);
    full = fgoc_trim_slashes(full);
    if (full.size() <= 3 || full[1] != L':' || full[2] != L'\\') {
        if (err) *err = "共享缓存根目录必须是绝对非盘符根路径";
        return false;
    }
    const wchar_t drv = full[0];
    if (!((drv >= L'A' && drv <= L'Z') || (drv >= L'a' && drv <= L'z'))) {
        if (err) *err = "共享缓存根目录盘符无效";
        return false;
    }
    if (full.find(L"..") != std::wstring::npos) {
        size_t pos = 0;
        while ((pos = full.find(L"..", pos)) != std::wstring::npos) {
            const bool ls = (pos == 0 || full[pos - 1] == L'\\');
            const bool rs = (pos + 2 == full.size() || full[pos + 2] == L'\\');
            if (ls && rs) {
                if (err) *err = "共享缓存根目录不得含 .. 段";
                return false;
            }
            pos += 2;
        }
    }
    std::wstring cur = full.substr(0, 3);
    size_t pos = 3;
    while (pos < full.size()) {
        const size_t nxt = full.find(L'\\', pos);
        const std::wstring seg = (nxt == std::wstring::npos) ? full.substr(pos) : full.substr(pos, nxt - pos);
        cur += seg;
        if (fgoc_has_reparse(cur)) {
            if (err) *err = "共享缓存路径或其祖先包含重解析点，拒绝访问";
            return false;
        }
        cur.push_back(L'\\');
        if (nxt == std::wstring::npos) break;
        pos = nxt + 1;
    }
    *norm_out = std::move(full);
    return true;
}

bool fgoc_ensure_dir(const std::wstring &dir) {
    std::wstring cur;
    for (wchar_t c : dir) {
        cur.push_back(c);
        if (c == L'\\' || c == L'/')
            CreateDirectoryW(cur.c_str(), nullptr);
    }
    CreateDirectoryW(dir.c_str(), nullptr);
    const DWORD a = GetFileAttributesW(dir.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           !(a & FILE_ATTRIBUTE_REPARSE_POINT);
}

bool fgoc_is_strictly_inside(const std::wstring &root, const std::wstring &target) {
    if (root.size() <= 3 || target.size() <= root.size() + 1) return false;
    if (target.find(L"..") != std::wstring::npos) return false;
    if (_wcsnicmp(target.c_str(), root.c_str(), root.size()) != 0) return false;
    return target[root.size()] == L'\\';
}

bool fgoc_safe_delete_inside(const std::wstring &root, const std::wstring &target) {
    if (!fgoc_is_strictly_inside(root, target)) return false;
    const DWORD a = GetFileAttributesW(target.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) return true;
    if (a & FILE_ATTRIBUTE_REPARSE_POINT) return false;
    if (a & FILE_ATTRIBUTE_DIRECTORY) return RemoveDirectoryW(target.c_str()) != FALSE;
    if (DeleteFileW(target.c_str())) return true;
    if (a & FILE_ATTRIBUTE_READONLY) {
        SetFileAttributesW(target.c_str(), a & ~FILE_ATTRIBUTE_READONLY);
        return DeleteFileW(target.c_str()) != FALSE;
    }
    return false;
}

std::wstring fgoc_ascii_to_wide(const std::string &s) {
    std::wstring w;
    w.reserve(s.size());
    for (unsigned char c : s) w.push_back(static_cast<wchar_t>(c));
    return w;
}

bool fgoc_is_hex_len(const wchar_t *name, size_t want_len) {
    if (!name) return false;
    size_t len = wcslen(name);
    if (len != want_len) return false;
    for (size_t i = 0; i < len; ++i) {
        const wchar_t c = name[i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F')))
            return false;
    }
    return true;
}

std::string fgoc_lower_ascii_w(const wchar_t *s) {
    std::string out;
    if (!s) return out;
    for (; *s; ++s) {
        wchar_t c = *s;
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
        out.push_back(static_cast<char>(c));
    }
    return out;
}

std::wstring fgoc_object_path(const std::wstring &objects_root, const std::string &rk, const std::string &sha) {
    return objects_root + L"\\" + fgoc_ascii_to_wide(rk.substr(0, 2)) + L"\\" +
           fgoc_ascii_to_wide(rk) + L"\\" + fgoc_ascii_to_wide(sha.substr(0, 2)) + L"\\" +
           fgoc_ascii_to_wide(sha.substr(2));
}

bool fgoc_read_file_bytes(const std::wstring &path, std::vector<uint8_t> *out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION bfi{};
    LARGE_INTEGER sz{};
    if (!GetFileInformationByHandle(h, &bfi) || (bfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        (bfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !GetFileSizeEx(h, &sz) ||
        sz.QuadPart < 0 || static_cast<uint64_t>(sz.QuadPart) > kFgocMaxBodyBytes) {
        CloseHandle(h);
        return false;
    }
    out->resize(static_cast<size_t>(sz.QuadPart));
    size_t off = 0;
    while (off < out->size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(out->size() - off, 4u * 1024u * 1024u));
        DWORD rd = 0;
        if (!ReadFile(h, out->data() + off, chunk, &rd, nullptr) || rd == 0) {
            CloseHandle(h);
            return false;
        }
        off += rd;
    }
    CloseHandle(h);
    return true;
}

uint64_t fgoc_default_budget_from_env() {
    wchar_t buf[64]{};
    const DWORD n = GetEnvironmentVariableW(L"UNIONFS_CACHE_DISK_BUDGET_MB", buf, 64);
    if (n > 0 && n < 64) {
        wchar_t *endp = nullptr;
        const unsigned long long mb = wcstoull(buf, &endp, 10);
        if (endp != buf && *endp == L'\0') {
            return mb * 1024ull * 1024ull;
        }
    }
    return 512ull * 1024ull * 1024ull;
}

} // namespace

bool fgoc_resolve_default_cache_dir(std::wstring *out, std::string *err) {
    if (err) err->clear();
    if (!out) return false;
    wchar_t env_buf[1024]{};
    const DWORD n = GetEnvironmentVariableW(L"UNIONFS_CACHE_DIR", env_buf, 1024);
    if (n > 0 && n < 1024) {
        std::wstring base;
        if (!fgoc_validate_cache_dir(std::wstring(env_buf, n), &base, err))
            return false;
        *out = base + L"\\git";
        return true;
    }
    PWSTR local = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &local)) || !local) {
        if (err) *err = "无法定位 LocalAppData 以解析共享缓存根";
        return false;
    }
    std::wstring raw = std::wstring(local) + L"\\unionfs-win\\cache\\git";
    CoTaskMemFree(local);
    return fgoc_validate_cache_dir(raw, out, err);
}

struct SharedObjectCacheStore::Impl {
    struct CacheItem {
        std::string key; // rk + "/" + sha
        std::string repo_key;
        std::string sha;
        std::wstring path;
        uint64_t bytes = 0;
        uint64_t last_access_sec = 0;
    };
    struct PartitionStats {
        uint64_t bytes = 0;
        uint32_t files = 0;
        uint64_t last_access_sec = 0;
    };

    std::wstring cache_root;
    std::wstring objects_root;
    std::wstring tmp_root;
    uint64_t budget_bytes = 0;
    uint64_t per_repo_budget_bytes = 0;
    bool verify_sha_on_get = true;

    mutable std::mutex mu;
    std::list<CacheItem> lru; // front = MRU, back = LRU
    std::unordered_map<std::string, std::list<CacheItem>::iterator> index;
    std::unordered_map<std::string, PartitionStats> partitions;
    uint64_t total_bytes = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t puts = 0;
    uint64_t put_dedup = 0;
    uint64_t corrupt_evictions = 0;
    uint64_t lru_evictions = 0;
    std::atomic<uint64_t> tmp_seq{1};
    std::atomic<bool> inject_enospc{false};

    static std::string make_key(const std::string &rk, const std::string &sha) {
        return rk + "/" + sha;
    }

    void scan_existing() {
        struct Scanned {
            std::string rk;
            std::string sha;
            std::wstring path;
            uint64_t bytes = 0;
            uint64_t ft_access = 0;
            uint64_t unix_sec = 0;
        };
        std::vector<Scanned> items;
        auto ft_to_unix = [](const FILETIME &ft) -> uint64_t {
            const uint64_t t = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
            constexpr uint64_t kEpochDiff = 116444736000000000ull;
            return t > kEpochDiff ? (t - kEpochDiff) / 10000000ull : 0ull;
        };

        WIN32_FIND_DATAW f1{};
        HANDLE h1 = FindFirstFileExW((objects_root + L"\\*").c_str(), FindExInfoBasic, &f1,
                                     FindExSearchNameMatch, nullptr, 0);
        if (h1 == INVALID_HANDLE_VALUE) return;
        do {
            if (!(f1.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (f1.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                !fgoc_is_hex_len(f1.cFileName, 2))
                continue;
            const std::wstring p1 = objects_root + L"\\" + f1.cFileName;
            WIN32_FIND_DATAW f2{};
            HANDLE h2 = FindFirstFileExW((p1 + L"\\*").c_str(), FindExInfoBasic, &f2,
                                         FindExSearchNameMatch, nullptr, 0);
            if (h2 == INVALID_HANDLE_VALUE) continue;
            do {
                if (!(f2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                    (f2.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                    continue;
                const std::string rk = fgoc_lower_ascii_w(f2.cFileName);
                if (!fgoc_is_valid_repo_key(rk)) continue;
                const std::wstring p2 = p1 + L"\\" + f2.cFileName;
                WIN32_FIND_DATAW f3{};
                HANDLE h3 = FindFirstFileExW((p2 + L"\\*").c_str(), FindExInfoBasic, &f3,
                                             FindExSearchNameMatch, nullptr, 0);
                if (h3 == INVALID_HANDLE_VALUE) continue;
                do {
                    if (!(f3.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                        (f3.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                        !fgoc_is_hex_len(f3.cFileName, 2))
                        continue;
                    const std::string pfx = fgoc_lower_ascii_w(f3.cFileName);
                    const std::wstring p3 = p2 + L"\\" + f3.cFileName;
                    WIN32_FIND_DATAW f4{};
                    HANDLE h4 = FindFirstFileExW((p3 + L"\\*").c_str(), FindExInfoBasic, &f4,
                                                 FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
                    if (h4 == INVALID_HANDLE_VALUE) continue;
                    do {
                        if ((f4.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                            (f4.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                            !fgoc_is_hex_len(f4.cFileName, 38))
                            continue;
                        const std::string sha = pfx + fgoc_lower_ascii_w(f4.cFileName);
                        const uint64_t sz = (static_cast<uint64_t>(f4.nFileSizeHigh) << 32) | f4.nFileSizeLow;
                        const FILETIME &ft = (f4.ftLastAccessTime.dwHighDateTime || f4.ftLastAccessTime.dwLowDateTime)
                                                 ? f4.ftLastAccessTime
                                                 : f4.ftLastWriteTime;
                        const uint64_t ft64 = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
                        items.push_back({rk, sha, p3 + L"\\" + f4.cFileName, sz, ft64, ft_to_unix(ft)});
                    } while (FindNextFileW(h4, &f4));
                    FindClose(h4);
                } while (FindNextFileW(h3, &f3));
                FindClose(h3);
            } while (FindNextFileW(h2, &f2));
            FindClose(h2);
        } while (FindNextFileW(h1, &f1));
        FindClose(h1);

        // 最新访问在 LRU front
        std::sort(items.begin(), items.end(), [](const Scanned &a, const Scanned &b) {
            return a.ft_access > b.ft_access;
        });

        for (auto &it : items) {
            const std::string k = make_key(it.rk, it.sha);
            if (index.find(k) != index.end()) continue;
            lru.push_back({k, it.rk, it.sha, std::move(it.path), it.bytes, it.unix_sec});
            auto lit = std::prev(lru.end());
            index[k] = lit;
            total_bytes += it.bytes;
            auto &ps = partitions[it.rk];
            ps.bytes += it.bytes;
            ++ps.files;
            if (it.unix_sec > ps.last_access_sec) ps.last_access_sec = it.unix_sec;
        }
    }

    void remove_item_locked(std::list<CacheItem>::iterator lit) {
        total_bytes -= lit->bytes;
        auto pit = partitions.find(lit->repo_key);
        if (pit != partitions.end()) {
            pit->second.bytes = (pit->second.bytes >= lit->bytes) ? (pit->second.bytes - lit->bytes) : 0;
            if (pit->second.files > 0) --pit->second.files;
            if (pit->second.files == 0) partitions.erase(pit);
        }
        index.erase(lit->key);
        lru.erase(lit);
    }

    bool write_usage_json_locked() const {
        std::string json = "{\n  \"version\": 1,\n  \"total_bytes\": " +
                           std::to_string(total_bytes) + ",\n  \"file_count\": " +
                           std::to_string(index.size()) + ",\n  \"quota_bytes\": " +
                           std::to_string(budget_bytes) + ",\n  \"partitions\": {";
        bool first = true;
        for (const auto &kv : partitions) {
            if (!first) json += ",";
            first = false;
            json += "\n    \"" + kv.first + "\": {\"bytes\": " + std::to_string(kv.second.bytes) +
                    ", \"files\": " + std::to_string(kv.second.files) +
                    ", \"last_access\": " + std::to_string(kv.second.last_access_sec) + "}";
        }
        if (!partitions.empty()) json += "\n  ";
        json += "}\n}\n";

        const std::wstring tmp = cache_root + L"\\usage.tmp." + std::to_wstring(GetCurrentProcessId());
        const std::wstring dst = cache_root + L"\\usage.json";
        HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        DWORD wr = 0;
        const BOOL ok = WriteFile(h, json.data(), static_cast<DWORD>(json.size()), &wr, nullptr);
        CloseHandle(h);
        if (!ok || wr != json.size()) {
            DeleteFileW(tmp.c_str());
            return false;
        }
        if (!MoveFileExW(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            DeleteFileW(tmp.c_str());
            return false;
        }
        return true;
    }
};

std::unique_ptr<SharedObjectCacheStore> SharedObjectCacheStore::open(
    const SharedObjectCacheConfig &cfg, std::string *err) {
    if (err) err->clear();
    std::wstring root;
    if (cfg.cache_dir.empty()) {
        if (!fgoc_resolve_default_cache_dir(&root, err)) return nullptr;
    } else {
        if (!fgoc_validate_cache_dir(cfg.cache_dir, &root, err)) return nullptr;
    }
    const std::wstring obj_root = root + L"\\objects";
    const std::wstring tmp_root = root + L"\\tmp";
    if (!fgoc_ensure_dir(root) || !fgoc_ensure_dir(obj_root) || !fgoc_ensure_dir(tmp_root)) {
        if (err) *err = "创建共享对象缓存目录失败（或路径存在重解析点）";
        return nullptr;
    }

    auto store = std::unique_ptr<SharedObjectCacheStore>(new SharedObjectCacheStore());
    auto impl = std::make_unique<Impl>();
    impl->cache_root = root;
    impl->objects_root = obj_root;
    impl->tmp_root = tmp_root;
    impl->budget_bytes = cfg.has_explicit_budget
                             ? cfg.budget_bytes
                             : (cfg.budget_bytes > 0 ? cfg.budget_bytes : fgoc_default_budget_from_env());
    impl->per_repo_budget_bytes = cfg.per_repo_budget_bytes;
    impl->verify_sha_on_get = cfg.verify_sha_on_get;
    impl->scan_existing();
    impl->write_usage_json_locked();

    store->cache_root_ = root;
    store->objects_root_ = obj_root;
    store->budget_bytes_ = impl->budget_bytes;
    store->impl_ = std::move(impl);
    return store;
}

SharedObjectCacheStore::~SharedObjectCacheStore() = default;

void SharedObjectCacheStore::set_inject_enospc(bool v) {
    if (impl_) impl_->inject_enospc.store(v, std::memory_order_relaxed);
}

FgocStatus SharedObjectCacheStore::get(const std::string &repo_key, const std::string &sha,
                                       std::vector<uint8_t> *out) {
    if (!impl_ || !fgoc_is_valid_repo_key(repo_key) || !fgoc_is_valid_sha40(sha))
        return FgocStatus::BadRequest;

    const std::string k = Impl::make_key(repo_key, sha);
    std::wstring path;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto it = impl_->index.find(k);
        if (it == impl_->index.end()) {
            ++impl_->misses;
            return FgocStatus::NotFound;
        }
        path = it->second->path;
    }

    std::vector<uint8_t> bytes;
    if (!fgoc_read_file_bytes(path, &bytes)) {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto it = impl_->index.find(k);
        if (it != impl_->index.end()) impl_->remove_item_locked(it->second);
        ++impl_->misses;
        return FgocStatus::NotFound;
    }

    if (impl_->verify_sha_on_get && fgoc_sha1_git_blob(bytes.data(), bytes.size()) != sha) {
        fgoc_safe_delete_inside(impl_->objects_root, path);
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto it = impl_->index.find(k);
        if (it != impl_->index.end()) impl_->remove_item_locked(it->second);
        ++impl_->corrupt_evictions;
        ++impl_->misses;
        impl_->write_usage_json_locked();
        return FgocStatus::NotFound;
    }

    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto it = impl_->index.find(k);
        if (it != impl_->index.end()) {
            const uint64_t now_s = static_cast<uint64_t>(_time64(nullptr));
            it->second->last_access_sec = now_s;
            impl_->lru.splice(impl_->lru.begin(), impl_->lru, it->second);
            auto pit = impl_->partitions.find(repo_key);
            if (pit != impl_->partitions.end()) pit->second.last_access_sec = now_s;
        }
        ++impl_->hits;
    }
    if (out) *out = std::move(bytes);
    return FgocStatus::Ok;
}

FgocStatus SharedObjectCacheStore::put(const std::string &repo_key, const std::string &sha,
                                       const uint8_t *data, size_t len) {
    if (!impl_ || !fgoc_is_valid_repo_key(repo_key) || !fgoc_is_valid_sha40(sha) ||
        len > kFgocMaxBodyBytes) {
        return FgocStatus::BadRequest;
    }
    if (fgoc_sha1_git_blob(data, len) != sha)
        return FgocStatus::BadRequest;
    if (impl_->inject_enospc.load(std::memory_order_relaxed))
        return FgocStatus::NoSpace;

    const std::string k = Impl::make_key(repo_key, sha);
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto it = impl_->index.find(k);
        if (it != impl_->index.end() &&
            GetFileAttributesW(it->second->path.c_str()) != INVALID_FILE_ATTRIBUTES) {
            const uint64_t now_s = static_cast<uint64_t>(_time64(nullptr));
            it->second->last_access_sec = now_s;
            impl_->lru.splice(impl_->lru.begin(), impl_->lru, it->second);
            ++impl_->put_dedup;
            return FgocStatus::Ok;
        }
        if (impl_->budget_bytes > 0 && len > impl_->budget_bytes)
            return FgocStatus::QuotaExceeded;
        if (impl_->per_repo_budget_bytes > 0 && len > impl_->per_repo_budget_bytes)
            return FgocStatus::QuotaExceeded;
    }

    const std::wstring dst = fgoc_object_path(impl_->objects_root, repo_key, sha);
    const size_t sl = dst.find_last_of(L'\\');
    if (sl == std::wstring::npos || !fgoc_ensure_dir(dst.substr(0, sl)))
        return FgocStatus::IoError;

    const uint64_t seq = impl_->tmp_seq.fetch_add(1, std::memory_order_relaxed);
    const std::wstring tmp = impl_->tmp_root + L"\\fgoc-" + std::to_wstring(GetCurrentProcessId()) +
                             L"-" + std::to_wstring(seq) + L".tmp";
    HANDLE ht = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (ht == INVALID_HANDLE_VALUE) {
        const DWORD gle = GetLastError();
        if (gle == ERROR_DISK_FULL || gle == ERROR_HANDLE_DISK_FULL) return FgocStatus::NoSpace;
        return FgocStatus::IoError;
    }
    bool write_ok = true;
    DWORD last_err = ERROR_SUCCESS;
    size_t off = 0;
    while (off < len) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - off, 4u * 1024u * 1024u));
        DWORD wr = 0;
        if (!WriteFile(ht, data + off, chunk, &wr, nullptr) || wr == 0) {
            last_err = GetLastError();
            write_ok = false;
            break;
        }
        off += wr;
    }
    if (write_ok) FlushFileBuffers(ht);
    CloseHandle(ht);
    if (!write_ok) {
        DeleteFileW(tmp.c_str());
        if (last_err == ERROR_DISK_FULL || last_err == ERROR_HANDLE_DISK_FULL)
            return FgocStatus::NoSpace;
        return FgocStatus::IoError;
    }

    std::lock_guard<std::mutex> lk(impl_->mu);
    auto existing = impl_->index.find(k);
    if (existing != impl_->index.end() &&
        GetFileAttributesW(existing->second->path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        DeleteFileW(tmp.c_str());
        ++impl_->put_dedup;
        return FgocStatus::Ok;
    }

    if (impl_->per_repo_budget_bytes > 0) {
        while (!impl_->lru.empty()) {
            auto pit = impl_->partitions.find(repo_key);
            const uint64_t rbytes = (pit == impl_->partitions.end()) ? 0 : pit->second.bytes;
            if (rbytes + len <= impl_->per_repo_budget_bytes) break;
            bool evicted_one = false;
            for (auto rit = impl_->lru.rbegin(); rit != impl_->lru.rend(); ++rit) {
                if (rit->repo_key == repo_key) {
                    auto base_it = std::next(rit).base();
                    fgoc_safe_delete_inside(impl_->objects_root, base_it->path);
                    impl_->remove_item_locked(base_it);
                    ++impl_->lru_evictions;
                    evicted_one = true;
                    break;
                }
            }
            if (!evicted_one) break;
        }
    }

    if (impl_->budget_bytes > 0) {
        while (!impl_->lru.empty() && impl_->total_bytes + len > impl_->budget_bytes) {
            auto victim = std::prev(impl_->lru.end());
            fgoc_safe_delete_inside(impl_->objects_root, victim->path);
            impl_->remove_item_locked(victim);
            ++impl_->lru_evictions;
        }
    }

    if (!MoveFileExW(tmp.c_str(), dst.c_str(), 0)) {
        const DWORD me = GetLastError();
        DeleteFileW(tmp.c_str());
        if (me == ERROR_ALREADY_EXISTS) {
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            uint64_t disk_sz = len;
            if (GetFileAttributesExW(dst.c_str(), GetFileExInfoStandard, &fad)) {
                disk_sz = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
            }
            const uint64_t now_s = static_cast<uint64_t>(_time64(nullptr));
            if (existing == impl_->index.end()) {
                impl_->lru.push_front({k, repo_key, sha, dst, disk_sz, now_s});
                impl_->index[k] = impl_->lru.begin();
                impl_->total_bytes += disk_sz;
                auto &ps = impl_->partitions[repo_key];
                ps.bytes += disk_sz;
                ++ps.files;
                ps.last_access_sec = now_s;
            }
            ++impl_->put_dedup;
            return FgocStatus::Ok;
        }
        if (me == ERROR_DISK_FULL || me == ERROR_HANDLE_DISK_FULL)
            return FgocStatus::NoSpace;
        return FgocStatus::IoError;
    }

    if (existing != impl_->index.end())
        impl_->remove_item_locked(existing->second);

    const uint64_t now_s = static_cast<uint64_t>(_time64(nullptr));
    impl_->lru.push_front({k, repo_key, sha, dst, static_cast<uint64_t>(len), now_s});
    impl_->index[k] = impl_->lru.begin();
    impl_->total_bytes += len;
    auto &ps = impl_->partitions[repo_key];
    ps.bytes += len;
    ++ps.files;
    ps.last_access_sec = now_s;
    ++impl_->puts;
    if ((impl_->puts & 31u) == 0) impl_->write_usage_json_locked();
    return FgocStatus::Ok;
}

FgocStatReply SharedObjectCacheStore::stat(const std::string &repo_key) const {
    FgocStatReply out{};
    if (!impl_) return out;
    std::lock_guard<std::mutex> lk(impl_->mu);
    out.total_bytes = impl_->total_bytes;
    out.quota_bytes = impl_->budget_bytes;
    out.file_count = static_cast<uint32_t>(impl_->index.size());
    out.hits = impl_->hits;
    out.misses = impl_->misses;
    out.puts = impl_->puts;
    out.put_dedup = impl_->put_dedup;
    out.corrupt_evictions = impl_->corrupt_evictions;
    out.lru_evictions = impl_->lru_evictions;
    if (!repo_key.empty()) {
        auto pit = impl_->partitions.find(repo_key);
        if (pit != impl_->partitions.end()) {
            out.repo_bytes = pit->second.bytes;
            out.repo_file_count = pit->second.files;
        }
    }
    return out;
}

uint32_t SharedObjectCacheStore::sweep_stale_partitions(uint64_t max_age_sec) {
    if (!impl_) return 0;
    const uint64_t now_s = static_cast<uint64_t>(_time64(nullptr));
    std::lock_guard<std::mutex> lk(impl_->mu);
    uint32_t removed = 0;
    for (auto it = impl_->lru.begin(); it != impl_->lru.end();) {
        const bool expired = (max_age_sec == 0) ||
                             (now_s > it->last_access_sec && (now_s - it->last_access_sec) >= max_age_sec);
        if (expired) {
            auto victim = it++;
            fgoc_safe_delete_inside(impl_->objects_root, victim->path);
            impl_->remove_item_locked(victim);
            ++impl_->lru_evictions;
            ++removed;
        } else {
            ++it;
        }
    }
    if (removed > 0) impl_->write_usage_json_locked();
    return removed;
}

bool SharedObjectCacheStore::save_usage_json() const {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lk(impl_->mu);
    return impl_->write_usage_json_locked();
}

int SharedObjectCacheServer::run(const SharedObjectCacheConfig &cfg, std::string *err) {
    if (err) err->clear();
    auto store = SharedObjectCacheStore::open(cfg, err);
    if (!store) return -1;

    const std::wstring pipe_name = cfg.pipe_name.empty() ? fgoc_default_pipe_name() : cfg.pipe_name;
    if (pipe_name.rfind(L"\\\\.\\pipe\\", 0) != 0) {
        if (err) *err = "无效共享缓存管道名";
        return -1;
    }

    const std::wstring sid_w = fgoc_current_user_sid_string();
    const std::wstring sddl = sid_w.empty()
                                  ? L"D:(A;;GRGW;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;CO)"
                                  : (L"D:(A;;GRGW;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;" + sid_w + L")");

    HANDLE stop_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!stop_ev) {
        if (err) *err = "创建共享缓存停止事件失败";
        return -1;
    }

    auto make_pipe = [&]() -> HANDLE {
        SECURITY_ATTRIBUTES sa{};
        PSECURITY_DESCRIPTOR sd = nullptr;
        SECURITY_ATTRIBUTES *sa_ptr = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
            sa.nLength = sizeof(sa);
            sa.lpSecurityDescriptor = sd;
            sa.bInheritHandle = FALSE;
            sa_ptr = &sa;
        }
        HANDLE hp = CreateNamedPipeW(
            pipe_name.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536, 65536, 50, sa_ptr);
        if (sd) LocalFree(sd);
        return hp;
    };

    std::mutex worker_mu;
    std::condition_variable worker_cv;
    uint32_t active_workers = 0;

    auto handle_client = [&](HANDLE hp) {
        std::vector<uint8_t> req_body;
        std::vector<uint8_t> resp_body;
        for (;;) {
            uint8_t hdr_in[kFgocHeaderBytes]{};
            if (!fgoc_read_exact(hp, hdr_in, kFgocHeaderBytes)) break;
            FgocHeader h{};
            if (!fgoc_decode_header(hdr_in, &h)) break;
            req_body.resize(h.body_len);
            if (h.body_len > 0 && !fgoc_read_exact(hp, req_body.data(), h.body_len)) break;

            FgocStatus st = FgocStatus::BadRequest;
            resp_body.clear();
            bool do_shutdown = false;
            const FgocOp op = static_cast<FgocOp>(h.code);

            if (op == FgocOp::Ping) {
                st = FgocStatus::Ok;
                resp_body.resize(4);
                fgoc_put_u32(resp_body.data(), kFgocVersion);
            } else if (op == FgocOp::Shutdown) {
                st = FgocStatus::Ok;
                do_shutdown = true;
            } else if (op == FgocOp::Stat) {
                if (req_body.size() >= 1 && 1u + req_body[0] <= req_body.size()) {
                    const std::string rk(reinterpret_cast<const char *>(req_body.data() + 1), req_body[0]);
                    const FgocStatReply rep = store->stat(rk);
                    resp_body.resize(kFgocStatReplyBytes);
                    fgoc_encode_stat_reply(rep, resp_body.data());
                    st = FgocStatus::Ok;
                }
            } else if (op == FgocOp::Sweep) {
                if (req_body.size() >= 8) {
                    const uint64_t age = fgoc_get_u64(req_body.data());
                    const uint32_t ev = store->sweep_stale_partitions(age);
                    resp_body.resize(4);
                    fgoc_put_u32(resp_body.data(), ev);
                    st = FgocStatus::Ok;
                }
            } else if (op == FgocOp::Get) {
                if (req_body.size() >= 2) {
                    const size_t rk_len = req_body[0];
                    if (1u + rk_len < req_body.size()) {
                        const size_t sha_len = req_body[1u + rk_len];
                        if (2u + rk_len + sha_len <= req_body.size()) {
                            const std::string rk(reinterpret_cast<const char *>(req_body.data() + 1), rk_len);
                            const std::string sha(reinterpret_cast<const char *>(req_body.data() + 2 + rk_len), sha_len);
                            st = store->get(rk, sha, &resp_body);
                        }
                    }
                }
            } else if (op == FgocOp::Put) {
                if (req_body.size() >= 2) {
                    const size_t rk_len = req_body[0];
                    if (1u + rk_len < req_body.size()) {
                        const size_t sha_len = req_body[1u + rk_len];
                        const size_t data_off = 2u + rk_len + sha_len;
                        if (data_off <= req_body.size()) {
                            const std::string rk(reinterpret_cast<const char *>(req_body.data() + 1), rk_len);
                            const std::string sha(reinterpret_cast<const char *>(req_body.data() + 2 + rk_len), sha_len);
                            const uint8_t *ptr = (data_off < req_body.size()) ? (req_body.data() + data_off) : nullptr;
                            st = store->put(rk, sha, ptr, req_body.size() - data_off);
                        }
                    }
                }
            }

            FgocHeader out_h{};
            out_h.version = kFgocVersion;
            out_h.code = static_cast<uint32_t>(st);
            out_h.body_len = static_cast<uint32_t>(resp_body.size());
            out_h.request_id = h.request_id;
            uint8_t out_hdr_bytes[kFgocHeaderBytes]{};
            fgoc_encode_header(out_h, out_hdr_bytes);
            if (!fgoc_write_exact(hp, out_hdr_bytes, kFgocHeaderBytes)) break;
            if (!resp_body.empty() && !fgoc_write_exact(hp, resp_body.data(), resp_body.size())) break;
            if (do_shutdown) {
                FlushFileBuffers(hp);
                SetEvent(stop_ev);
                break;
            }
        }
        DisconnectNamedPipe(hp);
        CloseHandle(hp);
        {
            std::lock_guard<std::mutex> lk(worker_mu);
            --active_workers;
        }
        worker_cv.notify_all();
    };

    for (;;) {
        if (WaitForSingleObject(stop_ev, 0) == WAIT_OBJECT_0) break;
        if (cfg.shutdown_event && WaitForSingleObject(cfg.shutdown_event, 0) == WAIT_OBJECT_0) break;

        HANDLE hp = make_pipe();
        if (hp == INVALID_HANDLE_VALUE) {
            if (err) *err = "创建共享缓存命名管道实例失败";
            break;
        }
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) {
            CloseHandle(hp);
            break;
        }
        bool connected = ConnectNamedPipe(hp, &ov) != FALSE;
        DWORD conn_err = connected ? ERROR_SUCCESS : GetLastError();
        if (!connected) {
            if (conn_err == ERROR_PIPE_CONNECTED) {
                connected = true;
            } else if (conn_err == ERROR_IO_PENDING) {
                HANDLE wait_hs[3] = {ov.hEvent, stop_ev, cfg.shutdown_event};
                const DWORD nwait = cfg.shutdown_event ? 3u : 2u;
                const DWORD w = WaitForMultipleObjects(nwait, wait_hs, FALSE, INFINITE);
                if (w == WAIT_OBJECT_0) {
                    DWORD dummy = 0;
                    connected = GetOverlappedResult(hp, &ov, &dummy, FALSE) != FALSE;
                } else {
                    CancelIoEx(hp, &ov);
                }
            }
        }
        CloseHandle(ov.hEvent);
        if (!connected) {
            CloseHandle(hp);
            if (WaitForSingleObject(stop_ev, 0) == WAIT_OBJECT_0 ||
                (cfg.shutdown_event && WaitForSingleObject(cfg.shutdown_event, 0) == WAIT_OBJECT_0))
                break;
            Sleep(5);
            continue;
        }

        {
            std::unique_lock<std::mutex> lk(worker_mu);
            worker_cv.wait(lk, [&]() { return active_workers < 64u; });
            ++active_workers;
        }
        std::thread([hp, &handle_client]() { handle_client(hp); }).detach();
    }

    {
        std::unique_lock<std::mutex> lk(worker_mu);
        worker_cv.wait(lk, [&]() { return active_workers == 0u; });
    }
    store->save_usage_json();
    CloseHandle(stop_ev);
    return 0;
}

} // namespace gitfs
