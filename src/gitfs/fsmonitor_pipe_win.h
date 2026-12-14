// Shared Windows transport for Git FSMonitor v2 hooks. The mount owns
// token semantics; the hook just forwards Git's request and binary reply.
#pragma once
#include <windows.h>
#include <sddl.h>
#include <fcntl.h>
#include <io.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <functional>
#include <string>
#include <thread>
#include <utility>

namespace fsmonitor {

enum class Host { FastGit, CowGit };

inline std::wstring normalize_fsmonitor_repo_path(const std::wstring &raw) {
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

inline std::wstring pipe_name(const std::wstring &repo_path, Host host) {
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
                  host == Host::FastGit ? L"\\\\.\\pipe\\fastgit-fsm-%016llx%016llx"
                                        : L"\\\\.\\pipe\\cowgit-fsm-%016llx%016llx",
                  static_cast<unsigned long long>(h1),
                  static_cast<unsigned long long>(h2));
    return std::wstring(buf);
}

class PipeServer {
public:
    using Respond = std::function<std::string(const std::string &)>;
    PipeServer(const std::wstring &repo, Host host, Respond respond)
        : pipe_name_(pipe_name(repo, host)), host_(host), respond_(std::move(respond)) {}
    ~PipeServer() { stop(); }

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
        if (host_ == Host::FastGit && ConvertStringSecurityDescriptorToSecurityDescriptorW(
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
                            WaitForSingleObject(ov.hEvent, INFINITE);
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
                std::string resp = respond_(token);
                // Keep FastGit's wire format. Require a complete frame for CowGit:
                // a worker exiting mid-reply must not look like a shorter path list.
                if (host_ == Host::CowGit) resp.push_back('\0');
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
                                WaitForSingleObject(ov.hEvent, INFINITE);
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
                        WaitForSingleObject(ov.hEvent, INFINITE);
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

    std::wstring pipe_name_;
    Host host_;
    Respond respond_;
    HANDLE stop_event_ = nullptr;
    std::thread worker_;
    std::atomic<bool> running_{false};
};

inline int hook(Host host, const std::string &token) {
    if (token.empty() || token.size() > 4092) return 1;
    DWORD cap = GetCurrentDirectoryW(0, nullptr);
    if (cap == 0) return 1;
    std::wstring cwd(cap, L'\0');
    const DWORD n = GetCurrentDirectoryW(cap, cwd.data());
    if (n == 0 || n >= cap) return 1;
    cwd.resize(n);

    const std::wstring pipe_name = fsmonitor::pipe_name(cwd, host);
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
    if (host == Host::CowGit) {
        if (resp.size() < 3 || resp.back() != '\0' || resp[resp.size() - 2] != '\0') return 1;
        resp.pop_back();
    }
    _setmode(_fileno(stdout), _O_BINARY);
    if (fwrite(resp.data(), 1, resp.size(), stdout) != resp.size()) return 1;
    return fflush(stdout) == 0 ? 0 : 1;
}

} // namespace fsmonitor
