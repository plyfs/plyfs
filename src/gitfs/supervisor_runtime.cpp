// SL-4.36：独立监督者进程 G（SupervisorServer）运行时实现。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "supervisor_runtime.h"
#include "deployment_init.h"
#include "host_exit.h"
#include "lifecycle.h"
#include "supervised_lifecycle.h"
#include <windows.h>
#include <knownfolders.h>
#include <shlobj.h>
#include <algorithm>
#include <chrono>
#include <cwctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif

namespace gitfs {
namespace {

namespace fs = std::filesystem;

struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE h = nullptr) : value(h == INVALID_HANDLE_VALUE ? nullptr : h) {}
    ~Handle() { reset(); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    Handle(Handle &&other) noexcept : value(std::exchange(other.value, nullptr)) {}
    Handle &operator=(Handle &&other) noexcept {
        if (this != &other) {
            reset();
            value = std::exchange(other.value, nullptr);
        }
        return *this;
    }
    void reset(HANDLE h = nullptr) {
        HANDLE old = std::exchange(value, h == INVALID_HANDLE_VALUE ? nullptr : h);
        if (old) CloseHandle(old);
    }
};

template <size_t N>
void copy_ascii_fit(char (&dst)[N], const std::string &src) {
    std::memset(dst, '\0', N);
    const size_t n = std::min(src.size(), N - 1);
    if (n) std::memcpy(dst, src.data(), n);
}

template <size_t N>
void copy_wide_fit(wchar_t (&dst)[N], const std::wstring &src) {
    std::wmemset(dst, L'\0', N);
    const size_t n = std::min(src.size(), N - 1);
    if (n) std::wmemcpy(dst, src.data(), n);
}

std::string sanitize_ascii(const char *buf, size_t max_len) {
    if (!buf) return {};
    size_t len = 0;
    while (len < max_len && buf[len] != '\0') ++len;
    return std::string(buf, len);
}

std::wstring sanitize_wide(const wchar_t *buf, size_t max_len) {
    if (!buf) return {};
    size_t len = 0;
    while (len < max_len && buf[len] != L'\0') ++len;
    return std::wstring(buf, len);
}

bool same_ordinal_ci(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}

bool same_normalized_path(const std::wstring &a, const std::wstring &b) {
    if (a.empty() || b.empty()) return false;
    auto na = fs::path(a).lexically_normal().make_preferred().native();
    auto nb = fs::path(b).lexically_normal().make_preferred().native();
    while (na.size() > 3 && (na.back() == L'\\' || na.back() == L'/')) na.pop_back();
    while (nb.size() > 3 && (nb.back() == L'\\' || nb.back() == L'/')) nb.pop_back();
    return same_ordinal_ci(na, nb);
}

std::wstring normalize_path_key(const std::wstring &p) {
    if (p.empty()) return {};
    std::wstring n = fs::path(p).lexically_normal().make_preferred().native();
    while (n.size() > 3 && (n.back() == L'\\' || n.back() == L'/')) n.pop_back();
    return n;
}

bool paths_overlap(const std::wstring &a, const std::wstring &b) {
    const std::wstring na = normalize_path_key(a);
    const std::wstring nb = normalize_path_key(b);
    if (na.empty() || nb.empty()) return false;
    if (same_ordinal_ci(na, nb)) return true;
    auto is_ancestor = [](const std::wstring &parent, const std::wstring &child) -> bool {
        if (parent.size() >= child.size()) return false;
        if (CompareStringOrdinal(child.c_str(), static_cast<int>(parent.size()),
                                 parent.c_str(), static_cast<int>(parent.size()), TRUE) != CSTR_EQUAL) {
            return false;
        }
        return parent.back() == L'\\' || child[parent.size()] == L'\\';
    };
    return is_ancestor(na, nb) || is_ancestor(nb, na);
}

std::wstring compute_slot_id(const std::wstring &canonical_path) {
    std::wstring lower = normalize_path_key(canonical_path);
    for (wchar_t &ch : lower) {
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    uint64_t h = 14695981039346656037ULL;
    for (wchar_t ch : lower) {
        const uint16_t u = static_cast<uint16_t>(ch);
        h ^= static_cast<uint8_t>(u & 0xFFu);
        h *= 1099511628211ULL;
        h ^= static_cast<uint8_t>((u >> 8) & 0xFFu);
        h *= 1099511628211ULL;
    }
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out(16, L'0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<size_t>(i)] = kHex[h & 0xFu];
        h >>= 4;
    }
    return out;
}

bool is_valid_slot_id(const std::wstring &s) {
    if (s.size() != 16) return false;
    for (wchar_t c : s) {
        const bool ok = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f');
        if (!ok) return false;
    }
    return true;
}

std::string runtime_wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring runtime_utf8_to_wide(const std::string &u) {
    if (u.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, u.data(), static_cast<int>(u.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, u.data(), static_cast<int>(u.size()), out.data(), n);
    return out;
}

bool existing_node_has_reparse(const fs::path &p) {
    std::wstring s = p.lexically_normal().make_preferred().native();
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    if (s.empty()) return false;
    const DWORD attr = GetFileAttributesW(s.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return false;
    return (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::wstring quote_arg(const std::wstring &s) {
    return L"\"" + s + L"\"";
}

std::wstring current_executable_path() {
    std::wstring buf(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    if (!n || n >= buf.size()) return {};
    buf.resize(n);
    return buf;
}

std::wstring default_runtime_dir() {
    wchar_t tmp[MAX_PATH + 1]{};
    const DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (n && n <= MAX_PATH) {
        return (fs::path(std::wstring(tmp, n)) /
                (L"FastGitSupervisor-" + std::to_wstring(GetCurrentProcessId())))
            .make_preferred()
            .native();
    }
    return {};
}

bool query_pid_creation(HANDLE proc, uint32_t &pid, uint64_t &creation) {
    pid = GetProcessId(proc);
    if (!pid) return false;
    FILETIME c{}, x{}, k{}, u{};
    if (!GetProcessTimes(proc, &c, &x, &k, &u)) return false;
    creation = (static_cast<uint64_t>(c.dwHighDateTime) << 32) | c.dwLowDateTime;
    return creation != 0;
}

std::string json_unescape(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            const char c = s[++i];
            if (c == '\\') out.push_back('\\');
            else if (c == '"') out.push_back('"');
            else if (c == 'n') out.push_back('\n');
            else if (c == 'r') out.push_back('\r');
            else if (c == 't') out.push_back('\t');
            else out.push_back(c);
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::string json_get_string(const std::string &json, const std::string &key) {
    const std::string pat = "\"" + key + "\": \"";
    auto pos = json.find(pat);
    if (pos == std::string::npos) return {};
    pos += pat.size();
    std::string raw;
    while (pos < json.size()) {
        if (json[pos] == '\\' && pos + 1 < json.size()) {
            raw.push_back(json[pos++]);
            raw.push_back(json[pos++]);
            continue;
        }
        if (json[pos] == '"') break;
        raw.push_back(json[pos++]);
    }
    return json_unescape(raw);
}

uint64_t json_get_u64(const std::string &json, const std::string &key) {
    const std::string pat = "\"" + key + "\": ";
    auto pos = json.find(pat);
    if (pos == std::string::npos) return 0;
    pos += pat.size();
    return std::strtoull(json.c_str() + pos, nullptr, 10);
}

bool read_file_bytes(const fs::path &p, std::string *out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    *out = std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

bool overlapped_connect(HANDLE pipe, HANDLE shutdown_ev, DWORD timeout_ms, bool *shutting_down) {
    *shutting_down = false;
    Handle io_ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!io_ev.value) return false;
    OVERLAPPED ov{};
    ov.hEvent = io_ev.value;
    if (ConnectNamedPipe(pipe, &ov)) return true;
    const DWORD gle = GetLastError();
    if (gle == ERROR_PIPE_CONNECTED) return true;
    if (gle != ERROR_IO_PENDING) return false;

    if (shutdown_ev) {
        HANDLE waits[2] = {io_ev.value, shutdown_ev};
        const DWORD w = WaitForMultipleObjects(2, waits, FALSE, timeout_ms);
        if (w == WAIT_OBJECT_0 + 1) {
            *shutting_down = true;
            CancelIoEx(pipe, &ov);
            DWORD dummy = 0;
            GetOverlappedResult(pipe, &ov, &dummy, TRUE);
            return false;
        }
        if (w != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &ov);
            DWORD dummy = 0;
            GetOverlappedResult(pipe, &ov, &dummy, TRUE);
            return false;
        }
    } else {
        const DWORD w = WaitForSingleObject(io_ev.value, timeout_ms);
        if (w != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &ov);
            DWORD dummy = 0;
            GetOverlappedResult(pipe, &ov, &dummy, TRUE);
            return false;
        }
    }
    DWORD dummy = 0;
    return GetOverlappedResult(pipe, &ov, &dummy, FALSE) != FALSE;
}

bool overlapped_io(HANDLE pipe, bool write, void *buf, DWORD size, DWORD timeout_ms, HANDLE cancel_ev = nullptr) {
    Handle io_ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!io_ev.value) return false;
    OVERLAPPED ov{};
    ov.hEvent = io_ev.value;
    DWORD n = 0;
    const BOOL done = write ? WriteFile(pipe, buf, size, &n, &ov) : ReadFile(pipe, buf, size, &n, &ov);
    if (!done) {
        const DWORD gle = GetLastError();
        if (gle != ERROR_IO_PENDING) return false;
        if (cancel_ev) {
            HANDLE waits[2] = {io_ev.value, cancel_ev};
            if (WaitForMultipleObjects(2, waits, FALSE, timeout_ms) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                GetOverlappedResult(pipe, &ov, &n, TRUE);
                return false;
            }
        } else if (WaitForSingleObject(io_ev.value, timeout_ms) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &ov);
            GetOverlappedResult(pipe, &ov, &n, TRUE);
            return false;
        }
        if (!GetOverlappedResult(pipe, &ov, &n, FALSE)) return false;
    }
    return n == size;
}

bool write_slot_meta(const fs::path &meta_path, const std::wstring &work_tree, const std::wstring &data_dir) {
    std::ofstream out(meta_path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << "work_tree=" << runtime_wide_to_utf8(work_tree) << "\n";
    out << "data_dir=" << runtime_wide_to_utf8(data_dir) << "\n";
    out.flush();
    return static_cast<bool>(out);
}

void read_slot_meta(const fs::path &meta_path, std::wstring *work_tree, std::wstring *data_dir) {
    std::string raw;
    if (!read_file_bytes(meta_path, &raw)) return;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        if (nl == std::string::npos) nl = raw.size();
        std::string line = raw.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("work_tree=", 0) == 0 && work_tree) {
            *work_tree = runtime_utf8_to_wide(line.substr(10));
        } else if (line.rfind("data_dir=", 0) == 0 && data_dir) {
            *data_dir = runtime_utf8_to_wide(line.substr(9));
        }
        pos = nl + 1;
    }
}

struct CustodySlotRunner {
    std::unique_ptr<jobs::CustodyReceiver> custody_receiver;
    Handle custody_ready_ev;
    Handle custody_start_ev;
    Handle custody_cancel_ev;
    Handle custody_thread_self;
    std::string custody_thread_err;
    std::thread custody_thread;

    ~CustodySlotRunner() {
        stop_and_wait();
    }

    void stop_and_wait() noexcept {
        if (custody_cancel_ev.value) SetEvent(custody_cancel_ev.value);
        if (custody_start_ev.value) SetEvent(custody_start_ev.value);
        if (custody_thread.joinable()) {
            try {
                custody_thread.join();
            } catch (...) {
            }
        }
        custody_thread_self.reset();
        custody_cancel_ev.reset();
        custody_start_ev.reset();
        custody_ready_ev.reset();
    }

    bool start_thread(const std::wstring &custody_pipe_name, std::string *err) {
        stop_and_wait();
        custody_receiver.reset();
        custody_thread_err.clear();
        custody_ready_ev.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        custody_start_ev.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        custody_cancel_ev.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!custody_ready_ev.value || !custody_start_ev.value || !custody_cancel_ev.value) {
            if (err) *err = "创建 custody 线程同步事件失败";
            return false;
        }

        custody_thread = std::thread([this, custody_pipe_name] {
            HANDLE pt = nullptr;
            if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &pt,
                                 THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) {
                custody_thread_err = "DuplicateHandle(custody thread) failed err=" + std::to_string(GetLastError());
                SetEvent(custody_ready_ev.value);
                return;
            }
            custody_thread_self.reset(pt);
            custody_receiver = std::make_unique<jobs::CustodyReceiver>();
            SetEvent(custody_ready_ev.value);

            HANDLE start_waits[2] = {custody_start_ev.value, custody_cancel_ev.value};
            const DWORD sw = WaitForMultipleObjects(2, start_waits, FALSE, 30000);
            if (sw != WAIT_OBJECT_0) {
                return;
            }

            HANDLE raw_ctrl = INVALID_HANDLE_VALUE;
            const ULONGLONG deadline = GetTickCount64() + 15000;
            while (WaitForSingleObject(custody_cancel_ev.value, 0) == WAIT_TIMEOUT) {
                raw_ctrl = CreateFileW(custody_pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                       OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
                if (raw_ctrl != INVALID_HANDLE_VALUE) break;
                const DWORD gle = GetLastError();
                if (GetTickCount64() >= deadline) {
                    custody_thread_err = "custody ctrl pipe connect timeout err=" + std::to_string(gle);
                    return;
                }
                if (gle == ERROR_PIPE_BUSY) WaitNamedPipeW(custody_pipe_name.c_str(), 50);
                else Sleep(15);
            }
            if (raw_ctrl == INVALID_HANDLE_VALUE) return;
            Handle ctrl(raw_ctrl);

            for (;;) {
                jobs::CustodyControlFrame req{};
                if (!overlapped_io(ctrl.value, false, &req, sizeof(req), 60000, custody_cancel_ev.value)) {
                    break;
                }
                jobs::CustodyControlFrame resp{};
                resp.op = req.op;
                if (req.op == jobs::CustodyControlOp::Hello) {
                    resp.code = 0;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::Adopt) {
                    const auto r = custody_receiver->adopt(ctrl.value, req.delivery, resp.ack);
                    resp.code = static_cast<uint32_t>(r.code);
                    resp.error = r.error;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::VerifyProof) {
                    const auto r = custody_receiver->verify_proof(ctrl.value, req.proof_delivery, resp.proof_ack);
                    resp.code = static_cast<uint32_t>(r.code);
                    resp.error = r.error;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::ReleaseProof) {
                    const auto r = custody_receiver->release_proof(ctrl.value, resp.proof_release);
                    resp.code = static_cast<uint32_t>(r.code);
                    resp.error = r.error;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::ReleaseCustody) {
                    const auto r = custody_receiver->release(ctrl.value, req.seal, resp.released);
                    resp.code = static_cast<uint32_t>(r.code);
                    resp.error = r.error;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::Shutdown) {
                    resp.code = 0;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                    break;
                } else {
                    break;
                }
            }
        });

        if (WaitForSingleObject(custody_ready_ev.value, 10000) != WAIT_OBJECT_0 || !custody_thread_self.value) {
            stop_and_wait();
            if (err) {
                *err = custody_thread_err.empty() ? "等待 custody 线程就绪超时" : custody_thread_err;
            }
            return false;
        }
        return true;
    }
};

void write_reply_and_disconnect(HANDLE pipe, SupervisorResponse resp) {
    resp.magic = kSupervisorWireMagic;
    resp.version = kSupervisorWireVersion;
    overlapped_io(pipe, true, &resp, sizeof(resp), 5000);
    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
}

void fill_resp_from_snap(SupervisorResponse &resp, const GateSnapshot &snap, const GateResult &gr,
                         const std::string &detail_override = {}) {
    resp.gate_code = static_cast<uint32_t>(gr.code);
    resp.win32_error = gr.win32_error;
    resp.state = static_cast<uint32_t>(snap.state);
    resp.active_action = static_cast<uint32_t>(snap.active_action);
    resp.epoch = snap.epoch;
    resp.seq = snap.seq;
    resp.blocked = snap.blocked ? 1u : 0u;
    resp.mounted = snap.mounted ? 1u : 0u;
    resp.completed = snap.completed ? 1u : 0u;
    copy_ascii_fit(resp.active_request_id, snap.active_request_id);
    copy_ascii_fit(resp.detail, detail_override.empty() ? gr.detail : detail_override);
}

bool valid_request_id_ascii(const std::string &id) {
    if (id.empty() || id.size() > 64) return false;
    for (unsigned char c : id) {
        if (c < 0x21 || c > 0x7e) return false;
    }
    return true;
}

class ScopedLayoutEnv {
public:
    explicit ScopedLayoutEnv(uint32_t layout_flag) : active_(layout_flag != 0) {
        if (!active_) return;
        wchar_t buf[64] = {};
        SetLastError(ERROR_SUCCESS);
        const DWORD n = GetEnvironmentVariableW(L"FASTGIT_LAYOUT", buf, 64);
        if (n > 0 && n < 64) {
            had_prev_ = true;
            prev_value_.assign(buf, n);
        } else if (n >= 64) {
            std::wstring large(n + 1, L'\0');
            const DWORD n2 = GetEnvironmentVariableW(L"FASTGIT_LAYOUT", large.data(), n + 1);
            if (n2 > 0 && n2 <= n) {
                had_prev_ = true;
                prev_value_.assign(large.data(), n2);
            }
        } else if (GetLastError() != ERROR_ENVVAR_NOT_FOUND) {
            had_prev_ = true;
            prev_value_.clear();
        }
        const wchar_t *next_val = nullptr;
        if (layout_flag == kSupervisorFlagLayoutW) next_val = L"w";
        else if (layout_flag == kSupervisorFlagLayoutX) next_val = L"x";
        else if (layout_flag == kSupervisorFlagLayoutZ) next_val = L"z";
        if (next_val) SetEnvironmentVariableW(L"FASTGIT_LAYOUT", next_val);
    }

    ~ScopedLayoutEnv() {
        if (!active_) return;
        SetEnvironmentVariableW(L"FASTGIT_LAYOUT", had_prev_ ? prev_value_.c_str() : nullptr);
    }

    ScopedLayoutEnv(const ScopedLayoutEnv &) = delete;
    ScopedLayoutEnv &operator=(const ScopedLayoutEnv &) = delete;

private:
    bool active_ = false;
    bool had_prev_ = false;
    std::wstring prev_value_;
};

class ScopedFrontendEnv {
public:
    explicit ScopedFrontendEnv(uint32_t frontend_flag) : active_(frontend_flag != 0) {
        if (!active_) return;
        wchar_t buf[64] = {};
        SetLastError(ERROR_SUCCESS);
        const DWORD n = GetEnvironmentVariableW(L"FASTGIT_FRONTEND", buf, 64);
        if (n > 0 && n < 64) {
            had_prev_ = true;
            prev_value_.assign(buf, n);
        } else if (n >= 64) {
            std::wstring large(n + 1, L'\0');
            const DWORD n2 = GetEnvironmentVariableW(L"FASTGIT_FRONTEND", large.data(), n + 1);
            if (n2 > 0 && n2 <= n) {
                had_prev_ = true;
                prev_value_.assign(large.data(), n2);
            }
        } else if (GetLastError() != ERROR_ENVVAR_NOT_FOUND) {
            had_prev_ = true;
            prev_value_.clear();
        }
        const wchar_t *next_val = nullptr;
        if (frontend_flag == kSupervisorFlagFrontendProjFs) next_val = L"projfs";
        else if (frontend_flag == kSupervisorFlagFrontendDokan) next_val = L"dokan";
        else if (frontend_flag == kSupervisorFlagFrontendWinFsp) next_val = L"winfsp";
        if (next_val) SetEnvironmentVariableW(L"FASTGIT_FRONTEND", next_val);
    }

    ~ScopedFrontendEnv() {
        if (!active_) return;
        SetEnvironmentVariableW(L"FASTGIT_FRONTEND", had_prev_ ? prev_value_.c_str() : nullptr);
    }

    ScopedFrontendEnv(const ScopedFrontendEnv &) = delete;
    ScopedFrontendEnv &operator=(const ScopedFrontendEnv &) = delete;

private:
    bool active_ = false;
    bool had_prev_ = false;
    std::wstring prev_value_;
};

class ScopedFsmonitorCliEnv {
public:
    explicit ScopedFsmonitorCliEnv(const std::wstring &host_exe) {
        if (host_exe.empty()) return;
        const size_t sl = host_exe.find_last_of(L"\\/");
        const wchar_t *base = (sl == std::wstring::npos) ? host_exe.c_str() : (host_exe.c_str() + sl + 1);
        if (CompareStringOrdinal(base, -1, L"dwarfs-union.exe", -1, TRUE) != CSTR_EQUAL &&
            CompareStringOrdinal(base, -1, L"fastgit.exe", -1, TRUE) != CSTR_EQUAL) {
            return;
        }
        wchar_t probe[4]{};
        SetLastError(ERROR_SUCCESS);
        if (GetEnvironmentVariableW(L"FASTGIT_FSMONITOR_CLI", probe, 4) == 0 &&
            GetLastError() == ERROR_ENVVAR_NOT_FOUND) {
            if (SetEnvironmentVariableW(L"FASTGIT_FSMONITOR_CLI", host_exe.c_str())) {
                active_ = true;
            }
        }
    }

    ~ScopedFsmonitorCliEnv() {
        if (!active_) return;
        SetEnvironmentVariableW(L"FASTGIT_FSMONITOR_CLI", nullptr);
    }

    ScopedFsmonitorCliEnv(const ScopedFsmonitorCliEnv &) = delete;
    ScopedFsmonitorCliEnv &operator=(const ScopedFsmonitorCliEnv &) = delete;

private:
    bool active_ = false;
};

} // namespace

struct SupervisorServer::Impl {
    bool use_production = false;
    GateNamespace ns;
    SupervisorConfig cfg;
    std::unique_ptr<LifecycleGate> gate;
    GateSnapshot last_snap{};
    std::string last_op_error;

    // 活挂载状态（由 G 在同进程持有 H 原句柄与 CustodyReceiver）
    bool mounted = false;
    bool mounted_no_barrier = false;
    uint64_t mounted_epoch = 0;
    std::string mounted_request_id;
    std::wstring mounted_repo;
    std::wstring mounted_cli_data_dir;
    CoordinationEndpoint mounted_endpoint;
    uint32_t host_pid = 0;
    uint64_t host_creation = 0;
    Handle host_proc;

    // 本代 Custody 控制线程上下文
    std::unique_ptr<jobs::CustodyReceiver> custody_receiver;
    Handle custody_ready_ev;
    Handle custody_start_ev;
    Handle custody_cancel_ev;
    Handle custody_thread_self;
    std::string custody_thread_err;
    std::thread custody_thread;

    // 多槽并发注册表（FG-N5.1，仅 max_slots > 1 时启用）
    struct SlotEntry {
        std::wstring slot_id;
        std::wstring work_tree;
        std::wstring data_dir;
        std::wstring meta_path;
        GateNamespace slot_ns;
        std::unique_ptr<LifecycleGate> gate;
        GateSnapshot last_snap{};
        std::string last_op_error;

        bool mounted = false;
        bool mounted_no_barrier = false;
        uint64_t mounted_epoch = 0;
        std::string mounted_request_id;
        std::wstring mounted_repo;
        std::wstring mounted_cli_data_dir;
        CoordinationEndpoint mounted_endpoint;
        uint32_t host_pid = 0;
        uint64_t host_creation = 0;
        Handle host_proc;

        CustodySlotRunner custody;
        bool busy = false;
        std::thread op_thread;

        ~SlotEntry() {
            if (op_thread.joinable()) {
                try {
                    op_thread.join();
                } catch (...) {
                }
            }
            custody.stop_and_wait();
        }

        void fill_mounted_fields(SupervisorResponse &resp) const {
            if (!mounted) return;
            resp.mounted = 1u;
            resp.host_pid = host_pid;
            resp.host_creation = host_creation;
            copy_wide_fit(resp.mounted_repo, mounted_repo);
            copy_wide_fit(resp.endpoint_pipe, mounted_endpoint.pipe);
            copy_ascii_fit(resp.endpoint_repo, mounted_endpoint.repository);
            copy_ascii_fit(resp.endpoint_gen, mounted_endpoint.generation);
            copy_ascii_fit(resp.endpoint_cgen, mounted_endpoint.content_generation);
        }

        bool reopen_gate(std::string *err) {
            if (gate) {
                last_snap = gate->query();
                gate.reset();
            }
            const GateResult r = LifecycleGate::open_testing(slot_ns, gate);
            if (!r || !gate) {
                last_snap.blocked = (r.code == GateCode::Blocked);
                last_snap.last_code = r.code;
                last_snap.last_win32 = r.win32_error;
                if (err) *err = "slot reopen_gate failed: " + r.detail;
                return false;
            }
            last_snap = gate->query();
            return true;
        }
    };

    std::wstring slots_root;
    std::wstring base_mutex_prefix;
    std::wstring base_done_prefix;
    std::mutex registry_mutex_;
    std::mutex env_mutex_;
    std::vector<std::shared_ptr<SlotEntry>> slots_;
    std::unordered_map<std::wstring, std::shared_ptr<SlotEntry>> slot_by_id_;

    bool is_multi_slot() const noexcept { return cfg.max_slots > 1; }

    void join_all_slot_threads() noexcept {
        std::vector<std::shared_ptr<SlotEntry>> copy;
        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            copy = slots_;
        }
        for (auto &s : copy) {
            if (s && s->op_thread.joinable()) {
                try {
                    s->op_thread.join();
                } catch (...) {
                }
            }
            if (s) s->custody.stop_and_wait();
        }
    }

    ~Impl() {
        join_all_slot_threads();
        stop_custody_and_wait();
    }

    GateSnapshot current_snap() const {
        if (gate) return gate->query();
        return last_snap;
    }

    bool reopen_gate(std::string *err) {
        if (gate) {
            last_snap = gate->query();
            gate.reset();
        }
        const GateResult r = use_production
            ? LifecycleGate::open_production(gate)
            : LifecycleGate::open_testing(ns, gate);
        if (!r || !gate) {
            last_snap.blocked = (r.code == GateCode::Blocked);
            last_snap.last_code = r.code;
            last_snap.last_win32 = r.win32_error;
            if (err) *err = "reopen_gate failed: " + r.detail;
            return false;
        }
        last_snap = gate->query();
        return true;
    }

    void fill_mounted_fields(SupervisorResponse &resp) const {
        if (!mounted) return;
        resp.mounted = 1u;
        resp.host_pid = host_pid;
        resp.host_creation = host_creation;
        copy_wide_fit(resp.mounted_repo, mounted_repo);
        copy_wide_fit(resp.endpoint_pipe, mounted_endpoint.pipe);
        copy_ascii_fit(resp.endpoint_repo, mounted_endpoint.repository);
        copy_ascii_fit(resp.endpoint_gen, mounted_endpoint.generation);
        copy_ascii_fit(resp.endpoint_cgen, mounted_endpoint.content_generation);
    }

    void stop_custody_and_wait() noexcept {
        if (custody_cancel_ev.value) SetEvent(custody_cancel_ev.value);
        if (custody_start_ev.value) SetEvent(custody_start_ev.value);
        if (custody_thread.joinable()) {
            try {
                custody_thread.join();
            } catch (...) {
            }
        }
        custody_thread_self.reset();
        custody_cancel_ev.reset();
        custody_start_ev.reset();
        custody_ready_ev.reset();
    }

    bool start_custody_thread(const std::wstring &custody_pipe_name, std::string *err) {
        stop_custody_and_wait();
        custody_receiver.reset();
        custody_thread_err.clear();
        custody_ready_ev.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        custody_start_ev.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        custody_cancel_ev.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!custody_ready_ev.value || !custody_start_ev.value || !custody_cancel_ev.value) {
            if (err) *err = "创建 custody 线程同步事件失败";
            return false;
        }

        custody_thread = std::thread([this, custody_pipe_name] {
            HANDLE pt = nullptr;
            if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &pt,
                                 THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) {
                custody_thread_err = "DuplicateHandle(custody thread) failed err=" + std::to_string(GetLastError());
                SetEvent(custody_ready_ev.value);
                return;
            }
            custody_thread_self.reset(pt);
            custody_receiver = std::make_unique<jobs::CustodyReceiver>();
            SetEvent(custody_ready_ev.value);

            HANDLE start_waits[2] = {custody_start_ev.value, custody_cancel_ev.value};
            const DWORD sw = WaitForMultipleObjects(2, start_waits, FALSE, 30000);
            if (sw != WAIT_OBJECT_0) {
                return;
            }

            HANDLE raw_ctrl = INVALID_HANDLE_VALUE;
            const ULONGLONG deadline = GetTickCount64() + 15000;
            while (WaitForSingleObject(custody_cancel_ev.value, 0) == WAIT_TIMEOUT) {
                raw_ctrl = CreateFileW(custody_pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                       OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
                if (raw_ctrl != INVALID_HANDLE_VALUE) break;
                const DWORD gle = GetLastError();
                if (GetTickCount64() >= deadline) {
                    custody_thread_err = "custody ctrl pipe connect timeout err=" + std::to_string(gle);
                    return;
                }
                if (gle == ERROR_PIPE_BUSY) WaitNamedPipeW(custody_pipe_name.c_str(), 50);
                else Sleep(15);
            }
            if (raw_ctrl == INVALID_HANDLE_VALUE) return;
            Handle ctrl(raw_ctrl);

            for (;;) {
                jobs::CustodyControlFrame req{};
                if (!overlapped_io(ctrl.value, false, &req, sizeof(req), 60000, custody_cancel_ev.value)) {
                    break;
                }
                jobs::CustodyControlFrame resp{};
                resp.op = req.op;
                if (req.op == jobs::CustodyControlOp::Hello) {
                    resp.code = 0;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::Adopt) {
                    const auto r = custody_receiver->adopt(ctrl.value, req.delivery, resp.ack);
                    resp.code = static_cast<uint32_t>(r.code);
                    resp.error = r.error;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::VerifyProof) {
                    const auto r = custody_receiver->verify_proof(ctrl.value, req.proof_delivery, resp.proof_ack);
                    resp.code = static_cast<uint32_t>(r.code);
                    resp.error = r.error;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::ReleaseProof) {
                    const auto r = custody_receiver->release_proof(ctrl.value, resp.proof_release);
                    resp.code = static_cast<uint32_t>(r.code);
                    resp.error = r.error;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::ReleaseCustody) {
                    const auto r = custody_receiver->release(ctrl.value, req.seal, resp.released);
                    resp.code = static_cast<uint32_t>(r.code);
                    resp.error = r.error;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                } else if (req.op == jobs::CustodyControlOp::Shutdown) {
                    resp.code = 0;
                    overlapped_io(ctrl.value, true, &resp, sizeof(resp), 10000, custody_cancel_ev.value);
                    break;
                } else {
                    break;
                }
            }
        });

        if (WaitForSingleObject(custody_ready_ev.value, 10000) != WAIT_OBJECT_0 || !custody_thread_self.value) {
            stop_custody_and_wait();
            if (err) {
                *err = custody_thread_err.empty() ? "等待 custody 线程就绪超时" : custody_thread_err;
            }
            return false;
        }
        return true;
    }

    bool init_multi_slot_registry(std::string *err) {
        if (slots_root.empty()) {
            if (err) *err = "multi-slot slots_root is empty";
            return false;
        }
        const fs::path sroot(slots_root);
        if (existing_node_has_reparse(sroot.parent_path()) || existing_node_has_reparse(sroot)) {
            if (err) *err = "reparse point detected on slots_root chain";
            return false;
        }
        std::error_code ec;
        if (!fs::exists(sroot, ec) && !fs::create_directories(sroot, ec)) {
            if (err) *err = "create_directories(slots_root) failed: " + ec.message();
            return false;
        }
        if (existing_node_has_reparse(sroot)) {
            if (err) *err = "reparse point detected on slots_root after create";
            return false;
        }

        std::vector<fs::path> dirs;
        for (fs::directory_iterator it(sroot, ec), end; !ec && it != end; it.increment(ec)) {
            if (!it->is_directory(ec)) continue;
            const std::wstring name = it->path().filename().native();
            if (is_valid_slot_id(name)) {
                dirs.push_back(it->path());
            }
        }
        std::sort(dirs.begin(), dirs.end(), [](const fs::path &a, const fs::path &b) {
            return a.filename().native() < b.filename().native();
        });

        for (const auto &d : dirs) {
            if (existing_node_has_reparse(d)) continue;
            const fs::path lpath = d / L"ledger";
            if (!fs::exists(lpath, ec)) continue;
            auto slot = std::make_shared<SlotEntry>();
            slot->slot_id = d.filename().native();
            slot->meta_path = (d / L"slot.meta").native();
            read_slot_meta(slot->meta_path, &slot->work_tree, &slot->data_dir);
            slot->slot_ns.mutex_name = base_mutex_prefix + L".slot." + slot->slot_id;
            slot->slot_ns.ledger_path = lpath.native();
            slot->slot_ns.completion_event_name =
                base_done_prefix.empty() ? std::wstring() : (base_done_prefix + L".slot." + slot->slot_id);
            slot->slot_ns.mutex_wait_ms = ns.mutex_wait_ms ? ns.mutex_wait_ms : 200u;

            const auto og = LifecycleGate::open_testing(slot->slot_ns, slot->gate);
            if (!og || !slot->gate) {
                GateSnapshot vs{};
                LifecycleGate::verify_ledger_readonly(slot->slot_ns.ledger_path, &vs);
                slot->last_snap = vs;
                slot->last_snap.blocked = true;
                slot->last_snap.last_code = og.code == GateCode::Ok ? GateCode::Blocked : og.code;
                slot->last_snap.last_win32 = og.win32_error;
                slot->last_op_error = !og.detail.empty() ? og.detail : vs.blocked_detail;
            } else {
                slot->last_snap = slot->gate->query();
            }
            slot_by_id_[slot->slot_id] = slot;
            slots_.push_back(std::move(slot));
        }
        return true;
    }

    GateResult check_cross_slot_overlap_locked(const std::wstring &sid, const std::wstring &work_tree,
                                             const std::wstring &data_dir,
                                             const std::wstring &secondary_data_dir) const {
        for (const auto &other : slots_) {
            if (!other || other->slot_id == sid) continue;
            if (!other->mounted && !other->busy) continue;
            auto conflicts_with_other = [&](const std::wstring &p) -> bool {
                if (p.empty()) return false;
                return paths_overlap(p, other->work_tree) ||
                       paths_overlap(p, other->data_dir) ||
                       paths_overlap(p, other->mounted_cli_data_dir);
            };
            if (conflicts_with_other(work_tree) ||
                conflicts_with_other(data_dir) ||
                conflicts_with_other(secondary_data_dir)) {
                return GateResult{GateCode::Busy, ERROR_BUSY,
                                  "cross-slot workspace or data_dir overlap with active slot " +
                                      runtime_wide_to_utf8(other->slot_id)};
            }
        }
        return GateResult{};
    }

    std::shared_ptr<SlotEntry> find_or_create_slot_locked(const std::wstring &work_tree,
                                                          const std::wstring &data_dir,
                                                          bool create_if_missing,
                                                          GateResult *err_out) {
        const std::wstring norm_wt = normalize_path_key(work_tree);
        const std::wstring sid = compute_slot_id(norm_wt);
        auto it = slot_by_id_.find(sid);
        if (it != slot_by_id_.end()) {
            auto &slot = it->second;
            if (slot->work_tree.empty() && !norm_wt.empty()) {
                slot->work_tree = norm_wt;
                if (!slot->meta_path.empty()) write_slot_meta(slot->meta_path, slot->work_tree, slot->data_dir);
            }
            if (!data_dir.empty() && slot->data_dir.empty()) {
                slot->data_dir = normalize_path_key(data_dir);
                if (!slot->meta_path.empty()) write_slot_meta(slot->meta_path, slot->work_tree, slot->data_dir);
            }
            return slot;
        }
        if (!create_if_missing) {
            return nullptr;
        }
        if (slots_.size() >= cfg.max_slots) {
            if (err_out) {
                *err_out = GateResult{GateCode::Busy, ERROR_BUSY,
                                      "max_slots capacity reached (" + std::to_string(cfg.max_slots) + ")"};
            }
            return nullptr;
        }

        const fs::path sroot(slots_root);
        const fs::path sdir = sroot / sid;
        if (existing_node_has_reparse(sroot) || existing_node_has_reparse(sdir)) {
            if (err_out) *err_out = GateResult{GateCode::Io, ERROR_REPARSE_TAG_MISMATCH, "slot dir has reparse point"};
            return nullptr;
        }
        std::error_code ec;
        if (!fs::exists(sdir, ec) && !fs::create_directories(sdir, ec)) {
            if (err_out) *err_out = GateResult{GateCode::Io, ERROR_CANNOT_MAKE, "create slot dir failed"};
            return nullptr;
        }

        const fs::path ledger_path = sdir / L"ledger";
        if (!fs::exists(ledger_path, ec)) {
            GateResult init_out{};
            const auto ir = LifecycleGate::initialize_ledger_explicit(ledger_path.native(), &init_out);
            if (!ir || !init_out) {
                if (err_out) *err_out = ir ? init_out : ir;
                return nullptr;
            }
        }

        auto slot = std::make_shared<SlotEntry>();
        slot->slot_id = sid;
        slot->work_tree = norm_wt;
        slot->data_dir = normalize_path_key(data_dir);
        slot->meta_path = (sdir / L"slot.meta").native();
        write_slot_meta(slot->meta_path, slot->work_tree, slot->data_dir);
        slot->slot_ns.mutex_name = base_mutex_prefix + L".slot." + sid;
        slot->slot_ns.ledger_path = ledger_path.native();
        slot->slot_ns.completion_event_name =
            base_done_prefix.empty() ? std::wstring() : (base_done_prefix + L".slot." + sid);
        slot->slot_ns.mutex_wait_ms = ns.mutex_wait_ms ? ns.mutex_wait_ms : 200u;

        const auto og = LifecycleGate::open_testing(slot->slot_ns, slot->gate);
        if (!og || !slot->gate) {
            GateSnapshot vs{};
            LifecycleGate::verify_ledger_readonly(slot->slot_ns.ledger_path, &vs);
            slot->last_snap = vs;
            slot->last_snap.blocked = true;
            slot->last_op_error = og.detail;
            if (err_out) *err_out = og;
            slot_by_id_[sid] = slot;
            slots_.push_back(slot);
            return nullptr;
        }
        slot->last_snap = slot->gate->query();
        slot_by_id_[sid] = slot;
        slots_.push_back(slot);
        return slot;
    }

    void handle_multi_query(HANDLE pipe, const SupervisorRequest &req) {
        SupervisorResponse resp{};
        const std::wstring target = sanitize_wide(req.target, 512);
        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            if (!target.empty()) {
                const std::wstring sid = compute_slot_id(target);
                auto it = slot_by_id_.find(sid);
                if (it == slot_by_id_.end()) {
                    resp.accepted = 1u;
                    GateSnapshot empty_snap{};
                    fill_resp_from_snap(resp, empty_snap, GateResult{},
                                        "slot uninitialized id=" + runtime_wide_to_utf8(sid) +
                                            " max=" + std::to_string(cfg.max_slots));
                } else {
                    const auto &s = it->second;
                    resp.accepted = 1u;
                    const GateResult gr = s->last_snap.blocked
                        ? GateResult{GateCode::Blocked, ERROR_INVALID_STATE,
                                     "slot=" + runtime_wide_to_utf8(s->slot_id) +
                                         " blocked=" + (s->last_op_error.empty() ? "1" : s->last_op_error)}
                        : GateResult{GateCode::Ok, 0,
                                     "slot=" + runtime_wide_to_utf8(s->slot_id) +
                                         " busy=" + std::to_string(s->busy ? 1 : 0) +
                                         " max=" + std::to_string(cfg.max_slots)};
                    fill_resp_from_snap(resp, s->last_snap, gr);
                    s->fill_mounted_fields(resp);
                    copy_ascii_fit(resp.last_op_error, s->last_op_error);
                }
            } else {
                uint32_t mounted_cnt = 0;
                uint32_t blocked_cnt = 0;
                uint32_t busy_cnt = 0;
                std::shared_ptr<SlotEntry> single_mounted;
                std::string first_err;
                for (const auto &s : slots_) {
                    if (!s) continue;
                    if (s->mounted) {
                        ++mounted_cnt;
                        if (!single_mounted) single_mounted = s;
                    }
                    if (s->last_snap.blocked) {
                        ++blocked_cnt;
                        if (first_err.empty() && !s->last_op_error.empty()) first_err = s->last_op_error;
                    }
                    if (s->busy) ++busy_cnt;
                }
                resp.accepted = 1u;
                resp.gate_code = static_cast<uint32_t>(GateCode::Ok);
                resp.win32_error = 0;
                resp.mounted = mounted_cnt;
                resp.blocked = blocked_cnt;
                resp.state = mounted_cnt > 0 ? static_cast<uint32_t>(LedgerKind::Mounted)
                                             : (blocked_cnt > 0 ? static_cast<uint32_t>(LedgerKind::Blocked)
                                                                : static_cast<uint32_t>(LedgerKind::Idle));
                if (mounted_cnt == 1 && single_mounted) {
                    single_mounted->fill_mounted_fields(resp);
                    resp.epoch = single_mounted->last_snap.epoch;
                    resp.seq = single_mounted->last_snap.seq;
                    copy_ascii_fit(resp.active_request_id, single_mounted->last_snap.active_request_id);
                }
                copy_ascii_fit(resp.last_op_error, first_err);
                const std::string det = "multi-slot active=" + std::to_string(mounted_cnt) + "/" +
                                        std::to_string(slots_.size()) +
                                        " busy=" + std::to_string(busy_cnt) +
                                        " blocked=" + std::to_string(blocked_cnt) +
                                        " max=" + std::to_string(cfg.max_slots);
                copy_ascii_fit(resp.detail, det);
            }
        }
        // 已完成 resp 装配，已释放锁再发 IPC
        write_reply_and_disconnect(pipe, resp);
    }

    void handle_list_slots(HANDLE pipe, const SupervisorRequest &req) {
        SupervisorResponse resp{};
        const uint32_t idx = req.flags;
        if (!is_multi_slot()) {
            if (idx == 0) {
                resp.accepted = 1u;
                fill_resp_from_snap(resp, current_snap(), GateResult{}, "slot=0/1 max=1");
                fill_mounted_fields(resp);
                copy_ascii_fit(resp.last_op_error, last_op_error);
            } else {
                fill_resp_from_snap(resp, current_snap(),
                                    {GateCode::Unavailable, ERROR_NO_MORE_ITEMS, "end of slots total=1 max=1"});
            }
            write_reply_and_disconnect(pipe, resp);
            return;
        }
        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            if (idx >= slots_.size()) {
                GateSnapshot empty_snap{};
                fill_resp_from_snap(resp, empty_snap,
                                    {GateCode::Unavailable, ERROR_NO_MORE_ITEMS,
                                     "end of slots total=" + std::to_string(slots_.size()) +
                                         " max=" + std::to_string(cfg.max_slots)});
            } else {
                const auto &s = slots_[idx];
                resp.accepted = 1u;
                const std::string det = "slot=" + std::to_string(idx) + "/" + std::to_string(slots_.size()) +
                                        " id=" + runtime_wide_to_utf8(s->slot_id) +
                                        " busy=" + std::to_string(s->busy ? 1 : 0) +
                                        " max=" + std::to_string(cfg.max_slots);
                const GateResult gr = s->last_snap.blocked
                    ? GateResult{GateCode::Blocked, s->last_snap.last_win32, det}
                    : GateResult{GateCode::Ok, 0, det};
                fill_resp_from_snap(resp, s->last_snap, gr);
                if (s->mounted) {
                    s->fill_mounted_fields(resp);
                } else if (!s->work_tree.empty()) {
                    copy_wide_fit(resp.mounted_repo, s->work_tree);
                }
                copy_ascii_fit(resp.last_op_error, s->last_op_error);
            }
        }
        write_reply_and_disconnect(pipe, resp);
    }

    bool handle_multi_shutdown(HANDLE pipe) {
        SupervisorResponse resp{};
        bool reject = false;
        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            uint32_t active = 0;
            uint32_t busy = 0;
            uint32_t blocked = 0;
            std::shared_ptr<SlotEntry> first_mounted;
            for (const auto &s : slots_) {
                if (!s) continue;
                if (s->mounted) {
                    ++active;
                    if (!first_mounted) first_mounted = s;
                }
                if (s->busy) ++busy;
                if (s->last_snap.blocked) ++blocked;
            }
            if (active > 0 || busy > 0) {
                reject = true;
                resp.gate_code = static_cast<uint32_t>(GateCode::Busy);
                resp.win32_error = ERROR_BUSY;
                resp.mounted = active;
                resp.blocked = blocked;
                resp.state = active > 0 ? static_cast<uint32_t>(LedgerKind::Mounted)
                                        : static_cast<uint32_t>(LedgerKind::Pending);
                if (first_mounted) first_mounted->fill_mounted_fields(resp);
                copy_ascii_fit(resp.detail,
                               "cannot shutdown while multi-slot active=" + std::to_string(active) +
                                   " busy=" + std::to_string(busy));
            } else {
                resp.accepted = 1u;
                resp.gate_code = static_cast<uint32_t>(GateCode::Ok);
                resp.blocked = blocked;
                copy_ascii_fit(resp.detail, "multi-slot supervisor shutting down");
            }
        }
        write_reply_and_disconnect(pipe, resp);
        return !reject;
    }

    bool handle_multi_finish_local(HANDLE pipe, HANDLE client_proc, const SupervisorRequest &req) {
        const auto op = static_cast<SupervisorOp>(req.op);
        const std::wstring target = sanitize_wide(req.target, 512);
        const std::wstring secondary = sanitize_wide(req.secondary, 512);
        const std::wstring data_dir = sanitize_wide(req.data_dir, 512);
        std::string req_id = sanitize_ascii(req.request_id, 65);
        if (req_id.empty()) req_id = supervisor_generate_request_id("sup-local");

        const uint32_t lf = req.flags & kSupervisorFlagLayoutMask;
        const bool allow_layout = (op == SupervisorOp::Convert || op == SupervisorOp::Clone);
        if (lf != 0 && (!allow_layout || (lf & (lf - 1u)) != 0)) {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, GateSnapshot{},
                                {GateCode::Protocol, ERROR_INVALID_PARAMETER, "conflicting or invalid layout flags"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        const bool need_sec = (op == SupervisorOp::Relocate || op == SupervisorOp::Clone);
        if (target.empty() || (need_sec && secondary.empty()) || !valid_request_id_ascii(req_id)) {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, GateSnapshot{},
                                {GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid request args"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const std::wstring work_tree = (op == SupervisorOp::Clone) ? secondary : target;
        const std::wstring norm_wt = normalize_path_key(work_tree);
        const std::wstring sid = compute_slot_id(norm_wt);
        const std::wstring eff_sec_data_dir = (op == SupervisorOp::Relocate) ? secondary : std::wstring();

        std::thread stale_thread;
        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            auto it = slot_by_id_.find(sid);
            if (it != slot_by_id_.end() && it->second && !it->second->busy && it->second->op_thread.joinable()) {
                stale_thread = std::move(it->second->op_thread);
            }
        }
        if (stale_thread.joinable()) stale_thread.join();

        SupervisorResponse resp{};
        std::shared_ptr<SlotEntry> slot;
        PhasePermit permit{};
        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            const GateResult ov = check_cross_slot_overlap_locked(sid, norm_wt, data_dir, eff_sec_data_dir);
            if (!ov) {
                fill_resp_from_snap(resp, GateSnapshot{}, ov);
            } else {
                GateResult slot_err{};
                slot = find_or_create_slot_locked(work_tree, data_dir, true, &slot_err);
                if (!slot) {
                    fill_resp_from_snap(resp, GateSnapshot{},
                                        slot_err.code == GateCode::Ok
                                            ? GateResult{GateCode::Unavailable, ERROR_INVALID_STATE, "slot unavailable"}
                                            : slot_err);
                } else if (slot->busy) {
                    fill_resp_from_snap(resp, slot->last_snap,
                                        {GateCode::Busy, ERROR_BUSY, "slot has in-flight operation"});
                    slot->fill_mounted_fields(resp);
                } else if (slot->last_snap.blocked || !slot->gate) {
                    fill_resp_from_snap(resp, slot->last_snap,
                                        {GateCode::Blocked, ERROR_INVALID_STATE, "slot permanently blocked"});
                    copy_ascii_fit(resp.last_op_error, slot->last_op_error);
                } else if (slot->mounted) {
                    fill_resp_from_snap(resp, slot->last_snap,
                                        {GateCode::Busy, ERROR_BUSY, "active mounted host occupies slot"});
                    slot->fill_mounted_fields(resp);
                } else {
                    std::vector<std::wstring> resources{target};
                    if (!secondary.empty()) resources.push_back(secondary);
                    if (!data_dir.empty()) resources.push_back(data_dir);
                    const auto acq = slot->gate->acquire(client_proc, req_id, resources, {}, &permit);
                    if (!acq) {
                        slot->last_snap = slot->gate->query();
                        fill_resp_from_snap(resp, slot->last_snap, acq);
                    } else {
                        const auto acc = slot->gate->accept_handoff(permit, HandoffAction::FinishLocal, true);
                        slot->last_snap = slot->gate->query();
                        if (!acc) {
                            fill_resp_from_snap(resp, slot->last_snap, acc);
                        } else {
                            slot->busy = true;
                            resp.accepted = 1u;
                            fill_resp_from_snap(resp, slot->last_snap, acc);
                        }
                    }
                }
            }
        }

        write_reply_and_disconnect(pipe, resp);
        if (!resp.accepted || !slot) {
            return false;
        }

        const bool clone_full = (req.flags & kSupervisorFlagFull) != 0;
        slot->op_thread = std::thread([this, slot, op, permit, lf, target, secondary, data_dir, clone_full]() {
            struct BusyResetGuard {
                SupervisorServer::Impl *self;
                std::shared_ptr<SlotEntry> s;
                ~BusyResetGuard() {
                    std::lock_guard<std::mutex> lock(self->registry_mutex_);
                    if (s->gate) s->last_snap = s->gate->query();
                    s->busy = false;
                }
            } busy_guard{this, slot};

            RequesterExitInfo ri{};
            const auto obsr = slot->gate->observe_requester_exit(cfg.requester_exit_timeout_ms, &ri);
            if (!obsr || !ri.exited || !ri.exit_code_valid || ri.raw_exit_code != 0) {
                const std::string err_msg = "FinishLocal requester abnormal exit: " + obsr.detail +
                                            " raw_exit=" + std::to_string(ri.raw_exit_code);
                slot->gate->mark_blocked(GateCode::Blocked,
                                         ri.raw_exit_code ? ri.raw_exit_code : obsr.win32_error, err_msg);
                std::lock_guard<std::mutex> lock(registry_mutex_);
                slot->last_op_error = err_msg;
                slot->last_snap = slot->gate->query();
                return;
            }

            SupervisedGateContext ctx{slot->gate.get(), permit, HandoffAction::FinishLocal};
            std::string op_err;
            int op_rc = -1;
            {
                std::lock_guard<std::mutex> elock(env_mutex_);
                ScopedLayoutEnv layout_guard(lf);
                ScopedFsmonitorCliEnv fsm_cli_guard(
                    (op == SupervisorOp::Convert || op == SupervisorOp::Clone) ? cfg.host_executable : std::wstring{});
                if (op == SupervisorOp::Convert) {
                    EnableResult er{};
                    op_rc = fastgit_convert_gated(ctx, target, &er, &op_err, data_dir);
                } else if (op == SupervisorOp::Restore) {
                    op_rc = fastgit_restore_gated(ctx, target, &op_err, data_dir);
                } else if (op == SupervisorOp::Relocate) {
                    op_rc = fastgit_relocate_gated(ctx, target, secondary, &op_err);
                } else if (op == SupervisorOp::Clone) {
                    op_rc = fastgit_clone_gated(ctx, target, secondary, clone_full, &op_err, data_dir);
                }
            }

            if (op_rc != 0) {
                const std::string err_msg = op_err.empty() ? "FinishLocal operation failed" : op_err;
                slot->gate->mark_blocked(GateCode::Blocked, ERROR_GEN_FAILURE, err_msg);
                std::lock_guard<std::mutex> lock(registry_mutex_);
                slot->last_op_error = err_msg;
                slot->last_snap = slot->gate->query();
                return;
            }

            const auto fin = slot->gate->finish_local();
            if (!fin) {
                const std::string err_msg = "finish_local failed: " + fin.detail;
                slot->gate->mark_blocked(GateCode::Blocked,
                                         fin.win32_error ? fin.win32_error : ERROR_INVALID_STATE, err_msg);
                std::lock_guard<std::mutex> lock(registry_mutex_);
                slot->last_op_error = err_msg;
                slot->last_snap = slot->gate->query();
                return;
            }

            std::string reopen_err;
            const bool ro = slot->reopen_gate(&reopen_err);
            std::lock_guard<std::mutex> lock(registry_mutex_);
            if (!ro) {
                slot->last_op_error = reopen_err;
            } else {
                slot->last_op_error.clear();
                if (op == SupervisorOp::Relocate) {
                    slot->data_dir = normalize_path_key(secondary);
                    if (!slot->meta_path.empty()) write_slot_meta(slot->meta_path, slot->work_tree, slot->data_dir);
                }
            }
        });
        return true;
    }

    bool handle_multi_mount(HANDLE pipe, HANDLE client_proc, const SupervisorRequest &req) {
        const std::wstring target = sanitize_wide(req.target, 512);
        const std::wstring data_dir = sanitize_wide(req.data_dir, 512);
        std::string req_id = sanitize_ascii(req.request_id, 65);
        if (req_id.empty()) req_id = supervisor_generate_request_id("sup-mount");
        const uint32_t lf = req.flags & kSupervisorFlagLayoutMask;
        const uint32_t ff = req.flags & kSupervisorFlagFrontendMask;
        if (lf != 0 || (ff != 0 && (ff & (ff - 1u)) != 0)) {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, GateSnapshot{},
                                {GateCode::Protocol, ERROR_INVALID_PARAMETER, "conflicting or invalid mount flags"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        if (target.empty() || !valid_request_id_ascii(req_id)) {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, GateSnapshot{},
                                {GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid mount target"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const std::wstring host_exe = cfg.host_executable.empty() ? current_executable_path() : cfg.host_executable;
        const std::wstring base_rdir = cfg.runtime_dir.empty() ? default_runtime_dir() : cfg.runtime_dir;
        const std::wstring norm_wt = normalize_path_key(target);
        const std::wstring sid = compute_slot_id(norm_wt);
        const fs::path slot_rdir = base_rdir.empty() ? fs::path() : (fs::path(base_rdir) / (L"slot-" + sid));
        std::error_code ec;
        if (host_exe.empty() || slot_rdir.empty() || (!fs::exists(slot_rdir, ec) && !fs::create_directories(slot_rdir, ec))) {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, GateSnapshot{},
                                {GateCode::Unavailable, ERROR_PATH_NOT_FOUND, "host exe or slot runtime dir invalid"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        std::thread stale_thread;
        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            auto it = slot_by_id_.find(sid);
            if (it != slot_by_id_.end() && it->second && !it->second->busy && it->second->op_thread.joinable()) {
                stale_thread = std::move(it->second->op_thread);
            }
        }
        if (stale_thread.joinable()) stale_thread.join();

        SupervisorResponse resp{};
        std::shared_ptr<SlotEntry> slot;
        PhasePermit permit{};
        Handle spec_pipe, h_proc, h_thread;
        std::wstring custody_pipe_n;
        fs::path ready_file, log_file_path;
        uint32_t h_pid = 0;
        uint64_t h_cre = 0;
        const bool no_barrier = (req.flags & kSupervisorFlagNoBarrier) != 0;

        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            const GateResult ov = check_cross_slot_overlap_locked(sid, norm_wt, data_dir, L"");
            if (!ov) {
                fill_resp_from_snap(resp, GateSnapshot{}, ov);
            } else {
                GateResult slot_err{};
                slot = find_or_create_slot_locked(target, data_dir, true, &slot_err);
                if (!slot) {
                    fill_resp_from_snap(resp, GateSnapshot{},
                                        slot_err.code == GateCode::Ok
                                            ? GateResult{GateCode::Unavailable, ERROR_INVALID_STATE, "slot unavailable"}
                                            : slot_err);
                } else if (slot->busy) {
                    fill_resp_from_snap(resp, slot->last_snap,
                                        {GateCode::Busy, ERROR_BUSY, "slot has in-flight operation"});
                    slot->fill_mounted_fields(resp);
                } else if (slot->last_snap.blocked || !slot->gate) {
                    fill_resp_from_snap(resp, slot->last_snap,
                                        {GateCode::Blocked, ERROR_INVALID_STATE, "slot permanently blocked"});
                    copy_ascii_fit(resp.last_op_error, slot->last_op_error);
                } else if (slot->mounted) {
                    fill_resp_from_snap(resp, slot->last_snap,
                                        {GateCode::Busy, ERROR_BUSY, "active mounted host already running"});
                    slot->fill_mounted_fields(resp);
                } else {
                    std::vector<std::wstring> resources{target};
                    if (!data_dir.empty()) resources.push_back(data_dir);
                    const auto acq = slot->gate->acquire(client_proc, req_id, resources, {}, &permit);
                    if (!acq) {
                        slot->last_snap = slot->gate->query();
                        fill_resp_from_snap(resp, slot->last_snap, acq);
                    } else {
                        const auto acc = slot->gate->accept_handoff(permit, HandoffAction::StartHost, true);
                        if (!acc) {
                            slot->last_snap = slot->gate->query();
                            fill_resp_from_snap(resp, slot->last_snap, acc);
                        } else {
                            const DWORD gpid = GetCurrentProcessId();
                            custody_pipe_n = L"\\\\.\\pipe\\fastgit-custody-ctrl-sup-" + std::to_wstring(gpid) +
                                             L"-" + sid + L"-" + std::to_wstring(permit.epoch);
                            std::string cerr;
                            if (!slot->custody.start_thread(custody_pipe_n, &cerr)) {
                                slot->last_op_error = cerr;
                                slot->gate->mark_blocked(GateCode::Blocked, ERROR_GEN_FAILURE, cerr);
                                slot->last_snap = slot->gate->query();
                                fill_resp_from_snap(resp, slot->last_snap, {GateCode::Blocked, ERROR_GEN_FAILURE, cerr});
                            } else {
                                const std::wstring spec_pipe_n =
                                    L"\\\\.\\pipe\\fastgit-sup-spec-" + std::to_wstring(gpid) +
                                    L"-" + sid + L"-" + std::to_wstring(permit.epoch);
                                spec_pipe.reset(CreateNamedPipeW(
                                    spec_pipe_n.c_str(),
                                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                    1, sizeof(ControlledHostCustodySpec) * 2, sizeof(ControlledHostCustodySpec) * 2, 0, nullptr));
                                if (!spec_pipe.value) {
                                    const DWORD gle = GetLastError();
                                    slot->last_op_error = "创建 custody spec 管道失败 err=" + std::to_string(gle);
                                    slot->custody.stop_and_wait();
                                    slot->gate->mark_blocked(GateCode::Blocked, gle, slot->last_op_error);
                                    slot->last_snap = slot->gate->query();
                                    fill_resp_from_snap(resp, slot->last_snap, {GateCode::Blocked, gle, slot->last_op_error});
                                } else {
                                    ready_file = slot_rdir / (L"host-ready-e" + std::to_wstring(permit.epoch) + L".json");
                                    log_file_path = slot_rdir / (L"host-stdio-e" + std::to_wstring(permit.epoch) + L".log");
                                    fs::remove(ready_file, ec);
                                    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
                                    Handle stdio_log(CreateFileW(log_file_path.c_str(), GENERIC_WRITE,
                                                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                                 &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
                                    if (!stdio_log.value) {
                                        const DWORD gle = GetLastError();
                                        slot->last_op_error = "打开 host stdio 日志失败 err=" + std::to_string(gle);
                                        spec_pipe.reset();
                                        slot->custody.stop_and_wait();
                                        slot->gate->mark_blocked(GateCode::Blocked, gle, slot->last_op_error);
                                        slot->last_snap = slot->gate->query();
                                        fill_resp_from_snap(resp, slot->last_snap, {GateCode::Blocked, gle, slot->last_op_error});
                                    } else {
                                        std::wstring req_id_w(req_id.begin(), req_id.end());
                                        std::wstring cmdline = quote_arg(host_exe) + L" gitfs host-run " + quote_arg(target);
                                        if (!data_dir.empty()) cmdline += L" --data-dir " + quote_arg(data_dir);
                                        cmdline += L" --gate-epoch " + std::to_wstring(permit.epoch) +
                                                   L" --request-id " + quote_arg(req_id_w) +
                                                   L" --custody-spec-pipe " + quote_arg(spec_pipe_n) +
                                                   L" --ready-file " + quote_arg(ready_file.native());
                                        if (no_barrier) cmdline += L" --no-barrier";

                                        STARTUPINFOW si{};
                                        si.cb = sizeof(si);
                                        si.dwFlags = STARTF_USESTDHANDLES;
                                        si.hStdOutput = stdio_log.value;
                                        si.hStdError = stdio_log.value;
                                        si.hStdInput = INVALID_HANDLE_VALUE;
                                        PROCESS_INFORMATION pi{};
                                        BOOL created = FALSE;
                                        DWORD create_gle = 0;
                                        {
                                            std::lock_guard<std::mutex> elock(env_mutex_);
                                            ScopedFrontendEnv frontend_guard(ff);
                                            created = CreateProcessW(
                                                host_exe.c_str(), cmdline.data(), nullptr, nullptr, TRUE,
                                                CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
                                                slot_rdir.c_str(), &si, &pi);
                                            if (!created) create_gle = GetLastError();
                                        }
                                        stdio_log.reset();
                                        if (!created) {
                                            slot->last_op_error = "创建受控宿主 H 失败 err=" + std::to_string(create_gle);
                                            spec_pipe.reset();
                                            slot->custody.stop_and_wait();
                                            slot->gate->mark_blocked(GateCode::Blocked, create_gle, slot->last_op_error);
                                            slot->last_snap = slot->gate->query();
                                            fill_resp_from_snap(resp, slot->last_snap,
                                                                {GateCode::Blocked, create_gle, slot->last_op_error});
                                        } else {
                                            h_proc.reset(pi.hProcess);
                                            h_thread.reset(pi.hThread);
                                            if (!query_pid_creation(h_proc.value, h_pid, h_cre)) {
                                                TerminateProcess(h_proc.value, 1);
                                                WaitForSingleObject(h_proc.value, 3000);
                                                h_proc.reset();
                                                h_thread.reset();
                                                spec_pipe.reset();
                                                slot->custody.stop_and_wait();
                                                slot->last_op_error = "查询挂起宿主 H 身份失败";
                                                slot->gate->mark_blocked(GateCode::Blocked, ERROR_INVALID_DATA, slot->last_op_error);
                                                slot->last_snap = slot->gate->query();
                                                fill_resp_from_snap(resp, slot->last_snap,
                                                                    {GateCode::Blocked, ERROR_INVALID_DATA, slot->last_op_error});
                                            } else {
                                                const auto att = slot->gate->attach_suspended_host(
                                                    h_proc.value, h_thread.value, h_pid, h_cre);
                                                slot->last_snap = slot->gate->query();
                                                if (!att) {
                                                    TerminateProcess(h_proc.value, 1);
                                                    WaitForSingleObject(h_proc.value, 3000);
                                                    h_proc.reset();
                                                    h_thread.reset();
                                                    spec_pipe.reset();
                                                    slot->custody.stop_and_wait();
                                                    slot->last_op_error = "attach_suspended_host 失败: " + att.detail;
                                                    fill_resp_from_snap(resp, slot->last_snap, att);
                                                } else {
                                                    slot->busy = true;
                                                    resp.accepted = 1u;
                                                    resp.host_pid = h_pid;
                                                    resp.host_creation = h_cre;
                                                    fill_resp_from_snap(resp, slot->last_snap, att);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        write_reply_and_disconnect(pipe, resp);
        if (!resp.accepted || !slot) {
            return false;
        }

        auto sp = std::make_shared<Handle>(std::move(spec_pipe));
        auto hp = std::make_shared<Handle>(std::move(h_proc));
        auto ht = std::make_shared<Handle>(std::move(h_thread));
        slot->op_thread = std::thread([this, slot, permit, req_id, target, data_dir, no_barrier,
                                       custody_pipe_n, ready_file, log_file_path, h_pid, h_cre, sp, hp, ht]() {
            struct BusyResetGuard {
                SupervisorServer::Impl *self;
                std::shared_ptr<SlotEntry> s;
                ~BusyResetGuard() {
                    std::lock_guard<std::mutex> lock(self->registry_mutex_);
                    if (s->gate) s->last_snap = s->gate->query();
                    s->busy = false;
                }
            } busy_guard{this, slot};

            auto fail_slot = [&](GateCode code, uint32_t werr, const std::string &msg, bool term_host) {
                if (term_host && hp->value) {
                    TerminateProcess(hp->value, 1);
                    WaitForSingleObject(hp->value, 3000);
                }
                sp->reset();
                slot->custody.stop_and_wait();
                slot->gate->mark_blocked(code, werr, msg);
                std::lock_guard<std::mutex> lock(registry_mutex_);
                slot->last_op_error = msg;
                slot->last_snap = slot->gate->query();
            };

            RequesterExitInfo ri{};
            const auto obsr = slot->gate->observe_requester_exit(cfg.requester_exit_timeout_ms, &ri);
            if (!obsr || !ri.exited || !ri.exit_code_valid || ri.raw_exit_code != 0) {
                const std::string err_msg = "StartHost requester abnormal exit: " + obsr.detail +
                                            " raw_exit=" + std::to_string(ri.raw_exit_code);
                fail_slot(GateCode::Blocked, ri.raw_exit_code ? ri.raw_exit_code : obsr.win32_error, err_msg, true);
                return;
            }

            ControlledHostCustodySpec cspec{};
            cspec.version = 1;
            HANDLE dup_g_proc = nullptr, dup_g_thread = nullptr;
            if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), hp->value, &dup_g_proc,
                                 0, FALSE, DUPLICATE_SAME_ACCESS) ||
                !DuplicateHandle(GetCurrentProcess(), slot->custody.custody_thread_self.value, hp->value, &dup_g_thread,
                                 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                fail_slot(GateCode::Blocked, GetLastError(), "向宿主 H 复制 Custody 句柄失败", true);
                return;
            }
            cspec.g_proc = reinterpret_cast<uintptr_t>(dup_g_proc);
            cspec.g_thread = reinterpret_cast<uintptr_t>(dup_g_thread);
            copy_wide_fit(cspec.custody_ctrl_pipe, custody_pipe_n);

            const auto resm = slot->gate->resume_attached_host();
            if (!resm) {
                fail_slot(GateCode::Blocked, resm.win32_error ? resm.win32_error : ERROR_INVALID_STATE,
                          "resume_attached_host 失败: " + resm.detail, true);
                return;
            }

            bool unused_sd = false;
            if (!overlapped_connect(sp->value, nullptr, cfg.host_ready_timeout_ms, &unused_sd) ||
                !overlapped_io(sp->value, true, &cspec, sizeof(cspec), 5000)) {
                sp->reset();
                WaitForSingleObject(hp->value, 5000);
                fail_slot(GateCode::Blocked, ERROR_BROKEN_PIPE, "向宿主 H 发送 ControlledHostCustodySpec 失败", false);
                return;
            }
            FlushFileBuffers(sp->value);
            DisconnectNamedPipe(sp->value);
            sp->reset();

            SetEvent(slot->custody.custody_start_ev.value);

            std::error_code ec;
            const ULONGLONG ready_deadline = GetTickCount64() + cfg.host_ready_timeout_ms;
            bool ready_seen = false;
            while (GetTickCount64() < ready_deadline) {
                if (fs::exists(ready_file, ec)) {
                    std::string probe_txt;
                    if (read_file_bytes(ready_file, &probe_txt) && !probe_txt.empty()) {
                        ready_seen = true;
                        break;
                    }
                }
                if (WaitForSingleObject(hp->value, 25) == WAIT_OBJECT_0) {
                    DWORD ec_host = 1;
                    GetExitCodeProcess(hp->value, &ec_host);
                    std::string hlog;
                    read_file_bytes(log_file_path, &hlog);
                    fail_slot(GateCode::Blocked, ec_host ? ec_host : ERROR_PROCESS_ABORTED,
                              "宿主 H 就绪前早退 exit=" + std::to_string(ec_host) + " log=" + hlog, false);
                    return;
                }
            }
            if (!ready_seen) {
                std::string hlog;
                read_file_bytes(log_file_path, &hlog);
                fail_slot(GateCode::Blocked, WAIT_TIMEOUT, "等待宿主 H ready-file 超时 log=" + hlog, true);
                return;
            }

            std::string ready_txt;
            read_file_bytes(ready_file, &ready_txt);
            const std::wstring ep_pipe = sanitize_wide(runtime_utf8_to_wide(json_get_string(ready_txt, "pipe")).c_str(), 260);
            if (ep_pipe.empty()) {
                fail_slot(GateCode::Blocked, ERROR_INVALID_DATA, "ready-file 缺少 CoordinationEndpoint pipe", true);
                return;
            }

            std::lock_guard<std::mutex> lock(registry_mutex_);
            slot->mounted = true;
            slot->mounted_no_barrier = no_barrier;
            slot->mounted_epoch = permit.epoch;
            slot->mounted_request_id = req_id;
            slot->mounted_repo = normalize_path_key(target);
            slot->mounted_cli_data_dir = data_dir;
            slot->mounted_endpoint.pipe = ep_pipe;
            slot->mounted_endpoint.owner.pid = static_cast<uint32_t>(json_get_u64(ready_txt, "owner_pid"));
            slot->mounted_endpoint.owner.creation_time = json_get_u64(ready_txt, "owner_creation");
            slot->mounted_endpoint.repository = json_get_string(ready_txt, "repo");
            slot->mounted_endpoint.generation = json_get_string(ready_txt, "gen");
            slot->mounted_endpoint.content_generation = json_get_string(ready_txt, "cgen");
            slot->host_pid = h_pid;
            slot->host_creation = h_cre;
            slot->host_proc = std::move(*hp);
            slot->last_op_error.clear();
            slot->last_snap = slot->gate->query();
        });
        return true;
    }

    bool handle_multi_unmount(HANDLE pipe, HANDLE client_proc, const SupervisorRequest &req) {
        const std::wstring target = sanitize_wide(req.target, 512);
        const std::wstring data_dir = sanitize_wide(req.data_dir, 512);
        std::string req_id = sanitize_ascii(req.request_id, 65);
        if (req_id.empty()) req_id = supervisor_generate_request_id("sup-unmount");
        if (target.empty() || !valid_request_id_ascii(req_id)) {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, GateSnapshot{},
                                {GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid unmount target"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const std::wstring norm_wt = normalize_path_key(target);
        const std::wstring sid = compute_slot_id(norm_wt);

        std::thread stale_thread;
        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            auto it = slot_by_id_.find(sid);
            if (it != slot_by_id_.end() && it->second && !it->second->busy && it->second->op_thread.joinable()) {
                stale_thread = std::move(it->second->op_thread);
            }
        }
        if (stale_thread.joinable()) stale_thread.join();

        SupervisorResponse resp{};
        std::shared_ptr<SlotEntry> slot;
        PhasePermit p2{};
        uint64_t m_epoch = 0;
        std::string m_rid;
        std::wstring m_repo;
        std::wstring m_data_dir;
        bool m_no_barrier = false;

        {
            std::lock_guard<std::mutex> lock(registry_mutex_);
            GateResult unused_err{};
            slot = find_or_create_slot_locked(target, L"", false, &unused_err);
            if (!slot) {
                fill_resp_from_snap(resp, GateSnapshot{},
                                    {GateCode::InvalidState, ERROR_INVALID_STATE, "no registered slot for unmount target"});
            } else if (slot->busy) {
                fill_resp_from_snap(resp, slot->last_snap,
                                    {GateCode::Busy, ERROR_BUSY, "slot has in-flight operation"});
                slot->fill_mounted_fields(resp);
            } else if (slot->last_snap.blocked || !slot->gate) {
                fill_resp_from_snap(resp, slot->last_snap,
                                    {GateCode::Blocked, ERROR_INVALID_STATE, "slot permanently blocked"});
                copy_ascii_fit(resp.last_op_error, slot->last_op_error);
            } else if (!slot->mounted) {
                fill_resp_from_snap(resp, slot->last_snap,
                                    {GateCode::InvalidState, ERROR_INVALID_STATE, "no mounted host"});
            } else if (!same_normalized_path(target, slot->mounted_repo) ||
                       (!data_dir.empty() && !slot->mounted_cli_data_dir.empty() &&
                        !same_normalized_path(data_dir, slot->mounted_cli_data_dir))) {
                fill_resp_from_snap(resp, slot->last_snap,
                                    {GateCode::IdentityMismatch, ERROR_INVALID_DATA,
                                     "unmount target differs from mounted repo"});
                slot->fill_mounted_fields(resp);
            } else {
                const auto br = slot->gate->bind_mounted_exit_request(client_proc, req_id, &p2);
                if (!br) {
                    slot->last_snap = slot->gate->query();
                    fill_resp_from_snap(resp, slot->last_snap, br);
                    slot->fill_mounted_fields(resp);
                } else {
                    const auto acc = slot->gate->accept_handoff(p2, HandoffAction::ExitHost, true);
                    slot->last_snap = slot->gate->query();
                    if (!acc) {
                        fill_resp_from_snap(resp, slot->last_snap, acc);
                        slot->fill_mounted_fields(resp);
                    } else {
                        slot->busy = true;
                        m_epoch = slot->mounted_epoch;
                        m_rid = slot->mounted_request_id;
                        m_repo = slot->mounted_repo;
                        m_data_dir = slot->mounted_cli_data_dir;
                        m_no_barrier = slot->mounted_no_barrier;
                        resp.accepted = 1u;
                        fill_resp_from_snap(resp, slot->last_snap, acc);
                        slot->fill_mounted_fields(resp);
                    }
                }
            }
        }

        write_reply_and_disconnect(pipe, resp);
        if (!resp.accepted || !slot) {
            return false;
        }

        slot->op_thread = std::thread([this, slot, p2, m_epoch, m_rid, m_repo, m_data_dir, m_no_barrier]() {
            struct BusyResetGuard {
                SupervisorServer::Impl *self;
                std::shared_ptr<SlotEntry> s;
                ~BusyResetGuard() {
                    std::lock_guard<std::mutex> lock(self->registry_mutex_);
                    if (s->gate) s->last_snap = s->gate->query();
                    s->busy = false;
                }
            } busy_guard{this, slot};

            RequesterExitInfo ri2{};
            const auto obsr = slot->gate->observe_requester_exit(cfg.requester_exit_timeout_ms, &ri2);
            if (!obsr || !ri2.exited || !ri2.exit_code_valid || ri2.raw_exit_code != 0) {
                const std::string err_msg = "ExitHost requester abnormal exit: " + obsr.detail +
                                            " raw_exit=" + std::to_string(ri2.raw_exit_code);
                slot->gate->mark_blocked(GateCode::Blocked,
                                         ri2.raw_exit_code ? ri2.raw_exit_code : obsr.win32_error, err_msg);
                std::lock_guard<std::mutex> lock(registry_mutex_);
                slot->last_op_error = err_msg;
                slot->last_snap = slot->gate->query();
                return;
            }

            std::wstring resolved_data_root;
            std::string rerr;
            if (!resolve_existing_data_root(m_repo, m_data_dir, &resolved_data_root, &rerr, true)) {
                const std::string err_msg = "unmount resolve_existing_data_root failed: " + rerr;
                slot->gate->mark_blocked(GateCode::Blocked, ERROR_PATH_NOT_FOUND, err_msg);
                slot->custody.stop_and_wait();
                std::lock_guard<std::mutex> lock(registry_mutex_);
                slot->last_op_error = err_msg;
                slot->last_snap = slot->gate->query();
                slot->host_proc.reset();
                slot->mounted = false;
                return;
            }

            HostExitRequirements exit_req{};
            exit_req.expected_gate_epoch = m_epoch;
            exit_req.expected_request_id = m_rid;
            exit_req.stages[static_cast<size_t>(HostStage::Frontend)] = HostFact::CalledAndReturned;
            exit_req.stages[static_cast<size_t>(HostStage::Pointer)] =
                layout_is_z(resolved_data_root) ? HostFact::Succeeded : HostFact::NotRequired;
            exit_req.require_consumer_drained = true;
            exit_req.require_barrier_proven = !m_no_barrier;

            SupervisedGateContext exit_ctx{slot->gate.get(), p2, HandoffAction::ExitHost};
            HostExitObservation obs{};
            std::string uerr;
            const int urc = fastgit_unmount_gated(exit_ctx, m_repo, exit_req, cfg.host_exit_timeout_ms,
                                                  slot->custody.custody_receiver.get(), &obs, &uerr, m_data_dir);
            slot->custody.stop_and_wait();
            slot->custody.custody_receiver.reset();

            std::string reopen_err;
            bool reopened = false;
            if (urc == 0) {
                reopened = slot->reopen_gate(&reopen_err);
            }

            std::lock_guard<std::mutex> lock(registry_mutex_);
            slot->host_proc.reset();
            slot->mounted = false;
            slot->mounted_no_barrier = false;
            slot->mounted_endpoint = {};
            slot->mounted_repo.clear();
            slot->mounted_cli_data_dir.clear();
            slot->mounted_request_id.clear();
            slot->mounted_epoch = 0;
            slot->host_pid = 0;
            slot->host_creation = 0;
            if (urc != 0) {
                slot->last_op_error = uerr.empty() ? "fastgit_unmount_gated failed" : uerr;
            } else if (!reopened) {
                slot->last_op_error = reopen_err;
            } else {
                slot->last_op_error.clear();
            }
            if (slot->gate) slot->last_snap = slot->gate->query();
        });
        return true;
    }

    bool handle_finish_local(HANDLE pipe, HANDLE client_proc, const SupervisorRequest &req) {
        const auto op = static_cast<SupervisorOp>(req.op);
        SupervisorResponse resp{};
        if (!gate) {
            fill_resp_from_snap(resp, current_snap(), {GateCode::Unavailable, ERROR_INVALID_STATE, "gate not open"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        const GateSnapshot snap0 = gate->query();
        if (snap0.blocked) {
            fill_resp_from_snap(resp, snap0, {GateCode::Blocked, ERROR_INVALID_STATE, "slot permanently blocked"});
            copy_ascii_fit(resp.last_op_error, last_op_error);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        if (mounted) {
            fill_resp_from_snap(resp, snap0, {GateCode::Busy, ERROR_BUSY, "active mounted host occupies slot"});
            fill_mounted_fields(resp);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const std::wstring target = sanitize_wide(req.target, 512);
        const std::wstring secondary = sanitize_wide(req.secondary, 512);
        const std::wstring data_dir = sanitize_wide(req.data_dir, 512);
        std::string req_id = sanitize_ascii(req.request_id, 65);
        if (req_id.empty()) req_id = supervisor_generate_request_id("sup-local");

        const uint32_t lf = req.flags & kSupervisorFlagLayoutMask;
        const bool allow_layout = (op == SupervisorOp::Convert || op == SupervisorOp::Clone);
        if (lf != 0 && (!allow_layout || (lf & (lf - 1u)) != 0)) {
            fill_resp_from_snap(resp, snap0,
                                {GateCode::Protocol, ERROR_INVALID_PARAMETER, "conflicting or invalid layout flags"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const bool need_sec = (op == SupervisorOp::Relocate || op == SupervisorOp::Clone);
        if (target.empty() || (need_sec && secondary.empty()) || !valid_request_id_ascii(req_id)) {
            fill_resp_from_snap(resp, snap0, {GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid request args"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        std::vector<std::wstring> resources{target};
        if (!secondary.empty()) resources.push_back(secondary);
        if (!data_dir.empty()) resources.push_back(data_dir);

        PhasePermit permit{};
        const auto acq = gate->acquire(client_proc, req_id, resources, {}, &permit);
        if (!acq) {
            fill_resp_from_snap(resp, gate->query(), acq);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        const auto acc = gate->accept_handoff(permit, HandoffAction::FinishLocal, true);
        if (!acc) {
            fill_resp_from_snap(resp, gate->query(), acc);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        resp.accepted = 1u;
        fill_resp_from_snap(resp, gate->query(), acc);
        write_reply_and_disconnect(pipe, resp);

        RequesterExitInfo ri{};
        const auto obsr = gate->observe_requester_exit(cfg.requester_exit_timeout_ms, &ri);
        if (!obsr || !ri.exited || !ri.exit_code_valid || ri.raw_exit_code != 0) {
            last_op_error = "FinishLocal requester abnormal exit: " + obsr.detail +
                            " raw_exit=" + std::to_string(ri.raw_exit_code);
            gate->mark_blocked(GateCode::Blocked, ri.raw_exit_code ? ri.raw_exit_code : obsr.win32_error, last_op_error);
            last_snap = gate->query();
            return true;
        }

        SupervisedGateContext ctx{gate.get(), permit, HandoffAction::FinishLocal};
        std::string op_err;
        int op_rc = -1;
        {
            ScopedLayoutEnv layout_guard(lf);
            ScopedFsmonitorCliEnv fsm_cli_guard(
                (op == SupervisorOp::Convert || op == SupervisorOp::Clone) ? cfg.host_executable : std::wstring{});
            if (op == SupervisorOp::Convert) {
                EnableResult er{};
                op_rc = fastgit_convert_gated(ctx, target, &er, &op_err, data_dir);
            } else if (op == SupervisorOp::Restore) {
                op_rc = fastgit_restore_gated(ctx, target, &op_err, data_dir);
            } else if (op == SupervisorOp::Relocate) {
                op_rc = fastgit_relocate_gated(ctx, target, secondary, &op_err);
            } else if (op == SupervisorOp::Clone) {
                const bool full = (req.flags & kSupervisorFlagFull) != 0;
                op_rc = fastgit_clone_gated(ctx, target, secondary, full, &op_err, data_dir);
            }
        }

        if (op_rc != 0) {
            last_op_error = op_err.empty() ? "FinishLocal operation failed" : op_err;
            gate->mark_blocked(GateCode::Blocked, ERROR_GEN_FAILURE, last_op_error);
            last_snap = gate->query();
            return true;
        }

        const auto fin = gate->finish_local();
        if (!fin) {
            last_op_error = "finish_local failed: " + fin.detail;
            gate->mark_blocked(GateCode::Blocked, fin.win32_error ? fin.win32_error : ERROR_INVALID_STATE, last_op_error);
            last_snap = gate->query();
            return true;
        }

        last_op_error.clear();
        std::string reopen_err;
        if (!reopen_gate(&reopen_err)) {
            last_op_error = reopen_err;
        }
        return true;
    }

    bool handle_mount(HANDLE pipe, HANDLE client_proc, const SupervisorRequest &req) {
        SupervisorResponse resp{};
        if (!gate) {
            fill_resp_from_snap(resp, current_snap(), {GateCode::Unavailable, ERROR_INVALID_STATE, "gate not open"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        const GateSnapshot snap0 = gate->query();
        if (snap0.blocked) {
            fill_resp_from_snap(resp, snap0, {GateCode::Blocked, ERROR_INVALID_STATE, "slot permanently blocked"});
            copy_ascii_fit(resp.last_op_error, last_op_error);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        if (mounted) {
            fill_resp_from_snap(resp, snap0, {GateCode::Busy, ERROR_BUSY, "active mounted host already running"});
            fill_mounted_fields(resp);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const std::wstring target = sanitize_wide(req.target, 512);
        const std::wstring data_dir = sanitize_wide(req.data_dir, 512);
        std::string req_id = sanitize_ascii(req.request_id, 65);
        if (req_id.empty()) req_id = supervisor_generate_request_id("sup-mount");
        const uint32_t lf = req.flags & kSupervisorFlagLayoutMask;
        const uint32_t ff = req.flags & kSupervisorFlagFrontendMask;
        if (lf != 0 || (ff != 0 && (ff & (ff - 1u)) != 0)) {
            fill_resp_from_snap(resp, snap0,
                                {GateCode::Protocol, ERROR_INVALID_PARAMETER, "conflicting or invalid mount flags"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        if (target.empty() || !valid_request_id_ascii(req_id)) {
            fill_resp_from_snap(resp, snap0, {GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid mount target"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const std::wstring host_exe = cfg.host_executable.empty() ? current_executable_path() : cfg.host_executable;
        const std::wstring rdir = cfg.runtime_dir.empty() ? default_runtime_dir() : cfg.runtime_dir;
        std::error_code ec;
        if (host_exe.empty() || rdir.empty() || (!fs::exists(rdir, ec) && !fs::create_directories(rdir, ec))) {
            fill_resp_from_snap(resp, snap0, {GateCode::Unavailable, ERROR_PATH_NOT_FOUND, "host exe or runtime dir invalid"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        std::vector<std::wstring> resources{target};
        if (!data_dir.empty()) resources.push_back(data_dir);

        PhasePermit permit{};
        const auto acq = gate->acquire(client_proc, req_id, resources, {}, &permit);
        if (!acq) {
            fill_resp_from_snap(resp, gate->query(), acq);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        const auto acc = gate->accept_handoff(permit, HandoffAction::StartHost, true);
        if (!acc) {
            fill_resp_from_snap(resp, gate->query(), acc);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const DWORD gpid = GetCurrentProcessId();
        const std::wstring custody_pipe_n =
            L"\\\\.\\pipe\\fastgit-custody-ctrl-sup-" + std::to_wstring(gpid) + L"-" + std::to_wstring(permit.epoch);
        std::string cerr;
        if (!start_custody_thread(custody_pipe_n, &cerr)) {
            last_op_error = cerr;
            gate->mark_blocked(GateCode::Blocked, ERROR_GEN_FAILURE, last_op_error);
            last_snap = gate->query();
            fill_resp_from_snap(resp, last_snap, {GateCode::Blocked, ERROR_GEN_FAILURE, last_op_error});
            write_reply_and_disconnect(pipe, resp);
            return true;
        }

        const std::wstring spec_pipe_n =
            L"\\\\.\\pipe\\fastgit-sup-spec-" + std::to_wstring(gpid) + L"-" + std::to_wstring(permit.epoch);
        Handle spec_pipe(CreateNamedPipeW(
            spec_pipe_n.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, sizeof(ControlledHostCustodySpec) * 2, sizeof(ControlledHostCustodySpec) * 2, 0, nullptr));
        if (!spec_pipe.value) {
            last_op_error = "创建 custody spec 管道失败 err=" + std::to_string(GetLastError());
            stop_custody_and_wait();
            gate->mark_blocked(GateCode::Blocked, GetLastError(), last_op_error);
            last_snap = gate->query();
            fill_resp_from_snap(resp, last_snap, {GateCode::Blocked, GetLastError(), last_op_error});
            write_reply_and_disconnect(pipe, resp);
            return true;
        }

        const fs::path ready_file = fs::path(rdir) / (L"host-ready-e" + std::to_wstring(permit.epoch) + L".json");
        const fs::path log_file_path = fs::path(rdir) / (L"host-stdio-e" + std::to_wstring(permit.epoch) + L".log");
        fs::remove(ready_file, ec);

        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        Handle stdio_log(CreateFileW(log_file_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!stdio_log.value) {
            last_op_error = "打开 host stdio 日志失败 err=" + std::to_string(GetLastError());
            stop_custody_and_wait();
            gate->mark_blocked(GateCode::Blocked, GetLastError(), last_op_error);
            last_snap = gate->query();
            fill_resp_from_snap(resp, last_snap, {GateCode::Blocked, GetLastError(), last_op_error});
            write_reply_and_disconnect(pipe, resp);
            return true;
        }

        const bool no_barrier = (req.flags & kSupervisorFlagNoBarrier) != 0;
        std::wstring req_id_w(req_id.begin(), req_id.end());
        std::wstring cmdline = quote_arg(host_exe) + L" gitfs host-run " + quote_arg(target);
        if (!data_dir.empty()) cmdline += L" --data-dir " + quote_arg(data_dir);
        cmdline += L" --gate-epoch " + std::to_wstring(permit.epoch) +
                   L" --request-id " + quote_arg(req_id_w) +
                   L" --custody-spec-pipe " + quote_arg(spec_pipe_n) +
                   L" --ready-file " + quote_arg(ready_file.native());
        if (no_barrier) cmdline += L" --no-barrier";

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = stdio_log.value;
        si.hStdError = stdio_log.value;
        si.hStdInput = INVALID_HANDLE_VALUE;
        PROCESS_INFORMATION pi{};
        BOOL created = FALSE;
        DWORD create_gle = 0;
        {
            ScopedFrontendEnv frontend_guard(ff);
            created = CreateProcessW(host_exe.c_str(), cmdline.data(), nullptr, nullptr, TRUE,
                                     CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, fs::path(rdir).c_str(), &si, &pi);
            if (!created) create_gle = GetLastError();
        }
        if (!created) {
            const DWORD gle = create_gle;
            stdio_log.reset();
            last_op_error = "创建受控宿主 H 失败 err=" + std::to_string(gle);
            stop_custody_and_wait();
            gate->mark_blocked(GateCode::Blocked, gle, last_op_error);
            last_snap = gate->query();
            fill_resp_from_snap(resp, last_snap, {GateCode::Blocked, gle, last_op_error});
            write_reply_and_disconnect(pipe, resp);
            return true;
        }
        stdio_log.reset();
        Handle h_proc(pi.hProcess), h_thread(pi.hThread);
        uint32_t h_pid = 0;
        uint64_t h_cre = 0;
        if (!query_pid_creation(h_proc.value, h_pid, h_cre)) {
            TerminateProcess(h_proc.value, 1);
            WaitForSingleObject(h_proc.value, 3000);
            stop_custody_and_wait();
            last_op_error = "查询挂起宿主 H 身份失败";
            gate->mark_blocked(GateCode::Blocked, ERROR_INVALID_DATA, last_op_error);
            last_snap = gate->query();
            fill_resp_from_snap(resp, last_snap, {GateCode::Blocked, ERROR_INVALID_DATA, last_op_error});
            write_reply_and_disconnect(pipe, resp);
            return true;
        }

        const auto att = gate->attach_suspended_host(h_proc.value, h_thread.value, h_pid, h_cre);
        if (!att) {
            TerminateProcess(h_proc.value, 1);
            WaitForSingleObject(h_proc.value, 3000);
            stop_custody_and_wait();
            last_op_error = "attach_suspended_host 失败: " + att.detail;
            fill_resp_from_snap(resp, gate->query(), att);
            write_reply_and_disconnect(pipe, resp);
            return true;
        }

        resp.accepted = 1u;
        resp.host_pid = h_pid;
        resp.host_creation = h_cre;
        fill_resp_from_snap(resp, gate->query(), att);
        write_reply_and_disconnect(pipe, resp);

        RequesterExitInfo ri{};
        const auto obsr = gate->observe_requester_exit(cfg.requester_exit_timeout_ms, &ri);
        if (!obsr || !ri.exited || !ri.exit_code_valid || ri.raw_exit_code != 0) {
            TerminateProcess(h_proc.value, 1);
            WaitForSingleObject(h_proc.value, 3000);
            stop_custody_and_wait();
            last_op_error = "StartHost requester abnormal exit: " + obsr.detail +
                            " raw_exit=" + std::to_string(ri.raw_exit_code);
            gate->mark_blocked(GateCode::Blocked, ri.raw_exit_code ? ri.raw_exit_code : obsr.win32_error, last_op_error);
            last_snap = gate->query();
            return true;
        }

        ControlledHostCustodySpec cspec{};
        cspec.version = 1;
        HANDLE dup_g_proc = nullptr, dup_g_thread = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), h_proc.value, &dup_g_proc,
                             0, FALSE, DUPLICATE_SAME_ACCESS) ||
            !DuplicateHandle(GetCurrentProcess(), custody_thread_self.value, h_proc.value, &dup_g_thread,
                             0, FALSE, DUPLICATE_SAME_ACCESS)) {
            TerminateProcess(h_proc.value, 1);
            WaitForSingleObject(h_proc.value, 3000);
            stop_custody_and_wait();
            last_op_error = "向宿主 H 复制 Custody 句柄失败";
            gate->mark_blocked(GateCode::Blocked, GetLastError(), last_op_error);
            last_snap = gate->query();
            return true;
        }
        cspec.g_proc = reinterpret_cast<uintptr_t>(dup_g_proc);
        cspec.g_thread = reinterpret_cast<uintptr_t>(dup_g_thread);
        copy_wide_fit(cspec.custody_ctrl_pipe, custody_pipe_n);

        const auto resm = gate->resume_attached_host();
        if (!resm) {
            TerminateProcess(h_proc.value, 1);
            WaitForSingleObject(h_proc.value, 3000);
            stop_custody_and_wait();
            last_op_error = "resume_attached_host 失败: " + resm.detail;
            last_snap = gate->query();
            return true;
        }

        bool unused_sd = false;
        if (!overlapped_connect(spec_pipe.value, nullptr, cfg.host_ready_timeout_ms, &unused_sd) ||
            !overlapped_io(spec_pipe.value, true, &cspec, sizeof(cspec), 5000)) {
            last_op_error = "向宿主 H 发送 ControlledHostCustodySpec 失败";
            spec_pipe.reset();
            stop_custody_and_wait();
            WaitForSingleObject(h_proc.value, 5000);
            gate->mark_blocked(GateCode::Blocked, ERROR_BROKEN_PIPE, last_op_error);
            last_snap = gate->query();
            return true;
        }
        FlushFileBuffers(spec_pipe.value);
        DisconnectNamedPipe(spec_pipe.value);
        spec_pipe.reset();

        SetEvent(custody_start_ev.value);

        const ULONGLONG ready_deadline = GetTickCount64() + cfg.host_ready_timeout_ms;
        bool ready_seen = false;
        while (GetTickCount64() < ready_deadline) {
            if (fs::exists(ready_file, ec)) {
                std::string probe_txt;
                if (read_file_bytes(ready_file, &probe_txt) && !probe_txt.empty()) {
                    ready_seen = true;
                    break;
                }
            }
            if (WaitForSingleObject(h_proc.value, 25) == WAIT_OBJECT_0) {
                DWORD ec_host = 1;
                GetExitCodeProcess(h_proc.value, &ec_host);
                std::string hlog;
                read_file_bytes(log_file_path, &hlog);
                last_op_error = "宿主 H 就绪前早退 exit=" + std::to_string(ec_host) + " log=" + hlog;
                stop_custody_and_wait();
                gate->mark_blocked(GateCode::Blocked, ec_host ? ec_host : ERROR_PROCESS_ABORTED, last_op_error);
                last_snap = gate->query();
                return true;
            }
        }
        if (!ready_seen) {
            std::string hlog;
            read_file_bytes(log_file_path, &hlog);
            last_op_error = "等待宿主 H ready-file 超时 log=" + hlog;
            stop_custody_and_wait();
            gate->mark_blocked(GateCode::Blocked, WAIT_TIMEOUT, last_op_error);
            last_snap = gate->query();
            return true;
        }

        std::string ready_txt;
        read_file_bytes(ready_file, &ready_txt);
        const std::wstring ep_pipe = sanitize_wide(
            [&] {
                const std::string u = json_get_string(ready_txt, "pipe");
                int wn = MultiByteToWideChar(CP_UTF8, 0, u.data(), static_cast<int>(u.size()), nullptr, 0);
                std::wstring w(wn, L'\0');
                if (wn > 0) MultiByteToWideChar(CP_UTF8, 0, u.data(), static_cast<int>(u.size()), w.data(), wn);
                return w;
            }().c_str(),
            260);
        if (ep_pipe.empty()) {
            last_op_error = "ready-file 缺少 CoordinationEndpoint pipe";
            stop_custody_and_wait();
            gate->mark_blocked(GateCode::Blocked, ERROR_INVALID_DATA, last_op_error);
            last_snap = gate->query();
            return true;
        }

        mounted = true;
        mounted_no_barrier = no_barrier;
        mounted_epoch = permit.epoch;
        mounted_request_id = req_id;
        mounted_repo = fs::path(target).lexically_normal().make_preferred().native();
        mounted_cli_data_dir = data_dir;
        mounted_endpoint.pipe = ep_pipe;
        mounted_endpoint.owner.pid = static_cast<uint32_t>(json_get_u64(ready_txt, "owner_pid"));
        mounted_endpoint.owner.creation_time = json_get_u64(ready_txt, "owner_creation");
        mounted_endpoint.repository = json_get_string(ready_txt, "repo");
        mounted_endpoint.generation = json_get_string(ready_txt, "gen");
        mounted_endpoint.content_generation = json_get_string(ready_txt, "cgen");
        host_pid = h_pid;
        host_creation = h_cre;
        host_proc = std::move(h_proc);
        last_op_error.clear();
        last_snap = gate->query();
        return true;
    }

    bool handle_unmount(HANDLE pipe, HANDLE client_proc, const SupervisorRequest &req) {
        SupervisorResponse resp{};
        if (!gate) {
            fill_resp_from_snap(resp, current_snap(), {GateCode::Unavailable, ERROR_INVALID_STATE, "gate not open"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        const GateSnapshot snap0 = gate->query();
        if (snap0.blocked) {
            fill_resp_from_snap(resp, snap0, {GateCode::Blocked, ERROR_INVALID_STATE, "slot permanently blocked"});
            copy_ascii_fit(resp.last_op_error, last_op_error);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        if (!mounted) {
            fill_resp_from_snap(resp, snap0, {GateCode::InvalidState, ERROR_INVALID_STATE, "no mounted host"});
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        const std::wstring target = sanitize_wide(req.target, 512);
        const std::wstring data_dir = sanitize_wide(req.data_dir, 512);
        std::string req_id = sanitize_ascii(req.request_id, 65);
        if (req_id.empty()) req_id = supervisor_generate_request_id("sup-unmount");
        if (target.empty() || !valid_request_id_ascii(req_id)) {
            fill_resp_from_snap(resp, snap0, {GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid unmount target"});
            fill_mounted_fields(resp);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        if (!same_normalized_path(target, mounted_repo) ||
            (!data_dir.empty() && !mounted_cli_data_dir.empty() && !same_normalized_path(data_dir, mounted_cli_data_dir))) {
            fill_resp_from_snap(resp, snap0,
                                {GateCode::IdentityMismatch, ERROR_INVALID_DATA, "unmount target differs from mounted repo"});
            fill_mounted_fields(resp);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        PhasePermit p2{};
        const auto br = gate->bind_mounted_exit_request(client_proc, req_id, &p2);
        if (!br) {
            fill_resp_from_snap(resp, gate->query(), br);
            fill_mounted_fields(resp);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }
        const auto acc = gate->accept_handoff(p2, HandoffAction::ExitHost, true);
        if (!acc) {
            fill_resp_from_snap(resp, gate->query(), acc);
            fill_mounted_fields(resp);
            write_reply_and_disconnect(pipe, resp);
            return false;
        }

        resp.accepted = 1u;
        fill_resp_from_snap(resp, gate->query(), acc);
        fill_mounted_fields(resp);
        write_reply_and_disconnect(pipe, resp);

        RequesterExitInfo ri2{};
        const auto obsr = gate->observe_requester_exit(cfg.requester_exit_timeout_ms, &ri2);
        if (!obsr || !ri2.exited || !ri2.exit_code_valid || ri2.raw_exit_code != 0) {
            last_op_error = "ExitHost requester abnormal exit: " + obsr.detail +
                            " raw_exit=" + std::to_string(ri2.raw_exit_code);
            gate->mark_blocked(GateCode::Blocked, ri2.raw_exit_code ? ri2.raw_exit_code : obsr.win32_error, last_op_error);
            last_snap = gate->query();
            return true;
        }

        std::wstring resolved_data_root;
        std::string rerr;
        if (!resolve_existing_data_root(mounted_repo, mounted_cli_data_dir, &resolved_data_root, &rerr, true)) {
            last_op_error = "unmount resolve_existing_data_root failed: " + rerr;
            gate->mark_blocked(GateCode::Blocked, ERROR_PATH_NOT_FOUND, last_op_error);
            last_snap = gate->query();
            stop_custody_and_wait();
            host_proc.reset();
            mounted = false;
            return true;
        }

        HostExitRequirements exit_req{};
        exit_req.expected_gate_epoch = mounted_epoch;
        exit_req.expected_request_id = mounted_request_id;
        exit_req.stages[static_cast<size_t>(HostStage::Frontend)] = HostFact::CalledAndReturned;
        exit_req.stages[static_cast<size_t>(HostStage::Pointer)] =
            layout_is_z(resolved_data_root) ? HostFact::Succeeded : HostFact::NotRequired;
        exit_req.require_consumer_drained = true;
        exit_req.require_barrier_proven = !mounted_no_barrier;

        SupervisedGateContext exit_ctx{gate.get(), p2, HandoffAction::ExitHost};
        HostExitObservation obs{};
        std::string uerr;
        const int urc = fastgit_unmount_gated(exit_ctx, mounted_repo, exit_req, cfg.host_exit_timeout_ms,
                                              custody_receiver.get(), &obs, &uerr, mounted_cli_data_dir);
        stop_custody_and_wait();
        custody_receiver.reset();
        host_proc.reset();
        mounted = false;
        mounted_endpoint = {};
        mounted_repo.clear();
        mounted_cli_data_dir.clear();
        mounted_request_id.clear();
        mounted_epoch = 0;
        host_pid = 0;
        host_creation = 0;

        if (urc != 0) {
            last_op_error = uerr.empty() ? "fastgit_unmount_gated failed" : uerr;
            last_snap = gate->query();
            return true;
        }

        last_op_error.clear();
        std::string reopen_err;
        if (!reopen_gate(&reopen_err)) {
            last_op_error = reopen_err;
        }
        return true;
    }
};

SupervisorServer::SupervisorServer(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
SupervisorServer::~SupervisorServer() = default;

GateResult SupervisorServer::open_production(std::unique_ptr<SupervisorServer> &out,
                                             void *shutdown_event,
                                             uint32_t max_slots) {
    out.reset();
    if (max_slots == 0 || max_slots > 64) {
        return GateResult{GateCode::Protocol, ERROR_INVALID_PARAMETER, "max_slots must be in [1, 64]"};
    }
    const auto ver = verify_production_deployment();
    if (!ver.healthy) {
        if (ver.code == DeploymentCode::Missing) {
            return GateResult{GateCode::Unavailable, ver.win32_error ? ver.win32_error : ERROR_FILE_NOT_FOUND,
                              "production deployment missing (" + std::string(deployment_code_name(ver.code)) + "): " + ver.detail};
        }
        return GateResult{GateCode::Blocked, ver.win32_error ? ver.win32_error : ERROR_INVALID_STATE,
                          "production deployment unhealthy [" + std::string(deployment_code_name(ver.code)) + "]: " + ver.detail};
    }
    auto impl = std::make_unique<Impl>();
    impl->use_production = true;
    impl->cfg.pipe_name = kSupervisorProductionPipe;
    impl->cfg.shutdown_event = shutdown_event;
    impl->cfg.max_slots = max_slots;
    const auto r = LifecycleGate::open_production(impl->gate);
    if (!r || !impl->gate) {
        return r;
    }
    impl->last_snap = impl->gate->query();
    if (max_slots > 1) {
        std::wstring prod_root;
        std::string rerr;
        if (!resolve_production_deployment_root(&prod_root, &rerr)) {
            return GateResult{GateCode::Io, ERROR_PATH_NOT_FOUND, "resolve_production_deployment_root failed: " + rerr};
        }
        impl->base_mutex_prefix = L"Global\\FastGit.Lifecycle.Admission";
        impl->base_done_prefix = L"Global\\FastGit.Lifecycle.Done";
        impl->slots_root = (fs::path(prod_root) / L"lifecycle" / L"slots").native();
        std::string merr;
        if (!impl->init_multi_slot_registry(&merr)) {
            return GateResult{GateCode::Io, ERROR_INVALID_STATE, "init_multi_slot_registry failed: " + merr};
        }
    }
    out = std::unique_ptr<SupervisorServer>(new SupervisorServer(std::move(impl)));
    return GateResult{};
}

GateResult SupervisorServer::open_testing(const GateNamespace &ns, const SupervisorConfig &cfg,
                                          std::unique_ptr<SupervisorServer> &out) {
    out.reset();
    if (cfg.pipe_name.empty() || same_ordinal_ci(cfg.pipe_name, kSupervisorProductionPipe)) {
        return GateResult{GateCode::Protocol, ERROR_INVALID_PARAMETER,
                          "testing SupervisorServer pipe invalid or production conflict"};
    }
    if (cfg.max_slots == 0 || cfg.max_slots > 64) {
        return GateResult{GateCode::Protocol, ERROR_INVALID_PARAMETER, "max_slots must be in [1, 64]"};
    }
    auto impl = std::make_unique<Impl>();
    impl->use_production = false;
    impl->ns = ns;
    impl->cfg = cfg;
    const auto r = LifecycleGate::open_testing(ns, impl->gate);
    if (!r || !impl->gate) {
        return r;
    }
    impl->last_snap = impl->gate->query();
    if (cfg.max_slots > 1) {
        impl->base_mutex_prefix = ns.mutex_name;
        impl->base_done_prefix = ns.completion_event_name;
        impl->slots_root = cfg.slots_dir.empty()
                               ? (fs::path(ns.ledger_path).parent_path() / L"slots").native()
                               : cfg.slots_dir;
        std::string merr;
        if (!impl->init_multi_slot_registry(&merr)) {
            return GateResult{GateCode::Io, ERROR_INVALID_STATE, "init_multi_slot_registry failed: " + merr};
        }
    }
    out = std::unique_ptr<SupervisorServer>(new SupervisorServer(std::move(impl)));
    return GateResult{};
}

int SupervisorServer::run(std::string *err) {
    if (err) err->clear();
    if (!impl_ || !impl_->gate) {
        if (err) *err = "SupervisorServer 未初始化";
        return -1;
    }

    Handle pipe(CreateNamedPipeW(
        impl_->cfg.pipe_name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, sizeof(SupervisorResponse) * 4, sizeof(SupervisorRequest) * 4, 0, nullptr));
    if (!pipe.value) {
        if (err) *err = "创建监督者管道失败 err=" + std::to_string(GetLastError());
        return -1;
    }

    HANDLE sd_ev = static_cast<HANDLE>(impl_->cfg.shutdown_event);
    for (;;) {
        if (sd_ev && WaitForSingleObject(sd_ev, 0) == WAIT_OBJECT_0) {
            impl_->join_all_slot_threads();
            return 0;
        }

        bool shutting_down = false;
        if (!overlapped_connect(pipe.value, sd_ev, INFINITE, &shutting_down)) {
            if (shutting_down) {
                impl_->join_all_slot_threads();
                return 0;
            }
            DisconnectNamedPipe(pipe.value);
            continue;
        }

        ULONG client_pid = 0;
        if (!GetNamedPipeClientProcessId(pipe.value, &client_pid) || client_pid == 0) {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, impl_->current_snap(),
                                {GateCode::IdentityMismatch, GetLastError(), "GetNamedPipeClientProcessId failed"});
            write_reply_and_disconnect(pipe.value, resp);
            continue;
        }

        SupervisorRequest req{};
        if (!overlapped_io(pipe.value, false, &req, sizeof(req), 5000)) {
            DisconnectNamedPipe(pipe.value);
            continue;
        }
        if (req.magic != kSupervisorWireMagic || req.version != kSupervisorWireVersion) {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, impl_->current_snap(),
                                {GateCode::Protocol, ERROR_INVALID_DATA, "invalid wire header"});
            write_reply_and_disconnect(pipe.value, resp);
            continue;
        }

        const auto op = static_cast<SupervisorOp>(req.op);
        if (op == SupervisorOp::ListSlots) {
            impl_->handle_list_slots(pipe.value, req);
            continue;
        }
        if (op == SupervisorOp::Query) {
            if (impl_->is_multi_slot()) {
                impl_->handle_multi_query(pipe.value, req);
                continue;
            }
            SupervisorResponse resp{};
            resp.accepted = 1u;
            fill_resp_from_snap(resp, impl_->current_snap(), GateResult{});
            impl_->fill_mounted_fields(resp);
            copy_ascii_fit(resp.last_op_error, impl_->last_op_error);
            write_reply_and_disconnect(pipe.value, resp);
            continue;
        }
        if (op == SupervisorOp::Shutdown) {
            if (impl_->is_multi_slot()) {
                if (impl_->handle_multi_shutdown(pipe.value)) {
                    impl_->join_all_slot_threads();
                    return 0;
                }
                continue;
            }
            SupervisorResponse resp{};
            const auto snap = impl_->current_snap();
            if (impl_->mounted) {
                fill_resp_from_snap(resp, snap, {GateCode::Busy, ERROR_BUSY, "cannot shutdown while mounted"});
                impl_->fill_mounted_fields(resp);
                write_reply_and_disconnect(pipe.value, resp);
                continue;
            }
            resp.accepted = 1u;
            fill_resp_from_snap(resp, snap, GateResult{}, "supervisor shutting down");
            copy_ascii_fit(resp.last_op_error, impl_->last_op_error);
            write_reply_and_disconnect(pipe.value, resp);
            return 0;
        }

        Handle client_proc(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, client_pid));
        if (!client_proc.value) {
            const DWORD gle = GetLastError();
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, impl_->current_snap(),
                                {GateCode::IdentityMismatch, gle, "OpenProcess(requester) failed"});
            write_reply_and_disconnect(pipe.value, resp);
            continue;
        }

        if (impl_->is_multi_slot()) {
            if (op == SupervisorOp::Convert || op == SupervisorOp::Restore ||
                op == SupervisorOp::Relocate || op == SupervisorOp::Clone) {
                impl_->handle_multi_finish_local(pipe.value, client_proc.value, req);
            } else if (op == SupervisorOp::Mount) {
                impl_->handle_multi_mount(pipe.value, client_proc.value, req);
            } else if (op == SupervisorOp::Unmount) {
                impl_->handle_multi_unmount(pipe.value, client_proc.value, req);
            } else {
                SupervisorResponse resp{};
                fill_resp_from_snap(resp, GateSnapshot{},
                                    {GateCode::Protocol, ERROR_INVALID_PARAMETER, "unknown supervisor op"});
                write_reply_and_disconnect(pipe.value, resp);
            }
            continue;
        }

        if (op == SupervisorOp::Convert || op == SupervisorOp::Restore ||
            op == SupervisorOp::Relocate || op == SupervisorOp::Clone) {
            impl_->handle_finish_local(pipe.value, client_proc.value, req);
        } else if (op == SupervisorOp::Mount) {
            impl_->handle_mount(pipe.value, client_proc.value, req);
        } else if (op == SupervisorOp::Unmount) {
            impl_->handle_unmount(pipe.value, client_proc.value, req);
        } else {
            SupervisorResponse resp{};
            fill_resp_from_snap(resp, impl_->current_snap(),
                                {GateCode::Protocol, ERROR_INVALID_PARAMETER, "unknown supervisor op"});
            write_reply_and_disconnect(pipe.value, resp);
        }
    }
}

} // namespace gitfs
