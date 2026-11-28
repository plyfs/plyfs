// SL-4.34：机器级单槽监督门控、SHA-256 哈希链持久账本与全栈收尾线性化实现。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "lifecycle_gate.h"
#include <windows.h>
#include <bcrypt.h>
#include <knownfolders.h>
#include <shlobj.h>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <future>
#include <mutex>
#include <thread>
#include <utility>

namespace gitfs {
namespace {
namespace fs = std::filesystem;

constexpr uint32_t kLedgerMagic = 0x46474C47u; // "FGLG"
constexpr uint32_t kLedgerSchema = 1u;

struct alignas(8) LedgerFrame {
    uint32_t magic;
    uint32_t schema_version;
    uint32_t kind;
    uint32_t action;
    uint64_t seq;
    uint64_t epoch;
    uint32_t requester_pid;
    uint32_t host_pid;
    uint64_t requester_creation;
    uint64_t host_creation;
    uint32_t code;
    uint32_t win32_error;
    uint32_t flags;
    uint32_t reserved;
    char request_id[64];
    uint8_t prev_hash[32];
    uint8_t resources_digest[32];
    uint8_t frame_hash[32];
};

static_assert(std::is_trivially_copyable_v<LedgerFrame>);
static_assert(offsetof(LedgerFrame, frame_hash) == sizeof(LedgerFrame) - 32);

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

bool request_id_valid(const std::string &id) {
    if (id.empty() || id.size() > 64) return false;
    for (unsigned char c : id) {
        if (c < 0x21 || c > 0x7e) return false;
    }
    return true;
}

GateResult make_err(GateCode code, uint32_t win32, std::string detail) {
    return GateResult{code, win32, std::move(detail)};
}

bool sha256_bytes(const void *data, size_t size, std::array<uint8_t, 32> &out) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    struct AlgGuard {
        BCRYPT_ALG_HANDLE h;
        ~AlgGuard() {
            if (h) BCryptCloseAlgorithmProvider(h, 0);
        }
    } ag{alg};

    DWORD obj_len = 0, got = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                          sizeof(obj_len), &got, 0) != 0 || obj_len == 0) {
        return false;
    }
    std::vector<uint8_t> hash_obj(obj_len);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(alg, &hash, hash_obj.data(), obj_len, nullptr, 0, 0) != 0) return false;
    struct HashGuard {
        BCRYPT_HASH_HANDLE h;
        ~HashGuard() {
            if (h) BCryptDestroyHash(h);
        }
    } hg{hash};

    if (size > 0) {
        if (BCryptHashData(hash, const_cast<PUCHAR>(static_cast<const uint8_t *>(data)),
                           static_cast<ULONG>(size), 0) != 0) {
            return false;
        }
    }
    return BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0) == 0;
}

std::array<uint8_t, 32> hash_resources(const std::vector<std::wstring> &resources) {
    std::vector<uint8_t> buf;
    for (const auto &r : resources) {
        const uint32_t len = static_cast<uint32_t>(r.size());
        const uint8_t *lp = reinterpret_cast<const uint8_t *>(&len);
        buf.insert(buf.end(), lp, lp + sizeof(len));
        const uint8_t *rp = reinterpret_cast<const uint8_t *>(r.data());
        buf.insert(buf.end(), rp, rp + r.size() * sizeof(wchar_t));
    }
    std::array<uint8_t, 32> digest{};
    if (!sha256_bytes(buf.data(), buf.size(), digest)) digest.fill(0xff);
    return digest;
}

std::array<uint8_t, 32> compute_frame_hash(const LedgerFrame &frame) {
    std::array<uint8_t, 32> digest{};
    if (!sha256_bytes(&frame, offsetof(LedgerFrame, frame_hash), digest)) digest.fill(0);
    return digest;
}

bool same_digest(const uint8_t (&a)[32], const std::array<uint8_t, 32> &b) {
    return std::memcmp(a, b.data(), 32) == 0;
}

bool query_process_identity(HANDLE proc, uint32_t &pid_out, uint64_t &creation_out) {
    if (!proc || proc == INVALID_HANDLE_VALUE) return false;
    const DWORD pid = GetProcessId(proc);
    if (!pid) return false;
    FILETIME c{}, x{}, k{}, u{};
    if (!GetProcessTimes(proc, &c, &x, &k, &u)) return false;
    pid_out = pid;
    creation_out = (static_cast<uint64_t>(c.dwHighDateTime) << 32) | c.dwLowDateTime;
    return creation_out != 0;
}

std::string format_utc_iso8601_now() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  static_cast<unsigned>(st.wYear),
                  static_cast<unsigned>(st.wMonth),
                  static_cast<unsigned>(st.wDay),
                  static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute),
                  static_cast<unsigned>(st.wSecond),
                  static_cast<unsigned>(st.wMilliseconds));
    return std::string(buf);
}

std::string sanitize_single_line(const std::string &in) {
    std::string out;
    out.reserve(std::min<size_t>(in.size(), 512));
    for (unsigned char c : in) {
        if (out.size() >= 512) break;
        if (c == '\r' || c == '\n' || c == '\0') {
            out.push_back(' ');
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

struct BlockedDiagInfo {
    std::string timestamp;
    std::string reason;
    std::string request_id;
};

fs::path blocked_diag_path_for(const fs::path &ledger_norm) {
    return fs::path(ledger_norm.native() + L".blocked.info");
}

bool diag_leaf_safe_or_absent(const fs::path &diag_path, bool must_exist) {
    Handle h(CreateFileW(diag_path.c_str(), FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!h.value) {
        const DWORD err = GetLastError();
        return !must_exist && (err == ERROR_FILE_NOT_FOUND);
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h.value, &info)) return false;
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        info.nNumberOfLinks != 1) {
        return false;
    }
    return true;
}

const char *diag_gate_code_name(GateCode code) {
    switch (code) {
    case GateCode::Ok: return "Ok";
    case GateCode::Unavailable: return "Unavailable";
    case GateCode::Busy: return "Busy";
    case GateCode::Blocked: return "Blocked";
    case GateCode::IdentityMismatch: return "IdentityMismatch";
    case GateCode::RoleViolation: return "RoleViolation";
    case GateCode::Protocol: return "Protocol";
    case GateCode::InvalidState: return "InvalidState";
    case GateCode::Timeout: return "Timeout";
    case GateCode::Io: return "Io";
    }
    return "Unknown";
}

void write_blocked_diag_sidecar(const fs::path &ledger_norm,
                                const GateSnapshot &snap,
                                GateCode code,
                                uint32_t win32,
                                const std::string &clean_detail,
                                const std::string &ts) {
    if (ledger_norm.empty()) return;
    const fs::path diag_path = blocked_diag_path_for(ledger_norm);
    if (!diag_leaf_safe_or_absent(diag_path, false)) return;

    std::string body;
    body.reserve(512);
    body += "schema=1\n";
    body += "timestamp=" + ts + "\n";
    body += std::string("code=") + diag_gate_code_name(code) + "\n";
    body += "win32=" + std::to_string(win32) + "\n";
    body += "state=" + std::to_string(static_cast<unsigned>(snap.state)) + "\n";
    body += "epoch=" + std::to_string(snap.epoch) + "\n";
    body += "seq=" + std::to_string(snap.seq) + "\n";
    body += "request_id=" + sanitize_single_line(snap.active_request_id) + "\n";
    body += "reason=" + sanitize_single_line(clean_detail) + "\n";

    Handle fh(CreateFileW(diag_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                          CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!fh.value) return;
    DWORD written = 0;
    if (WriteFile(fh.value, body.data(), static_cast<DWORD>(body.size()), &written, nullptr) &&
        written == body.size()) {
        FlushFileBuffers(fh.value);
    }
}

bool read_blocked_diag_sidecar(const fs::path &ledger_norm, BlockedDiagInfo *out) {
    if (!out || ledger_norm.empty()) return false;
    *out = {};
    const fs::path diag_path = blocked_diag_path_for(ledger_norm);
    Handle fh(CreateFileW(diag_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!fh.value) return false;

    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(fh.value, &info)) return false;
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        info.nNumberOfLinks != 1) {
        return false;
    }
    if (info.nFileSizeHigh != 0 || info.nFileSizeLow == 0 || info.nFileSizeLow > 16384) {
        return false;
    }
    std::string raw(info.nFileSizeLow, '\0');
    DWORD got = 0;
    if (!ReadFile(fh.value, raw.data(), info.nFileSizeLow, &got, nullptr) || got == 0) {
        return false;
    }
    raw.resize(got);
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        if (nl == std::string::npos) nl = raw.size();
        std::string line = raw.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t eq = line.find('=');
        if (eq != std::string::npos) {
            const std::string key = line.substr(0, eq);
            const std::string val = line.substr(eq + 1);
            if (key == "timestamp") out->timestamp = val;
            else if (key == "reason") out->reason = val;
            else if (key == "request_id") out->request_id = val;
        }
        if (nl == raw.size()) break;
        pos = nl + 1;
    }
    return !out->timestamp.empty() || !out->reason.empty();
}

// 逐段检查路径：拒绝任何目录或叶文件上的重解析点。
GateResult validate_ledger_path(const std::wstring &raw_path, fs::path &norm_out, bool expect_existing_leaf) {
    if (raw_path.empty() || raw_path.find(L'\0') != std::wstring::npos) {
        return make_err(GateCode::Protocol, ERROR_INVALID_NAME, "ledger path empty or contains NUL");
    }
    fs::path p(raw_path);
    if (!p.is_absolute()) {
        return make_err(GateCode::Protocol, ERROR_INVALID_NAME, "ledger path must be absolute");
    }
    for (const auto &comp : p) {
        const auto s = comp.native();
        if (s == L"." || s == L"..") {
            return make_err(GateCode::Protocol, ERROR_INVALID_NAME, "ledger path contains relative segment");
        }
    }
    p = p.lexically_normal().make_preferred();
    const fs::path root = p.root_path();
    fs::path cur = root;
    for (const auto &part : p.relative_path()) {
        cur /= part;
        const bool leaf = (cur == p);
        if (leaf && !expect_existing_leaf) break;
        Handle h(CreateFileW(cur.c_str(), FILE_READ_ATTRIBUTES,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING,
                             FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (!h.value) {
            const DWORD err = GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                return make_err(GateCode::Unavailable, err, "ledger path segment missing");
            }
            return make_err(GateCode::Io, err, "ledger path segment inaccessible");
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(h.value, &info)) {
            return make_err(GateCode::Io, GetLastError(), "ledger path attributes query failed");
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            return make_err(GateCode::Blocked, ERROR_REPARSE_TAG_MISMATCH, "reparse point rejected in ledger path");
        }
        const bool is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (!leaf && !is_dir) {
            return make_err(GateCode::Blocked, ERROR_DIRECTORY, "ledger parent segment is not a directory");
        }
        if (leaf && (is_dir || info.nNumberOfLinks != 1)) {
            return make_err(GateCode::Blocked, ERROR_INVALID_DATA, "ledger leaf invalid type or hardlink count");
        }
    }
    norm_out = p;
    return GateResult{};
}

} // namespace

struct LifecycleGate::State {
    mutable std::mutex mutex;
    GateNamespace ns;
    fs::path ledger_norm;
    Handle ledger_file;
    Handle completion_event;

    // 专用持锁线程：CreateMutex / Wait / ReleaseMutex 全部同一线程执行。
    Handle mutex_stop_ev;
    std::thread mutex_thread;
    bool mutex_held = false;

    GateSnapshot snap;
    bool has_start_permit = false;
    std::string start_request_id;
    std::string exit_request_id;
    std::vector<std::wstring> bound_resources;

    Handle bound_r;
    uint32_t bound_r_pid = 0;
    uint64_t bound_r_creation = 0;
    bool r_exited = false;
    RequesterExitInfo r_exit_info{};

    Handle bound_h_proc;
    Handle bound_h_thread;
    uint32_t bound_h_pid = 0;
    uint64_t bound_h_creation = 0;
    bool h_attached = false;
    bool h_resumed = false;
    bool cancel_attempted = false;

#ifdef FASTGIT_LIFECYCLE_GATE_TESTING
    LifecycleGate::Fault injected_fault = LifecycleGate::Fault::None;
#endif

    ~State() {
        release_mutex();
    }

    void release_mutex() {
        if (mutex_stop_ev.value) {
            SetEvent(mutex_stop_ev.value);
        }
        if (mutex_thread.joinable()) {
            mutex_thread.join();
        }
        mutex_held = false;
    }

    GateResult append_frame(LedgerKind kind, HandoffAction action, GateCode code, uint32_t win32_err,
                            const std::string &req_id, uint32_t r_pid, uint64_t r_cre,
                            uint32_t h_pid, uint64_t h_cre, const std::vector<std::wstring> &res_list) {
        if (!ledger_file.value) {
            return make_err(GateCode::Io, ERROR_INVALID_HANDLE, "ledger handle closed");
        }
        LedgerFrame frame{};
        frame.magic = kLedgerMagic;
        frame.schema_version = kLedgerSchema;
        frame.kind = static_cast<uint32_t>(kind);
        frame.action = static_cast<uint32_t>(action);
        frame.seq = snap.seq + 1;
        frame.epoch = snap.epoch;
        frame.requester_pid = r_pid;
        frame.host_pid = h_pid;
        frame.requester_creation = r_cre;
        frame.host_creation = h_cre;
        frame.code = static_cast<uint32_t>(code);
        frame.win32_error = win32_err;
        if (!req_id.empty()) {
            std::memcpy(frame.request_id, req_id.data(), std::min<size_t>(req_id.size(), sizeof(frame.request_id)));
        }
        std::memcpy(frame.prev_hash, snap.last_digest.data(), 32);
        const auto rdig = hash_resources(res_list);
        std::memcpy(frame.resources_digest, rdig.data(), 32);
        const auto fhash = compute_frame_hash(frame);
        std::memcpy(frame.frame_hash, fhash.data(), 32);

        LARGE_INTEGER zero{};
        if (!SetFilePointerEx(ledger_file.value, zero, nullptr, FILE_END)) {
            const DWORD err = GetLastError();
            snap.blocked = true;
            snap.last_code = GateCode::Io;
            snap.last_win32 = err;
            return make_err(GateCode::Io, err, "ledger seek end failed");
        }

        DWORD bytes_to_write = static_cast<DWORD>(sizeof(frame));
        bool inject_flush_fail = false;
#ifdef FASTGIT_LIFECYCLE_GATE_TESTING
        const auto fault = std::exchange(injected_fault, LifecycleGate::Fault::None);
        if ((fault == LifecycleGate::Fault::ShortWritePending && kind == LedgerKind::Pending) ||
            (fault == LifecycleGate::Fault::ShortWriteClosed && kind == LedgerKind::Closed)) {
            bytes_to_write = static_cast<DWORD>(sizeof(frame) / 2);
        } else if ((fault == LifecycleGate::Fault::FlushFailPending && kind == LedgerKind::Pending) ||
                   (fault == LifecycleGate::Fault::FlushFailAccepted && kind == LedgerKind::Accepted) ||
                   (fault == LifecycleGate::Fault::FlushFailClosed && kind == LedgerKind::Closed)) {
            inject_flush_fail = true;
        } else if (fault == LifecycleGate::Fault::SkipSignalClosed && kind == LedgerKind::Closed) {
            injected_fault = fault; // 保留给 finish_and_signal 检查
        }
#endif
        DWORD written = 0;
        if (!WriteFile(ledger_file.value, &frame, bytes_to_write, &written, nullptr) || written != sizeof(frame)) {
            const DWORD err = written != sizeof(frame) ? ERROR_WRITE_FAULT : GetLastError();
            snap.blocked = true;
            snap.last_code = GateCode::Io;
            snap.last_win32 = err;
            return make_err(GateCode::Io, err, "ledger frame write incomplete");
        }
        if (inject_flush_fail || !FlushFileBuffers(ledger_file.value)) {
            const DWORD err = inject_flush_fail ? ERROR_WRITE_FAULT : GetLastError();
            if (kind == LedgerKind::Closed) {
                snap.seq = frame.seq;
                snap.last_digest = fhash;
                append_frame(LedgerKind::Blocked, HandoffAction::None, GateCode::Io, err,
                             req_id, r_pid, r_cre, h_pid, h_cre, res_list);
            }
            snap.blocked = true;
            snap.completed = false;
            snap.completion_signaled = false;
            snap.last_code = GateCode::Io;
            snap.last_win32 = err;
            return make_err(GateCode::Io, err, "ledger flush failed");
        }

        snap.seq = frame.seq;
        snap.state = kind;
        snap.active_action = action;
        snap.last_digest = fhash;
        snap.last_code = code;
        snap.last_win32 = win32_err;
        if (kind == LedgerKind::Blocked) snap.blocked = true;
        if (kind == LedgerKind::Mounted) snap.mounted = true;
        if (kind == LedgerKind::Closed) {
            snap.mounted = false;
            snap.completed = true;
        }
        return GateResult{};
    }

    GateResult block_and_fail(GateCode code, uint32_t win32, const std::string &detail) {
        const std::string ts = format_utc_iso8601_now();
        const std::string clean_detail = sanitize_single_line(detail);
        snap.blocked = true;
        snap.last_code = code;
        snap.last_win32 = win32;
        snap.blocked_timestamp = ts;
        snap.blocked_detail = clean_detail;
        if (ledger_file.value) {
            append_frame(LedgerKind::Blocked, HandoffAction::None, code, win32,
                         snap.active_request_id, bound_r_pid, bound_r_creation,
                         bound_h_pid, bound_h_creation, bound_resources);
        }
        if (!ledger_norm.empty()) {
            write_blocked_diag_sidecar(ledger_norm, snap, code, win32, clean_detail, ts);
        }
        return make_err(code, win32, detail);
    }

    GateResult commit_closed(uint32_t h_pid, uint64_t h_cre) {
        const auto wr = append_frame(LedgerKind::Closed, HandoffAction::None, GateCode::Ok, 0,
                                     snap.active_request_id, bound_r_pid, bound_r_creation,
                                     h_pid, h_cre, bound_resources);
        if (!wr) return wr;

        bool skip_sig = false;
#ifdef FASTGIT_LIFECYCLE_GATE_TESTING
        if (injected_fault == LifecycleGate::Fault::SkipSignalClosed) {
            injected_fault = LifecycleGate::Fault::None;
            skip_sig = true;
        }
#endif
        if (!skip_sig && completion_event.value) {
            if (!SetEvent(completion_event.value)) {
                return block_and_fail(GateCode::Io, GetLastError(), "completion event signal failed");
            }
            snap.completion_signaled = true;
        }
        if (skip_sig) {
            return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "completion event not signaled");
        }
        release_mutex();
        return GateResult{};
    }
};

LifecycleGate::LifecycleGate(std::unique_ptr<State> state) : state_(std::move(state)) {}
LifecycleGate::~LifecycleGate() = default;

GateResult LifecycleGate::verify_ledger_readonly(const std::wstring &ledger_path, GateSnapshot *snap_out) {
    if (snap_out) *snap_out = {};
    fs::path norm;
    const auto pv = validate_ledger_path(ledger_path, norm, true);
    if (!pv) return pv;

    Handle fh(CreateFileW(norm.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!fh.value) {
        const DWORD err = GetLastError();
        const GateCode gc = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                                ? GateCode::Unavailable
                                : GateCode::Io;
        return make_err(gc, err, "OPEN_EXISTING readonly ledger failed");
    }

    LARGE_INTEGER fsize{};
    if (!GetFileSizeEx(fh.value, &fsize) || fsize.QuadPart < static_cast<LONGLONG>(sizeof(LedgerFrame)) ||
        (static_cast<uint64_t>(fsize.QuadPart) % sizeof(LedgerFrame)) != 0) {
        if (snap_out) {
            snap_out->blocked = true;
            snap_out->last_code = GateCode::Blocked;
            snap_out->last_win32 = ERROR_INVALID_DATA;
            snap_out->blocked_detail = "ledger size invalid or trailing half-frame";
        }
        return make_err(GateCode::Blocked, ERROR_INVALID_DATA, "ledger size invalid or trailing half-frame");
    }

    const size_t count = static_cast<size_t>(static_cast<uint64_t>(fsize.QuadPart) / sizeof(LedgerFrame));
    std::array<uint8_t, 32> expected_prev{};
    uint64_t expected_seq = 0;
    LedgerFrame last_frame{};

    for (size_t i = 0; i < count; ++i) {
        LedgerFrame f{};
        DWORD rd = 0;
        if (!ReadFile(fh.value, &f, sizeof(f), &rd, nullptr) || rd != sizeof(f)) {
            if (snap_out) {
                snap_out->blocked = true;
                snap_out->last_code = GateCode::Blocked;
                snap_out->last_win32 = ERROR_READ_FAULT;
                snap_out->blocked_detail = "ledger frame short read";
            }
            return make_err(GateCode::Blocked, ERROR_READ_FAULT, "ledger frame short read");
        }
        if (f.magic != kLedgerMagic || f.schema_version != kLedgerSchema || f.seq != expected_seq ||
            !same_digest(f.prev_hash, expected_prev)) {
            if (snap_out) {
                snap_out->blocked = true;
                snap_out->last_code = GateCode::Blocked;
                snap_out->last_win32 = ERROR_INVALID_DATA;
                snap_out->blocked_detail = "ledger frame header or chain mismatch";
            }
            return make_err(GateCode::Blocked, ERROR_INVALID_DATA, "ledger frame header or chain mismatch");
        }
        const auto calc = compute_frame_hash(f);
        if (!same_digest(f.frame_hash, calc)) {
            if (snap_out) {
                snap_out->blocked = true;
                snap_out->last_code = GateCode::Blocked;
                snap_out->last_win32 = ERROR_CRC;
                snap_out->blocked_detail = "ledger frame digest verification failed";
            }
            return make_err(GateCode::Blocked, ERROR_CRC, "ledger frame digest verification failed");
        }
        expected_prev = calc;
        expected_seq = f.seq + 1;
        last_frame = f;
    }

    const LedgerKind tail_kind = static_cast<LedgerKind>(last_frame.kind);
    const GateCode frame_code = static_cast<GateCode>(last_frame.code);
    const std::string req_id(last_frame.request_id,
                             strnlen(last_frame.request_id, sizeof(last_frame.request_id)));
    const bool tail_blocked = (tail_kind != LedgerKind::Idle && tail_kind != LedgerKind::Closed);
    BlockedDiagInfo diag;
    if (tail_blocked) {
        read_blocked_diag_sidecar(norm, &diag);
    }
    if (snap_out) {
        snap_out->state = tail_kind;
        snap_out->active_action = static_cast<HandoffAction>(last_frame.action);
        snap_out->seq = last_frame.seq;
        snap_out->epoch = last_frame.epoch;
        snap_out->last_code = frame_code;
        snap_out->last_win32 = last_frame.win32_error;
        snap_out->last_digest = expected_prev;
        snap_out->active_request_id = req_id;
        snap_out->completed = (tail_kind == LedgerKind::Closed);
        snap_out->blocked = tail_blocked;
        if (tail_blocked) {
            snap_out->blocked_timestamp = diag.timestamp;
            snap_out->blocked_detail = diag.reason;
        }
    }
    if (tail_blocked) {
        std::string msg = "ledger tail not Idle/Closed; slot permanently blocked (state=" +
                          std::to_string(static_cast<unsigned>(tail_kind)) +
                          ", epoch=" + std::to_string(last_frame.epoch) +
                          ", seq=" + std::to_string(last_frame.seq) +
                          ", win32=" + std::to_string(last_frame.win32_error);
        if (!req_id.empty()) msg += ", req=" + req_id;
        if (!diag.timestamp.empty()) msg += ", ts=" + diag.timestamp;
        if (!diag.reason.empty()) msg += ", reason=" + diag.reason;
        msg += ")";
        return make_err(GateCode::Blocked, ERROR_INVALID_STATE, std::move(msg));
    }
    return GateResult{};
}

GateResult LifecycleGate::initialize_ledger_explicit(const std::wstring &ledger_path, GateResult *out) {
    auto ret = [&](GateResult r) {
        if (out) *out = r;
        return r;
    };
    fs::path norm;
    const auto pv = validate_ledger_path(ledger_path, norm, false);
    if (!pv) return ret(pv);

    // 显式初始化隔离/预配置账本，不自动创建缺失父目录。
    const fs::path parent = norm.parent_path();
    fs::path cur = norm.root_path();
    for (const auto &part : parent.relative_path()) {
        cur /= part;
        Handle dh(CreateFileW(cur.c_str(), FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (!dh.value) return ret(make_err(GateCode::Unavailable, GetLastError(), "parent directory missing"));
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(dh.value, &info)) return ret(make_err(GateCode::Io, GetLastError(), "parent stat failed"));
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            return ret(make_err(GateCode::Blocked, ERROR_REPARSE_TAG_MISMATCH, "reparse point rejected in ledger parent"));
        }
    }

    Handle fh(CreateFileW(norm.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!fh.value) {
        return ret(make_err(GateCode::Io, GetLastError(), "ledger CREATE_NEW failed"));
    }
    LedgerFrame genesis{};
    genesis.magic = kLedgerMagic;
    genesis.schema_version = kLedgerSchema;
    genesis.kind = static_cast<uint32_t>(LedgerKind::Idle);
    genesis.seq = 0;
    genesis.epoch = 0;
    const auto fhash = compute_frame_hash(genesis);
    std::memcpy(genesis.frame_hash, fhash.data(), 32);
    DWORD written = 0;
    if (!WriteFile(fh.value, &genesis, sizeof(genesis), &written, nullptr) || written != sizeof(genesis)) {
        return ret(make_err(GateCode::Io, GetLastError(), "ledger genesis write failed"));
    }
    if (!FlushFileBuffers(fh.value)) {
        return ret(make_err(GateCode::Io, GetLastError(), "ledger genesis flush failed"));
    }
    return ret(GateResult{});
}

GateResult LifecycleGate::open_production(std::unique_ptr<LifecycleGate> &out) {
    out.reset();
    PWSTR pd = nullptr;
    const HRESULT hr = SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DONT_VERIFY, nullptr, &pd);
    if (FAILED(hr) || !pd) {
        if (pd) CoTaskMemFree(pd);
        return make_err(GateCode::Unavailable, static_cast<uint32_t>(hr), "ProgramData folder lookup failed");
    }
    fs::path ledger = fs::path(pd) / L"FastGit" / L"lifecycle" / L"ledger";
    CoTaskMemFree(pd);

    GateNamespace ns;
    ns.mutex_name = L"Global\\FastGit.Lifecycle.Admission";
    ns.ledger_path = ledger.native();
    ns.completion_event_name = L"Global\\FastGit.Lifecycle.Completion";
    ns.mutex_wait_ms = 50;
    return open_testing(ns, out);
}

GateResult LifecycleGate::open_testing(const GateNamespace &ns, std::unique_ptr<LifecycleGate> &out) {
    out.reset();
    if (ns.mutex_name.empty() || ns.ledger_path.empty()) {
        return make_err(GateCode::Protocol, ERROR_INVALID_PARAMETER, "namespace mutex or ledger path empty");
    }

    auto state = std::make_unique<State>();
    state->ns = ns;
    state->mutex_stop_ev.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!state->mutex_stop_ev.value) {
        return make_err(GateCode::Unavailable, GetLastError(), "mutex stop event creation failed");
    }

    struct AcquireSignal {
        GateCode code = GateCode::Ok;
        uint32_t win32 = 0;
        std::string detail;
    };
    std::promise<AcquireSignal> ready_prom;
    auto ready_fut = ready_prom.get_future();

    HANDLE stop_ev_h = state->mutex_stop_ev.value;
    std::wstring mname = ns.mutex_name;
    DWORD wait_ms = ns.mutex_wait_ms;

    state->mutex_thread = std::thread([stop_ev_h, mname, wait_ms, &ready_prom] {
        Handle mtx(CreateMutexW(nullptr, FALSE, mname.c_str()));
        if (!mtx.value) {
            ready_prom.set_value({GateCode::Unavailable, GetLastError(), "CreateMutexW failed"});
            return;
        }
        const DWORD wr = WaitForSingleObject(mtx.value, wait_ms);
        if (wr == WAIT_TIMEOUT) {
            ready_prom.set_value({GateCode::Busy, WAIT_TIMEOUT, "machine single slot busy"});
            return;
        }
        if (wr == WAIT_FAILED) {
            ready_prom.set_value({GateCode::Unavailable, GetLastError(), "mutex wait failed"});
            return;
        }
        const bool abandoned = (wr == WAIT_ABANDONED);
        ready_prom.set_value({abandoned ? GateCode::Blocked : GateCode::Ok,
                              abandoned ? ERROR_ABANDONED_WAIT_0 : 0u,
                              abandoned ? "abandoned OS mutex; prior holder lost" : ""});
        WaitForSingleObject(stop_ev_h, INFINITE);
        ReleaseMutex(mtx.value);
    });

    const AcquireSignal sig = ready_fut.get();
    if (sig.code != GateCode::Ok) {
        state->release_mutex();
        return make_err(sig.code, sig.win32, sig.detail);
    }
    state->mutex_held = true;

    const auto pv = validate_ledger_path(ns.ledger_path, state->ledger_norm, true);
    if (!pv) {
        state->release_mutex();
        return pv;
    }

    state->ledger_file.reset(CreateFileW(state->ledger_norm.c_str(), GENERIC_READ | GENERIC_WRITE,
                                         FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!state->ledger_file.value) {
        const DWORD err = GetLastError();
        state->release_mutex();
        const GateCode gc = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                                ? GateCode::Unavailable
                                : GateCode::Io;
        return make_err(gc, err, "OPEN_EXISTING ledger failed");
    }

    LARGE_INTEGER fsize{};
    if (!GetFileSizeEx(state->ledger_file.value, &fsize) || fsize.QuadPart < static_cast<LONGLONG>(sizeof(LedgerFrame)) ||
        (static_cast<uint64_t>(fsize.QuadPart) % sizeof(LedgerFrame)) != 0) {
        state->release_mutex();
        return make_err(GateCode::Blocked, ERROR_INVALID_DATA, "ledger size invalid or trailing half-frame");
    }

    const size_t count = static_cast<size_t>(static_cast<uint64_t>(fsize.QuadPart) / sizeof(LedgerFrame));
    std::array<uint8_t, 32> expected_prev{};
    uint64_t expected_seq = 0;
    LedgerFrame last_frame{};

    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(state->ledger_file.value, zero, nullptr, FILE_BEGIN)) {
        const DWORD err = GetLastError();
        state->release_mutex();
        return make_err(GateCode::Io, err, "ledger seek begin failed");
    }

    for (size_t i = 0; i < count; ++i) {
        LedgerFrame f{};
        DWORD rd = 0;
        if (!ReadFile(state->ledger_file.value, &f, sizeof(f), &rd, nullptr) || rd != sizeof(f)) {
            state->release_mutex();
            return make_err(GateCode::Blocked, ERROR_READ_FAULT, "ledger frame short read");
        }
        if (f.magic != kLedgerMagic || f.schema_version != kLedgerSchema || f.seq != expected_seq ||
            !same_digest(f.prev_hash, expected_prev)) {
            state->release_mutex();
            return make_err(GateCode::Blocked, ERROR_INVALID_DATA, "ledger frame header or chain mismatch");
        }
        const auto calc = compute_frame_hash(f);
        if (!same_digest(f.frame_hash, calc)) {
            state->release_mutex();
            return make_err(GateCode::Blocked, ERROR_CRC, "ledger frame digest verification failed");
        }
        expected_prev = calc;
        expected_seq = f.seq + 1;
        last_frame = f;
    }

    const LedgerKind tail_kind = static_cast<LedgerKind>(last_frame.kind);
    if (tail_kind != LedgerKind::Idle && tail_kind != LedgerKind::Closed) {
        BlockedDiagInfo diag;
        read_blocked_diag_sidecar(state->ledger_norm, &diag);
        const std::string req_id(last_frame.request_id,
                                 strnlen(last_frame.request_id, sizeof(last_frame.request_id)));
        state->release_mutex();
        std::string msg = "ledger tail not Idle/Closed; slot permanently blocked (state=" +
                          std::to_string(static_cast<unsigned>(tail_kind)) +
                          ", epoch=" + std::to_string(last_frame.epoch) +
                          ", seq=" + std::to_string(last_frame.seq) +
                          ", win32=" + std::to_string(last_frame.win32_error);
        if (!req_id.empty()) msg += ", req=" + req_id;
        if (!diag.timestamp.empty()) msg += ", ts=" + diag.timestamp;
        if (!diag.reason.empty()) msg += ", reason=" + diag.reason;
        msg += ")";
        return make_err(GateCode::Blocked, ERROR_INVALID_STATE, std::move(msg));
    }

    if (!ns.completion_event_name.empty()) {
        state->completion_event.reset(CreateEventW(nullptr, TRUE, FALSE, ns.completion_event_name.c_str()));
        if (!state->completion_event.value) {
            const DWORD err = GetLastError();
            state->release_mutex();
            return make_err(GateCode::Unavailable, err, "completion event creation failed");
        }
        ResetEvent(state->completion_event.value);
    }

    state->snap.state = tail_kind;
    state->snap.active_action = static_cast<HandoffAction>(last_frame.action);
    state->snap.seq = last_frame.seq;
    state->snap.epoch = last_frame.epoch;
    state->snap.last_digest = expected_prev;
    state->snap.completed = (tail_kind == LedgerKind::Closed);
    out = std::unique_ptr<LifecycleGate>(new LifecycleGate(std::move(state)));
    return GateResult{};
}

GateResult LifecycleGate::acquire(HANDLE requester_process, const std::string &request_id,
                                  const std::vector<std::wstring> &resources,
                                  const std::vector<HANDLE> &concrete_client_jobs,
                                  PhasePermit *permit_out) {
    if (permit_out) *permit_out = {};
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (s.snap.blocked || (s.snap.state != LedgerKind::Idle && s.snap.state != LedgerKind::Closed)) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "gate not ready for acquire");
    }
    if (!s.mutex_held) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "slot mutex not held");
    }
    if (!request_id_valid(request_id) || resources.empty()) {
        return make_err(GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid request_id or empty resources");
    }

    if (requester_process == GetCurrentProcess()) {
        return make_err(GateCode::RoleViolation, ERROR_ACCESS_DENIED, "supervisor G cannot act as requester R");
    }
    uint32_t r_pid = 0;
    uint64_t r_cre = 0;
    if (!query_process_identity(requester_process, r_pid, r_cre)) {
        return make_err(GateCode::IdentityMismatch, GetLastError(), "requester identity query failed");
    }
    if (r_pid == GetCurrentProcessId()) {
        return make_err(GateCode::RoleViolation, ERROR_ACCESS_DENIED, "supervisor G cannot act as requester R");
    }
    if (WaitForSingleObject(requester_process, 0) != WAIT_TIMEOUT) {
        return make_err(GateCode::IdentityMismatch, ERROR_PROCESS_ABORTED, "requester already exited before acquire");
    }

    for (HANDLE job : concrete_client_jobs) {
        if (!job || job == INVALID_HANDLE_VALUE) {
            return make_err(GateCode::Blocked, ERROR_INVALID_HANDLE, "invalid concrete client job handle");
        }
        BOOL in_job = TRUE;
        if (!IsProcessInJob(GetCurrentProcess(), job, &in_job)) {
            return make_err(GateCode::Blocked, GetLastError(), "IsProcessInJob(G, job) failed");
        }
        if (in_job) {
            return make_err(GateCode::RoleViolation, ERROR_ACCESS_DENIED, "supervisor G belongs to concrete client job");
        }
    }

    HANDLE dup_r = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), requester_process, GetCurrentProcess(), &dup_r,
                         PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) {
        return make_err(GateCode::Io, GetLastError(), "duplicate requester HANDLE failed");
    }
    s.bound_r.reset(dup_r);
    uint32_t r_pid2 = 0;
    uint64_t r_cre2 = 0;
    if (!query_process_identity(s.bound_r.value, r_pid2, r_cre2) || r_pid2 != r_pid || r_cre2 != r_cre ||
        WaitForSingleObject(s.bound_r.value, 0) != WAIT_TIMEOUT) {
        s.bound_r.reset();
        return make_err(GateCode::IdentityMismatch, ERROR_INVALID_DATA, "duplicated requester identity mismatch");
    }

    ++s.snap.epoch;
    s.bound_r_pid = r_pid;
    s.bound_r_creation = r_cre;
    s.r_exited = false;
    s.r_exit_info = {};
    s.start_request_id = request_id;
    s.exit_request_id.clear();
    s.bound_resources = resources;
    s.snap.active_request_id = request_id;
    s.snap.completed = false;
    s.snap.completion_signaled = false;
    if (s.completion_event.value) ResetEvent(s.completion_event.value);

    const auto wr = s.append_frame(LedgerKind::Pending, HandoffAction::None, GateCode::Ok, 0,
                                   request_id, r_pid, r_cre, 0, 0, s.bound_resources);
    if (!wr) return wr;

    s.has_start_permit = true;
    if (permit_out) {
        permit_out->epoch = s.snap.epoch;
        permit_out->request_id = request_id;
        permit_out->requester_pid = r_pid;
        permit_out->requester_creation = r_cre;
        permit_out->allowed_action = HandoffAction::StartHost;
        permit_out->ledger_seq = s.snap.seq;
    }
    return GateResult{};
}

GateResult LifecycleGate::accept_handoff(const PhasePermit &permit, HandoffAction action, bool end_ok) {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (s.snap.blocked) return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "gate blocked");
    if (s.cancel_attempted) return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "cancel already attempted");

    const bool start_or_local = (action == HandoffAction::StartHost || action == HandoffAction::FinishLocal);
    const bool exit_host = (action == HandoffAction::ExitHost);
    if (!start_or_local && !exit_host) {
        return make_err(GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid handoff action");
    }
    if (start_or_local && s.snap.state != LedgerKind::Pending) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "StartHost/FinishLocal requires Pending");
    }
    if (exit_host && s.snap.state != LedgerKind::RequesterBound) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "ExitHost requires RequesterBound");
    }
    const std::string &expected_req = exit_host ? s.exit_request_id : s.start_request_id;
    if (!permit.valid() || permit.epoch != s.snap.epoch || permit.request_id != expected_req ||
        permit.requester_pid != s.bound_r_pid || permit.requester_creation != s.bound_r_creation) {
        return s.block_and_fail(GateCode::IdentityMismatch, ERROR_INVALID_DATA, "handoff permit identity mismatch");
    }
    if (!s.bound_r.value) {
        return s.block_and_fail(GateCode::InvalidState, ERROR_INVALID_HANDLE, "bound requester HANDLE missing");
    }
    uint32_t cur_pid = 0;
    uint64_t cur_cre = 0;
    if (!query_process_identity(s.bound_r.value, cur_pid, cur_cre) || cur_pid != s.bound_r_pid ||
        cur_cre != s.bound_r_creation || WaitForSingleObject(s.bound_r.value, 0) != WAIT_TIMEOUT) {
        return s.block_and_fail(GateCode::IdentityMismatch, ERROR_PROCESS_ABORTED, "requester exited before Accepted");
    }
    if (!end_ok) {
        return s.block_and_fail(GateCode::Blocked, ERROR_OPERATION_ABORTED, "End fact failed before Accepted");
    }
    return s.append_frame(LedgerKind::Accepted, action, GateCode::Ok, 0,
                          expected_req, s.bound_r_pid, s.bound_r_creation,
                          s.bound_h_pid, s.bound_h_creation, s.bound_resources);
}

GateResult LifecycleGate::observe_requester_exit(uint32_t timeout_ms, RequesterExitInfo *out) {
    if (out) *out = {};
    HANDLE r_handle = nullptr;
    {
        std::lock_guard<std::mutex> lock(state_->mutex);
        auto &s = *state_;
        if (s.snap.blocked) return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "gate blocked");
        if (!s.bound_r.value) return make_err(GateCode::InvalidState, ERROR_INVALID_HANDLE, "no bound requester");
        r_handle = s.bound_r.value;
    }

    const DWORD w = WaitForSingleObject(r_handle, timeout_ms);
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (w == WAIT_TIMEOUT) {
        return make_err(GateCode::Timeout, WAIT_TIMEOUT, "requester still alive");
    }
    if (w != WAIT_OBJECT_0) {
        const DWORD err = GetLastError();
        if (out) out->win32_error = err;
        return s.block_and_fail(GateCode::Io, err, "wait requester failed");
    }
    DWORD code = 0;
    if (!GetExitCodeProcess(r_handle, &code)) {
        const DWORD err = GetLastError();
        if (out) {
            out->exited = true;
            out->win32_error = err;
        }
        return s.block_and_fail(GateCode::Io, err, "GetExitCodeProcess(R) failed");
    }
    RequesterExitInfo info{true, true, code, 0};
    if (out) *out = info;
    if (code != 0) {
        s.r_exited = true;
        s.r_exit_info = info;
        return s.block_and_fail(GateCode::Blocked, code, "requester exited non-zero after handoff");
    }
    s.r_exited = true;
    s.r_exit_info = info;
    return GateResult{};
}

GateResult LifecycleGate::cancel_without_side_effect(uint32_t timeout_ms) {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (s.snap.blocked) return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "gate blocked");
    if (s.snap.state != LedgerKind::Pending || s.h_attached || s.snap.mounted) {
        return s.block_and_fail(GateCode::InvalidState, ERROR_INVALID_STATE, "cannot cancel after side effect/Accepted");
    }
    s.cancel_attempted = true;
    if (!s.bound_r.value) {
        return s.block_and_fail(GateCode::InvalidState, ERROR_INVALID_HANDLE, "missing requester HANDLE");
    }
    const DWORD w = WaitForSingleObject(s.bound_r.value, timeout_ms);
    DWORD rc = 0;
    if (w != WAIT_OBJECT_0 || !GetExitCodeProcess(s.bound_r.value, &rc) || rc != 0) {
        const DWORD err = w == WAIT_TIMEOUT ? WAIT_TIMEOUT : (rc ? rc : GetLastError());
        return s.block_and_fail(w == WAIT_TIMEOUT ? GateCode::Timeout : GateCode::Blocked, err,
                                "requester did not exit cleanly before cancel");
    }
    const auto cr = s.append_frame(LedgerKind::Cancelled, HandoffAction::None, GateCode::Ok, 0,
                                   s.start_request_id, s.bound_r_pid, s.bound_r_creation,
                                   0, 0, s.bound_resources);
    if (!cr) return cr;
    return s.commit_closed(0, 0);
}

GateResult LifecycleGate::attach_suspended_host(HANDLE host_process, HANDLE host_thread,
                                                uint32_t host_pid, uint64_t host_creation) {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (s.snap.blocked) return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "gate blocked");
    if (s.snap.state != LedgerKind::Accepted || s.h_attached) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "attach requires Accepted and no prior host");
    }
    if (host_process == GetCurrentProcess()) {
        return s.block_and_fail(GateCode::IdentityMismatch, ERROR_INVALID_DATA, "host identity invalid");
    }
    uint32_t pid = 0;
    uint64_t cre = 0;
    if (!query_process_identity(host_process, pid, cre) || pid != host_pid || cre != host_creation ||
        pid == GetCurrentProcessId() || pid == s.bound_r_pid) {
        return s.block_and_fail(GateCode::IdentityMismatch, ERROR_INVALID_DATA, "host identity invalid");
    }
    HANDLE dup_hp = nullptr, dup_ht = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), host_process, GetCurrentProcess(), &dup_hp,
                         PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0) ||
        !DuplicateHandle(GetCurrentProcess(), host_thread, GetCurrentProcess(), &dup_ht,
                         THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) {
        if (dup_hp) CloseHandle(dup_hp);
        if (dup_ht) CloseHandle(dup_ht);
        return s.block_and_fail(GateCode::Io, GetLastError(), "duplicate suspended host HANDLE failed");
    }
    s.bound_h_proc.reset(dup_hp);
    s.bound_h_thread.reset(dup_ht);
    s.bound_h_pid = pid;
    s.bound_h_creation = cre;
    s.h_attached = true;
    s.h_resumed = false;
    return GateResult{};
}

GateResult LifecycleGate::resume_attached_host() {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (s.snap.blocked) return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "gate blocked");
    if (s.snap.state != LedgerKind::Accepted || !s.h_attached || s.h_resumed) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "resume requires Accepted + suspended host");
    }
    if (!s.r_exited || !s.r_exit_info.exit_code_valid || s.r_exit_info.raw_exit_code != 0) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "cannot resume host before R1 clean exit");
    }
    const auto wr = s.append_frame(LedgerKind::Mounted, HandoffAction::StartHost, GateCode::Ok, 0,
                                   s.start_request_id, s.bound_r_pid, s.bound_r_creation,
                                   s.bound_h_pid, s.bound_h_creation, s.bound_resources);
    if (!wr) return wr;
    if (ResumeThread(s.bound_h_thread.value) == static_cast<DWORD>(-1)) {
        return s.block_and_fail(GateCode::Io, GetLastError(), "ResumeThread(H) failed");
    }
    s.h_resumed = true;
    return GateResult{};
}

GateResult LifecycleGate::bind_mounted_exit_request(HANDLE requester2_process, const std::string &new_request_id,
                                                    PhasePermit *permit_out) {
    if (permit_out) *permit_out = {};
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (s.snap.blocked) return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "gate blocked");
    if (s.snap.state != LedgerKind::Mounted || !s.r_exited || !s.h_resumed) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "bind_mounted_exit_request requires Mounted");
    }
    if (!request_id_valid(new_request_id) || new_request_id == s.start_request_id || new_request_id == s.exit_request_id) {
        return make_err(GateCode::Protocol, ERROR_INVALID_PARAMETER, "invalid or replayed exit request_id");
    }

    if (requester2_process == GetCurrentProcess()) {
        return make_err(GateCode::RoleViolation, ERROR_ACCESS_DENIED, "G/H/prior-R cannot become R2");
    }
    uint32_t r2_pid = 0;
    uint64_t r2_cre = 0;
    if (!query_process_identity(requester2_process, r2_pid, r2_cre)) {
        return make_err(GateCode::IdentityMismatch, GetLastError(), "R2 identity query failed");
    }
    if (r2_pid == GetCurrentProcessId() || r2_pid == s.bound_h_pid || r2_pid == s.bound_r_pid) {
        return make_err(GateCode::RoleViolation, ERROR_ACCESS_DENIED, "G/H/prior-R cannot become R2");
    }
    if (WaitForSingleObject(requester2_process, 0) != WAIT_TIMEOUT) {
        return make_err(GateCode::IdentityMismatch, ERROR_PROCESS_ABORTED, "R2 already exited");
    }
    HANDLE dup_r2 = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), requester2_process, GetCurrentProcess(), &dup_r2,
                         PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) {
        return make_err(GateCode::Io, GetLastError(), "duplicate R2 HANDLE failed");
    }
    s.bound_r.reset(dup_r2);
    s.bound_r_pid = r2_pid;
    s.bound_r_creation = r2_cre;
    s.r_exited = false;
    s.r_exit_info = {};
    s.exit_request_id = new_request_id;
    s.snap.active_request_id = new_request_id;

    const auto wr = s.append_frame(LedgerKind::RequesterBound, HandoffAction::ExitHost, GateCode::Ok, 0,
                                   new_request_id, r2_pid, r2_cre,
                                   s.bound_h_pid, s.bound_h_creation, s.bound_resources);
    if (!wr) return wr;

    if (permit_out) {
        permit_out->epoch = s.snap.epoch;
        permit_out->request_id = new_request_id;
        permit_out->requester_pid = r2_pid;
        permit_out->requester_creation = r2_cre;
        permit_out->allowed_action = HandoffAction::ExitHost;
        permit_out->ledger_seq = s.snap.seq;
    }
    return GateResult{};
}

GateResult LifecycleGate::observe_host_exit_and_finish(const HostIdentity &expected_host,
                                                       const HostExitRequirements &requirements,
                                                       uint32_t timeout_ms,
                                                       jobs::CustodyReceiver *custody_receiver,
                                                       HostExitObservation *obs_out) {
    if (obs_out) *obs_out = {};
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (s.snap.blocked) return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "gate blocked");
    if (s.snap.state != LedgerKind::Accepted || !s.h_attached || !s.h_resumed) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "host exit requires ExitHost Accepted");
    }
    if (!s.r_exited || !s.r_exit_info.exit_code_valid || s.r_exit_info.raw_exit_code != 0) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "cannot request host exit while R2 still alive");
    }
    if (expected_host.version != 2 || expected_host.pid != s.bound_h_pid ||
        expected_host.creation_time != s.bound_h_creation ||
        expected_host.gate_epoch != s.snap.epoch ||
        expected_host.request_id != s.start_request_id ||
        requirements.expected_gate_epoch != s.snap.epoch ||
        requirements.expected_request_id != s.start_request_id) {
        return s.block_and_fail(GateCode::IdentityMismatch, ERROR_INVALID_DATA, "host identity or gate binding mismatch");
    }

    HostExitSession session(expected_host);
    const HostExitObservation obs = session.observe(timeout_ms, requirements);
    if (obs_out) *obs_out = obs;

    const DWORD hw = WaitForSingleObject(s.bound_h_proc.value, 5000);
    DWORD h_exit = 0;
    const bool h_valid = (hw == WAIT_OBJECT_0) && GetExitCodeProcess(s.bound_h_proc.value, &h_exit);
    if (!obs.success() || hw != WAIT_OBJECT_0 || !h_valid || h_exit != 0) {
        const uint32_t err = obs.raw_exit_code ? obs.raw_exit_code
                                               : (obs.primary.error ? obs.primary.error : ERROR_INVALID_DATA);
        return s.block_and_fail(GateCode::Blocked, err, "host exit observation or handle failed");
    }

    if (custody_receiver) {
        const auto cst = custody_receiver->inspect();
        if (!cst.failure || cst.held != 0 || cst.pinned != 0) {
            return s.block_and_fail(GateCode::Blocked, cst.failure.error ? cst.failure.error : ERROR_BUSY,
                                    "custody receiver still holds client job or failed");
        }
    }

    return s.commit_closed(s.bound_h_pid, s.bound_h_creation);
}

GateResult LifecycleGate::finish_local() {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto &s = *state_;
    if (s.snap.blocked) return make_err(GateCode::Blocked, ERROR_INVALID_STATE, "gate blocked");
    if (s.snap.state != LedgerKind::Accepted || s.h_attached || !s.r_exited ||
        !s.r_exit_info.exit_code_valid || s.r_exit_info.raw_exit_code != 0) {
        return make_err(GateCode::InvalidState, ERROR_INVALID_STATE, "finish_local preconditions unmet");
    }
    return s.commit_closed(0, 0);
}

GateResult LifecycleGate::mark_blocked(GateCode code, uint32_t win32_err, const std::string &detail) {
    std::lock_guard<std::mutex> lock(state_->mutex);
    const GateCode effective = (code == GateCode::Ok) ? GateCode::Blocked : code;
    if (state_->snap.blocked) {
        return make_err(effective, win32_err, detail);
    }
    return state_->block_and_fail(effective, win32_err, detail);
}

GateSnapshot LifecycleGate::query() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->snap;
}

#ifdef FASTGIT_LIFECYCLE_GATE_TESTING
void LifecycleGate::test_fault(Fault fault) {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->injected_fault = fault;
}
#endif

} // namespace gitfs
