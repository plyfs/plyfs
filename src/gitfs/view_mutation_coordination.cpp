// 本机协作式协议：身份、租约、输入台账与关闭屏障均不依赖挂载marker。
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "view_mutation_coordination.h"
#include "client_job_registry.h"
#include <windows.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <algorithm>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>

namespace gitfs {
namespace {
namespace fs = std::filesystem;
struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    explicit Handle(HANDLE h) : value(h == INVALID_HANDLE_VALUE ? nullptr : h) {}
    ~Handle() { if (value) CloseHandle(value); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    void reset(HANDLE h = nullptr) { if (value) CloseHandle(value); value = h == INVALID_HANDLE_VALUE ? nullptr : h; }
};
std::wstring wide(const std::string &text) {
    if (text.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!n) throw std::runtime_error("UTF-16 path");
    std::wstring value(n, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), value.data(), n)) throw std::runtime_error("UTF-16 path");
    return value;
}
std::string hex(const unsigned char *data, size_t size) {
    static const char chars[] = "0123456789abcdef";
    std::string result;
    for (size_t n = 0; n < size; ++n) { result += chars[data[n] >> 4]; result += chars[data[n] & 15]; }
    return result;
}
std::string nonce() {
    unsigned char data[16];
    if (BCryptGenRandom(nullptr, data, sizeof(data), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) throw std::runtime_error("generation nonce");
    return hex(data, sizeof(data));
}
std::string digest(const std::string &bytes) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) throw std::runtime_error("generation SHA256");
    unsigned char hash[32];
    const auto code = BCryptHash(algorithm, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char *>(bytes.data())), static_cast<ULONG>(bytes.size()), hash, sizeof(hash));
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (code != 0) throw std::runtime_error("generation SHA256");
    return hex(hash, sizeof(hash));
}
CoordinationProcessIdentity identity(HANDLE process, uint32_t pid) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return {};
    return {pid, (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime};
}
bool is_projfs_dir_reparse(HANDLE file) {
    BYTE data[MAXIMUM_REPARSE_DATA_BUFFER_SIZE]{};
    DWORD bytes = 0;
    if (!DeviceIoControl(file, FSCTL_GET_REPARSE_POINT, nullptr, 0, data, sizeof(data), &bytes, nullptr)) return false;
    return bytes >= sizeof(ULONG) && *reinterpret_cast<const ULONG *>(data) == 0x9000001Cu;
}
bool is_overlay_volume_reparse(HANDLE file) {
    BYTE data[MAXIMUM_REPARSE_DATA_BUFFER_SIZE]{};
    DWORD bytes = 0;
    if (!DeviceIoControl(file, FSCTL_GET_REPARSE_POINT, nullptr, 0, data, sizeof(data), &bytes, nullptr)) return false;
    if (bytes < 16 || *reinterpret_cast<const ULONG *>(data) != IO_REPARSE_TAG_MOUNT_POINT) return false;
    const USHORT data_len = *reinterpret_cast<const USHORT *>(data + 4);
    const USHORT sub_off = *reinterpret_cast<const USHORT *>(data + 8);
    const USHORT sub_len = *reinterpret_cast<const USHORT *>(data + 10);
    if (data_len < 8 || sub_len == 0 || (sub_len % sizeof(wchar_t)) != 0 || (sub_off % sizeof(wchar_t)) != 0)
        return false;
    if (static_cast<size_t>(sub_off) + sub_len > static_cast<size_t>(data_len) - 8) return false;
    if (16u + static_cast<size_t>(sub_off) + sub_len > bytes) return false;
    std::wstring sub(reinterpret_cast<const wchar_t *>(data + 16 + sub_off), sub_len / sizeof(wchar_t));
    for (wchar_t &c : sub) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + 32);
    }
    return sub.rfind(L"\\device\\volume{", 0) == 0 ||
           sub.rfind(L"\\??\\volume{", 0) == 0 ||
           sub.rfind(L"\\device\\dokan", 0) == 0 ||
           sub.rfind(L"\\device\\winfsp", 0) == 0;
}
std::string directory_identity(const std::wstring &path, bool allow_overlay_leaf = false) {
    Handle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!file.value || !GetFileInformationByHandle(file.value, &info) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        throw std::runtime_error("ordinary repository identity");
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        !is_projfs_dir_reparse(file.value) &&
        !(allow_overlay_leaf && is_overlay_volume_reparse(file.value)))
        throw std::runtime_error("ordinary repository identity");
    return std::to_string(info.dwVolumeSerialNumber) + ":" + std::to_string(info.nFileIndexHigh) + ":" + std::to_string(info.nFileIndexLow);
}
std::string repository_identity(const MutationGitRequest &request) {
    // 目录卷号+文件ID绑定实际对象，路径大小写差异不能产生第二个owner。
    return digest(directory_identity(request.work_tree, request.allow_overlay_work_tree) + "\n" +
                  directory_identity(request.git_dir, false));
}
std::string head_bytes(const MutationGitRequest &request) {
    const auto path = fs::path(request.git_dir) / L"HEAD";
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!file.value || !GetFileInformationByHandle(file.value, &info) || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nNumberOfLinks != 1 || info.nFileSizeHigh || info.nFileSizeLow > 4096) throw std::runtime_error("ordinary HEAD");
    std::string data(info.nFileSizeLow, '\0'); DWORD size = 0;
    if (!ReadFile(file.value, data.data(), static_cast<DWORD>(data.size()), &size, nullptr) || size != data.size()) throw std::runtime_error("read HEAD");
    return data;
}
ProcessRequest command_from_snapshot(const MutationGitResult &result, const std::vector<std::wstring> &arguments) {
    if (!result.success() || result.commands.empty() || result.commands.front().phase != "snapshot") throw std::runtime_error("private snapshot command");
    ProcessRequest command = result.commands.front().request;
    const auto found = std::find(command.arguments.begin(), command.arguments.end(), L"ls-files");
    if (found == command.arguments.end()) throw std::runtime_error("snapshot command boundary");
    command.arguments.erase(found, command.arguments.end());
    command.arguments.insert(command.arguments.end(), arguments.begin(), arguments.end());
    command.input.clear(); return command;
}
bool is_lower_hex40(const std::string &s, std::string *out_lower = nullptr) {
    if (s.size() != 40) return false;
    std::string lower(40, '\0');
    for (size_t i = 0; i < 40; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= '0' && c <= '9') lower[i] = static_cast<char>(c);
        else if (c >= 'a' && c <= 'f') lower[i] = static_cast<char>(c);
        else if (c >= 'A' && c <= 'F') lower[i] = static_cast<char>(c + 32);
        else return false;
    }
    if (out_lower) *out_lower = std::move(lower);
    return true;
}
bool read_ordinary_file_limited(const fs::path &path, size_t max_bytes, std::string *out, DWORD *win32_err = nullptr) {
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file.value) {
        if (win32_err) *win32_err = GetLastError();
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file.value, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nNumberOfLinks != 1 || info.nFileSizeHigh || info.nFileSizeLow > max_bytes) {
        if (win32_err) *win32_err = ERROR_ACCESS_DENIED;
        return false;
    }
    out->assign(info.nFileSizeLow, '\0');
    size_t offset = 0;
    while (offset < out->size()) {
        DWORD count = 0;
        if (!ReadFile(file.value, out->data() + offset, static_cast<DWORD>(out->size() - offset), &count, nullptr) || count == 0) {
            if (win32_err) *win32_err = GetLastError();
            return false;
        }
        offset += count;
    }
    return true;
}
bool safe_ref_relative_path(const std::string &ref, std::wstring *rel_w) {
    if (ref.rfind("refs/", 0) != 0 || ref.size() > 256 || ref.back() == '/') return false;
    if (ref.find("..") != std::string::npos || ref.find('\\') != std::string::npos || ref.find("//") != std::string::npos)
        return false;
    for (unsigned char c : ref) {
        if (c < 0x21u || c > 0x7Eu) return false;
    }
    rel_w->assign(ref.begin(), ref.end());
    std::replace(rel_w->begin(), rel_w->end(), L'/', L'\\');
    return true;
}
bool safe_subdirs_no_reparse(const fs::path &base, const fs::path &rel_file) {
    fs::path cur = base;
    const fs::path parent_rel = rel_file.parent_path();
    for (const auto &part : parent_rel) {
        cur /= part;
        const DWORD attr = GetFileAttributesW(cur.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) return false;
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY) || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    }
    return true;
}
std::string trim_cr_lf(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}
bool resolve_head_oid_native(const std::wstring &git_dir, std::string *head_raw, std::string *oid_out) {
    const fs::path gdir(git_dir);
    std::string raw;
    if (!read_ordinary_file_limited(gdir / L"HEAD", 4096, &raw)) return false;
    *head_raw = raw;

    std::string cur = trim_cr_lf(raw);
    for (int depth = 0; depth < 6; ++depth) {
        if (is_lower_hex40(cur, oid_out)) return true;
        if (cur.rfind("ref:", 0) != 0) return false;
        std::string ref = cur.substr(4);
        size_t first = 0;
        while (first < ref.size() && (ref[first] == ' ' || ref[first] == '\t')) ++first;
        ref = ref.substr(first);
        while (!ref.empty() && (ref.back() == ' ' || ref.back() == '\t')) ref.pop_back();
        std::wstring rel_w;
        if (!safe_ref_relative_path(ref, &rel_w)) return false;

        std::string loose;
        DWORD err = ERROR_SUCCESS;
        const fs::path loose_path = gdir / rel_w;
        if (safe_subdirs_no_reparse(gdir, rel_w) && read_ordinary_file_limited(loose_path, 4096, &loose, &err)) {
            cur = trim_cr_lf(loose);
            continue;
        }
        std::string packed;
        if (!read_ordinary_file_limited(gdir / L"packed-refs", 64u * 1024u * 1024u, &packed))
            return false;
        size_t pos = 0;
        while (pos < packed.size()) {
            const size_t nl = packed.find('\n', pos);
            std::string line = packed.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
            pos = (nl == std::string::npos) ? packed.size() : nl + 1;
            line = trim_cr_lf(line);
            if (line.empty() || line[0] == '#' || line[0] == '^') continue;
            if (line.size() > 41 && line[40] == ' ' && line.compare(41, std::string::npos, ref) == 0) {
                if (is_lower_hex40(line.substr(0, 40), oid_out)) return true;
            }
        }
        return false;
    }
    return false;
}
std::string capture_generation(const MutationGitRequest &request, CoordinationGitRecord &record) {
    if (request.native_index_io) {
        std::string before, head_oid;
        if (!resolve_head_oid_native(request.git_dir, &before, &head_oid)) return {};
        auto empty = request; empty.events.clear();
        record.transaction = apply_view_mutations_git(empty);
        if (!record.transaction.success()) return {};
        std::string after, head_oid_after;
        if (!resolve_head_oid_native(request.git_dir, &after, &head_oid_after) ||
            after != before || head_oid_after != head_oid) return {};
        return digest(before + std::string(1, '\0') + head_oid + "\n" +
                      std::string(1, '\0') + record.transaction.stage_snapshot);
    }
    auto empty = request; empty.events.clear();
    const auto before = head_bytes(request);
    record.transaction = apply_view_mutations_git(empty);
    if (!record.transaction.success()) return {};
    auto command = command_from_snapshot(record.transaction, {L"rev-parse", L"--verify", L"HEAD"});
    auto result = run_process(command);
    record.extra_commands.push_back({"HEAD", std::move(command), std::move(result)});
    const auto &head = record.extra_commands.back().result;
    if (!head.success() || head.out.size() != 41 || head.out.back() != '\n' ||
        !std::all_of(head.out.begin(), head.out.end() - 1, [](unsigned char ch) { return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'); }) ||
        before != head_bytes(request)) return {};
    return digest(before + std::string(1, '\0') + head.out + std::string(1, '\0') + record.transaction.commands.front().result.out);
}

// 协议统一使用显式小端整数和长度前缀，不序列化C++结构体/padding。
struct Wire {
    std::string data; size_t at = 0;
    void put(uint64_t value) { for (unsigned n = 0; n != 8; ++n) data += static_cast<char>(value >> (n * 8)); }
    uint64_t get() {
        if (data.size() - at < 8) throw std::runtime_error("short integer");
        uint64_t value = 0; for (unsigned n = 0; n != 8; ++n) value |= static_cast<uint64_t>(static_cast<unsigned char>(data[at++])) << (n * 8);
        return value;
    }
    void put(const std::string &value) {
        if (value.size() > 256 || value.find('\0') != std::string::npos) throw std::runtime_error("bounded field");
        put(static_cast<uint64_t>(value.size())); data += value;
    }
    std::string text() {
        const auto size = get();
        if (size > 256 || size > data.size() - at) throw std::runtime_error("bounded field");
        auto value = data.substr(at, static_cast<size_t>(size)); at += static_cast<size_t>(size);
        if (value.find('\0') != std::string::npos) throw std::runtime_error("NUL field");
        return value;
    }
    uint32_t u32() { const auto value = get(); if (value > UINT32_MAX) throw std::runtime_error("integer overflow"); return static_cast<uint32_t>(value); }
    void end() { if (at != data.size()) throw std::runtime_error("trailing data"); }
};
std::string encode(const CoordinationMessage &m) {
    Wire w; w.put(0x46474331); w.put(m.version); w.put(static_cast<uint32_t>(m.action)); w.put(m.client.pid); w.put(m.client.creation_time);
    w.put(m.repository); w.put(m.generation); w.put(m.content_generation); w.put(m.operation); w.put(m.lease); w.put(m.epoch); w.put(m.writers_closed ? 1 : 0);
    if (m.allow_generation_change) w.put(1);
    return w.data;
}
CoordinationMessage decode_message(std::string bytes) {
    Wire w{std::move(bytes)}; CoordinationMessage m;
    if (w.get() != 0x46474331) throw std::runtime_error("magic");
    m.version = w.u32(); m.action = static_cast<CoordinationAction>(w.u32()); m.client.pid = w.u32(); m.client.creation_time = w.get();
    m.repository = w.text(); m.generation = w.text(); m.content_generation = w.text(); m.operation = w.text(); m.lease = w.text(); m.epoch = w.get();
    const auto closed = w.get(); if (closed > 1) throw std::runtime_error("boolean"); m.writers_closed = closed != 0;
    if (w.at < w.data.size()) {
        const auto gen_change = w.get(); if (gen_change > 1) throw std::runtime_error("boolean"); m.allow_generation_change = gen_change != 0;
    }
    w.end(); return m;
}
std::string encode(const CoordinationReply &r) {
    Wire w; w.put(0x46475231); w.put(1); w.put(static_cast<uint32_t>(r.code)); w.put(r.system_error); w.put(r.epoch); w.put(r.watermark); w.put(r.acknowledged); w.put(r.lease); w.put(r.detail);
    if (!r.content_generation.empty()) w.put(r.content_generation);
    return w.data;
}
CoordinationReply decode_reply(std::string bytes) {
    Wire w{std::move(bytes)}; CoordinationReply r;
    if (w.get() != 0x46475231 || w.get() != 1) throw std::runtime_error("reply version");
    const auto code = w.u32(); if (code > static_cast<uint32_t>(CoordinationCode::SourceUnavailable)) throw std::runtime_error("reply code");
    r.code = static_cast<CoordinationCode>(code); r.system_error = w.u32(); r.epoch = w.get(); r.watermark = w.get(); r.acknowledged = w.get(); r.lease = w.text(); r.detail = w.text();
    if (w.at < w.data.size()) r.content_generation = w.text();
    w.end(); return r;
}
// 每次只有一个待决IO；取消后取得最终完成再释放OVERLAPPED和缓冲。
bool io(HANDLE pipe, bool writing, std::string &bytes, uint32_t timeout, HANDLE peer = nullptr) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr)); if (!event.value) return false;
    OVERLAPPED ov{}; ov.hEvent = event.value;
    if (!writing) bytes.resize(4096);
    DWORD size = 0;
    BOOL ok = writing ? WriteFile(pipe, bytes.data(), static_cast<DWORD>(bytes.size()), &size, &ov) : ReadFile(pipe, bytes.data(), static_cast<DWORD>(bytes.size()), &size, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        HANDLE handles[] = {event.value, peer};
        const auto wait = WaitForMultipleObjects(peer ? 2 : 1, handles, FALSE, timeout);
        if (wait != WAIT_OBJECT_0) { CancelIoEx(pipe, &ov); GetOverlappedResult(pipe, &ov, &size, TRUE); SetLastError(wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_OPERATION_ABORTED); return false; }
        ok = GetOverlappedResult(pipe, &ov, &size, FALSE);
    }
    if (!ok || (writing && size != bytes.size())) return false;
    if (!writing) bytes.resize(size);
    return true;
}
} // namespace

CoordinationProcessIdentity coordination_current_process() { return identity(GetCurrentProcess(), GetCurrentProcessId()); }
CoordinationMessage coordination_begin_message(const CoordinationEndpoint &endpoint, const std::string &operation) {
    CoordinationMessage m; m.client = coordination_current_process(); m.repository = endpoint.repository; m.generation = endpoint.generation;
    m.content_generation = endpoint.content_generation; m.operation = operation; return m;
}
CoordinationReply coordination_exchange(const CoordinationEndpoint &endpoint, const CoordinationMessage &message, uint32_t timeout_ms) {
    CoordinationReply reply;
    try {
        if (!timeout_ms || timeout_ms > 60000 || endpoint.pipe.rfind(L"\\\\.\\pipe\\fastgit-sl4-", 0) != 0 || endpoint.pipe.size() > 200) { reply.code = CoordinationCode::Binding; return reply; }
        const auto deadline = GetTickCount64() + timeout_ms;
        auto remaining = [&]() -> uint32_t { const auto now = GetTickCount64(); return now >= deadline ? 0 : static_cast<uint32_t>(deadline - now); };
        Handle pipe;
        for (;;) {
            pipe.reset(CreateFileW(endpoint.pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
            if (pipe.value) break;
            const auto error = GetLastError();
            const auto left = remaining();
            if (error != ERROR_PIPE_BUSY || !left || !WaitNamedPipeW(endpoint.pipe.c_str(), left)) {
                reply.system_error = error; return reply;
            }
        }
        ULONG pid = 0;
        if (!GetNamedPipeServerProcessId(pipe.value, &pid)) { reply.code = CoordinationCode::Identity; reply.system_error = GetLastError(); return reply; }
        Handle owner(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
        if (!owner.value || !(identity(owner.value, pid) == endpoint.owner) || WaitForSingleObject(owner.value, 0) != WAIT_TIMEOUT) { reply.code = CoordinationCode::Identity; return reply; }
        DWORD mode = PIPE_READMODE_MESSAGE;
        if (!SetNamedPipeHandleState(pipe.value, &mode, nullptr, nullptr)) { reply.system_error = GetLastError(); return reply; }
        auto bytes = encode(message);
        if (!io(pipe.value, true, bytes, remaining(), owner.value) || !io(pipe.value, false, bytes, remaining(), owner.value)) { reply.system_error = GetLastError(); return reply; }
        reply = decode_reply(std::move(bytes));
        bytes = "A"; if (!io(pipe.value, true, bytes, remaining(), owner.value)) { reply.code = CoordinationCode::Unavailable; reply.system_error = GetLastError(); }
        return reply;
    } catch (const std::exception &e) { reply.code = CoordinationCode::Protocol; reply.detail = e.what(); return reply; }
}

CoordinationSetAllResult coordination_set_all(const MutationGitRequest &request) {
    CoordinationSetAllResult result;
    try {
        if (request.native_index_io) {
            result.preparation = apply_set_all_skip_worktree_native(request);
            result.writers_closed = result.preparation.writers_closed;
            result.success = result.preparation.success();
            result.detail = result.success
                ? "native set_all closed"
                : (result.preparation.detail.empty() ? "native set_all failed" : result.preparation.detail);
            return result;
        }
        auto empty = request; empty.events.clear(); result.preparation = apply_view_mutations_git(empty);
        result.writers_closed = result.preparation.writers_closed;
        if (!result.preparation.success()) { result.detail = "set_all preparation failed"; return result; }
        auto snapshot = command_from_snapshot(result.preparation, {L"ls-files", L"--full-name", L"-z"});
        for (auto &edit : snapshot.environment) if (edit.key == L"GIT_INDEX_FILE") edit.value = request.index;
        auto read = run_process(snapshot); result.writers_closed = read.tree_complete;
        result.commands.push_back({"set_all/read", snapshot, read});
        if (!read.success() || (!read.out.empty() && read.out.back() != '\0')) { result.detail = "set_all tracked snapshot failed"; return result; }
        auto update = command_from_snapshot(result.preparation, {L"update-index", L"--skip-worktree", L"-z", L"--stdin"});
        for (auto &edit : update.environment) if (edit.key == L"GIT_INDEX_FILE") edit.value = request.index;
        update.input = read.out;
        auto applied = run_process(update); result.writers_closed = applied.tree_complete;
        result.commands.push_back({"set_all/update", std::move(update), std::move(applied)});
        result.success = result.commands.back().result.success(); result.detail = result.success ? "set_all commands closed" : "set_all update failed";
    } catch (const std::exception &e) { result.detail = e.what(); }
    return result;
}

struct ViewMutationCoordination::State {
    struct ClientJob { Handle job, port, process; bool assigned = false; };
    explicit State(CoordinationOptions value) : options(std::move(value)) {}
    CoordinationOptions options;
    mutable std::mutex mutex;
    mutable std::condition_variable changed;
    CoordinationStatus status;
    CoordinationEndpoint endpoint;
    Handle pipe, wake, client_process, owner_guard;
    std::unique_ptr<ClientJob> client_job;
    std::vector<std::unique_ptr<ClientJob>> retired_jobs;
    std::unique_ptr<jobs::CustodyRegistry> custody;
    jobs::Identity custody_g;
    Handle custody_g_process, control_pipe, control_cancel;
    std::mutex control_mutex;
    uint64_t active_job_id = 0;
    std::vector<uint64_t> retired_job_ids;
    uint64_t owner_sequence = 0, next_attempt = 0;
    uint64_t baseline_source_epoch = 0, last_source_barrier_seq = 0, last_source_delivered_count = 0;
    uint64_t lease_begin_delivered = 0, lease_begin_barrier_seq = 0;
    struct PendingBegin {
        bool active = false;
        uint64_t attempt = 0, epoch = 0, watermark = 0;
        CoordinationProcessIdentity client;
        std::string operation;
    } pending_begin;
    CoordinationProcessIdentity client;
    std::string operation, lease;
    std::set<std::string> used_operations;
    ULONGLONG lease_deadline = 0;
    bool lease_allows_generation_change = false, lease_absorbing_mutations = false;
    bool started = false, closing = false, management_closed = false;
    std::thread worker, server;

    void sync_barrier_status() {
        status.source_barrier_epoch = baseline_source_epoch;
        status.last_source_barrier_seq = last_source_barrier_seq;
        status.last_source_delivered_count = last_source_delivered_count;
    }
    void sync_custody_status() {
        status.custody_enabled = options.custody.enabled;
        status.owner_sequence = owner_sequence;
        status.active_job_id = active_job_id;
        sync_barrier_status();
        if (!custody) return;
        const auto cst = custody->inspect();
        status.custody_epoch = cst.epoch;
        status.custody_revision = cst.revision;
        status.custody_confirmed_revision = cst.confirmed_revision;
        status.custody_held_jobs = cst.held;
        status.custody_released_jobs = cst.released;
        if (cst.failure.error && !status.client_job_error) status.client_job_error = cst.failure.error;
    }
    bool control_exchange(const jobs::CustodyControlFrame &req, jobs::CustodyControlFrame &resp, bool allow_after_cancel = false) {
        std::lock_guard clock(control_mutex);
        if (!control_pipe.value) return false;
        if (!allow_after_cancel && control_cancel.value && WaitForSingleObject(control_cancel.value, 0) == WAIT_OBJECT_0) {
            SetLastError(ERROR_OPERATION_ABORTED);
            return false;
        }
        auto transfer_ctrl = [&](bool writing, void *buf, DWORD sz) -> bool {
            Handle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!ev.value) return false;
            OVERLAPPED ov{}; ov.hEvent = ev.value;
            DWORD n = 0;
            BOOL ok = writing ? WriteFile(control_pipe.value, buf, sz, &n, &ov)
                              : ReadFile(control_pipe.value, buf, sz, &n, &ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) {
                HANDLE handles[3]{}; DWORD count = 0;
                handles[count++] = ev.value;
                if (custody_g_process.value) handles[count++] = custody_g_process.value;
                if (!allow_after_cancel && control_cancel.value) handles[count++] = control_cancel.value;
                const auto w = WaitForMultipleObjects(count, handles, FALSE, options.custody.control_timeout_ms);
                if (w != WAIT_OBJECT_0) {
                    CancelIoEx(control_pipe.value, &ov);
                    GetOverlappedResult(control_pipe.value, &ov, &n, TRUE);
                    SetLastError(w == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_OPERATION_ABORTED);
                    return false;
                }
                ok = GetOverlappedResult(control_pipe.value, &ov, &n, FALSE);
            }
            return ok && n == sz;
        };
        auto copy = req;
        if (!transfer_ctrl(true, &copy, sizeof(copy))) return false;
        if (!transfer_ctrl(false, &resp, sizeof(resp))) return false;
        return resp.magic == req.magic && resp.version == req.version && resp.op == req.op;
    }
    void cleanup_retired_custody(bool allow_after_cancel) {
        if (!custody) return;
        std::vector<uint64_t> ids;
        { std::lock_guard lock(mutex); ids = retired_job_ids; }
        for (const auto id : ids) {
            bool live = true;
            if (!custody->is_client_live(id, live) || live) continue;
            custody->wait_job_wakeup(id, 0);
            jobs::CustodySeal seal{};
            if (!custody->seal(id, seal)) continue;
            jobs::CustodyControlFrame req{}, resp{};
            req.op = jobs::CustodyControlOp::ReleaseCustody;
            req.seal = seal;
            if (!control_exchange(req, resp, allow_after_cancel) || resp.code != 0) continue;
            if (!custody->collect(control_pipe.value, resp.released)) continue;
            std::lock_guard lock(mutex);
            const auto pos = std::find(retired_job_ids.begin(), retired_job_ids.end(), id);
            if (pos != retired_job_ids.end()) {
                retired_job_ids.erase(pos);
                ++status.closed_client_jobs;
                ++owner_sequence;
                sync_custody_status();
                trace("custody-job-collected");
            }
        }
    }

    DWORD job_count(HANDLE job) {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
        if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &info, sizeof(info), nullptr)) throw std::runtime_error("client Job accounting");
        return info.ActiveProcesses;
    }
    void drain_job(ClientJob &item) {
        if (!item.assigned) return;
        // 消息只作唤醒；最终状态必须来自实际accounting。API故障不假称已关闭。
        bool terminated = false;
        for (;;) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
            if (!QueryInformationJobObject(item.job.value, JobObjectBasicAccountingInformation, &info, sizeof(info), nullptr)) {
                const auto error = GetLastError(); std::lock_guard lock(mutex);
                status.client_job_error = error; fail(CoordinationCode::Internal, "client Job accounting unavailable; close remains blocked");
            } else {
                if (!info.ActiveProcesses) break;
                if (!terminated) {
                    terminated = TerminateJobObject(item.job.value, ERROR_PROCESS_ABORTED) != FALSE;
                    if (!terminated) { const auto error = GetLastError(); std::lock_guard lock(mutex); status.client_job_error = error; fail(CoordinationCode::Internal, "terminate owned client Job failed; close remains blocked"); }
                }
            }
            DWORD message = 0; ULONG_PTR key = 0; LPOVERLAPPED value = nullptr;
            GetQueuedCompletionStatus(item.port.value, &message, &key, &value, 1000);
        }
        item.assigned = false;
        std::lock_guard lock(mutex); ++status.closed_client_jobs; trace("client-job-zero", CoordinationCode::Ok, client);
    }
    void cleanup_retired(bool wait) {
        for (auto it = retired_jobs.begin(); it != retired_jobs.end();) {
            if (wait) WaitForSingleObject((*it)->process.value, INFINITE);
            if (WaitForSingleObject((*it)->process.value, 0) != WAIT_OBJECT_0) { ++it; continue; }
            drain_job(**it); it = retired_jobs.erase(it);
        }
    }

    void trace(const std::string &action, CoordinationCode code = CoordinationCode::Ok,
               CoordinationProcessIdentity peer = {}, const std::string &op = {}) {
        status.trace.push_back({status.trace.size() + 1, status.epoch, status.begin_watermark,
            peer, code, action, op.empty() ? operation : op, lease});
        changed.notify_all();
    }
    void fail(CoordinationCode code, const std::string &detail) {
        if (status.failure == CoordinationCode::Ok) { status.failure = code; status.detail = detail; }
        if (!closing) status.phase = CoordinationPhase::Failed;
        changed.notify_all();
        trace("failed", code, client);
    }
    std::string capture(const std::string &phase) {
        CoordinationGitRecord record; record.phase = phase;
        const auto value = capture_generation(options.git, record);
        std::lock_guard lock(mutex); status.git.push_back(std::move(record));
        return value;
    }
    void apply_normal(std::vector<size_t> indexes, std::vector<ViewMutation> events) {
        try {
#ifdef FASTGIT_COORDINATION_TESTING
            if (options.test_hook) options.test_hook(CoordinationTestPoint::BeforeNormal);
#endif
            { std::lock_guard lock(mutex);
                if (closing || status.failure != CoordinationCode::Ok) {
                    for (const auto index : indexes) status.inputs[index].state = CoordinationInputState::Failed;
                    status.inflight = false; changed.notify_all(); return;
                }
            }
            const auto before = capture("normal/before");
            if (before.empty() || before != endpoint.content_generation || repository_identity(options.git) != endpoint.repository) {
                std::lock_guard lock(mutex); fail(CoordinationCode::Generation, "normal content generation changed");
            } else {
                auto request = options.git; request.events = std::move(events);
                auto result = apply_view_mutations_git(request);
                const bool ok = result.success(); const auto paths = result.plan.paths;
                std::string err_msg;
                if (!ok) {
                    err_msg = "normal txn failed err=" + std::to_string(static_cast<int>(result.error)) +
                              " sys=" + std::to_string(result.system_error) +
                              " plan=" + std::to_string(static_cast<int>(result.plan.error)) +
                              ":" + result.detail;
                    if (!result.plan.detail.empty()) err_msg += "|" + result.plan.detail;
                    err_msg.erase(std::remove(err_msg.begin(), err_msg.end(), '\0'), err_msg.end());
                    if (err_msg.size() > 200) err_msg.resize(200);
                }
                { std::lock_guard lock(mutex); status.git.push_back({"normal/apply", std::move(result), {}}); }
                const auto after = ok ? capture("normal/after") : std::string{};
#ifdef FASTGIT_COORDINATION_TESTING
                if (options.test_hook) options.test_hook(CoordinationTestPoint::BeforeNormalAck);
#endif
                std::lock_guard lock(mutex);
                if (!ok) fail(CoordinationCode::Transaction, err_msg);
                else if (after.empty() || after != endpoint.content_generation) fail(CoordinationCode::Generation, "normal postcondition generation changed");
                else {
                    // 发布事实先保留；源失效不能让已发布事务伪造消费者健康/确认。
                    status.visible_paths.insert(status.visible_paths.end(), paths.begin(), paths.end());
                    std::sort(status.visible_paths.begin(), status.visible_paths.end());
                    status.visible_paths.erase(std::unique(status.visible_paths.begin(), status.visible_paths.end()), status.visible_paths.end());
                    if (status.failure == CoordinationCode::Ok) {
                        for (const auto index : indexes) { status.inputs[index].state = CoordinationInputState::Acknowledged; ++status.acknowledged; }
                        trace("normal-acknowledged");
                    } else trace("normal-published-without-ack", status.failure);
                }
            }
        } catch (const std::exception &e) { std::lock_guard lock(mutex); fail(CoordinationCode::Internal, e.what()); }
        std::lock_guard lock(mutex);
        for (const auto index : indexes) if (status.inputs[index].state == CoordinationInputState::Processing) status.inputs[index].state = CoordinationInputState::Failed;
        if (options.compact_acknowledged && status.failure == CoordinationCode::Ok) {
            status.inputs.erase(
                std::remove_if(status.inputs.begin(), status.inputs.end(),
                               [](const CoordinationInput &item) { return item.state == CoordinationInputState::Acknowledged; }),
                status.inputs.end());
            if (status.trace.size() > 256) {
                status.trace.erase(status.trace.begin(), status.trace.begin() + static_cast<ptrdiff_t>(status.trace.size() - 256));
            }
            if (status.git.size() > 256) {
                status.git.erase(status.git.begin(), status.git.begin() + static_cast<ptrdiff_t>(status.git.size() - 256));
            }
        }
        status.inflight = false; changed.notify_all();
    }
    void worker_loop() {
        std::unique_lock lock(mutex);
        for (;;) {
            changed.wait(lock, [&] {
                return closing || ((status.phase == CoordinationPhase::Running || status.phase == CoordinationPhase::Quiescing) &&
                    std::any_of(status.inputs.begin(), status.inputs.end(), [](const auto &input) { return input.state == CoordinationInputState::Pending; }));
            });
            if (closing) break;
            if (options.batch_coalesce_ms > 0 && status.phase == CoordinationPhase::Running && !closing) {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.batch_coalesce_ms);
                const size_t flush_threshold = std::max<size_t>(1, options.input_limit / 2);
                changed.wait_until(lock, deadline, [&] {
                    return closing || status.phase != CoordinationPhase::Running || status.inputs.size() >= flush_threshold;
                });
                if (closing) break;
            }
            std::vector<size_t> indexes; std::vector<ViewMutation> events;
            for (size_t n = 0; n < status.inputs.size(); ++n) if (status.inputs[n].state == CoordinationInputState::Pending) {
                indexes.push_back(n); events.push_back(status.inputs[n].event); status.inputs[n].state = CoordinationInputState::Processing;
            }
            if (indexes.empty()) continue;
            status.inflight = true; trace("normal-started");
            lock.unlock(); apply_normal(std::move(indexes), std::move(events)); lock.lock();
        }
        status.worker_exited = true; trace("worker-exited");
    }
    CoordinationReply reply(CoordinationCode code, const std::string &detail = {}) const {
        return {code, 0, status.epoch, status.begin_watermark, status.acknowledged, lease, detail, endpoint.content_generation};
    }
    CoordinationReply handle(const CoordinationMessage &message, CoordinationProcessIdentity actual) {
        std::unique_lock lock(mutex);
        auto reject = [&](CoordinationCode code, const char *reason) { trace(reason, code, actual, message.operation); return reply(code, reason); };
        if (message.version != 1 ||
            (message.action != CoordinationAction::Begin && message.action != CoordinationAction::End &&
             message.action != CoordinationAction::Fail && message.action != CoordinationAction::Query) ||
            message.operation.empty() || message.operation.size() > 64) return reject(CoordinationCode::Protocol, "protocol-rejected");
        if (!(message.client == actual)) return reject(CoordinationCode::Identity, "client-identity-rejected");
        if (message.repository != endpoint.repository) return reject(CoordinationCode::Binding, "repository-rejected");
        if (message.generation != endpoint.generation) return reject(CoordinationCode::Stale, "generation-rejected");
        if (message.action == CoordinationAction::Query) {
            if (actual.pid == endpoint.owner.pid || (options.custody.enabled && actual.pid == custody_g.pid))
                return reject(CoordinationCode::Identity, actual.pid == endpoint.owner.pid ? "owner-cannot-be-client" : "supervisor-cannot-be-client");
            if (!message.lease.empty() || message.epoch || message.writers_closed || message.allow_generation_change)
                return reject(CoordinationCode::Protocol, "query-fields-rejected");
            if (closing) return reject(CoordinationCode::Closed, "query-closed");
            if (status.failure != CoordinationCode::Ok) return reject(status.failure, "query-failed");
            trace("endpoint-queried", CoordinationCode::Ok, actual, message.operation);
            return reply(CoordinationCode::Ok, "endpoint-active");
        }
        if (message.content_generation != endpoint.content_generation) return reject(CoordinationCode::Stale, "generation-rejected");
        if (message.action == CoordinationAction::Begin) {
            if (actual.pid == endpoint.owner.pid || (options.custody.enabled && actual.pid == custody_g.pid))
                return reject(CoordinationCode::Identity, actual.pid == endpoint.owner.pid ? "owner-cannot-be-client" : "supervisor-cannot-be-client");
            if (closing || management_closed) return reject(CoordinationCode::Closed, "begin-closed");
            if (used_operations.count(message.operation)) return reject(CoordinationCode::Stale, "operation-replayed");
            if (status.phase == CoordinationPhase::Failed && status.failure != CoordinationCode::Ok)
                return reject(status.failure, "begin-failed");
            if (status.phase != CoordinationPhase::Running || status.lease_active || pending_begin.active) return reject(CoordinationCode::Busy, "begin-busy");
            if (!message.lease.empty() || message.epoch || message.writers_closed) return reject(CoordinationCode::Protocol, "begin-fields-rejected");
            used_operations.insert(message.operation);
            operation = message.operation; status.phase = CoordinationPhase::Quiescing;
            status.begin_watermark = status.accepted; ++status.epoch;
            if (options.custody.enabled) {
                pending_begin = {true, ++next_attempt, status.epoch, status.begin_watermark, actual, message.operation};
                ++owner_sequence; sync_custody_status();
            }
            trace("begin-quiescing", CoordinationCode::Ok, actual);
            auto clear_pending = [&] {
                if (options.custody.enabled && pending_begin.active) {
                    pending_begin.active = false; ++owner_sequence; sync_custody_status();
                }
            };
            const auto ready = changed.wait_for(lock, std::chrono::milliseconds(options.lease_timeout_ms), [&] {
                return closing || management_closed || status.failure != CoordinationCode::Ok || (!status.inflight &&
                    std::none_of(status.inputs.begin(), status.inputs.end(), [](const auto &input) { return input.state == CoordinationInputState::Pending; }));
            });
            if (!ready) { clear_pending(); fail(CoordinationCode::Timeout, "begin drain deadline"); return reply(CoordinationCode::Timeout); }
            if (closing || management_closed) { clear_pending(); return reject(CoordinationCode::Closed, "begin-drain-closed"); }
            if (status.failure != CoordinationCode::Ok || status.acknowledged != status.begin_watermark) {
                clear_pending();
                return reject(status.failure == CoordinationCode::Ok ? CoordinationCode::AmbiguousInput : status.failure, "begin-watermark-failed");
            }
            if (options.input_domain == CoordinationInputDomain::ProvenSourceBarrier) {
                if (!options.source_barrier) {
                    clear_pending();
                    fail(CoordinationCode::SourceUnavailable, "missing source barrier");
                    return reply(CoordinationCode::SourceUnavailable, status.detail);
                }
                const auto timeout = std::chrono::milliseconds(options.source_barrier_timeout_ms);
                lock.unlock();
                const auto b1 = options.source_barrier->fence(timeout);
                lock.lock();
                if (closing || management_closed) { clear_pending(); return reject(CoordinationCode::Closed, "begin-barrier-closed"); }
                if (status.failure != CoordinationCode::Ok) { clear_pending(); return reject(status.failure, "begin-barrier-source-failed"); }
                if (!b1 || !b1.snapshot.healthy || b1.snapshot.dropped_count != 0 ||
                    b1.snapshot.source_epoch != baseline_source_epoch ||
                    b1.snapshot.barrier_sequence <= last_source_barrier_seq) {
                    clear_pending();
                    fail(CoordinationCode::SourceUnavailable, b1.detail.empty() ? "begin source barrier failed" : b1.detail);
                    return reply(CoordinationCode::SourceUnavailable, status.detail);
                }
                if (status.accepted != status.begin_watermark ||
                    std::any_of(status.inputs.begin(), status.inputs.end(), [](const auto &input) {
                        return input.state == CoordinationInputState::Quarantined;
                    })) {
                    clear_pending();
                    fail(CoordinationCode::AmbiguousInput, "async mutation arrived during Begin source barrier");
                    return reply(CoordinationCode::AmbiguousInput, status.detail);
                }
                lease_begin_delivered = b1.snapshot.delivered_count;
                lease_begin_barrier_seq = b1.snapshot.barrier_sequence;
                last_source_barrier_seq = b1.snapshot.barrier_sequence;
                last_source_delivered_count = b1.snapshot.delivered_count;
                ++status.source_barrier_passes;
                sync_barrier_status();
                trace("begin-source-barrier-proven", CoordinationCode::Ok, actual);
            }
            lock.unlock();
#ifdef FASTGIT_COORDINATION_TESTING
            if (options.test_hook) options.test_hook(CoordinationTestPoint::BeforeBeginCapture);
#endif
            const auto content = capture("begin/generation"); const auto repo = repository_identity(options.git); lock.lock();
            if (closing || management_closed) { clear_pending(); return reject(CoordinationCode::Closed, "begin-capture-closed"); }
            if (status.failure != CoordinationCode::Ok) { clear_pending(); return reject(status.failure, "begin-capture-source-failed"); }
            if (content.empty() || content != endpoint.content_generation || repo != endpoint.repository) {
                clear_pending(); fail(CoordinationCode::Generation, "begin generation changed"); return reply(CoordinationCode::Generation);
            }
            client_process.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, actual.pid));
            if (!client_process.value || !(identity(client_process.value, actual.pid) == actual) || WaitForSingleObject(client_process.value, 0) != WAIT_TIMEOUT) {
                client_process.reset(); clear_pending(); fail(CoordinationCode::Abandoned, "client exited before lease confirmation"); return reply(CoordinationCode::Abandoned);
            }
            if (!options.custody.enabled) {
                if (options.input_domain == CoordinationInputDomain::ProvenSourceBarrier &&
                    (status.accepted != status.begin_watermark ||
                     std::any_of(status.inputs.begin(), status.inputs.end(), [](const auto &input) {
                         return input.state == CoordinationInputState::Quarantined;
                     }))) {
                    client_process.reset();
                    fail(CoordinationCode::AmbiguousInput, "async mutation arrived during Begin capture");
                    return reply(CoordinationCode::AmbiguousInput, status.detail);
                }
                client = actual; lease = nonce(); status.lease_visible_paths = status.visible_paths;
                // 所有可失败准备先于Assign；一旦加入即由owner台账持有，不能静默回退。
                client_job = std::make_unique<ClientJob>();
                client_job->job.reset(CreateJobObjectW(nullptr, nullptr));
                client_job->port.reset(CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1));
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{}; limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                JOBOBJECT_ASSOCIATE_COMPLETION_PORT port{client_job.get(), client_job->port.value};
                if (!client_job->job.value || !client_job->port.value ||
                    !SetInformationJobObject(client_job->job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
                    !SetInformationJobObject(client_job->job.value, JobObjectAssociateCompletionPortInformation, &port, sizeof(port)) ||
                    !AssignProcessToJobObject(client_job->job.value, client_process.value)) {
                    status.client_job_error = GetLastError(); client_job.reset(); client_process.reset();
                    fail(CoordinationCode::Internal, "client Job assignment failed; lease not confirmed"); return reply(CoordinationCode::Internal);
                }
                client_job->assigned = true; ++status.assigned_client_jobs;
                status.lease_active = true;
                lease_allows_generation_change = message.allow_generation_change;
                lease_absorbing_mutations = message.allow_generation_change;
                lease_deadline = GetTickCount64() + options.lease_timeout_ms;
                status.phase = CoordinationPhase::Leased; trace("lease-confirmed", CoordinationCode::Ok, actual);
                return reply(CoordinationCode::Ok, "pre-management watermark drained");
            }
            auto reserved_lease = nonce();
            auto reserved_visible = status.visible_paths;
            const auto my_attempt = pending_begin.attempt;
            const auto expected_owner_seq = owner_sequence;
#if defined(FASTGIT_COORDINATION_TESTING) && defined(FASTGIT_CLIENT_JOB_REGISTRY_TESTING)
            const auto fault_to_inject = options.test_custody_fault;
            options.test_custody_fault = 0;
#endif
            lock.unlock();

            jobs::CustodyDelivery delivery{};
#if defined(FASTGIT_COORDINATION_TESTING) && defined(FASTGIT_CLIENT_JOB_REGISTRY_TESTING)
            if (fault_to_inject) custody->test_fault(static_cast<jobs::CustodyRegistry::Fault>(fault_to_inject));
#endif
            auto jr = custody->prepare(client_process.value, delivery);
            const uint64_t created_job_id = delivery.binding.id;
            if (jr) {
                jobs::CustodyControlFrame adopt_req{}, adopt_resp{};
                adopt_req.op = jobs::CustodyControlOp::Adopt;
                adopt_req.delivery = delivery;
                if (!control_exchange(adopt_req, adopt_resp)) jr = {jobs::Code::Unavailable, GetLastError(), "control adopt exchange"};
                else if (adopt_resp.code != 0) jr = {static_cast<jobs::Code>(adopt_resp.code), adopt_resp.error, "G adopt rejected"};
                else jr = custody->acknowledge(control_pipe.value, adopt_resp.ack);
            }
            if (jr) jr = custody->assign(created_job_id);
            if (!jr) {
                if (created_job_id) custody->retire(created_job_id);
                lock.lock();
                if (created_job_id) retired_job_ids.push_back(created_job_id);
                client_process.reset();
                clear_pending();
                status.client_job_error = jr.error;
                fail(CoordinationCode::Internal, jr.stage.empty() ? "custody prepare/assign failed" : jr.stage);
                sync_custody_status();
                return reply(status.failure, status.detail);
            }

            jobs::CustodyProofDelivery proof_delivery{};
            jobs::CustodyControlFrame verify_resp{};
            jr = custody->export_proof(proof_delivery);
            const bool proof_exported = proof_delivery.copied > 0;
            if (jr) {
                jobs::CustodyControlFrame verify_req{};
                verify_req.op = jobs::CustodyControlOp::VerifyProof;
                verify_req.proof_delivery = proof_delivery;
                if (!control_exchange(verify_req, verify_resp)) jr = {jobs::Code::Unavailable, GetLastError(), "control verify_proof exchange"};
                else if (verify_resp.code != 0) jr = {static_cast<jobs::Code>(verify_resp.code), verify_resp.error, "G verify_proof rejected"};
            }
#ifdef FASTGIT_COORDINATION_TESTING
            if (jr && options.test_hook) options.test_hook(CoordinationTestPoint::BeforeCustodyCommit);
#endif
            CoordinationCode commit_err = CoordinationCode::Ok;
            std::string commit_detail;
            lock.lock();
            if (!jr) {
                commit_err = CoordinationCode::Internal;
                commit_detail = jr.stage;
                status.client_job_error = jr.error;
            } else if (closing || management_closed) {
                commit_err = CoordinationCode::Closed;
                commit_detail = "begin-commit-closed";
            } else if (status.failure != CoordinationCode::Ok) {
                commit_err = status.failure;
                commit_detail = status.detail;
            } else if (!pending_begin.active || pending_begin.attempt != my_attempt ||
                       owner_sequence != expected_owner_seq ||
                       status.accepted != pending_begin.watermark ||
                       status.acknowledged != pending_begin.watermark ||
                       status.phase != CoordinationPhase::Quiescing || status.lease_active) {
                commit_err = CoordinationCode::Generation;
                commit_detail = "begin commit state changed after proof ACK";
            } else if (std::any_of(status.inputs.begin(), status.inputs.end(), [](const auto &input) {
                           return input.state == CoordinationInputState::Quarantined;
                       })) {
                commit_err = CoordinationCode::AmbiguousInput;
                commit_detail = "input quarantined before commit";
            } else {
                const auto cr = custody->commit_proof_for_begin(
                    control_pipe.value, verify_resp.proof_ack, proof_delivery.revision, created_job_id);
                if (!cr) {
                    commit_err = CoordinationCode::Internal;
                    commit_detail = cr.stage && *cr.stage ? cr.stage : "custody commit rejected";
                    status.client_job_error = cr.error;
                } else {
                    client = actual;
                    lease = std::move(reserved_lease);
                    status.lease_visible_paths = std::move(reserved_visible);
                    active_job_id = created_job_id;
                    ++status.assigned_client_jobs;
                    status.lease_active = true;
                    lease_allows_generation_change = message.allow_generation_change;
                    lease_absorbing_mutations = message.allow_generation_change;
                    lease_deadline = GetTickCount64() + options.lease_timeout_ms;
                    status.phase = CoordinationPhase::Leased;
                    pending_begin.active = false;
                    ++owner_sequence;
                    sync_custody_status();
                    trace("lease-confirmed", CoordinationCode::Ok, actual);
                }
            }
            if (commit_err != CoordinationCode::Ok) {
                custody->retire(created_job_id);
                retired_job_ids.push_back(created_job_id);
                client_process.reset();
                clear_pending();
                if (commit_err != CoordinationCode::Closed) fail(commit_err, commit_detail);
                sync_custody_status();
            }
            lock.unlock();

            if (proof_exported) {
                jobs::CustodyControlFrame rel_req{}, rel_resp{};
                rel_req.op = jobs::CustodyControlOp::ReleaseProof;
                if (control_exchange(rel_req, rel_resp, true) && rel_resp.code == 0) {
                    custody->release_proof(control_pipe.value, rel_resp.proof_release);
                }
            }
            lock.lock();
            sync_custody_status();
            return reply(commit_err, commit_err == CoordinationCode::Ok ? "pre-management watermark drained" : commit_detail);
        }
        if (!status.lease_active || !(client == actual) || message.operation != operation || message.lease != lease || message.epoch != status.epoch)
            return reject(CoordinationCode::Stale, "lease-rejected");
        if (GetTickCount64() >= lease_deadline && status.failure == CoordinationCode::Ok)
            fail(CoordinationCode::Timeout, "lease expired before End/Fail confirmation");
        if (!message.writers_closed) return reject(CoordinationCode::Protocol, "writers-not-closed");
        if (message.allow_generation_change != lease_allows_generation_change)
            return reject(CoordinationCode::Protocol, "lease-mode-mismatch");
        bool writers_ok = false;
        if (options.custody.enabled) {
            DWORD active_count = 0; bool client_live = false;
            writers_ok = active_job_id && custody->check_active_count(active_job_id, active_count) &&
                         custody->is_client_live(active_job_id, client_live) && active_count == 1 && client_live;
        } else {
            writers_ok = client_job && job_count(client_job->job.value) == 1 && WaitForSingleObject(client_process.value, 0) == WAIT_TIMEOUT;
        }
        if (!writers_ok) return reject(CoordinationCode::Protocol, "client-job-still-has-writers");
        trace(message.action == CoordinationAction::End ? "end-confirmed" : "fail-confirmed", CoordinationCode::Ok, actual);
        // 只有匹配且已关闭写者的End/Fail才释放租约。End本身不证明异步输入排空。
        status.lease_active = false;
        const bool gen_change_lease = lease_allows_generation_change;
        lease_allows_generation_change = false;
        if (options.custody.enabled && active_job_id) {
            custody->retire(active_job_id);
            retired_job_ids.push_back(active_job_id);
            active_job_id = 0;
            client_process.reset();
            ++owner_sequence;
            sync_custody_status();
        }
        if (!gen_change_lease || closing || message.action == CoordinationAction::Fail || status.failure != CoordinationCode::Ok) {
            lease_absorbing_mutations = false;
        }
        if (closing) return reply(CoordinationCode::Closed, "owner closing; no reconciliation");
        if (message.action == CoordinationAction::Fail) { fail(CoordinationCode::ClientFailed, "client management failed"); return reply(CoordinationCode::ClientFailed); }
        if (status.failure != CoordinationCode::Ok) return reply(status.failure, status.detail);
        if ((options.input_domain != CoordinationInputDomain::ControlledNoCallbacks &&
             options.input_domain != CoordinationInputDomain::ProvenSourceBarrier) ||
            std::any_of(status.inputs.begin(), status.inputs.end(), [](const auto &input) { return input.state == CoordinationInputState::Quarantined; })) {
            lease_absorbing_mutations = false;
            fail(CoordinationCode::AmbiguousInput, "End has no callback barrier or quarantined input has unknown origin"); return reply(CoordinationCode::AmbiguousInput);
        }
        status.phase = CoordinationPhase::Reconciling; trace("reconcile-started", CoordinationCode::Ok, actual);
        const auto visible = status.lease_visible_paths;
        lock.unlock();
        CoordinationCode code = CoordinationCode::Ok;
        try {
            bool barrier_ok = true;
            SourceBarrierResult b2;
            uint64_t post_b2_delivered = lease_begin_delivered;
            if (options.input_domain == CoordinationInputDomain::ProvenSourceBarrier) {
#ifdef FASTGIT_COORDINATION_TESTING
                if (options.test_hook) options.test_hook(CoordinationTestPoint::BeforeEndBarrier);
#endif
                b2 = options.source_barrier->fence(std::chrono::milliseconds(options.source_barrier_timeout_ms));
                std::lock_guard guard(mutex);
                if (gen_change_lease) lease_absorbing_mutations = false;
                if (closing) { code = CoordinationCode::Closed; barrier_ok = false; }
                else if (!b2 || !b2.snapshot.healthy || b2.snapshot.dropped_count != 0 ||
                         b2.snapshot.source_epoch != baseline_source_epoch ||
                         b2.snapshot.barrier_sequence <= lease_begin_barrier_seq) {
                    code = CoordinationCode::SourceUnavailable; barrier_ok = false;
                } else if ((!gen_change_lease && b2.snapshot.delivered_count != lease_begin_delivered) ||
                           status.failure != CoordinationCode::Ok ||
                           (!gen_change_lease && status.accepted != status.begin_watermark) ||
                           std::any_of(status.inputs.begin(), status.inputs.end(), [](const auto &input) {
                               return input.state == CoordinationInputState::Quarantined;
                           })) {
                    code = status.failure != CoordinationCode::Ok ? status.failure : CoordinationCode::AmbiguousInput;
                    barrier_ok = false;
                } else {
                    last_source_barrier_seq = b2.snapshot.barrier_sequence;
                    last_source_delivered_count = b2.snapshot.delivered_count;
                    post_b2_delivered = b2.snapshot.delivered_count;
                    ++status.source_barrier_passes;
                    sync_barrier_status();
                }
            } else if (gen_change_lease) {
                std::lock_guard guard(mutex);
                lease_absorbing_mutations = false;
            }
            if (barrier_ok) {
                if (gen_change_lease) {
                    const auto new_cgen = capture("end/refresh-generation");
                    if (new_cgen.empty() || repository_identity(options.git) != endpoint.repository) {
                        code = CoordinationCode::Generation;
                    } else {
                        std::lock_guard guard(mutex);
                        if (closing) {
                            code = CoordinationCode::Closed;
                        } else {
                            endpoint.content_generation = new_cgen;
                            status.visible_paths.clear();
                            status.lease_visible_paths.clear();
                        }
                    }
                } else if (capture("end/before") != endpoint.content_generation || repository_identity(options.git) != endpoint.repository) {
                    code = CoordinationCode::Generation;
                } else {
#ifdef FASTGIT_COORDINATION_TESTING
                    if (options.test_hook) options.test_hook(CoordinationTestPoint::BeforeReconcile);
#endif
                    auto request = options.git; request.events.clear();
                    for (const auto &path : visible) request.events.push_back({ViewMutationKind::Changed, ViewMutationScope::Path, wide(path), ViewMutationScope::Path, {}});
                    bool permitted;
                    { std::lock_guard guard(mutex); permitted = !closing; }
                    if (!permitted) code = CoordinationCode::Closed;
                    else {
                        auto result = apply_view_mutations_git(request); const bool ok = result.success();
                        { std::lock_guard guard(mutex); status.git.push_back({"end/reconcile", std::move(result), {}}); }
                        if (!ok) code = CoordinationCode::Transaction;
                        else if (capture("end/after") != endpoint.content_generation) code = CoordinationCode::Generation;
                    }
                }
            }
            if (code == CoordinationCode::Ok && options.input_domain == CoordinationInputDomain::ProvenSourceBarrier) {
#ifdef FASTGIT_COORDINATION_TESTING
                if (options.test_hook) options.test_hook(CoordinationTestPoint::BeforePostReconcileBarrier);
#endif
                const auto b3 = options.source_barrier->fence(std::chrono::milliseconds(options.source_barrier_timeout_ms));
                std::lock_guard guard(mutex);
                if (closing) code = CoordinationCode::Closed;
                else if (!b3 || !b3.snapshot.healthy || b3.snapshot.dropped_count != 0 ||
                         b3.snapshot.source_epoch != baseline_source_epoch ||
                         b3.snapshot.barrier_sequence <= b2.snapshot.barrier_sequence) {
                    code = CoordinationCode::SourceUnavailable;
                } else if (b3.snapshot.delivered_count != post_b2_delivered) {
                    code = CoordinationCode::AmbiguousInput;
                } else {
                    last_source_barrier_seq = b3.snapshot.barrier_sequence;
                    last_source_delivered_count = b3.snapshot.delivered_count;
                    ++status.source_barrier_passes;
                    sync_barrier_status();
                }
            }
        } catch (const std::exception &) { code = CoordinationCode::Internal; }
        lock.lock();
        lease_absorbing_mutations = false;
        if (closing) return reply(CoordinationCode::Closed, "owner closing after writer drain");
        if (code != CoordinationCode::Ok) { fail(code, "reconciliation failed"); return reply(code, status.detail); }
        if (status.failure != CoordinationCode::Ok) return reply(status.failure, status.detail);
        if (std::any_of(status.inputs.begin(), status.inputs.end(), [](const auto &input) { return input.state == CoordinationInputState::Quarantined; })) {
            fail(CoordinationCode::AmbiguousInput, "input arrived during reconciliation; retained without acknowledgement");
            return reply(CoordinationCode::AmbiguousInput, status.detail);
        }
        status.phase = CoordinationPhase::Running;
        if (gen_change_lease) {
            trace("reconciled-generation-running", CoordinationCode::Ok, actual);
            return reply(CoordinationCode::Ok, "generation-refreshed");
        }
        trace(options.input_domain == CoordinationInputDomain::ProvenSourceBarrier ? "reconciled-running-barrier-proven" : "reconciled-running",
              CoordinationCode::Ok, actual);
        return reply(CoordinationCode::Ok, "same-generation visible paths restored");
    }
    void monitor() {
        std::unique_lock lock(mutex);
        if (!status.lease_active) return;
        if (options.custody.enabled) {
            bool live = false;
            const auto r = active_job_id ? custody->is_client_live(active_job_id, live) : jobs::Result{jobs::Code::Phase, 0, "no active job"};
            if (!r) fail(CoordinationCode::Internal, "custody client observation failed");
            else if (!live) fail(CoordinationCode::Abandoned, "confirmed client exited without End/Fail; retiring custody Job");
            else if (GetTickCount64() >= lease_deadline && status.failure == CoordinationCode::Ok)
                fail(CoordinationCode::Timeout, "lease expired; retiring custody client Job");
            else return;
            if (active_job_id) {
                custody->retire(active_job_id);
                retired_job_ids.push_back(active_job_id);
                active_job_id = 0;
            }
            status.lease_active = false; lease_allows_generation_change = false; lease_absorbing_mutations = false;
            client_process.reset(); ++owner_sequence; sync_custody_status(); changed.notify_all();
            return;
        }
        const auto wait = WaitForSingleObject(client_process.value, 0);
        if (wait == WAIT_OBJECT_0) {
            fail(CoordinationCode::Abandoned, "confirmed client exited without End/Fail; draining owned Job");
        } else if (wait != WAIT_TIMEOUT) fail(CoordinationCode::Internal, "client process observation failed");
        else if (GetTickCount64() >= lease_deadline && status.failure == CoordinationCode::Ok) fail(CoordinationCode::Timeout, "lease expired; terminating owned client Job");
        else return;
        lock.unlock();
        if (client_job) drain_job(*client_job);
        lock.lock(); status.lease_active = false; lease_allows_generation_change = false; lease_absorbing_mutations = false;
        client_process.reset(); client_job.reset(); changed.notify_all();
    }
    void server_loop() {
        try {
            for (;;) {
                monitor();
                bool stopping; { std::lock_guard lock(mutex); stopping = closing; }
                if (options.custody.enabled) cleanup_retired_custody(stopping);
                else cleanup_retired(stopping);
                { std::lock_guard lock(mutex); if (closing && (options.custody.enabled || !status.lease_active)) break; }
                Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
                if (!event.value) throw std::runtime_error("connect event");
                OVERLAPPED ov{}; ov.hEvent = event.value;
                bool connected = ConnectNamedPipe(pipe.value, &ov) != FALSE;
                if (!connected) {
                    const auto error = GetLastError();
                    if (error == ERROR_PIPE_CONNECTED) connected = true;
                    else if (error == ERROR_IO_PENDING) {
                        for (;;) {
                            HANDLE process = nullptr; DWORD timeout = INFINITE;
                            { std::lock_guard lock(mutex);
                                if (status.lease_active) { process = client_process.value; timeout = status.failure == CoordinationCode::Ok ?
                                    static_cast<DWORD>(std::min<ULONGLONG>(options.lease_timeout_ms, lease_deadline > GetTickCount64() ? lease_deadline - GetTickCount64() : 0)) : INFINITE; }
                                else if (options.custody.enabled && !retired_job_ids.empty()) { timeout = 20; }
                            }
                            HANDLE handles[] = {event.value, wake.value, process};
                            const auto wait = WaitForMultipleObjects(process ? 3 : 2, handles, FALSE, timeout);
                            if (wait == WAIT_OBJECT_0) { DWORD size = 0; connected = GetOverlappedResult(pipe.value, &ov, &size, FALSE) != FALSE; break; }
                            if (wait == WAIT_FAILED) { CancelIoEx(pipe.value, &ov); DWORD size = 0; GetOverlappedResult(pipe.value, &ov, &size, TRUE); throw std::runtime_error("connect wait"); }
                            monitor();
                            if (options.custody.enabled) {
                                bool cur_stop; { std::lock_guard lock(mutex); cur_stop = closing; }
                                cleanup_retired_custody(cur_stop);
                            }
                            bool stop; { std::lock_guard lock(mutex); stop = closing && (options.custody.enabled || !status.lease_active); }
                            if (stop) { CancelIoEx(pipe.value, &ov); DWORD size = 0; GetOverlappedResult(pipe.value, &ov, &size, TRUE); break; }
                        }
                    } else throw std::runtime_error("connect pipe");
                }
                if (!connected) { std::lock_guard lock(mutex); if (closing && (options.custody.enabled || !status.lease_active)) break; throw std::runtime_error("connect completion"); }
                ULONG pid = 0; CoordinationReply response; Handle peer;
                CoordinationProcessIdentity actual;
                if (GetNamedPipeClientProcessId(pipe.value, &pid)) {
                    peer.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
                    if (peer.value) actual = identity(peer.value, pid);
                }
                std::string bytes;
                CoordinationMessage message; bool decoded = false;
                if (!peer.value || !actual.creation_time) response.code = CoordinationCode::Identity;
                else if (!io(pipe.value, false, bytes, 5000, peer.value)) { response.code = CoordinationCode::Unavailable; response.system_error = GetLastError(); }
                else {
                    try { message = decode_message(std::move(bytes)); decoded = true; }
                    catch (const std::exception &e) { response.code = CoordinationCode::Protocol; response.detail = e.what(); }
                    try { if (decoded) response = handle(message, actual); }
                    catch (const std::exception &e) {
                        std::lock_guard lock(mutex);
                        if (status.phase == CoordinationPhase::Quiescing || status.phase == CoordinationPhase::Reconciling || status.lease_active) {
                            fail(CoordinationCode::Internal, e.what()); response = reply(CoordinationCode::Internal, e.what());
                        } else { response.code = CoordinationCode::Protocol; response.detail = e.what(); }
                    }
                }
                bytes = encode(response);
                if (io(pipe.value, true, bytes, 5000, peer.value)) { std::string ack; io(pipe.value, false, ack, 5000, peer.value); }
                else if (options.custody.enabled && decoded && message.action == CoordinationAction::Begin && response.success()) {
                    std::lock_guard lock(mutex);
                    trace("lease-reply-send-failed", CoordinationCode::Unavailable, actual, message.operation);
                }
                DisconnectNamedPipe(pipe.value);
                // 已确认End后仍保留Job：CLI退场及最终accounting归零才回收。
                if (!options.custody.enabled) {
                    std::lock_guard lock(mutex);
                    if (!status.lease_active && client_job) {
                        client_job->process.reset(client_process.value); client_process.value = nullptr;
                        retired_jobs.push_back(std::move(client_job));
                    }
                }
            }
            if (options.custody.enabled) cleanup_retired_custody(true);
            else cleanup_retired(true);
        } catch (const std::exception &e) {
            { std::lock_guard lock(mutex); fail(CoordinationCode::Internal, e.what()); }
            if (options.custody.enabled) {
                { std::lock_guard lock(mutex);
                    if (active_job_id) {
                        custody->retire(active_job_id);
                        retired_job_ids.push_back(active_job_id);
                        active_job_id = 0;
                    }
                    status.lease_active = false; client_process.reset(); ++owner_sequence; sync_custody_status();
                }
                cleanup_retired_custody(true);
            } else {
                // IPC异常不能把仍可能写入的已确认客户端变成“已关闭”。
                if (client_process.value) {
                    WaitForSingleObject(client_process.value, INFINITE);
                    if (client_job) drain_job(*client_job);
                    std::lock_guard lock(mutex); status.lease_active = false; client_process.reset(); client_job.reset();
                }
                cleanup_retired(true);
            }
        }
        std::lock_guard lock(mutex); status.server_exited = true; trace("server-exited");
    }
};

ViewMutationCoordination::ViewMutationCoordination(CoordinationOptions options) : state_(std::make_unique<State>(std::move(options))) {}
ViewMutationCoordination::~ViewMutationCoordination() { close(); }
bool ViewMutationCoordination::start(bool await_subscription) {
    auto &s = *state_;
    { std::lock_guard lock(s.mutex); if (s.started || s.closing) return false; s.started = true; }
    try {
        if (!s.options.lease_timeout_ms || s.options.lease_timeout_ms > 60000 || !s.options.input_limit || s.options.input_limit > 4096 ||
            s.options.batch_coalesce_ms > 500)
            throw std::runtime_error("bounded options");
        if (s.options.input_domain == CoordinationInputDomain::ProvenSourceBarrier) {
            if (!s.options.source_barrier || !s.options.source_barrier_timeout_ms || s.options.source_barrier_timeout_ms > 60000)
                throw std::runtime_error("source barrier options invalid");
            if (!await_subscription) {
                const auto b0 = s.options.source_barrier->fence(std::chrono::milliseconds(s.options.source_barrier_timeout_ms));
                if (!b0 || !b0.snapshot.healthy || !b0.snapshot.source_epoch || b0.snapshot.dropped_count != 0)
                    throw std::runtime_error(b0.detail.empty() ? "initial source barrier failed" : b0.detail);
                std::lock_guard lock(s.mutex);
                s.baseline_source_epoch = b0.snapshot.source_epoch;
                s.last_source_barrier_seq = b0.snapshot.barrier_sequence;
                s.last_source_delivered_count = b0.snapshot.delivered_count;
                ++s.status.source_barrier_passes;
                s.sync_barrier_status();
            }
        }
        if (s.options.custody.enabled) {
            const auto &c = s.options.custody;
            if (!c.supervisor_process || !c.supervisor_thread || !c.control_timeout_ms || c.control_timeout_ms > 60000 ||
                c.control_pipe.rfind(L"\\\\.\\pipe\\fastgit-custody-ctrl-", 0) != 0 || c.control_pipe.size() > 200)
                throw std::runtime_error("custody options invalid");
            HANDLE g_proc = static_cast<HANDLE>(c.supervisor_process);
            HANDLE g_thread = static_cast<HANDLE>(c.supervisor_thread);
            const auto opened = jobs::CustodyRegistry::open(g_proc, g_thread, s.custody);
            if (!opened) throw std::runtime_error(opened.stage.empty() ? "custody open failed" : opened.stage);
            const auto id_res = jobs::identify(g_proc, s.custody_g);
            if (!id_res) throw std::runtime_error("custody supervisor identity");
            HANDLE dup_g = nullptr;
            if (!DuplicateHandle(GetCurrentProcess(), g_proc, GetCurrentProcess(), &dup_g, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0))
                throw std::runtime_error("custody duplicate supervisor");
            s.custody_g_process.reset(dup_g);
            s.control_cancel.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            s.control_pipe.reset(CreateNamedPipeW(c.control_pipe.c_str(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1, sizeof(jobs::CustodyControlFrame) * 2, sizeof(jobs::CustodyControlFrame) * 2, 5000, nullptr));
            if (!s.control_cancel.value || !s.control_pipe.value) throw std::runtime_error("custody control pipe creation");
            Handle conn_ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!conn_ev.value) throw std::runtime_error("custody connect event");
            OVERLAPPED ov{}; ov.hEvent = conn_ev.value;
            if (!ConnectNamedPipe(s.control_pipe.value, &ov)) {
                const auto err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    HANDLE handles[] = {conn_ev.value, s.custody_g_process.value};
                    const auto w = WaitForMultipleObjects(2, handles, FALSE, c.control_timeout_ms);
                    if (w != WAIT_OBJECT_0) {
                        CancelIoEx(s.control_pipe.value, &ov); DWORD n = 0; GetOverlappedResult(s.control_pipe.value, &ov, &n, TRUE);
                        throw std::runtime_error("custody control pipe connect timeout");
                    }
                    DWORD n = 0;
                    if (!GetOverlappedResult(s.control_pipe.value, &ov, &n, FALSE)) throw std::runtime_error("custody control pipe connect failed");
                } else if (err != ERROR_PIPE_CONNECTED) throw std::runtime_error("custody control pipe accept");
            }
            ULONG pid = 0;
            if (!GetNamedPipeClientProcessId(s.control_pipe.value, &pid) || pid != s.custody_g.pid ||
                WaitForSingleObject(s.custody_g_process.value, 0) != WAIT_TIMEOUT)
                throw std::runtime_error("custody control pipe peer mismatch");
            jobs::CustodyControlFrame hello_req{}, hello_resp{};
            hello_req.op = jobs::CustodyControlOp::Hello;
            if (!s.control_exchange(hello_req, hello_resp) || hello_resp.code != 0) throw std::runtime_error("custody control hello failed");
        }
        s.endpoint.repository = repository_identity(s.options.git);
        const auto guard_name = L"Global\\fastgit-coordination-" + wide(s.endpoint.repository);
        s.owner_guard.reset(CreateMutexW(nullptr, FALSE, guard_name.c_str()));
        const auto guard_error = GetLastError();
        if (!s.owner_guard.value || guard_error == ERROR_ALREADY_EXISTS) throw std::runtime_error("repository already has a live coordinator");
        s.endpoint.content_generation = s.capture("start/generation");
        if (s.endpoint.content_generation.empty()) throw std::runtime_error("initial ordinary Git generation");
        s.endpoint.generation = nonce(); s.endpoint.owner = coordination_current_process();
        s.endpoint.pipe = L"\\\\.\\pipe\\fastgit-sl4-" + std::to_wstring(s.endpoint.owner.pid) + L"-" + wide(s.endpoint.generation);
        s.pipe.reset(CreateNamedPipeW(s.endpoint.pipe.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 5000, nullptr));
        s.wake.reset(CreateEventW(nullptr, FALSE, FALSE, nullptr));
        if (!s.pipe.value || !s.wake.value) throw std::runtime_error("local pipe creation");
        { std::lock_guard lock(s.mutex); s.status.phase = await_subscription ? CoordinationPhase::Starting : CoordinationPhase::Running;
            s.status.worker_exited = false; s.status.server_exited = false; s.sync_custody_status(); s.trace("owner-started"); }
        s.worker = std::thread([&s] { s.worker_loop(); });
        s.server = std::thread([&s] { s.server_loop(); });
        return true;
    } catch (const std::exception &e) {
        { std::lock_guard lock(s.mutex); s.fail(CoordinationCode::Internal, e.what()); }
        close(); return false;
    }
}
CoordinationEndpoint ViewMutationCoordination::endpoint() const { std::lock_guard lock(state_->mutex); return state_->endpoint; }
bool ViewMutationCoordination::confirm_subscription() {
    auto &s = *state_;
    std::unique_lock lock(s.mutex);
    if (!s.started || s.closing || s.management_closed || s.status.failure != CoordinationCode::Ok || s.status.phase != CoordinationPhase::Starting) return false;
    if (s.options.input_domain == CoordinationInputDomain::ProvenSourceBarrier) {
        if (!s.options.source_barrier) { s.fail(CoordinationCode::SourceUnavailable, "missing source barrier"); return false; }
        const auto timeout = std::chrono::milliseconds(s.options.source_barrier_timeout_ms);
        lock.unlock();
        const auto b0 = s.options.source_barrier->fence(timeout);
        lock.lock();
        if (!s.started || s.closing || s.management_closed || s.status.failure != CoordinationCode::Ok || s.status.phase != CoordinationPhase::Starting) return false;
        if (!b0 || !b0.snapshot.healthy || !b0.snapshot.source_epoch || b0.snapshot.dropped_count != 0) {
            s.fail(CoordinationCode::SourceUnavailable, b0.detail.empty() ? "initial source barrier failed" : b0.detail);
            return false;
        }
        s.baseline_source_epoch = b0.snapshot.source_epoch;
        s.last_source_barrier_seq = b0.snapshot.barrier_sequence;
        s.last_source_delivered_count = b0.snapshot.delivered_count;
        ++s.status.source_barrier_passes;
        s.sync_barrier_status();
    }
    s.status.phase = CoordinationPhase::Running; s.trace("source-subscription-confirmed"); return true;
}
uint64_t ViewMutationCoordination::accept(const ViewMutation &event) {
    auto &s = *state_; std::lock_guard lock(s.mutex);
    if (s.closing || s.status.failure != CoordinationCode::Ok || !s.started) return 0;
    if (s.lease_absorbing_mutations &&
        (s.status.phase == CoordinationPhase::Leased || s.status.phase == CoordinationPhase::Reconciling)) {
        const auto sequence = ++s.status.accepted;
        ++s.status.acknowledged;
        return sequence;
    }
    if (s.status.inputs.size() >= s.options.input_limit) { s.fail(CoordinationCode::Internal, "input retention limit; incoming input rejected explicitly"); return 0; }
    const bool normal = s.status.phase == CoordinationPhase::Running || s.status.phase == CoordinationPhase::Starting;
    const auto sequence = s.status.accepted + 1;
    try {
        s.status.inputs.push_back({sequence, s.status.epoch, normal ? CoordinationInputState::Pending : CoordinationInputState::Quarantined, event});
        s.status.accepted = sequence; // 复制成功后才推进唯一接受水位。
        s.trace(normal ? "input-accepted" : "input-quarantined");
    } catch (...) {
        s.status.failure = CoordinationCode::Internal; s.status.phase = CoordinationPhase::Failed; s.changed.notify_all();
        return s.status.accepted == sequence ? sequence : 0;
    }
    return sequence;
}
bool ViewMutationCoordination::wait_for_completion(uint64_t sequence, std::chrono::milliseconds timeout) const {
    auto &s = *state_; std::unique_lock lock(s.mutex);
    auto done = [&] {
        if (!sequence || s.status.failure != CoordinationCode::Ok) return false;
        if (s.options.compact_acknowledged) return s.status.acknowledged >= sequence;
        return sequence <= s.status.inputs.size() && s.status.inputs[sequence - 1].state == CoordinationInputState::Acknowledged;
    };
    s.changed.wait_for(lock, timeout, [&] { return done() || s.closing || s.status.failure != CoordinationCode::Ok; });
    return done();
}
bool ViewMutationCoordination::wait_for_phase(CoordinationPhase phase, std::chrono::milliseconds timeout) const {
    auto &s = *state_; std::unique_lock lock(s.mutex);
    return s.changed.wait_for(lock, timeout, [&] { return s.status.phase == phase; });
}
CoordinationStatus ViewMutationCoordination::status() const { std::lock_guard lock(state_->mutex); return state_->status; }
void ViewMutationCoordination::source_unavailable() noexcept {
    auto &s = *state_; std::lock_guard lock(s.mutex);
    // 首因及唤醒先于诊断分配；不让dispatcher吞异常后留下健康假象。
    if (s.status.failure == CoordinationCode::Ok) s.status.failure = CoordinationCode::SourceUnavailable;
    if (!s.closing && s.status.phase != CoordinationPhase::Closed) s.status.phase = CoordinationPhase::Failed;
    s.changed.notify_all();
    try { if (s.status.detail.empty()) s.status.detail = "source unavailable or subscription not confirmed"; s.trace("source-unavailable", s.status.failure); }
    catch (...) {}
}
void ViewMutationCoordination::close_management() {
    auto &s = *state_; std::lock_guard lock(s.mutex);
    if (s.management_closed) return;
    s.management_closed = true; s.trace("management-admission-closed");
}
void ViewMutationCoordination::request_close() {
    auto &s = *state_;
    { std::lock_guard lock(s.mutex);
        if (s.closing || s.status.phase == CoordinationPhase::Closed || s.status.phase == CoordinationPhase::Blocked) return;
        s.closing = true; s.status.phase = CoordinationPhase::Closing;
        if (s.pending_begin.active) { s.pending_begin.active = false; ++s.owner_sequence; s.sync_custody_status(); }
        s.trace("close-admission");
        if (s.wake.value) SetEvent(s.wake.value);
        if (s.control_cancel.value) SetEvent(s.control_cancel.value);
    }
}
CoordinationStatus ViewMutationCoordination::close() {
    auto &s = *state_; request_close();
    { std::lock_guard lock(s.mutex); if (s.status.phase == CoordinationPhase::Closed || s.status.phase == CoordinationPhase::Blocked) return s.status; }
    if (s.worker.joinable()) s.worker.join();
    if (s.server.joinable()) s.server.join();
    if (s.options.custody.enabled && s.custody) {
        if (s.active_job_id) {
            s.custody->retire(s.active_job_id);
            s.retired_job_ids.push_back(s.active_job_id);
            s.active_job_id = 0;
        }
        s.cleanup_retired_custody(true);
        const auto cst = s.custody->inspect();
        if (s.control_pipe.value) {
            jobs::CustodyControlFrame shut_req{}, shut_resp{};
            shut_req.op = jobs::CustodyControlOp::Shutdown;
            s.control_exchange(shut_req, shut_resp, true);
        }
        s.pipe.reset(); s.wake.reset(); s.client_process.reset(); s.owner_guard.reset();
        s.control_pipe.reset(); s.control_cancel.reset(); s.custody_g_process.reset();
        std::lock_guard lock(s.mutex);
        s.status.worker_exited = s.status.server_exited = true;
        s.sync_custody_status();
        if (cst.held > 0) {
            s.status.close_blocked = true;
            s.status.phase = CoordinationPhase::Blocked;
            s.trace("close-blocked-custody-retained");
        } else {
            s.status.close_blocked = false;
            s.status.phase = CoordinationPhase::Closed;
            s.trace("closed");
        }
        return s.status;
    }
    s.pipe.reset(); s.wake.reset(); s.client_process.reset(); s.owner_guard.reset();
    std::lock_guard lock(s.mutex);
    s.status.worker_exited = s.status.server_exited = true; s.status.phase = CoordinationPhase::Closed; s.trace("closed"); return s.status;
}
} // namespace gitfs
