// SL-4.13命名测试/helper共用的原字节日志；不编入产品。
#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "gitfs/view_mutation_coordination.h"
#include <windows.h>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <stdexcept>
namespace coordination_test {
namespace fs = std::filesystem;
using namespace gitfs;
inline std::function<void()> failure_hook;
inline void require(bool ok, const char *message) { if (!ok) { if (failure_hook) failure_hook(); throw std::runtime_error(message); } }
inline std::string utf8(const std::wstring &value) {
    if (value.empty()) return {};
    const auto n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    require(n != 0, "UTF8 path"); std::string text(n, '\0');
    require(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), text.data(), n, nullptr, nullptr) != 0, "UTF8 path"); return text;
}
inline std::string hex(const std::string &bytes) {
    static const char digits[] = "0123456789abcdef"; std::string text;
    for (unsigned char ch : bytes) { text += digits[ch >> 4]; text += digits[ch & 15]; } return text;
}
inline std::string read(const fs::path &path) {
    std::ifstream f(path, std::ios::binary); require(static_cast<bool>(f), "read fixture file");
    return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}
inline void write(const fs::path &path, const std::string &bytes) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc); require(static_cast<bool>(f), "write fixture file");
    require(static_cast<bool>(f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()))), "write fixture bytes");
    f.close(); require(static_cast<bool>(f), "close fixture file");
}
inline std::string file_id(const fs::path &path) {
    HANDLE f = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    BY_HANDLE_FILE_INFORMATION info{};
    require(f != INVALID_HANDLE_VALUE && GetFileInformationByHandle(f, &info), "fixture identity"); CloseHandle(f);
    return std::to_string(info.dwVolumeSerialNumber) + ":" + std::to_string(info.nFileIndexHigh) + ":" + std::to_string(info.nFileIndexLow);
}
inline MutationGitRequest git_request(const std::wstring &exe, const fs::path &root) {
    MutationGitRequest request; request.executable = exe; request.work_tree = root.wstring();
    request.git_dir = (root / L".git").wstring(); request.index = (root / L".git/index").wstring();
    request.binding.control_paths = {L".fixture-control", L".fastgit"}; return request;
}
inline void log_command(const std::string &name, const ProcessRequest &request, const ProcessResult &result) {
    std::printf("COMMAND %s exe_hex=%s cwd_hex=%s\n", name.c_str(), hex(utf8(request.executable)).c_str(), hex(utf8(request.cwd)).c_str());
    for (const auto &arg : request.arguments) std::printf("ARG %s\n", hex(utf8(arg)).c_str());
    for (const auto &edit : request.environment) std::printf("ENV %s %s\n", utf8(edit.key).c_str(), edit.value ? hex(utf8(*edit.value)).c_str() : "<deleted>");
    std::printf("RAW stdin=%s stdout=%s stderr=%s\n", hex(request.input).c_str(), hex(result.out).c_str(), hex(result.err).c_str());
    std::printf("PROCESS pid=%u started=%d exited=%d valid=%d exit=%u timeout=%d io=%d/%d/%d cleanup=%d job=%d tree=%d terminated=%d errors=%u/%u/%u/%u/%u/%u/%u/%u/%u\n",
        result.pid, result.started, result.exited, result.exit_code_valid, result.exit_code, result.timed_out,
        result.stdin_complete, result.stdout_complete, result.stderr_complete, result.cleanup_complete, result.job_assigned, result.tree_complete, result.tree_terminated,
        result.prepare_error, result.start_error, result.wait_error, result.internal_error, result.stdin_error, result.stdout_error, result.stderr_error, result.cleanup_error, result.job_error);
    std::fflush(stdout);
}
inline void log_transaction(const std::string &name, const MutationGitResult &result) {
    std::printf("TRANSACTION %s publication=%u error=%u system=%u cleanup=%u complete=%d writers=%d detail=%s\n", name.c_str(),
        static_cast<unsigned>(result.publication), static_cast<unsigned>(result.error), result.system_error, result.cleanup_error,
        result.cleanup_complete, result.writers_closed, result.detail.c_str());
    for (const auto &c : result.commands) log_command(name + "/" + c.phase, c.request, c.result);
    for (const auto &a : result.artifacts) std::printf("ARTIFACT path_hex=%s acquired=%s final=%s owned=%d state=%s\n",
        hex(utf8(a.path)).c_str(), a.identity.c_str(), a.final_identity.c_str(), a.owned, a.final_state.c_str());
    std::fflush(stdout);
}
inline void log_reply(const char *phase, const CoordinationReply &reply) {
    std::printf("REPLY %s code=%u system=%u epoch=%llu watermark=%llu ack=%llu lease=%s detail=%s\n", phase,
        static_cast<unsigned>(reply.code), reply.system_error, static_cast<unsigned long long>(reply.epoch),
        static_cast<unsigned long long>(reply.watermark), static_cast<unsigned long long>(reply.acknowledged), reply.lease.c_str(), reply.detail.c_str());
    std::fflush(stdout);
}
inline void log_status(const char *name, const CoordinationStatus &s) {
    std::printf("OWNER %s phase=%u failure=%u accepted=%llu ack=%llu watermark=%llu epoch=%llu inflight=%d lease=%d worker_exit=%d server_exit=%d detail=%s\n", name,
        static_cast<unsigned>(s.phase), static_cast<unsigned>(s.failure), static_cast<unsigned long long>(s.accepted), static_cast<unsigned long long>(s.acknowledged),
        static_cast<unsigned long long>(s.begin_watermark), static_cast<unsigned long long>(s.epoch), s.inflight, s.lease_active, s.worker_exited, s.server_exited, s.detail.c_str());
    for (const auto &t : s.trace) std::printf("TRACE sequence=%llu epoch=%llu watermark=%llu client=%u/%llu code=%u action=%s op=%s lease=%s\n",
        static_cast<unsigned long long>(t.sequence), static_cast<unsigned long long>(t.epoch), static_cast<unsigned long long>(t.watermark), t.client.pid,
        static_cast<unsigned long long>(t.client.creation_time), static_cast<unsigned>(t.code), t.action.c_str(), t.operation.c_str(), t.lease.c_str());
    for (const auto &path : s.visible_paths) std::printf("VISIBLE %s\n", hex(path).c_str());
    std::printf("CLIENT_JOBS assigned=%llu closed=%llu error=%u\n", static_cast<unsigned long long>(s.assigned_client_jobs),
        static_cast<unsigned long long>(s.closed_client_jobs), s.client_job_error);
    for (const auto &path : s.lease_visible_paths) std::printf("LEASE_VISIBLE %s\n", hex(path).c_str());
    for (const auto &input : s.inputs) std::printf("INPUT sequence=%llu epoch=%llu state=%u kind=%u scope=%u path=%s destination_scope=%u destination=%s\n",
        static_cast<unsigned long long>(input.sequence), static_cast<unsigned long long>(input.epoch), static_cast<unsigned>(input.state),
        static_cast<unsigned>(input.event.kind), static_cast<unsigned>(input.event.scope), hex(utf8(input.event.relative_path)).c_str(),
        static_cast<unsigned>(input.event.destination_scope), hex(utf8(input.event.destination_path)).c_str());
    for (const auto &record : s.git) {
        log_transaction(std::string(name) + "/" + record.phase, record.transaction);
        for (const auto &c : record.extra_commands) log_command(std::string(name) + "/" + record.phase + "/" + c.phase, c.request, c.result);
    }
    std::fflush(stdout);
}
struct Event {
    HANDLE handle = nullptr;
    explicit Event(const std::wstring &name, bool create = true) {
        handle = create ? CreateEventW(nullptr, TRUE, FALSE, name.empty() ? nullptr : name.c_str()) : OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, name.c_str());
        require(handle != nullptr, "owned test event");
    }
    ~Event() { if (handle) CloseHandle(handle); }
    void set() { require(SetEvent(handle) != FALSE, "signal event"); }
    bool signaled() const { return WaitForSingleObject(handle, 0) == WAIT_OBJECT_0; }
    void wait() const { require(WaitForSingleObject(handle, 15000) == WAIT_OBJECT_0, "deterministic event deadline"); }
};
} // namespace coordination_test
