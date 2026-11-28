// 创建时JOB_LIST要求Windows 10+；在系统头经标准库间接引入前声明版本。
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include "git_process.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <map>
#include <new>
#include <set>

namespace gitfs {
namespace {
void first_error(uint32_t &slot, DWORD value) { if (!slot) slot = value; }
struct Handle {
    HANDLE value = nullptr;
    ~Handle() { uint32_t ignored = 0; close(ignored); }
    void close(uint32_t &error) {
        if (value && value != INVALID_HANDLE_VALUE && !CloseHandle(value)) first_error(error, GetLastError());
        value = nullptr;
    }
};
struct OrdinalLess {
    bool operator()(const std::wstring &a, const std::wstring &b) const {
        return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    }
};
bool no_nul(const std::wstring &text) { return text.find(L'\0') == std::wstring::npos; }
bool absolute(const std::wstring &path) {
    return no_nul(path) && ((path.size() >= 3 &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) ||
        (path.size() > 2 && path[0] == L'\\' && path[1] == L'\\'));
}
// CRT argv规则：引号前的反斜杠成倍，末尾反斜杠也需在闭引号前成倍。
std::wstring quote(const std::wstring &argument) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (wchar_t ch : argument) {
        if (ch == L'\\') { ++slashes; continue; }
        result.append(slashes * (ch == L'"' ? 2 : 1), L'\\');
        if (ch == L'"') result += L'\\';
        result += ch;
        slashes = 0;
    }
    result.append(slashes * 2, L'\\');
    result += L'"';
    return result;
}
bool environment_block(const ProcessRequest &request, std::vector<wchar_t> &block, ProcessResult &result) {
    std::map<std::wstring, std::wstring, OrdinalLess> values;
    std::set<std::wstring, OrdinalLess> edited;
    for (const auto &edit : request.environment) {
        if (edit.key.empty() || !no_nul(edit.key) || edit.key.find(L'=') != std::wstring::npos ||
            (edit.value && !no_nul(*edit.value)) || !edited.insert(edit.key).second) {
            result.prepare_error = ERROR_INVALID_PARAMETER;
            return false;
        }
    }
    struct Environment {
        LPWCH value = GetEnvironmentStringsW();
        ~Environment() { if (value) FreeEnvironmentStringsW(value); }
    } inherited;
    if (!inherited.value) { result.prepare_error = GetLastError(); return false; }
    for (const wchar_t *p = inherited.value; *p; ) {
        std::wstring entry(p);
        const auto equal = entry.find(L'=', entry[0] == L'=' ? 1 : 0);
        if (equal == std::wstring::npos || equal == 0) {
            result.prepare_error = ERROR_BAD_ENVIRONMENT;
            return false;
        }
        values[entry.substr(0, equal)] = entry.substr(equal + 1); // 保留=C:等继承项。
        p += entry.size() + 1;
    }
    for (const auto &edit : request.environment) {
        if (edit.value) values[edit.key] = *edit.value;
        else values.erase(edit.key);
    }
    for (const auto &value : values) {
        block.insert(block.end(), value.first.begin(), value.first.end());
        block.push_back(L'=');
        block.insert(block.end(), value.second.begin(), value.second.end());
        block.push_back(L'\0');
    }
    if (block.empty()) block.push_back(L'\0');
    block.push_back(L'\0');
    return true;
}

struct Pipe {
    Handle parent, child, event;
    OVERLAPPED operation{};
    std::array<char, 32768> buffer{};
    bool pending = false, done = false;
    DWORD amount = 0;
    bool make(bool input, uint32_t &error) {
        static std::atomic<uint64_t> sequence{0};
        const auto name = L"\\\\.\\pipe\\fastgit-process-" + std::to_wstring(GetCurrentProcessId()) +
            L"-" + std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(sequence++);
        parent.value = CreateNamedPipeW(name.c_str(), FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE |
            (input ? PIPE_ACCESS_OUTBOUND : PIPE_ACCESS_INBOUND),
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, nullptr);
        if (parent.value == INVALID_HANDLE_VALUE) { first_error(error, GetLastError()); return false; }
        event.value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!event.value) { first_error(error, GetLastError()); return false; }
        operation.hEvent = event.value;
        SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        child.value = CreateFileW(name.c_str(), input ? GENERIC_READ : GENERIC_WRITE,
            0, &inherit, OPEN_EXISTING, 0, nullptr);
        if (child.value == INVALID_HANDLE_VALUE) { first_error(error, GetLastError()); return false; }
        // client已连接；ERROR_PIPE_CONNECTED是成功连接竞态，不是失败。
        if (!ConnectNamedPipe(parent.value, &operation)) {
            const auto code = GetLastError();
            if (code == ERROR_IO_PENDING) {
                pending = true;
                DWORD bytes = 0;
                if (!GetOverlappedResult(parent.value, &operation, &bytes, TRUE)) {
                    pending = false; first_error(error, GetLastError()); return false;
                }
                pending = false;
            } else if (code != ERROR_PIPE_CONNECTED) { first_error(error, code); return false; }
        }
        return true;
    }
};
struct Session {
    const ProcessRequest &request;
    ProcessResult &result;
    Handle process, thread, job, port;
    std::array<Pipe, 3> pipes;

    bool make_job() {
        job.value = CreateJobObjectW(nullptr, nullptr);
        if (!job.value) { result.job_error = GetLastError(); return false; }
        port.value = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
        if (!port.value) { result.job_error = GetLastError(); return false; }
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT association{job.value, port.value};
        if (!SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
            !SetInformationJobObject(job.value, JobObjectAssociateCompletionPortInformation, &association, sizeof(association))) {
            result.job_error = GetLastError(); return false;
        }
        return true;
    }
    bool tree_empty() {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
        if (!QueryInformationJobObject(job.value, JobObjectBasicAccountingInformation, &info, sizeof(info), nullptr)) {
            first_error(result.job_error, GetLastError()); return false;
        }
        result.tree_complete = info.ActiveProcesses == 0;
        return result.tree_complete;
    }
    bool wait_tree(ULONGLONG deadline) {
        while (!tree_empty()) {
            if (result.job_error) return false;
            const auto now = GetTickCount64();
            if (now >= deadline) return false;
            DWORD message = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED value = nullptr;
            // 通知只是唤醒提示，归零必须由活跃计数证明。
            if (!GetQueuedCompletionStatus(port.value, &message, &key, &value,
                    static_cast<DWORD>(deadline - now)) && GetLastError() != WAIT_TIMEOUT) {
                first_error(result.job_error, GetLastError()); return false;
            }
        }
        return true;
    }

    uint32_t &error(size_t n) { return n == 0 ? result.stdin_error : n == 1 ? result.stdout_error : result.stderr_error; }
    bool &complete(size_t n) { return n == 0 ? result.stdin_complete : n == 1 ? result.stdout_complete : result.stderr_complete; }
    void finish_pipe(size_t n, bool normal) {
        auto &pipe = pipes[n];
        pipe.done = true;
        complete(n) = normal;
        pipe.parent.close(result.cleanup_error);
    }
    void transferred(size_t n, DWORD bytes, bool ok, DWORD code) {
        auto &pipe = pipes[n];
        if (!ok) {
            const bool eof = n != 0 && (code == ERROR_BROKEN_PIPE || code == ERROR_PIPE_NOT_CONNECTED);
            if (!eof) first_error(error(n), code);
            finish_pipe(n, eof);
        } else if (n == 0) {
            result.stdin_written += bytes;
            if (!bytes) { first_error(error(n), ERROR_WRITE_FAULT); finish_pipe(n, false); }
            else if (result.stdin_written == request.input.size()) finish_pipe(n, true);
        } else {
            auto &output = n == 1 ? result.out : result.err;
            if (bytes > request.output_limit - output.size()) {
                first_error(error(n), ERROR_BUFFER_OVERFLOW);
                finish_pipe(n, false);
            } else {
                try { output.append(pipe.buffer.data(), bytes); }
                catch (...) { first_error(error(n), ERROR_NOT_ENOUGH_MEMORY); finish_pipe(n, false); }
            }
        }
    }
    void pump(size_t n) {
        auto &pipe = pipes[n];
        if (pipe.done) return;
        DWORD bytes = 0;
        if (pipe.pending) {
            const auto ok = GetOverlappedResult(pipe.parent.value, &pipe.operation, &bytes, FALSE);
            const auto code = ok ? ERROR_SUCCESS : GetLastError();
            if (!ok && code == ERROR_IO_INCOMPLETE) return;
            pipe.pending = false;
            transferred(n, bytes, ok, code);
            return;
        }
        if (n == 0 && result.stdin_written == request.input.size()) { finish_pipe(n, true); return; }
        if (!ResetEvent(pipe.event.value)) {
            first_error(error(n), GetLastError()); finish_pipe(n, false); return;
        }
        pipe.operation = {};
        pipe.operation.hEvent = pipe.event.value;
        BOOL ok;
        if (n == 0) {
            pipe.amount = static_cast<DWORD>(std::min(request.input.size() - result.stdin_written, pipe.buffer.size()));
            ok = WriteFile(pipe.parent.value, request.input.data() + result.stdin_written,
                pipe.amount, &bytes, &pipe.operation);
        } else {
            ok = ReadFile(pipe.parent.value, pipe.buffer.data(), static_cast<DWORD>(pipe.buffer.size()), &bytes, &pipe.operation);
        }
        const auto code = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok && code == ERROR_IO_PENDING) pipe.pending = true;
        else transferred(n, bytes, ok, code);
    }
    void exit_status() {
        result.exited = true;
        DWORD code = 0;
        if (GetExitCodeProcess(process.value, &code)) { result.exit_code = code; result.exit_code_valid = true; }
        else first_error(result.wait_error, GetLastError());
    }
    void cleanup() {
        // 所有异常和正常路径在这里收束；析构只关闭已无在途IO的句柄。
        for (auto &pipe : pipes) pipe.child.close(result.cleanup_error);
        if (result.job_assigned && !tree_empty()) {
            result.tree_terminated = true;
            if (!TerminateJobObject(job.value, ERROR_CANCELLED)) first_error(result.job_error, GetLastError());
            if (!wait_tree(GetTickCount64() + 5000)) first_error(result.job_error, ERROR_TIMEOUT);
        } else if (!result.started) result.tree_complete = true;
        if (result.started && !result.exited) {
            // Job已终止归属进程；直接进程信号可能稍后到达，不重复TerminateProcess。
            auto waited = WaitForSingleObject(process.value, result.job_assigned ? 5000 : 0);
            if (waited != WAIT_OBJECT_0 && !result.job_assigned) {
                if (!TerminateProcess(process.value, ERROR_CANCELLED)) first_error(result.cleanup_error, GetLastError());
                waited = WaitForSingleObject(process.value, 5000);
            }
            if (waited == WAIT_OBJECT_0) exit_status();
            else first_error(result.cleanup_error, waited == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError());
        }
        for (size_t n = 0; n != pipes.size(); ++n) {
            auto &pipe = pipes[n];
            if (pipe.pending) {
                // CancelIoEx只请求取消；取得最终完成后方可释放OVERLAPPED / buffer。
                if (!CancelIoEx(pipe.parent.value, &pipe.operation)) {
                    const auto code = GetLastError();
                    if (code != ERROR_NOT_FOUND) first_error(result.cleanup_error, code);
                }
                DWORD bytes = 0;
                const auto ok = GetOverlappedResult(pipe.parent.value, &pipe.operation, &bytes, TRUE);
                const auto code = ok ? ERROR_SUCCESS : GetLastError();
                pipe.pending = false;
                transferred(n, bytes, ok, code);
            }
            pipe.parent.close(result.cleanup_error);
            pipe.event.close(result.cleanup_error);
        }
        thread.close(result.cleanup_error);
        process.close(result.cleanup_error);
        job.close(result.cleanup_error);
        port.close(result.cleanup_error);
        result.cleanup_complete = !result.cleanup_error && !result.job_error &&
            (!result.started || (result.exited && result.tree_complete));
    }
};
} // namespace

ProcessResult run_process(const ProcessRequest &request) {
    ProcessResult result;
    Session session{request, result, {}, {}, {}, {}, {}};
    const ULONGLONG deadline = GetTickCount64() + request.timeout_ms;
    try {
        do {
            if (!absolute(request.executable) || !absolute(request.cwd) || !request.timeout_ms ||
                !std::all_of(request.arguments.begin(), request.arguments.end(), no_nul)) {
                result.prepare_error = ERROR_INVALID_PARAMETER; break;
            }
            std::wstring command = quote(request.executable);
            for (const auto &argument : request.arguments) { command += L' '; command += quote(argument); }
            if (command.size() >= 32767) { result.prepare_error = ERROR_BAD_LENGTH; break; }
            std::vector<wchar_t> environment;
            if (!environment_block(request, environment, result)) break;
            bool ready = true;
            for (size_t n = 0; n != session.pipes.size() && ready; ++n)
                ready = session.pipes[n].make(n == 0, result.prepare_error);
            if (!ready) break;
            if (!session.make_job()) break;
            struct Attributes {
                std::vector<unsigned char> storage;
                LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
                ~Attributes() { if (list) DeleteProcThreadAttributeList(list); }
            } attributes;
            SIZE_T size = 0;
            InitializeProcThreadAttributeList(nullptr, 2, 0, &size);
            if (!size) { result.prepare_error = GetLastError(); break; }
            attributes.storage.resize(size);
            auto *list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.storage.data());
            if (!InitializeProcThreadAttributeList(list, 2, 0, &size)) { result.prepare_error = GetLastError(); break; }
            attributes.list = list;
            HANDLE inherited[] = {session.pipes[0].child.value, session.pipes[1].child.value, session.pipes[2].child.value};
            if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    inherited, sizeof(inherited), nullptr, nullptr)) { result.prepare_error = GetLastError(); break; }
            if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                    &session.job.value, sizeof(HANDLE), nullptr, nullptr)) { result.job_error = GetLastError(); break; }
            if (GetTickCount64() >= deadline) { result.timed_out = true; break; }
            STARTUPINFOEXW startup{};
            startup.StartupInfo.cb = sizeof(startup);
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = inherited[0];
            startup.StartupInfo.hStdOutput = inherited[1];
            startup.StartupInfo.hStdError = inherited[2];
            startup.lpAttributeList = list;
            PROCESS_INFORMATION process{};
            if (!CreateProcessW(request.executable.c_str(), command.data(), nullptr, nullptr, TRUE,
                    CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                    environment.data(), request.cwd.c_str(), &startup.StartupInfo, &process)) {
                result.start_error = GetLastError(); break;
            }
            session.process.value = process.hProcess;
            session.thread.value = process.hThread;
            result.started = true;
            result.job_assigned = true; // JOB_LIST在创建中生效；失败不会退化启动。
            result.pid = process.dwProcessId;
            for (auto &pipe : session.pipes) pipe.child.close(result.cleanup_error);
            while (true) {
                if (GetTickCount64() >= deadline) { result.timed_out = true; break; }
                for (size_t n = 0; n != session.pipes.size(); ++n) session.pump(n);
                if (!result.exited) {
                    const auto waited = WaitForSingleObject(session.process.value, 0);
                    if (waited == WAIT_OBJECT_0) session.exit_status();
                    else if (waited == WAIT_FAILED) { result.wait_error = GetLastError(); break; }
                }
                const bool done = std::all_of(session.pipes.begin(), session.pipes.end(), [](const Pipe &p) { return p.done; });
                if (done && result.exited) {
                    if (!session.wait_tree(deadline) && !result.job_error) result.timed_out = true;
                    break;
                }
                // 即时完成的流还有下一块可处理，不能被其他pending流阻塞。
                if (std::any_of(session.pipes.begin(), session.pipes.end(), [](const Pipe &p) { return !p.done && !p.pending; })) continue;
                HANDLE events[4];
                DWORD count = 0;
                if (!result.exited) events[count++] = session.process.value;
                for (const auto &pipe : session.pipes) if (pipe.pending) events[count++] = pipe.event.value;
                const auto now = GetTickCount64();
                if (now >= deadline) { result.timed_out = true; break; }
                const auto waited = WaitForMultipleObjects(count, events, FALSE, static_cast<DWORD>(deadline - now));
                if (waited == WAIT_TIMEOUT) { result.timed_out = true; break; }
                if (waited == WAIT_FAILED) { result.wait_error = GetLastError(); break; }
            }
        } while (false);
    } catch (const std::bad_alloc &) { result.internal_error = ERROR_NOT_ENOUGH_MEMORY; }
      catch (...) { result.internal_error = ERROR_UNHANDLED_EXCEPTION; }
    session.cleanup();
    return result;
}
} // namespace gitfs
