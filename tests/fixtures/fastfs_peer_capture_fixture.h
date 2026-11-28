#ifndef FASTFS_TEST_PEER_CAPTURE_FIXTURE_H
#define FASTFS_TEST_PEER_CAPTURE_FIXTURE_H

#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <stdexcept>
#include <string>

namespace fastfs::test::peer_capture_fixture {
inline void must(bool value, const char *name)
{
    if (!value) throw std::runtime_error(name);
}
struct Handle final {
    HANDLE value = nullptr;
    ~Handle() { close(); }
    void close() {
        if (value != nullptr && value != INVALID_HANDLE_VALUE) CloseHandle(value);
        value = nullptr;
    }
};

inline bool complete_io(HANDLE pipe, OVERLAPPED &ov, BOOL started, DWORD &count)
{
    if (started) return true;
    if (GetLastError() != ERROR_IO_PENDING) return false;
    if (WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0)
        return GetOverlappedResult(pipe, &ov, &count, FALSE) != FALSE;
    CancelIoEx(pipe, &ov);
    // OVERLAPPED 和 buffer 在取消完成前保持存活。
    GetOverlappedResult(pipe, &ov, &count, TRUE);
    return false;
}
inline bool one_byte(HANDLE pipe, bool write)
{
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (event.value == nullptr) return false;
    OVERLAPPED ov{};
    ov.hEvent = event.value;
    char byte = 'x';
    DWORD count = 0;
    const BOOL started = write ? WriteFile(pipe, &byte, 1, &count, &ov) :
                                 ReadFile(pipe, &byte, 1, &count, &ov);
    return complete_io(pipe, ov, started, count) && count == 1;
}

struct Fixture final {
    explicit Fixture(const wchar_t *value = L"fa0726") : ticket(value) {
        must(std::wcscmp(ticket, L"fa0726") == 0 || std::wcscmp(ticket, L"fa0727") == 0 ||
             std::wcscmp(ticket, L"fa0728") == 0 || std::wcscmp(ticket, L"fa0730") == 0 ||
             std::wcscmp(ticket, L"fa0731") == 0 || std::wcscmp(ticket, L"fa0732") == 0 ||
             std::wcscmp(ticket, L"fa0734") == 0 || std::wcscmp(ticket, L"fa0735") == 0 ||
             std::wcscmp(ticket, L"fa0736") == 0 || std::wcscmp(ticket, L"fa0737") == 0 ||
             std::wcscmp(ticket, L"fa0738") == 0 || std::wcscmp(ticket, L"fa0739") == 0 ||
             std::wcscmp(ticket, L"fa0740") == 0,
             "bounded fixture ticket");
    }
    const wchar_t *ticket;
    Handle server;
    Handle child;
    Handle release;
    DWORD child_pid = 0;
    std::wstring name;
    bool finished = false;
    bool queued_request = false;
    ~Fixture() {
        if (release.value != nullptr) SetEvent(release.value);
        if (server.value != nullptr && server.value != INVALID_HANDLE_VALUE)
            DisconnectNamedPipe(server.value);
        server.close();
        if (child.value != nullptr && !finished) WaitForSingleObject(child.value, 5000);
    }
    void start(const wchar_t *mode = L"normal") {
        queued_request = std::wcscmp(mode, L"queued") == 0;
        static unsigned serial = 0;
        name = L"\\\\.\\pipe\\fastfs-" + std::wstring(ticket) + L"-" + std::to_wstring(GetCurrentProcessId()) +
               L"-" + std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(++serial);
        server.value = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX |
            FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, 1024, 1024, 0, nullptr);
        must(server.value != INVALID_HANDLE_VALUE, "create unique Fixture server");
        if (std::wcscmp(mode, L"hold") == 0) {
            release.value = CreateEventW(nullptr, TRUE, FALSE,
                (L"Local\\" + name.substr(9) + L"-release").c_str());
            must(release.value != nullptr && GetLastError() != ERROR_ALREADY_EXISTS,
                 "create unique Fixture hold event");
        }
        Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        must(event.value != nullptr, "create connect event");
        OVERLAPPED ov{};
        ov.hEvent = event.value;
        wchar_t exe[32768]{};
        const DWORD length = GetModuleFileNameW(nullptr, exe, 32768);
        must(length != 0 && length < 32768, "self executable path");
        std::wstring command = L"\"" + std::wstring(exe, length) + L"\" --fixture-peer \"" +
                               name + L"\" " + mode;
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESHOWWINDOW;
        startup.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION info{};
        // 所有可能分配/抛出的准备工作在发起 overlapped connect 之前完成。
        const BOOL connected = ConnectNamedPipe(server.value, &ov);
        const DWORD connect_error = connected ? ERROR_SUCCESS : GetLastError();
        must(connected || connect_error == ERROR_IO_PENDING || connect_error == ERROR_PIPE_CONNECTED,
             "begin Fixture connect");
        const BOOL spawned = CreateProcessW(exe, command.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info);
        if (!spawned) {
            CancelIoEx(server.value, &ov);
            DWORD ignored = 0;
            GetOverlappedResult(server.value, &ov, &ignored, TRUE);
            must(false, "spawn only Fixture child");
        }
        child.value = info.hProcess;
        child_pid = info.dwProcessId;
        CloseHandle(info.hThread);
        if (!connected && connect_error == ERROR_IO_PENDING) {
            DWORD ignored = 0;
            SetLastError(ERROR_IO_PENDING);
            must(complete_io(server.value, ov, FALSE, ignored), "finish Fixture connect");
        }
        must(one_byte(server.value, false), "read complete Fixture request");
        std::printf("FIXTURE_PIPE %ls PID %lu MODE %ls\n", name.c_str(), child_pid, mode);
    }
    bool finish() {
        bool replied = release.value != nullptr && server.value == nullptr;
        if (server.value != nullptr) {
            const bool drained = !queued_request || one_byte(server.value, false);
            replied = drained && one_byte(server.value, true) && one_byte(server.value, false);
            DisconnectNamedPipe(server.value);
        }
        server.close();
        if (release.value != nullptr) SetEvent(release.value);
        finished = WaitForSingleObject(child.value, 5000) == WAIT_OBJECT_0;
        DWORD code = 99;
        return replied && finished && GetExitCodeProcess(child.value, &code) && code == 0;
    }
};

inline int child_main(const char *pipe_name, const char *mode)
{
    const std::wstring name(pipe_name, pipe_name + std::strlen(pipe_name));
    const DWORD qos = SECURITY_SQOS_PRESENT |
        (std::strcmp(mode, "identify") == 0 ? SECURITY_IDENTIFICATION : SECURITY_IMPERSONATION);
    Handle pipe{CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                            OPEN_EXISTING, qos, nullptr)};
    if (pipe.value == INVALID_HANDLE_VALUE) return 11;
    Handle release;
    if (std::strcmp(mode, "hold") == 0) {
        release.value = OpenEventW(SYNCHRONIZE, FALSE,
            (L"Local\\" + name.substr(9) + L"-release").c_str());
        if (release.value == nullptr) return 16;
    }
    char byte = 'r';
    DWORD count = 0;
    if (!WriteFile(pipe.value, &byte, 1, &count, nullptr) || count != 1) return 12;
    if (std::strcmp(mode, "exit") == 0) return 0;
    if (std::strcmp(mode, "queued") == 0 &&
        (!WriteFile(pipe.value, &byte, 1, &count, nullptr) || count != 1)) return 13;
    if (!ReadFile(pipe.value, &byte, 1, &count, nullptr) || count != 1) {
        if (release.value == nullptr) return 14;
        pipe.close();
        return WaitForSingleObject(release.value, 5000) == WAIT_OBJECT_0 ? 0 : 17;
    }
    if (release.value != nullptr) {
        if (!WriteFile(pipe.value, &byte, 1, &count, nullptr) || count != 1) return 15;
        pipe.close();
        return WaitForSingleObject(release.value, 5000) == WAIT_OBJECT_0 ? 0 : 17;
    }
    return WriteFile(pipe.value, &byte, 1, &count, nullptr) && count == 1 ? 0 : 15;
}

} // namespace fastfs::test::peer_capture_fixture
#endif
