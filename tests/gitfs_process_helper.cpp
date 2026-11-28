// SL-4.11 / 4.12专用子进程；只验证进程与本次受控后代，不执行Git。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace {
bool write_all(HANDLE handle, const char *data, size_t size) {
    while (size) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>(size > 32768 ? 32768 : size);
        if (!WriteFile(handle, data, chunk, &written, nullptr) || !written) return false;
        data += written;
        size -= written;
    }
    return true;
}
bool u32(uint32_t value) { return write_all(GetStdHandle(STD_OUTPUT_HANDLE), reinterpret_cast<const char *>(&value), sizeof(value)); }
bool wide(const std::wstring &value) {
    return u32(static_cast<uint32_t>(value.size())) && write_all(GetStdHandle(STD_OUTPUT_HANDLE),
        reinterpret_cast<const char *>(value.data()), value.size() * sizeof(wchar_t));
}
std::string pattern(size_t size, unsigned salt) {
    std::string data(size, '\0');
    for (size_t n = 0; n != size; ++n) data[n] = static_cast<char>((n * 37 + salt) % 256);
    if (size >= 4) { data[0] = '\0'; data[1] = static_cast<char>(0xff); data[2] = '\r'; data[3] = '\n'; }
    return data;
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc < 2) return 90;
    const std::wstring mode = argv[1];
    const auto output = GetStdHandle(STD_OUTPUT_HANDLE), error = GetStdHandle(STD_ERROR_HANDLE);
    if (mode == L"tree-leaf" && argc == 4) {
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE release = OpenEventW(SYNCHRONIZE, FALSE, argv[3]);
        if (!ready || !release || !SetEvent(ready)) return 80;
        const auto waited = WaitForSingleObject(release, INFINITE);
        CloseHandle(ready); CloseHandle(release);
        return waited == WAIT_OBJECT_0 ? 0 : 81;
    }
    if ((mode == L"tree-normal" || mode == L"tree-timeout") && argc == 6) {
        // argv：leaf-ready、release、parent-ready、PID原件；后代不继承标准管道。
        HANDLE leaf_ready = OpenEventW(SYNCHRONIZE, FALSE, argv[2]);
        HANDLE parent_ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, argv[4]);
        if (!leaf_ready || !parent_ready) return 82;
        std::wstring exe(32768, L'\0');
        const auto length = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
        if (!length || length >= exe.size()) return 83;
        exe.resize(length);
        auto command = L"\"" + exe + L"\" tree-leaf \"" + argv[2] + L"\" \"" + argv[3] + L"\"";
        STARTUPINFOW startup{}; startup.cb = sizeof(startup);
        PROCESS_INFORMATION child{};
        if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                nullptr, nullptr, &startup, &child)) return 84;
        CloseHandle(child.hThread);
        if (WaitForSingleObject(leaf_ready, 5000) != WAIT_OBJECT_0) return 85;
        HANDLE file = CreateFileW(argv[5], GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, 0, nullptr);
        const uint32_t pids[] = {GetCurrentProcessId(), child.dwProcessId};
        const bool saved = file != INVALID_HANDLE_VALUE && write_all(file,
            reinterpret_cast<const char *>(pids), sizeof(pids));
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        CloseHandle(child.hProcess); CloseHandle(leaf_ready);
        if (!saved || !write_all(output, "TREE_READY", 10) || !SetEvent(parent_ready)) return 86;
        CloseHandle(parent_ready);
        if (mode == L"tree-normal") return 0;
        HANDLE never = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!never) return 87;
        WaitForSingleObject(never, INFINITE);
        return 88;
    }
    if (mode == L"inspect") {
        if (!u32(static_cast<uint32_t>(argc - 2))) return 91;
        for (int n = 2; n != argc; ++n) if (!wide(argv[n])) return 91;
        const auto needed = GetCurrentDirectoryW(0, nullptr);
        if (!needed) return 92;
        std::wstring cwd(needed, L'\0');
        const auto length = GetCurrentDirectoryW(needed, cwd.data());
        if (!length || length >= needed) return 92;
        cwd.resize(length);
        if (!wide(cwd)) return 91;
        LPWCH environment = GetEnvironmentStringsW();
        if (!environment) return 93;
        const wchar_t *keys[] = {L"FG_PROCESS_OVERRIDE", L"FG_PROCESS_DELETE", L"FG_PROCESS_EMPTY",
            L"FG_PROCESS_NEW", L"FG_PROCESS_KEEP"};
        bool ok = true;
        for (const auto *key : keys) {
            std::vector<std::wstring> found;
            for (const wchar_t *p = environment; *p; ) {
                const std::wstring entry(p);
                const auto equal = entry.find(L'=', entry[0] == L'=' ? 1 : 0);
                if (equal != std::wstring::npos && CompareStringOrdinal(entry.c_str(),
                        static_cast<int>(equal), key, -1, TRUE) == CSTR_EQUAL)
                    found.push_back(entry.substr(equal + 1));
                p += entry.size() + 1;
            }
            ok = ok && u32(static_cast<uint32_t>(found.size()));
            for (const auto &value : found) ok = ok && wide(value);
        }
        FreeEnvironmentStringsW(environment);
        return ok ? 0 : 91;
    }
    if (mode == L"bytes") {
        // 先输出两路大流，再消费stdin；可以暴露顺序写入造成的互等。
        const auto out = pattern(196613, 7), err = pattern(214127, 19);
        if (!write_all(output, out.data(), out.size()) || !write_all(error, err.data(), err.size())) return 94;
        uint64_t count = 0, hash = 14695981039346656037ull;
        char buffer[16384];
        while (true) {
            DWORD read = 0;
            const auto ok = ReadFile(GetStdHandle(STD_INPUT_HANDLE), buffer, sizeof(buffer), &read, nullptr);
            if (!ok && GetLastError() != ERROR_BROKEN_PIPE) return 95;
            if (!ok || !read) break;
            count += read;
            for (DWORD n = 0; n != read; ++n) { hash ^= static_cast<unsigned char>(buffer[n]); hash *= 1099511628211ull; }
        }
        return write_all(output, reinterpret_cast<const char *>(&count), sizeof(count)) &&
            write_all(output, reinterpret_cast<const char *>(&hash), sizeof(hash)) ? 0 : 91;
    }
    if (mode == L"empty") return 0;
    if (mode == L"exit") {
        const char bytes[] = {'e', '\0', static_cast<char>(0xff), '\r', '\n'};
        return write_all(output, bytes, sizeof(bytes)) ? 23 : 91;
    }
    if (mode == L"timeout") {
        if (!write_all(output, "READY", 5)) return 91;
        HANDLE never = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!never) return 96;
        WaitForSingleObject(never, INFINITE); // 由运行器的工作期限终止本直接子进程。
        CloseHandle(never);
        return 97;
    }
    if (mode == L"close-input") {
        if (!CloseHandle(GetStdHandle(STD_INPUT_HANDLE))) return 98;
        return write_all(output, "CLOSED", 6) ? 0 : 91;
    }
    if (mode == L"inherit" && argc == 3) {
        const auto handle = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(std::stoull(argv[2])));
        if (SetEvent(handle)) return 99;
        return write_all(output, "ISOLATED", 8) ? 0 : 91;
    }
    return 90;
}
