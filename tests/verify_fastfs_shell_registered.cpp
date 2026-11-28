// FA07.03 显式真实注册验收宿主；只读注册表/COM，绝不调用 Invoke。
// 不加入 CTest：由用户授权后的验收脚本显式运行，不创建 activation context。
#include "shell/shell_registration.h"
#include "shell/shell_runtime.h"
#include <objbase.h>
#include <cstdio>
#include <stdexcept>
#include <vector>

namespace {
void require(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}
std::wstring read_string(const std::wstring &path, const wchar_t *name) {
    HKEY key = nullptr;
    require(RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, KEY_READ | KEY_WOW64_64KEY,
                          &key) == ERROR_SUCCESS, "registered HKCU key missing");
    DWORD type = 0, bytes = 0;
    LSTATUS status = RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes);
    if (status != ERROR_SUCCESS || type != REG_SZ || bytes < 2 || bytes > 65536 || bytes % 2) {
        RegCloseKey(key); require(false, "invalid registered string");
    }
    std::vector<wchar_t> value(bytes / 2, 0xffff);
    status = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE *>(value.data()), &bytes);
    RegCloseKey(key);
    require(status == ERROR_SUCCESS && type == REG_SZ && bytes == value.size() * 2 &&
             value.back() == 0, "invalid registered string payload");
    return std::wstring(value.data(), value.size() - 1);
}
bool same_path(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
                                 static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
void title(IExplorerCommand *command) {
    PWSTR value = nullptr;
    require(SUCCEEDED(command->GetTitle(nullptr, &value)) && value && *value, "GetTitle failed");
    CoTaskMemFree(value);
}
void state(IExplorerCommand *command, const std::wstring &path, EXPCMDSTATE expected) {
    IShellItem *item = nullptr;
    require(SUCCEEDED(SHCreateItemFromParsingName(path.c_str(), nullptr, IID_PPV_ARGS(&item))), "shell item failed");
    IShellItemArray *items = nullptr;
    HRESULT status = SHCreateShellItemArrayFromShellItem(item, IID_PPV_ARGS(&items));
    SFGAOF attributes = 0;
    require(SUCCEEDED(item->GetAttributes(SFGAO_FILESYSTEM | SFGAO_FOLDER | SFGAO_STREAM, &attributes)),
             "shell attributes failed");
    std::printf("REAL_SHELL_ATTRIBUTES=0x%08lx\n", static_cast<unsigned long>(attributes));
    item->Release(); require(SUCCEEDED(status), "shell item array failed");
    EXPCMDSTATE actual = ECS_HIDDEN;
    ULONGLONG start = GetTickCount64();
    status = command->GetState(items, FALSE, &actual);
    ULONGLONG elapsed = GetTickCount64() - start;
    items->Release();
    std::printf("GetState expected=%u actual=%u elapsed_ms=%llu\n", unsigned(expected), unsigned(actual), elapsed);
    require(SUCCEEDED(status) && actual == expected && elapsed < 50, "GetState failed or over budget");
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    try {
        require(argc >= 5 && !wcscmp(argv[2], L"--product-dir"),
            "usage: registered|absent|hold --product-dir <bin> --fixture <file.zip>");
        std::wstring mode = argv[1], directory = argv[3];
        require((mode == L"registered" || mode == L"absent" || mode == L"hold") &&
                  argc == 6 && !wcscmp(argv[4], L"--fixture"), "invalid probe arguments");
        std::wstring fixture = argv[5];
        require(directory.size() > 3 && directory[1] == L':' && directory[2] == L'\\' &&
                 directory.back() != L'\\', "use a normalized absolute product bin");
        const std::wstring base = L"Software\\Classes\\";
        const std::wstring cls = base + fastfs::shell::kRegistrationClassKey;
        const std::wstring verb = base + fastfs::shell::kRegistrationVerbKey;
        if (mode == L"absent") {
            for (const auto &path : {cls, cls + L"\\InprocServer32", verb}) {
                HKEY key = nullptr;
                LSTATUS status = RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0,
                    KEY_READ | KEY_WOW64_64KEY, &key);
                if (key) RegCloseKey(key);
                require(status == ERROR_FILE_NOT_FOUND, "product HKCU key remains after uninstall");
            }
        } else {
            require(read_string(cls, L"PlyFSOwner") == fastfs::shell::kRegistrationOwner, "owner mismatch");
            require(same_path(read_string(cls, L"PlyFSProductDirectory"), directory), "product directory mismatch");
            require(same_path(read_string(cls + L"\\InprocServer32", L""),
                               directory + L"\\plyfs-shell-command.dll"), "DLL binding mismatch");
            require(read_string(cls + L"\\InprocServer32", L"ThreadingModel") == L"Both", "threading model mismatch");
            require(read_string(verb, L"ExplorerCommandHandler") == fastfs::shell::kCommandClsidText, "verb binding mismatch");
        }
        require(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)), "CoInitializeEx failed");
        IExplorerCommand *command = nullptr;
        HRESULT status = CoCreateInstance(fastfs::shell::kCommandClsid, nullptr, CLSCTX_INPROC_SERVER,
                                          IID_IExplorerCommand, reinterpret_cast<void **>(&command));
        std::printf("REAL_REGISTRY_COM HRESULT=0x%08lx pid=%lu mode=%ls\n",
                     static_cast<unsigned long>(status), GetCurrentProcessId(), mode.c_str());
        if (mode == L"absent") {
            if (command) command->Release(); CoUninitialize();
            require(status == REGDB_E_CLASSNOTREG, "fresh host still activates after uninstall");
            std::puts("PASS: exact uninstall / fresh COM host alive"); return 0;
        }
        require(SUCCEEDED(status) && command, "real registry COM activation failed");
        HMODULE module = GetModuleHandleW(L"plyfs-shell-command.dll");
        wchar_t loaded[32768];
        DWORD size = GetModuleFileNameW(module, loaded, 32768);
        require(module && size && size < 32768 &&
                  same_path(std::wstring(loaded, size), directory + L"\\plyfs-shell-command.dll"),
                 "COM loaded an unexpected DLL");
        std::printf("REGISTERED_DLL_PATH_MATCH=1\n");
        title(command);
        state(command, fixture, ECS_ENABLED);
        state(command, fixture.substr(0, fixture.find_last_of(L'\\')) + L"\\plain.txt", ECS_HIDDEN);
        if (mode == L"hold") {
            std::puts("HOLD_READY"); std::fflush(stdout);
            HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
            const ULONGLONG deadline = GetTickCount64() + 30000;
            DWORD available = 0;
            while (GetTickCount64() < deadline) {
                require(PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr), "hold parent disconnected");
                if (available) break;
                Sleep(10);
            }
            require(available > 0, "hold timeout");
            char signal = 0; DWORD got = 0;
            require(ReadFile(input, &signal, 1, &got, nullptr) && got == 1 && signal == 'G', "bad hold signal");
            title(command);
            std::puts("OLD_OBJECT_ALIVE_AFTER_UNREGISTER=1");
        }
        command->Release(); CoFreeUnusedLibraries(); CoUninitialize();
        std::puts("PASS: real registry COM / title / state; Invoke not called"); return 0;
    } catch (const std::exception &error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1;
    }
}
