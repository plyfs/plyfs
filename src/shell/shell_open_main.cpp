#include "shell_runtime.h"
#include <shellapi.h>
#include <cerrno>
#include <iterator>

int wmain(int argc, wchar_t **argv) {
#ifndef FASTFS_SHELL_TEST_HOOKS
    if (argc == 3 && wcscmp(argv[1], L"--notify") == 0 && argv[2] && *argv[2]) {
        const wchar_t *msg =
            L"PlyFS Windows Service is not running.\n\n"
            L"Explorer context-menu mounting requires the PlyFS Windows Service "
            L"(re-run the installer as Administrator and check 'Install and start PlyFS Windows Service'), "
            L"or mount directly from a terminal without Administrator privileges:\n"
            L"  plyfs mount --direct <archive-or-image> <mount-folder>";
        if (wcscmp(argv[2], L"timeout") == 0) {
            msg = L"PlyFS mount timed out while preparing the virtual folder.\n"
                  L"Check `plyfs doctor` or try mounting directly from a terminal:\n"
                  L"  plyfs mount --direct <archive-or-image> <mount-folder>";
        } else if (wcscmp(argv[2], L"failed") == 0) {
            msg = L"PlyFS could not mount the selected file.\n"
                  L"Run `plyfs inspect <file>` or `plyfs doctor` in a terminal for details.";
        }
        MessageBoxW(nullptr, msg, L"PlyFS", MB_OK | MB_ICONINFORMATION);
        return 0;
    }
#endif
    if (argc != 3 || wcscmp(argv[1], L"--handoff") != 0 || !*argv[2]) return 2;
    for (const wchar_t *p = argv[2]; *p; ++p) if (*p < L'0' || *p > L'9') return 2;
    wchar_t *end = nullptr;
    errno = 0;
    unsigned long long raw = wcstoull(argv[2], &end, 10);
    if (errno || !end || *end || !raw || raw > UINTPTR_MAX) return 2;
    HANDLE section = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(raw));
    fastfs::shell::AcceptedMount mount;
    fastfs::shell::ClientOptions options;
    uint32_t timeout = 0;
    bool valid = fastfs::shell::read_handoff(section, &mount, &options, &timeout);
    CloseHandle(section);
    if (!valid) return 2;
    options.product_directory = fastfs::shell::module_directory(nullptr);
    auto status = fastfs::shell::wait_ready(mount, options, timeout);
    if (status != fastfs::shell::WaitResult::Ready) {
#ifndef FASTFS_SHELL_TEST_HOOKS
        const wchar_t *msg = (status == fastfs::shell::WaitResult::Timeout)
            ? L"PlyFS mount timed out while preparing the virtual folder.\n"
              L"Run `plyfs doctor` or try mounting directly from a terminal:\n"
              L"  plyfs mount --direct <archive-or-image> <mount-folder>"
            : L"PlyFS could not mount the selected file.\n"
              L"Run `plyfs inspect <file>` or `plyfs doctor` in a terminal for details.";
        MessageBoxW(nullptr, msg, L"PlyFS", MB_OK | MB_ICONWARNING);
#endif
        return status == fastfs::shell::WaitResult::Timeout ? 4 : 5;
    }
#ifdef FASTFS_SHELL_TEST_HOOKS
    // 自动测试只证明 READY；显式人工 E2E 才允许打开本轮 namespace 的目录。
    // 必须与 handoff 中的唯一 suffix 完全相等，产品构建不读取该测试开关。
    wchar_t explorer_suffix[65]{};
    DWORD suffix_size = GetEnvironmentVariableW(L"FASTFS_SHELL_TEST_OPEN_EXPLORER",
        explorer_suffix, static_cast<DWORD>(std::size(explorer_suffix)));
    if (!suffix_size || suffix_size >= std::size(explorer_suffix) ||
        options.test_namespace_suffix.empty() || options.test_namespace_suffix != explorer_suffix)
        return 0;
#endif
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mount.mount_point.data(),
                                static_cast<int>(mount.mount_point.size()), nullptr, 0);
    if (n <= 0) return 2;
    std::wstring path(n, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mount.mount_point.data(),
                         static_cast<int>(mount.mount_point.size()), path.data(), n);
    HRESULT initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(initialized)) return 5;
    SHELLEXECUTEINFOW open{};
    open.cbSize = sizeof(open);
    // helper 没有消息循环且调用后即退出，先完成 Shell 的打开交接。
    open.fMask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
    open.lpVerb = L"explore";
    open.lpFile = path.c_str();
    open.nShow = SW_SHOWNORMAL;
    bool ok = ShellExecuteExW(&open) != FALSE;
    CoUninitialize();
    return ok ? 0 : 5;
}
