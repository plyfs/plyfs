/**
 * FastFS per-user Manager FA05-I00。
 *
 * console Host 提供当前用户控制入口；限定 readonly 生命周期按 FA10 合同交给 Service。
 * --service-pipe 仅接受隔离测试端点，并使用独立 public pipe/mutex namespace。
 */

#include "manager_host.h"
#include "../config/plyfs_config.h"
#include "../service/service_protocol.h"

#include <windows.h>

#include <cwchar>

namespace {

constexpr wchar_t k_test_stop_event_prefix[] = L"Local\\FastFS.Manager.Test.";
constexpr wchar_t k_product_stop_event_prefix[] = L"Local\\PlyFS.Manager.Product.";
constexpr wchar_t k_legacy_product_stop_event_prefix[] = L"Local\\FastFS.Manager.Product.";
fastfs::manager::ManagerHost *g_active_host = nullptr;

bool valid_test_service_pipe_name(const wchar_t *name)
{
    if (name == nullptr) return true;
    const size_t prefix_length =
        (sizeof(FASTFS_SERVICE_TEST_PIPE_PREFIX) / sizeof(wchar_t)) - 1;
    const size_t length = std::wcslen(name);
    if (length <= prefix_length || length > prefix_length + 64 ||
        std::wcsncmp(name, FASTFS_SERVICE_TEST_PIPE_PREFIX, prefix_length) != 0) {
        return false;
    }
    for (size_t index = prefix_length; index != length; ++index) {
        const wchar_t value = name[index];
        if (!((value >= L'0' && value <= L'9') ||
              (value >= L'A' && value <= L'Z') ||
              (value >= L'a' && value <= L'z') ||
              value == L'.' || value == L'-' || value == L'_')) {
            return false;
        }
    }
    return true;
}

BOOL WINAPI console_control_handler(DWORD control)
{
    if (control == CTRL_C_EVENT ||
        control == CTRL_BREAK_EVENT ||
        control == CTRL_CLOSE_EVENT ||
        control == CTRL_SHUTDOWN_EVENT) {
        if (g_active_host != nullptr) g_active_host->request_stop();
        return TRUE;
    }
    return FALSE;
}

int run_console(const wchar_t *stop_event_name,
                const wchar_t *service_pipe_name)
{
    // 测试端点同时隔离 Manager 的 public pipe/mutex，避免占用产品单实例。
    const std::wstring test_namespace = service_pipe_name == nullptr
        ? std::wstring()
        : std::wstring(service_pipe_name +
              (sizeof(FASTFS_SERVICE_TEST_PIPE_PREFIX) / sizeof(wchar_t)) - 1);
    fastfs::manager::ManagerHost host(
        service_pipe_name == nullptr
            ? FASTFS_SERVICE_PIPE_NAME
            : service_pipe_name,
        FASTFS_MANAGER_CAPABILITIES,
        test_namespace);
    g_active_host = &host;
    SetConsoleCtrlHandler(console_control_handler, TRUE);
    if (!host.start()) {
        g_active_host = nullptr;
        SetConsoleCtrlHandler(console_control_handler, FALSE);
        return static_cast<int>(fastfs::manager::ManagerExitCode::StartFailed);
    }
    if (stop_event_name != nullptr) {
        HANDLE event = OpenEventW(SYNCHRONIZE, FALSE, stop_event_name);
        if (event == nullptr) {
            host.request_stop();
            host.stop();
            g_active_host = nullptr;
            SetConsoleCtrlHandler(console_control_handler, FALSE);
            return static_cast<int>(fastfs::manager::ManagerExitCode::ProtocolFailed);
        }
        HANDLE waits[] = {host.stop_event(), event};
        const DWORD result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (result == WAIT_OBJECT_0 + 1) host.request_stop();
        CloseHandle(event);
    } else {
        host.wait_for_stop();
    }
    host.stop();
    g_active_host = nullptr;
    SetConsoleCtrlHandler(console_control_handler, FALSE);
    return static_cast<int>(fastfs::manager::ManagerExitCode::Success);
}

void print_usage()
{
    const wchar_t *usage =
        L"用法:\n"
        L"  plyfs-manager.exe --console\n"
        L"  plyfs-manager.exe --console --service-pipe <FastFS.Test pipe>\n"
        L"                                     （仅测试：使用隔离 Service pipe）\n"
        L"  plyfs-manager.exe --console --stop-event Local\\FastFS.Manager.Test.<id>\n"
        L"  plyfs-manager.exe --console --stop-event Local\\PlyFS.Manager.Product.<id>\n";
    DWORD written = 0;
    WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE),
                  usage,
                  static_cast<DWORD>(wcslen(usage)),
                  &written,
                  nullptr);
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    bool console = false;
    const wchar_t *stop_event_name = nullptr;
    const wchar_t *service_pipe_name = nullptr;
    for (int index = 1; index < argc; ++index) {
        if (std::wcscmp(argv[index], L"--console") == 0) {
            console = true;
        } else if (std::wcscmp(argv[index], L"--stop-event") == 0 &&
                   index + 1 < argc) {
            stop_event_name = argv[++index];
        } else if (std::wcscmp(argv[index], L"--service-pipe") == 0 &&
                   index + 1 < argc) {
            service_pipe_name = argv[++index];
        } else if (std::wcscmp(argv[index], L"--help") == 0 ||
                   std::wcscmp(argv[index], L"-h") == 0) {
            print_usage();
            return static_cast<int>(fastfs::manager::ManagerExitCode::Success);
        } else {
            print_usage();
            return static_cast<int>(fastfs::manager::ManagerExitCode::Usage);
        }
    }
    const bool valid_stop_event = stop_event_name == nullptr ||
        std::wcsncmp(stop_event_name,
                     k_test_stop_event_prefix,
                     (sizeof(k_test_stop_event_prefix) / sizeof(wchar_t)) - 1) == 0 ||
        std::wcsncmp(stop_event_name,
                     k_product_stop_event_prefix,
                     (sizeof(k_product_stop_event_prefix) / sizeof(wchar_t)) - 1) == 0 ||
        std::wcsncmp(stop_event_name,
                     k_legacy_product_stop_event_prefix,
                     (sizeof(k_legacy_product_stop_event_prefix) / sizeof(wchar_t)) - 1) == 0;
    if (!console || !valid_stop_event ||
        !valid_test_service_pipe_name(service_pipe_name)) {
        print_usage();
        return static_cast<int>(fastfs::manager::ManagerExitCode::Usage);
    }
    plyfs::config::load_and_apply_runtime_config(false);
    return run_console(stop_event_name, service_pipe_name);
}
