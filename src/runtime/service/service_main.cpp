/**
 * FastFS Windows Service Host FA03A。
 *
 * 默认入口走 SCM；`--console` 使用同一个 ServiceHost 生命周期核心，便于普通用户做
 * 协议/状态测试。该程序不加载插件、不打开 source、不启动任意子进程。
 */

#include "service_host.h"
#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
#include "service_installation.h"
#include "runtime/security/carrier_bootstrap_native.h"
#endif

#include <windows.h>

#include <clocale>
#include <cstdio>
#include <cwchar>

namespace {

SERVICE_STATUS_HANDLE g_status_handle = nullptr;
fastfs::service::ServiceHost *g_active_host = nullptr;
constexpr wchar_t k_test_stop_event_prefix[] = L"Local\\FastFS.Test.";
#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
std::wstring g_test_scm_pipe_name;
std::wstring g_test_scm_store_parent;
std::wstring g_test_scm_program_data_root;
std::wstring g_test_scm_trace_file;
bool g_test_scm_service = false;
bool g_test_scm_global_sections = false;
bool g_test_scm_worker_supervisor = false;
bool g_test_scm_formal_machine_root = false;
bool g_test_scm_formal_catalog_fixture = false;
bool g_test_scm_persistent_worker = false;
bool g_test_scm_persistent_worker_stop_on_service_stop = false;
std::wstring g_test_scm_persistent_worker_executable;
std::wstring g_test_scm_persistent_worker_runtime_root;
std::wstring g_test_scm_persistent_worker_exit_event;
#endif

#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
enum class ManagementAction {
    None,
    Install,
    Start,
    Stop,
    Status,
    Uninstall,
    BootstrapCarrier,
    VerifyInstallRoot
};
#endif

void report_status(DWORD state,
                   DWORD win32_exit_code,
                   DWORD wait_hint,
                   DWORD checkpoint)
{
    if (g_status_handle == nullptr) return;
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = win32_exit_code;
    status.dwWaitHint = wait_hint;
    status.dwCheckPoint = checkpoint;
    status.dwControlsAccepted =
        state == SERVICE_RUNNING
            ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            : 0;
    SetServiceStatus(g_status_handle, &status);
}

DWORD WINAPI service_control_handler(DWORD control,
                                     DWORD,
                                     void *,
                                     void *)
{
    if (control == SERVICE_CONTROL_STOP ||
        control == SERVICE_CONTROL_SHUTDOWN) {
        if (g_active_host != nullptr && g_active_host->request_stop()) {
            report_status(SERVICE_STOP_PENDING, NO_ERROR, 5000, 1);
        }
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI service_main(DWORD, LPWSTR *)
{
    g_status_handle = RegisterServiceCtrlHandlerExW(
        FASTFS_SERVICE_NAME,
        service_control_handler,
        nullptr);
    if (g_status_handle == nullptr) return;
    report_status(SERVICE_START_PENDING, NO_ERROR, 5000, 1);

#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
    if (g_test_scm_service) {
        if (!g_test_scm_trace_file.empty()) {
            SetEnvironmentVariableW(L"FASTFS_TEST_SERVICE_TRACE_FILE",
                                    g_test_scm_trace_file.c_str());
        }
        std::string error;
        if (!fastfs::service::configure_test_program_data_root(
                g_test_scm_program_data_root, &error)) {
            report_status(SERVICE_STOPPED, ERROR_ACCESS_DENIED, 0, 0);
            g_status_handle = nullptr;
            return;
        }
    }
    fastfs::service::ServiceHost host(
        g_test_scm_service ? g_test_scm_pipe_name : std::wstring());
    if (g_test_scm_service) {
        std::string error;
        if (!g_test_scm_global_sections ||
            (g_test_scm_formal_machine_root &&
             !host.configure_test_formal_machine_store_root(&error)) ||
            (g_test_scm_formal_catalog_fixture &&
             (!g_test_scm_formal_machine_root ||
              !host.configure_test_formal_catalog_fixture(&error))) ||
            (g_test_scm_formal_catalog_fixture &&
             !g_test_scm_persistent_worker &&
             !host.configure_test_skip_persistent_worker_recovery(&error)) ||
            (g_test_scm_persistent_worker &&
                 !host.configure_test_persistent_worker_supervisor(
                 &error, g_test_scm_persistent_worker_exit_event,
                 g_test_scm_persistent_worker_executable,
                 g_test_scm_persistent_worker_runtime_root,
                 std::wstring(), false, std::wstring(), std::wstring(),
                 std::wstring(), std::wstring(), std::wstring(),
                 g_test_scm_persistent_worker_runtime_root.empty())) ||
            (g_test_scm_persistent_worker_stop_on_service_stop &&
             !host.configure_test_persistent_worker_stop_on_service_stop(&error)) ||
            !host.configure_test_machine_store_parent(
                g_test_scm_store_parent, &error) ||
            !host.configure_test_global_section_handoff(&error) ||
            (g_test_scm_worker_supervisor &&
             !host.configure_test_service_owned_worker_supervisor(&error))) {
            report_status(SERVICE_STOPPED, ERROR_ACCESS_DENIED, 0, 0);
            g_status_handle = nullptr;
            return;
        }
    }
#else
    fastfs::service::ServiceHost host;
#endif
    g_active_host = &host;
    if (!host.start()) {
        report_status(SERVICE_STOPPED,
                      host.last_platform_error(),
                      0,
                      0);
        g_status_handle = nullptr;
        g_active_host = nullptr;
        return;
    }
    report_status(SERVICE_RUNNING, NO_ERROR, 0, 0);
    host.wait_for_stop();
    report_status(SERVICE_STOP_PENDING, NO_ERROR, 5000, 1);
    host.stop();
    report_status(SERVICE_STOPPED, NO_ERROR, 0, 0);
    g_status_handle = nullptr;
    g_active_host = nullptr;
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

int run_console(bool self_test,
                const wchar_t *stop_event_name,
                const wchar_t *pipe_name
#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
                , const wchar_t *test_store_parent
#endif
                )
{
    fastfs::service::ServiceHost host(
        pipe_name == nullptr ? std::wstring() : std::wstring(pipe_name));
#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
    if (test_store_parent != nullptr) {
        std::string error;
        if (pipe_name == nullptr ||
            !host.configure_test_machine_store_parent(test_store_parent,
                                                      &error)) {
            std::fwprintf(stderr, L"隔离 machine Store 注入失败。\n");
            return static_cast<int>(fastfs::service::ExitCode::StartFailed);
        }
    }
#endif
    g_active_host = &host;
    SetConsoleCtrlHandler(console_control_handler, TRUE);
    if (!host.start()) {
        g_active_host = nullptr;
        SetConsoleCtrlHandler(console_control_handler, FALSE);
        return static_cast<int>(fastfs::service::ExitCode::StartFailed);
    }
    if (self_test) {
        host.request_stop();
    } else if (stop_event_name != nullptr) {
        HANDLE control_event = OpenEventW(SYNCHRONIZE, FALSE, stop_event_name);
        if (control_event == nullptr) {
            host.request_stop();
            host.stop();
            g_active_host = nullptr;
            SetConsoleCtrlHandler(console_control_handler, FALSE);
            return static_cast<int>(fastfs::service::ExitCode::ProtocolFailed);
        }
        HANDLE wait_handles[] = {host.stop_event(), control_event};
        const DWORD wait_result = WaitForMultipleObjects(
            2, wait_handles, FALSE, INFINITE);
        if (wait_result == WAIT_OBJECT_0 + 1) host.request_stop();
        CloseHandle(control_event);
    } else {
        host.wait_for_stop();
    }
    host.stop();
    g_active_host = nullptr;
    SetConsoleCtrlHandler(console_control_handler, FALSE);
    return static_cast<int>(fastfs::service::ExitCode::Success);
}

void print_usage()
{
    const wchar_t *usage =
        L"用法:\n"
        L"  plyfs-service.exe                  由 Windows SCM 启动\n"
#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
        L"  plyfs-service.exe --install        注册/校准固定 PlyFS SCM 服务\n"
        L"  plyfs-service.exe --start          启动已注册的 PlyFS 服务\n"
        L"  plyfs-service.exe --stop           停止已注册的 PlyFS 服务\n"
        L"  plyfs-service.exe --status         查询 PlyFS 服务状态\n"
        L"  plyfs-service.exe --uninstall      停止并删除 PlyFS 服务注册\n"
        L"  plyfs-service.exe --bootstrap-carrier\n"
        L"                                     初始化并校验受保护 PlyFS 载体根与 ACL\n"
        L"  plyfs-service.exe --verify-install-root\n"
        L"                                     只读校验当前安装目录及祖先链是否满足服务安全策略\n"
#endif
        L"  plyfs-service.exe --console        前台运行同一 ServiceHost\n"
        L"  plyfs-service.exe --console --self-test\n"
        L"                                     启动并立即执行有界停止\n"
        L"  plyfs-service.exe --console --stop-event Local\\FastFS.Test.<id>\n"
        L"                                     （仅测试：事件触发优雅停止）\n"
        L"  plyfs-service.exe --console --pipe-name \\\\.\\pipe\\FastFS.Test.<id>\n"
        L"                                     （仅测试：使用隔离 named pipe）\n";
    std::fputws(usage, stdout);
}

#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
bool choose_management_action(ManagementAction candidate,
                               ManagementAction *action)
{
    if (action == nullptr || *action != ManagementAction::None) return false;
    *action = candidate;
    return true;
}

int run_management_action(ManagementAction action)
{
    using fastfs::service::ServiceOperationResult;
    using fastfs::service::ServiceStatusSnapshot;

    if (action == ManagementAction::BootstrapCarrier) {
        fastfs::security::CarrierBootstrapNative bootstrap;
        std::string bootstrap_error;
        if (!bootstrap.install(&bootstrap_error)) {
            std::fprintf(stderr,
                         "初始化 PlyFS 受保护载体根失败: %s\n",
                         bootstrap_error.empty() ? "unknown error" : bootstrap_error.c_str());
            return static_cast<int>(fastfs::service::ExitCode::ScmFailed);
        }
        std::fprintf(stdout, "PlyFS 受保护载体根已就绪。\n");
        return static_cast<int>(fastfs::service::ExitCode::Success);
    }

    if (action == ManagementAction::VerifyInstallRoot) {
        std::wstring executable_path;
        DWORD error = ERROR_SUCCESS;
        if (!fastfs::service::current_module_path(&executable_path, &error)) {
            std::fprintf(stderr,
                         "获取 Service 模块路径失败: %lu\n",
                         static_cast<unsigned long>(error));
            return static_cast<int>(fastfs::service::ExitCode::ScmFailed);
        }
        if (!fastfs::service::validate_service_installation_root(
                executable_path, &error)) {
            std::fprintf(
                stderr,
                "PlyFS 服务安装根安全校验失败 (win32=%lu): 路径或其祖先目录允许非管理员修改或包含符号链接。\n",
                static_cast<unsigned long>(error));
            return static_cast<int>(fastfs::service::ExitCode::ScmFailed);
        }
        std::fprintf(stdout, "PlyFS 服务安装根安全校验通过。\n");
        return static_cast<int>(fastfs::service::ExitCode::Success);
    }

    if (action == ManagementAction::Install) {
        std::wstring executable_path;
        DWORD error = ERROR_SUCCESS;
        if (!fastfs::service::current_module_path(&executable_path, &error)) {
            std::fprintf(stderr,
                         "获取 Service 模块路径失败: %lu\n",
                         static_cast<unsigned long>(error));
            return static_cast<int>(fastfs::service::ExitCode::ScmFailed);
        }
        const ServiceOperationResult result =
            fastfs::service::install_service(executable_path);
        if (!result.success) {
            if (result.error == ERROR_ACCESS_DENIED) {
                std::fprintf(
                    stderr,
                    "安装 PlyFS SCM 服务失败 (win32=5): 权限不足，或安装目录及其祖先目录允许非管理员修改。\n");
            } else if (result.error == ERROR_ALREADY_EXISTS) {
                std::fprintf(
                    stderr,
                    "安装 PlyFS SCM 服务失败 (win32=183): 已存在指向其他路径的 PlyFS 服务，请先 --uninstall 再安装。\n");
            } else {
                std::fprintf(stderr,
                             "安装 PlyFS SCM 服务失败: %lu\n",
                             static_cast<unsigned long>(result.error));
            }
            return static_cast<int>(fastfs::service::ExitCode::ScmFailed);
        }
        std::fprintf(stdout, "%s\n",
                     result.changed
                         ? "PlyFS SCM 服务已安装。"
                         : "PlyFS SCM 服务已存在且配置一致。");
        return static_cast<int>(fastfs::service::ExitCode::Success);
    }

    ServiceOperationResult result;
    switch (action) {
    case ManagementAction::Start:
        result = fastfs::service::start_service();
        break;
    case ManagementAction::Stop:
        result = fastfs::service::stop_service();
        break;
    case ManagementAction::Uninstall:
        result = fastfs::service::uninstall_service();
        break;
    case ManagementAction::Status: {
        ServiceStatusSnapshot status;
        DWORD error = ERROR_SUCCESS;
        if (!fastfs::service::query_service_status(&status, &error)) {
            std::fprintf(stderr,
                         "查询 PlyFS SCM 服务失败: %lu\n",
                         static_cast<unsigned long>(error));
            return static_cast<int>(fastfs::service::ExitCode::ScmFailed);
        }
        std::string image_utf8;
        if (!status.image_path.empty()) {
            const int needed = WideCharToMultiByte(
                CP_UTF8, 0, status.image_path.c_str(), -1, nullptr, 0, nullptr, nullptr);
            if (needed > 1) {
                image_utf8.resize(static_cast<size_t>(needed - 1));
                WideCharToMultiByte(
                    CP_UTF8, 0, status.image_path.c_str(), -1, &image_utf8[0], needed, nullptr, nullptr);
            }
        }
        std::fprintf(stdout,
                     "PlyFS state=%lu start=%lu image=%s exit=%lu\n",
                     static_cast<unsigned long>(status.current_state),
                     static_cast<unsigned long>(status.start_type),
                     image_utf8.c_str(),
                     static_cast<unsigned long>(status.win32_exit_code));
        return static_cast<int>(fastfs::service::ExitCode::Success);
    }
    case ManagementAction::None:
        return static_cast<int>(fastfs::service::ExitCode::Usage);
    case ManagementAction::Install:
    case ManagementAction::BootstrapCarrier:
    case ManagementAction::VerifyInstallRoot:
        break;
    }

    if (!result.success) {
        std::fprintf(stderr,
                     "PlyFS SCM 操作失败: %lu\n",
                     static_cast<unsigned long>(result.error));
        return static_cast<int>(fastfs::service::ExitCode::ScmFailed);
    }
    std::fprintf(stdout,
                 "PlyFS SCM 操作完成%s。\n",
                 result.changed ? "" : "（目标已处于请求状态）");
    return static_cast<int>(fastfs::service::ExitCode::Success);
}
#endif

} // namespace

int wmain(int argc, wchar_t **argv)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    std::setlocale(LC_ALL, ".UTF8");
    bool console = false;
    bool self_test = false;
    const wchar_t *stop_event_name = nullptr;
    const wchar_t *pipe_name = nullptr;
#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
    const wchar_t *test_store_parent = nullptr;
    const wchar_t *test_scm_pipe_name = nullptr;
    const wchar_t *test_scm_store_parent = nullptr;
    const wchar_t *test_scm_program_data_root = nullptr;
    const wchar_t *test_scm_trace_file = nullptr;
    bool test_scm_service = false;
    bool test_scm_global_sections = false;
    bool test_scm_worker_supervisor = false;
    bool test_scm_formal_machine_root = false;
    bool test_scm_formal_catalog_fixture = false;
    bool test_scm_persistent_worker = false;
    bool test_scm_persistent_worker_stop_on_service_stop = false;
    const wchar_t *test_scm_persistent_worker_executable = nullptr;
    const wchar_t *test_scm_persistent_worker_runtime_root = nullptr;
    const wchar_t *test_scm_persistent_worker_exit_event = nullptr;
#endif
#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
    ManagementAction management_action = ManagementAction::None;
#endif
    for (int i = 1; i < argc; ++i) {
        if (std::wcscmp(argv[i], L"--console") == 0) {
            console = true;
        } else if (std::wcscmp(argv[i], L"--self-test") == 0) {
            self_test = true;
        } else if (std::wcscmp(argv[i], L"--stop-event") == 0 &&
                   i + 1 < argc) {
            stop_event_name = argv[++i];
        } else if (std::wcscmp(argv[i], L"--pipe-name") == 0 &&
                   i + 1 < argc) {
            pipe_name = argv[++i];
#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
        } else if (std::wcscmp(argv[i], L"--test-store-parent") == 0 &&
                   i + 1 < argc) {
            test_store_parent = argv[++i];
        } else if (std::wcscmp(argv[i], L"--test-scm-service") == 0) {
            test_scm_service = true;
        } else if (std::wcscmp(argv[i], L"--test-scm-pipe-name") == 0 &&
                   i + 1 < argc) {
            test_scm_pipe_name = argv[++i];
        } else if (std::wcscmp(argv[i], L"--test-scm-store-parent") == 0 &&
                   i + 1 < argc) {
            test_scm_store_parent = argv[++i];
        } else if (std::wcscmp(argv[i], L"--test-scm-state-root") == 0 &&
                   i + 1 < argc) {
            test_scm_program_data_root = argv[++i];
        } else if (std::wcscmp(argv[i], L"--test-scm-trace-file") == 0 &&
                   i + 1 < argc) {
            test_scm_trace_file = argv[++i];
        } else if (std::wcscmp(argv[i], L"--test-scm-global-sections") == 0) {
            test_scm_global_sections = true;
        } else if (std::wcscmp(argv[i], L"--test-scm-worker-supervisor") == 0) {
            test_scm_worker_supervisor = true;
        } else if (std::wcscmp(argv[i], L"--test-scm-formal-machine-root") == 0) {
            test_scm_formal_machine_root = true;
        } else if (std::wcscmp(argv[i], L"--test-scm-formal-catalog-fixture") == 0) {
            test_scm_formal_catalog_fixture = true;
        } else if (std::wcscmp(argv[i], L"--test-scm-persistent-worker-exe") == 0 &&
                   i + 1 < argc) {
            test_scm_persistent_worker_executable = argv[++i];
            test_scm_persistent_worker = true;
        } else if (std::wcscmp(argv[i], L"--test-scm-persistent-worker-runtime-root") == 0 &&
                   i + 1 < argc) {
            test_scm_persistent_worker_runtime_root = argv[++i];
            test_scm_persistent_worker = true;
        } else if (std::wcscmp(argv[i], L"--test-scm-persistent-worker-stop-on-service-stop") == 0) {
            test_scm_persistent_worker_stop_on_service_stop = true;
        } else if (std::wcscmp(argv[i], L"--test-scm-persistent-worker-exit-event") == 0 &&
                   i + 1 < argc) {
            test_scm_persistent_worker_exit_event = argv[++i];
            test_scm_persistent_worker = true;
#endif
#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
        } else if (std::wcscmp(argv[i], L"--install") == 0) {
            if (!choose_management_action(ManagementAction::Install,
                                          &management_action)) {
                print_usage();
                return static_cast<int>(fastfs::service::ExitCode::Usage);
            }
        } else if (std::wcscmp(argv[i], L"--start") == 0) {
            if (!choose_management_action(ManagementAction::Start,
                                          &management_action)) {
                print_usage();
                return static_cast<int>(fastfs::service::ExitCode::Usage);
            }
        } else if (std::wcscmp(argv[i], L"--stop") == 0) {
            if (!choose_management_action(ManagementAction::Stop,
                                          &management_action)) {
                print_usage();
                return static_cast<int>(fastfs::service::ExitCode::Usage);
            }
        } else if (std::wcscmp(argv[i], L"--status") == 0) {
            if (!choose_management_action(ManagementAction::Status,
                                          &management_action)) {
                print_usage();
                return static_cast<int>(fastfs::service::ExitCode::Usage);
            }
        } else if (std::wcscmp(argv[i], L"--uninstall") == 0) {
            if (!choose_management_action(ManagementAction::Uninstall,
                                          &management_action)) {
                print_usage();
                return static_cast<int>(fastfs::service::ExitCode::Usage);
            }
        } else if (std::wcscmp(argv[i], L"--bootstrap-carrier") == 0) {
            if (!choose_management_action(ManagementAction::BootstrapCarrier,
                                          &management_action)) {
                print_usage();
                return static_cast<int>(fastfs::service::ExitCode::Usage);
            }
        } else if (std::wcscmp(argv[i], L"--verify-install-root") == 0) {
            if (!choose_management_action(ManagementAction::VerifyInstallRoot,
                                          &management_action)) {
                print_usage();
                return static_cast<int>(fastfs::service::ExitCode::Usage);
            }
#endif
        } else if (std::wcscmp(argv[i], L"--help") == 0 ||
                   std::wcscmp(argv[i], L"-h") == 0) {
            print_usage();
            return static_cast<int>(fastfs::service::ExitCode::Success);
        } else {
            print_usage();
            return static_cast<int>(fastfs::service::ExitCode::Usage);
        }
    }

#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
    if (management_action != ManagementAction::None &&
        (console || self_test || stop_event_name != nullptr)) {
        print_usage();
        return static_cast<int>(fastfs::service::ExitCode::Usage);
    }
#endif
    if ((self_test || stop_event_name != nullptr || pipe_name != nullptr
#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
         || test_store_parent != nullptr
#endif
         ) &&
        !console) {
        print_usage();
        return static_cast<int>(fastfs::service::ExitCode::Usage);
    }
#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
    const bool has_test_scm_arguments = test_scm_pipe_name != nullptr ||
        test_scm_store_parent != nullptr ||
        test_scm_program_data_root != nullptr ||
        test_scm_trace_file != nullptr || test_scm_global_sections ||
        test_scm_worker_supervisor || test_scm_formal_machine_root ||
        test_scm_formal_catalog_fixture || test_scm_persistent_worker ||
        test_scm_persistent_worker_stop_on_service_stop ||
        test_scm_persistent_worker_executable != nullptr ||
        test_scm_persistent_worker_runtime_root != nullptr ||
        test_scm_persistent_worker_exit_event != nullptr;
    if (test_scm_service) {
        const size_t prefix_length =
            (sizeof(FASTFS_SERVICE_TEST_PIPE_PREFIX) / sizeof(wchar_t)) - 1;
        if (console ||
#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
            management_action != ManagementAction::None ||
#endif
            self_test || stop_event_name != nullptr || pipe_name != nullptr ||
            test_store_parent != nullptr || !has_test_scm_arguments ||
            test_scm_pipe_name == nullptr || test_scm_store_parent == nullptr ||
            test_scm_program_data_root == nullptr || !test_scm_global_sections ||
            std::wcslen(test_scm_pipe_name) <= prefix_length ||
            std::wcsncmp(test_scm_pipe_name,
                         FASTFS_SERVICE_TEST_PIPE_PREFIX,
                         prefix_length) != 0) {
            print_usage();
            return static_cast<int>(fastfs::service::ExitCode::Usage);
        }
        g_test_scm_pipe_name = test_scm_pipe_name;
        g_test_scm_store_parent = test_scm_store_parent;
        g_test_scm_program_data_root = test_scm_program_data_root;
        g_test_scm_trace_file = test_scm_trace_file == nullptr
            ? std::wstring() : test_scm_trace_file;
        g_test_scm_service = true;
        g_test_scm_global_sections = true;
        g_test_scm_worker_supervisor = test_scm_worker_supervisor;
        g_test_scm_formal_machine_root = test_scm_formal_machine_root;
        g_test_scm_formal_catalog_fixture = test_scm_formal_catalog_fixture;
        g_test_scm_persistent_worker = test_scm_persistent_worker;
        g_test_scm_persistent_worker_stop_on_service_stop =
            test_scm_persistent_worker_stop_on_service_stop;
        g_test_scm_persistent_worker_executable =
            test_scm_persistent_worker_executable == nullptr
                ? std::wstring() : test_scm_persistent_worker_executable;
        g_test_scm_persistent_worker_runtime_root =
            test_scm_persistent_worker_runtime_root == nullptr
                ? std::wstring() : test_scm_persistent_worker_runtime_root;
        g_test_scm_persistent_worker_exit_event =
            test_scm_persistent_worker_exit_event == nullptr
                ? std::wstring() : test_scm_persistent_worker_exit_event;
    } else if (has_test_scm_arguments) {
        print_usage();
        return static_cast<int>(fastfs::service::ExitCode::Usage);
    }
#endif
    if (pipe_name != nullptr) {
        const size_t prefix_length =
            (sizeof(FASTFS_SERVICE_TEST_PIPE_PREFIX) / sizeof(wchar_t)) - 1;
        if (std::wcslen(pipe_name) <= prefix_length ||
            std::wcsncmp(pipe_name,
                         FASTFS_SERVICE_TEST_PIPE_PREFIX,
                         prefix_length) != 0) {
            print_usage();
            return static_cast<int>(fastfs::service::ExitCode::Usage);
        }
    }
#if !defined(FASTFS_TEST_DISABLE_SCM_MANAGEMENT)
    if (management_action != ManagementAction::None) {
        return run_management_action(management_action);
    }
#endif
    if (stop_event_name != nullptr &&
        std::wcsncmp(stop_event_name,
                     k_test_stop_event_prefix,
                     (sizeof(k_test_stop_event_prefix) / sizeof(wchar_t)) - 1) != 0) {
        print_usage();
        return static_cast<int>(fastfs::service::ExitCode::Usage);
    }
    if (console) return run_console(self_test, stop_event_name, pipe_name
#if defined(FASTFS_TEST_SERVICE_STORE_HOOK)
                                    , test_store_parent
#endif
                                    );

    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(FASTFS_SERVICE_NAME), service_main},
        {nullptr, nullptr}
    };
    if (StartServiceCtrlDispatcherW(table) == FALSE) {
        return static_cast<int>(fastfs::service::ExitCode::ScmFailed);
    }
    return static_cast<int>(fastfs::service::ExitCode::Success);
}
