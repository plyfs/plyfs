/**
 * @file service_installation.h
 *
 * FastFS 的显式 SCM 安装边界。安装器只注册固定的 fastfs-service.exe，
 * 不接受任意 EXE、DLL 或命令行，也不负责启动数据面进程。
 */

#ifndef FASTFS_SERVICE_INSTALLATION_H
#define FASTFS_SERVICE_INSTALLATION_H

#include "service_protocol.h"
#include "service_security.h"

#include <string>

namespace fastfs::service {

struct ServiceInstallConfiguration final {
    std::wstring service_name;
    std::wstring display_name;
    std::wstring image_path;
    std::wstring account_name;
    DWORD service_type = SERVICE_WIN32_OWN_PROCESS;
    DWORD start_type = SERVICE_AUTO_START;
    bool delayed_auto_start = false;
    DWORD error_control = SERVICE_ERROR_NORMAL;
    bool service_sid_unrestricted = true;
    DWORD failure_reset_period_seconds = 24 * 60 * 60;
    DWORD failure_restart_delay_ms = 5000;
};

struct ServiceOperationResult final {
    bool success = false;
    bool changed = false;
    DWORD error = ERROR_SUCCESS;
};

struct ServiceStatusSnapshot final {
    DWORD current_state = SERVICE_STOPPED;
    DWORD win32_exit_code = ERROR_SUCCESS;
    DWORD start_type = SERVICE_NO_CHANGE;
    std::wstring image_path;
};

/* 返回当前进程的绝对、非 reparse 可执行文件路径。 */
bool current_module_path(std::wstring *out, DWORD *error = nullptr);

/* 只做 Windows Service ImagePath 的安全引用，不执行任何外部命令。 */
bool quote_service_image_path(const std::wstring &path,
                              std::wstring *out,
                              DWORD *error = nullptr);

/* 仅允许固定文件名 fastfs-service.exe 和普通文件。 */
bool build_service_install_configuration(
    const std::wstring &executable_path,
    ServiceInstallConfiguration *out,
    DWORD *error = nullptr);

/*
 * 验证真正执行 SCM install 前的受保护安装闭包：Service 镜像必须位于
 * 非 reparse 的可信目录链中，并与同目录 Worker、plugins manifest 和
 * 可加载文件一起通过正式 bundle verifier。该函数只读，不打开或修改 SCM。
 */
bool validate_service_installation_root(
    const std::wstring &executable_path,
    DWORD *error = nullptr);

/* 下列操作只作用于固定 FASTFS_SERVICE_NAME。 */
ServiceOperationResult install_service(const std::wstring &executable_path);
ServiceOperationResult start_service();
ServiceOperationResult stop_service();
ServiceOperationResult uninstall_service();
bool query_service_status(ServiceStatusSnapshot *out, DWORD *error = nullptr);

} // namespace fastfs::service

#endif /* FASTFS_SERVICE_INSTALLATION_H */
