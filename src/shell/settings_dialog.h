/**
 * @file settings_dialog.h
 *
 * 原生 Win32 PlyFS 设置对话框与配套工具函数（零第三方 UI 依赖，中英双语）。
 * 同时导出纯函数便于单元测试：
 *   - compute_adjacent_mount_path()：右键「挂载到旁边」目标目录推导与冲突避让
 *   - probe_settings_driver_summary()：WinFsp / Dokany 2 / ProjFS 版本、信任与熔断状态探测
 *   - clear_user_dokan_quarantine()：清除 Dokany 蓝屏熔断标记与提示文件
 *   - apply_system_config_from_temp_file()：UAC 提权后安全回写系统级 config.toml
 */

#ifndef FASTFS_SHELL_SETTINGS_DIALOG_H
#define FASTFS_SHELL_SETTINGS_DIALOG_H

#include <string>

namespace fastfs::shell {

struct SettingsDriverSummary final {
    bool winfsp_installed = false;
    bool winfsp_trusted = false;
    bool winfsp_update_available = false;
    std::wstring winfsp_version;

    bool dokan_installed = false;
    bool dokan_service_disabled = false;
    bool dokan_service_running = false;
    bool dokan_update_available = false;
    bool dokan_quarantined = false;
    std::wstring dokan_version;
    std::string dokan_quarantine_reason;

    bool projfs_ready = false;
};

/// 根据源压缩包/镜像路径推导同目录下的「挂载到旁边」目标目录。
/// 例：`D:\Data\game.tar.zst` -> `D:\Data\game`；若目标已存在则自动避让为
/// `D:\Data\game (mounted)`、`D:\Data\game (mounted 2)` 等。
std::wstring compute_adjacent_mount_path(const std::wstring &source_path);

/// 探测本机 WinFsp / Dokany 2 / ProjFS 版本、签名信任与 Dokany 熔断状态
/// （绝不启动或启用任何内核驱动服务）。
SettingsDriverSummary probe_settings_driver_summary();

/// 获取用户级 Dokany 熔断标记路径（%LOCALAPPDATA%\PlyFS\dokan-quarantine.json）。
std::wstring resolve_user_dokan_quarantine_path();

/// 清除用户级 Dokany 熔断标记及提示文件。
bool clear_user_dokan_quarantine();

/// 供 UAC 提权子进程调用：解析临时 TOML 并原子写入系统级 %PROGRAMDATA%\PlyFS\config.toml。
bool apply_system_config_from_temp_file(const std::wstring &temp_toml_path,
                                        std::string *error = nullptr);

/// 打开原生 Win32 PlyFS 设置窗口（阻塞直到用户关闭）。
int run_settings_dialog(const std::wstring &product_dir, bool zh);

} // namespace fastfs::shell

#endif // FASTFS_SHELL_SETTINGS_DIALOG_H
