/**
 * @file settings_dialog.h
 *
 * 原生 Win32 PlyFS 设置对话框、活跃挂载管理与通用快速挂载对话框（零第三方 UI 依赖，中英双语）。
 * 同时导出纯函数便于单元测试：
 *   - compute_adjacent_mount_path()：右键「挂载到旁边」目标目录推导与冲突避让
 *   - probe_settings_driver_summary()：WinFsp / Dokany 2 / ProjFS 版本、信任与熔断状态探测
 *   - probe_settings_runtime_summary()：PlyFS 版本、系统服务、Broker 与自动更新任务探测
 *   - parse_update_check_json()：解析 `plyfs update --check --json` 输出
 *   - clear_user_dokan_quarantine()：清除 Dokany 蓝屏熔断标记与提示文件
 *   - apply_system_config_from_temp_file()：UAC 提权后安全回写系统级 config.toml
 */

#ifndef FASTFS_SHELL_SETTINGS_DIALOG_H
#define FASTFS_SHELL_SETTINGS_DIALOG_H

#include <string>
#include <windows.h>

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

struct SettingsRuntimeSummary final {
    std::wstring plyfs_version;
    bool plyfs_svc_installed = false;
    bool plyfs_svc_running = false;
    bool broker_svc_installed = false;
    bool broker_svc_running = false;
    bool autoupdate_task_registered = false;
};

struct UpdateCheckResult final {
    bool ok = false;
    std::string decision; // "up_to_date" | "update_available" | "ignored" | "rejected" | "error"
    std::string current_version;
    std::string latest_version;
    std::string verified_key_id;
    bool requires_driver_upgrade = false;
    std::string release_notes_url;
    std::string reason;
};

/// 根据源压缩包/镜像路径推导同目录下的「挂载到旁边」目标目录。
/// 例：`D:\Data\game.tar.zst` -> `D:\Data\game`；若目标已存在则自动避让为
/// `D:\Data\game (mounted)`、`D:\Data\game (mounted 2)` 等。
std::wstring compute_adjacent_mount_path(const std::wstring &source_path);

/// 探测本机 WinFsp / Dokany 2 / ProjFS 版本、签名信任与 Dokany 熔断状态
/// （绝不启动或启用任何内核驱动服务）。
SettingsDriverSummary probe_settings_driver_summary();

/// 探测本机 PlyFS 版本、PlyFS / PlyfsBrokerSvc 服务状态及免 UAC 自动更新任务注册状态
/// （纯只读查询，不触发提权或启动服务）。
SettingsRuntimeSummary probe_settings_runtime_summary(const std::wstring &product_dir);

/// 解析 `plyfs update --check --json` 的单行 JSON 输出。
bool parse_update_check_json(const std::string &json_output, UpdateCheckResult *out);

/// 使用显式宽字符消息（TCM_INSERTITEMW）填充设置窗口 4 个 Tab 标题，供对话框与无头控件回读自测复用。
bool populate_settings_tab_headers(HWND htab, bool zh);

/// 获取用户级 Dokany 熔断标记路径（%LOCALAPPDATA%\PlyFS\dokan-quarantine.json）。
std::wstring resolve_user_dokan_quarantine_path();

/// 清除用户级 Dokany 熔断标记及提示文件。
bool clear_user_dokan_quarantine();

/// 供 UAC 提权子进程调用：解析临时 TOML 并原子写入系统级 %PROGRAMDATA%\PlyFS\config.toml。
bool apply_system_config_from_temp_file(const std::wstring &temp_toml_path,
                                        std::string *error = nullptr);

/// 打开原生 Win32 PlyFS 设置窗口（阻塞直到用户关闭；initial_tab=3 直接进入「活跃挂载」页）。
int run_settings_dialog(const std::wstring &product_dir, bool zh, int initial_tab = 0);

/// 供卸载程序复用：无活跃挂载时静默返回 0；有活跃挂载时打开「活跃挂载」管理页供用户
/// 查看/一键全部卸载。返回 0 表示继续卸载软件，返回非 0 表示用户取消卸载。
int run_active_mounts_uninstall_dialog(const std::wstring &product_dir, bool zh);

/// 打开通用快速挂载对话框（支持所有远程 URL 与本地压缩包/镜像/目录路径）。
int run_quick_mount_dialog(const std::wstring &product_dir,
                           const std::wstring &default_parent_dir,
                           bool zh);

} // namespace fastfs::shell

#endif // FASTFS_SHELL_SETTINGS_DIALOG_H
