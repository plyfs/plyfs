#ifndef FASTFS_SHELL_RUNTIME_H
#define FASTFS_SHELL_RUNTIME_H
#include "shell_client.h"
#include <windows.h>
#include <shobjidl.h>

namespace fastfs::shell {
inline constexpr CLSID kCommandClsid =
    {0x15be20fa, 0xc4c0, 0x458e, {0x8b, 0xcf, 0x6c, 0x90, 0x45, 0x5a, 0xd2, 0x71}};
inline constexpr CLSID kDirUnmountClsid =
    {0x7c6a58b2, 0x3e49, 0x4f91, {0x9a, 0x2e, 0x4d, 0x12, 0xf8, 0xb5, 0x0c, 0x94}};

void set_shell_module(HMODULE module) noexcept;
std::wstring module_directory(HMODULE module);
bool is_zh_ui() noexcept;
std::wstring canonicalize_local_path(const std::wstring &path);
bool selection_path(IShellItemArray *items, std::wstring *out);
bool selection_path_for_plugins_dir(IShellItemArray *items,
                                    const std::wstring &plugins_dir,
                                    std::wstring *out);
bool selection_directory_path(IShellItemArray *items, std::wstring *out);
bool is_source_currently_mounted(const std::wstring &source_path);
bool is_mount_point_currently_mounted(const std::wstring &dir_path);
// 未命名只读 section + 显式继承列表；命令行只含 handle 数字。
bool launch_open_helper(const AcceptedMount &mount, const ClientOptions &options,
                        uint32_t ready_timeout_ms = 300000,
                        HANDLE *child_process = nullptr);
bool launch_notify_error_helper(const std::wstring &product_directory,
                                const wchar_t *reason) noexcept;
bool launch_action_helper(const std::wstring &product_directory,
                          const wchar_t *flag,
                          const std::wstring &target_path,
                          HANDLE *child_process = nullptr) noexcept;
bool launch_settings_helper(const std::wstring &product_directory,
                            HANDLE *child_process = nullptr) noexcept;
bool read_handoff(HANDLE section, AcceptedMount *mount, ClientOptions *options,
                   uint32_t *ready_timeout_ms);

using SubmitHook = bool (*)(const std::wstring &, const ClientOptions &,
                            AcceptedMount *, std::string *);
using LaunchHook = bool (*)(const AcceptedMount &, const ClientOptions &,
                            uint32_t, HANDLE *);
} // namespace fastfs::shell
#endif
