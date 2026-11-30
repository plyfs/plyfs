#ifndef FASTFS_SHELL_RUNTIME_H
#define FASTFS_SHELL_RUNTIME_H
#include "shell_client.h"
#include <windows.h>
#include <shobjidl.h>

namespace fastfs::shell {
inline constexpr CLSID kCommandClsid =
    {0x15be20fa, 0xc4c0, 0x458e, {0x8b, 0xcf, 0x6c, 0x90, 0x45, 0x5a, 0xd2, 0x71}};

void set_shell_module(HMODULE module) noexcept;
std::wstring module_directory(HMODULE module);
bool selection_path(IShellItemArray *items, std::wstring *out);
bool selection_path_for_plugins_dir(IShellItemArray *items,
                                    const std::wstring &plugins_dir,
                                    std::wstring *out);
// 未命名只读 section + 显式继承列表；命令行只含 handle 数字。
bool launch_open_helper(const AcceptedMount &mount, const ClientOptions &options,
                        uint32_t ready_timeout_ms = 300000,
                        HANDLE *child_process = nullptr);
bool launch_notify_error_helper(const std::wstring &product_directory,
                                const wchar_t *reason) noexcept;
bool read_handoff(HANDLE section, AcceptedMount *mount, ClientOptions *options,
                   uint32_t *ready_timeout_ms);

using SubmitHook = bool (*)(const std::wstring &, const ClientOptions &,
                            AcceptedMount *, std::string *);
using LaunchHook = bool (*)(const AcceptedMount &, const ClientOptions &,
                            uint32_t, HANDLE *);
} // namespace fastfs::shell
#endif
