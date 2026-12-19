#pragma once

#include <cctype>
#include <string>
#include <string_view>

namespace fastfs::cli {

inline std::string ascii_lower_copy(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (unsigned char ch : s) {
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    return out;
}

inline std::string_view strip_path_prefix(std::string_view path)
{
    const size_t pos = path.find_last_of("/\\");
    return (pos == std::string_view::npos) ? path : path.substr(pos + 1);
}

inline bool is_gpl_optional_plugin_utf8(std::string_view dll_name)
{
    const std::string base = ascii_lower_copy(strip_path_prefix(dll_name));
    return base == "dwarfs-backend.dll" ||
           base == "ntfs-backend.dll" ||
           base == "fuse2fs-backend.dll" ||
           base == "winfsp-frontend.dll" ||
           base == "dokany-frontend.dll";
}

inline constexpr const char *kInstallFullCommand =
    "irm https://plyfs.github.io/install-full.ps1 | iex";

inline std::string format_gpl_plugin_hint(std::string_view dll_name, bool zh)
{
    const std::string base = ascii_lower_copy(strip_path_prefix(dll_name));
    if (base == "dwarfs-backend.dll") {
        if (zh) {
            return std::string(
                "提示: DwarFS (.dwarfs) 属于可选 Full-GPL 插件，纯 MIT 版默认不包含。\n"
                "  - 切换到 Full-GPL 桌面版（含 WinFsp + DwarFS/NTFS/Ext4 插件）:\n"
                "      ") + kInstallFullCommand + "\n"
                "  - 或在纯 MIT 版改用零依赖压缩随机读格式: SquashFS (.squashfs) / EROFS (.erofs)。\n";
        }
        return std::string(
            "Hint: DwarFS (.dwarfs) is provided by the optional Full-GPL plugin pack (not bundled in the MIT build).\n"
            "  - Upgrade to Full-GPL Desktop (WinFsp + DwarFS/NTFS/Ext4 plugins):\n"
            "      ") + kInstallFullCommand + "\n"
            "  - Pure-MIT compressed random-read alternatives: SquashFS (.squashfs) or EROFS (.erofs).\n";
    }
    if (base == "fuse2fs-backend.dll") {
        if (zh) {
            return std::string(
                "提示: 可写 Ext4 (fuse2fs) 属于可选 Full-GPL 插件，纯 MIT 版默认不包含。\n"
                "  - 切换到 Full-GPL 桌面版:\n"
                "      ") + kInstallFullCommand + "\n"
                "  - 若只需只读访问 Ext2/Ext3/Ext4，去掉 --rw 即可使用纯 MIT 内置 ext2-backend。\n";
        }
        return std::string(
            "Hint: Writable Ext4 (fuse2fs) is provided by the optional Full-GPL plugin pack (not bundled in the MIT build).\n"
            "  - Upgrade to Full-GPL Desktop:\n"
            "      ") + kInstallFullCommand + "\n"
            "  - For read-only Ext2/Ext3/Ext4 access in the pure-MIT edition, omit --rw to use the built-in MIT ext2-backend.\n";
    }
    if (base == "ntfs-backend.dll") {
        if (zh) {
            return std::string(
                "提示: NTFS 镜像后端 (ntfs-3g) 属于可选 Full-GPL 插件，纯 MIT 版默认不包含。\n"
                "  - 切换到 Full-GPL 桌面版:\n"
                "      ") + kInstallFullCommand + "\n";
        }
        return std::string(
            "Hint: NTFS image mounting (ntfs-3g) is provided by the optional Full-GPL plugin pack (not bundled in the MIT build).\n"
            "  - Upgrade to Full-GPL Desktop:\n"
            "      ") + kInstallFullCommand + "\n";
    }
    if (base == "winfsp-frontend.dll" || base == "dokany-frontend.dll") {
        if (zh) {
            return std::string(
                "提示: WinFsp / Dokany 2 挂载前端属于可选 Full-GPL 插件（用于 --cow / --rw 及盘符挂载）。\n"
                "  - 一键安装 Full-GPL 桌面版与驱动:\n"
                "      ") + kInstallFullCommand + "\n"
                "  - 若仅需只读目录挂载，纯 MIT 版可直接使用系统内置 Windows ProjFS（去掉 -f winfsp/dokan）。\n";
        }
        return std::string(
            "Hint: WinFsp / Dokany 2 frontends are provided by the optional Full-GPL plugin pack (required for --cow / --rw).\n"
            "  - Install Full-GPL Desktop + driver:\n"
            "      ") + kInstallFullCommand + "\n"
            "  - For read-only directory mounts in the pure-MIT edition, omit -f winfsp/dokan to use built-in Windows ProjFS.\n";
    }
    return {};
}

inline std::string format_writable_frontend_missing_hint(bool has_cow,
                                                         bool mit_only_build,
                                                         bool zh)
{
    const char *mode_zh = has_cow ? "--cow 写时复制" : "--rw 可写挂载";
    const char *mode_en = has_cow ? "--cow copy-on-write" : "--rw writable mount";
    if (mit_only_build) {
        if (zh) {
            return std::string("当前安装的是纯 MIT 版，") + mode_zh +
                   " 需要可选 Full-GPL 插件与 WinFsp / Dokany 2 驱动（Windows ProjFS 仅支持只读）。\n"
                   "  - 一键切换到 Full-GPL 桌面版:\n"
                   "      " + kInstallFullCommand + "\n"
                   "  - 或去掉 --cow/--rw 使用只读挂载 / `plyfs inspect`。\n";
        }
        return std::string("This is the pure-MIT edition; ") + mode_en +
               " requires the optional Full-GPL plugin pack with WinFsp or Dokany 2 (Windows ProjFS is read-only).\n"
               "  - Upgrade to Full-GPL Desktop:\n"
               "      " + kInstallFullCommand + "\n"
               "  - Or omit --cow/--rw for read-only mount / `plyfs inspect`.\n";
    }
    if (zh) {
        return std::string(mode_zh) +
               " 需要 WinFsp 或 Dokany 2 驱动（ProjFS 不支持）。\n"
               "  - 可运行 `plyfs doctor` 检查驱动状态，或重新运行 Full-GPL 安装器自动部署 WinFsp:\n"
               "      " + kInstallFullCommand + "\n";
    }
    return std::string(mode_en) +
           " requires WinFsp or Dokany 2 driver (Windows ProjFS is read-only).\n"
           "  - Run `plyfs doctor` to inspect drivers, or re-run the Full-GPL installer to deploy WinFsp:\n"
           "      " + kInstallFullCommand + "\n";
}

inline std::string format_gpl_plugin_hint_w(const wchar_t *dll_name, bool zh)
{
    if (dll_name == nullptr) return {};
    std::string ascii;
    for (const wchar_t *p = dll_name; *p != L'\0'; ++p) {
        ascii.push_back((*p >= 0 && *p < 128) ? static_cast<char>(*p) : '?');
    }
    return format_gpl_plugin_hint(ascii, zh);
}

} // namespace fastfs::cli
