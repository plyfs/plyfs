#pragma once

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>

namespace plyfs_cli {

inline bool starts_with_ci(const wchar_t *value, const wchar_t *prefix)
{
    if (!value || !prefix) return false;
    while (*prefix) {
        wchar_t a = *value++;
        wchar_t b = *prefix++;
        if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b - L'A' + L'a');
        if (a != b) return false;
    }
    return true;
}

inline bool detect_zh_ui()
{
    const wchar_t *env_vars[] = {L"PLYFS_LANG", L"LC_ALL", L"LANG"};
    wchar_t buf[64]{};
    for (const wchar_t *name : env_vars) {
        const DWORD n = GetEnvironmentVariableW(name, buf, 64);
        if (n > 0 && n < 64) {
            if (starts_with_ci(buf, L"zh")) return true;
            if (starts_with_ci(buf, L"en") || std::wcscmp(buf, L"C") == 0 ||
                starts_with_ci(buf, L"posix")) {
                return false;
            }
        }
    }
    const LANGID lang = GetUserDefaultUILanguage();
    return PRIMARYLANGID(lang) == LANG_CHINESE;
}

inline bool is_zh()
{
    static const bool cached = detect_zh_ui();
    return cached;
}

inline bool is_help_flag(const wchar_t *arg)
{
    return arg != nullptr &&
           (std::wcscmp(arg, L"--help") == 0 ||
            std::wcscmp(arg, L"-h") == 0 ||
            std::wcscmp(arg, L"-?") == 0);
}

inline bool is_json_flag(const wchar_t *arg)
{
    return arg != nullptr &&
           (std::wcscmp(arg, L"--json") == 0 ||
            std::wcscmp(arg, L"-j") == 0);
}

inline std::wstring to_lower_ascii(const std::wstring &in)
{
    std::wstring out = in;
    for (wchar_t &c : out) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return out;
}

inline void print_level1_usage(FILE *stream, bool plyfs_brand, bool zh)
{
    if (!plyfs_brand) {
        if (zh) {
            std::fputs(
                "usage: fastfsctl probe <source> [-b|--backend <name>] [-o|--opt <k=v>]... [--rw] [--allow-remote] [--plugins-dir <dir>] [-j|--json]\n"
                "       fastfsctl inspect <source> [-s|--slot <N>] [--allow-remote] [--plugins-dir <dir>] [--stats] [-j|--json]\n"
                "       fastfsctl mount <source> [-m|--mount-point <dir>] [-b|--backend <name>] [-o|--opt <k=v>]... [--mode readonly] [--wait-ready] [--persistent --operation-id <32-hex>] [-j|--json]\n"
                "       fastfsctl list|status|unmount|cancel|run|backends|stats|system-dirs|doctor|cleanup-shadow [options]\n"
                "       fastfsctl help [<command> [<topic>]] | --help | -h | --version | -v\n",
                stream);
        } else {
            std::fputs(
                "usage: fastfsctl probe <source> [-b|--backend <name>] [-o|--opt <k=v>]... [--rw] [--allow-remote] [--plugins-dir <dir>] [-j|--json]\n"
                "       fastfsctl inspect <source> [-s|--slot <N>] [--allow-remote] [--plugins-dir <dir>] [--stats] [-j|--json]\n"
                "       fastfsctl mount <source> [-m|--mount-point <dir>] [-b|--backend <name>] [-o|--opt <k=v>]... [--mode readonly] [--wait-ready] [--persistent --operation-id <32-hex>] [-j|--json]\n"
                "       fastfsctl list|status|unmount|cancel|run|backends|stats|system-dirs|doctor|cleanup-shadow [options]\n"
                "       fastfsctl help [<command> [<topic>]] | --help | -h | --version | -v\n",
                stream);
        }
        return;
    }

    if (zh) {
        std::fputs(
            "usage: plyfs <command> [options]\n"
            "       plyfs inspect <source> [-s|--slot <N>] [--allow-remote] [-j|--json]\n"
            "       plyfs mount <source> [<dir>|-m <dir>] [-d|--direct] [-b <name>] [-o <k=v>]... [-j|--json]\n"
            "       plyfs run <source> -m <dir> --mode readonly --wait-ready [-j|--json] -- <exe> [arg]\n"
            "       plyfs help [<command> [<topic>]] | -h | --help | -v | --version\n"
            "\n"
            "常用挂载与浏览:\n"
            "  inspect <source>          免驱动/免权限穿透查看压缩包、磁盘镜像、分区与 WIM 内部结构\n"
            "  extract <source> ...      免驱动按需精确提取本地或 HTTP Range 远程镜像（含嵌套 ISO->WIM）内部文件\n"
            "  mount <source> [<dir|X:>] 挂载虚拟文件夹或盘符（默认只读；-d/--direct 免服务直挂，可加 --rw）\n"
            "  sshfs <host:/path> <dst>  OpenSSH/sshfs 风格挂载远程 SFTP（默认只读，--rw 可写；支持盘符）\n"
            "  probe <source>            探测目录、镜像或 sftp:///rclone:///torrent:// 格式及对应后端，不启动服务\n"
            "  run <source> ... -- <exe> 在只读挂载视图中运行指定程序\n"
            "\n"
            "环境诊断与清理:\n"
            "  cow <status|diff|salvage|history>  免驱动检查、导出恢复 CoW 写层与查看卸载历史\n"
            "  doctor [--fix|--smoke] [-j] 检查 WinFsp / Dokany 2 / ProjFS 就绪状态（--smoke 零驱动启动自检）\n"
            "  config [show|get|set|reset|path]  查看或修改 config.toml（默认前端、内存档位、缓存与系统安全策略）\n"
            "  settings                  打开原生 PlyFS 图形设置窗口\n"
            "  cleanup-shadow <dir> [-n] 清理异常退出残留的未水合 ProjFS 占位符与重解析标记\n"
            "  backends / stats / system-dirs  查看已安装后端插件、I/O 统计与系统目录\n"
            "\n"
            "挂载生命周期管理（需 PlyFS Windows 服务）:\n"
            "  list (ls) [-a] [-v] [-j]  列出当前活跃挂载（-a 含历史记录，-v 显示完整诊断）\n"
            "  status <id|路径> [-j]     查看挂载或持久化操作状态\n"
            "  unmount (umount) <id|路径|--all>  卸载指定或全部托管挂载\n"
            "  cancel --operation-id <id> 取消挂起的持久化挂载操作\n"
            "\n"
            "分级帮助（类似 git help）:\n"
            "  plyfs help <command>      查看子命令的完整参数与示例（也可用 plyfs <command> -h）\n"
            "  plyfs help examples       常见挂载与查看场景示例\n"
            "  plyfs help drive-letter   Dokany / WinFsp 与 ProjFS 内置自动盘符映射说明\n"
            "  plyfs help shell          资源管理器右键菜单与排障指南\n"
            "  plyfs help formats        支持的文件系统、容器与插件边界\n"
            "  提示: 可设置 PLYFS_LANG=en 或 zh 覆盖自动探测的界面语言。\n",
            stream);
    } else {
        std::fputs(
            "usage: plyfs <command> [options]\n"
            "       plyfs inspect <source> [-s|--slot <N>] [--allow-remote] [-j|--json]\n"
            "       plyfs mount <source> [<dir>|-m <dir>] [-d|--direct] [-b <name>] [-o <k=v>]... [-j|--json]\n"
            "       plyfs run <source> -m <dir> --mode readonly --wait-ready [-j|--json] -- <exe> [arg]\n"
            "       plyfs help [<command> [<topic>]] | -h | --help | -v | --version\n"
            "\n"
            "Mount & Browse:\n"
            "  inspect <source>          Driverless inspection of archives, disk images, partitions, and WIM\n"
            "  extract <source> ...      Driverless on-demand extraction from local or HTTP Range images (including ISO->WIM)\n"
            "  mount <source> [<dir|X:>] Mount a folder or drive (read-only by default; -d/--direct, optional --rw)\n"
            "  sshfs <host:/path> <dst>  OpenSSH/sshfs-compatible SFTP mount (read-only default, --rw writable)\n"
            "  probe <source>            Detect source format (local, image, or sftp://) without starting the service\n"
            "  run <source> ... -- <exe> Run an executable against a read-only mounted view\n"
            "\n"
            "Diagnostics & Maintenance:\n"
            "  cow <status|diff|salvage|history>  Driver-free CoW overlay inspection, salvage & unmount history\n"
            "  doctor [--fix|--smoke] [-j] Check WinFsp / Dokany 2 / ProjFS readiness (--smoke zero-driver startup check)\n"
            "  config [show|get|set|reset|path]  Inspect or modify config.toml (default frontend, memory profile, cache)\n"
            "  settings                  Open the native PlyFS Settings window\n"
            "  cleanup-shadow <dir> [-n] Clean stale unhydrated ProjFS placeholders after abnormal exit\n"
            "  backends / stats / system-dirs  Show installed backend plugins, I/O stats, and runtime dirs\n"
            "\n"
            "Managed Mount Lifecycle (requires PlyFS Windows Service):\n"
            "  list (ls) [-a] [-v] [-j]  List active mounts (-a include historical, -v full diagnostics)\n"
            "  status <id|path> [-j]     Show status of a mount or persistent operation\n"
            "  unmount (umount) <id|path|--all>  Unmount one or all managed mounts\n"
            "  cancel --operation-id <id> Cancel a pending persistent mount operation\n"
            "\n"
            "Layered Help (git-style):\n"
            "  plyfs help <command>      Detailed options and examples for a command (or: plyfs <command> -h)\n"
            "  plyfs help examples       Common workflow examples\n"
            "  plyfs help drive-letter   Native drive-letter mounting via Dokany / WinFsp / ProjFS auto-drive\n"
            "  plyfs help shell          Explorer context menu guide and troubleshooting\n"
            "  plyfs help formats        Supported formats and MIT vs optional GPL plugin boundaries\n"
            "  Tip: set PLYFS_LANG=en or zh to override auto-detected language.\n",
            stream);
    }
}

inline bool print_command_or_topic_help(FILE *stream,
                                        const std::wstring &raw_cmd,
                                        const std::wstring &raw_topic,
                                        bool plyfs_brand,
                                        bool zh)
{
    const std::wstring cmd = to_lower_ascii(raw_cmd);
    const std::wstring topic = to_lower_ascii(raw_topic);

    if (cmd.empty() || cmd == L"help") {
        print_level1_usage(stream, plyfs_brand, zh);
        return true;
    }

    // ---- 三级专题 / 子命令二级细项 ----
    if ((cmd == L"mount" && topic == L"direct") || cmd == L"direct") {
        if (zh) {
            std::fputs(
                "专题: plyfs mount --direct（免服务前台直挂模式）\n\n"
                "说明:\n"
                "  --direct (-d) 直接在当前用户进程内挂载只读视图，无需管理员权限，也不依赖 PlyFS Windows 服务。\n"
                "  只要系统已启用 Windows ProjFS（或已安装 WinFsp/Dokany 驱动及插件）即可直接运行。\n\n"
                "用法:\n"
                "  plyfs mount -d <镜像或压缩包> <空目录>\n"
                "  plyfs mount --direct demo.zip C:\\Temp\\mnt-demo\n\n"
                "退出与卸载:\n"
                "  在运行终端中按 Ctrl+C 即可优雅卸载；若进程被强杀，可运行:\n"
                "  plyfs cleanup-shadow C:\\Temp\\mnt-demo\n\n"
                "对比服务托管模式:\n"
                "  - 托管模式（不加 -d）: 后台常驻，支持 `plyfs list` / `plyfs unmount` 与 Explorer 右键菜单。\n"
                "  - 直挂模式（加 -d）  : 前台运行、免管理员安装、适合脚本/CI/临时查看。\n",
                stream);
        } else {
            std::fputs(
                "Topic: plyfs mount --direct (Service-Free Foreground Mount)\n\n"
                "Overview:\n"
                "  --direct (-d) mounts a read-only view directly inside the current user process.\n"
                "  No Administrator privileges and no PlyFS Windows Service are required,\n"
                "  as long as Windows ProjFS (or WinFsp/Dokany + plugin) is available.\n\n"
                "Usage:\n"
                "  plyfs mount -d <archive-or-image> <empty-dir>\n"
                "  plyfs mount --direct demo.zip C:\\Temp\\mnt-demo\n\n"
                "Unmounting:\n"
                "  Press Ctrl+C in the terminal for a clean unmount. If terminated abnormally, run:\n"
                "  plyfs cleanup-shadow C:\\Temp\\mnt-demo\n",
                stream);
        }
        return true;
    }

    if (cmd == L"drive-letter" || cmd == L"drive" ||
        (cmd == L"mount" && (topic == L"drive-letter" || topic == L"drive" || topic == L"subst"))) {
        if (zh) {
            std::fputs(
                "专题: 在 Windows 上映射盘符（WinFsp 优先 / Dokany 2 / ProjFS 内置自动盘符）\n\n"
                "1. 直接传入盘符（无需手动调用 subst）:\n"
                "   plyfs mount -d image.iso X:\n"
                "   plyfs sshfs user@host:/srv/app X:\n\n"
                "2. 自动前端优先级:\n"
                "   - 盘符挂载（如 X:）: WinFsp（零盘写入首选）> Dokany 2 > ProjFS 内置自动盘符。\n"
                "   - 目录挂载（如 D:\\mnt）: WinFsp（零盘写入首选）> Dokany 2 > ProjFS（免驱动兜底）。\n"
                "   - 可随时通过 `-f/--frontend winfsp|dokan|projfs` 显式指定前端。\n\n"
                "3. ProjFS 免驱动盘符原理:\n"
                "   当选择 ProjFS 挂载盘符（或未安装 Dokany/WinFsp 时自动回退到 ProjFS），\n"
                "   PlyFS 会自动在 %%LOCALAPPDATA%%\\PlyFS\\projfs-drives\\ 创建临时承载目录，\n"
                "   通过 Win32 DefineDosDeviceW 绑定盘符，并在卸载时自动解绑与清理，无需手动 subst。\n",
                stream);
        } else {
            std::fputs(
                "Topic: Drive-Letter Mounts (WinFsp Primary / Dokany 2 / Built-in ProjFS Auto-Drive)\n\n"
                "1. Pass a drive letter directly (no manual `subst` needed):\n"
                "   plyfs mount -d image.iso X:\n"
                "   plyfs sshfs user@host:/srv/app X:\n\n"
                "2. Automatic frontend priority:\n"
                "   - Drive letters (e.g. X:): WinFsp (zero-disk-write primary) > Dokany 2 > ProjFS auto-drive.\n"
                "   - Directories (e.g. D:\\mnt): WinFsp (zero-disk-write primary) > Dokany 2 > ProjFS (driverless fallback).\n"
                "   - Override at any time with `-f/--frontend winfsp|dokan|projfs`.\n\n"
                "3. How driverless ProjFS drive letters work:\n"
                "   When ProjFS handles a drive letter, PlyFS automatically creates a staging directory\n"
                "   under %%LOCALAPPDATA%%\\PlyFS\\projfs-drives\\, binds the drive via DefineDosDeviceW,\n"
                "   and cleanly unbinds & removes the staging directory on unmount.\n",
                stream);
        }
        return true;
    }

    if (cmd == L"examples" || cmd == L"example") {
        if (zh) {
            std::fputs(
                "专题: 常见使用示例\n\n"
                "1. 免驱动查看 ZIP / ISO / QCOW2 / VHDX / DMG / WIM 内部文件树:\n"
                "   plyfs inspect sample.zip\n"
                "   plyfs inspect disk.qcow2 -j\n"
                "   plyfs inspect https://example.com/disk.img --allow-remote\n\n"
                "2. 免服务直接挂载为可读文件夹（按 Ctrl+C 卸载）:\n"
                "   mkdir C:\\Temp\\view\n"
                "   plyfs mount -d sample.zip C:\\Temp\\view\n\n"
                "3. 指定后端或分区/卷选项:\n"
                "   plyfs mount -d disk.qcow2 C:\\Temp\\view -o partition=1\n"
                "   plyfs probe disk.img -b ext2\n\n"
                "4. 服务托管挂载与管理（需已安装 PlyFS Windows 服务）:\n"
                "   plyfs mount sample.zip\n"
                "   plyfs ls\n"
                "   plyfs unmount <mount-id>\n\n"
                "5. 检查本机驱动状态 / 管理员一键开启 ProjFS:\n"
                "   plyfs doctor\n"
                "   plyfs doctor --fix\n",
                stream);
        } else {
            std::fputs(
                "Topic: Common Examples\n\n"
                "1. Driverless inspection of ZIP / ISO / QCOW2 / VHDX / DMG / WIM:\n"
                "   plyfs inspect sample.zip\n"
                "   plyfs inspect disk.qcow2 -j\n"
                "   plyfs inspect https://example.com/disk.img --allow-remote\n\n"
                "2. Foreground read-only mount without Windows Service (Ctrl+C to unmount):\n"
                "   mkdir C:\\Temp\\view\n"
                "   plyfs mount -d sample.zip C:\\Temp\\view\n\n"
                "3. Select a specific backend or container option:\n"
                "   plyfs mount -d disk.qcow2 C:\\Temp\\view -o partition=1\n"
                "   plyfs probe disk.img -b ext2\n\n"
                "4. Service-managed mounts (requires PlyFS Windows Service):\n"
                "   plyfs mount sample.zip\n"
                "   plyfs ls\n"
                "   plyfs unmount <mount-id>\n\n"
                "5. Check readiness / enable built-in ProjFS as Administrator:\n"
                "   plyfs doctor\n"
                "   plyfs doctor --fix\n",
                stream);
        }
        return true;
    }

    if (cmd == L"shell" || cmd == L"context-menu") {
        if (zh) {
            std::fputs(
                "专题: Windows 资源管理器右键菜单（使用 PlyFS 打开为文件夹）\n\n"
                "前提条件:\n"
                "  1. 以管理员模式运行安装包，安装到非符号链接的受保护物理目录（默认 C:\\Program Files\\PlyFS）；\n"
                "  2. 勾选启用 Windows 内置 ProjFS、安装并启动 PlyFS Windows 服务、以及注册右键菜单。\n\n"
                "日常使用:\n"
                "  - 在资源管理器中右键任意受支持压缩包或镜像，点击“使用 PlyFS 打开为文件夹”。\n"
                "  - 挂载在后台托管运行，可用 `plyfs ls` 查看，用 `plyfs unmount <mount-id>` 卸载。\n\n"
                "排障:\n"
                "  - 若点击提示服务未运行: 运行 `sc query PlyFS` 或以管理员重新运行安装器修复服务。\n"
                "  - 无需管理员权限的替代方式: 直接在终端运行 `plyfs mount -d <文件> <空目录>`。\n",
                stream);
        } else {
            std::fputs(
                "Topic: Windows Explorer Context Menu (Open as Folder with PlyFS)\n\n"
                "Prerequisites:\n"
                "  1. Run the installer as Administrator to a real, non-symlink directory (default C:\\Program Files\\PlyFS).\n"
                "  2. Enable Windows ProjFS, install/start the PlyFS Windows Service, and register the context menu.\n\n"
                "Usage:\n"
                "  - Right-click any supported archive or disk image and pick 'Open as Folder with PlyFS'.\n"
                "  - Manage active mounts with `plyfs ls` and `plyfs unmount <mount-id>`.\n\n"
                "Troubleshooting:\n"
                "  - If service is not running, re-run the installer as Administrator, or use `plyfs mount -d <file> <dir>`.\n",
                stream);
        }
        return true;
    }

    if (cmd == L"formats" || cmd == L"format") {
        if (zh) {
            std::fputs(
                "专题: 支持的格式与插件边界\n\n"
                "纯 MIT 内置与标准后端（默认包含）:\n"
                "  - 压缩包: ZIP (Store/Deflate/BZip2/Zstd), TAR, .tar.{gz,zst,xz,bz2}, ASAR\n"
                "  - 磁盘与容器: QCOW2, VHD, VHDX, Apple DMG, GPT/MBR, Android Sparse / super, HTTP Range\n"
                "  - 文件系统: ISO 9660/UDF, WIM, APFS, Ext2/3/4(只读), Btrfs, XFS, EROFS, F2FS, FAT/exFAT, SquashFS, Git, SFTP (sftp://)\n\n"
                "可选 GPL/LGPL 插件包（独立发布，按需安装）:\n"
                "  - 挂载前端: WinFsp (GPLv3+FLOSS), Dokany 2 (LGPLv3)\n"
                "  - 额外后端: DwarFS (.dwarfs), NTFS (ntfs-3g), Ext4 (fuse2fs)\n\n"
                "  - 一键切换 Full-GPL 桌面版: irm https://ply-labs.github.io/install-full.ps1 | iex\n\n"
                "运行 `plyfs backends` 查看当前安装目录实际已加载的插件列表。\n",
                stream);
        } else {
            std::fputs(
                "Topic: Supported Formats & License Boundaries\n\n"
                "Pure-MIT Core & Backends (included by default):\n"
                "  - Archives: ZIP (Store/Deflate/BZip2/Zstd), TAR, .tar.{gz,zst,xz,bz2}, ASAR\n"
                "  - Containers: QCOW2, VHD, VHDX, Apple DMG, GPT/MBR, Android Sparse/super, HTTP Range\n"
                "  - Filesystems: ISO 9660/UDF, WIM, APFS, Ext2/3/4(ro), Btrfs, XFS, EROFS, F2FS, FAT/exFAT, SquashFS, Git, SFTP (sftp://)\n\n"
                "Optional Copyleft Plugin Pack (physically isolated, opt-in):\n"
                "  - Frontends: WinFsp (GPLv3+FLOSS), Dokany 2 (LGPLv3)\n"
                "  - Extra backends: DwarFS (.dwarfs), NTFS (ntfs-3g), Ext4 (fuse2fs)\n\n"
                "  - Upgrade to Full-GPL Desktop: irm https://ply-labs.github.io/install-full.ps1 | iex\n\n"
                "Run `plyfs backends` to list plugins available in this installation.\n",
                stream);
        }
        return true;
    }

    // ---- 二级子命令帮助 ----
    if (cmd == L"inspect") {
        if (zh) {
            std::fputs(
                "用法: plyfs inspect <source> [options]\n\n"
                "说明:\n"
                "  零驱动、零特权只读穿透容器/分区/WIM/压缩包层级，输出结构树与挂载建议。\n\n"
                "选项:\n"
                "  -s, --slot <N>          指定 WIM 镜像槽位或分区序号（非负整数）\n"
                "  --allow-remote          允许穿透 http(s)://、s3://、dav(s)://、webdav(s)://、ftp:// 远程源\n"
                "  --plugins-dir <dir>     指定插件目录\n"
                "  --stats                 输出底层 I/O 诊断计数\n"
                "  -j, --json              以 JSON 格式输出\n"
                "  -h, --help              显示此帮助\n\n"
                "示例:\n"
                "  plyfs inspect archive.zip\n"
                "  plyfs inspect install.wim -s 1\n"
                "  plyfs inspect disk.qcow2 -j\n",
                stream);
        } else {
            std::fputs(
                "usage: plyfs inspect <source> [options]\n\n"
                "Driverless, unprivileged read-only inspection of archives, containers, partitions, and WIM.\n\n"
                "Options:\n"
                "  -s, --slot <N>          Select WIM image slot or partition index\n"
                "  --allow-remote          Allow http(s)://, s3://, dav(s)://, webdav(s)://, ftp:// remote sources\n"
                "  --plugins-dir <dir>     Override plugin directory\n"
                "  --stats                 Include I/O diagnostic counters\n"
                "  -j, --json              Output machine-readable JSON\n"
                "  -h, --help              Show this help\n\n"
                "Examples:\n"
                "  plyfs inspect archive.zip\n"
                "  plyfs inspect install.wim -s 1\n"
                "  plyfs inspect disk.qcow2 -j\n",
                stream);
        }
        return true;
    }

    if (cmd == L"mount") {
        if (zh) {
            std::fputs(
                "用法: plyfs mount <source> [<mount-point>|-m <dir>] [options]\n\n"
                "说明:\n"
                "  挂载压缩包、磁盘镜像或目录为只读虚拟文件夹。\n"
                "  默认走 PlyFS Windows 服务托管；传 -d/--direct 可免服务在当前终端前台直挂。\n\n"
                "选项:\n"
                "  -m, --mount-point <dir> 指定挂载目录（也可作为第二个位置参数传入）\n"
                "  -d, --direct            免服务前台直挂模式（免管理员，Ctrl+C 卸载；支持目录与盘符 X:）\n"
                "  -f, --frontend <name>   直挂前端选择：auto | winfsp | dokan | projfs | <已安装插件>\n"
                "  -b, --backend <name>    显式指定后端（如 archive-basic / ext2 / iso / apfs / sftp）\n"
                "  -o, --opt <k=v>         传递后端选项，可多次指定（如 -o partition=1）\n"
                "  --allow-remote          允许挂载 http(s)://、s3://、dav(s)://、webdav(s)://、ftp:// 远程只读源\n"
                "  --cow <dir|.slab>       启用写时复制可写叠层，写入落入目录或 .slab 单文件（需 WinFsp/Dokan，直挂模式）\n"
                "  --cow-upper <local|slab> 指定 --cow 写层格式（默认 local 本地目录，.slab 路径自动启用 PLYSLAB3 自愈单文件）\n"
                "  --http-cache <mode>     HTTP 缓存模式：sparse（默认按需块缓存）| none | full\n"
                "  --cache-file <path>     指定 HTTP 本地稀疏/全量缓存文件路径\n"
                "  --cache-dir <dir>       指定 HTTP 缓存目录\n"
                "  --fallback-download     服务端不支持 Range 时自动回退完整流式下载到本地缓存\n"
                "  --reparse-policy <mode> 重解析点策略：deny | passthrough | follow-readonly\n"
                "  --rw                    启用可写直挂模式（适用于 fusewire:// 等可写后端）\n"
                "  --mode readonly         挂载模式（服务挂载默认 readonly；直挂可写请用 --rw 或 --cow）\n"
                "  --wait-ready            等待挂载就绪再返回（默认开启）\n"
                "  --open                  挂载就绪后自动在资源管理器中打开目录\n"
                "  --persistent            固定挂载（重启/登录后自动恢复，需指定目录；--operation-id 可省略）\n"
                "  --plugins-dir <dir>     指定插件目录\n"
                "  -j, --json              以 JSON 格式输出\n"
                "  -h, --help              显示此帮助\n\n"
                "示例:\n"
                "  plyfs mount sample.zip\n"
                "  plyfs mount sample.zip D:\\mnt\n"
                "  plyfs mount --persistent sample.zip D:\\mnt\n"
                "  plyfs mount -d sample.zip C:\\Temp\\mnt\n"
                "  plyfs mount https://example.com/data.zip C:\\Temp\\mnt --cow C:\\Temp\\cow --http-cache sparse\n"
                "  plyfs mount --rw fusewire://127.0.0.1:9000 X:\n\n"
                "进阶三级帮助:\n"
                "  plyfs help mount direct         直挂模式与服务模式对比\n"
                "  plyfs help mount drive-letter   直接挂载 X: 盘符与前端优先级说明\n",
                stream);
        } else {
            std::fputs(
                "usage: plyfs mount <source> [<mount-point>|-m <dir>] [options]\n\n"
                "Mount an archive, disk image, or directory as a read-only virtual folder.\n"
                "Uses the PlyFS Windows Service by default; pass -d/--direct for service-free foreground mount.\n\n"
                "Options:\n"
                "  -m, --mount-point <dir> Target mount directory (or pass as second positional argument)\n"
                "  -d, --direct            Foreground in-process mount without Windows Service (supports dirs & X:)\n"
                "  -f, --frontend <name>   Direct mount frontend: auto | winfsp | smb | dokan | projfs | <plugin>\n"
                "  -b, --backend <name>    Force a specific backend (e.g., archive-basic, ext2, iso, apfs, sftp)\n"
                "  -o, --opt <k=v>         Pass backend option (repeatable, e.g., -o partition=1)\n"
                "  --allow-remote          Allow http(s)://, s3://, dav(s)://, webdav(s)://, ftp:// remote read-only sources\n"
                "  --cow <dir|.slab>       Enable copy-on-write writable upper dir or .slab file (requires WinFsp/Dokan)\n"
                "  --cow-upper <local|slab> Select --cow upper format (default local dir; .slab paths auto-use PLYSLAB3)\n"
                "  --http-cache <mode>     HTTP cache policy: sparse (default on-demand) | none | full\n"
                "  --cache-file <path>     Explicit HTTP cache file path\n"
                "  --cache-dir <dir>       HTTP cache directory\n"
                "  --fallback-download     Fall back to streaming full download if HTTP Range is unsupported\n"
                "  --reparse-policy <mode> Reparse point policy: deny | passthrough | follow-readonly\n"
                "  --rw                    Enable writable direct mount (for writable backends such as fusewire://)\n"
                "  --mode readonly         Mount mode (service mounts default to readonly; use --rw or --cow for writes)\n"
                "  --wait-ready            Wait until READY before returning (default)\n"
                "  --open                  Open the mount folder in Explorer once READY\n"
                "  --persistent            Pin mount to auto-remount after reboot/logon (requires dir; --operation-id optional)\n"
                "  --plugins-dir <dir>     Override plugin directory\n"
                "  -j, --json              Output machine-readable JSON\n"
                "  -h, --help              Show this help\n\n"
                "Examples:\n"
                "  plyfs mount sample.zip\n"
                "  plyfs mount sample.zip D:\\mnt\n"
                "  plyfs mount --persistent sample.zip D:\\mnt\n"
                "  plyfs mount -d sample.zip C:\\Temp\\mnt\n"
                "  plyfs mount https://example.com/data.zip C:\\Temp\\mnt --cow C:\\Temp\\cow --http-cache sparse\n"
                "  plyfs mount --rw fusewire://127.0.0.1:9000 X:\n\n"
                "Subtopics:\n"
                "  plyfs help mount direct         Direct vs service-managed mount\n"
                "  plyfs help mount drive-letter   Native drive-letter mounting and frontend priority\n",
                stream);
        }
        return true;
    }

    if (cmd == L"sshfs") {
        if (zh) {
            std::fputs(
                "用法: plyfs sshfs [options] [user@]host[:/remote/path] <挂载目录或盘符>\n"
                "      plyfs sshfs [options] sftp://[user@]host[:port][/remote/path] <挂载目录或盘符>\n\n"
                "说明:\n"
                "  以 OpenSSH / sshfs 兼容语法只读挂载远程 SFTP 目录（纯 MIT libssh2 实现）。\n"
                "  自动读取 ~/.ssh/config 与 known_hosts（默认 StrictHostKeyChecking=accept-new），\n"
                "  支持 ssh-agent / 私钥 / 密码认证与透明断线重连。\n\n"
                "选项:\n"
                "  -p, --port <port>          SSH 端口（覆盖 ~/.ssh/config）\n"
                "  -i, --identity <key_file>  SSH 私钥路径\n"
                "  -F <ssh_config>            指定 OpenSSH 配置文件（传 none 禁用）\n"
                "  -f, --frontend <name>      auto | winfsp | dokan | projfs\n"
                "                             （默认 WinFsp > Dokany 2 > ProjFS 免驱动兜底，均支持直接挂载盘符 X:）\n"
                "  -o, --opt <k=v[,k2=v2]>    OpenSSH/PlyFS 选项（StrictHostKeyChecking, IdentityFile,\n"
                "                             UserKnownHostsFile, pool_size, meta_ttl_sec, block_kb, cache_mb）\n"
                "  --plugins-dir <dir>        自定义插件目录\n"
                "  --dry-run                  仅打印解析后的 sftp:// URI 与前端选择，不执行挂载\n"
                "  -V, --version              显示版本\n"
                "  -h, --help                 显示此帮助\n\n"
                "示例:\n"
                "  plyfs sshfs devbox:/srv/app D:\\mnt\\dev\n"
                "  plyfs sshfs user@10.0.0.5:/data X:\n"
                "  plyfs-sshfs sftp://alice@host:2222/logs D:\\mnt\\logs --frontend projfs\n",
                stream);
        } else {
            std::fputs(
                "usage: plyfs sshfs [options] [user@]host[:/remote/path] <mount_dir_or_drive>\n"
                "       plyfs sshfs [options] sftp://[user@]host[:port][/remote/path] <mount_dir_or_drive>\n\n"
                "Read-only Windows SSHFS mount using OpenSSH/sshfs-compatible syntax (pure MIT libssh2).\n"
                "Reads ~/.ssh/config and known_hosts (StrictHostKeyChecking=accept-new by default),\n"
                "supporting ssh-agent, private keys, password auth, and transparent reconnect.\n\n"
                "Options:\n"
                "  -p, --port <port>          SSH port (overrides ~/.ssh/config)\n"
                "  -i, --identity <key_file>  SSH private key file\n"
                "  -F <ssh_config>            OpenSSH config file ('none' to disable)\n"
                "  -f, --frontend <name>      auto | winfsp | dokan | projfs\n"
                "                             (default: WinFsp > Dokany 2 > ProjFS driverless fallback; all support X:)\n"
                "  -o, --opt <k=v[,k2=v2]>    OpenSSH/PlyFS options (StrictHostKeyChecking, IdentityFile,\n"
                "                             UserKnownHostsFile, pool_size, meta_ttl_sec, block_kb, cache_mb)\n"
                "  --plugins-dir <dir>        Custom plugins directory\n"
                "  --dry-run                  Print resolved sftp:// URI and frontend without mounting\n"
                "  -V, --version              Print version\n"
                "  -h, --help                 Show this help\n\n"
                "Examples:\n"
                "  plyfs sshfs devbox:/srv/app D:\\mnt\\dev\n"
                "  plyfs sshfs user@10.0.0.5:/data X:\n"
                "  plyfs-sshfs sftp://alice@host:2222/logs D:\\mnt\\logs --frontend projfs\n",
                stream);
        }
        return true;
    }

    if (cmd == L"probe") {
        if (zh) {
            std::fputs(
                "用法: plyfs probe <source> [options]\n\n"
                "说明:\n"
                "  四级分层探测目录或镜像格式，输出匹配到的后端、容器与卷层级，不启动服务。\n\n"
                "选项:\n"
                "  -b, --backend <name>    强制指定后端名称\n"
                "  -o, --opt <k=v>         传递后端选项（可重复）\n"
                "  --rw                    按可写能力探测\n"
                "  --allow-remote          允许探测 http(s)://、s3://、dav(s)://、webdav(s)://、ftp:// 远程源\n"
                "  --plugins-dir <dir>     指定插件目录\n"
                "  -j, --json              以 JSON 格式输出\n"
                "  -h, --help              显示此帮助\n",
                stream);
        } else {
            std::fputs(
                "usage: plyfs probe <source> [options]\n\n"
                "Four-tier format detection for directories and images without starting the service.\n\n"
                "Options:\n"
                "  -b, --backend <name>    Override backend name\n"
                "  -o, --opt <k=v>         Pass backend option (repeatable)\n"
                "  --rw                    Probe for writable capability\n"
                "  --allow-remote          Allow http(s)://, s3://, dav(s)://, webdav(s)://, ftp:// remote sources\n"
                "  --plugins-dir <dir>     Override plugin directory\n"
                "  -j, --json              Output JSON\n"
                "  -h, --help              Show this help\n",
                stream);
        }
        return true;
    }

    if (cmd == L"config") {
        if (zh) {
            std::fputs(
                "用法: plyfs config [show|get|set|reset|path] [options]\n\n"
                "子命令:\n"
                "  show [-j|--json]                  显示当前生效配置与用户/系统 config.toml 路径\n"
                "  path [--system]                   输出用户（或系统）config.toml 路径\n"
                "  get <key> [-j|--json]             读取单个生效配置项\n"
                "  set [--system] <key> <value>      修改并写入配置项（默认写入用户 config.toml）\n"
                "  reset [--system]                  恢复为推荐均衡默认值\n\n"
                "常用配置项:\n"
                "  default_frontend                  auto | winfsp | smb | dokan | projfs | <plugin>\n"
                "  memory_profile                    low | balanced | performance\n"
                "  idle_ttl_sec                      0..86400\n"
                "  dwarfs_block_cache_mb             16..4096\n"
                "  disk_cache_dir / disk_cache_budget_mb\n"
                "  allow_unsigned_driver_dll         仅 --system（管理员）可设为 true|false\n\n"
                "示例:\n"
                "  plyfs config show\n"
                "  plyfs config set default_frontend winfsp\n"
                "  plyfs config set memory_profile performance\n",
                stream);
        } else {
            std::fputs(
                "usage: plyfs config [show|get|set|reset|path] [options]\n\n"
                "Subcommands:\n"
                "  show [-j|--json]                  Show effective config and user/system config.toml paths\n"
                "  path [--system]                   Print user (or system) config.toml path\n"
                "  get <key> [-j|--json]             Read a single effective config key\n"
                "  set [--system] <key> <value>      Update and save a key (user config.toml by default)\n"
                "  reset [--system]                  Reset target config.toml to balanced defaults\n\n"
                "Common keys:\n"
                "  default_frontend                  auto | winfsp | smb | dokan | projfs | <plugin>\n"
                "  memory_profile                    low | balanced | performance\n"
                "  idle_ttl_sec                      0..86400\n"
                "  dwarfs_block_cache_mb             16..4096\n"
                "  disk_cache_dir / disk_cache_budget_mb\n"
                "  allow_unsigned_driver_dll         --system (Admin) only: true | false\n",
                stream);
        }
        return true;
    }

    if (cmd == L"settings") {
        std::fputs(zh
            ? "用法: plyfs settings\n\n"
              "打开原生 PlyFS 图形设置窗口（查看驱动版本与签名状态、切换默认引擎、解除 Dokany 熔断、调整内存与缓存配置）。\n"
            : "usage: plyfs settings\n\n"
              "Open the native PlyFS Settings window (driver readiness, default frontend, Dokany quarantine, memory & cache).\n",
            stream);
        return true;
    }

    if (cmd == L"doctor") {
        if (zh) {
            std::fputs(
                "用法: plyfs doctor [--fix|--smoke] [-j|--json]\n\n"
                "说明:\n"
                "  检查 WinFsp（零盘写入首选）、Dokany 2 以及 Windows ProjFS（免驱动内置兜底）的就绪状态。\n\n"
                "选项:\n"
                "  --fix                   以管理员权限执行 dism 启用 Windows 内置 Client-ProjFS 功能\n"
                "  --smoke                 执行轻量零驱动启动自检（用于升级后回滚校验，失败返回非零退出码）\n"
                "  -j, --json              以 JSON 格式输出\n"
                "  -h, --help              显示此帮助\n\n"
                "示例:\n"
                "  plyfs doctor\n"
                "  plyfs doctor --smoke\n"
                "  plyfs doctor --fix\n",
                stream);
        } else {
            std::fputs(
                "usage: plyfs doctor [--fix|--smoke] [-j|--json]\n\n"
                "Diagnose WinFsp (zero-disk-write primary), Dokany 2, and Windows ProjFS (built-in driverless fallback).\n\n"
                "Options:\n"
                "  --fix                   Enable built-in Windows Client-ProjFS feature via DISM (requires Admin)\n"
                "  --smoke                 Run lightweight zero-driver startup self-check (exits non-zero on failure)\n"
                "  -j, --json              Output JSON\n"
                "  -h, --help              Show this help\n\n"
                "Examples:\n"
                "  plyfs doctor\n"
                "  plyfs doctor --smoke\n"
                "  plyfs doctor --fix\n",
                stream);
        }
        return true;
    }

    if (cmd == L"cleanup-shadow") {
        if (zh) {
            std::fputs(
                "用法: plyfs cleanup-shadow <directory> [-n|--dry-run] [-j|--json]\n\n"
                "说明:\n"
                "  安全清理异常退出后挂载目录残留的未水合 ProjFS 占位符与根重解析标记，\n"
                "  严格保留用户真实写入/水合的实体文件。\n\n"
                "选项:\n"
                "  -n, --dry-run           仅扫描并汇报，不执行删除\n"
                "  -j, --json              以 JSON 格式输出\n"
                "  -h, --help              显示此帮助\n",
                stream);
        } else {
            std::fputs(
                "usage: plyfs cleanup-shadow <directory> [-n|--dry-run] [-j|--json]\n\n"
                "Safely remove stale unhydrated ProjFS placeholders after an abnormal exit,\n"
                "while preserving user-created or hydrated full files.\n\n"
                "Options:\n"
                "  -n, --dry-run           Scan and report without modifying files\n"
                "  -j, --json              Output JSON\n"
                "  -h, --help              Show this help\n",
                stream);
        }
        return true;
    }

    if (cmd == L"backends") {
        std::fputs(zh
            ? "用法: plyfs backends [--plugins-dir <dir>] [-j|--json]\n\n"
              "零加载读取 plugins.manifest，列出已声明的后端插件及其选项 Schema。\n"
            : "usage: plyfs backends [--plugins-dir <dir>] [-j|--json]\n\n"
              "List declared backend plugins and option schemas from plugins.manifest without loading DLLs.\n",
            stream);
        return true;
    }

    if (cmd == L"list" || cmd == L"ls") {
        std::fputs(zh
            ? "用法: plyfs list [-a|--all] [-v|--verbose] [-j|--json]   (别名: plyfs ls)\n\n"
              "以简洁对齐表格列出当前活跃挂载（ID / TYPE / STATE / MOUNTPOINT / SOURCE）。\n"
              "传 -a/--all 包含已停止/失败的历史记录；传 -v/--verbose 显示完整底层诊断字段。\n"
            : "usage: plyfs list [-a|--all] [-v|--verbose] [-j|--json]   (alias: plyfs ls)\n\n"
              "List active managed mounts in a concise aligned table (ID / TYPE / STATE / MOUNTPOINT / SOURCE).\n"
              "Pass -a/--all to include stopped/failed historical records; -v/--verbose for full diagnostics.\n",
            stream);
        return true;
    }

    if (cmd == L"status") {
        std::fputs(zh
            ? "用法: plyfs status <mount-id> [-j|--json]\n"
              "      plyfs status --operation-id <32-hex> [-j|--json]\n\n"
              "查询指定托管挂载或持久化操作 ID 的实时状态。\n"
            : "usage: plyfs status <mount-id> [-j|--json]\n"
              "       plyfs status --operation-id <32-hex> [-j|--json]\n\n"
              "Query live status of a managed mount or persistent operation ID.\n",
            stream);
        return true;
    }

    if (cmd == L"unmount" || cmd == L"umount") {
        std::fputs(zh
            ? "用法: plyfs unmount <mount-id|短ID|挂载目录|源路径> [--all|--all-matches] [--dump-to <dir>] [-f|--force] [--operation-id <32-hex>] [-j|--json]\n"
              "      plyfs unmount --all [<源路径|短ID>] [--temporary-only] [-f|--force] [-j|--json]   (别名: plyfs umount)\n\n"
              "卸载指定、按源批量匹配或全部托管挂载并等待其进入 STOPPED 状态；\n"
              "--dump-to <dir>  卸载前将挂载内容完整导出到目标目录（适用于 RAM 盘/易失挂载）；\n"
              "-f, --force      跳过 RAM 盘卸载确认提示；\n"
              "--temporary-only 仅卸载临时挂载，保留固定（持久）挂载配置。\n"
            : "usage: plyfs unmount <mount-id|short-id|mount-point|source> [--all|--all-matches] [--dump-to <dir>] [-f|--force] [--operation-id <32-hex>] [-j|--json]\n"
              "       plyfs unmount --all [<source|short-id>] [--temporary-only] [-f|--force] [-j|--json]   (alias: plyfs umount)\n\n"
              "Unmount one, all matches for a source, or all managed mounts and wait until STOPPED;\n"
              "--dump-to <dir>  Export mount contents to <dir> before unmounting (recommended for RAM-backed mounts);\n"
              "-f, --force      Skip RAM-backed unmount confirmation prompt;\n"
              "--temporary-only unmounts only temporary mounts while preserving persistent mount registrations.\n",
            stream);
        return true;
    }

    if (cmd == L"cancel") {
        std::fputs(zh
            ? "用法: plyfs cancel --operation-id <32-hex> [-j|--json]\n\n"
              "取消一个尚未完成的持久化挂载操作。\n"
            : "usage: plyfs cancel --operation-id <32-hex> [-j|--json]\n\n"
              "Cancel a pending persistent mount operation.\n",
            stream);
        return true;
    }

    if (cmd == L"run") {
        std::fputs(zh
            ? "用法: plyfs run <source> -m|--mount-point <dir> --mode readonly --wait-ready [-j|--json] -- <absolute-exe> [arg]\n\n"
              "挂载只读视图并在其中启动目标可执行程序，等待程序退出。\n"
            : "usage: plyfs run <source> -m|--mount-point <dir> --mode readonly --wait-ready [-j|--json] -- <absolute-exe> [arg]\n\n"
              "Mount a read-only view and execute a program against it until exit.\n",
            stream);
        return true;
    }

    if (cmd == L"stats") {
        std::fputs(zh
            ? "用法: plyfs stats [--mount-id <32-hex>] [--plugins-dir <dir>] [-j|--json]\n\n"
              "输出控制面与底层 I/O 诊断统计信息。\n"
            : "usage: plyfs stats [--mount-id <32-hex>] [--plugins-dir <dir>] [-j|--json]\n\n"
              "Show control-plane and I/O diagnostic statistics.\n",
            stream);
        return true;
    }

    if (cmd == L"extract") {
        if (zh) {
            std::fputs(
                "用法: plyfs extract <image|url> <inner-path> -o <out> [options]\n"
                "      plyfs extract <image|url> --file <inner>=<out> [--file ...] [options]\n\n"
                "说明:\n"
                "  免驱动、免管理员权限按需提取本地镜像或远程 HTTP Range 镜像中的单个或多个文件。\n"
                "  支持嵌套容器（如 ISO-9660/UDF -> sources/install.wim）与 L2 稀疏块缓存（热提取 0 B 流量）。\n\n"
                "选项:\n"
                "  -o, --out <path>        单文件模式输出路径（与位置参数 <inner-path> 配合）\n"
                "  --file <inner>=<out>    批量提取映射（可重复）\n"
                "  --inner <path>          嵌套镜像路径（例如 sources/install.wim）\n"
                "  --img <N>               WIM 镜像索引（1-based，默认 1）\n"
                "  --format <fmt>          显式指定外层镜像格式\n"
                "  --inner-format <fmt>    显式指定嵌套镜像格式\n"
                "  --cache-dir <dir>       启用 L2 稀疏块缓存目录\n"
                "  --block-size <bytes>    HTTP Range 分块大小（默认 65536）\n"
                "  --allow-remote          允许访问 http(s):// 远程源（默认 fail-closed 拒绝）\n"
                "  -j, --json              以 JSON 格式输出完整提取与 Range 流量遥测\n"
                "  -h, --help              显示此帮助\n",
                stream);
        } else {
            std::fputs(
                "usage: plyfs extract <image|url> <inner-path> -o <out> [options]\n"
                "       plyfs extract <image|url> --file <inner>=<out> [--file ...] [options]\n\n"
                "Driverless on-demand file extraction from local or HTTP Range remote images\n"
                "(supports nested ISO/UDF -> WIM and L2 sparse block caching for 0 B warm extracts).\n\n"
                "Options:\n"
                "  -o, --out <path>        Output file path for single-file mode\n"
                "  --file <inner>=<out>    Batch extraction pair (repeatable)\n"
                "  --inner <path>          Nested container path (e.g. sources/install.wim)\n"
                "  --img <N>               1-based WIM image index (default 1)\n"
                "  --format <fmt>          Explicit outer image format hint\n"
                "  --inner-format <fmt>    Explicit nested image format hint\n"
                "  --cache-dir <dir>       Enable L2 sparse cache directory\n"
                "  --block-size <bytes>    HTTP Range block size in bytes (default 65536)\n"
                "  --allow-remote          Allow http(s):// remote sources (fail-closed by default)\n"
                "  -j, --json              Output JSON with SHA-256 and HTTP Range telemetry\n"
                "  -h, --help              Show this help\n",
                stream);
        }
        return true;
    }

    if (cmd == L"system-dirs") {
        std::fputs(zh
            ? "用法: plyfs system-dirs [--plugins-dir <dir>] [-j|--json]\n\n"
              "输出当前运行环境的程序、配置、日志与缓存系统目录。\n"
            : "usage: plyfs system-dirs [--plugins-dir <dir>] [-j|--json]\n\n"
              "Print resolved runtime, config, log, and cache directories.\n",
            stream);
        return true;
    }

    return false;
}

} // namespace plyfs_cli
