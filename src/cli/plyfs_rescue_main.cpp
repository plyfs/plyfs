/**
 * @file plyfs_rescue_main.cpp
 * @brief Standalone portable MIT rescue tool for PlyFS CoW overlays (`local` and `PLYSLAB3` `.slab`).
 *
 * Zero kernel drivers, zero Windows service, and zero runtime DLL dependencies required
 * beyond standard C/C++ runtime (plus optional liblz4 when compiled with PLYFS_HAVE_LZ4=1).
 *
 * Supported commands:
 *   plyfs-rescue status  <cow_path> [--json]
 *   plyfs-rescue diff    <cow_path> [--json]           (alias: list)
 *   plyfs-rescue salvage <cow_path> -o <out_dir> [--repair] [--json]
 *   plyfs-rescue history [--limit N] [--json]
 *   plyfs-rescue --help | -h | --version | -v
 */

#include "unionfs/cow_cli.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwctype>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#ifndef PLYFS_RESCUE_VERSION_STRING
#ifdef PLYFS_VERSION_STRING
#define PLYFS_RESCUE_VERSION_STRING PLYFS_VERSION_STRING
#else
#define PLYFS_RESCUE_VERSION_STRING "0.5.2"
#endif
#endif

namespace {

bool starts_with_ci(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    while (*prefix) {
        if (*s == '\0') return false;
        char a = *s++;
        char b = *prefix++;
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

bool detect_zh_ui() {
    const char *override_lang = std::getenv("PLYFS_LANG");
    if (override_lang && *override_lang) {
        if (starts_with_ci(override_lang, "zh")) return true;
        if (starts_with_ci(override_lang, "en")) return false;
    }
#ifdef _WIN32
    LANGID lang_id = GetUserDefaultUILanguage();
    return PRIMARYLANGID(lang_id) == LANG_CHINESE;
#else
    const char *lc = std::getenv("LC_ALL");
    if (!lc || !*lc) lc = std::getenv("LC_MESSAGES");
    if (!lc || !*lc) lc = std::getenv("LANG");
    return lc && starts_with_ci(lc, "zh");
#endif
}

void print_usage(bool zh, FILE *stream) {
    if (zh) {
        std::fputs(
            "用法: plyfs-rescue <command> [options]\n\n"
            "PlyFS 独立便携式免驱动 CoW 写层救援工具 (MIT)\n"
            "无需安装 WinFsp / Dokany / FUSE 驱动或后台服务，可直接检查与导出\n"
            "`local` 目录写层与 `PLYSLAB3` (`.slab`) 单文件写层。\n\n"
            "子命令:\n"
            "  status  <cow_path> [--json]\n"
            "      查看 local 目录或 PLYSLAB3 (.slab) 写层状态与统计信息。\n"
            "  diff    <cow_path> [--json]   (别名: list)\n"
            "      枚举写层中的新增/修改文件、删除标记 (.wh) 与 opaque 目录。\n"
            "  salvage <cow_path> -o <out_dir> [--repair] [--json]\n"
            "      免驱动尽力导出全部存活文件并生成 SALVAGE_MANIFEST.txt。\n"
            "      加 --repair 可在导出前执行 PLYSLAB3 ECC 校验与自愈修复。\n"
            "  history [--limit N] [--json]\n"
            "      查看近期 unmount-history.jsonl 卸载记录及单行恢复命令。\n\n"
            "通用选项:\n"
            "  -h, --help     显示此帮助信息\n"
            "  -v, --version  显示版本信息\n\n"
            "提示: 可设置 PLYFS_LANG=en 或 zh 覆盖界面语言。\n",
            stream);
    } else {
        std::fputs(
            "Usage: plyfs-rescue <command> [options]\n\n"
            "Standalone portable driver-free CoW overlay rescue tool for PlyFS (MIT).\n"
            "Inspects and exports `local` directory overlays and `PLYSLAB3` (`.slab`)\n"
            "single-file overlays with zero kernel drivers and zero background services.\n\n"
            "Commands:\n"
            "  status  <cow_path> [--json]\n"
            "      Inspect a local CoW directory or PLYSLAB3 (.slab) overlay.\n"
            "  diff    <cow_path> [--json]   (alias: list)\n"
            "      Enumerate added/modified files, whiteout deletions (.wh), and opaque dirs.\n"
            "  salvage <cow_path> -o <out_dir> [--repair] [--json]\n"
            "      Driver-free best-effort export of all live files + SALVAGE_MANIFEST.txt.\n"
            "      Pass --repair to run PLYSLAB3 ECC scrub/self-healing before exporting.\n"
            "  history [--limit N] [--json]\n"
            "      Show recent unmount-history.jsonl entries with one-line recovery hints.\n\n"
            "Options:\n"
            "  -h, --help     Show this help message\n"
            "  -v, --version  Show version information\n\n"
            "Tip: Set PLYFS_LANG=en or zh to override the detected UI language.\n",
            stream);
    }
}

void print_version() {
    std::printf("plyfs-rescue %s (driver-free CoW rescue tool, MIT)\n",
                PLYFS_RESCUE_VERSION_STRING);
}

#ifndef _WIN32
std::wstring utf8_to_wstring(const char *s) {
    if (!s) return {};
    std::wstring out;
    const unsigned char *p = reinterpret_cast<const unsigned char *>(s);
    while (*p) {
        uint32_t cp = 0;
        if (*p < 0x80u) {
            cp = *p++;
        } else if ((*p & 0xE0u) == 0xC0u && (p[1] & 0xC0u) == 0x80u) {
            cp = ((p[0] & 0x1Fu) << 6) | (p[1] & 0x3Fu);
            p += 2;
        } else if ((*p & 0xF0u) == 0xE0u && (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) {
            cp = ((p[0] & 0x0Fu) << 12) | ((p[1] & 0x3Fu) << 6) | (p[2] & 0x3Fu);
            p += 3;
        } else if ((*p & 0xF8u) == 0xF0u && (p[1] & 0xC0u) == 0x80u &&
                   (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u) {
            cp = ((p[0] & 0x07u) << 18) | ((p[1] & 0x3Fu) << 12) |
                 ((p[2] & 0x3Fu) << 6) | (p[3] & 0x3Fu);
            p += 4;
        } else {
            cp = *p++;
        }
        out.push_back(static_cast<wchar_t>(cp));
    }
    return out;
}
#endif

int run_rescue(std::vector<std::wstring> args) {
    const bool zh = detect_zh_ui();
    if (args.empty()) {
        print_usage(zh, stdout);
        return 0;
    }

    // Allow optional `plyfs-rescue cow <subcommand> ...` form for muscle memory.
    if (args[0] == L"cow") {
        args.erase(args.begin());
        if (args.empty()) {
            print_usage(zh, stdout);
            return 0;
        }
    }

    const std::wstring &cmd = args[0];
    if (cmd == L"-h" || cmd == L"--help" || cmd == L"help") {
        print_usage(zh, stdout);
        return 0;
    }
    if (cmd == L"-v" || cmd == L"--version" || cmd == L"version") {
        print_version();
        return 0;
    }

    return plyfs::cow_cli::run_cow_subcommand(args, "plyfs-rescue");
}

} // namespace

#ifdef _WIN32
extern "C" int wmain(int argc, wchar_t *argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    std::vector<std::wstring> args;
    args.reserve(argc > 1 ? static_cast<size_t>(argc - 1) : 0u);
    for (int i = 1; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }
    return run_rescue(std::move(args));
}
#else
int main(int argc, char *argv[]) {
    std::vector<std::wstring> args;
    args.reserve(argc > 1 ? static_cast<size_t>(argc - 1) : 0u);
    for (int i = 1; i < argc; ++i) {
        args.push_back(utf8_to_wstring(argv[i]));
    }
    return run_rescue(std::move(args));
}
#endif
