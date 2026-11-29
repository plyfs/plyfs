/**
 * @file unionfs.cpp
 *
 * unionfs-win.dll 实现（MIT 纯净核心）。
 *
 * 构建为 DLL，导出 C API。通过 vfsbridge 抽象层创建前端（插件），
 * **不直接链接/调用任何 WinFsp API**（GPL 边界隔离在插件 DLL 中）。
 */

#define UNIONFS_BUILD
#include "unionfs.h"
#include "../vfsbridge/vfsbridge.h"
#include <windows.h>
#include <stdio.h>
#include <shellapi.h>
#include <cwctype>
#include <exception>
#include <map>
#include <memory>
#include <mutex>
#include <string>

/* ================================================================ */
/*  内部状态                                                         */
/* ================================================================ */

static thread_local char g_last_error[256] = "";
static std::mutex g_mounts_mu;
static std::map<std::wstring, VfsFrontend *> g_active_mounts;

static std::wstring normalize_mount_key(const wchar_t *mount_point) {
    std::wstring key = mount_point ? mount_point : L"";
    for (wchar_t &ch : key) {
        if (ch == L'/') ch = L'\\';
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    while (key.size() > 2 && key.back() == L'\\') {
        key.pop_back();
    }
    if (key.size() == 3 && std::iswalpha(key[0]) && key[1] == L':' && key[2] == L'\\') {
        key.pop_back();
    }
    return key;
}

static bool is_exact_drive_mount(const wchar_t *mount_point, wchar_t (&drive_out)[3]) {
    if (!mount_point || !mount_point[0] || mount_point[1] != L':') {
        return false;
    }
    if (!std::iswalpha(mount_point[0])) {
        return false;
    }
    if (mount_point[2] == L'\0' ||
        ((mount_point[2] == L'\\' || mount_point[2] == L'/') && mount_point[3] == L'\0')) {
        drive_out[0] = mount_point[0];
        drive_out[1] = L':';
        drive_out[2] = L'\0';
        return true;
    }
    return false;
}

static void set_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_last_error, sizeof(g_last_error), fmt, ap);
    va_end(ap);
}

/* ================================================================ */
/*  C API 实现（通过 vfsbridge 工厂，不依赖具体前端）                 */
/* ================================================================ */

int unionfs_mount(const wchar_t *upper_path,
                  const wchar_t *lower_path,
                  const wchar_t *mount_point)
{
    try {
        if (!upper_path || !upper_path[0] || !mount_point || !mount_point[0]) {
            set_error("upper_path and mount_point are required");
            return 1;
        }

        // 构建配置
        FrontendConfig cfg;
        cfg.upper_path = upper_path;
        cfg.lower_path = lower_path ? lower_path : L"";
        cfg.mount_point = mount_point;

        // 通过 vfsbridge 工厂创建前端（Auto：.dwarfs→ProjFS，目录→WinFsp）
        std::string err;
        auto frontend = create_vfsbridge(FrontendType::Auto, cfg, &err);
        if (!frontend) {
            set_error("frontend creation failed: %s", err.c_str());
            return 1;
        }

        // 挂载 + 运行（阻塞直到停止）
        if (frontend->mount() != 0) {
            set_error("mount failed");
            return 1;
        }

        const std::wstring key = normalize_mount_key(mount_point);
        {
            std::lock_guard<std::mutex> lk(g_mounts_mu);
            g_active_mounts[key] = frontend.get();
        }
        struct MountGuard {
            std::wstring key;
            VfsFrontend *ptr;
            ~MountGuard() {
                std::lock_guard<std::mutex> lk(g_mounts_mu);
                auto it = g_active_mounts.find(key);
                if (it != g_active_mounts.end() && it->second == ptr) {
                    g_active_mounts.erase(it);
                }
            }
        } guard{key, frontend.get()};

        int rc = frontend->run();
        frontend->unmount();
        return rc;
    } catch (const std::exception &e) {
        set_error("unionfs_mount exception: %s", e.what());
        return 1;
    } catch (...) {
        set_error("unionfs_mount unknown exception");
        return 1;
    }
}

int unionfs_unmount(const wchar_t *mount_point) {
    try {
        if (!mount_point || !mount_point[0]) {
            set_error("mount_point is required");
            return 1;
        }
        const std::wstring key = normalize_mount_key(mount_point);
        {
            std::lock_guard<std::mutex> lk(g_mounts_mu);
            auto it = g_active_mounts.find(key);
            if (it != g_active_mounts.end() && it->second) {
                it->second->stop();
            }
        }
        // 仅当 mount_point 是纯盘符（如 "M:" / "M:\\"）时才尝试清理 DOS 设备定义，
        // 绝不对目录路径（如 "C:\\mnt\\dir"）误删盘符。
        wchar_t drive[3] = {};
        if (is_exact_drive_mount(mount_point, drive)) {
            DefineDosDeviceW(DDD_REMOVE_DEFINITION, drive, nullptr);
        }
        return 0;
    } catch (const std::exception &e) {
        set_error("unionfs_unmount exception: %s", e.what());
        return 1;
    } catch (...) {
        set_error("unionfs_unmount unknown exception");
        return 1;
    }
}

const char *unionfs_last_error(void) {
    return g_last_error;
}

/* ================================================================ */
/*  DLL 入口点                                                       */
/* ================================================================ */

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH && hinstDLL) {
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
