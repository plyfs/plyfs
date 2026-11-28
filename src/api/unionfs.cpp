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
#include <memory>

/* ================================================================ */
/*  内部状态                                                         */
/* ================================================================ */

static struct {
    char     last_error[256];
} g_state = {"", };

static void set_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_state.last_error, sizeof(g_state.last_error), fmt, ap);
    va_end(ap);
}

/* ================================================================ */
/*  C API 实现（通过 vfsbridge 工厂，不依赖具体前端）                 */
/* ================================================================ */

int unionfs_mount(const wchar_t *upper_path,
                  const wchar_t *lower_path,
                  const wchar_t *mount_point)
{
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
    int rc = frontend->run();
    frontend->unmount();
    return rc;
}

int unionfs_unmount(const wchar_t *mount_point) {
    // 通过盘符触发卸载（宿主进程退出后由 OS 清理挂载）
    if (mount_point && mount_point[0] && mount_point[1] == L':') {
        wchar_t drive[4] = {mount_point[0], L':', L'\\', 0};
        DefineDosDeviceW(DDD_REMOVE_DEFINITION, drive, nullptr);
    }
    return 0;
}

const char *unionfs_last_error(void) {
    return g_state.last_error;
}

/* ================================================================ */
/*  DLL 入口点                                                       */
/* ================================================================ */

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(GetModuleHandleW(L"plyfs-overlay.dll"));
    }
    return TRUE;
}
