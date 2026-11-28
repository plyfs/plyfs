/**
 * @file test_capi.c
 *
 * vfsbridge C API 单元测试 — 验证纯 C 程序可链接 vfsbridge.dll。
 *
 * 测试方式：LoadLibrary + GetProcAddress（不静态链接，模拟任意语言消费方）
 *
 * 测试点：
 *   1. vfsbridge_version() 返回非空版本串
 *   2. vfsbridge_frontend_type_name() 返回正确类型名
 *   3. 无前端插件时 create 返回 NULL 且错误信息非空（MT 隔离验证）
 *   4. 非法类型参数返回 NULL
 *
 * 运行：不需要管理员权限。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef const char *(*fn_version)(void);
typedef const char *(*fn_type_name)(int);
typedef void *(*fn_create)(int, const wchar_t *, const wchar_t *,
                           const wchar_t *, char *, int);
typedef int (*fn_mount)(void *);
typedef int (*fn_run)(void *);
typedef void (*fn_stop)(void *);
typedef void (*fn_destroy)(void *);

static int g_tests = 0;
static int g_fail = 0;

#define TEST(name, cond) do { \
    g_tests++; \
    printf("  Test %d: %s ... ", g_tests, name); \
    if (cond) { printf("OK\n"); } \
    else { printf("FAIL\n"); g_fail++; } \
} while (0)

int main(void) {
    /* 定位 plyfs.dll：优先 exe 同目录 */
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    wchar_t *slash = wcsrchr(self, L'\\');
    if (slash) wcscpy(slash + 1, L"plyfs.dll");
    else wcscpy(self, L"plyfs.dll");

    HMODULE h = LoadLibraryW(self);
    TEST("LoadLibrary plyfs.dll", h != NULL);
    if (!h) {
        printf("  (尝试 LoadLibraryA 回退)\n");
        h = LoadLibraryA("plyfs.dll");
        TEST("LoadLibraryA 回退", h != NULL);
        if (!h) return 1;
    }

    fn_version version = (fn_version)GetProcAddress(h, "vfsbridge_version");
    fn_type_name type_name = (fn_type_name)GetProcAddress(h, "vfsbridge_frontend_type_name");
    fn_create create = (fn_create)GetProcAddress(h, "vfsbridge_frontend_create");
    fn_mount mount_fn = (fn_mount)GetProcAddress(h, "vfsbridge_frontend_mount");
    fn_run run_fn = (fn_run)GetProcAddress(h, "vfsbridge_frontend_run");
    fn_stop stop_fn = (fn_stop)GetProcAddress(h, "vfsbridge_frontend_stop");
    fn_destroy destroy = (fn_destroy)GetProcAddress(h, "vfsbridge_frontend_destroy");

    TEST("导出 vfsbridge_version", version != NULL);
    TEST("导出 vfsbridge_frontend_type_name", type_name != NULL);
    TEST("导出 vfsbridge_frontend_create", create != NULL);
    TEST("导出 vfsbridge_frontend_mount/run/stop/destroy",
         mount_fn && run_fn && stop_fn && destroy);

    if (!version || !type_name || !create || !mount_fn || !run_fn ||
        !stop_fn || !destroy) {
        FreeLibrary(h);
        return 1;
    }

    /* 1. 版本号 */
    const char *ver = version();
    TEST("vfsbridge_version 非空", ver != NULL && ver[0] != '\0');
    if (ver) printf("         version = %s\n", ver);

    /* 2. 类型名 */
    const char *auto_n = type_name(0);
    const char *winfsp_n = type_name(1);
    const char *projfs_n = type_name(2);
    TEST("type_name(auto) == \"auto\"", auto_n && strcmp(auto_n, "auto") == 0);
    TEST("type_name(winfsp) == \"winfsp\"", winfsp_n && strcmp(winfsp_n, "winfsp") == 0);
    TEST("type_name(projfs) == \"projfs\"", projfs_n && strcmp(projfs_n, "projfs") == 0);

    /* 3. 无前端插件（本测试进程不加载插件）→ create 失败且有错误信息 */
    char err[256] = {0};
    void *f = create(2 /* ProjFs */, L"C:\\upper", L"C:\\lower.dwarfs",
                     L"M:", err, sizeof(err));
    TEST("无插件时 create 返回 NULL", f == NULL);
    TEST("错误信息非空（MT 隔离）", err[0] != '\0');
    if (err[0]) printf("         err = %s\n", err);

    /* 4. 非法类型 */
    memset(err, 0, sizeof(err));
    f = create(999, L"C:\\upper", L"C:\\lower", L"M:", err, sizeof(err));
    TEST("非法类型 create 返回 NULL", f == NULL);

    FreeLibrary(h);

    printf("\n==== C API 测试: %d/%d 通过 ====\n", g_tests - g_fail, g_tests);
    return g_fail ? 1 : 0;
}
