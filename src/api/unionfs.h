/**
 * @file unionfs.h
 *
 * unionfs-win C API — 被 unionfs-win.exe（CLI）和外部程序（MSVC/MinGW）使用。
 *
 * 用法（MSVC 静态链接）：
 *   #include <unionfs.h>
 *   #pragma comment(lib, "unionfs.lib")
 *   unionfs_mount(L"C:\\upper", L"C:\\lower", L"M:");
 *
 * 用法（动态加载）：
 *   HMODULE dll = LoadLibraryW(L"unionfs.dll");
 *   auto mount = (decltype(unionfs_mount)*)GetProcAddress(dll, "unionfs_mount");
 *   mount(L"C:\\upper", L"C:\\lower", L"M:");
 */

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_MSC_VER) && !defined(UNIONFS_BUILD)
    /* MSVC 外部使用者：从 DLL 导入 */
#   define UNIONFS_API __declspec(dllimport)
#elif defined(UNIONFS_BUILD)
    /* 构建 DLL 时：导出 */
#   define UNIONFS_API __declspec(dllexport)
#else
#   define UNIONFS_API
#endif

/* ----------------------------------------------------------------- */
/*  C API                                                             */
/* ----------------------------------------------------------------- */

/**
 * 挂载 OverlayFS。
 *
 * @param upper_path  可写上层目录（UTF-16）。不可为 NULL 或空。
 * @param lower_path  只读下层目录（UTF-16）。可为 NULL 或空（单层模式）。
 * @param mount_point 挂载点（如 L"M:" 或 L"C:\\mnt\\merged"）。
 * @return 0 成功，非 0 失败（见 unionfs_last_error）。
 *
 * 阻塞当前线程，直到文件系统卸载或出错。
 * 如需非阻塞，请在独立线程中调用。
 */
UNIONFS_API int unionfs_mount(const wchar_t *upper_path,
                              const wchar_t *lower_path,
                              const wchar_t *mount_point);

/**
 * 卸载指定挂载点的 OverlayFS。
 * 可在另一线程中调用以中断 unionfs_mount 的阻塞。
 *
 * @param mount_point 与 unionfs_mount 一致的挂载点。
 * @return 0 成功。
 */
UNIONFS_API int unionfs_unmount(const wchar_t *mount_point);

/**
 * 获取最后一次错误的描述文本。
 * 返回的字符串在下次 API 调用前有效。
 */
UNIONFS_API const char *unionfs_last_error(void);

#ifdef __cplusplus
}
#endif
