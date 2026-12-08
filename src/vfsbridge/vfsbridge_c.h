/**
 * @file vfsbridge_c.h
 *
 * Legacy Windows UTF-16 (`wchar_t*`) C API for vfsbridge.dll.
 * Note: For cross-platform UTF-8 pure-C11 VFS and Mount APIs, use `plyfs_vfs_c.h` (`plyfs-sdk`).
 *
 * 这是 vfsbridge.dll 的对外稳定接口（ABI 承诺）：
 *   - 纯 C 接口（extern "C"），C/C++/Rust/Python/Go 均可调用
 *   - 不暴露任何 C++ 类型（std::wstring/unique_ptr 等）
 *   - 前端插件（winfsp/projfs）由宿主程序加载，本 API 只做创建/运行
 *
 * 用法示例：
 *   vfsbridge_frontend* f = vfsbridge_frontend_create(
 *       0, L"C:\\upper", L"C:\\lower", L"M:", err, sizeof(err));
 *   if (!f) { printf("%s", err); return 1; }
 *   vfsbridge_frontend_mount(f);
 *   vfsbridge_frontend_run(f);        // 阻塞直到 stop
 *   vfsbridge_frontend_destroy(f);
 */

#ifndef VFSBRIDGE_C_H
#define VFSBRIDGE_C_H

#ifndef VFSBRIDGE_API
#  ifdef _WIN32
#    ifdef VFSBRIDGE_BUILD
#      define VFSBRIDGE_API __declspec(dllexport)
#    else
#      define VFSBRIDGE_API __declspec(dllimport)
#    endif
#  else
#    define VFSBRIDGE_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/*  Frontend 类型                                                      */
/* ------------------------------------------------------------------ */
enum VfsbridgeFrontendType {
    VFSBRIDGE_FRONTEND_AUTO = 0,    /* 自动选择（.dwarfs→ProjFS，目录→WinFsp） */
    VFSBRIDGE_FRONTEND_WINFSP = 1,
    VFSBRIDGE_FRONTEND_PROJFS = 2,
};

/* 不透明句柄 */
typedef struct vfsbridge_frontend vfsbridge_frontend;

/* ------------------------------------------------------------------ */
/*  生命周期                                                           */
/* ------------------------------------------------------------------ */

/**
 * 创建前端实例。
 *
 * @param type        前端类型（见 VfsbridgeFrontendType）
 * @param upper_path  可写上层目录（UTF-16）
 * @param lower_path  只读下层（目录或 .dwarfs 镜像；可为 NULL/空）
 * @param mount_point 挂载点（"M:" 或目录路径；UTF-16）
 * @param error_buf   错误信息缓冲（可为 NULL）
 * @param error_size  错误缓冲大小
 * @return 前端句柄；失败返回 NULL（错误信息写入 error_buf）
 */
VFSBRIDGE_API vfsbridge_frontend* vfsbridge_frontend_create(
    int type,
    const wchar_t* upper_path,
    const wchar_t* lower_path,
    const wchar_t* mount_point,
    char* error_buf, int error_buf_size);

/**
 * 挂载（创建底层文件系统实例，不阻塞）。
 * @return 0 成功；非 0 失败
 */
VFSBRIDGE_API int vfsbridge_frontend_mount(vfsbridge_frontend* f);

/**
 * 运行（阻塞直到 stop 被调用或进程结束）。
 * @return 0 正常退出；非 0 异常
 */
VFSBRIDGE_API int vfsbridge_frontend_run(vfsbridge_frontend* f);

/**
 * 停止运行（可从其他线程调用）。
 */
VFSBRIDGE_API void vfsbridge_frontend_stop(vfsbridge_frontend* f);

/**
 * 销毁前端实例（释放资源）。
 */
VFSBRIDGE_API void vfsbridge_frontend_destroy(vfsbridge_frontend* f);

/* ------------------------------------------------------------------ */
/*  查询                                                               */
/* ------------------------------------------------------------------ */

/** 版本号（如 "0.1.0"）。 */
VFSBRIDGE_API const char* vfsbridge_version(void);

/** 前端类型名（"auto"/"winfsp"/"projfs"）。 */
VFSBRIDGE_API const char* vfsbridge_frontend_type_name(int type);

#ifdef __cplusplus
}
#endif

#endif /* VFSBRIDGE_C_H */
