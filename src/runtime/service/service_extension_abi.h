/**
 * @file service_extension_abi.h
 *
 * 通用常驻服务扩展插件 C ABI（纯 MIT 中性接口）。
 *
 * 允许经 plugins.manifest（SHA-256 + PE + 许可证策略）校验通过的
 * `*-service-ext.dll` 在 FastFS ServiceHost 生命周期内随宿主启动、停止与响应电源恢复。
 */

#ifndef FASTFS_SERVICE_EXTENSION_ABI_H
#define FASTFS_SERVICE_EXTENSION_ABI_H

#include <cstddef>
#include <cstdint>

#ifdef __cplusplus
extern "C" {
#endif

#define FASTFS_SERVICE_EXT_ABI_VERSION 1u

typedef void (*FastfsServiceExtLogFn)(const char *message, void *user_data);

typedef struct FastfsServiceExtHostContext {
    uint32_t abi_version;
    uint32_t is_production_service;
    const wchar_t *plugins_dir;
    FastfsServiceExtLogFn log_fn;
    void *log_user_data;
} FastfsServiceExtHostContext;

typedef uint32_t (*FastfsServiceExtAbiVersionFn)(void);
typedef int (*FastfsServiceExtStartFn)(const FastfsServiceExtHostContext *ctx,
                                       void **out_handle,
                                       char *err_buf,
                                       size_t err_cap);
typedef void (*FastfsServiceExtStopFn)(void *handle);
typedef void (*FastfsServiceExtPowerResumeFn)(void *handle);

#ifdef __cplusplus
}
#endif

#endif /* FASTFS_SERVICE_EXTENSION_ABI_H */
