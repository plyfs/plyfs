/**
 * @file plyfs_c.h
 *
 * plyfs 窄 C ABI 与 Loader / 能力及版本协商接口（FA11 层规范 v1 §4 / §6 / §7）。
 *
 * 严格 ABI 约束（§7.1）：
 *   - 纯 C11 兼容：不含 C++、不含平台类型（无 HANDLE/DWORD/wchar_t/LONG）；
 *   - 所有导出符号以 plyfs_ 前缀命名；
 *   - 结构体定长并携带 struct_size 与 version 字段；
 *   - 扩展链通过 struct_size 与 ext_type 跳过未知扩展（V-CAP-004）。
 */

#ifndef PLYFS_C_H
#define PLYFS_C_H

#include <stddef.h>
#include <stdint.h>

#ifndef PLYFS_API
#  ifdef _WIN32
#    if defined(VFSBRIDGE_BUILD) || defined(PLYFS_BUILD)
#      define PLYFS_API __declspec(dllexport)
#    else
#      define PLYFS_API __declspec(dllimport)
#    endif
#  else
#    define PLYFS_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/*  ABI 版本（§4.1 / §7.2）                                           */
/* ------------------------------------------------------------------ */

#define PLYFS_MAKE_ABI_VERSION(major, minor) \
    ((((uint32_t)(major)) << 16) | ((uint32_t)(minor) & 0xFFFFu))
#define PLYFS_ABI_MAJOR(ver) (((uint32_t)(ver)) >> 16)
#define PLYFS_ABI_MINOR(ver) (((uint32_t)(ver)) & 0xFFFFu)

#define PLYFS_ABI_VERSION_CURRENT PLYFS_MAKE_ABI_VERSION(1u, 0u)

/* ------------------------------------------------------------------ */
/*  平台中立错误码（与 plyfs::Error 严格一一对应，§5.1）              */
/* ------------------------------------------------------------------ */

typedef uint32_t plyfs_error_t;

enum {
    PLYFS_OK = 0u,
    PLYFS_ERR_INVALID_ARGUMENT = 1u,
    PLYFS_ERR_INVALID_PATH = 2u,
    PLYFS_ERR_PATH_ESCAPES_ROOT = 3u,
    PLYFS_ERR_PATH_NOT_REPRESENTABLE = 4u,
    PLYFS_ERR_UNSUPPORTED = 5u,
    PLYFS_ERR_NOT_FOUND = 6u,
    PLYFS_ERR_ALREADY_EXISTS = 7u,
    PLYFS_ERR_ACCESS_DENIED = 8u,
    PLYFS_ERR_IO_ERROR = 9u,
    PLYFS_ERR_CORRUPT = 10u,
    PLYFS_ERR_OUT_OF_RESOURCES = 11u,
    PLYFS_ERR_IMPLEMENTATION_NOT_FOUND = 12u,
    PLYFS_ERR_ABI_MISMATCH = 13u,
    PLYFS_ERR_INTERNAL = 14u
};

/* ------------------------------------------------------------------ */
/*  能力位与线程安全分级（§4.2 / §6.1）                                */
/* ------------------------------------------------------------------ */

#define PLYFS_LAYER_CAP_EXTENSIONS     (UINT64_C(1) << 0)
#define PLYFS_LAYER_CAP_MMAP_IMAGE     (UINT64_C(1) << 1)
#define PLYFS_LAYER_CAP_MULTI_INSTANCE (UINT64_C(1) << 2)
#define PLYFS_LAYER_CAP_KNOWN_MASK \
    (PLYFS_LAYER_CAP_EXTENSIONS | PLYFS_LAYER_CAP_MMAP_IMAGE | \
     PLYFS_LAYER_CAP_MULTI_INSTANCE)

#define PLYFS_IMPL_CAP_READONLY        (UINT64_C(1) << 0)
#define PLYFS_IMPL_CAP_WRITABLE        (UINT64_C(1) << 1)
#define PLYFS_IMPL_CAP_SPARSE          (UINT64_C(1) << 2)
#define PLYFS_IMPL_CAP_SYMLINK         (UINT64_C(1) << 3)
#define PLYFS_IMPL_CAP_MMAP            (UINT64_C(1) << 4)
#define PLYFS_IMPL_CAP_KNOWN_MASK      UINT64_C(0x1F)

enum {
    PLYFS_THREAD_SAFETY_NOT_THREAD_SAFE = 0u,
    PLYFS_THREAD_SAFETY_INDEPENDENT = 1u,
    PLYFS_THREAD_SAFETY_FULLY_THREAD_SAFE = 2u
};

/* ------------------------------------------------------------------ */
/*  可扩展结构体（§4.3 / §7.1）                                        */
/* ------------------------------------------------------------------ */

typedef struct plyfs_extension_header_t {
    uint32_t struct_size;
    uint32_t version;
    uint32_t ext_type;
    uint32_t reserved;
    const struct plyfs_extension_header_t *next;
} plyfs_extension_header_t;

#define PLYFS_EXT_TYPE_PREFERRED_NAME 1u

typedef struct plyfs_ext_preferred_name_t {
    plyfs_extension_header_t header;
    const char *preferred_name;
} plyfs_ext_preferred_name_t;

typedef struct plyfs_impl_ops_t {
    uint32_t struct_size;
    uint32_t version;
    plyfs_error_t (*create_instance)(
        void *impl_ctx,
        uint64_t negotiated_caps,
        const plyfs_extension_header_t *extensions,
        void **out_impl_instance);
    void (*destroy_instance)(void *impl_instance);
    plyfs_error_t (*invoke_capability)(
        void *impl_instance,
        uint64_t capability_bit,
        uint64_t *result_out);
    void (*on_retired)(void *impl_ctx);
} plyfs_impl_ops_t;

typedef struct plyfs_implementation_desc_t {
    uint32_t struct_size;
    uint32_t version;
    const char *name;
    const char *impl_version;
    uint32_t min_layer_abi;
    uint32_t max_layer_abi;
    uint64_t capabilities;
    uint32_t thread_safety;
    uint32_t reentrant;
    const plyfs_impl_ops_t *ops;
    void *impl_ctx;
} plyfs_implementation_desc_t;

typedef struct plyfs_implementation_info_t {
    uint32_t struct_size;
    uint32_t version;
    uint32_t min_layer_abi;
    uint32_t max_layer_abi;
    uint64_t raw_capabilities;
    uint64_t known_capabilities;
    uint32_t thread_safety;
    uint32_t reentrant;
    uint32_t registered;
    uint32_t reserved;
} plyfs_implementation_info_t;

typedef struct plyfs_open_request_t {
    uint32_t struct_size;
    uint32_t version;
    const char *explicit_name;
    uint64_t required_capabilities;
    uint64_t optional_capabilities;
    const plyfs_extension_header_t *extensions;
} plyfs_open_request_t;

typedef struct plyfs_instance_t plyfs_instance_t;

/* ------------------------------------------------------------------ */
/*  导出 API                                                           */
/* ------------------------------------------------------------------ */

PLYFS_API uint32_t plyfs_abi_version(void);
PLYFS_API uint64_t plyfs_layer_capabilities(void);
PLYFS_API const char *plyfs_error_name(plyfs_error_t err);

PLYFS_API plyfs_error_t plyfs_register_implementation(
    const plyfs_implementation_desc_t *desc);
PLYFS_API plyfs_error_t plyfs_unregister_implementation(
    const char *name);
PLYFS_API plyfs_error_t plyfs_query_implementation(
    const char *name,
    plyfs_implementation_info_t *out);

PLYFS_API plyfs_error_t plyfs_open_instance(
    const plyfs_open_request_t *req,
    plyfs_instance_t **out_instance);
PLYFS_API plyfs_error_t plyfs_instance_negotiated_capabilities(
    const plyfs_instance_t *inst,
    uint64_t *caps_out);
PLYFS_API plyfs_error_t plyfs_instance_invoke_capability(
    plyfs_instance_t *inst,
    uint64_t capability_bit,
    uint64_t *result_out);
PLYFS_API plyfs_error_t plyfs_instance_close(plyfs_instance_t *inst);
PLYFS_API void plyfs_instance_release(plyfs_instance_t *inst);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_C_H */
