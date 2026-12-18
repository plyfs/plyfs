/**
 * @file plyfs_vfs_c.h
 *
 * Unified pure-C11, UTF-8-only VFS & Mount ABI for cross-language bindings
 * (Python / Rust / Go / C# / C11 consumers).
 *
 * Design invariants:
 *   - Pure C11 compatible: zero C++, zero <windows.h>, zero wchar_t.
 *   - All path, source, format, frontend, and error strings are UTF-8.
 *   - All option structs carry struct_size and version for forward-compatible ABI checks.
 */

#ifndef PLYFS_VFS_C_H
#define PLYFS_VFS_C_H

#include <stddef.h>
#include <stdint.h>

#include "plyfs_c.h"
#include "fuse_compat.h"

#ifndef PLYFS_SDK_API
#  if defined(PLYFS_SDK_STATIC)
#    define PLYFS_SDK_API
#  elif defined(_WIN32)
#    if defined(PLYFS_SDK_BUILD)
#      define PLYFS_SDK_API __declspec(dllexport)
#    else
#      define PLYFS_SDK_API __declspec(dllimport)
#    endif
#  elif defined(__GNUC__) || defined(__clang__)
#    define PLYFS_SDK_API __attribute__((visibility("default")))
#  else
#    define PLYFS_SDK_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/*  SDK ABI Version & Capability Bits                                 */
/* ------------------------------------------------------------------ */

#define PLYFS_VFS_ABI_VERSION 1u

#define PLYFS_SDK_CAP_VFS_OPEN     (UINT64_C(1) << 0)
#define PLYFS_SDK_CAP_MOUNT_WINFSP (UINT64_C(1) << 1)
#define PLYFS_SDK_CAP_MOUNT_DOKAN  (UINT64_C(1) << 2)
#define PLYFS_SDK_CAP_MOUNT_PROJFS (UINT64_C(1) << 3)
#define PLYFS_SDK_CAP_MOUNT_FUSE3  (UINT64_C(1) << 4)
#define PLYFS_SDK_CAP_MOUNT_COW    (UINT64_C(1) << 5)
#define PLYFS_SDK_CAP_BLOCK_SOURCE (UINT64_C(1) << 6)
#define PLYFS_SDK_CAP_FUSE_MAIN    (UINT64_C(1) << 7)
#define PLYFS_SDK_CAP_MOUNT_NFS3   (UINT64_C(1) << 8)
#define PLYFS_SDK_CAP_FUSE_WIRE    (UINT64_C(1) << 9)

/* ------------------------------------------------------------------ */
/*  Opaque Handles                                                    */
/* ------------------------------------------------------------------ */

typedef struct plyfs_vfs_t plyfs_vfs_t;
typedef struct plyfs_vfs_file_t plyfs_vfs_file_t;
typedef struct plyfs_mount_handle_t plyfs_mount_handle_t;

/* ------------------------------------------------------------------ */
/*  ABI Struct Layout Verification Descriptor                         */
/* ------------------------------------------------------------------ */

typedef struct plyfs_sdk_abi_layout_t {
    uint32_t struct_size;
    uint32_t version;
    uint32_t vfs_open_opts_size;
    uint32_t vfs_stat_size;
    uint32_t vfs_dir_entry_size;
    uint32_t mount_opts_size;
    uint32_t fuse_mount_opts_size;
    uint32_t fuse_stat_size;
    uint32_t fuse_file_info_size;
    uint32_t fuse_operations_size;
    uint32_t fuse_statvfs_size;
    uint32_t fuse_timespec_size;
} plyfs_sdk_abi_layout_t;

/* ------------------------------------------------------------------ */
/*  Direct Zero-Driver VFS Structures                                 */
/* ------------------------------------------------------------------ */

typedef struct plyfs_vfs_open_opts_t {
    uint32_t struct_size;
    uint32_t version;
    const char *format_hint;  /* Optional explicit format/backend hint, or NULL / "auto" */
    uint32_t read_only;       /* Non-zero for read-only (default 1) */
    uint32_t enable_cache;    /* Non-zero to enable metadata/data LRU cache (default 1) */
    uint64_t meta_ttl_ms;     /* 0 = infinite for read-only images; >0 = TTL in ms */
    uint32_t reserved;
} plyfs_vfs_open_opts_t;

typedef struct plyfs_vfs_stat_t {
    uint64_t size;
    uint64_t blocks;
    int64_t atime_ns;
    int64_t mtime_ns;
    int64_t ctime_ns;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint64_t ino;
    uint32_t is_dir;
    uint32_t is_symlink;
} plyfs_vfs_stat_t;

typedef struct plyfs_vfs_dir_entry_t {
    const char *name;
    uint64_t ino;
    uint32_t mode;
    uint32_t is_dir;
    uint64_t size;
    int64_t atime_ns;
    int64_t mtime_ns;
    int64_t ctime_ns;
} plyfs_vfs_dir_entry_t;

/**
 * Callback invoked once per directory entry by plyfs_vfs_readdir().
 * Return 0 to continue enumeration, non-zero to stop early.
 */
typedef int (*plyfs_vfs_readdir_cb)(
    const plyfs_vfs_dir_entry_t *entry,
    void *user_data);

/* ------------------------------------------------------------------ */
/*  Mount Option Structures                                           */
/* ------------------------------------------------------------------ */

typedef struct plyfs_mount_opts_t {
    uint32_t struct_size;
    uint32_t version;
    const char *frontend;             /* "auto", "winfsp", "dokan", "projfs", "fuse3" */
    const char *format_hint;          /* Optional format/backend hint, or NULL / "auto" */
    const char *cow_dir_utf8;         /* Optional writable COW upper directory, or NULL */
    const char *cache_mode;           /* Optional cache policy ("sparse", "none", "full"), or NULL */
    uint32_t read_only;               /* Non-zero to force read-only (ignored if cow_dir_utf8 set) */
    uint32_t ready_timeout_ms;        /* Mount ready timeout in ms (0 = default 15000) */
    uint32_t allow_other;             /* POSIX FUSE3 allow_other flag */
    uint32_t single_thread;           /* Single-thread FUSE loop flag */
    double kernel_cache_timeout_sec;  /* <0 = default (0.0); >=0 = FUSE entry/attr/neg timeout */
} plyfs_mount_opts_t;

typedef struct plyfs_fuse_mount_opts_t {
    uint32_t struct_size;
    uint32_t version;
    const char *target_utf8;          /* Mount point ("M:" or directory path) */
    const char *frontend;             /* "auto", "winfsp", "dokan", "projfs", "fuse3" */
    const char *cow_dir_utf8;         /* Optional COW upper dir (Windows WinFsp/Dokan overlay) */
    const char *fs_name;              /* Filesystem name shown to OS (optional) */
    void *user_data;                  /* Passed into plyfs_fuse_get_context()->private_data */
    uint32_t read_only;               /* Non-zero for read-only mount */
    uint32_t serialize_calls;         /* Non-zero to serialize FUSE callbacks with a mutex */
    uint32_t enable_cache;            /* Non-zero to wrap with CachedPosixFsOps */
    uint32_t ready_timeout_ms;        /* Mount ready timeout in ms (0 = default 15000) */
    uint64_t meta_ttl_ms;             /* Metadata cache TTL in ms when caching enabled (0 = default 1000) */
    uint32_t allow_other;             /* POSIX FUSE3 allow_other flag */
    uint32_t single_thread;           /* Single-thread FUSE loop flag */
    double kernel_cache_timeout_sec;  /* <0 = default (0.0); >=0 = FUSE entry/attr/neg timeout */
} plyfs_fuse_mount_opts_t;

static inline void plyfs_vfs_open_opts_init(plyfs_vfs_open_opts_t *opts) {
    if (!opts) return;
    opts->struct_size = (uint32_t)sizeof(*opts);
    opts->version = PLYFS_VFS_ABI_VERSION;
    opts->format_hint = NULL;
    opts->read_only = 1u;
    opts->enable_cache = 1u;
    opts->meta_ttl_ms = 0u;
    opts->reserved = 0u;
}

static inline void plyfs_mount_opts_init(plyfs_mount_opts_t *opts) {
    if (!opts) return;
    opts->struct_size = (uint32_t)sizeof(*opts);
    opts->version = PLYFS_VFS_ABI_VERSION;
    opts->frontend = "auto";
    opts->format_hint = NULL;
    opts->cow_dir_utf8 = NULL;
    opts->cache_mode = NULL;
    opts->read_only = 1u;
    opts->ready_timeout_ms = 15000u;
    opts->allow_other = 0u;
    opts->single_thread = 0u;
    opts->kernel_cache_timeout_sec = 0.0;
}

static inline void plyfs_fuse_mount_opts_init(plyfs_fuse_mount_opts_t *opts) {
    if (!opts) return;
    opts->struct_size = (uint32_t)sizeof(*opts);
    opts->version = PLYFS_VFS_ABI_VERSION;
    opts->target_utf8 = NULL;
    opts->frontend = "auto";
    opts->cow_dir_utf8 = NULL;
    opts->fs_name = "plyfs";
    opts->user_data = NULL;
    opts->read_only = 1u;
    opts->serialize_calls = 1u;
    opts->enable_cache = 1u;
    opts->ready_timeout_ms = 15000u;
    opts->meta_ttl_ms = 1000u;
    opts->allow_other = 0u;
    opts->single_thread = 0u;
    opts->kernel_cache_timeout_sec = 0.0;
}

/* ------------------------------------------------------------------ */
/*  Custom BlockSource Callback ABI (Python / Rust / Go -> C++ FS)    */
/* ------------------------------------------------------------------ */

typedef struct plyfs_block_source_ops_t {
    uint32_t struct_size;
    uint32_t version;
    uint64_t size_bytes;
    uint32_t block_size;       /* Optional alignment hint (0 = default 4096) */
    uint32_t is_readonly;      /* Non-zero for read-only (default 1) */
    void *user_data;
    /* Return 0 on success or positive POSIX errno; fills *bytes_read_out. */
    int (*read_at)(void *user_data,
                   uint64_t offset,
                   void *buf,
                   size_t size,
                   size_t *bytes_read_out);
    /* Optional write callback (NULL if read-only). */
    int (*write_at)(void *user_data,
                    uint64_t offset,
                    const void *buf,
                    size_t size,
                    size_t *bytes_written_out);
    /* Optional flush callback. */
    int (*flush)(void *user_data);
    /* Optional destroy callback invoked when the underlying port is released. */
    void (*destroy)(void *user_data);
} plyfs_block_source_ops_t;

static inline void plyfs_block_source_ops_init(plyfs_block_source_ops_t *ops) {
    if (!ops) return;
    ops->struct_size = (uint32_t)sizeof(*ops);
    ops->version = PLYFS_VFS_ABI_VERSION;
    ops->size_bytes = 0u;
    ops->block_size = 4096u;
    ops->is_readonly = 1u;
    ops->user_data = NULL;
    ops->read_at = NULL;
    ops->write_at = NULL;
    ops->flush = NULL;
    ops->destroy = NULL;
}

/* ------------------------------------------------------------------ */
/*  SDK Metadata & Diagnostics                                        */
/* ------------------------------------------------------------------ */

PLYFS_SDK_API const char *plyfs_sdk_version(void);
PLYFS_SDK_API uint64_t plyfs_sdk_capabilities(void);
PLYFS_SDK_API const char *plyfs_sdk_last_error(void);
PLYFS_SDK_API void plyfs_sdk_get_abi_layout(plyfs_sdk_abi_layout_t *out_layout);

/* ------------------------------------------------------------------ */
/*  Zero-Driver Direct VFS Read API                                   */
/* ------------------------------------------------------------------ */

PLYFS_SDK_API plyfs_error_t plyfs_vfs_open(
    const char *source_utf8,
    const plyfs_vfs_open_opts_t *opts,
    plyfs_vfs_t **out_vfs);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_open_block_source(
    const plyfs_block_source_ops_t *source_ops,
    const plyfs_vfs_open_opts_t *opts,
    uint32_t part_index_1based,
    plyfs_vfs_t **out_vfs);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_close(plyfs_vfs_t *vfs);

PLYFS_SDK_API const char *plyfs_vfs_detected_format(const plyfs_vfs_t *vfs);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_stat(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    plyfs_vfs_stat_t *out_stat);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_readdir(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    plyfs_vfs_readdir_cb cb,
    void *user_data);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_read(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    uint64_t offset,
    void *buf,
    size_t size,
    size_t *bytes_read_out);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_file_open(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    plyfs_vfs_file_t **out_file);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_file_read(
    plyfs_vfs_file_t *file,
    uint64_t offset,
    void *buf,
    size_t size,
    size_t *bytes_read_out);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_file_close(plyfs_vfs_file_t *file);

PLYFS_SDK_API plyfs_error_t plyfs_vfs_readlink(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    char *buf,
    size_t buf_size,
    size_t *len_out);

/* ------------------------------------------------------------------ */
/*  Cross-Platform Mount API                                          */
/* ------------------------------------------------------------------ */

PLYFS_SDK_API plyfs_error_t plyfs_mount_source(
    const char *source_utf8,
    const char *target_utf8,
    const plyfs_mount_opts_t *opts,
    plyfs_mount_handle_t **out_handle);

PLYFS_SDK_API plyfs_error_t plyfs_mount_block_source(
    const plyfs_block_source_ops_t *source_ops,
    const char *target_utf8,
    const plyfs_mount_opts_t *opts,
    uint32_t part_index_1based,
    plyfs_mount_handle_t **out_handle);

PLYFS_SDK_API plyfs_error_t plyfs_mount_fuse_ops(
    const struct plyfs_fuse_operations *ops,
    const plyfs_fuse_mount_opts_t *opts,
    plyfs_mount_handle_t **out_handle);

PLYFS_SDK_API int plyfs_fuse_main_real(
    int argc,
    char *argv[],
    const struct plyfs_fuse_operations *ops,
    size_t ops_size,
    void *user_data);

PLYFS_SDK_API int plyfs_fuse_main_real_ex(
    int argc,
    char *argv[],
    const struct plyfs_fuse_operations *ops,
    size_t ops_size,
    void *user_data,
    void *dispatch_cookie,
    void (*cookie_destroy)(void *));

/* ------------------------------------------------------------------ */
/*  High-Level Manual FUSE Lifecycle ABI (fuse_new/mount/loop/inval)  */
/* ------------------------------------------------------------------ */

typedef struct plyfs_hl_fuse plyfs_hl_fuse_t;
struct fuse_session;

PLYFS_SDK_API plyfs_hl_fuse_t *plyfs_hl_fuse_new(
    int argc,
    char *argv[],
    const struct plyfs_fuse_operations *ops,
    size_t ops_size,
    void *user_data,
    void *dispatch_cookie,
    void (*cookie_destroy)(void *));

PLYFS_SDK_API int plyfs_hl_fuse_mount(plyfs_hl_fuse_t *f, const char *mountpoint);
PLYFS_SDK_API int plyfs_hl_fuse_loop(plyfs_hl_fuse_t *f);
PLYFS_SDK_API int plyfs_hl_fuse_loop_mt(plyfs_hl_fuse_t *f, int clone_fd, unsigned int max_threads);
PLYFS_SDK_API void plyfs_hl_fuse_exit(plyfs_hl_fuse_t *f);
PLYFS_SDK_API void plyfs_hl_fuse_unmount(plyfs_hl_fuse_t *f);
PLYFS_SDK_API void plyfs_hl_fuse_destroy(plyfs_hl_fuse_t *f);
PLYFS_SDK_API struct fuse_session *plyfs_hl_fuse_get_session(plyfs_hl_fuse_t *f);
PLYFS_SDK_API int plyfs_hl_fuse_invalidate_path(plyfs_hl_fuse_t *f, const char *path);
PLYFS_SDK_API void plyfs_hl_fuse_lib_help(void);

PLYFS_SDK_API struct fuse_session *plyfs_ll_fuse_session_create_hl_proxy(
    void (*on_exit)(void *),
    void *ctx);
PLYFS_SDK_API void plyfs_ll_fuse_session_destroy_hl_proxy(struct fuse_session *se);

PLYFS_SDK_API plyfs_error_t plyfs_unmount(plyfs_mount_handle_t *handle);

PLYFS_SDK_API const char *plyfs_mount_frontend_name(const plyfs_mount_handle_t *handle);
PLYFS_SDK_API const char *plyfs_mount_target(const plyfs_mount_handle_t *handle);
PLYFS_SDK_API int plyfs_mount_is_running(const plyfs_mount_handle_t *handle);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_VFS_C_H */
