/**
 * @file fuse3/fuse_common.h
 * @brief Pure-MIT Drop-in `<fuse3/fuse_common.h>` shared definitions for PlyFS.
 *
 * Provides portable 64-bit types, `struct fuse_buf` / `struct fuse_bufvec`,
 * `fuse_buf_size()`, and `fuse_buf_copy()` (mem<->mem, mem<->fd, fd<->fd)
 * shared by both `<fuse3/fuse.h>` and `<fuse3/fuse_lowlevel.h>`.
 */

#ifndef PLYFS_DROPIN_FUSE3_FUSE_COMMON_H
#define PLYFS_DROPIN_FUSE3_FUSE_COMMON_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include "fuse_opt.h"
#include "vfsbridge/plyfs_vfs_c.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef PLYFS_FUSE_PORTABLE_TYPES_DEFINED
#define PLYFS_FUSE_PORTABLE_TYPES_DEFINED
typedef int64_t  plyfs_fuse_off_t;
typedef uint32_t plyfs_fuse_mode_t;
typedef uint32_t plyfs_fuse_uid_t;
typedef uint32_t plyfs_fuse_gid_t;
typedef int32_t  plyfs_fuse_pid_t;
#endif

/* ------------------------------------------------------------------ */
/*  FUSE3 Capability Flags (matching upstream libfuse3 fuse_common.h) */
/* ------------------------------------------------------------------ */

#ifndef FUSE_CAP_ASYNC_READ
#define FUSE_CAP_ASYNC_READ          (1u << 0)
#endif
#ifndef FUSE_CAP_POSIX_LOCKS
#define FUSE_CAP_POSIX_LOCKS         (1u << 1)
#endif
#ifndef FUSE_CAP_ATOMIC_O_TRUNC
#define FUSE_CAP_ATOMIC_O_TRUNC      (1u << 3)
#endif
#ifndef FUSE_CAP_EXPORT_SUPPORT
#define FUSE_CAP_EXPORT_SUPPORT      (1u << 4)
#endif
#ifndef FUSE_CAP_BIG_WRITES
#define FUSE_CAP_BIG_WRITES          (1u << 5)
#endif
#ifndef FUSE_CAP_DONT_MASK
#define FUSE_CAP_DONT_MASK           (1u << 6)
#endif
#ifndef FUSE_CAP_SPLICE_WRITE
#define FUSE_CAP_SPLICE_WRITE        (1u << 7)
#endif
#ifndef FUSE_CAP_SPLICE_MOVE
#define FUSE_CAP_SPLICE_MOVE         (1u << 8)
#endif
#ifndef FUSE_CAP_SPLICE_READ
#define FUSE_CAP_SPLICE_READ         (1u << 9)
#endif
#ifndef FUSE_CAP_FLOCK_LOCKS
#define FUSE_CAP_FLOCK_LOCKS         (1u << 10)
#endif
#ifndef FUSE_CAP_IOCTL_DIR
#define FUSE_CAP_IOCTL_DIR           (1u << 11)
#endif
#ifndef FUSE_CAP_AUTO_INVAL_DATA
#define FUSE_CAP_AUTO_INVAL_DATA     (1u << 12)
#endif
#ifndef FUSE_CAP_READDIRPLUS
#define FUSE_CAP_READDIRPLUS         (1u << 13)
#endif
#ifndef FUSE_CAP_READDIRPLUS_AUTO
#define FUSE_CAP_READDIRPLUS_AUTO    (1u << 14)
#endif
#ifndef FUSE_CAP_ASYNC_DIO
#define FUSE_CAP_ASYNC_DIO           (1u << 15)
#endif
#ifndef FUSE_CAP_WRITEBACK_CACHE
#define FUSE_CAP_WRITEBACK_CACHE     (1u << 16)
#endif
#ifndef FUSE_CAP_NO_OPEN_SUPPORT
#define FUSE_CAP_NO_OPEN_SUPPORT     (1u << 17)
#endif
#ifndef FUSE_CAP_PARALLEL_DIROPS
#define FUSE_CAP_PARALLEL_DIROPS     (1u << 18)
#endif
#ifndef FUSE_CAP_POSIX_ACL
#define FUSE_CAP_POSIX_ACL           (1u << 19)
#endif
#ifndef FUSE_CAP_HANDLE_KILLPRIV
#define FUSE_CAP_HANDLE_KILLPRIV     (1u << 20)
#endif
#ifndef FUSE_CAP_CACHE_SYMLINKS
#define FUSE_CAP_CACHE_SYMLINKS      (1u << 23)
#endif
#ifndef FUSE_CAP_NO_OPENDIR_SUPPORT
#define FUSE_CAP_NO_OPENDIR_SUPPORT  (1u << 24)
#endif
#ifndef FUSE_CAP_EXPLICIT_INVAL_DATA
#define FUSE_CAP_EXPLICIT_INVAL_DATA (1u << 25)
#endif
#ifndef FUSE_CAP_EXPIRE_ONLY
#define FUSE_CAP_EXPIRE_ONLY         (1u << 26)
#endif
#ifndef FUSE_CAP_SETXATTR_EXT
#define FUSE_CAP_SETXATTR_EXT        (1u << 27)
#endif
#ifndef FUSE_CAP_HANDLE_KILLPRIV_V2
#define FUSE_CAP_HANDLE_KILLPRIV_V2  (1u << 28)
#endif
#ifndef FUSE_CAP_DIRECT_IO_ALLOW_MMAP
#define FUSE_CAP_DIRECT_IO_ALLOW_MMAP (1u << 29)
#endif

/* ------------------------------------------------------------------ */
/*  FUSE3 Buffer Vector (struct fuse_buf / fuse_bufvec)               */
/* ------------------------------------------------------------------ */

enum fuse_buf_flags {
    FUSE_BUF_IS_FD    = (1 << 1),
    FUSE_BUF_FD_SEEK  = (1 << 2),
    FUSE_BUF_FD_RETRY = (1 << 3)
};

enum fuse_buf_copy_flags {
    FUSE_BUF_NO_SPLICE       = (1 << 1),
    FUSE_BUF_FORCE_SPLICE    = (1 << 2),
    FUSE_BUF_SPLICE_MOVE     = (1 << 3),
    FUSE_BUF_SPLICE_NONBLOCK = (1 << 4)
};

struct fuse_buf {
    size_t size;
    enum fuse_buf_flags flags;
    void *mem;
    int fd;
    plyfs_fuse_off_t pos;
};

struct fuse_bufvec {
    size_t count;
    size_t idx;
    size_t off;
    struct fuse_buf buf[1];
};

#ifdef __cplusplus
#  define FUSE_BUFVEC_INIT(size__) \
      (fuse_bufvec{ 1, 0, 0, { { (size__), static_cast<enum fuse_buf_flags>(0), NULL, -1, 0 } } })
#else
#  define FUSE_BUFVEC_INIT(size__) \
      ((struct fuse_bufvec) { 1, 0, 0, { { (size__), (enum fuse_buf_flags)0, NULL, -1, 0 } } })
#endif

static inline size_t fuse_buf_size(const struct fuse_bufvec *bufv) {
    size_t i, total = 0;
    if (!bufv) return 0;
    for (i = 0; i < bufv->count; ++i) {
        total += bufv->buf[i].size;
    }
    return total;
}

PLYFS_SDK_API int64_t plyfs_fuse_buf_copy(struct fuse_bufvec *dst,
                                          struct fuse_bufvec *src,
                                          int flags);

#ifndef FUSE_MAKE_VERSION
#define FUSE_MAKE_VERSION(maj, min) ((maj) * 10 + (min))
#endif
#ifndef FUSE_MAJOR_VERSION
#define FUSE_MAJOR_VERSION 3
#endif
#ifndef FUSE_MINOR_VERSION
#define FUSE_MINOR_VERSION 16
#endif

static inline int64_t fuse_buf_copy(struct fuse_bufvec *dst,
                                    struct fuse_bufvec *src,
                                    enum fuse_buf_copy_flags flags) {
    return plyfs_fuse_buf_copy(dst, src, (int)flags);
}

/* ------------------------------------------------------------------ */
/*  FUSE3 Logging API (fuse_log.h / fuse_common.h)                    */
/* ------------------------------------------------------------------ */

enum fuse_log_level {
    FUSE_LOG_EMERG = 0,
    FUSE_LOG_ALERT = 1,
    FUSE_LOG_CRIT = 2,
    FUSE_LOG_ERR = 3,
    FUSE_LOG_WARNING = 4,
    FUSE_LOG_NOTICE = 5,
    FUSE_LOG_INFO = 6,
    FUSE_LOG_DEBUG = 7
};

typedef void (*fuse_log_func_t)(enum fuse_log_level level, const char *fmt, va_list ap);

#ifndef fuse_log
#define fuse_log          plyfs_ll_fuse_log
#endif
#ifndef fuse_set_log_func
#define fuse_set_log_func plyfs_ll_fuse_set_log_func
#endif

PLYFS_SDK_API void plyfs_ll_fuse_log(enum fuse_log_level level, const char *fmt, ...);
PLYFS_SDK_API void plyfs_ll_fuse_set_log_func(fuse_log_func_t func);

/* ------------------------------------------------------------------ */
/*  Shared Session, Command-Line, Loop Config & Signal Lifecycle APIs */
/* ------------------------------------------------------------------ */

struct fuse_session;

struct fuse_cmdline_opts {
    int singlethread;
    int foreground;
    int debug;
    int nodefault_subtype;
    char *mountpoint;
    int show_version;
    int show_help;
    int clone_fd;
    unsigned int max_idle_threads;
    unsigned int max_threads;
};

struct fuse_loop_config {
    int clone_fd;
    unsigned int max_idle_threads;
    unsigned int max_threads;
};

#ifndef fuse_parse_cmdline
#define fuse_parse_cmdline          plyfs_ll_fuse_parse_cmdline
#endif
#ifndef fuse_cmdline_help
#define fuse_cmdline_help           plyfs_ll_fuse_cmdline_help
#endif
#ifndef fuse_version
#define fuse_version                plyfs_ll_fuse_version
#endif
#ifndef fuse_pkgversion
#define fuse_pkgversion             plyfs_ll_fuse_pkgversion
#endif
#ifndef fuse_set_signal_handlers
#define fuse_set_signal_handlers    plyfs_ll_fuse_set_signal_handlers
#endif
#ifndef fuse_remove_signal_handlers
#define fuse_remove_signal_handlers plyfs_ll_fuse_remove_signal_handlers
#endif
#ifndef fuse_daemonize
#define fuse_daemonize              plyfs_ll_fuse_daemonize
#endif
#ifndef fuse_loop_cfg_create
#define fuse_loop_cfg_create           plyfs_ll_fuse_loop_cfg_create
#endif
#ifndef fuse_loop_cfg_destroy
#define fuse_loop_cfg_destroy          plyfs_ll_fuse_loop_cfg_destroy
#endif
#ifndef fuse_loop_cfg_set_idle_threads
#define fuse_loop_cfg_set_idle_threads plyfs_ll_fuse_loop_cfg_set_idle_threads
#endif
#ifndef fuse_loop_cfg_set_max_threads
#define fuse_loop_cfg_set_max_threads  plyfs_ll_fuse_loop_cfg_set_max_threads
#endif
#ifndef fuse_loop_cfg_set_clone_fd
#define fuse_loop_cfg_set_clone_fd     plyfs_ll_fuse_loop_cfg_set_clone_fd
#endif

PLYFS_SDK_API int plyfs_ll_fuse_parse_cmdline(struct fuse_args *args,
                                              struct fuse_cmdline_opts *opts);
PLYFS_SDK_API void plyfs_ll_fuse_cmdline_help(void);
PLYFS_SDK_API int plyfs_ll_fuse_version(void);
PLYFS_SDK_API const char *plyfs_ll_fuse_pkgversion(void);
PLYFS_SDK_API int plyfs_ll_fuse_set_signal_handlers(struct fuse_session *se);
PLYFS_SDK_API void plyfs_ll_fuse_remove_signal_handlers(struct fuse_session *se);
PLYFS_SDK_API int plyfs_ll_fuse_daemonize(int foreground);
PLYFS_SDK_API struct fuse_loop_config *plyfs_ll_fuse_loop_cfg_create(void);
PLYFS_SDK_API void plyfs_ll_fuse_loop_cfg_destroy(struct fuse_loop_config *config);
PLYFS_SDK_API void plyfs_ll_fuse_loop_cfg_set_idle_threads(struct fuse_loop_config *config,
                                                           unsigned int value);
PLYFS_SDK_API void plyfs_ll_fuse_loop_cfg_set_max_threads(struct fuse_loop_config *config,
                                                          unsigned int value);
PLYFS_SDK_API void plyfs_ll_fuse_loop_cfg_set_clone_fd(struct fuse_loop_config *config,
                                                       unsigned int value);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_DROPIN_FUSE3_FUSE_COMMON_H */
