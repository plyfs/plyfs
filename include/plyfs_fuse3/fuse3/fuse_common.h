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

static inline int64_t fuse_buf_copy(struct fuse_bufvec *dst,
                                    struct fuse_bufvec *src,
                                    enum fuse_buf_copy_flags flags) {
    return plyfs_fuse_buf_copy(dst, src, (int)flags);
}

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_DROPIN_FUSE3_FUSE_COMMON_H */
