#ifndef PLYFS_LINUX_COMPAT_SYS_STATFS_H
#define PLYFS_LINUX_COMPAT_SYS_STATFS_H

#ifdef _WIN32

#include <stdint.h>
#include <string.h>
#include "vfsbridge/plyfs_vfs_c.h"

#ifdef __cplusplus
extern "C" {
#endif

PLYFS_SDK_API int plyfs_win_statvfs(const char *path, struct plyfs_fuse_statvfs *st);
PLYFS_SDK_API int plyfs_win_fstatvfs(int fd, struct plyfs_fuse_statvfs *st);

struct statfs {
    uint64_t f_type;
    uint64_t f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    struct { int val[2]; } f_fsid;
    uint64_t f_namelen;
    uint64_t f_frsize;
    uint64_t f_flags;
};

static inline int statfs(const char *path, struct statfs *buf) {
    struct plyfs_fuse_statvfs sv;
    if (!buf) return -1;
    if (plyfs_win_statvfs(path, &sv) != 0) return -1;
    memset(buf, 0, sizeof(*buf));
    buf->f_type = 0x65735546ULL; /* FUSE_SUPER_MAGIC */
    buf->f_bsize = sv.f_bsize;
    buf->f_frsize = sv.f_frsize;
    buf->f_blocks = sv.f_blocks;
    buf->f_bfree = sv.f_bfree;
    buf->f_bavail = sv.f_bavail;
    buf->f_files = sv.f_files;
    buf->f_ffree = sv.f_ffree;
    buf->f_namelen = sv.f_namemax;
    return 0;
}

static inline int fstatfs(int fd, struct statfs *buf) {
    struct plyfs_fuse_statvfs sv;
    if (!buf) return -1;
    if (plyfs_win_fstatvfs(fd, &sv) != 0) return -1;
    memset(buf, 0, sizeof(*buf));
    buf->f_type = 0x65735546ULL;
    buf->f_bsize = sv.f_bsize;
    buf->f_frsize = sv.f_frsize;
    buf->f_blocks = sv.f_blocks;
    buf->f_bfree = sv.f_bfree;
    buf->f_bavail = sv.f_bavail;
    buf->f_files = sv.f_files;
    buf->f_ffree = sv.f_ffree;
    buf->f_namelen = sv.f_namemax;
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* PLYFS_LINUX_COMPAT_SYS_STATFS_H */
