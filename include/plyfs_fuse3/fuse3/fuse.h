/**
 * @file fuse3/fuse.h
 * @brief Pure-MIT Drop-in High-level FUSE3 compatibility header for PlyFS.
 *
 * Allows standard POSIX/C99 High-level `struct fuse_operations` + `fuse_main()`
 * filesystems (zero `#ifdef _WIN32`, zero `<windows.h>`) to compile and mount
 * across Windows (WinFsp / Dokany 2 / ProjFS) and Linux (FUSE3) by linking
 * `plyfs-sdk`.
 *
 * Portability guarantees:
 *   1. 64-bit `struct stat` / `off_t` / `struct statvfs` / `struct timespec`
 *      isolation (avoids 32-bit Windows CRT `off_t` / `st_size` truncation and
 *      missing `st_blocks` / `st_mtim` fields).
 *   2. Win32 delete-on-close deferred unlink of open files (configurable via
 *      `-o no_defer_unlink`).
 *   3. Cross-platform filename & case-sensitivity policy (`-o win_names`,
 *      `-o ignore_case`).
 *   4. Safe single-thread serialization lock (`-s` / `-o serialize`, opt-out
 *      with `-o multithreaded`).
 *
 * Supported scope:
 *   Standard C99 High-level `struct fuse_operations` + `fuse_main()`.
 *   Linux-only Low-level inode API (`fuse_lowlevel.h`) and raw Linux `fork()` /
 *   `epoll()` / `ioctl()` are outside this drop-in scope.
 */

#ifndef PLYFS_DROPIN_FUSE3_FUSE_H
#define PLYFS_DROPIN_FUSE3_FUSE_H

#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 31
#endif

/* Include standard C & host POSIX headers BEFORE compatibility macros so host
 * declarations and include guards are established cleanly. */
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#ifndef _WIN32
#include <sys/statvfs.h>
#include <unistd.h>
#endif

#include "fuse_opt.h"
#include "vfsbridge/plyfs_vfs_c.h"

/* Host stat escape hatch before `struct stat` compatibility mapping */
static inline int plyfs_host_stat_path(const char *path, struct stat *st) {
    return stat(path, st);
}

#ifndef _WIN32
static inline void plyfs_posix_copy_host_stat_(const struct stat *src,
                                               struct plyfs_fuse_stat *dst) {
    memset(dst, 0, sizeof(*dst));
    dst->st_dev = (uint64_t)src->st_dev;
    dst->st_ino = (uint64_t)src->st_ino;
    dst->st_mode = (uint32_t)src->st_mode;
    dst->st_nlink = (uint32_t)src->st_nlink;
    dst->st_uid = (uint32_t)src->st_uid;
    dst->st_gid = (uint32_t)src->st_gid;
    dst->st_rdev = (uint64_t)src->st_rdev;
    dst->st_size = (int64_t)src->st_size;
    dst->st_blksize = (int64_t)src->st_blksize;
    dst->st_blocks = (int64_t)src->st_blocks;
#ifdef __APPLE__
    dst->st_atim.tv_sec = (int64_t)src->st_atimespec.tv_sec;
    dst->st_atim.tv_nsec = (int64_t)src->st_atimespec.tv_nsec;
    dst->st_mtim.tv_sec = (int64_t)src->st_mtimespec.tv_sec;
    dst->st_mtim.tv_nsec = (int64_t)src->st_mtimespec.tv_nsec;
    dst->st_ctim.tv_sec = (int64_t)src->st_ctimespec.tv_sec;
    dst->st_ctim.tv_nsec = (int64_t)src->st_ctimespec.tv_nsec;
#else
    dst->st_atim.tv_sec = (int64_t)src->st_atim.tv_sec;
    dst->st_atim.tv_nsec = (int64_t)src->st_atim.tv_nsec;
    dst->st_mtim.tv_sec = (int64_t)src->st_mtim.tv_sec;
    dst->st_mtim.tv_nsec = (int64_t)src->st_mtim.tv_nsec;
    dst->st_ctim.tv_sec = (int64_t)src->st_ctim.tv_sec;
    dst->st_ctim.tv_nsec = (int64_t)src->st_ctim.tv_nsec;
#endif
    dst->st_atime_sec = dst->st_atim.tv_sec;
    dst->st_mtime_sec = dst->st_mtim.tv_sec;
    dst->st_ctime_sec = dst->st_ctim.tv_sec;
}

static inline int plyfs_posix_lstat_adapt_(const char *path, struct plyfs_fuse_stat *out) {
    struct stat hst;
    if (lstat(path, &hst) != 0) return -1;
    plyfs_posix_copy_host_stat_(&hst, out);
    return 0;
}

static inline int plyfs_posix_fstat_adapt_(int fd, struct plyfs_fuse_stat *out) {
    struct stat hst;
    if (fstat(fd, &hst) != 0) return -1;
    plyfs_posix_copy_host_stat_(&hst, out);
    return 0;
}

static inline int plyfs_posix_statvfs_adapt_(const char *path, struct plyfs_fuse_statvfs *out) {
    struct statvfs hsv;
    if (statvfs(path, &hsv) != 0) return -1;
    memset(out, 0, sizeof(*out));
    out->f_bsize = (uint64_t)hsv.f_bsize;
    out->f_frsize = (uint64_t)hsv.f_frsize;
    out->f_blocks = (uint64_t)hsv.f_blocks;
    out->f_bfree = (uint64_t)hsv.f_bfree;
    out->f_bavail = (uint64_t)hsv.f_bavail;
    out->f_files = (uint64_t)hsv.f_files;
    out->f_ffree = (uint64_t)hsv.f_ffree;
    out->f_favail = (uint64_t)hsv.f_favail;
    out->f_fsid = (uint64_t)hsv.f_fsid;
    out->f_flag = (uint64_t)hsv.f_flag;
    out->f_namemax = (uint64_t)hsv.f_namemax;
    return 0;
}
#endif

/* Ensure standard POSIX errno/mode/open constants exist on MSVC/MinGW */
#ifndef ENOTSUP
#define ENOTSUP 129
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP ENOTSUP
#endif
#ifndef ELOOP
#define ELOOP 40
#endif
#ifndef ENODATA
#define ENODATA 61
#endif
#ifndef EOVERFLOW
#define EOVERFLOW 75
#endif
#ifndef O_ACCMODE
#define O_ACCMODE 3
#endif
#ifndef UTIME_NOW
#define UTIME_NOW PLYFS_UTIME_NOW
#endif
#ifndef UTIME_OMIT
#define UTIME_OMIT PLYFS_UTIME_OMIT
#endif
#ifndef F_OK
#define F_OK PLYFS_F_OK
#endif
#ifndef R_OK
#define R_OK PLYFS_R_OK
#endif
#ifndef W_OK
#define W_OK PLYFS_W_OK
#endif
#ifndef X_OK
#define X_OK PLYFS_X_OK
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/*  FUSE3 Enumerations & Portable 64-bit Types                        */
/* ------------------------------------------------------------------ */

enum fuse_readdir_flags {
    FUSE_READDIR_PLUS = (1 << 0)
};

enum fuse_fill_dir_flags {
    FUSE_FILL_DIR_PLUS = (1 << 1)
};

#ifndef PLYFS_FUSE_PORTABLE_TYPES_DEFINED
#define PLYFS_FUSE_PORTABLE_TYPES_DEFINED
typedef int64_t  plyfs_fuse_off_t;
typedef uint32_t plyfs_fuse_mode_t;
typedef uint32_t plyfs_fuse_uid_t;
typedef uint32_t plyfs_fuse_gid_t;
typedef int32_t  plyfs_fuse_pid_t;
#endif

typedef struct plyfs_fuse_file_info  plyfs_dropin_file_info_t;
typedef struct plyfs_fuse_conn_info  plyfs_dropin_conn_info_t;
typedef struct plyfs_fuse_config     plyfs_dropin_config_t;
typedef struct plyfs_fuse_context    plyfs_dropin_context_t;

/* Map standard POSIX struct tags & scalar types to PlyFS 64-bit portable ABI
 * unless the consumer explicitly opts out with PLYFS_FUSE_KEEP_HOST_STAT. */
#ifndef PLYFS_FUSE_KEEP_HOST_STAT
#  ifndef PLYFS_FUSE_STAT_MACROS_APPLIED
#    define PLYFS_FUSE_STAT_MACROS_APPLIED
#  ifdef stat
#    undef stat
#  endif
#  define stat plyfs_fuse_stat
#  ifdef statvfs
#    undef statvfs
#  endif
#  define statvfs plyfs_fuse_statvfs
#  ifdef timespec
#    undef timespec
#  endif
#  define timespec plyfs_fuse_timespec
#  ifdef off_t
#    undef off_t
#  endif
#  define off_t plyfs_fuse_off_t
#  ifdef mode_t
#    undef mode_t
#  endif
#  define mode_t plyfs_fuse_mode_t
#  ifdef uid_t
#    undef uid_t
#  endif
#  define uid_t plyfs_fuse_uid_t
#  ifdef gid_t
#    undef gid_t
#  endif
#  define gid_t plyfs_fuse_gid_t
/* Standard POSIX shorthand fields so both st_mtime and st_mtim.tv_sec work */
#  ifdef st_atime
#    undef st_atime
#  endif
#  ifdef st_mtime
#    undef st_mtime
#  endif
#  ifdef st_ctime
#    undef st_ctime
#  endif
#  define st_atime st_atim.tv_sec
#  define st_mtime st_mtim.tv_sec
#  define st_ctime st_ctim.tv_sec
#  endif
#endif

#define fuse_file_info plyfs_fuse_file_info
#define fuse_conn_info plyfs_fuse_conn_info
#define fuse_config    plyfs_fuse_config
#define fuse_context   plyfs_fuse_context
#define fuse_get_context plyfs_fuse_get_context

/* Standard FUSE3 filler callback signature */
typedef int (*fuse_fill_dir_t)(
    void *buf,
    const char *name,
    const struct plyfs_fuse_stat *stbuf,
    plyfs_fuse_off_t off,
    enum fuse_fill_dir_flags flags);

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

#define FUSE_BUFVEC_INIT(size__) \
    ((struct fuse_bufvec) { 1, 0, 0, { { (size__), (enum fuse_buf_flags)0, NULL, -1, 0 } } })

static inline size_t fuse_buf_size(const struct fuse_bufvec *bufv) {
    size_t i, total = 0;
    if (!bufv) return 0;
    for (i = 0; i < bufv->count; ++i) {
        total += bufv->buf[i].size;
    }
    return total;
}

static inline int64_t plyfs_fuse_buf_copy_mem_fd_(struct fuse_bufvec *dst,
                                                  struct fuse_bufvec *src,
                                                  enum fuse_buf_copy_flags flags) {
    (void)flags;
    if (!dst || !src || dst->count == 0 || src->count == 0) return 0;
    size_t copied = 0;
    size_t di = dst->idx, doff = dst->off;
    size_t si = src->idx, soff = src->off;
    while (di < dst->count && si < src->count) {
        const struct fuse_buf *db = &dst->buf[di];
        const struct fuse_buf *sb = &src->buf[si];
        size_t drem = (doff < db->size) ? (db->size - doff) : 0;
        size_t srem = (soff < sb->size) ? (sb->size - soff) : 0;
        size_t n = drem < srem ? drem : srem;
        if (n > 0) {
            if (!(db->flags & FUSE_BUF_IS_FD) && !(sb->flags & FUSE_BUF_IS_FD)) {
                if (!db->mem || !sb->mem) return -EINVAL;
                memcpy((char *)db->mem + doff, (const char *)sb->mem + soff, n);
            } else {
                return -ENOSYS;
            }
            copied += n;
            doff += n;
            soff += n;
        }
        if (doff >= db->size) { ++di; doff = 0; }
        if (soff >= sb->size) { ++si; soff = 0; }
    }
    dst->idx = di; dst->off = doff;
    src->idx = si; src->off = soff;
    return (int64_t)copied;
}

#ifndef _WIN32
static inline ssize_t fuse_buf_copy(struct fuse_bufvec *dst,
                                    struct fuse_bufvec *src,
                                    enum fuse_buf_copy_flags flags) {
    return (ssize_t)plyfs_fuse_buf_copy_mem_fd_(dst, src, flags);
}
#else
PLYFS_SDK_API int64_t plyfs_win_fuse_buf_copy(struct fuse_bufvec *dst,
                                              struct fuse_bufvec *src,
                                              int flags);
static inline int64_t fuse_buf_copy(struct fuse_bufvec *dst,
                                    struct fuse_bufvec *src,
                                    enum fuse_buf_copy_flags flags) {
    return plyfs_win_fuse_buf_copy(dst, src, (int)flags);
}
#endif

/* Standard FUSE3 high-level operations table */
struct fuse_operations {
    void *(*init)(struct plyfs_fuse_conn_info *conn, struct plyfs_fuse_config *cfg);
    void (*destroy)(void *private_data);

    int (*getattr)(const char *path, struct plyfs_fuse_stat *stbuf,
                   struct plyfs_fuse_file_info *fi);
    int (*readlink)(const char *path, char *buf, size_t size);
    int (*mknod)(const char *path, plyfs_fuse_mode_t mode, dev_t rdev);
    int (*readdir)(const char *path, void *buf, fuse_fill_dir_t filler,
                   plyfs_fuse_off_t offset, struct plyfs_fuse_file_info *fi,
                   enum fuse_readdir_flags flags);

    int (*open)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*create)(const char *path, plyfs_fuse_mode_t mode,
                  struct plyfs_fuse_file_info *fi);
    int (*read)(const char *path, char *buf, size_t size, plyfs_fuse_off_t offset,
                struct plyfs_fuse_file_info *fi);
    int (*write)(const char *path, const char *buf, size_t size,
                 plyfs_fuse_off_t offset, struct plyfs_fuse_file_info *fi);
    int (*release)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*truncate)(const char *path, plyfs_fuse_off_t size,
                    struct plyfs_fuse_file_info *fi);

    int (*mkdir)(const char *path, plyfs_fuse_mode_t mode);
    int (*unlink)(const char *path);
    int (*rmdir)(const char *path);
    int (*rename)(const char *from, const char *to, unsigned int flags);
    int (*link)(const char *from, const char *to);
    int (*symlink)(const char *from, const char *to);

    int (*flush)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*fsync)(const char *path, int datasync, struct plyfs_fuse_file_info *fi);
    int (*opendir)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*releasedir)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*chmod)(const char *path, plyfs_fuse_mode_t mode,
                 struct plyfs_fuse_file_info *fi);
    int (*chown)(const char *path, plyfs_fuse_uid_t uid, plyfs_fuse_gid_t gid,
                 struct plyfs_fuse_file_info *fi);
    int (*utimens)(const char *path, const struct plyfs_fuse_timespec tv[2],
                   struct plyfs_fuse_file_info *fi);
    int (*statfs)(const char *path, struct plyfs_fuse_statvfs *stbuf);
    int (*access)(const char *path, int mask);

    /* Optional extended FUSE3 slots for source-level compatibility */
    int (*setxattr)(const char *path, const char *name, const char *value, size_t size, int flags);
    int (*getxattr)(const char *path, const char *name, char *value, size_t size);
    int (*listxattr)(const char *path, char *list, size_t size);
    int (*removexattr)(const char *path, const char *name);
    int (*read_buf)(const char *path, struct fuse_bufvec **bufp, size_t size,
                    plyfs_fuse_off_t off, struct plyfs_fuse_file_info *fi);
    int (*write_buf)(const char *path, struct fuse_bufvec *buf,
                     plyfs_fuse_off_t off, struct plyfs_fuse_file_info *fi);
    int (*flock)(const char *path, struct plyfs_fuse_file_info *fi, int op);
    int (*fallocate)(const char *path, int mode, plyfs_fuse_off_t offset,
                     plyfs_fuse_off_t length, struct plyfs_fuse_file_info *fi);
    int64_t (*copy_file_range)(const char *path_in, struct plyfs_fuse_file_info *fi_in,
                               plyfs_fuse_off_t offset_in, const char *path_out,
                               struct plyfs_fuse_file_info *fi_out, plyfs_fuse_off_t offset_out,
                               size_t size, int flags);
    plyfs_fuse_off_t (*lseek)(const char *path, plyfs_fuse_off_t off, int whence,
                              struct plyfs_fuse_file_info *fi);
};

/* ------------------------------------------------------------------ */
/*  Zero-UB C99 Readdir Trampoline & Drop-in fuse_main()              */
/* ------------------------------------------------------------------ */

struct plyfs_dropin_filler_box_ {
    plyfs_fuse_fill_dir_t inner;
    void *inner_buf;
};

static inline int plyfs_dropin_filler_adapt_(
    void *box_ptr,
    const char *name,
    const struct plyfs_fuse_stat *stbuf,
    plyfs_fuse_off_t off,
    enum fuse_fill_dir_flags flags) {
    struct plyfs_dropin_filler_box_ *box = (struct plyfs_dropin_filler_box_ *)box_ptr;
    return box->inner(box->inner_buf, name, stbuf, off, (unsigned int)flags);
}

typedef int (*plyfs_dropin_readdir_fn_)(
    const char *path, void *buf, fuse_fill_dir_t filler,
    plyfs_fuse_off_t offset, struct plyfs_fuse_file_info *fi,
    enum fuse_readdir_flags flags);

static inline plyfs_dropin_readdir_fn_ *plyfs_dropin_readdir_slot_(void) {
    static plyfs_dropin_readdir_fn_ fn = NULL;
    return &fn;
}

static inline int plyfs_dropin_readdir_adapt_(
    const char *path,
    void *buf,
    plyfs_fuse_fill_dir_t filler,
    int64_t offset,
    struct plyfs_fuse_file_info *fi,
    unsigned int flags) {
    plyfs_dropin_readdir_fn_ fn = *plyfs_dropin_readdir_slot_();
    if (!fn) return -ENOSYS;
    struct plyfs_dropin_filler_box_ box;
    box.inner = filler;
    box.inner_buf = buf;
    return fn(path, &box, plyfs_dropin_filler_adapt_, offset, fi,
              (enum fuse_readdir_flags)flags);
}

static inline int plyfs_fuse_main_dropin_(
    int argc,
    char *argv[],
    const struct fuse_operations *ops,
    size_t ops_size,
    void *user_data) {
    struct plyfs_fuse_operations core_ops;
    memset(&core_ops, 0, sizeof(core_ops));
    if (!ops || ops_size == 0) {
        return plyfs_fuse_main_real(argc, argv, NULL, 0, user_data);
    }

    core_ops.init = ops->init;
    core_ops.destroy = ops->destroy;
    core_ops.getattr = ops->getattr;
    core_ops.readlink = ops->readlink;
    if (ops->readdir) {
        *plyfs_dropin_readdir_slot_() = ops->readdir;
        core_ops.readdir = plyfs_dropin_readdir_adapt_;
    }
    core_ops.open = ops->open;
    core_ops.create = ops->create;
    core_ops.read = ops->read;
    core_ops.write = ops->write;
    core_ops.release = ops->release;
    core_ops.truncate = ops->truncate;
    core_ops.mkdir = ops->mkdir;
    core_ops.unlink = ops->unlink;
    core_ops.rmdir = ops->rmdir;
    core_ops.rename = ops->rename;
    core_ops.link = ops->link;
    core_ops.symlink = ops->symlink;
    core_ops.flush = ops->flush;
    core_ops.fsync = ops->fsync;
    core_ops.opendir = ops->opendir;
    core_ops.releasedir = ops->releasedir;
    core_ops.chmod = ops->chmod;
    core_ops.chown = ops->chown;
    core_ops.utimens = ops->utimens;
    core_ops.statfs = ops->statfs;
    core_ops.access = ops->access;

    return plyfs_fuse_main_real(argc, argv, &core_ops, sizeof(core_ops), user_data);
}

#define fuse_main(argc, argv, op, private_data) \
    plyfs_fuse_main_dropin_((argc), (argv), (op), sizeof(*(op)), (private_data))

#ifdef __cplusplus
}
#endif

#ifdef _WIN32
#include "../plyfs_posix_win32.h"
#elif !defined(PLYFS_FUSE_KEEP_HOST_STAT)
#  ifndef lstat
#    define lstat(p, s) plyfs_posix_lstat_adapt_((p), (s))
#  endif
#  ifndef fstat
#    define fstat(fd, s) plyfs_posix_fstat_adapt_((fd), (s))
#  endif
#  ifndef __cplusplus
static inline int plyfs_fuse_statvfs(const char *path, struct plyfs_fuse_statvfs *out) {
    return plyfs_posix_statvfs_adapt_(path, out);
}
#  endif
#endif

#endif /* PLYFS_DROPIN_FUSE3_FUSE_H */
