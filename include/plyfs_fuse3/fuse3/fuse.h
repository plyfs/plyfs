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
 *   - Standard C99/C++ High-level `struct fuse_operations` + `fuse_main()`
 *     for both FUSE3 (`FUSE_USE_VERSION >= 30`, default 31) and FUSE2
 *     (`FUSE_USE_VERSION < 30`, e.g. 26/29).
 *   - Low-level inode API (`<fuse3/fuse_lowlevel.h>`) backed by PlyFS L2
 *     userspace `/dev/fuse` 7.31 wire protocol.
 *   - Out of scope (non-FUSE Linux kernel emulation): raw `fork()` / `epoll()` /
 *     `inotify()` / `ioctl()` / Linux device nodes / POSIX ACLs.
 */

#ifndef PLYFS_DROPIN_FUSE3_FUSE_H
#define PLYFS_DROPIN_FUSE3_FUSE_H

#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 31
#endif

/* Include standard C & host POSIX headers BEFORE compatibility macros so host
 * declarations and include guards are established cleanly. */
#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#endif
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

#include "fuse_common.h"
#include "fuse_opt.h"
#include "vfsbridge/plyfs_vfs_c.h"

/* Host stat escape hatch before `struct stat` compatibility mapping */
static inline int plyfs_host_stat_path(const char *path, struct stat *st) {
    return stat(path, st);
}

#if defined(__cplusplus) && (defined(_WIN32) || (defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 199309L) || defined(_GNU_SOURCE) || defined(__APPLE__))
/* Allow C++ headers included AFTER <fuse3/fuse.h> (e.g. <thread>'s sleep_for)
 * to call ::nanosleep() with the macro-mapped `plyfs_fuse_timespec`. */
inline int nanosleep(const struct plyfs_fuse_timespec *req,
                     struct plyfs_fuse_timespec *rem) {
    struct timespec hreq;
    struct timespec hrem;
    if (!req) {
        errno = EINVAL;
        return -1;
    }
    hreq.tv_sec = static_cast<time_t>(req->tv_sec);
    hreq.tv_nsec = static_cast<long>(req->tv_nsec);
    const int rc = ::nanosleep(&hreq, rem ? &hrem : nullptr);
    if (rem) {
        rem->tv_sec = static_cast<int64_t>(hrem.tv_sec);
        rem->tv_nsec = static_cast<int64_t>(hrem.tv_nsec);
    }
    return rc;
}
#endif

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
#if defined(__APPLE__) && (defined(_DARWIN_C_SOURCE) || !defined(_POSIX_C_SOURCE))
    dst->st_atim.tv_sec = (int64_t)src->st_atimespec.tv_sec;
    dst->st_atim.tv_nsec = (int64_t)src->st_atimespec.tv_nsec;
    dst->st_mtim.tv_sec = (int64_t)src->st_mtimespec.tv_sec;
    dst->st_mtim.tv_nsec = (int64_t)src->st_mtimespec.tv_nsec;
    dst->st_ctim.tv_sec = (int64_t)src->st_ctimespec.tv_sec;
    dst->st_ctim.tv_nsec = (int64_t)src->st_ctimespec.tv_nsec;
#elif (defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 200809L) || defined(_GNU_SOURCE) || defined(_DEFAULT_SOURCE) || defined(__cplusplus)
    dst->st_atim.tv_sec = (int64_t)src->st_atim.tv_sec;
    dst->st_atim.tv_nsec = (int64_t)src->st_atim.tv_nsec;
    dst->st_mtim.tv_sec = (int64_t)src->st_mtim.tv_sec;
    dst->st_mtim.tv_nsec = (int64_t)src->st_mtim.tv_nsec;
    dst->st_ctim.tv_sec = (int64_t)src->st_ctim.tv_sec;
    dst->st_ctim.tv_nsec = (int64_t)src->st_ctim.tv_nsec;
#else
    dst->st_atim.tv_sec = (int64_t)src->st_atime;
    dst->st_atim.tv_nsec = 0;
    dst->st_mtim.tv_sec = (int64_t)src->st_mtime;
    dst->st_mtim.tv_nsec = 0;
    dst->st_ctim.tv_sec = (int64_t)src->st_ctime;
    dst->st_ctim.tv_nsec = 0;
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

#if (defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 200809L) || defined(_GNU_SOURCE) || defined(__APPLE__) || defined(__cplusplus)
static inline int plyfs_posix_fstatat_adapt_(int dirfd, const char *path,
                                             struct plyfs_fuse_stat *out, int flags) {
    struct stat hst;
    if (fstatat(dirfd, path, &hst, flags) != 0) return -1;
    plyfs_posix_copy_host_stat_(&hst, out);
    return 0;
}
#endif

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

/* ------------------------------------------------------------------ */
/*  High-Level Operations Table (FUSE2 <30 and FUSE3 >=30)            */
/* ------------------------------------------------------------------ */

#if FUSE_USE_VERSION < 30

/* Standard FUSE2 (2.6 / 2.9) filler callback signature (4 arguments) */
typedef int (*fuse_fill_dir_t)(
    void *buf,
    const char *name,
    const struct plyfs_fuse_stat *stbuf,
    plyfs_fuse_off_t off);

/* Standard FUSE2 high-level operations table */
struct fuse_operations {
    void *(*init)(struct plyfs_fuse_conn_info *conn);
    void (*destroy)(void *private_data);

    int (*getattr)(const char *path, struct plyfs_fuse_stat *stbuf);
    int (*fgetattr)(const char *path, struct plyfs_fuse_stat *stbuf,
                    struct plyfs_fuse_file_info *fi);
    int (*readlink)(const char *path, char *buf, size_t size);
    int (*mknod)(const char *path, plyfs_fuse_mode_t mode, dev_t rdev);
    int (*readdir)(const char *path, void *buf, fuse_fill_dir_t filler,
                   plyfs_fuse_off_t offset, struct plyfs_fuse_file_info *fi);

    int (*open)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*create)(const char *path, plyfs_fuse_mode_t mode,
                  struct plyfs_fuse_file_info *fi);
    int (*read)(const char *path, char *buf, size_t size, plyfs_fuse_off_t offset,
                struct plyfs_fuse_file_info *fi);
    int (*write)(const char *path, const char *buf, size_t size,
                 plyfs_fuse_off_t offset, struct plyfs_fuse_file_info *fi);
    int (*release)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*truncate)(const char *path, plyfs_fuse_off_t size);
    int (*ftruncate)(const char *path, plyfs_fuse_off_t size,
                     struct plyfs_fuse_file_info *fi);

    int (*mkdir)(const char *path, plyfs_fuse_mode_t mode);
    int (*unlink)(const char *path);
    int (*rmdir)(const char *path);
    int (*rename)(const char *from, const char *to);
    int (*link)(const char *from, const char *to);
    int (*symlink)(const char *from, const char *to);

    int (*flush)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*fsync)(const char *path, int datasync, struct plyfs_fuse_file_info *fi);
    int (*opendir)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*releasedir)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*chmod)(const char *path, plyfs_fuse_mode_t mode);
    int (*chown)(const char *path, plyfs_fuse_uid_t uid, plyfs_fuse_gid_t gid);
    int (*utimens)(const char *path, const struct plyfs_fuse_timespec tv[2]);
    int (*statfs)(const char *path, struct plyfs_fuse_statvfs *stbuf);
    int (*access)(const char *path, int mask);

    /* Optional extended FUSE2.9 slots */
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
};

#else /* FUSE_USE_VERSION >= 30 */

/* Standard FUSE3 filler callback signature */
typedef int (*fuse_fill_dir_t)(
    void *buf,
    const char *name,
    const struct plyfs_fuse_stat *stbuf,
    plyfs_fuse_off_t off,
    enum fuse_fill_dir_flags flags);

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

    /* Extended FUSE3 slots: read_buf & write_buf are bridged automatically via
     * fuse_bufvec when read/write are NULL; xattr/flock/fallocate/copy_file_range/lseek
     * are preserved for source compatibility (not dispatched by core PosixFsOps). */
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

#endif /* FUSE_USE_VERSION < 30 */

/* ------------------------------------------------------------------ */
/*  Per-Instance Reentrant C99 Trampolines & High-Level Lifecycle     */
/* ------------------------------------------------------------------ */

struct fuse;

typedef int (*plyfs_dropin_mknod_fn_t)(const char *, plyfs_fuse_mode_t, dev_t);
typedef int (*plyfs_dropin_read_buf_fn_t)(const char *, struct fuse_bufvec **,
                                          size_t, plyfs_fuse_off_t,
                                          struct plyfs_fuse_file_info *);
typedef int (*plyfs_dropin_write_buf_fn_t)(const char *, struct fuse_bufvec *,
                                           plyfs_fuse_off_t,
                                           struct plyfs_fuse_file_info *);

#if FUSE_USE_VERSION < 30

typedef void *(*plyfs_dropin_v2_init_fn_t)(struct plyfs_fuse_conn_info *);
typedef int (*plyfs_dropin_v2_getattr_fn_t)(const char *, struct plyfs_fuse_stat *);
typedef int (*plyfs_dropin_v2_fgetattr_fn_t)(const char *, struct plyfs_fuse_stat *,
                                             struct plyfs_fuse_file_info *);
typedef int (*plyfs_dropin_v2_truncate_fn_t)(const char *, plyfs_fuse_off_t);
typedef int (*plyfs_dropin_v2_ftruncate_fn_t)(const char *, plyfs_fuse_off_t,
                                              struct plyfs_fuse_file_info *);
typedef int (*plyfs_dropin_v2_rename_fn_t)(const char *, const char *);
typedef int (*plyfs_dropin_v2_chmod_fn_t)(const char *, plyfs_fuse_mode_t);
typedef int (*plyfs_dropin_v2_chown_fn_t)(const char *, plyfs_fuse_uid_t, plyfs_fuse_gid_t);
typedef int (*plyfs_dropin_v2_utimens_fn_t)(const char *, const struct plyfs_fuse_timespec[2]);

struct plyfs_dropin_dispatch_ {
    plyfs_dropin_mknod_fn_t        mknod_fn;
    plyfs_dropin_read_buf_fn_t     read_buf_fn;
    plyfs_dropin_write_buf_fn_t    write_buf_fn;
    plyfs_dropin_v2_init_fn_t      v2_init_fn;
    plyfs_dropin_v2_getattr_fn_t   v2_getattr_fn;
    plyfs_dropin_v2_fgetattr_fn_t  v2_fgetattr_fn;
    plyfs_dropin_v2_truncate_fn_t  v2_truncate_fn;
    plyfs_dropin_v2_ftruncate_fn_t v2_ftruncate_fn;
    plyfs_dropin_v2_rename_fn_t    v2_rename_fn;
    plyfs_dropin_v2_chmod_fn_t     v2_chmod_fn;
    plyfs_dropin_v2_chown_fn_t     v2_chown_fn;
    plyfs_dropin_v2_utimens_fn_t   v2_utimens_fn;
};

#else /* FUSE_USE_VERSION >= 30 */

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

struct plyfs_dropin_dispatch_ {
    plyfs_dropin_mknod_fn_t     mknod_fn;
    plyfs_dropin_read_buf_fn_t  read_buf_fn;
    plyfs_dropin_write_buf_fn_t write_buf_fn;
    plyfs_dropin_readdir_fn_    readdir_fn;
};

#endif /* FUSE_USE_VERSION < 30 */

static inline void plyfs_dropin_dispatch_free_(void *p) {
    free(p);
}

static inline int plyfs_dropin_mknod_adapt_(const char *path, uint32_t mode, uint64_t rdev) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    return (d && d->mknod_fn) ? d->mknod_fn(path, (plyfs_fuse_mode_t)mode, (dev_t)rdev) : -ENOSYS;
}

static inline int plyfs_dropin_read_buf_adapt_(
    const char *path, char *buf, size_t size, int64_t offset,
    struct plyfs_fuse_file_info *fi) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    struct fuse_bufvec *src = NULL;
    struct fuse_bufvec dst;
    int rc;
    int64_t copied;
    if (!d || !d->read_buf_fn) return -ENOSYS;
    rc = d->read_buf_fn(path, &src, size, (plyfs_fuse_off_t)offset, fi);
    if (rc < 0) {
        if (src) free(src);
        return rc;
    }
    if (!src) return 0;
    dst = FUSE_BUFVEC_INIT(size);
    dst.buf[0].mem = buf;
    copied = fuse_buf_copy(&dst, src, (enum fuse_buf_copy_flags)0);
    free(src);
    return (int)copied;
}

static inline int plyfs_dropin_write_buf_adapt_(
    const char *path, const char *buf, size_t size, int64_t offset,
    struct plyfs_fuse_file_info *fi) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    struct fuse_bufvec src;
    if (!d || !d->write_buf_fn) return -ENOSYS;
    src = FUSE_BUFVEC_INIT(size);
    src.buf[0].mem = (void *)(uintptr_t)buf;
    return d->write_buf_fn(path, &src, (plyfs_fuse_off_t)offset, fi);
}

#if FUSE_USE_VERSION < 30

static inline void *plyfs_dropin_v2_init_adapt_(struct plyfs_fuse_conn_info *conn,
                                                struct plyfs_fuse_config *cfg) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    (void)cfg;
    return (d && d->v2_init_fn) ? d->v2_init_fn(conn) : NULL;
}

static inline int plyfs_dropin_v2_getattr_adapt_(const char *path,
                                                 struct plyfs_fuse_stat *stbuf,
                                                 struct plyfs_fuse_file_info *fi) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    if (!d) return -ENOSYS;
    if (fi && d->v2_fgetattr_fn) return d->v2_fgetattr_fn(path, stbuf, fi);
    if (d->v2_getattr_fn) return d->v2_getattr_fn(path, stbuf);
    return -ENOSYS;
}

static inline int plyfs_dropin_v2_truncate_adapt_(const char *path, int64_t size,
                                                  struct plyfs_fuse_file_info *fi) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    if (!d) return -ENOSYS;
    if (fi && d->v2_ftruncate_fn) return d->v2_ftruncate_fn(path, (plyfs_fuse_off_t)size, fi);
    if (d->v2_truncate_fn) return d->v2_truncate_fn(path, (plyfs_fuse_off_t)size);
    return -ENOSYS;
}

static inline int plyfs_dropin_v2_rename_adapt_(const char *from, const char *to,
                                                unsigned int flags) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    if (flags != 0) return -EINVAL;
    return (d && d->v2_rename_fn) ? d->v2_rename_fn(from, to) : -ENOSYS;
}

static inline int plyfs_dropin_v2_chmod_adapt_(const char *path, uint32_t mode,
                                               struct plyfs_fuse_file_info *fi) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    (void)fi;
    return (d && d->v2_chmod_fn) ? d->v2_chmod_fn(path, (plyfs_fuse_mode_t)mode) : -ENOSYS;
}

static inline int plyfs_dropin_v2_chown_adapt_(const char *path, uint32_t uid, uint32_t gid,
                                               struct plyfs_fuse_file_info *fi) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    (void)fi;
    return (d && d->v2_chown_fn)
        ? d->v2_chown_fn(path, (plyfs_fuse_uid_t)uid, (plyfs_fuse_gid_t)gid)
        : -ENOSYS;
}

static inline int plyfs_dropin_v2_utimens_adapt_(const char *path,
                                                 const struct plyfs_fuse_timespec tv[2],
                                                 struct plyfs_fuse_file_info *fi) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    (void)fi;
    return (d && d->v2_utimens_fn) ? d->v2_utimens_fn(path, tv) : -ENOSYS;
}

static inline struct plyfs_dropin_dispatch_ *plyfs_dropin_prepare_ops_(
    const struct fuse_operations *ops,
    size_t ops_size,
    struct plyfs_fuse_operations *core_ops) {
    struct plyfs_dropin_dispatch_ *d;
    struct fuse_operations safe_in;
    size_t copy_n;
    memset(core_ops, 0, sizeof(*core_ops));
    if (!ops || ops_size == 0) return NULL;
    memset(&safe_in, 0, sizeof(safe_in));
    copy_n = ops_size < sizeof(safe_in) ? ops_size : sizeof(safe_in);
    memcpy(&safe_in, ops, copy_n);

    d = (struct plyfs_dropin_dispatch_ *)calloc(1u, sizeof(*d));
    if (!d) return NULL;

    if (safe_in.init) {
        d->v2_init_fn = safe_in.init;
        core_ops->init = plyfs_dropin_v2_init_adapt_;
    }
    core_ops->destroy = safe_in.destroy;
    if (safe_in.fgetattr) {
        d->v2_getattr_fn = safe_in.getattr;
        d->v2_fgetattr_fn = safe_in.fgetattr;
        core_ops->getattr = plyfs_dropin_v2_getattr_adapt_;
    } else {
        core_ops->getattr_v2 = safe_in.getattr;
    }
    core_ops->readlink = safe_in.readlink;
    if (safe_in.mknod) {
        d->mknod_fn = safe_in.mknod;
        core_ops->mknod = plyfs_dropin_mknod_adapt_;
    }
    core_ops->readdir_v2 = safe_in.readdir;
    core_ops->open = safe_in.open;
    core_ops->create = safe_in.create;
    if (safe_in.read) {
        core_ops->read = safe_in.read;
    } else if (safe_in.read_buf) {
        d->read_buf_fn = safe_in.read_buf;
        core_ops->read = plyfs_dropin_read_buf_adapt_;
    }
    if (safe_in.write) {
        core_ops->write = safe_in.write;
    } else if (safe_in.write_buf) {
        d->write_buf_fn = safe_in.write_buf;
        core_ops->write = plyfs_dropin_write_buf_adapt_;
    }
    core_ops->release = safe_in.release;
    if (safe_in.truncate || safe_in.ftruncate) {
        d->v2_truncate_fn = safe_in.truncate;
        d->v2_ftruncate_fn = safe_in.ftruncate;
        core_ops->truncate = plyfs_dropin_v2_truncate_adapt_;
    }
    core_ops->mkdir = safe_in.mkdir;
    core_ops->unlink = safe_in.unlink;
    core_ops->rmdir = safe_in.rmdir;
    if (safe_in.rename) {
        d->v2_rename_fn = safe_in.rename;
        core_ops->rename = plyfs_dropin_v2_rename_adapt_;
    }
    core_ops->link = safe_in.link;
    core_ops->symlink = safe_in.symlink;
    core_ops->flush = safe_in.flush;
    core_ops->fsync = safe_in.fsync;
    core_ops->opendir = safe_in.opendir;
    core_ops->releasedir = safe_in.releasedir;
    if (safe_in.chmod) {
        d->v2_chmod_fn = safe_in.chmod;
        core_ops->chmod = plyfs_dropin_v2_chmod_adapt_;
    }
    if (safe_in.chown) {
        d->v2_chown_fn = safe_in.chown;
        core_ops->chown = plyfs_dropin_v2_chown_adapt_;
    }
    if (safe_in.utimens) {
        d->v2_utimens_fn = safe_in.utimens;
        core_ops->utimens = plyfs_dropin_v2_utimens_adapt_;
    }
    core_ops->statfs = safe_in.statfs;
    core_ops->access = safe_in.access;
    return d;
}

struct fuse_chan {
    char *mountpoint;
    plyfs_hl_fuse_t *bound_fuse;
};

static inline struct fuse_chan *fuse_mount(const char *mountpoint, struct fuse_args *args) {
    struct fuse_chan *ch;
    size_t len;
    (void)args;
    if (!mountpoint || mountpoint[0] == '\0') return NULL;
    ch = (struct fuse_chan *)calloc(1u, sizeof(*ch));
    if (!ch) return NULL;
    len = strlen(mountpoint);
    ch->mountpoint = (char *)malloc(len + 1u);
    if (!ch->mountpoint) {
        free(ch);
        return NULL;
    }
    memcpy(ch->mountpoint, mountpoint, len + 1u);
    return ch;
}

static inline struct fuse *fuse_new(struct fuse_chan *ch,
                                    struct fuse_args *args,
                                    const struct fuse_operations *op,
                                    size_t op_size,
                                    void *user_data) {
    struct plyfs_fuse_operations core_ops;
    struct plyfs_dropin_dispatch_ *d = plyfs_dropin_prepare_ops_(op, op_size, &core_ops);
    plyfs_hl_fuse_t *f;
    if (!d) return NULL;
    f = plyfs_hl_fuse_new(args ? args->argc : 0, args ? args->argv : NULL,
                          &core_ops, sizeof(core_ops), user_data,
                          d, plyfs_dropin_dispatch_free_);
    if (!f) return NULL;
    if (ch && ch->mountpoint) {
        if (plyfs_hl_fuse_mount(f, ch->mountpoint) != 0) {
            plyfs_hl_fuse_destroy(f);
            return NULL;
        }
        ch->bound_fuse = f;
    }
    return (struct fuse *)f;
}

static inline void fuse_unmount(const char *mountpoint, struct fuse_chan *ch) {
    (void)mountpoint;
    if (!ch) return;
    if (ch->bound_fuse) {
        plyfs_hl_fuse_unmount(ch->bound_fuse);
        ch->bound_fuse = NULL;
    }
    free(ch->mountpoint);
    free(ch);
}

static inline int fuse_loop_mt(struct fuse *f) {
    return plyfs_hl_fuse_loop_mt((plyfs_hl_fuse_t *)f, 0, 0u);
}

#else /* FUSE_USE_VERSION >= 30 */

static inline int plyfs_dropin_readdir_adapt_(
    const char *path,
    void *buf,
    plyfs_fuse_fill_dir_t filler,
    int64_t offset,
    struct plyfs_fuse_file_info *fi,
    unsigned int flags) {
    const struct plyfs_dropin_dispatch_ *d =
        (const struct plyfs_dropin_dispatch_ *)plyfs_fuse_get_dispatch_cookie();
    struct plyfs_dropin_filler_box_ box;
    if (!d || !d->readdir_fn) return -ENOSYS;
    box.inner = filler;
    box.inner_buf = buf;
    return d->readdir_fn(path, &box, plyfs_dropin_filler_adapt_, offset, fi,
                         (enum fuse_readdir_flags)flags);
}

static inline struct plyfs_dropin_dispatch_ *plyfs_dropin_prepare_ops_(
    const struct fuse_operations *ops,
    size_t ops_size,
    struct plyfs_fuse_operations *core_ops) {
    struct plyfs_dropin_dispatch_ *d;
    struct fuse_operations safe_in;
    size_t copy_n;
    memset(core_ops, 0, sizeof(*core_ops));
    if (!ops || ops_size == 0) return NULL;
    memset(&safe_in, 0, sizeof(safe_in));
    copy_n = ops_size < sizeof(safe_in) ? ops_size : sizeof(safe_in);
    memcpy(&safe_in, ops, copy_n);

    d = (struct plyfs_dropin_dispatch_ *)calloc(1u, sizeof(*d));
    if (!d) return NULL;

    core_ops->init = safe_in.init;
    core_ops->destroy = safe_in.destroy;
    core_ops->getattr = safe_in.getattr;
    core_ops->readlink = safe_in.readlink;
    if (safe_in.mknod) {
        d->mknod_fn = safe_in.mknod;
        core_ops->mknod = plyfs_dropin_mknod_adapt_;
    }
    if (safe_in.readdir) {
        d->readdir_fn = safe_in.readdir;
        core_ops->readdir = plyfs_dropin_readdir_adapt_;
    }
    core_ops->open = safe_in.open;
    core_ops->create = safe_in.create;
    if (safe_in.read) {
        core_ops->read = safe_in.read;
    } else if (safe_in.read_buf) {
        d->read_buf_fn = safe_in.read_buf;
        core_ops->read = plyfs_dropin_read_buf_adapt_;
    }
    if (safe_in.write) {
        core_ops->write = safe_in.write;
    } else if (safe_in.write_buf) {
        d->write_buf_fn = safe_in.write_buf;
        core_ops->write = plyfs_dropin_write_buf_adapt_;
    }
    core_ops->release = safe_in.release;
    core_ops->truncate = safe_in.truncate;
    core_ops->mkdir = safe_in.mkdir;
    core_ops->unlink = safe_in.unlink;
    core_ops->rmdir = safe_in.rmdir;
    core_ops->rename = safe_in.rename;
    core_ops->link = safe_in.link;
    core_ops->symlink = safe_in.symlink;
    core_ops->flush = safe_in.flush;
    core_ops->fsync = safe_in.fsync;
    core_ops->opendir = safe_in.opendir;
    core_ops->releasedir = safe_in.releasedir;
    core_ops->chmod = safe_in.chmod;
    core_ops->chown = safe_in.chown;
    core_ops->utimens = safe_in.utimens;
    core_ops->statfs = safe_in.statfs;
    core_ops->access = safe_in.access;
    return d;
}

static inline struct fuse *fuse_new(struct fuse_args *args,
                                    const struct fuse_operations *op,
                                    size_t op_size,
                                    void *user_data) {
    struct plyfs_fuse_operations core_ops;
    struct plyfs_dropin_dispatch_ *d = plyfs_dropin_prepare_ops_(op, op_size, &core_ops);
    if (!d) return NULL;
    return (struct fuse *)plyfs_hl_fuse_new(
        args ? args->argc : 0, args ? args->argv : NULL,
        &core_ops, sizeof(core_ops), user_data,
        d, plyfs_dropin_dispatch_free_);
}

static inline int fuse_mount(struct fuse *f, const char *mountpoint) {
    return plyfs_hl_fuse_mount((plyfs_hl_fuse_t *)f, mountpoint);
}

static inline void fuse_unmount(struct fuse *f) {
    plyfs_hl_fuse_unmount((plyfs_hl_fuse_t *)f);
}

#if FUSE_USE_VERSION >= 32
static inline int fuse_loop_mt(struct fuse *f, struct fuse_loop_config *config) {
    return plyfs_hl_fuse_loop_mt((plyfs_hl_fuse_t *)f,
                                 config ? config->clone_fd : 0,
                                 config ? config->max_threads : 0u);
}
#else
static inline int fuse_loop_mt(struct fuse *f, int clone_fd) {
    return plyfs_hl_fuse_loop_mt((plyfs_hl_fuse_t *)f, clone_fd, 0u);
}
#endif

#endif /* FUSE_USE_VERSION < 30 */

static inline int fuse_loop(struct fuse *f) {
    return plyfs_hl_fuse_loop((plyfs_hl_fuse_t *)f);
}

static inline void fuse_exit(struct fuse *f) {
    plyfs_hl_fuse_exit((plyfs_hl_fuse_t *)f);
}

static inline void fuse_destroy(struct fuse *f) {
    plyfs_hl_fuse_destroy((plyfs_hl_fuse_t *)f);
}

static inline struct fuse_session *fuse_get_session(struct fuse *f) {
    return plyfs_hl_fuse_get_session((plyfs_hl_fuse_t *)f);
}

static inline int fuse_invalidate_path(struct fuse *f, const char *path) {
    return plyfs_hl_fuse_invalidate_path((plyfs_hl_fuse_t *)f, path);
}

static inline void fuse_lib_help(struct fuse_args *args) {
    (void)args;
    plyfs_hl_fuse_lib_help();
}

static inline int plyfs_fuse_main_dropin_(
    int argc,
    char *argv[],
    const struct fuse_operations *ops,
    size_t ops_size,
    void *user_data) {
    struct plyfs_fuse_operations core_ops;
    struct plyfs_dropin_dispatch_ *d;
    if (!ops || ops_size == 0) {
        return plyfs_fuse_main_real(argc, argv, NULL, 0, user_data);
    }
    d = plyfs_dropin_prepare_ops_(ops, ops_size, &core_ops);
    if (!d) return 1;
    return plyfs_fuse_main_real_ex(argc, argv, &core_ops, sizeof(core_ops),
                                   user_data, d, plyfs_dropin_dispatch_free_);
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
#  if (defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 200809L) || defined(_GNU_SOURCE) || defined(__APPLE__) || defined(__cplusplus)
#    ifndef fstatat
#      define fstatat(dfd, p, s, fl) plyfs_posix_fstatat_adapt_((dfd), (p), (s), (fl))
#    endif
#  endif
static inline int plyfs_fuse_statvfs(const char *path, struct plyfs_fuse_statvfs *out) {
    return plyfs_posix_statvfs_adapt_(path, out);
}
#endif

#endif /* PLYFS_DROPIN_FUSE3_FUSE_H */
