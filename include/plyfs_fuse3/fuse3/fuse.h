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

/* Standard FUSE3 high-level operations table */
struct fuse_operations {
    void *(*init)(struct plyfs_fuse_conn_info *conn, struct plyfs_fuse_config *cfg);
    void (*destroy)(void *private_data);

    int (*getattr)(const char *path, struct plyfs_fuse_stat *stbuf,
                   struct plyfs_fuse_file_info *fi);
    int (*readlink)(const char *path, char *buf, size_t size);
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

#endif /* PLYFS_DROPIN_FUSE3_FUSE_H */
