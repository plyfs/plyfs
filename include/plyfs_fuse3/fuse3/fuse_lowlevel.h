/**
 * @file fuse3/fuse_lowlevel.h
 * @brief Pure-MIT Drop-in Low-Level FUSE3 API (`<fuse3/fuse_lowlevel.h>`) backed by
 *        PlyFS L2 Userspace Linux `/dev/fuse` 7.31 Wire-Protocol Engine.
 *
 * Allows standard C99/C++ `<fuse3/fuse_lowlevel.h>` filesystems (using `fuse_ino_t`,
 * `struct fuse_lowlevel_ops`, `fuse_session_new`/`mount`/`loop`, `fuse_reply_*`,
 * `fuse_add_direntry(_plus)`) to compile with zero `#ifdef _WIN32` and mount
 * read-write across Windows (WinFsp / Dokan / ProjFS), Linux (FUSE3), and macOS
 * (kext-less loopback NFSv3).
 */

#ifndef PLYFS_DROPIN_FUSE3_FUSE_LOWLEVEL_H
#define PLYFS_DROPIN_FUSE3_FUSE_LOWLEVEL_H

#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 31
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
#include <sys/uio.h>
#include <unistd.h>
#endif

#include "fuse_common.h"
#include "fuse_opt.h"
#include "vfsbridge/plyfs_vfs_c.h"

#ifdef _WIN32
#ifndef PLYFS_IOVEC_DEFINED
#define PLYFS_IOVEC_DEFINED
struct iovec {
    void  *iov_base;
    size_t iov_len;
};
#endif
#endif

/* Ensure standard POSIX errno / open / mode macros exist on Windows MinGW/MSVC */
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
/*  Portable 64-bit Types & Standard FUSE3 Low-Level Constants        */
/* ------------------------------------------------------------------ */

#ifndef PLYFS_FUSE_PORTABLE_TYPES_DEFINED
#define PLYFS_FUSE_PORTABLE_TYPES_DEFINED
typedef int64_t  plyfs_fuse_off_t;
typedef uint32_t plyfs_fuse_mode_t;
typedef uint32_t plyfs_fuse_uid_t;
typedef uint32_t plyfs_fuse_gid_t;
typedef int32_t  plyfs_fuse_pid_t;
#endif

#ifndef PLYFS_FUSE_KEEP_HOST_STAT
#  ifndef PLYFS_FUSE_STAT_MACROS_APPLIED
#    define PLYFS_FUSE_STAT_MACROS_APPLIED
#    ifdef stat
#      undef stat
#    endif
#    define stat plyfs_fuse_stat
#    ifdef statvfs
#      undef statvfs
#    endif
#    define statvfs plyfs_fuse_statvfs
#    ifdef off_t
#      undef off_t
#    endif
#    define off_t plyfs_fuse_off_t
#    ifdef mode_t
#      undef mode_t
#    endif
#    define mode_t plyfs_fuse_mode_t
#    ifdef uid_t
#      undef uid_t
#    endif
#    define uid_t plyfs_fuse_uid_t
#    ifdef gid_t
#      undef gid_t
#    endif
#    define gid_t plyfs_fuse_gid_t
#    ifdef st_atime
#      undef st_atime
#    endif
#    ifdef st_mtime
#      undef st_mtime
#    endif
#    ifdef st_ctime
#      undef st_ctime
#    endif
#    define st_atime st_atim.tv_sec
#    define st_mtime st_mtim.tv_sec
#    define st_ctime st_ctim.tv_sec
#  endif
#endif

#ifndef fuse_file_info
#define fuse_file_info plyfs_fuse_file_info
#endif
#ifndef fuse_conn_info
#define fuse_conn_info plyfs_fuse_conn_info
#endif
#ifndef fuse_config
#define fuse_config    plyfs_fuse_config
#endif

#define FUSE_ROOT_ID 1

typedef uint64_t fuse_ino_t;
typedef struct plyfs_fuse_ll_req *fuse_req_t;
struct fuse_session;

/* Setattr to_set bitmask (matching libfuse3) */
#define FUSE_SET_ATTR_MODE      (1 << 0)
#define FUSE_SET_ATTR_UID       (1 << 1)
#define FUSE_SET_ATTR_GID       (1 << 2)
#define FUSE_SET_ATTR_SIZE      (1 << 3)
#define FUSE_SET_ATTR_ATIME     (1 << 4)
#define FUSE_SET_ATTR_MTIME     (1 << 5)
#define FUSE_SET_ATTR_ATIME_NOW (1 << 7)
#define FUSE_SET_ATTR_MTIME_NOW (1 << 8)
#define FUSE_SET_ATTR_FORCE     (1 << 9)
#define FUSE_SET_ATTR_CTIME     (1 << 10)

struct fuse_ctx {
    plyfs_fuse_uid_t uid;
    plyfs_fuse_gid_t gid;
    plyfs_fuse_pid_t pid;
    plyfs_fuse_mode_t umask;
};

struct fuse_entry_param {
    fuse_ino_t ino;
    uint64_t generation;
    struct plyfs_fuse_stat attr;
    double attr_timeout;
    double entry_timeout;
};

struct fuse_forget_data {
    fuse_ino_t ino;
    uint64_t nlookup;
};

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

/* ------------------------------------------------------------------ */
/*  Standard FUSE3 Low-Level Operations Table                         */
/* ------------------------------------------------------------------ */

struct fuse_lowlevel_ops {
    void (*init)(void *userdata, struct plyfs_fuse_conn_info *conn);
    void (*destroy)(void *userdata);

    void (*lookup)(fuse_req_t req, fuse_ino_t parent, const char *name);
    void (*forget)(fuse_req_t req, fuse_ino_t ino, uint64_t nlookup);
    void (*getattr)(fuse_req_t req, fuse_ino_t ino, struct plyfs_fuse_file_info *fi);
    void (*setattr)(fuse_req_t req, fuse_ino_t ino, struct plyfs_fuse_stat *attr,
                    int to_set, struct plyfs_fuse_file_info *fi);
    void (*readlink)(fuse_req_t req, fuse_ino_t ino);
    void (*mknod)(fuse_req_t req, fuse_ino_t parent, const char *name,
                  plyfs_fuse_mode_t mode, uint64_t rdev);
    void (*mkdir)(fuse_req_t req, fuse_ino_t parent, const char *name,
                  plyfs_fuse_mode_t mode);
    void (*unlink)(fuse_req_t req, fuse_ino_t parent, const char *name);
    void (*rmdir)(fuse_req_t req, fuse_ino_t parent, const char *name);
    void (*symlink)(fuse_req_t req, const char *link, fuse_ino_t parent, const char *name);
    void (*rename)(fuse_req_t req, fuse_ino_t parent, const char *name,
                   fuse_ino_t newparent, const char *newname, unsigned int flags);
    void (*link)(fuse_req_t req, fuse_ino_t ino, fuse_ino_t newparent, const char *newname);
    void (*open)(fuse_req_t req, fuse_ino_t ino, struct plyfs_fuse_file_info *fi);
    void (*read)(fuse_req_t req, fuse_ino_t ino, size_t size, plyfs_fuse_off_t off,
                 struct plyfs_fuse_file_info *fi);
    void (*write)(fuse_req_t req, fuse_ino_t ino, const char *buf, size_t size,
                  plyfs_fuse_off_t off, struct plyfs_fuse_file_info *fi);
    void (*flush)(fuse_req_t req, fuse_ino_t ino, struct plyfs_fuse_file_info *fi);
    void (*release)(fuse_req_t req, fuse_ino_t ino, struct plyfs_fuse_file_info *fi);
    void (*fsync)(fuse_req_t req, fuse_ino_t ino, int datasync,
                  struct plyfs_fuse_file_info *fi);
    void (*opendir)(fuse_req_t req, fuse_ino_t ino, struct plyfs_fuse_file_info *fi);
    void (*readdir)(fuse_req_t req, fuse_ino_t ino, size_t size, plyfs_fuse_off_t off,
                    struct plyfs_fuse_file_info *fi);
    void (*releasedir)(fuse_req_t req, fuse_ino_t ino, struct plyfs_fuse_file_info *fi);
    void (*fsyncdir)(fuse_req_t req, fuse_ino_t ino, int datasync,
                     struct plyfs_fuse_file_info *fi);
    void (*statfs)(fuse_req_t req, fuse_ino_t ino);
    void (*setxattr)(fuse_req_t req, fuse_ino_t ino, const char *name,
                     const char *value, size_t size, int flags);
    void (*getxattr)(fuse_req_t req, fuse_ino_t ino, const char *name, size_t size);
    void (*listxattr)(fuse_req_t req, fuse_ino_t ino, size_t size);
    void (*removexattr)(fuse_req_t req, fuse_ino_t ino, const char *name);
    void (*access)(fuse_req_t req, fuse_ino_t ino, int mask);
    void (*create)(fuse_req_t req, fuse_ino_t parent, const char *name,
                   plyfs_fuse_mode_t mode, struct plyfs_fuse_file_info *fi);
    void (*forget_multi)(fuse_req_t req, size_t count, struct fuse_forget_data *forgets);
    void (*readdirplus)(fuse_req_t req, fuse_ino_t ino, size_t size, plyfs_fuse_off_t off,
                        struct plyfs_fuse_file_info *fi);
};

/* ------------------------------------------------------------------ */
/*  Reply, Directory Packing, Request & Session Lifecycle APIs        */
/* ------------------------------------------------------------------ */

/* Exported under plyfs_ll_* ABI names so libplyfs-sdk.so never interposes on
 * system libfuse3.so PLT symbols on Linux ELF while staying 100% drop-in compatible. */
#define fuse_reply_err              plyfs_ll_fuse_reply_err
#define fuse_reply_none             plyfs_ll_fuse_reply_none
#define fuse_reply_entry            plyfs_ll_fuse_reply_entry
#define fuse_reply_create           plyfs_ll_fuse_reply_create
#define fuse_reply_attr             plyfs_ll_fuse_reply_attr
#define fuse_reply_readlink         plyfs_ll_fuse_reply_readlink
#define fuse_reply_open             plyfs_ll_fuse_reply_open
#define fuse_reply_write            plyfs_ll_fuse_reply_write
#define fuse_reply_buf              plyfs_ll_fuse_reply_buf
#define fuse_reply_iov              plyfs_ll_fuse_reply_iov
#define fuse_reply_data             plyfs_ll_fuse_reply_data
#define fuse_reply_statfs           plyfs_ll_fuse_reply_statfs
#define fuse_reply_xattr            plyfs_ll_fuse_reply_xattr
#define fuse_lowlevel_notify_inval_inode  plyfs_ll_fuse_lowlevel_notify_inval_inode
#define fuse_lowlevel_notify_inval_entry  plyfs_ll_fuse_lowlevel_notify_inval_entry
#define fuse_lowlevel_notify_expire_entry plyfs_ll_fuse_lowlevel_notify_expire_entry
#define fuse_lowlevel_notify_delete       plyfs_ll_fuse_lowlevel_notify_delete
#define fuse_add_direntry           plyfs_ll_fuse_add_direntry
#define fuse_add_direntry_plus      plyfs_ll_fuse_add_direntry_plus
#define fuse_req_userdata           plyfs_ll_fuse_req_userdata
#define fuse_req_ctx                plyfs_ll_fuse_req_ctx
#define fuse_parse_cmdline          plyfs_ll_fuse_parse_cmdline
#define fuse_cmdline_help           plyfs_ll_fuse_cmdline_help
#define fuse_lowlevel_help          plyfs_ll_fuse_lowlevel_help
#define fuse_lowlevel_version       plyfs_ll_fuse_lowlevel_version
#define fuse_pkgversion             plyfs_ll_fuse_pkgversion
#define fuse_session_new            plyfs_ll_fuse_session_new
#define fuse_session_mount          plyfs_ll_fuse_session_mount
#define fuse_session_loop           plyfs_ll_fuse_session_loop
#define fuse_session_loop_mt        plyfs_ll_fuse_session_loop_mt
#define fuse_session_exit           plyfs_ll_fuse_session_exit
#define fuse_session_exited         plyfs_ll_fuse_session_exited
#define fuse_session_unmount        plyfs_ll_fuse_session_unmount
#define fuse_session_destroy        plyfs_ll_fuse_session_destroy
#define fuse_set_signal_handlers    plyfs_ll_fuse_set_signal_handlers
#define fuse_remove_signal_handlers plyfs_ll_fuse_remove_signal_handlers
#define fuse_daemonize              plyfs_ll_fuse_daemonize

PLYFS_SDK_API int plyfs_ll_fuse_reply_err(fuse_req_t req, int err);
PLYFS_SDK_API void plyfs_ll_fuse_reply_none(fuse_req_t req);
PLYFS_SDK_API int plyfs_ll_fuse_reply_entry(fuse_req_t req, const struct fuse_entry_param *e);
PLYFS_SDK_API int plyfs_ll_fuse_reply_create(fuse_req_t req, const struct fuse_entry_param *e,
                                             const struct plyfs_fuse_file_info *fi);
PLYFS_SDK_API int plyfs_ll_fuse_reply_attr(fuse_req_t req, const struct plyfs_fuse_stat *attr,
                                           double attr_timeout);
PLYFS_SDK_API int plyfs_ll_fuse_reply_readlink(fuse_req_t req, const char *link);
PLYFS_SDK_API int plyfs_ll_fuse_reply_open(fuse_req_t req, const struct plyfs_fuse_file_info *fi);
PLYFS_SDK_API int plyfs_ll_fuse_reply_write(fuse_req_t req, size_t count);
PLYFS_SDK_API int plyfs_ll_fuse_reply_buf(fuse_req_t req, const char *buf, size_t size);
PLYFS_SDK_API int plyfs_ll_fuse_reply_iov(fuse_req_t req, const struct iovec *iov, int count);
PLYFS_SDK_API int plyfs_ll_fuse_reply_data(fuse_req_t req, struct fuse_bufvec *bufv,
                                           enum fuse_buf_copy_flags flags);
PLYFS_SDK_API int plyfs_ll_fuse_reply_statfs(fuse_req_t req, const struct plyfs_fuse_statvfs *stbuf);
PLYFS_SDK_API int plyfs_ll_fuse_reply_xattr(fuse_req_t req, size_t count);

PLYFS_SDK_API int plyfs_ll_fuse_lowlevel_notify_inval_inode(struct fuse_session *se,
                                                            fuse_ino_t ino,
                                                            plyfs_fuse_off_t off,
                                                            plyfs_fuse_off_t len);
PLYFS_SDK_API int plyfs_ll_fuse_lowlevel_notify_inval_entry(struct fuse_session *se,
                                                            fuse_ino_t parent,
                                                            const char *name,
                                                            size_t namelen);
static inline int plyfs_ll_fuse_lowlevel_notify_expire_entry(struct fuse_session *se,
                                                             fuse_ino_t parent,
                                                             const char *name,
                                                             size_t namelen) {
    return plyfs_ll_fuse_lowlevel_notify_inval_entry(se, parent, name, namelen);
}
PLYFS_SDK_API int plyfs_ll_fuse_lowlevel_notify_delete(struct fuse_session *se,
                                                       fuse_ino_t parent,
                                                       fuse_ino_t child,
                                                       const char *name,
                                                       size_t namelen);

PLYFS_SDK_API size_t plyfs_ll_fuse_add_direntry(fuse_req_t req, char *buf, size_t bufsize,
                                                const char *name,
                                                const struct plyfs_fuse_stat *stbuf,
                                                plyfs_fuse_off_t off);
PLYFS_SDK_API size_t plyfs_ll_fuse_add_direntry_plus(fuse_req_t req, char *buf, size_t bufsize,
                                                     const char *name,
                                                     const struct fuse_entry_param *e,
                                                     plyfs_fuse_off_t off);

PLYFS_SDK_API void *plyfs_ll_fuse_req_userdata(fuse_req_t req);
PLYFS_SDK_API const struct fuse_ctx *plyfs_ll_fuse_req_ctx(fuse_req_t req);

PLYFS_SDK_API int plyfs_ll_fuse_parse_cmdline(struct fuse_args *args,
                                              struct fuse_cmdline_opts *opts);
PLYFS_SDK_API void plyfs_ll_fuse_cmdline_help(void);
PLYFS_SDK_API void plyfs_ll_fuse_lowlevel_help(void);
PLYFS_SDK_API void plyfs_ll_fuse_lowlevel_version(void);
PLYFS_SDK_API const char *plyfs_ll_fuse_pkgversion(void);

PLYFS_SDK_API struct fuse_session *plyfs_ll_fuse_session_new(struct fuse_args *args,
                                                             const struct fuse_lowlevel_ops *op,
                                                             size_t op_size,
                                                             void *userdata);
PLYFS_SDK_API int plyfs_ll_fuse_session_mount(struct fuse_session *se, const char *mountpoint);
PLYFS_SDK_API int plyfs_ll_fuse_session_loop(struct fuse_session *se);
PLYFS_SDK_API int plyfs_ll_fuse_session_loop_mt(struct fuse_session *se, struct fuse_loop_config *config);
PLYFS_SDK_API void plyfs_ll_fuse_session_exit(struct fuse_session *se);
PLYFS_SDK_API int plyfs_ll_fuse_session_exited(struct fuse_session *se);
PLYFS_SDK_API void plyfs_ll_fuse_session_unmount(struct fuse_session *se);
PLYFS_SDK_API void plyfs_ll_fuse_session_destroy(struct fuse_session *se);

PLYFS_SDK_API int plyfs_ll_fuse_set_signal_handlers(struct fuse_session *se);
PLYFS_SDK_API void plyfs_ll_fuse_remove_signal_handlers(struct fuse_session *se);
PLYFS_SDK_API int plyfs_ll_fuse_daemonize(int foreground);

#ifdef __cplusplus
}
#endif

#ifdef _WIN32
#include "../plyfs_posix_win32.h"
#endif

#endif /* PLYFS_DROPIN_FUSE3_FUSE_LOWLEVEL_H */
