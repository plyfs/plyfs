#ifndef PLYFS_FUSE_COMPAT_H
#define PLYFS_FUSE_COMPAT_H

/**
 * @file fuse_compat.h
 * @brief Pure-MIT portable Linux FUSE2/FUSE3 callback ABI for porting Linux
 *        FUSE filesystems onto PlyFS (PosixFsOps -> Dokany / ProjFS / WinFsp / FUSE3)
 *        without requiring libfuse headers on Windows.
 *
 * Ported Linux FUSE filesystems can define `PLYFS_FUSE_USE_SHORT_NAMES` before
 * including this header to use familiar `fuse_operations`, `fuse_file_info`,
 * `fuse_fill_dir_t`, `fuse_context`, `fuse_get_context()` identifiers cleanly
 * without colliding with system `<fuse3/fuse.h>` in host builds.
 */

#ifdef __cplusplus
#include <cstddef>
#include <cstdint>
#include <ctime>
#else
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#endif

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/types.h>
#endif

// Portable POSIX mode/file-type macros for Windows MinGW/MSVC ports
#ifndef S_IFMT
#define S_IFMT   0170000u
#endif
#ifndef S_IFDIR
#define S_IFDIR  0040000u
#endif
#ifndef S_IFCHR
#define S_IFCHR  0020000u
#endif
#ifndef S_IFBLK
#define S_IFBLK  0060000u
#endif
#ifndef S_IFREG
#define S_IFREG  0100000u
#endif
#ifndef S_IFIFO
#define S_IFIFO  0010000u
#endif
#ifndef S_IFLNK
#define S_IFLNK  0120000u
#endif
#ifndef S_ISDIR
#define S_ISDIR(m)  (((m) & S_IFMT) == S_IFDIR)
#endif
#ifndef S_ISREG
#define S_ISREG(m)  (((m) & S_IFMT) == S_IFREG)
#endif
#ifndef S_ISLNK
#define S_ISLNK(m)  (((m) & S_IFMT) == S_IFLNK)
#endif

// Portable FUSE open flags (matching POSIX values where available)
#ifndef PLYFS_O_RDONLY
#define PLYFS_O_RDONLY  0
#define PLYFS_O_WRONLY  1
#define PLYFS_O_RDWR    2
#define PLYFS_O_ACCMODE 3
#define PLYFS_O_CREAT   0100
#define PLYFS_O_EXCL    0200
#define PLYFS_O_TRUNC   01000
#define PLYFS_O_APPEND  02000
#endif

// Portable POSIX utimens sentinel tv_nsec values
#ifndef PLYFS_UTIME_NOW
#define PLYFS_UTIME_NOW  ((1L << 30) - 1L)
#define PLYFS_UTIME_OMIT ((1L << 30) - 2L)
#endif

// Portable POSIX access() mode flags
#ifndef PLYFS_F_OK
#define PLYFS_F_OK 0
#define PLYFS_X_OK 1
#define PLYFS_W_OK 2
#define PLYFS_R_OK 4
#endif

// FUSE3 readdir / filler flags
#ifndef PLYFS_FUSE_FILL_DIR_PLUS
#define PLYFS_FUSE_FILL_DIR_PLUS (1u << 1)
#endif
#ifndef PLYFS_FUSE_READDIR_PLUS
#define PLYFS_FUSE_READDIR_PLUS  (1u << 0)
#endif

#ifdef __cplusplus
extern "C" {
#endif

struct plyfs_fuse_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

/**
 * 64-bit platform-independent stat structure for FUSE callbacks.
 * Avoids 32-bit st_size truncation and missing st_mtim/st_blocks on Windows CRT.
 */
struct plyfs_fuse_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    int64_t  st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    struct plyfs_fuse_timespec st_atim;
    struct plyfs_fuse_timespec st_mtim;
    struct plyfs_fuse_timespec st_ctim;
    // Legacy second-resolution convenience fields (used if corresponding st_*tim is zero)
    int64_t st_atime_sec;
    int64_t st_mtime_sec;
    int64_t st_ctime_sec;
};

struct plyfs_fuse_statvfs {
    uint64_t f_bsize;
    uint64_t f_frsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    uint64_t f_favail;
    uint64_t f_fsid;
    uint64_t f_flag;
    uint64_t f_namemax;
};

struct plyfs_fuse_file_info {
    int flags;
    unsigned int writepage : 1;
    unsigned int direct_io : 1;
    unsigned int keep_cache : 1;
    unsigned int flush : 1;
    unsigned int nonseekable : 1;
    unsigned int flock_release : 1;
    unsigned int cache_readdir : 1;
    unsigned int padding : 25;
    uint64_t fh;
    uint64_t lock_owner;
    uint32_t poll_events;
};

struct plyfs_fuse_conn_info {
    unsigned int proto_major;
    unsigned int proto_minor;
    unsigned int max_write;
    unsigned int max_read;
    unsigned int max_readahead;
    unsigned int capable;
    unsigned int want;
    unsigned int max_background;
    unsigned int congestion_threshold;
    unsigned int time_gran;
};

struct plyfs_fuse_config {
    int set_gid;
    unsigned int gid;
    int set_uid;
    unsigned int uid;
    int set_mode;
    unsigned int umask;
    double entry_timeout;
    double negative_timeout;
    double attr_timeout;
    int intr;
    int intr_signal;
    int remember;
    int hard_remove;
    int use_ino;
    int readdir_ino;
    int direct_io;
    int kernel_cache;
    int auto_cache;
    int no_rofd_flush;
    int ac_attr_timeout_set;
    double ac_attr_timeout;
    int nullpath_ok;
};

struct plyfs_fuse_context {
    uint32_t uid;
    uint32_t gid;
    uint32_t pid;
    void *private_data;
    uint32_t umask;
};

/**
 * FUSE3 readdir filler callback signature.
 * Return 0 to continue enumeration, non-zero to stop.
 */
typedef int (*plyfs_fuse_fill_dir_t)(
    void *buf,
    const char *name,
    const struct plyfs_fuse_stat *stbuf,
    int64_t off,
    unsigned int flags);

/**
 * FUSE2 readdir filler callback signature (4 arguments).
 */
typedef int (*plyfs_fuse_fill_dir_v2_t)(
    void *buf,
    const char *name,
    const struct plyfs_fuse_stat *stbuf,
    int64_t off);

/**
 * Unified FUSE3 (and optional FUSE2) operations table.
 *
 * Conventions (matching Linux libfuse):
 *   - All paths begin with '/' (root is "/").
 *   - Return 0 on success or negative `-errno` (e.g. `-ENOENT`, `-EACCES`, `-EROFS`).
 *   - `read` / `write` return bytes transferred (>= 0) or negative `-errno`.
 *   - `init` returns optional `private_data` pointer exposed via `plyfs_fuse_get_context()`.
 */
struct plyfs_fuse_operations {
    // Lifecycle
    void *(*init)(struct plyfs_fuse_conn_info *conn, struct plyfs_fuse_config *cfg);
    void (*destroy)(void *private_data);

    // Metadata (provide either FUSE3 `getattr` or FUSE2 `getattr_v2`)
    int (*getattr)(const char *path, struct plyfs_fuse_stat *stbuf, struct plyfs_fuse_file_info *fi);
    int (*getattr_v2)(const char *path, struct plyfs_fuse_stat *stbuf);

    int (*readlink)(const char *path, char *buf, size_t size);

    // Directory enumeration (provide either FUSE3 `readdir` or FUSE2 `readdir_v2`)
    int (*readdir)(const char *path, void *buf, plyfs_fuse_fill_dir_t filler,
                   int64_t offset, struct plyfs_fuse_file_info *fi, unsigned int flags);
    int (*readdir_v2)(const char *path, void *buf, plyfs_fuse_fill_dir_v2_t filler,
                      int64_t offset, struct plyfs_fuse_file_info *fi);

    // File I/O
    int (*open)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*create)(const char *path, uint32_t mode, struct plyfs_fuse_file_info *fi);
    int (*read)(const char *path, char *buf, size_t size, int64_t offset,
                struct plyfs_fuse_file_info *fi);
    int (*write)(const char *path, const char *buf, size_t size, int64_t offset,
                 struct plyfs_fuse_file_info *fi);
    int (*release)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*truncate)(const char *path, int64_t size, struct plyfs_fuse_file_info *fi);

    // Namespace mutations
    int (*mkdir)(const char *path, uint32_t mode);
    int (*unlink)(const char *path);
    int (*rmdir)(const char *path);
    int (*rename)(const char *from, const char *to, unsigned int flags);
    int (*link)(const char *from, const char *to);
    int (*symlink)(const char *from, const char *to);

    // Extended FUSE3 operations (FUSE-02: real-world & writable FUSE filesystems)
    int (*flush)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*fsync)(const char *path, int datasync, struct plyfs_fuse_file_info *fi);
    int (*opendir)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*releasedir)(const char *path, struct plyfs_fuse_file_info *fi);
    int (*chmod)(const char *path, uint32_t mode, struct plyfs_fuse_file_info *fi);
    int (*chown)(const char *path, uint32_t uid, uint32_t gid, struct plyfs_fuse_file_info *fi);
    int (*utimens)(const char *path, const struct plyfs_fuse_timespec tv[2],
                   struct plyfs_fuse_file_info *fi);
    int (*statfs)(const char *path, struct plyfs_fuse_statvfs *stbuf);
    int (*access)(const char *path, int mask);
    int (*mknod)(const char *path, uint32_t mode, uint64_t rdev);
};

#ifdef __cplusplus
} // extern "C"
#endif

// Thread-local current FUSE call context (implemented in fuse_ops_adapter.cpp)
#ifndef VFSBRIDGE_API
#  ifdef _WIN32
#    if defined(VFSBRIDGE_BUILD) || defined(PLYFS_BUILD)
#      define VFSBRIDGE_API __declspec(dllexport)
#    else
#      define VFSBRIDGE_API __declspec(dllimport)
#    endif
#  else
#    define VFSBRIDGE_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

VFSBRIDGE_API struct plyfs_fuse_context *plyfs_fuse_get_context(void);
VFSBRIDGE_API void *plyfs_fuse_get_dispatch_cookie(void);

#ifdef __cplusplus
} // extern "C"
#endif

#ifdef PLYFS_FUSE_USE_SHORT_NAMES
typedef struct plyfs_fuse_stat       fuse_stat;
typedef struct plyfs_fuse_statvfs    fuse_statvfs;
typedef struct plyfs_fuse_timespec   fuse_timespec;
typedef struct plyfs_fuse_file_info  fuse_file_info;
typedef struct plyfs_fuse_conn_info  fuse_conn_info;
typedef struct plyfs_fuse_config     fuse_config;
typedef struct plyfs_fuse_context    fuse_context;
typedef struct plyfs_fuse_operations fuse_operations;
typedef plyfs_fuse_fill_dir_t        fuse_fill_dir_t;
typedef plyfs_fuse_fill_dir_v2_t     fuse_fill_dir_v2_t;
#define fuse_get_context             plyfs_fuse_get_context
#define FUSE_FILL_DIR_PLUS           PLYFS_FUSE_FILL_DIR_PLUS
#define FUSE_READDIR_PLUS            PLYFS_FUSE_READDIR_PLUS
#endif

#endif /* PLYFS_FUSE_COMPAT_H */
