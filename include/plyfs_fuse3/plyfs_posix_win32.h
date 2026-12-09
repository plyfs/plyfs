/**
 * @file plyfs_posix_win32.h
 * @brief Pure-MIT Windows POSIX compatibility shim for Drop-in FUSE3 programs.
 *
 * Active ONLY under `#ifdef _WIN32` (unless `PLYFS_FUSE_NO_POSIX_SHIM` is defined).
 * Provides UTF-8-native, 64-bit Win32 implementations of POSIX filesystem APIs
 * commonly used by Linux FUSE filesystems:
 *   - `lstat`, `fstat`, `statvfs` (compatible with 64-bit `struct plyfs_fuse_stat`)
 *   - `DIR` / `struct dirent` with `d_ino` & `d_type` (`opendir`/`readdir`/`closedir`/`telldir`/`seekdir`)
 *   - Atomic positional 64-bit `pread` / `pwrite` (Win32 `OVERLAPPED`)
 *   - 2-argument `mkdir(path, mode)`, `rmdir`, `unlink`, atomic `rename`
 *   - `open` (auto `O_BINARY` + UTF-8 + optional `PLYFS_POSIX_ROOT` path rebasing)
 *   - `fsync`, `fdatasync`, `truncate`, `ftruncate`, `lseek` (64-bit)
 *   - `chmod`, `fchmod`, `chown`, `fchown`, `lchown`, `access`
 *   - `link`, `symlink`, `readlink`, `mknod`, `mkfifo`, `flock`
 */

#ifndef PLYFS_DROPIN_POSIX_WIN32_H
#define PLYFS_DROPIN_POSIX_WIN32_H

#if defined(_WIN32) && !defined(PLYFS_FUSE_NO_POSIX_SHIM)

/* Pull in host MinGW/CRT headers BEFORE macro redirection so host declarations
 * never get rewritten by our POSIX macros. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "vfsbridge/plyfs_vfs_c.h"

#ifdef __cplusplus
extern "C" {
#endif

/* POSIX dirent d_type constants (missing on MinGW/MSVC) */
#ifndef DT_UNKNOWN
#define DT_UNKNOWN 0
#define DT_FIFO    1
#define DT_CHR     2
#define DT_DIR     4
#define DT_BLK     6
#define DT_REG     8
#define DT_LNK     10
#define DT_SOCK    12
#endif

/* POSIX flock() operation flags (missing on MinGW/MSVC) */
#ifndef LOCK_SH
#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8
#endif

/* POSIX *at() constants (missing on MinGW/MSVC) */
#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef AT_REMOVEDIR
#define AT_REMOVEDIR 0x200
#endif

/* Ensure S_ISLNK / S_ISFIFO / S_ISSOCK / S_ISCHR / S_ISBLK exist */
#ifndef S_IFLNK
#define S_IFLNK 0120000
#endif
#ifndef S_IFSOCK
#define S_IFSOCK 0140000
#endif
#ifndef S_ISLNK
#define S_ISLNK(m) (((m) & S_IFMT) == S_IFLNK)
#endif
#ifndef S_ISFIFO
#define S_ISFIFO(m) (((m) & S_IFMT) == S_IFIFO)
#endif
#ifndef S_ISSOCK
#define S_ISSOCK(m) (((m) & S_IFMT) == S_IFSOCK)
#endif
#ifndef S_ISCHR
#define S_ISCHR(m) (((m) & S_IFMT) == S_IFCHR)
#endif
#ifndef S_ISBLK
#define S_ISBLK(m) (((m) & S_IFMT) == S_IFBLK)
#endif

typedef struct plyfs_win_DIR plyfs_win_DIR;

struct plyfs_win_dirent {
    uint64_t d_ino;
    unsigned char d_type;
    char d_name[260];
};

/* Core Win32-backed POSIX implementations exported by plyfs-sdk.dll */
PLYFS_SDK_API int plyfs_win_stat(const char *path, struct plyfs_fuse_stat *st);
PLYFS_SDK_API int plyfs_win_lstat(const char *path, struct plyfs_fuse_stat *st);
PLYFS_SDK_API int plyfs_win_fstat(int fd, struct plyfs_fuse_stat *st);
PLYFS_SDK_API int plyfs_win_statvfs(const char *path, struct plyfs_fuse_statvfs *st);

PLYFS_SDK_API plyfs_win_DIR *plyfs_win_opendir(const char *path);
PLYFS_SDK_API struct plyfs_win_dirent *plyfs_win_readdir(plyfs_win_DIR *dirp);
PLYFS_SDK_API int plyfs_win_closedir(plyfs_win_DIR *dirp);
PLYFS_SDK_API long plyfs_win_telldir(plyfs_win_DIR *dirp);
PLYFS_SDK_API void plyfs_win_seekdir(plyfs_win_DIR *dirp, long loc);
PLYFS_SDK_API void plyfs_win_rewinddir(plyfs_win_DIR *dirp);

PLYFS_SDK_API int plyfs_win_open(const char *path, int flags, ...);
PLYFS_SDK_API int64_t plyfs_win_pread(int fd, void *buf, size_t count, int64_t offset);
PLYFS_SDK_API int64_t plyfs_win_pwrite(int fd, const void *buf, size_t count, int64_t offset);
PLYFS_SDK_API int64_t plyfs_win_lseek(int fd, int64_t offset, int whence);
PLYFS_SDK_API int plyfs_win_fsync(int fd);
PLYFS_SDK_API int plyfs_win_fdatasync(int fd);
PLYFS_SDK_API int plyfs_win_truncate(const char *path, int64_t length);
PLYFS_SDK_API int plyfs_win_ftruncate(int fd, int64_t length);

PLYFS_SDK_API int plyfs_win_mkdir(const char *path, uint32_t mode);
PLYFS_SDK_API int plyfs_win_rmdir(const char *path);
PLYFS_SDK_API int plyfs_win_unlink(const char *path);
PLYFS_SDK_API int plyfs_win_rename(const char *oldpath, const char *newpath);
PLYFS_SDK_API int plyfs_win_access(const char *path, int mode);

PLYFS_SDK_API int plyfs_win_chmod(const char *path, uint32_t mode);
PLYFS_SDK_API int plyfs_win_fchmod(int fd, uint32_t mode);
PLYFS_SDK_API int plyfs_win_chown(const char *path, uint32_t uid, uint32_t gid);
PLYFS_SDK_API int plyfs_win_fchown(int fd, uint32_t uid, uint32_t gid);
PLYFS_SDK_API int plyfs_win_lchown(const char *path, uint32_t uid, uint32_t gid);

PLYFS_SDK_API int plyfs_win_link(const char *oldpath, const char *newpath);
PLYFS_SDK_API int plyfs_win_symlink(const char *target, const char *linkpath);
PLYFS_SDK_API int64_t plyfs_win_readlink(const char *path, char *buf, size_t bufsiz);
PLYFS_SDK_API int plyfs_win_mknod(const char *path, uint32_t mode, uint64_t dev);
PLYFS_SDK_API int plyfs_win_mkfifo(const char *path, uint32_t mode);
PLYFS_SDK_API int plyfs_win_flock(int fd, int operation);

/* POSIX *at() syscall family (AT_FDCWD and open-dirfd relative paths) */
PLYFS_SDK_API int plyfs_win_openat(int dirfd, const char *path, int flags, ...);
PLYFS_SDK_API int plyfs_win_mkdirat(int dirfd, const char *path, uint32_t mode);
PLYFS_SDK_API int plyfs_win_symlinkat(const char *target, int newdirfd, const char *linkpath);
PLYFS_SDK_API int plyfs_win_mkfifoat(int dirfd, const char *path, uint32_t mode);
PLYFS_SDK_API int plyfs_win_mknodat(int dirfd, const char *path, uint32_t mode, uint64_t dev);
PLYFS_SDK_API int plyfs_win_fstatat(int dirfd, const char *path, struct plyfs_fuse_stat *st, int flags);
PLYFS_SDK_API int plyfs_win_unlinkat(int dirfd, const char *path, int flags);
PLYFS_SDK_API int plyfs_win_renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath);
PLYFS_SDK_API int plyfs_win_utimensat(int dirfd, const char *path, const struct plyfs_fuse_timespec times[2], int flags);

/* Both C and C++ allow `struct plyfs_fuse_stat` / `struct plyfs_fuse_statvfs`
 * (elaborated type specifiers) to coexist with the inline functions
 * `plyfs_fuse_stat(path, st)` / `plyfs_fuse_statvfs(path, st)` alongside
 * `#define stat plyfs_fuse_stat` and `#define statvfs plyfs_fuse_statvfs`. */
static inline int plyfs_fuse_stat(const char *path, struct plyfs_fuse_stat *st) {
    return plyfs_win_stat(path, st);
}
static inline int plyfs_fuse_statvfs(const char *path, struct plyfs_fuse_statvfs *st) {
    return plyfs_win_statvfs(path, st);
}

/* Minimal owner-ID helpers commonly used inside FUSE getattr() callbacks. */
#ifndef PLYFS_WIN_UID_HELPERS_DEFINED
#define PLYFS_WIN_UID_HELPERS_DEFINED
static inline uint32_t plyfs_win_getuid(void)  { return 0u; }
static inline uint32_t plyfs_win_geteuid(void) { return 0u; }
static inline uint32_t plyfs_win_getgid(void)  { return 0u; }
static inline uint32_t plyfs_win_getegid(void) { return 0u; }
#  ifndef getuid
#    define getuid()  plyfs_win_getuid()
#  endif
#  ifndef geteuid
#    define geteuid() plyfs_win_geteuid()
#  endif
#  ifndef getgid
#    define getgid()  plyfs_win_getgid()
#  endif
#  ifndef getegid
#    define getegid() plyfs_win_getegid()
#  endif
#endif

/* Transparent drop-in POSIX symbol redirections.
 * Function-like macros ensure struct member names (e.g. `.open`, `.mkdir`, `.readdir`,
 * `.rename`, `.unlink`, `.fsync`, `.flock`, `.lseek`, `.mknod`) are NEVER rewritten! */
#ifndef PLYFS_FUSE_KEEP_HOST_STAT
#  ifdef lstat
#    undef lstat
#  endif
#  define lstat(p, s)       plyfs_win_lstat((p), (s))
#  ifdef fstat
#    undef fstat
#  endif
#  define fstat(fd, s)      plyfs_win_fstat((fd), (s))

#  ifdef DIR
#    undef DIR
#  endif
#  define DIR               plyfs_win_DIR
#  ifdef dirent
#    undef dirent
#  endif
#  define dirent            plyfs_win_dirent
#  define opendir(p)        plyfs_win_opendir((p))
#  define readdir(d)        plyfs_win_readdir((d))
#  define closedir(d)       plyfs_win_closedir((d))
#  define telldir(d)        plyfs_win_telldir((d))
#  define seekdir(d, l)     plyfs_win_seekdir((d), (l))
#  define rewinddir(d)      plyfs_win_rewinddir((d))

#  define open(...)         plyfs_win_open(__VA_ARGS__)
#  define pread(f, b, c, o) plyfs_win_pread((f), (b), (c), (o))
#  define pwrite(f, b, c, o) plyfs_win_pwrite((f), (b), (c), (o))
#  define lseek(f, o, w)    plyfs_win_lseek((f), (o), (w))
#  define fsync(f)          plyfs_win_fsync((f))
#  define fdatasync(f)      plyfs_win_fdatasync((f))
#  define truncate(p, l)    plyfs_win_truncate((p), (l))
#  define ftruncate(f, l)   plyfs_win_ftruncate((f), (l))
#  define mkdir(p, m)       plyfs_win_mkdir((p), (m))
#  define rmdir(p)          plyfs_win_rmdir((p))
#  define unlink(p)         plyfs_win_unlink((p))
#  define rename(a, b)      plyfs_win_rename((a), (b))
#  define access(p, m)      plyfs_win_access((p), (m))
#  define chmod(p, m)       plyfs_win_chmod((p), (m))
#  define fchmod(f, m)      plyfs_win_fchmod((f), (m))
#  define chown(p, u, g)    plyfs_win_chown((p), (u), (g))
#  define fchown(f, u, g)   plyfs_win_fchown((f), (u), (g))
#  define lchown(p, u, g)   plyfs_win_lchown((p), (u), (g))
#  define link(a, b)        plyfs_win_link((a), (b))
#  define symlink(a, b)     plyfs_win_symlink((a), (b))
#  define readlink(p, b, s) plyfs_win_readlink((p), (b), (s))
#  define mknod(p, m, d)         plyfs_win_mknod((p), (m), (d))
#  define mkfifo(p, m)           plyfs_win_mkfifo((p), (m))
#  define flock(f, op)           plyfs_win_flock((f), (op))
#  define openat(...)            plyfs_win_openat(__VA_ARGS__)
#  define mkdirat(d, p, m)       plyfs_win_mkdirat((d), (p), (m))
#  define symlinkat(t, d, l)     plyfs_win_symlinkat((t), (d), (l))
#  define mkfifoat(d, p, m)      plyfs_win_mkfifoat((d), (p), (m))
#  define mknodat(d, p, m, r)    plyfs_win_mknodat((d), (p), (m), (r))
#  define fstatat(d, p, s, f)    plyfs_win_fstatat((d), (p), (s), (f))
#  define unlinkat(d, p, f)      plyfs_win_unlinkat((d), (p), (f))
#  define renameat(od, op, nd, np) plyfs_win_renameat((od), (op), (nd), (np))
#  define utimensat(d, p, t, f)  plyfs_win_utimensat((d), (p), (t), (f))
#endif /* PLYFS_FUSE_KEEP_HOST_STAT */

#ifdef __cplusplus
}
#endif

#endif /* defined(_WIN32) && !defined(PLYFS_FUSE_NO_POSIX_SHIM) */
#endif /* PLYFS_DROPIN_POSIX_WIN32_H */
