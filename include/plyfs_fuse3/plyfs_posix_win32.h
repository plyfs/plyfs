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
#include <signal.h>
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

/* POSIX *at(), O_*, RENAME_*, fcntl() constants (missing on MinGW/MSVC) */
#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef AT_REMOVEDIR
#define AT_REMOVEDIR 0x200
#endif
#ifndef AT_SYMLINK_FOLLOW
#define AT_SYMLINK_FOLLOW 0x400
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK  0x000800
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0x010000
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW  0x020000
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC   0x080000
#endif
#ifndef O_PATH
#define O_PATH      0x200000
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1u << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE  (1u << 1)
#endif
#ifndef RENAME_WHITEOUT
#define RENAME_WHITEOUT  (1u << 2)
#endif
#ifndef F_DUPFD
#define F_DUPFD         0
#define F_GETFD         1
#define F_SETFD         2
#define F_GETFL         3
#define F_SETFL         4
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC      1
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
    int64_t  d_off;
    unsigned char d_type;
    char d_name[260];
};

/* Core Win32-backed POSIX implementations exported by plyfs-sdk.dll */
PLYFS_SDK_API int plyfs_win_stat(const char *path, struct plyfs_fuse_stat *st);
PLYFS_SDK_API int plyfs_win_lstat(const char *path, struct plyfs_fuse_stat *st);
PLYFS_SDK_API int plyfs_win_fstat(int fd, struct plyfs_fuse_stat *st);
PLYFS_SDK_API int plyfs_win_statvfs(const char *path, struct plyfs_fuse_statvfs *st);

PLYFS_SDK_API plyfs_win_DIR *plyfs_win_opendir(const char *path);
PLYFS_SDK_API plyfs_win_DIR *plyfs_win_fdopendir(int fd);
PLYFS_SDK_API int plyfs_win_dirfd(plyfs_win_DIR *dirp);
PLYFS_SDK_API struct plyfs_win_dirent *plyfs_win_readdir(plyfs_win_DIR *dirp);
PLYFS_SDK_API int plyfs_win_closedir(plyfs_win_DIR *dirp);
PLYFS_SDK_API long plyfs_win_telldir(plyfs_win_DIR *dirp);
PLYFS_SDK_API void plyfs_win_seekdir(plyfs_win_DIR *dirp, long loc);
PLYFS_SDK_API void plyfs_win_rewinddir(plyfs_win_DIR *dirp);

PLYFS_SDK_API int plyfs_win_open(const char *path, int flags, ...);
PLYFS_SDK_API int plyfs_win_close(int fd);
PLYFS_SDK_API int plyfs_win_dup(int oldfd);
PLYFS_SDK_API int plyfs_win_dup2(int oldfd, int newfd);
PLYFS_SDK_API int plyfs_win_fcntl(int fd, int cmd, ...);
PLYFS_SDK_API int plyfs_win_fchdir(int fd);
PLYFS_SDK_API int plyfs_win_fstatvfs(int fd, struct plyfs_fuse_statvfs *st);
PLYFS_SDK_API int plyfs_win_posix_fallocate(int fd, int64_t offset, int64_t len);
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
PLYFS_SDK_API int plyfs_win_renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags);
PLYFS_SDK_API int plyfs_win_linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags);
PLYFS_SDK_API int64_t plyfs_win_readlinkat(int dirfd, const char *path, char *buf, size_t bufsiz);
PLYFS_SDK_API int plyfs_win_fchmodat(int dirfd, const char *path, uint32_t mode, int flags);
PLYFS_SDK_API int plyfs_win_fchownat(int dirfd, const char *path, uint32_t uid, uint32_t gid, int flags);
PLYFS_SDK_API int plyfs_win_utimensat(int dirfd, const char *path, const struct plyfs_fuse_timespec times[2], int flags);
static inline int plyfs_win_futimens(int fd, const struct plyfs_fuse_timespec times[2]) {
    return plyfs_win_utimensat(fd, "", times, AT_EMPTY_PATH);
}

/* Extended Linux compat exports (consumed by include/plyfs_linux_compat/) */
PLYFS_SDK_API int64_t plyfs_win_getxattr(const char *path, const char *name, void *value, size_t size);
PLYFS_SDK_API int64_t plyfs_win_fgetxattr(int fd, const char *name, void *value, size_t size);
PLYFS_SDK_API int64_t plyfs_win_listxattr(const char *path, char *list, size_t size);
PLYFS_SDK_API int64_t plyfs_win_flistxattr(int fd, char *list, size_t size);
PLYFS_SDK_API int plyfs_win_setxattr(const char *path, const char *name, const void *value, size_t size, int flags);
PLYFS_SDK_API int plyfs_win_fsetxattr(int fd, const char *name, const void *value, size_t size, int flags);
PLYFS_SDK_API int plyfs_win_removexattr(const char *path, const char *name);
PLYFS_SDK_API int plyfs_win_fremovexattr(int fd, const char *name);
PLYFS_SDK_API void *plyfs_win_mmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset);
PLYFS_SDK_API int plyfs_win_munmap(void *addr, size_t length);
PLYFS_SDK_API int plyfs_win_mprotect(void *addr, size_t len, int prot);
PLYFS_SDK_API int plyfs_win_msync(void *addr, size_t length, int flags);
PLYFS_SDK_API int64_t plyfs_win_readv(int fd, const void *iov_ptr, int iovcnt);
PLYFS_SDK_API int64_t plyfs_win_writev(int fd, const void *iov_ptr, int iovcnt);
PLYFS_SDK_API int64_t plyfs_win_preadv(int fd, const void *iov_ptr, int iovcnt, int64_t offset);
PLYFS_SDK_API int64_t plyfs_win_pwritev(int fd, const void *iov_ptr, int iovcnt, int64_t offset);
PLYFS_SDK_API int plyfs_win_ioctl(int fd, unsigned long request, ...);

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

/* Minimal POSIX signal constants & safe signal()/sigaction() shims on Windows.
 * Note: Windows CRT signal() triggers an invalid-parameter crash on POSIX-only
 * signal numbers such as SIGPIPE, so plyfs_win_signal() safely ignores them. */
#ifndef SIGHUP
#define SIGHUP  1
#endif
#ifndef SIGQUIT
#define SIGQUIT 3
#endif
#ifndef SIGUSR1
#define SIGUSR1 10
#endif
#ifndef SIGUSR2
#define SIGUSR2 12
#endif
#ifndef SIGPIPE
#define SIGPIPE 13
#endif
#ifndef SIGALRM
#define SIGALRM 14
#endif
#ifndef SIGCHLD
#define SIGCHLD 17
#endif
#ifndef SA_NOCLDSTOP
#define SA_NOCLDSTOP 0x00000001u
#endif
#ifndef SA_RESTART
#define SA_RESTART   0x10000000u
#endif
#ifndef SA_NODEFER
#define SA_NODEFER   0x40000000u
#endif
#ifndef SA_RESETHAND
#define SA_RESETHAND 0x80000000u
#endif

#ifndef PLYFS_WIN_SIGACTION_DEFINED
#define PLYFS_WIN_SIGACTION_DEFINED
typedef uint64_t plyfs_win_sigset_t;
#ifndef sigset_t
#define sigset_t plyfs_win_sigset_t
#endif
typedef void (*plyfs_win_sighandler_t)(int);
struct plyfs_win_sigaction {
    plyfs_win_sighandler_t sa_handler;
    plyfs_win_sigset_t sa_mask;
    int sa_flags;
};
static inline int plyfs_win_is_crt_signal(int sig) {
    return sig == SIGINT || sig == SIGILL || sig == SIGFPE ||
           sig == SIGSEGV || sig == SIGTERM || sig == SIGABRT;
}
static inline plyfs_win_sighandler_t plyfs_win_signal(int sig, plyfs_win_sighandler_t handler) {
    if (!plyfs_win_is_crt_signal(sig)) {
        return SIG_DFL;
    }
    return signal(sig, handler);
}
static inline int plyfs_win_sigemptyset(plyfs_win_sigset_t *set) {
    if (!set) { errno = EINVAL; return -1; }
    *set = 0u;
    return 0;
}
static inline int plyfs_win_sigfillset(plyfs_win_sigset_t *set) {
    if (!set) { errno = EINVAL; return -1; }
    *set = ~(plyfs_win_sigset_t)0u;
    return 0;
}
static inline int plyfs_win_sigaddset(plyfs_win_sigset_t *set, int signum) {
    if (!set || signum <= 0 || signum >= 64) { errno = EINVAL; return -1; }
    *set |= (UINT64_C(1) << (unsigned)(signum - 1));
    return 0;
}
static inline int plyfs_win_sigdelset(plyfs_win_sigset_t *set, int signum) {
    if (!set || signum <= 0 || signum >= 64) { errno = EINVAL; return -1; }
    *set &= ~(UINT64_C(1) << (unsigned)(signum - 1));
    return 0;
}
static inline int plyfs_win_sigismember(const plyfs_win_sigset_t *set, int signum) {
    if (!set || signum <= 0 || signum >= 64) { errno = EINVAL; return -1; }
    return ((*set & (UINT64_C(1) << (unsigned)(signum - 1))) != 0u) ? 1 : 0;
}
static inline int plyfs_win_sigaction_fn(int signum,
                                         const struct plyfs_win_sigaction *act,
                                         struct plyfs_win_sigaction *oldact) {
    plyfs_win_sighandler_t prev = SIG_DFL;
    if (oldact) {
        oldact->sa_handler = SIG_DFL;
        oldact->sa_mask = 0u;
        oldact->sa_flags = 0;
    }
    if (act && plyfs_win_is_crt_signal(signum)) {
        prev = signal(signum, act->sa_handler);
        if (oldact && prev != SIG_ERR) oldact->sa_handler = prev;
    }
    return 0;
}
#endif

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
#  define dup(f)            plyfs_win_dup((f))
#  define dup2(a, b)        plyfs_win_dup2((a), (b))
#  define fcntl(...)        plyfs_win_fcntl(__VA_ARGS__)
#  define lseek(f, o, w)    plyfs_win_lseek((f), (o), (w))
#  define truncate(p, l)    plyfs_win_truncate((p), (l))
#  define ftruncate(f, l)   plyfs_win_ftruncate((f), (l))
#  define mkdir(p, m)       plyfs_win_mkdir((p), (m))
#  define rmdir(p)          plyfs_win_rmdir((p))
#  define unlink(p)         plyfs_win_unlink((p))
#  define rename(a, b)      plyfs_win_rename((a), (b))
#  define access(p, m)      plyfs_win_access((p), (m))
#  define chmod(p, m)       plyfs_win_chmod((p), (m))
#  define openat(...)       plyfs_win_openat(__VA_ARGS__)
#  define signal(s, h)      plyfs_win_signal((s), (h))
#  define sigemptyset(s)    plyfs_win_sigemptyset((s))
#  define sigfillset(s)     plyfs_win_sigfillset((s))
#  define sigaddset(s, n)   plyfs_win_sigaddset((s), (n))
#  define sigdelset(s, n)   plyfs_win_sigdelset((s), (n))
#  define sigismember(s, n) plyfs_win_sigismember((s), (n))
#  ifndef sigaction
#    define sigaction       plyfs_win_sigaction
#  endif

/* Real inline functions for POSIX APIs absent from MinGW CRT so both direct
 * calls AND function-pointer probes like `(void)pread;` in Autotools/Meson work! */
static inline int lstat(const char *p, struct plyfs_fuse_stat *s) { return plyfs_win_lstat(p, s); }
static inline plyfs_win_DIR *fdopendir(int f) { return plyfs_win_fdopendir(f); }
static inline int dirfd(plyfs_win_DIR *d) { return plyfs_win_dirfd(d); }
static inline ssize_t pread(int f, void *b, size_t c, int64_t o) { return (ssize_t)plyfs_win_pread(f, b, c, o); }
static inline ssize_t pwrite(int f, const void *b, size_t c, int64_t o) { return (ssize_t)plyfs_win_pwrite(f, b, c, o); }
static inline int fsync(int f) { return plyfs_win_fsync(f); }
static inline int fdatasync(int f) { return plyfs_win_fdatasync(f); }
static inline int fchdir(int f) { return plyfs_win_fchdir(f); }
static inline int fstatvfs(int f, struct plyfs_fuse_statvfs *s) { return plyfs_win_fstatvfs(f, s); }
static inline int posix_fallocate(int f, int64_t o, int64_t l) { return plyfs_win_posix_fallocate(f, o, l); }
static inline int fchmod(int f, uint32_t m) { return plyfs_win_fchmod(f, m); }
static inline int chown(const char *p, uint32_t u, uint32_t g) { return plyfs_win_chown(p, u, g); }
static inline int fchown(int f, uint32_t u, uint32_t g) { return plyfs_win_fchown(f, u, g); }
static inline int lchown(const char *p, uint32_t u, uint32_t g) { return plyfs_win_lchown(p, u, g); }
static inline int link(const char *a, const char *b) { return plyfs_win_link(a, b); }
static inline int symlink(const char *a, const char *b) { return plyfs_win_symlink(a, b); }
static inline ssize_t readlink(const char *p, char *b, size_t s) { return (ssize_t)plyfs_win_readlink(p, b, s); }
static inline int mknod(const char *p, uint32_t m, uint64_t d) { return plyfs_win_mknod(p, m, d); }
static inline int mkfifo(const char *p, uint32_t m) { return plyfs_win_mkfifo(p, m); }
static inline int flock(int f, int op) { return plyfs_win_flock(f, op); }
static inline int mkdirat(int d, const char *p, uint32_t m) { return plyfs_win_mkdirat(d, p, m); }
static inline int symlinkat(const char *t, int d, const char *l) { return plyfs_win_symlinkat(t, d, l); }
static inline int mkfifoat(int d, const char *p, uint32_t m) { return plyfs_win_mkfifoat(d, p, m); }
static inline int mknodat(int d, const char *p, uint32_t m, uint64_t r) { return plyfs_win_mknodat(d, p, m, r); }
static inline int fstatat(int d, const char *p, struct plyfs_fuse_stat *s, int f) { return plyfs_win_fstatat(d, p, s, f); }
static inline int unlinkat(int d, const char *p, int f) { return plyfs_win_unlinkat(d, p, f); }
static inline int renameat(int od, const char *op, int nd, const char *np) { return plyfs_win_renameat(od, op, nd, np); }
static inline int renameat2(int od, const char *op, int nd, const char *np, unsigned int fl) { return plyfs_win_renameat2(od, op, nd, np, fl); }
static inline int linkat(int od, const char *op, int nd, const char *np, int fl) { return plyfs_win_linkat(od, op, nd, np, fl); }
static inline ssize_t readlinkat(int d, const char *p, char *b, size_t s) { return (ssize_t)plyfs_win_readlinkat(d, p, b, s); }
static inline int fchmodat(int d, const char *p, uint32_t m, int fl) { return plyfs_win_fchmodat(d, p, m, fl); }
static inline int fchownat(int d, const char *p, uint32_t u, uint32_t g, int fl) { return plyfs_win_fchownat(d, p, u, g, fl); }
static inline int utimensat(int d, const char *p, const struct plyfs_fuse_timespec t[2], int f) { return plyfs_win_utimensat(d, p, t, f); }
static inline int futimens(int f, const struct plyfs_fuse_timespec t[2]) { return plyfs_win_futimens(f, t); }
static inline int kill(int pid, int sig) {
    if (pid == 0 || pid == _getpid()) {
        return plyfs_win_is_crt_signal(sig) ? raise(sig) : 0;
    }
    errno = ENOSYS;
    return -1;
}
static inline unsigned int alarm(unsigned int seconds) { (void)seconds; return 0u; }
static inline int fork(void) { errno = ENOSYS; return -1; }

static inline int plyfs_win_sigaction(int signum,
                                      const struct plyfs_win_sigaction *act,
                                      struct plyfs_win_sigaction *oldact) {
    return plyfs_win_sigaction_fn(signum, act, oldact);
}
#endif /* PLYFS_FUSE_KEEP_HOST_STAT */

#ifdef __cplusplus
}
#endif

#endif /* defined(_WIN32) && !defined(PLYFS_FUSE_NO_POSIX_SHIM) */
#endif /* PLYFS_DROPIN_POSIX_WIN32_H */
