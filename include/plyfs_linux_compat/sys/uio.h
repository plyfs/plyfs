#ifndef PLYFS_LINUX_COMPAT_SYS_UIO_H
#define PLYFS_LINUX_COMPAT_SYS_UIO_H

#ifdef _WIN32

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "vfsbridge/plyfs_vfs_c.h"

#ifndef PLYFS_IOVEC_DEFINED
#define PLYFS_IOVEC_DEFINED
struct iovec {
    void  *iov_base;
    size_t iov_len;
};
#endif

#ifdef __cplusplus
extern "C" {
#endif

PLYFS_SDK_API int64_t plyfs_win_readv(int fd, const void *iov_ptr, int iovcnt);
PLYFS_SDK_API int64_t plyfs_win_writev(int fd, const void *iov_ptr, int iovcnt);
PLYFS_SDK_API int64_t plyfs_win_preadv(int fd, const void *iov_ptr, int iovcnt, int64_t offset);
PLYFS_SDK_API int64_t plyfs_win_pwritev(int fd, const void *iov_ptr, int iovcnt, int64_t offset);

static inline ssize_t readv(int fd, const struct iovec *iov, int iovcnt) {
    return (ssize_t)plyfs_win_readv(fd, iov, iovcnt);
}
static inline ssize_t writev(int fd, const struct iovec *iov, int iovcnt) {
    return (ssize_t)plyfs_win_writev(fd, iov, iovcnt);
}
static inline ssize_t preadv(int fd, const struct iovec *iov, int iovcnt, int64_t offset) {
    return (ssize_t)plyfs_win_preadv(fd, iov, iovcnt, offset);
}
static inline ssize_t pwritev(int fd, const struct iovec *iov, int iovcnt, int64_t offset) {
    return (ssize_t)plyfs_win_pwritev(fd, iov, iovcnt, offset);
}

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* PLYFS_LINUX_COMPAT_SYS_UIO_H */
