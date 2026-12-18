#ifndef PLYFS_LINUX_COMPAT_SYS_MMAN_H
#define PLYFS_LINUX_COMPAT_SYS_MMAN_H

#ifdef _WIN32

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "vfsbridge/plyfs_vfs_c.h"

#define PROT_NONE  0x0
#define PROT_READ  0x1
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4

#define MAP_SHARED    0x01
#define MAP_PRIVATE   0x02
#define MAP_FIXED     0x10
#define MAP_ANONYMOUS 0x20
#define MAP_ANON      MAP_ANONYMOUS
#define MAP_FAILED    ((void *)-1)

#define MS_ASYNC      1
#define MS_INVALIDATE 2
#define MS_SYNC       4

#ifdef __cplusplus
extern "C" {
#endif

PLYFS_SDK_API void *plyfs_win_mmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset);
PLYFS_SDK_API int plyfs_win_munmap(void *addr, size_t length);
PLYFS_SDK_API int plyfs_win_mprotect(void *addr, size_t len, int prot);
PLYFS_SDK_API int plyfs_win_msync(void *addr, size_t length, int flags);

static inline void *mmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset) {
    return plyfs_win_mmap(addr, length, prot, flags, fd, offset);
}
static inline int munmap(void *addr, size_t length) {
    return plyfs_win_munmap(addr, length);
}
static inline int mprotect(void *addr, size_t len, int prot) {
    return plyfs_win_mprotect(addr, len, prot);
}
static inline int msync(void *addr, size_t length, int flags) {
    return plyfs_win_msync(addr, length, flags);
}

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* PLYFS_LINUX_COMPAT_SYS_MMAN_H */
