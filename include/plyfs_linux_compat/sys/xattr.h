#ifndef PLYFS_LINUX_COMPAT_SYS_XATTR_H
#define PLYFS_LINUX_COMPAT_SYS_XATTR_H

#ifdef _WIN32

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "vfsbridge/plyfs_vfs_c.h"

#ifndef XATTR_CREATE
#define XATTR_CREATE  0x1
#endif
#ifndef XATTR_REPLACE
#define XATTR_REPLACE 0x2
#endif

#ifdef __cplusplus
extern "C" {
#endif

PLYFS_SDK_API int64_t plyfs_win_getxattr(const char *path, const char *name, void *value, size_t size);
PLYFS_SDK_API int64_t plyfs_win_fgetxattr(int fd, const char *name, void *value, size_t size);
PLYFS_SDK_API int64_t plyfs_win_listxattr(const char *path, char *list, size_t size);
PLYFS_SDK_API int64_t plyfs_win_flistxattr(int fd, char *list, size_t size);
PLYFS_SDK_API int plyfs_win_setxattr(const char *path, const char *name, const void *value, size_t size, int flags);
PLYFS_SDK_API int plyfs_win_fsetxattr(int fd, const char *name, const void *value, size_t size, int flags);
PLYFS_SDK_API int plyfs_win_removexattr(const char *path, const char *name);
PLYFS_SDK_API int plyfs_win_fremovexattr(int fd, const char *name);

static inline ssize_t getxattr(const char *path, const char *name, void *value, size_t size) {
    return (ssize_t)plyfs_win_getxattr(path, name, value, size);
}
static inline ssize_t lgetxattr(const char *path, const char *name, void *value, size_t size) {
    return (ssize_t)plyfs_win_getxattr(path, name, value, size);
}
static inline ssize_t fgetxattr(int fd, const char *name, void *value, size_t size) {
    return (ssize_t)plyfs_win_fgetxattr(fd, name, value, size);
}
static inline ssize_t listxattr(const char *path, char *list, size_t size) {
    return (ssize_t)plyfs_win_listxattr(path, list, size);
}
static inline ssize_t llistxattr(const char *path, char *list, size_t size) {
    return (ssize_t)plyfs_win_listxattr(path, list, size);
}
static inline ssize_t flistxattr(int fd, char *list, size_t size) {
    return (ssize_t)plyfs_win_flistxattr(fd, list, size);
}
static inline int setxattr(const char *path, const char *name, const void *value, size_t size, int flags) {
    return plyfs_win_setxattr(path, name, value, size, flags);
}
static inline int lsetxattr(const char *path, const char *name, const void *value, size_t size, int flags) {
    return plyfs_win_setxattr(path, name, value, size, flags);
}
static inline int fsetxattr(int fd, const char *name, const void *value, size_t size, int flags) {
    return plyfs_win_fsetxattr(fd, name, value, size, flags);
}
static inline int removexattr(const char *path, const char *name) {
    return plyfs_win_removexattr(path, name);
}
static inline int lremovexattr(const char *path, const char *name) {
    return plyfs_win_removexattr(path, name);
}
static inline int fremovexattr(int fd, const char *name) {
    return plyfs_win_fremovexattr(fd, name);
}

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* PLYFS_LINUX_COMPAT_SYS_XATTR_H */
