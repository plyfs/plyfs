#ifndef PLYFS_LINUX_COMPAT_SYS_IOCTL_H
#define PLYFS_LINUX_COMPAT_SYS_IOCTL_H

#ifdef _WIN32

#include "vfsbridge/plyfs_vfs_c.h"

#ifdef __cplusplus
extern "C" {
#endif

PLYFS_SDK_API int plyfs_win_ioctl(int fd, unsigned long request, ...);
#ifndef ioctl
#define ioctl(...) plyfs_win_ioctl(__VA_ARGS__)
#endif

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* PLYFS_LINUX_COMPAT_SYS_IOCTL_H */
