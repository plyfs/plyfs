#ifndef PLYFS_LINUX_COMPAT_SYS_SYSMACROS_H
#define PLYFS_LINUX_COMPAT_SYS_SYSMACROS_H

#include <stdint.h>

static inline unsigned int plyfs_gnu_dev_major(uint64_t dev) {
    return (unsigned int)(((dev >> 8) & 0xfffu) | ((unsigned int)(dev >> 32) & ~0xfffu));
}
static inline unsigned int plyfs_gnu_dev_minor(uint64_t dev) {
    return (unsigned int)((dev & 0xffu) | ((unsigned int)(dev >> 12) & ~0xffu));
}
static inline uint64_t plyfs_gnu_dev_makedev(unsigned int maj, unsigned int min) {
    return ((uint64_t)(min & 0xffu)) |
           (((uint64_t)(maj & 0xfffu)) << 8) |
           (((uint64_t)(min & ~0xffu)) << 12) |
           (((uint64_t)(maj & ~0xfffu)) << 32);
}

#ifndef major
#define major(dev)      plyfs_gnu_dev_major((uint64_t)(dev))
#endif
#ifndef minor
#define minor(dev)      plyfs_gnu_dev_minor((uint64_t)(dev))
#endif
#ifndef makedev
#define makedev(ma, mi) plyfs_gnu_dev_makedev((unsigned int)(ma), (unsigned int)(mi))
#endif

#endif /* PLYFS_LINUX_COMPAT_SYS_SYSMACROS_H */
