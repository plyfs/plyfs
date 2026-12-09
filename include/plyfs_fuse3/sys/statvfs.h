/**
 * @file sys/statvfs.h
 * @brief Pure-MIT POSIX `<sys/statvfs.h>` shim for Windows MinGW/MSVC builds.
 *        Forwards transparently to the host `<sys/statvfs.h>` on Linux/macOS.
 */

#ifndef PLYFS_DROPIN_SYS_STATVFS_H
#define PLYFS_DROPIN_SYS_STATVFS_H

#ifndef _WIN32
#  include_next <sys/statvfs.h>
#else
#  include "vfsbridge/plyfs_vfs_c.h"
#  include "../plyfs_posix_win32.h"
#endif

#endif /* PLYFS_DROPIN_SYS_STATVFS_H */
