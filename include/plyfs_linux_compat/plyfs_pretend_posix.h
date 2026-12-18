/**
 * @file plyfs_pretend_posix.h
 * @brief Optional force-include helper (`-include plyfs_pretend_posix.h`) for
 *        compiling unmodified upstream Linux FUSE projects whose source files
 *        contain incomplete `#ifdef _WIN32` stubs (e.g. substituting `HANDLE`
 *        for `int fd` or rejecting Windows outright).
 *
 * Pre-includes PlyFS's Win32-backed POSIX & FUSE3 compatibility layers while
 * `_WIN32` is active, then undefines `_WIN32` / `WIN32` so the upstream
 * translation unit follows its standard Linux/POSIX code path cleanly.
 */

#ifndef PLYFS_LINUX_COMPAT_PRETEND_POSIX_H
#define PLYFS_LINUX_COMPAT_PRETEND_POSIX_H

#ifdef _WIN32
#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 32
#endif
#include <plyfs_posix_win32.h>
#include <pthread.h>
#include <fuse3/fuse.h>
#include <fuse3/fuse_lowlevel.h>
#undef _WIN32
#undef WIN32
#endif

#endif /* PLYFS_LINUX_COMPAT_PRETEND_POSIX_H */
