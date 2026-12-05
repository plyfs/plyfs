/**
 * @file tarfs_fuse.h
 * @brief Real pure-C99 POSIX ustar TAR FUSE3 filesystem ported onto PlyFS via
 *        `vfsbridge/fuse_compat.h` (zero Win32 headers, zero C++ code).
 */

#ifndef PLYFS_EXAMPLE_TARFS_FUSE_H
#define PLYFS_EXAMPLE_TARFS_FUSE_H

#include "vfsbridge/fuse_compat.h"

#ifdef __cplusplus
extern "C" {
#endif

struct tarfs_ctx;

/**
 * Parse an in-memory POSIX.1-1988 ustar TAR archive into an immutable index.
 * The caller may free `tar_bytes` after this call (data is copied internally).
 * Returns NULL on invalid/corrupt input or out-of-memory.
 */
struct tarfs_ctx *tarfs_create_from_buffer(const void *tar_bytes, size_t len);

/**
 * Free a `tarfs_ctx` if not already destroyed by `fuse_operations::destroy`.
 */
void tarfs_free(struct tarfs_ctx *ctx);

/**
 * Populate a `plyfs_fuse_operations` table with pure-C FUSE3 callbacks
 * (`init`, `destroy`, `getattr`, `opendir`, `readdir`, `releasedir`,
 *  `open`, `read`, `release`, `readlink`, `statfs`, `access`).
 */
void tarfs_fill_fuse_ops(struct plyfs_fuse_operations *out_ops);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_EXAMPLE_TARFS_FUSE_H */
