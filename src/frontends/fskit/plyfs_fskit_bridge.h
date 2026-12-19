/**
 * @file plyfs_fskit_bridge.h
 *
 * Pure-C11 inode-addressed VFS bridge for Apple FSKit (macOS 15.4+ kext-less
 * FSUnaryFileSystem / FSVolume extensions) and other inode-keyed consumers.
 *
 * Design invariants:
 *   - Built directly over plyfs_vfs_c.h (zero GPL dependencies, pure MIT).
 *   - Root directory is pinned to PLYFS_FSKIT_ROOT_ID (2), matching Apple FSKit's
 *     FSItem.Identifier.rootDirectory.
 *   - Thread-safe refcounted InodeTable maps canonical UTF-8 paths <-> uint64_t IDs;
 *     plyfs_fskit_reclaim() evicts cold entries to stay within fskitd jetsam limits.
 *   - M3 writable COW overlay: plyfs_fskit_open_cow() attaches an upper directory
 *     with OCI/OverlayFS whiteouts (.wh.<name>, .wh..wh..opq) and copy-up while
 *     keeping the lower image strictly read-only.
 */

#ifndef PLYFS_FSKIT_BRIDGE_H
#define PLYFS_FSKIT_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#include "vfsbridge/plyfs_vfs_c.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PLYFS_FSKIT_BRIDGE_ABI_VERSION 2u
#define PLYFS_FSKIT_ROOT_ID            UINT64_C(2)

typedef struct plyfs_fskit_volume_t plyfs_fskit_volume_t;

typedef struct plyfs_fskit_item_attr_t {
    uint64_t item_id;
    uint64_t parent_id;
    uint64_t size;
    uint64_t blocks;
    int64_t atime_ns;
    int64_t mtime_ns;
    int64_t ctime_ns;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t is_dir;
    uint32_t is_symlink;
} plyfs_fskit_item_attr_t;

typedef struct plyfs_fskit_dir_entry_t {
    const char *name;
    uint64_t item_id;
    uint64_t next_cookie; /* 1-based cookie for pagination */
    uint64_t size;
    uint32_t mode;
    uint32_t is_dir;
    uint32_t is_symlink;
    int64_t atime_ns;
    int64_t mtime_ns;
    int64_t ctime_ns;
} plyfs_fskit_dir_entry_t;

/**
 * Callback invoked for each enumerated directory entry.
 * Return 0 to continue, non-zero to stop pagination early (e.g. packer full).
 */
typedef int (*plyfs_fskit_readdir_cb)(
    const plyfs_fskit_dir_entry_t *entry,
    void *user_data);

PLYFS_SDK_API uint32_t plyfs_fskit_bridge_abi_version(void);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_probe(
    const char *source_utf8,
    char *format_buf,
    size_t format_buf_size);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_open(
    const char *source_utf8,
    const char *format_hint,
    plyfs_fskit_volume_t **out_vol);

/**
 * Open a volume with an optional writable COW upper directory.
 * When upper_dir_utf8 is NULL or empty, behaves identically to plyfs_fskit_open().
 */
PLYFS_SDK_API plyfs_error_t plyfs_fskit_open_cow(
    const char *source_utf8,
    const char *format_hint,
    const char *upper_dir_utf8,
    plyfs_fskit_volume_t **out_vol);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_close(plyfs_fskit_volume_t *vol);

PLYFS_SDK_API const char *plyfs_fskit_detected_format(
    const plyfs_fskit_volume_t *vol);

PLYFS_SDK_API int plyfs_fskit_is_writable(const plyfs_fskit_volume_t *vol);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_getattr(
    plyfs_fskit_volume_t *vol,
    uint64_t item_id,
    plyfs_fskit_item_attr_t *out_attr);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_lookup(
    plyfs_fskit_volume_t *vol,
    uint64_t parent_id,
    const char *name_utf8,
    plyfs_fskit_item_attr_t *out_attr);

/**
 * Enumerate children of dir_id starting at start_cookie (0 = beginning).
 * If out_eof is non-NULL, set to 1 when enumeration reached the end of directory,
 * or 0 if stopped early by the callback.
 */
PLYFS_SDK_API plyfs_error_t plyfs_fskit_readdir(
    plyfs_fskit_volume_t *vol,
    uint64_t dir_id,
    uint64_t start_cookie,
    plyfs_fskit_readdir_cb cb,
    void *user_data,
    int *out_eof);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_read(
    plyfs_fskit_volume_t *vol,
    uint64_t item_id,
    uint64_t offset,
    void *buf,
    size_t size,
    size_t *bytes_read_out);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_readlink(
    plyfs_fskit_volume_t *vol,
    uint64_t item_id,
    char *buf,
    size_t buf_size,
    size_t *len_out);

/* ------------------------------------------------------------------ */
/*  M3 Writable COW Overlay Operations (EROFS / ACCESS_DENIED on RO)  */
/* ------------------------------------------------------------------ */

PLYFS_SDK_API plyfs_error_t plyfs_fskit_create(
    plyfs_fskit_volume_t *vol,
    uint64_t parent_id,
    const char *name_utf8,
    uint32_t mode,
    plyfs_fskit_item_attr_t *out_attr);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_mkdir(
    plyfs_fskit_volume_t *vol,
    uint64_t parent_id,
    const char *name_utf8,
    uint32_t mode,
    plyfs_fskit_item_attr_t *out_attr);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_write(
    plyfs_fskit_volume_t *vol,
    uint64_t item_id,
    uint64_t offset,
    const void *buf,
    size_t size,
    size_t *bytes_written_out);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_truncate(
    plyfs_fskit_volume_t *vol,
    uint64_t item_id,
    uint64_t new_size);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_unlink(
    plyfs_fskit_volume_t *vol,
    uint64_t parent_id,
    const char *name_utf8);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_rmdir(
    plyfs_fskit_volume_t *vol,
    uint64_t parent_id,
    const char *name_utf8);

PLYFS_SDK_API plyfs_error_t plyfs_fskit_rename(
    plyfs_fskit_volume_t *vol,
    uint64_t src_parent_id,
    const char *src_name_utf8,
    uint64_t dst_parent_id,
    const char *dst_name_utf8);

/**
 * Decrement refcount for item_id and evict cold non-root entries from the
 * internal InodeTable when refcount reaches 0.
 */
PLYFS_SDK_API plyfs_error_t plyfs_fskit_reclaim(
    plyfs_fskit_volume_t *vol,
    uint64_t item_id);

PLYFS_SDK_API size_t plyfs_fskit_active_inode_count(
    const plyfs_fskit_volume_t *vol);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_FSKIT_BRIDGE_H */
