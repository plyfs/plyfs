/**
 * @file fuse3_overlay_ops.h
 *
 * FA12 LNX-4：libfuse3 可写 Overlay 回调集与 plyfs C ABI 注册入口。
 */

#pragma once

#ifndef FUSE_USE_VERSION
#  define FUSE_USE_VERSION 31
#endif

#include "overlay_store.h"
#include <plyfs/plyfs_c.h>

#include <atomic>
#include <fuse3/fuse.h>
#include <string>

namespace plyfs_fuse {

inline constexpr const char *kPlyfsFuseOverlayImplName = "plyfs-fuse-overlay";
inline constexpr const char *kPlyfsFuseOverlayImplVersion = "0.3.1";

struct FuseOverlayContext {
    OverlayStore *store = nullptr;
    std::string ready_file_path;
    std::atomic<bool> ready_written{false};
    double kernel_cache_timeout_sec = -1.0;
};

void fill_overlay_fuse_operations(struct fuse_operations *ops);

plyfs_error_t register_plyfs_fuse_overlay_impl();
plyfs_error_t unregister_plyfs_fuse_overlay_impl();

} // namespace plyfs_fuse
