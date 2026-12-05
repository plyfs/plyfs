/**
 * @file fuse3_readonly_ops.h
 *
 * FA12 LNX-2：libfuse3 只读回调集与 plyfs C ABI Loader 注册入口。
 */

#pragma once

#ifndef FUSE_USE_VERSION
#  define FUSE_USE_VERSION 31
#endif

#include "readonly_lower.h"
#include <plyfs/plyfs_c.h>

#include <atomic>
#include <fuse3/fuse.h>
#include <string>

namespace plyfs_fuse {

inline constexpr const char *kPlyfsFuseReadonlyImplName = "plyfs-fuse-ro";
inline constexpr const char *kPlyfsFuseReadonlyImplVersion = "0.3.0";

struct FuseReadonlyContext {
    ReadonlyLower *lower = nullptr;
    std::string ready_file_path;
    std::atomic<bool> ready_written{false};
};

/// 填充只读 FUSE3 操作回调表（全部写入/变更回调显式返回 -EROFS）。
void fill_readonly_fuse_operations(struct fuse_operations *ops);

/// 向 plyfs 窄 C ABI Loader 显式注册 "plyfs-fuse-ro" 实现。
plyfs_error_t register_plyfs_fuse_readonly_impl();

/// 从 plyfs Loader 注销 "plyfs-fuse-ro" 实现。
plyfs_error_t unregister_plyfs_fuse_readonly_impl();

} // namespace plyfs_fuse
