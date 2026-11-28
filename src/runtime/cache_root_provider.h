/**
 * @file cache_root_provider.h
 *
 * 宿主侧缓存根注册入口（FA11 C3 / P-07）。
 *
 * 内容库（arcfmt）只提供"注入点"；本头把产品侧解析结果接到注入点上。
 * 任何**直接链接内容库**的宿主（插件、测试、基准）都应在首次缓存使用前调用
 * `fastfs::register_product_cache_roots_provider()`。
 *
 * 只用头内联实现：避免产品侧静态库与内容库之间产生多余的链接耦合
 * （测试/基准目标可能各自编译一份引擎源码）。
 *
 * M1.1 解耦：当关闭 arcfmt（UNIONFS_DISABLE_ARCFMT）或仓储未包含
 * `src/backends/archive/unionfs_cache.h` 时，注册函数退化为安全 no-op，
 * 使纯 MIT 构建零依赖 `src/backends/archive/`。
 */

#pragma once

#include "cache_root.h"

#if !defined(UNIONFS_DISABLE_ARCFMT)
#  if defined(__has_include)
#    if __has_include("../backends/archive/unionfs_cache.h")
#      define FASTFS_HAS_ARCFMT_CACHE_HEADER 1
#    endif
#  else
#    define FASTFS_HAS_ARCFMT_CACHE_HEADER 1
#  endif
#endif

#if defined(FASTFS_HAS_ARCFMT_CACHE_HEADER)
#include "../backends/archive/unionfs_cache.h"
#endif

namespace fastfs {

#if defined(FASTFS_HAS_ARCFMT_CACHE_HEADER)

/// 内容库要求的提供者形态（把产品侧结果适配成内容库的注入结构）。
inline archive_rand::CacheRoots product_cache_roots_provider()
{
    const ProductCacheRoots resolved = resolve_product_cache_roots();
    archive_rand::CacheRoots out;
    out.root = resolved.root;
    out.legacy_dir = resolved.legacy_dir;
    return out;
}

/// 向内容库注册产品侧缓存根提供者（幂等；线程安全）。
inline void register_product_cache_roots_provider()
{
    archive_rand::set_cache_roots_provider(&product_cache_roots_provider);
}

#else

/// 纯 MIT 无 arcfmt 构建下的安全占位 no-op。
inline void register_product_cache_roots_provider() noexcept {}

#endif

} // namespace fastfs
