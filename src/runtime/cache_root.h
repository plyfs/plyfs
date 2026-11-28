/**
 * @file cache_root.h
 *
 * 产品侧缓存根解析（FA11 C3 / P-07）。
 *
 * 背景：可移植内容库（arcfmt）**不得**假设任何平台目录约定——
 * Windows 的 Known Folder、POSIX 的 XDG 都是**宿主**的职责。
 * 因此 `%LOCALAPPDATA%\unionfs-win\cache` 这类路径字面量与
 * `SHGetKnownFolderPath` 调用都留在产品侧，由宿主注册给内容库。
 *
 * 本文件属于产品仓（src/runtime），不是内容库的一部分；
 * 内容库侧只保留"注入点"（见 archive/unionfs_cache.h 的 CacheRootsProvider）。
 */

#pragma once

#include <string>

namespace fastfs {

/// 宿主解析出的缓存根。
struct ProductCacheRoots {
    /// 缓存根候选。空 = 缓存禁用（宿主显式关闭、显式环境变量非法或解析失败）。
    std::wstring root;
    /// 旧 sidecar 迁移源目录（空 = 无迁移源）。
    std::wstring legacy_dir;
};

/// 解析产品侧缓存根：
///   - root：显式 UNIONFS_CACHE_DIR（原始值，交由内容库做形状校验）
///     > %LOCALAPPDATA%\unionfs-win\cache > 公共目录兜底；
///   - legacy_dir：显式 UNIONFS_SIDECAR_DIR
///     > %LOCALAPPDATA%\unionfs-win\archive-index。
///
/// 环境变量在**每次调用时**读取（不在注册时固化），以便宿主在进程内
/// 改写环境（测试隔离沙箱正是这么做的）后仍能生效。
ProductCacheRoots resolve_product_cache_roots();

} // namespace fastfs
