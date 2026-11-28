/**
 * @file cache_root.cpp
 *
 * 产品侧缓存根解析实现（FA11 C3 / P-07）。
 *
 * 本文件的逻辑自内容库（src/backends/archive/unionfs_cache.cpp）迁出：
 * 平台路径约定（Known Folder、公共目录兜底）属宿主职责，内容库只接收
 * **注入的结果**。迁出前后的解析顺序与取值完全一致（行为等价）：
 *   - 显式环境变量"已设置为空/超长"→ 缓存禁用（不回落默认）；
 *   - 显式环境变量"未设置"→ 默认目录；
 *   - 显式值的形状校验（绝对、非卷根）仍由内容库执行。
 */

#include "cache_root.h"

#include <windows.h>
#include <shlobj.h>

#include <vector>

namespace fastfs {
namespace {

/// 当前用户 LocalAppData；不可用时返回公共目录兜底。
std::wstring local_app_data_dir()
{
    PWSTR known = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &known))) {
        std::wstring dir(known ? known : L"");
        CoTaskMemFree(known);
        if (!dir.empty()) return dir;
    }
    return L"C:\\Users\\Public";
}

/// 显式缓存根环境变量。
///
/// 返回值：未设置 → false；已设置 → true（value 可能为空，表示"显式禁用"）。
/// 超长（>= 缓冲上限）按"显式禁用"处理，与内容库原实现一致。
bool read_cache_root_env(std::wstring *out)
{
    std::vector<wchar_t> buffer(32768, L'\0');
    for (const wchar_t *var_name : {L"PLYFS_CACHE_DIR", L"UNIONFS_CACHE_DIR"}) {
        SetLastError(ERROR_SUCCESS);
        const DWORD length = GetEnvironmentVariableW(
            var_name, buffer.data(), static_cast<DWORD>(buffer.size()));
        const DWORD last_error = GetLastError();
        const bool present = length > 0 || last_error == ERROR_SUCCESS;
        if (!present) continue;
        if (length == 0 || length >= buffer.size()) {
            out->clear();
            return true;
        }
        out->assign(buffer.data(), length);
        return true;
    }
    return false;
}

/// 旧 archive-index 目录（迁移源）。
///
/// 语义与迁移前逐字一致：环境变量给出的是**基目录**，实际迁移源仍在其下的
/// `unionfs-win\archive-index`；未给环境变量时用 LocalAppData 作基目录。
std::wstring legacy_sidecar_dir()
{
    wchar_t buffer[4096] = {};
    const DWORD length = GetEnvironmentVariableW(
        L"UNIONFS_SIDECAR_DIR", buffer, static_cast<DWORD>(std::size(buffer)));
    std::wstring base;
    if (length > 0 && length < std::size(buffer)) {
        base.assign(buffer, length);
    }
    if (base.empty()) {
        base = local_app_data_dir();
    }
    if (base.empty()) return L"";
    return base + L"\\unionfs-win\\archive-index";
}

} // namespace

ProductCacheRoots resolve_product_cache_roots()
{
    ProductCacheRoots roots;

    std::wstring explicit_root;
    if (read_cache_root_env(&explicit_root)) {
        // 显式值原样交给内容库做形状校验；空串 = 显式禁用缓存。
        roots.root = explicit_root;
    } else {
        roots.root = local_app_data_dir() + L"\\PlyFS\\cache";
    }

    roots.legacy_dir = legacy_sidecar_dir();
    return roots;
}

} // namespace fastfs
