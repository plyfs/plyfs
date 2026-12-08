/**
 * @file plugin_manifest.h
 *
 * 声明式插件清单（plugins.manifest）纯 MIT 零外部 DLL 解析与 Schema 校验器（FA15.13）。
 *
 * 注意：
 *   - 独立放在 src/runtime/manifest/，不依赖 vfsbridge.dll、backends 或 Win32 网络库，
 *     可供 fastfsctl、Explorer Shell 扩展与 Worker/Manager 在零插件加载时共同使用。
 */

#ifndef FASTFS_PLUGIN_MANIFEST_H
#define FASTFS_PLUGIN_MANIFEST_H

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace fastfs::manifest {

inline constexpr uint32_t MANIFEST_CAP_READONLY        = 1u << 0;
inline constexpr uint32_t MANIFEST_CAP_WRITABLE        = 1u << 1;
inline constexpr uint32_t MANIFEST_CAP_BLOCK_CONTAINER = 1u << 2;
inline constexpr uint32_t MANIFEST_CAP_REMOTE_HTTP     = 1u << 3;
inline constexpr uint32_t MANIFEST_CAP_SHELL_VISIBLE   = 1u << 4;
inline constexpr uint32_t MANIFEST_CAP_REMOTE_SFTP     = 1u << 5;

enum class ManifestProbeTier : uint8_t {
    Transport = 0,
    BlockContainer = 1,
    VolumePartition = 2,
    FileSystem = 3,
};

enum class ManifestOptionType : uint8_t {
    String = 0,
    Integer = 1,
    Boolean = 2,
    Enum = 3,
    Secret = 4,
};

struct ManifestOptionSpec {
    std::string name;
    ManifestOptionType type = ManifestOptionType::String;
    bool required = false;
    bool sensitive = false;
    std::string default_value;
    std::vector<std::string> allowed_values;
    int64_t min_value = 0;
    int64_t max_value = 0;
    bool has_range = false;
    std::string description;
};

struct ManifestBackendEntry {
    std::string name;
    std::wstring plugin_dll;
    std::string license;
    uint32_t capabilities = MANIFEST_CAP_READONLY;
    ManifestProbeTier probe_tier = ManifestProbeTier::FileSystem;
    int32_t probe_priority = 100;
    bool shell_visible = false;
    bool builtin = false;
    std::vector<std::string> extensions;
    std::vector<ManifestOptionSpec> options;
};

struct ManifestPluginEntry {
    std::wstring plugin_dll;
    std::string plugin_dll_utf8;
    uint64_t file_size = 0;
    std::string sha256_hex;
    bool has_metadata = false;
    std::string kind = "backend";
    std::string license = "unknown";
    std::string frontend;
    std::string display_name;
    std::string display_name_zh;
    std::vector<std::string> container_extensions;
    std::vector<ManifestBackendEntry> backends;
};

struct PluginManifest {
    std::wstring plugins_dir;
    std::vector<ManifestPluginEntry> plugins;
};

/// 判定给定 license（"mit"/"gpl"/"lgpl"/...）是否允许在当前包型（full / mit-only）中激活。
bool is_license_allowed_for_package(const std::string &license) noexcept;

/// 仅接受安全插件 DLL 名（ASCII `[a-z0-9_-]+-(backend|frontend)\.dll`，无路径分隔符）。
bool is_safe_plugin_filename(const std::wstring &name) noexcept;

/// 返回当前可执行文件同目录 `plugins/` 路径。
std::wstring executable_plugins_directory();

/// 从 `<plugins_dir>/plugins.manifest` 解析声明式清单（向后兼容 3 列和 4 列）。
bool load_plugin_manifest(const std::wstring &plugins_dir,
                          PluginManifest *out,
                          std::string *error);

/// 返回内置 NTFS 目录后端的声明式条目。
ManifestBackendEntry builtin_ntfs_backend_entry();

/// 在清单中查找插件条目（按文件名不区分大小写）。
const ManifestPluginEntry *find_plugin(const PluginManifest &manifest,
                                       const std::wstring &dll_name);

/// 在清单（及内置 ntfs）中按名称查找后端条目。
/// default exclude disallowed license unless include_disallowed=true.
bool find_backend(const PluginManifest &manifest,
                  const std::string &backend_name,
                  ManifestBackendEntry *out,
                  bool include_disallowed = false);

/// 枚举当前包型下可见的全部后端声明（可选含内置 ntfs）。
std::vector<ManifestBackendEntry> list_backends(const PluginManifest &manifest,
                                                bool include_builtin_ntfs = true,
                                                bool include_disallowed = false);

/// 按路径后缀匹配声明式后端（最长后缀优先、同长按 probe_priority 降序）。
std::vector<ManifestBackendEntry> match_backends_by_extension(
    const PluginManifest &manifest,
    const std::wstring &path);

/// 列出清单中所有声明为 `shell_visible` 且当前包型允许的只读后缀（小写，含容器后缀）。
std::vector<std::wstring> list_shell_visible_extensions(
    const PluginManifest &manifest);

/// 列出清单中声明为外部前端插件（`kind == "frontend"` 且非内置 winfsp/dokan/projfs）
/// 且当前包型允许激活的条目，供设置界面、CLI 与 Worker 动态发现。
std::vector<ManifestPluginEntry> list_external_frontends(
    const PluginManifest &manifest);

/// 根据 OptionSpec 严格校验用户传入选项；对 Secret/sensitive 值不回显在错误中。
bool validate_backend_options(
    const ManifestBackendEntry &backend,
    const std::vector<std::pair<std::string, std::string>> &provided,
    std::string *error);

/// 查询某选项在 Schema 中是否标记为 sensitive/Secret。
bool option_is_sensitive(const ManifestBackendEntry &backend,
                         const std::string &name);

/// 统一只读优先与 Session 0/Shell 外网 HTTP 红线校验。
bool validate_mount_access_policy(
    const ManifestBackendEntry &backend,
    bool want_rw,
    bool is_projfs,
    bool is_http,
    bool allow_remote_http,
    bool is_service_or_shell,
    std::string *error);

const char *option_type_name(ManifestOptionType type) noexcept;
const char *probe_tier_name(ManifestProbeTier tier) noexcept;

/// 清单不可用时的离线许可证保守回退（供 format_probe 与 container_inspect 共享）。
inline const char *fallback_backend_license(const std::string &backend_name) noexcept
{
    if (backend_name == "dwarfs" ||
        backend_name == "ntfs-image" ||
        backend_name == "fuse2fs") {
        return "gpl";
    }
    if (backend_name == "dokany") {
        return "lgpl";
    }
    return "mit";
}

} // namespace fastfs::manifest

#endif /* FASTFS_PLUGIN_MANIFEST_H */
