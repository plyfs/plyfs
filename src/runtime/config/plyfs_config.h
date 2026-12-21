/**
 * @file plyfs_config.h
 *
 * PL01 统一配置底座（纯 MIT、零外部依赖、跨平台）。
 *
 * 配置文件位置：
 *   - Windows 用户级：%LOCALAPPDATA%\PlyFS\config.toml（可用 PLYFS_CONFIG_FILE 覆盖）
 *   - Windows 服务默认级：%PROGRAMDATA%\PlyFS\config.toml（可用 PLYFS_SYSTEM_CONFIG_FILE 覆盖）
 *   - POSIX 用户级：$XDG_CONFIG_HOME/plyfs/config.toml 或 ~/.config/plyfs/config.toml
 *   - POSIX 系统级：/etc/plyfs/config.toml
 *
 * 生效优先级：
 *   CLI 参数 > 显式环境变量 > 用户 config.toml > 服务/系统 config.toml > 内置默认值
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace plyfs::config {

enum class MemoryProfile {
    Low,
    Balanced,
    Performance,
};

enum class DwarfsAllocMode {
    Mmap,
    Malloc,
};

struct PlyfsConfig {
    MemoryProfile memory_profile = MemoryProfile::Balanced;

    // 空闲清理 TTL（秒）；0 表示禁用空闲自动裁剪（活跃期不踢块，全局空闲超阈值后收缩）
    uint64_t idle_ttl_sec = 180;

    // libdwarfs block_cache 上限（MiB）
    size_t dwarfs_block_cache_mb = 512;

    // DwarfsCache::data_ L1 小文件缓存上限（MiB）：未显式设置时 ProjFS=0，WinFsp/Dokan 使用档位默认
    bool has_explicit_dwarfs_data_cache_mb = false;
    size_t dwarfs_data_cache_mb = 256;
    size_t dwarfs_winfsp_default_data_cache_mb = 256;

    // L1 小文件缓存的单文件体积上限（KiB），大文件直接穿透 L2 block_cache 防止冲垮热缓存
    size_t dwarfs_small_file_max_kb = 256;

    // libdwarfs 块解压工作线程数；0 表示按 CPU 逻辑核数自动限流（4c/8t 默认 2 线程）
    uint32_t dwarfs_workers = 0;

    // libdwarfs block_cache 分配模式（Windows 下 Mmap 走 VirtualAlloc/VirtualFree）
    DwarfsAllocMode dwarfs_alloc_mode = DwarfsAllocMode::Mmap;

    // DwarfsBackend 有界元数据 LRU 上限
    size_t dir_cache_max_entries = 65536;
    size_t neg_cache_max_entries = 16384;

    // 默认挂载前端：auto / projfs / winfsp / dokan
    std::string default_frontend = "auto";

    // 仅系统级 config.toml（管理员可写）可启用：允许 service_owned 加载管理员受控目录下
    // 未签名的自编译 WinFsp/Dokan 用户态 DLL（默认 false，强制离线 Authenticode 校验）。
    // 用户级 config.toml 与环境变量均不得提升该开关。
    bool allow_unsigned_driver_dll = false;

    // 统一磁盘缓存（CacheStore）覆盖项；空串表示沿用宿主默认目录
    std::string disk_cache_dir;
    bool has_disk_cache_budget_mb = false;
    uint64_t disk_cache_budget_mb = 1024;

    // 自动更新与提醒策略（[update] 段，纯用户可控）
    // update_mode: "notify"（默认：后台检查并提醒）| "auto"（无活跃挂载自动静默更新）| "off"（关闭联网检查）
    std::string update_mode = "notify";
    // update_channel: "stable"（默认）| "beta"
    std::string update_channel = "stable";
    // 后台检查间隔（小时），范围 [1, 720]，默认 24
    uint32_t update_check_interval_hours = 24;
    // 是否允许后台自动附带内核驱动更新（默认 false，避免静默触发重启）
    bool update_auto_driver = false;
};

struct ConfigLoadResult {
    PlyfsConfig config;
    std::string system_config_path;
    std::string user_config_path;
    bool loaded_system_file = false;
    bool loaded_user_file = false;
    std::vector<std::string> warnings;
};

/// 按当前宿主机物理内存计算的均衡档/性能档推荐 libdwarfs block_cache 上限（MiB）。
size_t recommended_balanced_block_cache_mb();
size_t recommended_performance_block_cache_mb();

/// 将指定内存档位的推荐默认值应用到配置对象（用于初始化或切换档位预设）。
void apply_memory_profile_defaults(MemoryProfile profile, PlyfsConfig *cfg);

/// 字符串与枚举互转（大小写不敏感）。
bool parse_memory_profile(const std::string &text, MemoryProfile *out);
const char *memory_profile_name(MemoryProfile profile);
bool parse_dwarfs_alloc_mode(const std::string &text, DwarfsAllocMode *out);
const char *dwarfs_alloc_mode_name(DwarfsAllocMode mode);

/// 解析一段 TOML 文本并叠加写入 *cfg（不清空已有字段）；遇到未知或非法字段记录告警而不失败。
void parse_config_toml_into(const std::string &toml_text,
                            PlyfsConfig *cfg,
                            std::vector<std::string> *warnings = nullptr);

/// 序列化为标准 config.toml 文本（供未来配置对话框与 CLI 回写复用）。
std::string serialize_config_toml(const PlyfsConfig &cfg);

/// 按键名读取配置项的字符串表示（供 `plyfs config get` 复用）。
bool get_config_key_string(const PlyfsConfig &cfg,
                           const std::string &key,
                           std::string *out);

/// 按键名校验并修改配置项（供 `plyfs config set` 复用）。
/// `allow_system_only_keys` 为 false 时拒绝修改仅系统级项（如 allow_unsigned_driver_dll）。
bool set_config_key_value(const std::string &key,
                          const std::string &value,
                          PlyfsConfig *cfg,
                          bool allow_system_only_keys,
                          std::string *error = nullptr);

/// 原子写入 config.toml（自动创建父目录、写临时文件并替换）。
bool save_config_file(const std::string &path,
                      const PlyfsConfig &cfg,
                      std::string *error = nullptr);

/// 解析默认用户/系统配置文件路径（尊重 PLYFS_CONFIG_FILE / PLYFS_SYSTEM_CONFIG_FILE 覆盖）。
std::string resolve_user_config_path();
std::string resolve_system_config_path();

/// 完整加载配置：内置默认 -> 系统/服务配置 -> (非 service_owned 时) 用户配置 -> 环境变量覆盖。
ConfigLoadResult load_effective_config(bool service_owned = false);

/// 将生效配置透传到当前进程环境变量（绝不覆盖进程中已经显式设置的环境变量）。
void apply_effective_config_to_env(const PlyfsConfig &cfg);

/// 便捷入口：加载生效配置并透传到当前进程环境，供 CLI / Manager / Worker 启动早期调用。
ConfigLoadResult load_and_apply_runtime_config(bool service_owned = false);

} // namespace plyfs::config
