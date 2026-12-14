/**
 * @file vfsbridge.h
 *
 * VFS Frontend 抽象接口 — 统一挂载/运行生命周期，屏蔽底层文件系统技术。
 *
 * 设计目标：
 *   1. Overlay Engine + Backend 与具体 Frontend 技术解耦
 *      （WinFsp GPL 边界隔离在 WinFspFrontend 一个文件内）
 *   2. 运行时按可用性选择最优 Frontend（Dokan > ProjFS > WinFsp）
 *   3. 新增存储技术只需实现 VfsFrontend 接口
 *
 * 架构：
 *   应用 → Frontend 工厂 → VfsFrontend（Dokan/ProjFS/WinFsp/...）
 *                              ↓
 *                        Overlay Engine（COW/whiteout/合并）
 *                              ↓
 *                        Backend（NtfsBackend/DwarfsBackend）
 */

#pragma once

#include "backend.h"
#include "view_source.h"
#include "view_mutation.h"
#include <cerrno>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

// ------------------------------------------------------------------
// 导出宏（vfsbridge 编译为 DLL：MIT 纯净核心，供任意程序链接）
// ------------------------------------------------------------------
// FA11 C3：导出宏必须**跨平台可用**——POSIX 侧无 __declspec。
// Windows：dllexport/dllimport；其它平台：默认可见性（空即可）。
#ifndef VFSBRIDGE_API
#  ifdef _WIN32
#    if defined(VFSBRIDGE_BUILD) || defined(PLYFS_BUILD)
#      define VFSBRIDGE_API __declspec(dllexport)
#    else
#      define VFSBRIDGE_API __declspec(dllimport)
#    endif
#  else
#    define VFSBRIDGE_API
#  endif
#endif

// ------------------------------------------------------------------
// Frontend 类型
// ------------------------------------------------------------------
enum class FrontendType {
    Auto,        // 运行时检测：Dokan（零盘写入优先）> ProjFS（免驱动兜底）> WinFsp
    WinFsp,
    ProjFs,
    Dokan,
    // 未来: WebDav, ...
};

// ------------------------------------------------------------------
// 挂载配置（与具体 Frontend 技术无关）
// ------------------------------------------------------------------
struct SubmountSpec {
    std::wstring mount_prefix;   // 相对挂载前缀（如 L"node_modules", L"apps\\web\\node_modules"）
    std::wstring source_path;    // 源目录或镜像文件路径（.dwarfs / .erofs / .sqsh / .ext4 / 目录等）
    std::string  backend_name;   // 后端名（空时按路径自动推断，如 "dwarfs" / "erofs" / "ntfs"）
};

struct FrontendConfig {
    std::wstring upper_path;     // 可写上层（NTFS 目录）
    std::wstring lower_path;     // 只读下层（目录、镜像或 Archive，兼容单层）
    std::wstring mount_point;    // 挂载点（X: 或目录）
    // Runtime MountPlan 的只读/COW/reparse policy；旧前端可以忽略未知策略，
    // 但宿主必须保留原值，不能在跨进程边界丢失。
    uint64_t mount_flags = 0;
    // 多 Lower Layer（Base + Patch + User，从底到顶；为空则回退 lower_path）
    std::vector<std::wstring> lower_paths;
    // ProjFS 特有：虚拟化根下的可写目录名（upper 物理位置）
    // WinFsp 忽略此字段
    std::wstring upper_subdir = L"";
    // FA10：只允许显式只读、单 lower 的 ProjFS 消费预打开 Backend。
    // 句柄及其 Service pin 的生命周期由创建 Backend 的可信宿主持有；
    // 此字段不是权限证明，也不使其它 frontend 获得共享读取能力。
    std::shared_ptr<Backend> preopened_readonly_lower;
    // 仅由已完成 Service 注册的 Service-owned Worker 设置；ProjFS 据此从
    // 当前 LocalService token 捕获启用且可作 owner 的 Service SID。普通
    // Worker 保持固定 FastFS Service SID 语义。
    bool service_owned_provider = false;
    // FA14.01：显式指定 upper 后端名称（为空时默认 "ntfs"）。
    // 用于可写单层后端挂载或自定义 upper 后端路由。
    std::string upper_backend_name;
    // FA14.01：单层可写直通模式（无 lower，upper 由指定后端承载）。
    // ProjFS 明确拒绝此模式（ProjFS 写入依赖宿主物理载体目录）。
    bool single_layer_writable = false;
    // CowGit / Overlay 过滤扩展（均为可选，空值保持 100% 向后兼容）：
    // 强制指定 lower 后端名（如 "ntfs" 可按原始目录树挂载原生 Git 工作区，避免误判为 gitfs）
    std::string lower_backend_name;
    // 屏蔽主 lower 顶层条目名（如 L".git"，Windows 下大小写不敏感匹配）
    std::vector<std::wstring> exclude_top_names;
    // 选择性附加只读 lower 目录及允许透出的相对前缀（如 L"node_modules", L".env"）
    std::wstring extra_lower_path;
    std::vector<std::wstring> extra_include_prefixes;
    // 虚拟只读顶层 `/.git` gitfile 指向（非空时生成 "gitdir: <target>\n"，并阻止写/删/重命名）
    std::wstring virtual_gitfile_target;
    // 复合子挂载列表（单挂载点内将独立镜像/目录叠挂到指定子路径，如 node_modules -> env.dwarfs）
    std::vector<SubmountSpec> submounts;
};

// ------------------------------------------------------------------
// VfsFrontend 接口
// ------------------------------------------------------------------
class VfsFrontend {
public:
    virtual ~VfsFrontend() = default;

    /// 挂载（创建底层文件系统实例，不阻塞）
    virtual int mount() = 0;

    /// 运行（阻塞直到 stop 被调用）
    virtual int run() = 0;

    /// 停止运行（从其他线程调用）
    virtual void stop() = 0;

    /// 等待挂载真正可用。默认 mount() 返回即视为 ready。
    /// 阻塞型前端（WinFsp/Dokan）应覆写并在其回调完成后发信号。
    virtual int wait_ready(uint32_t timeout_ms) {
        (void)timeout_ms;
        return 0;
    }

    /// 可选的只读合并视图能力；不支持时返回 nullptr，注入层自动关闭。
    virtual std::shared_ptr<VfsViewSource> view_source() {
        return nullptr;
    }

    /// 可选的修改完成通知；缺席不能解释为受管修改已经被跟踪。
    virtual std::shared_ptr<ViewMutationSource> mutation_source() {
        return nullptr;
    }

    /// 卸载（释放资源）
    virtual void unmount() = 0;

    /// Frontend 名称（日志/诊断）
    virtual const char *name() const = 0;

    /// 最近一次失败的错误描述（mount 失败时供日志输出）
    virtual const std::string &last_error() const {
        static const std::string empty;
        return empty;
    }
};

// ------------------------------------------------------------------
// 工厂
// ------------------------------------------------------------------

/// 创建 Frontend 实例。
/// type == Auto 时按可用性选择：Dokan（零盘写入）> ProjFS（免驱动兜底）> WinFsp。
/// 返回 nullptr 表示该类型不可用/创建失败。
VFSBRIDGE_API std::unique_ptr<VfsFrontend> create_vfsbridge(
    FrontendType type,
    const FrontendConfig &config,
    std::string *error_out = nullptr);

/// 检测某类型是否可用
VFSBRIDGE_API bool vfsbridge_available(FrontendType type);

/// 返回可用的 Frontend 类型列表（Auto 解析结果，用于日志）
VFSBRIDGE_API const char *vfsbridge_type_name(FrontendType type);

// ------------------------------------------------------------------
// Frontend 注册表（供前端插件注册自己的工厂）
// ------------------------------------------------------------------

/// 前端创建器（插件导出）
using VfsFrontendCreator = std::unique_ptr<VfsFrontend> (*)(const FrontendConfig &config);

/// 前端可用性检测（插件导出，自行探测运行环境，不污染核心）
using VfsFrontendAvailable = bool (*)();

/// 插件 ABI。SL-4.2 新增 mutation_source，ABI2 插件不得与新核心混用。
inline constexpr uint32_t VFSBRIDGE_PLUGIN_ABI_VERSION = 3;
using VfsbridgePluginAbiVersionFn = uint32_t (*)();

/// 每个插件源文件调用一次，导出供宿主在 init 前校验的 ABI 版本。
#ifdef _WIN32
#  define VFSBRIDGE_PLUGIN_EXPORT __declspec(dllexport)
#else
#  define VFSBRIDGE_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

#define VFSBRIDGE_EXPORT_PLUGIN_ABI()                                      \
    extern "C" VFSBRIDGE_PLUGIN_EXPORT uint32_t                            \
    vfsbridge_plugin_abi_version() {                                        \
        return VFSBRIDGE_PLUGIN_ABI_VERSION;                                \
    }

/// 注册一个 Frontend 类型。
/// available_fn 可为 nullptr（视为始终可用，由 Auto 选择时调用）。
/// 插件 DLL 在 vfsbridge_plugin_init() 中调用此函数注册自己。
VFSBRIDGE_API void vfsbridge_register(
    FrontendType type,
    VfsFrontendCreator creator,
    VfsFrontendAvailable available_fn = nullptr);

/// 通用按名称注册外部 Frontend 插件（不改枚举即可扩展第三方前端）。
VFSBRIDGE_API void vfsbridge_register_frontend_by_name(
    const char *name,
    VfsFrontendCreator creator,
    VfsFrontendAvailable available_fn = nullptr);

/// C 链接签名入口，便于外部插件 DLL 通过 GetProcAddress/dlsym 无修饰名注册。
extern "C" VFSBRIDGE_API void vfsbridge_register_named_frontend_c(
    const char *name,
    VfsFrontendCreator creator,
    VfsFrontendAvailable available_fn);

/// 查询指定名称的 Frontend（含内置名与外部扩展名）是否已注册且可用。
VFSBRIDGE_API bool vfsbridge_frontend_name_available(const char *name);

/// 按名称创建 Frontend 实例（内置名 "winfsp"/"projfs"/"dokan"/"auto" 或已注册的外部名）。
VFSBRIDGE_API std::unique_ptr<VfsFrontend> create_vfsbridge_by_name(
    const char *name,
    const FrontendConfig &config,
    std::string *error_out = nullptr);

/// 列出所有已注册的外部命名 Frontend 名称。
VFSBRIDGE_API std::vector<std::string> vfsbridge_registered_frontend_names();

// ------------------------------------------------------------------
// Backend 注册表（供后端插件注册自己的工厂，许可证隔离）
// ------------------------------------------------------------------

/// 存储后端类型
enum class BackendType {
    Ntfs,     // NtfsBackend（内置，MIT）
    Dwarfs,   // DwarfsBackend（插件，GPL——libdwarfs）
    Archive,  // ArchiveBackend（插件，MIT——libarchive BSD-3）
    SquashFS, // SquashFSBackend（插件，MIT——libsquash BSD-2）
    GitFs,    // GitBackend（插件，MIT——裸 git 仓库只读后端，gitfs）
};

/// 后端创建器（插件导出）
using BackendCreator = std::unique_ptr<Backend> (*)(const std::wstring &path);

/// 注册一个 Backend 类型。
/// 插件 DLL 在 vfsbridge_plugin_init() 中调用此函数注册自己。
VFSBRIDGE_API void vfsbridge_register_backend(
    BackendType type, BackendCreator creator);

/// 创建 Backend 实例。type 未注册返回 nullptr。
VFSBRIDGE_API std::unique_ptr<Backend> vfsbridge_create_backend(
    BackendType type, const std::wstring &path);

/// 后端是否已注册
VFSBRIDGE_API bool vfsbridge_backend_registered(BackendType type);

// ------------------------------------------------------------------
// 通用后端描述符注册表（FA14.01：按名称路由与能力声明，不改枚举即可扩展）
// ------------------------------------------------------------------

inline constexpr uint32_t BACKEND_CAP_READONLY        = 1u << 0;
inline constexpr uint32_t BACKEND_CAP_WRITABLE        = 1u << 1;
inline constexpr uint32_t BACKEND_CAP_BLOCK_CONTAINER = 1u << 2;
inline constexpr uint32_t BACKEND_CAP_REMOTE_HTTP     = 1u << 3;
inline constexpr uint32_t BACKEND_CAP_SHELL_VISIBLE   = 1u << 4;
inline constexpr uint32_t BACKEND_CAP_REMOTE_SFTP     = 1u << 5;
// A path can resolve to a different object without a write through the
// overlay. Frontends must not reuse path metadata across independent opens.
inline constexpr uint32_t BACKEND_CAP_DYNAMIC_METADATA = 1u << 6;

/// 四级探测层级（Transport → BlockContainer → VolumePartition → FileSystem）。
enum class ProbeTier : uint8_t {
    Transport = 0,
    BlockContainer = 1,
    VolumePartition = 2,
    FileSystem = 3,
};

/// 后端纯数据参数类型 Schema。
enum class BackendOptionType : uint8_t {
    String = 0,
    Integer = 1,
    Boolean = 2,
    Enum = 3,
    Secret = 4,
};

/// 后端纯数据选项约束（不绑定任何 CLI/GUI 实现）。
struct BackendOptionSpec {
    std::string name;
    BackendOptionType type = BackendOptionType::String;
    bool required = false;
    bool sensitive = false;
    std::string default_value;
    std::vector<std::string> allowed_values;
    int64_t min_value = 0;
    int64_t max_value = 0;
    bool has_range = false;
    std::string description;
};

/// 通用后端描述符（平台中立，仅含名称、可选插件文件名、能力位、工厂与声明式元数据）。
struct BackendDescriptor {
    std::string name;                          // 如 "ntfs" / "fat" / "ext2"
    std::wstring plugin_dll;                   // 如 L"fat-backend.dll"；内置为空
    uint32_t capabilities = BACKEND_CAP_READONLY;
    BackendCreator creator = nullptr;
    bool (*probe_path)(const std::wstring &path) = nullptr;
    // FA15.13：声明式扩展名、探测层级/优先级与纯数据选项 Schema
    std::vector<std::string> extensions;
    ProbeTier probe_tier = ProbeTier::FileSystem;
    int32_t probe_priority = 100;
    std::vector<BackendOptionSpec> options;
};

/// 注册或更新一个通用后端描述符（按 name 小写/精确匹配，覆盖同名项）。
VFSBRIDGE_API void vfsbridge_register_backend_desc(const BackendDescriptor &desc);

/// 按名称创建 Backend 实例；未注册或 creator 为空返回 nullptr。
VFSBRIDGE_API std::unique_ptr<Backend> vfsbridge_create_backend_by_name(
    const std::string &name, const std::wstring &path);

/// 按名称查询后端是否已注册（且 creator 非空）。
VFSBRIDGE_API bool vfsbridge_backend_registered_by_name(const std::string &name);

/// 按名称查询后端描述符；存在返回 true。
VFSBRIDGE_API bool vfsbridge_find_backend_desc(
    const std::string &name, BackendDescriptor *out);

/// 枚举当前已注册的全部后端描述符。
VFSBRIDGE_API std::vector<BackendDescriptor> vfsbridge_list_backends();

/// 返回枚举对应的规范后端名称（如 BackendType::Ntfs -> "ntfs"）。
VFSBRIDGE_API const char *vfsbridge_backend_type_name(BackendType type);

// ------------------------------------------------------------------
// 插件接口（插件 DLL 必须导出）
// ------------------------------------------------------------------

/// 插件初始化入口签名。宿主程序通过 GetProcAddress/dlsym 查找 "vfsbridge_plugin_init" 后调用。
/// 注意：此处仅声明函数指针类型，不声明带 dllimport 的原型，避免插件定义
/// `extern "C" __declspec(dllexport) void vfsbridge_plugin_init()` 时产生重声明告警。
using VfsbridgePluginInitFn = void (*)();
