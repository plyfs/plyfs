/**
 * @file vfsbridge.cpp
 *
 * VFS Frontend 工厂 — 注册表 + 实例创建（MIT 纯净核心）。
 *
 * 插件化设计（许可证隔离）：
 *   - 本 DLL **零 GPL 接触**：不链接 WinFsp、不 LoadLibrary WinFsp、
 *     不调用任何 WinFsp API。WinFsp 支持完全在独立插件 DLL 中。
 *   - 插件 DLL（如 winfsp-frontend.dll）导出 vfsbridge_plugin_init()，
 *     内部调用 vfsbridge_register() 注册自己 + 自带可用性检测。
 *   - 宿主程序（dwarfs-union.exe）加载插件 DLL 并调用其 init。
 *
 * 运行时选择逻辑（Auto）：
 *   1. ProjFS（若 prjflt.sys 已安装且已注册插件）
 *   2. WinFsp（若插件可用性检测通过且已注册）
 *
 * 许可证：MIT（可被任意闭源商业软件链接）
 */

#include "vfsbridge.h"
#include <algorithm>
#include <cctype>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

// ------------------------------------------------------------------
// 注册表（函数内静态 = 延迟初始化，避免跨翻译单元静态初始化顺序问题）
// ------------------------------------------------------------------
struct FrontendReg {
    VfsFrontendCreator creator;
    VfsFrontendAvailable available;
};

static std::mutex &registry_mutex() {
    static std::mutex mu;
    return mu;
}

static auto &registry() {
    static std::map<FrontendType, FrontendReg> r;
    return r;
}

static auto &named_frontend_registry() {
    static std::map<std::string, FrontendReg> r;
    return r;
}

static std::string normalize_frontend_name(const char *name) {
    if (!name) return {};
    std::string out(name);
    for (char &ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

void vfsbridge_register(
    FrontendType type,
    VfsFrontendCreator creator,
    VfsFrontendAvailable available_fn)
{
    if (!creator)
        return;
    std::lock_guard<std::mutex> lk(registry_mutex());
    registry()[type] = {creator, available_fn};
}

void vfsbridge_register_frontend_by_name(
    const char *name,
    VfsFrontendCreator creator,
    VfsFrontendAvailable available_fn)
{
    if (!name || !creator)
        return;
    std::string key = normalize_frontend_name(name);
    if (key.empty() || key == "auto" || key == "winfsp" || key == "projfs" || key == "dokan")
        return;
    std::lock_guard<std::mutex> lk(registry_mutex());
    named_frontend_registry()[std::move(key)] = {creator, available_fn};
}

extern "C" void vfsbridge_register_named_frontend_c(
    const char *name,
    VfsFrontendCreator creator,
    VfsFrontendAvailable available_fn)
{
    vfsbridge_register_frontend_by_name(name, creator, available_fn);
}

// ------------------------------------------------------------------
// Backend 注册表
// ------------------------------------------------------------------
static std::string normalize_backend_name(const std::string &name) {
    std::string out = name;
    for (char &ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

const char *vfsbridge_backend_type_name(BackendType type) {
    switch (type) {
    case BackendType::Ntfs:     return "ntfs";
    case BackendType::Dwarfs:   return "dwarfs";
    case BackendType::Archive:  return "archive";
    case BackendType::SquashFS: return "squashfs";
    case BackendType::GitFs:    return "gitfs";
    default:                    return "unknown";
    }
}

static auto &backend_registry() {
    static std::map<BackendType, BackendCreator> r;
    return r;
}

static auto &backend_desc_registry() {
    static std::map<std::string, BackendDescriptor> r;
    return r;
}

void vfsbridge_register_backend_desc(const BackendDescriptor &desc) {
    if (desc.name.empty() || !desc.creator)
        return;
    BackendDescriptor copy = desc;
    copy.name = normalize_backend_name(desc.name);
    std::lock_guard<std::mutex> lk(registry_mutex());
    backend_desc_registry()[copy.name] = std::move(copy);
}

void vfsbridge_register_backend(BackendType type, BackendCreator creator) {
    if (!creator)
        return;
    {
        std::lock_guard<std::mutex> lk(registry_mutex());
        backend_registry()[type] = creator;
    }
    BackendDescriptor desc;
    desc.name = vfsbridge_backend_type_name(type);
    desc.creator = creator;
    desc.probe_tier = ProbeTier::FileSystem;
    switch (type) {
    case BackendType::Ntfs:
        desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE;
        desc.probe_priority = 100;
        break;
    case BackendType::Dwarfs:
        desc.plugin_dll = L"dwarfs-backend.dll";
        desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_SHELL_VISIBLE;
        desc.extensions = {".dwarfs"};
        desc.probe_priority = 200;
        break;
    case BackendType::Archive:
        desc.plugin_dll = L"archive-backend.dll";
        desc.capabilities =
            BACKEND_CAP_READONLY | BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
        desc.extensions = {
            ".7z",   ".ar",      ".bz2",     ".cab",      ".cpio",     ".gz",
            ".iso",  ".lz4",     ".lzh",     ".rar",      ".tar",      ".tgz",
            ".tbz",  ".tbz2",    ".txz",     ".tzst",     ".xz",       ".zip",
            ".zst",  ".tar.gz",  ".tar.bz2", ".tar.lz4",  ".tar.xz",   ".tar.zst",
        };
        desc.probe_priority = 50;
        break;
    case BackendType::SquashFS:
        desc.plugin_dll = L"squashfs-backend.dll";
        desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_SHELL_VISIBLE;
        desc.extensions = {".squashfs", ".sqsh"};
        desc.probe_priority = 170;
        break;
    case BackendType::GitFs:
        desc.plugin_dll = L"git-backend.dll";
        desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_DYNAMIC_METADATA;
        desc.probe_priority = 190;
        break;
    default:
        desc.capabilities = BACKEND_CAP_READONLY;
        break;
    }
    vfsbridge_register_backend_desc(desc);
}

std::unique_ptr<Backend> vfsbridge_create_backend(
    BackendType type, const std::wstring &path)
{
    BackendCreator creator = nullptr;
    {
        std::lock_guard<std::mutex> lk(registry_mutex());
        auto it = backend_registry().find(type);
        if (it == backend_registry().end() || !it->second)
            return nullptr;
        creator = it->second;
    }
    return creator(path);
}

bool vfsbridge_backend_registered(BackendType type) {
    std::lock_guard<std::mutex> lk(registry_mutex());
    auto it = backend_registry().find(type);
    return it != backend_registry().end() && it->second != nullptr;
}

std::unique_ptr<Backend> vfsbridge_create_backend_by_name(
    const std::string &name, const std::wstring &path)
{
    const std::string key = normalize_backend_name(name);
    BackendCreator creator = nullptr;
    {
        std::lock_guard<std::mutex> lk(registry_mutex());
        auto it = backend_desc_registry().find(key);
        if (it == backend_desc_registry().end() || !it->second.creator)
            return nullptr;
        creator = it->second.creator;
    }
    return creator(path);
}

bool vfsbridge_backend_registered_by_name(const std::string &name) {
    const std::string key = normalize_backend_name(name);
    std::lock_guard<std::mutex> lk(registry_mutex());
    auto it = backend_desc_registry().find(key);
    return it != backend_desc_registry().end() && it->second.creator != nullptr;
}

bool vfsbridge_find_backend_desc(
    const std::string &name, BackendDescriptor *out)
{
    const std::string key = normalize_backend_name(name);
    std::lock_guard<std::mutex> lk(registry_mutex());
    auto it = backend_desc_registry().find(key);
    if (it == backend_desc_registry().end())
        return false;
    if (out)
        *out = it->second;
    return true;
}

std::vector<BackendDescriptor> vfsbridge_list_backends() {
    std::lock_guard<std::mutex> lk(registry_mutex());
    std::vector<BackendDescriptor> out;
    out.reserve(backend_desc_registry().size());
    for (const auto &kv : backend_desc_registry()) {
        out.push_back(kv.second);
    }
    return out;
}

// ------------------------------------------------------------------
// 可用性检测（仅系统组件探测，无任何 GPL 接触）
// ------------------------------------------------------------------

// 前端可用性：优先用插件提供的检测；无检测则视为可用
static bool frontend_available(FrontendType type) {
    VfsFrontendAvailable available_fn = nullptr;
    {
        std::lock_guard<std::mutex> lk(registry_mutex());
        auto it = registry().find(type);
        if (it == registry().end() || !it->second.creator)
            return false;
        available_fn = it->second.available;
    }
    if (available_fn)
        return available_fn();
    return true;
}

// ------------------------------------------------------------------
// 工厂
// ------------------------------------------------------------------

bool vfsbridge_available(FrontendType type) {
    switch (type) {
    case FrontendType::WinFsp: return frontend_available(FrontendType::WinFsp);
    case FrontendType::ProjFs: return frontend_available(FrontendType::ProjFs);
    case FrontendType::Dokan: return frontend_available(FrontendType::Dokan);
    case FrontendType::Auto:
        return frontend_available(FrontendType::ProjFs) ||
               frontend_available(FrontendType::WinFsp) ||
               frontend_available(FrontendType::Dokan);
    default: return false;
    }
}

const char *vfsbridge_type_name(FrontendType type) {
    switch (type) {
    case FrontendType::Auto:   return "auto";
    case FrontendType::WinFsp: return "winfsp";
    case FrontendType::ProjFs: return "projfs";
    case FrontendType::Dokan:  return "dokan";
    default:                   return "unknown";
    }
}

std::unique_ptr<VfsFrontend> create_vfsbridge(
    FrontendType type,
    const FrontendConfig &config,
    std::string *error_out)
{
    auto fail = [&](const char *msg) {
        if (error_out) *error_out = msg;
        return std::unique_ptr<VfsFrontend>(nullptr);
    };

    // Auto：按优先级选择可用的前端
    // Dokan 优先级最高（真零盘写入、部分读不触发整文件水合、原生只读/COW）；
    // ProjFS 作为零三方驱动兜底（preopened_readonly_lower 仍固定要求 ProjFS）；
    // WinFsp 作为备选。单层可写或自定义 upper 后端不由 ProjFS 承载。
    const bool needs_writable_backend_frontend =
        config.single_layer_writable ||
        (!config.upper_backend_name.empty() &&
         normalize_backend_name(config.upper_backend_name) != "ntfs");

    FrontendType resolved = type;
    if (type == FrontendType::Auto) {
        if (config.preopened_readonly_lower) {
            if (frontend_available(FrontendType::ProjFs))
                resolved = FrontendType::ProjFs;
            else
                return fail("preopened readonly lower requires ProjFS");
        } else if (frontend_available(FrontendType::Dokan)) {
            resolved = FrontendType::Dokan;
        } else if (!needs_writable_backend_frontend &&
                   frontend_available(FrontendType::ProjFs)) {
            resolved = FrontendType::ProjFs;
        } else if (frontend_available(FrontendType::WinFsp)) {
            resolved = FrontendType::WinFsp;
        } else {
            return fail("no filesystem frontend available");
        }
    }

    if (needs_writable_backend_frontend && resolved == FrontendType::ProjFs)
        return fail("single-layer writable backend is not supported by ProjFS");

    if (config.preopened_readonly_lower && resolved != FrontendType::ProjFs)
        return fail("preopened readonly lower requires ProjFS");

    VfsFrontendCreator creator = nullptr;
    {
        std::lock_guard<std::mutex> lk(registry_mutex());
        auto it = registry().find(resolved);
        if (it == registry().end() || !it->second.creator) {
            if (error_out) *error_out = std::string("frontend not registered: ") +
                                         vfsbridge_type_name(resolved);
            return nullptr;
        }
        creator = it->second.creator;
    }
    return creator(config);
}

bool vfsbridge_frontend_name_available(const char *name) {
    std::string key = normalize_frontend_name(name);
    if (key.empty()) return false;
    if (key == "auto") return vfsbridge_available(FrontendType::Auto);
    if (key == "winfsp") return vfsbridge_available(FrontendType::WinFsp);
    if (key == "projfs") return vfsbridge_available(FrontendType::ProjFs);
    if (key == "dokan") return vfsbridge_available(FrontendType::Dokan);

    VfsFrontendAvailable avail = nullptr;
    {
        std::lock_guard<std::mutex> lk(registry_mutex());
        auto it = named_frontend_registry().find(key);
        if (it == named_frontend_registry().end() || !it->second.creator)
            return false;
        avail = it->second.available;
    }
    return avail ? avail() : true;
}

std::unique_ptr<VfsFrontend> create_vfsbridge_by_name(
    const char *name,
    const FrontendConfig &config,
    std::string *error_out)
{
    std::string key = normalize_frontend_name(name);
    if (key == "auto") return create_vfsbridge(FrontendType::Auto, config, error_out);
    if (key == "winfsp") return create_vfsbridge(FrontendType::WinFsp, config, error_out);
    if (key == "projfs") return create_vfsbridge(FrontendType::ProjFs, config, error_out);
    if (key == "dokan") return create_vfsbridge(FrontendType::Dokan, config, error_out);

    if (key.empty()) {
        if (error_out) *error_out = "empty frontend name";
        return nullptr;
    }

    VfsFrontendCreator creator = nullptr;
    VfsFrontendAvailable avail = nullptr;
    {
        std::lock_guard<std::mutex> lk(registry_mutex());
        auto it = named_frontend_registry().find(key);
        if (it == named_frontend_registry().end() || !it->second.creator) {
            if (error_out) *error_out = std::string("frontend not registered: ") + key;
            return nullptr;
        }
        creator = it->second.creator;
        avail = it->second.available;
    }
    if (avail && !avail()) {
        if (error_out) *error_out = std::string("frontend not available: ") + key;
        return nullptr;
    }
    return creator(config);
}

std::vector<std::string> vfsbridge_registered_frontend_names() {
    std::vector<std::string> out;
    std::lock_guard<std::mutex> lk(registry_mutex());
    out.reserve(named_frontend_registry().size());
    for (const auto &kv : named_frontend_registry()) {
        if (kv.second.creator) out.push_back(kv.first);
    }
    return out;
}
