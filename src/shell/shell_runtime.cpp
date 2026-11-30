#include "shell_runtime.h"
#include "runtime/manifest/plugin_manifest.h"
#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <vector>

namespace fastfs::shell {
namespace {
constexpr uint32_t kHandoffMagic = 0x31485346; // FSH1
constexpr size_t kMaxPath = 32768;
std::atomic<HMODULE> g_shell_module{nullptr};

struct CachedShellExtensions {
    std::mutex mu;
    std::wstring plugins_dir;
    bool loaded = false;
    FILETIME mtime{};
    DWORD size_lo = 0;
    DWORD size_hi = 0;
    std::vector<std::wstring> extensions;
};

CachedShellExtensions &shell_ext_cache()
{
    static CachedShellExtensions cache;
    return cache;
}

std::vector<std::wstring> compile_time_fallback_extensions()
{
    static constexpr const wchar_t *suffixes[] = {
#define VFSBRIDGE_FORMAT_EXTENSION(kind, suffix) suffix,
#include "fastfs_shell_extensions.inc"
#undef VFSBRIDGE_FORMAT_EXTENSION
    };
    std::vector<std::wstring> out;
    out.reserve(std::size(suffixes));
    for (const auto *suffix : suffixes) {
        out.emplace_back(suffix);
    }
    return out;
}

std::vector<std::wstring> resolve_shell_extensions(const std::wstring &plugins_dir)
{
    if (plugins_dir.empty()) return compile_time_fallback_extensions();
    const std::wstring manifest_path =
        plugins_dir + (plugins_dir.back() == L'\\' ? L"" : L"\\") + L"plugins.manifest";
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(manifest_path.c_str(), GetFileExInfoStandard, &fad) ||
        (fad.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return compile_time_fallback_extensions();
    }

    auto &cache = shell_ext_cache();
    std::lock_guard<std::mutex> lock(cache.mu);
    if (cache.loaded &&
        CompareStringOrdinal(cache.plugins_dir.c_str(), -1,
                             plugins_dir.c_str(), -1, TRUE) == CSTR_EQUAL &&
        cache.mtime.dwLowDateTime == fad.ftLastWriteTime.dwLowDateTime &&
        cache.mtime.dwHighDateTime == fad.ftLastWriteTime.dwHighDateTime &&
        cache.size_lo == fad.nFileSizeLow &&
        cache.size_hi == fad.nFileSizeHigh) {
        return cache.extensions;
    }

    manifest::PluginManifest pm;
    std::string err;
    if (!manifest::load_plugin_manifest(plugins_dir, &pm, &err)) {
        return compile_time_fallback_extensions();
    }
    std::vector<std::wstring> exts = manifest::list_shell_visible_extensions(pm);
    if (exts.empty()) {
        // 兼容无 metadata 字段的旧 3 列 plugins.manifest
        exts = compile_time_fallback_extensions();
    }
    cache.plugins_dir = plugins_dir;
    cache.mtime = fad.ftLastWriteTime;
    cache.size_lo = fad.nFileSizeLow;
    cache.size_hi = fad.nFileSizeHigh;
    cache.extensions = exts;
    cache.loaded = true;
    return exts;
}
struct HandoffHeader {
    uint32_t magic, version, total_size, path_size, suffix_size, timeout_ms;
    fastfs_request_key key;
    fastfs_mount_id mount_id;
};

bool utf8(const std::wstring &path, std::string *out) {
    if (path.empty() || path.size() > kMaxPath) return false;
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
                                   static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0 || size > static_cast<int>(kMaxPath)) return false;
    out->resize(size);
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
        static_cast<int>(path.size()), out->data(), size, nullptr, nullptr) == size;
}

bool local_path(const std::wstring &path) {
    if (path.size() < 4 || path.size() > kMaxPath ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || path[2] != L'\\') return false;
    for (size_t i = 0; i < path.size(); ++i) {
        wchar_t c = path[i];
        if (c < 32 || c == L'"' || c == L'<' || c == L'>' || c == L'|' ||
            c == L'*' || c == L'?' || (c == L':' && i != 1)) return false;
    }
    std::string bytes;
    return utf8(path, &bytes) && manager::open_mount_source_path_is_valid(bytes);
}

bool mount_valid(const AcceptedMount &mount) {
    if (!fastfs_request_key_is_valid(&mount.key) ||
        fastfs_runtime_id_is_zero(&mount.key.client_id) ||
        fastfs_runtime_id_is_zero(&mount.key.request_id) ||
        !fastfs_runtime_id_is_valid(&mount.mount_id) ||
        fastfs_runtime_id_is_zero(&mount.mount_id) || mount.mount_point.empty() ||
        mount.mount_point.size() > kMaxPath || mount.mount_point.find('\0') != std::string::npos)
        return false;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mount.mount_point.data(),
                                static_cast<int>(mount.mount_point.size()), nullptr, 0);
    if (n <= 0) return false;
    std::wstring path(n, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mount.mount_point.data(),
                         static_cast<int>(mount.mount_point.size()), path.data(), n);
    return local_path(path) && manager::open_mount_point_path_is_valid(mount.mount_point);
}
} // namespace

void set_shell_module(HMODULE module) noexcept {
    g_shell_module.store(module, std::memory_order_relaxed);
}

std::wstring module_directory(HMODULE module) {
    std::vector<wchar_t> path(32768);
    DWORD size = GetModuleFileNameW(module, path.data(), static_cast<DWORD>(path.size()));
    if (!size || size >= path.size()) return {};
    std::wstring result(path.data(), size);
    size_t slash = result.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : result.substr(0, slash);
}

bool selection_path_for_plugins_dir(IShellItemArray *items,
                                    const std::wstring &plugins_dir,
                                    std::wstring *out) {
    if (out) out->clear();
    if (!items || !out) return false;
    DWORD count = 0;
    if (FAILED(items->GetCount(&count)) || count != 1) return false;
    IShellItem *item = nullptr;
    if (FAILED(items->GetItemAt(0, &item)) || !item) return false;
    SFGAOF attributes = 0;
    HRESULT status = item->GetAttributes(SFGAO_FILESYSTEM | SFGAO_FOLDER | SFGAO_STREAM, &attributes);
    PWSTR raw = nullptr;
    // ZIP 可同时为 Shell folder 和 stream；只排除没有文件流的真实目录，不打开流内容。
    if (SUCCEEDED(status) && (attributes & SFGAO_FILESYSTEM) &&
        (!(attributes & SFGAO_FOLDER) || (attributes & SFGAO_STREAM)))
        status = item->GetDisplayName(SIGDN_FILESYSPATH, &raw);
    else status = E_INVALIDARG;
    item->Release();
    std::wstring path;
    if (SUCCEEDED(status) && raw) {
        size_t n = wcsnlen(raw, kMaxPath + 1);
        if (n <= kMaxPath) path.assign(raw, n);
    }
    CoTaskMemFree(raw);
    if (!local_path(path)) return false;
    const wchar_t root[] = {path[0], L':', L'\\', 0};
    UINT drive = GetDriveTypeW(root);
    if (drive != DRIVE_FIXED && drive != DRIVE_REMOVABLE && drive != DRIVE_CDROM && drive != DRIVE_RAMDISK)
        return false;
    const std::vector<std::wstring> suffixes = resolve_shell_extensions(plugins_dir);
    for (const auto &suffix : suffixes) {
        const size_t n = suffix.size();
        if (path.size() >= n && _wcsicmp(path.c_str() + path.size() - n, suffix.c_str()) == 0) {
            *out = std::move(path);
            return true;
        }
    }
    return false;
}

bool selection_path(IShellItemArray *items, std::wstring *out) {
    std::wstring plugins_dir;
    const std::wstring mod_dir = module_directory(g_shell_module.load(std::memory_order_relaxed));
    if (!mod_dir.empty()) {
        plugins_dir = mod_dir + L"\\plugins";
    }
    return selection_path_for_plugins_dir(items, plugins_dir, out);
}

bool launch_open_helper(const AcceptedMount &mount, const ClientOptions &options,
                        uint32_t ready_timeout_ms, HANDLE *child_process) {
    if (child_process) *child_process = nullptr;
    if (!mount_valid(mount) || options.product_directory.empty() || ready_timeout_ms == 0 ||
        ready_timeout_ms > 300000) return false;
    std::wstring suffix;
#ifdef FASTFS_SHELL_TEST_HOOKS
    suffix = options.test_namespace_suffix;
    const wchar_t *helper = L"\\fastfs-shell-open-test.exe";
#else
    if (!options.test_namespace_suffix.empty()) return false;
    const wchar_t *helper = L"\\plyfs-shell-open.exe";
#endif
    if (!manager::manager_instance_namespace_suffix_is_valid(suffix)) return false;
    HandoffHeader header{};
    header.magic = kHandoffMagic;
    header.version = 1;
    header.path_size = static_cast<uint32_t>(mount.mount_point.size());
    header.suffix_size = static_cast<uint32_t>(suffix.size() * sizeof(wchar_t));
    header.total_size = sizeof(header) + header.path_size + header.suffix_size;
    header.timeout_ms = ready_timeout_ms;
    header.key = mount.key;
    header.mount_id = mount.mount_id;
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, FALSE};
    HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0,
                                        header.total_size, nullptr);
    if (!section) return false;
    void *view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, header.total_size);
    if (!view) { CloseHandle(section); return false; }
    std::memcpy(view, &header, sizeof(header));
    auto *bytes = static_cast<uint8_t *>(view) + sizeof(header);
    std::memcpy(bytes, mount.mount_point.data(), header.path_size);
    if (header.suffix_size) std::memcpy(bytes + header.path_size, suffix.data(), header.suffix_size);
    UnmapViewOfFile(view);
    HANDLE inherited = nullptr;
    BOOL duplicated = DuplicateHandle(GetCurrentProcess(), section, GetCurrentProcess(),
                                       &inherited, FILE_MAP_READ, TRUE, 0);
    CloseHandle(section);
    if (!duplicated) return false;
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<uint8_t> attributes(size);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
    bool initialized = InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &size) != FALSE;
    bool ok = initialized && UpdateProcThreadAttribute(startup.lpAttributeList, 0,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherited, sizeof(inherited), nullptr, nullptr);
    PROCESS_INFORMATION process{};
    const std::wstring executable = options.product_directory + helper;
    std::wstring command = L"\"" + executable + L"\" --handoff " +
        std::to_wstring(reinterpret_cast<uintptr_t>(inherited));
    if (ok) ok = CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr,
        options.product_directory.c_str(), &startup.StartupInfo, &process) != FALSE;
    if (initialized) DeleteProcThreadAttributeList(startup.lpAttributeList);
    CloseHandle(inherited);
    if (!ok) return false;
    CloseHandle(process.hThread);
    if (child_process) *child_process = process.hProcess;
    else CloseHandle(process.hProcess);
    return true;
}

bool launch_notify_error_helper(const std::wstring &product_directory,
                                const wchar_t *reason) noexcept {
#ifdef FASTFS_SHELL_TEST_HOOKS
    (void)product_directory;
    (void)reason;
    return false;
#else
    if (product_directory.empty() || !reason || !*reason) return false;
    try {
        const std::wstring executable = product_directory + L"\\plyfs-shell-open.exe";
        std::wstring command = L"\"" + executable + L"\" --notify " + reason;
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, product_directory.c_str(),
                           &startup, &process)) {
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            return true;
        }
    } catch (...) {
    }
    return false;
#endif
}

bool read_handoff(HANDLE section, AcceptedMount *mount, ClientOptions *options,
                   uint32_t *ready_timeout_ms) {
    if (!mount || !options || !ready_timeout_ms || !section || section == INVALID_HANDLE_VALUE) return false;
    *mount = {};
    *options = {};
    *ready_timeout_ms = 0;
    void *view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, sizeof(HandoffHeader));
    if (!view) return false;
    HandoffHeader header{};
    std::memcpy(&header, view, sizeof(header));
    UnmapViewOfFile(view);
    if (header.magic != kHandoffMagic || header.version != 1 || !header.path_size ||
        header.path_size > kMaxPath || header.suffix_size > 128 || header.suffix_size % sizeof(wchar_t) ||
        header.total_size != sizeof(header) + header.path_size + header.suffix_size ||
        header.timeout_ms == 0 || header.timeout_ms > 300000) return false;
#ifndef FASTFS_SHELL_TEST_HOOKS
    if (header.suffix_size) return false;
#endif
    view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, header.total_size);
    if (!view) return false;
    const auto *bytes = static_cast<const char *>(view) + sizeof(header);
    AcceptedMount candidate{header.key, header.mount_id, std::string(bytes, header.path_size)};
    std::wstring suffix(header.suffix_size / sizeof(wchar_t), L'\0');
    if (header.suffix_size) std::memcpy(suffix.data(), bytes + header.path_size, header.suffix_size);
    UnmapViewOfFile(view);
    if (!mount_valid(candidate) || !manager::manager_instance_namespace_suffix_is_valid(suffix)) return false;
    *mount = std::move(candidate);
    options->allow_bootstrap = false;
    options->test_namespace_suffix = std::move(suffix);
    *ready_timeout_ms = header.timeout_ms;
    return true;
}
} // namespace fastfs::shell
