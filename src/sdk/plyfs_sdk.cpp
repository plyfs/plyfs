/**
 * @file plyfs_sdk.cpp
 * @brief Cross-platform UTF-8 C11 SDK shared library implementing `plyfs_vfs_c.h`.
 */

#ifndef PLYFS_SDK_BUILD
#define PLYFS_SDK_BUILD 1
#endif

#include "vfsbridge/plyfs_vfs_c.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/frontend_pipeline.h"
#include "vfsbridge/fuse_ops_adapter.h"
#include "vfsbridge/plyfs_path.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"

#ifdef PLYFS_SDK_HAS_BACKENDS
#include <common/block_image_port.h>
#include <common/http_range_port.h>
#include <common/network_url_auth.h>
#include <common/posix_image_factory.h>
#if defined(PLYFS_SDK_HAS_EXTRACT) || !defined(_WIN32)
#include <common/posix_image_extract.h>
#endif
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "contracts/fastfs_runtime_contract.h"
#include "runtime/manifest/plugin_manifest.h"
#include "runtime/mount_plan/format_probe.h"
#include "runtime/plugin/plugin_loader.h"
#else
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
#include "frontends/fuse3/fuse3_posix_bridge.h"
#include "frontends/fuse3/lower_source.h"
#include "frontends/fuse3/overlay_store.h"
#include "frontends/fuse3/readonly_lower.h"
#ifdef PLYFS_SDK_HAS_BACKENDS
#include "frontends/fuse3/image_lower.h"
#endif
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
#include "frontends/nfs3/nfs3_loopback_server.h"
#endif

#include "frontends/fuse_wire/fuse_wire_posix_fs.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

struct plyfs_vfs_t {
    std::unique_ptr<plyfs::PosixFsOps> fs;
    std::string detected_format;
};

struct plyfs_vfs_file_t {
    plyfs_vfs_t *vfs = nullptr;
    void *fh = nullptr;
};

struct plyfs_mount_handle_t {
    std::string frontend;
    std::string target;
#ifdef _WIN32
    std::unique_ptr<FrontendPipeline> pipeline;
#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    std::unique_ptr<plyfs_fuse::Fuse3PosixMount> fuse_mount;
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
    std::unique_ptr<plyfs_nfs3::Nfs3PosixMount> nfs3_mount;
#endif
};

namespace {

constexpr const char *kSdkVersion = "0.7.0";

thread_local std::string g_last_error;

plyfs_error_t set_err(plyfs_error_t err, const std::string &msg) {
    g_last_error = msg;
    return err;
}

plyfs_error_t clear_ok() {
    g_last_error.clear();
    return PLYFS_OK;
}

std::string to_lower_ascii(std::string s) {
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

plyfs_error_t errno_to_plyfs_err(int rc) noexcept {
    if (rc == 0) return PLYFS_OK;
    if (rc < 0) rc = -rc;
    if (rc == ENOENT) return PLYFS_ERR_NOT_FOUND;
    if (rc == EEXIST) return PLYFS_ERR_ALREADY_EXISTS;
    if (rc == EACCES || rc == EPERM || rc == EROFS) return PLYFS_ERR_ACCESS_DENIED;
    if (rc == EINVAL || rc == ENAMETOOLONG || rc == EISDIR || rc == ENOTDIR) {
        return PLYFS_ERR_INVALID_ARGUMENT;
    }
    if (rc == ENOTSUP || rc == ENOSYS
#ifdef EOPNOTSUPP
        || rc == EOPNOTSUPP
#endif
    ) {
        return PLYFS_ERR_UNSUPPORTED;
    }
    if (rc == ENOMEM || rc == EMFILE || rc == ENFILE || rc == ENOSPC) {
        return PLYFS_ERR_OUT_OF_RESOURCES;
    }
    return PLYFS_ERR_IO_ERROR;
}

bool normalize_vfs_rel(const char *path_utf8, std::string *out) {
    if (!out) return false;
    if (!path_utf8 || path_utf8[0] == '\0') {
        out->clear();
        return true;
    }
    return plyfs::sanitize_relative_vfs_path(path_utf8, out, /*enforce_windows_rules=*/false);
}

void fill_vfs_stat_from_posix(const plyfs::PosixStat &pst, plyfs_vfs_stat_t *out) noexcept {
    std::memset(out, 0, sizeof(*out));
    out->size = pst.is_dir ? 0 : pst.size;
    out->blocks = pst.blocks > 0 ? pst.blocks : ((out->size + 511ULL) / 512ULL);
    out->atime_ns = pst.atime_ns;
    out->mtime_ns = pst.mtime_ns;
    out->ctime_ns = pst.ctime_ns;
    uint32_t mode = pst.mode;
    if ((mode & S_IFMT) == 0) {
        if (pst.is_dir) {
            mode = S_IFDIR | (mode ? (mode & 07777u) : 0555u);
        } else if (pst.is_symlink) {
            mode = S_IFLNK | (mode ? (mode & 07777u) : 0777u);
        } else {
            mode = S_IFREG | (mode ? (mode & 07777u) : 0444u);
        }
    }
    out->mode = mode;
    out->nlink = pst.nlink > 0 ? pst.nlink : (pst.is_dir ? 2u : 1u);
    out->uid = pst.uid;
    out->gid = pst.gid;
    out->ino = pst.ino;
    out->is_dir = pst.is_dir ? 1u : 0u;
    out->is_symlink = pst.is_symlink ? 1u : 0u;
}

#ifdef _WIN32

bool utf8_to_wide(const std::string &utf8, std::wstring *out) {
    if (!out) return false;
    out->clear();
    if (utf8.empty()) return true;
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                      utf8.data(), static_cast<int>(utf8.size()),
                                      nullptr, 0);
    if (n <= 0) return false;
    out->resize(static_cast<size_t>(n));
    const int got = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                        utf8.data(), static_cast<int>(utf8.size()),
                                        out->data(), n);
    return got == n;
}

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0,
                                      w.data(), static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0,
                        w.data(), static_cast<int>(w.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring sdk_module_directory() {
    HMODULE hm = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&sdk_module_directory), &hm) ||
        !hm) {
        return {};
    }
    std::vector<wchar_t> buf(1024);
    for (;;) {
        const DWORD len = GetModuleFileNameW(hm, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size() - 1) {
            std::wstring full(buf.data(), len);
            const size_t slash = full.find_last_of(L"\\/");
            return slash == std::wstring::npos ? std::wstring() : full.substr(0, slash);
        }
        if (buf.size() >= 32768) return {};
        buf.resize(buf.size() * 2);
    }
}

bool win_file_exists(const std::wstring &p) {
    const DWORD attrs = GetFileAttributesW(p.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring win_get_env_wide(const wchar_t *name) {
    wchar_t buf[4096]{};
    const DWORD n = GetEnvironmentVariableW(name, buf, 4096);
    if (n > 0 && n < 4096) {
        return std::wstring(buf, n);
    }
    return {};
}

std::wstring sdk_plugins_directory() {
    // 1. Explicit environment variable override.
    for (const wchar_t *env_name : {L"PLYFS_PLUGIN_DIR", L"PLYFS_PLUGINS_DIR"}) {
        const std::wstring env_dir = win_get_env_wide(env_name);
        if (!env_dir.empty()) {
            return env_dir;
        }
    }

    std::vector<std::wstring> candidates;
    // 2. Alongside plyfs-sdk.dll (sdk/bin/plugins or sdk/bin).
    const std::wstring mod_dir = sdk_module_directory();
    if (!mod_dir.empty()) {
        candidates.push_back(mod_dir + L"\\plugins");
        candidates.push_back(mod_dir);
    }
    // 3. Alongside the host executable.
    const std::wstring exe_dir = fastfs::runtime::PluginLoader::executable_plugin_directory();
    if (!exe_dir.empty()) {
        candidates.push_back(exe_dir);
    }
    // 4. Standard PlyFS installation locations (%ProgramFiles%, %LOCALAPPDATA%).
    for (const wchar_t *root_env : {L"ProgramFiles", L"LOCALAPPDATA"}) {
        const std::wstring root = win_get_env_wide(root_env);
        if (!root.empty()) {
            candidates.push_back(root + L"\\PlyFS\\plugins");
            candidates.push_back(root + L"\\PlyFS\\bin\\plugins");
        }
    }

    for (const auto &dir : candidates) {
        if (win_file_exists(dir + L"\\plugins.manifest")) {
            return dir;
        }
    }
    if (!mod_dir.empty()) {
        return mod_dir + L"\\plugins";
    }
    return exe_dir;
}

bool ensure_win32_plugin_loaded(const std::wstring &dll_name,
                                bool allow_missing,
                                std::string *err_out) {
    if (dll_name.empty()) return true;
    static std::mutex mu;
    std::lock_guard<std::mutex> lk(mu);
    static bool preloaded_siblings = false;
    if (!preloaded_siblings) {
        preloaded_siblings = true;
        const std::wstring mod_dir = sdk_module_directory();
        if (!mod_dir.empty()) {
            const std::wstring overlay_dll = mod_dir + L"\\plyfs-overlay.dll";
            if (win_file_exists(overlay_dll)) {
                (void)LoadLibraryExW(overlay_dll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
            }
        }
    }
    // Intentionally heap-allocated and retained for process lifetime to avoid
    // calling FreeLibrary() during DLL_PROCESS_DETACH loader-lock teardown.
    static fastfs::runtime::PluginLoader *loader =
        new fastfs::runtime::PluginLoader(sdk_plugins_directory());
    fastfs::runtime::PluginLoadResult res{};
    return loader->load_fixed(dll_name, allow_missing, &res, err_out);
}

void ensure_win32_frontends_loaded(const std::string &requested_frontend,
                                   std::string *err_out) {
    if (requested_frontend == "winfsp") {
        ensure_win32_plugin_loaded(L"winfsp-frontend.dll", false, err_out);
    } else if (requested_frontend == "dokan") {
        ensure_win32_plugin_loaded(L"dokany-frontend.dll", false, err_out);
    } else if (requested_frontend == "projfs") {
        ensure_win32_plugin_loaded(L"projfs-frontend.dll", false, err_out);
    } else {
        std::string ignored;
        ensure_win32_plugin_loaded(L"winfsp-frontend.dll", true, &ignored);
        ensure_win32_plugin_loaded(L"dokany-frontend.dll", true, &ignored);
        ensure_win32_plugin_loaded(L"projfs-frontend.dll", true, &ignored);
    }
}

bool create_directories_wide(const std::wstring &path) {
    if (path.empty()) return false;
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    std::wstring clean = path;
    for (wchar_t &c : clean) {
        if (c == L'/') c = L'\\';
    }
    while (clean.size() > 3 && clean.back() == L'\\') {
        clean.pop_back();
    }
    const size_t slash = clean.find_last_of(L'\\');
    if (slash != std::wstring::npos && slash > 0) {
        const std::wstring parent = clean.substr(0, slash);
        if (!(parent.size() == 2 && parent[1] == L':')) {
            if (!create_directories_wide(parent)) return false;
        }
    }
    if (CreateDirectoryW(clean.c_str(), nullptr)) return true;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        attrs = GetFileAttributesW(clean.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    return false;
}

bool is_drive_letter_target(const std::wstring &p) {
    if (p.size() < 2 || p[1] != L':') return false;
    const wchar_t c = p[0];
    if (!((c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z'))) return false;
    return p.size() == 2 || (p.size() == 3 && (p[2] == L'\\' || p[2] == L'/'));
}

std::wstring absolutize_spec_if_local(const std::wstring &spec) {
    // Preserve URLs (e.g., http://, https://, sftp://)
    if (spec.find(L"://") != std::wstring::npos) return spec;
    const size_t hash_pos = spec.find(L'#');
    const std::wstring base = (hash_pos == std::wstring::npos) ? spec : spec.substr(0, hash_pos);
    const std::wstring suffix = (hash_pos == std::wstring::npos) ? std::wstring() : spec.substr(hash_pos);
    if (base.empty()) return spec;
    const DWORD needed = GetFullPathNameW(base.c_str(), 0, nullptr, nullptr);
    if (needed == 0) return spec;
    std::wstring full(needed, L'\0');
    const DWORD got = GetFullPathNameW(base.c_str(), needed, full.data(), nullptr);
    if (got == 0 || got >= needed) return spec;
    full.resize(got);
    return full + suffix;
}

std::wstring absolutize_target_if_dir(const std::wstring &target) {
    if (is_drive_letter_target(target)) {
        return std::wstring(1, target[0]) + L":";
    }
    const DWORD needed = GetFullPathNameW(target.c_str(), 0, nullptr, nullptr);
    if (needed == 0) return target;
    std::wstring full(needed, L'\0');
    const DWORD got = GetFullPathNameW(target.c_str(), needed, full.data(), nullptr);
    if (got == 0 || got >= needed) return target;
    full.resize(got);
    while (full.size() > 3 && full.back() == L'\\') {
        full.pop_back();
    }
    return full;
}

int64_t filetime_to_ns(uint64_t ft) noexcept {
    static constexpr uint64_t kEpochDiff100Ns = 116444736000000000ULL;
    if (ft <= kEpochDiff100Ns) return 0;
    return static_cast<int64_t>((ft - kEpochDiff100Ns) * 100ULL);
}

std::wstring posix_rel_to_win_rel(const char *path_utf8) {
    std::string clean;
    if (!normalize_vfs_rel(path_utf8, &clean)) return {};
    std::wstring w;
    if (!utf8_to_wide(clean, &w)) return {};
    for (wchar_t &c : w) {
        if (c == L'/') c = L'\\';
    }
    return w;
}

class BackendToPosixFsOps final : public plyfs::PosixFsOps {
public:
    explicit BackendToPosixFsOps(std::unique_ptr<Backend> bk) : bk_(std::move(bk)) {}

    int stat(const char *path, plyfs::PosixStat *out) override {
        if (!bk_) return EIO;
        std::string clean;
        if (!normalize_vfs_rel(path, &clean)) return EINVAL;
        std::wstring w;
        if (!utf8_to_wide(clean, &w)) return EINVAL;
        for (wchar_t &c : w) {
            if (c == L'/') c = L'\\';
        }
        FileStat fst{};
        const int rc = bk_->stat(w, &fst);
        if (rc != 0) return rc;
        if (out) {
            *out = plyfs::PosixStat{};
            out->is_dir = fst.is_directory || (fst.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            out->is_symlink = (fst.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            const bool ro = bk_->is_readonly() || (fst.attributes & FILE_ATTRIBUTE_READONLY) != 0;
            if (out->is_dir) {
                out->mode = S_IFDIR | (ro ? 0555u : 0755u);
                out->nlink = 2;
                out->size = 0;
            } else if (out->is_symlink) {
                out->mode = S_IFLNK | 0777u;
                out->nlink = 1;
                out->size = fst.file_size;
            } else {
                out->mode = S_IFREG | (ro ? 0444u : 0644u);
                out->nlink = 1;
                out->size = fst.file_size;
            }
            out->blocks = (out->size + 511ULL) / 512ULL;
            out->ino = fst.index_number;
            out->atime_ns = filetime_to_ns(fst.last_access_time);
            out->mtime_ns = filetime_to_ns(fst.last_write_time);
            out->ctime_ns = filetime_to_ns(fst.creation_time);
        }
        return 0;
    }

    int open(const char *path, bool writeable, void **fh_out) override {
        if (!bk_ || !fh_out) return EINVAL;
        std::string clean;
        if (!normalize_vfs_rel(path, &clean)) return EINVAL;
        std::wstring w;
        if (!utf8_to_wide(clean, &w)) return EINVAL;
        for (wchar_t &c : w) {
            if (c == L'/') c = L'\\';
        }
        FileHandle fh = nullptr;
        const int rc = bk_->open(w, &fh, writeable);
        if (rc == 0) *fh_out = fh;
        return rc;
    }

    int create(const char *, uint32_t, void **) override { return EROFS; }

    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override {
        if (!bk_) return EIO;
        return bk_->read(fh, buf, size, offset, bytes_read);
    }

    int write(void *, const void *, size_t, uint64_t, size_t *) override { return EROFS; }

    int close(void *fh) override {
        if (!bk_) return EIO;
        return bk_->close(fh);
    }

    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override {
        if (!bk_ || !out) return EINVAL;
        std::string clean;
        if (!normalize_vfs_rel(path, &clean)) return EINVAL;
        std::wstring w;
        if (!utf8_to_wide(clean, &w)) return EINVAL;
        for (wchar_t &c : w) {
            if (c == L'/') c = L'\\';
        }
        std::vector<DirEntry> entries;
        const int rc = bk_->readdir(w, &entries);
        if (rc != 0) return rc;
        out->clear();
        out->reserve(entries.size());
        for (const auto &de : entries) {
            plyfs::PosixDirEntry pe{};
            pe.name = wide_to_utf8(de.name);
            if (pe.name.empty() || pe.name == "." || pe.name == "..") continue;
            pe.is_dir = (de.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            const bool is_sym = (de.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            const bool ro = bk_->is_readonly() || (de.attributes & FILE_ATTRIBUTE_READONLY) != 0;
            pe.mode = pe.is_dir ? (S_IFDIR | (ro ? 0555u : 0755u))
                                : (is_sym ? (S_IFLNK | 0777u)
                                          : (S_IFREG | (ro ? 0444u : 0644u)));
            pe.size = pe.is_dir ? 0 : de.file_size;
            pe.atime_ns = filetime_to_ns(de.last_access_time);
            pe.mtime_ns = filetime_to_ns(de.last_write_time);
            pe.ctime_ns = filetime_to_ns(de.creation_time);
            out->push_back(std::move(pe));
        }
        return 0;
    }

    int mkdir(const char *, uint32_t) override { return EROFS; }
    int unlink(const char *) override { return EROFS; }
    int rmdir(const char *) override { return EROFS; }
    int rename(const char *, const char *) override { return EROFS; }
    bool is_readonly() const override { return !bk_ || bk_->is_readonly(); }
    std::string root_utf8() const override { return bk_ ? wide_to_utf8(bk_->base_path()) : std::string(); }

private:
    std::unique_ptr<Backend> bk_;
};

// One-shot in-memory backend factory registry for WinFsp/Dokan mounting.
std::mutex g_mem_backend_mu;
std::unordered_map<std::wstring, std::unique_ptr<Backend>> g_mem_backends;
std::atomic<uint64_t> g_mem_backend_seq{1};

void ensure_mem_backend_registered() {
    static std::once_flag once;
    std::call_once(once, []() {
        BackendDescriptor desc;
        desc.name = "plyfs_mem";
        desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE;
        desc.creator = [](const std::wstring &token) -> std::unique_ptr<Backend> {
            std::lock_guard<std::mutex> lk(g_mem_backend_mu);
            auto it = g_mem_backends.find(token);
            if (it == g_mem_backends.end()) return nullptr;
            auto bk = std::move(it->second);
            g_mem_backends.erase(it);
            return bk;
        };
        vfsbridge_register_backend_desc(desc);
    });
}

struct ScopedMemBackendToken {
    std::wstring token;
    explicit ScopedMemBackendToken(std::unique_ptr<Backend> bk) {
        ensure_mem_backend_registered();
        const uint64_t id = g_mem_backend_seq.fetch_add(1, std::memory_order_relaxed);
        token = L"mem:" + std::to_wstring(id);
        std::lock_guard<std::mutex> lk(g_mem_backend_mu);
        g_mem_backends.emplace(token, std::move(bk));
    }
    ~ScopedMemBackendToken() {
        std::lock_guard<std::mutex> lk(g_mem_backend_mu);
        g_mem_backends.erase(token);
    }
    ScopedMemBackendToken(const ScopedMemBackendToken &) = delete;
    ScopedMemBackendToken &operator=(const ScopedMemBackendToken &) = delete;
};

plyfs_error_t select_windows_frontend(const std::string &fe_req,
                                      bool single_layer_writable,
                                      bool has_inmem_cow,
                                      FrontendType *out_type,
                                      std::string *out_name) {
    ensure_win32_frontends_loaded(fe_req, nullptr);

    if (fe_req == "winfsp") {
        if (!vfsbridge_available(FrontendType::WinFsp)) {
            return set_err(PLYFS_ERR_IMPLEMENTATION_NOT_FOUND,
                           "WinFsp frontend is not available or winfsp-frontend.dll failed to load");
        }
        *out_type = FrontendType::WinFsp;
        *out_name = "winfsp";
        return PLYFS_OK;
    }
    if (fe_req == "dokan") {
        if (!vfsbridge_available(FrontendType::Dokan)) {
            return set_err(PLYFS_ERR_IMPLEMENTATION_NOT_FOUND,
                           "Dokan frontend is not available or dokany-frontend.dll failed to load");
        }
        *out_type = FrontendType::Dokan;
        *out_name = "dokan";
        return PLYFS_OK;
    }
    if (fe_req == "projfs") {
        if (single_layer_writable || has_inmem_cow) {
            return set_err(PLYFS_ERR_UNSUPPORTED,
                           "ProjFS does not support single-layer writable or in-memory COW mounts; use winfsp or dokan");
        }
        if (!vfsbridge_available(FrontendType::ProjFs)) {
            return set_err(PLYFS_ERR_IMPLEMENTATION_NOT_FOUND,
                           "ProjFS frontend is not enabled or projfs-frontend.dll failed to load");
        }
        *out_type = FrontendType::ProjFs;
        *out_name = "projfs";
        return PLYFS_OK;
    }
    if (!fe_req.empty() && fe_req != "auto") {
        return set_err(PLYFS_ERR_UNSUPPORTED, "unsupported Windows frontend: " + fe_req);
    }

    if (vfsbridge_available(FrontendType::WinFsp)) {
        *out_type = FrontendType::WinFsp;
        *out_name = "winfsp";
        return PLYFS_OK;
    }
    if (vfsbridge_available(FrontendType::Dokan)) {
        *out_type = FrontendType::Dokan;
        *out_name = "dokan";
        return PLYFS_OK;
    }
    if (!single_layer_writable && !has_inmem_cow && vfsbridge_available(FrontendType::ProjFs)) {
        *out_type = FrontendType::ProjFs;
        *out_name = "projfs";
        return PLYFS_OK;
    }
    return set_err(PLYFS_ERR_IMPLEMENTATION_NOT_FOUND,
                   "no Windows filesystem frontend is available (checked WinFsp, Dokan, ProjFS)");
}

void wait_dokan_mount_accessible(const std::wstring &target_w,
                                 FrontendPipeline *pipeline,
                                 uint32_t max_wait_ms) {
    if (target_w.empty()) return;
    const uint32_t budget_ms = (std::min)(max_wait_ms, 3000u);
    const DWORD deadline = GetTickCount() + budget_ms;
    std::wstring pattern = target_w;
    if (!pattern.empty() && pattern.back() != L'\\' && pattern.back() != L'/') {
        pattern.push_back(L'\\');
    }
    pattern.push_back(L'*');
    for (;;) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            FindClose(h);
            return;
        }
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES) {
            return;
        }
        if (err != ERROR_INVALID_PARAMETER &&
            err != ERROR_PATH_NOT_FOUND &&
            err != ERROR_NOT_READY &&
            err != ERROR_NO_SUCH_DEVICE &&
            err != ERROR_DEV_NOT_EXIST &&
            err != ERROR_BAD_NETPATH) {
            return;
        }
        if (pipeline && !pipeline->running()) {
            return;
        }
        if (static_cast<int32_t>(deadline - GetTickCount()) <= 0) {
            return;
        }
        Sleep(10);
    }
}

#endif // _WIN32

#if defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)

bool create_dirs_posix(const std::string &path) {
    if (path.empty()) return false;
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0) {
        return S_ISDIR(st.st_mode);
    }
    std::string clean = path;
    while (clean.size() > 1 && clean.back() == '/') {
        clean.pop_back();
    }
    const size_t slash = clean.find_last_of('/');
    if (slash != std::string::npos && slash > 0) {
        if (!create_dirs_posix(clean.substr(0, slash))) return false;
    }
    if (::mkdir(clean.c_str(), 0755) == 0) return true;
    if (errno == EEXIST) {
        return ::stat(clean.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    }
    return false;
}

class DirLowerPosixFsOps final : public plyfs::PosixFsOps {
public:
    explicit DirLowerPosixFsOps(std::shared_ptr<plyfs_fuse::ReadonlyLower> lower)
        : lower_(std::move(lower)) {}

    int stat(const char *path, plyfs::PosixStat *out) override {
        if (!lower_) return EIO;
        const std::string fp = to_abs(path);
        struct stat st{};
        const int rc = lower_->stat_path(fp.c_str(), &st);
        if (rc != 0) return -rc;
        if (out) {
            *out = plyfs::PosixStat{};
            out->ino = st.st_ino;
            out->mode = st.st_mode;
            out->nlink = static_cast<uint32_t>(st.st_nlink);
            out->uid = st.st_uid;
            out->gid = st.st_gid;
            out->is_dir = S_ISDIR(st.st_mode);
            out->is_symlink = S_ISLNK(st.st_mode);
            out->size = out->is_dir ? 0 : static_cast<uint64_t>(st.st_size);
            out->blocks = static_cast<uint64_t>(st.st_blocks);
            out->atime_ns = static_cast<int64_t>(st.st_atim.tv_sec) * 1000000000LL + st.st_atim.tv_nsec;
            out->mtime_ns = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
            out->ctime_ns = static_cast<int64_t>(st.st_ctim.tv_sec) * 1000000000LL + st.st_ctim.tv_nsec;
        }
        return 0;
    }

    int open(const char *path, bool writeable, void **fh_out) override {
        if (!lower_ || !fh_out) return EINVAL;
        if (writeable) return EROFS;
        int fd = -1;
        const int rc = lower_->open_readonly_file(to_abs(path).c_str(), O_RDONLY, &fd);
        if (rc != 0) return -rc;
        *fh_out = new int(fd);
        return 0;
    }

    int create(const char *, uint32_t, void **) override { return EROFS; }

    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override {
        if (bytes_read) *bytes_read = 0;
        if (!lower_ || !fh) return EBADF;
        const int fd = *static_cast<int *>(fh);
        const ssize_t n = lower_->pread_file(fd, buf, size, offset);
        if (n < 0) return static_cast<int>(-n);
        if (bytes_read) *bytes_read = static_cast<size_t>(n);
        return 0;
    }

    int write(void *, const void *, size_t, uint64_t, size_t *) override { return EROFS; }

    int close(void *fh) override {
        if (!fh) return 0;
        auto *p = static_cast<int *>(fh);
        if (*p >= 0) ::close(*p);
        delete p;
        return 0;
    }

    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override {
        if (!lower_ || !out) return EINVAL;
        std::vector<plyfs::ViewEntry> entries;
        const int rc = lower_->list_dir(to_abs(path).c_str(), &entries);
        if (rc != 0) return -rc;
        out->clear();
        out->reserve(entries.size());
        for (const auto &ve : entries) {
            plyfs::PosixDirEntry de{};
            de.name = ve.name;
            de.is_dir = (ve.kind == plyfs::ViewEntryKind::Directory);
            if (ve.kind == plyfs::ViewEntryKind::Directory) {
                de.mode = S_IFDIR | 0555u;
            } else if (ve.kind == plyfs::ViewEntryKind::Symlink) {
                de.mode = S_IFLNK | 0555u;
            } else {
                de.mode = S_IFREG | 0444u;
            }
            de.size = de.is_dir ? 0 : ve.size;
            de.mtime_ns = ve.mtime_ns;
            out->push_back(std::move(de));
        }
        return 0;
    }

    int readlink(const char *path, std::string *target_out) override {
        if (!lower_ || !target_out) return EINVAL;
        return -lower_->read_symlink(to_abs(path).c_str(), target_out);
    }

    int mkdir(const char *, uint32_t) override { return EROFS; }
    int unlink(const char *) override { return EROFS; }
    int rmdir(const char *) override { return EROFS; }
    int rename(const char *, const char *) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return lower_ ? lower_->root_path() : std::string(); }

private:
    static std::string to_abs(const char *rel) {
        if (!rel || rel[0] == '\0') return "/";
        if (rel[0] == '/') return rel;
        return std::string("/") + rel;
    }
    std::shared_ptr<plyfs_fuse::ReadonlyLower> lower_;
};

class OverlayStorePosixFsOps final : public plyfs::PosixFsOps {
public:
    OverlayStorePosixFsOps(std::unique_ptr<plyfs_fuse::OverlayStore> store,
                           std::string root)
        : store_(std::move(store)), root_(std::move(root)) {}

    ~OverlayStorePosixFsOps() override {
        if (store_) store_->close();
    }

    int stat(const char *path, plyfs::PosixStat *out) override {
        if (!store_) return EIO;
        struct stat st{};
        const int rc = store_->stat_path(to_abs(path).c_str(), &st);
        if (rc != 0) return -rc;
        if (out) {
            *out = plyfs::PosixStat{};
            out->ino = st.st_ino;
            out->mode = st.st_mode;
            out->nlink = static_cast<uint32_t>(st.st_nlink);
            out->uid = st.st_uid;
            out->gid = st.st_gid;
            out->is_dir = S_ISDIR(st.st_mode);
            out->is_symlink = S_ISLNK(st.st_mode);
            out->size = out->is_dir ? 0 : static_cast<uint64_t>(st.st_size);
            out->blocks = static_cast<uint64_t>(st.st_blocks);
            out->atime_ns = static_cast<int64_t>(st.st_atim.tv_sec) * 1000000000LL + st.st_atim.tv_nsec;
            out->mtime_ns = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
            out->ctime_ns = static_cast<int64_t>(st.st_ctim.tv_sec) * 1000000000LL + st.st_ctim.tv_nsec;
        }
        return 0;
    }

    int open(const char *path, bool writeable, void **fh_out) override {
        if (!store_ || !fh_out) return EINVAL;
        uint64_t h = 0;
        const int rc = store_->open_file(to_abs(path).c_str(), writeable ? O_RDWR : O_RDONLY, &h);
        if (rc != 0) return -rc;
        *fh_out = new uint64_t(h);
        return 0;
    }

    int create(const char *path, uint32_t mode, void **fh_out) override {
        if (!store_ || !fh_out) return EINVAL;
        uint64_t h = 0;
        const int rc = store_->create_file(to_abs(path).c_str(), static_cast<mode_t>(mode), O_RDWR | O_CREAT, &h);
        if (rc != 0) return -rc;
        *fh_out = new uint64_t(h);
        return 0;
    }

    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override {
        if (bytes_read) *bytes_read = 0;
        if (!store_ || !fh) return EBADF;
        const ssize_t n = store_->pread_handle(*static_cast<uint64_t *>(fh), buf, size, offset);
        if (n < 0) return static_cast<int>(-n);
        if (bytes_read) *bytes_read = static_cast<size_t>(n);
        return 0;
    }

    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override {
        if (bytes_written) *bytes_written = 0;
        if (!store_ || !fh) return EBADF;
        const ssize_t n = store_->pwrite_handle(*static_cast<uint64_t *>(fh), buf, size, offset);
        if (n < 0) return static_cast<int>(-n);
        if (bytes_written) *bytes_written = static_cast<size_t>(n);
        return 0;
    }

    int close(void *fh) override {
        if (!store_ || !fh) return 0;
        auto *p = static_cast<uint64_t *>(fh);
        const int rc = store_->release_handle(*p);
        delete p;
        return -rc;
    }

    int flush(void *fh) override {
        if (!store_ || !fh) return 0;
        return -store_->flush_handle(*static_cast<uint64_t *>(fh));
    }

    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override {
        if (!store_ || !out) return EINVAL;
        std::vector<plyfs::ViewEntry> entries;
        const int rc = store_->list_dir(to_abs(path).c_str(), &entries);
        if (rc != 0) return -rc;
        out->clear();
        out->reserve(entries.size());
        for (const auto &ve : entries) {
            plyfs::PosixDirEntry de{};
            de.name = ve.name;
            de.is_dir = (ve.kind == plyfs::ViewEntryKind::Directory);
            if (ve.kind == plyfs::ViewEntryKind::Directory) {
                de.mode = S_IFDIR | 0755u;
            } else if (ve.kind == plyfs::ViewEntryKind::Symlink) {
                de.mode = S_IFLNK | 0777u;
            } else {
                de.mode = S_IFREG | 0644u;
            }
            de.size = de.is_dir ? 0 : ve.size;
            de.mtime_ns = ve.mtime_ns;
            out->push_back(std::move(de));
        }
        return 0;
    }

    int mkdir(const char *path, uint32_t mode) override {
        return store_ ? -store_->mkdir_path(to_abs(path).c_str(), static_cast<mode_t>(mode)) : EIO;
    }
    int unlink(const char *path) override {
        return store_ ? -store_->unlink_path(to_abs(path).c_str()) : EIO;
    }
    int rmdir(const char *path) override {
        return store_ ? -store_->rmdir_path(to_abs(path).c_str()) : EIO;
    }
    int rename(const char *from, const char *to) override {
        return store_ ? -store_->rename_path(to_abs(from).c_str(), to_abs(to).c_str(), 0u) : EIO;
    }
    int truncate(const char *path, uint64_t size) override {
        return store_ ? -store_->truncate_path(to_abs(path).c_str(), static_cast<off_t>(size)) : EIO;
    }
    int chmod(const char *path, uint32_t mode) override {
        return store_ ? -store_->chmod_path(to_abs(path).c_str(), static_cast<mode_t>(mode)) : EIO;
    }
    int utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) override {
        if (!store_) return EIO;
        struct timespec tv[2]{};
        auto fill_ts = [](int64_t ns, struct timespec &ts) {
            if (ns == plyfs::kPosixUtimeNow) {
                ts.tv_nsec = UTIME_NOW;
            } else if (ns == plyfs::kPosixUtimeOmit) {
                ts.tv_nsec = UTIME_OMIT;
            } else {
                ts.tv_sec = static_cast<time_t>(ns / 1000000000LL);
                ts.tv_nsec = static_cast<long>(ns % 1000000000LL);
                if (ts.tv_nsec < 0) {
                    ts.tv_sec -= 1;
                    ts.tv_nsec += 1000000000LL;
                }
            }
        };
        fill_ts(atime_ns, tv[0]);
        fill_ts(mtime_ns, tv[1]);
        return -store_->utimens_path(to_abs(path).c_str(), tv);
    }
    int symlink(const char *target, const char *linkpath) override {
        return store_ ? -store_->symlink_path(target, to_abs(linkpath).c_str()) : EIO;
    }
    int readlink(const char *path, std::string *target_out) override {
        return store_ ? -store_->read_symlink(to_abs(path).c_str(), target_out) : EIO;
    }
    int access(const char *path, int mask) override {
        return store_ ? -store_->access_path(to_abs(path).c_str(), mask) : EIO;
    }
    int statfs(plyfs::PosixStatVfs *out) override {
        if (!store_ || !out) return EINVAL;
        struct statvfs sv{};
        const int rc = store_->stat_fs(&sv);
        if (rc != 0) return -rc;
        out->bsize = sv.f_bsize;
        out->frsize = sv.f_frsize;
        out->blocks = sv.f_blocks;
        out->bfree = sv.f_bfree;
        out->bavail = sv.f_bavail;
        out->files = sv.f_files;
        out->ffree = sv.f_ffree;
        out->favail = sv.f_favail;
        out->namemax = sv.f_namemax;
        return 0;
    }

    bool is_readonly() const override { return false; }
    std::string root_utf8() const override { return root_; }

private:
    static std::string to_abs(const char *rel) {
        if (!rel || rel[0] == '\0') return "/";
        if (rel[0] == '/') return rel;
        return std::string("/") + rel;
    }
    std::unique_ptr<plyfs_fuse::OverlayStore> store_;
    std::string root_;
};

class PosixFsOpsLowerSource final : public plyfs_fuse::LowerSource {
public:
    explicit PosixFsOpsLowerSource(std::unique_ptr<plyfs::PosixFsOps> fs,
                                   std::string kind = "posix")
        : fs_(std::move(fs)), kind_(std::move(kind)) {}

    ~PosixFsOpsLowerSource() override {
        std::lock_guard<std::mutex> lk(mu_);
        if (fs_) {
            for (const auto &kv : handles_) {
                if (kv.second) fs_->close(kv.second);
            }
        }
        handles_.clear();
    }

    const char *kind_name() const noexcept override { return kind_.c_str(); }
    void set_symlink_policy(plyfs_fuse::SymlinkPolicy policy) noexcept override {
        symlink_policy_ = policy;
    }
    plyfs_fuse::SymlinkPolicy symlink_policy() const noexcept override {
        return symlink_policy_;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        if (!fs_) return -EBADF;
        std::string rel;
        if (!norm_rel(fuse_path, &rel)) return -EINVAL;
        plyfs::PosixStat pst{};
        const int rc = fs_->stat(rel.c_str(), &pst);
        if (rc != 0) return rc > 0 ? -rc : rc;
        const bool is_symlink = pst.is_symlink || ((pst.mode & S_IFMT) == S_IFLNK);
        const bool is_dir = pst.is_dir || ((pst.mode & S_IFMT) == S_IFDIR);
        if (st_out) {
            std::memset(st_out, 0, sizeof(*st_out));
            st_out->st_ino = pst.ino ? static_cast<ino_t>(pst.ino) : 1u;
            if (is_symlink) {
                st_out->st_mode = S_IFLNK | 0777u;
            } else if (is_dir) {
                st_out->st_mode = S_IFDIR | ((pst.mode & 0777u) ? (pst.mode & 0555u) : 0555u);
            } else {
                st_out->st_mode = S_IFREG | ((pst.mode & 0777u) ? (pst.mode & 0555u) : 0444u);
            }
            st_out->st_nlink = pst.nlink ? static_cast<nlink_t>(pst.nlink) : (is_dir ? 2u : 1u);
            st_out->st_uid = ::geteuid();
            st_out->st_gid = ::getegid();
            st_out->st_size = static_cast<off_t>(pst.size);
            st_out->st_blksize = 4096;
            st_out->st_blocks = static_cast<blkcnt_t>((pst.size + 511ULL) / 512ULL);
            st_out->st_mtim.tv_sec = static_cast<time_t>(pst.mtime_ns / 1000000000LL);
            st_out->st_mtim.tv_nsec = static_cast<long>(pst.mtime_ns % 1000000000LL);
            st_out->st_atim = st_out->st_mtim;
            st_out->st_ctim = st_out->st_mtim;
        }
        return 0;
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        if (!fs_ || !entries_out) return -EINVAL;
        entries_out->clear();
        std::string rel;
        if (!norm_rel(fuse_path, &rel)) return -EINVAL;
        std::vector<plyfs::PosixDirEntry> p_entries;
        const int rc = fs_->readdir(rel.c_str(), &p_entries);
        if (rc != 0) return rc > 0 ? -rc : rc;
        entries_out->reserve(p_entries.size());
        for (const auto &pe : p_entries) {
            if (!plyfs::is_safe_vfs_entry_name(pe.name, false)) continue;
            plyfs::ViewEntry ve{};
            ve.name = pe.name;
            const mode_t pfmt = pe.mode & S_IFMT;
            if (pfmt == S_IFLNK) ve.kind = plyfs::ViewEntryKind::Symlink;
            else if (pe.is_dir || pfmt == S_IFDIR) ve.kind = plyfs::ViewEntryKind::Directory;
            else if (pfmt == 0 || pfmt == S_IFREG) ve.kind = plyfs::ViewEntryKind::File;
            else ve.kind = plyfs::ViewEntryKind::Other;
            ve.size = pe.size;
            ve.mtime_ns = pe.mtime_ns;
            entries_out->push_back(std::move(ve));
        }
        return 0;
    }

    int read_symlink(const char *fuse_path, std::string *target_out) const override {
        if (!fs_ || !target_out) return -EINVAL;
        std::string rel;
        if (!norm_rel(fuse_path, &rel)) return -EINVAL;
        const int rc = fs_->readlink(rel.c_str(), target_out);
        return rc > 0 ? -rc : rc;
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        if (!fs_ || !handle_out) return -EINVAL;
        std::string rel;
        if (!norm_rel(fuse_path, &rel)) return -EINVAL;
        if (size_out) {
            plyfs::PosixStat pst{};
            if (fs_->stat(rel.c_str(), &pst) == 0) *size_out = pst.size;
        }
        void *fh = nullptr;
        const int rc = fs_->open(rel.c_str(), false, &fh);
        if (rc != 0) return rc > 0 ? -rc : rc;
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t id = next_id_++;
        handles_[id] = fh;
        *handle_out = id;
        return 0;
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        if (!fs_) return -EBADF;
        void *fh = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = handles_.find(handle);
            if (it == handles_.end()) return -EBADF;
            fh = it->second;
        }
        size_t got = 0;
        const int rc = fs_->read(fh, buf, size, offset, &got);
        if (rc != 0) return rc > 0 ? -rc : rc;
        return static_cast<ssize_t>(got);
    }

    void close_handle(uint64_t handle) const override {
        if (!fs_) return;
        void *fh = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = handles_.find(handle);
            if (it == handles_.end()) return;
            fh = it->second;
            handles_.erase(it);
        }
        if (fh) fs_->close(fh);
    }

    int stat_fs(struct statvfs *st_out) const override {
        if (!st_out) return -EINVAL;
        std::memset(st_out, 0, sizeof(*st_out));
        st_out->f_bsize = 4096;
        st_out->f_frsize = 4096;
        st_out->f_namemax = 255;
        st_out->f_flag = ST_RDONLY;
        return 0;
    }

private:
    static bool norm_rel(const char *fuse_path, std::string *rel_out) {
        if (!fuse_path) return false;
        return plyfs::sanitize_relative_vfs_path(fuse_path, rel_out, false);
    }

    std::unique_ptr<plyfs::PosixFsOps> fs_;
    std::string kind_;
    plyfs_fuse::SymlinkPolicy symlink_policy_ = plyfs_fuse::SymlinkPolicy::RejectEscape;
    mutable std::mutex mu_;
    mutable uint64_t next_id_ = 1u;
    mutable std::unordered_map<uint64_t, void *> handles_;
};

#endif // __linux__ && PLYFS_SDK_HAS_FUSE3

#ifdef PLYFS_SDK_HAS_BACKENDS
class CallbackBlockImagePort final : public unionfs_backends::BlockImagePort {
public:
    explicit CallbackBlockImagePort(const plyfs_block_source_ops_t &ops)
        : ops_(ops), open_(ops.read_at != nullptr) {}

    ~CallbackBlockImagePort() override {
        if (ops_.destroy) {
            ops_.destroy(ops_.user_data);
        }
    }

    bool is_open() const noexcept override { return open_; }
    bool is_readonly() const noexcept override {
        return ops_.is_readonly != 0 || ops_.write_at == nullptr;
    }
    uint64_t size() const noexcept override { return ops_.size_bytes; }

    bool pread(void *buf, size_t size, uint64_t offset) override {
        if (!open_ || !ops_.read_at) return false;
        if (size == 0) return true;
        if (!buf || offset > ops_.size_bytes || size > ops_.size_bytes - offset) return false;
        uint8_t *dst = static_cast<uint8_t *>(buf);
        size_t done = 0;
        while (done < size) {
            size_t got = 0;
            const int rc = ops_.read_at(
                ops_.user_data, offset + done, dst + done, size - done, &got);
            if (rc != 0 || got == 0 || got > size - done) return false;
            done += got;
        }
        return true;
    }

    bool pwrite(const void *buf, size_t size, uint64_t offset) override {
        if (!open_ || is_readonly() || !ops_.write_at) return false;
        if (size == 0) return true;
        if (!buf || offset > ops_.size_bytes || size > ops_.size_bytes - offset) return false;
        const uint8_t *src = static_cast<const uint8_t *>(buf);
        size_t done = 0;
        while (done < size) {
            size_t put = 0;
            const int rc = ops_.write_at(
                ops_.user_data, offset + done, src + done, size - done, &put);
            if (rc != 0 || put == 0 || put > size - done) return false;
            done += put;
        }
        return true;
    }

    bool flush() override {
        if (!open_) return false;
        if (!ops_.flush) return true;
        return ops_.flush(ops_.user_data) == 0;
    }

private:
    plyfs_block_source_ops_t ops_{};
    bool open_ = false;
};

bool build_sdk_http_options(const char *cache_mode_cstr,
                            uint32_t enable_cache_flag,
                            unionfs_backends::HttpRangeOptions *out,
                            std::string *err_out) {
    *out = unionfs_backends::HttpRangeBlockImagePort::default_options_from_env();
    if (cache_mode_cstr && cache_mode_cstr[0] != '\0') {
        unionfs_backends::HttpCacheMode m = out->cache_mode;
        if (!unionfs_backends::HttpRangeBlockImagePort::parse_cache_mode(cache_mode_cstr, &m)) {
            if (err_out) {
                *err_out = std::string("unsupported cache_mode: ") + cache_mode_cstr +
                           " (expected 'sparse', 'none', or 'full')";
            }
            return false;
        }
        out->cache_mode = m;
    } else if (enable_cache_flag == 0u) {
        out->cache_mode = unionfs_backends::HttpCacheMode::None;
    } else if (enable_cache_flag == 2u) {
        out->cache_mode = unionfs_backends::HttpCacheMode::Full;
    }
    if (out->cache_mode == unionfs_backends::HttpCacheMode::Sparse &&
        out->sparse_cache_path.empty() && out->cache_dir.empty()) {
        out->cache_dir = unionfs_backends::HttpRangeBlockImagePort::default_cache_directory();
    } else if (out->cache_mode == unionfs_backends::HttpCacheMode::Full) {
        out->fallback_download = true;
    }
    return true;
}
#endif

} // namespace

extern "C" {

PLYFS_SDK_API const char *plyfs_sdk_version(void) {
    return kSdkVersion;
}

PLYFS_SDK_API uint64_t plyfs_sdk_capabilities(void) {
    uint64_t caps = PLYFS_SDK_CAP_FUSE_WIRE;
#ifdef PLYFS_SDK_HAS_BACKENDS
    caps |= PLYFS_SDK_CAP_VFS_OPEN | PLYFS_SDK_CAP_BLOCK_SOURCE;
#endif
#ifdef _WIN32
    caps |= PLYFS_SDK_CAP_VFS_OPEN;
    std::string ignored;
    ensure_win32_frontends_loaded("auto", &ignored);
    if (vfsbridge_available(FrontendType::WinFsp)) caps |= PLYFS_SDK_CAP_MOUNT_WINFSP;
    if (vfsbridge_available(FrontendType::Dokan)) caps |= PLYFS_SDK_CAP_MOUNT_DOKAN;
    if (vfsbridge_available(FrontendType::ProjFs)) caps |= PLYFS_SDK_CAP_MOUNT_PROJFS;
    if (caps & (PLYFS_SDK_CAP_MOUNT_WINFSP | PLYFS_SDK_CAP_MOUNT_DOKAN | PLYFS_SDK_CAP_MOUNT_PROJFS)) {
        caps |= PLYFS_SDK_CAP_MOUNT_COW | PLYFS_SDK_CAP_FUSE_MAIN;
    }
#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    caps |= PLYFS_SDK_CAP_MOUNT_FUSE3 | PLYFS_SDK_CAP_MOUNT_COW | PLYFS_SDK_CAP_FUSE_MAIN;
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
    caps |= PLYFS_SDK_CAP_MOUNT_NFS3 | PLYFS_SDK_CAP_FUSE_MAIN;
#endif
    return caps;
}

PLYFS_SDK_API const char *plyfs_sdk_last_error(void) {
    return g_last_error.c_str();
}

PLYFS_SDK_API void plyfs_sdk_get_abi_layout(plyfs_sdk_abi_layout_t *out_layout) {
    if (!out_layout) return;
    out_layout->struct_size = static_cast<uint32_t>(sizeof(*out_layout));
    out_layout->version = PLYFS_VFS_ABI_VERSION;
    out_layout->vfs_open_opts_size = static_cast<uint32_t>(sizeof(plyfs_vfs_open_opts_t));
    out_layout->vfs_stat_size = static_cast<uint32_t>(sizeof(plyfs_vfs_stat_t));
    out_layout->vfs_dir_entry_size = static_cast<uint32_t>(sizeof(plyfs_vfs_dir_entry_t));
    out_layout->mount_opts_size = static_cast<uint32_t>(sizeof(plyfs_mount_opts_t));
    out_layout->fuse_mount_opts_size = static_cast<uint32_t>(sizeof(plyfs_fuse_mount_opts_t));
    out_layout->fuse_stat_size = static_cast<uint32_t>(sizeof(struct plyfs_fuse_stat));
    out_layout->fuse_file_info_size = static_cast<uint32_t>(sizeof(struct plyfs_fuse_file_info));
    out_layout->fuse_operations_size = static_cast<uint32_t>(sizeof(struct plyfs_fuse_operations));
    out_layout->fuse_statvfs_size = static_cast<uint32_t>(sizeof(struct plyfs_fuse_statvfs));
    out_layout->fuse_timespec_size = static_cast<uint32_t>(sizeof(struct plyfs_fuse_timespec));
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_open(
    const char *source_utf8,
    const plyfs_vfs_open_opts_t *opts,
    plyfs_vfs_t **out_vfs) {
    if (!source_utf8 || source_utf8[0] == '\0' || !out_vfs) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "source_utf8 and out_vfs are required");
    }
    *out_vfs = nullptr;
    if (opts) {
        if (opts->struct_size < sizeof(plyfs_vfs_open_opts_t)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid plyfs_vfs_open_opts_t struct_size");
        }
        if (opts->version != PLYFS_VFS_ABI_VERSION) {
            return set_err(PLYFS_ERR_ABI_MISMATCH, "unsupported plyfs_vfs_open_opts_t version");
        }
    }

    const std::string fmt_hint = (opts && opts->format_hint) ? opts->format_hint : "";
    const bool read_only = !opts || (opts->read_only != 0);
    const uint32_t enable_cache_mode = opts ? opts->enable_cache : 1u;
    const bool enable_cache = (enable_cache_mode != 0u);
    const uint64_t meta_ttl_ms = opts ? opts->meta_ttl_ms : 0u;
    (void)meta_ttl_ms;

    std::unique_ptr<plyfs::PosixFsOps> fs;
    std::string detected_fmt;
    std::string err;

    if (plyfs_fuse_wire::is_fuse_wire_uri(source_utf8)) {
        fs = plyfs_fuse_wire::open_fuse_wire_fs(source_utf8, read_only, &err);
        if (fs) {
            detected_fmt = "fusewire";
            if (enable_cache && meta_ttl_ms > 0) {
                plyfs::PosixCacheConfig ccfg;
                ccfg.meta_ttl_ms = meta_ttl_ms;
                ccfg.cache_meta_when_writable = !read_only;
                ccfg.data_max_bytes = 0;
                fs = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs), ccfg);
            }
        }
    }

#ifdef PLYFS_SDK_HAS_BACKENDS
    if (!fs) {
        unionfs_backends::HttpRangeOptions http_opts;
        if (!build_sdk_http_options(nullptr, enable_cache_mode, &http_opts, &err)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, err);
        }
        std::string spec = source_utf8;
#ifdef _WIN32
        std::wstring spec_w;
        if (utf8_to_wide(spec, &spec_w)) {
            spec = wide_to_utf8(absolutize_spec_if_local(spec_w));
        }
#endif
        fs = unionfs_backends::open_posix_image_fs(
            spec, fmt_hint, read_only, &detected_fmt, &err, &http_opts);
        if (fs && !enable_cache) {
            BackendCacheHints h;
            h.prefer_zero_data_cache = true;
            h.has_data_cache_mb = true;
            h.data_cache_mb = 0;
            h.has_idle_ttl_sec = true;
            h.idle_ttl_sec = 0;
            fs->configure_cache(h);
        } else if (fs && meta_ttl_ms > 0) {
            plyfs::PosixCacheConfig ccfg;
            ccfg.meta_ttl_ms = meta_ttl_ms;
            ccfg.data_max_bytes = 0;
            fs = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs), ccfg);
        }
    }
#endif

#ifdef _WIN32
    if (!fs) {
        std::wstring source_w;
        if (!utf8_to_wide(source_utf8, &source_w)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, "source_utf8 is not valid UTF-8");
        }
        source_w = absolutize_spec_if_local(source_w);

        FormatProbeOptions fopts;
        fopts.plugins_dir = sdk_plugins_directory();
        if (!fmt_hint.empty() && to_lower_ascii(fmt_hint) != "auto") {
            fopts.backend_override = fmt_hint;
        }
        fopts.want_writable = !read_only;
        fopts.allow_remote_http = true;

        BackendPlan plan;
        std::string probe_err;
        if (fastfs_resolve_backend_ex(source_w, fopts, &plan, &probe_err)) {
            std::string load_err;
            if (plan.plugin_dll.empty() || ensure_win32_plugin_loaded(plan.plugin_dll, false, &load_err)) {
                const std::wstring &eff =
                    !plan.effective_source_path.empty() ? plan.effective_source_path : source_w;
                auto bk = vfsbridge_create_backend_by_name(plan.backend_name, eff);
                if (bk) {
                    detected_fmt = !plan.format_id.empty() ? plan.format_id : plan.backend_name;
                    fs = std::make_unique<BackendToPosixFsOps>(std::move(bk));
                    if (enable_cache) {
                        plyfs::PosixCacheConfig ccfg;
                        ccfg.meta_ttl_ms = meta_ttl_ms;
                        fs = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs), ccfg);
                    }
                } else {
                    err = "failed to instantiate backend: " + plan.backend_name;
                }
            } else if (!load_err.empty()) {
                err = load_err;
            }
        } else if (err.empty() && !probe_err.empty()) {
            err = probe_err;
        }
    }
#endif

    if (!fs) {
        // Distinguish non-existent local file if applicable
        std::string base = source_utf8;
        const size_t hash_pos = base.find('#');
        if (hash_pos != std::string::npos) base.resize(hash_pos);
        if (base.find("://") == std::string::npos) {
#ifdef _WIN32
            std::wstring bw;
            if (utf8_to_wide(base, &bw) && GetFileAttributesW(bw.c_str()) == INVALID_FILE_ATTRIBUTES) {
                return set_err(PLYFS_ERR_NOT_FOUND,
                               err.empty() ? ("source not found: " + base) : err);
            }
#else
            struct stat st{};
            if (::stat(base.c_str(), &st) != 0 && errno == ENOENT) {
                return set_err(PLYFS_ERR_NOT_FOUND,
                               err.empty() ? ("source not found: " + base) : err);
            }
#endif
        }
        return set_err(PLYFS_ERR_UNSUPPORTED,
                       err.empty() ? ("unable to open source: " + std::string(source_utf8)) : err);
    }

    auto *handle = new plyfs_vfs_t();
    handle->fs = std::move(fs);
    handle->detected_format = std::move(detected_fmt);
    *out_vfs = handle;
    return clear_ok();
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_open_block_source(
    const plyfs_block_source_ops_t *source_ops,
    const plyfs_vfs_open_opts_t *opts,
    uint32_t part_index_1based,
    plyfs_vfs_t **out_vfs) {
    if (!source_ops || !out_vfs) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "source_ops and out_vfs are required");
    }
    *out_vfs = nullptr;
    if (source_ops->struct_size < sizeof(plyfs_block_source_ops_t)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid plyfs_block_source_ops_t struct_size");
    }
    if (source_ops->version != PLYFS_VFS_ABI_VERSION) {
        return set_err(PLYFS_ERR_ABI_MISMATCH, "unsupported plyfs_block_source_ops_t version");
    }
    if (!source_ops->read_at) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "source_ops->read_at is required");
    }
    if (opts) {
        if (opts->struct_size < sizeof(plyfs_vfs_open_opts_t)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid plyfs_vfs_open_opts_t struct_size");
        }
        if (opts->version != PLYFS_VFS_ABI_VERSION) {
            return set_err(PLYFS_ERR_ABI_MISMATCH, "unsupported plyfs_vfs_open_opts_t version");
        }
    }

#ifdef PLYFS_SDK_HAS_BACKENDS
    const std::string fmt_hint = (opts && opts->format_hint) ? opts->format_hint : "";
    const bool read_only = !opts || (opts->read_only != 0);
    const bool enable_cache = !opts || (opts->enable_cache != 0u);
    const uint64_t meta_ttl_ms = opts ? opts->meta_ttl_ms : 0u;

    auto port = std::make_unique<CallbackBlockImagePort>(*source_ops);
    std::string detected_fmt;
    std::string err;
    auto fs = unionfs_backends::open_posix_image_fs_from_port(
        std::move(port), fmt_hint, read_only, part_index_1based, 1u, &detected_fmt, &err);
    if (!fs) {
        return set_err(PLYFS_ERR_UNSUPPORTED,
                       err.empty() ? "failed to parse filesystem from block source" : err);
    }
    if (!enable_cache) {
        BackendCacheHints h;
        h.prefer_zero_data_cache = true;
        h.has_data_cache_mb = true;
        h.data_cache_mb = 0;
        h.has_idle_ttl_sec = true;
        h.idle_ttl_sec = 0;
        fs->configure_cache(h);
    } else if (meta_ttl_ms > 0) {
        plyfs::PosixCacheConfig ccfg;
        ccfg.meta_ttl_ms = meta_ttl_ms;
        ccfg.data_max_bytes = 0;
        fs = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs), ccfg);
    }

    auto *vfs = new plyfs_vfs_t();
    vfs->fs = std::move(fs);
    vfs->detected_format = std::move(detected_fmt);
    *out_vfs = vfs;
    return clear_ok();
#else
    (void)part_index_1based;
    return set_err(PLYFS_ERR_UNSUPPORTED,
                   "plyfs_backends not linked; custom BlockSource requires plyfs_backends");
#endif
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_close(plyfs_vfs_t *vfs) {
    delete vfs;
    return clear_ok();
}

PLYFS_SDK_API const char *plyfs_vfs_detected_format(const plyfs_vfs_t *vfs) {
    return vfs ? vfs->detected_format.c_str() : "";
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_stat(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    plyfs_vfs_stat_t *out_stat) {
    if (!vfs || !vfs->fs || !out_stat) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid arguments to plyfs_vfs_stat");
    }
    std::string rel;
    if (!normalize_vfs_rel(path_utf8, &rel)) {
        return set_err(PLYFS_ERR_INVALID_PATH, "invalid VFS path");
    }
    plyfs::PosixStat pst{};
    const int rc = vfs->fs->stat(rel.c_str(), &pst);
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc), std::strerror(rc));
    }
    fill_vfs_stat_from_posix(pst, out_stat);
    return clear_ok();
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_readdir(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    plyfs_vfs_readdir_cb cb,
    void *user_data) {
    if (!vfs || !vfs->fs || !cb) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid arguments to plyfs_vfs_readdir");
    }
    std::string rel;
    if (!normalize_vfs_rel(path_utf8, &rel)) {
        return set_err(PLYFS_ERR_INVALID_PATH, "invalid VFS path");
    }
    std::vector<plyfs::PosixDirEntry> entries;
    const int rc = vfs->fs->readdir(rel.c_str(), &entries);
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc), std::strerror(rc));
    }
    for (const auto &e : entries) {
        if (e.name.empty() || e.name == "." || e.name == "..") continue;
        plyfs_vfs_dir_entry_t item{};
        item.name = e.name.c_str();
        item.ino = e.ino;
        item.mode = e.mode;
        item.is_dir = e.is_dir ? 1u : 0u;
        item.size = e.is_dir ? 0 : e.size;
        item.atime_ns = e.atime_ns;
        item.mtime_ns = e.mtime_ns;
        item.ctime_ns = e.ctime_ns;
        if (cb(&item, user_data) != 0) break;
    }
    return clear_ok();
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_read(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    uint64_t offset,
    void *buf,
    size_t size,
    size_t *bytes_read_out) {
    if (bytes_read_out) *bytes_read_out = 0;
    if (!vfs || !vfs->fs || (size > 0 && !buf)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid arguments to plyfs_vfs_read");
    }
    std::string rel;
    if (!normalize_vfs_rel(path_utf8, &rel)) {
        return set_err(PLYFS_ERR_INVALID_PATH, "invalid VFS path");
    }
    void *fh = nullptr;
    const int orc = vfs->fs->open(rel.c_str(), /*writeable=*/false, &fh);
    if (orc != 0) {
        return set_err(errno_to_plyfs_err(orc), std::strerror(orc));
    }
    size_t total = 0;
    auto *dst = static_cast<uint8_t *>(buf);
    int rrc = 0;
    while (total < size) {
        size_t chunk = 0;
        rrc = vfs->fs->read(fh, dst + total, size - total, offset + total, &chunk);
        if (rrc != 0 || chunk == 0) break;
        total += chunk;
    }
    vfs->fs->close(fh);
    if (rrc != 0) {
        return set_err(errno_to_plyfs_err(rrc), std::strerror(rrc));
    }
    if (bytes_read_out) *bytes_read_out = total;
    return clear_ok();
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_file_open(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    plyfs_vfs_file_t **out_file) {
    if (!vfs || !vfs->fs || !out_file) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid arguments to plyfs_vfs_file_open");
    }
    *out_file = nullptr;
    std::string rel;
    if (!normalize_vfs_rel(path_utf8, &rel)) {
        return set_err(PLYFS_ERR_INVALID_PATH, "invalid VFS path");
    }
    void *fh = nullptr;
    const int orc = vfs->fs->open(rel.c_str(), /*writeable=*/false, &fh);
    if (orc != 0) {
        return set_err(errno_to_plyfs_err(orc), std::strerror(orc));
    }
    auto *f = new plyfs_vfs_file_t();
    f->vfs = vfs;
    f->fh = fh;
    *out_file = f;
    return clear_ok();
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_file_read(
    plyfs_vfs_file_t *file,
    uint64_t offset,
    void *buf,
    size_t size,
    size_t *bytes_read_out) {
    if (bytes_read_out) *bytes_read_out = 0;
    if (!file || !file->vfs || !file->vfs->fs || (size > 0 && !buf)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid arguments to plyfs_vfs_file_read");
    }
    size_t total = 0;
    auto *dst = static_cast<uint8_t *>(buf);
    while (total < size) {
        size_t chunk = 0;
        const int rrc = file->vfs->fs->read(
            file->fh, dst + total, size - total, offset + total, &chunk);
        if (rrc != 0) {
            return set_err(errno_to_plyfs_err(rrc), std::strerror(rrc));
        }
        if (chunk == 0) break;
        total += chunk;
    }
    if (bytes_read_out) *bytes_read_out = total;
    return clear_ok();
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_file_close(plyfs_vfs_file_t *file) {
    if (!file) return clear_ok();
    int rc = 0;
    if (file->vfs && file->vfs->fs && file->fh) {
        rc = file->vfs->fs->close(file->fh);
    }
    delete file;
    return rc == 0 ? clear_ok() : set_err(errno_to_plyfs_err(rc), std::strerror(rc));
}

PLYFS_SDK_API plyfs_error_t plyfs_vfs_readlink(
    plyfs_vfs_t *vfs,
    const char *path_utf8,
    char *buf,
    size_t buf_size,
    size_t *len_out) {
    if (len_out) *len_out = 0;
    if (!vfs || !vfs->fs || (buf_size > 0 && !buf)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid arguments to plyfs_vfs_readlink");
    }
    std::string rel;
    if (!normalize_vfs_rel(path_utf8, &rel)) {
        return set_err(PLYFS_ERR_INVALID_PATH, "invalid VFS path");
    }
    std::string target;
    const int rc = vfs->fs->readlink(rel.c_str(), &target);
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc), std::strerror(rc));
    }
    if (len_out) *len_out = target.size();
    if (buf && buf_size > 0) {
        const size_t n = (std::min)(target.size(), buf_size - 1);
        if (n > 0) std::memcpy(buf, target.data(), n);
        buf[n] = '\0';
    }
    return clear_ok();
}

PLYFS_SDK_API plyfs_error_t plyfs_mount_source(
    const char *source_utf8,
    const char *target_utf8,
    const plyfs_mount_opts_t *opts,
    plyfs_mount_handle_t **out_handle) {
    if (!source_utf8 || source_utf8[0] == '\0' ||
        !target_utf8 || target_utf8[0] == '\0' || !out_handle) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT,
                       "source_utf8, target_utf8, and out_handle are required");
    }
    *out_handle = nullptr;
    if (opts) {
        if (opts->struct_size < sizeof(plyfs_mount_opts_t)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid plyfs_mount_opts_t struct_size");
        }
        if (opts->version != PLYFS_VFS_ABI_VERSION) {
            return set_err(PLYFS_ERR_ABI_MISMATCH, "unsupported plyfs_mount_opts_t version");
        }
    }

    const std::string fe_req = to_lower_ascii((opts && opts->frontend) ? opts->frontend : "auto");
    const std::string fmt_hint = (opts && opts->format_hint) ? opts->format_hint : "";
    const std::string cow_dir = (opts && opts->cow_dir_utf8) ? opts->cow_dir_utf8 : "";
    const char *cache_mode_cstr = (opts && opts->cache_mode) ? opts->cache_mode : nullptr;
    const bool read_only = cow_dir.empty() && (!opts || opts->read_only != 0);
    const uint32_t ready_timeout = (opts && opts->ready_timeout_ms > 0) ? opts->ready_timeout_ms : 15000u;

#ifdef PLYFS_SDK_HAS_BACKENDS
    unionfs_backends::HttpRangeOptions http_opts;
    {
        std::string c_err;
        if (!build_sdk_http_options(cache_mode_cstr, 1u, &http_opts, &c_err)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, c_err);
        }
    }
#else
    (void)cache_mode_cstr;
#endif

#ifdef _WIN32
    std::wstring source_w, target_w, cow_w;
    if (!utf8_to_wide(source_utf8, &source_w) || !utf8_to_wide(target_utf8, &target_w)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid UTF-8 source or target path");
    }
    source_w = absolutize_spec_if_local(source_w);
    target_w = absolutize_target_if_dir(target_w);
    if (!cow_dir.empty()) {
        if (!utf8_to_wide(cow_dir, &cow_w)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid UTF-8 cow_dir path");
        }
        cow_w = absolutize_target_if_dir(cow_w);
        if (!create_directories_wide(cow_w)) {
            return set_err(PLYFS_ERR_IO_ERROR, "failed to create cow directory: " + cow_dir);
        }
    }

    const bool is_fusewire = plyfs_fuse_wire::is_fuse_wire_uri(source_utf8);
    bool is_http_src = false;
#ifdef PLYFS_SDK_HAS_BACKENDS
    is_http_src = !is_fusewire && unionfs_backends::is_remote_network_url(source_w);
#endif

    const bool single_layer_writable = is_fusewire && !read_only && cow_w.empty();
    FrontendType fe_type = FrontendType::Auto;
    std::string fe_name;
    const plyfs_error_t fe_err = select_windows_frontend(
        fe_req, single_layer_writable,
        /*has_inmem_cow=*/((is_http_src || is_fusewire) && !cow_w.empty()), &fe_type, &fe_name);
    if (fe_err != PLYFS_OK) return fe_err;

    std::unique_ptr<ScopedMemBackendToken> mem_guard;
    FrontendConfig cfg;
    cfg.mount_point = target_w;
    if (!cow_w.empty()) {
        cfg.upper_path = cow_w;
        cfg.mount_flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    } else if (read_only) {
        cfg.mount_flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    }

    bool mounted_via_inmem = false;
    bool resolved_by_probe = false;
    BackendPlan plan;
    std::string probe_err;

    if (is_fusewire) {
        std::string fw_err;
        auto posix_fs = plyfs_fuse_wire::open_fuse_wire_fs(
            source_utf8, /*read_only=*/read_only || !cow_w.empty(), &fw_err);
        if (!posix_fs) {
            return set_err(PLYFS_ERR_IO_ERROR,
                           fw_err.empty() ? "failed to connect fusewire:// endpoint" : fw_err);
        }
        auto bk = std::make_unique<plyfs::PosixBackendAdapter>(std::move(posix_fs));
        if (fe_type == FrontendType::ProjFs && cow_w.empty() && read_only) {
            cfg.preopened_readonly_lower = std::shared_ptr<Backend>(std::move(bk));
        } else {
            mem_guard = std::make_unique<ScopedMemBackendToken>(std::move(bk));
            if (single_layer_writable) {
                cfg.single_layer_writable = true;
                cfg.upper_backend_name = "plyfs_mem";
                cfg.upper_path = mem_guard->token;
            } else {
                cfg.lower_backend_name = "plyfs_mem";
                cfg.lower_path = mem_guard->token;
            }
        }
        mounted_via_inmem = true;
    }

#ifdef PLYFS_SDK_HAS_BACKENDS
    if (is_http_src) {
        std::string fmt, img_err;
        auto posix_fs = unionfs_backends::open_posix_image_fs(
            wide_to_utf8(source_w), fmt_hint, /*readonly=*/true, &fmt, &img_err, &http_opts);
        if (!posix_fs) {
            return set_err(PLYFS_ERR_UNSUPPORTED,
                           img_err.empty() ? "failed to open remote HTTP source" : img_err);
        }
        if (http_opts.cache_mode == unionfs_backends::HttpCacheMode::None) {
            BackendCacheHints h;
            h.prefer_zero_data_cache = true;
            h.has_data_cache_mb = true;
            h.data_cache_mb = 0;
            h.has_idle_ttl_sec = true;
            h.idle_ttl_sec = 0;
            posix_fs->configure_cache(h);
        }
        auto bk = std::make_unique<plyfs::PosixBackendAdapter>(std::move(posix_fs));
        if (fe_type == FrontendType::ProjFs && cow_w.empty()) {
            cfg.preopened_readonly_lower = std::shared_ptr<Backend>(std::move(bk));
        } else {
            mem_guard = std::make_unique<ScopedMemBackendToken>(std::move(bk));
            cfg.lower_backend_name = "plyfs_mem";
            cfg.lower_path = mem_guard->token;
        }
        mounted_via_inmem = true;
    }
#endif

    if (!mounted_via_inmem) {
        FormatProbeOptions fopts;
        fopts.plugins_dir = sdk_plugins_directory();
        if (!fmt_hint.empty() && to_lower_ascii(fmt_hint) != "auto") {
            fopts.backend_override = fmt_hint;
        }
        fopts.want_writable = !read_only && cow_w.empty();
        fopts.is_projfs = (fe_type == FrontendType::ProjFs);
        fopts.allow_remote_http = true;
        resolved_by_probe = fastfs_resolve_backend_ex(source_w, fopts, &plan, &probe_err);
        if (resolved_by_probe) {
            std::string load_err;
            const bool plugin_ok =
                plan.plugin_dll.empty() || ensure_win32_plugin_loaded(plan.plugin_dll, true, &load_err);
            const bool backend_ready =
                plugin_ok && (plan.backend_name.empty() || vfsbridge_backend_registered_by_name(plan.backend_name));
            if (backend_ready) {
                cfg.lower_path = !plan.effective_source_path.empty() ? plan.effective_source_path : source_w;
                if (!plan.backend_name.empty() && fe_type != FrontendType::ProjFs) {
                    cfg.lower_backend_name = plan.backend_name;
                }
            }
        }
    }

    if (!mounted_via_inmem && cfg.lower_path.empty() && !cfg.preopened_readonly_lower) {
        // Fallback: open directly via built-in MIT PosixImageFactory when plugin DLLs are absent.
#ifdef PLYFS_SDK_HAS_BACKENDS
        std::string fmt, img_err;
        auto posix_fs = unionfs_backends::open_posix_image_fs(
            wide_to_utf8(source_w), fmt_hint, true, &fmt, &img_err, &http_opts);
        if (posix_fs) {
            if (http_opts.cache_mode == unionfs_backends::HttpCacheMode::None) {
                BackendCacheHints h;
                h.prefer_zero_data_cache = true;
                h.has_data_cache_mb = true;
                h.data_cache_mb = 0;
                h.has_idle_ttl_sec = true;
                h.idle_ttl_sec = 0;
                posix_fs->configure_cache(h);
            }
            auto bk = std::make_unique<plyfs::PosixBackendAdapter>(std::move(posix_fs));
            if (fe_type == FrontendType::ProjFs && cow_w.empty()) {
                cfg.preopened_readonly_lower = std::shared_ptr<Backend>(std::move(bk));
            } else {
                mem_guard = std::make_unique<ScopedMemBackendToken>(std::move(bk));
                cfg.lower_backend_name = "plyfs_mem";
                cfg.lower_path = mem_guard->token;
            }
            mounted_via_inmem = true;
        } else if (!resolved_by_probe) {
            return set_err(PLYFS_ERR_UNSUPPORTED,
                           !probe_err.empty() ? probe_err : (!img_err.empty() ? img_err : "unsupported mount source"));
        }
#else
        if (!resolved_by_probe) {
            return set_err(PLYFS_ERR_UNSUPPORTED,
                           probe_err.empty() ? "unsupported mount source" : probe_err);
        }
#endif
    }

    if (!mounted_via_inmem && cfg.lower_path.empty()) {
        return set_err(PLYFS_ERR_IMPLEMENTATION_NOT_FOUND,
                       "required backend plugin not loaded for source: " + std::string(source_utf8));
    }

    std::string create_err;
    auto fe = create_vfsbridge(fe_type, cfg, &create_err);
    if (!fe) {
        return set_err(PLYFS_ERR_INTERNAL, create_err.empty() ? "create_vfsbridge failed" : create_err);
    }
    auto pipeline = std::make_unique<FrontendPipeline>(std::move(fe));
    const int start_rc = pipeline->start(nullptr, ready_timeout);
    if (start_rc != 0) {
        std::string msg = pipeline->last_error();
        pipeline->stop();
        return set_err(errno_to_plyfs_err(start_rc),
                       msg.empty() ? "mount failed" : msg);
    }
    if (fe_type == FrontendType::Dokan) {
        wait_dokan_mount_accessible(target_w, pipeline.get(), ready_timeout);
    }

    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = fe_name;
    handle->target = wide_to_utf8(target_w);
    handle->pipeline = std::move(pipeline);
    *out_handle = handle;
    return clear_ok();

#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    if (!fe_req.empty() && fe_req != "auto" && fe_req != "fuse3") {
        return set_err(PLYFS_ERR_UNSUPPORTED, "unsupported Linux frontend: " + fe_req);
    }

    const bool is_fusewire = plyfs_fuse_wire::is_fuse_wire_uri(source_utf8);
    struct stat src_st{};
    const bool is_host_dir = !is_fusewire && (::stat(source_utf8, &src_st) == 0 && S_ISDIR(src_st.st_mode));
    std::unique_ptr<plyfs::PosixFsOps> fs;

    if (!cow_dir.empty()) {
        if (!create_dirs_posix(cow_dir)) {
            return set_err(PLYFS_ERR_IO_ERROR, "failed to create cow directory: " + cow_dir);
        }
        std::shared_ptr<plyfs_fuse::LowerSource> lower;
        if (is_fusewire) {
            std::string fw_err;
            auto fw = plyfs_fuse_wire::open_fuse_wire_fs(source_utf8, /*read_only=*/true, &fw_err);
            if (!fw) {
                return set_err(PLYFS_ERR_IO_ERROR,
                               fw_err.empty() ? "failed to connect fusewire:// endpoint" : fw_err);
            }
            lower = std::make_shared<PosixFsOpsLowerSource>(std::move(fw), "fusewire");
        } else if (is_host_dir) {
            auto rl = std::make_shared<plyfs_fuse::ReadonlyLower>();
            std::string lerr;
            if (!rl->open_root(source_utf8, &lerr)) {
                return set_err(PLYFS_ERR_IO_ERROR, lerr.empty() ? "failed to open lower dir" : lerr);
            }
            lower = std::make_shared<plyfs_fuse::DirLowerSource>(std::move(rl));
        } else {
#ifdef PLYFS_SDK_HAS_BACKENDS
            auto img = std::make_shared<plyfs_fuse::PosixImageLowerSource>();
            std::string lerr;
            if (!img->open(source_utf8, fmt_hint, &lerr, &http_opts)) {
                return set_err(PLYFS_ERR_UNSUPPORTED, lerr.empty() ? "failed to open lower image" : lerr);
            }
            lower = std::move(img);
#else
            return set_err(PLYFS_ERR_UNSUPPORTED, "plyfs_backends not linked; cannot open image lower");
#endif
        }
        auto store = std::make_unique<plyfs_fuse::OverlayStore>();
        std::string serr;
        if (!store->open(std::move(lower), cow_dir, plyfs_fuse::SymlinkPolicy::RejectEscape, &serr)) {
            return set_err(PLYFS_ERR_IO_ERROR, serr.empty() ? "OverlayStore::open failed" : serr);
        }
        fs = std::make_unique<OverlayStorePosixFsOps>(std::move(store), cow_dir);
    } else {
        if (is_fusewire) {
            std::string fw_err;
            fs = plyfs_fuse_wire::open_fuse_wire_fs(source_utf8, read_only, &fw_err);
            if (!fs) {
                return set_err(PLYFS_ERR_IO_ERROR,
                               fw_err.empty() ? "failed to connect fusewire:// endpoint" : fw_err);
            }
        } else if (is_host_dir) {
            auto rl = std::make_shared<plyfs_fuse::ReadonlyLower>();
            std::string lerr;
            if (!rl->open_root(source_utf8, &lerr)) {
                return set_err(PLYFS_ERR_IO_ERROR, lerr.empty() ? "failed to open lower dir" : lerr);
            }
            fs = std::make_unique<DirLowerPosixFsOps>(std::move(rl));
        } else {
#ifdef PLYFS_SDK_HAS_BACKENDS
            std::string fmt, img_err;
            fs = unionfs_backends::open_posix_image_fs(
                source_utf8, fmt_hint, read_only, &fmt, &img_err, &http_opts);
            if (!fs) {
                return set_err(PLYFS_ERR_UNSUPPORTED, img_err.empty() ? "failed to open image source" : img_err);
            }
            if (http_opts.cache_mode == unionfs_backends::HttpCacheMode::None) {
                BackendCacheHints h;
                h.prefer_zero_data_cache = true;
                h.has_data_cache_mb = true;
                h.data_cache_mb = 0;
                h.has_idle_ttl_sec = true;
                h.idle_ttl_sec = 0;
                fs->configure_cache(h);
            }
#else
            return set_err(PLYFS_ERR_UNSUPPORTED, "plyfs_backends not linked; cannot open image source");
#endif
        }
    }

    plyfs_fuse::Fuse3PosixMountOptions mopts;
    mopts.mount_point = target_utf8;
    mopts.fs_name = "plyfs";
    mopts.read_only = read_only;
    mopts.allow_other = opts ? (opts->allow_other != 0) : false;
    mopts.single_thread = opts ? (opts->single_thread != 0) : false;
    mopts.kernel_cache_timeout_sec = opts ? opts->kernel_cache_timeout_sec : 0.0;
    mopts.ready_timeout_ms = ready_timeout;

    auto mnt = std::make_unique<plyfs_fuse::Fuse3PosixMount>(std::move(fs), mopts);
    const int rc = mnt->start();
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc),
                       mnt->last_error().empty() ? std::strerror(rc) : mnt->last_error());
    }

    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = "fuse3";
    handle->target = target_utf8;
    handle->fuse_mount = std::move(mnt);
    *out_handle = handle;
    return clear_ok();
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
    if (!fe_req.empty() && fe_req != "auto" && fe_req != "nfs3") {
        return set_err(PLYFS_ERR_UNSUPPORTED, "unsupported macOS frontend: " + fe_req);
    }
    if (!cow_dir.empty()) {
        return set_err(PLYFS_ERR_UNSUPPORTED, "cow_dir is not yet supported on macOS NFSv3 frontend");
    }
    std::unique_ptr<plyfs::PosixFsOps> fs;
    if (plyfs_fuse_wire::is_fuse_wire_uri(source_utf8)) {
        std::string fw_err;
        fs = plyfs_fuse_wire::open_fuse_wire_fs(source_utf8, read_only, &fw_err);
        if (!fs) {
            return set_err(PLYFS_ERR_IO_ERROR,
                           fw_err.empty() ? "failed to connect fusewire:// endpoint" : fw_err);
        }
    } else {
#ifdef PLYFS_SDK_HAS_BACKENDS
        std::string fmt, img_err;
        fs = unionfs_backends::open_posix_image_fs(
            source_utf8, fmt_hint, read_only, &fmt, &img_err, &http_opts);
        if (!fs) {
            return set_err(PLYFS_ERR_UNSUPPORTED, img_err.empty() ? "failed to open image source" : img_err);
        }
#else
        return set_err(PLYFS_ERR_UNSUPPORTED, "plyfs_backends not linked");
#endif
    }
    plyfs_nfs3::Nfs3MountOptions nopts;
    nopts.mount_point = target_utf8;
    nopts.read_only = read_only;
    nopts.uid = static_cast<uint32_t>(::geteuid());
    nopts.gid = static_cast<uint32_t>(::getegid());
    nopts.ready_timeout_ms = ready_timeout;
    auto mnt = std::make_unique<plyfs_nfs3::Nfs3PosixMount>(std::move(fs), nopts);
    const int rc = mnt->start();
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc),
                       mnt->last_error().empty() ? std::strerror(rc) : mnt->last_error());
    }
    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = "nfs3";
    handle->target = target_utf8;
    handle->nfs3_mount = std::move(mnt);
    *out_handle = handle;
    return clear_ok();
#else
    (void)fe_req;
    (void)fmt_hint;
    (void)cow_dir;
    (void)read_only;
    (void)ready_timeout;
    return set_err(PLYFS_ERR_UNSUPPORTED,
                   "filesystem mounting is not supported on this platform/build; use plyfs_vfs_open for zero-driver reads");
#endif
}

PLYFS_SDK_API plyfs_error_t plyfs_mount_block_source(
    const plyfs_block_source_ops_t *source_ops,
    const char *target_utf8,
    const plyfs_mount_opts_t *opts,
    uint32_t part_index_1based,
    plyfs_mount_handle_t **out_handle) {
    if (!source_ops || !target_utf8 || target_utf8[0] == '\0' || !out_handle) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "source_ops, target_utf8, and out_handle are required");
    }
    *out_handle = nullptr;
    if (source_ops->struct_size < sizeof(plyfs_block_source_ops_t)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid plyfs_block_source_ops_t struct_size");
    }
    if (source_ops->version != PLYFS_VFS_ABI_VERSION) {
        return set_err(PLYFS_ERR_ABI_MISMATCH, "unsupported plyfs_block_source_ops_t version");
    }
    if (!source_ops->read_at) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "source_ops->read_at is required");
    }
    if (opts) {
        if (opts->struct_size < sizeof(plyfs_mount_opts_t)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid plyfs_mount_opts_t struct_size");
        }
        if (opts->version != PLYFS_VFS_ABI_VERSION) {
            return set_err(PLYFS_ERR_ABI_MISMATCH, "unsupported plyfs_mount_opts_t version");
        }
    }

#ifndef PLYFS_SDK_HAS_BACKENDS
    (void)part_index_1based;
    return set_err(PLYFS_ERR_UNSUPPORTED,
                   "plyfs_backends not linked; custom BlockSource mount requires plyfs_backends");
#else
    const std::string fe_req = to_lower_ascii((opts && opts->frontend) ? opts->frontend : "auto");
    const std::string fmt_hint = (opts && opts->format_hint) ? opts->format_hint : "";
    const std::string cow_dir = (opts && opts->cow_dir_utf8) ? opts->cow_dir_utf8 : "";
    const bool read_only = !opts || (opts->read_only != 0);
    const uint32_t ready_timeout = (opts && opts->ready_timeout_ms > 0) ? opts->ready_timeout_ms : 15000u;

    auto port = std::make_unique<CallbackBlockImagePort>(*source_ops);
    std::string detected_fmt;
    std::string open_err;
    auto fs = unionfs_backends::open_posix_image_fs_from_port(
        std::move(port), fmt_hint, /*readonly=*/true, part_index_1based, 1u, &detected_fmt, &open_err);
    if (!fs) {
        return set_err(PLYFS_ERR_UNSUPPORTED,
                       open_err.empty() ? "failed to open filesystem from block source" : open_err);
    }

#ifdef _WIN32
    std::wstring target_w, cow_w;
    if (!utf8_to_wide(target_utf8, &target_w)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid UTF-8 target path");
    }
    target_w = absolutize_target_if_dir(target_w);
    if (!cow_dir.empty()) {
        if (!utf8_to_wide(cow_dir, &cow_w)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid UTF-8 cow_dir path");
        }
        cow_w = absolutize_target_if_dir(cow_w);
        if (!create_directories_wide(cow_w)) {
            return set_err(PLYFS_ERR_IO_ERROR, "failed to create cow directory: " + cow_dir);
        }
    }

    const bool has_cow = !cow_w.empty();
    FrontendType fe_type = FrontendType::Auto;
    std::string fe_name;
    const plyfs_error_t fe_err = select_windows_frontend(
        fe_req, /*single_layer_writable=*/false, has_cow, &fe_type, &fe_name);
    if (fe_err != PLYFS_OK) return fe_err;

    auto backend = std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
    std::unique_ptr<ScopedMemBackendToken> mem_guard;
    FrontendConfig cfg;
    cfg.mount_point = target_w;
    if (fe_type == FrontendType::ProjFs) {
        cfg.preopened_readonly_lower = std::shared_ptr<Backend>(std::move(backend));
        cfg.mount_flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    } else {
        mem_guard = std::make_unique<ScopedMemBackendToken>(std::move(backend));
        cfg.lower_path = mem_guard->token;
        cfg.lower_backend_name = "plyfs_mem";
        if (has_cow) {
            cfg.upper_path = cow_w;
            cfg.mount_flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
        } else {
            cfg.mount_flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        }
    }

    std::string create_err;
    auto fe = create_vfsbridge(fe_type, cfg, &create_err);
    if (!fe) {
        return set_err(PLYFS_ERR_INTERNAL, create_err.empty() ? "create_vfsbridge failed" : create_err);
    }
    auto pipeline = std::make_unique<FrontendPipeline>(std::move(fe));
    const int start_rc = pipeline->start(nullptr, ready_timeout);
    if (start_rc != 0) {
        std::string msg = pipeline->last_error();
        pipeline->stop();
        return set_err(errno_to_plyfs_err(start_rc), msg.empty() ? "mount failed" : msg);
    }
    if (fe_type == FrontendType::Dokan) {
        wait_dokan_mount_accessible(target_w, pipeline.get(), ready_timeout);
    }

    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = fe_name;
    handle->target = wide_to_utf8(target_w);
    handle->pipeline = std::move(pipeline);
    *out_handle = handle;
    return clear_ok();
#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    if (!fe_req.empty() && fe_req != "auto" && fe_req != "fuse3") {
        return set_err(PLYFS_ERR_UNSUPPORTED, "unsupported Linux frontend: " + fe_req);
    }
    if (!cow_dir.empty()) {
        if (!create_dirs_posix(cow_dir)) {
            return set_err(PLYFS_ERR_IO_ERROR, "failed to create cow directory: " + cow_dir);
        }
        auto lower = std::make_shared<PosixFsOpsLowerSource>(
            std::move(fs), detected_fmt.empty() ? "block" : ("block:" + detected_fmt));
        auto store = std::make_unique<plyfs_fuse::OverlayStore>();
        std::string serr;
        if (!store->open(std::move(lower), cow_dir, plyfs_fuse::SymlinkPolicy::RejectEscape, &serr)) {
            return set_err(PLYFS_ERR_IO_ERROR, serr.empty() ? "OverlayStore::open failed" : serr);
        }
        fs = std::make_unique<OverlayStorePosixFsOps>(std::move(store), cow_dir);
    }

    plyfs_fuse::Fuse3PosixMountOptions mopts;
    mopts.mount_point = target_utf8;
    mopts.fs_name = "plyfs";
    mopts.read_only = cow_dir.empty() && read_only;
    mopts.allow_other = opts ? (opts->allow_other != 0) : false;
    mopts.single_thread = opts ? (opts->single_thread != 0) : false;
    mopts.kernel_cache_timeout_sec = opts ? opts->kernel_cache_timeout_sec : 0.0;
    mopts.ready_timeout_ms = ready_timeout;

    auto mnt = std::make_unique<plyfs_fuse::Fuse3PosixMount>(std::move(fs), mopts);
    const int rc = mnt->start();
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc),
                       mnt->last_error().empty() ? std::strerror(rc) : mnt->last_error());
    }

    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = "fuse3";
    handle->target = target_utf8;
    handle->fuse_mount = std::move(mnt);
    *out_handle = handle;
    return clear_ok();
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
    if (!fe_req.empty() && fe_req != "auto" && fe_req != "nfs3") {
        return set_err(PLYFS_ERR_UNSUPPORTED, "unsupported macOS frontend: " + fe_req);
    }
    if (!cow_dir.empty()) {
        return set_err(PLYFS_ERR_UNSUPPORTED, "cow_dir is not yet supported on macOS NFSv3 frontend");
    }
    plyfs_nfs3::Nfs3MountOptions nopts;
    nopts.mount_point = target_utf8;
    nopts.read_only = read_only;
    nopts.uid = static_cast<uint32_t>(::geteuid());
    nopts.gid = static_cast<uint32_t>(::getegid());
    nopts.ready_timeout_ms = ready_timeout;

    auto mnt = std::make_unique<plyfs_nfs3::Nfs3PosixMount>(std::move(fs), nopts);
    const int rc = mnt->start();
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc),
                       mnt->last_error().empty() ? std::strerror(rc) : mnt->last_error());
    }

    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = "nfs3";
    handle->target = target_utf8;
    handle->nfs3_mount = std::move(mnt);
    *out_handle = handle;
    return clear_ok();
#else
    (void)fe_req;
    (void)cow_dir;
    (void)read_only;
    (void)ready_timeout;
    return set_err(PLYFS_ERR_UNSUPPORTED,
                   "filesystem mounting is not supported on this platform/build");
#endif
#endif // PLYFS_SDK_HAS_BACKENDS
}

PLYFS_SDK_API plyfs_error_t plyfs_mount_fuse_ops(
    const struct plyfs_fuse_operations *ops,
    const plyfs_fuse_mount_opts_t *opts,
    plyfs_mount_handle_t **out_handle) {
    if (!ops || !opts || !opts->target_utf8 || opts->target_utf8[0] == '\0' || !out_handle) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "ops, opts->target_utf8, and out_handle are required");
    }
    *out_handle = nullptr;
    if (opts->struct_size < sizeof(plyfs_fuse_mount_opts_t)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid plyfs_fuse_mount_opts_t struct_size");
    }
    if (opts->version != PLYFS_VFS_ABI_VERSION) {
        return set_err(PLYFS_ERR_ABI_MISMATCH, "unsupported plyfs_fuse_mount_opts_t version");
    }

    const std::string fe_req = to_lower_ascii(opts->frontend ? opts->frontend : "auto");
    const std::string cow_dir = opts->cow_dir_utf8 ? opts->cow_dir_utf8 : "";
    const bool read_only = opts->read_only != 0;
    const bool serialize_calls = opts->serialize_calls != 0;
    const bool enable_cache = opts->enable_cache != 0;
    const uint32_t ready_timeout = opts->ready_timeout_ms > 0 ? opts->ready_timeout_ms : 15000u;
    const uint64_t meta_ttl_ms = opts->meta_ttl_ms > 0 ? opts->meta_ttl_ms : 1000ULL;

    auto make_adapted_fs = [&](uint32_t uid, uint32_t gid) -> std::unique_ptr<plyfs::PosixFsOps> {
        plyfs::FuseAdapterOptions aopts;
        aopts.root_utf8 = "/";
        aopts.read_only = read_only;
        aopts.serialize_calls = serialize_calls;
        aopts.user_data = opts->user_data;
        aopts.uid = uid;
        aopts.gid = gid;
        std::unique_ptr<plyfs::PosixFsOps> fs = std::make_unique<plyfs::FuseOpsAdapter>(*ops, aopts);
        if (enable_cache) {
            plyfs::PosixCacheConfig ccfg;
            ccfg.meta_ttl_ms = meta_ttl_ms;
            ccfg.cache_meta_when_writable = !read_only;
            ccfg.data_max_bytes = read_only ? (64ULL * 1024ULL * 1024ULL) : 0ULL;
            fs = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs), ccfg);
        }
        return fs;
    };

#ifdef _WIN32
    std::wstring target_w, cow_w;
    if (!utf8_to_wide(opts->target_utf8, &target_w)) {
        return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid UTF-8 target path");
    }
    target_w = absolutize_target_if_dir(target_w);
    if (!cow_dir.empty()) {
        if (!utf8_to_wide(cow_dir, &cow_w)) {
            return set_err(PLYFS_ERR_INVALID_ARGUMENT, "invalid UTF-8 cow_dir path");
        }
        cow_w = absolutize_target_if_dir(cow_w);
        if (!create_directories_wide(cow_w)) {
            return set_err(PLYFS_ERR_IO_ERROR, "failed to create cow directory: " + cow_dir);
        }
    }

    const bool single_layer_writable = !read_only && cow_w.empty();
    const bool has_inmem_cow = !cow_w.empty();
    FrontendType fe_type = FrontendType::Auto;
    std::string fe_name;
    const plyfs_error_t fe_err = select_windows_frontend(
        fe_req, single_layer_writable, has_inmem_cow, &fe_type, &fe_name);
    if (fe_err != PLYFS_OK) return fe_err;

    auto posix_fs = make_adapted_fs(0u, 0u);
    auto backend = std::make_unique<plyfs::PosixBackendAdapter>(std::move(posix_fs));

    std::unique_ptr<ScopedMemBackendToken> mem_guard;
    FrontendConfig cfg;
    cfg.mount_point = target_w;
    if (fe_type == FrontendType::ProjFs) {
        cfg.preopened_readonly_lower = std::shared_ptr<Backend>(std::move(backend));
        cfg.mount_flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    } else {
        mem_guard = std::make_unique<ScopedMemBackendToken>(std::move(backend));
        if (!cow_w.empty()) {
            cfg.lower_backend_name = "plyfs_mem";
            cfg.lower_path = mem_guard->token;
            cfg.upper_path = cow_w;
            cfg.mount_flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
        } else if (read_only) {
            cfg.lower_backend_name = "plyfs_mem";
            cfg.lower_path = mem_guard->token;
            cfg.mount_flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        } else {
            cfg.single_layer_writable = true;
            cfg.upper_backend_name = "plyfs_mem";
            cfg.upper_path = mem_guard->token;
        }
    }

    std::string create_err;
    auto fe = create_vfsbridge(fe_type, cfg, &create_err);
    if (!fe) {
        return set_err(PLYFS_ERR_INTERNAL, create_err.empty() ? "create_vfsbridge failed" : create_err);
    }
    auto pipeline = std::make_unique<FrontendPipeline>(std::move(fe));
    const int start_rc = pipeline->start(nullptr, ready_timeout);
    if (start_rc != 0) {
        std::string msg = pipeline->last_error();
        pipeline->stop();
        return set_err(errno_to_plyfs_err(start_rc),
                       msg.empty() ? "mount failed" : msg);
    }
    if (fe_type == FrontendType::Dokan) {
        wait_dokan_mount_accessible(target_w, pipeline.get(), ready_timeout);
    }

    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = fe_name;
    handle->target = wide_to_utf8(target_w);
    handle->pipeline = std::move(pipeline);
    *out_handle = handle;
    return clear_ok();

#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    if (!fe_req.empty() && fe_req != "auto" && fe_req != "fuse3") {
        return set_err(PLYFS_ERR_UNSUPPORTED, "unsupported Linux frontend: " + fe_req);
    }

    auto fs = make_adapted_fs(static_cast<uint32_t>(::geteuid()), static_cast<uint32_t>(::getegid()));
    bool effective_ro = read_only;
    if (!cow_dir.empty()) {
        if (!create_dirs_posix(cow_dir)) {
            return set_err(PLYFS_ERR_IO_ERROR, "failed to create cow directory: " + cow_dir);
        }
        auto lower = std::make_shared<PosixFsOpsLowerSource>(std::move(fs), "fuse_ops");
        auto store = std::make_unique<plyfs_fuse::OverlayStore>();
        std::string serr;
        if (!store->open(std::move(lower), cow_dir, plyfs_fuse::SymlinkPolicy::RejectEscape, &serr)) {
            return set_err(PLYFS_ERR_IO_ERROR, serr.empty() ? "OverlayStore::open failed" : serr);
        }
        fs = std::make_unique<OverlayStorePosixFsOps>(std::move(store), cow_dir);
        effective_ro = false;
    }

    plyfs_fuse::Fuse3PosixMountOptions mopts;
    mopts.mount_point = opts->target_utf8;
    mopts.fs_name = (opts->fs_name && opts->fs_name[0] != '\0') ? opts->fs_name : "plyfs";
    mopts.read_only = effective_ro;
    mopts.allow_other = opts->allow_other != 0;
    mopts.single_thread = opts->single_thread != 0;
    mopts.kernel_cache_timeout_sec = opts->kernel_cache_timeout_sec;
    mopts.ready_timeout_ms = ready_timeout;

    auto mnt = std::make_unique<plyfs_fuse::Fuse3PosixMount>(std::move(fs), mopts);
    const int rc = mnt->start();
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc),
                       mnt->last_error().empty() ? std::strerror(rc) : mnt->last_error());
    }

    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = "fuse3";
    handle->target = opts->target_utf8;
    handle->fuse_mount = std::move(mnt);
    *out_handle = handle;
    return clear_ok();
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
    if (!fe_req.empty() && fe_req != "auto" && fe_req != "nfs3") {
        return set_err(PLYFS_ERR_UNSUPPORTED, "unsupported macOS frontend: " + fe_req);
    }
    if (!cow_dir.empty()) {
        return set_err(PLYFS_ERR_UNSUPPORTED, "cow_dir is not yet supported on macOS NFSv3 frontend");
    }
    auto fs = make_adapted_fs(static_cast<uint32_t>(::geteuid()), static_cast<uint32_t>(::getegid()));
    plyfs_nfs3::Nfs3MountOptions nopts;
    nopts.mount_point = opts->target_utf8;
    nopts.read_only = read_only;
    nopts.uid = static_cast<uint32_t>(::geteuid());
    nopts.gid = static_cast<uint32_t>(::getegid());
    nopts.ready_timeout_ms = ready_timeout;

    auto mnt = std::make_unique<plyfs_nfs3::Nfs3PosixMount>(std::move(fs), nopts);
    const int rc = mnt->start();
    if (rc != 0) {
        return set_err(errno_to_plyfs_err(rc),
                       mnt->last_error().empty() ? std::strerror(rc) : mnt->last_error());
    }

    auto *handle = new plyfs_mount_handle_t();
    handle->frontend = "nfs3";
    handle->target = opts->target_utf8;
    handle->nfs3_mount = std::move(mnt);
    *out_handle = handle;
    return clear_ok();
#else
    (void)fe_req;
    (void)cow_dir;
    (void)make_adapted_fs;
    (void)ready_timeout;
    return set_err(PLYFS_ERR_UNSUPPORTED,
                   "filesystem mounting is not supported on this platform/build");
#endif
}

PLYFS_SDK_API plyfs_error_t plyfs_unmount(plyfs_mount_handle_t *handle) {
    if (!handle) return clear_ok();
#ifdef _WIN32
    if (handle->pipeline) {
        handle->pipeline->stop();
        handle->pipeline.reset();
    }
#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    if (handle->fuse_mount) {
        handle->fuse_mount->stop();
        handle->fuse_mount.reset();
    }
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
    if (handle->nfs3_mount) {
        handle->nfs3_mount->stop();
        handle->nfs3_mount.reset();
    }
#endif
    delete handle;
    return clear_ok();
}

PLYFS_SDK_API const char *plyfs_mount_frontend_name(const plyfs_mount_handle_t *handle) {
    return handle ? handle->frontend.c_str() : "";
}

PLYFS_SDK_API const char *plyfs_mount_target(const plyfs_mount_handle_t *handle) {
    return handle ? handle->target.c_str() : "";
}

PLYFS_SDK_API int plyfs_mount_is_running(const plyfs_mount_handle_t *handle) {
    if (!handle) return 0;
#ifdef _WIN32
    return (handle->pipeline && handle->pipeline->running()) ? 1 : 0;
#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    return (handle->fuse_mount && handle->fuse_mount->is_running()) ? 1 : 0;
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
    return (handle->nfs3_mount && handle->nfs3_mount->is_running()) ? 1 : 0;
#else
    return 0;
#endif
}

} // extern "C"

namespace {

std::atomic<bool> g_fuse_main_stop{false};

#ifdef _WIN32
BOOL WINAPI fuse_main_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) {
        g_fuse_main_stop.store(true, std::memory_order_release);
        return TRUE;
    }
    return FALSE;
}
#else
void fuse_main_signal_handler(int /*sig*/) {
    g_fuse_main_stop.store(true, std::memory_order_release);
}
#endif

void print_fuse_main_help(const char *prog) {
    std::fprintf(
        stderr,
        "Usage: %s [options] <mountpoint>\n\n"
        "PlyFS Drop-in FUSE3 Options:\n"
        "  -h, --help                Print help and exit\n"
        "  -V, --version             Print PlyFS FUSE3 version and exit\n"
        "  -f                        Foreground operation (default on PlyFS)\n"
        "  -s                        Single-threaded / serialized callback mode\n"
        "  -d                        Enable verbose mount diagnostics\n"
        "  -o opt[,opt...]           Mount options:\n"
        "       ro | rw              Read-only or read-write mount\n"
        "       allow_other          Allow other users (Linux FUSE3)\n"
        "       single_thread        Single-threaded event loop\n"
        "       serialize            Serialize FUSE callbacks with mutex (default)\n"
        "       multithreaded        Disable callback serialization lock\n"
        "       no_cache             Disable CachedPosixFsOps wrapper\n"
        "       meta_ttl_ms=<ms>     Metadata TTL cache duration in ms\n"
        "       fsname=<name>        Filesystem name\n"
        "       frontend=<name>      auto|winfsp|dokan|projfs|fuse3\n"
        "       cow=<dir>            Writable COW upper directory\n"
        "       ready_file=<path>    Touch path once mounted and ready\n"
        "       ignore_case          Case-insensitive lookup fallback\n"
        "       win_names            Enforce Win32 legal filename checks\n"
        "       no_defer_unlink      Disable deferred unlink of open files\n",
        prog ? prog : "fuse3_app");
}

struct FuseHlParsedOpts {
    std::string prog = "fuse3_app";
    std::string mountpoint;
    std::string frontend = "auto";
    std::string cow_dir;
    std::string fs_name = "plyfs_fuse3";
    std::string ready_file;
    bool explicit_ro = false;
    bool explicit_rw = false;
    bool serialize_calls = true;
    bool single_thread = false;
    bool allow_other = false;
    bool enable_cache = true;
    bool debug_mode = false;
    bool ignore_case = false;
    bool win_names = false;
    bool defer_unlink = true;
    bool show_help = false;
    bool show_version = false;
    uint64_t meta_ttl_ms = 500u;
};

void apply_fuse_hl_o_list(FuseHlParsedOpts *out, const std::string &list) {
    size_t pos = 0;
    while (pos <= list.size()) {
        size_t comma = list.find(',', pos);
        const std::string item = (comma == std::string::npos)
            ? list.substr(pos)
            : list.substr(pos, comma - pos);
        if (item == "ro") { out->explicit_ro = true; out->explicit_rw = false; }
        else if (item == "rw") { out->explicit_rw = true; out->explicit_ro = false; }
        else if (item == "allow_other") { out->allow_other = true; }
        else if (item == "single_thread") { out->single_thread = true; out->serialize_calls = true; }
        else if (item == "serialize") { out->serialize_calls = true; }
        else if (item == "multithreaded") { out->serialize_calls = false; }
        else if (item == "no_cache") { out->enable_cache = false; }
        else if (item == "ignore_case") { out->ignore_case = true; }
        else if (item == "win_names") { out->win_names = true; }
        else if (item == "no_defer_unlink") { out->defer_unlink = false; }
        else if (item.rfind("fsname=", 0) == 0) { out->fs_name = item.substr(7); }
        else if (item.rfind("frontend=", 0) == 0) { out->frontend = item.substr(9); }
        else if (item.rfind("cow=", 0) == 0) { out->cow_dir = item.substr(4); }
        else if (item.rfind("ready_file=", 0) == 0) { out->ready_file = item.substr(11); }
        else if (item.rfind("meta_ttl_ms=", 0) == 0) {
            char *end = nullptr;
            unsigned long long v = std::strtoull(item.c_str() + 12, &end, 10);
            if (end && *end == '\0') out->meta_ttl_ms = static_cast<uint64_t>(v);
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
}

bool parse_fuse_hl_args(int argc, char *argv[], bool strict_unknown, FuseHlParsedOpts *out) {
    if (!out) return false;
    out->prog = (argc > 0 && argv && argv[0]) ? argv[0] : "fuse3_app";
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!arg) continue;
        if (std::strcmp(arg, "-h") == 0 || std::strcmp(arg, "--help") == 0) {
            out->show_help = true;
            continue;
        }
        if (std::strcmp(arg, "-V") == 0 || std::strcmp(arg, "--version") == 0) {
            out->show_version = true;
            continue;
        }
        if (std::strcmp(arg, "-f") == 0) {
            continue;
        }
        if (std::strcmp(arg, "-s") == 0) {
            out->single_thread = true;
            out->serialize_calls = true;
            continue;
        }
        if (std::strcmp(arg, "-d") == 0) {
            out->debug_mode = true;
            continue;
        }
        if (std::strcmp(arg, "-o") == 0 && i + 1 < argc) {
            apply_fuse_hl_o_list(out, argv[++i]);
            continue;
        }
        if (std::strncmp(arg, "-o", 2) == 0 && arg[2] != '\0') {
            apply_fuse_hl_o_list(out, arg + 2);
            continue;
        }
        if (arg[0] == '-') {
            if (strict_unknown) {
                std::fprintf(stderr, "%s: unknown option '%s'\n", out->prog.c_str(), arg);
                print_fuse_main_help(out->prog.c_str());
                return false;
            }
            continue;
        }
        if (out->mountpoint.empty()) {
            out->mountpoint = arg;
        }
    }
    return true;
}

plyfs_mount_handle_t *mount_fuse_hl_instance(
    const FuseHlParsedOpts &po,
    const std::string &mountpoint,
    const struct plyfs_fuse_operations &safe_ops,
    void *user_data,
    void *dispatch_cookie,
    plyfs::CachedPosixFsOps **cache_ptr_out) {
    if (cache_ptr_out) *cache_ptr_out = nullptr;

    const bool has_write_ops =
        safe_ops.write != nullptr || safe_ops.create != nullptr ||
        safe_ops.mknod != nullptr || safe_ops.mkdir != nullptr ||
        safe_ops.unlink != nullptr || safe_ops.rmdir != nullptr ||
        safe_ops.rename != nullptr || safe_ops.truncate != nullptr ||
        safe_ops.link != nullptr || safe_ops.symlink != nullptr ||
        safe_ops.chmod != nullptr || safe_ops.chown != nullptr ||
        safe_ops.utimens != nullptr;
    const bool read_only = po.explicit_ro ? true : (po.explicit_rw ? false : !has_write_ops);

    plyfs::CachedPosixFsOps *raw_cache = nullptr;
    auto make_adapted = [&](uint32_t uid, uint32_t gid) -> std::unique_ptr<plyfs::PosixFsOps> {
        plyfs::FuseAdapterOptions aopts;
        aopts.root_utf8 = "/";
        aopts.read_only = read_only;
        aopts.serialize_calls = po.serialize_calls;
        aopts.deferred_unlink_open_files = po.defer_unlink;
        aopts.enforce_windows_names = po.win_names;
        aopts.case_insensitive_lookup = po.ignore_case;
        aopts.user_data = user_data;
        aopts.dispatch_cookie = dispatch_cookie;
        aopts.uid = uid;
        aopts.gid = gid;
        std::unique_ptr<plyfs::PosixFsOps> fs =
            std::make_unique<plyfs::FuseOpsAdapter>(safe_ops, aopts);
        if (po.enable_cache) {
            plyfs::PosixCacheConfig ccfg;
            ccfg.meta_ttl_ms = po.meta_ttl_ms;
            ccfg.cache_meta_when_writable = !read_only;
            ccfg.data_max_bytes = read_only ? (64ULL * 1024ULL * 1024ULL) : 0ULL;
            auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs), ccfg);
            raw_cache = cached.get();
            fs = std::move(cached);
        }
        return fs;
    };

    plyfs_mount_handle_t *handle = nullptr;
    const std::string fe_req = to_lower_ascii(po.frontend);
    const char *prog = po.prog.c_str();

#ifdef _WIN32
    std::wstring target_w, cow_w;
    if (!utf8_to_wide(mountpoint, &target_w)) {
        std::fprintf(stderr, "%s: invalid UTF-8 mountpoint\n", prog);
        return nullptr;
    }
    target_w = absolutize_target_if_dir(target_w);
    if (!po.cow_dir.empty()) {
        if (!utf8_to_wide(po.cow_dir, &cow_w)) {
            std::fprintf(stderr, "%s: invalid UTF-8 cow directory\n", prog);
            return nullptr;
        }
        cow_w = absolutize_target_if_dir(cow_w);
        if (!create_directories_wide(cow_w)) {
            std::fprintf(stderr, "%s: failed to create cow directory: %s\n", prog, po.cow_dir.c_str());
            return nullptr;
        }
    }

    const bool single_layer_writable = !read_only && cow_w.empty();
    const bool has_inmem_cow = !cow_w.empty();
    FrontendType fe_type = FrontendType::Auto;
    std::string fe_name;
    if (select_windows_frontend(fe_req, single_layer_writable, has_inmem_cow, &fe_type, &fe_name) != PLYFS_OK) {
        std::fprintf(stderr, "%s: %s\n", prog, plyfs_sdk_last_error());
        return nullptr;
    }

    auto backend = std::make_unique<plyfs::PosixBackendAdapter>(make_adapted(0u, 0u));
    std::unique_ptr<ScopedMemBackendToken> mem_guard;
    FrontendConfig cfg;
    cfg.mount_point = target_w;
    if (fe_type == FrontendType::ProjFs) {
        cfg.preopened_readonly_lower = std::shared_ptr<Backend>(std::move(backend));
        cfg.mount_flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    } else {
        mem_guard = std::make_unique<ScopedMemBackendToken>(std::move(backend));
        if (single_layer_writable) {
            cfg.single_layer_writable = true;
            cfg.upper_backend_name = "plyfs_mem";
            cfg.upper_path = mem_guard->token;
        } else if (has_inmem_cow) {
            cfg.upper_path = cow_w;
            cfg.lower_path = mem_guard->token;
            cfg.lower_backend_name = "plyfs_mem";
            cfg.mount_flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
        } else {
            cfg.lower_path = mem_guard->token;
            cfg.lower_backend_name = "plyfs_mem";
            cfg.mount_flags = FASTFS_MOUNT_FLAG_READ_ONLY;
        }
    }

    std::string create_err;
    auto fe = create_vfsbridge(fe_type, cfg, &create_err);
    if (!fe) {
        std::fprintf(stderr, "%s: create_vfsbridge failed: %s\n", prog,
                     create_err.empty() ? "error" : create_err.c_str());
        return nullptr;
    }
    auto pipeline = std::make_unique<FrontendPipeline>(std::move(fe));
    const int start_rc = pipeline->start(nullptr, 15000u);
    if (start_rc != 0) {
        std::fprintf(stderr, "%s: mount failed: %s\n", prog,
                     pipeline->last_error().empty() ? "error" : pipeline->last_error().c_str());
        pipeline->stop();
        return nullptr;
    }
    if (fe_type == FrontendType::Dokan) {
        wait_dokan_mount_accessible(target_w, pipeline.get(), 15000u);
    }
    handle = new plyfs_mount_handle_t();
    handle->frontend = fe_name;
    handle->target = wide_to_utf8(target_w);
    handle->pipeline = std::move(pipeline);
#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    if (!fe_req.empty() && fe_req != "auto" && fe_req != "fuse3") {
        std::fprintf(stderr, "%s: unsupported Linux frontend: %s\n", prog, po.frontend.c_str());
        return nullptr;
    }
    auto fs = make_adapted(static_cast<uint32_t>(::geteuid()), static_cast<uint32_t>(::getegid()));
    bool effective_ro = read_only;
    if (!po.cow_dir.empty()) {
        if (!create_dirs_posix(po.cow_dir)) {
            std::fprintf(stderr, "%s: failed to create cow directory: %s\n", prog, po.cow_dir.c_str());
            return nullptr;
        }
        auto lower = std::make_shared<PosixFsOpsLowerSource>(std::move(fs), "fuse_main");
        auto store = std::make_unique<plyfs_fuse::OverlayStore>();
        std::string serr;
        if (!store->open(std::move(lower), po.cow_dir, plyfs_fuse::SymlinkPolicy::RejectEscape, &serr)) {
            std::fprintf(stderr, "%s: OverlayStore::open failed: %s\n", prog, serr.c_str());
            return nullptr;
        }
        fs = std::make_unique<OverlayStorePosixFsOps>(std::move(store), po.cow_dir);
        effective_ro = false;
    }

    plyfs_fuse::Fuse3PosixMountOptions mopts;
    mopts.mount_point = mountpoint;
    mopts.fs_name = po.fs_name;
    mopts.read_only = effective_ro;
    mopts.allow_other = po.allow_other;
    mopts.single_thread = po.single_thread;
    mopts.kernel_cache_timeout_sec = 0.0;
    mopts.ready_timeout_ms = 15000u;

    auto mnt = std::make_unique<plyfs_fuse::Fuse3PosixMount>(std::move(fs), mopts);
    const int rc = mnt->start();
    if (rc != 0) {
        std::fprintf(stderr, "%s: FUSE3 mount failed: %s\n", prog,
                     mnt->last_error().empty() ? std::strerror(rc) : mnt->last_error().c_str());
        return nullptr;
    }
    handle = new plyfs_mount_handle_t();
    handle->frontend = "fuse3";
    handle->target = mountpoint;
    handle->fuse_mount = std::move(mnt);
#elif defined(__APPLE__) && defined(PLYFS_SDK_HAS_NFS3)
    if (!fe_req.empty() && fe_req != "auto" && fe_req != "nfs3") {
        std::fprintf(stderr, "%s: unsupported macOS frontend: %s\n", prog, po.frontend.c_str());
        return nullptr;
    }
    if (!po.cow_dir.empty()) {
        std::fprintf(stderr, "%s: cow_dir is not yet supported on macOS NFSv3 frontend\n", prog);
        return nullptr;
    }
    auto fs = make_adapted(static_cast<uint32_t>(::geteuid()), static_cast<uint32_t>(::getegid()));
    plyfs_nfs3::Nfs3MountOptions nopts;
    nopts.mount_point = mountpoint;
    nopts.read_only = read_only;
    nopts.uid = static_cast<uint32_t>(::geteuid());
    nopts.gid = static_cast<uint32_t>(::getegid());
    nopts.ready_timeout_ms = 15000u;

    auto mnt = std::make_unique<plyfs_nfs3::Nfs3PosixMount>(std::move(fs), nopts);
    const int rc = mnt->start();
    if (rc != 0) {
        std::fprintf(stderr, "%s: NFSv3 mount failed: %s\n", prog,
                     mnt->last_error().empty() ? std::strerror(rc) : mnt->last_error().c_str());
        return nullptr;
    }
    handle = new plyfs_mount_handle_t();
    handle->frontend = "nfs3";
    handle->target = mountpoint;
    handle->nfs3_mount = std::move(mnt);
#else
    (void)make_adapted;
    (void)fe_req;
    std::fprintf(stderr, "%s: mounting not supported on this platform/build\n", prog);
    return nullptr;
#endif

    if (po.debug_mode) {
        std::fprintf(stderr, "%s: mounted %s via %s (ro=%d, serialize=%d)\n",
                     prog, handle->target.c_str(), handle->frontend.c_str(),
                     read_only ? 1 : 0, po.serialize_calls ? 1 : 0);
    }

    if (!po.ready_file.empty()) {
        if (FILE *rf = std::fopen(po.ready_file.c_str(), "wb")) {
            std::fprintf(rf, "ready frontend=%s target=%s\n",
                         handle->frontend.c_str(), handle->target.c_str());
            std::fclose(rf);
        }
    }

    if (cache_ptr_out) *cache_ptr_out = raw_cache;
    return handle;
}

} // namespace

struct plyfs_hl_fuse {
    FuseHlParsedOpts parsed;
    struct plyfs_fuse_operations ops{};
    void *user_data = nullptr;
    void *dispatch_cookie = nullptr;
    void (*cookie_destroy)(void *) = nullptr;

    struct fuse_session *proxy_session = nullptr;
    plyfs_mount_handle_t *mount_handle = nullptr;

    std::mutex cache_mu;
    plyfs::CachedPosixFsOps *cache_ptr = nullptr;

    std::mutex exit_mu;
    std::condition_variable exit_cv;
    std::atomic<bool> exited{false};
};

static void hl_proxy_on_exit(void *ctx) {
    if (auto *f = static_cast<plyfs_hl_fuse *>(ctx)) {
        plyfs_hl_fuse_exit(f);
    }
}

extern "C" {

PLYFS_SDK_API plyfs_hl_fuse_t *plyfs_hl_fuse_new(
    int argc,
    char *argv[],
    const struct plyfs_fuse_operations *ops,
    size_t ops_size,
    void *user_data,
    void *dispatch_cookie,
    void (*cookie_destroy)(void *)) {
    if (!ops || ops_size == 0) {
        if (cookie_destroy && dispatch_cookie) cookie_destroy(dispatch_cookie);
        return nullptr;
    }
    auto *f = new plyfs_hl_fuse();
    const size_t copy_n = (std::min)(ops_size, sizeof(f->ops));
    std::memcpy(&f->ops, ops, copy_n);
    f->user_data = user_data;
    f->dispatch_cookie = dispatch_cookie;
    f->cookie_destroy = cookie_destroy;
    parse_fuse_hl_args(argc, argv, /*strict_unknown=*/false, &f->parsed);
    f->proxy_session = plyfs_ll_fuse_session_create_hl_proxy(hl_proxy_on_exit, f);
    return f;
}

PLYFS_SDK_API int plyfs_hl_fuse_mount(plyfs_hl_fuse_t *f, const char *mountpoint) {
    if (!f || !mountpoint || mountpoint[0] == '\0') return -1;
    if (f->mount_handle) return -1;
    f->exited.store(false, std::memory_order_release);
    plyfs::CachedPosixFsOps *cache_ptr = nullptr;
    plyfs_mount_handle_t *h = mount_fuse_hl_instance(
        f->parsed, mountpoint, f->ops, f->user_data, f->dispatch_cookie, &cache_ptr);
    if (!h) return -1;
    {
        std::lock_guard<std::mutex> lk(f->cache_mu);
        f->cache_ptr = cache_ptr;
    }
    f->mount_handle = h;
    return 0;
}

PLYFS_SDK_API int plyfs_hl_fuse_loop(plyfs_hl_fuse_t *f) {
    if (!f) return -1;
    while (!f->exited.load(std::memory_order_acquire)) {
        if (f->mount_handle && !plyfs_mount_is_running(f->mount_handle)) {
            break;
        }
        std::unique_lock<std::mutex> lk(f->exit_mu);
        f->exit_cv.wait_for(lk, std::chrono::milliseconds(40), [&]() {
            return f->exited.load(std::memory_order_acquire);
        });
    }
    return 0;
}

PLYFS_SDK_API int plyfs_hl_fuse_loop_mt(plyfs_hl_fuse_t *f, int clone_fd, unsigned int max_threads) {
    (void)clone_fd;
    (void)max_threads;
    return plyfs_hl_fuse_loop(f);
}

PLYFS_SDK_API void plyfs_hl_fuse_exit(plyfs_hl_fuse_t *f) {
    if (!f) return;
    f->exited.store(true, std::memory_order_release);
    f->exit_cv.notify_all();
}

PLYFS_SDK_API void plyfs_hl_fuse_unmount(plyfs_hl_fuse_t *f) {
    if (!f) return;
    {
        std::lock_guard<std::mutex> lk(f->cache_mu);
        f->cache_ptr = nullptr;
    }
    if (f->mount_handle) {
        plyfs_unmount(f->mount_handle);
        f->mount_handle = nullptr;
    }
}

PLYFS_SDK_API void plyfs_hl_fuse_destroy(plyfs_hl_fuse_t *f) {
    if (!f) return;
    plyfs_hl_fuse_unmount(f);
    if (f->proxy_session) {
        plyfs_ll_fuse_session_destroy_hl_proxy(f->proxy_session);
        f->proxy_session = nullptr;
    }
    if (f->cookie_destroy && f->dispatch_cookie) {
        f->cookie_destroy(f->dispatch_cookie);
        f->dispatch_cookie = nullptr;
    }
    delete f;
}

PLYFS_SDK_API struct fuse_session *plyfs_hl_fuse_get_session(plyfs_hl_fuse_t *f) {
    return f ? f->proxy_session : nullptr;
}

PLYFS_SDK_API int plyfs_hl_fuse_invalidate_path(plyfs_hl_fuse_t *f, const char *path) {
    if (!f) return -EINVAL;
    if (!f->mount_handle) return -ENOTCONN;
    std::lock_guard<std::mutex> lk(f->cache_mu);
    if (f->cache_ptr) {
        f->cache_ptr->invalidate_path(path);
    }
    return 0;
}

PLYFS_SDK_API void plyfs_hl_fuse_lib_help(void) {
    print_fuse_main_help("fuse3_app");
}

PLYFS_SDK_API int plyfs_fuse_main_real_ex(
    int argc,
    char *argv[],
    const struct plyfs_fuse_operations *ops,
    size_t ops_size,
    void *user_data,
    void *dispatch_cookie,
    void (*cookie_destroy)(void *)) {
    struct ScopedCookie {
        void *cookie;
        void (*destroy)(void *);
        ~ScopedCookie() {
            if (destroy && cookie) destroy(cookie);
        }
    } cookie_guard{dispatch_cookie, cookie_destroy};

    FuseHlParsedOpts po;
    if (!parse_fuse_hl_args(argc, argv, /*strict_unknown=*/true, &po)) {
        return 2;
    }
    if (po.show_help) {
        print_fuse_main_help(po.prog.c_str());
        return 0;
    }
    if (po.show_version) {
        std::fprintf(stdout, "PlyFS FUSE3 compatibility layer %s (ABI %u)\n",
                     kSdkVersion, PLYFS_VFS_ABI_VERSION);
        return 0;
    }
    if (!ops || ops_size == 0) {
        std::fprintf(stderr, "%s: fuse_operations table is NULL\n", po.prog.c_str());
        return 1;
    }
    if (po.mountpoint.empty()) {
        std::fprintf(stderr, "%s: missing mountpoint argument\n", po.prog.c_str());
        print_fuse_main_help(po.prog.c_str());
        return 2;
    }

    struct plyfs_fuse_operations safe_ops{};
    const size_t copy_n = (std::min)(ops_size, sizeof(safe_ops));
    std::memcpy(&safe_ops, ops, copy_n);

    plyfs_mount_handle_t *handle = mount_fuse_hl_instance(
        po, po.mountpoint, safe_ops, user_data, dispatch_cookie, nullptr);
    if (!handle) {
        return 1;
    }

    g_fuse_main_stop.store(false, std::memory_order_release);
#ifdef _WIN32
    SetConsoleCtrlHandler(fuse_main_ctrl_handler, TRUE);
#else
    struct sigaction sa{};
    sa.sa_handler = fuse_main_signal_handler;
    sigemptyset(&sa.sa_mask);
    struct sigaction prev_int{}, prev_term{};
    sigaction(SIGINT, &sa, &prev_int);
    sigaction(SIGTERM, &sa, &prev_term);
#endif

    while (!g_fuse_main_stop.load(std::memory_order_acquire) &&
           plyfs_mount_is_running(handle)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }

#ifdef _WIN32
    SetConsoleCtrlHandler(fuse_main_ctrl_handler, FALSE);
#else
    sigaction(SIGINT, &prev_int, nullptr);
    sigaction(SIGTERM, &prev_term, nullptr);
#endif

    plyfs_unmount(handle);
    return 0;
}

PLYFS_SDK_API int plyfs_fuse_main_real(
    int argc,
    char *argv[],
    const struct plyfs_fuse_operations *ops,
    size_t ops_size,
    void *user_data) {
    return plyfs_fuse_main_real_ex(argc, argv, ops, ops_size, user_data, nullptr, nullptr);
}

PLYFS_SDK_API void plyfs_sdk_free_string(char *s) {
    std::free(s);
}

PLYFS_SDK_API int plyfs_sdk_extract_exec_v1(
    const char *source_spec,
    const char *nested_image_path,
    const char *format_hint,
    const char *nested_format_hint,
    uint32_t wim_img_idx,
    int allow_remote,
    const char *cache_dir,
    uint32_t http_block_size,
    const char *const *inner_paths,
    const char *const *output_paths,
    size_t item_count,
    char **json_out) {
    auto json_escape = [](const std::string &in) -> std::string {
        std::string out;
        out.reserve(in.size() + 8);
        out.push_back('"');
        for (unsigned char c : in) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20u) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        out.push_back('"');
        return out;
    };
    auto set_json_out = [&](const std::string &s) {
        if (!json_out) return;
        char *buf = static_cast<char *>(std::malloc(s.size() + 1));
        if (buf) {
            std::memcpy(buf, s.data(), s.size());
            buf[s.size()] = '\0';
        }
        *json_out = buf;
    };

#if defined(PLYFS_SDK_HAS_BACKENDS) && (defined(PLYFS_SDK_HAS_EXTRACT) || !defined(_WIN32))
    unionfs_backends::PosixExtractRequest req;
    if (source_spec) req.source_spec = source_spec;
    if (nested_image_path) req.nested_image_path = nested_image_path;
    if (format_hint) req.format_hint = format_hint;
    if (nested_format_hint) req.nested_format_hint = nested_format_hint;
    if (wim_img_idx > 0) req.wim_img_idx = wim_img_idx;
    req.allow_remote = (allow_remote != 0);
    if (cache_dir) req.cache_dir = cache_dir;
    if (http_block_size >= 4096u) req.http_block_size = http_block_size;
    if (inner_paths && output_paths) {
        req.items.reserve(item_count);
        for (size_t i = 0; i < item_count; ++i) {
            req.items.push_back({
                inner_paths[i] ? std::string(inner_paths[i]) : std::string(),
                output_paths[i] ? std::string(output_paths[i]) : std::string()
            });
        }
    }

    const auto r = unionfs_backends::extract_from_posix_image(req);
    char numbuf[64];
    std::string js;
    js.reserve(512 + r.files.size() * 192);
    js += "{\n";
    js += std::string("  \"ok\": ") + (r.ok ? "true" : "false") + ",\n";
    js += "  \"outer_format\": " + json_escape(r.outer_format) + ",\n";
    js += "  \"inner_format\": " + json_escape(r.inner_format) + ",\n";
    js += std::string("  \"is_remote\": ") + (r.is_remote ? "true" : "false") + ",\n";
    std::snprintf(numbuf, sizeof(numbuf), "%llu", static_cast<unsigned long long>(r.total_bytes_written));
    js += std::string("  \"total_bytes_written\": ") + numbuf + ",\n";
    std::snprintf(numbuf, sizeof(numbuf), "%llu", static_cast<unsigned long long>(r.range_requests));
    js += std::string("  \"range_requests\": ") + numbuf + ",\n";
    std::snprintf(numbuf, sizeof(numbuf), "%llu", static_cast<unsigned long long>(r.network_bytes_downloaded));
    js += std::string("  \"network_bytes_downloaded\": ") + numbuf + ",\n";
    std::snprintf(numbuf, sizeof(numbuf), "%llu", static_cast<unsigned long long>(r.cache_hits));
    js += std::string("  \"cache_hits\": ") + numbuf + ",\n";
    std::snprintf(numbuf, sizeof(numbuf), "%llu", static_cast<unsigned long long>(r.l1_cache_hits));
    js += std::string("  \"l1_cache_hits\": ") + numbuf + ",\n";
    std::snprintf(numbuf, sizeof(numbuf), "%llu", static_cast<unsigned long long>(r.l2_cache_hits));
    js += std::string("  \"l2_cache_hits\": ") + numbuf + ",\n";
    std::snprintf(numbuf, sizeof(numbuf), "%.2f", r.elapsed_ms);
    js += std::string("  \"elapsed_ms\": ") + numbuf + ",\n";
    js += "  \"files\": [";
    for (size_t i = 0; i < r.files.size(); ++i) {
        const auto &f = r.files[i];
        if (i > 0) js += ", ";
        std::snprintf(numbuf, sizeof(numbuf), "%llu", static_cast<unsigned long long>(f.bytes_written));
        js += "{\"inner_path\": " + json_escape(f.inner_path) +
              ", \"resolved_path\": " + json_escape(f.resolved_path) +
              ", \"output_path\": " + json_escape(f.output_path) +
              ", \"bytes_written\": " + numbuf +
              ", \"sha256\": " + json_escape(f.sha256_hex) + "}";
    }
    js += "],\n";
    js += "  \"error\": " + json_escape(r.error) + "\n";
    js += "}\n";
    set_json_out(js);
    return r.ok ? 0 : 1;
#else
    (void)source_spec; (void)nested_image_path; (void)format_hint; (void)nested_format_hint;
    (void)wim_img_idx; (void)allow_remote; (void)cache_dir; (void)http_block_size;
    (void)inner_paths; (void)output_paths; (void)item_count;
    set_json_out("{\"ok\":false,\"error\":\"plyfs-sdk built without extract support\"}\n");
    return 1;
#endif
}

} // extern "C"
