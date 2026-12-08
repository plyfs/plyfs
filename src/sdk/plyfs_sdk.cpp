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
#include <common/http_range_port.h>
#include <common/posix_image_factory.h>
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
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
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
#endif
};

namespace {

constexpr const char *kSdkVersion = "0.3.5";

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

std::wstring sdk_plugins_directory() {
    wchar_t env_buf[4096]{};
    const DWORD n = GetEnvironmentVariableW(L"PLYFS_PLUGIN_DIR", env_buf, 4096);
    if (n > 0 && n < 4096) {
        return std::wstring(env_buf, n);
    }
    const std::wstring mod_dir = sdk_module_directory();
    if (mod_dir.empty()) {
        return fastfs::runtime::PluginLoader::executable_plugin_directory();
    }
    const std::wstring sub = mod_dir + L"\\plugins";
    if (win_file_exists(sub + L"\\plugins.manifest")) {
        return sub;
    }
    if (win_file_exists(mod_dir + L"\\plugins.manifest")) {
        return mod_dir;
    }
    return sub;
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

#endif // __linux__ && PLYFS_SDK_HAS_FUSE3

#ifdef PLYFS_SDK_HAS_BACKENDS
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
    uint64_t caps = 0;
#ifdef PLYFS_SDK_HAS_BACKENDS
    caps |= PLYFS_SDK_CAP_VFS_OPEN;
#endif
#ifdef _WIN32
    caps |= PLYFS_SDK_CAP_VFS_OPEN;
    std::string ignored;
    ensure_win32_frontends_loaded("auto", &ignored);
    if (vfsbridge_available(FrontendType::WinFsp)) caps |= PLYFS_SDK_CAP_MOUNT_WINFSP;
    if (vfsbridge_available(FrontendType::Dokan)) caps |= PLYFS_SDK_CAP_MOUNT_DOKAN;
    if (vfsbridge_available(FrontendType::ProjFs)) caps |= PLYFS_SDK_CAP_MOUNT_PROJFS;
    if (caps & (PLYFS_SDK_CAP_MOUNT_WINFSP | PLYFS_SDK_CAP_MOUNT_DOKAN | PLYFS_SDK_CAP_MOUNT_PROJFS)) {
        caps |= PLYFS_SDK_CAP_MOUNT_COW;
    }
#elif defined(__linux__) && defined(PLYFS_SDK_HAS_FUSE3)
    caps |= PLYFS_SDK_CAP_MOUNT_FUSE3 | PLYFS_SDK_CAP_MOUNT_COW;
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

#ifdef PLYFS_SDK_HAS_BACKENDS
    {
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

    bool is_http_src = false;
#ifdef PLYFS_SDK_HAS_BACKENDS
    is_http_src = unionfs_backends::is_http_url(source_w);
#endif

    FrontendType fe_type = FrontendType::Auto;
    std::string fe_name;
    const plyfs_error_t fe_err = select_windows_frontend(
        fe_req, /*single_layer_writable=*/false,
        /*has_inmem_cow=*/(is_http_src && !cow_w.empty()), &fe_type, &fe_name);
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

    if (cfg.lower_path.empty() && !cfg.preopened_readonly_lower) {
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

    struct stat src_st{};
    const bool is_host_dir = (::stat(source_utf8, &src_st) == 0 && S_ISDIR(src_st.st_mode));
    std::unique_ptr<plyfs::PosixFsOps> fs;

    if (!cow_dir.empty()) {
        if (!create_dirs_posix(cow_dir)) {
            return set_err(PLYFS_ERR_IO_ERROR, "failed to create cow directory: " + cow_dir);
        }
        std::shared_ptr<plyfs_fuse::LowerSource> lower;
        if (is_host_dir) {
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
        if (is_host_dir) {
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
    if (!cow_dir.empty()) {
        return set_err(PLYFS_ERR_UNSUPPORTED,
                       "cow_dir_utf8 with custom FUSE ops is not required on Linux; mount writable FUSE ops directly");
    }

    auto fs = make_adapted_fs(static_cast<uint32_t>(::geteuid()), static_cast<uint32_t>(::getegid()));
    plyfs_fuse::Fuse3PosixMountOptions mopts;
    mopts.mount_point = opts->target_utf8;
    mopts.fs_name = (opts->fs_name && opts->fs_name[0] != '\0') ? opts->fs_name : "plyfs";
    mopts.read_only = read_only;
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
#else
    return 0;
#endif
}

} // extern "C"
