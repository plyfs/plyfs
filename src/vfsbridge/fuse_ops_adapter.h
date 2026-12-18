#pragma once

/**
 * @file fuse_ops_adapter.h
 * @brief Adapter bridging Linux FUSE `plyfs_fuse_operations` callbacks into
 *        `plyfs::PosixFsOps` (and `plyfs::Backend` via `PosixBackendAdapter`).
 */

#include "fuse_compat.h"
#include "posix_backend_adapter.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace plyfs {

struct FuseAdapterOptions {
    std::string root_utf8 = "/";
    bool read_only = true;
    bool serialize_calls = false;  // Serialize FUSE callbacks with a mutex for single-threaded C FUSE FSes
    bool deferred_unlink_open_files = true; // Defer unlink until last open handle closes (Win32 delete-on-close compat)
    bool enforce_windows_names = false;     // Enforce Windows reserved/illegal filename checks
    bool case_insensitive_lookup = false;   // Fallback ASCII case-insensitive lookup on ENOENT
    void *user_data = nullptr;     // Initial private_data passed before init()
    void *dispatch_cookie = nullptr; // Per-instance opaque cookie exposed via plyfs_fuse_get_dispatch_cookie()
    void (*dispatch_cookie_destroy)(void *) = nullptr; // Optional destructor invoked when adapter is destroyed
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t umask = 0022;
};

/**
 * Bridges a Linux FUSE2/FUSE3 operations table (`plyfs_fuse_operations`) into
 * `plyfs::PosixFsOps`. Handles:
 *   - Path normalization (`""` -> `"/"`, `"a/b"` -> `"/a/b"`);
 *   - Thread-local `plyfs_fuse_get_context()` lifecycle (`init`/`destroy`);
 *   - Negative `-errno` to positive `errno` conversion;
 *   - File handle (`fuse_file_info`) tracking with path preservation for
 *     stateless FUSE implementations;
 *   - `readdir` both with inline `stbuf` and lazy `getattr` fallback.
 */
class VFSBRIDGE_API FuseOpsAdapter final : public PosixFsOps {
public:
    FuseOpsAdapter(const plyfs_fuse_operations &ops,
                   FuseAdapterOptions options = {});
    ~FuseOpsAdapter() override;

    FuseOpsAdapter(const FuseOpsAdapter &) = delete;
    FuseOpsAdapter &operator=(const FuseOpsAdapter &) = delete;

    void *private_data() const noexcept { return private_data_; }

    int stat(const char *path, PosixStat *out) override;
    int open(const char *path, bool writeable, void **fh_out) override;
    int create(const char *path, uint32_t mode, void **fh_out) override;
    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<PosixDirEntry> *out) override;
    int mkdir(const char *path, uint32_t mode) override;
    int unlink(const char *path) override;
    int rmdir(const char *path) override;
    int rename(const char *from, const char *to) override;
    int truncate(const char *path, uint64_t size) override;
    int ftruncate(void *fh, uint64_t size) override;
    int flush(void *fh) override;
    int fsync(void *fh, bool datasync) override;
    int chmod(const char *path, uint32_t mode) override;
    int chown(const char *path, uint32_t uid, uint32_t gid) override;
    int utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) override;
    int statfs(PosixStatVfs *out) override;
    int access(const char *path, int mask) override;
    int link(const char *target, const char *linkpath) override;
    int symlink(const char *target, const char *linkpath) override;
    int readlink(const char *path, std::string *target_out) override;

    bool is_readonly() const override { return options_.read_only; }
    std::string root_utf8() const override { return options_.root_utf8; }

private:
    struct OpenFuseHandle {
        std::string fuse_path;
        plyfs_fuse_file_info fi{};
    };

    int call_getattr(const std::string &fuse_path,
                     plyfs_fuse_stat *st_out,
                     plyfs_fuse_file_info *fi = nullptr) const;
    bool normalize_fuse_path(const char *rel_path, std::string *out) const;
    bool resolve_existing_fuse_path(const char *rel_path, std::string *out) const;
    bool is_pending_unlink(const std::string &fuse_path) const;

    plyfs_fuse_operations ops_{};
    FuseAdapterOptions options_{};
    plyfs_fuse_conn_info conn_{};
    plyfs_fuse_config cfg_{};
    void *private_data_ = nullptr;
    uint32_t pid_ = 0;
    mutable std::recursive_mutex call_mu_;
    mutable std::mutex handle_mu_;
    std::unordered_map<std::string, uint32_t> open_path_counts_;
    std::unordered_set<std::string> pending_unlinks_;
};

/// One-line helper to wrap a `plyfs_fuse_operations` table as a full PlyFS `Backend`.
VFSBRIDGE_API std::unique_ptr<Backend> make_fuse_backend(
    const plyfs_fuse_operations &ops,
    FuseAdapterOptions options = {});

} // namespace plyfs
