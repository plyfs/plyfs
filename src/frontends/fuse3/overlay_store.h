/**
 * @file overlay_store.h
 *
 * FA12 LNX-4：Linux POSIX Overlay 核心（独立 upper + LowerSource + Snapshot/Rollback）。
 *
 * 语义约定（对齐 docs/overlay-semantics.md 与 plyfs V-OVL-*）：
 *   - whiteout 标记：<name>.wh（0 字节普通文件）
 *   - opaque 目录标记：.wh..opq（0 字节普通文件）
 *   - 崩溃临时文件清理：open() 自动清扫 upper 中残留 *.copyup.tmp.*
 *   - 所有 upper 目录/文件访问严格使用 openat(..., O_NOFOLLOW) 与 fstatat(..., AT_SYMLINK_NOFOLLOW)
 *   - 默认 SymlinkPolicy::RejectEscape，拒绝绝对路径与 .. 越界符号链接（-EACCES）
 */

#pragma once

#include "lower_source.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <vector>

namespace plyfs_fuse {

class OverlayStore {
public:
    OverlayStore() = default;
    ~OverlayStore();

    OverlayStore(const OverlayStore &) = delete;
    OverlayStore &operator=(const OverlayStore &) = delete;

    /// 打开独立可写 upper 目录并绑定只读 lower；自动清扫残留 *.copyup.tmp.*。
    bool open(std::shared_ptr<LowerSource> lower,
              const std::string &upper_dir,
              SymlinkPolicy symlink_policy = SymlinkPolicy::RejectEscape,
              std::string *err_out = nullptr);

    void close() noexcept;
    bool is_open() const noexcept { return upper_fd_ >= 0 && lower_ != nullptr; }

    std::size_t recovered_temp_files_cleaned() const noexcept {
        return recovered_temp_cleaned_;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const;
    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const;
    int read_symlink(const char *fuse_path, std::string *target_out) const;

    int open_file(const char *fuse_path,
                  int flags,
                  uint64_t *handle_out,
                  bool *is_upper_out = nullptr);
    int create_file(const char *fuse_path,
                    mode_t mode,
                    int flags,
                    uint64_t *handle_out);
    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const;
    ssize_t pwrite_handle(uint64_t handle,
                          const void *buf,
                          size_t size,
                          uint64_t offset);
    int flush_handle(uint64_t handle);
    int release_handle(uint64_t handle);

    int truncate_path(const char *fuse_path, off_t size);
    int chmod_path(const char *fuse_path, mode_t mode);
    int utimens_path(const char *fuse_path, const struct timespec tv[2]);
    int mkdir_path(const char *fuse_path, mode_t mode);
    int unlink_path(const char *fuse_path);
    int rmdir_path(const char *fuse_path);
    int symlink_path(const char *target, const char *linkpath);
    int rename_path(const char *from_path,
                    const char *to_path,
                    unsigned int flags);
    int access_path(const char *fuse_path, int mask) const;
    int stat_fs(struct statvfs *st_out) const;

    // ---- Snapshot / Rollback ----
    int create_snapshot(const std::string &snapshots_dir,
                        const std::string &name);
    int list_snapshots(const std::string &snapshots_dir,
                       std::vector<std::string> *names_out) const;
    int rollback_snapshot(const std::string &snapshots_dir,
                          const std::string &name);

private:
    struct LookupResult {
        bool exists = false;
        bool in_upper = false;
        bool in_lower = false;
        bool whited_out = false;
        bool lower_blocked = false;
        struct stat st{};
    };

    struct OpenHandle {
        bool is_upper = false;
        int upper_fd = -1;
        uint64_t lower_handle = 0;
        std::shared_ptr<LowerSource> lower;
        std::string fuse_path;

        ~OpenHandle() noexcept {
            if (is_upper && upper_fd >= 0) {
                ::close(upper_fd);
                upper_fd = -1;
            } else if (!is_upper && lower_handle != 0 && lower) {
                lower->close_handle(lower_handle);
                lower_handle = 0;
            }
        }
    };

    static bool is_reserved_name(const std::string &name);
    int parse_segments(const char *fuse_path,
                       std::vector<std::string> *segs_out,
                       bool reject_reserved = true) const;
    std::string join_fuse_path(const std::vector<std::string> &segs) const;

    int lookup_locked(const std::vector<std::string> &segs,
                      LookupResult *out) const;
    int list_dir_locked(const std::vector<std::string> &segs,
                        std::vector<plyfs::ViewEntry> *entries_out) const;
    int read_symlink_locked(const std::vector<std::string> &segs,
                            std::string *target_out) const;

    int open_upper_dir_locked(const std::vector<std::string> &segs,
                              bool create_missing,
                              int *dir_fd_out);
    int copy_up_locked(const std::vector<std::string> &segs);
    int materialize_subtree_locked(const std::vector<std::string> &segs);
    int remove_upper_dir_contents_locked(int dir_fd, bool only_markers);
    int recover_upper_dir_temps(int dir_fd);

    mutable std::shared_mutex mu_;
    std::shared_ptr<LowerSource> lower_;
    int upper_fd_ = -1;
    std::string upper_dir_;
    SymlinkPolicy symlink_policy_ = SymlinkPolicy::RejectEscape;
    std::size_t recovered_temp_cleaned_ = 0;
    std::atomic<uint64_t> tmp_seq_{1};

    mutable std::mutex handles_mu_;
    std::vector<std::pair<uint64_t, std::shared_ptr<OpenHandle>>> open_handles_;
    std::atomic<uint64_t> next_handle_{1};
};

} // namespace plyfs_fuse
