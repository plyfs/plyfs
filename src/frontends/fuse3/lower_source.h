/**
 * @file lower_source.h
 *
 * FA12 LNX-4：Overlay 通用只读下层抽象接口（目录 lower 与 MIT arcfmt 归档 lower 共用）。
 */

#pragma once

#include "readonly_lower.h"

#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <vector>

namespace plyfs_fuse {

class LowerSource {
public:
    virtual ~LowerSource() = default;

    virtual const char *kind_name() const noexcept = 0;

    virtual void set_symlink_policy(SymlinkPolicy policy) noexcept = 0;
    virtual SymlinkPolicy symlink_policy() const noexcept = 0;

    virtual int stat_path(const char *fuse_path, struct stat *st_out) const = 0;
    virtual int list_dir(const char *fuse_path,
                         std::vector<plyfs::ViewEntry> *entries_out) const = 0;
    virtual int read_symlink(const char *fuse_path,
                             std::string *target_out) const = 0;

    virtual int open_readonly_file(const char *fuse_path,
                                   uint64_t *handle_out,
                                   uint64_t *size_out = nullptr) const = 0;
    virtual ssize_t pread_handle(uint64_t handle,
                                 void *buf,
                                 size_t size,
                                 uint64_t offset) const = 0;
    virtual void close_handle(uint64_t handle) const = 0;

    virtual int stat_fs(struct statvfs *st_out) const = 0;

    virtual bool sidecar_loaded() const noexcept { return false; }
    virtual bool sidecar_saved() const noexcept { return false; }

    virtual bool is_protected_path(const char *fuse_path) const noexcept {
        (void)fuse_path;
        return false;
    }
    virtual std::string head_commit() const { return {}; }

    /// 便捷位置读取（主要供 copy-up 流式复制与测试使用）。
    int read_file_at(const char *fuse_path,
                     void *buf,
                     size_t size,
                     uint64_t offset,
                     ssize_t *bytes_read_out) const {
        if (!bytes_read_out) return -EINVAL;
        *bytes_read_out = 0;
        uint64_t handle = 0;
        const int orc = open_readonly_file(fuse_path, &handle, nullptr);
        if (orc != 0) return orc;
        const ssize_t n = pread_handle(handle, buf, size, offset);
        close_handle(handle);
        if (n < 0) return static_cast<int>(n);
        *bytes_read_out = n;
        return 0;
    }
};

class DirLowerSource final : public LowerSource {
public:
    explicit DirLowerSource(std::shared_ptr<ReadonlyLower> lower)
        : lower_(std::move(lower)) {}

    const char *kind_name() const noexcept override { return "dir"; }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        if (lower_) lower_->set_symlink_policy(policy);
    }

    SymlinkPolicy symlink_policy() const noexcept override {
        return lower_ ? lower_->symlink_policy() : SymlinkPolicy::RejectEscape;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        return lower_ ? lower_->stat_path(fuse_path, st_out) : -EBADF;
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        return lower_ ? lower_->list_dir(fuse_path, entries_out) : -EBADF;
    }

    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override {
        return lower_ ? lower_->read_symlink(fuse_path, target_out) : -EBADF;
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        if (!lower_ || !handle_out) return -EINVAL;
        int fd = -1;
        const int rc =
            lower_->open_readonly_file(fuse_path, O_RDONLY, &fd, size_out);
        if (rc != 0) return rc;
        *handle_out = static_cast<uint64_t>(fd) + 1u;
        return 0;
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        if (!lower_ || handle == 0) return -EBADF;
        return lower_->pread_file(static_cast<int>(handle - 1u), buf, size,
                                  offset);
    }

    void close_handle(uint64_t handle) const override {
        if (handle > 0) {
            ::close(static_cast<int>(handle - 1u));
        }
    }

    int stat_fs(struct statvfs *st_out) const override {
        return lower_ ? lower_->stat_fs(st_out) : -EBADF;
    }

    const std::string &root_path() const noexcept {
        static const std::string kEmpty;
        return lower_ ? lower_->root_path() : kEmpty;
    }

private:
    std::shared_ptr<ReadonlyLower> lower_;
};

} // namespace plyfs_fuse
