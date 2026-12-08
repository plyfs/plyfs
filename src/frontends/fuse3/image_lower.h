/**
 * @file image_lower.h
 *
 * FA15.11：基于纯 MIT `plyfs_backends` 的通用只读镜像/块容器下层源，
 * 供 Linux FUSE3 Overlay（plyfs-fuse-overlay）与 `plyfs-daemon` 无特权挂载：
 *   - 块容器链：File / HTTP Range / Sparse / VHD / VHDX / QCOW2 / UDIF DMG / super.img / MBR / GPT
 *   - 文件系统：ISO 9660 / UDF / ASAR / WIM / Ext2 / Ext4 / exFAT / EROFS / F2FS / APFS
 */

#pragma once

#include "lower_source.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

namespace plyfs {
class PosixFsOps;
}

namespace unionfs_backends {
struct HttpRangeOptions;
}

namespace plyfs_fuse {

class PosixImageLowerSource final : public LowerSource {
public:
    PosixImageLowerSource();
    ~PosixImageLowerSource() override;

    PosixImageLowerSource(const PosixImageLowerSource &) = delete;
    PosixImageLowerSource &operator=(const PosixImageLowerSource &) = delete;

    bool open(const std::string &image_spec,
              const std::string &format_hint = "",
              std::string *err_out = nullptr,
              const unionfs_backends::HttpRangeOptions *http_opts = nullptr);

    void close() noexcept;

    const char *kind_name() const noexcept override;

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        symlink_policy_ = policy;
    }
    SymlinkPolicy symlink_policy() const noexcept override {
        return symlink_policy_;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override;
    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override;
    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override;

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override;
    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override;
    void close_handle(uint64_t handle) const override;

    int stat_fs(struct statvfs *st_out) const override;

    const std::string &detected_format() const noexcept { return detected_format_; }
    static bool is_supported_format_hint(const std::string &hint_lower) noexcept;
    static bool is_http_source_spec(const std::string &spec) noexcept;

private:
    bool normalize_rel_path(const char *fuse_path,
                            std::vector<std::string> *segs_out,
                            std::string *rel_out) const;
    bool validate_symlink_escape(const std::vector<std::string> &parent_segs,
                                 const std::string &target) const noexcept;

    std::unique_ptr<plyfs::PosixFsOps> fs_;
    std::string detected_format_;
    std::string kind_label_ = "image";
    SymlinkPolicy symlink_policy_ = SymlinkPolicy::RejectEscape;

    mutable std::mutex handle_mu_;
    mutable uint64_t next_handle_ = 1u;
    mutable std::unordered_map<uint64_t, void *> open_handles_;
};

} // namespace plyfs_fuse
