/**
 * @file plyidx02_index.h
 *
 * Pure-C++17 zero-copy mmap reader for PLYIDX02 binary directory indexes
 * (D/F/L symlinks, CRC32 integrity, generation-numbered index.current swap)
 * and IndexedLowerSource decorator for plyfs-fuse-overlay.
 */

#pragma once

#include "lower_source.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace plyfs_fuse {

/// Pure-C++17 RFC 7693 BLAKE2b-64 (digest_size=8, unkeyed, little-endian uint64)
/// matching Python `int.from_bytes(hashlib.blake2b(data, digest_size=8).digest(), "little")`.
uint64_t plyidx02_blake2b64(const void *data, size_t len) noexcept;

class PlyIdx02Index {
public:
    struct Entry {
        std::string_view path;
        std::string_view target; // symlink target ('L') or hex digest ('F')
        uint64_t size = 0;
        uint8_t kind = 0;        // 'D'=68, 'F'=70, 'L'=76
        uint8_t mode_flags = 0;  // bit 0 = executable
    };

    PlyIdx02Index() = default;
    ~PlyIdx02Index();

    PlyIdx02Index(const PlyIdx02Index &) = delete;
    PlyIdx02Index &operator=(const PlyIdx02Index &) = delete;

    /// Open a .plyidx file or a directory containing `index.current`.
    bool open(const std::string &path,
              bool verify_crc = true,
              std::string *err_out = nullptr);

    void close() noexcept;

    bool is_open() const noexcept { return mapped_ != nullptr; }
    uint64_t generation() const noexcept { return generation_; }
    uint32_t entry_count() const noexcept { return entry_count_; }
    uint32_t flags() const noexcept { return flags_; }
    uint32_t crc32() const noexcept { return crc32_; }
    const std::string &resolved_path() const noexcept { return resolved_path_; }

    /// O(log N) binary lookup over the mmap'd table. Accepts POSIX paths with or without leading '/'.
    bool lookup(std::string_view rel_path, Entry *out) const noexcept;

    /// List direct children of a directory ("" or "/" for root). Returns false if dir_rel is not a directory.
    bool list_children(std::string_view dir_rel, std::vector<Entry> *out) const;

private:
    static std::string normalize_rel(std::string_view raw);
    bool decode_entry(uint32_t idx, Entry *out) const noexcept;
    void build_dir_children();

    int fd_ = -1;
    const uint8_t *mapped_ = nullptr;
    size_t file_size_ = 0;
    std::string resolved_path_;

    uint32_t flags_ = 0;
    uint64_t generation_ = 0;
    uint32_t entry_count_ = 0;
    uint32_t strings_offset_ = 0;
    uint32_t strings_bytes_ = 0;
    uint32_t crc32_ = 0;

    // Maps parent directory rel_path ("" for root) -> sorted child entry indices.
    std::unordered_map<std::string_view, std::vector<uint32_t>> dir_children_;
};

/// LowerSource decorator accelerating stat_path / read_symlink / list_dir via PLYIDX02 mmap.
class IndexedLowerSource final : public LowerSource {
public:
    IndexedLowerSource(std::shared_ptr<LowerSource> inner,
                       std::shared_ptr<PlyIdx02Index> index);

    const char *kind_name() const noexcept override { return "dir+plyidx02"; }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override;
    SymlinkPolicy symlink_policy() const noexcept override;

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

    bool sidecar_loaded() const noexcept override {
        return index_ && index_->is_open();
    }
    bool is_protected_path(const char *fuse_path) const noexcept override {
        return inner_ ? inner_->is_protected_path(fuse_path) : false;
    }
    std::string head_commit() const override {
        return inner_ ? inner_->head_commit() : std::string{};
    }

private:
    std::shared_ptr<LowerSource> inner_;
    std::shared_ptr<PlyIdx02Index> index_;
};

} // namespace plyfs_fuse
