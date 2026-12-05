/**
 * @file git_lower.h
 *
 * FA12 LNX-5：POSIX Git 只读对象库 LowerSource（loose + pack v2 / idx v1-v2 + 动态 HEAD）。
 *
 * 边界与许可：
 *   - MIT 自研实现，仅依赖 POSIX / C++17 / zlib 与 plyfs 公开头；
 *   - 不引入 <windows.h>、GPL DwarFS、libarchive 或 Windows-only 7z；
 *   - 在根路径合成受保护的只读 `/.git` gitfile，引导宿主原生 git 直达真实 <repo>.fastgit/.git。
 */

#pragma once

#include "git_fgoc_posix.h"
#include "lower_source.h"

#include <atomic>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace plyfs_fuse {

enum class GitObjType {
    Commit = 1,
    Tree = 2,
    Blob = 3,
    Tag = 4,
};

struct GitTreeItem {
    uint32_t mode = 0; // 040000 / 100644 / 100755 / 120000 / 160000
    std::string name;
    std::string sha_hex;
    bool is_dir() const noexcept { return mode == 040000; }
    bool is_symlink() const noexcept { return mode == 0120000; }
    bool is_gitlink() const noexcept { return mode == 0160000; }
    bool is_exec() const noexcept { return mode == 0100755; }
};

class GitLowerSource final : public LowerSource {
public:
    GitLowerSource() = default;
    ~GitLowerSource() override;

    GitLowerSource(const GitLowerSource &) = delete;
    GitLowerSource &operator=(const GitLowerSource &) = delete;

    /// 打开真实 .git 目录（含 HEAD 与 objects/）；fail-closed 校验目录有效性。
    bool open(const std::string &git_dir, std::string *err_out = nullptr);
    void close() noexcept;

    bool is_open() const noexcept { return open_ok_; }
    const std::string &git_dir() const noexcept { return git_dir_; }

    const char *kind_name() const noexcept override { return "git"; }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        symlink_policy_ = policy;
    }
    SymlinkPolicy symlink_policy() const noexcept override {
        return symlink_policy_;
    }

    bool is_protected_path(const char *fuse_path) const noexcept override;
    std::string head_commit() const override;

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

    // ---- 供 plyfs-fastgit 生命周期命令调用的辅助接口 ----

    /// 递归校验当前 HEAD commit 与 tree 对象及可达 blob 头/索引完整性（fail-closed）。
    bool verify_head_tree(std::string *err_out = nullptr) const;

    /// 读取相对路径（如 "dir/a.txt"）在 HEAD tree 下的权限位与完整字节（用于 convert/checkout 比对）。
    int read_blob_for_path(const std::string &rel_posix_path,
                           mode_t *mode_out,
                           std::vector<uint8_t> *bytes_out) const;

    /// 枚举当前 HEAD tree 下所有常规文件与符号链接的相对路径（无前导 '/'）。
    int list_all_head_files(std::vector<std::string> *rel_paths_out) const;

    // ---- FGOC L2 共享缓存与 alternates 可观测统计 ----
    bool l2_enabled() const noexcept { return fgoc_.enabled(); }
    uint64_t l2_hits() const noexcept { return l2_hits_.load(std::memory_order_relaxed); }
    uint64_t l2_misses() const noexcept { return l2_misses_.load(std::memory_order_relaxed); }
    uint64_t l2_puts() const noexcept { return l2_puts_.load(std::memory_order_relaxed); }
    uint64_t l2_errors() const noexcept { return l2_errors_.load(std::memory_order_relaxed); }
    uint64_t l0_blob_decompresses() const noexcept {
        return l0_blob_decompresses_.load(std::memory_order_relaxed);
    }
    std::size_t alternates_count() const noexcept { return alternates_.size(); }
    const std::string &effective_repo_key() const noexcept { return effective_repo_key_; }

private:
    struct PackFileEntry {
        std::string idx_path;
        std::string pack_path;
        std::vector<uint8_t> idx;
        int version = 0; // 1 或 2
        uint32_t count = 0;
        int pack_fd = -1;
        uint64_t file_size = 0;
        bool broken = false;
    };

    struct AlternateObjectsDir {
        std::string objects_dir;
        std::string repo_key;
        mutable std::vector<PackFileEntry> packs;
        mutable bool packs_scanned = false;
    };

    struct OpenGitHandle {
        bool is_gitfile = false;
        std::string blob_sha;
        uint64_t size = 0;
    };

    struct ResolvedNode {
        bool is_gitfile = false;
        bool is_root = false;
        GitTreeItem item{};
        uint64_t size = 0;
    };

    struct CacheItem {
        GitObjType type = GitObjType::Blob;
        std::vector<uint8_t> data;
    };

    int parse_segments(const char *fuse_path,
                       std::vector<std::string> *segs_out) const;
    int refresh_head_locked(std::string *commit_hex_out,
                            std::string *root_tree_hex_out,
                            int64_t *mtime_sec_out) const;
    int resolve_ref_locked(const std::string &ref_rel,
                           std::string *commit_hex_out) const;

    int read_object_locked(const std::string &hex_sha,
                           GitObjType *type_out,
                           std::shared_ptr<const std::vector<uint8_t>> *data_out) const;
    int stat_object_locked(const std::string &hex_sha,
                           GitObjType *type_out,
                           uint64_t *size_out) const;

    int read_loose_from_dir(const std::string &objects_dir,
                            const std::string &hex_sha,
                            GitObjType *type_out,
                            std::vector<uint8_t> *data_out) const;
    int stat_loose_from_dir(const std::string &objects_dir,
                            const std::string &hex_sha,
                            GitObjType *type_out,
                            uint64_t *size_out) const;

    void load_alternates_locked();
    void rescan_packs_for_dir_locked(const std::string &pack_dir,
                                     std::vector<PackFileEntry> *packs_out,
                                     bool *scanned_flag) const;
    bool find_in_packs_list_locked(const std::vector<PackFileEntry> &packs,
                                   const uint8_t raw_sha[20],
                                   std::size_t *pack_idx_out,
                                   uint64_t *offset_out) const;
    int read_pack_object_at_locked(std::vector<PackFileEntry> &packs,
                                   std::size_t pack_idx,
                                   uint64_t offset,
                                   int depth,
                                   GitObjType *type_out,
                                   std::vector<uint8_t> *data_out) const;
    int stat_pack_object_at_locked(std::vector<PackFileEntry> &packs,
                                   std::size_t pack_idx,
                                   uint64_t offset,
                                   GitObjType *type_out,
                                   uint64_t *size_out) const;

    int read_tree_locked(const std::string &tree_sha,
                         std::vector<GitTreeItem> *items_out) const;
    int resolve_node_locked(const std::vector<std::string> &segs,
                            ResolvedNode *out,
                            int64_t *mtime_sec_out) const;
    int verify_tree_recursive_locked(const std::string &tree_sha,
                                     std::string *err_out) const;
    int collect_tree_files_locked(const std::string &tree_sha,
                                  const std::string &prefix,
                                  std::vector<std::string> *out) const;
    int check_symlink_escape(const std::vector<std::string> &segs,
                             const std::string &target) const;

    bool open_ok_ = false;
    std::string git_dir_;
    std::string common_git_dir_;
    std::string gitfile_content_;
    int64_t git_dir_mtime_sec_ = 0;
    uid_t owner_uid_ = 0;
    gid_t owner_gid_ = 0;
    SymlinkPolicy symlink_policy_ = SymlinkPolicy::RejectEscape;

    mutable std::mutex state_mu_;
    mutable bool packs_scanned_ = false;
    mutable std::vector<PackFileEntry> packs_;
    mutable std::vector<AlternateObjectsDir> alternates_;
    std::string primary_repo_key_;
    std::string effective_repo_key_;
    mutable fgoc::PosixFgocClient fgoc_;
    mutable std::atomic<uint64_t> l2_hits_{0};
    mutable std::atomic<uint64_t> l2_misses_{0};
    mutable std::atomic<uint64_t> l2_puts_{0};
    mutable std::atomic<uint64_t> l2_errors_{0};
    mutable std::atomic<uint64_t> l0_blob_decompresses_{0};
    mutable std::string cached_head_commit_;
    mutable std::string cached_root_tree_;
    mutable int64_t cached_commit_mtime_ = 0;
    mutable std::unordered_map<std::string, std::vector<GitTreeItem>> tree_cache_;

    static constexpr std::size_t kObjectCacheMaxBytes = 64u * 1024u * 1024u;
    mutable std::list<std::pair<std::string, CacheItem>> obj_lru_;
    mutable std::unordered_map<
        std::string,
        std::list<std::pair<std::string, CacheItem>>::iterator>
        obj_map_;
    mutable std::size_t obj_cache_bytes_ = 0;

    mutable std::mutex handles_mu_;
    mutable std::unordered_map<uint64_t, OpenGitHandle> handles_;
    mutable uint64_t next_handle_ = 1;
};

} // namespace plyfs_fuse
