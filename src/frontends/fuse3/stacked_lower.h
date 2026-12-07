/**
 * @file stacked_lower.h
 *
 * Composable MIT LowerSource decorators for CowGit & PlyFS FUSE3 Overlay:
 *   - FilteredLowerSource: excludes top-level entries (e.g. `.git`) OR restricts
 *     visibility to a set of relative include prefixes (e.g. `node_modules`, `.env`).
 *   - StackedLowerSource: merges multiple LowerSource layers in priority order
 *     (index 0 = highest priority).
 */

#pragma once

#include "lower_source.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

namespace plyfs_fuse {

namespace detail {

inline std::string normalize_rel_fuse_path(const char *fuse_path) {
    if (!fuse_path || fuse_path[0] == '\0') return {};
    std::string p(fuse_path);
    while (!p.empty() && p.front() == '/') p.erase(p.begin());
    while (!p.empty() && p.back() == '/') p.pop_back();
    return p;
}

inline std::string first_segment(const std::string &rel) {
    const std::size_t pos = rel.find('/');
    return (pos == std::string::npos) ? rel : rel.substr(0, pos);
}

inline std::string normalize_prefix(std::string p) {
    for (char &c : p) {
        if (c == '\\') c = '/';
    }
    while (!p.empty() && p.front() == '/') p.erase(p.begin());
    while (!p.empty() && p.back() == '/') p.pop_back();
    return p;
}

} // namespace detail

/// Excludes one or more top-level entry names (e.g. ".git") from a wrapped LowerSource.
class ExcludeTopLowerSource final : public LowerSource {
public:
    ExcludeTopLowerSource(std::shared_ptr<LowerSource> inner,
                          std::vector<std::string> excluded_top)
        : inner_(std::move(inner)) {
        for (auto &name : excluded_top) {
            std::string n = detail::normalize_prefix(std::move(name));
            if (!n.empty() && n.find('/') == std::string::npos) {
                excluded_.insert(std::move(n));
            }
        }
    }

    const char *kind_name() const noexcept override {
        return inner_ ? inner_->kind_name() : "filtered";
    }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        if (inner_) inner_->set_symlink_policy(policy);
    }

    SymlinkPolicy symlink_policy() const noexcept override {
        return inner_ ? inner_->symlink_policy() : SymlinkPolicy::RejectEscape;
    }

    bool is_protected_path(const char *fuse_path) const noexcept override {
        if (is_excluded(fuse_path)) return false;
        return inner_ ? inner_->is_protected_path(fuse_path) : false;
    }

    std::string head_commit() const override {
        return inner_ ? inner_->head_commit() : std::string{};
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        if (!inner_) return -EBADF;
        if (is_excluded(fuse_path)) return -ENOENT;
        return inner_->stat_path(fuse_path, st_out);
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        if (!inner_ || !entries_out) return -EINVAL;
        if (is_excluded(fuse_path)) return -ENOENT;
        std::vector<plyfs::ViewEntry> raw;
        const int rc = inner_->list_dir(fuse_path, &raw);
        if (rc != 0) return rc;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        entries_out->clear();
        entries_out->reserve(raw.size());
        for (auto &e : raw) {
            if (rel.empty() && excluded_.count(e.name) > 0) continue;
            entries_out->push_back(std::move(e));
        }
        return 0;
    }

    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override {
        if (!inner_) return -EBADF;
        if (is_excluded(fuse_path)) return -ENOENT;
        return inner_->read_symlink(fuse_path, target_out);
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        if (!inner_) return -EBADF;
        if (is_excluded(fuse_path)) return -ENOENT;
        return inner_->open_readonly_file(fuse_path, handle_out, size_out);
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        return inner_ ? inner_->pread_handle(handle, buf, size, offset) : -EBADF;
    }

    void close_handle(uint64_t handle) const override {
        if (inner_) inner_->close_handle(handle);
    }

    int stat_fs(struct statvfs *st_out) const override {
        return inner_ ? inner_->stat_fs(st_out) : -EBADF;
    }

private:
    bool is_excluded(const char *fuse_path) const {
        if (excluded_.empty()) return false;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (rel.empty()) return false;
        return excluded_.count(detail::first_segment(rel)) > 0;
    }

    std::shared_ptr<LowerSource> inner_;
    std::unordered_set<std::string> excluded_;
};

/// Exposes ONLY specified relative prefixes (e.g. "node_modules", "apps/web/.env")
/// and their required ancestor directories from a wrapped LowerSource.
class IncludePrefixLowerSource final : public LowerSource {
public:
    IncludePrefixLowerSource(std::shared_ptr<LowerSource> inner,
                             std::vector<std::string> include_prefixes)
        : inner_(std::move(inner)) {
        for (auto &raw : include_prefixes) {
            std::string p = detail::normalize_prefix(std::move(raw));
            if (p.empty() || p == ".git" || p.rfind(".git/", 0) == 0) continue;
            prefixes_.push_back(p);
            // Record all ancestor directories needed to reach this prefix
            std::size_t pos = p.find('/');
            while (pos != std::string::npos) {
                ancestors_.insert(p.substr(0, pos));
                pos = p.find('/', pos + 1);
            }
        }
    }

    const char *kind_name() const noexcept override { return "selective-dir"; }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        if (inner_) inner_->set_symlink_policy(policy);
    }

    SymlinkPolicy symlink_policy() const noexcept override {
        return inner_ ? inner_->symlink_policy() : SymlinkPolicy::RejectEscape;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        if (!inner_) return -EBADF;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (rel.empty()) return inner_->stat_path("/", st_out);
        if (!is_visible(rel)) return -ENOENT;
        return inner_->stat_path(fuse_path, st_out);
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        if (!inner_ || !entries_out) return -EINVAL;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (!rel.empty() && !is_visible(rel)) return -ENOENT;
        std::vector<plyfs::ViewEntry> raw;
        const int rc = inner_->list_dir(fuse_path, &raw);
        if (rc != 0) return rc;
        entries_out->clear();
        for (auto &e : raw) {
            const std::string child = rel.empty() ? e.name : (rel + "/" + e.name);
            if (is_visible(child)) {
                entries_out->push_back(std::move(e));
            }
        }
        return 0;
    }

    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override {
        if (!inner_) return -EBADF;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (!is_included_subtree(rel)) return -ENOENT;
        return inner_->read_symlink(fuse_path, target_out);
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        if (!inner_) return -EBADF;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (!is_included_subtree(rel)) return -ENOENT;
        return inner_->open_readonly_file(fuse_path, handle_out, size_out);
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        return inner_ ? inner_->pread_handle(handle, buf, size, offset) : -EBADF;
    }

    void close_handle(uint64_t handle) const override {
        if (inner_) inner_->close_handle(handle);
    }

    int stat_fs(struct statvfs *st_out) const override {
        return inner_ ? inner_->stat_fs(st_out) : -EBADF;
    }

private:
    bool is_included_subtree(const std::string &rel) const {
        for (const auto &p : prefixes_) {
            if (rel == p) return true;
            if (rel.size() > p.size() &&
                rel.compare(0, p.size(), p) == 0 &&
                rel[p.size()] == '/') {
                return true;
            }
        }
        return false;
    }

    bool is_visible(const std::string &rel) const {
        if (is_included_subtree(rel)) return true;
        return ancestors_.count(rel) > 0;
    }

    std::shared_ptr<LowerSource> inner_;
    std::vector<std::string> prefixes_;
    std::unordered_set<std::string> ancestors_;
};

/// Priority-ordered multi-layer LowerSource (layers[0] = highest priority).
class StackedLowerSource final : public LowerSource {
public:
    explicit StackedLowerSource(std::vector<std::shared_ptr<LowerSource>> layers)
        : layers_(std::move(layers)) {}

    const char *kind_name() const noexcept override { return "stacked"; }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        for (auto &l : layers_) {
            if (l) l->set_symlink_policy(policy);
        }
    }

    SymlinkPolicy symlink_policy() const noexcept override {
        for (const auto &l : layers_) {
            if (l) return l->symlink_policy();
        }
        return SymlinkPolicy::RejectEscape;
    }

    bool is_protected_path(const char *fuse_path) const noexcept override {
        for (const auto &l : layers_) {
            if (l && l->is_protected_path(fuse_path)) return true;
        }
        return false;
    }

    std::string head_commit() const override {
        for (const auto &l : layers_) {
            if (l) {
                std::string hc = l->head_commit();
                if (!hc.empty()) return hc;
            }
        }
        return {};
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        int last_err = -ENOENT;
        for (const auto &l : layers_) {
            if (!l) continue;
            const int rc = l->stat_path(fuse_path, st_out);
            if (rc == 0) return 0;
            if (rc != -ENOENT && rc != -ENOTDIR) last_err = rc;
        }
        return last_err;
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        if (!entries_out) return -EINVAL;
        entries_out->clear();
        std::unordered_set<std::string> seen;
        bool any_dir = false;
        int last_err = -ENOENT;
        for (const auto &l : layers_) {
            if (!l) continue;
            std::vector<plyfs::ViewEntry> part;
            const int rc = l->list_dir(fuse_path, &part);
            if (rc == 0) {
                any_dir = true;
                for (auto &e : part) {
                    if (seen.insert(e.name).second) {
                        entries_out->push_back(std::move(e));
                    }
                }
            } else if (rc != -ENOENT && rc != -ENOTDIR) {
                last_err = rc;
            }
        }
        if (!any_dir) return last_err;
        std::sort(entries_out->begin(), entries_out->end(),
                  [](const plyfs::ViewEntry &a, const plyfs::ViewEntry &b) {
                      return a.name < b.name;
                  });
        return 0;
    }

    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override {
        for (const auto &l : layers_) {
            if (!l) continue;
            struct stat st{};
            if (l->stat_path(fuse_path, &st) == 0) {
                return l->read_symlink(fuse_path, target_out);
            }
        }
        return -ENOENT;
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        if (!handle_out) return -EINVAL;
        for (std::size_t idx = 0; idx < layers_.size() && idx < 255u; ++idx) {
            const auto &l = layers_[idx];
            if (!l) continue;
            uint64_t inner_h = 0;
            const int rc = l->open_readonly_file(fuse_path, &inner_h, size_out);
            if (rc == 0) {
                *handle_out = ((static_cast<uint64_t>(idx) + 1ull) << 48) |
                              (inner_h & 0x0000FFFFFFFFFFFFull);
                return 0;
            }
            if (rc != -ENOENT && rc != -ENOTDIR) return rc;
        }
        return -ENOENT;
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        const std::size_t idx = static_cast<std::size_t>(handle >> 48);
        if (idx == 0 || idx > layers_.size()) return -EBADF;
        const auto &l = layers_[idx - 1u];
        if (!l) return -EBADF;
        return l->pread_handle(handle & 0x0000FFFFFFFFFFFFull, buf, size, offset);
    }

    void close_handle(uint64_t handle) const override {
        const std::size_t idx = static_cast<std::size_t>(handle >> 48);
        if (idx == 0 || idx > layers_.size()) return;
        const auto &l = layers_[idx - 1u];
        if (l) l->close_handle(handle & 0x0000FFFFFFFFFFFFull);
    }

    int stat_fs(struct statvfs *st_out) const override {
        for (const auto &l : layers_) {
            if (l) return l->stat_fs(st_out);
        }
        return -EBADF;
    }

private:
    std::vector<std::shared_ptr<LowerSource>> layers_;
};

/// Exposes a protected read-only `/.git` gitfile (`gitdir: <target>\n`) on top
/// of a wrapped LowerSource, redirecting native git operations to a dedicated
/// out-of-tree `.git` directory without polluting the COW upper layer.
class VirtualGitfileLowerSource final : public LowerSource {
public:
    VirtualGitfileLowerSource(std::shared_ptr<LowerSource> inner,
                              std::string gitdir_target)
        : inner_(std::move(inner)),
          content_("gitdir: " + std::move(gitdir_target) + "\n"),
          uid_(::geteuid()),
          gid_(::getegid()),
          mtime_sec_(static_cast<int64_t>(std::time(nullptr))) {}

    const char *kind_name() const noexcept override {
        return inner_ ? inner_->kind_name() : "gitfile";
    }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        if (inner_) inner_->set_symlink_policy(policy);
    }

    SymlinkPolicy symlink_policy() const noexcept override {
        return inner_ ? inner_->symlink_policy() : SymlinkPolicy::RejectEscape;
    }

    bool is_protected_path(const char *fuse_path) const noexcept override {
        if (is_git_path(fuse_path)) return true;
        return inner_ ? inner_->is_protected_path(fuse_path) : false;
    }

    std::string head_commit() const override {
        return inner_ ? inner_->head_commit() : std::string{};
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        if (!st_out) return -EINVAL;
        if (is_exact_git(fuse_path)) {
            std::memset(st_out, 0, sizeof(*st_out));
            st_out->st_ino = 0x67697466696c65ull;
            st_out->st_mode = S_IFREG | 0444;
            st_out->st_nlink = 1;
            st_out->st_uid = uid_;
            st_out->st_gid = gid_;
            st_out->st_size = static_cast<off_t>(content_.size());
            st_out->st_blksize = 4096;
            st_out->st_blocks = (st_out->st_size + 511) / 512;
            st_out->st_mtim.tv_sec = mtime_sec_;
            st_out->st_ctim.tv_sec = mtime_sec_;
            st_out->st_atim.tv_sec = mtime_sec_;
            return 0;
        }
        if (is_under_git(fuse_path)) return -ENOTDIR;
        return inner_ ? inner_->stat_path(fuse_path, st_out) : -EBADF;
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        if (!inner_ || !entries_out) return -EINVAL;
        if (is_git_path(fuse_path)) return -ENOTDIR;
        const int rc = inner_->list_dir(fuse_path, entries_out);
        if (rc != 0) return rc;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (rel.empty()) {
            bool has_git = false;
            for (const auto &e : *entries_out) {
                if (e.name == ".git") {
                    has_git = true;
                    break;
                }
            }
            if (!has_git) {
                plyfs::ViewEntry g{};
                g.name = ".git";
                g.kind = plyfs::ViewEntryKind::File;
                g.size = static_cast<uint64_t>(content_.size());
                g.mtime_ns = mtime_sec_ * 1000000000LL;
                entries_out->push_back(std::move(g));
                std::sort(entries_out->begin(), entries_out->end(),
                          [](const plyfs::ViewEntry &a, const plyfs::ViewEntry &b) {
                              return a.name < b.name;
                          });
            }
        }
        return 0;
    }

    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override {
        if (is_git_path(fuse_path)) return -EINVAL;
        return inner_ ? inner_->read_symlink(fuse_path, target_out) : -EBADF;
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        if (!handle_out) return -EINVAL;
        if (is_exact_git(fuse_path)) {
            *handle_out = kGitfileHandle;
            if (size_out) *size_out = static_cast<uint64_t>(content_.size());
            return 0;
        }
        if (is_under_git(fuse_path)) return -ENOTDIR;
        return inner_ ? inner_->open_readonly_file(fuse_path, handle_out, size_out) : -EBADF;
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        if (handle == kGitfileHandle) {
            if (!buf) return -EINVAL;
            if (offset >= content_.size()) return 0;
            const std::size_t avail = content_.size() - static_cast<std::size_t>(offset);
            const std::size_t n = std::min(size, avail);
            std::memcpy(buf, content_.data() + offset, n);
            return static_cast<ssize_t>(n);
        }
        return inner_ ? inner_->pread_handle(handle, buf, size, offset) : -EBADF;
    }

    void close_handle(uint64_t handle) const override {
        if (handle == kGitfileHandle) return;
        if (inner_) inner_->close_handle(handle);
    }

    int stat_fs(struct statvfs *st_out) const override {
        return inner_ ? inner_->stat_fs(st_out) : -EBADF;
    }

private:
    static constexpr uint64_t kGitfileHandle = 0xFE00000000000001ull;

    static bool is_exact_git(const char *p) noexcept {
        return p && (std::strcmp(p, "/.git") == 0 || std::strcmp(p, ".git") == 0);
    }
    static bool is_under_git(const char *p) noexcept {
        return p && (std::strncmp(p, "/.git/", 6) == 0 || std::strncmp(p, ".git/", 5) == 0);
    }
    static bool is_git_path(const char *p) noexcept {
        return is_exact_git(p) || is_under_git(p);
    }

    std::shared_ptr<LowerSource> inner_;
    std::string content_;
    uid_t uid_ = 0;
    gid_t gid_ = 0;
    int64_t mtime_sec_ = 0;
};

/// Excludes one or more relative path prefixes (e.g. "node_modules", "apps/web/node_modules")
/// from a wrapped LowerSource so a submount layered on top is 100% opaque.
class ExcludePrefixLowerSource final : public LowerSource {
public:
    ExcludePrefixLowerSource(std::shared_ptr<LowerSource> inner,
                             std::vector<std::string> excluded_prefixes)
        : inner_(std::move(inner)) {
        for (auto &raw : excluded_prefixes) {
            std::string p = detail::normalize_prefix(std::move(raw));
            if (!p.empty()) prefixes_.push_back(std::move(p));
        }
    }

    const char *kind_name() const noexcept override {
        return inner_ ? inner_->kind_name() : "filtered-prefix";
    }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        if (inner_) inner_->set_symlink_policy(policy);
    }

    SymlinkPolicy symlink_policy() const noexcept override {
        return inner_ ? inner_->symlink_policy() : SymlinkPolicy::RejectEscape;
    }

    bool is_protected_path(const char *fuse_path) const noexcept override {
        if (is_excluded(fuse_path)) return false;
        return inner_ ? inner_->is_protected_path(fuse_path) : false;
    }

    std::string head_commit() const override {
        return inner_ ? inner_->head_commit() : std::string{};
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        if (!inner_) return -EBADF;
        if (is_excluded(fuse_path)) return -ENOENT;
        return inner_->stat_path(fuse_path, st_out);
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        if (!inner_ || !entries_out) return -EINVAL;
        if (is_excluded(fuse_path)) return -ENOENT;
        std::vector<plyfs::ViewEntry> raw;
        const int rc = inner_->list_dir(fuse_path, &raw);
        if (rc != 0) return rc;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        entries_out->clear();
        entries_out->reserve(raw.size());
        for (auto &e : raw) {
            const std::string child = rel.empty() ? e.name : (rel + "/" + e.name);
            if (is_excluded_rel(child)) continue;
            entries_out->push_back(std::move(e));
        }
        return 0;
    }

    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override {
        if (!inner_) return -EBADF;
        if (is_excluded(fuse_path)) return -ENOENT;
        return inner_->read_symlink(fuse_path, target_out);
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        if (!inner_) return -EBADF;
        if (is_excluded(fuse_path)) return -ENOENT;
        return inner_->open_readonly_file(fuse_path, handle_out, size_out);
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        return inner_ ? inner_->pread_handle(handle, buf, size, offset) : -EBADF;
    }

    void close_handle(uint64_t handle) const override {
        if (inner_) inner_->close_handle(handle);
    }

    int stat_fs(struct statvfs *st_out) const override {
        return inner_ ? inner_->stat_fs(st_out) : -EBADF;
    }

private:
    bool is_excluded_rel(const std::string &rel) const {
        if (rel.empty()) return false;
        for (const auto &p : prefixes_) {
            if (rel == p) return true;
            if (rel.size() > p.size() && rel.compare(0, p.size(), p) == 0 && rel[p.size()] == '/') {
                return true;
            }
        }
        return false;
    }

    bool is_excluded(const char *fuse_path) const {
        if (prefixes_.empty()) return false;
        return is_excluded_rel(detail::normalize_rel_fuse_path(fuse_path));
    }

    std::shared_ptr<LowerSource> inner_;
    std::vector<std::string> prefixes_;
};

/// Mounts an arbitrary LowerSource (directory or image) at a relative subpath prefix
/// (e.g. "node_modules" or "apps/web/node_modules") inside a single composite FUSE mount.
class SubmountLowerSource final : public LowerSource {
public:
    SubmountLowerSource(std::shared_ptr<LowerSource> inner, std::string mount_prefix)
        : inner_(std::move(inner)),
          prefix_(detail::normalize_prefix(std::move(mount_prefix))),
          uid_(::getuid()),
          gid_(::getgid()),
          mtime_sec_(static_cast<int64_t>(::time(nullptr))) {
        std::size_t start = 0;
        std::string cur;
        while (start < prefix_.size()) {
            const std::size_t sep = prefix_.find('/', start);
            const std::size_t len = (sep == std::string::npos) ? (prefix_.size() - start) : (sep - start);
            if (len > 0) {
                const std::string seg = prefix_.substr(start, len);
                ancestor_child_.emplace_back(cur, seg);
                cur = cur.empty() ? seg : (cur + "/" + seg);
            }
            if (sep == std::string::npos) break;
            start = sep + 1;
        }
    }

    const char *kind_name() const noexcept override { return "submount"; }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        if (inner_) inner_->set_symlink_policy(policy);
    }

    SymlinkPolicy symlink_policy() const noexcept override {
        return inner_ ? inner_->symlink_policy() : SymlinkPolicy::RejectEscape;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        if (!inner_ || !st_out || prefix_.empty()) return -ENOENT;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (rel == prefix_) {
            if (inner_->stat_path("/", st_out) == 0) {
                st_out->st_mode = (st_out->st_mode & ~S_IFMT) | S_IFDIR;
                return 0;
            }
            fill_synth_dir_stat(st_out);
            return 0;
        }
        if (is_under_prefix(rel)) {
            const std::string sub = "/" + rel.substr(prefix_.size() + 1);
            return inner_->stat_path(sub.c_str(), st_out);
        }
        if (find_ancestor_child(rel) != nullptr) {
            fill_synth_dir_stat(st_out);
            return 0;
        }
        return -ENOENT;
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        if (!inner_ || !entries_out || prefix_.empty()) return -ENOENT;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (rel == prefix_) {
            return inner_->list_dir("/", entries_out);
        }
        if (is_under_prefix(rel)) {
            const std::string sub = "/" + rel.substr(prefix_.size() + 1);
            return inner_->list_dir(sub.c_str(), entries_out);
        }
        if (const std::string *child = find_ancestor_child(rel)) {
            entries_out->clear();
            plyfs::ViewEntry e{};
            e.name = *child;
            e.kind = plyfs::ViewEntryKind::Directory;
            e.size = 0;
            e.mtime_ns = mtime_sec_ * 1000000000LL;
            entries_out->push_back(std::move(e));
            return 0;
        }
        return -ENOENT;
    }

    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override {
        if (!inner_ || prefix_.empty()) return -ENOENT;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (!is_under_prefix(rel)) return -EINVAL;
        const std::string sub = "/" + rel.substr(prefix_.size() + 1);
        return inner_->read_symlink(sub.c_str(), target_out);
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        if (!inner_ || prefix_.empty()) return -ENOENT;
        const std::string rel = detail::normalize_rel_fuse_path(fuse_path);
        if (!is_under_prefix(rel)) return -ENOENT;
        const std::string sub = "/" + rel.substr(prefix_.size() + 1);
        return inner_->open_readonly_file(sub.c_str(), handle_out, size_out);
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        return inner_ ? inner_->pread_handle(handle, buf, size, offset) : -EBADF;
    }

    void close_handle(uint64_t handle) const override {
        if (inner_) inner_->close_handle(handle);
    }

    int stat_fs(struct statvfs *st_out) const override {
        return inner_ ? inner_->stat_fs(st_out) : -EBADF;
    }

private:
    bool is_under_prefix(const std::string &rel) const {
        return rel.size() > prefix_.size() &&
               rel.compare(0, prefix_.size(), prefix_) == 0 &&
               rel[prefix_.size()] == '/';
    }

    const std::string *find_ancestor_child(const std::string &rel) const {
        for (const auto &kv : ancestor_child_) {
            if (kv.first == rel) return &kv.second;
        }
        return nullptr;
    }

    void fill_synth_dir_stat(struct stat *st) const {
        std::memset(st, 0, sizeof(*st));
        st->st_mode = S_IFDIR | 0555;
        st->st_nlink = 2;
        st->st_uid = uid_;
        st->st_gid = gid_;
        st->st_mtime = mtime_sec_;
        st->st_ctime = mtime_sec_;
        st->st_atime = mtime_sec_;
    }

    std::shared_ptr<LowerSource> inner_;
    std::string prefix_;
    std::vector<std::pair<std::string, std::string>> ancestor_child_;
    uid_t uid_ = 0;
    gid_t gid_ = 0;
    int64_t mtime_sec_ = 0;
};

} // namespace plyfs_fuse
