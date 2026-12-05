/**
 * @file overlay_filters.cpp
 *
 * Pure-MIT Backend decorators for CowGit Windows overlays.
 */

#include "unionfs/overlay_filters.h"

#include <algorithm>
#include <cstring>
#include <windows.h>

namespace {

std::wstring norm_rel_lower(const std::wstring &raw) {
    std::wstring s = raw;
    for (wchar_t &c : s) {
        if (c == L'/') c = L'\\';
        else if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    while (!s.empty() && s.front() == L'\\') s.erase(s.begin());
    while (!s.empty() && s.back() == L'\\') s.pop_back();
    return s;
}

std::wstring top_component_lower(const std::wstring &raw) {
    std::wstring s = norm_rel_lower(raw);
    const size_t sep = s.find(L'\\');
    return (sep == std::wstring::npos) ? s : s.substr(0, sep);
}

std::string wide_to_utf8_generic(const std::wstring &w) {
    if (w.empty()) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                   nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        &out[0], need, nullptr, nullptr);
    for (char &c : out) {
        if (c == '\\') c = '/';
    }
    return out;
}

uint64_t current_filetime_u64() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

class ReadOnlyDecoratorBackend : public Backend {
public:
    explicit ReadOnlyDecoratorBackend(std::unique_ptr<Backend> inner)
        : inner_(std::move(inner)) {}

    int create(const std::wstring &, uint32_t, FileHandle *) override { return EROFS; }
    int write(FileHandle, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int mkdir(const std::wstring &) override { return EROFS; }
    int unlink(const std::wstring &) override { return EROFS; }
    int rmdir(const std::wstring &) override { return EROFS; }
    int rename(const std::wstring &, const std::wstring &) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::wstring base_path() const override { return inner_ ? inner_->base_path() : L""; }
    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override { return EROFS; }
    int query_block(const std::wstring &, uint64_t, bool *) override { return ENOENT; }
    int mark_block(const std::wstring &, uint64_t) override { return EROFS; }
    int snapshot(const std::wstring &, const std::wstring &) override { return EROFS; }
    int rollback(const std::wstring &, const std::wstring &) override { return EROFS; }

    int read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override {
        return inner_ ? inner_->read(fh, buf, size, offset, bytes_read) : EIO;
    }
    int close(FileHandle fh) override {
        return inner_ ? inner_->close(fh) : 0;
    }
    void configure_cache(const BackendCacheHints &hints) override {
        if (inner_) inner_->configure_cache(hints);
    }
    void trim_idle_caches(uint64_t idle_sec) override {
        if (inner_) inner_->trim_idle_caches(idle_sec);
    }

protected:
    std::unique_ptr<Backend> inner_;
};

class ExcludeTopBackend final : public ReadOnlyDecoratorBackend {
public:
    ExcludeTopBackend(std::unique_ptr<Backend> inner, std::vector<std::wstring> excludes)
        : ReadOnlyDecoratorBackend(std::move(inner)) {
        for (const auto &e : excludes) {
            std::wstring n = top_component_lower(e);
            if (!n.empty()) excludes_lower_.push_back(std::move(n));
        }
    }

    int stat(const std::wstring &path, FileStat *out) override {
        if (!inner_) return ENOENT;
        if (is_excluded(path)) return ENOENT;
        return inner_->stat(path, out);
    }

    int open(const std::wstring &path, FileHandle *out, bool writeable) override {
        if (writeable) return EROFS;
        if (!inner_ || is_excluded(path)) return ENOENT;
        return inner_->open(path, out, false);
    }

    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override {
        if (!inner_ || !out) return ENOENT;
        if (is_excluded(path)) return ENOENT;
        std::vector<DirEntry> raw;
        int rc = inner_->readdir(path, &raw);
        if (rc != 0) return rc;
        const bool is_root = norm_rel_lower(path).empty();
        out->clear();
        out->reserve(raw.size());
        for (auto &e : raw) {
            if (is_root && is_excluded_name(e.name)) continue;
            out->push_back(std::move(e));
        }
        return 0;
    }

private:
    bool is_excluded_name(const std::wstring &name) const {
        const std::wstring lower = norm_rel_lower(name);
        return std::find(excludes_lower_.begin(), excludes_lower_.end(), lower) != excludes_lower_.end();
    }

    bool is_excluded(const std::wstring &path) const {
        const std::wstring top = top_component_lower(path);
        if (top.empty()) return false;
        return std::find(excludes_lower_.begin(), excludes_lower_.end(), top) != excludes_lower_.end();
    }

    std::vector<std::wstring> excludes_lower_;
};

class IncludePrefixBackend final : public ReadOnlyDecoratorBackend {
public:
    IncludePrefixBackend(std::unique_ptr<Backend> inner, std::vector<std::wstring> prefixes)
        : ReadOnlyDecoratorBackend(std::move(inner)) {
        for (const auto &p : prefixes) {
            std::wstring n = norm_rel_lower(p);
            if (!n.empty()) prefixes_lower_.push_back(std::move(n));
        }
    }

    int stat(const std::wstring &path, FileStat *out) override {
        if (!inner_) return ENOENT;
        if (!is_visible(path)) return ENOENT;
        return inner_->stat(path, out);
    }

    int open(const std::wstring &path, FileHandle *out, bool writeable) override {
        if (writeable) return EROFS;
        if (!inner_ || !is_included(path)) return ENOENT;
        return inner_->open(path, out, false);
    }

    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override {
        if (!inner_ || !out) return ENOENT;
        const std::wstring norm = norm_rel_lower(path);
        if (!is_visible(norm)) return ENOENT;
        std::vector<DirEntry> raw;
        int rc = inner_->readdir(path, &raw);
        if (rc != 0) return rc;
        out->clear();
        out->reserve(raw.size());
        for (auto &e : raw) {
            if (e.name == L"." || e.name == L"..") continue;
            std::wstring child = norm.empty() ? norm_rel_lower(e.name)
                                              : (norm + L"\\" + norm_rel_lower(e.name));
            if (is_visible_norm(child)) {
                out->push_back(std::move(e));
            }
        }
        return 0;
    }

private:
    bool is_included_norm(const std::wstring &norm) const {
        if (norm.empty()) return false;
        for (const auto &p : prefixes_lower_) {
            if (norm == p) return true;
            if (norm.size() > p.size() &&
                norm.compare(0, p.size(), p) == 0 &&
                norm[p.size()] == L'\\') {
                return true;
            }
        }
        return false;
    }

    bool is_ancestor_norm(const std::wstring &norm) const {
        if (norm.empty()) return !prefixes_lower_.empty();
        for (const auto &p : prefixes_lower_) {
            if (p.size() > norm.size() &&
                p.compare(0, norm.size(), norm) == 0 &&
                p[norm.size()] == L'\\') {
                return true;
            }
        }
        return false;
    }

    bool is_visible_norm(const std::wstring &norm) const {
        return is_included_norm(norm) || is_ancestor_norm(norm);
    }

    bool is_included(const std::wstring &path) const {
        return is_included_norm(norm_rel_lower(path));
    }

    bool is_visible(const std::wstring &path) const {
        return is_visible_norm(norm_rel_lower(path));
    }

    std::vector<std::wstring> prefixes_lower_;
};

class VirtualGitfileBackend final : public Backend {
public:
    explicit VirtualGitfileBackend(const std::wstring &gitdir_target)
        : target_(gitdir_target),
          content_("gitdir: " + wide_to_utf8_generic(gitdir_target) + "\n"),
          ts_(current_filetime_u64()) {}

    int stat(const std::wstring &path, FileStat *out) override {
        if (!out) return EINVAL;
        const std::wstring norm = norm_rel_lower(path);
        if (norm.empty()) {
            *out = {};
            out->is_directory = true;
            out->attributes = FILE_ATTRIBUTE_DIRECTORY;
            out->creation_time = ts_;
            out->last_access_time = ts_;
            out->last_write_time = ts_;
            return 0;
        }
        if (norm == L".git") {
            *out = {};
            out->is_directory = false;
            out->file_size = content_.size();
            out->alloc_size = (content_.size() + 4095u) & ~4095ull;
            out->attributes = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN;
            out->creation_time = ts_;
            out->last_access_time = ts_;
            out->last_write_time = ts_;
            return 0;
        }
        return ENOENT;
    }

    int open(const std::wstring &path, FileHandle *out, bool writeable) override {
        if (writeable) return EROFS;
        if (norm_rel_lower(path) != L".git") return ENOENT;
        if (out) *out = reinterpret_cast<FileHandle>(static_cast<uintptr_t>(1));
        return 0;
    }

    int read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override {
        if (bytes_read) *bytes_read = 0;
        if (!fh) return EBADF;
        if (offset >= content_.size() || size == 0) return 0;
        const size_t avail = content_.size() - static_cast<size_t>(offset);
        const size_t n = std::min(size, avail);
        std::memcpy(buf, content_.data() + offset, n);
        if (bytes_read) *bytes_read = n;
        return 0;
    }

    int close(FileHandle) override { return 0; }

    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override {
        if (!out) return EINVAL;
        if (!norm_rel_lower(path).empty()) return ENOENT;
        out->clear();
        DirEntry e{};
        e.name = L".git";
        e.attributes = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN;
        e.file_size = content_.size();
        e.creation_time = ts_;
        e.last_access_time = ts_;
        e.last_write_time = ts_;
        out->push_back(std::move(e));
        return 0;
    }

    int create(const std::wstring &, uint32_t, FileHandle *) override { return EROFS; }
    int write(FileHandle, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int mkdir(const std::wstring &) override { return EROFS; }
    int unlink(const std::wstring &) override { return EROFS; }
    int rmdir(const std::wstring &) override { return EROFS; }
    int rename(const std::wstring &, const std::wstring &) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::wstring base_path() const override { return target_; }
    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override { return EROFS; }
    int query_block(const std::wstring &, uint64_t, bool *) override { return ENOENT; }
    int mark_block(const std::wstring &, uint64_t) override { return EROFS; }
    int snapshot(const std::wstring &, const std::wstring &) override { return EROFS; }
    int rollback(const std::wstring &, const std::wstring &) override { return EROFS; }

private:
    std::wstring target_;
    std::string content_;
    uint64_t ts_ = 0;
};

} // namespace

std::unique_ptr<Backend> make_exclude_top_backend(
    std::unique_ptr<Backend> inner,
    std::vector<std::wstring> exclude_top_names) {
    if (!inner || exclude_top_names.empty()) return inner;
    return std::make_unique<ExcludeTopBackend>(std::move(inner), std::move(exclude_top_names));
}

std::unique_ptr<Backend> make_include_prefix_backend(
    std::unique_ptr<Backend> inner,
    std::vector<std::wstring> include_prefixes) {
    if (!inner || include_prefixes.empty()) return inner;
    return std::make_unique<IncludePrefixBackend>(std::move(inner), std::move(include_prefixes));
}

std::unique_ptr<Backend> make_virtual_gitfile_backend(
    const std::wstring &gitdir_target) {
    return std::make_unique<VirtualGitfileBackend>(gitdir_target);
}

std::unique_ptr<OverlayFs> create_filtered_overlay(
    std::unique_ptr<Backend> upper,
    std::vector<std::unique_ptr<Backend>> lowers,
    const FrontendConfig &config) {
    if (!config.exclude_top_names.empty()) {
        for (auto &l : lowers) {
            l = make_exclude_top_backend(std::move(l), config.exclude_top_names);
        }
    }
    if (!config.extra_lower_path.empty() && !config.extra_include_prefixes.empty()) {
        auto extra = vfsbridge_create_backend_by_name("ntfs", config.extra_lower_path);
        if (extra) {
            lowers.push_back(make_include_prefix_backend(std::move(extra), config.extra_include_prefixes));
        }
    }
    if (!config.virtual_gitfile_target.empty()) {
        lowers.push_back(make_virtual_gitfile_backend(config.virtual_gitfile_target));
    }

    auto ovl = std::make_unique<OverlayFs>(std::move(upper), std::move(lowers));
    if (!config.virtual_gitfile_target.empty()) {
        ovl->add_protected_path(L".git");
    }
    return ovl;
}
