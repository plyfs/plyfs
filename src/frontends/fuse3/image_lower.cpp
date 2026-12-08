/**
 * @file image_lower.cpp
 *
 * FA15.11：FA14 纯 MIT 镜像/容器下层适配器实现。
 */

#include "image_lower.h"

#include <common/http_range_port.h>
#include <common/posix_image_factory.h>
#include <vfsbridge/cached_posix_fs_ops.h>
#include <vfsbridge/plyfs_path.h>
#include <vfsbridge/posix_backend_adapter.h>

#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace plyfs_fuse {

namespace {

int map_errno(int rc) noexcept {
    if (rc == 0) return 0;
    return rc > 0 ? -rc : rc;
}

std::string to_lower_ascii(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

} // namespace

PosixImageLowerSource::PosixImageLowerSource() = default;

PosixImageLowerSource::~PosixImageLowerSource() {
    close();
}

bool PosixImageLowerSource::is_supported_format_hint(const std::string &hint_lower) noexcept {
    return unionfs_backends::is_supported_posix_image_format(hint_lower);
}

bool PosixImageLowerSource::is_http_source_spec(const std::string &spec) noexcept {
    const std::string low = to_lower_ascii(spec);
    return low.rfind("http://", 0) == 0 || low.rfind("https://", 0) == 0 ||
           low.rfind("s3://", 0) == 0 || low.rfind("dav://", 0) == 0 ||
           low.rfind("davs://", 0) == 0 || low.rfind("webdav://", 0) == 0 ||
           low.rfind("webdavs://", 0) == 0 || low.rfind("ftp://", 0) == 0 ||
           low.rfind("ftps://", 0) == 0;
}

bool PosixImageLowerSource::open(const std::string &image_spec,
                                 const std::string &format_hint,
                                 std::string *err_out,
                                 const unionfs_backends::HttpRangeOptions *http_opts) {
    close();
    std::string fmt;
    auto ops = unionfs_backends::open_posix_image_fs(
        image_spec, format_hint, /*readonly=*/true, &fmt, err_out, http_opts);
    if (!ops) return false;
    const bool disable_cache =
        (http_opts && http_opts->cache_mode == unionfs_backends::HttpCacheMode::None);
    if (disable_cache) {
        BackendCacheHints hints;
        hints.prefer_zero_data_cache = true;
        hints.has_data_cache_mb = true;
        hints.data_cache_mb = 0;
        ops->configure_cache(hints);
    } else if (ops->is_readonly()) {
        bool has_env_mb = false;
        size_t env_mb = 0;
        if (const char *env = std::getenv("PLYFS_FUSE_IMAGE_DATA_CACHE_MB")) {
            char *end = nullptr;
            const unsigned long long mb = std::strtoull(env, &end, 10);
            if (end && end != env && *end == '\0') {
                const unsigned long long clamped = mb > 2048ULL ? 2048ULL : mb;
                env_mb = static_cast<size_t>(clamped);
                has_env_mb = true;
            }
        }
        if (auto *existing = dynamic_cast<plyfs::CachedPosixFsOps *>(ops.get())) {
            if (has_env_mb) {
                BackendCacheHints hints;
                hints.has_data_cache_mb = true;
                hints.data_cache_mb = env_mb;
                if (env_mb == 0) {
                    hints.prefer_zero_data_cache = true;
                }
                existing->configure_cache(hints);
            }
        } else {
            plyfs::PosixCacheConfig cfg;
            if (has_env_mb) {
                cfg.data_max_bytes = env_mb * 1024ULL * 1024ULL;
            }
            ops = std::make_unique<plyfs::CachedPosixFsOps>(std::move(ops), cfg);
        }
    }
    fs_ = std::move(ops);
    detected_format_ = std::move(fmt);
    kind_label_ = detected_format_.empty() ? "image" : ("image:" + detected_format_);
    return true;
}

void PosixImageLowerSource::close() noexcept {
    {
        std::lock_guard<std::mutex> lk(handle_mu_);
        if (fs_) {
            for (const auto &kv : open_handles_) {
                if (kv.second) fs_->close(kv.second);
            }
        }
        open_handles_.clear();
    }
    fs_.reset();
    detected_format_.clear();
    kind_label_ = "image";
}

const char *PosixImageLowerSource::kind_name() const noexcept {
    return kind_label_.c_str();
}

bool PosixImageLowerSource::normalize_rel_path(const char *fuse_path,
                                                 std::vector<std::string> *segs_out,
                                                 std::string *rel_out) const {
    if (segs_out) segs_out->clear();
    if (rel_out) rel_out->clear();
    if (!fuse_path) return false;

    std::string s(fuse_path);
    for (char &c : s) {
        if (c == '\\') c = '/';
    }
    while (!s.empty() && s.front() == '/') s.erase(s.begin());
    while (!s.empty() && s.back() == '/') s.pop_back();
    if (s.empty() || s == ".") return true;

    const plyfs::PathResult pr = plyfs::Path::parse(
        s, plyfs::PathFlavor::Content, plyfs::CasePolicy::Sensitive, plyfs::HostPlatform::Posix);
    if (!pr.ok()) return false;
    const plyfs::PathResult nr = pr.value.normalized();
    if (!nr.ok()) return false;

    const auto &segs = nr.value.segments();
    if (segs_out) *segs_out = segs;
    if (rel_out) {
        for (size_t i = 0; i < segs.size(); ++i) {
            if (i > 0) rel_out->push_back('/');
            rel_out->append(segs[i]);
        }
    }
    return true;
}

bool PosixImageLowerSource::validate_symlink_escape(const std::vector<std::string> &parent_segs,
                                                    const std::string &target) const noexcept {
    if (symlink_policy_ != SymlinkPolicy::RejectEscape) return true;
    if (target.empty() || target.front() == '/' ||
        target.find('\\') != std::string::npos ||
        target.find('\0') != std::string::npos) {
        return false;
    }
    int depth = static_cast<int>(parent_segs.size());
    size_t pos = 0;
    while (pos < target.size()) {
        size_t slash = target.find('/', pos);
        if (slash == std::string::npos) slash = target.size();
        const std::string seg = target.substr(pos, slash - pos);
        pos = slash + 1u;
        if (seg.empty() || seg == ".") continue;
        if (seg == "..") {
            --depth;
            if (depth < 0) return false;
        } else {
            ++depth;
        }
    }
    return true;
}

int PosixImageLowerSource::stat_path(const char *fuse_path, struct stat *st_out) const {
    if (!fs_) return -EBADF;
    std::vector<std::string> segs;
    std::string rel;
    if (!normalize_rel_path(fuse_path, &segs, &rel)) return -EINVAL;

    plyfs::PosixStat pst{};
    const int rc = fs_->stat(rel.c_str(), &pst);
    if (rc != 0) return map_errno(rc);

    const bool is_symlink = pst.is_symlink || ((pst.mode & S_IFMT) == S_IFLNK);
    const bool is_dir = pst.is_dir || ((pst.mode & S_IFMT) == S_IFDIR);
    if (is_symlink && symlink_policy_ == SymlinkPolicy::RejectEscape) {
        std::string target;
        if (fs_->readlink(rel.c_str(), &target) == 0) {
            std::vector<std::string> parent = segs;
            if (!parent.empty()) parent.pop_back();
            if (!validate_symlink_escape(parent, target)) return -EACCES;
        }
    }

    if (st_out) {
        const mode_t fmt = pst.mode & S_IFMT;
        if (!is_symlink && !is_dir && fmt != 0 && fmt != S_IFREG) {
            return -ENOENT;
        }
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

int PosixImageLowerSource::list_dir(const char *fuse_path,
                                    std::vector<plyfs::ViewEntry> *entries_out) const {
    if (!fs_) return -EBADF;
    if (!entries_out) return -EINVAL;
    entries_out->clear();
    std::string rel;
    if (!normalize_rel_path(fuse_path, nullptr, &rel)) return -EINVAL;

    std::vector<plyfs::PosixDirEntry> p_entries;
    const int rc = fs_->readdir(rel.c_str(), &p_entries);
    if (rc != 0) return map_errno(rc);

    entries_out->reserve(p_entries.size());
    for (const auto &pe : p_entries) {
        if (!plyfs::is_safe_vfs_entry_name(pe.name, /*enforce_windows_rules=*/false)) {
            continue;
        }
        plyfs::ViewEntry ve{};
        ve.name = pe.name;
        const mode_t pfmt = pe.mode & S_IFMT;
        if (pfmt == S_IFLNK) {
            ve.kind = plyfs::ViewEntryKind::Symlink;
        } else if (pe.is_dir || pfmt == S_IFDIR) {
            ve.kind = plyfs::ViewEntryKind::Directory;
        } else if (pfmt == 0 || pfmt == S_IFREG) {
            ve.kind = plyfs::ViewEntryKind::File;
        } else {
            ve.kind = plyfs::ViewEntryKind::Other;
        }
        ve.size = pe.size;
        ve.mtime_ns = pe.mtime_ns;
        entries_out->push_back(std::move(ve));
    }
    return 0;
}

int PosixImageLowerSource::read_symlink(const char *fuse_path,
                                        std::string *target_out) const {
    if (!fs_ || !target_out) return -EINVAL;
    std::vector<std::string> segs;
    std::string rel;
    if (!normalize_rel_path(fuse_path, &segs, &rel)) return -EINVAL;

    std::string target;
    const int rc = fs_->readlink(rel.c_str(), &target);
    if (rc != 0) return map_errno(rc);

    std::vector<std::string> parent = segs;
    if (!parent.empty()) parent.pop_back();
    if (!validate_symlink_escape(parent, target)) return -EACCES;

    *target_out = std::move(target);
    return 0;
}

int PosixImageLowerSource::open_readonly_file(const char *fuse_path,
                                                uint64_t *handle_out,
                                                uint64_t *size_out) const {
    if (!fs_ || !handle_out) return -EINVAL;
    std::string rel;
    if (!normalize_rel_path(fuse_path, nullptr, &rel)) return -EINVAL;

    plyfs::PosixStat pst{};
    const int src = fs_->stat(rel.c_str(), &pst);
    if (src != 0) return map_errno(src);
    if (pst.is_dir || (pst.mode & S_IFMT) == S_IFDIR) return -EISDIR;
    if ((pst.mode & S_IFMT) == S_IFLNK) return -ELOOP;
    if (size_out) {
        *size_out = pst.size;
    }

    void *raw_fh = nullptr;
    const int rc = fs_->open(rel.c_str(), /*writeable=*/false, &raw_fh);
    if (rc != 0) return map_errno(rc);

    std::lock_guard<std::mutex> lk(handle_mu_);
    const uint64_t h = next_handle_++;
    open_handles_.emplace(h, raw_fh);
    *handle_out = h;
    return 0;
}

ssize_t PosixImageLowerSource::pread_handle(uint64_t handle,
                                            void *buf,
                                            size_t size,
                                            uint64_t offset) const {
    if (!fs_) return -EBADF;
    void *raw_fh = nullptr;
    {
        std::lock_guard<std::mutex> lk(handle_mu_);
        auto it = open_handles_.find(handle);
        if (it == open_handles_.end()) return -EBADF;
        raw_fh = it->second;
    }
    size_t got = 0;
    const int rc = fs_->read(raw_fh, buf, size, offset, &got);
    if (rc != 0) return map_errno(rc);
    return static_cast<ssize_t>(got);
}

void PosixImageLowerSource::close_handle(uint64_t handle) const {
    void *raw_fh = nullptr;
    {
        std::lock_guard<std::mutex> lk(handle_mu_);
        auto it = open_handles_.find(handle);
        if (it == open_handles_.end()) return;
        raw_fh = it->second;
        open_handles_.erase(it);
    }
    if (fs_ && raw_fh) {
        fs_->close(raw_fh);
    }
}

int PosixImageLowerSource::stat_fs(struct statvfs *st_out) const {
    if (!st_out) return -EINVAL;
    std::memset(st_out, 0, sizeof(*st_out));
    st_out->f_bsize = 4096;
    st_out->f_frsize = 4096;
    st_out->f_flag = ST_RDONLY;
    st_out->f_namemax = 255;
    return 0;
}

} // namespace plyfs_fuse
