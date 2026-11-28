/**
 * @file readonly_lower.cpp
 *
 * FA12 LNX-2：Linux 只读目录 lower 视图实现。
 */

#include "readonly_lower.h"

#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

namespace plyfs_fuse {

namespace {

int map_plyfs_error_to_neg_errno(plyfs::Error err) {
    switch (err) {
    case plyfs::Error::Ok:
        return 0;
    case plyfs::Error::PathEscapesRoot:
        return -EACCES;
    case plyfs::Error::InvalidPath:
    case plyfs::Error::InvalidArgument:
    case plyfs::Error::PathNotRepresentable:
        return -EINVAL;
    case plyfs::Error::NotFound:
        return -ENOENT;
    case plyfs::Error::AlreadyExists:
        return -EEXIST;
    case plyfs::Error::AccessDenied:
        return -EACCES;
    case plyfs::Error::Unsupported:
        return -EROFS;
    case plyfs::Error::OutOfResources:
        return -ENOMEM;
    case plyfs::Error::Corrupt:
    case plyfs::Error::IoError:
    default:
        return -EIO;
    }
}

plyfs::ViewEntryKind mode_to_view_kind(mode_t mode) {
    if (S_ISREG(mode)) return plyfs::ViewEntryKind::File;
    if (S_ISDIR(mode)) return plyfs::ViewEntryKind::Directory;
    if (S_ISLNK(mode)) return plyfs::ViewEntryKind::Symlink;
    return plyfs::ViewEntryKind::Other;
}

bool is_supported_view_mode(mode_t mode) {
    return S_ISREG(mode) || S_ISDIR(mode) || S_ISLNK(mode);
}

int64_t timespec_to_ns(const struct timespec &ts) {
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL +
           static_cast<int64_t>(ts.tv_nsec);
}

void strip_write_bits(struct stat *st) {
    st->st_mode &= ~static_cast<mode_t>(0222);
}

class ScopedFd {
public:
    explicit ScopedFd(int fd = -1) : fd_(fd) {}
    ~ScopedFd() { reset(); }

    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;

    int get() const noexcept { return fd_; }
    int release() noexcept {
        const int out = fd_;
        fd_ = -1;
        return out;
    }
    void reset(int fd = -1) noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = fd;
    }

private:
    int fd_ = -1;
};

} // namespace

ReadonlyLower::~ReadonlyLower() {
    close();
}

bool ReadonlyLower::open_root(const std::string &lower_dir,
                              std::string *err_out) {
    close();
    if (lower_dir.empty()) {
        if (err_out) *err_out = "lower directory path is empty";
        return false;
    }

    const int fd =
        ::open(lower_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        if (err_out) {
            *err_out = std::string("open lower directory failed: ") +
                       std::strerror(errno);
        }
        return false;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        const int saved = errno;
        ::close(fd);
        if (err_out) {
            *err_out = std::string("lower path is not a directory: ") +
                       std::strerror(saved != 0 ? saved : ENOTDIR);
        }
        return false;
    }

    root_fd_ = fd;
    root_path_ = lower_dir;
    return true;
}

void ReadonlyLower::close() noexcept {
    if (root_fd_ >= 0) {
        ::close(root_fd_);
        root_fd_ = -1;
    }
    root_path_.clear();
}

int ReadonlyLower::resolve_segments(
    const char *fuse_path, std::vector<std::string> *segments_out) const {
    if (!fuse_path || fuse_path[0] != '/' || !segments_out) {
        return -EINVAL;
    }
    // Linux 下 '\' 属于合法文件名字节而非分隔符；显式拒绝以免被 Filesystem
    // flavor 误切分为目录段。
    if (std::strchr(fuse_path, '\\') != nullptr) {
        return -ENOENT;
    }

    const plyfs::PathResult parsed = plyfs::Path::parse(
        fuse_path, plyfs::PathFlavor::Filesystem,
        plyfs::CasePolicy::Sensitive, plyfs::HostPlatform::Posix);
    if (!parsed.ok()) {
        return map_plyfs_error_to_neg_errno(parsed.error);
    }

    const plyfs::PathResult norm = parsed.value.normalized();
    if (!norm.ok()) {
        return map_plyfs_error_to_neg_errno(norm.error);
    }

    *segments_out = norm.value.segments();
    return 0;
}

int ReadonlyLower::open_parent_dir_fd(const std::vector<std::string> &segments,
                                        int *parent_fd_out) const {
    if (root_fd_ < 0 || !parent_fd_out) {
        return -EBADF;
    }

    ScopedFd cur(::openat(root_fd_, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (cur.get() < 0) {
        return -errno;
    }

    if (segments.size() <= 1) {
        *parent_fd_out = cur.release();
        return 0;
    }

    for (std::size_t i = 0; i + 1 < segments.size(); ++i) {
        const int next = ::openat(
            cur.get(), segments[i].c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            return -errno;
        }
        cur.reset(next);
    }

    *parent_fd_out = cur.release();
    return 0;
}

int ReadonlyLower::stat_path(const char *fuse_path, struct stat *st_out) const {
    if (root_fd_ < 0 || !st_out) {
        return -EBADF;
    }

    std::vector<std::string> segs;
    const int r = resolve_segments(fuse_path, &segs);
    if (r != 0) {
        return r;
    }

    struct stat raw{};
    if (segs.empty()) {
        if (::fstat(root_fd_, &raw) != 0) {
            return -errno;
        }
    } else {
        int parent_fd = -1;
        const int pr = open_parent_dir_fd(segs, &parent_fd);
        if (pr != 0) {
            return pr;
        }
        ScopedFd guard(parent_fd);
        if (::fstatat(guard.get(), segs.back().c_str(), &raw,
                      AT_SYMLINK_NOFOLLOW) != 0) {
            return -errno;
        }
    }

    if (!is_supported_view_mode(raw.st_mode)) {
        return -ENOENT;
    }

    *st_out = raw;
    strip_write_bits(st_out);
    return 0;
}

int ReadonlyLower::list_dir(const char *fuse_path,
                            std::vector<plyfs::ViewEntry> *entries_out,
                            ListDirStats *stats_out) const {
    if (root_fd_ < 0 || !entries_out) {
        return -EBADF;
    }
    entries_out->clear();
    if (stats_out) {
        *stats_out = ListDirStats{};
    }

    std::vector<std::string> segs;
    const int r = resolve_segments(fuse_path, &segs);
    if (r != 0) {
        return r;
    }

    ScopedFd dir_fd;
    if (segs.empty()) {
        dir_fd.reset(::openat(root_fd_, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (dir_fd.get() < 0) {
            return -errno;
        }
    } else {
        int parent_fd = -1;
        const int pr = open_parent_dir_fd(segs, &parent_fd);
        if (pr != 0) {
            return pr;
        }
        ScopedFd parent_guard(parent_fd);
        dir_fd.reset(::openat(parent_guard.get(), segs.back().c_str(),
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (dir_fd.get() < 0) {
            return -errno;
        }
    }

    const int raw_fd_for_dir = dir_fd.release();
    DIR *dp = ::fdopendir(raw_fd_for_dir);
    if (!dp) {
        const int saved = errno;
        ::close(raw_fd_for_dir);
        return -saved;
    }

    struct DirCloser {
        DIR *dp;
        ~DirCloser() {
            if (dp) ::closedir(dp);
        }
    } dir_guard{dp};

    plyfs::ViewLayerSnapshot layer;
    layer.layer_name = "lower";
    std::size_t invalid_names = 0;

    while (true) {
        errno = 0;
        struct dirent *de = ::readdir(dp);
        if (!de) {
            if (errno != 0) {
                return -errno;
            }
            break;
        }
        if (std::strcmp(de->d_name, ".") == 0 ||
            std::strcmp(de->d_name, "..") == 0) {
            continue;
        }
        if (std::strchr(de->d_name, '\\') != nullptr) {
            // plyfs::merge_directory_layers 会拒绝含 '\' 的条目名；跳过以隔离单文件而不阻断整目录枚举。
            ++invalid_names;
            continue;
        }

        struct stat st{};
        if (::fstatat(::dirfd(dp), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) {
                continue;
            }
            return -errno;
        }

        plyfs::ViewEntry entry;
        entry.name = de->d_name;
        entry.kind = mode_to_view_kind(st.st_mode);
        entry.size = S_ISREG(st.st_mode) ? static_cast<uint64_t>(st.st_size) : 0;
        entry.mtime_ns = timespec_to_ns(st.st_mtim);
        entry.has_data = (entry.kind == plyfs::ViewEntryKind::File);
        layer.entries.push_back(std::move(entry));
    }

    plyfs::OverlayMergeOptions opts;
    opts.case_policy = plyfs::CasePolicy::Sensitive;
    opts.host_platform = plyfs::HostPlatform::Posix;
    opts.filter_other_kinds = true;
    opts.enable_candidate_whiteout_opaque = false;

    plyfs::MergeDirectoryResult merged;
    const plyfs::Error merge_err =
        plyfs::merge_directory_layers({layer}, opts, &merged);
    if (merge_err != plyfs::Error::Ok) {
        return map_plyfs_error_to_neg_errno(merge_err);
    }

    *entries_out = std::move(merged.entries);
    if (stats_out) {
        stats_out->filtered_other_count = merged.filtered_other_count;
        stats_out->filtered_invalid_name_count = invalid_names;
    }
    return 0;
}

int ReadonlyLower::read_symlink(const char *fuse_path,
                                std::string *target_out) const {
    if (root_fd_ < 0 || !target_out) {
        return -EBADF;
    }
    target_out->clear();

    std::vector<std::string> segs;
    const int r = resolve_segments(fuse_path, &segs);
    if (r != 0) {
        return r;
    }
    if (segs.empty()) {
        return -EINVAL;
    }

    int parent_fd = -1;
    const int pr = open_parent_dir_fd(segs, &parent_fd);
    if (pr != 0) {
        return pr;
    }
    ScopedFd guard(parent_fd);

    struct stat st{};
    if (::fstatat(guard.get(), segs.back().c_str(), &st, AT_SYMLINK_NOFOLLOW) !=
        0) {
        return -errno;
    }
    if (!S_ISLNK(st.st_mode)) {
        return -EINVAL;
    }

    std::size_t cap =
        (st.st_size > 0 && st.st_size < 65536)
            ? static_cast<std::size_t>(st.st_size) + 1
            : 4096u;
    std::string raw_target;
    for (;;) {
        std::vector<char> buf(cap);
        const ssize_t n = ::readlinkat(guard.get(), segs.back().c_str(),
                                       buf.data(), buf.size());
        if (n < 0) {
            return -errno;
        }
        if (static_cast<std::size_t>(n) < buf.size()) {
            raw_target.assign(buf.data(), static_cast<std::size_t>(n));
            break;
        }
        if (cap >= 1024u * 1024u) {
            return -ENAMETOOLONG;
        }
        cap *= 2u;
    }

    plyfs::ViewEntry entry;
    entry.name = segs.back();
    entry.kind = plyfs::ViewEntryKind::Symlink;
    entry.link_target = raw_target;
    std::string validated_target;
    const plyfs::Error v_err =
        plyfs::read_view_entry_symlink(entry, &validated_target);
    if (v_err != plyfs::Error::Ok) {
        return map_plyfs_error_to_neg_errno(v_err);
    }

    if (symlink_policy_ == SymlinkPolicy::RejectEscape) {
        if (validated_target.empty() || validated_target[0] == '/' ||
            validated_target.find('\\') != std::string::npos) {
            return -EACCES;
        }
        std::string combined;
        for (std::size_t i = 0; i + 1 < segs.size(); ++i) {
            if (!combined.empty()) combined.push_back('/');
            combined += segs[i];
        }
        if (!combined.empty()) combined.push_back('/');
        combined += validated_target;

        const plyfs::PathResult parsed = plyfs::Path::parse(
            combined, plyfs::PathFlavor::Filesystem,
            plyfs::CasePolicy::Sensitive, plyfs::HostPlatform::Posix);
        if (!parsed.ok()) {
            return -EACCES;
        }
        const plyfs::PathResult norm = parsed.value.normalized();
        if (!norm.ok()) {
            return -EACCES;
        }
    }

    *target_out = std::move(validated_target);
    return 0;
}

int ReadonlyLower::open_readonly_file(const char *fuse_path,
                                        int flags,
                                        int *fd_out,
                                        uint64_t *size_out) const {
    if (root_fd_ < 0 || !fd_out) {
        return -EBADF;
    }
    *fd_out = -1;

    const int acc = flags & O_ACCMODE;
    if (acc != O_RDONLY ||
        (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0) {
        return map_plyfs_error_to_neg_errno(
            plyfs::validate_readonly_view_write(true));
    }

    std::vector<std::string> segs;
    const int r = resolve_segments(fuse_path, &segs);
    if (r != 0) {
        return r;
    }
    if (segs.empty()) {
        return -EISDIR;
    }

    int parent_fd = -1;
    const int pr = open_parent_dir_fd(segs, &parent_fd);
    if (pr != 0) {
        return pr;
    }
    ScopedFd guard(parent_fd);

    struct stat st{};
    if (::fstatat(guard.get(), segs.back().c_str(), &st, AT_SYMLINK_NOFOLLOW) !=
        0) {
        return -errno;
    }
    if (S_ISDIR(st.st_mode)) {
        return -EISDIR;
    }
    if (S_ISLNK(st.st_mode)) {
        return -ELOOP;
    }
    if (!S_ISREG(st.st_mode)) {
        return -ENOENT;
    }

    const int fd = ::openat(guard.get(), segs.back().c_str(),
                            O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    struct stat fd_st{};
    if (::fstat(fd, &fd_st) != 0) {
        const int saved = errno;
        ::close(fd);
        return -saved;
    }
    if (!S_ISREG(fd_st.st_mode)) {
        ::close(fd);
        return S_ISDIR(fd_st.st_mode) ? -EISDIR : -ENOENT;
    }

    *fd_out = fd;
    if (size_out) {
        *size_out = static_cast<uint64_t>(fd_st.st_size);
    }
    return 0;
}

ssize_t ReadonlyLower::pread_file(int fd,
                                  void *buf,
                                  size_t size,
                                  uint64_t offset) const {
    if (fd < 0 || (!buf && size > 0)) {
        return -EBADF;
    }
    if (size == 0) {
        return 0;
    }

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const ssize_t n = ::pread(
            fd, dst + done, size - done, static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            break;
        }
        done += static_cast<size_t>(n);
    }
    return static_cast<ssize_t>(done);
}

int ReadonlyLower::stat_fs(struct statvfs *st_out) const {
    if (root_fd_ < 0 || !st_out) {
        return -EBADF;
    }
    if (::fstatvfs(root_fd_, st_out) != 0) {
        return -errno;
    }
    st_out->f_bfree = 0;
    st_out->f_bavail = 0;
    st_out->f_ffree = 0;
    st_out->f_favail = 0;
    st_out->f_flag |= ST_RDONLY;
    return 0;
}

} // namespace plyfs_fuse
