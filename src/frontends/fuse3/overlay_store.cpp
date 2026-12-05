/**
 * @file overlay_store.cpp
 *
 * FA12 LNX-4：Linux POSIX Overlay 与 Snapshot/Rollback 核心实现。
 */

#include "overlay_store.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#  define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef RENAME_EXCHANGE
#  define RENAME_EXCHANGE (1 << 1)
#endif

namespace plyfs_fuse {

namespace {

constexpr const char *kOpaqueMarker = ".wh..opq";
constexpr const char *kWhiteoutSuffix = ".wh";
constexpr const char *kCopyupTempToken = ".copyup.tmp.";

class ScopedFd {
public:
    explicit ScopedFd(int fd = -1) : fd_(fd) {}
    ~ScopedFd() { reset(); }
    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;

    int get() const noexcept { return fd_; }
    int release() noexcept {
        const int v = fd_;
        fd_ = -1;
        return v;
    }
    void reset(int fd = -1) noexcept {
        if (fd_ >= 0) ::close(fd_);
        fd_ = fd;
    }

private:
    int fd_ = -1;
};

struct DirCloser {
    DIR *dp = nullptr;
    ~DirCloser() {
        if (dp) ::closedir(dp);
    }
};

bool ends_with(const std::string &s, const char *suffix) {
    const std::size_t slen = std::strlen(suffix);
    return s.size() >= slen &&
           s.compare(s.size() - slen, slen, suffix) == 0;
}

bool is_copyup_temp_name(const std::string &name) {
    return name.find(kCopyupTempToken) != std::string::npos;
}

bool file_exists_at(int dir_fd, const char *name) {
    struct stat st{};
    return ::fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
}

int create_empty_marker_at(int dir_fd, const char *name) {
    const int fd = ::openat(
        dir_fd, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
        0644);
    if (fd < 0) return -errno;
    ::close(fd);
    return 0;
}

bool write_exact_fd(int fd, const void *buf, size_t len, int *errno_out) {
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno_out) *errno_out = errno;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

int copy_regular_fd(int src_fd, int dst_fd) {
    std::vector<uint8_t> buf(65536);
    for (;;) {
        const ssize_t n = ::read(src_fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) break;
        int werr = 0;
        if (!write_exact_fd(dst_fd, buf.data(), static_cast<size_t>(n), &werr)) {
            return -(werr ? werr : EIO);
        }
    }
    return 0;
}

int copy_dir_tree_fd(int src_dir_fd, int dst_dir_fd) {
    ScopedFd dup_src(::openat(src_dir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dup_src.get() < 0) return -errno;
    const int raw = dup_src.release();
    DIR *dp = ::fdopendir(raw);
    if (!dp) {
        const int saved = errno;
        ::close(raw);
        return -saved;
    }
    DirCloser dc{dp};

    while (true) {
        errno = 0;
        struct dirent *de = ::readdir(dp);
        if (!de) {
            if (errno != 0) return -errno;
            break;
        }
        const std::string name = de->d_name;
        if (name == "." || name == "..") continue;
        if (is_copyup_temp_name(name)) continue;

        struct stat st{};
        if (::fstatat(src_dir_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            return -errno;
        }

        if (S_ISDIR(st.st_mode)) {
            const mode_t orig_mode = st.st_mode & 0777;
            if (::mkdirat(dst_dir_fd, name.c_str(), orig_mode | 0700) != 0 &&
                errno != EEXIST) {
                return -errno;
            }
            ScopedFd sub_src(::openat(
                src_dir_fd, name.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            ScopedFd sub_dst(::openat(
                dst_dir_fd, name.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (sub_src.get() < 0 || sub_dst.get() < 0) {
                return -errno;
            }
            const int r = copy_dir_tree_fd(sub_src.get(), sub_dst.get());
            if (r != 0) return r;
            ::fchmod(sub_dst.get(), orig_mode);
            struct timespec ts[2]{st.st_atim, st.st_mtim};
            ::utimensat(dst_dir_fd, name.c_str(), ts, AT_SYMLINK_NOFOLLOW);
        } else if (S_ISLNK(st.st_mode)) {
            char lbuf[4096];
            const ssize_t ln = ::readlinkat(src_dir_fd, name.c_str(), lbuf,
                                            sizeof(lbuf) - 1);
            if (ln < 0) return -errno;
            lbuf[ln] = '\0';
            if (::symlinkat(lbuf, dst_dir_fd, name.c_str()) != 0) {
                return -errno;
            }
        } else if (S_ISREG(st.st_mode)) {
            ScopedFd sfd(::openat(
                src_dir_fd, name.c_str(),
                O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
            if (sfd.get() < 0) return -errno;
            ScopedFd dfd(::openat(
                dst_dir_fd, name.c_str(),
                O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                st.st_mode & 0777));
            if (dfd.get() < 0) return -errno;
            const int crc = copy_regular_fd(sfd.get(), dfd.get());
            if (crc != 0) return crc;
            struct timespec ts[2]{st.st_atim, st.st_mtim};
            ::futimens(dfd.get(), ts);
            ::fsync(dfd.get());
        }
    }
    return 0;
}

int clear_dir_tree_fd(int dir_fd) {
    ScopedFd dup_fd(::openat(dir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dup_fd.get() < 0) return -errno;
    const int raw = dup_fd.release();
    DIR *dp = ::fdopendir(raw);
    if (!dp) {
        const int saved = errno;
        ::close(raw);
        return -saved;
    }
    DirCloser dc{dp};

    std::vector<std::pair<std::string, bool>> items;
    while (true) {
        errno = 0;
        struct dirent *de = ::readdir(dp);
        if (!de) {
            if (errno != 0) return -errno;
            break;
        }
        const std::string name = de->d_name;
        if (name == "." || name == "..") continue;
        struct stat st{};
        if (::fstatat(dir_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            return -errno;
        }
        items.emplace_back(name, S_ISDIR(st.st_mode));
    }

    for (const auto &it : items) {
        if (it.second) {
            ScopedFd sub(::openat(
                dir_fd, it.first.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (sub.get() < 0) return -errno;
            const int rc = clear_dir_tree_fd(sub.get());
            if (rc != 0) return rc;
            if (::unlinkat(dir_fd, it.first.c_str(), AT_REMOVEDIR) != 0) {
                return -errno;
            }
        } else {
            if (::unlinkat(dir_fd, it.first.c_str(), 0) != 0 &&
                errno != ENOENT) {
                return -errno;
            }
        }
    }
    return 0;
}

bool is_valid_snapshot_name(const std::string &name) {
    if (name.empty() || name == "." || name == "..") return false;
    if (name.rfind(".tmp-", 0) == 0) return false;
    for (unsigned char ch : name) {
        if (ch == '/' || ch == '\\' || ch == '\0') return false;
    }
    return true;
}

int64_t timespec_to_ns(const struct timespec &ts) {
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL +
           static_cast<int64_t>(ts.tv_nsec);
}

plyfs::ViewEntryKind mode_to_view_kind(mode_t mode) {
    if (S_ISREG(mode)) return plyfs::ViewEntryKind::File;
    if (S_ISDIR(mode)) return plyfs::ViewEntryKind::Directory;
    if (S_ISLNK(mode)) return plyfs::ViewEntryKind::Symlink;
    return plyfs::ViewEntryKind::Other;
}

} // namespace

OverlayStore::~OverlayStore() {
    close();
}

bool OverlayStore::is_reserved_name(const std::string &name) {
    if (name == kOpaqueMarker) return true;
    if (name.size() > 3 && ends_with(name, kWhiteoutSuffix)) return true;
    if (is_copyup_temp_name(name)) return true;
    return false;
}

bool OverlayStore::open(std::shared_ptr<LowerSource> lower,
                        const std::string &upper_dir,
                        SymlinkPolicy symlink_policy,
                        std::string *err_out,
                        bool read_only) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    close();

    if (!lower) {
        if (err_out) *err_out = "lower source is null";
        return false;
    }
    if (upper_dir.empty()) {
        if (err_out) *err_out = "upper directory is empty";
        return false;
    }

    struct stat ust{};
    if (::lstat(upper_dir.c_str(), &ust) != 0) {
        if (err_out) {
            *err_out = std::string("lstat upper_dir failed: ") +
                       std::strerror(errno);
        }
        return false;
    }
    if (S_ISLNK(ust.st_mode) || !S_ISDIR(ust.st_mode)) {
        if (err_out) *err_out = "upper_dir must be a real directory";
        return false;
    }

    if (auto dir_lower = std::dynamic_pointer_cast<DirLowerSource>(lower)) {
        struct stat lst{};
        if (::lstat(dir_lower->root_path().c_str(), &lst) == 0 &&
            lst.st_dev == ust.st_dev && lst.st_ino == ust.st_ino) {
            if (err_out) *err_out = "upper_dir and lower_dir cannot be identical";
            return false;
        }
    }

    const int ufd = ::open(
        upper_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ufd < 0) {
        if (err_out) {
            *err_out = std::string("open upper_dir failed: ") +
                       std::strerror(errno);
        }
        return false;
    }

    lower->set_symlink_policy(symlink_policy);
    lower_ = std::move(lower);
    upper_fd_ = ufd;
    upper_dir_ = upper_dir;
    symlink_policy_ = symlink_policy;
    recovered_temp_cleaned_ = 0;
    if (!read_only) {
        recover_upper_dir_temps(upper_fd_);
    }
    return true;
}

void OverlayStore::close() noexcept {
    std::vector<std::pair<uint64_t, std::shared_ptr<OpenHandle>>> drained;
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        drained.swap(open_handles_);
    }
    drained.clear();
    if (upper_fd_ >= 0) {
        ::close(upper_fd_);
        upper_fd_ = -1;
    }
    upper_dir_.clear();
    lower_.reset();
}

int OverlayStore::recover_upper_dir_temps(int dir_fd) {
    ScopedFd dup_fd(::openat(dir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dup_fd.get() < 0) return -errno;
    const int raw = dup_fd.release();
    DIR *dp = ::fdopendir(raw);
    if (!dp) {
        ::close(raw);
        return -errno;
    }
    DirCloser dc{dp};

    while (true) {
        errno = 0;
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string name = de->d_name;
        if (name == "." || name == "..") continue;
        struct stat st{};
        if (::fstatat(dir_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            ScopedFd sub(::openat(
                dir_fd, name.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (sub.get() >= 0) {
                recover_upper_dir_temps(sub.get());
            }
        } else if (S_ISREG(st.st_mode) && is_copyup_temp_name(name)) {
            if (::unlinkat(dir_fd, name.c_str(), 0) == 0) {
                ++recovered_temp_cleaned_;
            }
        }
    }
    return 0;
}

int OverlayStore::parse_segments(const char *fuse_path,
                                 std::vector<std::string> *segs_out,
                                 bool reject_reserved) const {
    if (!fuse_path || fuse_path[0] != '/' || !segs_out) return -EINVAL;
    if (std::strchr(fuse_path, '\\') != nullptr) return -ENOENT;

    const plyfs::PathResult pr = plyfs::Path::parse(
        fuse_path, plyfs::PathFlavor::Filesystem,
        plyfs::CasePolicy::Sensitive, plyfs::HostPlatform::Posix);
    if (!pr.ok()) {
        return pr.error == plyfs::Error::PathEscapesRoot ? -EACCES : -EINVAL;
    }
    const plyfs::PathResult nr = pr.value.normalized();
    if (!nr.ok()) {
        return nr.error == plyfs::Error::PathEscapesRoot ? -EACCES : -EINVAL;
    }
    *segs_out = nr.value.segments();
    if (reject_reserved) {
        for (const auto &seg : *segs_out) {
            if (is_reserved_name(seg)) return -EACCES;
        }
    }
    return 0;
}

std::string OverlayStore::join_fuse_path(
    const std::vector<std::string> &segs) const {
    if (segs.empty()) return "/";
    std::string out;
    for (const auto &s : segs) {
        out.push_back('/');
        out += s;
    }
    return out;
}

int OverlayStore::lookup_locked(const std::vector<std::string> &segs,
                                LookupResult *out) const {
    if (!out || upper_fd_ < 0 || !lower_) return -EBADF;
    *out = LookupResult{};

    if (segs.empty()) {
        if (::fstat(upper_fd_, &out->st) != 0) return -errno;
        out->exists = true;
        out->in_upper = true;
        out->lower_blocked = file_exists_at(upper_fd_, kOpaqueMarker);
        out->in_lower = !out->lower_blocked;
        return 0;
    }

    ScopedFd cur(::openat(upper_fd_, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (cur.get() < 0) return -errno;

    bool lower_blocked = file_exists_at(upper_fd_, kOpaqueMarker);
    bool in_upper = false;
    struct stat ust{};

    for (std::size_t i = 0; i < segs.size(); ++i) {
        const std::string &seg = segs[i];
        const std::string wh = seg + kWhiteoutSuffix;
        if (file_exists_at(cur.get(), wh.c_str())) {
            out->whited_out = true;
            out->lower_blocked = true;
            return -ENOENT;
        }

        if (::fstatat(cur.get(), seg.c_str(), &ust, AT_SYMLINK_NOFOLLOW) == 0) {
            if (i + 1 == segs.size()) {
                in_upper = true;
                break;
            }
            if (!S_ISDIR(ust.st_mode)) {
                return -ENOTDIR;
            }
            ScopedFd next(::openat(
                cur.get(), seg.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (next.get() < 0) return -errno;
            cur.reset(next.release());
            if (file_exists_at(cur.get(), kOpaqueMarker)) {
                lower_blocked = true;
            }
        } else if (errno == ENOENT) {
            cur.reset(-1);
            break;
        } else {
            return -errno;
        }
    }

    const std::string fuse_path = join_fuse_path(segs);
    struct stat lst{};
    const bool has_lower =
        (!lower_blocked && lower_->stat_path(fuse_path.c_str(), &lst) == 0);

    out->lower_blocked = lower_blocked;
    out->in_lower = has_lower;

    if (in_upper) {
        out->exists = true;
        out->in_upper = true;
        out->st = ust;
        return 0;
    }

    if (has_lower) {
        out->exists = true;
        out->in_upper = false;
        out->st = lst;
        if (S_ISREG(out->st.st_mode)) {
            out->st.st_mode |= 0200;
        } else if (S_ISDIR(out->st.st_mode)) {
            out->st.st_mode |= 0700;
        }
        return 0;
    }

    return -ENOENT;
}

int OverlayStore::stat_path(const char *fuse_path, struct stat *st_out) const {
    if (!st_out) return -EINVAL;
    std::shared_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    *st_out = res.st;
    return 0;
}

int OverlayStore::list_dir_locked(
    const std::vector<std::string> &segs,
    std::vector<plyfs::ViewEntry> *entries_out) const {
    entries_out->clear();
    LookupResult dir_res;
    const int lr = lookup_locked(segs, &dir_res);
    if (lr != 0) return lr;
    if (!S_ISDIR(dir_res.st.st_mode)) return -ENOTDIR;

    std::vector<plyfs::ViewLayerSnapshot> layers;

    // 无论 lower 是否被祖先/自身 .wh..opq 阻断，均须沿 upper_fd_ 打开 upper 目录枚举
    ScopedFd upper_dir_fd;
    bool opaque_dir = dir_res.lower_blocked;
    {
        ScopedFd cur(::openat(upper_fd_, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (cur.get() < 0) return -errno;
        if (file_exists_at(cur.get(), kOpaqueMarker)) opaque_dir = true;
        for (const auto &seg : segs) {
            if (file_exists_at(cur.get(), (seg + kWhiteoutSuffix).c_str())) {
                return -ENOENT;
            }
            struct stat st{};
            if (::fstatat(cur.get(), seg.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
                cur.reset(-1);
                break;
            }
            if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
            ScopedFd next(::openat(
                cur.get(), seg.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (next.get() < 0) return -errno;
            cur.reset(next.release());
            if (file_exists_at(cur.get(), kOpaqueMarker)) opaque_dir = true;
        }
        upper_dir_fd.reset(cur.release());
    }

    if (!opaque_dir && dir_res.in_lower) {
        const std::string fuse_path = join_fuse_path(segs);
        std::vector<plyfs::ViewEntry> lower_ents;
        const int lrc = lower_->list_dir(fuse_path.c_str(), &lower_ents);
        if (lrc == 0) {
            plyfs::ViewLayerSnapshot low_snap;
            low_snap.layer_name = "lower";
            low_snap.entries = std::move(lower_ents);
            layers.push_back(std::move(low_snap));
        }
    }

    if (upper_dir_fd.get() >= 0) {
        plyfs::ViewLayerSnapshot up_snap;
        up_snap.layer_name = "upper";
        up_snap.opaque = file_exists_at(upper_dir_fd.get(), kOpaqueMarker);

        ScopedFd dup_fd(::openat(
            upper_dir_fd.get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (dup_fd.get() < 0) return -errno;
        const int raw = dup_fd.release();
        DIR *dp = ::fdopendir(raw);
        if (!dp) {
            ::close(raw);
            return -errno;
        }
        DirCloser dc{dp};

        while (true) {
            errno = 0;
            struct dirent *de = ::readdir(dp);
            if (!de) {
                if (errno != 0) return -errno;
                break;
            }
            const std::string name = de->d_name;
            if (name == "." || name == ".." || name == kOpaqueMarker) {
                continue;
            }
            if (is_copyup_temp_name(name) ||
                name.find('\\') != std::string::npos) {
                continue;
            }
            if (name.size() > 3 && ends_with(name, kWhiteoutSuffix)) {
                up_snap.whiteouts.push_back(
                    name.substr(0, name.size() - 3));
                continue;
            }

            struct stat st{};
            if (::fstatat(upper_dir_fd.get(), name.c_str(), &st,
                          AT_SYMLINK_NOFOLLOW) != 0) {
                continue;
            }

            plyfs::ViewEntry ve;
            ve.name = name;
            ve.kind = mode_to_view_kind(st.st_mode);
            ve.size = S_ISREG(st.st_mode) ? static_cast<uint64_t>(st.st_size) : 0;
            ve.mtime_ns = timespec_to_ns(st.st_mtim);
            ve.has_data = (ve.kind == plyfs::ViewEntryKind::File);
            up_snap.entries.push_back(std::move(ve));
        }

        layers.push_back(std::move(up_snap));
    }

    if (layers.empty()) {
        return 0;
    }

    plyfs::OverlayMergeOptions opts;
    opts.case_policy = plyfs::CasePolicy::Sensitive;
    opts.host_platform = plyfs::HostPlatform::Posix;
    opts.filter_other_kinds = true;
    opts.enable_candidate_whiteout_opaque = true;

    plyfs::MergeDirectoryResult merged;
    if (plyfs::merge_directory_layers(layers, opts, &merged) !=
        plyfs::Error::Ok) {
        return -EIO;
    }
    *entries_out = std::move(merged.entries);
    return 0;
}

int OverlayStore::list_dir(
    const char *fuse_path, std::vector<plyfs::ViewEntry> *entries_out) const {
    if (!entries_out) return -EINVAL;
    std::shared_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    return list_dir_locked(segs, entries_out);
}

int OverlayStore::read_symlink_locked(const std::vector<std::string> &segs,
                                      std::string *target_out) const {
    target_out->clear();
    if (segs.empty()) return -EINVAL;

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (!S_ISLNK(res.st.st_mode)) return -EINVAL;

    std::string raw_target;
    if (res.in_upper) {
        ScopedFd cur(::openat(upper_fd_, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (cur.get() < 0) return -errno;
        for (std::size_t i = 0; i + 1 < segs.size(); ++i) {
            ScopedFd next(::openat(
                cur.get(), segs[i].c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (next.get() < 0) return -errno;
            cur.reset(next.release());
        }
        char buf[4096];
        const ssize_t n = ::readlinkat(cur.get(), segs.back().c_str(), buf,
                                       sizeof(buf) - 1);
        if (n < 0) return -errno;
        raw_target.assign(buf, static_cast<std::size_t>(n));
    } else {
        const std::string fp = join_fuse_path(segs);
        return lower_->read_symlink(fp.c_str(), target_out);
    }

    if (symlink_policy_ == SymlinkPolicy::RejectEscape) {
        if (raw_target.empty() || raw_target[0] == '/' ||
            raw_target.find('\\') != std::string::npos) {
            return -EACCES;
        }
        std::string combined;
        for (std::size_t i = 0; i + 1 < segs.size(); ++i) {
            if (!combined.empty()) combined.push_back('/');
            combined += segs[i];
        }
        if (!combined.empty()) combined.push_back('/');
        combined += raw_target;

        const plyfs::PathResult pr = plyfs::Path::parse(
            combined, plyfs::PathFlavor::Filesystem,
            plyfs::CasePolicy::Sensitive, plyfs::HostPlatform::Posix);
        if (!pr.ok()) return -EACCES;
        const plyfs::PathResult nr = pr.value.normalized();
        if (!nr.ok()) return -EACCES;
    }

    *target_out = std::move(raw_target);
    return 0;
}

int OverlayStore::read_symlink(const char *fuse_path,
                               std::string *target_out) const {
    if (!target_out) return -EINVAL;
    std::shared_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    return read_symlink_locked(segs, target_out);
}

int OverlayStore::open_upper_dir_locked(const std::vector<std::string> &dir_segs,
                                        bool create_missing,
                                        int *dir_fd_out) {
    if (upper_fd_ < 0 || !dir_fd_out) return -EBADF;
    ScopedFd cur(::openat(upper_fd_, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (cur.get() < 0) return -errno;

    for (std::size_t i = 0; i < dir_segs.size(); ++i) {
        const std::string &seg = dir_segs[i];
        if (file_exists_at(cur.get(), (seg + kWhiteoutSuffix).c_str())) {
            return -ENOENT;
        }
        struct stat ust{};
        if (::fstatat(cur.get(), seg.c_str(), &ust, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno != ENOENT || !create_missing) return -errno;

            const std::vector<std::string> prefix(
                dir_segs.begin(), dir_segs.begin() + static_cast<std::ptrdiff_t>(i + 1));
            const std::string fp = join_fuse_path(prefix);
            struct stat lst{};
            if (lower_->stat_path(fp.c_str(), &lst) != 0 ||
                !S_ISDIR(lst.st_mode)) {
                return -ENOENT;
            }
            const mode_t dmode = (lst.st_mode & 0777) | 0700;
            if (::mkdirat(cur.get(), seg.c_str(), dmode) != 0 &&
                errno != EEXIST) {
                return -errno;
            }
        } else if (!S_ISDIR(ust.st_mode)) {
            return -ENOTDIR;
        }

        ScopedFd next(::openat(
            cur.get(), seg.c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (next.get() < 0) return -errno;
        cur.reset(next.release());
    }

    *dir_fd_out = cur.release();
    return 0;
}

int OverlayStore::copy_up_locked(const std::vector<std::string> &segs) {
    if (segs.empty()) return 0;

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (res.in_upper) return 0;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    int pfd_raw = -1;
    const int pr = open_upper_dir_locked(parent_segs, true, &pfd_raw);
    if (pr != 0) return pr;
    ScopedFd parent_fd(pfd_raw);

    const std::string &leaf = segs.back();
    if (file_exists_at(parent_fd.get(), leaf.c_str())) {
        return 0;
    }

    const std::string fp = join_fuse_path(segs);
    struct stat lst{};
    const int lstat_rc = lower_->stat_path(fp.c_str(), &lst);
    if (lstat_rc != 0) return lstat_rc;

    if (S_ISDIR(lst.st_mode)) {
        const mode_t dmode = (lst.st_mode & 0777) | 0700;
        if (::mkdirat(parent_fd.get(), leaf.c_str(), dmode) != 0 &&
            errno != EEXIST) {
            return -errno;
        }
        return 0;
    }

    if (S_ISLNK(lst.st_mode)) {
        std::string target;
        const int rrc = lower_->read_symlink(fp.c_str(), &target);
        if (rrc != 0) return rrc;
        if (::symlinkat(target.c_str(), parent_fd.get(), leaf.c_str()) != 0) {
            return -errno;
        }
        return 0;
    }

    if (!S_ISREG(lst.st_mode)) return -EIO;

    uint64_t lh = 0;
    uint64_t lsize = 0;
    const int orc = lower_->open_readonly_file(fp.c_str(), &lh, &lsize);
    if (orc != 0) return orc;

    const uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
    const std::string tmp_name = leaf + kCopyupTempToken + std::to_string(seq);
    const int tmp_fd = ::openat(
        parent_fd.get(), tmp_name.c_str(),
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tmp_fd < 0) {
        const int saved = errno;
        lower_->close_handle(lh);
        return -saved;
    }

    std::vector<uint8_t> buf(65536);
    uint64_t off = 0;
    int copy_err = 0;
    while (off < lsize) {
        const size_t chunk = static_cast<size_t>(
            (std::min)(static_cast<uint64_t>(buf.size()), lsize - off));
        const ssize_t got = lower_->pread_handle(lh, buf.data(), chunk, off);
        if (got < 0) {
            copy_err = static_cast<int>(got);
            break;
        }
        if (got == 0) break;
        int werr = 0;
        if (!write_exact_fd(tmp_fd, buf.data(), static_cast<size_t>(got),
                            &werr)) {
            copy_err = -(werr ? werr : EIO);
            break;
        }
        off += static_cast<uint64_t>(got);
    }
    lower_->close_handle(lh);

    if (copy_err == 0) {
        const mode_t fmode = (lst.st_mode & 0777) | 0600;
        ::fchmod(tmp_fd, fmode);
        struct timespec ts[2]{lst.st_atim, lst.st_mtim};
        ::futimens(tmp_fd, ts);
        if (::fsync(tmp_fd) != 0) {
            copy_err = -errno;
        }
    }
    ::close(tmp_fd);

    if (copy_err != 0) {
        ::unlinkat(parent_fd.get(), tmp_name.c_str(), 0);
        return copy_err;
    }

    if (::renameat(parent_fd.get(), tmp_name.c_str(),
                   parent_fd.get(), leaf.c_str()) != 0) {
        const int saved = errno;
        ::unlinkat(parent_fd.get(), tmp_name.c_str(), 0);
        return -saved;
    }
    return 0;
}

int OverlayStore::open_file(const char *fuse_path,
                            int flags,
                            uint64_t *handle_out,
                            bool *is_upper_out) {
    if (!handle_out) return -EINVAL;
    const int acc = flags & O_ACCMODE;
    const bool wants_write =
        (acc != O_RDONLY) ||
        ((flags & (O_WRONLY | O_RDWR | O_TRUNC | O_APPEND)) != 0);

    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (segs.empty()) return -EISDIR;

    if (!wants_write) {
        std::shared_lock<std::shared_mutex> lk(mu_);
        LookupResult res;
        const int lr = lookup_locked(segs, &res);
        if (lr != 0) return lr;
        if (S_ISDIR(res.st.st_mode)) return -EISDIR;
        if (S_ISLNK(res.st.st_mode)) return -ELOOP;

        auto oh = std::make_shared<OpenHandle>();
        oh->fuse_path = join_fuse_path(segs);
        if (res.in_upper) {
            const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
            int pfd = -1;
            const int or_rc =
                const_cast<OverlayStore *>(this)->open_upper_dir_locked(
                    parent_segs, false, &pfd);
            if (or_rc != 0) return or_rc;
            ScopedFd pguard(pfd);
            const int ufd = ::openat(
                pguard.get(), segs.back().c_str(),
                O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (ufd < 0) return -errno;
            oh->is_upper = true;
            oh->upper_fd = ufd;
        } else {
            uint64_t lh = 0;
            const int orc = lower_->open_readonly_file(oh->fuse_path.c_str(), &lh);
            if (orc != 0) return orc;
            oh->is_upper = false;
            oh->lower_handle = lh;
            oh->lower = lower_;
        }

        const bool is_up = oh->is_upper;
        const uint64_t hid = next_handle_.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> hlk(handles_mu_);
            open_handles_.emplace_back(hid, std::move(oh));
        }
        *handle_out = hid;
        if (is_upper_out) *is_upper_out = is_up;
        return 0;
    }

    std::string fp = join_fuse_path(segs);
    if (lower_ && lower_->is_protected_path(fp.c_str())) return -EROFS;

    // 写打开：必须独占锁触发 copy-up
    std::unique_lock<std::shared_mutex> lk(mu_);
    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (S_ISDIR(res.st.st_mode)) return -EISDIR;
    if (S_ISLNK(res.st.st_mode)) return -ELOOP;

    const int crc = copy_up_locked(segs);
    if (crc != 0) return crc;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, false, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    // 剥离 O_APPEND：Linux 上带 O_APPEND 的 fd 调 pwrite 会忽略 offset 强行追加到 EOF，
    // FUSE 层已根据需要换算追加偏移。
    int open_flags = (flags & (O_ACCMODE | O_TRUNC)) |
                     O_NOFOLLOW | O_CLOEXEC;
    const int ufd =
        ::openat(pguard.get(), segs.back().c_str(), open_flags);
    if (ufd < 0) return -errno;

    auto oh = std::make_shared<OpenHandle>();
    oh->is_upper = true;
    oh->upper_fd = ufd;
    oh->fuse_path = join_fuse_path(segs);

    const uint64_t hid = next_handle_.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        open_handles_.emplace_back(hid, std::move(oh));
    }
    *handle_out = hid;
    if (is_upper_out) *is_upper_out = true;
    return 0;
}

int OverlayStore::create_file(const char *fuse_path,
                                mode_t mode,
                                int flags,
                                uint64_t *handle_out) {
    if (!handle_out) return -EINVAL;
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (segs.empty()) return -EISDIR;
    if (lower_ && lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    LookupResult parent_res;
    const int plr = lookup_locked(parent_segs, &parent_res);
    if (plr != 0) return plr;
    if (!S_ISDIR(parent_res.st.st_mode)) return -ENOTDIR;

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    mode_t create_mode = mode & 0777;
    if (lr == 0) {
        if ((flags & O_EXCL) != 0) return -EEXIST;
        if (S_ISDIR(res.st.st_mode)) return -EISDIR;
        if (S_ISLNK(res.st.st_mode)) return -ELOOP;
        if (!res.in_upper) {
            if ((flags & O_TRUNC) == 0) {
                const int crc = copy_up_locked(segs);
                if (crc != 0) return crc;
            } else {
                create_mode = res.st.st_mode & 0777;
            }
        }
    }

    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, true, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    const std::string &leaf = segs.back();
    const std::string wh = leaf + kWhiteoutSuffix;
    ::unlinkat(pguard.get(), wh.c_str(), 0);

    int oflags = O_CREAT | ((flags & O_ACCMODE) == O_RDONLY ? O_WRONLY : (flags & O_ACCMODE));
    if (flags & O_TRUNC) oflags |= O_TRUNC;
    if (flags & O_EXCL) oflags |= O_EXCL;
    oflags |= O_NOFOLLOW | O_CLOEXEC;

    const int ufd =
        ::openat(pguard.get(), leaf.c_str(), oflags, create_mode);
    if (ufd < 0) return -errno;

    auto oh = std::make_shared<OpenHandle>();
    oh->is_upper = true;
    oh->upper_fd = ufd;
    oh->fuse_path = join_fuse_path(segs);

    const uint64_t hid = next_handle_.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        open_handles_.emplace_back(hid, std::move(oh));
    }
    *handle_out = hid;
    return 0;
}

ssize_t OverlayStore::pread_handle(uint64_t handle,
                                   void *buf,
                                   size_t size,
                                   uint64_t offset) const {
    std::shared_ptr<OpenHandle> oh;
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        for (const auto &kv : open_handles_) {
            if (kv.first == handle) {
                oh = kv.second;
                break;
            }
        }
    }
    if (!oh) return -EBADF;
    if (!oh->is_upper) {
        return oh->lower ? oh->lower->pread_handle(oh->lower_handle, buf, size, offset)
                         : -EBADF;
    }
    if (size == 0) return 0;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const ssize_t n = ::pread(
            oh->upper_fd, dst + done, size - done,
            static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) break;
        done += static_cast<size_t>(n);
    }
    return static_cast<ssize_t>(done);
}

ssize_t OverlayStore::pwrite_handle(uint64_t handle,
                                    const void *buf,
                                    size_t size,
                                    uint64_t offset) {
    std::shared_ptr<OpenHandle> oh;
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        for (const auto &kv : open_handles_) {
            if (kv.first == handle) {
                oh = kv.second;
                break;
            }
        }
    }
    if (!oh || !oh->is_upper || oh->upper_fd < 0) return -EROFS;
    if (size == 0) return 0;

    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const ssize_t n = ::pwrite(
            oh->upper_fd, src + done, size - done,
            static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        done += static_cast<size_t>(n);
    }
    return static_cast<ssize_t>(done);
}

int OverlayStore::flush_handle(uint64_t handle) {
    std::shared_ptr<OpenHandle> oh;
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        for (const auto &kv : open_handles_) {
            if (kv.first == handle) {
                oh = kv.second;
                break;
            }
        }
    }
    if (!oh) return -EBADF;
    if (oh->is_upper && oh->upper_fd >= 0) {
        if (::fsync(oh->upper_fd) != 0 && errno != EINVAL) return -errno;
    }
    return 0;
}

int OverlayStore::release_handle(uint64_t handle) {
    std::shared_ptr<OpenHandle> oh;
    {
        std::lock_guard<std::mutex> hlk(handles_mu_);
        for (std::size_t i = 0; i < open_handles_.size(); ++i) {
            if (open_handles_[i].first == handle) {
                oh = std::move(open_handles_[i].second);
                open_handles_.erase(
                    open_handles_.begin() + static_cast<std::ptrdiff_t>(i));
                break;
            }
        }
    }
    if (!oh) return -EBADF;
    return 0;
}

int OverlayStore::truncate_path(const char *fuse_path, off_t size) {
    if (size < 0) return -EINVAL;
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (segs.empty()) return -EISDIR;
    if (lower_ && lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (S_ISDIR(res.st.st_mode)) return -EISDIR;

    const int crc = copy_up_locked(segs);
    if (crc != 0) return crc;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, false, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    const int ufd = ::openat(
        pguard.get(), segs.back().c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (ufd < 0) return -errno;
    const int trc = ::ftruncate(ufd, size);
    const int saved = errno;
    ::close(ufd);
    return trc == 0 ? 0 : -saved;
}

int OverlayStore::chmod_path(const char *fuse_path, mode_t mode) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (!segs.empty() && lower_ &&
        lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;

    if (segs.empty()) {
        return ::fchmod(upper_fd_, mode & 07777) == 0 ? 0 : -errno;
    }

    const int crc = copy_up_locked(segs);
    if (crc != 0) return crc;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, false, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    return ::fchmodat(pguard.get(), segs.back().c_str(), mode & 07777,
                      AT_SYMLINK_NOFOLLOW) == 0
               ? 0
               : -errno;
}

int OverlayStore::utimens_path(const char *fuse_path,
                               const struct timespec tv[2]) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (!segs.empty() && lower_ &&
        lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;

    if (segs.empty()) {
        return ::futimens(upper_fd_, tv) == 0 ? 0 : -errno;
    }

    const int crc = copy_up_locked(segs);
    if (crc != 0) return crc;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, false, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    return ::utimensat(pguard.get(), segs.back().c_str(), tv,
                       AT_SYMLINK_NOFOLLOW) == 0
               ? 0
               : -errno;
}

int OverlayStore::mkdir_path(const char *fuse_path, mode_t mode) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (segs.empty()) return -EEXIST;
    if (lower_ && lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    if (lookup_locked(segs, &res) == 0) return -EEXIST;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    LookupResult parent_res;
    const int plr = lookup_locked(parent_segs, &parent_res);
    if (plr != 0) return plr;
    if (!S_ISDIR(parent_res.st.st_mode)) return -ENOTDIR;

    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, true, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    const std::string &leaf = segs.back();
    const std::string wh = leaf + kWhiteoutSuffix;
    const bool had_wh = file_exists_at(pguard.get(), wh.c_str());

    struct stat lst{};
    const std::string fp = join_fuse_path(segs);
    const bool in_lower =
        (!parent_res.lower_blocked && lower_->stat_path(fp.c_str(), &lst) == 0);
    const bool need_opaque = (had_wh || in_lower);

    const mode_t target_mode = mode & 0777;
    if (::mkdirat(pguard.get(), leaf.c_str(), target_mode | 0700) != 0) {
        return -errno;
    }

    if (need_opaque) {
        ScopedFd new_dir(::openat(
            pguard.get(), leaf.c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (new_dir.get() >= 0) {
            create_empty_marker_at(new_dir.get(), kOpaqueMarker);
        }
    }
    if ((target_mode & 0700) != 0700) {
        ::fchmodat(pguard.get(), leaf.c_str(), target_mode, 0);
    }
    if (had_wh) {
        ::unlinkat(pguard.get(), wh.c_str(), 0);
    }
    return 0;
}

int OverlayStore::unlink_path(const char *fuse_path) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (segs.empty()) return -EISDIR;
    if (lower_ && lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (S_ISDIR(res.st.st_mode)) return -EISDIR;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, true, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    const std::string &leaf = segs.back();
    if (res.in_upper) {
        if (::unlinkat(pguard.get(), leaf.c_str(), 0) != 0) {
            return -errno;
        }
    }
    if (res.in_lower) {
        const std::string wh = leaf + kWhiteoutSuffix;
        const int wrc = create_empty_marker_at(pguard.get(), wh.c_str());
        if (wrc != 0) return wrc;
    }
    return 0;
}

int OverlayStore::remove_upper_dir_contents_locked(int dir_fd,
                                                   bool only_markers) {
    ScopedFd dup_fd(::openat(dir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dup_fd.get() < 0) return -errno;
    const int raw = dup_fd.release();
    DIR *dp = ::fdopendir(raw);
    if (!dp) {
        ::close(raw);
        return -errno;
    }
    DirCloser dc{dp};

    std::vector<std::string> names;
    while (true) {
        errno = 0;
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string name = de->d_name;
        if (name == "." || name == "..") continue;
        if (only_markers && name != kOpaqueMarker &&
            !(name.size() > 3 && ends_with(name, kWhiteoutSuffix)) &&
            !is_copyup_temp_name(name)) {
            return -ENOTEMPTY;
        }
        names.push_back(name);
    }

    for (const auto &n : names) {
        struct stat st{};
        if (::fstatat(dir_fd, n.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            ScopedFd sub(::openat(
                dir_fd, n.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (sub.get() < 0) return -errno;
            const int rc = remove_upper_dir_contents_locked(sub.get(), only_markers);
            if (rc != 0) return rc;
            if (::unlinkat(dir_fd, n.c_str(), AT_REMOVEDIR) != 0) {
                return -errno;
            }
        } else {
            if (::unlinkat(dir_fd, n.c_str(), 0) != 0) return -errno;
        }
    }
    return 0;
}

int OverlayStore::rmdir_path(const char *fuse_path) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;
    if (segs.empty()) return -EBUSY;
    if (lower_ && lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (!S_ISDIR(res.st.st_mode)) return -ENOTDIR;

    std::vector<plyfs::ViewEntry> entries;
    const int lrc = list_dir_locked(segs, &entries);
    if (lrc != 0) return lrc;
    if (!entries.empty()) return -ENOTEMPTY;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, true, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    const std::string &leaf = segs.back();
    if (res.in_upper) {
        ScopedFd target_dir(::openat(
            pguard.get(), leaf.c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (target_dir.get() < 0) return -errno;
        const int rmc = remove_upper_dir_contents_locked(target_dir.get(), true);
        if (rmc != 0) return rmc;
        if (::unlinkat(pguard.get(), leaf.c_str(), AT_REMOVEDIR) != 0) {
            return -errno;
        }
    }

    if (res.in_lower) {
        const std::string wh = leaf + kWhiteoutSuffix;
        const int wrc = create_empty_marker_at(pguard.get(), wh.c_str());
        if (wrc != 0) return wrc;
    }
    return 0;
}

int OverlayStore::symlink_path(const char *target, const char *linkpath) {
    if (!target || target[0] == '\0') return -EINVAL;
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(linkpath, &segs);
    if (pr != 0) return pr;
    if (segs.empty()) return -EEXIST;
    if (lower_ && lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    if (lookup_locked(segs, &res) == 0) return -EEXIST;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    LookupResult parent_res;
    const int plr = lookup_locked(parent_segs, &parent_res);
    if (plr != 0) return plr;
    if (!S_ISDIR(parent_res.st.st_mode)) return -ENOTDIR;

    int pfd = -1;
    const int pr_dir = open_upper_dir_locked(parent_segs, true, &pfd);
    if (pr_dir != 0) return pr_dir;
    ScopedFd pguard(pfd);

    const std::string &leaf = segs.back();
    ::unlinkat(pguard.get(), (leaf + kWhiteoutSuffix).c_str(), 0);
    if (::symlinkat(target, pguard.get(), leaf.c_str()) != 0) {
        return -errno;
    }
    return 0;
}

int OverlayStore::materialize_subtree_locked(
    const std::vector<std::string> &segs) {
    const int crc = copy_up_locked(segs);
    if (crc != 0) return crc;

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (!S_ISDIR(res.st.st_mode)) return 0;

    std::vector<plyfs::ViewEntry> entries;
    const int lrc = list_dir_locked(segs, &entries);
    if (lrc != 0) return lrc;

    for (const auto &e : entries) {
        std::vector<std::string> child_segs = segs;
        child_segs.push_back(e.name);
        if (e.kind == plyfs::ViewEntryKind::Directory) {
            const int mrc = materialize_subtree_locked(child_segs);
            if (mrc != 0) return mrc;
        } else {
            const int fcrc = copy_up_locked(child_segs);
            if (fcrc != 0) return fcrc;
        }
    }
    return 0;
}

int OverlayStore::rename_path(const char *from_path,
                              const char *to_path,
                              unsigned int flags) {
    if ((flags & RENAME_EXCHANGE) != 0) return -ENOTSUP;
    std::unique_lock<std::shared_mutex> lk(mu_);

    std::vector<std::string> from_segs, to_segs;
    const int fp = parse_segments(from_path, &from_segs);
    if (fp != 0) return fp;
    const int tp = parse_segments(to_path, &to_segs);
    if (tp != 0) return tp;
    if (from_segs.empty() || to_segs.empty()) return -EBUSY;
    if (lower_ &&
        (lower_->is_protected_path(join_fuse_path(from_segs).c_str()) ||
         lower_->is_protected_path(join_fuse_path(to_segs).c_str()))) {
        return -EROFS;
    }

    LookupResult from_res;
    const int flr = lookup_locked(from_segs, &from_res);
    if (flr != 0) return flr;

    if (from_segs == to_segs) return 0;

    // 禁止把目录重命名到自身子目录下
    if (to_segs.size() > from_segs.size() &&
        std::equal(from_segs.begin(), from_segs.end(), to_segs.begin())) {
        return -EINVAL;
    }

    LookupResult to_res;
    const bool to_exists = (lookup_locked(to_segs, &to_res) == 0);
    if (to_exists) {
        if ((flags & RENAME_NOREPLACE) != 0) return -EEXIST;
        if (S_ISDIR(from_res.st.st_mode) && !S_ISDIR(to_res.st.st_mode)) {
            return -ENOTDIR;
        }
        if (!S_ISDIR(from_res.st.st_mode) && S_ISDIR(to_res.st.st_mode)) {
            return -EISDIR;
        }
        if (S_ISDIR(to_res.st.st_mode)) {
            std::vector<plyfs::ViewEntry> to_ents;
            const int lrc = list_dir_locked(to_segs, &to_ents);
            if (lrc != 0) return lrc;
            if (!to_ents.empty()) return -ENOTEMPTY;
        }
    }

    const std::vector<std::string> from_parent_segs(
        from_segs.begin(), from_segs.end() - 1);
    const std::vector<std::string> to_parent_segs(
        to_segs.begin(), to_segs.end() - 1);
    LookupResult to_parent_res;
    const int tplr = lookup_locked(to_parent_segs, &to_parent_res);
    if (tplr != 0) return tplr;
    if (!S_ISDIR(to_parent_res.st.st_mode)) return -ENOTDIR;

    const bool from_is_dir = S_ISDIR(from_res.st.st_mode);
    const int mat_rc = from_is_dir ? materialize_subtree_locked(from_segs)
                                   : copy_up_locked(from_segs);
    if (mat_rc != 0) return mat_rc;

    int fpfd = -1, tpfd = -1;
    const int fpr = open_upper_dir_locked(from_parent_segs, false, &fpfd);
    if (fpr != 0) return fpr;
    ScopedFd from_parent(fpfd);

    const int tpr = open_upper_dir_locked(to_parent_segs, true, &tpfd);
    if (tpr != 0) return tpr;
    ScopedFd to_parent(tpfd);

    std::string stashed_old_to;
    if (to_exists && S_ISDIR(to_res.st.st_mode) && to_res.in_upper) {
        const uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
        stashed_old_to = to_segs.back() + kCopyupTempToken + std::to_string(seq);
        if (::renameat(to_parent.get(), to_segs.back().c_str(),
                       to_parent.get(), stashed_old_to.c_str()) != 0) {
            return -errno;
        }
    }

    if (::renameat(from_parent.get(), from_segs.back().c_str(),
                   to_parent.get(), to_segs.back().c_str()) != 0) {
        const int saved = errno;
        if (!stashed_old_to.empty()) {
            ::renameat(to_parent.get(), stashed_old_to.c_str(),
                       to_parent.get(), to_segs.back().c_str());
        }
        return -saved;
    }

    if (!stashed_old_to.empty()) {
        ScopedFd old_to_dir(::openat(
            to_parent.get(), stashed_old_to.c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (old_to_dir.get() >= 0) {
            remove_upper_dir_contents_locked(old_to_dir.get(), true);
        }
        ::unlinkat(to_parent.get(), stashed_old_to.c_str(), AT_REMOVEDIR);
    }

    ::unlinkat(to_parent.get(), (to_segs.back() + kWhiteoutSuffix).c_str(), 0);
    if (from_is_dir) {
        ScopedFd moved_dir(::openat(
            to_parent.get(), to_segs.back().c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (moved_dir.get() >= 0) {
            create_empty_marker_at(moved_dir.get(), kOpaqueMarker);
        }
    }

    if (from_res.in_lower) {
        const std::string wh = from_segs.back() + kWhiteoutSuffix;
        create_empty_marker_at(from_parent.get(), wh.c_str());
    }
    return 0;
}

int OverlayStore::access_path(const char *fuse_path, int mask) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> segs;
    const int pr = parse_segments(fuse_path, &segs);
    if (pr != 0) return pr;

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if ((mask & W_OK) != 0 && lower_ &&
        lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }
    if ((mask & X_OK) != 0 && (res.st.st_mode & 0111) == 0) {
        return -EACCES;
    }
    return 0;
}

int OverlayStore::stat_fs(struct statvfs *st_out) const {
    if (!st_out || upper_fd_ < 0) return -EBADF;
    if (::fstatvfs(upper_fd_, st_out) != 0) return -errno;
    st_out->f_flag &= ~static_cast<unsigned long>(ST_RDONLY);
    return 0;
}

// ---- Snapshot / Rollback ----

int OverlayStore::create_snapshot(const std::string &snapshots_dir,
                                  const std::string &name) {
    if (snapshots_dir.empty() || !is_valid_snapshot_name(name)) {
        return -EINVAL;
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (upper_fd_ < 0) return -EBADF;

    if (::mkdir(snapshots_dir.c_str(), 0755) != 0 && errno != EEXIST) {
        return -errno;
    }

    const std::string final_dir = snapshots_dir + "/" + name;
    struct stat exist_st{};
    if (::lstat(final_dir.c_str(), &exist_st) == 0) {
        return -EEXIST;
    }

    const std::string tmp_dir =
        snapshots_dir + "/.tmp-" + name + "-" + std::to_string(::getpid());
    if (::mkdir(tmp_dir.c_str(), 0755) != 0) {
        return -errno;
    }

    const std::string tmp_upper = tmp_dir + "/upper";
    if (::mkdir(tmp_upper.c_str(), 0755) != 0) {
        const int saved = errno;
        ::rmdir(tmp_dir.c_str());
        return -saved;
    }

    ScopedFd dst_upper_fd(::open(
        tmp_upper.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (dst_upper_fd.get() < 0) {
        const int saved = errno;
        ::rmdir(tmp_upper.c_str());
        ::rmdir(tmp_dir.c_str());
        return -saved;
    }

    const int crc = copy_dir_tree_fd(upper_fd_, dst_upper_fd.get());
    dst_upper_fd.reset(-1);
    if (crc != 0) {
        ScopedFd tfd(::open(tmp_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (tfd.get() >= 0) clear_dir_tree_fd(tfd.get());
        ::rmdir(tmp_dir.c_str());
        return crc;
    }

    const std::string meta_path = tmp_dir + "/snapshot.meta";
    const int mfd = ::open(
        meta_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
        0644);
    if (mfd < 0) {
        const int saved = errno;
        ScopedFd tfd(::open(tmp_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (tfd.get() >= 0) clear_dir_tree_fd(tfd.get());
        ::rmdir(tmp_dir.c_str());
        return -saved;
    }
    const std::string meta_body =
        "version=1\nname=" + name + "\ncreated_sec=" +
        std::to_string(static_cast<long long>(::time(nullptr))) + "\n";
    int werr = 0;
    const bool wok =
        write_exact_fd(mfd, meta_body.data(), meta_body.size(), &werr);
    ::fsync(mfd);
    ::close(mfd);
    if (!wok) {
        ScopedFd tfd(::open(tmp_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (tfd.get() >= 0) clear_dir_tree_fd(tfd.get());
        ::rmdir(tmp_dir.c_str());
        return -(werr ? werr : EIO);
    }

    if (::rename(tmp_dir.c_str(), final_dir.c_str()) != 0) {
        const int saved = errno;
        ScopedFd tfd(::open(tmp_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (tfd.get() >= 0) clear_dir_tree_fd(tfd.get());
        ::rmdir(tmp_dir.c_str());
        return -saved;
    }
    return 0;
}

int OverlayStore::list_snapshots(const std::string &snapshots_dir,
                                 std::vector<std::string> *names_out) const {
    if (!names_out || snapshots_dir.empty()) return -EINVAL;
    names_out->clear();

    DIR *dp = ::opendir(snapshots_dir.c_str());
    if (!dp) {
        return errno == ENOENT ? 0 : -errno;
    }
    DirCloser dc{dp};

    while (true) {
        errno = 0;
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string name = de->d_name;
        if (name.empty() || name[0] == '.') continue;
        const std::string snap_dir = snapshots_dir + "/" + name;
        struct stat mst{}, ust{};
        if (::lstat((snap_dir + "/snapshot.meta").c_str(), &mst) == 0 &&
            S_ISREG(mst.st_mode) &&
            ::lstat((snap_dir + "/upper").c_str(), &ust) == 0 &&
            S_ISDIR(ust.st_mode)) {
            names_out->push_back(name);
        }
    }
    std::sort(names_out->begin(), names_out->end());
    return 0;
}

int OverlayStore::rollback_snapshot(const std::string &snapshots_dir,
                                    const std::string &name) {
    if (snapshots_dir.empty() || !is_valid_snapshot_name(name)) {
        return -EINVAL;
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (upper_fd_ < 0) return -EBADF;

    const std::string snap_dir = snapshots_dir + "/" + name;
    const std::string meta_path = snap_dir + "/snapshot.meta";
    const std::string snap_upper = snap_dir + "/upper";

    struct stat mst{}, ust{};
    if (::lstat(meta_path.c_str(), &mst) != 0 || !S_ISREG(mst.st_mode) ||
        ::lstat(snap_upper.c_str(), &ust) != 0 || !S_ISDIR(ust.st_mode)) {
        return -ENOENT;
    }

    ScopedFd snap_upper_fd(::open(
        snap_upper.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (snap_upper_fd.get() < 0) return -errno;

    const int clr_rc = clear_dir_tree_fd(upper_fd_);
    if (clr_rc != 0) return clr_rc;

    return copy_dir_tree_fd(snap_upper_fd.get(), upper_fd_);
}

} // namespace plyfs_fuse
