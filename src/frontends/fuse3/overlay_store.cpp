/**
 * @file overlay_store.cpp
 *
 * FA12 LNX-4：Linux POSIX Overlay 与 Snapshot/Rollback 核心实现。
 */

#include "overlay_store.h"

#include <algorithm>
#include <filesystem>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/ioctl.h>
#ifndef FICLONE
#  define FICLONE _IOW(0x94, 9, int)
#endif
#endif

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
#ifdef __linux__
    // Fast CoW reflink on XFS/Btrfs; falls back transparently on EXDEV/EOPNOTSUPP.
    if (::ioctl(dst_fd, FICLONE, src_fd) == 0) {
        return 0;
    }
#endif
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
constexpr uint64_t kWinEpochDiff100Ns = 116444736000000000ULL;

std::wstring utf8_to_wide_ovl(const std::string &s) {
    std::wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const uint8_t b = static_cast<uint8_t>(s[i]);
        if (b < 0x80u) {
            out.push_back(static_cast<wchar_t>(b));
            ++i;
        } else if ((b & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            const uint32_t cp =
                ((b & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 2;
        } else if ((b & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            const uint32_t cp =
                ((b & 0x0Fu) << 12) |
                ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 3;
        } else if ((b & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            const uint32_t cp =
                ((b & 0x07u) << 18) |
                ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) |
                (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 4;
        } else {
            ++i;
        }
    }
    return out;
}

std::string wide_to_utf8_ovl(const std::wstring &w) {
    std::string out;
    out.reserve(w.size());
    for (wchar_t wc : w) {
        const uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

std::wstring join_slab_segs(const std::vector<std::string> &segs) {
    if (segs.empty()) return {};
    std::wstring out;
    for (std::size_t i = 0; i < segs.size(); ++i) {
        if (i > 0) out.push_back(L'\\');
        out += utf8_to_wide_ovl(segs[i]);
    }
    return out;
}

std::wstring join_slab_child(const std::wstring &parent, const std::string &leaf) {
    const std::wstring wleaf = utf8_to_wide_ovl(leaf);
    if (parent.empty()) return wleaf;
    return parent + L"\\" + wleaf;
}

struct timespec filetime_to_timespec(uint64_t ft) {
    struct timespec ts{};
    if (ft <= kWinEpochDiff100Ns) return ts;
    const uint64_t ticks = ft - kWinEpochDiff100Ns;
    ts.tv_sec = static_cast<time_t>(ticks / 10000000ULL);
    ts.tv_nsec = static_cast<long>((ticks % 10000000ULL) * 100ULL);
    return ts;
}

uint64_t timespec_to_filetime(const struct timespec &ts) {
    if (ts.tv_sec < 0) return kWinEpochDiff100Ns;
    return static_cast<uint64_t>(ts.tv_sec) * 10000000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 100ULL +
           kWinEpochDiff100Ns;
}

uint64_t now_filetime_ovl() {
    struct timespec ts{};
    ::clock_gettime(CLOCK_REALTIME, &ts);
    return timespec_to_filetime(ts);
}
#endif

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
                        bool read_only,
                        const std::string &upper_backend) {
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

    bool want_slab = false;
    if (upper_backend == "slab") {
        want_slab = true;
    } else if (upper_backend == "posix" || upper_backend == "local" ||
               upper_backend == "dir" || upper_backend == "ntfs" ||
               upper_backend == "disk") {
        want_slab = false;
    } else if (upper_backend.empty() || upper_backend == "auto") {
        struct stat slab_st{};
        const std::string slab_file = upper_dir + "/upper.slab";
        if (::lstat(slab_file.c_str(), &slab_st) == 0 && S_ISREG(slab_st.st_mode)) {
            want_slab = true;
        }
    } else {
        if (err_out) {
            *err_out = "unsupported upper_backend '" + upper_backend +
                       "' (expected auto|local|slab)";
        }
        return false;
    }

#ifndef PLYFS_HAVE_SLAB_BACKEND
    if (want_slab) {
        if (err_out) *err_out = "slab upper backend is not enabled in this build";
        return false;
    }
#endif

    const int ufd = ::open(
        upper_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ufd < 0) {
        if (err_out) {
            *err_out = std::string("open upper_dir failed: ") +
                       std::strerror(errno);
        }
        return false;
    }

#ifdef PLYFS_HAVE_SLAB_BACKEND
    std::unique_ptr<::Backend> opened_slab;
    if (want_slab) {
        const std::wstring wdir = utf8_to_wide_ovl(upper_dir);
        opened_slab = read_only ? plyfs::make_slab_backend_readonly(wdir)
                                : plyfs::make_slab_backend(wdir);
        if (!opened_slab) {
            ::close(ufd);
            if (err_out) *err_out = "failed initializing SlabBackend at " + upper_dir;
            return false;
        }
    }
#endif

    lower->set_symlink_policy(symlink_policy);
    lower_ = std::move(lower);
    upper_fd_ = ufd;
    upper_root_st_ = ust;
    use_slab_ = want_slab;
    read_only_ = read_only;
#ifdef PLYFS_HAVE_SLAB_BACKEND
    slab_ = std::move(opened_slab);
#endif
    upper_dir_ = upper_dir;
    symlink_policy_ = symlink_policy;
    recovered_temp_cleaned_ = 0;
    if (!read_only && !use_slab_) {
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
#ifdef PLYFS_HAVE_SLAB_BACKEND
    slab_.reset();
#endif
    use_slab_ = false;
    read_only_ = false;
    for (auto &sm : scratch_mounts_) {
        if (sm.root_fd >= 0) {
            ::close(sm.root_fd);
            sm.root_fd = -1;
        }
    }
    scratch_mounts_.clear();
    if (upper_fd_ >= 0) {
        ::close(upper_fd_);
        upper_fd_ = -1;
    }
    upper_dir_.clear();
    lower_.reset();
}

bool OverlayStore::add_scratch_mount(const std::string &rel_prefix,
                                     const std::string &host_dir,
                                     std::string *err_out) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::string fp = rel_prefix;
    for (char &c : fp) {
        if (c == '\\') c = '/';
    }
    while (!fp.empty() && fp.front() == '/') fp.erase(fp.begin());
    while (!fp.empty() && fp.back() == '/') fp.pop_back();
    if (fp.empty()) {
        if (err_out) *err_out = "scratch mount prefix cannot be empty";
        return false;
    }
    std::vector<std::string> segs;
    const std::string slash_fp = "/" + fp;
    if (parse_segments(slash_fp.c_str(), &segs, false) != 0 || segs.empty()) {
        if (err_out) *err_out = "invalid scratch mount prefix: " + rel_prefix;
        return false;
    }
    if (segs[0] == ".git") {
        if (err_out) *err_out = "scratch mount prefix cannot target .git";
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(host_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating scratch host dir '" + host_dir + "': " + ec.message();
        return false;
    }
    const int fd = ::open(host_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        if (err_out) *err_out = "failed opening scratch host dir '" + host_dir + "': " + std::strerror(errno);
        return false;
    }
    for (auto &sm : scratch_mounts_) {
        if (sm.segs == segs) {
            if (sm.root_fd >= 0) ::close(sm.root_fd);
            sm.host_dir = host_dir;
            sm.root_fd = fd;
            return true;
        }
    }
    ScratchMount sm;
    sm.prefix = fp;
    sm.segs = std::move(segs);
    sm.host_dir = host_dir;
    sm.root_fd = fd;
    scratch_mounts_.push_back(std::move(sm));
    return true;
}

bool OverlayStore::match_scratch_locked(const std::vector<std::string> &segs,
                                        const ScratchMount **sm_out,
                                        std::vector<std::string> *rel_out) const {
    const ScratchMount *best = nullptr;
    for (const auto &sm : scratch_mounts_) {
        if (sm.root_fd < 0 || segs.size() < sm.segs.size()) continue;
        if (std::equal(sm.segs.begin(), sm.segs.end(), segs.begin())) {
            if (!best || sm.segs.size() > best->segs.size()) {
                best = &sm;
            }
        }
    }
    if (!best) return false;
    if (sm_out) *sm_out = best;
    if (rel_out) {
        rel_out->assign(segs.begin() + static_cast<std::ptrdiff_t>(best->segs.size()), segs.end());
    }
    return true;
}

bool OverlayStore::is_scratch_ancestor_locked(const std::vector<std::string> &segs) const {
    for (const auto &sm : scratch_mounts_) {
        if (sm.root_fd < 0 || segs.size() >= sm.segs.size()) continue;
        if (std::equal(segs.begin(), segs.end(), sm.segs.begin())) return true;
    }
    return false;
}

int OverlayStore::open_scratch_dir_locked(int root_fd,
                                          const std::vector<std::string> &rel,
                                          int *dir_fd_out) const {
    int cur = ::openat(root_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur < 0) return -errno;
    for (const auto &seg : rel) {
        const int next = ::openat(cur, seg.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        ::close(cur);
        if (next < 0) return -errno;
        cur = next;
    }
    *dir_fd_out = cur;
    return 0;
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
void OverlayStore::slab_stat_to_posix_locked(const ::FileStat &fst,
                                             struct stat *st_out) const {
    std::memset(st_out, 0, sizeof(*st_out));
    st_out->st_dev = upper_root_st_.st_dev;
    st_out->st_ino = fst.index_number ? static_cast<ino_t>(fst.index_number) : static_cast<ino_t>(1);
    st_out->st_uid = upper_root_st_.st_uid;
    st_out->st_gid = upper_root_st_.st_gid;
    st_out->st_blksize = 4096;
    if (fst.is_directory) {
        const uint32_t pm = plyfs::slab_decode_posix_mode(fst.attributes, true);
        st_out->st_mode = S_IFDIR | static_cast<mode_t>(pm);
        st_out->st_nlink = 2;
        st_out->st_size = 4096;
        st_out->st_blocks = 8;
    } else if (plyfs::slab_is_symlink_attrs(fst.attributes)) {
        st_out->st_mode = S_IFLNK | 0777;
        st_out->st_nlink = 1;
        st_out->st_size = static_cast<off_t>(fst.file_size);
        st_out->st_blocks = static_cast<blkcnt_t>((fst.file_size + 511u) / 512u);
    } else {
        const uint32_t pm = plyfs::slab_decode_posix_mode(fst.attributes, false);
        st_out->st_mode = S_IFREG | static_cast<mode_t>(pm);
        st_out->st_nlink = 1;
        st_out->st_size = static_cast<off_t>(fst.file_size);
        st_out->st_blocks = static_cast<blkcnt_t>((fst.file_size + 511u) / 512u);
    }
    st_out->st_atim = filetime_to_timespec(fst.last_access_time ? fst.last_access_time : fst.last_write_time);
    st_out->st_mtim = filetime_to_timespec(fst.last_write_time);
    st_out->st_ctim = st_out->st_mtim;
}

int OverlayStore::slab_create_empty_marker_locked(const std::wstring &wpath) {
    if (!slab_) return -EBADF;
    if (slab_->path_exists(wpath)) return 0;
    ::FileHandle fh = nullptr;
    const int rc = slab_->create(wpath, plyfs::kSlabAttrArchive, &fh);
    if (rc == EEXIST) return 0;
    if (rc != 0) return -rc;
    slab_->close(fh);
    return 0;
}

int OverlayStore::slab_ensure_dir_locked(const std::vector<std::string> &dir_segs,
                                         bool create_missing) {
    if (!slab_) return -EBADF;
    std::wstring cur_w;
    for (std::size_t i = 0; i < dir_segs.size(); ++i) {
        const std::string &seg = dir_segs[i];
        const std::wstring wh_w = join_slab_child(cur_w, seg + kWhiteoutSuffix);
        if (slab_->path_exists(wh_w)) return -ENOENT;
        const std::wstring next_w = join_slab_child(cur_w, seg);
        ::FileStat fst{};
        const int src = slab_->stat(next_w, &fst);
        if (src != 0) {
            if (src != ENOENT || !create_missing) return -src;
            const std::vector<std::string> prefix(
                dir_segs.begin(), dir_segs.begin() + static_cast<std::ptrdiff_t>(i + 1));
            const std::string fp = join_fuse_path(prefix);
            struct stat lst{};
            if (lower_->stat_path(fp.c_str(), &lst) != 0 || !S_ISDIR(lst.st_mode)) {
                return -ENOENT;
            }
            const int mrc = slab_->mkdir(next_w);
            if (mrc != 0 && mrc != EEXIST) return -mrc;
            const mode_t dmode = (lst.st_mode & 0777) | 0700;
            plyfs::slab_backend_set_attrs(
                slab_.get(), next_w,
                true, plyfs::slab_encode_posix_attrs(plyfs::kSlabAttrDirectory, dmode),
                false, 0, false, 0);
        } else if (!fst.is_directory) {
            return -ENOTDIR;
        }
        cur_w = next_w;
    }
    return 0;
}

int OverlayStore::slab_remove_dir_contents_locked(const std::wstring &dir_w,
                                                  bool only_markers) {
    if (!slab_) return -EBADF;
    std::vector<::DirEntry> ents;
    const int rc = slab_->readdir(dir_w, &ents);
    if (rc != 0) return -rc;

    for (const auto &de : ents) {
        const std::string name = wide_to_utf8_ovl(de.name);
        if (only_markers && name != kOpaqueMarker &&
            !(name.size() > 3 && ends_with(name, kWhiteoutSuffix)) &&
            !is_copyup_temp_name(name)) {
            return -ENOTEMPTY;
        }
    }
    for (const auto &de : ents) {
        const std::wstring child_w = dir_w.empty() ? de.name : (dir_w + L"\\" + de.name);
        const bool is_dir = (de.attributes & plyfs::kSlabAttrDirectory) != 0;
        if (is_dir) {
            const int sub_rc = slab_remove_dir_contents_locked(child_w, only_markers);
            if (sub_rc != 0) return sub_rc;
            const int rrc = slab_->rmdir(child_w);
            if (rrc != 0 && rrc != ENOENT) return -rrc;
        } else {
            const int urc = slab_->unlink(child_w);
            if (urc != 0 && urc != ENOENT) return -urc;
        }
    }
    return 0;
}

int OverlayStore::slab_copy_up_locked(const std::vector<std::string> &segs) {
    if (!slab_) return -EBADF;
    if (segs.empty()) return 0;

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (res.in_upper) return 0;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
    const int pr = slab_ensure_dir_locked(parent_segs, true);
    if (pr != 0) return pr;

    const std::wstring wpath = join_slab_segs(segs);
    if (slab_->path_exists(wpath)) return 0;

    const std::string fp = join_fuse_path(segs);
    struct stat lst{};
    const int lstat_rc = lower_->stat_path(fp.c_str(), &lst);
    if (lstat_rc != 0) return lstat_rc;

    if (S_ISDIR(lst.st_mode)) {
        const int mrc = slab_->mkdir(wpath);
        if (mrc != 0 && mrc != EEXIST) return -mrc;
        const mode_t dmode = (lst.st_mode & 0777) | 0700;
        plyfs::slab_backend_set_attrs(
            slab_.get(), wpath,
            true, plyfs::slab_encode_posix_attrs(plyfs::kSlabAttrDirectory, dmode),
            true, timespec_to_filetime(lst.st_mtim),
            true, timespec_to_filetime(lst.st_atim));
        return 0;
    }

    if (S_ISLNK(lst.st_mode)) {
        std::string target;
        const int rrc = lower_->read_symlink(fp.c_str(), &target);
        if (rrc != 0) return rrc;
        const int src = plyfs::slab_backend_create_symlink(slab_.get(), wpath, target);
        return src == 0 ? 0 : -src;
    }

    if (!S_ISREG(lst.st_mode)) return -EIO;

    uint64_t lh = 0;
    uint64_t lsize = 0;
    const int orc = lower_->open_readonly_file(fp.c_str(), &lh, &lsize);
    if (orc != 0) return orc;

    const uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
    const std::wstring parent_w = join_slab_segs(parent_segs);
    const std::wstring tmp_w = join_slab_child(
        parent_w, segs.back() + kCopyupTempToken + std::to_string(seq));
    const mode_t fmode = (lst.st_mode & 0777) | 0600;
    const uint32_t fattrs = plyfs::slab_encode_posix_attrs(plyfs::kSlabAttrArchive, fmode);

    ::FileHandle sfh = nullptr;
    const int crc = slab_->create(tmp_w, fattrs, &sfh);
    if (crc != 0) {
        lower_->close_handle(lh);
        return -crc;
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
        size_t written = 0;
        const int wrc = slab_->write(sfh, buf.data(), static_cast<size_t>(got), off, &written);
        if (wrc != 0 || written != static_cast<size_t>(got)) {
            copy_err = wrc != 0 ? -wrc : -EIO;
            break;
        }
        off += static_cast<uint64_t>(got);
    }
    lower_->close_handle(lh);
    slab_->close(sfh);

    if (copy_err != 0) {
        slab_->unlink(tmp_w);
        return copy_err;
    }

    plyfs::slab_backend_set_attrs(
        slab_.get(), tmp_w,
        false, 0,
        true, timespec_to_filetime(lst.st_mtim),
        true, timespec_to_filetime(lst.st_atim));

    const int rrc = slab_->rename(tmp_w, wpath);
    if (rrc != 0) {
        slab_->unlink(tmp_w);
        return -rrc;
    }
    return 0;
}
#endif

int OverlayStore::lookup_locked(const std::vector<std::string> &segs,
                                LookupResult *out) const {
    if (!out || upper_fd_ < 0 || !lower_) return -EBADF;
    *out = LookupResult{};

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        if (!slab_) return -EBADF;
        if (segs.empty()) {
            ::FileStat fst{};
            if (slab_->stat(L"", &fst) != 0) return -EIO;
            slab_stat_to_posix_locked(fst, &out->st);
            out->exists = true;
            out->in_upper = true;
            out->lower_blocked = slab_->path_exists(utf8_to_wide_ovl(kOpaqueMarker));
            out->in_lower = !out->lower_blocked;
            return 0;
        }

        bool lower_blocked = slab_->path_exists(utf8_to_wide_ovl(kOpaqueMarker));
        bool in_upper = false;
        struct stat ust{};
        std::wstring cur_w;

        for (std::size_t i = 0; i < segs.size(); ++i) {
            const std::string &seg = segs[i];
            const std::wstring wh_w = join_slab_child(cur_w, seg + kWhiteoutSuffix);
            if (slab_->path_exists(wh_w)) {
                out->whited_out = true;
                out->lower_blocked = true;
                return -ENOENT;
            }
            const std::wstring next_w = join_slab_child(cur_w, seg);
            ::FileStat fst{};
            const int src = slab_->stat(next_w, &fst);
            if (src == 0) {
                slab_stat_to_posix_locked(fst, &ust);
                if (i + 1 == segs.size()) {
                    in_upper = true;
                    break;
                }
                if (!fst.is_directory) return -ENOTDIR;
                cur_w = next_w;
                if (slab_->path_exists(join_slab_child(cur_w, kOpaqueMarker))) {
                    lower_blocked = true;
                }
            } else if (src == ENOENT) {
                break;
            } else {
                return -src;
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
#endif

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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) {
            return ::fstat(sm->root_fd, st_out) == 0 ? 0 : -errno;
        }
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        return ::fstatat(pguard.get(), rel.back().c_str(), st_out, AT_SYMLINK_NOFOLLOW) == 0 ? 0 : -errno;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) {
        if (lr == -ENOENT && is_scratch_ancestor_locked(segs)) {
            *st_out = upper_root_st_;
            st_out->st_mode = S_IFDIR | 0755;
            st_out->st_nlink = 2;
            return 0;
        }
        return lr;
    }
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        if (!slab_) return -EBADF;
        bool opaque_dir = dir_res.lower_blocked;
        bool upper_has_dir = true;
        std::wstring cur_w;
        if (slab_->path_exists(utf8_to_wide_ovl(kOpaqueMarker))) opaque_dir = true;
        for (const auto &seg : segs) {
            if (slab_->path_exists(join_slab_child(cur_w, seg + kWhiteoutSuffix))) {
                return -ENOENT;
            }
            const std::wstring next_w = join_slab_child(cur_w, seg);
            ::FileStat fst{};
            if (slab_->stat(next_w, &fst) != 0) {
                upper_has_dir = false;
                break;
            }
            if (!fst.is_directory) return -ENOTDIR;
            cur_w = next_w;
            if (slab_->path_exists(join_slab_child(cur_w, kOpaqueMarker))) {
                opaque_dir = true;
            }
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

        if (upper_has_dir) {
            plyfs::ViewLayerSnapshot up_snap;
            up_snap.layer_name = "upper";
            up_snap.opaque = slab_->path_exists(join_slab_child(cur_w, kOpaqueMarker));
            std::vector<::DirEntry> dents;
            const int rrc = slab_->readdir(cur_w, &dents);
            if (rrc != 0) return -rrc;
            for (const auto &de : dents) {
                const std::string name = wide_to_utf8_ovl(de.name);
                if (name.empty() || name == "." || name == ".." || name == kOpaqueMarker) {
                    continue;
                }
                if (is_copyup_temp_name(name) || name.find('\\') != std::string::npos) {
                    continue;
                }
                if (name.size() > 3 && ends_with(name, kWhiteoutSuffix)) {
                    up_snap.whiteouts.push_back(name.substr(0, name.size() - 3));
                    continue;
                }
                plyfs::ViewEntry ve;
                ve.name = name;
                const bool is_dir = (de.attributes & plyfs::kSlabAttrDirectory) != 0;
                const bool is_lnk = !is_dir && plyfs::slab_is_symlink_attrs(de.attributes);
                if (is_dir) {
                    ve.kind = plyfs::ViewEntryKind::Directory;
                    ve.size = 0;
                    ve.has_data = false;
                } else if (is_lnk) {
                    ve.kind = plyfs::ViewEntryKind::Symlink;
                    ve.size = 0;
                    ve.has_data = false;
                } else {
                    ve.kind = plyfs::ViewEntryKind::File;
                    ve.size = de.file_size;
                    ve.has_data = true;
                }
                ve.mtime_ns = timespec_to_ns(filetime_to_timespec(de.last_write_time));
                up_snap.entries.push_back(std::move(ve));
            }
            layers.push_back(std::move(up_snap));
        }

        if (layers.empty()) return 0;
        plyfs::OverlayMergeOptions opts;
        opts.case_policy = plyfs::CasePolicy::Sensitive;
        opts.host_platform = plyfs::HostPlatform::Posix;
        opts.filter_other_kinds = true;
        opts.enable_candidate_whiteout_opaque = true;
        plyfs::MergeDirectoryResult merged;
        if (plyfs::merge_directory_layers(layers, opts, &merged) != plyfs::Error::Ok) {
            return -EIO;
        }
        *entries_out = std::move(merged.entries);
        return 0;
    }
#endif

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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        entries_out->clear();
        int dfd = -1;
        const int rc = open_scratch_dir_locked(sm->root_fd, rel, &dfd);
        if (rc != 0) return rc;
        DIR *dir = ::fdopendir(dfd);
        if (!dir) {
            const int e = errno;
            ::close(dfd);
            return -e;
        }
        while (struct dirent *de = ::readdir(dir)) {
            const char *nm = de->d_name;
            if (!nm || std::strcmp(nm, ".") == 0 || std::strcmp(nm, "..") == 0) continue;
            struct stat st{};
            if (::fstatat(dfd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
            plyfs::ViewEntry ve;
            ve.name = nm;
            if (S_ISDIR(st.st_mode)) ve.kind = plyfs::ViewEntryKind::Directory;
            else if (S_ISREG(st.st_mode)) { ve.kind = plyfs::ViewEntryKind::File; ve.size = static_cast<uint64_t>(st.st_size); }
            else if (S_ISLNK(st.st_mode)) { ve.kind = plyfs::ViewEntryKind::Symlink; ve.size = static_cast<uint64_t>(st.st_size); }
            else ve.kind = plyfs::ViewEntryKind::Other;
            entries_out->push_back(std::move(ve));
        }
        ::closedir(dir);
        return 0;
    }

    const int rc = list_dir_locked(segs, entries_out);
    if (rc != 0 && !(rc == -ENOENT && is_scratch_ancestor_locked(segs))) return rc;
    if (rc != 0) entries_out->clear();

    for (const auto &sc : scratch_mounts_) {
        if (sc.root_fd < 0 || segs.size() >= sc.segs.size()) continue;
        if (!std::equal(segs.begin(), segs.end(), sc.segs.begin())) continue;
        const std::string &child = sc.segs[segs.size()];
        bool present = false;
        for (auto &ve : *entries_out) {
            if (ve.name == child) {
                ve.kind = plyfs::ViewEntryKind::Directory;
                present = true;
                break;
            }
        }
        if (!present) {
            plyfs::ViewEntry ve;
            ve.name = child;
            ve.kind = plyfs::ViewEntryKind::Directory;
            entries_out->push_back(std::move(ve));
        }
    }
    return 0;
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
#ifdef PLYFS_HAVE_SLAB_BACKEND
        if (use_slab_) {
            const int rrc = plyfs::slab_backend_read_symlink(
                slab_.get(), join_slab_segs(segs), &raw_target);
            if (rrc != 0) return -rrc;
        } else
#endif
        {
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
        }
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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return -EINVAL;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        char buf[4096];
        const ssize_t n = ::readlinkat(pguard.get(), rel.back().c_str(), buf, sizeof(buf) - 1);
        if (n < 0) return -errno;
        target_out->assign(buf, static_cast<std::size_t>(n));
        return 0;
    }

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
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) return slab_copy_up_locked(segs);
#endif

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

    {
        std::shared_lock<std::shared_mutex> slk(mu_);
        const ScratchMount *sm = nullptr;
        std::vector<std::string> rel;
        if (match_scratch_locked(segs, &sm, &rel)) {
            if (rel.empty()) return -EISDIR;
            int pfd = -1;
            std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
            const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
            if (rc != 0) return rc;
            ScopedFd pguard(pfd);
            int oflags = (flags & O_ACCMODE) | O_NOFOLLOW | O_CLOEXEC;
            if (flags & O_TRUNC) oflags |= O_TRUNC;
            if (flags & O_APPEND) oflags |= O_APPEND;
            const int fd = ::openat(pguard.get(), rel.back().c_str(), oflags);
            if (fd < 0) return -errno;
            auto oh = std::make_shared<OpenHandle>();
            oh->is_upper = true;
            oh->is_slab = false;
            oh->upper_fd = fd;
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
    }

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
#ifdef PLYFS_HAVE_SLAB_BACKEND
            if (use_slab_) {
                ::FileHandle sfh = nullptr;
                const int src = slab_->open(join_slab_segs(segs), &sfh, false);
                if (src != 0) return -src;
                oh->is_upper = true;
                oh->is_slab = true;
                oh->slab_backend = slab_.get();
                oh->slab_handle = sfh;
            } else
#endif
            {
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
            }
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const std::wstring wpath = join_slab_segs(segs);
        if ((flags & O_TRUNC) != 0) {
            const int trc = slab_->truncate(wpath, 0);
            if (trc != 0) return -trc;
        }
        ::FileHandle sfh = nullptr;
        const int orc = slab_->open(wpath, &sfh, true);
        if (orc != 0) return -orc;

        auto oh = std::make_shared<OpenHandle>();
        oh->is_upper = true;
        oh->is_slab = true;
        oh->slab_backend = slab_.get();
        oh->slab_handle = sfh;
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
#endif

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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return -EISDIR;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        int oflags = O_CREAT | ((flags & O_ACCMODE) == O_RDONLY ? O_WRONLY : (flags & O_ACCMODE)) | O_NOFOLLOW | O_CLOEXEC;
        if (flags & O_TRUNC) oflags |= O_TRUNC;
        if (flags & O_EXCL) oflags |= O_EXCL;
        if (flags & O_APPEND) oflags |= O_APPEND;
        const int fd = ::openat(pguard.get(), rel.back().c_str(), oflags, mode & 0777);
        if (fd < 0) return -errno;
        auto oh = std::make_shared<OpenHandle>();
        oh->is_upper = true;
        oh->is_slab = false;
        oh->upper_fd = fd;
        oh->fuse_path = join_fuse_path(segs);
        const uint64_t hid = next_handle_.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> hlk(handles_mu_);
            open_handles_.emplace_back(hid, std::move(oh));
        }
        *handle_out = hid;
        return 0;
    }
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const int pr_dir = slab_ensure_dir_locked(parent_segs, true);
        if (pr_dir != 0) return pr_dir;

        const std::wstring parent_w = join_slab_segs(parent_segs);
        const std::wstring wh_w = join_slab_child(parent_w, segs.back() + kWhiteoutSuffix);
        slab_->unlink(wh_w);

        const std::wstring wpath = join_slab_segs(segs);
        ::FileHandle sfh = nullptr;
        if (slab_->path_exists(wpath)) {
            if ((flags & O_EXCL) != 0) return -EEXIST;
            if ((flags & O_TRUNC) != 0) {
                const int trc = slab_->truncate(wpath, 0);
                if (trc != 0) return -trc;
            }
            const int orc = slab_->open(wpath, &sfh, true);
            if (orc != 0) return -orc;
        } else {
            const uint32_t attrs = plyfs::slab_encode_posix_attrs(
                plyfs::kSlabAttrArchive, create_mode);
            const int crc = slab_->create(wpath, attrs, &sfh);
            if (crc != 0) return -crc;
        }

        auto oh = std::make_shared<OpenHandle>();
        oh->is_upper = true;
        oh->is_slab = true;
        oh->slab_backend = slab_.get();
        oh->slab_handle = sfh;
        oh->fuse_path = join_fuse_path(segs);

        const uint64_t hid = next_handle_.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> hlk(handles_mu_);
            open_handles_.emplace_back(hid, std::move(oh));
        }
        *handle_out = hid;
        return 0;
    }
#endif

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
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (oh->is_slab) {
        if (!oh->slab_backend || !oh->slab_handle) return -EBADF;
        size_t got = 0;
        const int rc = oh->slab_backend->read(oh->slab_handle, buf, size, offset, &got);
        return rc == 0 ? static_cast<ssize_t>(got) : -rc;
    }
#endif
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
    if (!oh || !oh->is_upper) return -EROFS;
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (oh->is_slab) {
        if (!oh->slab_backend || !oh->slab_handle) return -EBADF;
        if (size == 0) return 0;
        size_t written = 0;
        const int rc = oh->slab_backend->write(oh->slab_handle, buf, size, offset, &written);
        return rc == 0 ? static_cast<ssize_t>(written) : -rc;
    }
#endif
    if (oh->upper_fd < 0) return -EROFS;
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
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (oh->is_upper && oh->is_slab) {
        if (!oh->slab_backend || !oh->slab_handle) return -EBADF;
        const int rc = oh->slab_backend->flush(oh->slab_handle);
        return rc == 0 ? 0 : -rc;
    }
#endif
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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return -EISDIR;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        ScopedFd fd(::openat(pguard.get(), rel.back().c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC));
        if (fd.get() < 0) return -errno;
        return ::ftruncate(fd.get(), size) == 0 ? 0 : -errno;
    }
    if (lower_ && lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (S_ISDIR(res.st.st_mode)) return -EISDIR;

    const int crc = copy_up_locked(segs);
    if (crc != 0) return crc;

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const int trc = slab_->truncate(join_slab_segs(segs), static_cast<uint64_t>(size));
        return trc == 0 ? 0 : -trc;
    }
#endif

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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return ::fchmod(sm->root_fd, mode & 07777) == 0 ? 0 : -errno;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        return ::fchmodat(pguard.get(), rel.back().c_str(), mode & 07777, 0) == 0 ? 0 : -errno;
    }
    if (!segs.empty() && lower_ &&
        lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;

    if (segs.empty()) {
#ifdef PLYFS_HAVE_SLAB_BACKEND
        if (use_slab_) {
            const uint32_t attrs = plyfs::slab_encode_posix_attrs(
                plyfs::kSlabAttrDirectory, mode & 07777u);
            const int src = plyfs::slab_backend_set_attrs(
                slab_.get(), L"", true, attrs, false, 0, false, 0);
            return src == 0 ? 0 : -src;
        }
#endif
        return ::fchmod(upper_fd_, mode & 07777) == 0 ? 0 : -errno;
    }

    const int crc = copy_up_locked(segs);
    if (crc != 0) return crc;

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const std::wstring wpath = join_slab_segs(segs);
        ::FileStat fst{};
        const int gsrc = slab_->stat(wpath, &fst);
        if (gsrc != 0) return -gsrc;
        const uint32_t base_attrs = fst.is_directory
            ? plyfs::kSlabAttrDirectory
            : (plyfs::slab_is_symlink_attrs(fst.attributes)
                   ? (plyfs::kSlabAttrArchive | plyfs::kSlabAttrSymlink)
                   : plyfs::kSlabAttrArchive);
        const uint32_t attrs = plyfs::slab_encode_posix_attrs(base_attrs, mode & 07777u);
        const int src = plyfs::slab_backend_set_attrs(
            slab_.get(), wpath, true, attrs, false, 0, false, 0);
        return src == 0 ? 0 : -src;
    }
#endif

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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return ::futimens(sm->root_fd, tv) == 0 ? 0 : -errno;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        return ::utimensat(pguard.get(), rel.back().c_str(), tv, AT_SYMLINK_NOFOLLOW) == 0 ? 0 : -errno;
    }
    if (!segs.empty() && lower_ &&
        lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;

    if (segs.empty()) {
#ifdef PLYFS_HAVE_SLAB_BACKEND
        if (use_slab_) {
            const uint64_t now_ft = now_filetime_ovl();
            bool upd_a = true, upd_m = true;
            uint64_t atime_ft = now_ft, mtime_ft = now_ft;
            if (tv != nullptr) {
                if (tv[0].tv_nsec == UTIME_OMIT) upd_a = false;
                else if (tv[0].tv_nsec != UTIME_NOW) atime_ft = timespec_to_filetime(tv[0]);
                if (tv[1].tv_nsec == UTIME_OMIT) upd_m = false;
                else if (tv[1].tv_nsec != UTIME_NOW) mtime_ft = timespec_to_filetime(tv[1]);
            }
            const int src = plyfs::slab_backend_set_attrs(
                slab_.get(), L"", false, 0, upd_m, mtime_ft, upd_a, atime_ft);
            return src == 0 ? 0 : -src;
        }
#endif
        return ::futimens(upper_fd_, tv) == 0 ? 0 : -errno;
    }

    const int crc = copy_up_locked(segs);
    if (crc != 0) return crc;

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const uint64_t now_ft = now_filetime_ovl();
        bool upd_a = true, upd_m = true;
        uint64_t atime_ft = now_ft, mtime_ft = now_ft;
        if (tv != nullptr) {
            if (tv[0].tv_nsec == UTIME_OMIT) upd_a = false;
            else if (tv[0].tv_nsec != UTIME_NOW) atime_ft = timespec_to_filetime(tv[0]);
            if (tv[1].tv_nsec == UTIME_OMIT) upd_m = false;
            else if (tv[1].tv_nsec != UTIME_NOW) mtime_ft = timespec_to_filetime(tv[1]);
        }
        const int src = plyfs::slab_backend_set_attrs(
            slab_.get(), join_slab_segs(segs), false, 0, upd_m, mtime_ft, upd_a, atime_ft);
        return src == 0 ? 0 : -src;
    }
#endif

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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return -EEXIST;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        return ::mkdirat(pguard.get(), rel.back().c_str(), mode & 0777) == 0 ? 0 : -errno;
    }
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const int pr_dir = slab_ensure_dir_locked(parent_segs, true);
        if (pr_dir != 0) return pr_dir;

        const std::wstring parent_w = join_slab_segs(parent_segs);
        const std::wstring wh_w = join_slab_child(parent_w, segs.back() + kWhiteoutSuffix);
        const bool had_wh = slab_->path_exists(wh_w);

        struct stat lst{};
        const std::string fp = join_fuse_path(segs);
        const bool in_lower =
            (!parent_res.lower_blocked && lower_->stat_path(fp.c_str(), &lst) == 0);
        const bool need_opaque = (had_wh || in_lower);

        const std::wstring wpath = join_slab_segs(segs);
        const int mrc = slab_->mkdir(wpath);
        if (mrc != 0) return -mrc;

        const mode_t target_mode = mode & 0777;
        plyfs::slab_backend_set_attrs(
            slab_.get(), wpath,
            true, plyfs::slab_encode_posix_attrs(plyfs::kSlabAttrDirectory, target_mode),
            false, 0, false, 0);

        if (need_opaque) {
            slab_create_empty_marker_locked(join_slab_child(wpath, kOpaqueMarker));
        }
        if (had_wh) {
            slab_->unlink(wh_w);
        }
        return 0;
    }
#endif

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
        if (::fchmodat(pguard.get(), leaf.c_str(), target_mode, 0) != 0) {
            // best effort
        }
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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return -EBUSY;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        return ::unlinkat(pguard.get(), rel.back().c_str(), 0) == 0 ? 0 : -errno;
    }
    if (lower_ && lower_->is_protected_path(join_fuse_path(segs).c_str())) {
        return -EROFS;
    }

    LookupResult res;
    const int lr = lookup_locked(segs, &res);
    if (lr != 0) return lr;
    if (S_ISDIR(res.st.st_mode)) return -EISDIR;

    const std::vector<std::string> parent_segs(segs.begin(), segs.end() - 1);
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const int pr_dir = slab_ensure_dir_locked(parent_segs, true);
        if (pr_dir != 0) return pr_dir;
        if (res.in_upper) {
            const int urc = slab_->unlink(join_slab_segs(segs));
            if (urc != 0) return -urc;
        }
        if (res.in_lower) {
            const std::wstring parent_w = join_slab_segs(parent_segs);
            const int wrc = slab_create_empty_marker_locked(
                join_slab_child(parent_w, segs.back() + kWhiteoutSuffix));
            if (wrc != 0) return wrc;
        }
        return 0;
    }
#endif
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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) {
            // Issue #48: allow `rm -rf <scratch_dir>` / `cargo clean` to succeed once
            // contents are removed instead of failing with -EBUSY on the submount root.
            ScopedFd dup_root(::openat(sm->root_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
            if (dup_root.get() < 0) return -errno;
            const int raw_r = dup_root.release();
            DIR *rdp = ::fdopendir(raw_r);
            if (!rdp) {
                const int saved = errno;
                ::close(raw_r);
                return -saved;
            }
            DirCloser rdc{rdp};
            while (true) {
                errno = 0;
                struct dirent *rde = ::readdir(rdp);
                if (!rde) {
                    if (errno != 0) return -errno;
                    break;
                }
                if (std::strcmp(rde->d_name, ".") != 0 &&
                    std::strcmp(rde->d_name, "..") != 0) {
                    return -ENOTEMPTY;
                }
            }
            return 0;
        }
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        return ::unlinkat(pguard.get(), rel.back().c_str(), AT_REMOVEDIR) == 0 ? 0 : -errno;
    }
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
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const int pr_dir = slab_ensure_dir_locked(parent_segs, true);
        if (pr_dir != 0) return pr_dir;
        if (res.in_upper) {
            const std::wstring wpath = join_slab_segs(segs);
            const int rmc = slab_remove_dir_contents_locked(wpath, true);
            if (rmc != 0) return rmc;
            const int rrc = slab_->rmdir(wpath);
            if (rrc != 0) return -rrc;
        }
        if (res.in_lower) {
            const std::wstring parent_w = join_slab_segs(parent_segs);
            const int wrc = slab_create_empty_marker_locked(
                join_slab_child(parent_w, segs.back() + kWhiteoutSuffix));
            if (wrc != 0) return wrc;
        }
        return 0;
    }
#endif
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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return -EEXIST;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        return ::symlinkat(target, pguard.get(), rel.back().c_str()) == 0 ? 0 : -errno;
    }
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const int pr_dir = slab_ensure_dir_locked(parent_segs, true);
        if (pr_dir != 0) return pr_dir;
        const std::wstring parent_w = join_slab_segs(parent_segs);
        slab_->unlink(join_slab_child(parent_w, segs.back() + kWhiteoutSuffix));
        const int src = plyfs::slab_backend_create_symlink(
            slab_.get(), join_slab_segs(segs), target);
        return src == 0 ? 0 : -src;
    }
#endif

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
    {
        const ScratchMount *sm_from = nullptr, *sm_to = nullptr;
        std::vector<std::string> rel_from, rel_to;
        const bool in_from = match_scratch_locked(from_segs, &sm_from, &rel_from);
        const bool in_to = match_scratch_locked(to_segs, &sm_to, &rel_to);
        if (in_from || in_to) {
            if (!in_from || !in_to || sm_from != sm_to) return -EXDEV;
            if (from_segs == to_segs) return 0;
            if (rel_from.empty() || rel_to.empty()) return -EBUSY;
            int fpfd = -1, tpfd = -1;
            std::vector<std::string> fpar(rel_from.begin(), rel_from.end() - 1);
            std::vector<std::string> tpar(rel_to.begin(), rel_to.end() - 1);
            const int frc = open_scratch_dir_locked(sm_from->root_fd, fpar, &fpfd);
            if (frc != 0) return frc;
            ScopedFd fguard(fpfd);
            const int trc = open_scratch_dir_locked(sm_to->root_fd, tpar, &tpfd);
            if (trc != 0) return trc;
            ScopedFd tguard(tpfd);
            return ::renameat(fguard.get(), rel_from.back().c_str(), tguard.get(), rel_to.back().c_str()) == 0 ? 0 : -errno;
        }
    }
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        const int tpr = slab_ensure_dir_locked(to_parent_segs, true);
        if (tpr != 0) return tpr;
        const std::wstring from_w = join_slab_segs(from_segs);
        const std::wstring to_w = join_slab_segs(to_segs);
        const std::wstring to_parent_w = join_slab_segs(to_parent_segs);
        const std::wstring from_parent_w = join_slab_segs(from_parent_segs);

        if (to_exists && S_ISDIR(to_res.st.st_mode) && to_res.in_upper) {
            const int rmc = slab_remove_dir_contents_locked(to_w, true);
            if (rmc != 0) return rmc;
            const int rrc = slab_->rmdir(to_w);
            if (rrc != 0 && rrc != ENOENT) return -rrc;
        }
        const int ren_rc = slab_->rename(from_w, to_w);
        if (ren_rc != 0) return -ren_rc;

        slab_->unlink(join_slab_child(to_parent_w, to_segs.back() + kWhiteoutSuffix));
        if (from_is_dir) {
            slab_create_empty_marker_locked(join_slab_child(to_w, kOpaqueMarker));
        }
        if (from_res.in_lower) {
            slab_create_empty_marker_locked(
                join_slab_child(from_parent_w, from_segs.back() + kWhiteoutSuffix));
        }
        return 0;
    }
#endif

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

    const ScratchMount *sm = nullptr;
    std::vector<std::string> rel;
    if (match_scratch_locked(segs, &sm, &rel)) {
        if (rel.empty()) return 0;
        int pfd = -1;
        std::vector<std::string> parent_rel(rel.begin(), rel.end() - 1);
        const int rc = open_scratch_dir_locked(sm->root_fd, parent_rel, &pfd);
        if (rc != 0) return rc;
        ScopedFd pguard(pfd);
        return ::faccessat(pguard.get(), rel.back().c_str(), mask, AT_SYMLINK_NOFOLLOW) == 0 ? 0 : -errno;
    }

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

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_ && slab_) {
        plyfs::slab_backend_sync(slab_.get());
        plyfs::slab_backend_write_footer(slab_.get());
    }
#endif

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

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_) {
        std::vector<std::pair<uint64_t, std::shared_ptr<OpenHandle>>> drained;
        {
            std::lock_guard<std::mutex> hlk(handles_mu_);
            drained.swap(open_handles_);
        }
        drained.clear();
        slab_.reset();
        const int clr_rc = clear_dir_tree_fd(upper_fd_);
        if (clr_rc != 0) return clr_rc;
        const int cp_rc = copy_dir_tree_fd(snap_upper_fd.get(), upper_fd_);
        if (cp_rc != 0) return cp_rc;
        const std::wstring wdir = utf8_to_wide_ovl(upper_dir_);
        slab_ = read_only_ ? plyfs::make_slab_backend_readonly(wdir)
                           : plyfs::make_slab_backend(wdir);
        return slab_ ? 0 : -EIO;
    }
#endif

    const int clr_rc = clear_dir_tree_fd(upper_fd_);
    if (clr_rc != 0) return clr_rc;

    return copy_dir_tree_fd(snap_upper_fd.get(), upper_fd_);
}

int OverlayStore::delete_snapshot(const std::string &snapshots_dir,
                                  const std::string &name) {
    if (snapshots_dir.empty() || !is_valid_snapshot_name(name)) {
        return -EINVAL;
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    const std::string snap_dir = snapshots_dir + "/" + name;
    struct stat mst{}, ust{};
    if (::lstat((snap_dir + "/snapshot.meta").c_str(), &mst) != 0 ||
        !S_ISREG(mst.st_mode) ||
        ::lstat((snap_dir + "/upper").c_str(), &ust) != 0 ||
        !S_ISDIR(ust.st_mode)) {
        return -ENOENT;
    }
    const std::string del_dir =
        snapshots_dir + "/.del-" + name + "-" + std::to_string(::getpid()) +
        "-" + std::to_string(tmp_seq_.fetch_add(1));
    if (::rename(snap_dir.c_str(), del_dir.c_str()) != 0) {
        return -errno;
    }
    ScopedFd dfd(::open(del_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (dfd.get() >= 0) {
        const int clr_rc = clear_dir_tree_fd(dfd.get());
        dfd.reset(-1);
        if (clr_rc != 0) return clr_rc;
    }
    return ::rmdir(del_dir.c_str()) == 0 ? 0 : -errno;
}

namespace {

int collect_upper_dirty_fd(int dir_fd,
                           const std::string &prefix,
                           std::vector<OverlayStore::UpperDirtyEntry> *entries_out,
                           std::size_t max_entries,
                           std::size_t *total_out,
                           uint64_t *total_bytes_out) {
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

    std::vector<std::string> names;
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
        names.push_back(name);
    }
    std::sort(names.begin(), names.end());

    for (const auto &name : names) {
        struct stat st{};
        if (::fstatat(dir_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        const std::string rel = prefix.empty() ? name : (prefix + "/" + name);
        uint64_t phys = 0;
        if (S_ISREG(st.st_mode)) {
            phys = st.st_blocks > 0 ? static_cast<uint64_t>(st.st_blocks) * 512ULL
                                    : static_cast<uint64_t>(st.st_size);
        }
        char kind = 'F';
        if (name == kOpaqueMarker) {
            kind = 'O';
        } else if (name.size() > 3 && ends_with(name, kWhiteoutSuffix)) {
            kind = 'W';
        } else if (S_ISDIR(st.st_mode)) {
            kind = 'D';
        } else if (S_ISLNK(st.st_mode)) {
            kind = 'L';
        }
        if (total_out) ++(*total_out);
        if (total_bytes_out) *total_bytes_out += phys;
        if (entries_out && entries_out->size() < max_entries) {
            entries_out->push_back(OverlayStore::UpperDirtyEntry{rel, kind, phys});
        }
        if (S_ISDIR(st.st_mode)) {
            ScopedFd sub(::openat(dir_fd, name.c_str(),
                                  O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (sub.get() >= 0) {
                const int rc = collect_upper_dirty_fd(sub.get(), rel, entries_out,
                                                      max_entries, total_out, total_bytes_out);
                if (rc != 0) return rc;
            }
        }
    }
    return 0;
}

} // namespace

int OverlayStore::list_upper_dirty(std::vector<UpperDirtyEntry> *entries_out,
                                   std::size_t max_entries,
                                   std::size_t *total_out,
                                   uint64_t *total_bytes_out) const {
    if (entries_out) entries_out->clear();
    if (total_out) *total_out = 0;
    if (total_bytes_out) *total_bytes_out = 0;

    std::shared_lock<std::shared_mutex> lk(mu_);
    if (upper_fd_ < 0) return -EBADF;

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (use_slab_ && slab_) {
        std::vector<std::wstring> stack;
        stack.push_back(L"/");
        while (!stack.empty()) {
            const std::wstring cur = stack.back();
            stack.pop_back();
            std::vector<::DirEntry> dents;
            if (slab_->readdir(cur, &dents) != 0) continue;
            std::sort(dents.begin(), dents.end(),
                      [](const ::DirEntry &a, const ::DirEntry &b) { return a.name < b.name; });
            for (const auto &d : dents) {
                if (d.name == L"." || d.name == L"..") continue;
                const std::wstring child_w = (cur == L"/") ? (L"/" + d.name) : (cur + L"/" + d.name);
                const std::string rel = wide_to_utf8_ovl(child_w.substr(1));
                const std::string leaf = wide_to_utf8_ovl(d.name);
                ::FileStat fst{};
                struct stat pst{};
                const bool have_st = (slab_->stat(child_w, &fst) == 0);
                if (have_st) slab_stat_to_posix_locked(fst, &pst);
                const bool is_dir = have_st && S_ISDIR(pst.st_mode);
                const bool is_lnk = have_st && S_ISLNK(pst.st_mode);
                const uint64_t sz = (have_st && S_ISREG(pst.st_mode)) ? static_cast<uint64_t>(pst.st_size) : 0;
                char kind = 'F';
                if (leaf == kOpaqueMarker) kind = 'O';
                else if (leaf.size() > 3 && ends_with(leaf, kWhiteoutSuffix)) kind = 'W';
                else if (is_dir) kind = 'D';
                else if (is_lnk) kind = 'L';
                if (total_out) ++(*total_out);
                if (total_bytes_out) *total_bytes_out += sz;
                if (entries_out && entries_out->size() < max_entries) {
                    entries_out->push_back(UpperDirtyEntry{rel, kind, sz});
                }
                if (is_dir) {
                    stack.push_back(child_w);
                }
            }
        }
        return 0;
    }
#endif

    return collect_upper_dirty_fd(upper_fd_, "", entries_out, max_entries,
                                  total_out, total_bytes_out);
}

} // namespace plyfs_fuse
