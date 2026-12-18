#include "fuse_ops_adapter.h"
#include "plyfs_path.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {

thread_local plyfs_fuse_context g_tls_fuse_ctx{};
thread_local void *g_tls_fuse_dispatch_cookie = nullptr;

class ScopedFuseContext {
public:
    ScopedFuseContext(uint32_t uid, uint32_t gid, uint32_t pid,
                      void *private_data, uint32_t umask,
                      void *dispatch_cookie = nullptr)
        : prev_(g_tls_fuse_ctx),
          prev_cookie_(g_tls_fuse_dispatch_cookie) {
        g_tls_fuse_ctx.uid = uid;
        g_tls_fuse_ctx.gid = gid;
        g_tls_fuse_ctx.pid = pid;
        g_tls_fuse_ctx.private_data = private_data;
        g_tls_fuse_ctx.umask = umask;
        g_tls_fuse_dispatch_cookie = dispatch_cookie;
    }
    ~ScopedFuseContext() {
        g_tls_fuse_ctx = prev_;
        g_tls_fuse_dispatch_cookie = prev_cookie_;
    }

    ScopedFuseContext(const ScopedFuseContext &) = delete;
    ScopedFuseContext &operator=(const ScopedFuseContext &) = delete;

private:
    plyfs_fuse_context prev_;
    void *prev_cookie_ = nullptr;
};

uint32_t current_pid() noexcept {
#ifdef _WIN32
    return static_cast<uint32_t>(GetCurrentProcessId());
#else
    return static_cast<uint32_t>(::getpid());
#endif
}

int fuse_rc_to_posix_errno(int rc) noexcept {
    if (rc == 0) return 0;
    if (rc < 0) return -rc;
    return rc;
}

int ascii_tolower(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c;
}

bool ascii_iequals(const std::string &a, const std::string &b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (ascii_tolower(static_cast<unsigned char>(a[i])) !=
            ascii_tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool to_fuse_abs_path(const char *rel_path, std::string *out, bool enforce_windows_rules = false) {
    if (!out) return false;
    if (!rel_path || rel_path[0] == '\0') {
        *out = "/";
        return true;
    }
    std::string clean;
    if (!plyfs::sanitize_relative_vfs_path(rel_path, &clean, enforce_windows_rules)) {
        return false;
    }
    if (clean.empty()) {
        *out = "/";
        return true;
    }
    out->clear();
    out->reserve(clean.size() + 1);
    out->push_back('/');
    out->append(clean);
    return true;
}

class ScopedOptionalLock {
public:
    ScopedOptionalLock(std::recursive_mutex &mu, bool enabled)
        : mu_(mu), locked_(enabled) {
        if (locked_) mu_.lock();
    }
    ~ScopedOptionalLock() {
        if (locked_) mu_.unlock();
    }

    ScopedOptionalLock(const ScopedOptionalLock &) = delete;
    ScopedOptionalLock &operator=(const ScopedOptionalLock &) = delete;

private:
    std::recursive_mutex &mu_;
    bool locked_ = false;
};

int64_t timespec_to_ns(const plyfs_fuse_timespec &ts, int64_t fallback_sec) noexcept {
    if (ts.tv_sec != 0 || ts.tv_nsec != 0) {
        return ts.tv_sec * 1000000000LL + ts.tv_nsec;
    }
    if (fallback_sec != 0) {
        return fallback_sec * 1000000000LL;
    }
    return 0;
}

void fuse_stat_to_posix_stat(const plyfs_fuse_stat &fst, plyfs::PosixStat *out) noexcept {
    if (!out) return;
    *out = plyfs::PosixStat{};
    out->ino = fst.st_ino;
    out->mode = fst.st_mode;
    out->nlink = fst.st_nlink ? fst.st_nlink : 1u;
    out->uid = fst.st_uid;
    out->gid = fst.st_gid;
    out->is_dir = S_ISDIR(fst.st_mode);
    out->is_symlink = S_ISLNK(fst.st_mode);
    out->size = (out->is_dir || fst.st_size < 0) ? 0ULL : static_cast<uint64_t>(fst.st_size);
    out->blocks = (fst.st_blocks > 0)
        ? static_cast<uint64_t>(fst.st_blocks)
        : ((out->size + 511ULL) / 512ULL);
    out->atime_ns = timespec_to_ns(fst.st_atim, fst.st_atime_sec);
    out->mtime_ns = timespec_to_ns(fst.st_mtim, fst.st_mtime_sec);
    out->ctime_ns = timespec_to_ns(fst.st_ctim, fst.st_ctime_sec);
}

struct ReaddirCollector {
    std::vector<plyfs::PosixDirEntry> *entries = nullptr;
    std::vector<size_t> missing_stat_indices;
};

int fuse_filler_common(void *buf,
                       const char *name,
                       const plyfs_fuse_stat *stbuf,
                       int64_t /*off*/,
                       unsigned int /*flags*/) {
    if (!buf || !name || name[0] == '\0') return 0;
    if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0) {
        return 0;
    }
    auto *col = static_cast<ReaddirCollector *>(buf);
    plyfs::PosixDirEntry de{};
    de.name = name;
    if (stbuf && stbuf->st_mode != 0) {
        plyfs::PosixStat pst{};
        fuse_stat_to_posix_stat(*stbuf, &pst);
        de.ino = pst.ino;
        de.mode = pst.mode;
        de.size = pst.size;
        de.atime_ns = pst.atime_ns;
        de.mtime_ns = pst.mtime_ns;
        de.ctime_ns = pst.ctime_ns;
        de.is_dir = pst.is_dir;
    } else {
        col->missing_stat_indices.push_back(col->entries->size());
    }
    col->entries->push_back(std::move(de));
    return 0;
}

int fuse_filler_v2(void *buf,
                   const char *name,
                   const plyfs_fuse_stat *stbuf,
                   int64_t off) {
    return fuse_filler_common(buf, name, stbuf, off, 0u);
}

} // namespace

extern "C" VFSBRIDGE_API struct plyfs_fuse_context *plyfs_fuse_get_context(void) {
    return &g_tls_fuse_ctx;
}

extern "C" VFSBRIDGE_API void *plyfs_fuse_get_dispatch_cookie(void) {
    return g_tls_fuse_dispatch_cookie;
}

namespace plyfs {

FuseOpsAdapter::FuseOpsAdapter(const plyfs_fuse_operations &ops,
                               FuseAdapterOptions options)
    : ops_(ops), options_(std::move(options)), private_data_(options_.user_data),
      pid_(current_pid()) {
    conn_.proto_major = 7;
    conn_.proto_minor = 31;
    conn_.max_write = 1024u * 1024u;
    conn_.max_read = 1024u * 1024u;
    conn_.max_readahead = 1024u * 1024u;
    conn_.time_gran = 1;

    cfg_.uid = options_.uid;
    cfg_.gid = options_.gid;
    cfg_.umask = options_.umask;

    if (ops_.init) {
        ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
        private_data_ = ops_.init(&conn_, &cfg_);
    }
}

FuseOpsAdapter::~FuseOpsAdapter() {
    if (ops_.destroy) {
        ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
        ops_.destroy(private_data_);
    }
    private_data_ = nullptr;
    if (options_.dispatch_cookie_destroy && options_.dispatch_cookie) {
        options_.dispatch_cookie_destroy(options_.dispatch_cookie);
        options_.dispatch_cookie = nullptr;
    }
}

int FuseOpsAdapter::call_getattr(const std::string &fuse_path,
                                 plyfs_fuse_stat *st_out,
                                 plyfs_fuse_file_info *fi) const {
    if (!st_out) return EINVAL;
    *st_out = plyfs_fuse_stat{};
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    if (ops_.getattr) {
        return fuse_rc_to_posix_errno(ops_.getattr(fuse_path.c_str(), st_out, fi));
    }
    if (ops_.getattr_v2) {
        return fuse_rc_to_posix_errno(ops_.getattr_v2(fuse_path.c_str(), st_out));
    }
    return ENOTSUP;
}

bool FuseOpsAdapter::normalize_fuse_path(const char *rel_path, std::string *out) const {
    return to_fuse_abs_path(rel_path, out, options_.enforce_windows_names);
}

bool FuseOpsAdapter::is_pending_unlink(const std::string &fuse_path) const {
    if (!options_.deferred_unlink_open_files) return false;
    std::lock_guard<std::mutex> lk(handle_mu_);
    return pending_unlinks_.find(fuse_path) != pending_unlinks_.end();
}

bool FuseOpsAdapter::resolve_existing_fuse_path(const char *rel_path, std::string *out) const {
    if (!normalize_fuse_path(rel_path, out)) return false;
    if (!options_.case_insensitive_lookup || *out == "/" || (!ops_.readdir && !ops_.readdir_v2)) {
        return true;
    }
    plyfs_fuse_stat probe{};
    if (call_getattr(*out, &probe, nullptr) == 0) {
        return true;
    }
    // Walk path components from "/" using case-insensitive ASCII matching.
    std::string cur = "/";
    size_t pos = 1;
    while (pos < out->size()) {
        size_t next = out->find('/', pos);
        const std::string comp = (next == std::string::npos)
            ? out->substr(pos)
            : out->substr(pos, next - pos);
        std::string cand = (cur == "/") ? ("/" + comp) : (cur + "/" + comp);
        if (call_getattr(cand, &probe, nullptr) == 0) {
            cur = std::move(cand);
        } else {
            std::vector<PosixDirEntry> entries;
            ReaddirCollector collector;
            collector.entries = &entries;
            plyfs_fuse_file_info dfi{};
            int drc = ENOTSUP;
            {
                ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
                ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
                bool opened = false;
                if (ops_.opendir) {
                    if (fuse_rc_to_posix_errno(ops_.opendir(cur.c_str(), &dfi)) == 0) {
                        opened = true;
                    }
                }
                if (ops_.readdir) {
                    drc = fuse_rc_to_posix_errno(ops_.readdir(cur.c_str(), &collector, fuse_filler_common, 0, &dfi, 0u));
                } else if (ops_.readdir_v2) {
                    drc = fuse_rc_to_posix_errno(ops_.readdir_v2(cur.c_str(), &collector, fuse_filler_v2, 0, &dfi));
                }
                if (opened && ops_.releasedir) {
                    ops_.releasedir(cur.c_str(), &dfi);
                }
            }
            if (drc != 0) return true;
            std::string matched;
            for (const auto &e : entries) {
                if (ascii_iequals(e.name, comp)) {
                    matched = e.name;
                    break;
                }
            }
            if (matched.empty()) return true;
            cur = (cur == "/") ? ("/" + matched) : (cur + "/" + matched);
        }
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    *out = std::move(cur);
    return true;
}

int FuseOpsAdapter::stat(const char *path, PosixStat *out) {
    if (!out) return EINVAL;
    std::string fp;
    if (!resolve_existing_fuse_path(path, &fp)) return EINVAL;
    if (is_pending_unlink(fp)) return ENOENT;
    plyfs_fuse_stat fst{};
    const int rc = call_getattr(fp, &fst, nullptr);
    if (rc != 0) return rc;
    fuse_stat_to_posix_stat(fst, out);
    return 0;
}

int FuseOpsAdapter::open(const char *path, bool writeable, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (writeable && options_.read_only) return EROFS;

    std::string fp;
    if (!resolve_existing_fuse_path(path, &fp)) return EINVAL;
    if (is_pending_unlink(fp)) return ENOENT;
    auto handle = std::make_unique<OpenFuseHandle>();
    handle->fuse_path = fp;
    handle->fi.flags = writeable ? PLYFS_O_RDWR : PLYFS_O_RDONLY;

    if (ops_.open) {
        ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
        ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
        const int rc = fuse_rc_to_posix_errno(ops_.open(fp.c_str(), &handle->fi));
        if (rc != 0) return rc;
    } else {
        // Stateless FUSE filesystems may omit `open`; verify existence via `getattr`.
        plyfs_fuse_stat fst{};
        const int rc = call_getattr(fp, &fst, nullptr);
        if (rc != 0) return rc;
        if (S_ISDIR(fst.st_mode)) return EISDIR;
    }

    if (options_.deferred_unlink_open_files) {
        std::lock_guard<std::mutex> lk(handle_mu_);
        ++open_path_counts_[fp];
    }
    *fh_out = handle.release();
    return 0;
}

int FuseOpsAdapter::create(const char *path, uint32_t mode, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (options_.read_only) return EROFS;
    if (!ops_.create && !ops_.mknod) return ENOTSUP;

    std::string fp;
    if (!normalize_fuse_path(path, &fp)) return EINVAL;
    auto handle = std::make_unique<OpenFuseHandle>();
    handle->fuse_path = fp;
#ifdef _WIN32
    handle->fi.flags = O_RDWR | O_CREAT | O_TRUNC;
#else
    handle->fi.flags = PLYFS_O_RDWR | PLYFS_O_CREAT | PLYFS_O_TRUNC;
#endif

    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    int rc = 0;
    if (ops_.create) {
        rc = fuse_rc_to_posix_errno(
            ops_.create(fp.c_str(), S_IFREG | (mode & 07777u), &handle->fi));
    } else {
        rc = fuse_rc_to_posix_errno(
            ops_.mknod(fp.c_str(), S_IFREG | (mode & 07777u), 0));
        if (rc == 0 && ops_.open) {
            rc = fuse_rc_to_posix_errno(ops_.open(fp.c_str(), &handle->fi));
        }
    }
    if (rc != 0) return rc;

    if (options_.deferred_unlink_open_files) {
        std::lock_guard<std::mutex> lk(handle_mu_);
        pending_unlinks_.erase(fp);
        ++open_path_counts_[fp];
    }
    *fh_out = handle.release();
    return 0;
}

int FuseOpsAdapter::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh || (!buf && size > 0)) return EINVAL;
    if (!ops_.read) return ENOTSUP;
    if (size == 0) return 0;
    if (offset > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return EINVAL;

    auto *handle = static_cast<OpenFuseHandle *>(fh);
    // Clamp single FUSE read call to INT_MAX since FUSE `read` returns `int`
    const size_t clamped = std::min<size_t>(size, static_cast<size_t>(std::numeric_limits<int>::max()));

    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    const int rc = ops_.read(handle->fuse_path.c_str(),
                             static_cast<char *>(buf),
                             clamped,
                             static_cast<int64_t>(offset),
                             &handle->fi);
    if (rc < 0) return -rc;
    if (bytes_read) *bytes_read = static_cast<size_t>(rc);
    return 0;
}

int FuseOpsAdapter::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (bytes_written) *bytes_written = 0;
    if (options_.read_only) return EROFS;
    if (!fh || (!buf && size > 0)) return EINVAL;
    if (!ops_.write) return ENOTSUP;
    if (size == 0) return 0;
    if (offset > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return EINVAL;

    auto *handle = static_cast<OpenFuseHandle *>(fh);
    const size_t clamped = std::min<size_t>(size, static_cast<size_t>(std::numeric_limits<int>::max()));

    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    const int rc = ops_.write(handle->fuse_path.c_str(),
                              static_cast<const char *>(buf),
                              clamped,
                              static_cast<int64_t>(offset),
                              &handle->fi);
    if (rc < 0) return -rc;
    if (bytes_written) *bytes_written = static_cast<size_t>(rc);
    return 0;
}

int FuseOpsAdapter::close(void *fh) {
    if (!fh) return 0;
    std::unique_ptr<OpenFuseHandle> handle(static_cast<OpenFuseHandle *>(fh));
    int release_rc = 0;
    if (ops_.release) {
        ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
        ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
        release_rc = fuse_rc_to_posix_errno(ops_.release(handle->fuse_path.c_str(), &handle->fi));
    }
    bool run_deferred_unlink = false;
    if (options_.deferred_unlink_open_files) {
        std::lock_guard<std::mutex> lk(handle_mu_);
        auto it = open_path_counts_.find(handle->fuse_path);
        if (it != open_path_counts_.end()) {
            if (it->second <= 1u) {
                open_path_counts_.erase(it);
                if (pending_unlinks_.erase(handle->fuse_path) > 0) {
                    run_deferred_unlink = true;
                }
            } else {
                --it->second;
            }
        }
    }
    if (run_deferred_unlink && ops_.unlink) {
        ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
        ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
        (void)ops_.unlink(handle->fuse_path.c_str());
    }
    return release_rc;
}

int FuseOpsAdapter::readdir(const char *path, std::vector<PosixDirEntry> *out) {
    if (!out) return EINVAL;
    out->clear();
    if (!ops_.readdir && !ops_.readdir_v2) return ENOTSUP;

    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    plyfs_fuse_file_info fi{};
    ReaddirCollector collector;
    collector.entries = out;

    int rc = 0;
    bool dir_opened = false;
    {
        ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
        ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
        if (ops_.opendir) {
            rc = fuse_rc_to_posix_errno(ops_.opendir(fp.c_str(), &fi));
            if (rc != 0) {
                out->clear();
                return rc;
            }
            dir_opened = true;
        }
        if (ops_.readdir) {
            rc = fuse_rc_to_posix_errno(
                ops_.readdir(fp.c_str(), &collector, &fuse_filler_common, 0, &fi,
                             PLYFS_FUSE_READDIR_PLUS));
        } else {
            rc = fuse_rc_to_posix_errno(
                ops_.readdir_v2(fp.c_str(), &collector, &fuse_filler_v2, 0, &fi));
        }
        if (dir_opened && ops_.releasedir) {
            ops_.releasedir(fp.c_str(), &fi);
        }
    }
    if (rc != 0) {
        out->clear();
        return rc;
    }

    // Backfill metadata via `getattr` for entries where FUSE readdir passed stbuf == nullptr
    for (size_t idx : collector.missing_stat_indices) {
        auto &de = (*out)[idx];
        std::string child = (fp == "/") ? ("/" + de.name) : (fp + "/" + de.name);
        plyfs_fuse_stat fst{};
        if (call_getattr(child, &fst, nullptr) == 0) {
            PosixStat pst{};
            fuse_stat_to_posix_stat(fst, &pst);
            de.ino = pst.ino;
            de.mode = pst.mode;
            de.size = pst.size;
            de.atime_ns = pst.atime_ns;
            de.mtime_ns = pst.mtime_ns;
            de.ctime_ns = pst.ctime_ns;
            de.is_dir = pst.is_dir;
        }
    }
    return 0;
}

int FuseOpsAdapter::mkdir(const char *path, uint32_t mode) {
    if (options_.read_only) return EROFS;
    if (!ops_.mkdir) return ENOTSUP;
    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.mkdir(fp.c_str(), mode));
}

int FuseOpsAdapter::unlink(const char *path) {
    if (options_.read_only) return EROFS;
    if (!ops_.unlink) return ENOTSUP;
    std::string fp;
    if (!resolve_existing_fuse_path(path, &fp)) return EINVAL;
    if (options_.deferred_unlink_open_files) {
        std::lock_guard<std::mutex> lk(handle_mu_);
        auto it = open_path_counts_.find(fp);
        if (it != open_path_counts_.end() && it->second > 0) {
            pending_unlinks_.insert(fp);
            return 0;
        }
    }
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.unlink(fp.c_str()));
}

int FuseOpsAdapter::rmdir(const char *path) {
    if (options_.read_only) return EROFS;
    if (!ops_.rmdir) return ENOTSUP;
    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.rmdir(fp.c_str()));
}

int FuseOpsAdapter::rename(const char *from, const char *to) {
    if (options_.read_only) return EROFS;
    if (!ops_.rename) return ENOTSUP;
    std::string fp_from;
    std::string fp_to;
    if (!to_fuse_abs_path(from, &fp_from) || !to_fuse_abs_path(to, &fp_to)) return EINVAL;
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.rename(fp_from.c_str(), fp_to.c_str(), 0u));
}

int FuseOpsAdapter::truncate(const char *path, uint64_t size) {
    if (options_.read_only) return EROFS;
    if (!ops_.truncate) return ENOTSUP;
    if (size > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return EINVAL;
    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.truncate(fp.c_str(), static_cast<int64_t>(size), nullptr));
}

int FuseOpsAdapter::ftruncate(void *fh, uint64_t size) {
    if (options_.read_only) return EROFS;
    if (!fh) return EINVAL;
    if (!ops_.truncate) return ENOTSUP;
    if (size > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return EINVAL;
    auto *handle = static_cast<OpenFuseHandle *>(fh);
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(
        ops_.truncate(handle->fuse_path.c_str(), static_cast<int64_t>(size), &handle->fi));
}

int FuseOpsAdapter::flush(void *fh) {
    if (!fh) return 0;
    if (!ops_.flush) return 0;
    auto *handle = static_cast<OpenFuseHandle *>(fh);
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.flush(handle->fuse_path.c_str(), &handle->fi));
}

int FuseOpsAdapter::fsync(void *fh, bool datasync) {
    if (!fh) return 0;
    if (!ops_.fsync) return 0;
    auto *handle = static_cast<OpenFuseHandle *>(fh);
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(
        ops_.fsync(handle->fuse_path.c_str(), datasync ? 1 : 0, &handle->fi));
}

int FuseOpsAdapter::chmod(const char *path, uint32_t mode) {
    if (options_.read_only) return EROFS;
    if (!ops_.chmod) return ENOTSUP;
    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.chmod(fp.c_str(), mode, nullptr));
}

int FuseOpsAdapter::chown(const char *path, uint32_t uid, uint32_t gid) {
    if (options_.read_only) return EROFS;
    if (!ops_.chown) return ENOTSUP;
    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.chown(fp.c_str(), uid, gid, nullptr));
}

int FuseOpsAdapter::utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) {
    if (options_.read_only) return EROFS;
    if (!ops_.utimens) return ENOTSUP;
    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    auto to_ts = [](int64_t ns) -> plyfs_fuse_timespec {
        plyfs_fuse_timespec ts{};
        if (ns == kPosixUtimeOmit) {
            ts.tv_nsec = PLYFS_UTIME_OMIT;
        } else if (ns == kPosixUtimeNow) {
            ts.tv_nsec = PLYFS_UTIME_NOW;
        } else {
            ts.tv_sec = ns / 1000000000LL;
            ts.tv_nsec = ns % 1000000000LL;
            if (ts.tv_nsec < 0) {
                ts.tv_sec -= 1;
                ts.tv_nsec += 1000000000LL;
            }
        }
        return ts;
    };
    plyfs_fuse_timespec tv[2]{to_ts(atime_ns), to_ts(mtime_ns)};
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.utimens(fp.c_str(), tv, nullptr));
}

int FuseOpsAdapter::statfs(PosixStatVfs *out) {
    if (!out) return EINVAL;
    if (!ops_.statfs) return ENOTSUP;
    plyfs_fuse_statvfs st{};
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    const int rc = fuse_rc_to_posix_errno(ops_.statfs("/", &st));
    if (rc != 0) return rc;
    out->bsize = st.f_bsize ? st.f_bsize : 4096ULL;
    out->frsize = st.f_frsize ? st.f_frsize : out->bsize;
    out->blocks = st.f_blocks;
    out->bfree = st.f_bfree;
    out->bavail = st.f_bavail;
    out->files = st.f_files;
    out->ffree = st.f_ffree;
    out->favail = st.f_favail;
    out->namemax = st.f_namemax ? st.f_namemax : 255ULL;
    return 0;
}

int FuseOpsAdapter::access(const char *path, int mask) {
    if (options_.read_only && (mask & PLYFS_W_OK) != 0) return EROFS;
    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    if (!ops_.access) {
        plyfs_fuse_stat fst{};
        return call_getattr(fp, &fst, nullptr);
    }
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.access(fp.c_str(), mask));
}

int FuseOpsAdapter::link(const char *target, const char *linkpath) {
    if (options_.read_only) return EROFS;
    if (!ops_.link) return ENOTSUP;
    std::string fp_target;
    std::string fp_link;
    if (!to_fuse_abs_path(target, &fp_target) || !to_fuse_abs_path(linkpath, &fp_link)) return EINVAL;
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.link(fp_target.c_str(), fp_link.c_str()));
}

int FuseOpsAdapter::symlink(const char *target, const char *linkpath) {
    if (options_.read_only) return EROFS;
    if (!ops_.symlink) return ENOTSUP;
    if (!target) return EINVAL;
    std::string fp_link;
    if (!to_fuse_abs_path(linkpath, &fp_link)) return EINVAL;
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    return fuse_rc_to_posix_errno(ops_.symlink(target, fp_link.c_str()));
}

int FuseOpsAdapter::readlink(const char *path, std::string *target_out) {
    if (!target_out) return EINVAL;
    target_out->clear();
    if (!ops_.readlink) return ENOTSUP;
    std::string fp;
    if (!to_fuse_abs_path(path, &fp)) return EINVAL;
    std::vector<char> buf(4096, '\0');
    ScopedOptionalLock lk(call_mu_, options_.serialize_calls);
    ScopedFuseContext ctx(options_.uid, options_.gid, pid_, private_data_, options_.umask, options_.dispatch_cookie);
    const int rc = fuse_rc_to_posix_errno(ops_.readlink(fp.c_str(), buf.data(), buf.size()));
    if (rc != 0) return rc;
    buf.back() = '\0';
    *target_out = std::string(buf.data());
    return 0;
}

std::unique_ptr<Backend> make_fuse_backend(const plyfs_fuse_operations &ops,
                                           FuseAdapterOptions options) {
    return std::make_unique<PosixBackendAdapter>(
        std::make_unique<FuseOpsAdapter>(ops, std::move(options)));
}

} // namespace plyfs
