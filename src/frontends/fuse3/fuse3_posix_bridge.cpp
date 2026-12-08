#include "fuse3_posix_bridge.h"

#include "vfsbridge/plyfs_path.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace plyfs_fuse {
namespace {

struct PosixDirHandle {
    std::string rel_path;
};

Fuse3PosixBridgeContext *current_bridge_ctx() noexcept {
    struct fuse_context *fc = fuse_get_context();
    return fc ? static_cast<Fuse3PosixBridgeContext *>(fc->private_data) : nullptr;
}

int to_neg_errno(int rc) noexcept {
    if (rc == 0) return 0;
    return rc > 0 ? -rc : rc;
}

bool normalize_fuse_rel_path(const char *path, std::string *rel_out) {
    if (!path || !rel_out) return false;
    return plyfs::sanitize_relative_vfs_path(path, rel_out, /*enforce_windows_rules=*/false);
}

void split_ns_timespec(int64_t ns, struct timespec *out) noexcept {
    if (!out) return;
    if (ns == 0) {
        out->tv_sec = 0;
        out->tv_nsec = 0;
        return;
    }
    int64_t sec = ns / 1000000000LL;
    int64_t rem = ns % 1000000000LL;
    if (rem < 0) {
        sec -= 1;
        rem += 1000000000LL;
    }
    out->tv_sec = static_cast<time_t>(sec);
    out->tv_nsec = static_cast<long>(rem);
}

int64_t timespec_to_posix_ns(const struct timespec &ts) noexcept {
    if (ts.tv_nsec == UTIME_NOW) return plyfs::kPosixUtimeNow;
    if (ts.tv_nsec == UTIME_OMIT) return plyfs::kPosixUtimeOmit;
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL +
           static_cast<int64_t>(ts.tv_nsec);
}

void fill_stat_from_posix(const plyfs::PosixStat &pst,
                          const Fuse3PosixBridgeContext *ctx,
                          struct stat *st) noexcept {
    std::memset(st, 0, sizeof(*st));
    st->st_ino = pst.ino != 0 ? static_cast<ino_t>(pst.ino) : static_cast<ino_t>(1);

    uint32_t mode = pst.mode;
    if ((mode & S_IFMT) == 0) {
        if (pst.is_dir) {
            mode = S_IFDIR | (mode ? (mode & 07777u) : 0555u);
        } else if (pst.is_symlink) {
            mode = S_IFLNK | (mode ? (mode & 07777u) : 0777u);
        } else {
            mode = S_IFREG | (mode ? (mode & 07777u) : 0444u);
        }
    }
    if (ctx && ctx->read_only) {
        mode &= ~static_cast<uint32_t>(0222u);
    }
    st->st_mode = static_cast<mode_t>(mode);
    st->st_nlink = pst.nlink > 0
        ? static_cast<nlink_t>(pst.nlink)
        : static_cast<nlink_t>(pst.is_dir ? 2u : 1u);

    if (ctx && ctx->inherit_caller_owner && pst.uid == 0 && pst.gid == 0) {
        st->st_uid = ctx->caller_uid;
        st->st_gid = ctx->caller_gid;
    } else {
        st->st_uid = static_cast<uid_t>(pst.uid);
        st->st_gid = static_cast<gid_t>(pst.gid);
    }

    st->st_size = pst.is_dir ? 0 : static_cast<off_t>(pst.size);
    st->st_blksize = 4096;
    st->st_blocks = pst.blocks > 0
        ? static_cast<blkcnt_t>(pst.blocks)
        : static_cast<blkcnt_t>((pst.size + 511ULL) / 512ULL);

    split_ns_timespec(pst.atime_ns, &st->st_atim);
    split_ns_timespec(pst.mtime_ns, &st->st_mtim);
    split_ns_timespec(pst.ctime_ns, &st->st_ctim);
}

void fill_stat_from_dir_entry(const plyfs::PosixDirEntry &de,
                              const Fuse3PosixBridgeContext *ctx,
                              struct stat *st) noexcept {
    plyfs::PosixStat pst{};
    pst.ino = de.ino;
    pst.mode = de.mode;
    pst.size = de.size;
    pst.atime_ns = de.atime_ns;
    pst.mtime_ns = de.mtime_ns;
    pst.ctime_ns = de.ctime_ns;
    pst.is_dir = de.is_dir || S_ISDIR(de.mode);
    pst.is_symlink = S_ISLNK(de.mode);
    pst.nlink = pst.is_dir ? 2u : 1u;
    fill_stat_from_posix(pst, ctx, st);
}

double resolve_cache_timeout(double configured) noexcept {
    double timeout = configured;
    if (timeout < 0.0) {
        timeout = 0.0;
        if (const char *env = std::getenv("PLYFS_FUSE_CACHE_TIMEOUT_SEC")) {
            char *end = nullptr;
            const double parsed = std::strtod(env, &end);
            if (end && end != env && *end == '\0' && std::isfinite(parsed) && parsed >= 0.0) {
                timeout = parsed;
            }
        }
    }
    if (!std::isfinite(timeout) || timeout < 0.0) timeout = 0.0;
    if (timeout > 86400.0) timeout = 86400.0;
    return timeout;
}

std::string sanitize_fs_name(std::string s) {
    for (char &c : s) {
        if (c == ',' || c == '\n' || c == '\r' || c == '\0') {
            c = '_';
        }
    }
    return s.empty() ? std::string("plyfs") : s;
}

bool create_dir_if_missing(const std::string &path, bool *created_leaf_out, std::string *err_out) {
    if (created_leaf_out) *created_leaf_out = false;
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            if (err_out) *err_out = "mount target exists and is not a directory: " + path;
            return false;
        }
        return true;
    }
    if (errno != ENOENT) {
        if (err_out) *err_out = "cannot stat mount target '" + path + "': " + std::strerror(errno);
        return false;
    }
    if (::mkdir(path.c_str(), 0755) == 0) {
        if (created_leaf_out) *created_leaf_out = true;
        return true;
    }
    if (errno == EEXIST) {
        if (::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            return true;
        }
    }
    if (err_out) *err_out = "failed to create mount target '" + path + "': " + std::strerror(errno);
    return false;
}

bool run_argv_quiet(const char *prog, const char *arg1, const char *arg2) noexcept {
    const pid_t pid = ::fork();
    if (pid < 0) return false;
    if (pid == 0) {
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) ::close(devnull);
        }
        const char *argv[] = {prog, arg1, arg2, nullptr};
        ::execvp(prog, const_cast<char *const *>(argv));
        _exit(127);
    }
    int status = 0;
    for (;;) {
        const pid_t w = ::waitpid(pid, &status, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        break;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

bool wait_thread_exit_ms(Fuse3PosixBridgeContext *ctx, uint32_t ms) {
    if (!ctx) return true;
    std::unique_lock<std::mutex> lk(ctx->ready_mu);
    return ctx->ready_cv.wait_for(lk, std::chrono::milliseconds(ms),
                                  [&]() { return ctx->exited; });
}

uint64_t register_open_handle(Fuse3PosixBridgeContext *ctx,
                              void *fs_fh,
                              const std::string &rel_path) {
    std::lock_guard<std::mutex> lk(ctx->handle_mu);
    const uint64_t id = ctx->next_fh++;
    if (ctx->next_fh == 0) ctx->next_fh = 1;
    ctx->handles.emplace(id, Fuse3PosixBridgeContext::OpenHandleEntry{fs_fh, rel_path});
    return id;
}

bool lookup_open_handle(Fuse3PosixBridgeContext *ctx,
                        uint64_t id,
                        Fuse3PosixBridgeContext::OpenHandleEntry *out) {
    if (!ctx || id == 0) return false;
    std::lock_guard<std::mutex> lk(ctx->handle_mu);
    auto it = ctx->handles.find(id);
    if (it == ctx->handles.end()) return false;
    if (out) *out = it->second;
    return true;
}

bool erase_open_handle(Fuse3PosixBridgeContext *ctx,
                       uint64_t id,
                       Fuse3PosixBridgeContext::OpenHandleEntry *out) {
    if (!ctx || id == 0) return false;
    std::lock_guard<std::mutex> lk(ctx->handle_mu);
    auto it = ctx->handles.find(id);
    if (it == ctx->handles.end()) return false;
    if (out) *out = std::move(it->second);
    ctx->handles.erase(it);
    return true;
}

void *op_init(struct fuse_conn_info * /*conn*/, struct fuse_config *cfg) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (cfg) {
        const double t = resolve_cache_timeout(ctx ? ctx->kernel_cache_timeout_sec : 0.0);
        cfg->entry_timeout = t;
        cfg->attr_timeout = t;
        cfg->negative_timeout = t;
        cfg->use_ino = 0;
    }
    if (ctx) {
        std::lock_guard<std::mutex> lk(ctx->ready_mu);
        ctx->ready = true;
        ctx->ready_cv.notify_all();
    }
    return ctx;
}

void op_destroy(void * /*private_data*/) {}

int op_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    if (!stbuf) return -EINVAL;
    std::memset(stbuf, 0, sizeof(*stbuf));
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;

    std::string rel;
    if (path && path[0] != '\0') {
        if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    } else if (fi && fi->fh != 0) {
        Fuse3PosixBridgeContext::OpenHandleEntry entry;
        if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;
        rel = entry.rel_path;
    } else {
        return -EINVAL;
    }

    plyfs::PosixStat pst{};
    const int rc = ctx->fs->stat(rel.c_str(), &pst);
    if (rc != 0) return to_neg_errno(rc);
    fill_stat_from_posix(pst, ctx, stbuf);
    return 0;
}

int op_readlink(const char *path, char *buf, size_t size) {
    if (!buf || size == 0) return -EINVAL;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    std::string target;
    const int rc = ctx->fs->readlink(rel.c_str(), &target);
    if (rc != 0) return to_neg_errno(rc);
    const size_t n = (std::min)(target.size(), size - 1);
    if (n > 0) std::memcpy(buf, target.data(), n);
    buf[n] = '\0';
    return 0;
}

int op_opendir(const char *path, struct fuse_file_info *fi) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs || !path) return -EIO;
    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    plyfs::PosixStat pst{};
    const int rc = ctx->fs->stat(rel.c_str(), &pst);
    if (rc != 0) return to_neg_errno(rc);
    if (!pst.is_dir && !S_ISDIR(pst.mode)) return -ENOTDIR;
    if (fi) {
        auto *dh = new PosixDirHandle{std::move(rel)};
        fi->fh = reinterpret_cast<uint64_t>(dh);
    }
    return 0;
}

int op_readdir(const char *path,
               void *buf,
               fuse_fill_dir_t filler,
               off_t /*offset*/,
               struct fuse_file_info *fi,
               enum fuse_readdir_flags /*flags*/) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs || !filler) return -EIO;

    std::string rel;
    if (path && path[0] != '\0') {
        if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    } else if (fi && fi->fh != 0) {
        rel = reinterpret_cast<PosixDirHandle *>(fi->fh)->rel_path;
    } else {
        return -EINVAL;
    }

    std::vector<plyfs::PosixDirEntry> entries;
    const int rc = ctx->fs->readdir(rel.c_str(), &entries);
    if (rc != 0) return to_neg_errno(rc);

    const auto ff_none = static_cast<enum fuse_fill_dir_flags>(0);

    if (filler(buf, ".", nullptr, 0, ff_none) != 0) return -ENOMEM;
    if (filler(buf, "..", nullptr, 0, ff_none) != 0) return -ENOMEM;

    for (const auto &e : entries) {
        if (e.name == "." || e.name == "..") continue;
        if (!plyfs::is_safe_vfs_entry_name(e.name, /*enforce_windows_rules=*/false)) {
            continue;
        }
        if (e.mode != 0 || e.is_dir) {
            struct stat est{};
            fill_stat_from_dir_entry(e, ctx, &est);
            if (filler(buf, e.name.c_str(), &est, 0, ff_none) != 0) {
                return -ENOMEM;
            }
        } else {
            if (filler(buf, e.name.c_str(), nullptr, 0, ff_none) != 0) {
                return -ENOMEM;
            }
        }
    }
    return 0;
}

int op_releasedir(const char * /*path*/, struct fuse_file_info *fi) {
    if (fi && fi->fh != 0) {
        delete reinterpret_cast<PosixDirHandle *>(fi->fh);
        fi->fh = 0;
    }
    return 0;
}

int op_open(const char *path, struct fuse_file_info *fi) {
    if (!fi) return -EINVAL;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;

    const bool writeable =
        ((fi->flags & O_ACCMODE) != O_RDONLY) || ((fi->flags & O_TRUNC) != 0);
    if (writeable && ctx->read_only) {
        return -EROFS;
    }

    void *fs_fh = nullptr;
    const int rc = ctx->fs->open(rel.c_str(), writeable, &fs_fh);
    if (rc != 0) return to_neg_errno(rc);

    if (writeable && (fi->flags & O_TRUNC) != 0) {
        int trc = ctx->fs->ftruncate(fs_fh, 0);
        if (trc == ENOTSUP) {
            trc = ctx->fs->truncate(rel.c_str(), 0);
        }
        if (trc != 0) {
            ctx->fs->close(fs_fh);
            return to_neg_errno(trc);
        }
    }

    fi->fh = register_open_handle(ctx, fs_fh, rel);
    return 0;
}

int op_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    if (!fi) return -EINVAL;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;

    void *fs_fh = nullptr;
    const int rc = ctx->fs->create(rel.c_str(), static_cast<uint32_t>(mode & 07777u), &fs_fh);
    if (rc != 0) return to_neg_errno(rc);

    fi->fh = register_open_handle(ctx, fs_fh, rel);
    return 0;
}

int op_read(const char * /*path*/,
            char *buf,
            size_t size,
            off_t offset,
            struct fuse_file_info *fi) {
    if (offset < 0 || !fi || fi->fh == 0) return -EBADF;
    if (size > 0 && !buf) return -EINVAL;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;

    Fuse3PosixBridgeContext::OpenHandleEntry entry;
    if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;

    const size_t capped = (std::min)(size, static_cast<size_t>(INT_MAX));
    size_t got = 0;
    const int rc = ctx->fs->read(entry.fs_fh, buf, capped, static_cast<uint64_t>(offset), &got);
    if (rc != 0) return to_neg_errno(rc);
    return static_cast<int>((std::min)(got, static_cast<size_t>(INT_MAX)));
}

int op_write(const char * /*path*/,
             const char *buf,
             size_t size,
             off_t offset,
             struct fuse_file_info *fi) {
    if (offset < 0 || !fi || fi->fh == 0) return -EBADF;
    if (size > 0 && !buf) return -EINVAL;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;

    Fuse3PosixBridgeContext::OpenHandleEntry entry;
    if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;

    const size_t capped = (std::min)(size, static_cast<size_t>(INT_MAX));
    size_t wrote = 0;
    const int rc = ctx->fs->write(entry.fs_fh, buf, capped, static_cast<uint64_t>(offset), &wrote);
    if (rc != 0) return to_neg_errno(rc);
    return static_cast<int>((std::min)(wrote, static_cast<size_t>(INT_MAX)));
}

int op_flush(const char * /*path*/, struct fuse_file_info *fi) {
    if (!fi || fi->fh == 0) return 0;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    Fuse3PosixBridgeContext::OpenHandleEntry entry;
    if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;
    return to_neg_errno(ctx->fs->flush(entry.fs_fh));
}

int op_fsync(const char * /*path*/, int datasync, struct fuse_file_info *fi) {
    if (!fi || fi->fh == 0) return 0;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    Fuse3PosixBridgeContext::OpenHandleEntry entry;
    if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;
    return to_neg_errno(ctx->fs->fsync(entry.fs_fh, datasync != 0));
}

int op_release(const char * /*path*/, struct fuse_file_info *fi) {
    if (!fi || fi->fh == 0) return 0;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    Fuse3PosixBridgeContext::OpenHandleEntry entry;
    if (!erase_open_handle(ctx, fi->fh, &entry)) return 0;
    fi->fh = 0;
    return to_neg_errno(ctx->fs->close(entry.fs_fh));
}

int op_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
    if (size < 0) return -EINVAL;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;

    if (fi && fi->fh != 0) {
        Fuse3PosixBridgeContext::OpenHandleEntry entry;
        if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;
        const int frc = ctx->fs->ftruncate(entry.fs_fh, static_cast<uint64_t>(size));
        if (frc != ENOTSUP) return to_neg_errno(frc);
        const std::string &target = (path && path[0] != '\0') ? std::string(path) : entry.rel_path;
        std::string rel;
        if (!normalize_fuse_rel_path(target.c_str(), &rel)) return -EINVAL;
        return to_neg_errno(ctx->fs->truncate(rel.c_str(), static_cast<uint64_t>(size)));
    }

    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    return to_neg_errno(ctx->fs->truncate(rel.c_str(), static_cast<uint64_t>(size)));
}

int op_mkdir(const char *path, mode_t mode) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    return to_neg_errno(ctx->fs->mkdir(rel.c_str(), static_cast<uint32_t>(mode & 07777u)));
}

int op_unlink(const char *path) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    return to_neg_errno(ctx->fs->unlink(rel.c_str()));
}

int op_rmdir(const char *path) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    return to_neg_errno(ctx->fs->rmdir(rel.c_str()));
}

int op_rename(const char *from, const char *to, unsigned int flags) {
    if (flags != 0u) return -EINVAL;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel_from;
    std::string rel_to;
    if (!normalize_fuse_rel_path(from, &rel_from) ||
        !normalize_fuse_rel_path(to, &rel_to)) {
        return -EINVAL;
    }
    return to_neg_errno(ctx->fs->rename(rel_from.c_str(), rel_to.c_str()));
}

int op_link(const char *target, const char *linkpath) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel_target;
    std::string rel_link;
    if (!normalize_fuse_rel_path(target, &rel_target) ||
        !normalize_fuse_rel_path(linkpath, &rel_link)) {
        return -EINVAL;
    }
    return to_neg_errno(ctx->fs->link(rel_target.c_str(), rel_link.c_str()));
}

int op_symlink(const char *target, const char *linkpath) {
    if (!target) return -EINVAL;
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel_link;
    if (!normalize_fuse_rel_path(linkpath, &rel_link)) return -EINVAL;
    return to_neg_errno(ctx->fs->symlink(target, rel_link.c_str()));
}

int op_chmod(const char *path, mode_t mode, struct fuse_file_info *fi) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel;
    if (path && path[0] != '\0') {
        if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    } else if (fi && fi->fh != 0) {
        Fuse3PosixBridgeContext::OpenHandleEntry entry;
        if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;
        rel = entry.rel_path;
    } else {
        return -EINVAL;
    }
    return to_neg_errno(ctx->fs->chmod(rel.c_str(), static_cast<uint32_t>(mode & 07777u)));
}

int op_chown(const char *path, uid_t uid, gid_t gid, struct fuse_file_info *fi) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel;
    if (path && path[0] != '\0') {
        if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    } else if (fi && fi->fh != 0) {
        Fuse3PosixBridgeContext::OpenHandleEntry entry;
        if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;
        rel = entry.rel_path;
    } else {
        return -EINVAL;
    }
    return to_neg_errno(ctx->fs->chown(rel.c_str(),
                                       static_cast<uint32_t>(uid),
                                       static_cast<uint32_t>(gid)));
}

int op_utimens(const char *path, const struct timespec tv[2], struct fuse_file_info *fi) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only) return -EROFS;
    std::string rel;
    if (path && path[0] != '\0') {
        if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    } else if (fi && fi->fh != 0) {
        Fuse3PosixBridgeContext::OpenHandleEntry entry;
        if (!lookup_open_handle(ctx, fi->fh, &entry)) return -EBADF;
        rel = entry.rel_path;
    } else {
        return -EINVAL;
    }
    const int64_t atime_ns = tv ? timespec_to_posix_ns(tv[0]) : plyfs::kPosixUtimeNow;
    const int64_t mtime_ns = tv ? timespec_to_posix_ns(tv[1]) : plyfs::kPosixUtimeNow;
    return to_neg_errno(ctx->fs->utimens(rel.c_str(), atime_ns, mtime_ns));
}

int op_statfs(const char * /*path*/, struct statvfs *stbuf) {
    if (!stbuf) return -EINVAL;
    std::memset(stbuf, 0, sizeof(*stbuf));
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;

    plyfs::PosixStatVfs psv{};
    const int rc = ctx->fs->statfs(&psv);
    if (rc == 0) {
        stbuf->f_bsize = static_cast<unsigned long>(psv.bsize ? psv.bsize : 4096ULL);
        stbuf->f_frsize = static_cast<unsigned long>(psv.frsize ? psv.frsize : stbuf->f_bsize);
        stbuf->f_blocks = static_cast<fsblkcnt_t>(psv.blocks);
        stbuf->f_bfree = static_cast<fsblkcnt_t>(ctx->read_only ? 0ULL : psv.bfree);
        stbuf->f_bavail = static_cast<fsblkcnt_t>(ctx->read_only ? 0ULL : psv.bavail);
        stbuf->f_files = static_cast<fsfilcnt_t>(psv.files);
        stbuf->f_ffree = static_cast<fsfilcnt_t>(ctx->read_only ? 0ULL : psv.ffree);
        stbuf->f_favail = static_cast<fsfilcnt_t>(ctx->read_only ? 0ULL : psv.favail);
        stbuf->f_namemax = static_cast<unsigned long>(psv.namemax ? psv.namemax : 255ULL);
        if (ctx->read_only) stbuf->f_flag |= ST_RDONLY;
        return 0;
    }
    if (rc == ENOTSUP) {
        stbuf->f_bsize = 4096;
        stbuf->f_frsize = 4096;
        stbuf->f_blocks = 1024ULL * 1024ULL;
        stbuf->f_bfree = ctx->read_only ? 0 : 1024ULL * 1024ULL;
        stbuf->f_bavail = ctx->read_only ? 0 : 1024ULL * 1024ULL;
        stbuf->f_namemax = 255;
        if (ctx->read_only) stbuf->f_flag |= ST_RDONLY;
        return 0;
    }
    return to_neg_errno(rc);
}

int op_access(const char *path, int mask) {
    Fuse3PosixBridgeContext *ctx = current_bridge_ctx();
    if (!ctx || !ctx->fs) return -EIO;
    if (ctx->read_only && (mask & W_OK) != 0) {
        return -EROFS;
    }
    std::string rel;
    if (!normalize_fuse_rel_path(path, &rel)) return -EINVAL;
    const int rc = ctx->fs->access(rel.c_str(), mask);
    if (rc != ENOTSUP) return to_neg_errno(rc);

    plyfs::PosixStat pst{};
    const int src = ctx->fs->stat(rel.c_str(), &pst);
    if (src != 0) return to_neg_errno(src);
    if ((mask & X_OK) != 0 && (pst.mode & 0111u) == 0) {
        return -EACCES;
    }
    return 0;
}

int op_mknod(const char *, mode_t, dev_t) { return -ENOTSUP; }
int op_setxattr(const char *, const char *, const char *, size_t, int) { return -ENOTSUP; }
int op_removexattr(const char *, const char *) { return -ENOTSUP; }
int op_fallocate(const char *, int, off_t, off_t, struct fuse_file_info *) { return -ENOTSUP; }

} // namespace

void fill_posix_fuse_operations(struct fuse_operations *ops) {
    if (!ops) return;
    std::memset(ops, 0, sizeof(*ops));
    ops->init = op_init;
    ops->destroy = op_destroy;
    ops->getattr = op_getattr;
    ops->readlink = op_readlink;
    ops->opendir = op_opendir;
    ops->readdir = op_readdir;
    ops->releasedir = op_releasedir;
    ops->open = op_open;
    ops->create = op_create;
    ops->read = op_read;
    ops->write = op_write;
    ops->flush = op_flush;
    ops->fsync = op_fsync;
    ops->release = op_release;
    ops->truncate = op_truncate;
    ops->mkdir = op_mkdir;
    ops->unlink = op_unlink;
    ops->rmdir = op_rmdir;
    ops->rename = op_rename;
    ops->link = op_link;
    ops->symlink = op_symlink;
    ops->chmod = op_chmod;
    ops->chown = op_chown;
    ops->utimens = op_utimens;
    ops->statfs = op_statfs;
    ops->access = op_access;
    ops->mknod = op_mknod;
    ops->setxattr = op_setxattr;
    ops->removexattr = op_removexattr;
    ops->fallocate = op_fallocate;
}

Fuse3PosixMount::Fuse3PosixMount(std::unique_ptr<plyfs::PosixFsOps> fs,
                                 Fuse3PosixMountOptions opts)
    : fs_(std::move(fs)), opts_(std::move(opts)) {}

Fuse3PosixMount::~Fuse3PosixMount() {
    stop();
}

int Fuse3PosixMount::start() {
    if (running_.load(std::memory_order_acquire)) {
        return 0;
    }
    last_error_.clear();
    if (!fs_) {
        last_error_ = "null PosixFsOps";
        return EINVAL;
    }
    if (opts_.mount_point.empty()) {
        last_error_ = "mount_point is empty";
        return EINVAL;
    }
    if (!create_dir_if_missing(opts_.mount_point, &created_mount_dir_, &last_error_)) {
        return errno ? errno : EIO;
    }

    const bool effective_ro = opts_.read_only || fs_->is_readonly();
    ctx_ = std::make_unique<Fuse3PosixBridgeContext>();
    ctx_->fs = fs_.get();
    ctx_->read_only = effective_ro;
    ctx_->inherit_caller_owner = opts_.inherit_caller_owner;
    ctx_->caller_uid = ::geteuid();
    ctx_->caller_gid = ::getegid();
    ctx_->kernel_cache_timeout_sec = opts_.kernel_cache_timeout_sec;

    struct fuse_operations ops{};
    fill_posix_fuse_operations(&ops);

    const std::string fsname = sanitize_fs_name(opts_.fs_name);
    std::string opts_str = std::string(effective_ro ? "ro" : "rw") + ",fsname=" + fsname;
    if (opts_.allow_other) {
        opts_str += ",allow_other";
    }

    struct fuse_args args = FUSE_ARGS_INIT(0, nullptr);
    fuse_opt_add_arg(&args, fsname.c_str());
    fuse_opt_add_arg(&args, "-o");
    fuse_opt_add_arg(&args, opts_str.c_str());

    fuse_ = fuse_new(&args, &ops, sizeof(ops), ctx_.get());
    fuse_opt_free_args(&args);
    if (!fuse_) {
        last_error_ = "fuse_new failed";
        ctx_.reset();
        if (created_mount_dir_) {
            ::rmdir(opts_.mount_point.c_str());
            created_mount_dir_ = false;
        }
        return EIO;
    }

    if (fuse_mount(fuse_, opts_.mount_point.c_str()) != 0) {
        last_error_ = "fuse_mount failed for: " + opts_.mount_point;
        fuse_destroy(fuse_);
        fuse_ = nullptr;
        ctx_.reset();
        if (created_mount_dir_) {
            ::rmdir(opts_.mount_point.c_str());
            created_mount_dir_ = false;
        }
        return EIO;
    }

    try {
        mount_thread_ = std::thread([this]() {
            struct fuse_session *se = opts_.install_signal_handlers ? fuse_get_session(fuse_) : nullptr;
            const bool sig_ok = (se != nullptr && fuse_set_signal_handlers(se) == 0);
            const int rc = opts_.single_thread ? fuse_loop(fuse_) : fuse_loop_mt(fuse_, 0);
            if (sig_ok) {
                fuse_remove_signal_handlers(se);
            }
            {
                std::lock_guard<std::mutex> lk(ctx_->ready_mu);
                ctx_->loop_rc = rc;
                ctx_->exited = true;
                ctx_->ready_cv.notify_all();
            }
            running_.store(false, std::memory_order_release);
        });
    } catch (const std::exception &e) {
        last_error_ = e.what();
        fuse_unmount(fuse_);
        fuse_destroy(fuse_);
        fuse_ = nullptr;
        ctx_.reset();
        if (created_mount_dir_) {
            ::rmdir(opts_.mount_point.c_str());
            created_mount_dir_ = false;
        }
        return EAGAIN;
    }

    const int wrc = wait_ready(opts_.ready_timeout_ms);
    if (wrc != 0) {
        if (last_error_.empty()) {
            last_error_ = "timed out or exited before FUSE mount became ready";
        }
        stop();
        return wrc;
    }

    running_.store(true, std::memory_order_release);
    return 0;
}

int Fuse3PosixMount::wait_ready(uint32_t timeout_ms) {
    if (!ctx_) return EINVAL;
    std::unique_lock<std::mutex> lk(ctx_->ready_mu);
    const auto pred = [&]() { return ctx_->ready || ctx_->exited; };
    if (timeout_ms == 0) {
        ctx_->ready_cv.wait(lk, pred);
    } else if (!ctx_->ready_cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), pred)) {
        return ETIMEDOUT;
    }
    if (!ctx_->ready && ctx_->exited) {
        return ctx_->loop_rc != 0 ? EIO : ENOENT;
    }
    return 0;
}

void Fuse3PosixMount::stop() {
    running_.store(false, std::memory_order_release);

    if (fuse_) {
        fuse_exit(fuse_);
        if (mount_thread_.joinable() && !wait_thread_exit_ms(ctx_.get(), 50)) {
            run_argv_quiet("fusermount3", "-u", opts_.mount_point.c_str());
            if (!wait_thread_exit_ms(ctx_.get(), 2000)) {
                run_argv_quiet("fusermount3", "-uz", opts_.mount_point.c_str());
                if (!wait_thread_exit_ms(ctx_.get(), 1500)) {
                    run_argv_quiet("umount", "-l", opts_.mount_point.c_str());
                    wait_thread_exit_ms(ctx_.get(), 1000);
                }
            }
        }
    }

    if (mount_thread_.joinable()) {
        mount_thread_.join();
    }

    if (ctx_ && fs_) {
        std::unordered_map<uint64_t, Fuse3PosixBridgeContext::OpenHandleEntry> leftover;
        {
            std::lock_guard<std::mutex> lk(ctx_->handle_mu);
            leftover.swap(ctx_->handles);
        }
        for (const auto &kv : leftover) {
            if (kv.second.fs_fh) {
                fs_->close(kv.second.fs_fh);
            }
        }
    }

    if (fuse_) {
        fuse_unmount(fuse_);
        fuse_destroy(fuse_);
        fuse_ = nullptr;
    }

    ctx_.reset();
    fs_.reset();

    if (created_mount_dir_) {
        ::rmdir(opts_.mount_point.c_str());
        created_mount_dir_ = false;
    }
}

bool Fuse3PosixMount::is_running() const noexcept {
    if (!running_.load(std::memory_order_acquire) || !ctx_) return false;
    std::lock_guard<std::mutex> lk(const_cast<std::mutex &>(ctx_->ready_mu));
    return ctx_->ready && !ctx_->exited;
}

int mount_posix_fs_blocking(std::unique_ptr<plyfs::PosixFsOps> fs,
                            const Fuse3PosixMountOptions &opts,
                            std::string *err_out) {
    if (!fs) {
        if (err_out) *err_out = "null PosixFsOps";
        return EINVAL;
    }
    if (opts.mount_point.empty()) {
        if (err_out) *err_out = "mount_point is empty";
        return EINVAL;
    }
    std::string dir_err;
    bool created_leaf = false;
    if (!create_dir_if_missing(opts.mount_point, &created_leaf, &dir_err)) {
        if (err_out) *err_out = dir_err;
        return errno ? errno : EIO;
    }

    const bool effective_ro = opts.read_only || fs->is_readonly();
    Fuse3PosixBridgeContext ctx;
    ctx.fs = fs.get();
    ctx.read_only = effective_ro;
    ctx.inherit_caller_owner = opts.inherit_caller_owner;
    ctx.caller_uid = ::geteuid();
    ctx.caller_gid = ::getegid();
    ctx.kernel_cache_timeout_sec = opts.kernel_cache_timeout_sec;

    struct fuse_operations ops{};
    fill_posix_fuse_operations(&ops);

    const std::string fsname = sanitize_fs_name(opts.fs_name);
    std::string opts_str = std::string(effective_ro ? "ro" : "rw") + ",fsname=" + fsname;
    if (opts.allow_other) {
        opts_str += ",allow_other";
    }

    struct fuse_args args = FUSE_ARGS_INIT(0, nullptr);
    fuse_opt_add_arg(&args, fsname.c_str());
    fuse_opt_add_arg(&args, "-o");
    fuse_opt_add_arg(&args, opts_str.c_str());

    struct fuse *fuse = fuse_new(&args, &ops, sizeof(ops), &ctx);
    fuse_opt_free_args(&args);
    if (!fuse) {
        if (err_out) *err_out = "fuse_new failed";
        if (created_leaf) ::rmdir(opts.mount_point.c_str());
        return EIO;
    }

    if (fuse_mount(fuse, opts.mount_point.c_str()) != 0) {
        if (err_out) *err_out = "fuse_mount failed for: " + opts.mount_point;
        fuse_destroy(fuse);
        if (created_leaf) ::rmdir(opts.mount_point.c_str());
        return EIO;
    }

    struct fuse_session *se = opts.install_signal_handlers ? fuse_get_session(fuse) : nullptr;
    const bool sig_ok = (se != nullptr && fuse_set_signal_handlers(se) == 0);
    const int loop_rc = opts.single_thread ? fuse_loop(fuse) : fuse_loop_mt(fuse, 0);
    if (sig_ok) {
        fuse_remove_signal_handlers(se);
    }

    fuse_unmount(fuse);
    fuse_destroy(fuse);
    for (const auto &kv : ctx.handles) {
        if (kv.second.fs_fh) fs->close(kv.second.fs_fh);
    }
    if (created_leaf) ::rmdir(opts.mount_point.c_str());

    if (loop_rc != 0) {
        if (err_out) *err_out = "fuse loop exited with non-zero status";
        return EIO;
    }
    return 0;
}

} // namespace plyfs_fuse
