/**
 * @file fuse3_overlay_ops.cpp
 *
 * FA12 LNX-4：libfuse3 可写 Overlay 回调实现。
 */

#include "fuse3_overlay_ops.h"
#include "fuse3_readonly_ops.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace plyfs_fuse {

namespace {

struct OverlayDirHandle {
    std::string path;
};

FuseOverlayContext *current_ctx() {
    struct fuse_context *fc = fuse_get_context();
    return fc ? static_cast<FuseOverlayContext *>(fc->private_data) : nullptr;
}

mode_t view_kind_to_type_mode(plyfs::ViewEntryKind kind) {
    switch (kind) {
    case plyfs::ViewEntryKind::File:
        return S_IFREG | 0644;
    case plyfs::ViewEntryKind::Directory:
        return S_IFDIR | 0755;
    case plyfs::ViewEntryKind::Symlink:
        return S_IFLNK | 0777;
    case plyfs::ViewEntryKind::Other:
    default:
        return 0;
    }
}

void write_ready_atomic(const std::string &path) {
    if (path.empty()) return;
    const std::string tmp = path + ".tmp";
    const int fd =
        ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    static constexpr char kReady[] = "READY\n";
    const ssize_t ignored = ::write(fd, kReady, sizeof(kReady) - 1);
    (void)ignored;
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
    }
}

void *op_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
    FuseOverlayContext *ctx = current_ctx();
    if (conn) {
#ifdef FUSE_CAP_ASYNC_READ
        if (conn->capable & FUSE_CAP_ASYNC_READ) {
            conn->want |= FUSE_CAP_ASYNC_READ;
        }
#endif
#ifdef FUSE_CAP_SPLICE_READ
        if (conn->capable & FUSE_CAP_SPLICE_READ) {
            conn->want |= FUSE_CAP_SPLICE_READ;
        }
#endif
#ifdef FUSE_CAP_AUTO_INVAL_DATA
        if (conn->capable & FUSE_CAP_AUTO_INVAL_DATA) {
            conn->want |= FUSE_CAP_AUTO_INVAL_DATA;
        }
#endif
    }
    if (cfg) {
        apply_fuse_kernel_cache_config(
            cfg, ctx ? ctx->kernel_cache_timeout_sec : -1.0);
        cfg->use_ino = 0;
        if (cfg->attr_timeout > 0.0) {
            cfg->auto_cache = 1;
        }
    }
    if (ctx && !ctx->ready_file_path.empty() &&
        !ctx->ready_written.exchange(true)) {
        write_ready_atomic(ctx->ready_file_path);
    }
    return ctx;
}

void op_destroy(void *) {}

int op_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store || !stbuf) return -EIO;
    std::memset(stbuf, 0, sizeof(*stbuf));
    return ctx->store->stat_path(path, stbuf);
}

int op_readlink(const char *path, char *buf, size_t size) {
    if (!buf || size == 0) return -EINVAL;
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    std::string target;
    const int r = ctx->store->read_symlink(path, &target);
    if (r != 0) return r;
    const size_t n = (std::min)(target.size(), size - 1);
    if (n > 0) std::memcpy(buf, target.data(), n);
    buf[n] = '\0';
    return 0;
}

int op_opendir(const char *path, struct fuse_file_info *fi) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store || !path) return -EIO;
    struct stat st{};
    const int r = ctx->store->stat_path(path, &st);
    if (r != 0) return r;
    if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
    if (fi) {
        auto *dh = new OverlayDirHandle{path};
        fi->fh = reinterpret_cast<uint64_t>(dh);
    }
    return 0;
}

int op_readdir(const char *path,
               void *buf,
               fuse_fill_dir_t filler,
               off_t offset,
               struct fuse_file_info *fi,
               enum fuse_readdir_flags) {
    (void)offset;
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store || !filler) return -EIO;
    const char *dir_path = path;
    if ((!dir_path || dir_path[0] == '\0') && fi && fi->fh != 0) {
        dir_path = reinterpret_cast<OverlayDirHandle *>(fi->fh)->path.c_str();
    }
    if (!dir_path) return -EINVAL;

    std::vector<plyfs::ViewEntry> entries;
    const int r = ctx->store->list_dir(dir_path, &entries);
    if (r != 0) return r;

    const auto ff = static_cast<enum fuse_fill_dir_flags>(0);
    if (filler(buf, ".", nullptr, 0, ff) != 0) return -ENOMEM;
    if (filler(buf, "..", nullptr, 0, ff) != 0) return -ENOMEM;
    for (const auto &e : entries) {
        const mode_t m = view_kind_to_type_mode(e.kind);
        if (m == 0) continue;
        struct stat st{};
        st.st_mode = m;
        st.st_size = static_cast<off_t>(e.size);
        if (filler(buf, e.name.c_str(), &st, 0, ff) != 0) {
            return -ENOMEM;
        }
    }
    return 0;
}

int op_releasedir(const char *, struct fuse_file_info *fi) {
    if (fi && fi->fh != 0) {
        delete reinterpret_cast<OverlayDirHandle *>(fi->fh);
        fi->fh = 0;
    }
    return 0;
}

int op_open(const char *path, struct fuse_file_info *fi) {
    if (!fi) return -EINVAL;
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    uint64_t handle = 0;
    const int r = ctx->store->open_file(path, fi->flags, &handle);
    if (r != 0) return r;
    fi->fh = handle;
    return 0;
}

int op_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    if (!fi) return -EINVAL;
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    uint64_t handle = 0;
    const int r = ctx->store->create_file(path, mode, fi->flags, &handle);
    if (r != 0) return r;
    fi->fh = handle;
    return 0;
}

int op_read(const char *,
            char *buf,
            size_t size,
            off_t offset,
            struct fuse_file_info *fi) {
    if (offset < 0 || !fi || fi->fh == 0) return -EBADF;
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    const size_t capped = (std::min)(size, static_cast<size_t>(INT_MAX));
    const ssize_t n = ctx->store->pread_handle(
        fi->fh, buf, capped, static_cast<uint64_t>(offset));
    if (n < 0) return static_cast<int>(n);
    return static_cast<int>(n);
}

int op_write(const char *,
             const char *buf,
             size_t size,
             off_t offset,
             struct fuse_file_info *fi) {
    if (offset < 0 || !fi || fi->fh == 0) return -EBADF;
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    const size_t capped = (std::min)(size, static_cast<size_t>(INT_MAX));
    const ssize_t n = ctx->store->pwrite_handle(
        fi->fh, buf, capped, static_cast<uint64_t>(offset));
    if (n < 0) return static_cast<int>(n);
    return static_cast<int>(n);
}

int op_flush(const char *, struct fuse_file_info *fi) {
    if (!fi || fi->fh == 0) return 0;
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->flush_handle(fi->fh);
}

int op_fsync(const char *, int, struct fuse_file_info *fi) {
    if (!fi || fi->fh == 0) return 0;
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->flush_handle(fi->fh);
}

int op_release(const char *, struct fuse_file_info *fi) {
    if (!fi || fi->fh == 0) return 0;
    FuseOverlayContext *ctx = current_ctx();
    const int r = (ctx && ctx->store) ? ctx->store->release_handle(fi->fh) : 0;
    fi->fh = 0;
    return r;
}

int op_truncate(const char *path, off_t size, struct fuse_file_info *) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->truncate_path(path, size);
}

int op_chmod(const char *path, mode_t mode, struct fuse_file_info *) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->chmod_path(path, mode);
}

int op_chown(const char *, uid_t, gid_t, struct fuse_file_info *) {
    return 0;
}

int op_utimens(const char *path,
               const struct timespec tv[2],
               struct fuse_file_info *) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->utimens_path(path, tv);
}

int op_mkdir(const char *path, mode_t mode) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->mkdir_path(path, mode);
}

int op_unlink(const char *path) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->unlink_path(path);
}

int op_rmdir(const char *path) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->rmdir_path(path);
}

int op_symlink(const char *target, const char *linkpath) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->symlink_path(target, linkpath);
}

int op_rename(const char *from, const char *to, unsigned int flags) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->rename_path(from, to, flags);
}

int op_link(const char *, const char *) { return -ENOTSUP; }
int op_mknod(const char *, mode_t, dev_t) { return -ENOTSUP; }

int op_access(const char *path, int mask) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store) return -EIO;
    return ctx->store->access_path(path, mask);
}

int op_statfs(const char *, struct statvfs *stbuf) {
    FuseOverlayContext *ctx = current_ctx();
    if (!ctx || !ctx->store || !stbuf) return -EIO;
    return ctx->store->stat_fs(stbuf);
}

struct PlyfsOverlayImplInst {
    uint64_t caps = 0;
};

plyfs_error_t ovl_create_inst(void *,
                              uint64_t caps,
                              const plyfs_extension_header_t *,
                              void **out) {
    if (!out) return PLYFS_ERR_INVALID_ARGUMENT;
    *out = new PlyfsOverlayImplInst{caps};
    return PLYFS_OK;
}

void ovl_destroy_inst(void *inst) {
    delete static_cast<PlyfsOverlayImplInst *>(inst);
}

plyfs_error_t ovl_invoke_cap(void *inst, uint64_t cap, uint64_t *res) {
    auto *p = static_cast<PlyfsOverlayImplInst *>(inst);
    if (!p || !res) return PLYFS_ERR_INVALID_ARGUMENT;
    if ((p->caps & cap) == 0) return PLYFS_ERR_UNSUPPORTED;
    *res = 1u;
    return PLYFS_OK;
}

const plyfs_impl_ops_t kOverlayImplOps = {
    sizeof(plyfs_impl_ops_t),
    1u,
    ovl_create_inst,
    ovl_destroy_inst,
    ovl_invoke_cap,
    nullptr,
};

} // namespace

void fill_overlay_fuse_operations(struct fuse_operations *ops) {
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
    ops->chmod = op_chmod;
    ops->chown = op_chown;
    ops->utimens = op_utimens;
    ops->mkdir = op_mkdir;
    ops->unlink = op_unlink;
    ops->rmdir = op_rmdir;
    ops->symlink = op_symlink;
    ops->rename = op_rename;
    ops->link = op_link;
    ops->mknod = op_mknod;
    ops->access = op_access;
    ops->statfs = op_statfs;
}

plyfs_error_t register_plyfs_fuse_overlay_impl() {
    plyfs_implementation_desc_t desc{};
    desc.struct_size = sizeof(desc);
    desc.version = 1u;
    desc.name = kPlyfsFuseOverlayImplName;
    desc.impl_version = kPlyfsFuseOverlayImplVersion;
    desc.min_layer_abi = PLYFS_MAKE_ABI_VERSION(1u, 0u);
    desc.max_layer_abi = PLYFS_ABI_VERSION_CURRENT;
    desc.capabilities = PLYFS_IMPL_CAP_READONLY | PLYFS_IMPL_CAP_WRITABLE |
                        PLYFS_IMPL_CAP_SYMLINK;
    desc.thread_safety = PLYFS_THREAD_SAFETY_FULLY_THREAD_SAFE;
    desc.reentrant = 0u;
    desc.ops = &kOverlayImplOps;
    desc.impl_ctx = nullptr;
    return plyfs_register_implementation(&desc);
}

plyfs_error_t unregister_plyfs_fuse_overlay_impl() {
    return plyfs_unregister_implementation(kPlyfsFuseOverlayImplName);
}

} // namespace plyfs_fuse
