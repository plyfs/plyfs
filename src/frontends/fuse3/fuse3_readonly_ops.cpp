/**
 * @file fuse3_readonly_ops.cpp
 *
 * FA12 LNX-2：libfuse3 只读回调实现与 plyfs Loader 实现描述。
 */

#include "fuse3_readonly_ops.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace plyfs_fuse {

namespace {

struct OpenFileHandle {
    int fd = -1;
};

struct OpenDirHandle {
    std::string path;
};

FuseReadonlyContext *current_ctx() {
    struct fuse_context *fc = fuse_get_context();
    return fc ? static_cast<FuseReadonlyContext *>(fc->private_data) : nullptr;
}

mode_t view_kind_to_type_mode(plyfs::ViewEntryKind kind) {
    switch (kind) {
    case plyfs::ViewEntryKind::File:
        return S_IFREG | 0444;
    case plyfs::ViewEntryKind::Directory:
        return S_IFDIR | 0555;
    case plyfs::ViewEntryKind::Symlink:
        return S_IFLNK | 0555;
    case plyfs::ViewEntryKind::Other:
    default:
        return 0;
    }
}

void write_ready_file_atomic(const std::string &path) {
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
    (void)conn;
    FuseReadonlyContext *ctx = current_ctx();
    if (cfg) {
        apply_fuse_kernel_cache_config(
            cfg, ctx ? ctx->kernel_cache_timeout_sec : -1.0);
        cfg->use_ino = 0;
    }
    if (ctx && !ctx->ready_file_path.empty() &&
        !ctx->ready_written.exchange(true)) {
        write_ready_file_atomic(ctx->ready_file_path);
    }
    return ctx;
}

void op_destroy(void *private_data) {
    (void)private_data;
}

int op_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    (void)fi;
    FuseReadonlyContext *ctx = current_ctx();
    if (!ctx || !ctx->lower) return -EIO;
    std::memset(stbuf, 0, sizeof(*stbuf));
    return ctx->lower->stat_path(path, stbuf);
}

int op_readlink(const char *path, char *buf, size_t size) {
    if (!buf || size == 0) return -EINVAL;
    FuseReadonlyContext *ctx = current_ctx();
    if (!ctx || !ctx->lower) return -EIO;
    std::string target;
    const int r = ctx->lower->read_symlink(path, &target);
    if (r != 0) return r;
    const size_t copy_len = (std::min)(target.size(), size - 1);
    if (copy_len > 0) {
        std::memcpy(buf, target.data(), copy_len);
    }
    buf[copy_len] = '\0';
    return 0;
}

int op_opendir(const char *path, struct fuse_file_info *fi) {
    FuseReadonlyContext *ctx = current_ctx();
    if (!ctx || !ctx->lower || !path) return -EIO;
    struct stat st{};
    const int r = ctx->lower->stat_path(path, &st);
    if (r != 0) return r;
    if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
    if (fi) {
        auto *dh = new OpenDirHandle{path};
        fi->fh = reinterpret_cast<uint64_t>(dh);
    }
    return 0;
}

int op_readdir(const char *path,
               void *buf,
               fuse_fill_dir_t filler,
               off_t offset,
               struct fuse_file_info *fi,
               enum fuse_readdir_flags flags) {
    (void)offset;
    (void)flags;
    FuseReadonlyContext *ctx = current_ctx();
    if (!ctx || !ctx->lower || !filler) return -EIO;

    const char *dir_path = path;
    if ((!dir_path || dir_path[0] == '\0') && fi && fi->fh != 0) {
        dir_path = reinterpret_cast<OpenDirHandle *>(fi->fh)->path.c_str();
    }
    if (!dir_path) return -EINVAL;

    std::vector<plyfs::ViewEntry> entries;
    const int r = ctx->lower->list_dir(dir_path, &entries);
    if (r != 0) return r;

    const auto fill_flag = static_cast<enum fuse_fill_dir_flags>(0);
    if (filler(buf, ".", nullptr, 0, fill_flag) != 0) return -ENOMEM;
    if (filler(buf, "..", nullptr, 0, fill_flag) != 0) return -ENOMEM;
    for (const auto &entry : entries) {
        const mode_t mode = view_kind_to_type_mode(entry.kind);
        if (mode == 0) continue;
        struct stat st{};
        st.st_mode = mode;
        st.st_size = static_cast<off_t>(entry.size);
        if (filler(buf, entry.name.c_str(), &st, 0, fill_flag) != 0) {
            return -ENOMEM;
        }
    }
    return 0;
}

int op_releasedir(const char *path, struct fuse_file_info *fi) {
    (void)path;
    if (fi && fi->fh != 0) {
        delete reinterpret_cast<OpenDirHandle *>(fi->fh);
        fi->fh = 0;
    }
    return 0;
}

int op_open(const char *path, struct fuse_file_info *fi) {
    if (!fi) return -EINVAL;
    FuseReadonlyContext *ctx = current_ctx();
    if (!ctx || !ctx->lower) return -EIO;
    int fd = -1;
    const int r = ctx->lower->open_readonly_file(path, fi->flags, &fd);
    if (r != 0) return r;
    auto *fh = new OpenFileHandle{fd};
    fi->fh = reinterpret_cast<uint64_t>(fh);
    return 0;
}

int op_read(const char *path,
            char *buf,
            size_t size,
            off_t offset,
            struct fuse_file_info *fi) {
    (void)path;
    if (offset < 0 || !fi || fi->fh == 0) return -EBADF;
    FuseReadonlyContext *ctx = current_ctx();
    if (!ctx || !ctx->lower) return -EIO;

    const size_t capped =
        (std::min)(size, static_cast<size_t>(INT_MAX));
    auto *fh = reinterpret_cast<OpenFileHandle *>(fi->fh);
    const ssize_t n = ctx->lower->pread_file(
        fh->fd, buf, capped, static_cast<uint64_t>(offset));
    if (n < 0) return static_cast<int>(n);
    return static_cast<int>(n);
}

int op_release(const char *path, struct fuse_file_info *fi) {
    (void)path;
    if (fi && fi->fh != 0) {
        auto *fh = reinterpret_cast<OpenFileHandle *>(fi->fh);
        if (fh->fd >= 0) {
            ::close(fh->fd);
        }
        delete fh;
        fi->fh = 0;
    }
    return 0;
}

int op_statfs(const char *path, struct statvfs *stbuf) {
    (void)path;
    FuseReadonlyContext *ctx = current_ctx();
    if (!ctx || !ctx->lower || !stbuf) return -EIO;
    return ctx->lower->stat_fs(stbuf);
}

int op_access(const char *path, int mask) {
    if ((mask & W_OK) != 0) {
        return -EROFS;
    }
    FuseReadonlyContext *ctx = current_ctx();
    if (!ctx || !ctx->lower) return -EIO;
    struct stat st{};
    const int r = ctx->lower->stat_path(path, &st);
    if (r != 0) return r;
    if ((mask & X_OK) != 0 && (st.st_mode & 0111) == 0) {
        return -EACCES;
    }
    return 0;
}

// ---- 只读视图显式拒绝矩阵（全部写/变更操作返回 -EROFS） ----

int op_mknod(const char *, mode_t, dev_t) { return -EROFS; }
int op_mkdir(const char *, mode_t) { return -EROFS; }
int op_unlink(const char *) { return -EROFS; }
int op_rmdir(const char *) { return -EROFS; }
int op_symlink(const char *, const char *) { return -EROFS; }
int op_rename(const char *, const char *, unsigned int) { return -EROFS; }
int op_link(const char *, const char *) { return -EROFS; }
int op_chmod(const char *, mode_t, struct fuse_file_info *) { return -EROFS; }
int op_chown(const char *, uid_t, gid_t, struct fuse_file_info *) {
    return -EROFS;
}
int op_truncate(const char *, off_t, struct fuse_file_info *) { return -EROFS; }
int op_write(const char *, const char *, size_t, off_t, struct fuse_file_info *) {
    return -EROFS;
}
int op_setxattr(const char *, const char *, const char *, size_t, int) {
    return -EROFS;
}
int op_removexattr(const char *, const char *) { return -EROFS; }
int op_create(const char *, mode_t, struct fuse_file_info *) { return -EROFS; }
int op_utimens(const char *, const struct timespec[2], struct fuse_file_info *) {
    return -EROFS;
}
int op_fallocate(const char *, int, off_t, off_t, struct fuse_file_info *) {
    return -EROFS;
}

// ---- plyfs 窄 C ABI Loader 对接 ----

struct PlyfsFuseImplInstance {
    uint64_t negotiated_caps = 0;
};

plyfs_error_t plyfs_impl_create_instance(
    void *impl_ctx,
    uint64_t negotiated_caps,
    const plyfs_extension_header_t *extensions,
    void **out_impl_instance) {
    (void)impl_ctx;
    (void)extensions;
    if (!out_impl_instance) return PLYFS_ERR_INVALID_ARGUMENT;
    *out_impl_instance = new PlyfsFuseImplInstance{negotiated_caps};
    return PLYFS_OK;
}

void plyfs_impl_destroy_instance(void *impl_instance) {
    delete static_cast<PlyfsFuseImplInstance *>(impl_instance);
}

plyfs_error_t plyfs_impl_invoke_capability(void *impl_instance,
                                           uint64_t capability_bit,
                                           uint64_t *result_out) {
    auto *inst = static_cast<PlyfsFuseImplInstance *>(impl_instance);
    if (!inst || !result_out) return PLYFS_ERR_INVALID_ARGUMENT;
    if ((inst->negotiated_caps & capability_bit) == 0) {
        return PLYFS_ERR_UNSUPPORTED;
    }
    *result_out = 1u;
    return PLYFS_OK;
}

const plyfs_impl_ops_t kPlyfsImplOps = {
    sizeof(plyfs_impl_ops_t),
    1u,
    plyfs_impl_create_instance,
    plyfs_impl_destroy_instance,
    plyfs_impl_invoke_capability,
    nullptr,
};

} // namespace

void apply_fuse_kernel_cache_config(struct fuse_config *cfg,
                                    double configured_timeout_sec) {
    if (!cfg) return;
    double timeout = configured_timeout_sec;
    if (timeout < 0.0) {
        timeout = 0.0;
        if (const char *env = std::getenv("PLYFS_FUSE_CACHE_TIMEOUT_SEC")) {
            char *end = nullptr;
            const double parsed = std::strtod(env, &end);
            if (end && end != env && *end == '\0' && std::isfinite(parsed) &&
                parsed >= 0.0) {
                timeout = parsed;
            }
        }
    }
    if (!std::isfinite(timeout) || timeout < 0.0) timeout = 0.0;
    if (timeout > 86400.0) timeout = 86400.0;
    cfg->entry_timeout = timeout;
    cfg->attr_timeout = timeout;
    cfg->negative_timeout = timeout;
}

void fill_readonly_fuse_operations(struct fuse_operations *ops) {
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
    ops->read = op_read;
    ops->release = op_release;
    ops->statfs = op_statfs;
    ops->access = op_access;

    ops->mknod = op_mknod;
    ops->mkdir = op_mkdir;
    ops->unlink = op_unlink;
    ops->rmdir = op_rmdir;
    ops->symlink = op_symlink;
    ops->rename = op_rename;
    ops->link = op_link;
    ops->chmod = op_chmod;
    ops->chown = op_chown;
    ops->truncate = op_truncate;
    ops->write = op_write;
    ops->setxattr = op_setxattr;
    ops->removexattr = op_removexattr;
    ops->create = op_create;
    ops->utimens = op_utimens;
    ops->fallocate = op_fallocate;
}

plyfs_error_t register_plyfs_fuse_readonly_impl() {
    plyfs_implementation_desc_t desc{};
    desc.struct_size = sizeof(desc);
    desc.version = 1u;
    desc.name = kPlyfsFuseReadonlyImplName;
    desc.impl_version = kPlyfsFuseReadonlyImplVersion;
    desc.min_layer_abi = PLYFS_MAKE_ABI_VERSION(1u, 0u);
    desc.max_layer_abi = PLYFS_ABI_VERSION_CURRENT;
    desc.capabilities = PLYFS_IMPL_CAP_READONLY | PLYFS_IMPL_CAP_SYMLINK;
    desc.thread_safety = PLYFS_THREAD_SAFETY_FULLY_THREAD_SAFE;
    desc.reentrant = 0u;
    desc.ops = &kPlyfsImplOps;
    desc.impl_ctx = nullptr;
    return plyfs_register_implementation(&desc);
}

plyfs_error_t unregister_plyfs_fuse_readonly_impl() {
    return plyfs_unregister_implementation(kPlyfsFuseReadonlyImplName);
}

} // namespace plyfs_fuse
