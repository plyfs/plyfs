/**
 * @file tarfs_fuse.c
 * @brief Pure-C99 POSIX ustar TAR FUSE3 filesystem demonstrating zero-Win32
 *        porting of standard Linux `fuse_operations` onto PlyFS.
 *
 * Notice that this translation unit compiles strictly as portable C99 with
 * NO `#ifdef _WIN32` and NO Windows headers, yet mounts natively on Windows
 * (Dokany / ProjFS / WinFsp), Linux (FUSE3), and macOS via `FuseOpsAdapter`.
 */

#define PLYFS_FUSE_USE_SHORT_NAMES
#include "tarfs_fuse.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define TAR_BLOCK_SIZE 512u

struct tarfs_node {
    char *path;          /* Normalized leading-'/' path, e.g. "/docs/readme.txt" */
    char *link_target;   /* Non-NULL for symlinks */
    uint32_t mode;       /* Full POSIX st_mode (S_IFDIR/S_IFREG/S_IFLNK | perms) */
    uint64_t ino;
    uint64_t size;
    int64_t mtime_sec;
    size_t data_offset;  /* Offset inside ctx->archive_buf for regular files */
};

struct tarfs_ctx {
    unsigned char *archive_buf;
    size_t archive_len;
    struct tarfs_node *nodes;
    size_t node_count;
    size_t node_cap;
    int open_files;
    int open_dirs;
};

static char *tarfs_strdup(const char *s) {
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (!p) return NULL;
    memcpy(p, s, n + 1u);
    return p;
}

static uint64_t parse_octal_field(const unsigned char *field, size_t len) {
    uint64_t val = 0;
    size_t i = 0;
    while (i < len && (field[i] == ' ' || field[i] == '\0')) {
        ++i;
    }
    while (i < len && field[i] >= '0' && field[i] <= '7') {
        val = (val << 3) | (uint64_t)(field[i] - '0');
        ++i;
    }
    return val;
}

static int tarfs_is_zero_block(const unsigned char *blk) {
    size_t i;
    for (i = 0; i < TAR_BLOCK_SIZE; ++i) {
        if (blk[i] != 0) return 0;
    }
    return 1;
}

static struct tarfs_node *tarfs_find_node(struct tarfs_ctx *ctx, const char *path) {
    size_t i;
    if (!ctx || !path) return NULL;
    for (i = 0; i < ctx->node_count; ++i) {
        if (strcmp(ctx->nodes[i].path, path) == 0) {
            return &ctx->nodes[i];
        }
    }
    return NULL;
}

static struct tarfs_node *tarfs_add_or_replace_node(struct tarfs_ctx *ctx,
                                                    const char *path,
                                                    uint32_t mode,
                                                    uint64_t size,
                                                    int64_t mtime_sec,
                                                    size_t data_offset,
                                                    const char *link_target) {
    struct tarfs_node *existing = tarfs_find_node(ctx, path);
    if (existing) {
        free(existing->link_target);
        existing->link_target = link_target ? tarfs_strdup(link_target) : NULL;
        existing->mode = mode;
        existing->size = size;
        existing->mtime_sec = mtime_sec;
        existing->data_offset = data_offset;
        return existing;
    }
    if (ctx->node_count == ctx->node_cap) {
        size_t new_cap = ctx->node_cap == 0 ? 16u : ctx->node_cap * 2u;
        struct tarfs_node *grown =
            (struct tarfs_node *)realloc(ctx->nodes, new_cap * sizeof(struct tarfs_node));
        if (!grown) return NULL;
        ctx->nodes = grown;
        ctx->node_cap = new_cap;
    }
    struct tarfs_node *n = &ctx->nodes[ctx->node_count];
    memset(n, 0, sizeof(*n));
    n->path = tarfs_strdup(path);
    if (!n->path) return NULL;
    if (link_target) {
        n->link_target = tarfs_strdup(link_target);
        if (!n->link_target) {
            free(n->path);
            return NULL;
        }
    }
    n->mode = mode;
    n->ino = (uint64_t)(ctx->node_count + 1u);
    n->size = size;
    n->mtime_sec = mtime_sec;
    n->data_offset = data_offset;
    ++ctx->node_count;
    return n;
}

static int tarfs_ensure_parent_dirs(struct tarfs_ctx *ctx, const char *path, int64_t mtime_sec) {
    char tmp[512];
    size_t len = strlen(path);
    size_t i;
    if (len >= sizeof(tmp)) return -ENAMETOOLONG;
    memcpy(tmp, path, len + 1u);
    for (i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (!tarfs_find_node(ctx, tmp)) {
                if (!tarfs_add_or_replace_node(ctx, tmp, S_IFDIR | 0755u, 0, mtime_sec, 0, NULL)) {
                    return -ENOMEM;
                }
            }
            tmp[i] = '/';
        }
    }
    return 0;
}

static int normalize_tar_entry_path(const char *prefix,
                                    size_t prefix_max,
                                    const char *name,
                                    size_t name_max,
                                    char *out,
                                    size_t out_cap) {
    char raw[512];
    size_t p_len = 0;
    size_t n_len = 0;
    size_t pos = 0;

    while (p_len < prefix_max && prefix[p_len] != '\0') ++p_len;
    while (n_len < name_max && name[n_len] != '\0') ++n_len;
    if (p_len + n_len + 2u >= sizeof(raw)) return -ENAMETOOLONG;

    if (p_len > 0) {
        memcpy(raw + pos, prefix, p_len);
        pos += p_len;
        if (raw[pos - 1] != '/') raw[pos++] = '/';
    }
    memcpy(raw + pos, name, n_len);
    pos += n_len;
    raw[pos] = '\0';

    /* Strip leading "./" and '/' */
    const char *src = raw;
    while (src[0] == '.' && src[1] == '/') src += 2;
    while (src[0] == '/') ++src;

    /* Strip trailing '/' */
    size_t src_len = strlen(src);
    while (src_len > 0 && src[src_len - 1] == '/') --src_len;
    if (src_len == 0) return 0; /* Root entry */
    if (src_len + 2u > out_cap) return -ENAMETOOLONG;

    out[0] = '/';
    memcpy(out + 1, src, src_len);
    out[src_len + 1] = '\0';
    return 1;
}

struct tarfs_ctx *tarfs_create_from_buffer(const void *tar_bytes, size_t len) {
    struct tarfs_ctx *ctx;
    size_t off = 0;

    if (!tar_bytes && len > 0) return NULL;
    ctx = (struct tarfs_ctx *)calloc(1u, sizeof(struct tarfs_ctx));
    if (!ctx) return NULL;

    if (len > 0) {
        ctx->archive_buf = (unsigned char *)malloc(len);
        if (!ctx->archive_buf) {
            free(ctx);
            return NULL;
        }
        memcpy(ctx->archive_buf, tar_bytes, len);
        ctx->archive_len = len;
    }

    /* Always create root directory "/" */
    if (!tarfs_add_or_replace_node(ctx, "/", S_IFDIR | 0755u, 0, 1700000000, 0, NULL)) {
        tarfs_free(ctx);
        return NULL;
    }

    while (off + TAR_BLOCK_SIZE <= ctx->archive_len) {
        const unsigned char *hdr = ctx->archive_buf + off;
        if (tarfs_is_zero_block(hdr)) {
            break;
        }
        uint64_t mode_bits = parse_octal_field(hdr + 100, 8) & 07777u;
        uint64_t file_size = parse_octal_field(hdr + 124, 12);
        int64_t mtime_sec = (int64_t)parse_octal_field(hdr + 136, 12);
        unsigned char typeflag = hdr[156];
        size_t data_off = off + TAR_BLOCK_SIZE;
        size_t padded = (size_t)((file_size + TAR_BLOCK_SIZE - 1u) / TAR_BLOCK_SIZE) * TAR_BLOCK_SIZE;

        if (data_off + file_size > ctx->archive_len) {
            tarfs_free(ctx);
            return NULL;
        }

        char norm_path[512];
        int prc = normalize_tar_entry_path(
            (const char *)(hdr + 345), 155,
            (const char *)(hdr + 0), 100,
            norm_path, sizeof(norm_path));
        if (prc < 0) {
            tarfs_free(ctx);
            return NULL;
        }
        if (prc > 0) {
            if (tarfs_ensure_parent_dirs(ctx, norm_path, mtime_sec) != 0) {
                tarfs_free(ctx);
                return NULL;
            }
            if (typeflag == '5') {
                uint32_t dmode = S_IFDIR | (uint32_t)(mode_bits ? mode_bits : 0755u);
                if (!tarfs_add_or_replace_node(ctx, norm_path, dmode, 0, mtime_sec, 0, NULL)) {
                    tarfs_free(ctx);
                    return NULL;
                }
            } else if (typeflag == '2') {
                char linkname[101];
                size_t l = 0;
                while (l < 100 && hdr[157 + l] != '\0') {
                    linkname[l] = (char)hdr[157 + l];
                    ++l;
                }
                linkname[l] = '\0';
                uint32_t lmode = S_IFLNK | 0777u;
                if (!tarfs_add_or_replace_node(ctx, norm_path, lmode, (uint64_t)l, mtime_sec, 0, linkname)) {
                    tarfs_free(ctx);
                    return NULL;
                }
            } else if (typeflag == '0' || typeflag == '\0') {
                uint32_t fmode = S_IFREG | (uint32_t)(mode_bits ? mode_bits : 0644u);
                if (!tarfs_add_or_replace_node(ctx, norm_path, fmode, file_size, mtime_sec, data_off, NULL)) {
                    tarfs_free(ctx);
                    return NULL;
                }
            }
        }

        off = data_off + padded;
    }

    return ctx;
}

void tarfs_free(struct tarfs_ctx *ctx) {
    size_t i;
    if (!ctx) return;
    for (i = 0; i < ctx->node_count; ++i) {
        free(ctx->nodes[i].path);
        free(ctx->nodes[i].link_target);
    }
    free(ctx->nodes);
    free(ctx->archive_buf);
    free(ctx);
}

/* --------------------------------------------------------------------------
 * Standard Linux FUSE3 callbacks (zero Win32 code!)
 * -------------------------------------------------------------------------- */

static void tarfs_fill_stat(const struct tarfs_node *n, fuse_stat *st) {
    memset(st, 0, sizeof(*st));
    st->st_ino = n->ino;
    st->st_mode = n->mode;
    st->st_nlink = S_ISDIR(n->mode) ? 2u : 1u;
    st->st_size = (int64_t)n->size;
    st->st_blksize = TAR_BLOCK_SIZE;
    st->st_blocks = (int64_t)((n->size + TAR_BLOCK_SIZE - 1u) / TAR_BLOCK_SIZE);
    st->st_mtim.tv_sec = n->mtime_sec;
    st->st_atim.tv_sec = n->mtime_sec;
    st->st_ctim.tv_sec = n->mtime_sec;
}

static void *tarfs_init(fuse_conn_info *conn, fuse_config *cfg) {
    (void)conn;
    if (cfg) {
        cfg->kernel_cache = 1;
        cfg->use_ino = 1;
    }
    return fuse_get_context()->private_data;
}

static void tarfs_destroy(void *private_data) {
    tarfs_free((struct tarfs_ctx *)private_data);
}

static int tarfs_getattr(const char *path, fuse_stat *stbuf, fuse_file_info *fi) {
    (void)fi;
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    struct tarfs_node *n = tarfs_find_node(ctx, path);
    if (!n) return -ENOENT;
    tarfs_fill_stat(n, stbuf);
    return 0;
}

static int tarfs_opendir(const char *path, fuse_file_info *fi) {
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    struct tarfs_node *n = tarfs_find_node(ctx, path);
    if (!n) return -ENOENT;
    if (!S_ISDIR(n->mode)) return -ENOTDIR;
    ++ctx->open_dirs;
    if (fi) fi->fh = n->ino;
    return 0;
}

static int tarfs_releasedir(const char *path, fuse_file_info *fi) {
    (void)path;
    (void)fi;
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    if (ctx && ctx->open_dirs > 0) --ctx->open_dirs;
    return 0;
}

static int tarfs_readdir(const char *path,
                         void *buf,
                         fuse_fill_dir_t filler,
                         int64_t offset,
                         fuse_file_info *fi,
                         unsigned int flags) {
    (void)offset;
    (void)fi;
    (void)flags;
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    struct tarfs_node *dir = tarfs_find_node(ctx, path);
    size_t i;
    size_t dir_len;

    if (!dir) return -ENOENT;
    if (!S_ISDIR(dir->mode)) return -ENOTDIR;

    filler(buf, ".", NULL, 0, 0);
    filler(buf, "..", NULL, 0, 0);

    dir_len = strlen(path);
    for (i = 0; i < ctx->node_count; ++i) {
        const struct tarfs_node *n = &ctx->nodes[i];
        const char *child = NULL;
        if (strcmp(n->path, path) == 0) continue;
        if (dir_len == 1 && path[0] == '/') {
            if (n->path[0] == '/' && n->path[1] != '\0') {
                child = n->path + 1;
            }
        } else {
            if (strncmp(n->path, path, dir_len) == 0 && n->path[dir_len] == '/') {
                child = n->path + dir_len + 1;
            }
        }
        if (!child || child[0] == '\0' || strchr(child, '/') != NULL) {
            continue;
        }
        fuse_stat st;
        tarfs_fill_stat(n, &st);
        if (filler(buf, child, &st, 0, FUSE_FILL_DIR_PLUS) != 0) {
            break;
        }
    }
    return 0;
}

static int tarfs_open(const char *path, fuse_file_info *fi) {
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    struct tarfs_node *n = tarfs_find_node(ctx, path);
    if (!n) return -ENOENT;
    if (S_ISDIR(n->mode)) return -EISDIR;
    if (fi && ((fi->flags & PLYFS_O_ACCMODE) != PLYFS_O_RDONLY)) {
        return -EROFS;
    }
    ++ctx->open_files;
    if (fi) fi->fh = (uint64_t)(n - ctx->nodes) + 1u;
    return 0;
}

static int tarfs_release(const char *path, fuse_file_info *fi) {
    (void)path;
    (void)fi;
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    if (ctx && ctx->open_files > 0) --ctx->open_files;
    return 0;
}

static int tarfs_read(const char *path,
                      char *buf,
                      size_t size,
                      int64_t offset,
                      fuse_file_info *fi) {
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    struct tarfs_node *n = NULL;
    if (fi && fi->fh > 0 && fi->fh <= ctx->node_count) {
        n = &ctx->nodes[fi->fh - 1u];
    } else {
        n = tarfs_find_node(ctx, path);
    }
    if (!n) return -ENOENT;
    if (!S_ISREG(n->mode)) return -EINVAL;
    if (offset < 0) return -EINVAL;
    if ((uint64_t)offset >= n->size) return 0;

    uint64_t avail = n->size - (uint64_t)offset;
    size_t to_copy = (avail < (uint64_t)size) ? (size_t)avail : size;
    memcpy(buf, ctx->archive_buf + n->data_offset + (size_t)offset, to_copy);
    return (int)to_copy;
}

static int tarfs_readlink(const char *path, char *buf, size_t size) {
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    struct tarfs_node *n = tarfs_find_node(ctx, path);
    if (!n) return -ENOENT;
    if (!S_ISLNK(n->mode) || !n->link_target) return -EINVAL;
    if (size == 0) return -EINVAL;
    size_t tlen = strlen(n->link_target);
    if (tlen >= size) tlen = size - 1u;
    memcpy(buf, n->link_target, tlen);
    buf[tlen] = '\0';
    return 0;
}

static int tarfs_statfs(const char *path, fuse_statvfs *stbuf) {
    (void)path;
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    memset(stbuf, 0, sizeof(*stbuf));
    stbuf->f_bsize = TAR_BLOCK_SIZE;
    stbuf->f_frsize = TAR_BLOCK_SIZE;
    stbuf->f_blocks = (uint64_t)((ctx->archive_len + TAR_BLOCK_SIZE - 1u) / TAR_BLOCK_SIZE);
    stbuf->f_bfree = 0;
    stbuf->f_bavail = 0;
    stbuf->f_files = (uint64_t)ctx->node_count;
    stbuf->f_ffree = 0;
    stbuf->f_favail = 0;
    stbuf->f_namemax = 255;
    return 0;
}

static int tarfs_access(const char *path, int mask) {
    struct tarfs_ctx *ctx = (struct tarfs_ctx *)fuse_get_context()->private_data;
    struct tarfs_node *n = tarfs_find_node(ctx, path);
    if (!n) return -ENOENT;
    if ((mask & PLYFS_W_OK) != 0) return -EROFS;
    return 0;
}

void tarfs_fill_fuse_ops(struct plyfs_fuse_operations *out_ops) {
    if (!out_ops) return;
    memset(out_ops, 0, sizeof(*out_ops));
    out_ops->init = tarfs_init;
    out_ops->destroy = tarfs_destroy;
    out_ops->getattr = tarfs_getattr;
    out_ops->opendir = tarfs_opendir;
    out_ops->readdir = tarfs_readdir;
    out_ops->releasedir = tarfs_releasedir;
    out_ops->open = tarfs_open;
    out_ops->read = tarfs_read;
    out_ops->release = tarfs_release;
    out_ops->readlink = tarfs_readlink;
    out_ops->statfs = tarfs_statfs;
    out_ops->access = tarfs_access;
}
