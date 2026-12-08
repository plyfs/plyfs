/**
 * @file memfs_fuse3.c
 * @brief Full read-write in-memory POSIX filesystem written in pure ISO C99
 *        against PlyFS's drop-in `<fuse3/fuse.h>` + `fuse_main()` shim.
 *
 * Demonstrates zero-`#ifdef _WIN32` portability for stateful RW FUSE3 apps:
 *   init, destroy, getattr, readdir, open, create, read, write, truncate,
 *   unlink, mkdir, rmdir, rename, chmod, utimens, statfs, access, and
 *   fuse_get_context()->private_data.
 */

#define FUSE_USE_VERSION 31
#include <fuse3/fuse.h>

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MEMFS_MAX_NODES 512
#define MEMFS_MAX_PATH  256

struct memfs_node {
    int used;
    int is_dir;
    char path[MEMFS_MAX_PATH];
    mode_t mode;
    uint64_t ino;
    int64_t mtime_sec;
    int64_t atime_sec;
    uint8_t *data;
    size_t size;
    size_t cap;
};

struct memfs_state {
    struct memfs_node nodes[MEMFS_MAX_NODES];
    uint64_t next_ino;
};

static struct memfs_state *get_state(void) {
    struct fuse_context *ctx = fuse_get_context();
    return ctx ? (struct memfs_state *)ctx->private_data : NULL;
}

static int64_t now_sec(void) {
    return (int64_t)time(NULL);
}

static int find_node_idx(const struct memfs_state *st, const char *path) {
    for (int i = 0; i < MEMFS_MAX_NODES; ++i) {
        if (st->nodes[i].used && strcmp(st->nodes[i].path, path) == 0) {
            return i;
        }
    }
    return -1;
}

static int alloc_node(struct memfs_state *st, const char *path, int is_dir, mode_t mode) {
    if (!path || strlen(path) >= MEMFS_MAX_PATH) return -ENAMETOOLONG;
    if (find_node_idx(st, path) >= 0) return -EEXIST;
    for (int i = 0; i < MEMFS_MAX_NODES; ++i) {
        if (!st->nodes[i].used) {
            struct memfs_node *n = &st->nodes[i];
            memset(n, 0, sizeof(*n));
            n->used = 1;
            n->is_dir = is_dir;
            strncpy(n->path, path, MEMFS_MAX_PATH - 1);
            n->mode = is_dir ? (S_IFDIR | (mode & 0777u)) : (S_IFREG | (mode & 0777u));
            n->ino = st->next_ino++;
            n->mtime_sec = now_sec();
            n->atime_sec = n->mtime_sec;
            return i;
        }
    }
    return -ENOSPC;
}

static void free_node(struct memfs_node *n) {
    if (!n || !n->used) return;
    free(n->data);
    memset(n, 0, sizeof(*n));
}

static int parent_of(const char *path, char *out, size_t out_sz) {
    if (!path || path[0] != '/') return -EINVAL;
    if (strcmp(path, "/") == 0) {
        if (out_sz < 2) return -ENAMETOOLONG;
        out[0] = '/';
        out[1] = '\0';
        return 0;
    }
    const char *slash = strrchr(path, '/');
    if (!slash) return -EINVAL;
    size_t len = (slash == path) ? 1u : (size_t)(slash - path);
    if (len + 1u > out_sz) return -ENAMETOOLONG;
    memcpy(out, path, len);
    out[len] = '\0';
    return 0;
}

static int has_children(const struct memfs_state *st, const char *dir_path) {
    const size_t dlen = strlen(dir_path);
    for (int i = 0; i < MEMFS_MAX_NODES; ++i) {
        if (!st->nodes[i].used) continue;
        const char *p = st->nodes[i].path;
        if (strcmp(p, dir_path) == 0) continue;
        if (strcmp(dir_path, "/") == 0) {
            if (p[0] == '/' && p[1] != '\0') return 1;
        } else if (strncmp(p, dir_path, dlen) == 0 && p[dlen] == '/') {
            return 1;
        }
    }
    return 0;
}

static void *memfs_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
    (void)conn;
    (void)cfg;
    struct memfs_state *st = (struct memfs_state *)calloc(1, sizeof(*st));
    if (!st) return NULL;
    st->next_ino = 1;
    alloc_node(st, "/", 1, 0755);
    const int idx = alloc_node(st, "/welcome.txt", 0, 0644);
    if (idx >= 0) {
        const char *msg = "PlyFS Drop-in FUSE3 MemFS Ready!\n";
        const size_t len = strlen(msg);
        st->nodes[idx].data = (uint8_t *)malloc(len);
        if (st->nodes[idx].data) {
            memcpy(st->nodes[idx].data, msg, len);
            st->nodes[idx].size = len;
            st->nodes[idx].cap = len;
        }
    }
    return st;
}

static void memfs_destroy(void *private_data) {
    struct memfs_state *st = (struct memfs_state *)private_data;
    if (!st) return;
    for (int i = 0; i < MEMFS_MAX_NODES; ++i) {
        free_node(&st->nodes[i]);
    }
    free(st);
}

static int memfs_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    (void)fi;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    const struct memfs_node *n = &st->nodes[idx];
    memset(stbuf, 0, sizeof(struct stat));
    stbuf->st_ino = n->ino;
    stbuf->st_mode = n->mode;
    stbuf->st_nlink = n->is_dir ? 2u : 1u;
    stbuf->st_size = n->is_dir ? 0 : (off_t)n->size;
    stbuf->st_atime = n->atime_sec;
    stbuf->st_mtime = n->mtime_sec;
    stbuf->st_ctime = n->mtime_sec;
    return 0;
}

static int memfs_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                         off_t offset, struct fuse_file_info *fi,
                         enum fuse_readdir_flags flags) {
    (void)offset;
    (void)fi;
    (void)flags;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    const int didx = find_node_idx(st, path);
    if (didx < 0) return -ENOENT;
    if (!st->nodes[didx].is_dir) return -ENOTDIR;

    filler(buf, ".", NULL, 0, (enum fuse_fill_dir_flags)0);
    filler(buf, "..", NULL, 0, (enum fuse_fill_dir_flags)0);

    const size_t dlen = strlen(path);
    const int is_root = (strcmp(path, "/") == 0);
    for (int i = 0; i < MEMFS_MAX_NODES; ++i) {
        if (!st->nodes[i].used) continue;
        const char *p = st->nodes[i].path;
        if (strcmp(p, path) == 0) continue;
        const char *child = NULL;
        if (is_root) {
            if (p[0] == '/' && strchr(p + 1, '/') == NULL) child = p + 1;
        } else {
            if (strncmp(p, path, dlen) == 0 && p[dlen] == '/' &&
                strchr(p + dlen + 1, '/') == NULL) {
                child = p + dlen + 1;
            }
        }
        if (child && child[0] != '\0') {
            struct stat cst;
            memset(&cst, 0, sizeof(cst));
            cst.st_ino = st->nodes[i].ino;
            cst.st_mode = st->nodes[i].mode;
            cst.st_nlink = st->nodes[i].is_dir ? 2u : 1u;
            cst.st_size = st->nodes[i].is_dir ? 0 : (off_t)st->nodes[i].size;
            cst.st_mtime = st->nodes[i].mtime_sec;
            filler(buf, child, &cst, 0, (enum fuse_fill_dir_flags)0);
        }
    }
    return 0;
}

static int memfs_open(const char *path, struct fuse_file_info *fi) {
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    if (st->nodes[idx].is_dir) return -EISDIR;
    if (fi) fi->fh = (uint64_t)(idx + 1);
    return 0;
}

static int memfs_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    char parent[MEMFS_MAX_PATH];
    if (parent_of(path, parent, sizeof(parent)) != 0) return -EINVAL;
    const int pidx = find_node_idx(st, parent);
    if (pidx < 0 || !st->nodes[pidx].is_dir) return -ENOENT;

    int idx = find_node_idx(st, path);
    if (idx >= 0) {
        if (st->nodes[idx].is_dir) return -EISDIR;
        st->nodes[idx].size = 0;
        st->nodes[idx].mtime_sec = now_sec();
    } else {
        idx = alloc_node(st, path, 0, mode ? mode : 0644);
        if (idx < 0) return idx;
    }
    if (fi) fi->fh = (uint64_t)(idx + 1);
    return 0;
}

static int memfs_read(const char *path, char *buf, size_t size, off_t offset,
                      struct fuse_file_info *fi) {
    (void)fi;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    struct memfs_node *n = &st->nodes[idx];
    if (n->is_dir) return -EISDIR;
    if (offset < 0 || (size_t)offset >= n->size) return 0;
    size_t avail = n->size - (size_t)offset;
    if (size > avail) size = avail;
    memcpy(buf, n->data + offset, size);
    return (int)size;
}

static int memfs_write(const char *path, const char *buf, size_t size, off_t offset,
                       struct fuse_file_info *fi) {
    (void)fi;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    if (offset < 0) return -EINVAL;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    struct memfs_node *n = &st->nodes[idx];
    if (n->is_dir) return -EISDIR;
    const size_t end = (size_t)offset + size;
    if (end > n->cap) {
        size_t new_cap = n->cap ? n->cap : 256u;
        while (new_cap < end) new_cap *= 2u;
        uint8_t *grown = (uint8_t *)realloc(n->data, new_cap);
        if (!grown) return -ENOMEM;
        if (new_cap > n->size) {
            memset(grown + n->size, 0, new_cap - n->size);
        }
        n->data = grown;
        n->cap = new_cap;
    }
    if (size > 0) {
        memcpy(n->data + offset, buf, size);
    }
    if (end > n->size) n->size = end;
    n->mtime_sec = now_sec();
    return (int)size;
}

static int memfs_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
    (void)fi;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    if (size < 0) return -EINVAL;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    struct memfs_node *n = &st->nodes[idx];
    if (n->is_dir) return -EISDIR;
    const size_t target = (size_t)size;
    if (target > n->cap) {
        uint8_t *grown = (uint8_t *)realloc(n->data, target);
        if (!grown) return -ENOMEM;
        memset(grown + n->size, 0, target - n->size);
        n->data = grown;
        n->cap = target;
    } else if (target > n->size) {
        memset(n->data + n->size, 0, target - n->size);
    }
    n->size = target;
    n->mtime_sec = now_sec();
    return 0;
}

static int memfs_mkdir(const char *path, mode_t mode) {
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    char parent[MEMFS_MAX_PATH];
    if (parent_of(path, parent, sizeof(parent)) != 0) return -EINVAL;
    const int pidx = find_node_idx(st, parent);
    if (pidx < 0 || !st->nodes[pidx].is_dir) return -ENOENT;
    const int rc = alloc_node(st, path, 1, mode ? mode : 0755);
    return rc < 0 ? rc : 0;
}

static int memfs_unlink(const char *path) {
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    if (st->nodes[idx].is_dir) return -EISDIR;
    free_node(&st->nodes[idx]);
    return 0;
}

static int memfs_rmdir(const char *path) {
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    if (strcmp(path, "/") == 0) return -EBUSY;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    if (!st->nodes[idx].is_dir) return -ENOTDIR;
    if (has_children(st, path)) return -ENOTEMPTY;
    free_node(&st->nodes[idx]);
    return 0;
}

static int memfs_rename(const char *from, const char *to, unsigned int flags) {
    (void)flags;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    if (strcmp(from, to) == 0) return 0;
    const int fidx = find_node_idx(st, from);
    if (fidx < 0) return -ENOENT;
    char parent[MEMFS_MAX_PATH];
    if (parent_of(to, parent, sizeof(parent)) != 0) return -EINVAL;
    const int pidx = find_node_idx(st, parent);
    if (pidx < 0 || !st->nodes[pidx].is_dir) return -ENOENT;
    const int tidx = find_node_idx(st, to);
    if (tidx >= 0) {
        if (st->nodes[tidx].is_dir && has_children(st, to)) return -ENOTEMPTY;
        free_node(&st->nodes[tidx]);
    }
    const size_t flen = strlen(from);
    const size_t tlen = strlen(to);
    if (st->nodes[fidx].is_dir) {
        for (int i = 0; i < MEMFS_MAX_NODES; ++i) {
            if (!st->nodes[i].used || i == fidx) continue;
            if (strncmp(st->nodes[i].path, from, flen) == 0 &&
                st->nodes[i].path[flen] == '/') {
                char updated[MEMFS_MAX_PATH];
                const char *suffix = st->nodes[i].path + flen;
                if (tlen + strlen(suffix) >= MEMFS_MAX_PATH) return -ENAMETOOLONG;
                memcpy(updated, to, tlen);
                strcpy(updated + tlen, suffix);
                strcpy(st->nodes[i].path, updated);
            }
        }
    }
    if (tlen >= MEMFS_MAX_PATH) return -ENAMETOOLONG;
    strcpy(st->nodes[fidx].path, to);
    st->nodes[fidx].mtime_sec = now_sec();
    return 0;
}

static int memfs_chmod(const char *path, mode_t mode, struct fuse_file_info *fi) {
    (void)fi;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    st->nodes[idx].mode = (st->nodes[idx].mode & S_IFMT) | (mode & 07777u);
    return 0;
}

static int memfs_utimens(const char *path, const struct timespec tv[2],
                         struct fuse_file_info *fi) {
    (void)fi;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    const int idx = find_node_idx(st, path);
    if (idx < 0) return -ENOENT;
    if (tv) {
        if (tv[0].tv_nsec == UTIME_NOW) st->nodes[idx].atime_sec = now_sec();
        else if (tv[0].tv_nsec != UTIME_OMIT) st->nodes[idx].atime_sec = tv[0].tv_sec;
        if (tv[1].tv_nsec == UTIME_NOW) st->nodes[idx].mtime_sec = now_sec();
        else if (tv[1].tv_nsec != UTIME_OMIT) st->nodes[idx].mtime_sec = tv[1].tv_sec;
    }
    return 0;
}

static int memfs_statfs(const char *path, struct statvfs *stbuf) {
    (void)path;
    struct memfs_state *st = get_state();
    uint64_t used_nodes = 0;
    if (st) {
        for (int i = 0; i < MEMFS_MAX_NODES; ++i) {
            if (st->nodes[i].used) ++used_nodes;
        }
    }
    memset(stbuf, 0, sizeof(struct statvfs));
    stbuf->f_bsize = 4096;
    stbuf->f_frsize = 4096;
    stbuf->f_blocks = 16384;
    stbuf->f_bfree = 16000;
    stbuf->f_bavail = 16000;
    stbuf->f_files = MEMFS_MAX_NODES;
    stbuf->f_ffree = MEMFS_MAX_NODES - used_nodes;
    stbuf->f_namemax = MEMFS_MAX_PATH - 1;
    return 0;
}

static int memfs_access(const char *path, int mask) {
    (void)mask;
    struct memfs_state *st = get_state();
    if (!st) return -EIO;
    return find_node_idx(st, path) >= 0 ? 0 : -ENOENT;
}

static const struct fuse_operations kMemfsOps = {
    .init     = memfs_init,
    .destroy  = memfs_destroy,
    .getattr  = memfs_getattr,
    .readdir  = memfs_readdir,
    .open     = memfs_open,
    .create   = memfs_create,
    .read     = memfs_read,
    .write    = memfs_write,
    .truncate = memfs_truncate,
    .mkdir    = memfs_mkdir,
    .unlink   = memfs_unlink,
    .rmdir    = memfs_rmdir,
    .rename   = memfs_rename,
    .chmod    = memfs_chmod,
    .utimens  = memfs_utimens,
    .statfs   = memfs_statfs,
    .access   = memfs_access,
};

int main(int argc, char *argv[]) {
    return fuse_main(argc, argv, &kMemfsOps, NULL);
}
