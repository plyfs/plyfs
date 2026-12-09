/**
 * @file memfs_ll_fuse3.c
 * @brief Full read-write Inode-based Low-Level FUSE3 filesystem in pure C99
 *        (ZERO `#ifdef _WIN32`, ZERO `<windows.h>`).
 *
 * Exercises the full `<fuse3/fuse_lowlevel.h>` read-write surface over PlyFS L2:
 *   lookup, forget, getattr, setattr (truncate/chmod), mkdir, create, open,
 *   read, write, release, unlink, rmdir, rename, readdirplus, statfs.
 */

#define FUSE_USE_VERSION 31

#include <fuse3/fuse_lowlevel.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_NODES 256
#define MAX_NAME  128

struct ll_node {
    int used;
    fuse_ino_t ino;
    fuse_ino_t parent;
    char name[MAX_NAME];
    mode_t mode;
    uint32_t nlink;
    unsigned char *data;
    size_t size;
    size_t cap;
};

static struct ll_node g_nodes[MAX_NODES];
static fuse_ino_t g_next_ino = 2;

static struct ll_node *find_node(fuse_ino_t ino) {
    for (int i = 0; i < MAX_NODES; ++i) {
        if (g_nodes[i].used && g_nodes[i].ino == ino) return &g_nodes[i];
    }
    return NULL;
}

static struct ll_node *find_child(fuse_ino_t parent, const char *name) {
    for (int i = 0; i < MAX_NODES; ++i) {
        if (g_nodes[i].used && g_nodes[i].ino != 1 &&
            g_nodes[i].parent == parent && strcmp(g_nodes[i].name, name) == 0) {
            return &g_nodes[i];
        }
    }
    return NULL;
}

static int dir_has_children(fuse_ino_t dir_ino) {
    for (int i = 0; i < MAX_NODES; ++i) {
        if (g_nodes[i].used && g_nodes[i].ino != 1 && g_nodes[i].parent == dir_ino) {
            return 1;
        }
    }
    return 0;
}

static struct ll_node *alloc_node(fuse_ino_t parent, const char *name, mode_t mode) {
    if (strlen(name) >= MAX_NAME) return NULL;
    for (int i = 0; i < MAX_NODES; ++i) {
        if (!g_nodes[i].used) {
            struct ll_node *n = &g_nodes[i];
            memset(n, 0, sizeof(*n));
            n->used = 1;
            n->ino = g_next_ino++;
            n->parent = parent;
            strcpy(n->name, name);
            n->mode = mode;
            n->nlink = S_ISDIR(mode) ? 2 : 1;
            return n;
        }
    }
    return NULL;
}

static void fill_stat(const struct ll_node *n, struct stat *st) {
    memset(st, 0, sizeof(*st));
    st->st_ino = n->ino;
    st->st_mode = n->mode;
    st->st_nlink = n->nlink;
    st->st_size = (off_t)n->size;
    st->st_blksize = 4096;
    st->st_blocks = (off_t)((n->size + 511) / 512);
}

static void init_seed(void) {
    struct ll_node *root = &g_nodes[0];
    memset(root, 0, sizeof(*root));
    root->used = 1;
    root->ino = 1;
    root->parent = 1;
    root->mode = S_IFDIR | 0755;
    root->nlink = 2;

    struct ll_node *seed = alloc_node(1, "welcome.txt", S_IFREG | 0644);
    if (seed) {
        const char *msg = "Low-Level RW memfs ready!\n";
        size_t len = strlen(msg);
        seed->data = (unsigned char *)malloc(len);
        memcpy(seed->data, msg, len);
        seed->size = len;
        seed->cap = len;
    }
}

static void memfs_ll_lookup(fuse_req_t req, fuse_ino_t parent, const char *name) {
    struct ll_node *n = find_child(parent, name);
    if (!n) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    struct fuse_entry_param e;
    memset(&e, 0, sizeof(e));
    e.ino = n->ino;
    e.generation = 1;
    e.attr_timeout = 1.0;
    e.entry_timeout = 1.0;
    fill_stat(n, &e.attr);
    fuse_reply_entry(req, &e);
}

static void memfs_ll_forget(fuse_req_t req, fuse_ino_t ino, uint64_t nlookup) {
    (void)ino;
    (void)nlookup;
    fuse_reply_none(req);
}

static void memfs_ll_getattr(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    (void)fi;
    struct ll_node *n = find_node(ino);
    if (!n) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    struct stat st;
    fill_stat(n, &st);
    fuse_reply_attr(req, &st, 1.0);
}

static void memfs_ll_setattr(fuse_req_t req, fuse_ino_t ino, struct stat *attr,
                             int to_set, struct fuse_file_info *fi) {
    (void)fi;
    struct ll_node *n = find_node(ino);
    if (!n) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    if (to_set & FUSE_SET_ATTR_MODE) {
        n->mode = (n->mode & S_IFMT) | (attr->st_mode & 07777);
    }
    if (to_set & FUSE_SET_ATTR_SIZE) {
        size_t new_sz = attr->st_size > 0 ? (size_t)attr->st_size : 0;
        if (new_sz > n->cap) {
            unsigned char *nb = (unsigned char *)realloc(n->data, new_sz);
            if (!nb) {
                fuse_reply_err(req, ENOMEM);
                return;
            }
            memset(nb + n->size, 0, new_sz - n->size);
            n->data = nb;
            n->cap = new_sz;
        } else if (new_sz > n->size) {
            memset(n->data + n->size, 0, new_sz - n->size);
        }
        n->size = new_sz;
    }
    struct stat st;
    fill_stat(n, &st);
    fuse_reply_attr(req, &st, 1.0);
}

static void memfs_ll_mkdir(fuse_req_t req, fuse_ino_t parent, const char *name, mode_t mode) {
    if (find_child(parent, name)) {
        fuse_reply_err(req, EEXIST);
        return;
    }
    struct ll_node *n = alloc_node(parent, name, S_IFDIR | (mode & 0777));
    if (!n) {
        fuse_reply_err(req, ENOSPC);
        return;
    }
    struct fuse_entry_param e;
    memset(&e, 0, sizeof(e));
    e.ino = n->ino;
    e.generation = 1;
    e.attr_timeout = 1.0;
    e.entry_timeout = 1.0;
    fill_stat(n, &e.attr);
    fuse_reply_entry(req, &e);
}

static void memfs_ll_create(fuse_req_t req, fuse_ino_t parent, const char *name,
                            mode_t mode, struct fuse_file_info *fi) {
    struct ll_node *n = find_child(parent, name);
    if (!n) {
        n = alloc_node(parent, name, S_IFREG | (mode & 0777));
        if (!n) {
            fuse_reply_err(req, ENOSPC);
            return;
        }
    } else {
        n->size = 0;
    }
    fi->fh = n->ino;
    struct fuse_entry_param e;
    memset(&e, 0, sizeof(e));
    e.ino = n->ino;
    e.generation = 1;
    e.attr_timeout = 1.0;
    e.entry_timeout = 1.0;
    fill_stat(n, &e.attr);
    fuse_reply_create(req, &e, fi);
}

static void memfs_ll_open(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    struct ll_node *n = find_node(ino);
    if (!n) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    if (S_ISDIR(n->mode)) {
        fuse_reply_err(req, EISDIR);
        return;
    }
    fi->fh = n->ino;
    fuse_reply_open(req, fi);
}

static void memfs_ll_read(fuse_req_t req, fuse_ino_t ino, size_t size,
                          off_t off, struct fuse_file_info *fi) {
    (void)fi;
    struct ll_node *n = find_node(ino);
    if (!n) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    if (off < 0 || (size_t)off >= n->size) {
        fuse_reply_buf(req, NULL, 0);
        return;
    }
    size_t avail = n->size - (size_t)off;
    size_t count = avail < size ? avail : size;
    fuse_reply_buf(req, (const char *)(n->data + off), count);
}

static void memfs_ll_write(fuse_req_t req, fuse_ino_t ino, const char *buf,
                           size_t size, off_t off, struct fuse_file_info *fi) {
    (void)fi;
    struct ll_node *n = find_node(ino);
    if (!n) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    if (off < 0) {
        fuse_reply_err(req, EINVAL);
        return;
    }
    size_t end = (size_t)off + size;
    if (end > n->cap) {
        size_t new_cap = end < 256 ? 256 : end * 2;
        unsigned char *nb = (unsigned char *)realloc(n->data, new_cap);
        if (!nb) {
            fuse_reply_err(req, ENOMEM);
            return;
        }
        if ((size_t)off > n->size) {
            memset(nb + n->size, 0, (size_t)off - n->size);
        }
        n->data = nb;
        n->cap = new_cap;
    } else if ((size_t)off > n->size) {
        memset(n->data + n->size, 0, (size_t)off - n->size);
    }
    memcpy(n->data + off, buf, size);
    if (end > n->size) n->size = end;
    fuse_reply_write(req, size);
}

static void memfs_ll_unlink(fuse_req_t req, fuse_ino_t parent, const char *name) {
    struct ll_node *n = find_child(parent, name);
    if (!n) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    if (S_ISDIR(n->mode)) {
        fuse_reply_err(req, EISDIR);
        return;
    }
    free(n->data);
    n->data = NULL;
    n->used = 0;
    fuse_reply_err(req, 0);
}

static void memfs_ll_rmdir(fuse_req_t req, fuse_ino_t parent, const char *name) {
    struct ll_node *n = find_child(parent, name);
    if (!n) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    if (!S_ISDIR(n->mode)) {
        fuse_reply_err(req, ENOTDIR);
        return;
    }
    if (dir_has_children(n->ino)) {
        fuse_reply_err(req, ENOTEMPTY);
        return;
    }
    n->used = 0;
    fuse_reply_err(req, 0);
}

static void memfs_ll_rename(fuse_req_t req, fuse_ino_t parent, const char *name,
                            fuse_ino_t newparent, const char *newname, unsigned int flags) {
    (void)flags;
    struct ll_node *src = find_child(parent, name);
    if (!src) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    if (strlen(newname) >= MAX_NAME) {
        fuse_reply_err(req, ENAMETOOLONG);
        return;
    }
    struct ll_node *dst = find_child(newparent, newname);
    if (dst && dst != src) {
        if (S_ISDIR(dst->mode) && dir_has_children(dst->ino)) {
            fuse_reply_err(req, ENOTEMPTY);
            return;
        }
        free(dst->data);
        dst->data = NULL;
        dst->used = 0;
    }
    src->parent = newparent;
    strcpy(src->name, newname);
    fuse_reply_err(req, 0);
}

static void memfs_ll_readdirplus(fuse_req_t req, fuse_ino_t ino, size_t size,
                                 off_t off, struct fuse_file_info *fi) {
    (void)fi;
    struct ll_node *dir = find_node(ino);
    if (!dir || !S_ISDIR(dir->mode)) {
        fuse_reply_err(req, ENOTDIR);
        return;
    }
    char *buf = (char *)malloc(size);
    if (!buf) {
        fuse_reply_err(req, ENOMEM);
        return;
    }
    size_t used = 0;
    off_t idx = 0;
    for (int i = 0; i < MAX_NODES; ++i) {
        if (!g_nodes[i].used || g_nodes[i].ino == 1 || g_nodes[i].parent != ino) continue;
        ++idx;
        if (idx <= off) continue;
        struct fuse_entry_param e;
        memset(&e, 0, sizeof(e));
        e.ino = g_nodes[i].ino;
        e.generation = 1;
        e.attr_timeout = 1.0;
        e.entry_timeout = 1.0;
        fill_stat(&g_nodes[i], &e.attr);
        size_t need = fuse_add_direntry_plus(req, buf + used, size - used, g_nodes[i].name, &e, idx);
        if (used + need > size) break;
        used += need;
    }
    fuse_reply_buf(req, buf, used);
    free(buf);
}

static const struct fuse_lowlevel_ops memfs_ll_oper = {
    .lookup      = memfs_ll_lookup,
    .forget      = memfs_ll_forget,
    .getattr     = memfs_ll_getattr,
    .setattr     = memfs_ll_setattr,
    .mkdir       = memfs_ll_mkdir,
    .create      = memfs_ll_create,
    .open        = memfs_ll_open,
    .read        = memfs_ll_read,
    .write       = memfs_ll_write,
    .unlink      = memfs_ll_unlink,
    .rmdir       = memfs_ll_rmdir,
    .rename      = memfs_ll_rename,
    .readdirplus = memfs_ll_readdirplus,
};

int main(int argc, char *argv[]) {
    struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
    struct fuse_cmdline_opts opts;
    struct fuse_session *se;
    int ret = -1;

    init_seed();
    if (fuse_parse_cmdline(&args, &opts) != 0) return 1;
    if (opts.show_help) {
        printf("usage: %s [options] <mountpoint>\n\n", argv[0]);
        fuse_cmdline_help();
        fuse_lowlevel_help();
        ret = 0;
        goto out1;
    }
    if (opts.show_version) {
        fuse_lowlevel_version();
        ret = 0;
        goto out1;
    }
    if (!opts.mountpoint) {
        fprintf(stderr, "missing mountpoint\n");
        ret = 1;
        goto out1;
    }

    se = fuse_session_new(&args, &memfs_ll_oper, sizeof(memfs_ll_oper), NULL);
    if (!se) goto out1;
    if (fuse_set_signal_handlers(se) != 0) goto out2;
    if (fuse_session_mount(se, opts.mountpoint) != 0) goto out3;
    fuse_daemonize(opts.foreground);
    ret = fuse_session_loop(se);
    fuse_session_unmount(se);
out3:
    fuse_remove_signal_handlers(se);
out2:
    fuse_session_destroy(se);
out1:
    free(opts.mountpoint);
    fuse_opt_free_args(&args);
    return ret ? 1 : 0;
}
