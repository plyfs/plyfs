/**
 * @file hello_fuse2.c
 * @brief Classic FUSE 2.6 (`#define FUSE_USE_VERSION 26` + `#include <fuse.h>`)
 *        filesystem compiled unmodified in pure ISO C99 across Windows, Linux,
 *        and macOS via PlyFS drop-in FUSE2 compatibility branch.
 *
 * Demonstrates:
 *   - 2-argument `getattr(path, stbuf)`
 *   - 5-argument `readdir` with 4-argument `filler(buf, name, st, off)`
 *   - 1-argument `init(conn)`
 *   - `read_buf` (with `fuse_bufvec` / `FUSE_BUFVEC_INIT`) bridged automatically
 *     even when `read` is NULL.
 */

#define FUSE_USE_VERSION 26
#include <fuse.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static const char *kHelloPath = "/hello_v2.txt";
static const char *kHelloBody = "Hello from FUSE 2.6 drop-in (<fuse.h>) on PlyFS!\n";

static void *v2_init(struct fuse_conn_info *conn) {
    (void)conn;
    return NULL;
}

static int v2_getattr(const char *path, struct stat *stbuf) {
    memset(stbuf, 0, sizeof(struct stat));
    if (strcmp(path, "/") == 0) {
        stbuf->st_mode = S_IFDIR | 0555;
        stbuf->st_nlink = 2;
        return 0;
    }
    if (strcmp(path, kHelloPath) == 0) {
        stbuf->st_mode = S_IFREG | 0444;
        stbuf->st_nlink = 1;
        stbuf->st_size = (off_t)strlen(kHelloBody);
        return 0;
    }
    return -ENOENT;
}

static int v2_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                      off_t offset, struct fuse_file_info *fi) {
    (void)offset;
    (void)fi;
    if (strcmp(path, "/") != 0) return -ENOENT;
    filler(buf, ".", NULL, 0);
    filler(buf, "..", NULL, 0);
    filler(buf, "hello_v2.txt", NULL, 0);
    return 0;
}

static int v2_open(const char *path, struct fuse_file_info *fi) {
    if (strcmp(path, kHelloPath) != 0) return -ENOENT;
    if ((fi->flags & PLYFS_O_ACCMODE) != PLYFS_O_RDONLY) return -EACCES;
    return 0;
}

static int v2_read_buf(const char *path, struct fuse_bufvec **bufp,
                       size_t size, off_t offset, struct fuse_file_info *fi) {
    size_t len;
    struct fuse_bufvec *src;
    (void)fi;
    if (strcmp(path, kHelloPath) != 0) return -ENOENT;
    len = strlen(kHelloBody);
    if (offset < 0 || (size_t)offset >= len) {
        *bufp = NULL;
        return 0;
    }
    if ((size_t)offset + size > len) {
        size = len - (size_t)offset;
    }
    src = (struct fuse_bufvec *)malloc(sizeof(struct fuse_bufvec));
    if (!src) return -ENOMEM;
    *src = FUSE_BUFVEC_INIT(size);
    src->buf[0].mem = (void *)(uintptr_t)(kHelloBody + offset);
    *bufp = src;
    return 0;
}

static const struct fuse_operations v2_ops = {
    .init     = v2_init,
    .getattr  = v2_getattr,
    .readdir  = v2_readdir,
    .open     = v2_open,
    .read_buf = v2_read_buf,
};

int main(int argc, char *argv[]) {
    return fuse_main(argc, argv, &v2_ops, NULL);
}
