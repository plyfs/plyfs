/**
 * @file hello_fuse3.c
 * @brief Classic libfuse3 "hello" filesystem compiled unmodified on Windows &
 *        Linux via PlyFS's drop-in `<fuse3/fuse.h>` + `fuse_main()` shim.
 *
 * Zero `#ifdef _WIN32`, zero `<windows.h>`, pure ISO C99.
 */

#define FUSE_USE_VERSION 31
#include <fuse3/fuse.h>

#include <errno.h>
#include <string.h>

static const char *kHelloPath = "/hello.txt";
static const char *kHelloBody = "Hello from Drop-in <fuse3/fuse.h> on PlyFS!\n";
static const char *kInfoDir   = "/info";
static const char *kInfoPath  = "/info/readme.txt";
static const char *kInfoBody  = "Compiled once in pure C99 with zero #ifdef _WIN32.\n";

static int hello_getattr(const char *path, struct stat *stbuf,
                         struct fuse_file_info *fi) {
    (void)fi;
    memset(stbuf, 0, sizeof(struct stat));

    if (strcmp(path, "/") == 0 || strcmp(path, kInfoDir) == 0) {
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
    if (strcmp(path, kInfoPath) == 0) {
        stbuf->st_mode = S_IFREG | 0444;
        stbuf->st_nlink = 1;
        stbuf->st_size = (off_t)strlen(kInfoBody);
        return 0;
    }
    return -ENOENT;
}

static int hello_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                         off_t offset, struct fuse_file_info *fi,
                         enum fuse_readdir_flags flags) {
    (void)offset;
    (void)fi;
    (void)flags;

    if (strcmp(path, "/") == 0) {
        filler(buf, ".", NULL, 0, (enum fuse_fill_dir_flags)0);
        filler(buf, "..", NULL, 0, (enum fuse_fill_dir_flags)0);
        filler(buf, "hello.txt", NULL, 0, (enum fuse_fill_dir_flags)0);
        filler(buf, "info", NULL, 0, (enum fuse_fill_dir_flags)0);
        return 0;
    }
    if (strcmp(path, kInfoDir) == 0) {
        filler(buf, ".", NULL, 0, (enum fuse_fill_dir_flags)0);
        filler(buf, "..", NULL, 0, (enum fuse_fill_dir_flags)0);
        filler(buf, "readme.txt", NULL, 0, (enum fuse_fill_dir_flags)0);
        return 0;
    }
    return -ENOENT;
}

static int hello_open(const char *path, struct fuse_file_info *fi) {
    if (strcmp(path, kHelloPath) != 0 && strcmp(path, kInfoPath) != 0) {
        return -ENOENT;
    }
    if ((fi->flags & PLYFS_O_ACCMODE) != PLYFS_O_RDONLY) {
        return -EACCES;
    }
    return 0;
}

static int hello_read(const char *path, char *buf, size_t size, off_t offset,
                      struct fuse_file_info *fi) {
    (void)fi;
    const char *body = NULL;
    if (strcmp(path, kHelloPath) == 0) body = kHelloBody;
    else if (strcmp(path, kInfoPath) == 0) body = kInfoBody;
    else return -ENOENT;

    const size_t len = strlen(body);
    if (offset < 0 || (size_t)offset >= len) {
        return 0;
    }
    size_t avail = len - (size_t)offset;
    if (size > avail) size = avail;
    memcpy(buf, body + offset, size);
    return (int)size;
}

static int hello_statfs(const char *path, struct statvfs *st) {
    (void)path;
    memset(st, 0, sizeof(struct statvfs));
    st->f_bsize = 4096;
    st->f_frsize = 4096;
    st->f_blocks = 16;
    st->f_namemax = 255;
    return 0;
}

static const struct fuse_operations kHelloOps = {
    .getattr = hello_getattr,
    .readdir = hello_readdir,
    .open    = hello_open,
    .read    = hello_read,
    .statfs  = hello_statfs,
};

int main(int argc, char *argv[]) {
    return fuse_main(argc, argv, &kHelloOps, NULL);
}
