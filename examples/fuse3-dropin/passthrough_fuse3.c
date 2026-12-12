/**
 * @file passthrough_fuse3.c
 * @brief Pure-C99 POSIX host-directory passthrough FUSE3 filesystem (ZERO `#ifdef _WIN32`).
 *
 * Uses standard POSIX syscalls (`lstat`, `fstat`, `opendir`/`readdir` with `d_type`,
 * `open`, `pread`, `pwrite`, `fsync`, `ftruncate`, `mkdir(path, mode)`, `unlink`,
 * `rmdir`, `rename`, `statvfs`, `flock`) and compiles unmodified on BOTH Windows
 * (via PlyFS `plyfs_posix_win32.h`) and Linux/macOS!
 *
 * Usage:
 *   passthrough_fuse3 --root=<source_dir> -f [-o frontend=winfsp,ready_file=...] <mountpoint>
 */

#define FUSE_USE_VERSION 31
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE /* dirent.d_type and DT_DIR */
#endif

#include <fuse3/fuse.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

struct pt_opts {
    char *root;
};

static struct pt_opts g_opts = { NULL };

static const struct fuse_opt g_opt_spec[] = {
    { "--root=%s", offsetof(struct pt_opts, root), 1 },
    FUSE_OPT_END
};

static int build_full_path(const char *rel, char *out, size_t cap) {
    const char *root = (g_opts.root && g_opts.root[0] != '\0') ? g_opts.root : ".";
    size_t rlen = strlen(root);
    while (rlen > 1 && (root[rlen - 1] == '/' || root[rlen - 1] == '\\')) --rlen;
    if (!rel || rel[0] == '\0' || (rel[0] == '/' && rel[1] == '\0')) {
        if (rlen + 1 > cap) return -ENAMETOOLONG;
        memcpy(out, root, rlen);
        out[rlen] = '\0';
        return 0;
    }
    while (*rel == '/') ++rel;
    int n = snprintf(out, cap, "%.*s/%s", (int)rlen, root, rel);
    return (n < 0 || (size_t)n >= cap) ? -ENAMETOOLONG : 0;
}

static int pt_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    int res;
    if (fi && fi->fh != 0) {
        res = fstat((int)(fi->fh - 1), stbuf);
    } else {
        char fp[1024];
        res = build_full_path(path, fp, sizeof(fp));
        if (res < 0) return res;
        res = lstat(fp, stbuf);
    }
    return (res == -1) ? -errno : 0;
}

static int pt_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                      off_t offset, struct fuse_file_info *fi,
                      enum fuse_readdir_flags flags) {
    (void)offset;
    (void)fi;
    (void)flags;
    char fp[1024];
    int rc = build_full_path(path, fp, sizeof(fp));
    if (rc < 0) return rc;

    DIR *dp = opendir(fp);
    if (!dp) return -errno;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_ino = de->d_ino;
        st.st_mode = ((mode_t)de->d_type << 12) | ((de->d_type == DT_DIR) ? 0755u : 0644u);
        if (filler(buf, de->d_name, &st, 0, (enum fuse_fill_dir_flags)0)) break;
    }
    closedir(dp);
    return 0;
}

static int pt_open(const char *path, struct fuse_file_info *fi) {
    char fp[1024];
    int rc = build_full_path(path, fp, sizeof(fp));
    if (rc < 0) return rc;
    int fd = open(fp, fi->flags);
    if (fd == -1) return -errno;
    fi->fh = (uint64_t)fd + 1u;
    return 0;
}

static int pt_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    char fp[1024];
    int rc = build_full_path(path, fp, sizeof(fp));
    if (rc < 0) return rc;
    int fd = open(fp, fi->flags | O_CREAT | O_RDWR, mode);
    if (fd == -1) return -errno;
    fi->fh = (uint64_t)fd + 1u;
    return 0;
}

static int pt_read(const char *path, char *buf, size_t size, off_t offset,
                   struct fuse_file_info *fi) {
    (void)path;
    int fd = (int)(fi->fh - 1);
    int64_t res = (int64_t)pread(fd, buf, size, offset);
    return (res == -1) ? -errno : (int)res;
}

static int pt_write(const char *path, const char *buf, size_t size, off_t offset,
                    struct fuse_file_info *fi) {
    (void)path;
    int fd = (int)(fi->fh - 1);
    int64_t res = (int64_t)pwrite(fd, buf, size, offset);
    return (res == -1) ? -errno : (int)res;
}

static int pt_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
    int res;
    if (fi && fi->fh != 0) {
        res = ftruncate((int)(fi->fh - 1), size);
    } else {
        char fp[1024];
        res = build_full_path(path, fp, sizeof(fp));
        if (res < 0) return res;
        res = truncate(fp, size);
    }
    return (res == -1) ? -errno : 0;
}

static int pt_fsync(const char *path, int datasync, struct fuse_file_info *fi) {
    (void)path;
    (void)datasync;
    int fd = (int)(fi->fh - 1);
    return (fsync(fd) == -1) ? -errno : 0;
}

static int pt_release(const char *path, struct fuse_file_info *fi) {
    (void)path;
    if (fi && fi->fh != 0) {
        close((int)(fi->fh - 1));
        fi->fh = 0;
    }
    return 0;
}

static int pt_mkdir(const char *path, mode_t mode) {
    char fp[1024];
    int rc = build_full_path(path, fp, sizeof(fp));
    if (rc < 0) return rc;
    return (mkdir(fp, mode) == -1) ? -errno : 0;
}

static int pt_unlink(const char *path) {
    char fp[1024];
    int rc = build_full_path(path, fp, sizeof(fp));
    if (rc < 0) return rc;
    return (unlink(fp) == -1) ? -errno : 0;
}

static int pt_rmdir(const char *path) {
    char fp[1024];
    int rc = build_full_path(path, fp, sizeof(fp));
    if (rc < 0) return rc;
    return (rmdir(fp) == -1) ? -errno : 0;
}

static int pt_rename(const char *from, const char *to, unsigned int flags) {
    (void)flags;
    char f1[1024], f2[1024];
    int rc = build_full_path(from, f1, sizeof(f1));
    if (rc < 0) return rc;
    rc = build_full_path(to, f2, sizeof(f2));
    if (rc < 0) return rc;
    return (rename(f1, f2) == -1) ? -errno : 0;
}

static int pt_statfs(const char *path, struct statvfs *stbuf) {
    char fp[1024];
    int rc = build_full_path(path, fp, sizeof(fp));
    if (rc < 0) return rc;
    return (statvfs(fp, stbuf) == -1) ? -errno : 0;
}

static const struct fuse_operations pt_oper = {
    .getattr  = pt_getattr,
    .readdir  = pt_readdir,
    .open     = pt_open,
    .create   = pt_create,
    .read     = pt_read,
    .write    = pt_write,
    .truncate = pt_truncate,
    .fsync    = pt_fsync,
    .release  = pt_release,
    .mkdir    = pt_mkdir,
    .unlink   = pt_unlink,
    .rmdir    = pt_rmdir,
    .rename   = pt_rename,
    .statfs   = pt_statfs,
};

int main(int argc, char *argv[]) {
    struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
    if (fuse_opt_parse(&args, &g_opts, g_opt_spec, NULL) == -1) {
        return 1;
    }
    int ret = fuse_main(args.argc, args.argv, &pt_oper, NULL);
    fuse_opt_free_args(&args);
    free(g_opts.root);
    return ret;
}
