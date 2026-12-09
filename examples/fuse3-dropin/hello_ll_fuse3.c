/**
 * @file hello_ll_fuse3.c
 * @brief Standard pure-C99 `<fuse3/fuse_lowlevel.h>` demo (ZERO `#ifdef _WIN32`).
 *
 * Follows the canonical upstream libfuse3 `example/hello_ll.c` API lifecycle
 * (`fuse_parse_cmdline`, `fuse_session_new`, `fuse_set_signal_handlers`,
 * `fuse_session_mount`, `fuse_daemonize`, `fuse_session_loop`,
 * `fuse_session_unmount`, `fuse_session_destroy`) and mounts across Windows,
 * Linux, and macOS via PlyFS L2 `/dev/fuse` wire bridge.
 */

#define FUSE_USE_VERSION 31

#include <fuse3/fuse_lowlevel.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *hello_str = "Hello Low-Level FUSE3 via PlyFS L2 Wire Engine!\n";
static const char *hello_name = "hello";

static int hello_stat(fuse_ino_t ino, struct stat *stbuf) {
    memset(stbuf, 0, sizeof(*stbuf));
    stbuf->st_ino = ino;
    switch (ino) {
    case 1:
        stbuf->st_mode = S_IFDIR | 0755;
        stbuf->st_nlink = 2;
        break;
    case 2:
        stbuf->st_mode = S_IFREG | 0444;
        stbuf->st_nlink = 1;
        stbuf->st_size = (off_t)strlen(hello_str);
        break;
    default:
        return -1;
    }
    return 0;
}

static void hello_ll_getattr(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    struct stat stbuf;
    (void)fi;
    if (hello_stat(ino, &stbuf) == -1) {
        fuse_reply_err(req, ENOENT);
    } else {
        fuse_reply_attr(req, &stbuf, 1.0);
    }
}

static void hello_ll_lookup(fuse_req_t req, fuse_ino_t parent, const char *name) {
    struct fuse_entry_param e;
    if (parent != 1 || strcmp(name, hello_name) != 0) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    memset(&e, 0, sizeof(e));
    e.ino = 2;
    e.attr_timeout = 1.0;
    e.entry_timeout = 1.0;
    hello_stat(e.ino, &e.attr);
    fuse_reply_entry(req, &e);
}

struct dirbuf {
    char *p;
    size_t size;
};

static void dirbuf_add(fuse_req_t req, struct dirbuf *b, const char *name, fuse_ino_t ino) {
    struct stat stbuf;
    size_t oldsize = b->size;
    b->size += fuse_add_direntry(req, NULL, 0, name, NULL, 0);
    b->p = (char *)realloc(b->p, b->size);
    memset(&stbuf, 0, sizeof(stbuf));
    stbuf.st_ino = ino;
    stbuf.st_mode = (ino == 1) ? (S_IFDIR | 0755) : (S_IFREG | 0444);
    fuse_add_direntry(req, b->p + oldsize, b->size - oldsize, name, &stbuf, (off_t)b->size);
}

static int reply_buf_limited(fuse_req_t req, const char *buf, size_t bufsize,
                             off_t off, size_t maxsize) {
    if (off >= 0 && (size_t)off < bufsize) {
        size_t rem = bufsize - (size_t)off;
        return fuse_reply_buf(req, buf + off, rem < maxsize ? rem : maxsize);
    }
    return fuse_reply_buf(req, NULL, 0);
}

static void hello_ll_readdir(fuse_req_t req, fuse_ino_t ino, size_t size,
                             off_t off, struct fuse_file_info *fi) {
    struct dirbuf b;
    (void)fi;
    if (ino != 1) {
        fuse_reply_err(req, ENOTDIR);
        return;
    }
    memset(&b, 0, sizeof(b));
    dirbuf_add(req, &b, ".", 1);
    dirbuf_add(req, &b, "..", 1);
    dirbuf_add(req, &b, hello_name, 2);
    reply_buf_limited(req, b.p, b.size, off, size);
    free(b.p);
}

static void hello_ll_open(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    if (ino != 2) {
        fuse_reply_err(req, EISDIR);
    } else if ((fi->flags & O_ACCMODE) != O_RDONLY) {
        fuse_reply_err(req, EACCES);
    } else {
        fuse_reply_open(req, fi);
    }
}

static void hello_ll_read(fuse_req_t req, fuse_ino_t ino, size_t size,
                          off_t off, struct fuse_file_info *fi) {
    (void)fi;
    if (ino != 2) {
        fuse_reply_err(req, EINVAL);
        return;
    }
    reply_buf_limited(req, hello_str, strlen(hello_str), off, size);
}

static const struct fuse_lowlevel_ops hello_ll_oper = {
    .lookup  = hello_ll_lookup,
    .getattr = hello_ll_getattr,
    .readdir = hello_ll_readdir,
    .open    = hello_ll_open,
    .read    = hello_ll_read,
};

int main(int argc, char *argv[]) {
    struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
    struct fuse_cmdline_opts opts;
    struct fuse_session *se;
    int ret = -1;

    if (fuse_parse_cmdline(&args, &opts) != 0) {
        return 1;
    }
    if (opts.show_help) {
        printf("usage: %s [options] <mountpoint>\n\n", argv[0]);
        fuse_cmdline_help();
        fuse_lowlevel_help();
        ret = 0;
        goto err_out1;
    } else if (opts.show_version) {
        printf("FUSE library version: PlyFS-LL\n");
        fuse_lowlevel_version();
        ret = 0;
        goto err_out1;
    }
    if (opts.mountpoint == NULL) {
        printf("usage: %s [options] <mountpoint>\n", argv[0]);
        ret = 1;
        goto err_out1;
    }

    se = fuse_session_new(&args, &hello_ll_oper, sizeof(hello_ll_oper), NULL);
    if (se == NULL) goto err_out1;
    if (fuse_set_signal_handlers(se) != 0) goto err_out2;
    if (fuse_session_mount(se, opts.mountpoint) != 0) goto err_out3;
    fuse_daemonize(opts.foreground);

    if (opts.singlethread) {
        ret = fuse_session_loop(se);
    } else {
        struct fuse_loop_config cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.clone_fd = opts.clone_fd;
        cfg.max_idle_threads = opts.max_idle_threads;
        ret = fuse_session_loop_mt(se, &cfg);
    }

    fuse_session_unmount(se);
err_out3:
    fuse_remove_signal_handlers(se);
err_out2:
    fuse_session_destroy(se);
err_out1:
    free(opts.mountpoint);
    fuse_opt_free_args(&args);
    return ret ? 1 : 0;
}
