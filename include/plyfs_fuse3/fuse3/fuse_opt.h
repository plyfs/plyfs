/**
 * @file fuse3/fuse_opt.h
 * @brief Pure-MIT Drop-in `<fuse3/fuse_opt.h>` compatible option parser for PlyFS.
 */

#ifndef PLYFS_DROPIN_FUSE3_FUSE_OPT_H
#define PLYFS_DROPIN_FUSE3_FUSE_OPT_H

#include <stddef.h>
#include "vfsbridge/plyfs_vfs_c.h"

#ifdef __cplusplus
extern "C" {
#endif

struct fuse_opt {
    const char *templ;
    unsigned long offset;
    int value;
};

#define FUSE_OPT_KEY(templ, key) { templ, (unsigned long)-1, key }
#define FUSE_OPT_END { NULL, 0, 0 }

#define FUSE_OPT_KEY_OPT     (-1)
#define FUSE_OPT_KEY_NONOPT  (-2)
#define FUSE_OPT_KEY_KEEP    (-3)
#define FUSE_OPT_KEY_DISCARD (-4)

struct fuse_args {
    int argc;
    char **argv;
    int allocated;
};

#define FUSE_ARGS_INIT(argc, argv) { argc, argv, 0 }

typedef int (*fuse_opt_proc_t)(void *data, const char *arg, int key,
                               struct fuse_args *outargs);

/* Exported under plyfs_fuse_* ABI names to avoid ELF dynamic symbol interposition
 * with system libfuse3.so on Linux while remaining 100% source-compatible. */
#define fuse_opt_parse           plyfs_fuse_opt_parse
#define fuse_opt_add_opt         plyfs_fuse_opt_add_opt
#define fuse_opt_add_opt_escaped plyfs_fuse_opt_add_opt_escaped
#define fuse_opt_add_arg         plyfs_fuse_opt_add_arg
#define fuse_opt_insert_arg      plyfs_fuse_opt_insert_arg
#define fuse_opt_free_args       plyfs_fuse_opt_free_args
#define fuse_opt_match           plyfs_fuse_opt_match

PLYFS_SDK_API int plyfs_fuse_opt_parse(struct fuse_args *args,
                                       void *data,
                                       const struct fuse_opt opts[],
                                       fuse_opt_proc_t proc);

PLYFS_SDK_API int plyfs_fuse_opt_add_opt(char **opts, const char *opt);
PLYFS_SDK_API int plyfs_fuse_opt_add_opt_escaped(char **opts, const char *opt);
PLYFS_SDK_API int plyfs_fuse_opt_add_arg(struct fuse_args *args, const char *arg);
PLYFS_SDK_API int plyfs_fuse_opt_insert_arg(struct fuse_args *args, int pos, const char *arg);
PLYFS_SDK_API void plyfs_fuse_opt_free_args(struct fuse_args *args);
PLYFS_SDK_API int plyfs_fuse_opt_match(const struct fuse_opt opts[], const char *opt);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_DROPIN_FUSE3_FUSE_OPT_H */
