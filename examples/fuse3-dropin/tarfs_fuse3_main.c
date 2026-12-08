/**
 * @file tarfs_fuse3_main.c
 * @brief Cross-platform C99 CLI mounting any POSIX ustar `.tar` archive via
 *        `examples/fuse-tarfs-port/tarfs_fuse.c` + PlyFS `plyfs_fuse_main_real()`.
 *
 * Usage:
 *   tarfs_fuse3 <archive.tar> <mountpoint> [FUSE options...]
 */

#include "vfsbridge/plyfs_vfs_c.h"
#include "../fuse-tarfs-port/tarfs_fuse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int load_entire_file(const char *path, unsigned char **out_buf, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return -1;
    }
    rewind(fp);
    unsigned char *buf = (unsigned char *)malloc((size_t)(sz > 0 ? sz : 1));
    if (!buf) {
        fclose(fp);
        return -1;
    }
    if (sz > 0 && fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    *out_buf = buf;
    *out_len = (size_t)sz;
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc >= 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 ||
                      strcmp(argv[1], "-V") == 0 || strcmp(argv[1], "--version") == 0)) {
        struct plyfs_fuse_operations ops;
        tarfs_fill_fuse_ops(&ops);
        return plyfs_fuse_main_real(argc, argv, &ops, sizeof(ops), NULL);
    }
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <archive.tar> <mountpoint> [FUSE options...]\n",
                argc > 0 ? argv[0] : "tarfs_fuse3");
        return 2;
    }

    unsigned char *tar_bytes = NULL;
    size_t tar_len = 0;
    if (load_entire_file(argv[1], &tar_bytes, &tar_len) != 0) {
        fprintf(stderr, "tarfs_fuse3: failed to read '%s'\n", argv[1]);
        return 1;
    }
    struct tarfs_ctx *ctx = tarfs_create_from_buffer(tar_bytes, tar_len);
    free(tar_bytes);
    if (!ctx) {
        fprintf(stderr, "tarfs_fuse3: invalid ustar TAR archive '%s'\n", argv[1]);
        return 1;
    }

    struct plyfs_fuse_operations ops;
    tarfs_fill_fuse_ops(&ops);

    /* Forward argv without the archive path to plyfs_fuse_main_real */
    char **fuse_argv = (char **)calloc((size_t)argc, sizeof(char *));
    if (!fuse_argv) {
        tarfs_free(ctx);
        return 1;
    }
    fuse_argv[0] = argv[0];
    for (int i = 2; i < argc; ++i) {
        fuse_argv[i - 1] = argv[i];
    }
    const int rc = plyfs_fuse_main_real(argc - 1, fuse_argv, &ops, sizeof(ops), ctx);
    free(fuse_argv);
    return rc;
}
