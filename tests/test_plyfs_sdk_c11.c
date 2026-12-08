/**
 * @file test_plyfs_sdk_c11.c
 * @brief Pure C11 contract & zero-driver VFS read test for `plyfs_vfs_c.h` / `plyfs-sdk`.
 */

#include "vfsbridge/plyfs_vfs_c.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct dir_collect_t {
    int saw_hello;
    int saw_readme;
    int count;
} dir_collect_t;

static int on_dir_entry(const plyfs_vfs_dir_entry_t *entry, void *user_data) {
    dir_collect_t *col = (dir_collect_t *)user_data;
    if (!entry || !entry->name || !col) return 1;
    col->count += 1;
    if (strcmp(entry->name, "HELLO.TXT") == 0) col->saw_hello = 1;
    if (strcmp(entry->name, "README.TXT") == 0) col->saw_readme = 1;
    return 0;
}

static int check_cond(const char *msg, int cond) {
    if (!cond) {
        fprintf(stderr, "[FAIL] %s (last_error='%s')\n", msg, plyfs_sdk_last_error());
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    int failures = 0;

    const char *ver = plyfs_sdk_version();
    failures += check_cond("plyfs_sdk_version non-empty", ver != NULL && ver[0] != '\0');

    plyfs_sdk_abi_layout_t layout;
    memset(&layout, 0, sizeof(layout));
    plyfs_sdk_get_abi_layout(&layout);
    failures += check_cond("abi layout version == 1", layout.version == PLYFS_VFS_ABI_VERSION);
    failures += check_cond("abi vfs_open_opts_size match",
                           layout.vfs_open_opts_size == (uint32_t)sizeof(plyfs_vfs_open_opts_t));
    failures += check_cond("abi vfs_stat_size match",
                           layout.vfs_stat_size == (uint32_t)sizeof(plyfs_vfs_stat_t));
    failures += check_cond("abi vfs_dir_entry_size match",
                           layout.vfs_dir_entry_size == (uint32_t)sizeof(plyfs_vfs_dir_entry_t));
    failures += check_cond("abi mount_opts_size match",
                           layout.mount_opts_size == (uint32_t)sizeof(plyfs_mount_opts_t));
    failures += check_cond("abi fuse_mount_opts_size match",
                           layout.fuse_mount_opts_size == (uint32_t)sizeof(plyfs_fuse_mount_opts_t));
    failures += check_cond("abi fuse_stat_size match",
                           layout.fuse_stat_size == (uint32_t)sizeof(struct plyfs_fuse_stat));
    failures += check_cond("abi fuse_file_info_size match",
                           layout.fuse_file_info_size == (uint32_t)sizeof(struct plyfs_fuse_file_info));
    failures += check_cond("abi fuse_operations_size match",
                           layout.fuse_operations_size == (uint32_t)sizeof(struct plyfs_fuse_operations));
    failures += check_cond("abi fuse_statvfs_size match",
                           layout.fuse_statvfs_size == (uint32_t)sizeof(struct plyfs_fuse_statvfs));
    failures += check_cond("abi fuse_timespec_size match",
                           layout.fuse_timespec_size == (uint32_t)sizeof(struct plyfs_fuse_timespec));

    uint64_t caps = plyfs_sdk_capabilities();
    (void)caps;

    if (argc < 2 || !argv[1] || argv[1][0] == '\0') {
        printf("test_plyfs_sdk_c11: ABI check passed (no demo image arg provided)\n");
        return failures == 0 ? 0 : 1;
    }

#if defined(_WIN32) || defined(PLYFS_SDK_TEST_HAS_BACKENDS)
    {
        const char *demo_path = argv[1];
        size_t spec_len = strlen(demo_path) + 16u;
        char *part_spec = (char *)malloc(spec_len);
        if (!part_spec) return 1;
        snprintf(part_spec, spec_len, "%s#part=1", demo_path);

        plyfs_vfs_open_opts_t vopts;
        plyfs_vfs_open_opts_init(&vopts);

        plyfs_vfs_t *vfs = NULL;
        plyfs_error_t err = plyfs_vfs_open(part_spec, &vopts, &vfs);
        free(part_spec);
        failures += check_cond("plyfs_vfs_open #part=1 succeeds", err == PLYFS_OK && vfs != NULL);
        if (vfs) {
            const char *fmt = plyfs_vfs_detected_format(vfs);
            failures += check_cond("detected format is iso", fmt && strcmp(fmt, "iso") == 0);

            plyfs_vfs_stat_t root_st;
            err = plyfs_vfs_stat(vfs, "/", &root_st);
            failures += check_cond("stat / succeeds and is_dir", err == PLYFS_OK && root_st.is_dir == 1u);

            dir_collect_t col;
            memset(&col, 0, sizeof(col));
            err = plyfs_vfs_readdir(vfs, "/", on_dir_entry, &col);
            failures += check_cond("readdir / finds HELLO.TXT and README.TXT",
                                   err == PLYFS_OK && col.saw_hello && col.saw_readme && col.count >= 2);

            plyfs_vfs_stat_t hello_st;
            err = plyfs_vfs_stat(vfs, "/HELLO.TXT", &hello_st);
            failures += check_cond("stat /HELLO.TXT succeeds",
                                   err == PLYFS_OK && hello_st.is_dir == 0u && hello_st.size > 10u);

            char buf[256];
            memset(buf, 0, sizeof(buf));
            size_t got = 0;
            err = plyfs_vfs_read(vfs, "/HELLO.TXT", 0u, buf, sizeof(buf) - 1u, &got);
            failures += check_cond("read /HELLO.TXT matches expected demo text",
                                   err == PLYFS_OK && got == (size_t)hello_st.size &&
                                       strstr(buf, "Hello from plyfs QCOW2 -> GPT -> ISO9660 live demo!") != NULL);

            plyfs_vfs_file_t *fh = NULL;
            err = plyfs_vfs_file_open(vfs, "/HELLO.TXT", &fh);
            failures += check_cond("file_open /HELLO.TXT succeeds", err == PLYFS_OK && fh != NULL);
            if (fh) {
                char slice[32];
                size_t sgot = 0;
                memset(slice, 0, sizeof(slice));
                err = plyfs_vfs_file_read(fh, 6u, slice, 10u, &sgot);
                failures += check_cond("file_read offset=6 matches 'from plyfs'",
                                       err == PLYFS_OK && sgot == 10u && memcmp(slice, "from plyfs", 10u) == 0);
                err = plyfs_vfs_file_close(fh);
                failures += check_cond("file_close succeeds", err == PLYFS_OK);
            }

            plyfs_vfs_stat_t missing_st;
            err = plyfs_vfs_stat(vfs, "/DOES_NOT_EXIST.TXT", &missing_st);
            failures += check_cond("stat missing returns PLYFS_ERR_NOT_FOUND", err == PLYFS_ERR_NOT_FOUND);

            err = plyfs_vfs_close(vfs);
            failures += check_cond("plyfs_vfs_close succeeds", err == PLYFS_OK);
        }

        /* Auto-partition selection without #part=1 */
        plyfs_vfs_t *auto_vfs = NULL;
        err = plyfs_vfs_open(demo_path, NULL, &auto_vfs);
        failures += check_cond("plyfs_vfs_open auto-partition succeeds", err == PLYFS_OK && auto_vfs != NULL);
        if (auto_vfs) {
            plyfs_vfs_stat_t rst;
            err = plyfs_vfs_stat(auto_vfs, "/README.TXT", &rst);
            failures += check_cond("auto-partition stat /README.TXT succeeds",
                                   err == PLYFS_OK && rst.size > 0u);
            plyfs_vfs_close(auto_vfs);
        }
    }
#else
    (void)on_dir_entry;
#endif

    printf("test_plyfs_sdk_c11: %s (failures=%d)\n",
           failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
