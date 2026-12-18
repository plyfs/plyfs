#ifndef PLYFS_LINUX_COMPAT_GRP_H
#define PLYFS_LINUX_COMPAT_GRP_H

#ifdef _WIN32

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

struct group {
    char    *gr_name;
    char    *gr_passwd;
    uint32_t gr_gid;
    char   **gr_mem;
};

static inline struct group *plyfs_compat_default_gr_(void) {
    static char s_name[] = "users";
    static char s_pass[] = "x";
    static char *s_mem[] = { NULL };
    static struct group gr = { s_name, s_pass, 0u, s_mem };
    return &gr;
}

static inline struct group *getgrgid(uint32_t gid) {
    struct group *gr = plyfs_compat_default_gr_();
    gr->gr_gid = gid;
    return gr;
}

static inline struct group *getgrnam(const char *name) {
    if (!name || name[0] == '\0') return NULL;
    return plyfs_compat_default_gr_();
}

static inline int getgrgid_r(uint32_t gid, struct group *grp, char *buf, size_t buflen,
                             struct group **result) {
    static char *s_empty_mem[] = { NULL };
    if (!grp || !buf || buflen < 16u || !result) {
        if (result) *result = NULL;
        return ERANGE;
    }
    memcpy(buf, "users\0x\0", 8u);
    grp->gr_name = buf;
    grp->gr_passwd = buf + 6;
    grp->gr_gid = gid;
    grp->gr_mem = s_empty_mem;
    *result = grp;
    return 0;
}

static inline int getgrnam_r(const char *name, struct group *grp, char *buf, size_t buflen,
                             struct group **result) {
    if (!name || !grp || !buf || !result) {
        if (result) *result = NULL;
        return EINVAL;
    }
    return getgrgid_r(0u, grp, buf, buflen, result);
}

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* PLYFS_LINUX_COMPAT_GRP_H */
