#ifndef PLYFS_LINUX_COMPAT_PWD_H
#define PLYFS_LINUX_COMPAT_PWD_H

#ifdef _WIN32

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

struct passwd {
    char    *pw_name;
    char    *pw_passwd;
    uint32_t pw_uid;
    uint32_t pw_gid;
    char    *pw_gecos;
    char    *pw_dir;
    char    *pw_shell;
};

static inline struct passwd *plyfs_compat_default_pw_(void) {
    static char s_name[] = "user";
    static char s_pass[] = "x";
    static char s_gecos[] = "PlyFS User";
    static char s_dir[] = "/";
    static char s_sh[] = "/bin/sh";
    static struct passwd pw = { s_name, s_pass, 0u, 0u, s_gecos, s_dir, s_sh };
    return &pw;
}

static inline struct passwd *getpwuid(uint32_t uid) {
    struct passwd *pw = plyfs_compat_default_pw_();
    pw->pw_uid = uid;
    return pw;
}

static inline struct passwd *getpwnam(const char *name) {
    if (!name || name[0] == '\0') return NULL;
    return plyfs_compat_default_pw_();
}

static inline int getpwuid_r(uint32_t uid, struct passwd *pwd, char *buf, size_t buflen,
                             struct passwd **result) {
    if (!pwd || !buf || buflen < 32u || !result) {
        if (result) *result = NULL;
        return ERANGE;
    }
    memcpy(buf, "user\0x\0/\0/bin/sh\0", 17u);
    pwd->pw_name = buf;
    pwd->pw_passwd = buf + 5;
    pwd->pw_uid = uid;
    pwd->pw_gid = 0u;
    pwd->pw_gecos = buf;
    pwd->pw_dir = buf + 7;
    pwd->pw_shell = buf + 9;
    *result = pwd;
    return 0;
}

static inline int getpwnam_r(const char *name, struct passwd *pwd, char *buf, size_t buflen,
                             struct passwd **result) {
    if (!name || !pwd || !buf || !result) {
        if (result) *result = NULL;
        return EINVAL;
    }
    return getpwuid_r(0u, pwd, buf, buflen, result);
}

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* PLYFS_LINUX_COMPAT_PWD_H */
