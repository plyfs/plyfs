#ifndef PLYFS_LINUX_COMPAT_ERR_H
#define PLYFS_LINUX_COMPAT_ERR_H

#ifdef _WIN32

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline void vwarnx(const char *fmt, va_list ap) {
    if (fmt) vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
}

static inline void vwarn(const char *fmt, va_list ap) {
    int e = errno;
    if (fmt) {
        vfprintf(stderr, fmt, ap);
        fprintf(stderr, ": %s\n", strerror(e));
    } else {
        fprintf(stderr, "%s\n", strerror(e));
    }
}

static inline void warnx(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vwarnx(fmt, ap);
    va_end(ap);
}

static inline void warn(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vwarn(fmt, ap);
    va_end(ap);
}

static inline void errx(int eval, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vwarnx(fmt, ap);
    va_end(ap);
    exit(eval);
}

static inline void err(int eval, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vwarn(fmt, ap);
    va_end(ap);
    exit(eval);
}

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* PLYFS_LINUX_COMPAT_ERR_H */
