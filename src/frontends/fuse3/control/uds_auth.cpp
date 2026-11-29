/**
 * @file uds_auth.cpp
 *
 * FA12 LNX-3：安全运行目录校验、flock 单实例锁、/proc 状态探针与 SO_PEERCRED。
 */

#include "uds_auth.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace plyfs_fuse::control {

bool ensure_secure_runtime_dir(const std::string &dir, std::string *err_out) {
    if (dir.empty() || dir[0] != '/') {
        if (err_out) *err_out = "runtime_dir must be an absolute path";
        return false;
    }

    struct stat st{};
    if (::lstat(dir.c_str(), &st) != 0) {
        if (errno != ENOENT) {
            if (err_out) {
                *err_out = std::string("lstat runtime_dir failed: ") +
                           std::strerror(errno);
            }
            return false;
        }
        if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
            if (err_out) {
                *err_out = std::string("mkdir runtime_dir failed: ") +
                           std::strerror(errno);
            }
            return false;
        }
        if (::lstat(dir.c_str(), &st) != 0) {
            if (err_out) {
                *err_out = std::string("lstat runtime_dir after mkdir failed: ") +
                           std::strerror(errno);
            }
            return false;
        }
    }

    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        if (err_out) {
            *err_out = "runtime_dir must be a real directory (not a symlink)";
        }
        return false;
    }
    if (st.st_uid != ::geteuid()) {
        if (err_out) {
            *err_out = "runtime_dir owner uid does not match current euid";
        }
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        if (err_out) {
            *err_out =
                "runtime_dir permissions are too permissive (group/other bits set)";
        }
        return false;
    }
    return true;
}

bool acquire_daemon_lock(const std::string &lock_path,
                         int *lock_fd_out,
                         int *errno_out,
                         std::string *err_out) {
    if (!lock_fd_out || lock_path.empty()) {
        if (errno_out) *errno_out = EINVAL;
        if (err_out) *err_out = "invalid lock arguments";
        return false;
    }
    *lock_fd_out = -1;

    const int fd = ::open(
        lock_path.c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        const int saved = errno;
        if (errno_out) *errno_out = saved;
        if (err_out) {
            *err_out = std::string("open lock file failed: ") +
                       std::strerror(saved);
        }
        return false;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        const int saved = (errno != 0) ? errno : EINVAL;
        ::close(fd);
        if (errno_out) *errno_out = saved;
        if (err_out) *err_out = "lock file is not a regular file";
        return false;
    }

    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        const int saved = (errno == EWOULDBLOCK) ? EAGAIN : errno;
        ::close(fd);
        if (errno_out) *errno_out = saved;
        if (err_out) {
            *err_out = std::string("flock failed: ") + std::strerror(saved);
        }
        return false;
    }

    if (::ftruncate(fd, 0) == 0) {
        const std::string pid_line = std::to_string(::getpid()) + "\n";
        const ssize_t ignored = ::write(fd, pid_line.data(), pid_line.size());
        (void)ignored;
    }

    *lock_fd_out = fd;
    return true;
}

std::string read_proc_mnt_ns(pid_t pid) {
    const std::string path =
        (pid <= 0) ? "/proc/self/ns/mnt"
                   : ("/proc/" + std::to_string(pid) + "/ns/mnt");
    char buf[256];
    const ssize_t n = ::readlink(path.c_str(), buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf, static_cast<std::size_t>(n));
}

bool read_proc_starttime(pid_t pid, uint64_t *starttime_out) {
    if (pid <= 0 || !starttime_out) return false;
    const std::string path = "/proc/" + std::to_string(pid) + "/stat";
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    char buf[4096];
    const ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';

    const char *rparen = std::strrchr(buf, ')');
    if (!rparen) return false;
    const char *p = rparen + 1;

    // /proc/<pid>/stat 字段 3(state) 是 ')' 后第 0 个空白分隔 token；字段 22(starttime) 为第 19 个。
    for (int idx = 0; idx <= 19; ++idx) {
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0') return false;
        const char *tok_start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n') ++p;
        if (idx == 0 && (*tok_start == 'Z' || *tok_start == 'X' || *tok_start == 'x')) {
            return false;
        }
        if (idx == 19) {
            const std::string tok(tok_start, static_cast<std::size_t>(p - tok_start));
            char *end = nullptr;
            errno = 0;
            const unsigned long long val = std::strtoull(tok.c_str(), &end, 10);
            if (errno != 0 || end == tok.c_str() || *end != '\0') return false;
            *starttime_out = static_cast<uint64_t>(val);
            return true;
        }
    }
    return false;
}

bool query_peer_credentials(int client_fd,
                            PeerIdentity *out,
                            std::string *err_out) {
    if (client_fd < 0 || !out) {
        if (err_out) *err_out = "invalid peer credential arguments";
        return false;
    }

    struct ucred cred{};
    socklen_t len = sizeof(cred);
    if (::getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 ||
        len != sizeof(cred)) {
        if (err_out) {
            *err_out = std::string("getsockopt(SO_PEERCRED) failed: ") +
                       std::strerror(errno);
        }
        return false;
    }

    PeerIdentity id;
    id.pid = cred.pid;
    id.uid = cred.uid;
    id.gid = cred.gid;
    id.same_uid = (cred.uid == ::geteuid());

    const std::string self_ns = read_proc_mnt_ns(0);
    if (cred.pid > 0) {
        id.mnt_ns = read_proc_mnt_ns(cred.pid);
    }
    id.same_mnt_ns =
        (!self_ns.empty() && !id.mnt_ns.empty() && self_ns == id.mnt_ns);

    *out = std::move(id);
    return true;
}

} // namespace plyfs_fuse::control
