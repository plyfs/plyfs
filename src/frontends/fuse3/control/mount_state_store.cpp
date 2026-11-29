/**
 * @file mount_state_store.cpp
 *
 * FA12 LNX-3：受管挂载状态持久化与 /proc/mounts 健康/卸载实现。
 */

#include "mount_state_store.h"
#include "control_protocol.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace plyfs_fuse::control {

namespace {

std::string normalize_mount_path(const std::string &p) {
    if (p.size() <= 1) return p;
    std::size_t end = p.size();
    while (end > 1 && p[end - 1] == '/') {
        --end;
    }
    std::string trimmed = p.substr(0, end);
    // 解析父目录或自身中的 symlink（如 /var/run -> /run），对齐 /proc/mounts 中的规范路径
    char *resolved = ::realpath(trimmed.c_str(), nullptr);
    if (resolved) {
        std::string out(resolved);
        std::free(resolved);
        while (out.size() > 1 && out.back() == '/') out.pop_back();
        return out;
    }
    // 端点若处于 ENOTCONN 失效挂载态，realpath 自身会失败；退化为对父目录 realpath + basename
    const std::size_t slash = trimmed.rfind('/');
    if (slash != std::string::npos && slash > 0) {
        const std::string parent = trimmed.substr(0, slash);
        const std::string base = trimmed.substr(slash + 1);
        char *rp = ::realpath(parent.c_str(), nullptr);
        if (rp) {
            std::string out(rp);
            std::free(rp);
            while (out.size() > 1 && out.back() == '/') out.pop_back();
            return (out == "/" ? "/" : out + "/") + base;
        }
    }
    return trimmed;
}

std::string unescape_proc_mounts_field(const std::string &raw) {
    std::string out;
    out.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 3 < raw.size() &&
            raw[i + 1] >= '0' && raw[i + 1] <= '7' &&
            raw[i + 2] >= '0' && raw[i + 2] <= '7' &&
            raw[i + 3] >= '0' && raw[i + 3] <= '7') {
            const int val = ((raw[i + 1] - '0') << 6) |
                            ((raw[i + 2] - '0') << 3) |
                            (raw[i + 3] - '0');
            out.push_back(static_cast<char>(val));
            i += 3;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

bool run_program_argv(const char *prog, const char *arg1, const char *arg2) {
    const pid_t pid = ::fork();
    if (pid < 0) return false;
    if (pid == 0) {
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            if (devnull > 2) ::close(devnull);
        }
        const char *const argv[] = {prog, arg1, arg2, nullptr};
        ::execvp(prog, const_cast<char *const *>(argv));
        ::_exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return false;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

bool wait_until_unmounted(const std::string &mount_path, int timeout_ms) {
    const int step_ms = 50;
    int waited = 0;
    while (waited <= timeout_ms) {
        if (!is_path_mounted_in_proc_mounts(mount_path)) {
            return true;
        }
        ::usleep(step_ms * 1000);
        waited += step_ms;
    }
    return !is_path_mounted_in_proc_mounts(mount_path);
}

} // namespace

bool load_mount_state(const std::string &state_path,
                      std::vector<ManagedMountRecord> *out,
                      std::string *err_out) {
    if (!out || state_path.empty()) {
        if (err_out) *err_out = "invalid state path";
        return false;
    }
    out->clear();

    const int fd = ::open(state_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) return true;
        if (err_out) {
            *err_out = std::string("open state.db failed: ") +
                       std::strerror(errno);
        }
        return false;
    }

    std::string raw;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            const int saved = errno;
            ::close(fd);
            if (err_out) {
                *err_out = std::string("read state.db failed: ") +
                           std::strerror(saved);
            }
            return false;
        }
        if (n == 0) break;
        if (raw.size() + static_cast<std::size_t>(n) > kMaxFrameBytes) {
            ::close(fd);
            if (err_out) *err_out = "state.db exceeds size limit";
            return false;
        }
        raw.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);

    if (raw.empty()) return true;

    ControlResponse wrapper;
    if (!decode_response(raw, &wrapper)) {
        if (err_out) *err_out = "corrupt state.db format";
        return false;
    }

    out->reserve(wrapper.mounts.size());
    for (std::size_t i = 0; i < wrapper.mounts.size(); ++i) {
        const auto &m = wrapper.mounts[i];
        ManagedMountRecord rec;
        rec.mount_id = m.mount_id;
        rec.lower_path = m.lower_path;
        rec.mount_path = m.mount_path;
        rec.worker_pid = m.worker_pid;
        rec.symlink_policy = m.symlink_policy;
        rec.mount_ns = m.mount_ns;
        rec.owner_uid = m.owner_uid;
        rec.adopted = m.adopted;

        const std::string st_key = "st." + std::to_string(i);
        auto it = wrapper.fields.find(st_key);
        if (it != wrapper.fields.end() && !it->second.empty()) {
            char *end = nullptr;
            errno = 0;
            const unsigned long long v =
                std::strtoull(it->second.c_str(), &end, 10);
            if (errno != 0 || end == it->second.c_str() || *end != '\0') {
                if (err_out) *err_out = "invalid worker_starttime in state.db";
                return false;
            }
            rec.worker_starttime = static_cast<uint64_t>(v);
        }
        out->push_back(std::move(rec));
    }
    return true;
}

bool save_mount_state_atomic(const std::string &state_path,
                             const std::vector<ManagedMountRecord> &records,
                             std::string *err_out) {
    if (state_path.empty()) {
        if (err_out) *err_out = "empty state_path";
        return false;
    }

    ControlResponse wrapper;
    wrapper.ok = true;
    wrapper.error_code = "OK";
    wrapper.mounts.reserve(records.size());
    for (std::size_t i = 0; i < records.size(); ++i) {
        const auto &r = records[i];
        MountInfoView m;
        m.mount_id = r.mount_id;
        m.lower_path = r.lower_path;
        m.mount_path = r.mount_path;
        m.worker_pid = r.worker_pid;
        m.symlink_policy = r.symlink_policy;
        m.mount_ns = r.mount_ns;
        m.owner_uid = r.owner_uid;
        m.adopted = r.adopted;
        wrapper.mounts.push_back(std::move(m));
        wrapper.fields["st." + std::to_string(i)] =
            std::to_string(r.worker_starttime);
    }

    std::string encoded;
    if (!encode_response(wrapper, &encoded)) {
        if (err_out) *err_out = "failed to encode state.db";
        return false;
    }

    const std::string tmp =
        state_path + ".tmp." + std::to_string(::getpid());
    const int fd = ::open(
        tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
        0600);
    if (fd < 0) {
        if (err_out) {
            *err_out = std::string("open state tmp failed: ") +
                       std::strerror(errno);
        }
        return false;
    }

    std::size_t done = 0;
    while (done < encoded.size()) {
        const ssize_t n =
            ::write(fd, encoded.data() + done, encoded.size() - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            const int saved = errno;
            ::close(fd);
            ::unlink(tmp.c_str());
            if (err_out) {
                *err_out = std::string("write state tmp failed: ") +
                           std::strerror(saved);
            }
            return false;
        }
        done += static_cast<std::size_t>(n);
    }

    ::fsync(fd);
    ::close(fd);

    if (::rename(tmp.c_str(), state_path.c_str()) != 0) {
        const int saved = errno;
        ::unlink(tmp.c_str());
        if (err_out) {
            *err_out = std::string("rename state.db failed: ") +
                       std::strerror(saved);
        }
        return false;
    }
    return true;
}

bool is_path_mounted_in_proc_mounts(const std::string &mount_path) {
    const std::string target = normalize_mount_path(mount_path);
    if (target.empty()) return false;

    const int fd = ::open("/proc/mounts", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    std::string content;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        content.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);

    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t nl = content.find('\n', pos);
        const std::size_t end = (nl == std::string::npos) ? content.size() : nl;
        const std::string line = content.substr(pos, end - pos);
        pos = (nl == std::string::npos) ? content.size() : (nl + 1);

        const std::size_t sp1 = line.find(' ');
        if (sp1 == std::string::npos) continue;
        const std::size_t sp2 = line.find(' ', sp1 + 1);
        if (sp2 == std::string::npos) continue;
        const std::string mp =
            normalize_mount_path(unescape_proc_mounts_field(
                line.substr(sp1 + 1, sp2 - sp1 - 1)));
        if (mp == target) {
            return true;
        }
    }
    return false;
}

bool is_fuse_mount_healthy(const std::string &mount_path) {
    if (!is_path_mounted_in_proc_mounts(mount_path)) {
        return false;
    }
    struct stat st{};
    return ::lstat(mount_path.c_str(), &st) == 0;
}

bool unmount_fuse_path(const std::string &mount_path, std::string *err_out) {
    if (!is_path_mounted_in_proc_mounts(mount_path)) {
        return true;
    }

    if (run_program_argv("fusermount3", "-u", mount_path.c_str()) &&
        wait_until_unmounted(mount_path, 3000)) {
        return true;
    }

    if (run_program_argv("umount", "-l", mount_path.c_str()) &&
        wait_until_unmounted(mount_path, 2000)) {
        return true;
    }

    if (err_out) {
        *err_out = "failed to unmount FUSE path: " + mount_path;
    }
    return false;
}

} // namespace plyfs_fuse::control
