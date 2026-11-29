/**
 * @file fastgit_linux.cpp
 *
 * FA12 LNX-5：Linux FastGit 生命周期实现。
 */

#include "fastgit_linux.h"

#include "../control/control_protocol.h"
#include "../control/mount_state_store.h"
#include "../control/uds_auth.h"
#include "../git_lower.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>
#include <vector>

namespace plyfs_fuse::fastgit {

namespace {

constexpr const char *kOpaqueMarker = ".wh..opq";
constexpr const char *kWhiteoutSuffix = ".wh";
constexpr const char *kCopyupTempToken = ".copyup.tmp.";

bool ends_with(const std::string &s, const char *suffix) {
    const std::size_t slen = std::strlen(suffix);
    return s.size() >= slen && s.compare(s.size() - slen, slen, suffix) == 0;
}

bool is_copyup_temp(const std::string &name) {
    return name.find(kCopyupTempToken) != std::string::npos;
}

std::string strip_trailing_slashes(std::string p) {
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}

bool canonical_existing_dir(const std::string &path,
                            std::string *canon_out,
                            std::string *err_out,
                            bool *stale_enotconn_out = nullptr) {
    if (stale_enotconn_out) *stale_enotconn_out = false;
    if (path.empty()) {
        if (err_out) *err_out = "repository path is empty";
        return false;
    }
    const std::string cleaned = strip_trailing_slashes(path);
    struct stat lst{};
    if (::lstat(cleaned.c_str(), &lst) != 0) {
        if (errno == ENOTCONN) {
            const std::size_t sl = cleaned.rfind('/');
            const std::string parent =
                (sl == std::string::npos) ? "." : (sl == 0 ? "/" : cleaned.substr(0, sl));
            const std::string base =
                (sl == std::string::npos) ? cleaned : cleaned.substr(sl + 1);
            if (!base.empty() && base != "." && base != "..") {
                char presolved[4096];
                if (::realpath(parent.c_str(), presolved)) {
                    std::string cand = presolved;
                    if (cand != "/") cand.push_back('/');
                    cand += base;
                    if (control::is_path_mounted_in_proc_mounts(cand)) {
                        *canon_out = cand;
                        if (stale_enotconn_out) *stale_enotconn_out = true;
                        return true;
                    }
                }
            }
        }
        if (err_out) {
            *err_out = "lstat failed: " + std::string(std::strerror(errno));
        }
        return false;
    }
    if (S_ISLNK(lst.st_mode)) {
        if (err_out) *err_out = "repository root cannot be a symlink";
        return false;
    }
    if (!S_ISDIR(lst.st_mode)) {
        if (err_out) *err_out = "repository root must be a directory";
        return false;
    }
    char resolved[4096];
    if (!::realpath(cleaned.c_str(), resolved)) {
        if (err_out) {
            *err_out = "realpath failed: " + std::string(std::strerror(errno));
        }
        return false;
    }
    *canon_out = resolved;
    return true;
}

bool path_exists_lstat(const std::string &p, struct stat *st_out = nullptr) {
    struct stat st{};
    if (::lstat(p.c_str(), &st) != 0) return false;
    if (st_out) *st_out = st;
    return true;
}

bool is_real_dir(const std::string &p) {
    struct stat st{};
    return path_exists_lstat(p, &st) && !S_ISLNK(st.st_mode) &&
           S_ISDIR(st.st_mode);
}

bool ensure_dir_mode(const std::string &dir, mode_t mode) {
    if (::mkdir(dir.c_str(), mode) == 0) {
        ::chmod(dir.c_str(), mode);
        return true;
    }
    if (errno == EEXIST) {
        return is_real_dir(dir);
    }
    return false;
}

bool ensure_parent_dirs(const std::string &root, const std::string &rel_posix) {
    std::size_t pos = 0;
    std::string cur = root;
    while (true) {
        const std::size_t slash = rel_posix.find('/', pos);
        if (slash == std::string::npos) break;
        const std::string seg = rel_posix.substr(pos, slash - pos);
        if (!seg.empty()) {
            cur += "/" + seg;
            if (!ensure_dir_mode(cur, 0755)) return false;
        }
        pos = slash + 1;
    }
    return true;
}

bool write_file_atomic(const std::string &path,
                       const std::string &content,
                       mode_t mode,
                       std::string *err_out) {
    const std::string tmp =
        path + ".tmp." + std::to_string(::getpid());
    const int fd = ::open(
        tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
        mode);
    if (fd < 0) {
        if (err_out) *err_out = std::strerror(errno);
        return false;
    }
    std::size_t done = 0;
    while (done < content.size()) {
        const ssize_t n =
            ::write(fd, content.data() + done, content.size() - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            const int saved = errno;
            ::close(fd);
            ::unlink(tmp.c_str());
            if (err_out) *err_out = std::strerror(saved);
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    ::fchmod(fd, mode);
    if (::fsync(fd) != 0) {
        const int saved = errno;
        ::close(fd);
        ::unlink(tmp.c_str());
        if (err_out) *err_out = std::strerror(saved);
        return false;
    }
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        const int saved = errno;
        ::unlink(tmp.c_str());
        if (err_out) *err_out = std::strerror(saved);
        return false;
    }
    return true;
}

bool read_file_bytes(const std::string &path, std::vector<uint8_t> *out) {
    out->clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t buf[65536];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out->insert(out->end(), buf, buf + n);
    }
    ::close(fd);
    return true;
}

bool remove_tree_recursive(const std::string &dir) {
    struct stat st{};
    if (::lstat(dir.c_str(), &st) != 0) return errno == ENOENT;
    if (!S_ISDIR(st.st_mode)) return ::unlink(dir.c_str()) == 0;

    DIR *dp = ::opendir(dir.c_str());
    if (!dp) return false;
    std::vector<std::pair<std::string, bool>> items;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string name = de->d_name;
        if (name == "." || name == "..") continue;
        const std::string sub = dir + "/" + name;
        struct stat cst{};
        if (::lstat(sub.c_str(), &cst) == 0) {
            items.emplace_back(sub, S_ISDIR(cst.st_mode));
        }
    }
    ::closedir(dp);

    for (const auto &it : items) {
        if (it.second) {
            if (!remove_tree_recursive(it.first)) return false;
        } else {
            if (::unlink(it.first.c_str()) != 0 && errno != ENOENT) return false;
        }
    }
    return ::rmdir(dir.c_str()) == 0 || errno == ENOENT;
}

bool copy_file_with_mode(const std::string &src,
                         const std::string &dst,
                         mode_t mode) {
    const int sfd = ::open(src.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return false;
    ::unlink(dst.c_str());
    const int dfd = ::open(
        dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
        mode & 0777);
    if (dfd < 0) {
        ::close(sfd);
        return false;
    }
    uint8_t buf[65536];
    bool ok = true;
    for (;;) {
        const ssize_t n = ::read(sfd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        if (n == 0) break;
        std::size_t done = 0;
        while (done < static_cast<std::size_t>(n)) {
            const ssize_t w =
                ::write(dfd, buf + done, static_cast<std::size_t>(n) - done);
            if (w < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            done += static_cast<std::size_t>(w);
        }
        if (!ok) break;
    }
    if (ok) ::fchmod(dfd, mode & 0777);
    ::close(dfd);
    ::close(sfd);
    return ok;
}

bool move_node_preserving(const std::string &src,
                          const std::string &dst,
                          const struct stat &st) {
    if (::rename(src.c_str(), dst.c_str()) == 0) return true;
    if (S_ISLNK(st.st_mode)) {
        char buf[4096];
        const ssize_t n = ::readlink(src.c_str(), buf, sizeof(buf) - 1);
        if (n < 0) return false;
        buf[n] = '\0';
        ::unlink(dst.c_str());
        if (::symlink(buf, dst.c_str()) != 0) return false;
        return ::unlink(src.c_str()) == 0;
    }
    if (S_ISREG(st.st_mode)) {
        if (!copy_file_with_mode(src, dst, st.st_mode)) return false;
        return ::unlink(src.c_str()) == 0;
    }
    return false;
}

bool is_regular_file_nofollow(const std::string &p) {
    struct stat st{};
    return path_exists_lstat(p, &st) && !S_ISLNK(st.st_mode) && S_ISREG(st.st_mode);
}

std::string trim_ws(std::string s) {
    while (!s.empty() &&
           (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    std::size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
        ++i;
    }
    return s.substr(i);
}

std::string canonicalize_any_path(const std::string &p) {
    if (p.empty()) return "";
    std::string clean = strip_trailing_slashes(p);
    char resolved[4096];
    if (::realpath(clean.c_str(), resolved)) {
        return std::string(resolved);
    }
    const std::size_t sl = clean.rfind('/');
    if (sl != std::string::npos) {
        const std::string parent = (sl == 0) ? "/" : clean.substr(0, sl);
        const std::string base = clean.substr(sl + 1);
        if (::realpath(parent.c_str(), resolved)) {
            std::string cand(resolved);
            if (cand != "/") cand.push_back('/');
            cand += base;
            return cand;
        }
    }
    return clean;
}

bool ensure_dir_recursive(const std::string &dir, mode_t mode) {
    if (dir.empty()) return false;
    std::string cur;
    std::size_t pos = 0;
    if (dir[0] == '/') {
        cur = "/";
        pos = 1;
    }
    while (pos <= dir.size()) {
        const std::size_t sl = dir.find('/', pos);
        const std::string seg =
            (sl == std::string::npos) ? dir.substr(pos) : dir.substr(pos, sl - pos);
        if (!seg.empty()) {
            if (cur.empty() || cur == "/") cur += seg;
            else cur += "/" + seg;
            if (!ensure_dir_mode(cur, mode)) return false;
        }
        if (sl == std::string::npos) break;
        pos = sl + 1;
    }
    return is_real_dir(dir);
}

std::string json_escape(const std::string &in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 0x20) out.push_back(static_cast<char>(c));
    }
    return out;
}

std::string json_extract_string(const std::string &json, const std::string &key) {
    const std::string pat = "\"" + key + "\"";
    const std::size_t k = json.find(pat);
    if (k == std::string::npos) return "";
    std::size_t pos = k + pat.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) {
        ++pos;
    }
    if (pos >= json.size() || json[pos] != '"') return "";
    ++pos;
    std::string out;
    while (pos < json.size()) {
        const char c = json[pos++];
        if (c == '"') return out;
        if (c == '\\' && pos < json.size()) {
            const char e = json[pos++];
            if (e == '\\' || e == '"' || e == '/') out.push_back(e);
            else if (e == 'n') out.push_back('\n');
            else if (e == 'r') out.push_back('\r');
            else if (e == 't') out.push_back('\t');
            else out.push_back(e);
        } else {
            out.push_back(c);
        }
    }
    return "";
}

bool copy_tree_recursive(const std::string &src_dir,
                         const std::string &dst_dir,
                         std::string *err_out) {
    struct stat sst{};
    if (::lstat(src_dir.c_str(), &sst) != 0 || S_ISLNK(sst.st_mode) || !S_ISDIR(sst.st_mode)) {
        if (err_out) *err_out = "copy_tree source invalid: " + src_dir;
        return false;
    }
    if (!ensure_dir_recursive(dst_dir, (sst.st_mode & 0777) ? (sst.st_mode & 0777) : 0755)) {
        if (err_out) *err_out = "copy_tree mkdir failed: " + dst_dir;
        return false;
    }
    DIR *dp = ::opendir(src_dir.c_str());
    if (!dp) {
        if (err_out) *err_out = "copy_tree opendir failed: " + src_dir;
        return false;
    }
    std::vector<std::string> names;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string n = de->d_name;
        if (n == "." || n == "..") continue;
        names.push_back(n);
    }
    ::closedir(dp);

    for (const auto &n : names) {
        const std::string sp = src_dir + "/" + n;
        const std::string dp2 = dst_dir + "/" + n;
        struct stat st{};
        if (::lstat(sp.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (!copy_tree_recursive(sp, dp2, err_out)) return false;
        } else if (S_ISLNK(st.st_mode)) {
            std::vector<char> lbuf(4096, '\0');
            const ssize_t l = ::readlink(sp.c_str(), lbuf.data(), lbuf.size() - 1);
            if (l < 0) {
                if (err_out) *err_out = "readlink failed: " + sp;
                return false;
            }
            ::unlink(dp2.c_str());
            if (::symlink(lbuf.data(), dp2.c_str()) != 0) {
                if (err_out) *err_out = "symlink failed: " + dp2;
                return false;
            }
        } else if (S_ISREG(st.st_mode)) {
            if (!copy_file_with_mode(sp, dp2, st.st_mode)) {
                if (err_out) *err_out = "copy file failed: " + dp2;
                return false;
            }
        }
    }
    return true;
}

int run_git_dir_capture(const std::string &git_dir,
                        const std::vector<std::string> &args,
                        std::string *stdout_out) {
    if (stdout_out) stdout_out->clear();
    int pipefd[2]{-1, -1};
    if (::pipe(pipefd) != 0) return -1;
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        ::close(pipefd[0]);
        ::dup2(pipefd[1], STDOUT_FILENO);
        ::dup2(pipefd[1], STDERR_FILENO);
        ::close(pipefd[1]);
        std::vector<char *> argv;
        std::string prog = "git";
        std::string gd_opt = "--git-dir=" + git_dir;
        argv.push_back(prog.data());
        argv.push_back(gd_opt.data());
        std::vector<std::string> owned = args;
        for (auto &a : owned) argv.push_back(a.data());
        argv.push_back(nullptr);
        ::execvp("git", argv.data());
        ::_exit(127);
    }
    ::close(pipefd[1]);
    std::string cap;
    std::vector<char> buf(4096);
    for (;;) {
        const ssize_t n = ::read(pipefd[0], buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        cap.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(pipefd[0]);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (stdout_out) *stdout_out = std::move(cap);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

bool is_safe_snap_or_branch(const std::string &name, bool allow_slash) {
    if (name.empty() || name.size() > 128) return false;
    if (name == "." || name == ".." || name.front() == '/' || name.back() == '/') return false;
    if (name.find("..") != std::string::npos || name.find('\\') != std::string::npos) return false;
    for (unsigned char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' ||
                        (allow_slash && c == '/');
        if (!ok) return false;
    }
    return true;
}

bool is_hex40(const std::string &s) {
    if (s.size() != 40) return false;
    for (unsigned char c : s) {
        const bool ok = (c >= '0' && c <= '9') ||
                        (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

bool write_sandbox_meta(const std::string &data_root,
                        const std::string &canon_sb,
                        const std::string &base_repo,
                        const std::string &base_objects_dir,
                        const std::string &base_commit,
                        const std::string &branch,
                        std::string *err_out) {
    const std::string state_json =
        std::string("{\"version\":1,\"mount_point\":\"") + json_escape(canon_sb) +
        "\",\"data_root\":\"" + json_escape(data_root) + "\"}\n";
    if (!write_file_atomic(data_root + "/meta/state.json", state_json, 0600, err_out)) {
        return false;
    }
    const std::string sb_json =
        std::string("{\"kind\":\"fastgit-sandbox\",\"version\":1,\"sandbox_path\":\"") +
        json_escape(canon_sb) + "\",\"data_root\":\"" + json_escape(data_root) +
        "\",\"base_repo\":\"" + json_escape(base_repo) +
        "\",\"base_objects_dir\":\"" + json_escape(base_objects_dir) +
        "\",\"base_commit\":\"" + json_escape(base_commit) +
        "\",\"branch\":\"" + json_escape(branch) + "\"}\n";
    return write_file_atomic(data_root + "/meta/sandbox.json", sb_json, 0600, err_out);
}

struct MountedRecord {
    pid_t pid = -1;
    uint64_t starttime = 0;
};

bool read_mounted_json(const std::string &path, MountedRecord *out) {
    std::vector<uint8_t> raw;
    if (!read_file_bytes(path, &raw)) return false;
    const std::string txt(reinterpret_cast<const char *>(raw.data()),
                          raw.size());
    auto parse_u64 = [&](const char *key, uint64_t *val) -> bool {
        const std::size_t k = txt.find(key);
        if (k == std::string::npos) return false;
        const char *p = txt.c_str() + k + std::strlen(key);
        while (*p == ' ' || *p == ':') ++p;
        char *endp = nullptr;
        const unsigned long long v = std::strtoull(p, &endp, 10);
        if (endp == p) return false;
        *val = static_cast<uint64_t>(v);
        return true;
    };
    uint64_t pid_v = 0;
    uint64_t st_v = 0;
    if (!parse_u64("\"pid\"", &pid_v) || !parse_u64("\"starttime\"", &st_v)) {
        return false;
    }
    out->pid = static_cast<pid_t>(pid_v);
    out->starttime = st_v;
    return out->pid > 0 && out->starttime > 0;
}

bool ping_overlay_sock(const std::string &sock_path,
                       std::string *head_out = nullptr) {
    struct sockaddr_un addr{};
    if (sock_path.size() >= sizeof(addr.sun_path)) return false;
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    control::set_socket_timeouts(fd, 2000);
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size());
    if (::connect(fd, reinterpret_cast<const struct sockaddr *>(&addr),
                  sizeof(addr)) != 0) {
        ::close(fd);
        return false;
    }
    control::ControlRequest req;
    req.cmd = "PING";
    control::ControlResponse resp;
    const bool ok =
        control::send_request(fd, req) && control::recv_response(fd, &resp) &&
        resp.ok;
    ::close(fd);
    if (ok && head_out) {
        auto it = resp.fields.find("head_commit");
        if (it != resp.fields.end()) *head_out = it->second;
    }
    return ok;
}

bool is_worker_verified_alive(const MountedRecord &rec) {
    if (rec.pid <= 0 || rec.starttime == 0) return false;
    if (::kill(rec.pid, 0) != 0 && errno != EPERM) return false;
    uint64_t actual = 0;
    if (!control::read_proc_starttime(rec.pid, &actual)) return false;
    return actual == rec.starttime;
}

bool is_dir_empty(const std::string &dir) {
    DIR *dp = ::opendir(dir.c_str());
    if (!dp) return false;
    bool empty = true;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        if (std::strcmp(de->d_name, ".") != 0 &&
            std::strcmp(de->d_name, "..") != 0) {
            empty = false;
            break;
        }
    }
    ::closedir(dp);
    return empty;
}

std::size_t cleanup_copyup_temps_recursive(const std::string &dir) {
    DIR *dp = ::opendir(dir.c_str());
    if (!dp) return 0;
    std::vector<std::string> subdirs;
    std::size_t removed = 0;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string name = de->d_name;
        if (name == "." || name == "..") continue;
        const std::string full = dir + "/" + name;
        struct stat st{};
        if (::lstat(full.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            subdirs.push_back(full);
        } else if (S_ISREG(st.st_mode) && is_copyup_temp(name)) {
            if (::unlink(full.c_str()) == 0) ++removed;
        }
    }
    ::closedir(dp);
    for (const auto &sd : subdirs) {
        removed += cleanup_copyup_temps_recursive(sd);
    }
    return removed;
}

std::string resolve_overlay_binary(const std::string &explicit_bin) {
    if (!explicit_bin.empty()) return explicit_bin;
    char self_buf[4096]{};
    const ssize_t n = ::readlink("/proc/self/exe", self_buf, sizeof(self_buf) - 1);
    if (n > 0) {
        std::string self_path(self_buf, static_cast<std::size_t>(n));
        const std::size_t slash = self_path.rfind('/');
        if (slash != std::string::npos) {
            const std::string cand =
                self_path.substr(0, slash + 1) + "plyfs-fuse-overlay";
            if (::access(cand.c_str(), X_OK) == 0) return cand;
        }
    }
    return "plyfs-fuse-overlay";
}

int run_git_command(const std::string &repo,
                    const std::vector<std::string> &args) {
    const pid_t pid = ::fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        std::vector<char *> argv;
        std::string git_prog = "git";
        std::string opt_c = "-C";
        std::string repo_cp = repo;
        argv.push_back(git_prog.data());
        argv.push_back(opt_c.data());
        argv.push_back(repo_cp.data());
        std::vector<std::string> owned = args;
        for (auto &a : owned) argv.push_back(a.data());
        argv.push_back(nullptr);
        ::execvp("git", argv.data());
        ::_exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

bool convert_walk_repo(const std::string &repo_root,
                       const std::string &rel_prefix,
                       const GitLowerSource &git_low,
                       const std::string &cow_root,
                       const std::unordered_set<std::string> &head_dirs,
                       std::unordered_set<std::string> *seen_files_out,
                       ConvertSummary *summary,
                       std::string *err_out) {
    const std::string cur_dir =
        rel_prefix.empty() ? repo_root : repo_root + "/" + rel_prefix;
    DIR *dp = ::opendir(cur_dir.c_str());
    if (!dp) {
        if (err_out) *err_out = "opendir failed on " + cur_dir;
        return false;
    }
    std::vector<std::string> names;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string n = de->d_name;
        if (n == "." || n == "..") continue;
        if (rel_prefix.empty() && n == ".git") continue;
        names.push_back(n);
    }
    ::closedir(dp);

    for (const auto &n : names) {
        const std::string rel = rel_prefix.empty() ? n : rel_prefix + "/" + n;
        const std::string full = repo_root + "/" + rel;
        struct stat st{};
        if (::lstat(full.c_str(), &st) != 0) {
            if (err_out) *err_out = "lstat failed on " + full;
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!convert_walk_repo(repo_root, rel, git_low, cow_root, head_dirs,
                                   seen_files_out, summary, err_out)) {
                return false;
            }
            if (is_dir_empty(full)) {
                if (head_dirs.find(rel) == head_dirs.end()) {
                    ensure_dir_mode(cow_root + "/" + rel, 0755);
                }
                if (::rmdir(full.c_str()) != 0) {
                    if (err_out) *err_out = "rmdir failed on " + full;
                    return false;
                }
            }
            continue;
        }

        seen_files_out->insert(rel);
        mode_t gmode = 0;
        std::vector<uint8_t> gbytes;
        const int grc = git_low.read_blob_for_path(rel, &gmode, &gbytes);
        bool matches_head = false;
        if (grc == 0) {
            if (S_ISLNK(st.st_mode) && S_ISLNK(gmode)) {
                char buf[4096];
                const ssize_t l = ::readlink(full.c_str(), buf, sizeof(buf));
                if (l >= 0 &&
                    static_cast<std::size_t>(l) == gbytes.size() &&
                    std::memcmp(buf, gbytes.data(), gbytes.size()) == 0) {
                    matches_head = true;
                }
            } else if (S_ISREG(st.st_mode) && S_ISREG(gmode)) {
                const bool fs_exec = (st.st_mode & 0100) != 0;
                const bool git_exec = (gmode & 0100) != 0;
                if (fs_exec == git_exec &&
                    static_cast<uint64_t>(st.st_size) == gbytes.size()) {
                    std::vector<uint8_t> fbytes;
                    if (read_file_bytes(full, &fbytes) && fbytes == gbytes) {
                        matches_head = true;
                    }
                }
            }
        }

        if (matches_head) {
            if (::unlink(full.c_str()) != 0) {
                if (err_out) *err_out = "unlink clean file failed: " + full;
                return false;
            }
            if (summary) ++summary->removed_clean_files;
        } else {
            if (!ensure_parent_dirs(cow_root, rel)) {
                if (err_out) *err_out = "mkdir in cow failed for " + rel;
                return false;
            }
            const std::string cow_dst = cow_root + "/" + rel;
            if (!move_node_preserving(full, cow_dst, st)) {
                if (err_out) *err_out = "move to cow failed for " + rel;
                return false;
            }
            if (summary) ++summary->moved_cow_files;
        }
    }
    return true;
}

void prune_clean_cow_recursive(const std::string &cow_root,
                               const std::string &rel_prefix,
                               const GitLowerSource &git_low) {
    const std::string cur_dir =
        rel_prefix.empty() ? cow_root : cow_root + "/" + rel_prefix;
    DIR *dp = ::opendir(cur_dir.c_str());
    if (!dp) return;
    std::vector<std::string> names;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string n = de->d_name;
        if (n == "." || n == "..") continue;
        names.push_back(n);
    }
    ::closedir(dp);

    for (const auto &n : names) {
        if (n == kOpaqueMarker || is_copyup_temp(n) ||
            (n.size() > 3 && ends_with(n, kWhiteoutSuffix))) {
            continue;
        }
        const std::string rel = rel_prefix.empty() ? n : rel_prefix + "/" + n;
        const std::string full = cow_root + "/" + rel;
        struct stat st{};
        if (::lstat(full.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            prune_clean_cow_recursive(cow_root, rel, git_low);
            if (is_dir_empty(full)) {
                struct stat gst{};
                const std::string fp = "/" + rel;
                if (git_low.stat_path(fp.c_str(), &gst) == 0 &&
                    S_ISDIR(gst.st_mode)) {
                    ::rmdir(full.c_str());
                }
            }
            continue;
        }
        if (S_ISREG(st.st_mode)) {
            mode_t gmode = 0;
            std::vector<uint8_t> gbytes;
            if (git_low.read_blob_for_path(rel, &gmode, &gbytes) == 0 &&
                S_ISREG(gmode)) {
                const bool fs_exec = (st.st_mode & 0100) != 0;
                const bool git_exec = (gmode & 0100) != 0;
                if (fs_exec == git_exec &&
                    static_cast<uint64_t>(st.st_size) == gbytes.size()) {
                    std::vector<uint8_t> fbytes;
                    if (read_file_bytes(full, &fbytes) && fbytes == gbytes) {
                        ::unlink(full.c_str());
                    }
                }
            }
        }
    }
}

bool apply_cow_to_worktree(const std::string &cow_dir,
                           const std::string &dst_dir,
                           std::string *err_out) {
    DIR *dp = ::opendir(cow_dir.c_str());
    if (!dp) {
        if (err_out) *err_out = "opendir cow failed: " + cow_dir;
        return false;
    }

    bool has_opaque = false;
    std::vector<std::string> whiteouts;
    std::vector<std::string> normals;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string n = de->d_name;
        if (n == "." || n == ".." || is_copyup_temp(n)) continue;
        if (n == kOpaqueMarker) {
            has_opaque = true;
        } else if (n.size() > 3 && ends_with(n, kWhiteoutSuffix)) {
            whiteouts.push_back(n.substr(0, n.size() - 3));
        } else {
            normals.push_back(n);
        }
    }
    ::closedir(dp);

    if (has_opaque) {
        DIR *ddp = ::opendir(dst_dir.c_str());
        if (ddp) {
            std::vector<std::string> old_items;
            while (true) {
                struct dirent *de = ::readdir(ddp);
                if (!de) break;
                const std::string n = de->d_name;
                if (n == "." || n == ".." || n == ".git") continue;
                old_items.push_back(dst_dir + "/" + n);
            }
            ::closedir(ddp);
            for (const auto &oi : old_items) {
                if (!remove_tree_recursive(oi)) {
                    if (err_out) *err_out = "failed removing opaque target " + oi;
                    return false;
                }
            }
        }
    }

    for (const auto &wname : whiteouts) {
        const std::string target = dst_dir + "/" + wname;
        if (!remove_tree_recursive(target)) {
            if (err_out) *err_out = "failed applying whiteout " + target;
            return false;
        }
    }

    for (const auto &n : normals) {
        const std::string src = cow_dir + "/" + n;
        const std::string dst = dst_dir + "/" + n;
        struct stat st{};
        if (::lstat(src.c_str(), &st) != 0) {
            if (err_out) *err_out = "lstat cow entry failed: " + src;
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            struct stat dst_st{};
            if (::lstat(dst.c_str(), &dst_st) == 0 && !S_ISDIR(dst_st.st_mode)) {
                ::unlink(dst.c_str());
            }
            if (!ensure_dir_mode(dst, (st.st_mode & 0777) ? (st.st_mode & 0777) : 0755)) {
                if (err_out) *err_out = "mkdir failed: " + dst;
                return false;
            }
            if (!apply_cow_to_worktree(src, dst, err_out)) return false;
        } else if (S_ISLNK(st.st_mode)) {
            if (!remove_tree_recursive(dst)) return false;
            char buf[4096];
            const ssize_t l = ::readlink(src.c_str(), buf, sizeof(buf) - 1);
            if (l < 0) return false;
            buf[l] = '\0';
            if (::symlink(buf, dst.c_str()) != 0) {
                if (err_out) *err_out = "symlink restore failed: " + dst;
                return false;
            }
        } else if (S_ISREG(st.st_mode)) {
            struct stat dst_st{};
            if (::lstat(dst.c_str(), &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
                if (!remove_tree_recursive(dst)) return false;
            }
            if (!copy_file_with_mode(src, dst, st.st_mode)) {
                if (err_out) *err_out = "copy cow file failed: " + dst;
                return false;
            }
        }
    }
    return true;
}

} // namespace

const char *repo_state_name(FastgitRepoState s) noexcept {
    switch (s) {
    case FastgitRepoState::NormalRepo: return "NormalRepo";
    case FastgitRepoState::Enabled: return "Enabled";
    case FastgitRepoState::Mounted: return "Mounted";
    case FastgitRepoState::MountedStale: return "MountedStale";
    case FastgitRepoState::Partial: return "Partial";
    }
    return "Unknown";
}

std::string data_root_for(const std::string &repo_path) {
    return strip_trailing_slashes(repo_path) + ".fastgit";
}

std::string resolve_data_root(const std::string &canon_repo,
                              const std::string &explicit_data_dir) {
    if (!explicit_data_dir.empty()) {
        return canonicalize_any_path(explicit_data_dir);
    }
    const std::string def = data_root_for(canon_repo);
    if (is_regular_file_nofollow(def)) {
        std::vector<uint8_t> raw;
        if (read_file_bytes(def, &raw) && !raw.empty()) {
            std::string ptr(reinterpret_cast<const char *>(raw.data()), raw.size());
            const std::size_t nl = ptr.find('\n');
            if (nl != std::string::npos) ptr.resize(nl);
            ptr = trim_ws(ptr);
            if (!ptr.empty()) return strip_trailing_slashes(ptr);
        }
    }
    return def;
}

int inspect_status(const std::string &repo_path,
                   StatusInfo *out,
                   std::string *err_out,
                   const std::string &explicit_data_dir) {
    if (!out) return -EINVAL;
    *out = StatusInfo{};

    std::string canon_repo;
    bool stale_enotconn = false;
    if (!canonical_existing_dir(repo_path, &canon_repo, err_out,
                                &stale_enotconn)) {
        out->state = FastgitRepoState::Partial;
        out->detail = err_out ? *err_out : "invalid repo dir";
        return -EINVAL;
    }

    out->repo_path = canon_repo;
    out->data_root = resolve_data_root(canon_repo, explicit_data_dir);

    const bool proc_mounted =
        stale_enotconn || control::is_path_mounted_in_proc_mounts(canon_repo);

    if (!path_exists_lstat(out->data_root)) {
        if (!proc_mounted && is_real_dir(canon_repo + "/.git")) {
            out->state = FastgitRepoState::NormalRepo;
            out->detail = "standard git repository";
            return 0;
        }
        out->state = FastgitRepoState::Partial;
        out->detail = "missing .git directory or unexpected mount state";
        if (err_out) *err_out = out->detail;
        return -EINVAL;
    }

    if (!is_real_dir(out->data_root) ||
        !is_real_dir(out->data_root + "/.git") ||
        !is_real_dir(out->data_root + "/cow") ||
        !is_real_dir(out->data_root + "/meta")) {
        out->state = FastgitRepoState::Partial;
        out->detail = "corrupt .fastgit directory layout";
        if (err_out) *err_out = out->detail;
        return -EIO;
    }

    GitLowerSource git_low;
    std::string gerr;
    if (!git_low.open(out->data_root + "/.git", &gerr) ||
        !git_low.verify_head_tree(&gerr)) {
        out->state = FastgitRepoState::Partial;
        out->detail = "git object store corrupt: " + gerr;
        if (err_out) *err_out = out->detail;
        return -EIO;
    }
    out->head_commit = git_low.head_commit();

    const std::string meta_dir = out->data_root + "/meta";
    const std::string mounted_json = meta_dir + "/mounted.json";
    const std::string ready_file = meta_dir + "/ready";
    const std::string sock_path = meta_dir + "/control.sock";

    const bool has_mounted_json = path_exists_lstat(mounted_json);
    const bool has_ready = path_exists_lstat(ready_file);
    const bool has_sock = path_exists_lstat(sock_path);

    MountedRecord rec{};
    const bool rec_ok = has_mounted_json && read_mounted_json(mounted_json, &rec);
    const bool alive = rec_ok && is_worker_verified_alive(rec);
    const bool healthy =
        !stale_enotconn && proc_mounted &&
        control::is_fuse_mount_healthy(canon_repo);
    std::string ping_head;
    const bool ping_ok =
        alive && healthy && has_sock && ping_overlay_sock(sock_path, &ping_head);

    if (proc_mounted && healthy && alive && ping_ok) {
        out->state = FastgitRepoState::Mounted;
        out->worker_pid = rec.pid;
        if (!ping_head.empty()) out->head_commit = ping_head;
        out->detail = "active FUSE3 fastgit mount";
        return 0;
    }
    if (proc_mounted || has_mounted_json || has_ready || has_sock) {
        out->state = FastgitRepoState::MountedStale;
        out->worker_pid = rec.pid;
        out->detail = "stale mount or dead worker detected";
        return 0;
    }

    out->state = FastgitRepoState::Enabled;
    out->detail = "converted and ready to mount";
    return 0;
}

int convert_repo(const std::string &repo_path,
                 ConvertSummary *out,
                 std::string *err_out,
                 const std::string &explicit_data_dir) {
    std::string canon_repo;
    if (!canonical_existing_dir(repo_path, &canon_repo, err_out)) {
        return -EINVAL;
    }
    if (control::is_path_mounted_in_proc_mounts(canon_repo)) {
        if (err_out) *err_out = "repository is already a mountpoint";
        return -EBUSY;
    }
    const std::string sibling = data_root_for(canon_repo);
    const std::string data_root =
        explicit_data_dir.empty() ? sibling : canonicalize_any_path(explicit_data_dir);
    if (path_exists_lstat(data_root)) {
        if (err_out) *err_out = ".fastgit data root already exists";
        return -EEXIST;
    }
    if (data_root != sibling && path_exists_lstat(sibling)) {
        if (err_out) *err_out = ".fastgit pointer path already exists";
        return -EEXIST;
    }
    const std::string orig_git = canon_repo + "/.git";
    if (!is_real_dir(orig_git)) {
        if (err_out) *err_out = "repository must contain a real .git directory";
        return -EINVAL;
    }
    if (path_exists_lstat(orig_git + "/index.lock")) {
        if (err_out) *err_out = "refusing convert while .git/index.lock exists";
        return -EBUSY;
    }

    {
        GitLowerSource precheck;
        std::string gerr;
        if (!precheck.open(orig_git, &gerr) || !precheck.verify_head_tree(&gerr)) {
            if (err_out) *err_out = "HEAD verification failed: " + gerr;
            return -EIO;
        }
    }

    if (!ensure_dir_recursive(data_root, 0755) ||
        !ensure_dir_mode(data_root + "/cow", 0755) ||
        !ensure_dir_mode(data_root + "/snapshots", 0755) ||
        !ensure_dir_mode(data_root + "/meta", 0700)) {
        if (err_out) *err_out = "failed creating .fastgit layout directories";
        return -EIO;
    }
    if (data_root != sibling) {
        if (!write_file_atomic(sibling, data_root + "\n", 0644, err_out)) {
            return -EIO;
        }
    }

    const std::string dst_git = data_root + "/.git";
    if (::rename(orig_git.c_str(), dst_git.c_str()) != 0) {
        if (err_out) {
            *err_out = std::string("failed moving .git to .fastgit/.git: ") +
                       std::strerror(errno);
        }
        return -errno;
    }

    GitLowerSource git_low;
    std::string gerr;
    if (!git_low.open(dst_git, &gerr)) {
        if (err_out) *err_out = "failed opening moved .git: " + gerr;
        return -EIO;
    }

    std::vector<std::string> head_files;
    if (git_low.list_all_head_files(&head_files) != 0) {
        if (err_out) *err_out = "failed listing HEAD tree";
        return -EIO;
    }
    std::unordered_set<std::string> head_dirs;
    for (const auto &hf : head_files) {
        std::size_t pos = 0;
        while (true) {
            const std::size_t sl = hf.find('/', pos);
            if (sl == std::string::npos) break;
            head_dirs.insert(hf.substr(0, sl));
            pos = sl + 1;
        }
    }

    ConvertSummary sum;
    sum.repo_path = canon_repo;
    sum.data_root = data_root;

    std::unordered_set<std::string> seen_files;
    const std::string cow_dir = data_root + "/cow";
    if (!convert_walk_repo(canon_repo, "", git_low, cow_dir, head_dirs,
                           &seen_files, &sum, err_out)) {
        return -EIO;
    }

    for (const auto &hf : head_files) {
        if (seen_files.find(hf) == seen_files.end()) {
            if (!ensure_parent_dirs(cow_dir, hf)) {
                if (err_out) *err_out = "failed mkdir for whiteout " + hf;
                return -EIO;
            }
            const std::string wh = cow_dir + "/" + hf + kWhiteoutSuffix;
            const int wfd = ::open(
                wh.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                0644);
            if (wfd < 0) {
                if (err_out) *err_out = "failed creating whiteout " + wh;
                return -EIO;
            }
            ::close(wfd);
            ++sum.whiteout_files;
        }
    }

    const std::string state_json =
        std::string("{\"version\":1,\"mount_point\":\"") + json_escape(canon_repo) +
        "\",\"data_root\":\"" + json_escape(data_root) + "\"}\n";
    if (!write_file_atomic(data_root + "/meta/state.json", state_json, 0600,
                           err_out)) {
        return -EIO;
    }

    if (out) *out = sum;
    return 0;
}

int mount_repo(const std::string &repo_path,
               const MountOptions &opts,
               std::string *err_out) {
    StatusInfo st;
    const int sirc = inspect_status(repo_path, &st, err_out, opts.data_dir);
    if (sirc != 0 || st.state != FastgitRepoState::Enabled) {
        if (err_out && err_out->empty()) {
            *err_out = std::string("repository state must be Enabled (current=") +
                       repo_state_name(st.state) + ")";
        }
        return -EINVAL;
    }
    if (!is_dir_empty(st.repo_path)) {
        if (err_out) *err_out = "mount point directory is not empty";
        return -ENOTEMPTY;
    }
    if (path_exists_lstat(st.data_root + "/.git/index.lock")) {
        if (err_out) *err_out = "refusing mount while .git/index.lock exists";
        return -EBUSY;
    }

    const std::string bin = resolve_overlay_binary(opts.overlay_bin);
    const std::string meta_dir = st.data_root + "/meta";
    const std::string ready_file = meta_dir + "/ready";
    const std::string sock_path = meta_dir + "/control.sock";
    const std::string log_path = meta_dir + "/mount.log";
    const std::string policy_str =
        (opts.symlink_policy == SymlinkPolicy::Raw) ? "raw" : "reject-escape";

    ::unlink(ready_file.c_str());
    ::unlink(sock_path.c_str());

    const pid_t child = ::fork();
    if (child < 0) {
        if (err_out) *err_out = std::strerror(errno);
        return -errno;
    }
    if (child == 0) {
        ::setsid();
        const int devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) ::close(devnull);
        }
        const int lfd = ::open(
            log_path.c_str(),
            O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (lfd >= 0) {
            ::dup2(lfd, STDOUT_FILENO);
            ::dup2(lfd, STDERR_FILENO);
            if (lfd > STDERR_FILENO) ::close(lfd);
        }

        std::string p_bin = bin;
        std::string a1 = "--lower";
        std::string v1 = st.data_root + "/.git";
        std::string a2 = "--lower-type";
        std::string v2 = "git";
        std::string a3 = "--upper";
        std::string v3 = st.data_root + "/cow";
        std::string a4 = "--mount";
        std::string v4 = st.repo_path;
        std::string a5 = "--snapshots";
        std::string v5 = st.data_root + "/snapshots";
        std::string a6 = "--symlink-policy";
        std::string v6 = policy_str;
        std::string a7 = "--ready-file";
        std::string v7 = ready_file;
        std::string a8 = "--control-sock";
        std::string v8 = sock_path;

        char *const argv[] = {
            p_bin.data(), a1.data(), v1.data(), a2.data(), v2.data(),
            a3.data(),    v3.data(), a4.data(), v4.data(), a5.data(),
            v5.data(),    a6.data(), v6.data(), a7.data(), v7.data(),
            a8.data(),    v8.data(), nullptr};
        ::execvp(p_bin.c_str(), argv);
        ::_exit(127);
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    bool ready = false;
    while (std::chrono::steady_clock::now() < deadline) {
        int wst = 0;
        const pid_t wr = ::waitpid(child, &wst, WNOHANG);
        if (wr == child) {
            if (err_out) *err_out = "plyfs-fuse-overlay exited prematurely";
            return -EIO;
        }
        if (path_exists_lstat(ready_file) &&
            control::is_fuse_mount_healthy(st.repo_path) &&
            ping_overlay_sock(sock_path)) {
            ready = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    if (!ready) {
        ::kill(child, SIGTERM);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        ::kill(child, SIGKILL);
        ::waitpid(child, nullptr, 0);
        control::unmount_fuse_path(st.repo_path);
        ::unlink(ready_file.c_str());
        ::unlink(sock_path.c_str());
        if (err_out) *err_out = "timed out waiting for FUSE3 fastgit mount ready";
        return -ETIMEDOUT;
    }

    uint64_t starttime = 0;
    if (!control::read_proc_starttime(child, &starttime)) {
        if (err_out) *err_out = "failed reading worker /proc starttime";
        control::unmount_fuse_path(st.repo_path);
        ::kill(child, SIGTERM);
        ::waitpid(child, nullptr, 0);
        return -EIO;
    }

    const std::string mjson =
        std::string("{\"mount_point\":\"") + json_escape(st.repo_path) +
        "\",\"data_root\":\"" + json_escape(st.data_root) +
        "\",\"pid\":" + std::to_string(child) +
        ",\"starttime\":" + std::to_string(starttime) + "}\n";
    if (!write_file_atomic(meta_dir + "/mounted.json", mjson, 0600, err_out)) {
        control::unmount_fuse_path(st.repo_path);
        ::kill(child, SIGTERM);
        ::waitpid(child, nullptr, 0);
        return -EIO;
    }
    return 0;
}

int checkout_repo(const std::string &repo_path,
                  const std::string &target,
                  bool force,
                  int *git_exit_code_out,
                  std::string *err_out,
                  const std::string &explicit_data_dir) {
    if (git_exit_code_out) *git_exit_code_out = 1;
    if (target.empty()) {
        if (err_out) *err_out = "checkout target is empty";
        return -EINVAL;
    }
    StatusInfo st;
    const int sirc = inspect_status(repo_path, &st, err_out, explicit_data_dir);
    if (sirc != 0 || st.state != FastgitRepoState::Mounted) {
        if (err_out && err_out->empty()) {
            *err_out = std::string("repository must be Mounted (current=") +
                       repo_state_name(st.state) + ")";
        }
        return -EINVAL;
    }
    if (path_exists_lstat(st.data_root + "/.git/index.lock")) {
        if (err_out) *err_out = "refusing checkout while .git/index.lock exists";
        return -EBUSY;
    }

    std::vector<std::string> gargs{"checkout"};
    if (force) gargs.push_back("--force");
    gargs.push_back(target);

    const int grc = run_git_command(st.repo_path, gargs);
    if (git_exit_code_out) *git_exit_code_out = grc;
    if (grc != 0) {
        if (err_out) {
            *err_out = "git checkout exited with code " + std::to_string(grc);
        }
        return -EIO;
    }

    GitLowerSource git_low;
    std::string gerr;
    if (!git_low.open(st.data_root + "/.git", &gerr)) {
        if (err_out) *err_out = "post-checkout git open failed: " + gerr;
        return -EIO;
    }
    prune_clean_cow_recursive(st.data_root + "/cow", "", git_low);
    return 0;
}

int unmount_repo(const std::string &repo_path,
                 std::string *err_out,
                 const std::string &explicit_data_dir) {
    std::string canon_repo;
    if (!canonical_existing_dir(repo_path, &canon_repo, err_out)) {
        return -EINVAL;
    }
    const std::string data_root = resolve_data_root(canon_repo, explicit_data_dir);
    const std::string meta_dir = data_root + "/meta";
    const std::string mounted_json = meta_dir + "/mounted.json";
    const std::string ready_file = meta_dir + "/ready";
    const std::string sock_path = meta_dir + "/control.sock";

    MountedRecord rec{};
    const bool has_rec =
        path_exists_lstat(mounted_json) && read_mounted_json(mounted_json, &rec);

    if (control::is_path_mounted_in_proc_mounts(canon_repo)) {
        std::string uerr;
        if (!control::unmount_fuse_path(canon_repo, &uerr)) {
            if (err_out) *err_out = uerr;
            return -EIO;
        }
    }

    if (has_rec && is_worker_verified_alive(rec)) {
        const auto wait_exit = [&](int ms) -> bool {
            const auto end =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
            while (std::chrono::steady_clock::now() < end) {
                int wst = 0;
                ::waitpid(rec.pid, &wst, WNOHANG);
                if (!is_worker_verified_alive(rec)) return true;
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return !is_worker_verified_alive(rec);
        };
        if (!wait_exit(1500)) {
            ::kill(rec.pid, SIGTERM);
            if (!wait_exit(1000)) {
                ::kill(rec.pid, SIGKILL);
                wait_exit(500);
            }
        }
    }

    ::unlink(mounted_json.c_str());
    ::unlink(ready_file.c_str());
    ::unlink(sock_path.c_str());

    if (control::is_path_mounted_in_proc_mounts(canon_repo)) {
        if (err_out) *err_out = "mount entry still present in /proc/mounts";
        return -EIO;
    }
    return 0;
}

int repair_repo(const std::string &repo_path,
                StatusInfo *out,
                std::string *err_out,
                const std::string &explicit_data_dir) {
    StatusInfo pre;
    inspect_status(repo_path, &pre, nullptr, explicit_data_dir);
    if (pre.state == FastgitRepoState::NormalRepo) {
        if (out) *out = pre;
        return 0;
    }
    if (pre.repo_path.empty() || !path_exists_lstat(pre.data_root)) {
        if (out) *out = pre;
        if (err_out && err_out->empty()) *err_out = pre.detail;
        return -EINVAL;
    }

    if (pre.state == FastgitRepoState::Mounted ||
        pre.state == FastgitRepoState::MountedStale) {
        std::string uerr;
        unmount_repo(pre.repo_path, &uerr, explicit_data_dir);
    }

    const std::string meta_dir = pre.data_root + "/meta";
    ::unlink((meta_dir + "/mounted.json").c_str());
    ::unlink((meta_dir + "/ready").c_str());
    ::unlink((meta_dir + "/control.sock").c_str());

    if (is_real_dir(pre.data_root + "/cow")) {
        cleanup_copyup_temps_recursive(pre.data_root + "/cow");
    }

    StatusInfo post;
    const int rc = inspect_status(pre.repo_path, &post, err_out, explicit_data_dir);
    if (out) *out = post;
    if (rc != 0 || post.state == FastgitRepoState::Partial) {
        if (err_out && err_out->empty()) *err_out = post.detail;
        return -EIO;
    }
    return 0;
}

int restore_repo(const std::string &repo_path,
                 std::string *err_out,
                 const std::string &explicit_data_dir) {
    StatusInfo st;
    const int sirc = inspect_status(repo_path, &st, err_out, explicit_data_dir);
    if (sirc != 0 || st.state == FastgitRepoState::Partial ||
        st.state == FastgitRepoState::NormalRepo) {
        if (err_out && err_out->empty()) {
            *err_out = std::string("refusing restore from state ") +
                       repo_state_name(st.state) + ": " + st.detail;
        }
        return -EINVAL;
    }

    if (path_exists_lstat(st.data_root + "/.git/index.lock")) {
        if (err_out) *err_out = "refusing restore while .git/index.lock exists";
        return -EBUSY;
    }

    if (st.state == FastgitRepoState::Mounted ||
        st.state == FastgitRepoState::MountedStale) {
        if (unmount_repo(st.repo_path, err_out, explicit_data_dir) != 0) return -EIO;
    }
    if (control::is_path_mounted_in_proc_mounts(st.repo_path)) {
        if (err_out) *err_out = "mountpoint still active after unmount";
        return -EBUSY;
    }
    if (!is_dir_empty(st.repo_path)) {
        if (err_out) *err_out = "mount directory not empty after unmount";
        return -ENOTEMPTY;
    }

    {
        GitLowerSource verify_low;
        std::string verr;
        if (!verify_low.open(st.data_root + "/.git", &verr) ||
            !verify_low.verify_head_tree(&verr)) {
            if (err_out) *err_out = "git verify failed before restore: " + verr;
            return -EIO;
        }
    }

    const std::string src_git = st.data_root + "/.git";
    const std::string dst_git = st.repo_path + "/.git";
    if (::rename(src_git.c_str(), dst_git.c_str()) != 0) {
        if (err_out) {
            *err_out = std::string("failed moving .git back: ") +
                       std::strerror(errno);
        }
        return -errno;
    }

    const int chk_rc =
        run_git_command(st.repo_path, {"checkout", "--force", "HEAD"});
    if (chk_rc != 0) {
        ::rename(dst_git.c_str(), src_git.c_str());
        if (err_out) {
            *err_out = "git checkout --force HEAD failed; rolled back .git";
        }
        return -EIO;
    }

    if (!apply_cow_to_worktree(st.data_root + "/cow", st.repo_path, err_out)) {
        return -EIO;
    }

    if (!remove_tree_recursive(st.data_root)) {
        if (err_out) *err_out = "failed cleaning .fastgit root after restore";
        return -EIO;
    }
    const std::string ptr = data_root_for(st.repo_path);
    if (is_regular_file_nofollow(ptr)) {
        ::unlink(ptr.c_str());
    }
    return 0;
}

// ------------------------------------------------------------------
// LNX-6：COW Agent 沙盒全生命周期实现
// ------------------------------------------------------------------

namespace {

bool resolve_base_git_dir(const std::string &base_repo,
                          std::string *canon_base_out,
                          std::string *canon_git_out,
                          std::string *err_out) {
    std::string cb;
    if (!canonical_existing_dir(base_repo, &cb, err_out)) return false;
    if (is_real_dir(cb + "/.git")) {
        *canon_base_out = cb;
        *canon_git_out = canonicalize_any_path(cb + "/.git");
        return true;
    }
    if (is_regular_file_nofollow(cb + "/HEAD") && is_real_dir(cb + "/objects")) {
        *canon_base_out = cb;
        *canon_git_out = cb;
        return true;
    }
    const std::string fg_dr = resolve_data_root(cb);
    if (is_real_dir(fg_dr + "/.git")) {
        *canon_base_out = cb;
        *canon_git_out = canonicalize_any_path(fg_dr + "/.git");
        return true;
    }
    if (err_out) *err_out = "base_repo is not a valid git or fastgit repository: " + base_repo;
    return false;
}

bool read_sandbox_json(const std::string &data_root, SandboxInfo *out, std::string *base_objs_out = nullptr) {
    std::vector<uint8_t> raw;
    if (!read_file_bytes(data_root + "/meta/sandbox.json", &raw)) return false;
    const std::string txt(reinterpret_cast<const char *>(raw.data()), raw.size());
    if (json_extract_string(txt, "kind") != "fastgit-sandbox") return false;
    out->sandbox_path = json_extract_string(txt, "sandbox_path");
    out->data_root = json_extract_string(txt, "data_root");
    if (out->data_root.empty()) out->data_root = data_root;
    out->base_repo = json_extract_string(txt, "base_repo");
    out->base_commit = json_extract_string(txt, "base_commit");
    out->branch = json_extract_string(txt, "branch");
    if (base_objs_out) *base_objs_out = json_extract_string(txt, "base_objects_dir");
    return !out->sandbox_path.empty();
}

std::vector<std::string> list_snapshots_in_root(const std::string &data_root) {
    std::vector<std::string> snaps;
    const std::string sdir = data_root + "/snapshots";
    DIR *dp = ::opendir(sdir.c_str());
    if (!dp) return snaps;
    while (true) {
        struct dirent *de = ::readdir(dp);
        if (!de) break;
        const std::string n = de->d_name;
        if (n == "." || n == "..") continue;
        if (is_real_dir(sdir + "/" + n)) snaps.push_back(n);
    }
    ::closedir(dp);
    std::sort(snaps.begin(), snaps.end());
    return snaps;
}

bool replace_file_or_dir_from_snap(const std::string &snap_dir,
                                   const std::string &data_root,
                                   const std::string &name,
                                   bool is_dir,
                                   std::string *err_out) {
    const std::string src = snap_dir + "/" + name;
    const std::string dst = data_root + "/.git/" + name;
    if (!remove_tree_recursive(dst)) {
        if (err_out) *err_out = "failed removing old .git/" + name;
        return false;
    }
    if (!path_exists_lstat(src)) return true;
    if (is_dir) {
        return copy_tree_recursive(src, dst, err_out);
    }
    struct stat st{};
    if (::lstat(src.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return true;
    if (!copy_file_with_mode(src, dst, st.st_mode)) {
        if (err_out) *err_out = "failed restoring .git/" + name;
        return false;
    }
    return true;
}

} // namespace

int sandbox_create(const std::string &sandbox_path,
                   const std::string &base_repo,
                   const SandboxCreateOptions &opts,
                   SandboxInfo *out,
                   std::string *err_out) {
    if (sandbox_path.empty() || base_repo.empty()) {
        if (err_out) *err_out = "sandbox_path and base_repo are required";
        return -EINVAL;
    }
    if (!opts.branch.empty() && !is_safe_snap_or_branch(opts.branch, true)) {
        if (err_out) *err_out = "invalid branch name: " + opts.branch;
        return -EINVAL;
    }

    std::string canon_base, canon_base_git;
    if (!resolve_base_git_dir(base_repo, &canon_base, &canon_base_git, err_out)) {
        return -EINVAL;
    }
    const std::string canon_base_objs = canonicalize_any_path(canon_base_git + "/objects");

    const std::string ref_spec = opts.ref.empty() ? "HEAD" : opts.ref;
    std::string commit_out;
    if (run_git_dir_capture(canon_base_git, {"rev-parse", "--verify", ref_spec + "^{commit}"}, &commit_out) != 0) {
        if (err_out) *err_out = "failed resolving ref '" + ref_spec + "' in base repo: " + trim_ws(commit_out);
        return -EINVAL;
    }
    const std::string base_commit = trim_ws(commit_out);
    if (!is_hex40(base_commit)) {
        if (err_out) *err_out = "unexpected rev-parse output: " + base_commit;
        return -EINVAL;
    }

    struct stat sb_pre{};
    bool created_sb_dir = false;
    if (::lstat(sandbox_path.c_str(), &sb_pre) == 0) {
        if (S_ISLNK(sb_pre.st_mode) || !S_ISDIR(sb_pre.st_mode)) {
            if (err_out) *err_out = "sandbox target must be an empty directory";
            return -EINVAL;
        }
        if (!is_dir_empty(sandbox_path)) {
            if (err_out) *err_out = "sandbox target directory is not empty";
            return -ENOTEMPTY;
        }
    } else {
        if (!ensure_dir_recursive(sandbox_path, 0755)) {
            if (err_out) *err_out = "failed creating sandbox directory: " + sandbox_path;
            return -EIO;
        }
        created_sb_dir = true;
    }

    std::string canon_sb;
    if (!canonical_existing_dir(sandbox_path, &canon_sb, err_out)) {
        if (created_sb_dir) remove_tree_recursive(sandbox_path);
        return -EINVAL;
    }

    const std::string sibling = data_root_for(canon_sb);
    const std::string data_root =
        opts.data_dir.empty() ? sibling : canonicalize_any_path(opts.data_dir);
    if (path_exists_lstat(data_root) ||
        (data_root != sibling && path_exists_lstat(sibling))) {
        if (created_sb_dir) remove_tree_recursive(canon_sb);
        if (err_out) *err_out = "sandbox data root or pointer already exists";
        return -EEXIST;
    }

    auto rollback = [&]() {
        remove_tree_recursive(data_root);
        if (data_root != sibling && is_regular_file_nofollow(sibling)) {
            ::unlink(sibling.c_str());
        }
        if (created_sb_dir) remove_tree_recursive(canon_sb);
    };

    if (!ensure_dir_recursive(data_root, 0755) ||
        !ensure_dir_mode(data_root + "/cow", 0755) ||
        !ensure_dir_mode(data_root + "/snapshots", 0755) ||
        !ensure_dir_mode(data_root + "/meta", 0700) ||
        !ensure_dir_recursive(data_root + "/.git/objects/info", 0755) ||
        !ensure_dir_mode(data_root + "/.git/objects/pack", 0755) ||
        !ensure_dir_recursive(data_root + "/.git/refs/heads", 0755) ||
        !ensure_dir_mode(data_root + "/.git/refs/tags", 0755) ||
        !ensure_dir_mode(data_root + "/.git/info", 0755)) {
        rollback();
        if (err_out) *err_out = "failed creating sandbox layout directories";
        return -EIO;
    }

    if (data_root != sibling && !write_file_atomic(sibling, data_root + "\n", 0644, err_out)) {
        rollback();
        return -EIO;
    }

    std::string alts = canon_base_objs + "\n";
    if (!write_file_atomic(data_root + "/.git/objects/info/alternates", alts, 0644, err_out)) {
        rollback();
        return -EIO;
    }

    const std::string cfg =
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n";
    if (!write_file_atomic(data_root + "/.git/config", cfg, 0644, err_out)) {
        rollback();
        return -EIO;
    }

    if (!opts.branch.empty()) {
        const std::string ref_file = data_root + "/.git/refs/heads/" + opts.branch;
        if (!ensure_parent_dirs(data_root + "/.git/refs/heads", opts.branch) ||
            !write_file_atomic(ref_file, base_commit + "\n", 0644, err_out) ||
            !write_file_atomic(data_root + "/.git/HEAD", "ref: refs/heads/" + opts.branch + "\n", 0644, err_out)) {
            rollback();
            return -EIO;
        }
    } else {
        if (!write_file_atomic(data_root + "/.git/HEAD", base_commit + "\n", 0644, err_out)) {
            rollback();
            return -EIO;
        }
    }

    std::string rt_out;
    if (run_git_dir_capture(data_root + "/.git", {"read-tree", base_commit}, &rt_out) != 0) {
        rollback();
        if (err_out) *err_out = "git read-tree failed: " + trim_ws(rt_out);
        return -EIO;
    }

    if (!write_sandbox_meta(data_root, canon_sb, canon_base, canon_base_objs, base_commit, opts.branch, err_out)) {
        rollback();
        return -EIO;
    }

    bool is_mounted = false;
    if (opts.mount_after_create) {
        MountOptions mopts = opts.mount_options;
        mopts.data_dir = data_root;
        if (mount_repo(canon_sb, mopts, err_out) != 0) {
            sandbox_destroy(canon_sb, true, data_root, nullptr);
            return -EIO;
        }
        is_mounted = true;
    }

    if (out) {
        out->sandbox_path = canon_sb;
        out->data_root = data_root;
        out->base_repo = canon_base;
        out->base_commit = base_commit;
        out->head_commit = base_commit;
        out->branch = opts.branch;
        out->mounted = is_mounted;
        out->snapshots.clear();
    }
    return 0;
}

int sandbox_fork(const std::string &new_sandbox,
                 const std::string &src_sandbox,
                 const SandboxCreateOptions &opts,
                 SandboxInfo *out,
                 std::string *err_out,
                 const std::string &src_data_dir) {
    if (new_sandbox.empty() || src_sandbox.empty()) {
        if (err_out) *err_out = "new_sandbox and src_sandbox are required";
        return -EINVAL;
    }
    if (!opts.branch.empty() && !is_safe_snap_or_branch(opts.branch, true)) {
        if (err_out) *err_out = "invalid branch name: " + opts.branch;
        return -EINVAL;
    }

    StatusInfo src_st;
    if (inspect_status(src_sandbox, &src_st, err_out, src_data_dir) != 0 ||
        src_st.state != FastgitRepoState::Enabled) {
        if (err_out && err_out->empty()) {
            *err_out = std::string("source sandbox must be Enabled (current=") +
                       repo_state_name(src_st.state) + ")";
        }
        return -EINVAL;
    }
    SandboxInfo src_info;
    std::string base_objs;
    if (!read_sandbox_json(src_st.data_root, &src_info, &base_objs)) {
        if (err_out) *err_out = "source is not a fastgit-sandbox: " + src_sandbox;
        return -EINVAL;
    }

    struct stat dst_pre{};
    bool created_dst_dir = false;
    if (::lstat(new_sandbox.c_str(), &dst_pre) == 0) {
        if (S_ISLNK(dst_pre.st_mode) || !S_ISDIR(dst_pre.st_mode)) {
            if (err_out) *err_out = "destination sandbox must be an empty directory";
            return -EINVAL;
        }
        if (!is_dir_empty(new_sandbox)) {
            if (err_out) *err_out = "destination sandbox directory is not empty";
            return -ENOTEMPTY;
        }
    } else {
        if (!ensure_dir_recursive(new_sandbox, 0755)) {
            if (err_out) *err_out = "failed creating new sandbox dir: " + new_sandbox;
            return -EIO;
        }
        created_dst_dir = true;
    }

    std::string canon_dst;
    if (!canonical_existing_dir(new_sandbox, &canon_dst, err_out)) {
        if (created_dst_dir) remove_tree_recursive(new_sandbox);
        return -EINVAL;
    }
    const std::string sibling = data_root_for(canon_dst);
    const std::string dst_root =
        opts.data_dir.empty() ? sibling : canonicalize_any_path(opts.data_dir);
    if (path_exists_lstat(dst_root) ||
        (dst_root != sibling && path_exists_lstat(sibling))) {
        if (created_dst_dir) remove_tree_recursive(canon_dst);
        if (err_out) *err_out = "destination sandbox data root already exists";
        return -EEXIST;
    }

    auto rollback = [&]() {
        remove_tree_recursive(dst_root);
        if (dst_root != sibling && is_regular_file_nofollow(sibling)) {
            ::unlink(sibling.c_str());
        }
        if (created_dst_dir) remove_tree_recursive(canon_dst);
    };

    if (!ensure_dir_recursive(dst_root, 0755) ||
        !ensure_dir_mode(dst_root + "/snapshots", 0755) ||
        !ensure_dir_mode(dst_root + "/meta", 0700) ||
        !copy_tree_recursive(src_st.data_root + "/cow", dst_root + "/cow", err_out) ||
        !copy_tree_recursive(src_st.data_root + "/.git", dst_root + "/.git", err_out)) {
        rollback();
        return -EIO;
    }
    if (dst_root != sibling && !write_file_atomic(sibling, dst_root + "\n", 0644, err_out)) {
        rollback();
        return -EIO;
    }

    std::string head_out;
    if (run_git_dir_capture(dst_root + "/.git", {"rev-parse", "--verify", "HEAD"}, &head_out) != 0) {
        rollback();
        if (err_out) *err_out = "failed resolving HEAD in forked sandbox";
        return -EIO;
    }
    const std::string head_sha = trim_ws(head_out);

    std::string effective_branch = opts.branch.empty() ? src_info.branch : opts.branch;
    if (!opts.branch.empty()) {
        const std::string ref_file = dst_root + "/.git/refs/heads/" + opts.branch;
        if (!ensure_parent_dirs(dst_root + "/.git/refs/heads", opts.branch) ||
            !write_file_atomic(ref_file, head_sha + "\n", 0644, err_out) ||
            !write_file_atomic(dst_root + "/.git/HEAD", "ref: refs/heads/" + opts.branch + "\n", 0644, err_out)) {
            rollback();
            return -EIO;
        }
    }

    if (!write_sandbox_meta(dst_root, canon_dst, src_info.base_repo, base_objs,
                            src_info.base_commit, effective_branch, err_out)) {
        rollback();
        return -EIO;
    }

    bool is_mounted = false;
    if (opts.mount_after_create) {
        MountOptions mopts = opts.mount_options;
        mopts.data_dir = dst_root;
        if (mount_repo(canon_dst, mopts, err_out) != 0) {
            sandbox_destroy(canon_dst, true, dst_root, nullptr);
            return -EIO;
        }
        is_mounted = true;
    }

    if (out) {
        out->sandbox_path = canon_dst;
        out->data_root = dst_root;
        out->base_repo = src_info.base_repo;
        out->base_commit = src_info.base_commit;
        out->head_commit = head_sha;
        out->branch = effective_branch;
        out->mounted = is_mounted;
        out->snapshots.clear();
    }
    return 0;
}

int sandbox_snapshot(const std::string &sandbox_path,
                     const std::string &snap_name,
                     const std::string &explicit_data_dir,
                     std::string *err_out) {
    if (!is_safe_snap_or_branch(snap_name, false)) {
        if (err_out) *err_out = "invalid snapshot name: " + snap_name;
        return -EINVAL;
    }
    StatusInfo st;
    if (inspect_status(sandbox_path, &st, err_out, explicit_data_dir) != 0 ||
        st.state != FastgitRepoState::Enabled) {
        if (err_out && err_out->empty()) {
            *err_out = std::string("sandbox must be Enabled for snapshot (current=") +
                       repo_state_name(st.state) + ")";
        }
        return -EINVAL;
    }
    SandboxInfo sb;
    if (!read_sandbox_json(st.data_root, &sb)) {
        if (err_out) *err_out = "target is not a fastgit-sandbox";
        return -EINVAL;
    }
    const std::string snap_dir = st.data_root + "/snapshots/" + snap_name;
    if (path_exists_lstat(snap_dir)) {
        if (err_out) *err_out = "snapshot already exists: " + snap_name;
        return -EEXIST;
    }

    auto rollback = [&]() { remove_tree_recursive(snap_dir); };
    if (!ensure_dir_recursive(snap_dir, 0755) ||
        !copy_tree_recursive(st.data_root + "/cow", snap_dir + "/cow", err_out) ||
        !copy_tree_recursive(st.data_root + "/.git/refs", snap_dir + "/refs", err_out)) {
        rollback();
        return -EIO;
    }
    auto copy_opt = [&](const std::string &name) -> bool {
        const std::string src = st.data_root + "/.git/" + name;
        if (!path_exists_lstat(src)) return true;
        struct stat fst{};
        if (::lstat(src.c_str(), &fst) != 0 || !S_ISREG(fst.st_mode)) return true;
        return copy_file_with_mode(src, snap_dir + "/" + name, fst.st_mode);
    };
    if (!copy_opt("HEAD") || !copy_opt("config") || !copy_opt("packed-refs") || !copy_opt("index")) {
        rollback();
        if (err_out) *err_out = "failed copying git metadata into snapshot";
        return -EIO;
    }
    const std::string sjson =
        std::string("{\"name\":\"") + json_escape(snap_name) +
        "\",\"head_commit\":\"" + json_escape(st.head_commit) + "\"}\n";
    if (!write_file_atomic(snap_dir + "/snap.json", sjson, 0600, err_out)) {
        rollback();
        return -EIO;
    }
    return 0;
}

int sandbox_reset(const std::string &sandbox_path,
                  const std::string &reset_to,
                  bool reset_base,
                  const std::string &explicit_data_dir,
                  std::string *err_out) {
    if (reset_base == !reset_to.empty()) {
        if (err_out) *err_out = "specify exactly one of --base or --to <snap|ref>";
        return -EINVAL;
    }
    StatusInfo st;
    if (inspect_status(sandbox_path, &st, err_out, explicit_data_dir) != 0 ||
        st.state != FastgitRepoState::Enabled) {
        if (err_out && err_out->empty()) {
            *err_out = std::string("sandbox must be Enabled for reset (current=") +
                       repo_state_name(st.state) + ")";
        }
        return -EINVAL;
    }
    SandboxInfo sb;
    std::string base_objs;
    if (!read_sandbox_json(st.data_root, &sb, &base_objs)) {
        if (err_out) *err_out = "target is not a fastgit-sandbox";
        return -EINVAL;
    }

    const std::string cow_dir = st.data_root + "/cow";

    if (!reset_base && is_safe_snap_or_branch(reset_to, false) &&
        is_real_dir(st.data_root + "/snapshots/" + reset_to)) {
        const std::string sdir = st.data_root + "/snapshots/" + reset_to;
        if (!remove_tree_recursive(cow_dir) || !ensure_dir_mode(cow_dir, 0755) ||
            !copy_tree_recursive(sdir + "/cow", cow_dir, err_out) ||
            !replace_file_or_dir_from_snap(sdir, st.data_root, "refs", true, err_out) ||
            !replace_file_or_dir_from_snap(sdir, st.data_root, "HEAD", false, err_out) ||
            !replace_file_or_dir_from_snap(sdir, st.data_root, "config", false, err_out) ||
            !replace_file_or_dir_from_snap(sdir, st.data_root, "packed-refs", false, err_out) ||
            !replace_file_or_dir_from_snap(sdir, st.data_root, "index", false, err_out)) {
            return -EIO;
        }
        return 0;
    }

    // 先验证目标 ref 合法，再清理 cow/，避免错误 ref 销毁用户未提交修改
    std::string target_commit;
    if (reset_base) {
        target_commit = sb.base_commit;
    } else {
        std::string r_out;
        if (run_git_dir_capture(st.data_root + "/.git",
                                {"rev-parse", "--verify", reset_to + "^{commit}"},
                                &r_out) != 0) {
            if (err_out) *err_out = "failed resolving reset target '" + reset_to + "'";
            return -EINVAL;
        }
        target_commit = trim_ws(r_out);
    }

    if (!remove_tree_recursive(cow_dir) || !ensure_dir_mode(cow_dir, 0755)) {
        if (err_out) *err_out = "failed resetting cow directory";
        return -EIO;
    }

    if (!sb.branch.empty()) {
        const std::string ref_file = st.data_root + "/.git/refs/heads/" + sb.branch;
        if (!ensure_parent_dirs(st.data_root + "/.git/refs/heads", sb.branch) ||
            !write_file_atomic(ref_file, target_commit + "\n", 0644, err_out) ||
            !write_file_atomic(st.data_root + "/.git/HEAD", "ref: refs/heads/" + sb.branch + "\n", 0644, err_out)) {
            return -EIO;
        }
    } else {
        if (!write_file_atomic(st.data_root + "/.git/HEAD", target_commit + "\n", 0644, err_out)) {
            return -EIO;
        }
    }

    std::string rt_out;
    if (run_git_dir_capture(st.data_root + "/.git", {"read-tree", "--reset", target_commit}, &rt_out) != 0) {
        if (err_out) *err_out = "git read-tree --reset failed: " + trim_ws(rt_out);
        return -EIO;
    }
    return 0;
}

int sandbox_list(const std::string &query_dir,
                 std::vector<SandboxInfo> *items_out,
                 std::string *err_out) {
    if (!items_out) return -EINVAL;
    items_out->clear();
    if (query_dir.empty()) {
        if (err_out) *err_out = "query_dir is required";
        return -EINVAL;
    }
    std::string canon_q;
    if (!canonical_existing_dir(query_dir, &canon_q, err_out)) return -EINVAL;

    std::unordered_set<std::string> seen_roots;
    auto maybe_collect = [&](const std::string &cand_root) {
        const std::string cr = canonicalize_any_path(cand_root);
        if (cr.empty() || !is_real_dir(cr) || !seen_roots.insert(cr).second) return;
        SandboxInfo sb;
        if (!read_sandbox_json(cr, &sb)) return;
        StatusInfo st;
        if (inspect_status(sb.sandbox_path, &st, nullptr, cr) == 0) {
            sb.mounted = (st.state == FastgitRepoState::Mounted);
            sb.head_commit = st.head_commit;
        }
        sb.snapshots = list_snapshots_in_root(cr);
        items_out->push_back(std::move(sb));
    };

    maybe_collect(canon_q);
    DIR *dp = ::opendir(canon_q.c_str());
    if (dp) {
        std::vector<std::string> entries;
        while (true) {
            struct dirent *de = ::readdir(dp);
            if (!de) break;
            const std::string n = de->d_name;
            if (n == "." || n == "..") continue;
            entries.push_back(n);
        }
        ::closedir(dp);
        for (const auto &n : entries) {
            const std::string full = canon_q + "/" + n;
            if (is_real_dir(full)) {
                maybe_collect(full);
            } else if (is_regular_file_nofollow(full) && ends_with(n, ".fastgit")) {
                std::vector<uint8_t> raw;
                if (read_file_bytes(full, &raw)) {
                    std::string ptr(reinterpret_cast<const char *>(raw.data()), raw.size());
                    const std::size_t nl = ptr.find('\n');
                    if (nl != std::string::npos) ptr.resize(nl);
                    ptr = trim_ws(ptr);
                    if (!ptr.empty()) maybe_collect(ptr);
                }
            }
        }
    }

    std::sort(items_out->begin(), items_out->end(), [](const SandboxInfo &a, const SandboxInfo &b) {
        return a.sandbox_path < b.sandbox_path;
    });
    return 0;
}

int sandbox_destroy(const std::string &sandbox_path,
                    bool force,
                    const std::string &explicit_data_dir,
                    std::string *err_out) {
    if (sandbox_path.empty()) {
        if (err_out) *err_out = "sandbox_path is required";
        return -EINVAL;
    }
    std::string canon_sb = canonicalize_any_path(sandbox_path);
    const std::string sibling = data_root_for(canon_sb);
    const std::string data_root = resolve_data_root(canon_sb, explicit_data_dir);

    SandboxInfo sb;
    if (!read_sandbox_json(data_root, &sb)) {
        if (err_out) *err_out = "refusing destroy: not a fastgit-sandbox (" + sandbox_path + ")";
        return -EINVAL;
    }

    if (control::is_path_mounted_in_proc_mounts(canon_sb)) {
        if (err_out) *err_out = "refusing destroy: sandbox is currently mounted";
        return -EBUSY;
    }
    if (is_real_dir(canon_sb)) {
        StatusInfo st;
        inspect_status(canon_sb, &st, nullptr, data_root);
        if (st.state == FastgitRepoState::Mounted || st.state == FastgitRepoState::MountedStale) {
            if (err_out) {
                *err_out = std::string("refusing destroy while sandbox state is ") + repo_state_name(st.state);
            }
            return -EBUSY;
        }
        if (!force && !is_dir_empty(canon_sb)) {
            if (err_out) *err_out = "sandbox directory is not empty (pass --force to delete)";
            return -ENOTEMPTY;
        }
    }

    if (!remove_tree_recursive(data_root)) {
        if (err_out) *err_out = "failed deleting sandbox data_root: " + data_root;
        return -EIO;
    }
    if (is_regular_file_nofollow(sibling)) {
        ::unlink(sibling.c_str());
    }
    if (path_exists_lstat(canon_sb) && !remove_tree_recursive(canon_sb)) {
        if (err_out) *err_out = "failed deleting sandbox worktree: " + canon_sb;
        return -EIO;
    }
    return 0;
}

} // namespace plyfs_fuse::fastgit
