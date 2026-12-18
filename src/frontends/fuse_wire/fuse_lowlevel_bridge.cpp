/**
 * @file fuse_lowlevel_bridge.cpp
 * @brief Pure-MIT Drop-in `<fuse3/fuse_lowlevel.h>` + `<fuse3/fuse_opt.h>` runtime
 *        backed by PlyFS L2 Userspace Linux `/dev/fuse` 7.31 Wire-Protocol Engine.
 *
 * Architecture:
 *   User C99/C++ `<fuse3/fuse_lowlevel.h>` code
 *     -> fuse_session_mount() spawns local TCP `/dev/fuse` 7.31 frame server +
 *        calls `plyfs_mount_source("fusewire://127.0.0.1:<port>?token=...")`
 *     -> Incoming Linux `FuseInHeader` frames dispatch to `fuse_lowlevel_ops`
 *     -> `fuse_reply_*()` writes standard Linux `FuseOutHeader` frames back
 *     -> `FuseWirePosixFs` surfaces the filesystem via WinFsp/Dokan/ProjFS/FUSE3/NFSv3.
 */

#define PLYFS_FUSE_KEEP_HOST_STAT 1
#define PLYFS_FUSE_NO_POSIX_SHIM  1
#include "fuse_wire_protocol.h"
#include "fuse3/fuse_lowlevel.h"
#include "vfsbridge/plyfs_vfs_c.h"

#include <fcntl.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

using namespace plyfs_fuse_wire;

namespace {

inline int wire_open_flags_to_host(uint32_t linux_flags) noexcept {
#ifdef _WIN32
    int out = static_cast<int>(linux_flags & 3u); // O_RDONLY / O_WRONLY / O_RDWR
    if (linux_flags & 0100u)  out |= O_CREAT;
    if (linux_flags & 0200u)  out |= O_EXCL;
    if (linux_flags & 01000u) out |= O_TRUNC;
    if (linux_flags & 02000u) out |= O_APPEND;
    return out;
#else
    return static_cast<int>(linux_flags);
#endif
}

#ifdef _WIN32
void ensure_ll_winsock() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        ::WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}
void ll_close_sock(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<SOCKET>(s), SD_BOTH);
        ::closesocket(static_cast<SOCKET>(s));
    }
}
bool ll_send_all(int64_t s, const void *buf, size_t len) {
    const char *p = static_cast<const char *>(buf);
    size_t sent = 0;
    while (sent < len) {
        const int chunk = static_cast<int>((std::min<size_t>)(len - sent, 1024u * 1024u));
        const int n = ::send(static_cast<SOCKET>(s), p + sent, chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
bool ll_recv_all(int64_t s, void *buf, size_t len) {
    char *p = static_cast<char *>(buf);
    size_t got = 0;
    while (got < len) {
        const int chunk = static_cast<int>((std::min<size_t>)(len - got, 1024u * 1024u));
        const int n = ::recv(static_cast<SOCKET>(s), p + got, chunk, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
#else
void ll_close_sock(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<int>(s), SHUT_RDWR);
        ::close(static_cast<int>(s));
    }
}
bool ll_send_all(int64_t s, const void *buf, size_t len) {
    const char *p = static_cast<const char *>(buf);
    size_t sent = 0;
    while (sent < len) {
#ifdef MSG_NOSIGNAL
        const ssize_t n = ::send(static_cast<int>(s), p + sent, len - sent, MSG_NOSIGNAL);
#else
        const ssize_t n = ::send(static_cast<int>(s), p + sent, len - sent, 0);
#endif
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
bool ll_recv_all(int64_t s, void *buf, size_t len) {
    char *p = static_cast<char *>(buf);
    size_t got = 0;
    while (got < len) {
        const ssize_t n = ::recv(static_cast<int>(s), p + got, len - got, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
#endif

int32_t host_errno_to_linux_wire(int err) noexcept {
    if (err == 0) return 0;
    const int e = (err < 0) ? -err : err;
    switch (e) {
    case EPERM:        return -1;
    case ENOENT:       return -2;
    case EIO:          return -5;
    case EBADF:        return -9;
    case EAGAIN:       return -11;
    case ENOMEM:       return -12;
    case EACCES:       return -13;
    case EBUSY:        return -16;
    case EEXIST:       return -17;
    case EXDEV:        return -18;
    case ENOTDIR:      return -20;
    case EISDIR:       return -21;
    case EINVAL:       return -22;
    case ENOSPC:       return -28;
    case EROFS:        return -30;
    case ERANGE:       return -34;
    case ENAMETOOLONG: return -36;
    case ENOSYS:       return -38;
    case ENOTEMPTY:    return -39;
#ifdef ELOOP
    case ELOOP:        return -40;
#endif
#ifdef ENODATA
    case ENODATA:      return -61;
#endif
    case ENOTSUP:      return -95;
    default:           return -e;
    }
}

void split_timeout(double sec, uint64_t *s_out, uint32_t *ns_out) noexcept {
    if (sec <= 0.0 || !std::isfinite(sec)) {
        *s_out = 0ULL;
        *ns_out = 0u;
        return;
    }
    const double whole = std::floor(sec);
    const double frac = sec - whole;
    *s_out = static_cast<uint64_t>(whole);
    uint32_t ns = static_cast<uint32_t>(frac * 1000000000.0);
    if (ns >= 1000000000u) ns = 999999999u;
    *ns_out = ns;
}

FuseAttr plyfs_stat_to_wire_attr(const struct plyfs_fuse_stat *st) noexcept {
    FuseAttr a{};
    if (!st) return a;
    a.ino = st->st_ino;
    a.size = st->st_size > 0 ? static_cast<uint64_t>(st->st_size) : 0ULL;
    a.blocks = st->st_blocks > 0 ? static_cast<uint64_t>(st->st_blocks) : ((a.size + 511ULL) / 512ULL);
    a.atime = static_cast<uint64_t>(st->st_atim.tv_sec ? st->st_atim.tv_sec : st->st_atime_sec);
    a.atimensec = static_cast<uint32_t>(st->st_atim.tv_nsec);
    a.mtime = static_cast<uint64_t>(st->st_mtim.tv_sec ? st->st_mtim.tv_sec : st->st_mtime_sec);
    a.mtimensec = static_cast<uint32_t>(st->st_mtim.tv_nsec);
    a.ctime = static_cast<uint64_t>(st->st_ctim.tv_sec ? st->st_ctim.tv_sec : st->st_ctime_sec);
    a.ctimensec = static_cast<uint32_t>(st->st_ctim.tv_nsec);
    a.mode = st->st_mode;
    a.nlink = st->st_nlink > 0 ? st->st_nlink : 1u;
    a.uid = st->st_uid;
    a.gid = st->st_gid;
    a.rdev = static_cast<uint32_t>(st->st_rdev);
    a.blksize = st->st_blksize > 0 ? static_cast<uint32_t>(st->st_blksize) : 4096u;
    return a;
}

FuseEntryOut entry_param_to_wire(const struct fuse_entry_param *e) noexcept {
    FuseEntryOut eo{};
    if (!e) return eo;
    eo.nodeid = e->ino;
    eo.generation = e->generation;
    split_timeout(e->entry_timeout, &eo.entry_valid, &eo.entry_valid_nsec);
    split_timeout(e->attr_timeout, &eo.attr_valid, &eo.attr_valid_nsec);
    eo.attr = plyfs_stat_to_wire_attr(&e->attr);
    if (eo.attr.ino == 0ULL) eo.attr.ino = e->ino;
    return eo;
}

std::string generate_random_token() {
    static constexpr char kHex[] = "0123456789abcdef";
    std::random_device rd;
    std::string tok;
    tok.reserve(32u);
    for (int i = 0; i < 8; ++i) {
        const uint32_t v = rd();
        for (int s = 28; s >= 0; s -= 4) {
            tok.push_back(kHex[(v >> s) & 0xFu]);
        }
    }
    return tok;
}

char *dup_cstr(const char *s) {
    if (!s) return nullptr;
    const size_t n = std::strlen(s);
    char *p = static_cast<char *>(std::malloc(n + 1u));
    if (p) std::memcpy(p, s, n + 1u);
    return p;
}

} // namespace

// ---------------------------------------------------------------------------
// Session & Request Internal Definitions
// ---------------------------------------------------------------------------

struct fuse_session {
    struct fuse_lowlevel_ops ops{};
    void *userdata = nullptr;

    std::string frontend = "auto";
    std::string cow_dir;
    std::string ready_file;
    bool explicit_ro = false;
    bool explicit_rw = false;
    bool allow_other = false;
    bool single_thread = false;
    bool debug_mode = false;

    int64_t listen_fd = -1;
    int64_t client_fd = -1;
    uint16_t port = 0;
    std::string auth_token;

    std::mutex send_mu;
    std::mutex exit_mu;
    std::condition_variable exit_cv;
    std::atomic<bool> exited{false};
    std::atomic<bool> stop_server{false};
    bool init_called = false;
    bool destroy_called = false;

    struct WorkItem {
        FuseInHeader ih{};
        std::vector<uint8_t> pay;
    };
    std::mutex work_mu;
    std::condition_variable work_cv;
    std::condition_variable idle_cv;
    std::deque<WorkItem> work_queue;
    std::vector<std::thread> workers;
    size_t active_workers = 0;
    bool workers_stop = false;
    std::atomic<bool> mt_enabled{false};

    std::thread dispatch_thread;
    plyfs_mount_handle_t *mount_handle = nullptr;

    // Optional High-level proxy callback (for fuse_get_session + fuse_set_signal_handlers)
    void (*hl_exit_cb)(void *) = nullptr;
    void *hl_exit_ctx = nullptr;
};

struct plyfs_fuse_ll_req {
    struct fuse_session *se = nullptr;
    uint64_t unique = 0;
    struct fuse_ctx ctx{};
    bool replied = false;
};

namespace {

std::atomic<struct fuse_session *> g_signal_session{nullptr};

#ifdef _WIN32
BOOL WINAPI ll_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT) {
        if (auto *se = g_signal_session.load(std::memory_order_acquire)) {
            fuse_session_exit(se);
        }
        return TRUE;
    }
    return FALSE;
}
#else
struct sigaction g_prev_sigint{};
struct sigaction g_prev_sigterm{};
bool g_sig_installed = false;

void ll_sig_handler(int) {
    if (auto *se = g_signal_session.load(std::memory_order_acquire)) {
        fuse_session_exit(se);
    }
}
#endif

int send_wire_reply(fuse_req_t req, int32_t wire_err, const void *body, size_t body_len) {
    if (!req || !req->se) return -EINVAL;
    struct fuse_session *se = req->se;
    const uint64_t unique = req->unique;
    req->replied = true;
    delete req;

    std::vector<uint8_t> frame(sizeof(FuseOutHeader) + body_len);
    FuseOutHeader oh{};
    oh.len = static_cast<uint32_t>(frame.size());
    oh.error = wire_err;
    oh.unique = unique;
    std::memcpy(frame.data(), &oh, sizeof(oh));
    if (body_len > 0 && body) {
        std::memcpy(frame.data() + sizeof(oh), body, body_len);
    }

    std::lock_guard<std::mutex> lk(se->send_mu);
    if (se->client_fd < 0) return -EIO;
    return ll_send_all(se->client_fd, frame.data(), frame.size()) ? 0 : -EIO;
}

int send_wire_notify(struct fuse_session *se,
                     int32_t notify_code,
                     const void *body,
                     size_t body_len) {
    if (!se) return -EINVAL;
    std::vector<uint8_t> frame(sizeof(FuseOutHeader) + body_len);
    FuseOutHeader oh{};
    oh.len = static_cast<uint32_t>(frame.size());
    oh.error = notify_code;
    oh.unique = 0ULL;
    std::memcpy(frame.data(), &oh, sizeof(oh));
    if (body_len > 0 && body) {
        std::memcpy(frame.data() + sizeof(oh), body, body_len);
    }
    std::lock_guard<std::mutex> lk(se->send_mu);
    if (se->client_fd < 0) return -ENOTCONN;
    return ll_send_all(se->client_fd, frame.data(), frame.size()) ? 0 : -EIO;
}

void parse_session_o_list(struct fuse_session *se, const std::string &list) {
    size_t pos = 0;
    while (pos <= list.size()) {
        const size_t comma = list.find(',', pos);
        const std::string item = (comma == std::string::npos)
            ? list.substr(pos)
            : list.substr(pos, comma - pos);
        if (item == "ro") {
            se->explicit_ro = true;
            se->explicit_rw = false;
        } else if (item == "rw") {
            se->explicit_rw = true;
            se->explicit_ro = false;
        } else if (item == "allow_other") {
            se->allow_other = true;
        } else if (item == "single_thread") {
            se->single_thread = true;
        } else if (item.rfind("frontend=", 0) == 0) {
            se->frontend = item.substr(9u);
        } else if (item.rfind("cow=", 0) == 0) {
            se->cow_dir = item.substr(4u);
        } else if (item.rfind("ready_file=", 0) == 0) {
            se->ready_file = item.substr(11u);
        }
        if (comma == std::string::npos) break;
        pos = comma + 1u;
    }
}

void dispatch_frame(struct fuse_session *se,
                    const FuseInHeader &ih,
                    const std::vector<uint8_t> &pay) {
    auto make_req = [&]() -> fuse_req_t {
        auto *req = new plyfs_fuse_ll_req();
        req->se = se;
        req->unique = ih.unique;
        req->ctx.uid = ih.uid;
        req->ctx.gid = ih.gid;
        req->ctx.pid = static_cast<plyfs_fuse_pid_t>(ih.pid);
        req->ctx.umask = 0u;
        return req;
    };

    switch (ih.opcode) {
    case kFuseInit: {
        FuseInitIn in{};
        if (pay.size() >= sizeof(in)) {
            std::memcpy(&in, pay.data(), sizeof(in));
        }
        struct plyfs_fuse_conn_info conn{};
        conn.proto_major = in.major ? in.major : kFuseKernelVersion;
        conn.proto_minor = in.minor ? in.minor : kFuseKernelMinorVersion;
        conn.max_readahead = in.max_readahead ? in.max_readahead : 131072u;
        conn.max_write = 131072u;
        conn.max_read = 131072u;
        conn.capable = in.flags;
        conn.want = in.flags & (kFuseAsyncRead | kFuseBigWrites | kFuseAtomicOTrunc |
                                kFuseAutoInvalData | kFuseParallelDirops |
                                (se->ops.readdirplus ? (kFuseDoReaddirplus | kFuseReaddirplusAuto) : 0u));
        conn.max_background = 16u;
        conn.congestion_threshold = 12u;
        conn.time_gran = 1u;
        if (se->ops.init) {
            se->ops.init(se->userdata, &conn);
        }
        se->init_called = true;
        FuseInitOut io{};
        io.major = kFuseKernelVersion;
        io.minor = kFuseKernelMinorVersion;
        io.max_readahead = conn.max_readahead;
        io.flags = conn.want;
        io.max_background = static_cast<uint16_t>(conn.max_background);
        io.congestion_threshold = static_cast<uint16_t>(conn.congestion_threshold);
        io.max_write = conn.max_write ? conn.max_write : 131072u;
        io.time_gran = conn.time_gran ? conn.time_gran : 1u;
        send_wire_reply(make_req(), 0, &io, sizeof(io));
        return;
    }
    case kFuseDestroy: {
        if (se->ops.destroy && !se->destroy_called) {
            se->destroy_called = true;
            se->ops.destroy(se->userdata);
        }
        send_wire_reply(make_req(), 0, nullptr, 0u);
        return;
    }
    case kFuseLookup: {
        fuse_req_t req = make_req();
        if (!se->ops.lookup || pay.empty()) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        const std::string name(reinterpret_cast<const char *>(pay.data()),
                               ::strnlen(reinterpret_cast<const char *>(pay.data()), pay.size()));
        se->ops.lookup(req, ih.nodeid, name.c_str());
        return;
    }
    case kFuseForget: {
        fuse_req_t req = make_req();
        if (se->ops.forget && pay.size() >= sizeof(FuseForgetIn)) {
            FuseForgetIn fi{};
            std::memcpy(&fi, pay.data(), sizeof(fi));
            se->ops.forget(req, ih.nodeid, fi.nlookup);
        } else {
            fuse_reply_none(req);
        }
        return;
    }
    case kFuseBatchForget: {
        if (pay.size() < sizeof(FuseBatchForgetIn)) return;
        FuseBatchForgetIn bf{};
        std::memcpy(&bf, pay.data(), sizeof(bf));
        std::vector<struct fuse_forget_data> items;
        items.reserve(bf.count);
        for (uint32_t i = 0; i < bf.count; ++i) {
            const size_t off = sizeof(bf) + i * sizeof(FuseForgetOne);
            if (off + sizeof(FuseForgetOne) > pay.size()) break;
            FuseForgetOne one{};
            std::memcpy(&one, pay.data() + off, sizeof(one));
            struct fuse_forget_data fd{};
            fd.ino = one.nodeid;
            fd.nlookup = one.nlookup;
            items.push_back(fd);
        }
        if (se->ops.forget_multi) {
            se->ops.forget_multi(make_req(), items.size(), items.data());
        } else if (se->ops.forget) {
            for (const auto &it : items) {
                se->ops.forget(make_req(), it.ino, it.nlookup);
            }
        }
        return;
    }
    case kFuseGetattr: {
        fuse_req_t req = make_req();
        if (!se->ops.getattr) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        struct plyfs_fuse_file_info fi{};
        bool has_fh = false;
        if (pay.size() >= sizeof(FuseGetattrIn)) {
            FuseGetattrIn gi{};
            std::memcpy(&gi, pay.data(), sizeof(gi));
            if (gi.getattr_flags & kFuseGetattrFh) {
                fi.fh = gi.fh;
                has_fh = true;
            }
        }
        se->ops.getattr(req, ih.nodeid, has_fh ? &fi : nullptr);
        return;
    }
    case kFuseSetattr: {
        fuse_req_t req = make_req();
        if (!se->ops.setattr || pay.size() < sizeof(FuseSetattrIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseSetattrIn si{};
        std::memcpy(&si, pay.data(), sizeof(si));
        struct plyfs_fuse_stat st{};
        st.st_mode = si.mode;
        st.st_uid = si.uid;
        st.st_gid = si.gid;
        st.st_size = static_cast<int64_t>(si.size);
        st.st_atim.tv_sec = static_cast<int64_t>(si.atime);
        st.st_atim.tv_nsec = static_cast<int64_t>(si.atimensec);
        st.st_mtim.tv_sec = static_cast<int64_t>(si.mtime);
        st.st_mtim.tv_nsec = static_cast<int64_t>(si.mtimensec);
        st.st_ctim.tv_sec = static_cast<int64_t>(si.ctime);
        st.st_ctim.tv_nsec = static_cast<int64_t>(si.ctimensec);
        int to_set = 0;
        if (si.valid & kFattrMode)     to_set |= FUSE_SET_ATTR_MODE;
        if (si.valid & kFattrUid)      to_set |= FUSE_SET_ATTR_UID;
        if (si.valid & kFattrGid)      to_set |= FUSE_SET_ATTR_GID;
        if (si.valid & kFattrSize)     to_set |= FUSE_SET_ATTR_SIZE;
        if (si.valid & kFattrAtime)    to_set |= FUSE_SET_ATTR_ATIME;
        if (si.valid & kFattrMtime)    to_set |= FUSE_SET_ATTR_MTIME;
        if (si.valid & kFattrAtimeNow) to_set |= FUSE_SET_ATTR_ATIME_NOW;
        if (si.valid & kFattrMtimeNow) to_set |= FUSE_SET_ATTR_MTIME_NOW;
        if (si.valid & kFattrCtime)    to_set |= FUSE_SET_ATTR_CTIME;
        struct plyfs_fuse_file_info fi{};
        const bool has_fh = (si.valid & kFattrFh) != 0u;
        if (has_fh) fi.fh = si.fh;
        se->ops.setattr(req, ih.nodeid, &st, to_set, has_fh ? &fi : nullptr);
        return;
    }
    case kFuseReadlink: {
        fuse_req_t req = make_req();
        if (!se->ops.readlink) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        se->ops.readlink(req, ih.nodeid);
        return;
    }
    case kFuseSymlink: {
        fuse_req_t req = make_req();
        if (!se->ops.symlink || pay.empty()) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        const char *s1 = reinterpret_cast<const char *>(pay.data());
        const size_t n1 = ::strnlen(s1, pay.size());
        if (n1 + 1u >= pay.size()) {
            fuse_reply_err(req, EINVAL);
            return;
        }
        const std::string name(s1, n1);
        const char *s2 = s1 + n1 + 1u;
        const std::string link(s2, ::strnlen(s2, pay.size() - (n1 + 1u)));
        se->ops.symlink(req, link.c_str(), ih.nodeid, name.c_str());
        return;
    }
    case kFuseMknod: {
        fuse_req_t req = make_req();
        if (!se->ops.mknod || pay.size() <= sizeof(FuseMknodIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseMknodIn mi{};
        std::memcpy(&mi, pay.data(), sizeof(mi));
        const char *s = reinterpret_cast<const char *>(pay.data() + sizeof(mi));
        const std::string name(s, ::strnlen(s, pay.size() - sizeof(mi)));
        se->ops.mknod(req, ih.nodeid, name.c_str(), mi.mode, mi.rdev);
        return;
    }
    case kFuseMkdir: {
        fuse_req_t req = make_req();
        if (!se->ops.mkdir || pay.size() <= sizeof(FuseMkdirIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseMkdirIn mi{};
        std::memcpy(&mi, pay.data(), sizeof(mi));
        const char *s = reinterpret_cast<const char *>(pay.data() + sizeof(mi));
        const std::string name(s, ::strnlen(s, pay.size() - sizeof(mi)));
        se->ops.mkdir(req, ih.nodeid, name.c_str(), mi.mode);
        return;
    }
    case kFuseUnlink: {
        fuse_req_t req = make_req();
        if (!se->ops.unlink || pay.empty()) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        const std::string name(reinterpret_cast<const char *>(pay.data()),
                               ::strnlen(reinterpret_cast<const char *>(pay.data()), pay.size()));
        se->ops.unlink(req, ih.nodeid, name.c_str());
        return;
    }
    case kFuseRmdir: {
        fuse_req_t req = make_req();
        if (!se->ops.rmdir || pay.empty()) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        const std::string name(reinterpret_cast<const char *>(pay.data()),
                               ::strnlen(reinterpret_cast<const char *>(pay.data()), pay.size()));
        se->ops.rmdir(req, ih.nodeid, name.c_str());
        return;
    }
    case kFuseRename:
    case kFuseRename2: {
        fuse_req_t req = make_req();
        const size_t hsz = (ih.opcode == kFuseRename2) ? sizeof(FuseRename2In) : sizeof(FuseRenameIn);
        if (!se->ops.rename || pay.size() <= hsz) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        uint64_t newdir = 0;
        uint32_t flags = 0;
        std::memcpy(&newdir, pay.data(), sizeof(uint64_t));
        if (ih.opcode == kFuseRename2) {
            std::memcpy(&flags, pay.data() + sizeof(uint64_t), sizeof(uint32_t));
        }
        const char *s1 = reinterpret_cast<const char *>(pay.data() + hsz);
        const size_t rem = pay.size() - hsz;
        const size_t n1 = ::strnlen(s1, rem);
        if (n1 + 1u >= rem) {
            fuse_reply_err(req, EINVAL);
            return;
        }
        const std::string oldname(s1, n1);
        const char *s2 = s1 + n1 + 1u;
        const std::string newname(s2, ::strnlen(s2, rem - (n1 + 1u)));
        se->ops.rename(req, ih.nodeid, oldname.c_str(), newdir, newname.c_str(), flags);
        return;
    }
    case kFuseLink: {
        fuse_req_t req = make_req();
        if (!se->ops.link || pay.size() <= sizeof(FuseLinkIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseLinkIn li{};
        std::memcpy(&li, pay.data(), sizeof(li));
        const char *s = reinterpret_cast<const char *>(pay.data() + sizeof(li));
        const std::string newname(s, ::strnlen(s, pay.size() - sizeof(li)));
        se->ops.link(req, li.oldnodeid, ih.nodeid, newname.c_str());
        return;
    }
    case kFuseOpen: {
        fuse_req_t req = make_req();
        struct plyfs_fuse_file_info fi{};
        if (pay.size() >= sizeof(FuseOpenIn)) {
            FuseOpenIn oi{};
            std::memcpy(&oi, pay.data(), sizeof(oi));
            fi.flags = wire_open_flags_to_host(oi.flags);
        }
        if (se->ops.open) {
            se->ops.open(req, ih.nodeid, &fi);
        } else {
            fuse_reply_open(req, &fi);
        }
        return;
    }
    case kFuseCreate: {
        fuse_req_t req = make_req();
        if (!se->ops.create || pay.size() <= sizeof(FuseCreateIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseCreateIn ci{};
        std::memcpy(&ci, pay.data(), sizeof(ci));
        struct plyfs_fuse_file_info fi{};
        fi.flags = wire_open_flags_to_host(ci.flags);
        const char *s = reinterpret_cast<const char *>(pay.data() + sizeof(ci));
        const std::string name(s, ::strnlen(s, pay.size() - sizeof(ci)));
        se->ops.create(req, ih.nodeid, name.c_str(), ci.mode, &fi);
        return;
    }
    case kFuseRead: {
        fuse_req_t req = make_req();
        if (!se->ops.read || pay.size() < sizeof(FuseReadIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseReadIn ri{};
        std::memcpy(&ri, pay.data(), sizeof(ri));
        struct plyfs_fuse_file_info fi{};
        fi.fh = ri.fh;
        fi.flags = wire_open_flags_to_host(ri.flags);
        se->ops.read(req, ih.nodeid, ri.size, static_cast<plyfs_fuse_off_t>(ri.offset), &fi);
        return;
    }
    case kFuseWrite: {
        fuse_req_t req = make_req();
        if ((!se->ops.write && !se->ops.write_buf) || pay.size() < sizeof(FuseWriteIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseWriteIn wi{};
        std::memcpy(&wi, pay.data(), sizeof(wi));
        const size_t avail = pay.size() - sizeof(wi);
        const size_t n = (std::min<size_t>)(wi.size, avail);
        struct plyfs_fuse_file_info fi{};
        fi.fh = wi.fh;
        fi.flags = wire_open_flags_to_host(wi.flags);
        if (se->ops.write) {
            se->ops.write(req, ih.nodeid,
                          reinterpret_cast<const char *>(pay.data() + sizeof(wi)),
                          n, static_cast<plyfs_fuse_off_t>(wi.offset), &fi);
        } else {
            struct fuse_bufvec bufv = FUSE_BUFVEC_INIT(n);
            bufv.buf[0].mem = const_cast<uint8_t *>(pay.data() + sizeof(wi));
            se->ops.write_buf(req, ih.nodeid, &bufv,
                              static_cast<plyfs_fuse_off_t>(wi.offset), &fi);
        }
        return;
    }
    case kFuseFlush: {
        fuse_req_t req = make_req();
        if (!se->ops.flush) {
            fuse_reply_err(req, 0);
            return;
        }
        struct plyfs_fuse_file_info fi{};
        if (pay.size() >= sizeof(FuseFlushIn)) {
            FuseFlushIn fin{};
            std::memcpy(&fin, pay.data(), sizeof(fin));
            fi.fh = fin.fh;
        }
        se->ops.flush(req, ih.nodeid, &fi);
        return;
    }
    case kFuseRelease: {
        fuse_req_t req = make_req();
        if (!se->ops.release) {
            fuse_reply_err(req, 0);
            return;
        }
        struct plyfs_fuse_file_info fi{};
        if (pay.size() >= sizeof(FuseReleaseIn)) {
            FuseReleaseIn rin{};
            std::memcpy(&rin, pay.data(), sizeof(rin));
            fi.fh = rin.fh;
            fi.flags = wire_open_flags_to_host(rin.flags);
        }
        se->ops.release(req, ih.nodeid, &fi);
        return;
    }
    case kFuseFsync: {
        fuse_req_t req = make_req();
        if (!se->ops.fsync) {
            fuse_reply_err(req, 0);
            return;
        }
        struct plyfs_fuse_file_info fi{};
        int datasync = 0;
        if (pay.size() >= sizeof(FuseFsyncIn)) {
            FuseFsyncIn fin{};
            std::memcpy(&fin, pay.data(), sizeof(fin));
            fi.fh = fin.fh;
            datasync = (fin.fsync_flags & 1u) ? 1 : 0;
        }
        se->ops.fsync(req, ih.nodeid, datasync, &fi);
        return;
    }
    case kFuseOpendir: {
        fuse_req_t req = make_req();
        struct plyfs_fuse_file_info fi{};
        if (pay.size() >= sizeof(FuseOpenIn)) {
            FuseOpenIn oi{};
            std::memcpy(&oi, pay.data(), sizeof(oi));
            fi.flags = wire_open_flags_to_host(oi.flags);
        }
        if (se->ops.opendir) {
            se->ops.opendir(req, ih.nodeid, &fi);
        } else {
            fuse_reply_open(req, &fi);
        }
        return;
    }
    case kFuseReaddir: {
        fuse_req_t req = make_req();
        if (!se->ops.readdir || pay.size() < sizeof(FuseReadIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseReadIn ri{};
        std::memcpy(&ri, pay.data(), sizeof(ri));
        struct plyfs_fuse_file_info fi{};
        fi.fh = ri.fh;
        se->ops.readdir(req, ih.nodeid, ri.size, static_cast<plyfs_fuse_off_t>(ri.offset), &fi);
        return;
    }
    case kFuseReaddirplus: {
        fuse_req_t req = make_req();
        if (!se->ops.readdirplus || pay.size() < sizeof(FuseReadIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseReadIn ri{};
        std::memcpy(&ri, pay.data(), sizeof(ri));
        struct plyfs_fuse_file_info fi{};
        fi.fh = ri.fh;
        se->ops.readdirplus(req, ih.nodeid, ri.size, static_cast<plyfs_fuse_off_t>(ri.offset), &fi);
        return;
    }
    case kFuseReleasedir: {
        fuse_req_t req = make_req();
        if (!se->ops.releasedir) {
            fuse_reply_err(req, 0);
            return;
        }
        struct plyfs_fuse_file_info fi{};
        if (pay.size() >= sizeof(FuseReleaseIn)) {
            FuseReleaseIn rin{};
            std::memcpy(&rin, pay.data(), sizeof(rin));
            fi.fh = rin.fh;
        }
        se->ops.releasedir(req, ih.nodeid, &fi);
        return;
    }
    case kFuseFsyncdir: {
        fuse_req_t req = make_req();
        if (!se->ops.fsyncdir) {
            fuse_reply_err(req, 0);
            return;
        }
        struct plyfs_fuse_file_info fi{};
        int datasync = 0;
        if (pay.size() >= sizeof(FuseFsyncIn)) {
            FuseFsyncIn fsin{};
            std::memcpy(&fsin, pay.data(), sizeof(fsin));
            fi.fh = fsin.fh;
            datasync = (fsin.fsync_flags & 1u) ? 1 : 0;
        }
        se->ops.fsyncdir(req, ih.nodeid, datasync, &fi);
        return;
    }
    case kFuseStatfs: {
        fuse_req_t req = make_req();
        if (!se->ops.statfs) {
            struct plyfs_fuse_statvfs sv{};
            sv.f_bsize = 4096u;
            sv.f_frsize = 4096u;
            sv.f_blocks = 262144u;
            sv.f_bfree = 131072u;
            sv.f_bavail = 131072u;
            sv.f_files = 65536u;
            sv.f_ffree = 65536u;
            sv.f_namemax = 255u;
            fuse_reply_statfs(req, &sv);
            return;
        }
        se->ops.statfs(req, ih.nodeid);
        return;
    }
    case kFuseAccess: {
        fuse_req_t req = make_req();
        if (!se->ops.access || pay.size() < sizeof(FuseAccessIn)) {
            fuse_reply_err(req, ENOSYS);
            return;
        }
        FuseAccessIn ai{};
        std::memcpy(&ai, pay.data(), sizeof(ai));
        se->ops.access(req, ih.nodeid, static_cast<int>(ai.mask));
        return;
    }
    default:
        fuse_reply_err(make_req(), ENOSYS);
        return;
    }
}

void drain_mt_workers(struct fuse_session *se) {
    if (!se) return;
    std::unique_lock<std::mutex> lk(se->work_mu);
    se->idle_cv.wait(lk, [&]() {
        return se->work_queue.empty() && se->active_workers == 0;
    });
}

void start_mt_workers(struct fuse_session *se, unsigned int requested_threads) {
    if (!se) return;
    std::lock_guard<std::mutex> lk(se->work_mu);
    if (!se->workers.empty() || se->workers_stop) {
        se->mt_enabled.store(!se->workers.empty(), std::memory_order_release);
        return;
    }
    const unsigned int count = (std::max<unsigned int>)(
        2u, (std::min<unsigned int>)(requested_threads ? requested_threads : 4u, 16u));
    se->workers.reserve(count);
    for (unsigned int i = 0; i < count; ++i) {
        se->workers.emplace_back([se]() {
            for (;;) {
                fuse_session::WorkItem item;
                {
                    std::unique_lock<std::mutex> ulk(se->work_mu);
                    se->work_cv.wait(ulk, [&]() {
                        return se->workers_stop || !se->work_queue.empty();
                    });
                    if (se->work_queue.empty()) {
                        if (se->workers_stop) break;
                        continue;
                    }
                    item = std::move(se->work_queue.front());
                    se->work_queue.pop_front();
                    se->active_workers += 1u;
                }
                dispatch_frame(se, item.ih, item.pay);
                {
                    std::lock_guard<std::mutex> glk(se->work_mu);
                    se->active_workers -= 1u;
                    if (se->active_workers == 0 && se->work_queue.empty()) {
                        se->idle_cv.notify_all();
                    }
                }
            }
        });
    }
    se->mt_enabled.store(true, std::memory_order_release);
}

void stop_mt_workers(struct fuse_session *se) {
    if (!se) return;
    std::vector<std::thread> to_join;
    {
        std::lock_guard<std::mutex> lk(se->work_mu);
        se->mt_enabled.store(false, std::memory_order_release);
        se->workers_stop = true;
        to_join.swap(se->workers);
    }
    se->work_cv.notify_all();
    for (auto &t : to_join) {
        if (t.joinable()) t.join();
    }
}

void session_dispatch_loop(struct fuse_session *se) {
    while (!se->stop_server.load(std::memory_order_acquire)) {
        sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
#ifdef _WIN32
        SOCKET c = ::accept(static_cast<SOCKET>(se->listen_fd), reinterpret_cast<sockaddr *>(&peer), &plen);
        if (c == INVALID_SOCKET) break;
        int nodelay = 1;
        ::setsockopt(c, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
        const int64_t cfd = static_cast<int64_t>(c);
#else
        int c = ::accept(static_cast<int>(se->listen_fd), reinterpret_cast<sockaddr *>(&peer), &plen);
        if (c < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int nodelay = 1;
        ::setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        const int64_t cfd = c;
#endif

        // Authenticate local peer via one-time token
        std::string line;
        char ch = 0;
        while (line.size() < 256u && ll_recv_all(cfd, &ch, 1u)) {
            if (ch == '\n') break;
            line.push_back(ch);
        }
        if (line != "PLYFS-FUSE-WIRE-AUTH " + se->auth_token) {
            ll_close_sock(cfd);
            continue;
        }

        {
            std::lock_guard<std::mutex> lk(se->send_mu);
            se->client_fd = cfd;
        }

        while (!se->stop_server.load(std::memory_order_acquire)) {
            FuseInHeader ih{};
            if (!ll_recv_all(cfd, &ih, sizeof(ih))) break;
            if (ih.len < sizeof(ih) || ih.len > 16u * 1024u * 1024u) break;
            const size_t pay_len = static_cast<size_t>(ih.len) - sizeof(ih);
            std::vector<uint8_t> pay(pay_len);
            if (pay_len > 0 && !ll_recv_all(cfd, pay.data(), pay_len)) break;

            const bool is_barrier = (ih.opcode == kFuseInit || ih.opcode == kFuseDestroy);
            if (!is_barrier && se->mt_enabled.load(std::memory_order_acquire)) {
                std::lock_guard<std::mutex> lk(se->work_mu);
                if (!se->workers_stop && !se->workers.empty()) {
                    se->work_queue.push_back(fuse_session::WorkItem{ih, std::move(pay)});
                    se->work_cv.notify_one();
                    continue;
                }
            }
            if (is_barrier) {
                drain_mt_workers(se);
            }
            dispatch_frame(se, ih, pay);
            if (ih.opcode == kFuseDestroy) break;
        }

        drain_mt_workers(se);
        {
            std::lock_guard<std::mutex> lk(se->send_mu);
            if (se->client_fd == cfd) se->client_fd = -1;
        }
        ll_close_sock(cfd);
        break; // single mount session served
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Exported C11 `<fuse3/fuse_opt.h>` Implementation
// ---------------------------------------------------------------------------

extern "C" {

PLYFS_SDK_API int fuse_opt_add_arg(struct fuse_args *args, const char *arg) {
    if (!args || !arg) return -1;
    return fuse_opt_insert_arg(args, args->argc, arg);
}

PLYFS_SDK_API int fuse_opt_insert_arg(struct fuse_args *args, int pos, const char *arg) {
    if (!args || !arg || pos < 0 || pos > args->argc) return -1;
    char **new_argv = static_cast<char **>(std::malloc(sizeof(char *) * static_cast<size_t>(args->argc + 2)));
    if (!new_argv) return -1;

    for (int i = 0; i < pos; ++i) {
        new_argv[i] = args->allocated ? args->argv[i] : dup_cstr(args->argv[i]);
    }
    new_argv[pos] = dup_cstr(arg);
    for (int i = pos; i < args->argc; ++i) {
        new_argv[i + 1] = args->allocated ? args->argv[i] : dup_cstr(args->argv[i]);
    }
    new_argv[args->argc + 1] = nullptr;

    if (args->allocated) std::free(args->argv);
    args->argv = new_argv;
    args->argc += 1;
    args->allocated = 1;
    return 0;
}

PLYFS_SDK_API void fuse_opt_free_args(struct fuse_args *args) {
    if (!args) return;
    if (args->allocated && args->argv) {
        for (int i = 0; i < args->argc; ++i) {
            std::free(args->argv[i]);
        }
        std::free(args->argv);
    }
    args->argc = 0;
    args->argv = nullptr;
    args->allocated = 0;
}

PLYFS_SDK_API int fuse_opt_add_opt(char **opts, const char *opt) {
    if (!opts || !opt) return -1;
    const size_t old_len = *opts ? std::strlen(*opts) : 0u;
    const size_t add_len = std::strlen(opt);
    char *buf = static_cast<char *>(std::malloc(old_len + (old_len ? 1u : 0u) + add_len + 1u));
    if (!buf) return -1;
    size_t p = 0;
    if (old_len > 0) {
        std::memcpy(buf, *opts, old_len);
        p = old_len;
        buf[p++] = ',';
    }
    std::memcpy(buf + p, opt, add_len + 1u);
    std::free(*opts);
    *opts = buf;
    return 0;
}

PLYFS_SDK_API int fuse_opt_add_opt_escaped(char **opts, const char *opt) {
    if (!opts || !opt) return -1;
    std::string esc;
    for (const char *p = opt; *p; ++p) {
        if (*p == ',' || *p == '\\') esc.push_back('\\');
        esc.push_back(*p);
    }
    return fuse_opt_add_opt(opts, esc.c_str());
}

namespace {

bool match_template(const char *templ, const char *arg, const char **val_out, const char **fmt_out) {
    if (!templ || !arg) return false;
    const char *pct = std::strchr(templ, '%');
    if (!pct) {
        const size_t tlen = std::strlen(templ);
        if (tlen > 0 && templ[tlen - 1] == '=') {
            if (std::strncmp(arg, templ, tlen) == 0) {
                if (val_out) *val_out = arg + tlen;
                if (fmt_out) *fmt_out = "%s";
                return true;
            }
            return false;
        }
        if (std::strcmp(arg, templ) == 0) {
            if (val_out) *val_out = nullptr;
            if (fmt_out) *fmt_out = nullptr;
            return true;
        }
        return false;
    }
    const size_t plen = static_cast<size_t>(pct - templ);
    if (std::strncmp(arg, templ, plen) == 0) {
        if (val_out) *val_out = arg + plen;
        if (fmt_out) *fmt_out = pct;
        return true;
    }
    return false;
}

bool apply_opt_value(const struct fuse_opt *o, void *data, const char *val, const char *fmt) {
    if (!data || o->offset == static_cast<unsigned long>(-1)) return true;
    char *dst = static_cast<char *>(data) + o->offset;
    if (!fmt) {
        *reinterpret_cast<int *>(dst) = o->value;
        return true;
    }
    if (std::strcmp(fmt, "%s") == 0) {
        *reinterpret_cast<char **>(dst) = dup_cstr(val ? val : "");
        return true;
    }
    if (std::strcmp(fmt, "%d") == 0 || std::strcmp(fmt, "%i") == 0) {
        *reinterpret_cast<int *>(dst) = static_cast<int>(std::strtol(val ? val : "0", nullptr, 0));
        return true;
    }
    if (std::strcmp(fmt, "%u") == 0) {
        *reinterpret_cast<unsigned int *>(dst) = static_cast<unsigned int>(std::strtoul(val ? val : "0", nullptr, 0));
        return true;
    }
    if (std::strcmp(fmt, "%ld") == 0) {
        *reinterpret_cast<long *>(dst) = std::strtol(val ? val : "0", nullptr, 0);
        return true;
    }
    if (std::strcmp(fmt, "%lu") == 0) {
        *reinterpret_cast<unsigned long *>(dst) = std::strtoul(val ? val : "0", nullptr, 0);
        return true;
    }
    if (std::strcmp(fmt, "%lld") == 0) {
        *reinterpret_cast<long long *>(dst) = std::strtoll(val ? val : "0", nullptr, 0);
        return true;
    }
    if (std::strcmp(fmt, "%llu") == 0) {
        *reinterpret_cast<unsigned long long *>(dst) = std::strtoull(val ? val : "0", nullptr, 0);
        return true;
    }
    if (std::strcmp(fmt, "%lf") == 0 || std::strcmp(fmt, "%g") == 0) {
        *reinterpret_cast<double *>(dst) = std::strtod(val ? val : "0", nullptr);
        return true;
    }
    if (std::strcmp(fmt, "%f") == 0) {
        *reinterpret_cast<float *>(dst) = std::strtof(val ? val : "0", nullptr);
        return true;
    }
    return false;
}

} // namespace

PLYFS_SDK_API int fuse_opt_match(const struct fuse_opt opts[], const char *opt) {
    if (!opts || !opt) return 0;
    for (const struct fuse_opt *o = opts; o->templ != nullptr; ++o) {
        if (match_template(o->templ, opt, nullptr, nullptr)) return 1;
    }
    return 0;
}

PLYFS_SDK_API int fuse_opt_parse(struct fuse_args *args,
                                 void *data,
                                 const struct fuse_opt opts[],
                                 fuse_opt_proc_t proc) {
    if (!args || args->argc <= 0 || !args->argv) return 0;
    struct fuse_args out = FUSE_ARGS_INIT(0, nullptr);
    if (fuse_opt_add_arg(&out, args->argv[0]) != 0) return -1;

    auto process_single = [&](const char *arg, bool is_subopt) -> int {
        if (opts) {
            for (const struct fuse_opt *o = opts; o->templ != nullptr; ++o) {
                const char *val = nullptr;
                const char *fmt = nullptr;
                if (match_template(o->templ, arg, &val, &fmt)) {
                    if (o->offset == static_cast<unsigned long>(-1)) {
                        if (o->value == FUSE_OPT_KEY_DISCARD) return 0;
                        if (o->value == FUSE_OPT_KEY_KEEP) return 1;
                        if (proc) return proc(data, arg, o->value, &out);
                        return 0;
                    }
                    if (!apply_opt_value(o, data, val, fmt)) return -1;
                    return 0;
                }
            }
        }
        if (proc) {
            const int key = (is_subopt || arg[0] == '-') ? FUSE_OPT_KEY_OPT : FUSE_OPT_KEY_NONOPT;
            return proc(data, arg, key, &out);
        }
        return 1;
    };

    bool nonopt_only = false;
    for (int i = 1; i < args->argc; ++i) {
        const char *arg = args->argv[i];
        if (!arg) continue;
        if (!nonopt_only && std::strcmp(arg, "--") == 0) {
            nonopt_only = true;
            fuse_opt_add_arg(&out, arg);
            continue;
        }
        if (!nonopt_only && (std::strcmp(arg, "-o") == 0 || (std::strncmp(arg, "-o", 2) == 0 && arg[2] != '\0'))) {
            const char *olist = (std::strcmp(arg, "-o") == 0 && i + 1 < args->argc) ? args->argv[++i] : (arg + 2);
            std::string kept;
            std::string s(olist);
            size_t pos = 0;
            while (pos <= s.size()) {
                const size_t comma = s.find(',', pos);
                const std::string item = (comma == std::string::npos) ? s.substr(pos) : s.substr(pos, comma - pos);
                if (!item.empty()) {
                    const int r = process_single(item.c_str(), true);
                    if (r < 0) {
                        fuse_opt_free_args(&out);
                        return -1;
                    }
                    if (r > 0) {
                        if (!kept.empty()) kept.push_back(',');
                        kept += item;
                    }
                }
                if (comma == std::string::npos) break;
                pos = comma + 1u;
            }
            if (!kept.empty()) {
                fuse_opt_add_arg(&out, "-o");
                fuse_opt_add_arg(&out, kept.c_str());
            }
            continue;
        }

        const int r = process_single(arg, false);
        if (r < 0) {
            fuse_opt_free_args(&out);
            return -1;
        }
        if (r > 0) {
            fuse_opt_add_arg(&out, arg);
        }
    }

    fuse_opt_free_args(args);
    *args = out;
    return 0;
}

// ---------------------------------------------------------------------------
// Exported C11 `<fuse3/fuse_lowlevel.h>` Implementation
// ---------------------------------------------------------------------------

PLYFS_SDK_API int fuse_reply_err(fuse_req_t req, int err) {
    return send_wire_reply(req, host_errno_to_linux_wire(err), nullptr, 0u);
}

PLYFS_SDK_API void fuse_reply_none(fuse_req_t req) {
    delete req;
}

PLYFS_SDK_API int fuse_reply_entry(fuse_req_t req, const struct fuse_entry_param *e) {
    if (!e) return fuse_reply_err(req, EINVAL);
    const FuseEntryOut eo = entry_param_to_wire(e);
    return send_wire_reply(req, 0, &eo, sizeof(eo));
}

PLYFS_SDK_API int fuse_reply_create(fuse_req_t req, const struct fuse_entry_param *e,
                                    const struct plyfs_fuse_file_info *fi) {
    if (!e || !fi) return fuse_reply_err(req, EINVAL);
    std::vector<uint8_t> body(sizeof(FuseEntryOut) + sizeof(FuseOpenOut));
    const FuseEntryOut eo = entry_param_to_wire(e);
    FuseOpenOut oo{};
    oo.fh = fi->fh;
    if (fi->direct_io) oo.open_flags |= (1u << 0);
    if (fi->keep_cache) oo.open_flags |= (1u << 1);
    std::memcpy(body.data(), &eo, sizeof(eo));
    std::memcpy(body.data() + sizeof(eo), &oo, sizeof(oo));
    return send_wire_reply(req, 0, body.data(), body.size());
}

PLYFS_SDK_API int fuse_reply_attr(fuse_req_t req, const struct plyfs_fuse_stat *attr,
                                  double attr_timeout) {
    if (!attr) return fuse_reply_err(req, EINVAL);
    FuseAttrOut ao{};
    split_timeout(attr_timeout, &ao.attr_valid, &ao.attr_valid_nsec);
    ao.attr = plyfs_stat_to_wire_attr(attr);
    return send_wire_reply(req, 0, &ao, sizeof(ao));
}

PLYFS_SDK_API int fuse_reply_readlink(fuse_req_t req, const char *link) {
    if (!link) return fuse_reply_err(req, EINVAL);
    return send_wire_reply(req, 0, link, std::strlen(link));
}

PLYFS_SDK_API int fuse_reply_open(fuse_req_t req, const struct plyfs_fuse_file_info *fi) {
    FuseOpenOut oo{};
    if (fi) {
        oo.fh = fi->fh;
        if (fi->direct_io) oo.open_flags |= (1u << 0);
        if (fi->keep_cache) oo.open_flags |= (1u << 1);
    }
    return send_wire_reply(req, 0, &oo, sizeof(oo));
}

PLYFS_SDK_API int fuse_reply_write(fuse_req_t req, size_t count) {
    FuseWriteOut wo{};
    wo.size = static_cast<uint32_t>(count);
    return send_wire_reply(req, 0, &wo, sizeof(wo));
}

PLYFS_SDK_API int fuse_reply_buf(fuse_req_t req, const char *buf, size_t size) {
    return send_wire_reply(req, 0, buf, size);
}

#ifndef _WIN32
PLYFS_SDK_API int64_t plyfs_fuse_buf_copy(struct fuse_bufvec *dst,
                                          struct fuse_bufvec *src,
                                          int flags) {
    (void)flags;
    if (!dst || !src || dst->count == 0 || src->count == 0) return 0;
    size_t copied = 0;
    size_t di = dst->idx, doff = dst->off;
    size_t si = src->idx, soff = src->off;
    std::vector<char> tmp;

    auto read_fd = [](int fd, void *buf, size_t n, bool seek, off_t pos) -> ssize_t {
        for (;;) {
            const ssize_t r = seek ? ::pread(fd, buf, n, pos) : ::read(fd, buf, n);
            if (r < 0 && errno == EINTR) continue;
            return r;
        }
    };
    auto write_fd = [](int fd, const void *buf, size_t n, bool seek, off_t pos) -> ssize_t {
        for (;;) {
            const ssize_t w = seek ? ::pwrite(fd, buf, n, pos) : ::write(fd, buf, n);
            if (w < 0 && errno == EINTR) continue;
            return w;
        }
    };

    while (di < dst->count && si < src->count) {
        const struct fuse_buf &db = dst->buf[di];
        const struct fuse_buf &sb = src->buf[si];
        const size_t drem = (doff < db.size) ? (db.size - doff) : 0;
        const size_t srem = (soff < sb.size) ? (sb.size - soff) : 0;
        const size_t n = (std::min)(drem, srem);
        if (n > 0) {
            const bool d_fd = (db.flags & FUSE_BUF_IS_FD) != 0;
            const bool s_fd = (sb.flags & FUSE_BUF_IS_FD) != 0;
            if (!d_fd && !s_fd) {
                if (!db.mem || !sb.mem) return -EINVAL;
                std::memcpy(static_cast<char *>(db.mem) + doff,
                            static_cast<const char *>(sb.mem) + soff, n);
                copied += n; doff += n; soff += n;
            } else if (!d_fd && s_fd) {
                if (!db.mem) return -EINVAL;
                const ssize_t got = read_fd(sb.fd, static_cast<char *>(db.mem) + doff, n,
                                            (sb.flags & FUSE_BUF_FD_SEEK) != 0,
                                            static_cast<off_t>(sb.pos + static_cast<int64_t>(soff)));
                if (got < 0) return -errno;
                if (got == 0) break;
                copied += static_cast<size_t>(got);
                doff += static_cast<size_t>(got);
                soff += static_cast<size_t>(got);
            } else if (d_fd && !s_fd) {
                if (!sb.mem) return -EINVAL;
                const ssize_t put = write_fd(db.fd, static_cast<const char *>(sb.mem) + soff, n,
                                             (db.flags & FUSE_BUF_FD_SEEK) != 0,
                                             static_cast<off_t>(db.pos + static_cast<int64_t>(doff)));
                if (put < 0) return -errno;
                copied += static_cast<size_t>(put);
                doff += static_cast<size_t>(put);
                soff += static_cast<size_t>(put);
            } else {
                const size_t chunk = (std::min<size_t>)(n, 65536u);
                if (tmp.size() < chunk) tmp.resize(chunk);
                const ssize_t got = read_fd(sb.fd, tmp.data(), chunk,
                                            (sb.flags & FUSE_BUF_FD_SEEK) != 0,
                                            static_cast<off_t>(sb.pos + static_cast<int64_t>(soff)));
                if (got < 0) return -errno;
                if (got == 0) break;
                const ssize_t put = write_fd(db.fd, tmp.data(), static_cast<size_t>(got),
                                             (db.flags & FUSE_BUF_FD_SEEK) != 0,
                                             static_cast<off_t>(db.pos + static_cast<int64_t>(doff)));
                if (put < 0) return -errno;
                copied += static_cast<size_t>(put);
                doff += static_cast<size_t>(put);
                soff += static_cast<size_t>(put);
            }
        }
        if (doff >= db.size) { ++di; doff = 0; }
        if (soff >= sb.size) { ++si; soff = 0; }
    }
    dst->idx = di; dst->off = doff;
    src->idx = si; src->off = soff;
    return static_cast<int64_t>(copied);
}
#endif

PLYFS_SDK_API int fuse_reply_iov(fuse_req_t req, const struct iovec *iov, int count) {
    if (count < 0 || (count > 0 && !iov)) return fuse_reply_err(req, EINVAL);
    size_t total = 0;
    for (int i = 0; i < count; ++i) {
        total += iov[i].iov_len;
    }
    std::vector<uint8_t> flat(total);
    size_t off = 0;
    for (int i = 0; i < count; ++i) {
        if (iov[i].iov_len > 0 && iov[i].iov_base) {
            std::memcpy(flat.data() + off, iov[i].iov_base, iov[i].iov_len);
            off += iov[i].iov_len;
        }
    }
    return send_wire_reply(req, 0, flat.data(), flat.size());
}

PLYFS_SDK_API int fuse_reply_data(fuse_req_t req, struct fuse_bufvec *bufv,
                                  enum fuse_buf_copy_flags flags) {
    if (!bufv) return fuse_reply_err(req, EINVAL);
    const size_t total = fuse_buf_size(bufv);
    std::vector<uint8_t> flat(total);
    struct fuse_bufvec dst = FUSE_BUFVEC_INIT(total);
    dst.buf[0].mem = flat.empty() ? nullptr : flat.data();
    const int64_t copied = plyfs_fuse_buf_copy(&dst, bufv, static_cast<int>(flags));
    if (copied < 0) {
        return fuse_reply_err(req, static_cast<int>(-copied));
    }
    return send_wire_reply(req, 0, flat.data(), static_cast<size_t>(copied));
}

PLYFS_SDK_API int fuse_lowlevel_notify_inval_inode(struct fuse_session *se,
                                                   fuse_ino_t ino,
                                                   plyfs_fuse_off_t off,
                                                   plyfs_fuse_off_t len) {
    FuseNotifyInvalInodeOut out{};
    out.ino = ino;
    out.off = off;
    out.len = len;
    return send_wire_notify(se, kFuseNotifyInvalInode, &out, sizeof(out));
}

PLYFS_SDK_API int fuse_lowlevel_notify_inval_entry(struct fuse_session *se,
                                                   fuse_ino_t parent,
                                                   const char *name,
                                                   size_t namelen) {
    if (!name || namelen == 0) return -EINVAL;
    FuseNotifyInvalEntryOut hdr{};
    hdr.parent = parent;
    hdr.namelen = static_cast<uint32_t>(namelen);
    std::vector<uint8_t> body(sizeof(hdr) + namelen + 1u, 0u);
    std::memcpy(body.data(), &hdr, sizeof(hdr));
    std::memcpy(body.data() + sizeof(hdr), name, namelen);
    return send_wire_notify(se, kFuseNotifyInvalEntry, body.data(), body.size());
}

PLYFS_SDK_API int fuse_lowlevel_notify_delete(struct fuse_session *se,
                                              fuse_ino_t parent,
                                              fuse_ino_t child,
                                              const char *name,
                                              size_t namelen) {
    if (!name || namelen == 0) return -EINVAL;
    FuseNotifyDeleteOut hdr{};
    hdr.parent = parent;
    hdr.child = child;
    hdr.namelen = static_cast<uint32_t>(namelen);
    std::vector<uint8_t> body(sizeof(hdr) + namelen + 1u, 0u);
    std::memcpy(body.data(), &hdr, sizeof(hdr));
    std::memcpy(body.data() + sizeof(hdr), name, namelen);
    return send_wire_notify(se, kFuseNotifyDelete, body.data(), body.size());
}

PLYFS_SDK_API int fuse_reply_statfs(fuse_req_t req, const struct plyfs_fuse_statvfs *stbuf) {
    FuseStatfsOut so{};
    if (stbuf) {
        so.st.blocks = stbuf->f_blocks;
        so.st.bfree = stbuf->f_bfree;
        so.st.bavail = stbuf->f_bavail;
        so.st.files = stbuf->f_files;
        so.st.ffree = stbuf->f_ffree;
        so.st.bsize = static_cast<uint32_t>(stbuf->f_bsize ? stbuf->f_bsize : 4096u);
        so.st.namelen = static_cast<uint32_t>(stbuf->f_namemax ? stbuf->f_namemax : 255u);
        so.st.frsize = static_cast<uint32_t>(stbuf->f_frsize ? stbuf->f_frsize : so.st.bsize);
    }
    return send_wire_reply(req, 0, &so, sizeof(so));
}

PLYFS_SDK_API int fuse_reply_xattr(fuse_req_t req, size_t count) {
    struct {
        uint32_t size;
        uint32_t padding;
    } out{static_cast<uint32_t>(count), 0u};
    return send_wire_reply(req, 0, &out, sizeof(out));
}

PLYFS_SDK_API size_t fuse_add_direntry(fuse_req_t req, char *buf, size_t bufsize,
                                       const char *name,
                                       const struct plyfs_fuse_stat *stbuf,
                                       plyfs_fuse_off_t off) {
    (void)req;
    if (!name) return 0;
    const size_t namelen = std::strlen(name);
    const size_t entlen = sizeof(FuseDirent) + namelen;
    const size_t aligned = fuse_dirent_align(entlen);
    if (!buf || aligned > bufsize) return aligned;

    FuseDirent d{};
    d.ino = stbuf ? stbuf->st_ino : 0ULL;
    d.off = static_cast<uint64_t>(off);
    d.namelen = static_cast<uint32_t>(namelen);
    d.type = stbuf ? ((stbuf->st_mode & 0170000u) >> 12u) : 0u;
    std::memcpy(buf, &d, sizeof(d));
    std::memcpy(buf + sizeof(d), name, namelen);
    if (aligned > entlen) {
        std::memset(buf + entlen, 0, aligned - entlen);
    }
    return aligned;
}

PLYFS_SDK_API size_t fuse_add_direntry_plus(fuse_req_t req, char *buf, size_t bufsize,
                                            const char *name,
                                            const struct fuse_entry_param *e,
                                            plyfs_fuse_off_t off) {
    (void)req;
    if (!name || !e) return 0;
    const size_t namelen = std::strlen(name);
    const size_t entlen = sizeof(FuseDirentplus) + namelen;
    const size_t aligned = fuse_dirent_align(entlen);
    if (!buf || aligned > bufsize) return aligned;

    FuseDirentplus dp{};
    dp.entry_out = entry_param_to_wire(e);
    dp.dirent.ino = e->attr.st_ino ? e->attr.st_ino : e->ino;
    dp.dirent.off = static_cast<uint64_t>(off);
    dp.dirent.namelen = static_cast<uint32_t>(namelen);
    dp.dirent.type = (e->attr.st_mode & 0170000u) >> 12u;
    std::memcpy(buf, &dp, sizeof(dp));
    std::memcpy(buf + sizeof(dp), name, namelen);
    if (aligned > entlen) {
        std::memset(buf + entlen, 0, aligned - entlen);
    }
    return aligned;
}

PLYFS_SDK_API void *fuse_req_userdata(fuse_req_t req) {
    return (req && req->se) ? req->se->userdata : nullptr;
}

PLYFS_SDK_API const struct fuse_ctx *fuse_req_ctx(fuse_req_t req) {
    return req ? &req->ctx : nullptr;
}

PLYFS_SDK_API void fuse_cmdline_help(void) {
    std::fputs(
        "    -h   --help            print help\n"
        "    -V   --version         print version\n"
        "    -d   -o debug          enable debug output (implies -f)\n"
        "    -f                     foreground operation\n"
        "    -s                     disable multi-threaded operation\n"
        "    -o frontend=NAME       PlyFS frontend (auto|winfsp|dokan|projfs|fuse3|nfs3)\n"
        "    -o cow=DIR             optional PlyFS COW upper directory\n"
        "    -o ready_file=PATH     write readiness marker file once mounted\n",
        stdout);
}

PLYFS_SDK_API void fuse_lowlevel_help(void) {
    std::fputs(
        "    -o ro / rw             mount read-only or read-write\n"
        "    -o allow_other         allow access by other users (Linux FUSE3)\n",
        stdout);
}

PLYFS_SDK_API void fuse_lowlevel_version(void) {
    std::fprintf(stdout, "PlyFS FUSE3 Low-Level Wire Bridge %s (Linux FUSE %u.%u)\n",
                 plyfs_sdk_version(), kFuseKernelVersion, kFuseKernelMinorVersion);
}

PLYFS_SDK_API const char *fuse_pkgversion(void) {
    return plyfs_sdk_version();
}

PLYFS_SDK_API int plyfs_ll_fuse_version(void) {
    return 316;
}

static std::atomic<uintptr_t> g_fuse_log_func{0u};

PLYFS_SDK_API void plyfs_ll_fuse_set_log_func(fuse_log_func_t func) {
    g_fuse_log_func.store(reinterpret_cast<uintptr_t>(func), std::memory_order_release);
}

PLYFS_SDK_API void plyfs_ll_fuse_log(enum fuse_log_level level, const char *fmt, ...) {
    if (!fmt) return;
    va_list ap;
    va_start(ap, fmt);
    const uintptr_t raw = g_fuse_log_func.load(std::memory_order_acquire);
    if (raw != 0u) {
        auto fn = reinterpret_cast<fuse_log_func_t>(raw);
        fn(level, fmt, ap);
    } else if (level <= FUSE_LOG_WARNING) {
        std::vfprintf(stderr, fmt, ap);
    }
    va_end(ap);
}

PLYFS_SDK_API int plyfs_ll_fuse_reply_lseek(fuse_req_t req, plyfs_fuse_off_t off) {
    struct { uint64_t offset; } lo{};
    lo.offset = static_cast<uint64_t>(off);
    return send_wire_reply(req, 0, &lo, sizeof(lo));
}

PLYFS_SDK_API struct fuse_loop_config *plyfs_ll_fuse_loop_cfg_create(void) {
    auto *cfg = static_cast<struct fuse_loop_config *>(std::calloc(1u, sizeof(struct fuse_loop_config)));
    if (cfg) {
        cfg->max_idle_threads = 10u;
        cfg->max_threads = 10u;
    }
    return cfg;
}

PLYFS_SDK_API void plyfs_ll_fuse_loop_cfg_destroy(struct fuse_loop_config *config) {
    std::free(config);
}

PLYFS_SDK_API void plyfs_ll_fuse_loop_cfg_set_idle_threads(struct fuse_loop_config *config,
                                                           unsigned int value) {
    if (config) config->max_idle_threads = value;
}

PLYFS_SDK_API void plyfs_ll_fuse_loop_cfg_set_max_threads(struct fuse_loop_config *config,
                                                          unsigned int value) {
    if (config) config->max_threads = value;
}

PLYFS_SDK_API void plyfs_ll_fuse_loop_cfg_set_clone_fd(struct fuse_loop_config *config,
                                                       unsigned int value) {
    if (config) config->clone_fd = static_cast<int>(value);
}

PLYFS_SDK_API int fuse_parse_cmdline(struct fuse_args *args,
                                     struct fuse_cmdline_opts *opts) {
    if (!args || !opts) return -1;
    std::memset(opts, 0, sizeof(*opts));
    struct fuse_args kept = FUSE_ARGS_INIT(0, nullptr);
    if (args->argc > 0 && args->argv && args->argv[0]) {
        fuse_opt_add_arg(&kept, args->argv[0]);
    }
    for (int i = 1; i < args->argc; ++i) {
        const char *a = args->argv[i];
        if (!a) continue;
        if (std::strcmp(a, "-h") == 0 || std::strcmp(a, "--help") == 0) {
            opts->show_help = 1;
        } else if (std::strcmp(a, "-V") == 0 || std::strcmp(a, "--version") == 0) {
            opts->show_version = 1;
        } else if (std::strcmp(a, "-f") == 0) {
            opts->foreground = 1;
        } else if (std::strcmp(a, "-s") == 0) {
            opts->singlethread = 1;
        } else if (std::strcmp(a, "-d") == 0) {
            opts->debug = 1;
            opts->foreground = 1;
        } else if (std::strcmp(a, "-o") == 0 && i + 1 < args->argc) {
            fuse_opt_add_arg(&kept, "-o");
            fuse_opt_add_arg(&kept, args->argv[++i]);
        } else if (std::strncmp(a, "-o", 2) == 0 && a[2] != '\0') {
            fuse_opt_add_arg(&kept, a);
        } else if (a[0] == '-') {
            fuse_opt_add_arg(&kept, a);
        } else if (!opts->mountpoint) {
            opts->mountpoint = dup_cstr(a);
        } else {
            fuse_opt_add_arg(&kept, a);
        }
    }
    fuse_opt_free_args(args);
    *args = kept;
    return 0;
}

PLYFS_SDK_API struct fuse_session *fuse_session_new(struct fuse_args *args,
                                                    const struct fuse_lowlevel_ops *op,
                                                    size_t op_size,
                                                    void *userdata) {
    if (!op || op_size == 0) return nullptr;
    auto *se = new fuse_session();
    const size_t copy_n = (std::min)(op_size, sizeof(se->ops));
    std::memcpy(&se->ops, op, copy_n);
    se->userdata = userdata;

    if (args && args->argv) {
        for (int i = 1; i < args->argc; ++i) {
            const char *a = args->argv[i];
            if (!a) continue;
            if (std::strcmp(a, "-s") == 0) {
                se->single_thread = true;
            } else if (std::strcmp(a, "-d") == 0) {
                se->debug_mode = true;
            } else if (std::strcmp(a, "-o") == 0 && i + 1 < args->argc) {
                parse_session_o_list(se, args->argv[++i]);
            } else if (std::strncmp(a, "-o", 2) == 0 && a[2] != '\0') {
                parse_session_o_list(se, a + 2);
            }
        }
    }
    return se;
}

PLYFS_SDK_API int fuse_session_mount(struct fuse_session *se, const char *mountpoint) {
    if (!se || !mountpoint || mountpoint[0] == '\0') return -1;
#ifdef _WIN32
    ensure_ll_winsock();
    SOCKET ls = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return -1;
#else
    int ls = ::socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) return -1;
#endif
    int one = 1;
    ::setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&one), sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(ls, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 || ::listen(ls, 4) != 0) {
        ll_close_sock(static_cast<int64_t>(ls));
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(ls, reinterpret_cast<sockaddr *>(&addr), &alen) != 0) {
        ll_close_sock(static_cast<int64_t>(ls));
        return -1;
    }
    se->listen_fd = static_cast<int64_t>(ls);
    se->port = ntohs(addr.sin_port);
    se->auth_token = generate_random_token();
    se->stop_server.store(false, std::memory_order_release);
    se->exited.store(false, std::memory_order_release);

    // Start frame dispatch thread BEFORE mounting so FUSE_INIT & initial root getattr succeed immediately.
    se->dispatch_thread = std::thread(session_dispatch_loop, se);

    const bool has_write_ops =
        se->ops.write != nullptr || se->ops.write_buf != nullptr ||
        se->ops.create != nullptr ||
        se->ops.mknod != nullptr || se->ops.mkdir != nullptr ||
        se->ops.unlink != nullptr || se->ops.rmdir != nullptr ||
        se->ops.rename != nullptr || se->ops.setattr != nullptr ||
        se->ops.symlink != nullptr || se->ops.link != nullptr;
    const bool read_only = se->explicit_ro ? true : (se->explicit_rw ? false : !has_write_ops);

    const std::string uri = "fusewire://127.0.0.1:" + std::to_string(se->port) +
                            "?token=" + se->auth_token;

    plyfs_mount_opts_t mopts{};
    plyfs_mount_opts_init(&mopts);
    mopts.frontend = se->frontend.c_str();
    mopts.cow_dir_utf8 = se->cow_dir.empty() ? nullptr : se->cow_dir.c_str();
    mopts.read_only = read_only ? 1u : 0u;
    mopts.allow_other = se->allow_other ? 1u : 0u;
    mopts.single_thread = se->single_thread ? 1u : 0u;

    const plyfs_error_t rc = plyfs_mount_source(uri.c_str(), mountpoint, &mopts, &se->mount_handle);
    if (rc != PLYFS_OK || !se->mount_handle) {
        std::fprintf(stderr, "fuse_session_mount failed: %s\n", plyfs_sdk_last_error());
        se->stop_server.store(true, std::memory_order_release);
        ll_close_sock(se->listen_fd);
        se->listen_fd = -1;
        if (se->dispatch_thread.joinable()) se->dispatch_thread.join();
        return -1;
    }

    if (!se->ready_file.empty()) {
        if (FILE *rf = std::fopen(se->ready_file.c_str(), "wb")) {
            std::fprintf(rf, "ready frontend=%s target=%s\n",
                         plyfs_mount_frontend_name(se->mount_handle),
                         plyfs_mount_target(se->mount_handle));
            std::fclose(rf);
        }
    }
    return 0;
}

PLYFS_SDK_API int fuse_session_loop(struct fuse_session *se) {
    if (!se) return -1;
    while (!se->exited.load(std::memory_order_acquire)) {
        if (se->mount_handle && !plyfs_mount_is_running(se->mount_handle)) {
            break;
        }
        std::unique_lock<std::mutex> lk(se->exit_mu);
        se->exit_cv.wait_for(lk, std::chrono::milliseconds(40), [&]() {
            return se->exited.load(std::memory_order_acquire);
        });
    }
    return 0;
}

PLYFS_SDK_API int fuse_session_loop_mt(struct fuse_session *se, struct fuse_loop_config *config) {
    if (!se) return -1;
    if (!se->single_thread) {
        unsigned int nthreads = 4u;
        if (config) {
            if (config->max_threads > 0u) nthreads = config->max_threads;
            else if (config->max_idle_threads > 0u) nthreads = config->max_idle_threads;
        }
        start_mt_workers(se, nthreads);
    }
    return fuse_session_loop(se);
}

PLYFS_SDK_API void fuse_session_exit(struct fuse_session *se) {
    if (!se) return;
    se->exited.store(true, std::memory_order_release);
    se->exit_cv.notify_all();
    if (se->hl_exit_cb) {
        se->hl_exit_cb(se->hl_exit_ctx);
    }
}

PLYFS_SDK_API struct fuse_session *plyfs_ll_fuse_session_create_hl_proxy(void (*on_exit)(void *),
                                                                         void *ctx) {
    auto *se = new fuse_session();
    se->hl_exit_cb = on_exit;
    se->hl_exit_ctx = ctx;
    return se;
}

PLYFS_SDK_API void plyfs_ll_fuse_session_destroy_hl_proxy(struct fuse_session *se) {
    if (!se) return;
    se->hl_exit_cb = nullptr;
    se->hl_exit_ctx = nullptr;
    delete se;
}

PLYFS_SDK_API int fuse_session_exited(struct fuse_session *se) {
    return (se && se->exited.load(std::memory_order_acquire)) ? 1 : 0;
}

PLYFS_SDK_API void fuse_session_unmount(struct fuse_session *se) {
    if (!se) return;
    // Unmount first while dispatch_thread is still alive so FUSE_FORGET + FUSE_DESTROY are delivered!
    if (se->mount_handle) {
        plyfs_unmount(se->mount_handle);
        se->mount_handle = nullptr;
    }
    se->stop_server.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(se->send_mu);
        if (se->client_fd >= 0) {
            ll_close_sock(se->client_fd);
            se->client_fd = -1;
        }
    }
    if (se->listen_fd >= 0) {
        ll_close_sock(se->listen_fd);
        se->listen_fd = -1;
    }
    if (se->dispatch_thread.joinable()) {
        se->dispatch_thread.join();
    }
    stop_mt_workers(se);
}

PLYFS_SDK_API void fuse_session_destroy(struct fuse_session *se) {
    if (!se) return;
    fuse_session_unmount(se);
    if (se->ops.destroy && se->init_called && !se->destroy_called) {
        se->destroy_called = true;
        se->ops.destroy(se->userdata);
    }
    delete se;
}

PLYFS_SDK_API int fuse_set_signal_handlers(struct fuse_session *se) {
    g_signal_session.store(se, std::memory_order_release);
#ifdef _WIN32
    ::SetConsoleCtrlHandler(ll_ctrl_handler, TRUE);
#else
    struct sigaction sa{};
    sa.sa_handler = ll_sig_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, &g_prev_sigint);
    sigaction(SIGTERM, &sa, &g_prev_sigterm);
    g_sig_installed = true;
#endif
    return 0;
}

PLYFS_SDK_API void fuse_remove_signal_handlers(struct fuse_session *se) {
    struct fuse_session *expected = se;
    g_signal_session.compare_exchange_strong(expected, nullptr, std::memory_order_acq_rel);
#ifdef _WIN32
    ::SetConsoleCtrlHandler(ll_ctrl_handler, FALSE);
#else
    if (g_sig_installed) {
        sigaction(SIGINT, &g_prev_sigint, nullptr);
        sigaction(SIGTERM, &g_prev_sigterm, nullptr);
        g_sig_installed = false;
    }
#endif
}

PLYFS_SDK_API int fuse_daemonize(int foreground) {
    (void)foreground;
    return 0;
}

} // extern "C"

#ifdef _WIN32
/* On Windows there is no system libfuse3.so to interpose on; export direct
 * standard libfuse3 symbol names from plyfs-sdk.dll so Autotools AC_CHECK_LIB,
 * Meson cc.has_function(), and CMake check_symbol_exists() probes pass with
 * zero build-script changes. */
#undef fuse_get_context
#undef fuse_parse_cmdline
#undef fuse_cmdline_help
#undef fuse_version
#undef fuse_pkgversion
#undef fuse_lowlevel_help
#undef fuse_lowlevel_version
#undef fuse_session_new
#undef fuse_session_mount
#undef fuse_session_loop
#undef fuse_session_loop_mt
#undef fuse_session_exit
#undef fuse_session_exited
#undef fuse_session_unmount
#undef fuse_session_destroy
#undef fuse_set_signal_handlers
#undef fuse_remove_signal_handlers
#undef fuse_daemonize
#undef fuse_loop_cfg_create
#undef fuse_loop_cfg_destroy
#undef fuse_loop_cfg_set_idle_threads
#undef fuse_loop_cfg_set_max_threads
#undef fuse_loop_cfg_set_clone_fd
#undef fuse_reply_err
#undef fuse_reply_none
#undef fuse_reply_entry
#undef fuse_reply_create
#undef fuse_reply_attr
#undef fuse_reply_readlink
#undef fuse_reply_open
#undef fuse_reply_write
#undef fuse_reply_buf
#undef fuse_reply_iov
#undef fuse_reply_data
#undef fuse_reply_statfs
#undef fuse_reply_xattr
#undef fuse_reply_lseek
#undef fuse_add_direntry
#undef fuse_add_direntry_plus
#undef fuse_lowlevel_notify_inval_inode
#undef fuse_lowlevel_notify_inval_entry
#undef fuse_lowlevel_notify_delete
#undef fuse_req_userdata
#undef fuse_req_ctx
#undef fuse_log
#undef fuse_set_log_func

extern "C" {

PLYFS_SDK_API struct plyfs_fuse_context *fuse_get_context(void) {
    return plyfs_fuse_get_context();
}
PLYFS_SDK_API int fuse_parse_cmdline(struct fuse_args *args, struct fuse_cmdline_opts *opts) {
    return plyfs_ll_fuse_parse_cmdline(args, opts);
}
PLYFS_SDK_API void fuse_cmdline_help(void) { plyfs_ll_fuse_cmdline_help(); }
PLYFS_SDK_API int fuse_version(void) { return plyfs_ll_fuse_version(); }
PLYFS_SDK_API const char *fuse_pkgversion(void) { return plyfs_ll_fuse_pkgversion(); }
PLYFS_SDK_API void fuse_lowlevel_help(void) { plyfs_ll_fuse_lowlevel_help(); }
PLYFS_SDK_API void fuse_lowlevel_version(void) { plyfs_ll_fuse_lowlevel_version(); }
PLYFS_SDK_API struct fuse_session *fuse_session_new(struct fuse_args *args,
                                                    const struct fuse_lowlevel_ops *op,
                                                    size_t op_size,
                                                    void *userdata) {
    return plyfs_ll_fuse_session_new(args, op, op_size, userdata);
}
PLYFS_SDK_API int fuse_session_mount(struct fuse_session *se, const char *mp) {
    return plyfs_ll_fuse_session_mount(se, mp);
}
PLYFS_SDK_API int fuse_session_loop(struct fuse_session *se) {
    return plyfs_ll_fuse_session_loop(se);
}
PLYFS_SDK_API int fuse_session_loop_mt(struct fuse_session *se, struct fuse_loop_config *cfg) {
    return plyfs_ll_fuse_session_loop_mt(se, cfg);
}
PLYFS_SDK_API void fuse_session_exit(struct fuse_session *se) { plyfs_ll_fuse_session_exit(se); }
PLYFS_SDK_API int fuse_session_exited(struct fuse_session *se) { return plyfs_ll_fuse_session_exited(se); }
PLYFS_SDK_API void fuse_session_unmount(struct fuse_session *se) { plyfs_ll_fuse_session_unmount(se); }
PLYFS_SDK_API void fuse_session_destroy(struct fuse_session *se) { plyfs_ll_fuse_session_destroy(se); }
PLYFS_SDK_API int fuse_set_signal_handlers(struct fuse_session *se) { return plyfs_ll_fuse_set_signal_handlers(se); }
PLYFS_SDK_API void fuse_remove_signal_handlers(struct fuse_session *se) { plyfs_ll_fuse_remove_signal_handlers(se); }
PLYFS_SDK_API int fuse_daemonize(int fg) { return plyfs_ll_fuse_daemonize(fg); }
PLYFS_SDK_API struct fuse_loop_config *fuse_loop_cfg_create(void) { return plyfs_ll_fuse_loop_cfg_create(); }
PLYFS_SDK_API void fuse_loop_cfg_destroy(struct fuse_loop_config *c) { plyfs_ll_fuse_loop_cfg_destroy(c); }
PLYFS_SDK_API void fuse_loop_cfg_set_idle_threads(struct fuse_loop_config *c, unsigned int v) {
    plyfs_ll_fuse_loop_cfg_set_idle_threads(c, v);
}
PLYFS_SDK_API void fuse_loop_cfg_set_max_threads(struct fuse_loop_config *c, unsigned int v) {
    plyfs_ll_fuse_loop_cfg_set_max_threads(c, v);
}
PLYFS_SDK_API void fuse_loop_cfg_set_clone_fd(struct fuse_loop_config *c, unsigned int v) {
    plyfs_ll_fuse_loop_cfg_set_clone_fd(c, v);
}
PLYFS_SDK_API int fuse_reply_err(fuse_req_t r, int e) { return plyfs_ll_fuse_reply_err(r, e); }
PLYFS_SDK_API void fuse_reply_none(fuse_req_t r) { plyfs_ll_fuse_reply_none(r); }
PLYFS_SDK_API int fuse_reply_entry(fuse_req_t r, const struct fuse_entry_param *e) { return plyfs_ll_fuse_reply_entry(r, e); }
PLYFS_SDK_API int fuse_reply_create(fuse_req_t r, const struct fuse_entry_param *e, const struct plyfs_fuse_file_info *fi) {
    return plyfs_ll_fuse_reply_create(r, e, fi);
}
PLYFS_SDK_API int fuse_reply_attr(fuse_req_t r, const struct plyfs_fuse_stat *a, double t) {
    return plyfs_ll_fuse_reply_attr(r, a, t);
}
PLYFS_SDK_API int fuse_reply_readlink(fuse_req_t r, const char *l) { return plyfs_ll_fuse_reply_readlink(r, l); }
PLYFS_SDK_API int fuse_reply_open(fuse_req_t r, const struct plyfs_fuse_file_info *fi) { return plyfs_ll_fuse_reply_open(r, fi); }
PLYFS_SDK_API int fuse_reply_write(fuse_req_t r, size_t c) { return plyfs_ll_fuse_reply_write(r, c); }
PLYFS_SDK_API int fuse_reply_buf(fuse_req_t r, const char *b, size_t s) { return plyfs_ll_fuse_reply_buf(r, b, s); }
PLYFS_SDK_API int fuse_reply_iov(fuse_req_t r, const struct iovec *iov, int c) { return plyfs_ll_fuse_reply_iov(r, iov, c); }
PLYFS_SDK_API int fuse_reply_data(fuse_req_t r, struct fuse_bufvec *bv, enum fuse_buf_copy_flags fl) {
    return plyfs_ll_fuse_reply_data(r, bv, fl);
}
PLYFS_SDK_API int fuse_reply_statfs(fuse_req_t r, const struct plyfs_fuse_statvfs *st) { return plyfs_ll_fuse_reply_statfs(r, st); }
PLYFS_SDK_API int fuse_reply_xattr(fuse_req_t r, size_t c) { return plyfs_ll_fuse_reply_xattr(r, c); }
PLYFS_SDK_API int fuse_reply_lseek(fuse_req_t r, plyfs_fuse_off_t o) { return plyfs_ll_fuse_reply_lseek(r, o); }
PLYFS_SDK_API size_t fuse_add_direntry(fuse_req_t r, char *b, size_t bs, const char *n,
                                       const struct plyfs_fuse_stat *st, plyfs_fuse_off_t o) {
    return plyfs_ll_fuse_add_direntry(r, b, bs, n, st, o);
}
PLYFS_SDK_API size_t fuse_add_direntry_plus(fuse_req_t r, char *b, size_t bs, const char *n,
                                            const struct fuse_entry_param *e, plyfs_fuse_off_t o) {
    return plyfs_ll_fuse_add_direntry_plus(r, b, bs, n, e, o);
}
PLYFS_SDK_API int fuse_lowlevel_notify_inval_inode(struct fuse_session *se, fuse_ino_t ino,
                                                   plyfs_fuse_off_t o, plyfs_fuse_off_t l) {
    return plyfs_ll_fuse_lowlevel_notify_inval_inode(se, ino, o, l);
}
PLYFS_SDK_API int fuse_lowlevel_notify_inval_entry(struct fuse_session *se, fuse_ino_t p,
                                                   const char *n, size_t nl) {
    return plyfs_ll_fuse_lowlevel_notify_inval_entry(se, p, n, nl);
}
PLYFS_SDK_API int fuse_lowlevel_notify_delete(struct fuse_session *se, fuse_ino_t p,
                                              fuse_ino_t c, const char *n, size_t nl) {
    return plyfs_ll_fuse_lowlevel_notify_delete(se, p, c, n, nl);
}
PLYFS_SDK_API void *fuse_req_userdata(fuse_req_t r) { return plyfs_ll_fuse_req_userdata(r); }
PLYFS_SDK_API const struct fuse_ctx *fuse_req_ctx(fuse_req_t r) { return plyfs_ll_fuse_req_ctx(r); }
PLYFS_SDK_API int fuse_main_real(int argc, char *argv[], const struct plyfs_fuse_operations *ops,
                                 size_t ops_size, void *user_data) {
    return plyfs_fuse_main_real(argc, argv, ops, ops_size, user_data);
}
PLYFS_SDK_API plyfs_hl_fuse_t *fuse_new(struct fuse_args *args, const struct plyfs_fuse_operations *ops,
                                        size_t ops_size, void *user_data) {
    return plyfs_hl_fuse_new(args ? args->argc : 0, args ? args->argv : nullptr,
                             ops, ops_size, user_data, nullptr, nullptr);
}
PLYFS_SDK_API int fuse_mount(plyfs_hl_fuse_t *f, const char *mp) { return plyfs_hl_fuse_mount(f, mp); }
PLYFS_SDK_API int fuse_loop(plyfs_hl_fuse_t *f) { return plyfs_hl_fuse_loop(f); }
PLYFS_SDK_API int fuse_loop_mt(plyfs_hl_fuse_t *f, struct fuse_loop_config *c) {
    return plyfs_hl_fuse_loop_mt(f, c ? c->clone_fd : 0, c ? c->max_threads : 0u);
}
PLYFS_SDK_API void fuse_exit(plyfs_hl_fuse_t *f) { plyfs_hl_fuse_exit(f); }
PLYFS_SDK_API void fuse_unmount(plyfs_hl_fuse_t *f) { plyfs_hl_fuse_unmount(f); }
PLYFS_SDK_API void fuse_destroy(plyfs_hl_fuse_t *f) { plyfs_hl_fuse_destroy(f); }
PLYFS_SDK_API struct fuse_session *fuse_get_session(plyfs_hl_fuse_t *f) { return plyfs_hl_fuse_get_session(f); }
PLYFS_SDK_API int fuse_invalidate_path(plyfs_hl_fuse_t *f, const char *p) { return plyfs_hl_fuse_invalidate_path(f, p); }
PLYFS_SDK_API void fuse_lib_help(struct fuse_args *a) { (void)a; plyfs_hl_fuse_lib_help(); }

} // extern "C"
#endif /* _WIN32 */
