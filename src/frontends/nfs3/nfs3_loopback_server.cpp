#include "nfs3_loopback_server.h"
#include "vfsbridge/plyfs_path.h"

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
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <sys/stat.h>

#ifndef S_IFMT
#define S_IFMT 0170000
#endif
#ifndef S_IFDIR
#define S_IFDIR 0040000
#endif
#ifndef S_IFREG
#define S_IFREG 0100000
#endif
#ifndef S_IFLNK
#define S_IFLNK 0120000
#endif

namespace plyfs_nfs3 {

namespace {

// ONC RPC v2 constants (RFC 1057)
constexpr uint32_t kRpcCall = 0u;
constexpr uint32_t kRpcReply = 1u;
constexpr uint32_t kRpcMsgAccepted = 0u;
constexpr uint32_t kRpcSuccess = 0u;
constexpr uint32_t kRpcProgUnavail = 1u;
constexpr uint32_t kRpcProgMismatch = 2u;
constexpr uint32_t kRpcProcUnavail = 3u;
constexpr uint32_t kRpcGarbageArgs = 4u;

constexpr uint32_t kProgNfs = 100003u;
constexpr uint32_t kProgMount = 100005u;
constexpr uint32_t kVer3 = 3u;

// MOUNT v3 procedures
constexpr uint32_t kMntProcNull = 0u;
constexpr uint32_t kMntProcMnt = 1u;
constexpr uint32_t kMntProcDump = 2u;
constexpr uint32_t kMntProcUmnt = 3u;
constexpr uint32_t kMntProcUmntAll = 4u;
constexpr uint32_t kMntProcExport = 5u;

// NFS v3 procedures (RFC 1813)
constexpr uint32_t kNfsProcNull = 0u;
constexpr uint32_t kNfsProcGetattr = 1u;
constexpr uint32_t kNfsProcSetattr = 2u;
constexpr uint32_t kNfsProcLookup = 3u;
constexpr uint32_t kNfsProcAccess = 4u;
constexpr uint32_t kNfsProcReadlink = 5u;
constexpr uint32_t kNfsProcRead = 6u;
constexpr uint32_t kNfsProcWrite = 7u;
constexpr uint32_t kNfsProcCreate = 8u;
constexpr uint32_t kNfsProcMkdir = 9u;
constexpr uint32_t kNfsProcSymlink = 10u;
constexpr uint32_t kNfsProcRemove = 12u;
constexpr uint32_t kNfsProcRmdir = 13u;
constexpr uint32_t kNfsProcRename = 14u;
constexpr uint32_t kNfsProcReaddir = 16u;
constexpr uint32_t kNfsProcReaddirplus = 17u;
constexpr uint32_t kNfsProcFsstat = 18u;
constexpr uint32_t kNfsProcFsinfo = 19u;
constexpr uint32_t kNfsProcPathconf = 20u;
constexpr uint32_t kNfsProcCommit = 21u;

// NFS v3 status codes
constexpr uint32_t kNfs3Ok = 0u;
constexpr uint32_t kNfs3ErrPerm = 1u;
constexpr uint32_t kNfs3ErrNoent = 2u;
constexpr uint32_t kNfs3ErrIo = 5u;
constexpr uint32_t kNfs3ErrAcces = 13u;
constexpr uint32_t kNfs3ErrExist = 17u;
constexpr uint32_t kNfs3ErrNotdir = 20u;
constexpr uint32_t kNfs3ErrIsdir = 21u;
constexpr uint32_t kNfs3ErrInval = 22u;
constexpr uint32_t kNfs3ErrNospc = 28u;
constexpr uint32_t kNfs3ErrRofs = 30u;
constexpr uint32_t kNfs3ErrNametoolong = 63u;
constexpr uint32_t kNfs3ErrNotempty = 66u;
constexpr uint32_t kNfs3ErrStale = 70u;
constexpr uint32_t kNfs3ErrNotSupp = 10004u;

// NFS v3 ftype3
constexpr uint32_t kNf3Reg = 1u;
constexpr uint32_t kNf3Dir = 2u;
constexpr uint32_t kNf3Lnk = 5u;

// NFS v3 access bits
constexpr uint32_t kAccess3Read = 0x0001u;
constexpr uint32_t kAccess3Lookup = 0x0002u;
constexpr uint32_t kAccess3Modify = 0x0004u;
constexpr uint32_t kAccess3Extend = 0x0008u;
constexpr uint32_t kAccess3Delete = 0x0010u;
constexpr uint32_t kAccess3Execute = 0x0020u;

constexpr size_t kMaxRpcRecordBytes = 4u * 1024u * 1024u;

uint32_t errno_to_nfs3(int err) noexcept {
    if (err < 0) err = -err;
    switch (err) {
    case 0: return kNfs3Ok;
    case EPERM: return kNfs3ErrPerm;
    case ENOENT: return kNfs3ErrNoent;
    case EACCES: return kNfs3ErrAcces;
    case EEXIST: return kNfs3ErrExist;
    case ENOTDIR: return kNfs3ErrNotdir;
    case EISDIR: return kNfs3ErrIsdir;
    case EINVAL: return kNfs3ErrInval;
    case ENOSPC: return kNfs3ErrNospc;
    case EROFS: return kNfs3ErrRofs;
    case ENAMETOOLONG: return kNfs3ErrNametoolong;
    case ENOTEMPTY: return kNfs3ErrNotempty;
    case ENOTSUP:
    case ENOSYS: return kNfs3ErrNotSupp;
    default: return kNfs3ErrIo;
    }
}

#ifdef _WIN32
struct NfsWsaInit {
    NfsWsaInit() {
        WSADATA wd{};
        (void)WSAStartup(MAKEWORD(2, 2), &wd);
    }
};
void ensure_net_init() { static NfsWsaInit w; (void)w; }
void close_fd(int64_t s) { if (s >= 0) ::closesocket(static_cast<SOCKET>(s)); }
void shutdown_fd(int64_t s) { if (s >= 0) ::shutdown(static_cast<SOCKET>(s), SD_BOTH); }
bool recv_exact(int64_t s, void *buf, size_t len) {
    uint8_t *p = static_cast<uint8_t *>(buf);
    size_t got = 0;
    while (got < len) {
        int n = ::recv(static_cast<SOCKET>(s), reinterpret_cast<char *>(p + got),
                       static_cast<int>((std::min<size_t>)(len - got, 1u << 20)), 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
bool send_exact(int64_t s, const void *buf, size_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t sent = 0;
    while (sent < len) {
        int n = ::send(static_cast<SOCKET>(s), reinterpret_cast<const char *>(p + sent),
                       static_cast<int>((std::min<size_t>)(len - sent, 1u << 20)), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
#else
void ensure_net_init() {}
void close_fd(int64_t s) { if (s >= 0) ::close(static_cast<int>(s)); }
void shutdown_fd(int64_t s) { if (s >= 0) ::shutdown(static_cast<int>(s), SHUT_RDWR); }
bool recv_exact(int64_t s, void *buf, size_t len) {
    uint8_t *p = static_cast<uint8_t *>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::recv(static_cast<int>(s), p + got, len - got, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
bool send_exact(int64_t s, const void *buf, size_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(static_cast<int>(s), p + sent, len - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Compact XDR Reader & Writer (RFC 4506 big-endian 4-byte aligned)
// ---------------------------------------------------------------------------

class XdrReader {
public:
    XdrReader(const uint8_t *data, size_t len) : data_(data), len_(len) {}

    bool read_u32(uint32_t *out) {
        if (pos_ + 4u > len_) return false;
        const uint8_t *p = data_ + pos_;
        *out = (static_cast<uint32_t>(p[0]) << 24) |
               (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) |
               static_cast<uint32_t>(p[3]);
        pos_ += 4u;
        return true;
    }

    bool read_u64(uint64_t *out) {
        uint32_t hi = 0, lo = 0;
        if (!read_u32(&hi) || !read_u32(&lo)) return false;
        *out = (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
        return true;
    }

    bool read_opaque(std::vector<uint8_t> *out, size_t max_len = kMaxRpcRecordBytes) {
        uint32_t n = 0;
        if (!read_u32(&n) || n > max_len) return false;
        const size_t padded = (static_cast<size_t>(n) + 3u) & ~static_cast<size_t>(3u);
        if (pos_ + padded > len_) return false;
        out->assign(data_ + pos_, data_ + pos_ + n);
        pos_ += padded;
        return true;
    }

    bool read_string(std::string *out, size_t max_len = 4096u) {
        std::vector<uint8_t> raw;
        if (!read_opaque(&raw, max_len)) return false;
        out->assign(reinterpret_cast<const char *>(raw.data()), raw.size());
        return true;
    }

    bool skip_auth() {
        uint32_t flavor = 0;
        std::vector<uint8_t> body;
        return read_u32(&flavor) && read_opaque(&body, 4096u);
    }

    size_t pos() const noexcept { return pos_; }
    size_t remaining() const noexcept { return len_ - pos_; }

private:
    const uint8_t *data_ = nullptr;
    size_t len_ = 0;
    size_t pos_ = 0;
};

class XdrWriter {
public:
    explicit XdrWriter(std::vector<uint8_t> *buf) : buf_(buf) {}

    void write_u32(uint32_t v) {
        buf_->push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
        buf_->push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
        buf_->push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        buf_->push_back(static_cast<uint8_t>(v & 0xFFu));
    }

    void write_u64(uint64_t v) {
        write_u32(static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFu));
        write_u32(static_cast<uint32_t>(v & 0xFFFFFFFFu));
    }

    void write_bool(bool b) { write_u32(b ? 1u : 0u); }

    void write_opaque(const void *data, size_t len) {
        write_u32(static_cast<uint32_t>(len));
        if (len > 0 && data) {
            const auto *p = static_cast<const uint8_t *>(data);
            buf_->insert(buf_->end(), p, p + len);
        }
        const size_t pad = (4u - (len & 3u)) & 3u;
        for (size_t i = 0; i < pad; ++i) buf_->push_back(0u);
    }

    void write_opaque(const std::vector<uint8_t> &v) {
        write_opaque(v.data(), v.size());
    }

    void write_string(const std::string &s) {
        write_opaque(s.data(), s.size());
    }

    void write_fattr3(const plyfs::PosixStat &st, uint64_t fileid, uint32_t uid, uint32_t gid, bool ro) {
        uint32_t ftype = kNf3Reg;
        if (st.is_symlink || ((st.mode & S_IFMT) == S_IFLNK)) ftype = kNf3Lnk;
        else if (st.is_dir || ((st.mode & S_IFMT) == S_IFDIR)) ftype = kNf3Dir;

        uint32_t perm = st.mode & 07777u;
        if (perm == 0) {
            perm = (ftype == kNf3Dir) ? (ro ? 0555u : 0755u) : (ro ? 0444u : 0644u);
        } else if (ro) {
            perm &= ~0222u;
        }
        const uint64_t sz = (ftype == kNf3Dir) ? 4096ULL : st.size;
        const uint64_t used = (st.blocks > 0) ? (st.blocks * 512ULL) : ((sz + 511ULL) & ~511ULL);

        write_u32(ftype);
        write_u32(perm);
        write_u32(st.nlink ? st.nlink : (ftype == kNf3Dir ? 2u : 1u));
        write_u32(st.uid ? st.uid : uid);
        write_u32(st.gid ? st.gid : gid);
        write_u64(sz);
        write_u64(used);
        write_u32(0u); // rdev.specdata1
        write_u32(0u); // rdev.specdata2
        write_u64(0x504C5946ULL); // fsid
        write_u64(fileid ? fileid : 1ULL);

        auto write_time = [&](int64_t ns) {
            if (ns <= 0) {
                write_u32(1700000000u);
                write_u32(0u);
            } else {
                write_u32(static_cast<uint32_t>(ns / 1000000000LL));
                write_u32(static_cast<uint32_t>(ns % 1000000000LL));
            }
        };
        write_time(st.atime_ns ? st.atime_ns : st.mtime_ns);
        write_time(st.mtime_ns);
        write_time(st.ctime_ns ? st.ctime_ns : st.mtime_ns);
    }

    void write_post_op_attr_none() { write_bool(false); }

    void write_wcc_empty() {
        write_bool(false); // pre_op_attr
        write_bool(false); // post_op_attr
    }

    size_t size() const noexcept { return buf_->size(); }

private:
    std::vector<uint8_t> *buf_ = nullptr;
};

struct Sattr3 {
    bool set_mode = false;
    uint32_t mode = 0;
    bool set_uid = false;
    uint32_t uid = 0;
    bool set_gid = false;
    uint32_t gid = 0;
    bool set_size = false;
    uint64_t size = 0;
    bool set_atime = false;
    int64_t atime_ns = 0;
    bool set_mtime = false;
    int64_t mtime_ns = 0;
};

bool read_sattr3(XdrReader *r, Sattr3 *out) {
    uint32_t flag = 0;
    if (!r->read_u32(&flag)) return false;
    if (flag) { out->set_mode = true; if (!r->read_u32(&out->mode)) return false; }
    if (!r->read_u32(&flag)) return false;
    if (flag) { out->set_uid = true; if (!r->read_u32(&out->uid)) return false; }
    if (!r->read_u32(&flag)) return false;
    if (flag) { out->set_gid = true; if (!r->read_u32(&out->gid)) return false; }
    if (!r->read_u32(&flag)) return false;
    if (flag) { out->set_size = true; if (!r->read_u64(&out->size)) return false; }
    // atime: 0=DONT_CHANGE, 1=SET_TO_SERVER_TIME, 2=SET_TO_CLIENT_TIME
    if (!r->read_u32(&flag)) return false;
    if (flag == 2u) {
        uint32_t s = 0, ns = 0;
        if (!r->read_u32(&s) || !r->read_u32(&ns)) return false;
        out->set_atime = true;
        out->atime_ns = static_cast<int64_t>(s) * 1000000000LL + static_cast<int64_t>(ns);
    }
    if (!r->read_u32(&flag)) return false;
    if (flag == 2u) {
        uint32_t s = 0, ns = 0;
        if (!r->read_u32(&s) || !r->read_u32(&ns)) return false;
        out->set_mtime = true;
        out->mtime_ns = static_cast<int64_t>(s) * 1000000000LL + static_cast<int64_t>(ns);
    }
    return true;
}

std::string join_rel(const std::string &dir_rel, const std::string &name) {
    if (dir_rel.empty()) return name;
    return dir_rel + "/" + name;
}

std::string parent_rel(const std::string &rel) {
    size_t slash = rel.rfind('/');
    return (slash == std::string::npos) ? std::string() : rel.substr(0, slash);
}

} // namespace

// ---------------------------------------------------------------------------
// Nfs3LoopbackServer
// ---------------------------------------------------------------------------

Nfs3LoopbackServer::Nfs3LoopbackServer(std::unique_ptr<plyfs::PosixFsOps> fs,
                                       Nfs3ServerOptions opts)
    : fs_(std::move(fs)), opts_(opts) {
    id_to_path_[1u] = "";
    path_to_id_[""] = 1u;
}

Nfs3LoopbackServer::~Nfs3LoopbackServer() {
    stop();
}

std::string Nfs3LoopbackServer::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

uint64_t Nfs3LoopbackServer::intern_handle_locked(const std::string &rel_path) {
    auto it = path_to_id_.find(rel_path);
    if (it != path_to_id_.end()) return it->second;
    const uint64_t id = next_fh_id_++;
    id_to_path_[id] = rel_path;
    path_to_id_[rel_path] = id;
    return id;
}

std::vector<uint8_t> Nfs3LoopbackServer::encode_handle(uint64_t id) const {
    std::vector<uint8_t> fh(8u);
    for (int i = 0; i < 8; ++i) {
        fh[static_cast<size_t>(i)] = static_cast<uint8_t>((id >> ((7 - i) * 8)) & 0xFFu);
    }
    return fh;
}

bool Nfs3LoopbackServer::resolve_handle(const std::vector<uint8_t> &fh, std::string *rel_out) {
    if (fh.size() != 8u) return false;
    uint64_t id = 0;
    for (int i = 0; i < 8; ++i) {
        id = (id << 8) | fh[static_cast<size_t>(i)];
    }
    std::lock_guard<std::mutex> lk(fh_mu_);
    auto it = id_to_path_.find(id);
    if (it == id_to_path_.end()) return false;
    if (rel_out) *rel_out = it->second;
    return true;
}

void Nfs3LoopbackServer::rename_handles_prefix(const std::string &from_rel, const std::string &to_rel) {
    std::lock_guard<std::mutex> lk(fh_mu_);
    const std::string prefix = from_rel + "/";
    std::vector<std::pair<uint64_t, std::string>> updates;
    for (const auto &kv : id_to_path_) {
        if (kv.second == from_rel) {
            updates.emplace_back(kv.first, to_rel);
        } else if (kv.second.size() > prefix.size() &&
                   kv.second.compare(0, prefix.size(), prefix) == 0) {
            updates.emplace_back(kv.first, to_rel + kv.second.substr(from_rel.size()));
        }
    }
    for (const auto &u : updates) {
        path_to_id_.erase(id_to_path_[u.first]);
        id_to_path_[u.first] = u.second;
        path_to_id_[u.second] = u.first;
    }
}

void Nfs3LoopbackServer::erase_handle_path(const std::string &rel) {
    std::lock_guard<std::mutex> lk(fh_mu_);
    auto it = path_to_id_.find(rel);
    if (it != path_to_id_.end()) {
        id_to_path_.erase(it->second);
        path_to_id_.erase(it);
    }
}

bool Nfs3LoopbackServer::start() {
    if (!fs_) {
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "NFSv3 server requires a valid PosixFsOps instance";
        return false;
    }
    ensure_net_init();

    int64_t ls = -1;
#ifdef _WIN32
    SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "socket() failed";
        return false;
    }
    BOOL yes = TRUE;
    ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&yes), sizeof(yes));
    ls = static_cast<int64_t>(s);
#else
    int s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "socket() failed";
        return false;
    }
    int yes = 1;
    ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    ls = s;
#endif

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
#ifdef _WIN32
    if (::bind(static_cast<SOCKET>(ls), reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0 ||
        ::listen(static_cast<SOCKET>(ls), 16) != 0) {
        close_fd(ls);
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "bind/listen on 127.0.0.1:0 failed";
        return false;
    }
    int alen = sizeof(addr);
    ::getsockname(static_cast<SOCKET>(ls), reinterpret_cast<struct sockaddr *>(&addr), &alen);
#else
    if (::bind(static_cast<int>(ls), reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0 ||
        ::listen(static_cast<int>(ls), 16) != 0) {
        close_fd(ls);
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "bind/listen on 127.0.0.1:0 failed";
        return false;
    }
    socklen_t alen = sizeof(addr);
    ::getsockname(static_cast<int>(ls), reinterpret_cast<struct sockaddr *>(&addr), &alen);
#endif

    listen_sock_ = ls;
    port_ = ntohs(addr.sin_port);
    stop_requested_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    accept_thread_ = std::thread(&Nfs3LoopbackServer::accept_loop, this);
    return true;
}

void Nfs3LoopbackServer::stop() {
    stop_requested_.store(true, std::memory_order_release);
    if (listen_sock_ >= 0) {
        shutdown_fd(listen_sock_);
        close_fd(listen_sock_);
        listen_sock_ = -1;
    }
    {
        std::lock_guard<std::mutex> lk(clients_mu_);
        for (int64_t cs : active_clients_) {
            shutdown_fd(cs);
            close_fd(cs);
        }
        active_clients_.clear();
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    std::vector<std::thread> to_join;
    {
        std::lock_guard<std::mutex> lk(clients_mu_);
        to_join.swap(client_threads_);
    }
    for (auto &t : to_join) {
        if (t.joinable()) t.join();
    }
    running_.store(false, std::memory_order_release);
}

void Nfs3LoopbackServer::accept_loop() {
    while (!stop_requested_.load(std::memory_order_acquire)) {
#ifndef _WIN32
        struct pollfd pfd{};
        pfd.fd = static_cast<int>(listen_sock_);
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, 100);
        if (pr <= 0) continue;
#endif
        struct sockaddr_in peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
        SOCKET cs = ::accept(static_cast<SOCKET>(listen_sock_),
                             reinterpret_cast<struct sockaddr *>(&peer), &plen);
        if (cs == INVALID_SOCKET) {
            if (stop_requested_.load(std::memory_order_acquire)) break;
            continue;
        }
        if (ntohl(peer.sin_addr.s_addr) != INADDR_LOOPBACK) {
            ::closesocket(cs);
            continue;
        }
        int nodelay = 1;
        ::setsockopt(cs, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
        int64_t cfd = static_cast<int64_t>(cs);
#else
        socklen_t plen = sizeof(peer);
        int cs = ::accept(static_cast<int>(listen_sock_),
                          reinterpret_cast<struct sockaddr *>(&peer), &plen);
        if (cs < 0) {
            if (stop_requested_.load(std::memory_order_acquire)) break;
            continue;
        }
        if (ntohl(peer.sin_addr.s_addr) != INADDR_LOOPBACK) {
            ::close(cs);
            continue;
        }
        int nodelay = 1;
        ::setsockopt(cs, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        int64_t cfd = cs;
#endif
        std::lock_guard<std::mutex> lk(clients_mu_);
        if (stop_requested_.load(std::memory_order_acquire)) {
            close_fd(cfd);
            break;
        }
        active_clients_.push_back(cfd);
        client_threads_.emplace_back(&Nfs3LoopbackServer::handle_client, this, cfd);
    }
    running_.store(false, std::memory_order_release);
}

void Nfs3LoopbackServer::handle_client(int64_t client_sock) {
    while (!stop_requested_.load(std::memory_order_acquire)) {
        // ONC RPC TCP Record Marking (RFC 5531 Section 11)
        std::vector<uint8_t> msg;
        bool last_frag = false;
        while (!last_frag) {
            uint8_t hdr[4]{};
            if (!recv_exact(client_sock, hdr, 4u)) {
                goto done;
            }
            const uint32_t word = (static_cast<uint32_t>(hdr[0]) << 24) |
                                  (static_cast<uint32_t>(hdr[1]) << 16) |
                                  (static_cast<uint32_t>(hdr[2]) << 8) |
                                  static_cast<uint32_t>(hdr[3]);
            last_frag = (word & 0x80000000u) != 0;
            const uint32_t frag_len = word & 0x7FFFFFFFu;
            if (frag_len == 0 || msg.size() + frag_len > kMaxRpcRecordBytes) {
                goto done;
            }
            const size_t prev = msg.size();
            msg.resize(prev + frag_len);
            if (!recv_exact(client_sock, msg.data() + prev, frag_len)) {
                goto done;
            }
        }

        std::vector<uint8_t> reply;
        if (!dispatch_rpc_message(msg, &reply)) break;

        const uint32_t rm = 0x80000000u | static_cast<uint32_t>(reply.size());
        uint8_t rm_hdr[4] = {
            static_cast<uint8_t>((rm >> 24) & 0xFFu),
            static_cast<uint8_t>((rm >> 16) & 0xFFu),
            static_cast<uint8_t>((rm >> 8) & 0xFFu),
            static_cast<uint8_t>(rm & 0xFFu),
        };
        if (!send_exact(client_sock, rm_hdr, 4u) ||
            !send_exact(client_sock, reply.data(), reply.size())) {
            break;
        }
    }
done:
    close_fd(client_sock);
}

bool Nfs3LoopbackServer::dispatch_rpc_message(const std::vector<uint8_t> &req,
                                              std::vector<uint8_t> *reply) {
    reply->clear();
    XdrReader r(req.data(), req.size());
    uint32_t xid = 0, mtype = 0, rpcvers = 0, prog = 0, vers = 0, proc = 0;
    if (!r.read_u32(&xid) || !r.read_u32(&mtype) || mtype != kRpcCall ||
        !r.read_u32(&rpcvers) || !r.read_u32(&prog) || !r.read_u32(&vers) ||
        !r.read_u32(&proc) || !r.skip_auth() || !r.skip_auth()) {
        return false;
    }

    XdrWriter w(reply);
    w.write_u32(xid);
    w.write_u32(kRpcReply);
    w.write_u32(kRpcMsgAccepted);
    w.write_u32(0u); // verifier AUTH_NONE
    w.write_u32(0u);

    if (prog != kProgMount && prog != kProgNfs) {
        w.write_u32(kRpcProgUnavail);
        return true;
    }
    if (vers != kVer3) {
        w.write_u32(kRpcProgMismatch);
        w.write_u32(kVer3);
        w.write_u32(kVer3);
        return true;
    }

    w.write_u32(kRpcSuccess);
    const uint8_t *args = req.data() + r.pos();
    const size_t args_len = r.remaining();
    if (prog == kProgMount) {
        handle_mount_v3(proc, args, args_len, reply);
    } else {
        handle_nfs_v3(proc, args, args_len, reply);
    }
    return true;
}

void Nfs3LoopbackServer::handle_mount_v3(uint32_t proc,
                                         const uint8_t *in,
                                         size_t in_len,
                                         std::vector<uint8_t> *body) {
    XdrReader r(in, in_len);
    XdrWriter w(body);
    switch (proc) {
    case kMntProcNull:
        return;
    case kMntProcMnt: {
        std::string dirpath;
        (void)r.read_string(&dirpath);
        w.write_u32(kNfs3Ok);
        w.write_opaque(encode_handle(1u));
        w.write_u32(2u); // auth flavors count
        w.write_u32(0u); // AUTH_NONE
        w.write_u32(1u); // AUTH_SYS
        return;
    }
    case kMntProcDump:
        w.write_bool(false);
        return;
    case kMntProcUmnt:
    case kMntProcUmntAll:
        return;
    case kMntProcExport:
        w.write_bool(true);
        w.write_string("/");
        w.write_bool(true);
        w.write_string("127.0.0.1");
        w.write_bool(false);
        w.write_bool(false);
        return;
    default:
        return;
    }
}

void Nfs3LoopbackServer::handle_nfs_v3(uint32_t proc,
                                       const uint8_t *in,
                                       size_t in_len,
                                       std::vector<uint8_t> *body) {
    XdrReader r(in, in_len);
    XdrWriter w(body);
    const bool ro = opts_.read_only || fs_->is_readonly();

    auto write_stat_opt = [&](const std::string &rel) {
        plyfs::PosixStat st{};
        if (fs_->stat(rel.c_str(), &st) == 0) {
            uint64_t fid = 1u;
            {
                std::lock_guard<std::mutex> lk(fh_mu_);
                fid = intern_handle_locked(rel);
            }
            w.write_bool(true);
            w.write_fattr3(st, fid, opts_.uid, opts_.gid, ro);
        } else {
            w.write_bool(false);
        }
    };

    switch (proc) {
    case kNfsProcNull:
        return;

    case kNfsProcGetattr: {
        std::vector<uint8_t> fh;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            return;
        }
        plyfs::PosixStat st{};
        const int rc = fs_->stat(rel.c_str(), &st);
        if (rc != 0) {
            w.write_u32(errno_to_nfs3(rc));
            return;
        }
        uint64_t fid = 1u;
        {
            std::lock_guard<std::mutex> lk(fh_mu_);
            fid = intern_handle_locked(rel);
        }
        w.write_u32(kNfs3Ok);
        w.write_fattr3(st, fid, opts_.uid, opts_.gid, ro);
        return;
    }

    case kNfsProcSetattr: {
        std::vector<uint8_t> fh;
        std::string rel;
        Sattr3 sattr{};
        if (!r.read_opaque(&fh, 64u) || !resolve_handle(fh, &rel) || !read_sattr3(&r, &sattr)) {
            w.write_u32(kNfs3ErrStale);
            w.write_wcc_empty();
            return;
        }
        if (ro) {
            w.write_u32(kNfs3ErrRofs);
            w.write_wcc_empty();
            return;
        }
        int rc = 0;
        if (sattr.set_size) rc = fs_->truncate(rel.c_str(), sattr.size);
        if (rc == 0 && sattr.set_mode) {
            int crc = fs_->chmod(rel.c_str(), sattr.mode);
            if (crc != 0 && crc != ENOTSUP) rc = crc;
        }
        if (rc == 0 && (sattr.set_atime || sattr.set_mtime)) {
            int urc = fs_->utimens(rel.c_str(), sattr.atime_ns, sattr.mtime_ns);
            if (urc != 0 && urc != ENOTSUP) rc = urc;
        }
        w.write_u32(errno_to_nfs3(rc));
        w.write_bool(false); // pre_op_attr
        write_stat_opt(rel);
        return;
    }

    case kNfsProcLookup: {
        std::vector<uint8_t> dfh;
        std::string drel, name;
        if (!r.read_opaque(&dfh, 64u) || !r.read_string(&name, 1024u) || !resolve_handle(dfh, &drel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_post_op_attr_none();
            return;
        }
        std::string child_rel;
        if (name == ".") {
            child_rel = drel;
        } else if (name == "..") {
            child_rel = parent_rel(drel);
        } else {
            if (!plyfs::is_safe_vfs_entry_name(name, false)) {
                w.write_u32(kNfs3ErrInval);
                write_stat_opt(drel);
                return;
            }
            child_rel = join_rel(drel, name);
        }
        plyfs::PosixStat st{};
        const int rc = fs_->stat(child_rel.c_str(), &st);
        if (rc != 0) {
            w.write_u32(errno_to_nfs3(rc));
            write_stat_opt(drel);
            return;
        }
        uint64_t cfid = 1u;
        {
            std::lock_guard<std::mutex> lk(fh_mu_);
            cfid = intern_handle_locked(child_rel);
        }
        w.write_u32(kNfs3Ok);
        w.write_opaque(encode_handle(cfid));
        w.write_bool(true);
        w.write_fattr3(st, cfid, opts_.uid, opts_.gid, ro);
        write_stat_opt(drel);
        return;
    }

    case kNfsProcAccess: {
        std::vector<uint8_t> fh;
        uint32_t req_mask = 0;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !r.read_u32(&req_mask) || !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_post_op_attr_none();
            return;
        }
        uint32_t allowed = kAccess3Read | kAccess3Lookup | kAccess3Execute;
        if (!ro) allowed |= kAccess3Modify | kAccess3Extend | kAccess3Delete;
        w.write_u32(kNfs3Ok);
        write_stat_opt(rel);
        w.write_u32(req_mask & allowed);
        return;
    }

    case kNfsProcReadlink: {
        std::vector<uint8_t> fh;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_post_op_attr_none();
            return;
        }
        std::string target;
        const int rc = fs_->readlink(rel.c_str(), &target);
        w.write_u32(errno_to_nfs3(rc));
        write_stat_opt(rel);
        if (rc == 0) w.write_string(target);
        return;
    }

    case kNfsProcRead: {
        std::vector<uint8_t> fh;
        uint64_t offset = 0;
        uint32_t count = 0;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !r.read_u64(&offset) || !r.read_u32(&count) ||
            !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_post_op_attr_none();
            return;
        }
        plyfs::PosixStat st{};
        const int src = fs_->stat(rel.c_str(), &st);
        if (src != 0) {
            w.write_u32(errno_to_nfs3(src));
            w.write_post_op_attr_none();
            return;
        }
        const size_t want = (std::min<size_t>)(count, opts_.max_io_bytes);
        std::vector<uint8_t> data;
        bool eof = true;
        if (offset < st.size && want > 0) {
            void *h = nullptr;
            const int orc = fs_->open(rel.c_str(), false, &h);
            if (orc != 0) {
                w.write_u32(errno_to_nfs3(orc));
                write_stat_opt(rel);
                return;
            }
            data.resize(want);
            size_t got = 0;
            const int rrc = fs_->read(h, data.data(), want, offset, &got);
            fs_->close(h);
            if (rrc != 0) {
                w.write_u32(errno_to_nfs3(rrc));
                write_stat_opt(rel);
                return;
            }
            data.resize(got);
            eof = (offset + got >= st.size);
        }
        w.write_u32(kNfs3Ok);
        write_stat_opt(rel);
        w.write_u32(static_cast<uint32_t>(data.size()));
        w.write_bool(eof);
        w.write_opaque(data);
        return;
    }

    case kNfsProcWrite: {
        std::vector<uint8_t> fh, data;
        uint64_t offset = 0;
        uint32_t count = 0, stable = 0;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !r.read_u64(&offset) || !r.read_u32(&count) ||
            !r.read_u32(&stable) || !r.read_opaque(&data, opts_.max_io_bytes * 2u) ||
            !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_wcc_empty();
            return;
        }
        if (ro) {
            w.write_u32(kNfs3ErrRofs);
            w.write_wcc_empty();
            return;
        }
        void *h = nullptr;
        int rc = fs_->open(rel.c_str(), true, &h);
        if (rc != 0) {
            w.write_u32(errno_to_nfs3(rc));
            w.write_wcc_empty();
            return;
        }
        const size_t nbytes = (std::min<size_t>)(count, data.size());
        size_t written = 0;
        rc = fs_->write(h, data.data(), nbytes, offset, &written);
        fs_->close(h);
        w.write_u32(errno_to_nfs3(rc));
        w.write_bool(false);
        write_stat_opt(rel);
        if (rc == 0) {
            w.write_u32(static_cast<uint32_t>(written));
            w.write_u32(2u); // FILE_SYNC
            w.write_u64(write_verf_);
        }
        return;
    }

    case kNfsProcCreate: {
        std::vector<uint8_t> dfh;
        std::string drel, name;
        uint32_t how = 0;
        if (!r.read_opaque(&dfh, 64u) || !r.read_string(&name, 1024u) ||
            !r.read_u32(&how) || !resolve_handle(dfh, &drel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_wcc_empty();
            return;
        }
        Sattr3 sattr{};
        if (how == 0u || how == 1u) {
            (void)read_sattr3(&r, &sattr);
        }
        if (ro) {
            w.write_u32(kNfs3ErrRofs);
            w.write_wcc_empty();
            return;
        }
        if (!plyfs::is_safe_vfs_entry_name(name, false)) {
            w.write_u32(kNfs3ErrInval);
            w.write_wcc_empty();
            return;
        }
        const std::string child = join_rel(drel, name);
        void *h = nullptr;
        const uint32_t mode = sattr.set_mode ? sattr.mode : 0644u;
        const int rc = fs_->create(child.c_str(), mode, &h);
        if (rc == 0 && h) fs_->close(h);
        if (rc != 0) {
            w.write_u32(errno_to_nfs3(rc));
            w.write_wcc_empty();
            return;
        }
        uint64_t cfid = 1u;
        {
            std::lock_guard<std::mutex> lk(fh_mu_);
            cfid = intern_handle_locked(child);
        }
        w.write_u32(kNfs3Ok);
        w.write_bool(true);
        w.write_opaque(encode_handle(cfid));
        write_stat_opt(child);
        w.write_bool(false);
        write_stat_opt(drel);
        return;
    }

    case kNfsProcMkdir: {
        std::vector<uint8_t> dfh;
        std::string drel, name;
        Sattr3 sattr{};
        if (!r.read_opaque(&dfh, 64u) || !r.read_string(&name, 1024u) ||
            !read_sattr3(&r, &sattr) || !resolve_handle(dfh, &drel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_wcc_empty();
            return;
        }
        if (ro) {
            w.write_u32(kNfs3ErrRofs);
            w.write_wcc_empty();
            return;
        }
        if (!plyfs::is_safe_vfs_entry_name(name, false)) {
            w.write_u32(kNfs3ErrInval);
            w.write_wcc_empty();
            return;
        }
        const std::string child = join_rel(drel, name);
        const int rc = fs_->mkdir(child.c_str(), sattr.set_mode ? sattr.mode : 0755u);
        if (rc != 0) {
            w.write_u32(errno_to_nfs3(rc));
            w.write_wcc_empty();
            return;
        }
        uint64_t cfid = 1u;
        {
            std::lock_guard<std::mutex> lk(fh_mu_);
            cfid = intern_handle_locked(child);
        }
        w.write_u32(kNfs3Ok);
        w.write_bool(true);
        w.write_opaque(encode_handle(cfid));
        write_stat_opt(child);
        w.write_bool(false);
        write_stat_opt(drel);
        return;
    }

    case kNfsProcRemove:
    case kNfsProcRmdir: {
        std::vector<uint8_t> dfh;
        std::string drel, name;
        if (!r.read_opaque(&dfh, 64u) || !r.read_string(&name, 1024u) || !resolve_handle(dfh, &drel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_wcc_empty();
            return;
        }
        if (ro) {
            w.write_u32(kNfs3ErrRofs);
            w.write_wcc_empty();
            return;
        }
        if (!plyfs::is_safe_vfs_entry_name(name, false)) {
            w.write_u32(kNfs3ErrInval);
            w.write_wcc_empty();
            return;
        }
        const std::string child = join_rel(drel, name);
        const int rc = (proc == kNfsProcRemove) ? fs_->unlink(child.c_str()) : fs_->rmdir(child.c_str());
        if (rc == 0) erase_handle_path(child);
        w.write_u32(errno_to_nfs3(rc));
        w.write_bool(false);
        write_stat_opt(drel);
        return;
    }

    case kNfsProcRename: {
        std::vector<uint8_t> ffh, tfh;
        std::string frel, trel, fname, tname;
        if (!r.read_opaque(&ffh, 64u) || !r.read_string(&fname, 1024u) ||
            !r.read_opaque(&tfh, 64u) || !r.read_string(&tname, 1024u) ||
            !resolve_handle(ffh, &frel) || !resolve_handle(tfh, &trel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_wcc_empty();
            w.write_wcc_empty();
            return;
        }
        if (ro) {
            w.write_u32(kNfs3ErrRofs);
            w.write_wcc_empty();
            w.write_wcc_empty();
            return;
        }
        if (!plyfs::is_safe_vfs_entry_name(fname, false) || !plyfs::is_safe_vfs_entry_name(tname, false)) {
            w.write_u32(kNfs3ErrInval);
            w.write_wcc_empty();
            w.write_wcc_empty();
            return;
        }
        const std::string src = join_rel(frel, fname);
        const std::string dst = join_rel(trel, tname);
        const int rc = fs_->rename(src.c_str(), dst.c_str());
        if (rc == 0) rename_handles_prefix(src, dst);
        w.write_u32(errno_to_nfs3(rc));
        w.write_bool(false); write_stat_opt(frel);
        w.write_bool(false); write_stat_opt(trel);
        return;
    }

    case kNfsProcReaddir:
    case kNfsProcReaddirplus: {
        std::vector<uint8_t> dfh;
        uint64_t cookie = 0, cookieverf = 0;
        uint32_t dircount = 0, maxcount = 0;
        std::string drel;
        if (!r.read_opaque(&dfh, 64u) || !r.read_u64(&cookie) || !r.read_u64(&cookieverf)) {
            w.write_u32(kNfs3ErrInval);
            w.write_post_op_attr_none();
            return;
        }
        if (proc == kNfsProcReaddirplus) {
            if (!r.read_u32(&dircount) || !r.read_u32(&maxcount)) {
                w.write_u32(kNfs3ErrInval);
                w.write_post_op_attr_none();
                return;
            }
        } else {
            if (!r.read_u32(&maxcount)) {
                w.write_u32(kNfs3ErrInval);
                w.write_post_op_attr_none();
                return;
            }
        }
        if (!resolve_handle(dfh, &drel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_post_op_attr_none();
            return;
        }
        std::vector<plyfs::PosixDirEntry> entries;
        const int rc = fs_->readdir(drel.c_str(), &entries);
        if (rc != 0) {
            w.write_u32(errno_to_nfs3(rc));
            write_stat_opt(drel);
            return;
        }

        // Build full list including "." and ".." so macOS Finder / ls work smoothly
        struct FlatEnt {
            std::string name;
            std::string rel;
        };
        std::vector<FlatEnt> flat;
        flat.reserve(entries.size() + 2u);
        flat.push_back({".", drel});
        flat.push_back({"..", parent_rel(drel)});
        for (const auto &e : entries) {
            if (!plyfs::is_safe_vfs_entry_name(e.name, false)) continue;
            flat.push_back({e.name, join_rel(drel, e.name)});
        }

        w.write_u32(kNfs3Ok);
        write_stat_opt(drel);
        w.write_u64(write_verf_);

        const size_t limit = (std::max<size_t>)(maxcount > 256u ? maxcount - 128u : 1024u, 512u);
        size_t idx = static_cast<size_t>(cookie);
        bool eof = true;
        for (; idx < flat.size(); ++idx) {
            if (w.size() > limit) {
                eof = false;
                break;
            }
            uint64_t fid = 1u;
            {
                std::lock_guard<std::mutex> lk(fh_mu_);
                fid = intern_handle_locked(flat[idx].rel);
            }
            w.write_bool(true); // value_follows
            w.write_u64(fid);
            w.write_string(flat[idx].name);
            w.write_u64(static_cast<uint64_t>(idx + 1u));
            if (proc == kNfsProcReaddirplus) {
                write_stat_opt(flat[idx].rel);
                w.write_bool(true);
                w.write_opaque(encode_handle(fid));
            }
        }
        w.write_bool(false); // end of entry list
        w.write_bool(eof);
        return;
    }

    case kNfsProcFsstat: {
        std::vector<uint8_t> fh;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_post_op_attr_none();
            return;
        }
        plyfs::PosixStatVfs sv{};
        (void)fs_->statfs(&sv);
        const uint64_t bsz = sv.frsize ? sv.frsize : 4096ULL;
        const uint64_t tbytes = sv.blocks ? (sv.blocks * bsz) : (1024ULL * 1024ULL * 1024ULL);
        const uint64_t fbytes = ro ? 0ULL : (sv.bfree ? (sv.bfree * bsz) : (512ULL * 1024ULL * 1024ULL));
        w.write_u32(kNfs3Ok);
        write_stat_opt(rel);
        w.write_u64(tbytes);
        w.write_u64(fbytes);
        w.write_u64(fbytes);
        w.write_u64(sv.files ? sv.files : 65536ULL);
        w.write_u64(ro ? 0ULL : (sv.ffree ? sv.ffree : 32768ULL));
        w.write_u64(ro ? 0ULL : (sv.ffree ? sv.ffree : 32768ULL));
        w.write_u32(0u); // invarsec
        return;
    }

    case kNfsProcFsinfo: {
        std::vector<uint8_t> fh;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_post_op_attr_none();
            return;
        }
        const uint32_t io = opts_.max_io_bytes;
        w.write_u32(kNfs3Ok);
        write_stat_opt(rel);
        w.write_u32(io); // rtmax
        w.write_u32(io); // rtpref
        w.write_u32(4096u); // rtmult
        w.write_u32(io); // wtmax
        w.write_u32(io); // wtpref
        w.write_u32(4096u); // wtmult
        w.write_u32(8192u); // dtpref
        w.write_u64(0x7FFFFFFFFFFFFFFFULL); // maxfilesize
        w.write_u32(0u); w.write_u32(1u); // time_delta = 1ns
        w.write_u32(0x0001u | 0x0002u | 0x0008u | 0x0010u); // LINK|SYMLINK|HOMOGENEOUS|CANSETTIME
        return;
    }

    case kNfsProcPathconf: {
        std::vector<uint8_t> fh;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_post_op_attr_none();
            return;
        }
        w.write_u32(kNfs3Ok);
        write_stat_opt(rel);
        w.write_u32(255u); // linkmax
        w.write_u32(255u); // name_max
        w.write_bool(true);  // no_trunc
        w.write_bool(false); // chown_restricted
        w.write_bool(false); // case_insensitive
        w.write_bool(true);  // case_preserving
        return;
    }

    case kNfsProcCommit: {
        std::vector<uint8_t> fh;
        std::string rel;
        if (!r.read_opaque(&fh, 64u) || !resolve_handle(fh, &rel)) {
            w.write_u32(kNfs3ErrStale);
            w.write_wcc_empty();
            return;
        }
        w.write_u32(kNfs3Ok);
        w.write_bool(false);
        write_stat_opt(rel);
        w.write_u64(write_verf_);
        return;
    }

    default:
        w.write_u32(kNfs3ErrNotSupp);
        return;
    }
}

// ---------------------------------------------------------------------------
// Nfs3PosixMount (macOS native /sbin/mount_nfs kext-less mount controller)
// ---------------------------------------------------------------------------

Nfs3PosixMount::Nfs3PosixMount(std::unique_ptr<plyfs::PosixFsOps> fs, Nfs3MountOptions opts)
    : opts_(std::move(opts)) {
    Nfs3ServerOptions sopts;
    sopts.read_only = opts_.read_only;
    sopts.uid = opts_.uid;
    sopts.gid = opts_.gid;
    server_ = std::make_unique<Nfs3LoopbackServer>(std::move(fs), sopts);
}

Nfs3PosixMount::~Nfs3PosixMount() {
    stop();
}

int Nfs3PosixMount::start() {
    if (!server_ || opts_.mount_point.empty()) return EINVAL;
    if (!server_->start()) {
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = server_->last_error();
        return EIO;
    }
#ifdef __APPLE__
    ::mkdir(opts_.mount_point.c_str(), 0755);
    const std::string mount_opts =
        "nolocks,vers=3,tcp,port=" + std::to_string(server_->port()) +
        ",mountport=" + std::to_string(server_->port()) +
        ",soft,intr,rsize=65536,wsize=65536" +
        (opts_.disable_attribute_cache ? ",noac" : "") +
        (opts_.read_only ? ",rdonly" : "");

    pid_t pid = ::fork();
    if (pid < 0) {
        server_->stop();
        return errno;
    }
    if (pid == 0) {
        ::execl("/sbin/mount_nfs", "mount_nfs", "-o", mount_opts.c_str(),
                "127.0.0.1:/", opts_.mount_point.c_str(), static_cast<char *>(nullptr));
        ::_exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "/sbin/mount_nfs failed with exit status " + std::to_string(WEXITSTATUS(status));
        server_->stop();
        return EIO;
    }
    mounted_ = true;
    return 0;
#else
    std::lock_guard<std::mutex> lk(err_mu_);
    last_error_ = "Nfs3PosixMount kernel mount is intended for macOS (/sbin/mount_nfs); use Nfs3LoopbackServer directly for protocol tests";
    server_->stop();
    return ENOTSUP;
#endif
}

void Nfs3PosixMount::stop() {
#ifdef __APPLE__
    if (mounted_ && !opts_.mount_point.empty()) {
        auto run_umount = [&](bool force) {
            pid_t pid = ::fork();
            if (pid == 0) {
                if (force) {
                    ::execl("/sbin/umount", "umount", "-f", opts_.mount_point.c_str(), static_cast<char *>(nullptr));
                } else {
                    ::execl("/sbin/umount", "umount", opts_.mount_point.c_str(), static_cast<char *>(nullptr));
                }
                ::_exit(127);
            }
            int st = 0;
            if (pid > 0) {
                while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
                return WIFEXITED(st) && WEXITSTATUS(st) == 0;
            }
            return false;
        };
        if (!run_umount(false)) {
            (void)run_umount(true);
        }
        mounted_ = false;
    }
#endif
    if (server_) {
        server_->stop();
    }
}

bool Nfs3PosixMount::is_running() const noexcept {
    return mounted_ && server_ && server_->is_running();
}

uint16_t Nfs3PosixMount::port() const noexcept {
    return server_ ? server_->port() : 0u;
}

std::string Nfs3PosixMount::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

} // namespace plyfs_nfs3
