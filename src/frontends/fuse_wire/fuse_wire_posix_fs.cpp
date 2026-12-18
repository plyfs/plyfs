#include "fuse_wire_posix_fs.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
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
#ifndef ENOTSUP
#define ENOTSUP 129
#endif
#ifndef ELOOP
#define ELOOP 40
#endif
#ifndef ENODATA
#define ENODATA 61
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT 138
#endif

namespace plyfs_fuse_wire {

namespace {

constexpr uint32_t kMaxWireFrameBytes = 16u * 1024u * 1024u; // 16 MiB safety cap
constexpr uint32_t kLinuxEnosys = 38u;
constexpr uint32_t kLinuxEnotempty = 39u;
constexpr uint32_t kLinuxEloop = 40u;
constexpr uint32_t kLinuxEnodata = 61u;
constexpr uint32_t kLinuxEopnotsupp = 95u;
constexpr uint32_t kLinuxEtimedout = 110u;

int64_t monotonic_now_ns() noexcept {
    using namespace std::chrono;
    return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
}

int linux_errno_to_host(int32_t wire_err) noexcept {
    if (wire_err == 0) return 0;
    const uint32_t e = static_cast<uint32_t>(wire_err < 0 ? -wire_err : wire_err);
    switch (e) {
    case 1u:  return EPERM;
    case 2u:  return ENOENT;
    case 5u:  return EIO;
    case 9u:  return EBADF;
    case 11u: return EAGAIN;
    case 12u: return ENOMEM;
    case 13u: return EACCES;
    case 16u: return EBUSY;
    case 17u: return EEXIST;
    case 18u: return EXDEV;
    case 20u: return ENOTDIR;
    case 21u: return EISDIR;
    case 22u: return EINVAL;
    case 28u: return ENOSPC;
    case 30u: return EROFS;
    case 34u: return ERANGE;
    case 36u: return ENAMETOOLONG;
    case kLinuxEnosys:     return ENOSYS;
    case kLinuxEnotempty:  return ENOTEMPTY;
    case kLinuxEloop:      return ELOOP;
    case kLinuxEnodata:    return ENODATA;
    case kLinuxEopnotsupp: return ENOTSUP;
    case kLinuxEtimedout:  return ETIMEDOUT;
    default:               return static_cast<int>(e);
    }
}

void fuse_attr_to_posix(const FuseAttr &a, plyfs::PosixStat *out) noexcept {
    if (!out) return;
    *out = plyfs::PosixStat{};
    out->ino = a.ino;
    out->size = a.size;
    out->blocks = a.blocks;
    out->atime_ns = static_cast<int64_t>(a.atime) * 1000000000LL + static_cast<int64_t>(a.atimensec);
    out->mtime_ns = static_cast<int64_t>(a.mtime) * 1000000000LL + static_cast<int64_t>(a.mtimensec);
    out->ctime_ns = static_cast<int64_t>(a.ctime) * 1000000000LL + static_cast<int64_t>(a.ctimensec);
    out->mode = a.mode;
    out->nlink = a.nlink > 0 ? a.nlink : 1u;
    out->uid = a.uid;
    out->gid = a.gid;
    const uint32_t ft = a.mode & S_IFMT;
    out->is_dir = (ft == S_IFDIR);
    out->is_symlink = (ft == S_IFLNK);
}

std::string normalize_rel(const char *path) {
    if (!path || path[0] == '\0') return {};
    std::string out;
    out.reserve(std::strlen(path));
    size_t i = 0;
    while (path[i] != '\0') {
        while (path[i] == '/' || path[i] == '\\') ++i;
        if (path[i] == '\0') break;
        const size_t start = i;
        while (path[i] != '\0' && path[i] != '/' && path[i] != '\\') ++i;
        const size_t len = i - start;
        if (len == 1u && path[start] == '.') continue;
        if (!out.empty()) out.push_back('/');
        out.append(path + start, len);
    }
    return out;
}

std::string percent_decode(const std::string &s) {
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            int hi = hv(s[i + 1]);
            int lo = hv(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

#ifdef _WIN32
void ensure_winsock_init() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        ::WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}

void shutdown_and_close_sock(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<SOCKET>(s), SD_BOTH);
        ::closesocket(static_cast<SOCKET>(s));
    }
}

int64_t connect_tcp_socket(const std::string &host, uint16_t port, uint32_t timeout_ms) {
    ensure_winsock_init();
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    const std::string ps = std::to_string(port);
    if (::getaddrinfo(host.c_str(), ps.c_str(), &hints, &res) != 0 || !res) return -1;
    int64_t fd = -1;
    for (auto *ai = res; ai != nullptr; ai = ai->ai_next) {
        SOCKET s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        int nodelay = 1;
        ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
        DWORD tv = timeout_ms > 0 ? timeout_ms : 5000u;
        ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&tv), sizeof(tv));
        if (::connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) {
            fd = static_cast<int64_t>(s);
            break;
        }
        ::closesocket(s);
    }
    ::freeaddrinfo(res);
    return fd;
}

bool send_exact(int64_t s, const void *data, size_t len) {
    const char *p = static_cast<const char *>(data);
    size_t sent = 0;
    while (sent < len) {
        const int chunk = static_cast<int>((std::min<size_t>)(len - sent, 1024u * 1024u));
        const int n = ::send(static_cast<SOCKET>(s), p + sent, chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool recv_exact(int64_t s, void *data, size_t len) {
    char *p = static_cast<char *>(data);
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
void shutdown_and_close_sock(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<int>(s), SHUT_RDWR);
        ::close(static_cast<int>(s));
    }
}

int64_t connect_tcp_socket(const std::string &host, uint16_t port, uint32_t timeout_ms) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    const std::string ps = std::to_string(port);
    if (::getaddrinfo(host.c_str(), ps.c_str(), &hints, &res) != 0 || !res) return -1;
    int64_t fd = -1;
    for (auto *ai = res; ai != nullptr; ai = ai->ai_next) {
        int s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) continue;
        int nodelay = 1;
        ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        struct timeval tv{};
        const uint32_t eff = timeout_ms > 0 ? timeout_ms : 5000u;
        tv.tv_sec = static_cast<time_t>(eff / 1000u);
        tv.tv_usec = static_cast<suseconds_t>((eff % 1000u) * 1000u);
        ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(s, ai->ai_addr, ai->ai_addrlen) == 0) {
            fd = s;
            break;
        }
        ::close(s);
    }
    ::freeaddrinfo(res);
    return fd;
}

bool send_exact(int64_t s, const void *data, size_t len) {
    const char *p = static_cast<const char *>(data);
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

bool recv_exact(int64_t s, void *data, size_t len) {
    char *p = static_cast<char *>(data);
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

} // namespace

// ---------------------------------------------------------------------------
// URI helpers
// ---------------------------------------------------------------------------

bool is_fuse_wire_uri(const std::string &uri_utf8) noexcept {
    if (uri_utf8.size() < 11u) return false;
    static constexpr char kPrefix[] = "fusewire://";
    for (size_t i = 0; i < 11u; ++i) {
        char c = uri_utf8[i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        if (c != kPrefix[i]) return false;
    }
    return true;
}

bool parse_fuse_wire_uri(const std::string &uri_utf8,
                         FuseWireOptions *opts_out,
                         std::string *error_out) {
    if (!opts_out || !is_fuse_wire_uri(uri_utf8)) {
        if (error_out) *error_out = "invalid fusewire:// URI";
        return false;
    }
    FuseWireOptions opts;
    std::string rest = uri_utf8.substr(11u);
    std::string query;
    const size_t qpos = rest.find('?');
    if (qpos != std::string::npos) {
        query = rest.substr(qpos + 1u);
        rest = rest.substr(0, qpos);
    }
    const size_t slash = rest.find('/');
    if (slash != std::string::npos) {
        rest = rest.substr(0, slash);
    }
    if (rest.empty()) {
        if (error_out) *error_out = "fusewire:// URI missing host:port";
        return false;
    }

    std::string host;
    std::string port_s;
    if (rest.front() == '[') {
        const size_t rb = rest.find(']');
        if (rb == std::string::npos || rb + 2u > rest.size() || rest[rb + 1u] != ':') {
            if (error_out) *error_out = "invalid IPv6 host:port in fusewire:// URI";
            return false;
        }
        host = rest.substr(1u, rb - 1u);
        port_s = rest.substr(rb + 2u);
    } else {
        const size_t colon = rest.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1u >= rest.size()) {
            if (error_out) *error_out = "fusewire:// URI requires explicit host:port";
            return false;
        }
        host = rest.substr(0, colon);
        port_s = rest.substr(colon + 1u);
    }

    char *end = nullptr;
    const unsigned long pval = std::strtoul(port_s.c_str(), &end, 10);
    if (!end || *end != '\0' || pval == 0 || pval > 65535ul) {
        if (error_out) *error_out = "invalid TCP port in fusewire:// URI";
        return false;
    }
    opts.host = host;
    opts.port = static_cast<uint16_t>(pval);

    size_t pos = 0;
    while (pos <= query.size() && !query.empty()) {
        const size_t amp = query.find('&', pos);
        const std::string item = (amp == std::string::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        const size_t eq = item.find('=');
        if (eq != std::string::npos) {
            const std::string k = percent_decode(item.substr(0, eq));
            const std::string v = percent_decode(item.substr(eq + 1u));
            if (k == "token") {
                opts.auth_token = v;
            } else if (k == "timeout_ms") {
                const unsigned long t = std::strtoul(v.c_str(), nullptr, 10);
                if (t > 0) opts.io_timeout_ms = static_cast<uint32_t>(t);
            } else if (k == "ro") {
                opts.read_only = (v == "1" || v == "true");
            } else if (k == "readdirplus") {
                opts.prefer_readdirplus = !(v == "0" || v == "false");
            }
        }
        if (amp == std::string::npos) break;
        pos = amp + 1u;
    }

    *opts_out = std::move(opts);
    return true;
}

// ---------------------------------------------------------------------------
// FuseWirePosixFs Lifecycle & Transport
// ---------------------------------------------------------------------------

FuseWirePosixFs::FuseWirePosixFs(FuseWireOptions opts)
    : opts_(std::move(opts)) {
    use_readdirplus_.store(opts_.prefer_readdirplus, std::memory_order_relaxed);
    path_to_node_[""] = kFuseRootId;
    NodeEntry root{};
    root.nodeid = kFuseRootId;
    root.nlookup = 1ULL;
    nodes_[kFuseRootId] = root;
}

FuseWirePosixFs::~FuseWirePosixFs() {
    disconnect();
}

void FuseWirePosixFs::set_error(const std::string &msg) {
    std::lock_guard<std::mutex> lk(err_mu_);
    last_error_ = msg;
}

std::string FuseWirePosixFs::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

FuseWireStats FuseWirePosixFs::stats() const {
    std::lock_guard<std::mutex> lk(stats_mu_);
    return stats_;
}

std::string FuseWirePosixFs::root_utf8() const {
    return "fusewire://" + opts_.host + ":" + std::to_string(opts_.port);
}

bool FuseWirePosixFs::connect(std::string *error_out) {
    disconnect();
    if (opts_.host.empty() || opts_.port == 0) {
        set_error("fusewire: host and port are required");
        if (error_out) *error_out = last_error();
        return false;
    }

    sock_ = connect_tcp_socket(opts_.host, opts_.port, opts_.connect_timeout_ms);
    if (sock_ < 0) {
        set_error("fusewire: failed to connect to " + opts_.host + ":" + std::to_string(opts_.port));
        if (error_out) *error_out = last_error();
        return false;
    }

    if (!opts_.auth_token.empty()) {
        const std::string auth_line = "PLYFS-FUSE-WIRE-AUTH " + opts_.auth_token + "\n";
        if (!send_exact(sock_, auth_line.data(), auth_line.size())) {
            shutdown_and_close_sock(sock_);
            sock_ = -1;
            set_error("fusewire: failed to send auth token");
            if (error_out) *error_out = last_error();
            return false;
        }
    }

    stop_reader_.store(false, std::memory_order_release);
    connected_.store(true, std::memory_order_release);
    reader_thread_ = std::thread(&FuseWirePosixFs::reader_loop, this);

    // Perform standard Linux FUSE_INIT 7.31 negotiation
    constexpr uint32_t kFuseDontMask = (1u << 6);
    FuseInitIn init_in{};
    init_in.major = kFuseKernelVersion;
    init_in.minor = kFuseKernelMinorVersion;
    init_in.max_readahead = opts_.max_readahead;
    init_in.flags = kFuseAsyncRead | kFuseBigWrites | kFuseAtomicOTrunc |
                    kFuseDontMask | kFuseAutoInvalData | kFuseParallelDirops |
                    (opts_.prefer_readdirplus ? (kFuseDoReaddirplus | kFuseReaddirplusAuto) : 0u);

    std::vector<uint8_t> reply;
    const int rc = send_request(kFuseInit, 0ULL, &init_in, sizeof(init_in), &reply);
    if (rc != 0 || reply.size() < 24u) {
        const std::string msg = "fusewire: FUSE_INIT failed (errno=" + std::to_string(rc) +
                                ", reply_len=" + std::to_string(reply.size()) + ")";
        set_error(msg);
        if (error_out) *error_out = msg;
        disconnect();
        return false;
    }

    FuseInitOut init_out{};
    const size_t copy_n = (std::min)(reply.size(), sizeof(init_out));
    std::memcpy(&init_out, reply.data(), copy_n);
    if (init_out.major != kFuseKernelVersion) {
        const std::string msg = "fusewire: unsupported FUSE major version " + std::to_string(init_out.major);
        set_error(msg);
        if (error_out) *error_out = msg;
        disconnect();
        return false;
    }

    peer_major_ = init_out.major;
    peer_minor_ = init_out.minor;
    peer_flags_ = init_out.flags;
    peer_max_write_ = (init_out.max_write >= 4096u)
        ? (std::min)(init_out.max_write, opts_.max_write)
        : (std::min)(4096u, opts_.max_write);
    const bool rdp = opts_.prefer_readdirplus && ((peer_flags_ & kFuseDoReaddirplus) != 0u);
    use_readdirplus_.store(rdp, std::memory_order_relaxed);

    {
        std::lock_guard<std::mutex> lk(stats_mu_);
        stats_.peer_major = peer_major_;
        stats_.peer_minor = peer_minor_;
        stats_.peer_max_write = peer_max_write_;
        stats_.negotiated_readdirplus = rdp;
    }

    return true;
}

void FuseWirePosixFs::forget_all_nodes() {
    std::vector<FuseForgetOne> batch;
    {
        std::lock_guard<std::mutex> lk(dentry_mu_);
        for (const auto &kv : nodes_) {
            if (kv.first != kFuseRootId && kv.second.nlookup > 0) {
                FuseForgetOne one{};
                one.nodeid = kv.first;
                one.nlookup = kv.second.nlookup;
                batch.push_back(one);
            }
        }
        path_to_node_.clear();
        path_to_node_[""] = kFuseRootId;
        nodes_.clear();
        NodeEntry root{};
        root.nodeid = kFuseRootId;
        root.nlookup = 1ULL;
        nodes_[kFuseRootId] = root;
    }

    if (batch.empty() || !connected_.load(std::memory_order_acquire)) return;

    if (use_batch_forget_.load(std::memory_order_relaxed) && batch.size() > 1u) {
        std::vector<uint8_t> payload(sizeof(FuseBatchForgetIn) + batch.size() * sizeof(FuseForgetOne));
        FuseBatchForgetIn hdr{};
        hdr.count = static_cast<uint32_t>(batch.size());
        std::memcpy(payload.data(), &hdr, sizeof(hdr));
        std::memcpy(payload.data() + sizeof(hdr), batch.data(), batch.size() * sizeof(FuseForgetOne));
        if (send_oneway(kFuseBatchForget, 0ULL, payload.data(), payload.size())) {
            std::lock_guard<std::mutex> slk(stats_mu_);
            stats_.forgets_sent += batch.size();
            return;
        }
    }

    for (const auto &one : batch) {
        FuseForgetIn fi{};
        fi.nlookup = one.nlookup;
        if (send_oneway(kFuseForget, one.nodeid, &fi, sizeof(fi))) {
            std::lock_guard<std::mutex> slk(stats_mu_);
            stats_.forgets_sent += 1ULL;
        }
    }
}

void FuseWirePosixFs::disconnect() {
    const bool was_connected = connected_.load(std::memory_order_acquire);
    if (was_connected) {
        forget_all_nodes();
        std::vector<uint8_t> dummy;
        (void)send_request(kFuseDestroy, 0ULL, nullptr, 0u, &dummy);
    }

    connected_.store(false, std::memory_order_release);
    stop_reader_.store(true, std::memory_order_release);
    fail_all_pending(-EIO);

    const int64_t s = sock_;
    sock_ = -1;
    if (s >= 0) {
        shutdown_and_close_sock(s);
    }
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
}

void FuseWirePosixFs::fail_all_pending(int32_t wire_err) {
    std::unordered_map<uint64_t, std::shared_ptr<PendingCall>> moved;
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        moved.swap(pending_);
    }
    for (auto &kv : moved) {
        auto &call = kv.second;
        std::lock_guard<std::mutex> clk(call->mu);
        call->wire_error = wire_err;
        call->done = true;
        call->cv.notify_all();
    }
}

void FuseWirePosixFs::reader_loop() {
    while (!stop_reader_.load(std::memory_order_acquire)) {
        FuseOutHeader out_hdr{};
        if (!recv_exact(sock_, &out_hdr, sizeof(out_hdr))) {
            break;
        }
        if (out_hdr.len < sizeof(FuseOutHeader) || out_hdr.len > kMaxWireFrameBytes) {
            set_error("fusewire: malformed FuseOutHeader length " + std::to_string(out_hdr.len));
            break;
        }
        const size_t body_len = static_cast<size_t>(out_hdr.len) - sizeof(FuseOutHeader);
        std::vector<uint8_t> body(body_len);
        if (body_len > 0 && !recv_exact(sock_, body.data(), body_len)) {
            break;
        }
        {
            std::lock_guard<std::mutex> slk(stats_mu_);
            stats_.responses_received += 1ULL;
        }

        if (out_hdr.unique == 0ULL) {
            handle_unsolicited_notify(out_hdr.error, body);
            continue;
        }

        std::shared_ptr<PendingCall> call;
        {
            std::lock_guard<std::mutex> lk(pending_mu_);
            auto it = pending_.find(out_hdr.unique);
            if (it != pending_.end()) {
                call = std::move(it->second);
                pending_.erase(it);
            }
        }
        if (call) {
            std::lock_guard<std::mutex> clk(call->mu);
            call->wire_error = out_hdr.error;
            call->reply_body = std::move(body);
            call->done = true;
            call->cv.notify_one();
        }
    }
    connected_.store(false, std::memory_order_release);
    fail_all_pending(-EIO);
}

void FuseWirePosixFs::handle_unsolicited_notify(int32_t notify_code,
                                                const std::vector<uint8_t> &body) {
    {
        std::lock_guard<std::mutex> slk(stats_mu_);
        stats_.notifications_received += 1ULL;
    }

    auto invalidate_parent_entry = [&](uint64_t parent_id,
                                       const std::string &name,
                                       uint64_t child_id_opt) {
        if (name.empty()) return;
        std::vector<std::string> targets;
        {
            std::lock_guard<std::mutex> lk(dentry_mu_);
            if (parent_id == kFuseRootId) {
                targets.push_back(name);
            }
            for (const auto &kv : path_to_node_) {
                if (kv.second == parent_id) {
                    targets.push_back(kv.first.empty() ? name : (kv.first + "/" + name));
                }
            }
            if (child_id_opt != 0ULL) {
                auto nit = nodes_.find(child_id_opt);
                if (nit != nodes_.end()) {
                    nit->second.attr_expire_ns = 0LL;
                    nit->second.has_stat = false;
                }
            }
        }
        for (const auto &t : targets) {
            invalidate_subtree(t);
        }
    };

    if (notify_code == kFuseNotifyInvalInode) {
        if (body.size() < sizeof(FuseNotifyInvalInodeOut)) return;
        FuseNotifyInvalInodeOut no{};
        std::memcpy(&no, body.data(), sizeof(no));
        std::lock_guard<std::mutex> lk(dentry_mu_);
        auto nit = nodes_.find(no.ino);
        if (nit != nodes_.end()) {
            nit->second.attr_expire_ns = 0LL;
            nit->second.has_stat = false;
        }
        return;
    }

    if (notify_code == kFuseNotifyInvalEntry) {
        if (body.size() < sizeof(FuseNotifyInvalEntryOut)) return;
        FuseNotifyInvalEntryOut ne{};
        std::memcpy(&ne, body.data(), sizeof(ne));
        const size_t avail = body.size() - sizeof(ne);
        const size_t nlen = (std::min<size_t>)(ne.namelen, avail);
        std::string name(reinterpret_cast<const char *>(body.data() + sizeof(ne)), nlen);
        while (!name.empty() && name.back() == '\0') name.pop_back();
        invalidate_parent_entry(ne.parent, name, 0ULL);
        return;
    }

    if (notify_code == kFuseNotifyDelete) {
        if (body.size() < sizeof(FuseNotifyDeleteOut)) return;
        FuseNotifyDeleteOut nd{};
        std::memcpy(&nd, body.data(), sizeof(nd));
        const size_t avail = body.size() - sizeof(nd);
        const size_t nlen = (std::min<size_t>)(nd.namelen, avail);
        std::string name(reinterpret_cast<const char *>(body.data() + sizeof(nd)), nlen);
        while (!name.empty() && name.back() == '\0') name.pop_back();
        invalidate_parent_entry(nd.parent, name, nd.child);
        return;
    }
}

bool FuseWirePosixFs::send_oneway(uint32_t opcode,
                                  uint64_t nodeid,
                                  const void *payload,
                                  size_t payload_len) {
    if (!connected_.load(std::memory_order_acquire) || sock_ < 0) return false;
    const size_t total = sizeof(FuseInHeader) + payload_len;
    if (total > kMaxWireFrameBytes) return false;

    FuseInHeader hdr{};
    hdr.len = static_cast<uint32_t>(total);
    hdr.opcode = opcode;
    hdr.unique = next_unique_.fetch_add(1ULL, std::memory_order_relaxed);
    hdr.nodeid = nodeid;
    hdr.uid = opts_.uid;
    hdr.gid = opts_.gid;
    hdr.pid = opts_.pid;

    std::vector<uint8_t> frame(total);
    std::memcpy(frame.data(), &hdr, sizeof(hdr));
    if (payload_len > 0 && payload) {
        std::memcpy(frame.data() + sizeof(hdr), payload, payload_len);
    }

    std::lock_guard<std::mutex> slk(send_mu_);
    if (!connected_.load(std::memory_order_acquire) || sock_ < 0) return false;
    const bool ok = send_exact(sock_, frame.data(), frame.size());
    if (ok) {
        std::lock_guard<std::mutex> stlk(stats_mu_);
        stats_.requests_sent += 1ULL;
    }
    return ok;
}

int FuseWirePosixFs::send_request(uint32_t opcode,
                                  uint64_t nodeid,
                                  const void *payload,
                                  size_t payload_len,
                                  std::vector<uint8_t> *reply_out) {
    if (reply_out) reply_out->clear();
    if (!connected_.load(std::memory_order_acquire) || sock_ < 0) return EIO;
    const size_t total = sizeof(FuseInHeader) + payload_len;
    if (total > kMaxWireFrameBytes) return EMSGSIZE;

    const uint64_t unique = next_unique_.fetch_add(1ULL, std::memory_order_relaxed);
    auto call = std::make_shared<PendingCall>();
    {
        std::lock_guard<std::mutex> plk(pending_mu_);
        pending_[unique] = call;
    }

    FuseInHeader hdr{};
    hdr.len = static_cast<uint32_t>(total);
    hdr.opcode = opcode;
    hdr.unique = unique;
    hdr.nodeid = nodeid;
    hdr.uid = opts_.uid;
    hdr.gid = opts_.gid;
    hdr.pid = opts_.pid;

    std::vector<uint8_t> frame(total);
    std::memcpy(frame.data(), &hdr, sizeof(hdr));
    if (payload_len > 0 && payload) {
        std::memcpy(frame.data() + sizeof(hdr), payload, payload_len);
    }

    bool sent = false;
    {
        std::lock_guard<std::mutex> slk(send_mu_);
        if (connected_.load(std::memory_order_acquire) && sock_ >= 0) {
            sent = send_exact(sock_, frame.data(), frame.size());
        }
    }
    if (!sent) {
        {
            std::lock_guard<std::mutex> plk(pending_mu_);
            pending_.erase(unique);
        }
        return EIO;
    }
    {
        std::lock_guard<std::mutex> stlk(stats_mu_);
        stats_.requests_sent += 1ULL;
    }

    std::unique_lock<std::mutex> clk(call->mu);
    const auto timeout = std::chrono::milliseconds(opts_.io_timeout_ms > 0 ? opts_.io_timeout_ms : 15000u);
    if (!call->cv.wait_for(clk, timeout, [&]() { return call->done; })) {
        {
            std::lock_guard<std::mutex> plk(pending_mu_);
            pending_.erase(unique);
        }
        return ETIMEDOUT;
    }

    if (call->wire_error != 0) {
        return linux_errno_to_host(call->wire_error);
    }
    if (reply_out) {
        *reply_out = std::move(call->reply_body);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Path <-> Inode Dentry Table & Lookup Accounting
// ---------------------------------------------------------------------------

void FuseWirePosixFs::record_lookup_locked(const std::string &rel, const FuseEntryOut &eo) {
    if (eo.nodeid == 0ULL) return;
    path_to_node_[rel] = eo.nodeid;
    auto &ne = nodes_[eo.nodeid];
    ne.nodeid = eo.nodeid;
    ne.generation = eo.generation;
    ne.nlookup += 1ULL;
    fuse_attr_to_posix(eo.attr, &ne.cached_stat);
    ne.has_stat = true;
    const int64_t ttl_ns = static_cast<int64_t>(eo.attr_valid) * 1000000000LL +
                           static_cast<int64_t>(eo.attr_valid_nsec);
    ne.attr_expire_ns = (ttl_ns > 0) ? (monotonic_now_ns() + ttl_ns) : 0LL;
}

void FuseWirePosixFs::invalidate_path(const std::string &rel) {
    std::lock_guard<std::mutex> lk(dentry_mu_);
    auto it = path_to_node_.find(rel);
    if (it != path_to_node_.end()) {
        auto nit = nodes_.find(it->second);
        if (nit != nodes_.end()) {
            nit->second.attr_expire_ns = 0LL;
            nit->second.has_stat = false;
        }
        if (!rel.empty()) {
            path_to_node_.erase(it);
        }
    }
}

void FuseWirePosixFs::invalidate_subtree(const std::string &rel_prefix) {
    std::lock_guard<std::mutex> lk(dentry_mu_);
    const std::string prefix_slash = rel_prefix.empty() ? std::string() : (rel_prefix + "/");
    for (auto it = path_to_node_.begin(); it != path_to_node_.end(); ) {
        if (it->first == rel_prefix ||
            (!prefix_slash.empty() && it->first.rfind(prefix_slash, 0) == 0)) {
            auto nit = nodes_.find(it->second);
            if (nit != nodes_.end()) {
                nit->second.attr_expire_ns = 0LL;
                nit->second.has_stat = false;
            }
            if (!it->first.empty()) {
                it = path_to_node_.erase(it);
                continue;
            }
        }
        ++it;
    }
}

int FuseWirePosixFs::lookup_child(uint64_t parent_id,
                                  const std::string &child_rel,
                                  const std::string &name,
                                  uint64_t *nodeid_out,
                                  plyfs::PosixStat *stat_out) {
    std::vector<uint8_t> reply;
    // FUSE_LOOKUP payload is NUL-terminated component name
    const int rc = send_request(kFuseLookup, parent_id, name.c_str(), name.size() + 1u, &reply);
    if (rc != 0) return rc;
    if (reply.size() < sizeof(FuseEntryOut)) return EIO;

    FuseEntryOut eo{};
    std::memcpy(&eo, reply.data(), sizeof(eo));
    if (eo.nodeid == 0ULL) return ENOENT;

    {
        std::lock_guard<std::mutex> lk(dentry_mu_);
        record_lookup_locked(child_rel, eo);
    }
    {
        std::lock_guard<std::mutex> slk(stats_mu_);
        stats_.lookups += 1ULL;
    }
    if (nodeid_out) *nodeid_out = eo.nodeid;
    if (stat_out) fuse_attr_to_posix(eo.attr, stat_out);
    return 0;
}

int FuseWirePosixFs::resolve_path(const char *path,
                                  uint64_t *nodeid_out,
                                  plyfs::PosixStat *stat_out) {
    const std::string rel = normalize_rel(path);
    if (rel.empty()) {
        if (nodeid_out) *nodeid_out = kFuseRootId;
        if (stat_out) {
            return getattr_node(kFuseRootId, 0ULL, false, stat_out);
        }
        return 0;
    }

    {
        std::lock_guard<std::mutex> lk(dentry_mu_);
        auto it = path_to_node_.find(rel);
        if (it != path_to_node_.end()) {
            const uint64_t nid = it->second;
            auto nit = nodes_.find(nid);
            if (!stat_out) {
                if (nodeid_out) *nodeid_out = nid;
                return 0;
            }
            if (nit != nodes_.end() && nit->second.has_stat &&
                nit->second.attr_expire_ns > monotonic_now_ns()) {
                if (nodeid_out) *nodeid_out = nid;
                *stat_out = nit->second.cached_stat;
                return 0;
            }
        }
    }

    // Walk path components from root, reusing cached prefixes where available
    uint64_t cur_id = kFuseRootId;
    std::string cur_rel;
    size_t pos = 0;
    plyfs::PosixStat last_st{};
    bool have_last_st = false;

    while (pos < rel.size()) {
        const size_t slash = rel.find('/', pos);
        const std::string comp = (slash == std::string::npos)
            ? rel.substr(pos)
            : rel.substr(pos, slash - pos);
        if (comp.empty()) {
            if (slash == std::string::npos) break;
            pos = slash + 1u;
            continue;
        }
        const std::string next_rel = cur_rel.empty() ? comp : (cur_rel + "/" + comp);
        const bool is_last = (slash == std::string::npos);

        uint64_t cached_next = 0ULL;
        if (!is_last) {
            std::lock_guard<std::mutex> lk(dentry_mu_);
            auto it = path_to_node_.find(next_rel);
            if (it != path_to_node_.end()) cached_next = it->second;
        }

        if (cached_next != 0ULL) {
            cur_id = cached_next;
            have_last_st = false;
        } else {
            uint64_t next_id = 0ULL;
            const int rc = lookup_child(cur_id, next_rel, comp, &next_id, &last_st);
            if (rc != 0) return rc;
            cur_id = next_id;
            have_last_st = true;
        }
        cur_rel = next_rel;
        if (slash == std::string::npos) break;
        pos = slash + 1u;
    }

    if (nodeid_out) *nodeid_out = cur_id;
    if (stat_out) {
        if (have_last_st) {
            *stat_out = last_st;
            return 0;
        }
        return getattr_node(cur_id, 0ULL, false, stat_out);
    }
    return 0;
}

int FuseWirePosixFs::resolve_parent_and_name(const char *path,
                                             uint64_t *parent_id_out,
                                             std::string *parent_rel_out,
                                             std::string *name_out) {
    const std::string rel = normalize_rel(path);
    if (rel.empty()) return EINVAL;
    const size_t slash = rel.rfind('/');
    const std::string parent_rel = (slash == std::string::npos) ? std::string() : rel.substr(0, slash);
    const std::string name = (slash == std::string::npos) ? rel : rel.substr(slash + 1u);
    if (name.empty() || name == "." || name == "..") return EINVAL;

    uint64_t pid = kFuseRootId;
    if (!parent_rel.empty()) {
        const int rc = resolve_path(parent_rel.c_str(), &pid, nullptr);
        if (rc != 0) return rc;
    }
    if (parent_id_out) *parent_id_out = pid;
    if (parent_rel_out) *parent_rel_out = parent_rel;
    if (name_out) *name_out = name;
    return 0;
}

int FuseWirePosixFs::getattr_node(uint64_t nodeid, uint64_t fh, bool has_fh, plyfs::PosixStat *out) {
    FuseGetattrIn in{};
    in.getattr_flags = has_fh ? kFuseGetattrFh : 0u;
    in.fh = fh;
    std::vector<uint8_t> reply;
    const int rc = send_request(kFuseGetattr, nodeid, &in, sizeof(in), &reply);
    if (rc != 0) return rc;
    if (reply.size() < sizeof(FuseAttrOut)) return EIO;

    FuseAttrOut ao{};
    std::memcpy(&ao, reply.data(), sizeof(ao));
    fuse_attr_to_posix(ao.attr, out);

    {
        std::lock_guard<std::mutex> lk(dentry_mu_);
        auto it = nodes_.find(nodeid);
        if (it != nodes_.end()) {
            it->second.cached_stat = *out;
            it->second.has_stat = true;
            const int64_t ttl_ns = static_cast<int64_t>(ao.attr_valid) * 1000000000LL +
                                   static_cast<int64_t>(ao.attr_valid_nsec);
            it->second.attr_expire_ns = (ttl_ns > 0) ? (monotonic_now_ns() + ttl_ns) : 0LL;
        }
    }
    return 0;
}

int FuseWirePosixFs::setattr_node(uint64_t nodeid, const FuseSetattrIn &in, plyfs::PosixStat *out) {
    std::vector<uint8_t> reply;
    const int rc = send_request(kFuseSetattr, nodeid, &in, sizeof(in), &reply);
    if (rc != 0) return rc;
    if (reply.size() < sizeof(FuseAttrOut)) return EIO;
    FuseAttrOut ao{};
    std::memcpy(&ao, reply.data(), sizeof(ao));
    plyfs::PosixStat st{};
    fuse_attr_to_posix(ao.attr, &st);
    {
        std::lock_guard<std::mutex> lk(dentry_mu_);
        auto it = nodes_.find(nodeid);
        if (it != nodes_.end()) {
            it->second.cached_stat = st;
            it->second.has_stat = true;
            it->second.attr_expire_ns = 0LL;
        }
    }
    if (out) *out = st;
    return 0;
}

// ---------------------------------------------------------------------------
// PosixFsOps Methods
// ---------------------------------------------------------------------------

int FuseWirePosixFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!out) return EINVAL;
    uint64_t nid = 0ULL;
    const int rc = resolve_path(path, &nid, out);
    return rc;
}

int FuseWirePosixFs::open(const char *path, bool writeable, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (writeable && opts_.read_only) return EROFS;

    uint64_t nid = 0ULL;
    int rc = resolve_path(path, &nid, nullptr);
    if (rc != 0) return rc;

    FuseOpenIn in{};
    in.flags = writeable ? kLinuxORdwr : kLinuxORdonly;
    std::vector<uint8_t> reply;
    rc = send_request(kFuseOpen, nid, &in, sizeof(in), &reply);
    if (rc != 0) return rc;
    if (reply.size() < sizeof(FuseOpenOut)) return EIO;

    FuseOpenOut oo{};
    std::memcpy(&oo, reply.data(), sizeof(oo));
    auto *h = new OpenHandle();
    h->nodeid = nid;
    h->fh = oo.fh;
    h->open_flags = in.flags;
    h->rel_path = normalize_rel(path);
    h->writable = writeable;
    *fh_out = h;
    return 0;
}

int FuseWirePosixFs::create(const char *path, uint32_t mode, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (opts_.read_only) return EROFS;

    uint64_t parent_id = 0ULL;
    std::string parent_rel, name;
    int rc = resolve_parent_and_name(path, &parent_id, &parent_rel, &name);
    if (rc != 0) return rc;

    const std::string child_rel = parent_rel.empty() ? name : (parent_rel + "/" + name);
    const uint32_t eff_mode = S_IFREG | ((mode & 07777u) ? (mode & 07777u) : 0644u);

    if (use_create_.load(std::memory_order_relaxed)) {
        std::vector<uint8_t> payload(sizeof(FuseCreateIn) + name.size() + 1u);
        FuseCreateIn ci{};
        ci.flags = kLinuxORdwr | kLinuxOCreat | kLinuxOTrunc;
        ci.mode = eff_mode;
        ci.umask = 0u;
        std::memcpy(payload.data(), &ci, sizeof(ci));
        std::memcpy(payload.data() + sizeof(ci), name.c_str(), name.size() + 1u);

        std::vector<uint8_t> reply;
        rc = send_request(kFuseCreate, parent_id, payload.data(), payload.size(), &reply);
        if (rc == 0) {
            if (reply.size() < sizeof(FuseEntryOut) + sizeof(FuseOpenOut)) return EIO;
            FuseEntryOut eo{};
            FuseOpenOut oo{};
            std::memcpy(&eo, reply.data(), sizeof(eo));
            std::memcpy(&oo, reply.data() + sizeof(eo), sizeof(oo));
            {
                std::lock_guard<std::mutex> lk(dentry_mu_);
                record_lookup_locked(child_rel, eo);
            }
            auto *h = new OpenHandle();
            h->nodeid = eo.nodeid;
            h->fh = oo.fh;
            h->open_flags = ci.flags;
            h->rel_path = child_rel;
            h->writable = true;
            *fh_out = h;
            return 0;
        }
        if (rc == ENOSYS) {
            use_create_.store(false, std::memory_order_relaxed);
        } else {
            return rc;
        }
    }

    // Fallback: FUSE_MKNOD + FUSE_OPEN
    std::vector<uint8_t> mknod_pay(sizeof(FuseMknodIn) + name.size() + 1u);
    FuseMknodIn mi{};
    mi.mode = eff_mode;
    mi.rdev = 0u;
    mi.umask = 0u;
    std::memcpy(mknod_pay.data(), &mi, sizeof(mi));
    std::memcpy(mknod_pay.data() + sizeof(mi), name.c_str(), name.size() + 1u);

    std::vector<uint8_t> mreply;
    rc = send_request(kFuseMknod, parent_id, mknod_pay.data(), mknod_pay.size(), &mreply);
    if (rc != 0) return rc;
    if (mreply.size() < sizeof(FuseEntryOut)) return EIO;
    FuseEntryOut eo{};
    std::memcpy(&eo, mreply.data(), sizeof(eo));
    {
        std::lock_guard<std::mutex> lk(dentry_mu_);
        record_lookup_locked(child_rel, eo);
    }
    return open(path, true, fh_out);
}

int FuseWirePosixFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh) return EBADF;
    if (size == 0) return 0;
    auto *h = static_cast<OpenHandle *>(fh);

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t total_read = 0;
    const size_t max_chunk = (std::max<size_t>)(4096u, opts_.max_readahead);

    while (total_read < size) {
        const size_t want = (std::min)(size - total_read, max_chunk);
        FuseReadIn in{};
        in.fh = h->fh;
        in.offset = offset + total_read;
        in.size = static_cast<uint32_t>(want);
        in.flags = h->open_flags;

        std::vector<uint8_t> reply;
        const int rc = send_request(kFuseRead, h->nodeid, &in, sizeof(in), &reply);
        if (rc != 0) {
            if (bytes_read) *bytes_read = total_read;
            return total_read > 0 ? 0 : rc;
        }
        const size_t got = (std::min)(reply.size(), want);
        if (got == 0) break;
        std::memcpy(dst + total_read, reply.data(), got);
        total_read += got;
        if (got < want) break; // EOF
    }

    if (bytes_read) *bytes_read = total_read;
    {
        std::lock_guard<std::mutex> slk(stats_mu_);
        stats_.bytes_read += total_read;
    }
    return 0;
}

int FuseWirePosixFs::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (bytes_written) *bytes_written = 0;
    if (!fh) return EBADF;
    if (opts_.read_only) return EROFS;
    if (size == 0) return 0;
    auto *h = static_cast<OpenHandle *>(fh);

    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t total_written = 0;
    const size_t max_chunk = (std::max<size_t>)(4096u, peer_max_write_);

    while (total_written < size) {
        const size_t chunk = (std::min)(size - total_written, max_chunk);
        std::vector<uint8_t> payload(sizeof(FuseWriteIn) + chunk);
        FuseWriteIn in{};
        in.fh = h->fh;
        in.offset = offset + total_written;
        in.size = static_cast<uint32_t>(chunk);
        in.flags = h->open_flags;
        std::memcpy(payload.data(), &in, sizeof(in));
        std::memcpy(payload.data() + sizeof(in), src + total_written, chunk);

        std::vector<uint8_t> reply;
        const int rc = send_request(kFuseWrite, h->nodeid, payload.data(), payload.size(), &reply);
        if (rc != 0) {
            if (bytes_written) *bytes_written = total_written;
            return total_written > 0 ? 0 : rc;
        }
        if (reply.size() < sizeof(FuseWriteOut)) return EIO;
        FuseWriteOut wo{};
        std::memcpy(&wo, reply.data(), sizeof(wo));
        const size_t wrote = (std::min<size_t>)(wo.size, chunk);
        total_written += wrote;
        if (wrote < chunk) break;
    }

    // Invalidate cached attr size/mtime for this node
    {
        std::lock_guard<std::mutex> lk(dentry_mu_);
        auto it = nodes_.find(h->nodeid);
        if (it != nodes_.end()) {
            it->second.attr_expire_ns = 0LL;
            it->second.has_stat = false;
        }
    }
    if (bytes_written) *bytes_written = total_written;
    {
        std::lock_guard<std::mutex> slk(stats_mu_);
        stats_.bytes_written += total_written;
    }
    return 0;
}

int FuseWirePosixFs::flush(void *fh) {
    if (!fh) return EBADF;
    auto *h = static_cast<OpenHandle *>(fh);
    FuseFlushIn in{};
    in.fh = h->fh;
    std::vector<uint8_t> reply;
    const int rc = send_request(kFuseFlush, h->nodeid, &in, sizeof(in), &reply);
    return (rc == ENOSYS) ? 0 : rc;
}

int FuseWirePosixFs::fsync(void *fh, bool datasync) {
    if (!fh) return EBADF;
    auto *h = static_cast<OpenHandle *>(fh);
    FuseFsyncIn in{};
    in.fh = h->fh;
    in.fsync_flags = datasync ? 1u : 0u;
    std::vector<uint8_t> reply;
    const int rc = send_request(kFuseFsync, h->nodeid, &in, sizeof(in), &reply);
    return (rc == ENOSYS) ? 0 : rc;
}

int FuseWirePosixFs::close(void *fh) {
    if (!fh) return 0;
    std::unique_ptr<OpenHandle> h(static_cast<OpenHandle *>(fh));
    FuseReleaseIn in{};
    in.fh = h->fh;
    in.flags = h->open_flags;
    std::vector<uint8_t> reply;
    const int rc = send_request(kFuseRelease, h->nodeid, &in, sizeof(in), &reply);
    return (rc == ENOSYS) ? 0 : rc;
}

int FuseWirePosixFs::readdir_impl(uint64_t dir_nodeid,
                                  const std::string &dir_rel,
                                  uint64_t dir_fh,
                                  bool use_plus,
                                  std::vector<plyfs::PosixDirEntry> *out) {
    out->clear();
    uint64_t offset = 0ULL;
    constexpr uint32_t kReadDirBuf = 65536u;

    for (uint32_t page = 0; page < 10000u; ++page) {
        FuseReadIn in{};
        in.fh = dir_fh;
        in.offset = offset;
        in.size = kReadDirBuf;

        std::vector<uint8_t> reply;
        const int rc = send_request(use_plus ? kFuseReaddirplus : kFuseReaddir,
                                    dir_nodeid, &in, sizeof(in), &reply);
        if (rc != 0) return rc;
        if (reply.empty()) break;

        size_t pos = 0;
        uint64_t next_off = offset;
        bool advanced = false;

        if (use_plus) {
            while (pos + sizeof(FuseDirentplus) <= reply.size()) {
                FuseDirentplus dp{};
                std::memcpy(&dp, reply.data() + pos, sizeof(dp));
                const size_t name_off = pos + sizeof(FuseDirentplus);
                if (name_off + dp.dirent.namelen > reply.size()) break;
                const std::string name(reinterpret_cast<const char *>(reply.data() + name_off),
                                       dp.dirent.namelen);
                const size_t step = fuse_dirent_align(sizeof(FuseDirentplus) + dp.dirent.namelen);
                pos += step;
                next_off = dp.dirent.off;
                advanced = true;

                if (name.empty() || name == "." || name == "..") continue;

                plyfs::PosixDirEntry de{};
                de.name = name;
                de.ino = dp.dirent.ino;
                if (dp.entry_out.nodeid != 0ULL) {
                    const std::string child_rel = dir_rel.empty() ? name : (dir_rel + "/" + name);
                    {
                        std::lock_guard<std::mutex> lk(dentry_mu_);
                        record_lookup_locked(child_rel, dp.entry_out);
                    }
                    plyfs::PosixStat st{};
                    fuse_attr_to_posix(dp.entry_out.attr, &st);
                    de.ino = st.ino ? st.ino : dp.dirent.ino;
                    de.mode = st.mode;
                    de.size = st.size;
                    de.atime_ns = st.atime_ns;
                    de.mtime_ns = st.mtime_ns;
                    de.ctime_ns = st.ctime_ns;
                    de.is_dir = st.is_dir;
                } else {
                    const std::string child_rel = dir_rel.empty() ? name : (dir_rel + "/" + name);
                    plyfs::PosixStat st{};
                    bool have_stat = false;
                    {
                        std::lock_guard<std::mutex> lk(dentry_mu_);
                        auto it = path_to_node_.find(child_rel);
                        if (it != path_to_node_.end()) {
                            auto nit = nodes_.find(it->second);
                            if (nit != nodes_.end() && nit->second.has_stat &&
                                nit->second.attr_expire_ns > monotonic_now_ns()) {
                                st = nit->second.cached_stat;
                                have_stat = true;
                            }
                        }
                    }
                    if (!have_stat && lookup_child(dir_nodeid, child_rel, name, nullptr, &st) == 0) {
                        have_stat = true;
                    }
                    if (have_stat) {
                        de.ino = st.ino ? st.ino : dp.dirent.ino;
                        de.mode = st.mode;
                        de.size = st.size;
                        de.atime_ns = st.atime_ns;
                        de.mtime_ns = st.mtime_ns;
                        de.ctime_ns = st.ctime_ns;
                        de.is_dir = st.is_dir;
                    } else {
                        de.is_dir = (dp.dirent.type == 4u);
                        de.mode = (dp.dirent.type << 12u) | (de.is_dir ? 0755u : 0644u);
                    }
                }
                out->push_back(std::move(de));
            }
        } else {
            while (pos + sizeof(FuseDirent) <= reply.size()) {
                FuseDirent d{};
                std::memcpy(&d, reply.data() + pos, sizeof(d));
                const size_t name_off = pos + sizeof(FuseDirent);
                if (name_off + d.namelen > reply.size()) break;
                const std::string name(reinterpret_cast<const char *>(reply.data() + name_off),
                                       d.namelen);
                const size_t step = fuse_dirent_align(sizeof(FuseDirent) + d.namelen);
                pos += step;
                next_off = d.off;
                advanced = true;

                if (name.empty() || name == "." || name == "..") continue;

                plyfs::PosixDirEntry de{};
                de.name = name;
                de.ino = d.ino;
                const std::string child_rel = dir_rel.empty() ? name : (dir_rel + "/" + name);
                plyfs::PosixStat st{};
                bool have_stat = false;
                {
                    std::lock_guard<std::mutex> lk(dentry_mu_);
                    auto it = path_to_node_.find(child_rel);
                    if (it != path_to_node_.end()) {
                        auto nit = nodes_.find(it->second);
                        if (nit != nodes_.end() && nit->second.has_stat &&
                            nit->second.attr_expire_ns > monotonic_now_ns()) {
                            st = nit->second.cached_stat;
                            have_stat = true;
                        }
                    }
                }
                if (!have_stat && lookup_child(dir_nodeid, child_rel, name, nullptr, &st) == 0) {
                    have_stat = true;
                }
                if (have_stat) {
                    de.ino = st.ino ? st.ino : d.ino;
                    de.mode = st.mode;
                    de.size = st.size;
                    de.atime_ns = st.atime_ns;
                    de.mtime_ns = st.mtime_ns;
                    de.ctime_ns = st.ctime_ns;
                    de.is_dir = st.is_dir;
                } else {
                    de.is_dir = (d.type == 4u);
                    de.mode = (d.type << 12u) | (de.is_dir ? 0755u : 0644u);
                }
                out->push_back(std::move(de));
            }
        }

        if (!advanced || next_off == offset) break;
        offset = next_off;
    }
    return 0;
}

int FuseWirePosixFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!out) return EINVAL;
    out->clear();
    const std::string dir_rel = normalize_rel(path);
    uint64_t dir_id = 0ULL;
    int rc = resolve_path(path, &dir_id, nullptr);
    if (rc != 0) return rc;

    FuseOpenIn oin{};
    oin.flags = kLinuxORdonly;
    std::vector<uint8_t> oreply;
    uint64_t dir_fh = 0ULL;
    bool opened_dir = false;
    rc = send_request(kFuseOpendir, dir_id, &oin, sizeof(oin), &oreply);
    if (rc == 0 && oreply.size() >= sizeof(FuseOpenOut)) {
        FuseOpenOut oo{};
        std::memcpy(&oo, oreply.data(), sizeof(oo));
        dir_fh = oo.fh;
        opened_dir = true;
    } else if (rc != ENOSYS) {
        return rc;
    }

    bool try_plus = use_readdirplus_.load(std::memory_order_relaxed);
    rc = readdir_impl(dir_id, dir_rel, dir_fh, try_plus, out);
    if (try_plus && (rc == ENOSYS || rc == ENOTSUP)) {
        use_readdirplus_.store(false, std::memory_order_relaxed);
        rc = readdir_impl(dir_id, dir_rel, dir_fh, false, out);
    }

    if (opened_dir) {
        FuseReleaseIn rin{};
        rin.fh = dir_fh;
        std::vector<uint8_t> rreply;
        (void)send_request(kFuseReleasedir, dir_id, &rin, sizeof(rin), &rreply);
    }
    return rc;
}

int FuseWirePosixFs::mkdir(const char *path, uint32_t mode) {
    if (opts_.read_only) return EROFS;
    uint64_t parent_id = 0ULL;
    std::string parent_rel, name;
    int rc = resolve_parent_and_name(path, &parent_id, &parent_rel, &name);
    if (rc != 0) return rc;

    std::vector<uint8_t> payload(sizeof(FuseMkdirIn) + name.size() + 1u);
    FuseMkdirIn in{};
    in.mode = (mode & 07777u) ? (mode & 07777u) : 0755u;
    in.umask = 0u;
    std::memcpy(payload.data(), &in, sizeof(in));
    std::memcpy(payload.data() + sizeof(in), name.c_str(), name.size() + 1u);

    std::vector<uint8_t> reply;
    rc = send_request(kFuseMkdir, parent_id, payload.data(), payload.size(), &reply);
    if (rc != 0) return rc;
    if (reply.size() >= sizeof(FuseEntryOut)) {
        FuseEntryOut eo{};
        std::memcpy(&eo, reply.data(), sizeof(eo));
        const std::string child_rel = parent_rel.empty() ? name : (parent_rel + "/" + name);
        std::lock_guard<std::mutex> lk(dentry_mu_);
        record_lookup_locked(child_rel, eo);
    }
    return 0;
}

int FuseWirePosixFs::unlink(const char *path) {
    if (opts_.read_only) return EROFS;
    uint64_t parent_id = 0ULL;
    std::string parent_rel, name;
    int rc = resolve_parent_and_name(path, &parent_id, &parent_rel, &name);
    if (rc != 0) return rc;

    std::vector<uint8_t> reply;
    rc = send_request(kFuseUnlink, parent_id, name.c_str(), name.size() + 1u, &reply);
    if (rc == 0) {
        const std::string child_rel = parent_rel.empty() ? name : (parent_rel + "/" + name);
        invalidate_path(child_rel);
    }
    return rc;
}

int FuseWirePosixFs::rmdir(const char *path) {
    if (opts_.read_only) return EROFS;
    uint64_t parent_id = 0ULL;
    std::string parent_rel, name;
    int rc = resolve_parent_and_name(path, &parent_id, &parent_rel, &name);
    if (rc != 0) return rc;

    std::vector<uint8_t> reply;
    rc = send_request(kFuseRmdir, parent_id, name.c_str(), name.size() + 1u, &reply);
    if (rc == 0) {
        const std::string child_rel = parent_rel.empty() ? name : (parent_rel + "/" + name);
        invalidate_subtree(child_rel);
    }
    return rc;
}

int FuseWirePosixFs::rename(const char *from, const char *to) {
    if (opts_.read_only) return EROFS;
    uint64_t old_parent = 0ULL, new_parent = 0ULL;
    std::string old_prel, old_name, new_prel, new_name;
    int rc = resolve_parent_and_name(from, &old_parent, &old_prel, &old_name);
    if (rc != 0) return rc;
    rc = resolve_parent_and_name(to, &new_parent, &new_prel, &new_name);
    if (rc != 0) return rc;

    const size_t names_len = old_name.size() + 1u + new_name.size() + 1u;
    if (use_rename2_.load(std::memory_order_relaxed)) {
        std::vector<uint8_t> payload(sizeof(FuseRename2In) + names_len);
        FuseRename2In in{};
        in.newdir = new_parent;
        in.flags = 0u;
        std::memcpy(payload.data(), &in, sizeof(in));
        std::memcpy(payload.data() + sizeof(in), old_name.c_str(), old_name.size() + 1u);
        std::memcpy(payload.data() + sizeof(in) + old_name.size() + 1u, new_name.c_str(), new_name.size() + 1u);

        std::vector<uint8_t> reply;
        rc = send_request(kFuseRename2, old_parent, payload.data(), payload.size(), &reply);
        if (rc == ENOSYS) {
            use_rename2_.store(false, std::memory_order_relaxed);
        } else {
            if (rc == 0) {
                invalidate_subtree(normalize_rel(from));
                invalidate_subtree(normalize_rel(to));
            }
            return rc;
        }
    }

    std::vector<uint8_t> payload(sizeof(FuseRenameIn) + names_len);
    FuseRenameIn in{};
    in.newdir = new_parent;
    std::memcpy(payload.data(), &in, sizeof(in));
    std::memcpy(payload.data() + sizeof(in), old_name.c_str(), old_name.size() + 1u);
    std::memcpy(payload.data() + sizeof(in) + old_name.size() + 1u, new_name.c_str(), new_name.size() + 1u);

    std::vector<uint8_t> reply;
    rc = send_request(kFuseRename, old_parent, payload.data(), payload.size(), &reply);
    if (rc == 0) {
        invalidate_subtree(normalize_rel(from));
        invalidate_subtree(normalize_rel(to));
    }
    return rc;
}

int FuseWirePosixFs::truncate(const char *path, uint64_t size) {
    if (opts_.read_only) return EROFS;
    uint64_t nid = 0ULL;
    const int rc = resolve_path(path, &nid, nullptr);
    if (rc != 0) return rc;
    FuseSetattrIn in{};
    in.valid = kFattrSize;
    in.size = size;
    return setattr_node(nid, in);
}

int FuseWirePosixFs::ftruncate(void *fh, uint64_t size) {
    if (!fh) return EBADF;
    if (opts_.read_only) return EROFS;
    auto *h = static_cast<OpenHandle *>(fh);
    FuseSetattrIn in{};
    in.valid = kFattrSize | kFattrFh;
    in.fh = h->fh;
    in.size = size;
    return setattr_node(h->nodeid, in);
}

int FuseWirePosixFs::chmod(const char *path, uint32_t mode) {
    if (opts_.read_only) return EROFS;
    uint64_t nid = 0ULL;
    const int rc = resolve_path(path, &nid, nullptr);
    if (rc != 0) return rc;
    FuseSetattrIn in{};
    in.valid = kFattrMode;
    in.mode = mode;
    return setattr_node(nid, in);
}

int FuseWirePosixFs::chown(const char *path, uint32_t uid, uint32_t gid) {
    if (opts_.read_only) return EROFS;
    uint64_t nid = 0ULL;
    const int rc = resolve_path(path, &nid, nullptr);
    if (rc != 0) return rc;
    FuseSetattrIn in{};
    in.valid = kFattrUid | kFattrGid;
    in.uid = uid;
    in.gid = gid;
    return setattr_node(nid, in);
}

int FuseWirePosixFs::utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) {
    if (opts_.read_only) return EROFS;
    uint64_t nid = 0ULL;
    const int rc = resolve_path(path, &nid, nullptr);
    if (rc != 0) return rc;
    FuseSetattrIn in{};
    if (atime_ns == plyfs::kPosixUtimeNow) {
        in.valid |= kFattrAtime | kFattrAtimeNow;
    } else if (atime_ns != plyfs::kPosixUtimeOmit) {
        in.valid |= kFattrAtime;
        in.atime = static_cast<uint64_t>(atime_ns / 1000000000LL);
        in.atimensec = static_cast<uint32_t>(atime_ns % 1000000000LL);
    }
    if (mtime_ns == plyfs::kPosixUtimeNow) {
        in.valid |= kFattrMtime | kFattrMtimeNow;
    } else if (mtime_ns != plyfs::kPosixUtimeOmit) {
        in.valid |= kFattrMtime;
        in.mtime = static_cast<uint64_t>(mtime_ns / 1000000000LL);
        in.mtimensec = static_cast<uint32_t>(mtime_ns % 1000000000LL);
    }
    if (in.valid == 0u) return 0;
    return setattr_node(nid, in);
}

int FuseWirePosixFs::statfs(plyfs::PosixStatVfs *out) {
    if (!out) return EINVAL;
    std::vector<uint8_t> reply;
    const int rc = send_request(kFuseStatfs, kFuseRootId, nullptr, 0u, &reply);
    if (rc != 0) return rc;
    if (reply.size() < sizeof(FuseStatfsOut)) return EIO;
    FuseStatfsOut so{};
    std::memcpy(&so, reply.data(), sizeof(so));
    *out = plyfs::PosixStatVfs{};
    out->bsize = so.st.bsize ? so.st.bsize : 4096u;
    out->frsize = so.st.frsize ? so.st.frsize : out->bsize;
    out->blocks = so.st.blocks;
    out->bfree = so.st.bfree;
    out->bavail = so.st.bavail;
    out->files = so.st.files;
    out->ffree = so.st.ffree;
    out->favail = so.st.ffree;
    out->namemax = so.st.namelen ? so.st.namelen : 255u;
    return 0;
}

int FuseWirePosixFs::access(const char *path, int mask) {
    uint64_t nid = 0ULL;
    int rc = resolve_path(path, &nid, nullptr);
    if (rc != 0) return rc;
    FuseAccessIn in{};
    in.mask = static_cast<uint32_t>(mask);
    std::vector<uint8_t> reply;
    rc = send_request(kFuseAccess, nid, &in, sizeof(in), &reply);
    return (rc == ENOSYS) ? 0 : rc;
}

int FuseWirePosixFs::link(const char *target, const char *linkpath) {
    if (opts_.read_only) return EROFS;
    uint64_t old_nid = 0ULL;
    int rc = resolve_path(target, &old_nid, nullptr);
    if (rc != 0) return rc;
    uint64_t parent_id = 0ULL;
    std::string parent_rel, name;
    rc = resolve_parent_and_name(linkpath, &parent_id, &parent_rel, &name);
    if (rc != 0) return rc;

    std::vector<uint8_t> payload(sizeof(FuseLinkIn) + name.size() + 1u);
    FuseLinkIn in{};
    in.oldnodeid = old_nid;
    std::memcpy(payload.data(), &in, sizeof(in));
    std::memcpy(payload.data() + sizeof(in), name.c_str(), name.size() + 1u);

    std::vector<uint8_t> reply;
    rc = send_request(kFuseLink, parent_id, payload.data(), payload.size(), &reply);
    if (rc == 0 && reply.size() >= sizeof(FuseEntryOut)) {
        FuseEntryOut eo{};
        std::memcpy(&eo, reply.data(), sizeof(eo));
        const std::string child_rel = parent_rel.empty() ? name : (parent_rel + "/" + name);
        std::lock_guard<std::mutex> lk(dentry_mu_);
        record_lookup_locked(child_rel, eo);
    }
    return rc;
}

int FuseWirePosixFs::symlink(const char *target, const char *linkpath) {
    if (opts_.read_only) return EROFS;
    if (!target || target[0] == '\0') return EINVAL;
    uint64_t parent_id = 0ULL;
    std::string parent_rel, name;
    int rc = resolve_parent_and_name(linkpath, &parent_id, &parent_rel, &name);
    if (rc != 0) return rc;

    // FUSE_SYMLINK payload: "<name>\0<linktarget>\0"
    const size_t tlen = std::strlen(target);
    std::vector<uint8_t> payload(name.size() + 1u + tlen + 1u);
    std::memcpy(payload.data(), name.c_str(), name.size() + 1u);
    std::memcpy(payload.data() + name.size() + 1u, target, tlen + 1u);

    std::vector<uint8_t> reply;
    rc = send_request(kFuseSymlink, parent_id, payload.data(), payload.size(), &reply);
    if (rc == 0 && reply.size() >= sizeof(FuseEntryOut)) {
        FuseEntryOut eo{};
        std::memcpy(&eo, reply.data(), sizeof(eo));
        const std::string child_rel = parent_rel.empty() ? name : (parent_rel + "/" + name);
        std::lock_guard<std::mutex> lk(dentry_mu_);
        record_lookup_locked(child_rel, eo);
    }
    return rc;
}

int FuseWirePosixFs::readlink(const char *path, std::string *target_out) {
    if (!target_out) return EINVAL;
    target_out->clear();
    uint64_t nid = 0ULL;
    int rc = resolve_path(path, &nid, nullptr);
    if (rc != 0) return rc;

    std::vector<uint8_t> reply;
    rc = send_request(kFuseReadlink, nid, nullptr, 0u, &reply);
    if (rc != 0) return rc;
    // Strip optional trailing NUL if daemon included one
    while (!reply.empty() && reply.back() == 0u) reply.pop_back();
    target_out->assign(reinterpret_cast<const char *>(reply.data()), reply.size());
    return 0;
}

std::unique_ptr<FuseWirePosixFs> open_fuse_wire_fs(const std::string &uri_utf8,
                                                   bool read_only,
                                                   std::string *error_out) {
    FuseWireOptions opts;
    if (!parse_fuse_wire_uri(uri_utf8, &opts, error_out)) return nullptr;
    if (read_only) opts.read_only = true;
    auto fs = std::make_unique<FuseWirePosixFs>(std::move(opts));
    if (!fs->connect(error_out)) return nullptr;
    return fs;
}

} // namespace plyfs_fuse_wire
