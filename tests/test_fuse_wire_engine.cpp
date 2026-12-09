/**
 * @file test_fuse_wire_engine.cpp
 * @brief Cross-platform verification test for PlyFS L2 Userspace Linux `/dev/fuse`
 *        Wire-Protocol Engine (`plyfs_fuse_wire::FuseWirePosixFs`).
 *
 * Spins up an in-process TCP daemon speaking raw Linux kernel FUSE 7.31 binary
 * frames (`FuseInHeader` / `FuseOutHeader`) and verifies:
 *   1. Full RW POSIX lifecycle + exact `nlookup` / `FUSE_FORGET` / `FUSE_DESTROY` accounting.
 *   2. Automatic fallback (`READDIRPLUS` -> `READDIR`, `RENAME2` -> `RENAME`, `CREATE` -> `MKNOD`+`OPEN`).
 *   3. Concurrent multiplexed I/O with intentionally out-of-order `unique` replies.
 *   4. Auth token verification + read-only `EROFS` enforcement.
 */

#include "frontends/fuse_wire/fuse_wire_posix_fs.h"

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
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unordered_map>
#include <vector>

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

using namespace plyfs_fuse_wire;

namespace {

int g_failures = 0;

void expect(bool cond, const char *msg) {
    if (!cond) {
        std::fprintf(stderr, "[FAIL] %s\n", msg);
        ++g_failures;
    } else {
        std::printf("[PASS] %s\n", msg);
    }
}

#ifdef _WIN32
void init_sock_env() {
    WSADATA wsa{};
    ::WSAStartup(MAKEWORD(2, 2), &wsa);
}
void close_fd(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<SOCKET>(s), SD_BOTH);
        ::closesocket(static_cast<SOCKET>(s));
    }
}
bool s_send(int64_t s, const void *buf, size_t len) {
    const char *p = static_cast<const char *>(buf);
    size_t off = 0;
    while (off < len) {
        int n = ::send(static_cast<SOCKET>(s), p + off, static_cast<int>(len - off), 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}
bool s_recv(int64_t s, void *buf, size_t len) {
    char *p = static_cast<char *>(buf);
    size_t off = 0;
    while (off < len) {
        int n = ::recv(static_cast<SOCKET>(s), p + off, static_cast<int>(len - off), 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}
#else
void init_sock_env() {}
void close_fd(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<int>(s), SHUT_RDWR);
        ::close(static_cast<int>(s));
    }
}
bool s_send(int64_t s, const void *buf, size_t len) {
    const char *p = static_cast<const char *>(buf);
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::send(static_cast<int>(s), p + off, len - off, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}
bool s_recv(int64_t s, void *buf, size_t len) {
    char *p = static_cast<char *>(buf);
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::recv(static_cast<int>(s), p + off, len - off, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}
#endif

// Standard Linux errno values on the wire
constexpr int32_t kWEnoent = -2;
constexpr int32_t kWEexist = -17;
constexpr int32_t kWEnotdir = -20;
constexpr int32_t kWEinval = -22;
constexpr int32_t kWEnosys = -38;
constexpr int32_t kWEnotempty = -39;

class MockLinuxFuseDaemon {
public:
    struct Node {
        uint64_t id = 0;
        uint32_t mode = 0;
        uint32_t nlink = 1;
        uint64_t nlookup = 0;
        std::vector<uint8_t> data;
        std::string link_target;
        std::map<std::string, uint64_t> children;
    };

    struct Config {
        bool disable_modern_ops = false; // forces ENOSYS on READDIRPLUS, RENAME2, CREATE
        bool out_of_order_reads = false; // batches 2 reads and replies in reverse order
        std::string required_token;
        uint64_t attr_valid_sec = 1ULL;
    };

    MockLinuxFuseDaemon() : MockLinuxFuseDaemon(Config{}) {}
    explicit MockLinuxFuseDaemon(Config cfg) : cfg_(std::move(cfg)) {
        Node root{};
        root.id = kFuseRootId;
        root.mode = S_IFDIR | 0755u;
        root.nlink = 2u;
        root.nlookup = 1u;
        nodes_[kFuseRootId] = root;

        uint64_t hello = alloc_node(S_IFREG | 0644u);
        const char *msg = "Hello Linux /dev/fuse Wire Protocol!";
        nodes_[hello].data.assign(msg, msg + std::strlen(msg));
        nodes_[kFuseRootId].children["hello.txt"] = hello;

        uint64_t big = alloc_node(S_IFREG | 0644u);
        nodes_[big].data.resize(65536u);
        for (size_t i = 0; i < nodes_[big].data.size(); ++i) {
            nodes_[big].data[i] = static_cast<uint8_t>((i * 31u + 7u) & 0xFFu);
        }
        nodes_[kFuseRootId].children["pattern.bin"] = big;
    }

    ~MockLinuxFuseDaemon() { stop(); }

    bool start() {
#ifdef _WIN32
        SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return false;
#else
        int s = ::socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) return false;
#endif
        int one = 1;
        ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&one), sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(s, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 || ::listen(s, 8) != 0) {
            close_fd(static_cast<int64_t>(s));
            return false;
        }
        socklen_t alen = sizeof(addr);
        if (::getsockname(s, reinterpret_cast<sockaddr *>(&addr), &alen) != 0) {
            close_fd(static_cast<int64_t>(s));
            return false;
        }
        port_ = ntohs(addr.sin_port);
        listen_fd_ = static_cast<int64_t>(s);
        stop_.store(false, std::memory_order_release);
        thr_ = std::thread(&MockLinuxFuseDaemon::accept_loop, this);
        return true;
    }

    void stop() {
        stop_.store(true, std::memory_order_release);
        if (listen_fd_ >= 0) {
            close_fd(listen_fd_);
            listen_fd_ = -1;
        }
        if (thr_.joinable()) thr_.join();
    }

    uint16_t port() const noexcept { return port_; }
    bool saw_destroy() const noexcept { return saw_destroy_.load(); }
    uint64_t total_forgets() const noexcept { return total_forgets_.load(); }
    uint64_t mutate_root_file(const std::string &name, const std::string &new_body) {
        std::lock_guard<std::mutex> lk(mu_);
        auto pit = nodes_.find(kFuseRootId);
        if (pit == nodes_.end()) return 0ULL;
        auto cit = pit->second.children.find(name);
        if (cit == pit->second.children.end()) return 0ULL;
        auto &n = nodes_[cit->second];
        n.data.assign(new_body.begin(), new_body.end());
        return n.id;
    }
    uint64_t remove_root_file(const std::string &name) {
        std::lock_guard<std::mutex> lk(mu_);
        auto pit = nodes_.find(kFuseRootId);
        if (pit == nodes_.end()) return 0ULL;
        auto cit = pit->second.children.find(name);
        if (cit == pit->second.children.end()) return 0ULL;
        const uint64_t id = cit->second;
        pit->second.children.erase(cit);
        return id;
    }
    bool push_notify_inval_inode(uint64_t ino) {
        FuseNotifyInvalInodeOut out{};
        out.ino = ino;
        return send_notify(kFuseNotifyInvalInode, &out, sizeof(out));
    }
    bool push_notify_inval_entry(uint64_t parent, const std::string &name) {
        FuseNotifyInvalEntryOut hdr{};
        hdr.parent = parent;
        hdr.namelen = static_cast<uint32_t>(name.size());
        std::vector<uint8_t> body(sizeof(hdr) + name.size() + 1u, 0u);
        std::memcpy(body.data(), &hdr, sizeof(hdr));
        std::memcpy(body.data() + sizeof(hdr), name.data(), name.size());
        return send_notify(kFuseNotifyInvalEntry, body.data(), body.size());
    }
    bool push_notify_delete(uint64_t parent, uint64_t child, const std::string &name) {
        FuseNotifyDeleteOut hdr{};
        hdr.parent = parent;
        hdr.child = child;
        hdr.namelen = static_cast<uint32_t>(name.size());
        std::vector<uint8_t> body(sizeof(hdr) + name.size() + 1u, 0u);
        std::memcpy(body.data(), &hdr, sizeof(hdr));
        std::memcpy(body.data() + sizeof(hdr), name.data(), name.size());
        return send_notify(kFuseNotifyDelete, body.data(), body.size());
    }
    bool all_nonroot_nlookup_zero() const {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto &kv : nodes_) {
            if (kv.first != kFuseRootId && kv.second.nlookup != 0) {
                std::fprintf(stderr, "[DEBUG] node %llu still has nlookup=%llu\n",
                             static_cast<unsigned long long>(kv.first),
                             static_cast<unsigned long long>(kv.second.nlookup));
                return false;
            }
        }
        return true;
    }

private:
    uint64_t alloc_node(uint32_t mode) {
        Node n{};
        n.id = next_id_++;
        n.mode = mode;
        n.nlink = ((mode & S_IFMT) == S_IFDIR) ? 2u : 1u;
        nodes_[n.id] = n;
        return n.id;
    }

    FuseAttr make_attr(const Node &n) const {
        FuseAttr a{};
        a.ino = n.id;
        a.size = ((n.mode & S_IFMT) == S_IFLNK) ? n.link_target.size() : n.data.size();
        a.blocks = (a.size + 511ULL) / 512ULL;
        a.mode = n.mode;
        a.nlink = n.nlink;
        a.blksize = 4096u;
        return a;
    }

    bool send_reply(int64_t cfd, uint64_t unique, int32_t err, const void *body, size_t body_len) {
        std::vector<uint8_t> frame(sizeof(FuseOutHeader) + body_len);
        FuseOutHeader oh{};
        oh.len = static_cast<uint32_t>(frame.size());
        oh.error = err;
        oh.unique = unique;
        std::memcpy(frame.data(), &oh, sizeof(oh));
        if (body_len > 0 && body) {
            std::memcpy(frame.data() + sizeof(oh), body, body_len);
        }
        std::lock_guard<std::mutex> lk(send_mu_);
        return s_send(cfd, frame.data(), frame.size());
    }

    bool send_notify(int32_t notify_code, const void *body, size_t body_len) {
        std::lock_guard<std::mutex> lk(send_mu_);
        if (active_cfd_ < 0) return false;
        std::vector<uint8_t> frame(sizeof(FuseOutHeader) + body_len);
        FuseOutHeader oh{};
        oh.len = static_cast<uint32_t>(frame.size());
        oh.error = notify_code;
        oh.unique = 0ULL;
        std::memcpy(frame.data(), &oh, sizeof(oh));
        if (body_len > 0 && body) {
            std::memcpy(frame.data() + sizeof(oh), body, body_len);
        }
        return s_send(active_cfd_, frame.data(), frame.size());
    }

    void accept_loop() {
        while (!stop_.load(std::memory_order_acquire)) {
            sockaddr_in peer{};
            socklen_t plen = sizeof(peer);
#ifdef _WIN32
            SOCKET c = ::accept(static_cast<SOCKET>(listen_fd_), reinterpret_cast<sockaddr *>(&peer), &plen);
            if (c == INVALID_SOCKET) break;
            int nodelay = 1;
            ::setsockopt(c, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
            handle_conn(static_cast<int64_t>(c));
#else
            int c = ::accept(static_cast<int>(listen_fd_), reinterpret_cast<sockaddr *>(&peer), &plen);
            if (c < 0) {
                if (errno == EINTR) continue;
                break;
            }
            int nodelay = 1;
            ::setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            handle_conn(c);
#endif
        }
    }

    void handle_conn(int64_t cfd) {
        if (!cfg_.required_token.empty()) {
            std::string line;
            char ch = 0;
            while (line.size() < 256u && s_recv(cfd, &ch, 1u)) {
                if (ch == '\n') break;
                line.push_back(ch);
            }
            if (line != "PLYFS-FUSE-WIRE-AUTH " + cfg_.required_token) {
                close_fd(cfd);
                return;
            }
        }

        {
            std::lock_guard<std::mutex> lk(send_mu_);
            active_cfd_ = cfd;
        }

        struct DeferredReply {
            uint64_t unique;
            std::vector<uint8_t> body;
        };
        std::vector<DeferredReply> held_reads;

        while (!stop_.load(std::memory_order_acquire)) {
            FuseInHeader ih{};
            if (!s_recv(cfd, &ih, sizeof(ih))) break;
            if (ih.len < sizeof(ih)) break;
            const size_t pay_len = static_cast<size_t>(ih.len) - sizeof(ih);
            std::vector<uint8_t> pay(pay_len);
            if (pay_len > 0 && !s_recv(cfd, pay.data(), pay_len)) break;

            std::lock_guard<std::mutex> lk(mu_);
            switch (ih.opcode) {
            case kFuseInit: {
                FuseInitOut io{};
                io.major = kFuseKernelVersion;
                io.minor = kFuseKernelMinorVersion;
                io.max_readahead = 131072u;
                io.flags = kFuseAsyncRead | kFuseBigWrites |
                           (cfg_.disable_modern_ops ? 0u : kFuseDoReaddirplus);
                io.max_write = 65536u;
                send_reply(cfd, ih.unique, 0, &io, sizeof(io));
                break;
            }
            case kFuseDestroy: {
                saw_destroy_.store(true);
                send_reply(cfd, ih.unique, 0, nullptr, 0);
                break;
            }
            case kFuseForget: {
                if (pay.size() >= sizeof(FuseForgetIn)) {
                    FuseForgetIn fi{};
                    std::memcpy(&fi, pay.data(), sizeof(fi));
                    auto it = nodes_.find(ih.nodeid);
                    if (it != nodes_.end()) {
                        it->second.nlookup = (it->second.nlookup > fi.nlookup) ? (it->second.nlookup - fi.nlookup) : 0ULL;
                    }
                    total_forgets_.fetch_add(1ULL);
                }
                break; // one-way
            }
            case kFuseBatchForget: {
                if (pay.size() >= sizeof(FuseBatchForgetIn)) {
                    FuseBatchForgetIn bf{};
                    std::memcpy(&bf, pay.data(), sizeof(bf));
                    for (uint32_t i = 0; i < bf.count; ++i) {
                        const size_t off = sizeof(bf) + i * sizeof(FuseForgetOne);
                        if (off + sizeof(FuseForgetOne) > pay.size()) break;
                        FuseForgetOne one{};
                        std::memcpy(&one, pay.data() + off, sizeof(one));
                        auto it = nodes_.find(one.nodeid);
                        if (it != nodes_.end()) {
                            it->second.nlookup = (it->second.nlookup > one.nlookup) ? (it->second.nlookup - one.nlookup) : 0ULL;
                        }
                        total_forgets_.fetch_add(1ULL);
                    }
                }
                break; // one-way
            }
            case kFuseLookup: {
                auto pit = nodes_.find(ih.nodeid);
                if (pit == nodes_.end() || (pit->second.mode & S_IFMT) != S_IFDIR) {
                    send_reply(cfd, ih.unique, kWEnotdir, nullptr, 0);
                    break;
                }
                const std::string name(reinterpret_cast<const char *>(pay.data()));
                auto cit = pit->second.children.find(name);
                if (cit == pit->second.children.end()) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                auto &child = nodes_[cit->second];
                child.nlookup += 1ULL;
                FuseEntryOut eo{};
                eo.nodeid = child.id;
                eo.generation = 1ULL;
                eo.entry_valid = cfg_.attr_valid_sec;
                eo.attr_valid = cfg_.attr_valid_sec;
                eo.attr = make_attr(child);
                send_reply(cfd, ih.unique, 0, &eo, sizeof(eo));
                break;
            }
            case kFuseGetattr: {
                auto it = nodes_.find(ih.nodeid);
                if (it == nodes_.end()) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                FuseAttrOut ao{};
                ao.attr_valid = cfg_.attr_valid_sec;
                ao.attr = make_attr(it->second);
                send_reply(cfd, ih.unique, 0, &ao, sizeof(ao));
                break;
            }
            case kFuseSetattr: {
                auto it = nodes_.find(ih.nodeid);
                if (it == nodes_.end() || pay.size() < sizeof(FuseSetattrIn)) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                FuseSetattrIn si{};
                std::memcpy(&si, pay.data(), sizeof(si));
                if (si.valid & kFattrSize) it->second.data.resize(static_cast<size_t>(si.size));
                if (si.valid & kFattrMode) it->second.mode = (it->second.mode & S_IFMT) | (si.mode & 07777u);
                FuseAttrOut ao{};
                ao.attr = make_attr(it->second);
                send_reply(cfd, ih.unique, 0, &ao, sizeof(ao));
                break;
            }
            case kFuseOpen:
            case kFuseOpendir: {
                if (nodes_.find(ih.nodeid) == nodes_.end()) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                FuseOpenOut oo{};
                oo.fh = next_fh_++;
                send_reply(cfd, ih.unique, 0, &oo, sizeof(oo));
                break;
            }
            case kFuseRelease:
            case kFuseReleasedir:
            case kFuseFlush:
            case kFuseFsync: {
                send_reply(cfd, ih.unique, 0, nullptr, 0);
                break;
            }
            case kFuseCreate: {
                if (cfg_.disable_modern_ops) {
                    send_reply(cfd, ih.unique, kWEnosys, nullptr, 0);
                    break;
                }
                auto pit = nodes_.find(ih.nodeid);
                if (pit == nodes_.end() || pay.size() <= sizeof(FuseCreateIn)) {
                    send_reply(cfd, ih.unique, kWEinval, nullptr, 0);
                    break;
                }
                FuseCreateIn ci{};
                std::memcpy(&ci, pay.data(), sizeof(ci));
                const std::string name(reinterpret_cast<const char *>(pay.data() + sizeof(ci)));
                uint64_t cid = alloc_node(S_IFREG | (ci.mode & 07777u));
                nodes_[cid].nlookup += 1ULL;
                pit->second.children[name] = cid;
                std::vector<uint8_t> resp(sizeof(FuseEntryOut) + sizeof(FuseOpenOut));
                FuseEntryOut eo{};
                eo.nodeid = cid;
                eo.generation = 1ULL;
                eo.attr = make_attr(nodes_[cid]);
                FuseOpenOut oo{};
                oo.fh = next_fh_++;
                std::memcpy(resp.data(), &eo, sizeof(eo));
                std::memcpy(resp.data() + sizeof(eo), &oo, sizeof(oo));
                send_reply(cfd, ih.unique, 0, resp.data(), resp.size());
                break;
            }
            case kFuseMknod: {
                auto pit = nodes_.find(ih.nodeid);
                if (pit == nodes_.end() || pay.size() <= sizeof(FuseMknodIn)) {
                    send_reply(cfd, ih.unique, kWEinval, nullptr, 0);
                    break;
                }
                FuseMknodIn mi{};
                std::memcpy(&mi, pay.data(), sizeof(mi));
                const std::string name(reinterpret_cast<const char *>(pay.data() + sizeof(mi)));
                uint64_t cid = alloc_node(S_IFREG | (mi.mode & 07777u));
                nodes_[cid].nlookup += 1ULL;
                pit->second.children[name] = cid;
                FuseEntryOut eo{};
                eo.nodeid = cid;
                eo.generation = 1ULL;
                eo.attr = make_attr(nodes_[cid]);
                send_reply(cfd, ih.unique, 0, &eo, sizeof(eo));
                break;
            }
            case kFuseRead: {
                auto it = nodes_.find(ih.nodeid);
                if (it == nodes_.end() || pay.size() < sizeof(FuseReadIn)) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                FuseReadIn ri{};
                std::memcpy(&ri, pay.data(), sizeof(ri));
                std::vector<uint8_t> slice;
                if (ri.offset < it->second.data.size()) {
                    const size_t avail = it->second.data.size() - static_cast<size_t>(ri.offset);
                    const size_t n = (std::min<size_t>)(avail, ri.size);
                    slice.assign(it->second.data.begin() + static_cast<ptrdiff_t>(ri.offset),
                                 it->second.data.begin() + static_cast<ptrdiff_t>(ri.offset + n));
                }
        if (cfg_.out_of_order_reads) {
            held_reads.push_back(DeferredReply{ih.unique, std::move(slice)});
            if (held_reads.size() >= 2u) {
                for (auto rit = held_reads.rbegin(); rit != held_reads.rend(); ++rit) {
                    send_reply(cfd, rit->unique, 0, rit->body.data(), rit->body.size());
                }
                held_reads.clear();
            }
        } else {
            send_reply(cfd, ih.unique, 0, slice.data(), slice.size());
        }
                break;
            }
            case kFuseWrite: {
                auto it = nodes_.find(ih.nodeid);
                if (it == nodes_.end() || pay.size() < sizeof(FuseWriteIn)) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                FuseWriteIn wi{};
                std::memcpy(&wi, pay.data(), sizeof(wi));
                const size_t n = (std::min<size_t>)(wi.size, pay.size() - sizeof(wi));
                if (wi.offset + n > it->second.data.size()) {
                    it->second.data.resize(static_cast<size_t>(wi.offset + n));
                }
                std::memcpy(it->second.data.data() + wi.offset, pay.data() + sizeof(wi), n);
                FuseWriteOut wo{};
                wo.size = static_cast<uint32_t>(n);
                send_reply(cfd, ih.unique, 0, &wo, sizeof(wo));
                break;
            }
            case kFuseReaddirplus:
            case kFuseReaddir: {
                if (ih.opcode == kFuseReaddirplus && cfg_.disable_modern_ops) {
                    send_reply(cfd, ih.unique, kWEnosys, nullptr, 0);
                    break;
                }
                auto it = nodes_.find(ih.nodeid);
                if (it == nodes_.end() || pay.size() < sizeof(FuseReadIn)) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                FuseReadIn ri{};
                std::memcpy(&ri, pay.data(), sizeof(ri));
                std::vector<uint8_t> out;
                uint64_t idx = 0;
                for (const auto &kv : it->second.children) {
                    ++idx;
                    if (idx <= ri.offset) continue;
                    auto &child = nodes_[kv.second];
                    const uint32_t dtype = ((child.mode & S_IFMT) == S_IFDIR) ? 4u
                                         : (((child.mode & S_IFMT) == S_IFLNK) ? 10u : 8u);
                    if (ih.opcode == kFuseReaddirplus) {
                        child.nlookup += 1ULL;
                        const size_t ent_sz = fuse_dirent_align(sizeof(FuseDirentplus) + kv.first.size());
                        if (out.size() + ent_sz > ri.size) break;
                        const size_t base = out.size();
                        out.resize(base + ent_sz, 0);
                        FuseDirentplus dp{};
                        dp.entry_out.nodeid = child.id;
                        dp.entry_out.generation = 1ULL;
                        dp.entry_out.entry_valid = 1ULL;
                        dp.entry_out.attr_valid = 1ULL;
                        dp.entry_out.attr = make_attr(child);
                        dp.dirent.ino = child.id;
                        dp.dirent.off = idx;
                        dp.dirent.namelen = static_cast<uint32_t>(kv.first.size());
                        dp.dirent.type = dtype;
                        std::memcpy(out.data() + base, &dp, sizeof(dp));
                        std::memcpy(out.data() + base + sizeof(dp), kv.first.data(), kv.first.size());
                    } else {
                        const size_t ent_sz = fuse_dirent_align(sizeof(FuseDirent) + kv.first.size());
                        if (out.size() + ent_sz > ri.size) break;
                        const size_t base = out.size();
                        out.resize(base + ent_sz, 0);
                        FuseDirent d{};
                        d.ino = child.id;
                        d.off = idx;
                        d.namelen = static_cast<uint32_t>(kv.first.size());
                        d.type = dtype;
                        std::memcpy(out.data() + base, &d, sizeof(d));
                        std::memcpy(out.data() + base + sizeof(d), kv.first.data(), kv.first.size());
                    }
                }
                send_reply(cfd, ih.unique, 0, out.data(), out.size());
                break;
            }
            case kFuseMkdir: {
                auto pit = nodes_.find(ih.nodeid);
                if (pit == nodes_.end() || pay.size() <= sizeof(FuseMkdirIn)) {
                    send_reply(cfd, ih.unique, kWEinval, nullptr, 0);
                    break;
                }
                FuseMkdirIn mi{};
                std::memcpy(&mi, pay.data(), sizeof(mi));
                const std::string name(reinterpret_cast<const char *>(pay.data() + sizeof(mi)));
                if (pit->second.children.count(name)) {
                    send_reply(cfd, ih.unique, kWEexist, nullptr, 0);
                    break;
                }
                uint64_t cid = alloc_node(S_IFDIR | (mi.mode & 07777u));
                nodes_[cid].nlookup += 1ULL;
                pit->second.children[name] = cid;
                FuseEntryOut eo{};
                eo.nodeid = cid;
                eo.generation = 1ULL;
                eo.attr = make_attr(nodes_[cid]);
                send_reply(cfd, ih.unique, 0, &eo, sizeof(eo));
                break;
            }
            case kFuseUnlink:
            case kFuseRmdir: {
                auto pit = nodes_.find(ih.nodeid);
                if (pit == nodes_.end()) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                const std::string name(reinterpret_cast<const char *>(pay.data()));
                auto cit = pit->second.children.find(name);
                if (cit == pit->second.children.end()) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                if (ih.opcode == kFuseRmdir && !nodes_[cit->second].children.empty()) {
                    send_reply(cfd, ih.unique, kWEnotempty, nullptr, 0);
                    break;
                }
                pit->second.children.erase(cit);
                send_reply(cfd, ih.unique, 0, nullptr, 0);
                break;
            }
            case kFuseRename2:
            case kFuseRename: {
                if (ih.opcode == kFuseRename2 && cfg_.disable_modern_ops) {
                    send_reply(cfd, ih.unique, kWEnosys, nullptr, 0);
                    break;
                }
                const size_t hdr_sz = (ih.opcode == kFuseRename2) ? sizeof(FuseRename2In) : sizeof(FuseRenameIn);
                if (pay.size() <= hdr_sz) {
                    send_reply(cfd, ih.unique, kWEinval, nullptr, 0);
                    break;
                }
                uint64_t newdir = 0;
                std::memcpy(&newdir, pay.data(), sizeof(uint64_t));
                const char *s1 = reinterpret_cast<const char *>(pay.data() + hdr_sz);
                const std::string old_name(s1);
                const std::string new_name(s1 + old_name.size() + 1u);
                auto op = nodes_.find(ih.nodeid);
                auto np = nodes_.find(newdir);
                if (op == nodes_.end() || np == nodes_.end()) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                auto cit = op->second.children.find(old_name);
                if (cit == op->second.children.end()) {
                    send_reply(cfd, ih.unique, kWEnoent, nullptr, 0);
                    break;
                }
                uint64_t moved = cit->second;
                op->second.children.erase(cit);
                np->second.children[new_name] = moved;
                send_reply(cfd, ih.unique, 0, nullptr, 0);
                break;
            }
            case kFuseSymlink: {
                auto pit = nodes_.find(ih.nodeid);
                if (pit == nodes_.end() || pay.empty()) {
                    send_reply(cfd, ih.unique, kWEinval, nullptr, 0);
                    break;
                }
                const char *s1 = reinterpret_cast<const char *>(pay.data());
                const std::string name(s1);
                const std::string target(s1 + name.size() + 1u);
                uint64_t cid = alloc_node(S_IFLNK | 0777u);
                nodes_[cid].link_target = target;
                nodes_[cid].nlookup += 1ULL;
                pit->second.children[name] = cid;
                FuseEntryOut eo{};
                eo.nodeid = cid;
                eo.generation = 1ULL;
                eo.attr = make_attr(nodes_[cid]);
                send_reply(cfd, ih.unique, 0, &eo, sizeof(eo));
                break;
            }
            case kFuseReadlink: {
                auto it = nodes_.find(ih.nodeid);
                if (it == nodes_.end() || (it->second.mode & S_IFMT) != S_IFLNK) {
                    send_reply(cfd, ih.unique, kWEinval, nullptr, 0);
                    break;
                }
                send_reply(cfd, ih.unique, 0, it->second.link_target.data(), it->second.link_target.size());
                break;
            }
            case kFuseStatfs: {
                FuseStatfsOut so{};
                so.st.bsize = 4096u;
                so.st.frsize = 4096u;
                so.st.blocks = 100000u;
                so.st.bfree = 50000u;
                so.st.bavail = 50000u;
                so.st.files = 10000u;
                so.st.ffree = 9000u;
                so.st.namelen = 255u;
                send_reply(cfd, ih.unique, 0, &so, sizeof(so));
                break;
            }
            default:
                send_reply(cfd, ih.unique, kWEnosys, nullptr, 0);
                break;
            }
        }
        {
            std::lock_guard<std::mutex> lk(send_mu_);
            if (active_cfd_ == cfd) active_cfd_ = -1;
        }
        close_fd(cfd);
    }

    Config cfg_;
    uint16_t port_ = 0;
    int64_t listen_fd_ = -1;
    int64_t active_cfd_ = -1;
    std::mutex send_mu_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> saw_destroy_{false};
    std::atomic<uint64_t> total_forgets_{0};
    std::thread thr_;
    mutable std::mutex mu_;
    uint64_t next_id_ = 2ULL;
    uint64_t next_fh_ = 100ULL;
    std::unordered_map<uint64_t, Node> nodes_;
};

} // namespace

int main() {
    init_sock_env();

    // Scenario 1: Full RW lifecycle + exact nlookup/FORGET/DESTROY accounting
    {
        MockLinuxFuseDaemon daemon;
        expect(daemon.start(), "S1: start mock Linux /dev/fuse daemon");

        const std::string uri = "fusewire://127.0.0.1:" + std::to_string(daemon.port());
        std::string err;
        auto fs = open_fuse_wire_fs(uri, false, &err);
        expect(fs != nullptr && fs->is_connected(), "S1: connect & FUSE_INIT 7.31 handshake");

        plyfs::PosixStat st{};
        expect(fs->stat("hello.txt", &st) == 0 && st.size == 36u && !st.is_dir,
               "S1: FUSE_LOOKUP + stat hello.txt");

        std::vector<plyfs::PosixDirEntry> ents;
        expect(fs->readdir("", &ents) == 0 && ents.size() == 2u,
               "S1: FUSE_OPENDIR + FUSE_READDIRPLUS root");

        void *fh = nullptr;
        expect(fs->open("hello.txt", false, &fh) == 0 && fh != nullptr, "S1: FUSE_OPEN hello.txt");
        char buf[64]{};
        size_t nread = 0;
        expect(fs->read(fh, buf, sizeof(buf), 0, &nread) == 0 &&
               std::string(buf, nread) == "Hello Linux /dev/fuse Wire Protocol!",
               "S1: FUSE_READ exact content");
        expect(fs->close(fh) == 0, "S1: FUSE_RELEASE hello.txt");

        expect(fs->mkdir("work", 0755u) == 0, "S1: FUSE_MKDIR work");
        void *wfh = nullptr;
        expect(fs->create("work/note.txt", 0644u, &wfh) == 0 && wfh != nullptr,
               "S1: FUSE_CREATE work/note.txt");
        const char *wdata = "written-via-fuse-wire-protocol";
        size_t nwritten = 0;
        expect(fs->write(wfh, wdata, std::strlen(wdata), 0, &nwritten) == 0 &&
               nwritten == std::strlen(wdata), "S1: FUSE_WRITE work/note.txt");
        expect(fs->flush(wfh) == 0 && fs->fsync(wfh, false) == 0, "S1: FUSE_FLUSH + FUSE_FSYNC");
        expect(fs->ftruncate(wfh, 7u) == 0, "S1: FUSE_SETATTR ftruncate");
        expect(fs->close(wfh) == 0, "S1: FUSE_RELEASE work/note.txt");

        expect(fs->stat("work/note.txt", &st) == 0 && st.size == 7u, "S1: verify truncated size=7");
        expect(fs->rename("work/note.txt", "work/renamed.txt") == 0, "S1: FUSE_RENAME2");
        expect(fs->stat("work/note.txt", &st) == ENOENT, "S1: old path ENOENT after rename");
        expect(fs->stat("work/renamed.txt", &st) == 0 && st.size == 7u, "S1: new path exists");

        expect(fs->symlink("renamed.txt", "work/link.txt") == 0, "S1: FUSE_SYMLINK");
        std::string target;
        expect(fs->readlink("work/link.txt", &target) == 0 && target == "renamed.txt",
               "S1: FUSE_READLINK");

        plyfs::PosixStatVfs sv{};
        expect(fs->statfs(&sv) == 0 && sv.blocks == 100000u && sv.bsize == 4096u, "S1: FUSE_STATFS");

        expect(fs->unlink("work/link.txt") == 0 && fs->unlink("work/renamed.txt") == 0,
               "S1: FUSE_UNLINK");
        expect(fs->rmdir("work") == 0, "S1: FUSE_RMDIR");

        const auto st_before = fs->stats();
        expect(st_before.peer_major == 7u && st_before.negotiated_readdirplus,
               "S1: stats report FUSE 7.x + READDIRPLUS");

        fs->disconnect();
        fs.reset();
        expect(daemon.saw_destroy(), "S1: daemon received FUSE_DESTROY");
        expect(daemon.total_forgets() >= 1u, "S1: daemon received FUSE_BATCH_FORGET / FUSE_FORGET");
        expect(daemon.all_nonroot_nlookup_zero(), "S1: all non-root nlookup counts strictly reclaimed to 0");
    }

    // Scenario 2: Legacy daemon fallback (READDIRPLUS->READDIR, RENAME2->RENAME, CREATE->MKNOD+OPEN)
    {
        MockLinuxFuseDaemon::Config cfg;
        cfg.disable_modern_ops = true;
        MockLinuxFuseDaemon daemon(cfg);
        expect(daemon.start(), "S2: start legacy mock daemon");

        std::string err;
        auto fs = open_fuse_wire_fs("fusewire://127.0.0.1:" + std::to_string(daemon.port()), false, &err);
        expect(fs != nullptr && !fs->stats().negotiated_readdirplus, "S2: negotiated READDIR fallback");

        std::vector<plyfs::PosixDirEntry> ents;
        expect(fs->readdir("", &ents) == 0 && ents.size() == 2u, "S2: FUSE_READDIR works");

        void *fh = nullptr;
        expect(fs->create("legacy.txt", 0644u, &fh) == 0 && fh != nullptr,
               "S2: FUSE_CREATE->FUSE_MKNOD+FUSE_OPEN fallback");
        size_t nw = 0;
        expect(fs->write(fh, "abc", 3, 0, &nw) == 0 && nw == 3, "S2: write legacy file");
        expect(fs->close(fh) == 0, "S2: close legacy file");
        expect(fs->rename("legacy.txt", "legacy2.txt") == 0, "S2: FUSE_RENAME2->FUSE_RENAME fallback");
        plyfs::PosixStat st{};
        expect(fs->stat("legacy2.txt", &st) == 0 && st.size == 3u, "S2: verify renamed legacy file");

        fs->disconnect();
        expect(daemon.all_nonroot_nlookup_zero(), "S2: nlookup strictly zero after disconnect");
    }

    // Scenario 3: Concurrent multiplexed I/O with out-of-order replies
    {
        MockLinuxFuseDaemon::Config cfg;
        cfg.out_of_order_reads = true;
        MockLinuxFuseDaemon daemon(cfg);
        expect(daemon.start(), "S3: start out-of-order mock daemon");

        auto fs = open_fuse_wire_fs("fusewire://127.0.0.1:" + std::to_string(daemon.port()), true);
        expect(fs != nullptr, "S3: connect");
        void *fh = nullptr;
        expect(fs->open("pattern.bin", false, &fh) == 0 && fh != nullptr, "S3: open pattern.bin");

        std::atomic<int> bad{0};
        std::mutex bar_mu;
        std::condition_variable bar_cv;
        int bar_arrived = 0;
        int bar_gen = 0;
        auto barrier_wait = [&]() {
            std::unique_lock<std::mutex> lk(bar_mu);
            const int g = bar_gen;
            if (++bar_arrived == 4) {
                bar_arrived = 0;
                ++bar_gen;
                bar_cv.notify_all();
            } else {
                bar_cv.wait(lk, [&]() { return bar_gen != g; });
            }
        };
        std::vector<std::thread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([&, t]() {
                for (int iter = 0; iter < 16; ++iter) {
                    barrier_wait();
                    const uint64_t off = static_cast<uint64_t>((t * 16 + iter) * 1024);
                    uint8_t buf[1024]{};
                    size_t nr = 0;
                    if (fs->read(fh, buf, sizeof(buf), off, &nr) != 0 || nr != sizeof(buf)) {
                        bad.fetch_add(1);
                    } else {
                        for (size_t i = 0; i < sizeof(buf); ++i) {
                            const uint8_t exp = static_cast<uint8_t>(((off + i) * 31u + 7u) & 0xFFu);
                            if (buf[i] != exp) {
                                bad.fetch_add(1);
                                break;
                            }
                        }
                    }
                }
            });
        }
        for (auto &w : workers) w.join();
        expect(bad.load() == 0, "S3: 4 threads x 16 concurrent out-of-order FUSE_READ replies matched 100%");
        expect(fs->close(fh) == 0, "S3: close pattern.bin");
        fs->disconnect();
    }

    // Scenario 4: Auth token & read-only guard
    {
        MockLinuxFuseDaemon::Config cfg;
        cfg.required_token = "plyfs-secret-token";
        MockLinuxFuseDaemon daemon(cfg);
        expect(daemon.start(), "S4: start token-protected daemon");

        const std::string bad_uri = "fusewire://127.0.0.1:" + std::to_string(daemon.port()) + "?token=wrong";
        auto bad_fs = open_fuse_wire_fs(bad_uri, true);
        expect(bad_fs == nullptr, "S4: wrong auth token rejected");

        const std::string ok_uri =
            "fusewire://127.0.0.1:" + std::to_string(daemon.port()) + "?token=plyfs-secret-token&ro=1";
        auto ok_fs = open_fuse_wire_fs(ok_uri, false);
        expect(ok_fs != nullptr && ok_fs->is_readonly(), "S4: valid auth token + ro=1 connected");
        expect(ok_fs->mkdir("nope", 0755u) == EROFS, "S4: write rejected with EROFS when ro=1");
        ok_fs->disconnect();
    }

    // Scenario 5: Server-pushed FUSE_NOTIFY_INVAL_INODE & FUSE_NOTIFY_DELETE
    {
        MockLinuxFuseDaemon::Config cfg;
        cfg.attr_valid_sec = 60ULL; // long cache TTL so only notify can invalidate immediately
        MockLinuxFuseDaemon daemon(cfg);
        expect(daemon.start(), "S5: start notify daemon");

        auto fs = open_fuse_wire_fs("fusewire://127.0.0.1:" + std::to_string(daemon.port()), false);
        expect(fs != nullptr && fs->is_connected(), "S5: connect");

        plyfs::PosixStat st{};
        expect(fs->stat("hello.txt", &st) == 0 && st.size == 36, "S5: initial stat caches 36B with 60s TTL");

        const std::string updated = "Updated content pushed before FUSE_NOTIFY_INVAL_INODE!";
        const uint64_t hello_ino = daemon.mutate_root_file("hello.txt", updated);
        expect(hello_ino != 0ULL, "S5: server mutated hello.txt");

        // Before notify, cached attr should still return 36 bytes
        expect(fs->stat("hello.txt", &st) == 0 && st.size == 36, "S5: cached stat still returns 36B before notify");

        expect(daemon.push_notify_inval_inode(hello_ino), "S5: push FUSE_NOTIFY_INVAL_INODE");
        for (int i = 0; i < 100 && fs->stats().notifications_received < 1; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        expect(fs->stats().notifications_received >= 1, "S5: client received INVAL_INODE notification");
        expect(fs->stat("hello.txt", &st) == 0 && st.size == updated.size(),
               "S5: stat after INVAL_INODE immediately sees updated size");

        // Now remove entry on server and push FUSE_NOTIFY_DELETE
        const uint64_t deleted_ino = daemon.remove_root_file("hello.txt");
        expect(deleted_ino == hello_ino, "S5: server removed hello.txt");
        expect(daemon.push_notify_delete(kFuseRootId, deleted_ino, "hello.txt"),
               "S5: push FUSE_NOTIFY_DELETE");
        for (int i = 0; i < 100 && fs->stats().notifications_received < 2; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        expect(fs->stats().notifications_received >= 2, "S5: client received NOTIFY_DELETE notification");
        expect(fs->stat("hello.txt", &st) == ENOENT,
               "S5: stat after NOTIFY_DELETE immediately returns ENOENT");

        fs->disconnect();
    }

    if (g_failures > 0) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_failures);
        return 1;
    }
    std::printf("ALL FUSE WIRE ENGINE TESTS PASSED\n");
    return 0;
}
