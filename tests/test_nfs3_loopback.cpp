/**
 * @file test_nfs3_loopback.cpp
 * @brief Cross-platform TCP ONC RPC v2 / MOUNT v3 / NFS v3 (RFC 1813) protocol
 *        verification test for `plyfs_nfs3::Nfs3LoopbackServer`.
 */

#include "frontends/nfs3/nfs3_loopback_server.h"
#include "vfsbridge/posix_backend_adapter.h"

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
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <vector>

#ifndef S_IFDIR
#define S_IFDIR 0040000
#endif
#ifndef S_IFREG
#define S_IFREG 0100000
#endif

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

class InMemPosixFs final : public plyfs::PosixFsOps {
public:
    struct Node {
        bool is_dir = false;
        uint32_t mode = 0644;
        std::vector<uint8_t> data;
    };

    explicit InMemPosixFs(bool ro = false) : ro_(ro) {
        nodes_[""] = Node{true, S_IFDIR | 0755u, {}};
        nodes_["hello.txt"] = Node{false, S_IFREG | 0644u, {'H','e','l','l','o',' ','N','F','S','v','3','!'}};
        nodes_["sub"] = Node{true, S_IFDIR | 0755u, {}};
        nodes_["sub/item.txt"] = Node{false, S_IFREG | 0644u, {'s','u','b','-','o','k'}};
    }

    std::string root_utf8() const override { return "/"; }

    int stat(const char *path, plyfs::PosixStat *out) override {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = nodes_.find(norm(path));
        if (it == nodes_.end()) return ENOENT;
        *out = plyfs::PosixStat{};
        out->is_dir = it->second.is_dir;
        out->mode = it->second.mode;
        out->nlink = it->second.is_dir ? 2u : 1u;
        out->size = it->second.is_dir ? 0ULL : it->second.data.size();
        out->mtime_ns = 1700000000000000000LL;
        return 0;
    }

    int open(const char *path, bool writeable, void **fh_out) override {
        if (writeable && ro_) return EROFS;
        std::lock_guard<std::mutex> lk(mu_);
        std::string k = norm(path);
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        if (it->second.is_dir) return EISDIR;
        *fh_out = new std::string(k);
        return 0;
    }

    int create(const char *path, uint32_t mode, void **fh_out) override {
        if (ro_) return EROFS;
        std::lock_guard<std::mutex> lk(mu_);
        std::string k = norm(path);
        nodes_[k] = Node{false, S_IFREG | (mode & 0777u), {}};
        *fh_out = new std::string(k);
        return 0;
    }

    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *got) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string &k = *static_cast<std::string *>(fh);
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        if (offset >= it->second.data.size()) { *got = 0; return 0; }
        size_t n = (std::min)(size, it->second.data.size() - static_cast<size_t>(offset));
        std::memcpy(buf, it->second.data.data() + offset, n);
        *got = n;
        return 0;
    }

    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *put) override {
        if (ro_) return EROFS;
        std::lock_guard<std::mutex> lk(mu_);
        const std::string &k = *static_cast<std::string *>(fh);
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        size_t end = static_cast<size_t>(offset) + size;
        if (end > it->second.data.size()) it->second.data.resize(end, 0u);
        if (size > 0) std::memcpy(it->second.data.data() + offset, buf, size);
        *put = size;
        return 0;
    }

    int close(void *fh) override {
        delete static_cast<std::string *>(fh);
        return 0;
    }

    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override {
        std::lock_guard<std::mutex> lk(mu_);
        out->clear();
        std::string d = norm(path);
        auto it = nodes_.find(d);
        if (it == nodes_.end()) return ENOENT;
        if (!it->second.is_dir) return ENOTDIR;
        for (const auto &kv : nodes_) {
            if (kv.first == d || kv.first.empty()) continue;
            std::string child;
            if (d.empty()) {
                if (kv.first.find('/') == std::string::npos) child = kv.first;
            } else if (kv.first.size() > d.size() + 1 &&
                       kv.first.compare(0, d.size(), d) == 0 &&
                       kv.first[d.size()] == '/' &&
                       kv.first.find('/', d.size() + 1) == std::string::npos) {
                child = kv.first.substr(d.size() + 1);
            }
            if (!child.empty()) {
                plyfs::PosixDirEntry de{};
                de.name = child;
                de.is_dir = kv.second.is_dir;
                de.mode = kv.second.mode;
                de.size = kv.second.is_dir ? 0ULL : kv.second.data.size();
                out->push_back(std::move(de));
            }
        }
        return 0;
    }

    int mkdir(const char *path, uint32_t mode) override {
        if (ro_) return EROFS;
        std::lock_guard<std::mutex> lk(mu_);
        std::string k = norm(path);
        if (nodes_.count(k)) return EEXIST;
        nodes_[k] = Node{true, S_IFDIR | (mode & 0777u), {}};
        return 0;
    }

    int unlink(const char *path) override {
        if (ro_) return EROFS;
        std::lock_guard<std::mutex> lk(mu_);
        std::string k = norm(path);
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        if (it->second.is_dir) return EISDIR;
        nodes_.erase(it);
        return 0;
    }

    int rmdir(const char *path) override {
        if (ro_) return EROFS;
        std::lock_guard<std::mutex> lk(mu_);
        std::string k = norm(path);
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        if (!it->second.is_dir) return ENOTDIR;
        nodes_.erase(it);
        return 0;
    }

    int rename(const char *from, const char *to) override {
        if (ro_) return EROFS;
        std::lock_guard<std::mutex> lk(mu_);
        std::string f = norm(from), t = norm(to);
        auto it = nodes_.find(f);
        if (it == nodes_.end()) return ENOENT;
        nodes_[t] = std::move(it->second);
        nodes_.erase(it);
        return 0;
    }

    int truncate(const char *path, uint64_t sz) override {
        if (ro_) return EROFS;
        std::lock_guard<std::mutex> lk(mu_);
        auto it = nodes_.find(norm(path));
        if (it == nodes_.end()) return ENOENT;
        it->second.data.resize(static_cast<size_t>(sz), 0u);
        return 0;
    }

    bool is_readonly() const override { return ro_; }

private:
    static std::string norm(const char *p) {
        if (!p) return "";
        std::string s(p);
        while (!s.empty() && s.front() == '/') s.erase(s.begin());
        while (!s.empty() && s.back() == '/') s.pop_back();
        return s;
    }

    bool ro_ = false;
    std::mutex mu_;
    std::map<std::string, Node> nodes_;
};

// Minimal XDR client helpers
void put_u32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    b.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    b.push_back(static_cast<uint8_t>(v & 0xFFu));
}
void put_u64(std::vector<uint8_t> &b, uint64_t v) {
    put_u32(b, static_cast<uint32_t>(v >> 32));
    put_u32(b, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}
void put_opaque(std::vector<uint8_t> &b, const void *d, size_t n) {
    put_u32(b, static_cast<uint32_t>(n));
    const auto *p = static_cast<const uint8_t *>(d);
    b.insert(b.end(), p, p + n);
    size_t pad = (4u - (n & 3u)) & 3u;
    for (size_t i = 0; i < pad; ++i) b.push_back(0u);
}
void put_str(std::vector<uint8_t> &b, const std::string &s) {
    put_opaque(b, s.data(), s.size());
}

struct Cursor {
    const uint8_t *d = nullptr;
    size_t n = 0;
    size_t p = 0;
    uint32_t u32() {
        uint32_t v = (static_cast<uint32_t>(d[p]) << 24) |
                     (static_cast<uint32_t>(d[p + 1]) << 16) |
                     (static_cast<uint32_t>(d[p + 2]) << 8) |
                     static_cast<uint32_t>(d[p + 3]);
        p += 4;
        return v;
    }
    uint64_t u64() {
        uint64_t hi = u32(), lo = u32();
        return (hi << 32) | lo;
    }
    std::vector<uint8_t> opaque() {
        uint32_t len = u32();
        std::vector<uint8_t> out(d + p, d + p + len);
        p += (static_cast<size_t>(len) + 3u) & ~static_cast<size_t>(3u);
        return out;
    }
    void skip_fattr3() { p += 84; } // 21 x 4 bytes in RFC 1813 fattr3
    void skip_post_op_attr() { if (u32() != 0) skip_fattr3(); }
    void skip_wcc() {
        if (u32() != 0) p += 24; // pre_op_attr
        skip_post_op_attr();
    }
};

class RpcClient {
public:
    explicit RpcClient(uint16_t port) {
#ifdef _WIN32
        WSADATA wd{};
        (void)WSAStartup(MAKEWORD(2, 2), &wd);
        SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::connect(s, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0) {
            sock_ = static_cast<int64_t>(s);
        } else {
            ::closesocket(s);
        }
#else
        int s = ::socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::connect(s, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0) {
            sock_ = s;
        } else {
            ::close(s);
        }
#endif
    }

    ~RpcClient() {
        if (sock_ >= 0) {
#ifdef _WIN32
            ::closesocket(static_cast<SOCKET>(sock_));
#else
            ::close(static_cast<int>(sock_));
#endif
        }
    }

    bool connected() const noexcept { return sock_ >= 0; }

    std::vector<uint8_t> call(uint32_t prog, uint32_t vers, uint32_t proc,
                              const std::vector<uint8_t> &args) {
        std::vector<uint8_t> msg;
        const uint32_t xid = ++xid_;
        put_u32(msg, xid);
        put_u32(msg, 0u); // CALL
        put_u32(msg, 2u); // RPC v2
        put_u32(msg, prog);
        put_u32(msg, vers);
        put_u32(msg, proc);
        put_u32(msg, 0u); put_u32(msg, 0u); // cred
        put_u32(msg, 0u); put_u32(msg, 0u); // verf
        msg.insert(msg.end(), args.begin(), args.end());

        std::vector<uint8_t> wire;
        put_u32(wire, 0x80000000u | static_cast<uint32_t>(msg.size()));
        wire.insert(wire.end(), msg.begin(), msg.end());
        send_all(wire.data(), wire.size());

        uint8_t rm[4]{};
        if (!recv_all(rm, 4u)) return {};
        uint32_t rlen = ((static_cast<uint32_t>(rm[0]) << 24) |
                         (static_cast<uint32_t>(rm[1]) << 16) |
                         (static_cast<uint32_t>(rm[2]) << 8) |
                         static_cast<uint32_t>(rm[3])) & 0x7FFFFFFFu;
        std::vector<uint8_t> reply(rlen);
        if (!recv_all(reply.data(), rlen)) return {};
        // Strip 24-byte accepted RPC reply header (xid, mtype, reply_stat, verf_flavor, verf_len, accept_stat)
        if (reply.size() < 24u) return {};
        return std::vector<uint8_t>(reply.begin() + 24, reply.end());
    }

private:
    void send_all(const void *buf, size_t len) {
        const auto *p = static_cast<const char *>(buf);
        size_t s = 0;
        while (s < len) {
#ifdef _WIN32
            int n = ::send(static_cast<SOCKET>(sock_), p + s, static_cast<int>(len - s), 0);
#else
            ssize_t n = ::send(static_cast<int>(sock_), p + s, len - s, 0);
#endif
            if (n <= 0) return;
            s += static_cast<size_t>(n);
        }
    }
    bool recv_all(void *buf, size_t len) {
        auto *p = static_cast<char *>(buf);
        size_t g = 0;
        while (g < len) {
#ifdef _WIN32
            int n = ::recv(static_cast<SOCKET>(sock_), p + g, static_cast<int>(len - g), 0);
#else
            ssize_t n = ::recv(static_cast<int>(sock_), p + g, len - g, 0);
#endif
            if (n <= 0) return false;
            g += static_cast<size_t>(n);
        }
        return true;
    }

    int64_t sock_ = -1;
    uint32_t xid_ = 100u;
};

} // namespace

int main() {
    // 1. Read-Write Loopback NFSv3 Server full RPC lifecycle
    {
        plyfs_nfs3::Nfs3ServerOptions opts;
        opts.read_only = false;
        plyfs_nfs3::Nfs3LoopbackServer srv(std::make_unique<InMemPosixFs>(false), opts);
        expect(srv.start(), "NFSv3 RW loopback server starts on 127.0.0.1:0");
        expect(srv.port() != 0, "NFSv3 assigned ephemeral port");

        RpcClient cli(srv.port());
        expect(cli.connected(), "TCP client connected to NFSv3 loopback port");

        // MOUNT v3: MNT "/"
        std::vector<uint8_t> mnt_args;
        put_str(mnt_args, "/");
        auto mnt_rep = cli.call(100005u, 3u, 1u, mnt_args);
        Cursor mc{mnt_rep.data(), mnt_rep.size(), 0};
        expect(mc.u32() == 0u, "MOUNT3 MNT returns MNT3_OK");
        std::vector<uint8_t> root_fh = mc.opaque();
        expect(root_fh.size() == 8u, "MOUNT3 MNT returns 8-byte root filehandle");

        // NFS3: FSINFO + PATHCONF + FSSTAT
        std::vector<uint8_t> root_arg;
        put_opaque(root_arg, root_fh.data(), root_fh.size());
        auto fsinfo_rep = cli.call(100003u, 3u, 19u, root_arg);
        expect(Cursor{fsinfo_rep.data(), fsinfo_rep.size(), 0}.u32() == 0u, "NFS3 FSINFO succeeds");
        auto pathconf_rep = cli.call(100003u, 3u, 20u, root_arg);
        expect(Cursor{pathconf_rep.data(), pathconf_rep.size(), 0}.u32() == 0u, "NFS3 PATHCONF succeeds");
        auto fsstat_rep = cli.call(100003u, 3u, 18u, root_arg);
        expect(Cursor{fsstat_rep.data(), fsstat_rep.size(), 0}.u32() == 0u, "NFS3 FSSTAT succeeds");

        // NFS3: LOOKUP "hello.txt"
        std::vector<uint8_t> lkup_args;
        put_opaque(lkup_args, root_fh.data(), root_fh.size());
        put_str(lkup_args, "hello.txt");
        auto lkup_rep = cli.call(100003u, 3u, 3u, lkup_args);
        Cursor lc{lkup_rep.data(), lkup_rep.size(), 0};
        expect(lc.u32() == 0u, "NFS3 LOOKUP hello.txt returns NFS3_OK");
        std::vector<uint8_t> hello_fh = lc.opaque();
        expect(hello_fh.size() == 8u, "NFS3 LOOKUP returns child filehandle");

        // NFS3: READ hello.txt (offset 6, count 6 -> "NFSv3!")
        std::vector<uint8_t> rd_args;
        put_opaque(rd_args, hello_fh.data(), hello_fh.size());
        put_u64(rd_args, 6u);
        put_u32(rd_args, 6u);
        auto rd_rep = cli.call(100003u, 3u, 6u, rd_args);
        Cursor rc{rd_rep.data(), rd_rep.size(), 0};
        expect(rc.u32() == 0u, "NFS3 READ returns NFS3_OK");
        rc.skip_post_op_attr();
        const uint32_t rcount = rc.u32();
        const uint32_t reof = rc.u32();
        const auto rdata = rc.opaque();
        expect(rcount == 6u && reof == 1u &&
               std::string(rdata.begin(), rdata.end()) == "NFSv3!",
               "NFS3 READ slice matches 'NFSv3!' with EOF=1");

        // NFS3: READDIRPLUS root
        std::vector<uint8_t> rdp_args;
        put_opaque(rdp_args, root_fh.data(), root_fh.size());
        put_u64(rdp_args, 0u); // cookie
        put_u64(rdp_args, 0u); // cookieverf
        put_u32(rdp_args, 4096u); // dircount
        put_u32(rdp_args, 16384u); // maxcount
        auto rdp_rep = cli.call(100003u, 3u, 17u, rdp_args);
        Cursor rdc{rdp_rep.data(), rdp_rep.size(), 0};
        expect(rdc.u32() == 0u, "NFS3 READDIRPLUS returns NFS3_OK");
        rdc.skip_post_op_attr();
        (void)rdc.u64(); // cookieverf
        bool saw_hello = false, saw_sub = false;
        while (rdc.u32() != 0u) {
            (void)rdc.u64(); // fileid
            auto nm = rdc.opaque();
            std::string name(nm.begin(), nm.end());
            if (name == "hello.txt") saw_hello = true;
            if (name == "sub") saw_sub = true;
            (void)rdc.u64(); // cookie
            rdc.skip_post_op_attr();
            if (rdc.u32() != 0u) (void)rdc.opaque();
        }
        expect(saw_hello && saw_sub && rdc.u32() == 1u,
               "NFS3 READDIRPLUS enumerates hello.txt & sub with EOF");

        // NFS3: CREATE "new.txt" + WRITE + SETATTR(truncate) + RENAME + REMOVE
        std::vector<uint8_t> cr_args;
        put_opaque(cr_args, root_fh.data(), root_fh.size());
        put_str(cr_args, "new.txt");
        put_u32(cr_args, 0u); // UNCHECKED
        // empty sattr3 (6x 0)
        for (int i = 0; i < 6; ++i) put_u32(cr_args, 0u);
        auto cr_rep = cli.call(100003u, 3u, 8u, cr_args);
        Cursor cc{cr_rep.data(), cr_rep.size(), 0};
        expect(cc.u32() == 0u, "NFS3 CREATE new.txt succeeds");
        expect(cc.u32() == 1u, "NFS3 CREATE returns fh present");
        auto new_fh = cc.opaque();

        std::vector<uint8_t> wr_args;
        put_opaque(wr_args, new_fh.data(), new_fh.size());
        put_u64(wr_args, 0u);
        put_u32(wr_args, 10u);
        put_u32(wr_args, 2u); // FILE_SYNC
        put_str(wr_args, "0123456789");
        auto wr_rep = cli.call(100003u, 3u, 7u, wr_args);
        Cursor wc{wr_rep.data(), wr_rep.size(), 0};
        expect(wc.u32() == 0u, "NFS3 WRITE succeeds");
        wc.skip_wcc();
        expect(wc.u32() == 10u, "NFS3 WRITE wrote 10 bytes");

        // SETATTR truncate to 4 bytes
        std::vector<uint8_t> sa_args;
        put_opaque(sa_args, new_fh.data(), new_fh.size());
        put_u32(sa_args, 0u); // mode
        put_u32(sa_args, 0u); // uid
        put_u32(sa_args, 0u); // gid
        put_u32(sa_args, 1u); put_u64(sa_args, 4u); // set size = 4
        put_u32(sa_args, 0u); // atime
        put_u32(sa_args, 0u); // mtime
        auto sa_rep = cli.call(100003u, 3u, 2u, sa_args);
        expect(Cursor{sa_rep.data(), sa_rep.size(), 0}.u32() == 0u, "NFS3 SETATTR truncate succeeds");

        // RENAME new.txt -> renamed.txt
        std::vector<uint8_t> rn_args;
        put_opaque(rn_args, root_fh.data(), root_fh.size());
        put_str(rn_args, "new.txt");
        put_opaque(rn_args, root_fh.data(), root_fh.size());
        put_str(rn_args, "renamed.txt");
        auto rn_rep = cli.call(100003u, 3u, 14u, rn_args);
        expect(Cursor{rn_rep.data(), rn_rep.size(), 0}.u32() == 0u, "NFS3 RENAME succeeds");

        // Verify READ on renamed.txt via updated fh returns "0123"
        std::vector<uint8_t> rd2_args;
        put_opaque(rd2_args, new_fh.data(), new_fh.size());
        put_u64(rd2_args, 0u);
        put_u32(rd2_args, 16u);
        auto rd2_rep = cli.call(100003u, 3u, 6u, rd2_args);
        Cursor r2c{rd2_rep.data(), rd2_rep.size(), 0};
        expect(r2c.u32() == 0u, "NFS3 READ after rename+truncate succeeds");
        r2c.skip_post_op_attr();
        (void)r2c.u32(); (void)r2c.u32();
        auto r2data = r2c.opaque();
        expect(std::string(r2data.begin(), r2data.end()) == "0123",
               "NFS3 READ after rename+truncate matches '0123'");

        // MKDIR + RMDIR + REMOVE
        std::vector<uint8_t> mk_args;
        put_opaque(mk_args, root_fh.data(), root_fh.size());
        put_str(mk_args, "tmpd");
        for (int i = 0; i < 6; ++i) put_u32(mk_args, 0u);
        auto mk_rep = cli.call(100003u, 3u, 9u, mk_args);
        expect(Cursor{mk_rep.data(), mk_rep.size(), 0}.u32() == 0u, "NFS3 MKDIR tmpd succeeds");

        std::vector<uint8_t> rmd_args;
        put_opaque(rmd_args, root_fh.data(), root_fh.size());
        put_str(rmd_args, "tmpd");
        auto rmd_rep = cli.call(100003u, 3u, 13u, rmd_args);
        expect(Cursor{rmd_rep.data(), rmd_rep.size(), 0}.u32() == 0u, "NFS3 RMDIR tmpd succeeds");

        std::vector<uint8_t> rm_args;
        put_opaque(rm_args, root_fh.data(), root_fh.size());
        put_str(rm_args, "renamed.txt");
        auto rm_rep = cli.call(100003u, 3u, 12u, rm_args);
        expect(Cursor{rm_rep.data(), rm_rep.size(), 0}.u32() == 0u, "NFS3 REMOVE renamed.txt succeeds");

        srv.stop();
        expect(!srv.is_running(), "NFSv3 server stops cleanly");
    }

    // 2. Read-only server rejects CREATE with NFS3ERR_ROFS (30)
    {
        plyfs_nfs3::Nfs3ServerOptions opts;
        opts.read_only = true;
        plyfs_nfs3::Nfs3LoopbackServer srv(std::make_unique<InMemPosixFs>(true), opts);
        expect(srv.start(), "NFSv3 RO server starts");
        RpcClient cli(srv.port());
        std::vector<uint8_t> mnt_args;
        put_str(mnt_args, "/");
        auto mnt_rep = cli.call(100005u, 3u, 1u, mnt_args);
        Cursor mc{mnt_rep.data(), mnt_rep.size(), 0};
        (void)mc.u32();
        auto root_fh = mc.opaque();

        std::vector<uint8_t> cr_args;
        put_opaque(cr_args, root_fh.data(), root_fh.size());
        put_str(cr_args, "ro.txt");
        put_u32(cr_args, 0u);
        for (int i = 0; i < 6; ++i) put_u32(cr_args, 0u);
        auto cr_rep = cli.call(100003u, 3u, 8u, cr_args);
        expect(Cursor{cr_rep.data(), cr_rep.size(), 0}.u32() == 30u,
               "NFS3 RO server rejects CREATE with NFS3ERR_ROFS (30)");
        srv.stop();
    }

    if (g_failures > 0) {
        std::fprintf(stderr, "test_nfs3_loopback: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_nfs3_loopback: ALL PASSED\n");
    return 0;
}
