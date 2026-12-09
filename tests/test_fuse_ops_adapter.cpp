/**
 * @file test_fuse_ops_adapter.cpp
 * @brief Unit & integration tests for the Linux `fuse_operations -> plyfs::PosixFsOps`
 *        shim (FUSE2 + FUSE3 extended callbacks, call serialization, and a real
 *        pure-C99 POSIX ustar `tarfs` FUSE3 filesystem port).
 */

#define PLYFS_FUSE_USE_SHORT_NAMES
#include "vfsbridge/fuse_ops_adapter.h"
#include "tarfs_fuse.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(desc, cond)                                                       \
    do {                                                                        \
        if (cond) {                                                             \
            ++g_pass;                                                           \
        } else {                                                                \
            ++g_fail;                                                           \
            std::fprintf(stderr, "[FAIL] line %d: %s\n", __LINE__, (desc));     \
        }                                                                       \
    } while (0)

// Realistic in-memory Linux FUSE3 filesystem written with standard short names
struct MemNode {
    bool is_dir = false;
    bool is_symlink = false;
    uint32_t mode = 0;
    uint32_t uid = 1000;
    uint32_t gid = 1000;
    std::string data;
    std::string symlink_target;
    uint64_t ino = 1;
    int64_t atime_sec = 1700000000;
    int64_t mtime_sec = 1700000000;
    int64_t mtime_nsec = 500000000;
};

struct MemFuseState {
    std::map<std::string, MemNode> nodes;
    uint64_t next_ino = 10;
    uint64_t next_fh = 100;
    int open_count = 0;
    int release_count = 0;
    int flush_count = 0;
    int fsync_count = 0;
    int last_fsync_datasync = -1;
    int opendir_count = 0;
    int releasedir_count = 0;
    uint64_t last_opendir_fh = 0;
    uint64_t last_readdir_fh = 0;
    uint64_t last_releasedir_fh = 0;
    uint64_t last_ftruncate_fh = 0;
    bool init_called = false;
    bool destroy_called = false;
    uint32_t last_uid = 0;
    uint32_t last_gid = 0;
    bool readdir_omit_stbuf = false;
    bool fail_readdir_once = false;
    std::atomic<int> in_flight{0};
    std::atomic<int> max_in_flight{0};

    MemFuseState() {
        nodes["/"] = MemNode{true, false, S_IFDIR | 0755u, 1000, 1000, "", "", 1, 1700000000, 1700000000, 500000000};
        nodes["/hello.txt"] = MemNode{false, false, S_IFREG | 0644u, 1000, 1000, "Hello from Linux FUSE!\n", "", 2, 1700000100, 1700000123, 500000000};
        nodes["/sub"] = MemNode{true, false, S_IFDIR | 0755u, 1000, 1000, "", "", 3, 1700000000, 1700000000, 500000000};
        nodes["/sub/data.bin"] = MemNode{false, false, S_IFREG | 0444u, 1000, 1000, "0123456789ABCDEF", "", 4, 1700000400, 1700000456, 500000000};
        nodes["/link.txt"] = MemNode{false, true, S_IFLNK | 0777u, 1000, 1000, "", "/hello.txt", 5, 1700000000, 1700000000, 500000000};
    }
};

struct ConcurrencyProbe {
    MemFuseState *st;
    explicit ConcurrencyProbe(MemFuseState *s) : st(s) {
        if (!st) return;
        int cur = st->in_flight.fetch_add(1, std::memory_order_acq_rel) + 1;
        int prev = st->max_in_flight.load(std::memory_order_acquire);
        while (cur > prev && !st->max_in_flight.compare_exchange_weak(prev, cur)) {}
    }
    ~ConcurrencyProbe() {
        if (st) st->in_flight.fetch_sub(1, std::memory_order_acq_rel);
    }
};

void fill_stat(const MemNode &n, fuse_stat *st) {
    std::memset(st, 0, sizeof(*st));
    st->st_ino = n.ino;
    st->st_mode = n.mode;
    st->st_uid = n.uid;
    st->st_gid = n.gid;
    st->st_nlink = n.is_dir ? 2u : 1u;
    st->st_size = n.is_dir ? 0 : static_cast<int64_t>(n.is_symlink ? n.symlink_target.size() : n.data.size());
    st->st_atim.tv_sec = n.atime_sec;
    st->st_mtim.tv_sec = n.mtime_sec;
    st->st_mtim.tv_nsec = n.mtime_nsec;
}

void *mem_init(fuse_conn_info *conn, fuse_config *cfg) {
    (void)conn;
    (void)cfg;
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    if (st) {
        st->init_called = true;
        st->last_uid = fuse_get_context()->uid;
        st->last_gid = fuse_get_context()->gid;
    }
    return st;
}

void mem_destroy(void *private_data) {
    auto *st = static_cast<MemFuseState *>(private_data);
    if (st) st->destroy_called = true;
}

int mem_getattr(const char *path, fuse_stat *stbuf, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    ConcurrencyProbe probe(st);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    fill_stat(it->second, stbuf);
    return 0;
}

int mem_readlink(const char *path, char *buf, size_t size) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (!it->second.is_symlink) return -EINVAL;
    if (size == 0) return -EINVAL;
    const size_t n = std::min(size - 1, it->second.symlink_target.size());
    std::memcpy(buf, it->second.symlink_target.data(), n);
    buf[n] = '\0';
    return 0;
}

int mem_opendir(const char *path, fuse_file_info *fi) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (!it->second.is_dir) return -ENOTDIR;
    ++st->opendir_count;
    const uint64_t handle = ++st->next_fh;
    st->last_opendir_fh = handle;
    if (fi) fi->fh = handle;
    return 0;
}

int mem_releasedir(const char * /*path*/, fuse_file_info *fi) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    ++st->releasedir_count;
    if (fi) st->last_releasedir_fh = fi->fh;
    return 0;
}

int mem_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                int64_t /*offset*/, fuse_file_info *fi, unsigned int /*flags*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    if (fi) st->last_readdir_fh = fi->fh;
    if (st->fail_readdir_once) {
        st->fail_readdir_once = false;
        return -EIO;
    }
    auto dir_it = st->nodes.find(path);
    if (dir_it == st->nodes.end()) return -ENOENT;
    if (!dir_it->second.is_dir) return -ENOTDIR;

    filler(buf, ".", nullptr, 0, 0);
    filler(buf, "..", nullptr, 0, 0);

    const std::string prefix = (std::strcmp(path, "/") == 0) ? "/" : (std::string(path) + "/");
    for (const auto &kv : st->nodes) {
        if (kv.first == path) continue;
        if (kv.first.rfind(prefix, 0) != 0) continue;
        const std::string rest = kv.first.substr(prefix.size());
        if (rest.empty() || rest.find('/') != std::string::npos) continue;
        if (st->readdir_omit_stbuf) {
            filler(buf, rest.c_str(), nullptr, 0, 0);
        } else {
            fuse_stat fst{};
            fill_stat(kv.second, &fst);
            filler(buf, rest.c_str(), &fst, 0, FUSE_FILL_DIR_PLUS);
        }
    }
    return 0;
}

int mem_open(const char *path, fuse_file_info *fi) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (it->second.is_dir) return -EISDIR;
    fi->fh = ++st->next_fh;
    ++st->open_count;
    return 0;
}

int mem_create(const char *path, uint32_t mode, fuse_file_info *fi) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    st->nodes[path] = MemNode{false, false, S_IFREG | (mode & 0777u), 1000, 1000, "", "", ++st->next_ino, 1700000999, 1700000999, 0};
    fi->fh = ++st->next_fh;
    ++st->open_count;
    return 0;
}

int mem_read(const char *path, char *buf, size_t size, int64_t offset, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    ConcurrencyProbe probe(st);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (offset < 0) return -EINVAL;
    const size_t off = static_cast<size_t>(offset);
    if (off >= it->second.data.size()) return 0;
    const size_t avail = std::min(size, it->second.data.size() - off);
    std::memcpy(buf, it->second.data.data() + off, avail);
    return static_cast<int>(avail);
}

int mem_write(const char *path, const char *buf, size_t size, int64_t offset, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    ConcurrencyProbe probe(st);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (offset < 0) return -EINVAL;
    const size_t off = static_cast<size_t>(offset);
    if (off + size > it->second.data.size()) {
        it->second.data.resize(off + size, '\0');
    }
    std::memcpy(&it->second.data[off], buf, size);
    return static_cast<int>(size);
}

int mem_release(const char * /*path*/, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    ++st->release_count;
    return 0;
}

int mem_flush(const char * /*path*/, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    ++st->flush_count;
    return 0;
}

int mem_fsync(const char * /*path*/, int datasync, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    ++st->fsync_count;
    st->last_fsync_datasync = datasync;
    return 0;
}

int mem_truncate(const char *path, int64_t size, fuse_file_info *fi) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    if (fi) st->last_ftruncate_fh = fi->fh;
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    it->second.data.resize(static_cast<size_t>(size), '\0');
    return 0;
}

int mem_mkdir(const char *path, uint32_t mode) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    if (st->nodes.count(path)) return -EEXIST;
    st->nodes[path] = MemNode{true, false, S_IFDIR | (mode & 0777u), 1000, 1000, "", "", ++st->next_ino, 1700001000, 1700001000, 0};
    return 0;
}

int mem_unlink(const char *path) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (it->second.is_dir) return -EISDIR;
    st->nodes.erase(it);
    return 0;
}

int mem_rmdir(const char *path) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (!it->second.is_dir) return -ENOTDIR;
    st->nodes.erase(it);
    return 0;
}

int mem_rename(const char *from, const char *to, unsigned int /*flags*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(from);
    if (it == st->nodes.end()) return -ENOENT;
    MemNode node = it->second;
    st->nodes.erase(it);
    st->nodes[to] = std::move(node);
    return 0;
}

int mem_chmod(const char *path, uint32_t mode, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    it->second.mode = (it->second.mode & S_IFMT) | (mode & 07777u);
    return 0;
}

int mem_chown(const char *path, uint32_t uid, uint32_t gid, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (uid != UINT32_MAX) it->second.uid = uid;
    if (gid != UINT32_MAX) it->second.gid = gid;
    return 0;
}

int mem_utimens(const char *path, const fuse_timespec tv[2], fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if (tv[0].tv_nsec == PLYFS_UTIME_NOW) {
        it->second.atime_sec = 1750000000;
    } else if (tv[0].tv_nsec != PLYFS_UTIME_OMIT) {
        it->second.atime_sec = tv[0].tv_sec;
    }
    if (tv[1].tv_nsec == PLYFS_UTIME_NOW) {
        it->second.mtime_sec = 1750000001;
        it->second.mtime_nsec = 0;
    } else if (tv[1].tv_nsec != PLYFS_UTIME_OMIT) {
        it->second.mtime_sec = tv[1].tv_sec;
        it->second.mtime_nsec = tv[1].tv_nsec;
    }
    return 0;
}

int mem_statfs(const char * /*path*/, fuse_statvfs *stbuf) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    std::memset(stbuf, 0, sizeof(*stbuf));
    stbuf->f_bsize = 4096;
    stbuf->f_frsize = 4096;
    stbuf->f_blocks = 1024;
    stbuf->f_bfree = 512;
    stbuf->f_bavail = 500;
    stbuf->f_files = 4096;
    stbuf->f_ffree = 4096 - st->nodes.size();
    stbuf->f_namemax = 255;
    return 0;
}

int mem_access(const char *path, int mask) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    if ((mask & PLYFS_W_OK) != 0 && (it->second.mode & 0200u) == 0) {
        return -EACCES;
    }
    return 0;
}

// FUSE2 legacy callback test
int v2_getattr(const char *path, fuse_stat *stbuf) {
    return mem_getattr(path, stbuf, nullptr);
}

int v2_readdir(const char *path, void *buf, fuse_fill_dir_v2_t filler,
               int64_t /*offset*/, fuse_file_info * /*fi*/) {
    if (std::strcmp(path, "/") != 0) return -ENOENT;
    filler(buf, ".", nullptr, 0);
    filler(buf, "..", nullptr, 0);
    filler(buf, "hello.txt", nullptr, 0);
    return 0;
}

fuse_operations make_mem_ops() {
    fuse_operations ops{};
    ops.init = mem_init;
    ops.destroy = mem_destroy;
    ops.getattr = mem_getattr;
    ops.readlink = mem_readlink;
    ops.opendir = mem_opendir;
    ops.readdir = mem_readdir;
    ops.releasedir = mem_releasedir;
    ops.open = mem_open;
    ops.create = mem_create;
    ops.read = mem_read;
    ops.write = mem_write;
    ops.release = mem_release;
    ops.flush = mem_flush;
    ops.fsync = mem_fsync;
    ops.truncate = mem_truncate;
    ops.mkdir = mem_mkdir;
    ops.unlink = mem_unlink;
    ops.rmdir = mem_rmdir;
    ops.rename = mem_rename;
    ops.chmod = mem_chmod;
    ops.chown = mem_chown;
    ops.utimens = mem_utimens;
    ops.statfs = mem_statfs;
    ops.access = mem_access;
    return ops;
}

void test_fuse3_readonly_and_backend() {
    MemFuseState state;
    fuse_operations ops = make_mem_ops();

    plyfs::FuseAdapterOptions opts;
    opts.root_utf8 = "memfuse://demo";
    opts.read_only = true;
    opts.user_data = &state;
    opts.uid = 1000;
    opts.gid = 1001;

    {
        plyfs::FuseOpsAdapter adapter(ops, opts);
        CHECK("init called with fuse_get_context()",
              state.init_called && state.last_uid == 1000 && state.last_gid == 1001);
        CHECK("root_utf8 preserved", adapter.root_utf8() == "memfuse://demo");
        CHECK("is_readonly true", adapter.is_readonly());

        plyfs::PosixStat st{};
        CHECK("stat root '' -> '/'", adapter.stat("", &st) == 0 && st.is_dir && st.ino == 1);
        CHECK("stat nested file",
              adapter.stat("sub/data.bin", &st) == 0 && !st.is_dir && st.size == 16 &&
              st.mtime_ns == 1700000456500000000LL);
        CHECK("stat missing returns positive ENOENT", adapter.stat("nope.txt", &st) == ENOENT);
        CHECK("stat rejects parent traversal '..' with EINVAL",
              adapter.stat("../escape", &st) == EINVAL &&
              adapter.stat("sub/../hello.txt", &st) == EINVAL);
        CHECK("stat rejects drive prefix with EINVAL",
              adapter.stat("C:/windows", &st) == EINVAL);

        std::string target;
        CHECK("readlink resolves symlink target",
              adapter.readlink("link.txt", &target) == 0 && target == "/hello.txt");

        // readdir with opendir/releasedir handle bracketing
        std::vector<plyfs::PosixDirEntry> entries;
        CHECK("readdir root returns 3 entries (skips . and ..)",
              adapter.readdir("", &entries) == 0 && entries.size() == 3);
        CHECK("opendir -> readdir -> releasedir share fi->fh",
              state.opendir_count == 1 && state.releasedir_count == 1 &&
              state.last_opendir_fh != 0 &&
              state.last_readdir_fh == state.last_opendir_fh &&
              state.last_releasedir_fh == state.last_opendir_fh);

        // releasedir must still be invoked even when readdir fails
        state.fail_readdir_once = true;
        entries.clear();
        CHECK("readdir error propagates positive EIO and still calls releasedir",
              adapter.readdir("", &entries) == EIO &&
              state.opendir_count == 2 && state.releasedir_count == 2);

        // readdir with stbuf == nullptr triggers automatic getattr backfill
        state.readdir_omit_stbuf = true;
        entries.clear();
        CHECK("readdir backfill populates size/is_dir when filler passes nullptr stbuf",
              adapter.readdir("", &entries) == 0 && entries.size() == 3);
        bool saw_hello = false, saw_sub = false;
        for (const auto &e : entries) {
            if (e.name == "hello.txt" && !e.is_dir && e.size == 23) saw_hello = true;
            if (e.name == "sub" && e.is_dir) saw_sub = true;
        }
        CHECK("readdir backfill entries accurate", saw_hello && saw_sub);
        state.readdir_omit_stbuf = false;

        // statfs & access
        plyfs::PosixStatVfs svfs{};
        CHECK("statfs maps block and inode counts",
              adapter.statfs(&svfs) == 0 &&
              svfs.bsize == 4096 && svfs.blocks == 1024 &&
              svfs.bfree == 512 && svfs.bavail == 500 &&
              svfs.namemax == 255);
        CHECK("access R_OK succeeds on readable file",
              adapter.access("hello.txt", PLYFS_R_OK) == 0);
        CHECK("access W_OK rejected in readonly mode with EROFS",
              adapter.access("hello.txt", PLYFS_W_OK) == EROFS);
        CHECK("access on missing path returns ENOENT",
              adapter.access("missing.txt", PLYFS_F_OK) == ENOENT);

        // open / read / close
        void *fh = nullptr;
        CHECK("open file succeeds", adapter.open("hello.txt", false, &fh) == 0 && fh != nullptr);
        char buf[64]{};
        size_t nread = 0;
        CHECK("pread range offset=6 size=4",
              adapter.read(fh, buf, 4, 6, &nread) == 0 && nread == 4 &&
              std::memcmp(buf, "from", 4) == 0);
        CHECK("pread past EOF returns 0 bytes",
              adapter.read(fh, buf, 16, 100, &nread) == 0 && nread == 0);
        CHECK("close calls release", adapter.close(fh) == 0 && state.release_count == 1);

        // Read-only write enforcement
        void *wfh = nullptr;
        CHECK("readonly rejects writable open with EROFS",
              adapter.open("hello.txt", true, &wfh) == EROFS);
        CHECK("readonly rejects create with EROFS",
              adapter.create("new.txt", 0644, &wfh) == EROFS);
        CHECK("readonly rejects mkdir with EROFS", adapter.mkdir("newdir", 0755) == EROFS);
        CHECK("readonly rejects unlink with EROFS", adapter.unlink("hello.txt") == EROFS);
        CHECK("readonly rejects chmod with EROFS", adapter.chmod("hello.txt", 0600) == EROFS);
        CHECK("readonly rejects chown with EROFS", adapter.chown("hello.txt", 0, 0) == EROFS);
        CHECK("readonly rejects utimens with EROFS",
              adapter.utimens("hello.txt", plyfs::kPosixUtimeNow, plyfs::kPosixUtimeNow) == EROFS);
    }
    CHECK("destroy called on adapter destruction", state.destroy_called);

    // Full PosixBackendAdapter (UTF-16 Backend interface) integration
    MemFuseState state2;
    opts.user_data = &state2;
    auto backend = plyfs::make_fuse_backend(ops, opts);
    CHECK("make_fuse_backend returns valid Backend", backend != nullptr && backend->is_readonly());
    FileStat fst{};
    CHECK("Backend::stat via UTF-16 path",
          backend->stat(L"sub\\data.bin", &fst) == 0 && !fst.is_directory && fst.file_size == 16);
    std::vector<DirEntry> dentries;
    CHECK("Backend::readdir via UTF-16 root",
          backend->readdir(L"", &dentries) == 0 && dentries.size() == 3);
    FileHandle bfh = nullptr;
    CHECK("Backend::open + read + close",
          backend->open(L"sub\\data.bin", &bfh, false) == 0 && bfh != nullptr);
    char bbuf[16]{};
    size_t bn = 0;
    CHECK("Backend::read exact bytes",
          backend->read(bfh, bbuf, 6, 10, &bn) == 0 && bn == 6 &&
          std::memcmp(bbuf, "ABCDEF", 6) == 0);
    CHECK("Backend::close succeeds", backend->close(bfh) == 0);
}

void test_fuse3_readwrite_and_extended_ops() {
    MemFuseState state;
    fuse_operations ops = make_mem_ops();
    plyfs::FuseAdapterOptions opts;
    opts.read_only = false;
    opts.user_data = &state;

    plyfs::FuseOpsAdapter adapter(ops, opts);
    CHECK("mkdir works in rw mode", adapter.mkdir("work", 0755) == 0);

    void *fh = nullptr;
    CHECK("create works in rw mode", adapter.create("work/out.txt", 0644, &fh) == 0 && fh != nullptr);
    size_t nw = 0;
    CHECK("write works", adapter.write(fh, "PlyFS-FUSE-v022", 15, 0, &nw) == 0 && nw == 15);
    CHECK("flush forwards to fuse flush", adapter.flush(fh) == 0 && state.flush_count == 1);
    CHECK("fsync(datasync=true) forwards to fuse fsync",
          adapter.fsync(fh, true) == 0 && state.fsync_count == 1 && state.last_fsync_datasync == 1);
    CHECK("ftruncate passes open fi->fh to truncate",
          adapter.ftruncate(fh, 10) == 0 && state.last_ftruncate_fh != 0);
    CHECK("close written file", adapter.close(fh) == 0);

    plyfs::PosixStat st{};
    CHECK("ftruncated size is 10", adapter.stat("work/out.txt", &st) == 0 && st.size == 10);

    CHECK("path truncate works", adapter.truncate("work/out.txt", 5) == 0);
    CHECK("truncated size is 5", adapter.stat("work/out.txt", &st) == 0 && st.size == 5);

    // chmod / chown / utimens / access
    CHECK("chmod updates mode bits",
          adapter.chmod("work/out.txt", 0444) == 0 &&
          adapter.stat("work/out.txt", &st) == 0 && (st.mode & 0777u) == 0444u);
    CHECK("access W_OK on 0444 file returns EACCES",
          adapter.access("work/out.txt", PLYFS_W_OK) == EACCES);
    CHECK("chmod restores writable bits", adapter.chmod("work/out.txt", 0640) == 0);
    CHECK("chown updates uid/gid",
          adapter.chown("work/out.txt", 2000, 2001) == 0 &&
          state.nodes["/work/out.txt"].uid == 2000 &&
          state.nodes["/work/out.txt"].gid == 2001);

    // utimens: explicit timestamp, then UTIME_OMIT + UTIME_NOW
    CHECK("utimens sets exact mtime_ns",
          adapter.utimens("work/out.txt", 1710000000000000000LL, 1710000123456000000LL) == 0 &&
          adapter.stat("work/out.txt", &st) == 0 &&
          st.mtime_ns == 1710000123456000000LL);
    CHECK("utimens respects UTIME_OMIT and UTIME_NOW sentinels",
          adapter.utimens("work/out.txt", plyfs::kPosixUtimeOmit, plyfs::kPosixUtimeNow) == 0 &&
          state.nodes["/work/out.txt"].atime_sec == 1710000000 &&
          state.nodes["/work/out.txt"].mtime_sec == 1750000001);

    CHECK("rename works", adapter.rename("work/out.txt", "work/final.txt") == 0);
    CHECK("old path gone", adapter.stat("work/out.txt", &st) == ENOENT);
    CHECK("new path exists", adapter.stat("work/final.txt", &st) == 0 && st.size == 5);

    CHECK("unlink works", adapter.unlink("work/final.txt") == 0);
    CHECK("rmdir works", adapter.rmdir("work") == 0);

    // Backend::truncate & Backend::flush via PosixBackendAdapter
    MemFuseState bstate;
    opts.user_data = &bstate;
    auto rw_backend = plyfs::make_fuse_backend(ops, opts);
    FileHandle bfh = nullptr;
    size_t bw = 0;
    CHECK("Backend RW create + write + flush + truncate",
          rw_backend && !rw_backend->is_readonly() &&
          rw_backend->create(L"bk.txt", 0, &bfh) == 0 &&
          rw_backend->write(bfh, "0123456789", 10, 0, &bw) == 0 && bw == 10 &&
          rw_backend->flush(bfh) == 0 && bstate.flush_count == 1 &&
          rw_backend->close(bfh) == 0 &&
          rw_backend->truncate(L"bk.txt", 4) == 0);
    FileStat bfst{};
    CHECK("Backend::truncate reflects size 4",
          rw_backend->stat(L"bk.txt", &bfst) == 0 && bfst.file_size == 4);
}

void test_fuse3_serialize_calls() {
    MemFuseState state;
    fuse_operations ops = make_mem_ops();
    plyfs::FuseAdapterOptions opts;
    opts.read_only = false;
    opts.serialize_calls = true;
    opts.user_data = &state;

    plyfs::FuseOpsAdapter adapter(ops, opts);
    std::vector<std::thread> threads;
    std::atomic<int> errors{0};
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < 60; ++i) {
                plyfs::PosixStat st{};
                if (adapter.stat("hello.txt", &st) != 0 || st.size != 23) {
                    errors.fetch_add(1);
                }
                void *fh = nullptr;
                if (adapter.open("hello.txt", false, &fh) == 0 && fh) {
                    char b[8]{};
                    size_t nr = 0;
                    if (adapter.read(fh, b, 5, 0, &nr) != 0 || nr != 5) {
                        errors.fetch_add(1);
                    }
                    adapter.close(fh);
                } else {
                    errors.fetch_add(1);
                }
            }
        });
    }
    for (auto &th : threads) th.join();
    CHECK("serialize_calls prevents concurrent re-entry into non-thread-safe FUSE callbacks",
          errors.load() == 0 && state.max_in_flight.load() == 1);
}

void test_fuse2_legacy_callbacks() {
    MemFuseState state;
    fuse_operations ops{};
    ops.getattr_v2 = v2_getattr;
    ops.readdir_v2 = v2_readdir;
    ops.read = mem_read; // stateless (no open/release!)

    plyfs::FuseAdapterOptions opts;
    opts.read_only = true;
    opts.user_data = &state;

    plyfs::FuseOpsAdapter adapter(ops, opts);
    plyfs::PosixStat st{};
    CHECK("FUSE2 getattr_v2 works", adapter.stat("hello.txt", &st) == 0 && st.size == 23);

    std::vector<plyfs::PosixDirEntry> entries;
    CHECK("FUSE2 readdir_v2 + backfill works",
          adapter.readdir("", &entries) == 0 && entries.size() == 1 &&
          entries[0].name == "hello.txt" && entries[0].size == 23);

    void *fh = nullptr;
    char buf[16]{};
    size_t nr = 0;
    CHECK("Stateless FUSE (no open/release) reads cleanly",
          adapter.open("hello.txt", false, &fh) == 0 &&
          adapter.read(fh, buf, 5, 0, &nr) == 0 && nr == 5 &&
          std::memcmp(buf, "Hello", 5) == 0 &&
          adapter.close(fh) == 0);
}

// Helper to append a POSIX.1-1988 ustar entry to an in-memory TAR archive
void append_ustar_entry(std::vector<unsigned char> &tar,
                        const std::string &name,
                        char typeflag,
                        uint32_t mode,
                        int64_t mtime,
                        const std::string &payload,
                        const std::string &linkname = "",
                        const std::string &prefix = "") {
    unsigned char hdr[512]{};
    std::memcpy(hdr + 0, name.data(), std::min<size_t>(name.size(), 100));
    std::snprintf(reinterpret_cast<char *>(hdr + 100), 8, "%07o", mode & 07777u);
    std::snprintf(reinterpret_cast<char *>(hdr + 108), 8, "%07o", 0u);
    std::snprintf(reinterpret_cast<char *>(hdr + 116), 8, "%07o", 0u);
    const unsigned long long fsize = (typeflag == '0') ? static_cast<unsigned long long>(payload.size()) : 0ULL;
    std::snprintf(reinterpret_cast<char *>(hdr + 124), 12, "%011llo", fsize);
    std::snprintf(reinterpret_cast<char *>(hdr + 136), 12, "%011llo", static_cast<unsigned long long>(mtime));
    std::memset(hdr + 148, ' ', 8);
    hdr[156] = static_cast<unsigned char>(typeflag);
    if (!linkname.empty()) {
        std::memcpy(hdr + 157, linkname.data(), std::min<size_t>(linkname.size(), 100));
    }
    std::memcpy(hdr + 257, "ustar", 6);
    hdr[263] = '0';
    hdr[264] = '0';
    if (!prefix.empty()) {
        std::memcpy(hdr + 345, prefix.data(), std::min<size_t>(prefix.size(), 155));
    }
    unsigned int csum = 0;
    for (int i = 0; i < 512; ++i) csum += hdr[i];
    std::snprintf(reinterpret_cast<char *>(hdr + 148), 7, "%06o", csum);
    hdr[155] = ' ';

    tar.insert(tar.end(), hdr, hdr + 512);
    if (typeflag == '0' && !payload.empty()) {
        tar.insert(tar.end(), payload.begin(), payload.end());
        const size_t rem = payload.size() % 512;
        if (rem != 0) tar.insert(tar.end(), 512 - rem, 0);
    }
}

void test_real_pure_c_tarfs_port() {
    std::vector<unsigned char> archive;
    const std::string readme = "PlyFS pure-C99 FUSE3 tarfs port works!\n";
    const std::string bin_data = "\x01\x02\x03\x04PLYFS-TARFS\xFE\xFF";
    append_ustar_entry(archive, "docs/", '5', 0755, 1720000000, "");
    append_ustar_entry(archive, "docs/readme.txt", '0', 0644, 1720000100, readme);
    // Implicit parent dirs (nested/deep) + ustar prefix concatenation
    append_ustar_entry(archive, "bin.dat", '0', 0640, 1720000200, bin_data, "", "nested/deep");
    append_ustar_entry(archive, "latest.txt", '2', 0777, 1720000300, "", "docs/readme.txt");
    archive.insert(archive.end(), 1024, 0); // two EOF zero blocks

    plyfs_fuse_operations ops{};
    tarfs_fill_fuse_ops(&ops);

    // 1. Direct FuseOpsAdapter verification (statfs, access, readlink, opendir/readdir/releasedir)
    {
        struct tarfs_ctx *ctx = tarfs_create_from_buffer(archive.data(), archive.size());
        CHECK("tarfs_create_from_buffer parses ustar archive", ctx != nullptr);
        plyfs::FuseAdapterOptions opts;
        opts.root_utf8 = "tarfs://in-memory.tar";
        opts.read_only = true;
        opts.user_data = ctx; // owned and freed by tarfs_destroy!

        plyfs::FuseOpsAdapter adapter(ops, opts);
        plyfs::PosixStat st{};
        CHECK("tarfs stat implicit parent dir nested/deep",
              adapter.stat("nested/deep", &st) == 0 && st.is_dir);
        CHECK("tarfs stat ustar prefix+name file",
              adapter.stat("nested/deep/bin.dat", &st) == 0 && !st.is_dir &&
              st.size == bin_data.size());

        std::string target;
        CHECK("tarfs readlink resolves symlink",
              adapter.readlink("latest.txt", &target) == 0 && target == "docs/readme.txt");

        plyfs::PosixStatVfs svfs{};
        CHECK("tarfs statfs reports 512B blocks and node count",
              adapter.statfs(&svfs) == 0 && svfs.bsize == 512 && svfs.files >= 6);
        CHECK("tarfs access R_OK succeeds and W_OK returns EROFS",
              adapter.access("docs/readme.txt", PLYFS_R_OK) == 0 &&
              adapter.access("docs/readme.txt", PLYFS_W_OK) == EROFS);
    }

    // 2. Full UTF-16 Backend integration via make_fuse_backend()
    {
        struct tarfs_ctx *ctx = tarfs_create_from_buffer(archive.data(), archive.size());
        plyfs::FuseAdapterOptions opts;
        opts.root_utf8 = "tarfs://backend.tar";
        opts.read_only = true;
        opts.user_data = ctx;

        auto backend = plyfs::make_fuse_backend(ops, opts);
        CHECK("tarfs make_fuse_backend creates valid Backend", backend != nullptr && backend->is_readonly());
        std::vector<DirEntry> root_entries;
        CHECK("tarfs Backend::readdir root has docs, nested, latest.txt",
              backend->readdir(L"", &root_entries) == 0 && root_entries.size() == 3);

        FileHandle fh = nullptr;
        CHECK("tarfs Backend::open docs\\readme.txt",
              backend->open(L"docs\\readme.txt", &fh, false) == 0 && fh != nullptr);
        char buf[64]{};
        size_t nr = 0;
        CHECK("tarfs Backend::read exact content",
              backend->read(fh, buf, sizeof(buf) - 1, 0, &nr) == 0 &&
              nr == readme.size() && std::string(buf, nr) == readme);
        CHECK("tarfs Backend::close", backend->close(fh) == 0);

        FileHandle bfh = nullptr;
        CHECK("tarfs Backend::open nested\\deep\\bin.dat",
              backend->open(L"nested\\deep\\bin.dat", &bfh, false) == 0 && bfh != nullptr);
        char slice[16]{};
        CHECK("tarfs Backend::read offset slice from binary entry",
              backend->read(bfh, slice, 11, 4, &nr) == 0 && nr == 11 &&
              std::memcmp(slice, "PLYFS-TARFS", 11) == 0);
        CHECK("tarfs Backend::close binary entry", backend->close(bfh) == 0);
    }
}

void test_mknod_fallback_create() {
    MemFuseState state;
    fuse_operations ops = make_mem_ops();
    ops.create = nullptr; // Force FuseOpsAdapter::create() -> ops.mknod + ops.open fallback
    ops.mknod = [](const char *path, uint32_t mode, uint64_t /*rdev*/) -> int {
        auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
        if (st->nodes.count(path)) return -EEXIST;
        MemNode n;
        n.mode = S_IFREG | (mode & 0777u);
        st->nodes[path] = std::move(n);
        return 0;
    };

    plyfs::FuseAdapterOptions opts;
    opts.root_utf8 = "memfuse://mknod";
    opts.read_only = false;
    opts.user_data = &state;
    plyfs::FuseOpsAdapter adapter(ops, opts);

    void *fh = nullptr;
    CHECK("create falls back to mknod + open when ops.create is NULL",
          adapter.create("via_mknod.txt", 0644, &fh) == 0 && fh != nullptr);
    const std::string payload = "created-via-mknod";
    size_t nw = 0;
    CHECK("write to mknod-created file succeeds",
          adapter.write(fh, payload.data(), payload.size(), 0, &nw) == 0 && nw == payload.size());
    CHECK("close mknod-created file", adapter.close(fh) == 0);

    plyfs::PosixStat st{};
    CHECK("stat mknod-created file sees written size",
          adapter.stat("via_mknod.txt", &st) == 0 && !st.is_dir && st.size == payload.size());
}

} // namespace

int main() {
    test_fuse3_readonly_and_backend();
    test_fuse3_readwrite_and_extended_ops();
    test_fuse3_serialize_calls();
    test_fuse2_legacy_callbacks();
    test_real_pure_c_tarfs_port();
    test_mknod_fallback_create();
    std::printf("test_fuse_ops_adapter: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
