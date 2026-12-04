/**
 * @file test_fuse_ops_adapter.cpp
 * @brief Unit tests for the Linux `fuse_operations -> plyfs::PosixFsOps` shim.
 */

#define PLYFS_FUSE_USE_SHORT_NAMES
#include "vfsbridge/fuse_ops_adapter.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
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
    std::string data;
    std::string symlink_target;
    uint64_t ino = 1;
    int64_t mtime_sec = 1700000000;
};

struct MemFuseState {
    std::map<std::string, MemNode> nodes;
    uint64_t next_ino = 10;
    uint64_t next_fh = 100;
    int open_count = 0;
    int release_count = 0;
    bool init_called = false;
    bool destroy_called = false;
    uint32_t last_uid = 0;
    uint32_t last_gid = 0;
    bool readdir_omit_stbuf = false;

    MemFuseState() {
        nodes["/"] = MemNode{true, false, S_IFDIR | 0755u, "", "", 1, 1700000000};
        nodes["/hello.txt"] = MemNode{false, false, S_IFREG | 0644u, "Hello from Linux FUSE!\n", "", 2, 1700000123};
        nodes["/sub"] = MemNode{true, false, S_IFDIR | 0755u, "", "", 3, 1700000000};
        nodes["/sub/data.bin"] = MemNode{false, false, S_IFREG | 0444u, "0123456789ABCDEF", "", 4, 1700000456};
        nodes["/link.txt"] = MemNode{false, true, S_IFLNK | 0777u, "", "/hello.txt", 5, 1700000000};
    }
};

void fill_stat(const MemNode &n, fuse_stat *st) {
    std::memset(st, 0, sizeof(*st));
    st->st_ino = n.ino;
    st->st_mode = n.mode;
    st->st_nlink = n.is_dir ? 2u : 1u;
    st->st_size = n.is_dir ? 0 : static_cast<int64_t>(n.is_symlink ? n.symlink_target.size() : n.data.size());
    st->st_mtim.tv_sec = n.mtime_sec;
    st->st_mtim.tv_nsec = 500000000;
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

int mem_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                int64_t /*offset*/, fuse_file_info * /*fi*/, unsigned int /*flags*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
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
    st->nodes[path] = MemNode{false, false, S_IFREG | (mode & 0777u), "", "", ++st->next_ino, 1700000999};
    fi->fh = ++st->next_fh;
    ++st->open_count;
    return 0;
}

int mem_read(const char *path, char *buf, size_t size, int64_t offset, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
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

int mem_truncate(const char *path, int64_t size, fuse_file_info * /*fi*/) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    auto it = st->nodes.find(path);
    if (it == st->nodes.end()) return -ENOENT;
    it->second.data.resize(static_cast<size_t>(size), '\0');
    return 0;
}

int mem_mkdir(const char *path, uint32_t mode) {
    auto *st = static_cast<MemFuseState *>(fuse_get_context()->private_data);
    if (st->nodes.count(path)) return -EEXIST;
    st->nodes[path] = MemNode{true, false, S_IFDIR | (mode & 0777u), "", "", ++st->next_ino, 1700001000};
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
    ops.readdir = mem_readdir;
    ops.open = mem_open;
    ops.create = mem_create;
    ops.read = mem_read;
    ops.write = mem_write;
    ops.release = mem_release;
    ops.truncate = mem_truncate;
    ops.mkdir = mem_mkdir;
    ops.unlink = mem_unlink;
    ops.rmdir = mem_rmdir;
    ops.rename = mem_rename;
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

        // readdir with inline stbuf
        std::vector<plyfs::PosixDirEntry> entries;
        CHECK("readdir root returns 3 entries (skips . and ..)",
              adapter.readdir("", &entries) == 0 && entries.size() == 3);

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

void test_fuse3_readwrite() {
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
    CHECK("write works", adapter.write(fh, "PlyFS-FUSE", 10, 0, &nw) == 0 && nw == 10);
    CHECK("close written file", adapter.close(fh) == 0);

    CHECK("truncate works", adapter.truncate("work/out.txt", 5) == 0);
    plyfs::PosixStat st{};
    CHECK("truncated size is 5", adapter.stat("work/out.txt", &st) == 0 && st.size == 5);

    CHECK("rename works", adapter.rename("work/out.txt", "work/final.txt") == 0);
    CHECK("old path gone", adapter.stat("work/out.txt", &st) == ENOENT);
    CHECK("new path exists", adapter.stat("work/final.txt", &st) == 0 && st.size == 5);

    CHECK("unlink works", adapter.unlink("work/final.txt") == 0);
    CHECK("rmdir works", adapter.rmdir("work") == 0);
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

} // namespace

int main() {
    test_fuse3_readonly_and_backend();
    test_fuse3_readwrite();
    test_fuse2_legacy_callbacks();
    std::printf("test_fuse_ops_adapter: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
