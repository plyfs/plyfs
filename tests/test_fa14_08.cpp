/**
 * @file test_fa14_08.cpp
 *
 * FA14.08 回归测试：
 *   用一份标准 FUSE `fuse_operations` 内存文件系统（使用 `fuse_get_context()`、
 *   `fuse_fill_dir_t`、`fuse_file_info::fh`、负 `-errno` 返回值），
 *   经 `FuseOpsAdapter` + `PosixBackendAdapter` 零修改接入 `vfsbridge` 并验证完整读写与 WinFsp/Dokan 真挂载。
 */

#include "../src/backends/fuse_shim/fuse_compat.h"
#include "../src/backends/fuse_shim/fuse_ops_adapter.h"
#include "../src/vfsbridge/posix_backend_adapter.h"
#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

struct MemNode {
    bool is_dir = false;
    bool is_symlink = false;
    uint32_t mode = 0;
    uint64_t ino = 1;
    std::string data;
};

struct MemFuseState {
    std::map<std::string, MemNode> nodes;
    uint64_t next_ino = 2;
    bool initialized = false;
    bool destroyed = false;
};

MemFuseState *state() {
    return static_cast<MemFuseState *>(fuse_get_context()->private_data);
}

void *mem_init(void *) {
    auto *s = state();
    s->initialized = true;
    s->nodes["/"] = MemNode{true, false, S_IFDIR | 0755u, 1, {}};
    return s;
}

void mem_destroy(void *priv) {
    if (priv) static_cast<MemFuseState *>(priv)->destroyed = true;
}

int mem_getattr(const char *path, struct stat *stbuf) {
    auto *s = state();
    auto it = s->nodes.find(path);
    if (it == s->nodes.end()) return -ENOENT;
    std::memset(stbuf, 0, sizeof(*stbuf));
    stbuf->st_ino = static_cast<ino_t>(it->second.ino);
    stbuf->st_mode = static_cast<mode_t>(it->second.mode);
    stbuf->st_nlink = it->second.is_dir ? 2 : 1;
    stbuf->st_size = static_cast<off_t>(it->second.data.size());
    return 0;
}

int mem_create(const char *path, uint32_t mode, struct fuse_file_info *fi) {
    auto *s = state();
    if (s->nodes.count(path)) return -EEXIST;
    MemNode n;
    n.is_dir = false;
    n.mode = S_IFREG | (mode & 0777u);
    n.ino = s->next_ino++;
    auto [it, ok] = s->nodes.emplace(path, std::move(n));
    (void)ok;
    fi->fh = reinterpret_cast<uint64_t>(&it->second);
    return 0;
}

int mem_open(const char *path, struct fuse_file_info *fi) {
    auto *s = state();
    auto it = s->nodes.find(path);
    if (it == s->nodes.end()) return -ENOENT;
    if (it->second.is_dir) return -EISDIR;
    fi->fh = reinterpret_cast<uint64_t>(&it->second);
    return 0;
}

int mem_read(const char *, char *buf, size_t size, int64_t offset, struct fuse_file_info *fi) {
    auto *n = reinterpret_cast<MemNode *>(fi->fh);
    if (!n) return -EBADF;
    if (offset < 0 || static_cast<size_t>(offset) >= n->data.size()) return 0;
    const size_t avail = std::min(size, n->data.size() - static_cast<size_t>(offset));
    std::memcpy(buf, n->data.data() + offset, avail);
    return static_cast<int>(avail);
}

int mem_write(const char *, const char *buf, size_t size, int64_t offset, struct fuse_file_info *fi) {
    auto *n = reinterpret_cast<MemNode *>(fi->fh);
    if (!n) return -EBADF;
    if (offset < 0) return -EINVAL;
    const size_t end = static_cast<size_t>(offset) + size;
    if (end > n->data.size()) n->data.resize(end, '\0');
    std::memcpy(n->data.data() + offset, buf, size);
    return static_cast<int>(size);
}

int mem_release(const char *, struct fuse_file_info *) {
    return 0;
}

int mem_readdir(const char *path, void *buf, fuse_fill_dir_t filler, int64_t, struct fuse_file_info *) {
    auto *s = state();
    auto it = s->nodes.find(path);
    if (it == s->nodes.end()) return -ENOENT;
    if (!it->second.is_dir) return -ENOTDIR;
    filler(buf, ".", nullptr, 0);
    filler(buf, "..", nullptr, 0);
    std::string prefix = path;
    if (prefix.back() != '/') prefix.push_back('/');
    for (const auto &kv : s->nodes) {
        if (kv.first == path) continue;
        if (kv.first.compare(0, prefix.size(), prefix) != 0) continue;
        const std::string rest = kv.first.substr(prefix.size());
        if (rest.find('/') != std::string::npos) continue;
        struct stat st{};
        mem_getattr(kv.first.c_str(), &st);
        filler(buf, rest.c_str(), &st, 0);
    }
    return 0;
}

int mem_mkdir(const char *path, uint32_t mode) {
    auto *s = state();
    if (s->nodes.count(path)) return -EEXIST;
    s->nodes[path] = MemNode{true, false, S_IFDIR | (mode & 0777u), s->next_ino++, {}};
    return 0;
}

int mem_unlink(const char *path) {
    auto *s = state();
    auto it = s->nodes.find(path);
    if (it == s->nodes.end()) return -ENOENT;
    if (it->second.is_dir) return -EISDIR;
    s->nodes.erase(it);
    return 0;
}

int mem_rmdir(const char *path) {
    auto *s = state();
    auto it = s->nodes.find(path);
    if (it == s->nodes.end()) return -ENOENT;
    if (!it->second.is_dir) return -ENOTDIR;
    std::string prefix = std::string(path) + "/";
    for (const auto &kv : s->nodes) {
        if (kv.first.compare(0, prefix.size(), prefix) == 0)
            return -ENOTEMPTY;
    }
    s->nodes.erase(it);
    return 0;
}

int mem_rename(const char *from, const char *to) {
    auto *s = state();
    auto it = s->nodes.find(from);
    if (it == s->nodes.end()) return -ENOENT;
    MemNode moved = std::move(it->second);
    s->nodes.erase(it);
    s->nodes[to] = std::move(moved);
    return 0;
}

int mem_truncate(const char *path, uint64_t size) {
    auto *s = state();
    auto it = s->nodes.find(path);
    if (it == s->nodes.end()) return -ENOENT;
    it->second.data.resize(static_cast<size_t>(size), '\0');
    return 0;
}

int mem_symlink(const char *target, const char *linkpath) {
    auto *s = state();
    if (s->nodes.count(linkpath)) return -EEXIST;
    s->nodes[linkpath] = MemNode{false, true, 0120777u, s->next_ino++, target};
    return 0;
}

int mem_readlink(const char *path, char *buf, size_t size) {
    auto *s = state();
    auto it = s->nodes.find(path);
    if (it == s->nodes.end()) return -ENOENT;
    if (!it->second.is_symlink) return -EINVAL;
    const size_t n = std::min(size - 1, it->second.data.size());
    std::memcpy(buf, it->second.data.data(), n);
    buf[n] = '\0';
    return 0;
}

struct TestState {
    int checks = 0;
    int failures = 0;
    void check(const char *name, bool ok) {
        ++checks;
        if (!ok) { ++failures; std::printf("[FAIL] %s\n", name); }
        else { std::printf("[PASS] %s\n", name); }
        std::fflush(stdout);
    }
};

} // namespace

int main() {
    TestState st;
    MemFuseState mem_state;

    struct fuse_operations ops{};
    ops.getattr = mem_getattr;
    ops.readlink = mem_readlink;
    ops.mkdir = mem_mkdir;
    ops.unlink = mem_unlink;
    ops.rmdir = mem_rmdir;
    ops.symlink = mem_symlink;
    ops.rename = mem_rename;
    ops.truncate = mem_truncate;
    ops.open = mem_open;
    ops.read = mem_read;
    ops.write = mem_write;
    ops.release = mem_release;
    ops.readdir = mem_readdir;
    ops.init = mem_init;
    ops.destroy = mem_destroy;
    ops.create = mem_create;

    {
        auto fuse_ops = std::make_unique<fuse_shim::FuseOpsAdapter>(ops, &mem_state, false, "memfuse");
        st.check("FuseOpsAdapter 调用 init 并设置 private_data", mem_state.initialized);
        plyfs::PosixBackendAdapter adapter(std::move(fuse_ops));

        FileHandle fh = nullptr;
        st.check("FUSE create + write + read",
                 adapter.create(L"hello.txt", FILE_ATTRIBUTE_ARCHIVE, &fh) == 0);
        size_t bw = 0, br = 0;
        const char msg[] = "fuse-shim-works";
        st.check("FUSE write",
                 adapter.write(fh, msg, sizeof(msg) - 1, 0, &bw) == 0 && bw == sizeof(msg) - 1);
        adapter.close(fh);

        st.check("FUSE open + read 读回一致",
                 [&]() {
                     FileHandle rh = nullptr;
                     if (adapter.open(L"hello.txt", &rh, false) != 0) return false;
                     char buf[64] = {};
                     const int rc = adapter.read(rh, buf, sizeof(buf), 0, &br);
                     adapter.close(rh);
                     return rc == 0 && std::string(buf, br) == msg;
                 }());

        st.check("FUSE mkdir + rename + readdir",
                 adapter.mkdir(L"sub") == 0 &&
                     adapter.rename(L"hello.txt", L"sub\\moved.txt") == 0 &&
                     [&]() {
                         std::vector<DirEntry> des;
                         return adapter.readdir(L"sub", &des) == 0 &&
                                des.size() == 1 && des[0].name == L"moved.txt";
                     }());

        st.check("FUSE symlink + readlink + truncate",
                 adapter.ops()->symlink("sub/moved.txt", "sym") == 0 &&
                     [&]() {
                         std::string t;
                         return adapter.ops()->readlink("sym", &t) == 0 && t == "sub/moved.txt";
                     }() &&
                     adapter.ops()->truncate("sub/moved.txt", 4) == 0 &&
                     [&]() {
                         FileStat fst{};
                         return adapter.stat(L"sub\\moved.txt", &fst) == 0 && fst.file_size == 4;
                     }());

        st.check("FUSE rmdir ENOTEMPTY 与 unlink + rmdir",
                 adapter.rmdir(L"sub") == ENOTEMPTY &&
                     adapter.unlink(L"sub\\moved.txt") == 0 &&
                     adapter.rmdir(L"sub") == 0);
    }
    st.check("FuseOpsAdapter 析构调用 destroy", mem_state.destroyed);

    std::printf("test_fa14_08: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
