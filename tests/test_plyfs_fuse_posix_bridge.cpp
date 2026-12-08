/**
 * @file test_plyfs_fuse_posix_bridge.cpp
 * @brief Unit & live FUSE3 integration tests for `Fuse3PosixMount` (`PosixFsOps -> libfuse3`).
 */

#include "fuse3_posix_bridge.h"

#include "vfsbridge/fuse_ops_adapter.h"
#include "tarfs_fuse.h"

#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
#include <common/posix_image_factory.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(desc, cond)                                                       \
    do {                                                                        \
        ++g_checks;                                                             \
        if (!(cond)) {                                                          \
            ++g_failures;                                                       \
            std::fprintf(stderr, "  [FAIL] line %d: %s\n", __LINE__, (desc));   \
        }                                                                       \
    } while (0)

void append_ustar_entry(std::vector<unsigned char> &tar,
                        const std::string &name,
                        char typeflag,
                        uint32_t mode,
                        int64_t mtime,
                        const std::string &payload) {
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
    std::memcpy(hdr + 257, "ustar", 6);
    hdr[263] = '0';
    hdr[264] = '0';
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

class MemRwPosixFs final : public plyfs::PosixFsOps {
public:
    MemRwPosixFs() {
        nodes_[""] = Node{true, S_IFDIR | 0755u, ""};
        nodes_["hello.txt"] = Node{false, S_IFREG | 0644u, "Hello PosixFsOps!\n"};
        nodes_["sub"] = Node{true, S_IFDIR | 0755u, ""};
        nodes_["sub/nested.txt"] = Node{false, S_IFREG | 0644u, "nested-data"};
    }

    struct Node {
        bool is_dir = false;
        uint32_t mode = 0;
        std::string data;
    };

    int stat(const char *path, plyfs::PosixStat *out) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string k = path ? path : "";
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        if (out) {
            *out = plyfs::PosixStat{};
            out->is_dir = it->second.is_dir;
            out->mode = it->second.mode;
            out->nlink = it->second.is_dir ? 2u : 1u;
            out->size = it->second.is_dir ? 0 : it->second.data.size();
        }
        return 0;
    }

    int open(const char *path, bool writeable, void **fh_out) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string k = path ? path : "";
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        if (it->second.is_dir) return EISDIR;
        *fh_out = new std::string(k);
        (void)writeable;
        return 0;
    }

    int create(const char *path, uint32_t mode, void **fh_out) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string k = path ? path : "";
        if (k.empty()) return EEXIST;
        nodes_[k] = Node{false, S_IFREG | (mode & 0777u), ""};
        *fh_out = new std::string(k);
        return 0;
    }

    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override {
        std::lock_guard<std::mutex> lk(mu_);
        auto *k = static_cast<std::string *>(fh);
        auto it = nodes_.find(*k);
        if (it == nodes_.end()) return ENOENT;
        const auto &d = it->second.data;
        if (offset >= d.size()) {
            if (bytes_read) *bytes_read = 0;
            return 0;
        }
        const size_t n = (std::min)(size, d.size() - static_cast<size_t>(offset));
        std::memcpy(buf, d.data() + offset, n);
        if (bytes_read) *bytes_read = n;
        return 0;
    }

    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override {
        std::lock_guard<std::mutex> lk(mu_);
        auto *k = static_cast<std::string *>(fh);
        auto it = nodes_.find(*k);
        if (it == nodes_.end()) return ENOENT;
        auto &d = it->second.data;
        if (offset + size > d.size()) d.resize(static_cast<size_t>(offset + size), '\0');
        std::memcpy(&d[static_cast<size_t>(offset)], buf, size);
        if (bytes_written) *bytes_written = size;
        return 0;
    }

    int close(void *fh) override {
        delete static_cast<std::string *>(fh);
        return 0;
    }

    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override {
        std::lock_guard<std::mutex> lk(mu_);
        if (!out) return EINVAL;
        out->clear();
        const std::string dir = path ? path : "";
        auto dit = nodes_.find(dir);
        if (dit == nodes_.end()) return ENOENT;
        if (!dit->second.is_dir) return ENOTDIR;

        const std::string prefix = dir.empty() ? std::string() : (dir + "/");
        for (const auto &kv : nodes_) {
            if (kv.first.empty() || kv.first == dir) continue;
            if (!prefix.empty() && kv.first.compare(0, prefix.size(), prefix) != 0) continue;
            const std::string rest = kv.first.substr(prefix.size());
            if (rest.find('/') != std::string::npos) continue;
            plyfs::PosixDirEntry de{};
            de.name = rest;
            de.is_dir = kv.second.is_dir;
            de.mode = kv.second.mode;
            de.size = kv.second.is_dir ? 0 : kv.second.data.size();
            out->push_back(std::move(de));
        }
        return 0;
    }

    int mkdir(const char *path, uint32_t mode) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string k = path ? path : "";
        if (k.empty() || nodes_.find(k) != nodes_.end()) return EEXIST;
        nodes_[k] = Node{true, S_IFDIR | (mode & 0777u), ""};
        return 0;
    }

    int unlink(const char *path) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string k = path ? path : "";
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        if (it->second.is_dir) return EISDIR;
        nodes_.erase(it);
        return 0;
    }

    int rmdir(const char *path) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string k = path ? path : "";
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        if (!it->second.is_dir) return ENOTDIR;
        const std::string prefix = k + "/";
        for (const auto &kv : nodes_) {
            if (kv.first.compare(0, prefix.size(), prefix) == 0) return ENOTEMPTY;
        }
        nodes_.erase(it);
        return 0;
    }

    int rename(const char *from, const char *to) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string kf = from ? from : "";
        const std::string kt = to ? to : "";
        auto it = nodes_.find(kf);
        if (it == nodes_.end()) return ENOENT;
        nodes_[kt] = std::move(it->second);
        nodes_.erase(it);
        return 0;
    }

    int truncate(const char *path, uint64_t size) override {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string k = path ? path : "";
        auto it = nodes_.find(k);
        if (it == nodes_.end()) return ENOENT;
        it->second.data.resize(static_cast<size_t>(size), '\0');
        return 0;
    }

    int ftruncate(void *fh, uint64_t size) override {
        std::lock_guard<std::mutex> lk(mu_);
        auto *k = static_cast<std::string *>(fh);
        auto it = nodes_.find(*k);
        if (it == nodes_.end()) return ENOENT;
        it->second.data.resize(static_cast<size_t>(size), '\0');
        return 0;
    }

    bool is_readonly() const override { return false; }
    std::string root_utf8() const override { return "/"; }

private:
    std::mutex mu_;
    std::map<std::string, Node> nodes_;
};

bool read_all_file(const std::string &path, std::string *out) {
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    out->clear();
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out->append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return true;
}

bool can_run_live_fuse_mount() {
    if (::access("/dev/fuse", R_OK | W_OK) != 0) return false;
    return ::access("/usr/bin/fusermount3", X_OK) == 0 ||
           ::access("/bin/fusermount3", X_OK) == 0;
}

} // namespace

int main() {
    std::printf("[Phase1] Running PosixFsOps -> FUSE3 bridge test...\n");

    // 1. Operations table smoke check
    {
        struct fuse_operations ops{};
        plyfs_fuse::fill_posix_fuse_operations(&ops);
        CHECK("fill_posix_fuse_operations populates core handlers",
              ops.init && ops.getattr && ops.readdir && ops.open && ops.read &&
                  ops.write && ops.create && ops.mkdir && ops.unlink && ops.rmdir &&
                  ops.rename && ops.truncate && ops.release && ops.statfs);
    }

    // 2. Live non-root FUSE3 mount verification (if /dev/fuse + fusermount3 available)
    if (!can_run_live_fuse_mount()) {
        std::printf("  [SKIP] /dev/fuse or fusermount3 unavailable; skipping live mount tests\n");
        std::printf("test_plyfs_fuse_posix_bridge: %d checks, %d failures\n", g_checks, g_failures);
        return g_failures == 0 ? 0 : 1;
    }

    const std::string base = "/tmp/plyfs_posix_bridge_" + std::to_string(::getpid());
    ::mkdir(base.c_str(), 0700);

    // 2a. RW in-memory PosixFsOps live mount
    {
        const std::string mnt = base + "/rw_mnt";
        plyfs_fuse::Fuse3PosixMountOptions mopts;
        mopts.mount_point = mnt;
        mopts.fs_name = "plyfs-test-rw";
        mopts.read_only = false;

        plyfs_fuse::Fuse3PosixMount mnt_handle(std::make_unique<MemRwPosixFs>(), mopts);
        CHECK("Fuse3PosixMount RW start()", mnt_handle.start() == 0 && mnt_handle.is_running());

        std::string content;
        CHECK("Read pre-existing file via FUSE3",
              read_all_file(mnt + "/hello.txt", &content) && content == "Hello PosixFsOps!\n");

        // Create & write a new file
        const int fd = ::open((mnt + "/created.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        CHECK("Create new file via FUSE3", fd >= 0);
        if (fd >= 0) {
            const char msg[] = "Written via FUSE3!";
            CHECK("Write new file via FUSE3", ::write(fd, msg, sizeof(msg) - 1) == static_cast<ssize_t>(sizeof(msg) - 1));
            ::close(fd);
        }
        CHECK("Read back created file via FUSE3",
              read_all_file(mnt + "/created.txt", &content) && content == "Written via FUSE3!");

        // Truncate, mkdir, rename, unlink, rmdir
        CHECK("truncate via FUSE3", ::truncate((mnt + "/created.txt").c_str(), 7) == 0);
        CHECK("read truncated file", read_all_file(mnt + "/created.txt", &content) && content == "Written");
        CHECK("mkdir via FUSE3", ::mkdir((mnt + "/newdir").c_str(), 0755) == 0);
        CHECK("rename via FUSE3", ::rename((mnt + "/created.txt").c_str(), (mnt + "/newdir/moved.txt").c_str()) == 0);
        CHECK("unlink via FUSE3", ::unlink((mnt + "/newdir/moved.txt").c_str()) == 0);
        CHECK("rmdir via FUSE3", ::rmdir((mnt + "/newdir").c_str()) == 0);

        mnt_handle.stop();
        CHECK("Fuse3PosixMount RW stop() cleans up", !mnt_handle.is_running());
    }

    // 2b. tarfs_fuse.c (C99 FUSE port) -> FuseOpsAdapter -> Fuse3PosixMount
    {
        std::vector<unsigned char> archive;
        const std::string tar_readme = "Hello from tarfs over FUSE3!\n";
        append_ustar_entry(archive, "docs/", '5', 0755, 1720000000, "");
        append_ustar_entry(archive, "docs/readme.txt", '0', 0644, 1720000100, tar_readme);
        archive.insert(archive.end(), 1024, 0);

        struct tarfs_ctx *tctx = tarfs_create_from_buffer(archive.data(), archive.size());
        CHECK("tarfs_create_from_buffer succeeds", tctx != nullptr);

        plyfs_fuse_operations tar_ops{};
        tarfs_fill_fuse_ops(&tar_ops);
        plyfs::FuseAdapterOptions aopts;
        aopts.read_only = true;
        aopts.serialize_calls = true;
        aopts.user_data = tctx; // owned and freed by tarfs_destroy
        auto fs = std::make_unique<plyfs::FuseOpsAdapter>(tar_ops, aopts);

        const std::string mnt = base + "/tarfs_mnt";
        plyfs_fuse::Fuse3PosixMountOptions mopts;
        mopts.mount_point = mnt;
        mopts.fs_name = "tarfs-c99";
        mopts.read_only = true;

        plyfs_fuse::Fuse3PosixMount mnt_handle(std::move(fs), mopts);
        CHECK("Fuse3PosixMount tarfs start()", mnt_handle.start() == 0 && mnt_handle.is_running());

        DIR *d = ::opendir(mnt.c_str());
        bool saw_entry = false;
        if (d) {
            while (struct dirent *de = ::readdir(d)) {
                if (std::strcmp(de->d_name, "docs") == 0) {
                    saw_entry = true;
                }
            }
            ::closedir(d);
        }
        CHECK("tarfs root listing via FUSE3 sees docs", saw_entry);
        std::string tar_content;
        CHECK("tarfs read docs/readme.txt via FUSE3",
              read_all_file(mnt + "/docs/readme.txt", &tar_content) && tar_content == tar_readme);
        mnt_handle.stop();
    }

#ifdef PLYFS_FUSE_HAS_FA14_BACKENDS
    // 2c. Real demo-qcow2-iso.qcow2#part=1 via open_posix_image_fs -> Fuse3PosixMount
    {
        std::string fmt, err;
        const std::string demo = std::string(PLYFS_TEST_SOURCE_DIR) + "/assets/demo-qcow2-iso.qcow2#part=1";
        if (::access(demo.substr(0, demo.find('#')).c_str(), R_OK) == 0) {
            auto fs = unionfs_backends::open_posix_image_fs(demo, "", true, &fmt, &err);
            CHECK("open_posix_image_fs(demo-qcow2-iso.qcow2#part=1)", fs != nullptr && fmt == "iso");
            if (fs) {
                const std::string mnt = base + "/iso_mnt";
                plyfs_fuse::Fuse3PosixMountOptions mopts;
                mopts.mount_point = mnt;
                mopts.fs_name = "demo-iso";
                mopts.read_only = true;
                plyfs_fuse::Fuse3PosixMount mnt_handle(std::move(fs), mopts);
                CHECK("Fuse3PosixMount demo-qcow2-iso start()", mnt_handle.start() == 0);
                std::string hello;
                CHECK("Read HELLO.TXT from mounted QCOW2->GPT->ISO",
                      read_all_file(mnt + "/HELLO.TXT", &hello) &&
                          hello.find("Hello from plyfs") != std::string::npos);
                mnt_handle.stop();
            }
        }
    }
#endif

    ::rmdir(base.c_str());
    std::printf("test_plyfs_fuse_posix_bridge: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
