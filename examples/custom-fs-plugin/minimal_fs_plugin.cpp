#include <vfsbridge/posix_backend_adapter.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>

class HelloRoFs final : public plyfs::PosixFsOps {
    static constexpr char kBody[] = "Hello from a 50-line plyfs VFS plugin!\n";
public:
    int stat(const char *p, plyfs::PosixStat *out) override {
        if (!p || !out) return EINVAL;
        if (!p[0] || !std::strcmp(p, "/")) { out->is_dir = true; out->mode = 0040555; return 0; }
        if (std::strcmp(p, "hello.txt") && std::strcmp(p, "/hello.txt")) return ENOENT;
        *out = {}; out->mode = 0100444; out->size = sizeof(kBody) - 1; return 0;
    }
    int open(const char *p, bool w, void **fh) override {
        if (w) return EROFS;
        plyfs::PosixStat st{}; if (int rc = stat(p, &st)) return rc;
        *fh = reinterpret_cast<void *>(st.is_dir ? 2 : 1); return 0;
    }
    int create(const char *, uint32_t, void **) override { return EROFS; }
    int read(void *fh, void *buf, size_t n, uint64_t off, size_t *got) override {
        if (reinterpret_cast<uintptr_t>(fh) != 1 || !got) return EBADF;
        size_t len = sizeof(kBody) - 1;
        *got = (off < len) ? std::min<size_t>(n, len - static_cast<size_t>(off)) : 0;
        if (*got) std::memcpy(buf, kBody + off, *got);
        return 0;
    }
    int write(void *, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int close(void *) override { return 0; }
    int readdir(const char *p, std::vector<plyfs::PosixDirEntry> *out) override {
        if (!out || (p && p[0] && std::strcmp(p, "/"))) return ENOENT;
        out->push_back({"hello.txt", 2, 0100444, sizeof(kBody) - 1, 0, 0, 0, false});
        return 0;
    }
    int mkdir(const char *, uint32_t) override { return EROFS; }
    int unlink(const char *) override { return EROFS; }
    int rmdir(const char *) override { return EROFS; }
    int rename(const char *, const char *) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return "mem://hello"; }
};

int main() {
    plyfs::PosixBackendAdapter adapter(std::make_unique<HelloRoFs>());
    FileHandle fh{}; size_t got = 0; char buf[64]{};
    if (adapter.open(L"hello.txt", &fh, false) != 0) return 1;
    if (adapter.read(fh, buf, sizeof(buf) - 1, 0, &got) != 0) return 2;
    adapter.close(fh);
    std::cout << std::string(buf, got);
    return std::string(buf, got).find("50-line plyfs") != std::string::npos ? 0 : 3;
}
