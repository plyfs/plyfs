/**
 * @file mock_demo_backend_plugin.cpp
 *
 * FA15.13 专项测试插件：独立编译为 mock-demo-backend.dll，不进入产品 install，
 * 用于黑盒证明 fastfsctl / FormatProbe / PluginLoader / Shell 能在零 C++ 改动下
 * 自动发现、校验 OptionSpec 并挂载新后端。
 */

#include "../src/backends/common/block_image_port.h"
#include "../src/vfsbridge/posix_backend_adapter.h"
#include "../src/vfsbridge/vfsbridge.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

class MockDemoFs final : public plyfs::PosixFsOps {
public:
    explicit MockDemoFs(std::string source_utf8, std::string payload)
        : root_utf8_(std::move(source_utf8)), payload_(std::move(payload)) {}

    int stat(const char *path, plyfs::PosixStat *out) override {
        if (!path || !out) return EINVAL;
        *out = {};
        if (std::strcmp(path, "/") == 0 || path[0] == '\0') {
            out->is_dir = true;
            out->mode = 0555;
            return 0;
        }
        const char *rel = path[0] == '/' ? path + 1 : path;
        if (std::strcmp(rel, "hello.txt") == 0) {
            out->is_dir = false;
            out->mode = 0444;
            out->size = payload_.size();
            return 0;
        }
        return ENOENT;
    }

    int open(const char *path, bool writeable, void **fh_out) override {
        if (writeable) return EROFS;
        if (!path || !fh_out) return ENOENT;
        const char *rel = path[0] == '/' ? path + 1 : path;
        if (std::strcmp(rel, "hello.txt") != 0) return ENOENT;
        *fh_out = reinterpret_cast<void *>(1);
        return 0;
    }

    int create(const char *, uint32_t, void **) override { return EROFS; }

    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override {
        if (fh != reinterpret_cast<void *>(1) || !bytes_read) return EBADF;
        *bytes_read = 0;
        if (offset >= payload_.size()) return 0;
        const size_t avail = static_cast<size_t>(payload_.size() - offset);
        const size_t n = size < avail ? size : avail;
        if (n > 0) std::memcpy(buf, payload_.data() + offset, n);
        *bytes_read = n;
        return 0;
    }

    int write(void *, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int close(void *) override { return 0; }

    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override {
        if (!path || (std::strcmp(path, "/") != 0 && path[0] != '\0') || !out) {
            return ENOTDIR;
        }
        out->clear();
        plyfs::PosixDirEntry ent{};
        ent.name = "hello.txt";
        ent.is_dir = false;
        ent.mode = 0444;
        ent.size = payload_.size();
        out->push_back(std::move(ent));
        return 0;
    }

    int mkdir(const char *, uint32_t) override { return EROFS; }
    int unlink(const char *) override { return EROFS; }
    int rmdir(const char *) override { return EROFS; }
    int rename(const char *, const char *) override { return EROFS; }
    int truncate(const char *, uint64_t) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return root_utf8_; }

private:
    std::string root_utf8_;
    std::string payload_;
};

std::unique_ptr<Backend> create_mock_demo_backend(const std::wstring &path) {
    unionfs_backends::FileBlockImagePort port(path, true);
    if (!port.is_open() || port.size() == 0 || port.size() > 65536) {
        return nullptr;
    }
    std::string payload(static_cast<size_t>(port.size()), '\0');
    if (!port.pread(payload.data(), payload.size(), 0)) {
        return nullptr;
    }
    auto fs = std::make_unique<MockDemoFs>(port.utf8_path(), std::move(payload));
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

bool probe_mock_demo(const std::wstring &path) {
    return path.size() >= 7 &&
           _wcsicmp(path.c_str() + path.size() - 7, L".mockfs") == 0;
}

} // namespace

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "mockdemo";
    desc.plugin_dll = L"mock-demo-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_mock_demo_backend;
    desc.probe_path = probe_mock_demo;
    desc.extensions = {".mockfs"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 195;
    desc.options = {
        {"volume", BackendOptionType::Enum, true, false, "", {"alpha", "beta"}, 0, 0, false,
         "Mock volume slot"},
        {"limit", BackendOptionType::Integer, false, false, "16", {}, 1, 100, true,
         "Bounded mock block limit"},
        {"token", BackendOptionType::Secret, false, true, "", {}, 0, 0, false,
         "Sensitive access token"},
    };
    vfsbridge_register_backend_desc(desc);
}
