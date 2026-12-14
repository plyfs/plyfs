#include "unionfs/env_backend.h"
#include "unionfs/overlay_filters.h"
#include "vfsbridge/vfsbridge.h"
#include <windows.h>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
static std::atomic<int> created{0}, destroyed{0};
static std::atomic<size_t> configured_mb{0};
class TestReader final : public Backend {
public:
    TestReader() { ++created; }
    ~TestReader() override { ++destroyed; }
    int stat(const std::wstring &path, FileStat *out) override {
        if (!path.empty() && path[0] == L'e') return ENOENT;
        *out = {};
        out->file_size = 1;
        return 0;
    }
    int open(const std::wstring &path, FileHandle *out, bool) override {
        if (!path.empty() && path[0] == L'd') return EACCES;
        *out = this;
        return 0;
    }
    int read(FileHandle, void *buf, size_t size, uint64_t offset, size_t *done) override {
        *done = offset == 0 && size > 0 ? 1 : 0;
        if (*done) *static_cast<char *>(buf) = 'x';
        return 0;
    }
    int close(FileHandle) override { return 0; }
    int create(const std::wstring &, uint32_t, FileHandle *) override { return EROFS; }
    int write(FileHandle, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int readdir(const std::wstring &, std::vector<DirEntry> *) override { return ENOTSUP; }
    int mkdir(const std::wstring &) override { return EROFS; }
    int unlink(const std::wstring &) override { return EROFS; }
    int rmdir(const std::wstring &) override { return EROFS; }
    int rename(const std::wstring &, const std::wstring &) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::wstring base_path() const override { return {}; }
    void configure_cache(const BackendCacheHints &hints) override {
        if (hints.has_data_cache_mb) configured_mb = hints.data_cache_mb;
    }
    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override { return EROFS; }
    int query_block(const std::wstring &, uint64_t, bool *) override { return ENOENT; }
    int mark_block(const std::wstring &, uint64_t) override { return EROFS; }
    int snapshot(const std::wstring &, const std::wstring &) override { return EROFS; }
    int rollback(const std::wstring &, const std::wstring &) override { return EROFS; }
};
static std::unique_ptr<Backend> make_test_reader(const std::wstring &) { return std::make_unique<TestReader>(); }


// The upper can change between lookups. A missing parent permits an early
// exit only after checking its sibling whiteout; the result must not be cached.
static bool overlay_tests(const fs::path &directory, const fs::path &index) {
    const auto root = directory / (L"upper-" + std::to_wstring(GetCurrentProcessId()));
    if (!fs::create_directory(root)) return false;
    auto upper = vfsbridge_create_backend_by_name("ntfs", root.wstring());
    if (!upper) return false;
    FrontendConfig config;
    SubmountSpec sm;
    sm.mount_prefix = L"node_modules\\pkg";
    sm.source_path = index.wstring();
    config.submounts.push_back(sm);
    auto view = create_filtered_overlay(std::move(upper), {}, config);
    const std::wstring path = L"node_modules\\pkg\\f0";
    if (!view || view->lookup(path).layer != Layer::Lower) return false;
    const auto parent = root / "node_modules";
    std::ofstream(root / "node_modules.wh").close();
    if (view->lookup(path).layer != Layer::NotFound) return false;
    fs::remove(root / "node_modules.wh");
    fs::create_directory(parent);
    std::ofstream(parent / ".opaque").close();
    if (view->lookup(path).layer != Layer::NotFound) return false;
    fs::remove(parent / ".opaque");
    std::ofstream(parent / "pkg").close();
    if (view->lookup(path).layer != Layer::NotFound) return false;
    fs::remove(parent / "pkg");
    if (view->lookup(path).layer != Layer::Lower) return false;

    FileHandle h = nullptr;
    Layer layer{};
    int li = -1;
    if (view->open_ex(path, true, &h, &layer, &li) || layer != Layer::Upper) return false;
    size_t n = 0;
    if (view->write(h, "y", 1, 0, &n) || n != 1 || view->close_at(h, layer, li)) return false;
    char c = 0;
    if (view->read_visible(path, &c, 1, 0, &n) || n != 1 || c != 'y') return false;
    if (view->delete_path(path) || view->lookup(path).layer != Layer::Whiteouted) return false;
    view.reset();
    fs::remove(parent / "pkg" / "f0.wh");
    fs::remove(parent / "pkg");
    fs::remove(parent);
    fs::remove(root);
    return true;
}

static bool reader_tests(const fs::path &directory) {
    fs::create_directories(directory);
    BackendDescriptor desc; desc.name = "dwarfs"; desc.creator = make_test_reader;
    vfsbridge_register_backend_desc(desc);
    const auto index = directory / L"readers.plyenv";
    {
        std::ofstream out(index, std::ios::binary | std::ios::trunc);
        out << "PLYFS-ENV\t1\n";
        for (int i = 0; i < 5; ++i) {
            std::string segment(32, static_cast<char>('a' + i));
            std::ofstream image(directory / (segment + ".dwarfs"), std::ios::binary);
            out << "F\t0\t1\t" << segment << "\t" << std::string(64, 'f') << "\tf" << i << "\n";
        }
        out << "F\t0\t1\t" << std::string(32, 'a') << "\t" << std::string(64, 'e') << "\tbad\n";
        out << "F\t0\t1\t" << std::string(32, 'a') << "\t" << std::string(64, 'd') << "\tdenied\n";
    }
    auto backend = make_env_backend(index.wstring());
    if (!backend) return false;
    BackendCacheHints hints;
    hints.has_data_cache_mb = true;
    hints.data_cache_mb = 8;
    backend->configure_cache(hints);
    std::atomic<bool> ok{true};
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) threads.emplace_back([&] {
        for (int j = 0; j < 20; ++j) {
            FileHandle h = nullptr;
            if (backend->open(L"f0", &h, false)) { ok = false; return; }
            char c = 0; size_t n = 0;
            if (backend->read(h, &c, 1, 0, &n) || n != 1 || c != 'x' || backend->close(h)) ok = false;
        }
    });
    for (auto &thread : threads) thread.join();
    if (!ok || created != 1 || configured_mb != 2) return false;
    FileHandle failure = nullptr;
    if (backend->open(L"missing", &failure, false) != ENOENT ||
        backend->open(L"bad", &failure, false) != EIO ||
        backend->open(L"denied", &failure, false) != EACCES || failure != nullptr) return false;
    FileHandle pinned = nullptr;
    if (backend->open(L"f0", &pinned, false)) return false;
    for (int i = 1; i < 5; ++i) {
        FileHandle h = nullptr;
        if (backend->open(L"f" + std::to_wstring(i), &h, false) || backend->close(h)) return false;
    }
    char c = 0; size_t n = 0;
    if (created != 5 || destroyed != 0 || backend->read(pinned, &c, 1, 0, &n) || c != 'x' || n != 1 || backend->close(pinned) || destroyed != 1) return false;
    backend->trim_idle_caches(0);
    return destroyed == 5 && overlay_tests(directory, index);
}
static bool parser_tests(const fs::path &directory) {
    fs::create_directories(directory);
    const auto index = directory / L"parser-test.plyenv";
    const std::string header = "PLYFS-ENV\t1\n";
    const std::vector<std::string> rejected = {
        header + "D\t0\t../escape\n",
        header + "D\t0\tFoo\nD\t0\tfoo\n",
        header + "D\t0\tmissing/child\n",
        header + "D\t0\tCON.txt\n",
        header + "D\t0\t.opaque\n",
        header + "D\t0\tcache.wh\n",
        header + "D\t0\tindex.cowtmp.1\n",
        header + "D\t0\tdir",
        header + "F\t0\t0\t" + std::string(32, '0') + "\t" + std::string(64, 'b') + "\tfile\n"
    };
    for (const auto &data : rejected) {
        { std::ofstream out(index, std::ios::binary | std::ios::trunc); out << data; }
        if (make_env_backend(index.wstring())) return false;
    }
    FrontendConfig config;
    SubmountSpec submount;
    submount.mount_prefix = L"node_modules";
    submount.source_path = index.wstring();
    config.submounts.push_back(submount);
    if (create_filtered_overlay(nullptr, {}, config)) return false;
    { std::ofstream out(index, std::ios::binary | std::ios::trunc); out << header << "D\t42\tDirectory\n"; }
    auto backend = make_env_backend(index.wstring());
    FileStat st;
    std::vector<DirEntry> children;
    return backend && backend->stat(L"directory", &st) == 0 && st.is_directory &&
           st.last_write_time == 42 && backend->readdir(L"", &children) == 0 &&
           children.size() == 1 && children[0].name == L"Directory" &&
           backend->stat(L"missing", &st) == ENOENT;
}
static bool compare_tree(Backend &backend, const fs::path &root, const std::wstring &relative) {
    std::vector<DirEntry> entries;
    if (backend.readdir(relative, &entries)) return false;
    std::set<std::wstring> names;
    for (const auto &entry : entries) {
        names.insert(entry.name);
        auto child = relative.empty() ? entry.name : relative + L"/" + entry.name;
        auto disk = root / fs::path(child);
        FileStat st;
        if (backend.stat(child, &st) || st.is_directory != fs::is_directory(disk)) return false;
        if (st.is_directory) {
            if (!compare_tree(backend, root, child)) return false;
        } else {
            std::ifstream in(disk, std::ios::binary);
            if (!in || fs::file_size(disk) != st.file_size) return false;
            FileHandle handle = nullptr;
            if (backend.open(child, &handle, false)) return false;
            std::vector<char> expected(65536), actual(65536);
            bool ok = true;
            uint64_t offset = 0;
            while (in) {
                in.read(expected.data(), expected.size());
                auto count = static_cast<size_t>(in.gcount());
                if (!count) break;
                size_t got = 0;
                if (backend.read(handle, actual.data(), count, offset, &got) || got != count ||
                    !std::equal(expected.begin(), expected.begin() + count, actual.begin())) { ok = false; break; }
                offset += count;
            }
            if (backend.close(handle) || !ok) return false;
        }
    }
    size_t count = 0;
    for (const auto &entry : fs::directory_iterator(root / fs::path(relative))) {
        if (!names.count(entry.path().filename().wstring())) return false;
        ++count;
    }
    return count == entries.size();
}
int wmain(int argc, wchar_t **argv) {
    if (argc == 3 && std::wstring(argv[1]) == L"--parser-tests") {
        bool ok = parser_tests(argv[2]);
        std::cout << (ok ? "parser tests passed\n" : "parser tests failed\n");
        return ok ? 0 : 1;
    }
    if (argc == 3 && std::wstring(argv[1]) == L"--reader-tests") {
        bool ok = reader_tests(argv[2]);
        std::cout << (ok ? "reader tests passed\n" : "reader tests failed\n");
        return ok ? 0 : 1;
    }
    if (argc != 4) { std::cerr << "usage: test_env_backend <dwarfs-backend.dll> <index.plyenv> <original-directory>\n"; return 2; }
    HMODULE module = LoadLibraryW(argv[1]);
    if (!module) { std::cerr << "cannot load dwarfs plugin: " << GetLastError() << "\n"; return 1; }
    auto init = reinterpret_cast<void (*)()>(GetProcAddress(module, "vfsbridge_plugin_init"));
    if (!init) return 1;
    init();
    auto backend = make_env_backend(argv[2]);
    if (!backend) { std::cerr << "invalid index or missing segment\n"; return 1; }
    FileStat missing;
    if (backend->stat(L"__plyenv_missing_test__", &missing) != ENOENT ||
        !compare_tree(*backend, argv[3], L"")) { std::cerr << "tree mismatch\n"; return 1; }
    std::cout << "index and bytes match\n";
    return 0;
}
