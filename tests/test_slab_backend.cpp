#include "unionfs/slab_backend.h"
#include "vfsbridge/vfsbridge.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::abort(); \
    } \
} while (0)

namespace fs = std::filesystem;

static std::string read_all(Backend *b, const std::wstring &path) {
    FileStat st{};
    CHECK(b->stat(path, &st) == 0);
    FileHandle fh = nullptr;
    CHECK(b->open(path, &fh, false) == 0);
    std::string out(static_cast<size_t>(st.file_size), '\0');
    if (st.file_size > 0) {
        size_t got = 0;
        CHECK(b->read(fh, &out[0], out.size(), 0, &got) == 0);
        CHECK(got == out.size());
    }
    CHECK(b->close(fh) == 0);
    return out;
}

static void write_file_simple(Backend *b, const std::wstring &path, const std::string &data) {
    FileHandle fh = nullptr;
    CHECK(b->create(path, 0x20, &fh) == 0);
    size_t wr = 0;
    if (!data.empty()) {
        CHECK(b->write(fh, data.data(), data.size(), 0, &wr) == 0);
        CHECK(wr == data.size());
    }
    CHECK(b->close(fh) == 0);
}

int main() {
    const fs::path tmp = fs::temp_directory_path() / "plyfs_test_slab_backend_v2";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    // 1. Basic CRUD, exact case preservation, partial overwrite, truncate, unlink-while-open
    {
        auto b = vfsbridge_create_backend_by_name("slab", tmp.wstring());
        CHECK(b != nullptr);
        CHECK(plyfs::slab_backend_is_slab(b.get()));

        CHECK(b->mkdir(L"DirA") == 0);
        CHECK(b->mkdir(L"dira") == EEXIST);
        CHECK(b->mkdir(L"DirA\\SubB") == 0);

        write_file_simple(b.get(), L"DirA\\SubB\\Hello.txt", "hello world!");
        CHECK(read_all(b.get(), L"dira\\subb\\hello.txt") == "hello world!");

        std::wstring exact_path, exact_leaf;
        CHECK(plyfs::slab_backend_exact_path(b.get(), L"DIRA\\SUBB\\HELLO.TXT",
                                             &exact_path, &exact_leaf));
        CHECK(exact_path == L"DirA\\SubB\\Hello.txt");
        CHECK(exact_leaf == L"Hello.txt");

        // Random partial overwrite
        FileHandle fh = nullptr;
        CHECK(b->open(L"DirA\\SubB\\Hello.txt", &fh, true) == 0);
        size_t wr = 0;
        CHECK(b->write(fh, "SLAB!", 5, 6, &wr) == 0 && wr == 5);
        CHECK(b->close(fh) == 0);
        CHECK(read_all(b.get(), L"DirA\\SubB\\Hello.txt") == "hello SLAB!!");

        // Truncate shrink and grow
        CHECK(b->truncate(L"DirA\\SubB\\Hello.txt", 5) == 0);
        CHECK(read_all(b.get(), L"DirA\\SubB\\Hello.txt") == "hello");
        CHECK(b->truncate(L"DirA\\SubB\\Hello.txt", 8) == 0);
        std::string grown = read_all(b.get(), L"DirA\\SubB\\Hello.txt");
        CHECK(grown.size() == 8 && grown.compare(0, 5, "hello") == 0 &&
              grown[5] == '\0' && grown[6] == '\0' && grown[7] == '\0');

        // Write coalescing test: 64 tiny 64-byte writes -> 1 coalesced WAL record
        plyfs::SlabStats before_coal{}, after_coal{};
        CHECK(plyfs::slab_backend_stats(b.get(), &before_coal));
        FileHandle cfh = nullptr;
        CHECK(b->create(L"DirA\\coalesced.txt", 0x20, &cfh) == 0);
        std::string expected_coal;
        for (int i = 0; i < 64; ++i) {
            std::string piece(64, static_cast<char>('a' + (i % 26)));
            size_t bw = 0;
            CHECK(b->write(cfh, piece.data(), piece.size(), static_cast<uint64_t>(i * 64), &bw) == 0);
            expected_coal += piece;
        }
        // Read before close must still see coalesced bytes!
        CHECK(read_all(b.get(), L"DirA\\coalesced.txt") == expected_coal);
        CHECK(b->close(cfh) == 0);
        CHECK(plyfs::slab_backend_stats(b.get(), &after_coal));
        // Only 2 records added: 1 CREATE + 1 coalesced WRITE (instead of 65!)
        CHECK(after_coal.record_count - before_coal.record_count == 2);
        CHECK(after_coal.hot_cache_hits > before_coal.hot_cache_hits);

        // Adaptive LZ4 compression + partial overwrite inside a compressed 32 KiB block!
        std::string compressible;
        for (int i = 0; i < 512; ++i) {
            compressible += "{\"module\":\"plyfs_slab_v2\",\"index\":123456,\"status\":\"ok\"}\n";
        }
        write_file_simple(b.get(), L"DirA\\big_json.json", compressible);
        CHECK(read_all(b.get(), L"DirA\\big_json.json") == compressible);

        // Partial overwrite right in the middle of the compressed extent
        FileHandle zfh = nullptr;
        CHECK(b->open(L"DirA\\big_json.json", &zfh, true) == 0);
        const std::string patch = "PATCHED_MIDDLE_BYTES!!";
        size_t pwr = 0;
        CHECK(b->write(zfh, patch.data(), patch.size(), 1000, &pwr) == 0 && pwr == patch.size());
        CHECK(b->close(zfh) == 0);
        std::string expected_patched = compressible;
        expected_patched.replace(1000, patch.size(), patch);
        // Evict hot cache to force decompression read from upper.slab!
        b->trim_idle_caches(0);
        CHECK(read_all(b.get(), L"DirA\\big_json.json") == expected_patched);

        plyfs::SlabStats zst{};
        CHECK(plyfs::slab_backend_stats(b.get(), &zst));
        std::printf("[test_slab_backend] LZ4 chunks=%llu raw=%llu stored=%llu\n",
                    static_cast<unsigned long long>(zst.compressed_chunks),
                    static_cast<unsigned long long>(zst.compressed_raw_bytes),
                    static_cast<unsigned long long>(zst.compressed_stored_bytes));
        CHECK(zst.compressed_chunks >= 1);
        CHECK(zst.compressed_stored_bytes < zst.compressed_raw_bytes / 2);

        // Unlink while open
        write_file_simple(b.get(), L"DirA\\temp.bin", "ephemeral");
        FileHandle open_h = nullptr;
        CHECK(b->open(L"DirA\\temp.bin", &open_h, false) == 0);
        CHECK(b->unlink(L"DirA\\temp.bin") == 0);
        CHECK(!b->path_exists(L"DirA\\temp.bin"));
        char buf[16]{};
        size_t rd = 0;
        CHECK(b->read(open_h, buf, sizeof(buf), 0, &rd) == 0 && rd == 9);
        CHECK(std::memcmp(buf, "ephemeral", 9) == 0);
        CHECK(b->close(open_h) == 0);

        // Checkpoint before 4,096-file burst + O(1) directory rename
        uint64_t cp_off = 0;
        CHECK(plyfs::slab_backend_checkpoint(b.get(), L"before_burst", &cp_off));
        CHECK(cp_off > 16);

        CHECK(b->mkdir(L"burst") == 0);
        const auto t0 = std::chrono::steady_clock::now();
        std::string payload(256, 'A');
        for (int i = 0; i < 4096; ++i) {
            write_file_simple(b.get(), L"burst\\f" + std::to_wstring(i) + L".tmp", payload);
        }
        const auto t1 = std::chrono::steady_clock::now();
        const double create_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        // O(1) directory rename of 4,096 files!
        const auto rn0 = std::chrono::steady_clock::now();
        CHECK(b->rename(L"burst", L"burst_moved") == 0);
        const auto rn1 = std::chrono::steady_clock::now();
        const double rn_ms = std::chrono::duration<double, std::milli>(rn1 - rn0).count();
        CHECK(!b->path_exists(L"burst\\f0.tmp"));
        CHECK(b->path_exists(L"burst_moved\\f4095.tmp"));
        CHECK(read_all(b.get(), L"burst_moved\\f2048.tmp") == payload);

        // Live read-only view while RW backend is open
        {
            auto ro = plyfs::make_slab_backend_readonly(tmp.wstring());
            CHECK(ro != nullptr);
            CHECK(ro->is_readonly());
            CHECK(ro->path_exists(L"burst_moved\\f4095.tmp"));
            CHECK(read_all(ro.get(), L"DirA\\big_json.json") == expected_patched);
        }

        // O(1) rollback of 4,096 files + renamed dir
        const auto r0 = std::chrono::steady_clock::now();
        CHECK(plyfs::slab_backend_rollback(b.get(), L"before_burst"));
        const auto r1 = std::chrono::steady_clock::now();
        const double rb_ms = std::chrono::duration<double, std::milli>(r1 - r0).count();

        std::printf("[test_slab_backend] 4096 creates=%.2f ms | O(1) dir rename=%.3f ms | rollback=%.2f ms\n",
                    create_ms, rn_ms, rb_ms);

        CHECK(!b->path_exists(L"burst_moved"));
        CHECK(b->path_exists(L"DirA\\SubB\\Hello.txt"));
        CHECK(read_all(b.get(), L"DirA\\big_json.json") == expected_patched);

        write_file_simple(b.get(), L"DirA\\after_rb.txt", "survived");
        CHECK(plyfs::slab_backend_sync(b.get()));
    }

    // 2. Simulated crash tail corruption + full replay verification (including split LZ4 extents!)
    {
        const fs::path slab_file = tmp / "upper.slab";
        CHECK(fs::exists(slab_file));
        {
            std::ofstream tail(slab_file, std::ios::binary | std::ios::app);
            const char junk[23] = "SLB2_PARTIAL_CORRUPT!!";
            tail.write(junk, sizeof(junk));
        }

        auto b = plyfs::make_slab_backend(tmp.wstring());
        CHECK(b != nullptr);
        CHECK(!b->path_exists(L"burst_moved"));
        CHECK(read_all(b.get(), L"DirA\\after_rb.txt") == "survived");
        std::string replayed_json = read_all(b.get(), L"DirA\\big_json.json");
        CHECK(replayed_json.substr(1000, 22) == "PATCHED_MIDDLE_BYTES!!");
    }

    // 3. Multi-threaded concurrent create/write/read stress
    {
        auto b = plyfs::make_slab_backend(tmp.wstring());
        CHECK(b->mkdir(L"mt") == 0);
        std::vector<std::thread> threads;
        for (int t = 0; t < 8; ++t) {
            threads.emplace_back([&, t]() {
                for (int i = 0; i < 128; ++i) {
                    const std::wstring p = L"mt\\t" + std::to_wstring(t) + L"_" + std::to_wstring(i) + L".txt";
                    const std::string data = "worker_" + std::to_string(t) + "_item_" + std::to_string(i);
                    write_file_simple(b.get(), p, data);
                    CHECK(read_all(b.get(), p) == data);
                }
            });
        }
        for (auto &th : threads) th.join();
        plyfs::SlabStats st{};
        CHECK(plyfs::slab_backend_stats(b.get(), &st));
        CHECK(st.file_count >= 1024);
        std::printf("[test_slab_backend] MT 1024 files OK (slab_bytes=%llu, hot_hits=%llu, hot_bytes=%llu)\n",
                    static_cast<unsigned long long>(st.slab_bytes),
                    static_cast<unsigned long long>(st.hot_cache_hits),
                    static_cast<unsigned long long>(st.hot_cache_bytes));
    }

    fs::remove_all(tmp, ec);
    std::printf("[test_slab_backend] ALL v2 TESTS PASSED\n");
    return 0;
}
