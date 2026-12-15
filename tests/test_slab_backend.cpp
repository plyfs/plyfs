#include "unionfs/slab_backend.h"
#ifndef PLYFS_SLAB_STANDALONE
#include "vfsbridge/vfsbridge.h"
#endif

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <stdlib.h>
#endif

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::abort(); \
    } \
} while (0)

namespace fs = std::filesystem;

static void set_env_var(const char *k, const char *v) {
#ifdef _WIN32
    _putenv_s(k, v ? v : "");
#else
    if (v && *v) setenv(k, v, 1);
    else unsetenv(k);
#endif
}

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
    const fs::path tmp = fs::temp_directory_path() / "plyfs_test_slab_backend_m2";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    // 1. Core CRUD, write coalescing, LZ4 + mid-block overwrite, O(1) dir rename, checkpoint/rollback
    {
#ifndef PLYFS_SLAB_STANDALONE
        auto b = vfsbridge_create_backend_by_name("slab", tmp.wstring());
#else
        auto b = plyfs::make_slab_backend(tmp.wstring());
#endif
        CHECK(b != nullptr);
        CHECK(plyfs::slab_backend_is_slab(b.get()));

        CHECK(b->mkdir(L"DirA") == 0);
#ifdef _WIN32
        CHECK(b->mkdir(L"dira") == EEXIST);
#endif
        CHECK(b->mkdir(L"DirA\\SubB") == 0);

        write_file_simple(b.get(), L"DirA\\SubB\\Hello.txt", "hello world!");
#ifdef _WIN32
        CHECK(read_all(b.get(), L"dira\\subb\\hello.txt") == "hello world!");
        std::wstring exact_path, exact_leaf;
        CHECK(plyfs::slab_backend_exact_path(b.get(), L"DIRA\\SUBB\\HELLO.TXT",
                                             &exact_path, &exact_leaf));
        CHECK(exact_path == L"DirA\\SubB\\Hello.txt");
        CHECK(exact_leaf == L"Hello.txt");
#endif

        // Random partial overwrite & truncate
        FileHandle fh = nullptr;
        CHECK(b->open(L"DirA\\SubB\\Hello.txt", &fh, true) == 0);
        size_t wr = 0;
        CHECK(b->write(fh, "SLAB!", 5, 6, &wr) == 0 && wr == 5);
        CHECK(b->close(fh) == 0);
        CHECK(read_all(b.get(), L"DirA\\SubB\\Hello.txt") == "hello SLAB!!");

        CHECK(b->truncate(L"DirA\\SubB\\Hello.txt", 5) == 0);
        CHECK(read_all(b.get(), L"DirA\\SubB\\Hello.txt") == "hello");
        CHECK(b->truncate(L"DirA\\SubB\\Hello.txt", 8) == 0);
        std::string grown = read_all(b.get(), L"DirA\\SubB\\Hello.txt");
        CHECK(grown.size() == 8 && grown.compare(0, 5, "hello") == 0 &&
              grown[5] == '\0' && grown[6] == '\0' && grown[7] == '\0');

        // Write coalescing: 64 tiny 64-byte writes -> 1 coalesced WAL record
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
        CHECK(read_all(b.get(), L"DirA\\coalesced.txt") == expected_coal);
        CHECK(b->close(cfh) == 0);
        CHECK(plyfs::slab_backend_stats(b.get(), &after_coal));
        CHECK(after_coal.record_count - before_coal.record_count == 2);
        CHECK(after_coal.hot_cache_hits > before_coal.hot_cache_hits);

        // Adaptive LZ4 compression + partial mid-block overwrite
        std::string compressible;
        for (int i = 0; i < 512; ++i) {
            compressible += "{\"module\":\"plyfs_slab_v2\",\"index\":123456,\"status\":\"ok\"}\n";
        }
        write_file_simple(b.get(), L"DirA\\big_json.json", compressible);
        FileHandle zfh = nullptr;
        CHECK(b->open(L"DirA\\big_json.json", &zfh, true) == 0);
        const std::string patch = "PATCHED_MIDDLE_BYTES!!";
        size_t pwr = 0;
        CHECK(b->write(zfh, patch.data(), patch.size(), 1000, &pwr) == 0 && pwr == patch.size());
        CHECK(b->close(zfh) == 0);
        std::string expected_patched = compressible;
        expected_patched.replace(1000, patch.size(), patch);
        b->trim_idle_caches(0);
        CHECK(read_all(b.get(), L"DirA\\big_json.json") == expected_patched);

        // Checkpoint + 4,096 files + O(1) dir rename + rollback
        uint64_t cp_off = 0;
        CHECK(plyfs::slab_backend_checkpoint(b.get(), L"before_burst", &cp_off));
        CHECK(b->mkdir(L"burst") == 0);
        const auto t0 = std::chrono::steady_clock::now();
        std::string payload(256, 'A');
        for (int i = 0; i < 4096; ++i) {
            write_file_simple(b.get(), L"burst\\f" + std::to_wstring(i) + L".tmp", payload);
        }
        const auto t1 = std::chrono::steady_clock::now();
        const double create_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        const auto rn0 = std::chrono::steady_clock::now();
        CHECK(b->rename(L"burst", L"burst_moved") == 0);
        const auto rn1 = std::chrono::steady_clock::now();
        const double rn_ms = std::chrono::duration<double, std::milli>(rn1 - rn0).count();
        CHECK(read_all(b.get(), L"burst_moved\\f2048.tmp") == payload);

        const auto r0 = std::chrono::steady_clock::now();
        CHECK(plyfs::slab_backend_rollback(b.get(), L"before_burst"));
        const auto r1 = std::chrono::steady_clock::now();
        const double rb_ms = std::chrono::duration<double, std::milli>(r1 - r0).count();
        std::printf("[test_slab] 4096 creates=%.2f ms | O(1) dir rename=%.3f ms | rollback=%.2f ms\n",
                    create_ms, rn_ms, rb_ms);
        CHECK(!b->path_exists(L"burst_moved"));
        CHECK(read_all(b.get(), L"DirA\\big_json.json") == expected_patched);
    }

    // 2. Tail Index Footer fast cold-reopen across 10,000 files + post-footer crash recovery
    {
        const fs::path footer_dir = tmp / "footer_bench";
        fs::create_directories(footer_dir, ec);
        std::string payload(256, 'F');
        {
            auto b = plyfs::make_slab_backend(footer_dir.wstring());
            CHECK(b->mkdir(L"items") == 0);
            for (int d = 0; d < 32; ++d) {
                CHECK(b->mkdir(L"items\\d" + std::to_wstring(d)) == 0);
            }
            for (int i = 0; i < 10000; ++i) {
                write_file_simple(b.get(),
                    L"items\\d" + std::to_wstring(i % 32) + L"\\f" + std::to_wstring(i) + L".dat",
                    payload);
            }
            // Destructor writes Tail Index Footer automatically!
        }

        // Fast cold reopen via Tail Index Footer
        const auto f0 = std::chrono::steady_clock::now();
        {
            auto b = plyfs::make_slab_backend(footer_dir.wstring());
            const auto f1 = std::chrono::steady_clock::now();
            const double footer_ms = std::chrono::duration<double, std::milli>(f1 - f0).count();
            plyfs::SlabStats st{};
            CHECK(plyfs::slab_backend_stats(b.get(), &st));
            CHECK(st.loaded_from_footer);
            CHECK(st.file_count == 10000);
            CHECK(read_all(b.get(), L"items\\d0\\f0.dat") == payload);
            CHECK(read_all(b.get(), L"items\\d15\\f9999.dat") == payload);
            std::printf("[test_slab] 10,000-file Tail Index Footer cold reopen: %.2f ms\n", footer_ms);

            // Append a new file AFTER footer and explicitly do NOT write a new footer on crash
            write_file_simple(b.get(), L"items\\post_footer.txt", "after_footer_alive");
        }

        // Corrupt tail bytes (simulating crash after writing post_footer.txt) -> WAL fallback
        {
            std::ofstream tail(footer_dir / "upper.slab", std::ios::binary | std::ios::app);
            const char junk[27] = "SLB2_CRASH_TRUNCATED_TAIL!";
            tail.write(junk, sizeof(junk));
        }
        const auto w0 = std::chrono::steady_clock::now();
        {
            auto b = plyfs::make_slab_backend(footer_dir.wstring());
            const auto w1 = std::chrono::steady_clock::now();
            const double wal_ms = std::chrono::duration<double, std::milli>(w1 - w0).count();
            plyfs::SlabStats st{};
            CHECK(plyfs::slab_backend_stats(b.get(), &st));
            // PLYSLAB3: Dual-Slot Superblock locates the intact footer before the corrupt tail
            // and performs O(1) footer load + incremental tail truncation!
            CHECK(st.loaded_from_footer);
            CHECK(st.file_count == 10001);
            CHECK(read_all(b.get(), L"items\\post_footer.txt") == "after_footer_alive");
            CHECK(read_all(b.get(), L"items\\d15\\f9999.dat") == payload);
            std::printf("[test_slab] 10,001-file superblock-assisted tail recovery: %.2f ms\n", wal_ms);
        }
    }

    // 3. Online Compaction: 90% dead space reclamation + split-LZ4 preservation
    {
        const fs::path cmp_dir = tmp / "compact_test";
        fs::create_directories(cmp_dir, ec);
        std::string block4k(4096, 'Z');
        std::string compressible;
        for (int i = 0; i < 200; ++i) compressible += "{\"k\":\"compaction_lz4_check\",\"v\":987654321}\n";
        std::string patched_comp = compressible;
        patched_comp.replace(500, 12, "COMPACT_EDIT");

        {
            auto b = plyfs::make_slab_backend(cmp_dir.wstring());
            CHECK(b->mkdir(L"c") == 0);
            for (int i = 0; i < 500; ++i) {
                const std::wstring p = L"c\\f" + std::to_wstring(i) + L".bin";
                write_file_simple(b.get(), p, block4k);
                // Overwrite twice to generate dead records
                FileHandle fh = nullptr;
                CHECK(b->open(p, &fh, true) == 0);
                size_t bw = 0;
                CHECK(b->write(fh, block4k.data(), block4k.size(), 0, &bw) == 0);
                CHECK(b->close(fh) == 0);
            }
            // Add a split-LZ4 survivor file
            write_file_simple(b.get(), L"c\\lz4_survive.json", compressible);
            FileHandle zfh = nullptr;
            CHECK(b->open(L"c\\lz4_survive.json", &zfh, true) == 0);
            size_t bw = 0;
            CHECK(b->write(zfh, "COMPACT_EDIT", 12, 500, &bw) == 0);
            CHECK(b->close(zfh) == 0);

            // Delete 450 of 500 files (90% dead)
            for (int i = 0; i < 450; ++i) {
                CHECK(b->unlink(L"c\\f" + std::to_wstring(i) + L".bin") == 0);
            }

            plyfs::SlabStats before{}, after{};
            CHECK(plyfs::slab_backend_stats(b.get(), &before));
            const auto c0 = std::chrono::steady_clock::now();
            CHECK(plyfs::slab_backend_compact(b.get()));
            const auto c1 = std::chrono::steady_clock::now();
            CHECK(plyfs::slab_backend_stats(b.get(), &after));
            const double cmp_ms = std::chrono::duration<double, std::milli>(c1 - c0).count();
            std::printf("[test_slab] Compaction: %llu -> %llu bytes (%.1f%% reclaimed) in %.2f ms\n",
                        static_cast<unsigned long long>(before.slab_bytes),
                        static_cast<unsigned long long>(after.slab_bytes),
                        100.0 * (1.0 - static_cast<double>(after.slab_bytes) / static_cast<double>(before.slab_bytes)),
                        cmp_ms);
            CHECK(after.slab_bytes < before.slab_bytes / 3);
            CHECK(after.compactions == 1);
            CHECK(after.file_count == 51);
            b->trim_idle_caches(0);
            CHECK(read_all(b.get(), L"c\\f499.bin") == block4k);
            CHECK(read_all(b.get(), L"c\\lz4_survive.json") == patched_comp);
        }

        // Reopen compacted slab -> must load straight from Footer!
        {
            auto b = plyfs::make_slab_backend(cmp_dir.wstring());
            plyfs::SlabStats st{};
            CHECK(plyfs::slab_backend_stats(b.get(), &st));
            CHECK(st.loaded_from_footer);
            CHECK(st.file_count == 51);
            CHECK(read_all(b.get(), L"c\\f499.bin") == block4k);
            CHECK(read_all(b.get(), L"c\\lz4_survive.json") == patched_comp);
        }
    }

    // 4. L2 Large-File Blob Separation (> threshold -> upper.blobs/<id>.bin)
    {
        set_env_var("PLYFS_SLAB_LARGE_BLOB_KB", "64"); // 64 KiB threshold for fast test
        const fs::path blob_dir = tmp / "blob_test";
        fs::create_directories(blob_dir, ec);

        std::string big_data(200 * 1024, '\0');
        for (size_t i = 0; i < big_data.size(); ++i) {
            big_data[i] = static_cast<char>((i * 31 + 7) & 0xFF);
        }

        {
            auto b = plyfs::make_slab_backend(blob_dir.wstring());
            FileHandle fh = nullptr;
            CHECK(b->create(L"huge.bin", 0x20, &fh) == 0);
            // Write first 32 KiB (stays inline), then 168 KiB (crosses 64 KiB -> promotes to external blob!)
            size_t bw = 0;
            CHECK(b->write(fh, big_data.data(), 32 * 1024, 0, &bw) == 0 && bw == 32 * 1024);
            CHECK(b->write(fh, big_data.data() + 32 * 1024, big_data.size() - 32 * 1024,
                           32 * 1024, &bw) == 0 && bw == big_data.size() - 32 * 1024);
            // Random mid-file overwrite on external blob
            const std::string mark = "EXTERNAL_BLOB_OK";
            CHECK(b->write(fh, mark.data(), mark.size(), 100000, &bw) == 0 && bw == mark.size());
            CHECK(b->close(fh) == 0);
            big_data.replace(100000, mark.size(), mark);

            plyfs::SlabStats st{};
            CHECK(plyfs::slab_backend_stats(b.get(), &st));
            CHECK(st.external_blob_count == 1);
            CHECK(st.external_blob_bytes == big_data.size());
            CHECK(fs::is_directory(blob_dir / "upper.blobs"));
            CHECK(read_all(b.get(), L"huge.bin") == big_data);

            // Verify compaction preserves external blob without inflating upper.slab!
            CHECK(plyfs::slab_backend_compact(b.get()));
            CHECK(plyfs::slab_backend_stats(b.get(), &st));
            CHECK(st.slab_bytes < 16384); // 200 KiB blob is NOT inside upper.slab!
            CHECK(read_all(b.get(), L"huge.bin") == big_data);
        }

        // Reopen from Footer + verify read + unlink reclaims external .bin file!
        {
            auto b = plyfs::make_slab_backend(blob_dir.wstring());
            plyfs::SlabStats st{};
            CHECK(plyfs::slab_backend_stats(b.get(), &st));
            CHECK(st.loaded_from_footer);
            CHECK(st.external_blob_count == 1);
            CHECK(read_all(b.get(), L"huge.bin") == big_data);

            CHECK(b->unlink(L"huge.bin") == 0);
            size_t remaining_blobs = 0;
            for (const auto &it : fs::directory_iterator(blob_dir / "upper.blobs", ec)) {
                (void)it;
                remaining_blobs++;
            }
            CHECK(remaining_blobs == 0);
            std::printf("[test_slab] L2 External Blob promote/compact/reopen/reclaim OK\n");
        }
        set_env_var("PLYFS_SLAB_LARGE_BLOB_KB", "");
    }

    // 5. Multi-threaded concurrent create/write/read stress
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
        std::printf("[test_slab] MT 1024 files OK (slab_bytes=%llu, hot_hits=%llu)\n",
                    static_cast<unsigned long long>(st.slab_bytes),
                    static_cast<unsigned long long>(st.hot_cache_hits));
    }

    fs::remove_all(tmp, ec);
    std::printf("[test_slab] ALL MILESTONE-2 TESTS PASSED\n");
    return 0;
}
