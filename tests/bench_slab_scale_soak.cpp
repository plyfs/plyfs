/**
 * @file bench_slab_scale_soak.cpp
 * @brief Scale, Cold-Open, Full-Slab Scrub, and High-Dead-Space Concurrent Compact Soak Benchmark for PLYSLAB3.
 *
 * Phase 1 (10,000 files / 100 dirs / >100 MiB upper.slab):
 *   - Write throughput, LZ4 ratio, RAID-6 P+Q stripe count, Peak RSS
 *   - Cold-Open Path A: Healthy RS Footer fast path (ms)
 *   - Cold-Open Path B: 256 B burst-corrupted Footer -> RS(255,223) self-heal (ms)
 *   - Cold-Open Path C: Dual-Slot Superblock + Footer wiped -> Full WAL/SLB2 replay (ms)
 *   - Full-Slab >100 MiB Scrub + 8 KiB mid-slab bad-sector repair throughput (MiB/s)
 *
 * Phase 2 (~80% dead space + 4-thread concurrent R/W during online compact() soak):
 *   - Builds >100 MiB slab with ~20 MiB live data (~80% dead space)
 *   - Hammers with 2 continuous hash-verifying readers + 2 writers while running 3 online compact() passes
 *   - Verifies 0 read errors, 0 hash mismatches, >=70% space reclamation, and healthy cold reopen
 */

#include "unionfs/slab_backend.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>
#else
#include <sys/resource.h>
#endif

namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_failures = 0;

#define BENCH_CHECK(cond)                                                             \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            ++g_failures;                                                             \
            std::fprintf(stderr, "[BENCH FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::fflush(stderr);                                                      \
        }                                                                             \
    } while (0)

std::wstring path_to_wide(const fs::path &p) {
#ifdef _WIN32
    return p.wstring();
#else
    const std::string s = p.string();
    std::wstring out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(static_cast<wchar_t>(c));
    return out;
#endif
}

double peak_rss_mib() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return static_cast<double>(pmc.PeakWorkingSetSize) / (1024.0 * 1024.0);
    }
    return 0.0;
#else
    struct rusage ru{};
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
#ifdef __APPLE__
        return static_cast<double>(ru.ru_maxrss) / (1024.0 * 1024.0);
#else
        return static_cast<double>(ru.ru_maxrss) / 1024.0;
#endif
    }
    return 0.0;
#endif
}

uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

void fill_payload(std::vector<uint8_t> &buf, size_t len, uint32_t seed, bool compressible) {
    buf.resize(len);
    if (compressible) {
        // Source-code-like semi-compressible text (~4x LZ4 ratio)
        char hdr[64];
        const int n = std::snprintf(hdr, sizeof(hdr), "// plyfs-scale-file seed=%08x line=", seed);
        size_t pos = 0;
        uint32_t line = 0;
        while (pos < len) {
            const size_t take = std::min<size_t>(static_cast<size_t>(n), len - pos);
            std::memcpy(buf.data() + pos, hdr, take);
            pos += take;
            if (pos + 12 <= len) {
                char num[16];
                const int m = std::snprintf(num, sizeof(num), "%06u\n", line++);
                std::memcpy(buf.data() + pos, num, static_cast<size_t>(m));
                pos += static_cast<size_t>(m);
            } else {
                while (pos < len) buf[pos++] = '\n';
            }
        }
    } else {
        uint32_t x = seed ? seed : 1u;
        for (size_t i = 0; i < len; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            buf[i] = static_cast<uint8_t>(x & 0xFFu);
        }
    }
}

bool write_file_slab(Backend *b, const std::wstring &rel, const uint8_t *src, size_t len) {
    FileHandle fh = nullptr;
    int rc = b->create(rel, 0, &fh);
    if (rc == EEXIST) {
        if (b->truncate(rel, 0) != 0) return false;
        rc = b->open(rel, &fh, true);
    }
    if (rc != 0) return false;
    size_t done = 0;
    while (done < len) {
        size_t w = 0;
        rc = b->write(fh, src + done, len - done, done, &w);
        if (rc != 0 || w == 0) {
            b->close(fh);
            return false;
        }
        done += w;
    }
    b->close(fh);
    return true;
}

bool read_file_slab(Backend *b, const std::wstring &rel, std::vector<uint8_t> *out) {
    out->clear();
    FileStat st{};
    if (b->stat(rel, &st) != 0) return false;
    FileHandle fh = nullptr;
    if (b->open(rel, &fh, false) != 0) return false;
    out->resize(static_cast<size_t>(st.file_size));
    size_t done = 0;
    while (done < out->size()) {
        size_t got = 0;
        const int rc = b->read(fh, out->data() + done, out->size() - done, done, &got);
        if (rc != 0) {
            b->close(fh);
            return false;
        }
        if (got == 0) break;
        done += got;
    }
    b->close(fh);
    return done == out->size();
}

void run_phase1_scale_and_cold_open(const fs::path &root) {
    std::printf("\n=== Phase 1: 10,000-File / 100-Dir / >100 MiB PLYSLAB3 Scale & Cold-Open Benchmark ===\n");
    const fs::path dir = root / "phase1_scale";
    const fs::path slab_path = dir / "upper.slab";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    constexpr int kDirs = 100;
    constexpr int kFilesPerDir = 100;
    constexpr int kTotalFiles = kDirs * kFilesPerDir; // 10,000 files

    struct SampleRef {
        std::wstring path;
        uint64_t size;
        uint64_t hash;
    };
    std::vector<SampleRef> samples;
    samples.reserve(500);

    uint64_t total_logical_bytes = 0;
    const auto tw0 = std::chrono::steady_clock::now();
    {
        auto slab = plyfs::make_slab_backend(path_to_wide(dir));
        BENCH_CHECK(slab != nullptr);
        std::vector<uint8_t> buf;
        for (int d = 0; d < kDirs; ++d) {
            wchar_t dname[64];
            std::swprintf(dname, 64, L"\\pkg_%02d", d);
            BENCH_CHECK(slab->mkdir(dname) == 0);
            for (int f = 0; f < kFilesPerDir; ++f) {
                const int idx = d * kFilesPerDir + f;
                wchar_t fname[96];
                std::swprintf(fname, 96, L"\\pkg_%02d\\mod_%03d.dat", d, f);
                // 20% incompressible binary (48 KiB) + 80% compressible text (6..12 KiB) -> >110 MiB physical slab!
                const bool incompressible = (idx % 5 == 0);
                const size_t sz = incompressible ? (48u * 1024u) : (6144u + (static_cast<size_t>(idx % 7) * 1024u));
                fill_payload(buf, sz, static_cast<uint32_t>(idx + 1), !incompressible);
                BENCH_CHECK(write_file_slab(slab.get(), fname, buf.data(), buf.size()));
                total_logical_bytes += sz;
                if (idx % 20 == 0) {
                    samples.push_back({fname, sz, fnv1a_64(buf.data(), buf.size())});
                }
            }
        }
        BENCH_CHECK(plyfs::slab_backend_write_footer(slab.get()));
        BENCH_CHECK(plyfs::slab_backend_sync(slab.get()));

        plyfs::SlabStats st{};
        BENCH_CHECK(plyfs::slab_backend_stats(slab.get(), &st));
        const double write_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - tw0).count();
        std::printf("  [Write]   10,000 files / 100 dirs in %.2fs (%.0f files/s, %.1f MiB/s logical)\n",
                    write_sec, kTotalFiles / write_sec,
                    (static_cast<double>(total_logical_bytes) / (1024.0 * 1024.0)) / write_sec);
        std::printf("  [Layout]  logical=%.1f MiB | physical_slab=%.1f MiB | ecc_stripes=%llu (K=%u) | comp_chunks=%llu | peak_rss=%.1f MiB\n",
                    static_cast<double>(total_logical_bytes) / (1024.0 * 1024.0),
                    static_cast<double>(st.slab_bytes) / (1024.0 * 1024.0),
                    static_cast<unsigned long long>(st.ecc_stripes),
                    st.ecc_stripe_k,
                    static_cast<unsigned long long>(st.compressed_chunks),
                    peak_rss_mib());
        BENCH_CHECK(st.file_count == kTotalFiles);
        BENCH_CHECK(st.dir_count == kDirs);
        BENCH_CHECK(st.slab_bytes > 100ULL * 1024ULL * 1024ULL);
        BENCH_CHECK(st.ecc_stripes >= 400ULL);
    }

    auto verify_samples = [&](Backend *b) {
        std::vector<uint8_t> got;
        for (const auto &s : samples) {
            BENCH_CHECK(read_file_slab(b, s.path, &got));
            BENCH_CHECK(got.size() == s.size && fnv1a_64(got.data(), got.size()) == s.hash);
        }
    };

    // Cold-Open Path A: Healthy RS Footer fast path (3 runs -> median)
    std::vector<double> path_a_ms;
    for (int r = 0; r < 3; ++r) {
        const auto t0 = std::chrono::steady_clock::now();
        auto ro = plyfs::make_slab_backend_readonly(path_to_wide(dir));
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        path_a_ms.push_back(ms);
        plyfs::SlabStats st{};
        BENCH_CHECK(ro && plyfs::slab_backend_stats(ro.get(), &st));
        BENCH_CHECK(st.loaded_from_footer && st.file_count == kTotalFiles);
        if (r == 0) verify_samples(ro.get());
    }
    std::sort(path_a_ms.begin(), path_a_ms.end());
    std::printf("  [Open A]  Healthy RS Footer fast path (median of 3): %.2f ms (10,000 files, 500/500 hashes verified)\n",
                path_a_ms[1]);

    // Save a pristine backup copy of upper.slab for Path B, Path C, and Mid-Slab Bad-Sector Scrub
    const fs::path backup_slab = root / "phase1_pristine.slab";
    fs::copy_file(slab_path, backup_slab, fs::copy_options::overwrite_existing, ec);
    BENCH_CHECK(!ec);

    // Cold-Open Path B: 256 B continuous burst inside the 10,000-file RS Footer -> RS(255,223) self-heal!
    {
        const uint64_t fsz = fs::file_size(slab_path, ec);
        std::fstream fio(slab_path, std::ios::in | std::ios::out | std::ios::binary);
        uint64_t f_off = 0;
        uint32_t f_blen = 0;
        fio.seekg(static_cast<std::streamoff>(fsz - 32u));
        fio.read(reinterpret_cast<char *>(&f_off), 8);
        fio.read(reinterpret_cast<char *>(&f_blen), 4);
        BENCH_CHECK(f_off > 128u && f_blen > 1024u);
        std::vector<uint8_t> burst(256u);
        const uint64_t target_pos = f_off + 56u + 128u;
        fio.seekg(static_cast<std::streamoff>(target_pos));
        fio.read(reinterpret_cast<char *>(burst.data()), static_cast<std::streamsize>(burst.size()));
        for (uint8_t &b : burst) b ^= 0xA5u;
        fio.seekp(static_cast<std::streamoff>(target_pos));
        fio.write(reinterpret_cast<const char *>(burst.data()), static_cast<std::streamsize>(burst.size()));
        fio.flush();
        fio.close();

        const auto t0 = std::chrono::steady_clock::now();
        auto ro = plyfs::make_slab_backend_readonly(path_to_wide(dir));
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        plyfs::SlabStats st{};
        BENCH_CHECK(ro && plyfs::slab_backend_stats(ro.get(), &st));
        BENCH_CHECK(st.loaded_from_footer && st.ecc_repaired_footers >= 1 && st.file_count == kTotalFiles);
        verify_samples(ro.get());
        std::printf("  [Open B]  256 B burst-corrupted Footer -> RS(255,223) self-heal: %.2f ms (repaired_bytes=%llu, 500/500 verified)\n",
                    ms, static_cast<unsigned long long>(st.ecc_repaired_bytes));
    }

    // Cold-Open Path C: Wipe BOTH Superblock slots [0..127] AND entire Footer -> Full WAL/SLB2 replay!
    {
        fs::copy_file(backup_slab, slab_path, fs::copy_options::overwrite_existing, ec);
        const uint64_t fsz = fs::file_size(slab_path, ec);
        std::fstream fio(slab_path, std::ios::in | std::ios::out | std::ios::binary);
        uint64_t f_off = 0;
        fio.seekg(static_cast<std::streamoff>(fsz - 32u));
        fio.read(reinterpret_cast<char *>(&f_off), 8);
        BENCH_CHECK(f_off > 128u && f_off < fsz);

        // Zero both Superblock slots [0..127] AND zero the entire Footer record [f_off..fsz)
        std::vector<uint8_t> z128(128u, 0xFFu);
        fio.seekp(0);
        fio.write(reinterpret_cast<const char *>(z128.data()), 128);
        std::vector<uint8_t> zf(static_cast<size_t>(fsz - f_off), 0x00u);
        fio.seekp(static_cast<std::streamoff>(f_off));
        fio.write(reinterpret_cast<const char *>(zf.data()), static_cast<std::streamsize>(zf.size()));
        fio.flush();
        fio.close();

        const auto t0 = std::chrono::steady_clock::now();
        auto ro = plyfs::make_slab_backend_readonly(path_to_wide(dir));
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        plyfs::SlabStats st{};
        BENCH_CHECK(ro && plyfs::slab_backend_stats(ro.get(), &st));
        BENCH_CHECK(!st.loaded_from_footer && st.file_count == kTotalFiles);
        verify_samples(ro.get());
        std::printf("  [Open C]  Superblock+Footer wiped -> Full WAL/SLB2 replay: %.2f ms (%.1fx slower than Footer fast path; 10,000 files + 500/500 verified)\n",
                    ms, ms / std::max(path_a_ms[1], 0.01));
    }

    // Full-Slab >100 MiB Scrub & Mid-Slab Bad-Sector Repair throughput!
    {
        fs::copy_file(backup_slab, slab_path, fs::copy_options::overwrite_existing, ec);
        const uint64_t fsz = fs::file_size(slab_path, ec);
        // Zero an arbitrary 4 KiB physical disk sector right in the middle of the >100 MiB slab (~49.15 MiB).
        // Even when unaligned to a stripe's start, a 4 KiB sector spans at most 2 stripe pages -> 100% P+Q recoverable!
        const uint64_t bad_off = 12000u * 4096u;
        BENCH_CHECK(bad_off + 4096u < fsz);
        {
            std::fstream fio(slab_path, std::ios::in | std::ios::out | std::ios::binary);
            std::vector<uint8_t> zeros(4096u, 0x00u);
            fio.seekp(static_cast<std::streamoff>(bad_off));
            fio.write(reinterpret_cast<const char *>(zeros.data()), 4096);
            fio.flush();
        }

        auto rw = plyfs::make_slab_backend(path_to_wide(dir));
        BENCH_CHECK(rw != nullptr);
        plyfs::SlabScrubReport rep_v{}, rep_r{};
        const auto tv0 = std::chrono::steady_clock::now();
        BENCH_CHECK(!plyfs::slab_backend_scrub_and_repair(rw.get(), &rep_v, false));
        const double verify_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tv0).count();
        BENCH_CHECK(!rep_v.healthy && rep_v.corrupted_pages >= 1 && rep_v.corrupted_pages <= 2);

        const auto tr0 = std::chrono::steady_clock::now();
        BENCH_CHECK(plyfs::slab_backend_scrub_and_repair(rw.get(), &rep_r, true));
        const double repair_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tr0).count();
        BENCH_CHECK(rep_r.healthy && rep_r.repaired_pages == rep_v.corrupted_pages && rep_r.unrecoverable_pages == 0);
        verify_samples(rw.get());

        const double slab_mib = static_cast<double>(fsz) / (1024.0 * 1024.0);
        std::printf("  [Scrub]   %.1f MiB full-slab verify: %.1f ms (%.0f MiB/s) | 4 KiB unaligned mid-slab bad-sector repair: %.1f ms (repaired_pages=%llu) | peak_rss=%.1f MiB\n",
                    slab_mib, verify_ms, slab_mib / (verify_ms / 1000.0), repair_ms,
                    static_cast<unsigned long long>(rep_r.repaired_pages), peak_rss_mib());
    }

    fs::remove(backup_slab, ec);
    fs::remove_all(dir, ec);
}

void run_phase2_high_deadspace_concurrent_compact_soak(const fs::path &root) {
    std::printf("\n=== Phase 2: ~80%% Dead Space + 4-Thread Concurrent R/W During Online compact() Soak ===\n");
    const fs::path dir = root / "phase2_soak";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    constexpr int kLiveFiles = 200;
    constexpr size_t kLiveSize = 96u * 1024u; // ~19.2 MiB live incompressible data
    std::vector<std::wstring> live_paths(kLiveFiles);
    std::vector<uint64_t> live_hashes(kLiveFiles);

    auto slab = plyfs::make_slab_backend(path_to_wide(dir));
    BENCH_CHECK(slab != nullptr);
    BENCH_CHECK(slab->mkdir(L"\\live") == 0);
    BENCH_CHECK(slab->mkdir(L"\\churn") == 0);
    BENCH_CHECK(slab->mkdir(L"\\writers") == 0);

    std::vector<uint8_t> buf;
    for (int i = 0; i < kLiveFiles; ++i) {
        wchar_t p[64];
        std::swprintf(p, 64, L"\\live\\keep_%03d.bin", i);
        live_paths[i] = p;
        fill_payload(buf, kLiveSize, 0x11000000u + static_cast<uint32_t>(i), false);
        live_hashes[i] = fnv1a_64(buf.data(), buf.size());
        BENCH_CHECK(write_file_slab(slab.get(), p, buf.data(), buf.size()));
    }

    // Manufacture ~80% dead space (>100 MiB physical slab vs ~19.2 MiB live) via 5 overwrite/delete churn waves
    for (int wave = 0; wave < 5; ++wave) {
        for (int c = 0; c < 40; ++c) {
            wchar_t p[64];
            std::swprintf(p, 64, L"\\churn\\tmp_%02d.bin", c);
            fill_payload(buf, 420u * 1024u, 0x22000000u + static_cast<uint32_t>(wave * 100 + c), false);
            BENCH_CHECK(write_file_slab(slab.get(), p, buf.data(), buf.size()));
        }
    }
    for (int c = 0; c < 40; ++c) {
        wchar_t p[64];
        std::swprintf(p, 64, L"\\churn\\tmp_%02d.bin", c);
        BENCH_CHECK(slab->unlink(p) == 0);
    }
    BENCH_CHECK(plyfs::slab_backend_sync(slab.get()));

    plyfs::SlabStats st_before{};
    BENCH_CHECK(plyfs::slab_backend_stats(slab.get(), &st_before));
    const double dead_before_pct = 100.0 * static_cast<double>(st_before.slab_bytes - st_before.live_bytes) /
                                   static_cast<double>(st_before.slab_bytes);
    std::printf("  [Pre-Compact]  slab=%.1f MiB | live=%.1f MiB | dead=%.1f%%\n",
                static_cast<double>(st_before.slab_bytes) / (1024.0 * 1024.0),
                static_cast<double>(st_before.live_bytes) / (1024.0 * 1024.0),
                dead_before_pct);
    BENCH_CHECK(st_before.slab_bytes > 100ULL * 1024ULL * 1024ULL);
    BENCH_CHECK(dead_before_pct >= 75.0);

    // Hammer with 2 continuous hash-verifying readers + 2 writers WHILE running 3 online compact() calls!
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> verified_reads{0};
    std::atomic<uint64_t> read_errors{0};
    std::atomic<uint64_t> writer_ops{0};
    std::atomic<uint64_t> writer_errors{0};

    auto reader_fn = [&](int tid) {
        std::vector<uint8_t> rbuf;
        uint32_t idx = static_cast<uint32_t>(tid * 53);
        while (!stop.load(std::memory_order_relaxed)) {
            const int target = static_cast<int>(idx % kLiveFiles);
            idx += 7u;
            if (!read_file_slab(slab.get(), live_paths[target], &rbuf) ||
                rbuf.size() != kLiveSize ||
                fnv1a_64(rbuf.data(), rbuf.size()) != live_hashes[target]) {
                read_errors.fetch_add(1, std::memory_order_relaxed);
            } else {
                verified_reads.fetch_add(1, std::memory_order_relaxed);
            }
        }
    };

    auto writer_fn = [&](int tid) {
        std::vector<uint8_t> wbuf;
        std::vector<uint8_t> rbuf;
        for (int iter = 0; !stop.load(std::memory_order_relaxed) || iter < 20; ++iter) {
            if (stop.load(std::memory_order_relaxed) && iter >= 20) break;
            wchar_t p[64];
            std::swprintf(p, 64, L"\\writers\\w%d_%02d.bin", tid, iter % 8);
            const size_t sz = 16384u + static_cast<size_t>((iter % 5) * 8192u);
            fill_payload(wbuf, sz, static_cast<uint32_t>(0x33000000u + tid * 10000 + iter), (iter % 2 == 0));
            const uint64_t want_h = fnv1a_64(wbuf.data(), wbuf.size());
            if (!write_file_slab(slab.get(), p, wbuf.data(), wbuf.size()) ||
                !read_file_slab(slab.get(), p, &rbuf) ||
                rbuf.size() != sz || fnv1a_64(rbuf.data(), rbuf.size()) != want_h) {
                writer_errors.fetch_add(1, std::memory_order_relaxed);
            } else {
                writer_ops.fetch_add(1, std::memory_order_relaxed);
            }
        }
    };

    std::thread r0(reader_fn, 0);
    std::thread r1(reader_fn, 1);
    std::thread w0(writer_fn, 0);
    std::thread w1(writer_fn, 1);

    // Let workers ramp up, then run 3 online compactions under load!
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    double compact1_ms = 0.0;
    for (int pass = 0; pass < 3; ++pass) {
        const auto tc0 = std::chrono::steady_clock::now();
        BENCH_CHECK(plyfs::slab_backend_compact(slab.get()));
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tc0).count();
        if (pass == 0) compact1_ms = ms;
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
    }

    stop.store(true, std::memory_order_relaxed);
    r0.join();
    r1.join();
    w0.join();
    w1.join();

    BENCH_CHECK(read_errors.load() == 0);
    BENCH_CHECK(writer_errors.load() == 0);
    BENCH_CHECK(verified_reads.load() >= 100);
    BENCH_CHECK(writer_ops.load() >= 40);

    // Final compact + sync + full scrub + cold reopen verification
    BENCH_CHECK(plyfs::slab_backend_compact(slab.get()));
    BENCH_CHECK(plyfs::slab_backend_sync(slab.get()));
    plyfs::SlabStats st_after{};
    BENCH_CHECK(plyfs::slab_backend_stats(slab.get(), &st_after));
    plyfs::SlabScrubReport rep{};
    BENCH_CHECK(plyfs::slab_backend_scrub_and_repair(slab.get(), &rep, false) && rep.healthy);
    slab.reset();

    const double reclaimed_pct = 100.0 * static_cast<double>(st_before.slab_bytes - st_after.slab_bytes) /
                                 static_cast<double>(st_before.slab_bytes);
    std::printf("  [Post-Compact] slab=%.1f MiB | live=%.1f MiB | reclaimed=%.1f%% | 1st_compact=%.1f ms\n",
                static_cast<double>(st_after.slab_bytes) / (1024.0 * 1024.0),
                static_cast<double>(st_after.live_bytes) / (1024.0 * 1024.0),
                reclaimed_pct, compact1_ms);
    std::printf("  [Concurrency]  verified_reads=%llu (errors=%llu) | writer_ops=%llu (errors=%llu) | peak_rss=%.1f MiB\n",
                static_cast<unsigned long long>(verified_reads.load()),
                static_cast<unsigned long long>(read_errors.load()),
                static_cast<unsigned long long>(writer_ops.load()),
                static_cast<unsigned long long>(writer_errors.load()),
                peak_rss_mib());
    BENCH_CHECK(reclaimed_pct >= 70.0);

    // Cold reopen and verify ALL 200 live files!
    auto ro = plyfs::make_slab_backend_readonly(path_to_wide(dir));
    BENCH_CHECK(ro != nullptr);
    std::vector<uint8_t> vbuf;
    for (int i = 0; i < kLiveFiles; ++i) {
        BENCH_CHECK(read_file_slab(ro.get(), live_paths[i], &vbuf));
        BENCH_CHECK(vbuf.size() == kLiveSize && fnv1a_64(vbuf.data(), vbuf.size()) == live_hashes[i]);
    }
    fs::remove_all(dir, ec);
}

} // namespace

int main() {
    const fs::path tmp = fs::temp_directory_path() /
                         ("plyfs_slab_scale_soak_" + std::to_string(
                              std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    const auto t0 = std::chrono::steady_clock::now();
    run_phase1_scale_and_cold_open(tmp);
    run_phase2_high_deadspace_concurrent_compact_soak(tmp);
    const double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();

    fs::remove_all(tmp, ec);
    std::printf("\n[scale-soak] ALL DONE in %.2fs: %d/%d checks passed, %d failed (peak_rss=%.1f MiB)\n",
                sec, g_checks - g_failures, g_checks, g_failures, peak_rss_mib());
    return g_failures == 0 ? 0 : 1;
}
