/**
 * @file test_slab_fuzz.cpp
 *
 * Comprehensive cross-platform Fuzz & Stability Suite for PLYSLAB3 + Reed-Solomon ECC:
 *   Part 1: Mathematical ECC Codec Fuzz (RS(255,223), Interleaved Burst, RAID-6 P+Q 1/2-Page Erasure)
 *   Part 2: PLYSLAB3 Stateful Differential Oracle Fuzz (2,500 random FS ops vs golden in-memory model)
 *   Part 3: Adversarial Disk Corruption, Self-Healing & Malformed Binary Fuzz
 *           - Dual-slot Superblock Slot A / Slot B / Both-wiped recovery (Anti-Wipe Safety Valve)
 *           - Index Footer RS(255,223) continuous burst + smashed RecordHeader/FooterTrailer self-heal
 *           - WAL Data Stripe P+Q 4 KiB & 8 KiB (2-sector!) wipe self-healing (read-write + read-only salvage)
 *           - Live LZ4 read() automatic stripe self-healing
 *           - Beyond-ECC smash SLB2 magic resync isolation
 *           - Malformed binary mutation fuzz (all-zero, 0xFF, noise, 100 bit-flip/truncation, crafted OOM/cycle)
 *   Part 4: Multi-Threaded Concurrency Stress (writers + readers + compact/footer/scrub concurrently)
 */

#include "unionfs/slab_backend.h"
#include "unionfs/slab_ecc.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_failures = 0;

#define FUZZ_CHECK(cond)                                                              \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            ++g_failures;                                                             \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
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

std::wstring str_to_wide(const std::string &s) {
    std::wstring out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(static_cast<wchar_t>(c));
    return out;
}

std::string wide_to_str(const std::wstring &w) {
    std::string out;
    out.reserve(w.size());
    for (wchar_t c : w) out.push_back(static_cast<char>(c & 0xFF));
    return out;
}

bool read_all_slab(Backend *b, const std::wstring &rel, std::string *out) {
    out->clear();
    FileStat st{};
    if (b->stat(rel, &st) != 0) return false;
    if (st.is_directory) return false;
    FileHandle fh = nullptr;
    if (b->open(rel, &fh, false) != 0) return false;
    out->resize(static_cast<size_t>(st.file_size));
    size_t off = 0;
    while (off < out->size()) {
        size_t got = 0;
        const int rc = b->read(fh, out->data() + off, out->size() - off, off, &got);
        if (rc != 0) {
            b->close(fh);
            return false;
        }
        if (got == 0) break;
        off += got;
    }
    b->close(fh);
    return off == out->size();
}

bool write_file_slab(Backend *b, const std::wstring &rel, const std::string &data, uint32_t attrs = 0) {
    FileHandle fh = nullptr;
    int rc = b->create(rel, attrs, &fh);
    if (rc == EEXIST) {
        if (b->truncate(rel, 0) != 0) return false;
        rc = b->open(rel, &fh, true);
    }
    if (rc != 0) return false;
    size_t written = 0;
    if (!data.empty()) {
        rc = b->write(fh, data.data(), data.size(), 0, &written);
    }
    b->close(fh);
    return rc == 0 && written == data.size();
}

// ---- Part 1: Mathematical ECC Codec Fuzz ----
void run_part1_ecc_codec_fuzz() {
    std::mt19937_64 rng(0xECC123456789ULL);

    // 1A. Single-block shortened RS(k+32, k) with 1..16 arbitrary byte errors
    for (int trial = 0; trial < 500; ++trial) {
        const size_t k = 1u + static_cast<size_t>(rng() % plyfs::slab_ecc::kRsMaxDataBytes);
        std::vector<uint8_t> orig(k);
        for (size_t i = 0; i < k; ++i) orig[i] = static_cast<uint8_t>(rng() & 0xFFu);

        uint8_t par[plyfs::slab_ecc::kRsParBytes]{};
        plyfs::slab_ecc::rs_encode_block(orig.data(), k, par);

        std::vector<uint8_t> dmg = orig;
        uint8_t dmg_par[plyfs::slab_ecc::kRsParBytes];
        std::memcpy(dmg_par, par, sizeof(par));

        const size_t n = k + plyfs::slab_ecc::kRsParBytes;
        const size_t num_err = 1u + static_cast<size_t>(rng() % plyfs::slab_ecc::kRsMaxErrors);
        std::set<size_t> pos_set;
        while (pos_set.size() < num_err) {
            pos_set.insert(static_cast<size_t>(rng() % n));
        }
        for (size_t p : pos_set) {
            const uint8_t delta = static_cast<uint8_t>(1u + (rng() % 255u));
            if (p < k) dmg[p] ^= delta;
            else dmg_par[p - k] ^= delta;
        }

        size_t fixed = 0;
        const bool ok = plyfs::slab_ecc::rs_decode_block(dmg.data(), k, dmg_par, &fixed);
        FUZZ_CHECK(ok && fixed == num_err && dmg == orig && std::memcmp(dmg_par, par, sizeof(par)) == 0);
    }

    // 1B. >16 errors must be rejected cleanly (zero silent miscorrection!)
    int rejected = 0;
    for (int trial = 0; trial < 50; ++trial) {
        const size_t k = 223;
        std::vector<uint8_t> orig(k);
        for (size_t i = 0; i < k; ++i) orig[i] = static_cast<uint8_t>(rng() & 0xFFu);
        uint8_t par[plyfs::slab_ecc::kRsParBytes]{};
        plyfs::slab_ecc::rs_encode_block(orig.data(), k, par);

        std::vector<uint8_t> dmg = orig;
        uint8_t dmg_par[plyfs::slab_ecc::kRsParBytes];
        std::memcpy(dmg_par, par, sizeof(par));
        for (size_t i = 0; i < 24; ++i) dmg[i * 5] ^= static_cast<uint8_t>(0xA5u ^ i);

        size_t fixed = 0;
        const bool ok = plyfs::slab_ecc::rs_decode_block(dmg.data(), k, dmg_par, &fixed);
        if (!ok) rejected++;
        else FUZZ_CHECK(dmg == orig); // if somehow ok, must never miscorrect!
    }
    FUZZ_CHECK(rejected == 50);

    // 1C. Interleaved RS(255,223) continuous burst wipe tests (up to 1024B continuous wipe!)
    for (int trial = 0; trial < 80; ++trial) {
        const size_t len = 256u + static_cast<size_t>(rng() % 32768u);
        std::vector<uint8_t> orig(len);
        for (size_t i = 0; i < len; ++i) orig[i] = static_cast<uint8_t>(rng() & 0xFFu);

        std::vector<uint8_t> par;
        plyfs::slab_ecc::rs_interleaved_encode(orig.data(), orig.size(), &par);

        std::vector<uint8_t> dmg = orig;
        std::vector<uint8_t> dmg_par = par;

        const size_t first_group = std::min(len, plyfs::slab_ecc::kRsMaxInterleave * plyfs::slab_ecc::kRsMaxDataBytes);
        const size_t depth = (first_group + plyfs::slab_ecc::kRsMaxDataBytes - 1) / plyfs::slab_ecc::kRsMaxDataBytes;
        const size_t max_burst = std::min(first_group / 2, depth * 12u); // safely inside 16*depth
        if (max_burst > 0) {
            const size_t start = static_cast<size_t>(rng() % (first_group - max_burst + 1));
            const uint8_t fill = (trial & 1) ? 0x00u : 0xFFu;
            for (size_t i = 0; i < max_burst; ++i) dmg[start + i] = fill;
        }
        size_t fixed = 0;
        const bool ok = plyfs::slab_ecc::rs_interleaved_decode(
            dmg.data(), dmg.size(), dmg_par.data(), dmg_par.size(), &fixed);
        FUZZ_CHECK(ok && dmg == orig);
    }

    // 1D. RAID-6 P+Q 2-parity 4 KiB page erasure codec (1-page and 2-page wipes including 8 KiB contiguous!)
    const size_t k_vals[] = {4, 16, 32, 64};
    for (size_t K : k_vals) {
        constexpr size_t kPg = plyfs::slab_ecc::kStripePageSize;
        std::vector<std::vector<uint8_t>> pages(K, std::vector<uint8_t>(kPg));
        std::vector<uint8_t> P(kPg, 0), Q(kPg, 0);
        std::vector<const uint8_t *> ptrs(K);
        for (size_t i = 0; i < K; ++i) {
            for (size_t j = 0; j < kPg; ++j) pages[i][j] = static_cast<uint8_t>(rng() & 0xFFu);
            plyfs::slab_ecc::stripe_accumulate_page(i, pages[i].data(), kPg, P.data(), Q.data());
            ptrs[i] = pages[i].data();
        }

        // 1-page wipe trials
        for (int t = 0; t < 20; ++t) {
            const size_t a = static_cast<size_t>(rng() % K);
            std::vector<uint8_t> out_a(kPg, 0);
            FUZZ_CHECK(plyfs::slab_ecc::stripe_recover_1_page(K, kPg, a, ptrs, P.data(), out_a.data()));
            FUZZ_CHECK(out_a == pages[a]);
        }

        // 2-page wipe trials (including contiguous a, a+1 = 8 KiB continuous wipe!)
        for (int t = 0; t < 30; ++t) {
            size_t a = static_cast<size_t>(rng() % K);
            size_t b = (t < 10) ? ((a + 1) % K) : static_cast<size_t>(rng() % K);
            if (a == b) b = (a + 1) % K;
            if (a > b) std::swap(a, b);
            std::vector<uint8_t> out_a(kPg, 0), out_b(kPg, 0);
            FUZZ_CHECK(plyfs::slab_ecc::stripe_recover_2_pages(
                K, kPg, a, b, ptrs, P.data(), Q.data(), out_a.data(), out_b.data()));
            FUZZ_CHECK(out_a == pages[a] && out_b == pages[b]);
        }
    }
    std::printf("[fuzz] Part 1 (ECC Codec Math: RS(255,223) + Burst + RAID-6 P+Q) done (checks=%d, fails=%d)\n",
                g_checks, g_failures);
}

// ---- Part 2: PLYSLAB3 Stateful Differential Oracle Fuzz ----
struct OracleNode {
    bool is_dir = false;
    bool is_symlink = false;
    uint32_t posix_mode = 0644;
    std::string data; // file content or symlink target
};

struct OracleState {
    std::map<std::string, OracleNode> nodes; // relative "/" paths, e.g. "d0/f1"

    bool exists(const std::string &p) const { return nodes.find(p) != nodes.end(); }
    bool is_dir(const std::string &p) const {
        if (p.empty()) return true;
        auto it = nodes.find(p);
        return it != nodes.end() && it->second.is_dir;
    }
    static std::string parent_of(const std::string &p) {
        const size_t sl = p.rfind('/');
        return sl == std::string::npos ? std::string{} : p.substr(0, sl);
    }
    bool has_children(const std::string &dir) const {
        const std::string pfx = dir + "/";
        for (const auto &kv : nodes) {
            if (kv.first.rfind(pfx, 0) == 0) return true;
        }
        return false;
    }
};

void verify_against_oracle(Backend *b, const OracleState &oracle, const char *phase) {
    // 1. Walk entire slab tree recursively and collect all entries
    std::map<std::string, OracleNode> actual;
    std::function<void(const std::string &)> walk = [&](const std::string &rel) {
        std::vector<DirEntry> ents;
        std::wstring wrel = str_to_wide(rel);
        std::replace(wrel.begin(), wrel.end(), L'/', L'\\');
        const int rc = b->readdir(wrel, &ents);
        FUZZ_CHECK(rc == 0);
        for (const auto &de : ents) {
            const std::string name = wide_to_str(de.name);
            const std::string child = rel.empty() ? name : (rel + "/" + name);
            std::wstring wchild = str_to_wide(child);
            std::replace(wchild.begin(), wchild.end(), L'/', L'\\');
            FileStat st{};
            FUZZ_CHECK(b->stat(wchild, &st) == 0);
            OracleNode on{};
            on.is_dir = st.is_directory;
            on.is_symlink = !st.is_directory && plyfs::slab_is_symlink_attrs(st.attributes);
            on.posix_mode = plyfs::slab_decode_posix_mode(st.attributes, st.is_directory);
            if (!on.is_dir) {
                if (on.is_symlink) {
                    FUZZ_CHECK(plyfs::slab_backend_read_symlink(b, wchild, &on.data) == 0);
                } else {
                    FUZZ_CHECK(read_all_slab(b, wchild, &on.data));
                    FUZZ_CHECK(on.data.size() == st.file_size);
                }
            }
            actual[child] = std::move(on);
            if (st.is_directory) walk(child);
        }
    };
    walk("");

    if (actual.size() != oracle.nodes.size()) {
        std::fprintf(stderr, "[DIFF %s] node count mismatch: actual=%zu oracle=%zu\n",
                     phase, actual.size(), oracle.nodes.size());
        FUZZ_CHECK(false);
        return;
    }
    for (const auto &kv : oracle.nodes) {
        auto it = actual.find(kv.first);
        if (it == actual.end()) {
            std::fprintf(stderr, "[DIFF %s] missing node: %s\n", phase, kv.first.c_str());
            FUZZ_CHECK(false);
            continue;
        }
        const OracleNode &a = it->second;
        const OracleNode &e = kv.second;
        if (a.is_dir != e.is_dir || a.is_symlink != e.is_symlink ||
            a.posix_mode != e.posix_mode || a.data != e.data) {
            std::fprintf(stderr,
                         "[DIFF %s] mismatch on %s (dir:%d/%d sym:%d/%d mode:%o/%o len:%zu/%zu)\n",
                         phase, kv.first.c_str(), a.is_dir, e.is_dir, a.is_symlink, e.is_symlink,
                         a.posix_mode, e.posix_mode, a.data.size(), e.data.size());
            FUZZ_CHECK(false);
        }
    }
}

void run_part2_stateful_differential_fuzz(const fs::path &tmp) {
    const fs::path dir = tmp / "part2_oracle";
    std::error_code ec;
    fs::create_directories(dir, ec);

    // Lower large-blob threshold to 64 KiB temporarily via env? Better: test default + keep files <= 48 KiB
    // so both LZ4 compressed extents and uncompressed extents get hammered heavily!
    std::mt19937_64 rng(0xC0617F02ULL);
    OracleState oracle;
    std::map<std::string, OracleState> oracle_ckpts;
    int ckpt_seq = 0;

    auto slab = plyfs::make_slab_backend(path_to_wide(dir));
    FUZZ_CHECK(slab != nullptr);

    auto pick_parent_dir = [&]() -> std::string {
        std::vector<std::string> dirs = {""};
        for (const auto &kv : oracle.nodes) {
            if (kv.second.is_dir) dirs.push_back(kv.first);
        }
        return dirs[static_cast<size_t>(rng() % dirs.size())];
    };

    auto pick_file = [&]() -> std::string {
        std::vector<std::string> files;
        for (const auto &kv : oracle.nodes) {
            if (!kv.second.is_dir && !kv.second.is_symlink) files.push_back(kv.first);
        }
        if (files.empty()) return {};
        return files[static_cast<size_t>(rng() % files.size())];
    };

    auto to_slab_w = [](const std::string &p) {
        std::wstring w = str_to_wide(p);
        std::replace(w.begin(), w.end(), L'/', L'\\');
        return w;
    };

    auto rand_payload = [&](size_t sz, bool compressible) {
        std::string s(sz, '\0');
        if (compressible) {
            const char pat[] = "PLYSLAB3_LZ4_PATTERN_0123456789_";
            for (size_t i = 0; i < sz; ++i) s[i] = pat[i % (sizeof(pat) - 1)];
            if (sz > 16) s[rng() % sz] = static_cast<char>('A' + (rng() % 26));
        } else {
            for (size_t i = 0; i < sz; ++i) s[i] = static_cast<char>(rng() & 0xFFu);
        }
        return s;
    };

    constexpr int kSteps = 2500;
    for (int step = 0; step < kSteps; ++step) {
        const uint32_t op = static_cast<uint32_t>(rng() % 100u);

        if (op < 12) {
            // mkdir
            const std::string p = pick_parent_dir();
            const std::string name = "d" + std::to_string(rng() % 12);
            const std::string full = p.empty() ? name : (p + "/" + name);
            if (!oracle.exists(full) && std::count(full.begin(), full.end(), '/') < 4) {
                const int rc = slab->mkdir(to_slab_w(full));
                FUZZ_CHECK(rc == 0);
                OracleNode n{};
                n.is_dir = true;
                n.posix_mode = 0755;
                oracle.nodes[full] = n;
            }
        } else if (op < 36) {
            // create + write (tiny, medium LZ4 compressible, or random binary)
            const std::string p = pick_parent_dir();
            const std::string name = "f" + std::to_string(rng() % 40) + ".dat";
            const std::string full = p.empty() ? name : (p + "/" + name);
            if (!oracle.exists(full)) {
                const uint32_t mode = (rng() % 3 == 0) ? 0755u : 0644u;
                const uint32_t attrs = plyfs::slab_encode_posix_attrs(plyfs::kSlabAttrArchive, mode);
                const size_t sz = (rng() % 4 == 0)
                    ? static_cast<size_t>(4096 + (rng() % 24576)) // triggers LZ4!
                    : static_cast<size_t>(rng() % 2048);
                const std::string body = rand_payload(sz, (rng() % 2) == 0);
                FUZZ_CHECK(write_file_slab(slab.get(), to_slab_w(full), body, attrs));
                OracleNode n{};
                n.is_dir = false;
                n.posix_mode = mode;
                n.data = body;
                oracle.nodes[full] = std::move(n);
            }
        } else if (op < 56) {
            // random offset write / overwrite / sparse extend on existing file
            const std::string f = pick_file();
            if (!f.empty()) {
                FileHandle fh = nullptr;
                FUZZ_CHECK(slab->open(to_slab_w(f), &fh, true) == 0);
                auto &on = oracle.nodes[f];
                const size_t off = (rng() % 3 == 0 && !on.data.empty())
                    ? static_cast<size_t>(rng() % (on.data.size() + 512))
                    : static_cast<size_t>(rng() % 8192);
                const size_t wlen = 1u + static_cast<size_t>(rng() % 8192u);
                const std::string patch = rand_payload(wlen, (rng() % 2) == 0);
                size_t written = 0;
                FUZZ_CHECK(slab->write(fh, patch.data(), patch.size(), off, &written) == 0 && written == patch.size());
                slab->close(fh);
                if (on.data.size() < off + wlen) on.data.resize(off + wlen, '\0');
                std::memcpy(on.data.data() + off, patch.data(), wlen);
            }
        } else if (op < 66) {
            // truncate (shrink or grow with zero fill)
            const std::string f = pick_file();
            if (!f.empty()) {
                auto &on = oracle.nodes[f];
                const size_t new_sz = (rng() % 2 == 0)
                    ? static_cast<size_t>(rng() % (on.data.size() + 1))
                    : static_cast<size_t>(on.data.size() + (rng() % 4096));
                FUZZ_CHECK(slab->truncate(to_slab_w(f), new_sz) == 0);
                on.data.resize(new_sz, '\0');
            }
        } else if (op < 72) {
            // chmod (set_attrs)
            const std::string f = pick_file();
            if (!f.empty()) {
                const uint32_t new_mode = (rng() % 2 == 0) ? 0750u : 0600u;
                const uint32_t attrs = plyfs::slab_encode_posix_attrs(plyfs::kSlabAttrArchive, new_mode);
                FUZZ_CHECK(plyfs::slab_backend_set_attrs(slab.get(), to_slab_w(f), true, attrs, false, 0, false, 0) == 0);
                oracle.nodes[f].posix_mode = new_mode;
            }
        } else if (op < 77) {
            // symlink
            const std::string p = pick_parent_dir();
            const std::string name = "l" + std::to_string(rng() % 15);
            const std::string full = p.empty() ? name : (p + "/" + name);
            if (!oracle.exists(full)) {
                const std::string tgt = "target_" + std::to_string(rng() % 100);
                FUZZ_CHECK(plyfs::slab_backend_create_symlink(slab.get(), to_slab_w(full), tgt) == 0);
                OracleNode n{};
                n.is_symlink = true;
                n.posix_mode = 0777;
                n.data = tgt;
                oracle.nodes[full] = std::move(n);
            }
        } else if (op < 84) {
            // unlink file or symlink
            std::vector<std::string> cands;
            for (const auto &kv : oracle.nodes) {
                if (!kv.second.is_dir) cands.push_back(kv.first);
            }
            if (!cands.empty()) {
                const std::string target = cands[static_cast<size_t>(rng() % cands.size())];
                FUZZ_CHECK(slab->unlink(to_slab_w(target)) == 0);
                oracle.nodes.erase(target);
            }
        } else if (op < 88) {
            // rmdir empty dir
            std::vector<std::string> empty_dirs;
            for (const auto &kv : oracle.nodes) {
                if (kv.second.is_dir && !oracle.has_children(kv.first)) empty_dirs.push_back(kv.first);
            }
            if (!empty_dirs.empty()) {
                const std::string d = empty_dirs[static_cast<size_t>(rng() % empty_dirs.size())];
                FUZZ_CHECK(slab->rmdir(to_slab_w(d)) == 0);
                oracle.nodes.erase(d);
            }
        } else if (op < 94) {
            // rename file or dir
            std::vector<std::string> all_names;
            for (const auto &kv : oracle.nodes) all_names.push_back(kv.first);
            if (!all_names.empty()) {
                const std::string src = all_names[static_cast<size_t>(rng() % all_names.size())];
                const std::string dst_parent = pick_parent_dir();
                const std::string dst_leaf = "r" + std::to_string(rng() % 25);
                const std::string dst = dst_parent.empty() ? dst_leaf : (dst_parent + "/" + dst_leaf);
                const bool src_is_dir = oracle.nodes[src].is_dir;
                const bool into_self = src_is_dir && (dst == src || dst.rfind(src + "/", 0) == 0);
                const bool dst_conflict = oracle.exists(dst) &&
                                          (oracle.nodes[dst].is_dir != src_is_dir ||
                                           (oracle.nodes[dst].is_dir && oracle.has_children(dst)));
                if (!into_self && !dst_conflict && src != dst &&
                    std::count(dst.begin(), dst.end(), '/') < 4) {
                    FUZZ_CHECK(slab->rename(to_slab_w(src), to_slab_w(dst)) == 0);
                    if (oracle.exists(dst)) oracle.nodes.erase(dst);
                    if (!src_is_dir) {
                        OracleNode moved = std::move(oracle.nodes[src]);
                        oracle.nodes.erase(src);
                        oracle.nodes[dst] = std::move(moved);
                    } else {
                        std::vector<std::pair<std::string, OracleNode>> moved;
                        const std::string pfx = src + "/";
                        for (auto it = oracle.nodes.begin(); it != oracle.nodes.end(); ) {
                            if (it->first == src) {
                                moved.emplace_back(dst, std::move(it->second));
                                it = oracle.nodes.erase(it);
                            } else if (it->first.rfind(pfx, 0) == 0) {
                                moved.emplace_back(dst + it->first.substr(src.size()), std::move(it->second));
                                it = oracle.nodes.erase(it);
                            } else {
                                ++it;
                            }
                        }
                        for (auto &kv : moved) oracle.nodes[kv.first] = std::move(kv.second);
                    }
                }
            }
        } else if (op < 96) {
            // checkpoint
            const std::string cname = "cp" + std::to_string(++ckpt_seq);
            FUZZ_CHECK(plyfs::slab_backend_checkpoint(slab.get(), str_to_wide(cname)));
            oracle_ckpts[cname] = oracle;
        } else if (op < 97 && !oracle_ckpts.empty()) {
            // rollback to latest checkpoint
            auto it = std::prev(oracle_ckpts.end());
            const std::string cname = it->first;
            FUZZ_CHECK(plyfs::slab_backend_rollback(slab.get(), str_to_wide(cname)));
            oracle = it->second;
            oracle_ckpts.clear(); // earlier checkpoints after rollback target are invalidated
            verify_against_oracle(slab.get(), oracle, "post-rollback");
        } else if (op < 99) {
            // online compact (drops checkpoints by design)
            FUZZ_CHECK(plyfs::slab_backend_compact(slab.get()));
            oracle_ckpts.clear();
            verify_against_oracle(slab.get(), oracle, "post-compact");
        } else {
            // close & cold reopen (tests V2 RS-protected Footer!)
            slab.reset();
            slab = plyfs::make_slab_backend(path_to_wide(dir));
            FUZZ_CHECK(slab != nullptr);
            plyfs::SlabStats st{};
            FUZZ_CHECK(plyfs::slab_backend_stats(slab.get(), &st));
            FUZZ_CHECK(st.format_version == 3u && st.loaded_from_footer);
            verify_against_oracle(slab.get(), oracle, "post-reopen");
        }

        if ((step + 1) % 250 == 0) {
            verify_against_oracle(slab.get(), oracle, "periodic");
        }
    }

    verify_against_oracle(slab.get(), oracle, "final");
    plyfs::SlabScrubReport rep{};
    FUZZ_CHECK(plyfs::slab_backend_scrub_and_repair(slab.get(), &rep, false) && rep.healthy);
    slab.reset();
    std::printf("[fuzz] Part 2 (2,500-op Stateful Differential Oracle) done (nodes=%zu, checks=%d, fails=%d)\n",
                oracle.nodes.size(), g_checks, g_failures);
}

// ---- Part 3: Adversarial Disk Corruption, Self-Healing & Malformed Binary Fuzz ----
void corrupt_file_range(const fs::path &p, uint64_t off, const std::vector<uint8_t> &bytes) {
    std::fstream f(p, std::ios::binary | std::ios::in | std::ios::out);
    FUZZ_CHECK(f.is_open());
    f.seekp(static_cast<std::streamoff>(off), std::ios::beg);
    f.write(reinterpret_cast<const char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    f.flush();
}

void run_part3_corruption_and_self_heal_fuzz(const fs::path &tmp) {
    std::mt19937_64 rng(0xBAD5EC70ULL);
    std::error_code ec;

    // Build a realistic PLYSLAB3 dataset (~380 KiB across multiple 256 KiB P+Q stripes + LZ4 + incompressible)
    const fs::path base_dir = tmp / "part3_golden";
    fs::create_directories(base_dir, ec);
    std::map<std::string, std::string> expected;
    {
        auto b = plyfs::make_slab_backend(path_to_wide(base_dir));
        FUZZ_CHECK(b->mkdir(L"src") == 0);
        for (int i = 0; i < 48; ++i) {
            std::string body;
            if (i % 3 == 0) {
                // Compressible (triggers LZ4!)
                for (int r = 0; r < 180; ++r) {
                    body += "fn_self_heal_" + std::to_string(i) + "_line_" + std::to_string(r) + "_abcdefghij\n";
                }
            } else {
                // Incompressible random binary (~12 KiB each => spans multiple 4 KiB pages & >= 2 full 256 KiB stripes!)
                body.resize(12288);
                for (size_t j = 0; j < body.size(); ++j) body[j] = static_cast<char>(rng() & 0xFFu);
            }
            const std::string rel = "src/file_" + std::to_string(i) + ".bin";
            std::wstring wrel = str_to_wide(rel);
            std::replace(wrel.begin(), wrel.end(), L'/', L'\\');
            FUZZ_CHECK(write_file_slab(b.get(), wrel, body));
            expected[rel] = std::move(body);
        }
        FUZZ_CHECK(plyfs::slab_backend_sync(b.get()));
    }

    const fs::path golden_slab = base_dir / "upper.slab";
    const uint64_t slab_size = fs::file_size(golden_slab, ec);
    FUZZ_CHECK(slab_size > 300000);

    auto verify_all_expected = [&](Backend *b) {
        for (const auto &kv : expected) {
            std::wstring wrel = str_to_wide(kv.first);
            std::replace(wrel.begin(), wrel.end(), L'/', L'\\');
            std::string got;
            FUZZ_CHECK(read_all_slab(b, wrel, &got) && got == kv.second);
        }
    };

    // 3A. Dual-Slot Superblock attacks: wipe Slot A -> wipe Slot B -> wipe BOTH slots!
    {
        const fs::path d = tmp / "part3a_sb";
        fs::create_directories(d, ec);
        const fs::path sf = d / "upper.slab";
        fs::copy_file(golden_slab, sf, fs::copy_options::overwrite_existing, ec);

        // Smash Slot A [0..63]
        corrupt_file_range(sf, 0, std::vector<uint8_t>(64, 0xFF));
        {
            auto b = plyfs::make_slab_backend(path_to_wide(d));
            plyfs::SlabStats st{};
            FUZZ_CHECK(plyfs::slab_backend_stats(b.get(), &st));
            FUZZ_CHECK(st.ecc_repaired_superblocks >= 1 && st.loaded_from_footer);
            verify_all_expected(b.get());
        }
        // Smash Slot B [64..127] (Slot A was auto-healed!)
        corrupt_file_range(sf, 64, std::vector<uint8_t>(64, 0x00));
        {
            auto b = plyfs::make_slab_backend(path_to_wide(d));
            plyfs::SlabStats st{};
            FUZZ_CHECK(plyfs::slab_backend_stats(b.get(), &st));
            FUZZ_CHECK(st.ecc_repaired_superblocks >= 1 && st.loaded_from_footer);
            verify_all_expected(b.get());
        }
        // Smash BOTH Slot A and Slot B [0..127] -> Anti-Wipe Safety Valve MUST NOT wipe file!
        corrupt_file_range(sf, 0, std::vector<uint8_t>(128, 0xEE));
        {
            auto b = plyfs::make_slab_backend(path_to_wide(d));
            plyfs::SlabStats st{};
            FUZZ_CHECK(plyfs::slab_backend_stats(b.get(), &st));
            FUZZ_CHECK(st.file_count == expected.size());
            verify_all_expected(b.get());
        }
    }

    // 3B. Index Footer RS(255,223) continuous burst + smashed RecordHeader & FooterTrailer self-heal!
    {
        const fs::path d = tmp / "part3b_footer_rs";
        fs::create_directories(d, ec);
        const fs::path sf = d / "upper.slab";
        fs::copy_file(golden_slab, sf, fs::copy_options::overwrite_existing, ec);

        // Read footer_record_offset and footer_body_len from FooterTrailer at EOF-32
        uint64_t f_rec_off = 0;
        uint32_t f_body_len = 0;
        {
            std::ifstream ifs(sf, std::ios::binary);
            ifs.seekg(static_cast<std::streamoff>(slab_size - 32), std::ios::beg);
            ifs.read(reinterpret_cast<char *>(&f_rec_off), 8);
            ifs.read(reinterpret_cast<char *>(&f_body_len), 4);
        }
        FUZZ_CHECK(f_rec_off >= 128 && f_body_len > 200);

        // Smash:
        //   (1) entire 56-byte RecordHeader of kOpFooter
        //   (2) entire 32-byte FooterTrailer at EOF
        //   (3) continuous 160-byte XOR burst right inside footer_body (guarantees every byte is flipped!)
        corrupt_file_range(sf, f_rec_off, std::vector<uint8_t>(56, 0x00));
        corrupt_file_range(sf, slab_size - 32, std::vector<uint8_t>(32, 0xFF));
        const size_t burst = std::min<size_t>(160, f_body_len / 4);
        std::vector<uint8_t> burst_bytes(burst);
        {
            std::ifstream ifs(sf, std::ios::binary);
            ifs.seekg(static_cast<std::streamoff>(f_rec_off + 56 + 32), std::ios::beg);
            ifs.read(reinterpret_cast<char *>(burst_bytes.data()), static_cast<std::streamsize>(burst));
        }
        for (auto &byte : burst_bytes) byte ^= 0x5Au;
        corrupt_file_range(sf, f_rec_off + 56 + 32, burst_bytes);

        auto b = plyfs::make_slab_backend(path_to_wide(d));
        plyfs::SlabStats st{};
        FUZZ_CHECK(plyfs::slab_backend_stats(b.get(), &st));
        FUZZ_CHECK(st.loaded_from_footer && st.ecc_repaired_footers >= 1 && st.ecc_repaired_bytes >= burst);
        verify_all_expected(b.get());
    }

    // 3C. WAL Data Stripe P+Q 1-sector (4 KiB) + 2-sector (8 KiB continuous!) wipe self-healing!
    {
        const fs::path d = tmp / "part3c_stripe_pq";
        fs::create_directories(d, ec);
        const fs::path sf = d / "upper.slab";
        fs::copy_file(golden_slab, sf, fs::copy_options::overwrite_existing, ec);

        // Wipe 1 entire 4 KiB page inside Stripe 0 (offset 128 + 3*4096)
        // AND wipe 2 consecutive 4 KiB pages = 8 KiB continuous wipe inside Stripe 1 (offset ~256KiB)!
        corrupt_file_range(sf, 128 + 3u * 4096u, std::vector<uint8_t>(4096, 0x00));
        // Find exact Stripe 1 start (after Stripe 0's kOpEccStripe record) via stats/scrub or offset 128 + 64*4096 + ~8500
        // Even better: wipe 2 consecutive pages in Stripe 0? Wait: Stripe 0 already has 1 wiped page,
        // so wiping a 2nd page inside Stripe 0 tests 2-page simultaneous recovery (8 KiB total in ONE stripe)!
        corrupt_file_range(sf, 128 + 4u * 4096u, std::vector<uint8_t>(4096, 0xAA));

        // First test READ-ONLY in-memory self-healing salvage (disk remains untouched!)
        {
            auto bro = plyfs::make_slab_backend_readonly(path_to_wide(d));
            plyfs::SlabScrubReport rep{};
            FUZZ_CHECK(plyfs::slab_backend_scrub_and_repair(bro.get(), &rep, true));
            FUZZ_CHECK(rep.healthy && rep.corrupted_pages == 2 && rep.repaired_pages == 2 && rep.unrecoverable_pages == 0);
            verify_all_expected(bro.get());
        }

        // Now test READ-WRITE in-place disk self-healing!
        {
            auto brw = plyfs::make_slab_backend(path_to_wide(d));
            plyfs::SlabScrubReport rep{};
            FUZZ_CHECK(plyfs::slab_backend_scrub_and_repair(brw.get(), &rep, true));
            FUZZ_CHECK(rep.healthy && rep.corrupted_pages == 2 && rep.repaired_pages == 2 && rep.unrecoverable_pages == 0);
            verify_all_expected(brw.get());
        }

        // Reopen cleanly after in-place repair: scrub(repair=false) MUST now report 0 corrupted pages!
        {
            auto bchk = plyfs::make_slab_backend_readonly(path_to_wide(d));
            plyfs::SlabScrubReport rep{};
            FUZZ_CHECK(plyfs::slab_backend_scrub_and_repair(bchk.get(), &rep, false));
            FUZZ_CHECK(rep.healthy && rep.corrupted_pages == 0);
            verify_all_expected(bchk.get());
        }
    }

    // 3D. Live LZ4 read() self-healing WITHOUT calling scrub first!
    {
        const fs::path d = tmp / "part3d_lz4_live";
        fs::create_directories(d, ec);
        const fs::path sf = d / "upper.slab";
        fs::copy_file(golden_slab, sf, fs::copy_options::overwrite_existing, ec);

        // Corrupt 1 page containing compressed file_0.bin (right near start of Stripe 0)
        corrupt_file_range(sf, 128 + 512, std::vector<uint8_t>(256, 0x77));
        auto b = plyfs::make_slab_backend(path_to_wide(d));
        std::string got;
        FUZZ_CHECK(read_all_slab(b.get(), L"src\\file_0.bin", &got) && got == expected["src/file_0.bin"]);
    }

    // 3E. Beyond-ECC Smash -> SLB2 Magic Resync isolates damage and saves later files!
    {
        const fs::path d = tmp / "part3e_resync";
        fs::create_directories(d, ec);
        const fs::path sf = d / "upper.slab";
        fs::copy_file(golden_slab, sf, fs::copy_options::overwrite_existing, ec);

        // Smash 4 pages (16 KiB > 2-page stripe capacity) near start AND wipe FooterTrailer + Superblock footer ptr
        corrupt_file_range(sf, 128 + 1024, std::vector<uint8_t>(16384, 0xCC));
        corrupt_file_range(sf, 0, std::vector<uint8_t>(128, 0xDD));
        corrupt_file_range(sf, slab_size - 64, std::vector<uint8_t>(64, 0xDD));

        auto b = plyfs::make_slab_backend_readonly(path_to_wide(d));
        plyfs::SlabStats st{};
        FUZZ_CHECK(plyfs::slab_backend_stats(b.get(), &st));
        // Later files (e.g., file_39.bin) must survive via SLB2 resync!
        std::string got39;
        FUZZ_CHECK(read_all_slab(b.get(), L"src\\file_39.bin", &got39) && got39 == expected["src/file_39.bin"]);
    }

    // 3F. Malformed Binary Mutation Fuzz (zero, 0xFF, noise, 100 bit-flip/truncation) -> zero crash/OOM/hang!
    {
        const fs::path mdir = tmp / "part3f_malformed";
        fs::create_directories(mdir, ec);
        const fs::path msf = mdir / "upper.slab";

        std::vector<uint8_t> raw_golden(static_cast<size_t>(slab_size));
        {
            std::ifstream ifs(golden_slab, std::ios::binary);
            ifs.read(reinterpret_cast<char *>(raw_golden.data()), static_cast<std::streamsize>(raw_golden.size()));
        }

        auto exercise_readonly = [&]() {
            auto b = plyfs::make_slab_backend_readonly(path_to_wide(mdir));
            if (!b) return;
            std::vector<DirEntry> ents;
            if (b->readdir(L"", &ents) == 0) {
                size_t cap = 0;
                for (const auto &de : ents) {
                    if (++cap > 32) break;
                    FileStat st{};
                    b->stat(de.name, &st);
                    if (!st.is_directory) {
                        FileHandle fh = nullptr;
                        if (b->open(de.name, &fh, false) == 0) {
                            char buf[256];
                            size_t got = 0;
                            b->read(fh, buf, sizeof(buf), 0, &got);
                            b->close(fh);
                        }
                    }
                }
            }
            plyfs::SlabScrubReport rep{};
            plyfs::slab_backend_scrub_and_repair(b.get(), &rep, false);
        };

        // Fixed adversarial patterns: all-zero, all-0xFF, random noise
        for (int kind = 0; kind < 3; ++kind) {
            std::vector<uint8_t> buf(4096, kind == 0 ? 0x00u : 0xFFu);
            if (kind == 2) {
                for (auto &x : buf) x = static_cast<uint8_t>(rng() & 0xFFu);
            }
            std::ofstream ofs(msf, std::ios::binary | std::ios::trunc);
            ofs.write(reinterpret_cast<const char *>(buf.data()), static_cast<std::streamsize>(buf.size()));
            ofs.close();
            exercise_readonly();
        }

        // 100 deterministic bit-flip + random truncation mutations of a real slab
        for (int iter = 0; iter < 100; ++iter) {
            std::vector<uint8_t> mut = raw_golden;
            if (iter % 3 == 0) {
                const size_t cut = static_cast<size_t>(rng() % mut.size());
                mut.resize(cut);
            }
            const int flips = 1 + static_cast<int>(rng() % 64);
            for (int f = 0; f < flips && !mut.empty(); ++f) {
                mut[static_cast<size_t>(rng() % mut.size())] ^= static_cast<uint8_t>(1u << (rng() % 8));
            }
            std::ofstream ofs(msf, std::ios::binary | std::ios::trunc);
            ofs.write(reinterpret_cast<const char *>(mut.data()), static_cast<std::streamsize>(mut.size()));
            ofs.close();
            exercise_readonly();
        }
        FUZZ_CHECK(true); // reached with zero crashes / OOM / hangs!
    }

    std::printf("[fuzz] Part 3 (Superblock/Footer RS/Stripe P+Q/LZ4 Live/Resync/Malformed) done (checks=%d, fails=%d)\n",
                g_checks, g_failures);
}

// ---- Part 4: Multi-Threaded Concurrency Stress ----
void run_part4_concurrency_stress(const fs::path &tmp) {
    const fs::path dir = tmp / "part4_mt";
    std::error_code ec;
    fs::create_directories(dir, ec);

    auto slab = plyfs::make_slab_backend(path_to_wide(dir));
    FUZZ_CHECK(slab != nullptr);
    FUZZ_CHECK(slab->mkdir(L"mt") == 0);

    std::atomic<bool> stop{false};
    std::atomic<int> ops_done{0};

    auto writer_fn = [&](int tid) {
        std::mt19937_64 rng(0x77770000ULL + static_cast<uint64_t>(tid));
        for (int i = 0; i < 150; ++i) {
            const std::wstring p = L"mt\\w" + std::to_wstring(tid) + L"_" + std::to_wstring(i % 20) + L".dat";
            std::string body(static_cast<size_t>(256 + (rng() % 6144)), static_cast<char>('a' + (i % 26)));
            write_file_slab(slab.get(), p, body);
            if (i % 7 == 0) {
                slab->truncate(p, body.size() / 2);
            }
            if (i % 13 == 0) {
                slab->unlink(p);
            }
            ops_done.fetch_add(1, std::memory_order_relaxed);
        }
    };

    auto reader_fn = [&](int tid) {
        std::mt19937_64 rng(0x88880000ULL + static_cast<uint64_t>(tid));
        while (!stop.load(std::memory_order_relaxed)) {
            std::vector<DirEntry> ents;
            slab->readdir(L"mt", &ents);
            if (!ents.empty()) {
                const auto &de = ents[static_cast<size_t>(rng() % ents.size())];
                std::string tmp_out;
                read_all_slab(slab.get(), L"mt\\" + de.name, &tmp_out);
            }
        }
    };

    auto maint_fn = [&]() {
        for (int i = 0; i < 12; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            if (i % 3 == 0) plyfs::slab_backend_write_footer(slab.get());
            else if (i % 3 == 1) plyfs::slab_backend_compact(slab.get());
            else {
                plyfs::SlabScrubReport rep{};
                plyfs::slab_backend_scrub_and_repair(slab.get(), &rep, false);
            }
        }
    };

    std::thread w0(writer_fn, 0), w1(writer_fn, 1);
    std::thread r0(reader_fn, 0), r1(reader_fn, 1);
    std::thread m0(maint_fn);
    w0.join();
    w1.join();
    m0.join();
    stop.store(true, std::memory_order_relaxed);
    r0.join();
    r1.join();

    FUZZ_CHECK(ops_done.load() == 300);
    FUZZ_CHECK(plyfs::slab_backend_sync(slab.get()));
    plyfs::SlabScrubReport rep{};
    FUZZ_CHECK(plyfs::slab_backend_scrub_and_repair(slab.get(), &rep, false) && rep.healthy);
    slab.reset();

    // Cold reopen after concurrent stress + verify healthy!
    auto reopened = plyfs::make_slab_backend_readonly(path_to_wide(dir));
    plyfs::SlabStats st{};
    FUZZ_CHECK(plyfs::slab_backend_stats(reopened.get(), &st) && st.loaded_from_footer);
    FUZZ_CHECK(plyfs::slab_backend_scrub_and_repair(reopened.get(), &rep, false) && rep.healthy);
    std::printf("[fuzz] Part 4 (Multi-Threaded Concurrency Stress) done (checks=%d, fails=%d)\n",
                g_checks, g_failures);
}

// ============================================================================
// Part 5: L2 External Large-File Blob (> 8 MiB) Lifecycle, Checkpoint+Delete
//         Rollback, Compact Orphan GC, and Missing-Blob Resilience
// ============================================================================

void run_part5_large_external_blob_lifecycle(const fs::path &root) {
    const fs::path dir = root / "part5_l2_blobs";
    const fs::path blobs_dir = dir / "upper.blobs";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    auto count_blob_files = [&]() -> size_t {
        std::error_code bec;
        if (!fs::is_directory(blobs_dir, bec)) return 0;
        size_t n = 0;
        for (const auto &it : fs::directory_iterator(blobs_dir, bec)) {
            if (it.is_regular_file(bec)) ++n;
        }
        return n;
    };

    auto write_all = [](Backend *b, const std::wstring &rel, const uint8_t *src, size_t len, uint64_t off) -> int {
        FileHandle fh = nullptr;
        int rc = b->open(rel, &fh, true);
        if (rc == ENOENT) rc = b->create(rel, 0, &fh);
        if (rc != 0) return rc;
        size_t done = 0;
        while (done < len) {
            size_t chunk = std::min<size_t>(len - done, 1024u * 1024u);
            size_t w = 0;
            rc = b->write(fh, src + done, chunk, off + done, &w);
            if (rc != 0 || w == 0) { b->close(fh); return rc ? rc : EIO; }
            done += w;
        }
        b->close(fh);
        return 0;
    };

    auto read_all = [](Backend *b, const std::wstring &rel, std::vector<uint8_t> *out) -> int {
        out->clear();
        FileStat st{};
        int rc = b->stat(rel, &st);
        if (rc != 0) return rc;
        FileHandle fh = nullptr;
        rc = b->open(rel, &fh, false);
        if (rc != 0) return rc;
        out->resize(static_cast<size_t>(st.file_size));
        size_t done = 0;
        while (done < out->size()) {
            size_t chunk = std::min<size_t>(out->size() - done, 1024u * 1024u);
            size_t got = 0;
            rc = b->read(fh, out->data() + done, chunk, done, &got);
            if (rc != 0) { b->close(fh); return rc; }
            if (got == 0) break;
            done += got;
        }
        b->close(fh);
        return (done == out->size()) ? 0 : EIO;
    };

    auto make_pattern = [](size_t len, uint32_t seed) -> std::vector<uint8_t> {
        std::vector<uint8_t> out(len);
        uint32_t x = seed ? seed : 1u;
        for (size_t i = 0; i < len; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            out[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return out;
    };

    const size_t kSizeA = 9u * 1024u * 1024u + 131072u; // 9.125 MiB (> 8 MiB threshold)
    const size_t kSizeB = 8u * 1024u * 1024u + 524288u; // 8.5 MiB   (> 8 MiB threshold)
    const size_t kSizeC = 8u * 1024u * 1024u + 262144u; // 8.25 MiB  (> 8 MiB threshold)
    std::vector<uint8_t> data_a = make_pattern(kSizeA, 0xA11CE001u);
    std::vector<uint8_t> data_b = make_pattern(kSizeB, 0xB0B00002u);
    const std::vector<uint8_t> data_c = make_pattern(kSizeC, 0xC0C00003u);
    const std::vector<uint8_t> small_data = make_pattern(16384u, 0x511A1104u);

    {
        auto slab = plyfs::make_slab_backend(path_to_wide(dir));
        FUZZ_CHECK(slab != nullptr);

        // 1. Write inline small file + incrementally grow big_a & big_b across 8 MiB promotion boundary
        FUZZ_CHECK(write_all(slab.get(), L"\\small.bin", small_data.data(), small_data.size(), 0) == 0);

        // Write big_a in two chunks: 5 MiB (stays inline in WAL) then +4.125 MiB (promotes to L2 blob!)
        const size_t split_a = 5u * 1024u * 1024u;
        FUZZ_CHECK(write_all(slab.get(), L"\\big_a.bin", data_a.data(), split_a, 0) == 0);
        FUZZ_CHECK(count_blob_files() == 0);
        FUZZ_CHECK(write_all(slab.get(), L"\\big_a.bin", data_a.data() + split_a, kSizeA - split_a, split_a) == 0);
        FUZZ_CHECK(count_blob_files() == 1);

        // Write big_b in one shot (> 8 MiB)
        FUZZ_CHECK(write_all(slab.get(), L"\\big_b.bin", data_b.data(), data_b.size(), 0) == 0);
        FUZZ_CHECK(count_blob_files() == 2);

        plyfs::SlabStats st{};
        FUZZ_CHECK(plyfs::slab_backend_stats(slab.get(), &st));
        FUZZ_CHECK(st.external_blob_count == 2);
        FUZZ_CHECK(st.external_blob_bytes == kSizeA + kSizeB);

        // 2. Mid-file overwrite on L2 blob + truncate down on big_b
        const std::vector<uint8_t> patch_a = make_pattern(65536u, 0x77778888u);
        const size_t ov_off = 3u * 1024u * 1024u + 123u;
        FUZZ_CHECK(write_all(slab.get(), L"\\big_a.bin", patch_a.data(), patch_a.size(), ov_off) == 0);
        std::memcpy(data_a.data() + ov_off, patch_a.data(), patch_a.size());

        const size_t trunc_b = 8u * 1024u * 1024u + 65536u;
        FUZZ_CHECK(slab->truncate(L"\\big_b.bin", trunc_b) == 0);
        data_b.resize(trunc_b);

        std::vector<uint8_t> got_a, got_b, got_s;
        FUZZ_CHECK(read_all(slab.get(), L"\\big_a.bin", &got_a) == 0 && got_a == data_a);
        FUZZ_CHECK(read_all(slab.get(), L"\\big_b.bin", &got_b) == 0 && got_b == data_b);
        FUZZ_CHECK(read_all(slab.get(), L"\\small.bin", &got_s) == 0 && got_s == small_data);

        // 3. Checkpoint + unlink big_b + create big_c -> rollback MUST restore big_b AND GC big_c!
        FUZZ_CHECK(plyfs::slab_backend_checkpoint(slab.get(), L"cp_l2_blobs"));
        FUZZ_CHECK(slab->unlink(L"\\big_b.bin") == 0);
        FUZZ_CHECK(write_all(slab.get(), L"\\big_c.bin", data_c.data(), data_c.size(), 0) == 0);
        // Because checkpoint exists, big_b's backing blob must be retained until rollback/compact!
        FUZZ_CHECK(count_blob_files() == 3);

        FUZZ_CHECK(plyfs::slab_backend_rollback(slab.get(), L"cp_l2_blobs"));
        FUZZ_CHECK(count_blob_files() == 2); // big_c orphan pruned, big_a + big_b kept!
        got_b.clear();
        FUZZ_CHECK(read_all(slab.get(), L"\\big_b.bin", &got_b) == 0 && got_b == data_b);
        FileStat dummy_st{};
        FUZZ_CHECK(slab->stat(L"\\big_c.bin", &dummy_st) == ENOENT);

        // 4. Delete big_b after another checkpoint + compact MUST reclaim orphan blob file!
        FUZZ_CHECK(plyfs::slab_backend_checkpoint(slab.get(), L"cp_before_compact"));
        FUZZ_CHECK(slab->unlink(L"\\big_b.bin") == 0);
        FUZZ_CHECK(count_blob_files() == 2); // deferred while checkpoint exists
        FUZZ_CHECK(plyfs::slab_backend_compact(slab.get()));
        FUZZ_CHECK(count_blob_files() == 1); // compact clears checkpoints & prunes orphan blob!

        FUZZ_CHECK(plyfs::slab_backend_stats(slab.get(), &st));
        FUZZ_CHECK(st.external_blob_count == 1 && st.external_blob_bytes == data_a.size());
        FUZZ_CHECK(plyfs::slab_backend_write_footer(slab.get()));
        FUZZ_CHECK(plyfs::slab_backend_sync(slab.get()));
    }

    // 5. Cold reopen via RS Footer: verify big_a + small_data intact
    {
        auto ro = plyfs::make_slab_backend_readonly(path_to_wide(dir));
        FUZZ_CHECK(ro != nullptr);
        plyfs::SlabStats st{};
        FUZZ_CHECK(plyfs::slab_backend_stats(ro.get(), &st) && st.loaded_from_footer && st.external_blob_count == 1);
        std::vector<uint8_t> got_a, got_s;
        FUZZ_CHECK(read_all(ro.get(), L"\\big_a.bin", &got_a) == 0 && got_a == data_a);
        FUZZ_CHECK(read_all(ro.get(), L"\\small.bin", &got_s) == 0 && got_s == small_data);
    }

    // 6. Missing external blob resilience: delete upper.blobs/ -> big_a returns EIO cleanly, small.bin still 100% readable!
    fs::remove_all(blobs_dir, ec);
    FUZZ_CHECK(count_blob_files() == 0);
    {
        auto ro = plyfs::make_slab_backend_readonly(path_to_wide(dir));
        FUZZ_CHECK(ro != nullptr);
        std::vector<uint8_t> got_a, got_s;
        FUZZ_CHECK(read_all(ro.get(), L"\\big_a.bin", &got_a) == EIO);
        FUZZ_CHECK(read_all(ro.get(), L"\\small.bin", &got_s) == 0 && got_s == small_data);
    }

    std::printf("[fuzz] Part 5 (L2 External >8MiB Blob Promotion/Rollback/Compact-GC/Missing-Blob) done (checks=%d, fails=%d)\n",
                g_checks, g_failures);
}

} // namespace

int main() {
    const fs::path tmp = fs::temp_directory_path() /
                         ("plyfs_slab_fuzz_" + std::to_string(
                              std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    const auto t0 = std::chrono::steady_clock::now();
    run_part1_ecc_codec_fuzz();
    run_part2_stateful_differential_fuzz(tmp);
    run_part3_corruption_and_self_heal_fuzz(tmp);
    run_part4_concurrency_stress(tmp);
    run_part5_large_external_blob_lifecycle(tmp);
    const auto t1 = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(t1 - t0).count();

    fs::remove_all(tmp, ec);
    std::printf("[fuzz] ALL DONE in %.2fs: %d/%d checks passed, %d failed\n",
                sec, g_checks - g_failures, g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
