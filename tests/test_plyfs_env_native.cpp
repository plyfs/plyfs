#include "env_common.h"
#include "env_container.h"
#include "env_dedup.h"
#include "env_devdrive.h"
#include "env_idx02.h"
#include "env_npm_proxy.h"
#include "env_park.h"
#include "env_profiles.h"
#include "env_store.h"
#include "env_fingerprint.h"
#include "env_cas.h"
#include "env_memo.h"
#include "plyfs/plyidx02_c.h"

#include <cassert>
#include <cstring>
#include <iostream>

using namespace plyfs_env;

static int g_passed = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond "\n";   \
            return 1;                                                                    \
        }                                                                                \
        ++g_passed;                                                                      \
    } while (0)

int main() {
    // 1. CRC32 standard test vector ("123456789" -> 0xCBF43926)
    CHECK(crc32_bytes("123456789", 9) == 0xCBF43926u);

    // 2. SHA-256 standard test vector ("abc")
    CHECK(sha256_hex_bytes("abc", 3) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // 3. BLAKE2b-256 standard test vector ("abc")
    CHECK(blake2b_hex_bytes("abc", 3, 32) ==
          "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");

    // 4. JSON roundtrip
    {
        Json obj = Json::object();
        obj.set("ok", true);
        obj.set("count", 42);
        obj.set("msg", "hello \"world\"\nline2");
        obj.set("empty", nullptr);
        Json parsed = Json::parse(obj.dump(2));
        CHECK(parsed.get("ok")->as_bool() == true);
        CHECK(parsed.get("count")->as_int() == 42);
        CHECK(parsed.get("msg")->as_string() == "hello \"world\"\nline2");
        CHECK(parsed.get("empty")->is_null());
    }

    // 5. Windows ReFS DuplicateExtentsData struct size & cluster alignment math
    if (sizeof(void *) == 8) {
        CHECK(sizeof(DuplicateExtentsData) == 32);
    }
    CHECK(kFsctlDuplicateExtentsToFile == 0x00098344u);
    CHECK(kFsctlSetSparse == 0x000900C4u);
    {
        auto c1 = compute_refs_aligned_chunks(5000, 4096);
        CHECK(c1.size() == 1 && c1[0].first == 0 && c1[0].second == 8192);
        auto c2 = compute_refs_aligned_chunks(65536, 65536);
        CHECK(c2.size() == 1 && c2[0].first == 0 && c2[0].second == 65536);
        auto c3 = compute_refs_aligned_chunks(70000, 65536);
        CHECK(c3.size() == 1 && c3[0].first == 0 && c3[0].second == 131072);
        auto c4 = compute_refs_aligned_chunks(20ULL * 1024 * 1024, 65536);
        CHECK(c4.size() == 2 &&
              c4[0].first == 0 && c4[0].second == 16ULL * 1024 * 1024 &&
              c4[1].first == 16ULL * 1024 * 1024 && c4[1].second == 4ULL * 1024 * 1024);
    }

    // 6. Component & mount validation
    {
        bool threw = false;
        try { check_component(".opaque"); } catch (const EnvError &) { threw = true; }
        CHECK(threw);
        threw = false;
        try { check_component("CON"); } catch (const EnvError &) { threw = true; }
        CHECK(threw);
        threw = false;
        try { check_mount_path(".GIT/objects"); } catch (const EnvError &) { threw = true; }
        CHECK(threw);
        CHECK(check_mount_path("app/node_modules") == "app/node_modules");
    }

    // 7. PLYIDX02 build, lookup, generation swap, and CRC32 tamper detection
    {
        fs::path tmp = fs::temp_directory_path() / ("plyfs-env-native-test-" + random_hex(6));
        fs::create_directories(tmp / "src" / "sub");
        write_file_bytes(tmp / "src" / "sub" / "hello.txt", "hello", 5);
        Json g1 = build_plyidx02(tmp / "src", tmp / "idx", true);
        CHECK(g1.get("format")->as_string() == "PLYIDX02");
        CHECK(g1.get("generation")->as_int() == 1);
        CHECK(g1.get("files")->as_int() == 1);
        CHECK(g1.get("dirs")->as_int() == 1);

        Json lk = lookup_plyidx02(tmp / "idx", "sub/hello.txt");
        CHECK(lk.get("found")->as_bool() == true);
        CHECK(lk.get("entry")->get("kind")->as_string() == "F");
        CHECK(lk.get("entry")->get("size")->as_int() == 5);

        // Tamper last byte -> CRC32 mismatch
        fs::path idx_file = path_from_utf8(g1.get("index_path")->as_string());
        std::string raw = read_file_bytes(idx_file);
        raw.back() ^= static_cast<char>(0xFF);
        write_file_bytes(idx_file, raw.data(), raw.size());
        bool crc_failed = false;
        try {
            lookup_plyidx02(tmp / "idx", "sub/hello.txt");
        } catch (const EnvError &e) {
            crc_failed = std::string(e.what()).find("CRC32 mismatch") != std::string::npos;
        }
        CHECK(crc_failed);
        std::error_code ec;
        fs::remove_all(tmp, ec);
    }

    // 8. DevDrive status & plan
    {
        Json plan = devdrive_plan(fs::temp_directory_path(), 64, 14, 50);
        CHECK(plan.get("ok")->as_bool() == true);
        CHECK(plan.get("toml_snippet")->as_string().find("[env.devdrive]") != std::string::npos);
    }


    // 9. HostEnvelope, CloneFallbackChain, InvariantGuard
    {
        fs::path tmp = fs::temp_directory_path() / ("plyfs-env-fp-" + random_hex(6));
        fs::create_directories(tmp);
        HostEnvelope env = probe_host_envelope(tmp);
        CHECK(!env.os.empty());
        CHECK(!env.arch.empty());
        CHECK(env.cache_schema_ver == kCacheSchemaVersion);
        CHECK(env.config_hash.size() == 16);
        HostEnvelope env2 = probe_host_envelope(tmp);
        CHECK(env.config_hash == env2.config_hash);
        auto chain = recommended_clone_chain(env);
        CHECK(!chain.empty() && chain.back() == CloneStrategy::Copy);

        fs::path f1 = tmp / "a.bin";
        fs::path f2 = tmp / "b.bin";
        write_file_bytes(f1, "clone-payload", 13);
        CloneStrategy used = CloneStrategy::Overlay;
        CHECK(clone_file_with_fallback(f1, f2, &used));
        CHECK(used == CloneStrategy::Reflink || used == CloneStrategy::Copy);
        CHECK(read_file_bytes(f2) == "clone-payload");
        const std::string exp = sha256_hex_bytes("clone-payload", 13);
        CHECK(verify_file_sha256_invariant(f2, exp, true));
        bool threw = false;
        try { verify_file_sha256_invariant(f2, std::string(64, '0'), true); }
        catch (const EnvError &) { threw = true; }
        CHECK(threw);
        std::error_code ec;
        fs::remove_all(tmp, ec);
    }

    // 10. Unified plyfs-cas: put/get, tamper detection, manifests, GC, LRU evict
    {
        fs::path tmp = fs::temp_directory_path() / ("plyfs-env-cas-" + random_hex(6));
        const std::string h1 = cas_put_bytes(tmp, "blob-one", 8);
        const std::string h2 = cas_put_bytes(tmp, "blob-two-orphan", 15);
        CHECK(h1.size() == 64 && h2.size() == 64);
        CHECK(cas_get_bytes(tmp, h1, true) == "blob-one");

        Json mf = Json::object();
        mf.set("blob", h1);
        cas_put_manifest(tmp, "unit", "k1", mf);
        auto loaded = cas_get_manifest(tmp, "unit", "k1");
        CHECK(loaded.has_value() && loaded->get("blob")->as_string() == h1);

        // Tamper h2 -> read-time SHA-256 check fails closed
        fs::path p2 = cas_blob_path(tmp, h2);
        write_file_bytes(p2, "tampered-bytes!", 15);
        bool tampered = false;
        try { cas_get_bytes(tmp, h2, true); } catch (const EnvError &) { tampered = true; }
        CHECK(tampered);

        // GC removes unreferenced h2, keeps referenced h1
        Json gc_dry = cas_gc(tmp, 0, true);
        CHECK(gc_dry.get("removed_blobs")->as_int() == 1);
        Json gc_real = cas_gc(tmp, 0, false);
        CHECK(gc_real.get("removed_blobs")->as_int() == 1);
        CHECK(gc_real.get("kept_blobs")->as_int() == 1);

        // Evict with budget=0 evicts h1
        Json ev = cas_evict(tmp, 0, false);
        CHECK(ev.get("evicted_blobs")->as_int() == 1);
        CHECK(ev.get("remaining_bytes")->as_int() == 0);
        std::error_code ec;
        fs::remove_all(tmp, ec);
    }

    // 11. plyfs-env memo: cold miss -> warm hit replay + FS diff restore
    {
        fs::path tmp = fs::temp_directory_path() / ("plyfs-env-memo-" + random_hex(6));
        fs::path work = tmp / "work";
        fs::path store = tmp / "store";
        fs::create_directories(work);
        write_file_bytes(work / "in.txt", "abc", 3);

        MemoOptions mopts;
        mopts.workdir = work;
#ifdef _WIN32
        mopts.argv = {"cmd", "/c", "echo memo-ok && echo outdata>out.txt"};
#else
        mopts.argv = {"sh", "-c", "echo memo-ok && printf outdata > out.txt"};
#endif
        Json r1 = run_memoized_command(mopts, store);
        CHECK(r1.get("cache_hit")->as_bool() == false);
        CHECK(r1.get("exit_code")->as_int() == 0);
        CHECK(r1.get("stdout")->as_string().find("memo-ok") != std::string::npos);
        CHECK(fs::is_regular_file(work / "out.txt"));

        // Remove output file and re-run -> warm hit restores out.txt!
        fs::remove(work / "out.txt");
        Json r2 = run_memoized_command(mopts, store);
        CHECK(r2.get("cache_hit")->as_bool() == true);
        CHECK(r2.get("restored_files")->as_int() == 1);
        CHECK(read_file_bytes(work / "out.txt") == "outdata");
        std::error_code ec;
        fs::remove_all(tmp, ec);
    }

    // 12. Neutral read-only PLYIDX02 C ABI (include/plyfs/plyidx02_c.h)
    {
        fs::path tmp = fs::temp_directory_path() / ("plyfs-idx02-c-" + random_hex(6));
        fs::create_directories(tmp / "src" / "pkg");
        write_file_bytes(tmp / "src" / "pkg" / "index.js", "module.exports=1;", 17);
        build_plyidx02(tmp / "src", tmp / "idx", true);

        plyidx02_handle_t *h = nullptr;
        CHECK(plyidx02_open(path_utf8(tmp / "idx").c_str(), &h) == 0 && h != nullptr);
        CHECK(plyidx02_generation(h) == 1);
        CHECK(plyidx02_entry_count(h) == 2);

        plyidx02_stat_t st{};
        CHECK(plyidx02_stat(h, "pkg/index.js", &st) == 0);
        CHECK(st.kind == 'F' && st.size == 17);

        char hex[128]{};
        CHECK(plyidx02_lookup_blob(h, "pkg/index.js", hex, sizeof(hex)) == 0);
        CHECK(std::strlen(hex) == 32);

        int child_count = 0;
        auto cb = [](const char *name, const plyidx02_stat_t *, void *ctx) -> int {
            if (std::strcmp(name, "index.js") == 0) ++(*static_cast<int *>(ctx));
            return 0;
        };
        CHECK(plyidx02_readdir(h, "pkg", cb, &child_count) == 1);
        CHECK(child_count == 1);
        plyidx02_close(h);
        std::error_code ec;
        fs::remove_all(tmp, ec);
    }


    // 13. Zero-preflate STORE container bit-exact unpack/repack
    {
        fs::path tmp = fs::temp_directory_path() / ("plyfs-store-zip-" + random_hex(6));
        fs::create_directories(tmp);
        const std::string name = "classes.dex";
        const std::string payload = "DEX035-STORE-FASTPATH-PAYLOAD";
        const uint32_t crc = crc32_bytes(payload.data(), payload.size());
        auto push16 = [](std::string &s, uint16_t v) {
            s.push_back(static_cast<char>(v & 0xFF));
            s.push_back(static_cast<char>((v >> 8) & 0xFF));
        };
        auto push32 = [](std::string &s, uint32_t v) {
            for (int i = 0; i < 4; ++i) s.push_back(static_cast<char>((v >> (i * 8)) & 0xFF));
        };
        std::string zip;
        // Local file header (method 0 = STORE)
        zip.append("PK\x03\x04", 4);
        push16(zip, 20); push16(zip, 0); push16(zip, 0);
        push16(zip, 0); push16(zip, 0);
        push32(zip, crc);
        push32(zip, static_cast<uint32_t>(payload.size()));
        push32(zip, static_cast<uint32_t>(payload.size()));
        push16(zip, static_cast<uint16_t>(name.size()));
        push16(zip, 0);
        zip.append(name);
        zip.append(payload);
        const uint32_t cd_off = static_cast<uint32_t>(zip.size());
        // Central directory header
        zip.append("PK\x01\x02", 4);
        push16(zip, 20); push16(zip, 20); push16(zip, 0); push16(zip, 0);
        push16(zip, 0); push16(zip, 0);
        push32(zip, crc);
        push32(zip, static_cast<uint32_t>(payload.size()));
        push32(zip, static_cast<uint32_t>(payload.size()));
        push16(zip, static_cast<uint16_t>(name.size()));
        push16(zip, 0); push16(zip, 0); push16(zip, 0); push16(zip, 0);
        push32(zip, 0); push32(zip, 0);
        zip.append(name);
        const uint32_t cd_sz = static_cast<uint32_t>(zip.size()) - cd_off;
        // EOCD
        zip.append("PK\x05\x06", 4);
        push16(zip, 0); push16(zip, 0); push16(zip, 1); push16(zip, 1);
        push32(zip, cd_sz); push32(zip, cd_off); push16(zip, 0);

        fs::path apk_in = tmp / "sample.apk";
        fs::path apk_out = tmp / "repacked.apk";
        write_file_bytes(apk_in, zip.data(), zip.size());
        Json unp = container_unpack(apk_in, tmp / "unpacked", "store");
        CHECK(unp.get("store_entries")->as_int() == 1 && unp.get("preflate_entries")->as_int() == 0);
        Json rep = container_repack(tmp / "unpacked", apk_out);
        CHECK(rep.get("bit_exact")->as_bool() == true);
        CHECK(sha256_hex_file(apk_in) == sha256_hex_file(apk_out));
        std::error_code ec;
        fs::remove_all(tmp, ec);
    }

    // 14. prune_incremental_cache (keep newest N + preserve parent mtime) & park guard/level
    {
        fs::path tmp = fs::temp_directory_path() / ("plyfs-prune-inc-" + random_hex(6));
        fs::path inc = tmp / "target" / "debug" / "incremental";
        fs::create_directories(inc / "mycrate-aaaa1111");
        fs::create_directories(inc / "mycrate-bbbb2222");
        fs::create_directories(inc / "mycrate-cccc3333");
        write_file_bytes(inc / "mycrate-aaaa1111" / "dep-graph.bin", "old1-payload-0000", 17);
        write_file_bytes(inc / "mycrate-bbbb2222" / "dep-graph.bin", "old2-payload-1111", 17);
        write_file_bytes(inc / "mycrate-cccc3333" / "dep-graph.bin", "new3-payload-2222", 17);

        auto now_ft = fs::file_time_type::clock::now();
        fs::last_write_time(inc / "mycrate-aaaa1111" / "dep-graph.bin", now_ft - std::chrono::hours(72));
        fs::last_write_time(inc / "mycrate-aaaa1111", now_ft - std::chrono::hours(72));
        fs::last_write_time(inc / "mycrate-bbbb2222" / "dep-graph.bin", now_ft - std::chrono::hours(48));
        fs::last_write_time(inc / "mycrate-bbbb2222", now_ft - std::chrono::hours(48));
        fs::last_write_time(inc / "mycrate-cccc3333" / "dep-graph.bin", now_ft - std::chrono::hours(24));
        fs::last_write_time(inc / "mycrate-cccc3333", now_ft - std::chrono::hours(24));
        auto saved_inc_ft = now_ft - std::chrono::hours(24);
        fs::last_write_time(inc, saved_inc_ft);
        fs::last_write_time(tmp / "target" / "debug", saved_inc_ft);
        fs::last_write_time(tmp / "target", saved_inc_ft);

        // Dry-run sees 2 stale dirs, keeps 1, removes 0
        PruneIncOptions popts;
        popts.target = tmp / "target";
        popts.keep = 1;
        popts.dry_run = true;
        Json dr = prune_incremental_cache(popts);
        CHECK(dr.get("stale_dirs")->as_int() == 2);
        CHECK(dr.get("kept_dirs")->as_int() == 1);
        CHECK(dr.get("removed_dirs")->as_int() == 0);

        // Apply removes 2 oldest, keeps newest, and preserves parent incremental/ mtime
        popts.dry_run = false;
        popts.apply = true;
        Json ap = prune_incremental_cache(popts);
        CHECK(ap.get("removed_dirs")->as_int() == 2);
        CHECK(!fs::exists(inc / "mycrate-aaaa1111"));
        CHECK(!fs::exists(inc / "mycrate-bbbb2222"));
        CHECK(fs::exists(inc / "mycrate-cccc3333"));

        auto guard_after = check_active_directory(tmp / "target", 3600.0);
        CHECK(guard_after.active == false);

        // Freshly written file triggers min_idle_sec guard in park_directory
        write_file_bytes(inc / "mycrate-cccc3333" / "fresh.bin", "fresh", 5);
        ParkOptions pk_opts;
        pk_opts.min_idle_sec = 3600.0;
        pk_opts.keep_source = true;
        pk_opts.zstd_level = 3;
        bool blocked = false;
        try {
            park_directory(tmp / "target", pk_opts, tmp / "store");
        } catch (const EnvError &e) {
            blocked = (e.exit_code() == 3);
        }
        CHECK(blocked == true);

        // Force bypasses guard and records compression_level=3 (when mksquashfs present)
        pk_opts.force = true;
        Json pk = park_directory(tmp / "target", pk_opts, tmp / "store");
        CHECK(pk.has("archive"));
        if (pk.get("format")->as_string() == "squashfs-zstd") {
            CHECK(pk.get("compression_level")->as_int() == 3);
        }
        Json wk = wake_archive(path_from_utf8(pk.get("archive")->as_string()), tmp / "restored", "");
        CHECK(wk.get("ok")->as_bool() == true);
        CHECK(read_file_bytes(tmp / "restored" / "debug" / "incremental" / "mycrate-cccc3333" / "fresh.bin") == "fresh");

        std::error_code ec;
        fs::remove_all(tmp, ec);
    }

    std::cout << "test_plyfs_env_native: ALL " << g_passed << " CHECKS PASSED\n";
    return 0;
}
