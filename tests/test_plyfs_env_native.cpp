#include "env_common.h"
#include "env_container.h"
#include "env_dedup.h"
#include "env_devdrive.h"
#include "env_idx02.h"
#include "env_npm_proxy.h"
#include "env_park.h"
#include "env_profiles.h"
#include "env_store.h"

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

    std::cout << "test_plyfs_env_native: ALL " << g_passed << " CHECKS PASSED\n";
    return 0;
}
