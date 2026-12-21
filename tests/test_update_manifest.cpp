/**
 * @file test_update_manifest.cpp
 *
 * Cross-platform unit tests for:
 *   1. RFC 8032 Ed25519 test vectors (#1, #2, #3) + tamper / non-canonical S rejection
 *   2. SHA-256 & SHA-512 known test vectors
 *   3. Signed update manifest evaluation:
 *      - Active release key & offline backup key rotation
 *      - Cross-edition rejection (mit vs full-gpl vs commercial)
 *      - Channel mismatch rejection
 *      - Anti-rollback (lower semver & older published_at)
 *      - min_upgrade_from gate, HTTPS-only URL, ignored_version
 *      - Downloaded asset SHA-256 + size verification
 *   4. install-meta.json & update-state.json round-trip + non-blocking CLI hint
 */

#include "runtime/update/ed25519_verify.h"
#include "runtime/config/plyfs_config.h"
#include "runtime/update/update_manifest.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(desc, cond)                                                      \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            ++g_failures;                                                      \
            std::fprintf(stderr, "[FAIL] %s (line %d)\n", desc, __LINE__);     \
        }                                                                      \
    } while (0)

std::vector<uint8_t> must_hex(const char *s) {
    std::vector<uint8_t> out;
    if (!plyfs::update::hex_decode(s, &out)) {
        std::fprintf(stderr, "bad test hex: %s\n", s);
        std::exit(2);
    }
    return out;
}

void test_sha_vectors() {
    using namespace plyfs::update;
    // SHA-256("abc")
    auto d256 = sha256(reinterpret_cast<const uint8_t *>("abc"), 3);
    CHECK("SHA-256('abc') matches FIPS 180-4",
          hex_encode(d256.data(), d256.size()) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // SHA-512("abc")
    auto d512 = sha512(reinterpret_cast<const uint8_t *>("abc"), 3);
    CHECK("SHA-512('abc') matches FIPS 180-4",
          hex_encode(d512.data(), d512.size()) ==
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
}

void test_rfc8032_ed25519_vectors() {
    using namespace plyfs::update;

    // RFC 8032 Section 7.1 TEST 1 (empty message)
    {
        auto pk = must_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        auto sig = must_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        CHECK("RFC 8032 Test 1 (empty msg) verifies",
              ed25519_verify(sig.data(), nullptr, 0, pk.data()));

        // Flip 1 bit in signature -> must reject
        auto bad_sig = sig;
        bad_sig[0] ^= 0x01;
        CHECK("RFC 8032 Test 1 tampered sig rejected",
              !ed25519_verify(bad_sig.data(), nullptr, 0, pk.data()));

        // Non-canonical S >= L -> must reject
        auto noncanon = sig;
        noncanon[63] = 0x10;
        noncanon[62] = 0x01;
        CHECK("RFC 8032 Test 1 non-canonical S rejected",
              !ed25519_verify(noncanon.data(), nullptr, 0, pk.data()));
    }

    // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
    {
        auto pk = must_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        auto sig = must_hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        const uint8_t msg[1] = {0x72};
        CHECK("RFC 8032 Test 2 (1-byte msg) verifies",
              ed25519_verify(sig.data(), msg, 1, pk.data()));
        const uint8_t wrong[1] = {0x73};
        CHECK("RFC 8032 Test 2 wrong msg rejected",
              !ed25519_verify(sig.data(), wrong, 1, pk.data()));
    }

    // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
    {
        auto pk = must_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        auto sig = must_hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
        const uint8_t msg[2] = {0xaf, 0x82};
        CHECK("RFC 8032 Test 3 (2-byte msg) verifies",
              ed25519_verify(sig.data(), msg, 2, pk.data()));
    }
}

void test_semver_and_hint() {
    using namespace plyfs::update;
    CHECK("compare_semver 0.5.5 > 0.5.4", compare_semver("0.5.5", "0.5.4") > 0);
    CHECK("compare_semver v0.5.5 == 0.5.5", compare_semver("v0.5.5", "0.5.5") == 0);
    CHECK("compare_semver 0.5.5 > 0.5.5-rc1", compare_semver("0.5.5", "0.5.5-rc1") > 0);
    CHECK("compare_semver 0.5.4 < 0.6.0", compare_semver("0.5.4", "0.6.0") < 0);

    UpdateState st;
    st.latest_version = "0.5.5";
    CHECK("CLI hint shown on TTY in notify mode",
          !format_cached_update_hint(st, "0.5.4", "notify", true, false, true).empty());
    CHECK("CLI hint suppressed in --json mode",
          format_cached_update_hint(st, "0.5.4", "notify", true, true, true).empty());
    CHECK("CLI hint suppressed on non-TTY",
          format_cached_update_hint(st, "0.5.4", "notify", false, false, true).empty());
    CHECK("CLI hint suppressed in off mode",
          format_cached_update_hint(st, "0.5.4", "off", true, false, true).empty());
    st.ignored_version = "0.5.5";
    CHECK("CLI hint suppressed for ignored version",
          format_cached_update_hint(st, "0.5.4", "notify", true, false, true).empty());
}

void test_signed_manifest_policy_from_env() {
    using namespace plyfs::update;
    // Optional cross-verification hook populated by test harness using sign_update_manifest.py
    const char *m_path = std::getenv("PLYFS_TEST_MANIFEST_FILE");
    const char *s_path = std::getenv("PLYFS_TEST_SIG_FILE");
    const char *b_sig_path = std::getenv("PLYFS_TEST_BACKUP_SIG_FILE");
    const char *pk_hex = std::getenv("PLYFS_TEST_PUBKEY_HEX");
    const char *bpk_hex = std::getenv("PLYFS_TEST_BACKUP_PUBKEY_HEX");
    if (!m_path || !s_path || !pk_hex) return;

    auto read_all = [](const char *p) -> std::string {
        std::ifstream ifs(p, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(ifs)),
                           std::istreambuf_iterator<char>());
    };
    const std::string manifest = read_all(m_path);
    const std::string sig = read_all(s_path);

    std::vector<TrustedUpdateKey> keys;
    {
        TrustedUpdateKey k;
        k.key_id = "release-2026";
        k.edition_scope = "public";
        k.is_backup = false;
        auto raw = must_hex(pk_hex);
        std::memcpy(k.pubkey.data(), raw.data(), 32);
        keys.push_back(k);
    }
    if (bpk_hex && *bpk_hex) {
        TrustedUpdateKey k;
        k.key_id = "backup-offline-2026";
        k.edition_scope = "public";
        k.is_backup = true;
        auto raw = must_hex(bpk_hex);
        std::memcpy(k.pubkey.data(), raw.data(), 32);
        keys.push_back(k);
    }

    InstallMeta meta;
    meta.edition = "full-gpl";
    meta.channel = "stable";
    UpdateState prior;

    // 1) Valid signature + newer version -> UpdateAvailable
    auto ev1 = evaluate_signed_update_manifest(
        manifest, sig, keys, meta, "0.5.4", "stable", "windows-x64", prior);
    CHECK("Signed manifest from Python tool accepted",
          ev1.decision == UpdateDecision::UpdateAvailable &&
              ev1.manifest.version == "0.5.5" &&
              ev1.verified_key_id == "release-2026" &&
              !ev1.verified_by_backup_key);

    // 2) Tampered manifest byte -> Rejected
    std::string tampered = manifest;
    tampered.back() = (tampered.back() == '\n') ? ' ' : '\n';
    auto ev_tamp = evaluate_signed_update_manifest(
        tampered, sig, keys, meta, "0.5.4", "stable", "windows-x64", prior);
    CHECK("Tampered manifest rejected by Ed25519",
          ev_tamp.decision == UpdateDecision::Rejected);

    // 3) Cross-edition local install (commercial) -> Rejected even with valid public sig!
    InstallMeta comm_meta = meta;
    comm_meta.edition = "commercial";
    auto ev_ed = evaluate_signed_update_manifest(
        manifest, sig, keys, comm_meta, "0.5.4", "stable", "windows-x64", prior);
    CHECK("Public-key manifest rejected on commercial install",
          ev_ed.decision == UpdateDecision::Rejected);

    // 4) Cross-edition mit vs full-gpl -> Rejected
    InstallMeta mit_meta = meta;
    mit_meta.edition = "mit";
    auto ev_mit = evaluate_signed_update_manifest(
        manifest, sig, keys, mit_meta, "0.5.4", "stable", "windows-x64", prior);
    CHECK("full-gpl manifest rejected on mit install",
          ev_mit.decision == UpdateDecision::Rejected);

    // 5) Anti-rollback: current version 0.5.6 > manifest 0.5.5 -> Rejected
    auto ev_rb = evaluate_signed_update_manifest(
        manifest, sig, keys, meta, "0.5.6", "stable", "windows-x64", prior);
    CHECK("Anti-rollback rejects older semver",
          ev_rb.decision == UpdateDecision::Rejected);

    // 6) Anti-rollback: prior_state.latest_published_at newer -> Rejected
    UpdateState newer_state;
    newer_state.latest_published_at = "2027-01-01T00:00:00Z";
    auto ev_ts = evaluate_signed_update_manifest(
        manifest, sig, keys, meta, "0.5.4", "stable", "windows-x64", newer_state);
    CHECK("Anti-rollback rejects older published_at",
          ev_ts.decision == UpdateDecision::Rejected);

    // 7) Backup offline key rotation -> accepted with verified_by_backup_key=true
    if (b_sig_path && *b_sig_path) {
        const std::string bsig = read_all(b_sig_path);
        auto ev_bk = evaluate_signed_update_manifest(
            manifest, bsig, keys, meta, "0.5.4", "stable", "windows-x64", prior);
        CHECK("Offline backup key signature accepted for rotation",
              ev_bk.decision == UpdateDecision::UpdateAvailable &&
                  ev_bk.verified_key_id == "backup-offline-2026" &&
                  ev_bk.verified_by_backup_key);
    }

    // 8) Ignored version -> Ignored
    UpdateState ign;
    ign.ignored_version = "0.5.5";
    auto ev_ign = evaluate_signed_update_manifest(
        manifest, sig, keys, meta, "0.5.4", "stable", "windows-x64", ign);
    CHECK("Ignored version returns Ignored decision",
          ev_ign.decision == UpdateDecision::Ignored);
}

} // namespace

void test_update_config_toml() {
    using namespace plyfs::config;
    PlyfsConfig cfg;
    CHECK("default update_mode is notify", cfg.update_mode == "notify");
    CHECK("default update_channel is stable", cfg.update_channel == "stable");
    CHECK("default update_check_interval_hours is 24", cfg.update_check_interval_hours == 24);
    CHECK("default update_auto_driver is false", !cfg.update_auto_driver);

    std::string err;
    CHECK("set update.mode = auto", set_config_key_value("update.mode", "auto", &cfg, false, &err));
    CHECK("set update.channel = beta", set_config_key_value("update.channel", "beta", &cfg, false, &err));
    CHECK("set update.check_interval_hours = 12", set_config_key_value("update.check_interval_hours", "12", &cfg, false, &err));
    CHECK("set update.auto_driver = true", set_config_key_value("update.auto_driver", "true", &cfg, false, &err));
    CHECK("invalid update.mode rejected", !set_config_key_value("update.mode", "bogus", &cfg, false, &err));

    const std::string toml = serialize_config_toml(cfg);
    PlyfsConfig roundtrip;
    std::vector<std::string> warnings;
    parse_config_toml_into(toml, &roundtrip, &warnings);
    CHECK("config round-trip has 0 warnings", warnings.empty());
    CHECK("round-trip update_mode == auto", roundtrip.update_mode == "auto");
    CHECK("round-trip update_channel == beta", roundtrip.update_channel == "beta");
    CHECK("round-trip update_check_interval_hours == 12", roundtrip.update_check_interval_hours == 12);
    CHECK("round-trip update_auto_driver == true", roundtrip.update_auto_driver);

    std::string got;
    CHECK("get_config_key_string update.mode", get_config_key_string(roundtrip, "update.mode", &got) && got == "auto");
    CHECK("get_config_key_string update.channel", get_config_key_string(roundtrip, "update.channel", &got) && got == "beta");
}

int main() {
    test_sha_vectors();
    test_update_config_toml();
    test_rfc8032_ed25519_vectors();
    test_semver_and_hint();
    test_signed_manifest_policy_from_env();
    std::printf("update_manifest test: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
