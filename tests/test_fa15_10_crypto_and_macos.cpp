/**
 * @file test_fa15_10_crypto_and_macos.cpp
 *
 * FA15.10 纯 MIT 加密块容器（LUKS2 / VeraCrypt / BitLocker）与 macOS UDIF DMG / APFS
 * 只读生态端到端回归测试：
 *   1. LUKS2：PBKDF2-SHA256 + AF-Split/Merge + AES-256-XTS 正确口令解锁读校验、错口令拒绝、头篡改拒绝、SecureKeyBuffer 擦除
 *   2. VeraCrypt v5：PBKDF2-HMAC-SHA512/SHA256 + CRC32 元数据校验 + AES-256-XTS 解锁与错口令/PIM 拒绝
 *   3. BitLocker (-FVE-FS-)：AES-CCM VMK/FVEK + AES-256-XTS 解锁、错恢复口令拒绝、CCM Tag 篡改拒绝
 *   4. macOS UDIF .dmg (RAW + ZLIB + ZERO_FILL) -> GPT -> APFS (NXSB Fletcher-64 + OMAP + APSB + FS B-Tree)
 *      通过 fastfs_inspect_source 检视 + PluginLoader/vfsbridge 加载 apfs-backend.dll 只读挂载验证（含多 extent + 稀疏空洞 + 写拒绝 + Fletcher-64 篡改拒绝）
 *   5. plugins.manifest Secret OptionSpec 声明与错误脱敏、encrypt 卷 inspect 提示
 */

#include "backends/apfs/apfs_fs.h"
#include "backends/common/block_image_port.h"
#include "backends/common/dmg_container.h"
#include "backends/common/encrypted_container.h"
#include "backends/common/partition_container.h"
#include "runtime/manifest/plugin_manifest.h"
#include "runtime/mount_plan/container_inspect.h"
#include "runtime/mount_plan/format_probe.h"
#include "runtime/plugin/plugin_loader.h"
#include "vfsbridge/vfsbridge.h"

#include <windows.h>
#include <bcrypt.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(msg, cond)                                                       \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            ++g_failures;                                                      \
            std::fprintf(stderr, "  [FAIL] %s\n", (msg));                      \
        }                                                                      \
    } while (0)

void wr16_le(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32_le(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wr64_le(uint8_t *p, uint64_t v) noexcept {
    wr32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    wr32_le(p + 4, static_cast<uint32_t>(v >> 32));
}

void wr16_be(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void wr64_be(uint8_t *p, uint64_t v) noexcept {
    wr32_be(p, static_cast<uint32_t>(v >> 32));
    wr32_be(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

uint32_t crc32_ieee(const uint8_t *data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

std::string base64_encode(const uint8_t *data, size_t len) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0;
        const uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0;
        const uint32_t tri = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kTbl[(tri >> 18) & 0x3Fu]);
        out.push_back(kTbl[(tri >> 12) & 0x3Fu]);
        out.push_back((i + 1 < len) ? kTbl[(tri >> 6) & 0x3Fu] : '=');
        out.push_back((i + 2 < len) ? kTbl[tri & 0x3Fu] : '=');
    }
    return out;
}

class MemoryBlockImagePort final : public unionfs_backends::BlockImagePort {
public:
    explicit MemoryBlockImagePort(std::vector<uint8_t> data) : data_(std::move(data)) {}
    bool is_open() const noexcept override { return true; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return data_.size(); }
    bool pread(void *buf, size_t sz, uint64_t off) override {
        if (sz == 0) return true;
        if (!buf || off > data_.size() || sz > data_.size() - off) return false;
        std::memcpy(buf, data_.data() + off, sz);
        return true;
    }
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    std::vector<uint8_t> data_;
};

std::wstring module_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".";
    std::wstring s(buf, n);
    const size_t pos = s.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : s.substr(0, pos);
}

bool write_all_file(const std::wstring &path, const std::vector<uint8_t> &bytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    size_t off = 0;
    bool ok = true;
    while (off < bytes.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(bytes.size() - off, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(h, bytes.data() + off, chunk, &written, nullptr) || written != chunk) {
            ok = false;
            break;
        }
        off += chunk;
    }
    CloseHandle(h);
    return ok;
}

std::wstring make_temp_dir(const wchar_t *prefix) {
    std::wstring root = module_dir() + L"\\test-work\\fa15_10_" + prefix +
                        L"_" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW((module_dir() + L"\\test-work").c_str(), nullptr);
    CreateDirectoryW(root.c_str(), nullptr);
    return root;
}

void cleanup_temp_file(const std::wstring &path) {
    DeleteFileW(path.c_str());
}

// =========================================================================
// Test 1: LUKS2
// =========================================================================
std::vector<uint8_t> build_luks2_image(const std::string &passphrase,
                                       const std::vector<uint8_t> &plaintext) {
    using namespace unionfs_backends;
    const uint32_t sector_size = 512u;
    const uint64_t hdr_size = 16384u;
    const uint64_t area_off = 32768u;
    const uint64_t area_sz = 16384u;
    const uint64_t payload_off = 65536u;
    const uint64_t payload_sz = ((plaintext.size() + sector_size - 1u) / sector_size) * sector_size;

    std::vector<uint8_t> img(static_cast<size_t>(payload_off + payload_sz), 0);

    // Master key (64B for AES-256-XTS)
    uint8_t mk[64]{};
    for (size_t i = 0; i < 64u; ++i) mk[i] = static_cast<uint8_t>(0x31u + i * 3u);

    // Encrypt payload
    std::vector<uint8_t> padded_plain(static_cast<size_t>(payload_sz), 0);
    std::memcpy(padded_plain.data(), plaintext.data(), plaintext.size());
    std::vector<uint8_t> enc_payload(static_cast<size_t>(payload_sz), 0);
    crypto::aes_xts_256_crypt(mk, true, 0, sector_size,
                              padded_plain.data(), enc_payload.data(), enc_payload.size());
    std::memcpy(img.data() + payload_off, enc_payload.data(), enc_payload.size());

    // Keyslot 0: 16 stripes AF-split + PBKDF2-SHA256
    const uint32_t stripes = 16u;
    std::vector<uint8_t> rnd((stripes - 1u) * 64u, 0x5Au);
    for (size_t i = 0; i < rnd.size(); ++i) rnd[i] ^= static_cast<uint8_t>(i * 17u);
    std::vector<uint8_t> split;
    crypto::af_split(mk, 64u, stripes, false, rnd.data(), &split);

    uint8_t kdf_salt[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    uint8_t slot_key[64]{};
    crypto::pbkdf2_hmac_sha256(reinterpret_cast<const uint8_t *>(passphrase.data()),
                               passphrase.size(), kdf_salt, sizeof(kdf_salt),
                               1000u, slot_key, sizeof(slot_key));
    std::vector<uint8_t> enc_split(split.size(), 0);
    crypto::aes_xts_256_crypt(slot_key, true, 0, sector_size,
                              split.data(), enc_split.data(), split.size());
    std::memcpy(img.data() + area_off, enc_split.data(), enc_split.size());

    // Digest
    uint8_t dg_salt[16] = {21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36};
    uint8_t dg_val[32]{};
    crypto::pbkdf2_hmac_sha256(mk, 64u, dg_salt, sizeof(dg_salt), 1000u, dg_val, sizeof(dg_val));

    // LUKS2 JSON header
    const std::string json =
        "{\"keyslots\":{\"0\":{\"type\":\"luks2\",\"key_size\":64,"
        "\"area\":{\"type\":\"raw\",\"offset\":\"" + std::to_string(area_off) +
        "\",\"size\":\"" + std::to_string(area_sz) +
        "\",\"encryption\":\"aes-xts-plain64\",\"key_size\":64},"
        "\"kdf\":{\"type\":\"pbkdf2\",\"hash\":\"sha256\",\"salt\":\"" +
        base64_encode(kdf_salt, sizeof(kdf_salt)) +
        "\",\"iterations\":1000},"
        "\"af\":{\"type\":\"luks1\",\"stripes\":16,\"hash\":\"sha256\"}}},"
        "\"segments\":{\"0\":{\"type\":\"crypt\",\"offset\":\"" +
        std::to_string(payload_off) + "\",\"size\":\"" + std::to_string(payload_sz) +
        "\",\"iv_tweak\":\"0\",\"encryption\":\"aes-xts-plain64\",\"sector_size\":512}},"
        "\"digests\":{\"0\":{\"type\":\"pbkdf2\",\"keyslots\":[\"0\"],\"segments\":[\"0\"],"
        "\"hash\":\"sha256\",\"iterations\":1000,\"salt\":\"" + base64_encode(dg_salt, sizeof(dg_salt)) +
        "\",\"digest\":\"" + base64_encode(dg_val, sizeof(dg_val)) + "\"}}}";

    // Binary header [0..4096)
    img[0] = 'L'; img[1] = 'U'; img[2] = 'K'; img[3] = 'S'; img[4] = 0xBA; img[5] = 0xBE;
    wr16_be(img.data() + 6u, 2u);
    wr64_be(img.data() + 8u, hdr_size);
    wr64_be(img.data() + 16u, 1u);
    std::memcpy(img.data() + 72u, "sha256", 6u);
    std::memcpy(img.data() + 168u, "11111111-2222-3333-4444-555555555555", 36u);
    std::memcpy(img.data() + 4096u, json.data(), json.size());

    uint8_t csum[32]{};
    crypto::sha256(img.data(), hdr_size, csum);
    std::memcpy(img.data() + 0x1C0u, csum, 32u);
    return img;
}

void test_luks2() {
    using namespace unionfs_backends;
    const std::string pass = "luks2-secret-pass-2026!";
    std::vector<uint8_t> plain(2048, 0);
    const std::string marker = "LUKS2_PLAINTEXT_VERIFIED_SECTOR_SPAN";
    std::memcpy(plain.data() + 500u, marker.data(), marker.size());
    plain[1535] = 0xA7u;

    auto img = build_luks2_image(pass, plain);

    // Inspect check on LUKS2 file
    {
        std::wstring tdir = make_temp_dir(L"luks");
        std::wstring fpath = tdir + L"\\vol.luks2";
        CHECK("luks2 write temp file", write_all_file(fpath, img));
        InspectOptions iopt;
        iopt.plugins_dir = module_dir() + L"\\plugins";
        InspectResult ires;
        std::string ierr;
        CHECK("luks2 inspect succeeds", fastfs_inspect_source(fpath, iopt, &ires, &ierr));
        CHECK("luks2 inspect volume_layer=encrypted", ires.volume_layer == "encrypted");
        CHECK("luks2 inspect format_id=luks2", ires.root_filesystem.format_id == "luks2");
        CHECK("luks2 inspect container=luks2",
              !ires.containers.empty() && ires.containers[0] == "luks2");
        FormatProbeOptions popt;
        popt.plugins_dir = iopt.plugins_dir;
        BackendPlan pplan;
        std::string perr;
        CHECK("luks2 format_probe reports encrypted container",
              !fastfs_resolve_backend_ex(fpath, popt, &pplan, &perr) &&
              pplan.block_container == "luks2" &&
              perr.find("LUKS2") != std::string::npos);
        cleanup_temp_file(fpath);
    }

    auto mem_ok = std::make_unique<MemoryBlockImagePort>(img);
    CHECK("luks2 is_luks2 positive", Luks2BlockImagePort::is_luks2(mem_ok.get()));

    SecureKeyBuffer sec_ok(pass);
    std::string err;
    Luks2BlockImagePort luks_ok(std::make_unique<MemoryBlockImagePort>(img), sec_ok, &err);
    CHECK("luks2 unlock valid passphrase", luks_ok.is_open());
    CHECK("luks2 readonly", luks_ok.is_readonly());
    CHECK("luks2 uuid parsed", luks_ok.uuid() == "11111111-2222-3333-4444-555555555555");

    std::vector<uint8_t> got(marker.size(), 0);
    CHECK("luks2 pread across sector boundary", luks_ok.pread(got.data(), got.size(), 500u));
    CHECK("luks2 decrypted content matches",
          std::memcmp(got.data(), marker.data(), marker.size()) == 0);
    uint8_t tail_byte = 0;
    CHECK("luks2 tail byte pread", luks_ok.pread(&tail_byte, 1u, 1535u) && tail_byte == 0xA7u);
    CHECK("luks2 pwrite refused", !luks_ok.pwrite("x", 1u, 0));

    SecureKeyBuffer sec_bad("wrong-passphrase");
    Luks2BlockImagePort luks_bad(std::make_unique<MemoryBlockImagePort>(img), sec_bad, &err);
    CHECK("luks2 wrong passphrase rejected", !luks_bad.is_open());

    auto bad_hdr = img;
    bad_hdr[4120] ^= 0x01u;
    auto mem_tamper = std::make_unique<MemoryBlockImagePort>(bad_hdr);
    CHECK("luks2 tampered header checksum rejected", !Luks2BlockImagePort::is_luks2(mem_tamper.get()));

    // SecureKeyBuffer explicit zeroing
    sec_ok.clear();
    CHECK("SecureKeyBuffer empty after clear", sec_ok.empty() && sec_ok.size() == 0);
}

// =========================================================================
// Test 2: VeraCrypt v5
// =========================================================================
std::vector<uint8_t> build_veracrypt_image(const std::string &passphrase,
                                           uint32_t iterations,
                                           const std::string &hash,
                                           const std::vector<uint8_t> &plaintext) {
    using namespace unionfs_backends;
    const uint32_t sector_size = 512u;
    const uint64_t enc_start = 16384u;
    const uint64_t enc_size = ((plaintext.size() + sector_size - 1u) / sector_size) * sector_size;
    std::vector<uint8_t> img(static_cast<size_t>(enc_start + enc_size), 0);

    uint8_t mk[64]{};
    for (size_t i = 0; i < 64u; ++i) mk[i] = static_cast<uint8_t>(0x88u + i);

    std::vector<uint8_t> padded(static_cast<size_t>(enc_size), 0);
    std::memcpy(padded.data(), plaintext.data(), plaintext.size());
    std::vector<uint8_t> cipher(static_cast<size_t>(enc_size), 0);
    crypto::aes_xts_256_crypt(mk, true, enc_start / sector_size, sector_size,
                              padded.data(), cipher.data(), cipher.size());
    std::memcpy(img.data() + enc_start, cipher.data(), cipher.size());

    uint8_t salt[64]{};
    for (size_t i = 0; i < 64u; ++i) salt[i] = static_cast<uint8_t>(0xA1u ^ i);
    std::memcpy(img.data(), salt, 64u);

    uint8_t hdr_key[64]{};
    if (hash == "sha256") {
        crypto::pbkdf2_hmac_sha256(reinterpret_cast<const uint8_t *>(passphrase.data()),
                                   passphrase.size(), salt, 64u, iterations, hdr_key, 64u);
    } else {
        crypto::pbkdf2_hmac_sha512(reinterpret_cast<const uint8_t *>(passphrase.data()),
                                   passphrase.size(), salt, 64u, iterations, hdr_key, 64u);
    }

    uint8_t dec[448]{};
    std::memcpy(dec, "VERA", 4u);
    wr16_be(dec + 4u, 5u);
    wr64_be(dec + 36u, enc_start);
    wr64_be(dec + 44u, enc_size);
    wr32_be(dec + 56u, sector_size);
    std::memcpy(dec + 192u, mk, 64u);
    wr32_be(dec + 8u, crc32_ieee(dec + 192u, 256u));
    wr32_be(dec + 188u, crc32_ieee(dec, 188u));

    crypto::aes_xts_256_crypt(hdr_key, true, 0, 512u, dec, img.data() + 64u, sizeof(dec));
    return img;
}

void test_veracrypt() {
    using namespace unionfs_backends;
    const std::string pass = "vc-secret-pim-2026";
    const std::string payload = "VERACRYPT_V5_PAYLOAD_OK";
    std::vector<uint8_t> plain(1024, 0);
    std::memcpy(plain.data() + 256u, payload.data(), payload.size());

    // Default PIM=1 -> iterations = 15000 + 1*1000 = 16000
    auto img = build_veracrypt_image(pass, 16000u, "sha256", plain);

    VeraCryptOptions opts;
    opts.pim = 1u;
    opts.hash = "sha256";
    std::string err;
    VeraCryptBlockImagePort vc_ok(std::make_unique<MemoryBlockImagePort>(img),
                                  SecureKeyBuffer(pass), opts, &err);
    CHECK("veracrypt unlock valid passphrase+PIM", vc_ok.is_open());
    std::vector<uint8_t> got(payload.size(), 0);
    CHECK("veracrypt pread ok", vc_ok.pread(got.data(), got.size(), 256u));
    CHECK("veracrypt decrypted matches",
          std::memcmp(got.data(), payload.data(), payload.size()) == 0);
    CHECK("veracrypt pwrite refused", !vc_ok.pwrite("x", 1u, 0));

    opts.pim = 2u;
    VeraCryptBlockImagePort vc_bad_pim(std::make_unique<MemoryBlockImagePort>(img),
                                       SecureKeyBuffer(pass), opts, &err);
    CHECK("veracrypt wrong PIM rejected", !vc_bad_pim.is_open());

    opts.pim = 1u;
    VeraCryptBlockImagePort vc_bad_pass(std::make_unique<MemoryBlockImagePort>(img),
                                        SecureKeyBuffer("nope"), opts, &err);
    CHECK("veracrypt wrong passphrase rejected", !vc_bad_pass.is_open());
}

// =========================================================================
// Test 3: BitLocker (-FVE-FS-)
// =========================================================================
std::vector<uint8_t> build_bitlocker_image(const std::string &recovery_pass,
                                           const std::vector<uint8_t> &plaintext) {
    using namespace unionfs_backends;
    const uint32_t sector_size = 512u;
    const uint64_t meta_off = 4096u;
    const uint64_t payload_off = 16384u;
    const uint64_t vol_size = ((plaintext.size() + sector_size - 1u) / sector_size) * sector_size;
    std::vector<uint8_t> img(static_cast<size_t>(payload_off + vol_size), 0);

    // Boot sector
    std::memcpy(img.data() + 3u, "-FVE-FS-", 8u);
    wr16_le(img.data() + 0x0Bu, static_cast<uint16_t>(sector_size));
    wr64_le(img.data() + 0xB0u, meta_off);

    // Keys
    uint8_t derived[32]{};
    crypto::sha256(reinterpret_cast<const uint8_t *>(recovery_pass.data()),
                   recovery_pass.size(), derived);

    uint8_t vmk[32]{};
    for (size_t i = 0; i < 32u; ++i) vmk[i] = static_cast<uint8_t>(0x44u + i);
    uint8_t fvek[64]{};
    for (size_t i = 0; i < 64u; ++i) fvek[i] = static_cast<uint8_t>(0x77u + i * 5u);

    uint8_t nonce1[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    uint8_t tag1[16]{};
    std::vector<uint8_t> enc_vmk;
    crypto::aes_ccm_encrypt(derived, 32u, nonce1, 12u, vmk, 32u, &enc_vmk, tag1);

    uint8_t nonce2[12] = {12,11,10,9,8,7,6,5,4,3,2,1};
    uint8_t tag2[16]{};
    std::vector<uint8_t> enc_fvek;
    crypto::aes_ccm_encrypt(vmk, 32u, nonce2, 12u, fvek, 64u, &enc_fvek, tag2);

    // Pack FVE metadata block
    // Header 64B + entry1 (8 + 60 = 68B) + entry2 (8 + 92 = 100B) = 232B
    const uint32_t meta_size = 232u;
    uint8_t *m = img.data() + meta_off;
    std::memcpy(m, "-FVE-FS-", 8u);
    wr32_le(m + 8u, meta_size);
    wr16_le(m + 12u, 2u);
    wr64_le(m + 24u, vol_size);
    wr64_le(m + 32u, payload_off);

    size_t pos = 64u;
    // VMK entry (type=0x0002)
    wr16_le(m + pos, 68u);
    wr16_le(m + pos + 2u, 0x0002u);
    wr16_le(m + pos + 4u, 1u);
    wr16_le(m + pos + 6u, 0x8004u);
    std::memcpy(m + pos + 8u, nonce1, 12u);
    std::memcpy(m + pos + 20u, tag1, 16u);
    std::memcpy(m + pos + 36u, enc_vmk.data(), 32u);
    pos += 68u;

    // FVEK entry (type=0x0003)
    wr16_le(m + pos, 100u);
    wr16_le(m + pos + 2u, 0x0003u);
    wr16_le(m + pos + 4u, 1u);
    wr16_le(m + pos + 6u, 0x8004u);
    std::memcpy(m + pos + 8u, nonce2, 12u);
    std::memcpy(m + pos + 20u, tag2, 16u);
    std::memcpy(m + pos + 36u, enc_fvek.data(), 64u);

    // Encrypt payload sectors
    std::vector<uint8_t> padded(static_cast<size_t>(vol_size), 0);
    std::memcpy(padded.data(), plaintext.data(), plaintext.size());
    crypto::aes_xts_256_crypt(fvek, true, 0, sector_size,
                              padded.data(), img.data() + payload_off, vol_size);
    return img;
}

void test_bitlocker() {
    using namespace unionfs_backends;
    const std::string rec = "111111-222222-333333-444444-555555-666666-777777-888888";
    const std::string marker = "BITLOCKER_AES_CCM_XTS_PAYLOAD";
    std::vector<uint8_t> plain(2048, 0);
    std::memcpy(plain.data() + 600u, marker.data(), marker.size());

    auto img = build_bitlocker_image(rec, plain);
    auto mem_chk = std::make_unique<MemoryBlockImagePort>(img);
    CHECK("bitlocker is_bitlocker positive", BitLockerBlockImagePort::is_bitlocker(mem_chk.get()));

    // Inspect BitLocker image
    {
        std::wstring tdir = make_temp_dir(L"bl");
        std::wstring fpath = tdir + L"\\vol.fve";
        CHECK("bitlocker write temp file", write_all_file(fpath, img));
        InspectOptions iopt;
        iopt.plugins_dir = module_dir() + L"\\plugins";
        InspectResult ires;
        std::string ierr;
        CHECK("bitlocker inspect succeeds", fastfs_inspect_source(fpath, iopt, &ires, &ierr));
        CHECK("bitlocker inspect volume_layer=encrypted", ires.volume_layer == "encrypted");
        CHECK("bitlocker inspect format_id=bitlocker", ires.root_filesystem.format_id == "bitlocker");
        FormatProbeOptions popt;
        popt.plugins_dir = iopt.plugins_dir;
        BackendPlan pplan;
        std::string perr;
        CHECK("bitlocker format_probe reports encrypted container",
              !fastfs_resolve_backend_ex(fpath, popt, &pplan, &perr) &&
              pplan.block_container == "bitlocker" &&
              perr.find("BitLocker") != std::string::npos);
        cleanup_temp_file(fpath);
    }

    std::string err;
    BitLockerBlockImagePort bl_ok(std::make_unique<MemoryBlockImagePort>(img),
                                  SecureKeyBuffer(rec), &err);
    CHECK("bitlocker unlock valid key", bl_ok.is_open());
    std::vector<uint8_t> got(marker.size(), 0);
    CHECK("bitlocker pread decrypted ok", bl_ok.pread(got.data(), got.size(), 600u));
    CHECK("bitlocker content matches", std::memcmp(got.data(), marker.data(), marker.size()) == 0);
    CHECK("bitlocker pwrite refused", !bl_ok.pwrite("x", 1u, 0));

    BitLockerBlockImagePort bl_bad(std::make_unique<MemoryBlockImagePort>(img),
                                   SecureKeyBuffer("wrong-recovery-key"), &err);
    CHECK("bitlocker wrong recovery key rejected", !bl_bad.is_open());

    // Tamper CCM tag inside VMK entry (meta_off + 64 + 20)
    auto tampered = img;
    tampered[4096u + 64u + 20u] ^= 0x80u;
    BitLockerBlockImagePort bl_tamper(std::make_unique<MemoryBlockImagePort>(tampered),
                                      SecureKeyBuffer(rec), &err);
    CHECK("bitlocker tampered CCM tag rejected", !bl_tamper.is_open());
}

// =========================================================================
// Test 4: APFS Container -> GPT -> Compressed UDIF .dmg
// =========================================================================
void stamp_apfs_checksum(uint8_t *blk, size_t len) {
    wr64_le(blk, 0);
    const uint64_t csum = apfs_backend::apfs_fletcher64(blk, len);
    wr64_le(blk, csum);
}

struct FsRec {
    std::vector<uint8_t> key;
    std::vector<uint8_t> val;
};

std::vector<uint8_t> build_apfs_container(std::vector<uint8_t> &multi_expected_out) {
    constexpr uint32_t kBlk = 4096u;
    constexpr uint64_t kNumBlks = 16u;
    std::vector<uint8_t> apfs(kBlk * kNumBlks, 0);
    auto blk_ptr = [&](uint64_t idx) -> uint8_t * { return apfs.data() + idx * kBlk; };

    // Blk 0: NXSB Container Superblock
    {
        uint8_t *b = blk_ptr(0);
        wr32_le(b + 32u, 0x4253584Eu); // "NXSB"
        wr32_le(b + 36u, kBlk);
        wr64_le(b + 40u, kNumBlks);
        wr64_le(b + 160u, 1u);   // container omap paddr = 1
        wr64_le(b + 168u, 100u); // vol_v_oid = 100
        stamp_apfs_checksum(b, kBlk);
    }

    // Blk 1: Container OMAP Header -> tree_paddr = 2
    {
        uint8_t *b = blk_ptr(1);
        wr64_le(b + 48u, 2u);
        stamp_apfs_checksum(b, kBlk);
    }

    // Blk 2: Container OMAP B-Tree root+leaf mapping oid=100 -> paddr=3
    {
        uint8_t *b = blk_ptr(2);
        wr16_le(b + 32u, 0x0007u); // root|leaf|fixed_kv
        wr16_le(b + 34u, 1u);      // nkeys
        wr16_le(b + 36u, 0u);      // toc_off
        wr16_le(b + 38u, 4u);      // toc_len
        wr16_le(b + 56u, 0u);      // k_off
        wr16_le(b + 58u, 16u);     // v_off from val_end (4056)
        wr64_le(b + 60u, 100u);    // oid
        wr64_le(b + 68u, 1u);      // xid
        const size_t val_end = kBlk - 40u;
        wr32_le(b + val_end - 16u, 0u);
        wr32_le(b + val_end - 12u, kBlk);
        wr64_le(b + val_end - 8u, 3u); // APSB paddr = 3
        stamp_apfs_checksum(b, kBlk);
    }

    // Blk 3: APSB Volume Superblock
    {
        uint8_t *b = blk_ptr(3);
        wr32_le(b + 32u, 0x42535041u); // "APSB"
        wr64_le(b + 48u, 4u);          // vol omap paddr = 4
        wr64_le(b + 56u, 200u);        // root_tree_oid = 200
        std::memcpy(b + 704u, "MacintoshHD", 12u);
        stamp_apfs_checksum(b, kBlk);
    }

    // Blk 4: Volume OMAP Header -> tree_paddr = 5
    {
        uint8_t *b = blk_ptr(4);
        wr64_le(b + 48u, 5u);
        stamp_apfs_checksum(b, kBlk);
    }

    // Blk 5: Volume OMAP B-Tree mapping oid=200 -> paddr=6
    {
        uint8_t *b = blk_ptr(5);
        wr16_le(b + 32u, 0x0007u);
        wr16_le(b + 34u, 1u);
        wr16_le(b + 36u, 0u);
        wr16_le(b + 38u, 4u);
        wr16_le(b + 56u, 0u);
        wr16_le(b + 58u, 16u);
        wr64_le(b + 60u, 200u);
        wr64_le(b + 68u, 1u);
        const size_t val_end = kBlk - 40u;
        wr64_le(b + val_end - 8u, 6u);
        stamp_apfs_checksum(b, kBlk);
    }

    // Data blocks:
    // Blk 7: /README.txt
    const std::string readme = "Hello from pure MIT APFS inside UDIF DMG!\n";
    std::memcpy(blk_ptr(7), readme.data(), readme.size());
    // Blk 8: /app/config.json
    const std::string cfg = "{\"fs\":\"apfs\",\"container\":\"dmg\"}\n";
    std::memcpy(blk_ptr(8), cfg.data(), cfg.size());
    // Blk 9 & Blk 10: /app/multi_extent.bin (extent0 @0 len 4096 blk 9, hole @4096..8192, extent1 @8192 len 4096 blk 10)
    multi_expected_out.assign(12288u, 0);
    for (size_t i = 0; i < 4096u; ++i) {
        blk_ptr(9)[i] = static_cast<uint8_t>(0x10u + (i % 200u));
        multi_expected_out[i] = blk_ptr(9)[i];
        blk_ptr(10)[i] = static_cast<uint8_t>(0x80u + (i % 90u));
        multi_expected_out[8192u + i] = blk_ptr(10)[i];
    }

    // Build FS records for Blk 6
    std::vector<FsRec> recs;
    auto make_inode = [&](uint64_t oid, uint16_t mode, uint32_t links, bool has_size, uint64_t size) {
        FsRec r;
        r.key.resize(8u);
        wr64_le(r.key.data(), (3ULL << 60) | oid);
        r.val.assign(has_size ? 108u : 92u, 0);
        wr64_le(r.val.data() + 16u, 1700000000000000000ULL);
        wr64_le(r.val.data() + 24u, 1700000000000000000ULL);
        wr64_le(r.val.data() + 32u, 1700000000000000000ULL);
        wr32_le(r.val.data() + 52u, links);
        wr16_le(r.val.data() + 80u, mode);
        if (has_size) {
            wr16_le(r.val.data() + 92u, 1u);
            wr16_le(r.val.data() + 94u, 12u);
            r.val[96u] = 8u; // DSTREAM size xfield
            wr16_le(r.val.data() + 98u, 8u);
            wr64_le(r.val.data() + 100u, size);
        }
        recs.push_back(std::move(r));
    };
    auto make_dir_rec = [&](uint64_t parent, const std::string &name, uint64_t child, uint16_t dt) {
        FsRec r;
        const size_t nlen = name.size() + 1u;
        r.key.assign(12u + nlen, 0);
        wr64_le(r.key.data(), (9ULL << 60) | parent);
        wr32_le(r.key.data() + 8u, static_cast<uint32_t>(nlen));
        std::memcpy(r.key.data() + 12u, name.c_str(), nlen);
        r.val.assign(18u, 0);
        wr64_le(r.val.data(), child);
        wr16_le(r.val.data() + 16u, dt);
        recs.push_back(std::move(r));
    };
    auto make_extent = [&](uint64_t oid, uint64_t log_off, uint64_t len, uint64_t phys_blk) {
        FsRec r;
        r.key.assign(16u, 0);
        wr64_le(r.key.data(), (8ULL << 60) | oid);
        wr64_le(r.key.data() + 8u, log_off);
        r.val.assign(16u, 0);
        wr64_le(r.val.data(), len);
        wr64_le(r.val.data() + 8u, phys_blk);
        recs.push_back(std::move(r));
    };
    auto make_symlink_xattr = [&](uint64_t oid, const std::string &target) {
        FsRec r;
        const std::string xname = "com.apple.fs.symlink";
        r.key.assign(10u + xname.size() + 1u, 0);
        wr64_le(r.key.data(), (4ULL << 60) | oid);
        wr16_le(r.key.data() + 8u, static_cast<uint16_t>(xname.size() + 1u));
        std::memcpy(r.key.data() + 10u, xname.c_str(), xname.size() + 1u);
        r.val.assign(4u + target.size() + 1u, 0);
        wr16_le(r.val.data(), 2u); // embedded symlink xattr
        wr16_le(r.val.data() + 2u, static_cast<uint16_t>(target.size() + 1u));
        std::memcpy(r.val.data() + 4u, target.c_str(), target.size() + 1u);
        recs.push_back(std::move(r));
    };

    make_inode(2u, 0040555u, 2u, false, 0);
    make_dir_rec(2u, "README.txt", 10u, 8u);
    make_dir_rec(2u, "app", 11u, 4u);
    make_dir_rec(2u, "link_readme", 14u, 10u);

    make_inode(10u, 0100444u, 1u, true, readme.size());
    make_extent(10u, 0, kBlk, 7u);

    make_inode(11u, 0040555u, 2u, false, 0);
    make_dir_rec(11u, "config.json", 12u, 8u);
    make_dir_rec(11u, "multi_extent.bin", 13u, 8u);

    make_inode(12u, 0100444u, 1u, true, cfg.size());
    make_extent(12u, 0, kBlk, 8u);

    make_inode(13u, 0100444u, 1u, true, 12288u);
    make_extent(13u, 0, 4096u, 9u);
    make_extent(13u, 4096u, 4096u, 0u); // sparse hole!
    make_extent(13u, 8192u, 4096u, 10u);

    make_inode(14u, 0120777u, 1u, false, 0);
    make_symlink_xattr(14u, "/README.txt");

    // Pack Blk 6
    {
        uint8_t *b = blk_ptr(6);
        const uint16_t nkeys = static_cast<uint16_t>(recs.size());
        const uint16_t toc_len = static_cast<uint16_t>(nkeys * 8u);
        wr16_le(b + 32u, 0x0003u); // root|leaf, variable K/V
        wr16_le(b + 34u, nkeys);
        wr16_le(b + 36u, 0u);
        wr16_le(b + 38u, toc_len);

        const size_t key_base = 56u + toc_len;
        const size_t val_end = kBlk - 40u;
        size_t k_cur = 0;
        size_t v_cur = 0;
        for (size_t i = 0; i < recs.size(); ++i) {
            const size_t t_off = 56u + i * 8u;
            v_cur += recs[i].val.size();
            wr16_le(b + t_off, static_cast<uint16_t>(k_cur));
            wr16_le(b + t_off + 2u, static_cast<uint16_t>(recs[i].key.size()));
            wr16_le(b + t_off + 4u, static_cast<uint16_t>(v_cur));
            wr16_le(b + t_off + 6u, static_cast<uint16_t>(recs[i].val.size()));
            std::memcpy(b + key_base + k_cur, recs[i].key.data(), recs[i].key.size());
            std::memcpy(b + val_end - v_cur, recs[i].val.data(), recs[i].val.size());
            k_cur += recs[i].key.size();
        }
        stamp_apfs_checksum(b, kBlk);
    }
    return apfs;
}

std::vector<uint8_t> wrap_gpt_disk(const std::vector<uint8_t> &part1_bytes,
                                   uint32_t total_sectors) {
    std::vector<uint8_t> disk(static_cast<size_t>(total_sectors) * 512u, 0);
    // Protective MBR at LBA 0
    disk[446u + 4u] = 0xEEu;
    wr32_le(disk.data() + 446u + 8u, 1u);
    wr32_le(disk.data() + 446u + 12u, total_sectors - 1u);
    disk[510u] = 0x55u;
    disk[511u] = 0xAAu;

    const uint64_t p_first_lba = 34u;
    const uint64_t p_sectors = (part1_bytes.size() + 511u) / 512u;
    const uint64_t p_last_lba = p_first_lba + p_sectors - 1u;
    std::memcpy(disk.data() + p_first_lba * 512u, part1_bytes.data(), part1_bytes.size());

    // Partition entries array at LBA 2 (128 * 128 = 16384 bytes)
    uint8_t *pe = disk.data() + 2u * 512u;
    // APFS GPT Type GUID 7C3457EF-0000-11AA-AA11-00306543ECAC (mixed endian)
    static constexpr uint8_t kApfsGuid[16] = {
        0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11,
        0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC
    };
    std::memcpy(pe, kApfsGuid, 16u);
    for (int i = 0; i < 16; ++i) pe[16u + i] = static_cast<uint8_t>(0x21 + i);
    wr64_le(pe + 32u, p_first_lba);
    wr64_le(pe + 40u, p_last_lba);
    const char *pname = "APFS_Root";
    for (size_t i = 0; pname[i]; ++i) wr16_le(pe + 56u + i * 2u, static_cast<uint8_t>(pname[i]));

    const uint32_t part_crc = crc32_ieee(pe, 128u * 128u);

    // GPT Header at LBA 1
    uint8_t *hdr = disk.data() + 512u;
    std::memcpy(hdr, "EFI PART", 8u);
    wr32_le(hdr + 8u, 0x00010000u);
    wr32_le(hdr + 12u, 92u);
    wr64_le(hdr + 24u, 1u);
    wr64_le(hdr + 32u, total_sectors - 1u);
    wr64_le(hdr + 40u, 34u);
    wr64_le(hdr + 48u, total_sectors - 2u);
    wr64_le(hdr + 72u, 2u);
    wr32_le(hdr + 80u, 128u);
    wr32_le(hdr + 84u, 128u);
    wr32_le(hdr + 88u, part_crc);
    wr32_le(hdr + 16u, crc32_ieee(hdr, 92u));
    return disk;
}

std::vector<uint8_t> build_udif_dmg(const std::vector<uint8_t> &raw_disk) {
    const uint64_t total_sectors = raw_disk.size() / 512u;
    // Chunk 0: sectors [0..100) RAW
    // Chunk 1: sectors [100..220) ZLIB
    // Chunk 2: sectors [220..total_sectors) mixed: remaining APFS + ZERO_FILL
    const uint64_t c0_secs = 100u;
    const uint64_t c1_secs = 120u;
    const uint64_t c2_secs = total_sectors - c0_secs - c1_secs;

    std::vector<uint8_t> dmg;
    const uint64_t c0_off = 0;
    const uint64_t c0_len = c0_secs * 512u;
    dmg.insert(dmg.end(), raw_disk.begin(), raw_disk.begin() + c0_len);

    // ZLIB chunk
    uLongf zbound = compressBound(static_cast<uLong>(c1_secs * 512u));
    std::vector<uint8_t> zbuf(zbound);
    compress2(zbuf.data(), &zbound, raw_disk.data() + c0_len,
              static_cast<uLong>(c1_secs * 512u), Z_BEST_COMPRESSION);
    const uint64_t c1_off = dmg.size();
    const uint64_t c1_len = zbound;
    dmg.insert(dmg.end(), zbuf.begin(), zbuf.begin() + zbound);

    // Trailing partition: first 40 sectors RAW (finishing APFS container), remaining ZERO_FILL
    const uint64_t tail_raw_secs = std::min<uint64_t>(40u, c2_secs);
    const uint64_t c2_off = dmg.size();
    const uint64_t c2_len = tail_raw_secs * 512u;
    dmg.insert(dmg.end(),
               raw_disk.begin() + (c0_secs + c1_secs) * 512u,
               raw_disk.begin() + (c0_secs + c1_secs + tail_raw_secs) * 512u);

    // mish block: header 204B + 4 runs (RAW, ZLIB, RAW, ZERO_FILL, TERMINATOR = 5 * 40B)
    const uint32_t run_count = (c2_secs > tail_raw_secs) ? 5u : 4u;
    std::vector<uint8_t> mish(204u + run_count * 40u, 0);
    std::memcpy(mish.data(), "mish", 4u);
    wr32_be(mish.data() + 4u, 1u);
    wr64_be(mish.data() + 8u, 0u); // first_sec
    wr64_be(mish.data() + 16u, total_sectors);
    wr64_be(mish.data() + 24u, 0u); // data_off
    wr32_be(mish.data() + 200u, run_count);

    auto write_run = [&](uint32_t idx, uint32_t type, uint64_t ss, uint64_t sl,
                         uint64_t co, uint64_t cl) {
        uint8_t *rp = mish.data() + 204u + idx * 40u;
        wr32_be(rp, type);
        wr64_be(rp + 8u, ss);
        wr64_be(rp + 16u, sl);
        wr64_be(rp + 24u, co);
        wr64_be(rp + 32u, cl);
    };
    uint32_t ri = 0;
    write_run(ri++, 0x00000001u, 0u, c0_secs, c0_off, c0_len);
    write_run(ri++, 0x80000005u, c0_secs, c1_secs, c1_off, c1_len);
    write_run(ri++, 0x00000001u, c0_secs + c1_secs, tail_raw_secs, c2_off, c2_len);
    if (c2_secs > tail_raw_secs) {
        write_run(ri++, 0x00000000u, c0_secs + c1_secs + tail_raw_secs,
                  c2_secs - tail_raw_secs, 0u, 0u);
    }
    write_run(ri++, 0xFFFFFFFFu, total_sectors, 0u, 0u, 0u);

    const std::string plist =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict><key>resource-fork</key><dict><key>blkx</key><array>\n"
        "<dict><key>Name</key><string>disk image (Apple_APFS : 1)</string>"
        "<key>Data</key><data>" + base64_encode(mish.data(), mish.size()) + "</data></dict>\n"
        "</array></dict></dict></plist>\n";

    const uint64_t xml_off = dmg.size();
    dmg.insert(dmg.end(), plist.begin(), plist.end());

    // 512B koly trailer
    std::vector<uint8_t> koly(512u, 0);
    std::memcpy(koly.data(), "koly", 4u);
    wr32_be(koly.data() + 4u, 4u);
    wr32_be(koly.data() + 8u, 512u);
    wr64_be(koly.data() + 24u, 0u); // data_fork_offset
    wr64_be(koly.data() + 216u, xml_off);
    wr64_be(koly.data() + 224u, plist.size());
    wr64_be(koly.data() + 492u, total_sectors);
    dmg.insert(dmg.end(), koly.begin(), koly.end());
    return dmg;
}

void test_dmg_and_apfs() {
    using namespace unionfs_backends;
    std::vector<uint8_t> multi_expected;
    const auto apfs_img = build_apfs_container(multi_expected);
    const auto gpt_disk = wrap_gpt_disk(apfs_img, 300u);
    const auto dmg_bytes = build_udif_dmg(gpt_disk);

    // 1. Direct ApfsFs sanity + Fletcher-64 tamper check
    {
        auto mem_apfs = std::make_unique<MemoryBlockImagePort>(apfs_img);
        CHECK("ApfsFs::probe_port valid NXSB", apfs_backend::ApfsFs::probe_port(*mem_apfs));
        apfs_backend::ApfsFs fs(std::move(mem_apfs));
        CHECK("ApfsFs direct loaded", fs.is_loaded());
        CHECK("ApfsFs volume name=MacintoshHD", fs.volume_name() == "MacintoshHD");
        std::string sym_target;
        CHECK("ApfsFs readlink /link_readme",
              fs.readlink("/link_readme", &sym_target) == 0 && sym_target == "/README.txt");

        auto bad_apfs = apfs_img;
        bad_apfs[100] ^= 0x10u; // break Fletcher-64
        auto bad_port = std::make_unique<MemoryBlockImagePort>(bad_apfs);
        CHECK("ApfsFs::probe_port rejects broken Fletcher-64",
              !apfs_backend::ApfsFs::probe_port(*bad_port));
    }

    // 2. Write disk.dmg, inspect + format_probe + mount via apfs-backend.dll plugin
    const std::wstring tdir = make_temp_dir(L"dmg");
    const std::wstring dmg_path = tdir + L"\\macos_app.dmg";
    CHECK("write compressed .dmg temp file", write_all_file(dmg_path, dmg_bytes));

    const std::wstring plugins_dir = module_dir() + L"\\plugins";
    InspectOptions iopt;
    iopt.plugins_dir = plugins_dir;
    InspectResult ires;
    std::string err;
    CHECK("fastfs_inspect_source on .dmg succeeds",
          fastfs_inspect_source(dmg_path, iopt, &ires, &err));
    CHECK("inspect containers=[dmg]",
          ires.containers.size() == 1u && ires.containers[0] == "dmg");
    CHECK("inspect volume_layer=gpt", ires.volume_layer == "gpt");
    CHECK("inspect partition 1 filesystem=apfs",
          !ires.partitions.empty() &&
          ires.partitions[0].filesystem.backend_name == "apfs" &&
          ires.partitions[0].filesystem.format_id == "apfs");

    // Probe .dmg#part=1 directly
    FormatProbeOptions popt;
    popt.plugins_dir = plugins_dir;
    BackendPlan pres;
    CHECK("fastfs_resolve_backend_ex .dmg#part=1 detects apfs",
          fastfs_resolve_backend_ex(dmg_path + L"#part=1", popt, &pres, &err));
    CHECK("format_probe hit backend=apfs", pres.backend_name == "apfs");
    CHECK("format_probe hit plugin=apfs-backend.dll", pres.plugin_dll == L"apfs-backend.dll");

    // Load apfs-backend.dll via PluginLoader and mount disk.dmg#part=1
    {
        fastfs::runtime::PluginLoader loader(plugins_dir);
        fastfs::runtime::PluginLoadResult lres{};
        CHECK("PluginLoader load apfs-backend.dll",
              loader.load_fixed(L"apfs-backend.dll", false, &lres, &err));

        auto backend = vfsbridge_create_backend_by_name("apfs", dmg_path + L"#part=1");
        CHECK("create apfs backend from .dmg#part=1", backend != nullptr);
        if (backend) {
            CHECK("apfs backend readonly", backend->is_readonly());
            std::vector<DirEntry> root_entries;
            CHECK("apfs readdir root ok", backend->readdir(L"", &root_entries) == 0);
            bool saw_readme = false, saw_app = false, saw_link = false;
            for (const auto &de : root_entries) {
                if (de.name == L"README.txt") saw_readme = true;
                if (de.name == L"app") saw_app = true;
                if (de.name == L"link_readme") saw_link = true;
            }
            CHECK("apfs root contains README.txt/app/link_readme",
                  saw_readme && saw_app && saw_link);

            FileStat st{};
            CHECK("apfs stat /app/multi_extent.bin",
                  backend->stat(L"app\\multi_extent.bin", &st) == 0 && st.file_size == 12288u);

            FileHandle fh = nullptr;
            CHECK("apfs open README.txt readonly ok",
                  backend->open(L"README.txt", &fh, false) == 0 && fh != nullptr);
            if (fh) {
                char buf[128]{};
                size_t got_bytes = 0;
                CHECK("apfs read README.txt",
                      backend->read(fh, buf, sizeof(buf), 0, &got_bytes) == 0 &&
                      std::string(buf, got_bytes) == "Hello from pure MIT APFS inside UDIF DMG!\n");
                backend->close(fh);
            }

            FileHandle mfh = nullptr;
            CHECK("apfs open multi_extent.bin ok",
                  backend->open(L"app\\multi_extent.bin", &mfh, false) == 0 && mfh != nullptr);
            if (mfh) {
                std::vector<uint8_t> got_multi(12288u, 0xFFu);
                size_t got_bytes = 0;
                CHECK("apfs read multi_extent + sparse hole ok",
                      backend->read(mfh, got_multi.data(), got_multi.size(), 0, &got_bytes) == 0 &&
                      got_bytes == 12288u && got_multi == multi_expected);
                backend->close(mfh);
            }

            FileHandle wfh = nullptr;
            CHECK("apfs open writeable returns EROFS",
                  backend->open(L"README.txt", &wfh, true) == EROFS);
            CHECK("apfs create returns EROFS",
                  backend->create(L"new.txt", FILE_ATTRIBUTE_NORMAL, &wfh) == EROFS);
            CHECK("apfs mkdir returns EROFS", backend->mkdir(L"newdir") == EROFS);
            CHECK("apfs unlink returns EROFS", backend->unlink(L"README.txt") == EROFS);
            CHECK("apfs rename returns EROFS",
                  backend->rename(L"README.txt", L"README2.txt") == EROFS);
        }
    }

    cleanup_temp_file(dmg_path);
}

// =========================================================================
// Test 5: plugins.manifest Secret OptionSpec & Redaction
// =========================================================================
void test_manifest_secret_schema() {
    fastfs::manifest::PluginManifest manifest;
    std::string err;
    CHECK("load plugins.manifest",
          fastfs::manifest::load_plugin_manifest(module_dir() + L"\\plugins", &manifest, &err));

    fastfs::manifest::ManifestBackendEntry apfs_entry;
    CHECK("manifest find_backend(apfs)",
          fastfs::manifest::find_backend(manifest, "apfs", &apfs_entry, false));
    CHECK("manifest apfs license == mit", apfs_entry.license == "mit");
    CHECK("manifest passphrase is sensitive",
          fastfs::manifest::option_is_sensitive(apfs_entry, "passphrase"));
    CHECK("manifest recovery_key is sensitive",
          fastfs::manifest::option_is_sensitive(apfs_entry, "recovery_key"));

    const std::string secret_val = "TOP-SECRET-PASSPHRASE-9981";
    CHECK("manifest validate passphrase passes",
          fastfs::manifest::validate_backend_options(
              apfs_entry, {{"part", "1"}, {"passphrase", secret_val}}, &err));

    std::string bad_err;
    CHECK("manifest reject unknown option cleanly",
          !fastfs::manifest::validate_backend_options(
              apfs_entry, {{"passphrase", secret_val}, {"unknown_opt", "foo"}}, &bad_err));
    CHECK("manifest error redacts secret value",
          bad_err.find(secret_val) == std::string::npos);
}

} // namespace

int main() {
    std::printf("[FA15.10] Running crypto containers + UDIF DMG + APFS tests...\n");
    test_luks2();
    test_veracrypt();
    test_bitlocker();
    test_dmg_and_apfs();
    test_manifest_secret_schema();
    std::printf("[FA15.10] checks=%d, failures=%d\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
