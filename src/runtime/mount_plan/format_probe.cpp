/**
 * @file format_probe.cpp
 *
 * 统一四级格式探测与声明式 manifest 路由实现（FA15.13）。
 * 只读取有界头部与清单 Schema，不加载后端 DLL。
 */

#include "format_probe.h"
#include "container_probe_stage2.h"
#include "../manifest/plugin_manifest.h"
#include "backends/sftp/sftp_uri.h"
#include "backends/common/android_container.h"
#include "backends/common/block_image_port.h"
#include "backends/common/http_range_port.h"
#include "backends/common/partition_container.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <cwchar>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

static_assert(fastfs::manifest::MANIFEST_CAP_READONLY == BACKEND_CAP_READONLY,
              "MANIFEST_CAP_READONLY drifted from BACKEND_CAP_READONLY");
static_assert(fastfs::manifest::MANIFEST_CAP_WRITABLE == BACKEND_CAP_WRITABLE,
              "MANIFEST_CAP_WRITABLE drifted from BACKEND_CAP_WRITABLE");
static_assert(fastfs::manifest::MANIFEST_CAP_BLOCK_CONTAINER == BACKEND_CAP_BLOCK_CONTAINER,
              "MANIFEST_CAP_BLOCK_CONTAINER drifted from BACKEND_CAP_BLOCK_CONTAINER");
static_assert(fastfs::manifest::MANIFEST_CAP_REMOTE_HTTP == BACKEND_CAP_REMOTE_HTTP,
              "MANIFEST_CAP_REMOTE_HTTP drifted from BACKEND_CAP_REMOTE_HTTP");
static_assert(fastfs::manifest::MANIFEST_CAP_SHELL_VISIBLE == BACKEND_CAP_SHELL_VISIBLE,
              "MANIFEST_CAP_SHELL_VISIBLE drifted from BACKEND_CAP_SHELL_VISIBLE");
static_assert(fastfs::manifest::MANIFEST_CAP_REMOTE_SFTP == BACKEND_CAP_REMOTE_SFTP,
              "MANIFEST_CAP_REMOTE_SFTP drifted from BACKEND_CAP_REMOTE_SFTP");

using unionfs_backends::AndroidSuperBlockImagePort;
using unionfs_backends::BlockImagePort;
using unionfs_backends::FileBlockImagePort;
using unionfs_backends::HttpRangeBlockImagePort;
using unionfs_backends::PartitionInfo;
using unionfs_backends::PartitionSliceBlockImagePort;
using unionfs_backends::SparseBlockImagePort;
using unionfs_backends::SuperPartitionInfo;

void set_error(std::string *error_out, const std::string &message)
{
    if (error_out) {
        *error_out = message.empty() ? std::string("format probe failed") : message;
    }
}

std::string to_lower_ascii(std::string text)
{
    for (char &ch : text) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return text;
}

bool wide_to_ascii_strict(const std::wstring &ws, std::string *out)
{
    out->clear();
    out->reserve(ws.size());
    for (wchar_t wc : ws) {
        if (wc == 0 || wc > 0x7Fu) return false;
        out->push_back(static_cast<char>(wc));
    }
    return true;
}

bool wide_to_utf8_str(const std::wstring &ws, std::string *out)
{
    out->clear();
    if (ws.empty()) return true;
    int len = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (len <= 0) return false;
    out->assign(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                        &(*out)[0], len, nullptr, nullptr);
    return true;
}

std::wstring utf8_to_wide_str(const std::string &s)
{
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return std::wstring(s.begin(), s.end());
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], len);
    return out;
}

using fastfs::mount_plan::BorrowedPort;
using fastfs::mount_plan::EncryptedContainerKind;
using fastfs::mount_plan::detect_encrypted_container_kind;
using fastfs::mount_plan::is_http_spec;
using fastfs::mount_plan::unwrap_stage2_block_containers;

uint16_t rd16_le(const uint8_t *p) noexcept
{
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd32_le(const uint8_t *p) noexcept
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint32_t rd32_be(const uint8_t *p) noexcept
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

bool verify_udf_tag(const uint8_t *buf, size_t len, uint16_t expected_tag) noexcept
{
    if (len < 16u) return false;
    uint32_t sum = 0;
    for (size_t i = 0; i < 16u; ++i) {
        if (i == 4u) continue;
        sum += buf[i];
    }
    if (static_cast<uint8_t>(sum & 0xFFu) != buf[4]) return false;
    return rd16_le(buf) == expected_tag;
}

bool probe_udf_port(BlockImagePort &port)
{
    if (!port.is_open() || port.size() < 260ULL * 512ULL) return false;
    // ECMA-167 VRS at byte offset 32768 (16 * 2048): BEA01 / NSR02 / NSR03
    if (port.size() >= 32u * 2048u) {
        uint8_t sec[2048]{};
        bool saw_bea = false;
        for (uint32_t i = 16u; i < 32u; ++i) {
            if (!port.pread(sec, sizeof(sec), static_cast<uint64_t>(i) * 2048ULL)) break;
            if (std::memcmp(sec + 1, "BEA01", 5) == 0) {
                saw_bea = true;
            } else if (saw_bea && (std::memcmp(sec + 1, "NSR02", 5) == 0 ||
                                   std::memcmp(sec + 1, "NSR03", 5) == 0)) {
                return true;
            } else if (std::memcmp(sec + 1, "TEA01", 5) == 0) {
                break;
            }
        }
    }
    // AVDP Tag == 2 fallback at LBA 256 or near end of medium (sector 2048/512/4096)
    std::array<uint8_t, 512> avdp{};
    for (uint32_t ss : {2048u, 512u, 4096u}) {
        const uint64_t off256 = 256ULL * ss;
        if (off256 + 16u <= port.size() && port.pread(avdp.data(), 16u, off256) &&
            verify_udf_tag(avdp.data(), 16u, 2u)) {
            return true;
        }
        const uint64_t total_sec = port.size() / ss;
        if (total_sec > 257ULL) {
            for (uint64_t lba : {total_sec - 257ULL, total_sec - 1ULL}) {
                const uint64_t off = lba * ss;
                if (off + 16u <= port.size() && port.pread(avdp.data(), 16u, off) &&
                    verify_udf_tag(avdp.data(), 16u, 2u)) {
                    return true;
                }
            }
        }
    }
    return false;
}

bool probe_f2fs_port(BlockImagePort &port)
{
    uint8_t sb[64]{};
    for (uint64_t off : {1024ULL, 5120ULL}) {
        if (off + sizeof(sb) > port.size()) continue;
        if (port.pread(sb, sizeof(sb), off) && rd32_le(sb) == 0xF2F52010u) {
            const uint32_t log_sec = rd32_le(sb + 12);
            const uint32_t log_blk = rd32_le(sb + 20);
            if (log_sec == 9u && log_blk == 12u) return true;
        }
    }
    return false;
}

bool probe_asar_port(BlockImagePort &port)
{
    if (port.size() < 24ULL) return false;
    uint8_t hdr[16]{};
    if (!port.pread(hdr, sizeof(hdr), 0)) return false;
    const uint32_t size_payload = rd32_le(hdr + 0);
    const uint32_t header_size = rd32_le(hdr + 4);
    const uint32_t str_pad_size = rd32_le(hdr + 8);
    const uint32_t str_size = rd32_le(hdr + 12);
    if (size_payload != 4u || header_size < 8u || header_size > (64u << 20) ||
        str_pad_size != header_size - 4u || str_size == 0 || str_size > str_pad_size ||
        16ULL + str_size > port.size()) {
        return false;
    }
    const size_t preview_len = static_cast<size_t>(std::min<uint32_t>(str_size, 256u));
    std::string preview(preview_len, '\0');
    if (!port.pread(preview.data(), preview.size(), 16ULL)) return false;
    size_t i = 0;
    while (i < preview.size() &&
           (preview[i] == ' ' || preview[i] == '\t' || preview[i] == '\r' || preview[i] == '\n')) {
        ++i;
    }
    return i < preview.size() && preview[i] == '{' &&
           preview.find("\"files\"") != std::string::npos;
}

using FsMagicHit = FastfsFsMagicMatch;

bool probe_strong_fs_magic(BlockImagePort &port,
                           const fastfs::manifest::PluginManifest &manifest,
                           FsMagicHit *hit,
                           bool want_writable = false,
                           bool is_http = false)
{
    if (!port.is_open() || hit == nullptr) return false;
    std::array<uint8_t, 4096> head{};
    const size_t head_read = static_cast<size_t>(std::min<uint64_t>(head.size(), port.size()));
    if (head_read > 0 && !port.pread(head.data(), head_read, 0)) {
        return false;
    }
    auto has_bytes = [&](size_t off, const void *sig, size_t n) -> bool {
        return off <= head_read && head_read - off >= n &&
               std::memcmp(head.data() + off, sig, n) == 0;
    };

    // 1. DwarFS
    if (has_bytes(0, "DWARFS", 6)) {
        *hit = {"dwarfs", "dwarfs", BackendType::Dwarfs, L"dwarfs-backend.dll"};
        return true;
    }
    // 2. SquashFS (LE/BE)
    static constexpr uint8_t sq_le[] = {0x68, 0x73, 0x71, 0x73};
    static constexpr uint8_t sq_be[] = {0x73, 0x71, 0x73, 0x68};
    if (has_bytes(0, sq_le, sizeof(sq_le)) || has_bytes(0, sq_be, sizeof(sq_be))) {
        *hit = {"squashfs", "squashfs", BackendType::SquashFS, L"squashfs-backend.dll"};
        return true;
    }
    // 3. WIM / ESD / SWM
    if (head_read >= 208 && has_bytes(0, "MSWIM\0\0\0", 8) && rd32_le(head.data() + 8) >= 208u) {
        *hit = {"wim", "wim", BackendType::Ntfs, L"wim-backend.dll"};
        return true;
    }
    // 4. UDF strictly before ISO 9660 (handles UDF+ISO hybrid discs properly)
    if (probe_udf_port(port)) {
        *hit = {"udf", "udf", BackendType::Ntfs, L"udf-backend.dll"};
        return true;
    }
    // 5. ISO 9660
    if (port.size() >= 17ULL * 2048ULL) {
        uint8_t iso_sig[6]{};
        if (port.pread(iso_sig, sizeof(iso_sig), 16ULL * 2048ULL) &&
            std::memcmp(iso_sig + 1, "CD001", 5) == 0) {
            *hit = {"iso", "iso", BackendType::Ntfs, L"iso-backend.dll"};
            return true;
        }
    }
    // 6. EROFS (offset 1024 == 0xE0F5E1E2)
    if (head_read >= 1028 && rd32_le(head.data() + 1024) == 0xE0F5E1E2u) {
        *hit = {"erofs", "erofs", BackendType::Ntfs, L"erofs-backend.dll"};
        return true;
    }
    // 7. F2FS
    if (probe_f2fs_port(port)) {
        *hit = {"f2fs", "f2fs", BackendType::Ntfs, L"f2fs-backend.dll"};
        return true;
    }
    // 7b. APFS ("NXSB" + Fletcher-64 @ 0)
    if (port.size() >= 4096ULL && head_read >= 64u && rd32_le(head.data() + 32u) == 0x4253584Eu) {
        const uint32_t blk_sz = rd32_le(head.data() + 36u);
        if (blk_sz >= 4096u && blk_sz <= 65536u && (blk_sz & (blk_sz - 1u)) == 0u &&
            port.size() >= blk_sz) {
            std::vector<uint8_t> blk(blk_sz);
            if (port.pread(blk.data(), blk.size(), 0)) {
                uint64_t sum1 = 0, sum2 = 0;
                constexpr uint64_t kMod = 0xFFFFFFFFULL;
                for (size_t off = 8u; off < blk.size(); off += 4u) {
                    const uint64_t w = rd32_le(blk.data() + off);
                    sum1 = (sum1 + w) % kMod;
                    sum2 = (sum2 + sum1) % kMod;
                }
                const uint64_t c1 = kMod - ((sum1 + sum2) % kMod);
                const uint64_t c2 = kMod - ((sum1 + c1) % kMod);
                const uint64_t stored = static_cast<uint64_t>(rd32_le(blk.data())) |
                                        (static_cast<uint64_t>(rd32_le(blk.data() + 4u)) << 32);
                if (((c2 << 32) | c1) == stored) {
                    *hit = {"apfs", "apfs", BackendType::Ntfs, L"apfs-backend.dll"};
                    return true;
                }
            }
        }
    }
    // 8. Btrfs (superblock @ 0x10000, magic "_BHRfS_M" @ 0x10040)
    if (port.size() >= 0x10048ULL) {
        uint8_t bmagic[8]{};
        if (port.pread(bmagic, sizeof(bmagic), 0x10040ULL) &&
            std::memcmp(bmagic, "_BHRfS_M", 8) == 0) {
            *hit = {"btrfs", "btrfs", BackendType::Ntfs, L"btrfs-backend.dll"};
            return true;
        }
    }
    // 9. XFS ("XFSB" @ 0)
    if (has_bytes(0, "XFSB", 4)) {
        *hit = {"xfs", "xfs", BackendType::Ntfs, L"xfs-backend.dll"};
        return true;
    }
    // 10. Ext2 / Ext3 / Ext4 (magic 0xEF53 @ 1024 + 56)
    if (head_read >= 1024 + 128 && rd16_le(head.data() + 1024 + 56) == 0xEF53u) {
        const uint32_t compat = rd32_le(head.data() + 1024 + 92);
        const uint32_t incompat = rd32_le(head.data() + 1024 + 96);
        const bool is_ext3_or_4 = ((compat & 0x0004u) != 0) ||   // HAS_JOURNAL
                                  ((incompat & 0x02C0u) != 0); // EXTENTS|64BIT|FLEX_BG
        if (is_ext3_or_4) {
            fastfs::manifest::ManifestBackendEntry fuse2fs_entry;
            if (want_writable && !is_http &&
                fastfs::manifest::find_backend(manifest, "fuse2fs", &fuse2fs_entry, false)) {
                *hit = {"fuse2fs", "ext4", BackendType::Ntfs, L"fuse2fs-backend.dll"};
            } else {
                *hit = {"ext4", "ext4", BackendType::Ntfs, L"ext2-backend.dll"};
            }
        } else {
            *hit = {"ext2", "ext2", BackendType::Ntfs, L"ext2-backend.dll"};
        }
        return true;
    }
    // 11. exFAT
    if (head_read >= 512 && head[510] == 0x55 && head[511] == 0xAA &&
        std::memcmp(head.data() + 3, "EXFAT   ", 8) == 0) {
        *hit = {"exfat", "exfat", BackendType::Ntfs, L"exfat-backend.dll"};
        return true;
    }
    // 12. FAT12/16/32
    if (head_read >= 512 && head[510] == 0x55 && head[511] == 0xAA &&
        (std::memcmp(head.data() + 82, "FAT32   ", 8) == 0 ||
         std::memcmp(head.data() + 54, "FAT16   ", 8) == 0 ||
         std::memcmp(head.data() + 54, "FAT12   ", 8) == 0)) {
        *hit = {"fat", "fat", BackendType::Ntfs, L"fat-backend.dll"};
        return true;
    }
    // 13. ASAR
    if (probe_asar_port(port)) {
        *hit = {"asar", "asar", BackendType::Ntfs, L"asar-backend.dll"};
        return true;
    }
    // 14. Archive (ZIP/7z/RAR/gzip/bzip2/xz/zstd/lz4/cpio/tar/cab)
    static constexpr uint8_t zip_local[] = {0x50, 0x4b, 0x03, 0x04};
    static constexpr uint8_t zip_empty[] = {0x50, 0x4b, 0x05, 0x06};
    static constexpr uint8_t zip_spanned[] = {0x50, 0x4b, 0x07, 0x08};
    if (has_bytes(0, zip_local, 4) || has_bytes(0, zip_empty, 4) || has_bytes(0, zip_spanned, 4)) {
        fastfs::manifest::ManifestBackendEntry zip_entry;
        if (want_writable && !is_http &&
            fastfs::manifest::find_backend(manifest, "zip", &zip_entry, false)) {
            *hit = {"zip", "zip", BackendType::Archive, L"archive-backend.dll"};
        } else {
            *hit = {"archive", "zip", BackendType::Archive, L"archive-backend.dll"};
        }
        return true;
    }
    static constexpr uint8_t seven_zip[] = {0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c};
    if (has_bytes(0, seven_zip, 6)) {
        *hit = {"archive", "7z", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    static constexpr uint8_t rar_sig[] = {0x52, 0x61, 0x72, 0x21, 0x1a, 0x07};
    if (has_bytes(0, rar_sig, 6)) {
        *hit = {"archive", "rar", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    static constexpr uint8_t gz_sig[] = {0x1f, 0x8b};
    if (has_bytes(0, gz_sig, 2)) {
        *hit = {"archive", "gzip", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    if (has_bytes(0, "BZh", 3)) {
        *hit = {"archive", "bzip2", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    static constexpr uint8_t xz_sig[] = {0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00};
    if (has_bytes(0, xz_sig, 6)) {
        *hit = {"archive", "xz", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    static constexpr uint8_t zstd_sig[] = {0x28, 0xb5, 0x2f, 0xfd};
    if (has_bytes(0, zstd_sig, 4)) {
        *hit = {"archive", "zstd", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    static constexpr uint8_t lz4_sig[] = {0x04, 0x22, 0x4d, 0x18};
    if (has_bytes(0, lz4_sig, 4)) {
        *hit = {"archive", "lz4", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    if (has_bytes(0, "070701", 6) || has_bytes(0, "070702", 6) || has_bytes(0, "070707", 6)) {
        *hit = {"archive", "cpio", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    if (has_bytes(257, "ustar", 5)) {
        *hit = {"archive", "tar", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    if (has_bytes(0, "MSCF", 4)) {
        *hit = {"archive", "cab", BackendType::Archive, L"archive-backend.dll"};
        return true;
    }
    // 15. NTFS image (仅 full 包型清单允许时识别为 ntfs-image)
    if (head_read >= 512 && head[510] == 0x55 && head[511] == 0xAA &&
        std::memcmp(head.data() + 3, "NTFS    ", 8) == 0) {
        fastfs::manifest::ManifestBackendEntry ntfs_img_entry;
        if (fastfs::manifest::find_backend(manifest, "ntfs-image", &ntfs_img_entry, false)) {
            *hit = {"ntfs-image", "ntfs-image", BackendType::Ntfs, L"ntfs-backend.dll"};
            return true;
        }
    }
    return false;
}

BackendType map_legacy_backend_type(const std::string &name) noexcept
{
    if (name == "dwarfs") return BackendType::Dwarfs;
    if (name == "archive") return BackendType::Archive;
    if (name == "squashfs") return BackendType::SquashFS;
    if (name == "gitfs") return BackendType::GitFs;
    return BackendType::Ntfs;
}

bool parse_strict_uint32(const std::string &s, uint32_t *out)
{
    if (s.empty()) return false;
    uint64_t acc = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        acc = acc * 10ULL + static_cast<uint64_t>(c - '0');
        if (acc > 0xFFFFFFFFULL) return false;
    }
    *out = static_cast<uint32_t>(acc);
    return true;
}

using ParsedSpec = FastfsParsedSourceSpec;

bool parse_source_specifiers(const std::wstring &spec,
                             ParsedSpec *out,
                             std::string *error_out)
{
    out->base_path = spec;
    // 从尾部反向剥离已知限定符（#backend= / #part= / #slot= / #img= / #opt=）
    for (;;) {
        const size_t hash_pos = out->base_path.rfind(L'#');
        if (hash_pos == std::wstring::npos || hash_pos == 0) break;
        const std::wstring frag_w = out->base_path.substr(hash_pos + 1);
        std::string frag;
        if (!wide_to_utf8_str(frag_w, &frag)) break;

        if (frag.rfind("part=", 0) == 0) {
            const std::string val = frag.substr(5);
            if (val.empty()) {
                set_error(error_out, "format probe: empty #part= specifier");
                return false;
            }
            if (out->part_spec.empty()) out->part_spec = val;
        } else if (frag.rfind("slot=", 0) == 0) {
            const std::string val = frag.substr(5);
            if (val.empty()) {
                set_error(error_out, "format probe: empty #slot= specifier");
                return false;
            }
            if (out->slot_spec.empty()) out->slot_spec = val;
        } else if (frag.rfind("img=", 0) == 0) {
            const std::string val = frag.substr(4);
            if (val.empty()) {
                set_error(error_out, "format probe: empty #img= specifier");
                return false;
            }
            if (out->img_spec.empty()) out->img_spec = val;
        } else if (frag.rfind("backend=", 0) == 0) {
            const std::string val = to_lower_ascii(frag.substr(8));
            if (val.empty()) {
                set_error(error_out, "format probe: empty #backend= specifier");
                return false;
            }
            if (out->backend_override.empty()) out->backend_override = val;
        } else if (frag.rfind("opt=", 0) == 0) {
            const std::string kv = frag.substr(4);
            const size_t eq = kv.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 >= kv.size()) {
                set_error(error_out, "format probe: malformed #opt= specifier");
                return false;
            }
            out->extra_options.emplace_back(to_lower_ascii(kv.substr(0, eq)), kv.substr(eq + 1));
        } else {
            // URL fragment 等未知片段保留在 base_path
            break;
        }
        out->base_path.resize(hash_pos);
    }
    return !out->base_path.empty();
}

void populate_from_manifest(const fastfs::manifest::PluginManifest &manifest,
                            bool manifest_loaded,
                            const std::string &backend_name,
                            const std::wstring &fallback_dll,
                            BackendPlan *plan)
{
    plan->backend_name = to_lower_ascii(backend_name);
    plan->backend = map_legacy_backend_type(plan->backend_name);
    if (plan->format_id.empty()) plan->format_id = plan->backend_name;

    fastfs::manifest::ManifestBackendEntry entry;
    if (manifest_loaded &&
        fastfs::manifest::find_backend(manifest, plan->backend_name, &entry, true)) {
        plan->plugin_dll = entry.plugin_dll;
        plan->capabilities = entry.capabilities;
        plan->license = entry.license;
    } else if (plan->backend_name == "ntfs") {
        auto b = fastfs::manifest::builtin_ntfs_backend_entry();
        plan->plugin_dll = L"";
        plan->capabilities = b.capabilities;
        plan->license = b.license;
    } else {
        plan->plugin_dll = fallback_dll;
        plan->capabilities = BACKEND_CAP_READONLY;
        plan->license = fastfs::manifest::fallback_backend_license(plan->backend_name);
    }
}

bool fallback_legacy_extension(const std::wstring &path, FsMagicHit *hit)
{
    struct Hint { BackendType backend; const wchar_t *suffix; const char *name; const wchar_t *dll; };
    static constexpr Hint hints[] = {
#define FASTFS_NAME_Dwarfs "dwarfs"
#define FASTFS_NAME_SquashFS "squashfs"
#define FASTFS_NAME_Archive "archive"
#define FASTFS_DLL_Dwarfs L"dwarfs-backend.dll"
#define FASTFS_DLL_SquashFS L"squashfs-backend.dll"
#define FASTFS_DLL_Archive L"archive-backend.dll"
#define VFSBRIDGE_FORMAT_EXTENSION(kind, suffix) \
    { BackendType::kind, suffix, FASTFS_NAME_##kind, FASTFS_DLL_##kind },
#include "vfsbridge/format_extensions.inc"
#undef VFSBRIDGE_FORMAT_EXTENSION
#undef FASTFS_DLL_Archive
#undef FASTFS_DLL_SquashFS
#undef FASTFS_DLL_Dwarfs
#undef FASTFS_NAME_Archive
#undef FASTFS_NAME_SquashFS
#undef FASTFS_NAME_Dwarfs
    };
    for (const auto &hint : hints) {
        const size_t n = std::wcslen(hint.suffix);
        if (path.size() >= n &&
            _wcsicmp(path.c_str() + path.size() - n, hint.suffix) == 0) {
            *hit = {hint.name, hint.name, hint.backend, hint.dll};
            return true;
        }
    }
    return false;
}

std::wstring build_effective_source(const std::wstring &base_path,
                                    const std::string &selected_slot,
                                    const std::string &selected_partition,
                                    const std::string &selected_image,
                                    const std::string &backend_name)
{
    std::wstring effective = base_path;
    if (!selected_slot.empty()) {
        effective += L"#slot=" + std::wstring(selected_slot.begin(), selected_slot.end());
    }
    if (!selected_partition.empty()) {
        effective += L"#part=" + std::wstring(selected_partition.begin(), selected_partition.end());
    }
    if (!selected_image.empty() && backend_name == "wim") {
        effective += L"#img=" + std::wstring(selected_image.begin(), selected_image.end());
    }
    return effective;
}

} // namespace

// ------------------------------------------------------------------
// 产品侧路径判定（FA11 C3：由可移植层 vfsbridge 迁出）
// ------------------------------------------------------------------

bool fastfs_is_git_repo_dir(const std::wstring &path)
{
    auto has_head_and_objects = [](const std::wstring &dir) -> bool {
        if (GetFileAttributesW((dir + L"\\HEAD").c_str()) == INVALID_FILE_ATTRIBUTES) {
            return false;
        }
        const DWORD a = GetFileAttributesW((dir + L"\\objects").c_str());
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return true;
        }
        // Linked git worktree gitdir (`<base>/.git/worktrees/<wt>`): HEAD + commondir
        const DWORD c = GetFileAttributesW((dir + L"\\commondir").c_str());
        return c != INVALID_FILE_ATTRIBUTES && (c & FILE_ATTRIBUTE_DIRECTORY) == 0;
    };
    if (has_head_and_objects(path)) return true;
    if (GetFileAttributesW((path + L"\\.git").c_str()) != INVALID_FILE_ATTRIBUTES) {
        return has_head_and_objects(path + L"\\.git");
    }
    return false;
}

bool fastfs_is_archive_path(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false;
    }

    static constexpr const wchar_t *const suffixes[] = {
#define VFSBRIDGE_FORMAT_Archive(suffix) suffix,
#define VFSBRIDGE_FORMAT_Dwarfs(suffix)
#define VFSBRIDGE_FORMAT_SquashFS(suffix)
#define VFSBRIDGE_FORMAT_EXTENSION(kind, suffix) VFSBRIDGE_FORMAT_##kind(suffix)
#include "vfsbridge/format_extensions.inc"
#undef VFSBRIDGE_FORMAT_EXTENSION
#undef VFSBRIDGE_FORMAT_SquashFS
#undef VFSBRIDGE_FORMAT_Dwarfs
#undef VFSBRIDGE_FORMAT_Archive
    };
    for (const auto *suffix : suffixes) {
        const size_t suffix_length = wcslen(suffix);
        if (path.size() >= suffix_length &&
            _wcsicmp(path.c_str() + path.size() - suffix_length, suffix) == 0) {
            return true;
        }
    }
    return false;
}

bool fastfs_resolve_backend_ex(const std::wstring &spec,
                               const FormatProbeOptions &options,
                               BackendPlan *out,
                               std::string *error_out)
{
    if (out) *out = BackendPlan{};
    if (error_out) error_out->clear();
    if (!out || spec.empty()) {
        set_error(error_out, "format probe: empty output or source path");
        return false;
    }

    ParsedSpec parsed;
    if (!parse_source_specifiers(spec, &parsed, error_out)) {
        if (error_out && error_out->empty()) {
            set_error(error_out, "format probe: invalid source specifier");
        }
        return false;
    }

    std::string backend_override = to_lower_ascii(options.backend_override);
    if (backend_override.empty()) backend_override = parsed.backend_override;

    std::vector<std::pair<std::string, std::string>> merged_opts = options.options;
    merged_opts.insert(merged_opts.end(),
                       parsed.extra_options.begin(), parsed.extra_options.end());

    // 将显式选项与后缀限定符（part / slot / img）融合，冲突即拒绝
    auto find_opt = [&](const char *key) -> std::string {
        for (const auto &kv : merged_opts) {
            if (to_lower_ascii(kv.first) == key) return kv.second;
        }
        return {};
    };
    std::string part_spec = parsed.part_spec;
    std::string slot_spec = parsed.slot_spec;
    std::string img_spec = parsed.img_spec;
    if (const std::string opt_part = find_opt("part"); !opt_part.empty()) {
        if (!part_spec.empty() && part_spec != opt_part) {
            set_error(error_out, "format probe: conflicting #part= and --opt part=");
            return false;
        }
        part_spec = opt_part;
    }
    if (const std::string opt_slot = find_opt("slot"); !opt_slot.empty()) {
        if (!slot_spec.empty() && slot_spec != opt_slot) {
            set_error(error_out, "format probe: conflicting #slot= and --opt slot=");
            return false;
        }
        slot_spec = opt_slot;
    }
    if (const std::string opt_img = find_opt("img"); !opt_img.empty()) {
        if (!img_spec.empty() && img_spec != opt_img) {
            set_error(error_out, "format probe: conflicting #img= and --opt img=");
            return false;
        }
        img_spec = opt_img;
    }

    // 读取声明式插件清单（不存在时保留安全内置回退，不影响无插件单测）
    const std::wstring plugins_dir = options.plugins_dir.empty()
        ? fastfs::manifest::executable_plugins_directory()
        : options.plugins_dir;
    fastfs::manifest::PluginManifest manifest;
    std::string manifest_error;
    const bool manifest_loaded = !plugins_dir.empty() &&
        fastfs::manifest::load_plugin_manifest(plugins_dir, &manifest, &manifest_error);

    // --------------------------------------------------------------
    // Stage 1: Transport Layer (SFTP vs HTTP vs Directory vs Local File)
    // --------------------------------------------------------------
    const bool is_sftp = sftp_backend::is_sftp_uri_w(parsed.base_path);
    if (is_sftp) {
        out->transport = "sftp";
        if (options.service_or_shell_context) {
            set_error(error_out,
                      "format probe: remote sftp:// sources are forbidden in Service or Explorer shell context");
            return false;
        }
        bool want_sftp_rw = options.want_writable;
        for (const auto &kv : merged_opts) {
            if (kv.first == "rw") {
                if (kv.second == "1" || kv.second == "true" || kv.second == "yes" || kv.second == "on") {
                    want_sftp_rw = true;
                } else if (kv.second == "0" || kv.second == "false" || kv.second == "no" || kv.second == "off") {
                    want_sftp_rw = false;
                }
            }
        }
        if (want_sftp_rw && options.is_projfs) {
            set_error(error_out,
                      "format probe: ProjFS frontend rejects writable sftp:// mount (use --frontend dokan or winfsp)");
            return false;
        }
        if (!backend_override.empty() && backend_override != "sftp") {
            set_error(error_out,
                      "format probe: sftp:// source only supports backend 'sftp'");
            return false;
        }
        std::string sftp_utf8;
        if (!wide_to_utf8_str(parsed.base_path, &sftp_utf8)) {
            set_error(error_out, "format probe: invalid UTF-16 in sftp:// URI");
            return false;
        }
        sftp_backend::SftpUriSpec parsed_sftp;
        std::string uri_err;
        if (!sftp_backend::parse_sftp_uri(sftp_utf8, &parsed_sftp, &uri_err, false)) {
            set_error(error_out, "format probe: " + uri_err);
            return false;
        }
        if (manifest_loaded) {
            fastfs::manifest::ManifestBackendEntry sftp_entry;
            if (fastfs::manifest::find_backend(manifest, "sftp", &sftp_entry, false)) {
                if (!fastfs::manifest::validate_backend_options(sftp_entry, merged_opts, error_out) ||
                    !fastfs::manifest::validate_mount_access_policy(
                        sftp_entry, want_sftp_rw, options.is_projfs, false,
                        options.allow_remote_http, options.service_or_shell_context, error_out)) {
                    return false;
                }
            }
        }
        out->confidence = FormatProbeConfidence::Signature;
        out->format_id = "sftp";
        out->explicit_backend_override = !backend_override.empty();
        populate_from_manifest(manifest, manifest_loaded, "sftp", L"sftp-backend.dll", out);
        out->capabilities |= BACKEND_CAP_REMOTE_SFTP | BACKEND_CAP_WRITABLE;
        bool has_rw_opt = false;
        for (const auto &kv : merged_opts) {
            if (kv.first == "rw") {
                has_rw_opt = true;
                break;
            }
        }
        if (want_sftp_rw && !has_rw_opt) {
            merged_opts.emplace_back("rw", "1");
        }
        std::wstring eff = parsed.base_path;
        for (const auto &kv : merged_opts) {
            eff += L"#opt=" + utf8_to_wide_str(kv.first) + L"=" + utf8_to_wide_str(kv.second);
        }
        out->effective_source_path = std::move(eff);
        out->validated_options = merged_opts;
        return true;
    }

    const bool is_http = is_http_spec(parsed.base_path);
    out->transport = is_http ? "http" : "local";
    if (is_http) {
        if (options.service_or_shell_context) {
            set_error(error_out,
                      "format probe: remote http(s):// sources are forbidden in Service or Explorer shell context");
            return false;
        }
        if (!options.allow_remote_http) {
            set_error(error_out,
                      "format probe: remote http(s):// source requires explicit --allow-remote policy");
            return false;
        }
        if (options.want_writable) {
            set_error(error_out, "format probe: remote http(s):// sources are strictly read-only");
            return false;
        }
    }

    if (!is_http) {
        const DWORD attrs = GetFileAttributesW(parsed.base_path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            set_error(error_out, "format probe: source path does not exist");
            return false;
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            out->transport = "directory";
            out->is_directory = true;
            out->confidence = backend_override.empty()
                ? FormatProbeConfidence::Directory
                : FormatProbeConfidence::Explicit;
            const std::string chosen = !backend_override.empty()
                ? backend_override
                : ((options.prefer_host_directory || options.want_writable ||
                    !fastfs_is_git_repo_dir(parsed.base_path))
                       ? std::string("ntfs")
                       : std::string("gitfs"));
            if (chosen != "gitfs" && chosen != "ntfs") {
                set_error(error_out,
                          "format probe: directory source only supports ntfs or gitfs backend");
                return false;
            }
            out->format_id = (chosen == "ntfs") ? "ntfs-directory" : "gitfs";
            out->explicit_backend_override = !backend_override.empty();
            populate_from_manifest(manifest, manifest_loaded, chosen,
                                   chosen == "gitfs" ? L"git-backend.dll" : L"", out);
            out->effective_source_path = parsed.base_path;

            fastfs::manifest::ManifestBackendEntry entry;
            if (manifest_loaded &&
                fastfs::manifest::find_backend(manifest, chosen, &entry, true)) {
                if (!fastfs::manifest::validate_backend_options(entry, merged_opts, error_out) ||
                    !fastfs::manifest::validate_mount_access_policy(
                        entry, options.want_writable, options.is_projfs, false,
                        options.allow_remote_http, options.service_or_shell_context, error_out)) {
                    return false;
                }
            } else if (chosen == "ntfs") {
                auto ntfs_entry = fastfs::manifest::builtin_ntfs_backend_entry();
                if (!fastfs::manifest::validate_backend_options(ntfs_entry, merged_opts, error_out) ||
                    !fastfs::manifest::validate_mount_access_policy(
                        ntfs_entry, options.want_writable, options.is_projfs, false,
                        options.allow_remote_http, options.service_or_shell_context, error_out)) {
                    return false;
                }
            }
            out->validated_options = merged_opts;
            return true;
        }
    }

    // --------------------------------------------------------------
    // 校验显式 --backend 存在性与 OptionSpec Schema（只读清单零加载）
    // --------------------------------------------------------------
    fastfs::manifest::ManifestBackendEntry explicit_entry;
    if (!backend_override.empty()) {
        bool found = false;
        if (manifest_loaded) {
            found = fastfs::manifest::find_backend(manifest, backend_override, &explicit_entry, false);
        } else if (backend_override == "ntfs") {
            explicit_entry = fastfs::manifest::builtin_ntfs_backend_entry();
            found = true;
        }
        if (!found) {
            set_error(error_out,
                      "format probe: unknown or policy-disallowed backend '" + backend_override + "'");
            return false;
        }
        if (!fastfs::manifest::validate_backend_options(explicit_entry, merged_opts, error_out)) {
            return false;
        }
        if (!fastfs::manifest::validate_mount_access_policy(
                explicit_entry, options.want_writable, options.is_projfs, is_http,
                options.allow_remote_http, options.service_or_shell_context, error_out)) {
            return false;
        }
    }

    // 打开有界底层 BlockImagePort（Local File / Remote HTTP/S3/WebDAV/FTP Range）
    std::unique_ptr<BlockImagePort> port;
    if (is_http) {
        std::string detail;
        port = fastfs::mount_plan::open_remote_network_block_port(parsed.base_path, &detail);
        if (!port) {
            set_error(error_out,
                      detail.empty() ? "format probe: remote endpoint unreachable or Range unsupported"
                                     : ("format probe: " + detail));
            return false;
        }
    } else {
        port = std::make_unique<FileBlockImagePort>(parsed.base_path, true);
        if (!port->is_open()) {
            set_error(error_out, "format probe: cannot open source file");
            return false;
        }
    }

    // --------------------------------------------------------------
    // Stage 2: Block Container Layer (Sparse -> VHDX / QCOW2 / VHD / DMG)
    // --------------------------------------------------------------
    std::vector<std::string> containers;
    if (!unwrap_stage2_block_containers(&port, &containers, "format probe", error_out)) {
        return false;
    }

    if (!containers.empty()) {
        out->block_container.clear();
        for (size_t i = 0; i < containers.size(); ++i) {
            if (i > 0) out->block_container.push_back('+');
            out->block_container += containers[i];
        }
    }

    // --------------------------------------------------------------
    // Stage 3: Volume / Partition Table Layer (super.img liblp / GPT / MBR)
    // --------------------------------------------------------------
    int slot_override = -1;
    if (!slot_spec.empty()) {
        uint32_t s_val = 0;
        if (!parse_strict_uint32(slot_spec, &s_val) || s_val >= 8u) {
            set_error(error_out, "format probe: invalid slot value (expected 0..7)");
            return false;
        }
        slot_override = static_cast<int>(s_val);
        out->selected_slot = slot_spec;
    }

    const bool has_super = AndroidSuperBlockImagePort::is_super_image(port.get());
    std::vector<PartitionInfo> mbr_gpt_parts;
    const bool has_mbr_gpt = !has_super &&
        PartitionSliceBlockImagePort::list_partitions(port.get(), &mbr_gpt_parts, nullptr) &&
        !mbr_gpt_parts.empty();

    std::unique_ptr<BlockImagePort> fs_port;
    std::string chosen_part = part_spec;
    FsMagicHit magic_hit{};
    bool magic_matched = false;

    if (!part_spec.empty()) {
        out->selected_partition = part_spec;
        if (has_super) {
            out->volume_layer = "super";
            uint32_t p_idx = 0;
            std::string p_err;
            if (parse_strict_uint32(part_spec, &p_idx)) {
                if (p_idx == 0) {
                    set_error(error_out, "format probe: #part=N is 1-based");
                    return false;
                }
                fs_port = AndroidSuperBlockImagePort::open_super_partition_by_index(
                    std::move(port), p_idx, &p_err, slot_override);
            } else {
                fs_port = AndroidSuperBlockImagePort::open_super_partition_by_name(
                    std::move(port), part_spec, &p_err, slot_override);
            }
            if (!fs_port || !fs_port->is_open()) {
                set_error(error_out, p_err.empty() ? "format probe: super.img partition not found" : p_err);
                return false;
            }
        } else {
            if (slot_override >= 0) {
                set_error(error_out, "format probe: #slot=N requires Android super.img");
                return false;
            }
            uint32_t p_idx = 0;
            if (!parse_strict_uint32(part_spec, &p_idx) || p_idx == 0) {
                set_error(error_out, "format probe: #part=<N> requires 1-based integer for MBR/GPT");
                return false;
            }
            if (!has_mbr_gpt) {
                set_error(error_out, "format probe: source has no MBR/GPT partition table");
                return false;
            }
            out->volume_layer = mbr_gpt_parts[0].is_gpt ? "gpt" : "mbr";
            std::string p_err;
            fs_port = PartitionSliceBlockImagePort::open_partition(std::move(port), p_idx, &p_err);
            if (!fs_port || !fs_port->is_open()) {
                set_error(error_out, p_err.empty() ? "format probe: partition index out of range" : p_err);
                return false;
            }
        }
    } else {
        if (slot_override >= 0) {
            set_error(error_out, "format probe: slot requires explicit partition on Android super.img");
            return false;
        }
        // 未指定分区：若 offset 0 未直接命中强魔数，且容器内存在 super.img 或 GPT/MBR 分区，
        // 则在只读/只探测安全前提下自动穿透分区表定位首个可识别文件系统分区。
        magic_matched = probe_strong_fs_magic(*port, manifest, &magic_hit, options.want_writable, is_http);
        if (magic_matched) {
            fs_port = std::move(port);
        } else if (has_super && !is_http) {
            out->volume_layer = "super";
            std::vector<SuperPartitionInfo> super_parts;
            if (AndroidSuperBlockImagePort::list_super_partitions(port.get(), &super_parts, nullptr, slot_override)) {
                for (const auto &sp : super_parts) {
                    if (sp.byte_length == 0 || sp.name.empty()) continue;
                    // 重新以分区切片探测，不消耗主 port 所有权
                    auto probe_base = std::make_unique<FileBlockImagePort>(parsed.base_path, true);
                    if (!probe_base || !probe_base->is_open()) break;
                    std::unique_ptr<BlockImagePort> base_uptr = std::move(probe_base);
                    if (SparseBlockImagePort::is_sparse_image(base_uptr.get())) {
                        base_uptr = std::make_unique<SparseBlockImagePort>(std::move(base_uptr));
                    }
                    auto sliced = AndroidSuperBlockImagePort::open_super_partition_by_name(
                        std::move(base_uptr), sp.name, nullptr, slot_override);
                    if (sliced && sliced->is_open() &&
                        probe_strong_fs_magic(*sliced, manifest, &magic_hit)) {
                        chosen_part = sp.name;
                        out->selected_partition = sp.name;
                        fs_port = std::move(sliced);
                        magic_matched = true;
                        break;
                    }
                }
            }
            if (!fs_port) fs_port = std::move(port);
        } else if (has_mbr_gpt) {
            out->volume_layer = mbr_gpt_parts[0].is_gpt ? "gpt" : "mbr";
            for (const auto &part : mbr_gpt_parts) {
                auto sliced = std::make_unique<PartitionSliceBlockImagePort>(
                    std::make_unique<BorrowedPort>(port.get()),
                    part.byte_offset, part.byte_length);
                if (sliced->is_open() && probe_strong_fs_magic(*sliced, manifest, &magic_hit, options.want_writable, is_http)) {
                    chosen_part = std::to_string(part.index);
                    out->selected_partition = chosen_part;
                    magic_matched = true;
                    break;
                }
            }
            fs_port = std::move(port);
        } else {
            fs_port = std::move(port);
        }
    }

    // --------------------------------------------------------------
    // Stage 3.5: Fail fast if --rw requested on a read-only container
    // --------------------------------------------------------------
    if (options.want_writable) {
        auto is_ro_container = [](const std::string &c) noexcept {
            return c == "qcow2" || c == "sparse" || c == "super" || c == "dmg" ||
                   c == "seekable-zstd" || c == "luks2" || c == "bitlocker" || c == "veracrypt";
        };
        if (!out->block_container.empty() && out->block_container != "none") {
            size_t pos = 0;
            while (pos < out->block_container.size()) {
                size_t plus = out->block_container.find('+', pos);
                const std::string c = (plus == std::string::npos)
                    ? out->block_container.substr(pos)
                    : out->block_container.substr(pos, plus - pos);
                if (is_ro_container(c)) {
                    set_error(error_out,
                              "format probe: container '" + c +
                                  "' is read-only and does not support --rw (use a raw/VHD/VHDX image or --cow <dir>)");
                    return false;
                }
                if (plus == std::string::npos) break;
                pos = plus + 1u;
            }
        }
        if (out->volume_layer == "super") {
            set_error(error_out,
                      "format probe: Android super.img volume is read-only and does not support --rw (use --cow <dir>)");
            return false;
        }
    }

    // --------------------------------------------------------------
    // Stage 4: FileSystem / Archive Layer (Override > Magic > ExtensionHint)
    // --------------------------------------------------------------
    if (!backend_override.empty()) {
        out->confidence = FormatProbeConfidence::Explicit;
        out->explicit_backend_override = true;
        out->format_id = backend_override;
        populate_from_manifest(manifest, manifest_loaded, backend_override,
                               explicit_entry.plugin_dll, out);
        out->selected_image = img_spec;
        out->effective_source_path = build_effective_source(
            parsed.base_path, out->selected_slot, out->selected_partition,
            out->selected_image, out->backend_name);
        out->validated_options = merged_opts;
        return true;
    }

    if (!magic_matched && fs_port) {
        const EncryptedContainerKind enc_kind = detect_encrypted_container_kind(fs_port.get());
        auto append_container = [&](const char *name) {
            if (out->block_container.empty() || out->block_container == "none") {
                out->block_container = name;
            } else {
                out->block_container.push_back('+');
                out->block_container += name;
            }
        };
        if (enc_kind == EncryptedContainerKind::Luks2) {
            append_container("luks2");
            out->volume_layer = "encrypted";
            set_error(error_out,
                      "format probe: detected encrypted LUKS2 container (passphrase required; use `plyfs inspect` for details)");
            return false;
        }
        if (enc_kind == EncryptedContainerKind::BitLocker) {
            append_container("bitlocker");
            out->volume_layer = "encrypted";
            set_error(error_out,
                      "format probe: detected encrypted BitLocker volume (passphrase or recovery_key required; use `plyfs inspect` for details)");
            return false;
        }
        magic_matched = probe_strong_fs_magic(*fs_port, manifest, &magic_hit, options.want_writable, is_http);
    }
    if (magic_matched) {
        out->confidence = FormatProbeConfidence::Signature;
        out->format_id = magic_hit.format_id;
        populate_from_manifest(manifest, manifest_loaded, magic_hit.backend_name,
                               magic_hit.fallback_plugin, out);
        fastfs::manifest::ManifestBackendEntry entry;
        if (manifest_loaded &&
            fastfs::manifest::find_backend(manifest, out->backend_name, &entry, false)) {
            if (!fastfs::manifest::validate_backend_options(entry, merged_opts, error_out) ||
                !fastfs::manifest::validate_mount_access_policy(
                    entry, options.want_writable, options.is_projfs, is_http,
                    options.allow_remote_http, options.service_or_shell_context, error_out)) {
                return false;
            }
        } else if (manifest_loaded &&
                   !fastfs::manifest::is_license_allowed_for_package(out->license)) {
            set_error(error_out, "format probe: detected backend is excluded by package license mode");
            return false;
        }
        if (out->backend_name == "wim" && img_spec.empty()) {
            out->selected_image = "1";
        } else {
            out->selected_image = img_spec;
        }
        out->effective_source_path = build_effective_source(
            parsed.base_path, out->selected_slot, out->selected_partition,
            img_spec, out->backend_name);
        out->validated_options = merged_opts;
        return true;
    }

    // 强魔数未命中：仅在非分区未指定场景下按声明式扩展名候选提示（零代码自动匹配 Mock 等插件）
    if (manifest_loaded) {
        const auto ext_matches =
            fastfs::manifest::match_backends_by_extension(manifest, parsed.base_path);
        for (const auto &cand : ext_matches) {
            std::string opt_err;
            std::string pol_err;
            if (!fastfs::manifest::validate_backend_options(cand, merged_opts, &opt_err)) {
                set_error(error_out, opt_err);
                return false;
            }
            if (!fastfs::manifest::validate_mount_access_policy(
                    cand, options.want_writable, options.is_projfs, is_http,
                    options.allow_remote_http, options.service_or_shell_context, &pol_err)) {
                continue;
            }
            out->confidence = FormatProbeConfidence::ExtensionHint;
            out->format_id = cand.name;
            out->backend_name = cand.name;
            out->backend = map_legacy_backend_type(cand.name);
            out->plugin_dll = cand.plugin_dll;
            out->capabilities = cand.capabilities;
            out->license = cand.license;
            out->selected_image = img_spec;
            out->effective_source_path = build_effective_source(
                parsed.base_path, out->selected_slot, out->selected_partition,
                img_spec, out->backend_name);
            out->validated_options = merged_opts;
            return true;
        }
    } else {
        FsMagicHit ext_hit;
        if (fallback_legacy_extension(parsed.base_path, &ext_hit)) {
            out->confidence = FormatProbeConfidence::ExtensionHint;
            out->format_id = ext_hit.format_id;
            populate_from_manifest(manifest, false, ext_hit.backend_name,
                                   ext_hit.fallback_plugin, out);
            out->effective_source_path = build_effective_source(
                parsed.base_path, out->selected_slot, out->selected_partition,
                img_spec, out->backend_name);
            out->validated_options = merged_opts;
            return true;
        }
    }

    set_error(error_out, "format probe: unsupported source format");
    return false;
}

bool vfsbridge_resolve_backend(const std::wstring &path,
                               BackendPlan *out,
                               std::string *error_out)
{
    FormatProbeOptions default_opts;
    return fastfs_resolve_backend_ex(path, default_opts, out, error_out);
}

const wchar_t *vfsbridge_backend_plugin_name(BackendType type)
{
    switch (type) {
    case BackendType::Ntfs:     return nullptr;
    case BackendType::Dwarfs:   return L"dwarfs-backend.dll";
    case BackendType::Archive:  return L"archive-backend.dll";
    case BackendType::SquashFS: return L"squashfs-backend.dll";
    case BackendType::GitFs:    return L"git-backend.dll";
    default:                    return nullptr;
    }
}

bool fastfs_probe_port_fs_magic(BlockImagePort &port,
                                const fastfs::manifest::PluginManifest *manifest_opt,
                                FastfsFsMagicMatch *out)
{
    if (!out) return false;
    if (manifest_opt) {
        return probe_strong_fs_magic(port, *manifest_opt, out);
    }
    fastfs::manifest::PluginManifest empty_manifest;
    return probe_strong_fs_magic(port, empty_manifest, out);
}

bool fastfs_parse_source_specifiers(const std::wstring &spec,
                                    FastfsParsedSourceSpec *out,
                                    std::string *error_out)
{
    if (!out || spec.empty()) {
        set_error(error_out, "format probe: empty output or source path");
        return false;
    }
    *out = FastfsParsedSourceSpec{};
    return parse_source_specifiers(spec, out, error_out);
}
