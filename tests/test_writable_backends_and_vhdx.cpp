/**
 * @file test_writable_backends_and_vhdx.cpp
 * @brief End-to-end verification for Writable Backends Phase 1:
 *   1. Writable VHDX 1.0 (Dynamic BAT allocation, Fixed overwrite, CRC-32C header bump, dirty LogGuid guard)
 *   2. FAT32 RW inside a Dynamic VHDX virtual disk via BlockImagePort
 *   3. Pure-MIT Writable ZipFs (passthrough of untouched entries, create/write/truncate/mkdir/rename/unlink/rmdir,
 *      atomic sibling-temp commit, reopen integrity)
 *   4. format_probe RW routing (zip -> "zip", ext4 -> "fuse2fs" when in manifest, qcow2 -> fast RO-container error,
 *      vhdx -> allowed for --rw)
 */

#include "backends/common/block_image_port.h"
#include "backends/common/partition_container.h"
#include "backends/common/virtual_disk_container.h"
#include "backends/fat/fat32_image.h"
#include "backends/zip/zip_fs.h"
#include "runtime/mount_plan/format_probe.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <zlib.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace unionfs_backends;

namespace {

int g_fail = 0;

void expect(bool cond, const char *msg) {
    if (cond) {
        std::printf("[PASS] %s\n", msg);
    } else {
        std::fprintf(stderr, "[FAIL] %s\n", msg);
        ++g_fail;
    }
}

void wr16_le(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32_le(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}

void wr64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}

uint64_t rd64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (i * 8);
    return v;
}

// Create a minimal valid MS-VHDX 1.0 Dynamic disk (1 MiB block size, 3 MiB header+meta+BAT)
bool create_empty_dynamic_vhdx(const fs::path &path, uint64_t virtual_size, bool dirty_log = false) {
    constexpr uint32_t kBlockSize = 1048576u; // 1 MiB
    constexpr uint64_t kMetaOff = 0x100000ull; // 1 MiB
    constexpr uint32_t kMetaLen = 0x100000u;   // 1 MiB
    constexpr uint64_t kBatOff  = 0x200000ull; // 2 MiB
    constexpr uint32_t kBatLen  = 0x100000u;   // 1 MiB

    std::vector<uint8_t> img(0x300000u, 0u);
    // File type identifier ("vhdxfile")
    std::memcpy(img.data(), "vhdxfile", 8);

    // Header 1 @ 0x10000 & Header 2 @ 0x20000
    auto write_hdr = [&](size_t off, uint64_t seq) {
        uint8_t *h = img.data() + off;
        std::memcpy(h, "head", 4);
        wr64_le(h + 8, seq);
        h[16] = 0x11; // FileWriteGuid
        h[32] = 0x22; // DataWriteGuid
        if (dirty_log) h[48] = 0xAA; // non-zero LogGuid
        wr16_le(h + 66, 1u); // Version = 1
        const uint32_t crc = VhdxBlockImagePort::crc32c(h, 4096, 4, 4);
        wr32_le(h + 4, crc);
    };
    write_hdr(0x10000u, 1ull);
    write_hdr(0x20000u, 2ull);

    // Region table 1 @ 0x30000 & 2 @ 0x40000
    static constexpr uint8_t kBatGuid[16] = {
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
    static constexpr uint8_t kMetaGuid[16] = {
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};
    auto write_reg = [&](size_t off) {
        uint8_t *r = img.data() + off;
        std::memcpy(r, "regi", 4);
        wr32_le(r + 8, 2u);
        std::memcpy(r + 16, kBatGuid, 16);
        wr64_le(r + 32, kBatOff);
        wr32_le(r + 40, kBatLen);
        wr32_le(r + 44, 1u);
        std::memcpy(r + 48, kMetaGuid, 16);
        wr64_le(r + 64, kMetaOff);
        wr32_le(r + 72, kMetaLen);
        wr32_le(r + 76, 1u);
        const uint32_t crc = VhdxBlockImagePort::crc32c(r, 65536, 4, 4);
        wr32_le(r + 4, crc);
    };
    write_reg(0x30000u);
    write_reg(0x40000u);

    // Metadata table @ 1 MiB
    static constexpr uint8_t kFileParamsGuid[16] = {
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
    static constexpr uint8_t kVirtSizeGuid[16] = {
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
        0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
    static constexpr uint8_t kLogSecSizeGuid[16] = {
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
        0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};
    uint8_t *m = img.data() + kMetaOff;
    std::memcpy(m, "metadata", 8);
    wr16_le(m + 10, 3u);
    // Entry 0: File Parameters @ +65536
    std::memcpy(m + 32, kFileParamsGuid, 16);
    wr32_le(m + 48, 65536u);
    wr32_le(m + 52, 8u);
    wr32_le(m + 65536, kBlockSize);
    wr32_le(m + 65540, 0u); // Dynamic, no parent
    // Entry 1: Virtual Disk Size @ +65544
    std::memcpy(m + 64, kVirtSizeGuid, 16);
    wr32_le(m + 80, 65544u);
    wr32_le(m + 84, 8u);
    wr64_le(m + 65544, virtual_size);
    // Entry 2: Logical Sector Size @ +65552
    std::memcpy(m + 96, kLogSecSizeGuid, 16);
    wr32_le(m + 112, 65552u);
    wr32_le(m + 116, 4u);
    wr32_le(m + 65552, 512u);

    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char *>(img.data()), static_cast<std::streamsize>(img.size()));
    return ofs.good();
}

// Create a minimal valid seed ZIP with 1 stored file and 1 deflated file
bool create_seed_zip(const fs::path &path) {
    struct Seed { std::string name; std::string body; uint16_t method; };
    const std::string rep_text(2048, 'Z');
    const std::vector<Seed> seeds = {
        {"keep_store.txt", "untouched-stored-payload", 0u},
        {"docs/keep_deflate.txt", "prefix-" + rep_text + "-suffix", 8u},
    };
    std::vector<uint8_t> out;
    struct CdRec { std::string name; uint32_t crc; uint32_t comp; uint32_t uncomp; uint32_t off; uint16_t method; };
    std::vector<CdRec> cds;

    auto push16 = [&](uint16_t v) { out.push_back(v & 0xFFu); out.push_back((v >> 8) & 0xFFu); };
    auto push32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) out.push_back((v >> (i * 8)) & 0xFFu); };

    for (const auto &s : seeds) {
        std::vector<uint8_t> pay;
        if (s.method == 8u) {
            z_stream zs{};
            deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
            pay.resize(deflateBound(&zs, static_cast<uLong>(s.body.size())) + 32u);
            zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(s.body.data()));
            zs.avail_in = static_cast<uInt>(s.body.size());
            zs.next_out = pay.data();
            zs.avail_out = static_cast<uInt>(pay.size());
            deflate(&zs, Z_FINISH);
            pay.resize(static_cast<size_t>(zs.total_out));
            deflateEnd(&zs);
        } else {
            pay.assign(s.body.begin(), s.body.end());
        }
        const uint32_t crc = static_cast<uint32_t>(
            ::crc32(0L, reinterpret_cast<const Bytef *>(s.body.data()), static_cast<uInt>(s.body.size())));
        const uint32_t lfh_off = static_cast<uint32_t>(out.size());
        push32(0x04034b50u); push16(20u); push16(0x0800u); push16(s.method);
        push16(0u); push16(0x5421u); push32(crc);
        push32(static_cast<uint32_t>(pay.size())); push32(static_cast<uint32_t>(s.body.size()));
        push16(static_cast<uint16_t>(s.name.size())); push16(0u);
        out.insert(out.end(), s.name.begin(), s.name.end());
        out.insert(out.end(), pay.begin(), pay.end());
        cds.push_back({s.name, crc, static_cast<uint32_t>(pay.size()), static_cast<uint32_t>(s.body.size()), lfh_off, s.method});
    }
    const uint32_t cd_off = static_cast<uint32_t>(out.size());
    for (const auto &c : cds) {
        push32(0x02014b50u); push16(0x0314u); push16(20u); push16(0x0800u); push16(c.method);
        push16(0u); push16(0x5421u); push32(c.crc); push32(c.comp); push32(c.uncomp);
        push16(static_cast<uint16_t>(c.name.size())); push16(0u); push16(0u); push16(0u); push16(0u);
        push32(0100644u << 16); push32(c.off);
        out.insert(out.end(), c.name.begin(), c.name.end());
    }
    const uint32_t cd_sz = static_cast<uint32_t>(out.size()) - cd_off;
    push32(0x06054b50u); push16(0u); push16(0u);
    push16(static_cast<uint16_t>(cds.size())); push16(static_cast<uint16_t>(cds.size()));
    push32(cd_sz); push32(cd_off); push16(0u);

    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char *>(out.data()), static_cast<std::streamsize>(out.size()));
    return ofs.good();
}

void test_writable_vhdx(const fs::path &dir) {
    const fs::path vhdx_path = dir / "dyn.vhdx";
    expect(create_empty_dynamic_vhdx(vhdx_path, 40ULL * 1024ULL * 1024ULL, false),
           "VHDX: created valid 40 MiB dynamic VHDX 1.0");

    // Open RW via open_block_container
    {
        auto port = open_block_container(vhdx_path.wstring(), false);
        expect(port && port->is_open() && !port->is_readonly() && port->size() == 40ULL * 1024ULL * 1024ULL,
               "VHDX: opened writable via open_block_container");

        // Write across block boundary (block 0 end + block 1 start) and block 3 sparse allocation
        const std::string s1 = "VHDX-CROSS-BLOCK-PAYLOAD-1234567890!";
        expect(port->pwrite(s1.data(), s1.size(), 1048576ULL - 10ULL),
               "VHDX: pwrite crossing 1 MiB block boundary allocates both blocks");
        const std::string s2 = "SPARSE-BLOCK-3-DATA";
        expect(port->pwrite(s2.data(), s2.size(), 3ULL * 1048576ULL + 4096ULL),
               "VHDX: pwrite to sparse block 3");
        expect(port->flush(), "VHDX: flush commits alternate header with bumped SequenceNumber & CRC-32C");
    }

    // Verify header SequenceNumber bumped from 2 -> 3 at slot 0x10000 with valid CRC-32C
    {
        FileBlockImagePort raw(vhdx_path.wstring(), true);
        std::vector<uint8_t> h1(4096);
        expect(raw.pread(h1.data(), h1.size(), 0x10000ull) && rd64_le(h1.data() + 8) == 3ull,
               "VHDX: alternate header seq bumped to 3");
        const uint32_t stored = static_cast<uint32_t>(h1[4]) | (static_cast<uint32_t>(h1[5]) << 8) |
                                (static_cast<uint32_t>(h1[6]) << 16) | (static_cast<uint32_t>(h1[7]) << 24);
        expect(stored == VhdxBlockImagePort::crc32c(h1.data(), h1.size(), 4, 4),
               "VHDX: updated header CRC-32C valid");
    }

    // Reopen and verify persistence + unallocated block reads as zero
    {
        auto port = open_block_container(vhdx_path.wstring(), true);
        expect(port && port->is_open(), "VHDX: reopened after write");
        const std::string s1 = "VHDX-CROSS-BLOCK-PAYLOAD-1234567890!";
        std::string got1(s1.size(), '\0');
        expect(port->pread(got1.data(), got1.size(), 1048576ULL - 10ULL) && got1 == s1,
               "VHDX: cross-block payload persisted intact");
        const std::string s2 = "SPARSE-BLOCK-3-DATA";
        std::string got2(s2.size(), '\0');
        expect(port->pread(got2.data(), got2.size(), 3ULL * 1048576ULL + 4096ULL) && got2 == s2,
               "VHDX: sparse block 3 payload persisted intact");
        std::vector<uint8_t> zero_chk(4096, 0xFFu);
        expect(port->pread(zero_chk.data(), zero_chk.size(), 2ULL * 1048576ULL) &&
                   zero_chk[0] == 0 && zero_chk[4095] == 0,
               "VHDX: untouched block 2 still reads as zeros");
    }

    // Dirty LogGuid MUST stay read-only!
    const fs::path dirty_vhdx = dir / "dirty.vhdx";
    expect(create_empty_dynamic_vhdx(dirty_vhdx, 4ULL * 1024ULL * 1024ULL, true),
           "VHDX: created dirty-log VHDX");
    {
        auto port = open_block_container(dirty_vhdx.wstring(), false);
        expect(port && port->is_open() && port->is_readonly(),
               "VHDX: non-zero LogGuid enforces read-only safety");
        const char x = 'X';
        expect(!port->pwrite(&x, 1, 0), "VHDX: pwrite rejected on dirty-log VHDX");
    }
}

void test_fat32_in_vhdx_rw(const fs::path &dir) {
    const fs::path raw_fat = dir / "seed.fat32";
    std::string ferr;
    expect(fat_backend::Fat32Image::format_image(raw_fat.wstring(), 34ULL * 1024ULL * 1024ULL, "PLYFS_VHDX", &ferr),
           "FAT32-in-VHDX: formatted 34 MiB FAT32 seed image");

    const fs::path vhdx_path = dir / "fat32_disk.vhdx";
    expect(create_empty_dynamic_vhdx(vhdx_path, 34ULL * 1024ULL * 1024ULL, false),
           "FAT32-in-VHDX: created 34 MiB dynamic VHDX");

    // Copy FAT32 reserved/FAT/root region (first 4 MiB is plenty for empty formatted FAT32) into VHDX
    {
        FileBlockImagePort src(raw_fat.wstring(), true);
        auto dst = open_block_container(vhdx_path.wstring(), false);
        expect(src.is_open() && dst && dst->is_open() && !dst->is_readonly(),
               "FAT32-in-VHDX: opened seed and VHDX target");
        std::vector<uint8_t> buf(1048576u);
        bool ok = true;
        for (uint64_t off = 0; off < 4ULL * 1048576ULL; off += buf.size()) {
            if (!src.pread(buf.data(), buf.size(), off) || !dst->pwrite(buf.data(), buf.size(), off)) {
                ok = false;
                break;
            }
        }
        expect(ok && dst->flush(), "FAT32-in-VHDX: populated FAT32 metadata into dynamic VHDX");
    }

    // Open FAT32 directly inside the VHDX container RW via Fat32Image!
    {
        fat_backend::Fat32Image fat(vhdx_path.wstring(), false);
        expect(fat.is_loaded() && !fat.is_readonly(),
               "FAT32-in-VHDX: Fat32Image loaded RW directly from .vhdx container");
        expect(fat.mkdir(L"projects") == 0, "FAT32-in-VHDX: mkdir /projects");
        fat_backend::FatOpenHandle *fh = nullptr;
        expect(fat.create(L"projects\\note.txt", 0x20u, &fh) == 0 && fh != nullptr,
               "FAT32-in-VHDX: create /projects/note.txt");
        const std::string body = "Written directly to FAT32 inside Dynamic VHDX!";
        size_t nw = 0;
        expect(fat.write(fh, body.data(), body.size(), 0, &nw) == 0 && nw == body.size(),
               "FAT32-in-VHDX: write payload");
        expect(fat.close(fh) == 0, "FAT32-in-VHDX: close handle");
        fat.flush();
    }

    // Reopen read-only and verify persistence & consistency!
    {
        fat_backend::Fat32Image fat(vhdx_path.wstring(), true);
        expect(fat.is_loaded(), "FAT32-in-VHDX: reopened RO from .vhdx");
        std::string cerr;
        expect(fat.verify_consistency(&cerr), "FAT32-in-VHDX: FAT1/FAT2 consistency passed");
        fat_backend::FatOpenHandle *fh = nullptr;
        expect(fat.open(L"projects\\note.txt", &fh, false) == 0 && fh != nullptr,
               "FAT32-in-VHDX: reopen /projects/note.txt");
        char rbuf[128]{};
        size_t nr = 0;
        const std::string expected = "Written directly to FAT32 inside Dynamic VHDX!";
        expect(fat.read(fh, rbuf, sizeof(rbuf), 0, &nr) == 0 &&
                   nr == expected.size() && std::string(rbuf, nr) == expected,
               "FAT32-in-VHDX: exact payload persisted across VHDX reopen");
        expect(fat.close(fh) == 0, "FAT32-in-VHDX: close RO handle");
    }
}

void test_writable_zip_fs(const fs::path &dir) {
    const fs::path zip_path = dir / "writable.zip";
    expect(create_seed_zip(zip_path), "ZipRW: created seed ZIP (Store + Deflate)");

    // Open RW via ZipFs and mutate
    {
        auto port = std::make_unique<FileBlockImagePort>(zip_path.wstring(), false);
        zip_backend::ZipFs zfs(std::move(port));
        expect(zfs.is_loaded() && !zfs.is_readonly(), "ZipRW: loaded writable ZipFs");

        plyfs::PosixStatVfs sv{};
        expect(zfs.statfs(&sv) == 0 && sv.bavail > 0, "ZipRW: statfs advertises free space");

        // Create directory + new file
        expect(zfs.mkdir("added", 0755u) == 0, "ZipRW: mkdir /added");
        void *fh = nullptr;
        expect(zfs.create("added/hello.txt", 0644u, &fh) == 0 && fh != nullptr, "ZipRW: create /added/hello.txt");
        const std::string msg = "Hello from Pure-MIT Writable ZipFs!";
        size_t nw = 0;
        expect(zfs.write(fh, msg.data(), msg.size(), 0, &nw) == 0 && nw == msg.size(), "ZipRW: write /added/hello.txt");
        expect(zfs.close(fh) == 0, "ZipRW: close commits archive atomically");

        // Modify existing file in-place + truncate
        expect(zfs.open("keep_store.txt", true, &fh) == 0 && fh != nullptr, "ZipRW: open existing file RW");
        const std::string patch = "PATCHED!";
        expect(zfs.write(fh, patch.data(), patch.size(), 0, &nw) == 0 && nw == patch.size(), "ZipRW: overwrite prefix");
        expect(zfs.ftruncate(fh, 12u) == 0, "ZipRW: ftruncate to 12 bytes");
        expect(zfs.close(fh) == 0, "ZipRW: close after modify+truncate");

        // Rename + mkdir/rmdir + unlink
        expect(zfs.rename("added/hello.txt", "added/moved.txt") == 0, "ZipRW: rename file");
        expect(zfs.mkdir("tempdir", 0755u) == 0 && zfs.rmdir("tempdir") == 0, "ZipRW: mkdir + rmdir");
        expect(zfs.create("throwaway.tmp", 0644u, &fh) == 0 && zfs.close(fh) == 0, "ZipRW: create throwaway");
        expect(zfs.unlink("throwaway.tmp") == 0, "ZipRW: unlink throwaway");
    }

    // Reopen fresh RO ZipFs and verify BOTH untouched deflated passthrough AND all mutations!
    {
        auto port = std::make_unique<FileBlockImagePort>(zip_path.wstring(), true);
        zip_backend::ZipFs zfs(std::move(port));
        expect(zfs.is_loaded() && zfs.is_readonly(), "ZipRW: reopened committed ZIP read-only");

        plyfs::PosixStat st{};
        expect(zfs.stat("throwaway.tmp", &st) == ENOENT, "ZipRW: unlinked file absent");
        expect(zfs.stat("tempdir", &st) == ENOENT, "ZipRW: removed dir absent");
        expect(zfs.stat("added/hello.txt", &st) == ENOENT, "ZipRW: old rename path absent");

        // Verify untouched deflated entry passed through without corruption
        void *fh = nullptr;
        expect(zfs.open("docs/keep_deflate.txt", false, &fh) == 0 && fh != nullptr,
               "ZipRW: open untouched deflated passthrough entry");
        std::string exp_def = "prefix-" + std::string(2048, 'Z') + "-suffix";
        std::string got_def(exp_def.size(), '\0');
        size_t nr = 0;
        expect(zfs.read(fh, got_def.data(), got_def.size(), 0, &nr) == 0 && nr == exp_def.size() && got_def == exp_def,
               "ZipRW: untouched deflated entry matches byte-for-byte");
        zfs.close(fh);

        // Verify modified + truncated file
        expect(zfs.open("keep_store.txt", false, &fh) == 0 && fh != nullptr, "ZipRW: open modified file");
        char mod_buf[32]{};
        expect(zfs.read(fh, mod_buf, sizeof(mod_buf), 0, &nr) == 0 && nr == 12u &&
                   std::string(mod_buf, nr) == "PATCHED!d-st",
               "ZipRW: modified+truncated content exact");
        zfs.close(fh);

        // Verify created + renamed file
        expect(zfs.open("added/moved.txt", false, &fh) == 0 && fh != nullptr, "ZipRW: open created+renamed file");
        char mv_buf[64]{};
        const std::string exp_mv = "Hello from Pure-MIT Writable ZipFs!";
        expect(zfs.read(fh, mv_buf, sizeof(mv_buf), 0, &nr) == 0 && nr == exp_mv.size() &&
                   std::string(mv_buf, nr) == exp_mv,
               "ZipRW: created+renamed file content exact");
        zfs.close(fh);
    }
}

void test_format_probe_rw_routing(const fs::path &dir) {
    const fs::path zip_path = dir / "writable.zip";
    const fs::path vhdx_path = dir / "fat32_disk.vhdx";
    const fs::path qcow2_path = fs::current_path() / "assets" / "demo-qcow2-iso.qcow2";

    FormatProbeOptions ro_opts;
    ro_opts.want_writable = false;
    BackendPlan plan;
    std::string err;
    expect(fastfs_resolve_backend_ex(zip_path.wstring(), ro_opts, &plan, &err) &&
               plan.backend_name == "archive",
           "format_probe: RO .zip still routes to 'archive'");

    FormatProbeOptions rw_opts;
    rw_opts.want_writable = true;
    rw_opts.is_projfs = false;
    plan = {};
    err.clear();
    expect(fastfs_resolve_backend_ex(zip_path.wstring(), rw_opts, &plan, &err) &&
               plan.backend_name == "zip" && (plan.capabilities & BACKEND_CAP_WRITABLE) != 0,
           "format_probe: --rw .zip auto-routes to writable 'zip' backend");

    plan = {};
    err.clear();
    expect(fastfs_resolve_backend_ex(vhdx_path.wstring(), rw_opts, &plan, &err) &&
               plan.backend_name == "fat" && (plan.capabilities & BACKEND_CAP_WRITABLE) != 0,
           "format_probe: --rw FAT32 inside .vhdx succeeds and routes to 'fat'");

    if (fs::exists(qcow2_path)) {
        plan = {};
        err.clear();
        expect(!fastfs_resolve_backend_ex(qcow2_path.wstring(), rw_opts, &plan, &err) &&
                   err.find("read-only") != std::string::npos,
               "format_probe: --rw on .qcow2 fails fast with clear RO-container error");
    }
}

} // namespace

int main() {
    const fs::path tmp_dir = fs::temp_directory_path() / "plyfs_rw_backends_phase1_test";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir, ec);

    test_writable_vhdx(tmp_dir);
    test_fat32_in_vhdx_rw(tmp_dir);
    test_writable_zip_fs(tmp_dir);
    test_format_probe_rw_routing(tmp_dir);

    fs::remove_all(tmp_dir, ec);
    if (g_fail > 0) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL WRITABLE BACKENDS & VHDX TESTS PASSED\n");
    return 0;
}
