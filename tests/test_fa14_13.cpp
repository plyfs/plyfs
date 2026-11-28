/**
 * @file test_fa14_13.cpp
 *
 * FA14.13 回归测试（Android 镜像一站式收口）：
 *   1. SparseBlockImagePort：RAW / FILL / DONT_CARE / CRC32 chunk、跨块非对齐读、截断 fail-closed；
 *   2. AndroidSuperBlockImagePort：LP Metadata v10 多 extent 逻辑分区，
 *      验证 Sparse -> super.img#part=system_a -> EROFS 与 super.img#part=2 -> Ext2；
 *   3. F2fsFs + f2fs-backend.dll：双 CP 版本择优、NAT 双拷贝 bitmap、EXTRA_ATTR、
 *      INLINE_DATA、INLINE_DENTRY、Direct/Indirect Node、稀疏块零洞、多槽长名、
 *      readlink、Sparse 封装挂载、EROFS 拒绝与 OverlayFs COW。
 */

#include "../src/backends/common/android_container.h"
#include "../src/backends/common/block_image_port.h"
#include "../src/backends/common/partition_container.h"
#include "../src/backends/erofs/erofs_fs.h"
#include "../src/backends/ext2/ext2_fs.h"
#include "../src/backends/f2fs/f2fs_fs.h"
#include "../src/backends/ntfs_backend.h"
#include "../src/unionfs/overlayfs.h"
#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

struct TestState {
    int checks = 0;
    int failures = 0;

    void check(const char *name, bool ok) {
        ++checks;
        if (!ok) {
            ++failures;
            std::printf("[FAIL] %s\n", name);
        } else {
            std::printf("[PASS] %s\n", name);
        }
        std::fflush(stdout);
    }
};

void wr16(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wr64(uint8_t *p, uint64_t v) noexcept {
    wr32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wr32(p + 4, static_cast<uint32_t>(v >> 32));
}

bool write_file_bytes(const std::wstring &path, const std::vector<uint8_t> &bytes) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const bool ok = fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
    fclose(fp);
    return ok;
}

std::vector<uint8_t> read_file_bytes(const std::wstring &path) {
    FILE *fp = _wfopen(path.c_str(), L"rb");
    if (!fp) return {};
    _fseeki64(fp, 0, SEEK_END);
    const long long sz = _ftelli64(fp);
    _fseeki64(fp, 0, SEEK_SET);
    std::vector<uint8_t> out;
    if (sz > 0) {
        out.resize(static_cast<size_t>(sz));
        if (fread(out.data(), 1, out.size(), fp) != out.size())
            out.clear();
    }
    fclose(fp);
    return out;
}

std::wstring executable_dir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L".";
    std::wstring p(buf, len);
    const size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

bool load_plugin_dll(const std::wstring &dll_path, HMODULE *out_mod) {
    HMODULE m = LoadLibraryW(dll_path.c_str());
    if (!m) return false;
    using InitFn = void (*)();
    auto fn = reinterpret_cast<InitFn>(GetProcAddress(m, "vfsbridge_plugin_init"));
    if (!fn) {
        FreeLibrary(m);
        return false;
    }
    fn();
    if (out_mod) *out_mod = m;
    return true;
}

// 把 raw 镜像打包为 Android Sparse：如果 raw 中出现全 0 块（blk_sz=4096）自动编码为 DONT_CARE，
// 验证零块自动压缩与 RAW 混合
std::vector<uint8_t> encode_android_sparse(const std::vector<uint8_t> &raw) {
    constexpr uint32_t kBlk = 4096u;
    const uint32_t total_blks = static_cast<uint32_t>((raw.size() + kBlk - 1u) / kBlk);
    std::vector<uint8_t> out(28, 0);
    std::vector<uint8_t> body;

    uint32_t chunks = 0;
    for (uint32_t i = 0; i < total_blks;) {
        auto is_zero_blk = [&](uint32_t bi) {
            const size_t off = static_cast<size_t>(bi) * kBlk;
            for (size_t k = 0; k < kBlk && off + k < raw.size(); ++k) {
                if (raw[off + k] != 0) return false;
            }
            return true;
        };
        const bool z = is_zero_blk(i);
        uint32_t j = i + 1;
        while (j < total_blks && is_zero_blk(j) == z)
            ++j;
        const uint32_t cnt = j - i;
        uint8_t ch[12] = {};
        if (z) {
            wr16(ch + 0, 0xCAC3u); // DONT_CARE
            wr32(ch + 4, cnt);
            wr32(ch + 8, 12u);
            body.insert(body.end(), ch, ch + 12);
        } else {
            wr16(ch + 0, 0xCAC1u); // RAW
            wr32(ch + 4, cnt);
            wr32(ch + 8, 12u + cnt * kBlk);
            body.insert(body.end(), ch, ch + 12);
            const size_t start = static_cast<size_t>(i) * kBlk;
            const size_t need = static_cast<size_t>(cnt) * kBlk;
            const size_t old_sz = body.size();
            body.resize(old_sz + need, 0);
            const size_t avail = std::min(need, raw.size() - start);
            std::memcpy(body.data() + old_sz, raw.data() + start, avail);
        }
        ++chunks;
        i = j;
    }

    wr32(out.data() + 0, 0xED26FF3Au);
    wr16(out.data() + 4, 1);
    wr16(out.data() + 8, 28);
    wr16(out.data() + 10, 12);
    wr32(out.data() + 12, kBlk);
    wr32(out.data() + 16, total_blks);
    wr32(out.data() + 20, chunks);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

// 构造包含 RAW / FILL / DONT_CARE / CRC32 的手工 Sparse 测试夹具（3 blocks = 12288B）
std::vector<uint8_t> build_mixed_sparse_fixture() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> out(28, 0);
    wr32(out.data() + 0, 0xED26FF3Au);
    wr16(out.data() + 4, 1);
    wr16(out.data() + 8, 28);
    wr16(out.data() + 10, 12);
    wr32(out.data() + 12, kBlk);
    wr32(out.data() + 16, 4); // 16384B
    wr32(out.data() + 20, 4); // 4 chunks

    // Chunk 0: RAW (1 blk)
    {
        uint8_t ch[12] = {};
        wr16(ch, 0xCAC1u);
        wr32(ch + 4, 1);
        wr32(ch + 8, 12u + kBlk);
        out.insert(out.end(), ch, ch + 12);
        std::vector<uint8_t> blk(kBlk, 0xAB);
        out.insert(out.end(), blk.begin(), blk.end());
    }
    // Chunk 1: FILL 0x44332211 (2 blks -> bytes 11 22 33 44 repeating)
    {
        uint8_t ch[16] = {};
        wr16(ch, 0xCAC2u);
        wr32(ch + 4, 2);
        wr32(ch + 8, 16u);
        ch[12] = 0x11; ch[13] = 0x22; ch[14] = 0x33; ch[15] = 0x44;
        out.insert(out.end(), ch, ch + 16);
    }
    // Chunk 2: DONT_CARE (1 blk)
    {
        uint8_t ch[12] = {};
        wr16(ch, 0xCAC3u);
        wr32(ch + 4, 1);
        wr32(ch + 8, 12u);
        out.insert(out.end(), ch, ch + 12);
    }
    // Chunk 3: CRC32 (0 blks)
    {
        uint8_t ch[16] = {};
        wr16(ch, 0xCAC4u);
        wr32(ch + 4, 0);
        wr32(ch + 8, 16u);
        wr32(ch + 12, 0x12345678u);
        out.insert(out.end(), ch, ch + 16);
    }
    return out;
}

// 构造 EROFS 镜像 (来自 test_fa14_07 模式)
std::vector<uint8_t> build_erofs_bytes(const std::string &payload) {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> img(4u * kBlk, 0);
    uint8_t *sb = img.data() + 1024;
    wr32(sb + 0, 0xE0F5E1E2u);
    sb[12] = 12;
    wr16(sb + 14, 0);
    wr32(sb + 40, 1);

    uint8_t *meta = img.data() + kBlk;
    wr16(meta + 0, 0);
    wr16(meta + 4, 0040000u | 0555u);
    wr16(meta + 6, 2);
    wr32(meta + 8, 20);
    wr32(meta + 16, 2);

    uint8_t *n1 = meta + 32;
    wr16(n1 + 0, 4); // FLAT_INLINE
    wr16(n1 + 4, 0100000u | 0444u);
    wr16(n1 + 6, 1);
    wr32(n1 + 8, static_cast<uint32_t>(payload.size()));
    std::memcpy(meta + 64, payload.data(), payload.size());

    uint8_t *dir = img.data() + 2u * kBlk;
    wr64(dir + 0, 1);
    wr16(dir + 8, 12);
    dir[10] = 1;
    std::memcpy(dir + 12, "build.prop", 10);
    wr32(meta + 8, 22);
    return img;
}

// 构造 super.img：system_a 拆分为 2 个不连续 LINEAR extents (2blks + 2blks) + 1 个 ZERO extent (1blk)，
// userdata 为 Ext2 镜像
std::vector<uint8_t> build_super_img(const std::vector<uint8_t> &erofs_part,
                                     const std::vector<uint8_t> &ext2_part) {
    constexpr uint64_t kSec = 512ULL;
    // 数据区从 1 MiB (sector 2048) 开始：
    // [2048..2064): erofs half 0 (8 KiB = 16 sectors)
    // [2080..2096): erofs half 1 (8 KiB = 16 sectors)
    // [2200..2200+ext2_secs): ext2 userdata
    const uint64_t erofs_sec0 = 2048ULL;
    const uint64_t erofs_sec1 = 2080ULL;
    const uint64_t ext2_sec = 2200ULL;
    const uint64_t ext2_secs = (ext2_part.size() + kSec - 1ULL) / kSec;
    const uint64_t total_sz = (ext2_sec + ext2_secs + 16ULL) * kSec;
    std::vector<uint8_t> img(static_cast<size_t>(total_sz), 0);

    // Geometry @ 4096
    uint8_t *geo = img.data() + 4096u;
    wr32(geo + 0, 0x616C4467u);
    wr32(geo + 4, 52u);
    wr32(geo + 40, 65536u);
    wr32(geo + 44, 2u);
    wr32(geo + 48, 4096u);

    // Metadata tables
    // Partitions: 2 * 52B = 104B
    // Extents: 4 * 24B = 96B (system_a: LINEAR(16s) + LINEAR(16s) + ZERO(8s), userdata: LINEAR(ext2_secs))
    std::vector<uint8_t> tables(104u + 96u, 0);
    // Partition 0: system_a -> first_extent=0, num_extents=3
    std::memcpy(tables.data(), "system_a", 8);
    wr32(tables.data() + 40, 0u);
    wr32(tables.data() + 44, 3u);
    // Partition 1: userdata -> first_extent=3, num_extents=1
    std::memcpy(tables.data() + 52u, "userdata", 8);
    wr32(tables.data() + 52u + 40, 3u);
    wr32(tables.data() + 52u + 44, 1u);

    uint8_t *e0 = tables.data() + 104u;
    wr64(e0 + 0, 16ULL); wr32(e0 + 8, 0u); wr64(e0 + 12, erofs_sec0);
    uint8_t *e1 = e0 + 24u;
    wr64(e1 + 0, 16ULL); wr32(e1 + 8, 0u); wr64(e1 + 12, erofs_sec1);
    uint8_t *e2 = e0 + 48u;
    wr64(e2 + 0, 8ULL);  wr32(e2 + 8, 1u); wr64(e2 + 12, 0ULL); // ZERO extent
    uint8_t *e3 = e0 + 72u;
    wr64(e3 + 0, ext2_secs); wr32(e3 + 8, 0u); wr64(e3 + 12, ext2_sec);

    uint8_t *hdr = img.data() + 12288u;
    wr32(hdr + 0, 0x414C5030u);
    wr16(hdr + 4, 10u);
    wr16(hdr + 6, 0u);
    wr32(hdr + 8, 128u);
    wr32(hdr + 44, static_cast<uint32_t>(tables.size()));
    wr32(hdr + 80, 0u);
    wr32(hdr + 84, 2u);
    wr32(hdr + 88, 52u);
    wr32(hdr + 92, 104u);
    wr32(hdr + 96, 4u);
    wr32(hdr + 100, 24u);
    std::memcpy(img.data() + 12288u + 128u, tables.data(), tables.size());

    // Copy erofs split halves & ext2 partition
    std::memcpy(img.data() + erofs_sec0 * kSec, erofs_part.data(), 8192u);
    std::memcpy(img.data() + erofs_sec1 * kSec, erofs_part.data() + 8192u, 8192u);
    std::memcpy(img.data() + ext2_sec * kSec, ext2_part.data(), ext2_part.size());
    return img;
}

// 构造完整 F2FS 测试镜像：
//   - 双 CP (pack 0 ver=1, pack 1 ver=2 @ blk 513)，NAT bitmap 选中 Set 1
//   - root (ino 3): 普通 dentry 块（含多槽长名 + inline.txt + sub_inline + indirect.bin + sym_link）
//   - inline.txt (ino 4): EXTRA_ATTR (extra_isize=36) + INLINE_DATA
//   - sub_inline (ino 5): INLINE_DENTRY -> nested.txt (ino 6, inline)
//   - indirect.bin (ino 7): i_addr[0]=blkA, i_addr[1]=0(hole), i_nid[0] DirectNode, i_nid[2] IndirectNode
//   - sym_link (ino 8): inline symlink -> "sub_inline/nested.txt"
std::vector<uint8_t> build_f2fs_test_image(const std::string &inline_txt,
                                           const std::string &nested_txt,
                                           const std::string &sym_target) {
    constexpr uint32_t kBlk = 4096u;
    constexpr uint32_t kTotalBlks = 2100u;
    std::vector<uint8_t> img(kTotalBlks * kBlk, 0);
    auto blk = [&](uint32_t idx) -> uint8_t * { return img.data() + static_cast<size_t>(idx) * kBlk; };

    // Superblock at offset 1024
    uint8_t *sb = img.data() + 1024u;
    wr32(sb + 0, 0xF2F52010u);
    wr16(sb + 4, 1);
    wr32(sb + 8, 9);   // log_sectorsize
    wr32(sb + 12, 3);  // log_sectors_per_block
    wr32(sb + 16, 12); // log_blocksize = 4096
    wr32(sb + 20, 9);  // log_blocks_per_seg = 512
    wr32(sb + 56, 2);  // segment_count_sit = 2
    wr32(sb + 60, 2);  // segment_count_nat = 2 (Set 0 + Set 1)
    wr32(sb + 76, 1);  // cp_blkaddr = 1
    wr32(sb + 84, 1025); // nat_blkaddr = 1025
    wr32(sb + 88, 0);  // ssa_blkaddr
    wr32(sb + 92, 2049); // main_blkaddr = 2049
    wr32(sb + 96, 3);  // root_ino = 3

    // CP Pack 0 @ blk 1 (ver=1), CP Pack 1 @ blk 513 (ver=2, nat_ver_bitmap bit0 = 1 -> Set 1!)
    wr64(blk(1) + 0, 1ULL);
    uint8_t *cp1 = blk(513);
    wr64(cp1 + 0, 2ULL);
    wr32(cp1 + 156, 4u); // sit_ver_bitmap_bytesize = 4
    wr32(cp1 + 160, 4u); // nat_ver_bitmap_bytesize = 4
    cp1[192 + 4] = 0x01u; // nat_blk_idx 0 -> Set 1 (1025 + 512 = 1537)

    uint8_t *nat = blk(1537);
    auto set_nat = [&](uint32_t nid, uint32_t ino, uint32_t baddr) {
        uint8_t *e = nat + static_cast<size_t>(nid) * 9u;
        wr32(e + 1, ino);
        wr32(e + 5, baddr);
    };
    set_nat(3, 3, 2050);   // root dir inode
    set_nat(4, 4, 2052);   // inline.txt
    set_nat(5, 5, 2053);   // sub_inline
    set_nat(6, 6, 2054);   // nested.txt
    set_nat(7, 7, 2055);   // indirect.bin
    set_nat(8, 8, 2059);   // sym_link
    set_nat(9, 7, 2057);   // indirect.bin direct node (i_nid[0])
    set_nat(10, 7, 2060);  // indirect.bin indirect node (i_nid[2])
    set_nat(11, 7, 2061);  // indirect.bin level-1 dnode under i_nid[2]
    set_nat(12, 12, 2063); // long_name_file inode

    auto set_dentry_entry = [](uint8_t *bitmap, uint8_t *dentries, uint8_t *filenames,
                               uint32_t slot, uint32_t ino, const std::string &name, uint8_t ft) {
        const uint32_t slots = (static_cast<uint32_t>(name.size()) + 7u) / 8u;
        for (uint32_t k = 0; k < slots; ++k) {
            const uint32_t s = slot + k;
            bitmap[s >> 3] |= static_cast<uint8_t>(1u << (s & 7u));
        }
        uint8_t *de = dentries + static_cast<size_t>(slot) * 11u;
        wr32(de + 4, ino);
        wr16(de + 8, static_cast<uint16_t>(name.size()));
        de[10] = ft;
        std::memcpy(filenames + static_cast<size_t>(slot) * 8u, name.data(), name.size());
    };

    // ino 3: root dir (normal dentry block @ 2051)
    {
        uint8_t *ri = blk(2050);
        wr16(ri + 0, 0040555u);
        wr32(ri + 12, 2);
        wr64(ri + 16, kBlk);
        wr32(ri + 360, 2051u); // i_addr[0] -> 2051

        uint8_t *db = blk(2051);
        uint8_t *bm = db;
        uint8_t *des = db + 30u;
        uint8_t *fns = des + 214u * 11u;
        set_dentry_entry(bm, des, fns, 0, 4, "inline.txt", 1);
        set_dentry_entry(bm, des, fns, 2, 5, "sub_inline", 2);
        set_dentry_entry(bm, des, fns, 4, 7, "indirect.bin", 1);
        set_dentry_entry(bm, des, fns, 6, 8, "sym_link", 7);
        set_dentry_entry(bm, des, fns, 8, 12, "long_android_f2fs_config.json", 1);
    }

    // ino 4: inline.txt (EXTRA_ATTR extra_isize=36 + INLINE_DATA)
    {
        uint8_t *fi = blk(2052);
        wr16(fi + 0, 0100444u);
        fi[3] = 0x20u | 0x02u; // EXTRA_ATTR | INLINE_DATA
        wr32(fi + 12, 1);
        wr64(fi + 16, inline_txt.size());
        wr16(fi + 360, 36u); // i_extra_isize = 36
        std::memcpy(fi + 360 + 36 + 4, inline_txt.data(), inline_txt.size());
    }

    // ino 5: sub_inline (INLINE_DENTRY)
    {
        uint8_t *di = blk(2053);
        wr16(di + 0, 0040555u);
        di[3] = 0x04u; // INLINE_DENTRY
        wr32(di + 12, 2);
        wr64(di + 16, 3688u);
        constexpr uint32_t nr = (3688u * 8u) / (19u * 8u + 1u); // 192
        constexpr size_t bm_sz = (nr + 7u) / 8u;
        constexpr size_t rsvd = 3688u - (bm_sz + nr * 19u);
        uint8_t *base = di + 364u;
        set_dentry_entry(base, base + bm_sz + rsvd, base + bm_sz + rsvd + nr * 11u,
                         0, 6, "nested.txt", 1);
    }

    // ino 6: nested.txt (INLINE_DATA)
    {
        uint8_t *ni = blk(2054);
        wr16(ni + 0, 0100444u);
        ni[3] = 0x02u;
        wr32(ni + 12, 1);
        wr64(ni + 16, nested_txt.size());
        std::memcpy(ni + 364u, nested_txt.data(), nested_txt.size());
    }

    // ino 7: indirect.bin
    // blk idx 0 -> 2056 ('X'), blk idx 1 -> 0 (hole),
    // blk idx 923 (first slot of i_nid[0]=9) -> 2058 ('Y'),
    // blk idx 923 + 2*1018 (first slot of i_nid[2]=10 -> dnode 11 -> slot 0) -> 2062 ('Z')
    {
        uint8_t *ii = blk(2055);
        wr16(ii + 0, 0100444u);
        wr32(ii + 12, 1);
        const uint64_t deep_blk = 923ULL + 2ULL * 1018ULL;
        wr64(ii + 16, (deep_blk + 1ULL) * kBlk);
        wr32(ii + 360, 2056u);       // i_addr[0]
        wr32(ii + 4052 + 0, 9u);     // i_nid[0]
        wr32(ii + 4052 + 8, 10u);    // i_nid[2] (indirect)

        std::memset(blk(2056), 'X', kBlk);
        wr32(blk(2057), 2058u);
        std::memset(blk(2058), 'Y', kBlk);
        wr32(blk(2060), 11u);
        wr32(blk(2061), 2062u);
        std::memset(blk(2062), 'Z', kBlk);
    }

    // ino 8: sym_link (INLINE_DATA symlink)
    {
        uint8_t *si = blk(2059);
        wr16(si + 0, 0120777u);
        si[3] = 0x02u;
        wr32(si + 12, 1);
        wr64(si + 16, sym_target.size());
        std::memcpy(si + 364u, sym_target.data(), sym_target.size());
    }

    // ino 12: long_android_f2fs_config.json (INLINE_DATA)
    {
        const std::string cfg = "{\"android\":true}";
        uint8_t *ci = blk(2063);
        wr16(ci + 0, 0100444u);
        ci[3] = 0x02u;
        wr32(ci + 12, 1);
        wr64(ci + 16, cfg.size());
        std::memcpy(ci + 364u, cfg.data(), cfg.size());
    }

    return img;
}

} // namespace

int main() {
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa14_13_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    const std::wstring mixed_sparse_path = work_dir + L"\\mixed.simg";
    const std::wstring trunc_sparse_path = work_dir + L"\\trunc.simg";
    const std::wstring super_simg_path = work_dir + L"\\super.simg";
    const std::wstring f2fs_simg_path = work_dir + L"\\userdata.f2fs.simg";
    const std::wstring ext2_tmp_path = work_dir + L"\\tmp_ext2.img";
    const std::wstring upper_dir = work_dir + L"\\upper_f2fs";
    CreateDirectoryW(upper_dir.c_str(), nullptr);

    // 1. Sparse 混合 chunk 与边界校验
    std::vector<uint8_t> mixed = build_mixed_sparse_fixture();
    st.check("构造混合 Sparse 测试镜像 (RAW+FILL+DONT_CARE+CRC32)",
             write_file_bytes(mixed_sparse_path, mixed));
    {
        auto raw_port = std::make_unique<unionfs_backends::FileBlockImagePort>(mixed_sparse_path, true);
        unionfs_backends::SparseBlockImagePort sp(std::move(raw_port));
        std::vector<uint8_t> got(10, 0);
        // 跨越 RAW 尾 4B (4092..4096) 与 FILL 首 6B (4096..4102 -> 11 22 33 44 11 22)
        const bool ok1 = sp.is_open() && sp.size() == 16384ULL &&
                         sp.pread(got.data(), 10, 4092ULL) &&
                         got[0] == 0xAB && got[3] == 0xAB &&
                         got[4] == 0x11 && got[5] == 0x22 &&
                         got[6] == 0x33 && got[7] == 0x44 &&
                         got[8] == 0x11 && got[9] == 0x22;
        uint8_t zbuf[16] = {};
        std::memset(zbuf, 0xFF, sizeof(zbuf));
        const bool ok2 = sp.pread(zbuf, sizeof(zbuf), 3ULL * 4096ULL) &&
                         std::all_of(zbuf, zbuf + 16, [](uint8_t b) { return b == 0; });
        st.check("SparseBlockImagePort 跨 RAW/FILL/DONT_CARE 非对齐读取精确", ok1 && ok2);

        std::vector<uint8_t> trunc(mixed.begin(), mixed.begin() + 500);
        write_file_bytes(trunc_sparse_path, trunc);
        auto tport = std::make_unique<unionfs_backends::FileBlockImagePort>(trunc_sparse_path, true);
        unionfs_backends::SparseBlockImagePort tsp(std::move(tport));
        st.check("截断 Sparse 镜像 fail-closed 拒绝", !tsp.is_open());
    }

    // 2. Sparse -> super.img -> EROFS (#part=system_a) & Ext2 (#part=2)
    const std::string erofs_prop = "ro.build.version.release=15\n";
    std::vector<uint8_t> erofs_bytes = build_erofs_bytes(erofs_prop);
    {
        ext2_backend::Ext2Fs::format_image(ext2_tmp_path, 2ull * 1024ull * 1024ull, "USERDATA");
        auto ep = std::make_unique<unionfs_backends::FileBlockImagePort>(ext2_tmp_path, false);
        ext2_backend::Ext2Fs e2(std::move(ep));
        void *fh = nullptr;
        if (e2.is_loaded() && e2.create("/hello.txt", 0644, &fh) == 0) {
            size_t bw = 0;
            e2.write(fh, "ext2-in-super", 13, 0, &bw);
            e2.close(fh);
        }
    }
    std::vector<uint8_t> ext2_bytes = read_file_bytes(ext2_tmp_path);
    DeleteFileW(ext2_tmp_path.c_str());

    std::vector<uint8_t> super_raw = build_super_img(erofs_bytes, ext2_bytes);
    std::vector<uint8_t> super_simg = encode_android_sparse(super_raw);
    st.check("构造 Sparse 封装 super.img (多 extent system_a + userdata)",
             write_file_bytes(super_simg_path, super_simg));

    {
        auto p_sys = unionfs_backends::open_block_container(super_simg_path + L"#part=system_a", true);
        erofs_backend::ErofsFs efs(std::move(p_sys));
        void *fh = nullptr;
        char buf[64] = {};
        size_t br = 0;
        const bool ok_sys = efs.is_loaded() && efs.open("build.prop", false, &fh) == 0 &&
                            efs.read(fh, buf, sizeof(buf), 0, &br) == 0 &&
                            std::string(buf, br) == erofs_prop;
        if (fh) efs.close(fh);

        auto p_ud = unionfs_backends::open_block_container(super_simg_path + L"#part=2", true);
        ext2_backend::Ext2Fs e2(std::move(p_ud));
        void *fh2 = nullptr;
        char buf2[64] = {};
        size_t br2 = 0;
        const bool ok_ud = e2.is_loaded() && e2.open("/hello.txt", false, &fh2) == 0 &&
                           e2.read(fh2, buf2, sizeof(buf2), 0, &br2) == 0 &&
                           std::string(buf2, br2) == "ext2-in-super";
        if (fh2) e2.close(fh2);

        st.check("Sparse -> super.img#part=system_a (EROFS) 与 #part=2 (Ext2) 链式挂载一致",
                 ok_sys && ok_ud);
    }

    // 3. F2FS + f2fs-backend.dll + OverlayFs COW
    const std::string f2fs_inline = "f2fs-extra-attr-inline-data-ok";
    const std::string f2fs_nested = "f2fs-inline-dentry-nested-ok";
    const std::string f2fs_sym = "sub_inline/nested.txt";
    std::vector<uint8_t> f2fs_raw = build_f2fs_test_image(f2fs_inline, f2fs_nested, f2fs_sym);
    std::vector<uint8_t> f2fs_simg = encode_android_sparse(f2fs_raw);
    st.check("构造 F2FS (双 CP + NAT 位图 + Sparse) 测试镜像",
             write_file_bytes(f2fs_simg_path, f2fs_simg));

    const std::wstring plugins_dir = executable_dir() + L"\\plugins";
    HMODULE f2fs_mod = nullptr;
    st.check("加载 f2fs-backend.dll",
             load_plugin_dll(plugins_dir + L"\\f2fs-backend.dll", &f2fs_mod));

    if (f2fs_mod) {
        BackendDescriptor desc{};
        st.check("F2FS probe_path 正确识别 Sparse F2FS 镜像并拒绝非 F2FS",
                 vfsbridge_find_backend_desc("f2fs", &desc) && desc.probe_path &&
                     desc.probe_path(f2fs_simg_path) &&
                     !desc.probe_path(mixed_sparse_path));

        auto raw_f2fs_port = unionfs_backends::open_block_container(f2fs_simg_path, true);
        f2fs_backend::F2fsFs raw_f2fs(std::move(raw_f2fs_port));
        std::vector<plyfs::PosixDirEntry> root_entries;
        std::string sym_got;
        st.check("F2FS readdir 命中多槽长名与 readlink 一致",
                 raw_f2fs.is_loaded() &&
                     raw_f2fs.readdir("", &root_entries) == 0 && root_entries.size() == 5 &&
                     [&]() {
                         for (const auto &e : root_entries) {
                             if (e.name == "long_android_f2fs_config.json") return true;
                         }
                         return false;
                     }() &&
                     raw_f2fs.readlink("sym_link", &sym_got) == 0 && sym_got == f2fs_sym);

        // Indirect Node + Sparse Hole 检查
        {
            void *ifh = nullptr;
            char b0[16] = {}, b1[16] = {}, b_dir[16] = {}, b_ind[16] = {};
            size_t g0 = 0, g1 = 0, gd = 0, gi = 0;
            const uint64_t off_dir = 923ULL * 4096ULL;
            const uint64_t off_ind = (923ULL + 2ULL * 1018ULL) * 4096ULL;
            const bool ok_ind = raw_f2fs.open("indirect.bin", false, &ifh) == 0 &&
                                raw_f2fs.read(ifh, b0, 16, 0, &g0) == 0 &&
                                raw_f2fs.read(ifh, b1, 16, 4096ULL, &g1) == 0 &&
                                raw_f2fs.read(ifh, b_dir, 16, off_dir, &gd) == 0 &&
                                raw_f2fs.read(ifh, b_ind, 16, off_ind, &gi) == 0 &&
                                b0[0] == 'X' && b1[0] == 0 && b_dir[0] == 'Y' && b_ind[0] == 'Z';
            if (ifh) raw_f2fs.close(ifh);
            st.check("F2FS Direct / Hole / DirectNode / IndirectNode 多级寻址精确", ok_ind);
        }

        auto bk = vfsbridge_create_backend_by_name("f2fs", f2fs_simg_path);
        FileHandle fh = nullptr;
        st.check("F2FS 插件实例 is_readonly()==true 且拒绝写 (EROFS)",
                 bk != nullptr && bk->is_readonly() &&
                     bk->create(L"x.txt", FILE_ATTRIBUTE_ARCHIVE, &fh) == EROFS);

        st.check("F2FS EXTRA_ATTR inline.txt 与 INLINE_DENTRY sub_inline\\nested.txt 读取一致",
                 [&]() {
                     FileHandle h1 = nullptr;
                     if (bk->open(L"inline.txt", &h1, false) != 0) return false;
                     char buf1[64] = {};
                     size_t br1 = 0;
                     const int r1 = bk->read(h1, buf1, sizeof(buf1), 0, &br1);
                     bk->close(h1);
                     if (r1 != 0 || std::string(buf1, br1) != f2fs_inline) return false;

                     FileHandle h2 = nullptr;
                     if (bk->open(L"sub_inline\\nested.txt", &h2, false) != 0) return false;
                     char buf2[64] = {};
                     size_t br2 = 0;
                     const int r2 = bk->read(h2, buf2, sizeof(buf2), 0, &br2);
                     bk->close(h2);
                     return r2 == 0 && std::string(buf2, br2) == f2fs_nested;
                 }());

        OverlayFs ovl(std::make_unique<NtfsBackend>(upper_dir), std::move(bk));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        st.check("OverlayFs(F2FS lower) 写入触发 COW 成功",
                 ovl.open(L"inline.txt", true, &oh, &out_layer) == 0 &&
                     out_layer == Layer::Upper);
        size_t bw = 0;
        ovl.write(oh, "F2FS-COW", 8, 0, &bw);
        ovl.close(oh, Layer::Upper);
        st.check("OverlayFs(F2FS lower) lookup 命中 Upper",
                 ovl.lookup(L"inline.txt").layer == Layer::Upper);
    }

    if (f2fs_mod) FreeLibrary(f2fs_mod);

    DeleteFileW((upper_dir + L"\\inline.txt").c_str());
    RemoveDirectoryW(upper_dir.c_str());
    DeleteFileW(mixed_sparse_path.c_str());
    DeleteFileW(trunc_sparse_path.c_str());
    DeleteFileW(super_simg_path.c_str());
    DeleteFileW(f2fs_simg_path.c_str());
    RemoveDirectoryW(work_dir.c_str());

    std::printf("test_fa14_13: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
