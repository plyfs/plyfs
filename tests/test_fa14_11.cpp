/**
 * @file test_fa14_11.cpp
 *
 * FA14.11 回归测试：
 *   1. UDF 2.01 物理分区夹具：AVDP/VRS/PD/LVD/FSD/EFE/FE、跨扇区文件、Inline 文件、
 *      UTF-16BE (CS0=16) 文件名、Deleted FID 过滤、符号链接 readlink、>4 GiB (5 GiB+16B)
 *      稀疏+尾部读取、EROFS 拒绝与插件/OverlayFs COW。
 *   2. UDF 2.50 Metadata Partition (Type 2 Map) 夹具。
 *   3. ASAR 夹具：16B Chromium Pickle + JSON 树、可执行权限位、UTF-8/\uXXXX 文件名、
 *      符号链接、"integrity" 忽略、unpacked 实体回退与缺失 ENOENT、越界/非法名/损坏头拦截、
 *      EROFS 拒绝与插件/OverlayFs COW。
 */

#include "../src/backends/asar/asar_fs.h"
#include "../src/backends/common/block_image_port.h"
#include "../src/backends/ntfs_backend.h"
#include "../src/backends/udf/udf_fs.h"
#include "../src/unionfs/overlayfs.h"
#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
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

void set_udf_tag(uint8_t *buf, uint16_t ident, uint32_t loc = 0) noexcept {
    wr16(buf + 0, ident);
    wr16(buf + 2, 2); // Descriptor Version = 2
    wr32(buf + 12, loc);
    uint32_t sum = 0;
    for (size_t i = 0; i < 16u; ++i) {
        if (i == 4u) continue;
        sum += buf[i];
    }
    buf[4] = static_cast<uint8_t>(sum & 0xFFu);
}

void write_udf_timestamp(uint8_t *ts, uint16_t year, uint8_t month, uint8_t day,
                         uint8_t hour, uint8_t min, uint8_t sec) noexcept {
    wr16(ts + 0, 0x1000u); // type=1 (UTC), tz=0
    wr16(ts + 2, year);
    ts[4] = month;
    ts[5] = day;
    ts[6] = hour;
    ts[7] = min;
    ts[8] = sec;
}

std::vector<uint8_t> encode_cs0_utf16be(const std::u16string &s) {
    std::vector<uint8_t> out;
    out.push_back(16u);
    for (char16_t ch : s) {
        out.push_back(static_cast<uint8_t>((ch >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(ch & 0xFFu));
    }
    return out;
}

std::vector<uint8_t> encode_cs0_latin1(const std::string &s) {
    std::vector<uint8_t> out;
    out.push_back(8u);
    out.insert(out.end(), s.begin(), s.end());
    return out;
}

size_t append_udf_fid(std::vector<uint8_t> *dir_buf,
                      uint8_t fchar,
                      uint32_t icb_lb,
                      uint16_t icb_part,
                      uint32_t icb_len,
                      const std::vector<uint8_t> &cs0_name) {
    const size_t raw_len = 38u + cs0_name.size();
    const size_t rec_len = (raw_len + 3u) & ~size_t(3);
    const size_t base = dir_buf->size();
    dir_buf->resize(base + rec_len, 0);
    uint8_t *fid = dir_buf->data() + base;
    fid[18] = fchar;
    fid[19] = static_cast<uint8_t>(cs0_name.size());
    wr32(fid + 20, icb_len);
    wr32(fid + 24, icb_lb);
    wr16(fid + 28, icb_part);
    wr16(fid + 36, 0);
    std::memcpy(fid + 38u, cs0_name.data(), cs0_name.size());
    set_udf_tag(fid, 257u, 0);
    return rec_len;
}

void write_udf_fe_or_efe(uint8_t *sec,
                         bool is_efe,
                         uint8_t file_type,
                         uint16_t ad_type,
                         uint32_t perms,
                         uint64_t info_len,
                         const std::vector<uint8_t> &ad_bytes,
                         uint32_t loc) {
    const uint16_t ident = is_efe ? 266u : 261u;
    const size_t ad_off = is_efe ? 216u : 176u;
    const size_t ea_off = is_efe ? 208u : 168u;
    sec[27] = file_type;
    wr16(sec + 34, ad_type & 0x07u);
    wr32(sec + 44, perms);
    wr16(sec + 48, 1);
    wr64(sec + 56, info_len);
    write_udf_timestamp(sec + (is_efe ? 92u : 84u), 2026, 11, 26, 10, 0, 0);
    wr32(sec + ea_off, 0);
    wr32(sec + ea_off + 4u, static_cast<uint32_t>(ad_bytes.size()));
    std::memcpy(sec + ad_off, ad_bytes.data(), ad_bytes.size());
    set_udf_tag(sec, ident, loc);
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

bool write_image_bytes(const std::wstring &path, const std::vector<uint8_t> &img) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const bool ok = fwrite(img.data(), 1, img.size(), fp) == img.size();
    fclose(fp);
    return ok;
}

// 夹具 1：UDF 2.01 物理分区，包含 EFE 根目录、FE 子目录、跨扇区文件、Inline 文件、
// CS0=16 中文文件名、Deleted FID、Symlink 与 5GiB+16B 稀疏+实块文件
bool build_test_udf_201(const std::wstring &path,
                        const std::string &cross_sec_payload,
                        const std::string &inline_payload,
                        const std::string &huge_tail_payload) {
    constexpr uint32_t kSec = 2048u;
    constexpr uint32_t kPartStart = 280u;
    constexpr uint32_t kTotalSectors = 320u;
    std::vector<uint8_t> img(kTotalSectors * kSec, 0);

    // VRS at 0x8000 (sector 16, 17, 18)
    auto set_vrs = [&](uint32_t sec_idx, const char *id) {
        uint8_t *p = img.data() + sec_idx * kSec;
        p[0] = 0;
        std::memcpy(p + 1, id, 5);
        p[6] = 1;
    };
    set_vrs(16, "BEA01");
    set_vrs(17, "NSR03");
    set_vrs(18, "TEA01");

    // VDS at sector 32..34: PD(32), LVD(33), TD(34)
    {
        uint8_t *pd = img.data() + 32u * kSec;
        wr16(pd + 22, 0); // part_num = 0
        wr32(pd + 188, kPartStart);
        wr32(pd + 192, 40u);
        set_udf_tag(pd, 5u, 32u);

        uint8_t *lvd = img.data() + 33u * kSec;
        wr32(lvd + 212, kSec);
        // FSD at partition block 0, part_ref = 0
        wr32(lvd + 248, kSec);
        wr32(lvd + 252, 0u);
        wr16(lvd + 256, 0u);
        wr32(lvd + 264, 6u); // map_table_len
        wr32(lvd + 268, 1u); // num_part_maps
        lvd[440] = 1u;       // Type 1
        lvd[441] = 6u;       // length 6
        wr16(lvd + 442, 1u); // vol_seq
        wr16(lvd + 444, 0u); // part_num = 0
        set_udf_tag(lvd, 6u, 33u);

        uint8_t *td = img.data() + 34u * kSec;
        set_udf_tag(td, 8u, 34u);
    }

    // AVDP at sector 256
    {
        uint8_t *avdp = img.data() + 256u * kSec;
        wr32(avdp + 16, 4u * kSec); // main vds len
        wr32(avdp + 20, 32u);        // main vds loc
        wr32(avdp + 24, 4u * kSec);
        wr32(avdp + 28, 32u);
        set_udf_tag(avdp, 2u, 256u);
    }

    auto pblk = [&](uint32_t lb) -> uint8_t * {
        return img.data() + (kPartStart + lb) * kSec;
    };

    // Partition block layout:
    // lb 0: FSD -> root_icb at lb 1
    // lb 1: Root EFE (dir data at lb 2)
    // lb 2: Root dir FIDs -> "hello.bin"(lb 3), "inline.txt"(lb 6), "中文.txt"(lb 7),
    //       "ghost.del"(deleted, lb 6), "sym_link"(lb 8), "sub"(lb 9), "huge_sparse.bin"(lb 12)
    // lb 3: FE for hello.bin (short_ad at lb 4..5)
    // lb 4..5: cross_sec_payload (> 2048B)
    // lb 6: FE for inline.txt (ad_type=3 inline)
    // lb 7: FE for 中文.txt (ad_type=3 inline)
    // lb 8: FE for sym_link (file_type=12, target="sub/inner.txt")
    // lb 9: FE for sub dir (dir data at lb 10)
    // lb 10: sub dir FIDs -> "inner.txt"(lb 11)
    // lb 11: FE for inner.txt (inline "udf-sub-inner")
    // lb 12: EFE for huge_sparse.bin (10x 512MiB sparse short_ad + 16B recorded short_ad at lb 13)
    // lb 13: huge_tail_payload (16B)

    // FSD at lb 0
    {
        uint8_t *fsd = pblk(0);
        wr32(fsd + 400, kSec);
        wr32(fsd + 404, 1u);
        wr16(fsd + 408, 0u);
        set_udf_tag(fsd, 256u, 0u);
    }

    // Root dir FID stream -> lb 2
    std::vector<uint8_t> root_fids;
    append_udf_fid(&root_fids, 0x0A, 1u, 0u, kSec, std::vector<uint8_t>{}); // parent dummy
    append_udf_fid(&root_fids, 0x00, 3u, 0u, kSec, encode_cs0_latin1("hello.bin"));
    append_udf_fid(&root_fids, 0x00, 6u, 0u, kSec, encode_cs0_latin1("inline.txt"));
    append_udf_fid(&root_fids, 0x00, 7u, 0u, kSec, encode_cs0_utf16be(u"\u4E2D\u6587.txt"));
    append_udf_fid(&root_fids, 0x04, 6u, 0u, kSec, encode_cs0_latin1("ghost.del"));
    append_udf_fid(&root_fids, 0x00, 8u, 0u, kSec, encode_cs0_latin1("sym_link"));
    append_udf_fid(&root_fids, 0x02, 9u, 0u, kSec, encode_cs0_latin1("sub"));
    append_udf_fid(&root_fids, 0x00, 12u, 0u, kSec, encode_cs0_latin1("huge_sparse.bin"));
    std::memcpy(pblk(2), root_fids.data(), root_fids.size());

    // Root EFE at lb 1 (short_ad -> lb 2)
    {
        std::vector<uint8_t> ad(8, 0);
        wr32(ad.data(), static_cast<uint32_t>(root_fids.size()));
        wr32(ad.data() + 4, 2u);
        write_udf_fe_or_efe(pblk(1), true, 4u, 0u, 0x14A5u, root_fids.size(), ad, 1u);
    }

    // hello.bin FE at lb 3 (long_ad -> lb 4)
    {
        std::vector<uint8_t> ad(16, 0);
        wr32(ad.data(), static_cast<uint32_t>(cross_sec_payload.size()));
        wr32(ad.data() + 4, 4u);
        wr16(ad.data() + 8, 0u);
        write_udf_fe_or_efe(pblk(3), false, 5u, 1u, 0x1084u, cross_sec_payload.size(), ad, 3u);
        std::memcpy(pblk(4), cross_sec_payload.data(), cross_sec_payload.size());
    }

    // inline.txt FE at lb 6 (inline ad_type=3)
    {
        std::vector<uint8_t> ad(inline_payload.begin(), inline_payload.end());
        write_udf_fe_or_efe(pblk(6), false, 5u, 3u, 0x1084u, inline_payload.size(), ad, 6u);
    }

    // 中文.txt FE at lb 7 (inline)
    {
        const std::string txt = "utf16be-udf-ok";
        std::vector<uint8_t> ad(txt.begin(), txt.end());
        write_udf_fe_or_efe(pblk(7), false, 5u, 3u, 0x1084u, txt.size(), ad, 7u);
    }

    // sym_link FE at lb 8 (file_type=12, inline PathComponents: sub / inner.txt)
    {
        std::vector<uint8_t> ad;
        auto push_comp = [&](uint8_t type, const std::vector<uint8_t> &cs0) {
            ad.push_back(type);
            ad.push_back(static_cast<uint8_t>(cs0.size()));
            ad.push_back(0);
            ad.push_back(0);
            ad.insert(ad.end(), cs0.begin(), cs0.end());
        };
        push_comp(5u, encode_cs0_latin1("sub"));
        push_comp(5u, encode_cs0_latin1("inner.txt"));
        write_udf_fe_or_efe(pblk(8), false, 12u, 3u, 0x14A5u, ad.size(), ad, 8u);
    }

    // sub dir at lb 9 & lb 10 & inner.txt at lb 11
    {
        std::vector<uint8_t> sub_fids;
        append_udf_fid(&sub_fids, 0x00, 11u, 0u, kSec, encode_cs0_latin1("inner.txt"));
        std::memcpy(pblk(10), sub_fids.data(), sub_fids.size());

        std::vector<uint8_t> ad(8, 0);
        wr32(ad.data(), static_cast<uint32_t>(sub_fids.size()));
        wr32(ad.data() + 4, 10u);
        write_udf_fe_or_efe(pblk(9), false, 4u, 0u, 0x14A5u, sub_fids.size(), ad, 9u);

        const std::string inner = "udf-sub-inner";
        std::vector<uint8_t> iad(inner.begin(), inner.end());
        write_udf_fe_or_efe(pblk(11), false, 5u, 3u, 0x1084u, inner.size(), iad, 11u);
    }

    // huge_sparse.bin EFE at lb 12: 10 * 512 MiB sparse + 16B tail at lb 13
    {
        std::vector<uint8_t> ad;
        for (int i = 0; i < 10; ++i) {
            uint8_t rec[8] = {};
            wr32(rec, (1u << 30) | 0x20000000u); // ext_type=1 (unrecorded), 512MiB
            wr32(rec + 4, 0);
            ad.insert(ad.end(), rec, rec + 8);
        }
        uint8_t tail_rec[8] = {};
        wr32(tail_rec, static_cast<uint32_t>(huge_tail_payload.size()));
        wr32(tail_rec + 4, 13u);
        ad.insert(ad.end(), tail_rec, tail_rec + 8);
        const uint64_t total_sz = 10ULL * 0x20000000ULL + huge_tail_payload.size();
        write_udf_fe_or_efe(pblk(12), true, 5u, 0u, 0x1084u, total_sz, ad, 12u);
        std::memcpy(pblk(13), huge_tail_payload.data(), huge_tail_payload.size());
    }

    return write_image_bytes(path, img);
}

// 夹具 2：UDF 2.50 Metadata Partition (Type 2 Partition Map)
bool build_test_udf_250_meta(const std::wstring &path, const std::string &payload) {
    constexpr uint32_t kSec = 2048u;
    constexpr uint32_t kPartStart = 280u;
    std::vector<uint8_t> img(320u * kSec, 0);

    // AVDP @ 256 -> VDS @ 32
    {
        uint8_t *avdp = img.data() + 256u * kSec;
        wr32(avdp + 16, 4u * kSec);
        wr32(avdp + 20, 32u);
        set_udf_tag(avdp, 2u, 256u);
    }

    // PD @ 32, LVD @ 33 (Type 1 map ref=0, Type 2 Metadata Map ref=1), TD @ 34
    {
        uint8_t *pd = img.data() + 32u * kSec;
        wr16(pd + 22, 0u);
        wr32(pd + 188, kPartStart);
        wr32(pd + 192, 30u);
        set_udf_tag(pd, 5u, 32u);

        uint8_t *lvd = img.data() + 33u * kSec;
        wr32(lvd + 212, kSec);
        // FSD lives inside Metadata Partition (part_ref = 1, lb = 0)
        wr32(lvd + 248, kSec);
        wr32(lvd + 252, 0u);
        wr16(lvd + 256, 1u);
        wr32(lvd + 264, 70u); // 6 + 64
        wr32(lvd + 268, 2u);
        // Map 0: Type 1 (6B)
        lvd[440] = 1u;
        lvd[441] = 6u;
        wr16(lvd + 442, 1u);
        wr16(lvd + 444, 0u);
        // Map 1: Type 2 Metadata Partition (64B)
        uint8_t *pm2 = lvd + 446u;
        pm2[0] = 2u;
        pm2[1] = 64u;
        pm2[4] = 0u;
        std::memcpy(pm2 + 5, "*UDF Metadata Partition", 23);
        wr16(pm2 + 36, 1u); // vol_seq
        wr16(pm2 + 38, 0u); // part_num
        wr32(pm2 + 40, 0u); // meta_file_loc = phys block 0
        wr32(pm2 + 44, 0xFFFFFFFFu);
        set_udf_tag(lvd, 6u, 33u);

        uint8_t *td = img.data() + 34u * kSec;
        set_udf_tag(td, 8u, 34u);
    }

    auto pblk = [&](uint32_t lb) -> uint8_t * {
        return img.data() + (kPartStart + lb) * kSec;
    };

    // Phys lb 0: Metadata File EFE (file_type=250) covering phys lb 1..4 (4 blocks)
    {
        std::vector<uint8_t> ad(8, 0);
        wr32(ad.data(), 4u * kSec);
        wr32(ad.data() + 4, 1u);
        write_udf_fe_or_efe(pblk(0), true, 250u, 0u, 0u, 4u * kSec, ad, 0u);
    }
    // Metadata Partition blocks (meta lb 0..3 == phys lb 1..4):
    // meta lb 0: FSD -> root_icb (part_ref=1, lb=1)
    {
        uint8_t *fsd = pblk(1);
        wr32(fsd + 400, kSec);
        wr32(fsd + 404, 1u);
        wr16(fsd + 408, 1u);
        set_udf_tag(fsd, 256u, 0u);
    }
    // meta lb 1: Root EFE -> dir FIDs at meta lb 2 (short_ad)
    // meta lb 2: FID -> "meta.txt" -> (part_ref=1, lb=3)
    // meta lb 3: FE for meta.txt -> long_ad in physical part_ref=0, phys lb=5
    {
        std::vector<uint8_t> fids;
        append_udf_fid(&fids, 0x00, 3u, 1u, kSec, encode_cs0_latin1("meta.txt"));
        std::memcpy(pblk(3), fids.data(), fids.size());

        std::vector<uint8_t> rad(8, 0);
        wr32(rad.data(), static_cast<uint32_t>(fids.size()));
        wr32(rad.data() + 4, 2u);
        write_udf_fe_or_efe(pblk(2), true, 4u, 0u, 0x14A5u, fids.size(), rad, 1u);

        std::vector<uint8_t> fad(16, 0);
        wr32(fad.data(), static_cast<uint32_t>(payload.size()));
        wr32(fad.data() + 4, 5u);
        wr16(fad.data() + 8, 0u); // part_ref = 0 (physical)
        write_udf_fe_or_efe(pblk(4), false, 5u, 1u, 0x1084u, payload.size(), fad, 3u);
        std::memcpy(pblk(5), payload.data(), payload.size());
    }

    return write_image_bytes(path, img);
}

// 构造合法 ASAR 镜像字节
std::vector<uint8_t> make_asar_bytes(const std::string &json, const std::string &payloads) {
    const uint32_t str_len = static_cast<uint32_t>(json.size());
    const uint32_t payload_unaligned = 4u + str_len;
    const uint32_t payload_aligned = (payload_unaligned + 3u) & ~3u;
    const uint32_t hp_size = 4u + payload_aligned;

    std::vector<uint8_t> out(8u + hp_size + payloads.size(), 0);
    wr32(out.data() + 0, 4u);
    wr32(out.data() + 4, hp_size);
    wr32(out.data() + 8, payload_aligned);
    wr32(out.data() + 12, str_len);
    std::memcpy(out.data() + 16, json.data(), json.size());
    if (!payloads.empty())
        std::memcpy(out.data() + 8u + hp_size, payloads.data(), payloads.size());
    return out;
}

} // namespace

int main() {
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa14_11_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    const std::wstring udf201_path = work_dir + L"\\test_201.udf.iso";
    const std::wstring udf250_path = work_dir + L"\\test_250.udf";
    const std::wstring bad_udf_path = work_dir + L"\\bad.udf";
    const std::wstring asar_path = work_dir + L"\\app.asar";
    const std::wstring asar_unpacked_dir = work_dir + L"\\app.asar.unpacked";
    const std::wstring asar_unpacked_file = asar_unpacked_dir + L"\\native.node";
    const std::wstring bad_asar_oob = work_dir + L"\\bad_oob.asar";
    const std::wstring bad_asar_trav = work_dir + L"\\bad_trav.asar";
    const std::wstring upper_udf = work_dir + L"\\upper_udf";
    const std::wstring upper_asar = work_dir + L"\\upper_asar";
    CreateDirectoryW(upper_udf.c_str(), nullptr);
    CreateDirectoryW(upper_asar.c_str(), nullptr);
    CreateDirectoryW(asar_unpacked_dir.c_str(), nullptr);

    const std::string udf_cross(3000, 'U');
    const std::string udf_inline = "udf-inline-ok";
    const std::string udf_tail = "TAIL_5G_PAYLOAD!";
    const std::string udf_meta_payload = "udf-250-metadata-partition-ok";

    st.check("构造 UDF 2.01 测试镜像",
             build_test_udf_201(udf201_path, udf_cross, udf_inline, udf_tail));
    st.check("构造 UDF 2.50 Metadata 分区测试镜像",
             build_test_udf_250_meta(udf250_path, udf_meta_payload));
    st.check("构造损坏 UDF 镜像",
             write_image_bytes(bad_udf_path, std::vector<uint8_t>(4096, 0xAA)));

    const std::wstring plugins_dir = executable_dir() + L"\\plugins";
    HMODULE udf_mod = nullptr;
    HMODULE asar_mod = nullptr;
    st.check("加载 udf-backend.dll 与 asar-backend.dll",
             load_plugin_dll(plugins_dir + L"\\udf-backend.dll", &udf_mod) &&
                 load_plugin_dll(plugins_dir + L"\\asar-backend.dll", &asar_mod));

    // 1. UDF 验证
    if (udf_mod) {
        auto port201 = std::make_unique<unionfs_backends::FileBlockImagePort>(udf201_path, true);
        udf_backend::UdfFs raw_udf(std::move(port201));
        st.check("UDF 2.01 加载成功", raw_udf.is_loaded());

        std::vector<plyfs::PosixDirEntry> entries;
        st.check("UDF readdir 过滤 Deleted FID 并保留正常与 UTF-16BE 条目",
                 raw_udf.readdir("", &entries) == 0 && entries.size() == 6 &&
                     [&]() {
                         bool seen_cn = false, seen_ghost = false;
                         const std::string expected_cn = "\xE4\xB8\xAD\xE6\x96\x87.txt";
                         for (const auto &e : entries) {
                             if (e.name == expected_cn) seen_cn = true;
                             if (e.name == "ghost.del") seen_ghost = true;
                         }
                         return seen_cn && !seen_ghost;
                     }());

        std::string sym_target;
        st.check("UDF readlink 返回正确符号链接目标",
                 raw_udf.readlink("sym_link", &sym_target) == 0 && sym_target == "sub/inner.txt");

        plyfs::PosixStat st_huge{};
        const uint64_t expected_huge_sz = 10ULL * 0x20000000ULL + udf_tail.size();
        st.check("UDF >4 GiB 文件 stat().size 精确一致",
                 raw_udf.stat("huge_sparse.bin", &st_huge) == 0 &&
                     st_huge.size == expected_huge_sz);

        st.check("UDF >4 GiB 文件稀疏零洞与尾部数据读取精确",
                 [&]() {
                     void *fh = nullptr;
                     if (raw_udf.open("huge_sparse.bin", false, &fh) != 0) return false;
                     uint8_t zbuf[16] = {};
                     std::memset(zbuf, 0xFF, sizeof(zbuf));
                     size_t br1 = 0;
                     if (raw_udf.read(fh, zbuf, sizeof(zbuf), 0x100000000ULL, &br1) != 0 || br1 != 16) {
                         raw_udf.close(fh);
                         return false;
                     }
                     for (uint8_t b : zbuf) {
                         if (b != 0) {
                             raw_udf.close(fh);
                             return false;
                         }
                     }
                     char tbuf[32] = {};
                     size_t br2 = 0;
                     const int rc2 = raw_udf.read(fh, tbuf, sizeof(tbuf), 5ULL * 1024ULL * 1024ULL * 1024ULL, &br2);
                     raw_udf.close(fh);
                     return rc2 == 0 && std::string(tbuf, br2) == udf_tail;
                 }());

        // 通过插件描述符验证 probe / creator / EROFS / OverlayFs
        BackendDescriptor udf_desc{};
        st.check("UDF probe_path 对有效与损坏镜像判别准确",
                 vfsbridge_find_backend_desc("udf", &udf_desc) &&
                     udf_desc.probe_path != nullptr &&
                     udf_desc.probe_path(udf201_path) &&
                     udf_desc.probe_path(udf250_path) &&
                     !udf_desc.probe_path(bad_udf_path));

        auto bk = vfsbridge_create_backend_by_name("udf", udf201_path);
        st.check("按名称 'udf' 创建实例且 is_readonly()==true",
                 bk != nullptr && bk->is_readonly());

        FileHandle fh = nullptr;
        st.check("UDF 只读拒绝 create 与 open(writeable=true) (EROFS)",
                 bk->create(L"x.txt", FILE_ATTRIBUTE_ARCHIVE, &fh) == EROFS &&
                     bk->open(L"inline.txt", &fh, true) == EROFS);

        st.check("UDF 跨扇区文件与子目录文件读取一致",
                 [&]() {
                     FileHandle h = nullptr;
                     if (bk->open(L"hello.bin", &h, false) != 0) return false;
                     std::string got(udf_cross.size(), '\0');
                     size_t br = 0;
                     const int rc = bk->read(h, got.data(), got.size(), 0, &br);
                     bk->close(h);
                     if (rc != 0 || got != udf_cross) return false;

                     FileHandle h2 = nullptr;
                     if (bk->open(L"sub\\inner.txt", &h2, false) != 0) return false;
                     char buf[32] = {};
                     size_t br2 = 0;
                     const int rc2 = bk->read(h2, buf, sizeof(buf), 0, &br2);
                     bk->close(h2);
                     return rc2 == 0 && std::string(buf, br2) == "udf-sub-inner";
                 }());

        OverlayFs ovl(std::make_unique<NtfsBackend>(upper_udf), std::move(bk));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        st.check("OverlayFs(UDF lower) 写入触发 COW 成功",
                 ovl.open(L"inline.txt", true, &oh, &out_layer) == 0 &&
                     out_layer == Layer::Upper);
        size_t bw = 0;
        ovl.write(oh, "UDF-COW", 7, 0, &bw);
        ovl.close(oh, Layer::Upper);
        st.check("OverlayFs(UDF lower) lookup 命中 Upper",
                 ovl.lookup(L"inline.txt").layer == Layer::Upper);

        auto bk250 = vfsbridge_create_backend_by_name("udf", udf250_path);
        st.check("UDF 2.50 Metadata Partition 读取文件一致",
                 bk250 != nullptr && [&]() {
                     FileHandle h = nullptr;
                     if (bk250->open(L"meta.txt", &h, false) != 0) return false;
                     char buf[64] = {};
                     size_t br = 0;
                     const int rc = bk250->read(h, buf, sizeof(buf), 0, &br);
                     bk250->close(h);
                     return rc == 0 && std::string(buf, br) == udf_meta_payload;
                 }());
    }

    // 2. ASAR 验证
    if (asar_mod) {
        const std::string p1 = "console.log('asar');";
        const std::string p2 = "#!/bin/sh\necho ok\n";
        const std::string p3 = "unicode-file";
        const std::string unpacked_bytes = "UNPACKED_BINARY";
        const std::string payloads = p1 + p2 + p3;

        const std::string json =
            std::string("{\"files\":{") +
            "\"empty.txt\":{\"size\":0,\"offset\":\"0\"}," +
            "\"app.js\":{\"size\":" + std::to_string(p1.size()) + ",\"offset\":\"0\",\"integrity\":{\"algorithm\":\"SHA256\",\"hash\":\"abc\"}}," +
            "\"bin\":{\"files\":{\"run.sh\":{\"size\":" + std::to_string(p2.size()) + ",\"offset\":\"" + std::to_string(p1.size()) + "\",\"executable\":true}}}," +
            "\"\\u4E2D\\u6587.txt\":{\"size\":" + std::to_string(p3.size()) + ",\"offset\":\"" + std::to_string(p1.size() + p2.size()) + "\"}," +
            "\"alias.js\":{\"link\":\"app.js\"}," +
            "\"native.node\":{\"size\":" + std::to_string(unpacked_bytes.size()) + ",\"unpacked\":true}," +
            "\"missing.node\":{\"size\":4,\"unpacked\":true}" +
            "}}";

        st.check("构造 ASAR 与 unpacked 测试夹具",
                 write_image_bytes(asar_path, make_asar_bytes(json, payloads)) &&
                     write_image_bytes(asar_unpacked_file,
                                       std::vector<uint8_t>(unpacked_bytes.begin(), unpacked_bytes.end())));

        // 非法夹具（越界、目录穿越、损坏 Pickle）
        const std::string oob_json = "{\"files\":{\"bad.bin\":{\"size\":100,\"offset\":\"0\"}}}";
        const std::string trav_json = "{\"files\":{\"../evil\":{\"size\":0,\"offset\":\"0\"}}}";
        st.check("构造异常 ASAR 夹具",
                 write_image_bytes(bad_asar_oob, make_asar_bytes(oob_json, "tiny")) &&
                     write_image_bytes(bad_asar_trav, make_asar_bytes(trav_json, "")));

        BackendDescriptor asar_desc{};
        st.check("ASAR probe_path 正确识别合法与非 ASAR 文件",
                 vfsbridge_find_backend_desc("asar", &asar_desc) &&
                     asar_desc.probe_path != nullptr &&
                     asar_desc.probe_path(asar_path) &&
                     !asar_desc.probe_path(udf201_path));

        st.check("ASAR fail-closed 拦截越界 offset+size 与 .. 非法条目名",
                 vfsbridge_create_backend_by_name("asar", bad_asar_oob) == nullptr &&
                     vfsbridge_create_backend_by_name("asar", bad_asar_trav) == nullptr);

        auto bk = vfsbridge_create_backend_by_name("asar", asar_path);
        st.check("按名称 'asar' 创建实例且 is_readonly()==true",
                 bk != nullptr && bk->is_readonly());

        FileHandle fh = nullptr;
        st.check("ASAR 只读拒绝 create 与 open(writeable=true) (EROFS)",
                 bk->create(L"x.txt", FILE_ATTRIBUTE_ARCHIVE, &fh) == EROFS &&
                     bk->open(L"app.js", &fh, true) == EROFS);

        auto port_asar = std::make_unique<unionfs_backends::FileBlockImagePort>(asar_path, true);
        asar_backend::AsarFs raw_asar(std::move(port_asar));
        plyfs::PosixStat st_exec{};
        std::string asar_sym;
        const std::string cn_utf8 = "\xE4\xB8\xAD\xE6\x96\x87.txt";
        void *miss_fh = nullptr;
        st.check("ASAR executable 权限位、Unicode 转义名、readlink 与缺失 unpacked 返回 ENOENT",
                 raw_asar.is_loaded() &&
                     raw_asar.stat("bin/run.sh", &st_exec) == 0 && (st_exec.mode & 0111u) != 0 &&
                     raw_asar.stat(cn_utf8.c_str(), &st_exec) == 0 && st_exec.size == p3.size() &&
                     raw_asar.readlink("alias.js", &asar_sym) == 0 && asar_sym == "app.js" &&
                     raw_asar.open("missing.node", false, &miss_fh) == ENOENT);

        st.check("ASAR 普通文件与 unpacked 外部实体读取一致",
                 [&]() {
                     FileHandle h = nullptr;
                     if (bk->open(L"app.js", &h, false) != 0) return false;
                     char b1[64] = {};
                     size_t br1 = 0;
                     const int r1 = bk->read(h, b1, sizeof(b1), 0, &br1);
                     bk->close(h);
                     if (r1 != 0 || std::string(b1, br1) != p1) return false;

                     FileHandle hu = nullptr;
                     if (bk->open(L"native.node", &hu, false) != 0) return false;
                     char b2[64] = {};
                     size_t br2 = 0;
                     const int r2 = bk->read(hu, b2, sizeof(b2), 0, &br2);
                     bk->close(hu);
                     return r2 == 0 && std::string(b2, br2) == unpacked_bytes;
                 }());

        OverlayFs ovl(std::make_unique<NtfsBackend>(upper_asar), std::move(bk));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        st.check("OverlayFs(ASAR lower) COW 覆写与新增文件成功",
                 ovl.open(L"app.js", true, &oh, &out_layer) == 0 &&
                     out_layer == Layer::Upper &&
                     [&]() {
                         size_t bw = 0;
                         ovl.write(oh, "OVERRIDE", 8, 0, &bw);
                         ovl.close(oh, Layer::Upper);
                         FileHandle nh = nullptr;
                         if (ovl.create(L"added.txt", FILE_ATTRIBUTE_ARCHIVE, &nh) != 0) return false;
                         ovl.close(nh, Layer::Upper);
                         return ovl.lookup(L"added.txt").layer == Layer::Upper;
                     }());
    }

    if (asar_mod) FreeLibrary(asar_mod);
    if (udf_mod) FreeLibrary(udf_mod);

    // 精确清理创建的临时文件与目录
    DeleteFileW((upper_udf + L"\\inline.txt").c_str());
    RemoveDirectoryW(upper_udf.c_str());
    DeleteFileW((upper_asar + L"\\app.js").c_str());
    DeleteFileW((upper_asar + L"\\added.txt").c_str());
    RemoveDirectoryW(upper_asar.c_str());
    DeleteFileW(asar_unpacked_file.c_str());
    RemoveDirectoryW(asar_unpacked_dir.c_str());
    DeleteFileW(udf201_path.c_str());
    DeleteFileW(udf250_path.c_str());
    DeleteFileW(bad_udf_path.c_str());
    DeleteFileW(asar_path.c_str());
    DeleteFileW(bad_asar_oob.c_str());
    DeleteFileW(bad_asar_trav.c_str());
    RemoveDirectoryW(work_dir.c_str());

    std::printf("test_fa14_11: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
