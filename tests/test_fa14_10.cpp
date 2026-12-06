/**
 * @file test_fa14_10.cpp
 *
 * FA14.10 回归测试：
 *   1. Dynamic VHD：未分配块读零、已分配块按 bitmap 读、写入动态扩块并重开校验、GPT+#part=1 挂载 ext2；
 *   2. VHDX：Header1/2 序列号与 CRC-32C 选择、Region/Metadata 解析、BAT Interleave、GPT+#part=1 挂载 ext2；
 *   3. QCOW2 v2/v3：未分配/zero 簇、标准未压缩簇、zlib raw-deflate 压缩簇、v3 zstd 压缩簇、MBR+#part=1 挂载 ext2；
 *   4. Seekable Zstd：多帧 seek table 解析（含/不含 checksum）、跨帧随机读、只读拦截、坏表拒绝、直挂 ext2 镜像。
 */

#include "backends/common/block_image_port.h"
#include "backends/common/partition_container.h"
#include "backends/common/virtual_disk_container.h"
#include "backends/ext2/ext2_fs.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <zlib.h>
#include <zstd.h>
#include <algorithm>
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
    wr32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wr32_le(p + 4, static_cast<uint32_t>(v >> 32));
}

void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void wr64_be(uint8_t *p, uint64_t v) noexcept {
    wr32_be(p, static_cast<uint32_t>(v >> 32));
    wr32_be(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

uint32_t crc32_ieee(const uint8_t *data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return ~crc;
}

bool write_all_bytes(const std::wstring &path, const std::vector<uint8_t> &buf) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const size_t n = fwrite(buf.data(), 1, buf.size(), fp);
    fclose(fp);
    return n == buf.size();
}

bool compress_raw_deflate(const uint8_t *src, size_t src_len, std::vector<uint8_t> *out) {
    z_stream strm{};
    if (deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -12, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return false;
    out->resize(deflateBound(&strm, static_cast<uLong>(src_len)));
    strm.next_in = const_cast<Bytef *>(src);
    strm.avail_in = static_cast<uInt>(src_len);
    strm.next_out = out->data();
    strm.avail_out = static_cast<uInt>(out->size());
    int rc = deflate(&strm, Z_FINISH);
    out->resize(strm.total_out);
    deflateEnd(&strm);
    return rc == Z_STREAM_END;
}

// 在 raw_disk 中写入一个含单一分区的 GPT（LBA 34 起）
void build_gpt_single_partition(std::vector<uint8_t> &disk,
                                uint64_t part_lba_start,
                                uint64_t part_lba_count,
                                const std::vector<uint8_t> &part_bytes) {
    const uint64_t total_lbas = disk.size() / 512ull;
    // Protective MBR
    disk[446 + 4] = 0xEE;
    wr32_le(&disk[446 + 8], 1u);
    wr32_le(&disk[446 + 12], static_cast<uint32_t>(total_lbas - 1ull));
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // Partition entry at LBA 2
    uint8_t *ent = &disk[2ull * 512ull];
    // Linux filesystem GUID {0FC63DAF-8483-4772-8E79-3D69D8477DE4}
    static constexpr uint8_t kLinuxGuid[16] = {
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
        0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4};
    std::memcpy(ent, kLinuxGuid, 16);
    ent[16] = 0x11;
    wr64_le(ent + 32, part_lba_start);
    wr64_le(ent + 40, part_lba_start + part_lba_count - 1ull);
    const uint32_t entries_crc = crc32_ieee(ent, 128u * 128u);

    // Primary GPT Header at LBA 1
    uint8_t *hdr = &disk[512];
    std::memcpy(hdr, "EFI PART", 8);
    wr32_le(hdr + 8, 0x00010000u);
    wr32_le(hdr + 12, 92u);
    wr64_le(hdr + 24, 1ull);
    wr64_le(hdr + 32, total_lbas - 1ull);
    wr64_le(hdr + 40, 34ull);
    wr64_le(hdr + 48, total_lbas - 34ull);
    wr64_le(hdr + 72, 2ull);
    wr32_le(hdr + 80, 128u);
    wr32_le(hdr + 84, 128u);
    wr32_le(hdr + 88, entries_crc);
    wr32_le(hdr + 16, crc32_ieee(hdr, 92u));

    std::memcpy(&disk[part_lba_start * 512ull], part_bytes.data(),
                std::min(part_bytes.size(), static_cast<size_t>(part_lba_count * 512ull)));
}

std::vector<uint8_t> build_ext2_with_file(const std::wstring &tmp_img,
                                          uint64_t size_bytes,
                                          const char *filename,
                                          const std::string &content) {
    ext2_backend::Ext2Fs::format_image(tmp_img, size_bytes, "FA14_10");
    {
        auto port = std::make_unique<unionfs_backends::FileBlockImagePort>(tmp_img, false);
        ext2_backend::Ext2Fs fs(std::move(port));
        if (fs.is_loaded()) {
            void *fh = nullptr;
            const std::string full = std::string("/") + filename;
            if (fs.create(full.c_str(), 0644, &fh) == 0) {
                size_t written = 0;
                fs.write(fh, content.data(), content.size(), 0, &written);
                fs.close(fh);
            }
        }
    }
    unionfs_backends::FileBlockImagePort rd(tmp_img, true);
    std::vector<uint8_t> out(static_cast<size_t>(rd.size()));
    rd.pread(out.data(), out.size(), 0);
    return out;
}

bool verify_ext2_file(std::unique_ptr<unionfs_backends::BlockImagePort> port,
                      const char *filename,
                      const std::string &expected) {
    if (!port || !port->is_open()) return false;
    ext2_backend::Ext2Fs fs(std::move(port));
    if (!fs.is_loaded())
        return false;
    const std::string full = std::string("/") + filename;
    plyfs::PosixStat st{};
    if (fs.stat(full.c_str(), &st) != 0 || st.size != expected.size())
        return false;
    void *fh = nullptr;
    if (fs.open(full.c_str(), false, &fh) != 0)
        return false;
    std::string actual(expected.size(), '\0');
    size_t nread = 0;
    int rc = fs.read(fh, &actual[0], actual.size(), 0, &nread);
    fs.close(fh);
    return rc == 0 && nread == expected.size() && actual == expected;
}

std::vector<uint8_t> build_dynamic_vhd(uint64_t virtual_size,
                                       uint32_t block_size,
                                       const std::vector<uint8_t> *raw_opt) {
    const uint32_t max_entries = static_cast<uint32_t>((virtual_size + block_size - 1ull) / block_size);
    const uint32_t sec_per_blk = block_size / 512u;
    const uint32_t bm_size = (((sec_per_blk + 7u) / 8u + 511u) / 512u) * 512u;

    uint8_t footer[512] = {};
    std::memcpy(footer, "conectix", 8);
    wr32_be(footer + 8, 0x00000002u);
    wr32_be(footer + 12, 0x00010000u);
    wr64_be(footer + 16, 512ull); // DataOffset -> Dynamic Header
    wr64_be(footer + 40, virtual_size);
    wr64_be(footer + 48, virtual_size);
    wr32_be(footer + 60, 3u); // Dynamic Hard Disk
    wr32_be(footer + 64, unionfs_backends::DynamicVhdBlockImagePort::compute_checksum(footer, 512, 64, 4));

    uint8_t dyn_hdr[1024] = {};
    std::memcpy(dyn_hdr, "cxsparse", 8);
    wr64_be(dyn_hdr + 8, 0xFFFFFFFFFFFFFFFFull);
    const uint64_t bat_off = 512ull + 1024ull;
    wr64_be(dyn_hdr + 16, bat_off);
    wr32_be(dyn_hdr + 24, 0x00010000u);
    wr32_be(dyn_hdr + 28, max_entries);
    wr32_be(dyn_hdr + 32, block_size);
    wr32_be(dyn_hdr + 36, unionfs_backends::DynamicVhdBlockImagePort::compute_checksum(dyn_hdr, 1024, 36, 4));

    const uint64_t bat_bytes = ((static_cast<uint64_t>(max_entries) * 4ull + 511ull) / 512ull) * 512ull;
    std::vector<uint8_t> vhd(512 + 1024 + static_cast<size_t>(bat_bytes), 0);
    std::memcpy(vhd.data(), footer, 512);
    std::memcpy(vhd.data() + 512, dyn_hdr, 1024);

    // 初始 BAT 全为 0xFFFFFFFF
    for (uint32_t i = 0; i < max_entries; ++i)
        wr32_be(vhd.data() + bat_off + i * 4ull, 0xFFFFFFFFu);

    if (raw_opt) {
        for (uint32_t i = 0; i < max_entries; ++i) {
            const uint64_t src_off = static_cast<uint64_t>(i) * block_size;
            bool non_zero = false;
            for (uint32_t k = 0; k < block_size && src_off + k < raw_opt->size(); ++k) {
                if ((*raw_opt)[src_off + k] != 0) {
                    non_zero = true;
                    break;
                }
            }
            if (!non_zero) continue;

            const uint32_t sec = static_cast<uint32_t>(vhd.size() / 512ull);
            wr32_be(vhd.data() + bat_off + i * 4ull, sec);
            const size_t old_sz = vhd.size();
            vhd.resize(old_sz + bm_size + block_size, 0);
            std::memset(vhd.data() + old_sz, 0xFF, (sec_per_blk + 7u) / 8u);
            const size_t cpy = std::min<size_t>(block_size, raw_opt->size() - static_cast<size_t>(src_off));
            std::memcpy(vhd.data() + old_sz + bm_size, raw_opt->data() + src_off, cpy);
        }
    }

    vhd.insert(vhd.end(), footer, footer + 512);
    return vhd;
}

std::vector<uint8_t> build_vhdx(const std::vector<uint8_t> &raw_disk, uint32_t block_size) {
    // Layout:
    // 0x00000: Ident ("vhdxfile")
    // 0x10000: Header 1 (seq=5)
    // 0x20000: Header 2 (seq=9) -> should pick Header 2
    // 0x30000: Region Table 1 (64 KiB)
    // 0x40000: Region Table 2 (64 KiB)
    // 0x100000 (1 MiB): Metadata Region (1 MiB)
    // 0x200000 (2 MiB): BAT Region (1 MiB)
    // 0x300000 (3 MiB): Payload blocks (1 MiB aligned)
    const uint64_t virtual_size = raw_disk.size();
    const uint32_t logical_sec = 512u;
    const uint64_t chunk_ratio = ((1ull << 23) * logical_sec) / block_size;
    const uint64_t num_blocks = (virtual_size + block_size - 1ull) / block_size;
    const uint64_t total_bat = num_blocks + ((num_blocks - 1ull) / chunk_ratio);

    std::vector<uint8_t> vhdx(0x300000, 0);
    std::memcpy(vhdx.data(), "vhdxfile", 8);

    auto write_hdr = [&](uint64_t off, uint64_t seq) {
        uint8_t *h = vhdx.data() + off;
        std::memcpy(h, "head", 4);
        wr64_le(h + 8, seq);
        wr16_le(h + 66, 1u);
        wr32_le(h + 4, unionfs_backends::VhdxBlockImagePort::crc32c(h, 4096, 4, 4));
    };
    write_hdr(0x10000, 5ull);
    write_hdr(0x20000, 9ull);

    static constexpr uint8_t kBatGuid[16] = {
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
    static constexpr uint8_t kMetaGuid[16] = {
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};

    for (uint64_t reg_off : {0x30000ull, 0x40000ull}) {
        uint8_t *r = vhdx.data() + reg_off;
        std::memcpy(r, "regi", 4);
        wr32_le(r + 8, 2u);
        std::memcpy(r + 16, kBatGuid, 16);
        wr64_le(r + 16 + 16, 0x200000ull);
        wr32_le(r + 16 + 24, 0x100000u);
        std::memcpy(r + 48, kMetaGuid, 16);
        wr64_le(r + 48 + 16, 0x100000ull);
        wr32_le(r + 48 + 24, 0x100000u);
        wr32_le(r + 4, unionfs_backends::VhdxBlockImagePort::crc32c(r, 65536, 4, 4));
    }

    // Metadata Region at 0x100000
    static constexpr uint8_t kFileParamsGuid[16] = {
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
    static constexpr uint8_t kVirtSizeGuid[16] = {
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
        0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
    static constexpr uint8_t kLogSecSizeGuid[16] = {
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
        0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};

    uint8_t *m = vhdx.data() + 0x100000;
    std::memcpy(m, "metadata", 8);
    wr16_le(m + 10, 3u);
    // Entry 0: FileParameters @ 0x100
    std::memcpy(m + 32, kFileParamsGuid, 16);
    wr32_le(m + 32 + 16, 0x100u);
    wr32_le(m + 32 + 20, 8u);
    wr32_le(m + 0x100, block_size);
    wr32_le(m + 0x104, 0u);
    // Entry 1: VirtualDiskSize @ 0x120
    std::memcpy(m + 64, kVirtSizeGuid, 16);
    wr32_le(m + 64 + 16, 0x120u);
    wr32_le(m + 64 + 20, 8u);
    wr64_le(m + 0x120, virtual_size);
    // Entry 2: LogicalSectorSize @ 0x140
    std::memcpy(m + 96, kLogSecSizeGuid, 16);
    wr32_le(m + 96 + 16, 0x140u);
    wr32_le(m + 96 + 20, 4u);
    wr32_le(m + 0x140, logical_sec);

    for (uint64_t i = 0; i < num_blocks; ++i) {
        const uint64_t src_off = i * block_size;
        bool non_zero = false;
        for (uint32_t k = 0; k < block_size && src_off + k < raw_disk.size(); ++k) {
            if (raw_disk[src_off + k] != 0) {
                non_zero = true;
                break;
            }
        }
        const uint64_t bat_idx = i + (i / chunk_ratio);
        if (!non_zero) {
            wr64_le(vhdx.data() + 0x200000 + bat_idx * 8ull, 0ull); // NOT_PRESENT
            continue;
        }
        const uint64_t file_off = vhdx.size();
        const uint64_t mb_off = file_off / 1048576ull;
        const uint64_t ent = (mb_off << 20) | 6ull; // PAYLOAD_BLOCK_FULLY_PRESENT
        wr64_le(vhdx.data() + 0x200000 + bat_idx * 8ull, ent);
        vhdx.resize(vhdx.size() + block_size, 0);
        const size_t cpy = std::min<size_t>(block_size, raw_disk.size() - static_cast<size_t>(src_off));
        std::memcpy(vhdx.data() + file_off, raw_disk.data() + src_off, cpy);
    }
    (void)total_bat;
    return vhdx;
}

std::vector<uint8_t> build_qcow2(const std::vector<uint8_t> &raw_disk,
                                 uint32_t version,
                                 uint8_t compression_type,
                                 bool compress_odd_clusters) {
    const uint32_t cluster_bits = 16u; // 64 KiB
    const uint32_t cluster_size = 1u << cluster_bits;
    const uint32_t l2_entries = cluster_size / 8u;
    const uint64_t num_clusters = (raw_disk.size() + cluster_size - 1ull) / cluster_size;
    const uint32_t l1_size = static_cast<uint32_t>((num_clusters + l2_entries - 1ull) / l2_entries);

    // Cluster 0: Header
    // Cluster 1: L1 table
    // Cluster 2..(2 + l1_size - 1): L2 tables
    const uint64_t l1_off = cluster_size;
    const uint64_t l2_base_off = cluster_size * 2ull;
    const uint64_t data_base_off = l2_base_off + static_cast<uint64_t>(l1_size) * cluster_size;
    std::vector<uint8_t> img(static_cast<size_t>(data_base_off), 0);

    wr32_be(img.data() + 0, 0x514649FBu);
    wr32_be(img.data() + 4, version);
    wr32_be(img.data() + 20, cluster_bits);
    wr64_be(img.data() + 24, raw_disk.size());
    wr32_be(img.data() + 36, l1_size);
    wr64_be(img.data() + 40, l1_off);
    if (version == 3u) {
        wr64_be(img.data() + 72, (1ull << 3)); // compression_type bit
        wr32_be(img.data() + 100, 112u);
        img[104] = compression_type;
    }

    for (uint32_t i = 0; i < l1_size; ++i)
        wr64_be(img.data() + l1_off + i * 8ull, l2_base_off + static_cast<uint64_t>(i) * cluster_size);

    for (uint64_t c = 0; c < num_clusters; ++c) {
        const uint64_t src_off = c * cluster_size;
        std::vector<uint8_t> plain(cluster_size, 0);
        const size_t cpy = std::min<size_t>(cluster_size, raw_disk.size() - static_cast<size_t>(src_off));
        std::memcpy(plain.data(), raw_disk.data() + src_off, cpy);

        bool all_zero = true;
        for (uint8_t b : plain) {
            if (b != 0) {
                all_zero = false;
                break;
            }
        }
        const uint64_t l2_ent_off = l2_base_off + c * 8ull;
        if (all_zero) {
            wr64_be(img.data() + l2_ent_off, (c & 1ull) ? 1ull : 0ull); // zero flag or unallocated
            continue;
        }

        if (compress_odd_clusters && (c % 2ull == 1ull)) {
            std::vector<uint8_t> comp;
            bool comp_ok = false;
            if (compression_type == 0u) {
                comp_ok = compress_raw_deflate(plain.data(), plain.size(), &comp);
            } else {
                const size_t bound = ZSTD_compressBound(plain.size());
                comp.resize(bound);
                size_t res = ZSTD_compress(comp.data(), comp.size(), plain.data(), plain.size(), 3);
                if (!ZSTD_isError(res)) {
                    comp.resize(res);
                    comp_ok = true;
                }
            }
            if (comp_ok && !comp.empty()) {
                const uint64_t coffset = img.size();
                img.insert(img.end(), comp.begin(), comp.end());
                const uint32_t csize_shift = 62u - (cluster_bits - 8u);
                const uint64_t total_span = (coffset & 511ull) + comp.size();
                const uint64_t nb_csectors = (total_span + 511ull) / 512ull;
                const uint64_t ent = (1ull << 62) |
                                     ((nb_csectors - 1ull) << csize_shift) |
                                     coffset;
                wr64_be(img.data() + l2_ent_off, ent);
                continue;
            }
        }

        // 未压缩簇按 512B 对齐写入
        while ((img.size() & 511ull) != 0)
            img.push_back(0);
        const uint64_t host_off = img.size();
        img.insert(img.end(), plain.begin(), plain.end());
        wr64_be(img.data() + l2_ent_off, host_off);
    }
    return img;
}

} // namespace

int main() {
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa14_10_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    const std::wstring tmp_ext2 = work_dir + L"\\inner.ext2.img";
    const std::string ext2_payload = "FA14.10 virtual disk container -> partition -> ext2 OK!\n";
    const std::vector<uint8_t> ext2_bytes =
        build_ext2_with_file(tmp_ext2, 4ull * 1024ull * 1024ull, "hello.txt", ext2_payload);

    // =========================================================================
    // 1. Dynamic VHD（稀疏读零 + 动态写扩块 + GPT #part=1 -> ext2）
    // =========================================================================
    {
        const std::wstring vhd_path = work_dir + L"\\dyn_test.vhd";
        std::vector<uint8_t> empty_vhd = build_dynamic_vhd(8ull * 1024ull * 1024ull, 2u << 20, nullptr);
        st.check("Dynamic VHD 初始文件创建", write_all_bytes(vhd_path, empty_vhd));

        auto port = unionfs_backends::open_block_container(vhd_path, false);
        st.check("Dynamic VHD 自动探测并打开",
                 port != nullptr && port->is_open() && !port->is_readonly() &&
                     port->size() == 8ull * 1024ull * 1024ull);

        uint8_t zbuf[512] = {};
        std::memset(zbuf, 0xAA, sizeof(zbuf));
        st.check("Dynamic VHD 未分配块读回全零", port->pread(zbuf, sizeof(zbuf), 4096) &&
                                                 std::all_of(zbuf, zbuf + 512, [](uint8_t b) { return b == 0; }));

        const char *msg = "DYN-VHD-CROSS-BLOCK-DATA";
        const uint64_t cross_off = (2ull << 20) - 8ull;
        st.check("Dynamic VHD 跨块写入按需分配新块",
                 port->pwrite(msg, std::strlen(msg), cross_off) && port->flush());
        port.reset();

        auto port2 = unionfs_backends::open_block_container(vhd_path, true);
        char rbuf[64] = {};
        st.check("Dynamic VHD 重开读回与只读拦截",
                 port2 != nullptr && port2->pread(rbuf, std::strlen(msg), cross_off) &&
                     std::memcmp(rbuf, msg, std::strlen(msg)) == 0 &&
                     !port2->pwrite("x", 1, 0));

        // 链式组合：Dynamic VHD + GPT + ext2
        std::vector<uint8_t> gpt_disk(8ull * 1024ull * 1024ull, 0);
        build_gpt_single_partition(gpt_disk, 34ull, ext2_bytes.size() / 512ull, ext2_bytes);
        const std::wstring vhd_gpt = work_dir + L"\\dyn_gpt_ext2.vhd";
        st.check("写入 Dynamic VHD + GPT + ext2 镜像",
                 write_all_bytes(vhd_gpt, build_dynamic_vhd(gpt_disk.size(), 2u << 20, &gpt_disk)));

        auto part1 = unionfs_backends::open_block_container(vhd_gpt + L"#part=1", true);
        st.check("Dynamic VHD#part=1 链式挂载 ext2 读回 hello.txt",
                 verify_ext2_file(std::move(part1), "hello.txt", ext2_payload));
    }

    // =========================================================================
    // 2. VHDX（Header1/2 + Region + Metadata + Interleaved BAT + GPT #part=1 -> ext2）
    // =========================================================================
    {
        std::vector<uint8_t> raw_vhdx(16ull * 1024ull * 1024ull, 0);
        build_gpt_single_partition(raw_vhdx, 34ull, ext2_bytes.size() / 512ull, ext2_bytes);
        // 额外在未占用的第 2 个 4 MiB 块放一个标记，第 3 个块全零（NOT_PRESENT）
        std::memcpy(&raw_vhdx[5ull * 1024ull * 1024ull], "VHDX_BLOCK_MARKER", 17);

        const std::wstring vhdx_path = work_dir + L"\\wsl2_sim.vhdx";
        st.check("写入 VHDX + GPT + ext2 镜像",
                 write_all_bytes(vhdx_path, build_vhdx(raw_vhdx, 4u << 20)));

        auto vhdx_port = unionfs_backends::open_block_container(vhdx_path, false);
        char mark[18] = {};
        uint8_t zero_chk[256] = {};
        std::memset(zero_chk, 0x55, sizeof(zero_chk));
        st.check("VHDX 自动探测、只读强制、Present/NotPresent 块读取",
                 vhdx_port != nullptr && vhdx_port->is_readonly() &&
                     vhdx_port->size() == raw_vhdx.size() &&
                     vhdx_port->pread(mark, 17, 5ull * 1024ull * 1024ull) &&
                     std::memcmp(mark, "VHDX_BLOCK_MARKER", 17) == 0 &&
                     vhdx_port->pread(zero_chk, sizeof(zero_chk), 10ull * 1024ull * 1024ull) &&
                     std::all_of(zero_chk, zero_chk + 256, [](uint8_t b) { return b == 0; }) &&
                     !vhdx_port->pwrite("x", 1, 0));
        vhdx_port.reset();

        auto part1 = unionfs_backends::open_block_container(vhdx_path + L"#part=1", true);
        st.check("VHDX#part=1 链式挂载 ext2 读回 hello.txt",
                 verify_ext2_file(std::move(part1), "hello.txt", ext2_payload));
    }

    // =========================================================================
    // 3. QCOW2 v2 (zlib 压缩簇 + MBR #part=1 -> ext2) 与 v3 (zstd 压缩簇)
    // =========================================================================
    {
        std::vector<uint8_t> mbr_raw(6ull * 1024ull * 1024ull, 0);
        const uint32_t p1_lba = 2048u;
        const uint32_t p1_secs = static_cast<uint32_t>(ext2_bytes.size() / 512ull);
        mbr_raw[446 + 4] = 0x83;
        wr32_le(&mbr_raw[446 + 8], p1_lba);
        wr32_le(&mbr_raw[446 + 12], p1_secs);
        mbr_raw[510] = 0x55;
        mbr_raw[511] = 0xAA;
        std::memcpy(&mbr_raw[static_cast<size_t>(p1_lba) * 512ull], ext2_bytes.data(), ext2_bytes.size());

        const std::wstring qcow2_v2 = work_dir + L"\\disk_v2.qcow2";
        st.check("写入 QCOW2 v2 (zlib 压缩簇 + MBR + ext2) 镜像",
                 write_all_bytes(qcow2_v2, build_qcow2(mbr_raw, 2u, 0u, true)));

        auto qp = unionfs_backends::open_block_container(qcow2_v2, true);
        uint8_t dummy[16] = {};
        st.check("QCOW2 v2 自动探测、只读与越界拦截",
                 qp != nullptr && qp->is_readonly() && qp->size() == mbr_raw.size() &&
                     !qp->pread(dummy, 16, mbr_raw.size() - 8) && !qp->pwrite("x", 1, 0));
        qp.reset();

        auto part1 = unionfs_backends::open_block_container(qcow2_v2 + L"#part=1", true);
        st.check("QCOW2 v2#part=1 链式挂载 ext2 读回 hello.txt",
                 verify_ext2_file(std::move(part1), "hello.txt", ext2_payload));

        // QCOW2 v3 zstd 压缩簇校验
        const std::wstring qcow2_v3 = work_dir + L"\\disk_v3_zstd.qcow2";
        st.check("写入 QCOW2 v3 (zstd 压缩簇 + MBR + ext2) 镜像",
                 write_all_bytes(qcow2_v3, build_qcow2(mbr_raw, 3u, 1u, true)));

        auto part1_zstd = unionfs_backends::open_block_container(qcow2_v3 + L"#part=1", true);
        st.check("QCOW2 v3(zstd)#part=1 链式挂载 ext2 读回 hello.txt",
                 verify_ext2_file(std::move(part1_zstd), "hello.txt", ext2_payload));
    }

    // =========================================================================
    // 4. Seekable Zstd：多帧压缩容器、跨帧随机读、带 checksum 表、损坏表拒绝、直挂 ext2
    // =========================================================================
    {
        auto build_seekable_zstd = [](const std::vector<uint8_t> &raw,
                                      size_t frame_bytes,
                                      bool with_checksum) {
            std::vector<uint8_t> out;
            struct Entry { uint32_t c_sz; uint32_t d_sz; uint32_t crc; };
            std::vector<Entry> entries;
            for (size_t off = 0; off < raw.size(); off += frame_bytes) {
                const size_t chunk = std::min(frame_bytes, raw.size() - off);
                const size_t bound = ZSTD_compressBound(chunk);
                std::vector<uint8_t> cbuf(bound);
                const size_t csz = ZSTD_compress(cbuf.data(), cbuf.size(), raw.data() + off, chunk, 1);
                if (ZSTD_isError(csz)) {
                    out.clear();
                    return out;
                }
                cbuf.resize(csz);
                out.insert(out.end(), cbuf.begin(), cbuf.end());
                entries.push_back(Entry{static_cast<uint32_t>(csz),
                                        static_cast<uint32_t>(chunk),
                                        crc32_ieee(raw.data() + off, chunk)});
            }
            const uint32_t entry_sz = with_checksum ? 12u : 8u;
            const uint32_t payload_sz = static_cast<uint32_t>(entries.size()) * entry_sz + 9u;
            uint8_t hdr[8] = {};
            wr32_le(hdr + 0, 0x184D2A5Eu); // kSkippableSeekMagic
            wr32_le(hdr + 4, payload_sz);
            out.insert(out.end(), hdr, hdr + 8);
            for (const auto &e : entries) {
                uint8_t eb[12] = {};
                wr32_le(eb + 0, e.c_sz);
                wr32_le(eb + 4, e.d_sz);
                if (with_checksum) wr32_le(eb + 8, e.crc);
                out.insert(out.end(), eb, eb + entry_sz);
            }
            uint8_t footer[9] = {};
            wr32_le(footer + 0, static_cast<uint32_t>(entries.size()));
            footer[4] = with_checksum ? 0x80u : 0x00u;
            wr32_le(footer + 5, 0x8F92EAB1u); // kSeekTableFooterMagic
            out.insert(out.end(), footer, footer + 9);
            return out;
        };

        // 4a. 多帧 64 KiB Seekable Zstd 包装 ext2 镜像（不带 checksum）
        const std::wstring sz_ext2_path = work_dir + L"\\ext2_seekable.img.zst";
        auto sz_bytes = build_seekable_zstd(ext2_bytes, 64u * 1024u, false);
        st.check("构建 Seekable Zstd (64KiB/帧) ext2 镜像",
                 !sz_bytes.empty() && sz_bytes.size() < ext2_bytes.size() &&
                     write_all_bytes(sz_ext2_path, sz_bytes));

        auto sz_port = unionfs_backends::open_block_container(sz_ext2_path, false);
        std::vector<uint8_t> cross_buf(5000u, 0);
        const uint64_t cross_off = 64ull * 1024ull - 1234ull;
        st.check("Seekable Zstd 自动探测、只读、跨帧随机读与越界拦截",
                 sz_port != nullptr && sz_port->is_readonly() &&
                     sz_port->size() == ext2_bytes.size() &&
                     sz_port->pread(cross_buf.data(), cross_buf.size(), cross_off) &&
                     std::memcmp(cross_buf.data(), ext2_bytes.data() + cross_off, cross_buf.size()) == 0 &&
                     !sz_port->pread(cross_buf.data(), 16, ext2_bytes.size() - 8) &&
                     !sz_port->pwrite("x", 1, 0));

        st.check("Seekable Zstd 链式直挂 ext2 读回 hello.txt",
                 verify_ext2_file(std::move(sz_port), "hello.txt", ext2_payload));

        // 4b. 带 checksum 位 (0x80) 的 Seekable Zstd 镜像
        const std::wstring sz_crc_path = work_dir + L"\\ext2_seekable_crc.img.zst";
        auto sz_crc_bytes = build_seekable_zstd(ext2_bytes, 128u * 1024u, true);
        st.check("构建带 Checksum 的 Seekable Zstd 镜像",
                 !sz_crc_bytes.empty() && write_all_bytes(sz_crc_path, sz_crc_bytes));
        auto sz_crc_port = unionfs_backends::open_block_container(sz_crc_path, true);
        st.check("Seekable Zstd (with checksum) 直挂 ext2 读回 hello.txt",
                 verify_ext2_file(std::move(sz_crc_port), "hello.txt", ext2_payload));

        // 4c. 篡改 seek table reserved bit / 截断表项 -> 拒绝识别或打开失败
        auto bad_bytes = sz_bytes;
        bad_bytes[bad_bytes.size() - 5] = 0x01u; // 非法 reserved bit
        const std::wstring sz_bad_path = work_dir + L"\\bad_seekable.zst";
        write_all_bytes(sz_bad_path, bad_bytes);
        auto bad_raw = std::make_unique<unionfs_backends::FileBlockImagePort>(sz_bad_path, true);
        st.check("Seekable Zstd 非法 reserved bits 拒绝识别",
                 !unionfs_backends::SeekableZstdBlockImagePort::is_seekable_zstd(bad_raw.get()));
    }

    // 清理临时目录
    for (const wchar_t *fn : {L"inner.ext2.img", L"dyn_test.vhd", L"dyn_gpt_ext2.vhd",
                              L"wsl2_sim.vhdx", L"disk_v2.qcow2", L"disk_v3_zstd.qcow2",
                              L"ext2_seekable.img.zst", L"ext2_seekable_crc.img.zst",
                              L"bad_seekable.zst"}) {
        DeleteFileW((work_dir + L"\\" + fn).c_str());
    }
    RemoveDirectoryW(work_dir.c_str());

    std::printf("Summary: %d/%d checks passed\n", st.checks - st.failures, st.checks);
    return st.failures == 0 ? 0 : 1;
}
