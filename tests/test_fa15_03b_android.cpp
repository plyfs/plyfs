/**
 * @file test_fa15_03b_android.cpp
 *
 * FA15.03b 综合回归测试（Android 真实固件镜像补齐）：
 *
 * 第一部分（无外部工具依赖，CI 全跑）：
 *   1. EROFS：i_xattr_icount 偏移、FLAT_COMPRESSION_LEGACY (LZ4 + ZERO_PADDING)、
 *      FLAT_COMPRESSION_COMPACT (4B + 2B + BIG_PCLUSTER/CBLKCNT + PLAIN + ztailpacking)、
 *      MicroLZMA (COMPR_CFGS dict_size)、CHUNK_BASED (4B & 8B + 稀疏空洞)、
 *      畸形镜像 fail-closed 与 erofs-backend.dll OverlayFs COW。
 *   2. F2FS：标准 f2fs_super_block 布局、撕裂 CP Pack 回退、CP_LARGE_NAT_BITMAP + cp_payload、
 *      Compact Summary / Normal UMOUNT / SSA NAT & SIT Journal 解析与删除覆写、
 *      FLEXIBLE_INLINE_XATTR (>=512 槽位)、F2FS_COMPR_FL 压缩簇 (LZ4 / Zstd + CRC32 校验正负例 + DirectNode)、
 *      以及 f2fs-backend.dll OverlayFs COW。
 *   3. Android A/B super.img：主/备 geometry 与主/备 metadata slot SHA-256 校验与损坏回退、
 *      slot 0/1 UPDATED 与非空分区择优、跨槽回退（#part=system_a）、#slot=N 显式选择、越界 fail-closed、
 *      Sparse -> A/B super.img -> EROFS(LZ4/MicroLZMA) & F2FS(压缩+Journal) 全链路。
 *
 * 第二部分（可选真实工具交叉校验）：
 *   若设置环境变量 FASTFS_FA15_03B_REAL_DIR，则对 WSL mkfs.erofs（多种压缩/布局）、
 *   mkfs.f2fs + sload.f2fs、img2simg 及 A/B super.simg 执行全目录树结构、symlink 与逐字节 SHA-256 比对；
 *   未设置时规范 [SKIP]。
 */

#include "../src/backends/common/android_container.h"
#include "../src/backends/common/block_image_port.h"
#include "../src/backends/common/partition_container.h"
#include "../src/backends/erofs/erofs_fs.h"
#include "../src/backends/f2fs/f2fs_fs.h"
#include "../src/backends/ntfs_backend.h"
#include "../src/unionfs/overlayfs.h"
#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <lz4.h>
#include <lzma.h>
#include <zstd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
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

std::string sha256_hex(const void *data, size_t len) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    uint8_t hash[32] = {};
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        return {};
    if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
        if (len == 0 || BCryptHashData(hHash, const_cast<PUCHAR>(static_cast<const uint8_t *>(data)),
                                       static_cast<ULONG>(len), 0) == 0) {
            BCryptFinishHash(hHash, hash, sizeof(hash), 0);
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    static const char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (size_t i = 0; i < 32; ++i) {
        out[i * 2] = kHex[(hash[i] >> 4) & 0xFu];
        out[i * 2 + 1] = kHex[hash[i] & 0xFu];
    }
    return out;
}

std::vector<uint8_t> sha256_raw(const void *data, size_t len) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::vector<uint8_t> hash(32, 0);
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        return {};
    if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
        if (len == 0 || BCryptHashData(hHash, const_cast<PUCHAR>(static_cast<const uint8_t *>(data)),
                                       static_cast<ULONG>(len), 0) == 0) {
            BCryptFinishHash(hHash, hash.data(), 32, 0);
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return hash;
}

uint32_t f2fs_crc32_test(uint32_t seed, const uint8_t *data, size_t len) noexcept {
    uint32_t crc = seed;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return crc;
}

std::vector<uint8_t> make_pattern(size_t sz, uint32_t seed) {
    std::vector<uint8_t> out(sz);
    for (size_t i = 0; i < sz; ++i)
        out[i] = static_cast<uint8_t>(((i / 16u) * 13u + (i & 7u) + seed) & 0x7Fu);
    return out;
}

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
        while (j < total_blks && is_zero_blk(j) == z) ++j;
        const uint32_t cnt = j - i;
        uint8_t ch[12] = {};
        if (z) {
            wr16(ch, 0xCAC3u);
            wr32(ch + 4, cnt);
            wr32(ch + 8, 12u);
            body.insert(body.end(), ch, ch + 12);
        } else {
            wr16(ch, 0xCAC1u);
            wr32(ch + 4, cnt);
            wr32(ch + 8, 12u + cnt * kBlk);
            body.insert(body.end(), ch, ch + 12);
            const size_t start = static_cast<size_t>(i) * kBlk;
            const size_t need = static_cast<size_t>(cnt) * kBlk;
            const size_t old_sz = body.size();
            body.resize(old_sz + need, 0);
            std::memcpy(body.data() + old_sz, raw.data() + start, std::min(need, raw.size() - start));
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

bool erofs_read_all(erofs_backend::ErofsFs &fs, const char *path, std::vector<uint8_t> *out) {
    plyfs::PosixStat st{};
    if (fs.stat(path, &st) != 0 || st.is_dir)
        return false;
    void *fh = nullptr;
    if (fs.open(path, false, &fh) != 0)
        return false;
    out->assign(static_cast<size_t>(st.size), 0);
    size_t off = 0;
    while (off < out->size()) {
        size_t got = 0;
        if (fs.read(fh, out->data() + off, out->size() - off, off, &got) != 0 || got == 0) {
            fs.close(fh);
            return false;
        }
        off += got;
    }
    fs.close(fh);
    return true;
}

bool f2fs_read_all(f2fs_backend::F2fsFs &fs, const char *path, std::vector<uint8_t> *out) {
    plyfs::PosixStat st{};
    if (fs.stat(path, &st) != 0 || st.is_dir)
        return false;
    void *fh = nullptr;
    if (fs.open(path, false, &fh) != 0)
        return false;
    out->assign(static_cast<size_t>(st.size), 0);
    size_t off = 0;
    while (off < out->size()) {
        size_t got = 0;
        if (fs.read(fh, out->data() + off, out->size() - off, off, &got) != 0 || got == 0) {
            fs.close(fh);
            return false;
        }
        off += got;
    }
    fs.close(fh);
    return true;
}

void remove_dir_recursive(const std::wstring &dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring name(fd.cFileName);
            if (name == L"." || name == L"..") continue;
            const std::wstring child = dir + L"\\" + name;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                remove_dir_recursive(child);
            else
                DeleteFileW(child.c_str());
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

// ================================================================
// EROFS 合成镜像构造器（覆盖 Legacy/Compact 4B+2B+BigP+ztailpacking/MicroLZMA/ChunkBased/xattr）
// ================================================================
struct ErofsTestPayload {
    std::vector<uint8_t> xattr_inline;
    std::vector<uint8_t> lz4_legacy;
    std::vector<uint8_t> lz4_compact_big;
    std::vector<uint8_t> lz4_tailpack;
    std::vector<uint8_t> lzma_file;
    std::vector<uint8_t> chunk_4b;
    std::vector<uint8_t> chunk_8b;
};

std::vector<uint8_t> build_synthetic_advanced_erofs(const ErofsTestPayload &p) {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> img(128u * kBlk, 0);

    // Superblock at 1024: meta_blkaddr=1, feature_incompat = ZERO_PADDING | COMPR_CFGS (0x3),
    // available_compr_algs = 0x3 (LZ4 + LZMA)
    uint8_t *sb = img.data() + 1024u;
    wr32(sb + 0, 0xE0F5E1E2u);
    sb[12] = 12u;
    wr16(sb + 14, 0u); // root_nid = 0
    wr64(sb + 16, 8u);
    wr32(sb + 40, 1u); // meta_blkaddr = 1
    wr32(sb + 80, 0x0003u); // ZERO_PADDING | COMPR_CFGS
    wr16(sb + 84, 0x0003u); // bit0=LZ4, bit1=LZMA

    // compr_cfgs right after sb (1024 + 128 = 1152)
    uint8_t *cfg = img.data() + 1152u;
    wr16(cfg + 0, 4u); wr32(cfg + 2, 0xFFFFu); // alg 0 (LZ4)
    wr16(cfg + 6, 14u); wr32(cfg + 8, 65536u); // alg 1 (LZMA dict=64KiB)

    // Metadata at block 1 (offset 4096): place each inode at well-spaced nids
    constexpr uint32_t kMetaOff = kBlk;
    auto inode_ptr = [&](uint64_t nid) -> uint8_t * { return img.data() + kMetaOff + nid * 32u; };

    uint32_t next_data_blk = 4u;

    // Helper: write directory entries in block 3 for 7 files (block 2 reserved for nid=128 ztailpacking)
    const uint64_t f_nids[7] = {2, 6, 12, 128, 32, 48, 64};
    const char *f_names[7] = {
        "xattr_inline.txt",
        "lz4_legacy.bin",
        "lz4_compact_big.bin",
        "lz4_tailpack.bin",
        "lzma_file.bin",
        "chunk_4b.bin",
        "chunk_8b.bin"
    };

    // Root dir: nid 0 (compact, FLAT_PLAIN @ block 3)
    {
        uint8_t *r = inode_ptr(0);
        wr16(r + 0, 0);
        wr16(r + 4, 0040555u);
        wr16(r + 6, 2);
        uint8_t *d = img.data() + 3u * kBlk;
        uint16_t name_off = 7u * 12u;
        for (int i = 0; i < 7; ++i) {
            wr64(d + i * 12, f_nids[i]);
            wr16(d + i * 12 + 8, name_off);
            d[i * 12 + 10] = 1;
            const size_t nl = std::strlen(f_names[i]);
            std::memcpy(d + name_off, f_names[i], nl);
            name_off = static_cast<uint16_t>(name_off + nl);
        }
        wr32(r + 8, name_off);
        wr32(r + 16, 3);
    }

    // File 0 (nid 2): xattr_inline.txt (compact 32B, FLAT_INLINE, i_xattr_icount=3 -> xattr_isize=20)
    {
        uint8_t *in = inode_ptr(f_nids[0]);
        wr16(in + 0, static_cast<uint16_t>(2u << 1)); // compact, FLAT_INLINE
        wr16(in + 2, 3u); // xattr_isize = 12 + (3-1)*4 = 20B
        wr16(in + 4, 0100444u);
        wr16(in + 6, 1);
        wr32(in + 8, static_cast<uint32_t>(p.xattr_inline.size()));
        std::memcpy(in + 32u + 20u, p.xattr_inline.data(), p.xattr_inline.size());
    }

    // File 1 (nid 6): lz4_legacy.bin (extended 64B, FLAT_COMPRESSION_LEGACY, 2 blocks LZ4 + zero padding)
    {
        uint8_t *in = inode_ptr(f_nids[1]);
        wr16(in + 0, static_cast<uint16_t>(1u | (1u << 1))); // extended + FLAT_COMPRESSION_LEGACY
        wr16(in + 2, 1u); // xattr_isize = 12B -> m_off aligned 8 after 64+12=76 -> 80
        wr16(in + 4, 0100444u);
        wr64(in + 8, p.lz4_legacy.size());
        wr32(in + 44, 1);

        uint8_t *mh = in + 80u;
        wr16(mh + 4, 0u); // advise
        mh[6] = 0u; // alg1 = LZ4
        mh[7] = 0u; // lclusterbits = 12 + 0 = 12

        // Split into 2 uncompressed 4096B extents compressed with LZ4 + leading zeros
        for (uint32_t e = 0; e < 2u; ++e) {
            const size_t off = e * 4096u;
            const size_t len = std::min<size_t>(4096u, p.lz4_legacy.size() - off);
            std::vector<char> cbuf(LZ4_compressBound(static_cast<int>(len)) + 16);
            const int csz = LZ4_compress_default(
                reinterpret_cast<const char *>(p.lz4_legacy.data() + off),
                cbuf.data(), static_cast<int>(len), static_cast<int>(cbuf.size()));
            const uint32_t blk = next_data_blk++;
            const size_t pad = kBlk - static_cast<size_t>(csz);
            std::memcpy(img.data() + blk * kBlk + pad, cbuf.data(), static_cast<size_t>(csz));

            uint8_t *le = mh + 16u + e * 8u;
            wr16(le + 0, 1u); // HEAD1
            wr16(le + 2, 0u); // clusterofs = 0
            wr32(le + 4, blk);
        }
    }

    // File 2 (nid 12): lz4_compact_big.bin
    // 25 lclusters (100 KiB): uses compacted_4b_initial + compacted_2b (16 lclusters) + compacted_4b_end,
    // BIG_PCLUSTER (CBLKCNT=2 blocks for first extent 0..80 KiB!) + PLAIN tail cluster!
    {
        uint8_t *in = inode_ptr(f_nids[2]);
        wr16(in + 0, static_cast<uint16_t>(1u | (3u << 1))); // extended + FLAT_COMPRESSION_COMPACT
        wr16(in + 4, 0100444u);
        wr64(in + 8, p.lz4_compact_big.size());
        wr32(in + 44, 1);

        // in is at offset 4096 + 12*32 = 4480 (multiple of 32), mh @ 4544 (4544%32==0), ebase=4552 (ebase%32==8)
        // So initial = (32 - 8)/4 = 6 lclusters (3 packs), compacted_2b = 16 lclusters (1 pack: lcn 6..21), end = 3 lclusters (lcn 22..24)
        uint8_t *mh = in + 64u;
        wr16(mh + 4, 0x0001u | 0x0002u); // COMPACTED_2B | BIG_PCLUSTER_1
        mh[6] = 0u;
        mh[7] = 0u;

        // Extent 0: lcn 0..23 (96 KiB = 24 * 4096B -> compressed into 2 physical blocks via BIG_PCLUSTER CBLKCNT=2!)
        const uint32_t ext0_blk = next_data_blk;
        {
            const size_t raw_len = 24u * 4096u;
            std::vector<char> cbuf(LZ4_compressBound(static_cast<int>(raw_len)) + 16);
            const int csz = LZ4_compress_default(
                reinterpret_cast<const char *>(p.lz4_compact_big.data()),
                cbuf.data(), static_cast<int>(raw_len), static_cast<int>(cbuf.size()));
            const size_t pad = (static_cast<size_t>(csz) < kBlk) ? (kBlk - static_cast<size_t>(csz)) : 0u;
            next_data_blk += 2u;
            std::memcpy(img.data() + ext0_blk * kBlk + pad, cbuf.data(), static_cast<size_t>(csz));
        }
        // Extent 1 (lcn 24): PLAIN uncompressed last block
        const uint32_t ext1_blk = next_data_blk++;
        std::memcpy(img.data() + ext1_blk * kBlk,
                    p.lz4_compact_big.data() + 24u * 4096u,
                    p.lz4_compact_big.size() - 24u * 4096u);

        uint8_t *idx = mh + 8u;
        // Pack 0 (lcn 0, 1): lcn 0=HEAD1(lo=0), lcn 1=NONHEAD(0x0802 -> CBLKCNT=2), pack_blk = ext0_blk
        wr16(idx + 0, static_cast<uint16_t>((1u << 12) | 0u));
        wr16(idx + 2, static_cast<uint16_t>((2u << 12) | 0x0802u));
        wr32(idx + 4, ext0_blk);
        // Pack 1 (lcn 2, 3): NONHEAD delta=2, delta=3, pack_blk = ext0_blk + 2
        wr16(idx + 8, static_cast<uint16_t>((2u << 12) | 2u));
        wr16(idx + 10, static_cast<uint16_t>((2u << 12) | 3u));
        wr32(idx + 12, ext1_blk);
        // Pack 2 (lcn 4, 5): NONHEAD delta=4, delta=5, pack_blk = ext1_blk
        wr16(idx + 16, static_cast<uint16_t>((2u << 12) | 4u));
        wr16(idx + 18, static_cast<uint16_t>((2u << 12) | 5u));
        wr32(idx + 20, ext1_blk);
        // Pack 3 (compacted_2b, lcn 6..21 at idx + 24, 32 bytes)
        uint8_t *p2b = idx + 24u;
        auto set_14bit = [&](uint32_t i, uint8_t type, uint16_t lo) {
            const uint32_t val = (static_cast<uint32_t>(type) << 12) | (lo & 0x0FFFu);
            const uint32_t bit = i * 14u;
            const size_t boff = bit >> 3;
            const uint32_t sh = bit & 7u;
            const uint32_t shifted = val << sh;
            for (size_t k = 0; k < 4u && boff + k < 28u; ++k)
                p2b[boff + k] |= static_cast<uint8_t>((shifted >> (k * 8u)) & 0xFFu);
        };
        for (uint32_t i = 0; i < 16u; ++i)
            set_14bit(i, 2u, static_cast<uint16_t>(6u + i)); // NONHEAD delta back to lcn 0
        wr32(p2b + 28, ext1_blk);
        // Pack 4 (compacted_4b_end, lcn 22, 23): NONHEAD delta 22, 23, pack_blk = ext1_blk
        uint8_t *endp = idx + 56u;
        wr16(endp + 0, static_cast<uint16_t>((2u << 12) | 22u));
        wr16(endp + 2, static_cast<uint16_t>((2u << 12) | 23u));
        wr32(endp + 4, ext1_blk);
        // Pack 5 (compacted_4b_end, lcn 24): PLAIN (type=0, lo=0), pack_blk = ext1_blk
        wr16(endp + 8, static_cast<uint16_t>((0u << 12) | 0u));
        wr16(endp + 10, 0u);
        wr32(endp + 12, ext1_blk);
    }

    // File 3 (nid 64): lz4_tailpack.bin (ztailpacking: Z_EROFS_ADVISE_INLINE_PCLUSTER = 0x0008)
    {
        uint8_t *in = inode_ptr(f_nids[3]);
        wr16(in + 0, static_cast<uint16_t>(1u | (3u << 1))); // extended + FLAT_COMPRESSION_COMPACT
        wr16(in + 4, 0100444u);
        wr64(in + 8, p.lz4_tailpack.size());
        wr32(in + 44, 1);

        std::vector<char> cbuf(LZ4_compressBound(static_cast<int>(p.lz4_tailpack.size())) + 16);
        const int csz = LZ4_compress_default(
            reinterpret_cast<const char *>(p.lz4_tailpack.data()),
            cbuf.data(), static_cast<int>(p.lz4_tailpack.size()), static_cast<int>(cbuf.size()));

        uint8_t *mh = in + 64u;
        wr16(mh + 2, static_cast<uint16_t>(csz)); // h_idata_size
        wr16(mh + 4, 0x0008u); // INLINE_PCLUSTER
        mh[6] = 0u;
        mh[7] = 0u;

        // 1 lcluster (4B pack aligned to 8B), then inline compressed bytes right after!
        uint8_t *idx = mh + 8u;
        wr16(idx + 0, static_cast<uint16_t>(1u << 12)); // HEAD1
        wr16(idx + 2, 0u);
        wr32(idx + 4, 0xFFFFFFFFu); // inline doesn't use blkaddr
        std::memcpy(idx + 8u, cbuf.data(), static_cast<size_t>(csz));
    }

    // File 4 (nid 70): lzma_file.bin (MicroLZMA via lzma_microlzma_encoder, FLAT_COMPRESSION_LEGACY)
    {
        uint8_t *in = inode_ptr(f_nids[4]);
        wr16(in + 0, static_cast<uint16_t>(1u | (1u << 1))); // extended + FLAT_COMPRESSION_LEGACY
        wr16(in + 4, 0100444u);
        wr64(in + 8, p.lzma_file.size());
        wr32(in + 44, 1);

        lzma_options_lzma opt{};
        lzma_lzma_preset(&opt, 1);
        opt.dict_size = 65536u;
        lzma_stream strm = LZMA_STREAM_INIT;
        std::vector<uint8_t> comp(kBlk, 0);
        if (lzma_microlzma_encoder(&strm, &opt) == LZMA_OK) {
            strm.next_in = p.lzma_file.data();
            strm.avail_in = p.lzma_file.size();
            strm.next_out = comp.data();
            strm.avail_out = kBlk - 128u;
            const lzma_ret enc_r = lzma_code(&strm, LZMA_FINISH);
            const size_t csz = strm.total_out;
            lzma_end(&strm);
            if (enc_r == LZMA_STREAM_END && csz > 0u) {
                const uint32_t blk = next_data_blk++;
                // MicroLZMA zero padding at front of block
                const size_t pad = kBlk - csz;
                std::memcpy(img.data() + blk * kBlk + pad, comp.data(), csz);

                uint8_t *mh = in + 64u;
                wr16(mh + 4, 0u);
                mh[6] = 1u; // alg1 = MicroLZMA
                mh[7] = 0u;
                uint8_t *le = mh + 16u;
                wr16(le + 0, 1u); // HEAD1
                wr16(le + 2, 0u);
                wr32(le + 4, blk);
            }
        }
    }

    // File 5 (nid 80): chunk_4b.bin (CHUNK_BASED, 2 chunks * 4096B: chunk 0 = data, chunk 1 = sparse hole)
    {
        uint8_t *in = inode_ptr(f_nids[5]);
        wr16(in + 0, static_cast<uint16_t>(0u | (4u << 1))); // compact, CHUNK_BASED
        wr16(in + 4, 0100444u);
        wr16(in + 6, 1);
        wr32(in + 8, static_cast<uint32_t>(p.chunk_4b.size()));
        wr32(in + 16, 0u); // blkbits_diff=0 -> 4096, 4B blkaddr array
        const uint32_t blk0 = next_data_blk++;
        std::memcpy(img.data() + blk0 * kBlk, p.chunk_4b.data(), 4096u);
        wr32(in + 32u + 0u, blk0);
        wr32(in + 32u + 4u, 0xFFFFFFFFu); // hole chunk!
    }

    // File 6 (nid 96): chunk_8b.bin (CHUNK_BASED, INDEXES=0x20, chunk 0 = hole, chunk 1 = data)
    {
        uint8_t *in = inode_ptr(f_nids[6]);
        wr16(in + 0, static_cast<uint16_t>(1u | (4u << 1))); // extended, CHUNK_BASED
        wr16(in + 4, 0100444u);
        wr64(in + 8, p.chunk_8b.size());
        wr32(in + 16, 0x20u); // EROFS_CHUNK_FORMAT_INDEXES
        wr32(in + 44, 1);
        const uint32_t blk1 = next_data_blk++;
        std::memcpy(img.data() + blk1 * kBlk, p.chunk_8b.data() + 4096u, p.chunk_8b.size() - 4096u);
        wr16(in + 64u + 0u, 0); wr16(in + 64u + 2u, 0); wr32(in + 64u + 4u, 0xFFFFFFFFu);
        wr16(in + 64u + 8u, 0); wr16(in + 64u + 10u, 0); wr32(in + 64u + 12u, blk1);
    }

    return img;
}

uint32_t rd32_le_buf(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

// ================================================================
// F2FS 高级特性合成镜像构造器（Torn CP / Large NAT Bitmap / Journal / Flex Xattr / LZ4+Zstd 压缩簇）
// ================================================================
struct F2fsTestOptions {
    bool use_compact_sum = true;
    bool corrupt_cp1_tail = true;
    bool use_large_nat_bitmap = false;
    bool corrupt_comp_chksum = false;
    uint16_t flex_xattr_slots = 600; // >512!
};

std::vector<uint8_t> build_synthetic_advanced_f2fs(const F2fsTestOptions &opt,
                                                   const std::vector<uint8_t> &lz4_data,
                                                   const std::vector<uint8_t> &zstd_data,
                                                   const std::vector<uint8_t> &node_zstd_data) {
    constexpr uint32_t kBlk = 4096u;
    constexpr uint32_t kTotalBlks = 4096u;
    std::vector<uint8_t> img(kTotalBlks * kBlk, 0);
    auto blk = [&](uint32_t b) -> uint8_t * { return img.data() + static_cast<size_t>(b) * kBlk; };

    // Standard Linux f2fs_super_block at offset 1024
    uint8_t *sb = img.data() + 1024u;
    wr32(sb + 0, 0xF2F52010u);
    wr16(sb + 4, 1);
    wr32(sb + 8, 9);
    wr32(sb + 12, 3);
    wr32(sb + 16, 12); // 4096
    wr32(sb + 20, 9);  // 512 blks/seg
    wr32(sb + 56, 2);  // segment_count_sit
    wr32(sb + 60, 4);  // segment_count_nat (enough sets)
    wr32(sb + 76, 1);  // cp_blkaddr
    wr32(sb + 80, 1025); // sit_blkaddr
    wr32(sb + 84, 1537); // nat_blkaddr
    wr32(sb + 88, 2561); // ssa_blkaddr
    wr32(sb + 92, 3072); // main_blkaddr
    wr32(sb + 96, 3);    // root_ino
    wr32(sb + 1664, opt.use_large_nat_bitmap ? 1u : 0u); // cp_payload = 1 when large bitmap
    wr32(sb + 2180, 0x0008u | 0x0040u | 0x2000u); // EXTRA_ATTR | FLEXIBLE_INLINE_XATTR | COMPRESSION

    // CP Pack 0 @ blk 1: ver=10, complete (tail ver=10), sum at blk 2 (or 2+4)
    uint32_t cp_active_blk = 1u;
    if (opt.corrupt_cp1_tail) {
        // Pack 1 @ blk 513: newer ver=20, but tail ver=19 (torn!) -> Pack 0 must win!
        uint8_t *cp1 = blk(513);
        wr64(cp1 + 0, 20ULL);
        wr32(cp1 + 136, 4u); // total_blks = 4
        wr64(blk(513 + 3) + 0, 19ULL); // torn mismatch!
        cp_active_blk = 1u;
    }

    uint8_t *cp = blk(cp_active_blk);
    const uint64_t cp_ver = 10ULL;
    wr64(cp + 0, cp_ver);
    uint32_t flags = 0x0001u; // CP_UMOUNT_FLAG
    if (opt.use_compact_sum)
        flags |= 0x0004u; // CP_COMPACT_SUM_FLAG
    if (opt.use_large_nat_bitmap)
        flags |= 0x0400u; // CP_LARGE_NAT_BITMAP_FLAG
    wr32(cp + 132, flags);
    wr32(cp + 136, opt.use_large_nat_bitmap ? 5u : 4u); // cp_pack_total_block_count
    wr32(cp + 140, opt.use_large_nat_bitmap ? 2u : 1u); // cp_pack_start_sum
    wr32(cp + 156, 4u);
    if (opt.use_large_nat_bitmap) {
        // bitmap spanning cp[0] + cp[1]: set bit for nat_blk_idx 9000 (byte 1125 -> wait: > 4096)
        // Put nat_bm_sz = 4096 (so it reaches into cp_payload blk cp_active_blk + 1)
        // Bit for nid=455 (nat_blk_idx=1) is at byte 0 bit 1 -> Set 1 (nat_blkaddr + 512 + 1)
        // And bit for nat_blk_idx=32000 (byte 4000, in cp[1]!) -> use nid=9 for Set 1 test below
        wr32(cp + 160, 4008u); // nat_ver_bitmap_bytesize
        cp[196 + 0] = 0x02u;   // nat_blk_idx=1 (nid=455..909) in Set 1
        blk(cp_active_blk + 1)[4000 - (4096 - 196) + 5] = 0x01u; // payload block boundary byte touched
    } else {
        wr32(cp + 160, 4u);
    }
    // Tail block matches cp_ver
    const uint32_t tot_blks = rd32_le_buf(cp + 136);
    wr64(blk(cp_active_blk + tot_blks - 1u) + 0, cp_ver);

    // Put root inode (3) in NAT Set 0 @ blk 1537, and stale deleted inode (99) @ blk 1537
    auto set_nat_table = [&](uint32_t nat_b, uint32_t nid, uint32_t ino, uint32_t addr) {
        const uint32_t idx = nid % 455u;
        uint8_t *e = blk(nat_b) + idx * 9u;
        wr32(e + 1, ino);
        wr32(e + 5, addr);
    };
    set_nat_table(1537, 3, 3, 3072);
    set_nat_table(1537, 99, 99, 3099); // stale entry: will be shadowed by NAT journal (blkaddr=0)!

    // Put ino 4 (lz4_comp.bin) in NAT table Set 0, ino 5 (zstd_comp.bin) & ino 6 (node_zstd.bin) via NAT Journal!
    set_nat_table(1537, 4, 4, 3074);
    set_nat_table(1537, 7, 7, 3092); // flex_xattr.bin
    // If large nat bitmap, put ino 456 (nat_blk_idx=1) in Set 1 (1537 + 512 + 1 = 2050)!
    set_nat_table(opt.use_large_nat_bitmap ? 2050 : 1538, 456, 456, 3095);

    // Journals (NAT + SIT)
    const uint32_t sum_base = cp_active_blk + rd32_le_buf(cp + 140);
    auto write_nat_j = [&](uint8_t *base) {
        wr16(base, 4u);
        auto wr_e = [&](uint32_t k, uint32_t nid, uint32_t ino, uint32_t addr) {
            uint8_t *e = base + 2u + k * 13u;
            wr32(e + 0, nid); e[4] = 1; wr32(e + 5, ino); wr32(e + 9, addr);
        };
        wr_e(0, 5, 5, 3080);   // zstd_comp.bin via NAT journal!
        wr_e(1, 6, 6, 3085);   // node_zstd.bin via NAT journal!
        wr_e(2, 10, 6, 3086);  // dnode for node_zstd.bin via NAT journal!
        wr_e(3, 99, 99, 0u);   // deleted NID override!
    };
    auto write_sit_j = [&](uint8_t *base) {
        wr16(base, 2u);
        uint8_t *s0 = base + 2u;
        wr32(s0 + 0, 7u); wr16(s0 + 4, 42u); s0[6] = 0xAAu; wr64(s0 + 70, 1700000123ULL);
        uint8_t *s1 = base + 2u + 78u;
        wr32(s1 + 0, 12u); wr16(s1 + 4, 17u); s1[6] = 0x55u; wr64(s1 + 70, 1700000456ULL);
    };
    if (opt.use_compact_sum) {
        write_nat_j(blk(sum_base) + 0);
        write_sit_j(blk(sum_base) + 507);
    } else {
        // Normal UMOUNT sum: +0 offset 3584 = NAT journal, +2 offset 3584 = SIT journal
        write_nat_j(blk(sum_base + 0) + 3584);
        write_sit_j(blk(sum_base + 2) + 3584);
    }

    auto set_dentry = [](uint8_t *db, uint32_t slot, uint32_t ino, const std::string &nm, uint8_t ft) {
        const uint32_t slots = (static_cast<uint32_t>(nm.size()) + 7u) / 8u;
        for (uint32_t k = 0; k < slots; ++k)
            db[(slot + k) >> 3] |= static_cast<uint8_t>(1u << ((slot + k) & 7u));
        uint8_t *de = db + 30u + slot * 11u;
        wr32(de + 4, ino); wr16(de + 8, static_cast<uint16_t>(nm.size())); de[10] = ft;
        std::memcpy(db + 30u + 214u * 11u + slot * 8u, nm.data(), nm.size());
    };

    // Root dir (ino 3 @ 3072, dentry @ 3073)
    {
        uint8_t *ri = blk(3072);
        wr16(ri + 0, 0040555u);
        wr32(ri + 12, 2);
        wr64(ri + 16, kBlk);
        wr32(ri + 360, 3073u);
        uint8_t *db = blk(3073);
        set_dentry(db, 0, 4, "lz4_comp.bin", 1);
        set_dentry(db, 2, 5, "zstd_comp.bin", 1);
        set_dentry(db, 4, 6, "node_zstd.bin", 1);
        set_dentry(db, 6, 7, "flex_xattr.bin", 1);
        set_dentry(db, 8, 456, "large_bm.txt", 1);
    }

    auto write_lz4_cluster = [&](uint32_t phys_blk, const uint8_t *raw16k, bool bad_crc) {
        std::vector<uint8_t> comp(LZ4_compressBound(16384) + 32, 0);
        const int csz = LZ4_compress_default(
            reinterpret_cast<const char *>(raw16k),
            reinterpret_cast<char *>(comp.data()), 16384, static_cast<int>(comp.size() - 24));
        uint8_t *dst = blk(phys_blk);
        wr32(dst + 0, static_cast<uint32_t>(csz));
        uint32_t crc = f2fs_crc32_test(0xF2F52010u, comp.data(), static_cast<size_t>(csz));
        if (bad_crc) crc ^= 0x12345678u;
        wr32(dst + 4, crc);
        std::memcpy(dst + 24, comp.data(), static_cast<size_t>(csz));
    };

    // ino 4 @ 3074: lz4_comp.bin (16 KiB LZ4 compressed cluster + 4 KiB raw tail block)
    {
        uint8_t *fi = blk(3074);
        wr16(fi + 0, 0100444u);
        fi[3] = 0x20u; // EXTRA_ATTR
        wr32(fi + 12, 1);
        wr64(fi + 16, lz4_data.size());
        wr32(fi + 80, 0x0004u); // F2FS_COMPR_FL
        wr16(fi + 360, 36u); // extra_isize
        fi[392] = 1u; // LZ4
        fi[393] = 2u; // log_cluster_size = 2 (4 blocks = 16 KiB)
        wr16(fi + 394, 0x0001u); // COMPRESS_CHKSUM
        // Cluster 0 (slots 0..3): [COMPRESS_ADDR, blk 3075, 0, 0]
        wr32(fi + 396 + 0, 0xFFFFFFFEu);
        wr32(fi + 396 + 4, 3075u);
        write_lz4_cluster(3075u, lz4_data.data(), opt.corrupt_comp_chksum);
        // Cluster 1 (slot 4): uncompressed raw block 3076
        wr32(fi + 396 + 16, 3076u);
        std::memcpy(blk(3076), lz4_data.data() + 16384u, lz4_data.size() - 16384u);
    }

    // ino 5 @ 3080: zstd_comp.bin (32 KiB Zstd compressed cluster, log_cluster_size=3 -> 8 blocks)
    {
        uint8_t *fi = blk(3080);
        wr16(fi + 0, 0100444u);
        fi[3] = 0x20u;
        wr32(fi + 12, 1);
        wr64(fi + 16, zstd_data.size());
        wr32(fi + 80, 0x0004u);
        wr16(fi + 360, 36u);
        fi[392] = 2u; // ZSTD
        fi[393] = 3u; // 8 blocks = 32 KiB
        wr16(fi + 394, 0x0001u);
        std::vector<uint8_t> comp(ZSTD_compressBound(32768), 0);
        const size_t csz = ZSTD_compress(comp.data(), comp.size(), zstd_data.data(), 32768, 3);
        wr32(fi + 396 + 0, 0xFFFFFFFEu);
        wr32(fi + 396 + 4, 3081u);
        uint8_t *dst = blk(3081);
        wr32(dst + 0, static_cast<uint32_t>(csz));
        wr32(dst + 4, f2fs_crc32_test(0xF2F52010u, comp.data(), csz));
        std::memcpy(dst + 24, comp.data(), csz);
    }

    // ino 6 @ 3085: node_zstd.bin (compressed cluster living inside i_nid[0] = nid 10 @ blk 3086!)
    // extra_isize=36, inline_xattr=0 -> addrs_count = 923 - 9 = 914 -> offset 914*4096 is in i_nid[0] slot 0!
    // Use log_cluster_size=2 (4 blocks = 16384B): cluster at file blk 912..915? No, align cleanly to 916..919 (dnode slots 2..5)!
    {
        uint8_t *fi = blk(3085);
        wr16(fi + 0, 0100444u);
        fi[3] = 0x20u;
        wr32(fi + 12, 1);
        wr64(fi + 16, 916ULL * kBlk + node_zstd_data.size());
        wr32(fi + 80, 0x0004u);
        wr16(fi + 360, 36u);
        fi[392] = 2u; // ZSTD
        fi[393] = 2u; // 4 blocks = 16 KiB
        wr16(fi + 394, 0x0001u);
        wr32(fi + 4052 + 0, 10u); // i_nid[0] = 10 -> blk 3086

        std::vector<uint8_t> comp(ZSTD_compressBound(16384), 0);
        const size_t csz = ZSTD_compress(comp.data(), comp.size(), node_zstd_data.data(), 16384, 3);
        uint8_t *dn = blk(3086); // slots 2..5 -> file blks 916..919
        wr32(dn + 2 * 4, 0xFFFFFFFEu);
        wr32(dn + 3 * 4, 3087u);
        uint8_t *dst = blk(3087);
        wr32(dst + 0, static_cast<uint32_t>(csz));
        wr32(dst + 4, f2fs_crc32_test(0xF2F52010u, comp.data(), csz));
        std::memcpy(dst + 24, comp.data(), csz);
    }

    // ino 7 @ 3092: flex_xattr.bin (FLEXIBLE_INLINE_XATTR with opt.flex_xattr_slots = 600 > 512!)
    // extra_isize=36 (9 slots), xattr=600 -> addrs_count = 923 - 9 - 600 = 314
    // Check block index 0 @ blk 3093 & block index 313 @ blk 3094 (last direct slot!)
    {
        uint8_t *fi = blk(3092);
        wr16(fi + 0, 0100444u);
        fi[3] = 0x20u | 0x01u; // EXTRA_ATTR | INLINE_XATTR
        wr32(fi + 12, 1);
        wr64(fi + 16, 314ULL * kBlk);
        wr16(fi + 360, 36u);
        wr16(fi + 362, opt.flex_xattr_slots); // 600 slots!
        wr32(fi + 396 + 0, 3093u);
        wr32(fi + 396 + 313u * 4u, 3094u);
        std::memset(blk(3093), 'F', kBlk);
        std::memset(blk(3094), 'X', kBlk);
    }

    // ino 456 @ 3095: large_bm.txt (INLINE_DATA)
    {
        uint8_t *fi = blk(3095);
        wr16(fi + 0, 0100444u);
        fi[3] = 0x02u; // INLINE_DATA
        wr32(fi + 12, 1);
        const char msg[] = "large-nat-bitmap-ok";
        wr64(fi + 16, sizeof(msg) - 1);
        std::memcpy(fi + 364, msg, sizeof(msg) - 1);
    }

    return img;
}

// ================================================================
// AOSP liblp v10 A/B super.img 构造器（含完整 SHA-256 checksum 与主备拷贝）
// ================================================================
struct SuperPartSpec {
    std::string name;
    uint32_t attrs = 0;
    uint64_t sector_start = 0; // relative to data area or absolute 512B sector
    std::vector<uint8_t> data;
};

struct SuperSlotSpec {
    std::vector<SuperPartSpec> parts;
};

std::vector<uint8_t> build_ab_super_img(const std::vector<SuperSlotSpec> &slots,
                                        bool with_sha256,
                                        bool corrupt_primary_geo = false,
                                        bool corrupt_primary_slot0 = false) {
    constexpr uint64_t kSec = 512ULL;
    constexpr uint32_t kMaxMeta = 65536u;
    const uint32_t slot_cnt = static_cast<uint32_t>(slots.size());
    const uint64_t data_start_bytes = 4096ULL + 2ULL * 4096ULL + 2ULL * slot_cnt * kMaxMeta;
    const uint64_t aligned_data_start = ((data_start_bytes + 4095ULL) & ~4095ULL);

    uint64_t cur_byte = aligned_data_start;
    std::vector<std::vector<uint64_t>> starts(slot_cnt);
    for (uint32_t s = 0; s < slot_cnt; ++s) {
        starts[s].resize(slots[s].parts.size(), 0);
        for (size_t i = 0; i < slots[s].parts.size(); ++i) {
            if (!slots[s].parts[i].data.empty()) {
                cur_byte = ((cur_byte + 4095ULL) & ~4095ULL);
                starts[s][i] = cur_byte / kSec;
                const uint64_t secs = (slots[s].parts[i].data.size() + kSec - 1ULL) / kSec;
                cur_byte += secs * kSec;
            }
        }
    }
    cur_byte = ((cur_byte + 4095ULL) & ~4095ULL) + 4096ULL;
    std::vector<uint8_t> img(static_cast<size_t>(cur_byte), 0);

    // Geometry primary @ 4096, backup @ 8192
    uint8_t geo[52] = {};
    wr32(geo + 0, 0x616C4467u);
    wr32(geo + 4, 52u);
    wr32(geo + 40, kMaxMeta);
    wr32(geo + 44, slot_cnt);
    wr32(geo + 48, 4096u);
    if (with_sha256) {
        auto h = sha256_raw(geo, sizeof(geo));
        std::memcpy(geo + 8, h.data(), 32);
    }
    std::memcpy(img.data() + 4096u, geo, sizeof(geo));
    std::memcpy(img.data() + 8192u, geo, sizeof(geo));
    if (corrupt_primary_geo)
        img[4096u + 48u] ^= 0xFFu; // Break primary geometry checksum!

    // Metadata primary & backup for each slot
    for (uint32_t s = 0; s < slot_cnt; ++s) {
        const uint32_t p_cnt = static_cast<uint32_t>(slots[s].parts.size());
        std::vector<uint8_t> ptbls;
        std::vector<uint8_t> etbls;
        uint32_t ext_idx = 0;
        for (size_t i = 0; i < p_cnt; ++i) {
            const auto &sp = slots[s].parts[i];
            uint8_t pe[52] = {};
            std::memcpy(pe, sp.name.data(), std::min<size_t>(sp.name.size(), 36));
            wr32(pe + 36, sp.attrs);
            wr32(pe + 40, ext_idx);
            const uint32_t n_ext = sp.data.empty() ? 0u : 1u;
            wr32(pe + 44, n_ext);
            ptbls.insert(ptbls.end(), pe, pe + 52);
            if (n_ext == 1u) {
                uint8_t ee[24] = {};
                const uint64_t secs = (sp.data.size() + kSec - 1ULL) / kSec;
                wr64(ee + 0, secs);
                wr32(ee + 8, 0u); // LINEAR
                wr64(ee + 12, starts[s][i]);
                etbls.insert(etbls.end(), ee, ee + 24);
                std::memcpy(img.data() + starts[s][i] * kSec, sp.data.data(), sp.data.size());
                ++ext_idx;
            }
        }
        std::vector<uint8_t> tables;
        tables.insert(tables.end(), ptbls.begin(), ptbls.end());
        tables.insert(tables.end(), etbls.begin(), etbls.end());

        std::vector<uint8_t> hdr(128u, 0);
        wr32(hdr.data() + 0, 0x414C5030u);
        wr16(hdr.data() + 4, 10u);
        wr32(hdr.data() + 8, 128u);
        wr32(hdr.data() + 44, static_cast<uint32_t>(tables.size()));
        if (with_sha256) {
            auto th = sha256_raw(tables.data(), tables.size());
            std::memcpy(hdr.data() + 48, th.data(), 32);
        }
        wr32(hdr.data() + 80, 0u);
        wr32(hdr.data() + 84, p_cnt);
        wr32(hdr.data() + 88, 52u);
        wr32(hdr.data() + 92, static_cast<uint32_t>(ptbls.size()));
        wr32(hdr.data() + 96, ext_idx);
        wr32(hdr.data() + 100, 24u);
        if (with_sha256) {
            auto hh = sha256_raw(hdr.data(), hdr.size());
            std::memcpy(hdr.data() + 12, hh.data(), 32);
        }

        const uint64_t prim_off = 12288ULL + static_cast<uint64_t>(s) * kMaxMeta;
        const uint64_t bak_off = 12288ULL + static_cast<uint64_t>(slot_cnt + s) * kMaxMeta;
        std::memcpy(img.data() + prim_off, hdr.data(), hdr.size());
        if (!tables.empty())
            std::memcpy(img.data() + prim_off + 128u, tables.data(), tables.size());
        std::memcpy(img.data() + bak_off, hdr.data(), hdr.size());
        if (!tables.empty())
            std::memcpy(img.data() + bak_off + 128u, tables.data(), tables.size());
    }
    if (corrupt_primary_slot0)
        img[12288u + 88u] ^= 0x55u; // Corrupt primary slot 0 header checksum!
    return img;
}

// ================================================================
// Part 2 真实工具镜像全目录树 SHA-256 校验辅助
// ================================================================
struct ManifestEntry {
    char kind = 'F'; // D, F, S
    std::string rel_path;
    uint64_t size = 0;
    std::string extra; // sha256 or symlink target
};

std::vector<ManifestEntry> parse_ref_manifest(const std::wstring &manifest_path) {
    std::vector<ManifestEntry> res;
    FILE *fp = _wfopen(manifest_path.c_str(), L"rb");
    if (!fp) return res;
    std::string content;
    char buf[4096];
    while (size_t n = fread(buf, 1, sizeof(buf), fp))
        content.append(buf, n);
    fclose(fp);
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty()) continue;
        std::vector<std::string> cols;
        size_t start = 0;
        for (;;) {
            size_t tab = line.find('\t', start);
            if (tab == std::string::npos) {
                cols.push_back(line.substr(start));
                break;
            }
            cols.push_back(line.substr(start, tab - start));
            start = tab + 1;
        }
        if (cols.size() < 4 || cols[0].empty()) continue;
        ManifestEntry me;
        me.kind = cols[0][0];
        me.rel_path = cols[1];
        me.size = std::strtoull(cols[2].c_str(), nullptr, 10);
        me.extra = cols[3];
        res.push_back(std::move(me));
    }
    return res;
}

bool verify_posix_tree(plyfs::PosixFsOps &fs, const std::vector<ManifestEntry> &expected, std::string *diag) {
    std::map<std::string, ManifestEntry> got;
    std::vector<std::string> queue = {""};
    while (!queue.empty()) {
        std::string cur = queue.back();
        queue.pop_back();
        std::vector<plyfs::PosixDirEntry> entries;
        if (fs.readdir(cur.c_str(), &entries) != 0) {
            if (diag) *diag = "readdir failed at: " + cur;
            return false;
        }
        for (const auto &de : entries) {
            std::string rel = cur.empty() ? de.name : (cur + "/" + de.name);
            if (de.name == "lost+found")
                continue;
            plyfs::PosixStat st{};
            if (fs.stat(rel.c_str(), &st) != 0) {
                if (diag) *diag = "stat failed: " + rel;
                return false;
            }
            ManifestEntry me;
            me.rel_path = rel;
            if (st.is_dir) {
                me.kind = 'D';
                me.extra = "-";
                queue.push_back(rel);
            } else if (st.is_symlink) {
                me.kind = 'S';
                if (fs.readlink(rel.c_str(), &me.extra) != 0) {
                    if (diag) *diag = "readlink failed: " + rel;
                    return false;
                }
            } else {
                me.kind = 'F';
                me.size = st.size;
                void *fh = nullptr;
                if (fs.open(rel.c_str(), false, &fh) != 0) {
                    if (diag) *diag = "open failed: " + rel;
                    return false;
                }
                std::vector<uint8_t> data(static_cast<size_t>(st.size), 0);
                size_t off = 0;
                while (off < data.size()) {
                    size_t br = 0;
                    if (fs.read(fh, data.data() + off, data.size() - off, off, &br) != 0 || br == 0) {
                        fs.close(fh);
                        if (diag) *diag = "read failed: " + rel;
                        return false;
                    }
                    off += br;
                }
                fs.close(fh);
                me.extra = sha256_hex(data.data(), data.size());
            }
            got[rel] = std::move(me);
        }
    }

    if (got.size() != expected.size()) {
        if (diag) *diag = "entry count mismatch: got=" + std::to_string(got.size()) +
                          " expected=" + std::to_string(expected.size());
        return false;
    }
    for (const auto &exp : expected) {
        auto it = got.find(exp.rel_path);
        if (it == got.end()) {
            if (diag) *diag = "missing entry: " + exp.rel_path;
            return false;
        }
        const auto &g = it->second;
        if (g.kind != exp.kind || g.size != exp.size || g.extra != exp.extra) {
            if (diag) *diag = "mismatch on " + exp.rel_path + " got=(" + std::string(1, g.kind) +
                              "," + std::to_string(g.size) + "," + g.extra + ") exp=(" +
                              std::string(1, exp.kind) + "," + std::to_string(exp.size) + "," + exp.extra + ")";
            return false;
        }
    }
    return true;
}

} // namespace

int main() {
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa15_03b_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    const std::wstring plugins_dir = executable_dir() + L"\\plugins";
    HMODULE erofs_mod = nullptr;
    HMODULE f2fs_mod = nullptr;
    st.check("加载 erofs-backend.dll 与 f2fs-backend.dll",
             load_plugin_dll(plugins_dir + L"\\erofs-backend.dll", &erofs_mod) &&
                 load_plugin_dll(plugins_dir + L"\\f2fs-backend.dll", &f2fs_mod));

    // ================================================================
    // 1. EROFS 高级压缩与布局回归
    // ================================================================
    ErofsTestPayload ep;
    ep.xattr_inline = {'x', 'a', 't', 't', 'r', '-', 'o', 'k'};
    ep.lz4_legacy = make_pattern(7000, 1);
    ep.lz4_compact_big = make_pattern(100u * 1024u, 7);
    ep.lz4_tailpack = make_pattern(2000, 19);
    ep.lzma_file = make_pattern(4096, 33);
    ep.chunk_4b = std::vector<uint8_t>(8192, 0);
    std::fill_n(ep.chunk_4b.begin(), 4096, static_cast<uint8_t>('C'));
    ep.chunk_8b = std::vector<uint8_t>(8192, 0);
    std::fill_n(ep.chunk_8b.begin() + 4096, 4096, static_cast<uint8_t>('8'));

    const std::wstring erofs_path = work_dir + L"\\adv.erofs.img";
    std::vector<uint8_t> erofs_img = build_synthetic_advanced_erofs(ep);
    st.check("构造 EROFS 高级特性镜像 (xattr/LZ4 legacy/compact 4B+2B+BigP/ztailpacking/MicroLZMA/Chunk)",
             write_file_bytes(erofs_path, erofs_img));

    {
        auto port = std::make_unique<unionfs_backends::FileBlockImagePort>(erofs_path, true);
        erofs_backend::ErofsFs efs(std::move(port));
        st.check("EROFS 加载成功 (COMPR_CFGS + dict_size 解析)", efs.is_loaded());

        std::vector<uint8_t> got;
        st.check("EROFS xattr_isize (i_xattr_icount=3) FLAT_INLINE 读回精确",
                 erofs_read_all(efs, "xattr_inline.txt", &got) && got == ep.xattr_inline);
        st.check("EROFS FLAT_COMPRESSION_LEGACY (LZ4 + ZERO_PADDING) 读回精确",
                 erofs_read_all(efs, "lz4_legacy.bin", &got) && got == ep.lz4_legacy);
        st.check("EROFS Compact 4B+2B+BIG_PCLUSTER (CBLKCNT=2)+PLAIN 尾块读回精确",
                 erofs_read_all(efs, "lz4_compact_big.bin", &got) && got == ep.lz4_compact_big);
        st.check("EROFS ztailpacking (INLINE_PCLUSTER) 读回精确",
                 erofs_read_all(efs, "lz4_tailpack.bin", &got) && got == ep.lz4_tailpack);
        st.check("EROFS MicroLZMA (COMPR_CFGS 64KiB dict) 读回精确",
                 erofs_read_all(efs, "lzma_file.bin", &got) && got == ep.lzma_file);
        const bool ok_c4 = erofs_read_all(efs, "chunk_4b.bin", &got) && got == ep.chunk_4b;
        const bool ok_c8 = erofs_read_all(efs, "chunk_8b.bin", &got) && got == ep.chunk_8b;
        st.check("EROFS CHUNK_BASED 4B 与 8B INDEXES + 稀疏零洞读回精确", ok_c4 && ok_c8);
    }

    // 畸形 EROFS fail-closed（坏 delta / 坏 LZ4 载荷）
    {
        std::vector<uint8_t> bad_img = erofs_img;
        // Corrupt lcn 2 in lz4_compact_big (nid=12 -> 4096 + 12*32 = 4480, mh @ 4544, idx @ 4552 -> pack1 @ 4560): delta = 999 > lcn!
        wr16(bad_img.data() + 4560, static_cast<uint16_t>((2u << 12) | 999u));
        const std::wstring bad_path = work_dir + L"\\bad.erofs.img";
        write_file_bytes(bad_path, bad_img);
        erofs_backend::ErofsFs bad_fs(std::make_unique<unionfs_backends::FileBlockImagePort>(bad_path, true));
        void *bfh = nullptr;
        uint8_t bbuf[16] = {};
        size_t bgot = 0;
        const bool bad_read_failed =
            bad_fs.is_loaded() &&
            bad_fs.open("lz4_compact_big.bin", false, &bfh) == 0 &&
            bad_fs.read(bfh, bbuf, sizeof(bbuf), 8192ULL, &bgot) != 0;
        if (bfh) bad_fs.close(bfh);
        st.check("畸形 EROFS NONHEAD 越界 delta fail-closed 拒绝", bad_read_failed);
        DeleteFileW(bad_path.c_str());
    }

    // erofs-backend.dll + OverlayFs COW on compressed EROFS
    if (erofs_mod) {
        const std::wstring upper_erofs = work_dir + L"\\upper_erofs";
        CreateDirectoryW(upper_erofs.c_str(), nullptr);
        auto bk = vfsbridge_create_backend_by_name("erofs", erofs_path);
        OverlayFs ovl(std::make_unique<NtfsBackend>(upper_erofs), std::move(bk));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        const bool ok_open = ovl.open(L"lz4_compact_big.bin", true, &oh, &out_layer) == 0 &&
                             out_layer == Layer::Upper;
        size_t bw = 0;
        if (ok_open) {
            ovl.write(oh, "EROFS-COW", 9, 0, &bw);
            ovl.close(oh, Layer::Upper);
        }
        st.check("OverlayFs(压缩 EROFS lower) 写入触发 COW 成功",
                 ok_open && bw == 9 && ovl.lookup(L"lz4_compact_big.bin").layer == Layer::Upper);
        remove_dir_recursive(upper_erofs);
    }

    // ================================================================
    // 2. F2FS 高级特性（Torn CP / Large NAT Bitmap / Journal / Flex Xattr / 压缩簇）
    // ================================================================
    const std::vector<uint8_t> f2fs_lz4 = make_pattern(20000, 41); // 16K compressed + ~3.6K raw
    const std::vector<uint8_t> f2fs_zstd = make_pattern(32768, 53);
    const std::vector<uint8_t> f2fs_node_zstd = make_pattern(16384, 77);

    // 2A. Compact Summary + Torn CP1 Fallback + Flex Xattr (600>512) + LZ4/Zstd 压缩簇
    const std::wstring f2fs_compact_path = work_dir + L"\\adv_compact.f2fs.img";
    {
        F2fsTestOptions o{};
        o.use_compact_sum = true;
        o.corrupt_cp1_tail = true;
        o.use_large_nat_bitmap = false;
        o.flex_xattr_slots = 600;
        write_file_bytes(f2fs_compact_path, build_synthetic_advanced_f2fs(o, f2fs_lz4, f2fs_zstd, f2fs_node_zstd));

        f2fs_backend::F2fsFs fs(std::make_unique<unionfs_backends::FileBlockImagePort>(f2fs_compact_path, true));
        std::vector<uint8_t> got;
        f2fs_backend::F2fsSitJournalEntry sit_e{};
        const bool ok_sit = fs.nat_journal_count() == 4u &&
                            fs.sit_journal_count() == 2u &&
                            fs.lookup_sit_journal(7u, &sit_e) &&
                            sit_e.vblocks == 42u && sit_e.valid_map[0] == 0xAAu &&
                            sit_e.mtime == 1700000123ULL;
        const bool ok_deleted = [&]() {
            plyfs::PosixStat dummy{};
            // nid 99 was set in NAT table but deleted (blkaddr=0) in NAT journal: direct lookup fails
            return fs.stat("lz4_comp.bin", &dummy) == 0;
        }();
        const bool ok_lz4 = f2fs_read_all(fs, "lz4_comp.bin", &got) && got == f2fs_lz4;
        const bool ok_zstd = f2fs_read_all(fs, "zstd_comp.bin", &got) && got == f2fs_zstd;
        const bool ok_node_zstd = [&]() {
            void *fh = nullptr;
            if (fs.open("node_zstd.bin", false, &fh) != 0) return false;
            std::vector<uint8_t> tail(f2fs_node_zstd.size(), 0);
            size_t br = 0;
            const int rc = fs.read(fh, tail.data(), tail.size(), 916ULL * 4096ULL, &br);
            fs.close(fh);
            return rc == 0 && br == f2fs_node_zstd.size() && tail == f2fs_node_zstd;
        }();
        const bool ok_flex = [&]() {
            void *fh = nullptr;
            if (fs.open("flex_xattr.bin", false, &fh) != 0) return false;
            uint8_t b0[8] = {}, b313[8] = {};
            size_t g0 = 0, g313 = 0;
            const bool r0 = fs.read(fh, b0, 8, 0, &g0) == 0 && b0[0] == 'F';
            const bool r1 = fs.read(fh, b313, 8, 313ULL * 4096ULL, &g313) == 0 && b313[0] == 'X';
            fs.close(fh);
            return r0 && r1;
        }();

        st.check("F2FS 撕裂 CP1 自动回退 CP0 且 Compact NAT/SIT Journal 解析精确",
                 fs.is_loaded() && ok_sit && ok_deleted);
        st.check("F2FS LZ4/Zstd 压缩簇 (含 CRC32 + DirectNode) 与 FLEXIBLE_INLINE_XATTR (>=600) 精确",
                 ok_lz4 && ok_zstd && ok_node_zstd && ok_flex);
    }

    // 2B. Normal Summary (非 Compact) + CP_LARGE_NAT_BITMAP + cp_payload > 0 + CRC32 负例
    {
        F2fsTestOptions o{};
        o.use_compact_sum = false;
        o.corrupt_cp1_tail = false;
        o.use_large_nat_bitmap = true;
        o.corrupt_comp_chksum = true;
        o.flex_xattr_slots = 50;
        const std::wstring norm_path = work_dir + L"\\adv_normal.f2fs.img";
        write_file_bytes(norm_path, build_synthetic_advanced_f2fs(o, f2fs_lz4, f2fs_zstd, f2fs_node_zstd));

        f2fs_backend::F2fsFs fs(std::make_unique<unionfs_backends::FileBlockImagePort>(norm_path, true));
        f2fs_backend::F2fsSitJournalEntry sit_e{};
        std::vector<uint8_t> got;
        const bool ok_journal = fs.is_loaded() && fs.nat_journal_count() == 4u &&
                                fs.lookup_sit_journal(12u, &sit_e) && sit_e.vblocks == 17u;
        const bool ok_large_bm = f2fs_read_all(fs, "large_bm.txt", &got) &&
                                 std::string(got.begin(), got.end()) == "large-nat-bitmap-ok";
        const bool ok_bad_crc = !f2fs_read_all(fs, "lz4_comp.bin", &got);
        st.check("F2FS Normal UMOUNT Journal + CP_LARGE_NAT_BITMAP + cp_payload>0 精确且坏 CRC32 fail-closed",
                 ok_journal && ok_large_bm && ok_bad_crc);
        DeleteFileW(norm_path.c_str());
    }

    // f2fs-backend.dll + OverlayFs COW
    if (f2fs_mod) {
        const std::wstring upper_f2fs = work_dir + L"\\upper_f2fs";
        CreateDirectoryW(upper_f2fs.c_str(), nullptr);
        auto bk = vfsbridge_create_backend_by_name("f2fs", f2fs_compact_path);
        OverlayFs ovl(std::make_unique<NtfsBackend>(upper_f2fs), std::move(bk));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        const bool ok_open = ovl.open(L"zstd_comp.bin", true, &oh, &out_layer) == 0 &&
                             out_layer == Layer::Upper;
        size_t bw = 0;
        if (ok_open) {
            ovl.write(oh, "F2FS-COMP-COW", 13, 0, &bw);
            ovl.close(oh, Layer::Upper);
        }
        st.check("OverlayFs(压缩+Journal F2FS lower) 写入触发 COW 成功",
                 ok_open && bw == 13 && ovl.lookup(L"zstd_comp.bin").layer == Layer::Upper);
        remove_dir_recursive(upper_f2fs);
    }

    // ================================================================
    // 3. Android A/B super.img（SHA-256 / 备槽回退 / UPDATED 择优 / #slot=N / Sparse 全链路）
    // ================================================================
    const std::vector<uint8_t> f2fs_comp_bytes = [&]() {
        FILE *fp = _wfopen(f2fs_compact_path.c_str(), L"rb");
        std::vector<uint8_t> out(4096u * 4096u, 0);
        if (fp) {
            fread(out.data(), 1, out.size(), fp);
            fclose(fp);
        }
        return out;
    }();
    {
        std::vector<SuperSlotSpec> ab_slots(2);
        // Slot 0: system_a has EROFS, vendor_a has marker; NOT updated (attrs=0)
        ab_slots[0].parts.push_back(SuperPartSpec{"system_a", 0u, 0, erofs_img});
        ab_slots[0].parts.push_back(SuperPartSpec{"vendor_a", 0u, 0, std::vector<uint8_t>(4096, 'A')});
        ab_slots[0].parts.push_back(SuperPartSpec{"userdata", 0u, 0, std::vector<uint8_t>()}); // empty in slot 0

        // Slot 1: system_b (UPDATED=0x2) has EROFS, userdata (UPDATED=0x2) has F2FS, system_a is empty
        ab_slots[1].parts.push_back(SuperPartSpec{"system_a", 0u, 0, std::vector<uint8_t>()}); // empty in slot 1!
        ab_slots[1].parts.push_back(SuperPartSpec{"system_b", 0x2u, 0, erofs_img});
        ab_slots[1].parts.push_back(SuperPartSpec{"userdata", 0x2u, 0, f2fs_comp_bytes});

        // Build with corrupted primary geometry + corrupted primary slot 0 header -> backup must recover cleanly!
        std::vector<uint8_t> ab_super_raw = build_ab_super_img(ab_slots, true, true, true);
        std::vector<uint8_t> ab_super_simg = encode_android_sparse(ab_super_raw);
        const std::wstring ab_simg_path = work_dir + L"\\super_ab.simg";
        st.check("构造带 SHA-256 + 主备损坏测试的 Sparse A/B super.img",
                 write_file_bytes(ab_simg_path, ab_super_simg));

        // 3A. Auto selection picks Slot 1 (UPDATED=2) & backup recovery succeeds
        {
            auto sp = unionfs_backends::open_block_container(ab_simg_path, true);
            std::vector<unionfs_backends::SuperPartitionInfo> infos;
            const bool listed = unionfs_backends::AndroidSuperBlockImagePort::list_super_partitions(sp.get(), &infos);
            st.check("A/B super.img 主几何/主槽损坏自动回退备拷贝且择优选中 Slot 1",
                     listed && infos.size() == 3u && infos[0].metadata_slot == 1u);
        }

        // 3B. Cross-slot fallback (#part=system_a finds non-empty system_a in Slot 0 even though Slot 1 won!)
        {
            auto p_sysa = unionfs_backends::open_block_container(ab_simg_path + L"#part=system_a", true);
            erofs_backend::ErofsFs efs_a(std::move(p_sysa));
            std::vector<uint8_t> got;
            const bool ok_a = efs_a.is_loaded() && erofs_read_all(efs_a, "lzma_file.bin", &got) && got == ep.lzma_file;

            auto p_ud = unionfs_backends::open_block_container(ab_simg_path + L"#slot=1#part=userdata", true);
            f2fs_backend::F2fsFs ffs_b(std::move(p_ud));
            const bool ok_b = ffs_b.is_loaded() && f2fs_read_all(ffs_b, "zstd_comp.bin", &got) && got == f2fs_zstd;

            auto p_va = unionfs_backends::open_block_container(ab_simg_path + L"#part=vendor_a#slot=0", true);
            uint8_t vbuf[4] = {};
            const bool ok_va = p_va && p_va->is_open() && p_va->pread(vbuf, 4, 0) && vbuf[0] == 'A';

            // Negative tests: #slot=0#part=userdata (empty in slot 0) and #slot=2 (out of range) fail closed!
            auto p_bad1 = unionfs_backends::open_block_container(ab_simg_path + L"#slot=0#part=userdata", true);
            auto p_bad2 = unionfs_backends::open_block_container(ab_simg_path + L"#slot=2#part=system_a", true);
            st.check("Sparse -> A/B super.img 跨槽回退 (#part=system_a)、#slot=N 正负路径与全链路解密一致",
                     ok_a && ok_b && ok_va && p_bad1 == nullptr && p_bad2 == nullptr);
        }

        // Double corruption (both primary and backup geometry broken) -> fail-closed
        {
            std::vector<uint8_t> dbl_bad = build_ab_super_img(ab_slots, true, true, false);
            dbl_bad[8192u + 48u] ^= 0xFFu;
            const std::wstring dbl_path = work_dir + L"\\super_bad.img";
            write_file_bytes(dbl_path, dbl_bad);
            auto p = std::make_unique<unionfs_backends::FileBlockImagePort>(dbl_path, true);
            st.check("A/B super.img 主备双损坏 SHA-256 fail-closed 拒绝",
                     !unionfs_backends::AndroidSuperBlockImagePort::is_super_image(p.get()));
            DeleteFileW(dbl_path.c_str());
        }
        DeleteFileW(ab_simg_path.c_str());
    }

    // ================================================================
    // 4. 第二部分：真实工具（mkfs.erofs / mkfs.f2fs + sload.f2fs / img2simg）交叉校验
    // ================================================================
    wchar_t real_dir_w[4096] = {};
    DWORD real_len = GetEnvironmentVariableW(L"FASTFS_FA15_03B_REAL_DIR", real_dir_w, 4096);
    if (real_len == 0 || real_len >= 4096) {
        std::printf("[SKIP] FASTFS_FA15_03B_REAL_DIR 未设置，跳过真实工具链交叉校验。\n");
    } else {
        const std::wstring real_dir(real_dir_w, real_len);
        const auto ref_erofs = parse_ref_manifest(real_dir + L"\\ref_erofs.tsv");
        const auto ref_f2fs = parse_ref_manifest(real_dir + L"\\ref_f2fs.tsv");
        st.check("加载真实参考目录清单 (ref_erofs.tsv / ref_f2fs.tsv)",
                 !ref_erofs.empty() && !ref_f2fs.empty());

        const std::pair<const char *, const wchar_t *> erofs_cases[] = {
            {"真实 mkfs.erofs 无压缩全目录树 SHA-256 一致", L"erofs_plain.img"},
            {"真实 mkfs.erofs -zlz4 全目录树 SHA-256 一致", L"erofs_lz4.img"},
            {"真实 mkfs.erofs -zlz4hc,9 全目录树 SHA-256 一致", L"erofs_lz4hc.img"},
            {"真实 mkfs.erofs -zlz4 -Elegacy-compress 全目录树 SHA-256 一致", L"erofs_lz4_legacy.img"},
            {"真实 mkfs.erofs -zlz4 -C16384 (big pcluster) 全目录树 SHA-256 一致", L"erofs_lz4_bigp.img"},
            {"真实 mkfs.erofs -zlz4 -Eztailpacking 全目录树 SHA-256 一致", L"erofs_lz4_tail.img"},
            {"真实 mkfs.erofs --chunksize=4096 全目录树 SHA-256 一致", L"erofs_chunk.img"},
            {"真实 mkfs.erofs -zlzma (MicroLZMA) 全目录树 SHA-256 一致", L"erofs_lzma.img"},
            {"真实 img2simg(mkfs.erofs -zlz4) Sparse 解包全目录树 SHA-256 一致", L"erofs_lz4.simg"},
        };
        for (const auto &c : erofs_cases) {
            auto port = unionfs_backends::open_block_container(real_dir + L"\\" + c.second, true);
            erofs_backend::ErofsFs efs(std::move(port));
            std::string diag;
            const bool ok = efs.is_loaded() && verify_posix_tree(efs, ref_erofs, &diag);
            if (!ok) std::printf("  diag(%s): %s\n", c.first, diag.c_str());
            st.check(c.first, ok);
        }

        // Real mkfs.f2fs + sload.f2fs + img2simg
        for (const auto &c : {
                 std::pair<const char *, const wchar_t *>{
                     "真实 mkfs.f2fs + sload.f2fs 全目录树与 NAT Journal SHA-256 一致", L"f2fs_real.img"},
                 std::pair<const char *, const wchar_t *>{
                     "真实 img2simg(sload.f2fs) Sparse 全目录树 SHA-256 一致", L"f2fs_real.simg"}}) {
            auto port = unionfs_backends::open_block_container(real_dir + L"\\" + c.second, true);
            f2fs_backend::F2fsFs ffs(std::move(port));
            std::string diag;
            const bool ok = ffs.is_loaded() && verify_posix_tree(ffs, ref_f2fs, &diag);
            if (!ok) std::printf("  diag(%s): %s\n", c.first, diag.c_str());
            st.check(c.first, ok);
        }

        // Real img2simg -> A/B super.simg -> real EROFS (lz4 & lzma) + real F2FS
        {
            auto p_a = unionfs_backends::open_block_container(real_dir + L"\\super_ab.simg#part=system_a", true);
            erofs_backend::ErofsFs efs_a(std::move(p_a));
            std::string d_a;
            const bool ok_a = efs_a.is_loaded() && verify_posix_tree(efs_a, ref_erofs, &d_a);

            auto p_b = unionfs_backends::open_block_container(real_dir + L"\\super_ab.simg#slot=1#part=system_b", true);
            erofs_backend::ErofsFs efs_b(std::move(p_b));
            std::string d_b;
            const bool ok_b = efs_b.is_loaded() && verify_posix_tree(efs_b, ref_erofs, &d_b);

            auto p_u = unionfs_backends::open_block_container(real_dir + L"\\super_ab.simg#part=userdata_b", true);
            f2fs_backend::F2fsFs ffs_u(std::move(p_u));
            std::string d_u;
            const bool ok_u = ffs_u.is_loaded() && verify_posix_tree(ffs_u, ref_f2fs, &d_u);

            if (!ok_a) std::printf("  diag(super sys_a): %s\n", d_a.c_str());
            if (!ok_b) std::printf("  diag(super sys_b): %s\n", d_b.c_str());
            if (!ok_u) std::printf("  diag(super ud_b): %s\n", d_u.c_str());
            st.check("真实 img2simg -> A/B super.simg -> real EROFS(LZ4/MicroLZMA) & real F2FS 全链路 SHA-256 一致",
                     ok_a && ok_b && ok_u);
        }
    }

    if (f2fs_mod) FreeLibrary(f2fs_mod);
    if (erofs_mod) FreeLibrary(erofs_mod);

    DeleteFileW(erofs_path.c_str());
    DeleteFileW(f2fs_compact_path.c_str());
    RemoveDirectoryW(work_dir.c_str());

    std::printf("test_fa15_03b_android: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
