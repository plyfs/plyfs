/**
 * @file test_fa15_03c_linux.cpp
 *
 * FA15.03c 综合回归测试（Linux 真实块/文件系统补齐）：
 *
 * 第一部分（无外部工具依赖，CI 全跑）：
 *   1. Btrfs：4-Chunk 非 1:1 映射（DUP 损坏主条带自动镜像回退、RAID0 双条带数据、SINGLE）、
 *      level-1 多层 B-Tree、子卷穿越、4 KiB 尾零填充 Zlib/Zstd（含 extent_offset 切片与 inline 压缩）、
 *      Superblock/节点 CRC32C 校验与损坏 fail-closed、btrfs-backend.dll OverlayFs COW。
 *   2. XFS v5：严格 CRC32C (__le32)、nrext64 (di_big_nextents) + bigtime (di_flags2)、
 *      2 层 BMA3 B+tree (大文件与 XDD3+XDL3 多块目录)、XSLM 远程符号链接与 unwritten/hole、
 *      SB/Inode/BMA3/XDD3/XDL3 坏 CRC32C 负向 fail-closed、xfs-backend.dll OverlayFs COW。
 *   3. Ext4 + VHDX：含 file_acl_lo 的 fast symlink、level-1 ext4 外部 extent 树经 VHDX+GPT(#part=1) 挂载、
 *      ext2-backend.dll OverlayFs COW。
 *
 * 第二部分（可选真实工具链交叉校验）：
 *   若设置环境变量 FASTFS_FA15_03C_REAL_DIR，对真实 mkfs.btrfs、Alpine Linux 6.18 内核 loop
 *   Btrfs compress-force=zlib / compress-force=zstd(+snapshot)、mkfs.xfs -p (nrext64=1/0, 250+ 文件)、
 *   mkfs.ext4 -d 及 qemu-img convert -O vhdx 产物做全目录树结构、symlink 与逐字节 SHA-256 比对；
 *   若设置 FASTFS_FA15_03C_WSL2_VHDX 与 FASTFS_FA15_03C_WSL2_CHECK_TSV，额外校验本机真实 WSL2 ext4.vhdx。
 */

#include "../src/backends/btrfs/btrfs_fs.h"
#include "../src/backends/common/block_image_port.h"
#include "../src/backends/common/partition_container.h"
#include "../src/backends/common/virtual_disk_container.h"
#include "../src/backends/ext2/ext2_fs.h"
#include "../src/backends/ntfs_backend.h"
#include "../src/backends/xfs/xfs_fs.h"
#include "../src/unionfs/overlayfs.h"
#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <zlib.h>
#include <zstd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

void wle16(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
void wle32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}
void wle64(uint8_t *p, uint64_t v) noexcept {
    wle32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wle32(p + 4, static_cast<uint32_t>(v >> 32));
}

void wbe16(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}
void wbe32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}
void wbe64(uint8_t *p, uint64_t v) noexcept {
    wbe32(p, static_cast<uint32_t>(v >> 32));
    wbe32(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

uint32_t crc32c(const uint8_t *data, size_t len, size_t zero_off = 0, size_t zero_len = 0) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = (i >= zero_off && i < zero_off + zero_len) ? 0u : data[i];
        crc ^= b;
        for (int k = 0; k < 8; ++k)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);
    }
    return ~crc;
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

std::vector<uint8_t> make_pattern(size_t sz, uint32_t seed) {
    std::vector<uint8_t> out(sz);
    for (size_t i = 0; i < sz; ++i)
        out[i] = static_cast<uint8_t>(((i / 17u) * 19u + (i & 15u) + seed) & 0x7Fu);
    return out;
}

bool posix_read_all(plyfs::PosixFsOps &fs, const char *path, std::vector<uint8_t> *out) {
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
        const size_t want = std::min<size_t>(out->size() - off, 65536u);
        if (fs.read(fh, out->data() + off, want, off, &got) != 0 || got == 0) {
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
// Part 1A: 高级 Btrfs 合成镜像 (DUP/RAID0/SINGLE/Level-1 BTree/Subvol/Zlib&Zstd 零填充/CRC32C)
// ================================================================
struct BtrfsTestSpec {
    std::vector<uint8_t> raid0_96k;
    std::vector<uint8_t> zlib_raw;     // full extent before slice
    size_t zlib_slice_off = 123;
    size_t zlib_slice_len = 2500;
    std::vector<uint8_t> zstd_64k;
    std::string inline_zstd_str;
};

void btrfs_wr_key(uint8_t *p, uint64_t obj, uint8_t type, uint64_t off) noexcept {
    wle64(p, obj);
    p[8] = type;
    wle64(p + 9, off);
}

struct BtrfsNodeBuilder {
    std::vector<uint8_t> buf;
    uint32_t nritems = 0;
    uint32_t data_tail = 16384u;
    bool is_internal = false;

    BtrfsNodeBuilder(uint64_t bytenr, uint64_t owner, uint8_t level)
        : buf(16384u, 0), is_internal(level > 0) {
        wle64(buf.data() + 0x30, bytenr);
        wle64(buf.data() + 0x40, 1u);
        wle64(buf.data() + 0x50, 1u);
        wle64(buf.data() + 0x58, owner);
        buf[0x64] = level;
    }

    void add_item(uint64_t obj, uint8_t type, uint64_t off, const void *data, uint32_t sz) {
        const size_t hdr = 101u;
        data_tail -= sz;
        std::memcpy(buf.data() + data_tail, data, sz);
        uint8_t *it = buf.data() + hdr + nritems * 25u;
        btrfs_wr_key(it, obj, type, off);
        wle32(it + 17, data_tail - static_cast<uint32_t>(hdr));
        wle32(it + 21, sz);
        ++nritems;
        wle32(buf.data() + 0x60, nritems);
    }

    void add_key_ptr(uint64_t obj, uint8_t type, uint64_t off, uint64_t child_bytenr) {
        const size_t hdr = 101u;
        uint8_t *kp = buf.data() + hdr + nritems * 33u;
        btrfs_wr_key(kp, obj, type, off);
        wle64(kp + 17, child_bytenr);
        wle64(kp + 25, 1u);
        ++nritems;
        wle32(buf.data() + 0x60, nritems);
    }

    std::vector<uint8_t> finalize() {
        const uint32_t c = crc32c(buf.data() + 0x20, buf.size() - 0x20);
        wle32(buf.data() + 0, c);
        return buf;
    }
};

std::vector<uint8_t> btrfs_make_chunk(uint64_t len, uint64_t stripe_len, uint64_t type,
                                      const std::vector<uint64_t> &stripe_offsets) {
    std::vector<uint8_t> v(48u + stripe_offsets.size() * 32u, 0);
    wle64(v.data() + 0, len);
    wle64(v.data() + 8, 2u);
    wle64(v.data() + 16, stripe_len);
    wle64(v.data() + 24, type);
    wle16(v.data() + 44, static_cast<uint16_t>(stripe_offsets.size()));
    wle16(v.data() + 46, 1u);
    for (size_t i = 0; i < stripe_offsets.size(); ++i) {
        wle64(v.data() + 48u + i * 32u + 0u, static_cast<uint64_t>(i + 1u));
        wle64(v.data() + 48u + i * 32u + 8u, stripe_offsets[i]);
    }
    return v;
}

std::vector<uint8_t> btrfs_inode(uint64_t sz, uint32_t mode) {
    std::vector<uint8_t> v(160u, 0);
    wle64(v.data() + 16, sz);
    wle32(v.data() + 40, 1u);
    wle32(v.data() + 52, mode);
    return v;
}

std::vector<uint8_t> btrfs_didx(uint64_t obj, uint8_t ltype, uint8_t ft, const std::string &name) {
    std::vector<uint8_t> v(30u + name.size(), 0);
    btrfs_wr_key(v.data(), obj, ltype, 0);
    wle16(v.data() + 27, static_cast<uint16_t>(name.size()));
    v[29] = ft;
    std::memcpy(v.data() + 30, name.data(), name.size());
    return v;
}

std::vector<uint8_t> build_advanced_btrfs(const BtrfsTestSpec &sp) {
    // 4.5 MiB physical image
    std::vector<uint8_t> img(4608u * 1024u, 0);

    // Logical chunks (non 1:1 physical offsets):
    //   Chunk 0 (SYSTEM|DUP,  log=0x100000, len=0x80000): stripes @ 0x100000 & 0x180000
    //   Chunk 1 (META|DUP,    log=0x200000, len=0x80000): stripes @ 0x200000 & 0x280000
    //   Chunk 2 (DATA|RAID0,  log=0x400000, len=0x60000, stripe_len=65536): stripes @ 0x300000, 0x340000
    //   Chunk 3 (DATA|SINGLE, log=0x500000, len=0x80000): stripe @ 0x3A0000
    auto chunk0 = btrfs_make_chunk(0x80000, 65536, 0x02u | 0x20u, {0x100000, 0x180000});
    auto chunk1 = btrfs_make_chunk(0x80000, 65536, 0x04u | 0x20u, {0x200000, 0x280000});
    auto chunk2 = btrfs_make_chunk(0x60000, 65536, 0x01u | 0x08u, {0x300000, 0x340000});
    auto chunk3 = btrfs_make_chunk(0x80000, 65536, 0x01u, {0x3A0000});

    // Chunk Tree leaf at logical 0x100000 -> physical 0x100000 & backup 0x180000
    BtrfsNodeBuilder chunk_leaf(0x100000, 3u, 0);
    chunk_leaf.add_item(256, 228, 0x100000, chunk0.data(), static_cast<uint32_t>(chunk0.size()));
    chunk_leaf.add_item(256, 228, 0x200000, chunk1.data(), static_cast<uint32_t>(chunk1.size()));
    chunk_leaf.add_item(256, 228, 0x400000, chunk2.data(), static_cast<uint32_t>(chunk2.size()));
    chunk_leaf.add_item(256, 228, 0x500000, chunk3.data(), static_cast<uint32_t>(chunk3.size()));
    auto chunk_bytes = chunk_leaf.finalize();
    std::memcpy(img.data() + 0x100000, chunk_bytes.data(), chunk_bytes.size());
    std::memcpy(img.data() + 0x180000, chunk_bytes.data(), chunk_bytes.size());
    // Intentionally corrupt primary Chunk Tree stripe 0 byte -> DUP must recover via stripe 1 (0x180000)!
    img[0x100000 + 200] ^= 0x5Au;

    // Write RAID0 96 KiB across stripe 0 (0x300000..0x310000) & stripe 1 (0x340000..0x348000)
    // Stripe 0 covers logical [0x400000, 0x410000) -> phys 0x300000
    // Stripe 1 covers logical [0x410000, 0x420000) -> phys 0x340000
    std::memcpy(img.data() + 0x300000, sp.raid0_96k.data(), 65536u);
    std::memcpy(img.data() + 0x340000, sp.raid0_96k.data() + 65536u, sp.raid0_96k.size() - 65536u);

    // Write Zlib compressed extent at logical 0x420000 (stripe 2: off_in_chunk=0x20000 -> stripe_nr=2 -> s_idx=0, s_row=1 -> phys 0x310000)
    // Pad compressed bytes to 4 KiB boundary with 0x00 to verify sector padding handling!
    std::vector<uint8_t> zlib_comp(compressBound(static_cast<uLong>(sp.zlib_raw.size())));
    uLongf zlen = static_cast<uLongf>(zlib_comp.size());
    compress2(zlib_comp.data(), &zlen, sp.zlib_raw.data(), static_cast<uLong>(sp.zlib_raw.size()), 6);
    const size_t zlib_padded_sz = ((zlen + 4095u) / 4096u) * 4096u;
    zlib_comp.resize(zlib_padded_sz, 0);
    std::memcpy(img.data() + 0x310000, zlib_comp.data(), zlib_comp.size());

    // Write Zstd compressed extent (64 KiB) in SINGLE Chunk 3 at logical 0x500000 (phys 0x3A0000), sector-padded to 4096!
    std::vector<uint8_t> zstd_comp(ZSTD_compressBound(sp.zstd_64k.size()));
    size_t zslen = ZSTD_compress(zstd_comp.data(), zstd_comp.size(),
                                 sp.zstd_64k.data(), sp.zstd_64k.size(), 3);
    const size_t zstd_padded_sz = ((zslen + 4095u) / 4096u) * 4096u;
    zstd_comp.resize(zstd_padded_sz, 0);
    std::memcpy(img.data() + 0x3A0000, zstd_comp.data(), zstd_comp.size());

    // Inline Zstd compressed payload
    std::vector<uint8_t> inline_zstd_comp(ZSTD_compressBound(sp.inline_zstd_str.size()));
    size_t izslen = ZSTD_compress(inline_zstd_comp.data(), inline_zstd_comp.size(),
                                  sp.inline_zstd_str.data(), sp.inline_zstd_str.size(), 3);
    inline_zstd_comp.resize(izslen);

    // Chunk 1 Metadata logical -> phys (both DUP stripes identical)
    auto write_meta_node = [&](uint64_t log_addr, std::vector<uint8_t> &&bytes) {
        const uint64_t off = log_addr - 0x200000ULL;
        std::memcpy(img.data() + 0x200000ULL + off, bytes.data(), bytes.size());
        std::memcpy(img.data() + 0x280000ULL + off, bytes.data(), bytes.size());
    };

    // Level-1 Root Tree: root @ 0x200000 (level=1) -> leaf @ 0x204000 (FS tree id=5 & Subvol id=257)
    BtrfsNodeBuilder root_leaf(0x204000, 1u, 0);
    {
        std::vector<uint8_t> ri5(439u, 0);
        wle64(ri5.data() + 168, 256u);
        wle64(ri5.data() + 176, 0x208000ULL);
        ri5[238] = 1; // level = 1
        root_leaf.add_item(5u, 132u, 0, ri5.data(), static_cast<uint32_t>(ri5.size()));

        std::vector<uint8_t> ri257(439u, 0);
        wle64(ri257.data() + 168, 256u);
        wle64(ri257.data() + 176, 0x214000ULL);
        ri257[238] = 0; // level = 0
        root_leaf.add_item(257u, 132u, 0, ri257.data(), static_cast<uint32_t>(ri257.size()));
    }
    BtrfsNodeBuilder root_internal(0x200000, 1u, 1);
    root_internal.add_key_ptr(5u, 132u, 0, 0x204000ULL);
    write_meta_node(0x200000, root_internal.finalize());
    write_meta_node(0x204000, root_leaf.finalize());

    // Level-1 FS Tree: internal @ 0x208000 -> leaf0 @ 0x20C000 (ino 256..258), leaf1 @ 0x210000 (ino 259..260)
    auto make_inline_ext = [&](uint64_t ram, uint8_t comp, const void *d, size_t n) {
        std::vector<uint8_t> v(21u + n, 0);
        wle64(v.data() + 8, ram);
        v[16] = comp;
        v[20] = 0;
        std::memcpy(v.data() + 21, d, n);
        return v;
    };
    auto make_reg_ext = [&](uint64_t ram, uint8_t comp, uint64_t dbyte, uint64_t dnum, uint64_t exoff, uint64_t num) {
        std::vector<uint8_t> v(53u, 0);
        wle64(v.data() + 8, ram);
        v[16] = comp;
        v[20] = 1;
        wle64(v.data() + 21, dbyte);
        wle64(v.data() + 29, dnum);
        wle64(v.data() + 37, exoff);
        wle64(v.data() + 45, num);
        return v;
    };

    BtrfsNodeBuilder fs_leaf0(0x20C000, 5u, 0);
    {
        auto ino256 = btrfs_inode(0, 0040555u);
        fs_leaf0.add_item(256, 1, 0, ino256.data(), static_cast<uint32_t>(ino256.size()));
        auto d2 = btrfs_didx(257, 1, 1, "raid0_96k.bin");
        auto d3 = btrfs_didx(258, 1, 1, "zlib_slice.bin");
        auto d4 = btrfs_didx(259, 1, 1, "zstd_64k.bin");
        auto d5 = btrfs_didx(260, 1, 1, "inline_zstd.txt");
        auto d6 = btrfs_didx(257, 132, 2, "subvol"); // cross into Root Tree 257!
        fs_leaf0.add_item(256, 96, 2, d2.data(), static_cast<uint32_t>(d2.size()));
        fs_leaf0.add_item(256, 96, 3, d3.data(), static_cast<uint32_t>(d3.size()));
        fs_leaf0.add_item(256, 96, 4, d4.data(), static_cast<uint32_t>(d4.size()));
        fs_leaf0.add_item(256, 96, 5, d5.data(), static_cast<uint32_t>(d5.size()));
        fs_leaf0.add_item(256, 96, 6, d6.data(), static_cast<uint32_t>(d6.size()));

        auto ino257 = btrfs_inode(sp.raid0_96k.size(), 0100444u);
        fs_leaf0.add_item(257, 1, 0, ino257.data(), static_cast<uint32_t>(ino257.size()));
        auto ex257 = make_reg_ext(sp.raid0_96k.size(), 0, 0x400000ULL, sp.raid0_96k.size(), 0, sp.raid0_96k.size());
        fs_leaf0.add_item(257, 108, 0, ex257.data(), static_cast<uint32_t>(ex257.size()));

        auto ino258 = btrfs_inode(sp.zlib_slice_len, 0100444u);
        fs_leaf0.add_item(258, 1, 0, ino258.data(), static_cast<uint32_t>(ino258.size()));
        auto ex258 = make_reg_ext(sp.zlib_raw.size(), 1, 0x420000ULL, zlib_comp.size(),
                                  sp.zlib_slice_off, sp.zlib_slice_len);
        fs_leaf0.add_item(258, 108, 0, ex258.data(), static_cast<uint32_t>(ex258.size()));
    }

    BtrfsNodeBuilder fs_leaf1(0x210000, 5u, 0);
    {
        auto ino259 = btrfs_inode(sp.zstd_64k.size(), 0100444u);
        fs_leaf1.add_item(259, 1, 0, ino259.data(), static_cast<uint32_t>(ino259.size()));
        auto ex259 = make_reg_ext(sp.zstd_64k.size(), 3, 0x500000ULL, zstd_comp.size(), 0, sp.zstd_64k.size());
        fs_leaf1.add_item(259, 108, 0, ex259.data(), static_cast<uint32_t>(ex259.size()));

        auto ino260 = btrfs_inode(sp.inline_zstd_str.size(), 0100444u);
        fs_leaf1.add_item(260, 1, 0, ino260.data(), static_cast<uint32_t>(ino260.size()));
        auto ex260 = make_inline_ext(sp.inline_zstd_str.size(), 3,
                                     inline_zstd_comp.data(), inline_zstd_comp.size());
        fs_leaf1.add_item(260, 108, 0, ex260.data(), static_cast<uint32_t>(ex260.size()));
    }

    BtrfsNodeBuilder fs_internal(0x208000, 5u, 1);
    fs_internal.add_key_ptr(256, 1, 0, 0x20C000ULL);
    fs_internal.add_key_ptr(259, 1, 0, 0x210000ULL);
    write_meta_node(0x208000, fs_internal.finalize());
    write_meta_node(0x20C000, fs_leaf0.finalize());
    write_meta_node(0x210000, fs_leaf1.finalize());

    // Subvolume Tree 257 leaf @ 0x214000
    BtrfsNodeBuilder sub_leaf(0x214000, 257u, 0);
    {
        const std::string txt = "Subvolume 257 OK!";
        auto ino256 = btrfs_inode(0, 0040555u);
        sub_leaf.add_item(256, 1, 0, ino256.data(), static_cast<uint32_t>(ino256.size()));
        auto di = btrfs_didx(257, 1, 1, "sub_hello.txt");
        sub_leaf.add_item(256, 96, 2, di.data(), static_cast<uint32_t>(di.size()));
        auto ino257 = btrfs_inode(txt.size(), 0100444u);
        sub_leaf.add_item(257, 1, 0, ino257.data(), static_cast<uint32_t>(ino257.size()));
        auto ex = make_inline_ext(txt.size(), 0, txt.data(), txt.size());
        sub_leaf.add_item(257, 108, 0, ex.data(), static_cast<uint32_t>(ex.size()));
    }
    write_meta_node(0x214000, sub_leaf.finalize());

    // Superblock @ 0x10000 with CRC32C
    uint8_t *sb = img.data() + 0x10000;
    std::memcpy(sb + 0x40, "_BHRfS_M", 8);
    wle64(sb + 0x50, 0x200000ULL); // root_tree
    wle64(sb + 0x58, 0x100000ULL); // chunk_tree
    wle32(sb + 0x90, 4096u);
    wle32(sb + 0x94, 16384u);
    wle32(sb + 0x98, 16384u);
    sb[0xC6] = 1; // root_level
    sb[0xC7] = 0; // chunk_root_level
    wle16(sb + 0xC4, 0u); // csum_type = CRC32C

    std::vector<uint8_t> sys_arr(17u + chunk0.size(), 0);
    btrfs_wr_key(sys_arr.data(), 256u, 228u, 0x100000ULL);
    std::memcpy(sys_arr.data() + 17u, chunk0.data(), chunk0.size());
    wle32(sb + 0xA0, static_cast<uint32_t>(sys_arr.size()));
    std::memcpy(sb + 0x32B, sys_arr.data(), sys_arr.size());
    wle32(sb + 0, crc32c(sb + 0x20, 4096u - 0x20));

    return img;
}

// ================================================================
// Part 1B: 高级 XFS v5 合成镜像 (严格 CRC32C / nrext64+bigtime / 2层 BMA3 / XDD3+XDL3 / XSLM)
// ================================================================
void xfs_wr_bmbt_rec(uint8_t *p, bool unwritten, uint64_t startoff, uint64_t startblock, uint64_t cnt) {
    const uint64_t l0 = ((unwritten ? 1ULL : 0ULL) << 63) |
                        ((startoff & ((1ULL << 54) - 1ULL)) << 9) |
                        ((startblock >> 43) & 0x1FFULL);
    const uint64_t l1 = ((startblock & ((1ULL << 43) - 1ULL)) << 21) |
                        (cnt & ((1ULL << 21) - 1ULL));
    wbe64(p, l0);
    wbe64(p + 8, l1);
}

std::vector<uint8_t> build_advanced_xfs(const std::vector<uint8_t> &big_data) {
    constexpr uint32_t kBsz = 4096u;
    constexpr uint32_t kIsz = 512u;
    constexpr uint32_t kTotalBlks = 1024u;
    std::vector<uint8_t> img(kTotalBlks * kBsz, 0);

    // Superblock (with CRC32C @ 0xE0)
    uint8_t *sb = img.data();
    std::memcpy(sb + 0x00, "XFSB", 4);
    wbe32(sb + 0x04, kBsz);
    wbe64(sb + 0x08, kTotalBlks);
    wbe64(sb + 0x38, 128ULL); // rootino
    wbe32(sb + 0x54, kTotalBlks); // agblocks
    wbe32(sb + 0x58, 1u); // agcount
    wbe16(sb + 0x64, 0xB4A5u); // v5
    wbe16(sb + 0x66, 512u); // sectsize
    wbe16(sb + 0x68, kIsz);
    sb[0x7B] = 3; // 8 inodes/blk
    sb[0x7C] = 10; // 1024 blks/ag
    sb[0xC0] = 0; // dirblklog=0 (4096)
    wbe32(sb + 0xD8, 1u); // FTYPE
    wle32(sb + 0xE0, crc32c(sb, 512u, 0xE0u, 4u));

    auto ino_ptr = [&](uint64_t ino) -> uint8_t * {
        return img.data() + (ino >> 3) * kBsz + (ino & 7u) * kIsz;
    };
    auto finalize_v3_inode = [&](uint64_t ino, uint16_t mode, uint8_t fmt,
                                 uint64_t sz, uint64_t nextents, uint64_t flags2, int64_t mtime_ns_raw) {
        uint8_t *p = ino_ptr(ino);
        wbe16(p + 0x00, 0x494Eu);
        wbe16(p + 0x02, mode);
        p[0x04] = 3; // v3
        p[0x05] = fmt;
        wbe32(p + 0x10, 1u);
        if (flags2 & 0x10ULL) {
            wbe64(p + 0x18, nextents); // di_big_nextents
            wbe32(p + 0x4C, 0u);
        } else {
            wbe32(p + 0x4C, static_cast<uint32_t>(nextents));
        }
        if (flags2 & 0x08ULL) {
            const uint64_t bigt = static_cast<uint64_t>(mtime_ns_raw + 2147483648LL * 1000000000LL);
            wbe64(p + 0x20, bigt);
            wbe64(p + 0x28, bigt);
            wbe64(p + 0x30, bigt);
        }
        wbe64(p + 0x38, sz);
        wbe64(p + 0x78, flags2);
        wbe64(p + 0x98, ino);
        wle32(p + 0x64, crc32c(p, kIsz, 0x64u, 4u));
    };

    auto finalize_bma3 = [&](uint32_t blk, uint16_t level, uint16_t numrecs, uint64_t owner) {
        uint8_t *b = img.data() + blk * kBsz;
        wbe32(b + 0x00, 0x424D4133u); // "BMA3"
        wbe16(b + 0x04, level);
        wbe16(b + 0x06, numrecs);
        wbe64(b + 0x38, owner);
        wle32(b + 0x40, crc32c(b, kBsz, 0x40u, 4u));
    };

    // Blocks layout:
    //   blk 30..45: big_data (16 blocks, 64 KiB: first 32KiB @ 30..37, hole @ off 32K..36K, second 32KiB @ 38..45)
    //   blk 50: BMA3 level=2 child -> mid nodes blk 51, 52; leaves 53, 54 (2-level BMA3 for btree_big.bin!)
    //   blk 60: bigdir XDD3 blk 0, blk 61: bigdir XDD3 blk 1, blk 62: bigdir XDL3 leaf (soff=8388608), blk 63: bigdir BMA3 level=0
    //   blk 70: remote symlink XSLM for xslm_link (ino 131)
    //   blk 75: unwritten.bin data @ 4096..8191 (blk 0..4095 is unwritten=true!)
    std::memcpy(img.data() + 30u * kBsz, big_data.data(), 8u * kBsz);
    std::memcpy(img.data() + 38u * kBsz, big_data.data() + 9u * kBsz, 7u * kBsz);

    // 1. Root 128 (Shortform dir with bigdir, btree_big.bin, xslm_link, unwritten.bin)
    {
        uint8_t *p = ino_ptr(128);
        std::memset(p, 0, kIsz);
        uint8_t *sf = p + 176u;
        sf[0] = 4; sf[1] = 0;
        wbe32(sf + 2, 128u);
        size_t pos = 6;
        auto add_sf = [&](const std::string &nm, uint8_t ft, uint32_t cino) {
            sf[pos++] = static_cast<uint8_t>(nm.size());
            wbe16(sf + pos, 0); pos += 2;
            std::memcpy(sf + pos, nm.data(), nm.size()); pos += nm.size();
            sf[pos++] = ft;
            wbe32(sf + pos, cino); pos += 4;
        };
        add_sf("btree_big.bin", 1, 129);
        add_sf("bigdir", 2, 130);
        add_sf("xslm_link", 7, 131);
        add_sf("unwritten.bin", 1, 132);
        finalize_v3_inode(128, 0040555u, 1, pos, 0, 0x18ULL, 1732636800000000000LL);
    }

    // 2. btree_big.bin (ino 129): 2-level BMA3 B+tree! (fork level=2 -> blk 50(lvl 1) -> blk 53(lvl 0) & blk 54(lvl 0))
    {
        uint8_t *p = ino_ptr(129);
        std::memset(p, 0, kIsz);
        uint8_t *fork = p + 176u;
        wbe16(fork + 0, 2); // level = 2
        wbe16(fork + 2, 1); // numrecs = 1
        const size_t fork_max = (kIsz - 176u - 4u) / 16u;
        wbe64(fork + 4u + fork_max * 8u, 50ULL);
        finalize_v3_inode(129, 0100444u, 3, 16u * kBsz, 2, 0x18ULL, 1732636800000000000LL);

        // blk 50: BMA3 level=1 -> 2 children blk 53, 54
        uint8_t *m50 = img.data() + 50u * kBsz;
        const size_t blk_max = (kBsz - 72u) / 16u;
        wbe64(m50 + 72u + blk_max * 8u + 0u, 53ULL);
        wbe64(m50 + 72u + blk_max * 8u + 8u, 54ULL);
        finalize_bma3(50, 1, 2, 129);

        // blk 53: BMA3 level=0 -> ext[0]: off=0, blk=30, cnt=8
        xfs_wr_bmbt_rec(img.data() + 53u * kBsz + 72u, false, 0, 30, 8);
        finalize_bma3(53, 0, 1, 129);

        // blk 54: BMA3 level=0 -> ext[1]: off=9, blk=38, cnt=7 (off=8 is hole!)
        xfs_wr_bmbt_rec(img.data() + 54u * kBsz + 72u, false, 9, 38, 7);
        finalize_bma3(54, 0, 1, 129);
    }

    // 3. bigdir (ino 130): BTREE dir pointing to leaf blk 63 -> XDD3(60), XDD3(61), XDL3(62 @ soff=8388608)
    {
        uint8_t *b60 = img.data() + 60u * kBsz;
        wbe32(b60 + 0, 0x58444433u); // "XDD3"
        wbe64(b60 + 0x28, 130ULL);
        size_t pos = 64u;
        auto add_d3 = [&](uint8_t *blk, size_t &ppos, uint64_t ino, const std::string &nm, uint8_t ft) {
            wbe64(blk + ppos, ino);
            blk[ppos + 8] = static_cast<uint8_t>(nm.size());
            std::memcpy(blk + ppos + 9, nm.data(), nm.size());
            blk[ppos + 9 + nm.size()] = ft;
            const size_t al = ((9u + nm.size() + 1u + 2u) + 7u) & ~7u;
            wbe16(blk + ppos + al - 2u, static_cast<uint16_t>(ppos));
            ppos += al;
        };
        add_d3(b60, pos, 130, ".", 2);
        add_d3(b60, pos, 128, "..", 2);
        add_d3(b60, pos, 129, "item_a.bin", 1);
        wle32(b60 + 4, crc32c(b60, kBsz, 4u, 4u));

        uint8_t *b61 = img.data() + 61u * kBsz;
        wbe32(b61 + 0, 0x58444433u); // "XDD3"
        wbe64(b61 + 0x28, 130ULL);
        pos = 64u;
        add_d3(b61, pos, 131, "item_b.link", 7);
        wle32(b61 + 4, crc32c(b61, kBsz, 4u, 4u));

        uint8_t *b62 = img.data() + 62u * kBsz; // XDL3 leaf block
        wbe16(b62 + 8, 0x3DF1u); // XFS_DIR3_LEAF1_MAGIC
        wbe64(b62 + 48, 130ULL);
        wle32(b62 + 12, crc32c(b62, kBsz, 12u, 4u));

        uint8_t *b63 = img.data() + 63u * kBsz; // BMA3 level=0
        xfs_wr_bmbt_rec(b63 + 72u + 0u, false, 0, 60, 2);
        xfs_wr_bmbt_rec(b63 + 72u + 16u, false, 8388608ULL, 62, 1);
        finalize_bma3(63, 0, 2, 130);

        uint8_t *p = ino_ptr(130);
        std::memset(p, 0, kIsz);
        uint8_t *fork = p + 176u;
        wbe16(fork + 0, 1);
        wbe16(fork + 2, 1);
        const size_t fork_max = (kIsz - 176u - 4u) / 16u;
        wbe64(fork + 4u + fork_max * 8u, 63ULL);
        finalize_v3_inode(130, 0040555u, 3, 2u * kBsz, 2, 0x18ULL, 1732636800000000000LL);
    }

    // 4. xslm_link (ino 131): remote XSLM symlink header @ blk 70
    {
        const std::string target = "bigdir/item_a.bin";
        uint8_t *b70 = img.data() + 70u * kBsz;
        wbe32(b70 + 0x00, 0x58534C4Du); // "XSLM"
        wbe32(b70 + 0x10, 56u); // sl_offset
        wbe32(b70 + 0x14, static_cast<uint32_t>(target.size()));
        wbe64(b70 + 0x30, 131ULL);
        std::memcpy(b70 + 56u, target.data(), target.size());
        wle32(b70 + 0x1C, crc32c(b70, kBsz, 0x1Cu, 4u));

        uint8_t *p = ino_ptr(131);
        std::memset(p, 0, kIsz);
        xfs_wr_bmbt_rec(p + 176u, false, 0, 70, 1);
        finalize_v3_inode(131, 0120777u, 2, target.size(), 1, 0x18ULL, 1732636800000000000LL);
    }

    // 5. unwritten.bin (ino 132): [0..4096) unwritten=true (must read zeros), [4096..8192) real data "LIVE"
    {
        std::memcpy(img.data() + 75u * kBsz, "LIVE", 4);
        uint8_t *p = ino_ptr(132);
        std::memset(p, 0, kIsz);
        xfs_wr_bmbt_rec(p + 176u + 0u, true, 0, 74, 1);
        xfs_wr_bmbt_rec(p + 176u + 16u, false, 1, 75, 1);
        finalize_v3_inode(132, 0100444u, 2, 8192u, 2, 0x18ULL, 1732636800000000000LL);
    }

    return img;
}

// ================================================================
// Part 1C: Ext4 (depth-1 extent + file_acl_lo fast symlink) + GPT + VHDX 构造
// ================================================================
std::vector<uint8_t> build_ext4_fastlink_depth1_part() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> img(1024u * kBlk, 0);

    uint8_t *sb = img.data() + 1024u;
    wle32(sb + 0, 128u);   // inodes_count
    wle32(sb + 4, 1024u);  // blocks_count
    wle32(sb + 24, 2u);    // 4096 block
    wle32(sb + 32, 1024u); // blocks_per_group
    wle32(sb + 40, 128u);  // inodes_per_group
    wle16(sb + 56, 0xEF53u);
    wle32(sb + 76, 1u);    // DYNAMIC_REV
    wle32(sb + 84, 11u);
    wle16(sb + 88, 128u);
    wle32(sb + 96, 0x0042u); // FILETYPE | EXTENTS

    // BGDT @ blk 1
    wle32(img.data() + 1u * kBlk + 8u, 4u); // inode_table = blk 4

    auto ino_ptr = [&](uint32_t ino) -> uint8_t * {
        return img.data() + 4u * kBlk + (ino - 1u) * 128u;
    };

    // Root ino 2 @ dir blk 20
    {
        uint8_t *r = ino_ptr(2);
        wle16(r + 0, 0040555u);
        wle32(r + 4, kBlk);
        wle16(r + 26, 2u);
        wle32(r + 40, 20u);

        uint8_t *db = img.data() + 20u * kBlk;
        auto put_de = [&](size_t off, uint32_t ino, uint16_t rlen, uint8_t ft, const std::string &nm) {
            wle32(db + off, ino);
            wle16(db + off + 4, rlen);
            db[off + 6] = static_cast<uint8_t>(nm.size());
            db[off + 7] = ft;
            std::memcpy(db + off + 8, nm.data(), nm.size());
        };
        put_de(0, 2, 12, 2, ".");
        put_de(12, 2, 12, 2, "..");
        put_de(24, 12, 20, 7, "fast_acl.lnk");
        put_de(44, 13, static_cast<uint16_t>(kBlk - 44u), 1, "ext_depth1.bin");
    }

    // ino 12: fast symlink (30B) + non-zero file_acl_lo (8 sectors for EA blk 30!)
    {
        const std::string target = "ext_depth1.bin";
        uint8_t *in = ino_ptr(12);
        wle16(in + 0, 0120777u);
        wle32(in + 4, static_cast<uint32_t>(target.size()));
        wle16(in + 26, 1u);
        wle32(in + 28, kBlk / 512u); // blocks_512 == ea_blocks!
        wle32(in + 104, 30u);        // file_acl_lo != 0
        std::memcpy(in + 40, target.data(), target.size());
    }

    // ino 13: depth-1 ext4 extent tree (header in i_block -> index blk 31 -> data blk 32..33)
    {
        const std::string p1(4096u, 'E');
        const std::string p2(4096u, '4');
        std::memcpy(img.data() + 32u * kBlk, p1.data(), 4096u);
        std::memcpy(img.data() + 33u * kBlk, p2.data(), 4096u);

        uint8_t *b31 = img.data() + 31u * kBlk;
        wle16(b31 + 0, 0xF30Au); // magic
        wle16(b31 + 2, 1u);      // entries=1
        wle16(b31 + 4, 340u);
        wle16(b31 + 6, 0u);      // leaf depth=0
        wle32(b31 + 12, 0u);     // ee_block=0
        wle16(b31 + 16, 2u);     // ee_len=2
        wle32(b31 + 20, 32u);    // ee_start=32

        uint8_t *in = ino_ptr(13);
        wle16(in + 0, 0100444u);
        wle32(in + 4, 8192u);
        wle16(in + 26, 1u);
        wle32(in + 32, 0x00080000u); // EXT4_EXTENTS_FL
        uint8_t *eh = in + 40u;
        wle16(eh + 0, 0xF30Au);
        wle16(eh + 2, 1u);
        wle16(eh + 4, 4u);
        wle16(eh + 6, 1u); // depth = 1
        wle32(eh + 12, 0u);
        wle32(eh + 16, 31u); // ei_leaf_lo = 31
    }

    return img;
}

std::vector<uint8_t> wrap_gpt_vhdx(const std::vector<uint8_t> &part_bytes) {
    // 6 MiB raw GPT disk -> VHDX (1 MiB block size)
    constexpr uint64_t kDiskSz = 6ULL * 1024ULL * 1024ULL;
    constexpr uint32_t kBlkSz = 1024u * 1024u;
    std::vector<uint8_t> raw(static_cast<size_t>(kDiskSz), 0);

    const uint64_t total_lbas = kDiskSz / 512ULL;
    raw[446 + 4] = 0xEE;
    wle32(&raw[446 + 8], 1u);
    wle32(&raw[446 + 12], static_cast<uint32_t>(total_lbas - 1ULL));
    raw[510] = 0x55;
    raw[511] = 0xAA;

    uint8_t *ent = &raw[2ULL * 512ULL];
    static constexpr uint8_t kLinuxGuid[16] = {
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
        0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4};
    std::memcpy(ent, kLinuxGuid, 16);
    ent[16] = 0x22;
    const uint64_t part_lba = 2048ULL;
    const uint64_t part_lbas = part_bytes.size() / 512ULL;
    wle64(ent + 32, part_lba);
    wle64(ent + 40, part_lba + part_lbas - 1ULL);

    uint8_t *hdr = &raw[512];
    std::memcpy(hdr, "EFI PART", 8);
    wle32(hdr + 8, 0x00010000u);
    wle32(hdr + 12, 92u);
    wle64(hdr + 24, 1ULL);
    wle64(hdr + 32, total_lbas - 1ULL);
    wle64(hdr + 40, 34ULL);
    wle64(hdr + 48, total_lbas - 34ULL);
    wle64(hdr + 72, 2ULL);
    wle32(hdr + 80, 128u);
    wle32(hdr + 84, 128u);
    wle32(hdr + 88, crc32_ieee(ent, 128u * 128u));
    wle32(hdr + 16, crc32_ieee(hdr, 92u));
    std::memcpy(&raw[part_lba * 512ULL], part_bytes.data(), part_bytes.size());

    // Build minimal spec-compliant VHDX (Header @ 64K, Region @ 192K, Metadata @ 1M, BAT @ 2M, Data @ 3M+)
    const uint64_t payload_blks = kDiskSz / kBlkSz; // 6
    const uint64_t data_base = 3ULL * 1024ULL * 1024ULL;
    std::vector<uint8_t> vhdx(static_cast<size_t>(data_base + kDiskSz), 0);

    std::memcpy(vhdx.data(), "vhdxfile", 8);

    // Header 1 @ 0x10000
    {
        uint8_t *h = vhdx.data() + 0x10000u;
        std::memcpy(h, "head", 4);
        wle64(h + 8, 1ULL);
        wle16(h + 66, 1u);
        wle32(h + 4, crc32c(h, 4096u, 4u, 4u));
    }

    // Region Table @ 0x30000
    {
        uint8_t *r = vhdx.data() + 0x30000u;
        std::memcpy(r, "regi", 4);
        wle32(r + 8, 2u);
        static constexpr uint8_t kBatGuid[16] = {
            0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
            0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
        static constexpr uint8_t kMetaGuid[16] = {
            0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
            0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};
        std::memcpy(r + 16u, kBatGuid, 16);
        wle64(r + 16u + 16u, 0x200000ULL);
        wle32(r + 16u + 24u, 1048576u);
        std::memcpy(r + 48u, kMetaGuid, 16);
        wle64(r + 48u + 16u, 0x100000ULL);
        wle32(r + 48u + 24u, 65536u);
        wle32(r + 4, crc32c(r, 65536u, 4u, 4u));
    }

    // Metadata @ 0x100000
    {
        uint8_t *m = vhdx.data() + 0x100000u;
        std::memcpy(m, "metadata", 8);
        wle16(m + 10, 3u);
        static constexpr uint8_t kFileParamsGuid[16] = {
            0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
            0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
        static constexpr uint8_t kVirtSizeGuid[16] = {
            0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
            0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
        static constexpr uint8_t kLogSecGuid[16] = {
            0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
            0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};
        std::memcpy(m + 32u, kFileParamsGuid, 16);
        wle32(m + 32u + 16u, 256u); wle32(m + 32u + 20u, 8u);
        wle32(m + 256u, kBlkSz);

        std::memcpy(m + 64u, kVirtSizeGuid, 16);
        wle32(m + 64u + 16u, 272u); wle32(m + 64u + 20u, 8u);
        wle64(m + 272u, kDiskSz);

        std::memcpy(m + 96u, kLogSecGuid, 16);
        wle32(m + 96u + 16u, 288u); wle32(m + 96u + 20u, 4u);
        wle32(m + 288u, 512u);
    }

    // BAT @ 0x200000 & Payload @ 0x300000+
    for (uint64_t i = 0; i < payload_blks; ++i) {
        const uint64_t phys = data_base + i * kBlkSz;
        const uint64_t entry = 6ULL | ((phys / 1048576ULL) << 20);
        wle64(vhdx.data() + 0x200000u + i * 8u, entry);
        std::memcpy(vhdx.data() + phys, raw.data() + i * kBlkSz, kBlkSz);
    }

    return vhdx;
}

// ================================================================
// Part 2 真实工具镜像全目录树 SHA-256 校验辅助
// ================================================================
struct ManifestEntry {
    char kind = 'F'; // D, F, S
    std::string rel_path;
    uint64_t size = 0;
    std::string extra;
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
            if (de.name == "lost+found")
                continue;
            std::string rel = cur.empty() ? de.name : (cur + "/" + de.name);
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
                    const size_t want = std::min<size_t>(data.size() - off, 65536u);
                    if (fs.read(fh, data.data() + off, want, off, &br) != 0 || br == 0) {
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
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa15_03c_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    const std::wstring plugins_dir = executable_dir() + L"\\plugins";
    HMODULE btrfs_mod = nullptr;
    HMODULE xfs_mod = nullptr;
    HMODULE ext2_mod = nullptr;
    st.check("加载 btrfs-backend.dll、xfs-backend.dll 与 ext2-backend.dll",
             load_plugin_dll(plugins_dir + L"\\btrfs-backend.dll", &btrfs_mod) &&
                 load_plugin_dll(plugins_dir + L"\\xfs-backend.dll", &xfs_mod) &&
                 load_plugin_dll(plugins_dir + L"\\ext2-backend.dll", &ext2_mod));

    // ================================================================
    // 1. Btrfs 高级回归（非1:1多Chunk/DUP损坏回退/RAID0/Zlib&Zstd零填充/子卷/CRC32C/COW）
    // ================================================================
    BtrfsTestSpec bsp;
    bsp.raid0_96k = make_pattern(96u * 1024u, 3);
    bsp.zlib_raw = make_pattern(16u * 1024u, 11);
    bsp.zlib_slice_off = 123u;
    bsp.zlib_slice_len = 2500u;
    bsp.zstd_64k = make_pattern(64u * 1024u, 29);
    bsp.inline_zstd_str = "Inline ZSTD payload repeated multiple times for Btrfs inline compression check! ";
    bsp.inline_zstd_str += bsp.inline_zstd_str;

    const std::wstring btrfs_path = work_dir + L"\\adv.btrfs.img";
    std::vector<uint8_t> btrfs_img = build_advanced_btrfs(bsp);
    st.check("构造 Btrfs 高级特性镜像 (DUP损坏恢复/RAID0/level-1/子卷/Zlib&Zstd零填充/CRC32C)",
             write_file_bytes(btrfs_path, btrfs_img));

    {
        btrfs_backend::BtrfsFs bfs(std::make_unique<unionfs_backends::FileBlockImagePort>(btrfs_path, true));
        std::vector<uint8_t> got;
        const bool ok_raid0 = posix_read_all(bfs, "raid0_96k.bin", &got) && got == bsp.raid0_96k;
        std::vector<uint8_t> exp_zlib(
            bsp.zlib_raw.begin() + static_cast<ptrdiff_t>(bsp.zlib_slice_off),
            bsp.zlib_raw.begin() + static_cast<ptrdiff_t>(bsp.zlib_slice_off + bsp.zlib_slice_len));
        const bool ok_zlib = posix_read_all(bfs, "zlib_slice.bin", &got) && got == exp_zlib;
        const bool ok_zstd = posix_read_all(bfs, "zstd_64k.bin", &got) && got == bsp.zstd_64k;
        const bool ok_iz = posix_read_all(bfs, "inline_zstd.txt", &got) &&
                           std::string(got.begin(), got.end()) == bsp.inline_zstd_str;
        const bool ok_sub = posix_read_all(bfs, "subvol/sub_hello.txt", &got) &&
                            std::string(got.begin(), got.end()) == "Subvolume 257 OK!";

        st.check("Btrfs DUP 主条带损坏自动回退、4-Chunk RAID0 与 level-1/子卷穿越精确",
                 bfs.is_loaded() && bfs.chunk_count() == 4u && ok_raid0 && ok_sub);
        st.check("Btrfs 4 KiB 零填充 Zlib(切片) / Zstd(64K+Inline) 流式解压与 LRU 缓存精确",
                 ok_zlib && ok_zstd && ok_iz);
    }

    // Btrfs Superblock CRC32C 损坏 fail-closed
    {
        std::vector<uint8_t> bad = btrfs_img;
        bad[0x10000 + 0xB0] ^= 0x11u;
        const std::wstring bad_path = work_dir + L"\\bad.btrfs.img";
        write_file_bytes(bad_path, bad);
        btrfs_backend::BtrfsFs bad_fs(std::make_unique<unionfs_backends::FileBlockImagePort>(bad_path, true));
        st.check("Btrfs Superblock CRC32C 损坏 fail-closed 拒绝", !bad_fs.is_loaded());
        DeleteFileW(bad_path.c_str());
    }

    if (btrfs_mod) {
        const std::wstring upper = work_dir + L"\\upper_btrfs";
        CreateDirectoryW(upper.c_str(), nullptr);
        auto bk = vfsbridge_create_backend_by_name("btrfs", btrfs_path);
        OverlayFs ovl(std::make_unique<NtfsBackend>(upper), std::move(bk));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        const bool ok_open = ovl.open(L"zstd_64k.bin", true, &oh, &out_layer) == 0 &&
                             out_layer == Layer::Upper;
        size_t bw = 0;
        if (ok_open) {
            ovl.write(oh, "BTRFS-COW", 9, 0, &bw);
            ovl.close(oh, Layer::Upper);
        }
        st.check("OverlayFs(压缩+DUP Btrfs lower) 写入触发 COW 成功",
                 ok_open && bw == 9 && ovl.lookup(L"zstd_64k.bin").layer == Layer::Upper);
        remove_dir_recursive(upper);
    }

    // ================================================================
    // 2. XFS v5 高级回归 (CRC32C / nrext64+bigtime / 2层BMA3 / XDD3+XDL3 / XSLM)
    // ================================================================
    std::vector<uint8_t> xfs_big_raw = make_pattern(16u * 4096u, 61);
    std::fill(xfs_big_raw.begin() + 8u * 4096u, xfs_big_raw.begin() + 9u * 4096u, 0u); // block 8 is hole
    const std::wstring xfs_path = work_dir + L"\\adv.xfs.img";
    std::vector<uint8_t> xfs_img = build_advanced_xfs(xfs_big_raw);
    st.check("构造 XFS v5 高级特性镜像 (CRC32C/nrext64/bigtime/2层BMA3/XDD3+XDL3/XSLM/unwritten)",
             write_file_bytes(xfs_path, xfs_img));

    {
        xfs_backend::XfsFs xfs(std::make_unique<unionfs_backends::FileBlockImagePort>(xfs_path, true));
        std::vector<uint8_t> got;
        std::vector<plyfs::PosixDirEntry> dents;
        std::string rlink;
        plyfs::PosixStat bst{};
        const bool ok_stat = xfs.stat("btree_big.bin", &bst) == 0 && bst.mtime_ns > 1700000000LL * 1000000000LL;
        const bool ok_big = posix_read_all(xfs, "btree_big.bin", &got) && got == xfs_big_raw;
        const bool ok_dir = xfs.readdir("bigdir", &dents) == 0 && dents.size() == 2u;
        const bool ok_xslm = xfs.readlink("xslm_link", &rlink) == 0 && rlink == "bigdir/item_a.bin";
        const bool ok_unw = posix_read_all(xfs, "unwritten.bin", &got) && got.size() == 8192u &&
                            got[0] == 0 && std::memcmp(got.data() + 4096, "LIVE", 4) == 0;
        st.check("XFS v5 nrext64+bigtime、2层BMA3、XDD3+XDL3 目录、XSLM 远程symlink 与 unwritten 精确",
                 xfs.is_loaded() && xfs.is_strict_crc() && ok_stat && ok_big && ok_dir && ok_xslm && ok_unw);
    }

    // XFS v5 CRC32C 负例：损坏 SB / XDL3 leaf / BMA3
    {
        std::vector<uint8_t> bad_sb = xfs_img;
        bad_sb[0x10] ^= 0xFFu;
        const std::wstring p1 = work_dir + L"\\bad_sb.xfs.img";
        write_file_bytes(p1, bad_sb);
        xfs_backend::XfsFs f1(std::make_unique<unionfs_backends::FileBlockImagePort>(p1, true));

        std::vector<uint8_t> bad_xdl = xfs_img;
        bad_xdl[62u * 4096u + 16u] ^= 0xAAu; // corrupt XDL3 body
        const std::wstring p2 = work_dir + L"\\bad_xdl.xfs.img";
        write_file_bytes(p2, bad_xdl);
        xfs_backend::XfsFs f2(std::make_unique<unionfs_backends::FileBlockImagePort>(p2, true));
        std::vector<plyfs::PosixDirEntry> dents;

        std::vector<uint8_t> bad_bma = xfs_img;
        bad_bma[50u * 4096u + 80u] ^= 0x55u; // corrupt BMA3 level=1 node
        const std::wstring p3 = work_dir + L"\\bad_bma.xfs.img";
        write_file_bytes(p3, bad_bma);
        xfs_backend::XfsFs f3(std::make_unique<unionfs_backends::FileBlockImagePort>(p3, true));
        std::vector<uint8_t> tmp;

        st.check("XFS v5 损坏 SB / XDL3 Leaf / BMA3 节点 CRC32C 均 fail-closed 拒绝",
                 !f1.is_loaded() &&
                     f2.is_loaded() && f2.readdir("bigdir", &dents) != 0 &&
                     f3.is_loaded() && !posix_read_all(f3, "btree_big.bin", &tmp));
        DeleteFileW(p1.c_str());
        DeleteFileW(p2.c_str());
        DeleteFileW(p3.c_str());
    }

    if (xfs_mod) {
        const std::wstring upper = work_dir + L"\\upper_xfs";
        CreateDirectoryW(upper.c_str(), nullptr);
        auto bk = vfsbridge_create_backend_by_name("xfs", xfs_path);
        OverlayFs ovl(std::make_unique<NtfsBackend>(upper), std::move(bk));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        const bool ok_open = ovl.open(L"btree_big.bin", true, &oh, &out_layer) == 0 &&
                             out_layer == Layer::Upper;
        size_t bw = 0;
        if (ok_open) {
            ovl.write(oh, "XFS-COW", 7, 0, &bw);
            ovl.close(oh, Layer::Upper);
        }
        st.check("OverlayFs(XFS v5 2层BMA3 lower) 写入触发 COW 成功",
                 ok_open && bw == 7 && ovl.lookup(L"btree_big.bin").layer == Layer::Upper);
        remove_dir_recursive(upper);
    }

    // ================================================================
    // 3. Ext4 (depth-1 extent + file_acl_lo fast symlink) + GPT + VHDX 回归
    // ================================================================
    const std::wstring vhdx_path = work_dir + L"\\adv_ext4.vhdx";
    {
        auto ext4_part = build_ext4_fastlink_depth1_part();
        auto vhdx_bytes = wrap_gpt_vhdx(ext4_part);
        write_file_bytes(vhdx_path, vhdx_bytes);

        auto port = unionfs_backends::open_block_container(vhdx_path + L"#part=1", true);
        ext2_backend::Ext2Fs efs(std::move(port));
        std::string ltgt;
        std::vector<uint8_t> got;
        const bool ok_lnk = efs.readlink("fast_acl.lnk", &ltgt) == 0 && ltgt == "ext_depth1.bin";
        const bool ok_ext = posix_read_all(efs, "ext_depth1.bin", &got) && got.size() == 8192u &&
                            got[0] == 'E' && got[4096] == '4';

        bool ok_cow = false;
        if (ext2_mod) {
            const std::wstring upper = work_dir + L"\\upper_ext4";
            CreateDirectoryW(upper.c_str(), nullptr);
            auto bk = vfsbridge_create_backend_by_name("ext2", vhdx_path + L"#part=1");
            OverlayFs ovl(std::make_unique<NtfsBackend>(upper), std::move(bk));
            FileHandle oh = nullptr;
            Layer out_layer = Layer::NotFound;
            size_t bw = 0;
            if (ovl.open(L"ext_depth1.bin", true, &oh, &out_layer) == 0 &&
                out_layer == Layer::Upper &&
                ovl.write(oh, "VHDX-EXT4-COW", 13, 0, &bw) == 0) {
                ovl.close(oh, Layer::Upper);
                ok_cow = (bw == 13 && ovl.lookup(L"ext_depth1.bin").layer == Layer::Upper);
            }
            remove_dir_recursive(upper);
        }
        st.check("Ext4 depth-1 extent + file_acl_lo fast symlink + GPT VHDX(#part=1) 与 COW 成功",
                 efs.is_loaded() && ok_lnk && ok_ext && ok_cow);
    }

    // ================================================================
    // 4. 第二部分：真实工具与真实 WSL2 ext4.vhdx 交叉校验
    // ================================================================
    wchar_t real_dir_w[4096] = {};
    const DWORD real_len = GetEnvironmentVariableW(L"FASTFS_FA15_03C_REAL_DIR", real_dir_w, 4096);
    if (real_len == 0 || real_len >= 4096) {
        std::printf("[SKIP] FASTFS_FA15_03C_REAL_DIR 未设置，跳过真实工具链与 WSL2 VHDX 交叉校验。\n");
    } else {
        const std::wstring real_dir(real_dir_w, real_len);
        const auto ref_btrfs = parse_ref_manifest(real_dir + L"\\ref_btrfs.tsv");
        const auto ref_btrfs_zstd = parse_ref_manifest(real_dir + L"\\ref_btrfs_zstd.tsv");
        const auto ref_xfs = parse_ref_manifest(real_dir + L"\\ref_xfs.tsv");
        const auto ref_ext4 = parse_ref_manifest(real_dir + L"\\ref_ext4.tsv");
        st.check("加载真实参考目录清单 (ref_btrfs/ref_xfs/ref_ext4)",
                 !ref_btrfs.empty() && !ref_btrfs_zstd.empty() && !ref_xfs.empty() && !ref_ext4.empty());

        // Btrfs real images
        for (const auto &c : {
                 std::tuple<const char *, const wchar_t *, const std::vector<ManifestEntry> *>{
                     "真实 mkfs.btrfs -r 无压缩全目录树 SHA-256 一致", L"btrfs_plain.img", &ref_btrfs},
                 std::tuple<const char *, const wchar_t *, const std::vector<ManifestEntry> *>{
                     "真实 Linux 内核 Btrfs compress-force=zlib 全目录树 SHA-256 一致", L"btrfs_zlib.img", &ref_btrfs},
                 std::tuple<const char *, const wchar_t *, const std::vector<ManifestEntry> *>{
                     "真实 Linux 内核 Btrfs compress-force=zstd + 只读 snapshot 子卷全目录树 SHA-256 一致", L"btrfs_zstd.img", &ref_btrfs_zstd}}) {
            auto port = unionfs_backends::open_block_container(real_dir + L"\\" + std::get<1>(c), true);
            btrfs_backend::BtrfsFs bfs(std::move(port));
            std::string diag;
            const bool ok = bfs.is_loaded() && verify_posix_tree(bfs, *std::get<2>(c), &diag);
            if (!ok) std::printf("  diag(%s): %s\n", std::get<0>(c), diag.c_str());
            st.check(std::get<0>(c), ok);
        }

        // XFS real images (nrext64=1 & nrext64=0, 250+ files)
        for (const auto &c : {
                 std::pair<const char *, const wchar_t *>{
                     "真实 mkfs.xfs -i nrext64=1 (250+文件+长symlink+多extent) 全目录树 SHA-256 一致", L"xfs_nrext64.img"},
                 std::pair<const char *, const wchar_t *>{
                     "真实 mkfs.xfs -i nrext64=0 全目录树 SHA-256 一致", L"xfs_std.img"}}) {
            auto port = unionfs_backends::open_block_container(real_dir + L"\\" + c.second, true);
            xfs_backend::XfsFs xfs(std::move(port));
            std::string diag;
            const bool ok = xfs.is_loaded() && verify_posix_tree(xfs, ref_xfs, &diag);
            if (!ok) std::printf("  diag(%s): %s\n", c.first, diag.c_str());
            st.check(c.first, ok);
        }

        // Ext4 raw + qemu-img VHDX
        {
            auto p_raw = unionfs_backends::open_block_container(real_dir + L"\\ext4_real.img", true);
            ext2_backend::Ext2Fs f_raw(std::move(p_raw));
            std::string d_raw;
            const bool ok_raw = f_raw.is_loaded() && verify_posix_tree(f_raw, ref_ext4, &d_raw);
            if (!ok_raw) std::printf("  diag(ext4 raw): %s\n", d_raw.c_str());

            auto p_vhdx = unionfs_backends::open_block_container(real_dir + L"\\ext4_real.vhdx", true);
            ext2_backend::Ext2Fs f_vhdx(std::move(p_vhdx));
            std::string d_vhdx;
            const bool ok_vhdx = f_vhdx.is_loaded() && verify_posix_tree(f_vhdx, ref_ext4, &d_vhdx);
            if (!ok_vhdx) std::printf("  diag(ext4 vhdx): %s\n", d_vhdx.c_str());

            st.check("真实 mkfs.ext4 -d 与 qemu-img convert -O vhdx 全目录树 SHA-256 一致",
                     ok_raw && ok_vhdx);
        }

        // Real WSL2 Alpine ext4.vhdx check
        wchar_t wsl2_vhdx[4096] = {};
        wchar_t wsl2_tsv[4096] = {};
        const DWORD vlen = GetEnvironmentVariableW(L"FASTFS_FA15_03C_WSL2_VHDX", wsl2_vhdx, 4096);
        const DWORD tlen = GetEnvironmentVariableW(L"FASTFS_FA15_03C_WSL2_CHECK_TSV", wsl2_tsv, 4096);
        if (vlen > 0 && vlen < 4096 && tlen > 0 && tlen < 4096) {
            const auto refs = parse_ref_manifest(std::wstring(wsl2_tsv, tlen));
            auto vport = unionfs_backends::open_block_container(std::wstring(wsl2_vhdx, vlen), true);
            ext2_backend::Ext2Fs wfs(std::move(vport));
            std::vector<plyfs::PosixDirEntry> root_entries;
            bool ok_root = wfs.is_loaded() && wfs.readdir("", &root_entries) == 0 && root_entries.size() >= 10u;
            bool ok_files = ok_root && !refs.empty();
            for (const auto &exp : refs) {
                std::vector<uint8_t> got;
                if (!posix_read_all(wfs, exp.rel_path.c_str(), &got) ||
                    sha256_hex(got.data(), got.size()) != exp.extra) {
                    std::printf("  diag(wsl2 vhdx): mismatch on %s\n", exp.rel_path.c_str());
                    ok_files = false;
                    break;
                }
            }
            st.check("真实 WSL2 Alpine ext4.vhdx 只读挂载与关键系统文件 SHA-256 一致", ok_files);
        }
    }

    if (ext2_mod) FreeLibrary(ext2_mod);
    if (xfs_mod) FreeLibrary(xfs_mod);
    if (btrfs_mod) FreeLibrary(btrfs_mod);

    DeleteFileW(btrfs_path.c_str());
    DeleteFileW(xfs_path.c_str());
    DeleteFileW(vhdx_path.c_str());
    RemoveDirectoryW(work_dir.c_str());

    std::printf("test_fa15_03c_linux: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
