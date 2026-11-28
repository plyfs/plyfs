/**
 * @file test_xfs_backend.cpp
 *
 * FA14.09 P1 xfs-backend 只读引擎回归测试：
 *   1. 构造标准 XFS v5 测试镜像（Superblock + AG 0 Inodes + Shortform 目录 + XDB3 块目录 + Extent + Inline Symlink）；
 *   2. 动态加载 plugins/xfs-backend.dll，验证 probe_path、readdir、stat、read 与只读拒绝写入。
 */

#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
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

std::wstring executable_dir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L".";
    std::wstring p(buf, len);
    const size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

void wbe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}
void wbe32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}
void wbe64(uint8_t *p, uint64_t v) {
    wbe32(p, static_cast<uint32_t>(v >> 32));
    wbe32(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

void write_bmbt_rec(uint8_t *p, bool unwritten, uint64_t startoff,
                    uint64_t startblock, uint64_t blockcount) {
    uint64_t l0 = ((unwritten ? 1ULL : 0ULL) << 63) |
                  ((startoff & ((1ULL << 54) - 1ULL)) << 9) |
                  ((startblock >> 43) & 0x1FFULL);
    uint64_t l1 = ((startblock & ((1ULL << 43) - 1ULL)) << 21) |
                  (blockcount & ((1ULL << 21) - 1ULL));
    wbe64(p, l0);
    wbe64(p + 8, l1);
}

void write_dinode(uint8_t *ino_ptr, uint16_t mode, uint8_t fmt, uint32_t nlink,
                  uint64_t size, uint32_t nextents) {
    std::memset(ino_ptr, 0, 512);
    wbe16(ino_ptr + 0x00, 0x494Eu); // "IN"
    wbe16(ino_ptr + 0x02, mode);
    ino_ptr[0x04] = 3;   // v3 (XFS v5)
    ino_ptr[0x05] = fmt; // 1=LOCAL, 2=EXTENTS
    wbe32(ino_ptr + 0x10, nlink);
    wbe64(ino_ptr + 0x38, size);
    wbe32(ino_ptr + 0x4C, nextents);
}

bool build_xfs_test_image(const std::wstring &path, const std::vector<uint8_t> &big_64k) {
    // 2MB 镜像: blocksize=4096 (512 blocks), inodesize=512 (8 inodes/block, inopblog=3), agblklog=9
    const uint32_t bsz = 4096;
    const uint32_t isz = 512;
    const uint64_t img_size = 512ULL * bsz;
    std::vector<uint8_t> img(img_size, 0);

    // Superblock @ blk 0
    uint8_t *sb = img.data();
    std::memcpy(sb + 0x00, "XFSB", 4);
    wbe32(sb + 0x04, bsz);
    wbe64(sb + 0x08, 512);      // dblocks
    wbe64(sb + 0x38, 128);      // rootino (blk 16, idx 0)
    wbe32(sb + 0x54, 512);      // agblocks
    wbe32(sb + 0x58, 1);        // agcount
    wbe16(sb + 0x64, 0xB4A5);   // v5
    wbe16(sb + 0x68, isz);      // inodesize = 512
    sb[0x7B] = 3;               // inopblog = 3 (8 inodes/blk)
    sb[0x7C] = 9;               // agblklog = 9 (512 blocks)
    sb[0xC0] = 0;               // dirblklog = 0 (4096 dirblk)
    wbe32(sb + 0xD8, 1);        // XFS_SB_FEAT_INCOMPAT_FTYPE

    // Inode 块位于 block 16..17 (ino 128..143)
    auto ino_ptr = [&](uint64_t ino) -> uint8_t * {
        uint64_t blk = ino >> 3;
        uint64_t idx = ino & 7;
        return img.data() + blk * bsz + idx * isz;
    };

    const std::string hello = "Hello XFS v5 from FastFS!";
    const std::string link_target = "dir1/big.bin";

    // Block allocations:
    //   blk 32: hello.txt data
    //   blk 33: dir1 XDB3 directory block
    //   blk 40..55: big.bin (16 blocks = 64KB)
    //   blk 60: sparse.bin second block (offset 4096)
    std::memcpy(img.data() + 32 * bsz, hello.data(), hello.size());
    std::memcpy(img.data() + 40 * bsz, big_64k.data(), big_64k.size());
    const char tail_tag[] = "XFS_TAIL";
    std::memcpy(img.data() + 60 * bsz, tail_tag, sizeof(tail_tag) - 1);

    // 1. Root inode 128 (Shortform LOCAL dir)
    {
        uint8_t *p = ino_ptr(128);
        write_dinode(p, 0040000u | 0555u, 1, 3, 64, 0);
        uint8_t *sf = p + 176;
        sf[0] = 3; // count = 3
        sf[1] = 0; // i8count = 0 (4-byte inumbers)
        wbe32(sf + 2, 128); // parent = 128
        size_t pos = 6;
        auto add_sf = [&](const std::string &name, uint8_t ftype, uint32_t child) {
            sf[pos++] = static_cast<uint8_t>(name.size());
            wbe16(sf + pos, 0);
            pos += 2;
            std::memcpy(sf + pos, name.data(), name.size());
            pos += name.size();
            sf[pos++] = ftype;
            wbe32(sf + pos, child);
            pos += 4;
        };
        add_sf("hello.txt", 1, 129);
        add_sf("dir1", 2, 130);
        add_sf("link.txt", 7, 131);
    }

    // 2. hello.txt (ino 129)
    {
        uint8_t *p = ino_ptr(129);
        write_dinode(p, 0100000u | 0444u, 2, 1, hello.size(), 1);
        write_bmbt_rec(p + 176, false, 0, 32, 1);
    }

    // 3. dir1 (ino 130, XDB3 block dir @ blk 33)
    {
        uint8_t *p = ino_ptr(130);
        write_dinode(p, 0040000u | 0555u, 2, 2, bsz, 1);
        write_bmbt_rec(p + 176, false, 0, 33, 1);

        uint8_t *dblk = img.data() + 33 * bsz;
        std::memcpy(dblk, "XDB3", 4);
        size_t pos = 64;
        auto add_d3 = [&](uint64_t child, const std::string &name, uint8_t ftype) {
            wbe64(dblk + pos, child);
            dblk[pos + 8] = static_cast<uint8_t>(name.size());
            std::memcpy(dblk + pos + 9, name.data(), name.size());
            dblk[pos + 9 + name.size()] = ftype;
            size_t raw = 9 + name.size() + 1 + 2;
            size_t aligned = (raw + 7) & ~7u;
            wbe16(dblk + pos + aligned - 2, static_cast<uint16_t>(pos));
            pos += aligned;
        };
        add_d3(130, ".", 2);
        add_d3(128, "..", 2);
        add_d3(132, "big.bin", 1);
        add_d3(133, "sparse.bin", 1);
        wbe32(dblk + bsz - 8, 4); // tail count
    }

    // 4. link.txt (ino 131, LOCAL symlink)
    {
        uint8_t *p = ino_ptr(131);
        write_dinode(p, 0120000u | 0777u, 1, 1, link_target.size(), 0);
        std::memcpy(p + 176, link_target.data(), link_target.size());
    }

    // 5. big.bin (ino 132, 64KB @ blk 40..55)
    {
        uint8_t *p = ino_ptr(132);
        write_dinode(p, 0100000u | 0444u, 2, 1, big_64k.size(), 1);
        write_bmbt_rec(p + 176, false, 0, 40, 16);
    }

    // 6. sparse.bin (ino 133, size=8192, hole @ 0..4095, "XFS_TAIL" @ 4096..8191)
    {
        uint8_t *p = ino_ptr(133);
        write_dinode(p, 0100000u | 0444u, 2, 1, 8192, 1);
        write_bmbt_rec(p + 176, false, 1, 60, 1);
    }

    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(h, img.data(), static_cast<DWORD>(img.size()), &written, nullptr);
    CloseHandle(h);
    return ok && written == img.size();
}

bool load_plugin_dll(const std::wstring &dll_path) {
    HMODULE mod = LoadLibraryW(dll_path.c_str());
    if (!mod) return false;
    using InitFn = void (*)();
    auto init_fn = reinterpret_cast<InitFn>(GetProcAddress(mod, "vfsbridge_plugin_init"));
    if (!init_fn) return false;
    init_fn();
    return true;
}

bool read_all_file(Backend *b, const std::wstring &rel, std::vector<uint8_t> *out) {
    FileStat info{};
    if (b->stat(rel, &info) != 0) return false;
    FileHandle h = nullptr;
    if (b->open(rel, &h, false) != 0 || !h) return false;
    out->assign(static_cast<size_t>(info.file_size), 0);
    size_t off = 0;
    bool ok = true;
    while (off < out->size()) {
        size_t chunk = (out->size() - off) > 32768 ? 32768 : (out->size() - off);
        size_t got = 0;
        if (b->read(h, out->data() + off, chunk, off, &got) != 0 || got == 0) {
            ok = false;
            break;
        }
        off += got;
    }
    b->close(h);
    return ok && off == out->size();
}

} // namespace

int main() {
    TestState ts;
    const std::wstring dir = executable_dir();
    const DWORD pid = GetCurrentProcessId();
    const std::wstring img_path = dir + L"\\xfs_test_" + std::to_wstring(pid) + L".img";
    const std::wstring zero_path = dir + L"\\xfs_zero_" + std::to_wstring(pid) + L".img";
    const std::wstring plugin_dll = dir + L"\\plugins\\xfs-backend.dll";

    std::vector<uint8_t> big_64k(64 * 1024);
    for (size_t i = 0; i < big_64k.size(); ++i)
        big_64k[i] = static_cast<uint8_t>((i * 59 + 11) & 0xFF);

    ts.check("build xfs v5 test image", build_xfs_test_image(img_path, big_64k));
    {
        HANDLE zh = CreateFileW(zero_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
        std::vector<uint8_t> zeros(64 * 1024, 0);
        DWORD w = 0;
        if (zh != INVALID_HANDLE_VALUE) {
            WriteFile(zh, zeros.data(), static_cast<DWORD>(zeros.size()), &w, nullptr);
            CloseHandle(zh);
        }
    }
    ts.check("load xfs-backend.dll", load_plugin_dll(plugin_dll));

    BackendDescriptor desc{};
    const bool found = vfsbridge_find_backend_desc("xfs", &desc);
    ts.check("xfs descriptor registered", found && desc.probe_path != nullptr);
    if (found && desc.probe_path) {
        ts.check("probe accepts xfs image", desc.probe_path(img_path));
        ts.check("probe rejects zero image", !desc.probe_path(zero_path));
    }

    auto b = vfsbridge_create_backend_by_name("xfs", img_path);
    ts.check("mount xfs image readonly", b != nullptr && b->is_readonly());
    if (b) {
        std::vector<DirEntry> root_entries;
        ts.check("readdir shortform root returns 3 items",
                 b->readdir(L"", &root_entries) == 0 && root_entries.size() == 3);

        std::vector<DirEntry> sub_entries;
        ts.check("readdir XDB3 dir1 returns 2 items",
                 b->readdir(L"dir1", &sub_entries) == 0 && sub_entries.size() == 2);

        std::vector<uint8_t> r_hello;
        ts.check("read /hello.txt",
                 read_all_file(b.get(), L"hello.txt", &r_hello) &&
                 std::string(r_hello.begin(), r_hello.end()) == "Hello XFS v5 from FastFS!");

        std::vector<uint8_t> r_big;
        ts.check("read 64KB /dir1/big.bin",
                 read_all_file(b.get(), L"dir1\\big.bin", &r_big) && r_big == big_64k);

        std::vector<uint8_t> r_sparse;
        bool sparse_ok = read_all_file(b.get(), L"dir1\\sparse.bin", &r_sparse) &&
                         r_sparse.size() == 8192;
        if (sparse_ok) {
            for (size_t i = 0; i < 4096; ++i) {
                if (r_sparse[i] != 0) { sparse_ok = false; break; }
            }
            if (std::memcmp(r_sparse.data() + 4096, "XFS_TAIL", 8) != 0)
                sparse_ok = false;
        }
        ts.check("read sparse /dir1/sparse.bin hole + tail", sparse_ok);

        std::vector<uint8_t> r_link;
        ts.check("read inline symlink /link.txt",
                 read_all_file(b.get(), L"link.txt", &r_link) &&
                 std::string(r_link.begin(), r_link.end()) == "dir1/big.bin");

        FileHandle wh = nullptr;
        ts.check("readonly rejects open(..., writeable=true) & create & mkdir",
                 b->open(L"hello.txt", &wh, true) == EROFS &&
                 b->create(L"new.txt", FILE_ATTRIBUTE_NORMAL, &wh) == EROFS &&
                 b->mkdir(L"newdir") == EROFS);
    }

    DeleteFileW(img_path.c_str());
    DeleteFileW(zero_path.c_str());

    std::printf("Summary: %d/%d checks passed\n", ts.checks - ts.failures, ts.checks);
    return ts.failures == 0 ? 0 : 1;
}
