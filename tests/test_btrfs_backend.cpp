/**
 * @file test_btrfs_backend.cpp
 *
 * FA14.09 P1 btrfs-backend 只读引擎回归测试：
 *   1. 构造标准 Btrfs 测试镜像（Superblock + sys_chunk_array + Chunk Tree + Root Tree + FS Tree）；
 *   2. 包含根目录、子目录、inline 文件、64KB regular extent、zlib 压缩 extent、zstd 压缩 extent、稀疏空洞与符号链接；
 *   3. 动态加载 plugins/btrfs-backend.dll，验证 probe_path、readdir、stat、read、readlink 与只读拒绝写入。
 */

#include "../src/vfsbridge/vfsbridge.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <zlib.h>
#include <zstd.h>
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

void wr16(uint8_t *p, uint16_t v) { std::memcpy(p, &v, 2); }
void wr32(uint8_t *p, uint32_t v) { std::memcpy(p, &v, 4); }
void wr64(uint8_t *p, uint64_t v) { std::memcpy(p, &v, 8); }

void wr_key(uint8_t *p, uint64_t obj, uint8_t type, uint64_t off) {
    wr64(p, obj);
    p[8] = type;
    wr64(p + 9, off);
}

struct LeafBuilder {
    std::vector<uint8_t> buf;
    uint32_t nritems = 0;
    uint32_t data_tail = 16384; // nodesize = 16384

    explicit LeafBuilder(uint64_t bytenr, uint64_t owner) : buf(16384, 0) {
        wr64(buf.data() + 0x30, bytenr);
        wr64(buf.data() + 0x40, 1); // flags
        wr64(buf.data() + 0x50, 1); // generation
        wr64(buf.data() + 0x58, owner);
        buf[0x64] = 0; // level = 0
    }

    void add_item(uint64_t obj, uint8_t type, uint64_t off,
                  const void *data, uint32_t size) {
        const size_t hdr = 101;
        data_tail -= size;
        uint32_t item_off = static_cast<uint32_t>(data_tail - hdr);
        std::memcpy(buf.data() + data_tail, data, size);

        uint8_t *it = buf.data() + hdr + nritems * 25;
        wr_key(it, obj, type, off);
        wr32(it + 17, item_off);
        wr32(it + 21, size);
        ++nritems;
        wr32(buf.data() + 0x60, nritems);
    }
};

std::vector<uint8_t> make_inode_item(uint64_t size, uint32_t mode, uint32_t nlink) {
    std::vector<uint8_t> v(160, 0);
    wr64(v.data() + 16, size);
    wr32(v.data() + 40, nlink);
    wr32(v.data() + 52, mode);
    return v;
}

std::vector<uint8_t> make_dir_index(uint64_t child_ino, uint8_t loc_type,
                                    uint8_t ft, const std::string &name) {
    std::vector<uint8_t> v(30 + name.size(), 0);
    wr_key(v.data(), child_ino, loc_type, 0);
    wr16(v.data() + 27, static_cast<uint16_t>(name.size()));
    v[29] = ft;
    std::memcpy(v.data() + 30, name.data(), name.size());
    return v;
}

std::vector<uint8_t> make_inline_extent(uint64_t ram_bytes, uint8_t comp,
                                        const void *data, size_t len) {
    std::vector<uint8_t> v(21 + len, 0);
    wr64(v.data() + 8, ram_bytes);
    v[16] = comp;
    v[20] = 0; // BTRFS_FILE_EXTENT_INLINE
    if (len > 0)
        std::memcpy(v.data() + 21, data, len);
    return v;
}

std::vector<uint8_t> make_reg_extent(uint64_t ram_bytes, uint8_t comp,
                                     uint64_t disk_bytenr, uint64_t disk_num_bytes,
                                     uint64_t extent_off, uint64_t num_bytes) {
    std::vector<uint8_t> v(53, 0);
    wr64(v.data() + 8, ram_bytes);
    v[16] = comp;
    v[20] = 1; // BTRFS_FILE_EXTENT_REG
    wr64(v.data() + 21, disk_bytenr);
    wr64(v.data() + 29, disk_num_bytes);
    wr64(v.data() + 37, extent_off);
    wr64(v.data() + 45, num_bytes);
    return v;
}

std::vector<uint8_t> make_chunk_item(uint64_t len, uint64_t phys_off) {
    std::vector<uint8_t> v(48 + 32, 0);
    wr64(v.data() + 0, len);
    wr16(v.data() + 44, 1); // num_stripes = 1
    wr64(v.data() + 48 + 8, phys_off);
    return v;
}

bool build_btrfs_test_image(const std::wstring &path,
                            const std::vector<uint8_t> &raw_64k,
                            const std::string &zlib_str,
                            const std::string &zstd_str) {
    // 镜像总大小 2MB，全部逻辑地址 = 物理地址（1:1 映射便于构造多 Chunk）
    const uint64_t img_size = 2ULL * 1024 * 1024;
    std::vector<uint8_t> img(img_size, 0);

    // 逻辑布局：
    //   0x10000: Superblock
    //   0x20000: Chunk Tree leaf (16KB)
    //   0x30000: Root Tree leaf (16KB)
    //   0x40000: FS Tree leaf (16KB)
    //   0x100000: Data area (raw_64k @ 0x100000, zlib @ 0x120000, zstd @ 0x130000)
    const uint64_t chunk_tree_off = 0x20000;
    const uint64_t root_tree_off  = 0x30000;
    const uint64_t fs_tree_off    = 0x40000;
    const uint64_t raw_data_off   = 0x100000;
    const uint64_t zlib_data_off  = 0x120000;
    const uint64_t zstd_data_off  = 0x130000;

    // 写 raw_64k
    std::memcpy(img.data() + raw_data_off, raw_64k.data(), raw_64k.size());

    // 写 zlib 压缩块
    std::vector<uint8_t> zlib_comp(zlib_str.size() + 128);
    uLongf zlen = static_cast<uLongf>(zlib_comp.size());
    if (compress2(zlib_comp.data(), &zlen,
                  reinterpret_cast<const Bytef *>(zlib_str.data()),
                  static_cast<uLong>(zlib_str.size()), Z_BEST_COMPRESSION) != Z_OK)
        return false;
    zlib_comp.resize(zlen);
    std::memcpy(img.data() + zlib_data_off, zlib_comp.data(), zlib_comp.size());

    // 写 zstd 压缩块
    std::vector<uint8_t> zstd_comp(ZSTD_compressBound(zstd_str.size()));
    size_t zslen = ZSTD_compress(zstd_comp.data(), zstd_comp.size(),
                                 zstd_str.data(), zstd_str.size(), 3);
    if (ZSTD_isError(zslen)) return false;
    zstd_comp.resize(zslen);
    std::memcpy(img.data() + zstd_data_off, zstd_comp.data(), zstd_comp.size());

    // 1. Chunk Tree (覆盖 0x20000..0x80000 与 0x100000..0x200000)
    LeafBuilder chunk_leaf(chunk_tree_off, 3);
    auto meta_chunk = make_chunk_item(0x80000, 0x20000);
    auto data_chunk = make_chunk_item(0x100000, 0x100000);
    chunk_leaf.add_item(256, 228, 0x20000, meta_chunk.data(), static_cast<uint32_t>(meta_chunk.size()));
    chunk_leaf.add_item(256, 228, 0x100000, data_chunk.data(), static_cast<uint32_t>(data_chunk.size()));
    std::memcpy(img.data() + chunk_tree_off, chunk_leaf.buf.data(), chunk_leaf.buf.size());

    // 2. Root Tree (FS Tree objectid = 5)
    LeafBuilder root_leaf(root_tree_off, 1);
    std::vector<uint8_t> root_item(439, 0);
    wr64(root_item.data() + 176, fs_tree_off);
    root_item[238] = 0; // level 0
    root_leaf.add_item(5, 132, 0, root_item.data(), static_cast<uint32_t>(root_item.size()));
    std::memcpy(img.data() + root_tree_off, root_leaf.buf.data(), root_leaf.buf.size());

    // 3. FS Tree (ino 256=root, 257=hello.txt, 258=dir1, 259=raw.bin, 260=comp_zlib.txt, 261=comp_zstd.txt, 262=sparse.bin, 263=link.txt)
    LeafBuilder fs_leaf(fs_tree_off, 5);
    auto add_ino = [&](uint64_t ino, uint64_t sz, uint32_t mode) {
        auto v = make_inode_item(sz, mode, 1);
        fs_leaf.add_item(ino, 1, 0, v.data(), static_cast<uint32_t>(v.size()));
    };
    auto add_didx = [&](uint64_t dir_ino, uint64_t idx, uint64_t child, uint8_t ft, const std::string &name) {
        auto v = make_dir_index(child, 1, ft, name);
        fs_leaf.add_item(dir_ino, 96, idx, v.data(), static_cast<uint32_t>(v.size()));
    };

    const std::string hello = "Hello Btrfs from FastFS!";
    const std::string link_target = "dir1/comp_zstd.txt";

    // Items 必须按 (objectid, type, offset) 升序放入 LeafBuilder
    add_ino(256, 0, 0040000u | 0555u);
    add_didx(256, 2, 257, 1, "hello.txt");
    add_didx(256, 3, 258, 2, "dir1");
    add_didx(256, 4, 263, 7, "link.txt");

    add_ino(257, hello.size(), 0100000u | 0444u);
    {
        auto ex = make_inline_extent(hello.size(), 0, hello.data(), hello.size());
        fs_leaf.add_item(257, 108, 0, ex.data(), static_cast<uint32_t>(ex.size()));
    }

    add_ino(258, 0, 0040000u | 0555u);
    add_didx(258, 2, 259, 1, "raw.bin");
    add_didx(258, 3, 260, 1, "comp_zlib.txt");
    add_didx(258, 4, 261, 1, "comp_zstd.txt");
    add_didx(258, 5, 262, 1, "sparse.bin");

    add_ino(259, raw_64k.size(), 0100000u | 0444u);
    {
        auto ex = make_reg_extent(raw_64k.size(), 0, raw_data_off, raw_64k.size(), 0, raw_64k.size());
        fs_leaf.add_item(259, 108, 0, ex.data(), static_cast<uint32_t>(ex.size()));
    }

    add_ino(260, zlib_str.size(), 0100000u | 0444u);
    {
        auto ex = make_reg_extent(zlib_str.size(), 1, zlib_data_off, zlib_comp.size(), 0, zlib_str.size());
        fs_leaf.add_item(260, 108, 0, ex.data(), static_cast<uint32_t>(ex.size()));
    }

    add_ino(261, zstd_str.size(), 0100000u | 0444u);
    {
        auto ex = make_reg_extent(zstd_str.size(), 3, zstd_data_off, zstd_comp.size(), 0, zstd_str.size());
        fs_leaf.add_item(261, 108, 0, ex.data(), static_cast<uint32_t>(ex.size()));
    }

    add_ino(262, 8192, 0100000u | 0444u);
    {
        auto ex = make_reg_extent(8192, 0, 0, 0, 0, 8192);
        fs_leaf.add_item(262, 108, 0, ex.data(), static_cast<uint32_t>(ex.size()));
    }

    add_ino(263, link_target.size(), 0120000u | 0777u);
    {
        auto ex = make_inline_extent(link_target.size(), 0, link_target.data(), link_target.size());
        fs_leaf.add_item(263, 108, 0, ex.data(), static_cast<uint32_t>(ex.size()));
    }

    std::memcpy(img.data() + fs_tree_off, fs_leaf.buf.data(), fs_leaf.buf.size());

    // 4. Superblock @ 0x10000
    uint8_t *sb = img.data() + 0x10000;
    std::memcpy(sb + 0x40, "_BHRfS_M", 8);
    wr64(sb + 0x50, root_tree_off);
    wr64(sb + 0x58, chunk_tree_off);
    wr32(sb + 0x90, 4096);  // sectorsize
    wr32(sb + 0x94, 16384); // nodesize
    wr32(sb + 0x98, 16384); // leafsize
    sb[0xC6] = 0; // root_level
    sb[0xC7] = 0; // chunk_root_level

    // sys_chunk_array: key(17) + meta_chunk(80) = 97B
    std::vector<uint8_t> sys_arr;
    sys_arr.resize(17 + meta_chunk.size());
    wr_key(sys_arr.data(), 256, 228, 0x20000);
    std::memcpy(sys_arr.data() + 17, meta_chunk.data(), meta_chunk.size());
    wr32(sb + 0xA0, static_cast<uint32_t>(sys_arr.size()));
    std::memcpy(sb + 0x32B, sys_arr.data(), sys_arr.size());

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
    const std::wstring img_path = dir + L"\\btrfs_test_" + std::to_wstring(pid) + L".img";
    const std::wstring zero_path = dir + L"\\btrfs_zero_" + std::to_wstring(pid) + L".img";
    const std::wstring plugin_dll = dir + L"\\plugins\\btrfs-backend.dll";

    std::vector<uint8_t> raw_64k(64 * 1024);
    for (size_t i = 0; i < raw_64k.size(); ++i)
        raw_64k[i] = static_cast<uint8_t>((i * 73 + 19) & 0xFF);
    std::string zlib_str(4096, 'Z');
    std::string zstd_str = "ZSTD compressed payload repeated! ";
    for (int i = 0; i < 6; ++i) zstd_str += zstd_str;

    ts.check("build btrfs test image", build_btrfs_test_image(img_path, raw_64k, zlib_str, zstd_str));
    {
        HANDLE zh = CreateFileW(zero_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
        std::vector<uint8_t> zeros(128 * 1024, 0);
        DWORD w = 0;
        if (zh != INVALID_HANDLE_VALUE) {
            WriteFile(zh, zeros.data(), static_cast<DWORD>(zeros.size()), &w, nullptr);
            CloseHandle(zh);
        }
    }
    ts.check("load btrfs-backend.dll", load_plugin_dll(plugin_dll));

    BackendDescriptor desc{};
    const bool found = vfsbridge_find_backend_desc("btrfs", &desc);
    ts.check("btrfs descriptor registered", found && desc.probe_path != nullptr);
    if (found && desc.probe_path) {
        ts.check("probe accepts btrfs image", desc.probe_path(img_path));
        ts.check("probe rejects zero image", !desc.probe_path(zero_path));
    }

    auto b = vfsbridge_create_backend_by_name("btrfs", img_path);
    ts.check("mount btrfs image readonly", b != nullptr && b->is_readonly());
    if (b) {
        std::vector<DirEntry> root_entries;
        ts.check("readdir root returns 3 items",
                 b->readdir(L"", &root_entries) == 0 && root_entries.size() == 3);

        std::vector<DirEntry> sub_entries;
        ts.check("readdir dir1 returns 4 items",
                 b->readdir(L"dir1", &sub_entries) == 0 && sub_entries.size() == 4);

        std::vector<uint8_t> r_hello;
        ts.check("read inline /hello.txt",
                 read_all_file(b.get(), L"hello.txt", &r_hello) &&
                 std::string(r_hello.begin(), r_hello.end()) == "Hello Btrfs from FastFS!");

        std::vector<uint8_t> r_raw;
        ts.check("read 64KB regular /dir1/raw.bin",
                 read_all_file(b.get(), L"dir1\\raw.bin", &r_raw) && r_raw == raw_64k);

        std::vector<uint8_t> r_zlib;
        ts.check("read zlib compressed /dir1/comp_zlib.txt",
                 read_all_file(b.get(), L"dir1\\comp_zlib.txt", &r_zlib) &&
                 std::string(r_zlib.begin(), r_zlib.end()) == zlib_str);

        std::vector<uint8_t> r_zstd;
        ts.check("read zstd compressed /dir1/comp_zstd.txt",
                 read_all_file(b.get(), L"dir1\\comp_zstd.txt", &r_zstd) &&
                 std::string(r_zstd.begin(), r_zstd.end()) == zstd_str);

        std::vector<uint8_t> r_sparse;
        ts.check("read sparse /dir1/sparse.bin all zeros",
                 read_all_file(b.get(), L"dir1\\sparse.bin", &r_sparse) &&
                 r_sparse == std::vector<uint8_t>(8192, 0));

        FileStat lst{};
        std::vector<uint8_t> r_link;
        ts.check("stat & read symlink /link.txt",
                 b->stat(L"link.txt", &lst) == 0 &&
                 lst.file_size == 18 &&
                 read_all_file(b.get(), L"link.txt", &r_link) &&
                 std::string(r_link.begin(), r_link.end()) == "dir1/comp_zstd.txt");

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
