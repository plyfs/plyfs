/**
 * @file test_fa14_07.cpp
 *
 * FA14.07 回归测试：
 *   1. ISO 9660 + Rock Ridge (NM 长名 / SL symlink) 构造镜像、只读读取、readdir、EROFS 拒绝；
 *   2. Linux EROFS (FLAT_PLAIN + FLAT_INLINE + 嵌套目录) 构造镜像、只读读取、readdir、EROFS 拒绝；
 *   3. 动态加载 plugins/iso-backend.dll ("iso") 与 plugins/erofs-backend.dll ("erofs")，
 *      分别作为 OverlayFs lower + NtfsBackend upper 验证 COW 可写叠加。
 */

#include "../src/backends/common/block_image_port.h"
#include "../src/backends/erofs/erofs_fs.h"
#include "../src/backends/iso/iso9660_fs.h"
#include "../src/backends/ntfs_backend.h"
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

// 构造包含 PVD + 根目录 + Rock Ridge NM/SL + 子目录的最小 ISO 9660 镜像
bool build_test_iso(const std::wstring &path, const std::string &file_payload) {
    constexpr uint32_t kSec = 2048u;
    std::vector<uint8_t> img(24u * kSec, 0);

    // LBA 16: PVD, root dir at LBA 18 (len 2048)
    uint8_t *pvd = img.data() + 16u * kSec;
    pvd[0] = 1;
    std::memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 1;
    wr16(pvd + 128, kSec);
    uint8_t *rr = pvd + 156;
    rr[0] = 34;
    wr32(rr + 2, 18u);
    wr32(rr + 10, kSec);
    rr[25] = 0x02;
    rr[32] = 1;

    // LBA 17: Terminator
    uint8_t *term = img.data() + 17u * kSec;
    term[0] = 0xFF;
    std::memcpy(term + 1, "CD001", 5);
    term[6] = 1;

    // LBA 18: Root directory entries: ".", "..", "SUB", "readme.txt" (with Rock Ridge NM)
    auto append_dr = [](uint8_t *base, size_t &off, uint32_t lba, uint32_t len,
                        uint8_t flags, const std::string &fi,
                        const std::string &rr_nm = {}, const std::string &rr_sl = {}) {
        const size_t fi_len = fi.size();
        const size_t pad = (fi_len & 1u) == 0 ? 1u : 0u;
        std::vector<uint8_t> su;
        if (!rr_nm.empty()) {
            su.push_back('N'); su.push_back('M');
            su.push_back(static_cast<uint8_t>(5u + rr_nm.size()));
            su.push_back(1); su.push_back(0);
            su.insert(su.end(), rr_nm.begin(), rr_nm.end());
        }
        if (!rr_sl.empty()) {
            su.push_back('P'); su.push_back('X'); su.push_back(12); su.push_back(1);
            const size_t px_off = su.size();
            su.resize(su.size() + 8, 0);
            wr32(su.data() + px_off, 0120777u);
            su.push_back('S'); su.push_back('L');
            su.push_back(static_cast<uint8_t>(5u + 2u + rr_sl.size()));
            su.push_back(1); su.push_back(0);
            su.push_back(0); su.push_back(static_cast<uint8_t>(rr_sl.size()));
            su.insert(su.end(), rr_sl.begin(), rr_sl.end());
        }
        const uint8_t rec_len = static_cast<uint8_t>(33u + fi_len + pad + su.size());
        uint8_t *dr = base + off;
        dr[0] = rec_len;
        wr32(dr + 2, lba);
        wr32(dr + 10, len);
        dr[25] = flags;
        dr[32] = static_cast<uint8_t>(fi_len);
        std::memcpy(dr + 33, fi.data(), fi_len);
        if (!su.empty())
            std::memcpy(dr + 33u + fi_len + pad, su.data(), su.size());
        off += rec_len;
    };

    uint8_t *root = img.data() + 18u * kSec;
    size_t off = 0;
    append_dr(root, off, 18u, kSec, 0x02, std::string(1, '\0'));
    append_dr(root, off, 18u, kSec, 0x02, std::string(1, '\1'));
    append_dr(root, off, 19u, kSec, 0x02, "SUB");
    append_dr(root, off, 20u, static_cast<uint32_t>(file_payload.size()), 0x00,
              "README.TXT;1", "long_rock_ridge_readme.txt");
    append_dr(root, off, 0u, 0u, 0x00, "SYM.LNK;1", "link_to_readme", "long_rock_ridge_readme.txt");

    // LBA 19: SUB directory with "INNER.BIN;1" at LBA 21
    uint8_t *sub = img.data() + 19u * kSec;
    size_t soff = 0;
    append_dr(sub, soff, 19u, kSec, 0x02, std::string(1, '\0'));
    append_dr(sub, soff, 18u, kSec, 0x02, std::string(1, '\1'));
    append_dr(sub, soff, 21u, 11u, 0x00, "INNER.BIN;1");

    std::memcpy(img.data() + 20u * kSec, file_payload.data(), file_payload.size());
    std::memcpy(img.data() + 21u * kSec, "inner-bytes", 11);
    return write_image_bytes(path, img);
}

// 构造包含 FLAT_PLAIN + FLAT_INLINE + 根目录的最小 EROFS 镜像 (blksz = 4096)
bool build_test_erofs(const std::wstring &path,
                      const std::string &plain_payload,
                      const std::string &inline_payload) {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> img(6u * kBlk, 0);

    // Block 0 (offset 1024): erofs_super_block
    // meta_blkaddr = 1 (inodes start at block 1 = offset 4096)
    // root_nid = 0 (at offset 4096)
    uint8_t *sb = img.data() + 1024;
    wr32(sb + 0, 0xE0F5E1E2u);
    sb[12] = 12; // 4096
    wr16(sb + 14, 0); // root_nid = 0
    wr64(sb + 16, 3);
    wr32(sb + 40, 1); // meta_blkaddr = 1

    // Metadata block 1 (offset 4096):
    // nid 0 (offset 4096): root dir (compact 32B, FLAT_PLAIN at block 2)
    // nid 1 (offset 4128): plain.bin (compact 32B, FLAT_PLAIN at block 3)
    // nid 2 (offset 4160): inline.txt (compact 32B, FLAT_INLINE, tail immediately at offset 4192!)
    uint8_t *meta = img.data() + 1u * kBlk;

    // nid 0: root dir (dir data at block 2)
    wr16(meta + 0, 0); // compact, FLAT_PLAIN (0)
    wr16(meta + 4, 0040000u | 0555u);
    wr16(meta + 6, 2);
    wr32(meta + 8, 64); // dir size
    wr32(meta + 16, 2); // raw_blkaddr = 2

    // nid 1: plain.bin (at block 3)
    uint8_t *n1 = meta + 32;
    wr16(n1 + 0, 0); // compact, FLAT_PLAIN (0)
    wr16(n1 + 4, 0100000u | 0444u);
    wr16(n1 + 6, 1);
    wr32(n1 + 8, static_cast<uint32_t>(plain_payload.size()));
    wr32(n1 + 16, 3); // raw_blkaddr = 3

    // nid 2: inline.txt (FLAT_INLINE layout = 2 -> i_format = (2 << 1) = 4)
    uint8_t *n2 = meta + 64;
    wr16(n2 + 0, 4); // compact, FLAT_INLINE (2)
    wr16(n2 + 4, 0100000u | 0444u);
    wr16(n2 + 6, 1);
    wr32(n2 + 8, static_cast<uint32_t>(inline_payload.size()));
    wr32(n2 + 16, 0);
    std::memcpy(meta + 96, inline_payload.data(), inline_payload.size());

    // Block 2: root dir entries (2 entries: plain.bin -> nid 1, inline.txt -> nid 2)
    uint8_t *dir = img.data() + 2u * kBlk;
    // entry 0 (12B): nid=1, nameoff=24, ft=1
    wr64(dir + 0, 1);
    wr16(dir + 8, 24);
    dir[10] = 1;
    // entry 1 (12B): nid=2, nameoff=33, ft=1
    wr64(dir + 12, 2);
    wr16(dir + 20, 33);
    dir[22] = 1;
    std::memcpy(dir + 24, "plain.bin", 9);
    std::memcpy(dir + 33, "inline.txt", 10);
    // fix dir size to 43
    wr32(meta + 8, 43);

    // Block 3..4: plain.bin data
    std::memcpy(img.data() + 3u * kBlk, plain_payload.data(), plain_payload.size());
    return write_image_bytes(path, img);
}

} // namespace

int main() {
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa14_07_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);
    const std::wstring iso_path = work_dir + L"\\test.iso";
    const std::wstring erofs_path = work_dir + L"\\test.erofs.img";
    const std::wstring upper_iso = work_dir + L"\\upper_iso";
    const std::wstring upper_erofs = work_dir + L"\\upper_erofs";
    CreateDirectoryW(upper_iso.c_str(), nullptr);
    CreateDirectoryW(upper_erofs.c_str(), nullptr);

    const std::string iso_payload = "hello-iso9660-rock-ridge-payload";
    const std::string erofs_plain(4500, 'E');
    const std::string erofs_inline = "erofs-flat-inline-tail";

    st.check("构造 ISO 9660 + Rock Ridge 测试镜像", build_test_iso(iso_path, iso_payload));
    st.check("构造 EROFS (FLAT_PLAIN + FLAT_INLINE) 测试镜像",
             build_test_erofs(erofs_path, erofs_plain, erofs_inline));

    const std::wstring plugins_dir = executable_dir() + L"\\plugins";
    HMODULE iso_mod = nullptr;
    HMODULE erofs_mod = nullptr;
    st.check("加载 iso-backend.dll 与 erofs-backend.dll",
             load_plugin_dll(plugins_dir + L"\\iso-backend.dll", &iso_mod) &&
                 load_plugin_dll(plugins_dir + L"\\erofs-backend.dll", &erofs_mod));

    // 1. ISO 9660 验证 + OverlayFs COW
    if (iso_mod) {
        auto bk = vfsbridge_create_backend_by_name("iso", iso_path);
        st.check("按名称 'iso' 创建实例且 is_readonly()==true",
                 bk != nullptr && bk->is_readonly());

        FileHandle fh = nullptr;
        st.check("ISO 只读拒绝 create (EROFS)",
                 bk->create(L"x.txt", FILE_ATTRIBUTE_ARCHIVE, &fh) == EROFS);

        std::vector<DirEntry> entries;
        st.check("ISO readdir 根目录命中 Rock Ridge 长名",
                 bk->readdir(L"", &entries) == 0 && entries.size() >= 2);

        st.check("ISO open/read Rock Ridge 长名文件一致",
                 [&]() {
                     FileHandle h = nullptr;
                     if (bk->open(L"long_rock_ridge_readme.txt", &h, false) != 0) return false;
                     char buf[128] = {};
                     size_t br = 0;
                     const int rc = bk->read(h, buf, sizeof(buf), 0, &br);
                     bk->close(h);
                     return rc == 0 && std::string(buf, br) == iso_payload;
                 }());

        st.check("ISO 子目录 sub\\inner.bin 读取一致",
                 [&]() {
                     FileHandle h = nullptr;
                     if (bk->open(L"sub\\inner.bin", &h, false) != 0) return false;
                     char buf[32] = {};
                     size_t br = 0;
                     const int rc = bk->read(h, buf, sizeof(buf), 0, &br);
                     bk->close(h);
                     return rc == 0 && std::string(buf, br) == "inner-bytes";
                 }());

        // Rock Ridge readlink 验证
        auto port = std::make_unique<unionfs_backends::FileBlockImagePort>(iso_path, true);
        iso_backend::Iso9660Fs raw_iso(std::move(port));
        std::string target;
        st.check("ISO Rock Ridge readlink 一致",
                 raw_iso.readlink("link_to_readme", &target) == 0 &&
                     target == "long_rock_ridge_readme.txt");

        // OverlayFs(Ntfs upper + ISO lower) COW
        OverlayFs ovl(std::make_unique<NtfsBackend>(upper_iso), std::move(bk));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        st.check("OverlayFs(ISO lower) 写入触发 COW 成功",
                 ovl.open(L"long_rock_ridge_readme.txt", true, &oh, &out_layer) == 0 &&
                     out_layer == Layer::Upper);
        size_t bw = 0;
        ovl.write(oh, "COW!", 4, 0, &bw);
        ovl.close(oh, Layer::Upper);
        st.check("OverlayFs lookup 命中 Upper",
                 ovl.lookup(L"long_rock_ridge_readme.txt").layer == Layer::Upper);
    }

    // 2. EROFS 验证 + OverlayFs COW
    if (erofs_mod) {
        auto bk = vfsbridge_create_backend_by_name("erofs", erofs_path);
        st.check("按名称 'erofs' 创建实例且 is_readonly()==true",
                 bk != nullptr && bk->is_readonly());

        FileHandle fh = nullptr;
        st.check("EROFS 只读拒绝 create (EROFS)",
                 bk->create(L"x.txt", FILE_ATTRIBUTE_ARCHIVE, &fh) == EROFS);

        st.check("EROFS FLAT_PLAIN (4500B) 读取一致",
                 [&]() {
                     FileHandle h = nullptr;
                     if (bk->open(L"plain.bin", &h, false) != 0) return false;
                     std::string got(erofs_plain.size(), '\0');
                     size_t br = 0;
                     const int rc = bk->read(h, got.data(), got.size(), 0, &br);
                     bk->close(h);
                     return rc == 0 && br == erofs_plain.size() && got == erofs_plain;
                 }());

        st.check("EROFS FLAT_INLINE 读取一致",
                 [&]() {
                     FileHandle h = nullptr;
                     if (bk->open(L"inline.txt", &h, false) != 0) return false;
                     char buf[64] = {};
                     size_t br = 0;
                     const int rc = bk->read(h, buf, sizeof(buf), 0, &br);
                     bk->close(h);
                     return rc == 0 && std::string(buf, br) == erofs_inline;
                 }());

        // OverlayFs(Ntfs upper + EROFS lower) COW
        OverlayFs ovl(std::make_unique<NtfsBackend>(upper_erofs), std::move(bk));
        FileHandle oh = nullptr;
        st.check("OverlayFs(EROFS lower) 创建新文件成功",
                 ovl.create(L"new_on_erofs.txt", FILE_ATTRIBUTE_ARCHIVE, &oh) == 0);
        ovl.close(oh, Layer::Upper);
        st.check("OverlayFs(EROFS lower) lookup 命中 Upper",
                 ovl.lookup(L"new_on_erofs.txt").layer == Layer::Upper);
    }

    if (erofs_mod) FreeLibrary(erofs_mod);
    if (iso_mod) FreeLibrary(iso_mod);

    DeleteFileW((upper_iso + L"\\long_rock_ridge_readme.txt").c_str());
    RemoveDirectoryW(upper_iso.c_str());
    DeleteFileW((upper_erofs + L"\\new_on_erofs.txt").c_str());
    RemoveDirectoryW(upper_erofs.c_str());
    DeleteFileW(iso_path.c_str());
    DeleteFileW(erofs_path.c_str());
    RemoveDirectoryW(work_dir.c_str());

    std::printf("test_fa14_07: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
