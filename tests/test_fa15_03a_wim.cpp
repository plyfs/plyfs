/**
 * @file test_fa15_03a_wim.cpp
 *
 * FA15.03a 回归测试（Windows WIM 闭环深化 — LZMS + Solid ESD + 分卷 SWM + 真实 DISM 交叉校验）：
 *   1. 非 Solid LZMS 分块压缩 WIM（通过系统 cabinet.dll CreateCompressor 现场生成并校验随机读取）；
 *   2. Solid Resource ESD（双 Solid Pack、跨 Pack 文件、多镜像 #img=1/#img=2、SHA-1 去重与 EROFS 只读）；
 *   3. 3 卷分卷 SWM（主卷自动发现、从 part 2 启动自动发现、缺卷 fail-closed、GUID 冲突 fail-closed）；
 *   4. 动态加载 wim-backend.dll 验证 .esd 与 .swm 只读挂载视图；
 *   5. 真实 dism.exe 野生镜像交叉校验（若具备管理员权限自动生成 none/fast/max WIM、双镜像 solid ESD 与 3 卷 SWM，逐文件比对目录与 SHA-256）。
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include "../src/backends/common/block_image_port.h"
#include "../src/backends/wim/wim_fs.h"
#include "../src/vfsbridge/vfsbridge.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

constexpr ULONG kAlgLzmsRaw = 5u | (1u << 29);
constexpr ULONG kInfoBlockSize = 1u;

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

void wr_reshdr_base(uint8_t *p24, uint64_t comp_sz, uint8_t flags, uint64_t off, uint64_t orig_sz) noexcept {
    for (int i = 0; i < 7; ++i)
        p24[i] = static_cast<uint8_t>((comp_sz >> (8 * i)) & 0xFFu);
    p24[7] = flags;
    wr64(p24 + 8, off);
    wr64(p24 + 16, orig_sz);
}

void append_reshdr_disk(std::vector<uint8_t> *out,
                        uint64_t comp_sz,
                        uint8_t flags,
                        uint64_t off,
                        uint64_t orig_sz,
                        uint16_t part_number,
                        const std::array<uint8_t, 20> &sha1) {
    const size_t base = out->size();
    out->resize(base + 50u, 0);
    uint8_t *p = out->data() + base;
    wr_reshdr_base(p, comp_sz, flags, off, orig_sz);
    wr16(p + 24, part_number);
    wr32(p + 26, 1u);
    std::memcpy(p + 30, sha1.data(), 20);
}

std::array<uint8_t, 20> tag_sha1(uint8_t tag) noexcept {
    std::array<uint8_t, 20> h{};
    for (size_t i = 0; i < 20; ++i)
        h[i] = static_cast<uint8_t>(tag + i * 11u);
    return h;
}

void append_direntry(std::vector<uint8_t> *meta,
                     uint32_t attrs,
                     uint64_t subdir_off,
                     const std::array<uint8_t, 20> &sha1,
                     const std::u16string &name) {
    const uint16_t fn_bytes = static_cast<uint16_t>(name.size() * 2u);
    const size_t unaligned = 102u + fn_bytes + 2u;
    const size_t entry_len = (unaligned + 7u) & ~size_t(7);
    const size_t base = meta->size();
    meta->resize(base + entry_len, 0);
    uint8_t *de = meta->data() + base;
    wr64(de + 0, entry_len);
    wr32(de + 8, attrs);
    wr64(de + 16, subdir_off);
    wr64(de + 40, 133000000000000000ULL);
    wr64(de + 48, 133000000000000000ULL);
    wr64(de + 56, 133000000000000000ULL);
    std::memcpy(de + 64, sha1.data(), 20);
    wr16(de + 100, fn_bytes);
    for (size_t i = 0; i < name.size(); ++i)
        wr16(de + 102 + i * 2u, static_cast<uint16_t>(name[i]));
}

void append_dir_end(std::vector<uint8_t> *meta) {
    meta->resize(meta->size() + 8u, 0);
}

bool write_file_bytes(const std::wstring &path, const std::vector<uint8_t> &bytes) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const bool ok = bytes.empty() || fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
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

std::wstring temp_workdir(const wchar_t *sub) {
    wchar_t cwd[MAX_PATH] = {};
    GetCurrentDirectoryW(MAX_PATH, cwd);
    std::wstring dir = std::wstring(cwd) + L"\\" + sub;
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

void remove_dir_recursive_safe(const std::wstring &dir) {
    if (dir.size() < 8) return;
    DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return;
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        RemoveDirectoryW(dir.c_str());
        return;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0)
                continue;
            const std::wstring full = dir + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                remove_dir_recursive_safe(full);
            } else {
                SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(full.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

bool compress_lzms_raw(const uint8_t *src, size_t len, uint32_t block_size_hint, std::vector<uint8_t> *out) {
    using PFN_CreateCompressor = BOOL(WINAPI *)(ULONG, PVOID, PVOID *);
    using PFN_SetCompressorInformation = BOOL(WINAPI *)(PVOID, ULONG, LPCVOID, SIZE_T);
    using PFN_Compress = BOOL(WINAPI *)(PVOID, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
    using PFN_CloseCompressor = BOOL(WINAPI *)(PVOID);

    HMODULE cab = LoadLibraryW(L"cabinet.dll");
    if (!cab) return false;
    auto fnCreate = reinterpret_cast<PFN_CreateCompressor>(GetProcAddress(cab, "CreateCompressor"));
    auto fnSet = reinterpret_cast<PFN_SetCompressorInformation>(GetProcAddress(cab, "SetCompressorInformation"));
    auto fnComp = reinterpret_cast<PFN_Compress>(GetProcAddress(cab, "Compress"));
    auto fnClose = reinterpret_cast<PFN_CloseCompressor>(GetProcAddress(cab, "CloseCompressor"));
    if (!fnCreate || !fnComp || !fnClose) return false;

    PVOID h = nullptr;
    if (!fnCreate(kAlgLzmsRaw, nullptr, &h) || !h) return false;
    if (block_size_hint > 0 && fnSet) {
        ULONG bs = block_size_hint;
        fnSet(h, kInfoBlockSize, &bs, sizeof(bs));
    }
    out->resize(len + 65536u);
    SIZE_T actual = 0;
    const BOOL ok = fnComp(h, src, len, out->data(), out->size(), &actual);
    fnClose(h);
    if (!ok || actual >= len) return false;
    out->resize(actual);
    return true;
}

bool build_lzms_chunked_res(const std::vector<uint8_t> &raw, uint32_t csz, std::vector<uint8_t> *out) {
    out->clear();
    if (raw.empty()) return true;
    const size_t nchunks = (raw.size() + csz - 1u) / csz;
    const size_t ew = (raw.size() < (1ULL << 32)) ? 4u : 8u;
    const size_t tbytes = (nchunks - 1u) * ew;
    out->resize(tbytes, 0);
    std::vector<uint8_t> body;
    uint64_t end_off = 0;
    for (size_t ci = 0; ci < nchunks; ++ci) {
        const size_t off = ci * csz;
        const size_t cur_len = std::min<size_t>(csz, raw.size() - off);
        std::vector<uint8_t> comp;
        if (!compress_lzms_raw(raw.data() + off, cur_len, std::max<uint32_t>(csz, 65536u), &comp)) {
            comp.assign(raw.data() + off, raw.data() + off + cur_len);
        }
        end_off += comp.size();
        body.insert(body.end(), comp.begin(), comp.end());
        if (ci + 1u < nchunks)
            wr32(out->data() + ci * 4u, static_cast<uint32_t>(end_off));
    }
    out->insert(out->end(), body.begin(), body.end());
    return true;
}

bool build_solid_pack(uint32_t csz,
                      uint32_t comp_type,
                      const std::vector<uint8_t> &uncomp_stream,
                      std::vector<uint8_t> *pack_out) {
    if (uncomp_stream.empty()) return false;
    const size_t nchunks = (uncomp_stream.size() + csz - 1u) / csz;
    const size_t ew = (uncomp_stream.size() < (1ULL << 32)) ? 4u : 8u;
    const size_t table_bytes = nchunks * ew;
    pack_out->assign(16u + table_bytes, 0);
    wr64(pack_out->data() + 0, uncomp_stream.size());
    wr32(pack_out->data() + 8, csz);
    wr32(pack_out->data() + 12, comp_type);

    std::vector<uint8_t> payload;
    for (size_t ci = 0; ci < nchunks; ++ci) {
        const size_t off = ci * csz;
        const size_t clen = std::min<size_t>(csz, uncomp_stream.size() - off);
        std::vector<uint8_t> chunk;
        if (comp_type == 3u) {
            if (!compress_lzms_raw(uncomp_stream.data() + off, clen,
                                   std::max<uint32_t>(csz, 65536u), &chunk)) {
                chunk.assign(uncomp_stream.data() + off, uncomp_stream.data() + off + clen);
            }
        } else {
            chunk.assign(uncomp_stream.data() + off, uncomp_stream.data() + off + clen);
        }
        if (ew == 4u)
            wr32(pack_out->data() + 16u + ci * 4u, static_cast<uint32_t>(chunk.size()));
        else
            wr64(pack_out->data() + 16u + ci * 8u, static_cast<uint64_t>(chunk.size()));
        payload.insert(payload.end(), chunk.begin(), chunk.end());
    }
    pack_out->insert(pack_out->end(), payload.begin(), payload.end());
    return true;
}

void write_wim_header(std::vector<uint8_t> *img,
                      uint32_t flags,
                      uint32_t csz,
                      const std::array<uint8_t, 16> &guid,
                      uint16_t part_no,
                      uint16_t total_parts,
                      uint32_t image_count,
                      uint64_t ot_off,
                      uint64_t ot_size) {
    uint8_t *h = img->data();
    std::memcpy(h, "MSWIM\0\0\0", 8);
    wr32(h + 8, 208u);
    wr32(h + 12, 0x00000E00u);
    wr32(h + 16, flags);
    wr32(h + 20, csz);
    std::memcpy(h + 24, guid.data(), 16);
    wr16(h + 40, part_no);
    wr16(h + 42, total_parts);
    wr32(h + 44, image_count);
    wr_reshdr_base(h + 48, ot_size, 0x02u, ot_off, ot_size);
}

std::vector<uint8_t> make_simple_metadata(const std::u16string &fname,
                                          const std::array<uint8_t, 20> &sha1) {
    std::vector<uint8_t> meta(8, 0);
    const uint64_t root_items_off = 120ULL;
    append_direntry(&meta, 0x10u, root_items_off, std::array<uint8_t, 20>{}, u"");
    append_dir_end(&meta);
    while (meta.size() < root_items_off) meta.push_back(0);
    append_direntry(&meta, 0x80u, 0, sha1, fname);
    append_dir_end(&meta);
    return meta;
}

bool read_all_from_wimfs(wim_backend::WimFs &fs, const char *path, std::vector<uint8_t> *out) {
    plyfs::PosixStat st{};
    if (fs.stat(path, &st) != 0 || st.is_dir)
        return false;
    void *fh = nullptr;
    if (fs.open(path, false, &fh) != 0)
        return false;
    out->assign(static_cast<size_t>(st.size), 0);
    size_t got = 0;
    const int rc = fs.read(fh, out->data(), out->size(), 0, &got);
    fs.close(fh);
    return rc == 0 && got == out->size();
}

bool sha256_bytes(const void *data, size_t len, std::array<uint8_t, 32> *out) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        return false;
    BCRYPT_HASH_HANDLE hh = nullptr;
    bool ok = false;
    if (BCryptCreateHash(alg, &hh, nullptr, 0, nullptr, 0, 0) == 0) {
        if (BCryptHashData(hh, reinterpret_cast<PUCHAR>(const_cast<void *>(data)),
                           static_cast<ULONG>(len), 0) == 0 &&
            BCryptFinishHash(hh, out->data(), 32, 0) == 0) {
            ok = true;
        }
        BCryptDestroyHash(hh);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// ================================================================
// 1. 非 Solid LZMS 分块 WIM 测试
// ================================================================
void test_lzms_non_solid_wim(TestState &t, const std::wstring &dir) {
    const uint32_t csz = 65536u;
    std::vector<uint8_t> raw(150000u);
    for (size_t i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<uint8_t>((i / 64u) ^ (i & 0x1Fu)); // 高重复易压缩数据

    std::vector<uint8_t> res_data;
    const bool built = build_lzms_chunked_res(raw, csz, &res_data);
    t.check("LZMS non-solid resource compressed with cabinet.dll", built && res_data.size() < raw.size());

    const auto sha = tag_sha1(0x11u);
    auto meta_raw = make_simple_metadata(u"lzms_big.bin", sha);
    std::vector<uint8_t> meta_res;
    build_lzms_chunked_res(meta_raw, csz, &meta_res);

    std::vector<uint8_t> img(208, 0);
    const uint64_t data_off = img.size();
    img.insert(img.end(), res_data.begin(), res_data.end());
    const uint64_t meta_off = img.size();
    img.insert(img.end(), meta_res.begin(), meta_res.end());

    std::vector<uint8_t> ot;
    append_reshdr_disk(&ot, res_data.size(), 0x04u, data_off, raw.size(), 1u, sha);
    append_reshdr_disk(&ot, meta_res.size(), 0x06u, meta_off, meta_raw.size(), 1u, tag_sha1(0x12u));
    const uint64_t ot_off = img.size();
    img.insert(img.end(), ot.begin(), ot.end());

    std::array<uint8_t, 16> guid = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    write_wim_header(&img, 0x00080002u, csz, guid, 1u, 1u, 1u, ot_off, ot.size());

    const std::wstring wim_path = dir + L"\\lzms_non_solid.wim";
    t.check("LZMS non-solid file written", write_file_bytes(wim_path, img));

    auto port = std::make_unique<unionfs_backends::FileBlockImagePort>(wim_path, true);
    wim_backend::WimFs fs(std::move(port), 1u);
    t.check("LZMS non-solid WimFs loaded", fs.is_loaded());

    std::vector<uint8_t> got;
    t.check("LZMS non-solid read full", read_all_from_wimfs(fs, "/lzms_big.bin", &got));
    t.check("LZMS non-solid exact byte match (multi-chunk)", got == raw);

    // 跨 chunk 边界随机读
    void *fh = nullptr;
    std::vector<uint8_t> slice(4096u, 0);
    size_t nread = 0;
    const bool slice_ok = fs.open("/lzms_big.bin", false, &fh) == 0 &&
                          fs.read(fh, slice.data(), slice.size(), 65000u, &nread) == 0 &&
                          nread == slice.size() &&
                          std::memcmp(slice.data(), raw.data() + 65000u, slice.size()) == 0;
    if (fh) fs.close(fh);
    t.check("LZMS non-solid cross-chunk pread exact", slice_ok);
}

// ================================================================
// 2. Solid Resource ESD 测试（双 Pack + 多镜像 + EROFS + 插件挂载）
// ================================================================
void test_solid_esd(TestState &t, const std::wstring &dir) {
    std::vector<uint8_t> f1(45000u, 'A');
    std::vector<uint8_t> f2(70000u, 'B');
    std::vector<uint8_t> f3(50000u, 'C');
    for (size_t i = 0; i < f2.size(); ++i) f2[i] = static_cast<uint8_t>('B' + (i % 13));

    std::vector<uint8_t> pack1_raw;
    pack1_raw.insert(pack1_raw.end(), f1.begin(), f1.end());
    pack1_raw.insert(pack1_raw.end(), f2.begin(), f2.end());

    std::vector<uint8_t> pack1_disk, pack2_disk;
    t.check("ESD solid pack 1 built (LZMS)", build_solid_pack(65536u, 3u, pack1_raw, &pack1_disk));
    t.check("ESD solid pack 2 built (LZMS)", build_solid_pack(65536u, 3u, f3, &pack2_disk));

    const auto sha1 = tag_sha1(0x21u);
    const auto sha2 = tag_sha1(0x22u);
    const auto sha3 = tag_sha1(0x23u);
    auto meta1 = make_simple_metadata(u"alpha.txt", sha1);
    auto meta2 = make_simple_metadata(u"beta.bin", sha2);
    // 给 img2 再加上一个引用 pack2 的目录项
    meta2.resize(meta2.size() - 8u);
    append_direntry(&meta2, 0x80u, 0, sha3, u"gamma.dat");
    append_dir_end(&meta2);

    std::vector<uint8_t> img(208, 0);
    const uint64_t p1_off = img.size();
    img.insert(img.end(), pack1_disk.begin(), pack1_disk.end());
    const uint64_t p2_off = img.size();
    img.insert(img.end(), pack2_disk.begin(), pack2_disk.end());
    const uint64_t m1_off = img.size();
    img.insert(img.end(), meta1.begin(), meta1.end());
    const uint64_t m2_off = img.size();
    img.insert(img.end(), meta2.begin(), meta2.end());

    std::vector<uint8_t> ot;
    std::array<uint8_t, 20> zero_sha{};
    // Solid pack containers (sha1=0, flags=0x10, orig=0x100000000)
    append_reshdr_disk(&ot, pack1_disk.size(), 0x10u, p1_off, 0x100000000ULL, 1u, zero_sha);
    append_reshdr_disk(&ot, pack2_disk.size(), 0x10u, p2_off, 0x100000000ULL, 1u, zero_sha);
    // Solid members (flags=0x10, offset=logical, comp=orig_size, orig=0)
    append_reshdr_disk(&ot, f1.size(), 0x10u, 0ULL, 0ULL, 1u, sha1);
    append_reshdr_disk(&ot, f2.size(), 0x10u, f1.size(), 0ULL, 1u, sha2);
    append_reshdr_disk(&ot, f3.size(), 0x10u, pack1_raw.size(), 0ULL, 1u, sha3);
    // Metadata
    append_reshdr_disk(&ot, meta1.size(), 0x02u, m1_off, meta1.size(), 1u, tag_sha1(0x31u));
    append_reshdr_disk(&ot, meta2.size(), 0x02u, m2_off, meta2.size(), 1u, tag_sha1(0x32u));
    const uint64_t ot_off = img.size();
    img.insert(img.end(), ot.begin(), ot.end());

    std::array<uint8_t, 16> guid = {9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6};
    write_wim_header(&img, 0x00080002u, 131072u, guid, 1u, 1u, 2u, ot_off, ot.size());

    const std::wstring esd_path = dir + L"\\test_solid.esd";
    t.check("ESD solid file written", write_file_bytes(esd_path, img));

    wim_backend::WimFs fs1(std::make_unique<unionfs_backends::FileBlockImagePort>(esd_path, true), 1u);
    wim_backend::WimFs fs2(std::make_unique<unionfs_backends::FileBlockImagePort>(esd_path, true), 2u);
    t.check("ESD #img=1 loaded (2 solid packs)", fs1.is_loaded() && fs1.solid_pack_count() == 2u);
    t.check("ESD #img=2 loaded", fs2.is_loaded() && fs2.image_count() == 2u);

    std::vector<uint8_t> got1, got2, got3;
    t.check("ESD #img=1 alpha.txt exact", read_all_from_wimfs(fs1, "/alpha.txt", &got1) && got1 == f1);
    t.check("ESD #img=2 beta.bin (cross-chunk solid) exact", read_all_from_wimfs(fs2, "/beta.bin", &got2) && got2 == f2);
    t.check("ESD #img=2 gamma.dat (pack 2) exact", read_all_from_wimfs(fs2, "/gamma.dat", &got3) && got3 == f3);

    void *wfh = nullptr;
    t.check("ESD enforces readonly EROFS", fs2.open("/beta.bin", true, &wfh) == EROFS && fs2.mkdir("/x", 0755) == EROFS);

    // 插件挂载验证
    const std::wstring dll_path = executable_dir() + L"\\plugins\\wim-backend.dll";
    HMODULE mod = LoadLibraryW(dll_path.c_str());
    bool plugin_ok = false;
    if (mod) {
        using InitFn = void (*)();
        auto fn = reinterpret_cast<InitFn>(GetProcAddress(mod, "vfsbridge_plugin_init"));
        if (fn) fn();
        BackendDescriptor bd{};
        if (vfsbridge_find_backend_desc("wim", &bd) && bd.probe_path && bd.probe_path(esd_path)) {
            auto be = vfsbridge_create_backend_by_name("wim", esd_path + L"#img=2");
            if (be) {
                FileHandle bfh = nullptr;
                std::vector<uint8_t> tmp(f3.size(), 0);
                size_t got = 0;
                if (be->open(L"gamma.dat", &bfh, false) == 0 && bfh) {
                    if (be->read(bfh, tmp.data(), tmp.size(), 0, &got) == 0)
                        plugin_ok = (got == f3.size() && tmp == f3);
                    be->close(bfh);
                }
            }
        }
    }
    t.check("wim-backend.dll mounts solid .esd#img=2", plugin_ok);
}

// ================================================================
// 3. 分卷 SWM 测试（自动发现、任意卷启动、缺卷与 GUID 校验）
// ================================================================
void test_split_swm(TestState &t, const std::wstring &dir) {
    const std::wstring swm_dir = dir + L"\\swm_case";
    CreateDirectoryW(swm_dir.c_str(), nullptr);

    std::vector<uint8_t> d1 = {'P','A','R','T','2','_','D','A','T','A','_','1','2','3','4'};
    std::vector<uint8_t> d2(2048u, 'Z');
    const auto sha1 = tag_sha1(0x41u);
    const auto sha2 = tag_sha1(0x42u);

    std::vector<uint8_t> meta = make_simple_metadata(u"on_part2.txt", sha1);
    meta.resize(meta.size() - 8u);
    append_direntry(&meta, 0x80u, 0, sha2, u"on_part3.bin");
    append_dir_end(&meta);

    std::array<uint8_t, 16> guid = {0xAA,0xBB,0xCC,0xDD,1,2,3,4,5,6,7,8,9,0,1,2};

    // Part 1: metadata + offset table (references part 1/2/3)
    std::vector<uint8_t> p1(208, 0);
    const uint64_t m_off = p1.size();
    p1.insert(p1.end(), meta.begin(), meta.end());
    std::vector<uint8_t> ot1;
    append_reshdr_disk(&ot1, meta.size(), 0x02u, m_off, meta.size(), 1u, tag_sha1(0x40u));
    append_reshdr_disk(&ot1, d1.size(), 0x00u, 208ULL, d1.size(), 2u, sha1);
    append_reshdr_disk(&ot1, d2.size(), 0x00u, 208ULL, d2.size(), 3u, sha2);
    const uint64_t ot1_off = p1.size();
    p1.insert(p1.end(), ot1.begin(), ot1.end());
    write_wim_header(&p1, 0x00000088u, 0u, guid, 1u, 3u, 1u, ot1_off, ot1.size());

    // Part 2: d1
    std::vector<uint8_t> p2(208, 0);
    p2.insert(p2.end(), d1.begin(), d1.end());
    write_wim_header(&p2, 0x00000088u, 0u, guid, 2u, 3u, 1u, p2.size(), 0u);

    // Part 3: d2
    std::vector<uint8_t> p3(208, 0);
    p3.insert(p3.end(), d2.begin(), d2.end());
    write_wim_header(&p3, 0x00000088u, 0u, guid, 3u, 3u, 1u, p3.size(), 0u);

    const std::wstring f1 = swm_dir + L"\\disk.swm";
    const std::wstring f2 = swm_dir + L"\\disk2.swm";
    const std::wstring f3 = swm_dir + L"\\disk3.swm";
    t.check("SWM 3 parts written",
            write_file_bytes(f1, p1) && write_file_bytes(f2, p2) && write_file_bytes(f3, p3));

    wim_backend::WimFs fs_from_1(std::make_unique<unionfs_backends::FileBlockImagePort>(f1, true), 1u);
    t.check("SWM loaded from part 1 (auto-assembled 3 parts)",
            fs_from_1.is_loaded() && fs_from_1.total_parts() == 3u);
    std::vector<uint8_t> got1, got2;
    t.check("SWM read file on part 2 exact", read_all_from_wimfs(fs_from_1, "/on_part2.txt", &got1) && got1 == d1);
    t.check("SWM read file on part 3 exact", read_all_from_wimfs(fs_from_1, "/on_part3.bin", &got2) && got2 == d2);

    // 从第 2 卷也能反向发现全部 3 卷
    wim_backend::WimFs fs_from_2(std::make_unique<unionfs_backends::FileBlockImagePort>(f2, true), 1u);
    t.check("SWM loaded when opened from part 2", fs_from_2.is_loaded() && fs_from_2.total_parts() == 3u);

    // GUID 篡改 -> fail-closed
    p3[24] ^= 0xFFu;
    write_file_bytes(f3, p3);
    wim_backend::WimFs fs_bad_guid(std::make_unique<unionfs_backends::FileBlockImagePort>(f1, true), 1u);
    t.check("SWM rejects mismatched sibling GUID fail-closed", !fs_bad_guid.is_loaded());

    // 缺失分卷 -> fail-closed
    DeleteFileW(f3.c_str());
    wim_backend::WimFs fs_missing(std::make_unique<unionfs_backends::FileBlockImagePort>(f1, true), 1u);
    t.check("SWM rejects missing part fail-closed", !fs_missing.is_loaded());
}

// ================================================================
// 4. 真实 dism.exe 野生镜像交叉校验（提权时执行，无特权 CI runner SKIP）
// ================================================================
bool is_process_elevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return false;
    TOKEN_ELEVATION elev{};
    DWORD sz = 0;
    const BOOL ok = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &sz);
    CloseHandle(tok);
    return ok != FALSE && elev.TokenIsElevated != 0;
}

bool run_dism(const std::wstring &args) {
    std::wstring cmd = L"dism.exe " + args;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return false;
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code == 0;
}

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), need, nullptr, nullptr);
    return out;
}

void collect_host_tree(const std::wstring &root,
                       const std::string &rel,
                       std::map<std::string, std::array<uint8_t, 32>> *files_sha) {
    const std::wstring search = root + (rel.empty() ? L"\\*" : L"\\*");
    // 使用宽字符路径递归
    std::wstring cur_w = root;
    if (!rel.empty()) {
        int need = MultiByteToWideChar(CP_UTF8, 0, rel.data(), static_cast<int>(rel.size()), nullptr, 0);
        std::wstring r(static_cast<size_t>(need), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, rel.data(), static_cast<int>(rel.size()), r.data(), need);
        for (auto &ch : r) if (ch == L'/') ch = L'\\';
        cur_w += L"\\" + r;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((cur_w + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0)
            continue;
        std::string seg = wide_to_utf8(fd.cFileName);
        std::string child_rel = rel.empty() ? seg : (rel + "/" + seg);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            collect_host_tree(root, child_rel, files_sha);
        } else {
            const std::wstring full = cur_w + L"\\" + fd.cFileName;
            FILE *fp = _wfopen(full.c_str(), L"rb");
            std::vector<uint8_t> buf;
            if (fp) {
                fseek(fp, 0, SEEK_END);
                long fsz = ftell(fp);
                fseek(fp, 0, SEEK_SET);
                if (fsz > 0) {
                    buf.resize(static_cast<size_t>(fsz));
                    fread(buf.data(), 1, buf.size(), fp);
                }
                fclose(fp);
            }
            std::array<uint8_t, 32> h256{};
            sha256_bytes(buf.data(), buf.size(), &h256);
            (*files_sha)[child_rel] = h256;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool verify_wimfs_matches_host(wim_backend::WimFs &fs,
                               const std::map<std::string, std::array<uint8_t, 32>> &expected) {
    std::map<std::string, std::array<uint8_t, 32>> actual;
    std::vector<std::string> stack = {""};
    while (!stack.empty()) {
        std::string cur = std::move(stack.back());
        stack.pop_back();
        std::vector<plyfs::PosixDirEntry> entries;
        if (fs.readdir(cur.empty() ? "/" : cur.c_str(), &entries) != 0)
            return false;
        for (const auto &de : entries) {
            std::string child = cur.empty() ? de.name : (cur + "/" + de.name);
            if (de.is_dir) {
                stack.push_back(std::move(child));
            } else {
                std::vector<uint8_t> data;
                if (!read_all_from_wimfs(fs, ("/" + child).c_str(), &data))
                    return false;
                std::array<uint8_t, 32> h256{};
                if (!sha256_bytes(data.data(), data.size(), &h256))
                    return false;
                actual[child] = h256;
            }
        }
    }
    return actual == expected;
}

void test_real_dism_matrix(TestState &t, const std::wstring &dir) {
    if (!is_process_elevated()) {
        std::printf("[SKIP] real DISM cross-validation requires elevated shell (unprivileged CI runner)\n");
        return;
    }

    const std::wstring droot = dir + L"\\dism_real";
    const std::wstring src1 = droot + L"\\src1";
    const std::wstring src2 = droot + L"\\src2";
    CreateDirectoryW(droot.c_str(), nullptr);
    CreateDirectoryW(src1.c_str(), nullptr);
    CreateDirectoryW((src1 + L"\\nested").c_str(), nullptr);
    CreateDirectoryW(src2.c_str(), nullptr);

    // 构造多文件（含中文文件名、大压缩文本、混合随机二进制触发跨块和 >1MB 分卷）
    std::vector<uint8_t> txt(48000u, 'H');
    for (size_t i = 0; i < txt.size(); ++i) txt[i] = static_cast<uint8_t>('A' + (i % 26));
    write_file_bytes(src1 + L"\\readme.txt", txt);
    write_file_bytes(src1 + L"\\nested\\中文文档.txt", txt);

    std::vector<uint8_t> big(1600u * 1024u);
    uint64_t seed = 0x135724689ABCDEF0ULL;
    for (size_t i = 0; i < big.size(); ++i) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        big[i] = static_cast<uint8_t>(seed >> 56);
    }
    write_file_bytes(src1 + L"\\mixed_large.bin", big);

    std::vector<uint8_t> img2_file(90000u);
    for (size_t i = 0; i < img2_file.size(); ++i) img2_file[i] = static_cast<uint8_t>('a' + (i % 19));
    write_file_bytes(src2 + L"\\second_img.txt", img2_file);

    std::map<std::string, std::array<uint8_t, 32>> exp1, exp2;
    collect_host_tree(src1, "", &exp1);
    collect_host_tree(src2, "", &exp2);

    const std::wstring wim_none = droot + L"\\real_none.wim";
    const std::wstring wim_fast = droot + L"\\real_fast.wim";
    const std::wstring wim_max  = droot + L"\\real_max.wim";
    const std::wstring wim_src2 = droot + L"\\real_src2.wim";
    const std::wstring esd_dual = droot + L"\\real_solid.esd";
    const std::wstring swm_main = droot + L"\\real_split.swm";

    t.check("DISM capture /Compress:none", run_dism(L"/Capture-Image /ImageFile:\"" + wim_none + L"\" /CaptureDir:\"" + src1 + L"\" /Name:Img1 /Compress:none /Quiet"));
    t.check("DISM capture /Compress:fast", run_dism(L"/Capture-Image /ImageFile:\"" + wim_fast + L"\" /CaptureDir:\"" + src1 + L"\" /Name:Img1 /Compress:fast /Quiet"));
    t.check("DISM capture /Compress:max",  run_dism(L"/Capture-Image /ImageFile:\"" + wim_max + L"\" /CaptureDir:\"" + src1 + L"\" /Name:Img1 /Compress:max /Quiet"));
    t.check("DISM capture img2",           run_dism(L"/Capture-Image /ImageFile:\"" + wim_src2 + L"\" /CaptureDir:\"" + src2 + L"\" /Name:Img2 /Compress:none /Quiet"));
    t.check("DISM export solid.esd #1",    run_dism(L"/Export-Image /SourceImageFile:\"" + wim_none + L"\" /SourceIndex:1 /DestinationImageFile:\"" + esd_dual + L"\" /Compress:recovery /Quiet"));
    t.check("DISM export solid.esd #2",    run_dism(L"/Export-Image /SourceImageFile:\"" + wim_src2 + L"\" /SourceIndex:1 /DestinationImageFile:\"" + esd_dual + L"\" /Compress:recovery /Quiet"));
    t.check("DISM split 1MB .swm",         run_dism(L"/Split-Image /ImageFile:\"" + wim_max + L"\" /SWMFile:\"" + swm_main + L"\" /FileSize:1 /Quiet"));

    wim_backend::WimFs f_none(std::make_unique<unionfs_backends::FileBlockImagePort>(wim_none, true), 1u);
    wim_backend::WimFs f_fast(std::make_unique<unionfs_backends::FileBlockImagePort>(wim_fast, true), 1u);
    wim_backend::WimFs f_max(std::make_unique<unionfs_backends::FileBlockImagePort>(wim_max, true), 1u);
    wim_backend::WimFs f_esd1(std::make_unique<unionfs_backends::FileBlockImagePort>(esd_dual, true), 1u);
    wim_backend::WimFs f_esd2(std::make_unique<unionfs_backends::FileBlockImagePort>(esd_dual, true), 2u);
    wim_backend::WimFs f_swm(std::make_unique<unionfs_backends::FileBlockImagePort>(swm_main, true), 1u);

    t.check("DISM real none.wim SHA-256 tree match", f_none.is_loaded() && verify_wimfs_matches_host(f_none, exp1));
    t.check("DISM real fast.wim (XPRESS) SHA-256 tree match", f_fast.is_loaded() && verify_wimfs_matches_host(f_fast, exp1));
    t.check("DISM real max.wim (LZX) SHA-256 tree match", f_max.is_loaded() && verify_wimfs_matches_host(f_max, exp1));
    t.check("DISM real solid.esd #1 (LZMS Solid) SHA-256 tree match", f_esd1.is_loaded() && verify_wimfs_matches_host(f_esd1, exp1));
    t.check("DISM real solid.esd #2 (LZMS Solid) SHA-256 tree match", f_esd2.is_loaded() && verify_wimfs_matches_host(f_esd2, exp2));
    t.check("DISM real split.swm (multi-part) SHA-256 tree match", f_swm.is_loaded() && f_swm.total_parts() >= 2u && verify_wimfs_matches_host(f_swm, exp1));
}

} // namespace

int main() {
    TestState t;
    const std::wstring dir = temp_workdir(L"fa1503a_wim_work");
    remove_dir_recursive_safe(dir);
    CreateDirectoryW(dir.c_str(), nullptr);

    test_lzms_non_solid_wim(t, dir);
    test_solid_esd(t, dir);
    test_split_swm(t, dir);
    test_real_dism_matrix(t, dir);

    remove_dir_recursive_safe(dir);
    std::printf("\nFA15.03a WIM checks: %d total, %d failed\n", t.checks, t.failures);
    return t.failures == 0 ? 0 : 1;
}
