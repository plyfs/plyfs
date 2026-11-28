/**
 * @file test_fa15_05_inspect.cpp
 *
 * FA15.05 统一容器结构检视子命令（fastfsctl inspect / dwarfs-union inspect）端到端回归测试：
 *   1. 嵌套 Sparse -> super.img A/B 双槽位与内部 Ext4/EROFS/Ext2 枚举 + `--slot` 过滤
 *   2. 多分区 VHDX + GPT（含 UTF-16LE 分区名称）及 RAW MBR 多分区类型检视
 *   3. 多映像 WIM UTF-16LE XML 元数据解析与 `#img=N` / Boot 映像推荐命令生成
 *   4. 远程 HTTP Range URL（WinSock 本地服务端）：安全策略拦截零请求 + `--allow-remote` 按需读头
 *   5. 边界与混合镜像（UDF+ISO 混合盘 UDF 严格优先、越界 slot / 非法参数 / 缺失文件 / 目录与 Git 目录）
 */

#include "runtime/mount_plan/container_inspect.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

struct TestStats {
    int checks = 0;
    int failures = 0;

    void check(const char *label, bool cond) {
        ++checks;
        if (!cond) {
            ++failures;
            std::fprintf(stderr, "  [FAIL] %s\n", label);
        }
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

uint32_t vhdx_crc32c(const void *data, size_t len, size_t zero_off, size_t zero_len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    const auto *p = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < len; ++i) {
        uint32_t b = (i >= zero_off && i < zero_off + zero_len) ? 0u : p[i];
        crc ^= b;
        for (int k = 0; k < 8; ++k) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);
        }
    }
    return ~crc;
}

std::wstring executable_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".";
    std::wstring s(buf, n);
    const size_t pos = s.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"." : s.substr(0, pos);
}

bool write_file_bytes(const std::wstring &path, const std::vector<uint8_t> &bytes) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const bool ok = bytes.empty() || std::fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
    std::fclose(fp);
    return ok;
}

void remove_tree_best_effort(const std::wstring &dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) {
                continue;
            }
            const std::wstring sub = dir + L"\\" + fd.cFileName;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                remove_tree_best_effort(sub);
            } else {
                DeleteFileW(sub.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

struct CliRunOutput {
    DWORD exit_code = 999;
    std::string stdout_text;
    std::string stderr_text;
};

bool run_cli_process(const std::wstring &exe_path,
                     const std::wstring &args,
                     CliRunOutput *out) {
    out->exit_code = 999;
    out->stdout_text.clear();
    out->stderr_text.clear();

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_r = nullptr, out_w = nullptr;
    HANDLE err_r = nullptr, err_w = nullptr;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) ||
        !CreatePipe(&err_r, &err_w, &sa, 0)) {
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r);
        if (err_w) CloseHandle(err_w);
        return false;
    }
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    std::wstring cmdline = L"\"" + exe_path + L"\" " + args;
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(
        exe_path.c_str(), cmdline.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);

    CloseHandle(out_w);
    CloseHandle(err_w);

    if (!ok) {
        CloseHandle(out_r);
        CloseHandle(err_r);
        return false;
    }

    auto drain = [](HANDLE h, std::string *dst) {
        char buf[4096];
        DWORD read_n = 0;
        while (ReadFile(h, buf, sizeof(buf), &read_n, nullptr) && read_n > 0) {
            dst->append(buf, read_n);
        }
    };
    std::thread t_out(drain, out_r, &out->stdout_text);
    std::thread t_err(drain, err_r, &out->stderr_text);

    WaitForSingleObject(pi.hProcess, 15000);
    GetExitCodeProcess(pi.hProcess, &out->exit_code);
    t_out.join();
    t_err.join();

    CloseHandle(out_r);
    CloseHandle(err_r);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

// ================================================================
// 确定性容器与文件系统合成构造器
// ================================================================

std::vector<uint8_t> make_ext4_stub(size_t size_bytes = 8192u) {
    std::vector<uint8_t> img(size_bytes, 0);
    wr16(img.data() + 1024 + 56, 0xEF53u);
    wr32(img.data() + 1024 + 92, 0x0004u); // HAS_JOURNAL
    wr32(img.data() + 1024 + 96, 0x0240u); // EXTENTS | 64BIT
    return img;
}

std::vector<uint8_t> make_ext2_stub(size_t size_bytes = 8192u) {
    std::vector<uint8_t> img(size_bytes, 0);
    wr16(img.data() + 1024 + 56, 0xEF53u);
    return img;
}

std::vector<uint8_t> make_erofs_stub(size_t size_bytes = 8192u) {
    std::vector<uint8_t> img(size_bytes, 0);
    wr32(img.data() + 1024, 0xE0F5E1E2u);
    return img;
}

std::vector<uint8_t> make_fat32_stub(size_t size_bytes = 8192u) {
    std::vector<uint8_t> img(size_bytes, 0);
    std::memcpy(img.data() + 82, "FAT32   ", 8);
    img[510] = 0x55;
    img[511] = 0xAA;
    return img;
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
        uint8_t ch[12]{};
        if (z) {
            wr16(ch + 0, 0xCAC3u);
            wr32(ch + 4, cnt);
            wr32(ch + 8, 12u);
            body.insert(body.end(), ch, ch + 12);
        } else {
            wr16(ch + 0, 0xCAC1u);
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

// 构造双槽（A/B）Android super.img：
//   Slot 0: system_a (ext4), vendor_a (erofs)
//   Slot 1 (updated active): system_b (erofs, UPDATED attr=2), vendor_b (ext2)
std::vector<uint8_t> build_ab_super_sparse() {
    constexpr uint64_t kSec = 512ULL;
    const auto ext4_bytes = make_ext4_stub(8192);
    const auto erofs_bytes = make_erofs_stub(8192);
    const auto ext2_bytes = make_ext2_stub(8192);

    const uint64_t sec_sys_a = 2048ULL;
    const uint64_t sec_ven_a = 2100ULL;
    const uint64_t sec_sys_b = 2200ULL;
    const uint64_t sec_ven_b = 2300ULL;
    const uint64_t total_sz = 2400ULL * kSec;
    std::vector<uint8_t> img(static_cast<size_t>(total_sz), 0);

    // Geometry @ 4096 (metadata_slot_count = 2, metadata_max_size = 65536)
    uint8_t *geo = img.data() + 4096u;
    wr32(geo + 0, 0x616C4467u);
    wr32(geo + 4, 52u);
    wr32(geo + 40, 65536u);
    wr32(geo + 44, 2u);
    wr32(geo + 48, 4096u);

    auto write_slot = [&](uint32_t slot,
                          const char *p0_name, uint32_t p0_attr, uint64_t p0_sec, uint64_t p0_secs,
                          const char *p1_name, uint32_t p1_attr, uint64_t p1_sec, uint64_t p1_secs) {
        const size_t base = 12288u + static_cast<size_t>(slot) * 65536u;
        std::vector<uint8_t> tables(104u + 48u, 0);

        std::memcpy(tables.data(), p0_name, std::min<size_t>(36, std::strlen(p0_name)));
        wr32(tables.data() + 36, p0_attr);
        wr32(tables.data() + 40, 0u);
        wr32(tables.data() + 44, 1u);

        std::memcpy(tables.data() + 52u, p1_name, std::min<size_t>(36, std::strlen(p1_name)));
        wr32(tables.data() + 52u + 36, p1_attr);
        wr32(tables.data() + 52u + 40, 1u);
        wr32(tables.data() + 52u + 44, 1u);

        uint8_t *e0 = tables.data() + 104u;
        wr64(e0 + 0, p0_secs); wr32(e0 + 8, 0u); wr64(e0 + 12, p0_sec);
        uint8_t *e1 = e0 + 24u;
        wr64(e1 + 0, p1_secs); wr32(e1 + 8, 0u); wr64(e1 + 12, p1_sec);

        uint8_t *hdr = img.data() + base;
        wr32(hdr + 0, 0x414C5030u);
        wr16(hdr + 4, 10u);
        wr16(hdr + 6, 0u);
        wr32(hdr + 8, 128u);
        wr32(hdr + 44, static_cast<uint32_t>(tables.size()));
        wr32(hdr + 80, 0u);
        wr32(hdr + 84, 2u);
        wr32(hdr + 88, 52u);
        wr32(hdr + 92, 104u);
        wr32(hdr + 96, 2u);
        wr32(hdr + 100, 24u);
        std::memcpy(img.data() + base + 128u, tables.data(), tables.size());
    };

    write_slot(0u, "system_a", 0u, sec_sys_a, 16ULL, "vendor_a", 0u, sec_ven_a, 16ULL);
    write_slot(1u, "system_b", 2u, sec_sys_b, 16ULL, "vendor_b", 0u, sec_ven_b, 16ULL);

    std::memcpy(img.data() + sec_sys_a * kSec, ext4_bytes.data(), ext4_bytes.size());
    std::memcpy(img.data() + sec_ven_a * kSec, erofs_bytes.data(), erofs_bytes.size());
    std::memcpy(img.data() + sec_sys_b * kSec, erofs_bytes.data(), erofs_bytes.size());
    std::memcpy(img.data() + sec_ven_b * kSec, ext2_bytes.data(), ext2_bytes.size());

    return encode_android_sparse(img);
}

void write_utf16le_gpt_name(uint8_t *dst72, const char *ascii) {
    std::memset(dst72, 0, 72);
    for (size_t i = 0; ascii[i] && i < 35; ++i) {
        dst72[i * 2] = static_cast<uint8_t>(ascii[i]);
        dst72[i * 2 + 1] = 0;
    }
}

// 构造合法 VHDX + GPT 双分区磁盘：
//   Partition 1: name="EFI System", offset=51200, FAT32
//   Partition 2: name="Ubuntu Root", offset=1048576 (block 1), Ext4
std::vector<uint8_t> build_vhdx_gpt_dual_partition() {
    static constexpr uint8_t kBatGuid[16] = {
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
    static constexpr uint8_t kMetaGuid[16] = {
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};
    static constexpr uint8_t kFileParamsGuid[16] = {
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
    static constexpr uint8_t kVirtSizeGuid[16] = {
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
        0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
    static constexpr uint8_t kLogSecSizeGuid[16] = {
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
        0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};

    const uint64_t kVirtSize = 2ULL * 1048576ULL;
    const uint32_t kBlockSize = 1048576u;
    std::vector<uint8_t> vhdx(4u * 1048576u, 0);

    // 1. vhdxfile identifier
    std::memcpy(vhdx.data(), "vhdxfile", 8);

    // 2. VHDX Headers @ 0x10000 and 0x20000
    for (int idx = 0; idx < 2; ++idx) {
        uint8_t *h = vhdx.data() + (idx == 0 ? 0x10000u : 0x20000u);
        std::memcpy(h, "head", 4);
        wr64(h + 8, static_cast<uint64_t>(idx + 1));
        wr16(h + 66, 1u);
        wr32(h + 4, vhdx_crc32c(h, 4096u, 4u, 4u));
    }

    // 3. VHDX Region table @ 0x30000
    {
        uint8_t *r = vhdx.data() + 0x30000u;
        std::memcpy(r, "regi", 4);
        wr32(r + 8, 2u);
        std::memcpy(r + 16, kBatGuid, 16);
        wr64(r + 32, 0x100000ULL);
        wr32(r + 40, 4096u);

        std::memcpy(r + 48, kMetaGuid, 16);
        wr64(r + 64, 0x110000ULL);
        wr32(r + 72, 4096u);
        wr32(r + 4, vhdx_crc32c(r, 65536u, 4u, 4u));
    }

    // 4. VHDX Metadata @ 0x110000
    {
        uint8_t *m = vhdx.data() + 0x110000u;
        std::memcpy(m, "metadata", 8);
        wr16(m + 10, 3u);

        std::memcpy(m + 32, kFileParamsGuid, 16);
        wr32(m + 48, 256u); wr32(m + 52, 8u);
        wr32(m + 256, kBlockSize); wr32(m + 260, 0u);

        std::memcpy(m + 64, kVirtSizeGuid, 16);
        wr32(m + 80, 272u); wr32(m + 84, 8u);
        wr64(m + 272, kVirtSize);

        std::memcpy(m + 96, kLogSecSizeGuid, 16);
        wr32(m + 112, 288u); wr32(m + 116, 4u);
        wr32(m + 288, 512u);
    }

    // 5. VHDX BAT @ 0x100000 (2 payload blocks -> 0x200000 & 0x300000)
    {
        uint8_t *bat = vhdx.data() + 0x100000u;
        wr64(bat + 0, (2ULL << 20) | 6ULL);
        wr64(bat + 8, (3ULL << 20) | 6ULL);
    }

    // 6. Virtual disk LBA 0 (Protective MBR) + LBA 1 (GPT Header) + LBA 2 (Entries)
    uint8_t *disk_blk0 = vhdx.data() + 0x200000u;
    uint8_t *disk_blk1 = vhdx.data() + 0x300000u;

    disk_blk0[446 + 4] = 0xEE;
    wr32(disk_blk0 + 446 + 8, 1u);
    wr32(disk_blk0 + 446 + 12, 4095u);
    disk_blk0[510] = 0x55;
    disk_blk0[511] = 0xAA;

    uint8_t *gpt = disk_blk0 + 512u;
    std::memcpy(gpt, "EFI PART", 8);
    wr32(gpt + 8, 0x00010000u);
    wr32(gpt + 12, 92u);
    wr64(gpt + 40, 34ULL);
    wr64(gpt + 48, 4060ULL);
    wr64(gpt + 72, 2ULL);
    wr32(gpt + 80, 4u);
    wr32(gpt + 84, 128u);

    uint8_t *ent = disk_blk0 + 1024u;
    // Entry 0: LBA [100, 1999], FAT32
    ent[0] = 0x28; ent[16] = 0x11;
    wr64(ent + 32, 100ULL);
    wr64(ent + 40, 1999ULL);
    write_utf16le_gpt_name(ent + 56, "EFI System");

    // Entry 1: LBA [2048, 4000] (starts at disk_blk1), Ext4
    uint8_t *ent1 = ent + 128u;
    ent1[0] = 0xAF; ent1[16] = 0x22;
    wr64(ent1 + 32, 2048ULL);
    wr64(ent1 + 40, 4000ULL);
    write_utf16le_gpt_name(ent1 + 56, "Ubuntu Root");

    const auto fat32 = make_fat32_stub(8192);
    const auto ext4 = make_ext4_stub(8192);
    std::memcpy(disk_blk0 + 100ULL * 512ULL, fat32.data(), fat32.size());
    std::memcpy(disk_blk1, ext4.data(), ext4.size());

    return vhdx;
}

std::vector<uint8_t> build_mbr_dual_partition() {
    std::vector<uint8_t> img(128ULL * 512ULL, 0);
    uint8_t *p1 = img.data() + 446;
    p1[4] = 0x0C; // FAT32 LBA
    wr32(p1 + 8, 20u);
    wr32(p1 + 12, 40u);

    uint8_t *p2 = img.data() + 446 + 16;
    p2[4] = 0x83; // Linux
    wr32(p2 + 8, 70u);
    wr32(p2 + 12, 40u);

    img[510] = 0x55;
    img[511] = 0xAA;

    const auto fat32 = make_fat32_stub(8192);
    const auto erofs = make_erofs_stub(8192);
    std::memcpy(img.data() + 20ULL * 512ULL, fat32.data(), fat32.size());
    std::memcpy(img.data() + 70ULL * 512ULL, erofs.data(), erofs.size());
    return img;
}

// 构造多映像 WIM（UTF-16LE XML BOM + 2 个映像，Boot=2，总长 ~1 MiB 以验证 HTTP Range 小字节读取）
std::vector<uint8_t> build_multi_image_wim(size_t total_size = 1024u * 1024u) {
    const std::string xml_ascii =
        "<WIM>"
        "<TOTALBYTES>5000000000</TOTALBYTES>"
        "<IMAGE INDEX=\"1\">"
        "<DIRCOUNT>120</DIRCOUNT><FILECOUNT>4500</FILECOUNT><TOTALBYTES>3221225472</TOTALBYTES>"
        "<NAME>Windows 11 Home</NAME><DESCRIPTION>Home Edition</DESCRIPTION>"
        "</IMAGE>"
        "<IMAGE INDEX=\"2\">"
        "<DIRCOUNT>240</DIRCOUNT><FILECOUNT>8800</FILECOUNT><TOTALBYTES>4294967296</TOTALBYTES>"
        "<NAME>Windows 11 Pro</NAME><DESCRIPTION>Pro Edition &amp; Workstations</DESCRIPTION>"
        "</IMAGE>"
        "</WIM>";

    std::vector<uint8_t> xml_utf16;
    xml_utf16.push_back(0xFF);
    xml_utf16.push_back(0xFE);
    for (unsigned char c : xml_ascii) {
        xml_utf16.push_back(c);
        xml_utf16.push_back(0);
    }

    std::vector<uint8_t> img(std::max<size_t>(total_size, 8192u), 0);
    std::memcpy(img.data(), "MSWIM\0\0\0", 8);
    wr32(img.data() + 8, 208u);
    wr32(img.data() + 12, 0x00010D00u);
    wr32(img.data() + 16, 0u);
    wr16(img.data() + 40, 1u);
    wr16(img.data() + 42, 1u);
    wr32(img.data() + 44, 2u); // dwImageCount = 2

    // rhXmlData @ offset 72 (24B): comp_size(7B LE) + flags(1B=0) + offset(8B LE) + orig_size(8B LE)
    const uint64_t xml_off = 4096ULL;
    const uint64_t xml_sz = xml_utf16.size();
    uint8_t *xml_res = img.data() + 72;
    for (int i = 0; i < 7; ++i) {
        xml_res[i] = static_cast<uint8_t>((xml_sz >> (8 * i)) & 0xFFu);
    }
    xml_res[7] = 0u;
    wr64(xml_res + 8, xml_off);
    wr64(xml_res + 16, xml_sz);
    wr32(img.data() + 120, 2u); // dwBootIndex = 2

    std::memcpy(img.data() + xml_off, xml_utf16.data(), xml_utf16.size());
    return img;
}

// 构造混合 UDF + ISO 9660（体积 >= 260*512 以满足 UDF AVDP/VRS 最小探测阈值，验证 UDF 严格优先于 ISO 9660）
std::vector<uint8_t> build_hybrid_udf_iso() {
    std::vector<uint8_t> img(300u * 2048u, 0);
    // Sector 16: ISO 9660 PVD
    img[16u * 2048u + 0] = 0x01;
    std::memcpy(img.data() + 16u * 2048u + 1, "CD001", 5);
    img[16u * 2048u + 6] = 0x01;
    // Sector 17..19: ECMA-167 BEA01 -> NSR02 -> TEA01
    std::memcpy(img.data() + 17u * 2048u + 1, "BEA01", 5);
    std::memcpy(img.data() + 18u * 2048u + 1, "NSR02", 5);
    std::memcpy(img.data() + 19u * 2048u + 1, "TEA01", 5);
    return img;
}

// ================================================================
// 轻量本地 WinSock HTTP Range 测试服务端（带请求与字节统计）
// ================================================================

struct RouteStats {
    std::atomic<uint64_t> head_requests{0};
    std::atomic<uint64_t> range_requests{0};
    std::atomic<uint64_t> full_get_requests{0};
    std::atomic<uint64_t> bytes_sent{0};
};

class LocalHttpRangeServer {
public:
    LocalHttpRangeServer() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_sock_ == INVALID_SOCKET) return;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(listen_sock_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            listen(listen_sock_, 64) != 0) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return;
        }
        int len = sizeof(addr);
        if (getsockname(listen_sock_, reinterpret_cast<sockaddr *>(&addr), &len) == 0) {
            port_ = ntohs(addr.sin_port);
        }
    }

    ~LocalHttpRangeServer() { stop(); }

    std::shared_ptr<RouteStats> add_route(const std::string &path, std::vector<uint8_t> data) {
        auto st = std::make_shared<RouteStats>();
        std::lock_guard<std::mutex> lk(mu_);
        routes_[path] = {std::move(data), st};
        return st;
    }

    std::wstring base_url() const {
        return L"http://127.0.0.1:" + std::to_wstring(port_);
    }

    bool start() {
        if (listen_sock_ == INVALID_SOCKET || port_ == 0) return false;
        stop_flag_.store(false);
        accept_thread_ = std::thread([this]() {
            while (!stop_flag_.load()) {
                SOCKET cs = accept(listen_sock_, nullptr, nullptr);
                if (cs == INVALID_SOCKET) break;
                std::lock_guard<std::mutex> lk(workers_mu_);
                workers_.emplace_back([this, cs]() { handle_client(cs); });
            }
        });
        return true;
    }

    void stop() {
        stop_flag_.store(true);
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
        if (accept_thread_.joinable()) accept_thread_.join();
        std::vector<std::thread> workers;
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            workers.swap(workers_);
        }
        for (auto &t : workers) {
            if (t.joinable()) t.join();
        }
        WSACleanup();
    }

private:
    struct Route {
        std::vector<uint8_t> data;
        std::shared_ptr<RouteStats> stats;
    };

    static bool send_all(SOCKET s, const char *p, size_t n) {
        size_t sent = 0;
        while (sent < n) {
            const int chunk = static_cast<int>(std::min<size_t>(n - sent, 65536u));
            const int rc = send(s, p + sent, chunk, 0);
            if (rc <= 0) return false;
            sent += static_cast<size_t>(rc);
        }
        return true;
    }

    void handle_client(SOCKET cs) {
        DWORD timeout_ms = 5000;
        setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char *>(&timeout_ms), sizeof(timeout_ms));

        std::string req;
        char buf[2048];
        for (;;) {
            const int n = recv(cs, buf, sizeof(buf), 0);
            if (n <= 0) break;
            req.append(buf, static_cast<size_t>(n));
            if (req.find("\r\n\r\n") != std::string::npos || req.size() > 65536u) break;
        }

        const size_t line_end = req.find("\r\n");
        if (line_end == std::string::npos) { closesocket(cs); return; }
        const std::string line = req.substr(0, line_end);
        const size_t sp1 = line.find(' ');
        const size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : line.find(' ', sp1 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos) { closesocket(cs); return; }

        const std::string method = line.substr(0, sp1);
        const std::string target = line.substr(sp1 + 1, sp2 - sp1 - 1);

        bool has_range = false;
        uint64_t r_start = 0, r_end = 0;
        bool has_end = false;
        std::string req_lower = req;
        for (char &c : req_lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const size_t rpos = req_lower.find("\r\nrange: bytes=");
        if (rpos != std::string::npos) {
            const size_t vs = rpos + 15;
            const size_t ve = req_lower.find("\r\n", vs);
            const std::string rv = req_lower.substr(vs, ve - vs);
            const size_t dash = rv.find('-');
            if (dash != std::string::npos) {
                r_start = std::strtoull(rv.substr(0, dash).c_str(), nullptr, 10);
                const std::string es = rv.substr(dash + 1);
                if (!es.empty()) {
                    r_end = std::strtoull(es.c_str(), nullptr, 10);
                    has_end = true;
                }
                has_range = true;
            }
        }

        Route route;
        bool found = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = routes_.find(target);
            if (it != routes_.end()) {
                route = it->second;
                found = true;
            }
        }

        if (!found) {
            const std::string resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(cs, resp.data(), resp.size());
            closesocket(cs);
            return;
        }

        const uint64_t total = route.data.size();
        if (method == "HEAD") {
            route.stats->head_requests.fetch_add(1);
            const std::string resp = "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: " +
                                     std::to_string(total) + "\r\nConnection: close\r\n\r\n";
            send_all(cs, resp.data(), resp.size());
            closesocket(cs);
            return;
        }

        if (method == "GET" && has_range) {
            if (r_start >= total) {
                const std::string resp = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send_all(cs, resp.data(), resp.size());
                closesocket(cs);
                return;
            }
            if (!has_end || r_end >= total) r_end = total - 1ULL;
            const uint64_t chunk_len = r_end - r_start + 1ULL;
            const std::string hdr =
                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes " +
                std::to_string(r_start) + "-" + std::to_string(r_end) + "/" + std::to_string(total) +
                "\r\nContent-Length: " + std::to_string(chunk_len) + "\r\nConnection: close\r\n\r\n";
            route.stats->range_requests.fetch_add(1);
            if (send_all(cs, hdr.data(), hdr.size()) &&
                send_all(cs, reinterpret_cast<const char *>(route.data.data() + r_start),
                         static_cast<size_t>(chunk_len))) {
                route.stats->bytes_sent.fetch_add(chunk_len);
            }
            closesocket(cs);
            return;
        }

        route.stats->full_get_requests.fetch_add(1);
        const std::string hdr = "HTTP/1.1 200 OK\r\nContent-Length: " +
                                std::to_string(total) + "\r\nConnection: close\r\n\r\n";
        if (send_all(cs, hdr.data(), hdr.size()) &&
            (total == 0 || send_all(cs, reinterpret_cast<const char *>(route.data.data()), total))) {
            route.stats->bytes_sent.fetch_add(total);
        }
        closesocket(cs);
    }

    SOCKET listen_sock_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    std::atomic<bool> stop_flag_{false};
    std::thread accept_thread_;
    std::mutex mu_;
    std::unordered_map<std::string, Route> routes_;
    std::mutex workers_mu_;
    std::vector<std::thread> workers_;
};

} // namespace

int main() {
    TestStats st;
    const std::wstring exe_dir = executable_dir();
    const std::wstring fastfsctl_exe = exe_dir + L"\\fastfsctl.exe";
    const std::wstring dwarfs_exe = exe_dir + L"\\dwarfs-union.exe";
    const std::wstring plugins_dir = exe_dir + L"\\plugins";

    const std::wstring work_root = exe_dir + L"\\test-work";
    CreateDirectoryW(work_root.c_str(), nullptr);
    const std::wstring work_dir =
        work_root + L"\\fa15_05_inspect_" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    const std::wstring sparse_super_path = work_dir + L"\\super_ab.sparse.img";
    const std::wstring vhdx_gpt_path = work_dir + L"\\multi_gpt.vhdx";
    const std::wstring mbr_disk_path = work_dir + L"\\dual_mbr.img";
    const std::wstring wim_path = work_dir + L"\\install_multi.wim";
    const std::wstring hybrid_iso_path = work_dir + L"\\hybrid_udf_iso.iso";
    const std::wstring plain_dir = work_dir + L"\\plain_dir";
    const std::wstring git_dir = work_dir + L"\\git_repo";
    CreateDirectoryW(plain_dir.c_str(), nullptr);
    CreateDirectoryW(git_dir.c_str(), nullptr);
    CreateDirectoryW((git_dir + L"\\.git").c_str(), nullptr);
    CreateDirectoryW((git_dir + L"\\.git\\objects").c_str(), nullptr);
    write_file_bytes(git_dir + L"\\.git\\HEAD", {'r', 'e', 'f', ':', ' ', 'r', 'e', 'f', 's', '\n'});

    const auto super_bytes = build_ab_super_sparse();
    const auto vhdx_bytes = build_vhdx_gpt_dual_partition();
    const auto mbr_bytes = build_mbr_dual_partition();
    const auto wim_bytes = build_multi_image_wim(1024u * 1024u);
    const auto hybrid_bytes = build_hybrid_udf_iso();

    st.check("写入确定性测试镜像全部成功",
             write_file_bytes(sparse_super_path, super_bytes) &&
             write_file_bytes(vhdx_gpt_path, vhdx_bytes) &&
             write_file_bytes(mbr_disk_path, mbr_bytes) &&
             write_file_bytes(wim_path, wim_bytes) &&
             write_file_bytes(hybrid_iso_path, hybrid_bytes));

    // ================================================================
    // 场景 1: 嵌套 Sparse -> super.img 分区与 A/B slot 枚举 + CLI
    // ================================================================
    {
        InspectOptions opts;
        opts.plugins_dir = plugins_dir;
        InspectResult res;
        std::string err;
        st.check("场景1 API 穿透 Sparse -> super.img A/B 成功",
                 fastfs_inspect_source(sparse_super_path, opts, &res, &err));
        st.check("场景1 容器识别 sparse 且 volume_layer=super",
                 res.containers.size() == 1 && res.containers[0] == "sparse" &&
                 res.volume_layer == "super");
        st.check("场景1 枚举到 2 个 metadata slot (0 和 1)",
                 res.super_slots.size() == 2 &&
                 res.super_slots[0].slot == 0 && res.super_slots[1].slot == 1);
        st.check("场景1 默认激活槽为 slot 1 且推荐命令含 --mount-point <mount_dir> --mode readonly --wait-ready 与 #slot=1#part=system_b",
                 !res.super_slots[0].is_default_active &&
                 res.super_slots.size() == 2 && res.super_slots[1].is_default_active &&
                 res.recommended_mount_command.find("--mount-point <mount_dir> --mode readonly --wait-ready") != std::string::npos &&
                 res.recommended_mount_command.find("#slot=1#part=system_b") != std::string::npos);

        CliRunOutput cli_json;
        st.check("场景1 fastfsctl inspect --json 返回 0",
                 run_cli_process(fastfsctl_exe,
                     L"inspect \"" + sparse_super_path + L"\" --plugins-dir \"" + plugins_dir + L"\" --json",
                     &cli_json) && cli_json.exit_code == 0);
        st.check("场景1 JSON 包含 slot 0 (system_a ext4, vendor_a erofs) 与 slot 1 (system_b erofs, vendor_b ext2)",
                 cli_json.stdout_text.find("\"containers\":[\"sparse\"]") != std::string::npos &&
                 cli_json.stdout_text.find("\"name\":\"system_a\"") != std::string::npos &&
                 cli_json.stdout_text.find("\"backend\":\"ext4\"") != std::string::npos &&
                 cli_json.stdout_text.find("\"name\":\"vendor_a\"") != std::string::npos &&
                 cli_json.stdout_text.find("\"backend\":\"erofs\"") != std::string::npos &&
                 cli_json.stdout_text.find("\"name\":\"system_b\"") != std::string::npos &&
                 cli_json.stdout_text.find("\"name\":\"vendor_b\"") != std::string::npos &&
                 cli_json.stdout_text.find("\"backend\":\"ext2\"") != std::string::npos);

        CliRunOutput cli_slot1;
        st.check("场景1 dwarfs-union inspect --slot 1 返回 0 且仅输出 slot 1",
                 run_cli_process(dwarfs_exe,
                     L"inspect \"" + sparse_super_path + L"\" --slot 1 --plugins-dir \"" + plugins_dir + L"\"",
                     &cli_slot1) && cli_slot1.exit_code == 0 &&
                 cli_slot1.stdout_text.find("[slot 1]") != std::string::npos &&
                 cli_slot1.stdout_text.find("[slot 0]") == std::string::npos &&
                 cli_slot1.stdout_text.find("system_b") != std::string::npos);
    }

    // ================================================================
    // 场景 2: 多分区 VHDX + GPT（UTF-16LE 分区名）与 RAW MBR
    // ================================================================
    {
        CliRunOutput vhdx_json;
        st.check("场景2 fastfsctl inspect VHDX+GPT 返回 0",
                 run_cli_process(fastfsctl_exe,
                     L"inspect \"" + vhdx_gpt_path + L"\" --plugins-dir \"" + plugins_dir + L"\" --json",
                     &vhdx_json) && vhdx_json.exit_code == 0);
        st.check("场景2 VHDX+GPT 识别 vhdx/gpt、UTF-16LE 名称及内部 FAT32/Ext4 与 #part=1/2",
                 vhdx_json.stdout_text.find("\"containers\":[\"vhdx\"]") != std::string::npos &&
                 vhdx_json.stdout_text.find("\"volume_layer\":\"gpt\"") != std::string::npos &&
                 vhdx_json.stdout_text.find("\"name\":\"EFI System\"") != std::string::npos &&
                 vhdx_json.stdout_text.find("\"backend\":\"fat\"") != std::string::npos &&
                 vhdx_json.stdout_text.find("\"name\":\"Ubuntu Root\"") != std::string::npos &&
                 vhdx_json.stdout_text.find("\"backend\":\"ext4\"") != std::string::npos &&
                 vhdx_json.stdout_text.find("#part=1") != std::string::npos &&
                 vhdx_json.stdout_text.find("#part=2") != std::string::npos);

        CliRunOutput mbr_text;
        st.check("场景2 dwarfs-union inspect MBR 双分区返回 0 且列出 MBR 类型与 FS",
                 run_cli_process(dwarfs_exe,
                     L"inspect \"" + mbr_disk_path + L"\" --plugins-dir \"" + plugins_dir + L"\"",
                     &mbr_text) && mbr_text.exit_code == 0 &&
                 mbr_text.stdout_text.find("Volume:     mbr") != std::string::npos &&
                 mbr_text.stdout_text.find("0x0C (FAT32)") != std::string::npos &&
                 mbr_text.stdout_text.find("0x83 (Linux)") != std::string::npos &&
                 mbr_text.stdout_text.find("backend=fat") != std::string::npos &&
                 mbr_text.stdout_text.find("backend=erofs") != std::string::npos);
    }

    // ================================================================
    // 场景 3: 多映像 WIM UTF-16LE XML 解析与 #img=N / Boot 推荐
    // ================================================================
    {
        CliRunOutput wim_json;
        st.check("场景3 fastfsctl inspect WIM --json 返回 0",
                 run_cli_process(fastfsctl_exe,
                     L"inspect \"" + wim_path + L"\" --plugins-dir \"" + plugins_dir + L"\" --json",
                     &wim_json) && wim_json.exit_code == 0);
        st.check("场景3 WIM 解析出 2 个 UTF-16LE XML 映像、XML 实体反转义及 Boot=#img=2",
                 wim_json.stdout_text.find("\"backend\":\"wim\"") != std::string::npos &&
                 wim_json.stdout_text.find("\"name\":\"Windows 11 Home\"") != std::string::npos &&
                 wim_json.stdout_text.find("\"name\":\"Windows 11 Pro\"") != std::string::npos &&
                 wim_json.stdout_text.find("Pro Edition & Workstations") != std::string::npos &&
                 wim_json.stdout_text.find("\"index\":2,\"is_boot\":true") != std::string::npos &&
                 wim_json.stdout_text.find("#img=2") != std::string::npos);
    }

    // ================================================================
    // 场景 4: 远程 HTTP Range URL（策略拒绝零请求 + --allow-remote 小字节读头）
    // ================================================================
    {
        LocalHttpRangeServer srv;
        auto wim_stats = srv.add_route("/remote_multi.wim", wim_bytes);
        auto super_stats = srv.add_route("/remote_super.sparse.img", super_bytes);
        st.check("场景4 本地 WinSock HTTP Range 服务端启动", srv.start());

        const std::wstring wim_url = srv.base_url() + L"/remote_multi.wim";
        const std::wstring super_url = srv.base_url() + L"/remote_super.sparse.img";

        // 4A. 未授权 --allow-remote 必须拒绝且零请求
        CliRunOutput blocked_cli;
        st.check("场景4A 未传 --allow-remote 时 CLI 拒绝远端 URL 且返回非 0",
                 run_cli_process(fastfsctl_exe,
                     L"inspect \"" + wim_url + L"\" --plugins-dir \"" + plugins_dir + L"\" --json",
                     &blocked_cli) && blocked_cli.exit_code != 0);
        st.check("场景4A 未授权时零网络请求",
                 wim_stats->head_requests.load() == 0 &&
                 wim_stats->range_requests.load() == 0 &&
                 wim_stats->full_get_requests.load() == 0);

        // 4B. Service/Shell 上下文即使 allow_remote=true 也禁止 HTTP
        {
            InspectOptions shell_opts;
            shell_opts.plugins_dir = plugins_dir;
            shell_opts.allow_remote_http = true;
            shell_opts.service_or_shell_context = true;
            InspectResult dummy;
            std::string serr;
            st.check("场景4B Service/Shell 上下文强制拒绝远端 HTTP 且零网络请求",
                     !fastfs_inspect_source(wim_url, shell_opts, &dummy, &serr) &&
                     wim_stats->head_requests.load() == 0 &&
                     wim_stats->range_requests.load() == 0);
        }

        // 4C. 带 --allow-remote 检视远程 1 MiB WIM
        CliRunOutput remote_wim;
        st.check("场景4C dwarfs-union inspect <http-wim> --allow-remote --json 返回 0",
                 run_cli_process(dwarfs_exe,
                     L"inspect \"" + wim_url + L"\" --allow-remote --plugins-dir \"" + plugins_dir + L"\" --json",
                     &remote_wim) && remote_wim.exit_code == 0);
        st.check("场景4C 远程 WIM 识别 transport=http 及 2 个映像且无 Full GET",
                 remote_wim.stdout_text.find("\"transport\":\"http\"") != std::string::npos &&
                 remote_wim.stdout_text.find("\"name\":\"Windows 11 Pro\"") != std::string::npos &&
                 remote_wim.stdout_text.find("--allow-remote") != std::string::npos &&
                 wim_stats->full_get_requests.load() == 0 &&
                 wim_stats->range_requests.load() >= 1 &&
                 wim_stats->bytes_sent.load() <= 262144ULL &&
                 wim_stats->bytes_sent.load() < wim_bytes.size());

        // 4D. 带 --allow-remote 检视远程 Sparse -> super.img A/B
        CliRunOutput remote_super;
        st.check("场景4D fastfsctl inspect <http-sparse-super> --allow-remote --json 返回 0",
                 run_cli_process(fastfsctl_exe,
                     L"inspect \"" + super_url + L"\" --allow-remote --plugins-dir \"" + plugins_dir + L"\" --json",
                     &remote_super) && remote_super.exit_code == 0 &&
                 remote_super.stdout_text.find("\"transport\":\"http\"") != std::string::npos &&
                 remote_super.stdout_text.find("\"name\":\"system_b\"") != std::string::npos &&
                 super_stats->full_get_requests.load() == 0 &&
                 super_stats->range_requests.load() >= 1);

        srv.stop();
    }

    // ================================================================
    // 场景 5: 混合镜像（UDF > ISO）、目录与错误边界
    // ================================================================
    {
        CliRunOutput hybrid_json;
        st.check("场景5A UDF+ISO 混合盘识别成功且 UDF 严格优先于 ISO9660",
                 run_cli_process(fastfsctl_exe,
                     L"inspect \"" + hybrid_iso_path + L"\" --plugins-dir \"" + plugins_dir + L"\" --json",
                     &hybrid_json) && hybrid_json.exit_code == 0 &&
                 hybrid_json.stdout_text.find("\"backend\":\"udf\"") != std::string::npos);

        CliRunOutput bad_slot, non_super_slot, bad_arg_slot, missing_file;
        st.check("场景5B 越界 --slot 99 返回非 0",
                 run_cli_process(fastfsctl_exe,
                     L"inspect \"" + sparse_super_path + L"\" --slot 99 --plugins-dir \"" + plugins_dir + L"\"",
                     &bad_slot) && bad_slot.exit_code != 0);
        st.check("场景5C 非 super.img 传 --slot 0 返回非 0",
                 run_cli_process(dwarfs_exe,
                     L"inspect \"" + wim_path + L"\" --slot 0 --plugins-dir \"" + plugins_dir + L"\"",
                     &non_super_slot) && non_super_slot.exit_code != 0);
        st.check("场景5D 非法数字 --slot abc 返回非 0",
                 run_cli_process(fastfsctl_exe,
                     L"inspect \"" + sparse_super_path + L"\" --slot abc",
                     &bad_arg_slot) && bad_arg_slot.exit_code != 0);
        st.check("场景5E 不存在文件返回非 0",
                 run_cli_process(dwarfs_exe,
                     L"inspect \"" + work_dir + L"\\does_not_exist.img\"",
                     &missing_file) && missing_file.exit_code != 0);

        InspectOptions dir_opts;
        dir_opts.plugins_dir = plugins_dir;
        InspectResult plain_res, git_res;
        std::string derr;
        st.check("场景5F 普通目录识别 ntfs 与 Git 目录识别 gitfs",
                 fastfs_inspect_source(plain_dir, dir_opts, &plain_res, &derr) &&
                 plain_res.transport == "directory" &&
                 plain_res.root_filesystem.backend_name == "ntfs" &&
                 fastfs_inspect_source(git_dir, dir_opts, &git_res, &derr) &&
                 git_res.transport == "directory" &&
                 git_res.root_filesystem.backend_name == "gitfs");
    }

    remove_tree_best_effort(work_dir);

    std::printf("test_fa15_05_inspect: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
