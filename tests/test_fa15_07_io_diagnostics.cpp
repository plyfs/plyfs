/**
 * @file test_fa15_07_io_diagnostics.cpp
 * @brief FA15.07 统一 I/O 诊断、命中率统计、嵌套容器链重入守卫与三路微基准测试
 */

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>

#include <zlib.h>

#include "backends/common/android_container.h"
#include "backends/common/block_image_port.h"
#include "backends/common/http_range_port.h"
#include "backends/common/io_diagnostics.h"
#include "backends/common/partition_container.h"
#include "backends/common/virtual_disk_container.h"
#include "control_sdk/fastfs_control_sdk.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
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

std::wstring exe_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".";
    std::wstring s(buf, n);
    const size_t pos = s.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"." : s.substr(0, pos);
}

bool write_all_bytes(const std::wstring &path, const std::vector<uint8_t> &buf) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const size_t n = buf.empty() ? 0 : std::fwrite(buf.data(), 1, buf.size(), fp);
    std::fclose(fp);
    return n == buf.size();
}

void remove_tree(const std::wstring &dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) continue;
            const std::wstring sub = dir + L"\\" + fd.cFileName;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) remove_tree(sub);
            else DeleteFileW(sub.c_str());
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

struct CliRunResult {
    int exit_code = -1;
    std::string stdout_text;
    std::string stderr_text;
};

bool run_cli_capture(const std::wstring &exe_path,
                     const std::wstring &args,
                     CliRunResult *out) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_r = nullptr, out_w = nullptr;
    HANDLE err_r = nullptr, err_w = nullptr;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&err_r, &err_w, &sa, 0)) {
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
        DWORD rd = 0;
        while (ReadFile(h, buf, sizeof(buf), &rd, nullptr) && rd > 0) {
            dst->append(buf, rd);
        }
    };
    out->stdout_text.clear();
    out->stderr_text.clear();
    std::thread t_err([&]() { drain(err_r, &out->stderr_text); });
    drain(out_r, &out->stdout_text);
    t_err.join();
    CloseHandle(out_r);
    CloseHandle(err_r);

    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    out->exit_code = static_cast<int>(code);
    return true;
}

std::vector<uint8_t> make_compressible_payload(size_t size) {
    std::vector<uint8_t> out(size);
    for (size_t i = 0; i < size; ++i) {
        // 保证全非零（避免被 Sparse/QCOW2/VHDX 当作零块跳过）且高度可压缩
        out[i] = static_cast<uint8_t>(1u + (((i / 256u) * 7u + (i % 16u)) % 250u));
    }
    return out;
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
    const int rc = deflate(&strm, Z_FINISH);
    out->resize(strm.total_out);
    deflateEnd(&strm);
    return rc == Z_STREAM_END;
}

std::vector<uint8_t> build_compressed_qcow2_zlib(const std::vector<uint8_t> &raw_disk) {
    const uint32_t cluster_bits = 16u; // 64 KiB
    const uint32_t cluster_size = 1u << cluster_bits;
    const uint32_t l2_entries = cluster_size / 8u;
    const uint64_t num_clusters = (raw_disk.size() + cluster_size - 1ull) / cluster_size;
    const uint32_t l1_size = static_cast<uint32_t>((num_clusters + l2_entries - 1ull) / l2_entries);

    const uint64_t l1_off = cluster_size;
    const uint64_t l2_base_off = cluster_size * 2ull;
    const uint64_t data_base_off = l2_base_off + static_cast<uint64_t>(l1_size) * cluster_size;
    std::vector<uint8_t> img(static_cast<size_t>(data_base_off), 0);

    wr32_be(img.data() + 0, 0x514649FBu);
    wr32_be(img.data() + 4, 3u);
    wr32_be(img.data() + 20, cluster_bits);
    wr64_be(img.data() + 24, raw_disk.size());
    wr32_be(img.data() + 36, l1_size);
    wr64_be(img.data() + 40, l1_off);
    wr64_be(img.data() + 72, (1ull << 3)); // compression_type bit
    wr32_be(img.data() + 100, 112u);
    img[104] = 0u; // zlib raw deflate

    for (uint32_t i = 0; i < l1_size; ++i)
        wr64_be(img.data() + l1_off + i * 8ull, l2_base_off + static_cast<uint64_t>(i) * cluster_size);

    for (uint64_t c = 0; c < num_clusters; ++c) {
        const uint64_t src_off = c * cluster_size;
        std::vector<uint8_t> plain(cluster_size, 0);
        const size_t cpy = std::min<size_t>(cluster_size, raw_disk.size() - static_cast<size_t>(src_off));
        std::memcpy(plain.data(), raw_disk.data() + src_off, cpy);

        std::vector<uint8_t> comp;
        if (!compress_raw_deflate(plain.data(), plain.size(), &comp) || comp.empty())
            return {};

        const uint64_t coffset = img.size();
        img.insert(img.end(), comp.begin(), comp.end());
        const uint32_t csize_shift = 62u - (cluster_bits - 8u);
        const uint64_t total_span = (coffset & 511ull) + comp.size();
        const uint64_t nb_csectors = (total_span + 511ull) / 512ull;
        const uint64_t ent = (1ull << 62) |
                             ((nb_csectors - 1ull) << csize_shift) |
                             coffset;
        wr64_be(img.data() + l2_base_off + c * 8ull, ent);
    }
    return img;
}

std::vector<uint8_t> build_gpt_disk_1m(const std::vector<uint8_t> &part_1m) {
    const uint64_t part_lba_start = 64ull;
    const uint64_t part_lba_count = part_1m.size() / 512ull;
    const uint64_t total_lbas = part_lba_start + part_lba_count + 64ull;
    std::vector<uint8_t> disk(static_cast<size_t>(total_lbas * 512ull), 0);

    // Protective MBR
    disk[446 + 4] = 0xEE;
    wr32_le(&disk[446 + 8], 1u);
    wr32_le(&disk[446 + 12], static_cast<uint32_t>(total_lbas - 1ull));
    disk[510] = 0x55;
    disk[511] = 0xAA;

    uint8_t *ent = &disk[2ull * 512ull];
    static constexpr uint8_t kLinuxGuid[16] = {
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
        0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4};
    std::memcpy(ent, kLinuxGuid, 16);
    ent[16] = 0x22;
    wr64_le(ent + 32, part_lba_start);
    wr64_le(ent + 40, part_lba_start + part_lba_count - 1ull);
    const uint32_t entries_crc = crc32_ieee(ent, 128u * 128u);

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

    std::memcpy(&disk[part_lba_start * 512ull], part_1m.data(), part_1m.size());
    return disk;
}

std::vector<uint8_t> build_vhdx(const std::vector<uint8_t> &raw_disk,
                                uint32_t block_size = 1048576u) {
    const uint64_t virtual_size = raw_disk.size();
    const uint32_t logical_sec = 512u;
    const uint64_t chunk_ratio = ((1ull << 23) * logical_sec) / block_size;
    const uint64_t num_blocks = (virtual_size + block_size - 1ull) / block_size;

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
    std::memcpy(m + 32, kFileParamsGuid, 16);
    wr32_le(m + 32 + 16, 0x100u);
    wr32_le(m + 32 + 20, 8u);
    wr32_le(m + 0x100, block_size);
    wr32_le(m + 0x104, 0u);
    std::memcpy(m + 64, kVirtSizeGuid, 16);
    wr32_le(m + 64 + 16, 0x120u);
    wr32_le(m + 64 + 20, 8u);
    wr64_le(m + 0x120, virtual_size);
    std::memcpy(m + 96, kLogSecSizeGuid, 16);
    wr32_le(m + 96 + 16, 0x140u);
    wr32_le(m + 96 + 20, 4u);
    wr32_le(m + 0x140, logical_sec);

    for (uint64_t i = 0; i < num_blocks; ++i) {
        const uint64_t src_off = i * block_size;
        const uint64_t bat_idx = i + (i / chunk_ratio);
        const uint64_t file_off = vhdx.size();
        const uint64_t mb_off = file_off / 1048576ull;
        const uint64_t ent = (mb_off << 20) | 6ull;
        wr64_le(vhdx.data() + 0x200000 + bat_idx * 8ull, ent);
        vhdx.resize(vhdx.size() + block_size, 0);
        const size_t cpy = std::min<size_t>(block_size, raw_disk.size() - static_cast<size_t>(src_off));
        std::memcpy(vhdx.data() + file_off, raw_disk.data() + src_off, cpy);
    }
    return vhdx;
}

std::vector<uint8_t> build_super_single_partition(const std::vector<uint8_t> &userdata) {
    constexpr uint64_t kSec = 512ULL;
    const uint64_t data_sec = 2048ULL; // 1 MiB offset (4 KiB aligned)
    const uint64_t part_secs = (userdata.size() + kSec - 1ULL) / kSec;
    const uint64_t total_sz = (data_sec + part_secs + 16ULL) * kSec;
    std::vector<uint8_t> img(static_cast<size_t>(total_sz), 0);

    uint8_t *geo = img.data() + 4096u;
    wr32_le(geo + 0, 0x616C4467u);
    wr32_le(geo + 4, 52u);
    wr32_le(geo + 40, 65536u);
    wr32_le(geo + 44, 2u);
    wr32_le(geo + 48, 4096u);

    std::vector<uint8_t> tables(52u + 24u, 0);
    std::memcpy(tables.data(), "userdata", 8);
    wr32_le(tables.data() + 40, 0u);
    wr32_le(tables.data() + 44, 1u);

    uint8_t *e0 = tables.data() + 52u;
    wr64_le(e0 + 0, part_secs);
    wr32_le(e0 + 8, 0u); // LINEAR
    wr64_le(e0 + 12, data_sec);

    uint8_t *hdr = img.data() + 12288u;
    wr32_le(hdr + 0, 0x414C5030u);
    wr16_le(hdr + 4, 10u);
    wr16_le(hdr + 6, 0u);
    wr32_le(hdr + 8, 128u);
    wr32_le(hdr + 44, static_cast<uint32_t>(tables.size()));
    wr32_le(hdr + 80, 0u);
    wr32_le(hdr + 84, 1u);
    wr32_le(hdr + 88, 52u);
    wr32_le(hdr + 92, 52u);
    wr32_le(hdr + 96, 1u);
    wr32_le(hdr + 100, 24u);
    std::memcpy(img.data() + 12288u + 128u, tables.data(), tables.size());
    std::memcpy(img.data() + data_sec * kSec, userdata.data(), userdata.size());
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
        uint8_t ch[12] = {};
        if (z) {
            wr16_le(ch + 0, 0xCAC3u); // DONT_CARE
            wr32_le(ch + 4, cnt);
            wr32_le(ch + 8, 12u);
            body.insert(body.end(), ch, ch + 12);
        } else {
            wr16_le(ch + 0, 0xCAC1u); // RAW
            wr32_le(ch + 4, cnt);
            wr32_le(ch + 8, 12u + cnt * kBlk);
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

    wr32_le(out.data() + 0, 0xED26FF3Au);
    wr16_le(out.data() + 4, 1);
    wr16_le(out.data() + 8, 28);
    wr16_le(out.data() + 10, 12);
    wr32_le(out.data() + 12, kBlk);
    wr32_le(out.data() + 16, total_blks);
    wr32_le(out.data() + 20, chunks);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

struct BenchRoute {
    std::vector<uint8_t> data;
    std::atomic<uint32_t> delay_ms{0};
};

class BenchHttpServer {
public:
    BenchHttpServer() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock_ == INVALID_SOCKET) return;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(sock_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            listen(sock_, 128) != 0) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
            return;
        }
        int len = sizeof(addr);
        if (getsockname(sock_, reinterpret_cast<sockaddr *>(&addr), &len) == 0)
            port_ = ntohs(addr.sin_port);
    }

    ~BenchHttpServer() { stop(); }

    std::shared_ptr<BenchRoute> add_route(const std::string &path, std::vector<uint8_t> data) {
        auto r = std::make_shared<BenchRoute>();
        r->data = std::move(data);
        std::lock_guard<std::mutex> lk(mu_);
        routes_[path] = r;
        return r;
    }

    std::wstring base_url() const {
        return L"http://127.0.0.1:" + std::to_wstring(port_);
    }

    bool start() {
        if (sock_ == INVALID_SOCKET || port_ == 0) return false;
        stop_flag_.store(false);
        accept_t_ = std::thread([this]() {
            while (!stop_flag_.load()) {
                SOCKET cs = accept(sock_, nullptr, nullptr);
                if (cs == INVALID_SOCKET) break;
                std::lock_guard<std::mutex> lk(wmu_);
                workers_.emplace_back([this, cs]() { handle(cs); });
            }
        });
        return true;
    }

    void stop() {
        if (stopped_.exchange(true)) return;
        stop_flag_.store(true);
        if (sock_ != INVALID_SOCKET) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }
        if (accept_t_.joinable()) accept_t_.join();
        std::vector<std::thread> ws;
        {
            std::lock_guard<std::mutex> lk(wmu_);
            ws.swap(workers_);
        }
        for (auto &t : ws) {
            if (t.joinable()) t.join();
        }
        WSACleanup();
    }

private:
    static bool send_all(SOCKET s, const char *p, size_t n) {
        size_t off = 0;
        while (off < n) {
            const int chunk = static_cast<int>(std::min<size_t>(n - off, 65536u));
            const int rc = send(s, p + off, chunk, 0);
            if (rc <= 0) return false;
            off += static_cast<size_t>(rc);
        }
        return true;
    }

    void handle(SOCKET cs) {
        DWORD to_ms = 5000;
        setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&to_ms), sizeof(to_ms));
        std::string req;
        char buf[4096];
        for (;;) {
            const int n = recv(cs, buf, sizeof(buf), 0);
            if (n <= 0) break;
            req.append(buf, static_cast<size_t>(n));
            if (req.find("\r\n\r\n") != std::string::npos || req.size() > 65536u) break;
        }
        const size_t le = req.find("\r\n");
        if (le == std::string::npos) { closesocket(cs); return; }
        const std::string line = req.substr(0, le);
        const size_t sp1 = line.find(' ');
        const size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : line.find(' ', sp1 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos) { closesocket(cs); return; }

        const std::string method = line.substr(0, sp1);
        const std::string route_key = line.substr(sp1 + 1, sp2 - sp1 - 1);

        std::shared_ptr<BenchRoute> rc;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = routes_.find(route_key);
            if (it != routes_.end()) rc = it->second;
        }
        if (!rc) {
            const std::string r = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(cs, r.data(), r.size());
            closesocket(cs);
            return;
        }

        const uint32_t dms = rc->delay_ms.load();
        if (dms > 0 && method == "GET") {
            Sleep(dms);
        }

        std::string req_low = req;
        for (char &c : req_low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        bool has_range = false;
        uint64_t r_start = 0, r_end = 0;
        bool has_end = false;
        const size_t rp = req_low.find("\r\nrange: bytes=");
        if (rp != std::string::npos) {
            const size_t vs = rp + 15;
            const size_t ve = req_low.find("\r\n", vs);
            const std::string rv = req_low.substr(vs, ve - vs);
            const size_t dash = rv.find('-');
            if (dash != std::string::npos) {
                r_start = std::strtoull(rv.substr(0, dash).c_str(), nullptr, 10);
                const std::string es = rv.substr(dash + 1);
                if (!es.empty()) { r_end = std::strtoull(es.c_str(), nullptr, 10); has_end = true; }
                has_range = true;
            }
        }

        const uint64_t total = rc->data.size();
        if (method == "HEAD") {
            const std::string r = "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: " +
                                  std::to_string(total) + "\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
            send_all(cs, r.data(), r.size());
            closesocket(cs);
            return;
        }

        if (method == "GET" && has_range) {
            if (r_start >= total) {
                const std::string r = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send_all(cs, r.data(), r.size());
                closesocket(cs);
                return;
            }
            if (!has_end || r_end >= total) r_end = total - 1ULL;
            const uint64_t len = r_end - r_start + 1ULL;
            const std::string hdr =
                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes " +
                std::to_string(r_start) + "-" + std::to_string(r_end) + "/" + std::to_string(total) +
                "\r\nContent-Length: " + std::to_string(len) + "\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
            send_all(cs, hdr.data(), hdr.size());
            send_all(cs, reinterpret_cast<const char *>(rc->data.data() + r_start), static_cast<size_t>(len));
            closesocket(cs);
            return;
        }

        const std::string hdr = "HTTP/1.1 200 OK\r\nContent-Length: " +
                                std::to_string(total) + "\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
        send_all(cs, hdr.data(), hdr.size());
        if (total > 0) send_all(cs, reinterpret_cast<const char *>(rc->data.data()), static_cast<size_t>(total));
        closesocket(cs);
    }

    SOCKET sock_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    std::atomic<bool> stop_flag_{false};
    std::atomic<bool> stopped_{false};
    std::thread accept_t_;
    std::mutex mu_;
    std::unordered_map<std::string, std::shared_ptr<BenchRoute>> routes_;
    std::mutex wmu_;
    std::vector<std::thread> workers_;
};

bool sequential_read_1m(unionfs_backends::BlockImagePort *port,
                        const std::vector<uint8_t> &expected,
                        double *out_ms) {
    constexpr size_t kChunk = 65536u;
    std::vector<uint8_t> buf(kChunk);
    const auto t0 = std::chrono::steady_clock::now();
    for (size_t off = 0; off < expected.size(); off += kChunk) {
        const size_t n = std::min(kChunk, expected.size() - off);
        if (!port->pread(buf.data(), n, off)) return false;
        if (std::memcmp(buf.data(), expected.data() + off, n) != 0) return false;
    }
    const auto t1 = std::chrono::steady_clock::now();
    *out_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return true;
}

void print_bench_row(const char *label,
                     double elapsed_ms,
                     const unionfs_backends::IoDiagnosticsSnapshot &s) {
    const double secs = std::max(elapsed_ms / 1000.0, 1e-6);
    const double mib_s = (static_cast<double>(s.logical_bytes_read) / (1024.0 * 1024.0)) / secs;
    std::printf("[BENCH] %-36s | %7.2f ms | %8.2f MiB/s | log=%llu backend=%llu amp=%.3fx hit=%.1f%% l1=%llu l2=%llu miss=%llu decomp=%llu (%.2f ms) http_req=%llu ra=%llu\n",
                label,
                elapsed_ms,
                mib_s,
                static_cast<unsigned long long>(s.logical_bytes_read),
                static_cast<unsigned long long>(s.backend_bytes_fetched),
                s.read_amplification(),
                s.cache_hit_rate() * 100.0,
                static_cast<unsigned long long>(s.l1_hits),
                static_cast<unsigned long long>(s.l2_hits),
                static_cast<unsigned long long>(s.misses),
                static_cast<unsigned long long>(s.decompressed_clusters),
                static_cast<double>(s.decompression_ns) / 1e6,
                static_cast<unsigned long long>(s.http_range_requests),
                static_cast<unsigned long long>(s.readahead_prefetched));
    std::fflush(stdout);
}

} // namespace

int main() {
    TestState st;
    auto &diag = unionfs_backends::global_io_diagnostics();

    // ----------------------------------------------------------------
    // 1. 8 线程 × 10,000 次无锁并发计数器精度 + 重入守卫测试
    // ----------------------------------------------------------------
    diag.reset();
    {
        constexpr int kThreads = 8;
        constexpr int kIters = 10000;
        std::vector<std::thread> ts;
        ts.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            ts.emplace_back([&diag]() {
                for (int i = 0; i < kIters; ++i) {
                    diag.record_logical_read(4096);
                    diag.record_backend_fetch(1024);
                    diag.record_l1_hit(1);
                    diag.record_l2_hit(1);
                    diag.record_miss(1);
                    diag.record_decompression(500, 1);
                    diag.record_http_range_fetch(512, false);
                }
            });
        }
        for (auto &th : ts) th.join();

        const auto snap = diag.snapshot();
        const uint64_t total_ops = static_cast<uint64_t>(kThreads) * kIters;
        st.check("8线程x10000无锁聚合器无丢数且数值精确",
                 snap.logical_bytes_read == total_ops * 4096ull &&
                 snap.backend_bytes_fetched == total_ops * 1024ull &&
                 snap.l1_hits == total_ops &&
                 snap.l2_hits == total_ops &&
                 snap.misses == total_ops &&
                 snap.decompressed_clusters == total_ops &&
                 snap.decompression_ns == total_ops * 500ull &&
                 snap.http_range_requests == total_ops &&
                 snap.http_bytes_downloaded == total_ops * 512ull &&
                 std::fabs(snap.read_amplification() - 0.25) < 1e-6 &&
                 std::fabs(snap.cache_hit_rate() - (2.0 / 3.0)) < 1e-6);
    }

    diag.reset();
    {
        {
            unionfs_backends::ScopedLogicalReadTracker outer;
            {
                unionfs_backends::ScopedLogicalReadTracker mid;
                {
                    unionfs_backends::ScopedLogicalReadTracker inner;
                    inner.commit(65536); // 内层不得计入
                    st.check("ScopedLogicalReadTracker 嵌套深度为 3",
                             unionfs_backends::ScopedLogicalReadTracker::current_depth() == 3u);
                }
                mid.commit(65536); // 中层也不得计入
            }
            outer.commit(4096); // 仅最外层计入
        }
        const auto snap = diag.snapshot();
        st.check("ScopedLogicalReadTracker 仅最外层提交 logical_bytes_read 且退出后深度归零",
                 snap.logical_bytes_read == 4096ull &&
                 unionfs_backends::ScopedLogicalReadTracker::current_depth() == 0u);
    }

    // 准备工作目录（唯一沙箱目录 + 退出清理）
    wchar_t tmp_buf[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp_buf);
    const std::wstring work_dir = std::wstring(tmp_buf) + L"fastfs_fa15_07_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    constexpr size_t kSize1M = 1024u * 1024u;
    const std::vector<uint8_t> payload_1m = make_compressible_payload(kSize1M);

    const std::wstring raw_path = work_dir + L"\\raw_1m.bin";
    const std::wstring qcow2_path = work_dir + L"\\comp_zlib_1m.qcow2";
    const std::wstring vhdx_path = work_dir + L"\\gpt_1m.vhdx";
    const std::wstring sparse_super_path = work_dir + L"\\super_1m.simg";
    const std::wstring http_l2_path = work_dir + L"\\http_l2.sparse";
    const std::wstring http_ra_l2_path = work_dir + L"\\http_ra_l2.sparse";

    const std::vector<uint8_t> qcow2_img = build_compressed_qcow2_zlib(payload_1m);
    const std::vector<uint8_t> gpt_disk = build_gpt_disk_1m(payload_1m);
    const std::vector<uint8_t> vhdx_img = build_vhdx(gpt_disk, 1048576u);
    const std::vector<uint8_t> super_raw = build_super_single_partition(payload_1m);
    const std::vector<uint8_t> super_simg = encode_android_sparse(super_raw);

    st.check("构造 1 MiB 原始/QCOW2-zlib/VHDX-GPT/Sparse-super 夹具",
             !qcow2_img.empty() && !vhdx_img.empty() && !super_simg.empty() &&
             write_all_bytes(raw_path, payload_1m) &&
             write_all_bytes(qcow2_path, qcow2_img) &&
             write_all_bytes(vhdx_path, vhdx_img) &&
             write_all_bytes(sparse_super_path, super_simg));

    // ----------------------------------------------------------------
    // 2. 压缩 QCOW2 (zlib) 解压耗时记录与 L1 命中/未命中 + 三路嵌套基准
    // ----------------------------------------------------------------
    double t_file_ms = 0.0, t_sparse_super_ms = 0.0, t_vhdx_gpt_ms = 0.0;
    double t_qcow2_cold_ms = 0.0, t_qcow2_hot_ms = 0.0;

    // 2A / 3.1: FileBlockImagePort (1 MiB)
    {
        auto file_port = std::make_unique<unionfs_backends::FileBlockImagePort>(raw_path, true);
        st.check("打开 FileBlockImagePort", file_port->is_open());
        diag.reset();
        const bool ok = sequential_read_1m(file_port.get(), payload_1m, &t_file_ms);
        const auto s = diag.snapshot();
        print_bench_row("File (1MiB seq)", t_file_ms, s);
        st.check("File 链指标精确 (amp=1.0)",
                 ok && s.logical_bytes_read == kSize1M &&
                 s.backend_bytes_fetched == kSize1M &&
                 std::fabs(s.read_amplification() - 1.0) < 1e-6);
    }

    // 3.2: AndroidSuper -> Sparse -> File (1 MiB userdata)
    {
        auto raw_p = std::make_unique<unionfs_backends::FileBlockImagePort>(sparse_super_path, true);
        auto sparse_p = std::make_unique<unionfs_backends::SparseBlockImagePort>(std::move(raw_p));
        auto super_p = unionfs_backends::AndroidSuperBlockImagePort::open_super_partition_by_name(
            std::move(sparse_p), "userdata");
        st.check("打开 AndroidSuper -> Sparse -> File 链", super_p && super_p->is_open());
        if (super_p && super_p->is_open()) {
            diag.reset();
            const bool ok = sequential_read_1m(super_p.get(), payload_1m, &t_sparse_super_ms);
            const auto s = diag.snapshot();
            print_bench_row("AndroidSuper->Sparse->File (1MiB)", t_sparse_super_ms, s);
            st.check("AndroidSuper->Sparse->File 零重复记账且 amp<=1.01",
                     ok && s.logical_bytes_read == kSize1M &&
                     s.backend_bytes_fetched == kSize1M);
        }
    }

    // 3.3: PartitionSlice -> GPT -> VHDX -> File (1 MiB GPT 分区)
    {
        auto raw_p = std::make_unique<unionfs_backends::FileBlockImagePort>(vhdx_path, true);
        auto vhdx_p = std::make_unique<unionfs_backends::VhdxBlockImagePort>(std::move(raw_p));
        auto slice_p = unionfs_backends::PartitionSliceBlockImagePort::open_partition(
            std::move(vhdx_p), 1u);
        st.check("打开 PartitionSlice -> GPT -> VHDX -> File 链", slice_p && slice_p->is_open());
        if (slice_p && slice_p->is_open()) {
            diag.reset();
            const bool ok = sequential_read_1m(slice_p.get(), payload_1m, &t_vhdx_gpt_ms);
            const auto s = diag.snapshot();
            print_bench_row("Slice->GPT->VHDX->File (1MiB)", t_vhdx_gpt_ms, s);
            st.check("VHDX->GPT->Slice 三层嵌套 logical_bytes_read 不翻倍 (==1MiB)",
                     ok && s.logical_bytes_read == kSize1M &&
                     s.backend_bytes_fetched == kSize1M &&
                     std::fabs(s.read_amplification() - 1.0) < 1e-6);
        }
    }

    // 2B / 3.4: Compressed QCOW2 (zlib, 16x64KiB 簇全压缩) 冷读 vs 热读
    {
        auto raw_p = std::make_unique<unionfs_backends::FileBlockImagePort>(qcow2_path, true);
        auto qcow_p = std::make_unique<unionfs_backends::Qcow2BlockImagePort>(std::move(raw_p));
        st.check("打开压缩 QCOW2-zlib 容器", qcow_p->is_open());

        diag.reset();
        const bool ok_cold = sequential_read_1m(qcow_p.get(), payload_1m, &t_qcow2_cold_ms);
        const auto s_cold = diag.snapshot();
        print_bench_row("QCOW2-zlib Cold (1MiB)", t_qcow2_cold_ms, s_cold);
        st.check("QCOW2-zlib 冷读记录 16 簇解压耗时且压缩减少物理读 (amp<1.0)",
                 ok_cold && s_cold.logical_bytes_read == kSize1M &&
                 s_cold.decompressed_clusters == 16ull &&
                 s_cold.decompression_ns > 0ull &&
                 s_cold.misses == 16ull &&
                 s_cold.l1_hits == 0ull &&
                 s_cold.backend_bytes_fetched < kSize1M &&
                 s_cold.read_amplification() < 1.0);

        diag.reset();
        const bool ok_hot = sequential_read_1m(qcow_p.get(), payload_1m, &t_qcow2_hot_ms);
        const auto s_hot = diag.snapshot();
        print_bench_row("QCOW2-zlib L1 Hot (1MiB)", t_qcow2_hot_ms, s_hot);
        st.check("QCOW2-zlib 热读 100% L1 命中且物理 IO 归零",
                 ok_hot && s_hot.logical_bytes_read == kSize1M &&
                 s_hot.l1_hits == 16ull &&
                 s_hot.misses == 0ull &&
                 s_hot.decompressed_clusters == 0ull &&
                 s_hot.backend_bytes_fetched == 0ull &&
                 std::fabs(s_hot.cache_hit_rate() - 1.0) < 1e-6 &&
                 s_hot.read_amplification() == 0.0);
    }

    // ----------------------------------------------------------------
    // 3.5: HttpRangeBlockImagePort (0ms Cold / L1 / L2 与 50ms RTT 并发预读)
    // ----------------------------------------------------------------
    BenchHttpServer srv;
    auto route = srv.add_route("/bench1m.bin", payload_1m);
    st.check("启动本地 HTTP Range 基准服务端", srv.start());
    const std::wstring http_url = srv.base_url() + L"/bench1m.bin";

    double t_http_cold_ms = 0.0, t_http_l1_ms = 0.0, t_http_l2_ms = 0.0, t_http_50ms_ms = 0.0;
    {
        unionfs_backends::HttpRangeOptions opt;
        opt.block_size = 65536u;
        opt.memory_cache_bytes = 4u * 1024u * 1024u;
        opt.sparse_cache_path = http_l2_path;
        opt.max_concurrent_requests = 1u;
        opt.readahead_blocks = 0u;
        opt.read_timeout_ms = 10000u;

        auto hp = std::make_unique<unionfs_backends::HttpRangeBlockImagePort>(http_url, opt);
        st.check("打开 HTTP Range 基准端口 (0ms RTT)", hp->is_open());

        diag.reset();
        const bool ok_cold = sequential_read_1m(hp.get(), payload_1m, &t_http_cold_ms);
        const auto s_cold = diag.snapshot();
        print_bench_row("HTTP 0ms Cold (64KiB blk)", t_http_cold_ms, s_cold);
        st.check("HTTP 0ms 冷读记录 16 次 Range miss 与 1 MiB 下载",
                 ok_cold && s_cold.logical_bytes_read == kSize1M &&
                 s_cold.misses == 16ull && s_cold.l1_hits == 0ull &&
                 s_cold.http_range_requests == 16ull &&
                 s_cold.http_bytes_downloaded == kSize1M);

        diag.reset();
        const bool ok_l1 = sequential_read_1m(hp.get(), payload_1m, &t_http_l1_ms);
        const auto s_l1 = diag.snapshot();
        print_bench_row("HTTP 0ms L1 Hot (1MiB)", t_http_l1_ms, s_l1);
        st.check("HTTP L1 命中率为 100% 且零网络请求",
                 ok_l1 && s_l1.logical_bytes_read == kSize1M &&
                 s_l1.l1_hits == 16ull && s_l1.misses == 0ull &&
                 s_l1.http_range_requests == 0ull &&
                 std::fabs(s_l1.cache_hit_rate() - 1.0) < 1e-6);
    }

    // L2 命中验证（重建端口仅冷 L1，复用已有稀疏 L2 文件）
    {
        unionfs_backends::HttpRangeOptions opt;
        opt.block_size = 65536u;
        opt.memory_cache_bytes = 4u * 1024u * 1024u;
        opt.sparse_cache_path = http_l2_path;
        opt.max_concurrent_requests = 1u;
        opt.readahead_blocks = 0u;
        opt.read_timeout_ms = 10000u;

        auto hp_l2 = std::make_unique<unionfs_backends::HttpRangeBlockImagePort>(http_url, opt);
        st.check("重开 HTTP Range 端口验证 L2 缓存命中", hp_l2->is_open());
        diag.reset();
        const bool ok_l2 = sequential_read_1m(hp_l2.get(), payload_1m, &t_http_l2_ms);
        const auto s_l2 = diag.snapshot();
        print_bench_row("HTTP 0ms L2 Disk Cache (1MiB)", t_http_l2_ms, s_l2);
        st.check("HTTP L2 缓存 16 次命中且零网络请求",
                 ok_l2 && s_l2.logical_bytes_read == kSize1M &&
                 s_l2.l2_hits == 16ull && s_l2.l1_hits == 0ull &&
                 s_l2.misses == 0ull && s_l2.http_range_requests == 0ull &&
                 std::fabs(s_l2.cache_hit_rate() - 1.0) < 1e-6);
    }

    // 50ms RTT 并发预读验证（16 块理论串行 >= 800ms，4 并发预读显著加速）
    route->delay_ms.store(50u);
    {
        unionfs_backends::HttpRangeOptions opt;
        opt.block_size = 65536u;
        opt.memory_cache_bytes = 4u * 1024u * 1024u;
        opt.sparse_cache_path = http_ra_l2_path;
        opt.max_concurrent_requests = 4u;
        opt.readahead_blocks = 4u;
        opt.read_timeout_ms = 10000u;

        auto hp_ra = std::make_unique<unionfs_backends::HttpRangeBlockImagePort>(http_url, opt);
        st.check("打开 HTTP Range 50ms RTT 并发预读端口", hp_ra->is_open());
        diag.reset();
        const bool ok_ra = sequential_read_1m(hp_ra.get(), payload_1m, &t_http_50ms_ms);
        const auto s_ra = diag.snapshot();
        print_bench_row("HTTP 50ms RTT Readahead x4", t_http_50ms_ms, s_ra);
        st.check("HTTP 50ms RTT 并发预读加速成立 (<650ms 且 readahead_prefetched>0)",
                 ok_ra && s_ra.logical_bytes_read == kSize1M &&
                 t_http_50ms_ms < 650.0 &&
                 s_ra.readahead_prefetched > 0ull);
    }
    srv.stop();

    // ----------------------------------------------------------------
    // 4. fastfs_ctrl_stats 与 fastfsctl / dwarfs-union --stats 端到端校验
    // ----------------------------------------------------------------
    {
        diag.reset();
        fastfs_ctrl_client_config cfg;
        fastfs_ctrl_client_config_init(&cfg);
        const std::wstring dir = exe_dir();
        std::string dir_utf8;
        const int utf8_len = WideCharToMultiByte(CP_UTF8, 0, dir.c_str(), -1, nullptr, 0, nullptr, nullptr);
        if (utf8_len > 1) {
            dir_utf8.resize(static_cast<size_t>(utf8_len - 1));
            WideCharToMultiByte(CP_UTF8, 0, dir.c_str(), -1, dir_utf8.data(), utf8_len, nullptr, nullptr);
        }
        cfg.plugins_dir_utf8 = dir_utf8.c_str();
        fastfs_ctrl_client *client = fastfs_ctrl_client_create(&cfg);
        st.check("创建 fastfs_ctrl_client", client != nullptr);

        if (client) {
            std::string vhdx_utf8;
            const int vlen = WideCharToMultiByte(CP_UTF8, 0, vhdx_path.c_str(), -1, nullptr, 0, nullptr, nullptr);
            if (vlen > 1) {
                vhdx_utf8.resize(static_cast<size_t>(vlen - 1));
                WideCharToMultiByte(CP_UTF8, 0, vhdx_path.c_str(), -1, vhdx_utf8.data(), vlen, nullptr, nullptr);
            }
            fastfs_ctrl_inspect_options iopt;
            fastfs_ctrl_inspect_options_init(&iopt);
            char *inspect_j = nullptr;
            const fastfs_ctrl_status_t ist = fastfs_ctrl_inspect(
                client, vhdx_utf8.c_str(), &iopt, &inspect_j);
            char *stats_j = nullptr;
            const fastfs_ctrl_status_t sst = fastfs_ctrl_stats(client, nullptr, &stats_j);
            const auto snap = diag.snapshot();
            const std::string expect_log = "\"logical_bytes_read\":" + std::to_string(snap.logical_bytes_read);
            st.check("fastfs_ctrl_stats 输出真实全局 I/O 计数器且非全零",
                     ist == FASTFS_CTRL_OK && inspect_j &&
                     sst == FASTFS_CTRL_OK && stats_j &&
                     snap.logical_bytes_read > 0ull &&
                     snap.backend_bytes_fetched > 0ull &&
                     std::strstr(stats_j, "\"io_counters_schema_version\":1") != nullptr &&
                     std::strstr(stats_j, expect_log.c_str()) != nullptr &&
                     std::strstr(stats_j, "\"cache_hit_rate\":") != nullptr &&
                     std::strstr(stats_j, "\"read_amplification\":") != nullptr);
            if (inspect_j) fastfs_ctrl_string_free(inspect_j);
            if (stats_j) fastfs_ctrl_string_free(stats_j);
            fastfs_ctrl_client_destroy(client);
        }
    }

    {
        const std::wstring dir = exe_dir();
        const std::wstring fastfsctl_exe = dir + L"\\fastfsctl.exe";
        const std::wstring dwarfs_exe = dir + L"\\dwarfs-union.exe";

        CliRunResult c_no_stats, c_stats_json, c_stats_txt, c_cmd_stats, d_stats_json, d_stats_txt;
        const bool r1 = run_cli_capture(fastfsctl_exe,
            L"inspect \"" + vhdx_path + L"\" --plugins-dir \"" + dir + L"\" --json", &c_no_stats);
        const bool r2 = run_cli_capture(fastfsctl_exe,
            L"inspect \"" + vhdx_path + L"\" --plugins-dir \"" + dir + L"\" --stats --json", &c_stats_json);
        const bool r3 = run_cli_capture(fastfsctl_exe,
            L"inspect \"" + vhdx_path + L"\" --plugins-dir \"" + dir + L"\" --stats", &c_stats_txt);
        const bool r4 = run_cli_capture(fastfsctl_exe,
            L"stats --plugins-dir \"" + dir + L"\"", &c_cmd_stats);
        const bool r5 = run_cli_capture(dwarfs_exe,
            L"inspect \"" + vhdx_path + L"\" --plugins-dir \"" + dir + L"\" --stats --json", &d_stats_json);
        const bool r6 = run_cli_capture(dwarfs_exe,
            L"inspect \"" + vhdx_path + L"\" --plugins-dir \"" + dir + L"\" --stats", &d_stats_txt);

        st.check("fastfsctl inspect 无 --stats 保持纯 JSON 契约，含 --stats 附带 io_counters",
                 r1 && r2 && c_no_stats.exit_code == 0 && c_stats_json.exit_code == 0 &&
                 c_no_stats.stdout_text.find("\"io_counters\"") == std::string::npos &&
                 c_stats_json.stdout_text.find("\"io_counters\":{") != std::string::npos &&
                 c_stats_json.stdout_text.find("\"logical_bytes_read\":") != std::string::npos);

        st.check("fastfsctl inspect --stats 文本摘要与 fastfsctl stats 人类可读输出",
                 r3 && r4 && c_stats_txt.exit_code == 0 && c_cmd_stats.exit_code == 0 &&
                 c_stats_txt.stdout_text.find("IO Diagnostics:") != std::string::npos &&
                 c_stats_txt.stdout_text.find("read_amplification") != std::string::npos &&
                 c_cmd_stats.stdout_text.find("IO Diagnostics:") != std::string::npos);

        st.check("dwarfs-union inspect --stats (JSON + 文本摘要) 端到端校验",
                 r5 && r6 && d_stats_json.exit_code == 0 && d_stats_txt.exit_code == 0 &&
                 d_stats_json.stdout_text.find("\"io_counters\":{") != std::string::npos &&
                 d_stats_txt.stdout_text.find("IO Diagnostics:") != std::string::npos);
    }

    remove_tree(work_dir);

    std::printf("\nTotal checks: %d, failures: %d\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
