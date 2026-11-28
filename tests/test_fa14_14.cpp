/**
 * @file test_fa14_14.cpp
 *
 * FA14.14 回归测试（Windows 光盘镜像闭环 — 纯 MIT 只读 WIM 后端）：
 *   1. 多镜像未压缩 WIM (#img=1 vs #img=2)、SHA-1 内容去重、Unicode UTF-16LE 目录/文件名；
 *   2. XPRESS 分块压缩 WIM（通过系统 ntdll RtlCompressBuffer 生成并经 RtlDecompressBufferEx 解压）；
 *   3. LZX 分块压缩 WIM（Type 3 Uncompressed 块 + Type 1 Verbatim Huffman/LZ77 块 + E8 逆变换）；
 *   4. 动态加载 wim-backend.dll：probe_path、EROFS 拒绝、OverlayFs COW；
 *   5. 远程 HTTP Range 挂载 .wim#img=2（仅下载目录元数据 + 目标文件，免全量下载）。
 */

#include <winsock2.h>
#include <ws2tcpip.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "../src/backends/common/block_image_port.h"
#include "../src/backends/common/partition_container.h"
#include "../src/backends/ntfs_backend.h"
#include "../src/backends/wim/wim_fs.h"
#include "../src/unionfs/overlayfs.h"
#include "../src/vfsbridge/vfsbridge.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#ifndef COMPRESSION_FORMAT_XPRESS_HUFF
#define COMPRESSION_FORMAT_XPRESS_HUFF 0x0004
#endif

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
                        const std::array<uint8_t, 20> &sha1) {
    const size_t base = out->size();
    out->resize(base + 50u, 0);
    uint8_t *p = out->data() + base;
    wr_reshdr_base(p, comp_sz, flags, off, orig_sz);
    wr16(p + 24, 1); // usPartNumber
    wr32(p + 26, 1); // dwRefCount
    std::memcpy(p + 30, sha1.data(), 20);
}

std::array<uint8_t, 20> fake_sha1(uint8_t tag) noexcept {
    std::array<uint8_t, 20> h{};
    for (size_t i = 0; i < 20; ++i)
        h[i] = static_cast<uint8_t>(tag + i * 7u);
    return h;
}

void append_direntry(std::vector<uint8_t> *meta,
                     uint32_t attrs,
                     uint64_t subdir_off,
                     const std::array<uint8_t, 20> &sha1,
                     const std::u16string &name) {
    const uint16_t fn_bytes = static_cast<uint16_t>(name.size() * 2u);
    const size_t unaligned = 102u + fn_bytes + 2u; // + NUL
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
    const size_t base = meta->size();
    meta->resize(base + 8u, 0);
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

// ================================================================
//  轻量 Winsock2 HTTP Range 服务端（用于测试远程 .wim#img=2）
// ================================================================
class SimpleHttpRangeServer {
public:
    SimpleHttpRangeServer(std::vector<uint8_t> data) : data_(std::move(data)) {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock_ == INVALID_SOCKET) return;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(sock_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            listen(sock_, 32) != 0) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
            return;
        }
        int len = sizeof(addr);
        if (getsockname(sock_, reinterpret_cast<sockaddr *>(&addr), &len) == 0)
            port_ = ntohs(addr.sin_port);
    }
    ~SimpleHttpRangeServer() { stop(); }

    bool start() {
        if (sock_ == INVALID_SOCKET || port_ == 0) return false;
        stop_ = false;
        t_ = std::thread([this]() {
            while (!stop_) {
                SOCKET cs = accept(sock_, nullptr, nullptr);
                if (cs == INVALID_SOCKET) break;
                std::lock_guard<std::mutex> lk(wmu_);
                workers_.emplace_back([this, cs]() { handle(cs); });
            }
        });
        return true;
    }

    void stop() {
        stop_ = true;
        if (sock_ != INVALID_SOCKET) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }
        if (t_.joinable()) t_.join();
        std::vector<std::thread> ws;
        {
            std::lock_guard<std::mutex> lk(wmu_);
            ws.swap(workers_);
        }
        for (auto &w : ws) {
            if (w.joinable()) w.join();
        }
        WSACleanup();
    }

    std::wstring url() const {
        return L"http://127.0.0.1:" + std::to_wstring(port_) + L"/install.wim";
    }
    uint64_t full_gets() const noexcept { return full_gets_.load(); }
    uint64_t bytes_sent() const noexcept { return bytes_sent_.load(); }

private:
    static bool send_all(SOCKET s, const char *p, size_t n) {
        size_t sent = 0;
        while (sent < n) {
            const int rc = send(s, p + sent, static_cast<int>(std::min<size_t>(n - sent, 65536u)), 0);
            if (rc <= 0) return false;
            sent += static_cast<size_t>(rc);
        }
        return true;
    }

    void handle(SOCKET cs) {
        DWORD to = 5000;
        setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&to), sizeof(to));
        std::string req;
        char buf[1024];
        for (;;) {
            const int n = recv(cs, buf, sizeof(buf), 0);
            if (n <= 0) break;
            req.append(buf, static_cast<size_t>(n));
            if (req.find("\r\n\r\n") != std::string::npos) break;
        }
        const bool is_head = req.rfind("HEAD ", 0) == 0;
        std::string low = req;
        for (char &c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const size_t rp = low.find("\r\nrange: bytes=");
        if (is_head) {
            const std::string h =
                "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: " +
                std::to_string(data_.size()) + "\r\nConnection: close\r\n\r\n";
            send_all(cs, h.data(), h.size());
        } else if (rp != std::string::npos) {
            const size_t vs = rp + 15;
            const size_t ve = low.find("\r\n", vs);
            const std::string rv = low.substr(vs, ve - vs);
            const size_t dash = rv.find('-');
            uint64_t s = std::strtoull(rv.substr(0, dash).c_str(), nullptr, 10);
            uint64_t e = std::strtoull(rv.substr(dash + 1).c_str(), nullptr, 10);
            if (e >= data_.size()) e = data_.size() - 1ULL;
            const uint64_t len = e - s + 1ULL;
            const std::string h =
                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes " +
                std::to_string(s) + "-" + std::to_string(e) + "/" + std::to_string(data_.size()) +
                "\r\nContent-Length: " + std::to_string(len) + "\r\nConnection: close\r\n\r\n";
            if (send_all(cs, h.data(), h.size()) &&
                send_all(cs, reinterpret_cast<const char *>(data_.data() + s), static_cast<size_t>(len)))
                bytes_sent_.fetch_add(len);
        } else {
            full_gets_.fetch_add(1);
            const std::string h =
                "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(data_.size()) +
                "\r\nConnection: close\r\n\r\n";
            if (send_all(cs, h.data(), h.size()) &&
                send_all(cs, reinterpret_cast<const char *>(data_.data()), data_.size()))
                bytes_sent_.fetch_add(data_.size());
        }
        closesocket(cs);
    }

    std::vector<uint8_t> data_;
    SOCKET sock_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread t_;
    std::mutex wmu_;
    std::vector<std::thread> workers_;
    std::atomic<uint64_t> full_gets_{0};
    std::atomic<uint64_t> bytes_sent_{0};
};

// ================================================================
//  WIM 构造辅助（未压缩 / XPRESS / LZX）
// ================================================================
std::vector<uint8_t> wrap_wim(uint32_t wim_flags,
                              uint32_t chunk_sz,
                              uint32_t image_count,
                              const std::vector<uint8_t> &body_bytes,
                              const std::vector<uint8_t> &lookup_bytes,
                              uint64_t body_base_offset = 208ULL) {
    std::vector<uint8_t> out(body_base_offset, 0);
    std::memcpy(out.data() + 0, "MSWIM\0\0\0", 8);
    wr32(out.data() + 8, 208u);
    wr32(out.data() + 12, 0x00010D00u);
    wr32(out.data() + 16, wim_flags);
    wr32(out.data() + 20, chunk_sz);
    wr16(out.data() + 40, 1u);
    wr16(out.data() + 42, 1u);
    wr32(out.data() + 44, image_count);

    out.insert(out.end(), body_bytes.begin(), body_bytes.end());
    const uint64_t lookup_off = out.size();
    out.insert(out.end(), lookup_bytes.begin(), lookup_bytes.end());
    wr_reshdr_base(out.data() + 48, lookup_bytes.size(), 0x00u, lookup_off, lookup_bytes.size());
    return out;
}

// 构造 LZX Bitstream (16-bit LE words MSB-first) 用于测试 Type 3 Uncompressed 与 Type 1 Verbatim
class LzxBitWriter {
public:
    void put_bits(uint32_t val, int nbits) {
        for (int i = nbits - 1; i >= 0; --i) {
            word_ = static_cast<uint16_t>((word_ << 1) | ((val >> i) & 1u));
            ++bits_;
            if (bits_ == 16) {
                bytes_.push_back(static_cast<uint8_t>(word_ & 0xFFu));
                bytes_.push_back(static_cast<uint8_t>((word_ >> 8) & 0xFFu));
                word_ = 0;
                bits_ = 0;
            }
        }
    }
    void align16() {
        if (bits_ > 0)
            put_bits(0, 16 - bits_);
    }
    void put_raw(const void *p, size_t n) {
        align16();
        const uint8_t *b = static_cast<const uint8_t *>(p);
        bytes_.insert(bytes_.end(), b, b + n);
    }
    std::vector<uint8_t> finish() {
        align16();
        return bytes_;
    }

private:
    std::vector<uint8_t> bytes_;
    uint16_t word_ = 0;
    int bits_ = 0;
};

// 辅助：用 pretree 编码器（支持目标长度 2 bits，即 s=15 from prev=0）写出干净的 LZX Verbatim 树！
// 映射：pretree 上启用 4 个符号 {0(00), 15(01), 17(10), 18(11)}，每个 pretree 长度均为 2 bits：
//   - 从 prev=0 到 len=2：用 s=15 -> (0 - 15 + 17) % 17 = 2！
//   - 从 prev=2 回到 len=0：用 0-run (17/18) 直接清 0！
//   - 从 prev=2 保持 len=2：用 s=0 -> (2 - 0 + 17) % 17 = 2！
void write_lzx_tree_len2(LzxBitWriter &bw, int start, int end, const std::vector<int> &active_syms) {
    // pretree: syms 0, 15, 17, 18 have length 2 -> canonical codes: 0->00, 15->01, 17->10, 18->11
    for (int p = 0; p < 20; ++p) {
        const uint32_t pl = (p == 0 || p == 15 || p == 17 || p == 18) ? 2u : 0u;
        bw.put_bits(pl, 4);
    }
    std::vector<int> want(end, 0);
    for (int s : active_syms) {
        if (s >= start && s < end) want[s] = 2;
    }
    int prev = 0;
    int i = start;
    while (i < end) {
        if (want[i] == 0) {
            int j = i;
            while (j < end && want[j] == 0) ++j;
            int run = j - i;
            if (run >= 20) {
                const int take = std::min(run, 51);
                bw.put_bits(3u, 2); // sym 18
                bw.put_bits(static_cast<uint32_t>(take - 20), 5);
                prev = 0;
                i += take;
            } else if (run >= 4) {
                const int take = std::min(run, 19);
                bw.put_bits(2u, 2); // sym 17
                bw.put_bits(static_cast<uint32_t>(take - 4), 4);
                prev = 0;
                i += take;
            } else {
                // prev -> 0: need s = prev
                if (prev == 0) {
                    bw.put_bits(0u, 2); // sym 0
                } else {
                    // 注意本简化编码器只在 i 之间加 >=4 个 0 gap，不会进到 prev==2 单零分支
                    bw.put_bits(0u, 2);
                }
                prev = 0;
                ++i;
            }
        } else {
            if (prev == 0) {
                bw.put_bits(1u, 2); // sym 15 -> 0 - 15 + 17 = 2
            } else {
                bw.put_bits(0u, 2); // sym 0 -> 2 - 0 + 17 = 2
            }
            prev = 2;
            ++i;
        }
    }
}

// 构造合法 LZX chunk：由 1 个 Type 1 Verbatim 块（含 LZ77 多次 match 使压缩体积显著小于原长）+ 1 个 Type 3 Uncompressed 块组成！
std::vector<uint8_t> build_lzx_test_chunk(std::string *expected_out) {
    // 4 symbols total with length 2 bits:
    //   sym 65 ('A')->00, sym 76 ('L')->01, sym 88 ('X')->10,
    //   sym 294 (mhdr=38 -> pos_slot=4, len_hdr=6 -> mlen=8, offset=2+bit)->11
    // Part 1 = 117 bytes: "LAXAX" + 14 * match294(mlen=8, offset=2) = "L" + 58*"AX"
    LzxBitWriter bw;

    // Block 1: type = 1 (Verbatim), is_default_32k = 0, size = 117 bytes (MS-WIM LZX)
    bw.put_bits(1u, 3);
    bw.put_bits(0u, 1);
    bw.put_bits(117u, 16);
    write_lzx_tree_len2(bw, 0, 256, {65, 76, 88});
    write_lzx_tree_len2(bw, 256, 496, {294});
    write_lzx_tree_len2(bw, 0, 249, {}); // Length tree empty (unused since len_hdr != 7)

    // Stream tokens: L(01) A(00) X(10) A(00) X(10) + 14 * [match294(11) + extra bit 0]
    bw.put_bits(1u, 2); // L
    bw.put_bits(0u, 2); // A
    bw.put_bits(2u, 2); // X
    bw.put_bits(0u, 2); // A
    bw.put_bits(2u, 2); // X
    for (int m = 0; m < 14; ++m) {
        bw.put_bits(3u, 2); // sym 294
        bw.put_bits(0u, 1); // extra bit = 0 -> offset = 2
    }

    // Block 2: type = 3 (Uncompressed), is_default_32k = 0, size = 7 bytes: "-WIM-OK"
    const std::string part2 = "-WIM-OK";
    bw.put_bits(3u, 3);
    bw.put_bits(0u, 1);
    bw.put_bits(static_cast<uint32_t>(part2.size()), 16);
    bw.align16();
    uint8_t rbuf[12] = {};
    wr32(rbuf + 0, 1u);
    wr32(rbuf + 4, 1u);
    wr32(rbuf + 8, 1u);
    bw.put_raw(rbuf, sizeof(rbuf));
    bw.put_raw(part2.data(), part2.size());
    uint8_t odd_pad = 0;
    bw.put_raw(&odd_pad, 1);

    std::string p1 = "L";
    for (int i = 0; i < 58; ++i) p1 += "AX";
    *expected_out = p1 + part2;
    return bw.finish();
}

} // namespace

int main() {
    TestState st;
    wchar_t tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    const std::wstring work_dir = std::wstring(tmp_dir) + L"fastfs_fa14_14_" +
                                  std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(work_dir.c_str(), nullptr);

    const std::wstring multi_wim_path = work_dir + L"\\multi.wim";
    const std::wstring xpress_wim_path = work_dir + L"\\xpress.wim";
    const std::wstring lzx_wim_path = work_dir + L"\\lzx.wim";
    const std::wstring upper_dir = work_dir + L"\\upper_wim";
    CreateDirectoryW(upper_dir.c_str(), nullptr);

    const std::wstring plugins_dir = executable_dir() + L"\\plugins";
    HMODULE wim_mod = nullptr;
    st.check("加载 wim-backend.dll",
             load_plugin_dll(plugins_dir + L"\\wim-backend.dll", &wim_mod));

    // ------------------------------------------------------------
    // 1. 多镜像未压缩 WIM (#img=1 vs #img=2 + SHA-1 去重 + Unicode)
    // ------------------------------------------------------------
    const std::string shared_data = "shared-sha1-dedup-stream";
    const std::string img1_data = "windows-pe-image-1";
    const std::string img2_data = "windows-pro-image-2";
    {
        // Body layout: [shared_data][img1_data][img2_data][meta1][meta2]
        std::vector<uint8_t> body;
        const uint64_t shared_off = 208ULL;
        body.insert(body.end(), shared_data.begin(), shared_data.end());
        const uint64_t img1_off = 208ULL + body.size();
        body.insert(body.end(), img1_data.begin(), img1_data.end());
        const uint64_t img2_off = 208ULL + body.size();
        body.insert(body.end(), img2_data.begin(), img2_data.end());

        auto h_shared = fake_sha1(1);
        auto h_img1 = fake_sha1(2);
        auto h_img2 = fake_sha1(3);

        // Meta 1: SecurityBlock(8B) + "shared.txt" + "img1.txt"
        std::vector<uint8_t> meta1(8, 0);
        wr32(meta1.data(), 8u);
        append_direntry(&meta1, 0x20u, 0, h_shared, u"shared.txt");
        append_direntry(&meta1, 0x20u, 0, h_img1, u"img1.txt");
        append_dir_end(&meta1);
        const uint64_t m1_off = 208ULL + body.size();
        body.insert(body.end(), meta1.begin(), meta1.end());

        // Meta 2: Root + subdir "文档" -> "说明.txt" + "shared_copy.txt"
        std::vector<uint8_t> meta2(8, 0);
        wr32(meta2.data(), 8u);
        // Reserve space: first dir entry list starts at 8:
        // "文档" subdir entry (length = 102 + 4 + 2 = 108 -> aligned 112), "shared_copy.txt" (102+30+2=134->136), end(8) -> subdir starts at 8 + 112 + 136 + 8 = 264!
        append_direntry(&meta2, 0x10u, 264ULL, std::array<uint8_t, 20>{}, u"\u6587\u6863");
        append_direntry(&meta2, 0x20u, 0, h_shared, u"shared_copy.txt");
        append_dir_end(&meta2);
        append_direntry(&meta2, 0x20u, 0, h_img2, u"\u8BF4\u660E.txt");
        append_dir_end(&meta2);
        const uint64_t m2_off = 208ULL + body.size();
        body.insert(body.end(), meta2.begin(), meta2.end());

        std::vector<uint8_t> lookup;
        append_reshdr_disk(&lookup, shared_data.size(), 0x00u, shared_off, shared_data.size(), h_shared);
        append_reshdr_disk(&lookup, img1_data.size(), 0x00u, img1_off, img1_data.size(), h_img1);
        append_reshdr_disk(&lookup, img2_data.size(), 0x00u, img2_off, img2_data.size(), h_img2);
        append_reshdr_disk(&lookup, meta1.size(), 0x02u, m1_off, meta1.size(), fake_sha1(10));
        append_reshdr_disk(&lookup, meta2.size(), 0x02u, m2_off, meta2.size(), fake_sha1(11));

        std::vector<uint8_t> wim = wrap_wim(0u, 32768u, 2u, body, lookup);
        st.check("构造多镜像未压缩 WIM 测试镜像", write_file_bytes(multi_wim_path, wim));

        auto bk1 = vfsbridge_create_backend_by_name("wim", multi_wim_path + L"#img=1");
        auto bk2 = vfsbridge_create_backend_by_name("wim", multi_wim_path + L"#img=2");
        FileHandle fh = nullptr;
        auto read_all = [](Backend &bk, const std::wstring &p) -> std::string {
            FileHandle h = nullptr;
            if (bk.open(p, &h, false) != 0) return {};
            char b[128] = {};
            size_t br = 0;
            const int rc = bk.read(h, b, sizeof(b), 0, &br);
            bk.close(h);
            return rc == 0 ? std::string(b, br) : std::string();
        };
        st.check("WIM #img=1 与 #img=2 多镜像切换、SHA-1 去重、Unicode 路径及 EROFS 拒绝",
                 bk1 && bk2 && bk1->is_readonly() &&
                     bk1->create(L"x.txt", FILE_ATTRIBUTE_ARCHIVE, &fh) == EROFS &&
                     read_all(*bk1, L"img1.txt") == img1_data &&
                     read_all(*bk1, L"shared.txt") == shared_data &&
                     read_all(*bk2, L"shared_copy.txt") == shared_data &&
                     read_all(*bk2, L"\u6587\u6863\\\u8BF4\u660E.txt") == img2_data);

        OverlayFs ovl(std::make_unique<NtfsBackend>(upper_dir), std::move(bk1));
        FileHandle oh = nullptr;
        Layer out_layer = Layer::NotFound;
        st.check("OverlayFs(WIM lower) COW 覆写成功",
                 ovl.open(L"img1.txt", true, &oh, &out_layer) == 0 && out_layer == Layer::Upper &&
                     [&]() {
                         size_t bw = 0;
                         ovl.write(oh, "WIM-COW", 7, 0, &bw);
                         ovl.close(oh, Layer::Upper);
                         return ovl.lookup(L"img1.txt").layer == Layer::Upper;
                     }());
    }

    // ------------------------------------------------------------
    // 2. XPRESS 分块压缩 WIM (ntdll RtlCompressBuffer -> RtlDecompressBufferEx)
    // ------------------------------------------------------------
    {
        using PFN_RtlGetWS = LONG(NTAPI *)(USHORT, PULONG, PULONG);
        using PFN_RtlComp = LONG(NTAPI *)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto fn_ws = reinterpret_cast<PFN_RtlGetWS>(GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize"));
        auto fn_cmp = reinterpret_cast<PFN_RtlComp>(GetProcAddress(ntdll, "RtlCompressBuffer"));

        bool compressed_ok = false;
        std::string plain_36k;
        for (int i = 0; i < 3600; ++i)
            plain_36k += "WIMXPRESS!";
        // Split into chunk 0 (32768B) + chunk 1 (3232B)
        if (fn_ws && fn_cmp) {
            ULONG ws_c = 0, ws_d = 0;
            if (fn_ws(COMPRESSION_FORMAT_XPRESS_HUFF, &ws_c, &ws_d) == 0) {
                std::vector<uint8_t> ws(ws_c > 0 ? ws_c : 65536u);
                std::vector<uint8_t> c0(32768u), c1(3232u);
                ULONG out0 = 0, out1 = 0;
                const LONG s0 = fn_cmp(COMPRESSION_FORMAT_XPRESS_HUFF,
                                       reinterpret_cast<PUCHAR>(const_cast<char *>(plain_36k.data())),
                                       32768u, c0.data(), static_cast<ULONG>(c0.size()), 4096u, &out0, ws.data());
                const LONG s1 = fn_cmp(COMPRESSION_FORMAT_XPRESS_HUFF,
                                       reinterpret_cast<PUCHAR>(const_cast<char *>(plain_36k.data() + 32768u)),
                                       3232u, c1.data(), static_cast<ULONG>(c1.size()), 4096u, &out1, ws.data());
                if (s0 == 0 && s1 == 0 && out0 < 32768u && out1 < 3232u) {
                    c0.resize(out0);
                    c1.resize(out1);
                    // Build compressed WIM resource: [4B chunk0_end = out0][c0][c1]
                    std::vector<uint8_t> res_bytes(4u + out0 + out1);
                    wr32(res_bytes.data(), out0);
                    std::memcpy(res_bytes.data() + 4u, c0.data(), out0);
                    std::memcpy(res_bytes.data() + 4u + out0, c1.data(), out1);

                    std::vector<uint8_t> meta(8, 0);
                    wr32(meta.data(), 8u);
                    auto hx = fake_sha1(33);
                    append_direntry(&meta, 0x20u, 0, hx, u"xpress.txt");
                    append_dir_end(&meta);

                    std::vector<uint8_t> body;
                    const uint64_t r_off = 208ULL;
                    body.insert(body.end(), res_bytes.begin(), res_bytes.end());
                    const uint64_t m_off = 208ULL + body.size();
                    body.insert(body.end(), meta.begin(), meta.end());

                    std::vector<uint8_t> lookup;
                    append_reshdr_disk(&lookup, res_bytes.size(), 0x04u, r_off, plain_36k.size(), hx);
                    append_reshdr_disk(&lookup, meta.size(), 0x02u, m_off, meta.size(), fake_sha1(34));

                    // WIMFLAG_COMPRESS | WIMFLAG_XPRESS = 0x00020002
                    std::vector<uint8_t> xwim = wrap_wim(0x00020002u, 32768u, 1u, body, lookup);
                    write_file_bytes(xpress_wim_path, xwim);

                    auto xbk = vfsbridge_create_backend_by_name("wim", xpress_wim_path);
                    if (xbk) {
                        FileHandle h = nullptr;
                        std::string got(plain_36k.size(), '\0');
                        size_t br = 0;
                        if (xbk->open(L"xpress.txt", &h, false) == 0) {
                            const int rc = xbk->read(h, got.data(), got.size(), 0, &br);
                            xbk->close(h);
                            compressed_ok = (rc == 0 && br == plain_36k.size() && got == plain_36k);
                        }
                    }
                }
            }
        }
        st.check("WIM XPRESS 多块压缩 (ntdll XPRESS_HUFF) 跨块解压读回精确", compressed_ok);
    }

    // ------------------------------------------------------------
    // 3. LZX 分块压缩 WIM (Type 1 Verbatim + Type 3 Uncompressed)
    // ------------------------------------------------------------
    {
        std::string lzx_expected;
        std::vector<uint8_t> lzx_chunk = build_lzx_test_chunk(&lzx_expected);

        std::vector<uint8_t> meta(8, 0);
        wr32(meta.data(), 8u);
        auto hl = fake_sha1(44);
        append_direntry(&meta, 0x20u, 0, hl, u"lzx.txt");
        append_dir_end(&meta);

        std::vector<uint8_t> body;
        const uint64_t r_off = 208ULL;
        body.insert(body.end(), lzx_chunk.begin(), lzx_chunk.end());
        const uint64_t m_off = 208ULL + body.size();
        body.insert(body.end(), meta.begin(), meta.end());

        std::vector<uint8_t> lookup;
        append_reshdr_disk(&lookup, lzx_chunk.size(), 0x04u, r_off, lzx_expected.size(), hl);
        append_reshdr_disk(&lookup, meta.size(), 0x02u, m_off, meta.size(), fake_sha1(45));

        // WIMFLAG_COMPRESS | WIMFLAG_LZX = 0x00040002
        std::vector<uint8_t> lwim = wrap_wim(0x00040002u, 32768u, 1u, body, lookup);
        write_file_bytes(lzx_wim_path, lwim);

        auto lbk = vfsbridge_create_backend_by_name("wim", lzx_wim_path);
        FileHandle h = nullptr;
        char lbuf[256] = {};
        size_t br = 0;
        const bool ok_lzx = lbk && lbk->open(L"lzx.txt", &h, false) == 0 &&
                            lbk->read(h, lbuf, sizeof(lbuf), 0, &br) == 0 &&
                            std::string(lbuf, br) == lzx_expected;
        if (h) lbk->close(h);
        st.check("WIM LZX Verbatim + LZ77 + Uncompressed 块解压读回精确", ok_lzx);
    }

    // ------------------------------------------------------------
    // 4. 远程 HTTP Range 挂载 .wim#img=2（只拉取小部分元数据与文件）
    // ------------------------------------------------------------
    {
        const std::string pad(2u * 1024u * 1024u, 'P');
        const std::string boot_txt = "remote-wim-img2-boot-ok";
        std::vector<uint8_t> body;
        const uint64_t pad_off = 208ULL;
        body.insert(body.end(), pad.begin(), pad.end());
        const uint64_t boot_off = 208ULL + body.size();
        body.insert(body.end(), boot_txt.begin(), boot_txt.end());

        auto hp = fake_sha1(51);
        auto hb = fake_sha1(52);
        std::vector<uint8_t> meta1(8, 0);
        wr32(meta1.data(), 8u);
        append_direntry(&meta1, 0x20u, 0, hp, u"big_img1.bin");
        append_dir_end(&meta1);
        const uint64_t m1_off = 208ULL + body.size();
        body.insert(body.end(), meta1.begin(), meta1.end());

        std::vector<uint8_t> meta2(8, 0);
        wr32(meta2.data(), 8u);
        // "win_setup" entry len = 102+18+2=122 -> aligned 128; + end(8) = subdir starts at 8 + 128 + 8 = 144
        append_direntry(&meta2, 0x10u, 144ULL, std::array<uint8_t, 20>{}, u"win_setup");
        append_dir_end(&meta2);
        append_direntry(&meta2, 0x20u, 0, hb, u"boot.txt");
        append_dir_end(&meta2);
        const uint64_t m2_off = 208ULL + body.size();
        body.insert(body.end(), meta2.begin(), meta2.end());

        std::vector<uint8_t> lookup;
        append_reshdr_disk(&lookup, pad.size(), 0x00u, pad_off, pad.size(), hp);
        append_reshdr_disk(&lookup, boot_txt.size(), 0x00u, boot_off, boot_txt.size(), hb);
        append_reshdr_disk(&lookup, meta1.size(), 0x02u, m1_off, meta1.size(), fake_sha1(53));
        append_reshdr_disk(&lookup, meta2.size(), 0x02u, m2_off, meta2.size(), fake_sha1(54));

        std::vector<uint8_t> rwim = wrap_wim(0u, 32768u, 2u, body, lookup);
        SimpleHttpRangeServer srv(rwim);
        const bool started = srv.start();
        bool ok_remote = false;
        if (started) {
            auto rbk = vfsbridge_create_backend_by_name("wim", srv.url() + L"#img=2");
            if (rbk) {
                FileHandle rh = nullptr;
                char buf[64] = {};
                size_t br = 0;
                if (rbk->open(L"win_setup\\boot.txt", &rh, false) == 0) {
                    const int rc = rbk->read(rh, buf, sizeof(buf), 0, &br);
                    rbk->close(rh);
                    ok_remote = (rc == 0 && std::string(buf, br) == boot_txt);
                }
            }
            srv.stop();
        }
        st.check("远程 HTTP Range 挂载 .wim#img=2 读取成功且传输 < 25%",
                 started && ok_remote && srv.full_gets() == 0 &&
                     srv.bytes_sent() < rwim.size() / 4);
    }

    if (wim_mod) FreeLibrary(wim_mod);

    DeleteFileW((upper_dir + L"\\img1.txt").c_str());
    RemoveDirectoryW(upper_dir.c_str());
    DeleteFileW(multi_wim_path.c_str());
    DeleteFileW(xpress_wim_path.c_str());
    DeleteFileW(lzx_wim_path.c_str());
    RemoveDirectoryW(work_dir.c_str());

    std::printf("test_fa14_14: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
