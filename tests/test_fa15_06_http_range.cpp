/**
 * @file test_fa15_06_http_range.cpp
 *
 * FA15.06 远程 HTTP Range 生产级增强端到端测试：
 *   1. 100ms RTT 高延迟模拟：对比单线程无预读基线 vs 并发+顺序预读吞吐提升
 *   2. 自定义鉴权头、防 CRLF 注入、S3 预签名 Query、显式 HTTP 代理及 429/503 指数退避重试
 *   3. L2 NTFS 稀疏缓存 100% 完备性检验、局部缓存 fail-closed 与断网显式离线只读 ISO 挂载
 */

#include "backends/common/http_range_port.h"
#include "backends/common/partition_container.h"
#include "backends/iso/iso9660_fs.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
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

void wr16_both(uint8_t *p, uint16_t v) noexcept {
    wr16_le(p, v);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void wr32_both(uint8_t *p, uint32_t v) noexcept {
    wr32_le(p, v);
    p[4] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[5] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[6] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[7] = static_cast<uint8_t>(v & 0xFFu);
}

std::wstring exe_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".";
    std::wstring s(buf, n);
    const size_t pos = s.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"." : s.substr(0, pos);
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

std::vector<uint8_t> read_file_bytes(const std::wstring &path) {
    FILE *fp = _wfopen(path.c_str(), L"rb");
    if (!fp) return {};
    _fseeki64(fp, 0, SEEK_END);
    const long long sz = _ftelli64(fp);
    _fseeki64(fp, 0, SEEK_SET);
    std::vector<uint8_t> out;
    if (sz > 0) {
        out.resize(static_cast<size_t>(sz));
        if (std::fread(out.data(), 1, out.size(), fp) != out.size()) out.clear();
    }
    std::fclose(fp);
    return out;
}

// 构造跨多块的轻量 ISO 9660 镜像（4 × 64 KiB = 256 KiB，文件数据跨越块 1 与块 2）
std::vector<uint8_t> build_multi_block_iso(const std::string &payload) {
    constexpr uint32_t kSec = 2048u;
    constexpr uint32_t kTotalSecs = 128u; // 256 KiB
    std::vector<uint8_t> img(kTotalSecs * kSec, 0);

    uint8_t *pvd = img.data() + 16u * kSec;
    pvd[0] = 0x01;
    std::memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 0x01;
    std::memcpy(pvd + 40, "FA1506_OFFLINE                  ", 32);
    wr32_both(pvd + 80, kTotalSecs);
    wr16_both(pvd + 128, kSec);

    uint8_t *root = pvd + 156;
    root[0] = 34;
    wr32_both(root + 2, 18u);
    wr32_both(root + 10, kSec);
    root[25] = 0x02;
    wr16_both(root + 28, 1u);
    root[32] = 1;
    root[33] = 0;

    uint8_t *term = img.data() + 17u * kSec;
    term[0] = 0xFF;
    std::memcpy(term + 1, "CD001", 5);
    term[6] = 0x01;

    // File "HELLO.TXT;1" located at sector 40 (offset 80 KiB, spans into block 1 and block 2)
    uint8_t *dir = img.data() + 18u * kSec;
    size_t pos = 0;
    auto push_rec = [&](const char *fid, uint8_t fid_len, uint32_t lba, uint32_t sz, uint8_t flags) {
        const uint8_t rec_len = static_cast<uint8_t>(33u + fid_len + ((fid_len % 2 == 0) ? 1u : 0u));
        uint8_t *r = dir + pos;
        r[0] = rec_len;
        wr32_both(r + 2, lba);
        wr32_both(r + 10, sz);
        r[25] = flags;
        wr16_both(r + 28, 1u);
        r[32] = fid_len;
        std::memcpy(r + 33, fid, fid_len);
        pos += rec_len;
    };
    const char dot = 0x00, dotdot = 0x01;
    push_rec(&dot, 1, 18u, kSec, 0x02);
    push_rec(&dotdot, 1, 18u, kSec, 0x02);
    const char *fname = "OFFLINE.TXT;1";
    push_rec(fname, static_cast<uint8_t>(std::strlen(fname)), 40u, static_cast<uint32_t>(payload.size()), 0x00);

    std::memcpy(img.data() + 40u * kSec, payload.data(), payload.size());
    return img;
}

struct RouteConfig {
    std::vector<uint8_t> data;
    uint32_t delay_ms = 0;
    std::string required_auth;
    std::string required_custom_hdr;
    std::string required_query;
    std::vector<int> fail_statuses; // 前几次请求按顺序返回失败状态码（比如 503, 429）
    bool proxy_mode = false;        // 验证绝对 URI http://example.invalid/proxied.bin
    std::atomic<uint64_t> req_count{0};
    std::atomic<uint64_t> range_count{0};
};

class ProdHttpTestServer {
public:
    ProdHttpTestServer() {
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

    ~ProdHttpTestServer() { stop(); }

    std::shared_ptr<RouteConfig> add_route(const std::string &path,
                                           std::vector<uint8_t> data,
                                           uint32_t delay_ms = 0) {
        auto rc = std::make_shared<RouteConfig>();
        rc->data = std::move(data);
        rc->delay_ms = delay_ms;
        std::lock_guard<std::mutex> lk(mu_);
        routes_[path] = rc;
        return rc;
    }

    uint16_t port() const noexcept { return port_; }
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
        const std::string raw_target = line.substr(sp1 + 1, sp2 - sp1 - 1);
        std::string route_key = raw_target;
        std::string query;
        const size_t qpos = route_key.find('?');
        if (qpos != std::string::npos) {
            query = route_key.substr(qpos + 1);
            route_key.resize(qpos);
        }

        std::shared_ptr<RouteConfig> rc;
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

        const uint64_t seq = rc->req_count.fetch_add(1u);

        // 注入延迟模拟高 RTT（针对 Range GET 与 HEAD 生效）
        if (rc->delay_ms > 0 && method == "GET") {
            Sleep(rc->delay_ms);
        }

        // 检查查询参数（如 S3 Presigned Signature）
        if (!rc->required_query.empty() && query.find(rc->required_query) == std::string::npos) {
            const std::string r = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(cs, r.data(), r.size());
            closesocket(cs);
            return;
        }

        // 检查鉴权头与防注入头
        std::string req_low = req;
        for (char &c : req_low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (!rc->required_auth.empty() &&
            req.find(rc->required_auth) == std::string::npos) {
            const std::string r = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(cs, r.data(), r.size());
            closesocket(cs);
            return;
        }
        if (!rc->required_custom_hdr.empty() &&
            req.find(rc->required_custom_hdr) == std::string::npos) {
            const std::string r = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(cs, r.data(), r.size());
            closesocket(cs);
            return;
        }
        if (req.find("X-Evil-Header") != std::string::npos) {
            const std::string r = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(cs, r.data(), r.size());
            closesocket(cs);
            return;
        }

        // 故障注入序列（跳过 seq=0 的 HEAD，让 GET Range / Full GET 触发失败重试，也可覆盖 HEAD）
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (seq < rc->fail_statuses.size() && rc->fail_statuses[seq] > 0) {
                const int code = rc->fail_statuses[seq];
                const std::string r =
                    "HTTP/1.1 " + std::to_string(code) +
                    " Transient Error\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send_all(cs, r.data(), r.size());
                closesocket(cs);
                return;
            }
        }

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
            rc->range_count.fetch_add(1u);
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
    std::unordered_map<std::string, std::shared_ptr<RouteConfig>> routes_;
    std::mutex wmu_;
    std::vector<std::thread> workers_;
};

} // namespace

int main() {
    TestStats st;
    const std::wstring work_root = exe_dir() + L"\\test-work";
    CreateDirectoryW(work_root.c_str(), nullptr);
    const std::wstring wdir = work_root + L"\\fa15_06_" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(wdir.c_str(), nullptr);

    ProdHttpTestServer srv;
    st.check("启动本地生产特性 HTTP/Proxy 测试服务端", srv.start());
    const std::wstring base = srv.base_url();

    // ================================================================
    // 场景 1: 100ms RTT 高延迟模拟 — 并发 Range + 顺序预读吞吐对比
    // ================================================================
    {
        constexpr size_t kBlk = 65536u;
        constexpr size_t kNumBlks = 16u; // 1 MiB
        std::vector<uint8_t> big(kNumBlks * kBlk);
        for (size_t i = 0; i < big.size(); ++i) {
            big[i] = static_cast<uint8_t>((i * 131u + (i >> 8)) & 0xFFu);
        }
        srv.add_route("/rtt100.bin", big, 100u); // 每条 GET Range 延迟 100ms

        // 基线：单线程并发=1, 预读=0，顺序每次读 64 KiB 共 12 块 (768 KiB)
        unionfs_backends::HttpRangeOptions base_opts;
        base_opts.block_size = kBlk;
        base_opts.max_concurrent_requests = 1u;
        base_opts.readahead_blocks = 0u;
        unionfs_backends::HttpRangeBlockImagePort base_port(base + L"/rtt100.bin", base_opts);

        std::vector<uint8_t> got_base(12u * kBlk);
        const auto t0 = std::chrono::steady_clock::now();
        bool ok_base = base_port.is_open();
        for (size_t b = 0; ok_base && b < 12u; ++b) {
            ok_base = base_port.pread(got_base.data() + b * kBlk, kBlk, b * kBlk);
        }
        const auto t1 = std::chrono::steady_clock::now();
        const double base_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        // 增强：max_concurrent_requests=4, readahead_blocks=4
        unionfs_backends::HttpRangeOptions opt_enh;
        opt_enh.block_size = kBlk;
        opt_enh.max_concurrent_requests = 4u;
        opt_enh.readahead_blocks = 4u;
        unionfs_backends::HttpRangeBlockImagePort enh_port(base + L"/rtt100.bin", opt_enh);

        std::vector<uint8_t> got_enh(12u * kBlk);
        const auto t2 = std::chrono::steady_clock::now();
        bool ok_enh = enh_port.is_open();
        for (size_t b = 0; ok_enh && b < 12u; ++b) {
            ok_enh = enh_port.pread(got_enh.data() + b * kBlk, kBlk, b * kBlk);
        }
        const auto t3 = std::chrono::steady_clock::now();
        const double enh_ms = std::chrono::duration<double, std::milli>(t3 - t2).count();
        const auto es = enh_port.stats();

        // 额外测试单次大跨度 pread (4 块 = 256 KiB 尾部连续) 验证多块并行与并发峰值
        std::vector<uint8_t> multi_buf(4u * kBlk);
        const bool ok_multi = enh_port.pread(multi_buf.data(), multi_buf.size(), 12u * kBlk);
        const auto es2 = enh_port.stats();

        std::printf("  [BENCH 100ms RTT 768 KiB] baseline=%.1f ms (%.2f MB/s), enhanced=%.1f ms (%.2f MB/s), speedup=%.2fx, peak_conc=%u, readahead=%llu\n",
                    base_ms, (768.0 / 1024.0) / (base_ms / 1000.0),
                    enh_ms, (768.0 / 1024.0) / (enh_ms / 1000.0),
                    base_ms / std::max(enh_ms, 1.0),
                    es2.peak_concurrent_requests,
                    static_cast<unsigned long long>(es.readahead_blocks_fetched));

        st.check("场景1 基线与增强 768 KiB 顺序读取内容完全一致",
                 ok_base && ok_enh && ok_multi &&
                 std::memcmp(got_base.data(), big.data(), got_base.size()) == 0 &&
                 std::memcmp(got_enh.data(), big.data(), got_enh.size()) == 0 &&
                 std::memcmp(multi_buf.data(), big.data() + 12u * kBlk, multi_buf.size()) == 0);
        st.check("场景1 100ms RTT 下并发预读产生并发峰值 >= 2 且触发预读",
                 es2.peak_concurrent_requests >= 2u && es.readahead_blocks_fetched >= 1u);
        st.check("场景1 100ms RTT 下并发预读较单线程基线显著加速 (>= 1.8x)",
                 base_ms >= enh_ms * 1.8);
    }

    // ================================================================
    // 场景 2: 鉴权头、防 CRLF 注入、S3 Query、显式代理与指数退避重试
    // ================================================================
    {
        std::vector<uint8_t> auth_data(8192, 0x5A);
        auto r_auth = srv.add_route("/protected.bin", auth_data);
        r_auth->required_auth = "Authorization: Bearer secret-tok-123";
        r_auth->required_custom_hdr = "X-FastFS-Client: win64";

        // 2A. 缺鉴权头 401 快速失败（不重试）
        {
            unionfs_backends::HttpRangeOptions no_auth;
            no_auth.max_retries = 3u;
            unionfs_backends::HttpRangeBlockImagePort p_fail(base + L"/protected.bin", no_auth);
            st.check("场景2A 无鉴权头返回 401 时 fail-closed 且不触发无效重试",
                     !p_fail.is_open() && r_auth->req_count.load() == 1u);
        }

        // 2B. 带 Bearer 鉴权 + 含 CRLF 恶意头过滤后正常读取
        {
            unionfs_backends::HttpRangeOptions with_auth;
            with_auth.custom_headers = {
                {"Authorization", "Bearer secret-tok-123"},
                {"X-FastFS-Client", "win64"},
                {"X-Evil-Header", "bad\r\nInjected: 1"}
            };
            unionfs_backends::HttpRangeBlockImagePort p_ok(base + L"/protected.bin", with_auth);
            uint8_t got[64]{};
            st.check("场景2B 鉴权头成功鉴权且恶意 CRLF 头被过滤",
                     p_ok.is_open() && p_ok.pread(got, sizeof(got), 100u) && got[0] == 0x5A);
        }

        // 2C. S3 预签名 Query 透传
        {
            std::vector<uint8_t> s3_data(4096, 0x33);
            auto r_s3 = srv.add_route("/s3-bucket/image.bin", s3_data);
            r_s3->required_query = "X-Amz-Signature=deadbeef";
            unionfs_backends::HttpRangeBlockImagePort p_s3(
                base + L"/s3-bucket/image.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef");
            uint8_t got[16]{};
            st.check("场景2C S3 Presigned Query 在 HEAD 与 GET Range 中完整保留",
                     p_s3.is_open() && p_s3.pread(got, sizeof(got), 0) && got[0] == 0x33);
        }

        // 2D. 503 + 429 故障注入指数退避重试
        {
            std::vector<uint8_t> flaky_data(4096, 0x7E);
            auto r_flaky = srv.add_route("/flaky.bin", flaky_data);
            // seq 0 (HEAD)=200 OK; seq 1 (GET 1)=503; seq 2 (GET 2)=429; seq 3 (GET 3)=206
            r_flaky->fail_statuses = {0, 503, 429};

            unionfs_backends::HttpRangeOptions ropts;
            ropts.max_retries = 3u;
            ropts.retry_base_delay_ms = 20u;
            ropts.retry_max_delay_ms = 200u;
            unionfs_backends::HttpRangeBlockImagePort p_flaky(base + L"/flaky.bin", ropts);
            uint8_t got[32]{};
            const bool ok = p_flaky.is_open() && p_flaky.pread(got, sizeof(got), 0) && got[0] == 0x7E;
            const auto st_flaky = p_flaky.stats();
            st.check("场景2D 遇到 503+429 重试 2 次后恢复 206 成功",
                     ok && st_flaky.retry_attempts == 2u);
        }

        // 2E. 显式 HTTP 代理路由（http://example.invalid/proxied.bin -> 127.0.0.1:<port>）
        {
            std::vector<uint8_t> pdata(4096, 0x42);
            srv.add_route("http://example.invalid/proxied.bin", pdata);
            unionfs_backends::HttpRangeOptions popts;
            popts.proxy_url = L"http://127.0.0.1:" + std::to_wstring(srv.port());
            unionfs_backends::HttpRangeBlockImagePort p_prox(L"http://example.invalid/proxied.bin", popts);
            uint8_t got[16]{};
            st.check("场景2E 显式 proxy_url 经由 WinHTTP 代理成功读取",
                     p_prox.is_open() && p_prox.pread(got, sizeof(got), 0) && got[0] == 0x42);
        }

        // 2F. download_http_url_to_file 带鉴权头 + 503 重试落盘
        {
            std::vector<uint8_t> dl_data = {'F','A','1','5','.','0','6','_','D','L'};
            auto r_dl = srv.add_route("/dl.bin", dl_data);
            r_dl->required_auth = "Authorization: Bearer dl-tok";
            r_dl->fail_statuses = {503};
            unionfs_backends::HttpRangeOptions dl_opts;
            dl_opts.custom_headers = {{"Authorization", "Bearer dl-tok"}};
            dl_opts.max_retries = 2u;
            dl_opts.retry_base_delay_ms = 10u;

            const std::wstring dst = wdir + L"\\dl.bin";
            uint64_t written = 0;
            int hstat = 0;
            const bool ok = unionfs_backends::download_http_url_to_file(
                base + L"/dl.bin", dst, &written, nullptr, &hstat, &dl_opts);
            st.check("场景2F download_http_url_to_file 鉴权 + 503 重试落盘一致",
                     ok && hstat == 200 && written == dl_data.size() && read_file_bytes(dst) == dl_data);
        }
    }

    // ================================================================
    // 场景 3: L2 100% 完备性检测与断网显式离线只读降级挂载 ISO 9660
    // ================================================================
    {
        const std::string iso_payload = "FA15_06_OFFLINE_DEGRADED_ISO_READONLY_OK";
        const auto iso_bytes = build_multi_block_iso(iso_payload);
        srv.add_route("/offline_disk.iso", iso_bytes);
        const std::wstring cache_file = wdir + L"\\offline_iso.blk";

        // 3A. 局部预热（只读第 0 块）：未达 100% 完备
        {
            unionfs_backends::HttpRangeOptions p1_opts;
            p1_opts.block_size = 65536u;
            p1_opts.readahead_blocks = 0u;
            p1_opts.sparse_cache_path = cache_file;
            unionfs_backends::HttpRangeBlockImagePort p1(base + L"/offline_disk.iso", p1_opts);
            uint8_t tmp[16]{};
            st.check("场景3A 局部读 1 块后 is_l2_complete=false (1/4)",
                     p1.is_open() && p1.pread(tmp, sizeof(tmp), 0) && !p1.is_l2_complete());
        }
        uint64_t ts = 0, cb = 0, tb = 0;
        st.check("场景3A inspect_l2_cache_completeness 报告 1/4 非完备",
                 !unionfs_backends::HttpRangeBlockImagePort::inspect_l2_cache_completeness(
                     cache_file, &ts, &cb, &tb) &&
                 cb == 1u && tb == 4u && ts == iso_bytes.size());

        // 3B. 补全剩余 3 块使 L2 达到 100% 完备
        {
            unionfs_backends::HttpRangeOptions p2_opts;
            p2_opts.block_size = 65536u;
            p2_opts.sparse_cache_path = cache_file;
            unionfs_backends::HttpRangeBlockImagePort p2(base + L"/offline_disk.iso", p2_opts);
            std::vector<uint8_t> whole(iso_bytes.size());
            st.check("场景3B 全量预热 4/4 后 is_l2_complete=true",
                     p2.is_open() && p2.pread(whole.data(), whole.size(), 0) &&
                     whole == iso_bytes && p2.is_l2_complete());
        }
        st.check("场景3B inspect_l2_cache_completeness 报告 4/4 (100% 完备)",
                 unionfs_backends::HttpRangeBlockImagePort::inspect_l2_cache_completeness(
                     cache_file, &ts, &cb, &tb) && cb == 4u && tb == 4u);

        // 3C. 彻底停服断网后：默认必须拒绝，显式 allow_offline_cache_fallback=true 成功挂载读回
        srv.stop();

        {
            unionfs_backends::HttpRangeOptions no_off;
            no_off.block_size = 65536u;
            no_off.sparse_cache_path = cache_file;
            no_off.allow_offline_cache_fallback = false;
            no_off.max_retries = 0u;
            no_off.connect_timeout_ms = 500u;
            unionfs_backends::HttpRangeBlockImagePort p_refuse(base + L"/offline_disk.iso", no_off);
            st.check("场景3C 断网且未启用离线降级时 fail-closed 拒绝", !p_refuse.is_open());
        }

        {
            unionfs_backends::HttpRangeOptions off_opts;
            off_opts.block_size = 65536u;
            off_opts.sparse_cache_path = cache_file;
            off_opts.allow_offline_cache_fallback = true;
            off_opts.max_retries = 0u;
            off_opts.connect_timeout_ms = 300u;
            auto off_port = std::make_unique<unionfs_backends::HttpRangeBlockImagePort>(
                base + L"/offline_disk.iso", off_opts);
            const bool opened_offline = off_port->is_open() &&
                                        off_port->is_offline_mode() &&
                                        off_port->is_l2_complete();
            auto *raw_ptr = off_port.get();
            iso_backend::Iso9660Fs iso_fs(std::move(off_port));
            void *fh = nullptr;
            char fbuf[128]{};
            size_t fbr = 0;
            const bool read_ok = iso_fs.is_loaded() &&
                                 iso_fs.open("OFFLINE.TXT", false, &fh) == 0 &&
                                 iso_fs.read(fh, fbuf, sizeof(fbuf), 0, &fbr) == 0 &&
                                 std::string(fbuf, fbr) == iso_payload;
            if (fh) iso_fs.close(fh);
            (void)raw_ptr;
            st.check("场景3C 断网后 L2 100% 完备显式离线降级挂载 ISO9660 读回完全一致",
                     opened_offline && read_ok);
        }
    }

    remove_tree(wdir);

    std::printf("test_fa15_06_http_range: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
