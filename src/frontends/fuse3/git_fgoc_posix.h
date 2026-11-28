/**
 * @file git_fgoc_posix.h
 *
 * FA12 LNX-6：POSIX / Linux 节点级共享 Git 只读对象缓存（FGOC v1）协议、
 * Fail-Open 客户端、磁盘 LRU 存储与同 UID Unix Domain Socket 服务端（MIT）。
 *
 * 设计约束：
 *   - 纯 C++17 / POSIX header-only，零 <windows.h>、零 GPL/libarchive 依赖；
 *   - 线协议字节级对齐 Windows 侧 src/backends/git_shared_cache.h（FGOC v1）；
 *   - 不依赖 OpenSSL/Bcrypt，内置 FIPS 180-4 SHA-1 / SHA-256；
 *   - 严守 Alpine musl 128 KiB 线程栈上限：大缓冲一律使用 std::vector 堆分配；
 *   - Fail-open：UDS/缓存不可用或 SHA-1 校验失败时自动回退本地 GitLowerSource L0。
 */

#pragma once

#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace plyfs_fuse::fgoc {

// ------------------------------------------------------------------
// FGOC v1 二进制线协议常量与编解码（与 git_shared_cache.h 一致）
// ------------------------------------------------------------------

inline constexpr char kFgocMagic[4] = {'F', 'G', 'O', 'C'};
inline constexpr uint32_t kFgocVersion = 1u;
inline constexpr std::size_t kFgocHeaderBytes = 24u;
inline constexpr std::size_t kFgocMaxBodyBytes = 64u * 1024u * 1024u;
inline constexpr std::size_t kFgocStatReplyBytes = 80u;

enum class FgocOp : uint32_t {
    Get = 1,
    Put = 2,
    Stat = 3,
    Ping = 4,
    Shutdown = 5,
    Sweep = 6,
};

enum class FgocStatus : uint32_t {
    Ok = 0,
    NotFound = 1,
    IoError = 2,
    BadRequest = 3,
    NoSpace = 4,
    QuotaExceeded = 5,
};

struct FgocHeader {
    uint32_t version = kFgocVersion;
    uint32_t code = 0; // 请求为 FgocOp，响应为 FgocStatus
    uint32_t body_len = 0;
    uint64_t request_id = 0;
};

struct FgocStatReply {
    uint64_t total_bytes = 0;
    uint64_t repo_bytes = 0;
    uint64_t quota_bytes = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t puts = 0;
    uint64_t put_dedup = 0;
    uint64_t corrupt_evictions = 0;
    uint64_t lru_evictions = 0;
    uint32_t file_count = 0;
    uint32_t repo_file_count = 0;
};

inline void fgoc_put_u32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

inline uint32_t fgoc_get_u32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void fgoc_put_u64(uint8_t *p, uint64_t v) {
    fgoc_put_u32(p, static_cast<uint32_t>(v & 0xffffffffull));
    fgoc_put_u32(p + 4, static_cast<uint32_t>((v >> 32) & 0xffffffffull));
}

inline uint64_t fgoc_get_u64(const uint8_t *p) {
    return static_cast<uint64_t>(fgoc_get_u32(p)) |
           (static_cast<uint64_t>(fgoc_get_u32(p + 4)) << 32);
}

inline void fgoc_encode_header(const FgocHeader &h, uint8_t out[kFgocHeaderBytes]) {
    std::memcpy(out, kFgocMagic, 4);
    fgoc_put_u32(out + 4, h.version);
    fgoc_put_u32(out + 8, h.code);
    fgoc_put_u32(out + 12, h.body_len);
    fgoc_put_u64(out + 16, h.request_id);
}

inline bool fgoc_decode_header(const uint8_t in[kFgocHeaderBytes], FgocHeader *out) {
    if (std::memcmp(in, kFgocMagic, 4) != 0) return false;
    out->version = fgoc_get_u32(in + 4);
    out->code = fgoc_get_u32(in + 8);
    out->body_len = fgoc_get_u32(in + 12);
    out->request_id = fgoc_get_u64(in + 16);
    return out->version == kFgocVersion && out->body_len <= kFgocMaxBodyBytes;
}

inline void fgoc_encode_stat_reply(const FgocStatReply &st, uint8_t out[kFgocStatReplyBytes]) {
    fgoc_put_u64(out + 0, st.total_bytes);
    fgoc_put_u64(out + 8, st.repo_bytes);
    fgoc_put_u64(out + 16, st.quota_bytes);
    fgoc_put_u64(out + 24, st.hits);
    fgoc_put_u64(out + 32, st.misses);
    fgoc_put_u64(out + 40, st.puts);
    fgoc_put_u64(out + 48, st.put_dedup);
    fgoc_put_u64(out + 56, st.corrupt_evictions);
    fgoc_put_u64(out + 64, st.lru_evictions);
    fgoc_put_u32(out + 72, st.file_count);
    fgoc_put_u32(out + 76, st.repo_file_count);
}

inline bool fgoc_decode_stat_reply(const uint8_t *in, std::size_t len, FgocStatReply *out) {
    if (len < kFgocStatReplyBytes) return false;
    out->total_bytes = fgoc_get_u64(in + 0);
    out->repo_bytes = fgoc_get_u64(in + 8);
    out->quota_bytes = fgoc_get_u64(in + 16);
    out->hits = fgoc_get_u64(in + 24);
    out->misses = fgoc_get_u64(in + 32);
    out->puts = fgoc_get_u64(in + 40);
    out->put_dedup = fgoc_get_u64(in + 48);
    out->corrupt_evictions = fgoc_get_u64(in + 56);
    out->lru_evictions = fgoc_get_u64(in + 64);
    out->file_count = fgoc_get_u32(in + 72);
    out->repo_file_count = fgoc_get_u32(in + 76);
    return true;
}

// ------------------------------------------------------------------
// 纯 C++ FIPS 180-4 SHA-1 / SHA-256
// ------------------------------------------------------------------

namespace detail {

inline uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

inline std::string bytes_to_hex_lower(const uint8_t *b, std::size_t n) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        s.push_back(kHex[(b[i] >> 4) & 0xfu]);
        s.push_back(kHex[b[i] & 0xfu]);
    }
    return s;
}

class Sha1Hasher {
public:
    void update(const uint8_t *data, std::size_t len) {
        total_bits_ += static_cast<uint64_t>(len) * 8ull;
        std::size_t i = 0;
        if (buf_len_ > 0) {
            while (i < len && buf_len_ < 64u) {
                buf_[buf_len_++] = data[i++];
            }
            if (buf_len_ == 64u) {
                compress(buf_);
                buf_len_ = 0;
            }
        }
        while (i + 64u <= len) {
            compress(data + i);
            i += 64u;
        }
        while (i < len) {
            buf_[buf_len_++] = data[i++];
        }
    }

    std::string finish_hex() {
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56u) {
            while (buf_len_ < 64u) buf_[buf_len_++] = 0;
            compress(buf_);
            buf_len_ = 0;
        }
        while (buf_len_ < 56u) buf_[buf_len_++] = 0;
        for (int s = 56; s >= 0; s -= 8) {
            buf_[buf_len_++] = static_cast<uint8_t>((total_bits_ >> s) & 0xffu);
        }
        compress(buf_);
        uint8_t digest[20];
        for (int i = 0; i < 5; ++i) {
            digest[i * 4 + 0] = static_cast<uint8_t>((h_[i] >> 24) & 0xffu);
            digest[i * 4 + 1] = static_cast<uint8_t>((h_[i] >> 16) & 0xffu);
            digest[i * 4 + 2] = static_cast<uint8_t>((h_[i] >> 8) & 0xffu);
            digest[i * 4 + 3] = static_cast<uint8_t>(h_[i] & 0xffu);
        }
        return bytes_to_hex_lower(digest, 20);
    }

private:
    void compress(const uint8_t block[64]) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 80; ++i) {
            w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f = 0, k = 0;
            if (i < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            const uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl32(b, 30);
            b = a;
            a = temp;
        }
        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
    }

    uint32_t h_[5] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
    };
    uint8_t buf_[64]{};
    std::size_t buf_len_ = 0;
    uint64_t total_bits_ = 0;
};

class Sha256Hasher {
public:
    void update(const uint8_t *data, std::size_t len) {
        total_bits_ += static_cast<uint64_t>(len) * 8ull;
        std::size_t i = 0;
        if (buf_len_ > 0) {
            while (i < len && buf_len_ < 64u) {
                buf_[buf_len_++] = data[i++];
            }
            if (buf_len_ == 64u) {
                compress(buf_);
                buf_len_ = 0;
            }
        }
        while (i + 64u <= len) {
            compress(data + i);
            i += 64u;
        }
        while (i < len) {
            buf_[buf_len_++] = data[i++];
        }
    }

    std::string finish_hex() {
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56u) {
            while (buf_len_ < 64u) buf_[buf_len_++] = 0;
            compress(buf_);
            buf_len_ = 0;
        }
        while (buf_len_ < 56u) buf_[buf_len_++] = 0;
        for (int s = 56; s >= 0; s -= 8) {
            buf_[buf_len_++] = static_cast<uint8_t>((total_bits_ >> s) & 0xffu);
        }
        compress(buf_);
        uint8_t digest[32];
        for (int i = 0; i < 8; ++i) {
            digest[i * 4 + 0] = static_cast<uint8_t>((h_[i] >> 24) & 0xffu);
            digest[i * 4 + 1] = static_cast<uint8_t>((h_[i] >> 16) & 0xffu);
            digest[i * 4 + 2] = static_cast<uint8_t>((h_[i] >> 8) & 0xffu);
            digest[i * 4 + 3] = static_cast<uint8_t>(h_[i] & 0xffu);
        }
        return bytes_to_hex_lower(digest, 32);
    }

private:
    void compress(const uint8_t block[64]) {
        static constexpr uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
        h_[5] += f;
        h_[6] += g;
        h_[7] += h;
    }

    uint32_t h_[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t buf_[64]{};
    std::size_t buf_len_ = 0;
    uint64_t total_bits_ = 0;
};

} // namespace detail

inline bool fgoc_is_hex_len(const std::string &s, std::size_t len) {
    if (s.size() != len) return false;
    for (unsigned char c : s) {
        const bool ok = (c >= '0' && c <= '9') ||
                        (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

inline std::string fgoc_lower_ascii(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline std::string fgoc_sha256_hex(const uint8_t *data, std::size_t len) {
    detail::Sha256Hasher h;
    if (len > 0) h.update(data, len);
    return h.finish_hex();
}

inline std::string fgoc_git_blob_sha1_hex(const uint8_t *data, std::size_t len) {
    detail::Sha1Hasher h;
    const std::string hdr = "blob " + std::to_string(len) + '\0';
    h.update(reinterpret_cast<const uint8_t *>(hdr.data()), hdr.size());
    if (len > 0) h.update(data, len);
    return h.finish_hex();
}

inline bool fgoc_verify_git_blob_sha1(const std::string &expected_hex40,
                                      const uint8_t *data,
                                      std::size_t len) {
    if (!fgoc_is_hex_len(expected_hex40, 40)) return false;
    return fgoc_git_blob_sha1_hex(data, len) == fgoc_lower_ascii(expected_hex40);
}

inline std::string fgoc_canonicalize_posix_path(const std::string &p) {
    if (p.empty()) return "";
    char resolved[4096];
    if (::realpath(p.c_str(), resolved)) {
        return std::string(resolved);
    }
    std::string out = p;
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    return out;
}

inline std::string fgoc_compute_repo_key(const std::string &objects_dir) {
    std::string canon = fgoc_canonicalize_posix_path(objects_dir);
    if (canon.empty()) canon = objects_dir;
    const std::string full = fgoc_sha256_hex(
        reinterpret_cast<const uint8_t *>(canon.data()), canon.size());
    return full.substr(0, 32);
}

// ------------------------------------------------------------------
// 默认路径解析 & Socket 辅助
// ------------------------------------------------------------------

inline std::string fgoc_default_sock_path() {
    const char *env = std::getenv("FASTGIT_OBJECT_CACHE_SOCK");
    if (env && env[0]) return std::string(env);
    const std::string uid = std::to_string(static_cast<unsigned long>(::geteuid()));
    const char *xdg_rt = std::getenv("XDG_RUNTIME_DIR");
    if (xdg_rt && xdg_rt[0] == '/') {
        std::string d(xdg_rt);
        while (d.size() > 1 && d.back() == '/') d.pop_back();
        return d + "/fastgit-object-cache-" + uid + ".sock";
    }
    return "/tmp/fastgit-object-cache-" + uid + ".sock";
}

inline std::string fgoc_default_cache_dir() {
    const char *env = std::getenv("FASTGIT_OBJECT_CACHE_DIR");
    if (env && env[0]) return std::string(env);
    const char *xdg_cache = std::getenv("XDG_CACHE_HOME");
    if (xdg_cache && xdg_cache[0] == '/') {
        std::string d(xdg_cache);
        while (d.size() > 1 && d.back() == '/') d.pop_back();
        return d + "/fastgit/git";
    }
    const char *home = std::getenv("HOME");
    if (home && home[0] == '/') {
        std::string d(home);
        while (d.size() > 1 && d.back() == '/') d.pop_back();
        return d + "/.cache/fastgit/git";
    }
    const std::string uid = std::to_string(static_cast<unsigned long>(::geteuid()));
    return "/tmp/fastgit-cache-" + uid + "/git";
}

inline bool fgoc_is_socket_present(const std::string &sock_path) {
    struct stat st{};
    if (::lstat(sock_path.c_str(), &st) != 0) return false;
    return S_ISSOCK(st.st_mode);
}

inline bool fgoc_set_sock_timeouts(int fd, int timeout_ms) {
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    const bool r_ok =
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0;
    const bool s_ok =
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
    return r_ok && s_ok;
}

inline bool fgoc_posix_write_exact(int fd, const uint8_t *data, std::size_t len) {
    std::size_t off = 0;
    while (off < len) {
#ifdef MSG_NOSIGNAL
        const ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
#else
        const ssize_t n = ::write(fd, data + off, len - off);
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

inline bool fgoc_posix_read_exact(int fd, uint8_t *data, std::size_t len) {
    std::size_t off = 0;
    while (off < len) {
        const ssize_t n = ::read(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

inline int fgoc_connect_uds(const std::string &sock_path, int timeout_ms) {
    struct sockaddr_un addr{};
    if (sock_path.empty() || sock_path.size() >= sizeof(addr.sun_path)) {
        return -1;
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    fgoc_set_sock_timeouts(fd, timeout_ms);
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size());
    if (::connect(fd, reinterpret_cast<const struct sockaddr *>(&addr),
                  sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
#ifdef SO_PEERCRED
    struct ucred cred{};
    socklen_t clen = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0) {
        if (cred.uid != ::geteuid()) {
            ::close(fd);
            return -1;
        }
    }
#endif
    return fd;
}

inline bool fgoc_rpc_call(const std::string &sock_path,
                          FgocOp op,
                          const std::vector<uint8_t> &req_body,
                          FgocStatus *status_out,
                          std::vector<uint8_t> *resp_body_out,
                          int timeout_ms = 2000) {
    if (req_body.size() > kFgocMaxBodyBytes) return false;
    const int fd = fgoc_connect_uds(sock_path, timeout_ms);
    if (fd < 0) return false;

    static std::atomic<uint64_t> g_req_id{1};
    FgocHeader req{};
    req.version = kFgocVersion;
    req.code = static_cast<uint32_t>(op);
    req.body_len = static_cast<uint32_t>(req_body.size());
    req.request_id = g_req_id.fetch_add(1, std::memory_order_relaxed);
    uint8_t hdr_buf[kFgocHeaderBytes]{};
    fgoc_encode_header(req, hdr_buf);

    bool ok = fgoc_posix_write_exact(fd, hdr_buf, kFgocHeaderBytes);
    if (ok && !req_body.empty()) {
        ok = fgoc_posix_write_exact(fd, req_body.data(), req_body.size());
    }
    uint8_t resp_hdr[kFgocHeaderBytes]{};
    if (ok) ok = fgoc_posix_read_exact(fd, resp_hdr, kFgocHeaderBytes);
    FgocHeader rh{};
    if (ok) ok = fgoc_decode_header(resp_hdr, &rh);
    if (ok && rh.request_id != req.request_id) ok = false;
    if (ok && resp_body_out) {
        resp_body_out->resize(rh.body_len);
        if (rh.body_len > 0) {
            ok = fgoc_posix_read_exact(fd, resp_body_out->data(), rh.body_len);
        }
    } else if (ok && rh.body_len > 0) {
        std::vector<uint8_t> scratch(rh.body_len);
        ok = fgoc_posix_read_exact(fd, scratch.data(), rh.body_len);
    }
    ::close(fd);
    if (!ok) return false;
    if (status_out) *status_out = static_cast<FgocStatus>(rh.code);
    return true;
}

// ------------------------------------------------------------------
// Fail-Open POSIX 客户端（供 GitLowerSource 调用）
// ------------------------------------------------------------------

class PosixFgocClient {
public:
    PosixFgocClient() = default;

    void init_from_env() {
        const char *dis = std::getenv("FASTGIT_OBJECT_CACHE_DISABLE");
        if (dis && std::strcmp(dis, "1") == 0) {
            enabled_ = false;
            return;
        }
        const char *explicit_sock = std::getenv("FASTGIT_OBJECT_CACHE_SOCK");
        if (explicit_sock && explicit_sock[0]) {
            sock_path_ = explicit_sock;
            enabled_ = true;
            return;
        }
        const std::string def = fgoc_default_sock_path();
        if (fgoc_is_socket_present(def)) {
            sock_path_ = def;
            enabled_ = true;
            return;
        }
        enabled_ = false;
    }

    bool enabled() const noexcept { return enabled_; }
    const std::string &sock_path() const noexcept { return sock_path_; }

    bool get(const std::string &repo_key,
             const std::string &sha_hex,
             std::vector<uint8_t> *out) {
        if (!enabled_ || !out || repo_key.size() > 64 || sha_hex.size() > 64) {
            return false;
        }
        if (is_tripped()) return false;

        std::vector<uint8_t> body;
        body.reserve(2 + repo_key.size() + sha_hex.size());
        body.push_back(static_cast<uint8_t>(repo_key.size()));
        body.insert(body.end(), repo_key.begin(), repo_key.end());
        body.push_back(static_cast<uint8_t>(sha_hex.size()));
        body.insert(body.end(), sha_hex.begin(), sha_hex.end());

        FgocStatus st = FgocStatus::IoError;
        std::vector<uint8_t> resp;
        if (!fgoc_rpc_call(sock_path_, FgocOp::Get, body, &st, &resp, 2000)) {
            record_error();
            return false;
        }
        if (st == FgocStatus::NotFound) {
            reset_errors();
            return false;
        }
        if (st != FgocStatus::Ok) {
            record_error();
            return false;
        }
        if (!fgoc_verify_git_blob_sha1(sha_hex, resp.data(), resp.size())) {
            record_error();
            return false;
        }
        reset_errors();
        *out = std::move(resp);
        return true;
    }

    bool put(const std::string &repo_key,
             const std::string &sha_hex,
             const uint8_t *data,
             std::size_t len) {
        if (!enabled_ || repo_key.size() > 64 || sha_hex.size() > 64) {
            return false;
        }
        if (len > kFgocMaxBodyBytes - 256u) return false;
        if (is_tripped()) return false;

        std::vector<uint8_t> body;
        body.reserve(2 + repo_key.size() + sha_hex.size() + len);
        body.push_back(static_cast<uint8_t>(repo_key.size()));
        body.insert(body.end(), repo_key.begin(), repo_key.end());
        body.push_back(static_cast<uint8_t>(sha_hex.size()));
        body.insert(body.end(), sha_hex.begin(), sha_hex.end());
        if (len > 0 && data) {
            body.insert(body.end(), data, data + len);
        }

        FgocStatus st = FgocStatus::IoError;
        if (!fgoc_rpc_call(sock_path_, FgocOp::Put, body, &st, nullptr, 2000)) {
            record_error();
            return false;
        }
        if (st == FgocStatus::Ok || st == FgocStatus::QuotaExceeded ||
            st == FgocStatus::NoSpace) {
            reset_errors();
            return st == FgocStatus::Ok;
        }
        record_error();
        return false;
    }

private:
    bool is_tripped() const {
        const int64_t until = trip_until_ms_.load(std::memory_order_acquire);
        if (until == 0) return false;
        return now_ms() < until;
    }

    void reset_errors() {
        consecutive_errors_.store(0, std::memory_order_release);
        trip_until_ms_.store(0, std::memory_order_release);
    }

    void record_error() {
        const uint32_t n =
            consecutive_errors_.fetch_add(1, std::memory_order_acq_rel) + 1;
        if (n >= 5u) {
            trip_until_ms_.store(now_ms() + 30000ll, std::memory_order_release);
        }
    }

    static int64_t now_ms() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }

    bool enabled_ = false;
    std::string sock_path_;
    std::atomic<uint32_t> consecutive_errors_{0};
    std::atomic<int64_t> trip_until_ms_{0};
};

// ------------------------------------------------------------------
// 管理面 RPC 便捷包装（cache-status / cache-stop / ping）
// ------------------------------------------------------------------

inline bool fgoc_posix_ping(const std::string &sock_path, uint32_t *ver_out) {
    FgocStatus st = FgocStatus::IoError;
    std::vector<uint8_t> resp;
    if (!fgoc_rpc_call(sock_path, FgocOp::Ping, {}, &st, &resp, 2000) ||
        st != FgocStatus::Ok || resp.size() < 4) {
        return false;
    }
    if (ver_out) *ver_out = fgoc_get_u32(resp.data());
    return true;
}

inline bool fgoc_posix_stat(const std::string &sock_path,
                            const std::string &repo_key,
                            FgocStatReply *out) {
    if (!out || repo_key.size() > 64) return false;
    std::vector<uint8_t> body;
    body.push_back(static_cast<uint8_t>(repo_key.size()));
    body.insert(body.end(), repo_key.begin(), repo_key.end());
    FgocStatus st = FgocStatus::IoError;
    std::vector<uint8_t> resp;
    if (!fgoc_rpc_call(sock_path, FgocOp::Stat, body, &st, &resp, 2000) ||
        st != FgocStatus::Ok) {
        return false;
    }
    return fgoc_decode_stat_reply(resp.data(), resp.size(), out);
}

inline bool fgoc_posix_shutdown(const std::string &sock_path) {
    FgocStatus st = FgocStatus::IoError;
    return fgoc_rpc_call(sock_path, FgocOp::Shutdown, {}, &st, nullptr, 3000) &&
           st == FgocStatus::Ok;
}

// ------------------------------------------------------------------
// POSIX 磁盘共享对象缓存引擎（PosixSharedObjectCacheStore）
// ------------------------------------------------------------------

class PosixSharedObjectCacheStore {
public:
    bool open(const std::string &cache_dir,
              uint64_t budget_bytes,
              std::string *err_out = nullptr) {
        std::lock_guard<std::mutex> lk(mu_);
        lru_.clear();
        index_.clear();
        partitions_.clear();
        total_bytes_ = 0;

        if (!ensure_dir_recursive(cache_dir, 0700)) {
            if (err_out) *err_out = "failed creating cache_dir: " + cache_dir;
            return false;
        }
        cache_dir_ = fgoc_canonicalize_posix_path(cache_dir);
        if (cache_dir_.empty()) cache_dir_ = cache_dir;
        objects_dir_ = cache_dir_ + "/objects";
        tmp_dir_ = cache_dir_ + "/tmp";
        if (!ensure_dir_recursive(objects_dir_, 0700) ||
            !ensure_dir_recursive(tmp_dir_, 0700)) {
            if (err_out) *err_out = "failed creating objects/tmp under cache_dir";
            return false;
        }
        budget_bytes_ = (budget_bytes == 0) ? (256ull * 1024ull * 1024ull) : budget_bytes;

        clean_tmp_dir_locked();
        scan_existing_locked();
        enforce_budget_locked(0, "");
        save_usage_json_locked();
        open_ok_ = true;
        return true;
    }

    FgocStatus get(const std::string &repo_key,
                   const std::string &sha_hex,
                   std::vector<uint8_t> *out) {
        if (!out || !fgoc_is_hex_len(repo_key, 32) ||
            !fgoc_is_hex_len(sha_hex, 40)) {
            return FgocStatus::BadRequest;
        }
        const std::string rk = fgoc_lower_ascii(repo_key);
        const std::string sha = fgoc_lower_ascii(sha_hex);
        const std::string key = rk + ":" + sha;

        std::string obj_path;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!open_ok_) return FgocStatus::IoError;
            auto it = index_.find(key);
            if (it == index_.end()) {
                ++misses_;
                return FgocStatus::NotFound;
            }
            obj_path = it->second->path;
        }

        std::vector<uint8_t> bytes;
        if (!read_regular_nofollow(obj_path, &bytes)) {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = index_.find(key);
            if (it != index_.end()) remove_item_locked(it->second);
            ++misses_;
            return FgocStatus::NotFound;
        }

        if (!fgoc_verify_git_blob_sha1(sha, bytes.data(), bytes.size())) {
            safe_unlink_under_cache(obj_path);
            std::lock_guard<std::mutex> lk(mu_);
            auto it = index_.find(key);
            if (it != index_.end()) remove_item_locked(it->second);
            ++corrupt_evictions_;
            ++misses_;
            return FgocStatus::NotFound;
        }

        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = index_.find(key);
            if (it != index_.end()) {
                it->second->last_access_sec = unix_now();
                lru_.splice(lru_.begin(), lru_, it->second);
                auto pit = partitions_.find(rk);
                if (pit != partitions_.end()) {
                    pit->second.last_access_sec = it->second->last_access_sec;
                }
            }
            ++hits_;
        }
        *out = std::move(bytes);
        return FgocStatus::Ok;
    }

    FgocStatus put(const std::string &repo_key,
                   const std::string &sha_hex,
                   const uint8_t *data,
                   std::size_t len) {
        if (!fgoc_is_hex_len(repo_key, 32) || !fgoc_is_hex_len(sha_hex, 40)) {
            return FgocStatus::BadRequest;
        }
        if (len > kFgocMaxBodyBytes) return FgocStatus::BadRequest;
        const std::string rk = fgoc_lower_ascii(repo_key);
        const std::string sha = fgoc_lower_ascii(sha_hex);

        if (!fgoc_verify_git_blob_sha1(sha, data, len)) {
            return FgocStatus::BadRequest;
        }

        const std::string key = rk + ":" + sha;
        const std::string rk_dir = objects_dir_ + "/" + rk.substr(0, 2) + "/" + rk;
        const std::string fan_dir = rk_dir + "/" + sha.substr(0, 2);
        const std::string final_path = fan_dir + "/" + sha.substr(2);

        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!open_ok_) return FgocStatus::IoError;
            auto it = index_.find(key);
            if (it != index_.end()) {
                it->second->last_access_sec = unix_now();
                lru_.splice(lru_.begin(), lru_, it->second);
                ++put_dedup_;
                return FgocStatus::Ok;
            }
            if (static_cast<uint64_t>(len) > budget_bytes_) {
                return FgocStatus::QuotaExceeded;
            }
            enforce_budget_locked(static_cast<uint64_t>(len), rk);
        }

        if (!ensure_dir_recursive(fan_dir, 0700)) {
            return FgocStatus::IoError;
        }

        const uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
        const std::string tmp_path =
            tmp_dir_ + "/p" + std::to_string(::getpid()) + "." + std::to_string(seq) + ".tmp";
        const int fd = ::open(
            tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0600);
        if (fd < 0) {
            return (errno == ENOSPC) ? FgocStatus::NoSpace : FgocStatus::IoError;
        }

        std::size_t off = 0;
        bool write_ok = true;
        int saved_errno = 0;
        while (off < len) {
            const ssize_t w = ::write(fd, data + off, len - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                saved_errno = errno;
                write_ok = false;
                break;
            }
            off += static_cast<std::size_t>(w);
        }
        ::close(fd);
        if (!write_ok) {
            safe_unlink_under_cache(tmp_path);
            return (saved_errno == ENOSPC) ? FgocStatus::NoSpace : FgocStatus::IoError;
        }

        if (::rename(tmp_path.c_str(), final_path.c_str()) != 0) {
            saved_errno = errno;
            safe_unlink_under_cache(tmp_path);
            return (saved_errno == ENOSPC) ? FgocStatus::NoSpace : FgocStatus::IoError;
        }

        {
            std::lock_guard<std::mutex> lk(mu_);
            if (index_.find(key) == index_.end()) {
                const uint64_t now_sec = unix_now();
                lru_.push_front({key, rk, sha, final_path, static_cast<uint64_t>(len), now_sec});
                index_[key] = lru_.begin();
                total_bytes_ += static_cast<uint64_t>(len);
                auto &ps = partitions_[rk];
                ps.bytes += static_cast<uint64_t>(len);
                ++ps.files;
                ps.last_access_sec = now_sec;
                ++puts_;
                enforce_budget_locked(0, "");
            } else {
                ++put_dedup_;
            }
        }
        return FgocStatus::Ok;
    }

    FgocStatReply stat(const std::string &repo_key = "") const {
        std::lock_guard<std::mutex> lk(mu_);
        FgocStatReply rep{};
        rep.total_bytes = total_bytes_;
        rep.quota_bytes = budget_bytes_;
        rep.hits = hits_;
        rep.misses = misses_;
        rep.puts = puts_;
        rep.put_dedup = put_dedup_;
        rep.corrupt_evictions = corrupt_evictions_;
        rep.lru_evictions = lru_evictions_;
        rep.file_count = static_cast<uint32_t>(index_.size());
        if (!repo_key.empty()) {
            const auto pit = partitions_.find(fgoc_lower_ascii(repo_key));
            if (pit != partitions_.end()) {
                rep.repo_bytes = pit->second.bytes;
                rep.repo_file_count = pit->second.files;
            }
        }
        return rep;
    }

    uint32_t sweep_stale_partitions(uint64_t max_age_sec) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!open_ok_) return 0;
        const uint64_t now_sec = unix_now();
        std::vector<std::string> stale;
        for (const auto &kv : partitions_) {
            if (now_sec >= kv.second.last_access_sec &&
                (now_sec - kv.second.last_access_sec) >= max_age_sec) {
                stale.push_back(kv.first);
            }
        }
        uint32_t evicted = 0;
        for (const auto &rk : stale) {
            for (auto it = lru_.begin(); it != lru_.end();) {
                if (it->repo_key == rk) {
                    auto cur = it++;
                    safe_unlink_under_cache(cur->path);
                    remove_item_locked(cur);
                    ++evicted;
                } else {
                    ++it;
                }
            }
        }
        return evicted;
    }

    bool save_usage_json() const {
        std::lock_guard<std::mutex> lk(mu_);
        return save_usage_json_locked();
    }

private:
    struct CacheItem {
        std::string key;
        std::string repo_key;
        std::string sha;
        std::string path;
        uint64_t bytes = 0;
        uint64_t last_access_sec = 0;
    };

    struct PartitionStats {
        uint64_t bytes = 0;
        uint32_t files = 0;
        uint64_t last_access_sec = 0;
    };

    static uint64_t unix_now() {
        const std::time_t t = std::time(nullptr);
        return t > 0 ? static_cast<uint64_t>(t) : 0ull;
    }

    static bool is_real_dir(const std::string &p) {
        struct stat st{};
        return ::lstat(p.c_str(), &st) == 0 && !S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode);
    }

    static bool ensure_dir_recursive(const std::string &dir, mode_t mode) {
        if (dir.empty()) return false;
        std::string cur;
        std::size_t pos = 0;
        if (dir[0] == '/') {
            cur = "/";
            pos = 1;
        }
        while (pos <= dir.size()) {
            const std::size_t sl = dir.find('/', pos);
            const std::string seg =
                (sl == std::string::npos) ? dir.substr(pos) : dir.substr(pos, sl - pos);
            if (!seg.empty()) {
                if (cur.empty() || cur == "/") cur += seg;
                else cur += "/" + seg;
                if (::mkdir(cur.c_str(), mode) != 0) {
                    if (errno != EEXIST || !is_real_dir(cur)) return false;
                } else {
                    ::chmod(cur.c_str(), mode);
                }
            }
            if (sl == std::string::npos) break;
            pos = sl + 1;
        }
        return is_real_dir(dir);
    }

    static bool read_regular_nofollow(const std::string &path, std::vector<uint8_t> *out) {
        out->clear();
        const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return false;
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
            static_cast<uint64_t>(st.st_size) > kFgocMaxBodyBytes) {
            ::close(fd);
            return false;
        }
        out->resize(static_cast<std::size_t>(st.st_size));
        std::size_t off = 0;
        while (off < out->size()) {
            const ssize_t n = ::read(fd, out->data() + off, out->size() - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                ::close(fd);
                return false;
            }
            if (n == 0) break;
            off += static_cast<std::size_t>(n);
        }
        ::close(fd);
        out->resize(off);
        return true;
    }

    bool is_safe_cache_child(const std::string &p) const {
        if (p.find("..") != std::string::npos) return false;
        const std::string obj_pfx = objects_dir_ + "/";
        const std::string tmp_pfx = tmp_dir_ + "/";
        const bool in_obj = p.size() > obj_pfx.size() && p.compare(0, obj_pfx.size(), obj_pfx) == 0;
        const bool in_tmp = p.size() > tmp_pfx.size() && p.compare(0, tmp_pfx.size(), tmp_pfx) == 0;
        if (!in_obj && !in_tmp) return false;
        struct stat st{};
        if (::lstat(p.c_str(), &st) != 0) return false;
        return !S_ISLNK(st.st_mode) && S_ISREG(st.st_mode);
    }

    void safe_unlink_under_cache(const std::string &p) const {
        if (is_safe_cache_child(p)) {
            ::unlink(p.c_str());
        }
    }

    void clean_tmp_dir_locked() const {
        DIR *dp = ::opendir(tmp_dir_.c_str());
        if (!dp) return;
        std::vector<std::string> names;
        while (true) {
            struct dirent *de = ::readdir(dp);
            if (!de) break;
            if (std::strcmp(de->d_name, ".") != 0 &&
                std::strcmp(de->d_name, "..") != 0) {
                names.push_back(tmp_dir_ + "/" + de->d_name);
            }
        }
        ::closedir(dp);
        for (const auto &p : names) {
            safe_unlink_under_cache(p);
        }
    }

    void scan_existing_locked() {
        struct Scanned {
            std::string rk;
            std::string sha;
            std::string path;
            uint64_t bytes = 0;
            uint64_t atime_sec = 0;
        };
        std::vector<Scanned> items;

        auto list_names = [](const std::string &dir) -> std::vector<std::string> {
            std::vector<std::string> out;
            DIR *dp = ::opendir(dir.c_str());
            if (!dp) return out;
            while (true) {
                struct dirent *de = ::readdir(dp);
                if (!de) break;
                if (std::strcmp(de->d_name, ".") != 0 &&
                    std::strcmp(de->d_name, "..") != 0) {
                    out.emplace_back(de->d_name);
                }
            }
            ::closedir(dp);
            return out;
        };

        for (const auto &d1 : list_names(objects_dir_)) {
            if (!fgoc_is_hex_len(d1, 2)) continue;
            const std::string p1 = objects_dir_ + "/" + d1;
            if (!is_real_dir(p1)) continue;
            for (const auto &d2 : list_names(p1)) {
                if (!fgoc_is_hex_len(d2, 32)) continue;
                const std::string rk = fgoc_lower_ascii(d2);
                const std::string p2 = p1 + "/" + d2;
                if (!is_real_dir(p2)) continue;
                for (const auto &d3 : list_names(p2)) {
                    if (!fgoc_is_hex_len(d3, 2)) continue;
                    const std::string pfx = fgoc_lower_ascii(d3);
                    const std::string p3 = p2 + "/" + d3;
                    if (!is_real_dir(p3)) continue;
                    for (const auto &f4 : list_names(p3)) {
                        if (!fgoc_is_hex_len(f4, 38)) continue;
                        const std::string fp = p3 + "/" + f4;
                        struct stat st{};
                        if (::lstat(fp.c_str(), &st) != 0 || S_ISLNK(st.st_mode) ||
                            !S_ISREG(st.st_mode) || st.st_size < 0) {
                            continue;
                        }
                        const uint64_t at = static_cast<uint64_t>(
                            st.st_atime > 0 ? st.st_atime : st.st_mtime);
                        items.push_back({rk, pfx + fgoc_lower_ascii(f4), fp,
                                         static_cast<uint64_t>(st.st_size), at});
                    }
                }
            }
        }

        std::sort(items.begin(), items.end(), [](const Scanned &a, const Scanned &b) {
            return a.atime_sec > b.atime_sec;
        });

        for (auto &it : items) {
            const std::string k = it.rk + ":" + it.sha;
            if (index_.find(k) != index_.end()) continue;
            lru_.push_back({k, it.rk, it.sha, std::move(it.path), it.bytes, it.atime_sec});
            index_[k] = std::prev(lru_.end());
            total_bytes_ += it.bytes;
            auto &ps = partitions_[it.rk];
            ps.bytes += it.bytes;
            ++ps.files;
            if (it.atime_sec > ps.last_access_sec) ps.last_access_sec = it.atime_sec;
        }
    }

    void remove_item_locked(std::list<CacheItem>::iterator lit) {
        total_bytes_ = (total_bytes_ >= lit->bytes) ? (total_bytes_ - lit->bytes) : 0;
        auto pit = partitions_.find(lit->repo_key);
        if (pit != partitions_.end()) {
            pit->second.bytes =
                (pit->second.bytes >= lit->bytes) ? (pit->second.bytes - lit->bytes) : 0;
            if (pit->second.files > 0) --pit->second.files;
            if (pit->second.files == 0) partitions_.erase(pit);
        }
        index_.erase(lit->key);
        lru_.erase(lit);
    }

    void enforce_budget_locked(uint64_t incoming_bytes, const std::string &incoming_rk) {
        const uint64_t repo_cap = (budget_bytes_ * 3ull) / 4ull;
        if (!incoming_rk.empty() && partitions_.size() > 1) {
            auto pit = partitions_.find(incoming_rk);
            if (pit != partitions_.end() &&
                pit->second.bytes + incoming_bytes > repo_cap) {
                for (auto it = lru_.end(); it != lru_.begin();) {
                    auto prev = std::prev(it);
                    if (prev->repo_key == incoming_rk) {
                        safe_unlink_under_cache(prev->path);
                        remove_item_locked(prev);
                        ++lru_evictions_;
                        auto pit2 = partitions_.find(incoming_rk);
                        if (pit2 == partitions_.end() ||
                            pit2->second.bytes + incoming_bytes <= repo_cap) {
                            break;
                        }
                        it = lru_.end();
                    } else {
                        it = prev;
                    }
                }
            }
        }
        while (!lru_.empty() && (total_bytes_ + incoming_bytes) > budget_bytes_) {
            auto back = std::prev(lru_.end());
            safe_unlink_under_cache(back->path);
            remove_item_locked(back);
            ++lru_evictions_;
        }
    }

    bool save_usage_json_locked() const {
        std::string json = "{\n  \"version\": 1,\n  \"total_bytes\": " +
                           std::to_string(total_bytes_) + ",\n  \"file_count\": " +
                           std::to_string(index_.size()) + ",\n  \"quota_bytes\": " +
                           std::to_string(budget_bytes_) + ",\n  \"partitions\": {";
        bool first = true;
        for (const auto &kv : partitions_) {
            if (!first) json += ",";
            first = false;
            json += "\n    \"" + kv.first + "\": {\"bytes\": " +
                    std::to_string(kv.second.bytes) + ", \"files\": " +
                    std::to_string(kv.second.files) + "}";
        }
        if (!first) json += "\n  ";
        json += "}\n}\n";

        const std::string dst = cache_dir_ + "/usage.json";
        const std::string tmp = tmp_dir_ + "/usage.json.tmp." + std::to_string(::getpid());
        const int fd = ::open(
            tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        std::size_t off = 0;
        bool ok = true;
        while (off < json.size()) {
            const ssize_t w = ::write(fd, json.data() + off, json.size() - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            off += static_cast<std::size_t>(w);
        }
        ::close(fd);
        if (!ok) {
            safe_unlink_under_cache(tmp);
            return false;
        }
        if (::rename(tmp.c_str(), dst.c_str()) != 0) {
            safe_unlink_under_cache(tmp);
            return false;
        }
        return true;
    }

    mutable std::mutex mu_;
    bool open_ok_ = false;
    std::string cache_dir_;
    std::string objects_dir_;
    std::string tmp_dir_;
    uint64_t budget_bytes_ = 256ull * 1024ull * 1024ull;
    uint64_t total_bytes_ = 0;
    uint64_t hits_ = 0;
    uint64_t misses_ = 0;
    uint64_t puts_ = 0;
    uint64_t put_dedup_ = 0;
    uint64_t corrupt_evictions_ = 0;
    uint64_t lru_evictions_ = 0;
    std::atomic<uint64_t> tmp_seq_{1};
    std::list<CacheItem> lru_;
    std::unordered_map<std::string, std::list<CacheItem>::iterator> index_;
    std::unordered_map<std::string, PartitionStats> partitions_;
};

// ------------------------------------------------------------------
// 同 UID Unix Domain Socket 服务端（PosixSharedObjectCacheServer）
// ------------------------------------------------------------------

class PosixSharedObjectCacheServer {
public:
    static int run(const std::string &cache_dir,
                   const std::string &sock_path,
                   uint64_t budget_bytes,
                   std::string *err_out = nullptr,
                   std::atomic<bool> *external_stop = nullptr) {
        const std::string cdir = cache_dir.empty() ? fgoc_default_cache_dir() : cache_dir;
        const std::string spath = sock_path.empty() ? fgoc_default_sock_path() : sock_path;

        auto store = std::make_shared<PosixSharedObjectCacheStore>();
        if (!store->open(cdir, budget_bytes, err_out)) {
            return 1;
        }

        struct sockaddr_un addr{};
        if (spath.empty() || spath.size() >= sizeof(addr.sun_path)) {
            if (err_out) *err_out = "invalid or too long cache_sock path";
            return 1;
        }

        const std::size_t sl = spath.rfind('/');
        if (sl != std::string::npos && sl > 0) {
            const std::string parent = spath.substr(0, sl);
            ::mkdir(parent.c_str(), 0700);
        }

        // 若旧 socket 仍由存活实例监听则拒绝覆盖
        if (fgoc_is_socket_present(spath)) {
            uint32_t ver = 0;
            if (fgoc_posix_ping(spath, &ver)) {
                if (err_out) *err_out = "cache daemon already running at " + spath;
                return 1;
            }
            ::unlink(spath.c_str());
        }

        const int lfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (lfd < 0) {
            if (err_out) *err_out = std::string("socket failed: ") + std::strerror(errno);
            return 1;
        }
        std::memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, spath.data(), spath.size());
        if (::bind(lfd, reinterpret_cast<const struct sockaddr *>(&addr),
                   sizeof(addr)) != 0) {
            if (err_out) *err_out = std::string("bind failed: ") + std::strerror(errno);
            ::close(lfd);
            return 1;
        }
        ::chmod(spath.c_str(), 0600);
        if (::listen(lfd, 64) != 0) {
            if (err_out) *err_out = std::string("listen failed: ") + std::strerror(errno);
            ::close(lfd);
            ::unlink(spath.c_str());
            return 1;
        }

        std::atomic<bool> stop_flag{false};
        std::mutex worker_mu;
        std::condition_variable worker_cv;
        uint32_t active_workers = 0;
        const uid_t my_uid = ::geteuid();

        auto handle_client = [store, &stop_flag, my_uid](int cfd) {
            fgoc_set_sock_timeouts(cfd, 5000);
#ifdef SO_PEERCRED
            struct ucred cred{};
            socklen_t clen = sizeof(cred);
            if (::getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
                cred.uid != my_uid) {
                ::close(cfd);
                return;
            }
#endif
            std::vector<uint8_t> req_body;
            std::vector<uint8_t> resp_body;
            for (;;) {
                uint8_t hdr_in[kFgocHeaderBytes]{};
                if (!fgoc_posix_read_exact(cfd, hdr_in, kFgocHeaderBytes)) break;
                FgocHeader h{};
                if (!fgoc_decode_header(hdr_in, &h)) break;
                req_body.resize(h.body_len);
                if (h.body_len > 0 &&
                    !fgoc_posix_read_exact(cfd, req_body.data(), h.body_len)) {
                    break;
                }

                FgocStatus st = FgocStatus::BadRequest;
                resp_body.clear();
                bool do_shutdown = false;
                const FgocOp op = static_cast<FgocOp>(h.code);

                if (op == FgocOp::Ping) {
                    st = FgocStatus::Ok;
                    resp_body.resize(4);
                    fgoc_put_u32(resp_body.data(), kFgocVersion);
                } else if (op == FgocOp::Shutdown) {
                    st = FgocStatus::Ok;
                    do_shutdown = true;
                } else if (op == FgocOp::Stat) {
                    if (req_body.size() >= 1 && 1u + req_body[0] <= req_body.size()) {
                        const std::string rk(
                            reinterpret_cast<const char *>(req_body.data() + 1), req_body[0]);
                        const FgocStatReply rep = store->stat(rk);
                        resp_body.resize(kFgocStatReplyBytes);
                        fgoc_encode_stat_reply(rep, resp_body.data());
                        st = FgocStatus::Ok;
                    }
                } else if (op == FgocOp::Sweep) {
                    if (req_body.size() >= 8) {
                        const uint64_t age = fgoc_get_u64(req_body.data());
                        const uint32_t ev = store->sweep_stale_partitions(age);
                        resp_body.resize(4);
                        fgoc_put_u32(resp_body.data(), ev);
                        st = FgocStatus::Ok;
                    }
                } else if (op == FgocOp::Get) {
                    if (req_body.size() >= 2) {
                        const std::size_t rk_len = req_body[0];
                        if (1u + rk_len < req_body.size()) {
                            const std::size_t sha_len = req_body[1u + rk_len];
                            if (2u + rk_len + sha_len <= req_body.size()) {
                                const std::string rk(
                                    reinterpret_cast<const char *>(req_body.data() + 1),
                                    rk_len);
                                const std::string sha(
                                    reinterpret_cast<const char *>(req_body.data() + 2 + rk_len),
                                    sha_len);
                                st = store->get(rk, sha, &resp_body);
                            }
                        }
                    }
                } else if (op == FgocOp::Put) {
                    if (req_body.size() >= 2) {
                        const std::size_t rk_len = req_body[0];
                        if (1u + rk_len < req_body.size()) {
                            const std::size_t sha_len = req_body[1u + rk_len];
                            if (2u + rk_len + sha_len <= req_body.size()) {
                                const std::string rk(
                                    reinterpret_cast<const char *>(req_body.data() + 1),
                                    rk_len);
                                const std::string sha(
                                    reinterpret_cast<const char *>(req_body.data() + 2 + rk_len),
                                    sha_len);
                                const std::size_t hdr_bytes = 2u + rk_len + sha_len;
                                st = store->put(
                                    rk, sha,
                                    req_body.data() + hdr_bytes,
                                    req_body.size() - hdr_bytes);
                            }
                        }
                    }
                }

                FgocHeader resp{};
                resp.version = kFgocVersion;
                resp.code = static_cast<uint32_t>(st);
                resp.body_len = static_cast<uint32_t>(resp_body.size());
                resp.request_id = h.request_id;
                uint8_t resp_hdr[kFgocHeaderBytes]{};
                fgoc_encode_header(resp, resp_hdr);
                if (!fgoc_posix_write_exact(cfd, resp_hdr, kFgocHeaderBytes)) break;
                if (!resp_body.empty() &&
                    !fgoc_posix_write_exact(cfd, resp_body.data(), resp_body.size())) {
                    break;
                }
                if (do_shutdown) {
                    stop_flag.store(true, std::memory_order_release);
                    break;
                }
            }
            ::close(cfd);
        };

        while (!stop_flag.load(std::memory_order_acquire)) {
            if (external_stop && external_stop->load(std::memory_order_acquire)) {
                stop_flag.store(true, std::memory_order_release);
                break;
            }
            struct pollfd pfd{};
            pfd.fd = lfd;
            pfd.events = POLLIN;
            const int prc = ::poll(&pfd, 1, 100);
            if (prc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (prc == 0) continue;

            const int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EINTR || errno == EAGAIN) continue;
                break;
            }

            {
                std::unique_lock<std::mutex> lk(worker_mu);
                worker_cv.wait(lk, [&]() { return active_workers < 64u; });
                ++active_workers;
            }
            std::thread([cfd, &handle_client, &worker_mu, &worker_cv, &active_workers]() {
                handle_client(cfd);
                {
                    std::lock_guard<std::mutex> lk(worker_mu);
                    if (active_workers > 0) --active_workers;
                }
                worker_cv.notify_all();
            }).detach();
        }

        ::close(lfd);
        {
            std::unique_lock<std::mutex> lk(worker_mu);
            worker_cv.wait(lk, [&]() { return active_workers == 0; });
        }
        store->save_usage_json();
        ::unlink(spath.c_str());
        return 0;
    }
};

} // namespace plyfs_fuse::fgoc
