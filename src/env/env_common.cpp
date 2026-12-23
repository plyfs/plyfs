#include "env_common.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <random>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#endif

namespace plyfs_env {

// ============================================================================
// Pure C++17 IEEE CRC32
// ============================================================================
namespace {
const std::array<uint32_t, 256> &crc32_table() noexcept {
    static const std::array<uint32_t, 256> table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1u) ? (0xEDB88320u ^ (c >> 1u)) : (c >> 1u);
            }
            t[i] = c;
        }
        return t;
    }();
    return table;
}
}  // namespace

uint32_t crc32_update(uint32_t crc, const void *data, size_t len) noexcept {
    const auto &tbl = crc32_table();
    const auto *p = static_cast<const uint8_t *>(data);
    uint32_t c = crc ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        c = tbl[(c ^ p[i]) & 0xFFu] ^ (c >> 8u);
    }
    return c ^ 0xFFFFFFFFu;
}

uint32_t crc32_bytes(const void *data, size_t len) noexcept {
    return crc32_update(0u, data, len);
}

// ============================================================================
// Pure C++17 RFC 7693 BLAKE2b (arbitrary digest size 1..64)
// ============================================================================
namespace {
constexpr uint64_t kBlake2bIV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

constexpr uint8_t kBlake2bSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

inline uint64_t rotr64(uint64_t x, unsigned n) noexcept {
    return (x >> n) | (x << (64u - n));
}

inline uint64_t load64_le(const uint8_t *p) noexcept {
    return uint64_t(p[0]) | (uint64_t(p[1]) << 8) | (uint64_t(p[2]) << 16) |
           (uint64_t(p[3]) << 24) | (uint64_t(p[4]) << 32) | (uint64_t(p[5]) << 40) |
           (uint64_t(p[6]) << 48) | (uint64_t(p[7]) << 56);
}

inline void store64_le(uint8_t *p, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}
}  // namespace

Blake2b::Blake2b(size_t outlen) { init(outlen); }

void Blake2b::init(size_t outlen) {
    if (outlen == 0 || outlen > 64) {
        throw EnvError("invalid blake2b outlen");
    }
    outlen_ = outlen;
    std::memcpy(h_, kBlake2bIV, sizeof(h_));
    h_[0] ^= 0x01010000ULL ^ static_cast<uint64_t>(outlen_);
    t_[0] = 0;
    t_[1] = 0;
    buflen_ = 0;
    std::memset(buf_, 0, sizeof(buf_));
}

void Blake2b::compress(bool is_last) {
    uint64_t m[16];
    for (int i = 0; i < 16; ++i) m[i] = load64_le(buf_ + i * 8);

    uint64_t v[16];
    for (int i = 0; i < 8; ++i) {
        v[i] = h_[i];
        v[i + 8] = kBlake2bIV[i];
    }
    v[12] ^= t_[0];
    v[13] ^= t_[1];
    if (is_last) v[14] = ~v[14];

    auto G = [&](int a, int b, int c, int d, uint64_t x, uint64_t y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr64(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr64(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 63);
    };

    for (int r = 0; r < 12; ++r) {
        const auto *s = kBlake2bSigma[r];
        G(0, 4, 8, 12, m[s[0]], m[s[1]]);
        G(1, 5, 9, 13, m[s[2]], m[s[3]]);
        G(2, 6, 10, 14, m[s[4]], m[s[5]]);
        G(3, 7, 11, 15, m[s[6]], m[s[7]]);
        G(0, 5, 10, 15, m[s[8]], m[s[9]]);
        G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        G(2, 7, 8, 13, m[s[12]], m[s[13]]);
        G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for (int i = 0; i < 8; ++i) h_[i] ^= v[i] ^ v[i + 8];
}

void Blake2b::update(const void *data, size_t len) {
    const auto *p = static_cast<const uint8_t *>(data);
    while (len > 0) {
        if (buflen_ == 128) {
            t_[0] += 128;
            if (t_[0] < 128) t_[1] += 1;
            compress(false);
            buflen_ = 0;
        }
        size_t take = std::min(len, 128 - buflen_);
        std::memcpy(buf_ + buflen_, p, take);
        buflen_ += take;
        p += take;
        len -= take;
    }
}

void Blake2b::finalize(uint8_t *out) {
    t_[0] += buflen_;
    if (t_[0] < buflen_) t_[1] += 1;
    if (buflen_ < 128) std::memset(buf_ + buflen_, 0, 128 - buflen_);
    compress(true);
    uint8_t full[64];
    for (int i = 0; i < 8; ++i) store64_le(full + i * 8, h_[i]);
    std::memcpy(out, full, outlen_);
}

std::vector<uint8_t> blake2b_raw(const void *data, size_t len, size_t outlen) {
    Blake2b b(outlen);
    b.update(data, len);
    std::vector<uint8_t> out(outlen);
    b.finalize(out.data());
    return out;
}

uint64_t blake2b64_le(const void *data, size_t len) {
    auto raw = blake2b_raw(data, len, 8);
    return load64_le(raw.data());
}

std::string blake2b_hex_bytes(const void *data, size_t len, size_t outlen) {
    auto raw = blake2b_raw(data, len, outlen);
    return to_hex(raw.data(), raw.size());
}

std::string blake2b_hex_file(const fs::path &p, size_t outlen) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw EnvError("cannot open file for blake2b: " + path_utf8(p));
    Blake2b b(outlen);
    std::vector<char> buf(65536);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        std::streamsize got = in.gcount();
        if (got > 0) b.update(buf.data(), static_cast<size_t>(got));
    }
    std::vector<uint8_t> out(outlen);
    b.finalize(out.data());
    return to_hex(out.data(), out.size());
}

// ============================================================================
// Pure C++17 FIPS 180-4 SHA-256
// ============================================================================
namespace {
constexpr uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

inline uint32_t rotr32(uint32_t x, unsigned n) noexcept { return (x >> n) | (x << (32u - n)); }
}  // namespace

Sha256::Sha256() { init(); }

void Sha256::init() {
    state_[0] = 0x6a09e667;
    state_[1] = 0xbb67ae85;
    state_[2] = 0x3c6ef372;
    state_[3] = 0xa54ff53a;
    state_[4] = 0x510e527f;
    state_[5] = 0x9b05688c;
    state_[6] = 0x1f83d9ab;
    state_[7] = 0x5be0cd19;
    bitlen_ = 0;
    datalen_ = 0;
}

void Sha256::transform(const uint8_t block[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i) {
        m[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[i * 4 + 1]) << 16) |
               (uint32_t(block[i * 4 + 2]) << 8) | uint32_t(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
    uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + kSha256K[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void Sha256::update(const void *data, size_t len) {
    const auto *p = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < len; ++i) {
        data_[datalen_++] = p[i];
        if (datalen_ == 64) {
            transform(data_);
            bitlen_ += 512;
            datalen_ = 0;
        }
    }
}

void Sha256::finalize(uint8_t out[32]) {
    size_t i = datalen_;
    bitlen_ += datalen_ * 8;
    data_[i++] = 0x80;
    if (i > 56) {
        while (i < 64) data_[i++] = 0x00;
        transform(data_);
        i = 0;
    }
    while (i < 56) data_[i++] = 0x00;
    for (int j = 7; j >= 0; --j) {
        data_[56 + (7 - j)] = static_cast<uint8_t>((bitlen_ >> (j * 8)) & 0xFFu);
    }
    transform(data_);
    for (int j = 0; j < 8; ++j) {
        out[j * 4] = static_cast<uint8_t>((state_[j] >> 24) & 0xFFu);
        out[j * 4 + 1] = static_cast<uint8_t>((state_[j] >> 16) & 0xFFu);
        out[j * 4 + 2] = static_cast<uint8_t>((state_[j] >> 8) & 0xFFu);
        out[j * 4 + 3] = static_cast<uint8_t>(state_[j] & 0xFFu);
    }
}

std::vector<uint8_t> sha256_raw(const void *data, size_t len) {
    Sha256 s;
    s.update(data, len);
    std::vector<uint8_t> out(32);
    s.finalize(out.data());
    return out;
}

std::string sha256_hex_bytes(const void *data, size_t len) {
    auto raw = sha256_raw(data, len);
    return to_hex(raw.data(), raw.size());
}

std::string sha256_hex_file(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw EnvError("cannot open file for sha256: " + path_utf8(p));
    Sha256 s;
    std::vector<char> buf(65536);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        std::streamsize got = in.gcount();
        if (got > 0) s.update(buf.data(), static_cast<size_t>(got));
    }
    uint8_t out[32];
    s.finalize(out);
    return to_hex(out, 32);
}

// ============================================================================
// Hex, Random & Time
// ============================================================================
std::string to_hex(const uint8_t *data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0xFu];
        out[i * 2 + 1] = kHex[data[i] & 0xFu];
    }
    return out;
}

std::string random_hex(size_t num_bytes) {
    std::random_device rd;
    std::mt19937_64 gen(rd() ^ static_cast<uint64_t>(
        std::chrono::high_resolution_clock::now().time_since_epoch().count()));
    std::vector<uint8_t> buf(num_bytes);
    for (size_t i = 0; i < num_bytes; ++i) {
        buf[i] = static_cast<uint8_t>(gen() & 0xFFu);
    }
    return to_hex(buf.data(), buf.size());
}

std::string utc_now_iso8601() {
    std::time_t now = std::time(nullptr);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &now);
#else
    gmtime_r(&now, &tm_utc);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return buf;
}

// ============================================================================
// JSON Serialization & Parser
// ============================================================================
std::string json_quote(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char esc[8];
                    std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
                    out += esc;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

void Json::dump_impl(std::string &out, int indent, int depth) const {
    switch (type_) {
        case Type::Null:
            out += "null";
            return;
        case Type::Bool:
            out += (b_ ? "true" : "false");
            return;
        case Type::Int:
            out += std::to_string(i_);
            return;
        case Type::Double: {
            if (!std::isfinite(d_)) {
                out += "null";
                return;
            }
            std::ostringstream oss;
            oss << std::setprecision(15) << d_;
            std::string s = oss.str();
            if (s.find('.') == std::string::npos && s.find('e') == std::string::npos &&
                s.find('E') == std::string::npos) {
                s += ".0";
            }
            out += s;
            return;
        }
        case Type::String:
            out += json_quote(s_);
            return;
        case Type::Array: {
            if (a_.empty()) {
                out += "[]";
                return;
            }
            out.push_back('[');
            for (size_t idx = 0; idx < a_.size(); ++idx) {
                if (idx > 0) out.push_back(',');
                if (indent > 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>((depth + 1) * indent), ' ');
                } else if (idx > 0) {
                    out.push_back(' ');
                }
                a_[idx].dump_impl(out, indent, depth + 1);
            }
            if (indent > 0) {
                out.push_back('\n');
                out.append(static_cast<size_t>(depth * indent), ' ');
            }
            out.push_back(']');
            return;
        }
        case Type::Object: {
            if (o_.empty()) {
                out += "{}";
                return;
            }
            out.push_back('{');
            for (size_t idx = 0; idx < o_.size(); ++idx) {
                if (idx > 0) out.push_back(',');
                if (indent > 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>((depth + 1) * indent), ' ');
                } else if (idx > 0) {
                    out.push_back(' ');
                }
                out += json_quote(o_[idx].first);
                out += ": ";
                o_[idx].second.dump_impl(out, indent, depth + 1);
            }
            if (indent > 0) {
                out.push_back('\n');
                out.append(static_cast<size_t>(depth * indent), ' ');
            }
            out.push_back('}');
            return;
        }
    }
}

std::string Json::dump(int indent) const {
    std::string out;
    dump_impl(out, indent, 0);
    return out;
}

namespace {
class JsonParser {
public:
    explicit JsonParser(const std::string &s) : s_(s) {}

    Json parse_root() {
        skip_ws();
        Json v = parse_value();
        skip_ws();
        if (pos_ != s_.size()) throw EnvError("trailing characters in JSON");
        return v;
    }

private:
    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    char peek() const {
        if (pos_ >= s_.size()) throw EnvError("unexpected EOF in JSON");
        return s_[pos_];
    }

    Json parse_value() {
        skip_ws();
        char c = peek();
        if (c == 'n') return parse_literal("null", Json(nullptr));
        if (c == 't') return parse_literal("true", Json(true));
        if (c == 'f') return parse_literal("false", Json(false));
        if (c == '"') return Json(parse_string());
        if (c == '[') return parse_array();
        if (c == '{') return parse_object();
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        throw EnvError(std::string("unexpected char in JSON: ") + c);
    }

    Json parse_literal(const char *lit, Json val) {
        size_t n = std::strlen(lit);
        if (s_.compare(pos_, n, lit) != 0) throw EnvError("invalid JSON literal");
        pos_ += n;
        return val;
    }

    static void append_utf8(std::string &out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    uint32_t parse_hex4() {
        if (pos_ + 4 > s_.size()) throw EnvError("truncated \\u escape in JSON");
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
            else throw EnvError("invalid hex in \\u escape");
        }
        return v;
    }

    std::string parse_string() {
        if (s_[pos_++] != '"') throw EnvError("expected '\"'");
        std::string out;
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return out;
            if (c == '\\') {
                if (pos_ >= s_.size()) throw EnvError("truncated escape in JSON");
                char e = s_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = parse_hex4();
                        if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 2 <= s_.size() &&
                            s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                            pos_ += 2;
                            uint32_t lo = parse_hex4();
                            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                            }
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: throw EnvError("invalid escape in JSON");
                }
            } else {
                out.push_back(c);
            }
        }
        throw EnvError("unterminated string in JSON");
    }

    Json parse_number() {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        bool is_float = false;
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            is_float = true;
            ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        std::string tok = s_.substr(start, pos_ - start);
        if (is_float) return Json(std::stod(tok));
        return Json(static_cast<int64_t>(std::stoll(tok)));
    }

    Json parse_array() {
        ++pos_;  // '['
        Json arr = Json::array();
        skip_ws();
        if (peek() == ']') {
            ++pos_;
            return arr;
        }
        while (true) {
            arr.push_back(parse_value());
            skip_ws();
            char c = peek();
            if (c == ']') {
                ++pos_;
                return arr;
            }
            if (c != ',') throw EnvError("expected ',' or ']' in JSON array");
            ++pos_;
        }
    }

    Json parse_object() {
        ++pos_;  // '{'
        Json obj = Json::object();
        skip_ws();
        if (peek() == '}') {
            ++pos_;
            return obj;
        }
        while (true) {
            skip_ws();
            std::string k = parse_string();
            skip_ws();
            if (peek() != ':') throw EnvError("expected ':' in JSON object");
            ++pos_;
            obj.set(k, parse_value());
            skip_ws();
            char c = peek();
            if (c == '}') {
                ++pos_;
                return obj;
            }
            if (c != ',') throw EnvError("expected ',' or '}' in JSON object");
            ++pos_;
        }
    }

    const std::string &s_;
    size_t pos_ = 0;
};
}  // namespace

Json Json::parse(const std::string &text) {
    JsonParser p(text);
    return p.parse_root();
}

// ============================================================================
// Filesystem, Store & Platform Helpers
// ============================================================================
fs::path user_home_dir() {
#ifdef _WIN32
    const char *hp = std::getenv("USERPROFILE");
    if (hp && *hp) return path_from_utf8(hp);
    const char *hd = std::getenv("HOMEDRIVE");
    const char *hpath = std::getenv("HOMEPATH");
    if (hd && hpath) return path_from_utf8(std::string(hd) + hpath);
    return fs::current_path();
#else
    const char *hp = std::getenv("HOME");
    if (hp && *hp) return fs::path(hp);
    return fs::current_path();
#endif
}

fs::path default_store_root() {
    const char *env = std::getenv("PLYFS_ENV_STORE");
    if (env && *env) return path_from_utf8(env);
    return user_home_dir() / ".plyfs" / "store" / "env";
}

std::string to_generic_utf8(const fs::path &p) {
    auto u8 = p.generic_u8string();
    return std::string(reinterpret_cast<const char *>(u8.data()), u8.size());
}

std::string path_utf8(const fs::path &p) {
    auto u8 = p.u8string();
    return std::string(reinterpret_cast<const char *>(u8.data()), u8.size());
}

fs::path path_from_utf8(const std::string &s) {
#if defined(__cpp_char8_t)
    return fs::path(std::u8string(reinterpret_cast<const char8_t *>(s.data()), s.size()));
#else
    return fs::u8path(s);
#endif
}

std::string human_bytes(uint64_t n) {
    char buf[64];
    constexpr double kKiB = 1024.0;
    constexpr double kMiB = 1024.0 * 1024.0;
    constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;
    if (n >= static_cast<uint64_t>(kGiB)) {
        std::snprintf(buf, sizeof(buf), "%.2f GiB", static_cast<double>(n) / kGiB);
    } else if (n >= static_cast<uint64_t>(kMiB)) {
        std::snprintf(buf, sizeof(buf), "%.2f MiB", static_cast<double>(n) / kMiB);
    } else if (n >= static_cast<uint64_t>(kKiB)) {
        std::snprintf(buf, sizeof(buf), "%.1f KiB", static_cast<double>(n) / kKiB);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(n));
    }
    return buf;
}

uint64_t physical_dir_bytes(const fs::path &root) {
    std::error_code ec;
    if (!fs::exists(root, ec)) return 0;
    uint64_t total = 0;
    auto add_file = [&](const fs::path &p) {
#ifdef _WIN32
        std::error_code fec;
        auto sz = fs::file_size(p, fec);
        if (!fec) total += sz;
#else
        struct stat st{};
        if (::lstat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
            if (st.st_blocks > 0) total += static_cast<uint64_t>(st.st_blocks) * 512ULL;
            else total += static_cast<uint64_t>(st.st_size);
        }
#endif
    };
    if (fs::is_regular_file(root, ec)) {
        add_file(root);
        return total;
    }
    fs::recursive_directory_iterator it(
        root, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        std::error_code sec;
        if (it->is_symlink(sec)) continue;
        if (it->is_regular_file(sec)) add_file(it->path());
    }
    return total;
}

bool is_symlink_or_reparse(const fs::path &p) {
    std::error_code ec;
    auto st = fs::symlink_status(p, ec);
    if (ec) return false;
    if (fs::is_symlink(st)) return true;
#ifdef _WIN32
    DWORD attrs = GetFileAttributesW(p.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        return true;
    }
#endif
    return false;
}

void fsync_file_fd(int fd) {
#ifdef _WIN32
    if (fd >= 0) _commit(fd);
#else
    if (fd >= 0) ::fsync(fd);
#endif
}

void fsync_dir_path(const fs::path &dir) {
#ifndef _WIN32
    int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
    if (fd >= 0) {
        ::fsync(fd);
        ::close(fd);
    }
#else
    (void)dir;
#endif
}

void atomic_write_bytes(const fs::path &target, const void *data, size_t len) {
    fs::path parent = target.parent_path();
    if (!parent.empty()) fs::create_directories(parent);
    fs::path tmp = parent / (".plyfs-tmp-" + random_hex(8));
    try {
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            if (!out) throw EnvError("cannot create temp file: " + path_utf8(tmp));
            if (len > 0) {
                out.write(static_cast<const char *>(data), static_cast<std::streamsize>(len));
            }
            out.flush();
            if (!out) throw EnvError("failed writing temp file: " + path_utf8(tmp));
        }
#ifndef _WIN32
        int fd = ::open(tmp.c_str(), O_RDONLY);
        if (fd >= 0) {
            ::fsync(fd);
            ::close(fd);
        }
#endif
        std::error_code ec;
        fs::rename(tmp, target, ec);
        if (ec) {
#ifdef _WIN32
            if (!MoveFileExW(tmp.c_str(), target.c_str(),
                             MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                throw EnvError("atomic replace failed: " + path_utf8(target));
            }
#else
            throw EnvError("atomic rename failed: " + ec.message());
#endif
        }
        if (!parent.empty()) fsync_dir_path(parent);
    } catch (...) {
        std::error_code rmec;
        fs::remove(tmp, rmec);
        throw;
    }
}

void atomic_write_string(const fs::path &target, const std::string &text) {
    atomic_write_bytes(target, text.data(), text.size());
}

std::string read_file_bytes(const fs::path &p) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    if (!in) throw EnvError("cannot open file: " + path_utf8(p));
    auto sz = in.tellg();
    if (sz < 0) throw EnvError("cannot stat file size: " + path_utf8(p));
    std::string data(static_cast<size_t>(sz), '\0');
    in.seekg(0, std::ios::beg);
    if (sz > 0) in.read(&data[0], sz);
    if (!in && !in.eof()) throw EnvError("failed reading file: " + path_utf8(p));
    return data;
}

void write_file_bytes(const fs::path &p, const void *data, size_t len) {
    if (!p.parent_path().empty()) fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out) throw EnvError("cannot open file for write: " + path_utf8(p));
    if (len > 0) out.write(static_cast<const char *>(data), static_cast<std::streamsize>(len));
    if (!out) throw EnvError("failed writing file: " + path_utf8(p));
}

void check_component(const std::string &comp) {
    if (comp.empty() || comp == "." || comp == "..") {
        throw EnvError("invalid path component: " + comp);
    }
    for (unsigned char c : comp) {
        if (c < 0x20 || (c >= 0x7F && c <= 0x9F) || c == '<' || c == '>' || c == ':' ||
            c == '"' || c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
            throw EnvError("invalid character in path component: " + comp);
        }
    }
    if (comp.back() == ' ' || comp.back() == '.') {
        throw EnvError("invalid trailing space or dot in path component: " + comp);
    }
    std::string lower = to_lower(comp);
    if (lower == ".opaque" || ends_with(lower, ".wh") ||
        lower.find(".cowtmp.") != std::string::npos) {
        throw EnvError("reserved overlay name not allowed: " + comp);
    }
    // Check Windows reserved device names (before first dot)
    std::string stem = lower;
    auto dot = stem.find('.');
    if (dot != std::string::npos) stem = stem.substr(0, dot);
    static const std::array<const char *, 6> kRes = {"con", "prn", "aux", "nul", "conin$", "conout$"};
    for (const char *r : kRes) {
        if (stem == r) throw EnvError("Windows reserved filename not allowed: " + comp);
    }
    if ((starts_with(stem, "com") || starts_with(stem, "lpt")) && stem.size() == 4 &&
        stem[3] >= '1' && stem[3] <= '9') {
        throw EnvError("Windows reserved device name not allowed: " + comp);
    }
}

std::string check_mount_path(const std::string &mount_rel) {
    if (mount_rel.empty()) throw EnvError("mount path cannot be empty");
    if (mount_rel != trim(mount_rel)) {
        throw EnvError("mount path cannot have leading or trailing whitespace");
    }
    if (mount_rel.front() == '/' || mount_rel.front() == '\\') {
        throw EnvError("mount path must be relative: " + mount_rel);
    }
    if (mount_rel.find("..") != std::string::npos || mount_rel.find('=') != std::string::npos) {
        throw EnvError("invalid mount path: " + mount_rel);
    }
    std::string norm = mount_rel;
    std::replace(norm.begin(), norm.end(), '\\', '/');
    size_t start = 0;
    std::vector<std::string> parts;
    while (start <= norm.size()) {
        size_t slash = norm.find('/', start);
        std::string part = (slash == std::string::npos) ? norm.substr(start) : norm.substr(start, slash - start);
        if (part.empty()) throw EnvError("empty component in mount path: " + mount_rel);
        check_component(part);
        if (to_lower(part) == ".git") {
            throw EnvError("mount path cannot target .git: " + mount_rel);
        }
        parts.push_back(part);
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out.push_back('/');
        out += parts[i];
    }
    return out;
}

std::string check_env_name(const std::string &name) {
    if (name.empty()) throw EnvError("env name cannot be empty");
    for (unsigned char c : name) {
        if (!(std::isalnum(c) || c == '_' || c == '-')) {
            throw EnvError("invalid env name (expected [A-Za-z0-9_-]+): " + name);
        }
    }
    return name;
}

std::string os_name_lower() {
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "darwin";
#else
    return "linux";
#endif
}

std::string platform_system_name() {
#if defined(_WIN32)
    return "Windows";
#elif defined(__APPLE__)
    return "Darwin";
#else
    return "Linux";
#endif
}

std::string arch_name_lower() {
#if defined(_WIN32)
#if defined(_M_ARM64) || defined(__aarch64__)
    return "arm64";
#else
    return "amd64";
#endif
#else
    struct utsname u{};
    if (::uname(&u) == 0) return to_lower(u.machine);
#if defined(__aarch64__) || defined(__arm64__)
    return "aarch64";
#else
    return "x86_64";
#endif
#endif
}

// ============================================================================
// Subprocess Helpers
// ============================================================================
std::optional<fs::path> find_executable(const std::string &name) {
    if (name.empty()) return std::nullopt;
    fs::path direct = path_from_utf8(name);
    std::error_code ec;
    if (direct.has_parent_path()) {
        if (fs::is_regular_file(direct, ec)) return direct;
        return std::nullopt;
    }
    const char *path_env = std::getenv("PATH");
    if (!path_env) return std::nullopt;
    std::string path_str(path_env);
#ifdef _WIN32
    constexpr char kSep = ';';
    std::vector<std::string> exts = {"", ".exe", ".cmd", ".bat"};
#else
    constexpr char kSep = ':';
    std::vector<std::string> exts = {""};
#endif
    size_t start = 0;
    while (start <= path_str.size()) {
        size_t pos = path_str.find(kSep, start);
        std::string dir = (pos == std::string::npos) ? path_str.substr(start) : path_str.substr(start, pos - start);
        if (!dir.empty()) {
            for (const auto &ext : exts) {
                fs::path cand = path_from_utf8(dir) / path_from_utf8(name + ext);
                if (fs::is_regular_file(cand, ec)) {
#ifndef _WIN32
                    if (::access(cand.c_str(), X_OK) == 0) return cand;
#else
                    return cand;
#endif
                }
            }
        }
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return std::nullopt;
}

ProcessResult run_process(
    const std::vector<std::string> &args,
    const std::optional<fs::path> &cwd,
    const std::map<std::string, std::string> &env_overrides,
    const std::optional<std::string> &stdin_data,
    bool capture_output,
    int timeout_sec) {
    if (args.empty()) throw EnvError("empty command");
#ifdef _WIN32
    auto quote_win = [](const std::string &a) -> std::string {
        if (a.empty()) return "\"\"";
        if (a.find_first_of(" \t\n\v\"") == std::string::npos) return a;
        std::string out = "\"";
        for (size_t i = 0; i < a.size(); ++i) {
            size_t bs = 0;
            while (i < a.size() && a[i] == '\\') { ++bs; ++i; }
            if (i == a.size()) {
                out.append(bs * 2, '\\');
            } else if (a[i] == '"') {
                out.append(bs * 2 + 1, '\\');
                out.push_back('"');
            } else {
                out.append(bs, '\\');
                out.push_back(a[i]);
            }
        }
        out.push_back('"');
        return out;
    };
    std::string cmdline;
    for (size_t i = 0; i < args.size(); ++i) {
        if (i > 0) cmdline.push_back(' ');
        cmdline += quote_win(args[i]);
    }

    auto utf8_to_wide = [](const std::string &s) -> std::wstring {
        if (s.empty()) return {};
        int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        std::wstring w(static_cast<size_t>(len), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], len);
        return w;
    };

    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE out_r = nullptr, out_w = nullptr, err_r = nullptr, err_w = nullptr;
    HANDLE in_r = nullptr, in_w = nullptr;
    if (capture_output) {
        CreatePipe(&out_r, &out_w, &sa, 0);
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
        CreatePipe(&err_r, &err_w, &sa, 0);
        SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);
    }
    if (stdin_data.has_value()) {
        CreatePipe(&in_r, &in_w, &sa, 0);
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    if (capture_output || stdin_data.has_value()) {
        si.dwFlags |= STARTF_USESTDHANDLES;
        si.hStdOutput = capture_output ? out_w : GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = capture_output ? err_w : GetStdHandle(STD_ERROR_HANDLE);
        si.hStdInput = stdin_data.has_value() ? in_r : GetStdHandle(STD_INPUT_HANDLE);
    }

    // Build merged environment block if overrides present
    std::wstring env_block;
    LPVOID env_ptr = nullptr;
    if (!env_overrides.empty()) {
        std::map<std::string, std::string> env_map;
        LPWCH raw = GetEnvironmentStringsW();
        if (raw) {
            const wchar_t *p = raw;
            while (*p) {
                std::wstring entry(p);
                p += entry.size() + 1;
                int n = WideCharToMultiByte(CP_UTF8, 0, entry.data(), static_cast<int>(entry.size()), nullptr, 0, nullptr, nullptr);
                std::string u8(static_cast<size_t>(n), '\0');
                WideCharToMultiByte(CP_UTF8, 0, entry.data(), static_cast<int>(entry.size()), &u8[0], n, nullptr, nullptr);
                auto eq = u8.find('=');
                if (eq != std::string::npos && eq > 0) {
                    env_map[u8.substr(0, eq)] = u8.substr(eq + 1);
                }
            }
            FreeEnvironmentStringsW(raw);
        }
        for (const auto &kv : env_overrides) env_map[kv.first] = kv.second;
        for (const auto &kv : env_map) {
            env_block += utf8_to_wide(kv.first + "=" + kv.second);
            env_block.push_back(L'\0');
        }
        env_block.push_back(L'\0');
        env_ptr = &env_block[0];
    }

    std::wstring wcmd = utf8_to_wide(cmdline);
    std::wstring wcwd = cwd.has_value() ? cwd->wstring() : std::wstring();
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(
        nullptr, &wcmd[0], nullptr, nullptr, TRUE,
        CREATE_UNICODE_ENVIRONMENT, env_ptr,
        cwd.has_value() ? wcwd.c_str() : nullptr, &si, &pi);

    if (out_w) CloseHandle(out_w);
    if (err_w) CloseHandle(err_w);
    if (in_r) CloseHandle(in_r);

    if (!ok) {
        if (out_r) CloseHandle(out_r);
        if (err_r) CloseHandle(err_r);
        if (in_w) CloseHandle(in_w);
        throw EnvError("failed to launch process: " + args[0]);
    }

    if (in_w && stdin_data.has_value()) {
        DWORD written = 0;
        if (!stdin_data->empty()) {
            WriteFile(in_w, stdin_data->data(), static_cast<DWORD>(stdin_data->size()), &written, nullptr);
        }
        CloseHandle(in_w);
    }

    ProcessResult res;
    auto read_pipe = [](HANDLE h, std::string &dst) {
        char buf[4096];
        DWORD got = 0;
        while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
            dst.append(buf, got);
        }
    };
    if (capture_output) {
        read_pipe(out_r, res.stdout_data);
        read_pipe(err_r, res.stderr_data);
        CloseHandle(out_r);
        CloseHandle(err_r);
    }
    DWORD wait_ms = (timeout_sec > 0) ? static_cast<DWORD>(timeout_sec * 1000) : INFINITE;
    if (WaitForSingleObject(pi.hProcess, wait_ms) == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 124);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        res.exit_code = 124;
        return res;
    }
    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    res.exit_code = static_cast<int>(ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return res;
#else
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int in_pipe[2] = {-1, -1};
    if (capture_output) {
        if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
            throw EnvError("pipe() failed");
        }
    }
    if (stdin_data.has_value()) {
        if (::pipe(in_pipe) != 0) throw EnvError("pipe() for stdin failed");
    }

    pid_t pid = ::fork();
    if (pid < 0) throw EnvError("fork() failed");

    if (pid == 0) {
        if (cwd.has_value()) {
            if (::chdir(cwd->c_str()) != 0) _exit(127);
        }
        if (capture_output) {
            ::dup2(out_pipe[1], STDOUT_FILENO);
            ::dup2(err_pipe[1], STDERR_FILENO);
            ::close(out_pipe[0]);
            ::close(out_pipe[1]);
            ::close(err_pipe[0]);
            ::close(err_pipe[1]);
        }
        if (stdin_data.has_value()) {
            ::dup2(in_pipe[0], STDIN_FILENO);
            ::close(in_pipe[0]);
            ::close(in_pipe[1]);
        }
        for (const auto &kv : env_overrides) {
            ::setenv(kv.first.c_str(), kv.second.c_str(), 1);
        }
        std::vector<char *> argv;
        argv.reserve(args.size() + 1);
        for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }

    if (capture_output) {
        ::close(out_pipe[1]);
        ::close(err_pipe[1]);
    }
    if (stdin_data.has_value()) {
        ::close(in_pipe[0]);
        const char *p = stdin_data->data();
        size_t rem = stdin_data->size();
        while (rem > 0) {
            ssize_t w = ::write(in_pipe[1], p, rem);
            if (w <= 0) break;
            p += w;
            rem -= static_cast<size_t>(w);
        }
        ::close(in_pipe[1]);
    }

    ProcessResult res;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec > 0 ? timeout_sec : 36000);
    if (capture_output) {
        ::fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
        ::fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);
        bool open_out = true, open_err = true;
        char buf[8192];
        while (open_out || open_err) {
            struct pollfd pfds[2];
            int nfds = 0;
            int out_idx = -1, err_idx = -1;
            if (open_out) {
                out_idx = nfds;
                pfds[nfds++] = {out_pipe[0], POLLIN, 0};
            }
            if (open_err) {
                err_idx = nfds;
                pfds[nfds++] = {err_pipe[0], POLLIN, 0};
            }
            int wait_ms = 200;
            if (timeout_sec > 0) {
                auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  deadline - std::chrono::steady_clock::now())
                                  .count();
                if (rem_ms <= 0) {
                    ::kill(pid, SIGKILL);
                    break;
                }
                wait_ms = static_cast<int>(std::min<long long>(wait_ms, rem_ms));
            }
            int pr = ::poll(pfds, static_cast<nfds_t>(nfds), wait_ms);
            if (pr < 0 && errno == EINTR) continue;
            if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
                if (n > 0) res.stdout_data.append(buf, static_cast<size_t>(n));
                else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) open_out = false;
            }
            if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t n = ::read(err_pipe[0], buf, sizeof(buf));
                if (n > 0) res.stderr_data.append(buf, static_cast<size_t>(n));
                else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) open_err = false;
            }
        }
        ::close(out_pipe[0]);
        ::close(err_pipe[0]);
    }

    int status = 0;
    while (true) {
        pid_t w = ::waitpid(pid, &status, timeout_sec > 0 ? WNOHANG : 0);
        if (w == pid) break;
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (timeout_sec > 0 && std::chrono::steady_clock::now() >= deadline) {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
            res.exit_code = 124;
            return res;
        }
        ::usleep(10000);
    }
    if (WIFEXITED(status)) res.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) res.exit_code = 128 + WTERMSIG(status);
    else res.exit_code = 1;
    return res;
#endif
}

// ============================================================================
// String Utilities
// ============================================================================
std::string trim(const std::string &s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string to_lower(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool starts_with(const std::string &s, const std::string &prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(const std::string &s, const std::string &suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::vector<std::string> split_lines(const std::string &s) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start < s.size()) {
        size_t nl = s.find('\n', start);
        if (nl == std::string::npos) {
            std::string line = s.substr(start);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            out.push_back(std::move(line));
            break;
        }
        std::string line = s.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        out.push_back(std::move(line));
        start = nl + 1;
    }
    return out;
}

}  // namespace plyfs_env
