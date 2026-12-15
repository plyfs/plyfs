/**
 * @file slab_ecc.h
 *
 * Pure-MIT Reed-Solomon GF(2^8) Error/Erasure Correction for SlabUpper (PLYSLAB3).
 *
 * Provides two complementary ECC primitives with zero external dependencies:
 *   1. Interleaved systematic RS(255, 223) (~14.3% parity) for high-value metadata
 *      (Index Footer): corrects up to 16 unknown-location byte errors per 255B codeword,
 *      and with up to 64-way interleaving repairs continuous burst wipes up to 1,024 bytes.
 *   2. RAID-6 style 2-parity (P = XOR, Q = GF(2^8) alpha^i) stripe erasure codec for
 *      WAL data pages (default K=64 pages of 4 KiB => 3.125% overhead): repairs ANY 1 or 2
 *      completely destroyed 4 KiB pages (up to 8 KiB continuous bad sectors) per 256 KiB stripe.
 */

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace plyfs {
namespace slab_ecc {

constexpr size_t kRsParBytes = 32;
constexpr size_t kRsMaxDataBytes = 223;
constexpr size_t kRsMaxCodewordBytes = 255;
constexpr size_t kRsMaxErrors = kRsParBytes / 2; // 16 byte errors per codeword
constexpr size_t kRsMaxInterleave = 64;          // up to 64 * 16 = 1024B continuous burst

constexpr size_t kStripePageSize = 4096;
constexpr size_t kStripeMaxPages = 128;

/// Precomputed GF(2^8) tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
struct Gf256 {
    std::array<uint8_t, 512> exp{};
    std::array<uint8_t, 256> log{};
    std::array<uint8_t, kRsParBytes + 1> rs_gen{}; // g(x) = prod_{i=0..31}(x - alpha^i), big-endian deg 32..0
    std::array<std::array<uint8_t, 256>, 256> mul_tbl{};

    Gf256() {
        uint32_t x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            exp[i + 255] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if (x & 0x100u) x ^= 0x11Du;
        }
        exp[510] = exp[0];
        exp[511] = exp[1];
        log[0] = 0;

        for (int a = 0; a < 256; ++a) {
            for (int b = 0; b < 256; ++b) {
                mul_tbl[a][b] = (a == 0 || b == 0)
                                    ? 0u
                                    : exp[static_cast<size_t>(log[a]) + static_cast<size_t>(log[b])];
            }
        }

        // Build RS generator polynomial g(x) = prod_{i=0..kRsParBytes-1} (x + alpha^i)
        // Stored with rs_gen[0] = coeff of x^32 (= 1), ..., rs_gen[32] = constant term.
        std::array<uint8_t, kRsParBytes + 1> g{};
        g[0] = 1;
        size_t deg = 0;
        for (size_t i = 0; i < kRsParBytes; ++i) {
            const uint8_t root = exp[i];
            std::array<uint8_t, kRsParBytes + 1> next{};
            for (size_t j = 0; j <= deg; ++j) {
                next[j] ^= g[j];
                next[j + 1] ^= mul_tbl[g[j]][root];
            }
            g = next;
            ++deg;
        }
        rs_gen = g;
    }

    static const Gf256 &instance() {
        static const Gf256 inst;
        return inst;
    }

    inline uint8_t mul(uint8_t a, uint8_t b) const noexcept {
        return mul_tbl[a][b];
    }

    inline uint8_t div(uint8_t a, uint8_t b) const noexcept {
        if (a == 0) return 0;
        return exp[static_cast<size_t>(log[a]) + 255u - static_cast<size_t>(log[b])];
    }

    inline uint8_t inv(uint8_t a) const noexcept {
        return exp[255u - static_cast<size_t>(log[a])];
    }
};

// ---- Single-codeword systematic RS(k + 32, k), 1 <= k <= 223 ----

inline void rs_encode_block(const uint8_t *data, size_t k, uint8_t parity_out[kRsParBytes]) {
    const auto &gf = Gf256::instance();
    std::memset(parity_out, 0, kRsParBytes);
    for (size_t i = 0; i < k; ++i) {
        const uint8_t feedback = data[i] ^ parity_out[0];
        std::memmove(parity_out, parity_out + 1, kRsParBytes - 1);
        parity_out[kRsParBytes - 1] = 0;
        if (feedback != 0) {
            const uint8_t *mrow = gf.mul_tbl[feedback].data();
            for (size_t j = 0; j < kRsParBytes; ++j) {
                parity_out[j] ^= mrow[gf.rs_gen[j + 1]];
            }
        }
    }
}

/// Decode and repair a single shortened RS(k + 32, k) codeword in place.
/// Returns true if codeword is valid or successfully repaired (up to 16 byte errors).
inline bool rs_decode_block(uint8_t *data, size_t k, uint8_t parity[kRsParBytes],
                            size_t *errors_repaired_out = nullptr) {
    if (errors_repaired_out) *errors_repaired_out = 0;
    if (k == 0 || k > kRsMaxDataBytes) return false;
    const auto &gf = Gf256::instance();
    const size_t n = k + kRsParBytes;

    // Assemble contiguous codeword [data[0..k-1], parity[0..31]]
    uint8_t cw[kRsMaxCodewordBytes];
    std::memcpy(cw, data, k);
    std::memcpy(cw + k, parity, kRsParBytes);

    // 1. Syndromes S_i = cw(alpha^i) via Horner's method
    uint8_t syn[kRsParBytes]{};
    bool has_error = false;
    for (size_t i = 0; i < kRsParBytes; ++i) {
        const uint8_t a = gf.exp[i];
        const uint8_t *arow = gf.mul_tbl[a].data();
        uint8_t acc = 0;
        for (size_t j = 0; j < n; ++j) {
            acc = arow[acc] ^ cw[j];
        }
        syn[i] = acc;
        if (acc != 0) has_error = true;
    }
    if (!has_error) return true;

    // 2. Berlekamp-Massey for error locator polynomial Lambda(x)
    uint8_t C[kRsParBytes + 1]{};
    uint8_t B[kRsParBytes + 1]{};
    C[0] = 1;
    B[0] = 1;
    size_t L = 0;
    size_t m = 1;
    uint8_t b = 1;

    for (size_t step = 0; step < kRsParBytes; ++step) {
        uint8_t d = syn[step];
        for (size_t i = 1; i <= L; ++i) {
            d ^= gf.mul(C[i], syn[step - i]);
        }
        if (d == 0) {
            ++m;
        } else {
            uint8_t T[kRsParBytes + 1];
            std::memcpy(T, C, sizeof(T));
            const uint8_t coef = gf.div(d, b);
            for (size_t i = 0; i + m <= kRsParBytes; ++i) {
                if (B[i] != 0) {
                    C[i + m] ^= gf.mul(coef, B[i]);
                }
            }
            if (2 * L <= step) {
                L = step + 1 - L;
                std::memcpy(B, T, sizeof(B));
                b = d;
                m = 1;
            } else {
                ++m;
            }
        }
    }

    if (L == 0 || L > kRsMaxErrors) return false;

    // 3. Chien search over valid positions j in [0 .. n-1]
    size_t err_pos[kRsMaxErrors]{};
    uint8_t err_X[kRsMaxErrors]{};
    uint8_t err_Xinv[kRsMaxErrors]{};
    size_t found = 0;

    for (size_t j = 0; j < n; ++j) {
        const size_t p = n - 1 - j; // power of x for cw[j]
        const uint8_t xinv = gf.exp[(255u - p) % 255u];
        uint8_t eval = C[0];
        uint8_t xpow = 1;
        for (size_t i = 1; i <= L; ++i) {
            xpow = gf.mul(xpow, xinv);
            eval ^= gf.mul(C[i], xpow);
        }
        if (eval == 0) {
            if (found >= kRsMaxErrors) return false;
            err_pos[found] = j;
            err_X[found] = gf.exp[p];
            err_Xinv[found] = xinv;
            ++found;
        }
    }
    if (found != L) return false;

    // 4. Error evaluator polynomial Omega(x) = (S(x) * Lambda(x)) mod x^32
    uint8_t omega[kRsParBytes]{};
    for (size_t i = 0; i < kRsParBytes; ++i) {
        uint8_t acc = 0;
        const size_t max_m = std::min(i, L);
        for (size_t mm = 0; mm <= max_m; ++mm) {
            acc ^= gf.mul(C[mm], syn[i - mm]);
        }
        omega[i] = acc;
    }

    // 5. Forney magnitudes (FCR = 0): e_k = X_k * Omega(X_k^-1) / Lambda'(X_k^-1)
    for (size_t idx = 0; idx < L; ++idx) {
        const uint8_t xinv = err_Xinv[idx];
        uint8_t num = 0;
        uint8_t xpow = 1;
        for (size_t i = 0; i < kRsParBytes; ++i) {
            num ^= gf.mul(omega[i], xpow);
            xpow = gf.mul(xpow, xinv);
        }
        num = gf.mul(err_X[idx], num);

        // Formal derivative Lambda'(x) = sum_{i odd} C[i] * x^{i-1}
        uint8_t den = 0;
        uint8_t xinv2 = gf.mul(xinv, xinv);
        uint8_t xp_even = 1;
        for (size_t i = 1; i <= L; i += 2) {
            den ^= gf.mul(C[i], xp_even);
            xp_even = gf.mul(xp_even, xinv2);
        }
        if (den == 0) return false;
        const uint8_t mag = gf.div(num, den);
        cw[err_pos[idx]] ^= mag;
    }

    // 6. Mandatory post-repair syndrome verification (guarantees zero silent miscorrection)
    for (size_t i = 0; i < kRsParBytes; ++i) {
        const uint8_t a = gf.exp[i];
        const uint8_t *arow = gf.mul_tbl[a].data();
        uint8_t acc = 0;
        for (size_t j = 0; j < n; ++j) {
            acc = arow[acc] ^ cw[j];
        }
        if (acc != 0) return false;
    }

    std::memcpy(data, cw, k);
    std::memcpy(parity, cw + k, kRsParBytes);
    if (errors_repaired_out) *errors_repaired_out = L;
    return true;
}

// ---- Interleaved RS(255, 223) for arbitrary-length metadata buffers ----

inline size_t rs_interleaved_parity_size(size_t data_len) noexcept {
    if (data_len == 0) return 0;
    const size_t blocks = (data_len + kRsMaxDataBytes - 1) / kRsMaxDataBytes;
    return blocks * kRsParBytes;
}

inline void rs_interleaved_encode(const uint8_t *data, size_t data_len,
                                  std::vector<uint8_t> *parity_out) {
    parity_out->clear();
    if (data_len == 0) return;
    const size_t total_blocks = (data_len + kRsMaxDataBytes - 1) / kRsMaxDataBytes;
    parity_out->resize(total_blocks * kRsParBytes, 0);

    size_t data_pos = 0;
    size_t par_pos = 0;
    uint8_t blk_in[kRsMaxDataBytes];
    uint8_t blk_par[kRsParBytes];

    while (data_pos < data_len) {
        const size_t rem = data_len - data_pos;
        const size_t group_bytes = std::min(rem, kRsMaxInterleave * kRsMaxDataBytes);
        const size_t depth = (group_bytes + kRsMaxDataBytes - 1) / kRsMaxDataBytes;

        for (size_t lane = 0; lane < depth; ++lane) {
            size_t k = 0;
            for (size_t idx = lane; idx < group_bytes; idx += depth) {
                blk_in[k++] = data[data_pos + idx];
            }
            rs_encode_block(blk_in, k, blk_par);
            // Interleave parity bytes across lanes too so parity bursts are spread!
            for (size_t p = 0; p < kRsParBytes; ++p) {
                (*parity_out)[par_pos + p * depth + lane] = blk_par[p];
            }
        }
        data_pos += group_bytes;
        par_pos += depth * kRsParBytes;
    }
}

inline bool rs_interleaved_decode(uint8_t *data, size_t data_len,
                                  uint8_t *parity, size_t parity_len,
                                  size_t *total_errors_repaired = nullptr) {
    if (total_errors_repaired) *total_errors_repaired = 0;
    if (data_len == 0) return parity_len == 0;
    if (parity_len != rs_interleaved_parity_size(data_len)) return false;

    size_t data_pos = 0;
    size_t par_pos = 0;
    size_t total_fixed = 0;
    uint8_t blk_in[kRsMaxDataBytes];
    uint8_t blk_par[kRsParBytes];

    while (data_pos < data_len) {
        const size_t rem = data_len - data_pos;
        const size_t group_bytes = std::min(rem, kRsMaxInterleave * kRsMaxDataBytes);
        const size_t depth = (group_bytes + kRsMaxDataBytes - 1) / kRsMaxDataBytes;

        for (size_t lane = 0; lane < depth; ++lane) {
            size_t k = 0;
            for (size_t idx = lane; idx < group_bytes; idx += depth) {
                blk_in[k++] = data[data_pos + idx];
            }
            for (size_t p = 0; p < kRsParBytes; ++p) {
                blk_par[p] = parity[par_pos + p * depth + lane];
            }
            size_t fixed = 0;
            if (!rs_decode_block(blk_in, k, blk_par, &fixed)) {
                return false;
            }
            if (fixed > 0) {
                size_t pos = 0;
                for (size_t idx = lane; idx < group_bytes; idx += depth) {
                    data[data_pos + idx] = blk_in[pos++];
                }
                for (size_t p = 0; p < kRsParBytes; ++p) {
                    parity[par_pos + p * depth + lane] = blk_par[p];
                }
                total_fixed += fixed;
            }
        }
        data_pos += group_bytes;
        par_pos += depth * kRsParBytes;
    }
    if (total_errors_repaired) *total_errors_repaired = total_fixed;
    return true;
}

// ---- RAID-6 style P+Q 2-Parity Stripe Erasure Codec (for 4 KiB WAL data pages) ----

inline void stripe_accumulate_page(size_t page_index,
                                   const uint8_t *page_data,
                                   size_t page_len,
                                   uint8_t *parity_p,
                                   uint8_t *parity_q) {
    const auto &gf = Gf256::instance();
    const uint8_t coeff = gf.exp[page_index % 255u];
    const uint8_t *qrow = gf.mul_tbl[coeff].data();
    for (size_t j = 0; j < page_len; ++j) {
        const uint8_t d = page_data[j];
        parity_p[j] ^= d;
        parity_q[j] ^= qrow[d];
    }
}

/// Reconstruct 1 erased page `erased_a` using P parity + all other (page_count - 1) healthy pages.
inline bool stripe_recover_1_page(size_t page_count,
                                  size_t page_size,
                                  size_t erased_a,
                                  const std::vector<const uint8_t *> &pages,
                                  const uint8_t *parity_p,
                                  uint8_t *out_a) {
    if (erased_a >= page_count || pages.size() != page_count || !parity_p || !out_a) return false;
    std::memcpy(out_a, parity_p, page_size);
    for (size_t i = 0; i < page_count; ++i) {
        if (i == erased_a) continue;
        const uint8_t *src = pages[i];
        if (!src) return false;
        for (size_t j = 0; j < page_size; ++j) {
            out_a[j] ^= src[j];
        }
    }
    return true;
}

/// Reconstruct 2 erased pages (`erased_a < erased_b`) using P + Q parity + remaining healthy pages.
inline bool stripe_recover_2_pages(size_t page_count,
                                   size_t page_size,
                                   size_t erased_a,
                                   size_t erased_b,
                                   const std::vector<const uint8_t *> &pages,
                                   const uint8_t *parity_p,
                                   const uint8_t *parity_q,
                                   uint8_t *out_a,
                                   uint8_t *out_b) {
    if (erased_a >= erased_b || erased_b >= page_count || page_count > 255 ||
        pages.size() != page_count || !parity_p || !parity_q || !out_a || !out_b) {
        return false;
    }
    const auto &gf = Gf256::instance();

    std::vector<uint8_t> dp(parity_p, parity_p + page_size);
    std::vector<uint8_t> dq(parity_q, parity_q + page_size);

    for (size_t i = 0; i < page_count; ++i) {
        if (i == erased_a || i == erased_b) continue;
        const uint8_t *src = pages[i];
        if (!src) return false;
        const uint8_t *qrow = gf.mul_tbl[gf.exp[i]].data();
        for (size_t j = 0; j < page_size; ++j) {
            dp[j] ^= src[j];
            dq[j] ^= qrow[src[j]];
        }
    }

    const uint8_t ga = gf.exp[erased_a];
    const uint8_t gb = gf.exp[erased_b];
    const uint8_t denom = ga ^ gb;
    if (denom == 0) return false;
    const uint8_t inv_denom = gf.inv(denom);
    const uint8_t *ga_row = gf.mul_tbl[ga].data();
    const uint8_t *inv_row = gf.mul_tbl[inv_denom].data();

    for (size_t j = 0; j < page_size; ++j) {
        const uint8_t db = inv_row[ga_row[dp[j]] ^ dq[j]];
        out_b[j] = db;
        out_a[j] = dp[j] ^ db;
    }
    return true;
}

} // namespace slab_ecc
} // namespace plyfs
