/**
 * @file ed25519_verify.h
 *
 * Pure-MIT, zero-dependency RFC 8032 Ed25519 signature verification and
 * SHA-256/SHA-512 helpers for PlyFS signed update manifest verification.
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace plyfs::update {

/// Compute SHA-256 digest of `data[0..len)`.
std::array<uint8_t, 32> sha256(const uint8_t *data, size_t len);

/// Compute SHA-256 digest of a file on disk (streaming, 64 KiB chunks).
bool sha256_file(const std::string &path,
                 std::array<uint8_t, 32> *out,
                 uint64_t *bytes_read = nullptr,
                 std::string *error = nullptr);

/// Compute SHA-512 digest of `data[0..len)`.
std::array<uint8_t, 64> sha512(const uint8_t *data, size_t len);

/// Verify an RFC 8032 Ed25519 signature (`sig[64]`) over `msg[0..msg_len)`
/// using `pubkey[32]`. Enforces canonical S < L and valid curve point decoding.
bool ed25519_verify(const uint8_t sig[64],
                    const uint8_t *msg,
                    size_t msg_len,
                    const uint8_t pubkey[32]);

/// Encode bytes to lowercase hexadecimal string.
std::string hex_encode(const uint8_t *data, size_t len);

/// Decode hexadecimal string into exact byte vector (rejects odd length / invalid chars).
bool hex_decode(std::string_view hex, std::vector<uint8_t> *out);

/// Decode standard Base64 string (ignores ASCII whitespace, validates padding).
bool base64_decode(std::string_view b64, std::vector<uint8_t> *out);

} // namespace plyfs::update
