/**
 * @file object_digest.h
 *
 * P38 Inject 对象的强内容摘要。该类型只描述逻辑对象身份，
 * 不等同于 ContentId，也不携带路径、进程或缓存布局信息。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

enum class ObjectDigestAlgorithm : uint16_t {
    Sha256 = 1,
};

enum class ObjectDigestDomain : uint16_t {
    InjectFileV1 = 1,
};

struct ObjectDigest {
    static constexpr uint16_t kVersion = 1;
    static constexpr size_t kByteSize = 32;

    uint16_t version = kVersion;
    ObjectDigestAlgorithm algorithm = ObjectDigestAlgorithm::Sha256;
    ObjectDigestDomain domain = ObjectDigestDomain::InjectFileV1;
    uint16_t reserved = 0;
    uint64_t logical_size = 0;
    std::array<uint8_t, kByteSize> bytes{};

    bool valid() const noexcept {
        bool has_digest_byte = false;
        for (uint8_t byte : bytes) {
            if (byte != 0) {
                has_digest_byte = true;
                break;
            }
        }
        return version == kVersion &&
            algorithm == ObjectDigestAlgorithm::Sha256 &&
            domain == ObjectDigestDomain::InjectFileV1 &&
            reserved == 0 && has_digest_byte;
    }

    bool operator==(const ObjectDigest &other) const noexcept {
        return version == other.version &&
            algorithm == other.algorithm &&
            domain == other.domain &&
            reserved == other.reserved &&
            logical_size == other.logical_size &&
            bytes == other.bytes;
    }

    bool operator!=(const ObjectDigest &other) const noexcept {
        return !(*this == other);
    }
};
