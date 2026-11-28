/**
 * @file test_fastfs_shared_content_store.cpp
 *
 * FA10A.1：独立 per-user SharedContentStore 核心的协议和本地发布回归。
 */
#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <windows.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

using fastfs::shared_content_store::BuildKey;
using fastfs::shared_content_store::ObjectDescriptor;
using fastfs::shared_content_store::ObjectDigest;
using fastfs::shared_content_store::ObjectDomain;
using fastfs::shared_content_store::Publisher;
using fastfs::shared_content_store::Store;

namespace {

int total = 0;
int failed = 0;

#define CHECK(name, expression)                                                   \
    do {                                                                          \
        ++total;                                                                 \
        if (expression)                                                           \
            std::printf("  PASS: %s\n", name);                                  \
        else {                                                                    \
            ++failed;                                                             \
            std::printf("  FAIL: %s\n", name);                                  \
        }                                                                         \
    } while (0)

void fill_id(fastfs_runtime_id *id, uint8_t seed) {
    fastfs_runtime_id_init(id);
    for (size_t i = 0; i != sizeof(id->bytes); ++i)
        id->bytes[i] = static_cast<uint8_t>(seed + i);
}

std::wstring unique_root(const wchar_t *name) {
    wchar_t current[MAX_PATH]{};
    const DWORD length = GetCurrentDirectoryW(MAX_PATH, current);
    if (length == 0 || length >= MAX_PATH) return {};
    return std::wstring(current) + L"\\fa10a_" + name + L"_" +
           std::to_wstring(GetCurrentProcessId()) + L"_" +
           std::to_wstring(GetTickCount64());
}

BuildKey make_key(uint8_t seed = 1) {
    BuildKey key;
    fill_id(&key.cache_domain_id, 0x20);
    key.object_domain = ObjectDomain::DecodedFile;
    key.producer = "fa10a.test/v1";
    key.reader_compat_version = 7;
    key.source_identity = {seed, static_cast<uint8_t>(seed + 1),
                           static_cast<uint8_t>(seed + 2), 0xa5};
    key.logical_selector = "entry/file.bin";
    for (size_t i = 0; i != key.options_digest.size(); ++i)
        key.options_digest[i] = static_cast<uint8_t>(seed + 0x30 + i);
    key.logical_size = 11;
    return key;
}

bool publish(Store *store,
             const BuildKey &key,
             const char *first,
             size_t first_size,
             const char *second,
             size_t second_size,
             ObjectDescriptor *descriptor,
             std::wstring *path,
             std::string *error) {
    std::unique_ptr<Publisher> publisher;
    if (store->begin_publish(key, &publisher, error) != FASTFS_STATUS_OK) {
        std::printf("    publish begin error: %s\n", error ? error->c_str() : "");
        return false;
    }
    if (publisher->write(first, first_size, error) != FASTFS_STATUS_OK ||
        publisher->write(second, second_size, error) != FASTFS_STATUS_OK ||
        publisher->finish(descriptor, error) != FASTFS_STATUS_OK) {
        std::printf("    publish finish error: %s\n", error ? error->c_str() : "");
        return false;
    }
    const bool verified = store->verify_object(*descriptor, path, error) == FASTFS_STATUS_OK;
    if (!verified)
        std::printf("    publish verify error: %s\n", error ? error->c_str() : "");
    return verified;
}

bool corrupt_one_byte(const std::wstring &path) {
    DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !SetFileAttributesW(path.c_str(), attributes & ~FILE_ATTRIBUTE_READONLY))
        return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER offset{};
    const bool positioned = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE;
    const uint8_t value = 0x5a;
    DWORD written = 0;
    const bool wrote = positioned && WriteFile(file, &value, 1, &written, nullptr) &&
                       written == 1 && FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return wrote && SetFileAttributesW(path.c_str(), attributes) != FALSE;
}

void test_encoding_and_rejection() {
    BuildKey key = make_key();
    ObjectDigest digest{};
    const char bytes[] = "hello world";
    std::string error;
    CHECK("computes non-zero domain-separated digest",
          fastfs::shared_content_store::compute_object_digest(
              ObjectDomain::DecodedFile, bytes, sizeof(bytes) - 1, &digest,
              &error) && digest.valid());

    std::vector<uint8_t> digest_bytes;
    std::vector<uint8_t> digest_bytes_again;
    std::vector<uint8_t> key_bytes;
    CHECK("encodes ObjectDigest canonically",
          fastfs::shared_content_store::encode_object_digest(
              digest, &digest_bytes, &error) &&
              fastfs::shared_content_store::encode_object_digest(
                  digest, &digest_bytes_again, &error) &&
              digest_bytes == digest_bytes_again);
    CHECK("type-domain encoding prevents digest/BuildKey collision",
          fastfs::shared_content_store::encode_build_key(key, &key_bytes, &error) &&
              digest_bytes != key_bytes);
    BuildKey decoded;
    std::vector<uint8_t> decoded_key_bytes;
    CHECK("BuildKey canonical encoding 可严格 roundtrip",
          fastfs::shared_content_store::decode_build_key(
              key_bytes.data(), key_bytes.size(), &decoded, &error) &&
              fastfs::shared_content_store::encode_build_key(
                  decoded, &decoded_key_bytes, &error) &&
              decoded_key_bytes == key_bytes);
    std::vector<uint8_t> truncated_key = key_bytes;
    truncated_key.pop_back();
    CHECK("BuildKey 截断输入被拒绝",
          !fastfs::shared_content_store::decode_build_key(
              truncated_key.data(), truncated_key.size(), &decoded, &error));
    std::vector<uint8_t> trailing_key = key_bytes;
    trailing_key.push_back(0);
    CHECK("BuildKey 尾随字节被拒绝",
          !fastfs::shared_content_store::decode_build_key(
              trailing_key.data(), trailing_key.size(), &decoded, &error));

    BuildKey changed = key;
    changed.logical_selector += ".changed";
    std::vector<uint8_t> changed_bytes;
    CHECK("BuildKey selector participates in canonical encoding",
          fastfs::shared_content_store::encode_build_key(
              changed, &changed_bytes, &error) && changed_bytes != key_bytes);

    BuildKey invalid = key;
    fastfs_runtime_id_init(&invalid.cache_domain_id);
    CHECK("rejects zero cache domain ID", !invalid.valid(&error));
    invalid = key;
    invalid.producer = std::string("bad\0producer", 12);
    CHECK("rejects embedded NUL in producer", !invalid.valid(&error));
    invalid = key;
    invalid.options_digest.fill(0);
    CHECK("rejects zero options digest", !invalid.valid(&error));

    ObjectDigest other_domain{};
    CHECK("object domain is part of digest input",
          fastfs::shared_content_store::compute_object_digest(
              ObjectDomain::RawFile, bytes, sizeof(bytes) - 1, &other_domain,
              &error) && other_domain != digest);
}

void test_publish_and_duplicate_reuse() {
    const std::wstring root = unique_root(L"publish");
    fastfs_runtime_id cache_domain{};
    fill_id(&cache_domain, 0x20);
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    std::unique_ptr<Store> store = Store::open(root, cache_domain, &status, &error);
    CHECK("opens isolated per-user Store domain", store != nullptr &&
                                                     status == FASTFS_STATUS_OK);
    if (!store) return;

    const char first[] = "hello";
    const char second[] = " world";
    BuildKey key = make_key();
    ObjectDescriptor descriptor;
    std::wstring path;
    CHECK("publishes through streaming staging and reopen verification",
          publish(store.get(), key, first, sizeof(first) - 1, second,
                  sizeof(second) - 1, &descriptor, &path, &error));
    CHECK("published descriptor has expected stored size and identity",
          descriptor.valid(&error) && descriptor.stored_size == 11 &&
              descriptor.logical_size == 11 &&
              descriptor.cache_domain_id.bytes[0] == 0x20);
    const DWORD attributes = GetFileAttributesW(path.c_str());
    CHECK("published final object is read-only",
          attributes != INVALID_FILE_ATTRIBUTES &&
              (attributes & FILE_ATTRIBUTE_READONLY) != 0);

    std::vector<uint8_t> encoded;
    ObjectDescriptor decoded;
    const bool descriptor_encoded =
        fastfs::shared_content_store::encode_object_descriptor(
            descriptor, &encoded, &error);
    const bool descriptor_decoded =
        descriptor_encoded &&
        fastfs::shared_content_store::decode_object_descriptor(
            encoded.data(), encoded.size(), &decoded, &error);
    if (!descriptor_encoded || !descriptor_decoded || decoded != descriptor)
        std::printf("    descriptor roundtrip error: %s (encoded=%d decoded=%d)\n",
                    error.c_str(), descriptor_encoded ? 1 : 0,
                    descriptor_decoded ? 1 : 0);
    CHECK("descriptor index canonical roundtrip",
          descriptor_encoded && descriptor_decoded && decoded == descriptor);

    ObjectDescriptor malformed;
    std::vector<uint8_t> truncated = encoded;
    truncated.pop_back();
    CHECK("descriptor decoder rejects truncation",
          descriptor_encoded &&
              !fastfs::shared_content_store::decode_object_descriptor(
                  truncated.data(), truncated.size(), &malformed, &error));
    std::vector<uint8_t> trailing = encoded;
    trailing.push_back(0);
    CHECK("descriptor decoder rejects trailing bytes",
          descriptor_encoded &&
              !fastfs::shared_content_store::decode_object_descriptor(
                  trailing.data(), trailing.size(), &malformed, &error));
    const size_t tag_size = std::strlen(
        "FastFS:SharedContentStore:ObjectDescriptor:v1");
    const size_t algorithm_offset = tag_size + sizeof(uint32_t) +
                                    sizeof(descriptor.cache_domain_id.bytes) +
                                    sizeof(uint32_t);
    std::vector<uint8_t> invalid_algorithm = encoded;
    invalid_algorithm[algorithm_offset] = 9;
    CHECK("descriptor decoder rejects unknown digest algorithm",
          descriptor_encoded &&
              !fastfs::shared_content_store::decode_object_descriptor(
                  invalid_algorithm.data(), invalid_algorithm.size(), &malformed,
                  &error));
    std::vector<uint8_t> invalid_digest_length = encoded;
    invalid_digest_length[algorithm_offset + sizeof(uint32_t)] = 31;
    CHECK("descriptor decoder rejects invalid digest extent",
          descriptor_encoded &&
              !fastfs::shared_content_store::decode_object_descriptor(
                  invalid_digest_length.data(), invalid_digest_length.size(),
                  &malformed, &error));

    ObjectDescriptor duplicate;
    std::wstring duplicate_path;
    CHECK("same BuildKey and bytes reuse immutable digest final",
          publish(store.get(), key, first, sizeof(first) - 1, second,
                  sizeof(second) - 1, &duplicate, &duplicate_path, &error) &&
              duplicate == descriptor && duplicate_path == path);

    BuildKey different_key = key;
    different_key.logical_selector = "entry/other.bin";
    ObjectDescriptor same_content;
    std::wstring same_content_path;
    CHECK("different BuildKey with same bytes reuses content object",
          publish(store.get(), different_key, first, sizeof(first) - 1, second,
                  sizeof(second) - 1, &same_content, &same_content_path,
                  &error) &&
              same_content.object_digest == descriptor.object_digest &&
              same_content_path == path);

    ObjectDescriptor different_content;
    std::wstring different_content_path;
    const char replacement[] = "goodbye";
    CHECK("different bytes receive a different content final",
          publish(store.get(), key, replacement, sizeof(replacement) - 1,
                  "", 0, &different_content, &different_content_path,
                  &error) &&
              different_content.object_digest != descriptor.object_digest &&
              different_content_path != path);

    CHECK("verify reopens the published object by descriptor",
          store->verify_object(descriptor, nullptr, &error) == FASTFS_STATUS_OK);

    ObjectDescriptor wrong_extent = descriptor;
    ++wrong_extent.stored_size;
    CHECK("object verification rejects a mismatched stored extent",
          store->verify_object(wrong_extent, nullptr, &error) !=
              FASTFS_STATUS_OK);

    CHECK("corrupt final object is rejected by digest verification",
          corrupt_one_byte(path) &&
              store->verify_object(descriptor, nullptr, &error) !=
                  FASTFS_STATUS_OK);
}

void test_invalid_descriptors() {
    const std::wstring root = unique_root(L"invalid");
    fastfs_runtime_id cache_domain{};
    fill_id(&cache_domain, 0x70);
    std::string error;
    fastfs_status_t empty_root_status = FASTFS_STATUS_OK;
    CHECK("empty Store root is rejected before path resolution",
          Store::open(L"", cache_domain, &empty_root_status, &error) == nullptr &&
              empty_root_status == FASTFS_STATUS_INVALID_ARGUMENT);
    std::unique_ptr<Store> store = Store::open(root, cache_domain, nullptr, &error);
    CHECK("invalid fixture Store opens", store != nullptr);
    if (!store) return;

    BuildKey key = make_key(3);
    key.cache_domain_id = cache_domain;
    ObjectDescriptor descriptor;
    descriptor.cache_domain_id = cache_domain;
    descriptor.object_domain = ObjectDomain::DecodedFile;
    CHECK("invalid zero digest descriptor is rejected",
          !descriptor.valid(&error) &&
              store->verify_object(descriptor, nullptr, &error) ==
                  FASTFS_STATUS_INVALID_ARGUMENT);

    ObjectDigest digest{};
    const char payload[] = "fixture";
    CHECK("fixture digest computes", fastfs::shared_content_store::compute_object_digest(
                                           ObjectDomain::DecodedFile, payload,
                                           sizeof(payload) - 1, &digest, &error));
    descriptor.object_digest = digest;
    descriptor.producer = key.producer;
    descriptor.reader_compat_version = key.reader_compat_version;
    descriptor.stored_size = sizeof(payload) - 1;
    fill_id(&descriptor.cache_domain_id, 0x71);
    CHECK("descriptor from another cache domain is rejected",
          descriptor.valid(&error) &&
              store->verify_object(descriptor, nullptr, &error) ==
                  FASTFS_STATUS_INVALID_ARGUMENT);
}

} // namespace

int main() {
    std::printf("FA10A.1 SharedContentStore tests\n");
    test_encoding_and_rejection();
    test_publish_and_duplicate_reuse();
    test_invalid_descriptors();
    std::printf("Summary: %d total, %d failed\n", total, failed);
    return failed == 0 ? 0 : 1;
}
