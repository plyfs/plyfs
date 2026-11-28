#include "service_generation_authority.h"

#include <windows.h>

#include <algorithm>
#include <cstring>
#include <vector>

#include <bcrypt.h>

namespace fastfs::service {
namespace {

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message;
}

bool valid_id(const fastfs_runtime_id &id, bool nonzero)
{
    return fastfs_runtime_id_is_valid(&id) &&
           (!nonzero || !fastfs_runtime_id_is_zero(&id));
}

bool raw_id_bytes_are_zero(const fastfs_runtime_id &id) noexcept
{
    for (uint8_t byte : id.bytes) {
        if (byte != 0) return false;
    }
    return true;
}

bool optional_id_is_valid(const fastfs_runtime_id &id) noexcept
{
    /* C++ aggregate zero initialization is accepted for optional parent/owner IDs. */
    const bool zero_initialized = id.struct_size == 0 &&
                                  id.abi_version == 0 &&
                                  raw_id_bytes_are_zero(id);
    return zero_initialized ||
           (valid_id(id, false) && raw_id_bytes_are_zero(id)) ||
           valid_id(id, true);
}

bool equal_id(const fastfs_runtime_id &left,
              const fastfs_runtime_id &right) noexcept
{
    if (raw_id_bytes_are_zero(left) && raw_id_bytes_are_zero(right)) {
        return true;
    }
    return valid_id(left, false) && valid_id(right, false) &&
           std::memcmp(left.bytes, right.bytes, sizeof(left.bytes)) == 0;
}

bool digest_is_zero(const std::array<uint8_t, 32> &digest) noexcept
{
    for (uint8_t byte : digest) {
        if (byte != 0) return false;
    }
    return true;
}

bool sha256_bytes(const uint8_t *data,
                  size_t size,
                  std::array<uint8_t, 32> *output) noexcept
{
    if (data == nullptr || output == nullptr || size > 0xffffffffu) {
        return false;
    }
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> hash_object;
    DWORD object_size = 0;
    DWORD result_size = 0;
    bool success = BCryptOpenAlgorithmProvider(
                       &algorithm,
                       BCRYPT_SHA256_ALGORITHM,
                       nullptr,
                       0) == 0 &&
                   BCryptGetProperty(algorithm,
                                     BCRYPT_OBJECT_LENGTH,
                                     reinterpret_cast<PUCHAR>(&object_size),
                                     sizeof(object_size),
                                     &result_size,
                                     0) == 0 &&
                   object_size != 0;
    if (success) {
        try {
            hash_object.assign(object_size, 0);
        } catch (...) {
            success = false;
        }
    }
    if (success) {
        success = BCryptCreateHash(algorithm,
                                   &hash,
                                   hash_object.data(),
                                   object_size,
                                   nullptr,
                                   0,
                                   0) == 0;
    }
    if (success) {
        success = BCryptHashData(hash,
                                 const_cast<PUCHAR>(data),
                                 static_cast<ULONG>(size),
                                 0) == 0;
    }
    if (success) {
        success = BCryptFinishHash(hash,
                                   output->data(),
                                   static_cast<ULONG>(output->size()),
                                   0) == 0;
    }
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    return success;
}

void append_u32(std::vector<uint8_t> *output, uint32_t value)
{
    for (unsigned index = 0; index != 4; ++index) {
        output->push_back(static_cast<uint8_t>(value >> (index * 8)));
    }
}

void append_u64(std::vector<uint8_t> *output, uint64_t value)
{
    for (unsigned index = 0; index != 8; ++index) {
        output->push_back(static_cast<uint8_t>(value >> (index * 8)));
    }
}

bool read_u32(const uint8_t *data, size_t size, size_t *offset, uint32_t *out)
{
    if (data == nullptr || offset == nullptr || out == nullptr ||
        *offset > size || size - *offset < 4) {
        return false;
    }
    uint32_t value = 0;
    for (unsigned index = 0; index != 4; ++index) {
        value |= static_cast<uint32_t>(data[*offset + index]) << (index * 8);
    }
    *offset += 4;
    *out = value;
    return true;
}

bool read_u64(const uint8_t *data, size_t size, size_t *offset, uint64_t *out)
{
    if (data == nullptr || offset == nullptr || out == nullptr ||
        *offset > size || size - *offset < 8) {
        return false;
    }
    uint64_t value = 0;
    for (unsigned index = 0; index != 8; ++index) {
        value |= static_cast<uint64_t>(data[*offset + index]) << (index * 8);
    }
    *offset += 8;
    *out = value;
    return true;
}

void append_id(std::vector<uint8_t> *output, const fastfs_runtime_id &id)
{
    output->insert(output->end(), id.bytes, id.bytes + sizeof(id.bytes));
}

bool read_id(const uint8_t *data,
             size_t size,
             size_t *offset,
             fastfs_runtime_id *out)
{
    if (data == nullptr || offset == nullptr || out == nullptr ||
        *offset > size || size - *offset < sizeof(out->bytes)) {
        return false;
    }
    fastfs_runtime_id_init(out);
    std::memcpy(out->bytes, data + *offset, sizeof(out->bytes));
    *offset += sizeof(out->bytes);
    return true;
}

bool write_exact(HANDLE file, const uint8_t *data, size_t size)
{
    while (size != 0) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(size, static_cast<size_t>(0x7fffffff)));
        DWORD written = 0;
        if (WriteFile(file, data, chunk, &written, nullptr) == FALSE ||
            written != chunk) {
            return false;
        }
        data += written;
        size -= written;
    }
    return true;
}

bool read_exact(HANDLE file, std::vector<uint8_t> *output)
{
    if (file == INVALID_HANDLE_VALUE || output == nullptr) return false;
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) == FALSE || size.QuadPart < 0 ||
        static_cast<ULONGLONG>(size.QuadPart) >
            kGenerationAuthorityManifestMaxBytes) {
        return false;
    }
    output->assign(static_cast<size_t>(size.QuadPart), 0);
    size_t offset = 0;
    while (offset != output->size()) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(output->size() - offset,
                             static_cast<size_t>(0x7fffffff)));
        DWORD got = 0;
        if (ReadFile(file, output->data() + offset, chunk, &got, nullptr) ==
                FALSE ||
            got != chunk) {
            return false;
        }
        offset += got;
    }
    return true;
}

bool regular_path(const std::wstring &path, bool allow_missing)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) return allow_missing;
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool safe_parent_directory(const std::wstring &path)
{
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return false;
    const std::wstring parent = path.substr(0, slash);
    if (parent.empty()) return false;
    const DWORD attributes = GetFileAttributesW(parent.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool read_file_bytes(const std::wstring &path,
                     std::vector<uint8_t> *bytes,
                     std::string *error)
{
    if (bytes == nullptr || !regular_path(path, false)) {
        set_error(error, "manifest path is missing, directory, or reparse");
        return false;
    }
    HANDLE file = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "cannot open generation authority manifest");
        return false;
    }
    const bool result = read_exact(file, bytes);
    CloseHandle(file);
    if (!result) set_error(error, "generation authority manifest read failed");
    return result;
}

std::wstring id_hex(const fastfs_runtime_id &id)
{
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring result;
    result.reserve(sizeof(id.bytes) * 2);
    for (uint8_t byte : id.bytes) {
        result.push_back(kHex[(byte >> 4) & 0x0f]);
        result.push_back(kHex[byte & 0x0f]);
    }
    return result;
}

class ManifestPublishLock final {
public:
    ~ManifestPublishLock()
    {
        if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
        if (!path_.empty()) DeleteFileW(path_.c_str());
    }

    bool acquire(const std::wstring &manifest_path, std::string *error)
    {
        path_ = manifest_path + L".lock";
        handle_ = CreateFileW(path_.c_str(),
                              GENERIC_READ | GENERIC_WRITE,
                              0,
                              nullptr,
                              CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                              nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            set_error(error, "generation authority manifest update is busy");
            path_.clear();
            return false;
        }
        return true;
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    std::wstring path_;
};

} // namespace

bool generation_authority_state_is_valid(
    GenerationAuthorityState state) noexcept
{
    const uint32_t value = static_cast<uint32_t>(state);
    return value >= static_cast<uint32_t>(GenerationAuthorityState::Published) &&
           value <= static_cast<uint32_t>(GenerationAuthorityState::Reclaimable);
}

bool generation_authority_record_path(
    const std::wstring &directory,
    const GenerationAuthorityKey &key,
    std::wstring *output,
    std::string *error)
{
    if (output != nullptr) output->clear();
    if (output == nullptr || directory.empty() || !key.is_valid()) {
        set_error(error, "generation authority record path is invalid");
        return false;
    }
    *output = directory + L"\\" + id_hex(key.mount_id) + L"-" +
              id_hex(key.view_id) + L".fga";
    return true;
}

bool make_generation_authority_owner_lease_id(
    fastfs_runtime_id *output) noexcept
{
    if (output == nullptr) return false;
    fastfs_runtime_id_init(output);
    if (BCryptGenRandom(nullptr,
                        output->bytes,
                        static_cast<ULONG>(sizeof(output->bytes)),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        fastfs_runtime_id_init(output);
        return false;
    }
    if (fastfs_runtime_id_is_zero(output)) {
        fastfs_runtime_id_init(output);
        return false;
    }
    return true;
}

bool GenerationAuthorityManifest::is_valid(std::string *error) const noexcept
{
    if (schema_version != kGenerationAuthorityManifestSchema) {
        set_error(error, "unsupported generation authority manifest schema");
        return false;
    }
    if (!valid_id(mount_id, true) || !valid_id(view_id, true) ||
        !valid_id(current_generation_id, true) ||
        !optional_id_is_valid(parent_generation_id) || revision == 0 ||
        !generation_authority_state_is_valid(state)) {
        set_error(error, "invalid generation authority manifest identity");
        return false;
    }
    if (state == GenerationAuthorityState::Active &&
        (service_epoch == 0 || !valid_id(owner_lease_id, true))) {
        set_error(error, "active generation authority requires epoch and lease");
        return false;
    }
    if (state == GenerationAuthorityState::Published &&
        (!optional_id_is_valid(owner_lease_id) || service_epoch != 0)) {
        set_error(error, "published generation authority cannot carry owner lease");
        return false;
    }
    if (state != GenerationAuthorityState::Published && service_epoch == 0) {
        set_error(error, "non-published generation authority requires epoch");
        return false;
    }
    if (digest_is_zero(artifact_digest)) {
        set_error(error, "generation authority artifact digest is missing");
        return false;
    }
    return true;
}

bool generation_authority_manifest_equal(
    const GenerationAuthorityManifest &left,
    const GenerationAuthorityManifest &right) noexcept
{
    return left.schema_version == right.schema_version &&
           equal_id(left.mount_id, right.mount_id) &&
           equal_id(left.view_id, right.view_id) &&
           equal_id(left.current_generation_id,
                    right.current_generation_id) &&
           equal_id(left.parent_generation_id, right.parent_generation_id) &&
           left.revision == right.revision &&
           left.service_epoch == right.service_epoch &&
           equal_id(left.owner_lease_id, right.owner_lease_id) &&
           left.state == right.state &&
           left.artifact_digest == right.artifact_digest;
}

bool encode_generation_authority_manifest(
    const GenerationAuthorityManifest &manifest,
    std::vector<uint8_t> *output,
    std::string *error)
{
    if (output == nullptr || !manifest.is_valid(error)) return false;
    output->clear();
    output->reserve(kGenerationAuthorityManifestEncodedSize);
    append_u32(output, kGenerationAuthorityManifestMagic);
    append_u32(output, manifest.schema_version);
    append_u32(output,
               static_cast<uint32_t>(kGenerationAuthorityManifestEncodedSize));
    append_u32(output, 0);
    append_id(output, manifest.mount_id);
    append_id(output, manifest.view_id);
    append_id(output, manifest.current_generation_id);
    append_id(output, manifest.parent_generation_id);
    append_u64(output, manifest.revision);
    append_u64(output, manifest.service_epoch);
    append_id(output, manifest.owner_lease_id);
    append_u32(output, static_cast<uint32_t>(manifest.state));
    append_u32(output, 0);
    output->insert(output->end(),
                   manifest.artifact_digest.begin(),
                   manifest.artifact_digest.end());
    output->insert(output->end(), 32, 0);
    output->insert(output->end(), 8, 0);
    if (output->size() != kGenerationAuthorityManifestEncodedSize) {
        set_error(error, "generation authority manifest layout error");
        output->clear();
        return false;
    }
    std::array<uint8_t, 32> digest{};
    if (!sha256_bytes(output->data(), output->size(), &digest)) {
        set_error(error, "generation authority manifest digest failed");
        output->clear();
        return false;
    }
    std::copy(digest.begin(), digest.end(), output->begin() + 152);
    return true;
}

bool decode_generation_authority_manifest(
    const void *data,
    size_t size,
    GenerationAuthorityManifest *output,
    std::string *error)
{
    if (data == nullptr || output == nullptr ||
        size != kGenerationAuthorityManifestEncodedSize) {
        set_error(error, "generation authority manifest size is invalid");
        return false;
    }
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    uint32_t magic = 0;
    uint32_t schema = 0;
    uint32_t encoded_size = 0;
    uint32_t reserved = 0;
    uint64_t revision = 0;
    uint64_t service_epoch = 0;
    uint32_t state = 0;
    uint32_t state_reserved = 0;
    GenerationAuthorityManifest result;
    if (!read_u32(bytes, size, &offset, &magic) ||
        !read_u32(bytes, size, &offset, &schema) ||
        !read_u32(bytes, size, &offset, &encoded_size) ||
        !read_u32(bytes, size, &offset, &reserved) ||
        !read_id(bytes, size, &offset, &result.mount_id) ||
        !read_id(bytes, size, &offset, &result.view_id) ||
        !read_id(bytes, size, &offset, &result.current_generation_id) ||
        !read_id(bytes, size, &offset, &result.parent_generation_id) ||
        !read_u64(bytes, size, &offset, &revision) ||
        !read_u64(bytes, size, &offset, &service_epoch) ||
        !read_id(bytes, size, &offset, &result.owner_lease_id) ||
        !read_u32(bytes, size, &offset, &state) ||
        !read_u32(bytes, size, &offset, &state_reserved) ||
        magic != kGenerationAuthorityManifestMagic ||
        schema != kGenerationAuthorityManifestSchema ||
        encoded_size != kGenerationAuthorityManifestEncodedSize ||
        reserved != 0 || state_reserved != 0 ||
        size - offset < 32 + 32 + 8) {
        set_error(error, "generation authority manifest header is invalid");
        return false;
    }
    std::memcpy(result.artifact_digest.data(),
                bytes + offset,
                result.artifact_digest.size());
    offset += result.artifact_digest.size();
    std::memcpy(result.manifest_digest.data(),
                bytes + offset,
                result.manifest_digest.size());
    offset += result.manifest_digest.size();
    bool tail_is_zero = true;
    for (size_t index = 0; index != 8; ++index) {
        if (bytes[offset + index] != 0) tail_is_zero = false;
    }
    offset += 8;
    if (!tail_is_zero || offset != kGenerationAuthorityManifestEncodedSize) {
        set_error(error, "generation authority manifest reserved bytes are nonzero");
        return false;
    }
    result.schema_version = schema;
    result.revision = revision;
    result.service_epoch = service_epoch;
    result.state = static_cast<GenerationAuthorityState>(state);
    if (digest_is_zero(result.manifest_digest)) {
        set_error(error, "generation authority manifest digest is missing");
        return false;
    }
    std::vector<uint8_t> canonical(bytes, bytes + size);
    std::fill(canonical.begin() + 152, canonical.begin() + 184, 0);
    std::array<uint8_t, 32> expected_digest{};
    if (!sha256_bytes(canonical.data(), canonical.size(), &expected_digest) ||
        expected_digest != result.manifest_digest) {
        set_error(error, "generation authority manifest digest mismatches");
        return false;
    }
    if (!result.is_valid(error)) return false;
    *output = result;
    return true;
}

bool read_generation_authority_manifest(
    const std::wstring &path,
    GenerationAuthorityManifest *output,
    std::string *error)
{
    std::vector<uint8_t> bytes;
    return read_file_bytes(path, &bytes, error) &&
           decode_generation_authority_manifest(
               bytes.data(), bytes.size(), output, error);
}

bool read_verified_generation_authority_manifest(
    const std::wstring &path,
    VerifiedGenerationAuthorityRecord *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "verified generation authority output is null");
        return false;
    }
    *output = VerifiedGenerationAuthorityRecord{};
    GenerationAuthorityManifest manifest;
    if (!read_generation_authority_manifest(path, &manifest, error)) {
        return false;
    }
    output->manifest_ = manifest;
    output->verified_ = true;
    return true;
}

bool publish_generation_authority_manifest(
    const std::wstring &path,
    const GenerationAuthorityManifest &manifest,
    uint64_t expected_revision,
    uint64_t expected_service_epoch,
    std::string *error)
{
    if (path.empty() || !safe_parent_directory(path) ||
        !manifest.is_valid(error)) {
        if (path.empty() || !safe_parent_directory(path)) {
            set_error(error, "manifest parent directory is missing or reparse");
        }
        return false;
    }

    if (manifest.state == GenerationAuthorityState::Published) {
        if (expected_service_epoch != 0) {
            set_error(error, "published manifest cannot use Service epoch");
            return false;
        }
    } else if (manifest.service_epoch != expected_service_epoch ||
               expected_service_epoch == 0) {
        set_error(error, "manifest Service epoch is stale");
        return false;
    }
    ManifestPublishLock publish_lock;
    if (!publish_lock.acquire(path, error)) return false;

    const DWORD path_attributes = GetFileAttributesW(path.c_str());
    const bool exists = path_attributes != INVALID_FILE_ATTRIBUTES;
    if (!exists) {
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PATH_NOT_FOUND) {
            set_error(error, "cannot inspect generation authority target");
            return false;
        }
    }
    GenerationAuthorityManifest current;
    if (exists) {
        if (!read_generation_authority_manifest(path, &current, error)) {
            return false;
        }
        if (expected_revision == UINT64_MAX ||
            current.revision != expected_revision ||
            manifest.revision != expected_revision + 1) {
            set_error(error, "stale generation authority revision");
            return false;
        }
    } else if (expected_revision != 0 || manifest.revision != 1) {
        set_error(error, "initial generation authority revision is invalid");
        return false;
    }

    std::vector<uint8_t> bytes;
    if (!encode_generation_authority_manifest(manifest, &bytes, error)) {
        return false;
    }
    std::wstring temporary;
    HANDLE file = INVALID_HANDLE_VALUE;
    for (unsigned attempt = 0; attempt != 8; ++attempt) {
        temporary = path + L".tmp-" + std::to_wstring(GetCurrentProcessId()) +
                    L"-" + std::to_wstring(GetTickCount64()) + L"-" +
                    std::to_wstring(attempt);
        file = CreateFileW(temporary.c_str(),
                           GENERIC_WRITE,
                           0,
                           nullptr,
                           CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                           nullptr);
        if (file != INVALID_HANDLE_VALUE) break;
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_EXISTS && detail != ERROR_ALREADY_EXISTS) {
            break;
        }
    }
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "cannot create generation authority temporary file");
        return false;
    }
    bool success = write_exact(file, bytes.data(), bytes.size()) &&
                   FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    if (!success) {
        DeleteFileW(temporary.c_str());
        set_error(error, "cannot flush generation authority manifest");
        return false;
    }

    GenerationAuthorityManifest reopened;
    success = read_generation_authority_manifest(temporary, &reopened, error) &&
              generation_authority_manifest_equal(reopened, manifest);
    if (!success) {
        DeleteFileW(temporary.c_str());
        if (error == nullptr || error->empty()) {
            set_error(error, "generation authority temporary reopen mismatch");
        }
        return false;
    }
    if (!regular_path(path, true)) {
        DeleteFileW(temporary.c_str());
        set_error(error, "generation authority target is directory or reparse");
        return false;
    }
    if (MoveFileExW(temporary.c_str(),
                    path.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ==
        FALSE) {
        DeleteFileW(temporary.c_str());
        set_error(error, "cannot atomically publish generation authority");
        return false;
    }
    return true;
}

bool GenerationAuthorityKey::is_valid() const noexcept
{
    return valid_id(mount_id, true) && valid_id(view_id, true);
}

bool generation_authority_key_equal(
    const GenerationAuthorityKey &left,
    const GenerationAuthorityKey &right) noexcept
{
    return equal_id(left.mount_id, right.mount_id) &&
           equal_id(left.view_id, right.view_id);
}

bool GenerationAuthorityLease::is_valid() const noexcept
{
    return valid_id(mount_id, true) && valid_id(view_id, true) &&
           valid_id(generation_id, true) && valid_id(lease_id, true) &&
           service_epoch != 0 && fencing_revision != 0;
}

ServiceGenerationAuthorityRegistry::ServiceGenerationAuthorityRegistry(
    uint64_t service_epoch)
    : service_epoch_(service_epoch), ready_(service_epoch != 0)
{
}

uint64_t ServiceGenerationAuthorityRegistry::service_epoch() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return service_epoch_;
}

bool ServiceGenerationAuthorityRegistry::ready() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return ready_;
}

ServiceGenerationAuthorityRegistry::IdBytes
ServiceGenerationAuthorityRegistry::make_id_bytes(
    const fastfs_runtime_id &id) noexcept
{
    IdBytes result{};
    std::memcpy(result.data(), id.bytes, result.size());
    return result;
}

ServiceGenerationAuthorityRegistry::Key
ServiceGenerationAuthorityRegistry::make_key(
    const GenerationAuthorityKey &key) noexcept
{
    return Key{make_id_bytes(key.mount_id), make_id_bytes(key.view_id)};
}

ServiceGenerationAuthorityRegistry::Key
ServiceGenerationAuthorityRegistry::make_key(
    const GenerationAuthorityManifest &manifest) noexcept
{
    return Key{make_id_bytes(manifest.mount_id),
               make_id_bytes(manifest.view_id)};
}

bool ServiceGenerationAuthorityRegistry::make_random_id(
    fastfs_runtime_id *id) noexcept
{
    return make_generation_authority_owner_lease_id(id);
}

bool ServiceGenerationAuthorityRegistry::lease_matches(
    const GenerationAuthorityLease &left,
    const GenerationAuthorityLease &right) noexcept
{
    return left.is_valid() && right.is_valid() &&
           equal_id(left.mount_id, right.mount_id) &&
           equal_id(left.view_id, right.view_id) &&
           equal_id(left.generation_id, right.generation_id) &&
           equal_id(left.lease_id, right.lease_id) &&
           left.service_epoch == right.service_epoch &&
           left.fencing_revision == right.fencing_revision;
}

bool ServiceGenerationAuthorityRegistry::owner_lease_matches_locked(
    const Key &key,
    const GenerationAuthorityLease &lease,
    ResourceRecord **resource,
    std::string *error) const
{
    if (resource != nullptr) *resource = nullptr;
    if (!lease.is_valid()) {
        set_error(error, "generation authority owner lease is invalid");
        return false;
    }
    const auto resource_iterator = resources_.find(key);
    if (resource_iterator == resources_.end() ||
        !resource_iterator->second.authority_bound) {
        set_error(error, "generation authority is not bound");
        return false;
    }
    const auto lease_iterator = leases_.find(make_id_bytes(lease.lease_id));
    const GenerationAuthorityManifest &current = resource_iterator->second.current;
    if (lease_iterator == leases_.end() || !lease_iterator->second.owner ||
        !lease_matches(lease_iterator->second.lease, lease) ||
        lease.service_epoch != service_epoch_ ||
        !equal_id(current.mount_id, lease.mount_id) ||
        !equal_id(current.view_id, lease.view_id) ||
        !equal_id(current.current_generation_id, lease.generation_id) ||
        current.revision != lease.fencing_revision ||
        current.service_epoch != lease.service_epoch ||
        !equal_id(current.owner_lease_id, lease.lease_id) ||
        current.state != GenerationAuthorityState::Active) {
        set_error(error, "generation authority owner lease is stale");
        return false;
    }
    if (resource != nullptr) {
        *resource = const_cast<ResourceRecord *>(&resource_iterator->second);
    }
    return true;
}

bool ServiceGenerationAuthorityRegistry::restore_persisted(
    const GenerationAuthorityManifest &manifest,
    std::string *error)
{
    (void)manifest;
    set_error(error, "verified persisted generation authority record required");
    return false;
}

bool ServiceGenerationAuthorityRegistry::restore_verified_persisted(
    const VerifiedGenerationAuthorityRecord &record,
    std::string *error)
{
    if (!record.is_verified() || !record.manifest().is_valid(error) ||
        record.manifest().state != GenerationAuthorityState::Active) {
        set_error(error, "only verified active manifest can be restored as current");
        return false;
    }
    const GenerationAuthorityManifest &manifest = record.manifest();
    std::lock_guard<std::mutex> lock(mutex_);
    const Key key = make_key(manifest);
    const auto iterator = resources_.find(key);
    if (iterator != resources_.end()) {
        if (!generation_authority_manifest_equal(iterator->second.current,
                                                 manifest)) {
            set_error(error, "conflicting persisted generation authority");
            return false;
        }
        return true;
    }
    ResourceRecord resource_record;
    resource_record.current = manifest;
    resource_record.authority_bound = false;
    resources_.emplace(key, resource_record);
    return true;
}

bool ServiceGenerationAuthorityRegistry::publish_initial(
    const GenerationAuthorityManifest &manifest,
    uint64_t expected_revision,
    std::string *error)
{
    if (!manifest.is_valid(error) ||
        manifest.state != GenerationAuthorityState::Active ||
        expected_revision != 0) {
        set_error(error, "initial generation authority candidate is invalid");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || manifest.service_epoch != service_epoch_ ||
        manifest.revision != 1) {
        set_error(error, "initial generation authority epoch or revision is stale");
        return false;
    }
    const Key key = make_key(manifest);
    if (resources_.find(key) != resources_.end() ||
        leases_.find(make_id_bytes(manifest.owner_lease_id)) != leases_.end()) {
        set_error(error, "generation authority already exists");
        return false;
    }
    ResourceRecord record;
    record.current = manifest;
    record.authority_bound = true;
    resources_.emplace(key, record);
    GenerationAuthorityLease owner;
    owner.mount_id = manifest.mount_id;
    owner.view_id = manifest.view_id;
    owner.generation_id = manifest.current_generation_id;
    owner.lease_id = manifest.owner_lease_id;
    owner.service_epoch = manifest.service_epoch;
    owner.fencing_revision = manifest.revision;
    leases_.emplace(make_id_bytes(owner.lease_id), LeaseRecord{owner, true});
    return true;
}

bool ServiceGenerationAuthorityRegistry::commit_persisted_current(
    const std::wstring &path,
    const GenerationAuthorityManifest &manifest,
    uint64_t expected_revision,
    uint64_t expected_service_epoch,
    std::string *error)
{
    if (path.empty() || !manifest.is_valid(error) ||
        manifest.state != GenerationAuthorityState::Active ||
        expected_service_epoch == 0 ||
        manifest.service_epoch != expected_service_epoch) {
        set_error(error, "persisted current generation candidate is invalid");
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || service_epoch_ != expected_service_epoch) {
        set_error(error, "persisted current generation epoch is stale");
        return false;
    }

    const Key key = make_key(manifest);
    auto resource_iterator = resources_.find(key);
    GenerationAuthorityLease owner;
    owner.mount_id = manifest.mount_id;
    owner.view_id = manifest.view_id;
    owner.generation_id = manifest.current_generation_id;
    owner.lease_id = manifest.owner_lease_id;
    owner.service_epoch = manifest.service_epoch;
    owner.fencing_revision = manifest.revision;
    if (!owner.is_valid() ||
        leases_.find(make_id_bytes(owner.lease_id)) != leases_.end()) {
        set_error(error, "persisted current generation owner is invalid");
        return false;
    }

    if (resource_iterator == resources_.end()) {
        if (expected_revision != 0 || manifest.revision != 1) {
            set_error(error, "persisted initial generation revision is invalid");
            return false;
        }
        ResourceRecord record;
        record.current = manifest;
        record.authority_bound = true;
        bool resource_inserted = false;
        bool lease_inserted = false;
        try {
            resource_inserted = resources_.emplace(key, record).second;
            if (!resource_inserted) {
                set_error(error, "persisted generation authority already exists");
                return false;
            }
            lease_inserted = leases_.emplace(
                make_id_bytes(owner.lease_id), LeaseRecord{owner, true}).second;
        } catch (...) {
            if (lease_inserted) leases_.erase(make_id_bytes(owner.lease_id));
            if (resource_inserted) resources_.erase(key);
            set_error(error, "persisted generation authority memory commit failed");
            return false;
        }
        if (!lease_inserted ||
            !publish_generation_authority_manifest(
                path, manifest, expected_revision, expected_service_epoch, error)) {
            leases_.erase(make_id_bytes(owner.lease_id));
            resources_.erase(key);
            if (!lease_inserted) {
                set_error(error, "persisted generation authority owner already exists");
            }
            return false;
        }
        return true;
    }

    ResourceRecord &resource = resource_iterator->second;
    if (resource.authority_bound) {
        set_error(error, "bound current requires owner supersede fencing");
        return false;
    }
    const GenerationAuthorityManifest previous = resource.current;
    if (expected_revision != previous.revision ||
        manifest.revision != expected_revision + 1 ||
        !equal_id(manifest.current_generation_id,
                  previous.current_generation_id) ||
        !equal_id(manifest.parent_generation_id,
                  previous.parent_generation_id) ||
        manifest.artifact_digest != previous.artifact_digest) {
        set_error(error, "persisted rebind generation fencing is invalid");
        return false;
    }

    GenerationAuthorityManifest persisted;
    if (!read_generation_authority_manifest(path, &persisted, error) ||
        !generation_authority_manifest_equal(previous, persisted)) {
        set_error(error, "persisted current does not match registry candidate");
        return false;
    }

    const ResourceRecord previous_record = resource;
    bool lease_inserted = false;
    try {
        lease_inserted = leases_.emplace(
            make_id_bytes(owner.lease_id), LeaseRecord{owner, true}).second;
        if (!lease_inserted) {
            set_error(error, "persisted generation authority owner already exists");
            return false;
        }
        resource.current = manifest;
        resource.authority_bound = true;
    } catch (...) {
        if (lease_inserted) leases_.erase(make_id_bytes(owner.lease_id));
        resource = previous_record;
        set_error(error, "persisted generation authority memory commit failed");
        return false;
    }

    if (!publish_generation_authority_manifest(
            path, manifest, expected_revision, expected_service_epoch, error)) {
        resource = previous_record;
        leases_.erase(make_id_bytes(owner.lease_id));
        return false;
    }
    return true;
}

bool ServiceGenerationAuthorityRegistry::supersede(
    const GenerationAuthorityLease &current_owner,
    const GenerationAuthorityManifest &successor,
    GenerationAuthorityLease *successor_owner,
    std::string *error)
{
    if (successor_owner != nullptr) *successor_owner = {};
    if (!successor.is_valid() ||
        successor.state != GenerationAuthorityState::Active ||
        successor_owner == nullptr) {
        set_error(error, "successor generation authority candidate is invalid");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    ResourceRecord *resource = nullptr;
    const Key key = make_key(successor);
    if (!owner_lease_matches_locked(
            make_key(GenerationAuthorityKey{current_owner.mount_id,
                                             current_owner.view_id}),
            current_owner,
            &resource,
            error)) {
        return false;
    }
    if (resource == nullptr || key.mount_id != make_key(GenerationAuthorityKey{
                                         current_owner.mount_id,
                                         current_owner.view_id})
                                         .mount_id ||
        key.view_id != make_key(GenerationAuthorityKey{
                                        current_owner.mount_id,
                                        current_owner.view_id})
                                        .view_id ||
        successor.service_epoch != service_epoch_ ||
        successor.revision != resource->current.revision + 1 ||
        !equal_id(successor.parent_generation_id,
                  resource->current.current_generation_id) ||
        equal_id(successor.current_generation_id,
                 resource->current.current_generation_id) ||
        leases_.find(make_id_bytes(successor.owner_lease_id)) != leases_.end()) {
        set_error(error, "successor generation authority fencing is invalid");
        return false;
    }
    const IdBytes old_owner_id = make_id_bytes(current_owner.lease_id);
    leases_.erase(old_owner_id);
    resource->current = successor;
    GenerationAuthorityLease owner;
    owner.mount_id = successor.mount_id;
    owner.view_id = successor.view_id;
    owner.generation_id = successor.current_generation_id;
    owner.lease_id = successor.owner_lease_id;
    owner.service_epoch = successor.service_epoch;
    owner.fencing_revision = successor.revision;
    leases_.emplace(make_id_bytes(owner.lease_id), LeaseRecord{owner, true});
    *successor_owner = owner;
    return true;
}

bool ServiceGenerationAuthorityRegistry::restart(uint64_t next_service_epoch)
{
    if (next_service_epoch == 0) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || next_service_epoch == service_epoch_) return false;
    service_epoch_ = next_service_epoch;
    leases_.clear();
    for (auto &entry : resources_) entry.second.authority_bound = false;
    return true;
}

bool ServiceGenerationAuthorityRegistry::fence() noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    leases_.clear();
    for (auto &entry : resources_) entry.second.authority_bound = false;
    ready_ = false;
    return true;
}

bool ServiceGenerationAuthorityRegistry::rebind_current(
    const GenerationAuthorityManifest &manifest,
    uint64_t expected_revision,
    std::string *error)
{
    if (!manifest.is_valid(error) ||
        manifest.state != GenerationAuthorityState::Active) {
        set_error(error, "rebind generation authority candidate is invalid");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto resource_iterator = resources_.find(make_key(manifest));
    if (!ready_ || resource_iterator == resources_.end() ||
        resource_iterator->second.authority_bound ||
        manifest.service_epoch != service_epoch_ ||
        expected_revision != resource_iterator->second.current.revision ||
        manifest.revision != expected_revision + 1 ||
        !equal_id(manifest.current_generation_id,
                  resource_iterator->second.current.current_generation_id) ||
        !equal_id(manifest.parent_generation_id,
                  resource_iterator->second.current.parent_generation_id) ||
        !valid_id(manifest.owner_lease_id, true) ||
        leases_.find(make_id_bytes(manifest.owner_lease_id)) != leases_.end()) {
        set_error(error, "rebind generation authority fencing is invalid");
        return false;
    }
    ResourceRecord &resource = resource_iterator->second;
    resource.current = manifest;
    resource.authority_bound = true;
    GenerationAuthorityLease owner;
    owner.mount_id = manifest.mount_id;
    owner.view_id = manifest.view_id;
    owner.generation_id = manifest.current_generation_id;
    owner.lease_id = manifest.owner_lease_id;
    owner.service_epoch = manifest.service_epoch;
    owner.fencing_revision = manifest.revision;
    leases_.emplace(make_id_bytes(owner.lease_id), LeaseRecord{owner, true});
    return true;
}

bool ServiceGenerationAuthorityRegistry::acquire_current_lease(
    const GenerationAuthorityKey &key,
    GenerationAuthorityLease *lease,
    std::string *error)
{
    if (lease != nullptr) *lease = {};
    if (lease == nullptr || !key.is_valid()) {
        set_error(error, "generation authority lease key is invalid");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto resource_iterator = resources_.find(make_key(key));
    if (!ready_ || resource_iterator == resources_.end() ||
        !resource_iterator->second.authority_bound) {
        set_error(error, "generation authority is not available");
        return false;
    }
    fastfs_runtime_id lease_id;
    bool generated = false;
    for (unsigned attempt = 0; attempt != 4; ++attempt) {
        if (make_random_id(&lease_id) &&
            leases_.find(make_id_bytes(lease_id)) == leases_.end()) {
            generated = true;
            break;
        }
    }
    if (!generated) {
        set_error(error, "cannot allocate generation authority lease");
        return false;
    }
    GenerationAuthorityLease result;
    result.mount_id = key.mount_id;
    result.view_id = key.view_id;
    result.generation_id = resource_iterator->second.current.current_generation_id;
    result.lease_id = lease_id;
    result.service_epoch = service_epoch_;
    result.fencing_revision = resource_iterator->second.current.revision;
    leases_.emplace(make_id_bytes(result.lease_id), LeaseRecord{result, false});
    *lease = result;
    return true;
}

bool ServiceGenerationAuthorityRegistry::release_lease(
    const GenerationAuthorityLease &lease,
    std::string *error)
{
    if (!lease.is_valid()) {
        set_error(error, "generation authority lease is invalid");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto iterator = leases_.find(make_id_bytes(lease.lease_id));
    if (iterator == leases_.end() ||
        !lease_matches(iterator->second.lease, lease) ||
        lease.service_epoch != service_epoch_) {
        set_error(error, "generation authority lease is stale");
        return false;
    }
    if (iterator->second.owner) {
        const auto resource_iterator = resources_.find(
            make_key(GenerationAuthorityKey{lease.mount_id, lease.view_id}));
        if (resource_iterator != resources_.end()) {
            resource_iterator->second.authority_bound = false;
        }
    }
    leases_.erase(iterator);
    return true;
}

bool ServiceGenerationAuthorityRegistry::is_lease_active(
    const GenerationAuthorityLease &lease) const
{
    if (!lease.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto iterator = leases_.find(make_id_bytes(lease.lease_id));
    return iterator != leases_.end() &&
           lease_matches(iterator->second.lease, lease) &&
           lease.service_epoch == service_epoch_;
}

bool ServiceGenerationAuthorityRegistry::current_manifest(
    const GenerationAuthorityKey &key,
    GenerationAuthorityManifest *manifest) const
{
    if (manifest != nullptr) *manifest = {};
    if (manifest == nullptr || !key.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto iterator = resources_.find(make_key(key));
    if (iterator == resources_.end()) return false;
    *manifest = iterator->second.current;
    return true;
}

bool ServiceGenerationAuthorityRegistry::locally_reclaimable(
    const GenerationAuthorityKey &key,
    const fastfs_generation_id &generation_id) const
{
    if (!key.is_valid() || !valid_id(generation_id, true)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto resource_iterator = resources_.find(make_key(key));
    if (resource_iterator != resources_.end() &&
        equal_id(resource_iterator->second.current.current_generation_id,
                 generation_id)) {
        return false;
    }
    for (const auto &entry : leases_) {
        if (equal_id(entry.second.lease.mount_id, key.mount_id) &&
            equal_id(entry.second.lease.view_id, key.view_id) &&
            equal_id(entry.second.lease.generation_id, generation_id)) {
            return false;
        }
    }
    return resource_iterator != resources_.end();
}

bool choose_unique_generation_authority_candidate(
    const std::vector<GenerationAuthorityManifest> &candidates,
    GenerationAuthorityManifest *output,
    bool *ambiguous,
    std::string *error)
{
    if (output != nullptr) *output = {};
    if (ambiguous != nullptr) *ambiguous = false;
    if (output == nullptr || ambiguous == nullptr || candidates.empty()) {
        set_error(error, "generation authority candidates are empty");
        return false;
    }
    for (const auto &candidate : candidates) {
        if (!candidate.is_valid(error)) return false;
        if (!generation_authority_key_equal(
                GenerationAuthorityKey{candidates.front().mount_id,
                                       candidates.front().view_id},
                GenerationAuthorityKey{candidate.mount_id,
                                       candidate.view_id})) {
            *ambiguous = true;
            set_error(error, "generation authority candidates have different keys");
            return false;
        }
    }
    for (size_t index = 1; index != candidates.size(); ++index) {
        if (!generation_authority_manifest_equal(candidates.front(),
                                                 candidates[index])) {
            *ambiguous = true;
            set_error(error, "multiple generation authority candidates are ambiguous");
            return false;
        }
    }
    *output = candidates.front();
    return true;
}

} // namespace fastfs::service
