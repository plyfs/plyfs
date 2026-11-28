/**
 * @file reservation_index_adapter.cpp
 *
 * FA10A.3：BuildKey reservation/index/lease/pin 的 Service 控制面状态机。
 */
#include "runtime/resources/shared_content_store/reservation_index_adapter.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace fastfs::shared_content_store {
namespace {

constexpr uint32_t kStoreLedgerMagic = UINT32_C(0x314C5346); // FSL1
constexpr uint32_t kStoreLedgerSchema = UINT32_C(3);
constexpr uint32_t kStoreLedgerMaxRecords = UINT32_C(2048);
constexpr size_t kStoreLedgerMaxBytes = static_cast<size_t>(1u << 20);
constexpr size_t kStoreLedgerMaxFieldBytes = static_cast<size_t>(64u << 10);
constexpr size_t kStoreLedgerDigestBytes = 32;

enum class StoreLedgerRecordType : uint32_t {
    Build = 1,
    BuildRequest = 2,
    Object = 3,
    Pin = 4,
    UnpinRequest = 5,
    MaintenanceReport = 6,
};

void ledger_set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "unknown" : message;
}

void ledger_append_u32(std::vector<uint8_t> *output, uint32_t value)
{
    for (size_t index = 0; index != sizeof(value); ++index)
        output->push_back(static_cast<uint8_t>(value >> (index * 8)));
}

void ledger_append_u64(std::vector<uint8_t> *output, uint64_t value)
{
    for (size_t index = 0; index != sizeof(value); ++index)
        output->push_back(static_cast<uint8_t>(value >> (index * 8)));
}

void ledger_append_bytes(std::vector<uint8_t> *output,
                         const void *data,
                         size_t size)
{
    if (data == nullptr || size == 0) return;
    const auto *bytes = static_cast<const uint8_t *>(data);
    output->insert(output->end(), bytes, bytes + size);
}

bool ledger_append_blob(std::vector<uint8_t> *output,
                        const void *data,
                        size_t size)
{
    if (output == nullptr || size > kStoreLedgerMaxFieldBytes ||
        size > UINT32_MAX) return false;
    ledger_append_u32(output, static_cast<uint32_t>(size));
    ledger_append_bytes(output, data, size);
    return true;
}

bool ledger_append_record(std::vector<uint8_t> *output,
                          StoreLedgerRecordType type,
                          const std::vector<uint8_t> &payload)
{
    if (output == nullptr || payload.size() > kStoreLedgerMaxFieldBytes ||
        payload.size() > UINT32_MAX) return false;
    ledger_append_u32(output, static_cast<uint32_t>(type));
    ledger_append_u32(output, static_cast<uint32_t>(payload.size()));
    ledger_append_bytes(output, payload.data(), payload.size());
    return true;
}

class LedgerReader final {
public:
    LedgerReader(const std::vector<uint8_t> &input,
                 size_t begin,
                 size_t end)
        : input_(input), offset_(begin), end_(end) {}

    bool u32(uint32_t *output)
    {
        if (output == nullptr || offset_ > end_ || end_ - offset_ < 4)
            return false;
        uint32_t value = 0;
        for (size_t index = 0; index != sizeof(value); ++index)
            value |= static_cast<uint32_t>(input_[offset_ + index]) <<
                     (index * 8);
        offset_ += sizeof(value);
        *output = value;
        return true;
    }

    bool u64(uint64_t *output)
    {
        if (output == nullptr || offset_ > end_ || end_ - offset_ < 8)
            return false;
        uint64_t value = 0;
        for (size_t index = 0; index != sizeof(value); ++index)
            value |= static_cast<uint64_t>(input_[offset_ + index]) <<
                     (index * 8);
        offset_ += sizeof(value);
        *output = value;
        return true;
    }

    bool bytes(void *output, size_t size)
    {
        if (output == nullptr || offset_ > end_ || size > end_ - offset_)
            return false;
        std::memcpy(output, input_.data() + offset_, size);
        offset_ += size;
        return true;
    }

    bool id(fastfs_runtime_id *output)
    {
        if (output == nullptr) return false;
        fastfs_runtime_id_init(output);
        return bytes(output->bytes, sizeof(output->bytes));
    }

    bool blob(std::vector<uint8_t> *output)
    {
        if (output == nullptr) return false;
        uint32_t size = 0;
        if (!u32(&size) || size > kStoreLedgerMaxFieldBytes ||
            offset_ > end_ || size > end_ - offset_) return false;
        output->assign(input_.begin() + offset_, input_.begin() + offset_ + size);
        offset_ += size;
        return true;
    }

    bool done() const noexcept { return offset_ == end_; }
    size_t position() const noexcept { return offset_; }

private:
    const std::vector<uint8_t> &input_;
    size_t offset_ = 0;
    size_t end_ = 0;
};

bool ledger_sha256(const uint8_t *data,
                   size_t size,
                   std::array<uint8_t, kStoreLedgerDigestBytes> *output)
{
    if (data == nullptr || output == nullptr ||
        size > static_cast<size_t>(ULONG_MAX)) return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_size = 0;
    DWORD result_size = 0;
    std::vector<uint8_t> object;
    bool success = BCryptOpenAlgorithmProvider(
                       &algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
                   BCryptGetProperty(algorithm,
                                     BCRYPT_OBJECT_LENGTH,
                                     reinterpret_cast<PUCHAR>(&object_size),
                                     sizeof(object_size),
                                     &result_size,
                                     0) == 0;
    if (success) object.resize(object_size);
    if (success) success = BCryptCreateHash(
        algorithm,
        &hash,
        object.empty() ? nullptr : object.data(),
        object_size,
        nullptr,
        0,
        0) == 0;
    if (success && size != 0) success = BCryptHashData(
        hash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) == 0;
    if (success) success = BCryptFinishHash(
        hash, output->data(), static_cast<ULONG>(output->size()), 0) == 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    return success;
}

bool ledger_regular_file(const std::wstring &path,
                         bool *present,
                         std::string *error)
{
    if (present != nullptr) *present = false;
    if (path.empty()) {
        ledger_set_error(error, "store ledger path is empty");
        return false;
    }
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND)
            return true;
        ledger_set_error(error, "cannot stat store ledger");
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        ledger_set_error(error, "store ledger is not a regular non-reparse file");
        return false;
    }
    if (present != nullptr) *present = true;
    return true;
}

bool ledger_read_file(const std::wstring &path,
                      std::vector<uint8_t> *output,
                      bool *present,
                      std::string *error)
{
    bool local_present = false;
    bool *present_value = present == nullptr ? &local_present : present;
    if (output == nullptr || !ledger_regular_file(path, present_value, error))
        return false;
    output->clear();
    if (!*present_value) return true;
    HANDLE file = CreateFileW(path.c_str(),
                              GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        ledger_set_error(error, "cannot open store ledger");
        return false;
    }
    LARGE_INTEGER file_size{};
    const bool size_ok = GetFileSizeEx(file, &file_size) != FALSE &&
                         file_size.QuadPart >= 0 &&
                         static_cast<ULONGLONG>(file_size.QuadPart) <=
                             kStoreLedgerMaxBytes;
    if (!size_ok) {
        CloseHandle(file);
        ledger_set_error(error, "store ledger exceeds bounded size");
        return false;
    }
    output->resize(static_cast<size_t>(file_size.QuadPart));
    size_t offset = 0;
    while (offset < output->size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(
            output->size() - offset, static_cast<size_t>(1u << 20)));
        DWORD read = 0;
        if (ReadFile(file, output->data() + offset, chunk, &read, nullptr) ==
                FALSE ||
            read == 0) {
            CloseHandle(file);
            ledger_set_error(error, "cannot read store ledger");
            return false;
        }
        offset += read;
    }
    CloseHandle(file);
    return true;
}

bool ledger_validate_serialized(const std::vector<uint8_t> &bytes)
{
    constexpr size_t kHeaderBytes = 32;
    if (bytes.size() < kHeaderBytes + kStoreLedgerDigestBytes) return false;
    const size_t data_size = bytes.size() - kStoreLedgerDigestBytes;
    std::array<uint8_t, kStoreLedgerDigestBytes> expected_digest{};
    if (!ledger_sha256(bytes.data(), data_size, &expected_digest) ||
        std::memcmp(expected_digest.data(), bytes.data() + data_size,
                    expected_digest.size()) != 0) return false;

    LedgerReader header(bytes, 0, data_size);
    uint32_t magic = 0;
    uint32_t schema = 0;
    uint32_t record_count = 0;
    uint32_t reserved = 0;
    uint64_t service_epoch = 0;
    uint64_t revision = 0;
    if (!header.u32(&magic) || !header.u32(&schema) ||
        !header.u32(&record_count) || !header.u32(&reserved) ||
        !header.u64(&service_epoch) || !header.u64(&revision) ||
        magic != kStoreLedgerMagic || schema != kStoreLedgerSchema ||
        reserved != 0 || service_epoch == 0 || revision == UINT64_MAX ||
        record_count > kStoreLedgerMaxRecords) return false;
    size_t offset = header.position();
    for (uint32_t index = 0; index != record_count; ++index) {
        if (offset > data_size || data_size - offset < 8) return false;
        LedgerReader record_header(bytes, offset, data_size);
        uint32_t type = 0;
        uint32_t size = 0;
        if (!record_header.u32(&type) || !record_header.u32(&size) ||
            type < static_cast<uint32_t>(StoreLedgerRecordType::Build) ||
            type > static_cast<uint32_t>(StoreLedgerRecordType::MaintenanceReport) ||
            size > kStoreLedgerMaxFieldBytes ||
            size > data_size - record_header.position()) return false;
        offset = record_header.position() + size;
    }
    return offset == data_size;
}

bool ledger_write_atomic(const std::wstring &path,
                         const std::vector<uint8_t> &data,
                         std::string *error)
{
    if (path.empty() || data.empty() || data.size() > kStoreLedgerMaxBytes) {
        ledger_set_error(error, "store ledger output is invalid or too large");
        return false;
    }
    bool present = false;
    if (!ledger_regular_file(path, &present, error)) return false;
    const std::wstring prefix = path + L".tmp-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    HANDLE file = INVALID_HANDLE_VALUE;
    std::wstring temporary;
    for (uint32_t attempt = 0; attempt != 8; ++attempt) {
        temporary = prefix + L"-" + std::to_wstring(attempt);
        file = CreateFileW(temporary.c_str(),
                           GENERIC_WRITE,
                           0,
                           nullptr,
                           CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL,
                           nullptr);
        if (file != INVALID_HANDLE_VALUE) break;
    }
    if (file == INVALID_HANDLE_VALUE) {
        ledger_set_error(error, "cannot create atomic store ledger temporary file");
        return false;
    }
    size_t offset = 0;
    bool success = true;
    while (offset < data.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(
            data.size() - offset, static_cast<size_t>(1u << 20)));
        DWORD written = 0;
        if (WriteFile(file, data.data() + offset, chunk, &written, nullptr) ==
                FALSE ||
            written == 0) {
            success = false;
            break;
        }
        offset += written;
    }
    if (success) success = FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    if (success) {
        std::vector<uint8_t> reopened;
        bool reopened_present = false;
        std::string reopen_error;
        success = ledger_read_file(temporary, &reopened, &reopened_present,
                                   &reopen_error) && reopened_present;
        if (success && reopened != data) {
            success = false;
            ledger_set_error(error, "store ledger temporary reopen bytes mismatch");
        }
        if (success && !ledger_validate_serialized(reopened)) {
            success = false;
            ledger_set_error(error, "store ledger temporary reopen validation failed");
        }
        if (!success && error != nullptr && error->empty() &&
            !reopen_error.empty())
            *error = reopen_error;
    }
    if (!success) {
        DeleteFileW(temporary.c_str());
        if (error == nullptr || error->empty())
            ledger_set_error(error, "cannot validate temporary store ledger");
        return false;
    }
    const BOOL moved = MoveFileExW(temporary.c_str(),
                                   path.c_str(),
                                   MOVEFILE_REPLACE_EXISTING |
                                       MOVEFILE_WRITE_THROUGH);
    const DWORD move_error = moved == FALSE ? GetLastError() : ERROR_SUCCESS;
    if (moved == FALSE) {
        DeleteFileW(temporary.c_str());
        if (error != nullptr) {
            *error = "cannot atomically publish store ledger (win32=" +
                std::to_string(move_error) + ")";
        }
        return false;
    }
    return true;
}

bool ledger_read_request_key(LedgerReader *reader,
                             ReservationRequestKey *output)
{
    return reader != nullptr && output != nullptr &&
           reader->id(&output->client_id) &&
           reader->id(&output->request_id) && output->valid();
}

void ledger_append_request_key(std::vector<uint8_t> *output,
                               const ReservationRequestKey &value)
{
    ledger_append_bytes(output, value.client_id.bytes,
                        sizeof(value.client_id.bytes));
    ledger_append_bytes(output, value.request_id.bytes,
                        sizeof(value.request_id.bytes));
}

bool ledger_read_descriptor(LedgerReader *reader, ObjectDescriptor *output)
{
    if (reader == nullptr || output == nullptr) return false;
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> canonical;
    return reader->blob(&bytes) && !bytes.empty() &&
           decode_object_descriptor(bytes.data(), bytes.size(), output, nullptr) &&
           encode_object_descriptor(*output, &canonical, nullptr) &&
           canonical == bytes;
}

bool ledger_read_build_key(LedgerReader *reader,
                           BuildKey *output,
                           std::string *canonical)
{
    if (reader == nullptr || output == nullptr || canonical == nullptr)
        return false;
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> roundtrip;
    if (!reader->blob(&bytes) || bytes.empty() ||
        !decode_build_key(bytes.data(), bytes.size(), output, nullptr) ||
        !encode_build_key(*output, &roundtrip, nullptr) ||
        roundtrip != bytes) return false;
    canonical->assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    return true;
}

bool ledger_append_descriptor(std::vector<uint8_t> *output,
                              const ObjectDescriptor &descriptor)
{
    std::vector<uint8_t> bytes;
    return encode_object_descriptor(descriptor, &bytes, nullptr) &&
           ledger_append_blob(output, bytes.data(), bytes.size());
}

bool ledger_request_from_bytes(const std::string &bytes,
                               ReservationRequestKey *output)
{
    if (output == nullptr ||
        bytes.size() != sizeof(output->client_id.bytes) * 2) return false;
    fastfs_runtime_id_init(&output->client_id);
    fastfs_runtime_id_init(&output->request_id);
    std::memcpy(output->client_id.bytes,
                bytes.data(), sizeof(output->client_id.bytes));
    std::memcpy(output->request_id.bytes,
                bytes.data() + sizeof(output->client_id.bytes),
                sizeof(output->request_id.bytes));
    return output->valid();
}

bool ledger_id_from_bytes(const std::string &bytes,
                          fastfs_runtime_id *output)
{
    if (output == nullptr || bytes.size() != sizeof(output->bytes)) return false;
    fastfs_runtime_id_init(output);
    std::memcpy(output->bytes, bytes.data(), sizeof(output->bytes));
    return fastfs_runtime_id_is_valid(output) &&
           !fastfs_runtime_id_is_zero(output);
}

void ledger_append_id(std::vector<uint8_t> *output,
                      const fastfs_runtime_id &value)
{
    ledger_append_bytes(output, value.bytes, sizeof(value.bytes));
}

void set_error(std::string *error, const char *message) {
    if (error) *error = message ? message : "";
}

bool valid_id(const fastfs_runtime_id &value) {
    return fastfs_runtime_id_is_valid(&value) &&
           !fastfs_runtime_id_is_zero(&value);
}

bool same_id(const fastfs_runtime_id &left, const fastfs_runtime_id &right) {
    return fastfs_runtime_id_equal(&left, &right) != 0;
}

std::string id_bytes(const fastfs_runtime_id &value) {
    return std::string(reinterpret_cast<const char *>(value.bytes),
                       sizeof(value.bytes));
}

std::string request_bytes(const ReservationRequestKey &request) {
    std::string result = id_bytes(request.client_id);
    result += id_bytes(request.request_id);
    return result;
}

void append_u32(std::string *output, uint32_t value) {
    for (unsigned i = 0; i != 4; ++i)
        output->push_back(static_cast<char>(value >> (i * 8)));
}

bool canonical_build_key(const BuildKey &key,
                         std::string *output,
                         std::string *error) {
    std::vector<uint8_t> bytes;
    if (!encode_build_key(key, &bytes, error)) return false;
    output->assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    return true;
}

bool random_id(fastfs_runtime_id *output) {
    if (!output ||
        BCryptGenRandom(nullptr, output->bytes, sizeof(output->bytes),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return false;
    output->struct_size = static_cast<uint32_t>(sizeof(*output));
    output->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    return valid_id(*output);
}

bool same_builder_lease(const BuilderLease &left,
                        const BuilderLease &right) {
    return same_id(left.lease_id, right.lease_id) &&
           same_id(left.reservation_id, right.reservation_id) &&
           left.request_key == right.request_key &&
           left.service_epoch == right.service_epoch &&
           left.deadline_unix_ms == right.deadline_unix_ms &&
           left.fencing_revision == right.fencing_revision;
}

bool same_pin_lease(const PinLease &left, const PinLease &right) {
    return same_id(left.pin_id, right.pin_id) &&
           left.request_key == right.request_key &&
           left.descriptor == right.descriptor &&
           same_id(left.holder_id, right.holder_id) &&
           same_id(left.generation_id, right.generation_id) &&
           left.service_epoch == right.service_epoch &&
           left.fencing_revision == right.fencing_revision &&
           left.state == right.state;
}

} // namespace

bool ReservationRequestKey::valid() const {
    return valid_id(client_id) && valid_id(request_id);
}

bool operator==(const ReservationRequestKey &left,
                const ReservationRequestKey &right) {
    return same_id(left.client_id, right.client_id) &&
           same_id(left.request_id, right.request_id);
}

bool operator!=(const ReservationRequestKey &left,
                const ReservationRequestKey &right) {
    return !(left == right);
}

bool BuilderLease::valid() const {
    return valid_id(lease_id) && valid_id(reservation_id) &&
           request_key.valid() && service_epoch != 0 &&
           deadline_unix_ms != 0 && fencing_revision != 0;
}

bool PinLease::valid() const {
    return valid_id(pin_id) && request_key.valid() && descriptor.valid() &&
           valid_id(holder_id) && valid_id(generation_id) &&
           service_epoch != 0 && fencing_revision != 0 &&
           (state == PinState::Active ||
            state == PinState::RecoveryPending ||
            state == PinState::Released);
}

ReservationIndexAdapter::ReservationIndexAdapter(uint64_t service_epoch)
    : service_epoch_(service_epoch == 0 ? 1 : service_epoch) {}

uint64_t ReservationIndexAdapter::service_epoch() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return service_epoch_;
}

bool ReservationIndexAdapter::random_id(fastfs_runtime_id *output) {
    return ::fastfs::shared_content_store::random_id(output);
}

bool ReservationIndexAdapter::request_equal(
    const ReservationRequestKey &left,
    const ReservationRequestKey &right) {
    return left == right;
}

bool ReservationIndexAdapter::descriptor_compatible(
    const BuildKey &key,
    const ObjectDescriptor &descriptor,
    std::string *error) {
    if (!key.valid(error) || !descriptor.valid(error)) return false;
    if (!same_id(key.cache_domain_id, descriptor.cache_domain_id) ||
        key.object_domain != descriptor.object_domain ||
        key.logical_size != descriptor.logical_size ||
        key.producer != descriptor.producer ||
        key.reader_compat_version != descriptor.reader_compat_version) {
        set_error(error, "ObjectDescriptor is incompatible with BuildKey");
        return false;
    }
    return true;
}

std::string ReservationIndexAdapter::request_key_bytes(
    const ReservationRequestKey &request) {
    return request.valid() ? request_bytes(request) : std::string();
}

std::string ReservationIndexAdapter::reservation_key_bytes(
    const fastfs_runtime_id &id) {
    return valid_id(id) ? id_bytes(id) : std::string();
}

std::string ReservationIndexAdapter::object_key_bytes(
    const ObjectDescriptor &descriptor) {
    if (!descriptor.valid()) return {};
    std::string result = id_bytes(descriptor.cache_domain_id);
    append_u32(&result, static_cast<uint32_t>(descriptor.object_domain));
    append_u32(&result, descriptor.object_digest.algorithm);
    result.append(reinterpret_cast<const char *>(descriptor.object_digest.bytes.data()),
                  descriptor.object_digest.bytes.size());
    return result;
}

void append_u64_fingerprint(std::string *output, uint64_t value)
{
    if (output == nullptr) return;
    for (unsigned index = 0; index != 8; ++index)
        output->push_back(static_cast<char>(value >> (index * 8)));
}

void append_descriptor_fingerprint(std::string *output,
                                   const ObjectDescriptor &descriptor)
{
    if (output == nullptr) return;
    std::vector<uint8_t> encoded;
    if (!encode_object_descriptor(descriptor, &encoded, nullptr)) {
        output->clear();
        return;
    }
    append_u64_fingerprint(output, encoded.size());
    output->append(reinterpret_cast<const char *>(encoded.data()),
                   encoded.size());
}

std::string ReservationIndexAdapter::maintenance_plan_fingerprint(
    const MaintenancePlanRequest &request)
{
    if (!request.request_key.valid() || !valid_id(request.cache_domain_id))
        return {};
    std::string result = request_bytes(request.request_key);
    result.append(id_bytes(request.cache_domain_id));
    append_u64_fingerprint(&result, request.service_epoch);
    append_u64_fingerprint(&result, request.now_unix_ms);
    append_u64_fingerprint(&result, request.max_object_candidates);
    append_u64_fingerprint(&result, request.max_retained_roots);
    append_u64_fingerprint(&result, request.object_candidates.size());
    for (const ObjectDescriptor &descriptor : request.object_candidates) {
        append_descriptor_fingerprint(&result, descriptor);
        if (result.empty()) return {};
    }
    append_u64_fingerprint(&result, request.retained_objects.size());
    for (const ObjectDescriptor &descriptor : request.retained_objects) {
        append_descriptor_fingerprint(&result, descriptor);
        if (result.empty()) return {};
    }
    return result;
}

std::string ReservationIndexAdapter::maintenance_report_fingerprint(
    const MaintenanceReportRequest &request)
{
    if (!request.request_key.valid() || !request.plan_request_key.valid() ||
        !valid_id(request.cache_domain_id)) return {};
    std::string result = request_bytes(request.request_key);
    result.append(request_bytes(request.plan_request_key));
    result.append(id_bytes(request.cache_domain_id));
    append_u64_fingerprint(&result, request.service_epoch);
    append_u64_fingerprint(&result, request.plan_fencing_revision);
    append_u64_fingerprint(&result, request.entries.size());
    for (const MaintenanceReportEntry &entry : request.entries) {
        append_u64_fingerprint(&result,
                               static_cast<uint32_t>(entry.disposition));
        append_descriptor_fingerprint(&result, entry.descriptor);
        if (result.empty()) return {};
    }
    return result;
}

bool ReservationIndexAdapter::allocate_fencing_revision_locked(
    uint64_t *output) {
    if (output == nullptr || fencing_revision_ == UINT64_MAX) return false;
    *output = ++fencing_revision_;
    return *output != 0;
}

bool ReservationIndexAdapter::builder_lease_equal(
    const BuilderLease &left,
    const BuilderLease &right) {
    return same_builder_lease(left, right);
}

bool ReservationIndexAdapter::pin_lease_equal(const PinLease &left,
                                              const PinLease &right) {
    return same_pin_lease(left, right);
}

bool ReservationIndexAdapter::deadline_from_now(uint64_t now_unix_ms,
                                                uint64_t duration_ms,
                                                uint64_t *deadline) {
    if (!deadline || duration_ms == 0 ||
        now_unix_ms > std::numeric_limits<uint64_t>::max() - duration_ms)
        return false;
    *deadline = now_unix_ms + duration_ms;
    return *deadline != 0;
}

ReservationResult ReservationIndexAdapter::reserve(
    const ReservationRequestKey &request,
    const BuildKey &key,
    std::string *error) {
    ReservationResult result;
    fastfs_runtime_id_init(&result.reservation_id);
    if (!request.valid()) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "reservation request key is invalid");
        return result;
    }
    std::string canonical;
    if (!canonical_build_key(key, &canonical, error)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    const std::string request_key = request_key_bytes(request);

    std::lock_guard<std::mutex> lock(mutex_);
    result.service_epoch = service_epoch_;
    const auto request_iterator = request_to_build_.find(request_key);
    if (request_iterator != request_to_build_.end() &&
        request_iterator->second != canonical) {
        result.status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "request key was reused for a different BuildKey");
        return result;
    }

    auto build_iterator = builds_.find(canonical);
    if (build_iterator == builds_.end()) {
        fastfs_runtime_id reservation_id{};
        do {
            if (!random_id(&reservation_id)) {
                result.status = FASTFS_STATUS_INTERNAL;
                set_error(error, "cannot generate reservation ID");
                return result;
            }
        } while (reservations_.find(reservation_key_bytes(reservation_id)) !=
                 reservations_.end());

        BuildRecord record;
        record.key = key;
        record.owner_request = request;
        record.reservation_id = reservation_id;
        record.state = ReservationState::Building;
        builds_.emplace(canonical, std::move(record));
        request_to_build_[request_key] = canonical;
        reservations_[reservation_key_bytes(reservation_id)] = canonical;
        std::string persistence_error;
        if (!persist_locked(&persistence_error)) {
            builds_.erase(canonical);
            request_to_build_.erase(request_key);
            reservations_.erase(reservation_key_bytes(reservation_id));
            result.status = FASTFS_STATUS_IO;
            set_error(error, "cannot persist new reservation");
            return result;
        }

        result.accepted = true;
        result.status = FASTFS_STATUS_OK;
        result.disposition = ReservationDisposition::Build;
        result.reservation_id = reservation_id;
        return result;
    }

    BuildRecord &record = build_iterator->second;
    const bool added_request = request_iterator == request_to_build_.end();
    if (added_request)
        request_to_build_[request_key] = canonical;
    if (added_request) {
        std::string persistence_error;
        if (!persist_locked(&persistence_error)) {
            request_to_build_.erase(request_key);
            result.status = FASTFS_STATUS_IO;
            set_error(error, "cannot persist reservation request index");
            return result;
        }
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.reservation_id = record.reservation_id;
    if (record.state == ReservationState::Committed) {
        result.disposition = ReservationDisposition::Existing;
        result.descriptor = record.descriptor;
        result.has_descriptor = true;
    } else if (request_equal(record.owner_request, request)) {
        result.disposition = ReservationDisposition::Build;
    } else {
        result.disposition = ReservationDisposition::Wait;
    }
    return result;
}

BuildLookupResult ReservationIndexAdapter::lookup(const BuildKey &key,
                                                  std::string *error) const {
    BuildLookupResult result;
    fastfs_runtime_id_init(&result.reservation_id);
    std::string canonical;
    if (!canonical_build_key(key, &canonical, error)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    result.service_epoch = service_epoch_;
    const auto iterator = builds_.find(canonical);
    if (iterator == builds_.end()) {
        result.status = FASTFS_STATUS_NOT_FOUND;
        result.state = BuildLookupState::NotFound;
        return result;
    }
    result.status = FASTFS_STATUS_OK;
    result.reservation_id = iterator->second.reservation_id;
    if (iterator->second.state == ReservationState::Committed) {
        result.state = BuildLookupState::Committed;
        result.descriptor = iterator->second.descriptor;
        result.has_descriptor = true;
    } else {
        result.state = BuildLookupState::Building;
    }
    return result;
}

LeaseResult ReservationIndexAdapter::acquire_builder_lease(
    const fastfs_runtime_id &reservation_id,
    const ReservationRequestKey &request,
    const BuildKey &key,
    uint64_t now_unix_ms,
    uint64_t lease_duration_ms,
    std::string *error) {
    LeaseResult result;
    if (!valid_id(reservation_id) || !request.valid() || now_unix_ms == 0 ||
        lease_duration_ms == 0) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "builder lease identity, time or duration is invalid");
        return result;
    }
    uint64_t deadline = 0;
    if (!deadline_from_now(now_unix_ms, lease_duration_ms, &deadline)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "builder lease deadline overflows or is zero");
        return result;
    }
    std::string canonical;
    if (!canonical_build_key(key, &canonical, error)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    const std::string reservation_key = reservation_key_bytes(reservation_id);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto reservation_iterator = reservations_.find(reservation_key);
    const auto build_iterator = builds_.find(canonical);
    if (reservation_iterator == reservations_.end() ||
        build_iterator == builds_.end() ||
        reservation_iterator->second != canonical) {
        result.status = FASTFS_STATUS_NOT_FOUND;
        set_error(error, "reservation is unknown or BuildKey mismatches");
        return result;
    }
    BuildRecord &record = build_iterator->second;
    if (record.state != ReservationState::Building ||
        !request_equal(record.owner_request, request)) {
        result.status = FASTFS_STATUS_BUSY;
        set_error(error, "only the active builder owner can acquire a lease");
        return result;
    }
    if (record.has_builder_lease) {
        if (record.builder_recovery_pending ||
            record.builder_lease.service_epoch != service_epoch_) {
            result.status = FASTFS_STATUS_BUSY;
            set_error(error, "builder lease requires explicit re-registration");
            return result;
        }
        if (now_unix_ms >= record.builder_lease.deadline_unix_ms) {
            result.status = FASTFS_STATUS_BUSY;
            set_error(error, "builder lease expired; maintenance must recover it");
            return result;
        }
        result.accepted = true;
        result.status = FASTFS_STATUS_OK;
        result.lease = record.builder_lease;
        return result;
    }

    BuilderLease lease;
    lease.reservation_id = reservation_id;
    lease.request_key = request;
    lease.service_epoch = service_epoch_;
    lease.deadline_unix_ms = deadline;
    do {
        if (!random_id(&lease.lease_id)) {
            result.status = FASTFS_STATUS_INTERNAL;
            set_error(error, "cannot generate builder lease ID");
            return result;
        }
    } while (same_id(lease.lease_id, reservation_id));
    const uint64_t previous_fencing_revision = fencing_revision_;
    if (!allocate_fencing_revision_locked(&lease.fencing_revision)) {
        result.status = FASTFS_STATUS_INTERNAL;
        set_error(error, "builder fencing revision is exhausted");
        return result;
    }
    record.builder_lease = lease;
    record.has_builder_lease = true;
    record.builder_recovery_pending = false;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        record.builder_lease = BuilderLease{};
        record.has_builder_lease = false;
        record.builder_recovery_pending = false;
        fencing_revision_ = previous_fencing_revision;
        result.status = FASTFS_STATUS_IO;
        set_error(error, "cannot persist builder lease");
        return result;
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.lease = lease;
    return result;
}

LeaseResult ReservationIndexAdapter::reregister_builder_lease(
    const BuilderLease &old_lease,
    const ReservationRequestKey &request,
    const BuildKey &key,
    uint64_t now_unix_ms,
    uint64_t lease_duration_ms,
    std::string *error) {
    LeaseResult result;
    if (!old_lease.valid() || !request.valid() || now_unix_ms == 0 ||
        lease_duration_ms == 0) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "old builder lease, request, time or duration is invalid");
        return result;
    }
    uint64_t deadline = 0;
    if (!deadline_from_now(now_unix_ms, lease_duration_ms, &deadline)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "builder lease deadline overflows or is zero");
        return result;
    }
    std::string canonical;
    if (!canonical_build_key(key, &canonical, error)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    const std::string reservation_key = reservation_key_bytes(old_lease.reservation_id);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto reservation_iterator = reservations_.find(reservation_key);
    const auto build_iterator = builds_.find(canonical);
    if (reservation_iterator == reservations_.end() ||
        build_iterator == builds_.end() ||
        reservation_iterator->second != canonical) {
        result.status = FASTFS_STATUS_NOT_FOUND;
        set_error(error, "reservation is unknown or BuildKey mismatches");
        return result;
    }
    BuildRecord &record = build_iterator->second;
    if (record.state != ReservationState::Building ||
        !record.has_builder_lease ||
        !record.builder_recovery_pending ||
        !builder_lease_equal(record.builder_lease, old_lease) ||
        !request_equal(record.owner_request, request)) {
        result.status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "builder lease is not pending recovery or owner mismatches");
        return result;
    }
    BuilderLease lease = old_lease;
    do {
        if (!random_id(&lease.lease_id)) {
            result.status = FASTFS_STATUS_INTERNAL;
            set_error(error, "cannot generate re-registered builder lease ID");
            return result;
        }
    } while (same_id(lease.lease_id, old_lease.lease_id) ||
             same_id(lease.lease_id, old_lease.reservation_id));
    lease.request_key = request;
    lease.service_epoch = service_epoch_;
    lease.deadline_unix_ms = deadline;
    const uint64_t previous_fencing_revision = fencing_revision_;
    if (!allocate_fencing_revision_locked(&lease.fencing_revision)) {
        result.status = FASTFS_STATUS_INTERNAL;
        set_error(error, "builder fencing revision is exhausted");
        return result;
    }
    record.builder_lease = lease;
    record.builder_recovery_pending = false;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        record.builder_lease = old_lease;
        record.builder_recovery_pending = true;
        fencing_revision_ = previous_fencing_revision;
        result.status = FASTFS_STATUS_IO;
        set_error(error, "cannot persist re-registered builder lease");
        return result;
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.lease = lease;
    return result;
}

bool ReservationIndexAdapter::renew_builder_lease(
    const BuilderLease &lease,
    const BuildKey &key,
    uint64_t now_unix_ms,
    uint64_t lease_duration_ms,
    BuilderLease *output,
    std::string *error) {
    if (output) *output = BuilderLease{};
    if (!lease.valid() || now_unix_ms == 0 || lease_duration_ms == 0) {
        set_error(error, "builder lease, time or duration is invalid");
        return false;
    }
    uint64_t deadline = 0;
    if (!deadline_from_now(now_unix_ms, lease_duration_ms, &deadline)) {
        set_error(error, "builder lease deadline overflows or is zero");
        return false;
    }
    std::string canonical;
    if (!canonical_build_key(key, &canonical, error)) return false;
    const std::string reservation_key = reservation_key_bytes(lease.reservation_id);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto reservation_iterator = reservations_.find(reservation_key);
    const auto build_iterator = builds_.find(canonical);
    if (reservation_iterator == reservations_.end() ||
        build_iterator == builds_.end() ||
        reservation_iterator->second != canonical) {
        set_error(error, "reservation is unknown or BuildKey mismatches");
        return false;
    }
    BuildRecord &record = build_iterator->second;
    if (record.state != ReservationState::Building ||
        !record.has_builder_lease || record.builder_recovery_pending ||
        lease.service_epoch != service_epoch_ ||
        !builder_lease_equal(record.builder_lease, lease) ||
        now_unix_ms >= lease.deadline_unix_ms) {
        set_error(error, "builder lease is stale, expired or in recovery");
        return false;
    }
    BuilderLease renewed = lease;
    renewed.deadline_unix_ms = deadline;
    const uint64_t previous_fencing_revision = fencing_revision_;
    if (!allocate_fencing_revision_locked(&renewed.fencing_revision)) {
        set_error(error, "builder fencing revision is exhausted");
        return false;
    }
    record.builder_lease = renewed;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        record.builder_lease = lease;
        fencing_revision_ = previous_fencing_revision;
        set_error(error, "cannot persist renewed builder lease");
        return false;
    }
    if (output) *output = renewed;
    return true;
}

bool ReservationIndexAdapter::commit(
    const BuilderLease &lease,
    const BuildKey &key,
    uint64_t now_unix_ms,
    const ObjectDescriptor &descriptor,
    std::string *error) {
    if (!lease.valid() || now_unix_ms == 0) {
        set_error(error, "builder lease or commit time is invalid");
        return false;
    }
    std::string canonical;
    if (!canonical_build_key(key, &canonical, error) ||
        !descriptor_compatible(key, descriptor, error))
        return false;
    const std::string reservation_key = reservation_key_bytes(lease.reservation_id);
    const std::string request_key = request_key_bytes(lease.request_key);
    const std::string object_key = object_key_bytes(descriptor);

    std::lock_guard<std::mutex> lock(mutex_);
    const auto reservation_iterator = reservations_.find(reservation_key);
    const auto build_iterator = builds_.find(canonical);
    if (reservation_iterator == reservations_.end() ||
        build_iterator == builds_.end() ||
        reservation_iterator->second != canonical) {
        set_error(error, "reservation is unknown or BuildKey mismatches");
        return false;
    }
    BuildRecord &record = build_iterator->second;
    const auto request_iterator = request_to_build_.find(request_key);
    if (record.state != ReservationState::Building ||
        !record.has_builder_lease || record.builder_recovery_pending ||
        lease.service_epoch != service_epoch_ ||
        now_unix_ms >= lease.deadline_unix_ms ||
        !builder_lease_equal(record.builder_lease, lease) ||
        !request_equal(record.owner_request, lease.request_key) ||
        request_iterator == request_to_build_.end() ||
        request_iterator->second != canonical) {
        set_error(error, "only the current unexpired builder lease can commit");
        return false;
    }
    const auto object_iterator = objects_.find(object_key);
    if (object_iterator != objects_.end() &&
        object_iterator->second != descriptor) {
        set_error(error, "object digest index has incompatible descriptor");
        return false;
    }
    const BuildRecord previous_record = record;
    const bool had_object = object_iterator != objects_.end();
    const ObjectDescriptor previous_object = had_object
        ? object_iterator->second : ObjectDescriptor{};
    objects_[object_key] = descriptor;
    record.descriptor = descriptor;
    record.has_descriptor = true;
    record.state = ReservationState::Committed;
    record.has_builder_lease = false;
    record.builder_recovery_pending = false;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        record = previous_record;
        if (had_object)
            objects_[object_key] = previous_object;
        else
            objects_.erase(object_key);
        set_error(error, "cannot persist committed descriptor");
        return false;
    }
    return true;
}

bool ReservationIndexAdapter::abort(
    const BuilderLease &lease,
    const BuildKey &key,
    uint64_t now_unix_ms,
    std::string *error) {
    if (!lease.valid() || now_unix_ms == 0) {
        set_error(error, "builder lease or abort time is invalid");
        return false;
    }
    std::string canonical;
    if (!canonical_build_key(key, &canonical, error)) return false;
    const std::string reservation_key = reservation_key_bytes(lease.reservation_id);

    std::lock_guard<std::mutex> lock(mutex_);
    const auto reservation_iterator = reservations_.find(reservation_key);
    const auto build_iterator = builds_.find(canonical);
    if (reservation_iterator == reservations_.end() ||
        build_iterator == builds_.end() ||
        reservation_iterator->second != canonical) {
        set_error(error, "reservation is unknown or BuildKey mismatches");
        return false;
    }
    BuildRecord &record = build_iterator->second;
    if (record.state != ReservationState::Building ||
        !record.has_builder_lease || record.builder_recovery_pending ||
        lease.service_epoch != service_epoch_ ||
        now_unix_ms >= lease.deadline_unix_ms ||
        !builder_lease_equal(record.builder_lease, lease)) {
        set_error(error, "only the current unexpired builder lease can abort");
        return false;
    }
    const BuildRecord previous_record = record;
    std::vector<std::pair<std::string, std::string>> removed_requests;
    for (auto iterator = request_to_build_.begin();
         iterator != request_to_build_.end();) {
        if (iterator->second == canonical) {
            removed_requests.emplace_back(iterator->first, iterator->second);
            iterator = request_to_build_.erase(iterator);
        } else {
            ++iterator;
        }
    }
    reservations_.erase(reservation_iterator);
    builds_.erase(build_iterator);
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        builds_.emplace(canonical, previous_record);
        reservations_[reservation_key] = canonical;
        for (const auto &request : removed_requests)
            request_to_build_[request.first] = request.second;
        set_error(error, "cannot persist aborted reservation");
        return false;
    }
    return true;
}

PinResult ReservationIndexAdapter::pin(
    const ReservationRequestKey &request,
    const ObjectDescriptor &descriptor,
    const fastfs_runtime_id &holder_id,
    const fastfs_runtime_id &generation_id,
    std::string *error) {
    PinResult result;
    if (!request.valid() || !descriptor.valid() || !valid_id(holder_id) ||
        !valid_id(generation_id)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "pin request, descriptor, holder or generation is invalid");
        return result;
    }
    const std::string request_key = request_key_bytes(request);
    const std::string object_key = object_key_bytes(descriptor);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto object_iterator = objects_.find(object_key);
    if (object_iterator == objects_.end()) {
        result.status = FASTFS_STATUS_NOT_FOUND;
        set_error(error, "cannot pin an object absent from the committed index");
        return result;
    }
    if (object_iterator->second != descriptor) {
        result.status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "pin descriptor conflicts with the committed object index");
        return result;
    }
    const auto request_iterator = pin_request_to_pin_.find(request_key);
    if (request_iterator != pin_request_to_pin_.end()) {
        const auto pin_iterator = pins_.find(request_iterator->second);
        if (pin_iterator == pins_.end()) {
            result.status = FASTFS_STATUS_INTERNAL;
            set_error(error, "pin request index points to a missing pin");
            return result;
        }
        const PinLease &existing = pin_iterator->second.lease;
        if (existing.descriptor != descriptor ||
            !same_id(existing.holder_id, holder_id) ||
            !same_id(existing.generation_id, generation_id)) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "pin request key was reused with different identity");
            return result;
        }
        if (existing.state != PinState::Active) {
            result.status = FASTFS_STATUS_BUSY;
            set_error(error, "pin is released or requires explicit re-registration");
            return result;
        }
        result.accepted = true;
        result.status = FASTFS_STATUS_OK;
        result.lease = existing;
        return result;
    }

    PinLease lease;
    do {
        if (!random_id(&lease.pin_id)) {
            result.status = FASTFS_STATUS_INTERNAL;
            set_error(error, "cannot generate pin ID");
            return result;
        }
    } while (pins_.find(reservation_key_bytes(lease.pin_id)) != pins_.end());
    lease.request_key = request;
    lease.descriptor = descriptor;
    lease.holder_id = holder_id;
    lease.generation_id = generation_id;
    lease.service_epoch = service_epoch_;
    lease.state = PinState::Active;
    const uint64_t previous_fencing_revision = fencing_revision_;
    if (!allocate_fencing_revision_locked(&lease.fencing_revision)) {
        result.status = FASTFS_STATUS_INTERNAL;
        set_error(error, "pin fencing revision is exhausted");
        return result;
    }
    const std::string pin_key = reservation_key_bytes(lease.pin_id);
    pins_[pin_key] = PinRecord{lease};
    pin_request_to_pin_[request_key] = pin_key;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        pins_.erase(pin_key);
        pin_request_to_pin_.erase(request_key);
        fencing_revision_ = previous_fencing_revision;
        result.status = FASTFS_STATUS_IO;
        if (error != nullptr) {
            *error = persistence_error.empty()
                ? "cannot persist pin lease"
                : persistence_error;
        }
        return result;
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.lease = lease;
    return result;
}

bool ReservationIndexAdapter::is_active_pin(const PinLease &lease) const {
    if (!lease.valid() || lease.state != PinState::Active) return false;
    const std::string pin_key = reservation_key_bytes(lease.pin_id);
    std::lock_guard<std::mutex> lock(mutex_);
    if (lease.service_epoch != service_epoch_) return false;
    const auto pin_iterator = pins_.find(pin_key);
    return pin_iterator != pins_.end() &&
           pin_iterator->second.lease.state == PinState::Active &&
           pin_lease_equal(pin_iterator->second.lease, lease);
}

bool ReservationIndexAdapter::is_durably_released_pin(
    const PinLease &active_proof,
    const ReservationRequestKey &unpin_request) const {
    if (!active_proof.valid() || active_proof.state != PinState::Active ||
        !unpin_request.valid()) return false;

    const std::string pin_key = reservation_key_bytes(active_proof.pin_id);
    const std::string request_key = request_key_bytes(unpin_request);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto pin_iterator = pins_.find(pin_key);
    if (pin_iterator == pins_.end() ||
        pin_iterator->second.lease.state != PinState::Released) return false;

    PinLease expected_released = active_proof;
    expected_released.state = PinState::Released;
    if (!pin_lease_equal(pin_iterator->second.lease, expected_released))
        return false;

    const auto unpin_iterator = unpin_request_to_pin_.find(request_key);
    return unpin_iterator != unpin_request_to_pin_.end() &&
           unpin_iterator->second == pin_key;
}

bool ReservationIndexAdapter::unpin(const PinLease &lease,
                                    const ReservationRequestKey &request,
                                    std::string *error) {
    if (!lease.valid() || !request.valid()) {
        set_error(error, "pin lease or unpin request is invalid");
        return false;
    }
    const std::string pin_key = reservation_key_bytes(lease.pin_id);
    const std::string request_key = request_key_bytes(request);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto pin_iterator = pins_.find(pin_key);
    if (pin_iterator == pins_.end()) {
        set_error(error, "pin lease is unknown");
        return false;
    }
    const auto unpin_iterator = unpin_request_to_pin_.find(request_key);
    if (unpin_iterator != unpin_request_to_pin_.end()) {
        if (unpin_iterator->second == pin_key) return true;
        set_error(error, "unpin request key was reused for another pin");
        return false;
    }
    PinLease &current = pin_iterator->second.lease;
    if (!pin_lease_equal(current, lease)) {
        set_error(error, "pin lease is stale or identity mismatches");
        return false;
    }
    if (current.state == PinState::Released) {
        unpin_request_to_pin_[request_key] = pin_key;
        std::string persistence_error;
        if (!persist_locked(&persistence_error)) {
            unpin_request_to_pin_.erase(request_key);
            set_error(error, "cannot persist repeated unpin request");
            return false;
        }
        return true;
    }
    if (current.state != PinState::Active || current.service_epoch != service_epoch_) {
        set_error(error, "pin lease requires explicit re-registration");
        return false;
    }
    const PinState previous_state = current.state;
    current.state = PinState::Released;
    unpin_request_to_pin_[request_key] = pin_key;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        current.state = previous_state;
        unpin_request_to_pin_.erase(request_key);
        set_error(error, "cannot persist released pin lease");
        return false;
    }
    return true;
}

PinResult ReservationIndexAdapter::reregister_pin(
    const PinLease &old_lease,
    std::string *error) {
    PinResult result;
    if (!old_lease.valid()) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "old pin lease is invalid");
        return result;
    }
    const std::string pin_key = reservation_key_bytes(old_lease.pin_id);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto pin_iterator = pins_.find(pin_key);
    if (pin_iterator == pins_.end()) {
        result.status = FASTFS_STATUS_NOT_FOUND;
        set_error(error, "pin lease is unknown");
        return result;
    }
    PinLease &current = pin_iterator->second.lease;
    if (!same_id(current.pin_id, old_lease.pin_id) ||
        current.request_key != old_lease.request_key ||
        current.descriptor != old_lease.descriptor ||
        !same_id(current.holder_id, old_lease.holder_id) ||
        !same_id(current.generation_id, old_lease.generation_id) ||
        current.fencing_revision != old_lease.fencing_revision ||
        old_lease.state != PinState::Active ||
        current.state != PinState::RecoveryPending ||
        old_lease.service_epoch == service_epoch_ ||
        current.service_epoch == service_epoch_) {
        result.status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "pin lease is not pending recovery");
        return result;
    }
    const uint64_t previous_epoch = current.service_epoch;
    const PinState previous_state = current.state;
    const uint64_t previous_fencing_revision = fencing_revision_;
    uint64_t new_fencing_revision = 0;
    if (!allocate_fencing_revision_locked(&new_fencing_revision)) {
        result.status = FASTFS_STATUS_INTERNAL;
        set_error(error, "pin fencing revision is exhausted");
        return result;
    }
    current.service_epoch = service_epoch_;
    current.fencing_revision = new_fencing_revision;
    current.state = PinState::Active;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        current.service_epoch = previous_epoch;
        current.fencing_revision = old_lease.fencing_revision;
        current.state = previous_state;
        fencing_revision_ = previous_fencing_revision;
        result.status = FASTFS_STATUS_IO;
        set_error(error, "cannot persist re-registered pin lease");
        return result;
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.lease = current;
    return result;
}

PinResult ReservationIndexAdapter::reconcile_journaled_pin(
    const PinLease &journaled_old_proof,
    std::string *error) {
    PinResult result;
    if (!journaled_old_proof.valid() ||
        journaled_old_proof.state != PinState::Active) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "journaled owner pin proof is invalid");
        return result;
    }
    const std::string pin_key = reservation_key_bytes(journaled_old_proof.pin_id);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto pin_iterator = pins_.find(pin_key);
    if (pin_iterator == pins_.end()) {
        result.status = FASTFS_STATUS_NOT_FOUND;
        set_error(error, "journaled owner pin is unknown");
        return result;
    }
    PinLease &current = pin_iterator->second.lease;
    if (!same_id(current.pin_id, journaled_old_proof.pin_id) ||
        current.request_key != journaled_old_proof.request_key ||
        current.descriptor != journaled_old_proof.descriptor ||
        !same_id(current.holder_id, journaled_old_proof.holder_id) ||
        !same_id(current.generation_id, journaled_old_proof.generation_id) ||
        current.fencing_revision < journaled_old_proof.fencing_revision ||
        (current.state != PinState::RecoveryPending &&
         !(current.state == PinState::Active &&
           current.service_epoch == service_epoch_ &&
           current.service_epoch != journaled_old_proof.service_epoch))) {
        result.status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "Store pin does not match durable owner reconcile intent");
        return result;
    }
    if (current.state == PinState::Active) {
        result.accepted = true;
        result.status = FASTFS_STATUS_OK;
        result.lease = current; // 回复丢失后的同 epoch 幂等重试。
        return result;
    }
    if (current.service_epoch == service_epoch_) {
        result.status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "recovery-pending pin already claims current Service epoch");
        return result;
    }

    const uint64_t previous_epoch = current.service_epoch;
    const PinState previous_state = current.state;
    const uint64_t previous_revision = current.fencing_revision;
    const uint64_t previous_global_revision = fencing_revision_;
    uint64_t new_revision = 0;
    if (!allocate_fencing_revision_locked(&new_revision)) {
        result.status = FASTFS_STATUS_INTERNAL;
        set_error(error, "pin fencing revision is exhausted");
        return result;
    }
    current.service_epoch = service_epoch_;
    current.fencing_revision = new_revision;
    current.state = PinState::Active;
    if (!persist_locked(error)) {
        current.service_epoch = previous_epoch;
        current.fencing_revision = previous_revision;
        current.state = previous_state;
        fencing_revision_ = previous_global_revision;
        result.status = FASTFS_STATUS_IO;
        set_error(error, "cannot persist owner-journaled pin reconcile");
        return result;
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.lease = current;
    return result;
}

PinResult ReservationIndexAdapter::recover_pin_intent(
    const ReservationRequestKey &request,
    const ObjectDescriptor &descriptor,
    const fastfs_runtime_id &holder_id,
    const fastfs_runtime_id &generation_id,
    std::string *error)
{
    PinResult result;
    if (!request.valid() || !descriptor.valid() || !valid_id(holder_id) ||
        !valid_id(generation_id)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "pin recovery intent is invalid");
        return result;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto request_it = pin_request_to_pin_.find(request_key_bytes(request));
    if (request_it == pin_request_to_pin_.end()) {
        result.status = FASTFS_STATUS_NOT_FOUND;
        return result;
    }
    const auto pin_it = pins_.find(request_it->second);
    if (pin_it == pins_.end()) {
        result.status = FASTFS_STATUS_INTERNAL;
        set_error(error, "pin recovery index points to a missing pin");
        return result;
    }
    PinLease &current = pin_it->second.lease;
    if (current.request_key != request || current.descriptor != descriptor ||
        !same_id(current.holder_id, holder_id) ||
        !same_id(current.generation_id, generation_id)) {
        result.status = FASTFS_STATUS_PROTOCOL;
        set_error(error, "pin recovery intent conflicts with original identity");
        return result;
    }
    if (current.state != PinState::RecoveryPending ||
        current.service_epoch == service_epoch_) {
        result.status = FASTFS_STATUS_BUSY;
        return result;
    }
    const uint64_t old_epoch = current.service_epoch;
    const uint64_t old_revision = current.fencing_revision;
    const uint64_t previous_revision = fencing_revision_;
    uint64_t new_revision = 0;
    if (!allocate_fencing_revision_locked(&new_revision)) {
        result.status = FASTFS_STATUS_INTERNAL;
        return result;
    }
    current.service_epoch = service_epoch_;
    current.fencing_revision = new_revision;
    current.state = PinState::Active;
    if (!persist_locked(error)) {
        current.service_epoch = old_epoch;
        current.fencing_revision = old_revision;
        current.state = PinState::RecoveryPending;
        fencing_revision_ = previous_revision;
        result.status = FASTFS_STATUS_IO;
        return result;
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.lease = current;
    return result;
}

MaintenancePlanResult ReservationIndexAdapter::create_maintenance_plan(
    const MaintenancePlanRequest &request,
    std::string *error)
{
    constexpr size_t kMaxMaintenanceEntries = 4096;
    MaintenancePlanResult result;
    if (!request.request_key.valid() || !valid_id(request.cache_domain_id) ||
        request.service_epoch == 0 || request.now_unix_ms == 0 ||
        request.max_object_candidates == 0 ||
        request.max_object_candidates > kMaxMaintenanceEntries ||
        request.max_retained_roots == 0 ||
        request.max_retained_roots > kMaxMaintenanceEntries ||
        request.object_candidates.size() > request.max_object_candidates ||
        request.retained_objects.size() > request.max_retained_roots) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "maintenance plan request exceeds its work bound");
        return result;
    }
    const std::string fingerprint = maintenance_plan_fingerprint(request);
    if (fingerprint.empty()) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "maintenance plan descriptor is invalid");
        return result;
    }

    std::set<std::string> candidate_keys;
    for (const ObjectDescriptor &descriptor : request.object_candidates) {
        if (!descriptor.valid() ||
            !same_id(descriptor.cache_domain_id, request.cache_domain_id)) {
            result.status = FASTFS_STATUS_ACCESS_DENIED;
            set_error(error, "maintenance candidate domain is invalid");
            return result;
        }
        const std::string key = object_key_bytes(descriptor);
        if (!candidate_keys.insert(key).second) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "maintenance candidate is duplicated");
            return result;
        }
    }
    std::set<std::string> retained_keys;
    for (const ObjectDescriptor &descriptor : request.retained_objects) {
        if (!descriptor.valid() ||
            !same_id(descriptor.cache_domain_id, request.cache_domain_id)) {
            result.status = FASTFS_STATUS_ACCESS_DENIED;
            set_error(error, "maintenance retained root domain is invalid");
            return result;
        }
        if (!retained_keys.insert(object_key_bytes(descriptor)).second) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "maintenance retained root is duplicated");
            return result;
        }
    }

    const std::string plan_key = request_key_bytes(request.request_key);
    std::lock_guard<std::mutex> lock(mutex_);
    if (request.service_epoch != service_epoch_) {
        result.status = FASTFS_STATUS_ACCESS_DENIED;
        set_error(error, "maintenance plan service epoch is stale");
        return result;
    }
    const auto existing = maintenance_plans_.find(plan_key);
    if (existing != maintenance_plans_.end()) {
        if (existing->second.request_fingerprint != fingerprint) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "maintenance plan request key was reused");
            return result;
        }
        result.accepted = true;
        result.status = FASTFS_STATUS_OK;
        result.plan = existing->second.plan;
        return result;
    }

    MaintenancePlan plan;
    plan.request_key = request.request_key;
    plan.cache_domain_id = request.cache_domain_id;
    plan.service_epoch = service_epoch_;
    plan.object_candidates.reserve(request.object_candidates.size());
    plan.retained_objects = request.retained_objects;

    /* Service 自身的 pin（含 recovery-pending）始终加入 retained 集合。 */
    for (const auto &entry : pins_) {
        const PinLease &lease = entry.second.lease;
        if (lease.state == PinState::Released ||
            !same_id(lease.descriptor.cache_domain_id,
                     request.cache_domain_id)) continue;
        const std::string key = object_key_bytes(lease.descriptor);
        if (retained_keys.insert(key).second)
            plan.retained_objects.push_back(lease.descriptor);
    }
    if (plan.retained_objects.size() > request.max_retained_roots) {
        result.status = FASTFS_STATUS_BUSY;
        set_error(error, "maintenance retained root bound is exhausted");
        return result;
    }

    for (const ObjectDescriptor &descriptor : request.object_candidates) {
        const std::string key = object_key_bytes(descriptor);
        if (retained_keys.find(key) != retained_keys.end()) {
            if (std::find_if(plan.retained_objects.begin(),
                             plan.retained_objects.end(),
                             [&](const ObjectDescriptor &root) {
                                 return object_key_bytes(root) == key;
                             }) == plan.retained_objects.end())
                plan.retained_objects.push_back(descriptor);
            continue;
        }
        const auto object = objects_.find(key);
        if (object == objects_.end() || object->second != descriptor) {
            plan.deferred_objects.push_back(descriptor);
            continue;
        }
        plan.object_candidates.push_back(descriptor);
    }

    uint64_t fencing_revision = 0;
    if (!allocate_fencing_revision_locked(&fencing_revision)) {
        result.status = FASTFS_STATUS_INTERNAL;
        set_error(error, "maintenance fencing revision is exhausted");
        return result;
    }
    plan.fencing_revision = fencing_revision;
    MaintenancePlanRecord record;
    record.plan = plan;
    record.request_fingerprint = fingerprint;
    maintenance_plans_.emplace(plan_key, std::move(record));
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.plan = std::move(plan);
    return result;
}

MaintenanceReportResult ReservationIndexAdapter::report_maintenance(
    const MaintenanceReportRequest &request,
    std::string *error)
{
    constexpr size_t kMaxMaintenanceEntries = 4096;
    MaintenanceReportResult result;
    if (!request.request_key.valid() || !request.plan_request_key.valid() ||
        !same_id(request.request_key.client_id,
                 request.plan_request_key.client_id) ||
        !valid_id(request.cache_domain_id) || request.service_epoch == 0 ||
        request.plan_fencing_revision == 0 ||
        request.entries.size() > kMaxMaintenanceEntries) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "maintenance report identity or bound is invalid");
        return result;
    }
    const std::string fingerprint = maintenance_report_fingerprint(request);
    if (fingerprint.empty()) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        set_error(error, "maintenance report descriptor is invalid");
        return result;
    }

    const std::string report_key = request_key_bytes(request.request_key);
    const std::string plan_key = request_key_bytes(request.plan_request_key);
    std::lock_guard<std::mutex> lock(mutex_);
    if (request.service_epoch != service_epoch_) {
        result.status = FASTFS_STATUS_ACCESS_DENIED;
        set_error(error, "maintenance report service epoch is stale");
        return result;
    }
    const auto previous = maintenance_reports_.find(report_key);
    if (previous != maintenance_reports_.end()) {
        if (previous->second.request_fingerprint != fingerprint) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "maintenance report request key was reused");
            return result;
        }
        return previous->second.result;
    }
    const auto plan_iterator = maintenance_plans_.find(plan_key);
    if (plan_iterator == maintenance_plans_.end()) {
        result.status = FASTFS_STATUS_NOT_FOUND;
        set_error(error, "maintenance plan is unknown or expired");
        return result;
    }
    MaintenancePlanRecord &plan_record = plan_iterator->second;
    const MaintenancePlan &plan = plan_record.plan;
    if (!same_id(plan.cache_domain_id, request.cache_domain_id) ||
        plan.service_epoch != request.service_epoch ||
        plan.fencing_revision != request.plan_fencing_revision) {
        result.status = FASTFS_STATUS_ACCESS_DENIED;
        set_error(error, "maintenance report plan proof mismatches");
        return result;
    }
    if (plan_record.reported) {
        result.status = FASTFS_STATUS_BUSY;
        set_error(error, "maintenance plan already has another report");
        return result;
    }

    std::set<std::string> expected;
    for (const ObjectDescriptor &descriptor : plan.object_candidates)
        expected.insert(object_key_bytes(descriptor));
    std::set<std::string> authority_deferred;
    for (const ObjectDescriptor &descriptor : plan.deferred_objects) {
        const std::string key = object_key_bytes(descriptor);
        expected.insert(key);
        authority_deferred.insert(key);
    }
    std::set<std::string> reported;
    for (const MaintenanceReportEntry &entry : request.entries) {
        if (!entry.descriptor.valid() ||
            !same_id(entry.descriptor.cache_domain_id,
                     request.cache_domain_id) ||
            (entry.disposition != MaintenanceDisposition::Removed &&
             entry.disposition != MaintenanceDisposition::Deferred)) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "maintenance report entry is invalid");
            return result;
        }
        const std::string key = object_key_bytes(entry.descriptor);
        if (expected.find(key) == expected.end() ||
            !reported.insert(key).second) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "maintenance report entry is not in the plan");
            return result;
        }
        const auto plan_object = std::find_if(
            plan.object_candidates.begin(), plan.object_candidates.end(),
            [&](const ObjectDescriptor &candidate) {
                return object_key_bytes(candidate) == key &&
                       candidate == entry.descriptor;
            });
        const auto deferred_object = std::find_if(
            plan.deferred_objects.begin(), plan.deferred_objects.end(),
            [&](const ObjectDescriptor &candidate) {
                return object_key_bytes(candidate) == key &&
                       candidate == entry.descriptor;
            });
        if (plan_object == plan.object_candidates.end() &&
            deferred_object == plan.deferred_objects.end()) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "maintenance report descriptor mismatches plan");
            return result;
        }
        if (authority_deferred.find(key) != authority_deferred.end() &&
            entry.disposition != MaintenanceDisposition::Deferred) {
            result.status = FASTFS_STATUS_PROTOCOL;
            set_error(error, "authority-deferred object cannot be reported removed");
            return result;
        }
        ++result.object_candidates;
        if (entry.disposition == MaintenanceDisposition::Removed)
            ++result.objects_removed;
        else
            ++result.object_deferred;
    }
    if (reported.size() != expected.size()) {
        result.status = FASTFS_STATUS_BUSY;
        set_error(error, "maintenance report does not cover the complete plan");
        return result;
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.service_epoch = service_epoch_;
    result.plan_fencing_revision = plan.fencing_revision;
    plan_record.reported = true;
    maintenance_reports_.emplace(
        report_key, MaintenanceReportRecord{fingerprint, result});
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        maintenance_reports_.erase(report_key);
        plan_record.reported = false;
        result.accepted = false;
        result.status = FASTFS_STATUS_IO;
        if (error != nullptr) {
            *error = "cannot persist maintenance report";
            if (!persistence_error.empty()) *error += ": " + persistence_error;
        }
        return result;
    }
    return result;
}

bool ReservationIndexAdapter::load_persistent_ledger(
    const std::wstring &path,
    uint64_t current_service_epoch,
    std::string *error) {
    if (path.empty() || current_service_epoch == 0) {
        ledger_set_error(error, "store ledger path or service epoch is invalid");
        return false;
    }

    bool present = false;
    std::vector<uint8_t> bytes;
    if (!ledger_read_file(path, &bytes, &present, error)) return false;
    if (!present) {
        std::lock_guard<std::mutex> lock(mutex_);
        ledger_path_ = path;
        ledger_revision_ = 0;
        fencing_revision_ = 0;
        service_epoch_ = current_service_epoch;
        builds_.clear();
        request_to_build_.clear();
        reservations_.clear();
        objects_.clear();
        pins_.clear();
        pin_request_to_pin_.clear();
        unpin_request_to_pin_.clear();
        maintenance_plans_.clear();
        maintenance_reports_.clear();
        return true;
    }

    constexpr size_t kHeaderBytes = 32;
    if (bytes.size() < kHeaderBytes + kStoreLedgerDigestBytes) {
        ledger_set_error(error, "store ledger is truncated");
        return false;
    }
    const size_t data_size = bytes.size() - kStoreLedgerDigestBytes;
    std::array<uint8_t, kStoreLedgerDigestBytes> expected_digest{};
    if (!ledger_sha256(bytes.data(), data_size, &expected_digest) ||
        std::memcmp(expected_digest.data(), bytes.data() + data_size,
                    expected_digest.size()) != 0) {
        ledger_set_error(error, "store ledger digest mismatches");
        return false;
    }

    LedgerReader header(bytes, 0, data_size);
    uint32_t magic = 0;
    uint32_t schema = 0;
    uint32_t record_count = 0;
    uint32_t reserved = 0;
    uint64_t persisted_service_epoch = 0;
    uint64_t persisted_revision = 0;
    if (!header.u32(&magic) || !header.u32(&schema) ||
        !header.u32(&record_count) || !header.u32(&reserved) ||
        !header.u64(&persisted_service_epoch) ||
        !header.u64(&persisted_revision) ||
        magic != kStoreLedgerMagic || schema != kStoreLedgerSchema ||
        reserved != 0 || persisted_service_epoch == 0 ||
        persisted_revision == UINT64_MAX ||
        record_count > kStoreLedgerMaxRecords) {
        ledger_set_error(error, "store ledger header is invalid");
        return false;
    }
    size_t offset = header.position();

    std::map<std::string, BuildRecord> loaded_builds;
    std::map<std::string, std::string> loaded_requests;
    std::map<std::string, std::string> loaded_reservations;
    std::map<std::string, ObjectDescriptor> loaded_objects;
    std::map<std::string, PinRecord> loaded_pins;
    std::map<std::string, std::string> loaded_pin_requests;
    std::map<std::string, std::string> loaded_unpin_requests;
    std::map<std::string, MaintenanceReportRecord> loaded_maintenance_reports;
    uint64_t loaded_fencing_revision = persisted_revision;

    for (uint32_t index = 0; index != record_count; ++index) {
        if (offset > data_size || data_size - offset < 8) {
            ledger_set_error(error, "store ledger record header is truncated");
            return false;
        }
        LedgerReader record_header(bytes, offset, data_size);
        uint32_t type_value = 0;
        uint32_t record_size = 0;
        if (!record_header.u32(&type_value) ||
            !record_header.u32(&record_size) ||
            record_size > kStoreLedgerMaxFieldBytes ||
            record_size > data_size - record_header.position()) {
            ledger_set_error(error, "store ledger record length is invalid");
            return false;
        }
        const size_t record_begin = record_header.position();
        const size_t record_end = record_begin + record_size;
        LedgerReader record(bytes, record_begin, record_end);
        const auto type = static_cast<StoreLedgerRecordType>(type_value);
        bool valid = true;
        switch (type) {
        case StoreLedgerRecordType::Build: {
            BuildRecord loaded;
            std::string canonical;
            uint32_t state = 0;
            uint32_t flags = 0;
            std::vector<uint8_t> descriptor_bytes;
            if (!ledger_read_build_key(&record, &loaded.key, &canonical) ||
                !ledger_read_request_key(&record, &loaded.owner_request) ||
                !record.id(&loaded.reservation_id) ||
                !record.u32(&state) || !record.u32(&flags) ||
                !record.blob(&descriptor_bytes) ||
                (state != static_cast<uint32_t>(ReservationState::Building) &&
                 state != static_cast<uint32_t>(ReservationState::Committed)) ||
                (flags & ~UINT32_C(7)) != 0 ||
                ((flags & UINT32_C(4)) != 0 && (flags & UINT32_C(2)) == 0) ||
                !valid_id(loaded.reservation_id)) {
                valid = false;
                break;
            }
            loaded.state = static_cast<ReservationState>(state);
            loaded.has_descriptor = (flags & UINT32_C(1)) != 0;
            loaded.has_builder_lease = (flags & UINT32_C(2)) != 0;
            loaded.builder_recovery_pending = (flags & UINT32_C(4)) != 0;
            if (loaded.has_descriptor) {
                std::vector<uint8_t> roundtrip;
                valid = !descriptor_bytes.empty() &&
                    decode_object_descriptor(descriptor_bytes.data(),
                                             descriptor_bytes.size(),
                                             &loaded.descriptor, nullptr) &&
                    encode_object_descriptor(loaded.descriptor, &roundtrip,
                                             nullptr) &&
                    roundtrip == descriptor_bytes;
            } else {
                valid = descriptor_bytes.empty();
            }
            if (valid && loaded.state == ReservationState::Committed &&
                (!loaded.has_descriptor || loaded.has_builder_lease)) {
                valid = false;
            }
            if (valid && loaded.state == ReservationState::Building &&
                loaded.has_descriptor) {
                valid = false;
            }
            if (valid && loaded.has_descriptor &&
                !descriptor_compatible(loaded.key, loaded.descriptor, error)) {
                valid = false;
            }
            if (valid && loaded.has_builder_lease) {
                loaded.builder_lease = BuilderLease{};
                valid = record.id(&loaded.builder_lease.lease_id) &&
                    record.id(&loaded.builder_lease.reservation_id) &&
                    ledger_read_request_key(&record,
                                            &loaded.builder_lease.request_key) &&
                    record.u64(&loaded.builder_lease.service_epoch) &&
                    record.u64(&loaded.builder_lease.deadline_unix_ms) &&
                    record.u64(&loaded.builder_lease.fencing_revision) &&
                    loaded.builder_lease.valid() &&
                    same_id(loaded.builder_lease.reservation_id,
                            loaded.reservation_id) &&
                    loaded.builder_lease.request_key == loaded.owner_request;
                if (valid) {
                    loaded.builder_recovery_pending = true;
                    loaded_fencing_revision = std::max(
                        loaded_fencing_revision,
                        loaded.builder_lease.fencing_revision);
                }
            }
            if (!record.done()) valid = false;
            if (!valid) {
                ledger_set_error(error, "store ledger build record is invalid");
                break;
            }
            if (loaded_builds.find(canonical) != loaded_builds.end() ||
                loaded_reservations.find(
                    reservation_key_bytes(loaded.reservation_id)) !=
                    loaded_reservations.end()) {
                ledger_set_error(error, "store ledger contains duplicate build identity");
                valid = false;
                break;
            }
            loaded_builds.emplace(canonical, std::move(loaded));
            loaded_reservations.emplace(
                reservation_key_bytes(loaded_builds.at(canonical).reservation_id),
                canonical);
            break;
        }
        case StoreLedgerRecordType::BuildRequest: {
            ReservationRequestKey request;
            BuildKey ignored_key;
            std::string canonical;
            valid = ledger_read_request_key(&record, &request) &&
                ledger_read_build_key(&record, &ignored_key, &canonical) &&
                record.done();
            if (!valid) {
                ledger_set_error(error, "store ledger build request is invalid");
                break;
            }
            const std::string request_key = request_key_bytes(request);
            if (loaded_requests.find(request_key) != loaded_requests.end()) {
                ledger_set_error(error, "store ledger contains duplicate request identity");
                valid = false;
                break;
            }
            loaded_requests.emplace(request_key, canonical);
            break;
        }
        case StoreLedgerRecordType::Object: {
            ObjectDescriptor descriptor;
            valid = ledger_read_descriptor(&record, &descriptor) &&
                record.done();
            if (!valid) {
                ledger_set_error(error, "store ledger object record is invalid");
                break;
            }
            const std::string object_key = object_key_bytes(descriptor);
            if (object_key.empty() ||
                loaded_objects.find(object_key) != loaded_objects.end()) {
                ledger_set_error(error, "store ledger contains duplicate object identity");
                valid = false;
                break;
            }
            loaded_objects.emplace(object_key, std::move(descriptor));
            break;
        }
        case StoreLedgerRecordType::Pin: {
            PinRecord loaded;
            uint32_t state = 0;
            valid = record.id(&loaded.lease.pin_id) &&
                ledger_read_request_key(&record, &loaded.lease.request_key) &&
                ledger_read_descriptor(&record, &loaded.lease.descriptor) &&
                record.id(&loaded.lease.holder_id) &&
                record.id(&loaded.lease.generation_id) &&
                record.u64(&loaded.lease.service_epoch) &&
                record.u64(&loaded.lease.fencing_revision) &&
                record.u32(&state) && record.done() &&
                state >= static_cast<uint32_t>(PinState::Active) &&
                state <= static_cast<uint32_t>(PinState::Released);
            if (!valid) {
                ledger_set_error(error, "store ledger pin record is invalid");
                break;
            }
            loaded.lease.state = static_cast<PinState>(state);
            if (loaded.lease.state == PinState::Active)
                loaded.lease.state = PinState::RecoveryPending;
            if (!loaded.lease.valid()) {
                ledger_set_error(error, "store ledger pin lease is invalid");
                valid = false;
                break;
            }
            loaded_fencing_revision = std::max(
                loaded_fencing_revision, loaded.lease.fencing_revision);
            const std::string pin_key = reservation_key_bytes(loaded.lease.pin_id);
            const std::string request_key = request_key_bytes(loaded.lease.request_key);
            if (loaded_pins.find(pin_key) != loaded_pins.end() ||
                loaded_pin_requests.find(request_key) != loaded_pin_requests.end()) {
                ledger_set_error(error, "store ledger contains duplicate pin identity");
                valid = false;
                break;
            }
            loaded_pins.emplace(pin_key, std::move(loaded));
            loaded_pin_requests.emplace(
                request_key, pin_key);
            break;
        }
        case StoreLedgerRecordType::UnpinRequest: {
            ReservationRequestKey request;
            fastfs_runtime_id pin_id;
            valid = ledger_read_request_key(&record, &request) &&
                record.id(&pin_id) && record.done() && valid_id(pin_id);
            if (!valid) {
                ledger_set_error(error, "store ledger unpin request is invalid");
                break;
            }
            const std::string request_key = request_key_bytes(request);
            const std::string pin_key = reservation_key_bytes(pin_id);
            if (loaded_unpin_requests.find(request_key) !=
                    loaded_unpin_requests.end()) {
                ledger_set_error(error, "store ledger contains duplicate unpin identity");
                valid = false;
                break;
            }
            loaded_unpin_requests.emplace(request_key, pin_key);
            break;
        }
        case StoreLedgerRecordType::MaintenanceReport: {
            ReservationRequestKey report_request;
            std::vector<uint8_t> fingerprint_bytes;
            MaintenanceReportResult loaded_report;
            valid = ledger_read_request_key(&record, &report_request) &&
                record.blob(&fingerprint_bytes) &&
                record.u64(&loaded_report.service_epoch) &&
                record.u64(&loaded_report.plan_fencing_revision) &&
                record.u64(&loaded_report.object_candidates) &&
                record.u64(&loaded_report.objects_removed) &&
                record.u64(&loaded_report.object_deferred) &&
                record.done() && !fingerprint_bytes.empty() &&
                loaded_report.service_epoch != 0 &&
                loaded_report.plan_fencing_revision != 0 &&
                loaded_report.object_candidates <= kStoreLedgerMaxRecords &&
                loaded_report.objects_removed <=
                    loaded_report.object_candidates &&
                loaded_report.object_deferred <=
                    loaded_report.object_candidates &&
                loaded_report.objects_removed +
                        loaded_report.object_deferred ==
                    loaded_report.object_candidates;
            if (!valid) {
                ledger_set_error(error, "store ledger maintenance report is invalid");
                break;
            }
            loaded_report.accepted = true;
            loaded_report.status = FASTFS_STATUS_OK;
            const std::string request_key = request_key_bytes(report_request);
            if (loaded_maintenance_reports.find(request_key) !=
                    loaded_maintenance_reports.end()) {
                ledger_set_error(
                    error, "store ledger contains duplicate maintenance report");
                valid = false;
                break;
            }
            loaded_fencing_revision = std::max(
                loaded_fencing_revision, loaded_report.plan_fencing_revision);
            loaded_maintenance_reports.emplace(
                request_key,
                MaintenanceReportRecord{
                    std::string(reinterpret_cast<const char *>(
                                    fingerprint_bytes.data()),
                                fingerprint_bytes.size()),
                    loaded_report});
            break;
        }
        default:
            ledger_set_error(error, "store ledger record type is unknown");
            valid = false;
            break;
        }
        if (!valid) return false;
        offset = record_end;
    }
    if (offset != data_size) {
        ledger_set_error(error, "store ledger has trailing bytes");
        return false;
    }

    for (const auto &entry : loaded_requests) {
        ReservationRequestKey request;
        if (!ledger_request_from_bytes(entry.first, &request) ||
            loaded_builds.find(entry.second) == loaded_builds.end()) {
            ledger_set_error(error, "store ledger build request points to missing build");
            return false;
        }
    }
    for (const auto &entry : loaded_builds) {
        const BuildRecord &record = entry.second;
        const auto owner = loaded_requests.find(
            request_key_bytes(record.owner_request));
        if (owner == loaded_requests.end() || owner->second != entry.first ||
            (record.has_descriptor &&
             (loaded_objects.find(object_key_bytes(record.descriptor)) ==
                  loaded_objects.end() ||
              loaded_objects.at(object_key_bytes(record.descriptor)) !=
                  record.descriptor))) {
            ledger_set_error(error, "store ledger build index is inconsistent");
            return false;
        }
    }
    for (const auto &entry : loaded_pins) {
        const PinLease &lease = entry.second.lease;
        const auto object = loaded_objects.find(object_key_bytes(lease.descriptor));
        if (object == loaded_objects.end() || object->second != lease.descriptor) {
            ledger_set_error(error, "store ledger pin points to missing object");
            return false;
        }
    }
    for (const auto &entry : loaded_unpin_requests) {
        if (loaded_pins.find(entry.second) == loaded_pins.end()) {
            ledger_set_error(error, "store ledger unpin points to missing pin");
            return false;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    ledger_path_ = path;
    ledger_revision_ = persisted_revision;
    fencing_revision_ = loaded_fencing_revision;
    service_epoch_ = current_service_epoch;
    builds_ = std::move(loaded_builds);
    request_to_build_ = std::move(loaded_requests);
    reservations_ = std::move(loaded_reservations);
    objects_ = std::move(loaded_objects);
    pins_ = std::move(loaded_pins);
    pin_request_to_pin_ = std::move(loaded_pin_requests);
    unpin_request_to_pin_ = std::move(loaded_unpin_requests);
    maintenance_reports_ = std::move(loaded_maintenance_reports);
    maintenance_plans_.clear();
    return true;
}

bool ReservationIndexAdapter::flush_persistent_ledger(std::string *error) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return persist_locked(error);
}

bool ReservationIndexAdapter::persist_locked(std::string *error) const {
    if (ledger_path_.empty()) return true;
    if (ledger_revision_ == UINT64_MAX) {
        ledger_set_error(error, "store ledger revision exhausted");
        return false;
    }

    const uint64_t revision = ledger_revision_ + 1;
    size_t record_count = 0;
    for (const size_t count : {builds_.size(), request_to_build_.size(),
                               objects_.size(), pins_.size(),
                               unpin_request_to_pin_.size(),
                               maintenance_reports_.size()}) {
        if (record_count > static_cast<size_t>(kStoreLedgerMaxRecords) ||
            count > static_cast<size_t>(kStoreLedgerMaxRecords) - record_count) {
            ledger_set_error(error, "store ledger entry count exceeds bound");
            return false;
        }
        record_count += count;
    }
    std::vector<uint8_t> bytes;
    bytes.reserve(64);
    ledger_append_u32(&bytes, kStoreLedgerMagic);
    ledger_append_u32(&bytes, kStoreLedgerSchema);
    ledger_append_u32(&bytes, static_cast<uint32_t>(record_count));
    ledger_append_u32(&bytes, 0);
    ledger_append_u64(&bytes, service_epoch_);
    ledger_append_u64(&bytes, revision);

    for (const auto &entry : builds_) {
        const std::string &canonical = entry.first;
        const BuildRecord &record = entry.second;
        std::vector<uint8_t> payload;
        std::vector<uint8_t> build_key;
        if (!encode_build_key(record.key, &build_key, nullptr) ||
            std::string(reinterpret_cast<const char *>(build_key.data()),
                        build_key.size()) != canonical ||
            !record.owner_request.valid() || !valid_id(record.reservation_id)) {
            ledger_set_error(error, "store ledger build state is invalid");
            return false;
        }
        if (!ledger_append_blob(&payload, build_key.data(), build_key.size())) {
            ledger_set_error(error, "store ledger build key exceeds bound");
            return false;
        }
        ledger_append_request_key(&payload, record.owner_request);
        ledger_append_id(&payload, record.reservation_id);
        ledger_append_u32(&payload, static_cast<uint32_t>(record.state));
        const uint32_t flags = (record.has_descriptor ? 1u : 0u) |
            (record.has_builder_lease ? 2u : 0u) |
            (record.builder_recovery_pending ? 4u : 0u);
        ledger_append_u32(&payload, flags);
        if (record.has_descriptor) {
            if (!ledger_append_descriptor(&payload, record.descriptor)) {
                ledger_set_error(error, "store ledger descriptor exceeds bound");
                return false;
            }
        } else {
            ledger_append_u32(&payload, 0);
        }
        if (record.has_builder_lease) {
            const BuilderLease &lease = record.builder_lease;
            if (!lease.valid() ||
                !same_id(lease.reservation_id, record.reservation_id) ||
                lease.request_key != record.owner_request) {
                ledger_set_error(error, "store ledger builder lease is invalid");
                return false;
            }
            ledger_append_id(&payload, lease.lease_id);
            ledger_append_id(&payload, lease.reservation_id);
            ledger_append_request_key(&payload, lease.request_key);
            ledger_append_u64(&payload, lease.service_epoch);
            ledger_append_u64(&payload, lease.deadline_unix_ms);
            ledger_append_u64(&payload, lease.fencing_revision);
        }
        if (!ledger_append_record(&bytes, StoreLedgerRecordType::Build, payload)) {
            ledger_set_error(error, "store ledger build record exceeds bound");
            return false;
        }
    }
    for (const auto &entry : request_to_build_) {
        ReservationRequestKey request;
        if (!ledger_request_from_bytes(entry.first, &request) ||
            builds_.find(entry.second) == builds_.end()) {
            ledger_set_error(error, "store ledger request index is invalid");
            return false;
        }
        std::vector<uint8_t> payload;
        ledger_append_request_key(&payload, request);
        const std::string &canonical = entry.second;
        if (!ledger_append_blob(&payload, canonical.data(), canonical.size()) ||
            !ledger_append_record(&bytes,
                                  StoreLedgerRecordType::BuildRequest,
                                  payload)) {
            ledger_set_error(error, "store ledger request record exceeds bound");
            return false;
        }
    }
    for (const auto &entry : objects_) {
        std::vector<uint8_t> payload;
        if (entry.first != object_key_bytes(entry.second) ||
            !ledger_append_descriptor(&payload, entry.second) ||
            !ledger_append_record(&bytes, StoreLedgerRecordType::Object,
                                  payload)) {
            ledger_set_error(error, "store ledger object record exceeds bound");
            return false;
        }
    }
    if (pin_request_to_pin_.size() != pins_.size()) {
        ledger_set_error(error, "store ledger pin request index is incomplete");
        return false;
    }
    for (const auto &entry : pin_request_to_pin_) {
        ReservationRequestKey request;
        fastfs_runtime_id pin_id;
        if (!ledger_request_from_bytes(entry.first, &request) ||
            !ledger_id_from_bytes(entry.second, &pin_id) ||
            pins_.find(entry.second) == pins_.end() ||
            request_key_bytes(pins_.at(entry.second).lease.request_key) !=
                entry.first ||
            !same_id(pin_id, pins_.at(entry.second).lease.pin_id)) {
            ledger_set_error(error, "store ledger pin request index is invalid");
            return false;
        }
    }
    for (const auto &entry : pins_) {
        const PinLease &lease = entry.second.lease;
        if (entry.first != reservation_key_bytes(lease.pin_id) ||
            !lease.valid() ||
            pin_request_to_pin_.find(request_key_bytes(lease.request_key)) ==
                pin_request_to_pin_.end() ||
            pin_request_to_pin_.at(request_key_bytes(lease.request_key)) !=
                entry.first) {
            ledger_set_error(error, "store ledger pin index is invalid");
            return false;
        }
        std::vector<uint8_t> payload;
        ledger_append_id(&payload, lease.pin_id);
        ledger_append_request_key(&payload, lease.request_key);
        if (!ledger_append_descriptor(&payload, lease.descriptor)) {
            ledger_set_error(error, "store ledger pin descriptor exceeds bound");
            return false;
        }
        ledger_append_id(&payload, lease.holder_id);
        ledger_append_id(&payload, lease.generation_id);
        ledger_append_u64(&payload, lease.service_epoch);
        ledger_append_u64(&payload, lease.fencing_revision);
        ledger_append_u32(&payload, static_cast<uint32_t>(lease.state));
        if (!ledger_append_record(&bytes, StoreLedgerRecordType::Pin, payload)) {
            ledger_set_error(error, "store ledger pin record exceeds bound");
            return false;
        }
    }
    for (const auto &entry : unpin_request_to_pin_) {
        ReservationRequestKey request;
        fastfs_runtime_id pin_id;
        if (!ledger_request_from_bytes(entry.first, &request) ||
            !ledger_id_from_bytes(entry.second, &pin_id) ||
            pins_.find(entry.second) == pins_.end()) {
            ledger_set_error(error, "store ledger unpin index is invalid");
            return false;
        }
        std::vector<uint8_t> payload;
        ledger_append_request_key(&payload, request);
        ledger_append_id(&payload, pin_id);
        if (!ledger_append_record(&bytes,
                                  StoreLedgerRecordType::UnpinRequest,
                                  payload)) {
            ledger_set_error(error, "store ledger unpin record exceeds bound");
            return false;
        }
    }
    for (const auto &entry : maintenance_reports_) {
        ReservationRequestKey report_request;
        const MaintenanceReportResult &report = entry.second.result;
        if (!ledger_request_from_bytes(entry.first, &report_request) ||
            !report_request.valid() || entry.second.request_fingerprint.empty() ||
            !report.accepted || report.status != FASTFS_STATUS_OK ||
            report.service_epoch == 0 || report.plan_fencing_revision == 0 ||
            report.object_candidates > kStoreLedgerMaxRecords ||
            report.objects_removed > report.object_candidates ||
            report.object_deferred > report.object_candidates ||
            report.objects_removed + report.object_deferred !=
                report.object_candidates) {
            ledger_set_error(error, "store ledger maintenance report index is invalid");
            return false;
        }
        std::vector<uint8_t> payload;
        ledger_append_request_key(&payload, report_request);
        if (!ledger_append_blob(&payload,
                                entry.second.request_fingerprint.data(),
                                entry.second.request_fingerprint.size())) {
            ledger_set_error(error, "store ledger maintenance fingerprint exceeds bound");
            return false;
        }
        ledger_append_u64(&payload, report.service_epoch);
        ledger_append_u64(&payload, report.plan_fencing_revision);
        ledger_append_u64(&payload, report.object_candidates);
        ledger_append_u64(&payload, report.objects_removed);
        ledger_append_u64(&payload, report.object_deferred);
        if (!ledger_append_record(&bytes, StoreLedgerRecordType::MaintenanceReport,
                                  payload)) {
            ledger_set_error(error, "store ledger maintenance report exceeds bound");
            return false;
        }
    }

    std::array<uint8_t, kStoreLedgerDigestBytes> digest{};
    if (!ledger_sha256(bytes.data(), bytes.size(), &digest)) {
        ledger_set_error(error, "store ledger digest failed");
        return false;
    }
    ledger_append_bytes(&bytes, digest.data(), digest.size());
    if (!ledger_write_atomic(ledger_path_, bytes, error)) return false;
    ledger_revision_ = revision;
    return true;
}

bool ReservationIndexAdapter::restart(uint64_t new_service_epoch,
                                      std::string *error) {
    if (new_service_epoch == 0) {
        set_error(error, "service epoch must be nonzero");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (new_service_epoch <= service_epoch_) {
        set_error(error, "service epoch must increase monotonically");
        return false;
    }
    const uint64_t previous_epoch = service_epoch_;
    std::vector<std::string> pending_builds;
    std::vector<std::string> pending_pins;
    for (auto &entry : builds_) {
        BuildRecord &record = entry.second;
        if (record.state == ReservationState::Building &&
            record.has_builder_lease && !record.builder_recovery_pending) {
            record.builder_recovery_pending = true;
            pending_builds.push_back(entry.first);
        }
    }
    for (auto &entry : pins_) {
        PinLease &lease = entry.second.lease;
        if (lease.state == PinState::Active) {
            lease.state = PinState::RecoveryPending;
            pending_pins.push_back(entry.first);
        }
    }
    service_epoch_ = new_service_epoch;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        service_epoch_ = previous_epoch;
        for (const std::string &key : pending_builds)
            builds_.at(key).builder_recovery_pending = false;
        for (const std::string &key : pending_pins)
            pins_.at(key).lease.state = PinState::Active;
        set_error(error, "cannot persist restarted authority state");
        return false;
    }
    /* plan 只绑定旧 epoch 的内存状态，重启后必须重新申请 plan；已接受的
       report 作为审计/幂等记录保留，但旧 epoch 不能在新 epoch 重放。 */
    maintenance_plans_.clear();
    return true;
}

} // namespace fastfs::shared_content_store
