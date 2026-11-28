#include "resource_coordinator.h"

#include <bcrypt.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace fastfs::service {
namespace {

constexpr uint32_t kBudgetConfigMagic = UINT32_C(0x31434246); // FBC1
constexpr uint32_t kBudgetLedgerMagic = UINT32_C(0x314C5246); // FRL1
constexpr uint32_t kBudgetFileSchema = UINT32_C(1);
constexpr uint32_t kBudgetCategoryCount = UINT32_C(5);
constexpr uint32_t kBudgetMaxLedgerEntries = UINT32_C(256);
constexpr size_t kSha256Bytes = 32;

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "unknown" : message;
}

void append_u32(std::vector<uint8_t> *output, uint32_t value)
{
    for (size_t index = 0; index != sizeof(value); ++index) {
        output->push_back(static_cast<uint8_t>(value >> (index * 8)));
    }
}

void append_u64(std::vector<uint8_t> *output, uint64_t value)
{
    for (size_t index = 0; index != sizeof(value); ++index) {
        output->push_back(static_cast<uint8_t>(value >> (index * 8)));
    }
}

void append_bytes(std::vector<uint8_t> *output, const void *data, size_t size)
{
    if (data == nullptr || size == 0) return;
    const auto *bytes = static_cast<const uint8_t *>(data);
    output->insert(output->end(), bytes, bytes + size);
}

bool take_u32(const std::vector<uint8_t> &input,
              size_t *offset,
              uint32_t *output)
{
    if (offset == nullptr || output == nullptr ||
        *offset > input.size() || input.size() - *offset < sizeof(uint32_t)) {
        return false;
    }
    uint32_t value = 0;
    for (size_t index = 0; index != sizeof(value); ++index) {
        value |= static_cast<uint32_t>(input[*offset + index]) << (index * 8);
    }
    *offset += sizeof(value);
    *output = value;
    return true;
}

bool take_u64(const std::vector<uint8_t> &input,
              size_t *offset,
              uint64_t *output)
{
    if (offset == nullptr || output == nullptr ||
        *offset > input.size() || input.size() - *offset < sizeof(uint64_t)) {
        return false;
    }
    uint64_t value = 0;
    for (size_t index = 0; index != sizeof(value); ++index) {
        value |= static_cast<uint64_t>(input[*offset + index]) << (index * 8);
    }
    *offset += sizeof(value);
    *output = value;
    return true;
}

bool take_bytes(const std::vector<uint8_t> &input,
                size_t *offset,
                void *output,
                size_t size)
{
    if (offset == nullptr || output == nullptr || *offset > input.size() ||
        size > input.size() - *offset) return false;
    std::memcpy(output, input.data() + *offset, size);
    *offset += size;
    return true;
}

bool sha256_bytes(const uint8_t *data,
                  size_t size,
                  std::array<uint8_t, kSha256Bytes> *output)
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

bool is_regular_file(const std::wstring &path, bool *present, std::string *error)
{
    if (present != nullptr) *present = false;
    if (path.empty()) {
        set_error(error, "budget file path is empty");
        return false;
    }
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND) {
            return true;
        }
        set_error(error, "cannot stat budget file");
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_error(error, "budget file is not a regular non-reparse file");
        return false;
    }
    if (present != nullptr) *present = true;
    return true;
}

bool read_bounded_file(const std::wstring &path,
                       size_t maximum,
                       std::vector<uint8_t> *output,
                       bool *present,
                       std::string *error)
{
    bool local_present = false;
    bool *present_value = present == nullptr ? &local_present : present;
    if (output == nullptr || !is_regular_file(path, present_value, error)) {
        return false;
    }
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
        set_error(error, "cannot open budget file");
        return false;
    }
    LARGE_INTEGER file_size{};
    const bool size_ok = GetFileSizeEx(file, &file_size) != FALSE &&
                         file_size.QuadPart >= 0 &&
                         static_cast<ULONGLONG>(file_size.QuadPart) <= maximum;
    if (!size_ok) {
        CloseHandle(file);
        set_error(error, "budget file exceeds bounded size");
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
            set_error(error, "cannot read budget file");
            return false;
        }
        offset += read;
    }
    CloseHandle(file);
    return true;
}

bool write_atomic_file(const std::wstring &path,
                       const std::vector<uint8_t> &data,
                       std::string *error)
{
    if (path.empty() || data.size() > static_cast<size_t>(1u << 20)) {
        set_error(error, "budget file output is invalid or too large");
        return false;
    }
    bool present = false;
    if (!is_regular_file(path, &present, error)) return false;
    const std::wstring prefix = path + L".tmp-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    std::wstring temporary = prefix;
    HANDLE file = INVALID_HANDLE_VALUE;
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
        set_error(error, "cannot create atomic budget temporary file");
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
    BOOL moved = FALSE;
    DWORD move_error = ERROR_SUCCESS;
    if (success) {
        moved = MoveFileExW(temporary.c_str(),
                            path.c_str(),
                            MOVEFILE_REPLACE_EXISTING |
                                MOVEFILE_WRITE_THROUGH);
        move_error = moved == FALSE ? GetLastError() : ERROR_SUCCESS;
    }
    if (!success || moved == FALSE) {
        DeleteFileW(temporary.c_str());
        if (error != nullptr) {
            *error = "cannot atomically publish budget file (win32=" +
                std::to_string(move_error) + ")";
        }
        return false;
    }
    return true;
}

bool budget_configuration_to_bytes(
    const ResourceBudgetConfiguration &configuration,
    std::vector<uint8_t> *output,
    std::string *error)
{
    if (output == nullptr) {
        set_error(error, "budget configuration output is null");
        return false;
    }
    output->clear();
    append_u32(output, kBudgetConfigMagic);
    append_u32(output, kBudgetFileSchema);
    append_u32(output, kBudgetCategoryCount);
    append_u32(output, 0);
    for (const BudgetLimit &limit : configuration.limits) {
        if (limit.soft_bytes > limit.hard_bytes) {
            set_error(error, "budget soft limit exceeds hard limit");
            return false;
        }
        append_u64(output, limit.soft_bytes);
        append_u64(output, limit.hard_bytes);
    }
    std::array<uint8_t, kSha256Bytes> digest{};
    if (!sha256_bytes(output->data(), output->size(), &digest)) {
        set_error(error, "budget configuration digest failed");
        return false;
    }
    append_bytes(output, digest.data(), digest.size());
    return output->size() == 128;
}

bool bytes_to_budget_configuration(
    const std::vector<uint8_t> &input,
    ResourceBudgetConfiguration *output,
    std::string *error)
{
    if (output == nullptr || input.size() != 128) {
        set_error(error, "budget configuration size is invalid");
        return false;
    }
    std::array<uint8_t, kSha256Bytes> expected{};
    if (!sha256_bytes(input.data(), input.size() - expected.size(), &expected) ||
        std::memcmp(expected.data(),
                    input.data() + input.size() - expected.size(),
                    expected.size()) != 0) {
        set_error(error, "budget configuration digest mismatches");
        return false;
    }
    size_t offset = 0;
    uint32_t magic = 0;
    uint32_t schema = 0;
    uint32_t count = 0;
    uint32_t reserved = 0;
    if (!take_u32(input, &offset, &magic) ||
        !take_u32(input, &offset, &schema) ||
        !take_u32(input, &offset, &count) ||
        !take_u32(input, &offset, &reserved) ||
        magic != kBudgetConfigMagic || schema != kBudgetFileSchema ||
        count != kBudgetCategoryCount || reserved != 0) {
        set_error(error, "budget configuration header is invalid");
        return false;
    }
    ResourceBudgetConfiguration parsed;
    for (BudgetLimit &limit : parsed.limits) {
        if (!take_u64(input, &offset, &limit.soft_bytes) ||
            !take_u64(input, &offset, &limit.hard_bytes) ||
            limit.soft_bytes > limit.hard_bytes) {
            set_error(error, "budget configuration limit is invalid");
            return false;
        }
    }
    if (offset + kSha256Bytes != input.size()) {
        set_error(error, "budget configuration has trailing bytes");
        return false;
    }
    *output = parsed;
    return true;
}

constexpr size_t kLedgerReservationBytes =
    sizeof(SecurityId) * 4 + sizeof(fastfs_build_key) +
    sizeof(uint32_t) * 4 + sizeof(uint64_t) * 4;
constexpr size_t kLedgerParticipantBytes =
    sizeof(SecurityId) + sizeof(uint32_t) * 2 + sizeof(uint64_t) * 3;

bool valid_role_for_participant(RegistrationRole role) noexcept
{
    return role == RegistrationRole::Worker;
}

} // namespace

bool read_resource_budget_configuration(
    const std::wstring &path,
    ResourceBudgetConfiguration *output,
    bool *present,
    std::string *error)
{
    if (output == nullptr || present == nullptr) {
        set_error(error, "budget configuration output is null");
        return false;
    }
    *output = ResourceBudgetConfiguration{};
    *present = false;
    std::vector<uint8_t> bytes;
    if (!read_bounded_file(path, 128, &bytes, present, error)) return false;
    if (!*present) return true;
    return bytes_to_budget_configuration(bytes, output, error);
}

bool write_resource_budget_configuration(
    const std::wstring &path,
    const ResourceBudgetConfiguration &configuration,
    std::string *error)
{
    std::vector<uint8_t> bytes;
    return budget_configuration_to_bytes(configuration, &bytes, error) &&
           write_atomic_file(path, bytes, error);
}

bool ResourceRequestKey::is_valid() const noexcept
{
    return !security_id_is_zero(client_id) &&
           !security_id_is_zero(request_id);
}

bool ParticipantLease::is_valid() const noexcept
{
    return !security_id_is_zero(participant_id) &&
           !security_id_is_zero(registration_token) &&
           valid_role_for_participant(role) &&
           service_epoch != 0 && peer.is_valid();
}

bool ResourceCoordinator::valid_category(ResourceCategory category) noexcept
{
    const uint32_t value = static_cast<uint32_t>(category);
    return value >= static_cast<uint32_t>(ResourceCategory::Decoder) &&
           value <= static_cast<uint32_t>(ResourceCategory::Transient);
}

bool build_key_equal(const fastfs_build_key &left,
                     const fastfs_build_key &right) noexcept
{
    return left.struct_size == right.struct_size &&
           left.abi_version == right.abi_version &&
           left.source_digest.struct_size == right.source_digest.struct_size &&
           left.source_digest.abi_version == right.source_digest.abi_version &&
           left.source_digest.algorithm == right.source_digest.algorithm &&
           left.source_digest.length == right.source_digest.length &&
           std::memcmp(left.source_digest.bytes,
                       right.source_digest.bytes,
                       sizeof(left.source_digest.bytes)) == 0 &&
           left.source_kind == right.source_kind &&
           left.decoder_schema == right.decoder_schema &&
           left.logical_size == right.logical_size;
}

bool ResourceCoordinator::add_without_overflow(uint64_t left,
                                               uint64_t right,
                                               uint64_t *out) noexcept
{
    if (out == nullptr || right > std::numeric_limits<uint64_t>::max() - left) {
        return false;
    }
    *out = left + right;
    return true;
}

bool ResourceCoordinator::subtract_without_underflow(uint64_t *value,
                                                     uint64_t amount) noexcept
{
    if (value == nullptr || amount > *value) return false;
    *value -= amount;
    return true;
}

bool ResourceCoordinator::random_id(SecurityId *out) noexcept
{
    return out != nullptr &&
           BCryptGenRandom(nullptr,
                           out->data(),
                           static_cast<ULONG>(out->size()),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !security_id_is_zero(*out);
}

uint64_t ResourceCoordinator::total_of(
    const std::map<ResourceCategory, CategoryTotals> &totals,
    bool committed)
{
    uint64_t result = 0;
    for (const auto &entry : totals) {
        const uint64_t value = committed
            ? entry.second.committed_bytes
            : entry.second.reserved_bytes;
        if (value > std::numeric_limits<uint64_t>::max() - result) {
            return std::numeric_limits<uint64_t>::max();
        }
        result += value;
    }
    return result;
}

bool ResourceCoordinator::set_limit(ResourceCategory category,
                                    uint64_t soft_bytes,
                                    uint64_t hard_bytes)
{
    if (!valid_category(category) || soft_bytes > hard_bytes) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    CategoryTotals &totals = categories_[category];
    if (totals.reserved_bytes > hard_bytes ||
        totals.committed_bytes > hard_bytes - totals.reserved_bytes) {
        return false;
    }
    totals.limit = BudgetLimit{soft_bytes, hard_bytes};
    return true;
}

bool ResourceCoordinator::load_resource_budget_configuration(
    const std::wstring &path,
    bool *present,
    std::string *error)
{
    ResourceBudgetConfiguration configuration;
    bool file_present = false;
    if (!read_resource_budget_configuration(
            path, &configuration, &file_present, error)) {
        if (present != nullptr) *present = file_present;
        return false;
    }
    if (present != nullptr) *present = file_present;
    if (!file_present) return true;

    std::lock_guard<std::mutex> lock(mutex_);
    for (uint32_t index = 0; index != kBudgetCategoryCount; ++index) {
        const ResourceCategory category = static_cast<ResourceCategory>(
            index + static_cast<uint32_t>(ResourceCategory::Decoder));
        const CategoryTotals &totals = categories_[category];
        const BudgetLimit &limit = configuration.limits[index];
        if (totals.reserved_bytes > limit.hard_bytes ||
            totals.committed_bytes > limit.hard_bytes -
                                         totals.reserved_bytes) {
            set_error(error, "budget configuration is below recovered ledger");
            return false;
        }
    }
    for (uint32_t index = 0; index != kBudgetCategoryCount; ++index) {
        const ResourceCategory category = static_cast<ResourceCategory>(
            index + static_cast<uint32_t>(ResourceCategory::Decoder));
        categories_[category].limit = configuration.limits[index];
    }
    return true;
}

bool ResourceCoordinator::load_persistent_ledger(
    const std::wstring &path,
    uint64_t current_service_epoch,
    std::string *error)
{
    if (path.empty() || current_service_epoch == 0) {
        set_error(error, "resource ledger path or service epoch is invalid");
        return false;
    }
    bool present = false;
    std::vector<uint8_t> bytes;
    constexpr size_t kMaximumLedgerBytes =
        16 + kBudgetMaxLedgerEntries *
            (kLedgerReservationBytes + kLedgerParticipantBytes) +
        kSha256Bytes;
    if (!read_bounded_file(path,
                           kMaximumLedgerBytes,
                           &bytes,
                           &present,
                           error)) return false;

    std::map<SecurityId, ReservationRecord> loaded_reservations;
    std::map<ResourceRequestKey, SecurityId> loaded_request_results;
    std::map<SecurityId, ParticipantRecord> loaded_participants;
    std::map<ResourceCategory, CategoryTotals> loaded_categories;
    if (present) {
        if (bytes.size() < 16 + kSha256Bytes) {
            set_error(error, "resource ledger is truncated");
            return false;
        }
        std::array<uint8_t, kSha256Bytes> expected{};
        if (!sha256_bytes(bytes.data(), bytes.size() - expected.size(),
                          &expected) ||
            std::memcmp(expected.data(),
                        bytes.data() + bytes.size() - expected.size(),
                        expected.size()) != 0) {
            set_error(error, "resource ledger digest mismatches");
            return false;
        }
        size_t offset = 0;
        uint32_t magic = 0;
        uint32_t schema = 0;
        uint32_t reservation_count = 0;
        uint32_t participant_count = 0;
        if (!take_u32(bytes, &offset, &magic) ||
            !take_u32(bytes, &offset, &schema) ||
            !take_u32(bytes, &offset, &reservation_count) ||
            !take_u32(bytes, &offset, &participant_count) ||
            magic != kBudgetLedgerMagic || schema != kBudgetFileSchema ||
            reservation_count > kBudgetMaxLedgerEntries ||
            participant_count > kBudgetMaxLedgerEntries) {
            set_error(error, "resource ledger header is invalid");
            return false;
        }
        const size_t expected_size = 16 +
            static_cast<size_t>(reservation_count) * kLedgerReservationBytes +
            static_cast<size_t>(participant_count) * kLedgerParticipantBytes +
            kSha256Bytes;
        if (expected_size != bytes.size()) {
            set_error(error, "resource ledger has invalid bounded size");
            return false;
        }
        for (uint32_t index = 0; index != reservation_count; ++index) {
            ReservationRecord record;
            uint32_t category = 0;
            uint32_t state = 0;
            uint32_t recovery_pending = 0;
            uint32_t reserved = 0;
            if (!take_bytes(bytes, &offset,
                            record.view.reservation_id.data(),
                            record.view.reservation_id.size()) ||
                !take_bytes(bytes, &offset,
                            record.view.participant_id.data(),
                            record.view.participant_id.size()) ||
                !take_bytes(bytes, &offset,
                            record.view.request_key.client_id.data(),
                            record.view.request_key.client_id.size()) ||
                !take_bytes(bytes, &offset,
                            record.view.request_key.request_id.data(),
                            record.view.request_key.request_id.size()) ||
                !take_bytes(bytes, &offset, &record.view.build_key,
                            sizeof(record.view.build_key)) ||
                !take_u32(bytes, &offset, &category) ||
                !take_u32(bytes, &offset, &state) ||
                !take_u32(bytes, &offset, &recovery_pending) ||
                !take_u32(bytes, &offset, &reserved) ||
                !take_u64(bytes, &offset, &record.view.requested_bytes) ||
                !take_u64(bytes, &offset, &record.view.granted_bytes) ||
                !take_u64(bytes, &offset, &record.view.committed_bytes) ||
                !take_u64(bytes, &offset,
                          &record.view.lease_deadline_unix_ms) ||
                recovery_pending > 1 || reserved != 0 ||
                security_id_is_zero(record.view.reservation_id) ||
                security_id_is_zero(record.view.participant_id) ||
                !record.view.request_key.is_valid() ||
                !fastfs_build_key_is_valid(&record.view.build_key) ||
                category < FASTFS_BUDGET_CATEGORY_DECODER ||
                category > FASTFS_BUDGET_CATEGORY_TRANSIENT ||
                (state != static_cast<uint32_t>(ReservationState::Granted) &&
                 state != static_cast<uint32_t>(ReservationState::Committed)) ||
                record.view.requested_bytes == 0 ||
                record.view.granted_bytes == 0 ||
                record.view.granted_bytes > record.view.requested_bytes ||
                record.view.committed_bytes > record.view.granted_bytes ||
                record.view.lease_deadline_unix_ms == 0) {
                set_error(error, "resource ledger reservation is invalid");
                return false;
            }
            record.view.category = static_cast<ResourceCategory>(category);
            record.view.state = static_cast<ReservationState>(state);
            record.view.service_epoch = current_service_epoch;
            record.recovery_pending = true;
            record.view.recovery_pending = true;
            if (loaded_reservations.find(record.view.reservation_id) !=
                    loaded_reservations.end() ||
                loaded_request_results.find(record.view.request_key) !=
                    loaded_request_results.end()) {
                set_error(error, "resource ledger contains duplicate identity");
                return false;
            }
            CategoryTotals &totals = loaded_categories[record.view.category];
            const uint64_t amount = record.view.state ==
                    ReservationState::Granted
                ? record.view.granted_bytes
                : record.view.committed_bytes;
            if (record.view.state == ReservationState::Granted) {
                if (!add_without_overflow(totals.reserved_bytes,
                                          amount,
                                          &totals.reserved_bytes)) {
                    set_error(error, "resource ledger reserved bytes overflow");
                    return false;
                }
            } else if (!add_without_overflow(totals.committed_bytes,
                                             amount,
                                             &totals.committed_bytes)) {
                set_error(error, "resource ledger committed bytes overflow");
                return false;
            }
            loaded_request_results.emplace(record.view.request_key,
                                           record.view.reservation_id);
            loaded_reservations.emplace(record.view.reservation_id,
                                        std::move(record));
        }
        for (uint32_t index = 0; index != participant_count; ++index) {
            ParticipantRecord record;
            uint32_t category = 0;
            uint32_t reserved = 0;
            if (!take_bytes(bytes, &offset,
                            record.lease.participant_id.data(),
                            record.lease.participant_id.size()) ||
                !take_u32(bytes, &offset, &category) ||
                !take_u32(bytes, &offset, &reserved) ||
                !take_u64(bytes, &offset, &record.usage.reserved_bytes) ||
                !take_u64(bytes, &offset, &record.usage.committed_bytes) ||
                !take_u64(bytes, &offset, &record.usage.pinned_bytes) ||
                security_id_is_zero(record.lease.participant_id) ||
                category != FASTFS_BUDGET_CATEGORY_OBJECT || reserved != 0 ||
                record.usage.committed_bytes > record.usage.reserved_bytes ||
                record.usage.pinned_bytes > record.usage.committed_bytes ||
                loaded_participants.find(record.lease.participant_id) !=
                    loaded_participants.end()) {
                set_error(error, "resource ledger participant is invalid");
                return false;
            }
            loaded_participants.emplace(record.lease.participant_id,
                                        std::move(record));
        }
        if (offset + kSha256Bytes != bytes.size()) {
            set_error(error, "resource ledger has trailing bytes");
            return false;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    ledger_path_ = path;
    service_epoch_ = current_service_epoch;
    reservations_ = std::move(loaded_reservations);
    request_results_ = std::move(loaded_request_results);
    participants_ = std::move(loaded_participants);
    for (auto &entry : categories_) {
        entry.second.reserved_bytes = 0;
        entry.second.committed_bytes = 0;
    }
    for (const auto &entry : loaded_categories) {
        categories_[entry.first].reserved_bytes = entry.second.reserved_bytes;
        categories_[entry.first].committed_bytes = entry.second.committed_bytes;
    }
    for (auto &entry : participants_) {
        entry.second.active = false;
        entry.second.data_plane_ready = false;
        entry.second.lease.role = RegistrationRole::Worker;
        entry.second.lease.service_epoch = current_service_epoch;
    }
    control_available_ = true;
    return true;
}

bool ResourceCoordinator::flush_persistent_ledger(std::string *error) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return persist_locked(error);
}

ResourceCoordinator::ResourceCoordinator(
    ResourceCoordinatorPersistFaultInjector persist_fault_injector,
    void *persist_fault_context) noexcept
    : persist_fault_injector_(persist_fault_injector),
      persist_fault_context_(persist_fault_context)
{
}

bool ResourceCoordinator::persist_locked(std::string *error) const
{
    if (ledger_path_.empty()) return true;
    std::vector<const ReservationRecord *> reservations;
    reservations.reserve(reservations_.size());
    for (const auto &entry : reservations_) {
        const ReservationRecord &record = entry.second;
        if (record.view.state == ReservationState::Granted ||
            record.view.state == ReservationState::Committed) {
            if (!fastfs_build_key_is_valid(&record.view.build_key) ||
                record.view.lease_deadline_unix_ms == 0) {
                set_error(error, "active reservation has no valid build key");
                return false;
            }
            reservations.push_back(&record);
        }
    }
    if (reservations.size() > kBudgetMaxLedgerEntries ||
        participants_.size() > kBudgetMaxLedgerEntries) {
        set_error(error, "resource ledger entry count exceeds bound");
        return false;
    }
    std::vector<uint8_t> bytes;
    bytes.reserve(16 + reservations.size() * kLedgerReservationBytes +
                  participants_.size() * kLedgerParticipantBytes +
                  kSha256Bytes);
    append_u32(&bytes, kBudgetLedgerMagic);
    append_u32(&bytes, kBudgetFileSchema);
    append_u32(&bytes, static_cast<uint32_t>(reservations.size()));
    append_u32(&bytes, static_cast<uint32_t>(participants_.size()));
    for (const ReservationRecord *record : reservations) {
        append_bytes(&bytes,
                     record->view.reservation_id.data(),
                     record->view.reservation_id.size());
        append_bytes(&bytes,
                     record->view.participant_id.data(),
                     record->view.participant_id.size());
        append_bytes(&bytes,
                     record->view.request_key.client_id.data(),
                     record->view.request_key.client_id.size());
        append_bytes(&bytes,
                     record->view.request_key.request_id.data(),
                     record->view.request_key.request_id.size());
        append_bytes(&bytes, &record->view.build_key,
                     sizeof(record->view.build_key));
        append_u32(&bytes, static_cast<uint32_t>(record->view.category));
        append_u32(&bytes, static_cast<uint32_t>(record->view.state));
        append_u32(&bytes, record->recovery_pending ? 1u : 0u);
        append_u32(&bytes, 0);
        append_u64(&bytes, record->view.requested_bytes);
        append_u64(&bytes, record->view.granted_bytes);
        append_u64(&bytes, record->view.committed_bytes);
        append_u64(&bytes, record->view.lease_deadline_unix_ms);
    }
    for (const auto &entry : participants_) {
        append_bytes(&bytes, entry.first.data(), entry.first.size());
        append_u32(&bytes, FASTFS_BUDGET_CATEGORY_OBJECT);
        append_u32(&bytes, 0);
        append_u64(&bytes, entry.second.usage.reserved_bytes);
        append_u64(&bytes, entry.second.usage.committed_bytes);
        append_u64(&bytes, entry.second.usage.pinned_bytes);
    }
    std::array<uint8_t, kSha256Bytes> digest{};
    if (!sha256_bytes(bytes.data(), bytes.size(), &digest)) {
        set_error(error, "resource ledger digest failed");
        return false;
    }
    append_bytes(&bytes, digest.data(), digest.size());
    if (persist_fault_injector_ != nullptr &&
        persist_fault_injector_(persist_fault_context_)) {
        set_error(error, "injected resource ledger persistence failure");
        return false;
    }
    return write_atomic_file(ledger_path_, bytes, error);
}

bool ResourceCoordinator::register_participant(
    const RegistrationLease &registration,
    ParticipantLease *out)
{
    if (out == nullptr || !registration.is_valid() ||
        !valid_role_for_participant(registration.role)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (service_epoch_ != 0 && registration.service_epoch != service_epoch_) {
        return false;
    }
    auto iterator = participants_.find(registration.stable_id);
    if (iterator != participants_.end() &&
        iterator->second.lease.peer.is_valid() &&
        !identity_matches_exact_peer(iterator->second.lease.peer,
                                     registration.peer)) {
        return false;
    }
    if (iterator != participants_.end() && iterator->second.active &&
        !security_id_equal(iterator->second.lease.registration_token,
                           registration.registration_token)) {
        return false;
    }

    ParticipantRecord &record = iterator == participants_.end()
        ? participants_.emplace(registration.stable_id,
                                ParticipantRecord{}).first->second
        : iterator->second;
    record.lease = ParticipantLease{};
    record.lease.participant_id = registration.stable_id;
    record.lease.registration_token = registration.registration_token;
    record.lease.role = registration.role;
    record.lease.service_epoch = registration.service_epoch;
    record.lease.peer = registration.peer;
    record.active = true;
    record.data_plane_ready = true;
    *out = record.lease;
    if (service_epoch_ == 0) service_epoch_ = registration.service_epoch;
    return true;
}

bool ResourceCoordinator::reconnect_participant(
    const RegistrationLease &old_registration,
    const RegistrationLease &new_registration,
    ParticipantLease *out)
{
    if (out == nullptr || !old_registration.is_valid() ||
        !new_registration.is_valid() ||
        old_registration.role != RegistrationRole::Worker ||
        new_registration.role != RegistrationRole::Worker ||
        old_registration.stable_id != new_registration.stable_id ||
        old_registration.service_epoch != new_registration.service_epoch ||
        !identity_matches_exact_peer(old_registration.peer,
                                     new_registration.peer)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (service_epoch_ != 0 && new_registration.service_epoch != service_epoch_) {
        return false;
    }
    auto iterator = participants_.find(old_registration.stable_id);
    if (iterator == participants_.end() || !iterator->second.active ||
        !identity_matches_exact_peer(iterator->second.lease.peer,
                                     old_registration.peer) ||
        !security_id_equal(iterator->second.lease.registration_token,
                           old_registration.registration_token)) return false;
    ParticipantRecord &record = iterator->second;
    record.lease = ParticipantLease{};
    record.lease.participant_id = new_registration.stable_id;
    record.lease.registration_token = new_registration.registration_token;
    record.lease.role = new_registration.role;
    record.lease.service_epoch = new_registration.service_epoch;
    record.lease.peer = new_registration.peer;
    record.active = true;
    record.data_plane_ready = true;
    *out = record.lease;
    return out->is_valid();
}

bool ResourceCoordinator::participant_is_active(
    const ParticipantLease &participant) const
{
    if (!participant.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const ParticipantRecord *record = find_participant_locked(participant);
    return record != nullptr && record->active &&
           record->lease.service_epoch == participant.service_epoch &&
           security_id_equal(record->lease.registration_token,
                             participant.registration_token);
}

bool ResourceCoordinator::deactivate_participant(
    const ParticipantLease &participant)
{
    if (!participant.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto iterator = participants_.find(participant.participant_id);
    if (iterator == participants_.end()) return false;
    ParticipantRecord &record = iterator->second;
    if (record.lease.service_epoch != participant.service_epoch ||
        record.lease.role != participant.role ||
        !security_id_equal(record.lease.registration_token,
                           participant.registration_token) ||
        !identity_matches_exact_peer(record.lease.peer, participant.peer)) {
        return false;
    }
    if (!record.active) return !record.data_plane_ready;
    record.active = false;
    record.data_plane_ready = false;
    return true;
}

bool ResourceCoordinator::deactivate_participant(
    const RegistrationLease &registration)
{
    if (!registration.is_valid() ||
        registration.role != RegistrationRole::Worker) return false;
    ParticipantLease participant;
    participant.participant_id = registration.stable_id;
    participant.registration_token = registration.registration_token;
    participant.role = registration.role;
    participant.service_epoch = registration.service_epoch;
    participant.peer = registration.peer;
    return deactivate_participant(participant);
}

void ResourceCoordinator::set_control_available(bool available)
{
    std::lock_guard<std::mutex> lock(mutex_);
    control_available_ = available;
}

bool ResourceCoordinator::control_available() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return control_available_;
}

bool ResourceCoordinator::data_plane_may_continue(
    const ParticipantLease &participant) const
{
    if (!participant.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto iterator = participants_.find(participant.participant_id);
    if (iterator == participants_.end()) return false;
    const ParticipantRecord &record = iterator->second;
    return record.data_plane_ready &&
           identity_matches_exact_peer(record.lease.peer, participant.peer);
}

bool ResourceCoordinator::find_active_participant_locked(
    const ParticipantLease &participant,
    ParticipantRecord **out)
{
    if (out != nullptr) *out = nullptr;
    if (!participant.is_valid()) return false;
    auto iterator = participants_.find(participant.participant_id);
    if (iterator == participants_.end()) return false;
    ParticipantRecord &record = iterator->second;
    if (!record.active ||
        record.lease.service_epoch != participant.service_epoch ||
        !security_id_equal(record.lease.registration_token,
                           participant.registration_token) ||
        !identity_matches_exact_peer(record.lease.peer, participant.peer)) {
        return false;
    }
    if (out != nullptr) *out = &record;
    return true;
}

const ResourceCoordinator::ParticipantRecord *
ResourceCoordinator::find_participant_locked(
    const ParticipantLease &participant) const
{
    auto iterator = participants_.find(participant.participant_id);
    if (iterator == participants_.end()) return nullptr;
    if (!identity_matches_exact_peer(iterator->second.lease.peer,
                                     participant.peer)) return nullptr;
    return &iterator->second;
}

ResourceCoordinator::CategoryTotals &
ResourceCoordinator::category_locked(ResourceCategory category)
{
    return categories_[category];
}

const ResourceCoordinator::CategoryTotals *
ResourceCoordinator::category_locked(ResourceCategory category) const
{
    auto iterator = categories_.find(category);
    return iterator == categories_.end() ? nullptr : &iterator->second;
}

bool ResourceCoordinator::reservation_owned_by_locked(
    const ParticipantLease &participant,
    ReservationRecord *reservation)
{
    ParticipantRecord *ignored = nullptr;
    return reservation != nullptr &&
           !reservation->recovery_pending &&
           find_active_participant_locked(participant, &ignored) &&
           reservation->view.participant_id == participant.participant_id;
}

ReservationView ResourceCoordinator::copy_view(
    const ReservationRecord &record)
{
    ReservationView result = record.view;
    result.recovery_pending = record.recovery_pending;
    return result;
}

ReservationResult ResourceCoordinator::reserve(
    const ParticipantLease &participant,
    const ResourceRequestKey &request_key,
    ResourceCategory category,
    uint64_t requested_bytes,
    uint64_t now_unix_ms,
    const fastfs_build_key *build_key,
    uint64_t lease_deadline_unix_ms)
{
    ReservationResult result;
    if (!request_key.is_valid() || !valid_category(category) ||
        requested_bytes == 0) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    if (build_key != nullptr && !fastfs_build_key_is_valid(build_key)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    if (build_key != nullptr &&
        (lease_deadline_unix_ms == 0 || lease_deadline_unix_ms <= now_unix_ms)) {
        result.status = FASTFS_STATUS_INVALID_ARGUMENT;
        return result;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    ParticipantRecord *participant_record = nullptr;
    if (!control_available_ ||
        !find_active_participant_locked(participant, &participant_record)) {
        result.status = FASTFS_STATUS_BUSY;
        return result;
    }

    auto previous = request_results_.find(request_key);
    if (previous != request_results_.end()) {
        auto reservation = reservations_.find(previous->second);
        if (reservation != reservations_.end() &&
            reservation->second.recovery_pending) {
            result.status = FASTFS_STATUS_BUSY;
            return result;
        }
        if (reservation == reservations_.end() ||
            reservation->second.view.participant_id != participant.participant_id ||
            reservation->second.view.category != category ||
            reservation->second.view.requested_bytes != requested_bytes ||
            (build_key != nullptr &&
             (!build_key_equal(reservation->second.view.build_key, *build_key) ||
              reservation->second.view.lease_deadline_unix_ms !=
                  lease_deadline_unix_ms))) {
            result.status = FASTFS_STATUS_PROTOCOL;
            return result;
        }
        result.accepted = true;
        result.status = FASTFS_STATUS_OK;
        result.reservation = copy_view(reservation->second);
        return result;
    }

    CategoryTotals &totals = category_locked(category);
    const uint64_t already_used =
        totals.reserved_bytes > std::numeric_limits<uint64_t>::max() -
                totals.committed_bytes
            ? std::numeric_limits<uint64_t>::max()
            : totals.reserved_bytes + totals.committed_bytes;
    if (already_used > totals.limit.hard_bytes ||
        requested_bytes > totals.limit.hard_bytes - already_used) {
        result.status = FASTFS_STATUS_BUSY;
        return result;
    }

    SecurityId reservation_id{};
    do {
        if (!random_id(&reservation_id)) {
            result.status = FASTFS_STATUS_INTERNAL;
            return result;
        }
    } while (reservations_.find(reservation_id) != reservations_.end());

    ReservationRecord record;
    record.view.reservation_id = reservation_id;
    record.view.participant_id = participant.participant_id;
    record.view.request_key = request_key;
    record.view.category = category;
    record.view.state = ReservationState::Granted;
    record.view.requested_bytes = requested_bytes;
    record.view.granted_bytes = requested_bytes;
    record.view.committed_bytes = 0;
    if (build_key != nullptr) record.view.build_key = *build_key;
    record.view.lease_deadline_unix_ms = lease_deadline_unix_ms;
    record.view.service_epoch = participant.service_epoch;
    record.view.recovery_pending = false;
    record.recovery_pending = false;
    /* FA03B skeleton 暂不向 wire 暴露 deadline；仍固定使用有界 lease policy。 */
    if (!add_without_overflow(totals.reserved_bytes,
                              requested_bytes,
                              &totals.reserved_bytes)) {
        result.status = FASTFS_STATUS_INTERNAL;
        return result;
    }
    reservations_.emplace(reservation_id, record);
    request_results_.emplace(request_key, reservation_id);
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        reservations_.erase(reservation_id);
        request_results_.erase(request_key);
        totals.reserved_bytes -= requested_bytes;
        result.status = FASTFS_STATUS_IO;
        return result;
    }
    result.accepted = true;
    result.status = FASTFS_STATUS_OK;
    result.reservation = copy_view(record);
    return result;
}

bool ResourceCoordinator::commit(const ParticipantLease &participant,
                                 const SecurityId &reservation_id,
                                 uint64_t committed_bytes)
{
    std::lock_guard<std::mutex> lock(mutex_);
    ParticipantRecord *ignored = nullptr;
    if (!control_available_ ||
        !find_active_participant_locked(participant, &ignored)) return false;
    auto iterator = reservations_.find(reservation_id);
    if (iterator == reservations_.end() ||
        !reservation_owned_by_locked(participant, &iterator->second)) return false;
    ReservationRecord &record = iterator->second;
    if (record.view.state == ReservationState::Committed) {
        return record.view.committed_bytes == committed_bytes;
    }
    if (record.view.state != ReservationState::Granted ||
        committed_bytes > record.view.granted_bytes) return false;
    CategoryTotals &totals = category_locked(record.view.category);
    if (record.view.granted_bytes > totals.reserved_bytes ||
        committed_bytes > std::numeric_limits<uint64_t>::max() -
                               totals.committed_bytes) {
        return false;
    }
    totals.reserved_bytes -= record.view.granted_bytes;
    totals.committed_bytes += committed_bytes;
    record.view.state = ReservationState::Committed;
    record.view.committed_bytes = committed_bytes;
    record.recovery_pending = false;
    record.view.recovery_pending = false;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        totals.committed_bytes -= committed_bytes;
        totals.reserved_bytes += record.view.granted_bytes;
        record.view.state = ReservationState::Granted;
        record.view.committed_bytes = 0;
        return false;
    }
    return true;
}

bool ResourceCoordinator::abort(const ParticipantLease &participant,
                                const SecurityId &reservation_id)
{
    std::lock_guard<std::mutex> lock(mutex_);
    ParticipantRecord *ignored = nullptr;
    if (!control_available_ ||
        !find_active_participant_locked(participant, &ignored)) return false;
    auto iterator = reservations_.find(reservation_id);
    if (iterator == reservations_.end() ||
        !reservation_owned_by_locked(participant, &iterator->second)) return false;
    ReservationRecord &record = iterator->second;
    if (record.view.state == ReservationState::Aborted ||
        record.view.state == ReservationState::Released) return true;
    if (record.view.state != ReservationState::Granted) return false;
    CategoryTotals &totals = category_locked(record.view.category);
    const ReservationView original_view = record.view;
    const bool original_recovery_pending = record.recovery_pending;
    const uint64_t original_reserved_bytes = totals.reserved_bytes;
    const uint64_t original_committed_bytes = totals.committed_bytes;
    if (!subtract_without_underflow(&totals.reserved_bytes,
                                    record.view.granted_bytes)) return false;
    record.view.state = ReservationState::Aborted;
    record.recovery_pending = false;
    record.view.recovery_pending = false;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        totals.reserved_bytes = original_reserved_bytes;
        totals.committed_bytes = original_committed_bytes;
        record.view = original_view;
        record.recovery_pending = original_recovery_pending;
        return false;
    }
    return true;
}

bool ResourceCoordinator::release(const ParticipantLease &participant,
                                  const SecurityId &reservation_id)
{
    std::lock_guard<std::mutex> lock(mutex_);
    ParticipantRecord *ignored = nullptr;
    if (!control_available_ ||
        !find_active_participant_locked(participant, &ignored)) return false;
    auto iterator = reservations_.find(reservation_id);
    if (iterator == reservations_.end() ||
        !reservation_owned_by_locked(participant, &iterator->second)) return false;
    ReservationRecord &record = iterator->second;
    if (record.view.state == ReservationState::Released ||
        record.view.state == ReservationState::Aborted) return true;
    CategoryTotals &totals = category_locked(record.view.category);
    const ReservationView original_view = record.view;
    const bool original_recovery_pending = record.recovery_pending;
    const uint64_t original_reserved_bytes = totals.reserved_bytes;
    const uint64_t original_committed_bytes = totals.committed_bytes;
    if (record.view.state == ReservationState::Granted) {
        if (!subtract_without_underflow(&totals.reserved_bytes,
                                        record.view.granted_bytes)) return false;
    } else if (record.view.state == ReservationState::Committed) {
        if (!subtract_without_underflow(&totals.committed_bytes,
                                        record.view.committed_bytes)) return false;
    } else {
        return false;
    }
    record.view.state = ReservationState::Released;
    record.recovery_pending = false;
    record.view.recovery_pending = false;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        totals.reserved_bytes = original_reserved_bytes;
        totals.committed_bytes = original_committed_bytes;
        record.view = original_view;
        record.recovery_pending = original_recovery_pending;
        return false;
    }
    return true;
}

bool ResourceCoordinator::reconcile(
    const ParticipantLease &participant,
    const SecurityId &reservation_id,
    const ResourceRequestKey &request_key,
    ResourceCategory category,
    const fastfs_build_key &build_key,
    uint64_t requested_bytes,
    uint64_t granted_bytes,
    uint64_t committed_bytes,
    uint64_t lease_deadline_unix_ms,
    ReservationView *out)
{
    if (!participant.is_valid() || security_id_is_zero(reservation_id) ||
        !request_key.is_valid() || !valid_category(category) ||
        !fastfs_build_key_is_valid(&build_key) || requested_bytes == 0 ||
        granted_bytes == 0 || granted_bytes > requested_bytes ||
        committed_bytes > granted_bytes || lease_deadline_unix_ms == 0) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    ParticipantRecord *ignored = nullptr;
    if (!control_available_ ||
        !find_active_participant_locked(participant, &ignored)) return false;
    auto iterator = reservations_.find(reservation_id);
    if (iterator == reservations_.end()) return false;
    ReservationRecord &record = iterator->second;
    if (record.view.participant_id != participant.participant_id ||
        record.view.request_key.client_id != request_key.client_id ||
        record.view.request_key.request_id != request_key.request_id ||
        record.view.category != category ||
        record.view.requested_bytes != requested_bytes ||
        record.view.granted_bytes != granted_bytes ||
        record.view.committed_bytes != committed_bytes ||
        record.view.lease_deadline_unix_ms != lease_deadline_unix_ms ||
        !build_key_equal(record.view.build_key, build_key) ||
        (record.view.state != ReservationState::Granted &&
         record.view.state != ReservationState::Committed)) return false;
    const bool was_pending = record.recovery_pending;
    const uint64_t previous_epoch = record.view.service_epoch;
    record.recovery_pending = false;
    record.view.recovery_pending = false;
    record.view.service_epoch = participant.service_epoch;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        record.recovery_pending = was_pending;
        record.view.recovery_pending = was_pending;
        record.view.service_epoch = previous_epoch;
        return false;
    }
    if (out != nullptr) *out = copy_view(record);
    return true;
}

bool ResourceCoordinator::report_usage(const ParticipantLease &participant,
                                       const UsageReport &usage)
{
    if (usage.committed_bytes > usage.reserved_bytes ||
        usage.pinned_bytes > usage.committed_bytes) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    ParticipantRecord *record = nullptr;
    if (!control_available_ ||
        !find_active_participant_locked(participant, &record)) return false;
    for (const auto &entry : reservations_) {
        if (entry.second.view.participant_id == participant.participant_id &&
            entry.second.recovery_pending) return false;
    }
    const UsageReport previous = record->usage;
    record->usage = usage;
    std::string persistence_error;
    if (!persist_locked(&persistence_error)) {
        record->usage = previous;
        return false;
    }
    return true;
}

PressureView ResourceCoordinator::pressure(uint64_t) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    PressureView result;
    result.total_reserved_bytes = total_of(categories_, false);
    result.total_committed_bytes = total_of(categories_, true);
    for (const auto &entry : categories_) {
        if (entry.second.limit.soft_bytes >
            std::numeric_limits<uint64_t>::max() - result.total_soft_bytes) {
            result.total_soft_bytes = std::numeric_limits<uint64_t>::max();
        } else {
            result.total_soft_bytes += entry.second.limit.soft_bytes;
        }
        if (entry.second.limit.hard_bytes >
            std::numeric_limits<uint64_t>::max() - result.total_hard_bytes) {
            result.total_hard_bytes = std::numeric_limits<uint64_t>::max();
        } else {
            result.total_hard_bytes += entry.second.limit.hard_bytes;
        }
    }
    const uint64_t total = result.total_reserved_bytes >
            std::numeric_limits<uint64_t>::max() - result.total_committed_bytes
        ? std::numeric_limits<uint64_t>::max()
        : result.total_reserved_bytes + result.total_committed_bytes;
    if (result.total_hard_bytes != 0 && total >= result.total_hard_bytes) {
        result.level = PressureLevel::Critical;
    } else if (result.total_soft_bytes != 0 && total >= result.total_soft_bytes) {
        result.level = PressureLevel::Elevated;
    } else {
        result.level = PressureLevel::Normal;
    }
    result.target_free_bytes = total > result.total_soft_bytes
        ? total - result.total_soft_bytes
        : 0;
    return result;
}

bool ResourceCoordinator::restart(uint64_t new_service_epoch)
{
    if (new_service_epoch == 0) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    service_epoch_ = new_service_epoch;
    control_available_ = true;
    for (auto &entry : participants_) {
        entry.second.active = false;
        /* data_plane_ready 故意保留；Service 控制面中断不等于逐 read 失败。 */
    }
    for (auto &entry : reservations_) {
        if (entry.second.view.state == ReservationState::Granted ||
            entry.second.view.state == ReservationState::Committed) {
            entry.second.recovery_pending = true;
            entry.second.view.recovery_pending = true;
        }
    }
    std::string persistence_error;
    return persist_locked(&persistence_error);
}

uint64_t ResourceCoordinator::reserved_bytes(ResourceCategory category) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    const CategoryTotals *totals = category_locked(category);
    return totals == nullptr ? 0 : totals->reserved_bytes;
}

uint64_t ResourceCoordinator::committed_bytes(ResourceCategory category) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    const CategoryTotals *totals = category_locked(category);
    return totals == nullptr ? 0 : totals->committed_bytes;
}

bool ResourceCoordinator::get_reservation(const SecurityId &reservation_id,
                                          ReservationView *out) const
{
    if (out == nullptr || security_id_is_zero(reservation_id)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    auto iterator = reservations_.find(reservation_id);
    if (iterator == reservations_.end()) return false;
    *out = copy_view(iterator->second);
    return true;
}

} // namespace fastfs::service
