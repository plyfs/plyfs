#include "service_security.h"

#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cwchar>
#include <cstring>
#include <exception>
#include <limits>
#include <map>
#include <utility>

namespace fastfs::service {
namespace {

bool query_token_information(HANDLE token,
                             TOKEN_INFORMATION_CLASS information_class,
                             std::vector<uint8_t> *out)
{
    if (token == nullptr || token == INVALID_HANDLE_VALUE || out == nullptr) {
        return false;
    }
    DWORD required = 0;
    GetTokenInformation(token, information_class, nullptr, 0, &required);
    if (required == 0) return false;
    try {
        out->assign(required, 0);
    } catch (...) {
        return false;
    }
    return GetTokenInformation(token,
                               information_class,
                               out->data(),
                               required,
                               &required) != FALSE;
}

bool extract_logon_sid(HANDLE token, std::vector<uint8_t> *out)
{
    if (token == nullptr || token == INVALID_HANDLE_VALUE || out == nullptr)
        return false;
    out->clear();
    std::vector<uint8_t> groups_buffer;
    if (!query_token_information(token, TokenGroups, &groups_buffer))
        return false;
    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(
        groups_buffer.data());
    bool found = false;
    for (DWORD index = 0; index < groups->GroupCount; ++index) {
        const SID_AND_ATTRIBUTES &group = groups->Groups[index];
        if ((group.Attributes & SE_GROUP_LOGON_ID) != SE_GROUP_LOGON_ID)
            continue;
        if (found || group.Sid == nullptr || !IsValidSid(group.Sid))
            return false;
        const DWORD length = GetLengthSid(group.Sid);
        if (length == 0 || length > SECURITY_MAX_SID_SIZE) return false;
        try {
            std::vector<uint8_t> candidate(
                reinterpret_cast<const uint8_t *>(group.Sid),
                reinterpret_cast<const uint8_t *>(group.Sid) + length);
            if (!is_valid_logon_sid(candidate)) return false;
            *out = std::move(candidate);
        } catch (...) {
            out->clear();
            return false;
        }
        found = true;
    }
    return found;
}

bool fill_token_identity(HANDLE token, PeerIdentity *out)
{
    if (token == nullptr || token == INVALID_HANDLE_VALUE || out == nullptr) {
        return false;
    }

    std::vector<uint8_t> user_buffer;
    if (!query_token_information(token, TokenUser, &user_buffer)) return false;
    const auto *user = reinterpret_cast<const TOKEN_USER *>(user_buffer.data());
    if (!IsValidSid(user->User.Sid)) return false;
    const DWORD sid_length = GetLengthSid(user->User.Sid);
    if (sid_length == 0) return false;
    try {
        out->user_sid.assign(
            reinterpret_cast<const uint8_t *>(user->User.Sid),
            reinterpret_cast<const uint8_t *>(user->User.Sid) + sid_length);
    } catch (...) {
        return false;
    }

    if (!extract_logon_sid(token, &out->logon_sid)) return false;

    DWORD session_id = 0;
    DWORD returned = 0;
    if (GetTokenInformation(token,
                            TokenSessionId,
                            &session_id,
                            sizeof(session_id),
                            &returned) == FALSE ||
        returned != sizeof(session_id)) {
        return false;
    }
    out->session_id = session_id;

    std::vector<uint8_t> integrity_buffer;
    if (!query_token_information(token,
                                 TokenIntegrityLevel,
                                 &integrity_buffer)) {
        return false;
    }
    const auto *label = reinterpret_cast<const TOKEN_MANDATORY_LABEL *>(
        integrity_buffer.data());
    if (!IsValidSid(label->Label.Sid)) return false;
    const UCHAR subauthority_count = *GetSidSubAuthorityCount(label->Label.Sid);
    if (subauthority_count == 0) return false;
    out->integrity_rid = *GetSidSubAuthority(
        label->Label.Sid, subauthority_count - 1);

    std::vector<uint8_t> statistics_buffer;
    if (!query_token_information(token,
                                 TokenStatistics,
                                 &statistics_buffer)) {
        return false;
    }
    const auto *statistics = reinterpret_cast<const TOKEN_STATISTICS *>(
        statistics_buffer.data());
    out->logon_session = statistics->AuthenticationId;
    return true;
}

bool fill_process_identity(DWORD process_id,
                           PeerIdentity *out,
                           HANDLE *process_out = nullptr)
{
    if (process_out != nullptr) *process_out = nullptr;
    if (process_id == 0 || out == nullptr) return false;
    const DWORD access = PROCESS_QUERY_LIMITED_INFORMATION |
        (process_out != nullptr ? SYNCHRONIZE : 0);
    HANDLE process = OpenProcess(access, FALSE, process_id);
    if (process == nullptr) return false;

    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    bool result = GetProcessTimes(process,
                                  &creation,
                                  &exit_time,
                                  &kernel_time,
                                  &user_time) != FALSE;
    if (result) {
        ULARGE_INTEGER value{};
        value.LowPart = creation.dwLowDateTime;
        value.HighPart = creation.dwHighDateTime;
        result = value.QuadPart != 0;
        if (result) out->process_creation_time = value.QuadPart;
    }

    if (result) {
        std::vector<wchar_t> path_buffer;
        try {
            path_buffer.assign(32768, L'\0');
        } catch (...) {
            result = false;
        }
        if (result) {
            DWORD path_length = static_cast<DWORD>(path_buffer.size());
            result = QueryFullProcessImageNameW(process,
                                                0,
                                                path_buffer.data(),
                                                &path_length) != FALSE;
            if (result && path_length != 0) {
                out->image_path.assign(path_buffer.data(), path_length);
            } else {
                result = false;
            }
        }
    }
    if (result) out->process_id = process_id;
    const DWORD failure = result ? ERROR_SUCCESS : GetLastError();
    if (result && process_out != nullptr) {
        *process_out = process;
        process = nullptr;
    }
    if (process != nullptr) CloseHandle(process);
    if (!result) SetLastError(failure);
    return result;
}

bool random_bytes(void *buffer, ULONG size) noexcept
{
    return buffer != nullptr && size != 0 &&
           BCryptGenRandom(nullptr,
                           static_cast<PUCHAR>(buffer),
                           size,
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

bool valid_role(RegistrationRole role) noexcept
{
    return role == RegistrationRole::Manager || role == RegistrationRole::Worker;
}

constexpr uint32_t kStoreDomainLedgerMagic = UINT32_C(0x31444C46); // FLD1
constexpr uint32_t kStoreDomainLedgerSchema = UINT32_C(1);
constexpr uint32_t kStoreDomainMaxBindings = UINT32_C(2048);
constexpr size_t kStoreDomainMaxLedgerBytes = size_t(1u) << 20;
constexpr size_t kStoreDomainMaxRecordBytes =
    16 + sizeof(uint32_t) + SECURITY_MAX_SID_SIZE +
    sizeof(uint32_t) * 4;
constexpr size_t kSha256Bytes = 32;

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "unknown" : message;
}

void append_u32(std::vector<uint8_t> *output, uint32_t value)
{
    for (size_t index = 0; index != sizeof(value); ++index)
        output->push_back(static_cast<uint8_t>(value >> (index * 8)));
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
    if (offset == nullptr || output == nullptr || *offset > input.size() ||
        input.size() - *offset < sizeof(uint32_t)) return false;
    uint32_t value = 0;
    for (size_t index = 0; index != sizeof(value); ++index)
        value |= static_cast<uint32_t>(input[*offset + index]) << (index * 8);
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
    if (success) {
        try {
            object.resize(object_size);
        } catch (...) {
            success = false;
        }
    }
    if (success) success = BCryptCreateHash(
        algorithm, &hash, object.empty() ? nullptr : object.data(), object_size,
        nullptr, 0, 0) == 0;
    if (success && size != 0) success = BCryptHashData(
        hash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) == 0;
    if (success) success = BCryptFinishHash(
        hash, output->data(), static_cast<ULONG>(output->size()), 0) == 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    return success;
}

bool regular_file(const std::wstring &path, bool *present, std::string *error)
{
    if (present != nullptr) *present = false;
    if (path.empty()) {
        set_error(error, "Store domain ledger path is empty");
        return false;
    }
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND)
            return true;
        set_error(error, "cannot stat Store domain ledger");
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_error(error, "Store domain ledger is not a regular file");
        return false;
    }
    if (present != nullptr) *present = true;
    return true;
}

bool read_bounded_file(const std::wstring &path,
                       std::vector<uint8_t> *output,
                       bool *present,
                       std::string *error)
{
    bool local_present = false;
    bool *present_value = present == nullptr ? &local_present : present;
    if (output == nullptr || !regular_file(path, present_value, error))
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
        set_error(error, "cannot open Store domain ledger");
        return false;
    }
    LARGE_INTEGER size{};
    const bool size_ok = GetFileSizeEx(file, &size) != FALSE &&
                         size.QuadPart >= 0 &&
                         static_cast<ULONGLONG>(size.QuadPart) <=
                             kStoreDomainMaxLedgerBytes;
    if (!size_ok) {
        CloseHandle(file);
        set_error(error, "Store domain ledger exceeds bounded size");
        return false;
    }
    try {
        output->resize(static_cast<size_t>(size.QuadPart));
    } catch (...) {
        CloseHandle(file);
        set_error(error, "cannot allocate Store domain ledger");
        return false;
    }
    size_t offset = 0;
    while (offset < output->size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(
            output->size() - offset, size_t(1u) << 20));
        DWORD received = 0;
        if (ReadFile(file, output->data() + offset, chunk, &received, nullptr) ==
                FALSE || received == 0) {
            CloseHandle(file);
            set_error(error, "cannot read Store domain ledger");
            return false;
        }
        offset += received;
    }
    CloseHandle(file);
    return true;
}

bool write_atomic_file(const std::wstring &path,
                       const std::vector<uint8_t> &data,
                       std::string *error)
{
    if (path.empty() || data.size() > kStoreDomainMaxLedgerBytes) {
        set_error(error, "Store domain ledger output is invalid or too large");
        return false;
    }
    if (!regular_file(path, nullptr, error)) return false;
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
        set_error(error, "cannot create Store domain ledger temporary file");
        return false;
    }
    size_t offset = 0;
    bool success = true;
    while (offset < data.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(
            data.size() - offset, size_t(1u) << 20));
        DWORD written = 0;
        if (WriteFile(file, data.data() + offset, chunk, &written, nullptr) ==
                FALSE || written == 0) {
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
            *error = "cannot atomically publish Store domain ledger (win32=" +
                std::to_string(move_error) + ")";
        }
        return false;
    }
    return true;
}

bool domain_ledger_to_bytes(
    const std::map<SecurityId, StoreDomainBinding> &bindings,
    std::vector<uint8_t> *output,
    std::string *error)
{
    if (output == nullptr || bindings.size() > kStoreDomainMaxBindings) {
        set_error(error, "Store domain binding count is out of bounds");
        return false;
    }
    output->clear();
    try {
        append_u32(output, kStoreDomainLedgerMagic);
        append_u32(output, kStoreDomainLedgerSchema);
        append_u32(output, static_cast<uint32_t>(bindings.size()));
        append_u32(output, 0);
        for (const auto &entry : bindings) {
            const StoreDomainBinding &binding = entry.second;
            if (!binding.is_valid() || entry.first != binding.cache_domain_id ||
                binding.user_sid.size() > SECURITY_MAX_SID_SIZE ||
                binding.user_sid.size() > std::numeric_limits<uint32_t>::max()) {
                set_error(error, "Store domain binding is invalid");
                return false;
            }
            std::vector<uint8_t> record;
            append_bytes(&record,
                         binding.cache_domain_id.data(),
                         binding.cache_domain_id.size());
            append_u32(&record, static_cast<uint32_t>(binding.user_sid.size()));
            append_bytes(&record, binding.user_sid.data(), binding.user_sid.size());
            append_u32(&record, static_cast<uint32_t>(binding.logon_session.HighPart));
            append_u32(&record, binding.logon_session.LowPart);
            append_u32(&record, binding.session_id);
            append_u32(&record, binding.integrity_rid);
            if (record.empty() || record.size() > kStoreDomainMaxRecordBytes ||
                record.size() > std::numeric_limits<uint32_t>::max()) {
                set_error(error, "Store domain binding record is too large");
                return false;
            }
            append_u32(output, static_cast<uint32_t>(record.size()));
            append_bytes(output, record.data(), record.size());
        }
    } catch (...) {
        set_error(error, "cannot allocate Store domain ledger");
        return false;
    }
    std::array<uint8_t, kSha256Bytes> digest{};
    if (!sha256_bytes(output->data(), output->size(), &digest)) {
        set_error(error, "Store domain ledger digest failed");
        return false;
    }
    try {
        append_bytes(output, digest.data(), digest.size());
    } catch (...) {
        set_error(error, "cannot finalize Store domain ledger");
        return false;
    }
    return output->size() <= kStoreDomainMaxLedgerBytes;
}

bool bytes_to_domain_ledger(
    const std::vector<uint8_t> &input,
    std::map<SecurityId, StoreDomainBinding> *output,
    std::string *error)
{
    if (output == nullptr || input.size() < sizeof(uint32_t) * 4 + kSha256Bytes) {
        set_error(error, "Store domain ledger size is invalid");
        return false;
    }
    std::array<uint8_t, kSha256Bytes> expected{};
    if (!sha256_bytes(input.data(), input.size() - expected.size(), &expected) ||
        std::memcmp(expected.data(),
                    input.data() + input.size() - expected.size(),
                    expected.size()) != 0) {
        set_error(error, "Store domain ledger digest mismatches");
        return false;
    }
    const size_t body_size = input.size() - expected.size();
    size_t offset = 0;
    uint32_t magic = 0;
    uint32_t schema = 0;
    uint32_t count = 0;
    uint32_t reserved = 0;
    if (!take_u32(input, &offset, &magic) ||
        !take_u32(input, &offset, &schema) ||
        !take_u32(input, &offset, &count) ||
        !take_u32(input, &offset, &reserved) ||
        magic != kStoreDomainLedgerMagic ||
        schema != kStoreDomainLedgerSchema || reserved != 0 ||
        count > kStoreDomainMaxBindings) {
        set_error(error, "Store domain ledger header is invalid");
        return false;
    }
    std::map<SecurityId, StoreDomainBinding> loaded;
    for (uint32_t index = 0; index != count; ++index) {
        uint32_t record_size = 0;
        if (!take_u32(input, &offset, &record_size) ||
            record_size == 0 || record_size > kStoreDomainMaxRecordBytes ||
            offset > body_size || record_size > body_size - offset) {
            set_error(error, "Store domain ledger record extent is invalid");
            return false;
        }
        const size_t record_end = offset + record_size;
        StoreDomainBinding binding;
        uint32_t sid_size = 0;
        uint32_t logon_high = 0;
        uint32_t logon_low = 0;
        uint32_t session_id = 0;
        uint32_t integrity_rid = 0;
        const auto take_record_u32 = [&](uint32_t *value) {
            return offset <= record_end &&
                   record_end - offset >= sizeof(uint32_t) &&
                   take_u32(input, &offset, value);
        };
        const auto take_record_bytes = [&](void *value, size_t size) {
            return offset <= record_end && record_end - offset >= size &&
                   take_bytes(input, &offset, value, size);
        };
        if (!take_record_bytes(binding.cache_domain_id.data(),
                               binding.cache_domain_id.size()) ||
            !take_record_u32(&sid_size) ||
            sid_size == 0 || sid_size > SECURITY_MAX_SID_SIZE ||
            sid_size > record_end - offset) {
            set_error(error, "Store domain ledger owner SID is invalid");
            return false;
        }
        try {
            binding.user_sid.resize(sid_size);
        } catch (...) {
            set_error(error, "cannot allocate Store domain owner SID");
            return false;
        }
        if (!take_record_bytes(binding.user_sid.data(), sid_size) ||
            !take_record_u32(&logon_high) ||
            !take_record_u32(&logon_low) ||
            !take_record_u32(&session_id) ||
            !take_record_u32(&integrity_rid) ||
            offset != record_end) {
            set_error(error, "Store domain ledger owner fields are invalid");
            return false;
        }
        binding.logon_session.HighPart = static_cast<LONG>(logon_high);
        binding.logon_session.LowPart = logon_low;
        binding.session_id = static_cast<DWORD>(session_id);
        binding.integrity_rid = static_cast<DWORD>(integrity_rid);
        if (!binding.is_valid() || loaded.find(binding.cache_domain_id) != loaded.end()) {
            set_error(error, "Store domain ledger owner is duplicated or invalid");
            return false;
        }
        loaded.emplace(binding.cache_domain_id, std::move(binding));
    }
    if (offset != body_size) {
        set_error(error, "Store domain ledger has trailing bytes");
        return false;
    }
    *output = std::move(loaded);
    return true;
}

bool peer_uses_local_service_account(const PeerIdentity &peer) noexcept
{
    if (peer.user_sid.empty() ||
        IsValidSid(const_cast<uint8_t *>(peer.user_sid.data())) == FALSE) {
        return false;
    }
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> local_service_sid{};
    DWORD sid_size = static_cast<DWORD>(local_service_sid.size());
    return CreateWellKnownSid(WinLocalServiceSid, nullptr,
                              local_service_sid.data(), &sid_size) != FALSE &&
           EqualSid(const_cast<uint8_t *>(peer.user_sid.data()),
                    local_service_sid.data()) != FALSE;
}

} // namespace

bool security_id_is_zero(const SecurityId &value) noexcept
{
    return std::all_of(value.begin(), value.end(),
                       [](uint8_t byte) { return byte == 0; });
}

bool security_id_equal(const SecurityId &left,
                       const SecurityId &right) noexcept
{
    return left == right;
}

bool security_id_from_runtime_id(const fastfs_runtime_id &value,
                                 SecurityId *out) noexcept
{
    if (out == nullptr ||
        !fastfs_runtime_id_is_valid(&value) ||
        fastfs_runtime_id_is_zero(&value)) {
        return false;
    }
    std::copy(std::begin(value.bytes),
              std::end(value.bytes),
              out->begin());
    return !security_id_is_zero(*out);
}

bool runtime_id_from_security_id(const SecurityId &value,
                                 fastfs_runtime_id *out) noexcept
{
    if (out == nullptr || security_id_is_zero(value)) return false;
    fastfs_runtime_id_init(out);
    std::copy(value.begin(), value.end(), std::begin(out->bytes));
    return true;
}

bool PeerIdentity::is_valid() const noexcept
{
    return !user_sid.empty() &&
           IsValidSid(const_cast<uint8_t *>(user_sid.data())) != FALSE &&
           is_valid_logon_sid(logon_sid) &&
           integrity_rid != 0 &&
           process_id != 0 &&
           process_creation_time != 0 &&
           !image_path.empty();
}

bool is_valid_logon_sid(const std::vector<uint8_t> &sid) noexcept
{
    constexpr size_t logon_sid_size = 8 + 3 * sizeof(DWORD);
    if (sid.size() != logon_sid_size ||
        IsValidSid(const_cast<uint8_t *>(sid.data())) == FALSE ||
        GetLengthSid(const_cast<uint8_t *>(sid.data())) != sid.size()) {
        return false;
    }
    const SID_IDENTIFIER_AUTHORITY *authority =
        GetSidIdentifierAuthority(const_cast<uint8_t *>(sid.data()));
    const UCHAR *count = GetSidSubAuthorityCount(
        const_cast<uint8_t *>(sid.data()));
    const SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    return authority != nullptr && count != nullptr && *count == 3 &&
           std::memcmp(authority, &nt_authority, sizeof(nt_authority)) == 0 &&
           GetSidSubAuthority(const_cast<uint8_t *>(sid.data()), 0) != nullptr &&
           *GetSidSubAuthority(const_cast<uint8_t *>(sid.data()), 0) ==
               SECURITY_LOGON_IDS_RID;
}

bool identity_same_security_domain(const PeerIdentity &left,
                                   const PeerIdentity &right) noexcept
{
    if (left.user_sid.empty() || right.user_sid.empty() ||
        !IsValidSid(const_cast<uint8_t *>(left.user_sid.data())) ||
        !IsValidSid(const_cast<uint8_t *>(right.user_sid.data())) ||
        !is_valid_logon_sid(left.logon_sid) ||
        !is_valid_logon_sid(right.logon_sid)) {
        return false;
    }
    return EqualSid(const_cast<uint8_t *>(left.user_sid.data()),
                    const_cast<uint8_t *>(right.user_sid.data())) != FALSE &&
           EqualSid(const_cast<uint8_t *>(left.logon_sid.data()),
                    const_cast<uint8_t *>(right.logon_sid.data())) != FALSE &&
           left.logon_session.HighPart == right.logon_session.HighPart &&
           left.logon_session.LowPart == right.logon_session.LowPart &&
           left.session_id == right.session_id &&
           left.integrity_rid == right.integrity_rid;
}

bool identity_matches_exact_peer(const PeerIdentity &expected,
                                 const PeerIdentity &actual) noexcept
{
    if (!identity_same_security_domain(expected, actual) ||
        expected.process_id != actual.process_id ||
        expected.process_creation_time != actual.process_creation_time) {
        return false;
    }
    return _wcsicmp(expected.image_path.c_str(), actual.image_path.c_str()) == 0;
}

bool capture_current_process_identity(PeerIdentity *out)
{
    if (out == nullptr) return false;
    *out = PeerIdentity{};
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
        return false;
    }
    bool result = fill_token_identity(token, out);
    CloseHandle(token);
    if (result) result = fill_process_identity(GetCurrentProcessId(), out);
    return result && out->is_valid();
}

bool capture_process_identity_from_handle(HANDLE process, PeerIdentity *out)
{
    if (process == nullptr || process == INVALID_HANDLE_VALUE || out == nullptr)
        return false;
    *out = PeerIdentity{};
    const DWORD process_id = GetProcessId(process);
    if (process_id == 0) return false;

    HANDLE token = nullptr;
    if (OpenProcessToken(process, TOKEN_QUERY, &token) == FALSE) return false;
    bool result = fill_token_identity(token, out);
    CloseHandle(token);

    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (result) {
        result = GetProcessTimes(process, &creation, &exit_time, &kernel_time,
                                 &user_time) != FALSE;
    }
    if (result) {
        ULARGE_INTEGER value{};
        value.LowPart = creation.dwLowDateTime;
        value.HighPart = creation.dwHighDateTime;
        result = value.QuadPart != 0;
        if (result) out->process_creation_time = value.QuadPart;
    }
    if (result) {
        std::vector<wchar_t> path_buffer;
        try {
            path_buffer.assign(32768, L'\0');
        } catch (...) {
            result = false;
        }
        if (result) {
            DWORD path_length = static_cast<DWORD>(path_buffer.size());
            result = QueryFullProcessImageNameW(process, 0,
                                                path_buffer.data(),
                                                &path_length) != FALSE;
            if (result && path_length != 0) {
                out->image_path.assign(path_buffer.data(), path_length);
            } else {
                result = false;
            }
        }
    }
    if (result) out->process_id = process_id;
    return result && out->is_valid();
}

static bool capture_named_pipe_client_identity_impl(HANDLE pipe,
                                                     PeerIdentity *out,
                                                     HANDLE *caller_token,
                                                     HANDLE *client_process,
                                                     DWORD *error,
                                                     const char **failure_stage)
{
    if (error != nullptr) *error = ERROR_SUCCESS;
    if (failure_stage != nullptr) *failure_stage = nullptr;
    if (caller_token != nullptr) *caller_token = nullptr;
    if (client_process != nullptr) *client_process = nullptr;
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE || out == nullptr) {
        if (error != nullptr) *error = ERROR_INVALID_PARAMETER;
        if (failure_stage != nullptr) *failure_stage = "argument";
        return false;
    }
    if (caller_token != nullptr) {
        HANDLE prior = nullptr;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior)) {
            CloseHandle(prior);
            if (error != nullptr) *error = ERROR_ACCESS_DENIED;
            if (failure_stage != nullptr) *failure_stage = "prior_impersonation";
            return false;
        }
        if (GetLastError() != ERROR_NO_TOKEN) {
            if (error != nullptr) *error = ERROR_ACCESS_DENIED;
            if (failure_stage != nullptr) *failure_stage = "prior_token_check";
            return false;
        }
    }
    DWORD process_id = 0;
    if (GetNamedPipeClientProcessId(pipe, &process_id) == FALSE ||
        process_id == 0) {
        if (error != nullptr) {
            *error = GetLastError();
            if (*error == ERROR_SUCCESS) *error = ERROR_INVALID_DATA;
        }
        if (failure_stage != nullptr) *failure_stage = "client_process_id";
        return false;
    }
    if (ImpersonateNamedPipeClient(pipe) == FALSE) {
        if (error != nullptr) *error = GetLastError();
        if (failure_stage != nullptr) *failure_stage = "impersonate";
        return false;
    }

    HANDLE token = nullptr;
    HANDLE captured_token = nullptr;
    DWORD failure = ERROR_SUCCESS;
    const char *failure_name = "open_thread_token";
    bool result = OpenThreadToken(GetCurrentThread(),
                                  TOKEN_QUERY |
                                      (caller_token ? TOKEN_DUPLICATE : 0),
                                  TRUE,
                                  &token) != FALSE;
    if (!result) failure = GetLastError();
    if (result) {
        failure_name = "impersonation_level";
        SECURITY_IMPERSONATION_LEVEL impersonation_level =
            SecurityAnonymous;
        DWORD returned = 0;
        result = GetTokenInformation(token,
                                     TokenImpersonationLevel,
                                     &impersonation_level,
                                     sizeof(impersonation_level),
                                     &returned) != FALSE &&
                 returned == sizeof(impersonation_level) &&
                 impersonation_level >= SecurityImpersonation;
        if (!result) {
            failure = ERROR_ACCESS_DENIED;
            SetLastError(failure);
        }
    }
    if (result) {
        failure_name = "token_identity";
        *out = PeerIdentity{};
        result = fill_token_identity(token, out);
        if (!result) failure = GetLastError();
        if (result && caller_token != nullptr) {
            failure_name = "duplicate_client_token";
            result = DuplicateTokenEx(token, TOKEN_QUERY | TOKEN_IMPERSONATE,
                                      nullptr, SecurityImpersonation,
                                      TokenImpersonation, &captured_token) != FALSE;
            if (!result) failure = GetLastError();
        }
        CloseHandle(token);
    } else if (token != nullptr) {
        CloseHandle(token);
    }
    if (result) {
        failure_name = "process_identity";
        result = fill_process_identity(process_id, out, client_process);
        if (!result) failure = GetLastError();
    }
    /* LocalService 可能没有权限从自身 token 直接打开交互用户进程；
     * 在已经由 named pipe 认证的 client impersonation 期间读取其 OS
     * creation time/image path，再无条件撤销 impersonation。 */
    const BOOL reverted = RevertToSelf();
    if (!reverted) {
        // 不能让 Service 线程带着调用者身份继续处理下一条请求。
        if (captured_token != nullptr) CloseHandle(captured_token);
        if (client_process != nullptr && *client_process != nullptr) {
            CloseHandle(*client_process);
            *client_process = nullptr;
        }
        std::terminate();
    }
    if (!result && captured_token != nullptr) CloseHandle(captured_token);
    if (!result && client_process != nullptr && *client_process != nullptr) {
        CloseHandle(*client_process);
        *client_process = nullptr;
    }
    if (!result) {
        if (failure == ERROR_SUCCESS) failure = ERROR_INVALID_DATA;
        SetLastError(failure);
    }
    if (error != nullptr) *error = result ? ERROR_SUCCESS : failure;
    if (!result && failure_stage != nullptr) {
        *failure_stage = failure_name;
    }
    if (!result || !out->is_valid()) {
        if (captured_token != nullptr && result) CloseHandle(captured_token);
        if (client_process != nullptr && *client_process != nullptr) {
            CloseHandle(*client_process);
            *client_process = nullptr;
        }
        if (result) {
            if (error != nullptr) *error = ERROR_INVALID_DATA;
            if (failure_stage != nullptr) *failure_stage = "invalid_identity";
        }
        return false;
    }
    if (caller_token != nullptr) *caller_token = captured_token;
    return true;
}

bool capture_named_pipe_client_identity_and_token(HANDLE pipe,
                                                   PeerIdentity *out,
                                                   HANDLE *caller_token,
                                                   DWORD *error,
                                                   const char **failure_stage)
{
    if (caller_token == nullptr) {
        if (error != nullptr) *error = ERROR_INVALID_PARAMETER;
        if (failure_stage != nullptr) *failure_stage = "caller_token_argument";
        return false;
    }
    return capture_named_pipe_client_identity_impl(
        pipe, out, caller_token, nullptr, error, failure_stage);
}

bool capture_named_pipe_client_identity(HANDLE pipe,
                                        PeerIdentity *out,
                                        DWORD *error,
                                        const char **failure_stage)
{
    return capture_named_pipe_client_identity_impl(
        pipe, out, nullptr, nullptr, error, failure_stage);
}

bool capture_named_pipe_client_identity_and_process(
    HANDLE pipe,
    PeerIdentity *out,
    HANDLE *client_process,
    DWORD *error,
    const char **failure_stage)
{
    if (client_process == nullptr) {
        if (error != nullptr) *error = ERROR_INVALID_PARAMETER;
        if (failure_stage != nullptr) *failure_stage = "client_process_argument";
        return false;
    }
    return capture_named_pipe_client_identity_impl(
        pipe, out, nullptr, client_process, error, failure_stage);
}

bool StoreDomainBinding::is_valid() const noexcept
{
    return !security_id_is_zero(cache_domain_id) &&
           !user_sid.empty() &&
           user_sid.size() <= SECURITY_MAX_SID_SIZE &&
           IsValidSid(const_cast<uint8_t *>(user_sid.data())) != FALSE &&
           (logon_session.HighPart != 0 || logon_session.LowPart != 0) &&
           integrity_rid != 0;
}

bool store_domain_binding_from_peer(const SecurityId &cache_domain_id,
                                    const PeerIdentity &peer,
                                    StoreDomainBinding *out) noexcept
{
    if (out == nullptr || security_id_is_zero(cache_domain_id) ||
        !peer.is_valid()) return false;
    *out = StoreDomainBinding{};
    out->cache_domain_id = cache_domain_id;
    try {
        out->user_sid = peer.user_sid;
    } catch (...) {
        *out = StoreDomainBinding{};
        return false;
    }
    out->logon_session = peer.logon_session;
    out->session_id = peer.session_id;
    out->integrity_rid = peer.integrity_rid;
    return out->is_valid();
}

bool store_domain_binding_matches(const StoreDomainBinding &binding,
                                  const PeerIdentity &peer) noexcept
{
    if (!binding.is_valid() || !peer.is_valid()) return false;
    return EqualSid(const_cast<uint8_t *>(binding.user_sid.data()),
                    const_cast<uint8_t *>(peer.user_sid.data())) != FALSE &&
           binding.logon_session.HighPart == peer.logon_session.HighPart &&
           binding.logon_session.LowPart == peer.logon_session.LowPart &&
           binding.session_id == peer.session_id &&
           binding.integrity_rid == peer.integrity_rid;
}

bool StoreDomainRegistry::load_persistent_ledger(const std::wstring &path,
                                                 std::string *error)
{
    if (path.empty()) {
        set_error(error, "Store domain ledger path is empty");
        return false;
    }
    std::vector<uint8_t> bytes;
    bool present = false;
    if (!read_bounded_file(path, &bytes, &present, error)) return false;
    std::map<SecurityId, StoreDomainBinding> loaded;
    if (present && !bytes_to_domain_ledger(bytes, &loaded, error)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    bindings_ = std::move(loaded);
    ledger_path_ = path;
    ledger_present_ = present;
    return true;
}

bool StoreDomainRegistry::flush_locked(std::string *error) const
{
    if (ledger_path_.empty()) {
        set_error(error, "Store domain ledger path is empty");
        return false;
    }
    std::vector<uint8_t> bytes;
    if (!domain_ledger_to_bytes(bindings_, &bytes, error)) return false;
    if (!write_atomic_file(ledger_path_, bytes, error)) return false;
    ledger_present_ = true;
    return true;
}

bool StoreDomainRegistry::flush_persistent_ledger(std::string *error) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return flush_locked(error);
}

bool StoreDomainRegistry::persistent_ledger_present() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return ledger_present_;
}

bool StoreDomainRegistry::bind_or_authorize(
    const SecurityId &cache_domain_id,
    const PeerIdentity &peer,
    bool allow_bind,
    std::string *error)
{
    StoreDomainBinding candidate;
    if (!store_domain_binding_from_peer(cache_domain_id, peer, &candidate)) {
        set_error(error, "Store domain owner identity is invalid");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto iterator = bindings_.find(cache_domain_id);
    if (iterator != bindings_.end()) {
        if (!store_domain_binding_matches(iterator->second, peer)) {
            set_error(error, "Store domain owner does not match peer");
            return false;
        }
        return true;
    }
    if (!allow_bind) {
        set_error(error, "Store domain is not bound");
        return false;
    }
    try {
        bindings_.emplace(cache_domain_id, std::move(candidate));
    } catch (...) {
        set_error(error, "cannot allocate Store domain owner");
        return false;
    }
    if (!ledger_path_.empty() && !flush_locked(error)) {
        bindings_.erase(cache_domain_id);
        return false;
    }
    return true;
}

bool StoreDomainRegistry::is_bound(const SecurityId &cache_domain_id) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return bindings_.find(cache_domain_id) != bindings_.end();
}

size_t StoreDomainRegistry::binding_count() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return bindings_.size();
}

bool RegistrationChallenge::is_valid() const noexcept
{
    return !security_id_is_zero(stable_id) &&
           !security_id_is_zero(challenge) &&
           valid_role(role) && service_epoch != 0 && peer.is_valid();
}

bool RegistrationLease::is_valid() const noexcept
{
    return !security_id_is_zero(stable_id) &&
           !security_id_is_zero(registration_token) &&
           valid_role(role) && service_epoch != 0 && peer.is_valid();
}

ServiceSecurityRegistry::ServiceSecurityRegistry()
{
    ready_ = random_epoch(&service_epoch_);
}

uint64_t ServiceSecurityRegistry::service_epoch() const noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    return service_epoch_;
}

bool ServiceSecurityRegistry::restore_service_owned_worker_mode(
    const SecurityId &stable_id)
{
    return reserve_service_owned_worker_mode(stable_id, nullptr);
}

bool ServiceSecurityRegistry::reserve_service_owned_worker_mode(
    const SecurityId &stable_id,
    bool *inserted)
{
    if (inserted != nullptr) *inserted = false;
    if (security_id_is_zero(stable_id)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_) return false;
    if (service_owned_worker_ids_.find(stable_id) !=
        service_owned_worker_ids_.end()) {
        return true;
    }
    if (service_owned_workers_.find(stable_id) !=
        service_owned_workers_.end() ||
        records_.find(RegistrationKey{stable_id, RegistrationRole::Manager}) !=
            records_.end() ||
        records_.find(RegistrationKey{stable_id, RegistrationRole::Worker}) !=
            records_.end()) {
        return false;
    }
    try {
        const auto result = service_owned_worker_ids_.insert(stable_id);
        if (inserted != nullptr) *inserted = result.second;
        return result.second;
    } catch (...) {
        return false;
    }
}

bool ServiceSecurityRegistry::rollback_service_owned_worker_mode(
    const SecurityId &stable_id)
{
    if (security_id_is_zero(stable_id)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_) return false;
    const auto mode = service_owned_worker_ids_.find(stable_id);
    if (mode == service_owned_worker_ids_.end() ||
        service_owned_workers_.find(stable_id) != service_owned_workers_.end() ||
        records_.find(RegistrationKey{stable_id, RegistrationRole::Manager}) !=
            records_.end() ||
        records_.find(RegistrationKey{stable_id, RegistrationRole::Worker}) !=
            records_.end()) {
        return false;
    }
    service_owned_worker_ids_.erase(mode);
    return true;
}

bool ServiceSecurityRegistry::admit_service_owned_worker(
    const SecurityId &stable_id,
    const PeerIdentity &identity)
{
    if (security_id_is_zero(stable_id) || !identity.is_valid()) return false;
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (!peer_uses_local_service_account(identity)) return false;
#endif
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_) return false;
    const RegistrationKey registration_key{
        stable_id, RegistrationRole::Worker};
    const auto admission = service_owned_workers_.find(stable_id);
    if (admission != service_owned_workers_.end()) return false;
    const auto record = records_.find(registration_key);
    const bool service_owned_mode =
        service_owned_worker_ids_.find(stable_id) !=
        service_owned_worker_ids_.end();
    if (record != records_.end() &&
        (!service_owned_mode || record->second.active ||
         record->second.pending || record->second.service_epoch == service_epoch_)) {
        return false;
    }
    std::set<SecurityId>::iterator mode = service_owned_worker_ids_.end();
    bool inserted_mode = false;
    try {
        const auto mode_result = service_owned_worker_ids_.insert(stable_id);
        mode = mode_result.first;
        inserted_mode = mode_result.second;
        const auto admission_result =
            service_owned_workers_.emplace(stable_id, identity);
        if (!admission_result.second) {
            if (inserted_mode) service_owned_worker_ids_.erase(mode);
            return false;
        }
    } catch (...) {
        if (inserted_mode) service_owned_worker_ids_.erase(mode);
        return false;
    }
    return true;
}

bool ServiceSecurityRegistry::rollback_service_owned_worker_admission(
    const SecurityId &stable_id,
    const PeerIdentity &identity)
{
    if (security_id_is_zero(stable_id) || !identity.is_valid()) return false;
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (!peer_uses_local_service_account(identity)) return false;
#endif
    std::lock_guard<std::mutex> lock(mutex_);
    auto admission = service_owned_workers_.find(stable_id);
    if (admission == service_owned_workers_.end() ||
        !identity_matches_exact_peer(admission->second, identity)) {
        return false;
    }

    const RegistrationKey registration_key{
        stable_id, RegistrationRole::Worker};
    auto record = records_.find(registration_key);
    if (record != records_.end()) {
        if (record->second.active ||
            (record->second.peer.is_valid() &&
             !identity_matches_exact_peer(record->second.peer, identity))) {
            return false;
        }
        /* Confirmed launch rollback may follow a pipe challenge that never
         * completed; do not leave that dead PID fencing the stable ID. */
        records_.erase(record);
    }
    service_owned_workers_.erase(admission);
    return true;
}

bool ServiceSecurityRegistry::is_service_owned_worker_admitted(
    const SecurityId &stable_id,
    const PeerIdentity &identity) const
{
    if (security_id_is_zero(stable_id) || !identity.is_valid()) return false;
#if !defined(FASTFS_TEST_SERVICE_WORKER_SUPERVISOR)
    if (!peer_uses_local_service_account(identity)) return false;
#endif
    std::lock_guard<std::mutex> lock(mutex_);
    const auto admission = service_owned_workers_.find(stable_id);
    return ready_ && admission != service_owned_workers_.end() &&
           identity_matches_exact_peer(admission->second, identity);
}

bool ServiceSecurityRegistry::query_service_owned_worker_registration(
    const SecurityId &stable_id,
    ServiceOwnedWorkerRegistrationSnapshot *out) const
{
    if (out == nullptr) return false;
    *out = ServiceOwnedWorkerRegistrationSnapshot{};
    if (security_id_is_zero(stable_id)) return false;

    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || service_owned_worker_ids_.find(stable_id) ==
                       service_owned_worker_ids_.end()) {
        return false;
    }

    ServiceOwnedWorkerRegistrationSnapshot snapshot{};
    snapshot.service_epoch = service_epoch_;
    snapshot.service_owned_mode = true;
    try {
        const auto admission = service_owned_workers_.find(stable_id);
        if (admission != service_owned_workers_.end()) {
            snapshot.admission_present = true;
            snapshot.admitted_peer = admission->second;
        }

        const auto registration = records_.find(
            RegistrationKey{stable_id, RegistrationRole::Worker});
        if (registration != records_.end()) {
            const Record &record = registration->second;
            snapshot.registration_record_present = true;
            snapshot.registration_pending = record.pending;
            snapshot.registration_active = record.active;
            snapshot.registration_epoch = record.service_epoch;
            snapshot.registration_current_epoch =
                record.service_epoch == service_epoch_;
            snapshot.registered_peer = record.peer;
            snapshot.registration_matches_admission =
                snapshot.admission_present && record.peer.is_valid() &&
                identity_matches_exact_peer(snapshot.admitted_peer,
                                             record.peer);
        }
    } catch (...) {
        return false;
    }

    *out = std::move(snapshot);
    return true;
}

bool ServiceSecurityRegistry::is_service_owned_worker_registered(
    const SecurityId &stable_id,
    const PeerIdentity &expected_peer,
    uint64_t expected_service_epoch) const
{
    if (security_id_is_zero(stable_id) || !expected_peer.is_valid() ||
        expected_service_epoch == 0) {
        return false;
    }
    ServiceOwnedWorkerRegistrationSnapshot snapshot;
    return query_service_owned_worker_registration(stable_id, &snapshot) &&
           snapshot.service_epoch == expected_service_epoch &&
           snapshot.service_owned_mode && snapshot.admission_present &&
           identity_matches_exact_peer(snapshot.admitted_peer,
                                       expected_peer) &&
           snapshot.registration_record_present &&
           snapshot.registration_active &&
           snapshot.registration_current_epoch &&
           snapshot.registration_epoch == expected_service_epoch &&
           snapshot.registration_matches_admission &&
           identity_matches_exact_peer(snapshot.registered_peer,
                                       expected_peer);
}

bool ServiceSecurityRegistry::is_service_owned_worker_registration_active(
    const RegistrationLease &registration) const
{
    if (!registration.is_valid() ||
        registration.role != RegistrationRole::Worker) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || registration.service_epoch != service_epoch_ ||
        service_owned_worker_ids_.find(registration.stable_id) ==
            service_owned_worker_ids_.end()) {
        return false;
    }

    const auto admission = service_owned_workers_.find(registration.stable_id);
    if (admission == service_owned_workers_.end() ||
        !identity_matches_exact_peer(admission->second, registration.peer)) {
        return false;
    }

    const auto record = records_.find(RegistrationKey{
        registration.stable_id, RegistrationRole::Worker});
    return record != records_.end() && record->second.active &&
        !record->second.pending &&
        record->second.service_epoch == service_epoch_ &&
        security_id_equal(record->second.registration_token,
                          registration.registration_token) &&
        identity_matches_exact_peer(record->second.peer, registration.peer);
}

bool ServiceSecurityRegistry::random_id(SecurityId *out) const noexcept
{
    return out != nullptr && random_bytes(out->data(),
                                           static_cast<ULONG>(out->size()));
}

bool ServiceSecurityRegistry::random_epoch(uint64_t *out) const noexcept
{
    if (out == nullptr || !random_bytes(out, sizeof(*out))) return false;
    return *out != 0;
}

bool ServiceSecurityRegistry::begin_registration(
    const SecurityId &stable_id,
    RegistrationRole role,
    const PeerIdentity &peer,
    RegistrationChallenge *out,
    std::string *denial)
{
    if (denial != nullptr) denial->clear();
    std::lock_guard<std::mutex> lock(mutex_);
    const auto reject = [this, denial](const char *reason) {
        last_registration_denial_ = reason;
        if (denial != nullptr) *denial = reason;
        return false;
    };
    if (!ready_) return reject("registry not ready");
    if (out == nullptr || security_id_is_zero(stable_id) ||
        !valid_role(role) || !peer.is_valid())
        return reject("invalid registration input");
    const auto admission = service_owned_workers_.find(stable_id);
    const bool service_owned_mode =
        service_owned_worker_ids_.find(stable_id) !=
        service_owned_worker_ids_.end();
    if (service_owned_mode || peer_uses_local_service_account(peer)) {
        if (role != RegistrationRole::Worker)
            return reject("service-owned peer may only register as Worker");
        if (!service_owned_mode)
            return reject("LocalService peer has no reserved Worker mode");
        if (admission == service_owned_workers_.end())
            return reject("LocalService peer has no exact process admission");
        if (!identity_matches_exact_peer(admission->second, peer))
            return reject("LocalService peer identity differs from admission");
    } else if (role == RegistrationRole::Worker &&
               admission != service_owned_workers_.end()) {
        return reject("admitted Worker peer identity differs from admission");
    }
    RegistrationKey key{stable_id, role};
    auto iterator = records_.find(key);
    if (iterator != records_.end()) {
        Record &record = iterator->second;
        if (record.active || record.pending ||
            (!identity_matches_exact_peer(record.peer, peer) &&
             (!service_owned_mode ||
              record.service_epoch == service_epoch_))) {
            return reject("existing registration record is active or epoch-bound");
        }
    } else {
        iterator = records_.emplace(key, Record{}).first;
    }
    Record &record = iterator->second;
    if (!random_id(&record.challenge)) return reject("challenge generation failed");
    record.registration_token = SecurityId{};
    record.previous_registration_token = SecurityId{};
    record.peer = peer;
    record.service_epoch = service_epoch_;
    record.pending = true;
    record.active = false;
    *out = RegistrationChallenge{};
    out->stable_id = stable_id;
    out->challenge = record.challenge;
    out->role = role;
    out->service_epoch = service_epoch_;
    out->peer = peer;
    return out->is_valid();
}

std::string ServiceSecurityRegistry::last_registration_denial() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return last_registration_denial_;
}

bool ServiceSecurityRegistry::begin_reconnect_registration(
    const SecurityId &stable_id,
    RegistrationRole role,
    const SecurityId &previous_token,
    uint64_t service_epoch,
    const PeerIdentity &peer,
    RegistrationChallenge *out)
{
    if (out == nullptr || security_id_is_zero(stable_id) ||
        security_id_is_zero(previous_token) || !valid_role(role) ||
        service_epoch == 0 || !peer.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || service_epoch_ != service_epoch ||
        role != RegistrationRole::Worker) return false;
    const auto admission = service_owned_workers_.find(stable_id);
    const bool service_owned_mode =
        service_owned_worker_ids_.find(stable_id) !=
        service_owned_worker_ids_.end();
    if (service_owned_mode || peer_uses_local_service_account(peer)) {
        if (admission == service_owned_workers_.end() ||
            !service_owned_mode ||
            !identity_matches_exact_peer(admission->second, peer)) return false;
    } else if (admission != service_owned_workers_.end()) {
        return false;
    }
    RegistrationKey key{stable_id, role};
    auto iterator = records_.find(key);
    if (iterator == records_.end()) return false;
    Record &record = iterator->second;
    if (record.pending && !security_id_is_zero(record.previous_registration_token) &&
        identity_matches_exact_peer(record.peer, peer) &&
        security_id_equal(record.previous_registration_token, previous_token)) {
        /* 上一次 reconnect 在 challenge/complete 之间断开；恢复旧 lease，
         * 再为本次请求生成新 challenge，避免一个坏客户端永久锁死 key。 */
        record.registration_token = record.previous_registration_token;
        record.previous_registration_token = SecurityId{};
        record.pending = false;
        record.active = true;
    }
    if (!record.active || record.pending ||
        record.service_epoch != service_epoch_ ||
        !security_id_equal(record.registration_token, previous_token) ||
        !identity_matches_exact_peer(record.peer, peer)) return false;
    SecurityId next_challenge{};
    if (!random_id(&next_challenge)) return false;

    /* 只有显式 old-token proof 才能把 active lease 旋转为 pending。 */
    record.registration_token = SecurityId{};
    record.previous_registration_token = previous_token;
    record.challenge = next_challenge;
    record.peer = peer;
    record.service_epoch = service_epoch_;
    record.pending = true;
    record.active = false;
    *out = RegistrationChallenge{};
    out->stable_id = stable_id;
    out->challenge = next_challenge;
    out->role = role;
    out->service_epoch = service_epoch_;
    out->peer = peer;
    out->previous_registration_token = previous_token;
    return out->is_valid();
}

bool ServiceSecurityRegistry::complete_registration(
    const RegistrationChallenge &challenge,
    const PeerIdentity &actual_peer,
    RegistrationLease *out)
{
    if (out == nullptr || !challenge.is_valid() ||
        !identity_matches_exact_peer(challenge.peer, actual_peer)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto admission = service_owned_workers_.find(challenge.stable_id);
    const bool service_owned_mode =
        service_owned_worker_ids_.find(challenge.stable_id) !=
        service_owned_worker_ids_.end();
    if (service_owned_mode || peer_uses_local_service_account(actual_peer)) {
        if (challenge.role != RegistrationRole::Worker ||
            admission == service_owned_workers_.end() ||
            !service_owned_mode ||
            !identity_matches_exact_peer(admission->second, actual_peer)) {
            return false;
        }
    } else if (challenge.role == RegistrationRole::Worker &&
               admission != service_owned_workers_.end()) {
        return false;
    }
    RegistrationKey key{challenge.stable_id, challenge.role};
    auto iterator = records_.find(key);
    if (iterator == records_.end()) return false;
    Record &record = iterator->second;
    if (!record.pending || record.active ||
        record.service_epoch != service_epoch_ ||
        challenge.service_epoch != service_epoch_ ||
        !security_id_equal(record.challenge, challenge.challenge) ||
        !identity_matches_exact_peer(record.peer, actual_peer) ||
        !random_id(&record.registration_token)) {
        return false;
    }
    const SecurityId previous_registration_token =
        record.previous_registration_token;
    record.pending = false;
    record.active = true;
    record.previous_registration_token = SecurityId{};
    *out = RegistrationLease{};
    out->stable_id = challenge.stable_id;
    out->registration_token = record.registration_token;
    out->role = challenge.role;
    out->service_epoch = service_epoch_;
    out->peer = actual_peer;
    out->previous_registration_token = previous_registration_token;
    return out->is_valid();
}

bool ServiceSecurityRegistry::rollback_registration(
    const RegistrationLease &lease)
{
    if (!lease.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    RegistrationKey key{lease.stable_id, lease.role};
    auto iterator = records_.find(key);
    if (iterator == records_.end()) return false;
    Record &record = iterator->second;
    if (!record.active ||
        record.service_epoch != service_epoch_ ||
        lease.service_epoch != service_epoch_ ||
        !security_id_equal(record.registration_token,
                           lease.registration_token) ||
        !identity_matches_exact_peer(record.peer, lease.peer)) {
        return false;
    }
    if (!security_id_is_zero(lease.previous_registration_token)) {
        /* Coordinator 绑定新 participant 失败时恢复旧 lease；这条回滚
         * 不把旧 token 当作新 token，只恢复原来的同 peer ownership。 */
        record.registration_token = lease.previous_registration_token;
        record.challenge = SecurityId{};
        record.previous_registration_token = SecurityId{};
        record.pending = false;
        record.active = true;
    } else {
        record.registration_token = SecurityId{};
        record.challenge = SecurityId{};
        record.previous_registration_token = SecurityId{};
        record.pending = false;
        record.active = false;
    }
    return true;
}

bool ServiceSecurityRegistry::copy_service_owned_worker_registration_for_exit(
    const SecurityId &stable_id, const PeerIdentity &exact_peer,
    uint64_t expected_epoch, RegistrationLease *out) const
{
    if (out == nullptr) return false;
    *out = RegistrationLease{};
    if (security_id_is_zero(stable_id) || !exact_peer.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || expected_epoch == 0 || expected_epoch != service_epoch_ ||
        service_owned_worker_ids_.find(stable_id) == service_owned_worker_ids_.end()) return false;
    const auto admission = service_owned_workers_.find(stable_id);
    if (admission == service_owned_workers_.end() ||
        !identity_matches_exact_peer(admission->second, exact_peer)) return false;
    const auto record = records_.find({stable_id, RegistrationRole::Worker});
    if (record == records_.end()) return false;
    if (record->second.service_epoch != service_epoch_ ||
        !identity_matches_exact_peer(record->second.peer, exact_peer)) return false;
    if (!record->second.active || record->second.pending) return false;
    RegistrationLease lease;
    lease.stable_id = stable_id;
    lease.role = RegistrationRole::Worker;
    lease.service_epoch = service_epoch_;
    lease.registration_token = record->second.registration_token;
    lease.peer = record->second.peer;
    if (!lease.is_valid()) return false;
    *out = std::move(lease);
    return true;
}

bool ServiceSecurityRegistry::clear_service_owned_worker_registration_after_exit(
    const RegistrationLease &lease)
{
    if (!lease.is_valid() || lease.role != RegistrationRole::Worker ||
        security_id_is_zero(lease.stable_id)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || lease.service_epoch != service_epoch_ ||
        service_owned_worker_ids_.find(lease.stable_id) ==
            service_owned_worker_ids_.end()) return false;
    const auto admission = service_owned_workers_.find(lease.stable_id);
    if (admission == service_owned_workers_.end() ||
        !identity_matches_exact_peer(admission->second, lease.peer)) {
        return false;
    }
    const RegistrationKey key{lease.stable_id, RegistrationRole::Worker};
    const auto iterator = records_.find(key);
    if (iterator == records_.end()) return false;
    Record &record = iterator->second;
    if (record.service_epoch != service_epoch_ ||
        !identity_matches_exact_peer(record.peer, lease.peer) ||
        record.pending) return false;
    if (!record.active) {
        return security_id_is_zero(record.registration_token) &&
               security_id_is_zero(record.challenge) &&
               security_id_is_zero(record.previous_registration_token);
    }
    if (!security_id_equal(record.registration_token,
                           lease.registration_token)) return false;

    /* 终态是清除当前 token，而不是 rollback_registration() 的旧 token 恢复语义。 */
    record.registration_token = SecurityId{};
    record.challenge = SecurityId{};
    record.previous_registration_token = SecurityId{};
    record.pending = false;
    record.active = false;
    return true;
}

bool ServiceSecurityRegistry::is_active(const RegistrationLease &lease) const
{
    if (!lease.is_valid()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    RegistrationKey key{lease.stable_id, lease.role};
    auto iterator = records_.find(key);
    if (iterator == records_.end()) return false;
    const Record &record = iterator->second;
    return record.active && record.service_epoch == service_epoch_ &&
           lease.service_epoch == service_epoch_ &&
           security_id_equal(record.registration_token,
                             lease.registration_token) &&
           identity_matches_exact_peer(record.peer, lease.peer);
}

bool ServiceSecurityRegistry::is_manager_registration_current(
    const RegistrationLease &lease, const PeerIdentity &exact_peer,
    uint64_t expected_epoch) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_ || expected_epoch == 0 || service_epoch_ != expected_epoch ||
        !lease.is_valid() || lease.role != RegistrationRole::Manager ||
        !security_id_is_zero(lease.previous_registration_token) ||
        lease.service_epoch != expected_epoch ||
        !identity_matches_exact_peer(lease.peer, exact_peer)) return false;
    const auto iterator = records_.find({lease.stable_id, RegistrationRole::Manager});
    if (iterator == records_.end()) return false;
    const Record &record = iterator->second;
    return record.active && !record.pending && record.service_epoch == expected_epoch &&
           security_id_equal(record.registration_token, lease.registration_token) &&
           identity_matches_exact_peer(record.peer, lease.peer) &&
           identity_matches_exact_peer(record.peer, exact_peer);
}

bool ServiceSecurityRegistry::restart()
{
    std::lock_guard<std::mutex> lock(mutex_);
    uint64_t next_epoch = 0;
    if (!random_epoch(&next_epoch)) {
        ready_ = false;
        return false;
    }
    service_epoch_ = next_epoch;
    /* New Service epoch must rebuild admissions from supervised/persisted
     * process handles rather than inherit stale in-memory process authority. */
    service_owned_workers_.clear();
    for (auto &entry : records_) {
        if (entry.first.role == RegistrationRole::Worker &&
            service_owned_worker_ids_.find(entry.first.stable_id) !=
                service_owned_worker_ids_.end()) {
            /* Keep the mode tombstone, but not the previous process identity. */
            entry.second.peer = PeerIdentity{};
        }
        entry.second.challenge = SecurityId{};
        entry.second.registration_token = SecurityId{};
        entry.second.previous_registration_token = SecurityId{};
        entry.second.pending = false;
        entry.second.active = false;
    }
    ready_ = true;
    return true;
}

} // namespace fastfs::service
