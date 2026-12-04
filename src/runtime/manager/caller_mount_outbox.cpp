#include "caller_mount_outbox.h"

#include "manager_protocol.h"
#include "../worker/service_owned_frontend_policy.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstring>
#include <limits>
#include <utility>

namespace fastfs::manager {
namespace {

constexpr char k_record_magic[] = "FFSOUT01";
constexpr uint32_t k_record_version = 3;
constexpr uint32_t k_record_header_size = 108;
constexpr size_t k_digest_size = 32;
constexpr size_t k_max_intent_size = 1024 * 1024;
constexpr size_t k_max_payload_size = 1024 * 1024;
constexpr wchar_t k_outbox_directory_name[] = L"caller-mount-outbox";
constexpr DWORD k_lock_wait_ms = 5000;

struct ScopedHandle final {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~ScopedHandle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE handle) : value(handle) {}
    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;
};

struct ScopedFind final {
    HANDLE value;
    explicit ScopedFind(HANDLE handle) : value(handle) {}
    ~ScopedFind() { if (value != INVALID_HANDLE_VALUE) FindClose(value); }
    ScopedFind(const ScopedFind &) = delete;
    ScopedFind &operator=(const ScopedFind &) = delete;
};

struct ScopedDescriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    ~ScopedDescriptor() { if (value != nullptr) LocalFree(value); }
    ScopedDescriptor() = default;
    ScopedDescriptor(const ScopedDescriptor &) = delete;
    ScopedDescriptor &operator=(const ScopedDescriptor &) = delete;
};

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

void set_win_error(std::string *error, const char *message, DWORD code)
{
    if (error == nullptr) return;
    *error = message == nullptr ? std::string() : message;
    *error += " (win32=" + std::to_string(static_cast<unsigned long>(code)) + ")";
}

bool build_outbox_security_attributes(const UserSessionIdentity &identity,
                                     SECURITY_ATTRIBUTES *attributes,
                                     PSECURITY_DESCRIPTOR *descriptor,
                                     DWORD *platform_error)
{
    if (!attributes || !descriptor || !identity.is_valid()) {
        if (platform_error) *platform_error = ERROR_INVALID_PARAMETER;
        return false;
    }
    *descriptor = nullptr;
    LPWSTR sid_text = nullptr;
    if (!ConvertSidToStringSidW(const_cast<uint8_t *>(identity.user_sid.data()), &sid_text)) {
        if (platform_error) *platform_error = GetLastError();
        return false;
    }
    // 原 user-only protected DACL 不变。显式 owner 避免 High 创建 lock 后关闭独占
    // 句柄修复 TokenOwner=Administrators，让另一发布者插入这一窗口。
    const std::wstring sid(sid_text);
    LocalFree(sid_text);
    const std::wstring sddl = L"O:" + sid + L"D:P(A;;GA;;;" + sid + L")";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
            descriptor, nullptr)) {
        if (platform_error) *platform_error = GetLastError();
        return false;
    }
    *attributes = {sizeof(*attributes), *descriptor, FALSE};
    if (platform_error) *platform_error = ERROR_SUCCESS;
    return true;
}

bool valid_utf8_path(const std::string &text)
{
    if (text.empty() || text.size() > 128 * 1024 ||
        text.find('\0') != std::string::npos || text.size() > INT_MAX) {
        return false;
    }
    const int characters = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0);
    return characters > 0 && characters <= 32767;
}

bool random_request_id(fastfs_runtime_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    return BCryptGenRandom(nullptr, out->bytes,
                           static_cast<ULONG>(sizeof(out->bytes)),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(out);
}

bool append_digest(const uint8_t *data, size_t size, uint8_t digest[k_digest_size])
{
    if ((data == nullptr && size != 0) || digest == nullptr ||
        size > static_cast<size_t>(std::numeric_limits<ULONG>::max())) {
        return false;
    }
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> object;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                    nullptr, 0) != 0) {
        return false;
    }
    DWORD object_size = 0;
    DWORD returned = 0;
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&object_size),
                          sizeof(object_size), &returned, 0) == 0 &&
        returned == sizeof(object_size) && object_size != 0) {
        try { object.resize(object_size); } catch (...) { object.clear(); }
        if (!object.empty() &&
            BCryptCreateHash(algorithm, &hash, object.data(), object_size,
                             nullptr, 0, 0) == 0 &&
            (size == 0 || BCryptHashData(hash,
                const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(data)),
                static_cast<ULONG>(size), 0) == 0) &&
            BCryptFinishHash(hash, digest, static_cast<ULONG>(k_digest_size), 0) == 0) {
            ok = true;
        }
    }
    if (hash != nullptr) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

bool constant_time_equal(const uint8_t *left, const uint8_t *right, size_t size)
{
    if (left == nullptr || right == nullptr) return false;
    uint8_t difference = 0;
    for (size_t index = 0; index < size; ++index) {
        difference |= static_cast<uint8_t>(left[index] ^ right[index]);
    }
    return difference == 0;
}

void append_u32(std::vector<uint8_t> *bytes, uint32_t value)
{
    for (unsigned shift = 0; shift != 32; shift += 8) {
        bytes->push_back(static_cast<uint8_t>((value >> shift) & 0xff));
    }
}

void append_u64(std::vector<uint8_t> *bytes, uint64_t value)
{
    for (unsigned shift = 0; shift != 64; shift += 8) {
        bytes->push_back(static_cast<uint8_t>((value >> shift) & 0xff));
    }
}

bool read_u32(const std::vector<uint8_t> &bytes, size_t offset, uint32_t *value)
{
    if (value == nullptr || offset > bytes.size() || bytes.size() - offset < 4) {
        return false;
    }
    *value = static_cast<uint32_t>(bytes[offset]) |
             (static_cast<uint32_t>(bytes[offset + 1]) << 8) |
             (static_cast<uint32_t>(bytes[offset + 2]) << 16) |
             (static_cast<uint32_t>(bytes[offset + 3]) << 24);
    return true;
}

bool read_u64(const std::vector<uint8_t> &bytes, size_t offset, uint64_t *value)
{
    if (value == nullptr || offset > bytes.size() || bytes.size() - offset < 8) {
        return false;
    }
    *value = 0;
    for (unsigned index = 0; index < 8; ++index) {
        *value |= static_cast<uint64_t>(bytes[offset + index]) << (index * 8);
    }
    return true;
}

bool append_bytes(std::vector<uint8_t> *to, const uint8_t *from, size_t size)
{
    if (to == nullptr || (from == nullptr && size != 0)) return false;
    try {
        if (size != 0) to->insert(to->end(), from, from + size);
    } catch (...) {
        return false;
    }
    return true;
}

bool append_bytes(std::vector<uint8_t> *to,
                  const std::vector<uint8_t> &from)
{
    return append_bytes(to, from.data(), from.size());
}

std::wstring outbox_directory(const ManagerRuntimePaths &paths)
{
    return paths.root + L"\\" + k_outbox_directory_name;
}

bool paths_are_derived(const ManagerRuntimePaths &paths)
{
    return paths.is_valid() &&
           paths.sessions_root == paths.root + L"\\sessions" &&
           paths.manager_state_path == paths.root + L"\\manager.json";
}

bool validate_security(HANDLE handle,
                       const UserSessionIdentity &identity,
                       bool expect_directory)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        !identity.is_valid()) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileInformationByHandle(handle, &info) == FALSE ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) !=
         expect_directory)) {
        return false;
    }
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD status = GetSecurityInfo(
        handle, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &descriptor);
    if (status != ERROR_SUCCESS || descriptor == nullptr) {
        if (descriptor != nullptr) LocalFree(descriptor);
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    const bool protected_dacl = GetSecurityDescriptorControl(
        descriptor, &control, &revision) != FALSE &&
        (control & SE_DACL_PROTECTED) != 0;
    bool valid = owner != nullptr && dacl != nullptr &&
                 IsValidSid(owner) != FALSE &&
                 EqualSid(owner, const_cast<uint8_t *>(identity.user_sid.data())) != FALSE &&
                 protected_dacl && IsValidAcl(dacl) != FALSE &&
                 dacl->AceCount == 1;
    if (valid) {
        void *ace_pointer = nullptr;
        valid = GetAce(dacl, 0, &ace_pointer) != FALSE &&
                ace_pointer != nullptr;
        if (valid) {
            const auto *header = static_cast<const ACE_HEADER *>(ace_pointer);
            valid = header->AceType == ACCESS_ALLOWED_ACE_TYPE &&
                    header->AceFlags == 0;
            if (valid) {
                const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(ace_pointer);
                const SID *ace_sid = reinterpret_cast<const SID *>(&ace->SidStart);
                valid = (ace->Mask == FILE_ALL_ACCESS || ace->Mask == GENERIC_ALL) &&
                        EqualSid(const_cast<SID *>(ace_sid),
                                 const_cast<uint8_t *>(identity.user_sid.data())) != FALSE;
            }
        }
    }
    LocalFree(descriptor);
    return valid;
}

bool repair_owner_to_identity(const std::wstring &path,
                              const UserSessionIdentity &identity,
                              DWORD *platform_error)
{
    if (platform_error != nullptr) *platform_error = ERROR_SUCCESS;
    if (path.empty() || !identity.is_valid()) {
        if (platform_error != nullptr) *platform_error = ERROR_INVALID_PARAMETER;
        return false;
    }
    PSID owner = const_cast<uint8_t *>(identity.user_sid.data());
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION, owner, nullptr, nullptr, nullptr);
    if (result != ERROR_SUCCESS) {
        if (platform_error != nullptr) *platform_error = result;
        return false;
    }
    return true;
}

bool open_checked(const std::wstring &path,
                  DWORD access,
                  DWORD share,
                  DWORD creation,
                  DWORD flags,
                  const SECURITY_ATTRIBUTES *attributes,
                  const UserSessionIdentity &identity,
                  bool expect_directory,
                  HANDLE *out,
                  DWORD *platform_error,
                  bool allow_owner_repair = true)
{
    if (out == nullptr) return false;
    *out = INVALID_HANDLE_VALUE;
    HANDLE handle = CreateFileW(path.c_str(), access | READ_CONTROL, share,
                                const_cast<SECURITY_ATTRIBUTES *>(attributes),
                                creation, flags | FILE_FLAG_OPEN_REPARSE_POINT,
                                nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        if (platform_error != nullptr) *platform_error = GetLastError();
        return false;
    }
    if (!validate_security(handle, identity, expect_directory)) {
        CloseHandle(handle);
        if (!allow_owner_repair) {
            if (platform_error != nullptr) *platform_error = ERROR_ACCESS_DENIED;
            return false;
        }
        /* 提权 caller 的 TokenOwner 可能是 Administrators，而 caller
         * outbox 的持久合同仍要求 owner 精确等于当前用户 SID。只有在
         * 当前句柄已成功打开、且 Windows 允许 caller 设置该对象 owner
         * 时才修复；DACL/reparse/类型仍由下一次完整校验决定。 */
        DWORD owner_error = ERROR_SUCCESS;
        if (!repair_owner_to_identity(path, identity, &owner_error)) {
            if (platform_error != nullptr) *platform_error = owner_error;
            return false;
        }
        handle = CreateFileW(path.c_str(), access | READ_CONTROL, share,
                             const_cast<SECURITY_ATTRIBUTES *>(attributes),
                             OPEN_EXISTING,
                             flags | FILE_FLAG_OPEN_REPARSE_POINT,
                             nullptr);
        if (handle == INVALID_HANDLE_VALUE ||
            !validate_security(handle, identity, expect_directory)) {
            if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
            if (platform_error != nullptr) *platform_error = ERROR_ACCESS_DENIED;
            return false;
        }
    }
    *out = handle;
    return true;
}

bool open_existing_owned_directory(const std::wstring &path,
                                   const UserSessionIdentity &identity,
                                   HANDLE *out,
                                   DWORD *platform_error)
{
    if (out == nullptr || !identity.is_valid()) return false;
    *out = INVALID_HANDLE_VALUE;
    HANDLE handle = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        if (platform_error != nullptr) *platform_error = GetLastError();
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    bool valid = GetFileInformationByHandle(handle, &info) != FALSE &&
                 (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                 (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD security_status = GetSecurityInfo(
        handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        &owner, nullptr, nullptr, nullptr, &descriptor);
    valid = valid && security_status == ERROR_SUCCESS && owner != nullptr &&
            descriptor != nullptr && IsValidSid(owner) != FALSE &&
            EqualSid(owner,
                     const_cast<uint8_t *>(identity.user_sid.data())) != FALSE;
    if (descriptor != nullptr) LocalFree(descriptor);
    if (!valid) {
        CloseHandle(handle);
        if (platform_error != nullptr) *platform_error = ERROR_ACCESS_DENIED;
        return false;
    }
    *out = handle;
    return true;
}

bool ensure_outbox_directory(const ManagerRuntimePaths &paths,
                             const UserSessionIdentity &identity,
                             std::wstring *directory,
                             std::string *error)
{
    if (!paths_are_derived(paths) || !identity.is_valid() || directory == nullptr) {
        set_error(error, "caller outbox path or SID is invalid");
        return false;
    }
    if (!ensure_manager_runtime_paths(paths, error)) return false;
    SECURITY_ATTRIBUTES attributes{};
    ScopedDescriptor descriptor;
    DWORD platform_error = ERROR_SUCCESS;
    if (!build_outbox_security_attributes(identity, &attributes,
                                        &descriptor.value, &platform_error)) {
        set_win_error(error, "无法构造 caller outbox ACL", platform_error);
        return false;
    }
    const std::wstring path = outbox_directory(paths);
    if (CreateDirectoryW(path.c_str(), &attributes) == FALSE &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        set_win_error(error, "无法创建 caller outbox 目录", GetLastError());
        return false;
    }
    HANDLE handle = INVALID_HANDLE_VALUE;
    if (!open_checked(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                      nullptr, identity, true, &handle, &platform_error)) {
        set_win_error(error, "caller outbox 目录 owner/DACL/reparse 校验失败",
                      platform_error);
        return false;
    }
    CloseHandle(handle);
    *directory = path;
    return true;
}

bool open_existing_outbox_directory(const ManagerRuntimePaths &paths,
                                    const UserSessionIdentity &identity,
                                    std::wstring *directory,
                                    std::string *error)
{
    if (!paths_are_derived(paths) || !identity.is_valid() ||
        directory == nullptr) {
        set_error(error, "caller outbox path or SID is invalid");
        return false;
    }
    DWORD platform_error = ERROR_SUCCESS;
    HANDLE root = INVALID_HANDLE_VALUE;
    /* Runtime ancestors inherit the user's profile ACL; unlike the outbox
     * child, they are not required to have the child's explicit one-ACE DACL. */
    if (!open_existing_owned_directory(paths.root, identity, &root,
                                       &platform_error)) {
        set_win_error(error, "caller runtime 根不存在或安全校验失败",
                      platform_error);
        return false;
    }
    CloseHandle(root);

    const std::wstring path = outbox_directory(paths);
    HANDLE outbox = INVALID_HANDLE_VALUE;
    if (!open_checked(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr,
                      identity, true, &outbox, &platform_error, false)) {
        set_win_error(error, "caller outbox 目录不存在或安全校验失败",
                      platform_error);
        return false;
    }
    CloseHandle(outbox);
    *directory = path;
    return true;
}

bool validate_payload(const fastfs_request_key &request_key,
                      const std::vector<uint8_t> &intent,
                      const std::vector<uint8_t> &payload,
                      const fastfs_mount_id *expected_mount_id,
                      bool allow_unassigned_mount_id = false)
{
    if (!fastfs_request_key_is_valid(&request_key) ||
        fastfs_runtime_id_is_zero(&request_key.client_id) ||
        fastfs_runtime_id_is_zero(&request_key.request_id) ||
        intent.empty() || intent.size() > k_max_intent_size ||
        payload.size() < sizeof(fastfs_manager_mount_request) ||
        payload.size() > k_max_payload_size ||
        (allow_unassigned_mount_id && expected_mount_id != nullptr) ||
        (!allow_unassigned_mount_id && expected_mount_id == nullptr)) {
        return false;
    }
    fastfs_manager_mount_request request{};
    std::memcpy(&request, payload.data(), sizeof(request));
    if (allow_unassigned_mount_id) {
        if (!fastfs_runtime_id_is_zero(&request.persistent_mount_id)) return false;
        /* Validate the candidate with a temporary nonzero ID without changing its intent bytes. */
        request.persistent_mount_id.bytes[0] = 1;
    } else if (!fastfs_runtime_id_is_valid(expected_mount_id) ||
               fastfs_runtime_id_is_zero(expected_mount_id) ||
               !fastfs_runtime_id_equal(&request.persistent_mount_id,
                                        expected_mount_id)) {
        return false;
    }
    if (!fastfs_manager_mount_request_is_valid(&request, payload.size()) ||
        request.lifetime_mode != FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT ||
        !fastfs_request_key_equal(&request.request_key, &request_key)) {
        return false;
    }
    std::vector<uint8_t> expected;
    try { expected = payload; } catch (...) { return false; }
    const size_t key_offset = offsetof(fastfs_manager_mount_request, request_key);
    std::memset(expected.data() + key_offset +
                    offsetof(fastfs_request_key, client_id),
                0, sizeof(request.request_key.client_id));
    std::memset(expected.data() + key_offset +
                    offsetof(fastfs_request_key, request_id),
                0, sizeof(request.request_key.request_id));
    const size_t mount_id_offset =
        offsetof(fastfs_manager_mount_request, persistent_mount_id);
    std::memset(expected.data() + mount_id_offset, 0,
                sizeof(request.persistent_mount_id));
    return expected == intent;
}

bool build_record(const UserSessionIdentity &identity,
                  const fastfs_runtime_id &operation_id,
                  const fastfs_request_key &request_key,
                  const fastfs_mount_id &persistent_mount_id,
                  uint64_t expected_catalog_revision,
                  const std::vector<uint8_t> &intent,
                  const std::vector<uint8_t> &payload,
                  std::vector<uint8_t> *record)
{
    if (record == nullptr || identity.user_sid.empty() ||
        !fastfs_runtime_id_is_valid(&persistent_mount_id) ||
        fastfs_runtime_id_is_zero(&persistent_mount_id) ||
        expected_catalog_revision != 0 ||
        identity.user_sid.size() > MAXDWORD || intent.size() > MAXDWORD ||
        payload.size() > MAXDWORD ||
        !validate_payload(request_key, intent, payload,
                          &persistent_mount_id)) return false;
    const size_t total = static_cast<size_t>(k_record_header_size) +
        identity.user_sid.size() + intent.size() + payload.size() + k_digest_size;
    if (total > static_cast<size_t>(std::numeric_limits<uint32_t>::max())) return false;
    try {
        record->clear();
        record->reserve(total);
        record->insert(record->end(), k_record_magic,
                       k_record_magic + sizeof(k_record_magic) - 1);
        append_u32(record, k_record_version);
        append_u32(record, k_record_header_size);
        append_u32(record, static_cast<uint32_t>(total));
        append_u32(record, static_cast<uint32_t>(identity.user_sid.size()));
        append_u32(record, static_cast<uint32_t>(intent.size()));
        append_u32(record, static_cast<uint32_t>(payload.size()));
        append_bytes(record, operation_id.bytes, sizeof(operation_id.bytes));
        append_bytes(record, request_key.client_id.bytes,
                     sizeof(request_key.client_id.bytes));
        append_bytes(record, request_key.request_id.bytes,
                     sizeof(request_key.request_id.bytes));
        append_bytes(record, persistent_mount_id.bytes,
                     sizeof(persistent_mount_id.bytes));
        append_u64(record, expected_catalog_revision);
        append_u32(record, 0);
        if (record->size() != k_record_header_size ||
            !append_bytes(record, identity.user_sid.data(), identity.user_sid.size()) ||
            !append_bytes(record, intent) || !append_bytes(record, payload)) {
            return false;
        }
        uint8_t digest[k_digest_size]{};
        if (!append_digest(record->data(), record->size(), digest) ||
            !append_bytes(record, digest, sizeof(digest))) return false;
    } catch (...) {
        return false;
    }
    return record->size() == total;
}

bool decode_record(const UserSessionIdentity &identity,
                   const fastfs_runtime_id &expected_operation_id,
                   const std::vector<uint8_t> &record,
                   CallerMountOutboxEntry *entry)
{
    if (entry == nullptr || record.size() < k_record_header_size + k_digest_size ||
        !constant_time_equal(record.data(),
                             reinterpret_cast<const uint8_t *>(k_record_magic), 8)) {
        return false;
    }
    uint32_t version = 0, header_size = 0, total_size = 0;
    uint32_t sid_size = 0, intent_size = 0, payload_size = 0, reserved = 0;
    uint64_t expected_catalog_revision = 0;
    if (!read_u32(record, 8, &version) || !read_u32(record, 12, &header_size) ||
        !read_u32(record, 16, &total_size) || !read_u32(record, 20, &sid_size) ||
        !read_u32(record, 24, &intent_size) || !read_u32(record, 28, &payload_size) ||
        !read_u64(record, 96, &expected_catalog_revision) ||
        !read_u32(record, 104, &reserved) || version != k_record_version ||
        header_size != k_record_header_size || total_size != record.size() ||
        reserved != 0 || sid_size != identity.user_sid.size() ||
        expected_catalog_revision != 0 ||
        intent_size == 0 || intent_size > k_max_intent_size ||
        payload_size < sizeof(fastfs_manager_mount_request) ||
        payload_size > k_max_payload_size) return false;

    const size_t expected_size = static_cast<size_t>(header_size) + sid_size +
        intent_size + payload_size + k_digest_size;
    if (expected_size != record.size()) return false;
    fastfs_runtime_id operation_id{};
    fastfs_runtime_id_init(&operation_id);
    std::memcpy(operation_id.bytes, record.data() + 32, sizeof(operation_id.bytes));
    if (!fastfs_runtime_id_equal(&operation_id, &expected_operation_id)) return false;
    const size_t sid_offset = header_size;
    if (!constant_time_equal(record.data() + sid_offset,
                             identity.user_sid.data(), sid_size)) return false;

    const size_t intent_offset = sid_offset + sid_size;
    const size_t payload_offset = intent_offset + intent_size;
    const size_t digest_offset = payload_offset + payload_size;
    uint8_t digest[k_digest_size]{};
    if (!append_digest(record.data(), digest_offset, digest) ||
        !constant_time_equal(digest, record.data() + digest_offset,
                             k_digest_size)) return false;

    CallerMountOutboxEntry decoded{};
    decoded.operation_id = operation_id;
    decoded.request_key.struct_size =
        static_cast<uint32_t>(sizeof(decoded.request_key));
    decoded.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    fastfs_runtime_id_init(&decoded.request_key.client_id);
    fastfs_runtime_id_init(&decoded.request_key.request_id);
    fastfs_runtime_id_init(&decoded.persistent_mount_id);
    std::memcpy(decoded.request_key.client_id.bytes, record.data() + 48,
                sizeof(decoded.request_key.client_id.bytes));
    std::memcpy(decoded.request_key.request_id.bytes, record.data() + 64,
                sizeof(decoded.request_key.request_id.bytes));
    std::memcpy(decoded.persistent_mount_id.bytes, record.data() + 80,
                sizeof(decoded.persistent_mount_id.bytes));
    if (!fastfs_request_key_is_valid(&decoded.request_key) ||
        fastfs_runtime_id_is_zero(&decoded.request_key.client_id) ||
        fastfs_runtime_id_is_zero(&decoded.request_key.request_id) ||
        fastfs_runtime_id_is_zero(&decoded.persistent_mount_id)) return false;
    decoded.expected_catalog_revision = expected_catalog_revision;
    try {
        decoded.immutable_intent.assign(record.begin() + intent_offset,
                                        record.begin() + payload_offset);
        decoded.mount_payload.assign(record.begin() + payload_offset,
                                     record.begin() + digest_offset);
    } catch (...) {
        return false;
    }
    if (!validate_payload(decoded.request_key, decoded.immutable_intent,
                          decoded.mount_payload,
                          &decoded.persistent_mount_id)) return false;
    *entry = std::move(decoded);
    return true;
}

bool write_all(HANDLE file, const uint8_t *bytes, size_t size)
{
    if (file == INVALID_HANDLE_VALUE || (bytes == nullptr && size != 0)) return false;
    size_t offset = 0;
    while (offset < size) {
        const DWORD request = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(file, bytes + offset, request, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

} // namespace

bool parse_caller_mount_operation_id(const std::string &text,
                                    fastfs_runtime_id *operation_id,
                                    std::string *error)
{
    if (operation_id == nullptr || text.size() != 32) {
        set_error(error, "operation ID 必须是 32 位十六进制字符");
        return false;
    }
    fastfs_runtime_id parsed{};
    fastfs_runtime_id_init(&parsed);
    const auto nibble = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        return -1;
    };
    for (size_t index = 0; index < sizeof(parsed.bytes); ++index) {
        const int high = nibble(text[index * 2]);
        const int low = nibble(text[index * 2 + 1]);
        if (high < 0 || low < 0) {
            set_error(error, "operation ID 包含非十六进制字符");
            return false;
        }
        parsed.bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    if (fastfs_runtime_id_is_zero(&parsed)) {
        set_error(error, "operation ID 不能为零");
        return false;
    }
    *operation_id = parsed;
    return true;
}

std::string caller_mount_operation_id_hex(
    const fastfs_runtime_id &operation_id)
{
    static constexpr char digits[] = "0123456789abcdef";
    if (!fastfs_runtime_id_is_valid(&operation_id) ||
        fastfs_runtime_id_is_zero(&operation_id)) return {};
    std::string text;
    text.reserve(sizeof(operation_id.bytes) * 2);
    for (uint8_t byte : operation_id.bytes) {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 0x0f]);
    }
    return text;
}

bool load_caller_mount_outbox(const ManagerRuntimePaths &paths,
                              const UserSessionIdentity &identity,
                              const fastfs_runtime_id &operation_id,
                              CallerMountOutboxEntry *entry,
                              std::string *error)
{
    if (entry == nullptr || !fastfs_runtime_id_is_valid(&operation_id) ||
        fastfs_runtime_id_is_zero(&operation_id) || !identity.is_valid()) {
        set_error(error, "caller outbox load 参数无效");
        return false;
    }
    std::wstring directory;
    /* STATUS is read-only: missing runtime/outbox directories remain missing. */
    if (!open_existing_outbox_directory(paths, identity, &directory, error)) {
        return false;
    }
    const std::string operation_hex = caller_mount_operation_id_hex(operation_id);
    const std::wstring operation_wide(operation_hex.begin(), operation_hex.end());
    const std::wstring path = directory + L"\\" + operation_wide + L".fmo";
    HANDLE raw = INVALID_HANDLE_VALUE;
    DWORD platform_error = ERROR_SUCCESS;
    if (!open_checked(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr, identity,
                      false, &raw, &platform_error, false)) {
        set_win_error(error, "caller outbox 记录不存在或安全校验失败",
                      platform_error);
        return false;
    }
    ScopedHandle file(raw);
    LARGE_INTEGER size{};
    const size_t maximum = k_record_header_size + SECURITY_MAX_SID_SIZE +
        k_max_intent_size + k_max_payload_size + k_digest_size;
    if (GetFileSizeEx(file.value, &size) == FALSE || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > maximum) {
        set_error(error, "caller outbox 记录大小无效");
        return false;
    }
    std::vector<uint8_t> record;
    try { record.resize(static_cast<size_t>(size.QuadPart)); }
    catch (...) {
        set_error(error, "无法分配 caller outbox 记录缓冲区");
        return false;
    }
    size_t offset = 0;
    while (offset < record.size()) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(record.size() - offset, MAXDWORD));
        DWORD read = 0;
        if (ReadFile(file.value, record.data() + offset, requested, &read,
                     nullptr) == FALSE || read == 0) {
            set_error(error, "caller outbox 记录读取失败");
            return false;
        }
        offset += read;
    }
    if (!decode_record(identity, operation_id, record, entry)) {
        set_error(error, "caller outbox 记录损坏、SID 不匹配或 schema 不受支持");
        return false;
    }
    return true;
}

bool scan_caller_mount_controls(
    const ManagerRuntimePaths &paths, const UserSessionIdentity &identity,
    std::vector<CallerMountControl> *out, std::string *error, size_t limit)
{
    if (out == nullptr) return false;
    out->clear();
    if (!paths_are_derived(paths) || !identity.is_valid() ||
        limit == 0 || limit > FASTFS_MANAGER_MAX_MOUNTS) {
        set_error(error, "caller 控制索引参数无效");
        return false;
    }
    HANDLE root_handle = INVALID_HANDLE_VALUE;
    DWORD platform_error = ERROR_SUCCESS;
    if (!open_existing_owned_directory(paths.root, identity, &root_handle, &platform_error)) {
        set_win_error(error, "caller 控制索引 runtime 根不安全", platform_error);
        return false;
    }
    ScopedHandle root(root_handle);
    const auto path = outbox_directory(paths);
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) return true;
        set_win_error(error, "caller 控制索引目录不可读", code);
        return false;
    }
    std::wstring directory;
    if (!open_existing_outbox_directory(paths, identity, &directory, error)) return false;
    HANDLE outbox_handle = INVALID_HANDLE_VALUE;
    if (!open_checked(directory, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr, identity, true,
            &outbox_handle, &platform_error, false)) return false;
    ScopedHandle outbox(outbox_handle);
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW((directory + L"\\*.fmo").c_str(), &data);
    ScopedFind enumeration(find);
    if (find == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return true;
        set_error(error, "caller 控制索引枚举失败");
        return false;
    }
    std::vector<CallerMountControl> controls;
    bool ok = true;
    do {
        const std::wstring name(data.cFileName);
        if (controls.size() >= limit || name.size() != 36 ||
            (data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            set_error(error, "caller 控制索引超容量或记录类型/名称无效");
            ok = false;
            break;
        }
        std::string operation_text;
        for (size_t index = 0; index < 32; ++index) {
            if (name[index] > 0x7f) { ok = false; break; }
            operation_text.push_back(static_cast<char>(name[index]));
        }
        fastfs_runtime_id operation{};
        CallerMountOutboxEntry entry;
        if (!ok || !parse_caller_mount_operation_id(operation_text, &operation, error) ||
            !load_caller_mount_outbox(paths, identity, operation, &entry, error)) {
            ok = false;
            break;
        }
        const auto previous = std::find_if(controls.begin(), controls.end(),
            [&entry](const auto &item) { return fastfs_runtime_id_equal(&item.mount_id,
                                                        &entry.persistent_mount_id); });
        if (previous != controls.end()) {
            set_error(error, "caller 控制索引存在重复 mount 身份");
            ok = false;
            break;
        }
        controls.push_back({entry.persistent_mount_id, entry.request_key});
    } while (FindNextFileW(find, &data));
    const DWORD enumeration_error = GetLastError();
    if (!ok || enumeration_error != ERROR_NO_MORE_FILES) return false;
    *out = std::move(controls);
    return true;
}

bool load_caller_mount_outbox_by_mount_id(
    const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity,
    const fastfs_mount_id &persistent_mount_id,
    CallerMountOutboxEntry *entry,
    std::string *error)
{
    if (entry != nullptr) *entry = CallerMountOutboxEntry{};
    if (entry == nullptr || !identity.is_valid() ||
        !fastfs_runtime_id_is_valid(&persistent_mount_id) ||
        fastfs_runtime_id_is_zero(&persistent_mount_id)) {
        set_error(error, "caller outbox mount ID 查找参数无效");
        return false;
    }

    std::wstring directory;
    if (!open_existing_outbox_directory(paths, identity, &directory, error)) {
        return false;
    }
    const std::wstring pattern = directory + L"\\*.fmo";
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW(pattern.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) {
        set_win_error(error, "caller outbox 目录不可枚举", GetLastError());
        return false;
    }

    bool found = false;
    size_t inspected = 0;
    bool ok = true;
    do {
        const std::wstring name(data.cFileName);
        const bool candidate = name.size() == 36 &&
            name.compare(32, 4, L".fmo") == 0;
        if (!candidate) continue;
        if (++inspected > 4096) {
            set_error(error, "caller outbox 记录数量超过只读查找上限");
            ok = false;
            break;
        }
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            set_error(error, "caller outbox 记录不是安全普通文件");
            ok = false;
            break;
        }

        std::string operation_text;
        operation_text.reserve(32);
        for (size_t index = 0; index != 32; ++index) {
            const wchar_t value = name[index];
            if (value > 0x7f) {
                ok = false;
                break;
            }
            operation_text.push_back(static_cast<char>(value));
        }
        if (!ok) {
            set_error(error, "caller outbox operation 文件名不是 ASCII");
            break;
        }
        fastfs_runtime_id operation_id{};
        if (!parse_caller_mount_operation_id(operation_text,
                                              &operation_id, nullptr)) {
            set_error(error, "caller outbox operation 文件名无效");
            ok = false;
            break;
        }

        CallerMountOutboxEntry candidate_entry{};
        if (!load_caller_mount_outbox(paths, identity, operation_id,
                                      &candidate_entry, error)) {
            ok = false;
            break;
        }
        if (!fastfs_runtime_id_equal(&candidate_entry.persistent_mount_id,
                                     &persistent_mount_id)) {
            continue;
        }
        if (found) {
            set_error(error, "caller outbox mount ID 对应多个 operation");
            ok = false;
            break;
        }
        *entry = std::move(candidate_entry);
        found = true;
    } while (FindNextFileW(find, &data) != FALSE);

    const DWORD enumeration_error = GetLastError();
    FindClose(find);
    if (!ok) return false;
    if (enumeration_error != ERROR_NO_MORE_FILES) {
        set_win_error(error, "caller outbox 目录枚举失败", enumeration_error);
        return false;
    }
    if (!found) {
        set_error(error, "caller outbox 中不存在该 persistent mount ID");
        return false;
    }
    return true;
}

CallerMountOutboxPrepareStatus prepare_caller_mount_outbox(
    const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity,
    const fastfs_runtime_id &operation_id,
    const fastfs_request_key &proposed_request_key,
    const std::vector<uint8_t> &immutable_intent,
    const std::vector<uint8_t> &mount_payload,
    CallerMountOutboxEntry *entry,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (entry != nullptr) *entry = CallerMountOutboxEntry{};
    if (entry == nullptr || !fastfs_runtime_id_is_valid(&operation_id) ||
        fastfs_runtime_id_is_zero(&operation_id) || !identity.is_valid() ||
        !validate_payload(proposed_request_key, immutable_intent, mount_payload,
                          nullptr, true)) {
        set_error(error, "caller outbox prepare 参数或 persistent MOUNT payload 无效");
        return CallerMountOutboxPrepareStatus::Failed;
    }
    std::wstring directory;
    if (!ensure_outbox_directory(paths, identity, &directory, error)) {
        return CallerMountOutboxPrepareStatus::Failed;
    }
    const std::string operation_hex = caller_mount_operation_id_hex(operation_id);
    const std::wstring operation_wide(operation_hex.begin(), operation_hex.end());
    const std::wstring lock_path = directory + L"\\" + operation_wide + L".lock";
    SECURITY_ATTRIBUTES attributes{};
    ScopedDescriptor descriptor;
    DWORD platform_error = ERROR_SUCCESS;
    if (!build_outbox_security_attributes(identity, &attributes,
                                        &descriptor.value, &platform_error)) {
        set_win_error(error, "无法构造 caller outbox lock ACL", platform_error);
        return CallerMountOutboxPrepareStatus::Failed;
    }
    HANDLE lock_raw = INVALID_HANDLE_VALUE;
    const ULONGLONG deadline = GetTickCount64() + k_lock_wait_ms;
    do {
        if (open_checked(lock_path, GENERIC_READ | GENERIC_WRITE, 0,
                         OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, &attributes,
                         identity, false, &lock_raw, &platform_error)) break;
        if (platform_error != ERROR_SHARING_VIOLATION &&
            platform_error != ERROR_LOCK_VIOLATION) {
            set_win_error(error, "caller outbox lock 安全校验或打开失败",
                          platform_error);
            return CallerMountOutboxPrepareStatus::Failed;
        }
        if (GetTickCount64() >= deadline) {
            set_error(error, "caller outbox operation 正被其他进程占用");
            return CallerMountOutboxPrepareStatus::Failed;
        }
        Sleep(10);
    } while (true);
    ScopedHandle lock(lock_raw);

    CallerMountOutboxEntry existing{};
    std::string load_error;
    if (load_caller_mount_outbox(paths, identity, operation_id,
                                 &existing, &load_error)) {
        if (existing.immutable_intent != immutable_intent) {
            *entry = std::move(existing);
            set_error(error, "operation ID 已绑定不同的不可变 MOUNT intent");
            return CallerMountOutboxPrepareStatus::Conflict;
        }
        *entry = std::move(existing);
        return CallerMountOutboxPrepareStatus::Replayed;
    }
    const std::wstring record_path = directory + L"\\" + operation_wide + L".fmo";
    const DWORD record_attributes = GetFileAttributesW(record_path.c_str());
    if (record_attributes != INVALID_FILE_ATTRIBUTES) {
        set_error(error, load_error.empty()
            ? "caller outbox 已有记录但无法安全读取"
            : load_error.c_str());
        return CallerMountOutboxPrepareStatus::Failed;
    }
    if (GetLastError() != ERROR_FILE_NOT_FOUND && GetLastError() != ERROR_PATH_NOT_FOUND) {
        set_win_error(error, "caller outbox 记录路径检查失败", GetLastError());
        return CallerMountOutboxPrepareStatus::Failed;
    }

    std::vector<uint8_t> record;
    fastfs_mount_id persistent_mount_id{};
    fastfs_runtime_id_init(&persistent_mount_id);
    if (BCryptGenRandom(nullptr, persistent_mount_id.bytes,
                        static_cast<ULONG>(sizeof(persistent_mount_id.bytes)),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0 ||
        fastfs_runtime_id_is_zero(&persistent_mount_id) ||
        fastfs_runtime_id_equal(&persistent_mount_id, &operation_id) ||
        fastfs_runtime_id_equal(&persistent_mount_id,
                                &proposed_request_key.client_id) ||
        fastfs_runtime_id_equal(&persistent_mount_id,
                                &proposed_request_key.request_id)) {
        set_win_error(error, "无法生成独立 persistent mount ID", GetLastError());
        return CallerMountOutboxPrepareStatus::Failed;
    }
    std::vector<uint8_t> published_payload;
    try { published_payload = mount_payload; }
    catch (...) {
        set_error(error, "无法复制 caller MOUNT payload");
        return CallerMountOutboxPrepareStatus::Failed;
    }
    std::memcpy(published_payload.data() +
                    offsetof(fastfs_manager_mount_request, persistent_mount_id),
                &persistent_mount_id,
                sizeof(persistent_mount_id));
    if (!validate_payload(proposed_request_key, immutable_intent,
                          published_payload, &persistent_mount_id)) {
        set_error(error, "caller outbox 注入稳定 mount ID 后 payload 无效");
        return CallerMountOutboxPrepareStatus::Failed;
    }
    if (!build_record(identity, operation_id, proposed_request_key,
                      persistent_mount_id, 0, immutable_intent,
                      published_payload, &record)) {
        set_error(error, "caller outbox record 编码失败");
        return CallerMountOutboxPrepareStatus::Failed;
    }
    fastfs_runtime_id temporary_id{};
    fastfs_runtime_id_init(&temporary_id);
    if (BCryptGenRandom(nullptr, temporary_id.bytes,
                        static_cast<ULONG>(sizeof(temporary_id.bytes)),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0 ||
        fastfs_runtime_id_is_zero(&temporary_id)) {
        set_win_error(error, "无法生成 caller outbox 临时文件 ID", GetLastError());
        return CallerMountOutboxPrepareStatus::Failed;
    }
    const std::string temporary_hex = caller_mount_operation_id_hex(temporary_id);
    const std::wstring temporary_wide(temporary_hex.begin(), temporary_hex.end());
    const std::wstring temporary_path = directory + L"\\." + operation_wide +
        L".tmp-" + temporary_wide;
    HANDLE temporary_raw = INVALID_HANDLE_VALUE;
    if (!open_checked(temporary_path, GENERIC_WRITE, 0, CREATE_NEW,
                      FILE_ATTRIBUTE_NORMAL, &attributes, identity, false,
                      &temporary_raw, &platform_error)) {
        set_win_error(error, "caller outbox 临时文件创建/安全校验失败",
                      platform_error);
        return CallerMountOutboxPrepareStatus::Failed;
    }
    ScopedHandle temporary(temporary_raw);
    if (!write_all(temporary.value, record.data(), record.size()) ||
        FlushFileBuffers(temporary.value) == FALSE ||
        !validate_security(temporary.value, identity, false)) {
        set_win_error(error, "caller outbox 临时记录写入、flush 或 ACL 复核失败",
                      GetLastError());
        return CallerMountOutboxPrepareStatus::Failed;
    }
    temporary.value = INVALID_HANDLE_VALUE;
    CloseHandle(temporary_raw);
    if (MoveFileExW(temporary_path.c_str(), record_path.c_str(),
                    MOVEFILE_WRITE_THROUGH) == FALSE) {
        const DWORD move_error = GetLastError();
        CallerMountOutboxEntry after_uncertain{};
        if (load_caller_mount_outbox(paths, identity, operation_id,
                                     &after_uncertain, nullptr) &&
            after_uncertain.immutable_intent == immutable_intent) {
            *entry = std::move(after_uncertain);
            return CallerMountOutboxPrepareStatus::Replayed;
        }
        set_win_error(error, "caller outbox 原子发布失败；保留 operation ID 后可安全重试",
                      move_error);
        return CallerMountOutboxPrepareStatus::Failed;
    }
    CallerMountOutboxEntry published{};
    if (!load_caller_mount_outbox(paths, identity, operation_id,
                                 &published, error) ||
        published.immutable_intent != immutable_intent ||
        !fastfs_request_key_equal(&published.request_key, &proposed_request_key) ||
        published.mount_payload != published_payload) {
        set_error(error, "caller outbox 发布后 read-back 校验失败；请用同一 operation ID 重试");
        return CallerMountOutboxPrepareStatus::Failed;
    }
    *entry = std::move(published);
    return CallerMountOutboxPrepareStatus::Created;
}

CallerMountOutboxPrepareStatus prepare_caller_persistent_mount_outbox(
    const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity,
    const fastfs_runtime_id &operation_id,
    const fastfs_runtime_id &client_id,
    const std::string &source_utf8,
    const std::string &mount_point_utf8,
    fastfs_runtime_capabilities_t required_capabilities,
    CallerMountOutboxEntry *entry,
    std::string *error,
    uint64_t extra_mount_flags)
{
    if (error != nullptr) error->clear();
    if (entry != nullptr) *entry = CallerMountOutboxEntry{};
    if (entry == nullptr || !identity.is_valid() ||
        !fastfs_runtime_id_is_valid(&operation_id) ||
        fastfs_runtime_id_is_zero(&operation_id) ||
        !fastfs_runtime_id_is_valid(&client_id) ||
        fastfs_runtime_id_is_zero(&client_id) ||
        !valid_utf8_path(source_utf8) ||
        !valid_utf8_path(mount_point_utf8)) {
        set_error(error, "persistent caller MOUNT intent input is invalid");
        return CallerMountOutboxPrepareStatus::Failed;
    }

    fastfs_manager_mount_request request;
    fastfs_manager_mount_request_init(&request);
    request.request_key.client_id = client_id;
    if (!random_request_id(&request.request_key.request_id)) {
        set_win_error(error, "无法生成 caller MOUNT request ID", GetLastError());
        return CallerMountOutboxPrepareStatus::Failed;
    }
    request.frontend =
        (required_capabilities & FASTFS_RUNTIME_CAP_PROCESS_PLAN) != 0
            ? FASTFS_FRONTEND_PROJFS
            : fastfs::worker::resolve_configured_default_frontend_id(false);
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    // FA10 第 2 票：产品固定 READ_ONLY；调用方只能追加 per-mount 策略位。
    request.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
        (extra_mount_flags & FASTFS_MOUNT_FLAG_REPARSE_POLICY_MASK);
    request.required_capabilities = required_capabilities;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    const size_t source_offset = sizeof(request);
    if (source_utf8.size() > FASTFS_MANAGER_MAX_PAYLOAD - source_offset ||
        mount_point_utf8.size() > FASTFS_MANAGER_MAX_PAYLOAD - source_offset -
                                      source_utf8.size()) {
        set_error(error, "persistent caller MOUNT path payload is too large");
        return CallerMountOutboxPrepareStatus::Failed;
    }
    const size_t mount_offset = source_offset + source_utf8.size();
    fastfs_wire_span_init(&request.source, source_offset, source_utf8.size());
    fastfs_wire_span_init(&request.mount_point, mount_offset,
                          mount_point_utf8.size());

    std::vector<uint8_t> candidate_payload;
    std::vector<uint8_t> immutable_intent;
    try {
        candidate_payload.assign(mount_offset + mount_point_utf8.size(), 0);
        std::memcpy(candidate_payload.data(), &request, sizeof(request));
        std::memcpy(candidate_payload.data() + source_offset,
                    source_utf8.data(), source_utf8.size());
        std::memcpy(candidate_payload.data() + mount_offset,
                    mount_point_utf8.data(), mount_point_utf8.size());
        immutable_intent = candidate_payload;
    } catch (...) {
        set_error(error, "cannot allocate persistent caller MOUNT intent");
        return CallerMountOutboxPrepareStatus::Failed;
    }
    const size_t key_offset = offsetof(fastfs_manager_mount_request, request_key);
    std::memset(immutable_intent.data() + key_offset +
                    offsetof(fastfs_request_key, client_id),
                0, sizeof(request.request_key.client_id));
    std::memset(immutable_intent.data() + key_offset +
                    offsetof(fastfs_request_key, request_id),
                0, sizeof(request.request_key.request_id));
    std::memset(immutable_intent.data() +
                    offsetof(fastfs_manager_mount_request,
                             persistent_mount_id),
                0, sizeof(request.persistent_mount_id));

    return prepare_caller_mount_outbox(
        paths, identity, operation_id, request.request_key, immutable_intent,
        candidate_payload, entry, error);
}

} // namespace fastfs::manager
