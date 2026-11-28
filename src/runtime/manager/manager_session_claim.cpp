#include "manager_session_claim.h"

#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <vector>

namespace fastfs::manager {
namespace {

constexpr uint32_t k_claim_magic = UINT32_C(0x31434c4d); /* "MCL1" */
constexpr uint32_t k_claim_schema_version = 1;
constexpr size_t k_user_sid_capacity = 184;
constexpr size_t k_max_claim_bytes = 4096;

#pragma pack(push, 1)
struct ManagerSessionClaimDisk final {
    uint32_t magic = k_claim_magic;
    uint32_t schema_version = k_claim_schema_version;
    uint32_t struct_size = sizeof(ManagerSessionClaimDisk);
    uint32_t reserved = 0;
    fastfs_manager_id manager_id{};
    uint32_t manager_process_id = 0;
    uint32_t session_id = 0;
    uint64_t manager_process_creation_time = 0;
    char user_sid[k_user_sid_capacity]{};
    fastfs_mount_id mount_id{};
    fastfs_worker_id worker_id{};
    uint32_t worker_process_id = 0;
    uint32_t reserved2 = 0;
    uint64_t worker_process_creation_time = 0;
    uint64_t service_epoch = 0;
    fastfs_runtime_id lease_id{};
};
#pragma pack(pop)

static_assert(sizeof(ManagerSessionClaimDisk) < k_max_claim_bytes,
              "claim marker must remain bounded");

void set_result(fastfs_status_t status,
                const char *message,
                fastfs_status_t *out_status,
                std::string *error)
{
    if (out_status != nullptr) *out_status = status;
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

bool directory_is_safe(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    HANDLE directory = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool valid = GetFileInformationByHandle(directory, &info) != FALSE &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(directory);
    return valid;
}

bool absolute_safe_path(const std::wstring &path)
{
    return path.size() >= 3 && path.size() < 32000 &&
           ((path[0] >= L'A' && path[0] <= L'Z') ||
            (path[0] >= L'a' && path[0] <= L'z')) &&
           path[1] == L':' && (path[2] == L'\\' || path[2] == L'/') &&
           path.find(L"..") == std::wstring::npos;
}

bool random_id(fastfs_runtime_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    return BCryptGenRandom(nullptr,
                           out->bytes,
                           static_cast<ULONG>(sizeof(out->bytes)),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(out);
}

uint64_t current_process_creation_time()
{
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (GetProcessTimes(GetCurrentProcess(), &creation, &exit_time,
                        &kernel_time, &user_time) == FALSE) return 0;
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    return value.QuadPart;
}

bool ascii_sid(const std::wstring &value, std::string *out)
{
    if (out == nullptr || value.empty() || value.size() >= k_user_sid_capacity) {
        return false;
    }
    std::string converted;
    converted.reserve(value.size());
    for (const wchar_t character : value) {
        if ((character < L'0' || character > L'9') &&
            character != L'S' && character != L'-') return false;
        converted.push_back(static_cast<char>(character));
    }
    if (converted.rfind("S-", 0) != 0) return false;
    *out = std::move(converted);
    return true;
}

bool write_all(HANDLE file, const void *data, size_t size)
{
    if (file == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) {
        return false;
    }
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(file, bytes + offset, requested, &written, nullptr) == FALSE ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE file, void *data, size_t size)
{
    if (file == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) {
        return false;
    }
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(file, bytes + offset, requested, &received, nullptr) == FALSE ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool disk_to_record(const ManagerSessionClaimDisk &disk,
                    ManagerSessionClaimRecord *out)
{
    if (out == nullptr || disk.magic != k_claim_magic ||
        disk.schema_version != k_claim_schema_version ||
        disk.struct_size != sizeof(disk) || disk.reserved != 0 ||
        disk.reserved2 != 0 || disk.manager_process_id == 0 ||
        disk.manager_process_creation_time == 0 || disk.session_id == UINT32_MAX ||
        disk.worker_process_id == 0 || disk.worker_process_creation_time == 0 ||
        disk.service_epoch == 0 ||
        !fastfs_runtime_id_is_valid(&disk.manager_id) ||
        fastfs_runtime_id_is_zero(&disk.manager_id) ||
        !fastfs_runtime_id_is_valid(&disk.mount_id) ||
        fastfs_runtime_id_is_zero(&disk.mount_id) ||
        !fastfs_runtime_id_is_valid(&disk.worker_id) ||
        fastfs_runtime_id_is_zero(&disk.worker_id) ||
        fastfs_runtime_id_equal(&disk.mount_id, &disk.worker_id) ||
        !fastfs_runtime_id_is_valid(&disk.lease_id) ||
        fastfs_runtime_id_is_zero(&disk.lease_id)) {
        return false;
    }
    const size_t sid_length = strnlen(disk.user_sid, k_user_sid_capacity);
    if (sid_length == 0 || sid_length >= k_user_sid_capacity ||
        disk.user_sid[sid_length] != '\0') return false;
    for (size_t index = 0; index != sid_length; ++index) {
        const char value = disk.user_sid[index];
        if ((value < '0' || value > '9') && value != 'S' && value != '-') {
            return false;
        }
    }
    ManagerSessionClaimRecord record;
    record.schema_version = disk.schema_version;
    record.manager_id = disk.manager_id;
    record.manager_process_id = disk.manager_process_id;
    record.manager_process_creation_time = disk.manager_process_creation_time;
    record.user_sid.assign(disk.user_sid, sid_length);
    record.session_id = disk.session_id;
    record.mount_id = disk.mount_id;
    record.worker_id = disk.worker_id;
    record.worker_process_id = disk.worker_process_id;
    record.worker_process_creation_time = disk.worker_process_creation_time;
    record.service_epoch = disk.service_epoch;
    record.lease_id = disk.lease_id;
    *out = std::move(record);
    return out->is_valid();
}

} // namespace

bool ManagerSessionClaimRecord::is_valid() const noexcept
{
    return schema_version == k_claim_schema_version &&
           fastfs_runtime_id_is_valid(&manager_id) &&
           !fastfs_runtime_id_is_zero(&manager_id) &&
           manager_process_id != 0 && manager_process_creation_time != 0 &&
           user_sid.rfind("S-", 0) == 0 &&
           session_id != static_cast<DWORD>(-1) &&
           fastfs_runtime_id_is_valid(&mount_id) &&
           !fastfs_runtime_id_is_zero(&mount_id) &&
           fastfs_runtime_id_is_valid(&worker_id) &&
           !fastfs_runtime_id_is_zero(&worker_id) &&
           !fastfs_runtime_id_equal(&mount_id, &worker_id) &&
           worker_process_id != 0 && worker_process_creation_time != 0 &&
           service_epoch != 0 && fastfs_runtime_id_is_valid(&lease_id) &&
           !fastfs_runtime_id_is_zero(&lease_id);
}

std::wstring manager_session_claim_path(const std::wstring &session_root)
{
    if (!absolute_safe_path(session_root)) return {};
    return session_root + L"\\manager.claim.v1";
}

bool read_manager_session_claim(const std::wstring &path,
                                ManagerSessionClaimRecord *out,
                                fastfs_status_t *status,
                                std::string *error)
{
    if (out == nullptr || !absolute_safe_path(path)) {
        set_result(FASTFS_STATUS_INVALID_ARGUMENT,
                   "claim marker path is invalid", status, error);
        return false;
    }
    *out = ManagerSessionClaimRecord{};
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        set_result(GetLastError() == ERROR_FILE_NOT_FOUND
                       ? FASTFS_STATUS_NOT_FOUND : FASTFS_STATUS_IO,
                   "claim marker is unavailable", status, error);
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "claim marker is a reparse point or directory", status, error);
        return false;
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        set_result(GetLastError() == ERROR_FILE_NOT_FOUND
                       ? FASTFS_STATUS_NOT_FOUND : FASTFS_STATUS_IO,
                   "claim marker cannot be opened", status, error);
        return false;
    }
    LARGE_INTEGER size{};
    const bool size_ok = GetFileSizeEx(file, &size) != FALSE &&
                         size.QuadPart == sizeof(ManagerSessionClaimDisk) &&
                         size.QuadPart <= static_cast<LONGLONG>(k_max_claim_bytes);
    ManagerSessionClaimDisk disk{};
    const bool read_ok = size_ok && read_all(file, &disk, sizeof(disk));
    CloseHandle(file);
    if (!read_ok || !disk_to_record(disk, out)) {
        set_result(FASTFS_STATUS_PROTOCOL,
                   "claim marker schema or facts are invalid", status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

ManagerSessionClaim::~ManagerSessionClaim()
{
    release();
}

bool ManagerSessionClaim::acquire(
    const std::wstring &session_root,
    const UserSessionIdentity &identity,
    const fastfs_manager_id &manager_id,
    const fastfs_mount_id &mount_id,
    const fastfs_worker_id &worker_id,
    DWORD worker_process_id,
    uint64_t worker_process_creation_time,
    uint64_t service_epoch,
    fastfs_status_t *status,
    std::string *error)
{
    if (active() || !identity.is_valid() || !fastfs_runtime_id_is_valid(&manager_id) ||
        fastfs_runtime_id_is_zero(&manager_id) ||
        !fastfs_runtime_id_is_valid(&mount_id) || fastfs_runtime_id_is_zero(&mount_id) ||
        !fastfs_runtime_id_is_valid(&worker_id) || fastfs_runtime_id_is_zero(&worker_id) ||
        fastfs_runtime_id_equal(&mount_id, &worker_id) || worker_process_id == 0 ||
        worker_process_creation_time == 0 || service_epoch == 0 ||
        !directory_is_safe(session_root)) {
        set_result(active() ? FASTFS_STATUS_BUSY : FASTFS_STATUS_INVALID_ARGUMENT,
                   "claim acquire arguments or session identity are invalid",
                   status, error);
        return false;
    }
    const std::wstring path = manager_session_claim_path(session_root);
    std::string sid;
    if (path.empty() || !ascii_sid(identity.user_sid_text, &sid)) {
        set_result(FASTFS_STATUS_INVALID_DATA,
                   "claim owner SID or path is invalid", status, error);
        return false;
    }
    const DWORD existing = GetFileAttributesW(path.c_str());
    if (existing != INVALID_FILE_ATTRIBUTES &&
        (existing & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "claim marker reparse point rejected", status, error);
        return false;
    }

    SECURITY_ATTRIBUTES attributes{};
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    DWORD security_error = ERROR_SUCCESS;
    if (!build_user_security_attributes(identity, &attributes, &descriptor,
                                        &security_error)) {
        set_result(FASTFS_STATUS_ACCESS_DENIED,
                   "claim marker ACL construction failed", status, error);
        return false;
    }
    SetLastError(ERROR_SUCCESS);
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        &attributes,
        CREATE_NEW,
        FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT |
            FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_WRITE_THROUGH,
        nullptr);
    const DWORD create_error = GetLastError();
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE) {
        set_result(create_error == ERROR_FILE_EXISTS ||
                       create_error == ERROR_ALREADY_EXISTS
                       ? FASTFS_STATUS_ALREADY_EXISTS
                       : (create_error == ERROR_ACCESS_DENIED
                          ? FASTFS_STATUS_ACCESS_DENIED : FASTFS_STATUS_IO),
                   "claim marker is already owned or cannot be created",
                   status, error);
        return false;
    }

    ManagerSessionClaimDisk disk;
    disk.manager_id = manager_id;
    disk.manager_process_id = GetCurrentProcessId();
    disk.session_id = identity.session_id;
    disk.manager_process_creation_time = current_process_creation_time();
    disk.mount_id = mount_id;
    disk.worker_id = worker_id;
    disk.worker_process_id = worker_process_id;
    disk.worker_process_creation_time = worker_process_creation_time;
    disk.service_epoch = service_epoch;
    std::copy(sid.begin(), sid.end(), disk.user_sid);
    if (disk.manager_process_creation_time == 0 || !random_id(&disk.lease_id) ||
        !write_all(file, &disk, sizeof(disk)) ||
        FlushFileBuffers(file) == FALSE) {
        CloseHandle(file); /* DELETE_ON_CLOSE：失败不会留下可接管残留。 */
        set_result(FASTFS_STATUS_IO,
                   "claim marker publish failed", status, error);
        return false;
    }
    handle_ = file;
    path_ = path;
    if (!disk_to_record(disk, &record_)) {
        release();
        set_result(FASTFS_STATUS_INTERNAL,
                   "claim marker self-validation failed", status, error);
        return false;
    }
    set_result(FASTFS_STATUS_OK, "", status, error);
    return true;
}

void ManagerSessionClaim::release() noexcept
{
    if (handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(handle_); /* DELETE_ON_CLOSE 负责删除本次 ownership marker。 */
        handle_ = INVALID_HANDLE_VALUE;
    }
    path_.clear();
    record_ = ManagerSessionClaimRecord{};
}

} // namespace fastfs::manager
