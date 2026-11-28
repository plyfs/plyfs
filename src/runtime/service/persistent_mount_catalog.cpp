#include "persistent_mount_catalog.h"
#include "persistent_mount_operation_codec.h"
#include "machine_shared_grant.h"

#include "../resources/shared_content_store/shared_content_store.h"
#include "persistent_mount_worker_plan.h"
#include "service_worker_supervisor.h"
#include "../worker/mount_worker_protocol.h"

#include <aclapi.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cwctype>
#include <cstring>
#include <limits>
#include <memory>

namespace fastfs::service {
namespace {

constexpr std::array<uint8_t, 8> kGrantMagic =
    {{'F', 'F', 'M', 'S', 'G', 'R', '0', '1'}};
constexpr uint32_t kGrantSchemaVersion = 1;
constexpr size_t kDigestSize = 32;
constexpr size_t kMaximumRecordBytes = 128 * 1024;

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? "" : message;
}

bool valid_sid_bytes(const std::vector<uint8_t> &bytes)
{
    return !bytes.empty() && IsValidSid(const_cast<uint8_t *>(bytes.data())) != FALSE &&
           GetLengthSid(const_cast<uint8_t *>(bytes.data())) == bytes.size();
}

bool well_known_sid(WELL_KNOWN_SID_TYPE kind, std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    out->resize(SECURITY_MAX_SID_SIZE);
    DWORD size = static_cast<DWORD>(out->size());
    if (CreateWellKnownSid(kind, nullptr, out->data(), &size) == FALSE) {
        out->clear();
        return false;
    }
    out->resize(size);
    return true;
}

bool local_absolute_directory(const std::wstring &path)
{
    if (path.size() < 4 || path.size() >= MAX_PATH - 40 ||
        !std::iswalpha(static_cast<wint_t>(path[0])) || path[1] != L':' ||
        path[2] != L'\\' || path.back() == L'\\' ||
        path.find(L'/') != std::wstring::npos ||
        path.find(L'\0') != std::wstring::npos) return false;
    size_t offset = 3;
    while (offset < path.size()) {
        const size_t end = path.find(L'\\', offset);
        const std::wstring component = path.substr(offset, end - offset);
        if (component.empty() || component == L"." || component == L".." ||
            component.back() == L'.' || component.back() == L' ' ||
            component.find_first_of(L"<>:\"|?*") != std::wstring::npos) {
            return false;
        }
        if (end == std::wstring::npos) break;
        offset = end + 1;
    }
    return true;
}

HANDLE open_directory(const std::wstring &path, bool share_delete = false)
{
    const DWORD share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE |
        (share_delete ? FILE_SHARE_DELETE : 0);
    return CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
                       share_mode, nullptr,
                       OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
                           FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}

bool regular_directory(HANDLE handle)
{
    BY_HANDLE_FILE_INFORMATION info{};
    return handle != INVALID_HANDLE_VALUE &&
           GetFileInformationByHandle(handle, &info) != FALSE &&
           (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool open_ancestor_chain(const std::wstring &path,
                         std::vector<HANDLE> *handles)
{
    if (handles == nullptr || !local_absolute_directory(path)) return false;
    HANDLE drive = open_directory(path.substr(0, 3));
    if (!regular_directory(drive)) {
        if (drive != INVALID_HANDLE_VALUE) CloseHandle(drive);
        return false;
    }
    try {
        handles->push_back(drive);
    } catch (...) {
        CloseHandle(drive);
        return false;
    }
    size_t separator = path.find(L'\\', 3);
    while (separator != std::wstring::npos) {
        const std::wstring component = path.substr(0, separator);
        HANDLE handle = open_directory(component);
        if (!regular_directory(handle)) {
            if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
            return false;
        }
        try {
            handles->push_back(handle);
        } catch (...) {
            CloseHandle(handle);
            return false;
        }
        separator = path.find(L'\\', separator + 1);
    }
    /* The protected catalog parent itself is shared for DELETE so the
     * Service may atomically replace sibling ledgers. Upper ancestors remain
     * non-DELETE-share handles and still close the path-swap window. */
    HANDLE final_directory = open_directory(path, true);
    if (!regular_directory(final_directory)) {
        if (final_directory != INVALID_HANDLE_VALUE) CloseHandle(final_directory);
        return false;
    }
    try {
        handles->push_back(final_directory);
    } catch (...) {
        CloseHandle(final_directory);
        return false;
    }
    return true;
}

bool build_protected_security_descriptor(const std::vector<uint8_t> &broker_sid,
                                         SECURITY_DESCRIPTOR *descriptor,
                                         PACL *dacl)
{
    if (descriptor == nullptr || dacl == nullptr || !valid_sid_bytes(broker_sid))
        return false;
    *dacl = nullptr;
    std::vector<uint8_t> system_sid, administrators_sid;
    if (!well_known_sid(WinLocalSystemSid, &system_sid) ||
        !well_known_sid(WinBuiltinAdministratorsSid, &administrators_sid)) {
        return false;
    }
    PSID principals[] = {system_sid.data(), administrators_sid.data(),
                         const_cast<uint8_t *>(broker_sid.data())};
    EXPLICIT_ACCESSW entries[3]{};
    for (size_t index = 0; index != 3; ++index) {
        entries[index].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance =
            SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_USER;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    if (SetEntriesInAclW(3, entries, nullptr, dacl) != ERROR_SUCCESS ||
        *dacl == nullptr ||
        InitializeSecurityDescriptor(descriptor,
                                     SECURITY_DESCRIPTOR_REVISION) == FALSE ||
        SetSecurityDescriptorOwner(
            descriptor, const_cast<uint8_t *>(broker_sid.data()), FALSE) == FALSE ||
        SetSecurityDescriptorDacl(descriptor, TRUE, *dacl, FALSE) == FALSE ||
        SetSecurityDescriptorControl(descriptor,
                                     SE_DACL_PROTECTED,
                                     SE_DACL_PROTECTED) == FALSE) {
        if (*dacl != nullptr) LocalFree(*dacl);
        *dacl = nullptr;
        return false;
    }
    return true;
}

bool protected_acl_matches(HANDLE object,
                           const std::vector<uint8_t> &broker_sid)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL actual = nullptr;
    const DWORD query = GetSecurityInfo(
        object, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &actual, nullptr, &descriptor);
    if (query != ERROR_SUCCESS || descriptor == nullptr || owner == nullptr ||
        actual == nullptr) {
        if (descriptor != nullptr) LocalFree(descriptor);
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ACL_SIZE_INFORMATION acl_info{};
    std::vector<uint8_t> expected_system, expected_administrators;
    bool ok = EqualSid(owner, const_cast<uint8_t *>(broker_sid.data())) != FALSE &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) != FALSE &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(actual, &acl_info, sizeof(acl_info),
                          AclSizeInformation) != FALSE &&
        acl_info.AceCount == 3 &&
        well_known_sid(WinLocalSystemSid, &expected_system) &&
        well_known_sid(WinBuiltinAdministratorsSid,
                       &expected_administrators);
    const std::vector<uint8_t> *expected[] = {
        &expected_system, &expected_administrators, &broker_sid};
    bool seen[3]{};
    GENERIC_MAPPING file_mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                                 FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    for (DWORD index = 0; ok && index < acl_info.AceCount; ++index) {
        void *raw = nullptr;
        if (!GetAce(actual, index, &raw) || raw == nullptr) {
            ok = false;
            break;
        }
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ace->Header.AceSize < sizeof(ACCESS_ALLOWED_ACE) ||
            ace->Header.AceFlags !=
                (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)) {
            ok = false;
            break;
        }
        DWORD mask = ace->Mask;
        MapGenericMask(&mask, &file_mapping);
        int principal = -1;
        for (size_t candidate = 0; candidate != 3; ++candidate) {
            if (EqualSid(const_cast<DWORD *>(&ace->SidStart),
                         const_cast<uint8_t *>(expected[candidate]->data()))) {
                principal = static_cast<int>(candidate);
                break;
            }
        }
        if (mask != FILE_ALL_ACCESS || principal < 0 || seen[principal]) {
            ok = false;
            break;
        }
        seen[principal] = true;
    }
    ok = ok && seen[0] && seen[1] && seen[2];
    LocalFree(descriptor);
    return ok;
}

/*
 * Catalog 的直接父目录由 Service 安装器预先保护。它必须与 Service
 * runtime 目录的策略一致：SYSTEM、Administrators、FastFS Service SID，
 * 三者完全控制且仅向子项继承；父目录 owner 可以是这三者之一。
 * 不在运行时修补父 ACL，避免接管被用户或管理员预置的目录。
 */
bool protected_parent_acl_matches(HANDLE object,
                                  const std::vector<uint8_t> &broker_sid)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL actual = nullptr;
    const DWORD query = GetSecurityInfo(
        object, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &actual, nullptr, &descriptor);
    if (query != ERROR_SUCCESS || descriptor == nullptr || owner == nullptr ||
        actual == nullptr) {
        if (descriptor != nullptr) LocalFree(descriptor);
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ACL_SIZE_INFORMATION info{};
    std::vector<uint8_t> system_sid, administrators_sid;
    bool ok = well_known_sid(WinLocalSystemSid, &system_sid) &&
        well_known_sid(WinBuiltinAdministratorsSid, &administrators_sid) &&
        (EqualSid(owner, const_cast<uint8_t *>(broker_sid.data())) ||
         EqualSid(owner, system_sid.data()) ||
         EqualSid(owner, administrators_sid.data())) &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) != FALSE &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(actual, &info, sizeof(info), AclSizeInformation) != FALSE &&
        (info.AceCount == 3 || info.AceCount == 6);
    const std::vector<uint8_t> *expected[] = {
        &system_sid, &administrators_sid, &broker_sid};
    /* SetEntriesInAcl/SetNamedSecurityInfo may materialize the same policy as
     * either three ACEs carrying both inheritance flags or six ACEs containing
     * a direct ACE plus an inherit-only companion for each principal.  Both
     * forms are equivalent for the protected parent and are emitted by the
     * service installer on different NTFS/Windows versions. */
    bool direct[3]{};
    bool inherited[3]{};
    GENERIC_MAPPING file_mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                                 FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    constexpr BYTE inherited_to_children =
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    for (DWORD index = 0; ok && index < info.AceCount; ++index) {
        void *raw = nullptr;
        if (GetAce(actual, index, &raw) == FALSE || raw == nullptr) {
            ok = false;
            break;
        }
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ace->Header.AceSize < sizeof(ACCESS_ALLOWED_ACE)) {
            ok = false;
            break;
        }
        const BYTE flags = ace->Header.AceFlags;
        if (flags != 0 && flags != inherited_to_children &&
            flags != (inherited_to_children | INHERIT_ONLY_ACE)) {
            ok = false;
            break;
        }
        DWORD mask = ace->Mask;
        MapGenericMask(&mask, &file_mapping);
        int principal = -1;
        for (size_t candidate = 0; candidate != 3; ++candidate) {
            if (EqualSid(const_cast<DWORD *>(&ace->SidStart),
                         const_cast<uint8_t *>(expected[candidate]->data()))) {
                principal = static_cast<int>(candidate);
                break;
            }
        }
        if (mask != FILE_ALL_ACCESS || principal < 0) {
            ok = false;
            break;
        }
        if ((flags & INHERIT_ONLY_ACE) == 0) {
            if (direct[principal]) {
                ok = false;
                break;
            }
            direct[principal] = true;
        }
        if ((flags & inherited_to_children) != 0) {
            if (inherited[principal]) {
                ok = false;
                break;
            }
            inherited[principal] = true;
        }
    }
    for (size_t index = 0; ok && index != 3; ++index)
        ok = direct[index] && inherited[index];
    LocalFree(descriptor);
    return ok;
}

void append_u32(std::vector<uint8_t> *out, uint32_t value)
{
    for (unsigned shift = 0; shift != 32; shift += 8)
        out->push_back(static_cast<uint8_t>(value >> shift));
}

void append_u64(std::vector<uint8_t> *out, uint64_t value)
{
    for (unsigned shift = 0; shift != 64; shift += 8)
        out->push_back(static_cast<uint8_t>(value >> shift));
}

void append_id(std::vector<uint8_t> *out, const fastfs_runtime_id &value)
{
    const auto *bytes = reinterpret_cast<const uint8_t *>(&value);
    out->insert(out->end(), bytes, bytes + sizeof(value));
}

bool sha256(const uint8_t *bytes, size_t size, uint8_t *digest)
{
    if ((bytes == nullptr && size != 0) || digest == nullptr || size > MAXDWORD)
        return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD digest_size = 0;
    DWORD returned = 0;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                          nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&digest_size),
                          sizeof(digest_size), &returned, 0) == 0 &&
        digest_size == kDigestSize &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0;
    if (ok && size != 0)
        ok = BCryptHashData(hash, const_cast<PUCHAR>(bytes),
                            static_cast<ULONG>(size), 0) == 0;
    if (ok) ok = BCryptFinishHash(hash, digest, digest_size, 0) == 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

class Reader final {
public:
    Reader(const uint8_t *bytes, size_t size) : bytes_(bytes), size_(size) {}
    bool take(void *out, size_t count)
    {
        if (out == nullptr || count > size_ - offset_) return false;
        std::memcpy(out, bytes_ + offset_, count);
        offset_ += count;
        return true;
    }
    bool u32(uint32_t *out)
    {
        uint8_t bytes[4]{};
        if (out == nullptr || !take(bytes, sizeof(bytes))) return false;
        *out = static_cast<uint32_t>(bytes[0]) |
            (static_cast<uint32_t>(bytes[1]) << 8) |
            (static_cast<uint32_t>(bytes[2]) << 16) |
            (static_cast<uint32_t>(bytes[3]) << 24);
        return true;
    }
    bool u64(uint64_t *out)
    {
        uint8_t bytes[8]{};
        if (out == nullptr || !take(bytes, sizeof(bytes))) return false;
        *out = 0;
        for (unsigned index = 0; index != 8; ++index)
            *out |= static_cast<uint64_t>(bytes[index]) << (index * 8);
        return true;
    }
    bool text(uint32_t size, std::string *out)
    {
        if (out == nullptr || size > size_ - offset_) return false;
        try {
            out->assign(reinterpret_cast<const char *>(bytes_ + offset_), size);
        } catch (...) {
            return false;
        }
        offset_ += size;
        return true;
    }
    bool blob(uint32_t size, std::vector<uint8_t> *out)
    {
        if (out == nullptr || size > size_ - offset_) return false;
        try {
            out->assign(bytes_ + offset_, bytes_ + offset_ + size);
        } catch (...) {
            return false;
        }
        offset_ += size;
        return true;
    }
    size_t offset() const { return offset_; }
private:
    const uint8_t *bytes_;
    size_t size_;
    size_t offset_ = 0;
};

std::string id_hex(const fastfs_runtime_id &id)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.resize(sizeof(id.bytes) * 2);
    for (size_t index = 0; index != sizeof(id.bytes); ++index) {
        result[index * 2] = digits[id.bytes[index] >> 4];
        result[index * 2 + 1] = digits[id.bytes[index] & 0x0f];
    }
    return result;
}

bool parse_id_hex(const std::wstring &name, fastfs_runtime_id *out)
{
    if (out == nullptr || name.size() != 36 || name.substr(32) != L".fpm")
        return false;
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        auto digit = [](wchar_t value) -> int {
            if (value >= L'0' && value <= L'9') return static_cast<int>(value - L'0');
            if (value >= L'a' && value <= L'f') return static_cast<int>(value - L'a' + 10);
            return -1;
        };
        const int high = digit(name[index * 2]);
        const int low = digit(name[index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out->bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return fastfs_runtime_id_is_valid(out) &&
           !fastfs_runtime_id_is_zero(out);
}

bool replace_published_record(const std::wstring &temporary,
                               const std::wstring &destination)
{
    // 仅用于已验证/固定的本地 catalog 根。独立 reader 的短暂 HANDLE pin
    // 可能令 Win32 原子替换返回 ACCESS_DENIED；只重试同一已 flush 的临时文件，
    // 不重新生成 intent、不修改 ACL、不删除旧目标，最多等待 150ms。
    const ULONGLONG deadline = GetTickCount64() + 150;
    DWORD delay = 2;
    for (unsigned attempt = 0; attempt != 8; ++attempt) {
        if (MoveFileExW(temporary.c_str(), destination.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
        const DWORD failure = GetLastError();
        const ULONGLONG now = GetTickCount64();
        if ((failure != ERROR_ACCESS_DENIED && failure != ERROR_SHARING_VIOLATION) ||
            attempt == 7 || now >= deadline) {
            SetLastError(failure);
            return false;
        }
        Sleep(static_cast<DWORD>(std::min<ULONGLONG>(delay, deadline - now)));
        delay *= 2;
    }
    return false;
}

bool write_all(HANDLE file, const uint8_t *bytes, size_t size)
{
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

bool read_file_bytes(HANDLE file, std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) == FALSE || size.QuadPart < 1 ||
        static_cast<uint64_t>(size.QuadPart) > kMaximumRecordBytes) return false;
    try {
        out->resize(static_cast<size_t>(size.QuadPart));
    } catch (...) {
        return false;
    }
    size_t offset = 0;
    while (offset < out->size()) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(out->size() - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(file, out->data() + offset, requested,
                     &received, nullptr) == FALSE || received == 0) {
            out->clear();
            return false;
        }
        offset += received;
    }
    return true;
}

bool valid_grant_id(const fastfs_runtime_id &id)
{
    return fastfs_runtime_id_is_valid(&id) &&
           !fastfs_runtime_id_is_zero(&id);
}

std::wstring grant_record_path(const std::wstring &root,
                               const fastfs_runtime_id &id)
{
    const std::string encoded = id_hex(id);
    return root + L"\\" + std::wstring(encoded.begin(), encoded.end()) +
           L".fmg";
}

bool parse_grant_filename(const std::wstring &name,
                          fastfs_runtime_id *out)
{
    if (out == nullptr || name.size() != 36 || name.substr(32) != L".fmg")
        return false;
    fastfs_runtime_id_init(out);
    for (size_t index = 0; index != sizeof(out->bytes); ++index) {
        auto digit = [](wchar_t value) -> int {
            if (value >= L'0' && value <= L'9') return value - L'0';
            if (value >= L'a' && value <= L'f') return value - L'a' + 10;
            return -1;
        };
        const int high = digit(name[index * 2]);
        const int low = digit(name[index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out->bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return valid_grant_id(*out);
}

bool grant_binding_equal(const MachineSharedGrantV1 &left,
                         const MachineSharedGrantV1 &right)
{
    return fastfs_runtime_id_equal(&left.mount_id, &right.mount_id) &&
           fastfs_runtime_id_equal(&left.view_id, &right.view_id) &&
           fastfs_runtime_id_equal(&left.generation_id,
                                   &right.generation_id);
}

bool grant_identity_equal(const MachineSharedGrantV1 &left,
                          const MachineSharedGrantV1 &right)
{
    return fastfs_runtime_id_equal(&left.grant_id, &right.grant_id) &&
           grant_binding_equal(left, right) &&
           fastfs_runtime_id_equal(&left.cache_domain_id,
                                   &right.cache_domain_id) &&
           left.view_root_volume_serial == right.view_root_volume_serial &&
           left.view_root_file_id == right.view_root_file_id &&
           left.canonical_object_descriptor ==
               right.canonical_object_descriptor;
}

bool valid_grant_transition(MachineSharedGrantState previous,
                            MachineSharedGrantState next)
{
    return (previous == MachineSharedGrantState::Prepared &&
            (next == MachineSharedGrantState::Active ||
             next == MachineSharedGrantState::Revoking)) ||
           (previous == MachineSharedGrantState::Active &&
            next == MachineSharedGrantState::Revoking);
}

bool decode_grant_record(const std::vector<uint8_t> &bytes,
                         MachineSharedGrantV1 *out)
{
    constexpr size_t fixed_body = 8 + 4 + 4 + sizeof(fastfs_runtime_id) +
        8 + 4 + sizeof(fastfs_runtime_id) * 4 + 4 + 8 + 4;
    if (out == nullptr || bytes.size() < fixed_body + kDigestSize ||
        bytes.size() > kMaximumRecordBytes) return false;
    const size_t content_size = bytes.size() - kDigestSize;
    std::array<uint8_t, kDigestSize> digest{};
    if (!sha256(bytes.data(), content_size, digest.data()) ||
        !std::equal(digest.begin(), digest.end(),
                    bytes.begin() + static_cast<std::ptrdiff_t>(content_size))) {
        return false;
    }
    Reader reader(bytes.data(), content_size);
    std::array<uint8_t, kGrantMagic.size()> magic{};
    uint32_t schema = 0, total = 0, state = 0, descriptor_size = 0;
    MachineSharedGrantV1 parsed{};
    if (!reader.take(magic.data(), magic.size()) || magic != kGrantMagic ||
        !reader.u32(&schema) || schema != kGrantSchemaVersion ||
        !reader.u32(&total) || total != bytes.size() ||
        !reader.take(&parsed.grant_id, sizeof(parsed.grant_id)) ||
        !reader.u64(&parsed.revision) || !reader.u32(&state) ||
        !reader.take(&parsed.mount_id, sizeof(parsed.mount_id)) ||
        !reader.take(&parsed.view_id, sizeof(parsed.view_id)) ||
        !reader.take(&parsed.generation_id, sizeof(parsed.generation_id)) ||
        !reader.take(&parsed.cache_domain_id,
                     sizeof(parsed.cache_domain_id)) ||
        !reader.u32(&parsed.view_root_volume_serial) ||
        !reader.u64(&parsed.view_root_file_id) ||
        !reader.u32(&descriptor_size) ||
        descriptor_size > FASTFS_MOUNT_PLAN_SHARED_DESCRIPTOR_MAX_BYTES ||
        !reader.blob(descriptor_size,
                     &parsed.canonical_object_descriptor) ||
        reader.offset() != content_size) return false;
    parsed.state = static_cast<MachineSharedGrantState>(state);
    if (!validate_machine_shared_grant_v1(parsed)) return false;
    *out = std::move(parsed);
    return true;
}

bool encode_grant_record(const MachineSharedGrantV1 &grant,
                         std::vector<uint8_t> *out)
{
    if (out == nullptr || !validate_machine_shared_grant_v1(grant)) return false;
    std::vector<uint8_t> bytes;
    try {
        bytes.insert(bytes.end(), kGrantMagic.begin(), kGrantMagic.end());
        append_u32(&bytes, kGrantSchemaVersion);
        append_u32(&bytes, 0); // patched total byte count
        append_id(&bytes, grant.grant_id);
        append_u64(&bytes, grant.revision);
        append_u32(&bytes, static_cast<uint32_t>(grant.state));
        append_id(&bytes, grant.mount_id);
        append_id(&bytes, grant.view_id);
        append_id(&bytes, grant.generation_id);
        append_id(&bytes, grant.cache_domain_id);
        append_u32(&bytes, grant.view_root_volume_serial);
        append_u64(&bytes, grant.view_root_file_id);
        append_u32(&bytes, static_cast<uint32_t>(
            grant.canonical_object_descriptor.size()));
        bytes.insert(bytes.end(), grant.canonical_object_descriptor.begin(),
                     grant.canonical_object_descriptor.end());
        if (bytes.size() > kMaximumRecordBytes - kDigestSize ||
            bytes.size() + kDigestSize > UINT32_MAX) return false;
        const uint32_t total = static_cast<uint32_t>(bytes.size() + kDigestSize);
        for (unsigned index = 0; index != 4; ++index)
            bytes[12 + index] = static_cast<uint8_t>(total >> (index * 8));
        std::array<uint8_t, kDigestSize> digest{};
        if (!sha256(bytes.data(), bytes.size(), digest.data())) return false;
        bytes.insert(bytes.end(), digest.begin(), digest.end());
    } catch (...) {
        return false;
    }
    out->swap(bytes);
    return true;
}

bool definition_equal(const PersistentMountDefinition &left,
                      const PersistentMountDefinition &right)
{
    std::vector<uint8_t> a, b;
    return encode_persistent_mount_definition(left, &a) &&
        encode_persistent_mount_definition(right, &b) && a == b;
}

} // namespace

bool validate_machine_shared_grant_v1(
    const MachineSharedGrantV1 &grant, std::string *error)
{
    using fastfs::shared_content_store::ObjectDescriptor;
    using fastfs::shared_content_store::ObjectDomain;
    using fastfs::shared_content_store::decode_object_descriptor;
    using fastfs::shared_content_store::encode_object_descriptor;

    if (!valid_grant_id(grant.grant_id) || grant.revision == 0 ||
        (grant.state != MachineSharedGrantState::Prepared &&
         grant.state != MachineSharedGrantState::Active &&
         grant.state != MachineSharedGrantState::Revoking) ||
        !valid_grant_id(grant.mount_id) || !valid_grant_id(grant.view_id) ||
        !valid_grant_id(grant.generation_id) ||
        !valid_grant_id(grant.cache_domain_id) ||
        grant.view_root_volume_serial == 0 || grant.view_root_file_id == 0 ||
        grant.canonical_object_descriptor.empty() ||
        grant.canonical_object_descriptor.size() >
            FASTFS_MOUNT_PLAN_SHARED_DESCRIPTOR_MAX_BYTES) {
        set_error(error, "machine shared grant identity, state, or descriptor length is invalid");
        return false;
    }

    ObjectDescriptor descriptor{};
    if (!decode_object_descriptor(grant.canonical_object_descriptor.data(),
                                  grant.canonical_object_descriptor.size(),
                                  &descriptor, nullptr) ||
        descriptor.object_domain != ObjectDomain::RawFile ||
        !fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                 &grant.cache_domain_id)) {
        set_error(error, "machine shared grant must bind a RawFile descriptor in the same cache domain");
        return false;
    }
    std::vector<uint8_t> canonical;
    if (!encode_object_descriptor(descriptor, &canonical, nullptr) ||
        canonical != grant.canonical_object_descriptor) {
        set_error(error, "machine shared grant descriptor is not canonical");
        return false;
    }
    set_error(error, "");
    return true;
}

bool encode_machine_shared_grant_v1(
    const MachineSharedGrantV1 &grant, std::vector<uint8_t> *out,
    std::string *error)
{
    if (out == nullptr || !validate_machine_shared_grant_v1(grant, error)) {
        if (out == nullptr) set_error(error, "machine shared grant output is null");
        return false;
    }
    if (!encode_grant_record(grant, out)) {
        set_error(error, "machine shared grant encoding failed");
        return false;
    }
    set_error(error, "");
    return true;
}

bool decode_machine_shared_grant_v1(
    const std::vector<uint8_t> &bytes, MachineSharedGrantV1 *out,
    std::string *error)
{
    if (out == nullptr) {
        set_error(error, "machine shared grant output is null");
        return false;
    }
    MachineSharedGrantV1 parsed{};
    if (!decode_grant_record(bytes, &parsed)) {
        set_error(error, "machine shared grant framing, schema, digest, or fields are invalid");
        return false;
    }
    *out = std::move(parsed);
    set_error(error, "");
    return true;
}

bool create_machine_shared_grant_id(fastfs_runtime_id *out) noexcept
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    if (BCryptGenRandom(nullptr, out->bytes, sizeof(out->bytes),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0 ||
        fastfs_runtime_id_is_zero(out)) {
        fastfs_runtime_id_init(out);
        return false;
    }
    return true;
}

PersistentMountCatalog::PersistentMountCatalog(std::wstring root_path)
    : root_path_(std::move(root_path))
{
}

PersistentMountCatalog::~PersistentMountCatalog()
{
    if (root_handle_ != INVALID_HANDLE_VALUE) CloseHandle(root_handle_);
    for (auto it = ancestor_handles_.rbegin();
         it != ancestor_handles_.rend(); ++it) {
        if (*it != INVALID_HANDLE_VALUE) CloseHandle(*it);
    }
}

bool PersistentMountCatalog::initialize(
    const std::vector<uint8_t> &broker_sid, std::string *error)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (root_handle_ != INVALID_HANDLE_VALUE) {
        set_error(error, "catalog is already initialized");
        return false;
    }
    if (!local_absolute_directory(root_path_) || !valid_sid_bytes(broker_sid)) {
        set_error(error, "catalog root or broker SID is invalid");
        return false;
    }
    BOOL broker_enabled = FALSE;
    if (CheckTokenMembership(nullptr,
                             const_cast<uint8_t *>(broker_sid.data()),
                             &broker_enabled) == FALSE ||
        broker_enabled == FALSE) {
        set_error(error, "catalog broker SID is not enabled in the Service token");
        return false;
    }
    const size_t separator = root_path_.find_last_of(L'\\');
    if (separator == std::wstring::npos || separator < 3) {
        set_error(error, "catalog root must have an existing parent directory");
        return false;
    }
    const std::wstring parent = root_path_.substr(0, separator);
    std::vector<HANDLE> ancestors;
    if (!open_ancestor_chain(parent, &ancestors)) {
        set_error(error, "catalog parent path is missing or reparse-backed");
        return false;
    }
    if (ancestors.empty() ||
        !protected_parent_acl_matches(ancestors.back(), broker_sid)) {
        for (HANDLE handle : ancestors) CloseHandle(handle);
        set_error(error, "catalog parent owner or protected DACL differs from Service policy");
        return false;
    }

    broker_sid_ = broker_sid;
    SECURITY_DESCRIPTOR descriptor{};
    PACL dacl = nullptr;
    bool ok = build_protected_security_descriptor(
        broker_sid_, &descriptor, &dacl);
    if (!ok) {
        for (HANDLE handle : ancestors) CloseHandle(handle);
        set_error(error, "catalog security descriptor construction failed");
        return false;
    }
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    const BOOL created = CreateDirectoryW(root_path_.c_str(), &attributes);
    const DWORD create_error = created ? ERROR_SUCCESS : GetLastError();
    LocalFree(dacl);
    dacl = nullptr;
    if (created == FALSE && create_error != ERROR_ALREADY_EXISTS) {
        for (HANDLE handle : ancestors) CloseHandle(handle);
        set_error(error, "catalog root creation failed");
        return false;
    }

    root_handle_ = CreateFileW(
        root_path_.c_str(),
        FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (!regular_directory(root_handle_) ||
        !protected_acl_matches(root_handle_, broker_sid_)) {
        if (root_handle_ != INVALID_HANDLE_VALUE) CloseHandle(root_handle_);
        root_handle_ = INVALID_HANDLE_VALUE;
        for (HANDLE handle : ancestors) CloseHandle(handle);
        set_error(error, "catalog root identity or protected DACL mismatch");
        return false;
    }
    ancestor_handles_.swap(ancestors);
    set_error(error, "");
    return true;
}

bool PersistentMountCatalog::ensure_initialized_locked(std::string *error) const
{
    if (root_handle_ == INVALID_HANDLE_VALUE || !valid_sid_bytes(broker_sid_)) {
        set_error(error, "catalog has not been initialized");
        return false;
    }
    return verify_parent_locked(error) && verify_root_locked(error);
}

bool PersistentMountCatalog::verify_parent_locked(std::string *error) const
{
    if (ancestor_handles_.empty() ||
        !regular_directory(ancestor_handles_.back()) ||
        !protected_parent_acl_matches(ancestor_handles_.back(), broker_sid_)) {
        set_error(error, "catalog parent owner or protected DACL changed");
        return false;
    }
    set_error(error, "");
    return true;
}

bool PersistentMountCatalog::verify_root_locked(std::string *error) const
{
    if (!regular_directory(root_handle_) ||
        !protected_acl_matches(root_handle_, broker_sid_)) {
        set_error(error, "catalog root identity or protected DACL changed");
        return false;
    }
    set_error(error, "");
    return true;
}

bool PersistentMountCatalog::load_one_locked(
    const std::wstring &path, PersistentMountDefinition *out,
    std::string *error) const
{
    if (out == nullptr) {
        set_error(error, "catalog load output is null");
        return false;
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL,
                              FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL |
                                  FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "catalog record could not be opened");
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const bool safe_file = GetFileInformationByHandle(file, &info) != FALSE &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        protected_acl_matches(file, broker_sid_);
    std::vector<uint8_t> bytes;
    const bool read_ok = safe_file && read_file_bytes(file, &bytes);
    CloseHandle(file);
    if (!read_ok || !decode_persistent_mount_definition(bytes, out)) {
        set_error(error, "catalog record ACL, framing, or digest is invalid");
        return false;
    }
    set_error(error, "");
    return true;
}

bool PersistentMountCatalog::save_one_locked(
    const PersistentMountDefinition &definition,
    const std::vector<uint8_t> &encoded, std::string *error) const
{
    const std::string id = id_hex(definition.mount_id);
    const std::wstring wide_id(id.begin(), id.end());
    const std::wstring final_path = root_path_ + L"\\" + wide_id + L".fpm";

    const DWORD final_attributes = GetFileAttributesW(final_path.c_str());
    if (final_attributes != INVALID_FILE_ATTRIBUTES) {
        if ((final_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            (final_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            set_error(error, "existing catalog record is not a regular file");
            return false;
        }
        PersistentMountDefinition previous{};
        if (!load_one_locked(final_path, &previous, error)) return false;
        if (definition.revision < previous.revision) {
            set_error(error, "catalog revision would move backwards");
            return false;
        }
        if (definition.revision == previous.revision) {
            if (definition_equal(definition, previous)) {
                set_error(error, "");
                return true;
            }
            set_error(error, "catalog revision conflicts with existing definition");
            return false;
        }
    } else {
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PATH_NOT_FOUND) {
            set_error(error, "catalog target identity could not be checked");
            return false;
        }
    }

    SECURITY_DESCRIPTOR descriptor{};
    PACL dacl = nullptr;
    if (!build_protected_security_descriptor(broker_sid_, &descriptor, &dacl)) {
        set_error(error, "catalog record security descriptor construction failed");
        return false;
    }
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    std::array<uint8_t, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        LocalFree(dacl);
        set_error(error, "catalog temporary name generation failed");
        return false;
    }
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring suffix;
    suffix.reserve(32);
    for (uint8_t byte : random) {
        suffix.push_back(hex[byte >> 4]);
        suffix.push_back(hex[byte & 0x0f]);
    }
    const std::wstring temporary_path = root_path_ + L"\\.pending-" +
        suffix + L".tmp";
    HANDLE file = CreateFileW(temporary_path.c_str(),
                              GENERIC_WRITE | READ_CONTROL,
                              0, &attributes, CREATE_NEW,
                              FILE_ATTRIBUTE_HIDDEN |
                                  FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    LocalFree(dacl);
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "catalog temporary record creation failed");
        return false;
    }
    const bool wrote = write_all(file, encoded.data(), encoded.size()) &&
                       FlushFileBuffers(file) != FALSE;
    const bool acl_ok = wrote && protected_acl_matches(file, broker_sid_);
    CloseHandle(file);
    if (!acl_ok) {
        DeleteFileW(temporary_path.c_str());
        set_error(error, "catalog temporary record write or ACL verification failed");
        return false;
    }
    if (!replace_published_record(temporary_path, final_path)) {
        DeleteFileW(temporary_path.c_str());
        set_error(error, "catalog atomic replacement failed");
        return false;
    }
    PersistentMountDefinition verify{};
    if (!load_one_locked(final_path, &verify, error) ||
        !definition_equal(definition, verify)) {
        set_error(error, "catalog post-publication verification failed");
        return false;
    }
    set_error(error, "");
    return true;
}

bool PersistentMountCatalog::save(
    const PersistentMountDefinition &definition, std::string *error)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!validate_persistent_mount_definition(definition, error) ||
        !ensure_initialized_locked(error)) return false;
    std::vector<uint8_t> encoded;
    if (!encode_persistent_mount_definition(definition, &encoded)) {
        set_error(error, "catalog definition encoding failed");
        return false;
    }
    return save_one_locked(definition, encoded, error);
}

fastfs_status_t PersistentMountCatalog::save_next_revision(
    const PersistentMountDefinition &definition,
    uint64_t expected_revision,
    uint64_t *published_revision,
    std::string *error)
{
    if (published_revision != nullptr) *published_revision = 0;
    if (published_revision == nullptr ||
        expected_revision == std::numeric_limits<uint64_t>::max()) {
        set_error(error, "persistent mount revision input is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    return save_next_revision_locked(
        definition, expected_revision, published_revision, error);
}

fastfs_status_t PersistentMountCatalog::save_next_revision_locked(
    const PersistentMountDefinition &definition,
    uint64_t expected_revision,
    uint64_t *published_revision,
    std::string *error)
{
    if (published_revision != nullptr) *published_revision = 0;
    if (published_revision == nullptr ||
        expected_revision == std::numeric_limits<uint64_t>::max()) {
        set_error(error, "persistent mount revision input is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    if (!ensure_initialized_locked(error)) return FASTFS_STATUS_ACCESS_DENIED;

    PersistentMountDefinition next = definition;
    next.revision = expected_revision + 1;
    if (!validate_persistent_mount_definition(next, error))
        return FASTFS_STATUS_INVALID_ARGUMENT;

    const std::string id = id_hex(next.mount_id);
    const std::wstring wide_id(id.begin(), id.end());
    const std::wstring final_path = root_path_ + L"\\" + wide_id + L".fpm";
    const DWORD attributes = GetFileAttributesW(final_path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if ((attributes & (FILE_ATTRIBUTE_DIRECTORY |
                           FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            set_error(error, "catalog target is not a regular record");
            return FASTFS_STATUS_INVALID_DATA;
        }
        PersistentMountDefinition previous{};
        if (!load_one_locked(final_path, &previous, error))
            return FASTFS_STATUS_INVALID_DATA;
        if (expected_revision == 0) {
            set_error(error, "persistent mount already exists");
            return FASTFS_STATUS_ALREADY_EXISTS;
        }
        if (previous.revision != expected_revision) {
            set_error(error, "persistent mount revision changed");
            return FASTFS_STATUS_BUSY;
        }
    } else {
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PATH_NOT_FOUND) {
            set_error(error, "catalog target identity could not be checked");
            return FASTFS_STATUS_IO;
        }
        if (expected_revision != 0) {
            set_error(error, "persistent mount does not exist at expected revision");
            return FASTFS_STATUS_NOT_FOUND;
        }
    }

    std::vector<uint8_t> encoded;
    if (!encode_persistent_mount_definition(next, &encoded)) {
        set_error(error, "catalog definition encoding failed");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    if (!save_one_locked(next, encoded, error)) return FASTFS_STATUS_IO;
    *published_revision = next.revision;
    return FASTFS_STATUS_OK;
}

fastfs_status_t PersistentMountCatalog::remove(
    const fastfs_mount_id &mount_id,
    uint64_t expected_revision,
    std::string *error)
{
    if (!fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id) || expected_revision == 0) {
        set_error(error, "persistent mount remove identity or revision is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    return remove_locked(mount_id, expected_revision, error);
}

fastfs_status_t PersistentMountCatalog::remove_locked(
    const fastfs_mount_id &mount_id,
    uint64_t expected_revision,
    std::string *error)
{
    if (!ensure_initialized_locked(error)) return FASTFS_STATUS_ACCESS_DENIED;

    const std::string id = id_hex(mount_id);
    const std::wstring wide_id(id.begin(), id.end());
    const std::wstring path = root_path_ + L"\\" + wide_id + L".fpm";
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND) {
            set_error(error, "persistent mount does not exist");
            return FASTFS_STATUS_NOT_FOUND;
        }
        set_error(error, "catalog target identity could not be checked");
        return FASTFS_STATUS_IO;
    }
    if ((attributes & (FILE_ATTRIBUTE_DIRECTORY |
                       FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        set_error(error, "catalog target is not a regular record");
        return FASTFS_STATUS_INVALID_DATA;
    }
    PersistentMountDefinition current{};
    if (!load_one_locked(path, &current, error)) return FASTFS_STATUS_INVALID_DATA;
    if (current.revision != expected_revision) {
        set_error(error, "persistent mount revision changed");
        return FASTFS_STATUS_BUSY;
    }
    if (DeleteFileW(path.c_str()) == FALSE) {
        set_error(error, "catalog record could not be removed");
        return FASTFS_STATUS_IO;
    }
    set_error(error, "");
    return FASTFS_STATUS_OK;
}

bool PersistentMountCatalog::load_all(
    std::vector<PersistentMountDefinition> *out, std::string *error) const
{
    if (out == nullptr) {
        set_error(error, "catalog load output is null");
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ensure_initialized_locked(error)) return false;
    std::vector<PersistentMountDefinition> loaded;
    WIN32_FIND_DATAW item{};
    const std::wstring pattern = root_path_ + L"\\*.fpm";
    HANDLE find = FindFirstFileW(pattern.c_str(), &item);
    if (find == INVALID_HANDLE_VALUE) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND) {
            out->clear();
            set_error(error, "");
            return true;
        }
        set_error(error, "catalog enumeration failed");
        return false;
    }
    bool ok = true;
    do {
        const std::wstring filename(item.cFileName);
        fastfs_runtime_id filename_id{};
        if (loaded.size() >= kPersistentMountCatalogMaxEntries ||
            (item.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                      FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
            !parse_id_hex(filename, &filename_id)) {
            ok = false;
            break;
        }
        PersistentMountDefinition definition{};
        if (!load_one_locked(root_path_ + L"\\" + filename,
                             &definition, error) ||
            !fastfs_runtime_id_equal(&filename_id, &definition.mount_id)) {
            ok = false;
            break;
        }
        loaded.push_back(std::move(definition));
    } while (FindNextFileW(find, &item) != FALSE);
    const DWORD enumeration_error = GetLastError();
    FindClose(find);
    if (ok && enumeration_error != ERROR_NO_MORE_FILES) ok = false;
    if (!ok) {
        set_error(error, "catalog contains an invalid, duplicate, or untrusted record");
        return false;
    }
    std::sort(loaded.begin(), loaded.end(),
        [](const auto &left, const auto &right) {
            return std::memcmp(left.mount_id.bytes, right.mount_id.bytes,
                               sizeof(left.mount_id.bytes)) < 0;
        });
    out->swap(loaded);
    set_error(error, "");
    return true;
}

MachineSharedGrantRegistry::MachineSharedGrantRegistry(
    PersistentMountCatalog &catalog) noexcept
    : catalog_(catalog)
{
}

bool MachineSharedGrantRegistry::load_one_locked(
    const std::wstring &path, MachineSharedGrantV1 *out,
    std::string *error) const
{
    if (out == nullptr) {
        set_error(error, "machine shared grant output is null");
        return false;
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL,
                              FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL |
                                  FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "machine shared grant record could not be opened");
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const bool safe_file = GetFileInformationByHandle(file, &info) != FALSE &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                  FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        protected_acl_matches(file, catalog_.broker_sid_);
    std::vector<uint8_t> bytes;
    const bool read_ok = safe_file && read_file_bytes(file, &bytes);
    CloseHandle(file);
    if (!read_ok || !decode_grant_record(bytes, out)) {
        set_error(error, "machine shared grant ACL, framing, or digest is invalid");
        return false;
    }
    set_error(error, "");
    return true;
}

bool MachineSharedGrantRegistry::save_one_locked(
    const MachineSharedGrantV1 &grant,
    const std::vector<uint8_t> &encoded,
    std::string *error) const
{
    const std::wstring final_path = grant_record_path(
        catalog_.root_path_, grant.grant_id);
    const DWORD final_attributes = GetFileAttributesW(final_path.c_str());
    if (final_attributes != INVALID_FILE_ATTRIBUTES) {
        if ((final_attributes & (FILE_ATTRIBUTE_DIRECTORY |
                                 FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            set_error(error, "machine shared grant target is not a regular file");
            return false;
        }
        MachineSharedGrantV1 existing{};
        if (!load_one_locked(final_path, &existing, error) ||
            !fastfs_runtime_id_equal(&existing.grant_id, &grant.grant_id)) {
            set_error(error, "existing machine shared grant record is untrusted");
            return false;
        }
    } else {
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PATH_NOT_FOUND) {
            set_error(error, "machine shared grant target identity could not be checked");
            return false;
        }
    }

    SECURITY_DESCRIPTOR descriptor{};
    PACL dacl = nullptr;
    if (!build_protected_security_descriptor(
            catalog_.broker_sid_, &descriptor, &dacl)) {
        set_error(error, "machine shared grant security descriptor construction failed");
        return false;
    }
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    std::array<uint8_t, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        LocalFree(dacl);
        set_error(error, "machine shared grant temporary name generation failed");
        return false;
    }
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring suffix;
    suffix.reserve(32);
    for (uint8_t byte : random) {
        suffix.push_back(hex[byte >> 4]);
        suffix.push_back(hex[byte & 0x0f]);
    }
    const std::wstring temporary_path = catalog_.root_path_ +
        L"\\.pending-grant-" + suffix + L".tmp";
    HANDLE file = CreateFileW(temporary_path.c_str(),
                              GENERIC_WRITE | READ_CONTROL, 0, &attributes,
                              CREATE_NEW, FILE_ATTRIBUTE_HIDDEN |
                                  FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    LocalFree(dacl);
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "machine shared grant temporary record creation failed");
        return false;
    }
    const bool wrote = write_all(file, encoded.data(), encoded.size()) &&
                       FlushFileBuffers(file) != FALSE;
    const bool acl_ok = wrote &&
        protected_acl_matches(file, catalog_.broker_sid_);
    CloseHandle(file);
    if (!acl_ok) {
        DeleteFileW(temporary_path.c_str());
        set_error(error, "machine shared grant temporary record write or ACL verification failed");
        return false;
    }
    if (!replace_published_record(temporary_path, final_path)) {
        DeleteFileW(temporary_path.c_str());
        set_error(error, "machine shared grant atomic replacement failed");
        return false;
    }
    MachineSharedGrantV1 verify{};
    std::vector<uint8_t> verify_encoded;
    if (!load_one_locked(final_path, &verify, error) ||
        !encode_grant_record(verify, &verify_encoded) ||
        verify_encoded != encoded) {
        set_error(error, "machine shared grant post-publication verification failed");
        return false;
    }
    set_error(error, "");
    return true;
}

bool MachineSharedGrantRegistry::load_all_locked(
    std::vector<MachineSharedGrantV1> *out, std::string *error) const
{
    if (out == nullptr) {
        set_error(error, "machine shared grant collection output is null");
        return false;
    }
    if (!catalog_.ensure_initialized_locked(error)) return false;

    std::vector<MachineSharedGrantV1> loaded;
    WIN32_FIND_DATAW item{};
    const std::wstring pattern = catalog_.root_path_ + L"\\*.fmg";
    HANDLE find = FindFirstFileW(pattern.c_str(), &item);
    if (find == INVALID_HANDLE_VALUE) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND) {
            out->clear();
            set_error(error, "");
            return true;
        }
        set_error(error, "machine shared grant enumeration failed");
        return false;
    }

    bool ok = true;
    do {
        const std::wstring filename(item.cFileName);
        fastfs_runtime_id filename_id{};
        if (loaded.size() >= kPersistentMountCatalogMaxEntries ||
            (item.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                      FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
            !parse_grant_filename(filename, &filename_id)) {
            ok = false;
            break;
        }
        MachineSharedGrantV1 grant{};
        if (!load_one_locked(catalog_.root_path_ + L"\\" + filename,
                             &grant, error) ||
            !fastfs_runtime_id_equal(&filename_id, &grant.grant_id)) {
            ok = false;
            break;
        }
        const auto duplicate_binding = std::find_if(
            loaded.begin(), loaded.end(), [&grant](const auto &existing) {
                return grant_binding_equal(existing, grant);
            });
        if (duplicate_binding != loaded.end()) {
            ok = false;
            break;
        }
        loaded.push_back(std::move(grant));
    } while (FindNextFileW(find, &item) != FALSE);
    const DWORD enumeration_error = GetLastError();
    FindClose(find);
    if (ok && enumeration_error != ERROR_NO_MORE_FILES) ok = false;
    if (!ok) {
        set_error(error, "machine shared grant registry contains an invalid, duplicate, or untrusted record");
        return false;
    }
    std::sort(loaded.begin(), loaded.end(),
        [](const auto &left, const auto &right) {
            return std::memcmp(left.grant_id.bytes, right.grant_id.bytes,
                               sizeof(left.grant_id.bytes)) < 0;
        });
    out->swap(loaded);
    set_error(error, "");
    return true;
}

bool MachineSharedGrantRegistry::load_all(
    std::vector<MachineSharedGrantV1> *out, std::string *error) const
{
    if (out == nullptr) {
        set_error(error, "machine shared grant collection output is null");
        return false;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    return load_all_locked(out, error);
}

fastfs_status_t MachineSharedGrantRegistry::save_next_revision(
    const MachineSharedGrantV1 &grant, uint64_t expected_revision,
    uint64_t *published_revision, std::string *error)
{
    if (published_revision != nullptr) *published_revision = 0;
    if (published_revision == nullptr ||
        expected_revision == std::numeric_limits<uint64_t>::max()) {
        set_error(error, "machine shared grant revision input is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    MachineSharedGrantV1 next = grant;
    next.revision = expected_revision + 1;
    if (!validate_machine_shared_grant_v1(next, error))
        return FASTFS_STATUS_INVALID_ARGUMENT;

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<MachineSharedGrantV1> current;
    if (!load_all_locked(&current, error)) return FASTFS_STATUS_INVALID_DATA;
    const auto found = std::find_if(current.begin(), current.end(),
        [&next](const auto &item) {
            return fastfs_runtime_id_equal(&item.grant_id, &next.grant_id);
        });

    if (expected_revision == 0) {
        if (found != current.end()) {
            set_error(error, "machine shared grant already exists");
            return FASTFS_STATUS_ALREADY_EXISTS;
        }
        if (next.state != MachineSharedGrantState::Prepared) {
            set_error(error, "new machine shared grant must begin Prepared");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }
        const auto duplicate_binding = std::find_if(
            current.begin(), current.end(), [&next](const auto &item) {
                return grant_binding_equal(item, next);
            });
        if (duplicate_binding != current.end()) {
            set_error(error, "mount/view/generation already has a machine grant");
            return FASTFS_STATUS_ALREADY_EXISTS;
        }
    } else {
        if (found == current.end()) {
            set_error(error, "machine shared grant does not exist");
            return FASTFS_STATUS_NOT_FOUND;
        }
        if (found->revision != expected_revision) {
            set_error(error, "machine shared grant revision changed");
            return FASTFS_STATUS_BUSY;
        }
        if (!grant_identity_equal(*found, next)) {
            set_error(error, "machine shared grant identity is immutable");
            return FASTFS_STATUS_INVALID_ARGUMENT;
        }
        if (!valid_grant_transition(found->state, next.state)) {
            set_error(error, "machine shared grant state transition is not allowed");
            return FASTFS_STATUS_ACCESS_DENIED;
        }
    }

    std::vector<uint8_t> encoded;
    if (!encode_grant_record(next, &encoded)) {
        set_error(error, "machine shared grant encoding failed");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    if (!catalog_.ensure_initialized_locked(error))
        return FASTFS_STATUS_ACCESS_DENIED;
    if (!save_one_locked(next, encoded, error)) return FASTFS_STATUS_IO;
    *published_revision = next.revision;
    set_error(error, "");
    return FASTFS_STATUS_OK;
}

fastfs_status_t MachineSharedGrantRegistry::remove(
    const fastfs_runtime_id &grant_id, uint64_t expected_revision,
    std::string *error)
{
    if (!valid_grant_id(grant_id) || expected_revision == 0) {
        set_error(error, "machine shared grant remove identity or revision is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<MachineSharedGrantV1> current;
    if (!load_all_locked(&current, error)) return FASTFS_STATUS_INVALID_DATA;
    const auto found = std::find_if(current.begin(), current.end(),
        [&grant_id](const auto &item) {
            return fastfs_runtime_id_equal(&item.grant_id, &grant_id);
        });
    if (found == current.end()) {
        set_error(error, "machine shared grant does not exist");
        return FASTFS_STATUS_NOT_FOUND;
    }
    if (found->revision != expected_revision) {
        set_error(error, "machine shared grant revision changed");
        return FASTFS_STATUS_BUSY;
    }
    if (found->state != MachineSharedGrantState::Revoking) {
        set_error(error, "machine shared grant must be Revoking before removal");
        return FASTFS_STATUS_ACCESS_DENIED;
    }
    if (!catalog_.ensure_initialized_locked(error))
        return FASTFS_STATUS_ACCESS_DENIED;
    const std::wstring path = grant_record_path(catalog_.root_path_, grant_id);
    if (DeleteFileW(path.c_str()) == FALSE) {
        set_error(error, "machine shared grant record could not be removed");
        return FASTFS_STATUS_IO;
    }
    set_error(error, "");
    return FASTFS_STATUS_OK;
}

bool MachineSharedGrantRegistry::find_by_id(
    const fastfs_runtime_id &grant_id, MachineSharedGrantV1 *out,
    std::string *error) const
{
    if (out == nullptr || !valid_grant_id(grant_id)) {
        set_error(error, "machine shared grant lookup identity or output is invalid");
        return false;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<MachineSharedGrantV1> current;
    if (!load_all_locked(&current, error)) return false;
    const auto found = std::find_if(current.begin(), current.end(),
        [&grant_id](const auto &item) {
            return fastfs_runtime_id_equal(&item.grant_id, &grant_id);
        });
    if (found == current.end()) {
        set_error(error, "machine shared grant was not found");
        return false;
    }
    *out = *found;
    set_error(error, "");
    return true;
}

namespace {

// FA07.23：既有纯 codec 原函数体移至独立库；持久读写路径与调用顺序不变。
using operation_codec::kMaximumRetryHistory;
using operation_codec::valid_operation_pipe_name;
using operation_codec::compute_operation_intent_digest;
using operation_codec::uncommitted_temporary_removed;
using operation_codec::digest_canonical_definition;
using operation_codec::operation_record_valid;
using operation_codec::encode_operation_record;
using operation_codec::decode_operation_record;

bool operation_key_path(const std::wstring &root,
                        const fastfs_request_key &key,
                        std::wstring *out)
{
    if (out == nullptr || !fastfs_request_key_is_valid(&key)) return false;
    static constexpr uint8_t domain[] = {
        'F', 'a', 's', 't', 'F', 'S', '.', 'M', 'o', 'u', 'n', 't',
        'O', 'p', 'e', 'r', 'a', 't', 'i', 'o', 'n', '.', 'K', 'e', 'y',
        '.', 'v', '1', 0
    };
    std::array<uint8_t, sizeof(domain) + sizeof(key.client_id.bytes) +
        sizeof(key.request_id.bytes)> input{};
    std::memcpy(input.data(), domain, sizeof(domain));
    std::memcpy(input.data() + sizeof(domain), key.client_id.bytes,
                sizeof(key.client_id.bytes));
    std::memcpy(input.data() + sizeof(domain) + sizeof(key.client_id.bytes),
                key.request_id.bytes, sizeof(key.request_id.bytes));
    std::array<uint8_t, kDigestSize> digest{};
    if (!sha256(input.data(), input.size(), digest.data())) return false;
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring name;
    try {
        name.reserve(digest.size() * 2 + 4);
        for (uint8_t byte : digest) {
            name.push_back(digits[byte >> 4]);
            name.push_back(digits[byte & 0x0f]);
        }
        *out = root + L"\\" + name + L".fmo";
    } catch (...) {
        return false;
    }
    return true;
}

bool operation_worker_plan_path(const std::wstring &root,
                                const fastfs_request_key &key,
                                std::wstring *out)
{
    if (out == nullptr) return false;
    std::wstring operation_path;
    if (!operation_key_path(root, key, &operation_path) ||
        operation_path.size() < 4 ||
        operation_path.compare(operation_path.size() - 4, 4, L".fmo") != 0) {
        return false;
    }
    operation_path.resize(operation_path.size() - 4);
    operation_path += L".fplan";
    if (operation_path.size() >= MAX_PATH) return false;
    *out = std::move(operation_path);
    return true;
}

bool same_mount_worker_plan(
    const fastfs::worker::MountWorkerPlan &left,
    const fastfs::worker::MountWorkerPlan &right)
{
    const auto same_id = [](const fastfs_runtime_id &a,
                            const fastfs_runtime_id &b) {
        return std::memcmp(&a, &b, sizeof(a)) == 0;
    };
    return same_id(left.mount_id, right.mount_id) &&
        same_id(left.worker_id, right.worker_id) &&
        fastfs_request_key_equal(&left.request_key, &right.request_key) != FALSE &&
        left.frontend == right.frontend && left.flags == right.flags &&
        left.requested_budget_bytes == right.requested_budget_bytes &&
        left.exposure_mode == right.exposure_mode &&
        left.required_capabilities == right.required_capabilities &&
        left.supported_capabilities == right.supported_capabilities &&
        same_id(left.view_id, right.view_id) &&
        same_id(left.generation_id, right.generation_id) &&
        left.source == right.source && left.mount_point == right.mount_point &&
        left.upper_path == right.upper_path &&
        left.shared_base_section == right.shared_base_section &&
        same_id(left.shared_cache_domain_id, right.shared_cache_domain_id) &&
        same_id(left.shared_view_id, right.shared_view_id) &&
        same_id(left.shared_generation_id, right.shared_generation_id) &&
        same_id(left.shared_pin_request_id, right.shared_pin_request_id) &&
        same_id(left.shared_unpin_request_id, right.shared_unpin_request_id) &&
        same_id(left.shared_grant_id, right.shared_grant_id) &&
        left.shared_grant_revision == right.shared_grant_revision &&
        left.shared_object_descriptor == right.shared_object_descriptor;
}

bool plan_file_is_regular(HANDLE file,
                          const std::vector<uint8_t> &broker_sid)
{
    BY_HANDLE_FILE_INFORMATION information{};
    return file != nullptr && file != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandle(file, &information) != FALSE &&
        (information.dwFileAttributes &
            (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        protected_acl_matches(file, broker_sid);
}

bool read_verified_worker_plan_file(
    const std::wstring &path,
    const std::vector<uint8_t> &broker_sid,
    const fastfs::worker::MountWorkerPlan &expected,
    std::string *error)
{
    HANDLE pin = CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (pin == INVALID_HANDLE_VALUE) {
        set_error(error, "worker plan file could not be opened for verification");
        return false;
    }
    const bool safe = plan_file_is_regular(pin, broker_sid);
    fastfs::worker::MountWorkerPlan actual;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    if (!safe) {
        CloseHandle(pin);
        set_error(error, "worker plan file protected ACL or identity mismatch");
        return false;
    }
    const bool decoded = fastfs::worker::read_mount_worker_plan(
        path, &actual, &status, &plan_error);
    if (!decoded) {
        CloseHandle(pin);
        set_error(error, "worker plan file decode failed after publication");
        return false;
    }
    const bool still_safe = plan_file_is_regular(pin, broker_sid);
    CloseHandle(pin);
    if (!still_safe) {
        set_error(error, "worker plan file ACL changed during verification");
        return false;
    }
    if (!same_mount_worker_plan(actual, expected)) {
        set_error(error, "worker plan durable contents mismatch");
        return false;
    }
    set_error(error, "");
    return true;
}

bool publish_protected_worker_plan(
    const std::wstring &root,
    const std::vector<uint8_t> &broker_sid,
    const fastfs_request_key &request_key,
    const fastfs::worker::MountWorkerPlan &plan,
    std::wstring *out_path,
    std::string *error)
{
    if (out_path == nullptr) {
        set_error(error, "worker plan path output is null");
        return false;
    }
    out_path->clear();
    std::wstring final_path;
    if (!operation_worker_plan_path(root, request_key, &final_path)) {
        set_error(error, "worker plan destination path is invalid");
        return false;
    }

    const DWORD destination_attributes = GetFileAttributesW(final_path.c_str());
    if (destination_attributes != INVALID_FILE_ATTRIBUTES) {
        if (!read_verified_worker_plan_file(final_path, broker_sid,
                                            plan, error)) return false;
        *out_path = final_path;
        return true;
    }
    DWORD attribute_error = GetLastError();
    if (attribute_error != ERROR_FILE_NOT_FOUND &&
        attribute_error != ERROR_PATH_NOT_FOUND) {
        set_error(error, "worker plan destination identity could not be checked");
        return false;
    }

    std::array<uint8_t, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(),
                        static_cast<ULONG>(random.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        set_error(error, "worker plan temporary name generation failed");
        return false;
    }
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring suffix;
    try {
        suffix.reserve(random.size() * 2);
        for (uint8_t byte : random) {
            suffix.push_back(digits[byte >> 4]);
            suffix.push_back(digits[byte & 0x0f]);
        }
    } catch (...) {
        set_error(error, "worker plan temporary name allocation failed");
        return false;
    }
    const std::wstring temporary_path = root + L"\\.wp-" + suffix + L".tmp";
    if (temporary_path.size() >= MAX_PATH) {
        set_error(error, "worker plan temporary path exceeds the bounded path limit");
        return false;
    }

    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    std::vector<uint8_t> encoded_plan;
    if (!fastfs::worker::encode_mount_worker_plan(
            plan, &encoded_plan, &status, &plan_error)) {
        set_error(error, "worker plan encoding failed");
        return false;
    }

    SECURITY_DESCRIPTOR descriptor{};
    PACL dacl = nullptr;
    if (!build_protected_security_descriptor(
            broker_sid, &descriptor, &dacl)) {
        set_error(error, "worker plan protected DACL construction failed");
        return false;
    }
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    HANDLE temporary = CreateFileW(temporary_path.c_str(),
        GENERIC_WRITE | READ_CONTROL, 0, &attributes, CREATE_NEW,
        FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    LocalFree(dacl);
    if (temporary == INVALID_HANDLE_VALUE) {
        const DWORD open_error = GetLastError();
        set_error(error, ("worker plan temporary protected file creation failed (win32=" +
            std::to_string(static_cast<unsigned long>(open_error)) + ")").c_str());
        return false;
    }
    const bool wrote = write_all(temporary, encoded_plan.data(),
                                 encoded_plan.size()) &&
        FlushFileBuffers(temporary) != FALSE &&
        plan_file_is_regular(temporary, broker_sid);
    CloseHandle(temporary);
    if (!wrote) {
        DeleteFileW(temporary_path.c_str());
        set_error(error, "worker plan temporary write, flush, or protected ACL verification failed");
        return false;
    }

    if (MoveFileExW(temporary_path.c_str(), final_path.c_str(),
                    MOVEFILE_WRITE_THROUGH) == FALSE) {
        const DWORD move_error = GetLastError();
        DeleteFileW(temporary_path.c_str());
        if ((move_error == ERROR_ALREADY_EXISTS ||
             move_error == ERROR_FILE_EXISTS) &&
            read_verified_worker_plan_file(final_path, broker_sid,
                                           plan, error)) {
            *out_path = final_path;
            return true;
        }
        if (move_error == ERROR_ALREADY_EXISTS ||
            move_error == ERROR_FILE_EXISTS) return false;
        set_error(error, "worker plan atomic publication failed");
        return false;
    }
    if (!read_verified_worker_plan_file(final_path, broker_sid, plan, error))
        return false;
    *out_path = final_path;
    return true;
}

bool same_operation_key(const fastfs_request_key &left,
                        const fastfs_request_key &right)
{
    return fastfs_request_key_equal(&left, &right) != FALSE;
}

bool operation_is_active_for_mount(
    const PersistentMountOperationRecord &operation) noexcept
{
    return operation.phase != PersistentMountOperationPhase::Cancelled &&
        operation.phase != PersistentMountOperationPhase::Removed;
}

bool exact_owner_fence_matches(
    const PersistentMountOperationRecord &operation,
    const PersistentMountOperationRecoveryEvidence &evidence)
{
    return evidence.owner_fenced && evidence.owner_fence_revision != 0 &&
        evidence.owner_fence_service_epoch == evidence.current_service_epoch &&
        fastfs_runtime_id_equal(&evidence.fenced_worker_id,
                                &operation.worker_id) &&
        evidence.fenced_worker_pid == operation.worker_pid &&
        evidence.fenced_worker_creation_time ==
            operation.worker_creation_time;
}

bool current_ready_evidence_matches(
    const PersistentMountOperationRecord &operation,
    const PersistentMountOperationRecoveryEvidence &evidence)
{
    return evidence.current_service_epoch != 0 &&
        evidence.worker == PersistentMountOperationWorkerObservation::ExactAlive &&
        fastfs_runtime_id_equal(&evidence.observed_worker_id,
                                &operation.worker_id) &&
        evidence.observed_worker_pid == operation.worker_pid &&
        evidence.observed_worker_creation_time ==
            operation.worker_creation_time &&
        evidence.worker_registration_matches &&
        evidence.registration_epoch == evidence.current_service_epoch &&
        evidence.worker_control_ready &&
        evidence.catalog ==
            PersistentMountOperationCatalogObservation::ExactTargetCommitted &&
        evidence.observed_catalog_revision ==
            operation.target_definition.revision;
}

bool ready_worker_before_catalog_commit_matches(
    const PersistentMountOperationRecord &operation,
    const PersistentMountOperationRecoveryEvidence &evidence)
{
    /* WorkerIdentified 可跨 Service restart 收口：调用者必须先以精确 PID /
     * create-time 重开进程，并在 current_service_epoch 完成 admission、
     * control READY 和 registration proof。旧 journal epoch 本身不是当前权限。 */
    return evidence.current_service_epoch != 0 &&
        evidence.worker == PersistentMountOperationWorkerObservation::ExactAlive &&
        fastfs_runtime_id_equal(&evidence.observed_worker_id,
                                &operation.worker_id) &&
        evidence.observed_worker_pid == operation.worker_pid &&
        evidence.observed_worker_creation_time ==
            operation.worker_creation_time &&
        evidence.worker_registration_matches &&
        evidence.registration_epoch == evidence.current_service_epoch &&
        evidence.worker_control_ready &&
        ((evidence.catalog ==
              PersistentMountOperationCatalogObservation::AtExpectedRevision &&
          evidence.observed_catalog_revision ==
              operation.expected_catalog_revision) ||
         (evidence.catalog ==
              PersistentMountOperationCatalogObservation::ExactTargetCommitted &&
          evidence.observed_catalog_revision ==
              operation.target_definition.revision));
}

bool save_operation_bytes(const std::wstring &root,
                          const std::vector<uint8_t> &broker_sid,
                          const std::wstring &final_path,
                          const std::vector<uint8_t> &encoded,
                          PersistentMountOperationJournalFaultInjector fault_injector,
                          void *fault_context,
                          std::string *error)
{
    SECURITY_DESCRIPTOR descriptor{};
    PACL dacl = nullptr;
    if (!build_protected_security_descriptor(broker_sid, &descriptor, &dacl)) {
        set_error(error, "operation journal security descriptor construction failed");
        return false;
    }
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    std::array<uint8_t, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        LocalFree(dacl);
        set_error(error, "operation journal temporary name generation failed");
        return false;
    }
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring suffix;
    suffix.reserve(random.size() * 2);
    for (uint8_t byte : random) {
        suffix.push_back(hex[byte >> 4]);
        suffix.push_back(hex[byte & 0x0f]);
    }
    const std::wstring temporary_path = root + L"\\.pending-op-" + suffix + L".tmp";
    HANDLE file = CreateFileW(temporary_path.c_str(), GENERIC_WRITE | READ_CONTROL,
                              0, &attributes, CREATE_NEW,
                              FILE_ATTRIBUTE_HIDDEN |
                                  FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    LocalFree(dacl);
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "operation journal temporary record creation failed");
        return false;
    }
    const bool wrote = write_all(file, encoded.data(), encoded.size());
    if (!wrote) {
        CloseHandle(file);
        DeleteFileW(temporary_path.c_str());
        set_error(error, "operation journal temporary write failed");
        return false;
    }
    if (fault_injector != nullptr &&
        fault_injector(fault_context,
            PersistentMountOperationJournalWritePoint::AfterWriteBeforeFlush)) {
        CloseHandle(file);
        set_error(error, "injected operation journal failure after write before flush");
        return false; /* Simulated process loss: preserve the uncommitted temp file. */
    }
    if (FlushFileBuffers(file) == FALSE) {
        CloseHandle(file);
        DeleteFileW(temporary_path.c_str());
        set_error(error, "operation journal temporary flush failed");
        return false;
    }
    const bool acl_ok = protected_acl_matches(file, broker_sid);
    CloseHandle(file);
    if (!acl_ok) {
        DeleteFileW(temporary_path.c_str());
        set_error(error, "operation journal temporary ACL verification failed");
        return false;
    }
    if (fault_injector != nullptr &&
        fault_injector(fault_context,
            PersistentMountOperationJournalWritePoint::AfterFlushBeforeReplace)) {
        set_error(error, "injected operation journal failure after flush before replace");
        return false; /* Simulated process loss: preserve the durable temp file. */
    }
    if (!replace_published_record(temporary_path, final_path)) {
        const DWORD failure = GetLastError();
        DeleteFileW(temporary_path.c_str());
        const std::string detail = "operation journal atomic replacement failed platform=" +
            std::to_string(failure);
        set_error(error, detail.c_str());
        return false;
    }
    set_error(error, "");
    return true;
}

} // namespace

PersistentMountOperationRecoveryAction reconcile_persistent_mount_operation(
    const PersistentMountOperationRecord &operation,
    const PersistentMountOperationRecoveryEvidence &evidence) noexcept
{
    if (!operation_record_valid(operation) || evidence.current_service_epoch == 0)
        return PersistentMountOperationRecoveryAction::Invalid;

    /* durable terminal/removal phases cannot enter mount launch/recovery paths. */
    if (operation.phase == PersistentMountOperationPhase::Cancelled)
        return PersistentMountOperationRecoveryAction::Cancelled;
    if (operation.phase == PersistentMountOperationPhase::Removing)
        return PersistentMountOperationRecoveryAction::RemovalPending;
    if (operation.phase == PersistentMountOperationPhase::Removed) {
        if (evidence.catalog ==
                PersistentMountOperationCatalogObservation::Absent)
            return PersistentMountOperationRecoveryAction::Removed;
        if (evidence.catalog ==
                PersistentMountOperationCatalogObservation::ExactTargetCommitted &&
            evidence.observed_catalog_revision ==
                operation.target_definition.revision)
            return PersistentMountOperationRecoveryAction::FinalizeRemovedCatalog;
        return PersistentMountOperationRecoveryAction::RecoveryPending;
    }

    if (operation.phase == PersistentMountOperationPhase::Accepted) {
        if (operation.target_definition.lifetime == MountLifetime::Temporary &&
            evidence.current_service_epoch != operation.service_epoch)
            return PersistentMountOperationRecoveryAction::RecoveryPending;
        if (evidence.catalog ==
                PersistentMountOperationCatalogObservation::AtExpectedRevision &&
            evidence.observed_catalog_revision ==
                operation.expected_catalog_revision &&
            evidence.worker == PersistentMountOperationWorkerObservation::None) {
            return PersistentMountOperationRecoveryAction::StartNeverLaunched;
        }
        return PersistentMountOperationRecoveryAction::RecoveryPending;
    }

    /* CreateProcess 可能已返回但 PID 尚未持久化；不能用“查无 PID”重放。 */
    if (operation.phase == PersistentMountOperationPhase::LaunchArmed)
        return PersistentMountOperationRecoveryAction::RecoveryPending;

    const bool exact_identity =
        fastfs_runtime_id_equal(&evidence.observed_worker_id,
                                &operation.worker_id) &&
        evidence.observed_worker_pid == operation.worker_pid &&
        evidence.observed_worker_creation_time ==
            operation.worker_creation_time;
    if (!exact_identity ||
        evidence.worker == PersistentMountOperationWorkerObservation::Unknown ||
        evidence.worker == PersistentMountOperationWorkerObservation::None ||
        evidence.worker == PersistentMountOperationWorkerObservation::IdentityMismatch)
        return PersistentMountOperationRecoveryAction::RecoveryPending;

    const bool catalog_target =
        evidence.catalog ==
            PersistentMountOperationCatalogObservation::ExactTargetCommitted &&
        evidence.observed_catalog_revision ==
            operation.target_definition.revision;
    const bool catalog_expected =
        evidence.catalog ==
            PersistentMountOperationCatalogObservation::AtExpectedRevision &&
        evidence.observed_catalog_revision == operation.expected_catalog_revision;
    if (evidence.catalog == PersistentMountOperationCatalogObservation::Conflict)
        return PersistentMountOperationRecoveryAction::RecoveryPending;

    /* 一旦曾提交 target，旧 expected/缺失状态就不能再解释成首次发布窗口。
     * 否则 Ready 后 REMOVE 会让旧操作重新进入 reattach/retry 路径。 */
    const bool has_durable_catalog_commit =
        operation.phase == PersistentMountOperationPhase::CatalogCommitted ||
        operation.phase == PersistentMountOperationPhase::Ready ||
        operation.committed_catalog_revision ==
            operation.target_definition.revision;
    if (has_durable_catalog_commit && !catalog_target)
        return PersistentMountOperationRecoveryAction::RecoveryPending;

    if (evidence.worker == PersistentMountOperationWorkerObservation::ExactAlive) {
        if (catalog_target && current_ready_evidence_matches(operation, evidence)) {
            if (operation.phase == PersistentMountOperationPhase::Ready)
                return PersistentMountOperationRecoveryAction::ReadyByCurrentEvidence;
            if (operation.committed_catalog_revision ==
                operation.target_definition.revision) {
                return PersistentMountOperationRecoveryAction::ReadyTransitionAdmissible;
            }
            return PersistentMountOperationRecoveryAction::CatalogCommitReceiptPending;
        }
        return PersistentMountOperationRecoveryAction::ReattachExistingWorker;
    }

    if (evidence.worker == PersistentMountOperationWorkerObservation::ExactDead &&
        operation.target_definition.lifetime == MountLifetime::Persistent &&
        exact_owner_fence_matches(operation, evidence) &&
        (catalog_target || (!has_durable_catalog_commit && catalog_expected)) &&
        operation.launch_attempts <
            operation.target_definition.maximum_recovery_attempts) {
        return PersistentMountOperationRecoveryAction::RetryAfterExactDeathAndFence;
    }
    return PersistentMountOperationRecoveryAction::RecoveryPending;
}

PersistentMountOperationJournal::PersistentMountOperationJournal(
    PersistentMountCatalog &catalog,
    PersistentMountOperationJournalFaultInjector fault_injector,
    void *fault_context) noexcept
    : catalog_(catalog),
      fault_injector_(fault_injector),
      fault_context_(fault_context)
{
}

bool PersistentMountOperationJournal::inject_fault(
    PersistentMountOperationJournalWritePoint point) const noexcept
{
    return fault_injector_ != nullptr &&
           fault_injector_(fault_context_, point);
}

bool PersistentMountOperationJournal::load_one_locked(
    const std::wstring &path, PersistentMountOperationRecord *out,
    std::string *error) const
{
    if (out == nullptr) {
        set_error(error, "operation journal load output is null");
        return false;
    }
    // 保持完整 snapshot 的读 pin；发布者对瞬时替换冲突作有界重试。
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL,
                              FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL |
                                  FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "operation journal record could not be opened");
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const bool safe_file = GetFileInformationByHandle(file, &info) != FALSE &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        protected_acl_matches(file, catalog_.broker_sid_);
    std::vector<uint8_t> bytes;
    const bool read_ok = safe_file && read_file_bytes(file, &bytes);
    if (read_ok) (void)inject_fault(
        PersistentMountOperationJournalWritePoint::ReadSnapshotBeforeClose);
    CloseHandle(file);
    if (!read_ok || !decode_operation_record(bytes, out)) {
        set_error(error, "operation journal record ACL, framing, digest, or fields are invalid");
        return false;
    }
    std::wstring expected_path;
    if (!operation_key_path(catalog_.root_path_, out->request_key, &expected_path) ||
        _wcsicmp(expected_path.c_str(), path.c_str()) != 0) {
        set_error(error, "operation journal filename does not match request key");
        return false;
    }
    set_error(error, "");
    return true;
}

bool PersistentMountOperationJournal::load_all_locked(
    std::vector<PersistentMountOperationRecord> *out,
    std::string *error) const
{
    if (out == nullptr || !catalog_.ensure_initialized_locked(error)) return false;
    std::vector<PersistentMountOperationRecord> loaded;
    WIN32_FIND_DATAW item{};
    const std::wstring pattern = catalog_.root_path_ + L"\\*.fmo";
    HANDLE find = FindFirstFileW(pattern.c_str(), &item);
    if (find == INVALID_HANDLE_VALUE) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND) {
            out->clear();
            set_error(error, "");
            return true;
        }
        set_error(error, "operation journal enumeration failed");
        return false;
    }
    bool ok = true;
    do {
        const std::wstring filename(item.cFileName);
        if (loaded.size() >= kMaximumRecords ||
            (item.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                      FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            ok = false;
            break;
        }
        PersistentMountOperationRecord record{};
        if (!load_one_locked(catalog_.root_path_ + L"\\" + filename,
                             &record, error)) {
            ok = false;
            break;
        }
        loaded.push_back(std::move(record));
    } while (FindNextFileW(find, &item) != FALSE);
    const DWORD enumeration_error = GetLastError();
    FindClose(find);
    if (ok && enumeration_error != ERROR_NO_MORE_FILES) ok = false;
    if (!ok) {
        set_error(error, "operation journal contains an invalid, duplicate, or untrusted record");
        return false;
    }
    std::sort(loaded.begin(), loaded.end(), [](const auto &left, const auto &right) {
        const int client = std::memcmp(left.request_key.client_id.bytes,
                                       right.request_key.client_id.bytes,
                                       sizeof(left.request_key.client_id.bytes));
        return client != 0 ? client < 0 :
            std::memcmp(left.request_key.request_id.bytes,
                        right.request_key.request_id.bytes,
                        sizeof(left.request_key.request_id.bytes)) < 0;
    });
    out->swap(loaded);
    set_error(error, "");
    return true;
}

bool PersistentMountOperationJournal::save_one_locked(
    const PersistentMountOperationRecord &record, std::string *error) const
{
    if (!operation_record_valid(record)) {
        set_error(error, "operation journal record fields are invalid");
        return false;
    }
    std::wstring final_path;
    std::vector<uint8_t> encoded;
    if (!operation_key_path(catalog_.root_path_, record.request_key, &final_path) ||
        !encode_operation_record(record, &encoded)) {
        set_error(error, "operation journal record encoding failed");
        return false;
    }

    const DWORD attributes = GetFileAttributesW(final_path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if ((attributes & (FILE_ATTRIBUTE_DIRECTORY |
                           FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            set_error(error, "existing operation journal target is not a regular file");
            return false;
        }
        PersistentMountOperationRecord previous{};
        if (!load_one_locked(final_path, &previous, error) ||
            !same_operation_key(previous.request_key, record.request_key) ||
            previous.record_revision == UINT64_MAX ||
            record.record_revision != previous.record_revision + 1) {
            set_error(error, "operation journal revision changed or record is invalid");
            return false;
        }
    } else {
        const DWORD detail = GetLastError();
        if ((detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PATH_NOT_FOUND) ||
            record.record_revision != 1) {
            set_error(error, "operation journal target identity or initial revision is invalid");
            return false;
        }
    }
    if (!save_operation_bytes(catalog_.root_path_, catalog_.broker_sid_,
                              final_path, encoded, fault_injector_,
                              fault_context_, error)) return false;
    if (inject_fault(
            PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify)) {
        set_error(error, "injected operation journal failure after replace before verify; reload by key before retry");
        return false;
    }
    PersistentMountOperationRecord verified{};
    std::vector<uint8_t> verified_bytes;
    if (!load_one_locked(final_path, &verified, error) ||
        !encode_operation_record(verified, &verified_bytes) ||
        verified_bytes != encoded) {
        set_error(error, "operation journal post-publication verification failed; reload by key before retry");
        return false;
    }
    set_error(error, "");
    return true;
}

bool PersistentMountOperationJournal::catalog_matches_locked(
    const PersistentMountOperationRecord &record,
    PersistentMountOperationCatalogObservation observation,
    std::string *error) const
{
    if (!catalog_.ensure_initialized_locked(error)) return false;
    if (observation !=
            PersistentMountOperationCatalogObservation::AtExpectedRevision &&
        observation !=
            PersistentMountOperationCatalogObservation::ExactTargetCommitted) {
        set_error(error, "catalog observation is not a verifiable state");
        return false;
    }
    const std::string mount_id = id_hex(record.target_definition.mount_id);
    const std::wstring path = catalog_.root_path_ + L"\\" +
        std::wstring(mount_id.begin(), mount_id.end()) + L".fpm";
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD detail = GetLastError();
        if (observation ==
                PersistentMountOperationCatalogObservation::AtExpectedRevision &&
            record.expected_catalog_revision == 0 &&
            (detail == ERROR_FILE_NOT_FOUND || detail == ERROR_PATH_NOT_FOUND)) {
            set_error(error, "");
            return true;
        }
        set_error(error, "catalog record is absent or cannot be inspected at the required revision");
        return false;
    }
    if ((attributes & (FILE_ATTRIBUTE_DIRECTORY |
                       FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        set_error(error, "catalog target is not a regular record");
        return false;
    }
    PersistentMountDefinition current{};
    if (!catalog_.load_one_locked(path, &current, error)) return false;
    const bool matches = observation ==
            PersistentMountOperationCatalogObservation::AtExpectedRevision
        ? current.revision == record.expected_catalog_revision
        : current.revision == record.target_definition.revision &&
              definition_equal(current, record.target_definition);
    if (!matches) {
        set_error(error, "catalog revision or canonical definition differs from operation evidence");
        return false;
    }
    set_error(error, "");
    return true;
}

PersistentMountOperationJournalResult PersistentMountOperationJournal::accept(
    uint64_t service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    const PersistentMountDefinition &definition,
    uint64_t expected_catalog_revision,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || service_epoch == 0 ||
        !fastfs_request_key_is_valid(&request_key) ||
        !valid_sid_bytes(subject_sid) ||
        expected_catalog_revision == std::numeric_limits<uint64_t>::max()) {
        set_error(error, "operation journal accept input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }

    PersistentMountOperationRecord created{};
    created.request_key = request_key;
    created.subject_sid = subject_sid;
    created.expected_catalog_revision = expected_catalog_revision;
    created.target_definition = definition;
    created.target_definition.revision = expected_catalog_revision + 1;
    created.record_revision = 1;
    created.service_epoch = service_epoch;
    created.phase = PersistentMountOperationPhase::Accepted;
    created.owner_disposition = definition.shared_base_section
        ? PersistentMountOwnerDisposition::OwnerPinRequired
        : PersistentMountOwnerDisposition::NoOwner;
    if (!validate_persistent_mount_definition(created.target_definition, error) ||
        !persistent_mount_worker_id(created.target_definition.mount_id,
                                    &created.worker_id)) {
        set_error(error, "operation journal target definition is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    /*
     * directory_identity 是受理时对挂载点的**观测**，不是调用方 intent：
     * provider 可能在首次受理后原子创建挂载点，于是同 key 的重试会从
     * "不存在"变成"已存在并带 identity"。若把这个观测算进 intent digest，
     * 合法重试会被判成 Conflict 并回 BUSY（固定实例 durable 入口即此）。
     * 因此 digest 只覆盖调用方可控的 intent；记录本身仍保存完整观测值。
     * 记录校验必须用同一份规范化，见 digest_canonical_definition。
     */
    std::vector<uint8_t> encoded_definition;
    if (!encode_persistent_mount_definition(
            digest_canonical_definition(created.target_definition),
            &encoded_definition) ||
        !compute_operation_intent_digest(
            created.request_key, created.subject_sid,
            created.expected_catalog_revision, encoded_definition,
            &created.intent_digest)) {
        set_error(error, "operation journal intent canonicalization failed");
        return PersistentMountOperationJournalResult::Invalid;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    if (!catalog_.ensure_initialized_locked(error))
        return PersistentMountOperationJournalResult::Io;
    std::vector<PersistentMountOperationRecord> existing;
    if (!load_all_locked(&existing, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(existing.begin(), existing.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found != existing.end()) {
        if (found->intent_digest != created.intent_digest) {
            set_error(error, "request key was already used for a different intent");
            return PersistentMountOperationJournalResult::Conflict;
        }
        *out = *found;
        set_error(error, "");
        if (found->phase == PersistentMountOperationPhase::Cancelled)
            return PersistentMountOperationJournalResult::Cancelled;
        if (found->phase == PersistentMountOperationPhase::Removing)
            return PersistentMountOperationJournalResult::RemovalInProgress;
        if (found->phase == PersistentMountOperationPhase::Removed)
            return PersistentMountOperationJournalResult::Removed;
        return PersistentMountOperationJournalResult::Replay;
    }
    const auto active_mount = std::find_if(
        existing.begin(), existing.end(),
        [&created](const PersistentMountOperationRecord &item) {
            return operation_is_active_for_mount(item) &&
                fastfs_runtime_id_equal(
                    &item.target_definition.mount_id,
                    &created.target_definition.mount_id);
        });
    if (active_mount != existing.end()) {
        /* One stable mount ID names one Service-owned Worker lifecycle. A
         * second request key must not create an ambiguous REMOVE target. */
        set_error(error,
            "mount ID already has a nonterminal durable operation");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (existing.size() >= kMaximumRecords) {
        set_error(error, "operation journal retention capacity is exhausted");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (!save_one_locked(created, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(created);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Created;
}

fastfs_status_t PersistentMountOperationJournal::
save_mount_next_revision_if_no_active_operation(
    const PersistentMountDefinition &definition,
    uint64_t expected_catalog_revision,
    uint64_t *published_revision,
    std::string *error)
{
    if (published_revision != nullptr) *published_revision = 0;
    if (published_revision == nullptr ||
        expected_catalog_revision == std::numeric_limits<uint64_t>::max() ||
        !fastfs_runtime_id_is_valid(&definition.mount_id) ||
        fastfs_runtime_id_is_zero(&definition.mount_id)) {
        set_error(error, "guarded mount catalog CAS input is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> operations;
    if (!load_all_locked(&operations, error))
        return FASTFS_STATUS_INVALID_DATA;
    const auto active = std::find_if(
        operations.begin(), operations.end(), [&definition](const auto &item) {
            return operation_is_active_for_mount(item) &&
                fastfs_runtime_id_equal(
                    &item.target_definition.mount_id, &definition.mount_id);
        });
    if (active != operations.end()) {
        set_error(error,
            "persistent mount is owned by a nonterminal operation");
        return FASTFS_STATUS_BUSY;
    }

    return catalog_.save_next_revision_locked(
        definition, expected_catalog_revision, published_revision, error);
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::cancel_accepted(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    uint64_t expected_record_revision,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        !fastfs_request_key_is_valid(&request_key) ||
        !valid_sid_bytes(subject_sid) || expected_record_revision == 0) {
        set_error(error, "operation journal cancel input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }

    /* 同鎖序列化 CANCEL 與 arm_launch；恰有一方能离开 Accepted。 */
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end() || found->subject_sid != subject_sid) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    *out = *found;
    if (found->phase == PersistentMountOperationPhase::Cancelled) {
        set_error(error, "");
        return PersistentMountOperationJournalResult::Cancelled;
    }
    if (found->phase != PersistentMountOperationPhase::Accepted ||
        found->record_revision != expected_record_revision ||
        found->record_revision == UINT64_MAX) {
        set_error(error,
            "operation is no longer Accepted or cancel revision is stale");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (!catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::AtExpectedRevision,
            error)) {
        set_error(error,
            "catalog no longer matches the operation's expected revision");
        return PersistentMountOperationJournalResult::Conflict;
    }

    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.service_epoch = current_service_epoch;
    next.phase = PersistentMountOperationPhase::Cancelled;
    next.launch_protocol = PersistentMountLaunchProtocol::None;
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::begin_removal(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        !fastfs_request_key_is_valid(&request_key) ||
        !valid_sid_bytes(subject_sid) || expected_record_revision == 0) {
        set_error(error, "operation journal begin-removal input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key, &subject_sid](const auto &item) {
            return same_operation_key(item.request_key, request_key) &&
                   item.subject_sid == subject_sid;
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    *out = *found;
    if (found->phase == PersistentMountOperationPhase::Removing) {
        set_error(error, "");
        return PersistentMountOperationJournalResult::RemovalInProgress;
    }
    if (found->phase == PersistentMountOperationPhase::Removed) {
        set_error(error, "");
        return PersistentMountOperationJournalResult::Removed;
    }
    if (found->phase != PersistentMountOperationPhase::Ready ||
        found->record_revision != expected_record_revision ||
        found->record_revision == UINT64_MAX ||
        !current_ready_evidence_matches(*found, evidence)) {
        set_error(error,
            "exact current READY Worker evidence and record revision are required before removal");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (!catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::ExactTargetCommitted,
            error)) {
        set_error(error,
            "persistent catalog does not contain the exact READY target before removal");
        return PersistentMountOperationJournalResult::Conflict;
    }

    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.service_epoch = current_service_epoch;
    next.phase = PersistentMountOperationPhase::Removing;
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::complete_removal(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        !fastfs_request_key_is_valid(&request_key) ||
        !valid_sid_bytes(subject_sid) || expected_record_revision == 0) {
        set_error(error, "operation journal complete-removal input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key, &subject_sid](const auto &item) {
            return same_operation_key(item.request_key, request_key) &&
                   item.subject_sid == subject_sid;
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    *out = *found;
    if (found->phase == PersistentMountOperationPhase::Removed) {
        if (found->record_revision == expected_record_revision) {
            set_error(error, "");
            return PersistentMountOperationJournalResult::Removed;
        }
        set_error(error, "removed operation revision changed");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (found->phase != PersistentMountOperationPhase::Removing ||
        found->record_revision != expected_record_revision ||
        found->record_revision == UINT64_MAX) {
        set_error(error,
            "operation is not at the expected durable Removing revision");
        return PersistentMountOperationJournalResult::Busy;
    }

    const bool exact_dead_worker =
        evidence.worker == PersistentMountOperationWorkerObservation::ExactDead &&
        fastfs_runtime_id_equal(&evidence.observed_worker_id, &found->worker_id) &&
        evidence.observed_worker_pid == found->worker_pid &&
        evidence.observed_worker_creation_time == found->worker_creation_time;
    if (!exact_dead_worker || !evidence.worker_registration_cleared ||
        evidence.registration_epoch != current_service_epoch ||
        !exact_owner_fence_matches(*found, evidence)) {
        set_error(error,
            "exact Worker exit, current-epoch registration clearance, and owner fence are required");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (!catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::ExactTargetCommitted,
            error)) {
        set_error(error,
            "persistent catalog changed before durable Removed tombstone");
        return PersistentMountOperationJournalResult::Conflict;
    }

    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.service_epoch = current_service_epoch;
    next.phase = PersistentMountOperationPhase::Removed;
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::complete_expired_temporary_mount(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    return complete_dead_temporary_mount(false, current_service_epoch, request_key,
        subject_sid, expected_record_revision, evidence, out, error);
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::complete_failed_temporary_mount(
    uint64_t current_service_epoch, const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid, uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out, std::string *error)
{
    return complete_dead_temporary_mount(true, current_service_epoch, request_key,
        subject_sid, expected_record_revision, evidence, out, error);
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::complete_dead_temporary_mount(
    bool failed_current_launch,
    uint64_t current_service_epoch, const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid, uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out, std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        !fastfs_request_key_is_valid(&request_key) || !valid_sid_bytes(subject_sid) ||
        expected_record_revision == 0) {
        set_error(error, "dead temporary removal input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error)) return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key, &subject_sid](const auto &item) {
            return same_operation_key(item.request_key, request_key) && item.subject_sid == subject_sid;
        });
    if (found == records.end()) return PersistentMountOperationJournalResult::NotFound;
    *out = *found;
    const bool committed_phase = found->phase == PersistentMountOperationPhase::Ready ||
        found->phase == PersistentMountOperationPhase::CatalogCommitted ||
        found->phase == PersistentMountOperationPhase::Removing;
    const bool uncommitted_phase =
        found->phase == PersistentMountOperationPhase::WorkerIdentified &&
        found->committed_catalog_revision == 0 &&
        found->expected_catalog_revision == 0 && found->retry_history.empty();
    const bool eligible_launch = failed_current_launch
        ? (uncommitted_phase && found->service_epoch == current_service_epoch &&
           found->launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1 &&
           found->launch_attempts == 1 &&
           persistent_mount_supports_temporary_job_scope(*found) &&
           evidence.catalog == PersistentMountOperationCatalogObservation::AtExpectedRevision)
        : ((committed_phase || uncommitted_phase) && found->service_epoch != current_service_epoch);
    if (!eligible_launch ||
        found->target_definition.lifetime != MountLifetime::Temporary ||
        found->target_definition.shared_base_section ||
        found->owner_disposition != PersistentMountOwnerDisposition::NoOwner ||
        (found->launch_protocol != PersistentMountLaunchProtocol::LegacyUnpinned &&
         found->launch_protocol != PersistentMountLaunchProtocol::TemporaryJobScopedV1) ||
        found->record_revision != expected_record_revision || found->record_revision == UINT64_MAX ||
        found->worker_pid == 0 || found->worker_creation_time == 0 ||
        (committed_phase && found->committed_catalog_revision != found->target_definition.revision) ||
        evidence.worker != PersistentMountOperationWorkerObservation::ExactDead ||
        !fastfs_runtime_id_equal(&evidence.observed_worker_id, &found->worker_id) ||
        evidence.observed_worker_pid != found->worker_pid ||
        evidence.observed_worker_creation_time != found->worker_creation_time ||
        !evidence.worker_registration_cleared || evidence.worker_registration_matches ||
        evidence.registration_epoch != current_service_epoch ||
        !exact_owner_fence_matches(*found, evidence) ||
        evidence.owner_fence_revision != found->record_revision) {
        set_error(error, "dead temporary removal requires eligible identified NoOwner and exact-death fences");
        return PersistentMountOperationJournalResult::Busy;
    }
    /* 当前 epoch 的失败首启只接 catalog absent；旧 epoch 保留 absent 或已发布
     * exact target 的原恢复合同。未知/冲突/不可读不能当作 absent。 */
    const bool catalog_proven = failed_current_launch
        ? catalog_matches_locked(*found, PersistentMountOperationCatalogObservation::AtExpectedRevision, error)
        : (catalog_matches_locked(*found, PersistentMountOperationCatalogObservation::ExactTargetCommitted, error) ||
           (uncommitted_phase && catalog_matches_locked(*found,
               PersistentMountOperationCatalogObservation::AtExpectedRevision, error)));
    if (!catalog_proven) return PersistentMountOperationJournalResult::Conflict;
    auto next = *found;
    ++next.record_revision;
    next.service_epoch = current_service_epoch;
    next.phase = PersistentMountOperationPhase::Removed;
    if (!save_one_locked(next, error)) return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::complete_quiescent_temporary_launch(
    uint64_t current_service_epoch, const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid, uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    const TemporaryLaunchQuiescenceProof &proof,
    PersistentMountOperationRecord *out, std::string *error)
{
    if (out) *out = PersistentMountOperationRecord{};
    if (!out || !current_service_epoch || !expected_record_revision ||
        !fastfs_request_key_is_valid(&request_key) || !valid_sid_bytes(subject_sid))
        return PersistentMountOperationJournalResult::Invalid;
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error)) return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(), [&](const auto &item) {
        return same_operation_key(item.request_key, request_key) && item.subject_sid == subject_sid;
    });
    if (found == records.end()) return PersistentMountOperationJournalResult::NotFound;
    *out = *found;
    if (found->phase != PersistentMountOperationPhase::LaunchArmed ||
        found->launch_protocol != PersistentMountLaunchProtocol::TemporaryJobScopedV1 ||
        found->service_epoch == current_service_epoch ||
        found->record_revision != expected_record_revision || found->record_revision == UINT64_MAX ||
        found->target_definition.lifetime != MountLifetime::Temporary ||
        found->target_definition.shared_base_section ||
        found->owner_disposition != PersistentMountOwnerDisposition::NoOwner ||
        found->worker_pid || found->worker_creation_time || found->committed_catalog_revision ||
        found->expected_catalog_revision ||
        !proof.matches(found->worker_control_pipe, found->launcher_pid, found->launcher_creation_time) ||
        evidence.current_service_epoch != current_service_epoch ||
        evidence.worker != PersistentMountOperationWorkerObservation::None ||
        !fastfs_runtime_id_equal(&evidence.observed_worker_id, &found->worker_id) ||
        evidence.observed_worker_pid || evidence.observed_worker_creation_time ||
        !evidence.worker_registration_cleared || evidence.worker_registration_matches ||
        evidence.registration_epoch != current_service_epoch) {
        set_error(error, "temporary LaunchArmed requires exact quiescent launcher/Job and current absence");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (!catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::AtExpectedRevision, error))
        return PersistentMountOperationJournalResult::Conflict;
    auto next = *found;
    ++next.record_revision;
    next.service_epoch = current_service_epoch;
    next.phase = PersistentMountOperationPhase::Removed;
    if (!save_one_locked(next, error)) return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

fastfs_status_t PersistentMountOperationJournal::finalize_removed_mount(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    uint64_t expected_record_revision,
    std::string *error)
{
    if (!fastfs_request_key_is_valid(&request_key) ||
        !valid_sid_bytes(subject_sid) || expected_record_revision == 0) {
        set_error(error, "removed catalog finalization identity is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error)) return FASTFS_STATUS_INVALID_DATA;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key, &subject_sid](const auto &item) {
            return same_operation_key(item.request_key, request_key) &&
                   item.subject_sid == subject_sid;
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return FASTFS_STATUS_NOT_FOUND;
    }
    if (found->phase != PersistentMountOperationPhase::Removed ||
        found->record_revision != expected_record_revision) {
        set_error(error,
            "only the exact durable Removed tombstone may delete the catalog target");
        return FASTFS_STATUS_BUSY;
    }

    /* Mount ID 必须仍属于唯一的终态历史。若另一个非终态 operation 已经
     * 复用该 ID，即使它把 catalog revision 重新置为同一个数，也不能让旧
     * Removed tombstone 删除新 operation 的 .fpm。 */
    for (auto it = records.begin(); it != records.end(); ++it) {
        if (it == found || !fastfs_runtime_id_equal(
                &it->target_definition.mount_id,
                &found->target_definition.mount_id)) continue;
        if (it->phase != PersistentMountOperationPhase::Removed &&
            it->phase != PersistentMountOperationPhase::Cancelled) {
            set_error(error,
                "another nonterminal operation references the removed mount ID");
            return FASTFS_STATUS_BUSY;
        }
    }

    if (found->launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1 &&
        found->worker_pid == 0 && found->worker_creation_time == 0) {
        /* 无 PID launch 从未有权发布 target；终态仅确认 absent，绝不删除后来出现的 .fpm。 */
        return catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::AtExpectedRevision, error)
            ? FASTFS_STATUS_OK : FASTFS_STATUS_BUSY;
    }
    const fastfs_status_t result = catalog_.remove_locked(
        found->target_definition.mount_id,
        found->target_definition.revision, error);
    if (result == FASTFS_STATUS_NOT_FOUND) {
        /* The tombstone was published before catalog deletion; retry is idempotent. */
        set_error(error, "");
        return FASTFS_STATUS_OK;
    }
    return result;
}

PersistentMountOperationJournalResult PersistentMountOperationJournal::arm_launch(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    const std::string &worker_control_pipe,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    return arm_launch_internal(current_service_epoch, request_key, nullptr,
        expected_record_revision, evidence, worker_control_pipe, nullptr,
        out, error, PersistentMountLaunchProtocol::LegacyUnpinned,
        nullptr, 0);
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::arm_launch_with_worker_plan(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    const std::string &worker_control_pipe,
    std::wstring *worker_plan_path,
    PersistentMountOperationRecord *out,
    std::string *error,
    PersistentMountLaunchProtocol launch_protocol,
    const fastfs_runtime_id *shared_grant_id,
    uint64_t shared_grant_revision)
{
    if (worker_plan_path != nullptr) worker_plan_path->clear();
    if (!valid_sid_bytes(subject_sid) || worker_plan_path == nullptr) {
        if (out != nullptr) *out = PersistentMountOperationRecord{};
        set_error(error, "worker plan arm requires a valid subject SID and path output");
        return PersistentMountOperationJournalResult::Invalid;
    }
    return arm_launch_internal(current_service_epoch, request_key, &subject_sid,
        expected_record_revision, evidence, worker_control_pipe,
        worker_plan_path, out, error, launch_protocol, shared_grant_id,
        shared_grant_revision);
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::arm_launch_internal(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> *subject_sid,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    const std::string &worker_control_pipe,
    std::wstring *worker_plan_path,
    PersistentMountOperationRecord *out,
    std::string *error,
    PersistentMountLaunchProtocol launch_protocol,
    const fastfs_runtime_id *shared_grant_id,
    uint64_t shared_grant_revision)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (worker_plan_path != nullptr) worker_plan_path->clear();
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        !fastfs_request_key_is_valid(&request_key) ||
        !valid_operation_pipe_name(worker_control_pipe) ||
        (launch_protocol != PersistentMountLaunchProtocol::LegacyUnpinned &&
         launch_protocol != PersistentMountLaunchProtocol::JobPinnedGateV1 &&
         launch_protocol != PersistentMountLaunchProtocol::TemporaryJobScopedV1)) {
        set_error(error, "operation journal launch input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (subject_sid != nullptr && found->subject_sid != *subject_sid) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (found->record_revision != expected_record_revision ||
        found->phase != PersistentMountOperationPhase::Accepted ||
        found->record_revision == UINT64_MAX) {
        *out = *found;
        set_error(error, "operation journal launch compare-and-swap failed");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (reconcile_persistent_mount_operation(*found, evidence) !=
            PersistentMountOperationRecoveryAction::StartNeverLaunched ||
        !catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::AtExpectedRevision,
            error)) {
        *out = *found;
        set_error(error, "operation journal lacks exact no-side-effect launch evidence");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (found->launch_attempts >=
        found->target_definition.maximum_recovery_attempts) {
        *out = *found;
        set_error(error, "operation journal launch retry budget is exhausted");
        return PersistentMountOperationJournalResult::Busy;
    }

    fastfs::worker::MountWorkerPlan worker_plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    if (!build_persistent_mount_worker_plan(
            *found, &worker_plan, &plan_status, &plan_error)) {
        *out = *found;
        set_error(error, plan_error.empty()
            ? "durable operation cannot produce a supported Worker plan"
            : plan_error.c_str());
        return PersistentMountOperationJournalResult::Invalid;
    }
    const bool shared_grant_supplied =
        shared_grant_id != nullptr || shared_grant_revision != 0;
    if (shared_grant_supplied) {
        if (shared_grant_id == nullptr || shared_grant_revision == 0 ||
            !fastfs_runtime_id_is_valid(shared_grant_id) ||
            fastfs_runtime_id_is_zero(shared_grant_id) ||
            !found->target_definition.shared_base_section) {
            *out = *found;
            set_error(error, "shared admission grant binding is invalid for this operation");
            return PersistentMountOperationJournalResult::Invalid;
        }
        worker_plan.shared_grant_id = *shared_grant_id;
        worker_plan.shared_grant_revision = shared_grant_revision;
        if (!fastfs::worker::validate_mount_worker_plan(
                worker_plan, &plan_status, &plan_error)) {
            *out = *found;
            set_error(error, plan_error.empty()
                ? "shared admission grant binding produced an invalid Worker plan"
                : plan_error.c_str());
            return PersistentMountOperationJournalResult::Invalid;
        }
    }
    std::wstring published_plan_path;
    if (!publish_protected_worker_plan(
            catalog_.root_path_, catalog_.broker_sid_, request_key,
            worker_plan, &published_plan_path, error)) {
        *out = *found;
        return PersistentMountOperationJournalResult::Io;
    }

    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.service_epoch = current_service_epoch;
    ++next.launch_attempts;
    next.phase = PersistentMountOperationPhase::LaunchArmed;
    next.launch_protocol = launch_protocol;
    next.worker_control_pipe = worker_control_pipe;
    if (shared_grant_supplied) {
        next.shared_grant_id = *shared_grant_id;
        next.shared_grant_revision = shared_grant_revision;
    }
    if (launch_protocol == PersistentMountLaunchProtocol::TemporaryJobScopedV1) {
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
            return PersistentMountOperationJournalResult::Io;
        next.launcher_pid = GetCurrentProcessId();
        next.launcher_creation_time = (static_cast<uint64_t>(created.dwHighDateTime) << 32) |
                                     created.dwLowDateTime;
    }
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    if (worker_plan_path != nullptr)
        *worker_plan_path = std::move(published_plan_path);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::publish_ready_worker_mount_target(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        !fastfs_request_key_is_valid(&request_key)) {
        set_error(error, "ready Worker catalog publication input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (found->record_revision != expected_record_revision ||
        (found->phase != PersistentMountOperationPhase::WorkerIdentified &&
         found->phase != PersistentMountOperationPhase::WorkerStartArmed) ||
        found->record_revision == UINT64_MAX ||
        !ready_worker_before_catalog_commit_matches(*found, evidence)) {
        *out = *found;
        set_error(error,
            "exact current Worker READY evidence and expected catalog revision are required");
        return PersistentMountOperationJournalResult::Busy;
    }

    if (evidence.catalog ==
        PersistentMountOperationCatalogObservation::ExactTargetCommitted) {
        if (!catalog_matches_locked(*found,
                PersistentMountOperationCatalogObservation::ExactTargetCommitted,
                error)) {
            *out = *found;
            return PersistentMountOperationJournalResult::Conflict;
        }
        *out = *found;
        set_error(error, "");
        return PersistentMountOperationJournalResult::CatalogPublished;
    }

    if (!catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::AtExpectedRevision,
            error)) {
        *out = *found;
        return PersistentMountOperationJournalResult::Conflict;
    }
    uint64_t published_revision = 0;
    const fastfs_status_t published = catalog_.save_next_revision_locked(
        found->target_definition, found->expected_catalog_revision,
        &published_revision, error);
    if (published != FASTFS_STATUS_OK ||
        published_revision != found->target_definition.revision) {
        *out = *found;
        return published == FASTFS_STATUS_BUSY ||
                       published == FASTFS_STATUS_ALREADY_EXISTS ||
                       published == FASTFS_STATUS_NOT_FOUND
            ? PersistentMountOperationJournalResult::Conflict
            : PersistentMountOperationJournalResult::Io;
    }
    *out = *found;
    set_error(error, "");
    return PersistentMountOperationJournalResult::CatalogPublished;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::return_launch_to_accepted_without_worker(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    const std::string &expected_worker_control_pipe,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        evidence.worker != PersistentMountOperationWorkerObservation::None ||
        !fastfs_request_key_is_valid(&request_key) ||
        !valid_operation_pipe_name(expected_worker_control_pipe)) {
        set_error(error, "no-Worker launch release input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (found->record_revision != expected_record_revision ||
        found->phase != PersistentMountOperationPhase::LaunchArmed ||
        found->service_epoch != current_service_epoch ||
        found->launch_attempts == 0 || found->worker_pid != 0 ||
        found->worker_creation_time != 0 ||
        found->worker_control_pipe != expected_worker_control_pipe ||
        found->record_revision == UINT64_MAX ||
        evidence.catalog !=
            PersistentMountOperationCatalogObservation::AtExpectedRevision ||
        evidence.observed_catalog_revision !=
            found->expected_catalog_revision ||
        !catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::AtExpectedRevision,
            error)) {
        *out = *found;
        set_error(error,
            "only an exact no-Worker LaunchArmed record at the expected catalog revision can be released");
        return PersistentMountOperationJournalResult::Busy;
    }

    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.phase = PersistentMountOperationPhase::Accepted;
    next.launch_attempts = 0;
    next.launch_protocol = PersistentMountLaunchProtocol::None;
    next.launcher_pid = 0;
    next.launcher_creation_time = 0;
    next.worker_control_pipe.clear();
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::retry_after_fenced_death(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    const std::string &worker_control_pipe,
    PersistentMountOperationRecord *out,
    std::string *error,
    std::wstring *worker_plan_path,
    bool strict_ready_no_owner,
    bool strict_catalog_committed_no_owner)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (worker_plan_path != nullptr) worker_plan_path->clear();
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        !fastfs_request_key_is_valid(&request_key) ||
        !valid_operation_pipe_name(worker_control_pipe)) {
        set_error(error, "operation journal retry input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (found->record_revision != expected_record_revision ||
        (found->phase != PersistentMountOperationPhase::WorkerIdentified &&
         found->phase != PersistentMountOperationPhase::WorkerStartArmed &&
         found->phase != PersistentMountOperationPhase::CatalogCommitted &&
         found->phase != PersistentMountOperationPhase::Ready) ||
        reconcile_persistent_mount_operation(*found, evidence) !=
            PersistentMountOperationRecoveryAction::RetryAfterExactDeathAndFence ||
        !catalog_matches_locked(*found, evidence.catalog, error)) {
        *out = *found;
        set_error(error, "exact process death, owner fence, catalog state, or retry budget is insufficient");
        return PersistentMountOperationJournalResult::Busy;
    }
    const bool strict_no_owner = strict_ready_no_owner ||
        strict_catalog_committed_no_owner;
    const bool strict_phase_matches =
        (strict_ready_no_owner &&
         found->phase == PersistentMountOperationPhase::Ready) ||
        (strict_catalog_committed_no_owner &&
         found->phase == PersistentMountOperationPhase::CatalogCommitted);
    if (strict_no_owner &&
        (!strict_phase_matches ||
         found->owner_disposition != PersistentMountOwnerDisposition::NoOwner ||
         found->target_definition.shared_base_section ||
         found->launch_protocol != PersistentMountLaunchProtocol::LegacyUnpinned ||
         evidence.worker != PersistentMountOperationWorkerObservation::ExactDead ||
         evidence.worker_registration_matches ||
         !evidence.worker_registration_cleared ||
         evidence.owner_fence_revision != expected_record_revision ||
         evidence.catalog !=
             PersistentMountOperationCatalogObservation::ExactTargetCommitted)) {
        *out = *found;
        set_error(error,
            strict_catalog_committed_no_owner
                ? "strict retry requires CatalogCommitted/NoOwner/non-shared exact-death fence"
                : "strict retry requires Ready/NoOwner/non-shared exact-death fence");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (found->record_revision == UINT64_MAX ||
        found->launch_attempts >=
            found->target_definition.maximum_recovery_attempts) {
        *out = *found;
        set_error(error, "operation journal retry budget or revision is exhausted");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (strict_no_owner &&
        found->retry_history.size() >= kMaximumRetryHistory) {
        *out = *found;
        set_error(error, "strict retry audit history is exhausted");
        return PersistentMountOperationJournalResult::Busy;
    }

    fastfs::worker::MountWorkerPlan worker_plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    if (!build_persistent_mount_worker_plan(
            *found, &worker_plan, &plan_status, &plan_error)) {
        *out = *found;
        set_error(error, plan_error.empty()
            ? "durable retry operation cannot produce a supported Worker plan"
            : plan_error.c_str());
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::wstring published_plan_path;
    if (!publish_protected_worker_plan(
            catalog_.root_path_, catalog_.broker_sid_, request_key,
            worker_plan, &published_plan_path, error)) {
        *out = *found;
        return PersistentMountOperationJournalResult::Io;
    }

    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    ++next.launch_attempts;
    next.service_epoch = current_service_epoch;
    next.phase = PersistentMountOperationPhase::LaunchArmed;
    /* Retry 延续原记录的启动协议；不得因换 Pipe 或 epoch 将 gated record
     * 降级成 legacy，也不得将旧记录升级为 gated。 */
    next.launch_protocol = found->launch_protocol;
    next.worker_control_pipe = worker_control_pipe;
    next.worker_pid = 0;
    next.worker_creation_time = 0;
    if (strict_no_owner) {
        PersistentMountRetryAudit audit;
        audit.attempt = next.launch_attempts;
        audit.source_record_revision = found->record_revision;
        audit.source_service_epoch = found->service_epoch;
        audit.owner_fence_service_epoch = evidence.owner_fence_service_epoch;
        audit.owner_fence_revision = evidence.owner_fence_revision;
        audit.worker_pid = found->worker_pid;
        audit.worker_creation_time = found->worker_creation_time;
        audit.target_catalog_revision = found->target_definition.revision;
        next.retry_history.push_back(audit);
    }
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    if (worker_plan_path != nullptr)
        *worker_plan_path = std::move(published_plan_path);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::retry_ready_no_owner_after_fenced_death(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    const std::string &worker_control_pipe,
    PersistentMountOperationRecord *out,
    std::string *error,
    std::wstring *worker_plan_path)
{
    return retry_after_fenced_death(
        current_service_epoch, request_key, expected_record_revision,
        evidence, worker_control_pipe, out, error, worker_plan_path, true,
        false);
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::retry_catalog_committed_no_owner_after_fenced_death(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    const std::string &worker_control_pipe,
    PersistentMountOperationRecord *out,
    std::string *error,
    std::wstring *worker_plan_path)
{
    return retry_after_fenced_death(
        current_service_epoch, request_key, expected_record_revision,
        evidence, worker_control_pipe, out, error, worker_plan_path, false,
        true);
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::record_worker_identity(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    uint32_t worker_pid,
    uint64_t worker_creation_time,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        !fastfs_request_key_is_valid(&request_key) || worker_pid == 0 ||
        worker_creation_time == 0) {
        set_error(error, "operation journal worker identity input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (found->record_revision != expected_record_revision ||
        found->phase != PersistentMountOperationPhase::LaunchArmed ||
        found->service_epoch != current_service_epoch ||
        found->record_revision == UINT64_MAX) {
        *out = *found;
        set_error(error, "operation journal Worker identity compare-and-swap failed");
        return PersistentMountOperationJournalResult::Busy;
    }
    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.phase = PersistentMountOperationPhase::WorkerIdentified;
    next.worker_pid = worker_pid;
    next.worker_creation_time = worker_creation_time;
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::arm_worker_start_release(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    uint32_t worker_pid,
    uint64_t worker_creation_time,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        !fastfs_request_key_is_valid(&request_key) || worker_pid == 0 ||
        worker_creation_time == 0) {
        set_error(error, "operation journal gated release input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (found->record_revision != expected_record_revision ||
        found->phase != PersistentMountOperationPhase::WorkerIdentified ||
        found->launch_protocol != PersistentMountLaunchProtocol::JobPinnedGateV1 ||
        found->service_epoch != current_service_epoch ||
        found->worker_pid != worker_pid ||
        found->worker_creation_time != worker_creation_time ||
        found->record_revision == UINT64_MAX) {
        *out = *found;
        set_error(error, "operation journal gated release compare-and-swap failed");
        return PersistentMountOperationJournalResult::Busy;
    }
    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.phase = PersistentMountOperationPhase::WorkerStartArmed;
    next.service_epoch = current_service_epoch;
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::record_catalog_commit(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        !fastfs_request_key_is_valid(&request_key)) {
        set_error(error, "operation journal catalog-commit input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (found->record_revision != expected_record_revision ||
        (found->phase != PersistentMountOperationPhase::WorkerIdentified &&
         found->phase != PersistentMountOperationPhase::WorkerStartArmed) ||
        found->record_revision == UINT64_MAX ||
        !current_ready_evidence_matches(*found, evidence)) {
        *out = *found;
        set_error(error, "exact current Worker READY evidence is required before catalog commit receipt");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (!catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::ExactTargetCommitted,
            error)) {
        set_error(error, "persistent catalog does not contain this operation's exact target revision");
        return PersistentMountOperationJournalResult::Conflict;
    }
    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.service_epoch = current_service_epoch;
    next.phase = PersistentMountOperationPhase::CatalogCommitted;
    next.committed_catalog_revision = found->target_definition.revision;
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::confirm_ready(
    uint64_t current_service_epoch,
    const fastfs_request_key &request_key,
    uint64_t expected_record_revision,
    const PersistentMountOperationRecoveryEvidence &evidence,
    PersistentMountOperationRecord *out,
    std::string *error)
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || current_service_epoch == 0 ||
        evidence.current_service_epoch != current_service_epoch ||
        !fastfs_request_key_is_valid(&request_key)) {
        set_error(error, "operation journal READY input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key](const auto &item) {
            return same_operation_key(item.request_key, request_key);
        });
    if (found == records.end()) {
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    if (found->record_revision != expected_record_revision ||
        (found->phase != PersistentMountOperationPhase::CatalogCommitted &&
         !((found->phase == PersistentMountOperationPhase::WorkerIdentified ||
            found->phase == PersistentMountOperationPhase::WorkerStartArmed) &&
           found->committed_catalog_revision ==
               found->target_definition.revision)) ||
        found->record_revision == UINT64_MAX ||
        !current_ready_evidence_matches(*found, evidence)) {
        *out = *found;
        set_error(error, "current exact Worker/registration/READY and catalog evidence is required");
        return PersistentMountOperationJournalResult::Busy;
    }
    if (!catalog_matches_locked(*found,
            PersistentMountOperationCatalogObservation::ExactTargetCommitted,
            error) ||
        found->committed_catalog_revision != found->target_definition.revision) {
        set_error(error, "catalog changed after operation commit receipt");
        return PersistentMountOperationJournalResult::Conflict;
    }
    PersistentMountOperationRecord next = *found;
    ++next.record_revision;
    next.service_epoch = current_service_epoch;
    next.phase = PersistentMountOperationPhase::Ready;
    if (!save_one_locked(next, error))
        return PersistentMountOperationJournalResult::Io;
    *out = std::move(next);
    set_error(error, "");
    return PersistentMountOperationJournalResult::Updated;
}

PersistentMountOperationJournalResult PersistentMountOperationJournal::lookup(
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &subject_sid,
    PersistentMountOperationRecord *out,
    std::string *error) const
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || !fastfs_request_key_is_valid(&request_key) ||
        !valid_sid_bytes(subject_sid)) {
        set_error(error, "operation journal lookup input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;
    const auto found = std::find_if(records.begin(), records.end(),
        [&request_key, &subject_sid](const auto &item) {
            return same_operation_key(item.request_key, request_key) &&
                   item.subject_sid == subject_sid;
        });
    if (found == records.end()) {
        /* 不区分 key 不存在与 key 属于另一个 User SID。 */
        set_error(error, "operation journal request was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    *out = *found;
    set_error(error, "");
    return PersistentMountOperationJournalResult::Found;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::lookup_active_by_mount(
    const fastfs_mount_id &mount_id,
    PersistentMountOperationRecord *out,
    std::string *error) const
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || !fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id)) {
        set_error(error, "active operation mount lookup input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;

    const PersistentMountOperationRecord *candidate = nullptr;
    for (const PersistentMountOperationRecord &operation : records) {
        if (!operation_is_active_for_mount(operation) ||
            !fastfs_runtime_id_equal(
                &operation.target_definition.mount_id, &mount_id)) {
            continue;
        }
        if (candidate != nullptr) {
            /* Existing ambiguous history fails closed; never select first match. */
            set_error(error,
                "mount ID has multiple nonterminal durable operations");
            return PersistentMountOperationJournalResult::Busy;
        }
        candidate = &operation;
    }
    if (candidate == nullptr) {
        set_error(error, "active operation for mount ID was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    *out = *candidate;
    set_error(error, "");
    return PersistentMountOperationJournalResult::Found;
}

PersistentMountOperationJournalResult
PersistentMountOperationJournal::lookup_active_by_worker(
    const fastfs_worker_id &worker_id,
    PersistentMountOperationRecord *out,
    std::string *error) const
{
    if (out != nullptr) *out = PersistentMountOperationRecord{};
    if (out == nullptr || !fastfs_runtime_id_is_valid(&worker_id) ||
        fastfs_runtime_id_is_zero(&worker_id)) {
        set_error(error, "active operation Worker lookup input is invalid");
        return PersistentMountOperationJournalResult::Invalid;
    }

    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> records;
    if (!load_all_locked(&records, error))
        return PersistentMountOperationJournalResult::Io;

    const PersistentMountOperationRecord *candidate = nullptr;
    for (const PersistentMountOperationRecord &operation : records) {
        if (!operation_is_active_for_mount(operation) ||
            !fastfs_runtime_id_equal(&operation.worker_id, &worker_id)) {
            continue;
        }
        if (candidate != nullptr) {
            set_error(error,
                "Worker ID has multiple nonterminal durable operations");
            return PersistentMountOperationJournalResult::Busy;
        }
        candidate = &operation;
    }
    if (candidate == nullptr) {
        set_error(error, "active operation for Worker ID was not found");
        return PersistentMountOperationJournalResult::NotFound;
    }
    *out = *candidate;
    set_error(error, "");
    return PersistentMountOperationJournalResult::Found;
}

bool PersistentMountOperationJournal::load_all(
    std::vector<PersistentMountOperationRecord> *out,
    std::string *error) const
{
    if (out == nullptr) {
        set_error(error, "operation journal output is null");
        return false;
    }
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    return load_all_locked(out, error);
}

fastfs_status_t PersistentMountOperationJournal::remove_mount_if_unreferenced(
    const fastfs_mount_id &mount_id,
    uint64_t expected_revision,
    std::string *error)
{
    if (!fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id) || expected_revision == 0) {
        set_error(error, "persistent mount remove identity or revision is invalid");
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }

    /* 所有 journal 转移和 catalog mutation 共用此锁；检查与删除不可分割。 */
    std::lock_guard<std::mutex> lock(catalog_.mutex_);
    std::vector<PersistentMountOperationRecord> operations;
    if (!load_all_locked(&operations, error))
        return FASTFS_STATUS_INVALID_DATA;
    const auto referenced = std::find_if(
        operations.begin(), operations.end(),
        [&](const PersistentMountOperationRecord &operation) {
            return fastfs_runtime_id_equal(
                &operation.target_definition.mount_id, &mount_id);
        });
    if (referenced != operations.end()) {
        set_error(error,
            "persistent mount is retained by a durable operation; removal needs a journaled worker-stop transition");
        return FASTFS_STATUS_BUSY;
    }

    return catalog_.remove_locked(mount_id, expected_revision, error);
}

} // namespace fastfs::service
