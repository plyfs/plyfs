#include "runtime/resources/shared_content_store/machine_store_root.h"

#include <aclapi.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace fastfs::shared_content_store {
namespace {

void fail(std::string *error, const char *message) {
    if (error) *error = message;
}

bool local_absolute_parent(const std::wstring &parent) {
    if (parent.size() < 3 || parent.size() >= MAX_PATH - 40 ||
        !((parent[0] >= L'A' && parent[0] <= L'Z') ||
          (parent[0] >= L'a' && parent[0] <= L'z')) ||
        parent[1] != L':' || parent[2] != L'\\' ||
        parent.find(L'\0') != std::wstring::npos ||
        (parent.size() > 3 && parent.back() == L'\\')) return false;
    size_t offset = 3;
    while (offset < parent.size()) {
        const size_t end = parent.find(L'\\', offset);
        const std::wstring component = parent.substr(offset, end - offset);
        if (component.empty() || component == L"." || component == L".." ||
            component.back() == L'.' || component.back() == L' ' ||
            component.find_first_of(L"<>:\"|?*") != std::wstring::npos)
            return false;
        if (end == std::wstring::npos) break;
        offset = end + 1;
    }
    return true;
}

HANDLE open_directory(const std::wstring &path, bool share_delete = false) {
    const DWORD share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE |
        (share_delete ? FILE_SHARE_DELETE : 0);
    return CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
                       share_mode, nullptr,
                       OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
                           FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}

bool regular_directory(HANDLE directory) {
    BY_HANDLE_FILE_INFORMATION info{};
    return directory != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandle(directory, &info) != FALSE &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool open_ancestor_chain(const std::wstring &parent,
                         std::vector<HANDLE> *handles) {
    // 路径由本地盘符起始；保留每一层的非 DELETE-share 句柄，避免后续
    // CreateDirectoryW 用路径重开时，上级目录被换成预置 junction。
    if (parent.size() == 3) return true; // 直接父目录就是盘根
    size_t separator = parent.find(L'\\', 3);
    HANDLE drive = open_directory(parent.substr(0, 3));
    if (!regular_directory(drive)) {
        if (drive != INVALID_HANDLE_VALUE) CloseHandle(drive);
        return false;
    }
    try { handles->push_back(drive); }
    catch (...) { CloseHandle(drive); return false; }
    while (separator != std::wstring::npos) {
        HANDLE ancestor = open_directory(parent.substr(0, separator));
        if (!regular_directory(ancestor)) {
            if (ancestor != INVALID_HANDLE_VALUE) CloseHandle(ancestor);
            return false;
        }
        try { handles->push_back(ancestor); }
        catch (...) { CloseHandle(ancestor); return false; }
        separator = parent.find(L'\\', separator + 1);
    }
    return true;
}

bool well_known(WELL_KNOWN_SID_TYPE type, std::vector<uint8_t> *sid) {
    sid->resize(SECURITY_MAX_SID_SIZE);
    DWORD size = static_cast<DWORD>(sid->size());
    if (!CreateWellKnownSid(type, nullptr, sid->data(), &size)) return false;
    sid->resize(size);
    return true;
}

bool policy_acl(PSID broker, PACL *acl) {
    *acl = nullptr;
    std::vector<uint8_t> system, admins;
    if (!well_known(WinLocalSystemSid, &system) ||
        !well_known(WinBuiltinAdministratorsSid, &admins)) return false;
    PSID sids[] = {system.data(), admins.data(), broker};
    EXPLICIT_ACCESSW entries[3]{};
    for (size_t i = 0; i < 3; ++i) {
        entries[i].grfAccessPermissions = GENERIC_ALL;
        entries[i].grfAccessMode = SET_ACCESS;
        entries[i].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sids[i]);
    }
    return SetEntriesInAclW(3, entries, nullptr, acl) == ERROR_SUCCESS &&
           *acl != nullptr;
}

bool exact_policy(HANDLE directory, PSID broker, PACL expected,
                  bool installer_parent = false) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL actual = nullptr;
    const DWORD status = GetSecurityInfo(directory, SE_FILE_OBJECT,
                                         OWNER_SECURITY_INFORMATION |
                                             DACL_SECURITY_INFORMATION,
                                         &owner, nullptr, &actual, nullptr,
                                         &descriptor);
    if (status != ERROR_SUCCESS || descriptor == nullptr) return false;
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ACL_SIZE_INFORMATION left{}, right{};
    std::vector<uint8_t> system, admins;
    const bool trusted_owner = owner &&
        (EqualSid(owner, broker) ||
         (installer_parent && well_known(WinLocalSystemSid, &system) &&
          well_known(WinBuiltinAdministratorsSid, &admins) &&
          (EqualSid(owner, system.data()) || EqualSid(owner, admins.data()))));
    bool ok = trusted_owner && actual &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(actual, &left, sizeof(left), AclSizeInformation) &&
        GetAclInformation(expected, &right, sizeof(right), AclSizeInformation) &&
        (installer_parent ? (left.AceCount == 3 || left.AceCount == 6)
                          : left.AceCount == right.AceCount);
    // NTFS 可把 GENERIC_ALL 规范化为 FILE_ALL_ACCESS；逐 ACE 核对有效授权，
    // 不把 GetSecurityInfo 返回的二进制 ACL 与输入缓冲区逐字节等同。
    GENERIC_MAPPING file_mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                                 FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    bool direct[3]{}, inherited_to_children[3]{};
    for (DWORD i = 0; ok && i < left.AceCount; ++i) {
        void *expected_ace = nullptr;
        void *actual_ace = nullptr;
        ok = GetAce(actual, i, &actual_ace) &&
             (installer_parent || GetAce(expected, i, &expected_ace));
        if (!ok) break;
        const auto *found = static_cast<const ACCESS_ALLOWED_ACE *>(actual_ace);
        if (installer_parent) {
            if (found->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
                found->Header.AceSize < sizeof(ACCESS_ALLOWED_ACE)) {
                ok = false;
                break;
            }
            DWORD found_mask = found->Mask;
            MapGenericMask(&found_mask, &file_mapping);
            const BYTE flags = found->Header.AceFlags;
            const BYTE inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
            int principal = -1;
            for (DWORD j = 0; j < right.AceCount; ++j) {
                void *candidate = nullptr;
                if (!GetAce(expected, j, &candidate)) { ok = false; break; }
                const auto *allowed = static_cast<const ACCESS_ALLOWED_ACE *>(candidate);
                if (EqualSid(const_cast<DWORD *>(&found->SidStart),
                             const_cast<DWORD *>(&allowed->SidStart))) {
                    principal = static_cast<int>(j);
                    break;
                }
            }
            if (!ok || principal < 0 ||
                found_mask != FILE_ALL_ACCESS ||
                (flags != 0 && flags != inherit &&
                 flags != (inherit | INHERIT_ONLY_ACE))) {
                ok = false;
                break;
            }
            if ((flags & INHERIT_ONLY_ACE) == 0) {
                if (direct[principal]) { ok = false; break; }
                direct[principal] = true;
            }
            if ((flags & inherit) != 0) {
                if (inherited_to_children[principal]) { ok = false; break; }
                inherited_to_children[principal] = true;
            }
            continue;
        }
        const auto *wanted = static_cast<const ACCESS_ALLOWED_ACE *>(expected_ace);
        DWORD wanted_mask = wanted->Mask;
        DWORD found_mask = found->Mask;
        MapGenericMask(&wanted_mask, &file_mapping);
        MapGenericMask(&found_mask, &file_mapping);
        ok = wanted->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
             found->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
             wanted->Header.AceFlags == found->Header.AceFlags &&
             wanted_mask == found_mask &&
             EqualSid(const_cast<DWORD *>(&wanted->SidStart),
                      const_cast<DWORD *>(&found->SidStart));
    }
    if (installer_parent) {
        for (size_t i = 0; i < 3; ++i)
            ok = ok && direct[i] && inherited_to_children[i];
    }
    LocalFree(descriptor);
    return ok;
}

constexpr std::array<uint8_t, 8> kMarker = {'F', 'S', 'M', 'A', 'C', 'H', '0', '1'};
constexpr size_t kIdentitySize = kMarker.size() + sizeof(fastfs_runtime_id);
constexpr size_t kDigestSize = 32;
constexpr size_t kRecordSize = kIdentitySize + kDigestSize;

bool marker_digest(const uint8_t *bytes, uint8_t *digest) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD length = 0;
    DWORD returned = 0;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                          nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&length), sizeof(length),
                          &returned, 0) == 0 && length == kDigestSize &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0;
    if (ok) {
        ok = BCryptHashData(hash, const_cast<PUCHAR>(bytes),
                            static_cast<ULONG>(kIdentitySize), 0) == 0 &&
             BCryptFinishHash(hash, digest, static_cast<ULONG>(kDigestSize), 0) == 0;
    }
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

bool marker_id(const std::wstring &path, bool created,
               fastfs_runtime_id *id) {
    const std::wstring marker_path = path + L"\\machine-domain.v1";
    HANDLE file = CreateFileW(marker_path.c_str(),
                              created ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ,
                              FILE_SHARE_READ, nullptr,
                              created ? CREATE_NEW : OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok = GetFileType(file) == FILE_TYPE_DISK &&
        GetFileInformationByHandle(file, &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                  FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        info.nNumberOfLinks == 1;
    std::array<uint8_t, kRecordSize> bytes{};
    if (created && ok) {
        std::memcpy(bytes.data(), kMarker.data(), kMarker.size());
        fastfs_runtime_id_init(id);
        ok = BCryptGenRandom(nullptr, id->bytes, sizeof(id->bytes),
                             BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
             !fastfs_runtime_id_is_zero(id);
        if (ok) {
            std::memcpy(bytes.data() + kMarker.size(), id, sizeof(*id));
            ok = marker_digest(bytes.data(), bytes.data() + kIdentitySize);
        }
        if (ok) {
            DWORD written = 0;
            ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()),
                           &written, nullptr) && written == bytes.size() &&
                 FlushFileBuffers(file);
        }
    } else if (ok) {
        DWORD read = 0;
        uint8_t excess = 0;
        DWORD extra = 0;
        ok = info.nFileSizeHigh == 0 && info.nFileSizeLow == bytes.size() &&
            ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()),
                     &read, nullptr) && read == bytes.size() &&
            ReadFile(file, &excess, 1, &extra, nullptr) && extra == 0 &&
            std::memcmp(bytes.data(), kMarker.data(), kMarker.size()) == 0;
        if (ok) {
            std::array<uint8_t, kDigestSize> digest{};
            ok = marker_digest(bytes.data(), digest.data()) &&
                std::memcmp(digest.data(), bytes.data() + kIdentitySize,
                            digest.size()) == 0;
        }
        if (ok) {
            std::memcpy(id, bytes.data() + kMarker.size(), sizeof(*id));
            ok = fastfs_runtime_id_is_valid(id) &&
                 !fastfs_runtime_id_is_zero(id);
        }
    }
    CloseHandle(file);
    return ok;
}

} // namespace

MachineStoreRoot::~MachineStoreRoot() {
    if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
    if (parent != INVALID_HANDLE_VALUE) CloseHandle(parent);
    for (auto it = ancestor_directories.rbegin();
         it != ancestor_directories.rend(); ++it) CloseHandle(*it);
}

bool open_machine_store_root(const std::wstring &parent, PSID broker_sid,
                             MachineStoreRoot *out, std::string *error) {
    std::wstring normalized_parent = parent;
    std::replace(normalized_parent.begin(), normalized_parent.end(), L'/', L'\\');
    if (!out || out->validated_ || out->directory != INVALID_HANDLE_VALUE ||
        out->parent != INVALID_HANDLE_VALUE ||
        !out->ancestor_directories.empty() ||
        !local_absolute_parent(normalized_parent) || !broker_sid ||
        !IsValidSid(broker_sid)) {
        fail(error, "invalid machine root parent or broker SID");
        return false;
    }
    if (IsWellKnownSid(broker_sid, WinWorldSid) ||
        IsWellKnownSid(broker_sid, WinAuthenticatedUserSid) ||
        IsWellKnownSid(broker_sid, WinBuiltinUsersSid) ||
        IsWellKnownSid(broker_sid, WinBuiltinAdministratorsSid) ||
        IsWellKnownSid(broker_sid, WinBuiltinGuestsSid) ||
        IsWellKnownSid(broker_sid, WinLocalSystemSid) ||
        IsWellKnownSid(broker_sid, WinLocalServiceSid) ||
        IsWellKnownSid(broker_sid, WinNetworkServiceSid)) {
        fail(error, "machine root broker cannot be a broad user or service account SID");
        return false;
    }
    HANDLE prior_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior_token)) {
        CloseHandle(prior_token);
        fail(error, "machine root cannot open under impersonated thread");
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN) {
        fail(error, "machine root cannot verify thread identity");
        return false;
    }
    BOOL member = FALSE;
    if (!CheckTokenMembership(nullptr, broker_sid, &member) || !member) {
        fail(error, "broker SID is not enabled in the process token");
        return false;
    }
    PACL acl = nullptr;
    if (!policy_acl(broker_sid, &acl)) {
        fail(error, "cannot build machine root DACL");
        return false;
    }
    SECURITY_DESCRIPTOR descriptor{};
    const bool sd_ok = InitializeSecurityDescriptor(&descriptor,
                                SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorOwner(&descriptor, broker_sid, FALSE) &&
        SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) &&
        SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED,
                                     SE_DACL_PROTECTED);
    if (!sd_ok) {
        LocalFree(acl);
        fail(error, "cannot build protected machine root descriptor");
        return false;
    }
    std::vector<HANDLE> ancestors;
    auto close_ancestors = [&ancestors]() {
        for (auto it = ancestors.rbegin(); it != ancestors.rend(); ++it)
            CloseHandle(*it);
        ancestors.clear();
    };
    if (!open_ancestor_chain(normalized_parent, &ancestors)) {
        close_ancestors();
        LocalFree(acl);
        fail(error, "machine root ancestor is missing or reparse");
        return false;
    }
    /* The protected parent itself is shared for DELETE so the Service can
     * atomically replace sibling ledgers under it while this validation
     * handle remains live. The separately retained ancestor/root handles
     * still use the non-DELETE share to close the path-swap window. */
    HANDLE parent_handle = open_directory(normalized_parent, true);
    if (!regular_directory(parent_handle) ||
        !exact_policy(parent_handle, broker_sid, acl, true)) {
        if (parent_handle != INVALID_HANDLE_VALUE) CloseHandle(parent_handle);
        close_ancestors();
        LocalFree(acl);
        fail(error, "machine root parent is missing, reparse or not protected for broker");
        return false;
    }
    const std::wstring root = normalized_parent + L"\\machine-store-v1";
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), &descriptor, FALSE};
    const bool created = CreateDirectoryW(root.c_str(), &attributes) != FALSE;
    if (!created && GetLastError() != ERROR_ALREADY_EXISTS) {
        CloseHandle(parent_handle);
        close_ancestors();
        LocalFree(acl);
        fail(error, "cannot create machine root");
        return false;
    }
    HANDLE directory = open_directory(root);
    if (!regular_directory(directory) ||
        !exact_policy(directory, broker_sid, acl)) {
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
        CloseHandle(parent_handle);
        close_ancestors();
        LocalFree(acl);
        fail(error, "machine root reparse, owner or DACL differs from broker policy");
        return false;
    }
    LocalFree(acl);
    fastfs_runtime_id id{};
    if (!marker_id(root, created, &id)) {
        CloseHandle(directory);
        CloseHandle(parent_handle);
        close_ancestors();
        fail(error, "machine domain marker missing or invalid");
        return false;
    }
    out->path = root;
    out->domain_id = id;
    out->parent = parent_handle;
    out->directory = directory;
    out->ancestor_directories.swap(ancestors);
    out->validated_ = true;
    return true;
}

} // namespace fastfs::shared_content_store
