#include "service_worker_bundle_trust.h"

#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cwctype>
#include <memory>
#include <new>
#include <string>
#include <utility>

namespace fastfs::service {

class TrustedWorkerBundleBuilder final {
public:
    static bool has_handles(const TrustedWorkerBundle &bundle) noexcept
    {
        return !bundle.retained_handles_.empty();
    }

    static bool retain(TrustedWorkerBundle &bundle, HANDLE handle)
    {
        try {
            bundle.retained_handles_.push_back(handle);
        } catch (...) {
            CloseHandle(handle);
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        return true;
    }

    static void set_paths(TrustedWorkerBundle &bundle,
                          std::wstring service_path,
                          std::wstring worker_path)
    {
        bundle.service_image_path_ = std::move(service_path);
        bundle.worker_image_path_ = std::move(worker_path);
    }
};

namespace {

class ScopedHandle final {
public:
    explicit ScopedHandle(HANDLE handle = nullptr) noexcept : handle_(handle) {}
    ~ScopedHandle() { reset(); }
    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;
    HANDLE get() const noexcept { return handle_; }
    HANDLE release() noexcept { return std::exchange(handle_, nullptr); }
    void reset(HANDLE handle = nullptr) noexcept
    {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE)
            CloseHandle(handle_);
        handle_ = handle;
    }

private:
    HANDLE handle_ = nullptr;
};

class LocalMemory final {
public:
    explicit LocalMemory(void *value = nullptr) noexcept : value_(value) {}
    ~LocalMemory() { if (value_ != nullptr) LocalFree(value_); }
    LocalMemory(const LocalMemory &) = delete;
    LocalMemory &operator=(const LocalMemory &) = delete;
    void *get() const noexcept { return value_; }

private:
    void *value_ = nullptr;
};

class ScopedFind final {
public:
    explicit ScopedFind(HANDLE handle) noexcept : handle_(handle) {}
    ~ScopedFind() { if (handle_ != INVALID_HANDLE_VALUE) FindClose(handle_); }
    ScopedFind(const ScopedFind &) = delete;
    ScopedFind &operator=(const ScopedFind &) = delete;

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

bool fail(DWORD value, DWORD *error)
{
    if (value == ERROR_SUCCESS) value = ERROR_ACCESS_DENIED;
    if (error != nullptr) *error = value;
    SetLastError(value);
    return false;
}

bool same_sid(PSID left, PSID right) noexcept
{
    return left != nullptr && right != nullptr && IsValidSid(left) != FALSE &&
           IsValidSid(right) != FALSE && EqualSid(left, right) != FALSE;
}

bool append_well_known_sid(WELL_KNOWN_SID_TYPE type,
                           std::vector<std::vector<uint8_t>> *out)
{
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> bytes{};
    DWORD size = static_cast<DWORD>(bytes.size());
    if (CreateWellKnownSid(type, nullptr, bytes.data(), &size) == FALSE)
        return false;
    out->emplace_back(bytes.begin(), bytes.begin() + size);
    return true;
}

bool append_string_sid(const wchar_t *value,
                       std::vector<std::vector<uint8_t>> *out)
{
    PSID sid = nullptr;
    if (ConvertStringSidToSidW(value, &sid) == FALSE) return false;
    LocalMemory memory(sid);
    const DWORD size = GetLengthSid(sid);
    if (size == 0 || size > SECURITY_MAX_SID_SIZE) return false;
    const auto *begin = static_cast<const uint8_t *>(sid);
    out->emplace_back(begin, begin + size);
    return true;
}

bool build_trusted_owners(
    std::vector<std::vector<uint8_t>> *out,
    const std::vector<uint8_t> *test_owner = nullptr)
{
    if (out == nullptr) return false;
    out->clear();
    if (!append_well_known_sid(WinLocalSystemSid, out) ||
        !append_well_known_sid(WinBuiltinAdministratorsSid, out) ||
        !append_string_sid(
            L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            out)) return false;
#if defined(FASTFS_TEST_WORKER_BUNDLE_TRUST)
    if (test_owner != nullptr && !test_owner->empty())
        out->push_back(*test_owner);
#else
    (void)test_owner;
#endif
    return true;
}

bool sid_is_trusted(PSID sid,
                    const std::vector<std::vector<uint8_t>> &trusted) noexcept
{
    if (sid == nullptr || IsValidSid(sid) == FALSE) return false;
    for (const auto &candidate : trusted) {
        if (!candidate.empty() &&
            same_sid(sid, const_cast<uint8_t *>(candidate.data()))) return true;
    }
    return false;
}

constexpr DWORD k_non_replacement_mutation_rights =
    FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
    FILE_DELETE_CHILD;

bool descriptor_is_safe(PSECURITY_DESCRIPTOR descriptor,
                        bool is_directory,
                        bool is_bundle_directory,
                        const std::vector<std::vector<uint8_t>> &trusted)
{
    if (descriptor == nullptr || IsValidSecurityDescriptor(descriptor) == FALSE)
        return false;

    PSID owner = nullptr;
    BOOL owner_defaulted = FALSE;
    if (GetSecurityDescriptorOwner(descriptor, &owner, &owner_defaulted) == FALSE ||
        owner == nullptr || IsValidSid(owner) == FALSE ||
        !sid_is_trusted(owner, trusted)) return false;

    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = FALSE;
    PACL dacl = nullptr;
    if (GetSecurityDescriptorDacl(descriptor, &dacl_present, &dacl,
                                  &dacl_defaulted) == FALSE ||
        dacl_present == FALSE || dacl == nullptr || IsValidAcl(dacl) == FALSE)
        return false;

    ACL_SIZE_INFORMATION acl_info{};
    if (GetAclInformation(dacl, &acl_info, sizeof(acl_info),
                          AclSizeInformation) == FALSE) return false;

    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                            FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    /* Ancestors may allow creating siblings (C:\ grants Authenticated Users
     * FILE_ADD_SUBDIRECTORY); they must not allow replacing/removing a path
     * component. The package and plugin roots themselves deny child creation. */
    DWORD mutation_rights = k_non_replacement_mutation_rights;
    if (!is_directory || is_bundle_directory)
        mutation_rights |= FILE_WRITE_DATA | FILE_APPEND_DATA;
    if (is_directory && is_bundle_directory)
        mutation_rights |= FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;

    for (DWORD index = 0; index < acl_info.AceCount; ++index) {
        void *raw_ace = nullptr;
        if (GetAce(dacl, index, &raw_ace) == FALSE || raw_ace == nullptr)
            return false;
        const auto *header = static_cast<const ACE_HEADER *>(raw_ace);
        if (header->AceSize < sizeof(ACE_HEADER) ||
            (header->AceFlags & ~(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE |
                                  NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE |
                                  INHERITED_ACE)) != 0) return false;

        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE &&
            header->AceType != ACCESS_DENIED_ACE_TYPE) {
            /* Callback/object/conditional ACE semantics are not approximated. */
            return false;
        }
        if (header->AceSize < offsetof(ACCESS_ALLOWED_ACE, SidStart) + 8)
            return false;

        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw_ace);
        PSID sid = const_cast<DWORD *>(&ace->SidStart);
        const auto *sid_bytes = reinterpret_cast<const uint8_t *>(sid);
        if (sid_bytes[0] != SID_REVISION ||
            sid_bytes[1] > SID_MAX_SUB_AUTHORITIES) return false;
        const size_t sid_size = 8 +
            static_cast<size_t>(sid_bytes[1]) * sizeof(DWORD);
        if (header->AceSize != offsetof(ACCESS_ALLOWED_ACE, SidStart) +
                                   sid_size ||
            IsValidSid(sid) == FALSE || GetLengthSid(sid) != sid_size)
            return false;

        if (header->AceType == ACCESS_DENIED_ACE_TYPE ||
            (header->AceFlags & INHERIT_ONLY_ACE) != 0) continue;

        DWORD mask = ace->Mask;
        MapGenericMask(&mask, &mapping);
        if ((mask & mutation_rights) != 0 && !sid_is_trusted(sid, trusted))
            return false;
    }
    return true;
}

bool normalize_local_path(const std::wstring &input,
                          std::wstring *normal,
                          DWORD *error)
{
    if (normal == nullptr || input.empty() || input.find(L'\0') != std::wstring::npos)
        return fail(ERROR_INVALID_PARAMETER, error);

    std::wstring source = input;
    std::replace(source.begin(), source.end(), L'/', L'\\');
    if (source.size() >= 4 && source.compare(0, 4, L"\\\\?\\") == 0)
        source.erase(0, 4);
    if (source.size() < 3 ||
        !((source[0] >= L'A' && source[0] <= L'Z') ||
          (source[0] >= L'a' && source[0] <= L'z')) ||
        source[1] != L':' || source[2] != L'\\')
        return fail(ERROR_BAD_PATHNAME, error);

    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD length = GetFullPathNameW(source.c_str(),
                                           static_cast<DWORD>(buffer.size()),
                                           buffer.data(), nullptr);
    if (length == 0 || length >= buffer.size())
        return fail(length == 0 ? GetLastError() : ERROR_FILENAME_EXCED_RANGE,
                    error);
    std::wstring value(buffer.data(), length);
    std::replace(value.begin(), value.end(), L'/', L'\\');
    if (value.size() < 3 || value[1] != L':' || value[2] != L'\\')
        return fail(ERROR_BAD_PATHNAME, error);
    if (value.size() > 3 && value.back() == L'\\') value.pop_back();

    size_t component_start = 3;
    while (component_start < value.size()) {
        const size_t separator = value.find(L'\\', component_start);
        const size_t end = separator == std::wstring::npos
            ? value.size() : separator;
        const std::wstring component = value.substr(component_start,
                                                     end - component_start);
        if (component.empty() || component == L"." || component == L".." ||
            component.back() == L'.' || component.back() == L' ' ||
            component.find(L':') != std::wstring::npos ||
            component.find_first_of(L"<>\"|?*") != std::wstring::npos)
            return fail(ERROR_BAD_PATHNAME, error);
        component_start = end + 1;
    }
    *normal = std::move(value);
    return true;
}

std::wstring extended_path(const std::wstring &normal)
{
    return L"\\\\?\\" + normal;
}

bool final_path_matches(HANDLE handle, const std::wstring &normal)
{
    std::vector<wchar_t> final_path(32768, L'\0');
    const DWORD length = GetFinalPathNameByHandleW(
        handle, final_path.data(), static_cast<DWORD>(final_path.size()),
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0 || length >= final_path.size()) return false;
    std::wstring value(final_path.data(), length);
    std::replace(value.begin(), value.end(), L'/', L'\\');
    if (value.size() >= 4 && value.compare(0, 4, L"\\\\?\\") == 0)
        value.erase(0, 4);
    return CompareStringOrdinal(value.c_str(), -1, normal.c_str(), -1, TRUE) ==
           CSTR_EQUAL;
}

bool query_attributes(HANDLE handle, BY_HANDLE_FILE_INFORMATION *info)
{
    return info != nullptr && GetFileInformationByHandle(handle, info) != FALSE;
}

bool check_object_security(HANDLE handle,
                           bool is_directory,
                           bool is_bundle_directory,
                           const std::vector<std::vector<uint8_t>> &trusted)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD result = GetSecurityInfo(
        handle, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &descriptor);
    if (result != ERROR_SUCCESS || descriptor == nullptr) {
        if (descriptor != nullptr) LocalFree(descriptor);
        SetLastError(result == ERROR_SUCCESS ? ERROR_INVALID_SECURITY_DESCR
                                             : result);
        return false;
    }
    LocalMemory memory(descriptor);
    if (!descriptor_is_safe(descriptor, is_directory, is_bundle_directory,
                            trusted)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }
    return true;
}

bool retain_handle(TrustedWorkerBundle *bundle, HANDLE handle)
{
    if (bundle == nullptr || handle == nullptr || handle == INVALID_HANDLE_VALUE)
        return false;
    return TrustedWorkerBundleBuilder::retain(*bundle, handle);
}

bool pin_directory(const std::wstring &normal,
                   bool bundle_directory,
                   const std::vector<std::vector<uint8_t>> &trusted,
                   TrustedWorkerBundle *bundle,
                   DWORD *error)
{
    /* First take a short exclusive-write probe. It detects a pre-existing
     * handle capable of changing the DACL or directory entries while the ACL
     * is inspected. Ancestors are then retained with write sharing so normal
     * sibling creation elsewhere on the volume is not blocked. */
    HANDLE raw = CreateFileW(
        extended_path(normal).c_str(),
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) return fail(GetLastError(), error);
    ScopedHandle handle(raw);

    BY_HANDLE_FILE_INFORMATION info{};
    if (!query_attributes(handle.get(), &info))
        return fail(GetLastError(), error);
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return fail(ERROR_ACCESS_DENIED, error);
    if (!final_path_matches(handle.get(), normal) ||
        !check_object_security(handle.get(), true, bundle_directory, trusted))
        return fail(ERROR_ACCESS_DENIED, error);
    if (!bundle_directory) {
        HANDLE retained = CreateFileW(
            extended_path(normal).c_str(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (retained == INVALID_HANDLE_VALUE) return fail(GetLastError(), error);
        ScopedHandle retained_handle(retained);
        BY_HANDLE_FILE_INFORMATION retained_info{};
        if (!query_attributes(retained_handle.get(), &retained_info) ||
            retained_info.dwVolumeSerialNumber != info.dwVolumeSerialNumber ||
            retained_info.nFileIndexHigh != info.nFileIndexHigh ||
            retained_info.nFileIndexLow != info.nFileIndexLow ||
            (retained_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !final_path_matches(retained_handle.get(), normal))
            return fail(ERROR_ACCESS_DENIED, error);
        if (!retain_handle(bundle, retained_handle.release()))
            return fail(ERROR_NOT_ENOUGH_MEMORY, error);
        return true;
    }
    if (!retain_handle(bundle, handle.release()))
        return fail(ERROR_NOT_ENOUGH_MEMORY, error);
    return true;
}

bool pin_file(const std::wstring &normal,
              const std::vector<std::vector<uint8_t>> &trusted,
              TrustedWorkerBundle *bundle,
              DWORD *error)
{
    HANDLE raw = CreateFileW(
        extended_path(normal).c_str(),
        GENERIC_READ | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) return fail(GetLastError(), error);
    ScopedHandle handle(raw);

    BY_HANDLE_FILE_INFORMATION info{};
    if (!query_attributes(handle.get(), &info))
        return fail(GetLastError(), error);
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                  FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        GetFileType(handle.get()) != FILE_TYPE_DISK || info.nNumberOfLinks != 1)
        return fail(ERROR_ACCESS_DENIED, error);
    if (!final_path_matches(handle.get(), normal) ||
        !check_object_security(handle.get(), false, false, trusted))
        return fail(ERROR_ACCESS_DENIED, error);
    if (!retain_handle(bundle, handle.release()))
        return fail(ERROR_NOT_ENOUGH_MEMORY, error);
    return true;
}

bool join_path(const std::wstring &directory,
               const std::wstring &name,
               std::wstring *out)
{
    if (out == nullptr || name.empty() || name == L"." || name == L".." ||
        name.find_first_of(L"\\/:<>\"|?*") != std::wstring::npos)
        return false;
    *out = directory + L"\\" + name;
    return true;
}

bool is_plugins_name(const std::wstring &name) noexcept
{
    return CompareStringOrdinal(name.c_str(), -1, L"plugins", -1, TRUE) ==
           CSTR_EQUAL;
}

bool scan_directory(const std::wstring &directory,
                    bool plugins_directory,
                    const std::vector<std::vector<uint8_t>> &trusted,
                    TrustedWorkerBundle *bundle,
                    bool *found_service,
                    bool *found_worker,
                    bool *found_manifest,
                    DWORD *error)
{
    std::wstring pattern = extended_path(directory) + L"\\*";
    WIN32_FIND_DATAW item{};
    HANDLE raw_find = FindFirstFileW(pattern.c_str(), &item);
    if (raw_find == INVALID_HANDLE_VALUE) return fail(GetLastError(), error);
    ScopedFind find(raw_find);
    unsigned int count = 0;
    do {
        const std::wstring name(item.cFileName);
        if (name == L"." || name == L"..") continue;
        if (++count > 512) return fail(ERROR_TOO_MANY_OPEN_FILES, error);
        std::wstring object_path;
        if (!join_path(directory, name, &object_path))
            return fail(ERROR_BAD_PATHNAME, error);
        if ((item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (plugins_directory || !is_plugins_name(name) ||
                (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                return fail(ERROR_ACCESS_DENIED, error);
            if (!pin_directory(object_path, true, trusted, bundle, error))
                return false;
            std::wstring normal_plugins;
            if (!normalize_local_path(object_path, &normal_plugins, error) ||
                !scan_directory(normal_plugins, true, trusted, bundle,
                                found_service, found_worker, found_manifest,
                                error)) return false;
            continue;
        }
        if ((item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return fail(ERROR_ACCESS_DENIED, error);
        std::wstring normal_file;
        if (!normalize_local_path(object_path, &normal_file, error) ||
            !pin_file(normal_file, trusted, bundle, error)) return false;
        if (!plugins_directory) {
            if (CompareStringOrdinal(name.c_str(), -1, L"plyfs-service.exe",
                                     -1, TRUE) == CSTR_EQUAL)
                *found_service = true;
            if (CompareStringOrdinal(name.c_str(), -1, L"plyfs-worker.exe",
                                     -1, TRUE) == CSTR_EQUAL)
                *found_worker = true;
        } else if (CompareStringOrdinal(name.c_str(), -1, L"plugins.manifest",
                                        -1, TRUE) == CSTR_EQUAL) {
            *found_manifest = true;
        }
    } while (FindNextFileW(raw_find, &item) != FALSE);
    const DWORD enumeration_error = GetLastError();
    if (enumeration_error != ERROR_NO_MORE_FILES)
        return fail(enumeration_error, error);
    return true;
}

bool verify_impl(const std::wstring &service_image_path,
                 const std::wstring &worker_image_path,
                 const std::vector<uint8_t> *test_owner_sid,
                 TrustedWorkerBundle *out,
                 DWORD *error)
{
    if (out == nullptr) return fail(ERROR_INVALID_PARAMETER, error);
    if (out->valid() || TrustedWorkerBundleBuilder::has_handles(*out))
        return fail(ERROR_BUSY, error);

    std::wstring service_path;
    std::wstring worker_path;
    if (!normalize_local_path(service_image_path, &service_path, error) ||
        !normalize_local_path(worker_image_path, &worker_path, error)) return false;
    const size_t service_slash = service_path.find_last_of(L'\\');
    const size_t worker_slash = worker_path.find_last_of(L'\\');
    if (service_slash == std::wstring::npos ||
        worker_slash == std::wstring::npos ||
        CompareStringOrdinal(service_path.substr(0, service_slash).c_str(), -1,
                             worker_path.substr(0, worker_slash).c_str(), -1,
                             TRUE) != CSTR_EQUAL ||
        CompareStringOrdinal(service_path.substr(service_slash + 1).c_str(), -1,
                             L"plyfs-service.exe", -1, TRUE) != CSTR_EQUAL ||
        CompareStringOrdinal(worker_path.substr(worker_slash + 1).c_str(), -1,
                             L"plyfs-worker.exe", -1, TRUE) != CSTR_EQUAL)
        return fail(ERROR_BAD_PATHNAME, error);

    std::vector<std::vector<uint8_t>> trusted;
    try {
        if (!build_trusted_owners(&trusted, test_owner_sid))
            return fail(GetLastError(), error);
    } catch (const std::bad_alloc &) {
        return fail(ERROR_NOT_ENOUGH_MEMORY, error);
    }

    TrustedWorkerBundle candidate;
    std::wstring directory = service_path.substr(0, service_slash);
    std::wstring drive_root = directory.substr(0, 3);
    std::vector<std::wstring> chain;
    chain.push_back(drive_root);
    size_t position = 3;
    while (position < directory.size()) {
        const size_t slash = directory.find(L'\\', position);
        const size_t end = slash == std::wstring::npos ? directory.size() : slash;
        chain.push_back(directory.substr(0, end));
        position = end + 1;
    }

    try {
        for (size_t index = 0; index < chain.size(); ++index) {
            const bool package_root = index + 1 == chain.size();
            if (!pin_directory(chain[index], package_root, trusted,
                               &candidate, error)) return false;
        }
        bool found_service = false;
        bool found_worker = false;
        bool found_manifest = false;
        if (!scan_directory(directory, false, trusted, &candidate,
                            &found_service, &found_worker, &found_manifest,
                            error)) return false;
        if (!found_service || !found_worker || !found_manifest)
            return fail(ERROR_FILE_NOT_FOUND, error);

        /* Ensure the requested names are the exact regular files pinned above. */
        if (CompareStringOrdinal(service_path.c_str(), -1,
                                 (directory + L"\\plyfs-service.exe").c_str(),
                                 -1, TRUE) != CSTR_EQUAL ||
            CompareStringOrdinal(worker_path.c_str(), -1,
                                 (directory + L"\\plyfs-worker.exe").c_str(),
                                 -1, TRUE) != CSTR_EQUAL)
            return fail(ERROR_BAD_PATHNAME, error);
        TrustedWorkerBundleBuilder::set_paths(candidate, std::move(service_path),
                                              std::move(worker_path));
        *out = std::move(candidate);
    } catch (const std::bad_alloc &) {
        return fail(ERROR_NOT_ENOUGH_MEMORY, error);
    } catch (...) {
        return fail(ERROR_GEN_FAILURE, error);
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

} // namespace

TrustedWorkerBundle::~TrustedWorkerBundle()
{
    reset();
}

TrustedWorkerBundle::TrustedWorkerBundle(TrustedWorkerBundle &&other) noexcept
{
    *this = std::move(other);
}

TrustedWorkerBundle &TrustedWorkerBundle::operator=(
    TrustedWorkerBundle &&other) noexcept
{
    if (this == &other) return *this;
    reset();
    service_image_path_ = std::move(other.service_image_path_);
    worker_image_path_ = std::move(other.worker_image_path_);
    retained_handles_.swap(other.retained_handles_);
    return *this;
}

bool TrustedWorkerBundle::valid() const noexcept
{
    if (service_image_path_.empty() || worker_image_path_.empty() ||
        retained_handles_.size() < 4) return false;
    return std::all_of(retained_handles_.begin(), retained_handles_.end(),
                       [](HANDLE handle) {
                           return handle != nullptr &&
                                  handle != INVALID_HANDLE_VALUE;
                       });
}

void TrustedWorkerBundle::reset() noexcept
{
    for (HANDLE handle : retained_handles_) {
        if (handle != nullptr && handle != INVALID_HANDLE_VALUE)
            CloseHandle(handle);
    }
    retained_handles_.clear();
    service_image_path_.clear();
    worker_image_path_.clear();
}

bool verify_service_worker_bundle(const std::wstring &service_image_path,
                                  const std::wstring &worker_image_path,
                                  TrustedWorkerBundle *out,
                                  DWORD *error)
{
    return verify_impl(service_image_path, worker_image_path, nullptr, out, error);
}

#if defined(FASTFS_TEST_WORKER_BUNDLE_TRUST)
bool verify_service_worker_bundle_for_test(
    const std::wstring &service_image_path,
    const std::wstring &worker_image_path,
    const std::vector<uint8_t> &test_owner_sid,
    TrustedWorkerBundle *out,
    DWORD *error)
{
    if (test_owner_sid.empty() ||
        IsValidSid(const_cast<uint8_t *>(test_owner_sid.data())) == FALSE ||
        GetLengthSid(const_cast<uint8_t *>(test_owner_sid.data())) !=
            test_owner_sid.size()) return fail(ERROR_INVALID_SID, error);
    return verify_impl(service_image_path, worker_image_path, &test_owner_sid,
                       out, error);
}

bool worker_image_descriptor_is_safe_for_test(
    PSECURITY_DESCRIPTOR descriptor,
    bool is_directory,
    bool is_bundle_directory,
    const std::vector<uint8_t> &test_owner_sid)
{
    std::vector<std::vector<uint8_t>> trusted;
    try {
        if (!build_trusted_owners(&trusted, &test_owner_sid)) return false;
    } catch (...) {
        return false;
    }
    return descriptor_is_safe(descriptor, is_directory, is_bundle_directory,
                              trusted);
}
#endif

} // namespace fastfs::service
