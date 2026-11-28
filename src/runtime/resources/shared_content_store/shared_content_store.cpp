/**
 * @file shared_content_store.cpp
 *
 * FA10A.1～FA10A.5：per-user、不可变、内容寻址对象的本地 Store client、维护和故障边界。
 */
#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <winternl.h>

#include <algorithm>
#include <climits>
#include <cstring>
#include <limits>
#include <utility>

namespace fastfs::shared_content_store {
namespace {

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
thread_local TestBeforeRelativeOpen test_before_relative_open = nullptr;
thread_local void *test_before_relative_open_context = nullptr;
#endif

// 协议 tag 使用 strlen/sizeof-1 的同一长度；C 字符串隐含终止符不是协议字节。
constexpr char kDigestTag[] = "FastFS:SharedContentStore:ObjectDigest:v1";
constexpr char kBuildKeyTag[] = "FastFS:SharedContentStore:BuildKey:v1";
constexpr char kDescriptorTag[] = "FastFS:SharedContentStore:ObjectDescriptor:v1";
constexpr char kOwnerTag[] = "FA10A-owner-v1\n";
constexpr size_t kMaxProducerBytes = 256;
constexpr size_t kMaxSelectorBytes = 64 * 1024;
constexpr size_t kMaxSourceIdentityBytes = 1024 * 1024;
constexpr size_t kMaxGenerationHintBytes = 1024 * 1024;
constexpr size_t kMaxIndexBytes = 4 * 1024 * 1024;
constexpr size_t kMaxOwnerMarkerBytes = 4096;
constexpr size_t kMaxMaintenanceEntries = 4096;
constexpr uint64_t kWindowsToUnixEpoch100ns = UINT64_C(116444736000000000);

void set_error(std::string *error, const char *message) {
    if (error) *error = message ? message : "";
}

void set_error(std::string *error, const std::string &message) {
    if (error) *error = message;
}

fastfs_status_t fail(fastfs_status_t status,
                     std::string *error,
                     const char *message) {
    set_error(error, message);
    return status;
}

fastfs_status_t win32_failure(std::string *error,
                              const char *operation,
                              DWORD code = GetLastError()) {
    if (error) {
        *error = operation ? operation : "Windows operation failed";
        *error += " (error=" + std::to_string(code) + ")";
    }
    if (code == ERROR_ACCESS_DENIED || code == ERROR_PRIVILEGE_NOT_HELD)
        return FASTFS_STATUS_ACCESS_DENIED;
    if (code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS)
        return FASTFS_STATUS_ALREADY_EXISTS;
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND)
        return FASTFS_STATUS_NOT_FOUND;
    return FASTFS_STATUS_IO;
}

bool valid_sid_bytes(const std::vector<uint8_t> &bytes, PSID *sid) {
    if (sid) *sid = nullptr;
    if (bytes.size() < sizeof(SID) ||
        bytes.size() > SECURITY_MAX_SID_SIZE ||
        !IsValidSid(const_cast<uint8_t *>(bytes.data())) ||
        GetLengthSid(const_cast<uint8_t *>(bytes.data())) != bytes.size())
        return false;
    if (sid) *sid = const_cast<uint8_t *>(bytes.data());
    return true;
}

bool is_logon_sid(PSID sid) {
    if (!sid || !IsValidSid(sid)) return false;
    const SID_IDENTIFIER_AUTHORITY *authority = GetSidIdentifierAuthority(sid);
    const UCHAR *count = GetSidSubAuthorityCount(sid);
    const SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    return authority && std::memcmp(authority, &nt_authority,
                                    sizeof(nt_authority)) == 0 &&
           count && *count == 3 && GetSidSubAuthority(sid, 0) != nullptr &&
           *GetSidSubAuthority(sid, 0) == SECURITY_LOGON_IDS_RID;
}

bool is_service_sid(PSID sid) {
    if (!sid || !IsValidSid(sid)) return false;
    const SID_IDENTIFIER_AUTHORITY *authority = GetSidIdentifierAuthority(sid);
    const UCHAR *count = GetSidSubAuthorityCount(sid);
    const SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    return authority && std::memcmp(authority, &nt_authority,
                                    sizeof(nt_authority)) == 0 &&
           count && *count == 6 && GetSidSubAuthority(sid, 0) != nullptr &&
           *GetSidSubAuthority(sid, 0) == 80; // SECURITY_SERVICE_ID_BASE_RID
}

bool valid_named_section(const std::wstring &name) {
    constexpr wchar_t global_prefix[] = L"Global\\FastFS.Section.v1.";
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    constexpr wchar_t test_prefix[] = L"Local\\FastFS.Test.Section.v1.";
    constexpr wchar_t global_test_prefix[] =
        L"Global\\FastFS.Test.Section.v1.";
#endif
    const wchar_t *prefix = nullptr;
    size_t prefix_size = 0;
    if (name.compare(0, std::size(global_prefix) - 1, global_prefix) == 0) {
        prefix = global_prefix;
        prefix_size = std::size(global_prefix) - 1;
    }
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    else if (name.compare(0, std::size(test_prefix) - 1, test_prefix) == 0) {
        prefix = test_prefix;
        prefix_size = std::size(test_prefix) - 1;
    }
    else if (name.compare(0, std::size(global_test_prefix) - 1,
                          global_test_prefix) == 0) {
        prefix = global_test_prefix;
        prefix_size = std::size(global_test_prefix) - 1;
    }
#endif
    if (!prefix || name.size() != prefix_size + 32) return false;
    for (size_t i = prefix_size; i < name.size(); ++i) {
        const wchar_t ch = name[i];
        if (!((ch >= L'0' && ch <= L'9') ||
              (ch >= L'a' && ch <= L'f') ||
              (ch >= L'A' && ch <= L'F'))) return false;
    }
    return true;
}

bool build_readonly_section_dacl(PSID service_sid, PSID worker_logon_sid,
                                 PACL *acl) {
    if (acl) *acl = nullptr;
    if (!acl || !service_sid || !worker_logon_sid) return false;
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> owner_rights{};
    DWORD owner_rights_size = static_cast<DWORD>(owner_rights.size());
    if (!CreateWellKnownSid(WinCreatorOwnerRightsSid, nullptr,
                            owner_rights.data(), &owner_rights_size))
        return false;

    PSID sids[] = {worker_logon_sid, service_sid, owner_rights.data()};
    const DWORD masks[] = {
        FILE_MAP_READ | SECTION_QUERY,
        SECTION_QUERY | READ_CONTROL,
        READ_CONTROL,
    };
    EXPLICIT_ACCESSW entries[3]{};
    for (size_t i = 0; i < 3; ++i) {
        entries[i].grfAccessPermissions = masks[i];
        entries[i].grfAccessMode = SET_ACCESS;
        entries[i].grfInheritance = NO_INHERITANCE;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sids[i]);
    }
    return SetEntriesInAclW(3, entries, nullptr, acl) == ERROR_SUCCESS &&
           *acl != nullptr;
}

bool readonly_section_dacl_matches(HANDLE section, PSID service_sid,
                                   PSID worker_logon_sid) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PACL dacl = nullptr;
    const DWORD status = GetSecurityInfo(section, SE_KERNEL_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
        &descriptor);
    if (status != ERROR_SUCCESS || !descriptor || !dacl) {
        if (descriptor) LocalFree(descriptor);
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ACL_SIZE_INFORMATION info{};
    bool ok = GetSecurityDescriptorControl(descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation) &&
        info.AceCount == 3;
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> owner_rights{};
    DWORD owner_rights_size = static_cast<DWORD>(owner_rights.size());
    if (ok && !CreateWellKnownSid(WinCreatorOwnerRightsSid, nullptr,
                                  owner_rights.data(), &owner_rights_size))
        ok = false;
    PSID sids[] = {worker_logon_sid, service_sid, owner_rights.data()};
    const DWORD masks[] = {
        FILE_MAP_READ | SECTION_QUERY,
        SECTION_QUERY | READ_CONTROL,
        READ_CONTROL,
    };
    bool found[3]{};
    for (DWORD i = 0; ok && i < info.AceCount; ++i) {
        void *raw = nullptr;
        if (!GetAce(dacl, i, &raw) || !raw) { ok = false; break; }
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ace->Header.AceFlags != 0 ||
            ace->Header.AceSize < sizeof(ACCESS_ALLOWED_ACE)) {
            ok = false;
            break;
        }
        PSID actual_sid = const_cast<DWORD *>(&ace->SidStart);
        bool matched = false;
        for (size_t j = 0; j < 3; ++j) {
            if (!found[j] && ace->Mask == masks[j] &&
                EqualSid(actual_sid, sids[j])) {
                found[j] = true;
                matched = true;
                break;
            }
        }
        if (!matched) ok = false;
    }
    ok = ok && found[0] && found[1] && found[2];
    LocalFree(descriptor);
    return ok;
}

bool all_zero(const uint8_t *bytes, size_t size) {
    for (size_t i = 0; i < size; ++i)
        if (bytes[i] != 0) return false;
    return true;
}

bool valid_utf8_no_nul(const std::string &value, size_t maximum) {
    if (value.size() > maximum) return false;
    for (size_t i = 0; i < value.size();) {
        const uint8_t first = static_cast<uint8_t>(value[i]);
        if (first == 0) return false;
        if (first < 0x80) {
            ++i;
            continue;
        }
        size_t width = 0;
        uint32_t codepoint = 0;
        uint32_t minimum = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            width = 2;
            codepoint = first & 0x1f;
            minimum = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            width = 3;
            codepoint = first & 0x0f;
            minimum = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            width = 4;
            codepoint = first & 0x07;
            minimum = 0x10000;
        } else {
            return false;
        }
        if (i + width > value.size()) return false;
        for (size_t j = 1; j < width; ++j) {
            const uint8_t continuation = static_cast<uint8_t>(value[i + j]);
            if ((continuation & 0xc0) != 0x80) return false;
            codepoint = (codepoint << 6) | (continuation & 0x3f);
        }
        if (codepoint < minimum || codepoint > 0x10ffff ||
            (codepoint >= 0xd800 && codepoint <= 0xdfff)) {
            return false;
        }
        i += width;
    }
    return true;
}

void append_u32(std::vector<uint8_t> *output, uint32_t value) {
    for (unsigned i = 0; i != 4; ++i)
        output->push_back(static_cast<uint8_t>(value >> (i * 8)));
}

void append_u64(std::vector<uint8_t> *output, uint64_t value) {
    for (unsigned i = 0; i != 8; ++i)
        output->push_back(static_cast<uint8_t>(value >> (i * 8)));
}

void append_bytes(std::vector<uint8_t> *output,
                  const uint8_t *data,
                  size_t size) {
    append_u64(output, static_cast<uint64_t>(size));
    if (size != 0) output->insert(output->end(), data, data + size);
}

void append_string(std::vector<uint8_t> *output, const std::string &value) {
    append_bytes(output,
                 reinterpret_cast<const uint8_t *>(value.data()),
                 value.size());
}

class Reader final {
public:
    Reader(const void *data, size_t size)
        : data_(static_cast<const uint8_t *>(data)), size_(size) {}

    bool bytes(uint8_t *output, size_t size) {
        if (position_ > size_ || size > size_ - position_ ||
            (size != 0 && !output))
            return false;
        if (size != 0) std::memcpy(output, data_ + position_, size);
        position_ += size;
        return true;
    }

    bool tag(const char *expected) {
        const size_t size = std::strlen(expected);
        if (position_ > size_ || size > size_ - position_ ||
            std::memcmp(data_ + position_, expected, size) != 0)
            return false;
        position_ += size;
        return true;
    }

    bool u32(uint32_t *output) {
        uint8_t bytes_value[4]{};
        if (!bytes(bytes_value, sizeof(bytes_value))) return false;
        uint32_t value = 0;
        for (unsigned i = 0; i != 4; ++i)
            value |= static_cast<uint32_t>(bytes_value[i]) << (i * 8);
        if (output) *output = value;
        return true;
    }

    bool u64(uint64_t *output) {
        uint8_t bytes_value[8]{};
        if (!bytes(bytes_value, sizeof(bytes_value))) return false;
        uint64_t value = 0;
        for (unsigned i = 0; i != 8; ++i)
            value |= static_cast<uint64_t>(bytes_value[i]) << (i * 8);
        if (output) *output = value;
        return true;
    }

    bool blob(std::vector<uint8_t> *output, size_t maximum) {
        uint64_t size = 0;
        if (!output || !u64(&size) || size > maximum ||
            position_ > size_ || size > size_ - position_)
            return false;
        output->assign(data_ + position_,
                       data_ + position_ + static_cast<size_t>(size));
        position_ += static_cast<size_t>(size);
        return true;
    }

    bool string(std::string *output, size_t maximum) {
        std::vector<uint8_t> bytes_value;
        if (!blob(&bytes_value, maximum)) return false;
        output->assign(reinterpret_cast<const char *>(bytes_value.data()),
                       bytes_value.size());
        return valid_utf8_no_nul(*output, maximum);
    }

    bool at_end() const { return position_ == size_; }

private:
    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    size_t position_ = 0;
};

bool valid_runtime_id(const fastfs_runtime_id &value) {
    return fastfs_runtime_id_is_valid(&value) &&
           !fastfs_runtime_id_is_zero(&value);
}

std::string id_hex(const fastfs_runtime_id &value) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(value.bytes) * 2);
    for (uint8_t byte : value.bytes) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}

std::wstring widen_ascii(const std::string &value) {
    std::wstring result;
    result.reserve(value.size());
    for (unsigned char byte : value) result.push_back(static_cast<wchar_t>(byte));
    return result;
}

std::wstring join_path(const std::wstring &left, const std::wstring &right) {
    if (left.empty()) return right;
    if (left.back() == L'\\') return left + right;
    return left + L"\\" + right;
}

std::wstring full_path(const std::wstring &path, bool *ok) {
    DWORD capacity = 512;
    for (;;) {
        std::vector<wchar_t> buffer(capacity);
        const DWORD length = GetFullPathNameW(path.c_str(), capacity,
                                               buffer.data(), nullptr);
        if (length == 0) {
            *ok = false;
            return {};
        }
        if (length < capacity - 1) {
            *ok = true;
            return std::wstring(buffer.data(), length);
        }
        if (capacity > 32768) {
            *ok = false;
            return {};
        }
        capacity *= 2;
    }
}

bool is_absolute_path(const std::wstring &path) {
    return (path.size() >= 3 &&
            ((path[0] >= L'A' && path[0] <= L'Z') ||
             (path[0] >= L'a' && path[0] <= L'z')) &&
            path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) ||
           (path.size() >= 3 && path[0] == L'\\' && path[1] == L'\\');
}

bool ensure_one_directory(const std::wstring &path, std::string *error) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            set_error(error, "store path is not a trusted directory");
            return false;
        }
        return true;
    }
    if (!CreateDirectoryW(path.c_str(), nullptr) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        win32_failure(error, "cannot create store directory");
        return false;
    }
    const DWORD created_attributes = GetFileAttributesW(path.c_str());
    if (created_attributes == INVALID_FILE_ATTRIBUTES ||
        (created_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (created_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_error(error, "created store directory is not trusted");
        return false;
    }
    return true;
}

bool ensure_directory_tree(const std::wstring &path, std::string *error) {
    if (!is_absolute_path(path)) {
        set_error(error, "store root must be absolute");
        return false;
    }
    std::wstring current;
    size_t position = 0;
    if (path.size() >= 3 && path[1] == L':') {
        current = path.substr(0, 3);
        position = 3;
        if (!ensure_one_directory(current, error)) return false;
    } else {
        const size_t first = path.find(L'\\', 2);
        if (first == std::wstring::npos) {
            set_error(error, "UNC store root is incomplete");
            return false;
        }
        const size_t second = path.find(L'\\', first + 1);
        if (second == std::wstring::npos) {
            current = path;
            return ensure_one_directory(current, error);
        }
        current = path.substr(0, second);
        position = second + 1;
        if (!ensure_one_directory(current, error)) return false;
    }
    while (position < path.size()) {
        while (position < path.size() &&
               (path[position] == L'\\' || path[position] == L'/'))
            ++position;
        if (position == path.size()) break;
        const size_t end = path.find_first_of(L"\\/", position);
        const size_t length = end == std::wstring::npos
                                  ? path.size() - position
                                  : end - position;
        if (length == 0) {
            position = end == std::wstring::npos ? path.size() : end + 1;
            continue;
        }
        current = join_path(current, path.substr(position, length));
        if (!ensure_one_directory(current, error)) return false;
        position = end == std::wstring::npos ? path.size() : end + 1;
    }
    return true;
}

bool trusted_directory(const std::wstring &path, std::string *error) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_error(error, "store directory is missing or reparse");
        return false;
    }
    return true;
}

bool trusted_regular_file_handle(HANDLE file,
                                 uint64_t *size,
                                 bool *read_only,
                                 std::string *error) {
    BY_HANDLE_FILE_INFORMATION information{};
    if (!GetFileInformationByHandle(file, &information)) {
        win32_failure(error, "cannot inspect store file");
        return false;
    }
    if ((information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        set_error(error, "store path is not a trusted regular file");
        return false;
    }
    const uint64_t length = (static_cast<uint64_t>(information.nFileSizeHigh) << 32) |
                            information.nFileSizeLow;
    if (size) *size = length;
    if (read_only) {
        *read_only = (information.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    }
    return true;
}

class Sha256Stream final {
public:
    explicit Sha256Stream(ObjectDomain domain) {
        if (BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM,
                                        nullptr, 0) != 0)
            return;
        DWORD object_size = 0;
        DWORD ignored = 0;
        if (BCryptGetProperty(algorithm_, BCRYPT_OBJECT_LENGTH,
                              reinterpret_cast<PUCHAR>(&object_size),
                              sizeof(object_size), &ignored, 0) != 0)
            return;
        object_.resize(object_size);
        if (BCryptCreateHash(algorithm_, &hash_, object_.data(),
                             static_cast<ULONG>(object_.size()), nullptr, 0,
                             0) != 0)
            return;
        ok_ = true;
        ok_ = append(kDigestTag, sizeof(kDigestTag) - 1);
        uint8_t domain_bytes[4]{};
        const uint32_t domain_value = static_cast<uint32_t>(domain);
        for (unsigned i = 0; i != 4; ++i)
            domain_bytes[i] = static_cast<uint8_t>(domain_value >> (i * 8));
        ok_ = ok_ && append(domain_bytes, sizeof(domain_bytes));
    }

    ~Sha256Stream() {
        if (hash_) BCryptDestroyHash(hash_);
        if (algorithm_) BCryptCloseAlgorithmProvider(algorithm_, 0);
    }

    bool append(const void *data, size_t size) {
        if (!ok_ || size == 0) return ok_;
        const auto *bytes = static_cast<const uint8_t *>(data);
        while (size != 0) {
            const ULONG chunk = static_cast<ULONG>(std::min<size_t>(size, 0x7ffff000));
            if (BCryptHashData(hash_, const_cast<PUCHAR>(bytes), chunk, 0) != 0) {
                ok_ = false;
                return false;
            }
            bytes += chunk;
            size -= chunk;
        }
        return true;
    }

    bool finish(ObjectDigest *output) {
        if (!ok_ || !output || finished_) return false;
        output->algorithm = FASTFS_DIGEST_SHA256;
        if (BCryptFinishHash(hash_, output->bytes.data(),
                             static_cast<ULONG>(output->bytes.size()), 0) != 0)
            return false;
        finished_ = true;
        return output->valid();
    }

private:
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    std::vector<uint8_t> object_;
    bool ok_ = false;
    bool finished_ = false;
};

bool hash_file_handle(HANDLE file,
                      ObjectDomain domain,
                      ObjectDigest *digest,
                      uint64_t *size,
                      bool *read_only,
                      std::string *error) {
    if (file == INVALID_HANDLE_VALUE) {
        set_error(error, "store object handle is invalid");
        return false;
    }
    uint64_t length = 0;
    bool read_only_value = false;
    bool ok = trusted_regular_file_handle(file, &length, &read_only_value, error);
    Sha256Stream hash(domain);
    std::vector<uint8_t> buffer(1024 * 1024);
    uint64_t total = 0;
    while (ok) {
        DWORD received = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                      &received, nullptr)) {
            win32_failure(error, "cannot read store object");
            ok = false;
            break;
        }
        if (received == 0) break;
        if (total > std::numeric_limits<uint64_t>::max() - received ||
            !hash.append(buffer.data(), received)) {
            set_error(error, "store object size or digest overflow");
            ok = false;
            break;
        }
        total += received;
    }
    if (ok && total != length) {
        set_error(error, "store object changed while reading");
        ok = false;
    }
    ObjectDigest actual{};
    if (ok && !hash.finish(&actual)) {
        set_error(error, "cannot finish store object digest");
        ok = false;
    }
    if (ok && digest) *digest = actual;
    if (ok && size) *size = total;
    if (ok && read_only) *read_only = read_only_value;
    return ok;
}

bool hash_file(const std::wstring &path,
               ObjectDomain domain,
               ObjectDigest *digest,
               uint64_t *size,
               bool *read_only,
               std::string *error) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE |
                                   FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot open store object");
        return false;
    }
    const bool ok = hash_file_handle(file, domain, digest, size, read_only, error);
    CloseHandle(file);
    return ok;
}

bool write_all(HANDLE file, const uint8_t *data, size_t size) {
    while (size != 0) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size, 0x7ffff000));
        DWORD written = 0;
        if (!WriteFile(file, data, chunk, &written, nullptr) || written != chunk)
            return false;
        data += written;
        size -= written;
    }
    return true;
}

bool read_all_handle(HANDLE file,
                     std::vector<uint8_t> *output,
                     size_t maximum,
                     std::string *error) {
    if (file == INVALID_HANDLE_VALUE || !output) {
        set_error(error, "store metadata handle is invalid");
        return false;
    }
    uint64_t length = 0;
    if (!trusted_regular_file_handle(file, &length, nullptr, error) ||
        length > maximum || length > SIZE_MAX) {
        if (length > maximum) set_error(error, "store metadata is too large");
        return false;
    }
    output->assign(static_cast<size_t>(length), 0);
    size_t offset = 0;
    bool ok = true;
    while (offset < output->size()) {
        DWORD received = 0;
        const DWORD want = static_cast<DWORD>(std::min<size_t>(
            output->size() - offset, 0x7ffff000));
        if (!ReadFile(file, output->data() + offset, want, &received, nullptr) ||
            received == 0) {
            ok = false;
            break;
        }
        offset += received;
    }
    if (!ok || offset != output->size()) {
        set_error(error, "cannot read store metadata");
        return false;
    }
    return true;
}

bool read_all(const std::wstring &path,
              std::vector<uint8_t> *output,
              size_t maximum,
              std::string *error) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE |
                                   FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot open store metadata");
        return false;
    }
    const bool ok = read_all_handle(file, output, maximum, error);
    CloseHandle(file);
    return ok;
}

bool same_id(const fastfs_runtime_id &left, const fastfs_runtime_id &right) {
    return fastfs_runtime_id_equal(&left, &right);
}

uint64_t filetime_value(const FILETIME &value) {
    return (static_cast<uint64_t>(value.dwHighDateTime) << 32) |
           value.dwLowDateTime;
}

bool filetime_to_unix_ms(const FILETIME &value, uint64_t *output) {
    const uint64_t ticks = filetime_value(value);
    if (!output || ticks < kWindowsToUnixEpoch100ns) return false;
    *output = (ticks - kWindowsToUnixEpoch100ns) / 10000;
    return true;
}

bool current_process_creation_filetime(uint64_t *output,
                                       std::string *error) {
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (!GetProcessTimes(GetCurrentProcess(), &creation, &exit_time,
                         &kernel_time, &user_time)) {
        win32_failure(error, "cannot inspect current process creation time");
        return false;
    }
    if (!output) return false;
    *output = filetime_value(creation);
    return *output != 0;
}

bool parse_u64(const std::string &value, uint64_t *output) {
    if (!output || value.empty()) return false;
    uint64_t parsed = 0;
    for (unsigned char byte : value) {
        if (byte < '0' || byte > '9' ||
            parsed > (std::numeric_limits<uint64_t>::max() -
                      static_cast<uint64_t>(byte - '0')) / 10)
            return false;
        parsed = parsed * 10 + static_cast<uint64_t>(byte - '0');
    }
    *output = parsed;
    return true;
}

bool write_owner_marker(const std::wstring &path,
                        const std::string &token,
                        std::string *error) {
    uint64_t process_creation = 0;
    if (!current_process_creation_filetime(&process_creation, error))
        return false;
    FILETIME current_time{};
    GetSystemTimeAsFileTime(&current_time);
    uint64_t created_unix_ms = 0;
    if (!filetime_to_unix_ms(current_time, &created_unix_ms)) {
        set_error(error, "cannot determine staging creation time");
        return false;
    }
    const std::string content = std::string(kOwnerTag) +
                                "pid=" + std::to_string(GetCurrentProcessId()) +
                                "\ncreated-unix-ms=" +
                                    std::to_string(created_unix_ms) +
                                "\npid-create-filetime=" +
                                    std::to_string(process_creation) +
                                "\ntick=" + std::to_string(GetTickCount64()) +
                                "\ntoken=" + token + "\n";
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot create store owner marker");
        return false;
    }
    const bool ok = write_all(file,
                              reinterpret_cast<const uint8_t *>(content.data()),
                              content.size()) &&
                    FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    if (!ok) {
        win32_failure(error, "cannot flush store owner marker");
        return false;
    }
    return true;
}

bool make_read_only(const std::wstring &path, std::string *error) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        set_error(error, "published object is missing or reparse");
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_READONLY) != 0) return true;
    if (!SetFileAttributesW(path.c_str(), attributes | FILE_ATTRIBUTE_READONLY)) {
        win32_failure(error, "cannot make published object read-only");
        return false;
    }
    return true;
}

bool descriptor_index_matches(const std::wstring &path,
                              const ObjectDescriptor &expected,
                              std::string *error) {
    std::vector<uint8_t> bytes;
    if (!read_all(path, &bytes, kMaxIndexBytes, error)) return false;
    ObjectDescriptor actual;
    if (!decode_object_descriptor(bytes.data(), bytes.size(), &actual, error) ||
        actual != expected) {
        set_error(error, "object descriptor index mismatches");
        return false;
    }
    return true;
}

bool descriptor_index_matches_handle(HANDLE file,
                                     const ObjectDescriptor &expected,
                                     std::string *error) {
    std::vector<uint8_t> bytes;
    if (!read_all_handle(file, &bytes, kMaxIndexBytes, error)) return false;
    ObjectDescriptor actual;
    if (!decode_object_descriptor(bytes.data(), bytes.size(), &actual, error) ||
        actual != expected) {
        set_error(error, "object descriptor index mismatches");
        return false;
    }
    return true;
}

bool publish_index(const std::wstring &path,
                   const std::vector<uint8_t> &bytes,
                   const std::wstring &temporary_path,
                   std::string *error) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            set_error(error, "object descriptor index is not a regular file");
            return false;
        }
        return false; // caller verifies an existing index separately
    }
    HANDLE file = CreateFileW(temporary_path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot create object descriptor staging file");
        return false;
    }
    const bool written = write_all(file, bytes.data(), bytes.size()) &&
                         FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    if (!written) {
        win32_failure(error, "cannot flush object descriptor staging file");
        return false;
    }
    if (!MoveFileExW(temporary_path.c_str(), path.c_str(),
                     MOVEFILE_WRITE_THROUGH)) {
        const DWORD code = GetLastError();
        if (code != ERROR_FILE_EXISTS && code != ERROR_ALREADY_EXISTS) {
            win32_failure(error, "cannot publish object descriptor index", code);
            return false;
        }
        return false; // race: caller reopens and verifies the winner
    }
    return make_read_only(path, error);
}

bool cleanup_staging(const std::wstring &directory,
                     const std::wstring &payload,
                     const std::wstring &owner,
                     std::string *error) {
    bool ok = true;
    DWORD payload_attributes = GetFileAttributesW(payload.c_str());
    if (payload_attributes != INVALID_FILE_ATTRIBUTES) {
        if ((payload_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !DeleteFileW(payload.c_str())) {
            set_error(error, "published staging payload cleanup failed");
            ok = false;
        }
    }
    const DWORD owner_attributes = GetFileAttributesW(owner.c_str());
    if (owner_attributes != INVALID_FILE_ATTRIBUTES) {
        if ((owner_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !DeleteFileW(owner.c_str())) {
            set_error(error, "published owner marker cleanup failed");
            ok = false;
        }
    }
    const DWORD directory_attributes = GetFileAttributesW(directory.c_str());
    if (directory_attributes == INVALID_FILE_ATTRIBUTES) return ok;
    if ((directory_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !RemoveDirectoryW(directory.c_str())) {
        set_error(error, "published staging directory cleanup failed");
        ok = false;
    }
    return ok;
}

bool is_staging_token(const std::wstring &value) {
    if (value.size() != 32) return false;
    for (wchar_t byte : value) {
        if (!((byte >= L'0' && byte <= L'9') ||
              (byte >= L'a' && byte <= L'f')))
            return false;
    }
    return true;
}

bool staging_token_matches(const std::wstring &wide_token,
                           const std::string &token) {
    if (wide_token.size() != token.size()) return false;
    for (size_t i = 0; i != token.size(); ++i)
        if (static_cast<unsigned char>(wide_token[i]) !=
            static_cast<unsigned char>(token[i]))
            return false;
    return true;
}

bool owner_line(const std::string &content,
                size_t *position,
                const char *prefix,
                std::string *value) {
    if (!position || !prefix || !value || *position > content.size())
        return false;
    const size_t prefix_size = std::strlen(prefix);
    if (content.compare(*position, prefix_size, prefix) != 0) return false;
    const size_t end = content.find('\n', *position + prefix_size);
    if (end == std::string::npos) return false;
    *value = content.substr(*position + prefix_size,
                            end - (*position + prefix_size));
    if (value->find('\r') != std::string::npos) return false;
    *position = end + 1;
    return true;
}

struct OwnerMarker final {
    DWORD pid = 0;
    uint64_t created_unix_ms = 0;
    uint64_t process_creation_filetime = 0;
    std::string token;
};

bool parse_owner_marker(const std::string &content,
                        OwnerMarker *output) {
    if (!output || content.compare(0, sizeof(kOwnerTag) - 1, kOwnerTag) != 0)
        return false;
    size_t position = sizeof(kOwnerTag) - 1;
    std::string pid;
    std::string created;
    std::string process_creation;
    std::string tick;
    if (!owner_line(content, &position, "pid=", &pid) ||
        !owner_line(content, &position, "created-unix-ms=", &created) ||
        !owner_line(content, &position, "pid-create-filetime=",
                    &process_creation) ||
        !owner_line(content, &position, "tick=", &tick) ||
        !owner_line(content, &position, "token=", &output->token) ||
        position != content.size())
        return false;
    uint64_t parsed_pid = 0;
    uint64_t parsed_created = 0;
    uint64_t parsed_process_creation = 0;
    uint64_t parsed_tick = 0;
    if (!parse_u64(pid, &parsed_pid) || parsed_pid == 0 ||
        parsed_pid > std::numeric_limits<DWORD>::max() ||
        !parse_u64(created, &parsed_created) || parsed_created == 0 ||
        !parse_u64(process_creation, &parsed_process_creation) ||
        parsed_process_creation == 0 || !parse_u64(tick, &parsed_tick) ||
        output->token.empty() || !is_staging_token(widen_ascii(output->token)))
        return false;
    output->pid = static_cast<DWORD>(parsed_pid);
    output->created_unix_ms = parsed_created;
    output->process_creation_filetime = parsed_process_creation;
    return true;
}

enum class OwnerProcessState : uint32_t {
    Active = 1,
    Dead = 2,
    Unknown = 3,
};

OwnerProcessState owner_process_state(const OwnerMarker &marker) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                 marker.pid);
    if (process == nullptr) {
        return GetLastError() == ERROR_INVALID_PARAMETER
                   ? OwnerProcessState::Dead
                   : OwnerProcessState::Unknown;
    }
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    const bool read = GetProcessTimes(process, &creation, &exit_time,
                                      &kernel_time, &user_time) != FALSE;
    CloseHandle(process);
    if (!read) return OwnerProcessState::Unknown;
    return filetime_value(creation) == marker.process_creation_filetime
               ? OwnerProcessState::Active
               : OwnerProcessState::Dead;
}

bool inspect_staging_directory(const std::wstring &directory,
                               const std::wstring &token,
                               OwnerMarker *marker,
                               std::string *error) {
    if (!marker || !trusted_directory(directory, error)) return false;
    const std::wstring pattern = join_path(directory, L"*");
    WIN32_FIND_DATAW entry{};
    HANDLE find = FindFirstFileW(pattern.c_str(), &entry);
    if (find == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot enumerate staging directory");
        return false;
    }
    bool found_owner = false;
    bool safe = true;
    do {
        const std::wstring name(entry.cFileName);
        if (name == L"." || name == L"..") continue;
        if (name != L".owner.v1" && name != L"payload.tmp") {
            safe = false;
            break;
        }
        if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            safe = false;
            break;
        }
        if (name == L".owner.v1") found_owner = true;
    } while (FindNextFileW(find, &entry));
    const DWORD enumeration_error = GetLastError();
    FindClose(find);
    if (!safe || enumeration_error != ERROR_NO_MORE_FILES || !found_owner) {
        set_error(error, "staging directory shape is not trusted");
        return false;
    }
    const std::wstring owner_path = join_path(directory, L".owner.v1");
    std::vector<uint8_t> owner_bytes;
    if (!read_all(owner_path, &owner_bytes, kMaxOwnerMarkerBytes, error) ||
        owner_bytes.empty())
        return false;
    const std::string owner_content(
        reinterpret_cast<const char *>(owner_bytes.data()), owner_bytes.size());
    if (!parse_owner_marker(owner_content, marker) ||
        !staging_token_matches(token, marker->token)) {
        set_error(error, "staging owner marker is invalid or mismatches token");
        return false;
    }
    return true;
}

bool mark_file_for_delete(HANDLE file, std::string *error) {
    FILE_BASIC_INFO original{};
    if (!GetFileInformationByHandleEx(file, FileBasicInfo, &original,
                                      sizeof(original))) {
        win32_failure(error, "cannot inspect maintenance file attributes");
        return false;
    }
    const bool was_read_only =
        (original.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    if (was_read_only) {
        FILE_BASIC_INFO writable = original;
        writable.FileAttributes &= ~FILE_ATTRIBUTE_READONLY;
        if (!SetFileInformationByHandle(file, FileBasicInfo, &writable,
                                        sizeof(writable))) {
            win32_failure(error, "cannot prepare read-only file for deletion");
            return false;
        }
    }
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    if (SetFileInformationByHandle(file, FileDispositionInfo, &disposition,
                                   sizeof(disposition)))
        return true;
    const DWORD disposition_error = GetLastError();
    if (was_read_only &&
        !SetFileInformationByHandle(file, FileBasicInfo, &original,
                                    sizeof(original))) {
        win32_failure(error, "cannot restore read-only maintenance file",
                      GetLastError());
        return false;
    }
    win32_failure(error, "cannot mark maintenance file for deletion",
                  disposition_error);
    return false;
}

bool deleted_after_close(const std::wstring &path, std::string *error) {
    SetLastError(ERROR_SUCCESS);
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        set_error(error, "maintenance file remains after delete request");
        return false;
    }
    if (GetLastError() != ERROR_FILE_NOT_FOUND &&
        GetLastError() != ERROR_PATH_NOT_FOUND &&
        GetLastError() != ERROR_SUCCESS) {
        win32_failure(error, "cannot confirm maintenance file deletion");
        return false;
    }
    return true;
}

std::wstring without_extended_prefix(const std::wstring &path) {
    if (path.compare(0, 8, L"\\\\?\\UNC\\") == 0)
        return L"\\\\" + path.substr(8);
    if (path.compare(0, 4, L"\\\\?\\") == 0)
        return path.substr(4);
    return path;
}

bool handle_matches_path(HANDLE file,
                         const std::wstring &expected,
                         std::string *error) {
    DWORD capacity = 512;
    for (;;) {
        std::vector<wchar_t> buffer(capacity);
        const DWORD length = GetFinalPathNameByHandleW(
            file, buffer.data(), capacity, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (length == 0) {
            win32_failure(error, "cannot resolve maintenance file identity");
            return false;
        }
        if (length < capacity - 1) {
            const std::wstring actual(buffer.data(), length);
            const std::wstring normalized_expected =
                without_extended_prefix(expected);
            const std::wstring normalized_actual =
                without_extended_prefix(actual);
            if (CompareStringOrdinal(normalized_actual.c_str(), -1,
                                     normalized_expected.c_str(), -1, TRUE) !=
                CSTR_EQUAL) {
                set_error(error, "maintenance path resolves outside its expected root");
                return false;
            }
            return true;
        }
        if (capacity > 32768) {
            set_error(error, "maintenance path identity is too long");
            return false;
        }
        capacity *= 2;
    }
}

// FA10-SHARE-02：仅用于只读 ObjectView；从盘符根句柄逐级按单一组件打开，
// 把经过检查的父目录持有至 view 析构，绝不在检查后按完整路径重开 final/index。
struct PinnedStorePath {
    using NtCreateFileFn = NTSTATUS(NTAPI *)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    std::vector<HANDLE> directories;
    NtCreateFileFn nt_create = nullptr;
    PinnedStorePath() = default;
    PinnedStorePath(const PinnedStorePath &) = delete;
    PinnedStorePath &operator=(const PinnedStorePath &) = delete;

    ~PinnedStorePath() {
        for (auto it = directories.rbegin(); it != directories.rend(); ++it)
            CloseHandle(*it);
    }

    bool pin(HANDLE candidate, std::string *error) {
        BY_HANDLE_FILE_INFORMATION info{};
        if (candidate == nullptr || candidate == INVALID_HANDLE_VALUE ||
            !GetFileInformationByHandle(candidate, &info) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            if (candidate && candidate != INVALID_HANDLE_VALUE) CloseHandle(candidate);
            set_error(error, "Store parent is not a plain directory");
            return false;
        }
        try {
            directories.push_back(candidate);
        } catch (...) {
            CloseHandle(candidate);
            throw;
        }
        return true;
    }

    bool duplicate_from(const PinnedStorePath &source, std::string *error) {
        if (source.directories.empty() || !source.nt_create) {
            set_error(error, "Store readonly root was not anchored at open");
            return false;
        }
        nt_create = source.nt_create;
        for (HANDLE directory : source.directories) {
            HANDLE duplicate = INVALID_HANDLE_VALUE;
            if (!DuplicateHandle(GetCurrentProcess(), directory, GetCurrentProcess(),
                                 &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                win32_failure(error, "cannot retain Store root identity");
                return false;
            }
            try {
                directories.push_back(duplicate);
            } catch (...) {
                CloseHandle(duplicate);
                throw;
            }
        }
        return true;
    }

    HANDLE relative_open(HANDLE parent, const std::wstring &component,
                         bool directory, std::string *error,
                         DWORD share = FILE_SHARE_READ) const {
        if (!nt_create || !parent || parent == INVALID_HANDLE_VALUE ||
            component.empty() || component == L"." || component == L".." ||
            component.back() == L'.' || component.back() == L' ' ||
            component.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos ||
            component.size() > USHRT_MAX / sizeof(wchar_t)) {
            set_error(error, "Store relative component is invalid");
            return INVALID_HANDLE_VALUE;
        }
        UNICODE_STRING name{};
        name.Buffer = const_cast<PWSTR>(component.data());
        name.Length = static_cast<USHORT>(component.size() * sizeof(wchar_t));
        name.MaximumLength = name.Length;
        OBJECT_ATTRIBUTES attributes{};
        attributes.Length = sizeof(attributes);
        attributes.RootDirectory = parent;
        attributes.ObjectName = &name;
        attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE;
        IO_STATUS_BLOCK io{};
        HANDLE child = INVALID_HANDLE_VALUE;
        const ACCESS_MASK access = directory
            ? FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE
            : FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        const ULONG options = FILE_SYNCHRONOUS_IO_NONALERT |
            FILE_OPEN_REPARSE_POINT |
            (directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE);
        /* Store root 及其对象目录使用只读 share；root 之上的路径组件只
         * 用于完成一次受控的相对解析，不能因此阻塞 Service 同级 ledger
         * 的原子发布。最终 root 句柄一旦固定，后续对象路径均从句柄相对
         * 打开，不再依赖这些祖先路径。 */
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
        if (test_before_relative_open &&
            !test_before_relative_open(component.c_str(), directory,
                                       test_before_relative_open_context)) {
            set_error(error, "Store test-injected relative open refusal");
            return INVALID_HANDLE_VALUE;
        }
#endif
        const NTSTATUS status = nt_create(&child, access, &attributes, &io,
                                           nullptr, FILE_ATTRIBUTE_NORMAL,
                                           share, FILE_OPEN, options, nullptr, 0);
        if (status < 0 || !child || child == INVALID_HANDLE_VALUE) {
            if (child && child != INVALID_HANDLE_VALUE) CloseHandle(child);
            set_error(error, "Store relative open refused (NTSTATUS=" +
                             std::to_string(static_cast<uint32_t>(status)) + ")");
            return INVALID_HANDLE_VALUE;
        }
        return child;
    }

    HANDLE child_directory(HANDLE parent, const std::wstring &component,
                           std::string *error,
                           DWORD share = FILE_SHARE_READ) {
        HANDLE child = relative_open(parent, component, true, error, share);
        return pin(child, error) ? child : INVALID_HANDLE_VALUE;
    }

    HANDLE pin_root(const std::wstring &absolute_root, std::string *error) {
        if (absolute_root.size() < 3 ||
            !((absolute_root[0] >= L'A' && absolute_root[0] <= L'Z') ||
              (absolute_root[0] >= L'a' && absolute_root[0] <= L'z')) ||
            absolute_root[1] != L':' ||
            (absolute_root[2] != L'\\' && absolute_root[2] != L'/')) {
            set_error(error, "mapped Store root requires a local absolute drive path");
            return INVALID_HANDLE_VALUE; // UNC/设备路径尚未获得相对打开准入。
        }
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        nt_create = ntdll ? reinterpret_cast<NtCreateFileFn>(
            GetProcAddress(ntdll, "NtCreateFile")) : nullptr;
        if (!nt_create) {
            set_error(error, "NtCreateFile is unavailable");
            return INVALID_HANDLE_VALUE;
        }
        const std::wstring drive = absolute_root.substr(0, 3);
        HANDLE root = CreateFileW(drive.c_str(), FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
                                                     FILE_FLAG_OPEN_REPARSE_POINT,
                                  nullptr);
        if (!pin(root, error)) return INVALID_HANDLE_VALUE;
        size_t start = 3;
        while (start < absolute_root.size()) {
            const size_t end = absolute_root.find_first_of(L"\\/", start);
            const std::wstring component = absolute_root.substr(
                start, end == std::wstring::npos ? std::wstring::npos : end - start);
            if (component.empty()) {
                set_error(error, "Store root contains an empty directory component");
                return INVALID_HANDLE_VALUE;
            }
            const bool final_component =
                end == std::wstring::npos || end + 1 == absolute_root.size();
            const DWORD share = final_component
                ? FILE_SHARE_READ
                : FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            root = child_directory(root, component, error, share);
            if (root == INVALID_HANDLE_VALUE) return root;
            if (end == std::wstring::npos || end + 1 == absolute_root.size()) break;
            start = end + 1;
        }
        return root;
    }
};

bool delete_exact_regular_file(const std::wstring &path,
                               std::string *error) {
    HANDLE file = CreateFileW(path.c_str(),
                               GENERIC_READ | DELETE | FILE_WRITE_ATTRIBUTES,
                               0,
                               nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot open exact maintenance file");
        return false;
    }
    uint64_t ignored_size = 0;
    if (!trusted_regular_file_handle(file, &ignored_size, nullptr, error) ||
        !handle_matches_path(file, path, error)) {
        CloseHandle(file);
        return false;
    }
    const bool marked = mark_file_for_delete(file, error);
    CloseHandle(file);
    return marked && deleted_after_close(path, error);
}

bool delete_exact_empty_directory(const std::wstring &path,
                                  std::string *error) {
    HANDLE directory = CreateFileW(path.c_str(), DELETE | FILE_LIST_DIRECTORY,
                                    0,
                                    nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_DIRECTORY |
                                        FILE_FLAG_BACKUP_SEMANTICS |
                                       FILE_FLAG_OPEN_REPARSE_POINT,
                                   nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot open exact staging directory");
        return false;
    }
    BY_HANDLE_FILE_INFORMATION information{};
    const bool trusted =
        GetFileInformationByHandle(directory, &information) != FALSE &&
        (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        handle_matches_path(directory, path, error);
    if (!trusted) {
        if ((information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            set_error(error, "staging directory is reparse");
        CloseHandle(directory);
        return false;
    }
    const bool marked = mark_file_for_delete(directory, error);
    CloseHandle(directory);
    return marked && deleted_after_close(path, error);
}

bool cleanup_staging_exact(const std::wstring &directory,
                           const std::wstring &payload,
                           const std::wstring &owner,
                           std::string *error) {
    const DWORD payload_attributes = GetFileAttributesW(payload.c_str());
    const DWORD payload_error = GetLastError();
    if (payload_attributes == INVALID_FILE_ATTRIBUTES &&
        payload_error != ERROR_FILE_NOT_FOUND &&
        payload_error != ERROR_PATH_NOT_FOUND) {
        set_error(error, "cannot inspect staging payload during cleanup");
        return false;
    }
    if (payload_attributes != INVALID_FILE_ATTRIBUTES &&
        ((payload_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
         (payload_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
         !delete_exact_regular_file(payload, error)))
        return false;
    const DWORD owner_attributes = GetFileAttributesW(owner.c_str());
    const DWORD owner_error = GetLastError();
    if (owner_attributes == INVALID_FILE_ATTRIBUTES &&
        owner_error != ERROR_FILE_NOT_FOUND &&
        owner_error != ERROR_PATH_NOT_FOUND) {
        set_error(error, "cannot inspect staging owner marker during cleanup");
        return false;
    }
    if (owner_attributes != INVALID_FILE_ATTRIBUTES &&
        ((owner_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
         (owner_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
         !delete_exact_regular_file(owner, error)))
        return false;
    return delete_exact_empty_directory(directory, error);
}

bool delete_verified_object_file(const std::wstring &path,
                                const ObjectDescriptor &descriptor,
                                std::string *error) {
    HANDLE file = CreateFileW(path.c_str(),
                               GENERIC_READ | DELETE | FILE_WRITE_ATTRIBUTES,
                               0,
                               nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot open exact object candidate");
        return false;
    }
    BY_HANDLE_FILE_INFORMATION information{};
    const bool got_information = GetFileInformationByHandle(file, &information) != FALSE;
    uint64_t actual_size = 0;
    bool read_only = false;
    ObjectDigest actual_digest{};
    const bool verified = got_information && handle_matches_path(file, path, error) &&
                          hash_file_handle(file, descriptor.object_domain,
                                           &actual_digest, &actual_size,
                                           &read_only, error) &&
                          (information.nNumberOfLinks == 1) && read_only &&
                          actual_size == descriptor.stored_size &&
                          actual_digest == descriptor.object_digest;
    if (!got_information) {
        win32_failure(error, "cannot inspect exact object candidate");
        CloseHandle(file);
        return false;
    }
    if (information.nNumberOfLinks != 1)
        set_error(error, "object candidate has unexpected hard-link count");
    if (!read_only) set_error(error, "object candidate is not read-only");
    if (!verified) {
        CloseHandle(file);
        return false;
    }
    BY_HANDLE_FILE_INFORMATION final_information{};
    uint64_t final_size = 0;
    bool final_read_only = false;
    if (!GetFileInformationByHandle(file, &final_information) ||
        !trusted_regular_file_handle(file, &final_size, &final_read_only, error) ||
        final_information.nNumberOfLinks != 1 || !final_read_only ||
        final_size != descriptor.stored_size) {
        set_error(error, "object candidate changed before deletion");
        CloseHandle(file);
        return false;
    }
    const bool marked = mark_file_for_delete(file, error);
    CloseHandle(file);
    return marked && deleted_after_close(path, error);
}

bool delete_verified_index_file(const std::wstring &path,
                                const ObjectDescriptor &descriptor,
                                std::string *error) {
    HANDLE file = CreateFileW(path.c_str(),
                               GENERIC_READ | DELETE | FILE_WRITE_ATTRIBUTES,
                               0,
                               nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot open exact descriptor index candidate");
        return false;
    }
    const bool trusted = trusted_regular_file_handle(file, nullptr, nullptr, error) &&
                         handle_matches_path(file, path, error) &&
                         descriptor_index_matches_handle(file, descriptor, error);
    const bool marked = trusted && mark_file_for_delete(file, error);
    CloseHandle(file);
    return marked && deleted_after_close(path, error);
}

bool same_object_identity(const ObjectDescriptor &left,
                          const ObjectDescriptor &right) {
    return same_id(left.cache_domain_id, right.cache_domain_id) &&
           left.object_domain == right.object_domain &&
           left.object_digest == right.object_digest;
}

} // namespace

const char *object_domain_name(ObjectDomain domain) {
    switch (domain) {
    case ObjectDomain::RawFile: return "raw-file";
    case ObjectDomain::DecodedFile: return "decoded-file";
    case ObjectDomain::DecodedBlock: return "decoded-block";
    case ObjectDomain::Snapshot: return "snapshot";
    case ObjectDomain::Index: return "index";
    }
    return nullptr;
}

bool is_valid_object_domain(ObjectDomain domain) {
    return object_domain_name(domain) != nullptr;
}

bool ObjectDigest::valid() const {
    return algorithm == FASTFS_DIGEST_SHA256 && !all_zero(bytes.data(), bytes.size());
}

std::string ObjectDigest::hex() const {
    static constexpr char hex_digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (uint8_t byte : bytes) {
        result.push_back(hex_digits[byte >> 4]);
        result.push_back(hex_digits[byte & 0x0f]);
    }
    return result;
}

bool operator==(const ObjectDigest &left, const ObjectDigest &right) {
    return left.algorithm == right.algorithm && left.bytes == right.bytes;
}

bool operator!=(const ObjectDigest &left, const ObjectDigest &right) {
    return !(left == right);
}

bool BuildKey::valid(std::string *error) const {
    if (schema_version != kSchemaVersion || !valid_runtime_id(cache_domain_id) ||
        !is_valid_object_domain(object_domain)) {
        set_error(error, "BuildKey schema, cache domain or object domain is invalid");
        return false;
    }
    if (!valid_utf8_no_nul(producer, kMaxProducerBytes) || producer.empty() ||
        reader_compat_version == 0 || source_identity.empty() ||
        source_identity.size() > kMaxSourceIdentityBytes ||
        !valid_utf8_no_nul(logical_selector, kMaxSelectorBytes) ||
        all_zero(options_digest.data(), options_digest.size())) {
        set_error(error, "BuildKey field is invalid");
        return false;
    }
    return true;
}

bool ObjectDescriptor::valid(std::string *error) const {
    if (schema_version != kSchemaVersion || !valid_runtime_id(cache_domain_id) ||
        !is_valid_object_domain(object_domain) || !object_digest.valid() ||
        !valid_utf8_no_nul(producer, kMaxProducerBytes) || producer.empty() ||
        reader_compat_version == 0 ||
        source_generation_hint.size() > kMaxGenerationHintBytes) {
        set_error(error, "ObjectDescriptor field is invalid");
        return false;
    }
    return true;
}

bool operator==(const ObjectDescriptor &left, const ObjectDescriptor &right) {
    return left.schema_version == right.schema_version &&
           same_id(left.cache_domain_id, right.cache_domain_id) &&
           left.object_domain == right.object_domain &&
           left.object_digest == right.object_digest &&
           left.logical_size == right.logical_size &&
           left.stored_size == right.stored_size &&
           left.producer == right.producer &&
           left.reader_compat_version == right.reader_compat_version &&
           left.source_generation_hint == right.source_generation_hint;
}

bool operator!=(const ObjectDescriptor &left, const ObjectDescriptor &right) {
    return !(left == right);
}

bool encode_object_digest(const ObjectDigest &value,
                          std::vector<uint8_t> *output,
                          std::string *error) {
    if (!output || !value.valid()) {
        set_error(error, "ObjectDigest is invalid");
        return false;
    }
    output->clear();
    output->insert(output->end(), kDigestTag,
                   kDigestTag + sizeof(kDigestTag) - 1);
    append_u32(output, kSchemaVersion);
    append_u32(output, value.algorithm);
    append_bytes(output, value.bytes.data(), value.bytes.size());
    return true;
}

bool encode_build_key(const BuildKey &value,
                      std::vector<uint8_t> *output,
                      std::string *error) {
    if (!output || !value.valid(error)) return false;
    output->clear();
    output->insert(output->end(), kBuildKeyTag,
                   kBuildKeyTag + sizeof(kBuildKeyTag) - 1);
    append_u32(output, value.schema_version);
    output->insert(output->end(), value.cache_domain_id.bytes,
                   value.cache_domain_id.bytes + sizeof(value.cache_domain_id.bytes));
    append_u32(output, static_cast<uint32_t>(value.object_domain));
    append_string(output, value.producer);
    append_u32(output, value.reader_compat_version);
    append_bytes(output, value.source_identity.data(), value.source_identity.size());
    append_string(output, value.logical_selector);
    append_bytes(output, value.options_digest.data(), value.options_digest.size());
    append_u64(output, value.logical_size);
    return true;
}

bool decode_build_key(const void *data,
                      size_t size,
                      BuildKey *output,
                      std::string *error) {
    if (!data || !output) {
        set_error(error, "BuildKey input is null");
        return false;
    }
    Reader reader(data, size);
    BuildKey value;
    fastfs_runtime_id_init(&value.cache_domain_id);
    if (!reader.tag(kBuildKeyTag) ||
        !reader.u32(&value.schema_version) ||
        !reader.bytes(value.cache_domain_id.bytes,
                      sizeof(value.cache_domain_id.bytes))) {
        set_error(error, "BuildKey header is invalid");
        return false;
    }
    uint32_t domain = 0;
    if (!reader.u32(&domain) ||
        !is_valid_object_domain(static_cast<ObjectDomain>(domain))) {
        set_error(error, "BuildKey object domain is invalid");
        return false;
    }
    value.object_domain = static_cast<ObjectDomain>(domain);
    if (!reader.string(&value.producer, kMaxProducerBytes) ||
        !reader.u32(&value.reader_compat_version) ||
        !reader.blob(&value.source_identity, kMaxSourceIdentityBytes) ||
        !reader.string(&value.logical_selector, kMaxSelectorBytes)) {
        set_error(error, "BuildKey field encoding is invalid");
        return false;
    }
    std::vector<uint8_t> options_digest;
    if (!reader.blob(&options_digest, value.options_digest.size()) ||
        options_digest.size() != value.options_digest.size() ||
        !reader.u64(&value.logical_size) ||
        !reader.at_end()) {
        set_error(error, "BuildKey body is invalid");
        return false;
    }
    std::copy(options_digest.begin(), options_digest.end(),
              value.options_digest.begin());
    if (!value.valid(error)) return false;
    *output = std::move(value);
    return true;
}

bool encode_object_descriptor(const ObjectDescriptor &value,
                              std::vector<uint8_t> *output,
                              std::string *error) {
    if (!output || !value.valid(error)) return false;
    output->clear();
    output->insert(output->end(), kDescriptorTag,
                   kDescriptorTag + sizeof(kDescriptorTag) - 1);
    append_u32(output, value.schema_version);
    output->insert(output->end(), value.cache_domain_id.bytes,
                   value.cache_domain_id.bytes + sizeof(value.cache_domain_id.bytes));
    append_u32(output, static_cast<uint32_t>(value.object_domain));
    append_u32(output, value.object_digest.algorithm);
    append_bytes(output, value.object_digest.bytes.data(), value.object_digest.bytes.size());
    append_u64(output, value.logical_size);
    append_u64(output, value.stored_size);
    append_string(output, value.producer);
    append_u32(output, value.reader_compat_version);
    append_bytes(output, value.source_generation_hint.data(),
                 value.source_generation_hint.size());
    return true;
}

bool compute_object_digest(ObjectDomain domain,
                           const void *data,
                           size_t size,
                           ObjectDigest *output,
                           std::string *error) {
    if (!output || !is_valid_object_domain(domain) || (size != 0 && !data)) {
        set_error(error, "object digest input is invalid");
        return false;
    }
    Sha256Stream hash(domain);
    if (!hash.append(data, size) || !hash.finish(output)) {
        set_error(error, "cannot compute object digest");
        return false;
    }
    return true;
}

bool decode_object_descriptor(const void *data,
                              size_t size,
                              ObjectDescriptor *output,
                              std::string *error) {
    if (!data || !output) {
        set_error(error, "ObjectDescriptor input is null");
        return false;
    }
    Reader reader(data, size);
    ObjectDescriptor value;
    fastfs_runtime_id_init(&value.cache_domain_id);
    if (!reader.tag(kDescriptorTag) || !reader.u32(&value.schema_version) ||
        !reader.bytes(value.cache_domain_id.bytes,
                      sizeof(value.cache_domain_id.bytes))) {
        set_error(error, "ObjectDescriptor header is invalid");
        return false;
    }
    uint32_t domain = 0;
    if (!reader.u32(&domain) || !is_valid_object_domain(static_cast<ObjectDomain>(domain))) {
        set_error(error, "ObjectDescriptor object domain is invalid");
        return false;
    }
    value.object_domain = static_cast<ObjectDomain>(domain);
    std::vector<uint8_t> digest_bytes;
    if (!reader.u32(&value.object_digest.algorithm) ||
        !reader.blob(&digest_bytes, value.object_digest.bytes.size()) ||
        digest_bytes.size() != value.object_digest.bytes.size()) {
        set_error(error, "ObjectDescriptor digest encoding is invalid");
        return false;
    }
    std::copy(digest_bytes.begin(), digest_bytes.end(),
              value.object_digest.bytes.begin());
    if (!reader.u64(&value.logical_size) ||
        !reader.u64(&value.stored_size) ||
        !reader.string(&value.producer, kMaxProducerBytes) ||
        !reader.u32(&value.reader_compat_version) ||
        !reader.blob(&value.source_generation_hint, kMaxGenerationHintBytes) ||
        !reader.at_end() || !value.valid(error)) {
        set_error(error, "ObjectDescriptor body is invalid");
        return false;
    }
    *output = std::move(value);
    return true;
}

struct Publisher::Impl {
    std::wstring domain_root;
    std::wstring staging_directory;
    std::wstring owner_marker;
    std::wstring payload_path;
    std::string staging_token;
    BuildKey key;
    HANDLE payload = INVALID_HANDLE_VALUE;
    std::unique_ptr<Sha256Stream> hash;
    uint64_t stored_size = 0;
    bool finished = false;
};

struct Store::Private {
    PinnedStorePath parents;
};

Store::Store(std::wstring root,
             fastfs_runtime_id cache_domain_id,
             std::wstring domain_root)
    : root_(std::move(root)),
      cache_domain_id_(cache_domain_id),
      domain_root_(std::move(domain_root)) {}

Store::~Store() = default;

std::wstring Store::object_path(ObjectDomain domain,
                                const ObjectDigest &digest) const {
    const std::string hex = digest.hex();
    const std::wstring directory = join_path(
        join_path(join_path(domain_root_, L"objects"), L"v1"),
        widen_ascii(object_domain_name(domain)));
    return join_path(join_path(directory, widen_ascii(hex.substr(0, 2))),
                     widen_ascii(hex) + L".obj");
}

std::wstring Store::index_path(ObjectDomain domain,
                               const ObjectDigest &digest) const {
    const std::string hex = digest.hex();
    const std::wstring directory = join_path(
        join_path(join_path(domain_root_, L"index"), L"v1"),
        widen_ascii(object_domain_name(domain)));
    return join_path(join_path(directory, widen_ascii(hex.substr(0, 2))),
                     widen_ascii(hex) + L".idx");
}

std::unique_ptr<Store> Store::open(const std::wstring &root,
                                   const fastfs_runtime_id &cache_domain_id,
                                   fastfs_status_t *status,
                                   std::string *error) {
    if (status) *status = FASTFS_STATUS_OK;
    if (root.empty() || !is_absolute_path(root)) {
        if (status) *status = FASTFS_STATUS_INVALID_ARGUMENT;
        fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
             root.empty() ? "Store root is empty" :
                            "Store root must be absolute");
        return nullptr;
    }
    bool path_ok = false;
    const std::wstring absolute_root = full_path(root, &path_ok);
    if (!path_ok || !is_absolute_path(absolute_root) ||
        !valid_runtime_id(cache_domain_id)) {
        if (status) *status = FASTFS_STATUS_INVALID_ARGUMENT;
        fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
             "Store root or cache domain is invalid");
        return nullptr;
    }
    if (!ensure_directory_tree(absolute_root, error)) {
        if (status) *status = FASTFS_STATUS_ACCESS_DENIED;
        return nullptr;
    }
    const std::wstring domains = join_path(absolute_root, L"domains");
    const std::wstring domain_root = join_path(domains, widen_ascii(id_hex(cache_domain_id)));
    const std::wstring staging = join_path(join_path(domain_root, L"staging"), L"v1");
    const std::wstring objects = join_path(join_path(domain_root, L"objects"), L"v1");
    const std::wstring indexes = join_path(join_path(domain_root, L"index"), L"v1");
    if (!ensure_directory_tree(domains, error) ||
        !ensure_directory_tree(domain_root, error) ||
        !ensure_directory_tree(staging, error) ||
        !ensure_directory_tree(objects, error) ||
        !ensure_directory_tree(indexes, error)) {
        if (status) *status = FASTFS_STATUS_IO;
        return nullptr;
    }
    /* 只读 view 才需要本地盘符根句柄链。延迟到 map_verified_object，避免
     * 一个仅用于写入/Service ledger 的 Store 长期持有其祖先目录句柄，阻塞
     * 同一受保护 parent 下的 ledger 原子替换；view 创建时仍会完整锚定并
     * 从句柄逐级打开 final/index。 */
    return std::unique_ptr<Store>(new Store(absolute_root, cache_domain_id,
                                            domain_root));
}

fastfs_status_t Store::begin_publish(const BuildKey &key,
                                     std::unique_ptr<Publisher> *output,
                                     std::string *error) const {
    if (!output || !key.valid(error) || !same_id(key.cache_domain_id, cache_domain_id_))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                    "BuildKey does not belong to this Store");
    *output = nullptr;

    uint8_t random_token[16]{};
    if (BCryptGenRandom(nullptr, random_token, sizeof(random_token),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return fail(FASTFS_STATUS_INTERNAL, error, "cannot generate staging token");
    static constexpr char hex_digits[] = "0123456789abcdef";
    std::string token;
    token.reserve(sizeof(random_token) * 2);
    for (uint8_t byte : random_token) {
        token.push_back(hex_digits[byte >> 4]);
        token.push_back(hex_digits[byte & 0x0f]);
    }
    const std::wstring staging_parent = join_path(join_path(domain_root_, L"staging"), L"v1");
    const std::wstring staging_directory = join_path(staging_parent, widen_ascii(token));
    if (!ensure_directory_tree(staging_directory, error))
        return FASTFS_STATUS_IO;
    const std::wstring owner = join_path(staging_directory, L".owner.v1");
    const std::wstring payload_path = join_path(staging_directory, L"payload.tmp");
    if (!write_owner_marker(owner, token, error)) {
        RemoveDirectoryW(staging_directory.c_str());
        return FASTFS_STATUS_IO;
    }
    HANDLE payload = CreateFileW(payload_path.c_str(), GENERIC_WRITE, 0, nullptr,
                                 CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                                 nullptr);
    if (payload == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot create object staging payload");
        DeleteFileW(owner.c_str());
        RemoveDirectoryW(staging_directory.c_str());
        return FASTFS_STATUS_IO;
    }
    auto impl = std::make_unique<Publisher::Impl>();
    impl->domain_root = domain_root_;
    impl->staging_directory = staging_directory;
    impl->owner_marker = owner;
    impl->payload_path = payload_path;
    impl->staging_token = token;
    impl->key = key;
    impl->payload = payload;
    impl->hash = std::make_unique<Sha256Stream>(key.object_domain);
    *output = std::unique_ptr<Publisher>(new Publisher(std::move(impl)));
    return FASTFS_STATUS_OK;
}

fastfs_status_t Store::verify_object(const ObjectDescriptor &descriptor,
                                     std::wstring *object_path_output,
                                     std::string *error) const {
    if (!descriptor.valid(error) || !same_id(descriptor.cache_domain_id,
                                             cache_domain_id_))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                    "ObjectDescriptor does not belong to this Store");
    const std::wstring objects_root = join_path(join_path(domain_root_, L"objects"), L"v1");
    const std::wstring object_directory = join_path(
        join_path(objects_root, widen_ascii(object_domain_name(descriptor.object_domain))),
        widen_ascii(descriptor.object_digest.hex().substr(0, 2)));
    const std::wstring path = object_path(descriptor.object_domain,
                                          descriptor.object_digest);
    const std::wstring index = index_path(descriptor.object_domain,
                                           descriptor.object_digest);
    const std::wstring index_root =
        join_path(join_path(domain_root_, L"index"), L"v1");
    const std::wstring index_directory = join_path(
        join_path(index_root, widen_ascii(object_domain_name(descriptor.object_domain))),
        widen_ascii(descriptor.object_digest.hex().substr(0, 2)));
    if (!trusted_directory(domain_root_, error) ||
        !trusted_directory(objects_root, error) ||
        !trusted_directory(index_root, error) ||
        !trusted_directory(object_directory, error) ||
        !trusted_directory(index_directory, error))
        return FASTFS_STATUS_ACCESS_DENIED;
    ObjectDigest actual{};
    uint64_t actual_size = 0;
    bool read_only = false;
    if (!hash_file(path, descriptor.object_domain, &actual, &actual_size,
                   &read_only, error))
        return FASTFS_STATUS_INVALID_DATA;
    if (!read_only || actual_size != descriptor.stored_size ||
        actual != descriptor.object_digest) {
        return fail(FASTFS_STATUS_INVALID_DATA, error,
                    "published object digest, size or read-only state mismatches");
    }
    if (!descriptor_index_matches(index, descriptor, error))
        return FASTFS_STATUS_INVALID_DATA;
    if (object_path_output) *object_path_output = path;
    return FASTFS_STATUS_OK;
}

struct VerifiedObjectView::Impl {
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE index = INVALID_HANDLE_VALUE;
    HANDLE mapping = nullptr;
    const uint8_t *view = nullptr;
    size_t length = 0;
    FileIdentity identity{};
    PinnedStorePath parents;

    ~Impl() {
        if (view) UnmapViewOfFile(view);
        if (mapping) CloseHandle(mapping);
        if (index != INVALID_HANDLE_VALUE) CloseHandle(index);
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    }
};

VerifiedObjectView::VerifiedObjectView(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
VerifiedObjectView::~VerifiedObjectView() = default;
const uint8_t *VerifiedObjectView::data() const { return impl_->view; }
size_t VerifiedObjectView::size() const { return impl_->length; }
VerifiedObjectView::FileIdentity VerifiedObjectView::file_identity() const {
    return impl_->identity;
}
void *VerifiedObjectView::duplicate_readonly_file_mapping() const {
    if (!impl_ || !impl_->mapping || !impl_->view || impl_->length == 0)
        return nullptr;
    HANDLE copy = nullptr;
    const HANDLE process = GetCurrentProcess();
    return DuplicateHandle(process, impl_->mapping, process, &copy,
                           FILE_MAP_READ, FALSE, 0) ? copy : nullptr;
}

void *VerifiedObjectView::create_named_readonly_file_mapping(
    const std::wstring &name,
    const std::vector<uint8_t> &service_sid_bytes,
    const std::vector<uint8_t> &worker_logon_sid_bytes,
    std::string *error) const {
    PSID service_sid = nullptr;
    PSID worker_logon_sid = nullptr;
    if (!impl_ || impl_->file == INVALID_HANDLE_VALUE || !impl_->view ||
        impl_->length == 0 || !valid_named_section(name) ||
        !valid_sid_bytes(service_sid_bytes, &service_sid) ||
        !is_service_sid(service_sid) ||
        !valid_sid_bytes(worker_logon_sid_bytes, &worker_logon_sid) ||
        !is_logon_sid(worker_logon_sid)) {
        set_error(error, "named section requires a verified nonempty final, unique name, FastFS Service SID and Logon SID");
        return nullptr;
    }

    PACL dacl = nullptr;
    if (!build_readonly_section_dacl(service_sid, worker_logon_sid, &dacl)) {
        win32_failure(error, "cannot build readonly section DACL");
        return nullptr;
    }
    SECURITY_DESCRIPTOR descriptor{};
    bool descriptor_ok = InitializeSecurityDescriptor(
            &descriptor, SECURITY_DESCRIPTOR_REVISION) != FALSE &&
        SetSecurityDescriptorDacl(&descriptor, TRUE, dacl, FALSE) != FALSE &&
        SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED,
                                     SE_DACL_PROTECTED) != FALSE;
    if (!descriptor_ok) {
        const DWORD code = GetLastError();
        LocalFree(dacl);
        win32_failure(error, "cannot protect readonly section DACL", code);
        return nullptr;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), &descriptor, FALSE};
    SetLastError(ERROR_SUCCESS);
    HANDLE section = CreateFileMappingW(impl_->file, &attributes, PAGE_READONLY,
                                        0, 0, name.c_str());
    const DWORD create_error = GetLastError();
    LocalFree(dacl);
    if (!section) {
        win32_failure(error, "cannot create named readonly section", create_error);
        return nullptr;
    }
    if (create_error == ERROR_ALREADY_EXISTS) {
        CloseHandle(section);
        set_error(error, "named readonly section already exists; refusing to reuse it");
        return nullptr;
    }
    if (!readonly_section_dacl_matches(section, service_sid,
                                       worker_logon_sid)) {
        CloseHandle(section);
        set_error(error, "created readonly section DACL did not match the explicit policy");
        return nullptr;
    }
    if (error) error->clear();
    return section;
}

fastfs_status_t Store::map_verified_object(
    const ObjectDescriptor &descriptor,
    std::unique_ptr<VerifiedObjectView> *output,
    std::string *error) const {
    if (!output) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                             "mapped object output is null");
    *output = nullptr;
    if (!descriptor.valid(error) ||
        !same_id(descriptor.cache_domain_id, cache_domain_id_))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                    "ObjectDescriptor does not belong to this Store");
    auto anchor = std::make_unique<Private>();
    std::string anchor_error;
    HANDLE anchored = anchor->parents.pin_root(root_, &anchor_error);
    if (anchored != INVALID_HANDLE_VALUE)
        anchored = anchor->parents.child_directory(anchored, L"domains",
                                                   &anchor_error);
    if (anchored != INVALID_HANDLE_VALUE)
        anchored = anchor->parents.child_directory(
            anchored, widen_ascii(id_hex(cache_domain_id_)), &anchor_error);
    if (anchored == INVALID_HANDLE_VALUE) {
        if (error != nullptr && error->empty()) *error = anchor_error;
        return fail(FASTFS_STATUS_ACCESS_DENIED, error,
                    "Store readonly root could not be anchored at view open");
    }
    auto impl = std::make_unique<VerifiedObjectView::Impl>();
    if (!impl->parents.duplicate_from(anchor->parents, error))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error,
                    "cannot retain Store readonly root identity");
    const HANDLE domain_dir = impl->parents.directories.back();
    const std::wstring digest = widen_ascii(descriptor.object_digest.hex());
    const std::wstring type = widen_ascii(object_domain_name(descriptor.object_domain));
    const std::wstring prefix = digest.substr(0, 2);
    auto branch = [&](const wchar_t *name) -> HANDLE {
        HANDLE branch_dir = impl->parents.child_directory(domain_dir, name, error);
        if (branch_dir == INVALID_HANDLE_VALUE) return branch_dir;
        branch_dir = impl->parents.child_directory(branch_dir, L"v1", error);
        if (branch_dir == INVALID_HANDLE_VALUE) return branch_dir;
        branch_dir = impl->parents.child_directory(branch_dir, type, error);
        if (branch_dir == INVALID_HANDLE_VALUE) return branch_dir;
        return impl->parents.child_directory(branch_dir, prefix, error);
    };
    HANDLE object_dir = branch(L"objects");
    if (object_dir == INVALID_HANDLE_VALUE) return FASTFS_STATUS_ACCESS_DENIED;
    // 同一个 file HANDLE 上完成摘要复核与映射；不按已校验的 path 重开。
    impl->file = impl->parents.relative_open(object_dir, digest + L".obj",
                                              false, error);
    if (impl->file == INVALID_HANDLE_VALUE) return FASTFS_STATUS_INVALID_DATA;
    BY_HANDLE_FILE_INFORMATION before{}, after{};
    ObjectDigest actual{};
    uint64_t size = 0;
    bool read_only = false;
    if (!GetFileInformationByHandle(impl->file, &before) ||
        !hash_file_handle(impl->file, descriptor.object_domain,
                          &actual, &size, &read_only, error) ||
        !read_only || size != descriptor.stored_size ||
        actual != descriptor.object_digest || size > SIZE_MAX ||
        before.nNumberOfLinks != 1) {
        set_error(error, "Store final handle does not match the verified descriptor");
        return FASTFS_STATUS_INVALID_DATA;
    }
    HANDLE index_dir = branch(L"index");
    if (index_dir == INVALID_HANDLE_VALUE) return FASTFS_STATUS_ACCESS_DENIED;
    impl->index = impl->parents.relative_open(index_dir, digest + L".idx",
                                               false, error);
    BY_HANDLE_FILE_INFORMATION index_info{};
    if (impl->index == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandle(impl->index, &index_info) ||
        index_info.nNumberOfLinks != 1 ||
        (index_info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) == 0 ||
        !descriptor_index_matches_handle(impl->index, descriptor, error))
        return FASTFS_STATUS_INVALID_DATA;

    impl->length = static_cast<size_t>(size);
    if (size != 0) {
        impl->mapping = CreateFileMappingW(impl->file, nullptr, PAGE_READONLY,
                                           0, 0, nullptr);
        if (!impl->mapping) {
            win32_failure(error, "cannot create readonly file-backed mapping");
            return FASTFS_STATUS_IO;
        }
        impl->view = static_cast<const uint8_t *>(
            MapViewOfFile(impl->mapping, FILE_MAP_READ, 0, 0, 0));
        if (!impl->view) {
            win32_failure(error, "cannot map readonly Store final");
            return FASTFS_STATUS_IO;
        }
    }
    if (!GetFileInformationByHandle(impl->file, &after) ||
        after.dwVolumeSerialNumber != before.dwVolumeSerialNumber ||
        after.nFileIndexHigh != before.nFileIndexHigh ||
        after.nFileIndexLow != before.nFileIndexLow ||
        after.nNumberOfLinks != 1 ||
        (after.dwFileAttributes & FILE_ATTRIBUTE_READONLY) == 0 ||
        size != ((static_cast<uint64_t>(after.nFileSizeHigh) << 32) |
                 after.nFileSizeLow)) {
        set_error(error, "Store final identity changed before readonly mapping was published");
        return FASTFS_STATUS_INVALID_DATA;
    }
    impl->identity.volume_serial = after.dwVolumeSerialNumber;
    impl->identity.file_index =
        (static_cast<uint64_t>(after.nFileIndexHigh) << 32) | after.nFileIndexLow;
    *output = std::unique_ptr<VerifiedObjectView>(
        new VerifiedObjectView(std::move(impl)));
    return FASTFS_STATUS_OK;
}

fastfs_status_t Store::maintenance_gc(const MaintenanceRequest &request,
                                      MaintenanceReport *report,
                                      std::string *error) const {
    if (!report) {
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                    "maintenance report is null");
    }
    *report = MaintenanceReport{};
    if (error) error->clear();
    if (request.now_unix_ms == 0 ||
        request.staging_timeout_ms == 0 ||
        request.max_staging_entries == 0 ||
        request.max_staging_entries > kMaxMaintenanceEntries ||
        request.max_object_candidates == 0 ||
        request.max_object_candidates > kMaxMaintenanceEntries ||
        request.max_retained_roots == 0 ||
        request.max_retained_roots > kMaxMaintenanceEntries ||
        request.object_candidates.size() > request.max_object_candidates ||
        request.retained_objects.size() > request.max_retained_roots) {
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                    "maintenance request is invalid or exceeds the work bound");
    }
    for (const ObjectDescriptor &descriptor : request.object_candidates) {
        if (!descriptor.valid(error) ||
            !same_id(descriptor.cache_domain_id, cache_domain_id_))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                        "object candidate does not belong to this Store");
    }
    for (const ObjectDescriptor &descriptor : request.retained_objects) {
        if (!descriptor.valid(error) ||
            !same_id(descriptor.cache_domain_id, cache_domain_id_))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                        "retained object does not belong to this Store");
    }

    if (!trusted_directory(domain_root_, error))
        return FASTFS_STATUS_ACCESS_DENIED;
    const std::wstring staging_root =
        join_path(join_path(domain_root_, L"staging"), L"v1");
    if (!trusted_directory(staging_root, error))
        return FASTFS_STATUS_ACCESS_DENIED;

    std::string first_deferred_error;
    auto defer_staging = [&](const std::string &reason) {
        ++report->staging_deferred;
        if (first_deferred_error.empty()) first_deferred_error = reason;
    };
    auto defer_object = [&](const std::string &reason) {
        ++report->object_deferred;
        if (first_deferred_error.empty()) {
            first_deferred_error = reason;
            if (error && !error->empty() && *error != reason)
                first_deferred_error += ": " + *error;
        }
    };

    const std::wstring staging_pattern = join_path(staging_root, L"*");
    WIN32_FIND_DATAW staging_entry{};
    HANDLE staging_find = FindFirstFileW(staging_pattern.c_str(),
                                         &staging_entry);
    if (staging_find == INVALID_HANDLE_VALUE) {
        win32_failure(error, "cannot enumerate Store staging root");
        return FASTFS_STATUS_IO;
    }
    bool staging_bound_reached = false;
    do {
        const std::wstring name(staging_entry.cFileName);
        if (name == L"." || name == L"..") continue;
        if (report->staging_scanned >= request.max_staging_entries) {
            staging_bound_reached = true;
            break;
        }
        ++report->staging_scanned;
        if ((staging_entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (staging_entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !is_staging_token(name)) {
            defer_staging("staging entry is not a trusted token directory");
            continue;
        }
        const std::wstring directory = join_path(staging_root, name);
        OwnerMarker marker;
        std::string candidate_error;
        if (!inspect_staging_directory(directory, name, &marker,
                                       &candidate_error)) {
            defer_staging(candidate_error);
            continue;
        }
        if (marker.created_unix_ms > request.now_unix_ms ||
            request.now_unix_ms - marker.created_unix_ms <
                request.staging_timeout_ms) {
            defer_staging("staging owner marker is newer than the cleanup cutoff");
            continue;
        }
        const OwnerProcessState process_state = owner_process_state(marker);
        if (process_state == OwnerProcessState::Active) {
            defer_staging("staging owner process is still active");
            continue;
        }
        if (process_state == OwnerProcessState::Unknown) {
            defer_staging("staging owner process identity is unavailable");
            continue;
        }
        if (!cleanup_staging_exact(
                join_path(staging_root, name),
                join_path(join_path(staging_root, name), L"payload.tmp"),
                join_path(join_path(staging_root, name), L".owner.v1"),
                &candidate_error)) {
            defer_staging(candidate_error);
            continue;
        }
        ++report->staging_removed;
    } while (FindNextFileW(staging_find, &staging_entry));
    const DWORD staging_enumeration_error = GetLastError();
    FindClose(staging_find);
    if (!staging_bound_reached &&
        staging_enumeration_error != ERROR_NO_MORE_FILES) {
        win32_failure(error, "cannot finish enumerating Store staging root",
                      staging_enumeration_error);
        return FASTFS_STATUS_IO;
    }
    if (staging_bound_reached)
        defer_staging("staging maintenance work bound reached");

    if (!request.object_candidates.empty()) {
        const std::wstring objects_root =
            join_path(join_path(domain_root_, L"objects"), L"v1");
        const std::wstring indexes_root =
            join_path(join_path(domain_root_, L"index"), L"v1");
        if (!trusted_directory(objects_root, error) ||
            !trusted_directory(indexes_root, error))
            return FASTFS_STATUS_ACCESS_DENIED;
    }
    for (const ObjectDescriptor &descriptor : request.object_candidates) {
        ++report->object_candidates;
        const size_t result_index = report->object_results.size();
        report->object_results.push_back(
            MaintenanceObjectResult{descriptor,
                                     MaintenanceObjectDisposition::Deferred});
        auto mark_removed = [&]() {
            report->object_results[result_index].disposition =
                MaintenanceObjectDisposition::Removed;
            ++report->objects_removed;
        };
        bool retained = false;
        for (const ObjectDescriptor &root : request.retained_objects) {
            if (same_object_identity(descriptor, root)) {
                retained = true;
                break;
            }
        }
        if (retained) {
            defer_object("object candidate is protected by a retained root");
            continue;
        }
        const std::wstring object =
            object_path(descriptor.object_domain, descriptor.object_digest);
        const std::wstring index =
            index_path(descriptor.object_domain, descriptor.object_digest);
        const DWORD object_attributes = GetFileAttributesW(object.c_str());
        if (object_attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD object_error = GetLastError();
            if (object_error != ERROR_FILE_NOT_FOUND &&
                object_error != ERROR_PATH_NOT_FOUND) {
                defer_object("object candidate lookup failed");
                continue;
            }
            const DWORD index_attributes = GetFileAttributesW(index.c_str());
            if (index_attributes != INVALID_FILE_ATTRIBUTES &&
                (index_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                (index_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                delete_verified_index_file(index, descriptor, error)) {
                ++report->index_orphans_removed;
                mark_removed();
                continue;
            }
            defer_object("object candidate is absent and was not safely collectible");
            continue;
        }
        if ((object_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            (object_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            defer_object("object candidate path is a directory or reparse point");
            continue;
        }
        const DWORD index_attributes = GetFileAttributesW(index.c_str());
        if (index_attributes == INVALID_FILE_ATTRIBUTES ||
            (index_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            (index_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !descriptor_index_matches(index, descriptor, error)) {
            defer_object("object descriptor index is missing, unsafe or mismatched");
            continue;
        }
        if (!delete_verified_object_file(object, descriptor, error)) {
            defer_object("object candidate verification or deletion failed");
            continue;
        }
        bool object_fully_removed = true;
        const DWORD index_after_object = GetFileAttributesW(index.c_str());
        if (index_after_object == INVALID_FILE_ATTRIBUTES) {
            const DWORD index_error = GetLastError();
            if (index_error != ERROR_FILE_NOT_FOUND &&
                index_error != ERROR_PATH_NOT_FOUND)
                object_fully_removed = false;
        } else if ((index_after_object & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                   (index_after_object & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            object_fully_removed = false;
        } else if (delete_verified_index_file(index, descriptor, error)) {
            ++report->index_orphans_removed;
        } else {
            const DWORD remaining_index = GetFileAttributesW(index.c_str());
            const DWORD remaining_error = GetLastError();
            if (remaining_index != INVALID_FILE_ATTRIBUTES ||
                (remaining_error != ERROR_FILE_NOT_FOUND &&
                 remaining_error != ERROR_PATH_NOT_FOUND))
                object_fully_removed = false;
        }
        if (object_fully_removed)
            mark_removed();
        else
            defer_object("object final was removed but descriptor index remains");
    }
    if (!first_deferred_error.empty()) set_error(error, first_deferred_error);
    return FASTFS_STATUS_OK;
}

Publisher::Publisher(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

Publisher::~Publisher() {
    if (impl_ && impl_->payload != INVALID_HANDLE_VALUE) {
        CloseHandle(impl_->payload);
        impl_->payload = INVALID_HANDLE_VALUE;
    }
}

Publisher::Publisher(Publisher &&other) noexcept
    : impl_(std::move(other.impl_)) {}

Publisher &Publisher::operator=(Publisher &&other) noexcept {
    if (this == &other) return *this;
    if (impl_ && impl_->payload != INVALID_HANDLE_VALUE)
        CloseHandle(impl_->payload);
    impl_ = std::move(other.impl_);
    return *this;
}

fastfs_status_t Publisher::write(const void *data,
                                 size_t size,
                                 std::string *error) {
    if (!impl_ || impl_->finished || (size != 0 && !data))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                    "publisher is invalid or already finished");
    if (size == 0) return FASTFS_STATUS_OK;
    if (impl_->stored_size > std::numeric_limits<uint64_t>::max() - size)
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                    "published object is too large");
    const auto *bytes = static_cast<const uint8_t *>(data);
    if (!write_all(impl_->payload, bytes, size) ||
        !impl_->hash->append(bytes, size)) {
        win32_failure(error, "cannot append object staging payload");
        return FASTFS_STATUS_IO;
    }
    impl_->stored_size += size;
    return FASTFS_STATUS_OK;
}

fastfs_status_t Publisher::finish(ObjectDescriptor *output,
                                  std::string *error) {
    if (!impl_ || impl_->finished || !output)
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error,
                    "publisher is invalid, already finished or output is null");
    impl_->finished = true;
    if (!FlushFileBuffers(impl_->payload)) {
        win32_failure(error, "cannot flush object staging payload");
        CloseHandle(impl_->payload);
        impl_->payload = INVALID_HANDLE_VALUE;
        return FASTFS_STATUS_IO;
    }
    CloseHandle(impl_->payload);
    impl_->payload = INVALID_HANDLE_VALUE;

    ObjectDigest digest{};
    uint64_t actual_size = 0;
    if (!hash_file(impl_->payload_path, impl_->key.object_domain, &digest,
                   &actual_size, nullptr, error) || actual_size != impl_->stored_size) {
        set_error(error, "staging payload reopen or size verification failed");
        return FASTFS_STATUS_INVALID_DATA;
    }
    ObjectDescriptor descriptor;
    descriptor.cache_domain_id = impl_->key.cache_domain_id;
    descriptor.object_domain = impl_->key.object_domain;
    descriptor.object_digest = digest;
    descriptor.logical_size = impl_->key.logical_size;
    descriptor.stored_size = actual_size;
    descriptor.producer = impl_->key.producer;
    descriptor.reader_compat_version = impl_->key.reader_compat_version;
    if (!descriptor.valid(error)) return FASTFS_STATUS_INVALID_ARGUMENT;

    const std::string digest_hex = digest.hex();
    const std::wstring objects_root = join_path(
        join_path(join_path(impl_->domain_root, L"objects"), L"v1"),
        widen_ascii(object_domain_name(descriptor.object_domain)));
    const std::wstring object_directory = join_path(objects_root,
                                                    widen_ascii(digest_hex.substr(0, 2)));
    const std::wstring object_path = join_path(object_directory,
                                               widen_ascii(digest_hex) + L".obj");
    const std::wstring indexes_root = join_path(
        join_path(join_path(impl_->domain_root, L"index"), L"v1"),
        widen_ascii(object_domain_name(descriptor.object_domain)));
    const std::wstring index_directory = join_path(indexes_root,
                                                   widen_ascii(digest_hex.substr(0, 2)));
    const std::wstring index_path = join_path(index_directory,
                                              widen_ascii(digest_hex) + L".idx");
    if (!ensure_directory_tree(object_directory, error) ||
        !ensure_directory_tree(index_directory, error))
        return FASTFS_STATUS_IO;

    DWORD final_attributes = GetFileAttributesW(object_path.c_str());
    if (final_attributes == INVALID_FILE_ATTRIBUTES) {
        if (!MoveFileExW(impl_->payload_path.c_str(), object_path.c_str(),
                         MOVEFILE_WRITE_THROUGH)) {
            const DWORD code = GetLastError();
            if (code != ERROR_FILE_EXISTS && code != ERROR_ALREADY_EXISTS) {
                win32_failure(error, "cannot publish immutable object", code);
                return FASTFS_STATUS_IO;
            }
        }
    } else if ((final_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
               (final_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return fail(FASTFS_STATUS_INVALID_DATA, error,
                    "object final path is a directory or reparse point");
    }
    ObjectDigest final_digest{};
    uint64_t final_size = 0;
    if (!hash_file(object_path, descriptor.object_domain, &final_digest,
                   &final_size, nullptr, error) ||
        final_digest != descriptor.object_digest || final_size != descriptor.stored_size) {
        return fail(FASTFS_STATUS_INVALID_DATA, error,
                    "existing or published final object mismatches digest");
    }
    if (!make_read_only(object_path, error)) return FASTFS_STATUS_IO;

    std::vector<uint8_t> descriptor_bytes;
    if (!encode_object_descriptor(descriptor, &descriptor_bytes, error))
        return FASTFS_STATUS_INVALID_ARGUMENT;
    const DWORD index_attributes = GetFileAttributesW(index_path.c_str());
    if (index_attributes != INVALID_FILE_ATTRIBUTES) {
        if ((index_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            (index_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !descriptor_index_matches(index_path, descriptor, error))
            return FASTFS_STATUS_INVALID_DATA;
    } else {
        const std::wstring temporary_index = join_path(
            index_directory, L"." + widen_ascii(impl_->staging_token) + L".tmp");
        if (!publish_index(index_path, descriptor_bytes, temporary_index, error)) {
            const DWORD winner_attributes = GetFileAttributesW(index_path.c_str());
            if (winner_attributes == INVALID_FILE_ATTRIBUTES ||
                !descriptor_index_matches(index_path, descriptor, error))
                return FASTFS_STATUS_INVALID_DATA;
        }
    }
    if (!cleanup_staging(impl_->staging_directory, impl_->payload_path,
                         impl_->owner_marker, error))
        return FASTFS_STATUS_IO;
    *output = descriptor;
    return FASTFS_STATUS_OK;
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
void set_test_before_relative_open(TestBeforeRelativeOpen callback,
                                   void *context) {
    test_before_relative_open = callback;
    test_before_relative_open_context = context;
}
#endif

} // namespace fastfs::shared_content_store
