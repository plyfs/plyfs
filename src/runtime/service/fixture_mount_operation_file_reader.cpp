#include "fixture_mount_operation_file_reader.h"
#include <aclapi.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <cwctype>

namespace fastfs::service {
namespace {
using Bytes = std::vector<uint8_t>;
struct Pin final {
    HANDLE handle = INVALID_HANDLE_VALUE;
    explicit Pin(HANDLE value) : handle(value) {}
    ~Pin() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    Pin(const Pin &) = delete;
    Pin &operator=(const Pin &) = delete;
    Pin(Pin &&other) noexcept : handle(other.handle) { other.handle = INVALID_HANDLE_VALUE; }
};
struct Enumeration final {
    HANDLE handle;
    ~Enumeration() { if (handle != INVALID_HANDLE_VALUE) FindClose(handle); }
};
bool valid_sid(const Bytes &sid)
{
    return sid.size() >= 8 && sid.size() <= 68 && sid[0] == SID_REVISION &&
        sid[1] <= SID_MAX_SUB_AUTHORITIES && sid.size() == 8 + size_t(sid[1]) * 4 &&
        IsValidSid(const_cast<uint8_t *>(sid.data()));
}
bool well_known(WELL_KNOWN_SID_TYPE type, Bytes &out)
{
    out.resize(SECURITY_MAX_SID_SIZE); DWORD size = DWORD(out.size());
    if (!CreateWellKnownSid(type, nullptr, out.data(), &size)) return false;
    out.resize(size); return true;
}
// Fixture parent/root/文件均使用同一严格三主体策略，不接受生产 parent 的其他等价布局。
bool protected_acl(HANDLE file, const Bytes &owner_sid)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr; PSID owner = nullptr; PACL acl = nullptr;
    const DWORD result = GetSecurityInfo(file, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &descriptor);
    struct Free { PSECURITY_DESCRIPTOR p; ~Free() { if (p) LocalFree(p); } } cleanup{descriptor};
    SECURITY_DESCRIPTOR_CONTROL control{}; DWORD revision = 0; ACL_SIZE_INFORMATION info{};
    Bytes system, administrators;
    if (result != ERROR_SUCCESS || !descriptor || !owner || !acl ||
        !EqualSid(owner, const_cast<uint8_t *>(owner_sid.data())) ||
        !GetSecurityDescriptorControl(descriptor, &control, &revision) || !(control & SE_DACL_PROTECTED) ||
        !IsValidAcl(acl) || !GetAclInformation(acl, &info, sizeof(info), AclSizeInformation) ||
        info.AceCount != 3 || !well_known(WinLocalSystemSid, system) ||
        !well_known(WinBuiltinAdministratorsSid, administrators)) return false;
    const Bytes *expected[]{&system, &administrators, &owner_sid}; bool seen[3]{};
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    for (DWORD i = 0; i < info.AceCount; ++i) {
        void *raw = nullptr;
        if (!GetAce(acl, i, &raw) || !raw) return false;
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ace->Header.AceFlags != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) ||
            ace->Header.AceSize < offsetof(ACCESS_ALLOWED_ACE, SidStart) + 8) return false;
        const auto *sid = reinterpret_cast<const uint8_t *>(&ace->SidStart);
        const size_t size = ace->Header.AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart);
        if (sid[0] != SID_REVISION || sid[1] > SID_MAX_SUB_AUTHORITIES || size != 8 + size_t(sid[1]) * 4)
            return false;
        DWORD mask = ace->Mask; MapGenericMask(&mask, &mapping);
        int match = -1;
        for (int n = 0; n < 3; ++n)
            if (EqualSid(const_cast<uint8_t *>(sid), const_cast<uint8_t *>(expected[n]->data()))) match = n;
        if (mask != FILE_ALL_ACCESS || match < 0 || seen[match]) return false;
        seen[match] = true;
    }
    return seen[0] && seen[1] && seen[2];
}
bool safe_root_path(const std::wstring &path)
{
    if (path.size() < 4 || path.size() >= MAX_PATH - 70 || path[1] != L':' || path[2] != L'\\' ||
        !std::iswalpha(path[0]) || path.back() == L'\\' || path.find(L'/') != std::wstring::npos ||
        path.find(L'\0') != std::wstring::npos || GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED) return false;
    size_t start = 3;
    while (start < path.size()) {
        const auto end = path.find(L'\\', start); const auto part = path.substr(start, end - start);
        if (part.empty() || part == L"." || part == L".." || part.back() == L'.' || part.back() == L' ' ||
            part.find_first_of(L"<>:\"|?*") != std::wstring::npos) return false;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return true;
}
bool directory(HANDLE file)
{
    BY_HANDLE_FILE_INFORMATION info{};
    return file != INVALID_HANDLE_VALUE && GetFileInformationByHandle(file, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
}
bool ordinary_file(HANDLE file)
{
    BY_HANDLE_FILE_INFORMATION info{};
    return file != INVALID_HANDLE_VALUE && GetFileType(file) == FILE_TYPE_DISK &&
        GetFileInformationByHandle(file, &info) && info.nNumberOfLinks == 1 &&
        !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
}
bool read_bytes(HANDLE file, Bytes &bytes)
{
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 1 || uint64_t(size.QuadPart) > kBoundMountOperationMaxBytes) return false;
    bytes.resize(size_t(size.QuadPart)); size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD received = 0;
        if (!ReadFile(file, bytes.data() + offset, DWORD(bytes.size() - offset), &received, nullptr) || !received) return false;
        offset += received;
    }
    return true;
}
bool operation_filename(const fastfs_request_key &key, std::wstring &out)
{
    static constexpr uint8_t domain[] = "FastFS.MountOperation.Key.v1";
    std::array<uint8_t, sizeof(domain) + 32> input{};
    std::memcpy(input.data(), domain, sizeof(domain));
    std::memcpy(input.data() + sizeof(domain), key.client_id.bytes, 16);
    std::memcpy(input.data() + sizeof(domain) + 16, key.request_id.bytes, 16);
    std::array<uint8_t, 32> digest{};
    BCRYPT_ALG_HANDLE algorithm = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    const bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0 &&
        BCryptHashData(hash, input.data(), DWORD(input.size()), 0) == 0 &&
        BCryptFinishHash(hash, digest.data(), DWORD(digest.size()), 0) == 0;
    if (hash) BCryptDestroyHash(hash); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) return false;
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    out.clear();
    for (auto byte : digest) { out.push_back(digits[byte >> 4]); out.push_back(digits[byte & 15]); }
    out += L".fmo"; return true;
}
bool filename_shape(const std::wstring &name)
{
    return name.size() == 68 && _wcsicmp(name.c_str() + 64, L".fmo") == 0 &&
        std::all_of(name.begin(), name.begin() + 64, [](wchar_t c) {
            return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
        });
}
} // namespace

struct FixtureMountOperationFileReader::Impl final {
    std::wstring root; Bytes owner_sid; std::vector<Pin> chain;
    bool valid() const {
        return chain.size() >= 3 && std::all_of(chain.begin(), chain.end(), [](const Pin &p) { return directory(p.handle); }) &&
            protected_acl(chain.back().handle, owner_sid) &&
            directory(chain[chain.size() - 2].handle) && protected_acl(chain[chain.size() - 2].handle, owner_sid);
    }
};
FixtureMountOperationFileReader::FixtureMountOperationFileReader(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
FixtureMountOperationFileReader::~FixtureMountOperationFileReader() = default;

std::unique_ptr<FixtureMountOperationFileReader> FixtureMountOperationFileReader::open_existing(
    const std::wstring &root, const Bytes &owner_sid, FixtureMountOperationFileReaderOptions options)
try {
    if (!options.enabled || !safe_root_path(root) || !valid_sid(owner_sid)) return {};
    auto state = std::make_unique<Impl>(); state->root = root; state->owner_sid = owner_sid;
    // 驱动器根、每级祖先和 root 均不共享 WRITE/DELETE；不修复/创建任何对象。
    size_t end = 2;
    for (;;) {
        const auto path = root.substr(0, end == 2 ? 3 : end);
        Pin pin(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL |
            (end == root.size() ? FILE_LIST_DIRECTORY : 0), FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!directory(pin.handle)) return {};
        state->chain.push_back(std::move(pin));
        if (end == root.size()) break;
        end = root.find(L'\\', end + 1);
        if (end == std::wstring::npos) end = root.size();
    }
    if (!state->valid()) return {};
    return std::unique_ptr<FixtureMountOperationFileReader>(new FixtureMountOperationFileReader(std::move(state)));
} catch (...) { return {}; }

bool FixtureMountOperationFileReader::read(CompatibleMountOperationTable *out,
    void (*observer)(void *), void *context) const
try {
    if (!out || !impl_->valid()) return false;
    std::vector<Pin> pins; std::vector<Bytes> records; std::vector<std::wstring> names;
    WIN32_FIND_DATAW item{};
    Enumeration find{FindFirstFileW((impl_->root + L"\\*.fmo").c_str(), &item)};
    if (find.handle == INVALID_HANDLE_VALUE) {
        if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
    } else {
        do {
            const std::wstring name(item.cFileName);
            if (records.size() >= kCompatibleMountOperationTableMaxRecords || !filename_shape(name) ||
                (item.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
            Pin file(CreateFileW((impl_->root + L"\\" + name).c_str(), GENERIC_READ | READ_CONTROL,
                FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            Bytes bytes;
            if (!ordinary_file(file.handle) || !protected_acl(file.handle, impl_->owner_sid) || !read_bytes(file.handle, bytes)) return false;
            pins.push_back(std::move(file)); records.push_back(std::move(bytes)); names.push_back(name);
        } while (FindNextFileW(find.handle, &item));
        if (GetLastError() != ERROR_NO_MORE_FILES) return false;
    }
    if (observer) observer(context);
    if (!impl_->valid()) return false;
    for (const auto &pin : pins)
        if (!ordinary_file(pin.handle) || !protected_acl(pin.handle, impl_->owner_sid)) return false;
    CompatibleMountOperationTable candidate;
    if (!read_compatible_mount_operation_table(records, &candidate, {true})) return false;
    // candidate 已排序，输入仍对应枚举名；逐条解码后核对原名字，不按排序位置配对。
    for (size_t i = 0; i < records.size(); ++i) {
        CompatibleMountOperationTable one; std::wstring expected;
        if (!read_compatible_mount_operation_table({records[i]}, &one, {true}) ||
            !std::visit([&](const auto &v) { return operation_filename(v.operation.request_key, expected); }, one[0]) ||
            _wcsicmp(expected.c_str(), names[i].c_str())) return false;
    }
    out->swap(candidate); return true;
} catch (...) { return false; }

} // namespace fastfs::service
