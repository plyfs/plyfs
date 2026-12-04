#include "manager_mount_point_lease.h"
#include "../security/volume_mount_reparse.h"
#include "../security/readonly_mount_root.h"
#include "../security/local_mount_path.h"
#include "../service/service_protocol.h"

#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <algorithm>
#include <cstring>

namespace fastfs::manager {
namespace {
constexpr DWORD kWrites = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
    FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE;
constexpr DWORD kProjfsTag = 0x9000001cu;
struct Handle final {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE h) : value(h) {}
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
};
struct PinnedChain final {
    std::vector<HANDLE> handles;
    ~PinnedChain() { for (auto it = handles.rbegin(); it != handles.rend(); ++it) CloseHandle(*it); }
};
struct Descriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    ~Descriptor() { if (value) LocalFree(value); }
};
fastfs_status_t fail(fastfs_status_t code, std::string *error, const char *message)
{
    if (error) *error = message;
    return code;
}
bool same_path(const std::wstring &a, const std::wstring &b)
{
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
        static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
bool within(const std::wstring &a, const std::wstring &b)
{
    return same_path(a, b) || (a.size() > b.size() &&
        (b.back() == L'\\' || a[b.size()] == L'\\') && same_path(a.substr(0, b.size()), b));
}
bool normalize(const std::wstring &input, std::wstring *out, bool allow_volume = false)
{
    return fastfs::security::normalize_local_mount_path(input, out, allow_volume);
}
bool directory(HANDLE handle, bool allow_projfs)
{
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }
    if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
        return true;
    return allow_projfs && fastfs::security::is_managed_mount_root_reparse_handle(handle);
}
HANDLE open_directory(const std::wstring &path)
{
    // LIST_DIRECTORY 是数据访问；纯属性句柄不能保证 share-delete pin。
    return CreateFileW(path.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}
bool capture_identity(HANDLE handle, MountDirectoryIdentity *out)
{
    FILE_ID_INFO value{};
    if (!GetFileInformationByHandleEx(handle, FileIdInfo, &value, sizeof(value))) return false;
    out->volume_serial = value.VolumeSerialNumber;
    std::memcpy(out->file_id.data(), value.FileId.Identifier, out->file_id.size());
    return std::any_of(out->file_id.begin(), out->file_id.end(), [](uint8_t b) { return b != 0; });
}
bool final_path(HANDLE handle, std::wstring *out)
{
    wchar_t path[32768]{};
    const DWORD length = GetFinalPathNameByHandleW(handle, path, 32768, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!length || length >= 32768) return false;
    std::wstring value(path, length);
    if (value.rfind(L"\\\\?\\", 0) == 0) value.erase(0, 4);
    return normalize(value, out, true);
}
bool canonical_exclusion(const std::wstring &input, std::wstring *out)
{
    std::wstring path, tail;
    if (!normalize(input, &path, true)) return false;
    for (;;) {
        Handle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
            FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
            FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (file.value != INVALID_HANDLE_VALUE) {
            FILE_ATTRIBUTE_TAG_INFO info{};
            std::wstring real;
            if (!GetFileInformationByHandleEx(file.value, FileAttributeTagInfo, &info, sizeof(info)) ||
                (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                (!tail.empty() && !(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) ||
                !final_path(file.value, &real)) return false;
            return normalize(real + (tail.empty() ? L"" : (real.back() == L'\\' ? L"" : L"\\") + tail), out, true);
        }
        const DWORD code = GetLastError();
        if ((code != ERROR_FILE_NOT_FOUND && code != ERROR_PATH_NOT_FOUND) || path.size() <= 3) return false;
        const auto slash = path.find_last_of(L'\\');
        tail = path.substr(slash + 1) + (tail.empty() ? L"" : L"\\" + tail);
        path.resize(slash == 2 ? 3 : slash);
    }
}
bool private_control_directory(HANDLE handle, const UserSessionIdentity &identity, bool protected_required)
{
    PSID owner = nullptr; PACL acl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD code = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION |
        DACL_SECURITY_INFORMATION, &owner, nullptr, &acl, nullptr, &sd);
    SECURITY_DESCRIPTOR_CONTROL control{}; DWORD revision = 0;
    bool ok = code == ERROR_SUCCESS && owner && acl && IsValidAcl(acl) &&
        EqualSid(owner, const_cast<uint8_t *>(identity.user_sid.data())) &&
        GetSecurityDescriptorControl(sd, &control, &revision) &&
        (!protected_required || (control & SE_DACL_PROTECTED));
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    for (DWORD index = 0; ok && index < acl->AceCount; ++index) {
        void *raw = nullptr;
        ok = GetAce(acl, index, &raw) && raw;
        if (!ok) break;
        const auto *ace = static_cast<ACCESS_ALLOWED_ACE *>(raw);
        ok = (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) &&
            ace->Header.AceSize >= offsetof(ACCESS_ALLOWED_ACE, SidStart) + 8;
        if (!ok) break;
        PSID sid = const_cast<DWORD *>(&ace->SidStart);
        ok = IsValidSid(sid) && GetLengthSid(sid) <= ace->Header.AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart);
        DWORD mask = ace->Mask; MapGenericMask(&mask, &mapping);
        if (ok && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && (mask & (kWrites | WRITE_DAC | WRITE_OWNER)))
            ok = EqualSid(sid, const_cast<uint8_t *>(identity.user_sid.data())) ||
                IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
    }
    if (sd) LocalFree(sd);
    return ok;
}
bool derive_provider_service_sid(uint8_t (&bytes)[SECURITY_MAX_SID_SIZE], DWORD *out_size)
{
    if (!out_size) return false;
    *out_size = 0;
    HMODULE advapi = GetModuleHandleW(L"advapi32.dll");
    if (!advapi) advapi = LoadLibraryW(L"advapi32.dll");
    using DeriveFn = DWORD(WINAPI *)(LPCWSTR, PSID, DWORD *);
    auto *derive = advapi ? reinterpret_cast<DeriveFn>(
        GetProcAddress(advapi, "DeriveServiceSidFromNameW")) : nullptr;
    if (derive) {
        DWORD sz = sizeof(bytes);
        if (derive(FASTFS_SERVICE_NAME, bytes, &sz) == ERROR_SUCCESS && IsValidSid(bytes)) {
            *out_size = GetLengthSid(bytes);
            return true;
        }
    }
    struct UnicodeStr { USHORT len; USHORT max_len; PWSTR buf; };
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) ntdll = LoadLibraryW(L"ntdll.dll");
    using RtlFn = LONG(NTAPI *)(UnicodeStr *, PSID, ULONG *);
    auto *rtl = ntdll ? reinterpret_cast<RtlFn>(
        GetProcAddress(ntdll, "RtlCreateServiceSid")) : nullptr;
    if (rtl) {
        UnicodeStr u{};
        u.buf = const_cast<PWSTR>(FASTFS_SERVICE_NAME);
        u.len = static_cast<USHORT>(std::wcslen(FASTFS_SERVICE_NAME) * sizeof(wchar_t));
        u.max_len = u.len;
        ULONG sz = sizeof(bytes);
        if (rtl(&u, bytes, &sz) >= 0 && IsValidSid(bytes)) {
            *out_size = GetLengthSid(bytes);
            return true;
        }
    }
    DWORD size = sizeof(bytes), domain_size = 256;
    wchar_t domain[256]{}; SID_NAME_USE use{};
    const std::wstring acct = std::wstring(L"NT SERVICE\\") + FASTFS_SERVICE_NAME;
    if (LookupAccountNameW(nullptr, acct.c_str(), bytes, &size, domain, &domain_size, &use) && IsValidSid(bytes)) {
        *out_size = size;
        return true;
    }
    return false;
}
bool security_descriptor(const UserSessionIdentity &identity, bool leaf,
                         PSECURITY_DESCRIPTOR *out)
{
    LPWSTR user = nullptr, provider = nullptr;
    if (!ConvertSidToStringSidW(const_cast<uint8_t *>(identity.user_sid.data()), &user)) return false;
    std::wstring sid(user); LocalFree(user);
    uint8_t bytes[SECURITY_MAX_SID_SIZE]{}; DWORD size = 0;
    if (!derive_provider_service_sid(bytes, &size) ||
        !ConvertSidToStringSidW(bytes, &provider)) return false;
    std::wstring service(provider); LocalFree(provider);
    const auto sddl = L"O:" + sid + L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;" +
        std::wstring(leaf ? L"FA" : L"FRFX") + L";;;" + service + L")(A;OICI;" +
        std::wstring(leaf ? L"0x001e00a9" : L"FA") + L";;;" + sid + L")";
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, out, nullptr) != FALSE;
}
bool valid_request(const fastfs_mount_id &mount, const fastfs_request_key &key)
{
    return fastfs_runtime_id_is_valid(&mount) && !fastfs_runtime_id_is_zero(&mount) &&
        fastfs_request_key_is_valid(&key) && !fastfs_runtime_id_equal(&mount, &key.client_id) &&
        !fastfs_runtime_id_equal(&mount, &key.request_id);
}
bool no_impersonation()
{
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token); return false;
    }
    return GetLastError() == ERROR_NO_TOKEN;
}
std::wstring hex(const fastfs_runtime_id &id)
{
    static const wchar_t digits[] = L"0123456789abcdef";
    std::wstring out;
    for (auto byte : id.bytes) { out.push_back(digits[byte >> 4]); out.push_back(digits[byte & 15]); }
    return out;
}
bool legal_transition(MountPointLeaseState from, MountPointLeaseState to)
{
    using S = MountPointLeaseState;
    return (from == S::Reserved && (to == S::Starting || to == S::Failed)) ||
        (from == S::Starting && (to == S::Ready || to == S::Draining || to == S::Failed)) ||
        (from == S::Ready && (to == S::Draining || to == S::Failed)) ||
        ((from == S::Draining || from == S::Failed) && to == S::ReleasePending);
}
}

bool normalize_manager_mount_path(const std::wstring &input, std::wstring *out)
{
    if (out) out->clear();
    return normalize(input, out);
}
bool manager_mount_root_excludes(const std::wstring &root,
    const std::vector<std::wstring> &excluded, std::string *error)
{
    if (excluded.empty() || excluded.size() > 16) {
        if (error) *error = "排除域数量无效";
        return false;
    }
    std::wstring real_root;
    if (!canonical_exclusion(root, &real_root)) {
        if (error) *error = "默认根真实路径不能确认";
        return false;
    }
    for (const auto &item : excluded) {
        std::wstring real;
        if (!canonical_exclusion(item, &real) || within(real_root, real) || within(real, real_root)) {
            if (error) *error = "默认根与 source/upper/cache 存在递归或不确定关系";
            return false;
        }
    }
    return true;
}
bool probe_manager_mount_directory(const std::wstring &path,
                                   ManagerMountDirectoryProbe *out,
                                   std::string *error)
{
    if (out == nullptr) return false;
    *out = {};
    std::wstring normalized;
    if (!normalize(path, &normalized)) {
        if (error != nullptr) *error = "探测路径不是规范本地路径";
        return false;
    }
    /*
     * 不带 FILE_FLAG_OPEN_REPARSE_POINT 打开：让最终路径与 identity 落到**目标目录**，
     * 这样同一目录经别名/链接命中时仍能得到同一份事实。共享删除，避免探测本身
     * 妨碍后续挂载；只申请读取权限。
     */
    Handle leaf(CreateFileW(normalized.c_str(),
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (leaf.value == INVALID_HANDLE_VALUE) {
        if (error != nullptr) *error = "探测目录不存在或不可打开";
        return false;
    }
    ManagerMountDirectoryProbe probe;
    if (!capture_identity(leaf.value, &probe.directory) ||
        !final_path(leaf.value, &probe.final_path)) {
        if (error != nullptr) *error = "探测目录 identity 或最终路径不能确认";
        return false;
    }
    *out = std::move(probe);
    if (error != nullptr) error->clear();
    return true;
}
fastfs_status_t resolve_manager_mount_root(ManagerMountRootPaths *out, std::string *error)
{
    if (!out) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "默认根输出为空");
    *out = {};
    if (!no_impersonation()) return fail(FASTFS_STATUS_ACCESS_DENIED, error, "默认根解析不接受 impersonation token");
    wchar_t buffer[32768]{}; SetLastError(ERROR_SUCCESS);
    const DWORD size = GetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", buffer, 32768);
    const DWORD code = GetLastError();
    std::wstring anchor;
    if (size != 0 || code != ERROR_ENVVAR_NOT_FOUND) {
        if (size == 0 || size >= 32768 || !normalize(std::wstring(buffer, size), &anchor))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "显式测试根为空或不安全；禁止回退");
        *out = {anchor, anchor + L"\\mounts-v1", true};
    } else {
        PWSTR known = nullptr;
        const HRESULT result = SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &known);
        const bool ok = SUCCEEDED(result) && known && normalize(known, &anchor);
        CoTaskMemFree(known);
        if (!ok) return fail(FASTFS_STATUS_IO, error, "当前用户 Known Folder 不可用");
        *out = {anchor, anchor + L"\\PlyFS\\mounts\\v1", false};
    }
    if (error) error->clear();
    return FASTFS_STATUS_OK;
}

struct MountPointLeaseRegistry::Entry final {
    MountPointLeaseSnapshot value;
    fastfs::security::ReadonlyMountRoot carrier;
    bool validate(std::string *error) const
    {
        fastfs::security::ReadonlyMountRoot fresh;
        if (!fresh.open(value.path, false, false, error, false, nullptr, true)) return false;
        Handle leaf(open_directory(value.path));
        MountDirectoryIdentity observed;
        std::wstring path;
        return leaf.value != INVALID_HANDLE_VALUE && directory(leaf.value, true) &&
            capture_identity(leaf.value, &observed) && observed == value.directory &&
            final_path(leaf.value, &path) && same_path(value.path, path) && carrier.revalidate(error);
    }
};
MountPointLeaseRegistry::MountPointLeaseRegistry(const UserSessionIdentity &identity, size_t capacity)
    : identity_(identity), capacity_(capacity) {}
MountPointLeaseRegistry::~MountPointLeaseRegistry() = default;
bool MountPointLeaseRegistry::caller_matches() const
{
    UserSessionIdentity current;
    return no_impersonation() && identity_.is_valid() && capacity_ > 0 && capacity_ <= FASTFS_MANAGER_MAX_MOUNTS &&
        capture_current_user_session(&current) && current.session_id == identity_.session_id &&
        EqualSid(current.user_sid.data(), const_cast<uint8_t *>(identity_.user_sid.data()));
}
MountPointLeaseRegistry::Entry *MountPointLeaseRegistry::find(const fastfs_mount_id &mount,
                                                           const fastfs_request_key &key) const
{
    for (const auto &entry : entries_)
        if (fastfs_runtime_id_equal(&entry->value.mount_id, &mount) &&
            fastfs_request_key_equal(&entry->value.request_key, &key)) return entry.get();
    return nullptr;
}
fastfs_status_t MountPointLeaseRegistry::insert(const std::wstring &input,
    const fastfs_mount_id &mount, const fastfs_request_key &key, const MountPointLeaseSnapshot *saved,
    MountPointLeaseSnapshot *out, bool *replayed, std::string *error)
{
    if (out) *out = {}; if (replayed) *replayed = false;
    std::wstring path;
    if (!out || !replayed || !valid_request(mount, key) || !normalize(input, &path))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "租约参数无效");
    // v2 必须先接独立可信 bootstrap 与完整对象 pin；不能把 legacy leaf 审计当作准入。
    if (saved && saved->carrier_binding)
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "v2 carrier bootstrap 尚未接线；保留绑定与现场");
    if (!caller_matches()) return fail(FASTFS_STATUS_ACCESS_DENIED, error, "租约不属于当前用户/session");
    auto candidate = std::make_unique<Entry>();
    if (!candidate->carrier.open(path, false, false, error, false, nullptr, saved != nullptr))
        return FASTFS_STATUS_ACCESS_DENIED;
    Handle leaf(open_directory(path));
    if (leaf.value == INVALID_HANDLE_VALUE || !directory(leaf.value, true) ||
        !capture_identity(leaf.value, &candidate->value.directory) || !final_path(leaf.value, &path))
        return fail(FASTFS_STATUS_IO, error, "租约目录身份不能确认");
    if (saved && (!(saved->directory == candidate->value.directory) ||
        !same_path(saved->path, path) || saved->state == MountPointLeaseState::Released ||
        static_cast<unsigned>(saved->state) > static_cast<unsigned>(MountPointLeaseState::Released)))
        return fail(FASTFS_STATUS_BUSY, error, "恢复目录身份或状态不匹配；保留现场");
    for (const auto &entry : entries_) {
        const bool same_key = fastfs_request_key_equal(&entry->value.request_key, &key);
        const bool same_mount = fastfs_runtime_id_equal(&entry->value.mount_id, &mount);
        if (same_key || same_mount || entry->value.directory == candidate->value.directory || same_path(entry->value.path, path)) {
            if (same_key && same_mount && entry->value.directory == candidate->value.directory &&
                same_path(entry->value.path, path) && (!saved || entry->value.state == saved->state)) {
                *out = entry->value; *replayed = true; return FASTFS_STATUS_OK;
            }
            return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "目录 identity、mount 或 request key 已占用");
        }
    }
    if (entries_.size() >= capacity_) return fail(FASTFS_STATUS_BUSY, error, "租约容量已满；未接管目录");
    candidate->value.mount_id = mount; candidate->value.request_key = key;
    candidate->value.path = path;
    if (saved) candidate->value.state = saved->state;
    entries_.push_back(std::move(candidate));
    *out = entries_.back()->value;
    if (error) error->clear();
    return FASTFS_STATUS_OK;
}
fastfs_status_t MountPointLeaseRegistry::reserve_automatic(const ManagerMountRootPaths &paths,
    const fastfs_mount_id &mount, const fastfs_request_key &key,
    const std::vector<std::wstring> &excluded, MountPointLeaseSnapshot *out,
    bool *replayed, std::string *error)
try {
    std::lock_guard<std::mutex> lock(mutex_);
    if (out) *out = {}; if (replayed) *replayed = false;
    std::wstring anchor, root;
    if (!out || !replayed || !valid_request(mount, key) || !normalize(paths.anchor, &anchor) ||
        !normalize(paths.mount_root, &root) || !same_path(root, anchor +
            (paths.isolated ? L"\\mounts-v1" : L"\\PlyFS\\mounts\\v1")) || excluded.empty() || excluded.size() > 16)
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "自动目录根/排除域/请求无效");
    if (!caller_matches()) return fail(FASTFS_STATUS_ACCESS_DENIED, error, "自动目录不属于当前用户/session");
    ManagerMountRootPaths expected;
    if (resolve_manager_mount_root(&expected, error) != FASTFS_STATUS_OK || expected.isolated != paths.isolated ||
        !same_path(expected.anchor, anchor)) return fail(FASTFS_STATUS_ACCESS_DENIED, error, "根必须匹配当前 Known Folder 或显式隔离配置");
    const auto leaf_path = root + L"\\" + hex(mount);
    std::wstring real_root;
    if (!canonical_exclusion(root, &real_root)) return fail(FASTFS_STATUS_BUSY, error, "默认根真实路径不能确认");
    for (const auto &item : excluded) {
        std::wstring real;
        if (!canonical_exclusion(item, &real) || within(real_root, real) || within(real, real_root))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "默认根与 source/upper/cache 存在递归或不确定关系");
    }
    if (auto *entry = find(mount, key)) {
        if (!same_path(entry->value.path, leaf_path)) return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "相同请求绑定不同根");
        if (entry->value.state != MountPointLeaseState::Released && !entry->validate(error)) return FASTFS_STATUS_BUSY;
        *out = entry->value; *replayed = true; return FASTFS_STATUS_OK;
    }
    for (const auto &entry : entries_)
        if (fastfs_runtime_id_equal(&entry->value.mount_id, &mount) || fastfs_request_key_equal(&entry->value.request_key, &key))
            return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "mount 或 request key 已绑定另一目录");
    if (entries_.size() >= capacity_) return fail(FASTFS_STATUS_BUSY, error, "租约容量已满；不创建目录");
    PinnedChain pinned;
    Descriptor control_sd, leaf_sd;
    if (!security_descriptor(identity_, false, &control_sd.value)) return fail(FASTFS_STATUS_IO, error, "控制目录 ACL 不能构造");
    fastfs_status_t status = FASTFS_STATUS_OK;
    for (size_t end = 2;;) {
        const auto part = end == 2 ? root.substr(0, 3) : root.substr(0, end);
        HANDLE handle = open_directory(part);
        if (handle == INVALID_HANDLE_VALUE && within(part, anchor) && !same_path(part, anchor) &&
            (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND)) {
            SECURITY_ATTRIBUTES attributes{sizeof(attributes), control_sd.value, FALSE};
            if (CreateDirectoryW(part.c_str(), &attributes) || GetLastError() == ERROR_ALREADY_EXISTS)
                handle = open_directory(part);
        }
        if (handle == INVALID_HANDLE_VALUE || !directory(handle, false) ||
            (within(part, anchor) && !private_control_directory(handle, identity_, same_path(part, root)))) {
            if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
            status = fail(FASTFS_STATUS_ACCESS_DENIED, error, "默认根祖先/owner/ACL 不安全；未修改已有目录"); break;
        }
        Handle current(handle);
        pinned.handles.push_back(handle);
        current.value = INVALID_HANDLE_VALUE;
        if (same_path(part, root)) break;
        end = root.find(L'\\', end + 1);
        if (end == std::wstring::npos) end = root.size();
    }
    if (status != FASTFS_STATUS_OK) return status;
    if (!security_descriptor(identity_, true, &leaf_sd.value)) return fail(FASTFS_STATUS_IO, error, "只读 leaf ACL 不能构造");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), leaf_sd.value, FALSE};
    const bool created = CreateDirectoryW(leaf_path.c_str(), &attributes) != FALSE;
    const DWORD code = GetLastError();
    if (!created) return fail(code == ERROR_ALREADY_EXISTS ? FASTFS_STATUS_ALREADY_EXISTS : FASTFS_STATUS_IO,
        error, "leaf 已存在或创建失败；不改 ID、不接管、不清理");
    return insert(leaf_path, mount, key, nullptr, out, replayed, error);
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (replayed) *replayed = false; if (error) error->clear();
    return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t MountPointLeaseRegistry::bind_existing(const std::wstring &path,
    const fastfs_mount_id &mount, const fastfs_request_key &key, MountPointLeaseSnapshot *out,
    bool *replayed, std::string *error)
try {
    std::lock_guard<std::mutex> lock(mutex_);
    return insert(path, mount, key, nullptr, out, replayed, error);
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (replayed) *replayed = false; if (error) error->clear();
    return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t MountPointLeaseRegistry::restore(const MountPointLeaseSnapshot &saved,
    MountPointLeaseSnapshot *out, bool *replayed, std::string *error)
try {
    std::lock_guard<std::mutex> lock(mutex_);
    return insert(saved.path, saved.mount_id, saved.request_key, &saved, out, replayed, error);
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (replayed) *replayed = false; if (error) error->clear();
    return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t MountPointLeaseRegistry::transition(const fastfs_mount_id &mount,
    const fastfs_request_key &key, MountPointLeaseState next, std::string *error)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!caller_matches()) return FASTFS_STATUS_ACCESS_DENIED;
    auto *entry = find(mount, key);
    if (!entry) return FASTFS_STATUS_NOT_FOUND;
    if (!legal_transition(entry->value.state, next)) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "非法租约状态迁移");
    if (!entry->validate(error)) return FASTFS_STATUS_BUSY;
    entry->value.state = next; return FASTFS_STATUS_OK;
}
fastfs_status_t MountPointLeaseRegistry::release_retained(const fastfs_mount_id &mount,
    const fastfs_request_key &key, const MountPointReleaseProof &proof, std::string *error)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!caller_matches()) return FASTFS_STATUS_ACCESS_DENIED;
    auto *entry = find(mount, key);
    if (!entry) return FASTFS_STATUS_NOT_FOUND;
    if (entry->value.state != MountPointLeaseState::ReleasePending || !proof.frontend_stopped ||
        !proof.worker_exited || !proof.owner_joined || !proof.claim_released || !proof.directory_retained ||
        !entry->validate(error)) return fail(FASTFS_STATUS_BUSY, error, "租约释放事实不完整；继续保留占用");
    entry->value.state = MountPointLeaseState::Released;
    entry->carrier.reset(); return FASTFS_STATUS_OK;
}
fastfs_status_t MountPointLeaseRegistry::revalidate(const fastfs_mount_id &mount,
    const fastfs_request_key &key, std::string *error)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!caller_matches()) return FASTFS_STATUS_ACCESS_DENIED;
    auto *entry = find(mount, key);
    if (!entry) return FASTFS_STATUS_NOT_FOUND;
    return entry->value.state != MountPointLeaseState::Released && entry->validate(error)
        ? FASTFS_STATUS_OK : FASTFS_STATUS_BUSY;
}
fastfs_status_t MountPointLeaseRegistry::snapshot(const fastfs_mount_id &mount,
    const fastfs_request_key &key, MountPointLeaseSnapshot *out) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!out) return FASTFS_STATUS_INVALID_ARGUMENT;
    *out = {};
    if (!caller_matches()) return FASTFS_STATUS_ACCESS_DENIED;
    auto *entry = find(mount, key);
    if (!entry) return FASTFS_STATUS_NOT_FOUND;
    *out = entry->value; return FASTFS_STATUS_OK;
}
fastfs_status_t MountPointLeaseRegistry::forget_released(const fastfs_mount_id &mount,
    const fastfs_request_key &key)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!caller_matches()) return FASTFS_STATUS_ACCESS_DENIED;
    auto *entry = find(mount, key);
    if (!entry) return FASTFS_STATUS_NOT_FOUND;
    if (entry->value.state != MountPointLeaseState::Released) return FASTFS_STATUS_BUSY;
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
        [entry](const auto &item) { return item.get() == entry; }), entries_.end());
    return FASTFS_STATUS_OK;
}
size_t MountPointLeaseRegistry::size() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.size();
}
}
