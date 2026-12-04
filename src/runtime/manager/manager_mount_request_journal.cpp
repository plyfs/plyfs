#include "manager_mount_request_journal.h"
#include "manager_open_mount_codec.h"
#include "../service/persistent_mount_catalog.h"
#include "../worker/service_owned_frontend_policy.h"
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstring>
#include <utility>

namespace fastfs::manager {
namespace {
constexpr size_t kHeader = 108, kDigest = 32;
constexpr char kMagic[] = "FFSMRQ01";
// 新 envelope 独立于 legacy OPEN envelope v2；末尾完整 binding 由 header 的长度字段定位。
constexpr char kBoundMagic[] = "FFSMRQ02";
constexpr char kBoundRetirementMagic[] = "FFSMTR02";
constexpr char kBoundAcceptanceMagic[] = "FFSMAC02";
constexpr wchar_t kDirectory[] = L"mount-request-journal-v1";
// FA06.12：终态处置记录与入账记录同目录、不同 magic 与文件后缀。
constexpr char kRetirementMagic[] = "FFSMTR01";
// FA06.17：受理事实与入账记录、终态处置同目录、不同 magic 与后缀。
constexpr char kAcceptanceMagic[] = "FFSMAC01";
constexpr size_t kAcceptanceHeader = 120;
constexpr uint32_t kRetirementProofMask = 0x1fu;
struct Handle final {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE h = INVALID_HANDLE_VALUE) : value(h) {}
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
};
struct Chain final {
    std::vector<HANDLE> handles;
    ~Chain() { for (auto it = handles.rbegin(); it != handles.rend(); ++it) CloseHandle(*it); }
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
std::wstring hex(const fastfs_runtime_id &id)
{
    const wchar_t *digits = L"0123456789abcdef"; std::wstring text;
    for (auto byte : id.bytes) { text += digits[byte >> 4]; text += digits[byte & 15]; }
    return text;
}
bool valid_key(const fastfs_request_key &key)
{
    return fastfs_request_key_is_valid(&key) && key.struct_size == sizeof(key) &&
        key.client_id.struct_size == sizeof(key.client_id) && key.request_id.struct_size == sizeof(key.request_id) &&
        !fastfs_runtime_id_is_zero(&key.client_id) &&
        !fastfs_runtime_id_is_zero(&key.request_id);
}
bool current_identity(const UserSessionIdentity &identity)
{
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token); return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN) return false;
    UserSessionIdentity current;
    return identity.is_valid() && capture_current_user_session(&current) &&
        identity.session_id == current.session_id && identity.user_sid == current.user_sid;
}
bool utf8(const std::wstring &input, std::string *out)
{
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(),
        static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0 || size > 32768) return false;
    out->resize(size);
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(),
        static_cast<int>(input.size()), out->data(), size, nullptr, nullptr) == size;
}
bool path_text(const std::string &input, std::wstring *out)
{
    if (input.empty() || input.size() > 32768 || input.find('\0') != std::string::npos) return false;
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
        static_cast<int>(input.size()), nullptr, 0);
    if (size <= 0) return false;
    std::wstring wide(size, 0), normalized;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
            static_cast<int>(input.size()), wide.data(), size) != size ||
        !normalize_manager_mount_path(wide, &normalized)) return false;
    *out = std::move(normalized); return true;
}
/*
 * FA06.10：MOUNT 原始请求的入账 capability 子集。
 *
 * - 0：Service-owned readonly 形状。这是产品当前唯一可 dispatch 的 MOUNT 形状
 *   （`fastfsctl mount` 实际发送的就是它），也是本 Host 的 durable definition
 *   明确接受的窄子集。
 * - PROCESS_PLAN：历史 RUN/process-plane 形状，保留以兼容既有 v1 记录。该形状的
 *   durable Worker plan 尚不承载 capability claim，当前不可 dispatch。
 *
 * 其余 capability（COW、Mounted Bypass、Direct Process View、共享段等）不入账：
 * 它们要么被 durable definition 拒绝，要么还没有终态合同。
 */
bool journalable_capability_claim(uint64_t capabilities)
{
    return capabilities == 0 || capabilities == FASTFS_RUNTIME_CAP_PROCESS_PLAN;
}
/*
 * FA06.12：释放证明的位编码。终态处置必须五项齐全，缺一不可——不完整的证明既不
 * 允许写终态记录，也不允许释放占用。
 */
uint32_t proof_mask(const MountPointReleaseProof &proof)
{
    uint32_t mask = 0;
    if (proof.frontend_stopped) mask |= 1u;
    if (proof.worker_exited) mask |= 2u;
    if (proof.owner_joined) mask |= 4u;
    if (proof.claim_released) mask |= 8u;
    if (proof.directory_retained) mask |= 16u;
    return mask;
}
MountPointReleaseProof proof_from_mask(uint32_t mask)
{
    MountPointReleaseProof proof;
    proof.frontend_stopped = (mask & 1u) != 0;
    proof.worker_exited = (mask & 2u) != 0;
    proof.owner_joined = (mask & 4u) != 0;
    proof.claim_released = (mask & 8u) != 0;
    proof.directory_retained = (mask & 16u) != 0;
    return proof;
}
bool validate_retirement(const MountRequestRetirement &retirement)
{
    std::wstring path;
    if (!valid_key(retirement.request_key) || !fastfs_runtime_id_is_valid(&retirement.mount_id) ||
        fastfs_runtime_id_is_zero(&retirement.mount_id) ||
        fastfs_runtime_id_equal(&retirement.mount_id, &retirement.request_key.client_id) ||
        fastfs_runtime_id_equal(&retirement.mount_id, &retirement.request_key.request_id) ||
        retirement.disposition != MountRequestTerminalDisposition::Released ||
        proof_mask(retirement.proof) != kRetirementProofMask ||
        !std::any_of(retirement.directory.file_id.begin(), retirement.directory.file_id.end(),
            [](uint8_t byte) { return byte != 0; }) ||
        !normalize_manager_mount_path(retirement.path, &path) || path != retirement.path) return false;
    return true;
}
bool same_retirement(const MountRequestRetirement &a, const MountRequestRetirement &b)
{
    return a.carrier_binding == b.carrier_binding && a.disposition == b.disposition && a.path == b.path && a.directory == b.directory &&
        fastfs_runtime_id_equal(&a.mount_id, &b.mount_id) &&
        fastfs_request_key_equal(&a.request_key, &b.request_key) && proof_mask(a.proof) == proof_mask(b.proof);
}
bool validate_record(const ManagerMountRequestRecord &record)
{
    const auto &lease = record.lease;
    std::wstring path;
    if (!valid_key(lease.request_key) || !fastfs_runtime_id_is_valid(&lease.mount_id) || lease.mount_id.struct_size != sizeof(lease.mount_id) ||
        fastfs_runtime_id_is_zero(&lease.mount_id) ||
        fastfs_runtime_id_equal(&lease.mount_id, &lease.request_key.client_id) ||
        fastfs_runtime_id_equal(&lease.mount_id, &lease.request_key.request_id) ||
        lease.state != MountPointLeaseState::Reserved ||
        !std::any_of(lease.directory.file_id.begin(), lease.directory.file_id.end(), [](uint8_t b) { return b != 0; }) ||
        !normalize_manager_mount_path(lease.path, &path) || path != lease.path) return false;
    if (lease.carrier_binding && (!validate_carrier_binding(*lease.carrier_binding) ||
        !fastfs_runtime_id_equal(&lease.carrier_binding->mount_id, &lease.mount_id) ||
        lease.carrier_binding->leaf_path != lease.path || !(lease.carrier_binding->leaf_identity == lease.directory))) return false;
    if (record.request_kind == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT) {
        OpenMountRequest request;
        fastfs_mount_id expected;
        if (!decode_open_mount_request(record.original_payload, &request) ||
            !fastfs_request_key_equal(&request.key, &lease.request_key) ||
            !fastfs::service::temporary_mount_id(request.key, &expected) ||
            !fastfs_runtime_id_equal(&expected, &lease.mount_id)) return false;
        if (lease.carrier_binding) return true; // v2 已按完整绑定重算路径，不套 v1 后缀白名单。
        const auto isolated_suffix = L"\\mounts-v1\\" + hex(expected);
        const auto product_suffix = L"\\PlyFS\\mounts\\v1\\" + hex(expected);
        auto ends_with = [&](const std::wstring &suffix) {
            return lease.path.size() > suffix.size() &&
                same_path(lease.path.substr(lease.path.size() - suffix.size()), suffix);
        };
        return ends_with(isolated_suffix) || ends_with(product_suffix);
    }
    if (record.request_kind != FASTFS_MANAGER_MESSAGE_MOUNT ||
        record.original_payload.size() < sizeof(fastfs_manager_mount_request) ||
        record.original_payload.size() > sizeof(fastfs_manager_mount_request) + 65536) return false;
    fastfs_manager_mount_request request{};
    std::memcpy(&request, record.original_payload.data(), sizeof(request));
    if (!fastfs_manager_mount_request_is_valid(&request, record.original_payload.size()) ||
        request.struct_size != sizeof(request) || !valid_key(request.request_key) ||
        request.source.struct_size != sizeof(request.source) || request.mount_point.struct_size != sizeof(request.mount_point) ||
        request.upper_path.struct_size != sizeof(request.upper_path) || request.persistent_mount_id.struct_size != sizeof(request.persistent_mount_id) ||
        !fastfs_request_key_equal(&request.request_key, &lease.request_key) ||
        !fastfs::worker::service_owned_frontend_request_allowed(request.frontend) || request.exposure_mode != FASTFS_EXPOSURE_NORMAL_MOUNT ||
        request.flags != FASTFS_MOUNT_FLAG_READ_ONLY || request.upper_path.offset != 0 || request.upper_path.size != 0 ||
        !journalable_capability_claim(request.required_capabilities) ||
        request.source.offset != sizeof(request) ||
        request.mount_point.offset != request.source.offset + request.source.size ||
        request.mount_point.offset + request.mount_point.size != record.original_payload.size()) return false;
    fastfs_mount_id expected{};
    if (request.lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY) {
        if (!fastfs::service::temporary_mount_id(lease.request_key, &expected)) return false;
    } else expected = request.persistent_mount_id;
    if (!fastfs_runtime_id_equal(&expected, &lease.mount_id)) return false;
    const auto *data = reinterpret_cast<const char *>(record.original_payload.data());
    std::wstring source, mount;
    return path_text(std::string(data + request.source.offset, request.source.size), &source) &&
        path_text(std::string(data + request.mount_point.offset, request.mount_point.size), &mount) &&
        same_path(mount, lease.path);
}
fastfs_status_t record_location(const ManagerMountRequestRecord &record, std::string *error)
{
    // 这里仅验证持久事实的位置；实际 v2 恢复/发布仍由下游关闭门禁拒绝。
    if (record.lease.carrier_binding) return FASTFS_STATUS_OK;
    if (record.request_kind != FASTFS_MANAGER_MESSAGE_OPEN_MOUNT) return FASTFS_STATUS_OK;
    ManagerMountRootPaths expected;
    const auto status = resolve_manager_mount_root(&expected, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (!same_path(record.lease.path, expected.mount_root + L"\\" + hex(record.lease.mount_id)))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "OPEN 记录目录必须属于精确默认根，不接管其他根");
    return FASTFS_STATUS_OK;
}
void append(std::vector<uint8_t> &out, const uint8_t *bytes, size_t size)
{
    out.insert(out.end(), bytes, bytes + size);
}
void number(std::vector<uint8_t> &out, uint64_t value, size_t width = 4)
{
    for (size_t i = 0; i < width; ++i) out.push_back(static_cast<uint8_t>(value >> (i * 8)));
}
uint64_t number(const std::vector<uint8_t> &bytes, size_t offset, size_t width = 4)
{
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) value |= uint64_t(bytes[offset + i]) << (i * 8);
    return value;
}
bool digest(const std::vector<uint8_t> &bytes, size_t size, uint8_t *out)
{
    return BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
        const_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(size), out, kDigest) == 0;
}
bool descriptor(const UserSessionIdentity &identity, Descriptor &out)
{
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(const_cast<uint8_t *>(identity.user_sid.data()), &sid)) return false;
    std::wstring text(sid); LocalFree(sid);
    const auto sddl = L"O:" + text + L"D:P(A;;FA;;;" + text + L")";
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
        &out.value, nullptr) != FALSE;
}
bool security(HANDLE handle, const UserSessionIdentity &identity, bool strict)
{
    PSID owner = nullptr; PACL acl = nullptr; Descriptor sd;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &sd.value) != ERROR_SUCCESS || !owner || !acl ||
        !IsValidAcl(acl) || !EqualSid(owner, const_cast<uint8_t *>(identity.user_sid.data()))) return false;
    SECURITY_DESCRIPTOR_CONTROL control{}; DWORD revision = 0;
    if (!GetSecurityDescriptorControl(sd.value, &control, &revision) ||
        (strict && (!(control & SE_DACL_PROTECTED) || acl->AceCount != 1))) return false;
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    constexpr DWORD writes = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
        FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void *raw = nullptr;
        if (!GetAce(acl, i, &raw) || !raw) return false;
        const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
        if ((ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceType != ACCESS_DENIED_ACE_TYPE) ||
            ace->Header.AceSize < offsetof(ACCESS_ALLOWED_ACE, SidStart) + 8) return false;
        PSID sid = const_cast<DWORD *>(&ace->SidStart);
        if (!IsValidSid(sid) || GetLengthSid(sid) > ace->Header.AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart)) return false;
        DWORD mask = ace->Mask; MapGenericMask(&mask, &mapping);
        const bool user = EqualSid(sid, const_cast<uint8_t *>(identity.user_sid.data())) != FALSE;
        if (strict && (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0 ||
            !user || mask != FILE_ALL_ACCESS)) return false;
        if (!strict && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && (mask & writes) &&
            !user && !IsWellKnownSid(sid, WinLocalSystemSid) && !IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return false;
    }
    return true;
}
bool object(HANDLE handle, bool directory)
{
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileInformationByHandle(handle, &info) && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == directory && (directory || info.nNumberOfLinks == 1);
}
fastfs_status_t open_chain(const ManagerRuntimePaths &paths, const UserSessionIdentity &identity,
    bool create, Chain &chain, std::string *error)
{
    if (!current_identity(identity)) return fail(FASTFS_STATUS_ACCESS_DENIED, error, "恢复记录用户/session 或 impersonation 不匹配");
    std::wstring root, expected;
    if (!normalize_manager_mount_path(paths.root, &root) || root != paths.root ||
        paths.sessions_root != root + L"\\sessions" || paths.manager_state_path != root + L"\\manager.json")
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录 runtime 派生路径错误");
    const auto resolved = resolve_manager_journal_runtime_root(&expected, error);
    if (resolved != FASTFS_STATUS_OK) return resolved;
    if (!same_path(root, expected))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "恢复记录必须匹配 Known Folder 或精确隔离根");
    // 祖先逐级 LIST_DIRECTORY + no share-delete；不创建或修复 runtime/任何祖先。
    for (size_t end = 2;;) {
        const auto part = end == 2 ? root.substr(0, 3) : root.substr(0, end);
        Handle current(CreateFileW(part.c_str(), FILE_LIST_DIRECTORY | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (current.value == INVALID_HANDLE_VALUE || !object(current.value, true) ||
            (same_path(part, root) && !security(current.value, identity, false)))
            return fail(FASTFS_STATUS_ACCESS_DENIED, error, "恢复记录 runtime 祖先/owner/ACL 不安全；不修复");
        chain.handles.push_back(current.value); current.value = INVALID_HANDLE_VALUE;
        if (same_path(part, root)) break;
        end = root.find(L'\\', end + 1); if (end == std::wstring::npos) end = root.size();
    }
    const auto directory = root + L"\\" + kDirectory;
    if (create) {
        Descriptor sd;
        if (!descriptor(identity, sd)) return fail(FASTFS_STATUS_IO, error, "恢复记录 ACL 不能构造");
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd.value, FALSE};
        if (!CreateDirectoryW(directory.c_str(), &attributes) && GetLastError() != ERROR_ALREADY_EXISTS)
            return fail(FASTFS_STATUS_IO, error, "恢复记录私有目录创建失败");
    }
    Handle current(CreateFileW(directory.c_str(), FILE_LIST_DIRECTORY | READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (current.value == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        return fail(code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND ? FASTFS_STATUS_NOT_FOUND : FASTFS_STATUS_BUSY,
            error, "恢复记录私有目录缺失或不可打开");
    }
    if (!object(current.value, true) || !security(current.value, identity, true))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "恢复记录目录 owner/protected user-only ACL/reparse 错误");
    chain.handles.push_back(current.value); current.value = INVALID_HANDLE_VALUE;
    return FASTFS_STATUS_OK;
}
fastfs_status_t read_record(const std::wstring &path, const UserSessionIdentity &identity,
    const fastfs_request_key &key, ManagerMountRequestRecord *out, std::string *error,
    size_t available_bytes = kManagerMountRequestRecordMaxBytes, size_t *read_bytes = nullptr)
{
    Handle file(CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (file.value == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        return fail(code == ERROR_FILE_NOT_FOUND ? FASTFS_STATUS_NOT_FOUND : FASTFS_STATUS_BUSY,
            error, "恢复记录未发布或文件不可打开");
    }
    LARGE_INTEGER size{};
    if (!object(file.value, false) || !security(file.value, identity, true))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "恢复记录文件 owner/ACL/reparse/hardlink 错误");
    if (!GetFileSizeEx(file.value, &size) || size.QuadPart < static_cast<LONGLONG>(kHeader + kDigest) ||
        size.QuadPart > static_cast<LONGLONG>(kManagerMountRequestRecordMaxBytes))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录文件长度错误");
    if (static_cast<size_t>(size.QuadPart) > available_bytes)
        return fail(FASTFS_STATUS_BUSY, error, "整表恢复记录总字节超过预算；不交付部分表");
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart)); DWORD count = 0;
    if (!ReadFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size())
        return fail(FASTFS_STATUS_IO, error, "恢复记录未完整读回");
    auto status = decode_manager_mount_request_record(identity, key, bytes, out, error);
    if (status == FASTFS_STATUS_OK) status = record_location(*out, error);
    if (status != FASTFS_STATUS_OK) { *out = {}; return status; }
    if (read_bytes) *read_bytes = bytes.size();
    return FASTFS_STATUS_OK;
}
bool same_record(const ManagerMountRequestRecord &a, const ManagerMountRequestRecord &b)
{
    return a.lease.carrier_binding == b.lease.carrier_binding && a.request_kind == b.request_kind && a.original_payload == b.original_payload && a.lease.path == b.lease.path &&
        a.lease.directory == b.lease.directory && fastfs_runtime_id_equal(&a.lease.mount_id, &b.lease.mount_id) &&
        fastfs_request_key_equal(&a.lease.request_key, &b.lease.request_key);
}
bool lower_hex(const std::wstring &text, fastfs_runtime_id *id)
{
    if (text.size() != 32 || !id) return false;
    fastfs_runtime_id_init(id);
    auto digit = [](wchar_t c) -> int {
        if (c >= L'0' && c <= L'9') return c - L'0';
        if (c >= L'a' && c <= L'f') return c - L'a' + 10;
        return -1;
    };
    for (size_t i = 0; i < 16; ++i) {
        const int hi = digit(text[2 * i]), lo = digit(text[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        id->bytes[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}
bool record_key_from_name(const std::wstring &name, fastfs_request_key *key)
{
    if (!key || name.size() != 71 || name[32] != L'-' || name.substr(65) != L".fmreq") return false;
    fastfs_manager_open_key_init(key);
    return lower_hex(name.substr(0, 32), &key->client_id) &&
        lower_hex(name.substr(33, 32), &key->request_id) && valid_key(*key);
}
// FA06.12：终态处置文件与入账记录同目录，用不同后缀区分；两者共用同一 key 命名。
bool retirement_key_from_name(const std::wstring &name, fastfs_request_key *key)
{
    if (!key || name.size() != 71 || name[32] != L'-' || name.substr(65) != L".fmret") return false;
    fastfs_manager_open_key_init(key);
    return lower_hex(name.substr(0, 32), &key->client_id) &&
        lower_hex(name.substr(33, 32), &key->request_id) && valid_key(*key);
}
// FA06.17：受理事实文件与入账记录同目录，用不同后缀区分；共用同一 key 命名。
bool acceptance_key_from_name(const std::wstring &name, fastfs_request_key *key)
{
    if (!key || name.size() != 70 || name[32] != L'-' || name.substr(65) != L".fmac") return false;
    fastfs_manager_open_key_init(key);
    return lower_hex(name.substr(0, 32), &key->client_id) &&
        lower_hex(name.substr(33, 32), &key->request_id) && valid_key(*key);
}
bool canonical_partial(const std::wstring &name)
{
    fastfs_runtime_id unused;
    return name.size() == 41 && name.rfind(L".partial-", 0) == 0 && lower_hex(name.substr(9), &unused);
}
struct FindHandle final {
    HANDLE value;
    explicit FindHandle(HANDLE h) : value(h) {}
    ~FindHandle() { if (value != INVALID_HANDLE_VALUE) FindClose(value); }
};
}

fastfs_status_t resolve_manager_journal_runtime_root(std::wstring *out, std::string *error)
{
    if (!out) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "journal runtime 输出为空");
    out->clear();
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token);
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "journal runtime 解析不接受 impersonation token");
    }
    if (GetLastError() != ERROR_NO_TOKEN)
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "journal runtime 线程身份不可确认");
    wchar_t buffer[32768]{}; SetLastError(ERROR_SUCCESS);
    const DWORD size = GetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", buffer, 32768);
    const DWORD code = GetLastError();
    if (size != 0 || code != ERROR_ENVVAR_NOT_FOUND) {
        if (size == 0 || size >= 32768 || !normalize_manager_mount_path(std::wstring(buffer, size), out))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "显式测试根为空或不安全；禁止回退");
    } else {
        PWSTR known = nullptr;
        const HRESULT result = SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &known);
        std::wstring anchor;
        const bool ok = SUCCEEDED(result) && known && normalize_manager_mount_path(known, &anchor);
        CoTaskMemFree(known);
        if (!ok) return fail(FASTFS_STATUS_IO, error, "当前用户 Known Folder 不可用");
        *out = anchor + L"\\PlyFS\\runtime";
    }
    if (error) error->clear();
    return FASTFS_STATUS_OK;
}

std::wstring manager_mount_request_record_path(const ManagerRuntimePaths &paths, const fastfs_request_key &key)
{
    if (!valid_key(key)) return {};
    return paths.root + L"\\" + kDirectory + L"\\" + hex(key.client_id) + L"-" + hex(key.request_id) + L".fmreq";
}
fastfs_status_t encode_manager_mount_request_record(const UserSessionIdentity &identity,
    const ManagerMountRequestRecord &record, std::vector<uint8_t> *out, std::string *error)
try {
    if (out) out->clear();
    if (!out || !identity.is_valid() || !validate_record(record) ||
        !carrier_binding_matches(record.lease.carrier_binding, identity.user_sid, record.lease.mount_id, record.lease.path, record.lease.directory))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录 schema/请求/Reserved identity 无效");
    std::vector<uint8_t> binding;
    const bool bound = record.lease.carrier_binding.has_value();
    if (bound && !encode_carrier_binding(*record.lease.carrier_binding, &binding))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录 binding 无效");
    std::string path;
    if (!utf8(record.lease.path, &path)) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录路径编码无效");
    const size_t size = kHeader + (bound ? 4 : 0) + identity.user_sid.size() + path.size() + record.original_payload.size() + binding.size() + kDigest;
    if (size > kManagerMountRequestRecordMaxBytes) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录超过有界大小");
    std::vector<uint8_t> bytes; bytes.reserve(size);
    append(bytes, reinterpret_cast<const uint8_t *>(bound ? kBoundMagic : kMagic), 8);
    number(bytes, bound || record.request_kind == FASTFS_MANAGER_MESSAGE_MOUNT ? 1 : 2);
    number(bytes, size); number(bytes, identity.user_sid.size()); number(bytes, identity.session_id);
    number(bytes, path.size()); number(bytes, record.original_payload.size());
    append(bytes, record.lease.mount_id.bytes, 16);
    append(bytes, record.lease.request_key.client_id.bytes, 16); append(bytes, record.lease.request_key.request_id.bytes, 16);
    number(bytes, record.lease.directory.volume_serial, 8); append(bytes, record.lease.directory.file_id.data(), 16);
    number(bytes, record.request_kind);
    if (bound) number(bytes, binding.size());
    append(bytes, identity.user_sid.data(), identity.user_sid.size());
    append(bytes, reinterpret_cast<const uint8_t *>(path.data()), path.size());
    append(bytes, record.original_payload.data(), record.original_payload.size());
    bytes.insert(bytes.end(), binding.begin(), binding.end());
    uint8_t hash[kDigest]{};
    if (!digest(bytes, bytes.size(), hash)) return fail(FASTFS_STATUS_IO, error, "恢复记录摘要失败");
    append(bytes, hash, kDigest); *out = std::move(bytes);
    if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) out->clear(); if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t decode_manager_mount_request_record(const UserSessionIdentity &identity,
    const fastfs_request_key &key, const std::vector<uint8_t> &bytes,
    ManagerMountRequestRecord *out, std::string *error)
try {
    if (out) *out = {};
    const bool bound = bytes.size() >= 8 && std::memcmp(bytes.data(), kBoundMagic, 8) == 0;
    const size_t header = kHeader + (bound ? 4 : 0);
    const size_t binding_size = bound && bytes.size() >= header ? number(bytes, kHeader) : 0;
    if (!out || !identity.is_valid() || !valid_key(key) || bytes.size() < header + kDigest ||
        bytes.size() > kManagerMountRequestRecordMaxBytes || std::memcmp(bytes.data(), bound ? kBoundMagic : kMagic, 8) ||
        !(bound ? number(bytes, 8) == 1 && binding_size && binding_size <= kCarrierBindingMaxBytes &&
            (number(bytes, 104) == FASTFS_MANAGER_MESSAGE_MOUNT || number(bytes, 104) == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT) :
          ((number(bytes, 8) == 1 && number(bytes, 104) == FASTFS_MANAGER_MESSAGE_MOUNT) ||
           (number(bytes, 8) == 2 && number(bytes, 104) == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT))) ||
        number(bytes, 12) != bytes.size() ||
        number(bytes, 16) != identity.user_sid.size() || number(bytes, 20) != identity.session_id ||
        number(bytes, 24) == 0 || number(bytes, 24) > 32768 ||
        number(bytes, 28) == 0 || number(bytes, 28) > sizeof(fastfs_manager_mount_request) + 65536 ||
        header + number(bytes, 16) + number(bytes, 24) + number(bytes, 28) + binding_size + kDigest != bytes.size())
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录 envelope/schema/身份/长度错误");
    uint8_t hash[kDigest]{};
    if (!digest(bytes, bytes.size() - kDigest, hash)) return fail(FASTFS_STATUS_IO, error, "恢复记录摘要不能验证");
    if (std::memcmp(hash, bytes.data() + bytes.size() - kDigest, kDigest) ||
        std::memcmp(bytes.data() + header, identity.user_sid.data(), identity.user_sid.size()) ||
        std::memcmp(bytes.data() + 48, key.client_id.bytes, 16) || std::memcmp(bytes.data() + 64, key.request_id.bytes, 16))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录摘要/SID/request key 不匹配");
    ManagerMountRequestRecord result; auto &lease = result.lease;
    result.request_kind = static_cast<uint32_t>(number(bytes, 104));
    fastfs_runtime_id_init(&lease.mount_id); std::memcpy(lease.mount_id.bytes, bytes.data() + 32, 16);
    lease.request_key = key; lease.directory.volume_serial = number(bytes, 80, 8);
    std::memcpy(lease.directory.file_id.data(), bytes.data() + 88, 16);
    const size_t path_offset = header + identity.user_sid.size(), payload_offset = path_offset + number(bytes, 24);
    if (!path_text(std::string(reinterpret_cast<const char *>(bytes.data() + path_offset), number(bytes, 24)), &lease.path))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录目录文本不安全");
    result.original_payload.assign(bytes.begin() + payload_offset, bytes.end() - kDigest - binding_size);
    if (bound) {
        CarrierBinding binding;
        if (!decode_carrier_binding(std::vector<uint8_t>(bytes.end() - kDigest - binding_size, bytes.end() - kDigest), &binding))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录 binding/schema 错误");
        lease.carrier_binding = std::move(binding);
    }
    if (!validate_record(result)) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录原始请求与目录身份不一致");
    // 必须与 canonical 编码逐字节相同，不能忽略未知尾部或偷偷修正规范路径后判等。
    std::vector<uint8_t> canonical;
    const auto status = encode_manager_mount_request_record(identity, result, &canonical, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (canonical != bytes) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录非 canonical 字节");
    *out = std::move(result); if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t load_manager_mount_request_record(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const fastfs_request_key &key,
    ManagerMountRequestRecord *out, std::string *error)
try {
    if (out) *out = {};
    if (!out || !valid_key(key)) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录 load 参数错误");
    Chain chain;
    const auto status = open_chain(paths, identity, false, chain, error);
    return status == FASTFS_STATUS_OK ? read_record(manager_mount_request_record_path(paths, key), identity, key, out, error) : status;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t publish_manager_mount_request_record(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const ManagerMountRequestRecord &record,
    ManagerMountRequestRecord *out, bool *replayed, std::string *error)
try {
    if (out) *out = {}; if (replayed) *replayed = false;
    if (!out || !replayed) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录 publish 输出错误");
    std::vector<uint8_t> bytes;
    auto status = encode_manager_mount_request_record(identity, record, &bytes, error);
    if (status != FASTFS_STATUS_OK) return status;
    status = record_location(record, error);
    if (status != FASTFS_STATUS_OK) return status;
    // 从创建到发布全程持有真实目录载体；失败保留目录，不把 caller 自报 snapshot 当证明。
    MountPointLeaseRegistry verified(identity); MountPointLeaseSnapshot observed; bool restored = false;
    status = verified.restore(record.lease, &observed, &restored, error);
    if (status != FASTFS_STATUS_OK) return status;
    Chain chain; status = open_chain(paths, identity, true, chain, error);
    if (status != FASTFS_STATUS_OK) return status;
    const auto final = manager_mount_request_record_path(paths, record.lease.request_key);
    ManagerMountRequestRecord existing;
    auto replay = [&]() -> fastfs_status_t {
        const auto loaded = read_record(final, identity, record.lease.request_key, &existing, error);
        if (loaded != FASTFS_STATUS_OK) return loaded;
        if (!same_record(record, existing)) return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "同 key 的原始请求或目录 identity 已绑定不同事实");
        *out = std::move(existing); *replayed = true; return FASTFS_STATUS_OK;
    };
    status = replay();
    if (status != FASTFS_STATUS_NOT_FOUND) return status;
    fastfs_runtime_id nonce{}; fastfs_runtime_id_init(&nonce);
    if (BCryptGenRandom(nullptr, nonce.bytes, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return fail(FASTFS_STATUS_IO, error, "恢复记录临时 ID 不能生成");
    const auto temporary = paths.root + L"\\" + kDirectory + L"\\.partial-" + hex(nonce);
    Descriptor sd;
    if (!descriptor(identity, sd)) return fail(FASTFS_STATUS_IO, error, "恢复记录文件 ACL 不能构造");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd.value, FALSE};
    DWORD renamed_error = ERROR_SUCCESS;
    {
        Handle file(CreateFileW(temporary.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL, 0,
            &attributes, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr));
        if (file.value == INVALID_HANDLE_VALUE || !object(file.value, false) || !security(file.value, identity, true))
            return fail(FASTFS_STATUS_IO, error, "恢复记录唯一临时文件创建或校验失败");
        DWORD count = 0;
        if (!WriteFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) ||
            count != bytes.size() || !FlushFileBuffers(file.value))
            return fail(FASTFS_STATUS_IO, error, "恢复记录临时文件写入/flush 失败；保留现场");
        const size_t rename_size = offsetof(FILE_RENAME_INFO, FileName) + (final.size() + 1) * sizeof(wchar_t);
        std::vector<uint8_t> storage(rename_size, 0);
        auto *rename = reinterpret_cast<FILE_RENAME_INFO *>(storage.data());
        rename->ReplaceIfExists = FALSE; rename->RootDirectory = nullptr;
        rename->FileNameLength = static_cast<DWORD>(final.size() * sizeof(wchar_t));
        std::memcpy(rename->FileName, final.c_str(), (final.size() + 1) * sizeof(wchar_t));
        if (!SetFileInformationByHandle(file.value, FileRenameInfo, rename, static_cast<DWORD>(storage.size())))
            renamed_error = GetLastError();
    }
    if (renamed_error != ERROR_SUCCESS) {
        if (renamed_error == ERROR_ALREADY_EXISTS || renamed_error == ERROR_FILE_EXISTS) return replay();
        // 另一发布者仍持有未关闭的 final HANDLE 时返回 BUSY；只能同 key 再试，不覆盖。
        return fail(FASTFS_STATUS_BUSY, error, "恢复记录无覆盖发布未完成；保留临时文件与原记录");
    }
    status = read_record(final, identity, record.lease.request_key, out, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (!same_record(record, *out)) { *out = {}; return fail(FASTFS_STATUS_BUSY, error, "发布后重读不一致；保留现场"); }
    if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (replayed) *replayed = false; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t recover_manager_mount_request_record(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const fastfs_request_key &key, MountPointLeaseRegistry &registry,
    ManagerMountRequestRecord *out, bool *replayed, std::string *error)
try {
    if (out) *out = {}; if (replayed) *replayed = false;
    if (!out || !replayed) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "恢复记录 recover 输出错误");
    ManagerMountRequestRecord saved;
    const auto status = load_manager_mount_request_record(paths, identity, key, &saved, error);
    if (status != FASTFS_STATUS_OK) return status;
    MountPointLeaseSnapshot observed;
    const auto restored = registry.restore(saved.lease, &observed, replayed, error);
    if (restored != FASTFS_STATUS_OK) return restored;
    saved.lease = std::move(observed); *out = std::move(saved); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (replayed) *replayed = false; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}

fastfs_status_t recover_all_manager_mount_request_records(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, ManagerMountRequestRecovery *out, std::string *error,
    const ManagerMountRequestRecoveryLimits &limits)
try {
    if (out) *out = {};
    const ManagerMountRequestRecoveryLimits ceiling;
    if (!out || !limits.max_records || limits.max_records > ceiling.max_records ||
        !limits.max_entries || limits.max_entries > ceiling.max_entries ||
        !limits.max_bytes || limits.max_bytes > ceiling.max_bytes)
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "整表恢复输出/有界预算无效");
    Chain chain;
    auto status = open_chain(paths, identity, false, chain, error);
    if (status != FASTFS_STATUS_OK && status != FASTFS_STATUS_NOT_FOUND) return status;
    ManagerMountRequestRecovery recovered;
    if (status == FASTFS_STATUS_OK) {
        // 只枚举 pinned 私有目录的一层；unknown/损坏记录不能被静默当作空表。
        const auto directory = paths.root + L"\\" + kDirectory;
        WIN32_FIND_DATAW entry{};
        FindHandle cursor(FindFirstFileExW((directory + L"\\*").c_str(), FindExInfoBasic,
            &entry, FindExSearchNameMatch, nullptr, 0));
        if (cursor.value == INVALID_HANDLE_VALUE && GetLastError() != ERROR_FILE_NOT_FOUND)
            return fail(FASTFS_STATUS_BUSY, error, "整表恢复目录不能枚举；不交付部分表");
        std::vector<std::pair<std::wstring, fastfs_request_key>> files;
        std::vector<std::pair<std::wstring, fastfs_request_key>> retirements;
        std::vector<std::pair<std::wstring, fastfs_request_key>> acceptances;
        size_t entries = 0;
        if (cursor.value != INVALID_HANDLE_VALUE) do {
            const std::wstring name(entry.cFileName);
            if (name == L"." || name == L"..") continue;
            if (++entries > limits.max_entries)
                return fail(FASTFS_STATUS_BUSY, error, "整表恢复目录项超过预算");
            if (entry.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
                return fail(FASTFS_STATUS_ACCESS_DENIED, error, "整表恢复存在目录/reparse；不递归或跟随");
            if (canonical_partial(name)) continue; // 发布前残留不是受理事实；不读内容、不删除。
            fastfs_request_key key;
            // FA06.12：入账记录与终态处置同目录、不同后缀；未知后缀仍然 fail closed。
            if (record_key_from_name(name, &key)) {
                if (files.size() + retirements.size() + acceptances.size() >= limits.max_records)
                    return fail(FASTFS_STATUS_BUSY, error, "整表恢复 final 条数超过预算");
                files.emplace_back(name, key);
                continue;
            }
            if (retirement_key_from_name(name, &key)) {
                if (files.size() + retirements.size() + acceptances.size() >= limits.max_records)
                    return fail(FASTFS_STATUS_BUSY, error, "整表恢复 final 条数超过预算");
                retirements.emplace_back(name, key);
                continue;
            }
            if (acceptance_key_from_name(name, &key)) {
                if (files.size() + retirements.size() + acceptances.size() >= limits.max_records)
                    return fail(FASTFS_STATUS_BUSY, error, "整表恢复 final 条数超过预算");
                acceptances.emplace_back(name, key);
                continue;
            }
            return fail(FASTFS_STATUS_INVALID_DATA, error, "整表恢复存在未知或非 canonical 文件名");
        } while (FindNextFileW(cursor.value, &entry));
        if (cursor.value != INVALID_HANDLE_VALUE && GetLastError() != ERROR_NO_MORE_FILES)
            return fail(FASTFS_STATUS_BUSY, error, "整表恢复枚举未完整结束");
        std::sort(files.begin(), files.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        std::sort(retirements.begin(), retirements.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        std::sort(acceptances.begin(), acceptances.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        size_t bytes = 0;
        for (const auto &file : files) {
            ManagerMountRequestRecord record;
            size_t size = 0;
            status = read_record(directory + L"\\" + file.first, identity, file.second,
                &record, error, limits.max_bytes - bytes, &size);
            if (status != FASTFS_STATUS_OK) return status;
            bytes += size;
            recovered.records.push_back(std::move(record));
        }
        for (const auto &file : retirements) {
            MountRequestRetirement retirement;
            status = load_manager_mount_retirement(paths, identity, file.second, &retirement, error);
            if (status != FASTFS_STATUS_OK) return status;
            std::vector<uint8_t> canonical;
            status = encode_manager_mount_retirement(identity, retirement, &canonical, error);
            if (status != FASTFS_STATUS_OK) return status;
            if (canonical.size() > limits.max_bytes - bytes)
                return fail(FASTFS_STATUS_BUSY, error, "整表恢复终态处置超过总字节预算");
            bytes += canonical.size();
            recovered.retirements.push_back(std::move(retirement));
        }
        for (const auto &file : acceptances) {
            MountRequestAcceptance acceptance;
            status = load_manager_mount_acceptance(paths, identity, file.second, &acceptance, error);
            if (status != FASTFS_STATUS_OK) return status;
            std::vector<uint8_t> canonical;
            status = encode_manager_mount_acceptance(identity, acceptance, &canonical, error);
            if (status != FASTFS_STATUS_OK) return status;
            if (canonical.size() > limits.max_bytes - bytes)
                return fail(FASTFS_STATUS_BUSY, error, "整表恢复受理事实超过总字节预算");
            bytes += canonical.size();
            recovered.acceptances.push_back(std::move(acceptance));
        }
    }
    // FA06.12：终态处置必须与对应入账记录一致（key/mount/path/identity）；退役的入账记录
    // 不再恢复为占用，但原始请求事实仍然保留，供重放/冲突判定使用。
    std::vector<bool> retired(recovered.records.size(), false);
    for (const auto &retirement : recovered.retirements) {
        bool matched = false;
        for (size_t index = 0; index < recovered.records.size(); ++index) {
            const auto &record = recovered.records[index];
            if (!fastfs_request_key_equal(&record.lease.request_key, &retirement.request_key)) continue;
            matched = true;
            if (!fastfs_runtime_id_equal(&record.lease.mount_id, &retirement.mount_id) ||
                !same_path(record.lease.path, retirement.path) ||
                !(record.lease.directory == retirement.directory) ||
                !(record.lease.carrier_binding == retirement.carrier_binding))
                return fail(FASTFS_STATUS_INVALID_DATA, error, "终态处置与入账记录的 mount/path/identity 不一致");
            retired[index] = true;
            break;
        }
        if (!matched)
            return fail(FASTFS_STATUS_INVALID_DATA, error, "终态处置没有对应的入账记录；不交付部分表");
    }
    // FA06.17：受理事实必须与对应入账记录一致（key/mount/path/identity），否则整表 fail closed。
    for (const auto &acceptance : recovered.acceptances) {
        bool matched = false;
        for (const auto &record : recovered.records) {
            if (!fastfs_request_key_equal(&record.lease.request_key, &acceptance.request_key)) continue;
            matched = true;
            if (!fastfs_runtime_id_equal(&record.lease.mount_id, &acceptance.mount_id) ||
                !same_path(record.lease.path, acceptance.path) ||
                !(record.lease.directory == acceptance.directory) ||
                !(record.lease.carrier_binding == acceptance.carrier_binding)) {
                return fail(FASTFS_STATUS_INVALID_DATA, error,
                    "受理事实与入账记录的 mount/path/identity 不一致");
            }
            break;
        }
        if (!matched) {
            return fail(FASTFS_STATUS_INVALID_DATA, error, "受理事实没有对应的入账记录；不交付部分表");
        }
    }
    // 即使 Released 也不能据用户 journal 自证机器 authority；先拒绝整表，再考虑私有 registry。
    for (const auto &record : recovered.records)
        if (record.lease.carrier_binding)
            return fail(FASTFS_STATUS_ACCESS_DENIED, error, "v2 carrier bootstrap 尚未接线；不交付部分表");
    // 所有 final 先完整校验；任何 restore 失败都销毁私有 registry/pins，不泄漏部分占用。
    recovered.leases = std::make_unique<MountPointLeaseRegistry>(identity, limits.max_records);
    for (size_t index = 0; index < recovered.records.size(); ++index) {
        if (retired[index]) continue; // 已退役：不再恢复为占用。
        auto &record = recovered.records[index];
        MountPointLeaseSnapshot observed;
        bool replayed = false;
        status = recovered.leases->restore(record.lease, &observed, &replayed, error);
        if (status != FASTFS_STATUS_OK) return status;
        if (replayed) return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "整表恢复存在重复 identity/key，不合并不同记录");
        record.lease = std::move(observed);
    }
    *out = std::move(recovered);
    if (error) error->clear();
    return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}

// FA06.12：终态处置记录。与入账记录同目录、同链路与 ACL 规则，不同 magic 与后缀。
std::wstring manager_mount_retirement_path(const ManagerRuntimePaths &paths,
                                            const fastfs_request_key &key)
{
    if (!valid_key(key)) return {};
    return paths.root + L"\\" + kDirectory + L"\\" + hex(key.client_id) + L"-" + hex(key.request_id) + L".fmret";
}
fastfs_status_t encode_manager_mount_retirement(const UserSessionIdentity &identity,
    const MountRequestRetirement &retirement, std::vector<uint8_t> *out, std::string *error)
try {
    if (out) out->clear();
    if (!out || !identity.is_valid() || !validate_retirement(retirement) ||
        !carrier_binding_matches(retirement.carrier_binding, identity.user_sid, retirement.mount_id, retirement.path, retirement.directory))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置 schema/释放证明/identity 无效");
    const bool bound = retirement.carrier_binding.has_value();
    std::vector<uint8_t> binding;
    if (bound && !encode_carrier_binding(*retirement.carrier_binding, &binding))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置 binding 无效");
    std::string path;
    if (!utf8(retirement.path, &path)) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置路径编码无效");
    const size_t size = kHeader + (bound ? 4 : 0) + identity.user_sid.size() + path.size() + binding.size() + kDigest;
    if (size > kManagerMountRetirementMaxBytes) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置超过有界大小");
    std::vector<uint8_t> bytes; bytes.reserve(size);
    append(bytes, reinterpret_cast<const uint8_t *>(bound ? kBoundRetirementMagic : kRetirementMagic), 8);
    number(bytes, 1);
    number(bytes, size); number(bytes, identity.user_sid.size()); number(bytes, identity.session_id);
    number(bytes, path.size()); number(bytes, proof_mask(retirement.proof));
    append(bytes, retirement.mount_id.bytes, 16);
    append(bytes, retirement.request_key.client_id.bytes, 16); append(bytes, retirement.request_key.request_id.bytes, 16);
    number(bytes, retirement.directory.volume_serial, 8); append(bytes, retirement.directory.file_id.data(), 16);
    number(bytes, static_cast<uint64_t>(retirement.disposition));
    if (bound) number(bytes, binding.size());
    append(bytes, identity.user_sid.data(), identity.user_sid.size());
    append(bytes, reinterpret_cast<const uint8_t *>(path.data()), path.size());
    bytes.insert(bytes.end(), binding.begin(), binding.end());
    uint8_t hash[kDigest]{};
    if (!digest(bytes, bytes.size(), hash)) return fail(FASTFS_STATUS_IO, error, "终态处置摘要失败");
    append(bytes, hash, kDigest); *out = std::move(bytes);
    if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) out->clear(); if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t decode_manager_mount_retirement(const UserSessionIdentity &identity,
    const fastfs_request_key &key, const std::vector<uint8_t> &bytes,
    MountRequestRetirement *out, std::string *error)
try {
    if (out) *out = {};
    const bool bound = bytes.size() >= 8 && std::memcmp(bytes.data(), kBoundRetirementMagic, 8) == 0;
    const size_t header = kHeader + (bound ? 4 : 0);
    const size_t binding_size = bound && bytes.size() >= header ? number(bytes, kHeader) : 0;
    if (!out || !identity.is_valid() || !valid_key(key) || bytes.size() < header + kDigest ||
        bytes.size() > kManagerMountRetirementMaxBytes || std::memcmp(bytes.data(), bound ? kBoundRetirementMagic : kRetirementMagic, 8) ||
        (bound && (!binding_size || binding_size > kCarrierBindingMaxBytes)) ||
        number(bytes, 8) != 1 || number(bytes, 12) != bytes.size() ||
        number(bytes, 16) != identity.user_sid.size() || number(bytes, 20) != identity.session_id ||
        number(bytes, 24) == 0 || number(bytes, 24) > 32768 ||
        number(bytes, 28) != kRetirementProofMask ||
        number(bytes, 104) != static_cast<uint64_t>(MountRequestTerminalDisposition::Released) ||
        header + number(bytes, 16) + number(bytes, 24) + binding_size + kDigest != bytes.size())
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置 envelope/schema/身份/长度错误");
    uint8_t hash[kDigest]{};
    if (!digest(bytes, bytes.size() - kDigest, hash)) return fail(FASTFS_STATUS_IO, error, "终态处置摘要不能验证");
    if (std::memcmp(hash, bytes.data() + bytes.size() - kDigest, kDigest) ||
        std::memcmp(bytes.data() + header, identity.user_sid.data(), identity.user_sid.size()) ||
        std::memcmp(bytes.data() + 48, key.client_id.bytes, 16) || std::memcmp(bytes.data() + 64, key.request_id.bytes, 16))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置摘要/SID/request key 不匹配");
    MountRequestRetirement result;
    result.request_key = key;
    fastfs_runtime_id_init(&result.mount_id); std::memcpy(result.mount_id.bytes, bytes.data() + 32, 16);
    result.directory.volume_serial = number(bytes, 80, 8);
    std::memcpy(result.directory.file_id.data(), bytes.data() + 88, 16);
    result.disposition = MountRequestTerminalDisposition::Released;
    result.proof = proof_from_mask(static_cast<uint32_t>(number(bytes, 28)));
    const size_t path_offset = header + identity.user_sid.size();
    if (!path_text(std::string(reinterpret_cast<const char *>(bytes.data() + path_offset), number(bytes, 24)), &result.path))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置目录文本不安全");
    if (bound) {
        CarrierBinding binding;
        if (!decode_carrier_binding(std::vector<uint8_t>(bytes.end() - kDigest - binding_size, bytes.end() - kDigest), &binding))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置 binding/schema 错误");
        result.carrier_binding = std::move(binding);
    }
    if (!validate_retirement(result)) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置与目录身份不一致");
    // 必须与 canonical 编码逐字节相同；不忽略未知尾部，也不修正规范路径后判等。
    std::vector<uint8_t> canonical;
    const auto status = encode_manager_mount_retirement(identity, result, &canonical, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (canonical != bytes) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置非 canonical 字节");
    *out = std::move(result); if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t load_manager_mount_retirement(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const fastfs_request_key &key,
    MountRequestRetirement *out, std::string *error)
try {
    if (out) *out = {};
    if (!out) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置 load 输出错误");
    const auto final = manager_mount_retirement_path(paths, key);
    if (final.empty()) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置 key 无效");
    Handle file(CreateFileW(final.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (file.value == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        return fail(code == ERROR_FILE_NOT_FOUND ? FASTFS_STATUS_NOT_FOUND : FASTFS_STATUS_BUSY,
            error, "终态处置未发布或文件不可打开");
    }
    LARGE_INTEGER size{};
    if (!object(file.value, false) || !security(file.value, identity, true))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "终态处置文件 owner/ACL/reparse/hardlink 错误");
    if (!GetFileSizeEx(file.value, &size) || size.QuadPart < static_cast<LONGLONG>(kHeader + kDigest) ||
        size.QuadPart > static_cast<LONGLONG>(kManagerMountRetirementMaxBytes))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置文件长度错误");
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart)); DWORD count = 0;
    if (!ReadFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size())
        return fail(FASTFS_STATUS_IO, error, "终态处置未完整读回");
    return decode_manager_mount_retirement(identity, key, bytes, out, error);
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}
fastfs_status_t publish_manager_mount_retirement(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const MountRequestRetirement &retirement,
    MountRequestRetirement *out, bool *replayed, std::string *error)
try {
    if (out) *out = {}; if (replayed) *replayed = false;
    if (!out || !replayed) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "终态处置 publish 输出错误");
    std::vector<uint8_t> bytes;
    auto status = encode_manager_mount_retirement(identity, retirement, &bytes, error);
    if (status != FASTFS_STATUS_OK) return status;
    // 发布前重新确认目录仍是被释放的那一个：只相信现场，不接受调用方自报 identity。
    MountPointLeaseSnapshot probe; probe.mount_id = retirement.mount_id;
    probe.request_key = retirement.request_key; probe.path = retirement.path;
    probe.directory = retirement.directory; probe.state = MountPointLeaseState::Reserved;
    probe.carrier_binding = retirement.carrier_binding;
    MountPointLeaseRegistry verified(identity); MountPointLeaseSnapshot observed; bool restored = false;
    status = verified.restore(probe, &observed, &restored, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (!same_path(observed.path, retirement.path) || !(observed.directory == retirement.directory))
        return fail(FASTFS_STATUS_BUSY, error, "终态处置目录 identity 与现场不一致");
    Chain chain; status = open_chain(paths, identity, true, chain, error);
    if (status != FASTFS_STATUS_OK) return status;
    const auto final = manager_mount_retirement_path(paths, retirement.request_key);
    auto replay = [&]() -> fastfs_status_t {
        const auto loaded = load_manager_mount_retirement(paths, identity, retirement.request_key, out, error);
        if (loaded != FASTFS_STATUS_OK) return loaded;
        if (!same_retirement(retirement, *out)) return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "同 key 的终态处置已绑定不同事实");
        *replayed = true; return FASTFS_STATUS_OK;
    };
    status = replay();
    if (status != FASTFS_STATUS_NOT_FOUND) return status;
    fastfs_runtime_id nonce{}; fastfs_runtime_id_init(&nonce);
    if (BCryptGenRandom(nullptr, nonce.bytes, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return fail(FASTFS_STATUS_IO, error, "终态处置临时 ID 不能生成");
    const auto temporary = paths.root + L"\\" + kDirectory + L"\\.partial-" + hex(nonce);
    Descriptor sd;
    if (!descriptor(identity, sd)) return fail(FASTFS_STATUS_IO, error, "终态处置文件 ACL 不能构造");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd.value, FALSE};
    DWORD renamed_error = ERROR_SUCCESS;
    {
        Handle file(CreateFileW(temporary.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL, 0,
            &attributes, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr));
        if (file.value == INVALID_HANDLE_VALUE || !object(file.value, false) || !security(file.value, identity, true))
            return fail(FASTFS_STATUS_IO, error, "终态处置唯一临时文件创建或校验失败");
        DWORD count = 0;
        if (!WriteFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) ||
            count != bytes.size() || !FlushFileBuffers(file.value))
            return fail(FASTFS_STATUS_IO, error, "终态处置临时文件写入/flush 失败；保留现场");
        const size_t rename_size = offsetof(FILE_RENAME_INFO, FileName) + (final.size() + 1) * sizeof(wchar_t);
        std::vector<uint8_t> storage(rename_size, 0);
        auto *rename = reinterpret_cast<FILE_RENAME_INFO *>(storage.data());
        rename->ReplaceIfExists = FALSE; rename->RootDirectory = nullptr;
        rename->FileNameLength = static_cast<DWORD>(final.size() * sizeof(wchar_t));
        std::memcpy(rename->FileName, final.c_str(), (final.size() + 1) * sizeof(wchar_t));
        if (!SetFileInformationByHandle(file.value, FileRenameInfo, rename, static_cast<DWORD>(storage.size())))
            renamed_error = GetLastError();
    }
    if (renamed_error != ERROR_SUCCESS) {
        if (renamed_error == ERROR_ALREADY_EXISTS || renamed_error == ERROR_FILE_EXISTS) return replay();
        return fail(FASTFS_STATUS_BUSY, error, "终态处置无覆盖发布未完成；保留临时文件与原记录");
    }
    status = load_manager_mount_retirement(paths, identity, retirement.request_key, out, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (replayed) *replayed = false; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}
// FA06.17：受理事实（acceptance）。
//
// 与入账记录（`.fmreq`）、终态处置（`.fmret`）同目录、不同 magic 与文件后缀（`.fmac`），
// 同样走私有目录的 pinned 链、只创建无覆盖的 immutable 文件、读回时校验 owner/ACL/reparse。
//
// 受理事实记录"Service 对这次请求给了什么答复"：受理（含 Service 分配的 revision 与
// 当时的 epoch），或明确拒绝（Service 侧确认从未创建 operation）。它是终态决策腿的
// 准入期 revision 基线：内存态丢失后（Manager 重启）仍可比对 revision。
namespace {
// FA06.17：受理事实的语义校验。Accepted 必须带 revision；Rejected 不得声称受理过。
bool validate_acceptance(const MountRequestAcceptance &acceptance)
{
    if (!valid_key(acceptance.request_key)) return false;
    if (!fastfs_runtime_id_is_valid(&acceptance.mount_id) ||
        fastfs_runtime_id_is_zero(&acceptance.mount_id)) {
        return false;
    }
    if (acceptance.path.empty() || acceptance.directory.volume_serial == 0) return false;
    if (acceptance.service_epoch == 0) return false;
    if (acceptance.disposition == MountRequestAcceptanceDisposition::Accepted) {
        return acceptance.accepted_revision != 0;
    }
    if (acceptance.disposition == MountRequestAcceptanceDisposition::Rejected) {
        return acceptance.accepted_revision == 0;
    }
    return false;
}

bool same_acceptance(const MountRequestAcceptance &a, const MountRequestAcceptance &b)
{
    return a.carrier_binding == b.carrier_binding && fastfs_request_key_equal(&a.request_key, &b.request_key) &&
        fastfs_runtime_id_equal(&a.mount_id, &b.mount_id) && same_path(a.path, b.path) &&
        a.directory == b.directory && a.disposition == b.disposition &&
        a.accepted_revision == b.accepted_revision && a.service_epoch == b.service_epoch;
}
} // namespace

std::wstring manager_mount_acceptance_path(const ManagerRuntimePaths &paths,
                                           const fastfs_request_key &key)
{
    if (!valid_key(key)) return {};
    return paths.root + L"\\" + kDirectory + L"\\" + hex(key.client_id) + L"-" +
        hex(key.request_id) + L".fmac";
}

fastfs_status_t encode_manager_mount_acceptance(const UserSessionIdentity &identity,
    const MountRequestAcceptance &acceptance, std::vector<uint8_t> *out, std::string *error)
try {
    if (out) out->clear();
    if (!out || !identity.is_valid() || !validate_acceptance(acceptance) ||
        !carrier_binding_matches(acceptance.carrier_binding, identity.user_sid, acceptance.mount_id, acceptance.path, acceptance.directory))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实 schema/身份无效");
    const bool bound = acceptance.carrier_binding.has_value();
    std::vector<uint8_t> binding;
    if (bound && !encode_carrier_binding(*acceptance.carrier_binding, &binding))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实 binding 无效");
    std::string path;
    if (!utf8(acceptance.path, &path))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实路径编码无效");
    const size_t size = kAcceptanceHeader + (bound ? 4 : 0) + identity.user_sid.size() + path.size() + binding.size() + kDigest;
    if (size > kManagerMountAcceptanceMaxBytes)
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实超过有界大小");
    std::vector<uint8_t> bytes; bytes.reserve(size);
    append(bytes, reinterpret_cast<const uint8_t *>(bound ? kBoundAcceptanceMagic : kAcceptanceMagic), 8);
    number(bytes, 1);
    number(bytes, size); number(bytes, identity.user_sid.size()); number(bytes, identity.session_id);
    number(bytes, path.size()); number(bytes, static_cast<uint64_t>(acceptance.disposition));
    append(bytes, acceptance.mount_id.bytes, 16);
    append(bytes, acceptance.request_key.client_id.bytes, 16);
    append(bytes, acceptance.request_key.request_id.bytes, 16);
    number(bytes, acceptance.directory.volume_serial, 8);
    append(bytes, acceptance.directory.file_id.data(), 16);
    number(bytes, acceptance.accepted_revision, 8);
    number(bytes, acceptance.service_epoch, 8);
    if (bound) number(bytes, binding.size());
    append(bytes, identity.user_sid.data(), identity.user_sid.size());
    append(bytes, reinterpret_cast<const uint8_t *>(path.data()), path.size());
    bytes.insert(bytes.end(), binding.begin(), binding.end());
    uint8_t hash[kDigest]{};
    if (!digest(bytes, bytes.size(), hash)) return fail(FASTFS_STATUS_IO, error, "受理事实摘要失败");
    append(bytes, hash, kDigest); *out = std::move(bytes);
    if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) out->clear(); if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}

fastfs_status_t decode_manager_mount_acceptance(const UserSessionIdentity &identity,
    const fastfs_request_key &key, const std::vector<uint8_t> &bytes,
    MountRequestAcceptance *out, std::string *error)
try {
    if (out) *out = {};
    const bool bound = bytes.size() >= 8 && std::memcmp(bytes.data(), kBoundAcceptanceMagic, 8) == 0;
    const size_t header = kAcceptanceHeader + (bound ? 4 : 0);
    const size_t binding_size = bound && bytes.size() >= header ? number(bytes, kAcceptanceHeader) : 0;
    if (!out || !identity.is_valid() || !valid_key(key) ||
        bytes.size() < header + kDigest ||
        bytes.size() > kManagerMountAcceptanceMaxBytes ||
        std::memcmp(bytes.data(), bound ? kBoundAcceptanceMagic : kAcceptanceMagic, 8) || number(bytes, 8) != 1 ||
        (bound && (!binding_size || binding_size > kCarrierBindingMaxBytes)) ||
        number(bytes, 12) != bytes.size() ||
        number(bytes, 16) != identity.user_sid.size() || number(bytes, 20) != identity.session_id ||
        number(bytes, 24) == 0 || number(bytes, 24) > 32768 ||
        number(bytes, 112, 8) == 0 ||
        header + number(bytes, 16) + number(bytes, 24) + binding_size + kDigest != bytes.size()) {
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实 envelope/schema/身份/长度错误");
    }
    uint8_t hash[kDigest]{};
    if (!digest(bytes, bytes.size() - kDigest, hash))
        return fail(FASTFS_STATUS_IO, error, "受理事实摘要不能验证");
    if (std::memcmp(hash, bytes.data() + bytes.size() - kDigest, kDigest) ||
        std::memcmp(bytes.data() + header, identity.user_sid.data(),
            identity.user_sid.size()) ||
        std::memcmp(bytes.data() + 48, key.client_id.bytes, 16) ||
        std::memcmp(bytes.data() + 64, key.request_id.bytes, 16)) {
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实摘要/SID/request key 不匹配");
    }
    MountRequestAcceptance result;
    result.request_key = key;
    fastfs_runtime_id_init(&result.mount_id);
    std::memcpy(result.mount_id.bytes, bytes.data() + 32, 16);
    result.directory.volume_serial = number(bytes, 80, 8);
    std::memcpy(result.directory.file_id.data(), bytes.data() + 88, 16);
    result.disposition = static_cast<MountRequestAcceptanceDisposition>(number(bytes, 28));
    result.accepted_revision = number(bytes, 104, 8);
    result.service_epoch = number(bytes, 112, 8);
    const size_t path_offset = header + identity.user_sid.size();
    if (!path_text(std::string(reinterpret_cast<const char *>(bytes.data() + path_offset),
            number(bytes, 24)), &result.path)) {
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实目录文本不安全");
    }
    if (bound) {
        CarrierBinding binding;
        if (!decode_carrier_binding(std::vector<uint8_t>(bytes.end() - kDigest - binding_size, bytes.end() - kDigest), &binding))
            return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实 binding/schema 错误");
        result.carrier_binding = std::move(binding);
    }
    // revision 的有无由 disposition 决定：Accepted 必须带 revision，Rejected 必须没有。
    if (!validate_acceptance(result))
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实语义无效");
    // 必须与 canonical 编码逐字节相同；不忽略未知尾部，也不修正规范路径后判等。
    std::vector<uint8_t> canonical;
    const auto status = encode_manager_mount_acceptance(identity, result, &canonical, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (canonical != bytes)
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实不是 canonical 编码");
    *out = std::move(result);
    if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}

fastfs_status_t load_manager_mount_acceptance(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const fastfs_request_key &key,
    MountRequestAcceptance *out, std::string *error)
try {
    if (out) *out = {};
    if (!out) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实 load 输出错误");
    const auto final = manager_mount_acceptance_path(paths, key);
    if (final.empty()) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实 key 无效");
    Handle file(CreateFileW(final.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (file.value == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        // 私有目录尚未建立时也是"未发布"，不是异常。
        return fail(code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND
                ? FASTFS_STATUS_NOT_FOUND : FASTFS_STATUS_BUSY,
            error, "受理事实未发布或文件不可打开");
    }
    LARGE_INTEGER size{};
    if (!object(file.value, false) || !security(file.value, identity, true))
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "受理事实文件 owner/ACL/reparse/hardlink 错误");
    if (!GetFileSizeEx(file.value, &size) ||
        size.QuadPart < static_cast<LONGLONG>(kAcceptanceHeader + kDigest) ||
        size.QuadPart > static_cast<LONGLONG>(kManagerMountAcceptanceMaxBytes)) {
        return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实文件长度错误");
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart)); DWORD count = 0;
    if (!ReadFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) ||
        count != bytes.size()) {
        return fail(FASTFS_STATUS_IO, error, "受理事实未完整读回");
    }
    return decode_manager_mount_acceptance(identity, key, bytes, out, error);
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (error) error->clear(); return FASTFS_STATUS_OUT_OF_MEMORY;
}

fastfs_status_t publish_manager_mount_acceptance(const ManagerRuntimePaths &paths,
    const UserSessionIdentity &identity, const MountRequestAcceptance &acceptance,
    MountRequestAcceptance *out, bool *replayed, std::string *error)
try {
    if (out) *out = {}; if (replayed) *replayed = false;
    if (!out || !replayed) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实 publish 输出错误");
    std::vector<uint8_t> bytes;
    auto status = encode_manager_mount_acceptance(identity, acceptance, &bytes, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (acceptance.carrier_binding)
        return fail(FASTFS_STATUS_ACCESS_DENIED, error, "v2 受理事实发布需独立 bootstrap/Service 接线");
    const auto final = manager_mount_acceptance_path(paths, acceptance.request_key);
    if (final.empty()) return fail(FASTFS_STATUS_INVALID_ARGUMENT, error, "受理事实 key 无效");
    auto replay = [&]() -> fastfs_status_t {
        const auto loaded = load_manager_mount_acceptance(paths, identity, acceptance.request_key,
            out, error);
        if (loaded != FASTFS_STATUS_OK) return loaded;
        if (!same_acceptance(acceptance, *out))
            return fail(FASTFS_STATUS_ALREADY_EXISTS, error, "同 key 的受理事实已绑定不同事实");
        *replayed = true; return FASTFS_STATUS_OK;
    };
    status = replay();
    if (status != FASTFS_STATUS_NOT_FOUND) return status;
    Chain chain; status = open_chain(paths, identity, true, chain, error);
    if (status != FASTFS_STATUS_OK) return status;
    fastfs_runtime_id nonce{}; fastfs_runtime_id_init(&nonce);
    if (BCryptGenRandom(nullptr, nonce.bytes, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return fail(FASTFS_STATUS_IO, error, "受理事实临时 ID 不能生成");
    const auto temporary = paths.root + L"\\" + kDirectory + L"\\.partial-" + hex(nonce);
    Descriptor sd;
    if (!descriptor(identity, sd)) return fail(FASTFS_STATUS_IO, error, "受理事实文件 ACL 不能构造");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd.value, FALSE};
    DWORD renamed_error = ERROR_SUCCESS;
    {
        Handle file(CreateFileW(temporary.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL, 0,
            &attributes, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr));
        if (file.value == INVALID_HANDLE_VALUE || !object(file.value, false) ||
            !security(file.value, identity, true)) {
            return fail(FASTFS_STATUS_IO, error, "受理事实唯一临时文件创建或校验失败");
        }
        DWORD count = 0;
        if (!WriteFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) ||
            count != bytes.size() || !FlushFileBuffers(file.value)) {
            return fail(FASTFS_STATUS_IO, error, "受理事实临时文件写入/flush 失败；保留现场");
        }
        const size_t rename_size = offsetof(FILE_RENAME_INFO, FileName) + (final.size() + 1) * sizeof(wchar_t);
        std::vector<uint8_t> storage(rename_size, 0);
        auto *rename = reinterpret_cast<FILE_RENAME_INFO *>(storage.data());
        rename->ReplaceIfExists = FALSE; rename->RootDirectory = nullptr;
        rename->FileNameLength = static_cast<DWORD>(final.size() * sizeof(wchar_t));
        std::memcpy(rename->FileName, final.c_str(), (final.size() + 1) * sizeof(wchar_t));
        if (!SetFileInformationByHandle(file.value, FileRenameInfo, rename,
                static_cast<DWORD>(storage.size()))) {
            renamed_error = GetLastError();
        }
    }
    if (renamed_error != ERROR_SUCCESS) {
        if (renamed_error == ERROR_ALREADY_EXISTS || renamed_error == ERROR_FILE_EXISTS) {
            return replay();
        }
        return fail(FASTFS_STATUS_BUSY, error, "受理事实无覆盖发布未完成；保留临时文件与原记录");
    }
    status = load_manager_mount_acceptance(paths, identity, acceptance.request_key, out, error);
    if (status != FASTFS_STATUS_OK) return status;
    if (error) error->clear(); return FASTFS_STATUS_OK;
} catch (const std::bad_alloc &) {
    if (out) *out = {}; if (replayed) *replayed = false; if (error) error->clear();
    return FASTFS_STATUS_OUT_OF_MEMORY;
}


}
