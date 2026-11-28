#include "runtime/service/service_host.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/persistent_mount_worker_plan.h"
#include "runtime/service/machine_shared_view_attach.h"
#include "runtime/service/machine_shared_view_claim.h"
#include "runtime/service/service_security.h"
#include "runtime/service/service_pipe_security.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/resources/shared_content_store/service_store_client.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"

#include <aclapi.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cwchar>
#include <memory>
#include <string>
#include <vector>

namespace {

namespace sc = fastfs::shared_content_store;
namespace fs = fastfs::service;

unsigned g_passed = 0;
unsigned g_failed = 0;

void check(const char *name, bool passed)
{
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    if (passed) ++g_passed;
    else ++g_failed;
}

void make_id(fastfs_runtime_id *id, uint8_t seed)
{
    fastfs_runtime_id_init(id);
    for (size_t index = 0; index != sizeof(id->bytes); ++index)
        id->bytes[index] = static_cast<uint8_t>(seed + index + 1);
}

bool make_directory(const std::wstring &path)
{
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
        GetLastError() == ERROR_ALREADY_EXISTS;
}

bool wide_to_utf8(const std::wstring &value, std::string *out)
{
    if (out == nullptr || value.empty() ||
        value.find(L'\0') != std::wstring::npos) return false;
    const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                             value.data(),
                                             static_cast<int>(value.size()),
                                             nullptr, 0, nullptr, nullptr);
    if (required <= 0) return false;
    std::string converted(static_cast<size_t>(required), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), converted.data(),
                            required, nullptr, nullptr) != required)
        return false;
    out->swap(converted);
    return true;
}

std::wstring unique_root()
{
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring root(temp, length);
    if (!root.empty() && root.back() == L'\\') root.pop_back();
    root += L"\\f127-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    return root;
}

bool current_user_sid(std::vector<uint8_t> *sid)
{
    if (sid == nullptr) return false;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE)
        return false;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    std::vector<uint8_t> bytes(required);
    const bool queried = required != 0 &&
        GetTokenInformation(token, TokenUser, bytes.data(), required,
                            &required) != FALSE;
    CloseHandle(token);
    if (!queried) return false;
    const PSID user = reinterpret_cast<TOKEN_USER *>(bytes.data())->User.Sid;
    if (!IsValidSid(user)) return false;
    sid->resize(GetLengthSid(user));
    return CopySid(static_cast<DWORD>(sid->size()), sid->data(), user) != FALSE;
}

bool set_service_parent_acl(const std::wstring &path,
                            const std::vector<uint8_t> &broker_sid)
{
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> administrators(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD administrators_size = static_cast<DWORD>(administrators.size());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(),
                            &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                            administrators.data(), &administrators_size) ||
        broker_sid.empty()) return false;
    system.resize(system_size);
    administrators.resize(administrators_size);
    PSID principals[] = {system.data(), administrators.data(),
                         const_cast<uint8_t *>(broker_sid.data())};
    std::vector<EXPLICIT_ACCESSW> entries(3);
    for (size_t index = 0; index != entries.size(); ++index) {
        entries[index].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    PACL acl = nullptr;
    if (SetEntriesInAclW(static_cast<ULONG>(entries.size()), entries.data(),
                         nullptr, &acl) != ERROR_SUCCESS ||
        acl == nullptr) return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}

bool open_peer_impersonation_token(
    DWORD peer_pid, HANDLE *token, std::vector<uint8_t> *user_sid)
{
    if (token == nullptr || user_sid == nullptr || peer_pid == 0) return false;
    *token = nullptr;
    user_sid->clear();
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                 peer_pid);
    if (process == nullptr) return false;
    HANDLE primary = nullptr;
    const bool opened = OpenProcessToken(
        process, TOKEN_QUERY | TOKEN_DUPLICATE, &primary) != FALSE;
    CloseHandle(process);
    if (!opened) return false;

    DWORD required = 0;
    GetTokenInformation(primary, TokenUser, nullptr, 0, &required);
    std::vector<uint8_t> token_user(required);
    const bool queried = required != 0 &&
        GetTokenInformation(primary, TokenUser, token_user.data(), required,
                            &required) != FALSE;
    if (!queried) {
        CloseHandle(primary);
        return false;
    }
    const PSID sid = reinterpret_cast<TOKEN_USER *>(token_user.data())->User.Sid;
    if (!IsValidSid(sid)) {
        CloseHandle(primary);
        return false;
    }
    user_sid->resize(GetLengthSid(sid));
    if (CopySid(static_cast<DWORD>(user_sid->size()), user_sid->data(), sid) ==
        FALSE) {
        user_sid->clear();
        CloseHandle(primary);
        return false;
    }
    const BOOL duplicated = DuplicateTokenEx(
        primary, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
        SecurityImpersonation, TokenImpersonation, token);
    CloseHandle(primary);
    if (duplicated == FALSE) {
        *token = nullptr;
        user_sid->clear();
        return false;
    }
    return true;
}

bool set_shared_view_acl(const std::wstring &path,
                         const std::vector<uint8_t> &owner_sid,
                         const std::vector<uint8_t> &participant_sid,
                         bool allow_participant)
{
    if (path.empty() || owner_sid.empty()) return false;
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> administrators(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD administrators_size = static_cast<DWORD>(administrators.size());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(),
                            &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                            administrators.data(), &administrators_size)) {
        return false;
    }
    system.resize(system_size);
    administrators.resize(administrators_size);

    std::vector<PSID> principals = {
        system.data(), administrators.data(),
        const_cast<uint8_t *>(owner_sid.data())};
    std::vector<EXPLICIT_ACCESSW> entries(principals.size());
    for (size_t index = 0; index != entries.size(); ++index) {
        entries[index].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    if (!participant_sid.empty()) {
        EXPLICIT_ACCESSW participant{};
        participant.grfAccessPermissions = allow_participant
            ? (FILE_GENERIC_READ | FILE_TRAVERSE)
            : FILE_ALL_ACCESS;
        participant.grfAccessMode = allow_participant
            ? SET_ACCESS : DENY_ACCESS;
        participant.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        participant.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        participant.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        participant.Trustee.ptstrName = reinterpret_cast<LPWSTR>(
            const_cast<uint8_t *>(participant_sid.data()));
        entries.push_back(participant);
    }

    PACL acl = nullptr;
    const DWORD acl_result = SetEntriesInAclW(
        static_cast<ULONG>(entries.size()), entries.data(), nullptr, &acl);
    if (acl_result != ERROR_SUCCESS || acl == nullptr) return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}

bool publish_raw_object(sc::Store *store,
                        const fastfs_runtime_id &domain,
                        sc::ObjectDescriptor *descriptor,
                        sc::BuildKey *published_key,
                        std::string *error)
{
    if (store == nullptr || descriptor == nullptr || published_key == nullptr)
        return false;
    sc::BuildKey key;
    key.cache_domain_id = domain;
    key.object_domain = sc::ObjectDomain::RawFile;
    key.producer = "fa10.share127/pin-dispatch";
    key.reader_compat_version = 1;
    key.source_identity = {0x12, 0x7f, 0x27, 0xa1};
    key.logical_selector = "shared-base/image.dwarfs";
    for (size_t index = 0; index != key.options_digest.size(); ++index)
        key.options_digest[index] = static_cast<uint8_t>(0x20 + index);
    const char bytes[] = "shared-base-dispatch-object";
    key.logical_size = sizeof(bytes) - 1;
    std::unique_ptr<sc::Publisher> publisher;
    if (store->begin_publish(key, &publisher, error) != FASTFS_STATUS_OK ||
        publisher == nullptr ||
        publisher->write(bytes, sizeof(bytes) - 1, error) != FASTFS_STATUS_OK ||
        publisher->finish(descriptor, error) != FASTFS_STATUS_OK ||
        descriptor->object_domain != sc::ObjectDomain::RawFile ||
        !fastfs_runtime_id_equal(&descriptor->cache_domain_id, &domain) ||
        store->verify_object(*descriptor, nullptr, error) != FASTFS_STATUS_OK)
        return false;
    *published_key = key;
    return descriptor->valid(error);
}

bool probe_service_sibling_replace(const std::wstring &service_root,
                                   const wchar_t *tag)
{
    const std::wstring suffix = tag == nullptr ? L"default" : tag;
    const std::wstring temporary = service_root + L"\\share127-probe-" +
        suffix + L".tmp";
    const std::wstring target = service_root + L"\\share127-probe-" +
        suffix + L".dat";
    HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        std::printf("  SHARE-127 sibling probe create win32=%lu\n",
                    static_cast<unsigned long>(GetLastError()));
        return false;
    }
    const char byte = 'x';
    DWORD written = 0;
    const bool wrote = WriteFile(file, &byte, 1, &written, nullptr) != FALSE &&
        written == 1 && FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    const BOOL moved = wrote && MoveFileExW(
        temporary.c_str(), target.c_str(),
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    const DWORD move_error = moved == FALSE ? GetLastError() : ERROR_SUCCESS;
    if (moved != FALSE) DeleteFileW(target.c_str());
    else DeleteFileW(temporary.c_str());
    if (moved == FALSE) {
        std::printf("  SHARE-127 sibling probe move win32=%lu\n",
                    static_cast<unsigned long>(move_error));
    }
    return moved != FALSE;
}

bool make_request_key(fastfs_request_key *key, uint8_t seed)
{
    if (key == nullptr) return false;
    std::memset(key, 0, sizeof(*key));
    key->struct_size = static_cast<uint32_t>(sizeof(*key));
    key->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key->client_id, seed);
    make_id(&key->request_id, static_cast<uint8_t>(seed + 0x20));
    return fastfs_request_key_is_valid(key) != FALSE;
}

bool seed_shared_worker_operation(
    fs::PersistentMountCatalog *catalog,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &sid,
    const sc::ObjectDescriptor &descriptor,
    const std::wstring &mount_point,
    const fastfs::service::PeerIdentity &peer,
    uint8_t identity_seed,
    fs::PersistentMountOperationRecord *out,
    std::string *error,
    uint64_t service_epoch = 1)
{
    if (catalog == nullptr || out == nullptr || sid.empty() ||
        service_epoch == 0 ||
        !peer.is_valid()) return false;
    fs::PersistentMountDefinition definition;
    make_id(&definition.mount_id, identity_seed);
    definition.revision = 1;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
        FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    definition.required_capabilities = FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    definition.maximum_recovery_attempts = 3;
    definition.shared_base_section = true;
    definition.shared_cache_domain_id = descriptor.cache_domain_id;
    make_id(&definition.shared_view_id,
            static_cast<uint8_t>(identity_seed + 0x20));
    make_id(&definition.shared_generation_id,
            static_cast<uint8_t>(identity_seed + 0x40));
    if (fastfs_runtime_id_equal(&definition.shared_view_id,
                                &definition.shared_generation_id) ||
        !wide_to_utf8(mount_point, &definition.mount_point)) return false;
    if (!sc::encode_object_descriptor(descriptor,
                                      &definition.shared_object_descriptor,
                                      error)) return false;

    fs::PersistentMountOperationJournal journal(*catalog);
    fs::PersistentMountOperationRecord accepted;
    if (journal.accept(service_epoch, request_key, sid, definition, 0,
                       &accepted, error) !=
            fs::PersistentMountOperationJournalResult::Created)
        return false;

    fs::PersistentMountOperationRecoveryEvidence evidence;
    evidence.current_service_epoch = service_epoch;
    evidence.worker = fs::PersistentMountOperationWorkerObservation::None;
    evidence.catalog = fs::PersistentMountOperationCatalogObservation::
        AtExpectedRevision;
    fs::PersistentMountOperationRecord armed;
    std::wstring worker_plan_path;
    const std::string control_pipe =
        "\\\\.\\pipe\\fastfs-mount-0123456789abcdef0123456789abcdef";
    if (journal.arm_launch_with_worker_plan(
            service_epoch, request_key, sid, accepted.record_revision, evidence,
            control_pipe, &worker_plan_path, &armed, error) !=
            fs::PersistentMountOperationJournalResult::Updated ||
        worker_plan_path.empty()) return false;

    if (journal.record_worker_identity(
            service_epoch, request_key, armed.record_revision, peer.process_id,
            peer.process_creation_time, out, error) !=
            fs::PersistentMountOperationJournalResult::Updated)
        return false;
    return out->phase == fs::PersistentMountOperationPhase::WorkerIdentified &&
        out->owner_disposition ==
            fs::PersistentMountOwnerDisposition::OwnerPinRequired;
}

sc::OwnerPinPeerIdentity owner_pin_identity(
    const fastfs::service::PeerIdentity &peer)
{
    sc::OwnerPinPeerIdentity result;
    result.user_sid = peer.user_sid;
    result.logon_sid = peer.logon_sid;
    result.logon_session_high = peer.logon_session.HighPart;
    result.logon_session_low = peer.logon_session.LowPart;
    result.session_id = peer.session_id;
    result.integrity_rid = peer.integrity_rid;
    result.process_id = peer.process_id;
    result.process_creation_time = peer.process_creation_time;
    result.image_path = peer.image_path;
    return result;
}

bool capture_regular_directory_identity(const std::wstring &path,
                                        uint32_t *volume_serial,
                                        uint64_t *file_id)
{
    if (volume_serial == nullptr || file_id == nullptr) return false;
    HANDLE directory = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool valid = GetFileInformationByHandle(directory, &info) != FALSE &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        info.dwVolumeSerialNumber != 0 &&
        (info.nFileIndexHigh != 0 || info.nFileIndexLow != 0);
    CloseHandle(directory);
    if (!valid) return false;
    *volume_serial = info.dwVolumeSerialNumber;
    *file_id = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
               info.nFileIndexLow;
    return *file_id != 0;
}

/*
 * SHARE-164 只在手工验收中使用的双用户协调 wire。它不是 Service public
 * protocol：broker 只把隔离 test pipe、opaque identity 和已编码 descriptor
 * 交给真实第二用户进程，真正的 Worker registration/PIN/section 请求仍走
 * ServiceHost 的 FastFS.Test.* pipe。
 */
constexpr uint32_t kShare164Magic = UINT32_C(0x34363153);
constexpr uint32_t kShare164Version = 1;
constexpr size_t kShare164PipeChars = 160;
constexpr size_t kShare164DescriptorCapacity = 4096;
constexpr wchar_t kShare164PipePrefix[] =
    L"\\\\.\\pipe\\fastfs-fa10-share164-";

enum : uint32_t {
    kShare164ActionPinDenied = 1,
    kShare164ActionPinAllowSection = 2,
    kShare164ActionQuit = 3
};

struct Share164Hello final {
    uint32_t magic = kShare164Magic;
    uint32_t version = kShare164Version;
};

struct Share164Setup final {
    uint32_t magic = kShare164Magic;
    uint32_t version = kShare164Version;
    uint32_t status = FASTFS_STATUS_OK;
    uint32_t descriptor_size = 0;
    fastfs_worker_id worker_id{};
    fastfs_runtime_id cache_domain_id{};
    fastfs_runtime_id mount_id{};
    fastfs_runtime_id view_id{};
    fastfs_runtime_id generation_id{};
    fastfs_runtime_id pin_request_id{};
    fastfs_runtime_id unpin_request_id{};
    uint64_t grant_revision = 0;
    wchar_t service_pipe[kShare164PipeChars]{};
    uint8_t descriptor[kShare164DescriptorCapacity]{};
};

struct Share164Registration final {
    uint32_t magic = kShare164Magic;
    uint32_t version = kShare164Version;
    uint32_t status = FASTFS_STATUS_INTERNAL;
    uint32_t reserved = 0;
    fastfs_runtime_id registration_token{};
};

struct Share164Command final {
    uint32_t magic = kShare164Magic;
    uint32_t version = kShare164Version;
    uint32_t action = 0;
    uint32_t reserved = 0;
};

struct Share164Result final {
    uint32_t magic = kShare164Magic;
    uint32_t version = kShare164Version;
    uint32_t action = 0;
    uint32_t pin_status = FASTFS_STATUS_INTERNAL;
    uint32_t section_status = FASTFS_STATUS_INTERNAL;
    uint32_t close_status = FASTFS_STATUS_INTERNAL;
    uint32_t unpin_status = FASTFS_STATUS_INTERNAL;
    uint32_t section_open = 0;
};

bool share164_pipe_name_is_valid(const std::wstring &name)
{
    const size_t prefix_size = std::wcslen(kShare164PipePrefix);
    if (name.size() <= prefix_size ||
        name.size() > prefix_size + 70 ||
        name.compare(0, prefix_size, kShare164PipePrefix) != 0) {
        return false;
    }
    for (size_t index = prefix_size; index != name.size(); ++index) {
        const wchar_t value = name[index];
        if (!((value >= L'0' && value <= L'9') ||
              (value >= L'a' && value <= L'z') ||
              (value >= L'A' && value <= L'Z') || value == L'-')) {
            return false;
        }
    }
    return true;
}

bool share164_service_pipe_name_is_valid(const std::wstring &name)
{
    const std::wstring prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (name.size() <= prefix.size() ||
        name.size() > prefix.size() + 100 ||
        name.compare(0, prefix.size(), prefix) != 0) return false;
    for (size_t index = prefix.size(); index != name.size(); ++index) {
        const wchar_t value = name[index];
        if (!((value >= L'0' && value <= L'9') ||
              (value >= L'a' && value <= L'z') ||
              (value >= L'A' && value <= L'Z') || value == L'-')) {
            return false;
        }
    }
    return true;
}

bool share164_transfer(HANDLE pipe, void *buffer, DWORD size, bool write)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) return false;
    OVERLAPPED overlapped{};
    overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (overlapped.hEvent == nullptr) return false;
    DWORD transferred = 0;
    const BOOL immediate = write
        ? WriteFile(pipe, buffer, size, &transferred, &overlapped)
        : ReadFile(pipe, buffer, size, &transferred, &overlapped);
    bool completed = immediate != FALSE;
    if (!completed) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_IO_PENDING) {
            completed = WaitForSingleObject(overlapped.hEvent, 120000) ==
                WAIT_OBJECT_0 &&
                GetOverlappedResult(pipe, &overlapped, &transferred, FALSE) !=
                    FALSE;
            if (!completed) CancelIoEx(pipe, &overlapped);
        }
    }
    CloseHandle(overlapped.hEvent);
    return completed && transferred == size;
}

template <typename T>
bool share164_send(HANDLE pipe, const T &value)
{
    return share164_transfer(pipe, const_cast<T *>(&value), sizeof(value), true);
}

template <typename T>
bool share164_receive(HANDLE pipe, T *value)
{
    return value != nullptr && share164_transfer(pipe, value, sizeof(*value), false);
}

bool share164_transfer_sync(HANDLE pipe, void *buffer, DWORD size, bool write)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) return false;
    DWORD transferred = 0;
    const BOOL result = write
        ? WriteFile(pipe, buffer, size, &transferred, nullptr)
        : ReadFile(pipe, buffer, size, &transferred, nullptr);
    return result != FALSE && transferred == size;
}

template <typename T>
bool share164_send_sync(HANDLE pipe, const T &value)
{
    return share164_transfer_sync(
        pipe, const_cast<T *>(&value), sizeof(value), true);
}

template <typename T>
bool share164_receive_sync(HANDLE pipe, T *value)
{
    return value != nullptr && share164_transfer_sync(
        pipe, value, sizeof(*value), false);
}

HANDLE share164_create_server(const std::wstring &name)
{
    if (!share164_pipe_name_is_valid(name)) return INVALID_HANDLE_VALUE;
    fs::ServicePipeSecurityDescriptor security;
    if (!security.build()) return INVALID_HANDLE_VALUE;
    return CreateNamedPipeW(
        name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
            FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1, 16384, 16384, 1000, security.attributes());
}

bool share164_accept(HANDLE pipe)
{
    if (pipe == INVALID_HANDLE_VALUE || pipe == nullptr) return false;
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;
    OVERLAPPED overlapped{};
    overlapped.hEvent = event;
    const BOOL immediate = ConnectNamedPipe(pipe, &overlapped);
    bool connected = immediate != FALSE;
    if (!connected) {
        const DWORD detail = GetLastError();
        if (detail == ERROR_PIPE_CONNECTED) {
            connected = true;
        } else if (detail == ERROR_IO_PENDING) {
            DWORD transferred = 0;
            connected = WaitForSingleObject(event, 120000) == WAIT_OBJECT_0 &&
                GetOverlappedResult(pipe, &overlapped, &transferred, FALSE) !=
                    FALSE;
            if (!connected) CancelIoEx(pipe, &overlapped);
        }
    }
    CloseHandle(event);
    return connected;
}

HANDLE share164_connect(const std::wstring &name)
{
    if (!share164_pipe_name_is_valid(name) ||
        !WaitNamedPipeW(name.c_str(), 120000)) return INVALID_HANDLE_VALUE;
    return CreateFileW(
        name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
        nullptr);
}

bool share164_setup_is_valid(const Share164Setup &setup)
{
    size_t pipe_length = 0;
    while (pipe_length != kShare164PipeChars &&
           setup.service_pipe[pipe_length] != L'\0') ++pipe_length;
    return setup.magic == kShare164Magic &&
        setup.version == kShare164Version &&
        setup.status == FASTFS_STATUS_OK && setup.descriptor_size != 0 &&
        setup.descriptor_size <= kShare164DescriptorCapacity &&
        pipe_length != 0 && pipe_length != kShare164PipeChars &&
        share164_service_pipe_name_is_valid(
            std::wstring(setup.service_pipe, pipe_length)) &&
        fastfs_runtime_id_is_valid(&setup.worker_id) &&
        fastfs_runtime_id_is_valid(&setup.cache_domain_id) &&
        fastfs_runtime_id_is_valid(&setup.mount_id) &&
        fastfs_runtime_id_is_valid(&setup.view_id) &&
        fastfs_runtime_id_is_valid(&setup.generation_id) &&
        fastfs_runtime_id_is_valid(&setup.pin_request_id) &&
        fastfs_runtime_id_is_valid(&setup.unpin_request_id) &&
        setup.grant_revision != 0;
}

bool share164_fill_setup(const std::wstring &service_pipe,
                         const fastfs::worker::MountWorkerPlan &plan,
                         const sc::ObjectDescriptor &descriptor,
                         uint64_t grant_revision,
                         Share164Setup *setup)
{
    if (setup == nullptr || service_pipe.size() >= kShare164PipeChars ||
        grant_revision == 0) return false;
    std::vector<uint8_t> encoded;
    if (!sc::encode_object_descriptor(descriptor, &encoded, nullptr) ||
        encoded.empty() || encoded.size() > kShare164DescriptorCapacity) {
        return false;
    }
    *setup = Share164Setup{};
    setup->worker_id = plan.worker_id;
    setup->cache_domain_id = plan.shared_cache_domain_id;
    setup->mount_id = plan.mount_id;
    setup->view_id = plan.shared_view_id;
    setup->generation_id = plan.shared_generation_id;
    setup->pin_request_id = plan.shared_pin_request_id;
    setup->unpin_request_id = plan.shared_unpin_request_id;
    setup->grant_revision = grant_revision;
    std::wmemcpy(setup->service_pipe, service_pipe.data(), service_pipe.size());
    setup->service_pipe[service_pipe.size()] = L'\0';
    setup->descriptor_size = static_cast<uint32_t>(encoded.size());
    std::memcpy(setup->descriptor, encoded.data(), encoded.size());
    return share164_setup_is_valid(*setup);
}

int run_share164_client(const std::wstring &coordination_pipe)
{
    HANDLE coordination = share164_connect(coordination_pipe);
    if (coordination == INVALID_HANDLE_VALUE) {
        std::printf("SHARE-164 client cannot connect coordination pipe\n");
        return 2;
    }

    const char hello = 'R';
    const bool hello_sent = share164_transfer_sync(
        coordination, const_cast<char *>(&hello), 1, true);
    Share164Setup setup;
    const bool setup_received = hello_sent &&
        share164_receive_sync(coordination, &setup) && share164_setup_is_valid(setup);
    check("SHARE-164 真实第二用户收到隔离 Active grant setup", setup_received);
    if (!setup_received) {
        CloseHandle(coordination);
        return 1;
    }

    sc::ObjectDescriptor descriptor;
    const bool descriptor_ready = sc::decode_object_descriptor(
        setup.descriptor, setup.descriptor_size, &descriptor, nullptr);
    check("SHARE-164 第二用户解码 immutable RawFile descriptor", descriptor_ready);
    if (!descriptor_ready) {
        CloseHandle(coordination);
        return 1;
    }

    std::wstring service_pipe(setup.service_pipe);
    sc::ServiceStoreClientOptions options;
    options.service_pipe_name = service_pipe;
    options.client_id = setup.worker_id;
    options.cache_domain_id = setup.cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t client_status = FASTFS_STATUS_INTERNAL;
    std::string error;
    std::unique_ptr<sc::ServiceStoreClient> client = sc::ServiceStoreClient::open(
        options, &client_status, &error);
    Share164Registration registration;
    registration.status = static_cast<uint32_t>(client == nullptr
        ? client_status : FASTFS_STATUS_OK);
    if (client != nullptr)
        registration.registration_token = client->identity().registration_token;
    const bool registration_sent = share164_send_sync(coordination, registration);
    check("SHARE-164 第二用户 Worker registration 通过真实 Service pipe",
          registration_sent && client != nullptr &&
              client_status == FASTFS_STATUS_OK &&
              !fastfs_runtime_id_is_zero(&registration.registration_token));
    if (!registration_sent || client == nullptr ||
        client_status != FASTFS_STATUS_OK) {
        CloseHandle(coordination);
        return 1;
    }

    bool client_ok = true;
    for (;;) {
        Share164Command command;
        if (!share164_receive_sync(coordination, &command) ||
            command.magic != kShare164Magic ||
            command.version != kShare164Version) {
            client_ok = false;
            break;
        }
        Share164Result result;
        result.action = command.action;
        if (command.action == kShare164ActionPinDenied) {
            sc::ServiceStorePinResult pin;
            const bool rpc = client->pin_view(
                setup.view_id, setup.generation_id, setup.pin_request_id,
                setup.unpin_request_id, setup.mount_id, descriptor, &pin,
                &error);
            result.pin_status = static_cast<uint32_t>(rpc
                ? pin.status : FASTFS_STATUS_INTERNAL);
            result.section_status = FASTFS_STATUS_INTERNAL;
            result.close_status = FASTFS_STATUS_INTERNAL;
            result.unpin_status = FASTFS_STATUS_INTERNAL;
            result.section_open = 0;
        } else if (command.action == kShare164ActionPinAllowSection) {
            sc::ServiceStorePinResult pin;
            const bool pin_rpc = client->pin_view(
                setup.view_id, setup.generation_id, setup.pin_request_id,
                setup.unpin_request_id, setup.mount_id, descriptor, &pin,
                &error);
            result.pin_status = static_cast<uint32_t>(pin_rpc
                ? pin.status : FASTFS_STATUS_INTERNAL);
            if (pin_rpc && pin.status == FASTFS_STATUS_OK) {
                {
                    sc::ServiceStoreSectionResult section;
                    const bool section_rpc = client->open_section(
                        setup.view_id, setup.generation_id, &section, &error);
                    result.section_status = static_cast<uint32_t>(section_rpc
                        ? section.status : FASTFS_STATUS_INTERNAL);
                    result.section_open = section_rpc &&
                        section.status == FASTFS_STATUS_OK &&
                        section.section != INVALID_HANDLE_VALUE &&
                        section.section != nullptr &&
                        section.descriptor == descriptor;
                }
                fastfs_status_t close_status = FASTFS_STATUS_INTERNAL;
                const bool close_rpc = client->close_section(
                    setup.view_id, setup.generation_id, &close_status, &error);
                result.close_status = static_cast<uint32_t>(close_rpc
                    ? close_status : FASTFS_STATUS_INTERNAL);
                fastfs_status_t unpin_status = FASTFS_STATUS_INTERNAL;
                const bool unpin_rpc = client->unpin_view(
                    setup.view_id, pin.lease, &unpin_status, &error);
                result.unpin_status = static_cast<uint32_t>(unpin_rpc
                    ? unpin_status : FASTFS_STATUS_INTERNAL);
            }
        } else if (command.action == kShare164ActionQuit) {
            result.pin_status = FASTFS_STATUS_OK;
            result.section_status = FASTFS_STATUS_OK;
            result.close_status = FASTFS_STATUS_OK;
            result.unpin_status = FASTFS_STATUS_OK;
            client_ok = share164_send_sync(coordination, result);
            break;
        } else {
            client_ok = false;
            break;
        }
        if (!share164_send_sync(coordination, result)) {
            client_ok = false;
            break;
        }
    }
    CloseHandle(coordination);
    return client_ok ? 0 : 1;
}

int run_share164_broker(const std::wstring &coordination_pipe)
{
    if (!share164_pipe_name_is_valid(coordination_pipe)) {
        std::printf("SHARE-164 invalid coordination pipe\n");
        return 2;
    }
    const std::wstring root = unique_root() + L"-share164";
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring machine_parent = service_root + L"\\share164-machine";
    const std::wstring mount_point = root + L"\\shared-view";
    const std::wstring service_pipe = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"share164-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());

    std::vector<uint8_t> owner_sid;
    const bool roots_ready = !root.empty() && current_user_sid(&owner_sid) &&
        make_directory(root) && make_directory(fastfs_root) &&
        make_directory(service_root) && set_service_parent_acl(service_root, owner_sid) &&
        make_directory(machine_parent) && set_service_parent_acl(machine_parent, owner_sid) &&
        make_directory(mount_point);
    check("SHARE-164 broker 创建隔离 Service/machine/view 根", roots_ready);
    if (!roots_ready) return 1;

    std::string error;
    check("SHARE-164 broker 设置隔离 ProgramData 根",
          fs::configure_test_program_data_root(root, &error));
    fs::ServiceHost host(service_pipe);
    const bool configured =
        host.configure_test_machine_store_parent(machine_parent, &error) &&
        host.configure_test_persistent_mount_catalog_broker_sid(owner_sid,
                                                                 &error) &&
        host.configure_test_skip_persistent_worker_recovery(&error);
    check("SHARE-164 broker 只使用隔离 Service/store/catalog", configured);
    const bool started = configured && host.start();
    check("SHARE-164 broker 启动隔离 ServiceHost", started);
    if (!started) {
        host.stop();
        return 1;
    }

    HANDLE coordination = share164_create_server(coordination_pipe);
    check("SHARE-164 创建 Authenticated Users 协调 pipe", coordination != INVALID_HANDLE_VALUE);
    if (coordination == INVALID_HANDLE_VALUE) {
        host.stop();
        return 1;
    }
    std::printf("SHARE164_BROKER_READY=%ls\n", coordination_pipe.c_str());
    std::fflush(stdout);
    const bool connected = share164_accept(coordination);
    check("SHARE-164 第二用户连接协调 pipe", connected);
    if (!connected) {
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    char hello = 0;
    fs::PeerIdentity peer;
    HANDLE peer_token = nullptr;
    DWORD capture_error = ERROR_SUCCESS;
    const char *capture_stage = nullptr;
    const bool peer_ready = share164_transfer(
        coordination, &hello, 1, false) && hello == 'R' &&
        capture_named_pipe_client_identity_and_token(
            coordination, &peer, &peer_token, &capture_error, &capture_stage);
    if (peer_token != nullptr) CloseHandle(peer_token);
    fs::PeerIdentity owner;
    const bool owner_ready = fs::capture_current_process_identity(&owner);
    const bool different_sid = peer_ready && owner_ready &&
        !peer.user_sid.empty() && !owner.user_sid.empty() &&
        EqualSid(peer.user_sid.data(), owner.user_sid.data()) == FALSE;
    if (!peer_ready || !different_sid) {
        std::printf("SHARE164_PEER_DIAG capture=%lu stage=%s peer_pid=%lu peer_sid_bytes=%zu owner_sid_bytes=%zu\n",
                    static_cast<unsigned long>(capture_error),
                    capture_stage == nullptr ? "none" : capture_stage,
                    static_cast<unsigned long>(peer.process_id),
                    peer.user_sid.size(), owner.user_sid.size());
    }
    check("SHARE-164 协调 pipe 捕获不同 User SID 的真实 peer", peer_ready && different_sid);
    if (!peer_ready || !different_sid) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    const bool view_acl_allow = set_shared_view_acl(
        mount_point, owner_sid, peer.user_sid, true);
    check("SHARE-164 初始 view-root 只授予第二用户只读 ACL", view_acl_allow);
    if (!view_acl_allow) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    sc::MachineStoreRoot machine_root;
    std::unique_ptr<sc::Store> store;
    sc::ObjectDescriptor descriptor;
    sc::BuildKey published_key;
    const bool store_ready =
        sc::open_machine_store_root(machine_parent, owner_sid.data(),
                                    &machine_root, &error) &&
        (store = sc::Store::open(machine_root.path, machine_root.domain_id,
                                 nullptr, &error)) != nullptr &&
        publish_raw_object(store.get(), machine_root.domain_id, &descriptor,
                           &published_key, &error);
    check("SHARE-164 发布隔离 machine Store immutable RawFile", store_ready);
    if (!store_ready) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    fs::PersistentMountCatalog catalog(catalog_root);
    const bool catalog_ready = catalog.initialize(owner_sid, &error);
    check("SHARE-164 初始化隔离 operation/grant catalog", catalog_ready);
    if (!catalog_ready) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    fastfs_request_key request_key;
    fs::PersistentMountOperationRecord operation;
    const bool operation_ready = make_request_key(&request_key, 0x14) &&
        seed_shared_worker_operation(&catalog, request_key, owner_sid,
                                     descriptor, mount_point, peer, 0x64,
                                     &operation, &error, host.service_epoch());
    if (!operation_ready)
        std::printf("SHARE164_OPERATION_DIAG=%s epoch=%llu\n",
                    error.c_str(),
                    static_cast<unsigned long long>(host.service_epoch()));
    check("SHARE-164 为真实 peer 准备 durable shared Worker operation", operation_ready);
    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    const bool plan_ready = operation_ready &&
        fs::build_persistent_mount_worker_plan(operation, &plan, &plan_status,
                                               &error) &&
        plan_status == FASTFS_STATUS_OK && plan.shared_base_section &&
        plan.worker_id.bytes[0] != 0;
    check("SHARE-164 durable operation 可重建 shared Worker plan", plan_ready);
    if (!plan_ready) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    fs::MachineSharedGrantRegistry grant_registry(catalog);
    fs::MachineSharedGrantV1 grant;
    make_id(&grant.grant_id, 0xe4);
    grant.state = fs::MachineSharedGrantState::Prepared;
    grant.mount_id = plan.mount_id;
    grant.view_id = plan.shared_view_id;
    grant.generation_id = plan.shared_generation_id;
    grant.cache_domain_id = plan.shared_cache_domain_id;
    const bool root_identity_ready = capture_regular_directory_identity(
        mount_point, &grant.view_root_volume_serial, &grant.view_root_file_id);
    const bool descriptor_ready = sc::encode_object_descriptor(
        descriptor, &grant.canonical_object_descriptor, &error);
    uint64_t prepared_revision = 0;
    const bool prepared = root_identity_ready && descriptor_ready &&
        grant_registry.save_next_revision(grant, 0, &prepared_revision, &error) ==
            FASTFS_STATUS_OK;
    grant.revision = prepared_revision;
    grant.state = fs::MachineSharedGrantState::Active;
    uint64_t active_revision = 0;
    const bool active = prepared &&
        grant_registry.save_next_revision(grant, prepared_revision,
                                          &active_revision, &error) ==
            FASTFS_STATUS_OK;
    grant.revision = active_revision;
    check("SHARE-164 隔离 registry 仅经 Prepared → Active 发布 grant", active &&
          active_revision == prepared_revision + 1);
    if (!active) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    fastfs_runtime_id owner_client_id;
    make_id(&owner_client_id, 0x82);
    sc::ServiceStoreClientOptions owner_options;
    owner_options.service_pipe_name = service_pipe;
    owner_options.client_id = owner_client_id;
    owner_options.cache_domain_id = machine_root.domain_id;
    owner_options.timeout_ms = 5000;
    fastfs_status_t owner_client_status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<sc::ServiceStoreClient> owner_client =
        sc::ServiceStoreClient::open(
            owner_options, &owner_client_status, &error);
    check("SHARE-164 owner-side Service registration 建立 authority seed",
          owner_client != nullptr && owner_client_status == FASTFS_STATUS_OK);
    if (owner_client == nullptr || owner_client_status != FASTFS_STATUS_OK) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    fastfs_runtime_id owner_reserve_request;
    make_id(&owner_reserve_request, 0x92);
    sc::ServiceStoreReserveResult owner_reserve;
    const bool owner_reserved = owner_client->reserve(
        published_key, owner_reserve_request, &owner_reserve, &error) &&
        owner_reserve.status == FASTFS_STATUS_OK;
    check("SHARE-164 owner-side reserve 绑定 machine domain", owner_reserved);
    sc::ServiceStoreBuilderLeaseResult owner_builder;
    const bool owner_builder_ready = owner_reserved && owner_client->acquire_builder(
        owner_reserve.reservation_id, published_key, owner_reserve_request,
        1000, 600000, &owner_builder, &error) &&
        owner_builder.status == FASTFS_STATUS_OK && owner_builder.lease.valid();
    check("SHARE-164 owner-side acquire builder", owner_builder_ready);
    sc::ServiceStoreOperationResult owner_commit;
    const bool owner_indexed = owner_builder_ready && owner_client->commit(
        owner_builder.lease, published_key, 1001, descriptor,
        &owner_commit, &error) && owner_commit.status == FASTFS_STATUS_OK;
    check("SHARE-164 owner-side commit canonical descriptor to authority index",
          owner_indexed);
    if (!owner_indexed) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    Share164Setup setup;
    const bool setup_ready = share164_fill_setup(
        service_pipe, plan, descriptor, active_revision, &setup);
    check("SHARE-164 向真实 peer 发送 opaque Worker/view/descriptor setup",
          setup_ready && share164_send(coordination, setup));
    if (!setup_ready) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    Share164Registration registration;
    const bool registration_received = share164_receive(coordination, &registration);
    check("SHARE-164 收到第二用户 registration token（仅用于证据，不回显）",
          registration_received && registration.status == FASTFS_STATUS_OK &&
              !fastfs_runtime_id_is_zero(&registration.registration_token));
    if (!registration_received || registration.status != FASTFS_STATUS_OK) {
        DisconnectNamedPipe(coordination);
        CloseHandle(coordination);
        host.stop();
        return 1;
    }

    const bool denied_acl = set_shared_view_acl(
        mount_point, owner_sid, peer.user_sid, false);
    check("SHARE-164 先撤销第二用户 view-root 访问 ACL", denied_acl);
    Share164Command command;
    command.action = kShare164ActionPinDenied;
    const bool denied_sent = denied_acl && share164_send(coordination, command);
    Share164Result denied_result;
    const bool denied_received = denied_sent && share164_receive(
        coordination, &denied_result);
    check("SHARE-164 ACL deny 使真实第二用户 PIN fail closed",
          denied_received && denied_result.action == kShare164ActionPinDenied &&
              denied_result.pin_status == FASTFS_STATUS_ACCESS_DENIED);

    const bool allowed_acl = set_shared_view_acl(
        mount_point, owner_sid, peer.user_sid, true);
    check("SHARE-164 恢复第二用户只读 view-root ACL", allowed_acl);
    command = Share164Command{};
    command.action = kShare164ActionPinAllowSection;
    const bool allowed_sent = allowed_acl && share164_send(coordination, command);
    Share164Result allowed_result;
    const bool allowed_received = allowed_sent && share164_receive(
        coordination, &allowed_result);
    if (allowed_received)
        std::printf("SHARE164_ALLOW_DIAG pin=%u section=%u close=%u unpin=%u open=%u\n",
                    allowed_result.pin_status, allowed_result.section_status,
                    allowed_result.close_status, allowed_result.unpin_status,
                    allowed_result.section_open);
    check("SHARE-164 ACL allow 完成真实第二用户 PIN → section",
          allowed_received && allowed_result.action == kShare164ActionPinAllowSection &&
              allowed_result.pin_status == FASTFS_STATUS_OK &&
              allowed_result.section_status == FASTFS_STATUS_OK &&
              allowed_result.section_open != 0);
    check("SHARE-164 section close 后真实第二用户完成 UNPIN",
          allowed_received && allowed_result.close_status == FASTFS_STATUS_OK &&
              allowed_result.unpin_status == FASTFS_STATUS_OK);

    command = Share164Command{};
    command.action = kShare164ActionQuit;
    const bool quit_sent = share164_send(coordination, command);
    Share164Result quit_result;
    const bool quit_received = quit_sent && share164_receive(coordination, &quit_result);
    check("SHARE-164 真实 peer 正常结束且不保留 Service pipe", quit_received &&
          quit_result.action == kShare164ActionQuit);

    owner_client.reset();
    set_shared_view_acl(mount_point, owner_sid, {}, true);
    DisconnectNamedPipe(coordination);
    CloseHandle(coordination);
    host.stop();
    const bool result = g_failed == 0;
    std::printf("==== FA10 SHARE-164 cross-user shared PIN/section ACL: %s (%u/%u) ====\n",
                result ? "PASS" : "FAIL", g_passed,
                g_passed + g_failed);
    return result ? 0 : 1;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc == 3 && std::strcmp(argv[1], "--two-user-broker") == 0) {
        return run_share164_broker(
            std::wstring(argv[2], argv[2] + std::strlen(argv[2])));
    }
    if (argc == 3 && std::strcmp(argv[1], "--two-user-client") == 0) {
        return run_share164_client(
            std::wstring(argv[2], argv[2] + std::strlen(argv[2])));
    }
    DWORD peer_pid = 0;
    if (argc != 1) {
        if (argc != 3 || std::strcmp(argv[1], "--peer-pid") != 0) {
            std::printf("usage: test_fastfs_service_shared_pin_dispatch.exe "
                        "[--peer-pid <second-user-pid>]\n"
                        "       test_fastfs_service_shared_pin_dispatch.exe "
                        "--two-user-broker <coordination-pipe>\n"
                        "       test_fastfs_service_shared_pin_dispatch.exe "
                        "--two-user-client <coordination-pipe>\n");
            return 2;
        }
        char *end = nullptr;
        const unsigned long parsed = std::strtoul(argv[2], &end, 10);
        if (end == argv[2] || *end != '\0' || parsed == 0 ||
            parsed > 0xffffffffUL) {
            std::printf("invalid peer pid\n");
            return 2;
        }
        peer_pid = static_cast<DWORD>(parsed);
    }

    std::vector<uint8_t> sid;
    const std::wstring root = unique_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring machine_parent = service_root + L"\\share127-machine";
    const std::wstring mount_point = root + L"\\mount";
    const std::wstring second_mount_point = root + L"\\mount-second";
    const std::wstring pipe = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"share127-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());

    const bool roots_ready = !root.empty() && current_user_sid(&sid) &&
        make_directory(root) && make_directory(fastfs_root) &&
        make_directory(service_root) && set_service_parent_acl(service_root, sid) &&
        make_directory(machine_parent) && make_directory(mount_point) &&
        make_directory(second_mount_point) &&
        set_service_parent_acl(machine_parent, sid);
    check("SHARE-127 创建隔离 ProgramData/catalog/machine Store 根", roots_ready);
    if (!roots_ready) return 1;
    std::string error;
    check("SHARE-127 显式设置隔离 ProgramData 根",
          fs::configure_test_program_data_root(root, &error));

    fs::PeerIdentity peer;
    check("SHARE-127 捕获当前 Worker peer 的 PID/创建时间",
          fs::capture_current_process_identity(&peer) &&
              peer.process_id == GetCurrentProcessId() &&
              peer.process_creation_time != 0);
    if (!peer.is_valid()) return 1;

    fs::PersistentMountCatalog seed_catalog(catalog_root);
    const bool catalog_ready = seed_catalog.initialize(sid, &error);
    if (!catalog_ready)
        std::printf("  SHARE-127 catalog init error=%s win32=%lu path=%ls\n",
                    error.c_str(), static_cast<unsigned long>(GetLastError()),
                    catalog_root.c_str());
    check("SHARE-127 初始化隔离 persistent catalog", catalog_ready);
    if (!catalog_ready) return 1;

    std::shared_ptr<sc::MachineStoreRoot> client_root;
    try { client_root = std::make_shared<sc::MachineStoreRoot>(); }
    catch (...) {}
    const bool machine_root_ready = client_root != nullptr &&
        sc::open_machine_store_root(machine_parent, sid.data(),
                                    client_root.get(), &error);
    check("SHARE-127 打开与 Service 相同的隔离 machine Store domain",
          machine_root_ready && client_root->validated());
    if (!machine_root_ready || !client_root->validated()) return 1;

    fastfs_status_t store_status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<sc::Store> store = sc::Store::open(
        client_root->path, client_root->domain_id, &store_status, &error);
    sc::ObjectDescriptor descriptor;
    sc::BuildKey published_key;
    const bool object_ready = store != nullptr && store_status == FASTFS_STATUS_OK &&
        publish_raw_object(store.get(), client_root->domain_id, &descriptor,
                           &published_key,
                           &error);
    if (!object_ready)
        std::printf("  SHARE-127 object publish error=%s store_status=%u root=%ls\n",
                    error.c_str(), static_cast<unsigned>(store_status),
                    client_root->path.c_str());
    check("SHARE-127 发布并校验隔离 RawFile canonical descriptor", object_ready);
    if (!object_ready) return 1;

    check("SHARE-127 machine Store 与对象 Store 打开后 ledger 原子替换可用",
          probe_service_sibling_replace(service_root, L"store"));

    fs::ServiceHost host(pipe);
    const bool configured =
        host.configure_test_machine_store_parent(machine_parent, &error) &&
        host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host.configure_test_skip_persistent_worker_recovery(&error);
    check("SHARE-127 ServiceHost 仅使用隔离 pipe/store/catalog", configured);
    const bool started = configured && host.start();
    check("SHARE-127 隔离 ServiceHost 启动并加载 operation journal", started);
    if (!started) {
        host.stop();
        return 1;
    }

    fastfs_mount_id expected_mount_id{};
    make_id(&expected_mount_id, 0x27);
    fastfs_worker_id expected_worker_id{};
    const bool stable_worker_ready = fs::persistent_mount_worker_id(
        expected_mount_id, &expected_worker_id);
    check("SHARE-127 预先计算 stable Worker ID 以完成首次 registration",
          stable_worker_ready);

    sc::ServiceStoreClientOptions options;
    options.service_pipe_name = pipe;
    options.client_id = expected_worker_id;
    options.cache_domain_id = descriptor.cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t client_status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<sc::ServiceStoreClient> client = sc::ServiceStoreClient::open(
        options, &client_status, &error);
    if (client == nullptr)
        std::printf("  SHARE-127 client open error=%s status=%u pipe=%ls client=%02x\n",
                    error.c_str(), static_cast<unsigned>(client_status),
                    pipe.c_str(), expected_worker_id.bytes[0]);
    check("SHARE-127 当前进程以 stable Worker ID 完成 Service registration",
          client != nullptr && client_status == FASTFS_STATUS_OK);

    /* Service 启动时 journal 为空，故 stable Worker registration 不会被
     * startup mode fence 抢占；随后在同一隔离 catalog 中注入 test-only
     * WorkerIdentified durable operation，模拟已完成 admission 的 Worker。 */
    fastfs_request_key request_key;
    const bool request_ready = make_request_key(&request_key, 0x17);
    fs::PersistentMountOperationRecord operation;
    const bool operation_ready = client != nullptr && request_ready &&
        seed_shared_worker_operation(&seed_catalog, request_key, sid, descriptor,
                                     mount_point, peer, 0x27, &operation, &error);
    check("SHARE-127 准备 OwnerPinRequired + WorkerIdentified durable operation",
          operation_ready);
    if (!operation_ready) {
        client.reset();
        host.stop();
        return 1;
    }

    fs::PersistentMountOperationRecord persisted_operation;
    fs::PersistentMountOperationJournal verify_journal(seed_catalog);
    const bool operation_reloaded =
        verify_journal.lookup(request_key, sid, &persisted_operation, &error) ==
            fs::PersistentMountOperationJournalResult::Found &&
        persisted_operation.phase == fs::PersistentMountOperationPhase::WorkerIdentified &&
        persisted_operation.worker_pid == peer.process_id &&
        persisted_operation.worker_creation_time == peer.process_creation_time &&
        fastfs_runtime_id_equal(&persisted_operation.worker_id,
                                &expected_worker_id);
    check("SHARE-127 durable operation 保留精确 PID/创建时间", operation_reloaded);

    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    const bool plan_ready = fs::build_persistent_mount_worker_plan(
        persisted_operation, &plan, &plan_status, &error) &&
        plan_status == FASTFS_STATUS_OK && plan.shared_base_section;
    check("SHARE-127 durable operation 可重建 shared Worker plan", plan_ready);

    fs::MachineSharedGrantRegistry grant_registry(seed_catalog);
    fs::MachineSharedGrantV1 claim_grant;
    make_id(&claim_grant.grant_id, 0x97);
    claim_grant.state = fs::MachineSharedGrantState::Prepared;
    claim_grant.mount_id = plan.mount_id;
    claim_grant.view_id = plan.shared_view_id;
    claim_grant.generation_id = plan.shared_generation_id;
    claim_grant.cache_domain_id = plan.shared_cache_domain_id;
    const bool root_identity_ready = capture_regular_directory_identity(
        mount_point, &claim_grant.view_root_volume_serial,
        &claim_grant.view_root_file_id);
    const bool claim_descriptor_ready = sc::encode_object_descriptor(
        descriptor, &claim_grant.canonical_object_descriptor, &error);
    uint64_t claim_revision = 0;
    const bool claim_published = root_identity_ready && claim_descriptor_ready &&
        grant_registry.save_next_revision(
            claim_grant, 0, &claim_revision, &error) == FASTFS_STATUS_OK;
    claim_grant.revision = claim_revision;
    check("SHARE-152 只读 claim 使用精确 mount/view/generation grant",
          claim_published && claim_revision == 1);

    sc::OwnerPinIntent claim_intent;
    claim_intent.client_id = plan.worker_id;
    claim_intent.view_id = plan.shared_view_id;
    claim_intent.pin_request_id = plan.shared_pin_request_id;
    claim_intent.unpin_request_id = plan.shared_unpin_request_id;
    claim_intent.holder_id = plan.mount_id;
    claim_intent.generation_id = plan.shared_generation_id;
    claim_intent.descriptor = descriptor;
    claim_intent.worker_identity = owner_pin_identity(peer);

    HANDLE peer_claim_token = nullptr;
    std::vector<uint8_t> peer_sid;
    const bool peer_token_ready = peer_pid == 0 ||
        open_peer_impersonation_token(peer_pid, &peer_claim_token, &peer_sid);
    check("SHARE-153 可选真实第二用户 Token 已捕获",
          peer_token_ready);
    const bool distinct_peer = peer_pid == 0 ||
        (peer_token_ready && !sid.empty() && !peer_sid.empty() &&
         EqualSid(peer_sid.data(), sid.data()) == FALSE);
    check("SHARE-153 peer Token 与创建者属于不同用户",
          distinct_peer);
    if (peer_pid != 0 && distinct_peer) {
        const bool denied_acl = set_shared_view_acl(
            mount_point, sid, peer_sid, false);
        fs::MachineSharedGrantV1 denied_claim;
        const fastfs_status_t denied_status = denied_acl
            ? fs::validate_machine_shared_view_claim(
                  grant_registry, claim_grant.grant_id, claim_grant.revision,
                  peer_claim_token, persisted_operation, plan, claim_intent,
                  claim_intent.worker_identity, &denied_claim, &error)
            : FASTFS_STATUS_INTERNAL;
        check("SHARE-153 未显式授予的第二用户稳定拒绝 shared view claim",
              denied_acl && denied_status == FASTFS_STATUS_ACCESS_DENIED);

        const bool allowed_acl = set_shared_view_acl(
            mount_point, sid, peer_sid, true);
        fs::MachineSharedGrantV1 allowed_claim;
        const fastfs_status_t allowed_status = allowed_acl
            ? fs::validate_machine_shared_view_claim(
                  grant_registry, claim_grant.grant_id, claim_grant.revision,
                  peer_claim_token, persisted_operation, plan, claim_intent,
                  claim_intent.worker_identity, &allowed_claim, &error)
            : FASTFS_STATUS_INTERNAL;
        check("SHARE-153 显式授予只读 ACL 的第二用户通过 claim",
              allowed_acl && allowed_status == FASTFS_STATUS_OK &&
                  allowed_claim.revision == claim_grant.revision &&
                  fastfs_runtime_id_equal(&allowed_claim.grant_id,
                                          &claim_grant.grant_id) &&
                  allowed_claim.view_root_volume_serial ==
                      claim_grant.view_root_volume_serial &&
                  allowed_claim.view_root_file_id ==
                      claim_grant.view_root_file_id);
        check("SHARE-153 第二用户 claim 不改变 grant revision 或 OwnerPin 输入",
              allowed_status == FASTFS_STATUS_OK &&
                  claim_grant.revision == 1 &&
                  fastfs_runtime_id_equal(&claim_intent.generation_id,
                                          &plan.shared_generation_id) &&
                  claim_intent.descriptor == descriptor);
        set_shared_view_acl(mount_point, sid, {}, true);
    }
    if (peer_claim_token != nullptr) CloseHandle(peer_claim_token);

    HANDLE claim_process_token = nullptr;
    HANDLE claim_token = nullptr;
    const bool claim_token_ready =
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE,
                         &claim_process_token) != FALSE &&
        DuplicateToken(claim_process_token, SecurityImpersonation,
                       &claim_token) != FALSE;
    if (claim_process_token != nullptr) CloseHandle(claim_process_token);
    fs::MachineSharedGrantV1 matched_claim;
    const fastfs_status_t claim_status = claim_token_ready && claim_published
        ? fs::validate_machine_shared_view_claim(
              grant_registry, claim_grant.grant_id, claim_grant.revision,
              claim_token, persisted_operation, plan, claim_intent,
              claim_intent.worker_identity, &matched_claim, &error)
        : FASTFS_STATUS_ACCESS_DENIED;
    check("SHARE-152 authenticated caller 可见 mount-root 并通过 OwnerPin cross-bind",
          claim_status == FASTFS_STATUS_OK &&
              matched_claim.revision == claim_grant.revision &&
              fastfs_runtime_id_equal(&matched_claim.grant_id,
                                      &claim_grant.grant_id));
    const fastfs_status_t stale_claim_status = claim_token_ready && claim_published
        ? fs::validate_machine_shared_view_claim(
              grant_registry, claim_grant.grant_id,
              claim_grant.revision + 1, claim_token, persisted_operation, plan,
              claim_intent, claim_intent.worker_identity, nullptr, &error)
        : FASTFS_STATUS_ACCESS_DENIED;
    check("SHARE-152 claim revision 变化保持拒绝且不产生 Store side effect",
          stale_claim_status == FASTFS_STATUS_BUSY);
    sc::OwnerPinIntent wrong_claim_intent = claim_intent;
    wrong_claim_intent.generation_id.bytes[0] ^= 0x5a;
    const fastfs_status_t wrong_claim_status = claim_token_ready && claim_published
        ? fs::validate_machine_shared_view_claim(
              grant_registry, claim_grant.grant_id, claim_grant.revision,
              claim_token, persisted_operation, plan, wrong_claim_intent,
              wrong_claim_intent.worker_identity, nullptr, &error)
        : FASTFS_STATUS_ACCESS_DENIED;
    check("SHARE-152 OwnerPin generation 不匹配在 view open 前被拒绝",
          wrong_claim_status == FASTFS_STATUS_ACCESS_DENIED);
    if (claim_token != nullptr) CloseHandle(claim_token);

    /* 首次 reserve 只用于建立该隔离 machine domain 的 Service 归属；对象字节
     * 仍由本地 Store 发布，pin wire 只携带 canonical descriptor。 */
    fastfs_runtime_id bind_request_id;
    make_id(&bind_request_id, 0xa7);
    sc::ServiceStoreReserveResult bind_result;
    const bool domain_bound = client != nullptr && client->reserve(
        published_key, bind_request_id, &bind_result, &error) &&
        bind_result.status == FASTFS_STATUS_OK;
    if (!domain_bound)
        std::printf("  SHARE-127 domain bind error=%s status=%u disposition=%u\n",
                    error.c_str(), static_cast<unsigned>(bind_result.status),
                    static_cast<unsigned>(bind_result.disposition));
    check("SHARE-127 先以 Worker registration 建立隔离 domain 归属",
          domain_bound);

    sc::ServiceStoreBuilderLeaseResult builder_result;
    const bool builder_acquired = domain_bound &&
        client->acquire_builder(bind_result.reservation_id, published_key,
                                bind_request_id, 1000, 600000,
                                &builder_result, &error) &&
        builder_result.status == FASTFS_STATUS_OK &&
        builder_result.lease.valid();
    check("SHARE-127 通过同一 canonical BuildKey 建立 Service object reservation",
          builder_acquired);

    sc::ServiceStoreOperationResult commit_result;
    const bool object_indexed = builder_acquired &&
        client->commit(builder_result.lease, published_key, 1001, descriptor,
                       &commit_result, &error) &&
        commit_result.status == FASTFS_STATUS_OK;
    check("SHARE-127 将已发布 RawFile descriptor 写入 Service authority ledger",
          object_indexed);

    const auto missing_owner_journal = [&] {
        sc::OwnerPinJournal journal(client_root, plan.shared_view_id);
        sc::OwnerPinRecord record;
        return journal.load(&record, &error) &&
            record.phase == sc::OwnerPinPhase::Missing;
    };

    fastfs_runtime_id wrong_generation = plan.shared_generation_id;
    wrong_generation.bytes[0] ^= 0x5a;
    sc::ServiceStorePinResult wrong_pin;
    const bool wrong_pin_rpc = client != nullptr && plan_ready && domain_bound &&
        client->pin_view(plan.shared_view_id, wrong_generation,
                         plan.shared_pin_request_id,
                         plan.shared_unpin_request_id, plan.mount_id, descriptor,
                         &wrong_pin, &error);
    check("SHARE-127 PIN_VIEW 错误 generation 被拒绝", wrong_pin_rpc &&
          wrong_pin.status == FASTFS_STATUS_ACCESS_DENIED);
    check("SHARE-127 错误 PIN 不写 OwnerPin journal 且不留下 Store pin",
          wrong_pin_rpc && wrong_pin.status == FASTFS_STATUS_ACCESS_DENIED &&
          missing_owner_journal());

    std::unique_ptr<fs::MachineSharedViewAttachment> attachment;
    const bool attach_rpc = client != nullptr && plan_ready && domain_bound &&
        claim_published &&
        fs::MachineSharedViewAttachment::open(
            *client, claim_grant, claim_intent, &attachment, &error);
    bool proof_written = false;
    if (attach_rpc && attachment != nullptr) {
        sc::OwnerPinJournal journal(client_root, plan.shared_view_id);
        sc::OwnerPinRecord record;
        proof_written = journal.load(&record, &error) &&
            record.phase == sc::OwnerPinPhase::Proof &&
            record.intent.descriptor == descriptor &&
            record.intent.worker_identity.process_id == peer.process_id &&
            record.intent.worker_identity.process_creation_time ==
                peer.process_creation_time;
    }
    check("SHARE-152 claim 后按 PIN → section 顺序成功并写 Proof",
          attach_rpc && attachment != nullptr &&
          attachment->pin().valid() &&
          attachment->section().section != INVALID_HANDLE_VALUE &&
          attachment->section().section != nullptr &&
          attachment->section().descriptor == descriptor && proof_written);

    uint64_t active_revision = 0;
    auto active_grant = claim_grant;
    active_grant.state = fs::MachineSharedGrantState::Active;
    const fastfs_status_t active_status = attach_rpc && attachment != nullptr
        ? grant_registry.save_next_revision(
              active_grant, claim_grant.revision, &active_revision, &error)
        : FASTFS_STATUS_ACCESS_DENIED;
    const bool active_cas = active_status == FASTFS_STATUS_OK &&
        active_revision == claim_grant.revision + 1;
    check("SHARE-153 仅在 attachment Proof/section 成功后推进 Prepared → Active CAS",
          active_cas);
    if (active_cas) {
        claim_grant = active_grant;
        claim_grant.revision = active_revision;
    }

    /* SHARE-154：先证明两个不同 view/root 的 operation、registration、
     * pin/section 生命周期可以在同一 Service epoch 并存。这里仍使用
     * 同一个 immutable descriptor；shared-base 的 writable upper/COW
     * 计划继续由 validator 拒绝，避免把 mount root 以外的 upper 语义
     * 在没有真实 ProjFS 物化证据时偷偷打开。 */
    fastfs_mount_id second_mount_id{};
    make_id(&second_mount_id, 0x37);
    fastfs_worker_id second_worker_id{};
    const bool second_worker_ready = fs::persistent_mount_worker_id(
        second_mount_id, &second_worker_id);
    sc::ServiceStoreClientOptions second_options = options;
    second_options.client_id = second_worker_id;
    fastfs_status_t second_client_status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<sc::ServiceStoreClient> second_client =
        second_worker_ready
            ? sc::ServiceStoreClient::open(
                  second_options, &second_client_status, &error)
            : nullptr;
    check("SHARE-154 第二个独立 Worker registration 建立成功",
          second_worker_ready && second_client != nullptr &&
              second_client_status == FASTFS_STATUS_OK);

    fastfs_request_key second_request_key;
    const bool second_request_ready = make_request_key(
        &second_request_key, 0x18);
    fs::PersistentMountOperationRecord second_operation;
    const bool second_operation_ready = second_client != nullptr &&
        second_request_ready && seed_shared_worker_operation(
            &seed_catalog, second_request_key, sid, descriptor,
            second_mount_point, peer, 0x37, &second_operation, &error);
    check("SHARE-154 第二个 mount operation 使用独立 mount/root identity",
          second_operation_ready &&
              second_operation.target_definition.mount_point !=
                  operation.target_definition.mount_point &&
              !fastfs_runtime_id_equal(
                  &second_operation.target_definition.mount_id,
                  &operation.target_definition.mount_id));

    fs::PersistentMountOperationRecord second_persisted_operation;
    fs::PersistentMountOperationJournal second_verify_journal(seed_catalog);
    const bool second_operation_reloaded =
        second_verify_journal.lookup(
            second_request_key, sid, &second_persisted_operation, &error) ==
            fs::PersistentMountOperationJournalResult::Found &&
        second_persisted_operation.phase ==
            fs::PersistentMountOperationPhase::WorkerIdentified &&
        fastfs_runtime_id_equal(&second_persisted_operation.worker_id,
                                &second_worker_id);
    check("SHARE-154 第二个 operation 保留独立 Worker identity",
          second_operation_reloaded);

    fastfs::worker::MountWorkerPlan second_plan;
    fastfs_status_t second_plan_status = FASTFS_STATUS_INTERNAL;
    const bool second_plan_ready = second_operation_reloaded &&
        fs::build_persistent_mount_worker_plan(
            second_persisted_operation, &second_plan,
            &second_plan_status, &error) &&
        second_plan_status == FASTFS_STATUS_OK &&
        second_plan.shared_base_section;
    check("SHARE-154 第二个 operation 可重建 shared Worker plan",
          second_plan_ready);

    fs::MachineSharedGrantV1 second_grant;
    make_id(&second_grant.grant_id, 0xa7);
    second_grant.state = fs::MachineSharedGrantState::Prepared;
    second_grant.mount_id = second_plan.mount_id;
    second_grant.view_id = second_plan.shared_view_id;
    second_grant.generation_id = second_plan.shared_generation_id;
    second_grant.cache_domain_id = second_plan.shared_cache_domain_id;
    const bool second_root_identity_ready = capture_regular_directory_identity(
        second_mount_point, &second_grant.view_root_volume_serial,
        &second_grant.view_root_file_id);
    const bool second_claim_descriptor_ready = sc::encode_object_descriptor(
        descriptor, &second_grant.canonical_object_descriptor, &error);
    uint64_t second_claim_revision = 0;
    const bool second_claim_published = second_plan_ready &&
        second_root_identity_ready && second_claim_descriptor_ready &&
        grant_registry.save_next_revision(
            second_grant, 0, &second_claim_revision, &error) ==
            FASTFS_STATUS_OK;
    second_grant.revision = second_claim_revision;
    check("SHARE-154 第二个 view root 发布独立 Prepared grant",
          second_claim_published && second_claim_revision == 1);

    sc::OwnerPinIntent second_intent;
    second_intent.client_id = second_plan.worker_id;
    second_intent.view_id = second_plan.shared_view_id;
    second_intent.pin_request_id = second_plan.shared_pin_request_id;
    second_intent.unpin_request_id = second_plan.shared_unpin_request_id;
    second_intent.holder_id = second_plan.mount_id;
    second_intent.generation_id = second_plan.shared_generation_id;
    second_intent.descriptor = descriptor;
    second_intent.worker_identity = owner_pin_identity(peer);

    HANDLE second_claim_process_token = nullptr;
    HANDLE second_claim_token = nullptr;
    const bool second_claim_token_ready =
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE,
                         &second_claim_process_token) != FALSE &&
        DuplicateToken(second_claim_process_token, SecurityImpersonation,
                       &second_claim_token) != FALSE;
    if (second_claim_process_token != nullptr)
        CloseHandle(second_claim_process_token);
    fs::MachineSharedGrantV1 second_matched_claim;
    const fastfs_status_t second_claim_status =
        second_claim_token_ready && second_claim_published
            ? fs::validate_machine_shared_view_claim(
                  grant_registry, second_grant.grant_id,
                  second_grant.revision, second_claim_token,
                  second_persisted_operation, second_plan, second_intent,
                  second_intent.worker_identity, &second_matched_claim,
                  &error)
            : FASTFS_STATUS_ACCESS_DENIED;
    check("SHARE-154 第二个 caller claim 绑定自己的 root/view/generation",
          second_claim_status == FASTFS_STATUS_OK &&
              second_matched_claim.revision == second_grant.revision &&
              second_matched_claim.view_root_file_id ==
                  second_grant.view_root_file_id);
    if (second_claim_token != nullptr) CloseHandle(second_claim_token);

    const bool independent_shared_identities = second_plan_ready &&
        fastfs_runtime_id_equal(&second_plan.shared_cache_domain_id,
                                &plan.shared_cache_domain_id) &&
        second_plan.shared_object_descriptor == plan.shared_object_descriptor &&
        !fastfs_runtime_id_equal(&second_plan.mount_id, &plan.mount_id) &&
        !fastfs_runtime_id_equal(&second_plan.worker_id, &plan.worker_id) &&
        !fastfs_runtime_id_equal(&second_plan.shared_view_id,
                                 &plan.shared_view_id) &&
        !fastfs_runtime_id_equal(&second_plan.shared_generation_id,
                                 &plan.shared_generation_id) &&
        !fastfs_runtime_id_equal(&second_plan.shared_pin_request_id,
                                 &plan.shared_pin_request_id) &&
        !fastfs_runtime_id_equal(&second_plan.shared_unpin_request_id,
                                 &plan.shared_unpin_request_id);
    check("SHARE-154 两个 view 复用 immutable descriptor 但不复用生命周期 identity",
          independent_shared_identities);

    std::unique_ptr<fs::MachineSharedViewAttachment> second_attachment;
    const bool second_attach_rpc = second_client != nullptr &&
        second_plan_ready && second_claim_published &&
        fs::MachineSharedViewAttachment::open(
            *second_client, second_grant, second_intent,
            &second_attachment, &error);
    bool second_proof_written = false;
    if (second_attach_rpc && second_attachment != nullptr) {
        sc::OwnerPinJournal journal(client_root, second_plan.shared_view_id);
        sc::OwnerPinRecord record;
        second_proof_written = journal.load(&record, &error) &&
            record.phase == sc::OwnerPinPhase::Proof &&
            record.intent.descriptor == descriptor &&
            fastfs_runtime_id_equal(&record.intent.holder_id,
                                    &second_plan.mount_id);
    }
    check("SHARE-154 第二个 attachment 独立完成 PIN → Proof → section",
          second_attach_rpc && second_attachment != nullptr &&
          second_attachment->pin().valid() &&
          second_attachment->section().section != INVALID_HANDLE_VALUE &&
          second_attachment->section().section != nullptr &&
          second_attachment->section().descriptor == descriptor &&
          second_proof_written);

    auto second_active_grant = second_grant;
    second_active_grant.state = fs::MachineSharedGrantState::Active;
    uint64_t second_active_revision = 0;
    const fastfs_status_t second_active_status = second_attach_rpc &&
        second_attachment != nullptr
        ? grant_registry.save_next_revision(
              second_active_grant, second_grant.revision,
              &second_active_revision, &error)
        : FASTFS_STATUS_ACCESS_DENIED;
    const bool second_active_cas = second_active_status == FASTFS_STATUS_OK &&
        second_active_revision == second_grant.revision + 1;
    check("SHARE-154 第二个 attachment 成功后独立推进 Prepared → Active CAS",
          second_active_cas);

    bool first_proof_survives_second = false;
    if (second_attach_rpc && second_attachment != nullptr) {
        sc::OwnerPinJournal first_journal(client_root, plan.shared_view_id);
        sc::OwnerPinRecord first_record;
        first_proof_survives_second = first_journal.load(&first_record, &error) &&
            first_record.phase == sc::OwnerPinPhase::Proof;
    }
    check("SHARE-154 第二个 section 打开期间不改写第一个 OwnerPin Proof",
          first_proof_survives_second);

    const bool second_attachment_closed = second_attachment != nullptr &&
        second_attachment->close(&error);
    bool second_released = false;
    if (second_attachment_closed) {
        sc::OwnerPinJournal journal(client_root, second_plan.shared_view_id);
        sc::OwnerPinRecord record;
        second_released = journal.load(&record, &error) &&
            record.phase == sc::OwnerPinPhase::Released &&
            record.proof.state == sc::PinState::Released;
    }
    check("SHARE-154 第二个 section 关闭后独立 UNPIN 并落 Released",
          second_attachment_closed && second_released);
    second_attachment.reset();
    second_client.reset();

    sc::PinLease wrong_proof = attachment != nullptr
        ? attachment->pin() : sc::PinLease{};
    wrong_proof.generation_id.bytes[0] ^= 0x33;
    fastfs_status_t wrong_unpin_status = FASTFS_STATUS_INTERNAL;
    const bool wrong_unpin_rpc = client != nullptr && attach_rpc &&
        client->unpin_view(plan.shared_view_id, wrong_proof,
                           &wrong_unpin_status, &error);
    bool proof_remains_active = false;
    if (wrong_unpin_rpc) {
        sc::OwnerPinJournal journal(client_root, plan.shared_view_id);
        sc::OwnerPinRecord record;
        proof_remains_active = journal.load(&record, &error) &&
            record.phase == sc::OwnerPinPhase::Proof;
    }
    check("SHARE-127 UNPIN_VIEW 错误 generation 被拒绝且 Proof 不变",
          wrong_unpin_rpc && wrong_unpin_status == FASTFS_STATUS_ACCESS_DENIED &&
          proof_remains_active);

    const bool attachment_closed = attach_rpc && attachment != nullptr &&
        attachment->close(&error);
    bool released = false;
    if (attachment_closed) {
        sc::OwnerPinJournal journal(client_root, plan.shared_view_id);
        sc::OwnerPinRecord record;
        released = journal.load(&record, &error) &&
            record.phase == sc::OwnerPinPhase::Released &&
            record.proof.state == sc::PinState::Released;
    }
    check("SHARE-152 section 关闭后才执行 UNPIN 并落 Released",
          attachment_closed && released);

    client.reset();
    host.stop();
    const bool result = g_failed == 0;
    std::printf("==== FA10 SHARE-127 shared PIN/UNPIN dispatch: %s (%u/%u) ====\n",
                result ? "PASS" : "FAIL", g_passed,
                g_passed + g_failed);
    return result ? 0 : 1;
}
