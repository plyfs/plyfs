#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/persistent_mount_accepted_dispatcher.h"
#include "runtime/service/machine_shared_grant.h"
#include "runtime/service/persistent_mount_operation_admission.h"
#include "runtime/service/service_worker_supervisor.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"
#include "runtime/worker/mount_plan_codec.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

namespace {

unsigned g_passed = 0;
unsigned g_failed = 0;

void check(const char *name, bool passed)
{
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    if (passed) ++g_passed;
    else ++g_failed;
}

struct JournalFaultPlan final {
    bool armed = false;
    fastfs::service::PersistentMountOperationJournalWritePoint point =
        fastfs::service::PersistentMountOperationJournalWritePoint::AfterWriteBeforeFlush;
    unsigned hits = 0;
};

bool inject_journal_fault(
    void *context,
    fastfs::service::PersistentMountOperationJournalWritePoint point) noexcept
{
    auto *plan = static_cast<JournalFaultPlan *>(context);
    if (plan == nullptr || !plan->armed || plan->point != point) return false;
    plan->armed = false;
    ++plan->hits;
    return true;
}

void arm_journal_fault(
    JournalFaultPlan *plan,
    fastfs::service::PersistentMountOperationJournalWritePoint point)
{
    if (plan == nullptr) return;
    plan->point = point;
    plan->armed = true;
}

void make_id(fastfs_runtime_id *id, uint8_t seed)
{
    fastfs_runtime_id_init(id);
    for (size_t index = 0; index != sizeof(id->bytes); ++index)
        id->bytes[index] = static_cast<uint8_t>(seed + index);
}

bool current_user_sid(std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE)
        return false;
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        CloseHandle(token);
        return false;
    }
    std::vector<uint8_t> buffer(needed);
    const bool queried = GetTokenInformation(token, TokenUser, buffer.data(),
                                             needed, &needed) != FALSE;
    CloseHandle(token);
    if (!queried) return false;
    const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
    const DWORD sid_size = GetLengthSid(user->User.Sid);
    try {
        out->resize(sid_size);
    } catch (...) {
        return false;
    }
    return CopySid(sid_size, out->data(), user->User.Sid) != FALSE;
}

bool world_sid(std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    try { out->resize(SECURITY_MAX_SID_SIZE); }
    catch (...) { return false; }
    DWORD size = static_cast<DWORD>(out->size());
    if (CreateWellKnownSid(WinWorldSid, nullptr, out->data(), &size) == FALSE) {
        out->clear();
        return false;
    }
    out->resize(size);
    return true;
}

std::wstring run_parent()
{
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring path(temp, length);
    if (!path.empty() && path.back() == L'\\') path.pop_back();
    path += L"\\fastfs-s2-catalog-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    if (CreateDirectoryW(path.c_str(), nullptr) == FALSE) return {};
    return path;
}

bool root_acl_is_private(const std::wstring &path,
                        const std::vector<uint8_t> &expected_owner)
{
    HANDLE directory = CreateFileW(path.c_str(), READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    const DWORD result = GetSecurityInfo(directory, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &descriptor);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ACL_SIZE_INFORMATION acl_info{};
    const bool ok = result == ERROR_SUCCESS && owner != nullptr && dacl != nullptr &&
        EqualSid(owner, const_cast<uint8_t *>(expected_owner.data())) != FALSE &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) != FALSE &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(dacl, &acl_info, sizeof(acl_info),
                          AclSizeInformation) != FALSE &&
        acl_info.AceCount == 3;
    if (descriptor != nullptr) LocalFree(descriptor);
    CloseHandle(directory);
    return ok;
}

bool protected_record_acl(const std::wstring &path,
                          const std::vector<uint8_t> &broker_sid)
{
    HANDLE file = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL |
            FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    const DWORD query = GetSecurityInfo(file, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &descriptor);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    ACL_SIZE_INFORMATION info{};
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> administrators(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD administrators_size = static_cast<DWORD>(administrators.size());
    bool ok = query == ERROR_SUCCESS && descriptor != nullptr &&
        owner != nullptr && dacl != nullptr &&
        EqualSid(owner, const_cast<uint8_t *>(broker_sid.data())) != FALSE &&
        CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(),
                           &system_size) != FALSE &&
        CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                           administrators.data(), &administrators_size) != FALSE &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) != FALSE &&
        (control & SE_DACL_PROTECTED) != 0 &&
        GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation) != FALSE &&
        info.AceCount == 3;
    system.resize(system_size);
    administrators.resize(administrators_size);
    const std::vector<uint8_t> *expected[] = {
        &system, &administrators, &broker_sid};
    bool seen[3]{};
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                            FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    for (DWORD index = 0; ok && index < info.AceCount; ++index) {
        void *raw = nullptr;
        if (GetAce(dacl, index, &raw) == FALSE || raw == nullptr) {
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
        MapGenericMask(&mask, &mapping);
        int principal = -1;
        for (size_t candidate = 0; candidate != 3; ++candidate) {
            if (EqualSid(const_cast<DWORD *>(&ace->SidStart),
                         const_cast<uint8_t *>(expected[candidate]->data())) != FALSE) {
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
    if (descriptor != nullptr) LocalFree(descriptor);
    CloseHandle(file);
    return ok;
}

bool set_service_parent_acl(const std::wstring &path,
                            const std::vector<uint8_t> &broker_sid,
                            bool include_world = false)
{
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> administrators(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> world(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD administrators_size = static_cast<DWORD>(administrators.size());
    DWORD world_size = static_cast<DWORD>(world.size());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(),
                            &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                            administrators.data(), &administrators_size) ||
        (include_world && !CreateWellKnownSid(
            WinWorldSid, nullptr, world.data(), &world_size))) return false;
    system.resize(system_size);
    administrators.resize(administrators_size);
    world.resize(world_size);
    PSID principals[] = {system.data(), administrators.data(),
                         const_cast<uint8_t *>(broker_sid.data()),
                         world.data()};
    const size_t count = include_world ? 4 : 3;
    std::vector<EXPLICIT_ACCESSW> entries(count);
    for (size_t index = 0; index != count; ++index) {
        entries[index].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance =
            SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    PACL dacl = nullptr;
    if (SetEntriesInAclW(static_cast<ULONG>(count), entries.data(), nullptr,
                         &dacl) != ERROR_SUCCESS || dacl == nullptr) return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, dacl, nullptr);
    LocalFree(dacl);
    return result == ERROR_SUCCESS;
}

bool make_directory(const std::wstring &path)
{
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
           GetLastError() == ERROR_ALREADY_EXISTS;
}

fastfs::service::PersistentMountDefinition regular_definition()
{
    fastfs::service::PersistentMountDefinition definition{};
    make_id(&definition.mount_id, 11);
    definition.revision = 1;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    definition.maximum_recovery_attempts = 3;
    definition.source = "C:\\FastFS\\base.dwarfs";
    definition.mount_point = "C:\\FastFS\\mounts\\shared";
    fastfs_runtime_id_init(&definition.shared_cache_domain_id);
    fastfs_runtime_id_init(&definition.shared_view_id);
    fastfs_runtime_id_init(&definition.shared_generation_id);
    return definition;
}

fastfs::service::PersistentMountDefinition shared_definition()
{
    auto definition = regular_definition();
    make_id(&definition.mount_id, 91);
    definition.shared_base_section = true;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
                       FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    definition.required_capabilities =
        FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    definition.source.clear();
    make_id(&definition.shared_cache_domain_id, 31);
    make_id(&definition.shared_view_id, 51);
    make_id(&definition.shared_generation_id, 71);
    definition.shared_object_descriptor = {0x46, 0x53, 0x4f, 0x42};
    return definition;
}

fastfs::service::PersistentMountDefinition writable_definition()
{
    auto definition = regular_definition();
    make_id(&definition.mount_id, 131);
    definition.flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    definition.upper_path = "C:\\FastFS\\upper\\private-a";
    return definition;
}

bool raw_file_descriptor(const fastfs_runtime_id &cache_domain_id,
                         std::vector<uint8_t> *encoded)
{
    using namespace fastfs::shared_content_store;
    if (encoded == nullptr) return false;
    static const uint8_t raw[] = {'f', 'a', '1', '0', '-', 's', 'h', 'a', 'r', 'e'};
    ObjectDescriptor descriptor{};
    descriptor.cache_domain_id = cache_domain_id;
    descriptor.object_domain = ObjectDomain::RawFile;
    descriptor.logical_size = sizeof(raw);
    descriptor.stored_size = sizeof(raw);
    descriptor.producer = "fa10.machine-shared-grant-test/v1";
    descriptor.reader_compat_version = 1;
    return compute_object_digest(ObjectDomain::RawFile, raw, sizeof(raw),
                                 &descriptor.object_digest) &&
           encode_object_descriptor(descriptor, encoded);
}

fastfs::service::MachineSharedGrantV1 machine_grant(uint8_t seed)
{
    using namespace fastfs::service;
    MachineSharedGrantV1 grant{};
    create_machine_shared_grant_id(&grant.grant_id);
    make_id(&grant.mount_id, seed);
    make_id(&grant.view_id, static_cast<uint8_t>(seed + 20));
    make_id(&grant.generation_id, static_cast<uint8_t>(seed + 40));
    make_id(&grant.cache_domain_id, static_cast<uint8_t>(seed + 60));
    grant.revision = 1;
    grant.state = MachineSharedGrantState::Prepared;
    grant.view_root_volume_serial = 0x1234;
    grant.view_root_file_id = 0x100000000ULL + seed;
    raw_file_descriptor(grant.cache_domain_id,
                        &grant.canonical_object_descriptor);
    return grant;
}

std::wstring record_path(const std::wstring &root,
                         const fastfs_runtime_id &mount_id)
{
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring name;
    name.reserve(36);
    for (uint8_t byte : mount_id.bytes) {
        name.push_back(digits[byte >> 4]);
        name.push_back(digits[byte & 0x0f]);
    }
    return root + L"\\" + name + L".fpm";
}

std::wstring grant_record_path(const std::wstring &root,
                               const fastfs_runtime_id &grant_id)
{
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring name;
    name.reserve(36);
    for (uint8_t byte : grant_id.bytes) {
        name.push_back(digits[byte >> 4]);
        name.push_back(digits[byte & 0x0f]);
    }
    return root + L"\\" + name + L".fmg";
}

std::wstring first_operation_record_path(const std::wstring &root)
{
    WIN32_FIND_DATAW item{};
    const std::wstring pattern = root + L"\\*.fmo";
    HANDLE find = FindFirstFileW(pattern.c_str(), &item);
    if (find == INVALID_HANDLE_VALUE) return {};
    const std::wstring path = root + L"\\" + item.cFileName;
    FindClose(find);
    return path;
}

bool has_pending_operation_temp(const std::wstring &root)
{
    WIN32_FIND_DATAW item{};
    const std::wstring pattern = root + L"\\.pending-op-*.tmp";
    HANDLE find = FindFirstFileW(pattern.c_str(), &item);
    if (find == INVALID_HANDLE_VALUE) return false;
    FindClose(find);
    return true;
}

bool corrupt_first_byte(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER beginning{};
    uint8_t byte = 0;
    DWORD transferred = 0;
    bool ok = SetFilePointerEx(file, beginning, nullptr, FILE_BEGIN) != FALSE &&
        ReadFile(file, &byte, 1, &transferred, nullptr) != FALSE && transferred == 1;
    if (ok) {
        byte ^= 0xff;
        ok = SetFilePointerEx(file, beginning, nullptr, FILE_BEGIN) != FALSE &&
             WriteFile(file, &byte, 1, &transferred, nullptr) != FALSE &&
             transferred == 1 && FlushFileBuffers(file) != FALSE;
    }
    CloseHandle(file);
    return ok;
}

void fixture_append_u32(std::vector<uint8_t> *out, uint32_t value)
{
    for (unsigned shift = 0; shift != 32; shift += 8)
        out->push_back(static_cast<uint8_t>(value >> shift));
}

void fixture_append_u64(std::vector<uint8_t> *out, uint64_t value)
{
    for (unsigned shift = 0; shift != 64; shift += 8)
        out->push_back(static_cast<uint8_t>(value >> shift));
}

void fixture_append_id(std::vector<uint8_t> *out,
                       const fastfs_runtime_id &value)
{
    const auto *bytes = reinterpret_cast<const uint8_t *>(&value);
    out->insert(out->end(), bytes, bytes + sizeof(value));
}

bool fixture_sha256(const std::vector<uint8_t> &bytes, uint8_t *digest)
{
    if (digest == nullptr || bytes.size() > MAXDWORD) return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD digest_size = 0;
    DWORD returned = 0;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                          nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&digest_size),
                          sizeof(digest_size), &returned, 0) == 0 &&
        digest_size == 32 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0;
    if (ok && !bytes.empty())
        ok = BCryptHashData(hash, const_cast<PUCHAR>(bytes.data()),
                            static_cast<ULONG>(bytes.size()), 0) == 0;
    if (ok) ok = BCryptFinishHash(hash, digest, digest_size, 0) == 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

/* 独立构造固定 .fmo v1/v2/v3/v4/v5/v7 布局，供 decoder 兼容和拒绝分支测试；
 * 不把当前生产 encoder 输出改版本号伪装成历史格式。 */
bool build_operation_schema_fixture(
    const fastfs::service::PersistentMountOperationRecord &record,
    uint32_t version,
    fastfs::service::PersistentMountLaunchProtocol launch_protocol,
    std::vector<uint8_t> *out,
    fastfs::service::PersistentMountOwnerDisposition owner_disposition =
        fastfs::service::PersistentMountOwnerDisposition::Unknown)
{
    using namespace fastfs::service;
    if (out == nullptr || version < 1 || (version > 5 && version != 7 && version != 8)) return false;
    std::vector<uint8_t> definition;
    if (!encode_persistent_mount_definition(record.target_definition,
                                            &definition) ||
        record.subject_sid.size() > UINT32_MAX ||
        definition.size() > UINT32_MAX ||
        record.worker_control_pipe.size() > UINT32_MAX) return false;
    static constexpr uint8_t magic[] = {
        'F', 'F', 'M', 'O', 'P', 'R', '0', '1'};
    std::vector<uint8_t> bytes;
    try {
        bytes.insert(bytes.end(), std::begin(magic), std::end(magic));
        fixture_append_u32(&bytes, version);
        fixture_append_u32(&bytes, 0);
        fixture_append_u64(&bytes, record.record_revision);
        fixture_append_u64(&bytes, record.service_epoch);
        fixture_append_id(&bytes, record.request_key.client_id);
        fixture_append_id(&bytes, record.request_key.request_id);
        bytes.insert(bytes.end(), record.intent_digest.begin(),
                     record.intent_digest.end());
        fixture_append_id(&bytes, record.worker_id);
        fixture_append_u64(&bytes, record.expected_catalog_revision);
        fixture_append_u32(&bytes, record.launch_attempts);
        fixture_append_u32(&bytes, static_cast<uint32_t>(record.phase));
        if (version >= 3)
            fixture_append_u32(&bytes, static_cast<uint32_t>(launch_protocol));
        if (version >= 4)
            fixture_append_u32(&bytes, static_cast<uint32_t>(owner_disposition));
        fixture_append_u32(&bytes, record.worker_pid);
        fixture_append_u64(&bytes, record.worker_creation_time);
        fixture_append_u64(&bytes, record.committed_catalog_revision);
        if (version == 8) {
            fixture_append_u32(&bytes, record.launcher_pid);
            fixture_append_u64(&bytes, record.launcher_creation_time);
        }
        fixture_append_u32(&bytes,
                           static_cast<uint32_t>(record.subject_sid.size()));
        fixture_append_u32(&bytes, static_cast<uint32_t>(definition.size()));
        fixture_append_u32(&bytes,
                           static_cast<uint32_t>(record.worker_control_pipe.size()));
        bytes.insert(bytes.end(), record.subject_sid.begin(),
                     record.subject_sid.end());
        bytes.insert(bytes.end(), definition.begin(), definition.end());
        bytes.insert(bytes.end(), record.worker_control_pipe.begin(),
                     record.worker_control_pipe.end());
        if (bytes.size() > UINT32_MAX - 32) return false;
        const uint32_t total = static_cast<uint32_t>(bytes.size() + 32);
        for (unsigned index = 0; index != 4; ++index)
            bytes[12 + index] = static_cast<uint8_t>(total >> (index * 8));
        std::array<uint8_t, 32> digest{};
        if (!fixture_sha256(bytes, digest.data())) return false;
        bytes.insert(bytes.end(), digest.begin(), digest.end());
    } catch (...) {
        return false;
    }
    out->swap(bytes);
    return true;
}

bool replace_file_bytes(const std::wstring &path,
                        const std::vector<uint8_t> &bytes)
{
    if (path.empty() || bytes.empty()) return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER beginning{};
    bool ok = SetFilePointerEx(file, beginning, nullptr, FILE_BEGIN) != FALSE &&
              SetEndOfFile(file) != FALSE;
    size_t offset = 0;
    while (ok && offset < bytes.size()) {
        const DWORD requested = static_cast<DWORD>(std::min<size_t>(
            bytes.size() - offset, MAXDWORD));
        DWORD written = 0;
        ok = WriteFile(file, bytes.data() + offset, requested,
                       &written, nullptr) != FALSE && written != 0;
        offset += written;
    }
    ok = ok && FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

bool read_file_bytes(const std::wstring &path,
                     std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    out->clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    bool ok = GetFileSizeEx(file, &size) != FALSE && size.QuadPart >= 0 &&
        size.QuadPart <= 1024 * 1024;
    if (ok) {
        try {
            out->assign(static_cast<size_t>(size.QuadPart), 0);
        } catch (...) {
            ok = false;
        }
    }
    size_t offset = 0;
    while (ok && offset < out->size()) {
        DWORD transferred = 0;
        const DWORD requested = static_cast<DWORD>(std::min<size_t>(
            out->size() - offset, MAXDWORD));
        ok = ReadFile(file, out->data() + offset, requested,
                      &transferred, nullptr) != FALSE && transferred != 0;
        offset += transferred;
    }
    CloseHandle(file);
    if (!ok) out->clear();
    return ok;
}

void test_removal_tombstone_contract(
    const std::wstring &test_parent,
    const std::vector<uint8_t> &sid)
{
    using namespace fastfs::service;
    const std::wstring service_parent = test_parent + L"\\removal-service";
    const std::wstring root = service_parent + L"\\mount-catalog";
    std::string error;
    const bool parent_ready = make_directory(service_parent) &&
        set_service_parent_acl(service_parent, sid);
    check("Removing/Removed 测试使用单独隔离的受保护 Service 根",
          parent_ready && [&] {
              PersistentMountCatalog catalog(root);
              return catalog.initialize(sid, &error);
          }());
    if (!parent_ready) return;

    PersistentMountCatalog catalog(root);
    const bool initialized = catalog.initialize(sid, &error);
    check("tombstone catalog 可由独立对象重开", initialized);
    if (!initialized) return;

    JournalFaultPlan fault_plan{};
    PersistentMountOperationJournal journal(catalog, inject_journal_fault,
                                             &fault_plan);
    fastfs_request_key key{};
    key.struct_size = static_cast<uint32_t>(sizeof(key));
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, 61);
    make_id(&key.request_id, 62);
    auto target = regular_definition();
    make_id(&target.mount_id, 63);

    PersistentMountOperationRecord accepted{};
    check("持久挂载 removal fixture 从独立 Accepted intent 开始",
          journal.accept(610, key, sid, target, 0, &accepted, &error) ==
              PersistentMountOperationJournalResult::Created &&
              accepted.phase == PersistentMountOperationPhase::Accepted &&
              accepted.record_revision == 1);

    const std::string worker_pipe =
        "\\\\.\\pipe\\fastfs-mount-0123456789abcdef0123456789abcdef";
    PersistentMountOperationRecoveryEvidence evidence{};
    evidence.current_service_epoch = 610;
    evidence.worker = PersistentMountOperationWorkerObservation::None;
    evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    evidence.observed_catalog_revision = 0;
    PersistentMountOperationRecord armed{};
    const bool launch_armed = journal.arm_launch(610, key, 1, evidence,
        worker_pipe, &armed, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        armed.phase == PersistentMountOperationPhase::LaunchArmed &&
        armed.record_revision == 2;
    if (!launch_armed) std::printf("  arm detail: %s\n", error.c_str());
    check("fixture 先持久化 LaunchArmed 再登记 Worker", launch_armed);
    if (!launch_armed) return;

    PersistentMountOperationRecord identified{};
    const bool worker_identified = journal.record_worker_identity(
        610, key, 2, 61001, 0x61001001, &identified, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        identified.phase == PersistentMountOperationPhase::WorkerIdentified &&
        identified.record_revision == 3;
    check("fixture 以精确 PID/创建时间持久登记 Worker", worker_identified);
    if (!worker_identified) return;

    evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
    evidence.observed_worker_id = identified.worker_id;
    evidence.observed_worker_pid = identified.worker_pid;
    evidence.observed_worker_creation_time = identified.worker_creation_time;
    evidence.worker_registration_matches = true;
    evidence.registration_epoch = 610;
    evidence.worker_control_ready = true;
    evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    evidence.observed_catalog_revision = 0;
    PersistentMountOperationRecord published_target{};
    const bool catalog_committed =
        journal.publish_ready_worker_mount_target(
            610, key, 3, evidence, &published_target, &error) ==
                PersistentMountOperationJournalResult::CatalogPublished &&
        published_target.phase ==
            PersistentMountOperationPhase::WorkerIdentified &&
        published_target.record_revision == 3;
    check("Worker exact READY 后按同一 journal 锁域发布 expected revision 的 target .fpm",
          catalog_committed);
    if (!catalog_committed) return;

    uint64_t catalog_revision = 1;
    evidence.catalog =
        PersistentMountOperationCatalogObservation::ExactTargetCommitted;
    evidence.observed_catalog_revision = catalog_revision;
    PersistentMountOperationRecord replayed_target{};
    check(".fpm 已提交但 journal receipt 未落盘时 target 发布安全幂等",
          journal.publish_ready_worker_mount_target(
              610, key, 3, evidence, &replayed_target, &error) ==
                  PersistentMountOperationJournalResult::CatalogPublished &&
              replayed_target.phase ==
                  PersistentMountOperationPhase::WorkerIdentified &&
              replayed_target.record_revision == 3);
    PersistentMountOperationRecord committed{};
    const bool committed_ready = journal.record_catalog_commit(
        610, key, 3, evidence, &committed, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        committed.phase == PersistentMountOperationPhase::CatalogCommitted &&
        committed.record_revision == 4;
    PersistentMountOperationRecord ready{};
    const bool ready_record = committed_ready &&
        journal.confirm_ready(610, key, 4, evidence, &ready, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        ready.phase == PersistentMountOperationPhase::Ready &&
        ready.record_revision == 5;
    check("fixture 只有 Worker READY 与精确 catalog commit 后才进入 Ready",
          ready_record);
    if (!ready_record) return;

    auto temporary_only_evidence = evidence;
    temporary_only_evidence.current_service_epoch = 611;
    temporary_only_evidence.worker = PersistentMountOperationWorkerObservation::ExactDead;
    temporary_only_evidence.observed_worker_id = ready.worker_id;
    temporary_only_evidence.observed_worker_pid = ready.worker_pid;
    temporary_only_evidence.observed_worker_creation_time = ready.worker_creation_time;
    temporary_only_evidence.worker_registration_cleared = true;
    temporary_only_evidence.worker_registration_matches = false;
    temporary_only_evidence.registration_epoch = 611;
    temporary_only_evidence.owner_fenced = true;
    temporary_only_evidence.fenced_worker_id = ready.worker_id;
    temporary_only_evidence.fenced_worker_pid = ready.worker_pid;
    temporary_only_evidence.fenced_worker_creation_time = ready.worker_creation_time;
    temporary_only_evidence.owner_fence_service_epoch = 611;
    temporary_only_evidence.owner_fence_revision = ready.record_revision;
    PersistentMountOperationRecord rejected_temporary;
    check("SHARE-148 旧 epoch 持久挂载不能借临时清理 API 绕过原有 REMOVE",
          journal.complete_expired_temporary_mount(611, key, sid, ready.record_revision,
              temporary_only_evidence, &rejected_temporary, &error) ==
                  PersistentMountOperationJournalResult::Busy &&
          rejected_temporary.phase == PersistentMountOperationPhase::Ready);

    PersistentMountOperationRecord active_ready{};
    check("REMOVE 的 mount-ID 映射在 READY 阶段仍返回唯一原始 operation",
          journal.lookup_active_by_mount(target.mount_id, &active_ready,
              &error) == PersistentMountOperationJournalResult::Found &&
              active_ready.phase == PersistentMountOperationPhase::Ready &&
              fastfs_request_key_equal(&active_ready.request_key, &key) &&
              active_ready.subject_sid == sid);

    PersistentMountOperationRecord removal{};
    check("begin_removal 拒绝过期 record revision",
          journal.begin_removal(610, key, sid, 4, evidence, &removal,
              &error) == PersistentMountOperationJournalResult::Busy &&
              removal.phase == PersistentMountOperationPhase::Ready &&
              removal.record_revision == 5);
    const bool removing = journal.begin_removal(610, key, sid, 5, evidence,
        &removal, &error) == PersistentMountOperationJournalResult::Updated &&
        removal.phase == PersistentMountOperationPhase::Removing &&
        removal.record_revision == 6;
    check("精确当前 READY/Worker/catalog evidence 原子发布 Removing fence",
          removing);
    if (!removing) return;
    auto put_during_removal = target;
    put_during_removal.mount_point += "\\put-during-remove";
    uint64_t removal_guard_revision = UINT64_C(999);
    check("durable Removing 期间并发 PUT 被同一 journal/catalog fence 拒绝",
          journal.save_mount_next_revision_if_no_active_operation(
              put_during_removal, catalog_revision, &removal_guard_revision,
              &error) == FASTFS_STATUS_BUSY &&
              removal_guard_revision == 0);

    PersistentMountOperationRecord replay{};
    const bool replay_is_fenced =
        journal.accept(611, key, sid, target, 0, &replay, &error) ==
            PersistentMountOperationJournalResult::RemovalInProgress &&
        replay.phase == PersistentMountOperationPhase::Removing &&
        replay.record_revision == 6 &&
        journal.cancel_accepted(610, key, sid, 6, &replay, &error) ==
            PersistentMountOperationJournalResult::Busy &&
        replay.phase == PersistentMountOperationPhase::Removing &&
        reconcile_persistent_mount_operation(removal, evidence) ==
            PersistentMountOperationRecoveryAction::RemovalPending;
    check("Removing 防止同键重启/Accepted-CANCEL，并只报告 removal pending",
          replay_is_fenced);
    check("通用 REMOVE 即使看到 Removing 也不能先删 .fpm",
          journal.remove_mount_if_unreferenced(target.mount_id, 1, &error) ==
              FASTFS_STATUS_BUSY);

    evidence.current_service_epoch = 611;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactDead;
    evidence.worker_registration_matches = false;
    evidence.worker_registration_cleared = false;
    evidence.registration_epoch = 611;
    evidence.worker_control_ready = false;
    evidence.owner_fenced = true;
    evidence.fenced_worker_id = removal.worker_id;
    evidence.fenced_worker_pid = removal.worker_pid;
    evidence.fenced_worker_creation_time = removal.worker_creation_time;
    evidence.owner_fence_service_epoch = 611;
    evidence.owner_fence_revision = 0x611;
    PersistentMountOperationRecord removed{};
    check("精确进程 Dead 与 owner fence 不足以替代 registration 清除证明",
          journal.complete_removal(611, key, sid, 6, evidence, &removed,
              &error) == PersistentMountOperationJournalResult::Busy &&
              removed.phase == PersistentMountOperationPhase::Removing &&
              removed.record_revision == 6);

    evidence.worker_registration_cleared = true;
    evidence.registration_epoch = 610;
    check("旧 Service epoch 的 registration-clear 快照不得完成 removal",
          journal.complete_removal(611, key, sid, 6, evidence, &removed,
              &error) == PersistentMountOperationJournalResult::Busy &&
              removed.phase == PersistentMountOperationPhase::Removing &&
              removed.record_revision == 6);
    evidence.registration_epoch = 611;
    arm_journal_fault(&fault_plan,
        PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify);
    check("Removed 原子替换后模拟崩溃返回 IO（不能提前删 .fpm）",
          journal.complete_removal(611, key, sid, 6, evidence, &removed,
              &error) == PersistentMountOperationJournalResult::Io &&
              fault_plan.hits == 1);

    PersistentMountCatalog recovered_catalog(root);
    PersistentMountOperationJournal recovered_journal(recovered_catalog);
    PersistentMountOperationRecord durable_removed{};
    const bool tombstone_survived = recovered_catalog.initialize(sid, &error) &&
        recovered_journal.lookup(key, sid, &durable_removed, &error) ==
            PersistentMountOperationJournalResult::Found &&
        durable_removed.phase == PersistentMountOperationPhase::Removed &&
        durable_removed.record_revision == 7 &&
        durable_removed.worker_id.bytes[0] == removal.worker_id.bytes[0];
    check("替换后重开可恢复精确 Removed tombstone 与原 Worker 身份",
          tombstone_survived);
    if (!tombstone_survived) return;

    auto target_only = std::vector<PersistentMountDefinition>{};
    check("Removed tombstone 落盘后崩溃仍保留 target .fpm 等待收口",
          recovered_catalog.load_all(&target_only, &error) &&
              target_only.size() == 1 &&
              fastfs_runtime_id_equal(&target_only.front().mount_id,
                                      &target.mount_id) &&
              recovered_journal.remove_mount_if_unreferenced(
                  target.mount_id, 1, &error) == FASTFS_STATUS_BUSY);

    evidence.catalog =
        PersistentMountOperationCatalogObservation::ExactTargetCommitted;
    evidence.observed_catalog_revision = 1;
    const bool recovery_actions =
        reconcile_persistent_mount_operation(durable_removed, evidence) ==
            PersistentMountOperationRecoveryAction::FinalizeRemovedCatalog;
    evidence.catalog = PersistentMountOperationCatalogObservation::Absent;
    const bool absent_action =
        reconcile_persistent_mount_operation(durable_removed, evidence) ==
            PersistentMountOperationRecoveryAction::Removed;
    evidence.catalog = PersistentMountOperationCatalogObservation::Unknown;
    const bool unknown_action =
        reconcile_persistent_mount_operation(durable_removed, evidence) ==
            PersistentMountOperationRecoveryAction::RecoveryPending;
    check("恢复仅对精确 target 给出 finalize；Absent 为终态，Unknown fail closed",
          recovery_actions && absent_action && unknown_action);

    std::vector<uint8_t> foreign_sid;
    check("finalizer 对错误 revision 返回 BUSY、对非所属 SID 隐藏记录",
          world_sid(&foreign_sid) && foreign_sid != sid &&
          recovered_journal.finalize_removed_mount(key, sid, 6, &error) ==
              FASTFS_STATUS_BUSY &&
          recovered_journal.finalize_removed_mount(key, foreign_sid, 7,
              &error) == FASTFS_STATUS_NOT_FOUND);
    const bool finalized = recovered_journal.finalize_removed_mount(
        key, sid, 7, &error) == FASTFS_STATUS_OK &&
        recovered_journal.finalize_removed_mount(key, sid, 7, &error) ==
            FASTFS_STATUS_OK &&
        recovered_catalog.load_all(&target_only, &error) &&
        target_only.empty();
    check("Removed 后才按精确 operation revision 幂等删除 .fpm 且不删墓碑",
          finalized);

    PersistentMountOperationRecord terminal{};
    check("catalog finalization 后同键请求保持 Removed tombstone",
          recovered_journal.lookup(key, sid, &terminal, &error) ==
              PersistentMountOperationJournalResult::Found &&
          terminal.phase == PersistentMountOperationPhase::Removed &&
          terminal.record_revision == 7 &&
          recovered_journal.accept(612, key, sid, target, 0, &replay, &error) ==
              PersistentMountOperationJournalResult::Removed &&
          replay.phase == PersistentMountOperationPhase::Removed &&
          journal.complete_removal(611, key, sid, 7, evidence, &replay, &error) ==
              PersistentMountOperationJournalResult::Removed);

    fastfs_request_key reused_mount_key{};
    reused_mount_key.struct_size = static_cast<uint32_t>(sizeof(reused_mount_key));
    reused_mount_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&reused_mount_key.client_id, 64);
    make_id(&reused_mount_key.request_id, 65);
    PersistentMountOperationRecord reused_mount_operation{};
    const auto reused_result = recovered_journal.accept(613, reused_mount_key,
        sid, target, 0, &reused_mount_operation, &error);
    const bool reused_publish = reused_result ==
            PersistentMountOperationJournalResult::Created
        ? recovered_catalog.save(reused_mount_operation.target_definition,
                                 &error)
        : false;
    const bool reused_mount_seeded =
        reused_result == PersistentMountOperationJournalResult::Created &&
        reused_publish;
    const fastfs_status_t stale_finalize = reused_mount_seeded
        ? recovered_journal.finalize_removed_mount(key, sid, 7, &error)
        : FASTFS_STATUS_INTERNAL;
    const bool target_still_present = recovered_catalog.load_all(
        &target_only, &error);
    const bool old_removed_cannot_delete_reused_mount = reused_mount_seeded &&
        stale_finalize == FASTFS_STATUS_BUSY && target_still_present &&
        target_only.size() == 1 &&
        fastfs_runtime_id_equal(&target_only.front().mount_id,
                                &target.mount_id) &&
        target_only.front().revision == 1;
    if (!old_removed_cannot_delete_reused_mount) {
        std::printf("  reuse finalizer detail accepted=%u publish=%u finalize=%u catalog=%d entries=%zu err=%s\n",
            static_cast<unsigned>(reused_result),
            reused_publish ? 1u : 0u,
            static_cast<unsigned>(stale_finalize),
            target_still_present ? 1 : 0, target_only.size(), error.c_str());
    }
    check("旧 Removed tombstone 不得删除被新非终态 operation 复用的同 revision mount ID",
          old_removed_cannot_delete_reused_mount);
}

void test_launch_protocol_schema(const std::wstring &test_parent,
                                 const std::vector<uint8_t> &sid)
{
    using namespace fastfs::service;
    const std::wstring service_parent = test_parent + L"\\launch-protocol-v3";
    const std::wstring root = service_parent + L"\\mount-catalog";
    std::string error;
    const bool parent_ready = make_directory(service_parent) &&
        set_service_parent_acl(service_parent, sid);
    PersistentMountCatalog catalog(root);
    const bool catalog_ready = parent_ready && catalog.initialize(sid, &error);
    check("launch protocol schema 使用隔离 protected catalog", catalog_ready);
    if (!catalog_ready) return;

    PersistentMountOperationJournal journal(catalog);
    fastfs_request_key key{};
    key.struct_size = static_cast<uint32_t>(sizeof(key));
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, 241);
    make_id(&key.request_id, 242);
    auto target = regular_definition();
    make_id(&target.mount_id, 243);
    PersistentMountOperationRecord accepted{};
    const bool accepted_ok = journal.accept(
        701, key, sid, target, 0, &accepted, &error) ==
            PersistentMountOperationJournalResult::Created;
    PersistentMountOperationRecord accepted_reload{};
    const bool owner_disposition_round_trip = accepted_ok &&
        journal.lookup(key, sid, &accepted_reload, &error) ==
            PersistentMountOperationJournalResult::Found &&
        accepted_reload.owner_disposition ==
            PersistentMountOwnerDisposition::NoOwner;
    check("v4 .fmo 为普通只读持久挂载保存 NoOwner disposition",
          owner_disposition_round_trip);
    const std::string first_pipe =
        "\\\\.\\pipe\\fastfs-mount-0123456789abcdef0123456789abcdef";
    PersistentMountOperationRecoveryEvidence no_worker{};
    no_worker.current_service_epoch = 701;
    no_worker.worker = PersistentMountOperationWorkerObservation::None;
    no_worker.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    no_worker.observed_catalog_revision = 0;
    PersistentMountOperationRecord armed{};
    const bool armed_ok = accepted_ok && journal.arm_launch(
        701, key, accepted.record_revision, no_worker, first_pipe,
        &armed, &error) == PersistentMountOperationJournalResult::Updated;
    check("当前 dispatcher 仅签发 LegacyUnpinned LaunchArmed，旧模式不能误标为已加固",
          armed_ok &&
          accepted.launch_protocol == PersistentMountLaunchProtocol::None &&
          armed.launch_protocol ==
              PersistentMountLaunchProtocol::LegacyUnpinned);
    if (!armed_ok) return;

    const std::wstring operation_path = first_operation_record_path(root);
    std::vector<uint8_t> legacy_v1;
    PersistentMountOperationRecord decoded{};
    const bool v1_built = build_operation_schema_fixture(
        armed, 1, PersistentMountLaunchProtocol::None, &legacy_v1);
    const bool v1_written = v1_built &&
        replace_file_bytes(operation_path, legacy_v1);
    const bool v1_loaded = v1_written && journal.lookup(
        key, sid, &decoded, &error) ==
            PersistentMountOperationJournalResult::Found;
    check("固定 v1 LaunchArmed fixture 带 pipe 仍解码为 LegacyUnpinned",
          v1_loaded && decoded.phase == PersistentMountOperationPhase::LaunchArmed &&
          decoded.worker_control_pipe == first_pipe &&
          decoded.launch_protocol ==
              PersistentMountLaunchProtocol::LegacyUnpinned &&
          decoded.owner_disposition == PersistentMountOwnerDisposition::Unknown);

    std::vector<uint8_t> gated_v3;
    const bool gated_fixture = build_operation_schema_fixture(
        armed, 3, PersistentMountLaunchProtocol::JobPinnedGateV1,
        &gated_v3) && replace_file_bytes(operation_path, gated_v3);
    const bool gated_round_trip = gated_fixture && journal.lookup(
        key, sid, &decoded, &error) ==
            PersistentMountOperationJournalResult::Found &&
        decoded.launch_protocol ==
            PersistentMountLaunchProtocol::JobPinnedGateV1;
    PersistentMountOperationRecord identified{};
    const bool identified_keeps_mode = gated_round_trip &&
        journal.record_worker_identity(701, key, decoded.record_revision,
            45671, UINT64_C(0x1234567801), &identified, &error) ==
                PersistentMountOperationJournalResult::Updated &&
        identified.launch_protocol ==
            PersistentMountLaunchProtocol::JobPinnedGateV1;
    check("v3 gated discriminator 可 round-trip，并由 WorkerIdentified 保留",
          identified_keeps_mode);
    check("v3 历史 .fmo 缺少 owner disposition 时保持 Unknown",
          gated_round_trip &&
              decoded.owner_disposition ==
                  PersistentMountOwnerDisposition::Unknown);

    PersistentMountOperationRecoveryEvidence fenced_death{};
    fenced_death.current_service_epoch = 702;
    fenced_death.worker = PersistentMountOperationWorkerObservation::ExactDead;
    fenced_death.observed_worker_id = identified.worker_id;
    fenced_death.observed_worker_pid = identified.worker_pid;
    fenced_death.observed_worker_creation_time =
        identified.worker_creation_time;
    fenced_death.owner_fenced = true;
    fenced_death.fenced_worker_id = identified.worker_id;
    fenced_death.fenced_worker_pid = identified.worker_pid;
    fenced_death.fenced_worker_creation_time =
        identified.worker_creation_time;
    fenced_death.owner_fence_service_epoch = 702;
    fenced_death.owner_fence_revision = 1;
    fenced_death.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    fenced_death.observed_catalog_revision = 0;
    const std::string retry_pipe =
        "\\\\.\\pipe\\fastfs-mount-fedcba9876543210fedcba9876543210";
    PersistentMountOperationRecord retry{};
    const bool retry_keeps_mode = identified_keeps_mode &&
        journal.retry_after_fenced_death(702, key,
            identified.record_revision, fenced_death, retry_pipe,
            &retry, &error) == PersistentMountOperationJournalResult::Updated &&
        retry.launch_protocol ==
            PersistentMountLaunchProtocol::JobPinnedGateV1;
    PersistentMountOperationRecoveryEvidence no_worker_retry{};
    no_worker_retry.current_service_epoch = 702;
    no_worker_retry.worker = PersistentMountOperationWorkerObservation::None;
    no_worker_retry.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    no_worker_retry.observed_catalog_revision = 0;
    PersistentMountOperationRecord returned{};
    const bool reset_to_none = retry_keeps_mode &&
        journal.return_launch_to_accepted_without_worker(
            702, key, retry.record_revision, retry.worker_control_pipe,
            no_worker_retry, &returned, &error) ==
                PersistentMountOperationJournalResult::Updated &&
        returned.phase == PersistentMountOperationPhase::Accepted &&
        returned.launch_protocol == PersistentMountLaunchProtocol::None;
    check("精确死亡后的 retry 保留协议；确认无 child 回退 Accepted 时清除协议",
          retry_keeps_mode && reset_to_none);

    std::vector<uint8_t> invalid_protocol;
    const bool unknown_rejected = build_operation_schema_fixture(
        armed, 3, static_cast<PersistentMountLaunchProtocol>(99),
        &invalid_protocol) && replace_file_bytes(operation_path, invalid_protocol) &&
        journal.lookup(key, sid, &decoded, &error) ==
            PersistentMountOperationJournalResult::Io;
    std::vector<uint8_t> armed_without_protocol;
    const bool missing_mode_rejected = build_operation_schema_fixture(
        armed, 3, PersistentMountLaunchProtocol::None,
        &armed_without_protocol) &&
        replace_file_bytes(operation_path, armed_without_protocol) &&
        journal.lookup(key, sid, &decoded, &error) ==
            PersistentMountOperationJournalResult::Io;
    std::vector<uint8_t> accepted_with_protocol;
    const bool impossible_phase_mode_rejected = build_operation_schema_fixture(
        accepted, 3, PersistentMountLaunchProtocol::LegacyUnpinned,
        &accepted_with_protocol) &&
        replace_file_bytes(operation_path, accepted_with_protocol) &&
        journal.lookup(key, sid, &decoded, &error) ==
            PersistentMountOperationJournalResult::Io;
    check("未知 discriminator、LaunchArmed 无 discriminator、Accepted 带 discriminator 均拒绝",
          unknown_rejected && missing_mode_rejected &&
          impossible_phase_mode_rejected);

    const std::wstring v2_parent = test_parent + L"\\launch-protocol-v2";
    const std::wstring v2_root = v2_parent + L"\\mount-catalog";
    const bool v2_parent_ready = make_directory(v2_parent) &&
        set_service_parent_acl(v2_parent, sid);
    PersistentMountCatalog v2_catalog(v2_root);
    const bool v2_catalog_ready = v2_parent_ready &&
        v2_catalog.initialize(sid, &error);
    PersistentMountOperationJournal v2_journal(v2_catalog);
    fastfs_request_key cancelled_key{};
    cancelled_key.struct_size = static_cast<uint32_t>(sizeof(cancelled_key));
    cancelled_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&cancelled_key.client_id, 244);
    make_id(&cancelled_key.request_id, 245);
    auto cancelled_target = regular_definition();
    make_id(&cancelled_target.mount_id, 246);
    PersistentMountOperationRecord cancelled{};
    const bool cancelled_ok = v2_catalog_ready &&
        v2_journal.accept(703, cancelled_key, sid, cancelled_target, 0,
            &cancelled, &error) == PersistentMountOperationJournalResult::Created &&
        v2_journal.cancel_accepted(703, cancelled_key, sid,
            cancelled.record_revision, &cancelled, &error) ==
                PersistentMountOperationJournalResult::Updated;
    std::vector<uint8_t> legacy_v2;
    PersistentMountOperationRecord decoded_v2{};
    const bool v2_loaded = cancelled_ok && build_operation_schema_fixture(
        cancelled, 2, PersistentMountLaunchProtocol::None, &legacy_v2) &&
        replace_file_bytes(first_operation_record_path(v2_root), legacy_v2) &&
        v2_journal.lookup(cancelled_key, sid, &decoded_v2, &error) ==
            PersistentMountOperationJournalResult::Found;
    check("固定 v2 Cancelled fixture 向后解码为无 launch protocol",
          v2_loaded && decoded_v2.phase ==
              PersistentMountOperationPhase::Cancelled &&
          decoded_v2.launch_protocol == PersistentMountLaunchProtocol::None &&
          decoded_v2.owner_disposition ==
              PersistentMountOwnerDisposition::Unknown);

    const std::wstring v2_launch_parent =
        test_parent + L"\\launch-protocol-v2-launcharmed";
    const std::wstring v2_launch_root = v2_launch_parent + L"\\mount-catalog";
    const bool v2_launch_parent_ready = make_directory(v2_launch_parent) &&
        set_service_parent_acl(v2_launch_parent, sid);
    PersistentMountCatalog v2_launch_catalog(v2_launch_root);
    const bool v2_launch_catalog_ready = v2_launch_parent_ready &&
        v2_launch_catalog.initialize(sid, &error);
    PersistentMountOperationJournal v2_launch_journal(v2_launch_catalog);
    fastfs_request_key v2_launch_key{};
    v2_launch_key.struct_size = static_cast<uint32_t>(sizeof(v2_launch_key));
    v2_launch_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&v2_launch_key.client_id, 247);
    make_id(&v2_launch_key.request_id, 248);
    auto v2_launch_target = regular_definition();
    make_id(&v2_launch_target.mount_id, 249);
    PersistentMountOperationRecord v2_launch_accepted{};
    PersistentMountOperationRecord v2_launch_armed{};
    const std::string v2_launch_pipe =
        "\\\\.\\pipe\\fastfs-mount-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const bool v2_launch_seeded = v2_launch_catalog_ready &&
        v2_launch_journal.accept(704, v2_launch_key, sid,
            v2_launch_target, 0, &v2_launch_accepted, &error) ==
            PersistentMountOperationJournalResult::Created &&
        v2_launch_journal.arm_launch(
            704, v2_launch_key, v2_launch_accepted.record_revision,
            [&] {
                auto evidence = no_worker;
                evidence.current_service_epoch = 704;
                return evidence;
            }(), v2_launch_pipe, &v2_launch_armed, &error) ==
            PersistentMountOperationJournalResult::Updated;
    std::vector<uint8_t> legacy_v2_launch;
    PersistentMountOperationRecord decoded_v2_launch{};
    const bool v2_launch_rejected = v2_launch_seeded &&
        build_operation_schema_fixture(
            v2_launch_armed, 2, PersistentMountLaunchProtocol::None,
            &legacy_v2_launch) &&
        replace_file_bytes(first_operation_record_path(v2_launch_root),
                           legacy_v2_launch) &&
        v2_launch_journal.lookup(v2_launch_key, sid, &decoded_v2_launch,
                                 &error) ==
            PersistentMountOperationJournalResult::Io;
    check("固定 v2 LaunchArmed 非法 phase 组合被 fail closed 拒绝",
          v2_launch_rejected);

    std::vector<uint8_t> inconsistent_v4;
    const bool inconsistent_owner_rejected =
        build_operation_schema_fixture(
            armed, 4, PersistentMountLaunchProtocol::LegacyUnpinned,
            &inconsistent_v4,
            PersistentMountOwnerDisposition::OwnerPinRequired) &&
        replace_file_bytes(operation_path, inconsistent_v4) &&
        journal.lookup(key, sid, &decoded, &error) ==
            PersistentMountOperationJournalResult::Io;
    check("v4 非 shared operation 伪造 OwnerPinRequired 时 fail closed",
          inconsistent_owner_rejected);

    const std::wstring v5_parent = test_parent + L"\\worker-start-armed-v5";
    const std::wstring v5_root = v5_parent + L"\\mount-catalog";
    PersistentMountCatalog v5_catalog(v5_root);
    PersistentMountOperationJournal v5_journal(v5_catalog);
    const bool v5_catalog_ready = make_directory(v5_parent) &&
        set_service_parent_acl(v5_parent, sid) &&
        v5_catalog.initialize(sid, &error);
    check("WorkerStartArmed v5 使用独立 protected catalog 根",
          v5_catalog_ready);
    fastfs_request_key v5_key{};
    v5_key.struct_size = static_cast<uint32_t>(sizeof(v5_key));
    v5_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&v5_key.client_id, 253);
    make_id(&v5_key.request_id, 254);
    auto v5_target = regular_definition();
    make_id(&v5_target.mount_id, 255);
    const std::string v5_pipe =
        "\\\\.\\pipe\\fastfs-mount-55555555555555555555555555555555";
    PersistentMountOperationRecoveryEvidence v5_no_worker{};
    v5_no_worker.current_service_epoch = 705;
    v5_no_worker.worker = PersistentMountOperationWorkerObservation::None;
    v5_no_worker.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    PersistentMountOperationRecord v5_accepted{};
    PersistentMountOperationRecord v5_armed{};
    const bool v5_seeded = v5_catalog_ready &&
        v5_journal.accept(705, v5_key, sid, v5_target, 0,
                          &v5_accepted, &error) ==
            PersistentMountOperationJournalResult::Created &&
        v5_journal.arm_launch(705, v5_key, v5_accepted.record_revision,
                              v5_no_worker, v5_pipe, &v5_armed, &error) ==
            PersistentMountOperationJournalResult::Updated;
    PersistentMountOperationRecord v5_gated_armed{};
    const bool v5_fixture_written = v5_seeded && [&] {
        std::vector<uint8_t> fixture;
        return build_operation_schema_fixture(
                   v5_armed, 4,
                   PersistentMountLaunchProtocol::JobPinnedGateV1,
                   &fixture) &&
            replace_file_bytes(first_operation_record_path(v5_root), fixture);
    }();
    const bool v5_gated_loaded = v5_fixture_written &&
        v5_journal.lookup(v5_key, sid, &v5_gated_armed, &error) ==
            PersistentMountOperationJournalResult::Found &&
        v5_gated_armed.launch_protocol ==
            PersistentMountLaunchProtocol::JobPinnedGateV1;
    PersistentMountOperationRecord v5_identified{};
    const bool v5_identity = v5_gated_loaded &&
        v5_journal.record_worker_identity(
            705, v5_key, v5_gated_armed.record_revision,
            56705, UINT64_C(0x7050705), &v5_identified, &error) ==
            PersistentMountOperationJournalResult::Updated;
    PersistentMountOperationRecord v5_release_armed{};
    const bool v5_release = v5_identity &&
        v5_journal.arm_worker_start_release(
            705, v5_key, v5_identified.record_revision,
            v5_identified.worker_pid, v5_identified.worker_creation_time,
            &v5_release_armed, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        v5_release_armed.phase ==
            PersistentMountOperationPhase::WorkerStartArmed;
    std::vector<uint8_t> v5_bytes;
    const bool v5_encoded = v5_release &&
        read_file_bytes(first_operation_record_path(v5_root), &v5_bytes) &&
        v5_bytes.size() >= 12 &&
        ((static_cast<uint32_t>(v5_bytes[8]) |
            (static_cast<uint32_t>(v5_bytes[9]) << 8) |
            (static_cast<uint32_t>(v5_bytes[10]) << 16) |
            (static_cast<uint32_t>(v5_bytes[11]) << 24)) == 5);
    check("WorkerStartArmed 在 release 前以 v5 durable CAS 落盘，且 encoder 写入 v5",
          v5_release && v5_encoded);
    PersistentMountOperationRecord stale_release{};
    check("WorkerStartArmed release intent 的 stale revision 被拒绝且不重复递增",
           v5_release &&
               v5_journal.arm_worker_start_release(
                  705, v5_key, v5_identified.record_revision,
                  v5_identified.worker_pid, v5_identified.worker_creation_time,
                  &stale_release, &error) ==
                  PersistentMountOperationJournalResult::Busy &&
               stale_release.phase ==
                   PersistentMountOperationPhase::WorkerStartArmed &&
               stale_release.record_revision == v5_release_armed.record_revision);
    PersistentMountOperationRecord repeated_release{};
    check("WorkerStartArmed 不能从自身 phase 再次 arm 或递增 revision",
          v5_release &&
              v5_journal.arm_worker_start_release(
                  705, v5_key, v5_release_armed.record_revision,
                  v5_release_armed.worker_pid,
                  v5_release_armed.worker_creation_time, &repeated_release,
                  &error) == PersistentMountOperationJournalResult::Busy &&
              repeated_release.phase ==
                  PersistentMountOperationPhase::WorkerStartArmed &&
              repeated_release.record_revision ==
                  v5_release_armed.record_revision);

    std::vector<uint8_t> invalid_v4_start_armed;
    const bool v4_new_phase_rejected = v5_release &&
        build_operation_schema_fixture(
            v5_release_armed, 4,
            PersistentMountLaunchProtocol::JobPinnedGateV1,
            &invalid_v4_start_armed) &&
        replace_file_bytes(first_operation_record_path(v5_root),
                           invalid_v4_start_armed) &&
        v5_journal.lookup(v5_key, sid, &stale_release, &error) ==
            PersistentMountOperationJournalResult::Io;
    check("旧 v4 reader 不接受 WorkerStartArmed 新 phase",
          v4_new_phase_rejected);
    check("v5 reader 接受 WorkerStartArmed fixture",
          v5_release && replace_file_bytes(
              first_operation_record_path(v5_root), v5_bytes) &&
              v5_journal.lookup(v5_key, sid, &stale_release, &error) ==
                  PersistentMountOperationJournalResult::Found &&
              stale_release.phase ==
                  PersistentMountOperationPhase::WorkerStartArmed);

    const std::wstring owner_parent = test_parent + L"\\owner-disposition";
    const std::wstring owner_root = owner_parent + L"\\mount-catalog";
    PersistentMountCatalog owner_catalog(owner_root);
    PersistentMountOperationJournal owner_journal(owner_catalog);
    const bool owner_catalog_ready = make_directory(owner_parent) &&
        set_service_parent_acl(owner_parent, sid) &&
        owner_catalog.initialize(sid, &error);
    check("owner disposition 使用独立 protected catalog 根",
          owner_catalog_ready);
    if (!owner_catalog_ready) return;

    fastfs_request_key shared_key{};
    shared_key.struct_size = static_cast<uint32_t>(sizeof(shared_key));
    shared_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&shared_key.client_id, 251);
    make_id(&shared_key.request_id, 252);
    auto shared_target = shared_definition();
    PersistentMountOperationRecord shared_operation{};
    const bool shared_disposition = owner_journal.accept(
        701, shared_key, sid, shared_target, 0, &shared_operation, &error) ==
            PersistentMountOperationJournalResult::Created &&
        shared_operation.owner_disposition ==
            PersistentMountOwnerDisposition::OwnerPinRequired;
    if (!shared_disposition)
        std::printf("  shared disposition detail: %s\n", error.c_str());
    check("shared-base .fmo 明确标记 OwnerPinRequired，不伪造 NoOwner",
          shared_disposition);
    PersistentMountOperationRecord worker_lookup{};
    const bool worker_lookup_ok = shared_disposition &&
        owner_journal.lookup_active_by_worker(
            shared_operation.worker_id, &worker_lookup, &error) ==
            PersistentMountOperationJournalResult::Found &&
        worker_lookup.owner_disposition ==
            PersistentMountOwnerDisposition::OwnerPinRequired;
    check("Service 可按 stable Worker ID 查找唯一 active owner disposition",
          worker_lookup_ok);
}

void test_worker_plan_launch_arm(
    const std::wstring &test_parent,
    const std::vector<uint8_t> &sid)
{
    using namespace fastfs::service;
    const std::wstring service_parent = test_parent + L"\\worker-plan-service";
    const std::wstring root = service_parent + L"\\mount-catalog";
    std::string error;
    const bool parent_ready = make_directory(service_parent) &&
        set_service_parent_acl(service_parent, sid);
    check("Worker plan launch 使用独立 protected catalog 根", parent_ready);
    if (!parent_ready) return;

    PersistentMountCatalog catalog(root);
    const bool initialized = catalog.initialize(sid, &error);
    check("Worker plan catalog 初始化", initialized);
    if (!initialized) return;
    PersistentMountOperationJournal journal(catalog);

    fastfs_request_key key{};
    key.struct_size = static_cast<uint32_t>(sizeof(key));
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, 211);
    make_id(&key.request_id, 212);
    auto target = regular_definition();
    make_id(&target.mount_id, 213);
    PersistentMountOperationRecord accepted{};
    const bool accepted_ok = journal.accept(
        880, key, sid, target, 0, &accepted, &error) ==
            PersistentMountOperationJournalResult::Created &&
        accepted.phase == PersistentMountOperationPhase::Accepted &&
        accepted.record_revision == 1;
    check("Worker plan launch 从有效 Accepted .fmo 开始", accepted_ok);
    if (!accepted_ok) return;

    const std::string worker_pipe =
        "\\\\.\\pipe\\fastfs-mount-0123456789abcdef0123456789abcdef";
    PersistentMountOperationRecoveryEvidence evidence{};
    evidence.current_service_epoch = 880;
    evidence.worker = PersistentMountOperationWorkerObservation::None;
    evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    evidence.observed_catalog_revision = 0;
    PersistentMountOperationRecord armed{};
    std::wstring plan_path;
    const bool arm_ok = journal.arm_launch_with_worker_plan(
        880, key, sid, 1, evidence, worker_pipe, &plan_path,
        &armed, &error) == PersistentMountOperationJournalResult::Updated &&
        armed.phase == PersistentMountOperationPhase::LaunchArmed &&
        armed.record_revision == 2 && armed.launch_attempts == 1 &&
        !plan_path.empty();
    if (!arm_ok) std::printf("  arm detail: %s\n", error.c_str());
    check("受限 Worker plan 先受保护发布，再提交 LaunchArmed", arm_ok);
    if (!arm_ok) return;

    fastfs::worker::MountWorkerPlan parsed;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    const bool plan_verified = protected_record_acl(plan_path, sid) &&
        fastfs::worker::read_mount_worker_plan(
            plan_path, &parsed, &plan_status, &plan_error) &&
        fastfs_runtime_id_equal(&parsed.mount_id, &target.mount_id) != FALSE &&
        fastfs_runtime_id_equal(&parsed.worker_id, &armed.worker_id) != FALSE &&
        fastfs_request_key_equal(&parsed.request_key, &key) != FALSE &&
        parsed.source == target.source &&
        parsed.mount_point == target.mount_point &&
        parsed.flags == target.flags &&
        parsed.required_capabilities == 0 &&
        parsed.shared_base_section == false;
    check("落盘 plan 的 protected DACL 与 durable .fmo 字段完全匹配",
          plan_verified);

    PersistentMountOperationRecord replay{};
    std::wstring replay_path;
    check("LaunchArmed 后不能重复创建第二次启动或替换 plan",
          journal.arm_launch_with_worker_plan(
              880, key, sid, 1, evidence, worker_pipe, &replay_path,
              &replay, &error) == PersistentMountOperationJournalResult::Busy &&
              replay.phase == PersistentMountOperationPhase::LaunchArmed &&
              replay.record_revision == 2 && replay_path.empty());
    check("LaunchArmed 与 Accepted-only CANCEL 互斥",
          journal.cancel_accepted(880, key, sid, 2, &replay, &error) ==
              PersistentMountOperationJournalResult::Busy &&
              replay.phase == PersistentMountOperationPhase::LaunchArmed);

    fastfs_request_key cancelled_key{};
    cancelled_key.struct_size = static_cast<uint32_t>(sizeof(cancelled_key));
    cancelled_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&cancelled_key.client_id, 214);
    make_id(&cancelled_key.request_id, 215);
    auto cancelled_target = regular_definition();
    make_id(&cancelled_target.mount_id, 216);
    PersistentMountOperationRecord cancelled{};
    const bool cancelled_ok = journal.accept(
        880, cancelled_key, sid, cancelled_target, 0, &cancelled, &error) ==
            PersistentMountOperationJournalResult::Created &&
        journal.cancel_accepted(880, cancelled_key, sid, 1,
            &cancelled, &error) == PersistentMountOperationJournalResult::Updated &&
        cancelled.phase == PersistentMountOperationPhase::Cancelled;
    check("CANCEL 先赢时 durable intent 进入 Cancelled", cancelled_ok);
    if (cancelled_ok) {
        PersistentMountOperationRecord rejected{};
        std::wstring rejected_path;
        check("Cancelled intent 不发布 Worker plan 且不能 LaunchArmed",
              journal.arm_launch_with_worker_plan(
                  880, cancelled_key, sid, 1, evidence, worker_pipe,
                  &rejected_path, &rejected, &error) ==
                  PersistentMountOperationJournalResult::Busy &&
                  rejected.phase == PersistentMountOperationPhase::Cancelled &&
                  rejected_path.empty());
    }

    fastfs_request_key released_key{};
    released_key.struct_size = static_cast<uint32_t>(sizeof(released_key));
    released_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&released_key.client_id, 217);
    make_id(&released_key.request_id, 218);
    auto released_target = regular_definition();
    make_id(&released_target.mount_id, 219);
    PersistentMountOperationRecord released{};
    const bool released_accepted = journal.accept(
        880, released_key, sid, released_target, 0, &released, &error) ==
            PersistentMountOperationJournalResult::Created;
    std::wstring released_plan;
    const bool released_armed = released_accepted &&
        journal.arm_launch_with_worker_plan(880, released_key, sid, 1,
            evidence, worker_pipe, &released_plan, &released, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        released.phase == PersistentMountOperationPhase::LaunchArmed;
    PersistentMountOperationRecoveryEvidence no_worker_evidence{};
    no_worker_evidence.current_service_epoch = 880;
    no_worker_evidence.worker = PersistentMountOperationWorkerObservation::None;
    no_worker_evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    no_worker_evidence.observed_catalog_revision = 0;
    check("Supervisor 确认无存活 Worker 后可将 LaunchArmed 安全退回 Accepted",
          released_armed &&
          journal.return_launch_to_accepted_without_worker(
              880, released_key, released.record_revision, worker_pipe,
              no_worker_evidence, &released, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
          released.phase == PersistentMountOperationPhase::Accepted &&
          released.record_revision == 3 && released.launch_attempts == 0 &&
          released.worker_control_pipe.empty() && !released_plan.empty());
    check("退回 Accepted 后允许精确 CAS CANCEL，不遗留 arm 状态",
          journal.cancel_accepted(880, released_key, sid,
              released.record_revision, &released, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
          released.phase == PersistentMountOperationPhase::Cancelled);
}

} // namespace

void test_operation_reader_atomic_replace(const std::wstring &parent,
                                           const std::vector<uint8_t> &sid,
                                           bool held_too_long = false)
{
    using namespace fastfs::service;
    const auto pin_parent = parent + (held_too_long
        ? L"\\operation-reader-blocked" : L"\\operation-reader-replace");
    PersistentMountCatalog writer_catalog(pin_parent + L"\\catalog");
    PersistentMountOperationJournal writer(writer_catalog);
    std::string error;
    const bool initialized = make_directory(pin_parent) &&
        set_service_parent_acl(pin_parent, sid) && writer_catalog.initialize(sid, &error);
    check("原子替换 reader barrier 使用独立 protected catalog", initialized);
    if (!initialized) return;
    fastfs_request_key key{};
    key.struct_size = sizeof(key);
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, 45);
    make_id(&key.request_id, 55);
    PersistentMountOperationRecord accepted;
    const bool accepted_ok = writer.accept(920, key, sid, regular_definition(), 0,
        &accepted, &error) == PersistentMountOperationJournalResult::Created;
    struct Barrier { HANDLE entered; HANDLE release; } barrier{
        CreateEventW(nullptr, TRUE, FALSE, nullptr),
        CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    PersistentMountCatalog reader_catalog(pin_parent + L"\\catalog");
    const bool reader_ready = accepted_ok && barrier.entered && barrier.release &&
        reader_catalog.initialize(sid, &error);
    check("独立只读对象打开相同 journal 而不引入第二 writer", reader_ready);
    if (!reader_ready) {
        if (barrier.entered) CloseHandle(barrier.entered);
        if (barrier.release) CloseHandle(barrier.release);
        return;
    }
    const auto hook = [](void *context, PersistentMountOperationJournalWritePoint point) noexcept {
        if (point == PersistentMountOperationJournalWritePoint::ReadSnapshotBeforeClose) {
            auto *barrier = static_cast<Barrier *>(context);
            SetEvent(barrier->entered);
            WaitForSingleObject(barrier->release, 5000);
        }
        return false;
    };
    PersistentMountOperationJournal reader(reader_catalog, hook, &barrier);
    PersistentMountOperationRecord old_snapshot;
    PersistentMountOperationJournalResult read_result = PersistentMountOperationJournalResult::Io;
    std::thread observation([&] { read_result = reader.lookup(key, sid, &old_snapshot, nullptr); });
    const bool pinned = WaitForSingleObject(barrier.entered, 3000) == WAIT_OBJECT_0;
    std::thread release_reader([&] { Sleep(held_too_long ? 350 : 50); SetEvent(barrier.release); });
    PersistentMountOperationRecord cancelled;
    const ULONGLONG began = GetTickCount64();
    const auto published = pinned
        ? writer.cancel_accepted(920, key, sid, accepted.record_revision, &cancelled, &error)
        : PersistentMountOperationJournalResult::Io;
    const ULONGLONG elapsed = GetTickCount64() - began;
    SetEvent(barrier.release);
    observation.join();
    release_reader.join();
    if (!held_too_long && published != PersistentMountOperationJournalResult::Updated)
        std::printf("READER_REPLACE_RESULT=%u ERROR=%s\n", static_cast<unsigned>(published), error.c_str());
    if (held_too_long) {
        PersistentMountOperationRecord unchanged;
        check("长时间 reader pin 有界返回 IO，不变更旧 revision 或伪报成功", pinned &&
            published == PersistentMountOperationJournalResult::Io && elapsed < 300 &&
            writer.lookup(key, sid, &unchanged, &error) == PersistentMountOperationJournalResult::Found &&
            unchanged.record_revision == accepted.record_revision &&
            unchanged.phase == PersistentMountOperationPhase::Accepted);
    } else {
        check("reader 短暂 pin 冲突后同一已 flush revision 有界原子替换", pinned &&
            published == PersistentMountOperationJournalResult::Updated &&
            cancelled.phase == PersistentMountOperationPhase::Cancelled && elapsed < 300);
    }
    check("并发 reader 读回的是完整旧 revision 而不是拼接记录",
        read_result == PersistentMountOperationJournalResult::Found &&
        old_snapshot.phase == PersistentMountOperationPhase::Accepted &&
        old_snapshot.record_revision == accepted.record_revision);
    CloseHandle(barrier.entered);
    CloseHandle(barrier.release);
}

void test_temporary_mount_contract(const std::wstring &parent,
                                   const std::vector<uint8_t> &sid)
{
    using namespace fastfs::service;
    const auto temp_parent = parent + L"\\temporary-contract";
    PersistentMountCatalog catalog(temp_parent + L"\\catalog");
    PersistentMountOperationJournal journal(catalog);
    std::string error;
    const bool initialized = make_directory(temp_parent) &&
        set_service_parent_acl(temp_parent, sid) && catalog.initialize(sid, &error);
    check("临时生命周期使用独立 protected receipt 根", initialized);
    if (!initialized) return;
    fastfs_request_key key{};
    key.struct_size = sizeof(key);
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, 44);
    make_id(&key.request_id, 54);
    auto target = regular_definition();
    target.lifetime = MountLifetime::Temporary;
    target.maximum_recovery_attempts = 1;
    PersistentMountOperationRecord operation;
    const bool accepted = journal.accept(910, key, sid, target, 0, &operation, &error) ==
        PersistentMountOperationJournalResult::Created;
    check("临时 Accepted 持久记录明确 v2 生命周期而不是自动恢复配置", accepted);
    PersistentMountOperationRecoveryEvidence evidence;
    evidence.current_service_epoch = 910;
    evidence.worker = PersistentMountOperationWorkerObservation::None;
    evidence.catalog = PersistentMountOperationCatalogObservation::AtExpectedRevision;
    check("临时 Accepted 仅原 epoch 可首次启动", accepted &&
        reconcile_persistent_mount_operation(operation, evidence) ==
            PersistentMountOperationRecoveryAction::StartNeverLaunched);
    evidence.current_service_epoch = 911;
    PersistentMountOperationRecord rejected;
    check("临时旧 epoch 未启动请求不启动替代 Worker", accepted &&
        reconcile_persistent_mount_operation(operation, evidence) ==
            PersistentMountOperationRecoveryAction::RecoveryPending &&
        journal.arm_launch(911, key, operation.record_revision, evidence,
            "\\\\.\\pipe\\fastfs-mount-11111111111111111111111111111111",
            &rejected, &error) == PersistentMountOperationJournalResult::Busy);
    PersistentMountOperationRecord restored;
    check("临时请求保留诊断身份且跨 epoch 拒绝首启不修改记录", accepted &&
        journal.lookup(key, sid, &restored, &error) ==
            PersistentMountOperationJournalResult::Found &&
        restored.record_revision == operation.record_revision &&
        restored.target_definition.lifetime == MountLifetime::Temporary);
    evidence.current_service_epoch = 910;
    PersistentMountOperationRecord armed, identified;
    const bool identified_ok = accepted &&
        journal.arm_launch(910, key, operation.record_revision, evidence,
            "\\\\.\\pipe\\fastfs-mount-22222222222222222222222222222222",
            &armed, &error) == PersistentMountOperationJournalResult::Updated &&
        journal.record_worker_identity(910, key, armed.record_revision,
            45678, 0x33445566, &identified, &error) ==
                PersistentMountOperationJournalResult::Updated;
    evidence.current_service_epoch = 911;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
    evidence.observed_worker_id = identified.worker_id;
    evidence.observed_worker_pid = identified.worker_pid;
    evidence.observed_worker_creation_time = identified.worker_creation_time;
    check("临时精确存活原 Worker 允许仅重绑定而不是新进程恢复", identified_ok &&
        reconcile_persistent_mount_operation(identified, evidence) ==
            PersistentMountOperationRecoveryAction::ReattachExistingWorker);
    evidence.worker = PersistentMountOperationWorkerObservation::ExactDead;
    evidence.owner_fenced = true;
    evidence.fenced_worker_id = identified.worker_id;
    evidence.fenced_worker_pid = identified.worker_pid;
    evidence.fenced_worker_creation_time = identified.worker_creation_time;
    evidence.owner_fence_service_epoch = 911;
    evidence.owner_fence_revision = identified.record_revision;
    check("临时精确死亡且已 fence 仍禁止重试和创建替代进程", identified_ok &&
        reconcile_persistent_mount_operation(identified, evidence) ==
            PersistentMountOperationRecoveryAction::RecoveryPending &&
        journal.retry_after_fenced_death(911, key, identified.record_revision,
            evidence, "\\\\.\\pipe\\fastfs-mount-33333333333333333333333333333333",
            &rejected, &error) == PersistentMountOperationJournalResult::Busy);
    check("临时未提交 cutpoint 缺少当前 registration clearance 仍拒绝假 Removed",
          identified_ok && journal.complete_expired_temporary_mount(911, key, sid,
              identified.record_revision, evidence, &rejected, &error) ==
                  PersistentMountOperationJournalResult::Busy);

    evidence.current_service_epoch = 910;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactAlive;
    evidence.worker_registration_matches = true;
    evidence.registration_epoch = 910;
    evidence.worker_control_ready = true;
    PersistentMountOperationRecord published, committed, ready;
    const bool ready_ok = identified_ok &&
        journal.publish_ready_worker_mount_target(910, key, identified.record_revision,
            evidence, &published, &error) == PersistentMountOperationJournalResult::CatalogPublished &&
        (evidence.catalog = PersistentMountOperationCatalogObservation::ExactTargetCommitted,
         evidence.observed_catalog_revision = identified.target_definition.revision,
         journal.record_catalog_commit(910, key, identified.record_revision, evidence, &committed, &error)) ==
            PersistentMountOperationJournalResult::Updated &&
        journal.confirm_ready(910, key, committed.record_revision, evidence, &ready, &error) ==
            PersistentMountOperationJournalResult::Updated;
    check("SHARE-148 旧 epoch 临时 fixture 只有真实 READY evidence/canonical catalog 才提交", ready_ok);
    if (!ready_ok) return;
    evidence.current_service_epoch = 911;
    evidence.worker = PersistentMountOperationWorkerObservation::ExactDead;
    evidence.worker_registration_matches = false;
    evidence.worker_registration_cleared = true;
    evidence.registration_epoch = 911;
    evidence.worker_control_ready = false;
    evidence.owner_fence_revision = ready.record_revision;
    const auto attempt = [&](const PersistentMountOperationRecoveryEvidence &proof,
                             uint64_t revision, const std::vector<uint8_t> &caller) {
        return journal.complete_expired_temporary_mount(proof.current_service_epoch, key,
            caller, revision, proof, &rejected, &error);
    };
    auto bad = evidence;
    bad.worker = PersistentMountOperationWorkerObservation::ExactAlive;
    check("SHARE-148 存活/未知 Worker 不得借旧 epoch 清理 .fpm",
          attempt(bad, ready.record_revision, sid) == PersistentMountOperationJournalResult::Busy &&
          (bad.worker = PersistentMountOperationWorkerObservation::Unknown,
           attempt(bad, ready.record_revision, sid)) == PersistentMountOperationJournalResult::Busy);
    bad = evidence;
    ++bad.observed_worker_creation_time;
    check("SHARE-148 PID/create-time 不匹配拒绝清理", attempt(bad, ready.record_revision, sid) ==
        PersistentMountOperationJournalResult::Busy);
    bad = evidence;
    bad.worker_registration_cleared = false;
    check("SHARE-148 缺少当前 registration 缺席证明拒绝清理", attempt(bad, ready.record_revision, sid) ==
        PersistentMountOperationJournalResult::Busy);
    bad = evidence;
    bad.registration_epoch = 910;
    check("SHARE-148 旧 registration epoch 不能当作当前 clearance", attempt(bad, ready.record_revision, sid) ==
        PersistentMountOperationJournalResult::Busy);
    bad = evidence;
    bad.owner_fenced = false;
    check("SHARE-148 未知 owner fence 不能由 NoOwner 标签单独替代", attempt(bad, ready.record_revision, sid) ==
        PersistentMountOperationJournalResult::Busy);
    bad = evidence;
    bad.current_service_epoch = 910;
    bad.registration_epoch = 910;
    bad.owner_fence_service_epoch = 910;
    check("SHARE-148 同 epoch 仍走原通用 REMOVE，不能绕过 READY", attempt(bad, ready.record_revision, sid) ==
        PersistentMountOperationJournalResult::Busy);
    check("SHARE-148 stale revision CAS 拒绝且 receipt 不变", attempt(evidence, ready.record_revision - 1, sid) ==
        PersistentMountOperationJournalResult::Busy && rejected.record_revision == ready.record_revision);
    std::vector<uint8_t> foreign;
    PSID raw_foreign = nullptr;
    if (ConvertStringSidToSidW(L"S-1-5-21-111-222-333-444", &raw_foreign)) {
        foreign.assign(static_cast<uint8_t *>(raw_foreign),
            static_cast<uint8_t *>(raw_foreign) + GetLengthSid(raw_foreign));
        LocalFree(raw_foreign);
    }
    check("SHARE-148 其他 SID 查不到私有临时 receipt", !foreign.empty() &&
        attempt(evidence, ready.record_revision, foreign) == PersistentMountOperationJournalResult::NotFound);
    const bool removed = attempt(evidence, ready.record_revision, sid) ==
        PersistentMountOperationJournalResult::Updated &&
        rejected.phase == PersistentMountOperationPhase::Removed &&
        rejected.worker_pid == ready.worker_pid && rejected.worker_creation_time == ready.worker_creation_time &&
        rejected.launch_attempts == 1 && rejected.retry_history.empty();
    check("SHARE-148 exact-dead/NoOwner 旧临时直接发布 Removed、不生成 replacement", removed);
    check("SHARE-148 只在 durable Removed 后精确删除 .fpm，finalizer 幂等",
        removed && journal.finalize_removed_mount(key, sid, rejected.record_revision, &error) == FASTFS_STATUS_OK &&
        journal.finalize_removed_mount(key, sid, rejected.record_revision, &error) == FASTFS_STATUS_OK);
}

void test_temporary_uncommitted_removal(const std::wstring &parent,
                                        const std::vector<uint8_t> &sid)
{
    using namespace fastfs::service;
    for (unsigned variant = 0; variant != 3; ++variant) {
        const std::wstring base = parent + L"\\temporary-uncommitted-" + std::to_wstring(variant);
        const std::wstring root = base + L"\\catalog";
        PersistentMountCatalog catalog(root);
        JournalFaultPlan fault;
        PersistentMountOperationJournal journal(catalog, inject_journal_fault, &fault);
        std::string error;
        fastfs_request_key key{};
        key.struct_size = sizeof(key);
        key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&key.client_id, 81);
        make_id(&key.request_id, 91);
        auto definition = regular_definition();
        definition.lifetime = MountLifetime::Temporary;
        definition.maximum_recovery_attempts = 1;
        PersistentMountOperationRecord accepted, armed, identified, out;
        PersistentMountOperationRecoveryEvidence proof;
        proof.current_service_epoch = 1200;
        proof.worker = PersistentMountOperationWorkerObservation::None;
        proof.catalog = PersistentMountOperationCatalogObservation::AtExpectedRevision;
        const bool seeded = make_directory(base) && set_service_parent_acl(base, sid) &&
            catalog.initialize(sid, &error) &&
            journal.accept(1200, key, sid, definition, 0, &accepted, &error) ==
                PersistentMountOperationJournalResult::Created &&
            journal.arm_launch(1200, key, accepted.record_revision, proof,
                "\\\\.\\pipe\\fastfs-mount-44444444444444444444444444444444", &armed, &error) ==
                PersistentMountOperationJournalResult::Updated;
        check("SHARE-149 未提交首启使用独立受保护 catalog/LaunchArmed", seeded);
        if (!seeded) continue;
        proof.current_service_epoch = 1201;
        proof.worker = PersistentMountOperationWorkerObservation::ExactDead;
        proof.worker_registration_cleared = true;
        proof.registration_epoch = 1201;
        proof.owner_fenced = true;
        proof.fenced_worker_id = proof.observed_worker_id = armed.worker_id;
        proof.owner_fence_service_epoch = 1201;
        proof.owner_fence_revision = armed.record_revision;
        check("SHARE-149 无 PID 的 LaunchArmed 即使声称 ExactDead 也不产生终态",
            journal.complete_expired_temporary_mount(1201, key, sid, armed.record_revision,
                proof, &out, &error) == PersistentMountOperationJournalResult::Busy);
        const bool identity_ready = journal.record_worker_identity(1200, key, armed.record_revision,
            45679, 0x55667788, &identified, &error) == PersistentMountOperationJournalResult::Updated;
        check("SHARE-149 精确 PID/create-time 已持久但 commit revision 保持零",
            identity_ready && identified.committed_catalog_revision == 0);
        if (!identity_ready) continue;
        proof.observed_worker_pid = proof.fenced_worker_pid = identified.worker_pid;
        proof.observed_worker_creation_time = proof.fenced_worker_creation_time = identified.worker_creation_time;
        proof.owner_fence_revision = identified.record_revision;
        auto attempt = [&](const PersistentMountOperationRecoveryEvidence &evidence) {
            return journal.complete_expired_temporary_mount(1201, key, sid, identified.record_revision,
                evidence, &out, &error);
        };
        auto bad = proof;
        bad.worker = PersistentMountOperationWorkerObservation::ExactAlive;
        check("SHARE-149 未提交 Worker 存活/未知仍保留 receipt",
            attempt(bad) == PersistentMountOperationJournalResult::Busy &&
            (bad.worker = PersistentMountOperationWorkerObservation::Unknown,
             attempt(bad)) == PersistentMountOperationJournalResult::Busy);
        bad = proof;
        ++bad.observed_worker_creation_time;
        check("SHARE-149 未提交 Worker 创建时间不符拒绝终态", attempt(bad) == PersistentMountOperationJournalResult::Busy);
        bad = proof;
        bad.worker_registration_matches = true;
        check("SHARE-149 存在当前注册即使声称 clearance 也拒绝终态", attempt(bad) == PersistentMountOperationJournalResult::Busy);
        check("SHARE-149 未提交 receipt 的 stale CAS 不能发布终态",
            journal.complete_expired_temporary_mount(1201, key, sid, identified.record_revision - 1,
                proof, &out, &error) == PersistentMountOperationJournalResult::Busy);
        if (variant != 0) {
            auto published = identified.target_definition;
            if (variant == 2) published.source += "-conflict";
            check("SHARE-149 发布未写 commit receipt 的 catalog fixture",
                catalog.save(published, &error));
            if (variant == 2) {
                check("SHARE-149 同 revision 但不同内容的 .fpm 拒绝清理",
                    attempt(proof) == PersistentMountOperationJournalResult::Conflict &&
                    out.phase == PersistentMountOperationPhase::WorkerIdentified &&
                    out.record_revision == identified.record_revision);
                continue;
            }
        }
        if (variant == 0) {
            arm_journal_fault(&fault, PersistentMountOperationJournalWritePoint::AfterFlushBeforeReplace);
            check("SHARE-149 replace 前失败保持 identified，不能提前 finalizer",
                attempt(proof) == PersistentMountOperationJournalResult::Io &&
                journal.lookup(key, sid, &out, &error) == PersistentMountOperationJournalResult::Found &&
                out.phase == PersistentMountOperationPhase::WorkerIdentified &&
                out.record_revision == identified.record_revision &&
                journal.finalize_removed_mount(key, sid, identified.record_revision, &error) == FASTFS_STATUS_BUSY);
        }
        if (variant == 1) arm_journal_fault(&fault,
            PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify);
        const auto result = attempt(proof);
        PersistentMountOperationRecord removed;
        PersistentMountOperationJournal reopened(catalog);
        const bool terminal = result == (variant == 1 ? PersistentMountOperationJournalResult::Io
                                                     : PersistentMountOperationJournalResult::Updated) &&
            reopened.lookup(key, sid, &removed, &error) == PersistentMountOperationJournalResult::Found &&
            removed.phase == PersistentMountOperationPhase::Removed && removed.committed_catalog_revision == 0 &&
            removed.record_revision == identified.record_revision + 1 &&
            removed.worker_pid == identified.worker_pid && removed.worker_creation_time == identified.worker_creation_time &&
            removed.launch_attempts == 1 && removed.retry_history.empty();
        check("SHARE-149 未提交 Removed（含 replace 回包丢失）保持真实 commit=0/原 Worker 身份", terminal);
        if (!terminal) continue;
        const std::wstring path = first_operation_record_path(root);
        std::vector<uint8_t> canonical, fixture;
        check("SHARE-149 仅未提交临时 Removed 编码显式 v7", read_file_bytes(path, &canonical) &&
            canonical.size() > 12 && canonical[8] == 7 && canonical[9] == 0 && canonical[10] == 0 && canonical[11] == 0);
        const auto rejects = [&](const PersistentMountOperationRecord &record, uint32_t version,
                                 PersistentMountLaunchProtocol protocol, PersistentMountOwnerDisposition owner) {
            const bool rejected = build_operation_schema_fixture(record, version, protocol, &fixture, owner) &&
                replace_file_bytes(path, fixture) &&
                reopened.lookup(key, sid, &out, &error) == PersistentMountOperationJournalResult::Io;
            return replace_file_bytes(path, canonical) && rejected;
        };
        check("SHARE-149 旧 v4/v5 不得偷带无 commit 的 Removed",
            rejects(removed, 4, removed.launch_protocol, removed.owner_disposition) &&
            rejects(removed, 5, removed.launch_protocol, removed.owner_disposition));
        check("SHARE-149 v7 不接受普通 identified/未知 owner/gated protocol",
            rejects(identified, 7, identified.launch_protocol, identified.owner_disposition) &&
            rejects(removed, 7, removed.launch_protocol, PersistentMountOwnerDisposition::Unknown) &&
            rejects(removed, 7, PersistentMountLaunchProtocol::JobPinnedGateV1, removed.owner_disposition));
        check("SHARE-149 durable 终态后的 .fpm finalizer 幂等（缺席或 exact target）",
            reopened.finalize_removed_mount(key, sid, removed.record_revision, &error) == FASTFS_STATUS_OK &&
            reopened.finalize_removed_mount(key, sid, removed.record_revision, &error) == FASTFS_STATUS_OK);
    }
}

void test_failed_temporary_launch(const std::wstring &parent,
                                  const std::vector<uint8_t> &sid)
{
    using namespace fastfs::service;
    for (unsigned variant = 0; variant != 3; ++variant) {
        const auto base = parent + L"\\failed-temporary-" + std::to_wstring(variant);
        PersistentMountCatalog catalog(base + L"\\catalog");
        JournalFaultPlan fault;
        PersistentMountOperationJournal journal(catalog, inject_journal_fault, &fault);
        std::string error;
        fastfs_request_key key{};
        key.struct_size = sizeof(key); key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&key.client_id, 121); make_id(&key.request_id, 131);
        auto definition = regular_definition();
        definition.lifetime = MountLifetime::Temporary;
        definition.maximum_recovery_attempts = 1;
        PersistentMountOperationRecord accepted, armed, identified, out;
        PersistentMountOperationRecoveryEvidence proof;
        proof.current_service_epoch = 1400;
        proof.worker = PersistentMountOperationWorkerObservation::None;
        proof.catalog = PersistentMountOperationCatalogObservation::AtExpectedRevision;
        std::wstring plan;
        const bool seeded = make_directory(base) && set_service_parent_acl(base, sid) &&
            catalog.initialize(sid, &error) &&
            journal.accept(1400, key, sid, definition, 0, &accepted, &error) == PersistentMountOperationJournalResult::Created &&
            journal.arm_launch_with_worker_plan(1400, key, sid, accepted.record_revision, proof,
                "\\\\.\\pipe\\fastfs-mount-66666666666666666666666666666666", &plan, &armed, &error,
                PersistentMountLaunchProtocol::TemporaryJobScopedV1) == PersistentMountOperationJournalResult::Updated &&
            journal.record_worker_identity(1400, key, armed.record_revision, 45680, 0x66778899,
                &identified, &error) == PersistentMountOperationJournalResult::Updated;
        check("CONTRACT-04 当前 epoch 临时首启停在 WorkerIdentified/commit=0", seeded);
        if (!seeded) continue;
        proof.worker = PersistentMountOperationWorkerObservation::ExactDead;
        proof.observed_worker_id = proof.fenced_worker_id = identified.worker_id;
        proof.observed_worker_pid = proof.fenced_worker_pid = identified.worker_pid;
        proof.observed_worker_creation_time = proof.fenced_worker_creation_time = identified.worker_creation_time;
        proof.worker_registration_cleared = true;
        proof.registration_epoch = proof.owner_fence_service_epoch = 1400;
        proof.owner_fenced = true;
        proof.owner_fence_revision = identified.record_revision;
        auto attempt = [&](const auto &evidence, uint64_t revision) {
            return journal.complete_failed_temporary_mount(1400, key, sid, revision, evidence, &out, &error);
        };
        auto bad = proof;
        bad.worker = PersistentMountOperationWorkerObservation::ExactAlive;
        check("CONTRACT-04 活 Worker 不能用失败清理入口", attempt(bad, identified.record_revision) == PersistentMountOperationJournalResult::Busy);
        bad.worker = PersistentMountOperationWorkerObservation::Unknown;
        check("CONTRACT-04 未知 Worker 不能推断死亡", attempt(bad, identified.record_revision) == PersistentMountOperationJournalResult::Busy);
        bad = proof; ++bad.observed_worker_creation_time;
        check("CONTRACT-04 创建时间不符不能清理", attempt(bad, identified.record_revision) == PersistentMountOperationJournalResult::Busy);
        bad = proof; bad.worker_registration_cleared = false;
        check("CONTRACT-04 缺 claim 释放证明不能清理", attempt(bad, identified.record_revision) == PersistentMountOperationJournalResult::Busy);
        bad = proof; bad.worker_registration_matches = true;
        check("CONTRACT-04 active registration 不能被 clearance 声明覆盖", attempt(bad, identified.record_revision) == PersistentMountOperationJournalResult::Busy);
        bad = proof; ++bad.registration_epoch;
        check("CONTRACT-04 非当前 registration epoch 不能清理", attempt(bad, identified.record_revision) == PersistentMountOperationJournalResult::Busy);
        bad = proof; ++bad.owner_fence_revision;
        check("CONTRACT-04 owner fence 与 CAS 必须精确", attempt(bad, identified.record_revision) == PersistentMountOperationJournalResult::Busy &&
            attempt(proof, identified.record_revision - 1) == PersistentMountOperationJournalResult::Busy);
        check("CONTRACT-04 当前 epoch 不得借用旧 epoch 清理入口",
            journal.complete_expired_temporary_mount(1400, key, sid, identified.record_revision, proof, &out, &error) == PersistentMountOperationJournalResult::Busy);
        bad = proof; bad.current_service_epoch = 1401;
        check("CONTRACT-04 旧 epoch 不得借用当前失败清理入口",
            journal.complete_failed_temporary_mount(1401, key, sid, identified.record_revision, bad, &out, &error) == PersistentMountOperationJournalResult::Busy);
        if (variant != 0) {
            auto target = identified.target_definition;
            if (variant == 2) target.source += "-conflict";
            check("CONTRACT-04 发布尚未写 commit receipt 的 catalog fixture", catalog.save(target, &error));
            check("CONTRACT-04 catalog 已发布（含 exact target）均保留 receipt", attempt(proof, identified.record_revision) == PersistentMountOperationJournalResult::Conflict &&
                out.phase == PersistentMountOperationPhase::WorkerIdentified && out.record_revision == identified.record_revision);
            continue;
        }
        arm_journal_fault(&fault, PersistentMountOperationJournalWritePoint::AfterFlushBeforeReplace);
        check("CONTRACT-04 replace 前失败不能提前 finalizer",
            attempt(proof, identified.record_revision) == PersistentMountOperationJournalResult::Io &&
            journal.finalize_removed_mount(key, sid, identified.record_revision, &error) == FASTFS_STATUS_BUSY);
        arm_journal_fault(&fault, PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify);
        const auto result = attempt(proof, identified.record_revision);
        PersistentMountOperationJournal reopened(catalog);
        const bool removed = result == PersistentMountOperationJournalResult::Io &&
            reopened.lookup(key, sid, &out, &error) == PersistentMountOperationJournalResult::Found &&
            out.phase == PersistentMountOperationPhase::Removed && out.service_epoch == 1400 &&
            out.record_revision == identified.record_revision + 1 && out.committed_catalog_revision == 0 &&
            out.worker_pid == identified.worker_pid && out.worker_creation_time == identified.worker_creation_time;
        check("CONTRACT-04 durable Removed 保留真实 commit=0、Worker 身份及单调 revision", removed);
        check("CONTRACT-04 durable 后幂等清 catalog，保留 operation 与 plan", removed &&
            reopened.finalize_removed_mount(key, sid, out.record_revision, &error) == FASTFS_STATUS_OK &&
            reopened.finalize_removed_mount(key, sid, out.record_revision, &error) == FASTFS_STATUS_OK &&
            GetFileAttributesW(plan.c_str()) != INVALID_FILE_ATTRIBUTES &&
            reopened.lookup(key, sid, &out, &error) == PersistentMountOperationJournalResult::Found);
    }
}

void test_current_epoch_failed_temporary_removal(const std::wstring &parent,
                                                const std::vector<uint8_t> &sid)
{
    using namespace fastfs::service;
    constexpr uint64_t epoch = 1500;
    for (unsigned variant = 0; variant != 4; ++variant) {
        const auto base = parent + L"\\fa06-failed-temporary-" + std::to_wstring(variant);
        const auto root = base + L"\\catalog";
        PersistentMountCatalog catalog(root);
        JournalFaultPlan fault;
        PersistentMountOperationJournal journal(catalog, inject_journal_fault, &fault);
        std::string error;
        fastfs_request_key key{};
        key.struct_size = sizeof(key);
        key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&key.client_id, 121); make_id(&key.request_id, 131);
        auto definition = regular_definition();
        definition.lifetime = MountLifetime::Temporary;
        definition.maximum_recovery_attempts = 1;
        PersistentMountOperationRecord accepted, armed, identified, out;
        PersistentMountOperationRecoveryEvidence proof;
        proof.current_service_epoch = epoch;
        proof.worker = PersistentMountOperationWorkerObservation::None;
        proof.catalog = PersistentMountOperationCatalogObservation::AtExpectedRevision;
        std::wstring plan;
        const auto protocol = variant == 3 ? PersistentMountLaunchProtocol::LegacyUnpinned
                                          : PersistentMountLaunchProtocol::TemporaryJobScopedV1;
        const bool seeded = make_directory(base) && set_service_parent_acl(base, sid) &&
            catalog.initialize(sid, &error) &&
            journal.accept(epoch, key, sid, definition, 0, &accepted, &error) ==
                PersistentMountOperationJournalResult::Created &&
            journal.arm_launch_with_worker_plan(epoch, key, sid, accepted.record_revision, proof,
                "\\\\.\\pipe\\fastfs-mount-66666666666666666666666666666666", &plan, &armed,
                &error, protocol) == PersistentMountOperationJournalResult::Updated &&
            journal.record_worker_identity(epoch, key, armed.record_revision, 45680, 0x66778899,
                &identified, &error) == PersistentMountOperationJournalResult::Updated;
        check("FA06.23 首启失败夹具保存原 Worker 身份及 commit=0", seeded &&
            identified.phase == PersistentMountOperationPhase::WorkerIdentified &&
            identified.committed_catalog_revision == 0 && identified.expected_catalog_revision == 0);
        if (!seeded) continue;
        proof.worker = PersistentMountOperationWorkerObservation::ExactDead;
        proof.observed_worker_id = proof.fenced_worker_id = identified.worker_id;
        proof.observed_worker_pid = proof.fenced_worker_pid = identified.worker_pid;
        proof.observed_worker_creation_time = proof.fenced_worker_creation_time = identified.worker_creation_time;
        proof.worker_registration_cleared = true;
        proof.registration_epoch = proof.owner_fence_service_epoch = epoch;
        proof.owner_fenced = true;
        proof.owner_fence_revision = identified.record_revision;
        const auto attempt = [&](const PersistentMountOperationRecoveryEvidence &evidence) {
            return journal.complete_failed_temporary_mount(epoch, key, sid,
                identified.record_revision, evidence, &out, &error);
        };
        if (variant == 3) {
            check("FA06.23 Legacy 即使策略兼容且证明完整仍不走新入口",
                attempt(proof) == PersistentMountOperationJournalResult::Busy);
            continue;
        }
        if (variant == 0) {
            auto bad = proof;
            bad.current_service_epoch = bad.registration_epoch = bad.owner_fence_service_epoch = epoch + 1;
            check("FA06.23 新入口拒绝旧 epoch 记录", journal.complete_failed_temporary_mount(
                epoch + 1, key, sid, identified.record_revision, bad, &out, &error) ==
                    PersistentMountOperationJournalResult::Busy);
            bad = proof; bad.worker = PersistentMountOperationWorkerObservation::ExactAlive;
            check("FA06.23 存活或未知 Worker 不能退役", attempt(bad) == PersistentMountOperationJournalResult::Busy &&
                (bad.worker = PersistentMountOperationWorkerObservation::Unknown,
                 attempt(bad)) == PersistentMountOperationJournalResult::Busy);
            bad = proof; ++bad.observed_worker_creation_time;
            check("FA06.23 Worker tuple 不符拒绝", attempt(bad) == PersistentMountOperationJournalResult::Busy);
            bad = proof; bad.worker_registration_matches = true;
            check("FA06.23 注册仍在或无当前缺席证明均拒绝",
                attempt(bad) == PersistentMountOperationJournalResult::Busy &&
                (bad = proof, bad.worker_registration_cleared = false,
                 attempt(bad)) == PersistentMountOperationJournalResult::Busy &&
                (bad = proof, bad.registration_epoch = 0,
                 attempt(bad)) == PersistentMountOperationJournalResult::Busy);
            bad = proof; bad.owner_fenced = false;
            check("FA06.23 缺 owner fence 或 fence revision 过期拒绝",
                attempt(bad) == PersistentMountOperationJournalResult::Busy &&
                (bad = proof, --bad.owner_fence_revision,
                 attempt(bad)) == PersistentMountOperationJournalResult::Busy);
            check("FA06.23 过期 CAS 不改变原记录", journal.complete_failed_temporary_mount(
                epoch, key, sid, identified.record_revision - 1, proof, &out, &error) ==
                    PersistentMountOperationJournalResult::Busy && out.record_revision == identified.record_revision);
            bad = proof; bad.catalog = PersistentMountOperationCatalogObservation::Unknown;
            check("FA06.23 未知 catalog 证据不推断 absent",
                attempt(bad) == PersistentMountOperationJournalResult::Busy);
            arm_journal_fault(&fault, PersistentMountOperationJournalWritePoint::AfterFlushBeforeReplace);
            check("FA06.23 replace 前失败保留原记录且不能提前 finalizer",
                attempt(proof) == PersistentMountOperationJournalResult::Io &&
                journal.lookup(key, sid, &out, &error) == PersistentMountOperationJournalResult::Found &&
                out.phase == PersistentMountOperationPhase::WorkerIdentified &&
                out.record_revision == identified.record_revision &&
                journal.finalize_removed_mount(key, sid, out.record_revision, &error) == FASTFS_STATUS_BUSY);
        }
        if (variant == 2) {
            check("FA06.23 已发布 exact target 也不冒充初始 catalog 缺席",
                catalog.save(identified.target_definition, &error) &&
                attempt(proof) == PersistentMountOperationJournalResult::Conflict &&
                out.phase == PersistentMountOperationPhase::WorkerIdentified &&
                out.record_revision == identified.record_revision);
            continue;
        }
        if (variant == 1)
            arm_journal_fault(&fault, PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify);
        const auto result = attempt(proof);
        PersistentMountOperationJournal reopened(catalog);
        PersistentMountOperationRecord removed;
        std::vector<uint8_t> bytes;
        const bool terminal = result == (variant == 1 ? PersistentMountOperationJournalResult::Io
                                                     : PersistentMountOperationJournalResult::Updated) &&
            reopened.lookup(key, sid, &removed, &error) == PersistentMountOperationJournalResult::Found &&
            removed.phase == PersistentMountOperationPhase::Removed && removed.service_epoch == epoch &&
            removed.record_revision == identified.record_revision + 1 &&
            removed.worker_pid == identified.worker_pid && removed.worker_creation_time == identified.worker_creation_time &&
            removed.committed_catalog_revision == 0 && removed.retry_history.empty() &&
            read_file_bytes(first_operation_record_path(root), &bytes) && bytes.size() > 12 && bytes[8] == 8;
        check("FA06.23 durable Removed 可在 replace 回报失败后重读且保持 v8/commit0", terminal);
        if (!terminal) continue;
        auto late_ready = proof;
        late_ready.worker = PersistentMountOperationWorkerObservation::ExactAlive;
        late_ready.worker_registration_matches = true;
        late_ready.worker_registration_cleared = false;
        late_ready.worker_control_ready = true;
        check("FA06.23 已退役 CAS 阻止迟到 READY 发布 catalog",
            reopened.publish_ready_worker_mount_target(epoch, key, identified.record_revision,
                late_ready, &out, &error) == PersistentMountOperationJournalResult::Busy);
        check("FA06.23 tombstone 后 finalizer 幂等",
            reopened.finalize_removed_mount(key, sid, removed.record_revision, &error) == FASTFS_STATUS_OK &&
            reopened.finalize_removed_mount(key, sid, removed.record_revision, &error) == FASTFS_STATUS_OK);
    }
}

void test_temporary_scoped_launch_schema(const std::wstring &parent,
                                        const std::vector<uint8_t> &sid)
{
    using namespace fastfs::service;
    const auto base = parent + L"\\temporary-scoped-launch";
    const auto root = base + L"\\catalog";
    PersistentMountCatalog catalog(root);
    PersistentMountOperationJournal journal(catalog);
    std::string error;
    PersistentMountOperationRecord accepted, armed, out;
    PersistentMountOperationRecoveryEvidence evidence;
    evidence.current_service_epoch = 1300;
    evidence.worker = PersistentMountOperationWorkerObservation::None;
    evidence.catalog = PersistentMountOperationCatalogObservation::AtExpectedRevision;
    fastfs_request_key key{};
    key.struct_size = sizeof(key);
    key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key.client_id, 101); make_id(&key.request_id, 111);
    auto definition = regular_definition();
    definition.lifetime = MountLifetime::Temporary;
    definition.maximum_recovery_attempts = 1;
    const std::string pipe = "\\\\.\\pipe\\fastfs-mount-55555555555555555555555555555555";
    std::wstring plan;
    const bool seeded = make_directory(base) && set_service_parent_acl(base, sid) &&
        catalog.initialize(sid, &error) &&
        journal.accept(1300, key, sid, definition, 0, &accepted, &error) == PersistentMountOperationJournalResult::Created &&
        journal.arm_launch_with_worker_plan(1300, key, sid, accepted.record_revision, evidence,
            pipe, &plan, &armed, &error, PersistentMountLaunchProtocol::TemporaryJobScopedV1) ==
                PersistentMountOperationJournalResult::Updated;
    check("SHARE-150 arm 同一次 CAS 持久记录新协议及真实 launcher 身份", seeded &&
        armed.launcher_pid == GetCurrentProcessId() && armed.launcher_creation_time &&
        !armed.worker_pid && !armed.worker_creation_time && !plan.empty());
    if (!seeded) return;
    const auto path = first_operation_record_path(root);
    std::vector<uint8_t> canonical, fixture;
    check("SHARE-150 新协议显式 v8，重读保持 launcher 身份", read_file_bytes(path, &canonical) &&
        canonical.size() > 12 && canonical[8] == 8 &&
        journal.lookup(key, sid, &out, &error) == PersistentMountOperationJournalResult::Found &&
        out.launcher_pid == armed.launcher_pid && out.launcher_creation_time == armed.launcher_creation_time);
    const auto rejects = [&](PersistentMountOperationRecord record, uint32_t version,
                             PersistentMountLaunchProtocol protocol) {
        const bool rejected = build_operation_schema_fixture(record, version, protocol,
            &fixture, record.owner_disposition) && replace_file_bytes(path, fixture) &&
            journal.lookup(key, sid, &out, &error) == PersistentMountOperationJournalResult::Io;
        return replace_file_bytes(path, canonical) && rejected;
    };
    check("SHARE-150 v4 不得偷带新协议，v8 不得冒充 legacy", rejects(armed, 4,
        PersistentMountLaunchProtocol::TemporaryJobScopedV1) && rejects(armed, 8,
        PersistentMountLaunchProtocol::LegacyUnpinned));
    auto invalid = armed;
    invalid.launcher_pid = 0;
    check("SHARE-150 v8 拒绝缺失 launcher PID", rejects(invalid, 8, invalid.launch_protocol));
    invalid = armed; invalid.launcher_creation_time = 0;
    check("SHARE-150 v8 拒绝缺失 launcher create-time", rejects(invalid, 8, invalid.launch_protocol));
    TemporaryLaunchQuiescenceProof forged;
    evidence.current_service_epoch = 1301;
    evidence.observed_worker_id = armed.worker_id;
    evidence.worker_registration_cleared = true;
    evidence.registration_epoch = 1301;
    check("SHARE-150 可填写普通 evidence 也不能伪造受限 OS proof", journal.complete_quiescent_temporary_launch(
        1301, key, sid, armed.record_revision, evidence, forged, &out, &error) ==
            PersistentMountOperationJournalResult::Busy);
    evidence.current_service_epoch = 1300;
    evidence.registration_epoch = 1300;
    check("SHARE-150 明确无 child 的同 epoch 失败可回 Accepted，清除 launcher 身份", journal.return_launch_to_accepted_without_worker(
        1300, key, armed.record_revision, pipe, evidence, &out, &error) ==
            PersistentMountOperationJournalResult::Updated &&
        out.phase == PersistentMountOperationPhase::Accepted && !out.launcher_pid && !out.launcher_creation_time);
    for (uint32_t frontend : {FASTFS_FRONTEND_AUTO, FASTFS_FRONTEND_DOKAN, FASTFS_FRONTEND_PROJFS}) {
        const auto fallback_base = parent + L"\\temporary-scope-policy-" + std::to_wstring(frontend);
        PersistentMountCatalog fallback_catalog(fallback_base + L"\\catalog");
        PersistentMountOperationJournal fallback_journal(fallback_catalog);
        auto candidate = definition;
        candidate.frontend = frontend;
        PersistentMountOperationRecord snapshot;
        const bool candidate_ready = make_directory(fallback_base) &&
            set_service_parent_acl(fallback_base, sid) && fallback_catalog.initialize(sid, &error) &&
            fallback_journal.accept(1400, key, sid, candidate, 0, &snapshot, &error) ==
                PersistentMountOperationJournalResult::Created;
        ServiceWorkerLaunchQueue queue;
        PersistentMountAcceptedDispatcher dispatcher(fallback_journal, queue, 1400);
        bool observed_protocol = false;
        const auto dispatched = dispatcher.dispatch_inline(snapshot, nullptr,
            [&](const PersistentMountOperationRecord &record, const auto &, const auto &, HANDLE) {
                observed_protocol = record.launch_protocol == (frontend == FASTFS_FRONTEND_PROJFS ?
                    PersistentMountLaunchProtocol::TemporaryJobScopedV1 :
                    PersistentMountLaunchProtocol::LegacyUnpinned);
                return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
            });
        check("SHARE-150 自动协议只升级显式 ProjFS，AUTO/Dokan 保持 legacy", candidate_ready &&
            observed_protocol && dispatched.launcher_invoked && dispatched.returned_to_accepted);
    }
}

int main()
{
    using namespace fastfs::service;
    fastfs_mount_id identity_mount{};
    fastfs_mount_id other_mount{};
    fastfs_worker_id identity_worker_one{};
    fastfs_worker_id identity_worker_two{};
    fastfs_worker_id other_worker{};
    make_id(&identity_mount, 19);
    make_id(&other_mount, 20);
    check("持久 Worker ID 可确定性派生并保持 mount/worker ID 域分离",
          persistent_mount_worker_id(identity_mount, &identity_worker_one) &&
          persistent_mount_worker_id(identity_mount, &identity_worker_two) &&
          fastfs_runtime_id_equal(&identity_worker_one, &identity_worker_two) &&
          !fastfs_runtime_id_equal(&identity_mount, &identity_worker_one) &&
          !fastfs_runtime_id_is_zero(&identity_worker_one));
    check("不同 mount identity 派生不同 Worker ID",
          persistent_mount_worker_id(other_mount, &other_worker) &&
          !fastfs_runtime_id_equal(&identity_worker_one, &other_worker));
    fastfs_mount_id zero_mount{};
    fastfs_runtime_id_init(&zero_mount);
    check("空 mount identity 不得得到可注册的 Worker ID",
          !persistent_mount_worker_id(zero_mount, &other_worker) &&
          fastfs_runtime_id_is_zero(&other_worker));

    std::vector<uint8_t> sid;
    const std::wstring parent = run_parent();
    if (!current_user_sid(&sid) || parent.empty()) {
        std::printf("FAIL unable to create isolated test identity/root\n");
        return 1;
    }
    std::string error;
    const std::wstring untrusted_parent = parent + L"\\untrusted";
    const std::wstring rejected_root = untrusted_parent + L"\\catalog";
    check("不安全父 ACL 在创建 catalog 前被拒绝",
          make_directory(untrusted_parent) &&
              [&] {
                  PersistentMountCatalog rejected(rejected_root);
                  return !rejected.initialize(sid, &error) &&
                      GetFileAttributesW(rejected_root.c_str()) ==
                          INVALID_FILE_ATTRIBUTES;
              }());

    const std::wstring service_parent = parent + L"\\service";
    const std::wstring root = service_parent + L"\\mount-catalog";
    check("隔离 Service 父目录设置与安装规则一致的 protected DACL",
          make_directory(service_parent) &&
              set_service_parent_acl(service_parent, sid));
    PersistentMountCatalog catalog(root);
    check("隔离目录初始化并安装 protected DACL",
          catalog.initialize(sid, &error));
    check("根目录 owner 与 protected ACE 数正确",
          root_acl_is_private(root, sid));

    test_removal_tombstone_contract(parent, sid);
    test_launch_protocol_schema(parent, sid);
    test_temporary_mount_contract(parent, sid);
    test_temporary_uncommitted_removal(parent, sid);
    test_failed_temporary_launch(parent, sid);
    test_current_epoch_failed_temporary_removal(parent, sid);
    test_temporary_scoped_launch_schema(parent, sid);
    test_operation_reader_atomic_replace(parent, sid);
    test_operation_reader_atomic_replace(parent, sid, true);
    test_worker_plan_launch_arm(parent, sid);

    auto regular = regular_definition();
    check("声明记录拒绝非法重试上限",
          [&]() {
              auto bad = regular;
              bad.maximum_recovery_attempts = kPersistentMountCatalogMaxAttempts + 1;
              return !validate_persistent_mount_definition(bad);
          }());
    check("Service-owned 声明原子保存成功",
          catalog.save(regular, &error));

    auto shared = shared_definition();
    check("共享 Base 声明只保存稳定 view/descriptor，不要求源路径",
          validate_persistent_mount_definition(shared, &error) &&
              catalog.save(shared, &error));

    auto writable = writable_definition();
    check("独立可写挂载声明持久保存其 upper path",
          validate_persistent_mount_definition(writable, &error) &&
              catalog.save(writable, &error));

    auto cas = regular_definition();
    make_id(&cas.mount_id, 201);
    uint64_t cas_revision = 0;
    check("Service CAS create 从 expected=0 分配 revision=1",
          catalog.save_next_revision(cas, 0, &cas_revision, &error) ==
              FASTFS_STATUS_OK && cas_revision == 1);
    check("CAS 不允许第二次 create 覆盖既有 mount ID",
          catalog.save_next_revision(cas, 0, &cas_revision, &error) ==
              FASTFS_STATUS_ALREADY_EXISTS);
    cas.mount_point = "C:\\FastFS\\mounts\\cas-updated";
    check("CAS update 由 Service 将 revision 推进到 2",
          catalog.save_next_revision(cas, 1, &cas_revision, &error) ==
              FASTFS_STATUS_OK && cas_revision == 2);
    check("CAS 拒绝 stale update revision",
          catalog.save_next_revision(cas, 1, &cas_revision, &error) ==
              FASTFS_STATUS_BUSY);
    check("CAS 拒绝 stale remove revision",
          catalog.remove(cas.mount_id, 1, &error) == FASTFS_STATUS_BUSY);
    check("CAS 依据 expected revision 精确删除记录",
          catalog.remove(cas.mount_id, 2, &error) == FASTFS_STATUS_OK);
    check("CAS remove 后重复删除返回 NOT_FOUND",
          catalog.remove(cas.mount_id, 2, &error) == FASTFS_STATUS_NOT_FOUND);

    std::vector<PersistentMountDefinition> loaded;
    check("受保护目录可完整读取全部声明",
          catalog.load_all(&loaded, &error) && loaded.size() == 3);
    bool found_shared = false;
    for (const auto &item : loaded) {
        if (fastfs_runtime_id_equal(&item.mount_id, &shared.mount_id)) {
            found_shared = item.shared_base_section && item.source.empty() &&
                item.shared_object_descriptor == shared.shared_object_descriptor &&
                fastfs_runtime_id_equal(&item.shared_view_id,
                                        &shared.shared_view_id) &&
                item.maximum_recovery_attempts == 3;
        }
    }
    check("共享 Base descriptor 与稳定 identity 往返一致", found_shared);
    bool found_upper = false;
    for (const auto &item : loaded) {
        if (fastfs_runtime_id_equal(&item.mount_id, &writable.mount_id)) {
            found_upper = item.upper_path == writable.upper_path &&
                (item.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0;
        }
    }
    check("upper path 与 Copy-On-Write 语义往返一致", found_upper);

    fastfs_request_key operation_key{};
    operation_key.struct_size = static_cast<uint32_t>(sizeof(operation_key));
    operation_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&operation_key.client_id, 131);
    make_id(&operation_key.request_id, 151);
    auto operation_target = regular_definition();
    make_id(&operation_target.mount_id, 171);
    PersistentMountOperationJournal operation_journal(catalog);
    PersistentMountOperationRecord operation_record{};
    check("Service epoch operation 先规范化 catalog revision 并原子受理",
          operation_journal.accept(501, operation_key, sid, operation_target, 0,
              &operation_record, &error) ==
                  PersistentMountOperationJournalResult::Created &&
              operation_record.phase == PersistentMountOperationPhase::Accepted &&
              operation_record.expected_catalog_revision == 0 &&
              operation_record.target_definition.revision == 1 &&
              operation_record.record_revision == 1 &&
              operation_record.launch_attempts == 0 &&
              operation_record.service_epoch == 501);
    PersistentMountOperationRecord replayed_operation{};
    check("新 Service epoch 同 key+intent 返回原持久记录而非 NotFound 或新任务",
          operation_journal.accept(502, operation_key, sid, operation_target, 0,
              &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Replay &&
              replayed_operation.record_revision == 1 &&
              replayed_operation.service_epoch == 501 &&
              replayed_operation.phase == PersistentMountOperationPhase::Accepted &&
              replayed_operation.intent_digest == operation_record.intent_digest);
    PersistentMountOperationRecord active_mount_operation{};
    check("Service 可按 mount ID 唯一找回原始活动 operation key 与 SID",
          operation_journal.lookup_active_by_mount(operation_target.mount_id,
              &active_mount_operation, &error) ==
                  PersistentMountOperationJournalResult::Found &&
              fastfs_request_key_equal(&active_mount_operation.request_key,
                                       &operation_key) &&
              active_mount_operation.subject_sid == sid);
    fastfs_mount_id missing_mount_id{};
    make_id(&missing_mount_id, 241);
    active_mount_operation.record_revision = UINT64_C(999);
    check("不存在活动 operation 的 mount-ID 查询返回 NotFound 并清空输出",
          operation_journal.lookup_active_by_mount(missing_mount_id,
              &active_mount_operation, &error) ==
                  PersistentMountOperationJournalResult::NotFound &&
              active_mount_operation.record_revision == 0 &&
              active_mount_operation.subject_sid.empty() &&
              fastfs_runtime_id_is_zero(&active_mount_operation.worker_id) &&
              fastfs_runtime_id_is_zero(
                  &active_mount_operation.request_key.client_id) &&
              fastfs_runtime_id_is_zero(
                  &active_mount_operation.request_key.request_id));
    fastfs_request_key duplicate_mount_key{};
    duplicate_mount_key.struct_size =
        static_cast<uint32_t>(sizeof(duplicate_mount_key));
    duplicate_mount_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&duplicate_mount_key.client_id, 132);
    make_id(&duplicate_mount_key.request_id, 152);
    PersistentMountOperationRecord duplicate_mount_operation{};
    check("不同 request key 不得为同一 stable mount ID 建立第二个活动 Worker 生命周期",
          operation_journal.accept(502, duplicate_mount_key, sid,
              operation_target, 0, &duplicate_mount_operation, &error) ==
                  PersistentMountOperationJournalResult::Busy &&
              duplicate_mount_operation.record_revision == 0 &&
              operation_journal.lookup_active_by_mount(
                  operation_target.mount_id, &active_mount_operation, &error) ==
                  PersistentMountOperationJournalResult::Found &&
              fastfs_request_key_equal(&active_mount_operation.request_key,
                                       &operation_key));
    auto conflicting_operation_target = operation_target;
    conflicting_operation_target.mount_point = "C:\\FastFS\\mounts\\different";
    check("同 request key 绑定不同规范意图时持久冲突拒绝",
          operation_journal.accept(502, operation_key, sid,
              conflicting_operation_target, 0, &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Conflict);

    PersistentMountOperationRecoveryEvidence recovery_evidence{};
    recovery_evidence.current_service_epoch = 502;
    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::None;
    recovery_evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    recovery_evidence.observed_catalog_revision = 0;
    check("Accepted 且 catalog 仍在 expected revision 才允许首次启动",
          reconcile_persistent_mount_operation(operation_record,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::StartNeverLaunched);

    PersistentMountCatalog restarted_catalog(root);
    PersistentMountOperationJournal restarted_journal(restarted_catalog);
    PersistentMountOperationRecord restarted_operation{};
    check("fresh catalog/journal 对象可恢复持久请求键和原始受理结果",
          restarted_catalog.initialize(sid, &error) &&
              restarted_journal.lookup(operation_key, sid, &restarted_operation,
                                       &error) ==
                  PersistentMountOperationJournalResult::Found &&
              restarted_operation.record_revision == 1 &&
              restarted_operation.intent_digest == operation_record.intent_digest &&
              restarted_journal.accept(502, operation_key, sid,
                  operation_target, 0, &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Replay);
    std::vector<uint8_t> foreign_sid;
    PersistentMountOperationRecord foreign_sid_record{};
    check("存在的 request key 对非所属 SID 与不存在记录同样返回 NotFound 且清空输出",
          world_sid(&foreign_sid) && foreign_sid != sid &&
              restarted_journal.lookup(operation_key, foreign_sid,
                  &foreign_sid_record, &error) ==
                  PersistentMountOperationJournalResult::NotFound &&
              foreign_sid_record.subject_sid.empty() &&
              foreign_sid_record.record_revision == 0 &&
              fastfs_runtime_id_is_zero(
                  &foreign_sid_record.request_key.client_id) &&
              fastfs_runtime_id_is_zero(
                  &foreign_sid_record.request_key.request_id));

    fastfs_request_key cancel_key{};
    cancel_key.struct_size = static_cast<uint32_t>(sizeof(cancel_key));
    cancel_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&cancel_key.client_id, 161);
    make_id(&cancel_key.request_id, 162);
    auto cancel_target = regular_definition();
    make_id(&cancel_target.mount_id, 163);
    PersistentMountOperationRecord cancel_record{};
    check("CANCEL 测试建立独立 Accepted 操作",
          operation_journal.accept(503, cancel_key, sid, cancel_target, 0,
              &cancel_record, &error) ==
                  PersistentMountOperationJournalResult::Created &&
              cancel_record.phase == PersistentMountOperationPhase::Accepted &&
              cancel_record.record_revision == 1);
    PersistentMountOperationRecord cancel_result{};
    check("Accepted CANCEL 对非所属 SID 与不存在操作同形且不返回记录",
          operation_journal.cancel_accepted(503, cancel_key, foreign_sid, 1,
              &cancel_result, &error) ==
                  PersistentMountOperationJournalResult::NotFound &&
              cancel_result.record_revision == 0 &&
              cancel_result.subject_sid.empty());
    check("Accepted CANCEL 拒绝过期 record revision",
          operation_journal.cancel_accepted(503, cancel_key, sid, 9,
              &cancel_result, &error) ==
                  PersistentMountOperationJournalResult::Busy &&
              cancel_result.phase == PersistentMountOperationPhase::Accepted &&
              cancel_result.record_revision == 1);
    check("Accepted CANCEL 在 expected catalog 状态下原子落为 v2 终态",
          operation_journal.cancel_accepted(503, cancel_key, sid, 1,
              &cancel_result, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              cancel_result.phase == PersistentMountOperationPhase::Cancelled &&
              cancel_result.record_revision == 2 &&
              cancel_result.launch_attempts == 0 &&
              cancel_result.worker_control_pipe.empty() &&
              cancel_result.worker_pid == 0 &&
              cancel_result.committed_catalog_revision == 0);
    check("Cancelled journal 是显式恢复终态，不进入首次启动/reattach/retry",
          reconcile_persistent_mount_operation(cancel_result,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::Cancelled);
    check("同 key+intent 的 accept 重放返回 Cancelled 而不复活 Accepted",
          operation_journal.accept(504, cancel_key, sid, cancel_target, 0,
              &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Cancelled &&
              replayed_operation.phase == PersistentMountOperationPhase::Cancelled &&
              replayed_operation.record_revision == 2);
    auto changed_cancel_intent = cancel_target;
    changed_cancel_intent.mount_point = "C:\\FastFS\\mounts\\cancel-conflict";
    check("Cancelled request key 不能被不同 intent 复用",
          operation_journal.accept(504, cancel_key, sid,
              changed_cancel_intent, 0, &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Conflict &&
              replayed_operation.record_revision == 0);
    check("同 SID 重复 CANCEL 幂等返回持久终态",
          operation_journal.cancel_accepted(504, cancel_key, sid, 1,
              &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Cancelled &&
              replayed_operation.phase == PersistentMountOperationPhase::Cancelled &&
              replayed_operation.record_revision == 2);
    const std::string cancel_pipe =
        "\\\\.\\pipe\\fastfs-mount-10310310310310310310310310310310";
    auto cancel_evidence = recovery_evidence;
    cancel_evidence.current_service_epoch = 504;
    check("已取消 intent 即使持有旧启动任务也无法 arm_launch",
          operation_journal.arm_launch(504, cancel_key, 2, cancel_evidence,
              cancel_pipe, &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Busy &&
              replayed_operation.phase == PersistentMountOperationPhase::Cancelled &&
              replayed_operation.record_revision == 2);
    PersistentMountCatalog cancel_restarted_catalog(root);
    PersistentMountOperationJournal cancel_restarted_journal(
        cancel_restarted_catalog);
    check("fresh journal 对 v1 旧记录与 v2 Cancelled 混合读取并保留 tombstone",
          cancel_restarted_catalog.initialize(sid, &error) &&
              cancel_restarted_journal.lookup(cancel_key, sid, &replayed_operation,
              &error) == PersistentMountOperationJournalResult::Found &&
              replayed_operation.phase == PersistentMountOperationPhase::Cancelled &&
              replayed_operation.record_revision == 2);

    fastfs_request_key cancel_conflict_key{};
    cancel_conflict_key.struct_size =
        static_cast<uint32_t>(sizeof(cancel_conflict_key));
    cancel_conflict_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&cancel_conflict_key.client_id, 164);
    make_id(&cancel_conflict_key.request_id, 165);
    auto cancel_conflict_target = regular_definition();
    make_id(&cancel_conflict_target.mount_id, 166);
    PersistentMountOperationRecord cancel_conflict_record{};
    check("catalog 冲突测试先创建 Accepted 请求",
          operation_journal.accept(503, cancel_conflict_key, sid,
              cancel_conflict_target, 0, &cancel_conflict_record, &error) ==
                  PersistentMountOperationJournalResult::Created);
    check("Accepted 后 catalog 偏离 expected revision 时 CANCEL fail closed",
          catalog.save(cancel_conflict_target, &error) &&
              operation_journal.cancel_accepted(503, cancel_conflict_key, sid, 1,
                  &cancel_result, &error) ==
                  PersistentMountOperationJournalResult::Conflict &&
              cancel_result.phase == PersistentMountOperationPhase::Accepted &&
              cancel_result.record_revision == 1 &&
              catalog.remove(cancel_conflict_target.mount_id, 1, &error) ==
                  FASTFS_STATUS_OK);

    const std::wstring admission_parent = run_parent();
    const std::wstring admission_root = admission_parent.empty()
        ? std::wstring() : admission_parent + L"\\mount-catalog";
    PersistentMountCatalog admission_catalog(admission_root);
    PersistentMountOperationJournal admission_journal(admission_catalog);
    const bool admission_catalog_ready = !admission_parent.empty() &&
        set_service_parent_acl(admission_parent, sid) &&
        admission_catalog.initialize(sid, &error);
    check("Admission 使用独立 protected catalog/journal 夹具",
          admission_catalog_ready);

    {
        using fastfs::service::PersistentMountOperationAdmission;
        using fastfs::service::ServiceWorkerLaunchQueue;
        ServiceWorkerLaunchQueue admission_queue;
        PersistentMountOperationAdmission admission(
            admission_journal, admission_queue);
        HANDLE task_entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE release_task = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE task_finished = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        std::atomic<unsigned> task_runs{0};
        std::atomic<unsigned> replay_task_runs{0};
        fastfs_request_key admission_key{};
        admission_key.struct_size = static_cast<uint32_t>(sizeof(admission_key));
        admission_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&admission_key.client_id, 181);
        make_id(&admission_key.request_id, 201);
        auto admission_target = regular_definition();
        make_id(&admission_target.mount_id, 221);
        const bool events_ready = task_entered != nullptr &&
            release_task != nullptr && task_finished != nullptr;
        check("Admission 专项队列和事件创建成功",
              events_ready && admission_queue.start());
        PersistentMountOperationAdmissionResult admission_result;
        if (admission_catalog_ready && events_ready &&
            admission_queue.running()) {
            admission_result = admission.submit(
                501, admission_key, sid, admission_target, 0,
                [&](HANDLE) {
                    task_runs.fetch_add(1);
                    SetEvent(task_entered);
                    WaitForSingleObject(release_task, 5000);
                    SetEvent(task_finished);
                });
        }
        check("Admission 先取得 queue slot，再创建 durable Accepted 并发布任务",
              admission_result.journal_result ==
                  PersistentMountOperationJournalResult::Created &&
              admission_result.durable_accepted && admission_result.queued &&
              admission_result.queue_status == FASTFS_STATUS_OK &&
              WaitForSingleObject(task_entered, 5000) == WAIT_OBJECT_0);
        PersistentMountOperationAdmissionResult replay_admission;
        if (admission_catalog_ready && admission_queue.running()) {
            replay_admission = admission.submit(
                502, admission_key, sid, admission_target, 0,
                [&](HANDLE) { replay_task_runs.fetch_add(1); });
        }
        check("同键同意图重放返回原 Accepted 且不会二次入队",
              replay_admission.journal_result ==
                  PersistentMountOperationJournalResult::Replay &&
              replay_admission.durable_accepted && !replay_admission.queued &&
              admission_queue.pending_count() == 0 &&
              task_runs.load() == 1 && replay_task_runs.load() == 0);
        auto conflicting_target = admission_target;
        conflicting_target.mount_point = "C:\\FastFS\\mounts\\admission-conflict";
        PersistentMountOperationAdmissionResult conflict_admission;
        if (admission_catalog_ready && admission_queue.running()) {
            conflict_admission = admission.submit(
                502, admission_key, sid, conflicting_target, 0,
                [&](HANDLE) { replay_task_runs.fetch_add(1); });
        }
        check("同 key 异 intent 冲突不返回其他目标记录也不排队",
              conflict_admission.journal_result ==
                  PersistentMountOperationJournalResult::Conflict &&
              !conflict_admission.durable_accepted &&
              !conflict_admission.queued &&
              fastfs_runtime_id_is_zero(
                  &conflict_admission.operation.target_definition.mount_id) &&
              admission_queue.pending_count() == 0);

        fastfs_request_key unsupported_budget_key{};
        unsupported_budget_key.struct_size =
            static_cast<uint32_t>(sizeof(unsupported_budget_key));
        unsupported_budget_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&unsupported_budget_key.client_id, 222);
        make_id(&unsupported_budget_key.request_id, 223);
        auto unsupported_budget_target = regular_definition();
        make_id(&unsupported_budget_target.mount_id, 224);
        unsupported_budget_target.requested_budget_bytes = 4096;
        PersistentMountOperationAdmissionResult unsupported_budget_admission;
        unsupported_budget_admission = admission.submit(
            502, unsupported_budget_key, sid, unsupported_budget_target, 0,
            [&](HANDLE) { replay_task_runs.fetch_add(1); });
        PersistentMountOperationRecord unsupported_budget_lookup{};
        check("plan 子集不支持的非零预算在 durable Accepted 和 queue reserve 前拒绝",
              unsupported_budget_admission.journal_result ==
                  PersistentMountOperationJournalResult::Invalid &&
              unsupported_budget_admission.queue_status ==
                  FASTFS_STATUS_UNSUPPORTED &&
              !unsupported_budget_admission.durable_accepted &&
              !unsupported_budget_admission.queued &&
              admission_queue.pending_count() == 0 &&
              admission_queue.reserved_count() == 0 &&
              admission_journal.lookup(unsupported_budget_key, sid,
                  &unsupported_budget_lookup, &error) ==
                  PersistentMountOperationJournalResult::NotFound);
        if (release_task != nullptr) SetEvent(release_task);
        check("Admission task 可完成且只运行一次",
              task_finished != nullptr &&
              WaitForSingleObject(task_finished, 5000) == WAIT_OBJECT_0 &&
              task_runs.load() == 1 && replay_task_runs.load() == 0);

        {
            using fastfs::service::PersistentMountAcceptedDispatcher;
            using fastfs::service::PersistentMountWorkerLaunchOutcome;
            PersistentMountAcceptedDispatcher dispatcher(
                admission_journal, admission_queue, 503);
            HANDLE dispatch_finished = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            std::atomic<bool> launcher_observed_durable_arm{false};
            std::atomic<bool> plan_verified{false};
            std::atomic<bool> cancel_lost_to_arm{false};
            PersistentMountAcceptedDispatchResult dispatch_result;
            const fastfs_status_t queued = dispatcher.enqueue(
                admission_result.operation,
                [&](const PersistentMountOperationRecord &armed,
                    const std::wstring &plan_path,
                    const std::string &control_pipe,
                    HANDLE) {
                    PersistentMountOperationRecord journal_record;
                    std::string dispatch_error;
                    const auto lookup_result = admission_journal.lookup(
                        armed.request_key, armed.subject_sid,
                        &journal_record, &dispatch_error);
                    launcher_observed_durable_arm.store(
                        lookup_result == PersistentMountOperationJournalResult::Found &&
                        journal_record.phase == PersistentMountOperationPhase::LaunchArmed &&
                        journal_record.record_revision == armed.record_revision &&
                        journal_record.worker_control_pipe == control_pipe);

                    fastfs::worker::MountWorkerPlan persisted_plan;
                    fastfs_status_t persisted_plan_status = FASTFS_STATUS_INTERNAL;
                    plan_verified.store(
                        fastfs::worker::read_mount_worker_plan(
                            plan_path, &persisted_plan,
                            &persisted_plan_status, &dispatch_error) &&
                        persisted_plan_status == FASTFS_STATUS_OK &&
                        fastfs_runtime_id_equal(&persisted_plan.mount_id,
                            &armed.target_definition.mount_id) &&
                        fastfs_runtime_id_equal(&persisted_plan.worker_id,
                            &armed.worker_id));

                    PersistentMountOperationRecord cancel_record;
                    cancel_lost_to_arm.store(
                        admission_journal.cancel_accepted(
                            503, armed.request_key, armed.subject_sid,
                            armed.record_revision, &cancel_record,
                            &dispatch_error) ==
                            PersistentMountOperationJournalResult::Busy &&
                        cancel_record.phase ==
                            PersistentMountOperationPhase::LaunchArmed);
                    return PersistentMountWorkerLaunchOutcome::NoWorkerCreated;
                },
                [&](const PersistentMountAcceptedDispatchResult &completed) {
                    dispatch_result = completed;
                    if (dispatch_finished != nullptr)
                        SetEvent(dispatch_finished);
                });
            const bool dispatch_completed = queued == FASTFS_STATUS_OK &&
                dispatch_finished != nullptr &&
                WaitForSingleObject(dispatch_finished, 5000) == WAIT_OBJECT_0;
            PersistentMountOperationRecord returned_operation;
            const bool returned_lookup = admission_journal.lookup(
                admission_key, sid, &returned_operation, &error) ==
                    PersistentMountOperationJournalResult::Found;
            check("Accepted dispatcher 在调用 launcher 前重读并 durable arm 受限 plan",
                  dispatch_completed && launcher_observed_durable_arm.load() &&
                  plan_verified.load() && cancel_lost_to_arm.load() &&
                  dispatch_result.launcher_invoked &&
                  dispatch_result.worker_plan_path.size() != 0 &&
                  dispatch_result.worker_control_pipe.size() != 0);
            check("只有明确无 Worker 的 launch outcome 才按精确 revision 回退 Accepted",
                  dispatch_completed && dispatch_result.returned_to_accepted &&
                  dispatch_result.rollback_result ==
                      PersistentMountOperationJournalResult::Updated &&
                  returned_lookup &&
                  returned_operation.phase ==
                      PersistentMountOperationPhase::Accepted &&
                  returned_operation.launch_attempts == 0 &&
                  returned_operation.worker_control_pipe.empty() &&
                  returned_operation.record_revision ==
                      admission_result.operation.record_revision + 2);
            if (dispatch_finished != nullptr) CloseHandle(dispatch_finished);

            fastfs_request_key stale_key{};
            stale_key.struct_size = static_cast<uint32_t>(sizeof(stale_key));
            stale_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
            make_id(&stale_key.client_id, 74);
            make_id(&stale_key.request_id, 75);
            auto stale_target = regular_definition();
            make_id(&stale_target.mount_id, 76);
            PersistentMountOperationRecord stale_snapshot;
            const bool stale_accepted = admission_journal.accept(
                501, stale_key, sid, stale_target, 0, &stale_snapshot,
                &error) == PersistentMountOperationJournalResult::Created;
            const PersistentMountOperationRecord accepted_stale_snapshot =
                stale_snapshot;
            const bool stale_cancelled = stale_accepted &&
                admission_journal.cancel_accepted(
                    501, stale_key, sid, stale_snapshot.record_revision,
                    &stale_snapshot, &error) ==
                    PersistentMountOperationJournalResult::Updated;
            HANDLE stale_finished = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            std::atomic<unsigned> stale_launcher_calls{0};
            PersistentMountAcceptedDispatchResult stale_result;
            const fastfs_status_t stale_queued = stale_cancelled
                ? dispatcher.enqueue(
                    accepted_stale_snapshot,
                    [&](const PersistentMountOperationRecord &,
                        const std::wstring &, const std::string &, HANDLE) {
                        stale_launcher_calls.fetch_add(1);
                        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
                    },
                    [&](const PersistentMountAcceptedDispatchResult &completed) {
                        stale_result = completed;
                        if (stale_finished != nullptr) SetEvent(stale_finished);
                    })
                : FASTFS_STATUS_INTERNAL;
            const bool stale_completed = stale_queued == FASTFS_STATUS_OK &&
                stale_finished != nullptr &&
                WaitForSingleObject(stale_finished, 5000) == WAIT_OBJECT_0;
            check("dispatcher 重读发现已取消的旧 Accepted snapshot 时不 arm、不启动 Worker",
                  stale_completed && stale_result.journal_result ==
                      PersistentMountOperationJournalResult::Busy &&
                  !stale_result.launcher_invoked &&
                  stale_launcher_calls.load() == 0);
            if (stale_finished != nullptr) CloseHandle(stale_finished);

            fastfs_request_key uncertain_key{};
            uncertain_key.struct_size = static_cast<uint32_t>(sizeof(uncertain_key));
            uncertain_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
            make_id(&uncertain_key.client_id, 77);
            make_id(&uncertain_key.request_id, 78);
            auto uncertain_target = regular_definition();
            make_id(&uncertain_target.mount_id, 79);
            PersistentMountOperationRecord uncertain_snapshot;
            const bool uncertain_accepted = admission_journal.accept(
                501, uncertain_key, sid, uncertain_target, 0,
                &uncertain_snapshot, &error) ==
                    PersistentMountOperationJournalResult::Created;
            HANDLE uncertain_finished = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            PersistentMountAcceptedDispatchResult uncertain_result;
            const fastfs_status_t uncertain_queued = uncertain_accepted
                ? dispatcher.enqueue(
                    uncertain_snapshot,
                    [](const PersistentMountOperationRecord &,
                       const std::wstring &, const std::string &, HANDLE) {
                        return PersistentMountWorkerLaunchOutcome::WorkerMayExist;
                    },
                    [&](const PersistentMountAcceptedDispatchResult &completed) {
                        uncertain_result = completed;
                        if (uncertain_finished != nullptr)
                            SetEvent(uncertain_finished);
                    })
                : FASTFS_STATUS_INTERNAL;
            const bool uncertain_completed = uncertain_queued == FASTFS_STATUS_OK &&
                uncertain_finished != nullptr &&
                WaitForSingleObject(uncertain_finished, 5000) == WAIT_OBJECT_0;
            PersistentMountOperationRecord uncertain_record;
            check("launch outcome 可能已有 Worker 时保留 LaunchArmed 且不伪造回退",
                  uncertain_completed &&
                  admission_journal.lookup(uncertain_key, sid,
                      &uncertain_record, &error) ==
                      PersistentMountOperationJournalResult::Found &&
                  uncertain_record.phase ==
                      PersistentMountOperationPhase::LaunchArmed &&
                  uncertain_record.worker_pid == 0 &&
                  uncertain_record.worker_creation_time == 0 &&
                  !uncertain_result.returned_to_accepted);
            if (uncertain_finished != nullptr) CloseHandle(uncertain_finished);
        }
        admission_queue.stop();

        fastfs_request_key admission_cancel_key{};
        admission_cancel_key.struct_size =
            static_cast<uint32_t>(sizeof(admission_cancel_key));
        admission_cancel_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&admission_cancel_key.client_id, 202);
        make_id(&admission_cancel_key.request_id, 203);
        auto admission_cancel_target = regular_definition();
        make_id(&admission_cancel_target.mount_id, 204);
        PersistentMountOperationRecord admission_cancel_record{};
        const bool admission_cancelled =
            admission_journal.accept(501, admission_cancel_key, sid,
                admission_cancel_target, 0, &admission_cancel_record, &error) ==
                PersistentMountOperationJournalResult::Created &&
            admission_journal.cancel_accepted(501, admission_cancel_key, sid,
                admission_cancel_record.record_revision,
                &admission_cancel_record, &error) ==
                PersistentMountOperationJournalResult::Updated;
        ServiceWorkerLaunchQueue cancelled_replay_queue;
        const bool cancelled_replay_ready =
            admission_cancelled && cancelled_replay_queue.start();
        PersistentMountOperationAdmission cancelled_replay_admission(
            admission_journal, cancelled_replay_queue);
        std::atomic<unsigned> cancelled_replay_runs{0};
        PersistentMountOperationAdmissionResult cancelled_replay_result;
        if (cancelled_replay_ready) {
            cancelled_replay_result = cancelled_replay_admission.submit(
                502, admission_cancel_key, sid, admission_cancel_target, 0,
                [&](HANDLE) { cancelled_replay_runs.fetch_add(1); });
        }
        check("Admission 同键重放到 Cancelled 后不报告 durable Accepted、不重新排队",
              cancelled_replay_ready &&
              cancelled_replay_result.journal_result ==
                  PersistentMountOperationJournalResult::Cancelled &&
              cancelled_replay_result.operation.phase ==
                  PersistentMountOperationPhase::Cancelled &&
              !cancelled_replay_result.durable_accepted &&
              !cancelled_replay_result.queued &&
              cancelled_replay_result.queue_status == FASTFS_STATUS_BUSY &&
              cancelled_replay_queue.pending_count() == 0 &&
              cancelled_replay_runs.load() == 0);
        cancelled_replay_queue.stop();
        if (task_entered != nullptr) CloseHandle(task_entered);
        if (release_task != nullptr) CloseHandle(release_task);
        if (task_finished != nullptr) CloseHandle(task_finished);
    }

    {
        using fastfs::service::PersistentMountOperationAdmission;
        using fastfs::service::ServiceWorkerLaunchQueue;
        ServiceWorkerLaunchQueue full_queue;
        std::array<ServiceWorkerLaunchQueue::Reservation,
                   ServiceWorkerLaunchQueue::kCapacity> reservations;
        bool all_reserved = full_queue.start();
        for (auto &reservation : reservations) {
            all_reserved = all_reserved &&
                full_queue.reserve(&reservation) == FASTFS_STATUS_OK;
        }
        PersistentMountOperationAdmission full_admission(
            admission_journal, full_queue);
        fastfs_request_key busy_key{};
        busy_key.struct_size = static_cast<uint32_t>(sizeof(busy_key));
        busy_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        make_id(&busy_key.client_id, 241);
        make_id(&busy_key.request_id, 251);
        auto busy_target = regular_definition();
        make_id(&busy_target.mount_id, 121);
        const auto busy_result = full_admission.submit(
            501, busy_key, sid, busy_target, 0, [](HANDLE) {});
        PersistentMountOperationRecord absent_operation;
        check("queue 满时在写 Accepted 前返回 BUSY 且 journal 中没有该 key",
              all_reserved && busy_result.journal_result ==
                  PersistentMountOperationJournalResult::Busy &&
              busy_result.queue_status == FASTFS_STATUS_BUSY &&
              !busy_result.durable_accepted && !busy_result.queued &&
              admission_journal.lookup(busy_key, sid, &absent_operation,
                  &error) == PersistentMountOperationJournalResult::NotFound);
        for (auto &reservation : reservations) reservation.reset();
        full_queue.stop();
    }

    const std::string operation_pipe =
        "\\\\.\\pipe\\fastfs-mount-0123456789abcdef0123456789abcdef";
    auto racing_catalog_definition = operation_target;
    racing_catalog_definition.mount_point = "C:\\FastFS\\mounts\\racing-target";
    check("通过相同 mount ID 在 isolated catalog 构造并发变化夹具",
          catalog.save(racing_catalog_definition, &error));
    PersistentMountOperationRecord armed_operation{};
    check("Accepted 的旧 expected revision 不能在 catalog 已变化后启动 Worker",
          operation_journal.arm_launch(502, operation_key, 1,
              recovery_evidence, operation_pipe, &armed_operation, &error) ==
                  PersistentMountOperationJournalResult::Busy &&
              catalog.remove(operation_target.mount_id, 1, &error) ==
                  FASTFS_STATUS_OK);
    check("启动前先持久化 LaunchArmed、唯一 pipe 和重试预算",
          operation_journal.arm_launch(502, operation_key, 1,
              recovery_evidence, operation_pipe,
              &armed_operation, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              armed_operation.phase == PersistentMountOperationPhase::LaunchArmed &&
              armed_operation.record_revision == 2 &&
              armed_operation.launch_attempts == 1 &&
              armed_operation.worker_control_pipe == operation_pipe &&
              armed_operation.service_epoch == 502);
    check("进入 LaunchArmed 后 CANCEL 返回 BUSY 且不改动启动尝试",
          operation_journal.cancel_accepted(502, operation_key, sid, 2,
              &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Busy &&
              replayed_operation.phase == PersistentMountOperationPhase::LaunchArmed &&
              replayed_operation.record_revision == 2 &&
              replayed_operation.launch_attempts == 1);
    check("LaunchArmed 丢失 PID/创建时间时即使扫描不到进程也不得盲目重试",
          reconcile_persistent_mount_operation(armed_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);
    check("LaunchArmed 不能被重复 arm 创建第二个启动尝试",
          operation_journal.arm_launch(502, operation_key, 1,
              recovery_evidence, operation_pipe,
              &replayed_operation, &error) ==
                  PersistentMountOperationJournalResult::Busy);
    PersistentMountOperationRecord identified_operation{};
    check("只在捕获到非零 PID 与创建时间后记录 Worker identity",
          operation_journal.record_worker_identity(502, operation_key, 2,
              45678, 0x12345678, &identified_operation, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              identified_operation.phase ==
                  PersistentMountOperationPhase::WorkerIdentified &&
              identified_operation.record_revision == 3 &&
              identified_operation.worker_pid == 45678 &&
              identified_operation.worker_creation_time == 0x12345678);

    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::ExactAlive;
    recovery_evidence.observed_worker_id = identified_operation.worker_id;
    recovery_evidence.observed_worker_pid = identified_operation.worker_pid;
    recovery_evidence.observed_worker_creation_time =
        identified_operation.worker_creation_time;
    recovery_evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    recovery_evidence.observed_catalog_revision = 0;
    check("精确 Worker 仍存活但尚未 READY/commit 时只允许重新连接，不重复启动",
          reconcile_persistent_mount_operation(identified_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::ReattachExistingWorker);
    recovery_evidence.worker_registration_matches = true;
    recovery_evidence.registration_epoch = 502;
    recovery_evidence.worker_control_ready = true;
    recovery_evidence.catalog =
        PersistentMountOperationCatalogObservation::ExactTargetCommitted;
    recovery_evidence.observed_catalog_revision = 1;
    check("Worker READY 与目标 catalog 已落盘后，先要求 journal 持久 commit receipt",
          reconcile_persistent_mount_operation(identified_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::CatalogCommitReceiptPending);
    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::ExactDead;
    recovery_evidence.worker_registration_matches = false;
    recovery_evidence.worker_control_ready = false;
    recovery_evidence.owner_fenced = false;
    recovery_evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    recovery_evidence.observed_catalog_revision = 0;
    check("精确旧 Worker 已退出但 owner 未 fencing 时仍不得新 PID 接管",
          reconcile_persistent_mount_operation(identified_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);
    recovery_evidence.current_service_epoch = 503;
    recovery_evidence.owner_fenced = true;
    recovery_evidence.fenced_worker_id = identified_operation.worker_id;
    recovery_evidence.fenced_worker_pid = identified_operation.worker_pid + 1;
    recovery_evidence.fenced_worker_creation_time =
        identified_operation.worker_creation_time;
    recovery_evidence.owner_fence_service_epoch = 503;
    recovery_evidence.owner_fence_revision = 9;
    check("owner fence 必须绑定精确旧 Worker PID/创建时间",
          reconcile_persistent_mount_operation(identified_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);
    recovery_evidence.fenced_worker_pid = identified_operation.worker_pid;
    recovery_evidence.owner_fence_service_epoch = 502;
    check("旧 epoch 的 fence 不能授权当前 Service 创建新 PID",
          reconcile_persistent_mount_operation(identified_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);
    recovery_evidence.owner_fence_service_epoch = 503;
    check("精确旧 Worker Dead、owner 已 fencing、catalog 未提交且预算未耗尽才允许重试",
          reconcile_persistent_mount_operation(identified_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RetryAfterExactDeathAndFence);
    const std::string retry_pipe =
        "\\\\.\\pipe\\fastfs-mount-fedcba9876543210fedcba9876543210";
    PersistentMountOperationRecord retry_armed{};
    check("recovery 重试需当前 epoch 的精确 owner fence，并先持久增加尝试号",
          operation_journal.retry_after_fenced_death(503, operation_key, 3,
              recovery_evidence, retry_pipe, &retry_armed, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              retry_armed.phase == PersistentMountOperationPhase::LaunchArmed &&
              retry_armed.record_revision == 4 &&
              retry_armed.launch_attempts == 2 &&
              retry_armed.service_epoch == 503 &&
              retry_armed.worker_pid == 0 &&
              retry_armed.worker_creation_time == 0 &&
              retry_armed.worker_control_pipe == retry_pipe);
    check("新一轮仍处于 LaunchArmed 时跨 epoch 恢复继续 fail closed",
          reconcile_persistent_mount_operation(retry_armed,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);
    PersistentMountOperationRecord recovered_worker{};
    check("第二轮 Supervisor identity 只在同一 epoch 下持久登记",
          operation_journal.record_worker_identity(503, operation_key, 4,
              45679, 0x22334455, &recovered_worker, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              recovered_worker.phase ==
                  PersistentMountOperationPhase::WorkerIdentified &&
              recovered_worker.record_revision == 5 &&
              recovered_worker.worker_pid == 45679 &&
              recovered_worker.worker_creation_time == 0x22334455);

    uint64_t operation_catalog_revision = 0;
    PersistentMountOperationRecord catalog_committed_operation{};
    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::ExactAlive;
    recovery_evidence.observed_worker_id = recovered_worker.worker_id;
    recovery_evidence.observed_worker_pid = recovered_worker.worker_pid;
    recovery_evidence.observed_worker_creation_time =
        recovered_worker.worker_creation_time;
    recovery_evidence.worker_registration_matches = true;
    recovery_evidence.registration_epoch = 503;
    recovery_evidence.worker_control_ready = true;
    recovery_evidence.catalog =
        PersistentMountOperationCatalogObservation::ExactTargetCommitted;
    recovery_evidence.observed_catalog_revision = 1;
    check("只有 READY 证据但 .fpm 尚不存在时不得记录 CatalogCommitted",
          operation_journal.record_catalog_commit(503, operation_key, 5,
              recovery_evidence, &catalog_committed_operation, &error) ==
                  PersistentMountOperationJournalResult::Conflict);
    check("READY 前 catalog 以 expected revision 持久提交目标声明",
          catalog.save_next_revision(operation_target, 0,
              &operation_catalog_revision, &error) == FASTFS_STATUS_OK &&
              operation_catalog_revision == 1);
    recovery_evidence.observed_catalog_revision = operation_catalog_revision;
    check("journal 仅在重读到完全相同 .fpm target 后记 CatalogCommitted",
          operation_journal.record_catalog_commit(503, operation_key, 5,
              recovery_evidence, &catalog_committed_operation, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              catalog_committed_operation.phase ==
                  PersistentMountOperationPhase::CatalogCommitted &&
              catalog_committed_operation.record_revision == 6 &&
              catalog_committed_operation.committed_catalog_revision == 1 &&
              reconcile_persistent_mount_operation(
                  catalog_committed_operation, recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::ReadyTransitionAdmissible);
    PersistentMountOperationRecord ready_operation{};
    check("Ready 持久阶段同时要求当前 exact worker、registration、WorkerControl 和 catalog commit",
          operation_journal.confirm_ready(503, operation_key, 6,
              recovery_evidence, &ready_operation, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              ready_operation.phase == PersistentMountOperationPhase::Ready &&
              ready_operation.record_revision == 7 &&
              reconcile_persistent_mount_operation(ready_operation,
                  recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::ReadyByCurrentEvidence);

    recovery_evidence.current_service_epoch = 504;
    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::ExactDead;
    recovery_evidence.worker_registration_matches = false;
    recovery_evidence.worker_control_ready = false;
    recovery_evidence.fenced_worker_id = ready_operation.worker_id;
    recovery_evidence.fenced_worker_pid = ready_operation.worker_pid;
    recovery_evidence.fenced_worker_creation_time =
        ready_operation.worker_creation_time;
    recovery_evidence.owner_fenced = true;
    recovery_evidence.owner_fence_service_epoch = 504;
    recovery_evidence.owner_fence_revision = 10;
    recovery_evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    recovery_evidence.observed_catalog_revision = 0;
    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::ExactAlive;
    check("历史 Ready + exact-alive 但 catalog 退回 expected 时不得重接旧挂载",
          reconcile_persistent_mount_operation(ready_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);
    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::ExactDead;
    check("历史 Ready + exact-dead/owner fence 但 catalog 退回 expected 时不得重启旧挂载",
          reconcile_persistent_mount_operation(ready_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);
    recovery_evidence.catalog =
        PersistentMountOperationCatalogObservation::ExactTargetCommitted;
    recovery_evidence.observed_catalog_revision = 1;
    check("历史 Ready 的旧 Worker 精确 Dead+新 epoch fence+原 commit 可启动有界恢复",
          reconcile_persistent_mount_operation(ready_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RetryAfterExactDeathAndFence);
    const uint64_t strict_ready_revision = ready_operation.record_revision;
    auto missing_registration_clear = recovery_evidence;
    missing_registration_clear.worker_registration_cleared = false;
    PersistentMountOperationRecord strict_rejected{};
    const auto strict_negative_result =
        operation_journal.retry_ready_no_owner_after_fenced_death(
            504, operation_key, strict_ready_revision,
            missing_registration_clear,
            "\\\\.\\pipe\\fastfs-mount-11111111111111111111111111111111",
            &strict_rejected, &error);
    check("strict Ready retry 缺少 registration clear proof 时拒绝且不推进 journal",
          strict_negative_result == PersistentMountOperationJournalResult::Busy &&
              strict_rejected.record_revision == strict_ready_revision &&
              strict_rejected.phase == PersistentMountOperationPhase::Ready);
    PersistentMountOperationRecord strict_catalog_wrong_phase{};
    const auto strict_catalog_wrong_phase_result =
        operation_journal.retry_catalog_committed_no_owner_after_fenced_death(
            504, operation_key, strict_ready_revision, recovery_evidence,
            "\\\\.\\pipe\\fastfs-mount-33333333333333333333333333333333",
            &strict_catalog_wrong_phase, &error);
    check("strict CatalogCommitted retry 不接受 Ready 源阶段且保持 journal 不变",
          strict_catalog_wrong_phase_result ==
              PersistentMountOperationJournalResult::Busy &&
              strict_catalog_wrong_phase.record_revision ==
                  strict_ready_revision &&
              strict_catalog_wrong_phase.phase ==
                  PersistentMountOperationPhase::Ready);
    recovery_evidence.worker_registration_cleared = true;
    recovery_evidence.owner_fence_revision = strict_ready_revision;
    const std::string final_recovery_pipe =
        "\\\\.\\pipe\\fastfs-mount-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    PersistentMountOperationRecord final_recovery_armed{};
    check("已提交 catalog 的恢复继续保留 commit revision 并消耗持久预算",
          operation_journal.retry_ready_no_owner_after_fenced_death(
              504, operation_key, strict_ready_revision, recovery_evidence,
              final_recovery_pipe, &final_recovery_armed, &error) ==
              PersistentMountOperationJournalResult::Updated &&
              final_recovery_armed.phase ==
                  PersistentMountOperationPhase::LaunchArmed &&
              final_recovery_armed.record_revision == strict_ready_revision + 1 &&
              final_recovery_armed.launch_attempts == 3 &&
              final_recovery_armed.committed_catalog_revision == 1 &&
              final_recovery_armed.retry_history.size() == 1 &&
              final_recovery_armed.retry_history.front().source_record_revision ==
                  strict_ready_revision);
    PersistentMountOperationRecord final_recovery_worker{};
    check("已 commit 的新 Worker identity 可跨启动落盘且保留历史提交 revision",
          operation_journal.record_worker_identity(504, operation_key, 8,
              45680, 0x33445566, &final_recovery_worker, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              final_recovery_worker.phase ==
                  PersistentMountOperationPhase::WorkerIdentified &&
              final_recovery_worker.record_revision == 9 &&
              final_recovery_worker.committed_catalog_revision == 1);
    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::ExactAlive;
    recovery_evidence.observed_worker_id = final_recovery_worker.worker_id;
    recovery_evidence.observed_worker_pid = final_recovery_worker.worker_pid;
    recovery_evidence.observed_worker_creation_time =
        final_recovery_worker.worker_creation_time;
    recovery_evidence.worker_registration_matches = true;
    recovery_evidence.registration_epoch = 504;
    recovery_evidence.worker_control_ready = true;
    recovery_evidence.owner_fenced = false;
    check("恢复后的 Worker 用既有 durable commit receipt 直接达到 READY 转移门槛",
          reconcile_persistent_mount_operation(final_recovery_worker,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::ReadyTransitionAdmissible);
    PersistentMountOperationRecord final_ready_operation{};
    check("恢复 Worker 的 READY 仍需当前 epoch proof 后写入 journal",
          operation_journal.confirm_ready(504, operation_key, 9,
              recovery_evidence, &final_ready_operation, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              final_ready_operation.phase == PersistentMountOperationPhase::Ready &&
              final_ready_operation.record_revision == 10);

    recovery_evidence.current_service_epoch = 505;
    recovery_evidence.worker =
        PersistentMountOperationWorkerObservation::ExactDead;
    recovery_evidence.worker_registration_matches = false;
    recovery_evidence.worker_control_ready = false;
    recovery_evidence.fenced_worker_id = final_ready_operation.worker_id;
    recovery_evidence.fenced_worker_pid = final_ready_operation.worker_pid;
    recovery_evidence.fenced_worker_creation_time =
        final_ready_operation.worker_creation_time;
    recovery_evidence.owner_fenced = true;
    recovery_evidence.owner_fence_service_epoch = 505;
    recovery_evidence.owner_fence_revision = final_ready_operation.record_revision;
    recovery_evidence.worker_registration_cleared = true;
    check("launch budget 到达 maximum_recovery_attempts 后拒绝下一次接管",
          reconcile_persistent_mount_operation(final_ready_operation,
              recovery_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);
    PersistentMountOperationRecord exhausted_retry{};
    const auto exhausted_retry_result =
        operation_journal.retry_ready_no_owner_after_fenced_death(
            505, operation_key, final_ready_operation.record_revision,
            recovery_evidence,
            "\\\\.\\pipe\\fastfs-mount-22222222222222222222222222222222",
            &exhausted_retry, &error);
    check("strict retry budget 耗尽时保持 Ready revision 且不发布新 plan",
          exhausted_retry_result == PersistentMountOperationJournalResult::Busy &&
              exhausted_retry.record_revision ==
                  final_ready_operation.record_revision &&
              exhausted_retry.phase == PersistentMountOperationPhase::Ready &&
              exhausted_retry.retry_history.size() == 1);
    check("测试清理只按本 operation 精确 revision 移除隔离 catalog 项",
          catalog.remove(operation_target.mount_id, 1, &error) ==
              FASTFS_STATUS_OK);
    std::vector<PersistentMountOperationRecord> persisted_operations;
    bool recovered_ready_operation = false;
    bool recovered_cancelled_tombstone = false;
    bool recovered_cancel_conflict_accepted = false;
    check("operation journal 可跨 journal 对象重建完整读取",
          restarted_journal.load_all(&persisted_operations, &error) &&
              persisted_operations.size() == 3 && [&]() {
                  for (const auto &operation : persisted_operations) {
                      if (fastfs_request_key_equal(&operation.request_key,
                                                   &operation_key)) {
                          recovered_ready_operation =
                              operation.record_revision == 10 &&
                              operation.phase ==
                                  PersistentMountOperationPhase::Ready &&
                              operation.intent_digest ==
                                  final_ready_operation.intent_digest;
                      } else if (fastfs_request_key_equal(&operation.request_key,
                                                          &cancel_key)) {
                          recovered_cancelled_tombstone =
                              operation.record_revision == 2 &&
                              operation.phase ==
                                  PersistentMountOperationPhase::Cancelled;
                      } else if (fastfs_request_key_equal(
                                     &operation.request_key,
                                     &cancel_conflict_key)) {
                          recovered_cancel_conflict_accepted =
                              operation.record_revision == 1 &&
                              operation.phase ==
                                  PersistentMountOperationPhase::Accepted;
                      }
                  }
                  return recovered_ready_operation &&
                      recovered_cancelled_tombstone &&
                      recovered_cancel_conflict_accepted;
              }());
    check("operation 记录采用 catalog 同策略的精确 protected DACL",
          protected_record_acl(first_operation_record_path(root), sid));

    MachineSharedGrantRegistry grant_registry(catalog);
    std::vector<MachineSharedGrantV1> loaded_grants;
    check("机器 grant 注册表与挂载声明使用同一受保护根但独立枚举",
          grant_registry.load_all(&loaded_grants, &error) &&
              loaded_grants.empty() && catalog.load_all(&loaded, &error) &&
              loaded.size() == 3);
    auto grant = machine_grant(17);
    std::vector<uint8_t> grant_encoding;
    MachineSharedGrantV1 decoded_grant{};
    check("机器 grant 只接受 canonical RawFile descriptor 与精确 view 身份",
          validate_machine_shared_grant_v1(grant, &error) &&
              encode_machine_shared_grant_v1(grant, &grant_encoding, &error) &&
              decode_machine_shared_grant_v1(grant_encoding, &decoded_grant,
                                             &error) &&
              decoded_grant.canonical_object_descriptor ==
                  grant.canonical_object_descriptor &&
              fastfs_runtime_id_equal(&decoded_grant.mount_id,
                                      &grant.mount_id));
    check("机器 grant 拒绝跨 cache-domain 或非 RawFile descriptor",
          [&] {
              auto wrong_domain = grant;
              make_id(&wrong_domain.cache_domain_id, 211);
              const bool domain_rejected =
                  !validate_machine_shared_grant_v1(wrong_domain, &error);
              auto decoded_descriptor =
                  fastfs::shared_content_store::ObjectDescriptor{};
              if (!fastfs::shared_content_store::decode_object_descriptor(
                      grant.canonical_object_descriptor.data(),
                      grant.canonical_object_descriptor.size(),
                      &decoded_descriptor, &error)) return false;
              decoded_descriptor.object_domain =
                  fastfs::shared_content_store::ObjectDomain::DecodedFile;
              auto wrong_kind = grant;
              if (!fastfs::shared_content_store::encode_object_descriptor(
                      decoded_descriptor,
                      &wrong_kind.canonical_object_descriptor, &error)) return false;
              return domain_rejected &&
                  !validate_machine_shared_grant_v1(wrong_kind, &error);
          }());
    check("grant envelope 拒绝摘要损坏且不改写输出对象",
          [&] {
              auto corrupted = grant_encoding;
              if (corrupted.empty()) return false;
              corrupted[0] ^= 0xff;
              const auto previous_id = decoded_grant.grant_id;
              return !decode_machine_shared_grant_v1(
                         corrupted, &decoded_grant, &error) &&
                     fastfs_runtime_id_equal(&decoded_grant.grant_id,
                                             &previous_id);
          }());
    uint64_t grant_revision = 0;
    check("机器 grant 仅能从 Prepared 以 expected=0 创建 revision 1",
          grant_registry.save_next_revision(grant, 0, &grant_revision,
                                             &error) == FASTFS_STATUS_OK &&
              grant_revision == 1);
    check("grant 持久记录采用与 Service catalog 相同的精确 protected DACL",
          protected_record_acl(grant_record_path(root, grant.grant_id), sid));
    auto duplicate_grant = grant;
    create_machine_shared_grant_id(&duplicate_grant.grant_id);
    check("同一 mount/view/generation 不允许发布第二份机器 grant",
          grant_registry.save_next_revision(duplicate_grant, 0,
                                             &grant_revision, &error) ==
              FASTFS_STATUS_ALREADY_EXISTS);
    auto active_grant = grant;
    active_grant.state = MachineSharedGrantState::Active;
    check("只允许 Prepared 到 Active 并由 Service 推进 revision",
          grant_registry.save_next_revision(active_grant, 1,
                                             &grant_revision, &error) ==
              FASTFS_STATUS_OK && grant_revision == 2);
    auto stale_grant = active_grant;
    stale_grant.state = MachineSharedGrantState::Revoking;
    check("grant CAS 拒绝旧 revision",
          grant_registry.save_next_revision(stale_grant, 1,
                                             &grant_revision, &error) ==
              FASTFS_STATUS_BUSY);
    auto retargeted_grant = active_grant;
    retargeted_grant.state = MachineSharedGrantState::Revoking;
    ++retargeted_grant.view_root_file_id;
    check("grant 发布后 mount-root 文件身份不可被重定向",
          grant_registry.save_next_revision(retargeted_grant, 2,
                                             &grant_revision, &error) ==
              FASTFS_STATUS_INVALID_ARGUMENT);
    check("Active grant 在进入 Revoking 前不可移除",
          grant_registry.remove(grant.grant_id, 2, &error) ==
              FASTFS_STATUS_ACCESS_DENIED);
    auto revoking_grant = active_grant;
    revoking_grant.state = MachineSharedGrantState::Revoking;
    check("Active 到 Revoking 后 revision 推进到 3",
          grant_registry.save_next_revision(revoking_grant, 2,
                                             &grant_revision, &error) ==
              FASTFS_STATUS_OK && grant_revision == 3);
    check("Revoking grant 的删除仍要求精确 revision",
          grant_registry.remove(grant.grant_id, 2, &error) ==
              FASTFS_STATUS_BUSY &&
              grant_registry.remove(grant.grant_id, 3, &error) ==
                  FASTFS_STATUS_OK &&
              grant_registry.load_all(&loaded_grants, &error) &&
              loaded_grants.empty());

    auto corrupt_grant = machine_grant(117);
    corrupt_grant.cache_domain_id = grant.cache_domain_id;
    corrupt_grant.canonical_object_descriptor =
        grant.canonical_object_descriptor;
    check("不同 mount/view 可引用同一个 canonical RawFile descriptor",
          grant_registry.save_next_revision(corrupt_grant, 0,
                                             &grant_revision, &error) ==
              FASTFS_STATUS_OK && grant_revision == 1 &&
              grant_registry.load_all(&loaded_grants, &error) &&
              loaded_grants.size() == 1);
    const auto grants_before_corruption = loaded_grants;
    check("损坏测试仅修改本测试创建的隔离 .fmg 记录",
          corrupt_first_byte(grant_record_path(root, corrupt_grant.grant_id)));
    check("grant 注册表遇到坏记录 fail closed 且不返回部分内容",
          !grant_registry.load_all(&loaded_grants, &error) &&
              loaded_grants.size() == grants_before_corruption.size() &&
              fastfs_runtime_id_equal(&loaded_grants[0].grant_id,
                                      &grants_before_corruption[0].grant_id));
    check("挂载定义目录不把独立的 grant 记录误读为 .fpm 声明",
          catalog.load_all(&loaded, &error) && loaded.size() == 3);

    check("同 revision 完全相同定义为幂等", catalog.save(shared, &error));
    auto conflicting = shared;
    conflicting.mount_point = "C:\\FastFS\\mounts\\other";
    check("同 revision 不同定义拒绝覆盖", !catalog.save(conflicting, &error));
    auto updated = regular;
    updated.revision = 2;
    updated.mount_point = "C:\\FastFS\\mounts\\shared-v2";
    check("递增 revision 以原子替换发布", catalog.save(updated, &error));
    auto stale = regular;
    check("较旧 revision 不得回滚声明", !catalog.save(stale, &error));
    check("原子替换后目录仍可完整恢复", catalog.load_all(&loaded, &error) &&
          loaded.size() == 3 && loaded[0].revision != 0 &&
              loaded[1].revision != 0 && loaded[2].revision != 0);

    check("Service 父目录 ACL 被放宽时 catalog 操作 fail closed",
          set_service_parent_acl(service_parent, sid, true) &&
              !catalog.load_all(&loaded, &error));
    check("父 ACL 恢复后同一已固定 catalog 可继续读取",
          set_service_parent_acl(service_parent, sid) &&
              catalog.load_all(&loaded, &error) && loaded.size() == 3);

    JournalFaultPlan fault_plan{};
    PersistentMountOperationJournal fault_journal(
        catalog, inject_journal_fault, &fault_plan);
    fastfs_request_key write_fault_key{};
    write_fault_key.struct_size = static_cast<uint32_t>(sizeof(write_fault_key));
    write_fault_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&write_fault_key.client_id, 181);
    make_id(&write_fault_key.request_id, 191);
    auto write_fault_target = regular_definition();
    make_id(&write_fault_target.mount_id, 201);
    PersistentMountOperationRecord fault_record{};
    arm_journal_fault(&fault_plan,
        PersistentMountOperationJournalWritePoint::AfterWriteBeforeFlush);
    const auto write_fault_result = fault_journal.accept(
        601, write_fault_key, sid, write_fault_target, 0, &fault_record, &error);
    PersistentMountOperationRecord queried_fault_record{};
    check("WriteFile 后、Flush 前故障留下的临时记录不被当作已受理",
          write_fault_result == PersistentMountOperationJournalResult::Io &&
              fault_plan.hits == 1 && has_pending_operation_temp(root) &&
              operation_journal.lookup(write_fault_key, sid,
                  &queried_fault_record, &error) ==
                  PersistentMountOperationJournalResult::NotFound);
    check("忽略未提交临时文件后，同一 request key 可安全重试受理",
          operation_journal.accept(601, write_fault_key, sid,
              write_fault_target, 0, &fault_record, &error) ==
                  PersistentMountOperationJournalResult::Created &&
              fault_record.phase == PersistentMountOperationPhase::Accepted &&
              fault_record.record_revision == 1);

    PersistentMountOperationRecoveryEvidence fault_evidence{};
    fault_evidence.current_service_epoch = 602;
    fault_evidence.worker = PersistentMountOperationWorkerObservation::None;
    fault_evidence.catalog =
        PersistentMountOperationCatalogObservation::AtExpectedRevision;
    fault_evidence.observed_catalog_revision = 0;
    const std::string fault_pipe =
        "\\\\.\\pipe\\fastfs-mount-01010101010101010101010101010101";
    arm_journal_fault(&fault_plan,
        PersistentMountOperationJournalWritePoint::AfterFlushBeforeReplace);
    const auto pre_replace_result = fault_journal.arm_launch(
        602, write_fault_key, 1, fault_evidence, fault_pipe,
        &queried_fault_record, &error);
    const auto pre_replace_lookup = operation_journal.lookup(
        write_fault_key, sid, &queried_fault_record, &error);
    check("Flush 后、原子替换前故障不推进 Accepted/CAS 状态",
          pre_replace_result == PersistentMountOperationJournalResult::Io &&
              fault_plan.hits == 2 &&
              pre_replace_lookup == PersistentMountOperationJournalResult::Found &&
              queried_fault_record.phase == PersistentMountOperationPhase::Accepted &&
              queried_fault_record.record_revision == 1 &&
              queried_fault_record.launch_attempts == 0);
    check("原子替换前失败可在重读旧 revision 后重试 launch",
          operation_journal.arm_launch(602, write_fault_key, 1,
              fault_evidence, fault_pipe, &fault_record, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              fault_record.phase == PersistentMountOperationPhase::LaunchArmed &&
              fault_record.record_revision == 2 &&
              fault_record.launch_attempts == 1);

    fastfs_request_key replace_fault_key{};
    replace_fault_key.struct_size = static_cast<uint32_t>(sizeof(replace_fault_key));
    replace_fault_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&replace_fault_key.client_id, 211);
    make_id(&replace_fault_key.request_id, 221);
    auto replace_fault_target = regular_definition();
    make_id(&replace_fault_target.mount_id, 231);
    check("替换故障用例先在同一隔离 catalog 建立 Accepted 基线",
          operation_journal.accept(601, replace_fault_key, sid,
              replace_fault_target, 0, &fault_record, &error) ==
                  PersistentMountOperationJournalResult::Created);
    arm_journal_fault(&fault_plan,
        PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify);
    const auto post_replace_result = fault_journal.arm_launch(
        602, replace_fault_key, 1, fault_evidence, fault_pipe,
        &fault_record, &error);
    const auto post_replace_lookup = operation_journal.lookup(
        replace_fault_key, sid, &queried_fault_record, &error);
    check("原子替换已发生但回执/复核失败时，必须按 key 查到已持久 LaunchArmed",
          post_replace_result == PersistentMountOperationJournalResult::Io &&
              fault_plan.hits == 3 &&
              post_replace_lookup == PersistentMountOperationJournalResult::Found &&
              queried_fault_record.phase == PersistentMountOperationPhase::LaunchArmed &&
              queried_fault_record.record_revision == 2 &&
              queried_fault_record.launch_attempts == 1 &&
              reconcile_persistent_mount_operation(
                  queried_fault_record, fault_evidence) ==
                  PersistentMountOperationRecoveryAction::RecoveryPending);

    fastfs_request_key cancel_pre_replace_key{};
    cancel_pre_replace_key.struct_size =
        static_cast<uint32_t>(sizeof(cancel_pre_replace_key));
    cancel_pre_replace_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&cancel_pre_replace_key.client_id, 241);
    make_id(&cancel_pre_replace_key.request_id, 242);
    auto cancel_pre_replace_target = regular_definition();
    make_id(&cancel_pre_replace_target.mount_id, 243);
    check("CANCEL 替换前故障用例建立 Accepted 记录",
          operation_journal.accept(601, cancel_pre_replace_key, sid,
              cancel_pre_replace_target, 0, &fault_record, &error) ==
                  PersistentMountOperationJournalResult::Created);
    arm_journal_fault(&fault_plan,
        PersistentMountOperationJournalWritePoint::AfterFlushBeforeReplace);
    const auto cancel_pre_replace_result = fault_journal.cancel_accepted(
        602, cancel_pre_replace_key, sid, 1, &fault_record, &error);
    const auto cancel_pre_replace_lookup = operation_journal.lookup(
        cancel_pre_replace_key, sid, &queried_fault_record, &error);
    check("CANCEL 原子替换前故障仍为 Accepted，不能回报取消成功",
          cancel_pre_replace_result == PersistentMountOperationJournalResult::Io &&
              fault_plan.hits == 4 &&
              cancel_pre_replace_lookup ==
                  PersistentMountOperationJournalResult::Found &&
              queried_fault_record.phase ==
                  PersistentMountOperationPhase::Accepted &&
              queried_fault_record.record_revision == 1);
    check("重读旧 revision 后可以安全重试 Accepted CANCEL",
          operation_journal.cancel_accepted(602, cancel_pre_replace_key, sid, 1,
              &fault_record, &error) ==
                  PersistentMountOperationJournalResult::Updated &&
              fault_record.phase == PersistentMountOperationPhase::Cancelled &&
              fault_record.record_revision == 2);

    fastfs_request_key cancel_post_replace_key{};
    cancel_post_replace_key.struct_size =
        static_cast<uint32_t>(sizeof(cancel_post_replace_key));
    cancel_post_replace_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&cancel_post_replace_key.client_id, 244);
    make_id(&cancel_post_replace_key.request_id, 245);
    auto cancel_post_replace_target = regular_definition();
    make_id(&cancel_post_replace_target.mount_id, 246);
    check("CANCEL 替换后故障用例建立 Accepted 记录",
          operation_journal.accept(601, cancel_post_replace_key, sid,
              cancel_post_replace_target, 0, &fault_record, &error) ==
                  PersistentMountOperationJournalResult::Created);
    arm_journal_fault(&fault_plan,
        PersistentMountOperationJournalWritePoint::AfterReplaceBeforeVerify);
    const auto cancel_post_replace_result = fault_journal.cancel_accepted(
        602, cancel_post_replace_key, sid, 1, &fault_record, &error);
    const auto cancel_post_replace_lookup = operation_journal.lookup(
        cancel_post_replace_key, sid, &queried_fault_record, &error);
    check("CANCEL 替换后回执故障时按 key 复读为持久 Cancelled",
          cancel_post_replace_result == PersistentMountOperationJournalResult::Io &&
              fault_plan.hits == 5 &&
              cancel_post_replace_lookup ==
                  PersistentMountOperationJournalResult::Found &&
              queried_fault_record.phase ==
                  PersistentMountOperationPhase::Cancelled &&
              queried_fault_record.record_revision == 2 &&
              operation_journal.accept(603, cancel_post_replace_key, sid,
                  cancel_post_replace_target, 0, &fault_record, &error) ==
                  PersistentMountOperationJournalResult::Cancelled &&
              fault_record.phase == PersistentMountOperationPhase::Cancelled);

    /* Put this last among healthy-root checks: the accepted .fmo and .fpm are
     * intentionally left in the fixture so later corruption checks remain local. */
    auto guarded_target = regular_definition();
    make_id(&guarded_target.mount_id, 250);
    guarded_target.mount_point = "C:\\FastFS\\mounts\\put-guard";
    uint64_t guarded_revision = 0;
    const bool initial_guarded_put =
        operation_journal.save_mount_next_revision_if_no_active_operation(
            guarded_target, 0, &guarded_revision, &error) == FASTFS_STATUS_OK &&
        guarded_revision == 1;
    fastfs_request_key guarded_key{};
    guarded_key.struct_size = static_cast<uint32_t>(sizeof(guarded_key));
    guarded_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&guarded_key.client_id, 247);
    make_id(&guarded_key.request_id, 248);
    PersistentMountOperationRecord guarded_operation{};
    const bool guarded_operation_accepted = initial_guarded_put &&
        operation_journal.accept(603, guarded_key, sid, guarded_target, 1,
            &guarded_operation, &error) ==
                PersistentMountOperationJournalResult::Created;
    auto blocked_put_target = guarded_target;
    blocked_put_target.mount_point += "\\replacement";
    uint64_t blocked_put_revision = UINT64_C(999);
    check("无活动 operation 时 guarded PUT 可创建声明",
          initial_guarded_put);
    check("活动 Accepted operation 与同 mount PUT 在 journal/catalog 锁域内互斥",
          guarded_operation_accepted &&
              operation_journal.save_mount_next_revision_if_no_active_operation(
                  blocked_put_target, 1, &blocked_put_revision, &error) ==
                  FASTFS_STATUS_BUSY &&
              blocked_put_revision == 0);

    check("损坏测试仅修改本测试创建的隔离 .fmo 记录",
          !first_operation_record_path(root).empty() &&
              corrupt_first_byte(first_operation_record_path(root)));
    check("operation journal 任一坏记录时全量 fail closed",
          !operation_journal.load_all(&persisted_operations, &error));

    const std::vector<PersistentMountDefinition> before_corruption = loaded;
    check("损坏测试只修改当前进程创建的隔离记录",
          corrupt_first_byte(record_path(root, shared.mount_id)));
    check("任一坏摘要导致全目录 fail closed 且不返回部分状态",
          !catalog.load_all(&loaded, &error) &&
              loaded.size() == before_corruption.size());

    /*
     * FA10 CLOSE-02：directory_identity 是受理时的**观测**，不是调用方 intent。
     * provider 可能在首次受理后原子创建挂载点，因此同 key 重试会从"无 identity"
     * 变成"已捕获 identity"；若该观测参与 intent digest，合法重试会退化成
     * Conflict，Manager 侧只能看到 BUSY（固定实例 durable 入口即此）。
     */
    {
        const std::wstring identity_parent =
            parent + L"\\directory-identity-digest";
        const std::wstring identity_root =
            identity_parent + L"\\mount-catalog";
        PersistentMountCatalog identity_catalog(identity_root);
        PersistentMountOperationJournal identity_journal(identity_catalog);
        const bool identity_ready =
            make_directory(identity_parent) &&
            set_service_parent_acl(identity_parent, sid) &&
            identity_catalog.initialize(sid, &error);
        check("directory_identity 观测回归使用独立 protected catalog 根",
              identity_ready);
        if (identity_ready) {
            fastfs_request_key identity_key{};
            identity_key.struct_size =
                static_cast<uint32_t>(sizeof(identity_key));
            identity_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
            make_id(&identity_key.client_id, 253);
            make_id(&identity_key.request_id, 254);
            auto absent_identity_target = regular_definition();
            absent_identity_target.mount_point += "\\identity-retry";
            PersistentMountOperationRecord accepted_absent{};
            const bool accepted_absent_ok = identity_journal.accept(
                801, identity_key, sid, absent_identity_target, 0,
                &accepted_absent, &error) ==
                PersistentMountOperationJournalResult::Created;
            auto captured_identity_target = absent_identity_target;
            captured_identity_target.directory_identity.struct_size =
                static_cast<uint32_t>(
                    sizeof(captured_identity_target.directory_identity));
            captured_identity_target.directory_identity.abi_version =
                FASTFS_CONTRACT_ABI_VERSION;
            captured_identity_target.directory_identity.identity_version =
                FASTFS_MOUNT_DIRECTORY_IDENTITY_VERSION_V1;
            captured_identity_target.directory_identity.volume_serial =
                UINT64_C(0x1234abcd);
            captured_identity_target.directory_identity.file_id[0] = 0x5a;
            PersistentMountOperationRecord replay_captured{};
            const bool replayed = identity_journal.accept(
                802, identity_key, sid, captured_identity_target, 0,
                &replay_captured, &error) ==
                PersistentMountOperationJournalResult::Replay;
            if (!accepted_absent_ok || !replayed)
                std::printf("  identity retry detail: %s\n", error.c_str());
            check("挂载点 identity 由缺失变为已捕获时同 key 仍为重放",
                  accepted_absent_ok && replayed);
            check("重放保留受理时记录的原始 identity 观测",
                  replayed &&
                      replay_captured.target_definition.directory_identity
                              .struct_size ==
                          accepted_absent.target_definition
                              .directory_identity.struct_size);

            /* 直接以"已捕获 identity"创建记录：accept 与写盘/加载校验必须用
             * 同一份规范化 digest，否则记录一落盘就被判为无效并回 Io。 */
            fastfs_request_key identity_create_key{};
            identity_create_key.struct_size =
                static_cast<uint32_t>(sizeof(identity_create_key));
            identity_create_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
            make_id(&identity_create_key.client_id, 255);
            make_id(&identity_create_key.request_id, 256);
            auto identity_only_target = regular_definition();
            identity_only_target.mount_point += "\\identity-only";
            make_id(&identity_only_target.mount_id, 21);
            identity_only_target.directory_identity =
                captured_identity_target.directory_identity;
            PersistentMountOperationRecord created_with_identity{};
            const bool created_identity_ok = identity_journal.accept(
                803, identity_create_key, sid, identity_only_target, 0,
                &created_with_identity, &error) ==
                PersistentMountOperationJournalResult::Created;
            PersistentMountOperationRecord reloaded_with_identity{};
            const bool reloaded_identity_ok = created_identity_ok &&
                identity_journal.lookup(identity_create_key, sid,
                                        &reloaded_with_identity,
                                        &error) ==
                    PersistentMountOperationJournalResult::Found;
            if (!created_identity_ok || !reloaded_identity_ok)
                std::printf("  identity create detail: %s\n", error.c_str());
            check("带 identity 观测的记录可写盘并按同一 digest 重新加载",
                  created_identity_ok && reloaded_identity_ok);
        }
    }

    std::wprintf(L"ISOLATED_RUN_ROOT=%ls\n", parent.c_str());
    std::printf("SUMMARY pass=%u fail=%u\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
