/**
 * FA10 SHARE-128：隔离 ServiceHost shared-base REMOVE 的完整 owner-release
 * 顺序。只使用 FastFS.Test pipe、当前用户 SID 和临时 machine Store；不连接 SCM。
 */

#include "runtime/manager/manager_service_client.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/service_host.h"
#include "runtime/security/readonly_mount_root.h"
#include "runtime/service/service_security.h"

#include <aclapi.h>

#include <array>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace sc = fastfs::shared_content_store;
namespace fs = fastfs::service;
namespace fm = fastfs::manager;

unsigned g_passed = 0;
unsigned g_failed = 0;

void check(const char *name, bool passed)
{
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    if (passed) ++g_passed;
    else ++g_failed;
}

class ScopedHandle final {
public:
    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE value) : value_(value) {}
    ~ScopedHandle() { reset(); }
    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;
    HANDLE get() const noexcept { return value_; }
    void reset(HANDLE value = nullptr) noexcept
    {
        if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE)
            CloseHandle(value_);
        value_ = value;
    }

private:
    HANDLE value_ = nullptr;
};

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

std::wstring unique_root()
{
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring root(temp, length);
    while (!root.empty() && (root.back() == L'\\' || root.back() == L'/'))
        root.pop_back();
    root += L"\\fastfs-share128-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    return root;
}

std::wstring sibling_recovery_test()
{
    std::array<wchar_t, 32768> image{};
    const DWORD length = GetModuleFileNameW(
        nullptr, image.data(), static_cast<DWORD>(image.size()));
    if (length == 0 || length >= image.size()) return {};
    std::wstring path(image.data(), length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    path.resize(slash + 1);
    path += L"test_fastfs_service_host_worker_recovery.exe";
    return path;
}

bool current_user_sid(std::vector<uint8_t> *out)
{
    if (out == nullptr) return false;
    out->clear();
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
    const PSID sid = reinterpret_cast<TOKEN_USER *>(bytes.data())->User.Sid;
    if (!IsValidSid(sid)) return false;
    out->resize(GetLengthSid(sid));
    return CopySid(static_cast<DWORD>(out->size()), out->data(), sid) != FALSE;
}

HANDLE current_user_impersonation_token()
{
    HANDLE primary = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE,
                         &primary) == FALSE) return nullptr;
    HANDLE impersonation = nullptr;
    const BOOL duplicated = DuplicateTokenEx(
        primary, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
        SecurityImpersonation, TokenImpersonation, &impersonation);
    CloseHandle(primary);
    return duplicated != FALSE ? impersonation : nullptr;
}

bool set_service_parent_acl(const std::wstring &path,
                            const std::vector<uint8_t> &broker_sid)
{
    std::vector<uint8_t> system(SECURITY_MAX_SID_SIZE);
    std::vector<uint8_t> administrators(SECURITY_MAX_SID_SIZE);
    DWORD system_size = static_cast<DWORD>(system.size());
    DWORD administrators_size = static_cast<DWORD>(administrators.size());
    if (broker_sid.empty() ||
        !CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(),
                            &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                            administrators.data(), &administrators_size))
        return false;
    system.resize(system_size);
    administrators.resize(administrators_size);
    PSID principals[] = {system.data(), administrators.data(),
                         const_cast<uint8_t *>(broker_sid.data())};
    EXPLICIT_ACCESSW entries[3]{};
    for (size_t index = 0; index != 3; ++index) {
        entries[index].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[index].Trustee.ptstrName =
            reinterpret_cast<LPWSTR>(principals[index]);
    }
    PACL acl = nullptr;
    if (SetEntriesInAclW(3, entries, nullptr, &acl) != ERROR_SUCCESS ||
        acl == nullptr) return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}

bool write_source(const std::wstring &path)
{
    ScopedHandle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                                  CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) return false;
    static constexpr char bytes[] = "share128-owner-release-source";
    DWORD written = 0;
    return WriteFile(file.get(), bytes, sizeof(bytes) - 1, &written, nullptr) !=
            FALSE && written == sizeof(bytes) - 1 && FlushFileBuffers(file.get());
}

bool wide_to_utf8(const std::wstring &value, std::string *out)
{
    if (out == nullptr || value.empty()) return false;
    const int required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) return false;
    try { out->resize(static_cast<size_t>(required)); }
    catch (...) { return false; }
    return WideCharToMultiByte(
               CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
               static_cast<int>(value.size()), out->data(), required,
               nullptr, nullptr) == required;
}

bool make_request_key(fastfs_request_key *key)
{
    if (key == nullptr) return false;
    std::memset(key, 0, sizeof(*key));
    key->struct_size = static_cast<uint32_t>(sizeof(*key));
    key->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key->client_id, 0x28);
    make_id(&key->request_id, 0x48);
    return fastfs_request_key_is_valid(key) != FALSE;
}

bool load_owner_record(const std::shared_ptr<sc::MachineStoreRoot> &root,
                       const fastfs_runtime_id &view_id,
                       sc::OwnerPinRecord *record,
                       std::string *error)
{
    if (!root || record == nullptr) return false;
    sc::OwnerPinJournal journal(root, view_id);
    return journal.load(record, error);
}

} // namespace

int wmain()
{
    std::vector<uint8_t> sid;
    const std::wstring root = unique_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring machine_parent = service_root + L"\\share128-machine";
    const std::wstring source = root + L"\\shared-source.bin";
    const std::wstring mount_point = root + L"\\shared-mount";
    const std::wstring pipe = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"share128-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring exit_event_name =
        L"Local\\FastFS.Test.SHARE128.Exit." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    /* synthetic Worker 的退出事件由 Service 配置阶段独占创建；配置成功后
     * 测试只打开同一对象用于最终清理，保留事件名唯一性校验。 */
    ScopedHandle exit_event;

    const bool roots_ready = !root.empty() && current_user_sid(&sid) &&
        make_directory(root) && make_directory(fastfs_root) &&
        make_directory(service_root) && set_service_parent_acl(service_root, sid) &&
        make_directory(machine_parent) && set_service_parent_acl(machine_parent, sid) &&
        make_directory(mount_point) && write_source(source);
    check("SHARE-128 建立隔离 catalog/machine Store/mount 与 synthetic child 事件",
          roots_ready);
    if (!roots_ready) return 1;

    std::string error;
    check("SHARE-128 设置隔离 ProgramData 根",
          fs::configure_test_program_data_root(root, &error));

    const std::wstring worker_image = sibling_recovery_test();
    fs::ServiceHost host(pipe);
    const bool configured =
        host.configure_test_machine_store_parent(machine_parent, &error) &&
        host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host.configure_test_skip_persistent_worker_recovery(&error) &&
        host.configure_test_persistent_worker_supervisor(
            &error, exit_event_name, worker_image, std::wstring{},
            std::wstring{}, false, std::wstring{}, std::wstring{},
            std::wstring{}, std::wstring{}, std::wstring{}, true);
    if (configured) {
        exit_event.reset(OpenEventW(
            EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, exit_event_name.c_str()));
    }
    const bool fixture_ready = configured && exit_event.get() != nullptr;
    check("SHARE-128 Host 只启用 test pipe/store/catalog/synthetic Worker seam",
          fixture_ready && !worker_image.empty());
    const bool started = fixture_ready && host.start();
    check("SHARE-128 Host 启动且暂不自动恢复空 operation journal", started);
    if (!started) {
        host.stop();
        return 1;
    }

    fm::ManagerRegistrationLease manager_registration;
    fastfs_manager_id manager_id{};
    make_id(&manager_id, 0x68);
    fastfs_status_t manager_status = FASTFS_STATUS_INTERNAL;
    const bool manager_ready = fm::register_manager_with_service(
        pipe, manager_id, 5000, &manager_registration, &manager_status, &error) &&
        manager_status == FASTFS_STATUS_OK;
    check("SHARE-128 Manager registration 仅用于 caller-token source import",
          manager_ready);

    ScopedHandle caller_token(current_user_impersonation_token());
    fastfs_runtime_id cache_domain{};
    std::vector<uint8_t> descriptor_bytes;
    fastfs_status_t import_status = FASTFS_STATUS_INTERNAL;
    const bool imported = manager_ready && caller_token.get() != nullptr &&
        fm::import_raw_source_with_service(
            pipe, manager_registration, caller_token.get(), source, 5000,
            &cache_domain, &descriptor_bytes, &import_status, &error) &&
        import_status == FASTFS_STATUS_OK;
    check("SHARE-128 caller token 导入 RawFile 并建立 Service domain authority",
          imported);
    if (!imported) {
        host.stop();
        return 1;
    }

    sc::ObjectDescriptor descriptor;
    const bool descriptor_ready = sc::decode_object_descriptor(
        descriptor_bytes.data(), descriptor_bytes.size(), &descriptor, &error) &&
        descriptor.valid(&error) &&
        fastfs_runtime_id_equal(&descriptor.cache_domain_id, &cache_domain);
    check("SHARE-128 获得 canonical RawFile descriptor/cache domain",
          descriptor_ready);
    if (!descriptor_ready) {
        host.stop();
        return 1;
    }

    /* SHARE-129：先验证 operation-key SUBMIT 的非 shared 正向路径。它
     * 复用同一个隔离 synthetic Worker，但不使用 shared OwnerPin。 */
    const std::wstring submit_mount_point = root + L"\\submit-mount";
    std::string source_utf8;
    std::string submit_mount_utf8;
    fs::PersistentMountDefinition submit_definition;
    std::vector<uint8_t> submit_definition_bytes;
    fastfs_request_key submit_key{};
    make_id(&submit_definition.mount_id, 0x18);
    submit_definition.revision = 1;
    submit_definition.frontend = FASTFS_FRONTEND_PROJFS;
    submit_definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    submit_definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    submit_definition.required_capabilities = 0;
    submit_definition.maximum_recovery_attempts = 3;
    const bool submit_fixture_ready =
        [&] {
            fastfs::security::ReadonlyMountRoot carrier;
            return carrier.open(submit_mount_point, true, false, &error);
        }() &&
        wide_to_utf8(source, &source_utf8) &&
        wide_to_utf8(submit_mount_point, &submit_mount_utf8) &&
        make_request_key(&submit_key);
    submit_definition.source = source_utf8;
    submit_definition.mount_point = submit_mount_utf8;
    const bool submit_encoded = submit_fixture_ready &&
        fs::encode_persistent_mount_definition(
            submit_definition, &submit_definition_bytes);
    check("SHARE-129 准备非 shared operation-key SUBMIT fixture",
          submit_encoded);

    fastfs_service_persistent_mount_operation_reply submit_reply;
    fastfs_status_t submit_status = FASTFS_STATUS_INTERNAL;
    const bool submit_ok = submit_encoded &&
        fm::submit_persistent_mount_operation_with_service(
            pipe, manager_registration, submit_key, submit_definition_bytes,
            0, 5000, &submit_reply, &submit_status, &error);
    check("SHARE-129 authenticated Manager SUBMIT 返回 durable ACCEPTED",
          submit_ok && submit_status == FASTFS_STATUS_OK &&
          submit_reply.operation_state ==
              FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
          fastfs_request_key_equal(&submit_reply.request_key, &submit_key) &&
          fastfs_runtime_id_equal(&submit_reply.mount_id,
                                  &submit_definition.mount_id));

    fs::PersistentMountCatalog submit_catalog(catalog_root);
    fs::PersistentMountOperationJournal submit_journal(submit_catalog);
    fs::PersistentMountOperationRecord submit_ready;
    bool submit_reached_ready = false;
    if (submit_ok && submit_catalog.initialize(sid, &error)) {
        for (unsigned attempt = 0; attempt != 120; ++attempt) {
            if (submit_journal.lookup(submit_key, sid, &submit_ready, &error) ==
                    fs::PersistentMountOperationJournalResult::Found &&
                submit_ready.phase == fs::PersistentMountOperationPhase::Ready) {
                submit_reached_ready = true;
                break;
            }
            Sleep(50);
        }
    }
    check("SHARE-129 SUBMIT dispatcher 在同一有界 slot 内完成 Worker READY",
          submit_reached_ready && submit_ready.worker_pid != 0 &&
          submit_ready.worker_creation_time != 0);

    fastfs_service_persistent_mount_operation_reply submit_remove_reply;
    fastfs_status_t submit_remove_status = FASTFS_STATUS_INTERNAL;
    const bool submit_remove_ok = submit_reached_ready &&
        fm::remove_persistent_mount_operation_with_service(
            pipe, manager_registration, submit_key, 5000,
            &submit_remove_reply, &submit_remove_status, &error);
    if (!submit_remove_ok || submit_remove_status != FASTFS_STATUS_OK ||
        submit_remove_reply.operation_state !=
            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED) {
        std::printf("SHARE-129 remove diagnostic: status=%u state=%u revision=%llu error=%s\n",
                    static_cast<unsigned>(submit_remove_status),
                    static_cast<unsigned>(submit_remove_reply.operation_state),
                    static_cast<unsigned long long>(submit_remove_reply.journal_revision),
                    error.c_str());
    }
    check("SHARE-129 SUBMIT operation 经 Host coordinator 收口 Removed",
          submit_remove_ok && submit_remove_status == FASTFS_STATUS_OK &&
          submit_remove_reply.operation_state ==
              FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
          fastfs_request_key_equal(&submit_remove_reply.request_key,
                                   &submit_key));

    fastfs_request_key missing_remove_key = submit_key;
    missing_remove_key.request_id.bytes[0] ^= 0x3c;
    fastfs_service_persistent_mount_operation_reply missing_remove_reply;
    fastfs_status_t missing_remove_status = FASTFS_STATUS_INTERNAL;
    const bool missing_remove_ok =
        fm::remove_persistent_mount_operation_with_service(
            pipe, manager_registration, missing_remove_key, 5000,
            &missing_remove_reply, &missing_remove_status, &error);
    check("SHARE-129 operation-key REMOVE 对未知 key 返回不泄露的 NOT_FOUND",
          !missing_remove_ok && missing_remove_status == FASTFS_STATUS_NOT_FOUND &&
          fastfs_service_persistent_mount_operation_reply_is_valid(
              &missing_remove_reply));

    std::string mount_utf8;
    const bool mount_path_ready = wide_to_utf8(mount_point, &mount_utf8);
    fs::PersistentMountDefinition definition;
    make_id(&definition.mount_id, 0x38);
    definition.revision = 1;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
        FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    definition.required_capabilities = FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    definition.maximum_recovery_attempts = 3;
    definition.shared_base_section = true;
    definition.shared_cache_domain_id = cache_domain;
    make_id(&definition.shared_view_id, 0x58);
    make_id(&definition.shared_generation_id, 0x78);
    const bool descriptor_encoded = mount_path_ready &&
        sc::encode_object_descriptor(
            descriptor, &definition.shared_object_descriptor, &error);
    definition.mount_point = mount_utf8;
    check("SHARE-128 组装显式 shared-base PersistentMountDefinition",
          descriptor_encoded && mount_path_ready);
    if (!descriptor_encoded || !mount_path_ready) {
        host.stop();
        return 1;
    }

    std::vector<uint8_t> shared_submit_definition_bytes;
    fastfs_request_key shared_submit_key{};
    fastfs_service_persistent_mount_operation_reply shared_submit_reply;
    fastfs_status_t shared_submit_status = FASTFS_STATUS_INTERNAL;
    const bool shared_submit_fixture =
        fs::encode_persistent_mount_definition(
            definition, &shared_submit_definition_bytes) &&
        make_request_key(&shared_submit_key);
    const bool shared_submit_ok = shared_submit_fixture &&
        fm::submit_persistent_mount_operation_with_service(
            pipe, manager_registration, shared_submit_key,
            shared_submit_definition_bytes, 0, 5000, &shared_submit_reply,
            &shared_submit_status, &error);
    check("SHARE-128 public shared-base SUBMIT 保持 fail-closed UNSUPPORTED",
          shared_submit_fixture && !shared_submit_ok &&
          shared_submit_status == FASTFS_STATUS_UNSUPPORTED);

    fs::PersistentMountCatalog seed_catalog(catalog_root);
    const bool catalog_ready = seed_catalog.initialize(sid, &error);
    fs::PersistentMountOperationJournal seed_journal(seed_catalog);
    fastfs_request_key request_key{};
    const bool request_ready = make_request_key(&request_key);
    if (request_ready) request_key.request_id.bytes[0] ^= 0x5a;
    fs::PersistentMountOperationRecord accepted;
    const bool accepted_seeded = catalog_ready && request_ready &&
        seed_journal.accept(host.service_epoch(), request_key, sid, definition,
                            0, &accepted, &error) ==
            fs::PersistentMountOperationJournalResult::Created &&
        accepted.owner_disposition ==
            fs::PersistentMountOwnerDisposition::OwnerPinRequired;
    if (!accepted_seeded) {
        std::printf("SHARE-128 seed diagnostic: catalog=%d request=%d error=%s\n",
                    catalog_ready ? 1 : 0, request_ready ? 1 : 0,
                    error.c_str());
    }
    check("SHARE-128 Host 启动后注入 OwnerPinRequired durable Accepted（不经 public SUBMIT）",
          accepted_seeded);
    if (!accepted_seeded) {
        host.stop();
        return 1;
    }

    fs::PersistentMountAcceptedDispatchResult dispatch;
    const bool dispatched = host.dispatch_test_persistent_mount_accept(
        request_key, sid, &dispatch, &error);
    check("SHARE-128 隔离 Accepted dispatch 启动 synthetic Worker 并收口 READY",
          dispatched && dispatch.operation.phase ==
              fs::PersistentMountOperationPhase::Ready &&
          dispatch.launcher_invoked && dispatch.launch_outcome ==
              fs::PersistentMountWorkerLaunchOutcome::WorkerMayExist);

    fs::PersistentMountOperationRecord ready;
    const bool ready_loaded = seed_journal.lookup(
        request_key, sid, &ready, &error) ==
            fs::PersistentMountOperationJournalResult::Found &&
        ready.phase == fs::PersistentMountOperationPhase::Ready &&
        ready.owner_disposition ==
            fs::PersistentMountOwnerDisposition::OwnerPinRequired;
    check("SHARE-128 durable journal 保留 Ready + 精确 Worker identity",
          ready_loaded && ready.worker_pid != 0 &&
          ready.worker_creation_time != 0);

    std::shared_ptr<sc::MachineStoreRoot> client_root;
    try { client_root = std::make_shared<sc::MachineStoreRoot>(); }
    catch (...) {}
    const bool root_open = client_root != nullptr &&
        sc::open_machine_store_root(machine_parent, sid.data(),
                                    client_root.get(), &error);
    sc::OwnerPinRecord owner_before;
    bool proof_ready = false;
    if (root_open && ready_loaded) {
        for (unsigned attempt = 0; attempt != 120; ++attempt) {
            sc::OwnerPinRecord candidate;
            std::string owner_error;
            if (load_owner_record(
                    client_root, ready.target_definition.shared_view_id,
                    &candidate, &owner_error) &&
                candidate.phase == sc::OwnerPinPhase::Proof &&
                candidate.proof.state == sc::PinState::Active &&
                candidate.intent.worker_identity.process_id == ready.worker_pid &&
                candidate.intent.worker_identity.process_creation_time ==
                    ready.worker_creation_time) {
                owner_before = std::move(candidate);
                proof_ready = true;
                break;
            }
            if (!owner_error.empty()) error = owner_error;
            Sleep(50);
        }
    }
    if (!proof_ready) {
        std::printf("SHARE-128 proof diagnostic: root=%d ready=%d error=%s phase=%u owner_phase=%u pin_state=%u pid=%lu/%lu creation=%llu/%llu\n",
                    root_open ? 1 : 0, ready_loaded ? 1 : 0, error.c_str(),
                    static_cast<unsigned>(ready.phase),
                    static_cast<unsigned>(owner_before.phase),
                    static_cast<unsigned>(owner_before.proof.state),
                    static_cast<unsigned long>(owner_before.intent.worker_identity.process_id),
                    static_cast<unsigned long>(ready.worker_pid),
                    static_cast<unsigned long long>(owner_before.intent.worker_identity.process_creation_time),
                    static_cast<unsigned long long>(ready.worker_creation_time));
    }
    check("SHARE-128 synthetic Worker 已写入与 durable operation cross-bind 的 OwnerPin Proof",
          proof_ready);

    fs::PersistentMountRemovalResult removed;
    const bool remove_queued = proof_ready && host.run_test_persistent_mount_remove(
        request_key, sid, &removed, &error);
    fs::PersistentMountOperationRecord removed_record;
    const bool removed_loaded = seed_journal.lookup(
        request_key, sid, &removed_record, &error) ==
            fs::PersistentMountOperationJournalResult::Found &&
        removed_record.phase == fs::PersistentMountOperationPhase::Removed;
    std::vector<fs::PersistentMountDefinition> definitions;
    const bool catalog_finalized = seed_catalog.load_all(&definitions, &error) &&
        definitions.empty();
    sc::OwnerPinRecord owner_after;
    const bool owner_released = root_open && load_owner_record(
        client_root, ready.target_definition.shared_view_id, &owner_after,
        &error) && owner_after.phase == sc::OwnerPinPhase::Released &&
        owner_after.proof.state == sc::PinState::Released &&
        owner_after.proof.fencing_revision != 0;
    check("SHARE-128 coordinator 严格 STOP→participant→registration→OwnerPin release→Removed",
          remove_queued && removed.code == fs::PersistentMountRemovalCode::Removed &&
          removed.stop_attempted && removed.catalog_finalized && removed_loaded &&
          catalog_finalized && owner_released);

    ScopedHandle child;
    if (ready_loaded) {
        child.reset(OpenProcess(SYNCHRONIZE, FALSE, ready.worker_pid));
    }
    const bool child_exited = child.get() != nullptr &&
        WaitForSingleObject(child.get(), 5000) == WAIT_OBJECT_0;
    check("SHARE-128 原始 Worker HANDLE 证明 STOP 后 exact-dead",
          child_exited);

    SetEvent(exit_event.get());
    host.stop();
    const bool passed = g_failed == 0;
    std::printf("==== FA10 SHARE-128 shared REMOVE owner release: %s (%u/%u) root=%ls ====\n",
                passed ? "PASS" : "FAIL", g_passed, g_passed + g_failed,
                root.c_str());
    return passed ? 0 : 1;
}
