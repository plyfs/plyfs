/*
 * FA10 SHARE-167：隔离 Service pipe 的 admission prepare/attach 窄 E2E，
 * 覆盖既有 SHARE-161～163 的组合 seam。
 *
 * 本测试只启动进程内 test ServiceHost，使用唯一临时目录、隔离 pipe 和
 * 当前用户 caller token；不连接固定 FastFS Service。SHARE-167 只在这个隔离
 * test-core 显式打开 admission capability，复用已有 proof，不执行真实生产
 * Worker/section/ProjFS attach。
 */

#include "runtime/contracts/mount_directory_identity.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"
#include "runtime/service/machine_shared_grant.h"
#include "runtime/service/machine_shared_view_attach.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/persistent_mount_worker_plan.h"
#include "runtime/service/service_security.h"
#include "runtime/service/service_host.h"
#include "runtime/service/service_protocol.h"

#include <windows.h>
#include <aclapi.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

namespace sc = fastfs::shared_content_store;
namespace fs = fastfs::service;

int g_tests = 0;
int g_failures = 0;

void check(const char *name, bool value)
{
    ++g_tests;
    std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
    if (!value) ++g_failures;
}

void set_id(fastfs_runtime_id *value, uint8_t seed)
{
    fastfs_runtime_id_init(value);
    for (size_t index = 0; index != sizeof(value->bytes); ++index)
        value->bytes[index] = static_cast<uint8_t>(seed + index * 17U);
    value->bytes[0] = seed == 0 ? 1 : seed;
}

std::wstring unique_root(const wchar_t *stage = L"fa10-share167")
{
    wchar_t buffer[MAX_PATH] = {};
    const DWORD length = GetTempPathW(MAX_PATH, buffer);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring value(buffer, length);
    if (!value.empty() && value.back() == L'\\') value.pop_back();
    return value + L"\\" + stage + L"-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
}

std::wstring sibling_executable(const wchar_t *name)
{
    if (name == nullptr || *name == L'\0') return {};
    std::array<wchar_t, 32768> image{};
    const DWORD length = GetModuleFileNameW(
        nullptr, image.data(), static_cast<DWORD>(image.size()));
    if (length == 0 || length >= image.size()) return {};
    std::wstring path(image.data(), length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    path.resize(slash + 1);
    path += name;
    return path;
}

std::wstring nested_dwarfs_fixture()
{
    const std::wstring worker = sibling_executable(L"plyfs-worker.exe");
    if (worker.empty()) return {};
    const std::wstring::size_type slash = worker.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    std::wstring candidate = worker.substr(0, slash);
    candidate += L"\\..\\tests\\fixtures\\nested.dwarfs";
    std::array<wchar_t, 32768> resolved{};
    const DWORD length = GetFullPathNameW(
        candidate.c_str(), static_cast<DWORD>(resolved.size()),
        resolved.data(), nullptr);
    return length == 0 || length >= resolved.size()
        ? std::wstring{} : std::wstring(resolved.data(), length);
}

bool make_directory(const std::wstring &path);

std::wstring environment_path(const wchar_t *name)
{
    if (name == nullptr || *name == L'\0') return {};
    wchar_t buffer[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    return length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])
        ? std::wstring{} : std::wstring(buffer, length);
}

bool copy_new_file(const std::wstring &source,
                   const std::wstring &destination)
{
    const DWORD source_attributes = GetFileAttributesW(source.c_str());
    if (source_attributes == INVALID_FILE_ATTRIBUTES ||
        (source_attributes & (FILE_ATTRIBUTE_DIRECTORY |
                              FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        GetFileAttributesW(destination.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return false;
    }
    return CopyFileW(source.c_str(), destination.c_str(), TRUE) != FALSE;
}

bool stage_worker_image(const std::wstring &root,
                        std::wstring *worker_executable)
{
    if (worker_executable == nullptr) return false;
    const std::wstring image_root = root + L"\\worker-image";
    const std::wstring plugin_root = image_root + L"\\plugins";
    if (!make_directory(image_root) || !make_directory(plugin_root))
        return false;

    const std::wstring build_root = sibling_executable(L"plyfs-worker.exe");
    if (build_root.empty()) return false;
    const std::wstring::size_type slash = build_root.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return false;
    const std::wstring build_directory = build_root.substr(0, slash);

    const wchar_t *const current_files[] = {
        L"plyfs-worker.exe",
        L"plyfs.dll",
        L"plyfs-overlay.dll",
        L"libgcc_s_seh-1.dll",
        L"libstdc++-6.dll",
        L"libwinpthread-1.dll",
    };
    for (const wchar_t *name : current_files) {
        if (!copy_new_file(build_directory + L"\\" + name,
                           image_root + L"\\" + name)) {
            return false;
        }
    }

    const wchar_t *const plugin_files[] = {
        L"plugins.manifest",
        L"dwarfs-backend.dll",
        L"projfs-frontend.dll",
    };
    for (const wchar_t *name : plugin_files) {
        if (!copy_new_file(build_directory + L"\\plugins\\" + name,
                           plugin_root + L"\\" + name)) {
            return false;
        }
    }

    /*
     * The reader is an explicit external package input.  Reuse only the
     * already verified SHARE-37 package closure; do not search PATH or load
     * a reader from the fixed production installation.
     *
     * The package location is not hard-wired to one staging directory:
     *   1) FASTFS_TEST_DWARFS_READER_DIR（显式外部包输入，优先）；
     *   2) 已验证的 SHARE-37 包目录（历史默认）；
     *   3) 构建树目录——本机构建同样产出 reader 与其运行时依赖闭包。
     * 依赖列表是 SHARE-37 闭包的成员；某个成员在所选根不存在时跳过（不同
     * reader 版本的依赖集合不同），但 dwarfs.dll 本身必须存在。
     */
    const std::wstring explicit_root = environment_path(
        L"FASTFS_TEST_DWARFS_READER_DIR");
    const std::wstring share37_root = build_directory +
        L"\\test-work\\fa10-share37-provider-sid-package-20261014\\bin";
    std::wstring reader_root;
    for (const std::wstring &candidate : {explicit_root, share37_root,
                                          build_directory}) {
        if (!candidate.empty() &&
            GetFileAttributesW((candidate + L"\\dwarfs.dll").c_str()) !=
                INVALID_FILE_ATTRIBUTES) {
            reader_root = candidate;
            break;
        }
    }
    if (reader_root.empty()) return false;

    const wchar_t *const reader_files[] = {
        L"dwarfs.dll",
        L"libboost_chrono-mt.dll",
        L"libboost_filesystem-mt.dll",
        L"libbrotlicommon.dll",
        L"libbrotlidec.dll",
        L"libbrotlienc.dll",
        L"libcrypto-3-x64.dll",
        L"libfmt-12.dll",
        L"liblz4.dll",
        L"liblzma-5.dll",
        L"libxxhash.dll",
        L"libzstd.dll",
    };
    for (const wchar_t *name : reader_files) {
        const std::wstring source = reader_root + L"\\" + name;
        if (GetFileAttributesW(source.c_str()) == INVALID_FILE_ATTRIBUTES) {
            /* dwarfs.dll 是唯一必须存在的成员；其余依赖按所选 reader 实际
             * 导入闭包取用，不存在即跳过。 */
            if (std::wcscmp(name, L"dwarfs.dll") == 0) return false;
            continue;
        }
        if (!copy_new_file(source, image_root + L"\\" + name)) return false;
    }
    *worker_executable = image_root + L"\\plyfs-worker.exe";
    return true;
}

/*
 * machine-shared（shared-base）路径必须把已 pin 的共享对象当作**只读 section**
 * 交给 DwarFS reader；没有 `dwarfs_open_section` 的 reader 无法支撑该路径。
 * 缺这个能力是"外部 reader 包输入不足"，不是产品缺陷：显式报缺前置，让调用
 * 方按 SKIP 处理，而不是让 Worker 在 FRONTEND 阶段报一个误导性的失败。
 */
bool reader_supports_section(const std::wstring &image_root)
{
    const std::wstring reader = image_root + L"\\dwarfs.dll";
    HMODULE module = LoadLibraryExW(reader.c_str(), nullptr,
                                     LOAD_WITH_ALTERED_SEARCH_PATH);
    if (module == nullptr) return false;
    const bool supported =
        GetProcAddress(module, "dwarfs_open_section") != nullptr;
    FreeLibrary(module);
    return supported;
}

bool make_directory(const std::wstring &path)
{
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
        GetLastError() == ERROR_ALREADY_EXISTS;
}

bool current_user_sid(std::vector<uint8_t> *sid)
{
    if (sid == nullptr) return false;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    if (required == 0) {
        CloseHandle(token);
        return false;
    }
    std::vector<uint8_t> bytes(required);
    const bool queried = GetTokenInformation(
        token, TokenUser, bytes.data(), required, &required) != FALSE;
    CloseHandle(token);
    if (!queried) return false;
    const PSID user = reinterpret_cast<TOKEN_USER *>(bytes.data())->User.Sid;
    if (!IsValidSid(user)) return false;
    sid->resize(GetLengthSid(user));
    return CopySid(static_cast<DWORD>(sid->size()), sid->data(), user) != FALSE;
}

bool protect_service_parent(const std::wstring &path,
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
    PSID principals[] = {
        system.data(), administrators.data(),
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
                         nullptr, &acl) != ERROR_SUCCESS || acl == nullptr) {
        return false;
    }
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}

bool write_fixture(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const char bytes[] = "FA10-SHARE-161-prepare";
    DWORD written = 0;
    const bool result = WriteFile(file, bytes, sizeof(bytes) - 1, &written,
                                  nullptr) != FALSE &&
        written == sizeof(bytes) - 1 && FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return result;
}

bool wide_to_utf8(const std::wstring &value, std::string *output)
{
    if (output == nullptr || value.empty() ||
        value.find(L'\0') != std::wstring::npos || value.size() > 32767)
        return false;
    const int required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) return false;
    std::string converted(static_cast<size_t>(required), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), converted.data(),
                            required, nullptr, nullptr) != required) {
        return false;
    }
    output->swap(converted);
    return true;
}

bool transfer(HANDLE pipe, void *buffer, size_t size, bool write)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (buffer == nullptr && size != 0)) return false;
    size_t offset = 0;
    while (offset < size) {
        DWORD transferred = 0;
        const DWORD requested = static_cast<DWORD>(
            (size - offset) > MAXDWORD ? MAXDWORD : size - offset);
        const BOOL ok = write
            ? WriteFile(pipe, static_cast<uint8_t *>(buffer) + offset,
                        requested, &transferred, nullptr)
            : ReadFile(pipe, static_cast<uint8_t *>(buffer) + offset,
                       requested, &transferred, nullptr);
        if (!ok || transferred == 0) return false;
        offset += transferred;
    }
    return true;
}

HANDLE connect_pipe(const std::wstring &name)
{
    if (!WaitNamedPipeW(name.c_str(), 10000)) return nullptr;
    HANDLE pipe = CreateFileW(
        name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
    return pipe == INVALID_HANDLE_VALUE ? nullptr : pipe;
}

bool transact(HANDLE pipe, uint32_t message_type,
              const std::vector<uint8_t> &payload, uint64_t sequence,
              std::vector<uint8_t> *response_payload, uint32_t *response_flags)
{
    if (response_payload == nullptr || response_flags == nullptr) return false;
    response_payload->clear();
    *response_flags = 0;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = message_type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = payload.size();
    set_id(&request.request_id, static_cast<uint8_t>(sequence));
    if (!transfer(pipe, &request, sizeof(request), true) ||
        (!payload.empty() && !transfer(pipe,
            const_cast<uint8_t *>(payload.data()), payload.size(), true))) {
        return false;
    }
    fastfs_ipc_frame_header response{};
    if (!transfer(pipe, &response, sizeof(response), false) ||
        response.payload_size > FASTFS_SERVICE_MAX_PAYLOAD ||
        !fastfs_runtime_id_equal(&request.request_id, &response.request_id) ||
        response.message_type != message_type ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        (response.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) != 0) {
        return false;
    }
    try { response_payload->resize(static_cast<size_t>(response.payload_size)); }
    catch (...) { return false; }
    if (!response_payload->empty() &&
        !transfer(pipe, response_payload->data(), response_payload->size(), false)) {
        return false;
    }
    if (!fastfs_ipc_frame_is_valid(
            &response, sizeof(response) + response_payload->size(),
            FASTFS_SERVICE_MAX_PAYLOAD)) return false;
    *response_flags = response.flags;
    return true;
}

bool decode_registration_reply(const std::vector<uint8_t> &payload,
                               fastfs_service_registration_reply *reply)
{
    return reply != nullptr && payload.size() == sizeof(*reply) &&
        (std::memcpy(reply, payload.data(), sizeof(*reply)),
         fastfs_service_registration_reply_is_valid(reply));
}

bool register_manager(HANDLE pipe, fastfs_runtime_id *manager_id,
                      fastfs_runtime_id *registration_token)
{
    if (manager_id == nullptr || registration_token == nullptr) return false;
    set_id(manager_id, 0x21);
    fastfs_service_registration_request begin;
    fastfs_service_registration_request_init(&begin);
    begin.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    begin.client_id = *manager_id;
    std::vector<uint8_t> request(sizeof(begin));
    std::memcpy(request.data(), &begin, sizeof(begin));
    std::vector<uint8_t> response;
    uint32_t flags = 0;
    fastfs_service_registration_reply challenge_reply;
    const bool challenged =
        transact(pipe, FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER, request, 1,
                 &response, &flags) && decode_registration_reply(
                     response, &challenge_reply) &&
        challenge_reply.status == FASTFS_STATUS_OK &&
        challenge_reply.role == FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER &&
        challenge_reply.service_epoch != 0 &&
        !fastfs_runtime_id_is_zero(&challenge_reply.challenge) &&
        fastfs_runtime_id_is_zero(&challenge_reply.registration_token);
    if (!challenged) return false;

    fastfs_service_registration_request complete;
    fastfs_service_registration_request_init(&complete);
    complete.role = FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    complete.client_id = challenge_reply.client_id;
    complete.service_epoch = challenge_reply.service_epoch;
    complete.challenge = challenge_reply.challenge;
    request.resize(sizeof(complete));
    std::memcpy(request.data(), &complete, sizeof(complete));
    response.clear();
    const bool completed =
        transact(pipe, FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION, request,
                 2, &response, &flags) && decode_registration_reply(
                     response, &challenge_reply) &&
        challenge_reply.status == FASTFS_STATUS_OK &&
        challenge_reply.role == FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER &&
        challenge_reply.service_epoch == complete.service_epoch &&
        fastfs_runtime_id_is_zero(&challenge_reply.challenge) &&
        !fastfs_runtime_id_is_zero(&challenge_reply.registration_token);
    if (!completed) return false;
    *manager_id = challenge_reply.client_id;
    *registration_token = challenge_reply.registration_token;
    return true;
}

bool register_worker(HANDLE pipe, const fastfs_worker_id &worker_id,
                     fastfs_runtime_id *registration_token)
{
    if (registration_token == nullptr) return false;
    fastfs_service_registration_request begin;
    fastfs_service_registration_request_init(&begin);
    begin.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    begin.client_id = worker_id;
    std::vector<uint8_t> request(sizeof(begin));
    std::memcpy(request.data(), &begin, sizeof(begin));
    std::vector<uint8_t> response;
    uint32_t flags = 0;
    fastfs_service_registration_reply challenge_reply;
    const bool challenged =
        transact(pipe, FASTFS_SERVICE_MESSAGE_REGISTER_WORKER, request, 11,
                 &response, &flags) && decode_registration_reply(
                     response, &challenge_reply) &&
        challenge_reply.status == FASTFS_STATUS_OK &&
        challenge_reply.role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
        fastfs_runtime_id_equal(&challenge_reply.client_id, &worker_id) &&
        challenge_reply.service_epoch != 0 &&
        !fastfs_runtime_id_is_zero(&challenge_reply.challenge) &&
        fastfs_runtime_id_is_zero(&challenge_reply.registration_token);
    if (!challenged) return false;

    fastfs_service_registration_request complete;
    fastfs_service_registration_request_init(&complete);
    complete.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    complete.client_id = challenge_reply.client_id;
    complete.service_epoch = challenge_reply.service_epoch;
    complete.challenge = challenge_reply.challenge;
    request.resize(sizeof(complete));
    std::memcpy(request.data(), &complete, sizeof(complete));
    response.clear();
    const bool completed =
        transact(pipe, FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION, request,
                 12, &response, &flags) && decode_registration_reply(
                     response, &challenge_reply) &&
        challenge_reply.status == FASTFS_STATUS_OK &&
        challenge_reply.role == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER &&
        fastfs_runtime_id_equal(&challenge_reply.client_id, &worker_id) &&
        challenge_reply.service_epoch == complete.service_epoch &&
        fastfs_runtime_id_is_zero(&challenge_reply.challenge) &&
        !fastfs_runtime_id_is_zero(&challenge_reply.registration_token);
    if (!completed) return false;
    *registration_token = challenge_reply.registration_token;
    return true;
}

bool seed_shared_worker_operation(
    fs::PersistentMountCatalog *catalog,
    uint64_t service_epoch,
    const fastfs_request_key &request_key,
    const std::vector<uint8_t> &sid,
    const sc::ObjectDescriptor &descriptor,
    const std::wstring &mount_point,
    const fastfs::service::PeerIdentity &peer,
    const fastfs_mount_id &mount_id,
    const fastfs_view_id &view_id,
    const fastfs_generation_id &generation_id,
    fs::PersistentMountOperationRecord *out,
    std::string *error)
{
    if (catalog == nullptr || service_epoch == 0 || out == nullptr ||
        sid.empty() || !peer.is_valid() ||
        !fastfs_runtime_id_is_valid(&mount_id) ||
        !fastfs_runtime_id_is_valid(&view_id) ||
        !fastfs_runtime_id_is_valid(&generation_id)) return false;
    fs::PersistentMountDefinition definition;
    definition.mount_id = mount_id;
    definition.revision = 1;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
        FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    definition.required_capabilities = FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    definition.maximum_recovery_attempts = 3;
    definition.shared_base_section = true;
    definition.shared_cache_domain_id = descriptor.cache_domain_id;
    definition.shared_view_id = view_id;
    definition.shared_generation_id = generation_id;
    if (fastfs_runtime_id_equal(&definition.shared_view_id,
                                &definition.shared_generation_id) ||
        !wide_to_utf8(mount_point, &definition.mount_point) ||
        !sc::encode_object_descriptor(
            descriptor, &definition.shared_object_descriptor, error)) {
        return false;
    }

    fs::PersistentMountOperationJournal journal(*catalog);
    fs::PersistentMountOperationRecord accepted;
    if (journal.accept(service_epoch, request_key, sid, definition, 0,
                       &accepted, error) !=
            fs::PersistentMountOperationJournalResult::Created) {
        return false;
    }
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
            service_epoch, request_key, sid, accepted.record_revision,
            evidence, control_pipe, &worker_plan_path, &armed, error) !=
            fs::PersistentMountOperationJournalResult::Updated ||
        worker_plan_path.empty()) return false;
    return journal.record_worker_identity(
               service_epoch, request_key, armed.record_revision,
               peer.process_id, peer.process_creation_time, out, error) ==
            fs::PersistentMountOperationJournalResult::Updated &&
        out->phase == fs::PersistentMountOperationPhase::WorkerIdentified &&
        out->owner_disposition ==
            fs::PersistentMountOwnerDisposition::OwnerPinRequired;
}

sc::OwnerPinPeerIdentity owner_pin_identity(
    const fs::PeerIdentity &peer)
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

bool capture_directory_identity(const std::wstring &path,
                                uint32_t *volume_serial, uint64_t *file_id)
{
    if (volume_serial == nullptr || file_id == nullptr) return false;
    HANDLE directory = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION information{};
    const bool valid = GetFileInformationByHandle(directory, &information) != FALSE &&
        (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        information.dwVolumeSerialNumber != 0 &&
        (information.nFileIndexHigh != 0 || information.nFileIndexLow != 0);
    CloseHandle(directory);
    if (!valid) return false;
    *volume_serial = information.dwVolumeSerialNumber;
    *file_id = (static_cast<uint64_t>(information.nFileIndexHigh) << 32) |
        information.nFileIndexLow;
    return *file_id != 0;
}

int run_share168_real_worker(bool remove_after_ready = false)
{
    const char *stage_label = remove_after_ready ? "SHARE-169" : "SHARE-168";
    const wchar_t *stage_wlabel = remove_after_ready ? L"SHARE-169" : L"SHARE-168";
    const wchar_t *stage_name = remove_after_ready ? L"fa10-share169" : L"fa10-share168";
    const wchar_t *machine_stage_name = remove_after_ready
        ? L"share169-machine" : L"share168-machine";
    const wchar_t *pipe_stage_name = remove_after_ready
        ? L"share169-" : L"share168-";
    auto stage_check = [stage_label](const char *suffix, bool value) {
        const std::string name = std::string(stage_label) + " " + suffix;
        check(name.c_str(), value);
    };
    const std::wstring root = unique_root(stage_name);
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring machine_parent = service_root + L"\\" + machine_stage_name;
    const std::wstring mount_root = root + L"\\shared-view";
    const std::wstring runtime_root = root + L"\\worker-runtime";
    const std::wstring source_path = root + L"\\nested.dwarfs";
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        pipe_stage_name + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());

    std::vector<uint8_t> sid;
    const std::wstring fixture = nested_dwarfs_fixture();
    const bool roots_ready = !root.empty() && !fixture.empty() &&
        current_user_sid(&sid) &&
        GetFileAttributesW(fixture.c_str()) != INVALID_FILE_ATTRIBUTES &&
        make_directory(root) && make_directory(fastfs_root) &&
        make_directory(service_root) && make_directory(machine_parent) &&
        protect_service_parent(service_root, sid) &&
        protect_service_parent(machine_parent, sid) &&
        make_directory(mount_root) && make_directory(runtime_root) &&
        CopyFileW(fixture.c_str(), source_path.c_str(), TRUE) != FALSE;
    stage_check("真实 Worker 的隔离根、DwarFS fixture 与 pipe 前提准备",
                roots_ready);
    if (!roots_ready) return 1;

    std::string error;
    const bool program_root_ready =
        fs::configure_test_program_data_root(root, &error);
    stage_check("显式固定隔离 ProgramData/catalog 根", program_root_ready);
    if (!program_root_ready) return 1;

    std::wstring worker_executable;
    const bool worker_image_ready = stage_worker_image(root, &worker_executable);
    stage_check("准备带 DwarFS reader 闭包的隔离 Worker image",
                worker_image_ready);
    if (!worker_image_ready) {
        std::printf("%s worker image staging failed root=%ls\n",
                    stage_label, root.c_str());
        return 1;
    }
    if (!reader_supports_section(root + L"\\worker-image")) {
        /* 显式外部输入不足：需要导出 dwarfs_open_section 的 reader 包。 */
        std::printf("SKIP: %s 需要支持 section 的 DwarFS reader"
                    "（导出 dwarfs_open_section）；当前 reader 不具备，"
                    "machine-shared 路径无法把已 pin 共享对象映射为只读 section。"
                    "请用 FASTFS_TEST_DWARFS_READER_DIR 指向 section-capable "
                    "reader 包。root=%ls\n", stage_label, root.c_str());
        return 77;
    }
    fs::ServiceHost host(
        pipe_name,
        FASTFS_SERVICE_CAPABILITIES |
            FASTFS_SERVICE_CAP_MACHINE_SHARED_READONLY_V1);
    const bool configured =
        host.configure_test_machine_store_parent(machine_parent, &error) &&
        host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host.configure_test_persistent_worker_supervisor(
            &error, {}, worker_executable, runtime_root) &&
        host.configure_test_persistent_worker_stop_on_service_stop(&error);
    stage_check("配置隔离 Service-owned Worker supervisor/STOP", configured);
    if (!configured) {
        host.stop();
        return 1;
    }
    const bool started = host.start();
    stage_check("隔离 ServiceHost 启动并开放 admission capability",
                started && host.state() == fs::LifecycleState::Running);
    if (!started) {
        host.stop();
        return 1;
    }

    HANDLE manager_pipe = connect_pipe(pipe_name);
    fastfs_runtime_id manager_id{};
    fastfs_runtime_id manager_token{};
    const bool manager_registered = manager_pipe != nullptr &&
        register_manager(manager_pipe, &manager_id, &manager_token);
    stage_check("Manager 通过隔离 pipe 注册", manager_registered);
    if (!manager_registered) {
        if (manager_pipe != nullptr) CloseHandle(manager_pipe);
        host.stop();
        return 1;
    }

    std::string source_utf8;
    std::string mount_root_utf8;
    const bool encoded_paths = wide_to_utf8(source_path, &source_utf8) &&
        wide_to_utf8(mount_root, &mount_root_utf8);
    fastfs_service_machine_shared_prepare_request prepare;
    fastfs_service_machine_shared_prepare_request_init(&prepare);
    prepare.manager_id = manager_id;
    prepare.service_epoch = host.service_epoch();
    prepare.registration_token = manager_token;
    prepare.prepare.request_key.client_id = manager_id;
    set_id(&prepare.prepare.request_key.request_id, 0x48);
    set_id(&prepare.prepare.mount_id, 0x58);
    set_id(&prepare.prepare.view_id, 0x68);
    set_id(&prepare.prepare.generation_id, 0x78);
    prepare.prepare.source_path.offset = sizeof(prepare);
    prepare.prepare.source_path.size = source_utf8.size();
    prepare.prepare.mount_root.offset =
        prepare.prepare.source_path.offset + prepare.prepare.source_path.size;
    prepare.prepare.mount_root.size = mount_root_utf8.size();
    const size_t prepare_payload_size = sizeof(prepare) + source_utf8.size() +
        mount_root_utf8.size();
    std::vector<uint8_t> prepare_payload(prepare_payload_size);
    std::memcpy(prepare_payload.data(), &prepare, sizeof(prepare));
    std::memcpy(prepare_payload.data() + prepare.prepare.source_path.offset,
                source_utf8.data(), source_utf8.size());
    std::memcpy(prepare_payload.data() + prepare.prepare.mount_root.offset,
                mount_root_utf8.data(), mount_root_utf8.size());
    std::vector<uint8_t> response_payload;
    uint32_t response_flags = 0;
    const bool prepared_wire = encoded_paths &&
        fastfs_service_machine_shared_prepare_request_is_valid(
            reinterpret_cast<const fastfs_service_machine_shared_prepare_request *>(
                prepare_payload.data()), prepare_payload.size()) &&
        transact(manager_pipe,
                 FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_PREPARE,
                 prepare_payload, 31, &response_payload, &response_flags);
    fastfs_machine_shared_prepare_reply prepare_reply;
    fastfs_machine_shared_prepare_reply_init(&prepare_reply);
    const bool prepared = prepared_wire &&
        response_payload.size() == sizeof(prepare_reply) &&
        (std::memcpy(&prepare_reply, response_payload.data(),
                     sizeof(prepare_reply)),
         fastfs_machine_shared_prepare_reply_is_valid(&prepare_reply)) &&
        prepare_reply.status == FASTFS_STATUS_OK &&
        (response_flags & FASTFS_IPC_FRAME_FLAG_ERROR) == 0;
    stage_check("admission prepare/import 发布 Prepared grant", prepared);
    CloseHandle(manager_pipe);
    if (!prepared) {
        host.stop();
        return 1;
    }

    fs::PersistentMountCatalog catalog(catalog_root);
    fs::MachineSharedGrantRegistry grants(catalog);
    fs::MachineSharedGrantV1 grant;
    const bool grant_ready = catalog.initialize(sid, &error) &&
        grants.find_by_id(prepare_reply.grant_id, &grant, &error) &&
        grant.state == fs::MachineSharedGrantState::Prepared &&
        grant.revision == prepare_reply.grant_revision;
    stage_check("durable grant 可由 dispatch 前重载且仍为 Prepared",
                grant_ready);
    if (!grant_ready) {
        host.stop();
        return 1;
    }

    fs::PersistentMountDefinition definition;
    definition.mount_id = prepare.prepare.mount_id;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
        FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    definition.required_capabilities = FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    definition.maximum_recovery_attempts = 3;
    definition.shared_base_section = true;
    definition.shared_cache_domain_id = grant.cache_domain_id;
    definition.shared_view_id = grant.view_id;
    definition.shared_generation_id = grant.generation_id;
    definition.shared_object_descriptor = grant.canonical_object_descriptor;
    /*
     * FA06.11 §6.1：durable definition 必须带挂载点 identity，Worker 才允许
     * 挂载一个**已存在**的目录（没有 identity 事实时只允许挂载尚不存在的目录，
     * 由 provider 创建）。这里用与 Service 受理时同口径的捕获函数取 identity，
     * 模拟"受理时已用被 pin 的载体句柄捕获并比对"。
     */
    std::string identity_error;
    const bool identity_ready =
        fastfs::contracts::capture_mount_directory_identity(
            mount_root, &definition.directory_identity, &identity_error);
    stage_check("捕获挂载点 128-bit identity", identity_ready);
    if (!identity_ready) {
        host.stop();
        return 1;
    }
    const bool definition_ready =
        wide_to_utf8(mount_root, &definition.mount_point) &&
        !definition.shared_object_descriptor.empty();
    fs::PersistentMountOperationJournal journal(catalog);
    fs::PersistentMountOperationRecord accepted;
    const bool accepted_ready = definition_ready &&
        journal.accept(host.service_epoch(), prepare.prepare.request_key, sid,
                       definition, 0, &accepted, &error) ==
            fs::PersistentMountOperationJournalResult::Created &&
        accepted.phase == fs::PersistentMountOperationPhase::Accepted;
    stage_check("durable shared Accepted operation 等待 Service dispatch",
                accepted_ready);
    if (!accepted_ready) {
        host.stop();
        return 1;
    }

    fs::PersistentMountAcceptedDispatchResult dispatch;
    const bool dispatched = host.dispatch_test_persistent_mount_accept(
        prepare.prepare.request_key, sid, &dispatch, &error,
        &grant.grant_id, grant.revision);
    fs::PersistentMountOperationRecord observed;
    const bool ready = dispatched &&
        journal.lookup(prepare.prepare.request_key, sid, &observed, &error) ==
            fs::PersistentMountOperationJournalResult::Found &&
        observed.phase == fs::PersistentMountOperationPhase::Ready &&
        observed.worker_pid != 0 && observed.worker_creation_time != 0;
    fs::MachineSharedGrantV1 active_grant;
    const bool active = grants.find_by_id(prepare_reply.grant_id,
                                          &active_grant, &error) &&
        active_grant.state == fs::MachineSharedGrantState::Active &&
        active_grant.revision == grant.revision + 1;
    stage_check("真实 Service-owned Worker 完成 admission→PIN→READY",
                ready && active);
    if (!ready || !active) {
        std::printf("%s dispatch outcome=%u journal=%u phase=%u error=%s\n",
                    stage_label,
                    static_cast<unsigned>(dispatch.launch_outcome),
                    static_cast<unsigned>(dispatch.journal_result),
                    static_cast<unsigned>(observed.phase), error.c_str());
        std::wprintf(L"%ls root=%ls log=%ls plan=%ls\n",
                     stage_wlabel,
                     root.c_str(), host.log_path().c_str(),
                     dispatch.worker_plan_path.c_str());
    }

    if (remove_after_ready && ready && active) {
        std::shared_ptr<sc::MachineStoreRoot> client_root;
        try { client_root = std::make_shared<sc::MachineStoreRoot>(); }
        catch (...) {}
        const bool root_open = client_root != nullptr &&
            sc::open_machine_store_root(machine_parent, sid.data(),
                                        client_root.get(), &error);
        sc::OwnerPinRecord owner_before;
        bool owner_before_ready = false;
        if (root_open) {
            for (unsigned attempt = 0; attempt != 40; ++attempt) {
                sc::OwnerPinRecord candidate;
                std::string owner_error;
                sc::OwnerPinJournal owner_journal(
                    client_root, observed.target_definition.shared_view_id);
                if (owner_journal.load(&candidate, &owner_error) &&
                    candidate.phase == sc::OwnerPinPhase::Proof &&
                    candidate.proof.state == sc::PinState::Active &&
                    candidate.intent.worker_identity.process_id ==
                        observed.worker_pid &&
                    candidate.intent.worker_identity.process_creation_time ==
                        observed.worker_creation_time) {
                    owner_before = std::move(candidate);
                    owner_before_ready = true;
                    break;
                }
                if (!owner_error.empty()) error = owner_error;
                Sleep(50);
            }
        }
        stage_check("READY 前后 OwnerPin Proof 与原 Worker identity 对齐",
                    root_open && owner_before_ready);

        fs::PersistentMountRemovalResult removal;
        std::string removal_error;
        const bool remove_hook = owner_before_ready &&
            host.run_test_persistent_mount_remove(
                prepare.prepare.request_key, sid, &removal, &removal_error);
        fs::PersistentMountOperationRecord removed_record;
        const bool removed_loaded = journal.lookup(
            prepare.prepare.request_key, sid, &removed_record, &error) ==
                fs::PersistentMountOperationJournalResult::Found &&
            removed_record.phase == fs::PersistentMountOperationPhase::Removed;
        std::vector<fs::PersistentMountDefinition> remaining;
        const bool catalog_empty = catalog.load_all(&remaining, &error) &&
            remaining.empty();
        sc::OwnerPinRecord owner_after;
        bool owner_released = false;
        if (root_open) {
            sc::OwnerPinJournal owner_journal(
                client_root, observed.target_definition.shared_view_id);
            owner_released = owner_journal.load(&owner_after, &error) &&
                owner_after.phase == sc::OwnerPinPhase::Released &&
                owner_after.proof.state == sc::PinState::Released &&
                owner_after.proof.fencing_revision != 0;
        }
        fs::MachineSharedGrantV1 grant_after;
        std::string grant_error;
        const bool grant_removed =
            !grants.find_by_id(prepare_reply.grant_id, &grant_after,
                               &grant_error) &&
            grant_error == "machine shared grant was not found";
        const bool binding_retained =
            fastfs_runtime_id_equal(&removed_record.shared_grant_id,
                                    &prepare_reply.grant_id) &&
            removed_record.shared_grant_revision == grant.revision;
        stage_check("正常 REMOVE 返回 Removed 并完成 STOP/catalog finalizer",
                    remove_hook &&
                    removal.code == fs::PersistentMountRemovalCode::Removed &&
                    removal.stop_attempted && removal.catalog_finalized &&
                    removed_loaded && catalog_empty);
        stage_check("Removed receipt 保留显式 grant binding",
                    binding_retained);
        stage_check("OwnerPin 在 exact-dead fence 后进入 Released",
                    owner_released);
        stage_check("Active/Revoking grant 在 OwnerPin fence 后移除",
                    grant_removed);
        if (!remove_hook || removal.code != fs::PersistentMountRemovalCode::Removed ||
            !removed_loaded || !catalog_empty || !owner_released ||
            !grant_removed) {
            std::printf("%s remove code=%u phase=%u stop=%u catalog=%u error=%s\n",
                        stage_label, static_cast<unsigned>(removal.code),
                        static_cast<unsigned>(removal.phase),
                        removal.stop_attempted ? 1U : 0U,
                        removal.catalog_finalized ? 1U : 0U,
                        removal_error.empty() ? error.c_str() :
                            removal_error.c_str());
            std::wprintf(L"%ls remove root=%ls log=%ls plan=%ls\n",
                         stage_wlabel, root.c_str(), host.log_path().c_str(),
                         dispatch.worker_plan_path.c_str());
        }

        HANDLE worker = OpenProcess(SYNCHRONIZE, FALSE, observed.worker_pid);
        const bool worker_exited = worker != nullptr &&
            WaitForSingleObject(worker, 5000) == WAIT_OBJECT_0;
        if (worker != nullptr) CloseHandle(worker);
        stage_check("原始 Service-owned Worker HANDLE 证明 exact-dead",
                    worker_exited);
    }

    host.stop();
    std::printf("==== FA10 %s service-owned shared lifecycle: %d/%d passed ====\n",
                stage_label,
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}

int run()
{
    const std::wstring root = unique_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring machine_parent = service_root + L"\\share167-machine";
    const std::wstring mount_root = root + L"\\shared-view";
    const std::wstring source_path = root + L"\\source.bin";
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"share167-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());

    std::vector<uint8_t> sid;
    const bool roots_ready = !root.empty() && current_user_sid(&sid) &&
        make_directory(root) && make_directory(fastfs_root) &&
        make_directory(service_root) && make_directory(machine_parent) &&
        protect_service_parent(service_root, sid) &&
        protect_service_parent(machine_parent, sid) &&
        make_directory(mount_root) && write_fixture(source_path);
    check("SHARE-161 隔离 source/mount-root/Service 根准备完成", roots_ready);
    if (!roots_ready) return 1;

    std::string error;
    check("SHARE-161 显式设置隔离 ProgramData 根",
          fs::configure_test_program_data_root(root, &error));
    fs::ServiceHost host(
        pipe_name,
        FASTFS_SERVICE_CAPABILITIES |
            FASTFS_SERVICE_CAP_MACHINE_SHARED_READONLY_V1);
    const bool configured =
        host.configure_test_machine_store_parent(machine_parent, &error) &&
        host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        host.configure_test_skip_persistent_worker_recovery(&error);
    check("SHARE-161 ServiceHost 只使用隔离 pipe/store/catalog", configured);
    const bool started = configured && host.start();
    check("SHARE-161 隔离 ServiceHost 启动", started);
    if (!started) {
        host.stop();
        return 1;
    }

    HANDLE pipe = connect_pipe(pipe_name);
    check("SHARE-161 Manager 可连接隔离 pipe", pipe != nullptr);
    if (pipe == nullptr) {
        host.stop();
        return 1;
    }

    fastfs_runtime_id manager_id{};
    fastfs_runtime_id registration_token{};
    const bool registered = register_manager(pipe, &manager_id,
                                             &registration_token);
    check("SHARE-161 Manager 两阶段注册取得当前 epoch/token", registered);
    if (!registered) {
        CloseHandle(pipe);
        host.stop();
        return 1;
    }

    std::string source_utf8;
    std::string mount_root_utf8;
    const bool encoded_paths = wide_to_utf8(source_path, &source_utf8) &&
        wide_to_utf8(mount_root, &mount_root_utf8);
    check("SHARE-161 source 与 mount-root 使用 UTF-8 bounded span", encoded_paths);

    fastfs_service_machine_shared_prepare_request prepare;
    fastfs_service_machine_shared_prepare_request_init(&prepare);
    prepare.manager_id = manager_id;
    prepare.service_epoch = host.service_epoch();
    prepare.registration_token = registration_token;
    prepare.prepare.request_key.client_id = manager_id;
    set_id(&prepare.prepare.request_key.request_id, 0x41);
    set_id(&prepare.prepare.mount_id, 0x51);
    set_id(&prepare.prepare.view_id, 0x61);
    set_id(&prepare.prepare.generation_id, 0x71);
    prepare.prepare.source_path.offset = sizeof(prepare);
    prepare.prepare.source_path.size = source_utf8.size();
    prepare.prepare.mount_root.offset =
        prepare.prepare.source_path.offset + prepare.prepare.source_path.size;
    prepare.prepare.mount_root.size = mount_root_utf8.size();
    const size_t payload_size = sizeof(prepare) + source_utf8.size() +
        mount_root_utf8.size();
    std::vector<uint8_t> payload(payload_size);
    std::memcpy(payload.data(), &prepare, sizeof(prepare));
    std::memcpy(payload.data() + prepare.prepare.source_path.offset,
                source_utf8.data(), source_utf8.size());
    std::memcpy(payload.data() + prepare.prepare.mount_root.offset,
                mount_root_utf8.data(), mount_root_utf8.size());
    check("SHARE-161 prepare wire 在客户端边界验证通过",
          encoded_paths &&
              fastfs_service_machine_shared_prepare_request_is_valid(
                  reinterpret_cast<const fastfs_service_machine_shared_prepare_request *>(
                      payload.data()), payload.size()));

    std::vector<uint8_t> response_payload;
    uint32_t response_flags = 0;
    const bool sent = encoded_paths && transact(
        pipe, FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_PREPARE, payload, 3,
        &response_payload, &response_flags);
    fastfs_machine_shared_prepare_reply prepare_reply;
    fastfs_machine_shared_prepare_reply_init(&prepare_reply);
    const bool reply_ok = sent && response_payload.size() == sizeof(prepare_reply) &&
        (std::memcpy(&prepare_reply, response_payload.data(),
                     sizeof(prepare_reply)),
         fastfs_machine_shared_prepare_reply_is_valid(&prepare_reply));
    check("SHARE-161 prepare/import 返回 opaque grant/revision",
          reply_ok && prepare_reply.status == FASTFS_STATUS_OK &&
              (response_flags & FASTFS_IPC_FRAME_FLAG_ERROR) == 0);

    fs::PeerIdentity worker_peer;
    const bool worker_peer_ready =
        fs::capture_current_process_identity(&worker_peer) &&
        worker_peer.is_valid();
    fs::PersistentMountCatalog attach_catalog(catalog_root);
    fs::MachineSharedGrantRegistry attach_registry(attach_catalog);
    fs::MachineSharedGrantV1 prepared_grant;
    const bool attach_catalog_ready = worker_peer_ready &&
        attach_catalog.initialize(sid, &error) &&
        attach_registry.find_by_id(prepare_reply.grant_id,
                                   &prepared_grant, &error);
    sc::ObjectDescriptor shared_descriptor;
    const bool attach_descriptor_ready = attach_catalog_ready &&
        sc::decode_object_descriptor(
            prepared_grant.canonical_object_descriptor.data(),
            prepared_grant.canonical_object_descriptor.size(),
            &shared_descriptor, &error);
    fastfs_worker_id worker_id{};
    const bool worker_id_ready = attach_catalog_ready &&
        fs::persistent_mount_worker_id(prepare.prepare.mount_id, &worker_id);
    fs::PersistentMountOperationRecord operation;
    const bool operation_ready = worker_id_ready && attach_descriptor_ready &&
        seed_shared_worker_operation(
            &attach_catalog, host.service_epoch(), prepare.prepare.request_key,
            sid, shared_descriptor, mount_root, worker_peer,
            prepare.prepare.mount_id, prepare.prepare.view_id,
            prepare.prepare.generation_id, &operation, &error);
    check("SHARE-162 为已发布 grant 准备 OwnerPinRequired durable Worker plan",
          operation_ready && operation.worker_pid == worker_peer.process_id &&
              operation.worker_creation_time == worker_peer.process_creation_time);

    HANDLE worker_pipe = connect_pipe(pipe_name);
    check("SHARE-162 Worker 可连接隔离 pipe", worker_pipe != nullptr);
    fastfs_runtime_id worker_registration_token{};
    const bool worker_registered = worker_id_ready && worker_pipe != nullptr &&
        register_worker(worker_pipe, worker_id, &worker_registration_token);
    check("SHARE-162 Worker 两阶段注册取得当前 epoch/token",
          worker_registered);

    fastfs_machine_shared_attach_request attach;
    fastfs_machine_shared_attach_request_init(&attach);
    attach.request_key = prepare.prepare.request_key;
    attach.grant_id = prepare_reply.grant_id;
    attach.grant_revision = prepare_reply.grant_revision;
    attach.mount_id = prepare.prepare.mount_id;
    attach.view_id = prepare.prepare.view_id;
    attach.generation_id = prepare.prepare.generation_id;
    attach.worker_id = worker_id;
    attach.service_epoch = host.service_epoch();
    attach.registration_token = worker_registration_token;
    std::vector<uint8_t> attach_payload(sizeof(attach));
    std::memcpy(attach_payload.data(), &attach, sizeof(attach));
    check("SHARE-162 attach wire 只携带 opaque grant 与 Worker proof",
          fastfs_machine_shared_attach_request_is_valid(&attach));

    std::vector<uint8_t> attach_response_payload;
    uint32_t attach_response_flags = 0;
    const bool attach_sent = operation_ready && worker_registered &&
        transact(worker_pipe, FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_ATTACH,
                 attach_payload, 13, &attach_response_payload,
                 &attach_response_flags);
    fastfs_machine_shared_prepare_reply attach_reply;
    fastfs_machine_shared_prepare_reply_init(&attach_reply);
    const bool attach_reply_ok = attach_sent &&
        attach_response_payload.size() == sizeof(attach_reply) &&
        (std::memcpy(&attach_reply, attach_response_payload.data(),
                     sizeof(attach_reply)),
         fastfs_machine_shared_prepare_reply_is_valid(&attach_reply));
    check("SHARE-162 claim proof 通过后 Prepared grant 原子转 Active",
          attach_reply_ok && attach_reply.status == FASTFS_STATUS_OK &&
              attach_reply.grant_revision == prepare_reply.grant_revision + 1 &&
              (attach_response_flags & FASTFS_IPC_FRAME_FLAG_ERROR) == 0);

    fs::MachineSharedGrantV1 active_grant;
    const bool active_grant_visible =
        attach_registry.find_by_id(prepare_reply.grant_id, &active_grant,
                                   &error);
    check("SHARE-162 Active CAS 写入的 grant 可立即重载",
          active_grant_visible &&
              active_grant.state == fs::MachineSharedGrantState::Active &&
              active_grant.revision == attach_reply.grant_revision);

    fs::PersistentMountOperationRecord active_operation;
    fs::PersistentMountOperationJournal active_journal(attach_catalog);
    const bool active_operation_visible =
        active_journal.lookup_active_by_worker(
            worker_id, &active_operation, &error) ==
            fs::PersistentMountOperationJournalResult::Found;
    fastfs::worker::MountWorkerPlan active_plan;
    fastfs_status_t active_plan_status = FASTFS_STATUS_INTERNAL;
    const bool active_plan_ready = active_operation_visible &&
        fs::build_persistent_mount_worker_plan(
            active_operation, &active_plan, &active_plan_status, &error) &&
        active_plan_status == FASTFS_STATUS_OK && active_plan.shared_base_section;
    sc::OwnerPinIntent attachment_intent;
    attachment_intent.client_id = active_plan.worker_id;
    attachment_intent.view_id = active_plan.shared_view_id;
    attachment_intent.pin_request_id = active_plan.shared_pin_request_id;
    attachment_intent.unpin_request_id = active_plan.shared_unpin_request_id;
    attachment_intent.holder_id = active_plan.mount_id;
    attachment_intent.generation_id = active_plan.shared_generation_id;
    attachment_intent.descriptor = shared_descriptor;
    attachment_intent.worker_identity = owner_pin_identity(worker_peer);

    fastfs_service_store_identity store_identity;
    fastfs_service_store_identity_init(&store_identity);
    store_identity.client_id = worker_id;
    store_identity.service_epoch = host.service_epoch();
    store_identity.registration_token = worker_registration_token;
    store_identity.cache_domain_id = shared_descriptor.cache_domain_id;
    sc::ServiceStoreClientOptions store_options;
    store_options.service_pipe_name = pipe_name;
    store_options.client_id = worker_id;
    store_options.cache_domain_id = shared_descriptor.cache_domain_id;
    store_options.timeout_ms = 5000;
    fastfs_status_t store_client_status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<sc::ServiceStoreClient> store_client =
        active_plan_ready && worker_registered
            ? sc::ServiceStoreClient::attach_worker_registration(
                  store_options, store_identity, &store_client_status,
                  &error)
            : nullptr;
    check("SHARE-163 Active grant 可复用既有 Worker Store registration",
          active_plan_ready && store_client != nullptr &&
              store_client_status == FASTFS_STATUS_OK);

    std::unique_ptr<fs::MachineSharedViewAttachment> attachment;
    const bool attachment_open = store_client != nullptr &&
        active_grant_visible &&
        fs::MachineSharedViewAttachment::open(
            *store_client, active_grant, attachment_intent, &attachment,
            &error);
    if (!attachment_open) {
        std::printf("  SHARE-163 attachment error=%s status=%u output=%s\n",
                    error.c_str(), static_cast<unsigned>(store_client_status),
                    attachment == nullptr ? "null" : "present");
    }
    check("SHARE-163 Active grant 接入 PIN → section 的既有 handoff",
          attachment_open && attachment != nullptr &&
              attachment->pin().valid() &&
              attachment->section().section != INVALID_HANDLE_VALUE &&
              attachment->section().section != nullptr &&
              attachment->section().descriptor == shared_descriptor);
    const bool attachment_closed = attachment_open && attachment != nullptr &&
        attachment->close(&error);
    check("SHARE-163 section close 后按既有顺序完成 view UNPIN",
          attachment_closed);
    attachment.reset();
    store_client.reset();

    if (worker_pipe != nullptr) CloseHandle(worker_pipe);

    CloseHandle(pipe);
    host.stop();

    fs::PersistentMountCatalog verify_catalog(catalog_root);
    std::vector<fs::MachineSharedGrantV1> grants;
    fs::MachineSharedGrantRegistry verify_registry(verify_catalog);
    const bool reloaded = verify_catalog.initialize(sid, &error) &&
        verify_registry.load_all(&grants, &error);
    fs::MachineSharedGrantV1 grant;
    const bool found = reloaded && verify_registry.find_by_id(
        prepare_reply.grant_id, &grant, &error);
    uint32_t volume_serial = 0;
    uint64_t file_id = 0;
    const bool root_identity = capture_directory_identity(
        mount_root, &volume_serial, &file_id);
    check("SHARE-163 Service stop 后可重载 Active grant registry", found &&
          grant.state == fs::MachineSharedGrantState::Active &&
          grant.revision == attach_reply.grant_revision &&
          fastfs_runtime_id_equal(&grant.mount_id,
                                  &prepare.prepare.mount_id) &&
          fastfs_runtime_id_equal(&grant.view_id,
                                  &prepare.prepare.view_id) &&
          fastfs_runtime_id_equal(&grant.generation_id,
                                  &prepare.prepare.generation_id));
    check("SHARE-163 Active grant 保持固定 mount-root file identity",
          found && root_identity &&
          grant.view_root_volume_serial == volume_serial &&
          grant.view_root_file_id == file_id &&
          !grant.canonical_object_descriptor.empty());

    sc::MachineStoreRoot machine_root;
    std::unique_ptr<sc::Store> store;
    sc::ObjectDescriptor descriptor;
    const bool store_reopened =
        sc::open_machine_store_root(machine_parent, sid.data(), &machine_root,
                                    &error) &&
        (store = sc::Store::open(machine_root.path, machine_root.domain_id,
                                 nullptr, &error)) != nullptr &&
        sc::decode_object_descriptor(grant.canonical_object_descriptor.data(),
                                     grant.canonical_object_descriptor.size(),
                                     &descriptor, &error);
    std::wstring object_path;
    const bool object_verified = store_reopened &&
        store->verify_object(descriptor, &object_path, &error) ==
            FASTFS_STATUS_OK;
    check("SHARE-163 Active grant 的 canonical RawFile 可由 machine Store 校验",
          store_reopened && object_verified && !object_path.empty());

    std::printf("==== FA10 SHARE-161-163 prepare + attach + store handoff: %d/%d passed ====\n",
                g_tests - g_failures, g_tests);
    return g_failures == 0 ? 0 : 1;
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    if (argc > 1 && std::wcscmp(argv[1], L"--share168-real-worker") == 0)
        return run_share168_real_worker();
    if (argc > 1 && std::wcscmp(argv[1], L"--share169-real-worker") == 0)
        return run_share168_real_worker(true);
    return run();
}
