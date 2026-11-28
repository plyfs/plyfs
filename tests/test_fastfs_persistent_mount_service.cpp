#include "runtime/service/service_host.h"
#include "runtime/service/service_protocol.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/machine_shared_grant.h"
#include "runtime/resources/shared_content_store/shared_content_store.h"
#include "runtime/manager/manager_service_client.h"
#include "runtime/manager/manager_host.h"

#include <aclapi.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

unsigned g_passed = 0;
unsigned g_failed = 0;

void make_id(fastfs_runtime_id *id, uint8_t seed);

void check(const char *name, bool passed)
{
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", name);
    if (passed) ++g_passed;
    else ++g_failed;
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
    const DWORD length = GetLengthSid(user->User.Sid);
    try { out->resize(length); }
    catch (...) { return false; }
    return CopySid(length, out->data(), user->User.Sid) != FALSE;
}

bool set_service_parent_acl(const std::wstring &path,
                            const std::vector<uint8_t> &broker_sid,
                            bool include_world)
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
        (include_world && !CreateWellKnownSid(WinWorldSid, nullptr,
                                               world.data(), &world_size))) {
        return false;
    }
    system.resize(system_size);
    administrators.resize(administrators_size);
    world.resize(world_size);
    PSID principals[] = {system.data(), administrators.data(),
                         const_cast<uint8_t *>(broker_sid.data()), world.data()};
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

bool deny_current_user_mount_write(const std::wstring &path,
                                   const std::vector<uint8_t> &user_sid)
{
    PACL existing_dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION, nullptr, nullptr, &existing_dacl,
            nullptr, &descriptor) != ERROR_SUCCESS || existing_dacl == nullptr)
        return false;
    EXPLICIT_ACCESSW denied{};
    denied.grfAccessPermissions = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
    denied.grfAccessMode = DENY_ACCESS;
    denied.grfInheritance = NO_INHERITANCE;
    denied.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    denied.Trustee.TrusteeType = TRUSTEE_IS_USER;
    denied.Trustee.ptstrName =
        reinterpret_cast<LPWSTR>(const_cast<uint8_t *>(user_sid.data()));
    PACL replacement = nullptr;
    const DWORD built = SetEntriesInAclW(1, &denied, existing_dacl,
                                         &replacement);
    if (descriptor != nullptr) LocalFree(descriptor);
    if (built != ERROR_SUCCESS || replacement == nullptr) return false;
    const DWORD applied = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, replacement, nullptr);
    LocalFree(replacement);
    return applied == ERROR_SUCCESS;
}

bool make_directory(const std::wstring &path)
{
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
           GetLastError() == ERROR_ALREADY_EXISTS;
}

std::wstring isolated_program_data_root()
{
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring path(temp, length);
    if (!path.empty() && path.back() == L'\\') path.pop_back();
    path += L"\\fastfs-s2-catalog-service-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    return path;
}

std::wstring isolated_pipe_name(unsigned suffix)
{
    return std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64()) + L"." + std::to_wstring(suffix);
}

bool set_environment(const wchar_t *name, const std::wstring &value,
                    std::wstring *previous)
{
    if (name == nullptr || previous == nullptr) return false;
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    previous->clear();
    if (needed != 0) {
        std::vector<wchar_t> buffer(needed);
        const DWORD copied = GetEnvironmentVariableW(
            name, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (copied == 0 || copied >= buffer.size()) return false;
        previous->assign(buffer.data(), copied);
    }
    return SetEnvironmentVariableW(name, value.c_str()) != FALSE;
}

void restore_environment(const wchar_t *name, const std::wstring &previous)
{
    SetEnvironmentVariableW(name, previous.empty() ? nullptr : previous.c_str());
}

HANDLE connect_test_manager_pipe(const std::wstring &name)
{
    for (unsigned attempt = 0; attempt != 100; ++attempt) {
        HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            if (SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr)) return pipe;
            CloseHandle(pipe);
            return INVALID_HANDLE_VALUE;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY)
            return INVALID_HANDLE_VALUE;
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 50);
        Sleep(20);
    }
    return INVALID_HANDLE_VALUE;
}

bool transact_test_manager_pipe(HANDLE pipe, uint32_t type, const void *payload,
                                size_t payload_size, uint8_t seed,
                                fastfs_ipc_frame_header *response_header,
                                std::vector<uint8_t> *response)
{
    if (pipe == INVALID_HANDLE_VALUE || response_header == nullptr ||
        response == nullptr || payload_size > FASTFS_MANAGER_MAX_PAYLOAD)
        return false;
    fastfs_ipc_frame_header request{};
    fastfs_ipc_frame_header_init(&request);
    request.message_type = type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = payload_size;
    make_id(&request.request_id, seed);
    auto write_all = [pipe](const void *data, size_t size) {
        const uint8_t *bytes = static_cast<const uint8_t *>(data);
        while (size != 0) {
            DWORD sent = 0;
            const DWORD amount = static_cast<DWORD>(std::min<size_t>(size, MAXDWORD));
            if (!WriteFile(pipe, bytes, amount, &sent, nullptr) || sent == 0) return false;
            bytes += sent;
            size -= sent;
        }
        return true;
    };
    auto read_all = [pipe](void *data, size_t size) {
        uint8_t *bytes = static_cast<uint8_t *>(data);
        while (size != 0) {
            DWORD received = 0;
            const DWORD amount = static_cast<DWORD>(std::min<size_t>(size, MAXDWORD));
            if (!ReadFile(pipe, bytes, amount, &received, nullptr) || received == 0) return false;
            bytes += received;
            size -= received;
        }
        return true;
    };
    if (!write_all(&request, sizeof(request)) || !write_all(payload, payload_size) ||
        !read_all(response_header, sizeof(*response_header)) ||
        response_header->message_type != type ||
        (response_header->flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
        !fastfs_runtime_id_equal(&request.request_id, &response_header->request_id) ||
        response_header->payload_size > FASTFS_MANAGER_MAX_PAYLOAD) return false;
    try { response->assign(static_cast<size_t>(response_header->payload_size), 0); }
    catch (...) { return false; }
    return read_all(response->data(), response->size()) &&
        fastfs_ipc_frame_is_valid(response_header,
            sizeof(*response_header) + response->size(), FASTFS_MANAGER_MAX_PAYLOAD);
}

std::wstring machine_grant_path(const std::wstring &root,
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

bool make_mount_fixtures(const std::wstring &root,
                         std::wstring *source,
                         std::wstring *mount_one,
                         std::wstring *mount_two,
                         std::wstring *restricted_mount,
                         const std::vector<uint8_t> &user_sid)
{
    if (source == nullptr || mount_one == nullptr || mount_two == nullptr ||
        restricted_mount == nullptr)
        return false;
    const std::wstring assets = root + L"\\assets";
    const std::wstring mounts = root + L"\\mounts";
    *source = assets + L"\\base.dwarfs";
    *mount_one = mounts + L"\\one";
    *mount_two = mounts + L"\\two";
    *restricted_mount = mounts + L"\\denied";
    if (!make_directory(assets) || !make_directory(mounts) ||
        !make_directory(*mount_one) || !make_directory(*mount_two) ||
        !make_directory(*restricted_mount) ||
        !deny_current_user_mount_write(*restricted_mount, user_sid)) return false;
    HANDLE image = CreateFileW(source->c_str(), GENERIC_WRITE, FILE_SHARE_READ,
        nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (image == INVALID_HANDLE_VALUE) return false;
    const bool closed = CloseHandle(image) != FALSE;
    return closed;
}

bool path_to_utf8(const std::wstring &path, std::string *out)
{
    if (out == nullptr || path.empty() || path.size() > INT_MAX) return false;
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        path.data(), static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return false;
    try { out->resize(static_cast<size_t>(count)); }
    catch (...) { return false; }
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
        static_cast<int>(path.size()), out->data(), count, nullptr, nullptr) == count;
}

void make_id(fastfs_runtime_id *id, uint8_t seed)
{
    fastfs_runtime_id_init(id);
    for (size_t index = 0; index != sizeof(id->bytes); ++index)
        id->bytes[index] = static_cast<uint8_t>(seed + index);
}

void make_request_key(fastfs_request_key *key, uint8_t seed)
{
    if (key == nullptr) return;
    std::memset(key, 0, sizeof(*key));
    key->struct_size = static_cast<uint32_t>(sizeof(*key));
    key->abi_version = FASTFS_CONTRACT_ABI_VERSION;
    make_id(&key->client_id, seed);
    make_id(&key->request_id, static_cast<uint8_t>(seed + 17));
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

bool write_pipe_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD request = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (!WriteFile(pipe, bytes + offset, request, &written, nullptr) ||
            written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_pipe_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD request = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (!ReadFile(pipe, bytes + offset, request, &received, nullptr) ||
            received == 0) return false;
        offset += received;
    }
    return true;
}

bool worker_registration_status_is(
    const std::wstring &pipe_name,
    const fastfs_worker_id &worker_id,
    fastfs_status_t expected_status)
{
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (unsigned attempt = 0; attempt != 200; ++attempt) {
        pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) break;
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) {
            std::printf("  registration probe: open failed, error=%lu\n",
                        static_cast<unsigned long>(error));
            return false;
        }
        if (error == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe_name.c_str(), 50);
        Sleep(10);
    }
    if (pipe == INVALID_HANDLE_VALUE) {
        std::printf("  registration probe: pipe did not become available\n");
        return false;
    }

    fastfs_service_registration_request request;
    fastfs_service_registration_request_init(&request);
    request.role = FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    request.client_id = worker_id;
    fastfs_ipc_frame_header frame;
    fastfs_ipc_frame_header_init(&frame);
    frame.message_type = FASTFS_SERVICE_MESSAGE_REGISTER_WORKER;
    frame.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    frame.payload_size = sizeof(request);
    make_id(&frame.request_id, 239);

    fastfs_ipc_frame_header response_frame{};
    fastfs_service_registration_reply response{};
    const bool exchanged = write_pipe_all(pipe, &frame, sizeof(frame)) &&
        write_pipe_all(pipe, &request, sizeof(request)) &&
        read_pipe_all(pipe, &response_frame, sizeof(response_frame)) &&
        response_frame.message_type == frame.message_type &&
        (response_frame.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) != 0 &&
        response_frame.payload_size == sizeof(response) &&
        fastfs_ipc_frame_is_valid(
            &response_frame, sizeof(response_frame) + sizeof(response),
            FASTFS_SERVICE_MAX_PAYLOAD) &&
        fastfs_runtime_id_equal(&response_frame.request_id,
                                &frame.request_id) &&
        read_pipe_all(pipe, &response, sizeof(response)) &&
        fastfs_service_registration_reply_is_valid(&response);
    CloseHandle(pipe);
    if (!exchanged) {
        std::printf("  registration probe: exchange failed, error=%lu\n",
                    static_cast<unsigned long>(GetLastError()));
    } else if (response.status != expected_status) {
        std::printf("  registration probe: status=%u expected=%u\n",
                    static_cast<unsigned>(response.status),
                    static_cast<unsigned>(expected_status));
    }
    return exchanged && response.status == expected_status;
}

bool corrupt_first_byte(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL |
                                  FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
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

std::wstring first_operation_record_path(const std::wstring &root)
{
    WIN32_FIND_DATAW entry{};
    const std::wstring pattern = root + L"\\*.fmo";
    HANDLE search = FindFirstFileW(pattern.c_str(), &entry);
    if (search == INVALID_HANDLE_VALUE) return {};
    std::wstring path;
    if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
        (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        path = root + L"\\" + entry.cFileName;
    }
    FindClose(search);
    return path;
}

bool publish_isolated_machine_grant(const std::wstring &catalog_root,
                                    const std::vector<uint8_t> &broker_sid,
                                    fastfs_runtime_id *grant_id)
{
    using namespace fastfs::service;
    using namespace fastfs::shared_content_store;
    if (grant_id == nullptr || !create_machine_shared_grant_id(grant_id))
        return false;
    PersistentMountCatalog catalog(catalog_root);
    std::string error;
    if (!catalog.initialize(broker_sid, &error)) return false;
    MachineSharedGrantRegistry registry(catalog);
    static const uint8_t raw[] = {'m', 'a', 'c', 'h', 'i', 'n', 'e'};
    ObjectDescriptor descriptor{};
    make_id(&descriptor.cache_domain_id, 181);
    descriptor.object_domain = ObjectDomain::RawFile;
    descriptor.logical_size = sizeof(raw);
    descriptor.stored_size = sizeof(raw);
    descriptor.producer = "fa10.service-startup-test/v1";
    descriptor.reader_compat_version = 1;
    if (!compute_object_digest(ObjectDomain::RawFile, raw, sizeof(raw),
                               &descriptor.object_digest)) return false;
    MachineSharedGrantV1 grant{};
    grant.grant_id = *grant_id;
    make_id(&grant.mount_id, 41);
    make_id(&grant.view_id, 61);
    make_id(&grant.generation_id, 81);
    grant.cache_domain_id = descriptor.cache_domain_id;
    grant.revision = 1;
    grant.state = MachineSharedGrantState::Prepared;
    grant.view_root_volume_serial = 0x5432;
    grant.view_root_file_id = 0x200000041ULL;
    if (!encode_object_descriptor(descriptor,
                                  &grant.canonical_object_descriptor)) return false;
    uint64_t revision = 0;
    return registry.save_next_revision(grant, 0, &revision, &error) ==
               FASTFS_STATUS_OK && revision == 1;
}

} // namespace

int main()
{
    using namespace fastfs::service;
    std::vector<uint8_t> sid;
    const std::wstring root = isolated_program_data_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    if (!current_user_sid(&sid) || root.empty() ||
        !make_directory(root) || !make_directory(fastfs_root) ||
        !make_directory(service_root) ||
        !set_service_parent_acl(service_root, sid, false)) {
        std::printf("FAIL isolated ProgramData/Service root preparation\n");
        return 1;
    }
    std::string error;
    check("测试构建只接受显式隔离 ProgramData 根",
          configure_test_program_data_root(root, &error));

    std::wstring source, mount_one, mount_two, restricted_mount;
    const bool fixtures_ready = make_mount_fixtures(
        root, &source, &mount_one, &mount_two, &restricted_mount, sid);
    check("创建 caller 可访问的独立 source/mount-point fixtures", fixtures_ready);
    const std::wstring historical_ready_mount =
        root + L"\\mounts\\historical-ready";
    const std::wstring removed_mount = root + L"\\mounts\\removed-recovery";
    const std::wstring removing_mount = root + L"\\mounts\\removing-recovery";
    const bool historical_ready_mount_ready =
        fixtures_ready && make_directory(historical_ready_mount) &&
        make_directory(removed_mount) && make_directory(removing_mount);

    std::string source_utf8, mount_one_utf8, mount_two_utf8;
    std::string restricted_mount_utf8;
    std::string historical_ready_mount_utf8;
    std::string removed_mount_utf8;
    std::string removing_mount_utf8;
    const bool paths_encoded = path_to_utf8(source, &source_utf8) &&
        path_to_utf8(mount_one, &mount_one_utf8) &&
        path_to_utf8(mount_two, &mount_two_utf8) &&
        path_to_utf8(restricted_mount, &restricted_mount_utf8) &&
        historical_ready_mount_ready &&
        path_to_utf8(historical_ready_mount, &historical_ready_mount_utf8) &&
        path_to_utf8(removed_mount, &removed_mount_utf8) &&
        path_to_utf8(removing_mount, &removing_mount_utf8);
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    fastfs_request_key owned_operation_key{};
    make_request_key(&owned_operation_key, 13);
    fastfs_request_key foreign_operation_key{};
    make_request_key(&foreign_operation_key, 33);
    fastfs_request_key historical_ready_operation_key{};
    make_request_key(&historical_ready_operation_key, 53);
    fastfs_request_key restricted_operation_key{};
    make_request_key(&restricted_operation_key, 93);
    fastfs_request_key manager_operation_key{};
    make_request_key(&manager_operation_key, 113);
    fastfs_request_key removed_operation_key{};
    make_request_key(&removed_operation_key, 133);
    fastfs_request_key removing_operation_key{};
    make_request_key(&removing_operation_key, 153);
    std::vector<uint8_t> foreign_sid;
    PersistentMountOperationRecord owned_operation{};
    PersistentMountOperationRecord foreign_operation{};
    PersistentMountOperationRecord historical_ready_operation{};
    PersistentMountOperationRecord restricted_operation{};
    PersistentMountOperationRecord manager_operation{};
    PersistentMountOperationRecord removed_operation{};
    PersistentMountOperationRecord removing_operation{};
    PersistentMountDefinition removed_definition{};
    PersistentMountDefinition removing_definition{};
    bool status_records_ready = false;
    if (paths_encoded && world_sid(&foreign_sid) && foreign_sid != sid) {
        PersistentMountCatalog seed_catalog(catalog_root);
        std::string seed_error;
        if (seed_catalog.initialize(sid, &seed_error)) {
            PersistentMountOperationJournal seed_journal(seed_catalog);
            PersistentMountDefinition owned_definition{};
            make_id(&owned_definition.mount_id, 141);
            owned_definition.revision = 1;
            owned_definition.frontend = FASTFS_FRONTEND_PROJFS;
            owned_definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
            owned_definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
            owned_definition.maximum_recovery_attempts = 3;
            owned_definition.source = source_utf8;
            owned_definition.mount_point = mount_one_utf8;
            PersistentMountDefinition foreign_definition = owned_definition;
            make_id(&foreign_definition.mount_id, 161);
            foreign_definition.mount_point = mount_two_utf8;
            bool seeded =
                seed_journal.accept(701, owned_operation_key, sid,
                    owned_definition, 0, &owned_operation, &seed_error) ==
                    PersistentMountOperationJournalResult::Created &&
                seed_journal.accept(702, foreign_operation_key, foreign_sid,
                    foreign_definition, 0, &foreign_operation, &seed_error) ==
                    PersistentMountOperationJournalResult::Created;
            PersistentMountDefinition historical_ready_definition =
                owned_definition;
            make_id(&historical_ready_definition.mount_id, 181);
            historical_ready_definition.mount_point =
                historical_ready_mount_utf8;
            PersistentMountOperationRecord accepted_ready_operation{};
            seeded = seeded &&
                seed_journal.accept(703, historical_ready_operation_key, sid,
                    historical_ready_definition, 0, &accepted_ready_operation,
                    &seed_error) == PersistentMountOperationJournalResult::Created;
            PersistentMountDefinition restricted_definition = owned_definition;
            make_id(&restricted_definition.mount_id, 201);
            restricted_definition.mount_point = restricted_mount_utf8;
            seeded = seeded &&
                seed_journal.accept(704, restricted_operation_key, sid,
                    restricted_definition, 0, &restricted_operation,
                    &seed_error) == PersistentMountOperationJournalResult::Created &&
                seed_catalog.save(restricted_operation.target_definition,
                                  &seed_error);
            PersistentMountDefinition manager_definition = owned_definition;
            make_id(&manager_definition.mount_id, 221);
            seeded = seeded &&
                seed_journal.accept(705, manager_operation_key, sid,
                    manager_definition, 0, &manager_operation, &seed_error) ==
                    PersistentMountOperationJournalResult::Created;

            /* 构造一个真实持久化的历史 READY 记录。Service 重启后没有当前
             * Worker/registration/control 证据，STATUS 必须将它降为 Pending。 */
            PersistentMountOperationRecoveryEvidence ready_evidence{};
            ready_evidence.current_service_epoch = 703;
            ready_evidence.worker =
                PersistentMountOperationWorkerObservation::None;
            ready_evidence.catalog =
                PersistentMountOperationCatalogObservation::AtExpectedRevision;
            ready_evidence.observed_catalog_revision = 0;
            const std::string ready_pipe =
                "\\\\.\\pipe\\fastfs-mount-0123456789abcdef0123456789abcdef";
            PersistentMountOperationRecord armed_operation{};
            PersistentMountOperationRecord identified_operation{};
            seeded = seeded &&
                seed_journal.arm_launch(703, historical_ready_operation_key,
                    accepted_ready_operation.record_revision, ready_evidence,
                    ready_pipe, &armed_operation, &seed_error) ==
                    PersistentMountOperationJournalResult::Updated &&
                seed_journal.record_worker_identity(703,
                    historical_ready_operation_key,
                    armed_operation.record_revision, 54321, 0x12345678,
                    &identified_operation, &seed_error) ==
                    PersistentMountOperationJournalResult::Updated &&
                seed_catalog.save(identified_operation.target_definition,
                                  &seed_error);
            if (seeded) {
                ready_evidence.worker =
                    PersistentMountOperationWorkerObservation::ExactAlive;
                ready_evidence.observed_worker_id =
                    identified_operation.worker_id;
                ready_evidence.observed_worker_pid =
                    identified_operation.worker_pid;
                ready_evidence.observed_worker_creation_time =
                    identified_operation.worker_creation_time;
                ready_evidence.worker_registration_matches = true;
                ready_evidence.registration_epoch = 703;
                ready_evidence.worker_control_ready = true;
                ready_evidence.catalog =
                    PersistentMountOperationCatalogObservation::ExactTargetCommitted;
                ready_evidence.observed_catalog_revision =
                    identified_operation.target_definition.revision;
                PersistentMountOperationRecord committed_operation{};
                seeded =
                    seed_journal.record_catalog_commit(703,
                        historical_ready_operation_key,
                        identified_operation.record_revision, ready_evidence,
                        &committed_operation, &seed_error) ==
                        PersistentMountOperationJournalResult::Updated &&
                    seed_journal.confirm_ready(703,
                        historical_ready_operation_key,
                        committed_operation.record_revision, ready_evidence,
                        &historical_ready_operation, &seed_error) ==
                        PersistentMountOperationJournalResult::Updated &&
                    historical_ready_operation.phase ==
                        PersistentMountOperationPhase::Ready;
            }

            /* 补入两种崩溃现场：Removed 已 durable 但 .fpm 尚在；以及仍在
             * Removing 的 operation。启动恢复只允许收口前者。 */
            const auto seed_ready_operation = [&](
                const fastfs_request_key &key,
                const PersistentMountDefinition &definition,
                uint8_t seed,
                PersistentMountOperationRecord *ready_out) {
                if (ready_out == nullptr) return false;
                PersistentMountOperationRecord accepted{};
                PersistentMountOperationRecord armed{};
                PersistentMountOperationRecord identified{};
                PersistentMountOperationRecord committed{};
                PersistentMountOperationRecoveryEvidence evidence{};
                evidence.current_service_epoch = 703;
                evidence.worker =
                    PersistentMountOperationWorkerObservation::None;
                evidence.catalog =
                    PersistentMountOperationCatalogObservation::AtExpectedRevision;
                const PersistentMountOperationJournalResult accepted_result =
                    seed_journal.accept(800 + seed, key, sid, definition, 0,
                                       &accepted, &seed_error);
                std::string pipe_id(32, '0');
                static constexpr char hex[] = "0123456789abcdef";
                pipe_id[30] = hex[(seed >> 4) & 0xf];
                pipe_id[31] = hex[seed & 0xf];
                const std::string control_pipe =
                    "\\\\.\\pipe\\fastfs-mount-" + pipe_id;
                const uint32_t worker_pid = 55000u + seed;
                const uint64_t worker_creation_time = 0x22334400u + seed;
                const bool launched = accepted_result ==
                        PersistentMountOperationJournalResult::Created &&
                    seed_journal.arm_launch(703, key,
                        accepted.record_revision, evidence, control_pipe,
                        &armed, &seed_error) ==
                        PersistentMountOperationJournalResult::Updated &&
                    seed_journal.record_worker_identity(703, key,
                        armed.record_revision, worker_pid,
                        worker_creation_time, &identified, &seed_error) ==
                        PersistentMountOperationJournalResult::Updated &&
                    seed_catalog.save(identified.target_definition, &seed_error);
                if (!launched) return false;
                evidence.worker =
                    PersistentMountOperationWorkerObservation::ExactAlive;
                evidence.observed_worker_id = identified.worker_id;
                evidence.observed_worker_pid = identified.worker_pid;
                evidence.observed_worker_creation_time =
                    identified.worker_creation_time;
                evidence.worker_registration_matches = true;
                evidence.registration_epoch = 703;
                evidence.worker_control_ready = true;
                evidence.catalog = PersistentMountOperationCatalogObservation::
                    ExactTargetCommitted;
                evidence.observed_catalog_revision =
                    identified.target_definition.revision;
                return seed_journal.record_catalog_commit(703, key,
                           identified.record_revision, evidence, &committed,
                           &seed_error) ==
                           PersistentMountOperationJournalResult::Updated &&
                    seed_journal.confirm_ready(703, key,
                        committed.record_revision, evidence, ready_out,
                        &seed_error) ==
                        PersistentMountOperationJournalResult::Updated &&
                    ready_out->phase == PersistentMountOperationPhase::Ready;
            };
            auto exact_ready_evidence = [](
                const PersistentMountOperationRecord &operation) {
                PersistentMountOperationRecoveryEvidence evidence{};
                evidence.current_service_epoch = operation.service_epoch;
                evidence.worker =
                    PersistentMountOperationWorkerObservation::ExactAlive;
                evidence.observed_worker_id = operation.worker_id;
                evidence.observed_worker_pid = operation.worker_pid;
                evidence.observed_worker_creation_time =
                    operation.worker_creation_time;
                evidence.worker_registration_matches = true;
                evidence.registration_epoch = operation.service_epoch;
                evidence.worker_control_ready = true;
                evidence.catalog =
                    PersistentMountOperationCatalogObservation::ExactTargetCommitted;
                evidence.observed_catalog_revision =
                    operation.target_definition.revision;
                return evidence;
            };

            removed_definition = owned_definition;
            make_id(&removed_definition.mount_id, 241);
            removed_definition.mount_point = removed_mount_utf8;
            removing_definition = owned_definition;
            make_id(&removing_definition.mount_id, 251);
            removing_definition.mount_point = removing_mount_utf8;
            PersistentMountOperationRecord removed_ready{};
            PersistentMountOperationRecord removing_ready{};
            seeded = seeded &&
                seed_ready_operation(removed_operation_key,
                    removed_definition, 0x31, &removed_ready) &&
                seed_ready_operation(removing_operation_key,
                    removing_definition, 0x32, &removing_ready);
            if (seeded) {
                auto removed_ready_evidence =
                    exact_ready_evidence(removed_ready);
                PersistentMountOperationRecord removing_fence{};
                seeded = seed_journal.begin_removal(703,
                    removing_operation_key, sid,
                    removing_ready.record_revision, exact_ready_evidence(
                        removing_ready), &removing_fence, &seed_error) ==
                    PersistentMountOperationJournalResult::Updated;
                PersistentMountOperationRecord removed_fence{};
                PersistentMountOperationRecord removed_terminal{};
                seeded = seeded &&
                    seed_journal.begin_removal(703, removed_operation_key, sid,
                        removed_ready.record_revision, removed_ready_evidence,
                        &removed_fence, &seed_error) ==
                        PersistentMountOperationJournalResult::Updated;
                if (seeded) {
                    removed_ready_evidence.worker =
                        PersistentMountOperationWorkerObservation::ExactDead;
                    removed_ready_evidence.worker_registration_matches = false;
                    removed_ready_evidence.worker_registration_cleared = true;
                    removed_ready_evidence.worker_control_ready = false;
                    removed_ready_evidence.owner_fenced = true;
                    removed_ready_evidence.fenced_worker_id = removed_ready.worker_id;
                    removed_ready_evidence.fenced_worker_pid = removed_ready.worker_pid;
                    removed_ready_evidence.fenced_worker_creation_time =
                        removed_ready.worker_creation_time;
                    removed_ready_evidence.owner_fence_service_epoch = 703;
                    removed_ready_evidence.owner_fence_revision = 1;
                    seeded = seed_journal.complete_removal(703,
                        removed_operation_key, sid,
                        removed_fence.record_revision, removed_ready_evidence,
                        &removed_terminal, &seed_error) ==
                            PersistentMountOperationJournalResult::Updated &&
                        removed_terminal.phase ==
                            PersistentMountOperationPhase::Removed;
                    removed_operation = removed_terminal;
                    removing_operation = removing_fence;
                }
            }
            status_records_ready = seeded;
        }
    }
    check("隔离 catalog 写入 Accepted、异 SID 与历史 Ready journal 夹具",
          status_records_ready);

    ServiceHost unrecovered_ready_host(isolated_pipe_name(5));
    const bool unrecovered_ready_failed_closed =
        unrecovered_ready_host.configure_test_persistent_mount_catalog_broker_sid(
            sid, &error) &&
        !unrecovered_ready_host.start() &&
        unrecovered_ready_host.persistent_mount_catalog_ready() &&
        unrecovered_ready_host.state() == LifecycleState::Failed;
    check("历史 Ready 缺少精确 Worker 时 ServiceHost fail closed、不开放操作 pipe",
          unrecovered_ready_failed_closed);
    unrecovered_ready_host.stop();

    const std::wstring service_pipe = isolated_pipe_name(1);
    ServiceHost host(service_pipe);
    check("测试 Service 显式配置当前测试 SID",
          host.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
          host.configure_test_skip_persistent_worker_recovery(&error));
    const bool host_started = host.start() &&
        host.persistent_mount_catalog_ready() &&
        host.service_epoch() != historical_ready_operation.service_epoch;
    check("ServiceHost 在唯一测试 pipe 启动前初始化 catalog 并消费 Removed tombstone",
          host_started && host.persistent_mount_count() == 3);
    check("隔离测试 Service 不隐式 bootstrap 产品 machine Store 根",
          host_started && !host.machine_store_root_ready());
    const bool startup_recovery_exact = [&] {
        PersistentMountCatalog snapshot(catalog_root);
        std::string snapshot_error;
        std::vector<PersistentMountDefinition> definitions;
        std::vector<PersistentMountOperationRecord> operations;
        if (!snapshot.initialize(sid, &snapshot_error) ||
            !snapshot.load_all(&definitions, &snapshot_error)) return false;
        PersistentMountOperationJournal journal(snapshot);
        if (!journal.load_all(&operations, &snapshot_error)) return false;
        const auto has_mount = [&definitions](const fastfs_mount_id &mount_id) {
            return std::any_of(definitions.begin(), definitions.end(),
                [&mount_id](const PersistentMountDefinition &definition) {
                    return std::memcmp(&definition.mount_id, &mount_id,
                                       sizeof(mount_id)) == 0;
                });
        };
        const auto find_operation = [&operations](
            const fastfs_request_key &key) -> const PersistentMountOperationRecord * {
            const auto found = std::find_if(operations.begin(), operations.end(),
                [&key](const PersistentMountOperationRecord &operation) {
                    return fastfs_request_key_equal(&operation.request_key,
                                                    &key) != FALSE;
                });
            return found == operations.end() ? nullptr : &*found;
        };
        const auto *removed = find_operation(removed_operation_key);
        const auto *removing = find_operation(removing_operation_key);
        return !has_mount(removed_definition.mount_id) &&
            has_mount(removing_definition.mount_id) &&
            removed != nullptr &&
            removed->phase == PersistentMountOperationPhase::Removed &&
            removed->record_revision == removed_operation.record_revision &&
            removing != nullptr &&
            removing->phase == PersistentMountOperationPhase::Removing &&
            removing->record_revision == removing_operation.record_revision;
    }();
    check("启动只按精确 Removed revision 删除残留 .fpm，保留 Removing 与两种 journal tombstone",
          host_started && startup_recovery_exact);

    fastfs_worker_id accepted_only_worker_id{};
    fastfs_worker_id foreign_accepted_only_worker_id{};
    check("仅存在于 .fmo 的 Accepted stable ID 在 pipe 开放后也已被 Service-owned mode fence",
          persistent_mount_worker_id(owned_operation.target_definition.mount_id,
                                     &accepted_only_worker_id) &&
              persistent_mount_worker_id(
                  foreign_operation.target_definition.mount_id,
                  &foreign_accepted_only_worker_id) &&
              worker_registration_status_is(
                  service_pipe, accepted_only_worker_id,
                  FASTFS_STATUS_ACCESS_DENIED) &&
              worker_registration_status_is(
                  service_pipe, foreign_accepted_only_worker_id,
                  FASTFS_STATUS_ACCESS_DENIED));

    fastfs::manager::ManagerRegistrationLease registration;
    fastfs_runtime_id manager_id{};
    make_id(&manager_id, 41);
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string manager_error;
    check("当前 Manager 进程可在隔离 Service 完成 registration",
          fixtures_ready && fastfs::manager::register_manager_with_service(
              service_pipe, manager_id, 3000, &registration,
              &status, &manager_error));

    /* ManagerHost 仅注入上述唯一 Service test pipe；其 public pipe 与 runtime
     * namespace/root 也各自唯一，避免该 E2E 触及固定产品 endpoint。 */
    const std::wstring manager_runtime_root = root + L"\\manager-runtime";
    const std::wstring manager_namespace = L"share68-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    std::wstring previous_runtime_root;
    const bool manager_env_ready = set_environment(
        L"FASTFS_MANAGER_RUNTIME_ROOT", manager_runtime_root,
        &previous_runtime_root);
    fastfs::manager::ManagerHost manager_host(
        service_pipe, FASTFS_MANAGER_CAPABILITIES, manager_namespace);
    const bool manager_started = manager_env_ready && manager_host.start() &&
        manager_host.registration().valid;
    check("SHARE-68 ManagerHost 只注册到隔离 Service 并使用唯一 runtime/public pipe",
          manager_started && !manager_namespace.empty() &&
              manager_host.pipe_name().find(manager_namespace) !=
                  std::wstring::npos);
    HANDLE manager_pipe = manager_started
        ? connect_test_manager_pipe(manager_host.pipe_name())
        : INVALID_HANDLE_VALUE;
    fastfs_manager_hello manager_hello{};
    fastfs_manager_hello_init(&manager_hello);
    manager_hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
    make_id(&manager_hello.client_instance_id, 231);
    fastfs_ipc_frame_header manager_header{};
    std::vector<uint8_t> manager_response;
    const bool manager_hello_wire = manager_pipe != INVALID_HANDLE_VALUE &&
        transact_test_manager_pipe(manager_pipe, FASTFS_MANAGER_MESSAGE_HELLO,
            &manager_hello, sizeof(manager_hello), 232, &manager_header,
            &manager_response) &&
        manager_response.size() == sizeof(fastfs_manager_reply);
    fastfs_manager_reply manager_hello_reply{};
    if (manager_hello_wire)
        std::memcpy(&manager_hello_reply, manager_response.data(),
                    sizeof(manager_hello_reply));
    check("SHARE-68 真实 Manager public pipe HELLO 成功",
          manager_hello_wire && fastfs_manager_reply_is_valid(&manager_hello_reply) &&
              manager_hello_reply.status == FASTFS_STATUS_OK &&
              manager_hello_reply.registration_valid != 0);

    fastfs_manager_operation_cancel_request manager_cancel_request{};
    manager_cancel_request.request_key = manager_operation_key;
    fastfs_manager_operation_status_reply manager_cancel_reply{};
    const bool manager_cancel_wire = manager_hello_wire &&
        transact_test_manager_pipe(manager_pipe,
            FASTFS_MANAGER_MESSAGE_OPERATION_CANCEL, &manager_cancel_request,
            sizeof(manager_cancel_request), 233, &manager_header,
            &manager_response) &&
        manager_response.size() == sizeof(manager_cancel_reply);
    if (manager_cancel_wire)
        std::memcpy(&manager_cancel_reply, manager_response.data(),
                    sizeof(manager_cancel_reply));
    check("SHARE-68 Manager public pipe CANCEL 持久取消本 SID Accepted operation",
          manager_cancel_wire &&
              fastfs_manager_operation_status_reply_is_valid(&manager_cancel_reply) &&
              manager_cancel_reply.status == FASTFS_STATUS_OK &&
              manager_cancel_reply.operation_state == FASTFS_MANAGER_OPERATION_CANCELLED &&
              manager_cancel_reply.journal_revision == manager_operation.record_revision + 1 &&
              fastfs_request_key_equal(&manager_cancel_reply.request_key,
                                       &manager_operation_key) &&
              fastfs_runtime_id_equal(&manager_cancel_reply.mount_id,
                  &manager_operation.target_definition.mount_id));

    fastfs_manager_operation_status_request manager_status_request{};
    fastfs_manager_operation_status_request_init(&manager_status_request);
    manager_status_request.request_key = manager_operation_key;
    fastfs_manager_operation_status_reply manager_status_reply{};
    const bool manager_status_wire = manager_cancel_wire &&
        transact_test_manager_pipe(manager_pipe,
            FASTFS_MANAGER_MESSAGE_OPERATION_STATUS, &manager_status_request,
            sizeof(manager_status_request), 234, &manager_header,
            &manager_response) &&
        manager_response.size() == sizeof(manager_status_reply);
    if (manager_status_wire)
        std::memcpy(&manager_status_reply, manager_response.data(),
                    sizeof(manager_status_reply));
    check("SHARE-68 Manager public pipe STATUS 返回 durable CANCELLED",
          manager_status_wire &&
              fastfs_manager_operation_status_reply_is_valid(&manager_status_reply) &&
              manager_status_reply.status == FASTFS_STATUS_OK &&
              manager_status_reply.operation_state == FASTFS_MANAGER_OPERATION_CANCELLED &&
              manager_status_reply.journal_revision == manager_cancel_reply.journal_revision &&
              fastfs_request_key_equal(&manager_status_reply.request_key,
                                       &manager_operation_key));

    fastfs_manager_operation_status_reply manager_cancel_replay{};
    const bool manager_cancel_replay_wire = manager_status_wire &&
        transact_test_manager_pipe(manager_pipe,
            FASTFS_MANAGER_MESSAGE_OPERATION_CANCEL, &manager_cancel_request,
            sizeof(manager_cancel_request), 235, &manager_header,
            &manager_response) &&
        manager_response.size() == sizeof(manager_cancel_replay);
    if (manager_cancel_replay_wire)
        std::memcpy(&manager_cancel_replay, manager_response.data(),
                    sizeof(manager_cancel_replay));
    check("SHARE-68 Manager public pipe 重复 CANCEL 幂等返回同一 revision",
          manager_cancel_replay_wire &&
              fastfs_manager_operation_status_reply_is_valid(&manager_cancel_replay) &&
              manager_cancel_replay.status == FASTFS_STATUS_OK &&
              manager_cancel_replay.operation_state == FASTFS_MANAGER_OPERATION_CANCELLED &&
              manager_cancel_replay.journal_revision == manager_cancel_reply.journal_revision);

    fastfs_manager_operation_cancel_request missing_manager_cancel{};
    make_request_key(&missing_manager_cancel.request_key, 249);
    fastfs_manager_operation_status_reply manager_error_reply{};
    const bool manager_error_wire = manager_cancel_replay_wire &&
        transact_test_manager_pipe(manager_pipe,
            FASTFS_MANAGER_MESSAGE_OPERATION_CANCEL, &missing_manager_cancel,
            sizeof(missing_manager_cancel), 236, &manager_header,
            &manager_response) &&
        manager_response.size() == sizeof(manager_error_reply);
    if (manager_error_wire)
        std::memcpy(&manager_error_reply, manager_response.data(),
                    sizeof(manager_error_reply));
    check("SHARE-68 Manager CANCEL 错误回执字段清零且标记 ERROR",
          manager_error_wire &&
              fastfs_manager_operation_status_reply_is_valid(&manager_error_reply) &&
              manager_error_reply.status == FASTFS_STATUS_NOT_FOUND &&
              manager_error_reply.operation_state == 0 &&
              manager_error_reply.journal_revision == 0 &&
              manager_error_reply.target_revision == 0 &&
              fastfs_runtime_id_is_zero(&manager_error_reply.mount_id) &&
              fastfs_runtime_id_is_zero(&manager_error_reply.request_key.client_id) &&
              (manager_header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0);
    if (manager_pipe != INVALID_HANDLE_VALUE) CloseHandle(manager_pipe);
    manager_host.stop();
    if (manager_env_ready)
        restore_environment(L"FASTFS_MANAGER_RUNTIME_ROOT", previous_runtime_root);

    check("journal-only Accepted operation 的 REMOVE 返回 NOT_FOUND 且不充当 CANCEL",
          !fastfs::manager::remove_persistent_mount_with_service(
              service_pipe, registration,
              owned_operation.target_definition.mount_id,
              owned_operation.target_definition.revision,
              3000, &status, &manager_error) &&
              status == FASTFS_STATUS_NOT_FOUND);
    auto forged_remove_registration = registration;
    forged_remove_registration.registration_token.bytes[0] ^= 0x80;
    check("伪造 Manager lease 在 REMOVE 前被拒绝且不探测 operation 引用",
          !fastfs::manager::remove_persistent_mount_with_service(
              service_pipe, forged_remove_registration,
              historical_ready_operation.target_definition.mount_id,
              historical_ready_operation.target_definition.revision,
              3000, &status, &manager_error) &&
              status == FASTFS_STATUS_ACCESS_DENIED);
    check("无 mount-point 写权限时，同 mount 的 journal 引用不泄露 BUSY 状态",
          !fastfs::manager::remove_persistent_mount_with_service(
              service_pipe, registration,
              restricted_operation.target_definition.mount_id,
              restricted_operation.target_definition.revision,
              3000, &status, &manager_error) &&
              status == FASTFS_STATUS_ACCESS_DENIED);

    check("仍被历史 Ready operation 引用的可访问挂载拒绝 REMOVE 且保留 catalog",
          !fastfs::manager::remove_persistent_mount_with_service(
              service_pipe, registration,
              historical_ready_operation.target_definition.mount_id,
              historical_ready_operation.target_definition.revision,
              3000, &status, &manager_error) &&
              status == FASTFS_STATUS_BUSY &&
              host.persistent_mount_count() == 3);

    fastfs_service_persistent_mount_operation_reply owned_status_reply;
    const bool owned_status_ok =
        fastfs::manager::query_persistent_mount_operation_status_with_service(
            service_pipe, registration, owned_operation_key, 3000,
            &owned_status_reply, &status, &manager_error);
    check("STATUS 从受保护 journal 读取本 SID 操作且仅返回 ACCEPTED 与稳定 ID",
          owned_status_ok && status == FASTFS_STATUS_OK &&
              fastfs_service_persistent_mount_operation_reply_is_valid(
                  &owned_status_reply) &&
              owned_status_reply.operation_state ==
                  FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED &&
              owned_status_reply.journal_revision ==
                  owned_operation.record_revision &&
              owned_status_reply.target_revision ==
                  owned_operation.target_definition.revision &&
              fastfs_request_key_equal(&owned_status_reply.request_key,
                                       &owned_operation_key) &&
              fastfs_runtime_id_equal(&owned_status_reply.mount_id,
                  &owned_operation.target_definition.mount_id));
    auto forged_cancel_registration = registration;
    forged_cancel_registration.registration_token.bytes[0] ^= 0x80;
    fastfs_service_persistent_mount_operation_reply denied_cancel_reply;
    check("错误 Manager lease 不能取消持久 operation",
          !fastfs::manager::cancel_persistent_mount_operation_with_service(
              service_pipe, forged_cancel_registration, owned_operation_key,
              3000, &denied_cancel_reply, &status, &manager_error) &&
              status == FASTFS_STATUS_ACCESS_DENIED &&
              fastfs_service_persistent_mount_operation_reply_is_valid(
                  &denied_cancel_reply) &&
              denied_cancel_reply.status == FASTFS_STATUS_ACCESS_DENIED &&
              denied_cancel_reply.operation_state == 0 &&
              denied_cancel_reply.journal_revision == 0);
    fastfs_service_persistent_mount_operation_reply cancelled_reply;
    const bool owned_cancelled =
        fastfs::manager::cancel_persistent_mount_operation_with_service(
            service_pipe, registration, owned_operation_key, 3000,
            &cancelled_reply, &status, &manager_error);
    check("真实隔离 Service pipe 只把本 SID 的 Accepted operation 持久取消",
          owned_cancelled && status == FASTFS_STATUS_OK &&
              fastfs_service_persistent_mount_operation_reply_is_valid(
                  &cancelled_reply) &&
              cancelled_reply.operation_state ==
                  FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED &&
              cancelled_reply.journal_revision ==
                  owned_operation.record_revision + 1 &&
              fastfs_request_key_equal(&cancelled_reply.request_key,
                                       &owned_operation_key) &&
              fastfs_runtime_id_equal(&cancelled_reply.mount_id,
                  &owned_operation.target_definition.mount_id));
    fastfs_service_persistent_mount_operation_reply repeated_cancel_reply;
    check("Service CANCEL 重放幂等返回同一 Cancelled revision",
          fastfs::manager::cancel_persistent_mount_operation_with_service(
              service_pipe, registration, owned_operation_key, 3000,
              &repeated_cancel_reply, &status, &manager_error) &&
              status == FASTFS_STATUS_OK &&
              repeated_cancel_reply.operation_state ==
                  FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED &&
              repeated_cancel_reply.journal_revision ==
                  cancelled_reply.journal_revision);
    fastfs_service_persistent_mount_operation_reply cancelled_status_reply;
    check("STATUS 将 durable Cancelled 精确投影而不是 Pending/Accepted",
          fastfs::manager::query_persistent_mount_operation_status_with_service(
              service_pipe, registration, owned_operation_key, 3000,
              &cancelled_status_reply, &status, &manager_error) &&
              status == FASTFS_STATUS_OK &&
              cancelled_status_reply.operation_state ==
                  FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED &&
              cancelled_status_reply.journal_revision ==
                  cancelled_reply.journal_revision);
    fastfs_request_key missing_operation_key{};
    make_request_key(&missing_operation_key, 73);
    fastfs_service_persistent_mount_operation_reply foreign_status_reply;
    fastfs_service_persistent_mount_operation_reply missing_status_reply;
    const bool foreign_status_found =
        fastfs::manager::query_persistent_mount_operation_status_with_service(
            service_pipe, registration, foreign_operation_key, 3000,
            &foreign_status_reply, &status, &manager_error);
    const bool foreign_status_not_found =
        !foreign_status_found && status == FASTFS_STATUS_NOT_FOUND &&
        fastfs_service_persistent_mount_operation_reply_is_valid(
            &foreign_status_reply);
    const bool missing_status_found =
        fastfs::manager::query_persistent_mount_operation_status_with_service(
            service_pipe, registration, missing_operation_key, 3000,
            &missing_status_reply, &status, &manager_error);
    check("缺失 key 与异 SID 已存在 key 的 STATUS wire 完全相同且不泄露记录字段",
          foreign_status_not_found && !missing_status_found &&
              status == FASTFS_STATUS_NOT_FOUND &&
              fastfs_service_persistent_mount_operation_reply_is_valid(
                  &missing_status_reply) &&
              std::memcmp(&foreign_status_reply, &missing_status_reply,
                          sizeof(foreign_status_reply)) == 0);
    fastfs_service_persistent_mount_operation_reply foreign_cancel_reply;
    fastfs_service_persistent_mount_operation_reply missing_cancel_reply;
    const bool foreign_cancelled =
        fastfs::manager::cancel_persistent_mount_operation_with_service(
            service_pipe, registration, foreign_operation_key, 3000,
            &foreign_cancel_reply, &status, &manager_error);
    const bool foreign_cancel_not_found =
        !foreign_cancelled && status == FASTFS_STATUS_NOT_FOUND &&
        fastfs_service_persistent_mount_operation_reply_is_valid(
            &foreign_cancel_reply);
    const bool missing_cancelled =
        fastfs::manager::cancel_persistent_mount_operation_with_service(
            service_pipe, registration, missing_operation_key, 3000,
            &missing_cancel_reply, &status, &manager_error);
    check("异 SID CANCEL 与缺失 key 同形 NOT_FOUND 且不返回记录字段",
          foreign_cancel_not_found && !missing_cancelled &&
              status == FASTFS_STATUS_NOT_FOUND &&
              fastfs_service_persistent_mount_operation_reply_is_valid(
                  &missing_cancel_reply) &&
              std::memcmp(&foreign_cancel_reply, &missing_cancel_reply,
                          sizeof(foreign_cancel_reply)) == 0);
    fastfs_service_persistent_mount_operation_reply historical_ready_reply;
    const bool historical_ready_found =
        fastfs::manager::query_persistent_mount_operation_status_with_service(
            service_pipe, registration, historical_ready_operation_key, 3000,
            &historical_ready_reply, &status, &manager_error);
    check("跨 Service epoch 的历史 Ready 在 STATUS 未接入 Worker proof 时保守报告 RECOVERY_PENDING",
          historical_ready_found && status == FASTFS_STATUS_OK &&
              fastfs_service_persistent_mount_operation_reply_is_valid(
                  &historical_ready_reply) &&
              registration.service_epoch !=
                  historical_ready_operation.service_epoch &&
              historical_ready_reply.service_epoch ==
                  historical_ready_operation.service_epoch &&
              historical_ready_operation.phase ==
                  PersistentMountOperationPhase::Ready &&
              historical_ready_reply.operation_state ==
                  FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING &&
              historical_ready_reply.journal_revision ==
                  historical_ready_operation.record_revision &&
              historical_ready_reply.target_revision ==
                  historical_ready_operation.target_definition.revision &&
              fastfs_request_key_equal(&historical_ready_reply.request_key,
                  &historical_ready_operation_key) &&
              fastfs_runtime_id_equal(&historical_ready_reply.mount_id,
                  &historical_ready_operation.target_definition.mount_id));
    fastfs_service_persistent_mount_operation_reply ready_cancel_reply;
    check("历史 Ready 不能经 Accepted-only CANCEL 假装已停止",
          !fastfs::manager::cancel_persistent_mount_operation_with_service(
              service_pipe, registration, historical_ready_operation_key,
              3000, &ready_cancel_reply, &status, &manager_error) &&
              status == FASTFS_STATUS_BUSY &&
              fastfs_service_persistent_mount_operation_reply_is_valid(
                  &ready_cancel_reply) &&
              ready_cancel_reply.operation_state == 0 &&
              ready_cancel_reply.journal_revision == 0);
    auto forged_status_registration = registration;
    forged_status_registration.registration_token.bytes[0] ^= 0x80;
    fastfs_service_persistent_mount_operation_reply denied_status_reply;
    check("错误 Manager lease 不能读取持久 operation 状态",
          !fastfs::manager::query_persistent_mount_operation_status_with_service(
              service_pipe, forged_status_registration, owned_operation_key,
              3000, &denied_status_reply, &status, &manager_error) &&
              status == FASTFS_STATUS_ACCESS_DENIED &&
              fastfs_service_persistent_mount_operation_reply_is_valid(
                  &denied_status_reply) &&
              denied_status_reply.status == FASTFS_STATUS_ACCESS_DENIED);
    check("持久 operation 只公告受限控制面 capability",
          FASTFS_SERVICE_CAPABILITIES ==
              (FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1 |
               FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1 |
               FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1));

    PersistentMountDefinition definition{};
    make_id(&definition.mount_id, 77);
    definition.revision = 1;
    definition.frontend = FASTFS_FRONTEND_PROJFS;
    definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    definition.maximum_recovery_attempts = 3;
    definition.source = source_utf8;
    definition.mount_point = mount_one_utf8;
    std::vector<uint8_t> encoded_definition;
    check("canonical 持久声明编码成功",
          paths_encoded && encode_persistent_mount_definition(
              definition, &encoded_definition));
    PersistentMountDefinition denied = definition;
    make_id(&denied.mount_id, 69);
    const bool denied_path_encoded =
        path_to_utf8(restricted_mount, &restricted_mount_utf8);
    denied.mount_point = restricted_mount_utf8;
    std::vector<uint8_t> denied_definition;
    uint64_t denied_revision = 0;
    check("Windows DACL 拒绝的 mount point 不能成为持久声明",
          denied_path_encoded && encode_persistent_mount_definition(
              denied, &denied_definition) &&
              !fastfs::manager::put_persistent_mount_with_service(
                  service_pipe, registration, denied_definition, 0, 3000,
                  &denied_revision, &status, &manager_error) &&
              status == FASTFS_STATUS_ACCESS_DENIED);
    auto forged_registration = registration;
    forged_registration.registration_token.bytes[0] ^= 0x80;
    check("伪造 Manager registration token 不能写 catalog",
          !fastfs::manager::put_persistent_mount_with_service(
              service_pipe, forged_registration, encoded_definition, 0, 3000,
              &denied_revision, &status, &manager_error) &&
              status == FASTFS_STATUS_ACCESS_DENIED);
    uint64_t published_revision = 0;
    check("authenticated Manager PUT 创建声明并由 Service 分配 revision=1",
          registration.valid && fastfs::manager::put_persistent_mount_with_service(
              service_pipe, registration, encoded_definition, 0, 3000,
              &published_revision, &status, &manager_error) &&
              published_revision == 1);
    fastfs_worker_id definition_worker_id{};
    check("当前 Service 的成功 PUT 立即阻止普通 Worker 抢占 stable ID",
          persistent_mount_worker_id(definition.mount_id,
                                     &definition_worker_id) &&
          worker_registration_status_is(
              service_pipe, definition_worker_id,
              FASTFS_STATUS_ACCESS_DENIED));
    check("同 mount ID 的 create-only PUT 被拒绝",
          !fastfs::manager::put_persistent_mount_with_service(
              service_pipe, registration, encoded_definition, 0, 3000,
              &published_revision, &status, &manager_error) &&
              status == FASTFS_STATUS_ALREADY_EXISTS);

    PersistentMountDefinition occupied_definition = definition;
    make_id(&occupied_definition.mount_id, 91);
    occupied_definition.mount_point = mount_two_utf8;
    std::vector<uint8_t> occupied_encoded;
    fastfs_worker_id occupied_worker_id{};
    check("已有普通 Worker 占用 stable ID 时持久 PUT 拒绝且不写入",
          persistent_mount_worker_id(occupied_definition.mount_id,
                                     &occupied_worker_id) &&
          encode_persistent_mount_definition(occupied_definition,
                                             &occupied_encoded) &&
          worker_registration_status_is(service_pipe,
              occupied_worker_id, FASTFS_STATUS_OK) &&
          !fastfs::manager::put_persistent_mount_with_service(
              service_pipe, registration, occupied_encoded, 0, 3000,
              &published_revision, &status, &manager_error) &&
          status == FASTFS_STATUS_BUSY);

    PersistentMountDefinition rollback_definition = definition;
    make_id(&rollback_definition.mount_id, 101);
    std::vector<uint8_t> rollback_encoded;
    fastfs_worker_id rollback_worker_id{};
    check("CAS 明确拒绝的 PUT 回滚本次新模式预占",
          persistent_mount_worker_id(rollback_definition.mount_id,
                                     &rollback_worker_id) &&
          encode_persistent_mount_definition(rollback_definition,
                                             &rollback_encoded) &&
          !fastfs::manager::put_persistent_mount_with_service(
              service_pipe, registration, rollback_encoded, 1, 3000,
              &published_revision, &status, &manager_error) &&
          status == FASTFS_STATUS_NOT_FOUND &&
          worker_registration_status_is(service_pipe,
              rollback_worker_id, FASTFS_STATUS_OK));

    PersistentMountDefinition unproven_shared = definition;
    make_id(&unproven_shared.mount_id, 121);
    unproven_shared.shared_base_section = true;
    unproven_shared.source.clear();
    unproven_shared.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
                            FASTFS_MOUNT_FLAG_SHARED_BASE_SECTION;
    unproven_shared.required_capabilities =
        FASTFS_RUNTIME_CAP_SHARED_BASE_SECTION;
    make_id(&unproven_shared.shared_cache_domain_id, 21);
    make_id(&unproven_shared.shared_view_id, 31);
    make_id(&unproven_shared.shared_generation_id, 41);
    unproven_shared.shared_object_descriptor = {0x46, 0x53, 0x4f, 0x42};
    check("共享 Base 持久意图编码有效但仅凭 descriptor 不准写入",
          encode_persistent_mount_definition(
              unproven_shared, &encoded_definition) &&
              !fastfs::manager::put_persistent_mount_with_service(
                  service_pipe, registration, encoded_definition, 0, 3000,
                  &published_revision, &status, &manager_error) &&
              status == FASTFS_STATUS_UNSUPPORTED);

    definition.mount_point = mount_two_utf8;
    check("canonical 更新声明编码成功",
          encode_persistent_mount_definition(definition, &encoded_definition));
    check("expected revision=1 的更新推进至 revision=2",
          fastfs::manager::put_persistent_mount_with_service(
              service_pipe, registration, encoded_definition, 1, 3000,
              &published_revision, &status, &manager_error) &&
              published_revision == 2);
    check("stale PUT revision 被拒绝且不能覆盖新声明",
          !fastfs::manager::put_persistent_mount_with_service(
              service_pipe, registration, encoded_definition, 1, 3000,
              &published_revision, &status, &manager_error) &&
              status == FASTFS_STATUS_BUSY);
    check("stale REMOVE revision 被拒绝",
          !fastfs::manager::remove_persistent_mount_with_service(
              service_pipe, registration, definition.mount_id, 1, 3000,
              &status, &manager_error) && status == FASTFS_STATUS_BUSY);
    const bool exact_remove_ok =
        fastfs::manager::remove_persistent_mount_with_service(
            service_pipe, registration, definition.mount_id, 2, 3000,
            &status, &manager_error);
    if (!exact_remove_ok)
        std::cerr << "REMOVE_STATUS=" << status << " ERROR="
                  << manager_error << '\n';
    check("Manager REMOVE 精确删除无 durable operation 引用的 revision=2 声明",
          exact_remove_ok);
    check("REMOVE 不在当前 Service epoch 提前释放 Worker stable ID 墓碑",
          worker_registration_status_is(service_pipe,
              definition_worker_id, FASTFS_STATUS_ACCESS_DENIED));

    PersistentMountDefinition recovery_definition = definition;
    make_id(&recovery_definition.mount_id, 177);
    std::vector<uint8_t> recovery_encoded;
    uint64_t recovery_revision = 0;
    check("为 fresh Service 恢复测试发布唯一持久挂载身份",
          encode_persistent_mount_definition(
              recovery_definition, &recovery_encoded) &&
          fastfs::manager::put_persistent_mount_with_service(
              service_pipe, registration, recovery_encoded, 0, 3000,
              &recovery_revision, &status, &manager_error) &&
          recovery_revision == 1);

    host.request_stop();
    host.stop();

    fastfs_runtime_id test_grant_id{};
    check("在隔离 Service catalog 根持久发布 Prepared machine grant",
          publish_isolated_machine_grant(catalog_root, sid, &test_grant_id));

    const std::wstring reopened_pipe = isolated_pipe_name(3);
    ServiceHost reopened_host(reopened_pipe);
    check("ServiceHost 启动时成功校验并加载有效 machine grant 记录",
          reopened_host.configure_test_persistent_mount_catalog_broker_sid(
              sid, &error) &&
              reopened_host.configure_test_skip_persistent_worker_recovery(
                  &error) && reopened_host.start() &&
              reopened_host.persistent_mount_count() == 4);
    fastfs::manager::ManagerRegistrationLease reopened_registration;
    const bool reopened_manager_registered =
        fastfs::manager::register_manager_with_service(
            reopened_pipe, manager_id, 3000, &reopened_registration,
            &status, &manager_error);
    fastfs_service_persistent_mount_operation_reply reopened_cancel_status;
    check("fresh Service 可读取 v2 Cancelled tombstone 并保留所属 SID STATUS",
          reopened_manager_registered &&
              fastfs::manager::query_persistent_mount_operation_status_with_service(
                  reopened_pipe, reopened_registration, owned_operation_key,
                  3000, &reopened_cancel_status, &status, &manager_error) &&
              status == FASTFS_STATUS_OK &&
              reopened_cancel_status.operation_state ==
                  FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED &&
              reopened_cancel_status.journal_revision ==
                  cancelled_reply.journal_revision &&
              fastfs_request_key_equal(&reopened_cancel_status.request_key,
                                       &owned_operation_key));
    check("fresh Service 在开放 pipe 前恢复 Worker 模式并拒绝普通用户降级注册",
          persistent_mount_worker_id(recovery_definition.mount_id,
                                     &definition_worker_id) &&
          worker_registration_status_is(
              reopened_pipe, definition_worker_id,
              FASTFS_STATUS_ACCESS_DENIED));
    fastfs_worker_id removed_ready_operation_worker_id{};
    check("拒绝删除的历史 Ready mount 跨 Service 重启仍保留 stable-ID mode fence",
          persistent_mount_worker_id(
              historical_ready_operation.target_definition.mount_id,
              &removed_ready_operation_worker_id) &&
              worker_registration_status_is(
                  reopened_pipe, removed_ready_operation_worker_id,
                  FASTFS_STATUS_ACCESS_DENIED));
    reopened_host.request_stop();
    reopened_host.stop();

    check("隔离 Service 父 DACL 放宽为 World 后可恢复设置",
          set_service_parent_acl(service_root, sid, true));
    ServiceHost rejected_host(isolated_pipe_name(2));
    check("ServiceHost 对不受信 catalog 父目录 fail closed 且不启动 pipe",
          rejected_host.configure_test_persistent_mount_catalog_broker_sid(
              sid, &error) &&
              !rejected_host.start() &&
              !rejected_host.persistent_mount_catalog_ready());
    rejected_host.stop();
    check("隔离父目录 DACL 恢复为窄授权策略",
          set_service_parent_acl(service_root, sid, false));

    const std::wstring bad_grant = machine_grant_path(catalog_root,
                                                       test_grant_id);
    check("坏 grant 故障注入只改动本测试创建的精确 .fmg 记录",
          corrupt_first_byte(bad_grant));
    ServiceHost corrupt_grant_host(isolated_pipe_name(4));
    check("ServiceHost 遇到损坏 machine grant 时在启动 pipe 前 fail closed",
          corrupt_grant_host.configure_test_persistent_mount_catalog_broker_sid(
              sid, &error) && !corrupt_grant_host.start() &&
              !corrupt_grant_host.persistent_mount_catalog_ready());
    corrupt_grant_host.stop();

    const std::wstring bad_journal_root = isolated_program_data_root();
    const std::wstring bad_journal_fastfs = bad_journal_root + L"\\FastFS";
    const std::wstring bad_journal_service = bad_journal_fastfs + L"\\service";
    const std::wstring bad_journal_catalog =
        bad_journal_service + L"\\mount-catalog";
    bool bad_journal_seeded = !bad_journal_root.empty() &&
        make_directory(bad_journal_root) && make_directory(bad_journal_fastfs) &&
        make_directory(bad_journal_service) &&
        set_service_parent_acl(bad_journal_service, sid, false) &&
        configure_test_program_data_root(bad_journal_root, &error);
    fastfs_request_key bad_journal_key{};
    make_request_key(&bad_journal_key, 83);
    if (bad_journal_seeded) {
        PersistentMountCatalog bad_catalog(bad_journal_catalog);
        std::string bad_journal_error;
        bad_journal_seeded = bad_catalog.initialize(sid, &bad_journal_error);
        if (bad_journal_seeded) {
            PersistentMountOperationJournal bad_journal(bad_catalog);
            PersistentMountDefinition bad_definition{};
            make_id(&bad_definition.mount_id, 191);
            bad_definition.revision = 1;
            bad_definition.frontend = FASTFS_FRONTEND_PROJFS;
            bad_definition.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
            bad_definition.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
            bad_definition.maximum_recovery_attempts = 3;
            bad_definition.source = source_utf8;
            bad_definition.mount_point = mount_one_utf8;
            PersistentMountOperationRecord bad_record{};
            bad_journal_seeded = bad_journal.accept(801, bad_journal_key, sid,
                bad_definition, 0, &bad_record, &bad_journal_error) ==
                PersistentMountOperationJournalResult::Created;
        }
    }
    const std::wstring bad_journal_path =
        first_operation_record_path(bad_journal_catalog);
    check("journal 启动恢复测试只定位本测试创建的精确 .fmo 并注入坏首字节",
          bad_journal_seeded && !bad_journal_path.empty() &&
              corrupt_first_byte(bad_journal_path));
    ServiceHost corrupt_journal_host(isolated_pipe_name(5));
    check("ServiceHost 对损坏 operation journal 在启动 pipe 前 fail closed",
          corrupt_journal_host.configure_test_persistent_mount_catalog_broker_sid(
              sid, &error) && !corrupt_journal_host.start() &&
              !corrupt_journal_host.persistent_mount_catalog_ready());
    corrupt_journal_host.stop();

    std::wprintf(L"ISOLATED_PROGRAM_DATA=%ls\n", root.c_str());
    std::printf("SUMMARY pass=%u fail=%u\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
