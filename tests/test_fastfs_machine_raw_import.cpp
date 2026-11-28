#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>

#include "runtime/resources/shared_content_store/machine_raw_import.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/service/machine_shared_grant.h"
#include "runtime/service/machine_shared_grant_preparation.h"
#include "runtime/service/persistent_mount_catalog.h"
#include "runtime/service/service_security.h"
#include "runtime/service/service_pipe_security.h"

#include <aclapi.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <string>
#include <vector>

namespace {

int checks = 0;
int failures = 0;

void check(const char *label, bool ok) {
    ++checks;
    if (!ok) ++failures;
    std::printf("  %s: %s\n", ok ? "PASS" : "FAIL", label);
}

bool write_new(const std::wstring &path, const std::string &bytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, bytes.data(),
                              static_cast<DWORD>(bytes.size()),
                              &written, nullptr) != FALSE &&
                    written == bytes.size() && FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return ok;
}

bool capture_real_pipe_token(const std::wstring &name,
                             DWORD client_sqos,
                             fastfs::service::PeerIdentity *identity,
                             HANDLE *token) {
    *token = nullptr;
    HANDLE server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE |
                                     PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                     1, 256, 256, 1000, nullptr);
    if (server == INVALID_HANDLE_VALUE) return false;
    HANDLE connection = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE,
                                    0, nullptr, OPEN_EXISTING,
                                    SECURITY_SQOS_PRESENT | client_sqos,
                                    nullptr);
    if (connection == INVALID_HANDLE_VALUE) {
        CloseHandle(server);
        return false;
    }
    const char request = 'R';
    DWORD written = 0;
    const bool sent = WriteFile(connection, &request, 1, &written, nullptr) !=
                      FALSE && written == 1;
    const bool connected = ConnectNamedPipe(server, nullptr) != FALSE ||
                           GetLastError() == ERROR_PIPE_CONNECTED;
    char received_request = 0;
    DWORD read = 0;
    const bool received = sent && connected && ReadFile(server, &received_request, 1, &read,
                                                nullptr) != FALSE &&
                          read == 1 && received_request == 'R';
    DWORD error = ERROR_SUCCESS;
    const char *stage = nullptr;
    const bool captured = received &&
        fastfs::service::capture_named_pipe_client_identity_and_token(
            server, identity, token, &error, &stage);
    DisconnectNamedPipe(server);
    CloseHandle(connection);
    CloseHandle(server);
    return captured;
}

bool query_user_sid(HANDLE token, std::vector<uint8_t> *sid) {
    DWORD length = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &length);
    if (length < sizeof(TOKEN_USER) || length > 4096 ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
    std::vector<uint8_t> buffer(length);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), length, &length))
        return false;
    PSID source = reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid;
    if (!IsValidSid(source)) return false;
    const DWORD sid_length = GetLengthSid(source);
    sid->resize(sid_length);
    return CopySid(sid_length, sid->data(), source) != FALSE;
}

// 仅供独立 SCM 测试服务使用；正式 FastFS 不编译此入口。
constexpr wchar_t kProbeServiceName[] = L"FastFSShare13Test";
std::wstring service_probe_parent;
std::wstring service_probe_pipe;

bool service_two_user_import_probe(
    fastfs::shared_content_store::Store &store, std::string *report);

bool token_has_enabled_sid(HANDLE token, PSID sid, bool *can_own) {
    *can_own = false;
    DWORD bytes = 0;
    GetTokenInformation(token, TokenGroups, nullptr, 0, &bytes);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes < sizeof(TOKEN_GROUPS) ||
        bytes > 65536) return false;
    std::vector<uint8_t> buffer(bytes);
    if (!GetTokenInformation(token, TokenGroups, buffer.data(), bytes, &bytes)) return false;
    const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(buffer.data());
    if (offsetof(TOKEN_GROUPS, Groups) +
        static_cast<size_t>(groups->GroupCount) * sizeof(SID_AND_ATTRIBUTES) > bytes)
        return false;
    for (DWORD i = 0; i < groups->GroupCount; ++i)
        if (IsValidSid(groups->Groups[i].Sid) &&
            EqualSid(groups->Groups[i].Sid, sid) &&
            (groups->Groups[i].Attributes & SE_GROUP_ENABLED)) {
            *can_own = (groups->Groups[i].Attributes & SE_GROUP_OWNER) != 0;
            return true;
        }
    return false;
}

void WINAPI service_probe_main(DWORD, LPWSTR *) {
    SERVICE_STATUS_HANDLE service = RegisterServiceCtrlHandlerW(kProbeServiceName,
        [](DWORD) {});
    if (!service) return;
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = SERVICE_RUNNING;
    status.dwControlsAccepted = 0;
    SetServiceStatus(service, &status);

    std::string report;
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> broker{}, local{};
    DWORD broker_bytes = static_cast<DWORD>(broker.size());
    DWORD local_bytes = static_cast<DWORD>(local.size());
    wchar_t domain[256]{};
    DWORD domain_bytes = static_cast<DWORD>(std::size(domain));
    SID_NAME_USE use{};
    HANDLE token = nullptr;
    std::vector<uint8_t> user;
    bool service_sid_can_own = false;
    const bool sid_ready = LookupAccountNameW(nullptr,
        L"NT SERVICE\\FastFSShare13Test", broker.data(), &broker_bytes,
        domain, &domain_bytes, &use) &&
        CreateWellKnownSid(WinLocalServiceSid, nullptr, local.data(), &local_bytes) &&
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
    const bool identity_ok = sid_ready && query_user_sid(token, &user) &&
        EqualSid(user.data(), local.data()) &&
        token_has_enabled_sid(token, broker.data(), &service_sid_can_own);
    if (token) CloseHandle(token);
    report = identity_ok ? "IDENTITY PASS\n" : "IDENTITY FAIL\n";
    if (identity_ok)
        report += service_sid_can_own ? "SERVICE_SID_OWNER_ATTRIBUTE YES\n" :
            "SERVICE_SID_OWNER_ATTRIBUTE NO\n";
    if (identity_ok) {
        std::string error;
        fastfs_runtime_id first_id{};
        bool first_open = false;
        {
            fastfs::shared_content_store::MachineStoreRoot root;
            first_open = fastfs::shared_content_store::open_machine_store_root(
                service_probe_parent, broker.data(), &root, &error);
            if (first_open) first_id = root.domain_id;
        }
        report += first_open ? "CREATE PASS\n" : "CREATE FAIL: " + error + "\n";
        if (first_open) {
            fastfs::shared_content_store::MachineStoreRoot reopened;
            error.clear();
            const bool second_open =
                fastfs::shared_content_store::open_machine_store_root(
                    service_probe_parent, broker.data(), &reopened, &error) &&
                fastfs_runtime_id_equal(&first_id, &reopened.domain_id);
            report += second_open ? "REOPEN PASS\n" :
                "REOPEN FAIL: " + error + "\n";
            if (second_open && !service_probe_pipe.empty()) {
                auto store = fastfs::shared_content_store::Store::open(
                    reopened.path, reopened.domain_id, nullptr, &error);
                if (!store || !service_two_user_import_probe(*store, &report))
                    report += "TWO_USER_IMPORT FAIL\n";
                else
                    report += "TWO_USER_IMPORT PASS\n";
            }
        }
    }
    // 仅把有限诊断写入本次测试专属目录，不接生产 Store 或固定 Service pipe。
    write_new(service_probe_parent + L"\\probe.result", report);
    status.dwCurrentState = SERVICE_STOPPED;
    status.dwWin32ExitCode = report.find("FAIL") == std::string::npos ? 0 : ERROR_ACCESS_DENIED;
    status.dwControlsAccepted = 0;
    SetServiceStatus(service, &status);
}

int service_root_probe(const wchar_t *parent, const wchar_t *pipe = nullptr) {
    service_probe_parent = parent;
    if (pipe) service_probe_pipe = pipe;
    SERVICE_TABLE_ENTRYW entries[] = {
        {const_cast<LPWSTR>(kProbeServiceName), service_probe_main}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(entries)) {
        std::printf("PRECONDITION: SCM dispatcher unavailable (%lu)\n", GetLastError());
        return 2;
    }
    return 0;
}

// 只读观察 SCM 已有 FastFS 进程；不发送 Service 请求、不创建任何 Store。
int probe_fastfs_service_sid() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 2;
    SC_HANDLE service = OpenServiceW(scm, L"PlyFS", SERVICE_QUERY_STATUS);
    CloseServiceHandle(scm);
    if (!service) return 2;
    SERVICE_STATUS_PROCESS status{};
    DWORD returned = 0;
    const bool running = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
        reinterpret_cast<LPBYTE>(&status), sizeof(status), &returned) &&
        status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0;
    if (!running) { CloseServiceHandle(service); return 2; }
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                 status.dwProcessId);
    HANDLE token = nullptr;
    const bool accessible = process &&
        OpenProcessToken(process, TOKEN_QUERY, &token);
    const DWORD open_error = accessible ? ERROR_SUCCESS : GetLastError();
    if (!accessible) {
        if (process) CloseHandle(process);
        CloseServiceHandle(service);
        std::printf("PRECONDITION: FastFS PID=%lu Token query unavailable (%lu)\n",
                    static_cast<unsigned long>(status.dwProcessId),
                    static_cast<unsigned long>(open_error));
        return 2;
    }
    const DWORD pid = status.dwProcessId;
    const bool still_running = QueryServiceStatusEx(service,
        SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status),
        sizeof(status), &returned) && status.dwCurrentState == SERVICE_RUNNING &&
        status.dwProcessId == pid;
    CloseServiceHandle(service);
    CloseHandle(process);
    std::vector<uint8_t> user;
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> local_service{}, service_sid{};
    DWORD local_size = static_cast<DWORD>(local_service.size());
    DWORD service_size = static_cast<DWORD>(service_sid.size());
    wchar_t domain[256]{};
    DWORD domain_size = static_cast<DWORD>(sizeof(domain) / sizeof(domain[0]));
    SID_NAME_USE sid_kind{};
    const bool sid_ready = CreateWellKnownSid(WinLocalServiceSid, nullptr,
        local_service.data(), &local_size) &&
        LookupAccountNameW(nullptr, L"NT SERVICE\\FastFS", service_sid.data(),
                           &service_size, domain, &domain_size, &sid_kind);
    if (!sid_ready) {
        CloseHandle(token);
        std::printf("PRECONDITION: cannot resolve FastFS Service SID\n");
        return 2;
    }
    DWORD group_bytes = 0;
    GetTokenInformation(token, TokenGroups, nullptr, 0, &group_bytes);
    const DWORD group_error = GetLastError();
    bool service_group_enabled = false;
    if (group_bytes >= sizeof(TOKEN_GROUPS) &&
        group_bytes <= 65536 && group_error == ERROR_INSUFFICIENT_BUFFER) {
        std::vector<uint8_t> buffer(group_bytes);
        if (GetTokenInformation(token, TokenGroups, buffer.data(),
                                group_bytes, &group_bytes)) {
            const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(buffer.data());
            const size_t minimum = offsetof(TOKEN_GROUPS, Groups) +
                static_cast<size_t>(groups->GroupCount) * sizeof(SID_AND_ATTRIBUTES);
            if (minimum <= group_bytes) {
                for (DWORD i = 0; i < groups->GroupCount; ++i) {
                    if (IsValidSid(groups->Groups[i].Sid) &&
                        EqualSid(groups->Groups[i].Sid, service_sid.data()) &&
                        (groups->Groups[i].Attributes & SE_GROUP_ENABLED) != 0)
                        service_group_enabled = true;
                }
            }
        }
    }
    const bool local_identity = query_user_sid(token, &user) &&
        EqualSid(user.data(), local_service.data());
    CloseHandle(token);
    std::printf("FastFS SCM PID=%lu remains running: %s\n",
                static_cast<unsigned long>(pid), still_running ? "PASS" : "FAIL");
    std::printf("FastFS TokenUser is LocalService: %s\n",
                local_identity ? "PASS" : "FAIL");
    std::printf("FastFS Service SID enabled in TokenGroups: %s\n",
                service_group_enabled ? "PASS" : "FAIL");
    return still_running && local_identity && service_group_enabled ? 0 : 1;
}

bool grant_private_source(const std::wstring &path, PSID reader_sid) {
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> system{};
    DWORD system_size = static_cast<DWORD>(system.size());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(),
                            &system_size)) return false;
    EXPLICIT_ACCESSW entries[2]{};
    PSID sids[] = {reader_sid, system.data()};
    for (size_t i = 0; i < 2; ++i) {
        entries[i].grfAccessPermissions = i == 0 ? FILE_GENERIC_READ : GENERIC_ALL;
        entries[i].grfAccessMode = SET_ACCESS;
        entries[i].grfInheritance = NO_INHERITANCE;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.TrusteeType = TRUSTEE_IS_USER;
        entries[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sids[i]);
    }
    PACL acl = nullptr;
    if (SetEntriesInAclW(2, entries, nullptr, &acl) != ERROR_SUCCESS || !acl)
        return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}

bool protect_machine_parent(const std::wstring &path, PSID broker_sid) {
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> system{}, admins{};
    DWORD system_length = static_cast<DWORD>(system.size());
    DWORD admins_length = static_cast<DWORD>(admins.size());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr,
                            system.data(), &system_length) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                            admins.data(), &admins_length)) return false;
    PSID sids[] = {system.data(), admins.data(), broker_sid};
    EXPLICIT_ACCESSW entries[3]{};
    for (size_t i = 0; i < 3; ++i) {
        entries[i].grfAccessPermissions = GENERIC_ALL;
        entries[i].grfAccessMode = SET_ACCESS;
        entries[i].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entries[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sids[i]);
    }
    PACL acl = nullptr;
    if (SetEntriesInAclW(3, entries, nullptr, &acl) != ERROR_SUCCESS || !acl)
        return false;
    const DWORD result = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}

void fill_test_id(fastfs_runtime_id *id, uint8_t seed)
{
    if (id == nullptr) return;
    fastfs_runtime_id_init(id);
    for (size_t index = 0; index != sizeof(id->bytes); ++index)
        id->bytes[index] = static_cast<uint8_t>(seed + index + 1);
}

void test_prepared_machine_grant(const std::wstring &root,
                                 const fastfs::service::PeerIdentity &broker,
                                 HANDLE caller_token,
                                 const std::wstring &source_path)
{
    using fastfs::service::MachineSharedGrantPreparationRequest;
    using fastfs::service::MachineSharedGrantRegistry;
    using fastfs::service::MachineSharedGrantState;
    using fastfs::service::MachineSharedGrantV1;
    using fastfs::service::PersistentMountCatalog;
    using fastfs::shared_content_store::MachineStoreRoot;
    using fastfs::shared_content_store::ReservationIndexAdapter;
    using fastfs::shared_content_store::Store;

    std::wstring normalized_root = root;
    std::replace(normalized_root.begin(), normalized_root.end(), L'/', L'\\');
    const std::wstring parent = normalized_root + L"\\share152-prepared-parent";
    const std::wstring catalog_root = parent + L"\\catalog";
    const std::wstring view_root_path = normalized_root + L"\\share152-view-root";
    const bool parent_ready = CreateDirectoryW(parent.c_str(), nullptr) != FALSE &&
        protect_machine_parent(parent,
                               const_cast<uint8_t *>(broker.user_sid.data()));
    check("SHARE-152 Prepared fixture parent is protected",
          parent_ready);
    if (!parent_ready) return;

    std::string error;
    MachineStoreRoot machine;
    const bool machine_open =
        fastfs::shared_content_store::open_machine_store_root(
            parent, const_cast<uint8_t *>(broker.user_sid.data()),
            &machine, &error);
    auto store = machine_open
        ? Store::open(machine.path, machine.domain_id, nullptr, &error)
        : nullptr;
    PersistentMountCatalog catalog(catalog_root);
    const bool catalog_open = catalog.initialize(broker.user_sid, &error);
    check("SHARE-152 Prepared fixture machine Store and catalog open",
          machine_open && store != nullptr && catalog_open);
    if (!machine_open || !store || !catalog_open) return;

    check("SHARE-152 Prepared view root directory created",
          CreateDirectoryW(view_root_path.c_str(), nullptr) != FALSE);
    HANDLE view_root = CreateFileW(
        view_root_path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
            FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    check("SHARE-152 preparation receives a real view-root handle",
          view_root != INVALID_HANDLE_VALUE);
    if (view_root == INVALID_HANDLE_VALUE) return;

    ReservationIndexAdapter authority(152);
    MachineSharedGrantRegistry registry(catalog);
    MachineSharedGrantPreparationRequest request;
    fill_test_id(&request.manager_id, 0x10);
    fill_test_id(&request.mount_id, 0x20);
    fill_test_id(&request.view_id, 0x30);
    fill_test_id(&request.generation_id, 0x40);
    request.caller_impersonation_token = caller_token;
    request.source_path = source_path;
    request.verified_view_root = view_root;

    MachineSharedGrantV1 prepared;
    const fastfs_status_t prepared_status =
        fastfs::service::prepare_machine_shared_grant(
            registry, authority, *store, request, &prepared, &error);
    check("SHARE-152 caller-token import publishes Prepared grant",
          prepared_status == FASTFS_STATUS_OK &&
              prepared.state == MachineSharedGrantState::Prepared &&
              prepared.revision == 1 &&
              fastfs_runtime_id_equal(&prepared.mount_id,
                                       &request.mount_id) &&
              fastfs_runtime_id_equal(&prepared.view_id,
                                      &request.view_id) &&
              fastfs_runtime_id_equal(&prepared.generation_id,
                                      &request.generation_id) &&
              fastfs_runtime_id_equal(&prepared.cache_domain_id,
                                      &machine.domain_id) &&
              prepared.view_root_volume_serial != 0 &&
              prepared.view_root_file_id != 0 &&
              !prepared.canonical_object_descriptor.empty());

    MachineSharedGrantV1 found;
    check("SHARE-152 Prepared grant is readable through the protected registry",
          prepared_status == FASTFS_STATUS_OK && registry.find_by_id(
              prepared.grant_id, &found, &error) &&
              found.revision == 1 && found.state == MachineSharedGrantState::Prepared &&
              found.canonical_object_descriptor ==
                  prepared.canonical_object_descriptor);

    HANDLE not_a_token = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    request.caller_impersonation_token = not_a_token;
    MachineSharedGrantV1 rejected;
    const fastfs_status_t rejected_status =
        fastfs::service::prepare_machine_shared_grant(
            registry, authority, *store, request, &rejected, &error);
    std::vector<MachineSharedGrantV1> grants;
    const bool registry_unchanged = registry.load_all(&grants, &error) &&
        grants.size() == 1 &&
        fastfs_runtime_id_equal(&grants[0].grant_id, &prepared.grant_id);
    check("SHARE-152 invalid caller handle cannot publish another grant",
          rejected_status == FASTFS_STATUS_ACCESS_DENIED &&
              fastfs_runtime_id_is_zero(&rejected.grant_id) &&
              registry_unchanged);
    if (not_a_token != nullptr) CloseHandle(not_a_token);
    CloseHandle(view_root);
}

// 仅在本测试本次创建的空目录设置 junction；失败时保留现场，不做删除。
bool create_ancestor_test_junction(const std::wstring &junction,
                                   const std::wstring &target, DWORD *failure) {
    struct MountHeader {
        DWORD tag;
        WORD data_length, reserved, substitute_offset, substitute_length;
        WORD print_offset, print_length;
    };
    static_assert(sizeof(MountHeader) == 16);
    std::wstring normalized_target = target;
    std::replace(normalized_target.begin(), normalized_target.end(), L'/', L'\\');
    const std::wstring substitute = L"\\??\\" + normalized_target;
    const size_t path_bytes = (substitute.size() + 2) * sizeof(wchar_t);
    if (path_bytes + sizeof(MountHeader) > MAXIMUM_REPARSE_DATA_BUFFER_SIZE) {
        *failure = ERROR_FILENAME_EXCED_RANGE;
        return false;
    }
    if (!CreateDirectoryW(junction.c_str(), nullptr)) {
        *failure = GetLastError();
        return false;
    }
    HANDLE directory = CreateFileW(junction.c_str(), GENERIC_WRITE, 0, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
        *failure = GetLastError();
        return false;
    }
    const MountHeader header{
        IO_REPARSE_TAG_MOUNT_POINT,
        static_cast<WORD>(sizeof(MountHeader) - 8 + path_bytes), 0, 0,
        static_cast<WORD>(substitute.size() * sizeof(wchar_t)),
        static_cast<WORD>((substitute.size() + 1) * sizeof(wchar_t)), 0};
    std::vector<uint8_t> payload(sizeof(header) + path_bytes, 0);
    std::memcpy(payload.data(), &header, sizeof(header));
    std::memcpy(payload.data() + sizeof(header), substitute.data(),
                substitute.size() * sizeof(wchar_t));
    DWORD returned = 0;
    const bool created = DeviceIoControl(directory, FSCTL_SET_REPARSE_POINT,
        payload.data(), static_cast<DWORD>(payload.size()),
        nullptr, 0, &returned, nullptr) != FALSE;
    *failure = created ? ERROR_SUCCESS : GetLastError();
    CloseHandle(directory);
    const DWORD attributes = GetFileAttributesW(junction.c_str());
    return created && attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool isolated_run_dir(const std::wstring &parent) {
    const DWORD attributes = GetFileAttributesW(parent.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
            FILE_ATTRIBUTE_DIRECTORY) return false;
    wchar_t executable[32768]{};
    const DWORD length = GetModuleFileNameW(
        nullptr, executable, static_cast<DWORD>(sizeof(executable) /
                                                 sizeof(executable[0])));
    if (length == 0 || length >= sizeof(executable) / sizeof(executable[0]))
        return false;
    const std::wstring path(executable, length);
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return false;
    std::wstring normalized_parent = parent;
    std::replace(normalized_parent.begin(), normalized_parent.end(), L'/', L'\\');
    return _wcsicmp(normalized_parent.c_str(),
                    (path.substr(0, slash) + L"\\test-work").c_str()) == 0;
}

bool isolated_pipe_name(const std::wstring &name) {
    const std::wstring prefix = L"\\\\.\\pipe\\fastfs-fa10-share09-";
    if (name.compare(0, prefix.size(), prefix) != 0 ||
        name.size() <= prefix.size() || name.size() > prefix.size() + 70)
        return false;
    for (size_t i = prefix.size(); i < name.size(); ++i) {
        const wchar_t c = name[i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z') ||
              (c >= L'A' && c <= L'Z') || c == L'-')) return false;
    }
    return true;
}

bool await_pipe_operation(HANDLE pipe, OVERLAPPED *op, BOOL immediate,
                          DWORD *transferred, DWORD timeout_ms) {
    if (immediate) return true;
    if (GetLastError() != ERROR_IO_PENDING) return false;
    if (WaitForSingleObject(op->hEvent, timeout_ms) != WAIT_OBJECT_0) {
        CancelIoEx(pipe, op);
        DWORD ignored = 0;
        GetOverlappedResult(pipe, op, &ignored, TRUE);
        return false;
    }
    return GetOverlappedResult(pipe, op, transferred, FALSE) != FALSE;
}

bool receive_pipe_request(HANDLE pipe, char *request, DWORD *read) {
    OVERLAPPED op{};
    op.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!op.hEvent) return false;
    const BOOL immediate = ReadFile(pipe, request, 1, read, &op);
    const bool result = await_pipe_operation(pipe, &op, immediate, read, 10000);
    CloseHandle(op.hEvent);
    return result && *read == 1 && *request == 'R';
}

bool send_pipe_reply(HANDLE pipe, char reply) {
    OVERLAPPED op{};
    op.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!op.hEvent) return false;
    DWORD written = 0;
    const BOOL immediate = WriteFile(pipe, &reply, 1, &written, &op);
    const bool result = await_pipe_operation(pipe, &op, immediate, &written, 10000);
    CloseHandle(op.hEvent);
    return result && written == 1;
}

int two_user_client(const std::wstring &pipe_name) {
    if (!isolated_pipe_name(pipe_name)) return 2;
    if (!WaitNamedPipeW(pipe_name.c_str(), 120000)) return 2;
    HANDLE pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE,
                              0, nullptr, OPEN_EXISTING,
                              SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                              nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return 2;
    const char request = 'R';
    char reply = 0;
    DWORD written = 0, read = 0;
    const bool ok = WriteFile(pipe, &request, 1, &written, nullptr) &&
        written == 1 && ReadFile(pipe, &reply, 1, &read, nullptr) &&
        read == 1 && reply == 'K';
    CloseHandle(pipe);
    std::printf("Second-user isolated request: %s\n",
                ok ? "ACCEPTED" : "REJECTED");
    return ok ? 0 : 1;
}

bool share14_pipe_name(const std::wstring &name) {
    const std::wstring prefix = L"\\\\.\\pipe\\fastfs-fa10-share14-";
    if (name.compare(0, prefix.size(), prefix) != 0 ||
        name.size() <= prefix.size() || name.size() > prefix.size() + 70)
        return false;
    for (size_t i = prefix.size(); i < name.size(); ++i) {
        const wchar_t c = name[i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z') ||
              (c >= L'A' && c <= L'Z') || c == L'-')) return false;
    }
    return true;
}

constexpr size_t kShare14PathChars = 260;

int share14_import_client(const std::wstring &pipe_name,
                          const std::wstring &source) {
    if (!share14_pipe_name(pipe_name) || source.size() < 3 ||
        source.size() >= kShare14PathChars || !WaitNamedPipeW(pipe_name.c_str(), 60000))
        return 2;
    HANDLE pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE,
                              0, nullptr, OPEN_EXISTING,
                              SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                              nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return 2;
    wchar_t path[kShare14PathChars]{};
    std::copy(source.begin(), source.end(), path);
    const char request = 'R';
    char reply = 0;
    DWORD written = 0, read = 0;
    const bool ok = WriteFile(pipe, &request, 1, &written, nullptr) &&
        written == 1 && WriteFile(pipe, path, sizeof(path), &written, nullptr) &&
        written == sizeof(path) && ReadFile(pipe, &reply, 1, &read, nullptr) &&
        read == 1 && reply == 'K';
    CloseHandle(pipe);
    std::printf("SCM import request: %s\n", ok ? "ACCEPTED" : "REJECTED");
    return ok ? 0 : 1;
}

bool receive_share14_path(HANDLE pipe, std::wstring *path) {
    wchar_t buffer[kShare14PathChars]{};
    OVERLAPPED op{};
    op.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!op.hEvent) return false;
    DWORD read = 0;
    const BOOL immediate = ReadFile(pipe, buffer, sizeof(buffer), &read, &op);
    const bool received = await_pipe_operation(pipe, &op, immediate, &read, 10000);
    CloseHandle(op.hEvent);
    if (!received || read != sizeof(buffer)) return false;
    const auto end = std::find(std::begin(buffer), std::end(buffer), L'\0');
    if (end == std::begin(buffer) || end == std::end(buffer) ||
        std::any_of(end, std::end(buffer), [](wchar_t c) { return c != L'\0'; }))
        return false;
    path->assign(buffer, end);
    return true;
}

bool service_import_connection(
    const std::wstring &name, std::wstring *path,
    fastfs::service::PeerIdentity *identity, HANDLE *token,
    std::string *report) {
    *token = nullptr;
    // 测试专属随机 endpoint；正式 Service 的固定 pipe 不接收这些测试消息。
    fastfs::service::ServicePipeSecurityDescriptor security;
    if (!security.build()) { *report += "PIPE_SECURITY FAIL\n"; return false; }
    HANDLE pipe = CreateNamedPipeW(name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1, 2048, 2048, 1000, security.attributes());
    if (pipe == INVALID_HANDLE_VALUE) { *report += "PIPE_CREATE FAIL\n"; return false; }
    OVERLAPPED connection{};
    connection.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!connection.hEvent) {
        CloseHandle(pipe);
        *report += "PIPE_EVENT FAIL\n";
        return false;
    }
    DWORD ignored = 0;
    const BOOL immediate = ConnectNamedPipe(pipe, &connection);
    const DWORD connect_error = immediate ? ERROR_SUCCESS : GetLastError();
    const bool connected = connect_error == ERROR_PIPE_CONNECTED ||
        await_pipe_operation(pipe, &connection, immediate, &ignored, 60000);
    CloseHandle(connection.hEvent);
    char request = 0;
    DWORD received = 0;
    DWORD capture_error = ERROR_SUCCESS;
    const char *stage = nullptr;
    const bool captured = connected &&
        receive_pipe_request(pipe, &request, &received) &&
        receive_share14_path(pipe, path) &&
        fastfs::service::capture_named_pipe_client_identity_and_token(
            pipe, identity, token, &capture_error, &stage);
    const bool acknowledged = connected && send_pipe_reply(pipe,
        captured ? 'K' : 'N');
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    if (!captured || !acknowledged) {
        if (*token) { CloseHandle(*token); *token = nullptr; }
        *report += "PIPE_CAPTURE FAIL\n";
        return false;
    }
    return true;
}

bool service_two_user_import_probe(
    fastfs::shared_content_store::Store &store, std::string *report) {
    if (!share14_pipe_name(service_probe_pipe)) {
        *report += "PIPE_NAME FAIL\n";
        return false;
    }
    fastfs::service::PeerIdentity first, second;
    std::wstring source_a, source_b;
    HANDLE first_token = nullptr, second_token = nullptr;
    const bool first_received = service_import_connection(service_probe_pipe,
        &source_a, &first, &first_token, report);
    if (first_received) *report += "PIPE_FIRST PASS\n";
    const bool second_received = first_received && service_import_connection(
        service_probe_pipe, &source_b, &second, &second_token, report);
    if (second_received) *report += "PIPE_SECOND PASS\n";
    if (!second_received) {
        if (first_token) CloseHandle(first_token);
        return false;
    }
    const bool distinct = first.user_sid != second.user_sid &&
        !first.user_sid.empty() && !second.user_sid.empty() &&
        source_a != source_b;
    *report += distinct ? "DISTINCT_CALLERS PASS\n" :
        "DISTINCT_CALLERS FAIL\n";
    bool imported = false, denied = false;
    if (distinct) {
        std::string error;
        fastfs::shared_content_store::ObjectDescriptor a, b, rejected;
        const auto one = fastfs::shared_content_store::import_raw_file_as_caller(
            store, first_token, source_a, &a, &error);
        const auto two = fastfs::shared_content_store::import_raw_file_as_caller(
            store, second_token, source_b, &b, &error);
        std::wstring final_a, final_b;
        imported = one == FASTFS_STATUS_OK && two == FASTFS_STATUS_OK &&
            a.valid() && a == b &&
            store.verify_object(a, &final_a, &error) == FASTFS_STATUS_OK &&
            store.verify_object(b, &final_b, &error) == FASTFS_STATUS_OK &&
            !final_a.empty() && final_a == final_b;
        denied = fastfs::shared_content_store::import_raw_file_as_caller(
                store, first_token, source_b, &rejected, &error) ==
                    FASTFS_STATUS_ACCESS_DENIED && !rejected.valid() &&
            fastfs::shared_content_store::import_raw_file_as_caller(
                store, second_token, source_a, &rejected, &error) ==
                    FASTFS_STATUS_ACCESS_DENIED && !rejected.valid();
    }
    *report += imported ? "SHARED_FINAL PASS\n" : "SHARED_FINAL FAIL\n";
    *report += denied ? "CROSS_SOURCE_DENIED PASS\n" :
        "CROSS_SOURCE_DENIED FAIL\n";
    CloseHandle(second_token);
    CloseHandle(first_token);
    return distinct && imported && denied;
}

int two_user_broker(const std::wstring &pipe_name,
                    const std::wstring &parent) {
    using fastfs::shared_content_store::MachineStoreRoot;
    using fastfs::shared_content_store::ObjectDescriptor;
    using fastfs::shared_content_store::Store;
    if (!isolated_pipe_name(pipe_name) || !isolated_run_dir(parent)) {
        std::printf("PRECONDITION: only the dedicated test pipe and build test-work are allowed\n");
        return 2;
    }
    fastfs::service::PeerIdentity broker, peer;
    if (!fastfs::service::capture_current_process_identity(&broker)) return 2;
    fastfs::service::ServicePipeSecurityDescriptor security;
    if (!security.build()) return 2;
    HANDLE pipe = CreateNamedPipeW(
        pipe_name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                               FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1, 256, 256, 1000, security.attributes());
    if (pipe == INVALID_HANDLE_VALUE) return 2;
    OVERLAPPED connection{};
    connection.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!connection.hEvent) { CloseHandle(pipe); return 2; }
    std::wprintf(L"Isolated pipe ready: %ls\n", pipe_name.c_str());
    std::fflush(stdout);
    DWORD ignored = 0;
    const BOOL immediate = ConnectNamedPipe(pipe, &connection);
    const DWORD connect_error = immediate ? ERROR_SUCCESS : GetLastError();
    const bool connected = connect_error == ERROR_PIPE_CONNECTED ||
        await_pipe_operation(pipe, &connection, immediate, &ignored, 120000);
    CloseHandle(connection.hEvent);
    if (!connected) { CloseHandle(pipe); return 2; }
    char request = 0;
    DWORD read = 0;
    HANDLE peer_token = nullptr;
    DWORD identity_error = ERROR_SUCCESS;
    const char *identity_stage = nullptr;
    const bool captured = receive_pipe_request(pipe, &request, &read) &&
        fastfs::service::capture_named_pipe_client_identity_and_token(
            pipe, &peer, &peer_token, &identity_error, &identity_stage);
    check("isolated request authenticates its OS peer and usable Token",
          captured && peer_token != nullptr);
    if (!captured) {
        std::printf("  peer capture failure: stage=%s error=%lu\n",
                    identity_stage ? identity_stage : "read_request",
                    static_cast<unsigned long>(identity_error));
    }
    const bool distinct = captured && peer_token &&
                          peer.user_sid != broker.user_sid;
    check("independent request has a distinct OS user", distinct);
    if (distinct) {
        HANDLE own_process = nullptr, own_token = nullptr;
        const bool own_ready = OpenProcessToken(GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE, &own_process) &&
            DuplicateToken(own_process, SecurityImpersonation, &own_token);
        if (own_process) CloseHandle(own_process);
        check("broker retains its own source access token", own_ready);
        const std::wstring fixture = parent + L"\\fa10-share09-pipe-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
        const std::wstring source_a = fixture + L"\\first-user.bin";
        const std::wstring source_b = fixture + L"\\second-user.bin";
        const std::string bytes = "FA10-SHARE-09 independent pipe source";
        check("dedicated two-user pipe fixture created",
              CreateDirectoryW(fixture.c_str(), nullptr) != FALSE);
        check("private equal-byte sources created",
              write_new(source_a, bytes) && write_new(source_b, bytes) &&
              grant_private_source(source_a, broker.user_sid.data()) &&
              grant_private_source(source_b, peer.user_sid.data()));
        const std::wstring machine_parent = fixture + L"\\machine-parent";
        check("machine parent has an isolated protected broker DACL",
              CreateDirectoryW(machine_parent.c_str(), nullptr) &&
              protect_machine_parent(machine_parent, broker.user_sid.data()));
        MachineStoreRoot machine;
        std::string error;
        const bool machine_open = fastfs::shared_content_store::
            open_machine_store_root(machine_parent, broker.user_sid.data(),
                                    &machine, &error);
        auto store = machine_open ? Store::open(machine.path,
                          machine.domain_id, nullptr, &error) : nullptr;
        check("broker-only test machine Store opens", store != nullptr);
        if (store && own_token) {
            ObjectDescriptor a, b, rejected;
            const auto first = fastfs::shared_content_store::
                import_raw_file_as_caller(*store, own_token, source_a, &a, &error);
            const auto second = fastfs::shared_content_store::
                import_raw_file_as_caller(*store, peer_token, source_b, &b, &error);
            std::wstring path_a, path_b;
            check("two independent OS users import into identical final",
                  first == FASTFS_STATUS_OK && second == FASTFS_STATUS_OK &&
                  a.valid() && a == b &&
                  store->verify_object(a, &path_a, &error) == FASTFS_STATUS_OK &&
                  store->verify_object(b, &path_b, &error) == FASTFS_STATUS_OK &&
                  !path_a.empty() && path_a == path_b);
            check("first user's Token cannot read second user's source",
                  fastfs::shared_content_store::import_raw_file_as_caller(
                      *store, own_token, source_b, &rejected, &error) ==
                      FASTFS_STATUS_ACCESS_DENIED && !rejected.valid());
            check("second user's Token cannot read first user's source",
                  fastfs::shared_content_store::import_raw_file_as_caller(
                      *store, peer_token, source_a, &rejected, &error) ==
                      FASTFS_STATUS_ACCESS_DENIED && !rejected.valid());
        } else {
            check("two-user Store and broker token are ready", false);
        }
        if (own_token) CloseHandle(own_token);
    }
    const bool acknowledged = send_pipe_reply(pipe, failures ? 'N' : 'K');
    if (peer_token) CloseHandle(peer_token);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    check("request receives isolated test acknowledgement", acknowledged);
    std::printf("==== RESULT: %d tests, %d failures ====\n", checks, failures);
    return failures == 0 ? 0 : 1;
}

int cross_user_sources(DWORD peer_pid, const std::wstring &parent) {
    using fastfs::shared_content_store::MachineStoreRoot;
    using fastfs::shared_content_store::ObjectDescriptor;
    using fastfs::shared_content_store::Store;
    fastfs::service::PeerIdentity broker_identity;
    if (!fastfs::service::capture_current_process_identity(&broker_identity))
        return 2;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                 peer_pid);
    if (!process) {
        std::printf("PRECONDITION: second-user process is not accessible (%lu)\n",
                    GetLastError());
        return 2;
    }
    HANDLE process_token = nullptr, peer_token = nullptr, own_process = nullptr;
    HANDLE own_token = nullptr;
    std::vector<uint8_t> peer_sid;
    const bool ready = OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE,
                                       &process_token) &&
        query_user_sid(process_token, &peer_sid) &&
        !EqualSid(peer_sid.data(), broker_identity.user_sid.data()) &&
        DuplicateToken(process_token, SecurityImpersonation, &peer_token) &&
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE,
                         &own_process) &&
        DuplicateToken(own_process, SecurityImpersonation, &own_token);
    const DWORD preflight_error = GetLastError();
    const bool same_sid = !peer_sid.empty() &&
        EqualSid(peer_sid.data(), broker_identity.user_sid.data()) != FALSE;
    if (own_process) CloseHandle(own_process);
    if (process_token) CloseHandle(process_token);
    CloseHandle(process);
    if (!ready) {
        if (peer_token) CloseHandle(peer_token);
        if (own_token) CloseHandle(own_token);
        if (same_sid) {
            std::printf("PRECONDITION: peer process belongs to the same OS user\n");
        } else {
            std::printf("PRECONDITION: distinct second-user Token unavailable (%lu)\n",
                        preflight_error);
        }
        return 2;
    }
    const DWORD attributes = GetFileAttributesW(parent.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
            FILE_ATTRIBUTE_DIRECTORY) {
        CloseHandle(peer_token);
        CloseHandle(own_token);
        std::printf("PRECONDITION: --run-dir must be an existing local directory\n");
        return 2;
    }
    wchar_t executable[32768]{};
    const DWORD executable_length = GetModuleFileNameW(
        nullptr, executable,
        static_cast<DWORD>(sizeof(executable) / sizeof(executable[0])));
    const std::wstring executable_path(executable, executable_length);
    const size_t slash = executable_path.find_last_of(L"\\/");
    std::wstring normalized_parent = parent;
    std::replace(normalized_parent.begin(), normalized_parent.end(), L'/', L'\\');
    if (executable_length == 0 ||
        executable_length >= sizeof(executable) / sizeof(executable[0]) ||
        slash == std::wstring::npos ||
        _wcsicmp(normalized_parent.c_str(),
                 (executable_path.substr(0, slash) + L"\\test-work").c_str()) != 0) {
        CloseHandle(peer_token);
        CloseHandle(own_token);
        std::printf("PRECONDITION: --run-dir must be this build's test-work\n");
        return 2;
    }

    const std::wstring suffix = std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring fixture = parent + L"\\fa10-share09-" + suffix;
    const std::wstring source_a = fixture + L"\\alice.bin";
    const std::wstring source_b = fixture + L"\\second-user.bin";
    const std::string bytes = "FA10-SHARE-09 cross-user identical payload";
    check("isolated two-user fixture created",
          CreateDirectoryW(fixture.c_str(), nullptr) != FALSE);
    check("each independent source is created before ACL restriction",
          write_new(source_a, bytes) && write_new(source_b, bytes));
    check("native file ACLs make each source readable by its owner",
          grant_private_source(source_a, broker_identity.user_sid.data()) &&
          grant_private_source(source_b, peer_sid.data()));
    const std::wstring machine_parent = fixture + L"\\machine-parent";
    check("machine parent has an isolated protected broker DACL",
          CreateDirectoryW(machine_parent.c_str(), nullptr) &&
          protect_machine_parent(machine_parent,
                                 broker_identity.user_sid.data()));
    MachineStoreRoot machine;
    std::string error;
    check("broker machine domain opens only in isolated fixture",
          fastfs::shared_content_store::open_machine_store_root(
              machine_parent, broker_identity.user_sid.data(),
              &machine, &error));
    auto store = machine.directory != INVALID_HANDLE_VALUE ?
        Store::open(machine.path, machine.domain_id, nullptr, &error) : nullptr;
    check("isolated broker Store opens", store != nullptr);

    if (store) {
        ObjectDescriptor first, second, rejected;
        const auto one = fastfs::shared_content_store::import_raw_file_as_caller(
            *store, own_token, source_a, &first, &error);
        const auto two = fastfs::shared_content_store::import_raw_file_as_caller(
            *store, peer_token, source_b, &second, &error);
        std::wstring first_path, second_path;
        check("different users' readable equal-byte sources share one final",
              one == FASTFS_STATUS_OK && two == FASTFS_STATUS_OK &&
              first.valid() && first == second &&
              store->verify_object(first, &first_path, &error) == FASTFS_STATUS_OK &&
              store->verify_object(second, &second_path, &error) == FASTFS_STATUS_OK &&
              first_path == second_path && !first_path.empty());
        check("first user's Token cannot import second user's private source",
              fastfs::shared_content_store::import_raw_file_as_caller(
                  *store, own_token, source_b, &rejected, &error) ==
                  FASTFS_STATUS_ACCESS_DENIED && !rejected.valid());
        check("second user's Token cannot import first user's private source",
              fastfs::shared_content_store::import_raw_file_as_caller(
                  *store, peer_token, source_a, &rejected, &error) ==
                  FASTFS_STATUS_ACCESS_DENIED && !rejected.valid());
    } else {
        check("two-user Store precondition succeeded", false);
    }
    CloseHandle(peer_token);
    CloseHandle(own_token);
    std::printf("==== RESULT: %d tests, %d failures ====\n", checks, failures);
    return failures == 0 ? 0 : 1;
}

} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc == 3 && std::wstring(argv[1]) == L"--service-root-probe")
        return service_root_probe(argv[2]);
    if (argc == 4 && std::wstring(argv[1]) == L"--service-import-probe")
        return service_root_probe(argv[2], argv[3]);
    if (argc == 4 && std::wstring(argv[1]) == L"--service-import-client")
        return share14_import_client(argv[2], argv[3]);
    if (argc == 2 && std::wstring(argv[1]) == L"--probe-fastfs-service-sid")
        return probe_fastfs_service_sid();
    if (argc == 3 && std::wstring(argv[1]) == L"--two-user-client")
        return two_user_client(argv[2]);
    if (argc == 5 && std::wstring(argv[1]) == L"--two-user-broker" &&
        std::wstring(argv[3]) == L"--run-dir")
        return two_user_broker(argv[2], argv[4]);
    if (argc == 5 && std::wstring(argv[1]) == L"--peer-pid" &&
        std::wstring(argv[3]) == L"--run-dir") {
        wchar_t *end = nullptr;
        const unsigned long pid = std::wcstoul(argv[2], &end, 10);
        if (end == argv[2] || *end != L'\0' || pid == 0 ||
            pid > 0xffffffffUL) return 2;
        return cross_user_sources(static_cast<DWORD>(pid), argv[4]);
    }
    if (argc != 3 || std::wstring(argv[1]) != L"--run-dir") {
        std::printf("usage: test_fastfs_machine_raw_import --run-dir <isolated-build-dir>\n"
                    "       test_fastfs_machine_raw_import --peer-pid <second-user-pid>"
                    " --run-dir <isolated-build-dir>\n"
                    "       test_fastfs_machine_raw_import --two-user-broker <dedicated-pipe>"
                    " --run-dir <isolated-build-dir>\n"
                    "       test_fastfs_machine_raw_import --two-user-client <dedicated-pipe>\n"
                    "       test_fastfs_machine_raw_import --probe-fastfs-service-sid\n"
                    "       test_fastfs_machine_raw_import --service-root-probe <protected-parent>\n"
                    "       test_fastfs_machine_raw_import --service-import-probe <protected-parent> <dedicated-pipe>\n"
                    "       test_fastfs_machine_raw_import --service-import-client <dedicated-pipe> <private-source>\n");
        return 2;
    }
    const std::wstring parent = argv[2];
    const DWORD attrs = GetFileAttributesW(parent.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES ||
        (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return 2;
    const std::wstring root = parent + L"\\fa10-share06-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    check("dedicated import fixture directory created",
          CreateDirectoryW(root.c_str(), nullptr) != FALSE);
    if (failures) return 1;

    const std::wstring source_a = root + L"\\alice-source.bin";
    const std::wstring source_b = root + L"\\bob-source.bin";
    const std::wstring source_c = root + L"\\different.bin";
    const std::string bytes = "FA10-SHARE-06 identical raw image bytes";
    const std::string other_bytes(bytes.size(), 'x');
    check("separate source files created",
          write_new(source_a, bytes) && write_new(source_b, bytes) &&
              write_new(source_c, other_bytes));

    const std::wstring machine_parent = root + L"\\isolated-broker-parent";
    check("isolated machine-root parent exists",
          CreateDirectoryW(machine_parent.c_str(), nullptr) != FALSE);
    fastfs::service::PeerIdentity broker_identity;
    check("broker SID is from current OS token",
          fastfs::service::capture_current_process_identity(&broker_identity) &&
          broker_identity.is_valid());
    if (failures) return 1;
    fastfs::shared_content_store::MachineStoreRoot unprotected_parent;
    std::string parent_error;
    check("inherited broad parent fails before a machine root is created",
          !fastfs::shared_content_store::open_machine_store_root(
              machine_parent, broker_identity.user_sid.data(),
              &unprotected_parent, &parent_error) &&
          GetFileAttributesW((machine_parent + L"\\machine-store-v1").c_str()) ==
              INVALID_FILE_ATTRIBUTES);
    check("machine-root parent admits only broker and OS administrators",
          protect_machine_parent(machine_parent, broker_identity.user_sid.data()));
    if (failures) return 1;
    const std::wstring incomplete_parent = root + L"\\protected-incomplete-parent";
    check("incomplete protected parent fixture created",
          CreateDirectoryW(incomplete_parent.c_str(), nullptr) &&
          grant_private_source(incomplete_parent,
                               broker_identity.user_sid.data()));
    fastfs::shared_content_store::MachineStoreRoot incomplete_machine;
    std::string incomplete_error;
    check("protected parent missing broker write and admin inheritance is refused",
          !fastfs::shared_content_store::open_machine_store_root(
              incomplete_parent, broker_identity.user_sid.data(),
              &incomplete_machine, &incomplete_error) &&
          GetFileAttributesW((incomplete_parent + L"\\machine-store-v1").c_str()) ==
              INVALID_FILE_ATTRIBUTES);
    if (failures) return 1;
    fastfs_runtime_id persistent_machine_domain{};
    {
        auto machine = std::make_shared<fastfs::shared_content_store::MachineStoreRoot>();
        std::string root_error;
        const bool opened = fastfs::shared_content_store::open_machine_store_root(
            machine_parent, broker_identity.user_sid.data(), machine.get(),
            &root_error);
        check("protected machine root and random persistent domain created",
              opened && !fastfs_runtime_id_is_zero(&machine->domain_id));
        if (!opened) std::printf("  machine root error: %s\n", root_error.c_str());
        if (opened) {
            persistent_machine_domain = machine->domain_id;
            auto protected_store = fastfs::shared_content_store::Store::open(
                machine->path, machine->domain_id, nullptr, &root_error);
            check("broker can use Store under protected machine root",
                  protected_store != nullptr);
            // SHARE-22: journal 和 Store 引用同一个受保护根，不接受裸路径
            // 冒充可信 machine root，保持根及祖先句柄到日志销毁。
            namespace sc = fastfs::shared_content_store;
            auto id_for = [](uint8_t seed) {
                fastfs_runtime_id id{};
                fastfs_runtime_id_init(&id);
                for (size_t i = 0; i < sizeof(id.bytes); ++i)
                    id.bytes[i] = static_cast<uint8_t>(seed + i + 1);
                return id;
            };
            sc::OwnerPinIntent intent;
            intent.client_id = id_for(21);
            intent.view_id = id_for(31);
            intent.pin_request_id = id_for(41);
            intent.unpin_request_id = id_for(51);
            intent.holder_id = id_for(61);
            intent.generation_id = id_for(71);
            intent.descriptor.cache_domain_id = machine->domain_id;
            intent.descriptor.object_domain = sc::ObjectDomain::RawFile;
            intent.descriptor.producer = "fa10.share22/trusted-journal";
            intent.descriptor.reader_compat_version = 1;
            intent.descriptor.logical_size = 5;
            intent.descriptor.stored_size = 5;
            const char data[] = "image";
            const bool digest = sc::compute_object_digest(
                sc::ObjectDomain::RawFile, data, 5,
                &intent.descriptor.object_digest);
            sc::OwnerPinJournal journal(machine, intent.view_id);
            sc::OwnerPinRecord record;
            const bool persisted = digest && intent.valid() &&
                journal.load(&record, &root_error) &&
                record.phase == sc::OwnerPinPhase::Missing &&
                journal.persist_intent(intent, &root_error) &&
                journal.load(&record, &root_error) &&
                record.phase == sc::OwnerPinPhase::Intent;
            check("protected machine root anchors durable owner intent", persisted);
            auto forged = std::make_shared<sc::MachineStoreRoot>();
            forged->path = machine->path;
            forged->domain_id = machine->domain_id;
            HANDLE self = GetCurrentProcess();
            const bool duplicated = DuplicateHandle(self, machine->directory,
                self, &forged->directory, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
                DuplicateHandle(self, machine->parent, self, &forged->parent,
                                0, FALSE, DUPLICATE_SAME_ACCESS);
            sc::OwnerPinJournal unverified(forged, intent.view_id);
            sc::OwnerPinRecord refused;
            check("unverified owner journal root is rejected even with copied handles",
                  duplicated && !unverified.load(&refused, &root_error) &&
                  refused.phase == sc::OwnerPinPhase::Uncertain);
            const std::wstring original_path = machine->path;
            machine->path += L"-changed";
            sc::OwnerPinRecord changed;
            const bool rejected_changed = !journal.load(&changed, &root_error) &&
                changed.phase == sc::OwnerPinPhase::Uncertain;
            machine->path = original_path;
            check("machine root path mismatch is uncertain, not released",
                  rejected_changed && journal.load(&record, &root_error) &&
                  record.phase == sc::OwnerPinPhase::Intent);
            machine.reset(); // journal 必须继续持有受信根句柄。
            check("journal retains machine root proof after caller drops ownership",
                  persisted && journal.load(&record, &root_error) &&
                  record.phase == sc::OwnerPinPhase::Intent);
        }
    }
    {
        fastfs::shared_content_store::MachineStoreRoot machine;
        std::string root_error;
        check("machine domain identity survives close and reopen",
              fastfs::shared_content_store::open_machine_store_root(
                  machine_parent, broker_identity.user_sid.data(), &machine,
                  &root_error) &&
              fastfs_runtime_id_equal(&machine.domain_id,
                                       &persistent_machine_domain));
    }
    const std::wstring bad_parent = root + L"\\untrusted-preexisting-parent";
    const std::wstring bad_root = bad_parent + L"\\machine-store-v1";
    check("preexisting untrusted fixture directories created",
          CreateDirectoryW(bad_parent.c_str(), nullptr) != FALSE &&
          CreateDirectoryW(bad_root.c_str(), nullptr) != FALSE &&
          protect_machine_parent(bad_parent, broker_identity.user_sid.data()));
    fastfs::shared_content_store::MachineStoreRoot denied_machine;
    std::string root_error;
    check("preexisting inherited/untrusted root is not silently repaired",
          !fastfs::shared_content_store::open_machine_store_root(
              bad_parent, broker_identity.user_sid.data(), &denied_machine,
              &root_error));
    const std::wstring ancestor_target = root + L"\\ancestor-target";
    const std::wstring ancestor_parent = ancestor_target + L"\\machine-parent";
    const std::wstring ancestor_alias = root + L"\\ancestor-junction";
    check("isolated ancestor junction target has a protected parent",
          CreateDirectoryW(ancestor_target.c_str(), nullptr) &&
          CreateDirectoryW(ancestor_parent.c_str(), nullptr) &&
          protect_machine_parent(ancestor_parent,
                                 broker_identity.user_sid.data()));
    DWORD junction_error = ERROR_SUCCESS;
    if (create_ancestor_test_junction(ancestor_alias, ancestor_target,
                                      &junction_error)) {
        std::string path_error;
        const std::wstring redirected_parent =
            ancestor_alias + L"\\machine-parent";
        const DWORD redirected_attributes =
            GetFileAttributesW(redirected_parent.c_str());
        check("ancestor junction reaches the otherwise acceptable parent",
              redirected_attributes != INVALID_FILE_ATTRIBUTES &&
              (redirected_attributes &
               FILE_ATTRIBUTE_DIRECTORY) != 0);
        check("reparse ancestor refused before creating machine root",
              !fastfs::shared_content_store::open_machine_store_root(
                  redirected_parent, broker_identity.user_sid.data(),
                  &denied_machine, &path_error) &&
              path_error.find("ancestor") != std::string::npos &&
              GetFileAttributesW((ancestor_parent + L"\\machine-store-v1").c_str()) ==
                  INVALID_FILE_ATTRIBUTES);
    } else {
        std::printf("SKIP: cannot create isolated ancestor junction (error=%lu)\n",
                    static_cast<unsigned long>(junction_error));
    }
    std::array<uint8_t, SECURITY_MAX_SID_SIZE> world_sid{};
    DWORD world_sid_length = static_cast<DWORD>(world_sid.size());
    check("broad Everyone broker SID is explicitly forbidden",
          CreateWellKnownSid(WinWorldSid, nullptr, world_sid.data(),
                             &world_sid_length) != FALSE &&
          !fastfs::shared_content_store::open_machine_store_root(
              machine_parent, world_sid.data(), &denied_machine, &root_error));
    if (ImpersonateSelf(SecurityImpersonation)) {
        const bool denied_under_impersonation =
            !fastfs::shared_content_store::open_machine_store_root(
                machine_parent, broker_identity.user_sid.data(),
                &denied_machine, &root_error);
        if (!RevertToSelf()) std::terminate();
        check("existing thread impersonation cannot bootstrap machine root",
              denied_under_impersonation);
    } else {
        check("existing thread impersonation cannot bootstrap machine root", false);
    }

    HANDLE process_token = nullptr;
    HANDLE caller_token = nullptr;
    const bool token_ready = OpenProcessToken(GetCurrentProcess(),
                                              TOKEN_QUERY | TOKEN_DUPLICATE,
                                              &process_token) != FALSE &&
        DuplicateToken(process_token, SecurityImpersonation,
                       &caller_token) != FALSE;
    check("caller impersonation token captured independently of broker",
          token_ready);
    if (process_token) CloseHandle(process_token);
    if (!token_ready || failures) {
        if (caller_token) CloseHandle(caller_token);
        return 1;
    }

    fastfs_runtime_id machine_domain{};
    fastfs_runtime_id_init(&machine_domain);
    for (unsigned i = 0; i < sizeof(machine_domain.bytes); ++i)
        machine_domain.bytes[i] = static_cast<uint8_t>(i + 1);
    std::string error;
    auto store = fastfs::shared_content_store::Store::open(
        root + L"\\broker-owned-store", machine_domain, nullptr, &error);
    check("broker-only fixture Store opens", store != nullptr);
    if (!store) {
        CloseHandle(caller_token);
        return 1;
    }

    fastfs::service::PeerIdentity current_identity, pipe_identity;
    HANDLE pipe_token = nullptr;
    const std::wstring pipe_name = L"\\\\.\\pipe\\fastfs-fa10-share07-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const bool pipe_ok = fastfs::service::capture_current_process_identity(
        &current_identity) && capture_real_pipe_token(
            pipe_name, SECURITY_IMPERSONATION, &pipe_identity, &pipe_token);
    check("real request pipe returns its OS peer and usable impersonation token",
          pipe_ok && pipe_token != nullptr &&
          fastfs::service::identity_matches_exact_peer(
              current_identity, pipe_identity));
    fastfs::shared_content_store::ObjectDescriptor via_pipe;
    const auto pipe_status = pipe_token ?
        fastfs::shared_content_store::import_raw_file_as_caller(
            *store, pipe_token, source_a, &via_pipe, &error) :
        FASTFS_STATUS_ACCESS_DENIED;
    check("authenticated pipe caller may import its own source into one final",
          pipe_status == FASTFS_STATUS_OK && via_pipe.valid());
    {
        fastfs::shared_content_store::MachineStoreRoot machine;
        const bool reopened = fastfs::shared_content_store::open_machine_store_root(
            machine_parent, broker_identity.user_sid.data(), &machine, &error);
        auto protected_store = reopened ?
            fastfs::shared_content_store::Store::open(
                machine.path, machine.domain_id, nullptr, &error) : nullptr;
        fastfs::shared_content_store::ObjectDescriptor protected_object;
        const auto protected_status = pipe_token && protected_store ?
            fastfs::shared_content_store::import_raw_file_as_caller(
                *protected_store, pipe_token, source_a,
                &protected_object, &error) : FASTFS_STATUS_ACCESS_DENIED;
        check("authenticated pipe token imports into ACL-protected machine root",
              protected_status == FASTFS_STATUS_OK &&
              protected_object.valid() &&
              fastfs_runtime_id_equal(&machine.domain_id,
                                       &persistent_machine_domain));
    }
    if (pipe_token) CloseHandle(pipe_token);

    fastfs::service::PeerIdentity identification_identity;
    HANDLE denied_token = nullptr;
    const bool identification_captured = capture_real_pipe_token(
        pipe_name, SECURITY_IDENTIFICATION, &identification_identity,
        &denied_token);
    check("identification-only pipe cannot supply an import-capable token",
          !identification_captured && denied_token == nullptr);
    if (denied_token) CloseHandle(denied_token);

    fastfs::shared_content_store::ObjectDescriptor a, b, c;
    auto import = [&](const std::wstring &path,
                      fastfs::shared_content_store::ObjectDescriptor *out) {
        return fastfs::shared_content_store::import_raw_file_as_caller(
            *store, caller_token, path, out, &error);
    };
    const auto a_status = import(source_a, &a);
    const auto b_status = import(source_b, &b);
    check("two independently opened source files import successfully",
          a_status == FASTFS_STATUS_OK && b_status == FASTFS_STATUS_OK);
    std::wstring a_final, b_final;
    check("same source bytes resolve to exactly the same canonical final",
          a == b && a == via_pipe && a.valid() &&
              store->verify_object(a, &a_final, &error) == FASTFS_STATUS_OK &&
              store->verify_object(b, &b_final, &error) == FASTFS_STATUS_OK &&
              !a_final.empty() && a_final == b_final);
    const auto c_status = import(source_c, &c);
    std::wstring c_final;
    check("different bytes of equal size do not reuse the canonical final",
          c_status == FASTFS_STATUS_OK && c.object_digest != a.object_digest &&
              store->verify_object(c, &c_final, &error) == FASTFS_STATUS_OK &&
              c_final != a_final);

    test_prepared_machine_grant(root, broker_identity, caller_token, source_a);

    HANDLE wrong_token = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    fastfs::shared_content_store::ObjectDescriptor denied;
    const auto invalid_token_status = fastfs::shared_content_store::
        import_raw_file_as_caller(*store, wrong_token, source_a, &denied, &error);
    if (wrong_token) CloseHandle(wrong_token);
    check("non-token handle cannot bypass caller source proof",
          invalid_token_status == FASTFS_STATUS_ACCESS_DENIED && !denied.valid());
    const auto missing_status = import(root + L"\\missing.bin", &denied);
    check("unopenable caller source cannot be replaced by a cache hit",
          missing_status == FASTFS_STATUS_ACCESS_DENIED && !denied.valid());
    const auto directory_status = import(root, &denied);
    check("source directories cannot masquerade as raw files",
          (directory_status == FASTFS_STATUS_INVALID_DATA ||
           directory_status == FASTFS_STATUS_ACCESS_DENIED) && !denied.valid());
    const std::wstring marker_path = machine_parent +
        L"\\machine-store-v1\\machine-domain.v1";
    HANDLE marker = CreateFileW(marker_path.c_str(), GENERIC_WRITE,
                                FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    DWORD marker_written = 0;
    const char corrupt = 'X';
    const bool tampered = marker != INVALID_HANDLE_VALUE &&
        SetFilePointer(marker, 8, nullptr, FILE_BEGIN) == 8 &&
        WriteFile(marker, &corrupt, 1, &marker_written, nullptr) &&
        marker_written == 1 && FlushFileBuffers(marker);
    if (marker != INVALID_HANDLE_VALUE) CloseHandle(marker);
    check("isolated fixture marker altered for restart rejection", tampered);
    fastfs::shared_content_store::MachineStoreRoot corrupted_machine;
    std::string corruption_error;
    check("corrupted persistent domain marker fails closed without regeneration",
          tampered && !fastfs::shared_content_store::open_machine_store_root(
              machine_parent, broker_identity.user_sid.data(),
              &corrupted_machine, &corruption_error));
    CloseHandle(caller_token);
    std::printf("==== RESULT: %d tests, %d failures ====\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
