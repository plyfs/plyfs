#include "service_pipe_server.h"

#include "service_host.h"
#include "service_security.h"
#include "service_protocol.h"
#include "service_section_handoff.h"
#include "persistent_mount_catalog.h"
#include "persistent_mount_worker_plan.h"
#include "machine_shared_grant_preparation.h"
#include "machine_shared_view_claim.h"
#include "runtime/resources/shared_content_store/machine_raw_import.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/resources/shared_content_store/owner_pin_journal.h"
#include "runtime/security/readonly_mount_root.h"
#include "runtime/security/volume_mount_reparse.h"
#include "runtime/security/mount_policy.h"
#include "runtime/security/carrier_bootstrap_native.h"
#include "carrier_broker_codec.h"
#include "bound_mount_operation_protocol.h"
#include "bound_mount_operation_coordinator.h"
#include "carrier_user_facts_protocol.h"
#include "bound_worker_launch_session.h"
#include "bound_mount_operation_lifecycle_protocol.h"
#include "bound_mount_operation_lifecycle.h"
#include <map>
#include <sddl.h>

#include <algorithm>
#include <bcrypt.h>
#include <cwchar>
#include <cstring>
#include <exception>
#include <limits>
#include <vector>

namespace fastfs::service {
namespace {

constexpr size_t k_service_pipe_max_clients = 64;
struct ScopedTemporaryOwnerProcess final {
    ~ScopedTemporaryOwnerProcess() { if (value != nullptr) CloseHandle(value); }
    HANDLE value = nullptr;
};
constexpr DWORD k_service_pipe_listener_ready_timeout_max_ms = 60000;
/* 留一个实例作 accept，达到客户端上限时仍保有等待连接的 pipe。 */
constexpr DWORD k_service_pipe_max_instances =
    static_cast<DWORD>(k_service_pipe_max_clients + 1);

bool shared_grant_matches_removal_operation(
    const MachineSharedGrantV1 &grant,
    const PersistentMountOperationRecord &operation) noexcept
{
    const PersistentMountDefinition &definition = operation.target_definition;
    return definition.shared_base_section &&
        operation.owner_disposition ==
            PersistentMountOwnerDisposition::OwnerPinRequired &&
        !fastfs_runtime_id_is_zero(&operation.shared_grant_id) &&
        operation.shared_grant_revision != 0 &&
        fastfs_runtime_id_equal(&operation.shared_grant_id, &grant.grant_id) &&
        fastfs_runtime_id_equal(&definition.mount_id, &grant.mount_id) &&
        fastfs_runtime_id_equal(&definition.shared_view_id, &grant.view_id) &&
        fastfs_runtime_id_equal(&definition.shared_generation_id,
                                &grant.generation_id) &&
        fastfs_runtime_id_equal(&definition.shared_cache_domain_id,
                                &grant.cache_domain_id) &&
        definition.shared_object_descriptor == grant.canonical_object_descriptor;
}

void append_identity_diagnostic(const std::string &message)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    /* 测试 Service 禁止回落写入机器级 ProgramData\\FastFS。 */
    (void)message;
    return;
#else
    wchar_t root[MAX_PATH] = {};
    DWORD length = GetEnvironmentVariableW(
        L"ProgramData", root, static_cast<DWORD>(sizeof(root) / sizeof(root[0])));
    if (length == 0 || length >= sizeof(root) / sizeof(root[0])) {
        wcscpy_s(root, sizeof(root) / sizeof(root[0]), L"C:\\ProgramData");
    }
    const std::wstring path = std::wstring(root) +
        L"\\PlyFS\\logs\\plyfs-service.log";
    HANDLE file = CreateFileW(
        path.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    const std::string line = message + "\r\n";
    DWORD written = 0;
    WriteFile(file, line.data(), static_cast<DWORD>(line.size()),
              &written, nullptr);
    CloseHandle(file);
#endif
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
void append_test_registration_trace(const char *message)
{
    if (message == nullptr || message[0] == '\0') return;
    wchar_t path[32768] = {};
    const DWORD length = GetEnvironmentVariableW(
        L"FASTFS_TEST_SERVICE_TRACE_FILE", path,
        static_cast<DWORD>(std::size(path)));
    if (length == 0 || length >= std::size(path)) return;
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    const size_t message_size = std::strlen(message);
    DWORD written = 0;
    WriteFile(file, message, static_cast<DWORD>(message_size), &written,
              nullptr);
    WriteFile(file, "\r\n", 2, &written, nullptr);
    CloseHandle(file);
}
#endif

bool stop_requested(HANDLE stop_event)
{
    return stop_event != nullptr &&
           WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0;
}

bool supported_pipe_name(const std::wstring &name)
{
    if (name == FASTFS_SERVICE_PIPE_NAME) return true;
    const std::wstring prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (name.size() <= prefix.size() || name.size() > prefix.size() + 96 ||
        name.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    for (size_t index = prefix.size(); index != name.size(); ++index) {
        const wchar_t value = name[index];
        if (!((value >= L'0' && value <= L'9') ||
              (value >= L'A' && value <= L'Z') ||
              (value >= L'a' && value <= L'z') ||
              value == L'.' || value == L'-' || value == L'_')) {
            return false;
        }
    }
    return true;
}

bool current_process_user_sid(std::vector<uint8_t> *sid)
{
    if (sid == nullptr) return false;
    HANDLE thread_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token)) {
        CloseHandle(thread_token);
        return false; // 测试根 broker SID 必须来自 Service 自身 Token。
    }
    if (GetLastError() != ERROR_NO_TOKEN) return false;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    if (required == 0) {
        CloseHandle(token);
        return false;
    }
    std::vector<uint8_t> buffer;
    try { buffer.resize(required); }
    catch (...) { CloseHandle(token); return false; }
    const bool queried = GetTokenInformation(
        token, TokenUser, buffer.data(), required, &required) != FALSE;
    CloseHandle(token);
    if (!queried) return false;
    const PSID user = reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid;
    if (user == nullptr || !IsValidSid(user)) return false;
    const DWORD length = GetLengthSid(user);
    try { sid->resize(length); }
    catch (...) { return false; }
    return CopySid(length, sid->data(), user) != FALSE;
}

bool section_name_to_ascii(const std::wstring &name, char *output,
                           size_t output_size)
{
    if (output == nullptr || output_size == 0 || name.empty() ||
        name.size() >= output_size) return false;
    for (size_t index = 0; index < name.size(); ++index) {
        if (name[index] > 0x7f) return false;
        output[index] = static_cast<char>(name[index]);
    }
    output[name.size()] = '\0';
    return fastfs_service_store_section_name_is_valid(output);
}

bool same_pin_lease(
    const fastfs::shared_content_store::PinLease &left,
    const fastfs::shared_content_store::PinLease &right)
{
    return left.state == right.state && left.service_epoch == right.service_epoch &&
        left.fencing_revision == right.fencing_revision &&
        fastfs_runtime_id_equal(&left.pin_id, &right.pin_id) &&
        fastfs_runtime_id_equal(&left.request_key.client_id,
                                &right.request_key.client_id) &&
        fastfs_runtime_id_equal(&left.request_key.request_id,
                                &right.request_key.request_id) &&
        fastfs_runtime_id_equal(&left.holder_id, &right.holder_id) &&
        fastfs_runtime_id_equal(&left.generation_id, &right.generation_id) &&
        left.descriptor == right.descriptor;
}

bool same_owner_pin_intent(
    const fastfs::shared_content_store::OwnerPinIntent &left,
    const fastfs::shared_content_store::OwnerPinIntent &right)
{
    return fastfs_runtime_id_equal(&left.client_id, &right.client_id) &&
        fastfs_runtime_id_equal(&left.view_id, &right.view_id) &&
        fastfs_runtime_id_equal(&left.pin_request_id, &right.pin_request_id) &&
        fastfs_runtime_id_equal(&left.unpin_request_id, &right.unpin_request_id) &&
        fastfs_runtime_id_equal(&left.holder_id, &right.holder_id) &&
        fastfs_runtime_id_equal(&left.generation_id, &right.generation_id) &&
        left.descriptor == right.descriptor &&
        left.worker_identity.matches(right.worker_identity);
}

fastfs::shared_content_store::OwnerPinPeerIdentity owner_pin_peer_identity(
    const PeerIdentity &peer)
{
    fastfs::shared_content_store::OwnerPinPeerIdentity stored;
    stored.user_sid = peer.user_sid;
    stored.logon_sid = peer.logon_sid;
    stored.logon_session_high = peer.logon_session.HighPart;
    stored.logon_session_low = peer.logon_session.LowPart;
    stored.session_id = peer.session_id;
    stored.integrity_rid = peer.integrity_rid;
    stored.process_id = peer.process_id;
    stored.process_creation_time = peer.process_creation_time;
    stored.image_path = peer.image_path;
    return stored;
}

void remember_error(std::atomic<DWORD> *target)
{
    if (target != nullptr) target->store(GetLastError());
}

bool wait_overlapped(HANDLE pipe,
                     HANDLE stop_event,
                     OVERLAPPED *overlapped,
                     DWORD *transferred)
{
    HANDLE events[2] = {stop_event, overlapped->hEvent};
    const DWORD wait_result = WaitForMultipleObjects(
        stop_event != nullptr ? 2 : 1,
        stop_event != nullptr ? events + 0 : events + 1,
        FALSE,
        INFINITE);
    if (stop_event != nullptr && wait_result == WAIT_OBJECT_0) {
        CancelIoEx(pipe, overlapped);
        WaitForSingleObject(overlapped->hEvent, INFINITE);
        return false;
    }
    if (wait_result != (stop_event != nullptr ? WAIT_OBJECT_0 + 1
                                               : WAIT_OBJECT_0)) {
        return false;
    }
    return GetOverlappedResult(pipe, overlapped, transferred, TRUE) != FALSE;
}

bool connect_overlapped(HANDLE pipe,
                        HANDLE stop_event,
                        HANDLE listener_ready_event)
{
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;

    OVERLAPPED overlapped{};
    overlapped.hEvent = event;
    BOOL connected = ConnectNamedPipe(pipe, &overlapped);
    if (connected != FALSE) {
        const bool ready = listener_ready_event != nullptr &&
            SetEvent(listener_ready_event) != FALSE;
        CloseHandle(event);
        return ready;
    }

    const DWORD detail = GetLastError();
    if (detail == ERROR_PIPE_CONNECTED) {
        const bool ready = listener_ready_event != nullptr &&
            SetEvent(listener_ready_event) != FALSE;
        CloseHandle(event);
        return ready;
    }
    if (detail != ERROR_IO_PENDING) {
        CloseHandle(event);
        return false;
    }

    if (listener_ready_event == nullptr ||
        SetEvent(listener_ready_event) == FALSE) {
        const DWORD ready_error = listener_ready_event == nullptr
            ? ERROR_INVALID_HANDLE : GetLastError();
        CancelIoEx(pipe, &overlapped);
        WaitForSingleObject(event, INFINITE);
        CloseHandle(event);
        SetLastError(ready_error);
        return false;
    }

    DWORD transferred = 0;
    const bool result = wait_overlapped(
        pipe, stop_event, &overlapped, &transferred);
    CloseHandle(event);
    return result;
}

uint32_t registration_role_for_message(uint32_t message_type)
{
    if (message_type == FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER) {
        return FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER;
    }
    if (message_type == FASTFS_SERVICE_MESSAGE_REGISTER_WORKER) {
        return FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
    }
    return 0;
}

bool registration_role_from_wire(uint32_t value, RegistrationRole *out)
{
    if (out == nullptr) return false;
    if (value == FASTFS_SERVICE_REGISTRATION_ROLE_MANAGER) {
        *out = RegistrationRole::Manager;
        return true;
    }
    if (value == FASTFS_SERVICE_REGISTRATION_ROLE_WORKER) {
        *out = RegistrationRole::Worker;
        return true;
    }
    return false;
}

bool active_worker_registration(
    HANDLE pipe,
    const PeerIdentity &initial_identity,
    const fastfs_runtime_id &client_id,
    const fastfs_runtime_id &registration_token,
    uint64_t service_epoch,
    ServiceSecurityRegistry *security_registry,
    RegistrationLease *out,
    HANDLE *authenticated_worker_process = nullptr)
{
    if (authenticated_worker_process != nullptr)
        *authenticated_worker_process = nullptr;
    if (security_registry == nullptr || out == nullptr ||
        service_epoch == 0) return false;
    *out = RegistrationLease{};
    PeerIdentity actual_identity;
    SecurityId stable_id;
    SecurityId token;
    HANDLE captured_process = nullptr;
    const bool identity_captured = authenticated_worker_process == nullptr
        ? capture_named_pipe_client_identity(pipe, &actual_identity)
        : capture_named_pipe_client_identity_and_process(
              pipe, &actual_identity, &captured_process);
    if (!identity_captured ||
        !identity_matches_exact_peer(initial_identity, actual_identity) ||
        !security_id_from_runtime_id(client_id, &stable_id) ||
        !security_id_from_runtime_id(registration_token, &token)) {
        if (captured_process != nullptr) CloseHandle(captured_process);
        return false;
    }
    RegistrationLease registration;
    registration.stable_id = stable_id;
    registration.registration_token = token;
    registration.role = RegistrationRole::Worker;
    registration.service_epoch = service_epoch;
    registration.peer = actual_identity;
    if (!security_registry->is_active(registration)) {
        if (captured_process != nullptr) CloseHandle(captured_process);
        return false;
    }
    *out = registration;
    if (authenticated_worker_process != nullptr)
        *authenticated_worker_process = captured_process;
    else if (captured_process != nullptr)
        CloseHandle(captured_process);
    return true;
}

bool active_budget_participant(
    HANDLE pipe,
    const PeerIdentity &initial_identity,
    const fastfs_service_budget_identity &identity,
    ServiceSecurityRegistry *security_registry,
    ParticipantLease *out)
{
    if (out == nullptr || security_registry == nullptr ||
        !fastfs_service_budget_identity_is_valid(&identity)) return false;
    RegistrationLease registration;
    if (!active_worker_registration(
            pipe,
            initial_identity,
            identity.client_id,
            identity.registration_token,
            identity.service_epoch,
            security_registry,
            &registration)) return false;
    out->participant_id = registration.stable_id;
    out->registration_token = registration.registration_token;
    out->role = registration.role;
    out->service_epoch = registration.service_epoch;
    out->peer = registration.peer;
    return out->is_valid();
}

/*
 * FA10A 的 Store wire 首先复用 Worker registration 的认证 proof。
 * cache_domain_id 只在 Store adapter 接线时绑定到认证用户；当前最小切片
 * 只建立 authenticated participant context，绝不据此授予对象操作权限。
 */
bool active_store_participant(
    HANDLE pipe,
    const PeerIdentity &initial_identity,
    const fastfs_service_store_identity &identity,
    ServiceSecurityRegistry *security_registry,
    ParticipantLease *out)
{
    if (out == nullptr || security_registry == nullptr ||
        !fastfs_service_store_identity_is_valid(&identity)) return false;
    RegistrationLease registration;
    if (!active_worker_registration(
            pipe,
            initial_identity,
            identity.client_id,
            identity.registration_token,
            identity.service_epoch,
            security_registry,
            &registration)) return false;
    out->participant_id = registration.stable_id;
    out->registration_token = registration.registration_token;
    out->role = registration.role;
    out->service_epoch = registration.service_epoch;
    out->peer = registration.peer;
    return out->is_valid();
}

bool active_manager_registration(
    HANDLE pipe,
    const PeerIdentity &initial_identity,
    const fastfs_manager_id &manager_id,
    uint64_t service_epoch,
    const fastfs_runtime_id &registration_token,
    ServiceSecurityRegistry *security_registry,
    HANDLE *caller_token,
    std::vector<uint8_t> *caller_sid = nullptr,
    PeerIdentity *verified_peer = nullptr)
{
    if (caller_sid != nullptr) caller_sid->clear();
    if (verified_peer != nullptr) *verified_peer = {};
    if (security_registry == nullptr || caller_token == nullptr ||
        service_epoch == 0) return false;
    *caller_token = nullptr;
    PeerIdentity actual_identity;
    SecurityId stable_id;
    SecurityId token;
    DWORD capture_error = ERROR_SUCCESS;
    if (!capture_named_pipe_client_identity_and_token(
            pipe, &actual_identity, caller_token, &capture_error, nullptr) ||
        !identity_matches_exact_peer(initial_identity, actual_identity) ||
        !security_id_from_runtime_id(manager_id, &stable_id) ||
        !security_id_from_runtime_id(registration_token, &token)) {
        if (*caller_token != nullptr) {
            CloseHandle(*caller_token);
            *caller_token = nullptr;
        }
        return false;
    }
    RegistrationLease registration;
    registration.stable_id = stable_id;
    registration.registration_token = token;
    registration.role = RegistrationRole::Manager;
    registration.service_epoch = service_epoch;
    registration.peer = actual_identity;
    if (!security_registry->is_active(registration)) {
        CloseHandle(*caller_token);
        *caller_token = nullptr;
        return false;
    }
    /* capture_named_pipe_client_identity_and_token 派生此 SID 自 pipe peer 的 TokenUser。 */
    if (verified_peer != nullptr) *verified_peer = actual_identity;
    if (caller_sid != nullptr) caller_sid->swap(actual_identity.user_sid);
    // Manager registration authenticates control-plane intent; it is not a
    // Worker ParticipantLease and must not authorize Worker-only resource APIs.
    return true;
}

bool utf8_string_to_wide(const std::string &input, std::wstring *output)
{
    if (output == nullptr || input.empty() || input.size() > 128 * 1024 ||
        input.find('\0') != std::string::npos || input.size() > INT_MAX)
        return false;
    const int count = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
        static_cast<int>(input.size()), nullptr, 0);
    if (count <= 0 || count > 32767) return false;
    try { output->resize(static_cast<size_t>(count)); }
    catch (...) { return false; }
    return MultiByteToWideChar(
               CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
               static_cast<int>(input.size()), output->data(), count) == count;
}

bool caller_can_open_path(HANDLE caller_token,
                          const std::wstring &path,
                          DWORD desired_access,
                          bool require_directory,
                          bool allow_file_or_directory,
                          bool allow_projfs_root = false,
                          bool allow_plain_reparse = false)
{
    if (caller_token == nullptr || path.size() < 3 || path.size() >= 32767 ||
        !((path[0] >= L'A' && path[0] <= L'Z') ||
          (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || (path[2] != L'\\' && path[2] != L'/'))
        return false;
    HANDLE object = CreateFileW(
        path.c_str(), desired_access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (object == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION information{};
    const bool queried = GetFileInformationByHandle(object, &information) != FALSE;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    const bool has_tag = GetFileInformationByHandleEx(
        object, FileAttributeTagInfo, &tag, sizeof(tag)) != FALSE;
    const bool is_reparse = queried &&
        (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    const bool accepted_projfs = allow_projfs_root && is_reparse &&
        fastfs::security::is_managed_mount_root_reparse_handle(object);
    const bool accepted_plain = allow_plain_reparse && has_tag && !accepted_projfs;
    CloseHandle(object);
    if (!queried || (is_reparse && !accepted_projfs && !accepted_plain))
        return false;
    const bool is_directory =
        (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return (require_directory ? is_directory
                              : (allow_file_or_directory || !is_directory));
}

bool manager_token_can_access_persistent_definition(
    HANDLE caller_token,
    const PersistentMountDefinition &definition,
    bool check_source,
    bool check_upper,
    bool readonly_control = false)
{
    if (caller_token == nullptr) return false;
    std::wstring source, mount_point, upper;
    if ((check_source && !definition.shared_base_section &&
         !utf8_string_to_wide(definition.source, &source)) ||
        !utf8_string_to_wide(definition.mount_point, &mount_point)) return false;
    if (check_upper && !definition.upper_path.empty() &&
        !utf8_string_to_wide(definition.upper_path, &upper)) return false;

    HANDLE prior_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior_token)) {
        CloseHandle(prior_token);
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN ||
        !ImpersonateLoggedOnUser(caller_token)) return false;

    constexpr DWORD directory_write = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
        FILE_READ_ATTRIBUTES | READ_CONTROL;
    const auto &mount_policy = fastfs::security::mount_audit_policy();
    // 源根 reparse：shared_base_section 永远不允许；其余按机器级三态。
    // 只在 warn/ignore 下放行，并把结果写进服务诊断日志，绝不静默。
    const bool source_allow_reparse = !definition.shared_base_section &&
        mount_policy.reparse != fastfs::security::ReparsePolicy::kFail;
    if (source_allow_reparse) {
        const bool source_was_reparse =
            (GetFileAttributesW(source.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if (source_was_reparse) {
            fastfs::security::report_policy_event(mount_policy.reparse,
                "persistent definition source is a reparse point; "
                "admission follows the machine-level policy (not a shared base section)");
        }
    }
    const bool source_ok = !check_source || definition.shared_base_section ||
        caller_can_open_path(caller_token, source, FILE_GENERIC_READ,
                             false, true, false, source_allow_reparse);
    // 只读数据访问与挂载控制分开：已有根要求原生 ACL 管理权；新根的
    // 放置权来自父目录创建子目录权限，不要求未来只读根具有数据写权限。
    bool mount_ok = false;
    if (readonly_control && (definition.flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
        (definition.flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) == 0) {
        mount_ok = caller_can_open_path(caller_token, mount_point,
            FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC, true, false, true);
        const DWORD mount_error = GetLastError();
        if (!mount_ok && (mount_error == ERROR_FILE_NOT_FOUND ||
                          mount_error == ERROR_PATH_NOT_FOUND)) {
            std::wstring parent;
            mount_ok = fastfs::security::readonly_mount_parent(mount_point, &parent) &&
                caller_can_open_path(caller_token, parent,
                    FILE_ADD_SUBDIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
                    true, false);
        }
    } else {
        mount_ok = caller_can_open_path(
            caller_token, mount_point, directory_write, true, false);
    }
    const bool upper_ok = !check_upper || upper.empty() || caller_can_open_path(
        caller_token, upper, directory_write | FILE_LIST_DIRECTORY, true, false);
    if (RevertToSelf() == FALSE) {
        // Never let a failed revert carry a user's identity into later requests.
        std::terminate();
    }
    return source_ok && mount_ok && upper_ok;
}

bool decode_utf8_source_path(const std::vector<uint8_t> &payload,
                             const fastfs_wire_span &span,
                             std::wstring *output)
{
    if (output == nullptr || span.size == 0 ||
        span.size > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
        return false;
    }
    const uint8_t *bytes = fastfs_wire_span_data(
        payload.data(), payload.size(), &span);
    if (bytes == nullptr) return false;
    const int byte_count = static_cast<int>(span.size);
    const int character_count = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS,
        reinterpret_cast<const char *>(bytes), byte_count, nullptr, 0);
    if (character_count <= 0 || character_count > 32767) return false;
    try {
        output->resize(static_cast<size_t>(character_count));
    } catch (...) {
        return false;
    }
    return MultiByteToWideChar(
               CP_UTF8, MB_ERR_INVALID_CHARS,
               reinterpret_cast<const char *>(bytes), byte_count,
               output->data(), character_count) == character_count;
}

bool open_verified_shared_view_root(HANDLE caller_token,
                                    const std::wstring &path,
                                    HANDLE *output)
{
    if (output != nullptr) *output = INVALID_HANDLE_VALUE;
    if (output == nullptr || caller_token == nullptr ||
        caller_token == INVALID_HANDLE_VALUE || path.size() < 3 ||
        path.size() >= 32767 ||
        !((path[0] >= L'A' && path[0] <= L'Z') ||
          (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || (path[2] != L'\\' && path[2] != L'/')) {
        return false;
    }

    HANDLE prior_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &prior_token)) {
        CloseHandle(prior_token);
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN ||
        !ImpersonateLoggedOnUser(caller_token)) {
        return false;
    }

    HANDLE directory = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    bool valid = false;
    if (directory != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION information{};
        valid = GetFileInformationByHandle(directory, &information) != FALSE &&
            (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
            (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
            information.dwVolumeSerialNumber != 0 &&
            (information.nFileIndexHigh != 0 || information.nFileIndexLow != 0);
    }
    if (RevertToSelf() == FALSE) {
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
        std::terminate();
    }
    if (!valid) {
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
        return false;
    }
    *output = directory;
    return true;
}

bool random_runtime_id(fastfs_runtime_id *output)
{
    if (output == nullptr) return false;
    fastfs_runtime_id_init(output);
    return BCryptGenRandom(nullptr, output->bytes,
                           static_cast<ULONG>(sizeof(output->bytes)),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(output);
}

bool decode_store_build_key(
    const std::vector<uint8_t> &payload,
    const fastfs_wire_span &span,
    const fastfs_service_store_identity &identity,
    fastfs::shared_content_store::BuildKey *output,
    fastfs_status_t *status)
{
    if (output == nullptr || status == nullptr) return false;
    const uint8_t *bytes = fastfs_wire_span_data(
        payload.data(), payload.size(), &span);
    if (bytes == nullptr ||
        !fastfs::shared_content_store::decode_build_key(
            bytes, static_cast<size_t>(span.size), output, nullptr)) {
        *status = FASTFS_STATUS_PROTOCOL;
        return false;
    }
    if (!fastfs_runtime_id_equal(&output->cache_domain_id,
                                 &identity.cache_domain_id)) {
        *status = FASTFS_STATUS_ACCESS_DENIED;
        return false;
    }
    return true;
}

bool decode_store_maintenance_descriptors(
    const std::vector<uint8_t> &payload,
    const fastfs_wire_span &array_span,
    const fastfs_service_store_identity &identity,
    std::vector<fastfs::shared_content_store::ObjectDescriptor> *output,
    fastfs_status_t *status)
{
    if (output == nullptr || status == nullptr ||
        !fastfs_service_store_maintenance_array_is_valid(
            &array_span, payload.size()) ||
        array_span.offset > SIZE_MAX || array_span.size > SIZE_MAX ||
        array_span.size % sizeof(fastfs_service_store_maintenance_descriptor) != 0) {
        if (status != nullptr) *status = FASTFS_STATUS_PROTOCOL;
        return false;
    }
    output->clear();
    const size_t count = static_cast<size_t>(
        array_span.size / sizeof(fastfs_service_store_maintenance_descriptor));
    try {
        output->reserve(count);
    } catch (...) {
        *status = FASTFS_STATUS_OUT_OF_MEMORY;
        return false;
    }
    const size_t begin = static_cast<size_t>(array_span.offset);
    for (size_t index = 0; index != count; ++index) {
        fastfs_service_store_maintenance_descriptor entry;
        std::memcpy(&entry,
                    payload.data() + begin +
                        index * sizeof(entry),
                    sizeof(entry));
        if (!fastfs_service_store_maintenance_descriptor_is_valid(
                &entry, payload.size())) {
            *status = FASTFS_STATUS_PROTOCOL;
            return false;
        }
        const uint64_t array_end = array_span.offset + array_span.size;
        if (entry.descriptor.offset < array_end) {
            *status = FASTFS_STATUS_PROTOCOL;
            return false;
        }
        const uint8_t *bytes = fastfs_wire_span_data(
            payload.data(), payload.size(), &entry.descriptor);
        fastfs::shared_content_store::ObjectDescriptor descriptor;
        std::vector<uint8_t> canonical;
        if (bytes == nullptr ||
            !fastfs::shared_content_store::decode_object_descriptor(
                bytes, static_cast<size_t>(entry.descriptor.size),
                &descriptor, nullptr) ||
            !fastfs::shared_content_store::encode_object_descriptor(
                descriptor, &canonical, nullptr) ||
            canonical.size() != entry.descriptor.size ||
            std::memcmp(canonical.data(), bytes, canonical.size()) != 0) {
            *status = FASTFS_STATUS_PROTOCOL;
            return false;
        }
        if (!fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                     &identity.cache_domain_id)) {
            *status = FASTFS_STATUS_ACCESS_DENIED;
            return false;
        }
        output->push_back(std::move(descriptor));
    }
    return true;
}

bool decode_store_maintenance_report_entries(
    const std::vector<uint8_t> &payload,
    const fastfs_wire_span &array_span,
    const fastfs_service_store_identity &identity,
    std::vector<fastfs::shared_content_store::MaintenanceReportEntry> *output,
    fastfs_status_t *status)
{
    if (output == nullptr || status == nullptr ||
        !fastfs_wire_span_is_valid(&array_span, payload.size()) ||
        array_span.offset > SIZE_MAX || array_span.size > SIZE_MAX ||
        array_span.size % sizeof(fastfs_service_store_maintenance_report_entry) != 0 ||
        array_span.size / sizeof(fastfs_service_store_maintenance_report_entry) >
            FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS) {
        if (status != nullptr) *status = FASTFS_STATUS_PROTOCOL;
        return false;
    }
    output->clear();
    const size_t count = static_cast<size_t>(
        array_span.size / sizeof(fastfs_service_store_maintenance_report_entry));
    try {
        output->reserve(count);
    } catch (...) {
        *status = FASTFS_STATUS_OUT_OF_MEMORY;
        return false;
    }
    const size_t begin = static_cast<size_t>(array_span.offset);
    for (size_t index = 0; index != count; ++index) {
        fastfs_service_store_maintenance_report_entry entry;
        std::memcpy(&entry,
                    payload.data() + begin +
                        index * sizeof(entry),
                    sizeof(entry));
        if (!fastfs_service_store_maintenance_report_entry_is_valid(
                &entry, payload.size())) {
            *status = FASTFS_STATUS_PROTOCOL;
            return false;
        }
        const uint64_t array_end = array_span.offset + array_span.size;
        if (entry.descriptor.offset < array_end) {
            *status = FASTFS_STATUS_PROTOCOL;
            return false;
        }
        const uint8_t *bytes = fastfs_wire_span_data(
            payload.data(), payload.size(), &entry.descriptor);
        fastfs::shared_content_store::ObjectDescriptor descriptor;
        std::vector<uint8_t> canonical;
        if (bytes == nullptr ||
            !fastfs::shared_content_store::decode_object_descriptor(
                bytes, static_cast<size_t>(entry.descriptor.size),
                &descriptor, nullptr) ||
            !fastfs::shared_content_store::encode_object_descriptor(
                descriptor, &canonical, nullptr) ||
            canonical.size() != entry.descriptor.size ||
            std::memcmp(canonical.data(), bytes, canonical.size()) != 0) {
            *status = FASTFS_STATUS_PROTOCOL;
            return false;
        }
        if (!fastfs_runtime_id_equal(&descriptor.cache_domain_id,
                                     &identity.cache_domain_id)) {
            *status = FASTFS_STATUS_ACCESS_DENIED;
            return false;
        }
        fastfs::shared_content_store::MaintenanceReportEntry decoded;
        decoded.descriptor = std::move(descriptor);
        decoded.disposition = entry.disposition ==
                FASTFS_SERVICE_STORE_MAINTENANCE_REMOVED
            ? fastfs::shared_content_store::MaintenanceDisposition::Removed
            : fastfs::shared_content_store::MaintenanceDisposition::Deferred;
        output->push_back(std::move(decoded));
    }
    return true;
}

bool append_store_maintenance_descriptors(
    const std::vector<fastfs::shared_content_store::ObjectDescriptor> &descriptors,
    size_t header_size,
    fastfs_wire_span *span,
    std::vector<uint8_t> *payload)
{
    if (span == nullptr || payload == nullptr ||
        descriptors.size() > FASTFS_SERVICE_STORE_MAX_MAINTENANCE_ITEMS ||
        header_size > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    if (descriptors.empty()) {
        fastfs_wire_span_init(span, header_size, 0);
        return true;
    }
    const size_t begin = payload->size();
    const size_t entries_size = descriptors.size() *
        sizeof(fastfs_service_store_maintenance_descriptor);
    if (begin > FASTFS_SERVICE_MAX_PAYLOAD ||
        entries_size > FASTFS_SERVICE_MAX_PAYLOAD - begin) return false;
    try {
        payload->resize(begin + entries_size);
    } catch (...) {
        return false;
    }
    for (size_t index = 0; index != descriptors.size(); ++index) {
        fastfs_service_store_maintenance_descriptor entry;
        fastfs_service_store_maintenance_descriptor_init(&entry);
        std::memcpy(payload->data() + begin + index * sizeof(entry),
                    &entry, sizeof(entry));
    }
    for (size_t index = 0; index != descriptors.size(); ++index) {
        std::vector<uint8_t> encoded;
        if (!fastfs::shared_content_store::encode_object_descriptor(
                descriptors[index], &encoded, nullptr) || encoded.empty() ||
            encoded.size() > FASTFS_SERVICE_STORE_MAX_CANONICAL_BYTES ||
            payload->size() > FASTFS_SERVICE_MAX_PAYLOAD - encoded.size()) {
            return false;
        }
        const uint64_t descriptor_offset = payload->size();
        try {
            payload->insert(payload->end(), encoded.begin(), encoded.end());
        } catch (...) {
            return false;
        }
        fastfs_service_store_maintenance_descriptor entry;
        fastfs_service_store_maintenance_descriptor_init(&entry);
        fastfs_wire_span_init(&entry.descriptor,
                              descriptor_offset, encoded.size());
        std::memcpy(payload->data() + begin + index * sizeof(entry),
                    &entry, sizeof(entry));
    }
    fastfs_wire_span_init(span, begin, entries_size);
    return true;
}

bool authorize_store_domain(
    const fastfs_service_store_identity &identity,
    const PeerIdentity &peer,
    StoreDomainRegistry *registry,
    bool allow_bind)
{
    if (registry == nullptr) return false;
    SecurityId cache_domain_id{};
    if (!security_id_from_runtime_id(identity.cache_domain_id,
                                     &cache_domain_id)) {
        return false;
    }
    return registry->bind_or_authorize(
        cache_domain_id, peer, allow_bind, nullptr);
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
/*
 * machine shared view 不复用旧的 per-user StoreDomainBinding。该 ledger 的
 * 首绑语义必须保持不变；隔离 shared seam 只能以已 Active 的 .fmg、当前
 * Worker registration、durable operation/plan、caller Token 下的 mount-root
 * identity 和精确 descriptor 作为一次性 claim proof。
 *
 * 成功时 caller_token 由调用方负责 CloseHandle；失败时本函数自行关闭它。
 * 该入口故意只编译到 test Store hook，固定 Service 不获得这条旁路。
 */
bool authorize_machine_shared_store_view(
    const std::wstring &pipe_name,
    HANDLE pipe,
    const PeerIdentity &initial_identity,
    const fastfs_service_store_identity &identity,
    const PeerIdentity &peer,
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &generation_id,
    const fastfs_runtime_id &holder_id,
    const fastfs_runtime_id &pin_request_id,
    const fastfs_runtime_id &unpin_request_id,
    const fastfs::shared_content_store::ObjectDescriptor &descriptor,
    PersistentMountOperationJournal *operation_journal,
    MachineSharedGrantRegistry *grant_registry,
    HANDLE *caller_token,
    std::string *error,
    bool allow_revoking_for_existing_owner)
{
    if (caller_token != nullptr) *caller_token = nullptr;
    if (caller_token == nullptr || operation_journal == nullptr ||
        grant_registry == nullptr || pipe == nullptr ||
        !fastfs_service_store_identity_is_valid(&identity) ||
        !peer.is_valid() || !fastfs_runtime_id_is_valid(&view_id) ||
        fastfs_runtime_id_is_zero(&view_id) ||
        !fastfs_runtime_id_is_valid(&generation_id) ||
        fastfs_runtime_id_is_zero(&generation_id) ||
        !descriptor.valid(error)) {
        return false;
    }
    const std::wstring prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (pipe_name.size() <= prefix.size() ||
        pipe_name.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }

    HANDLE captured_token = nullptr;
    PeerIdentity captured_identity;
    DWORD capture_error = ERROR_SUCCESS;
    if (!capture_named_pipe_client_identity_and_token(
            pipe, &captured_identity, &captured_token, &capture_error,
            nullptr) ||
        !identity_matches_exact_peer(initial_identity, captured_identity) ||
        !identity_matches_exact_peer(peer, captured_identity)) {
        if (captured_token != nullptr) CloseHandle(captured_token);
        return false;
    }

    PersistentMountOperationRecord operation;
    if (operation_journal->lookup_active_by_worker(
            identity.client_id, &operation, error) !=
            PersistentMountOperationJournalResult::Found) {
        CloseHandle(captured_token);
        return false;
    }
    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t plan_status = FASTFS_STATUS_INTERNAL;
    if (!build_persistent_mount_worker_plan(
            operation, &plan, &plan_status, error) ||
        plan_status != FASTFS_STATUS_OK) {
        CloseHandle(captured_token);
        return false;
    }

    std::vector<uint8_t> canonical_descriptor;
    if (!fastfs::shared_content_store::encode_object_descriptor(
            descriptor, &canonical_descriptor, error) ||
        canonical_descriptor != plan.shared_object_descriptor) {
        CloseHandle(captured_token);
        return false;
    }

    std::vector<MachineSharedGrantV1> grants;
    if (!grant_registry->load_all(&grants, error)) {
        CloseHandle(captured_token);
        return false;
    }
    const MachineSharedGrantV1 *candidate = nullptr;
    for (const MachineSharedGrantV1 &grant : grants) {
        const bool claimable_state = grant.state == MachineSharedGrantState::Active ||
            (allow_revoking_for_existing_owner &&
             grant.state == MachineSharedGrantState::Revoking);
        if (!claimable_state ||
            !fastfs_runtime_id_equal(&grant.view_id, &view_id) ||
            !fastfs_runtime_id_equal(&grant.generation_id, &generation_id) ||
            !fastfs_runtime_id_equal(&grant.cache_domain_id,
                                     &identity.cache_domain_id) ||
            grant.canonical_object_descriptor != canonical_descriptor) {
            continue;
        }
        if (candidate != nullptr) {
            CloseHandle(captured_token);
            return false;
        }
        candidate = &grant;
    }
    if (candidate == nullptr) {
        CloseHandle(captured_token);
        return false;
    }

    fastfs::shared_content_store::OwnerPinIntent intent;
    intent.client_id = identity.client_id;
    intent.view_id = plan.shared_view_id;
    intent.pin_request_id = pin_request_id;
    intent.unpin_request_id = unpin_request_id;
    intent.holder_id = holder_id;
    intent.generation_id = plan.shared_generation_id;
    intent.descriptor = descriptor;
    if (fastfs_runtime_id_is_zero(&intent.pin_request_id))
        intent.pin_request_id = plan.shared_pin_request_id;
    if (fastfs_runtime_id_is_zero(&intent.unpin_request_id))
        intent.unpin_request_id = plan.shared_unpin_request_id;
    if (fastfs_runtime_id_is_zero(&intent.holder_id))
        intent.holder_id = plan.mount_id;
    const auto expected_worker = owner_pin_peer_identity(peer);
    intent.worker_identity = expected_worker;

    MachineSharedGrantV1 matched_grant;
    if (validate_machine_shared_view_claim(
            *grant_registry, candidate->grant_id, candidate->revision,
            captured_token, operation, plan, intent, expected_worker,
            &matched_grant, error, allow_revoking_for_existing_owner) !=
                FASTFS_STATUS_OK) {
        CloseHandle(captured_token);
        return false;
    }
    *caller_token = captured_token;
    if (error != nullptr) error->clear();
    return true;
}
#endif

fastfs::shared_content_store::BuilderLease store_builder_lease_from_wire(
    const fastfs_service_store_builder_lease &wire)
{
    fastfs::shared_content_store::BuilderLease lease;
    lease.lease_id = wire.lease_id;
    lease.reservation_id = wire.reservation_id;
    lease.request_key.client_id = wire.request_key.client_id;
    lease.request_key.request_id = wire.request_key.request_id;
    lease.service_epoch = wire.service_epoch;
    lease.deadline_unix_ms = wire.deadline_unix_ms;
    lease.fencing_revision = wire.fencing_revision;
    return lease;
}

void store_builder_lease_to_wire(
    const fastfs::shared_content_store::BuilderLease &lease,
    fastfs_service_store_builder_lease *output)
{
    if (output == nullptr) return;
    fastfs_service_store_builder_lease_init(output);
    output->lease_id = lease.lease_id;
    output->reservation_id = lease.reservation_id;
    output->request_key.client_id = lease.request_key.client_id;
    output->request_key.request_id = lease.request_key.request_id;
    output->service_epoch = lease.service_epoch;
    output->deadline_unix_ms = lease.deadline_unix_ms;
    output->fencing_revision = lease.fencing_revision;
}

void store_pin_lease_to_wire(
    const fastfs::shared_content_store::PinLease &lease,
    fastfs_service_store_pin_reply *output)
{
    if (output == nullptr) return;
    output->service_epoch = lease.service_epoch;
    output->fencing_revision = lease.fencing_revision;
    output->pin_id = lease.pin_id;
    output->holder_id = lease.holder_id;
    output->generation_id = lease.generation_id;
    output->state = static_cast<uint32_t>(lease.state);
}

bool resource_category_from_wire(uint32_t value, ResourceCategory *out)
{
    if (out == nullptr || value < FASTFS_BUDGET_CATEGORY_DECODER ||
        value > FASTFS_BUDGET_CATEGORY_TRANSIENT) return false;
    *out = static_cast<ResourceCategory>(value);
    return true;
}

uint64_t current_unix_ms()
{
    FILETIME file_time{};
    GetSystemTimeAsFileTime(&file_time);
    ULARGE_INTEGER value{};
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    constexpr uint64_t k_windows_epoch_ms = UINT64_C(11644473600000);
    const uint64_t milliseconds = value.QuadPart / UINT64_C(10000);
    return milliseconds > k_windows_epoch_ms
        ? milliseconds - k_windows_epoch_ms
        : 0;
}

bool fill_budget_reservation_reply(
    const ReservationView &reservation,
    fastfs_service_budget_reservation_reply *out)
{
    if (out == nullptr ||
        !runtime_id_from_security_id(reservation.participant_id,
                                     &out->participant_id) ||
        !runtime_id_from_security_id(reservation.reservation_id,
                                     &out->reservation_id) ||
        !runtime_id_from_security_id(reservation.request_key.client_id,
                                     &out->request_key.client_id) ||
        !runtime_id_from_security_id(reservation.request_key.request_id,
                                     &out->request_key.request_id)) {
        return false;
    }
    out->request_key.struct_size = (uint32_t)sizeof(out->request_key);
    out->request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    out->client_id = out->participant_id;
    out->service_epoch = reservation.service_epoch;
    out->category = static_cast<uint32_t>(reservation.category);
    out->state = static_cast<uint32_t>(reservation.state);
    out->recovery_pending = reservation.recovery_pending ? 1u : 0u;
    out->requested_bytes = reservation.requested_bytes;
    out->granted_bytes = reservation.granted_bytes;
    out->committed_bytes = reservation.committed_bytes;
    out->lease_deadline_unix_ms = reservation.lease_deadline_unix_ms;
    out->build_key = reservation.build_key;
    return true;
}

fastfs_status_t acquire_generation_authority(
    ServiceGenerationAuthorityRegistry *authority_registry,
    const std::wstring &recovery_directory,
    const fastfs_service_generation_acquire_request &request,
    fastfs_service_generation_lease_reply *reply)
{
    if (authority_registry == nullptr || reply == nullptr ||
        !authority_registry->ready() ||
        authority_registry->service_epoch() != request.service_epoch) {
        return FASTFS_STATUS_ACCESS_DENIED;
    }
    const GenerationAuthorityKey key{request.mount_id, request.view_id};
    GenerationAuthorityManifest current;
    if (!authority_registry->current_manifest(key, &current)) {
        if (recovery_directory.empty()) return FASTFS_STATUS_IO;
        GenerationAuthorityManifest initial;
        initial.mount_id = request.mount_id;
        initial.view_id = request.view_id;
        initial.current_generation_id = request.generation_id;
        initial.revision = 1;
        initial.service_epoch = request.service_epoch;
        initial.state = GenerationAuthorityState::Active;
        std::memcpy(initial.artifact_digest.data(),
                    request.artifact_digest,
                    initial.artifact_digest.size());
        if (!make_generation_authority_owner_lease_id(
                &initial.owner_lease_id)) {
            return FASTFS_STATUS_INTERNAL;
        }
        std::wstring path;
        std::string error;
        if (!generation_authority_record_path(
                recovery_directory, key, &path, &error) ||
            !authority_registry->commit_persisted_current(
                path, initial, 0, request.service_epoch, &error) ||
            !authority_registry->current_manifest(key, &current)) {
            return FASTFS_STATUS_IO;
        }
    }
    if (current.state != GenerationAuthorityState::Active ||
        current.service_epoch != request.service_epoch ||
        !fastfs_runtime_id_equal(&current.current_generation_id,
                                 &request.generation_id) ||
        std::memcmp(current.artifact_digest.data(),
                    request.artifact_digest,
                    current.artifact_digest.size()) != 0) {
        return FASTFS_STATUS_ACCESS_DENIED;
    }

    GenerationAuthorityLease lease;
    std::string error;
    if (!authority_registry->acquire_current_lease(key, &lease, &error)) {
        return FASTFS_STATUS_ACCESS_DENIED;
    }
    reply->service_epoch = lease.service_epoch;
    reply->fencing_revision = lease.fencing_revision;
    reply->client_id = request.client_id;
    reply->mount_id = lease.mount_id;
    reply->view_id = lease.view_id;
    reply->generation_id = lease.generation_id;
    reply->generation_lease_id = lease.lease_id;
    return FASTFS_STATUS_OK;
}

fastfs_runtime_capabilities_t mask_pipe_server_capabilities(
    const std::wstring &pipe_name,
    fastfs_runtime_capabilities_t capabilities) noexcept
{
    fastfs_runtime_capabilities_t allowed = FASTFS_SERVICE_SUPPORTED_CAPABILITIES;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    const std::wstring test_prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (pipe_name.size() > test_prefix.size() &&
        pipe_name.compare(0, test_prefix.size(), test_prefix) == 0 &&
        (capabilities & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1) != 0) {
        allowed |= (FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
                    FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
                    FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1);
    }
#else
    (void)pipe_name;
#endif
    return capabilities & allowed;
}

struct BoundRequestKeyLess final {
    bool operator()(const fastfs_request_key &a, const fastfs_request_key &b) const noexcept
    {
        const int client_cmp = std::memcmp(a.client_id.bytes, b.client_id.bytes, sizeof(a.client_id.bytes));
        if (client_cmp != 0) return client_cmp < 0;
        return std::memcmp(a.request_id.bytes, b.request_id.bytes, sizeof(a.request_id.bytes)) < 0;
    }
};

struct ObservedProcessHandle final {
    HANDLE value = nullptr;
    bool owned = false;

    ObservedProcessHandle() noexcept = default;
    ~ObservedProcessHandle() { close(); }
    ObservedProcessHandle(const ObservedProcessHandle &) = delete;
    ObservedProcessHandle &operator=(const ObservedProcessHandle &) = delete;
    ObservedProcessHandle(ObservedProcessHandle &&other) noexcept
        : value(other.value), owned(other.owned)
    {
        other.value = nullptr;
        other.owned = false;
    }
    ObservedProcessHandle &operator=(ObservedProcessHandle &&other) noexcept
    {
        if (this != &other) {
            close();
            value = other.value;
            owned = other.owned;
            other.value = nullptr;
            other.owned = false;
        }
        return *this;
    }
    void close() noexcept
    {
        if (owned && value != nullptr && value != INVALID_HANDLE_VALUE) {
            CloseHandle(value);
        }
        value = nullptr;
        owned = false;
    }
};

bool duplicate_observed_worker_handle(HANDLE src, ObservedProcessHandle *out) noexcept
{
    if (out == nullptr) return false;
    out->close();
    if (src == nullptr) {
        return true;
    }
    if (src == GetCurrentProcess()) {
        // 保留伪句柄哨兵（与 INVALID_HANDLE_VALUE 同值），供下游拒绝为 IDENTITY_MISMATCH。
        out->value = src;
        out->owned = false;
        return true;
    }
    HANDLE dup = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &dup,
                         PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0) ||
        dup == nullptr) {
        return false;
    }
    out->value = dup;
    out->owned = true;
    return true;
}

struct BoundLaunchSessionEntry final {
    std::shared_ptr<BoundWorkerLaunchSession> session;
    ObservedProcessHandle observed_worker_process;
};

bool request_keys_equal(const fastfs_request_key &a, const fastfs_request_key &b) noexcept
{
    return std::memcmp(a.client_id.bytes, b.client_id.bytes, sizeof(a.client_id.bytes)) == 0 &&
           std::memcmp(a.request_id.bytes, b.request_id.bytes, sizeof(a.request_id.bytes)) == 0;
}

bool v1_conflicts_with_bound_target(
    const PersistentMountOperationJournal *journal,
    const PersistentMountCatalog *catalog,
    const fastfs_request_key &request_key,
    const fastfs_mount_id &mount_id,
    fastfs_status_t *out_status)
{
    if (journal != nullptr) {
        std::vector<PersistentMountOperationRecord> records;
        std::string err;
        if (!journal->load_all(&records, &err)) {
            if (out_status != nullptr) *out_status = FASTFS_STATUS_IO;
            return true;
        }
        for (const auto &rec : records) {
            if (request_keys_equal(rec.request_key, request_key)) {
                if (out_status != nullptr) *out_status = FASTFS_STATUS_ALREADY_EXISTS;
                return true;
            }
            const bool active = rec.phase != PersistentMountOperationPhase::Cancelled &&
                                rec.phase != PersistentMountOperationPhase::Removed;
            if (active && fastfs_runtime_id_equal(&rec.target_definition.mount_id, &mount_id)) {
                if (out_status != nullptr) *out_status = FASTFS_STATUS_ALREADY_EXISTS;
                return true;
            }
        }
    }
    if (catalog != nullptr) {
        std::vector<PersistentMountDefinition> defs;
        std::string err;
        if (!catalog->load_all(&defs, &err)) {
            if (out_status != nullptr) *out_status = FASTFS_STATUS_IO;
            return true;
        }
        for (const auto &def : defs) {
            if (fastfs_runtime_id_equal(&def.mount_id, &mount_id)) {
                if (out_status != nullptr) *out_status = FASTFS_STATUS_ALREADY_EXISTS;
                return true;
            }
        }
    }
    return false;
}

bool bound_conflicts_with_v1_target(
    const BoundMountOperationCoordinator *coordinator,
    const fastfs_request_key *request_key,
    const fastfs_mount_id &mount_id)
{
    if (coordinator == nullptr) return false;
    // BoundMountOperationCoordinator 保守保留所有曾受理键与 mount_id 直到协同器销毁，避免与 v1 复用冲突。
    const auto snapshot = coordinator->table_snapshot();
    for (const auto &item : snapshot) {
        const auto *bound = std::get_if<BoundMountOperation>(&item);
        if (bound == nullptr) continue;
        if (request_key != nullptr &&
            request_keys_equal(bound->operation.request_key, *request_key)) {
            return true;
        }
        const bool active = bound->operation.phase != PersistentMountOperationPhase::Cancelled &&
                            bound->operation.phase != PersistentMountOperationPhase::Removed;
        if (active &&
            fastfs_runtime_id_equal(&bound->operation.target_definition.mount_id, &mount_id)) {
            return true;
        }
    }
    return false;
}

std::vector<uint8_t> encode_bound_submit_error_reply(fastfs_status_t st)
{
    fastfs_service_bound_mount_operation_reply err_reply{};
    fastfs_service_bound_mount_operation_reply_init(&err_reply);
    err_reply.status = st;
    std::vector<uint8_t> bytes;
    (void)encode_bound_mount_operation_reply(err_reply, &bytes, {true});
    return bytes;
}

std::vector<uint8_t> encode_carrier_facts_error_reply(fastfs_status_t st)
{
    fastfs_service_carrier_user_facts_reply err_reply{};
    fastfs_service_carrier_user_facts_reply_init(&err_reply);
    err_reply.status = st;
    std::vector<uint8_t> bytes;
    (void)encode_carrier_user_facts_reply(err_reply, {}, {}, &bytes, {true});
    return bytes;
}

std::vector<uint8_t> encode_bound_lifecycle_error_reply(fastfs_status_t st)
{
    fastfs_service_bound_mount_operation_lifecycle_reply err_reply{};
    fastfs_service_bound_mount_operation_lifecycle_reply_init(&err_reply);
    err_reply.status = st;
    std::vector<uint8_t> bytes;
    (void)encode_bound_mount_operation_lifecycle_reply(err_reply, &bytes, {true});
    return bytes;
}

std::vector<uint8_t> encode_bound_terminal_error_reply(fastfs_status_t st)
{
    fastfs_service_bound_mount_operation_terminal_reply err_reply{};
    fastfs_service_bound_mount_operation_terminal_reply_init(&err_reply);
    err_reply.status = st;
    std::vector<uint8_t> bytes;
    (void)encode_bound_mount_operation_terminal_reply(err_reply, &bytes, {true});
    return bytes;
}

} // namespace

struct ServicePipeServer::BoundRoutesState final {
    // 严格声明序（按逆序析构）：lifecycle -> sessions -> coordinator。
    bool configured = false;
    bool production_mode = false;
    bool temporary_only = false;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    std::wstring carrier_fixture_root;
    const SourceReadFixtureRoot *source_root = nullptr;
    std::wstring source_leaf;
#endif
    std::unique_ptr<BoundMountOperationCoordinator> coordinator;
    mutable std::mutex sessions_mutex;
    std::map<fastfs_request_key, BoundLaunchSessionEntry, BoundRequestKeyLess> sessions;
    std::unique_ptr<BoundMountOperationLifecycleCoordinator> lifecycle;
    std::function<void(const fastfs_request_key &)> on_bound_submit_accepted;
    std::function<void(const fastfs_request_key &)> on_bound_remove_requested;
    std::function<void(const std::string &)> on_diag_log;
};

ServicePipeServer::ServicePipeServer(ServiceLifecycle &lifecycle,
                                     const std::wstring &pipe_name,
                                     fastfs_runtime_capabilities_t capabilities)
    : lifecycle_(lifecycle),
      pipe_name_(pipe_name.empty() ? FASTFS_SERVICE_PIPE_NAME : pipe_name),
      capabilities_(mask_pipe_server_capabilities(pipe_name_, capabilities)),
      security_registry_(std::make_shared<ServiceSecurityRegistry>()),
      store_authority_(security_registry_->service_epoch())
{
}

bool ServicePipeServer::set_resource_limit(ResourceCategory category,
                                           uint64_t soft_bytes,
                                           uint64_t hard_bytes)
{
    if (running_.load()) return false;
    return resource_coordinator_.set_limit(category, soft_bytes, hard_bytes);
}

bool ServicePipeServer::load_resource_configuration(
    const std::wstring &path,
    bool *present,
    std::string *error)
{
    if (running_.load()) return false;
    return resource_coordinator_.load_resource_budget_configuration(
        path, present, error);
}

bool ServicePipeServer::load_resource_ledger(const std::wstring &path,
                                            std::string *error)
{
    if (running_.load() || security_registry_->service_epoch() == 0) {
        return false;
    }
    return resource_coordinator_.load_persistent_ledger(
        path, security_registry_->service_epoch(), error);
}

bool ServicePipeServer::flush_resource_ledger(std::string *error) const
{
    return resource_coordinator_.flush_persistent_ledger(error);
}

bool ServicePipeServer::load_store_ledger(const std::wstring &path,
                                          std::string *error)
{
    if (running_.load() || security_registry_->service_epoch() == 0) {
        return false;
    }
    return store_authority_.load_persistent_ledger(
        path, security_registry_->service_epoch(), error);
}

bool ServicePipeServer::flush_store_ledger(std::string *error) const
{
    return store_authority_.flush_persistent_ledger(error);
}

bool ServicePipeServer::load_store_domain_ledger(const std::wstring &path,
                                                 std::string *error)
{
    if (running_.load()) return false;
    return store_domain_registry_.load_persistent_ledger(path, error);
}

bool ServicePipeServer::flush_store_domain_ledger(std::string *error) const
{
    return store_domain_registry_.flush_persistent_ledger(error);
}

bool ServicePipeServer::configure_test_machine_store_parent(
    const std::wstring &parent, std::string *error)
{
    const std::wstring test_prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (running_.load() || pipe_name_.size() <= test_prefix.size() ||
        pipe_name_.compare(0, test_prefix.size(), test_prefix) != 0 ||
        test_machine_store_root_ || test_machine_store_) {
        if (error != nullptr)
            *error = "machine Store injection is restricted to an isolated test pipe before start";
        return false;
    }
    std::vector<uint8_t> broker_sid;
    if (!current_process_user_sid(&broker_sid)) {
        if (error != nullptr)
            *error = "cannot capture an unimpersonated test Service user SID";
        return false;
    }
    if (IsWellKnownSid(broker_sid.data(), WinLocalServiceSid)) {
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
        DWORD sid_error = ERROR_SUCCESS;
        if (!capture_test_scm_service_sid(&broker_sid, &sid_error)) {
            if (error != nullptr)
                *error = "LocalService test Service token lacks its enabled owner Service SID";
            append_test_registration_trace(
                "SHARE37_SERVICE_TOKEN_LOCAL_SERVICE=1 SERVICE_SID_VALIDATION=FAIL");
            return false;
        }
        append_test_registration_trace(
            "SHARE37_SERVICE_TOKEN_LOCAL_SERVICE=1 SERVICE_SID_ENABLED_OWNER=1");
#else
        if (error != nullptr)
            *error = "LocalService cannot broker the isolated machine Store without its unique Service SID";
        return false;
#endif
    }
    std::shared_ptr<fastfs::shared_content_store::MachineStoreRoot> root;
    try { root = std::make_shared<fastfs::shared_content_store::MachineStoreRoot>(); }
    catch (...) {
        if (error != nullptr) *error = "cannot allocate isolated machine Store root";
        return false;
    }
    if (!fastfs::shared_content_store::open_machine_store_root(
            parent, broker_sid.data(), root.get(), error)) return false;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::unique_ptr<fastfs::shared_content_store::Store> store =
        fastfs::shared_content_store::Store::open(
            root->path, root->domain_id, &status, error);
    if (!store || status != FASTFS_STATUS_OK) {
        if (error != nullptr && error->empty())
            *error = "cannot open isolated machine Store domain";
        return false;
    }
    test_machine_store_root_ = std::move(root);
    test_machine_store_ = std::move(store);
    if (error != nullptr) error->clear();
    return true;
}

bool ServicePipeServer::configure_test_global_section_handoff(
    std::string *error)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    const std::wstring test_prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (running_.load() || pipe_name_.size() <= test_prefix.size() ||
        pipe_name_.compare(0, test_prefix.size(), test_prefix) != 0 ||
        !test_machine_store_root_ || !test_machine_store_ ||
        !test_machine_store_root_->validated()) {
        if (error != nullptr)
            *error = "Global test section requires a stopped isolated test pipe and validated test Store";
        return false;
    }
    test_global_section_handoff_ = true;
    if (error != nullptr) error->clear();
    return true;
#else
    if (error != nullptr)
        *error = "Global test section handoff is disabled in the production Service build";
    return false;
#endif
}

void ServicePipeServer::fence_resource_control() noexcept
{
    resource_coordinator_.set_control_available(false);
}

void ServicePipeServer::bind_generation_authority(
    ServiceGenerationAuthorityRegistry *registry,
    const std::wstring &recovery_directory)
{
    std::lock_guard<std::mutex> lock(handles_mutex_);
    if (running_.load()) return;
    authority_registry_ = registry;
    authority_recovery_directory_ = recovery_directory;
}

void ServicePipeServer::bind_persistent_mount_catalog(
    PersistentMountCatalog *catalog)
{
    if (running_.load()) return;
    persistent_mount_catalog_ = catalog;
    machine_shared_grant_registry_.reset();
    if (catalog != nullptr) {
        try {
            machine_shared_grant_registry_ =
                std::make_unique<MachineSharedGrantRegistry>(*catalog);
        } catch (...) {
            /* prepare/import 将在 registry 不可用时 fail closed；catalog
             * 本身的持久生命周期不因这个尚未公开的隔离 seam 被放宽。 */
            machine_shared_grant_registry_.reset();
        }
    }
}

void ServicePipeServer::bind_persistent_mount_operation_journal(
    PersistentMountOperationJournal *journal)
{
    if (running_.load()) return;
    persistent_mount_operation_journal_ = journal;
    if (journal != nullptr)
        persistent_mount_recovery_ready_.store(false);
}

void ServicePipeServer::bind_persistent_mount_operation_host(
    ServiceHost *host)
{
    if (running_.load()) return;
    persistent_mount_operation_host_ = host;
}

void ServicePipeServer::set_persistent_mount_recovery_ready(
    bool ready) noexcept
{
    persistent_mount_recovery_ready_.store(ready);
}

fastfs_status_t ServicePipeServer::reserve_worker_launch_queue_slot(
    ServiceWorkerLaunchQueue::Reservation *reservation)
{
    if (reservation == nullptr || !running_.load() ||
        lifecycle_.state() != LifecycleState::Running ||
        !security_registry_->ready()) {
        return FASTFS_STATUS_BUSY;
    }
    return worker_launch_queue_.reserve(reservation);
}

void ServicePipeServer::request_worker_launch_queue_stop() noexcept
{
    worker_launch_queue_.request_stop();
}

bool ServicePipeServer::admit_service_owned_worker_process(
    const fastfs_worker_id &worker_id,
    HANDLE suspended_process,
    const PeerIdentity &expected_identity,
    DWORD *error)
{
    if (error != nullptr) *error = ERROR_ACCESS_DENIED;
    SecurityId stable_id{};
    if (!running_.load() || lifecycle_.state() != LifecycleState::Running ||
        suspended_process == nullptr || suspended_process == INVALID_HANDLE_VALUE ||
        !fastfs_runtime_id_is_valid(&worker_id) ||
        fastfs_runtime_id_is_zero(&worker_id) ||
        !expected_identity.is_valid() ||
        expected_identity.process_id == GetCurrentProcessId() ||
        !security_id_from_runtime_id(worker_id, &stable_id)) {
        return false;
    }
    PeerIdentity captured_identity;
    if (!capture_process_identity_from_handle(
            suspended_process, &captured_identity) ||
        !identity_matches_exact_peer(expected_identity, captured_identity)) {
        if (error != nullptr) *error =
            GetLastError() == ERROR_SUCCESS ? ERROR_ACCESS_DENIED : GetLastError();
        return false;
    }
    const DWORD wait = WaitForSingleObject(suspended_process, 0);
    if (wait != WAIT_TIMEOUT) {
        if (error != nullptr) *error = wait == WAIT_FAILED
            ? GetLastError() : ERROR_PROCESS_ABORTED;
        return false;
    }
    if (!security_registry_->admit_service_owned_worker(
            stable_id, captured_identity)) {
        return false;
    }
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool ServicePipeServer::rollback_service_owned_worker_process_admission(
    const fastfs_worker_id &worker_id,
    const PeerIdentity &expected_identity)
{
    SecurityId stable_id{};
    return fastfs_runtime_id_is_valid(&worker_id) &&
        !fastfs_runtime_id_is_zero(&worker_id) &&
        expected_identity.is_valid() &&
        security_id_from_runtime_id(worker_id, &stable_id) &&
        security_registry_->rollback_service_owned_worker_admission(
            stable_id, expected_identity);
}

bool ServicePipeServer::is_service_owned_worker_registered(
    const fastfs_worker_id &worker_id,
    const PeerIdentity &expected_identity,
    uint64_t expected_service_epoch) const
{
    SecurityId stable_id{};
    return running_.load() &&
        lifecycle_.state() == LifecycleState::Running &&
        expected_service_epoch != 0 &&
        expected_service_epoch == security_registry_->service_epoch() &&
        fastfs_runtime_id_is_valid(&worker_id) &&
        !fastfs_runtime_id_is_zero(&worker_id) &&
        expected_identity.is_valid() &&
        security_id_from_runtime_id(worker_id, &stable_id) &&
        security_registry_->is_service_owned_worker_registered(
            stable_id, expected_identity, expected_service_epoch);
}

bool ServicePipeServer::is_service_owned_worker_registration_active(
    const RegistrationLease &registration) const
{
    return running_.load() &&
        lifecycle_.state() == LifecycleState::Running &&
        registration.is_valid() &&
        registration.role == RegistrationRole::Worker &&
        registration.service_epoch != 0 &&
        security_registry_->is_service_owned_worker_registration_active(
            registration);
}

bool ServicePipeServer::service_owned_worker_absent_in_current_epoch(
    const fastfs_worker_id &worker_id, uint64_t expected_epoch) const
{
    SecurityId stable_id{};
    ServiceOwnedWorkerRegistrationSnapshot snapshot;
    return running_.load() && lifecycle_.state() == LifecycleState::Running &&
        expected_epoch != 0 && expected_epoch == security_registry_->service_epoch() &&
        security_id_from_runtime_id(worker_id, &stable_id) &&
        security_registry_->query_service_owned_worker_registration(stable_id, &snapshot) &&
        snapshot.service_epoch == expected_epoch && snapshot.service_owned_mode &&
        !snapshot.admission_present && !snapshot.registration_record_present;
}

bool ServicePipeServer::is_service_owned_worker_registration_active_for_launch_commit(
    const RegistrationLease &registration,
    DWORD *error) const
{
    if (error != nullptr) *error = ERROR_ACCESS_DENIED;
    const LifecycleState state = lifecycle_.state();
    if (state != LifecycleState::Running &&
        state != LifecycleState::Draining) {
        if (error != nullptr) *error = ERROR_INVALID_STATE;
        return false;
    }
    /* request_stop 使 listener loop 停止 accept 并清 running_，但 queue
     * 会 join 当前 Accepted task 后才调用 stop()。此处只验证既有 exact
     * registration，不创建 admission 或处理新 wire 请求。 */
    if (state == LifecycleState::Running && !running_.load()) {
        if (error != nullptr) *error = ERROR_SERVICE_NOT_ACTIVE;
        return false;
    }
    if (!registration.is_valid() ||
        registration.role != RegistrationRole::Worker ||
        registration.service_epoch == 0) {
        if (error != nullptr) *error = ERROR_INVALID_DATA;
        return false;
    }
    if (registration.service_epoch != security_registry_->service_epoch()) {
        if (error != nullptr) *error = ERROR_REVISION_MISMATCH;
        return false;
    }
    if (!security_registry_->is_service_owned_worker_registration_active(
            registration)) return false;
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;
}

bool ServicePipeServer::deactivate_service_owned_worker_participant(
    const RegistrationLease &registration,
    std::string *error)
{
    if (error != nullptr) error->clear();
    const LifecycleState state = lifecycle_.state();
    if (!running_.load() ||
        (state != LifecycleState::Running &&
         state != LifecycleState::Draining)) {
        if (error != nullptr)
            *error = "Service participant bridge is unavailable or stopping";
        return false;
    }
    if (!registration.is_valid() ||
        registration.role != RegistrationRole::Worker ||
        registration.service_epoch == 0 ||
        registration.service_epoch != security_registry_->service_epoch()) {
        if (error != nullptr)
            *error = "participant registration is not a current Worker lease";
        return false;
    }
    /* 先由同一 Service security registry 验证 exact token/peer/admission，
     * 再让 coordinator 撤销 participant；不接受 caller 自带的 participant。 */
    if (!security_registry_->is_service_owned_worker_registration_active(
            registration)) {
        if (error != nullptr)
            *error = "participant registration proof is not active";
        return false;
    }
    if (!resource_coordinator_.deactivate_participant(registration)) {
        if (error != nullptr)
            *error = "resource participant is absent or does not match registration";
        return false;
    }
    return true;
}

bool ServicePipeServer::clear_service_owned_worker_registration_after_exit(
    const RegistrationLease &registration,
    std::string *error)
{
    if (error != nullptr) error->clear();
    const LifecycleState state = lifecycle_.state();
    if (!running_.load() ||
        (state != LifecycleState::Running &&
         state != LifecycleState::Draining)) {
        if (error != nullptr)
            *error = "Service registration bridge is unavailable or stopping";
        return false;
    }
    if (!registration.is_valid() ||
        registration.role != RegistrationRole::Worker ||
        registration.service_epoch == 0 ||
        registration.service_epoch != security_registry_->service_epoch()) {
        if (error != nullptr)
            *error = "registration is not a current Worker lease";
        return false;
    }
    /* security registry 自己处理 active -> terminal 和精确重试幂等；这里
     * 不先调用 active-check，否则第二次终态清理会被错误地拒绝。 */
    if (!security_registry_->clear_service_owned_worker_registration_after_exit(
            registration)) {
        if (error != nullptr)
            *error = "registration terminal clear proof did not match";
        return false;
    }
    return true;
}

bool ServicePipeServer::clear_failed_service_owned_worker_after_exit(
    const fastfs_worker_id &worker_id, const PeerIdentity &exact_peer,
    uint64_t expected_epoch, std::string *error)
{
    if (error != nullptr) error->clear();
    if (!running_.load() || lifecycle_.state() != LifecycleState::Running ||
        expected_epoch == 0 || expected_epoch != security_registry_->service_epoch() ||
        !exact_peer.is_valid()) return false;
    if (service_owned_worker_absent_in_current_epoch(worker_id, expected_epoch)) return true;
    SecurityId stable_id{};
    RegistrationLease registration;
    if (!security_id_from_runtime_id(worker_id, &stable_id)) return false;
    if (security_registry_->copy_service_owned_worker_registration_for_exit(
            stable_id, exact_peer, expected_epoch, &registration) &&
        (!deactivate_service_owned_worker_participant(registration, error) ||
         !clear_service_owned_worker_registration_after_exit(registration, error))) return false;
    // active lease 复制失败时 rollback 仍拒绝 active/不同 peer；pending/inactive 可收尾。
    return rollback_service_owned_worker_process_admission(worker_id, exact_peer) &&
        service_owned_worker_absent_in_current_epoch(worker_id, expected_epoch);
}

bool ServicePipeServer::bind_machine_store_owner_proof_root(
    std::shared_ptr<const fastfs::shared_content_store::MachineStoreRoot> root)
{
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    (void)root;
    return false;
#else
    if (running_.load() || pipe_name_ != FASTFS_SERVICE_PIPE_NAME || !root ||
        !root->validated() || machine_store_owner_proof_root_ ||
        test_machine_store_root_ || test_machine_store_) {
        return false;
    }
    machine_store_owner_proof_root_ = std::move(root);
    return true;
#endif
}

bool ServicePipeServer::query_machine_store_owner_release_proof(
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &client_id,
    const fastfs_runtime_id &generation_id,
    const fastfs::shared_content_store::OwnerPinPeerIdentity &expected_worker,
    fastfs::shared_content_store::OwnerPinReleaseProofState *proof_state,
    fastfs::shared_content_store::OwnerPinRecord *record,
    std::string *error) const
{
    if (!running_.load() || !machine_store_owner_proof_root_) {
        if (error != nullptr)
            *error = "production machine owner proof provider is unavailable";
        return false;
    }
    return fastfs::shared_content_store::query_owner_pin_release_proof(
        machine_store_owner_proof_root_, store_authority_, view_id, client_id,
        generation_id, expected_worker, proof_state, record, error);
}

bool ServicePipeServer::complete_machine_store_owner_release_journal(
    const fastfs_runtime_id &view_id,
    const fastfs_runtime_id &client_id,
    const fastfs_runtime_id &generation_id,
    const fastfs::shared_content_store::OwnerPinPeerIdentity &expected_worker,
    fastfs::shared_content_store::OwnerPinReleaseProofState *proof_state,
    fastfs::shared_content_store::OwnerPinRecord *record,
    std::string *error) const
{
    if (!running_.load() || !machine_store_owner_proof_root_) {
        if (proof_state != nullptr)
            *proof_state = fastfs::shared_content_store::
                OwnerPinReleaseProofState::Unproven;
        if (record != nullptr)
            *record = fastfs::shared_content_store::OwnerPinRecord{};
        if (error != nullptr)
            *error = "production machine owner journal provider is unavailable";
        return false;
    }
    return fastfs::shared_content_store::
        complete_owner_pin_release_journal_from_store_proof(
            machine_store_owner_proof_root_, store_authority_, view_id,
            client_id, generation_id, expected_worker, proof_state, record,
            error);
}

bool ServicePipeServer::release_machine_store_owner_pin_after_verified_worker_exit(
    HANDLE original_worker_process,
    const fastfs::shared_content_store::OwnerPinIntent &expected_intent,
    fastfs::shared_content_store::OwnerPinReleaseProofState *proof_state,
    fastfs::shared_content_store::OwnerPinRecord *record,
    std::string *error)
{
    using fastfs::shared_content_store::MachineStoreRoot;
    using fastfs::shared_content_store::OwnerPinRecord;
    using fastfs::shared_content_store::OwnerPinReleaseProofState;

    if (proof_state != nullptr)
        *proof_state = OwnerPinReleaseProofState::Unproven;
    if (record != nullptr) *record = OwnerPinRecord{};

    std::shared_ptr<const MachineStoreRoot> trusted_root;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
    const std::wstring test_prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (pipe_name_.size() > test_prefix.size() &&
        pipe_name_.compare(0, test_prefix.size(), test_prefix) == 0 &&
        test_machine_store_root_ && test_machine_store_root_->validated()) {
        trusted_root = test_machine_store_root_;
    }
#else
    if (pipe_name_ == FASTFS_SERVICE_PIPE_NAME &&
        machine_store_owner_proof_root_ &&
        machine_store_owner_proof_root_->validated()) {
        trusted_root = machine_store_owner_proof_root_;
    }
#endif

    HANDLE service_stop = lifecycle_.stop_event();
    const bool stopping = service_stop == nullptr ||
        WaitForSingleObject(service_stop, 0) != WAIT_TIMEOUT ||
        lifecycle_.state() != LifecycleState::Running;
    if (!running_.load() || stopping || !trusted_root || proof_state == nullptr) {
        if (error != nullptr)
            *error = "verified-exit owner release provider is unavailable or stopping";
        return false;
    }

    /* 所有身份/进程退出及账本交叉核验由窄 helper 再次执行；根和 authority
     * 均来自 Service 自身，不接受 pipe caller 或 coordinator 提供路径/Store。 */
    return fastfs::shared_content_store::
        release_owner_pin_after_verified_worker_exit(
            std::move(trusted_root), store_authority_, original_worker_process,
            expected_intent, proof_state, record, error);
}

bool ServicePipeServer::revoke_machine_shared_grant_for_removal(
    const PersistentMountOperationRecord &operation,
    std::string *error)
{
    if (error != nullptr) error->clear();
    /* Legacy shared operations did not carry an admission grant.  Their
     * existing OwnerPin-only removal contract remains unchanged. */
    if (fastfs_runtime_id_is_zero(&operation.shared_grant_id) &&
        operation.shared_grant_revision == 0) return true;
    if (fastfs_runtime_id_is_zero(&operation.shared_grant_id) ||
        operation.shared_grant_revision == 0 ||
        machine_shared_grant_registry_ == nullptr) {
        if (error != nullptr)
            *error = "shared REMOVE lacks a bound grant registry entry";
        return false;
    }

    MachineSharedGrantV1 grant;
    std::string lookup_error;
    if (!machine_shared_grant_registry_->find_by_id(
            operation.shared_grant_id, &grant, &lookup_error) ||
        !shared_grant_matches_removal_operation(grant, operation)) {
        if (error != nullptr)
            *error = lookup_error.empty()
                ? "shared REMOVE grant does not match the durable operation"
                : lookup_error;
        return false;
    }
    const uint64_t prepared_rev = operation.shared_grant_revision;
    if (prepared_rev > UINT64_MAX - 2) {
        if (error != nullptr)
            *error = "shared REMOVE grant revision would overflow";
        return false;
    }
    const uint64_t active_rev = prepared_rev + 1;
    const uint64_t revoking_rev = prepared_rev + 2;
    if (grant.state == MachineSharedGrantState::Revoking) {
        if (grant.revision != revoking_rev) {
            if (error != nullptr)
                *error = "shared REMOVE grant Revoking revision is not exact";
            return false;
        }
        return true;
    }
    if (grant.state != MachineSharedGrantState::Active ||
        grant.revision != active_rev) {
        if (error != nullptr)
            *error = "shared REMOVE grant is not the expected Active revision";
        return false;
    }

    MachineSharedGrantV1 revoking = grant;
    revoking.state = MachineSharedGrantState::Revoking;
    uint64_t published_revision = 0;
    const fastfs_status_t status = machine_shared_grant_registry_->save_next_revision(
        revoking, active_rev, &published_revision, error);
    return status == FASTFS_STATUS_OK && published_revision == revoking_rev;
}

bool ServicePipeServer::remove_machine_shared_grant_after_owner_fence(
    const PersistentMountOperationRecord &operation,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (fastfs_runtime_id_is_zero(&operation.shared_grant_id) &&
        operation.shared_grant_revision == 0) return true;
    if (fastfs_runtime_id_is_zero(&operation.shared_grant_id) ||
        operation.shared_grant_revision == 0 ||
        machine_shared_grant_registry_ == nullptr) {
        if (error != nullptr)
            *error = "shared REMOVE finalization lacks a bound grant registry entry";
        return false;
    }

    MachineSharedGrantV1 grant;
    std::string lookup_error;
    if (!machine_shared_grant_registry_->find_by_id(
            operation.shared_grant_id, &grant, &lookup_error)) {
        /* Deleting the grant is deliberately after the OwnerPin fence.  A
         * retry that observes the already-deleted record is therefore an
         * idempotent confirmation, not a new authorization decision. */
        if (lookup_error == "machine shared grant was not found") return true;
        if (error != nullptr) *error = lookup_error;
        return false;
    }
    if (!shared_grant_matches_removal_operation(grant, operation) ||
        grant.state != MachineSharedGrantState::Revoking ||
        operation.shared_grant_revision > UINT64_MAX - 2 ||
        grant.revision != operation.shared_grant_revision + 2) {
        if (error != nullptr)
            *error = "shared REMOVE final grant fence is not exact Revoking";
        return false;
    }
    const fastfs_status_t status = machine_shared_grant_registry_->remove(
        grant.grant_id, grant.revision, error);
    return status == FASTFS_STATUS_OK || status == FASTFS_STATUS_NOT_FOUND;
}

bool ServicePipeServer::restore_persistent_worker_modes()
{
    std::vector<PersistentMountDefinition> definitions;
    std::vector<PersistentMountOperationRecord> operations;
    std::string recovery_error;
    if (persistent_mount_catalog_ != nullptr &&
        !persistent_mount_catalog_->load_all(&definitions, &recovery_error)) {
        last_error_.store(ERROR_INVALID_DATA);
        return false;
    }
    if (persistent_mount_operation_journal_ != nullptr &&
        !persistent_mount_operation_journal_->load_all(
            &operations, &recovery_error)) {
        last_error_.store(ERROR_INVALID_DATA);
        return false;
    }

    const auto restore_mode = [this](const fastfs_mount_id &mount_id) {
        fastfs_worker_id worker_id{};
        SecurityId worker_stable_id{};
        return persistent_mount_worker_id(mount_id, &worker_id) &&
            security_id_from_runtime_id(worker_id, &worker_stable_id) &&
            security_registry_->restore_service_owned_worker_mode(
                worker_stable_id);
    };
    for (const PersistentMountDefinition &definition : definitions) {
        if (!restore_mode(definition.mount_id)) {
            last_error_.store(ERROR_INVALID_DATA);
            return false;
        }
    }
    /*
     * An operation can durably identify a Worker before its target catalog
     * definition is published. Fence those stable IDs before opening the
     * public pipe too; otherwise an ordinary Worker could claim the ID in the
     * startup window and make exact Service-owned recovery impossible.
     * Duplicate IDs across catalog and journal are intentionally idempotent.
     */
    for (const PersistentMountOperationRecord &operation : operations) {
        if (!restore_mode(operation.target_definition.mount_id)) {
            last_error_.store(ERROR_INVALID_DATA);
            return false;
        }
    }
    return true;
}

ServicePipeServer::~ServicePipeServer()
{
    stop();
    if (listener_ready_event_ != nullptr) {
        CloseHandle(listener_ready_event_);
        listener_ready_event_ = nullptr;
    }
}

bool ServicePipeServer::enable_production_bound_temporary_routes(
    const BoundTemporaryRoutesConfig &config,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (running_.load() || (bound_routes_ && bound_routes_->configured)) {
        if (error != nullptr) *error = "bound routes require !running and single pre-start configuration";
        return false;
    }
    if (pipe_name_ != FASTFS_SERVICE_PIPE_NAME || carrier_fixture_) {
        if (error != nullptr) *error = "production bound Temporary routes require fixed production pipe";
        return false;
    }
    if (!carrier_bootstrap_) {
        auto bootstrap = std::make_unique<security::CarrierBootstrapNative>();
        std::string bootstrap_err;
        if (!bootstrap->open_service(&bootstrap_err)) {
            if (error != nullptr) {
                *error = bootstrap_err.empty()
                             ? "CarrierBootstrapNative::open_service failed"
                             : bootstrap_err;
            }
            return false;
        }
        carrier_bootstrap_ = std::move(bootstrap);
    }
    auto state = std::make_unique<BoundRoutesState>();
    state->production_mode = true;
    state->temporary_only = true;
    state->coordinator = std::make_unique<BoundMountOperationCoordinator>(
        security_registry_, BoundMountOperationCoordinatorOptions{true});
    state->lifecycle = std::make_unique<BoundMountOperationLifecycleCoordinator>(
        security_registry_, state->coordinator.get(), BoundMountOperationLifecycleOptions{true});
    state->on_bound_submit_accepted = config.on_bound_submit_accepted;
    state->on_bound_remove_requested = config.on_bound_remove_requested;
    state->on_diag_log = config.on_diag_log;
    state->configured = true;
    bound_routes_ = std::move(state);
    capabilities_ |= (FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1 |
                      FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 |
                      FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1 |
                      FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1);
    return true;
}

bool ServicePipeServer::bound_temporary_routes_active() const noexcept
{
    return bound_routes_ && bound_routes_->configured &&
           bound_routes_->temporary_only &&
           bound_routes_->coordinator && bound_routes_->lifecycle;
}

bool ServicePipeServer::lookup_bound_operation(
    const fastfs_request_key &request_key,
    BoundMountOperation *out,
    std::string *error) const
{
    if (error != nullptr) error->clear();
    if (out == nullptr) {
        if (error != nullptr) *error = "bound operation output is null";
        return false;
    }
    if (!bound_routes_ || !bound_routes_->configured ||
        !bound_routes_->coordinator) {
        if (error != nullptr) *error = "bound routes not configured";
        return false;
    }
    const auto snapshot = bound_routes_->coordinator->table_snapshot();
    for (const auto &item : snapshot) {
        const auto *bound = std::get_if<BoundMountOperation>(&item);
        if (bound != nullptr &&
            request_keys_equal(bound->operation.request_key, request_key)) {
            *out = *bound;
            return true;
        }
    }
    if (error != nullptr) *error = "bound operation not found for request_key";
    return false;
}

bool ServicePipeServer::prepare_bound_worker_launch_session(
    const fastfs_request_key &request_key,
    const PeerIdentity &worker_peer,
    HANDLE observed_worker_process,
    std::vector<uint8_t> *canonical_plan_bytes_out,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (canonical_plan_bytes_out != nullptr) canonical_plan_bytes_out->clear();
    if (!bound_routes_ || !bound_routes_->configured ||
        !bound_routes_->coordinator) {
        if (error != nullptr) *error = "bound routes not configured";
        return false;
    }
    BoundMountOperation matched;
    if (!lookup_bound_operation(request_key, &matched, error)) {
        return false;
    }
    ObservedProcessHandle duplicated_observed;
    if (!duplicate_observed_worker_handle(
            observed_worker_process, &duplicated_observed)) {
        if (error != nullptr) *error = "invalid observed_worker_process handle";
        return false;
    }
    BoundWorkerLaunchFailure launch_failure{};
    auto session = BoundWorkerLaunchSession::create(
        security_registry_, bound_routes_->coordinator.get(), matched,
        worker_peer, {true}, &launch_failure);
    if (!session) {
        if (error != nullptr) {
            *error = launch_failure.detail.empty()
                         ? launch_failure.stage
                         : launch_failure.detail;
        }
        return false;
    }
    const std::vector<uint8_t> plan_bytes = session->canonical_plan_bytes();
    std::shared_ptr<BoundWorkerLaunchSession> shared_session(std::move(session));
    {
        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
        if (bound_routes_->sessions.find(request_key) !=
            bound_routes_->sessions.end()) {
            if (error != nullptr) {
                *error = "bound launch session already prepared for key";
            }
            return false;
        }
        BoundLaunchSessionEntry entry;
        entry.session = std::move(shared_session);
        entry.observed_worker_process = std::move(duplicated_observed);
        bound_routes_->sessions.emplace(request_key, std::move(entry));
    }
    if (canonical_plan_bytes_out != nullptr) {
        *canonical_plan_bytes_out = plan_bytes;
    }
    return true;
}

bool ServicePipeServer::commit_bound_worker_ready(
    const fastfs_request_key &request_key,
    const PeerIdentity &worker_peer,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (!bound_routes_ || !bound_routes_->configured ||
        !bound_routes_->lifecycle) {
        if (error != nullptr) {
            *error = "bound routes not configured with lifecycle coordinator";
        }
        return false;
    }
    std::shared_ptr<BoundWorkerLaunchSession> session;
    {
        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
        auto it = bound_routes_->sessions.find(request_key);
        if (it == bound_routes_->sessions.end() || !it->second.session) {
            if (error != nullptr) *error = "prepared bound launch session not found";
            return false;
        }
        session = it->second.session;
    }
    if (!bound_routes_->lifecycle->attach_launch_session(
            request_key, session.get(), worker_peer, error)) {
        return false;
    }
    return bound_routes_->lifecycle->mark_worker_ready(request_key, error);
}

bool ServicePipeServer::mark_bound_worker_failed(
    const fastfs_request_key &request_key,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (!bound_routes_ || !bound_routes_->configured ||
        !bound_routes_->lifecycle) {
        if (error != nullptr) {
            *error = "bound routes not configured with lifecycle coordinator";
        }
        return false;
    }
    const bool marked = bound_routes_->lifecycle->mark_worker_failed(request_key, error);
    std::shared_ptr<BoundWorkerLaunchSession> session;
    {
        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
        auto it = bound_routes_->sessions.find(request_key);
        if (it != bound_routes_->sessions.end()) {
            session = it->second.session;
            bound_routes_->sessions.erase(it);
        }
    }
    if (session) session->invalidate();
    return marked;
}

bool ServicePipeServer::rollback_bound_worker_launch_session(
    const fastfs_request_key &request_key,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (!bound_routes_ || !bound_routes_->configured) {
        if (error != nullptr) *error = "bound routes not configured";
        return false;
    }
    std::shared_ptr<BoundWorkerLaunchSession> session;
    {
        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
        auto it = bound_routes_->sessions.find(request_key);
        if (it == bound_routes_->sessions.end()) {
            return true;
        }
        session = it->second.session;
        bound_routes_->sessions.erase(it);
    }
    if (session) session->invalidate();
    return true;
}

bool ServicePipeServer::invalidate_bound_worker_launch_session(
    const fastfs_request_key &request_key,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (!bound_routes_ || !bound_routes_->configured) {
        if (error != nullptr) *error = "bound routes not configured";
        return false;
    }
    std::shared_ptr<BoundWorkerLaunchSession> session;
    {
        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
        auto it = bound_routes_->sessions.find(request_key);
        if (it == bound_routes_->sessions.end() || !it->second.session) {
            if (error != nullptr) *error = "bound launch session not found";
            return false;
        }
        session = it->second.session;
    }
    session->invalidate();
    return true;
}

bool ServicePipeServer::is_bound_admission_live(
    const fastfs_request_key &request_key,
    std::string *error) const
{
    if (error != nullptr) error->clear();
    if (!bound_routes_ || !bound_routes_->configured ||
        !bound_routes_->coordinator) {
        if (error != nullptr) *error = "bound routes not configured";
        return false;
    }
    BoundAdmissionContextFailure adm_fail;
    const bool live = bound_routes_->coordinator->is_admission_context_live(
        request_key, &adm_fail);
    if (!live && error != nullptr && adm_fail.stage != nullptr) {
        *error = adm_fail.stage;
    }
    return live;
}

std::vector<fastfs_request_key> ServicePipeServer::list_live_bound_operation_keys() const
{
    std::vector<fastfs_request_key> keys;
    if (!bound_routes_ || !bound_routes_->configured ||
        !bound_routes_->coordinator) {
        return keys;
    }
    const auto snapshot = bound_routes_->coordinator->table_snapshot();
    for (const auto &item : snapshot) {
        const auto *bound = std::get_if<BoundMountOperation>(&item);
        if (bound == nullptr) continue;
        const auto ph = bound->operation.phase;
        if (ph != PersistentMountOperationPhase::Cancelled &&
            ph != PersistentMountOperationPhase::Removed) {
            keys.push_back(bound->operation.request_key);
        }
    }
    return keys;
}

#if defined(FASTFS_TEST_STORE_PATH_HOOK)
bool ServicePipeServer::configure_test_carrier_fixture(const std::wstring &root, std::string *error)
{
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    const std::wstring prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (running_.load() || carrier_bootstrap_ || pipe_name_.size() <= prefix.size() ||
        pipe_name_.compare(0, prefix.size(), prefix) || !(capabilities_ & FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1)) {
        if (error) *error = "carrier fixture requires explicit test capability/pipe before start";
        return false;
    }
    auto bootstrap = std::make_unique<security::CarrierBootstrapNative>();
    if (!bootstrap->open_fixture(root, error)) return false;
    carrier_bootstrap_ = std::move(bootstrap); carrier_fixture_ = true; return true;
#else
    if (error) *error = "carrier Fixture adapter is not compiled";
    return false;
#endif
}

bool ServicePipeServer::configure_test_bound_mount_routes(
    const TestBoundMountRoutesConfig &config,
    std::string *error)
{
    if (error != nullptr) error->clear();
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    const std::wstring prefix = FASTFS_SERVICE_TEST_PIPE_PREFIX;
    if (running_.load() || (bound_routes_ && bound_routes_->configured)) {
        if (error != nullptr) *error = "bound routes require !running and single pre-start configuration";
        return false;
    }
    if (pipe_name_.size() <= prefix.size() ||
        pipe_name_.compare(0, prefix.size(), prefix) != 0) {
        if (error != nullptr) *error = "bound routes require isolated FastFS.Test. pipe prefix";
        return false;
    }
    const bool has_bit37 = (capabilities_ & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1) != 0;
    const bool has_bit38 = (capabilities_ & FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1) != 0;
    const bool has_bit39 = (capabilities_ & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1) != 0;
    if (!has_bit37) {
        if (error != nullptr) *error = "bound routes require FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1 (bit 37)";
        return false;
    }
    if (config.carrier_fixture_root.empty() ||
        (!config.allow_arbitrary_source &&
         (config.source_root == nullptr || config.source_leaf.empty())) ||
        (config.allow_arbitrary_source &&
         ((config.source_root == nullptr) != config.source_leaf.empty()))) {
        if (error != nullptr) {
            *error = config.allow_arbitrary_source
                         ? "bound routes require fixture root and matched source_root/source_leaf"
                         : "bound routes require non-empty fixture root, source_root, and source_leaf";
        }
        return false;
    }
    if ((capabilities_ & FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1) != 0 &&
        !carrier_fixture_ &&
        !configure_test_carrier_fixture(config.carrier_fixture_root, error)) {
        return false;
    }
    auto state = std::make_unique<BoundRoutesState>();
    state->temporary_only = config.temporary_only;
    state->carrier_fixture_root = config.carrier_fixture_root;
    state->source_root = config.source_root;
    state->source_leaf = config.source_leaf;
    state->coordinator = std::make_unique<BoundMountOperationCoordinator>(
        security_registry_, BoundMountOperationCoordinatorOptions{true});
    if (has_bit39) {
        state->lifecycle = std::make_unique<BoundMountOperationLifecycleCoordinator>(
            security_registry_, state->coordinator.get(), BoundMountOperationLifecycleOptions{true});
    }
    (void)has_bit38;
    state->on_bound_submit_accepted = config.on_bound_submit_accepted;
    state->on_bound_remove_requested = config.on_bound_remove_requested;
    state->configured = true;
    bound_routes_ = std::move(state);
    return true;
#else
    (void)config;
    if (error != nullptr) *error = "bound mount Fixture routes require FASTFS_CARRIER_BOOTSTRAP_FIXTURE";
    return false;
#endif
}

bool ServicePipeServer::attach_test_bound_worker_session(
    const fastfs_request_key &request_key,
    const RegistrationLease &worker_lease,
    const PeerIdentity &worker_peer,
    HANDLE observed_worker_process,
    std::string *error)
{
    if (error != nullptr) error->clear();
#if defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
    if (!bound_routes_ || !bound_routes_->configured ||
        !bound_routes_->coordinator || !bound_routes_->lifecycle) {
        if (error != nullptr) *error = "bound routes not configured with lifecycle coordinator";
        return false;
    }
    BoundMountOperation matched;
    if (!lookup_bound_operation(request_key, &matched, error)) {
        return false;
    }
    ObservedProcessHandle duplicated_observed;
    if (!duplicate_observed_worker_handle(observed_worker_process, &duplicated_observed)) {
        if (error != nullptr) *error = "invalid observed_worker_process handle";
        return false;
    }
    BoundWorkerLaunchFailure launch_failure{};
    auto session = BoundWorkerLaunchSession::create(
        security_registry_, bound_routes_->coordinator.get(), matched,
        worker_peer, {true}, &launch_failure);
    if (!session) {
        if (error != nullptr) *error = launch_failure.detail.empty() ? launch_failure.stage : launch_failure.detail;
        return false;
    }
    std::shared_ptr<BoundWorkerLaunchSession> shared_session(std::move(session));
    {
        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
        if (bound_routes_->sessions.find(request_key) != bound_routes_->sessions.end()) {
            if (error != nullptr) *error = "bound launch session already attached for key";
            return false;
        }
        BoundLaunchSessionEntry entry;
        entry.session = shared_session;
        entry.observed_worker_process = std::move(duplicated_observed);
        bound_routes_->sessions.emplace(request_key, std::move(entry));
    }
    if (!bound_routes_->lifecycle->attach_launch_session_fixture(
            request_key, shared_session.get(), worker_lease, worker_peer, error)) {
        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
        bound_routes_->sessions.erase(request_key);
        return false;
    }
    return true;
#else
    (void)request_key;
    (void)worker_lease;
    (void)worker_peer;
    (void)observed_worker_process;
    if (error != nullptr) *error = "bound mount Fixture routes require FASTFS_CARRIER_BOOTSTRAP_FIXTURE";
    return false;
#endif
}

bool ServicePipeServer::mark_test_bound_worker_ready(
    const fastfs_request_key &request_key,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (!bound_routes_ || !bound_routes_->configured || !bound_routes_->lifecycle) {
        if (error != nullptr) *error = "bound routes not configured with lifecycle coordinator";
        return false;
    }
    return bound_routes_->lifecycle->mark_worker_ready(request_key, error);
}

bool ServicePipeServer::update_test_bound_worker_observed_process(
    const fastfs_request_key &request_key,
    HANDLE observed_worker_process,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (!bound_routes_ || !bound_routes_->configured) {
        if (error != nullptr) *error = "bound routes not configured";
        return false;
    }
    ObservedProcessHandle duplicated_observed;
    if (!duplicate_observed_worker_handle(observed_worker_process, &duplicated_observed)) {
        if (error != nullptr) *error = "invalid observed_worker_process handle";
        return false;
    }
    std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
    auto it = bound_routes_->sessions.find(request_key);
    if (it == bound_routes_->sessions.end()) {
        if (error != nullptr) *error = "bound launch session not found for key";
        return false;
    }
    it->second.observed_worker_process = std::move(duplicated_observed);
    return true;
}

bool ServicePipeServer::lookup_test_bound_operation(
    const fastfs_request_key &request_key,
    BoundMountOperation *out,
    std::string *error) const
{
    return lookup_bound_operation(request_key, out, error);
}

bool ServicePipeServer::prepare_test_bound_worker_launch_session(
    const fastfs_request_key &request_key,
    const PeerIdentity &worker_peer,
    HANDLE observed_worker_process,
    std::vector<uint8_t> *canonical_plan_bytes_out,
    std::string *error)
{
    return prepare_bound_worker_launch_session(
        request_key, worker_peer, observed_worker_process,
        canonical_plan_bytes_out, error);
}

bool ServicePipeServer::commit_test_bound_worker_ready(
    const fastfs_request_key &request_key,
    const PeerIdentity &worker_peer,
    std::string *error)
{
    return commit_bound_worker_ready(request_key, worker_peer, error);
}

bool ServicePipeServer::rollback_test_bound_worker_launch_session(
    const fastfs_request_key &request_key,
    std::string *error)
{
    return rollback_bound_worker_launch_session(request_key, error);
}

bool ServicePipeServer::invalidate_test_bound_worker_launch_session(
    const fastfs_request_key &request_key,
    std::string *error)
{
    return invalidate_bound_worker_launch_session(request_key, error);
}
#endif

bool ServicePipeServer::start()
{
    std::lock_guard<std::mutex> thread_lock(thread_mutex_);
    if (running_.load()) return true;
    if (lifecycle_.stop_event() == nullptr ||
        lifecycle_.state() != LifecycleState::Running) {
        last_error_.store(ERROR_INVALID_STATE);
        return false;
    }
    if (thread_.joinable()) thread_.join();
    if (listener_ready_event_ == nullptr) {
        listener_ready_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (listener_ready_event_ == nullptr) {
            last_error_.store(GetLastError());
            return false;
        }
    } else if (ResetEvent(listener_ready_event_) == FALSE) {
        last_error_.store(GetLastError());
        return false;
    }
    /* catalog 与 .fmo 中的 mount ID 均可确定性派生 Worker stable ID；在
     * 接受任何 pipe 注册前恢复模式墓碑，避免启动窗口被普通 Worker 抢占。 */
    if (!restore_persistent_worker_modes()) return false;
    if (!worker_launch_queue_.start()) {
        last_error_.store(worker_launch_queue_.last_error());
        return false;
    }
    running_.store(true);
    try {
        thread_ = std::thread(&ServicePipeServer::run, this);
    } catch (...) {
        running_.store(false);
        worker_launch_queue_.stop();
        last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    return true;
}

bool ServicePipeServer::wait_until_listening(
    DWORD timeout_ms,
    DWORD *error) noexcept
{
    if (error != nullptr) *error = ERROR_SUCCESS;
    if (timeout_ms == 0 ||
        timeout_ms > k_service_pipe_listener_ready_timeout_max_ms) {
        last_error_.store(ERROR_INVALID_PARAMETER);
        if (error != nullptr) *error = ERROR_INVALID_PARAMETER;
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }

    HANDLE ready_event = nullptr;
    {
        std::lock_guard<std::mutex> lock(thread_mutex_);
        ready_event = listener_ready_event_;
    }
    if (ready_event == nullptr || !running_.load()) {
        const DWORD failure = last_error_.load() == ERROR_SUCCESS
            ? ERROR_INVALID_STATE : last_error_.load();
        if (error != nullptr) *error = failure;
        SetLastError(failure);
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    for (;;) {
        const HANDLE stop_event = lifecycle_.stop_event();
        if (stop_event != nullptr &&
            WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) {
            last_error_.store(ERROR_CANCELLED);
            if (error != nullptr) *error = ERROR_CANCELLED;
            SetLastError(ERROR_CANCELLED);
            return false;
        }
        if (!running_.load()) {
            const DWORD failure = last_error_.load() == ERROR_SUCCESS
                ? ERROR_BROKEN_PIPE : last_error_.load();
            if (error != nullptr) *error = failure;
            SetLastError(failure);
            return false;
        }

        const DWORD wait = WaitForSingleObject(ready_event, 50);
        if (wait == WAIT_OBJECT_0) {
            if (running_.load() &&
                (stop_event == nullptr ||
                 WaitForSingleObject(stop_event, 0) != WAIT_OBJECT_0)) {
                if (error != nullptr) *error = ERROR_SUCCESS;
                SetLastError(ERROR_SUCCESS);
                return true;
            }
            continue;
        }
        if (wait == WAIT_FAILED) {
            const DWORD failure = GetLastError();
            last_error_.store(failure);
            if (error != nullptr) *error = failure;
            return false;
        }
        if (GetTickCount64() >= deadline) {
            last_error_.store(ERROR_TIMEOUT);
            if (error != nullptr) *error = ERROR_TIMEOUT;
            SetLastError(ERROR_TIMEOUT);
            return false;
        }
    }
}

void ServicePipeServer::stop()
{
    resource_coordinator_.set_control_available(false);
    worker_launch_queue_.stop();
    running_.store(false);
    {
        /* 与 accept 线程清空/关闭监听 HANDLE 使用同一把锁。 */
        std::lock_guard<std::mutex> lock(handles_mutex_);
        if (listen_pipe_ != nullptr) CancelIoEx(listen_pipe_, nullptr);
    }
    {
        /* 与 client 清理共用锁，避免对已关闭/复用的 HANDLE 调 CancelIoEx。 */
        std::lock_guard<std::mutex> lock(clients_mutex_);
        for (HANDLE client : active_client_pipes_) {
            if (client != nullptr) CancelIoEx(client, nullptr);
        }
    }
    std::thread worker;
    {
        std::lock_guard<std::mutex> thread_lock(thread_mutex_);
        worker = std::move(thread_);
    }
    if (worker.joinable()) worker.join();
    std::unique_lock<std::mutex> clients_lock(clients_mutex_);
    clients_drained_.wait(clients_lock, [this] {
        return active_client_count_ == 0;
    });
}

bool ServicePipeServer::create_and_connect(HANDLE *out_pipe)
{
    if (out_pipe == nullptr) return false;
    *out_pipe = nullptr;
    if (!supported_pipe_name(pipe_name_)) {
        last_error_.store(ERROR_INVALID_NAME);
        return false;
    }
    ServicePipeSecurityDescriptor security;
    if (!security.build()) {
        last_error_.store(security.last_error());
        return false;
    }
    HANDLE pipe = CreateNamedPipeW(
        pipe_name_.c_str(),
        k_service_pipe_open_mode,
        k_service_pipe_mode,
        k_service_pipe_max_instances,
        static_cast<DWORD>(FASTFS_SERVICE_MAX_FRAME),
        static_cast<DWORD>(FASTFS_SERVICE_MAX_FRAME),
        0,
        security.attributes());
    if (pipe == INVALID_HANDLE_VALUE) {
        remember_error(&last_error_);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(handles_mutex_);
        listen_pipe_ = pipe;
    }
    const bool connected = connect_overlapped(
        pipe, lifecycle_.stop_event(), listener_ready_event_);
    {
        std::lock_guard<std::mutex> lock(handles_mutex_);
        if (listen_pipe_ == pipe) listen_pipe_ = nullptr;
    }
    if (!connected) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return false;
    }
    *out_pipe = pipe;
    return true;
}

void ServicePipeServer::run()
{
    while (running_.load() && !stop_requested(lifecycle_.stop_event())) {
        HANDLE pipe = nullptr;
        if (!create_and_connect(&pipe)) break;
        PeerIdentity client_identity;
        DWORD identity_error = ERROR_SUCCESS;
        const char *identity_failure_stage = nullptr;
        if (!capture_named_pipe_client_identity(
                pipe, &client_identity, &identity_error,
                &identity_failure_stage)) {
            const DWORD error = identity_error == ERROR_SUCCESS
                ? GetLastError() : identity_error;
            last_error_.store(error == ERROR_SUCCESS ? ERROR_ACCESS_DENIED : error);
            append_identity_diagnostic(
                "service pipe client identity capture failed error=" +
                std::to_string(error) + " stage=" +
                (identity_failure_stage == nullptr
                     ? "unknown" : identity_failure_stage));
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            continue;
        }

        bool tracked = false;
        bool over_capacity = false;
        {
            std::lock_guard<std::mutex> lock(clients_mutex_);
            if (running_.load() &&
                active_client_count_ < k_service_pipe_max_clients) {
                try {
                    active_client_pipes_.push_back(pipe);
                    ++active_client_count_;
                    tracked = true;
                } catch (...) {
                    last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
                }
            } else if (running_.load()) {
                over_capacity = true;
            }
        }
        if (!tracked) {
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            if (over_capacity) {
                continue;
            }
            break;
        }

        std::thread client_thread;
        try {
            client_thread = std::thread(
                &ServicePipeServer::serve_client,
                this,
                pipe,
                std::move(client_identity));
        } catch (...) {
            last_error_.store(ERROR_NOT_ENOUGH_MEMORY);
            release_client_pipe(pipe);
            continue;
        }
        try {
            client_thread.detach();
        } catch (...) {
            /* detach 失败时让客户端读到断开，再同步等待清理线程收尾。 */
            DisconnectNamedPipe(pipe);
            if (client_thread.joinable()) client_thread.join();
        }
    }
    running_.store(false);
}

void ServicePipeServer::serve_client(
    HANDLE pipe,
    PeerIdentity initial_identity) noexcept
{
    try {
        if (running_.load() && !stop_requested(lifecycle_.stop_event())) {
            process_client(pipe, initial_identity);
        }
    } catch (...) {
        last_error_.store(ERROR_UNHANDLED_EXCEPTION);
    }
    release_client_pipe(pipe);
}

void ServicePipeServer::release_client_pipe(HANDLE pipe) noexcept
{
    std::lock_guard<std::mutex> lock(clients_mutex_);
    const auto found = std::find(active_client_pipes_.begin(),
                                 active_client_pipes_.end(), pipe);
    if (found == active_client_pipes_.end()) return;
    /* 先完成最后一次 HANDLE 使用，再从 stop 的等待条件中移除本 handler。 */
    if (pipe != nullptr && pipe != INVALID_HANDLE_VALUE) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    active_client_pipes_.erase(found);
    if (active_client_count_ != 0) --active_client_count_;
    clients_drained_.notify_all();
}

bool ServicePipeServer::process_client(HANDLE pipe,
                                       const PeerIdentity &initial_identity)
{
    if (!initial_identity.is_valid()) return false;
    struct PendingSectionHandoff final {
        fastfs_runtime_id client_id{};
        fastfs_runtime_id view_id{};
        fastfs_runtime_id generation_id{};
        fastfs::shared_content_store::PinLease pin;
        std::unique_ptr<ServiceSectionHandoff> section;
    };
    std::vector<PendingSectionHandoff> pending_sections;
    while (running_.load() && !stop_requested(lifecycle_.stop_event())) {
        fastfs_ipc_frame_header request{};
        if (!read_exact(pipe,
                        lifecycle_.stop_event(),
                        &request,
                        sizeof(request))) {
            return false;
        }

        if (request.magic != FASTFS_IPC_FRAME_MAGIC ||
            (request.flags & FASTFS_IPC_FRAME_FLAG_REQUEST) == 0 ||
            (request.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) != 0 ||
            request.header_size != sizeof(request) ||
            request.payload_size > FASTFS_SERVICE_MAX_PAYLOAD) {
            if (!send_reply(pipe, request, FASTFS_STATUS_PROTOCOL)) return false;
            continue;
        }

        std::vector<uint8_t> payload;
        try {
            payload.resize(static_cast<size_t>(request.payload_size));
        } catch (...) {
            if (!send_reply(pipe, request, FASTFS_STATUS_OUT_OF_MEMORY)) return false;
            continue;
        }
        if (!payload.empty() &&
            !read_exact(pipe,
                        lifecycle_.stop_event(),
                        payload.data(),
                        payload.size())) {
            return false;
        }
        if (!fastfs_ipc_frame_is_valid(
                &request,
                sizeof(request) + payload.size(),
                FASTFS_SERVICE_MAX_PAYLOAD)) {
            if (!send_reply(pipe, request, FASTFS_STATUS_PROTOCOL)) return false;
            continue;
        }

        if (!running_.load() || stop_requested(lifecycle_.stop_event())) {
            return false;
        }
        /* 并发连接各自保留局部 section handoff；共享 Service 状态按完整请求串行。 */
        std::unique_lock<std::mutex> dispatch_lock(dispatch_mutex_);
        if (!running_.load() || stop_requested(lifecycle_.stop_event())) {
            return false;
        }

        const bool terminal_request =
            request.message_type ==
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_TERMINAL;
        const bool persistent_mount_request =
            request.message_type ==
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_PUT ||
            request.message_type ==
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_REMOVE ||
            request.message_type ==
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_SUBMIT ||
            request.message_type ==
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_STATUS ||
            request.message_type ==
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_CANCEL ||
            request.message_type ==
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_REMOVE ||
            terminal_request;
        const bool operation_request =
            request.message_type >=
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_SUBMIT &&
            request.message_type <=
                FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_TERMINAL;
        /*
         * FA06.11 6.2: the terminal projection is advertised separately, so
         * a Service without that capability keeps the STATUS reply byte
         * compatible and answers the projection with UNSUPPORTED.
         */
        const fastfs_runtime_capabilities_t required_operation_capability =
            terminal_request
                ? FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1
                : FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1;
        if (operation_request &&
            !fastfs_capabilities_satisfy(
                capabilities_, required_operation_capability,
                nullptr)) {
            if (terminal_request) {
                fastfs_service_persistent_mount_operation_terminal_reply
                    disabled_reply;
                fastfs_service_persistent_mount_operation_terminal_reply_init(
                    &disabled_reply);
                disabled_reply.status = FASTFS_STATUS_UNSUPPORTED;
                if (!send_persistent_mount_operation_terminal_reply(
                        pipe, request, disabled_reply)) return false;
                continue;
            }
            fastfs_service_persistent_mount_operation_reply disabled_reply;
            fastfs_service_persistent_mount_operation_reply_init(&disabled_reply);
            disabled_reply.status = FASTFS_STATUS_UNSUPPORTED;
            if (!send_persistent_mount_operation_reply(
                    pipe, request, disabled_reply)) return false;
            continue;
        }
        if (persistent_mount_request &&
            !persistent_mount_recovery_ready_.load()) {
            if (!send_reply(pipe, request, FASTFS_STATUS_BUSY)) return false;
            continue;
        }

        fastfs_status_t status = FASTFS_STATUS_OK;
        if (request.message_type == FASTFS_SERVICE_MESSAGE_HELLO) {
            if (payload.size() != sizeof(fastfs_service_hello)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_service_hello hello{};
                std::memcpy(&hello, payload.data(), sizeof(hello));
                if (!fastfs_service_hello_is_valid(&hello)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else if (!fastfs_capabilities_satisfy(
                               capabilities_,
                               hello.required_capabilities,
                               nullptr)) {
                    status = FASTFS_STATUS_UNSUPPORTED;
                }
            }
        } else if (request.message_type == FASTFS_SERVICE_MESSAGE_HEALTH ||
                   request.message_type == FASTFS_SERVICE_MESSAGE_GET_CAPABILITIES) {
            if (!payload.empty()) status = FASTFS_STATUS_INVALID_ARGUMENT;
        } else if (request.message_type == FASTFS_SERVICE_MESSAGE_RECONNECT_WORKER) {
            fastfs_service_registration_reply registration_reply;
            fastfs_service_registration_reply_init(&registration_reply);
            fastfs_service_worker_reconnect_request reconnect_request{};
            bool succeeded = false;
            if (payload.size() != sizeof(reconnect_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&reconnect_request,
                            payload.data(),
                            sizeof(reconnect_request));
                if (!fastfs_service_worker_reconnect_request_is_valid(
                        &reconnect_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    PeerIdentity actual_identity;
                    SecurityId stable_id;
                    SecurityId previous_token;
                    RegistrationChallenge challenge;
                    if (!capture_named_pipe_client_identity(
                            pipe, &actual_identity) ||
                        !identity_matches_exact_peer(initial_identity,
                                                     actual_identity) ||
                        !security_id_from_runtime_id(
                            reconnect_request.client_id, &stable_id) ||
                        !security_id_from_runtime_id(
                            reconnect_request.previous_registration_token,
                            &previous_token) ||
                        !security_registry_->begin_reconnect_registration(
                            stable_id,
                            RegistrationRole::Worker,
                            previous_token,
                            reconnect_request.service_epoch,
                            actual_identity,
                            &challenge) ||
                        !runtime_id_from_security_id(
                            challenge.stable_id,
                            &registration_reply.client_id) ||
                        !runtime_id_from_security_id(
                            challenge.challenge,
                            &registration_reply.challenge)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        registration_reply.role =
                            FASTFS_SERVICE_REGISTRATION_ROLE_WORKER;
                        registration_reply.service_epoch =
                            challenge.service_epoch;
                        succeeded = true;
                    }
                }
            }
            registration_reply.status = succeeded ? FASTFS_STATUS_OK : status;
            if (!send_registration_reply(pipe, request, registration_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type == FASTFS_SERVICE_MESSAGE_REGISTER_MANAGER ||
                   request.message_type == FASTFS_SERVICE_MESSAGE_REGISTER_WORKER ||
                   request.message_type == FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION) {
            fastfs_service_registration_reply registration_reply;
            fastfs_service_registration_reply_init(&registration_reply);
            const uint32_t expected_role = registration_role_for_message(
                request.message_type);
            const bool completing =
                request.message_type == FASTFS_SERVICE_MESSAGE_COMPLETE_REGISTRATION;
            fastfs_service_registration_request registration_request;
            fastfs_service_registration_request_init(&registration_request);
            RegistrationRole role = RegistrationRole::Manager;
            bool succeeded = false;
            if (payload.size() != sizeof(registration_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&registration_request,
                            payload.data(),
                            sizeof(registration_request));
                if (!fastfs_service_registration_request_is_valid(
                        &registration_request,
                        expected_role,
                        completing) ||
                    !registration_role_from_wire(registration_request.role,
                                                 &role)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    PeerIdentity actual_identity;
                    if (!capture_named_pipe_client_identity(
                            pipe, &actual_identity) ||
                        !identity_matches_exact_peer(initial_identity,
                                                     actual_identity)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                        append_test_registration_trace(
                            "SHARE37_TRACE registration peer identity mismatch");
#endif
                    } else {
                        SecurityId stable_id;
                        if (!security_id_from_runtime_id(
                                registration_request.client_id,
                                &stable_id)) {
                            status = FASTFS_STATUS_INVALID_ARGUMENT;
                        } else if (!completing) {
                            RegistrationChallenge challenge;
                            std::string registration_denial;
                            const bool begun =
                                security_registry_->begin_registration(
                                    stable_id,
                                    role,
                                    actual_identity,
                                    &challenge,
                                    &registration_denial);
                            if (!begun ||
                                !runtime_id_from_security_id(
                                    challenge.stable_id,
                                    &registration_reply.client_id) ||
                                !runtime_id_from_security_id(
                                    challenge.challenge,
                                    &registration_reply.challenge)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                                (void)registration_denial;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                                append_test_registration_trace(
                                    "SHARE37_TRACE registration begin rejected");
#endif
                            } else {
                                registration_reply.role = registration_request.role;
                                registration_reply.service_epoch =
                                    challenge.service_epoch;
                                succeeded = true;
                            }
                        } else {
                            SecurityId challenge_id;
                            if (!security_id_from_runtime_id(
                                    registration_request.challenge,
                                    &challenge_id)) {
                                status = FASTFS_STATUS_INVALID_ARGUMENT;
                            } else {
                                RegistrationChallenge challenge;
                                challenge.stable_id = stable_id;
                                challenge.challenge = challenge_id;
                                challenge.role = role;
                                challenge.service_epoch =
                                    registration_request.service_epoch;
                                challenge.peer = actual_identity;
                                RegistrationLease lease;
                                ParticipantLease participant;
                                if (!security_registry_->complete_registration(
                                        challenge,
                                        actual_identity,
                                        &lease)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                                    append_test_registration_trace(
                                        "SHARE37_TRACE registration challenge completion rejected");
#endif
                                } else {
                                    bool participant_bound = true;
                                    if (role == RegistrationRole::Worker) {
                                        if (!security_id_is_zero(
                                                lease.previous_registration_token)) {
                                            RegistrationLease old_lease = lease;
                                            old_lease.registration_token =
                                                lease.previous_registration_token;
                                            old_lease.previous_registration_token =
                                                SecurityId{};
                                            participant_bound =
                                                resource_coordinator_.reconnect_participant(
                                                    old_lease,
                                                    lease,
                                                    &participant) &&
                                                participant.is_valid();
                                        } else {
                                            participant_bound =
                                                resource_coordinator_.register_participant(
                                                    lease,
                                                    &participant) &&
                                                participant.is_valid();
                                        }
                                    }
                                    if (!participant_bound ||
                                        !runtime_id_from_security_id(
                                            lease.stable_id,
                                            &registration_reply.client_id) ||
                                        !runtime_id_from_security_id(
                                            lease.registration_token,
                                            &registration_reply.registration_token)) {
                                        security_registry_->rollback_registration(lease);
                                        status = FASTFS_STATUS_ACCESS_DENIED;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                                        append_test_registration_trace(
                                            "SHARE37_TRACE worker participant binding rejected");
#endif
                                    } else {
                                        registration_reply.role =
                                            registration_request.role;
                                        registration_reply.service_epoch =
                                            lease.service_epoch;
                                        succeeded = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            registration_reply.status = succeeded ? FASTFS_STATUS_OK : status;
            if (!send_registration_reply(pipe, request, registration_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type == FASTFS_SERVICE_MESSAGE_CARRIER_PREPARE) {
            fastfs_service_carrier_prepare_request prepare;
            fastfs_service_carrier_prepare_request_init(&prepare);
            CarrierBrokerClient client; std::vector<security::CarrierBootstrapRecord> records;
            HANDLE caller_token = nullptr; PeerIdentity peer;
            if (!(capabilities_ & FASTFS_SERVICE_CAP_CARRIER_PREPARE_V1)) {
                status = FASTFS_STATUS_UNSUPPORTED;
            } else if (payload.size() != sizeof(prepare)) {
                status = FASTFS_STATUS_PROTOCOL;
            } else {
                std::memcpy(&prepare, payload.data(), sizeof(prepare));
                if (!fastfs_service_carrier_prepare_request_is_valid(&prepare, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(pipe, initial_identity, prepare.manager_id,
                    prepare.service_epoch, prepare.registration_token, security_registry_.get(), &caller_token, nullptr, &peer)) {
                    status = FASTFS_STATUS_ACCESS_DENIED;
                } else {
                    client.peer.process_id = peer.process_id; client.peer.session_id = peer.session_id;
                    client.peer.process_creation_time = peer.process_creation_time; client.peer.integrity_rid = peer.integrity_rid;
                    client.peer.logon_session = (uint64_t(static_cast<uint32_t>(peer.logon_session.HighPart)) << 32) | peer.logon_session.LowPart;
                    LPWSTR sid = nullptr;
                    if (!ConvertSidToStringSidW(peer.user_sid.data(), &sid)) status = FASTFS_STATUS_ACCESS_DENIED;
                    else { client.user_sid = sid; LocalFree(sid); }
                    if (status == FASTFS_STATUS_OK) {
                        if (!carrier_bootstrap_) {
                            auto bootstrap = std::make_unique<security::CarrierBootstrapNative>();
                            if (!bootstrap->open_service()) status = FASTFS_STATUS_ACCESS_DENIED;
                            else carrier_bootstrap_ = std::move(bootstrap);
                        }
                        if (status == FASTFS_STATUS_OK) {
                            bool prepared = false;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
                            if (carrier_fixture_) prepared = carrier_bootstrap_->prepare_fixture(caller_token, &records);
                            else
#endif
                            prepared = carrier_bootstrap_->prepare_user(caller_token, &records);
                            if (!prepared) status = FASTFS_STATUS_ACCESS_DENIED;
                        }
                    }
                }
            }
            if (caller_token) CloseHandle(caller_token);
            std::vector<uint8_t> reply;
            bool encoded = false;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
            if (carrier_fixture_) encoded = encode_carrier_prepare_fixture_reply(prepare, client, status, records, &reply);
            else
#endif
            encoded = encode_carrier_prepare_reply(prepare, client, status, records, &reply);
            if (!encoded) {
                status = FASTFS_STATUS_PROTOCOL;
                if (!encode_carrier_prepare_reply(prepare, {}, status, {}, &reply)) return false;
            }
            fastfs_ipc_frame_header response; fastfs_ipc_frame_header_init(&response);
            response.message_type = request.message_type; response.request_id = request.request_id;
            response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE | (status == FASTFS_STATUS_OK ? 0 : FASTFS_IPC_FRAME_FLAG_ERROR);
            response.payload_size = reply.size();
            if (!write_exact(pipe, lifecycle_.stop_event(), &response, sizeof(response)) ||
                !write_exact(pipe, lifecycle_.stop_event(), reply.data(), reply.size())) return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_SUBMIT) {
            if (!(capabilities_ & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1) ||
                !bound_routes_ || !bound_routes_->configured || !bound_routes_->coordinator) {
                status = FASTFS_STATUS_UNSUPPORTED;
            } else {
                BoundMountOperationSubmitRequest decoded;
                fastfs_status_t reply_status = FASTFS_STATUS_OK;
                std::vector<uint8_t> reply_bytes;
                HANDLE auth_token = nullptr;
                if (!decode_bound_mount_operation_submit_request(payload, &decoded, {true})) {
                    reply_status = FASTFS_STATUS_PROTOCOL;
                    reply_bytes = encode_bound_submit_error_reply(reply_status);
                } else if (bound_routes_->temporary_only &&
                           (decoded.definition.definition.lifetime != MountLifetime::Temporary ||
                            !decoded.definition.definition.upper_path.empty() ||
                            decoded.definition.definition.shared_base_section ||
                            (decoded.definition.definition.flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0)) {
                    reply_status = FASTFS_STATUS_UNSUPPORTED;
                    reply_bytes = encode_bound_submit_error_reply(reply_status);
                } else if (!active_manager_registration(
                               pipe, initial_identity, decoded.header.manager_id,
                               decoded.header.service_epoch, decoded.header.registration_token,
                               security_registry_.get(), &auth_token)) {
                    reply_status = FASTFS_STATUS_ACCESS_DENIED;
                    reply_bytes = encode_bound_submit_error_reply(reply_status);
                    if (bound_routes_->on_diag_log) {
                        bound_routes_->on_diag_log("bound submit denied at active_manager_registration");
                    }
                } else if (v1_conflicts_with_bound_target(
                               persistent_mount_operation_journal_,
                               persistent_mount_catalog_,
                               decoded.header.request_key,
                               decoded.definition.definition.mount_id,
                               &reply_status)) {
                    reply_bytes = encode_bound_submit_error_reply(reply_status);
                } else {
                    RegistrationLease mgr_lease;
                    (void)security_id_from_runtime_id(decoded.header.manager_id, &mgr_lease.stable_id);
                    (void)security_id_from_runtime_id(decoded.header.registration_token, &mgr_lease.registration_token);
                    mgr_lease.role = RegistrationRole::Manager;
                    mgr_lease.service_epoch = decoded.header.service_epoch;
                    mgr_lease.peer = initial_identity;

                    BoundMountOperationSubmitInput submit_input;
                    submit_input.pipe = pipe;
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
                    if (bound_routes_->source_root != nullptr) {
                        submit_input.source_root = bound_routes_->source_root;
                        submit_input.source_leaf = bound_routes_->source_leaf;
                    }
#endif
                    submit_input.wire_payload = payload;
                    submit_input.lease = mgr_lease;

                    dispatch_lock.unlock();
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
                    const auto outcome =
                        !bound_routes_->carrier_fixture_root.empty()
                            ? bound_routes_->coordinator->submit_wire_fixture(
                                  bound_routes_->carrier_fixture_root, submit_input)
                            : bound_routes_->coordinator->submit_wire(submit_input);
#else
                    const auto outcome = bound_routes_->coordinator->submit_wire(submit_input);
#endif
                    reply_status = outcome.status;
                    reply_bytes = !outcome.reply_bytes.empty()
                                      ? outcome.reply_bytes
                                      : encode_bound_submit_error_reply(reply_status);
                    if (outcome.status != FASTFS_STATUS_OK && bound_routes_->on_diag_log) {
                        std::string msg = "bound submit failed status=" +
                                          std::to_string(static_cast<unsigned>(outcome.status));
                        if (outcome.stage != nullptr) {
                            msg += " stage=";
                            msg += outcome.stage;
                        }
                        if (!outcome.detail.empty()) {
                            msg += " detail=";
                            msg += outcome.detail;
                        }
                        bound_routes_->on_diag_log(msg);
                    }
                    if (outcome.status == FASTFS_STATUS_OK &&
                        outcome.reply.disposition ==
                            FASTFS_BOUND_MOUNT_OPERATION_DISPOSITION_CREATED &&
                        bound_routes_->on_bound_submit_accepted) {
                        bound_routes_->on_bound_submit_accepted(decoded.header.request_key);
                    }
                }
                if (auth_token != nullptr) CloseHandle(auth_token);
                if (!send_raw_framed_reply(pipe, request, reply_status, reply_bytes)) {
                    return false;
                }
                continue;
            }
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_CARRIER_USER_FACTS) {
            if (!(capabilities_ & FASTFS_SERVICE_CAP_CARRIER_USER_FACTS_V1) ||
                !(capabilities_ & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1) ||
                !bound_routes_ || !bound_routes_->configured) {
                status = FASTFS_STATUS_UNSUPPORTED;
            } else {
                fastfs_service_carrier_user_facts_request facts_req{};
                fastfs_status_t reply_status = FASTFS_STATUS_OK;
                std::vector<uint8_t> reply_bytes;
                if (!decode_carrier_user_facts_request(payload, &facts_req, {true})) {
                    reply_status = FASTFS_STATUS_PROTOCOL;
                    reply_bytes = encode_carrier_facts_error_reply(reply_status);
                } else {
                    std::shared_ptr<BoundWorkerLaunchSession> session;
                    {
                        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
                        auto it = bound_routes_->sessions.find(facts_req.request_key);
                        if (it != bound_routes_->sessions.end()) {
                            session = it->second.session;
                        }
                    }
                    dispatch_lock.unlock();
                    if (!session) {
                        reply_status = FASTFS_STATUS_NOT_FOUND;
                        reply_bytes = encode_carrier_facts_error_reply(reply_status);
                    } else {
#if defined(FASTFS_TEST_STORE_PATH_HOOK) && defined(FASTFS_CARRIER_BOOTSTRAP_FIXTURE)
                        const auto outcome =
                            !bound_routes_->carrier_fixture_root.empty()
                                ? session->handle_facts_request_fixture(pipe, payload)
                                : session->handle_facts_request(pipe, payload);
#else
                        const auto outcome = session->handle_facts_request(pipe, payload);
#endif
                        reply_status = outcome.status;
                        reply_bytes = !outcome.reply_bytes.empty()
                                          ? outcome.reply_bytes
                                          : encode_carrier_facts_error_reply(reply_status);
                    }
                }
                if (!send_raw_framed_reply(pipe, request, reply_status, reply_bytes)) {
                    return false;
                }
                continue;
            }
        } else if (request.message_type == FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS ||
                   request.message_type == FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL ||
                   request.message_type == FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_REMOVE ||
                   request.message_type == FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL) {
            if (!(capabilities_ & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_TERMINAL_V1) ||
                !(capabilities_ & FASTFS_SERVICE_CAP_CARRIER_BOUND_OPERATION_V1) ||
                !bound_routes_ || !bound_routes_->configured || !bound_routes_->lifecycle) {
                status = FASTFS_STATUS_UNSUPPORTED;
            } else {
                const bool is_terminal =
                    request.message_type == FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_TERMINAL;
                fastfs_service_bound_mount_operation_ref_request ref_req{};
                fastfs_status_t reply_status = FASTFS_STATUS_OK;
                std::vector<uint8_t> reply_bytes;
                if (!decode_bound_mount_operation_ref_request(payload, &ref_req, {true})) {
                    reply_status = FASTFS_STATUS_PROTOCOL;
                    reply_bytes = is_terminal
                                      ? encode_bound_terminal_error_reply(reply_status)
                                      : encode_bound_lifecycle_error_reply(reply_status);
                } else {
                    RegistrationLease mgr_lease;
                    (void)security_id_from_runtime_id(ref_req.manager_id, &mgr_lease.stable_id);
                    (void)security_id_from_runtime_id(ref_req.registration_token, &mgr_lease.registration_token);
                    mgr_lease.role = RegistrationRole::Manager;
                    mgr_lease.service_epoch = ref_req.service_epoch;
                    mgr_lease.peer = initial_identity;
                    ObservedProcessHandle observed_copy;
                    {
                        std::lock_guard<std::mutex> lock(bound_routes_->sessions_mutex);
                        auto it = bound_routes_->sessions.find(ref_req.request_key);
                        if (it != bound_routes_->sessions.end()) {
                            (void)duplicate_observed_worker_handle(
                                it->second.observed_worker_process.value, &observed_copy);
                        }
                    }
                    const uint64_t current_epoch = security_registry_->service_epoch();
                    dispatch_lock.unlock();
                    if (is_terminal) {
                        const auto outcome = bound_routes_->lifecycle->handle_terminal_wire(
                            pipe, mgr_lease, payload, current_epoch, observed_copy.value);
                        reply_status = outcome.status;
                        reply_bytes = !outcome.reply_bytes.empty()
                                          ? outcome.reply_bytes
                                          : encode_bound_terminal_error_reply(reply_status);
                    } else if (request.message_type == FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_STATUS) {
                        const auto outcome = bound_routes_->lifecycle->handle_status_wire(
                            pipe, mgr_lease, payload);
                        reply_status = outcome.status;
                        reply_bytes = !outcome.reply_bytes.empty()
                                          ? outcome.reply_bytes
                                          : encode_bound_lifecycle_error_reply(reply_status);
                    } else if (request.message_type == FASTFS_SERVICE_MESSAGE_BOUND_MOUNT_OPERATION_CANCEL) {
                        const auto outcome = bound_routes_->lifecycle->handle_cancel_wire(
                            pipe, mgr_lease, payload);
                        reply_status = outcome.status;
                        reply_bytes = !outcome.reply_bytes.empty()
                                          ? outcome.reply_bytes
                                          : encode_bound_lifecycle_error_reply(reply_status);
                    } else {
                        const auto outcome = bound_routes_->lifecycle->handle_remove_wire(
                            pipe, mgr_lease, payload, current_epoch, observed_copy.value);
                        reply_status = outcome.status;
                        reply_bytes = !outcome.reply_bytes.empty()
                                          ? outcome.reply_bytes
                                          : encode_bound_lifecycle_error_reply(reply_status);
                        if (outcome.status == FASTFS_STATUS_OK &&
                            outcome.reply.operation_state ==
                                FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING &&
                            bound_routes_->on_bound_remove_requested) {
                            bound_routes_->on_bound_remove_requested(ref_req.request_key);
                        }
                    }
                }
                if (!send_raw_framed_reply(pipe, request, reply_status, reply_bytes)) {
                    return false;
                }
                continue;
            }
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_PUT) {
            fastfs_service_persistent_mount_put_request put_request;
            fastfs_service_persistent_mount_put_request_init(&put_request);
            fastfs_service_persistent_mount_reply reply;
            fastfs_service_persistent_mount_reply_init(&reply);
            HANDLE caller_token = nullptr;
            if (payload.size() < sizeof(put_request)) {
                reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&put_request, payload.data(), sizeof(put_request));
                if (!fastfs_service_persistent_mount_put_request_is_valid(
                        &put_request, payload.size()) ||
                    put_request.definition.offset != sizeof(put_request) ||
                    put_request.definition.size !=
                        payload.size() - sizeof(put_request)) {
                    reply.status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(
                               pipe, initial_identity, put_request.manager_id,
                               put_request.service_epoch,
                               put_request.registration_token,
                               security_registry_.get(), &caller_token)) {
                    reply.status = FASTFS_STATUS_ACCESS_DENIED;
                } else if (persistent_mount_catalog_ == nullptr ||
                           persistent_mount_operation_journal_ == nullptr) {
                    reply.status = FASTFS_STATUS_UNSUPPORTED;
                } else {
                    const uint8_t *wire_definition = fastfs_wire_span_data(
                        payload.data(), payload.size(), &put_request.definition);
                    std::vector<uint8_t> encoded;
                    PersistentMountDefinition definition{};
                    try {
                        if (wire_definition != nullptr) {
                            encoded.assign(wire_definition,
                                wire_definition + put_request.definition.size);
                        }
                    } catch (...) {
                        reply.status = FASTFS_STATUS_OUT_OF_MEMORY;
                    }
                    if (reply.status == FASTFS_STATUS_OK &&
                        (wire_definition == nullptr || encoded.empty() ||
                         !decode_persistent_mount_definition(
                             encoded, &definition))) {
                        reply.status = FASTFS_STATUS_PROTOCOL;
                    }
                    std::vector<uint8_t> canonical;
                    if (reply.status == FASTFS_STATUS_OK &&
                        (!encode_persistent_mount_definition(
                             definition, &canonical) || canonical != encoded)) {
                        reply.status = FASTFS_STATUS_PROTOCOL;
                    }
                    if (reply.status == FASTFS_STATUS_OK &&
                        definition.shared_base_section) {
                        /* Shared declaration needs an exact active Service pin proof. */
                        reply.status = FASTFS_STATUS_UNSUPPORTED;
                    }
                    if (reply.status == FASTFS_STATUS_OK &&
                        put_request.expected_revision != 0) {
                        std::vector<PersistentMountDefinition> existing;
                        std::string catalog_error;
                        if (!persistent_mount_catalog_->load_all(
                                &existing, &catalog_error)) {
                            reply.status = FASTFS_STATUS_INVALID_DATA;
                        } else {
                            const auto found = std::find_if(
                                existing.begin(), existing.end(),
                                [&](const PersistentMountDefinition &item) {
                                    return fastfs_runtime_id_equal(
                                        &item.mount_id, &definition.mount_id);
                                });
                            if (found != existing.end() &&
                                !manager_token_can_access_persistent_definition(
                                    caller_token, *found, false, false)) {
                                reply.status = FASTFS_STATUS_ACCESS_DENIED;
                            }
                        }
                    }
                    if (reply.status == FASTFS_STATUS_OK &&
                        !manager_token_can_access_persistent_definition(
                            caller_token, definition, true, true)) {
                        reply.status = FASTFS_STATUS_ACCESS_DENIED;
                    }
                    if (reply.status == FASTFS_STATUS_OK &&
                        bound_routes_ && bound_routes_->configured &&
                        bound_conflicts_with_v1_target(
                            bound_routes_->coordinator.get(), nullptr, definition.mount_id)) {
                        reply.status = FASTFS_STATUS_ALREADY_EXISTS;
                    }
                    bool mode_inserted = false;
                    SecurityId worker_stable_id{};
                    if (reply.status == FASTFS_STATUS_OK) {
                        fastfs_worker_id worker_id{};
                        if (!persistent_mount_worker_id(
                                definition.mount_id, &worker_id) ||
                            !security_id_from_runtime_id(
                                worker_id, &worker_stable_id)) {
                            reply.status = FASTFS_STATUS_INVALID_DATA;
                        } else if (!security_registry_->
                                       reserve_service_owned_worker_mode(
                                           worker_stable_id, &mode_inserted)) {
                            reply.status = FASTFS_STATUS_BUSY;
                        }
                    }
                    if (reply.status == FASTFS_STATUS_OK) {
                        std::string catalog_error;
                        reply.status = persistent_mount_operation_journal_->
                            save_mount_next_revision_if_no_active_operation(
                                definition, put_request.expected_revision,
                                &reply.revision, &catalog_error);
                        if (reply.status == FASTFS_STATUS_OK)
                            reply.mount_id = definition.mount_id;
                    }
                    if (mode_inserted &&
                        (reply.status == FASTFS_STATUS_BUSY ||
                         reply.status == FASTFS_STATUS_NOT_FOUND ||
                         reply.status == FASTFS_STATUS_ALREADY_EXISTS)) {
                        /* These CAS outcomes are known to precede publication. */
                        security_registry_->rollback_service_owned_worker_mode(
                            worker_stable_id);
                    }
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            if (!send_persistent_mount_reply(pipe, request, reply)) return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_REMOVE) {
            fastfs_service_persistent_mount_remove_request remove_request;
            fastfs_service_persistent_mount_remove_request_init(&remove_request);
            fastfs_service_persistent_mount_reply reply;
            fastfs_service_persistent_mount_reply_init(&reply);
            HANDLE caller_token = nullptr;
            if (payload.size() != sizeof(remove_request)) {
                reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&remove_request, payload.data(), sizeof(remove_request));
                if (!fastfs_service_persistent_mount_remove_request_is_valid(
                        &remove_request)) {
                    reply.status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(
                               pipe, initial_identity, remove_request.manager_id,
                               remove_request.service_epoch,
                               remove_request.registration_token,
                               security_registry_.get(), &caller_token)) {
                    reply.status = FASTFS_STATUS_ACCESS_DENIED;
                } else if (persistent_mount_catalog_ == nullptr ||
                           persistent_mount_operation_journal_ == nullptr) {
                    reply.status = FASTFS_STATUS_UNSUPPORTED;
                } else {
                    std::vector<PersistentMountDefinition> existing;
                    std::string catalog_error;
                    if (!persistent_mount_catalog_->load_all(
                            &existing, &catalog_error)) {
                        reply.status = FASTFS_STATUS_INVALID_DATA;
                    } else {
                        const auto found = std::find_if(
                            existing.begin(), existing.end(),
                            [&](const PersistentMountDefinition &item) {
                                return fastfs_runtime_id_equal(
                                    &item.mount_id, &remove_request.mount_id);
                            });
                        if (found == existing.end()) {
                            /* 不做第二次 catalog lookup/delete，避免与锁外发布竞态。 */
                            reply.status = FASTFS_STATUS_NOT_FOUND;
                        } else if (!manager_token_can_access_persistent_definition(
                                       caller_token, *found, false, false)) {
                            reply.status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            reply.status = persistent_mount_operation_journal_->
                                remove_mount_if_unreferenced(
                                    remove_request.mount_id,
                                    remove_request.expected_revision,
                                    &catalog_error);
                        }
                        if (reply.status == FASTFS_STATUS_OK) {
                            reply.mount_id = remove_request.mount_id;
                            reply.revision = remove_request.expected_revision;
                        }
                    }
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            if (!send_persistent_mount_reply(pipe, request, reply)) return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_SUBMIT) {
            fastfs_service_persistent_mount_operation_submit_request submit_request;
            fastfs_service_persistent_mount_operation_submit_request_init(
                &submit_request);
            fastfs_service_persistent_mount_operation_reply reply;
            fastfs_service_persistent_mount_operation_reply_init(&reply);
            HANDLE caller_token = nullptr;
            std::vector<uint8_t> caller_sid;
            PersistentMountDefinition definition{};
            bool invoke_host = false;
            ScopedTemporaryOwnerProcess temporary_owner_process;
            PeerIdentity temporary_owner;

            if (payload.size() < sizeof(submit_request)) {
                reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&submit_request, payload.data(),
                            sizeof(submit_request));
                if (!fastfs_service_persistent_mount_operation_submit_request_is_valid(
                        &submit_request, payload.size()) ||
                    submit_request.definition.offset != sizeof(submit_request) ||
                    submit_request.definition.size !=
                        payload.size() - sizeof(submit_request)) {
                    reply.status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(
                               pipe, initial_identity, submit_request.manager_id,
                               submit_request.service_epoch,
                               submit_request.registration_token,
                               security_registry_.get(), &caller_token,
                               &caller_sid)) {
                    reply.status = FASTFS_STATUS_ACCESS_DENIED;
                    if (persistent_mount_operation_host_ != nullptr)
                        persistent_mount_operation_host_->append_diagnostic_log(
                            "persistent SUBMIT denied: manager registration is not active");
                } else {
                    const uint8_t *wire_definition = fastfs_wire_span_data(
                        payload.data(), payload.size(), &submit_request.definition);
                    std::vector<uint8_t> encoded;
                    std::vector<uint8_t> canonical;
                    bool canonical_ok = false;
                    try {
                        if (wire_definition != nullptr) {
                            encoded.assign(
                                wire_definition,
                                wire_definition + submit_request.definition.size);
                        }
                        canonical_ok = !encoded.empty() &&
                            decode_persistent_mount_definition(
                                encoded, &definition) &&
                            encode_persistent_mount_definition(
                                definition, &canonical) &&
                            canonical == encoded;
                    } catch (...) {
                        canonical_ok = false;
                    }
                    if (!canonical_ok) {
                        reply.status = FASTFS_STATUS_PROTOCOL;
                    } else if (definition.lifetime == MountLifetime::Temporary &&
                               !fastfs_capabilities_satisfy(
                                   capabilities_, FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1,
                                   nullptr)) {
                        reply.status = FASTFS_STATUS_UNSUPPORTED;
                    } else if (definition.shared_base_section) {
                        /* Public shared submit stays closed until the active
                         * machine OwnerPin proof is part of admission. */
                        reply.status = FASTFS_STATUS_UNSUPPORTED;
                    } else if (!manager_token_can_access_persistent_definition(
                                   caller_token, definition, true, true, true)) {
                        reply.status = FASTFS_STATUS_ACCESS_DENIED;
                        if (persistent_mount_operation_host_ != nullptr)
                            persistent_mount_operation_host_->append_diagnostic_log(
                                "persistent SUBMIT denied: caller token cannot access definition source/mount point/upper");
                    } else if (persistent_mount_operation_host_ == nullptr) {
                        reply.status = FASTFS_STATUS_UNSUPPORTED;
                    } else {
                        // 既有载体在 journal admission 前拒绝；缺失目录交给
                        // 实际 provider 原子创建，不能先创建普通可写目录再改 ACL。
                        std::wstring root;
                        fastfs::security::ReadonlyMountRoot carrier;
                        if (!utf8_string_to_wide(definition.mount_point, &root)) {
                            reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
                        } else {
                            const DWORD attrs = GetFileAttributesW(root.c_str());
                            const DWORD root_error = GetLastError();
                            // FA10 第 2 票：per-mount reparse 策略覆盖
                            // （未指定则用机器级默认）。
                            fastfs::security::ReparsePolicy reparse_policy =
                                fastfs::security::mount_audit_policy().reparse;
                            fastfs::security::ReparsePolicy parsed_policy{};
                            if (fastfs::security::reparse_policy_from_mount_flags(
                                    definition.flags, &parsed_policy)) {
                                reparse_policy = parsed_policy;
                            }
                            const int reparse_policy_value =
                                static_cast<int>(reparse_policy);
                            std::string carrier_error;
                            if (attrs != INVALID_FILE_ATTRIBUTES &&
                                !carrier.open(root, false, false, &carrier_error,
                                             false, &reparse_policy_value)) {
                                reply.status = FASTFS_STATUS_ACCESS_DENIED;
                                if (persistent_mount_operation_host_ != nullptr) {
                                    const std::string diagnostic =
                                        "persistent SUBMIT denied: existing mount point carrier audit failed: " + carrier_error;
                                    persistent_mount_operation_host_->append_diagnostic_log(
                                        diagnostic.c_str());
                                }
                            } else if (attrs == INVALID_FILE_ATTRIBUTES &&
                                root_error != ERROR_FILE_NOT_FOUND &&
                                root_error != ERROR_PATH_NOT_FOUND) {
                                reply.status = FASTFS_STATUS_ACCESS_DENIED;
                                if (persistent_mount_operation_host_ != nullptr)
                                    persistent_mount_operation_host_->append_diagnostic_log(
                                        "persistent SUBMIT denied: mount point attributes unavailable");
                            } else if (attrs != INVALID_FILE_ATTRIBUTES) {
                                /*
                                 * FA06.11 6.1: mount point exists, capture the
                                 * 128-bit identity from the pinned carrier
                                 * handle. A request that carries an identity
                                 * must match the current directory (a replaced
                                 * mount point is refused); a request without one
                                 * gets the captured identity attached, so the
                                 * durable record and the Worker plan can both
                                 * refer to the same directory object.
                                 */
                                fastfs_mount_directory_identity_v1 observed{};
                                if (!carrier.directory_identity(&observed)) {
                                    reply.status = FASTFS_STATUS_ACCESS_DENIED;
                                    if (persistent_mount_operation_host_ != nullptr)
                                        persistent_mount_operation_host_->append_diagnostic_log(
                                            "persistent SUBMIT denied: mount point directory identity unavailable");
                                } else if (!fastfs_mount_directory_identity_v1_is_absent(
                                               &definition.directory_identity)) {
                                    if (!fastfs_mount_directory_identity_v1_equal(
                                            &definition.directory_identity,
                                            &observed)) {
                                        reply.status = FASTFS_STATUS_ACCESS_DENIED;
                                        if (persistent_mount_operation_host_ != nullptr)
                                            persistent_mount_operation_host_->append_diagnostic_log(
                                                "persistent SUBMIT denied: mount point identity changed since request");
                                    } else {
                                        invoke_host = true;
                                    }
                                } else {
                                    definition.directory_identity = observed;
                                    invoke_host = true;
                                }
                            } else {
                                invoke_host = true;
                            }
                        }
                    }
                }
            }

            if (invoke_host && definition.lifetime == MountLifetime::Temporary &&
                (!capture_named_pipe_client_identity_and_process(pipe, &temporary_owner,
                    &temporary_owner_process.value, nullptr, nullptr) ||
                 !identity_matches_exact_peer(initial_identity, temporary_owner) ||
                 temporary_owner.user_sid != caller_sid)) {
                reply.status = FASTFS_STATUS_ACCESS_DENIED;
                if (persistent_mount_operation_host_ != nullptr)
                    persistent_mount_operation_host_->append_diagnostic_log(
                        "persistent SUBMIT denied: temporary owner identity mismatch");
                invoke_host = false;
            }
            if (invoke_host && bound_routes_ && bound_routes_->configured &&
                bound_conflicts_with_v1_target(
                    bound_routes_->coordinator.get(),
                    &submit_request.request_key,
                    definition.mount_id)) {
                reply.status = FASTFS_STATUS_ALREADY_EXISTS;
                invoke_host = false;
            }
            if (invoke_host) {
                /* Host admission writes the journal and schedules launch work;
                 * never hold the pipe dispatch mutex while doing either. */
                dispatch_lock.unlock();
                PersistentMountOperationAdmissionResult admission;
                try {
                    admission = persistent_mount_operation_host_->
                        submit_persistent_mount_operation(
                            submit_request.request_key, caller_sid,
                            definition,
                            submit_request.expected_catalog_revision,
                            definition.lifetime == MountLifetime::Temporary ? &temporary_owner : nullptr,
                            temporary_owner_process.value);
                } catch (...) {
                    admission.queue_status = FASTFS_STATUS_INTERNAL;
                    admission.journal_result =
                        PersistentMountOperationJournalResult::Io;
                }

                const auto fill_reply = [this, &reply](
                    const PersistentMountOperationRecord &operation) {
                    switch (operation.phase) {
                    case PersistentMountOperationPhase::Accepted:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED;
                        break;
                    case PersistentMountOperationPhase::LaunchArmed:
                    case PersistentMountOperationPhase::WorkerIdentified:
                    case PersistentMountOperationPhase::WorkerStartArmed:
                    case PersistentMountOperationPhase::CatalogCommitted:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING;
                        break;
                    case PersistentMountOperationPhase::Ready:
                        reply.operation_state =
                            persistent_mount_operation_host_ != nullptr &&
                            !persistent_mount_operation_host_->
                                persistent_mount_operation_ready_proven(
                                    operation, nullptr)
                            ? FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING
                            : FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY;
                        break;
                    case PersistentMountOperationPhase::Cancelled:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED;
                        break;
                    case PersistentMountOperationPhase::Removing:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING;
                        break;
                    case PersistentMountOperationPhase::Removed:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
                        break;
                    default:
                        reply.operation_state = 0;
                        return false;
                    }
                    if (persistent_mount_operation_host_ != nullptr &&
                        persistent_mount_operation_host_->temporary_mount_operation_expired(operation))
                        reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED;
                    reply.service_epoch = operation.service_epoch;
                    reply.journal_revision = operation.record_revision;
                    reply.target_revision = operation.target_definition.revision;
                    reply.request_key = operation.request_key;
                    reply.mount_id = operation.target_definition.mount_id;
                    return reply.operation_state != 0;
                };
                if (admission.durable_accepted &&
                    fill_reply(admission.operation)) {
                    reply.status = FASTFS_STATUS_OK;
                } else {
                    switch (admission.journal_result) {
                    case PersistentMountOperationJournalResult::Conflict:
                    case PersistentMountOperationJournalResult::Busy:
                    case PersistentMountOperationJournalResult::Cancelled:
                    case PersistentMountOperationJournalResult::RemovalInProgress:
                    case PersistentMountOperationJournalResult::Removed:
                        reply.status = FASTFS_STATUS_BUSY;
                        break;
                    case PersistentMountOperationJournalResult::Invalid:
                        reply.status = (admission.queue_status == FASTFS_STATUS_UNSUPPORTED ||
                                        admission.queue_status == FASTFS_STATUS_ACCESS_DENIED)
                            ? admission.queue_status
                            : FASTFS_STATUS_INVALID_ARGUMENT;
                        break;
                    case PersistentMountOperationJournalResult::NotFound:
                        reply.status = FASTFS_STATUS_NOT_FOUND;
                        break;
                    case PersistentMountOperationJournalResult::Io:
                    default:
                        reply.status = admission.queue_status ==
                            FASTFS_STATUS_OK
                            ? FASTFS_STATUS_IO : admission.queue_status;
                        break;
                    }
                }
                if (reply.status != FASTFS_STATUS_OK &&
                    persistent_mount_operation_host_ != nullptr) {
                    /* 固定实例 durable SUBMIT 被拒时此前只回 BUSY，Service 侧
                     * 无任何痕迹；这里把三层结果分开落日志，仍不改判定。 */
                    persistent_mount_operation_host_->append_diagnostic_log(
                        "persistent mount SUBMIT rejected status=" +
                        std::to_string(static_cast<unsigned long>(reply.status)) +
                        " journal=" +
                        std::to_string(static_cast<int>(admission.journal_result)) +
                        " queue=" +
                        std::to_string(static_cast<unsigned long>(admission.queue_status)) +
                        " accepted=" +
                        std::string(admission.durable_accepted ? "1" : "0") +
                        " queued=" +
                        std::string(admission.queued ? "1" : "0") +
                        " phase=" +
                        std::to_string(static_cast<int>(admission.operation.phase)));
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            if (!send_persistent_mount_operation_reply(pipe, request, reply))
                return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_REMOVE) {
            fastfs_service_persistent_mount_operation_remove_request remove_request;
            fastfs_service_persistent_mount_operation_remove_request_init(
                &remove_request);
            fastfs_service_persistent_mount_operation_reply reply;
            fastfs_service_persistent_mount_operation_reply_init(&reply);
            HANDLE caller_token = nullptr;
            std::vector<uint8_t> caller_sid;
            bool invoke_host = false;

            if (payload.size() != sizeof(remove_request)) {
                reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&remove_request, payload.data(),
                            sizeof(remove_request));
                if (!fastfs_service_persistent_mount_operation_remove_request_is_valid(
                        &remove_request)) {
                    reply.status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(
                               pipe, initial_identity, remove_request.manager_id,
                               remove_request.service_epoch,
                               remove_request.registration_token,
                               security_registry_.get(), &caller_token,
                               &caller_sid)) {
                    reply.status = FASTFS_STATUS_ACCESS_DENIED;
                } else if (persistent_mount_operation_journal_ == nullptr ||
                           persistent_mount_operation_host_ == nullptr) {
                    reply.status = FASTFS_STATUS_UNSUPPORTED;
                } else {
                    /* The Host/coordinator repeats the exact request-key + SID
                     * lookup under its own bounded queue.  Do not perform a
                     * second catalog mutation here and do not hold the pipe
                     * dispatch mutex while waiting for STOP/owner proof. */
                    invoke_host = true;
                }
            }

            if (invoke_host) {
                dispatch_lock.unlock();
                PersistentMountRemovalResult removal{};
                try {
                    removal = persistent_mount_operation_host_->
                        remove_persistent_mount_operation(
                            remove_request.request_key, caller_sid, nullptr);
                } catch (...) {
                    removal.code = PersistentMountRemovalCode::Io;
                }

                const auto fill_operation = [&reply](
                    const PersistentMountOperationRecord &operation) {
                    switch (operation.phase) {
                    case PersistentMountOperationPhase::Accepted:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED;
                        break;
                    case PersistentMountOperationPhase::LaunchArmed:
                    case PersistentMountOperationPhase::WorkerIdentified:
                    case PersistentMountOperationPhase::WorkerStartArmed:
                    case PersistentMountOperationPhase::CatalogCommitted:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING;
                        break;
                    case PersistentMountOperationPhase::Ready:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY;
                        break;
                    case PersistentMountOperationPhase::Cancelled:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED;
                        break;
                    case PersistentMountOperationPhase::Removing:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING;
                        break;
                    case PersistentMountOperationPhase::Removed:
                        reply.operation_state =
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
                        break;
                    default:
                        reply.operation_state = 0;
                        return false;
                    }
                    reply.service_epoch = operation.service_epoch;
                    reply.journal_revision = operation.record_revision;
                    reply.target_revision = operation.target_definition.revision;
                    reply.request_key = operation.request_key;
                    reply.mount_id = operation.target_definition.mount_id;
                    return reply.operation_state != 0;
                };

                PersistentMountOperationRecord current{};
                std::string journal_error;
                const PersistentMountOperationJournalResult lookup =
                    persistent_mount_operation_journal_->lookup(
                        remove_request.request_key, caller_sid, &current,
                        &journal_error);
                if ((removal.code == PersistentMountRemovalCode::Removed ||
                     removal.code == PersistentMountRemovalCode::Pending) &&
                    lookup == PersistentMountOperationJournalResult::Found &&
                    fill_operation(current)) {
                    reply.status = FASTFS_STATUS_OK;
                } else if (removal.code == PersistentMountRemovalCode::NotFound ||
                           lookup == PersistentMountOperationJournalResult::NotFound) {
                    reply.status = FASTFS_STATUS_NOT_FOUND;
                } else if (removal.code == PersistentMountRemovalCode::Busy ||
                           removal.code == PersistentMountRemovalCode::Conflict) {
                    reply.status = FASTFS_STATUS_BUSY;
                } else if (removal.code == PersistentMountRemovalCode::Invalid ||
                           lookup == PersistentMountOperationJournalResult::Invalid) {
                    reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    reply.status = FASTFS_STATUS_IO;
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            if (!send_persistent_mount_operation_reply(pipe, request, reply))
                return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_STATUS) {
            fastfs_service_persistent_mount_operation_status_request status_request;
            fastfs_service_persistent_mount_operation_status_request_init(
                &status_request);
            fastfs_service_persistent_mount_operation_reply reply;
            fastfs_service_persistent_mount_operation_reply_init(&reply);
            HANDLE caller_token = nullptr;
            std::vector<uint8_t> caller_sid;
            if (payload.size() != sizeof(status_request)) {
                reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&status_request, payload.data(),
                            sizeof(status_request));
                if (!fastfs_service_persistent_mount_operation_status_request_is_valid(
                        &status_request)) {
                    reply.status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(
                               pipe, initial_identity, status_request.manager_id,
                               status_request.service_epoch,
                               status_request.registration_token,
                               security_registry_.get(), &caller_token,
                               &caller_sid)) {
                    reply.status = FASTFS_STATUS_ACCESS_DENIED;
                } else if (persistent_mount_operation_journal_ == nullptr) {
                    reply.status = FASTFS_STATUS_UNSUPPORTED;
                } else {
                    PersistentMountOperationRecord operation{};
                    std::string journal_error;
                    bool ready_proven = false;
                    PersistentMountOperationJournalResult result =
                        PersistentMountOperationJournalResult::Io;
                    if (persistent_mount_operation_host_ != nullptr) {
                        /*
                         * Exact Worker/registration/control proof may inspect
                         * Host-owned handles. Never hold the pipe dispatch
                         * mutex while doing that read-only bridge.
                         */
                        dispatch_lock.unlock();
                        result = persistent_mount_operation_host_->
                            query_persistent_mount_operation_status(
                                status_request.request_key, caller_sid,
                                &operation, &ready_proven, &journal_error);
                    } else {
                        result = persistent_mount_operation_journal_->lookup(
                            status_request.request_key, caller_sid,
                            &operation, &journal_error);
                    }
                    if (result == PersistentMountOperationJournalResult::NotFound) {
                        reply.status = FASTFS_STATUS_NOT_FOUND;
                    } else if (result == PersistentMountOperationJournalResult::Invalid) {
                        reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
                    } else if (result == PersistentMountOperationJournalResult::Io) {
                        reply.status = FASTFS_STATUS_IO;
                    } else if (result != PersistentMountOperationJournalResult::Found) {
                        reply.status = FASTFS_STATUS_INVALID_DATA;
                    } else {
                        switch (operation.phase) {
                        case PersistentMountOperationPhase::Accepted:
                            reply.operation_state =
                                FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_ACCEPTED;
                            break;
                        case PersistentMountOperationPhase::LaunchArmed:
                        case PersistentMountOperationPhase::WorkerIdentified:
                        case PersistentMountOperationPhase::WorkerStartArmed:
                        case PersistentMountOperationPhase::CatalogCommitted:
                            reply.operation_state =
                                FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING;
                            break;
                        case PersistentMountOperationPhase::Ready:
                            reply.operation_state = ready_proven
                                ? FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY
                                : FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_RECOVERY_PENDING;
                            break;
                        case PersistentMountOperationPhase::Cancelled:
                            reply.operation_state =
                                FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED;
                            break;
                        case PersistentMountOperationPhase::Removing:
                            reply.operation_state =
                                FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVING;
                            break;
                        case PersistentMountOperationPhase::Removed:
                            reply.operation_state =
                                FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
                            break;
                        default:
                            reply.status = FASTFS_STATUS_INVALID_DATA;
                            break;
                        }
                        if (reply.status == FASTFS_STATUS_OK) {
                            if (persistent_mount_operation_host_ != nullptr &&
                                persistent_mount_operation_host_->temporary_mount_operation_expired(operation))
                                reply.operation_state = FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED;
                            reply.service_epoch = operation.service_epoch;
                            reply.journal_revision = operation.record_revision;
                            reply.target_revision =
                                operation.target_definition.revision;
                            reply.request_key = operation.request_key;
                            reply.mount_id = operation.target_definition.mount_id;
                        }
                    }
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            if (!send_persistent_mount_operation_reply(pipe, request, reply))
                return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_TERMINAL) {
            fastfs_service_persistent_mount_operation_terminal_request
                terminal_request;
            fastfs_service_persistent_mount_operation_terminal_request_init(
                &terminal_request);
            fastfs_service_persistent_mount_operation_terminal_reply terminal_reply;
            fastfs_service_persistent_mount_operation_terminal_reply_init(
                &terminal_reply);
            HANDLE caller_token = nullptr;
            std::vector<uint8_t> caller_sid;
            if (payload.size() != sizeof(terminal_request)) {
                terminal_reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&terminal_request, payload.data(),
                            sizeof(terminal_request));
                if (!fastfs_service_persistent_mount_operation_terminal_request_is_valid(
                        &terminal_request)) {
                    terminal_reply.status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(
                               pipe, initial_identity, terminal_request.manager_id,
                               terminal_request.service_epoch,
                               terminal_request.registration_token,
                               security_registry_.get(), &caller_token,
                               &caller_sid)) {
                    terminal_reply.status = FASTFS_STATUS_ACCESS_DENIED;
                } else if (persistent_mount_operation_host_ == nullptr) {
                    terminal_reply.status = FASTFS_STATUS_UNSUPPORTED;
                } else {
                    /*
                     * Read-only projection: it inspects the durable record
                     * and the live Worker observation. Never hold the pipe
                     * dispatch mutex while doing that.
                     */
                    dispatch_lock.unlock();
                    std::string terminal_error;
                    const bool projected =
                        persistent_mount_operation_host_->
                            project_persistent_mount_operation_terminal(
                                terminal_request.request_key, caller_sid,
                                &terminal_reply, &terminal_error);
                    if (!projected &&
                        terminal_reply.status == FASTFS_STATUS_OK) {
                        terminal_reply.status = FASTFS_STATUS_INTERNAL;
                    }
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            if (!send_persistent_mount_operation_terminal_reply(
                    pipe, request, terminal_reply)) return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_PERSISTENT_MOUNT_OPERATION_CANCEL) {
            fastfs_service_persistent_mount_operation_cancel_request cancel_request;
            fastfs_service_persistent_mount_operation_cancel_request_init(
                &cancel_request);
            fastfs_service_persistent_mount_operation_reply reply;
            fastfs_service_persistent_mount_operation_reply_init(&reply);
            HANDLE caller_token = nullptr;
            std::vector<uint8_t> caller_sid;
            if (payload.size() != sizeof(cancel_request)) {
                reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&cancel_request, payload.data(),
                            sizeof(cancel_request));
                if (!fastfs_service_persistent_mount_operation_cancel_request_is_valid(
                        &cancel_request)) {
                    reply.status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(
                               pipe, initial_identity, cancel_request.manager_id,
                               cancel_request.service_epoch,
                               cancel_request.registration_token,
                               security_registry_.get(), &caller_token,
                               &caller_sid)) {
                    reply.status = FASTFS_STATUS_ACCESS_DENIED;
                } else if (persistent_mount_operation_journal_ == nullptr) {
                    reply.status = FASTFS_STATUS_UNSUPPORTED;
                } else {
                    PersistentMountOperationRecord current{};
                    std::string journal_error;
                    const PersistentMountOperationJournalResult lookup_result =
                        persistent_mount_operation_journal_->lookup(
                            cancel_request.request_key, caller_sid, &current,
                            &journal_error);
                    if (lookup_result ==
                        PersistentMountOperationJournalResult::NotFound) {
                        reply.status = FASTFS_STATUS_NOT_FOUND;
                    } else if (lookup_result ==
                               PersistentMountOperationJournalResult::Invalid) {
                        reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
                    } else if (lookup_result !=
                               PersistentMountOperationJournalResult::Found) {
                        reply.status = FASTFS_STATUS_IO;
                    } else {
                        PersistentMountOperationRecord cancelled{};
                        const PersistentMountOperationJournalResult result =
                            persistent_mount_operation_journal_->cancel_accepted(
                                cancel_request.service_epoch,
                                cancel_request.request_key, caller_sid,
                                current.record_revision, &cancelled,
                                &journal_error);
                        if (result == PersistentMountOperationJournalResult::Updated ||
                            result == PersistentMountOperationJournalResult::Cancelled) {
                            if (persistent_mount_operation_host_ != nullptr)
                                persistent_mount_operation_host_->release_terminal_temporary_mount_owner(
                                    cancelled.request_key, caller_sid);
                            reply.operation_state =
                                FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_CANCELLED;
                            reply.service_epoch = cancelled.service_epoch;
                            reply.journal_revision = cancelled.record_revision;
                            reply.target_revision =
                                cancelled.target_definition.revision;
                            reply.request_key = cancelled.request_key;
                            reply.mount_id =
                                cancelled.target_definition.mount_id;
                        } else if (result ==
                                   PersistentMountOperationJournalResult::NotFound) {
                            reply.status = FASTFS_STATUS_NOT_FOUND;
                        } else if (result ==
                                       PersistentMountOperationJournalResult::Busy ||
                                   result ==
                                       PersistentMountOperationJournalResult::Conflict) {
                            reply.status = FASTFS_STATUS_BUSY;
                        } else if (result ==
                                   PersistentMountOperationJournalResult::Invalid) {
                            reply.status = FASTFS_STATUS_INVALID_ARGUMENT;
                        } else {
                            reply.status = FASTFS_STATUS_IO;
                        }
                    }
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            if (!send_persistent_mount_operation_reply(pipe, request, reply))
                return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_STORE_IMPORT_RAW) {
            fastfs_service_store_import_raw_request import_request;
            fastfs_service_store_import_raw_request_init(&import_request);
            fastfs_service_store_import_raw_reply import_reply;
            fastfs_service_store_import_raw_reply_init(&import_reply);
            std::vector<uint8_t> reply_payload;
            std::vector<uint8_t> descriptor_bytes;
            fastfs::shared_content_store::ObjectDescriptor descriptor;
            fastfs::shared_content_store::BuildKey build_key;
            std::string import_error;
            HANDLE caller_token = nullptr;
            SecurityId imported_domain{};
            fastfs_service_store_identity imported_identity;
            fastfs_service_store_identity_init(&imported_identity);

            if (payload.size() < sizeof(import_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&import_request, payload.data(),
                            sizeof(import_request));
                if (!fastfs_service_store_import_raw_request_is_valid(
                        &import_request, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    if (!active_manager_registration(
                            pipe, initial_identity, import_request.manager_id,
                            import_request.service_epoch,
                            import_request.registration_token,
                            security_registry_.get(), &caller_token)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else if (!test_machine_store_root_ ||
                               !test_machine_store_ ||
                               !test_machine_store_root_->validated()) {
                        status = FASTFS_STATUS_UNSUPPORTED;
                    } else {
                        imported_identity.cache_domain_id =
                            test_machine_store_root_->domain_id;
                        if (!security_id_from_runtime_id(
                                imported_identity.cache_domain_id,
                                &imported_domain)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else if (store_domain_registry_.is_bound(
                                       imported_domain) &&
                                   !authorize_store_domain(
                                       imported_identity, initial_identity,
                                       &store_domain_registry_, false)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            std::wstring source_path;
                            if (!decode_utf8_source_path(
                                    payload, import_request.source_path,
                                    &source_path)) {
                                status = FASTFS_STATUS_INVALID_ARGUMENT;
                            } else {
                                status = fastfs::shared_content_store::
                                    import_raw_file_as_caller(
                                        *test_machine_store_, caller_token,
                                        source_path, &descriptor, &import_error,
                                        &build_key);
                                if (status == FASTFS_STATUS_OK &&
                                    (!fastfs_runtime_id_equal(
                                         &descriptor.cache_domain_id,
                                         &test_machine_store_root_->domain_id) ||
                                     descriptor.object_domain !=
                                         fastfs::shared_content_store::
                                             ObjectDomain::RawFile)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                }
                                if (status == FASTFS_STATUS_OK) {
                                    status = index_imported_raw_object(
                                        store_authority_, *test_machine_store_,
                                        import_request.manager_id, build_key,
                                        descriptor, &import_error);
                                }
                                if (status == FASTFS_STATUS_OK &&
                                    !fastfs::shared_content_store::
                                        encode_object_descriptor(
                                            descriptor, &descriptor_bytes,
                                            &import_error)) {
                                    status = FASTFS_STATUS_INTERNAL;
                                }
                                /* 首次归属只由经过 caller-token 导入、对象索引和
                                 * canonical descriptor 编码的成功 Manager 操作建立。
                                 * 失败 pin、lookup 或其它 Worker RPC 不得抢占 domain。 */
                                if (status == FASTFS_STATUS_OK &&
                                    !authorize_store_domain(
                                        imported_identity, initial_identity,
                                        &store_domain_registry_, true)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                }
                            }
                        }
                    }
                    if (caller_token != nullptr) {
                        CloseHandle(caller_token);
                        caller_token = nullptr;
                    }
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            import_reply.status = status;
            if (status == FASTFS_STATUS_OK) {
                import_reply.cache_domain_id =
                    test_machine_store_root_->domain_id;
                import_reply.descriptor.offset = sizeof(import_reply);
                import_reply.descriptor.size = descriptor_bytes.size();
            }
            try {
                reply_payload.resize(sizeof(import_reply) +
                                     descriptor_bytes.size());
            } catch (...) {
                return false;
            }
            std::memcpy(reply_payload.data(), &import_reply,
                        sizeof(import_reply));
            if (!descriptor_bytes.empty()) {
                std::memcpy(reply_payload.data() + sizeof(import_reply),
                            descriptor_bytes.data(), descriptor_bytes.size());
            }
            if (!send_store_import_raw_reply(pipe, request, reply_payload)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_PREPARE ||
                   request.message_type ==
                       FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_PREPARE) {
            const bool admission_route =
                request.message_type ==
                FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_PREPARE;
            fastfs_service_machine_shared_prepare_request prepare_request;
            fastfs_service_machine_shared_prepare_request_init(&prepare_request);
            fastfs_machine_shared_prepare_reply prepare_reply;
            fastfs_machine_shared_prepare_reply_init(&prepare_reply);
            HANDLE caller_token = nullptr;
            HANDLE verified_view_root = INVALID_HANDLE_VALUE;

            if (payload.size() < sizeof(prepare_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&prepare_request, payload.data(),
                            sizeof(prepare_request));
                if (!fastfs_service_machine_shared_prepare_request_is_valid(
                        &prepare_request, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else if (!active_manager_registration(
                               pipe, initial_identity,
                               prepare_request.manager_id,
                               prepare_request.service_epoch,
                               prepare_request.registration_token,
                               security_registry_.get(), &caller_token)) {
                    status = FASTFS_STATUS_ACCESS_DENIED;
                } else {
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                    const std::wstring test_prefix =
                        FASTFS_SERVICE_TEST_PIPE_PREFIX;
                    const bool admission_capable =
                        !admission_route ||
                        fastfs_capabilities_satisfy(
                            capabilities_,
                            FASTFS_SERVICE_CAP_MACHINE_SHARED_READONLY_V1,
                            nullptr);
                    if (pipe_name_.size() <= test_prefix.size() ||
                        pipe_name_.compare(0, test_prefix.size(),
                                           test_prefix) != 0 ||
                        !admission_capable ||
                        machine_shared_grant_registry_ == nullptr ||
                        !test_machine_store_root_ || !test_machine_store_ ||
                        !test_machine_store_root_->validated()) {
                        status = FASTFS_STATUS_UNSUPPORTED;
                    } else {
                        std::wstring source_path;
                        std::wstring mount_root;
                        if (!decode_utf8_source_path(
                                payload, prepare_request.prepare.source_path,
                                &source_path) ||
                            !decode_utf8_source_path(
                                payload, prepare_request.prepare.mount_root,
                                &mount_root)) {
                            status = FASTFS_STATUS_INVALID_ARGUMENT;
                        } else if (!open_verified_shared_view_root(
                                       caller_token, mount_root,
                                       &verified_view_root)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            MachineSharedGrantPreparationRequest internal_request;
                            internal_request.manager_id =
                                prepare_request.manager_id;
                            internal_request.caller_impersonation_token =
                                caller_token;
                            internal_request.source_path = std::move(source_path);
                            internal_request.verified_view_root =
                                verified_view_root;
                            internal_request.mount_id =
                                prepare_request.prepare.mount_id;
                            internal_request.view_id =
                                prepare_request.prepare.view_id;
                            internal_request.generation_id =
                                prepare_request.prepare.generation_id;
                            MachineSharedGrantV1 grant;
                            std::string preparation_error;
                            status = prepare_machine_shared_grant(
                                *machine_shared_grant_registry_,
                                store_authority_, *test_machine_store_,
                                internal_request, &grant, &preparation_error);
                            if (status == FASTFS_STATUS_OK) {
                                prepare_reply.grant_id = grant.grant_id;
                                prepare_reply.grant_revision = grant.revision;
                                prepare_reply.mount_id = grant.mount_id;
                                prepare_reply.view_id = grant.view_id;
                                prepare_reply.generation_id = grant.generation_id;
                            }
                        }
                    }
#else
                    /* 固定 Service 不把这个内部消息编译成 machine Store
                     * 导入入口；即使客户端知道 message ID，也只能得到
                     * fail-closed 的 UNSUPPORTED。 */
                    status = FASTFS_STATUS_UNSUPPORTED;
#endif
                }
            }
            if (verified_view_root != INVALID_HANDLE_VALUE)
                CloseHandle(verified_view_root);
            if (caller_token != nullptr) CloseHandle(caller_token);
            prepare_reply.status = status;
            if (!send_machine_shared_prepare_reply(pipe, request,
                                                   prepare_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ATTACH ||
                   request.message_type ==
                       FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_ATTACH) {
            /* SHARE-162 只推进 claim proof 与 Prepared->Active CAS。这里
             * 不发起 Store pin、section open 或任何数据面 handoff；那些
             * 生命周期动作仍由已有 Worker/Store seam 独立完成。 */
            const bool admission_route =
                request.message_type ==
                FASTFS_SERVICE_MESSAGE_MACHINE_SHARED_ADMISSION_ATTACH;
            fastfs_machine_shared_attach_request attach_request;
            fastfs_machine_shared_attach_request_init(&attach_request);
            fastfs_machine_shared_prepare_reply attach_reply;
            fastfs_machine_shared_prepare_reply_init(&attach_reply);
            HANDLE caller_token = nullptr;

            if (payload.size() != sizeof(attach_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&attach_request, payload.data(),
                            sizeof(attach_request));
                if (!fastfs_machine_shared_attach_request_is_valid(
                        &attach_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    PeerIdentity captured_identity;
                    DWORD capture_error = ERROR_SUCCESS;
                    RegistrationLease worker;
                    const bool caller_captured =
                        capture_named_pipe_client_identity_and_token(
                            pipe, &captured_identity, &caller_token,
                            &capture_error, nullptr) &&
                        identity_matches_exact_peer(
                            initial_identity, captured_identity);
                    const bool worker_active = caller_captured &&
                        active_worker_registration(
                            pipe, initial_identity,
                            attach_request.worker_id,
                            attach_request.registration_token,
                            attach_request.service_epoch,
                            security_registry_.get(), &worker);
                    if (!worker_active) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                        const std::wstring test_prefix =
                            FASTFS_SERVICE_TEST_PIPE_PREFIX;
                        const bool admission_capable =
                            !admission_route ||
                            fastfs_capabilities_satisfy(
                                capabilities_,
                                FASTFS_SERVICE_CAP_MACHINE_SHARED_READONLY_V1,
                                nullptr);
                        if (pipe_name_.size() <= test_prefix.size() ||
                            pipe_name_.compare(0, test_prefix.size(),
                                               test_prefix) != 0 ||
                            !admission_capable ||
                            machine_shared_grant_registry_ == nullptr ||
                            persistent_mount_operation_journal_ == nullptr) {
                            status = FASTFS_STATUS_UNSUPPORTED;
                        } else {
                            PersistentMountOperationRecord operation;
                            const auto operation_result =
                                persistent_mount_operation_journal_->
                                    lookup_active_by_worker(
                                        attach_request.worker_id,
                                        &operation, nullptr);
                            switch (operation_result) {
                            case PersistentMountOperationJournalResult::NotFound:
                                status = FASTFS_STATUS_NOT_FOUND;
                                break;
                            case PersistentMountOperationJournalResult::Busy:
                                status = FASTFS_STATUS_BUSY;
                                break;
                            case PersistentMountOperationJournalResult::Io:
                                status = FASTFS_STATUS_IO;
                                break;
                            case PersistentMountOperationJournalResult::Invalid:
                                status = FASTFS_STATUS_INVALID_ARGUMENT;
                                break;
                            case PersistentMountOperationJournalResult::Found:
                                if (!fastfs_request_key_equal(
                                        &attach_request.request_key,
                                        &operation.request_key) ||
                                    !fastfs_runtime_id_equal(
                                        &attach_request.worker_id,
                                        &operation.worker_id)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                    break;
                                }

                                /* Service-owned Worker 可能在 Host 完成
                                 * launch 后的普通 identity CAS 之前先发出
                                 * admission。只在 admission route、精确
                                 * registration peer 与当前 LaunchArmed
                                 * revision 下原子补齐同一 PID/create-time；
                                 * 不放宽 PIN_VIEW 的 Active gate。 */
                                if (admission_route &&
                                    operation.phase ==
                                        PersistentMountOperationPhase::LaunchArmed) {
                                    PersistentMountOperationRecord identified;
                                    std::string identity_error;
                                    const auto identity_result =
                                        persistent_mount_operation_journal_->
                                            record_worker_identity(
                                                attach_request.service_epoch,
                                                operation.request_key,
                                                operation.record_revision,
                                                worker.peer.process_id,
                                                worker.peer.process_creation_time,
                                                &identified, &identity_error);
                                    if (identity_result ==
                                            PersistentMountOperationJournalResult::Updated) {
                                        operation = std::move(identified);
                                    } else if (
                                        identity_result ==
                                            PersistentMountOperationJournalResult::Busy &&
                                        identified.phase ==
                                            PersistentMountOperationPhase::WorkerIdentified &&
                                        identified.worker_pid ==
                                            worker.peer.process_id &&
                                        identified.worker_creation_time ==
                                            worker.peer.process_creation_time) {
                                        /* Host 的 launch-side CAS 已经赢得
                                         * 竞态；继续使用同一 durable snapshot。 */
                                        operation = std::move(identified);
                                    } else {
                                        status = identity_result ==
                                                PersistentMountOperationJournalResult::Io
                                            ? FASTFS_STATUS_IO
                                            : identity_result ==
                                                PersistentMountOperationJournalResult::NotFound
                                            ? FASTFS_STATUS_NOT_FOUND
                                            : identity_result ==
                                                PersistentMountOperationJournalResult::Busy
                                            ? FASTFS_STATUS_BUSY
                                            : FASTFS_STATUS_ACCESS_DENIED;
                                        break;
                                    }
                                }

                                {
                                    fastfs::worker::MountWorkerPlan plan;
                                    fastfs_status_t plan_status =
                                        FASTFS_STATUS_INTERNAL;
                                    std::string plan_error;
                                    if (!build_persistent_mount_worker_plan(
                                            operation, &plan, &plan_status,
                                            &plan_error) ||
                                        plan_status != FASTFS_STATUS_OK) {
                                        status = plan_status == FASTFS_STATUS_OK
                                            ? FASTFS_STATUS_INVALID_DATA
                                            : plan_status;
                                        break;
                                    }

                                    const auto expected_worker =
                                        owner_pin_peer_identity(worker.peer);
                                    fastfs::shared_content_store::OwnerPinIntent
                                        intent;
                                    intent.client_id = operation.worker_id;
                                    intent.view_id = plan.shared_view_id;
                                    intent.pin_request_id =
                                        plan.shared_pin_request_id;
                                    intent.unpin_request_id =
                                        plan.shared_unpin_request_id;
                                    intent.holder_id = plan.mount_id;
                                    intent.generation_id =
                                        plan.shared_generation_id;
                                    intent.worker_identity = expected_worker;
                                    std::string descriptor_error;
                                    if (!fastfs::shared_content_store::
                                            decode_object_descriptor(
                                                plan.shared_object_descriptor.data(),
                                                plan.shared_object_descriptor.size(),
                                                &intent.descriptor,
                                                &descriptor_error)) {
                                        status = FASTFS_STATUS_INVALID_DATA;
                                        break;
                                    }

                                    MachineSharedGrantV1 matched_grant;
                                    const fastfs_status_t claim_status =
                                        validate_machine_shared_view_claim(
                                            *machine_shared_grant_registry_,
                                            attach_request.grant_id,
                                            attach_request.grant_revision,
                                            caller_token, operation, plan,
                                            intent, expected_worker,
                                            &matched_grant, &plan_error);
                                    if (claim_status != FASTFS_STATUS_OK) {
                                        status = claim_status;
                                        break;
                                    }
                                    if (!fastfs_runtime_id_equal(
                                            &attach_request.mount_id,
                                            &matched_grant.mount_id) ||
                                        !fastfs_runtime_id_equal(
                                            &attach_request.view_id,
                                            &matched_grant.view_id) ||
                                        !fastfs_runtime_id_equal(
                                            &attach_request.generation_id,
                                            &matched_grant.generation_id)) {
                                        status = FASTFS_STATUS_ACCESS_DENIED;
                                        break;
                                    }

                                    uint64_t published_revision =
                                        matched_grant.revision;
                                    if (matched_grant.state ==
                                            MachineSharedGrantState::Prepared) {
                                        matched_grant.state =
                                            MachineSharedGrantState::Active;
                                        status =
                                            machine_shared_grant_registry_->
                                                save_next_revision(
                                                    matched_grant,
                                                    attach_request.grant_revision,
                                                    &published_revision,
                                                    &plan_error);
                                    } else if (matched_grant.state ==
                                               MachineSharedGrantState::Active) {
                                        status = FASTFS_STATUS_OK;
                                    } else {
                                        status = FASTFS_STATUS_ACCESS_DENIED;
                                    }
                                    if (status == FASTFS_STATUS_OK) {
                                        attach_reply.grant_id =
                                            matched_grant.grant_id;
                                        attach_reply.grant_revision =
                                            published_revision;
                                        attach_reply.mount_id =
                                            matched_grant.mount_id;
                                        attach_reply.view_id =
                                            matched_grant.view_id;
                                        attach_reply.generation_id =
                                            matched_grant.generation_id;
                                    }
                                }
                                break;
                            default:
                                status = FASTFS_STATUS_ACCESS_DENIED;
                                break;
                            }
                        }
#else
                        /* 固定 Service 不打开 machine shared claim/Active
                         * seam；即使客户端知道 message ID 也只能 fail closed。 */
                        status = FASTFS_STATUS_UNSUPPORTED;
#endif
                    }
                }
            }
            if (caller_token != nullptr) CloseHandle(caller_token);
            attach_reply.status = status;
            if (!send_machine_shared_prepare_reply(pipe, request,
                                                   attach_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_RESERVE ||
                   request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_LOOKUP) {
            const bool reserve_request = request.message_type ==
                FASTFS_SERVICE_MESSAGE_STORE_RESERVE;
            fastfs_service_store_reserve_request store_request;
            fastfs_service_store_reserve_request_init(&store_request);
            fastfs_service_store_reserve_reply reserve_reply;
            fastfs_service_store_reserve_reply_init(&reserve_reply);
            fastfs_service_store_lookup_reply lookup_reply;
            fastfs_service_store_lookup_reply_init(&lookup_reply);
            if (payload.size() < sizeof(store_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&store_request,
                            payload.data(),
                            sizeof(store_request));
                if (!fastfs_service_store_reserve_request_is_valid(
                        &store_request,
                        payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe,
                            initial_identity,
                            store_request.identity,
                            security_registry_.get(),
                            &participant)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        const uint8_t *build_key_bytes = fastfs_wire_span_data(
                            payload.data(), payload.size(), &store_request.build_key);
                        if (build_key_bytes == nullptr) {
                            status = FASTFS_STATUS_PROTOCOL;
                        } else {
                            fastfs::shared_content_store::BuildKey build_key;
                            std::string error;
                            if (!fastfs::shared_content_store::decode_build_key(
                                    build_key_bytes,
                                    static_cast<size_t>(store_request.build_key.size),
                                    &build_key,
                                    &error)) {
                                status = FASTFS_STATUS_PROTOCOL;
                            } else if (!fastfs_runtime_id_equal(
                                           &build_key.cache_domain_id,
                                           &store_request.identity.cache_domain_id)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else {
                                SecurityId cache_domain_id{};
                                if (!security_id_from_runtime_id(
                                        store_request.identity.cache_domain_id,
                                        &cache_domain_id)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else if (store_domain_registry_.is_bound(
                                               cache_domain_id) &&
                                           !authorize_store_domain(
                                               store_request.identity,
                                               participant.peer,
                                               &store_domain_registry_, false)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else if (!reserve_request &&
                                           !authorize_store_domain(
                                               store_request.identity,
                                               participant.peer,
                                               &store_domain_registry_, false)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else {
                                    fastfs::shared_content_store::ReservationRequestKey
                                        request_key;
                                    request_key.client_id =
                                        store_request.request_key.client_id;
                                    request_key.request_id =
                                        store_request.request_key.request_id;
                                    if (reserve_request) {
                                        const auto result =
                                            store_authority_.reserve(
                                                request_key, build_key, &error);
                                        status = result.status;
                                        reserve_reply.disposition =
                                            static_cast<uint32_t>(
                                                result.disposition);
                                        reserve_reply.service_epoch =
                                            result.service_epoch;
                                        reserve_reply.reservation_id =
                                            result.reservation_id;
                                        if (status == FASTFS_STATUS_OK &&
                                            !authorize_store_domain(
                                                store_request.identity,
                                                participant.peer,
                                                &store_domain_registry_, true)) {
                                            status = FASTFS_STATUS_ACCESS_DENIED;
                                        }
                                    } else {
                                        const auto result =
                                            store_authority_.lookup(
                                                build_key, &error);
                                        status = result.status;
                                        lookup_reply.state =
                                            static_cast<uint32_t>(result.state);
                                        lookup_reply.service_epoch =
                                            result.service_epoch;
                                        lookup_reply.reservation_id =
                                            result.reservation_id;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (reserve_request) {
                reserve_reply.status = status;
                if (!send_store_reserve_reply(pipe, request, reserve_reply)) {
                    return false;
                }
            } else {
                lookup_reply.status = status;
                if (!send_store_lookup_reply(pipe, request, lookup_reply)) {
                    return false;
                }
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_ACQUIRE_BUILDER) {
            fastfs_service_store_acquire_builder_request store_request;
            fastfs_service_store_acquire_builder_request_init(&store_request);
            fastfs_service_store_builder_lease_reply reply;
            fastfs_service_store_builder_lease_reply_init(&reply);
            if (payload.size() < sizeof(store_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&store_request,
                            payload.data(),
                            sizeof(store_request));
                if (!fastfs_service_store_acquire_builder_request_is_valid(
                        &store_request, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe,
                            initial_identity,
                            store_request.identity,
                            security_registry_.get(),
                            &participant)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        fastfs::shared_content_store::BuildKey build_key;
                        if (decode_store_build_key(
                                payload,
                                store_request.build_key,
                                store_request.identity,
                                &build_key,
                                &status)) {
                            if (!authorize_store_domain(
                                    store_request.identity,
                                    participant.peer,
                                    &store_domain_registry_,
                                    false)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else {
                                fastfs::shared_content_store::ReservationRequestKey
                                    request_key;
                                request_key.client_id = store_request.request_key.client_id;
                                request_key.request_id = store_request.request_key.request_id;
                                const auto result = store_authority_.acquire_builder_lease(
                                    store_request.reservation_id,
                                    request_key,
                                    build_key,
                                    store_request.now_unix_ms,
                                    store_request.lease_duration_ms,
                                    nullptr);
                                status = result.status;
                                reply.service_epoch = result.lease.service_epoch;
                                if (result.accepted) {
                                    store_builder_lease_to_wire(result.lease, &reply.lease);
                                }
                            }
                        }
                    }
                }
            }
            reply.status = status;
            if (!send_store_builder_lease_reply(pipe, request, reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_RENEW_BUILDER) {
            fastfs_service_store_renew_builder_request store_request;
            fastfs_service_store_renew_builder_request_init(&store_request);
            fastfs_service_store_builder_lease_reply reply;
            fastfs_service_store_builder_lease_reply_init(&reply);
            if (payload.size() < sizeof(store_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&store_request,
                            payload.data(),
                            sizeof(store_request));
                if (!fastfs_service_store_renew_builder_request_is_valid(
                        &store_request, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe,
                            initial_identity,
                            store_request.identity,
                            security_registry_.get(),
                            &participant)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        fastfs::shared_content_store::BuildKey build_key;
                        if (decode_store_build_key(
                                payload,
                                store_request.build_key,
                                store_request.identity,
                                &build_key,
                                &status)) {
                            if (!authorize_store_domain(
                                    store_request.identity,
                                    participant.peer,
                                    &store_domain_registry_,
                                    false)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else {
                                fastfs::shared_content_store::BuilderLease lease =
                                    store_builder_lease_from_wire(store_request.lease);
                                fastfs::shared_content_store::BuilderLease renewed;
                                if (store_authority_.renew_builder_lease(
                                        lease,
                                        build_key,
                                        store_request.now_unix_ms,
                                        store_request.lease_duration_ms,
                                        &renewed,
                                        nullptr)) {
                                    status = FASTFS_STATUS_OK;
                                    reply.service_epoch = renewed.service_epoch;
                                    store_builder_lease_to_wire(renewed, &reply.lease);
                                } else {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                }
                            }
                        }
                    }
                }
            }
            reply.status = status;
            if (!send_store_builder_lease_reply(pipe, request, reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_COMMIT ||
                   request.message_type == FASTFS_SERVICE_MESSAGE_STORE_ABORT) {
            const bool commit_request = request.message_type ==
                FASTFS_SERVICE_MESSAGE_STORE_COMMIT;
            fastfs_service_store_commit_request store_request;
            fastfs_service_store_commit_request_init(&store_request);
            fastfs_service_store_operation_reply reply;
            fastfs_service_store_operation_reply_init(&reply);
            if (payload.size() < sizeof(store_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&store_request,
                            payload.data(),
                            sizeof(store_request));
                const bool valid = commit_request
                    ? fastfs_service_store_commit_request_is_valid(
                          &store_request, payload.size())
                    : fastfs_service_store_abort_request_is_valid(
                          &store_request, payload.size());
                if (!valid) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe,
                            initial_identity,
                            store_request.identity,
                            security_registry_.get(),
                            &participant)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        fastfs::shared_content_store::BuildKey build_key;
                        if (decode_store_build_key(
                                payload,
                                store_request.build_key,
                                store_request.identity,
                                &build_key,
                                &status)) {
                            fastfs::shared_content_store::BuilderLease lease =
                                store_builder_lease_from_wire(store_request.lease);
                            bool operation_ok = false;
                            if (commit_request) {
                                const uint8_t *descriptor_bytes =
                                    fastfs_wire_span_data(
                                        payload.data(),
                                        payload.size(),
                                        &store_request.descriptor);
                                fastfs::shared_content_store::ObjectDescriptor descriptor;
                                if (descriptor_bytes == nullptr ||
                                    !fastfs::shared_content_store::decode_object_descriptor(
                                        descriptor_bytes,
                                        static_cast<size_t>(store_request.descriptor.size),
                                        &descriptor,
                                        nullptr)) {
                                    status = FASTFS_STATUS_PROTOCOL;
                                } else if (!fastfs_runtime_id_equal(
                                               &descriptor.cache_domain_id,
                                               &store_request.identity.cache_domain_id) ||
                                           !authorize_store_domain(
                                               store_request.identity,
                                               participant.peer,
                                               &store_domain_registry_,
                                               false)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else {
                                    operation_ok = store_authority_.commit(
                                        lease,
                                        build_key,
                                        store_request.now_unix_ms,
                                        descriptor,
                                        nullptr);
                                }
                            } else if (!authorize_store_domain(
                                           store_request.identity,
                                           participant.peer,
                                           &store_domain_registry_,
                                           false)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else {
                                operation_ok = store_authority_.abort(
                                    lease,
                                    build_key,
                                    store_request.now_unix_ms,
                                    nullptr);
                            }
                            if (status == FASTFS_STATUS_OK) {
                                status = operation_ok
                                    ? FASTFS_STATUS_OK
                                    : FASTFS_STATUS_ACCESS_DENIED;
                            }
                            reply.reservation_id = store_request.lease.reservation_id;
                            reply.service_epoch = store_authority_.service_epoch();
                        }
                    }
                }
            }
            reply.status = status;
            if (!send_store_operation_reply(pipe, request, reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_PIN_VIEW ||
                   request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_UNPIN_VIEW) {
            const bool pin_view = request.message_type ==
                FASTFS_SERVICE_MESSAGE_STORE_PIN_VIEW;
            fastfs_service_store_pin_reply reply;
            fastfs_service_store_pin_reply_init(&reply);
            if (pin_view) {
                fastfs_service_store_pin_view_request store_request;
                fastfs_service_store_pin_view_request_init(&store_request);
                if (payload.size() < sizeof(store_request)) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    std::memcpy(&store_request, payload.data(), sizeof(store_request));
                    if (!fastfs_service_store_pin_view_request_is_valid(
                            &store_request, payload.size())) {
                        status = FASTFS_STATUS_PROTOCOL;
                    } else {
                        ParticipantLease participant;
                        if (!active_store_participant(
                                pipe, initial_identity, store_request.identity,
                                security_registry_.get(), &participant)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            bool persistent_pin_allowed = true;
                            bool persistent_operation_found = false;
                            HANDLE shared_claim_token = nullptr;
                            bool shared_claim_authorized = false;
                            PersistentMountOperationRecord persistent_operation;
                            if (persistent_mount_operation_journal_ != nullptr) {
                                /* A durable NoOwner operation is an explicit
                                 * Service policy, not merely a property of the
                                 * current Worker plan.  Refuse the independent
                                 * pin entry point before any Store mutation; old
                                 * v1-v3 records decode as Unknown and therefore
                                 * remain conservative (they do not gain a
                                 * no-owner proof). */
                                const fastfs_worker_id worker_id =
                                    store_request.identity.client_id;
                                const auto operation_result =
                                    persistent_mount_operation_journal_
                                        ->lookup_active_by_worker(
                                             worker_id, &persistent_operation,
                                             nullptr);
                                switch (operation_result) {
                                case PersistentMountOperationJournalResult::NotFound:
                                    /* Non-persistent Store participants keep
                                     * the pre-existing pin behavior. */
                                    break;
                                case PersistentMountOperationJournalResult::Found:
                                    persistent_operation_found = true;
                                    if (persistent_operation.owner_disposition ==
                                        PersistentMountOwnerDisposition::NoOwner) {
                                        status = FASTFS_STATUS_ACCESS_DENIED;
                                        persistent_pin_allowed = false;
                                    }
                                    break;
                                case PersistentMountOperationJournalResult::Busy:
                                    status = FASTFS_STATUS_BUSY;
                                    persistent_pin_allowed = false;
                                    break;
                                case PersistentMountOperationJournalResult::Io:
                                    status = FASTFS_STATUS_IO;
                                    persistent_pin_allowed = false;
                                    break;
                                case PersistentMountOperationJournalResult::Invalid:
                                default:
                                    /* An ambiguous/unknown journal result must
                                     * not turn into an untracked owner pin. */
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                    persistent_pin_allowed = false;
                                    break;
                                }
                            }
                            if (!persistent_pin_allowed) {
                                /* status was set by the durable policy gate. */
                            } else if (!test_machine_store_root_ ||
                                       !test_machine_store_ ||
                                       !test_machine_store_root_->validated()) {
                                status = FASTFS_STATUS_UNSUPPORTED;
                            } else if (!fastfs_runtime_id_equal(
                                           &store_request.identity.cache_domain_id,
                                           &test_machine_store_root_->domain_id)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else {
                                const uint8_t *descriptor_bytes = fastfs_wire_span_data(
                                    payload.data(), payload.size(),
                                    &store_request.descriptor);
                                fastfs::shared_content_store::ObjectDescriptor descriptor;
                                std::vector<uint8_t> canonical;
                                std::string owner_error;
                                if (descriptor_bytes == nullptr ||
                                    !fastfs::shared_content_store::decode_object_descriptor(
                                        descriptor_bytes,
                                        static_cast<size_t>(store_request.descriptor.size),
                                        &descriptor, &owner_error) ||
                                    !fastfs::shared_content_store::encode_object_descriptor(
                                        descriptor, &canonical, &owner_error) ||
                                    canonical.size() != store_request.descriptor.size ||
                                    std::memcmp(canonical.data(), descriptor_bytes,
                                                canonical.size()) != 0) {
                                    status = FASTFS_STATUS_PROTOCOL;
                                } else if (descriptor.object_domain !=
                                               fastfs::shared_content_store::ObjectDomain::RawFile ||
                                           !fastfs_runtime_id_equal(
                                               &descriptor.cache_domain_id,
                                               &store_request.identity.cache_domain_id)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else {
                                    const bool domain_authorized =
                                        authorize_store_domain(
                                            store_request.identity,
                                            participant.peer,
                                            &store_domain_registry_, false);
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                                    if (!domain_authorized) {
                                        shared_claim_authorized =
                                            authorize_machine_shared_store_view(
                                                pipe_name_, pipe, initial_identity,
                                                store_request.identity,
                                                participant.peer,
                                                store_request.view_id,
                                                store_request.generation_id,
                                                store_request.holder_id,
                                                store_request.pin_request_id,
                                                store_request.unpin_request_id,
                                                descriptor,
                                                persistent_mount_operation_journal_,
                                                machine_shared_grant_registry_.get(),
                                                &shared_claim_token,
                                                &owner_error,
                                                false);
                                    }
#endif
                                    if (!domain_authorized &&
                                        !shared_claim_authorized) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                    } else {
                                     fastfs::shared_content_store::OwnerPinIntent intent;
                                    intent.client_id = store_request.identity.client_id;
                                    intent.view_id = store_request.view_id;
                                    intent.pin_request_id =
                                        store_request.pin_request_id;
                                    intent.unpin_request_id =
                                        store_request.unpin_request_id;
                                    intent.holder_id = store_request.holder_id;
                                    intent.generation_id = store_request.generation_id;
                                    intent.descriptor = descriptor;
                                     intent.worker_identity = owner_pin_peer_identity(
                                         participant.peer);
                                    bool persistent_binding_ok = true;
                                    if (persistent_operation_found) {
                                        fastfs::worker::MountWorkerPlan persistent_plan;
                                        fastfs_status_t plan_status =
                                            FASTFS_STATUS_INTERNAL;
                                        std::string plan_error;
                                        persistent_binding_ok =
                                            persistent_operation.owner_disposition ==
                                                PersistentMountOwnerDisposition::OwnerPinRequired &&
                                            build_persistent_mount_worker_plan(
                                                persistent_operation, &persistent_plan,
                                                &plan_status, &plan_error) &&
                                            validate_persistent_shared_owner_pin_intent(
                                                persistent_operation, persistent_plan,
                                                intent,
                                                intent.worker_identity,
                                                &plan_error);
                                    }
                                     fastfs::shared_content_store::OwnerPinJournal journal(
                                         test_machine_store_root_, store_request.view_id);
                                     fastfs::shared_content_store::OwnerPinRecord owner;
                                     std::wstring verified_object;
                                     const auto object_status =
                                         test_machine_store_->verify_object(
                                             descriptor, &verified_object, &owner_error);
                                     const bool owner_loaded = journal.load(&owner, &owner_error);
                                     if (!persistent_binding_ok || !intent.valid() ||
                                         object_status != FASTFS_STATUS_OK ||
                                         !owner_loaded) {
                                        status = object_status == FASTFS_STATUS_NOT_FOUND
                                            ? FASTFS_STATUS_NOT_FOUND
                                            : FASTFS_STATUS_ACCESS_DENIED;
                                    } else if (owner.phase !=
                                                   fastfs::shared_content_store::OwnerPinPhase::Missing &&
                                               !same_owner_pin_intent(owner.intent, intent)) {
                                        status = FASTFS_STATUS_ACCESS_DENIED;
                                    } else if (owner.phase ==
                                                   fastfs::shared_content_store::OwnerPinPhase::Released ||
                                               owner.phase ==
                                                   fastfs::shared_content_store::OwnerPinPhase::Uncertain ||
                                               owner.phase ==
                                                   fastfs::shared_content_store::OwnerPinPhase::ReconcilePending) {
                                        status = FASTFS_STATUS_BUSY;
                                    } else if (owner.phase ==
                                                   fastfs::shared_content_store::OwnerPinPhase::Proof) {
                                        if (!owner.proof.valid() ||
                                            owner.proof.state !=
                                                fastfs::shared_content_store::PinState::Active ||
                                            owner.proof.service_epoch !=
                                                store_authority_.service_epoch() ||
                                            !store_authority_.is_active_pin(owner.proof)) {
                                            status = FASTFS_STATUS_ACCESS_DENIED;
                                        } else {
                                            status = FASTFS_STATUS_OK;
                                            store_pin_lease_to_wire(owner.proof, &reply);
                                        }
                                    } else {
                                        const bool intent_durable =
                                            owner.phase ==
                                                fastfs::shared_content_store::OwnerPinPhase::Intent
                                                ? true
                                                : journal.persist_intent(intent, &owner_error);
                                        if (!intent_durable) {
                                            status = FASTFS_STATUS_IO;
                                        } else {
                                            fastfs::shared_content_store::ReservationRequestKey
                                                pin_key;
                                            pin_key.client_id = intent.client_id;
                                            pin_key.request_id = intent.pin_request_id;
                                            const auto pin = store_authority_.pin(
                                                pin_key, descriptor, intent.holder_id,
                                                intent.generation_id, &owner_error);
                                            status = pin.status;
                                            if (pin.accepted &&
                                                journal.persist_proof(
                                                    intent, pin.lease, &owner_error)) {
                                                status = FASTFS_STATUS_OK;
                                                store_pin_lease_to_wire(pin.lease, &reply);
                                            } else if (pin.accepted) {
                                                /* intent remains durable; don't issue a section. */
                                                status = FASTFS_STATUS_IO;
                                            }
                                        }
                                    }
                                }
                            if (shared_claim_token != nullptr)
                                CloseHandle(shared_claim_token);
                            }
                        }
                    }
                }
            }
            }
            else {
                fastfs_service_store_unpin_view_request store_request;
                fastfs_service_store_unpin_view_request_init(&store_request);
                if (payload.size() != sizeof(store_request)) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    std::memcpy(&store_request, payload.data(), sizeof(store_request));
                    if (!fastfs_service_store_unpin_view_request_is_valid(
                            &store_request)) {
                        status = FASTFS_STATUS_PROTOCOL;
                    } else {
                        RegistrationLease worker;
                        if (!active_worker_registration(
                                pipe, initial_identity,
                                store_request.identity.client_id,
                                store_request.identity.registration_token,
                                store_request.identity.service_epoch,
                                security_registry_.get(), &worker)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else if (!test_machine_store_root_ ||
                                   !test_machine_store_ ||
                                   !test_machine_store_root_->validated()) {
                            status = FASTFS_STATUS_UNSUPPORTED;
                        } else if (!fastfs_runtime_id_equal(
                                       &store_request.identity.cache_domain_id,
                                       &test_machine_store_root_->domain_id)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            fastfs::shared_content_store::OwnerPinJournal journal(
                                test_machine_store_root_, store_request.view_id);
                            fastfs::shared_content_store::OwnerPinRecord owner;
                            std::string owner_error;
                            if (!journal.load(&owner, &owner_error)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else {
                                const bool domain_authorized =
                                    authorize_store_domain(
                                        store_request.identity, worker.peer,
                                        &store_domain_registry_, false);
                                HANDLE shared_claim_token = nullptr;
                                bool shared_claim_authorized = domain_authorized;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                                if (!domain_authorized && owner.intent.valid()) {
                                    shared_claim_authorized =
                                        authorize_machine_shared_store_view(
                                            pipe_name_, pipe, initial_identity,
                                            store_request.identity, worker.peer,
                                            store_request.view_id,
                                            store_request.generation_id,
                                            owner.intent.holder_id,
                                            owner.intent.pin_request_id,
                                            owner.intent.unpin_request_id,
                                            owner.intent.descriptor,
                                            persistent_mount_operation_journal_,
                                            machine_shared_grant_registry_.get(),
                                            &shared_claim_token,
                                            &owner_error,
                                            true);
                                }
                                if (!shared_claim_authorized) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else
#else
                                if (!domain_authorized) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else
#endif
                                {
                                bool persistent_binding_ok = true;
                                if (persistent_mount_operation_journal_ != nullptr) {
                                    PersistentMountOperationRecord operation;
                                    const auto operation_result =
                                        persistent_mount_operation_journal_->
                                            lookup_active_by_worker(
                                                store_request.identity.client_id,
                                                &operation, nullptr);
                                    if (operation_result ==
                                            PersistentMountOperationJournalResult::Found) {
                                        fastfs::worker::MountWorkerPlan persistent_plan;
                                        fastfs_status_t plan_status =
                                            FASTFS_STATUS_INTERNAL;
                                        std::string plan_error;
                                        const auto expected_peer =
                                            owner_pin_peer_identity(worker.peer);
                                        persistent_binding_ok =
                                            operation.owner_disposition ==
                                                PersistentMountOwnerDisposition::OwnerPinRequired &&
                                            build_persistent_mount_worker_plan(
                                                operation, &persistent_plan,
                                                &plan_status, &plan_error) &&
                                            validate_persistent_shared_owner_pin_intent(
                                                operation, persistent_plan,
                                                owner.intent, expected_peer,
                                                &plan_error, true);
                                    } else if (operation_result !=
                                                   PersistentMountOperationJournalResult::NotFound) {
                                        persistent_binding_ok = false;
                                    }
                                }
                                if (!persistent_binding_ok ||
                                       (owner.phase !=
                                            fastfs::shared_content_store::OwnerPinPhase::Proof &&
                                        owner.phase !=
                                            fastfs::shared_content_store::OwnerPinPhase::Released) ||
                                       !owner.intent.valid() ||
                                       !fastfs_runtime_id_equal(
                                           &owner.intent.client_id,
                                           &store_request.identity.client_id) ||
                                       !fastfs_runtime_id_equal(
                                           &owner.intent.view_id,
                                           &store_request.view_id) ||
                                       !fastfs_runtime_id_equal(
                                           &owner.intent.generation_id,
                                           &store_request.generation_id) ||
                                       !owner.intent.worker_identity.matches(
                                           owner_pin_peer_identity(worker.peer)) ||
                                        !owner.proof.valid() ||
                                         owner.proof.service_epoch !=
                                             store_authority_.service_epoch()) {
                                 status = FASTFS_STATUS_ACCESS_DENIED;
                                } else if (owner.phase ==
                                        fastfs::shared_content_store::OwnerPinPhase::Released) {
                                 status = FASTFS_STATUS_OK;
                                 store_pin_lease_to_wire(owner.proof, &reply);
                                } else if (!store_authority_.is_active_pin(owner.proof)) {
                                 status = FASTFS_STATUS_ACCESS_DENIED;
                                } else {
                                fastfs::shared_content_store::ReservationRequestKey
                                    unpin_key;
                                unpin_key.client_id = owner.intent.client_id;
                                unpin_key.request_id = owner.intent.unpin_request_id;
                                auto released = owner.proof;
                                released.state =
                                    fastfs::shared_content_store::PinState::Released;
                                if (!store_authority_.unpin(
                                        owner.proof, unpin_key, &owner_error) ||
                                    !journal.persist_released(
                                        owner.intent, released, &owner_error)) {
                                    status = FASTFS_STATUS_IO;
                                } else {
                                    status = FASTFS_STATUS_OK;
                                    store_pin_lease_to_wire(released, &reply);
                                }
                                }
                                }
                                if (shared_claim_token != nullptr)
                                    CloseHandle(shared_claim_token);
                            }
                        }
                    }
                }
            }
            reply.status = status;
            if (!send_store_pin_reply(pipe, request, reply)) return false;
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_PIN ||
                   request.message_type == FASTFS_SERVICE_MESSAGE_STORE_UNPIN) {
            const bool pin_request = request.message_type ==
                FASTFS_SERVICE_MESSAGE_STORE_PIN;
            fastfs_service_store_pin_reply reply;
            fastfs_service_store_pin_reply_init(&reply);
            if (pin_request) {
                fastfs_service_store_pin_request store_request;
                fastfs_service_store_pin_request_init(&store_request);
                if (payload.size() < sizeof(store_request)) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    std::memcpy(&store_request, payload.data(), sizeof(store_request));
                    if (!fastfs_service_store_pin_request_is_valid(
                            &store_request, payload.size())) {
                        status = FASTFS_STATUS_PROTOCOL;
                    } else {
                        ParticipantLease participant;
                        if (!active_store_participant(
                                pipe, initial_identity, store_request.identity,
                                security_registry_.get(), &participant)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            const uint8_t *descriptor_bytes = fastfs_wire_span_data(
                                payload.data(), payload.size(), &store_request.descriptor);
                            fastfs::shared_content_store::ObjectDescriptor descriptor;
                            if (descriptor_bytes == nullptr ||
                                !fastfs::shared_content_store::decode_object_descriptor(
                                    descriptor_bytes,
                                    static_cast<size_t>(store_request.descriptor.size),
                                    &descriptor, nullptr)) {
                                status = FASTFS_STATUS_PROTOCOL;
                            } else {
                                if (!fastfs_runtime_id_equal(
                                        &descriptor.cache_domain_id,
                                        &store_request.identity.cache_domain_id)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else if (!authorize_store_domain(
                                               store_request.identity,
                                               participant.peer,
                                               &store_domain_registry_,
                                               false)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else {
                                    fastfs::shared_content_store::ReservationRequestKey key;
                                    key.client_id = store_request.request_key.client_id;
                                    key.request_id = store_request.request_key.request_id;
                                    const auto result = store_authority_.pin(
                                        key, descriptor, store_request.holder_id,
                                        store_request.generation_id, nullptr);
                                    status = result.status;
                                    if (result.accepted)
                                        store_pin_lease_to_wire(result.lease, &reply);
                                }
                            }
                        }
                    }
                }
            } else {
                fastfs_service_store_unpin_request store_request;
                fastfs_service_store_unpin_request_init(&store_request);
                if (payload.size() < sizeof(store_request)) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    std::memcpy(&store_request, payload.data(), sizeof(store_request));
                    if (!fastfs_service_store_unpin_request_is_valid(
                            &store_request, payload.size())) {
                        status = FASTFS_STATUS_PROTOCOL;
                    } else {
                        ParticipantLease participant;
                        if (!active_store_participant(
                                pipe, initial_identity, store_request.identity,
                                security_registry_.get(), &participant)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            const uint8_t *descriptor_bytes = fastfs_wire_span_data(
                                payload.data(), payload.size(), &store_request.descriptor);
                            fastfs::shared_content_store::ObjectDescriptor descriptor;
                            if (descriptor_bytes == nullptr ||
                                !fastfs::shared_content_store::decode_object_descriptor(
                                    descriptor_bytes,
                                    static_cast<size_t>(store_request.descriptor.size),
                                    &descriptor, nullptr)) {
                                status = FASTFS_STATUS_PROTOCOL;
                            } else if (!fastfs_runtime_id_equal(
                                           &descriptor.cache_domain_id,
                                           &store_request.identity.cache_domain_id)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else if (!authorize_store_domain(
                                           store_request.identity,
                                           participant.peer,
                                           &store_domain_registry_,
                                           false)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else {
                                fastfs::shared_content_store::PinLease lease;
                                lease.pin_id = store_request.pin_id;
                                lease.request_key.client_id =
                                    store_request.pin_request_key.client_id;
                                lease.request_key.request_id =
                                    store_request.pin_request_key.request_id;
                                lease.descriptor = descriptor;
                                lease.holder_id = store_request.holder_id;
                                lease.generation_id = store_request.generation_id;
                                lease.service_epoch =
                                    store_request.identity.service_epoch;
                                lease.fencing_revision =
                                    store_request.fencing_revision;
                                lease.state =
                                    fastfs::shared_content_store::PinState::Active;
                                fastfs::shared_content_store::ReservationRequestKey
                                    unpin_key;
                                unpin_key.client_id = store_request.request_key.client_id;
                                unpin_key.request_id = store_request.request_key.request_id;
                                status = store_authority_.unpin(
                                    lease, unpin_key, nullptr)
                                    ? FASTFS_STATUS_OK
                                    : FASTFS_STATUS_ACCESS_DENIED;
                                reply.pin_id = store_request.pin_id;
                                reply.holder_id = store_request.holder_id;
                                reply.generation_id = store_request.generation_id;
                                reply.service_epoch = store_authority_.service_epoch();
                                reply.fencing_revision =
                                    store_request.fencing_revision;
                                reply.state = FASTFS_SERVICE_STORE_PIN_RELEASED;
                            }
                        }
                    }
                }
            }
            reply.status = status;
            if (!send_store_pin_reply(pipe, request, reply)) return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_STORE_OPEN_SECTION) {
            HANDLE authenticated_worker_process = nullptr;
            fastfs_service_store_open_section_reply reply;
            fastfs_service_store_open_section_reply_init(&reply);
            std::vector<uint8_t> response(sizeof(reply));
            if (payload.size() != sizeof(
                    fastfs_service_store_open_section_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_service_store_open_section_request store_request;
                std::memcpy(&store_request, payload.data(), sizeof(store_request));
                if (!fastfs_service_store_open_section_request_is_valid(
                        &store_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    RegistrationLease worker;
                    if (!active_worker_registration(
                            pipe, initial_identity,
                            store_request.identity.client_id,
                            store_request.identity.registration_token,
                            store_request.identity.service_epoch,
                            security_registry_.get(), &worker,
                            &authenticated_worker_process)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else if (!test_machine_store_root_ ||
                               !test_machine_store_ ||
                               !test_machine_store_root_->validated()) {
                        status = FASTFS_STATUS_UNSUPPORTED;
                    } else if (!fastfs_runtime_id_equal(
                                   &store_request.identity.cache_domain_id,
                                    &test_machine_store_root_->domain_id)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        fastfs::shared_content_store::OwnerPinJournal journal(
                            test_machine_store_root_, store_request.view_id);
                        fastfs::shared_content_store::OwnerPinRecord owner;
                        std::string owner_error;
                        if (!journal.load(&owner, &owner_error) ||
                            owner.phase != fastfs::shared_content_store::OwnerPinPhase::Proof ||
                            !owner.intent.valid() || !owner.proof.valid() ||
                            owner.proof.state !=
                                fastfs::shared_content_store::PinState::Active ||
                            !fastfs_runtime_id_equal(
                                &owner.intent.client_id,
                                &store_request.identity.client_id) ||
                            !fastfs_runtime_id_equal(
                                &owner.intent.view_id, &store_request.view_id) ||
                            !fastfs_runtime_id_equal(
                                &owner.intent.generation_id,
                                &store_request.generation_id) ||
                            !fastfs_runtime_id_equal(
                                &owner.proof.request_key.client_id,
                                &store_request.identity.client_id) ||
                            !fastfs_runtime_id_equal(
                                &owner.proof.request_key.request_id,
                                &owner.intent.pin_request_id) ||
                            owner.proof.service_epoch !=
                                store_request.identity.service_epoch ||
                            !fastfs_runtime_id_equal(
                                &owner.proof.generation_id,
                                &store_request.generation_id) ||
                            owner.intent.descriptor != owner.proof.descriptor ||
                            !fastfs_runtime_id_equal(
                                &owner.intent.descriptor.cache_domain_id,
                                &test_machine_store_root_->domain_id) ||
                                !store_authority_.is_active_pin(owner.proof)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            const bool domain_authorized =
                                authorize_store_domain(
                                    store_request.identity, worker.peer,
                                    &store_domain_registry_, false);
                            HANDLE shared_claim_token = nullptr;
                            bool shared_claim_authorized = domain_authorized;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                            if (!domain_authorized) {
                                shared_claim_authorized =
                                    authorize_machine_shared_store_view(
                                        pipe_name_, pipe, initial_identity,
                                        store_request.identity, worker.peer,
                                        store_request.view_id,
                                        store_request.generation_id,
                                        owner.intent.holder_id,
                                        owner.intent.pin_request_id,
                                        owner.intent.unpin_request_id,
                                        owner.intent.descriptor,
                                        persistent_mount_operation_journal_,
                                        machine_shared_grant_registry_.get(),
                                        &shared_claim_token, &owner_error, false);
                            }
                            if (!shared_claim_authorized) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else
#else
                            if (!domain_authorized) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else
#endif
                            {
                            auto existing = std::find_if(
                                pending_sections.begin(), pending_sections.end(),
                                [&](const PendingSectionHandoff &candidate) {
                                    return fastfs_runtime_id_equal(
                                               &candidate.client_id,
                                               &store_request.identity.client_id) &&
                                           fastfs_runtime_id_equal(
                                               &candidate.view_id,
                                               &store_request.view_id) &&
                                           fastfs_runtime_id_equal(
                                               &candidate.generation_id,
                                               &store_request.generation_id);
                                });
                            if (existing != pending_sections.end()) {
                                if (!same_pin_lease(existing->pin, owner.proof) ||
                                    !existing->section ||
                                    !existing->section->is_open()) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else {
                                    status = FASTFS_STATUS_OK;
                                    reply.section_size = owner.proof.descriptor.stored_size;
                                    reply.descriptor.offset = sizeof(reply);
                                    if (!section_name_to_ascii(
                                        existing->section->name(),
                                        reply.section_name,
                                        sizeof(reply.section_name)) ||
                                        !fastfs::shared_content_store::encode_object_descriptor(
                                            owner.proof.descriptor,
                                            &response,
                                            &owner_error)) {
                                        status = FASTFS_STATUS_INTERNAL;
                                    } else {
                                        std::vector<uint8_t> descriptor_bytes =
                                            std::move(response);
                                        response.resize(sizeof(reply) +
                                                        descriptor_bytes.size());
                                        reply.descriptor.size =
                                            descriptor_bytes.size();
                                        std::memcpy(response.data(), &reply,
                                                    sizeof(reply));
                                        std::memcpy(response.data() + sizeof(reply),
                                                    descriptor_bytes.data(),
                                                    descriptor_bytes.size());
                                    }
                                }
                            } else if (pending_sections.size() >= 16) {
                                status = FASTFS_STATUS_BUSY;
                            } else {
                                std::unique_ptr<ServiceSectionHandoff> handoff;
                                const std::wstring test_prefix =
                                    FASTFS_SERVICE_TEST_PIPE_PREFIX;
                                const bool test_pipe =
                                    pipe_name_.size() > test_prefix.size() &&
                                    pipe_name_.compare(0, test_prefix.size(),
                                                       test_prefix) == 0;
                                const SectionHandoffNamespace section_namespace =
                                    !test_pipe
                                        ? SectionHandoffNamespace::ProductionGlobal
                                        : (test_global_section_handoff_
                                            ? SectionHandoffNamespace::TestGlobal
                                            : SectionHandoffNamespace::TestLocal);
                                if (!ServiceSectionHandoff::create(
                                        *test_machine_store_, store_authority_,
                                        owner.proof, *security_registry_, worker,
                                        section_namespace, &handoff, &owner_error,
                                        authenticated_worker_process)) {
                                    status = FASTFS_STATUS_ACCESS_DENIED;
                                } else {
                                    PendingSectionHandoff pending;
                                    pending.client_id = store_request.identity.client_id;
                                    pending.view_id = store_request.view_id;
                                    pending.generation_id =
                                        store_request.generation_id;
                                    pending.pin = owner.proof;
                                    pending.section = std::move(handoff);
                                    try {
                                        pending_sections.push_back(std::move(pending));
                                    } catch (...) {
                                        status = FASTFS_STATUS_OUT_OF_MEMORY;
                                    }
                                    if (status == FASTFS_STATUS_OK) {
                                        const auto &opened = pending_sections.back();
                                        reply.section_size =
                                            owner.proof.descriptor.stored_size;
                                        reply.descriptor.offset = sizeof(reply);
                                        if (!section_name_to_ascii(
                                                opened.section->name(),
                                                reply.section_name,
                                                sizeof(reply.section_name)) ||
                                            !fastfs::shared_content_store::encode_object_descriptor(
                                                owner.proof.descriptor,
                                                &response,
                                                &owner_error)) {
                                            status = FASTFS_STATUS_INTERNAL;
                                        } else {
                                            std::vector<uint8_t> descriptor_bytes =
                                                std::move(response);
                                            reply.descriptor.size =
                                                descriptor_bytes.size();
                                            response.resize(sizeof(reply) +
                                                            descriptor_bytes.size());
                                            std::memcpy(response.data(), &reply,
                                                        sizeof(reply));
                                            std::memcpy(response.data() + sizeof(reply),
                                                        descriptor_bytes.data(),
                                                        descriptor_bytes.size());
                                        }
                                    }
                                }
                            }
                            }
                            if (shared_claim_token != nullptr)
                                CloseHandle(shared_claim_token);
                        }
                    }
                }
            }
            reply.status = status;
            reply.service_epoch = store_authority_.service_epoch();
            if (status != FASTFS_STATUS_OK) {
                response.resize(sizeof(reply));
                std::memcpy(response.data(), &reply, sizeof(reply));
            } else {
                std::memcpy(response.data(), &reply, sizeof(reply));
            }
            if (authenticated_worker_process != nullptr) {
                CloseHandle(authenticated_worker_process);
                authenticated_worker_process = nullptr;
            }
            if (!send_store_open_section_reply(pipe, request, response))
                return false;
            continue;
        } else if (request.message_type ==
                   FASTFS_SERVICE_MESSAGE_STORE_CLOSE_SECTION) {
            fastfs_service_store_close_section_reply reply;
            fastfs_service_store_close_section_reply_init(&reply);
            if (payload.size() != sizeof(
                    fastfs_service_store_close_section_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                fastfs_service_store_close_section_request store_request;
                std::memcpy(&store_request, payload.data(), sizeof(store_request));
                if (!fastfs_service_store_close_section_request_is_valid(
                        &store_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    RegistrationLease worker;
                    if (!active_worker_registration(
                            pipe, initial_identity,
                            store_request.identity.client_id,
                            store_request.identity.registration_token,
                            store_request.identity.service_epoch,
                            security_registry_.get(), &worker)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        const bool domain_authorized = authorize_store_domain(
                            store_request.identity, worker.peer,
                            &store_domain_registry_, false);
                        HANDLE shared_claim_token = nullptr;
                        bool shared_claim_authorized = domain_authorized;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                        if (!domain_authorized) {
                            const auto pending = std::find_if(
                                pending_sections.begin(), pending_sections.end(),
                                [&](const PendingSectionHandoff &candidate) {
                                    return fastfs_runtime_id_equal(
                                               &candidate.client_id,
                                               &store_request.identity.client_id) &&
                                        fastfs_runtime_id_equal(
                                               &candidate.view_id,
                                               &store_request.view_id) &&
                                        fastfs_runtime_id_equal(
                                               &candidate.generation_id,
                                               &store_request.generation_id);
                                });
                            if (pending != pending_sections.end()) {
                                shared_claim_authorized =
                                    authorize_machine_shared_store_view(
                                        pipe_name_, pipe, initial_identity,
                                        store_request.identity, worker.peer,
                                        store_request.view_id,
                                        store_request.generation_id,
                                        pending->pin.holder_id,
                                        pending->pin.request_key.request_id,
                                        fastfs_runtime_id{},
                                        pending->pin.descriptor,
                                        persistent_mount_operation_journal_,
                                        machine_shared_grant_registry_.get(),
                                        &shared_claim_token, nullptr, true);
                            }
                        }
#endif
                        if (!shared_claim_authorized) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                        auto section = std::find_if(
                            pending_sections.begin(), pending_sections.end(),
                            [&](const PendingSectionHandoff &candidate) {
                                return fastfs_runtime_id_equal(
                                           &candidate.client_id,
                                           &store_request.identity.client_id) &&
                                       fastfs_runtime_id_equal(
                                           &candidate.view_id,
                                           &store_request.view_id) &&
                                       fastfs_runtime_id_equal(
                                           &candidate.generation_id,
                                           &store_request.generation_id);
                            });
                        if (section == pending_sections.end()) {
                            /* Exact owner 已认证；重复 CLOSE 或旧 pipe 断开后的
                             * CLOSE 重试都等价于该 Service handle 已释放。 */
                            status = FASTFS_STATUS_OK;
                        } else {
                            section->section->close();
                            pending_sections.erase(section);
                            status = FASTFS_STATUS_OK;
                        }
                        }
                        if (shared_claim_token != nullptr)
                            CloseHandle(shared_claim_token);
                    }
                }
            }
            reply.status = status;
            if (!send_store_close_section_reply(pipe, request, reply))
                return false;
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_RECONCILE_VIEW) {
            fastfs_service_store_reconcile_view_request store_request;
            fastfs_service_store_reconcile_view_request_init(&store_request);
            fastfs_service_store_pin_reply reply;
            fastfs_service_store_pin_reply_init(&reply);
            if (payload.size() != sizeof(store_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&store_request, payload.data(), sizeof(store_request));
                if (!fastfs_service_store_reconcile_view_request_is_valid(
                        &store_request)) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe, initial_identity, store_request.identity,
                            security_registry_.get(), &participant) ||
                        !authorize_store_domain(
                            store_request.identity, participant.peer,
                            &store_domain_registry_, false)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        /* 同 PID shared-base recovery 只允许使用 Service
                         * 自己在启动期验证并持有的机器根。测试 pipe 使用
                         * 显式注入根；固定生产 pipe 使用正式 bootstrap
                         * 绑定的根。请求本身不能携带路径或替换 provider。 */
                        std::shared_ptr<const fastfs::shared_content_store::MachineStoreRoot>
                            trusted_root;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                        if (test_machine_store_root_ &&
                            test_machine_store_root_->validated()) {
                            trusted_root = test_machine_store_root_;
                        }
#else
                        if (machine_store_owner_proof_root_ &&
                            machine_store_owner_proof_root_->validated()) {
                            trusted_root = machine_store_owner_proof_root_;
                        }
#endif
                        if (!trusted_root) {
                            status = FASTFS_STATUS_UNSUPPORTED;
                        } else if (!fastfs_runtime_id_equal(
                                       &store_request.identity.cache_domain_id,
                                       &trusted_root->domain_id)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                        fastfs::shared_content_store::OwnerPinJournal journal(
                            trusted_root, store_request.view_id);
                        fastfs::shared_content_store::OwnerPinRecord owner;
                        std::string owner_error;
                        const auto current_peer = owner_pin_peer_identity(
                            participant.peer);
                        if (!journal.load(&owner, &owner_error) ||
                            (owner.phase !=
                                 fastfs::shared_content_store::OwnerPinPhase::Proof &&
                             owner.phase !=
                                 fastfs::shared_content_store::OwnerPinPhase::ReconcilePending) ||
                            !owner.intent.valid() ||
                            !owner.intent.worker_identity.valid() ||
                            !owner.intent.worker_identity.matches(current_peer) ||
                            !fastfs_runtime_id_equal(
                                &owner.intent.client_id,
                                &store_request.identity.client_id) ||
                            !fastfs_runtime_id_equal(
                                &owner.intent.view_id, &store_request.view_id) ||
                            !fastfs_runtime_id_equal(
                                &owner.intent.generation_id,
                                &store_request.generation_id) ||
                            !owner.proof.valid() ||
                            owner.proof.state !=
                                fastfs::shared_content_store::PinState::Active ||
                            owner.intent.descriptor != owner.proof.descriptor ||
                            !fastfs_runtime_id_equal(
                                &owner.intent.descriptor.cache_domain_id,
                                &trusted_root->domain_id)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else if (owner.phase ==
                                       fastfs::shared_content_store::OwnerPinPhase::Proof &&
                                   owner.proof.service_epoch ==
                                       store_authority_.service_epoch() &&
                                   store_authority_.is_active_pin(owner.proof)) {
                            status = FASTFS_STATUS_OK;
                            store_pin_lease_to_wire(owner.proof, &reply);
                        } else {
                            const bool pending = owner.phase ==
                                fastfs::shared_content_store::OwnerPinPhase::ReconcilePending ||
                                journal.persist_reconcile_pending(
                                    owner.intent, owner.proof, &owner_error);
                            if (!pending) {
                                status = FASTFS_STATUS_IO;
                            } else {
                                const auto result =
                                    store_authority_.reconcile_journaled_pin(
                                        owner.proof, &owner_error);
                                status = result.status;
#if defined(FASTFS_TEST_STORE_PATH_HOOK)
                                /* 仅隔离测试 Service：精确模拟 Store ledger 已提交、
                                 * owner journal 仍为 ReconcilePending 时的进程崩溃。 */
                                if (result.accepted) {
                                    wchar_t failpoint[512] = {};
                                    const DWORD failpoint_length =
                                        GetEnvironmentVariableW(
                                            L"FASTFS_TEST_RECONCILE_VIEW_CRASH_AFTER_STORE_ROTATE",
                                            failpoint,
                                            static_cast<DWORD>(std::size(failpoint)));
                                    if (failpoint_length == pipe_name_.size() &&
                                        std::wstring(failpoint, failpoint_length) ==
                                            pipe_name_) {
                                        constexpr DWORD kTestCrashExitCode =
                                            0xFA102102u;
                                        (void)TerminateProcess(
                                            GetCurrentProcess(), kTestCrashExitCode);
                                        ExitProcess(kTestCrashExitCode);
                                    }
                                }
#endif
                                if (result.accepted &&
                                    journal.persist_reconciled_proof(
                                        owner.intent, owner.proof, result.lease,
                                        &owner_error)) {
                                    status = FASTFS_STATUS_OK;
                                    store_pin_lease_to_wire(result.lease, &reply);
                                } else if (result.accepted) {
                                    /* durable pending marker remains; retry is idempotent. */
                                    status = FASTFS_STATUS_IO;
                                }
                            }
                        }
                        }
                    }
                }
            }
            reply.status = status;
            if (!send_store_pin_reply(pipe, request, reply)) return false;
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_RECONCILE) {
            fastfs_service_store_reconcile_request store_request;
            fastfs_service_store_reconcile_request_init(&store_request);
            bool builder_kind = true;
            if (payload.size() >= sizeof(store_request)) {
                std::memcpy(&store_request, payload.data(), sizeof(store_request));
                builder_kind = store_request.kind ==
                    FASTFS_SERVICE_STORE_RECONCILE_BUILDER;
            }
            if (builder_kind) {
                fastfs_service_store_builder_lease_reply reply;
                fastfs_service_store_builder_lease_reply_init(&reply);
                if (payload.size() < sizeof(store_request)) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else if (!fastfs_service_store_reconcile_request_is_valid(
                               &store_request, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe, initial_identity, store_request.identity,
                            security_registry_.get(), &participant)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        fastfs::shared_content_store::BuildKey build_key;
                        if (decode_store_build_key(
                                payload, store_request.build_key,
                                store_request.identity, &build_key, &status)) {
                            if (!authorize_store_domain(
                                    store_request.identity,
                                    participant.peer,
                                    &store_domain_registry_,
                                    false)) {
                                status = FASTFS_STATUS_ACCESS_DENIED;
                            } else {
                                fastfs::shared_content_store::ReservationRequestKey
                                    request_key;
                                request_key.client_id =
                                    store_request.builder_lease.request_key.client_id;
                                request_key.request_id =
                                    store_request.builder_lease.request_key.request_id;
                                const auto result =
                                    store_authority_.reregister_builder_lease(
                                        store_builder_lease_from_wire(
                                            store_request.builder_lease),
                                        request_key,
                                        build_key,
                                        store_request.now_unix_ms,
                                        store_request.lease_duration_ms,
                                        nullptr);
                                status = result.status;
                                reply.service_epoch = result.lease.service_epoch;
                                if (result.accepted)
                                    store_builder_lease_to_wire(
                                        result.lease, &reply.lease);
                            }
                        }
                    }
                }
                reply.status = status;
                if (!send_store_builder_lease_reply(pipe, request, reply))
                    return false;
            } else {
                fastfs_service_store_pin_reply reply;
                fastfs_service_store_pin_reply_init(&reply);
                if (payload.size() < sizeof(store_request)) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else if (!fastfs_service_store_reconcile_request_is_valid(
                               &store_request, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe, initial_identity, store_request.identity,
                            security_registry_.get(), &participant)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        const uint8_t *descriptor_bytes = fastfs_wire_span_data(
                            payload.data(), payload.size(), &store_request.descriptor);
                        fastfs::shared_content_store::ObjectDescriptor descriptor;
                        if (descriptor_bytes == nullptr ||
                            !fastfs::shared_content_store::decode_object_descriptor(
                                descriptor_bytes,
                                static_cast<size_t>(store_request.descriptor.size),
                                &descriptor, nullptr)) {
                            status = FASTFS_STATUS_PROTOCOL;
                        } else if (!fastfs_runtime_id_equal(
                                       &descriptor.cache_domain_id,
                                       &store_request.identity.cache_domain_id)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else if (!authorize_store_domain(
                                       store_request.identity,
                                       participant.peer,
                                       &store_domain_registry_,
                                       false)) {
                            status = FASTFS_STATUS_ACCESS_DENIED;
                        } else {
                            fastfs::shared_content_store::PinLease lease;
                            lease.pin_id = store_request.pin_id;
                            lease.request_key.client_id =
                                store_request.pin_request_key.client_id;
                            lease.request_key.request_id =
                                store_request.pin_request_key.request_id;
                            lease.descriptor = descriptor;
                            lease.holder_id = store_request.holder_id;
                            lease.generation_id = store_request.generation_id;
                            lease.service_epoch = store_request.old_service_epoch;
                            lease.fencing_revision =
                                store_request.fencing_revision;
                            lease.state =
                                fastfs::shared_content_store::PinState::Active;
                            const auto result = store_request.kind ==
                                FASTFS_SERVICE_STORE_RECONCILE_PIN_INTENT
                                ? store_authority_.recover_pin_intent(
                                    lease.request_key, descriptor,
                                    lease.holder_id, lease.generation_id, nullptr)
                                : store_authority_.reregister_pin(lease, nullptr);
                            status = result.status;
                            reply.service_epoch = result.lease.service_epoch;
                            if (result.accepted)
                                store_pin_lease_to_wire(result.lease, &reply);
                        }
                    }
                }
                reply.status = status;
                if (!send_store_pin_reply(pipe, request, reply)) return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_MAINTENANCE_PLAN) {
            fastfs_service_store_maintenance_plan_request store_request;
            fastfs_service_store_maintenance_plan_request_init(&store_request);
            fastfs_service_store_maintenance_plan_reply reply;
            fastfs_service_store_maintenance_plan_reply_init(&reply);
            std::vector<uint8_t> reply_payload(sizeof(reply));
            if (payload.size() < sizeof(store_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&store_request, payload.data(), sizeof(store_request));
                if (!fastfs_service_store_maintenance_plan_request_is_valid(
                        &store_request, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe, initial_identity, store_request.identity,
                            security_registry_.get(), &participant) ||
                        !authorize_store_domain(
                            store_request.identity, participant.peer,
                            &store_domain_registry_, false)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        fastfs::shared_content_store::MaintenancePlanRequest
                            authority_request;
                        authority_request.request_key.client_id =
                            store_request.request_key.client_id;
                        authority_request.request_key.request_id =
                            store_request.request_key.request_id;
                        authority_request.cache_domain_id =
                            store_request.identity.cache_domain_id;
                        authority_request.service_epoch =
                            store_request.identity.service_epoch;
                        authority_request.now_unix_ms =
                            store_request.now_unix_ms;
                        authority_request.max_object_candidates =
                            store_request.max_object_candidates;
                        authority_request.max_retained_roots =
                            store_request.max_retained_roots;
                        if (!decode_store_maintenance_descriptors(
                                payload, store_request.object_candidates,
                                store_request.identity,
                                &authority_request.object_candidates,
                                &status) ||
                            !decode_store_maintenance_descriptors(
                                payload, store_request.retained_objects,
                                store_request.identity,
                                &authority_request.retained_objects,
                                &status)) {
                            if (status == FASTFS_STATUS_OK)
                                status = FASTFS_STATUS_PROTOCOL;
                        } else {
                            const auto plan = store_authority_.create_maintenance_plan(
                                authority_request, nullptr);
                            status = plan.status;
                            if (plan.accepted) {
                                reply.service_epoch = plan.plan.service_epoch;
                                reply.fencing_revision =
                                    plan.plan.fencing_revision;
                                reply.request_key = store_request.request_key;
                                reply.cache_domain_id =
                                    store_request.identity.cache_domain_id;
                                reply.object_candidate_count = static_cast<uint32_t>(
                                    plan.plan.object_candidates.size());
                                reply.retained_root_count = static_cast<uint32_t>(
                                    plan.plan.retained_objects.size());
                                reply.deferred_count = static_cast<uint32_t>(
                                    plan.plan.deferred_objects.size());
                                reply_payload.clear();
                                try {
                                    reply_payload.resize(sizeof(reply));
                                } catch (...) {
                                    status = FASTFS_STATUS_OUT_OF_MEMORY;
                                }
                                if (status == FASTFS_STATUS_OK &&
                                    (!append_store_maintenance_descriptors(
                                         plan.plan.object_candidates,
                                         sizeof(reply),
                                         &reply.object_candidates,
                                         &reply_payload) ||
                                     !append_store_maintenance_descriptors(
                                         plan.plan.retained_objects,
                                         sizeof(reply),
                                         &reply.retained_objects,
                                         &reply_payload) ||
                                     !append_store_maintenance_descriptors(
                                         plan.plan.deferred_objects,
                                         sizeof(reply),
                                         &reply.deferred_objects,
                                         &reply_payload))) {
                                    status = FASTFS_STATUS_OUT_OF_MEMORY;
                                    reply_payload.clear();
                                    try {
                                        reply_payload.resize(sizeof(reply));
                                    } catch (...) {
                                        return false;
                                    }
                                    fastfs_service_store_maintenance_plan_reply_init(
                                        &reply);
                                }
                                if (status == FASTFS_STATUS_OK)
                                    std::memcpy(reply_payload.data(), &reply,
                                                sizeof(reply));
                            }
                        }
                    }
                }
            }
            reply.status = status;
            if (status != FASTFS_STATUS_OK) {
                reply_payload.resize(sizeof(reply));
            }
            if (!reply_payload.empty())
                std::memcpy(reply_payload.data(), &reply, sizeof(reply));
            if (!send_store_maintenance_plan_reply(pipe, request, reply_payload))
                return false;
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_STORE_MAINTENANCE_REPORT) {
            fastfs_service_store_maintenance_report_request store_request;
            fastfs_service_store_maintenance_report_request_init(&store_request);
            fastfs_service_store_maintenance_report_reply reply;
            fastfs_service_store_maintenance_report_reply_init(&reply);
            if (payload.size() < sizeof(store_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&store_request, payload.data(), sizeof(store_request));
                if (!fastfs_service_store_maintenance_report_request_is_valid(
                        &store_request, payload.size())) {
                    status = FASTFS_STATUS_PROTOCOL;
                } else {
                    ParticipantLease participant;
                    if (!active_store_participant(
                            pipe, initial_identity, store_request.identity,
                            security_registry_.get(), &participant) ||
                        !authorize_store_domain(
                            store_request.identity, participant.peer,
                            &store_domain_registry_, false)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        std::vector<
                            fastfs::shared_content_store::MaintenanceReportEntry>
                            entries;
                        if (!decode_store_maintenance_report_entries(
                                payload, store_request.entries,
                                store_request.identity, &entries, &status)) {
                            if (status == FASTFS_STATUS_OK)
                                status = FASTFS_STATUS_PROTOCOL;
                        } else {
                            fastfs::shared_content_store::MaintenanceReportRequest
                                authority_request;
                            authority_request.request_key.client_id =
                                store_request.request_key.client_id;
                            authority_request.request_key.request_id =
                                store_request.request_key.request_id;
                            authority_request.plan_request_key.client_id =
                                store_request.plan_request_key.client_id;
                            authority_request.plan_request_key.request_id =
                                store_request.plan_request_key.request_id;
                            authority_request.cache_domain_id =
                                store_request.identity.cache_domain_id;
                            authority_request.service_epoch =
                                store_request.identity.service_epoch;
                            authority_request.plan_fencing_revision =
                                store_request.plan_fencing_revision;
                            authority_request.entries = std::move(entries);
                            const auto report = store_authority_.report_maintenance(
                                authority_request, nullptr);
                            status = report.status;
                            if (report.accepted) {
                                reply.service_epoch = report.service_epoch;
                                reply.plan_fencing_revision =
                                    report.plan_fencing_revision;
                                reply.object_candidate_count = static_cast<uint32_t>(
                                    report.object_candidates);
                                reply.objects_removed = static_cast<uint32_t>(
                                    report.objects_removed);
                                reply.object_deferred = static_cast<uint32_t>(
                                    report.object_deferred);
                            }
                        }
                    }
                }
            }
            reply.status = status;
            if (!send_store_maintenance_report_reply(pipe, request, reply))
                return false;
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_ACQUIRE_GENERATION ||
                   request.message_type ==
                       FASTFS_SERVICE_MESSAGE_RELEASE_GENERATION) {
            fastfs_service_generation_lease_reply generation_reply;
            fastfs_service_generation_lease_reply_init(&generation_reply);
            bool succeeded = false;
            if (request.message_type ==
                    FASTFS_SERVICE_MESSAGE_ACQUIRE_GENERATION) {
                fastfs_service_generation_acquire_request generation_request;
                fastfs_service_generation_acquire_request_init(
                    &generation_request);
                if (payload.size() != sizeof(generation_request)) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    std::memcpy(&generation_request,
                                payload.data(),
                                sizeof(generation_request));
                    RegistrationLease registration;
                    if (!fastfs_service_generation_acquire_request_is_valid(
                            &generation_request) ||
                        !active_worker_registration(
                            pipe,
                            initial_identity,
                            generation_request.client_id,
                            generation_request.registration_token,
                            generation_request.service_epoch,
                            security_registry_.get(),
                            &registration)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        status = acquire_generation_authority(
                            authority_registry_,
                            authority_recovery_directory_,
                            generation_request,
                            &generation_reply);
                        succeeded = status == FASTFS_STATUS_OK;
                    }
                }
            } else {
                fastfs_service_generation_release_request generation_request;
                fastfs_service_generation_release_request_init(
                    &generation_request);
                if (payload.size() != sizeof(generation_request)) {
                    status = FASTFS_STATUS_INVALID_ARGUMENT;
                } else {
                    std::memcpy(&generation_request,
                                payload.data(),
                                sizeof(generation_request));
                    RegistrationLease registration;
                    if (!fastfs_service_generation_release_request_is_valid(
                            &generation_request) ||
                        !active_worker_registration(
                            pipe,
                            initial_identity,
                            generation_request.client_id,
                            generation_request.registration_token,
                            generation_request.service_epoch,
                            security_registry_.get(),
                            &registration)) {
                        status = FASTFS_STATUS_ACCESS_DENIED;
                    } else {
                        GenerationAuthorityLease lease;
                        lease.mount_id = generation_request.mount_id;
                        lease.view_id = generation_request.view_id;
                        lease.generation_id = generation_request.generation_id;
                        lease.lease_id = generation_request.generation_lease_id;
                        lease.service_epoch = generation_request.service_epoch;
                        lease.fencing_revision =
                            generation_request.fencing_revision;
                        status = authority_registry_ != nullptr &&
                                 authority_registry_->release_lease(
                                     lease, nullptr)
                            ? FASTFS_STATUS_OK
                            : FASTFS_STATUS_ACCESS_DENIED;
                        if (status == FASTFS_STATUS_OK) {
                            generation_reply.service_epoch =
                                generation_request.service_epoch;
                            generation_reply.fencing_revision =
                                generation_request.fencing_revision;
                            generation_reply.client_id =
                                generation_request.client_id;
                            generation_reply.mount_id =
                                generation_request.mount_id;
                            generation_reply.view_id =
                                generation_request.view_id;
                            generation_reply.generation_id =
                                generation_request.generation_id;
                            generation_reply.generation_lease_id =
                                generation_request.generation_lease_id;
                        }
                        succeeded = status == FASTFS_STATUS_OK;
                    }
                }
            }
            generation_reply.status = succeeded ? FASTFS_STATUS_OK : status;
            if (!send_generation_lease_reply(pipe, request, generation_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_RESERVE_BUDGET) {
            fastfs_service_budget_reservation_reply budget_reply;
            fastfs_service_budget_reservation_reply_init(&budget_reply);
            fastfs_service_budget_reserve_request budget_request;
            fastfs_service_budget_reserve_request_init(&budget_request);
            if (payload.size() != sizeof(budget_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&budget_request,
                            payload.data(),
                            sizeof(budget_request));
                ResourceCategory category;
                ParticipantLease participant;
                SecurityId client_id;
                SecurityId request_id;
                if (!fastfs_service_budget_reserve_request_is_valid(
                        &budget_request) ||
                    !resource_category_from_wire(budget_request.category,
                                                 &category) ||
                    !security_id_from_runtime_id(
                        budget_request.request_key.client_id, &client_id) ||
                    !security_id_from_runtime_id(
                        budget_request.request_key.request_id, &request_id) ||
                    !active_budget_participant(
                        pipe,
                        initial_identity,
                        budget_request.identity,
                        security_registry_.get(),
                        &participant)) {
                    status = FASTFS_STATUS_ACCESS_DENIED;
                } else {
                    ResourceRequestKey resource_key;
                    resource_key.client_id = client_id;
                    resource_key.request_id = request_id;
                    const ReservationResult result = resource_coordinator_.reserve(
                        participant,
                        resource_key,
                        category,
                        budget_request.requested_bytes,
                        current_unix_ms(),
                        &budget_request.build_key,
                        budget_request.lease_deadline_unix_ms);
                    status = result.status;
                    if (result.accepted &&
                        !fill_budget_reservation_reply(
                            result.reservation, &budget_reply)) {
                        status = FASTFS_STATUS_INTERNAL;
                    }
                }
            }
            budget_reply.status = status;
            if (!send_budget_reservation_reply(pipe,
                                               request,
                                               budget_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_RECONCILE_BUDGET) {
            fastfs_service_budget_reservation_reply budget_reply;
            fastfs_service_budget_reservation_reply_init(&budget_reply);
            fastfs_service_budget_reconcile_request budget_request;
            fastfs_service_budget_reconcile_request_init(&budget_request);
            if (payload.size() != sizeof(budget_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&budget_request,
                            payload.data(),
                            sizeof(budget_request));
                ResourceCategory category;
                ParticipantLease participant;
                SecurityId reservation_id;
                SecurityId client_id;
                SecurityId request_id;
                if (!fastfs_service_budget_reconcile_request_is_valid(
                        &budget_request) ||
                    !resource_category_from_wire(budget_request.category,
                                                 &category) ||
                    !security_id_from_runtime_id(
                        budget_request.reservation_id, &reservation_id) ||
                    !security_id_from_runtime_id(
                        budget_request.request_key.client_id, &client_id) ||
                    !security_id_from_runtime_id(
                        budget_request.request_key.request_id, &request_id) ||
                    !active_budget_participant(
                        pipe,
                        initial_identity,
                        budget_request.identity,
                        security_registry_.get(),
                        &participant)) {
                    status = FASTFS_STATUS_ACCESS_DENIED;
                } else {
                    ResourceRequestKey request_key;
                    request_key.client_id = client_id;
                    request_key.request_id = request_id;
                    ReservationView reservation;
                    status = resource_coordinator_.reconcile(
                        participant,
                        reservation_id,
                        request_key,
                        category,
                        budget_request.build_key,
                        budget_request.requested_bytes,
                        budget_request.granted_bytes,
                        budget_request.committed_bytes,
                        budget_request.lease_deadline_unix_ms,
                        &reservation)
                        ? FASTFS_STATUS_OK
                        : FASTFS_STATUS_ACCESS_DENIED;
                    if (status == FASTFS_STATUS_OK &&
                        !fill_budget_reservation_reply(
                            reservation, &budget_reply)) {
                        status = FASTFS_STATUS_INTERNAL;
                    }
                }
            }
            budget_reply.status = status;
            if (!send_budget_reservation_reply(pipe,
                                               request,
                                               budget_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_COMMIT_BUDGET ||
                   request.message_type ==
                       FASTFS_SERVICE_MESSAGE_ABORT_BUDGET ||
                   request.message_type ==
                       FASTFS_SERVICE_MESSAGE_RELEASE_BUDGET) {
            fastfs_service_budget_reservation_reply budget_reply;
            fastfs_service_budget_reservation_reply_init(&budget_reply);
            fastfs_service_budget_reservation_request budget_request;
            fastfs_service_budget_reservation_request_init(&budget_request);
            const bool commit_request = request.message_type ==
                FASTFS_SERVICE_MESSAGE_COMMIT_BUDGET;
            if (payload.size() != sizeof(budget_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&budget_request,
                            payload.data(),
                            sizeof(budget_request));
                ParticipantLease participant;
                SecurityId reservation_id;
                if (!fastfs_service_budget_reservation_request_is_valid(
                        &budget_request, commit_request) ||
                    (!commit_request && budget_request.committed_bytes != 0) ||
                    !security_id_from_runtime_id(
                        budget_request.reservation_id, &reservation_id) ||
                    !active_budget_participant(
                        pipe,
                        initial_identity,
                        budget_request.identity,
                        security_registry_.get(),
                        &participant)) {
                    status = FASTFS_STATUS_ACCESS_DENIED;
                } else {
                    bool operation_ok = false;
                    if (commit_request) {
                        operation_ok = resource_coordinator_.commit(
                            participant,
                            reservation_id,
                            budget_request.committed_bytes);
                    } else if (request.message_type ==
                               FASTFS_SERVICE_MESSAGE_ABORT_BUDGET) {
                        operation_ok = resource_coordinator_.abort(
                            participant, reservation_id);
                    } else {
                        operation_ok = resource_coordinator_.release(
                            participant, reservation_id);
                    }
                    status = operation_ok
                        ? FASTFS_STATUS_OK
                        : FASTFS_STATUS_ACCESS_DENIED;
                    ReservationView reservation;
                    if (operation_ok &&
                        (!resource_coordinator_.get_reservation(
                            reservation_id, &reservation) ||
                         !fill_budget_reservation_reply(
                             reservation, &budget_reply))) {
                        status = FASTFS_STATUS_INTERNAL;
                    }
                }
            }
            budget_reply.status = status;
            if (!send_budget_reservation_reply(pipe,
                                               request,
                                               budget_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_REPORT_USAGE) {
            fastfs_service_budget_ack_reply budget_reply;
            fastfs_service_budget_ack_reply_init(&budget_reply);
            fastfs_service_budget_usage_request budget_request;
            fastfs_service_budget_usage_request_init(&budget_request);
            if (payload.size() != sizeof(budget_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&budget_request,
                            payload.data(),
                            sizeof(budget_request));
                ParticipantLease participant;
                if (!fastfs_service_budget_usage_request_is_valid(
                        &budget_request) ||
                    !active_budget_participant(
                        pipe,
                        initial_identity,
                        budget_request.identity,
                        security_registry_.get(),
                        &participant)) {
                    status = FASTFS_STATUS_ACCESS_DENIED;
                } else {
                    UsageReport usage;
                    usage.reserved_bytes = budget_request.reserved_bytes;
                    usage.committed_bytes = budget_request.committed_bytes;
                    usage.pinned_bytes = budget_request.pinned_bytes;
                    status = resource_coordinator_.report_usage(
                        participant, usage)
                        ? FASTFS_STATUS_OK
                        : FASTFS_STATUS_ACCESS_DENIED;
                    if (status == FASTFS_STATUS_OK) {
                        budget_reply.service_epoch =
                            budget_request.identity.service_epoch;
                        budget_reply.client_id =
                            budget_request.identity.client_id;
                    }
                }
            }
            budget_reply.status = status;
            if (!send_budget_ack_reply(pipe, request, budget_reply)) {
                return false;
            }
            continue;
        } else if (request.message_type ==
                       FASTFS_SERVICE_MESSAGE_GET_PRESSURE) {
            fastfs_service_budget_pressure_reply budget_reply;
            fastfs_service_budget_pressure_reply_init(&budget_reply);
            fastfs_service_budget_pressure_request budget_request;
            fastfs_service_budget_pressure_request_init(&budget_request);
            if (payload.size() != sizeof(budget_request)) {
                status = FASTFS_STATUS_INVALID_ARGUMENT;
            } else {
                std::memcpy(&budget_request,
                            payload.data(),
                            sizeof(budget_request));
                ParticipantLease participant;
                if (!fastfs_service_budget_pressure_request_is_valid(
                        &budget_request) ||
                    !active_budget_participant(
                        pipe,
                        initial_identity,
                        budget_request.identity,
                        security_registry_.get(),
                        &participant)) {
                    status = FASTFS_STATUS_ACCESS_DENIED;
                } else {
                    const PressureView pressure = resource_coordinator_.pressure(
                        current_unix_ms());
                    budget_reply.service_epoch =
                        budget_request.identity.service_epoch;
                    budget_reply.client_id = budget_request.identity.client_id;
                    budget_reply.level = static_cast<uint32_t>(pressure.level);
                    budget_reply.target_free_bytes = pressure.target_free_bytes;
                    budget_reply.total_reserved_bytes =
                        pressure.total_reserved_bytes;
                    budget_reply.total_committed_bytes =
                        pressure.total_committed_bytes;
                    budget_reply.total_soft_bytes = pressure.total_soft_bytes;
                    budget_reply.total_hard_bytes = pressure.total_hard_bytes;
                }
            }
            budget_reply.status = status;
            if (!send_budget_pressure_reply(pipe, request, budget_reply)) {
                return false;
            }
            continue;
        } else {
            status = FASTFS_STATUS_UNSUPPORTED;
        }
        if (!send_reply(pipe, request, status)) return false;
    }
    return false;
}

bool ServicePipeServer::send_registration_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_registration_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_generation_lease_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_generation_lease_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_budget_reservation_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_budget_reservation_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_budget_ack_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_budget_ack_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_budget_pressure_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_budget_pressure_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_store_reserve_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_store_reserve_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_store_lookup_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_store_lookup_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_store_builder_lease_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_store_builder_lease_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_store_operation_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_store_operation_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::send_store_pin_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_store_pin_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response, sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), &reply, sizeof(reply));
}

bool ServicePipeServer::send_store_open_section_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const std::vector<uint8_t> &payload)
{
    if (payload.size() < sizeof(fastfs_service_store_open_section_reply) ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_service_store_open_section_reply reply;
    std::memcpy(&reply, payload.data(), sizeof(reply));
    if (!fastfs_service_store_open_section_reply_is_valid(
            &reply, payload.size()) ||
        (reply.status != FASTFS_STATUS_OK && payload.size() != sizeof(reply)))
        return false;
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = payload.size();
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response,
                       sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), payload.data(),
                       payload.size());
}

bool ServicePipeServer::send_store_close_section_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_store_close_section_reply &reply)
{
    if (!fastfs_service_store_close_section_reply_is_valid(&reply)) return false;
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response,
                       sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), &reply, sizeof(reply));
}

bool ServicePipeServer::send_store_import_raw_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const std::vector<uint8_t> &payload)
{
    if (payload.size() < sizeof(fastfs_service_store_import_raw_reply) ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_service_store_import_raw_reply reply;
    std::memcpy(&reply, payload.data(), sizeof(reply));
    if (!fastfs_service_store_import_raw_reply_is_valid(
            &reply, payload.size()) ||
        (reply.status != FASTFS_STATUS_OK &&
         payload.size() != sizeof(reply))) return false;
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = payload.size();
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response,
                       sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), payload.data(),
                       payload.size());
}

bool ServicePipeServer::send_machine_shared_prepare_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_machine_shared_prepare_reply &reply)
{
    if (!fastfs_machine_shared_prepare_reply_is_valid(&reply)) return false;
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response,
                       sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), &reply, sizeof(reply));
}

bool ServicePipeServer::send_store_maintenance_plan_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const std::vector<uint8_t> &payload)
{
    if (payload.size() < sizeof(fastfs_service_store_maintenance_plan_reply) ||
        payload.size() > FASTFS_SERVICE_MAX_PAYLOAD) return false;
    fastfs_service_store_maintenance_plan_reply reply;
    std::memcpy(&reply, payload.data(), sizeof(reply));
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = payload.size();
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response, sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), payload.data(), payload.size());
}

bool ServicePipeServer::send_store_maintenance_report_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_store_maintenance_report_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response, sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), &reply, sizeof(reply));
}

bool ServicePipeServer::send_persistent_mount_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_persistent_mount_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response, sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), &reply, sizeof(reply));
}

bool ServicePipeServer::send_persistent_mount_operation_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_persistent_mount_operation_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response, sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), &reply, sizeof(reply));
}

bool ServicePipeServer::send_persistent_mount_operation_terminal_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    const fastfs_service_persistent_mount_operation_terminal_reply &reply)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (reply.status != FASTFS_STATUS_OK)
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = sizeof(reply);
    response.request_id = request.request_id;
    return write_exact(pipe, lifecycle_.stop_event(), &response, sizeof(response)) &&
           write_exact(pipe, lifecycle_.stop_event(), &reply, sizeof(reply));
}

bool ServicePipeServer::send_raw_framed_reply(
    HANDLE pipe,
    const fastfs_ipc_frame_header &request,
    fastfs_status_t status,
    const std::vector<uint8_t> &payload)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (status != FASTFS_STATUS_OK) {
        response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    }
    response.payload_size = payload.size();
    response.request_id = request.request_id;
    if (!write_exact(pipe, lifecycle_.stop_event(), &response, sizeof(response))) {
        return false;
    }
    if (!payload.empty() &&
        !write_exact(pipe, lifecycle_.stop_event(), payload.data(), payload.size())) {
        return false;
    }
    return true;
}

bool ServicePipeServer::send_reply(HANDLE pipe,
                                   const fastfs_ipc_frame_header &request,
                                   fastfs_status_t status)
{
    fastfs_ipc_frame_header response;
    fastfs_ipc_frame_header_init(&response);
    response.message_type = request.message_type;
    response.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
    if (status != FASTFS_STATUS_OK) response.flags |= FASTFS_IPC_FRAME_FLAG_ERROR;
    response.payload_size = sizeof(fastfs_service_reply);
    response.request_id = request.request_id;

    fastfs_service_reply reply;
    fastfs_service_reply_init(&reply);
    reply.status = status;
    reply.service_state = lifecycle_.wire_state();
    reply.capabilities = capabilities_;

    return write_exact(pipe,
                       lifecycle_.stop_event(),
                       &response,
                       sizeof(response)) &&
           write_exact(pipe,
                       lifecycle_.stop_event(),
                       &reply,
                       sizeof(reply));
}

bool ServicePipeServer::read_exact(HANDLE pipe,
                                   HANDLE stop_event,
                                   void *buffer,
                                   size_t size)
{
    if (pipe == nullptr || buffer == nullptr || size > MAXDWORD) return false;
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t completed_total = 0;
    while (completed_total < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD completed = 0;
        const DWORD requested = static_cast<DWORD>(size - completed_total);
        BOOL ok = ReadFile(pipe,
                           bytes + completed_total,
                           requested,
                           &completed,
                           &overlapped);
        if (ok == FALSE && GetLastError() == ERROR_IO_PENDING) {
            ok = wait_overlapped(pipe,
                                 stop_event,
                                 &overlapped,
                                 &completed)
                     ? TRUE
                     : FALSE;
        }
        CloseHandle(event);
        if (ok == FALSE || completed == 0) return false;
        completed_total += completed;
    }
    return true;
}

bool ServicePipeServer::write_exact(HANDLE pipe,
                                    HANDLE stop_event,
                                    const void *buffer,
                                    size_t size)
{
    if (pipe == nullptr || buffer == nullptr || size > MAXDWORD) return false;
    const auto *bytes = static_cast<const uint8_t *>(buffer);
    size_t completed_total = 0;
    while (completed_total < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD completed = 0;
        const DWORD requested = static_cast<DWORD>(size - completed_total);
        BOOL ok = WriteFile(pipe,
                            bytes + completed_total,
                            requested,
                            &completed,
                            &overlapped);
        if (ok == FALSE && GetLastError() == ERROR_IO_PENDING) {
            ok = wait_overlapped(pipe,
                                 stop_event,
                                 &overlapped,
                                 &completed)
                     ? TRUE
                     : FALSE;
        }
        CloseHandle(event);
        if (ok == FALSE || completed == 0) return false;
        completed_total += completed;
    }
    return true;
}

} // namespace fastfs::service
