/**
 * FA10 SHARE-130：隔离 Manager public persistent MOUNT → Service SUBMIT。
 *
 * 只使用当前用户、唯一 FastFS.Test pipe、临时 catalog/runtime 根和
 * synthetic Worker image；不连接固定 Service/SCM。
 */

#include "runtime/manager/manager_host.h"
#include "runtime/manager/manager_client.h"
#include "runtime/manager/manager_protocol.h"
#include "runtime/manager/manager_service_client.h"
#include "runtime/resources/shared_content_store/machine_store_root.h"
#include "runtime/service/service_host.h"
#include "runtime/security/readonly_mount_root.h"

#include <aclapi.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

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

bool make_directory(const std::wstring &path)
{
    return !path.empty() &&
        (CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
         GetLastError() == ERROR_ALREADY_EXISTS);
}

bool make_readonly_carrier(const std::wstring &path)
{
    fastfs::security::ReadonlyMountRoot root;
    std::string error;
    const bool ok = root.open(path, true, false, &error);
    if (!ok) std::printf("CARRIER_ERROR=%s\n", error.c_str());
    return ok;
}

std::wstring unique_root()
{
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring root(temp, length);
    while (!root.empty() && (root.back() == L'\\' || root.back() == L'/'))
        root.pop_back();
    root += L"\\fastfs-share130-" + std::to_wstring(GetCurrentProcessId()) +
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

bool make_owned_caller_runtime_directory(const std::wstring &path)
{
    // 仅新建的测试根：提升 TokenOwner 可能是 Administrators，但 caller outbox
    // 的只读校验要求根 owner 为当前用户 SID；不修改已有用户 runtime 或其 DACL。
    std::vector<uint8_t> sid;
    return current_user_sid(&sid) && CreateDirectoryW(path.c_str(), nullptr) &&
        SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION, sid.data(), nullptr, nullptr, nullptr) == ERROR_SUCCESS;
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
    static constexpr char bytes[] = "share130-manager-submit-source";
    DWORD written = 0;
    return WriteFile(file.get(), bytes, sizeof(bytes) - 1, &written, nullptr) !=
            FALSE && written == sizeof(bytes) - 1 &&
        FlushFileBuffers(file.get()) != FALSE;
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (WriteFile(pipe, bytes + offset, requested, &written, nullptr) ==
                FALSE || written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE ||
        (data == nullptr && size != 0)) return false;
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        DWORD received = 0;
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        if (ReadFile(pipe, bytes + offset, requested, &received, nullptr) ==
                FALSE || received == 0) return false;
        offset += received;
    }
    return true;
}

HANDLE connect_manager_pipe(const std::wstring &name)
{
    for (unsigned attempt = 0; attempt != 200; ++attempt) {
        HANDLE pipe = CreateFileW(
            name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY)
            return INVALID_HANDLE_VALUE;
        if (detail == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 100);
        Sleep(10);
    }
    return INVALID_HANDLE_VALUE;
}

bool make_id(fastfs_runtime_id *id, uint8_t seed)
{
    if (id == nullptr) return false;
    fastfs_runtime_id_init(id);
    for (size_t index = 0; index != sizeof(id->bytes); ++index)
        id->bytes[index] = static_cast<uint8_t>(seed + index + 1);
    return fastfs_runtime_id_is_valid(id) != FALSE &&
        fastfs_runtime_id_is_zero(id) == FALSE;
}

bool make_mount_payload(const std::string &source,
                        const std::string &mount_point,
                        std::vector<uint8_t> *payload,
                        fastfs_request_key *request_key,
                        fastfs_mount_id *persistent_mount_id)
{
    if (payload == nullptr || request_key == nullptr ||
        persistent_mount_id == nullptr) return false;
    fastfs_manager_mount_request request;
    fastfs_manager_mount_request_init(&request);
    request.request_key.struct_size = sizeof(request.request_key);
    request.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    if (!make_id(&request.request_key.client_id, 0x31) ||
        !make_id(&request.request_key.request_id, 0x51) ||
        !make_id(&request.persistent_mount_id, 0x71)) return false;
    request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = 0;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    const size_t source_offset = sizeof(request);
    const size_t mount_offset = source_offset + source.size();
    try {
        payload->assign(mount_offset + mount_point.size(), 0);
    } catch (...) {
        return false;
    }
    fastfs_wire_span_init(&request.source, source_offset, source.size());
    fastfs_wire_span_init(&request.mount_point, mount_offset, mount_point.size());
    fastfs_wire_span_init(&request.upper_path, 0, 0);
    std::memcpy(payload->data(), &request, sizeof(request));
    std::memcpy(payload->data() + source_offset, source.data(), source.size());
    std::memcpy(payload->data() + mount_offset,
                mount_point.data(), mount_point.size());
    *request_key = request.request_key;
    *persistent_mount_id = request.persistent_mount_id;
    return fastfs_manager_mount_request_is_valid(
               reinterpret_cast<const fastfs_manager_mount_request *>(
                   payload->data()),
               payload->size()) != 0;
}

bool transact_mount(HANDLE pipe,
                    const std::vector<uint8_t> &payload,
                    uint64_t sequence,
                    fastfs_manager_mount_reply *reply)
{
    if (reply == nullptr || payload.size() > FASTFS_MANAGER_MAX_PAYLOAD)
        return false;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_MANAGER_MESSAGE_MOUNT;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = payload.size();
    make_id(&request.request_id, static_cast<uint8_t>(sequence));
    if (!write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, payload.data(), payload.size())) return false;
    fastfs_ipc_frame_header response{};
    if (!read_all(pipe, &response, sizeof(response)) ||
        response.payload_size > FASTFS_MANAGER_MAX_PAYLOAD) return false;
    std::vector<uint8_t> bytes(response.payload_size);
    if (!bytes.empty() && !read_all(pipe, bytes.data(), bytes.size())) return false;
    if (bytes.size() != sizeof(*reply)) return false;
    std::memcpy(reply, bytes.data(), sizeof(*reply));
    return fastfs_manager_mount_reply_is_valid(reply) != 0;
}

bool transact_mount_status(HANDLE pipe,
                           const fastfs_request_key &request_key,
                           const fastfs_mount_id &mount_id,
                           uint64_t sequence,
                           fastfs_manager_mount_status_reply *reply)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr) return false;
    fastfs_manager_mount_control_request control;
    fastfs_manager_mount_control_request_init(&control);
    control.request_key = request_key;
    control.mount_id = mount_id;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_MANAGER_MESSAGE_STATUS;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = sizeof(control);
    make_id(&request.request_id, static_cast<uint8_t>(sequence));
    if (!write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, &control, sizeof(control))) return false;
    fastfs_ipc_frame_header response{};
    if (!read_all(pipe, &response, sizeof(response)) ||
        response.payload_size > FASTFS_MANAGER_MAX_PAYLOAD ||
        response.payload_size != sizeof(*reply)) return false;
    if (!read_all(pipe, reply, sizeof(*reply))) return false;
    return fastfs_manager_mount_status_reply_is_valid(reply) != 0;
}

bool transact_unmount(HANDLE pipe,
                      const fastfs_request_key &request_key,
                      const fastfs_mount_id &mount_id,
                      uint64_t sequence,
                      fastfs_manager_mount_reply *reply)
{
    if (pipe == INVALID_HANDLE_VALUE || reply == nullptr) return false;
    fastfs_manager_mount_control_request control;
    fastfs_manager_mount_control_request_init(&control);
    control.request_key = request_key;
    control.mount_id = mount_id;
    fastfs_ipc_frame_header request;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_MANAGER_MESSAGE_UNMOUNT;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = sizeof(control);
    make_id(&request.request_id, static_cast<uint8_t>(sequence));
    if (!write_all(pipe, &request, sizeof(request)) ||
        !write_all(pipe, &control, sizeof(control))) return false;
    fastfs_ipc_frame_header response{};
    if (!read_all(pipe, &response, sizeof(response)) ||
        response.payload_size > FASTFS_MANAGER_MAX_PAYLOAD ||
        response.payload_size != sizeof(*reply)) return false;
    if (!read_all(pipe, reply, sizeof(*reply))) return false;
    return fastfs_manager_mount_reply_is_valid(reply) != 0;
}

std::wstring environment_value(const wchar_t *name)
{
    if (name == nullptr) return {};
    wchar_t buffer[32768]{};
    const DWORD length = GetEnvironmentVariableW(
        name, buffer, static_cast<DWORD>(std::size(buffer)));
    if (length == 0 || length >= std::size(buffer)) return {};
    return std::wstring(buffer, length);
}

bool regular_file_present(const std::wstring &path)
{
    if (path.empty()) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool write_marker(const std::wstring &path, const std::string &text)
{
    if (path.empty()) return false;
    ScopedHandle file(CreateFileW(
        path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool wrote = WriteFile(
        file.get(), text.data(), static_cast<DWORD>(text.size()),
        &written, nullptr) != FALSE && written == text.size();
    return wrote && FlushFileBuffers(file.get()) != FALSE;
}

bool wait_for_marker(const std::wstring &path, DWORD timeout_ms)
{
    if (path.empty() || timeout_ms == 0) return false;
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    for (;;) {
        if (regular_file_present(path)) return true;
        if (GetTickCount64() >= deadline) return false;
        Sleep(100);
    }
}

bool run_external_scm_manager_e2e()
{
    /* SHARE-139：formal LocalService/Session 0 Service 已经由 wrapper 启动；
     * 这里只启动交互会话中的 ManagerHost，所有 MOUNT/STATUS/UNMOUNT 均经
     * ProductManagerClient 和 caller outbox，不再预置 Accepted `.fmo`。 */
    const std::wstring service_pipe =
        environment_value(L"FASTFS_TEST_SHARE37_SCM_PIPE");
    const std::wstring source =
        environment_value(L"FASTFS_TEST_SHARE37_MANAGER_SOURCE");
    const std::wstring mount_point =
        environment_value(L"FASTFS_TEST_SHARE37_MANAGER_MOUNT");
    const std::wstring runtime_root =
        environment_value(L"FASTFS_TEST_SHARE37_MANAGER_RUNTIME_ROOT");
    const std::wstring manager_suffix =
        environment_value(L"FASTFS_TEST_SHARE37_MANAGER_NAMESPACE");
    const std::wstring ready_marker =
        environment_value(L"FASTFS_TEST_SHARE37_MANAGER_READY_FILE");
    const std::wstring restart_marker =
        environment_value(L"FASTFS_TEST_SHARE37_MANAGER_RESTARTED_FILE");
    const std::wstring done_marker =
        environment_value(L"FASTFS_TEST_SHARE37_MANAGER_DONE_FILE");
    const bool inputs_ready = !service_pipe.empty() &&
        !source.empty() && !mount_point.empty() && !runtime_root.empty() &&
        !manager_suffix.empty() && !ready_marker.empty() &&
        !restart_marker.empty() && !done_marker.empty();
    check("SHARE-139 外部 SCM Manager probe 输入完整", inputs_ready);
    if (!inputs_ready) return false;

    bool had_runtime_root = false;
    wchar_t old_runtime_root[32768]{};
    const DWORD old_length = GetEnvironmentVariableW(
        L"FASTFS_MANAGER_RUNTIME_ROOT", old_runtime_root,
        static_cast<DWORD>(std::size(old_runtime_root)));
    had_runtime_root = old_length != 0 &&
        old_length < std::size(old_runtime_root);
    const bool runtime_selected = SetEnvironmentVariableW(
        L"FASTFS_MANAGER_RUNTIME_ROOT", runtime_root.c_str()) != FALSE;
    check("SHARE-139 Manager 使用隔离 caller runtime root", runtime_selected);
    if (!runtime_selected) return false;

    fm::ManagerHost manager(
        service_pipe, FASTFS_MANAGER_CAPABILITIES, manager_suffix);
    const bool manager_started = manager.start();
    check("SHARE-139 交互会话 Manager 注册到 Session 0 Service",
          manager_started && manager.registration().valid &&
              manager.registration().service_epoch != 0);
    if (!manager_started) {
        manager.stop();
        if (had_runtime_root) {
            SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                    old_runtime_root);
        } else {
            SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
        }
        return false;
    }

    fastfs_runtime_id operation_id{};
    const bool operation_id_ready = make_id(&operation_id, 0xd1);
    fm::ProductManagerMountConfig mount_config;
    mount_config.source = source;
    mount_config.mount_point = mount_point;
    mount_config.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    mount_config.operation_id = operation_id;
    mount_config.manager_namespace_suffix = manager_suffix;
    fm::ProductManagerMountResult mount_result;
    std::string error;
    const bool mounted = operation_id_ready &&
        fm::mount_product_manager_entry(mount_config, &mount_result, &error);
    check("SHARE-139 ProductManagerClient 真实 caller outbox MOUNT READY",
          mounted && mount_result.mount_reply.status == FASTFS_STATUS_OK &&
              mount_result.mount_reply.mount_state == FASTFS_MOUNT_STATE_READY &&
              mount_result.persistent_intent_saved &&
              fastfs_runtime_id_equal(&mount_result.operation_id, &operation_id) &&
              !fastfs_runtime_id_is_zero(&mount_result.persistent_mount_id) &&
              !mount_result.manager_started);
    if (!mounted) {
        std::printf("SHARE-139 MOUNT detail error=%s status=%u state=%u manager_started=%d outbox=%d\\n",
                    error.c_str(),
                    static_cast<unsigned>(mount_result.mount_reply.status),
                    static_cast<unsigned>(mount_result.mount_reply.mount_state),
                    mount_result.manager_started ? 1 : 0,
                    mount_result.persistent_intent_saved ? 1 : 0);
        manager.stop();
        if (had_runtime_root) {
            SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                    old_runtime_root);
        } else {
            SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
        }
        return false;
    }

    fm::ProductManagerMountControlConfig control;
    control.mount_id = mount_result.persistent_mount_id;
    control.manager_namespace_suffix = manager_suffix;
    fm::ProductManagerMountControlResult initial_status_result;
    std::string initial_status_error;
    const bool initial_status = fm::status_product_manager_entry(
        control, &initial_status_result, &initial_status_error);
    /* Service-owned Worker 的 PID/create-time 不通过 Manager public STATUS
     * 暴露；该身份证明由 formal Service log/worker.json 负责，Manager 只
     * 投影状态与 mount ID。这里验证 public STATUS 的 READY 投影，不把
     * 未承诺的 PID 字段当成 caller 合同。 */
    check("SHARE-139 caller outbox MOUNT 的初始 STATUS 带 Service-owned READY 投影",
          initial_status &&
              initial_status_result.status_reply.status == FASTFS_STATUS_OK &&
              initial_status_result.status_reply.record.mount_state ==
                  FASTFS_MOUNT_STATE_READY);
    const fm::ManagerRegistrationLease stale_registration =
        manager.registration();
    const uint64_t initial_epoch = stale_registration.service_epoch;
    const bool marker_written = write_marker(
        ready_marker,
        "SHARE139_READY operation=" +
            std::to_string(static_cast<unsigned long long>(operation_id.bytes[0])) +
            " mount_pid=service-owned\n");
    check("SHARE-139 真实 operation READY 证据已交给 SCM wrapper",
          marker_written);

    const bool service_restarted = wait_for_marker(restart_marker, 180000);
    check("SHARE-139 等待 wrapper 完成 Service epoch 重启", service_restarted);
    if (!service_restarted) {
        manager.stop();
        if (had_runtime_root) {
            SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                    old_runtime_root);
        } else {
            SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
        }
        return false;
    }

    /* Service epoch 变化后，旧 registration 必须 fail closed；随后同一
     * Manager 进程用稳定 Manager ID 轮换 lease，不重启 public pipe、
     * caller outbox 或 Manager-owned runtime。 */
    fm::ProductManagerOperationStatusConfig stale_status_config;
    stale_status_config.operation_id = operation_id;
    stale_status_config.timeout_ms = 30000;
    fm::ProductManagerOperationStatusResult stale_status_result;
    std::string stale_status_error;
    const bool stale_status_call =
        fm::operation_status_product_manager_entry(
            stale_status_config, &stale_status_result, &stale_status_error);
    check("SHARE-139 旧 Service epoch 的 caller STATUS 被拒绝",
          !stale_status_call ||
              stale_status_result.status_reply.status != FASTFS_STATUS_OK);

    std::string rebind_error;
    const bool rebound = manager.rebind_service_registration(
        30000, &rebind_error);
    const fm::ManagerRegistrationLease current_registration =
        manager.registration();
    check("SHARE-139 同一 Manager 进程完成 Service epoch rebind",
          rebound && current_registration.valid &&
              current_registration.service_epoch != 0 &&
              current_registration.service_epoch != initial_epoch &&
              fastfs_runtime_id_equal(&current_registration.manager_id,
                                      &stale_registration.manager_id));

    fm::ProductManagerMountControlResult recovered_status_result;
    bool recovered_status = false;
    const ULONGLONG status_deadline = GetTickCount64() + 120000;
    while (rebound && GetTickCount64() < status_deadline) {
        std::string status_error;
        if (fm::status_product_manager_entry(
                control, &recovered_status_result, &status_error) &&
            recovered_status_result.status_reply.status == FASTFS_STATUS_OK &&
            recovered_status_result.status_reply.record.mount_state ==
                FASTFS_MOUNT_STATE_READY) {
            recovered_status = true;
            break;
        }
        Sleep(250);
    }
    check("SHARE-139 同一 Manager rebind 后 exact-death recovery 返回 READY",
          recovered_status);

    fm::ProductManagerMountControlResult unmount_result;
    std::string unmount_error;
    const bool unmounted = recovered_status &&
        fm::unmount_product_manager_entry(
            control, &unmount_result, &unmount_error);
    check("SHARE-139 caller outbox UNMOUNT 收口 STOPPED",
          unmounted &&
              unmount_result.unmount_reply.status == FASTFS_STATUS_OK &&
              unmount_result.unmount_reply.mount_state ==
                  FASTFS_MOUNT_STATE_STOPPED &&
              fastfs_runtime_id_equal(
                  &unmount_result.unmount_reply.mount_id,
                  &mount_result.persistent_mount_id));
    const bool done_written = write_marker(
        done_marker,
        recovered_status
            ? "SHARE139_DONE service-owned-replacement=ready\n"
            : "SHARE139_DONE failed\n");
    check("SHARE-139 probe 完成标记已发布", done_written);
    manager.stop();

    if (had_runtime_root) {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", old_runtime_root);
    } else {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
    }
    std::printf("==== FA10 SHARE-139 Manager/SCM epoch rebind recovery: %u/%u passed ====\n",
                g_passed, g_passed + g_failed);
    return g_failed == 0;
}

bool run_fixed_service_lifecycle(const std::wstring &fixture_root, bool probe_native_create = false,
                                 bool reject_writable = false, bool temporary = false,
                                 bool stop_manager = false)
{
    // 仅显式命令行启用；默认 CTest 不连接固定 Service。
    wchar_t program_data[32768]{};
    const DWORD length = GetEnvironmentVariableW(L"ProgramData", program_data,
        static_cast<DWORD>(std::size(program_data)));
    const std::wstring prefix = length != 0 && length < std::size(program_data)
        ? std::wstring(program_data, length) + L"\\FastFS-FA10-Lifecycle-Test-" : L"";
    const bool fixture_allowed = !prefix.empty() &&
        fixture_root.compare(0, prefix.size(), prefix) == 0 &&
        fixture_root.size() > prefix.size() &&
        fixture_root.find_first_of(L"\\/", prefix.size()) == std::wstring::npos &&
        fixture_root.find(L"..") == std::wstring::npos;
    check("SHARE-144 显式生产验收限定唯一 ProgramData 合成 fixture", fixture_allowed);
    if (!fixture_allowed) return false;
    const std::wstring source = fixture_root + L"\\source.zip";
    const std::wstring mount_point = fixture_root + L"\\mount";
    std::vector<uint8_t> original_acl;
    if (reject_writable) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        const bool queried = GetNamedSecurityInfoW(const_cast<wchar_t *>(mount_point.c_str()),
            SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr,
            nullptr, &sd) == ERROR_SUCCESS;
        if (queried && sd) {
            const auto *bytes = static_cast<const uint8_t *>(sd);
            original_acl.assign(bytes, bytes + GetSecurityDescriptorLength(sd));
        }
        if (sd) LocalFree(sd);
        check("SHARE-145 拒绝探针保留原目录 DACL 快照", !original_acl.empty());
        if (original_acl.empty()) return false;
    }
    const bool fixture_ready = regular_file_present(source);
    check("SHARE-144 合成压缩包与挂载目录已准备", fixture_ready);
    if (!fixture_ready) return false;
    fastfs_service_reply capability_reply{};
    fastfs_status_t capability_status = FASTFS_STATUS_INTERNAL;
    std::string error;
    const bool capability_ready = fm::query_service_capabilities_with_service(
        FASTFS_SERVICE_PIPE_NAME, 5000, &capability_reply, &capability_status, &error) &&
        capability_reply.service_state == FASTFS_SERVICE_STATE_RUNNING &&
        fastfs_capabilities_satisfy(capability_reply.capabilities,
            FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1 |
                (temporary ? FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1 : 0), nullptr) &&
        (capability_reply.capabilities & ~FASTFS_SERVICE_CAPABILITIES) == 0;
    check("SHARE-144 固定 Service 公告受限持久操作", capability_ready);
    if (!capability_ready) return false;

    const std::wstring runtime_root = unique_root();
    const std::wstring manager_suffix = L"share144-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const std::wstring old_runtime_root = environment_value(L"FASTFS_MANAGER_RUNTIME_ROOT");
    /* 不预创建 runtime 根：FA06.07 恢复门禁要求根自身 DACL 只允许
     * 当前用户 / SYSTEM / Administrators 写入。测试预创建会继承 %TEMP% 的
     * 宽松 ACE（本机 Temp 上另有其它主体写权限），门禁随即 fail closed。
     * 交给 Manager 用产品口径新建受保护根，才是真实运行路径。 */
    const bool runtime_absent =
        GetFileAttributesW(runtime_root.c_str()) == INVALID_FILE_ATTRIBUTES;
    const bool runtime_ready = runtime_absent &&
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", runtime_root.c_str());
    check("SHARE-144 caller outbox 使用独立当前用户 runtime", runtime_ready);
    if (!runtime_ready) return false;
    fm::ManagerHost manager(FASTFS_SERVICE_PIPE_NAME, FASTFS_MANAGER_CAPABILITIES, manager_suffix);
    const bool manager_ready = manager.start();
    /* 注册失败时把可观测事实打印出来：start() 是否成功、注册租约是否有效、
     * 最近一次平台错误与 Manager 状态。否则只有一行 FAIL 无法定位是
     * 两阶段注册被拒、还是 Manager 自身启动失败。 */
    if (!manager_ready || !manager.registration().valid) {
        std::printf("DIAG Manager start_ok=%d registration_valid=%d "
                    "last_platform_error=%lu manager_state=%u\n",
                    manager_ready ? 1 : 0,
                    manager.registration().valid ? 1 : 0,
                    static_cast<unsigned long>(manager.last_platform_error()),
                    static_cast<unsigned>(manager.state()));
    }
    check("SHARE-144 Manager 注册到固定 LocalService", manager_ready && manager.registration().valid);
    fm::ProductManagerMountConfig config;
    config.source = source;
    config.mount_point = mount_point;
    config.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    config.manager_namespace_suffix = manager_suffix;
    fastfs_runtime_id_init(&config.operation_id);
    const bool id_ready = BCryptGenRandom(nullptr, config.operation_id.bytes,
        static_cast<ULONG>(sizeof(config.operation_id.bytes)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
    if (temporary) {
        config.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
        fastfs_runtime_id_init(&config.operation_id);
    }
    fm::ProductManagerMountResult mounted;
    const bool mount_ready = manager_ready && id_ready &&
        fm::mount_product_manager_entry(config, &mounted, &error);
    if (reject_writable && !mount_ready) {
        check("SHARE-145 固定 Service 在 READY/journal 前拒绝已有可写目录",
            mounted.mount_reply.status == FASTFS_STATUS_ACCESS_DENIED);
        PSECURITY_DESCRIPTOR sd = nullptr;
        const bool queried = GetNamedSecurityInfoW(const_cast<wchar_t *>(mount_point.c_str()),
            SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr,
            nullptr, &sd) == ERROR_SUCCESS;
        check("SHARE-145 拒绝后实际目录 ACL 逐字节不变", queried && sd &&
            GetSecurityDescriptorLength(sd) == original_acl.size() &&
            std::memcmp(sd, original_acl.data(), original_acl.size()) == 0);
        if (sd) LocalFree(sd);
        manager.stop();
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
            old_runtime_root.empty() ? nullptr : old_runtime_root.c_str());
        std::printf("==== SHARE-145 fixed writable carrier rejection: %u/%u PASS ====\n", g_passed, g_passed + g_failed);
        return g_failed == 0;
    }
    if (reject_writable) check("SHARE-145 可写根不得被当作严格只读 READY", false);
    check("SHARE-144 caller outbox MOUNT 到真实 Worker READY", mount_ready &&
        mounted.mount_reply.status == FASTFS_STATUS_OK &&
        mounted.mount_reply.mount_state == FASTFS_MOUNT_STATE_READY &&
        mounted.persistent_intent_saved == !temporary);
    if (!mount_ready) std::printf("MOUNT_ERROR=%s status=%u state=%u\n", error.c_str(),
        static_cast<unsigned>(mounted.mount_reply.status), static_cast<unsigned>(mounted.mount_reply.mount_state));
    fm::ProductManagerMountControlConfig control;
    control.mount_id = mounted.mount_reply.mount_id;
    control.manager_namespace_suffix = manager_suffix;
    fm::ProductManagerMountControlResult status_result;
    check("SHARE-144 public STATUS 投影 READY", mount_ready &&
        fm::status_product_manager_entry(control, &status_result, &error) &&
        status_result.status_reply.status == FASTFS_STATUS_OK &&
        status_result.status_reply.record.mount_state == FASTFS_MOUNT_STATE_READY);
    const std::wstring proof = mount_point + L"\\proof.txt";
    ScopedHandle proof_file(mount_ready ? CreateFileW(proof.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr) : INVALID_HANDLE_VALUE);
    char bytes[128]{};
    DWORD read = 0;
    static constexpr char expected[] = "fa10-share144-fixed-service-proof\n";
    check("SHARE-144 真实 ProjFS 读到合成压缩包内容", mount_ready &&
        proof_file.get() != INVALID_HANDLE_VALUE && ReadFile(proof_file.get(), bytes,
        sizeof(bytes), &read, nullptr) && read == sizeof(expected) - 1 &&
        std::memcmp(bytes, expected, sizeof(expected) - 1) == 0);
    proof_file.reset();
    ScopedHandle writable(mount_ready ? CreateFileW(proof.c_str(), GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr) : INVALID_HANDLE_VALUE);
    DWORD written = 0;
    const char mutation = '!';
    const bool write_denied = writable.get() == INVALID_HANDLE_VALUE ||
        WriteFile(writable.get(), &mutation, 1, &written, nullptr) == FALSE;
    check("SHARE-144 readonly 视图拒绝实际写入", mount_ready && write_denied);
    writable.reset();
    check("SHARE-144 readonly 视图拒绝删除", mount_ready && DeleteFileW(proof.c_str()) == FALSE);
    check("SHARE-144 readonly 视图拒绝改名", mount_ready &&
        MoveFileW(proof.c_str(), (mount_point + L"\\renamed.txt").c_str()) == FALSE);
    check("SHARE-144 readonly 视图拒绝硬链接", mount_ready &&
        CreateHardLinkW((mount_point + L"\\linked.txt").c_str(), proof.c_str(), nullptr) == FALSE);
    if (probe_native_create) {
        // 只在本轮明确可回收目录验证；失败保留原生文件，不递归清理现场。
        const auto native_created = mount_point + L"\\native-created-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) + L".txt";
        ScopedHandle created(mount_ready ? CreateFileW(native_created.c_str(),
            GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr) : INVALID_HANDLE_VALUE);
        const DWORD native_error = GetLastError();
        check("SHARE-144 readonly 载体目录按 ACL 拒绝新建唯一原生文件（不是 FILE_EXISTS 假阳性）",
              mount_ready && created.get() == INVALID_HANDLE_VALUE && native_error == ERROR_ACCESS_DENIED);
    }
    fm::ProductManagerMountControlResult unmounted;
    // 即使读取断言失败，也按本次保存的 mount ID 尝试正常 REMOVE，保留 fixture 和日志。
    const bool has_mount_id = fastfs_runtime_id_is_valid(&control.mount_id) &&
        !fastfs_runtime_id_is_zero(&control.mount_id);
    if (stop_manager) {
        // 不发送 UNMOUNT；原 Manager 的正常退出必须先向同一 Service 收口临时挂载。
        manager.stop();
        fm::ManagerHost verifier(FASTFS_SERVICE_PIPE_NAME, FASTFS_MANAGER_CAPABILITIES, manager_suffix);
        const bool verifier_ready = verifier.start();
        check("SHARE-146 独立控制 Manager 在原 Manager 退出后可注册", verifier_ready);
        const bool stopped = has_mount_id && verifier_ready &&
            fm::status_product_manager_entry(control, &unmounted, &error);
        check("SHARE-146 正常退出无需 UNMOUNT 且原临时挂载已 STOPPED", stopped &&
            unmounted.status_reply.status == FASTFS_STATUS_OK &&
            unmounted.status_reply.record.mount_state == FASTFS_MOUNT_STATE_STOPPED);
        if (!stopped) std::printf("MANAGER_STOP_STATUS_ERROR=%s\n", error.c_str());
        verifier.stop();
    } else {
        const bool stopped = has_mount_id && fm::unmount_product_manager_entry(control, &unmounted, &error);
        check("SHARE-144 public UNMOUNT 收口 STOPPED", stopped &&
            unmounted.unmount_reply.status == FASTFS_STATUS_OK &&
            unmounted.unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED);
        if (!stopped) std::printf("UNMOUNT_ERROR=%s\n", error.c_str());
        manager.stop();
    }
    SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
        old_runtime_root.empty() ? nullptr : old_runtime_root.c_str());
    std::printf("==== fixed Service %s lifecycle: %u/%u PASS ====\n",
                temporary ? "SHARE-146 temporary" : "SHARE-144 persistent", g_passed, g_passed + g_failed);
    return g_failed == 0;
}

int run_temporary_owner_child(wchar_t **argv, bool temporary = true, bool fixed_service = false)
{
    // 只允许父测试创建的唯一 test pipe；不接固定 Service，不执行任意应用程序。
    const std::wstring pipe = argv[2];
    if (fixed_service) {
        const std::wstring source = argv[4];
        const std::wstring mount = argv[5];
        const std::wstring runtime = environment_value(L"FASTFS_MANAGER_RUNTIME_ROOT");
        const std::wstring prefix = environment_value(L"ProgramData") + L"\\FastFS-FA10-Lifecycle-Test-";
        const size_t slash = source.find_last_of(L"\\");
        if (pipe != FASTFS_SERVICE_PIPE_NAME || source.find(prefix) != 0 ||
            slash == std::wstring::npos || source.substr(slash) != L"\\source.zip" ||
            source.substr(0, slash).find_first_of(L"\\/", prefix.size()) != std::wstring::npos ||
            source.find(L"..") != std::wstring::npos || mount != source.substr(0, slash) + L"\\mount" ||
            runtime.empty() || std::wstring(argv[8]) != runtime + L"\\owner-reply.bin") return 2;
    } else if (pipe.find(L"\\\\.\\pipe\\FastFS.Test.") != 0) return 2;
    ScopedHandle ready(OpenEventW(EVENT_MODIFY_STATE, FALSE, argv[6]));
    ScopedHandle exit(OpenEventW(SYNCHRONIZE, FALSE, argv[7]));
    if (!ready.get() || !exit.get()) return 2;
    fm::ManagerHost manager(pipe, FASTFS_MANAGER_CAPABILITIES, argv[3]);
    fm::ProductManagerMountConfig config;
    config.manager_namespace_suffix = argv[3];
    config.timeout_ms = 10000;
    config.source = argv[4];
    config.mount_point = argv[5];
    if (!temporary) {
        config.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
        fastfs_runtime_id_init(&config.operation_id);
        if (BCryptGenRandom(nullptr, config.operation_id.bytes,
                static_cast<ULONG>(sizeof(config.operation_id.bytes)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            return 2;
    }
    fm::ProductManagerMountResult result;
    std::string error;
    if (!manager.start() || !fm::mount_product_manager_entry(config, &result, &error)) {
        std::printf("OWNER_CHILD_ERROR=%s\n", error.c_str());
        if (fixed_service) write_marker(environment_value(L"FASTFS_MANAGER_RUNTIME_ROOT") +
                                       L"\\owner-error.txt", error);
        return 1;
    }
    if (fixed_service) {
        ScopedHandle reply(CreateFileW(argv[8], GENERIC_WRITE, 0, nullptr, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        if (reply.get() == INVALID_HANDLE_VALUE ||
            !write_all(reply.get(), &result.mount_reply, sizeof(result.mount_reply)) ||
            !FlushFileBuffers(reply.get())) return 1;
    }
    SetEvent(ready.get());
    WaitForSingleObject(exit.get(), fixed_service ? 180000 : 30000);
    // 模拟进程异常结束：跳过 ManagerHost 析构/stop，不靠生产 TerminateProcess。
    ExitProcess(0);
    return 0;
}

void test_abrupt_temporary_owner(fs::ServiceHost &service, const std::wstring &pipe,
    const std::wstring &source, const std::wstring &mount_point,
    const std::wstring &catalog_path, const std::vector<uint8_t> &sid,
    bool temporary = true)
{
    const std::wstring suffix = L"share147-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    const std::wstring ready_name = L"Local\\FastFS.Test." + suffix + L".ready";
    const std::wstring exit_name = L"Local\\FastFS.Test." + suffix + L".exit";
    ScopedHandle ready(CreateEventW(nullptr, TRUE, FALSE, ready_name.c_str()));
    ScopedHandle exit(CreateEventW(nullptr, TRUE, FALSE, exit_name.c_str()));
    wchar_t image[32768]{};
    const bool setup = make_readonly_carrier(mount_point) && ready.get() && exit.get() &&
        GetModuleFileNameW(nullptr, image, static_cast<DWORD>(std::size(image))) != 0;
    check("SHARE-147 独立异常 owner fixture 与有界命名事件", setup);
    if (!setup) return;
    const std::wstring command = L"\"" + std::wstring(image) +
        (temporary ? L"\" --temporary-owner-child \"" : L"\" --persistent-owner-child \"") +
        pipe + L"\" \"" + suffix + L"\" \"" + source + L"\" \"" + mount_point + L"\" \"" +
        ready_name + L"\" \"" + exit_name + L"\"";
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const bool spawned = CreateProcessW(image, mutable_command.data(), nullptr, nullptr,
        FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) != FALSE;
    ScopedHandle owner_process(process.hProcess);
    ScopedHandle owner_thread(process.hThread);
    const bool mounted = spawned && WaitForSingleObject(ready.get(), 15000) == WAIT_OBJECT_0;
    check("SHARE-147 独立 Manager 进程挂载临时 Worker 到 READY", mounted);
    fs::PersistentMountCatalog catalog(catalog_path);
    const bool catalog_ready = catalog.initialize(sid, nullptr);
    fs::PersistentMountOperationJournal journal(catalog);
    fs::PersistentMountOperationRecord operation;
    const auto lookup = [&](fs::PersistentMountOperationRecord *out) {
        std::vector<fs::PersistentMountOperationRecord> operations;
        if (!catalog_ready || !journal.load_all(&operations, nullptr)) return false;
        for (const auto &record : operations) {
            std::wstring path;
            const auto &utf8 = record.target_definition.mount_point;
            const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            if (length <= 0) continue;
            path.resize(static_cast<size_t>(length));
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                static_cast<int>(utf8.size()), path.data(), length);
            if (path == mount_point) { *out = record; return true; }
        }
        return false;
    };
    const bool captured = mounted && lookup(&operation) &&
        operation.phase == fs::PersistentMountOperationPhase::Ready;
    ScopedHandle worker(captured ? OpenProcess(SYNCHRONIZE, FALSE, operation.worker_pid) : nullptr);
    check("SHARE-147 记录原始 Worker 身份并持有真实进程对象", captured && worker.get());
    if (!temporary) {
        SetEvent(exit.get());
        const bool dead = spawned && WaitForSingleObject(owner_process.get(), 5000) == WAIT_OBJECT_0;
        Sleep(1200);
        fs::PersistentMountOperationRecord live;
        check("SHARE-147 持久 owner 异常退出不停止 Worker 或修改 receipt", dead && captured &&
            lookup(&live) && live.phase == fs::PersistentMountOperationPhase::Ready &&
            live.record_revision == operation.record_revision && worker.get() &&
            WaitForSingleObject(worker.get(), 0) == WAIT_TIMEOUT);
        const auto removed = captured ? service.remove_persistent_mount_operation(
            operation.request_key, sid, nullptr) : fs::PersistentMountRemovalResult{};
        check("SHARE-147 持久对照仅由显式 REMOVE 精确停止 Worker", removed.code ==
            fs::PersistentMountRemovalCode::Removed && worker.get() &&
            WaitForSingleObject(worker.get(), 0) == WAIT_OBJECT_0);
        return;
    }
    if (captured) {
        fs::PeerIdentity actual_owner;
        const bool peer_ok = fs::capture_process_identity_from_handle(owner_process.get(), &actual_owner);
        fs::PeerIdentity wrong_time = actual_owner;
        ++wrong_time.process_creation_time;
        const auto wrong = service.submit_persistent_mount_operation(operation.request_key, sid,
            operation.target_definition, 0, &wrong_time, owner_process.get());
        check("SHARE-147 伪造 owner create-time 在 journal mutation 前拒绝", peer_ok &&
            wrong.queue_status == FASTFS_STATUS_ACCESS_DENIED && !wrong.durable_accepted);
        const auto missing = service.submit_persistent_mount_operation(operation.request_key, sid,
            operation.target_definition, 0);
        check("SHARE-147 临时 SUBMIT 没有原始 owner HANDLE 时拒绝", missing.queue_status ==
            FASTFS_STATUS_ACCESS_DENIED && !missing.durable_accepted);
        fs::PeerIdentity another;
        fs::capture_current_process_identity(&another);
        const auto takeover = service.submit_persistent_mount_operation(operation.request_key, sid,
            operation.target_definition, 0, &another, GetCurrentProcess());
        check("SHARE-147 同用户另一个 Manager 重放不转移临时 owner", takeover.queue_status ==
            FASTFS_STATUS_ACCESS_DENIED && !takeover.durable_accepted);
        Sleep(1200); // 超过两轮 owner 观察；超时/pipe 断线本身不触发 REMOVE。
        fs::PersistentMountOperationRecord live;
        check("SHARE-147 owner 存活期间原 receipt 与 Worker 保持 READY", lookup(&live) &&
            live.phase == fs::PersistentMountOperationPhase::Ready &&
            live.record_revision == operation.record_revision &&
            live.worker_pid == operation.worker_pid &&
            WaitForSingleObject(owner_process.get(), 0) == WAIT_TIMEOUT &&
            WaitForSingleObject(worker.get(), 0) == WAIT_TIMEOUT);
    }
    SetEvent(exit.get());
    const bool owner_dead = spawned && WaitForSingleObject(owner_process.get(), 5000) == WAIT_OBJECT_0;
    check("SHARE-147 owner 未执行正常 stop 而进程对象已精确退出", owner_dead);
    fs::PersistentMountOperationRecord removed;
    bool complete = false;
    const ULONGLONG deadline = GetTickCount64() + 10000;
    while (captured && GetTickCount64() < deadline) {
        if (lookup(&removed) && removed.phase == fs::PersistentMountOperationPhase::Removed) {
            complete = true;
            break;
        }
        Sleep(100);
    }
    check("SHARE-147 Service 自动 REMOVE 异常 owner 的临时挂载并停止原 Worker", owner_dead &&
        complete && worker.get() && WaitForSingleObject(worker.get(), 0) == WAIT_OBJECT_0 &&
        removed.worker_pid == operation.worker_pid &&
        removed.worker_creation_time == operation.worker_creation_time &&
        service.state() == fs::LifecycleState::Running);
    std::vector<fs::PersistentMountDefinition> definitions;
    bool absent = complete && catalog.load_all(&definitions, nullptr);
    for (const auto &definition : definitions)
        if (fastfs_runtime_id_equal(&definition.mount_id, &operation.target_definition.mount_id)) absent = false;
    check("SHARE-147 自动清理删除精确 .fpm 且保留 Removed 诊断记录", absent && complete);
}

bool run_fixed_service_owner_exit(const std::wstring &fixture, bool temporary,
                                 bool service_restart = false)
{
    const auto ready_marker = environment_value(L"FASTFS_TEST_SHARE148_READY_FILE");
    const auto restarted_marker = environment_value(L"FASTFS_TEST_SHARE148_RESTARTED_FILE");
    if (service_restart && (!temporary || ready_marker.empty() || restarted_marker.empty() ||
                            ready_marker == restarted_marker)) return false;
    const std::wstring prefix = environment_value(L"ProgramData") + L"\\FastFS-FA10-Lifecycle-Test-";
    const bool allowed = fixture.find(prefix) == 0 && fixture.size() > prefix.size() &&
        fixture.find_first_of(L"\\/", prefix.size()) == std::wstring::npos &&
        fixture.find(L"..") == std::wstring::npos && regular_file_present(fixture + L"\\source.zip");
    check("SHARE-147 fixed owner 验收限定授权的 ProgramData 合成 fixture", allowed);
    if (!allowed) return false;
    const std::wstring runtime = unique_root();
    const std::wstring old_runtime = environment_value(L"FASTFS_MANAGER_RUNTIME_ROOT");
    const bool runtime_ready = make_owned_caller_runtime_directory(runtime) &&
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", runtime.c_str());
    check("SHARE-147 fixed owner 验收使用独立 caller runtime", runtime_ready);
    if (!runtime_ready) return false;
    const std::wstring suffix = L"share147-fixed-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    const std::wstring ready_name = L"Local\\FastFS.Test." + suffix + L".ready";
    const std::wstring exit_name = L"Local\\FastFS.Test." + suffix + L".exit";
    ScopedHandle ready(CreateEventW(nullptr, TRUE, FALSE, ready_name.c_str()));
    ScopedHandle exit(CreateEventW(nullptr, TRUE, FALSE, exit_name.c_str()));
    wchar_t image[32768]{};
    GetModuleFileNameW(nullptr, image, static_cast<DWORD>(std::size(image)));
    const std::wstring reply_path = runtime + L"\\owner-reply.bin";
    const std::wstring command = L"\"" + std::wstring(image) +
        (temporary ? L"\" --fixed-temporary-owner-child \"" : L"\" --fixed-persistent-owner-child \"") +
        FASTFS_SERVICE_PIPE_NAME + L"\" \"" + suffix + L"\" \"" + fixture + L"\\source.zip\" \"" +
        fixture + L"\\mount\" \"" + ready_name + L"\" \"" + exit_name + L"\" \"" + reply_path + L"\"";
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const bool spawned = ready.get() && exit.get() && CreateProcessW(image,
        mutable_command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
        nullptr, &startup, &process);
    ScopedHandle owner(process.hProcess);
    ScopedHandle owner_thread(process.hThread);
    fastfs_manager_mount_reply mounted{};
    const bool signaled = spawned && WaitForSingleObject(ready.get(), 15000) == WAIT_OBJECT_0;
    ScopedHandle reply(signaled ? CreateFileW(reply_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr) : INVALID_HANDLE_VALUE);
    const bool mounted_ok = signaled && reply.get() != INVALID_HANDLE_VALUE &&
        read_all(reply.get(), &mounted, sizeof(mounted)) && fastfs_manager_mount_reply_is_valid(&mounted) &&
        mounted.status == FASTFS_STATUS_OK && mounted.mount_state == FASTFS_MOUNT_STATE_READY;
    reply.reset();
    if (!mounted_ok && spawned) {
        DWORD child_code = STILL_ACTIVE;
        GetExitCodeProcess(owner.get(), &child_code);
        std::printf("OWNER_CHILD_PID=%lu EXIT=%lu READY_SIGNAL=%u\n",
            static_cast<unsigned long>(process.dwProcessId), static_cast<unsigned long>(child_code),
            static_cast<unsigned>(signaled));
        ScopedHandle diagnostic(CreateFileW((runtime + L"\\owner-error.txt").c_str(), GENERIC_READ,
            FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        LARGE_INTEGER diagnostic_size{};
        if (diagnostic.get() != INVALID_HANDLE_VALUE && GetFileSizeEx(diagnostic.get(), &diagnostic_size) &&
            diagnostic_size.QuadPart > 0 && diagnostic_size.QuadPart <= 4096) {
            std::string detail(static_cast<size_t>(diagnostic_size.QuadPart), '\0');
            if (read_all(diagnostic.get(), detail.data(), detail.size()))
                std::printf("OWNER_CHILD_DETAIL=%s\n", detail.c_str());
        }
    }
    check("SHARE-147 fixed 独立 Manager 子进程完成实际 ProjFS READY", mounted_ok);
    fm::ManagerHost verifier(FASTFS_SERVICE_PIPE_NAME, FASTFS_MANAGER_CAPABILITIES, suffix + L"-control");
    const bool verifier_ok = verifier.start();
    check("SHARE-147 fixed 另一个 Manager 可独立认证查询同用户 operation", verifier_ok);
    fastfs_service_persistent_mount_operation_reply status{};
    fastfs_status_t code = FASTFS_STATUS_INTERNAL;
    std::string error;
    const auto query = [&] {
        return mounted_ok && verifier_ok && fm::query_persistent_mount_operation_status_with_service(
            FASTFS_SERVICE_PIPE_NAME, verifier.registration(), mounted.request_key, 3000,
            &status, &code, &error) && code == FASTFS_STATUS_OK;
    };
    Sleep(1000);
    check("SHARE-147 fixed owner 仍存活时真实挂载保持 READY", query() &&
        status.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
        WaitForSingleObject(owner.get(), 0) == WAIT_TIMEOUT);
    if (service_restart) {
        const uint64_t original_epoch = status.service_epoch;
        const uint64_t original_revision = status.journal_revision;
        verifier.stop(); // 只退出观察者；真正临时 owner 子进程一直存活。
        const bool signaled_ready = mounted_ok && original_epoch != 0 &&
            write_marker(ready_marker, "SHARE148_ACTIVE_TEMPORARY_READY\n");
        check("SHARE-148 fixed 活动临时挂载已 READY，再交给受控 wrapper 重启唯一 Service", signaled_ready);
        const bool restarted = signaled_ready && wait_for_marker(restarted_marker, 120000);
        check("SHARE-148 fixed 等待受控 Service epoch 切换完成，owner 没有退出",
              restarted && WaitForSingleObject(owner.get(), 0) == WAIT_TIMEOUT);
        fm::ManagerHost new_verifier(FASTFS_SERVICE_PIPE_NAME, FASTFS_MANAGER_CAPABILITIES,
                                    suffix + L"-new-epoch-control");
        const bool new_ready = restarted && new_verifier.start();
        check("SHARE-148 fixed 新 epoch 观察者重新认证而不复用旧 token", new_ready);
        bool failed = false;
        const auto deadline = GetTickCount64() + 15000;
        while (new_ready && GetTickCount64() < deadline) {
            failed = fm::query_persistent_mount_operation_status_with_service(FASTFS_SERVICE_PIPE_NAME,
                new_verifier.registration(), mounted.request_key, 3000, &status, &code, &error) &&
                code == FASTFS_STATUS_OK &&
                status.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED &&
                new_verifier.registration().service_epoch != original_epoch &&
                status.service_epoch == original_epoch && status.journal_revision == original_revision;
            if (failed) break;
            Sleep(100);
        }
        if (!failed) std::printf("SHARE148_FIXED_STATUS_ERROR=%s state=%u receipt_epoch=%llu manager_epoch=%llu revision=%llu\n",
            error.c_str(), status.operation_state, static_cast<unsigned long long>(status.service_epoch),
            static_cast<unsigned long long>(new_verifier.registration().service_epoch),
            static_cast<unsigned long long>(status.journal_revision));
        check("SHARE-148 fixed 临时状态准确 FAILED，旧 receipt 不重投或写新 READY", failed);
        const bool removed = mounted_ok && new_ready &&
            fm::remove_persistent_mount_operation_with_service(FASTFS_SERVICE_PIPE_NAME,
                new_verifier.registration(), mounted.request_key, 20000, &status, &code, &error) &&
            code == FASTFS_STATUS_OK && status.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
        if (!removed) std::printf("SHARE148_FIXED_REMOVE_ERROR=%s\n", error.c_str());
        check("SHARE-148 fixed 显式 REMOVE 精确收口旧 epoch 临时 receipt", removed);
        const auto removed_revision = status.journal_revision;
        const bool replayed = removed && fm::remove_persistent_mount_operation_with_service(
            FASTFS_SERVICE_PIPE_NAME, new_verifier.registration(), mounted.request_key, 5000,
            &status, &code, &error) && code == FASTFS_STATUS_OK &&
            status.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
            status.journal_revision == removed_revision;
        check("SHARE-148 fixed terminal REMOVE 重放幂等，不产生额外 Worker", replayed);
        SetEvent(exit.get());
        check("SHARE-148 fixed 验收结束才退出原 Manager owner", spawned &&
            WaitForSingleObject(owner.get(), 5000) == WAIT_OBJECT_0);
        new_verifier.stop();
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", old_runtime.empty() ? nullptr : old_runtime.c_str());
        std::printf("==== SHARE-148 fixed temporary Service restart/disconnect: %u/%u PASS ====\n",
                    g_passed, g_passed + g_failed);
        return g_failed == 0;
    }
    SetEvent(exit.get());
    const bool dead = spawned && WaitForSingleObject(owner.get(), 5000) == WAIT_OBJECT_0;
    check("SHARE-147 fixed owner 退出未执行 UNMOUNT/Manager stop", dead);
    bool expected_state = false;
    const ULONGLONG deadline = GetTickCount64() + (temporary ? 12000 : 1500);
    do {
        expected_state = query() && status.operation_state == (temporary
            ? FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED
            : FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY);
        if (temporary && expected_state) break;
        Sleep(100);
    } while (GetTickCount64() < deadline);
    check(temporary ? "SHARE-147 fixed 临时挂载自动精确收口 Removed"
                    : "SHARE-147 fixed 持久挂载不会随 owner 退出而停止", dead && expected_state);
    // 自动清理失败时也尝试显式 REMOVE 精确收尾，不强杀或删除证据来掩盖失败。
    bool cleanup = temporary && expected_state;
    if (!cleanup && mounted_ok && verifier_ok) {
        cleanup = fm::remove_persistent_mount_operation_with_service(FASTFS_SERVICE_PIPE_NAME,
            verifier.registration(), mounted.request_key, 20000, &status, &code, &error) &&
            code == FASTFS_STATUS_OK && status.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
    }
    check("SHARE-147 fixed 验收结束时精确 operation 为 Removed", cleanup);
    verifier.stop();
    SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", old_runtime.empty() ? nullptr : old_runtime.c_str());
    std::printf("==== SHARE-147 fixed %s owner exit: %u/%u PASS ====\n",
        temporary ? "temporary" : "persistent", g_passed, g_passed + g_failed);
    return g_failed == 0;
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    if (argc == 3 && std::wcscmp(argv[1], L"--fixed-temporary-service-restart") == 0)
        return run_fixed_service_owner_exit(argv[2], true, true) ? 0 : 1;
    if (argc == 9 && std::wcscmp(argv[1], L"--fixed-temporary-owner-child") == 0)
        return run_temporary_owner_child(argv, true, true);
    if (argc == 9 && std::wcscmp(argv[1], L"--fixed-persistent-owner-child") == 0)
        return run_temporary_owner_child(argv, false, true);
    if (argc == 3 && std::wcscmp(argv[1], L"--fixed-temporary-owner-exit") == 0)
        return run_fixed_service_owner_exit(argv[2], true) ? 0 : 1;
    if (argc == 3 && std::wcscmp(argv[1], L"--fixed-persistent-owner-exit") == 0)
        return run_fixed_service_owner_exit(argv[2], false) ? 0 : 1;
    if (argc == 8 && std::wcscmp(argv[1], L"--temporary-owner-child") == 0)
        return run_temporary_owner_child(argv);
    if (argc == 8 && std::wcscmp(argv[1], L"--persistent-owner-child") == 0)
        return run_temporary_owner_child(argv, false);
    if (argc == 4 && std::wcscmp(argv[1], L"--temporary-lifecycle") == 0 &&
        std::wcscmp(argv[3], L"--stop-manager") == 0)
        return run_fixed_service_lifecycle(argv[2], true, false, true, true) ? 0 : 1;
    if (argc == 3 && std::wcscmp(argv[1], L"--temporary-lifecycle") == 0)
        return run_fixed_service_lifecycle(argv[2], true, false, true) ? 0 : 1;
    if (argc == 3 && std::wcscmp(argv[1], L"--production-lifecycle") == 0)
        return run_fixed_service_lifecycle(argv[2]) ? 0 : 1;
    if (argc == 4 && std::wcscmp(argv[1], L"--production-lifecycle") == 0 &&
        std::wcscmp(argv[3], L"--probe-native-create") == 0)
        return run_fixed_service_lifecycle(argv[2], true) ? 0 : 1;
    if (argc == 4 && std::wcscmp(argv[1], L"--production-lifecycle") == 0 &&
        std::wcscmp(argv[3], L"--probe-reject-writable") == 0)
        return run_fixed_service_lifecycle(argv[2], false, true) ? 0 : 1;
    const bool temporary_suite = argc == 2 &&
        std::wcscmp(argv[1], L"--temporary-suite") == 0;
    if (argc != 1 && !temporary_suite) return 2;
    if (!environment_value(L"FASTFS_TEST_SHARE37_MANAGER_MODE").empty()) {
        return run_external_scm_manager_e2e() ? 0 : 1;
    }
    const std::wstring root = unique_root();
    const std::wstring fastfs_root = root + L"\\FastFS";
    const std::wstring service_root = fastfs_root + L"\\service";
    const std::wstring catalog_root = service_root + L"\\mount-catalog";
    const std::wstring machine_parent = service_root + L"\\share130-machine";
    const std::wstring source = root + L"\\source.bin";
    const std::wstring mount_point = root + L"\\mount";
    const std::wstring product_mount_point = root + L"\\product-mount";
    const std::wstring manager_root = root + L"\\manager-runtime";
    const std::wstring pipe = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"share130-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring exit_event_name =
        L"Local\\FastFS.Test.SHARE130.Exit." +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    /* synthetic Worker 的退出事件由 Service 配置阶段独占创建；配置成功后
     * 测试只打开同一对象用于失败清理，避免预创建破坏唯一性门禁。 */
    ScopedHandle exit_event;
    std::vector<uint8_t> sid;
    const bool roots_ready = !root.empty() && current_user_sid(&sid) &&
        make_directory(root) && make_directory(fastfs_root) &&
        make_directory(service_root) && set_service_parent_acl(service_root, sid) &&
        make_directory(machine_parent) && set_service_parent_acl(machine_parent, sid) &&
        make_readonly_carrier(mount_point) && make_readonly_carrier(product_mount_point) &&
        write_source(source);
    check("SHARE-130 建立隔离 Service/Manager/root fixtures", roots_ready);
    if (!roots_ready) return 1;

    std::string error;
    check("SHARE-130 设置隔离 ProgramData 根",
          fs::configure_test_program_data_root(root, &error));
    const std::wstring worker_image = sibling_recovery_test();
    fs::ServiceHost service(pipe);
    const bool service_configured =
        service.configure_test_machine_store_parent(machine_parent, &error) &&
        service.configure_test_persistent_mount_catalog_broker_sid(sid, &error) &&
        service.configure_test_skip_persistent_worker_recovery(&error) &&
        service.configure_test_persistent_worker_supervisor(
            &error, exit_event_name, worker_image, std::wstring{},
            std::wstring{}, false, std::wstring{}, std::wstring{},
            std::wstring{}, std::wstring{}, std::wstring{}, true);
    if (service_configured) {
        exit_event.reset(OpenEventW(
            EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, exit_event_name.c_str()));
    }
    const bool service_fixture_ready = service_configured &&
        exit_event.get() != nullptr;
    if (!service_fixture_ready && !error.empty())
        std::printf("SHARE-130 配置失败: %s\n", error.c_str());
    check("SHARE-130 Service 仅配置隔离 test pipe 与 synthetic Worker",
          service_fixture_ready && !worker_image.empty());
    const bool service_started = service_fixture_ready && service.start();
    check("SHARE-130 隔离 Service 启动", service_started);
    if (!service_started) {
        service.stop();
        return 1;
    }

    bool had_runtime_root = false;
    wchar_t old_runtime_root[32768]{};
    const DWORD old_length = GetEnvironmentVariableW(
        L"FASTFS_MANAGER_RUNTIME_ROOT", old_runtime_root,
        static_cast<DWORD>(std::size(old_runtime_root)));
    had_runtime_root = old_length != 0 &&
        old_length < std::size(old_runtime_root);
    const bool runtime_selected =
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                manager_root.c_str()) != FALSE;
    check("SHARE-130 Manager 使用独立 runtime root", runtime_selected);

    const std::wstring manager_suffix =
        L"share130-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    fm::ManagerHost manager(pipe, FASTFS_MANAGER_CAPABILITIES,
                            manager_suffix);
    const bool manager_started = runtime_selected && manager.start();
    check("SHARE-130 Manager 注册到隔离 Service 并启动 public pipe",
          manager_started);
    if (!manager_started) {
        manager.stop();
        service.stop();
        return 1;
    }

    std::string source_utf8;
    std::string mount_utf8;
    bool encoded_paths =
        WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, source.data(),
                            static_cast<int>(source.size()), nullptr, 0,
                            nullptr, nullptr) > 0;
    if (encoded_paths) {
        const int source_length = WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS, source.data(),
            static_cast<int>(source.size()), nullptr, 0, nullptr, nullptr);
        const int mount_length = WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS, mount_point.data(),
            static_cast<int>(mount_point.size()), nullptr, 0, nullptr, nullptr);
        source_utf8.resize(static_cast<size_t>(source_length));
        mount_utf8.resize(static_cast<size_t>(mount_length));
        encoded_paths =
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, source.data(),
                                static_cast<int>(source.size()), source_utf8.data(),
                                source_length, nullptr, nullptr) == source_length &&
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                mount_point.data(),
                                static_cast<int>(mount_point.size()),
                                mount_utf8.data(), mount_length,
                                nullptr, nullptr) == mount_length;
    }
    std::vector<uint8_t> payload;
    fastfs_request_key request_key{};
    fastfs_mount_id persistent_mount_id{};
    const bool payload_ready = encoded_paths &&
        make_mount_payload(source_utf8, mount_utf8, &payload,
                           &request_key, &persistent_mount_id);
    check("SHARE-130 构造 readonly persistent public MOUNT payload",
          payload_ready);
    if (temporary_suite && payload_ready) {
        auto *temporary = reinterpret_cast<fastfs_manager_mount_request *>(payload.data());
        temporary->lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
        fastfs_runtime_id_init(&temporary->persistent_mount_id);
        check("SHARE-146 临时请求不提供持久 mount ID 且稳定派生独立身份",
              fastfs_manager_mount_request_is_valid(temporary, payload.size()) &&
              fs::temporary_mount_id(request_key, &persistent_mount_id));
    }

    ScopedHandle manager_pipe(manager_started
        ? connect_manager_pipe(manager.pipe_name()) : INVALID_HANDLE_VALUE);
    check("SHARE-130 连接隔离 Manager public pipe",
          manager_pipe.get() != INVALID_HANDLE_VALUE);

    fastfs_manager_mount_reply first_reply{};
    const bool first_sent = payload_ready &&
        manager_pipe.get() != INVALID_HANDLE_VALUE &&
        transact_mount(manager_pipe.get(), payload, 1, &first_reply);
    check("SHARE-130 首次 public MOUNT 经 Service SUBMIT 返回 STARTING",
          first_sent && first_reply.status == FASTFS_STATUS_OK &&
          first_reply.mount_state == FASTFS_MOUNT_STATE_STARTING &&
          fastfs_request_key_equal(&first_reply.request_key, &request_key) &&
          fastfs_runtime_id_equal(&first_reply.mount_id,
                                  &persistent_mount_id) &&
          manager.mount_records().empty());

    fastfs_manager_mount_reply ready_reply{};
    bool reached_ready = false;
    bool saw_starting = first_sent &&
        first_reply.mount_state == FASTFS_MOUNT_STATE_STARTING;
    for (unsigned attempt = 0; first_sent && attempt != 160; ++attempt) {
        if (!transact_mount(manager_pipe.get(), payload, 2 + attempt,
                            &ready_reply)) break;
        if (ready_reply.mount_state == FASTFS_MOUNT_STATE_STARTING)
            saw_starting = true;
        if (ready_reply.mount_state == FASTFS_MOUNT_STATE_READY) {
            reached_ready = true;
            break;
        }
        if (ready_reply.mount_state == FASTFS_MOUNT_STATE_FAILED) break;
        Sleep(50);
    }
    check("SHARE-130 同一 request key 重放最终返回 READY",
          reached_ready && saw_starting &&
          ready_reply.status == FASTFS_STATUS_OK &&
          fastfs_request_key_equal(&ready_reply.request_key, &request_key) &&
          fastfs_runtime_id_equal(&ready_reply.mount_id,
                                  &persistent_mount_id) &&
          manager.mount_records().empty());

    fastfs_service_persistent_mount_operation_reply status_reply;
    fastfs_status_t status_status = FASTFS_STATUS_INTERNAL;
    std::string status_error;
    const bool status_ready = reached_ready &&
        fm::query_persistent_mount_operation_status_with_service(
            pipe, manager.registration(), request_key, 30000,
            &status_reply, &status_status, &status_error) &&
        status_status == FASTFS_STATUS_OK &&
        status_reply.operation_state ==
            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
        fastfs_request_key_equal(&status_reply.request_key, &request_key) &&
        fastfs_runtime_id_equal(&status_reply.mount_id,
                                &persistent_mount_id);
    check("SHARE-130 STATUS 仅在 current Worker/registration proof 后返回 READY",
          status_ready);

    fastfs_manager_mount_status_reply manager_status_reply{};
    const bool manager_status = reached_ready &&
        transact_mount_status(manager_pipe.get(), request_key,
                              persistent_mount_id, 9001,
                              &manager_status_reply) &&
        manager_status_reply.status == FASTFS_STATUS_OK &&
        manager_status_reply.record.mount_state == FASTFS_MOUNT_STATE_READY &&
        manager_status_reply.record.mount_id_valid != 0 &&
        fastfs_runtime_id_equal(&manager_status_reply.record.mount_id,
                                &persistent_mount_id);
    check("SHARE-130 Manager public STATUS 投影 Service-owned READY",
          manager_status);

    fastfs_manager_mount_reply first_unmount_reply{};
    bool unmount_sent = reached_ready &&
        transact_unmount(manager_pipe.get(), request_key, persistent_mount_id,
                         9100, &first_unmount_reply);
    bool saw_draining = unmount_sent &&
        first_unmount_reply.status == FASTFS_STATUS_OK &&
        (first_unmount_reply.mount_state == FASTFS_MOUNT_STATE_DRAINING ||
         first_unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED);
    fastfs_manager_mount_reply final_unmount_reply = first_unmount_reply;
    bool removed = unmount_sent &&
        first_unmount_reply.status == FASTFS_STATUS_OK;
    for (unsigned attempt = 0; removed &&
         final_unmount_reply.mount_state != FASTFS_MOUNT_STATE_STOPPED &&
         attempt != 160; ++attempt) {
        Sleep(50);
        removed = transact_unmount(manager_pipe.get(), request_key,
                                   persistent_mount_id, 9200 + attempt,
                                   &final_unmount_reply) &&
            final_unmount_reply.status == FASTFS_STATUS_OK;
        if (removed && final_unmount_reply.mount_state ==
                FASTFS_MOUNT_STATE_DRAINING) {
            saw_draining = true;
        }
    }
    check("SHARE-130 Manager public UNMOUNT 进入 DRAINING/STOPPED",
          removed && saw_draining);
    check("SHARE-130 Manager public UNMOUNT 最终返回 STOPPED",
          removed && final_unmount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED &&
          fastfs_runtime_id_equal(&final_unmount_reply.mount_id,
                                  &persistent_mount_id));

    fastfs_service_persistent_mount_operation_reply remove_reply;
    fastfs_status_t remove_status = FASTFS_STATUS_INTERNAL;
    std::string remove_error;
    const bool removed_journal = removed &&
        fm::query_persistent_mount_operation_status_with_service(
            pipe, manager.registration(), request_key, 30000,
            &remove_reply, &remove_status, &remove_error) &&
        remove_status == FASTFS_STATUS_OK &&
        remove_reply.operation_state ==
            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED;
    check("SHARE-130 Manager UNMOUNT 后 Service journal 为 REMOVED",
          removed_journal);

    /* SHARE-131：同一隔离 Manager 上走真实 ProductManagerClient。这里不
     * 发送 raw frame，验证 caller outbox 先落盘、跨 client 实例再按
     * persistent mount ID 找回 request key，并由 public STATUS/UNMOUNT
     * 完成 Service-owned 生命周期。 */
    /* Manager public pipe 当前按完整连接串行派发；释放 SHARE-130 的 raw
     * connection 后再让 ProductManagerClient 建立自己的短连接。 */
    manager_pipe.reset();
    fastfs_runtime_id product_operation_id{};
    const bool product_operation_ready = make_id(&product_operation_id, 0xa1);
    fm::ProductManagerMountConfig product_config;
    product_config.source = source;
    product_config.mount_point = product_mount_point;
    product_config.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    product_config.operation_id = product_operation_id;
    if (temporary_suite) {
        product_config.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
        fastfs_runtime_id_init(&product_config.operation_id);
    }
    product_config.manager_namespace_suffix = manager_suffix;
    fm::ProductManagerMountResult product_mount_result;
    std::string product_error;
    const bool product_mounted = product_operation_ready &&
        fm::mount_product_manager_entry(
            product_config, &product_mount_result, &product_error);
    if (!product_mounted) std::printf("PRODUCT_MOUNT_ERROR=%s\n", product_error.c_str());
    check("SHARE-131 ProductManagerClient outbox MOUNT 返回 READY",
          product_mounted &&
          product_mount_result.mount_reply.status == FASTFS_STATUS_OK &&
          product_mount_result.mount_reply.mount_state == FASTFS_MOUNT_STATE_READY &&
          (temporary_suite
              ? !product_mount_result.persistent_intent_saved &&
                fastfs_runtime_id_is_zero(&product_mount_result.operation_id)
              : product_mount_result.persistent_intent_saved &&
                fastfs_runtime_id_equal(&product_mount_result.operation_id,
                                        &product_operation_id)) &&
          !fastfs_runtime_id_is_zero(&product_mount_result.mount_reply.mount_id) &&
          (temporary_suite
              ? fastfs_runtime_id_is_zero(&product_mount_result.persistent_mount_id)
              : !fastfs_runtime_id_is_zero(&product_mount_result.persistent_mount_id)) &&
          !product_mount_result.manager_started &&
          manager.mount_records().empty());

    fm::ProductManagerMountControlConfig product_control;
    product_control.mount_id = product_mount_result.mount_reply.mount_id;
    product_control.manager_namespace_suffix = manager_suffix;
    fm::ProductManagerMountControlResult product_status_result;
    std::string product_status_error;
    const bool product_status = product_mounted &&
        fm::status_product_manager_entry(
            product_control, &product_status_result, &product_status_error);
    if (!product_status) std::printf("PRODUCT_STATUS_ERROR=%s\n", product_status_error.c_str());
    check("SHARE-131 新 ProductManagerClient 按 outbox mount ID 查询 READY",
          product_status &&
          product_status_result.status_reply.status == FASTFS_STATUS_OK &&
          product_status_result.status_reply.record.mount_state ==
              FASTFS_MOUNT_STATE_READY &&
          fastfs_runtime_id_equal(
              &product_status_result.status_reply.record.mount_id,
              &product_mount_result.mount_reply.mount_id));

    fm::ProductManagerMountControlResult product_unmount_result;
    std::string product_unmount_error;
    const bool product_unmounted = product_mounted &&
        fm::unmount_product_manager_entry(
            product_control, &product_unmount_result, &product_unmount_error);
    if (!product_unmounted) std::printf("PRODUCT_UNMOUNT_ERROR=%s\n", product_unmount_error.c_str());
    check("SHARE-131 ProductManagerClient public UNMOUNT 收口 STOPPED",
          product_unmounted &&
          product_unmount_result.unmount_reply.status == FASTFS_STATUS_OK &&
          product_unmount_result.unmount_reply.mount_state ==
              FASTFS_MOUNT_STATE_STOPPED &&
          fastfs_runtime_id_equal(
              &product_unmount_result.unmount_reply.mount_id,
              &product_mount_result.mount_reply.mount_id) &&
          manager.mount_records().empty());

    if (temporary_suite) {
        fm::ProductManagerMountResult shutdown_mount;
        std::string shutdown_error;
        const bool shutdown_ready = fm::mount_product_manager_entry(
            product_config, &shutdown_mount, &shutdown_error);
        const auto lease = manager.registration();
        manager.stop();
        fastfs_service_persistent_mount_operation_reply shutdown_reply;
        fastfs_status_t shutdown_status = FASTFS_STATUS_INTERNAL;
        check("SHARE-146 Manager 正常退出经同一 Service 精确停止其临时 Worker",
              shutdown_ready &&
              fm::query_persistent_mount_operation_status_with_service(
                  pipe, lease, shutdown_mount.mount_reply.request_key, 5000,
                  &shutdown_reply, &shutdown_status, &shutdown_error) &&
              shutdown_status == FASTFS_STATUS_OK &&
              shutdown_reply.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED);
        test_abrupt_temporary_owner(service, pipe, source, root + L"\\owner-mount",
            service_root + L"\\mount-catalog", sid);
        test_abrupt_temporary_owner(service, pipe, source, root + L"\\persistent-owner-mount",
            service_root + L"\\mount-catalog", sid, false);
    }
    /* REMOVE 失败时仍主动唤醒本测试 child，避免把测试 image 留在 build
     * 目录上锁；这不是生产 Service 的停止路径。 */
    if (exit_event.get() != nullptr) SetEvent(exit_event.get());
    manager_pipe.reset();
    manager.stop();
    service.stop();
    if (had_runtime_root) {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", old_runtime_root);
    } else {
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr);
    }

    std::printf("==== FA10 SHARE-130/131 Manager persistent control: %u/%u passed ====\n",
                g_passed, g_passed + g_failed);
    return g_failed == 0 ? 0 : 1;
}
