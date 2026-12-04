#include "manager_client.h"

#include "manager_instance.h"
#include "manager_runtime.h"
#include "caller_mount_outbox.h"
#include "manager_open_mount_codec.h"
#include "../worker/mount_plan_codec.h"
#include "../worker/mount_worker_protocol.h"
#include "../worker/service_owned_frontend_policy.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>
#include <vector>

namespace fastfs::manager {
namespace {

constexpr DWORD kInitialConnectTimeoutMs = 1000;
constexpr DWORD kManagerStartupConnectTimeoutMs = 15000;
constexpr DWORD kPollIntervalMs = 25;
constexpr DWORD kManagerStopTimeoutMs = 10000;
constexpr uint32_t kDefaultTimeoutMs = 300000;

void set_error(std::string *error, const char *message)
{
    if (error != nullptr) *error = message == nullptr ? std::string() : message;
}

void set_win_error(std::string *error, const char *message, DWORD detail)
{
    if (error == nullptr) return;
    *error = message == nullptr ? std::string() : message;
    *error += " (win32=" + std::to_string(static_cast<unsigned long>(detail)) + ")";
}

bool random_runtime_id(fastfs_runtime_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    return BCryptGenRandom(nullptr,
                           out->bytes,
                           static_cast<ULONG>(sizeof(out->bytes)),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
           !fastfs_runtime_id_is_zero(out);
}

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    const std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

bool is_absolute_windows_path(const std::wstring &path)
{
    if (path.size() >= 3 &&
        ((path[0] >= L'A' && path[0] <= L'Z') ||
         (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) {
        return true;
    }
    return path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\';
}

bool normalize_absolute_path(const std::wstring &input,
                             std::wstring *output,
                             std::string *error)
{
    if (output == nullptr || input.empty() || !is_absolute_windows_path(input)) {
        set_error(error, "产品 Manager 入口要求绝对 Windows 路径");
        return false;
    }
    if (input.find(L'\0') != std::wstring::npos) {
        set_error(error, "路径包含 NUL");
        return false;
    }
    wchar_t buffer[32768] = {};
    const DWORD length = GetFullPathNameW(
        input.c_str(),
        static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])),
        buffer,
        nullptr);
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) {
        set_win_error(error, "路径规范化失败", GetLastError());
        return false;
    }
    *output = std::wstring(buffer, length);
    return is_absolute_windows_path(*output);
}

std::string runtime_id_hex(const fastfs_runtime_id &value)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(value.bytes) * 2);
    for (uint8_t byte : value.bytes) {
        result.push_back(hex[(byte >> 4) & 0x0f]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}

bool safe_directory(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    HANDLE directory = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool valid = GetFileInformationByHandle(directory, &info) != FALSE &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(directory);
    return valid;
}

bool safe_plan_file(const std::wstring &path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    HANDLE file = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool valid = GetFileInformationByHandle(file, &info) != FALSE &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                       (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(file);
    return valid;
}

bool load_mount_request_key(const fastfs_mount_id &mount_id,
                            fastfs_request_key *request_key,
                            std::string *error)
{
    if (request_key == nullptr ||
        !fastfs_runtime_id_is_valid(&mount_id) ||
        fastfs_runtime_id_is_zero(&mount_id)) {
        set_error(error, "mount ID 无效");
        return false;
    }

    ManagerRuntimePaths paths;
    if (!resolve_manager_runtime_paths(&paths, error) ||
        !safe_directory(paths.root) ||
        !safe_directory(paths.sessions_root)) {
        set_error(error, "Manager runtime/session 根目录不安全或不可用");
        return false;
    }
    const std::string mount_hex = runtime_id_hex(mount_id);
    const std::wstring mount_hex_w(mount_hex.begin(), mount_hex.end());
    const std::wstring plan_path = paths.sessions_root + L"\\.plan-v1-" +
        mount_hex_w + L".fplan";
    if (!safe_plan_file(plan_path)) {
        set_error(error, "mount plan 不存在或不是安全的普通文件");
        return false;
    }

    fastfs::worker::MountWorkerPlan plan;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string plan_error;
    if (!fastfs::worker::read_mount_worker_plan(
            plan_path, &plan, &status, &plan_error) ||
        !fastfs_runtime_id_equal(&plan.mount_id, &mount_id) ||
        !fastfs_request_key_is_valid(&plan.request_key)) {
        set_error(error, plan_error.empty()
                           ? "mount plan 身份或 request key 校验失败"
                           : plan_error.c_str());
        return false;
    }
    *request_key = plan.request_key;
    return true;
}

bool to_utf8(const std::wstring &value,
             uint64_t maximum,
             std::string *output,
             std::string *error)
{
    if (output == nullptr || value.find(L'\0') != std::wstring::npos) {
        set_error(error, "文本参数无效");
        return false;
    }
    if (value.empty()) {
        output->clear();
        return true;
    }
    if (value.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        set_error(error, "文本参数过长");
        return false;
    }
    const int source_length = static_cast<int>(value.size());
    const int byte_count = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        value.data(),
        source_length,
        nullptr,
        0,
        nullptr,
        nullptr);
    if (byte_count <= 0 || static_cast<uint64_t>(byte_count) > maximum) {
        set_win_error(error, "UTF-8 编码失败或超出协议上限", GetLastError());
        return false;
    }
    output->assign(static_cast<size_t>(byte_count), '\0');
    if (WideCharToMultiByte(CP_UTF8,
                            WC_ERR_INVALID_CHARS,
                            value.data(),
                            source_length,
                            output->data(),
                            byte_count,
                            nullptr,
                            nullptr) != byte_count) {
        set_win_error(error, "UTF-8 编码失败", GetLastError());
        output->clear();
        return false;
    }
    return true;
}

bool write_all(HANDLE pipe, const void *data, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) {
        return false;
    }
    const auto *bytes = static_cast<const uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD written = 0;
        if (WriteFile(pipe,
                      bytes + offset,
                      requested,
                      &written,
                      nullptr) == FALSE ||
            written == 0) {
            return false;
        }
        offset += written;
    }
    return true;
}

bool read_all(HANDLE pipe, void *data, size_t size)
{
    if (pipe == INVALID_HANDLE_VALUE || (data == nullptr && size != 0)) {
        return false;
    }
    auto *bytes = static_cast<uint8_t *>(data);
    size_t offset = 0;
    while (offset < size) {
        const DWORD requested = static_cast<DWORD>(
            std::min<size_t>(size - offset, MAXDWORD));
        DWORD received = 0;
        if (ReadFile(pipe,
                     bytes + offset,
                     requested,
                     &received,
                     nullptr) == FALSE ||
            received == 0) {
            return false;
        }
        offset += received;
    }
    return true;
}

bool connect_pipe_with_timeout(const std::wstring &name,
                               DWORD timeout_ms,
                               HANDLE *out,
                               HANDLE abort_process = nullptr,
                               bool *process_exited = nullptr,
                               DWORD *process_exit_code = nullptr)
{
    if (process_exited != nullptr) *process_exited = false;
    if (process_exit_code != nullptr) *process_exit_code = 0;
    if (out == nullptr || name.empty()) return false;
    *out = INVALID_HANDLE_VALUE;
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    for (;;) {
        HANDLE pipe = CreateFileW(name.c_str(),
                                  GENERIC_READ | GENERIC_WRITE,
                                  0,
                                  nullptr,
                                  OPEN_EXISTING,
                                  SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                                  nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            if (SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr) == FALSE) {
                CloseHandle(pipe);
                return false;
            }
            *out = pipe;
            return true;
        }
        const DWORD detail = GetLastError();
        if (detail != ERROR_FILE_NOT_FOUND && detail != ERROR_PIPE_BUSY) return false;
        if (abort_process != nullptr &&
            WaitForSingleObject(abort_process, 0) == WAIT_OBJECT_0) {
            if (process_exited != nullptr) *process_exited = true;
            if (process_exit_code != nullptr) {
                DWORD code = 0;
                if (GetExitCodeProcess(abort_process, &code) != FALSE) {
                    *process_exit_code = code;
                }
            }
            return false;
        }
        if (detail == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 50);
        if (GetTickCount64() >= deadline) return false;
        Sleep(25);
    }
}

class ProductManagerClient final {
public:
    ProductManagerClient(const ProductManagerRunConfig &config,
                         ProductManagerRunResult *result,
                         std::string *error)
        : source_input_(config.source),
          mount_point_input_(config.mount_point),
          executable_input_(config.executable_path),
          working_directory_input_(config.working_directory),
          argument_input_(config.argument),
          timeout_input_(config.timeout_ms),
          manager_namespace_suffix_(config.manager_namespace_suffix),
          result_(result),
          error_(error)
    {
    }

    ProductManagerClient(const ProductManagerMountConfig &config,
                         ProductManagerMountResult *result,
                         std::string *error)
        : source_input_(config.source),
          mount_point_input_(config.mount_point),
          timeout_input_(config.timeout_ms),
          lifetime_mode_(config.lifetime_mode),
          operation_id_(config.operation_id),
          manager_namespace_suffix_(config.manager_namespace_suffix),
          mount_flags_(config.mount_flags),
          result_(&mount_run_result_),
          mount_result_(result),
          error_(error)
    {
        fastfs_manager_mount_reply_init(&mount_run_result_.mount_reply);
    }

    ProductManagerClient(const ProductManagerMountControlConfig &config,
                         ProductManagerMountControlResult *result,
                         std::string *error)
        : timeout_input_(config.timeout_ms),
          control_mount_id_(config.mount_id),
          control_operation_id_(config.operation_id),
          manager_namespace_suffix_(config.manager_namespace_suffix),
          result_(&control_run_result_),
          control_result_(result),
          error_(error)
    {
    }

    ProductManagerClient(const ProductManagerOperationStatusConfig &config,
                         ProductManagerOperationStatusResult *result,
                         std::string *error)
        : timeout_input_(config.timeout_ms),
          manager_namespace_suffix_(config.manager_namespace_suffix),
          result_(&operation_status_run_result_),
          operation_status_result_(result),
          error_(error),
          status_operation_id_(config.operation_id)
    {
        fastfs_manager_operation_status_reply_init(&operation_status_reply_);
        operation_status_reply_.status = FASTFS_STATUS_INTERNAL;
    }

    ProductManagerClient(const ProductManagerOperationCancelConfig &config,
                         ProductManagerOperationCancelResult *result,
                         std::string *error)
        : timeout_input_(config.timeout_ms),
          manager_namespace_suffix_(config.manager_namespace_suffix),
          result_(&operation_status_run_result_),
          operation_cancel_result_(result),
          error_(error),
          status_operation_id_(config.operation_id),
          operation_cancel_mode_(true)
    {
        fastfs_manager_operation_status_reply_init(&operation_status_reply_);
        operation_status_reply_.status = FASTFS_STATUS_INTERNAL;
    }

    ProductManagerClient(const ProductManagerListConfig &config,
                         ProductManagerListResult *result,
                         std::string *error)
        : timeout_input_(config.timeout_ms),
          manager_namespace_suffix_(config.manager_namespace_suffix),
          result_(&list_run_result_),
          list_result_(result),
          error_(error)
    {
    }

    ~ProductManagerClient()
    {
        if (mount_active_) {
            std::string ignored;
            unmount(&ignored);
        }
        disconnect();
        std::string ignored;
        stop_owned_manager(&ignored);
    }

    bool run()
    {
        if (!prepare(true)) return false;
        if (!connect_manager()) return false;
        if (!hello()) return finish(false);
        if (!mount()) return finish(false);
        if (!refresh_status()) return finish(false);
        if (!reconnect_and_refresh()) return finish(false);
        if (!run_process()) return finish(false);
        return finish(unmount(nullptr));
    }

    bool mount_only()
    {
        if (mount_result_ == nullptr) {
            set_error(error_, "产品 Manager MOUNT 结果输出为空");
            return false;
        }
        /* 持久 intent 必须先于任何 Manager/Service 可用性判断落盘，
         * 否则离线时用户没有稳定 request key 可供后续重试。 */
        if (!prepare(false)) {
            copy_mount_result();
            return false;
        }
        if (mount_point_input_.empty()) {
            if (lifetime_mode_ != FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY ||
                !fastfs_runtime_id_is_zero(&operation_id_) || mount_flags_ != 0) {
                set_error(error_, "自动目录 OPEN 仅支持 temporary 且不接受 operation ID/reparse policy");
                copy_mount_result();
                return false;
            }
            if (!connect_manager() || !hello()) {
                copy_mount_result();
                detach_persistent();
                return false;
            }
            if (!open_mount()) {
                copy_mount_result();
                detach_persistent();
                return false;
            }
            copy_mount_result();
            detach_persistent();
            return true;
        }
        if (!prepare_mount_payload()) {
            copy_mount_result();
            return false;
        }
        if (!connect_manager()) {
            copy_mount_result();
            return false;
        }
        if (!hello()) {
            copy_mount_result();
            return finish(false);
        }
        if (!mount()) {
            copy_mount_result();
            return finish(false);
        }
        copy_mount_result();
        /* MOUNT 的持久生命周期由 Manager/Worker 持有；客户端不再析构卸载。 */
        detach_persistent();
        return true;
    }

    bool status_only()
    {
        if (!prepare_control()) return false;
        if (!connect_manager()) {
            detach_persistent();
            return false;
        }
        if (!hello() || !query_status()) {
            detach_persistent();
            return false;
        }
        control_result_->status_reply = result_->status_reply;
        control_result_->manager_capabilities = result_->manager_capabilities;
        control_result_->manager_started = result_->manager_started;
        detach_persistent();
        return true;
    }

    bool operation_status_only()
    {
        if (!prepare_operation_status()) return false;
        if (!connect_manager()) {
            copy_operation_status_result();
            detach_persistent();
            return false;
        }
        if (!hello()) {
            copy_operation_status_result();
            detach_persistent();
            return false;
        }
        if (!query_operation_status()) {
            copy_operation_status_result();
            detach_persistent();
            return false;
        }
        copy_operation_status_result();
        detach_persistent();
        if (operation_status_reply_.status != FASTFS_STATUS_OK) {
            set_error(error_, operation_status_reply_.status ==
                                  FASTFS_STATUS_NOT_FOUND
                              ? "caller persistent operation was not found"
                              : "Manager rejected persistent operation STATUS");
            return false;
        }
        return true;
    }

    bool operation_cancel_only()
    {
        if (!prepare_operation_status()) {
            copy_operation_status_result();
            return false;
        }
        if (!connect_manager() || !hello() || !query_operation_cancel()) {
            copy_operation_status_result();
            detach_persistent();
            return false;
        }
        copy_operation_status_result();
        detach_persistent();
        if (operation_status_reply_.status != FASTFS_STATUS_OK) {
            set_error(error_, operation_status_reply_.status == FASTFS_STATUS_BUSY
                                  ? "persistent operation is no longer cancellable"
                                  : operation_status_reply_.status == FASTFS_STATUS_NOT_FOUND
                                        ? "caller persistent operation was not found"
                                        : "Manager rejected persistent operation CANCEL");
            return false;
        }
        return true;
    }

    bool unmount_only()
    {
        if (!prepare_control()) return false;
        if (!connect_manager()) {
            detach_persistent();
            return false;
        }
        if (!hello()) {
            detach_persistent();
            return false;
        }
        if (!unmount(error_)) {
            /* 失败时保留 Manager/Worker，不把控制面错误升级成破坏性停止。 */
            detach_persistent();
            return false;
        }
        control_result_->unmount_reply = result_->mount_reply;
        control_result_->manager_capabilities = result_->manager_capabilities;
        control_result_->manager_started = result_->manager_started;
        disconnect();
        std::string stop_error;
        if (!stop_owned_manager(&stop_error)) {
            set_error(error_, stop_error.empty() ? "回收本次启动的 Manager 失败"
                                                 : stop_error.c_str());
            return false;
        }
        return true;
    }

    bool list_only()
    {
        if (list_result_ == nullptr) {
            set_error(error_, "产品 Manager LIST 结果输出为空");
            return false;
        }
        if (!prepare_list()) return false;
        if (!connect_manager()) return false;
        if (!hello() || !query_list()) return false;
        list_result_->list_reply = list_reply_;
        list_result_->records = list_records_;
        list_result_->manager_capabilities = result_->manager_capabilities;
        list_result_->manager_started = result_->manager_started;
        /* LIST 不拥有 mount 生命周期；客户端只释放自身的 pipe/进程句柄。 */
        detach_persistent();
        return true;
    }

private:
    bool prepare(bool require_executable)
    {
        if (result_ == nullptr && mount_result_ == nullptr) {
            set_error(error_, "产品 Manager 结果输出为空");
            return false;
        }
        if (!normalize_absolute_path(source_input_, &source_, error_) ||
            (!mount_point_input_.empty() &&
             !normalize_absolute_path(mount_point_input_, &mount_point_, error_))) {
            return false;
        }
        if (require_executable && mount_point_input_.empty()) {
            set_error(error_, "RUN 必须提供 mount point");
            return false;
        }
        if (require_executable &&
            !normalize_absolute_path(executable_input_,
                                     &executable_path_,
                                     error_)) {
            return false;
        }
        if (!working_directory_input_.empty() &&
            !normalize_absolute_path(working_directory_input_,
                                     &working_directory_,
                                     error_)) {
            return false;
        }
        if (argument_input_.find(L'\0') != std::wstring::npos) {
            set_error(error_, "run 参数包含 NUL");
            return false;
        }
        if (lifetime_mode_ != FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY &&
            lifetime_mode_ != FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT) {
            set_error(error_, "MOUNT lifetime mode 无效");
            return false;
        }
        if ((lifetime_mode_ == FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT &&
             (!fastfs_runtime_id_is_valid(&operation_id_) ||
              fastfs_runtime_id_is_zero(&operation_id_))) ||
            (lifetime_mode_ == FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY &&
             !fastfs_runtime_id_is_zero(&operation_id_))) {
            set_error(error_, "persistent MOUNT 必须提供非零 operation ID；temporary 不接受 operation ID");
            return false;
        }
        if (!capture_current_user_session(&identity_) || !identity_.is_valid()) {
            set_win_error(error_, "无法捕获当前用户 SID/session", GetLastError());
            return false;
        }
        if (!random_runtime_id(&client_id_)) {
            set_win_error(error_, "无法生成产品 client ID", GetLastError());
            return false;
        }
        pipe_name_ = manager_pipe_name_for(identity_, manager_namespace_suffix_);
        if (pipe_name_.empty()) {
            set_error(error_, "无法构造 Manager public pipe 名称");
            return false;
        }
        timeout_ms_ = timeout_input_ == 0 ? kDefaultTimeoutMs : timeout_input_;
        return true;
    }

    bool open_mount()
    {
        std::string source;
        if (!to_utf8(source_, UINT64_C(32768), &source, error_)) return false;
        fastfs_request_key key{};
        key.struct_size = sizeof(key);
        key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        key.client_id = client_id_;
        if (!random_runtime_id(&key.request_id)) {
            set_error(error_, "无法生成 OPEN request key");
            return false;
        }
        fastfs_request_id frame_id{};
        if (!random_runtime_id(&frame_id)) {
            set_error(error_, "无法生成 OPEN frame ID");
            return false;
        }
        OpenMountExchange exchange;
        if (!prepare_open_mount_exchange(key, source, frame_id, &exchange)) {
            set_error(error_, "无法构造 Manager OPEN payload");
            return false;
        }
        std::vector<uint8_t> response;
        fastfs_ipc_frame_header header{};
        if (!transact(exchange.header.message_type, exchange.payload.data(),
                      exchange.payload.size(), &header, &response, error_,
                      &frame_id)) {
            set_error(error_, "Manager OPEN wire 失败");
            return false;
        }
        OpenMountReply reply;
        if (!parse_open_mount_response(exchange, header, response, &reply)) {
            set_error(error_, "Manager OPEN reply 无效");
            return false;
        }
        fastfs_manager_mount_reply_init(&result_->mount_reply);
        result_->mount_reply.status = reply.facts.status;
        result_->mount_reply.manager_state = reply.facts.manager_state;
        result_->mount_reply.mount_state = reply.facts.mount_state;
        result_->mount_reply.request_key = reply.facts.request_key;
        result_->mount_reply.mount_id = reply.facts.mount_id;
        mount_key_ = key;
        mount_id_ = reply.facts.mount_id;
        if (reply.facts.status != FASTFS_STATUS_OK) {
            if (error_ != nullptr) *error_ = "Manager OPEN 被拒绝 status=" +
                std::to_string(static_cast<unsigned long>(reply.facts.status));
            return false;
        }
        mount_result_->mount_point = reply.mount_point;
        mount_result_->open_accepted = true;
        mount_active_ = true;
        status_request_key_ = key;
        status_mount_id_ = mount_id_;
        return wait_open_ready();
    }

    bool wait_open_ready()
    {
        const ULONGLONG deadline = GetTickCount64() + timeout_ms_;
        uint64_t last_revision = 0;
        for (;;) {
            if (!query_operation_status()) {
                if (error_ != nullptr && error_->empty())
                    set_error(error_, "OPEN operation STATUS 失败");
                return false;
            }
            const auto &s = operation_status_reply_;
            if (s.status != FASTFS_STATUS_OK) {
                set_error(error_, "OPEN operation STATUS 被拒绝");
                return false;
            }
            if (s.journal_revision < last_revision) {
                set_error(error_, "OPEN operation STATUS revision 回退");
                return false;
            }
            // target_revision 是 definition 版本；不能与 journal_revision 混比。
            last_revision = s.journal_revision;
            if (s.terminal_state == FASTFS_OPERATION_TERMINAL_UNKNOWN ||
                s.terminal_state == FASTFS_OPERATION_TERMINAL_STALE_EPOCH) {
                set_error(error_, "OPEN STATUS terminal projection 不可用");
                return false;
            }
            if (s.record_service_epoch == 0 || s.current_service_epoch == 0 ||
                s.record_service_epoch != s.current_service_epoch) {
                set_error(error_, "OPEN STATUS epoch/projection 无效");
                return false;
            }
            if (s.operation_state == FASTFS_MANAGER_OPERATION_READY &&
                s.terminal_state == FASTFS_OPERATION_TERMINAL_READY) {
                // PENDING 时 Worker 尚未注册，registration_epoch=0 合法；
                // 只有 READY 才要求当前 epoch 的注册事实。
                if (s.registration_epoch != s.current_service_epoch) {
                    set_error(error_, "OPEN READY registration epoch 无效");
                    return false;
                }
                result_->mount_reply.mount_state = FASTFS_MOUNT_STATE_READY;
                return true;
            }
            if (s.operation_state == FASTFS_MANAGER_OPERATION_FAILED ||
                s.terminal_state == FASTFS_OPERATION_TERMINAL_FAILED) {
                result_->mount_reply.mount_state = FASTFS_MOUNT_STATE_FAILED;
                set_error(error_, "OPEN 未达到 READY");
                return false;
            }
            if (s.operation_state == FASTFS_MANAGER_OPERATION_REMOVING ||
                s.operation_state == FASTFS_MANAGER_OPERATION_REMOVED ||
                s.operation_state == FASTFS_MANAGER_OPERATION_CANCELLED) {
                result_->mount_reply.mount_state = FASTFS_MOUNT_STATE_STOPPED;
                set_error(error_, "OPEN 已停止");
                return false;
            }
            if (GetTickCount64() >= deadline) {
                set_error(error_, "OPEN 未在期限内达到 READY");
                return false;
            }
            Sleep(kPollIntervalMs);
        }
    }

    bool prepare_control()
    {
        if (control_result_ == nullptr) {
            set_error(error_, "产品 Manager control 结果输出为空");
            return false;
        }
        if (!fastfs_runtime_id_is_valid(&control_mount_id_) ||
            fastfs_runtime_id_is_zero(&control_mount_id_)) {
            set_error(error_, "mount ID 无效");
            return false;
        }
        if (!capture_current_user_session(&identity_) || !identity_.is_valid()) {
            set_win_error(error_, "无法捕获当前用户 SID/session", GetLastError());
            return false;
        }
        if (!random_runtime_id(&client_id_)) {
            set_win_error(error_, "无法生成产品 client ID", GetLastError());
            return false;
        }
        pipe_name_ = manager_pipe_name_for(identity_, manager_namespace_suffix_);
        if (pipe_name_.empty()) {
            set_error(error_, "无法构造 Manager public pipe 名称");
            return false;
        }
        timeout_ms_ = timeout_input_ == 0 ? kDefaultTimeoutMs : timeout_input_;
        if (!fastfs_runtime_id_is_zero(&control_operation_id_)) {
            if (!fastfs_runtime_id_is_valid(&control_operation_id_)) {
                set_error(error_, "operation ID 无效");
                return false;
            }
            ManagerRuntimePaths paths;
            CallerMountOutboxEntry entry;
            if (!resolve_manager_runtime_paths(&paths, error_) ||
                !load_caller_mount_outbox(
                    paths, identity_, control_operation_id_, &entry, error_)) {
                return false;
            }
            if (!fastfs_runtime_id_equal(&entry.persistent_mount_id,
                                         &control_mount_id_)) {
                set_error(error_, "operation ID 与 mount ID 不匹配");
                return false;
            }
            mount_key_ = entry.request_key;
            mount_id_ = entry.persistent_mount_id;
        } else if (!load_mount_request_key(control_mount_id_, &mount_key_,
                                           error_)) {
            /* Service-owned persistent mounts intentionally have no Manager
             * .fplan.  The caller outbox is the durable source of the same
             * request key, so a mount-ID control request can still resolve it
             * without inventing a second index or runtime state. */
            ManagerRuntimePaths paths;
            CallerMountOutboxEntry entry;
            std::string outbox_error;
            if (resolve_manager_runtime_paths(&paths, &outbox_error) &&
                load_caller_mount_outbox_by_mount_id(
                    paths, identity_, control_mount_id_, &entry,
                    &outbox_error)) {
                mount_key_ = entry.request_key;
                mount_id_ = entry.persistent_mount_id;
            } else {
                /* Bound temporary mounts (created by `plyfs mount <archive>` or
                 * Explorer shell OPEN) live strictly inside the running same-user
                 * Manager without `.fplan` or persistent outbox.  Allow connecting
                 * ONLY to an already-running Manager to query/unmount by mount_id
                 * without ever spawning a fresh Manager process. */
                fastfs_request_key lookup_key{};
                lookup_key.struct_size = sizeof(lookup_key);
                lookup_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
                lookup_key.client_id = client_id_;
                if (!random_runtime_id(&lookup_key.request_id)) {
                    set_win_error(error_, "无法生成临时挂载控制 request ID", GetLastError());
                    return false;
                }
                mount_key_ = lookup_key;
                require_existing_manager_ = true;
                if (error_ != nullptr) error_->clear();
            }
        }
        // 从临时控制 plan 成功取回 key 的分支也必须绑定 mount ID。
        mount_id_ = control_mount_id_;
        mount_active_ = true;
        return true;
    }

    bool prepare_operation_status()
    {
        if ((!operation_cancel_mode_ && operation_status_result_ == nullptr) ||
            (operation_cancel_mode_ && operation_cancel_result_ == nullptr)) {
            set_error(error_, "产品 Manager operation result 输出为空");
            return false;
        }
        if (!fastfs_runtime_id_is_valid(&status_operation_id_) ||
            fastfs_runtime_id_is_zero(&status_operation_id_)) {
            set_error(error_, "operation ID 无效");
            return false;
        }
        if (!capture_current_user_session(&identity_) || !identity_.is_valid()) {
            set_win_error(error_, "无法捕获当前用户 SID/session", GetLastError());
            return false;
        }
        if (!random_runtime_id(&client_id_)) {
            set_win_error(error_, "无法生成产品 client ID", GetLastError());
            return false;
        }
        pipe_name_ = manager_pipe_name_for(identity_, manager_namespace_suffix_);
        if (pipe_name_.empty()) {
            set_error(error_, "无法构造 Manager public pipe 名称");
            return false;
        }
        timeout_ms_ = timeout_input_ == 0 ? kDefaultTimeoutMs : timeout_input_;

        /* Read and authenticate the immutable caller record before starting or
         * connecting to Manager. A status lookup must not create its own proof. */
        ManagerRuntimePaths paths;
        CallerMountOutboxEntry entry;
        if (!resolve_manager_runtime_paths(&paths, error_) ||
            !load_caller_mount_outbox(paths, identity_, status_operation_id_,
                                      &entry, error_)) {
            return false;
        }
        status_request_key_ = entry.request_key;
        status_mount_id_ = entry.persistent_mount_id;
        return true;
    }

    bool prepare_list()
    {
        if (list_result_ == nullptr) {
            set_error(error_, "产品 Manager LIST 结果输出为空");
            return false;
        }
        if (!capture_current_user_session(&identity_) || !identity_.is_valid()) {
            set_win_error(error_, "无法捕获当前用户 SID/session", GetLastError());
            return false;
        }
        if (!random_runtime_id(&client_id_)) {
            set_win_error(error_, "无法生成产品 client ID", GetLastError());
            return false;
        }
        pipe_name_ = manager_pipe_name_for(identity_, manager_namespace_suffix_);
        if (pipe_name_.empty()) {
            set_error(error_, "无法构造 Manager public pipe 名称");
            return false;
        }
        timeout_ms_ = timeout_input_ == 0 ? kDefaultTimeoutMs : timeout_input_;
        return true;
    }

    bool connect_manager()
    {
        HANDLE existing = INVALID_HANDLE_VALUE;
        if (connect_pipe_with_timeout(pipe_name_,
                                      std::min<DWORD>(timeout_ms_,
                                                      kInitialConnectTimeoutMs),
                                      &existing)) {
            pipe_ = existing;
            return true;
        }

        if (require_existing_manager_) {
            set_error(error_,
                      "未找到对应挂载：同用户 plyfs-manager 未运行，且无持久挂载记录");
            return false;
        }

        if (!manager_namespace_suffix_.empty()) {
            set_error(error_,
                      "隔离 Manager namespace 只允许复用已启动的测试 Manager");
            return false;
        }

        const std::wstring directory = module_directory();
        const std::wstring manager_path = directory + L"\\plyfs-manager.exe";
        if (directory.empty() ||
            GetFileAttributesW(manager_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            set_error(error_, "plyfs-manager.exe 不存在，且当前用户没有可复用的 Manager");
            return false;
        }
        const std::wstring event_name = L"Local\\PlyFS.Manager.Product." +
            std::to_wstring(static_cast<unsigned long long>(GetCurrentProcessId())) +
            L"." + std::to_wstring(static_cast<unsigned long long>(GetTickCount64()));
        stop_event_ = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
        if (stop_event_ == nullptr) {
            set_win_error(error_, "无法创建产品 Manager 停止事件", GetLastError());
            return false;
        }

        const std::wstring command = L"\"" + manager_path +
            L"\" --console --stop-event \"" + event_name + L"\"";
        std::vector<wchar_t> command_line(command.begin(), command.end());
        command_line.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        const BOOL created = CreateProcessW(
            manager_path.c_str(),
            command_line.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            directory.c_str(),
            &startup,
            &manager_process_);
        if (created == FALSE) {
            set_win_error(error_, "无法启动同用户 plyfs-manager.exe", GetLastError());
            return false;
        }
        CloseHandle(manager_process_.hThread);
        manager_process_.hThread = nullptr;
        manager_started_ = true;
        result_->manager_started = true;

        bool exited_early = false;
        DWORD exit_code = 0;
        const DWORD startup_timeout =
            std::min<DWORD>(timeout_ms_, kManagerStartupConnectTimeoutMs);
        if (!connect_pipe_with_timeout(pipe_name_,
                                       startup_timeout,
                                       &pipe_,
                                       manager_process_.hProcess,
                                       &exited_early,
                                       &exit_code)) {
            if (exited_early) {
                if (error_ != nullptr) {
                    *error_ = "同用户 plyfs-manager.exe 启动后立即退出 (exit=" +
                        std::to_string(static_cast<unsigned long>(exit_code)) + ")";
                }
            } else {
                set_error(error_, "启动后的 Manager public pipe 未在期限内可用");
            }
            return false;
        }
        return true;
    }

    bool hello()
    {
        fastfs_manager_hello request;
        fastfs_manager_hello_init(&request);
        request.client_kind = FASTFS_MANAGER_CLIENT_CLI;
        request.required_capabilities = 0;
        request.client_instance_id = client_id_;
        std::vector<uint8_t> response;
        fastfs_ipc_frame_header header{};
        if (!transact(FASTFS_MANAGER_MESSAGE_HELLO,
                      &request,
                      sizeof(request),
                      &header,
                      &response,
                      error_) ||
            response.size() != sizeof(fastfs_manager_reply)) {
            set_error(error_, "Manager HELLO wire 失败");
            return false;
        }
        fastfs_manager_reply reply{};
        std::memcpy(&reply, response.data(), sizeof(reply));
        if (!fastfs_manager_reply_is_valid(&reply)) {
            set_error(error_, "Manager HELLO reply 无效");
            return false;
        }
        result_->manager_capabilities = reply.capabilities;
        if (reply.status != FASTFS_STATUS_OK || reply.registration_valid == 0) {
            set_error(error_, "Manager 尚未完成 Service registration");
            return false;
        }
        return true;
    }

    bool prepare_mount_payload()
    {
        if (mount_payload_prepared_) return true;
        std::string source;
        std::string mount_point;
        if (!to_utf8(source_, UINT64_C(32768), &source, error_) ||
            !to_utf8(mount_point_, UINT64_C(32768), &mount_point, error_)) {
            return false;
        }
        fastfs_manager_mount_request request;
        fastfs_manager_mount_request_init(&request);
        request.request_key.client_id = client_id_;
        if (!random_runtime_id(&request.request_key.request_id)) {
            set_error(error_, "无法生成 MOUNT request ID");
            return false;
        }
        request.frontend = executable_path_.empty()
            ? fastfs::worker::resolve_configured_default_frontend_id(false)
            : FASTFS_FRONTEND_PROJFS;
        request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        // FA10 第 2 票：产品固定 READ_ONLY；调用方只能追加 per-mount
        // reparse 策略位（其它位不被接受）。
        request.flags = FASTFS_MOUNT_FLAG_READ_ONLY |
            (mount_flags_ & FASTFS_MOUNT_FLAG_REPARSE_POLICY_MASK);
        request.lifetime_mode = lifetime_mode_;
        /*
         * Temporary MOUNT may request the interactive PROCESS_PLAN.  A
         * persistent MOUNT is currently Service-owned readonly storage only:
         * its durable Worker plan deliberately carries no capability claim;
         * RUN/process-plane admission remains a separate future contract.
         */
        request.required_capabilities = executable_path_.empty()
            ? 0 : FASTFS_RUNTIME_CAP_PROCESS_PLAN;
        const size_t base = sizeof(request);
        const size_t source_offset = base;
        const size_t mount_offset = source_offset + source.size();
        fastfs_wire_span_init(&request.source, source_offset, source.size());
        fastfs_wire_span_init(&request.mount_point, mount_offset, mount_point.size());
        try {
            mount_payload_.assign(mount_offset + mount_point.size(), 0);
        } catch (...) {
            set_error(error_, "无法分配 MOUNT payload");
            return false;
        }
        std::memcpy(mount_payload_.data(), &request, sizeof(request));
        std::memcpy(mount_payload_.data() + source_offset,
                    source.data(),
                    source.size());
        std::memcpy(mount_payload_.data() + mount_offset,
                    mount_point.data(),
                    mount_point.size());
        mount_key_ = request.request_key;

        if (lifetime_mode_ == FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT) {
            ManagerRuntimePaths paths;
            CallerMountOutboxEntry entry;
            if (!resolve_manager_runtime_paths(&paths, error_)) return false;
            const CallerMountOutboxPrepareStatus prepared =
                prepare_caller_persistent_mount_outbox(
                    paths, identity_, operation_id_, client_id_, source,
                    mount_point, request.required_capabilities, &entry, error_,
                    mount_flags_);
            if (prepared == CallerMountOutboxPrepareStatus::Conflict ||
                prepared == CallerMountOutboxPrepareStatus::Failed) {
                return false;
            }
            mount_payload_ = std::move(entry.mount_payload);
            mount_key_ = entry.request_key;
            mount_id_ = entry.persistent_mount_id;
            if (mount_result_ != nullptr) {
                mount_result_->persistent_intent_saved = true;
                mount_result_->operation_id = entry.operation_id;
                mount_result_->persistent_mount_id = entry.persistent_mount_id;
            }
        }
        mount_payload_prepared_ = true;
        return true;
    }

    bool mount()
    {
        if (!prepare_mount_payload()) return false;
        const ULONGLONG deadline = GetTickCount64() + timeout_ms_;
        for (;;) {
            std::vector<uint8_t> response;
            fastfs_ipc_frame_header header{};
            if (!transact(FASTFS_MANAGER_MESSAGE_MOUNT,
                          mount_payload_.data(),
                          mount_payload_.size(),
                          &header,
                          &response,
                          error_) ||
                response.size() != sizeof(fastfs_manager_mount_reply)) {
                set_error(error_, "Manager MOUNT wire 失败");
                return false;
            }
            std::memcpy(&result_->mount_reply,
                        response.data(),
                        sizeof(result_->mount_reply));
            if (!fastfs_manager_mount_reply_is_valid(&result_->mount_reply)) {
                set_error(error_, "Manager MOUNT reply 无效");
                return false;
            }
            if (result_->mount_reply.status != FASTFS_STATUS_OK) {
                if (error_ != nullptr) {
                    *error_ = "Manager MOUNT 被拒绝 status=" +
                        std::to_string(static_cast<unsigned long>(
                            result_->mount_reply.status)) +
                        " state=" +
                        std::to_string(static_cast<unsigned long>(
                            result_->mount_reply.mount_state));
                    *error_ += " cap=" +
                        std::to_string(static_cast<unsigned long long>(
                            result_->manager_capabilities));
                }
                return false;
            }
            if (fastfs_runtime_id_is_zero(&result_->mount_reply.mount_id)) {
                set_error(error_, "Manager MOUNT 没有返回 mount ID");
                return false;
            }
            mount_id_ = result_->mount_reply.mount_id;
            mount_active_ = true;
            if (result_->mount_reply.mount_state == FASTFS_MOUNT_STATE_READY) {
                return true;
            }
            if (result_->mount_reply.mount_state == FASTFS_MOUNT_STATE_FAILED ||
                GetTickCount64() >= deadline) {
                set_error(error_, "Manager MOUNT 未在期限内达到 READY");
                return false;
            }
            Sleep(kPollIntervalMs);
        }
    }

    bool make_control_payload(std::vector<uint8_t> *payload) const
    {
        if (payload == nullptr || !mount_active_) return false;
        fastfs_manager_mount_control_request request;
        fastfs_manager_mount_control_request_init(&request);
        request.request_key = mount_key_;
        request.mount_id = mount_id_;
        try {
            payload->assign(sizeof(request), 0);
        } catch (...) {
            return false;
        }
        std::memcpy(payload->data(), &request, sizeof(request));
        return true;
    }

    void copy_mount_result()
    {
        if (mount_result_ == nullptr) return;
        mount_result_->mount_reply = result_->mount_reply;
        mount_result_->manager_capabilities = result_->manager_capabilities;
        mount_result_->manager_started = result_->manager_started;
    }

    bool refresh_status()
    {
        std::vector<uint8_t> payload;
        if (!make_control_payload(&payload)) {
            set_error(error_, "无法构造 STATUS control payload");
            return false;
        }
        std::vector<uint8_t> response;
        fastfs_ipc_frame_header header{};
        if (!transact(FASTFS_MANAGER_MESSAGE_STATUS,
                      payload.data(),
                      payload.size(),
                      &header,
                      &response,
                      error_) ||
            response.size() != sizeof(fastfs_manager_mount_status_reply)) {
            set_error(error_, "Manager STATUS wire 失败");
            return false;
        }
        std::memcpy(&result_->status_reply,
                    response.data(),
                    sizeof(result_->status_reply));
        if (!fastfs_manager_mount_status_reply_is_valid(&result_->status_reply) ||
            result_->status_reply.status != FASTFS_STATUS_OK ||
            result_->status_reply.record.mount_state != FASTFS_MOUNT_STATE_READY ||
            result_->status_reply.record.observation !=
                FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING ||
            result_->status_reply.record.worker_state != FASTFS_WORKER_STATE_READY ||
            result_->status_reply.record.registration_valid == 0 ||
            result_->status_reply.record.view_id_valid == 0 ||
            result_->status_reply.record.generation_id_valid == 0 ||
            fastfs_runtime_id_is_zero(&result_->status_reply.record.view_id) ||
            fastfs_runtime_id_is_zero(&result_->status_reply.record.generation_id)) {
            set_error(error_, "STATUS 未提供可用于 RUN 的 READY view/generation 事实");
            return false;
        }
        return fastfs_runtime_id_equal(&result_->status_reply.record.mount_id,
                                       &mount_id_);
    }

    bool query_status()
    {
        std::vector<uint8_t> payload;
        if (!make_control_payload(&payload)) {
            set_error(error_, "无法构造 STATUS control payload");
            return false;
        }
        std::vector<uint8_t> response;
        fastfs_ipc_frame_header header{};
        if (!transact(FASTFS_MANAGER_MESSAGE_STATUS,
                      payload.data(),
                      payload.size(),
                      &header,
                      &response,
                      error_) ||
            response.size() != sizeof(fastfs_manager_mount_status_reply)) {
            set_error(error_, "Manager STATUS wire 失败");
            return false;
        }
        std::memcpy(&result_->status_reply,
                    response.data(),
                    sizeof(result_->status_reply));
        if (!fastfs_manager_mount_status_reply_is_valid(&result_->status_reply)) {
            set_error(error_, "Manager STATUS reply 无效");
            return false;
        }
        if (!fastfs_request_key_equal(&result_->status_reply.request_key,
                                      &mount_key_)) {
            set_error(error_, "Manager STATUS request key 不匹配");
            return false;
        }
        if (result_->status_reply.status != FASTFS_STATUS_OK) {
            set_error(error_, "Manager STATUS 未找到或拒绝该 mount");
            return false;
        }
        if (!result_->status_reply.record.mount_id_valid ||
            !fastfs_runtime_id_equal(&result_->status_reply.record.mount_id,
                                     &mount_id_)) {
            set_error(error_, "Manager STATUS mount ID 不匹配");
            return false;
        }
        return true;
    }

    bool query_operation_status()
    {
        fastfs_manager_operation_status_request request;
        fastfs_manager_operation_status_request_init(&request);
        request.request_key = status_request_key_;
        if (!fastfs_manager_operation_status_request_is_valid(&request)) {
            set_error(error_, "caller outbox operation STATUS key 无效");
            return false;
        }

        std::vector<uint8_t> response;
        fastfs_ipc_frame_header header{};
        if (!transact(FASTFS_MANAGER_MESSAGE_OPERATION_STATUS,
                      &request, sizeof(request), &header, &response, error_)) {
            return false;
        }
        if (response.size() != sizeof(operation_status_reply_)) {
            /* Older Managers answer unknown message types with the generic
             * reply schema. Surface that bounded incompatibility explicitly. */
            if (response.size() == sizeof(fastfs_manager_reply)) {
                fastfs_manager_reply generic{};
                std::memcpy(&generic, response.data(), sizeof(generic));
                if (fastfs_manager_reply_is_valid(&generic) &&
                    generic.status == FASTFS_STATUS_UNSUPPORTED) {
                    set_error(error_, "当前 Manager 不支持 operation-ID STATUS");
                    return false;
                }
            }
            set_error(error_, "Manager operation STATUS reply 长度无效");
            return false;
        }
        std::memcpy(&operation_status_reply_, response.data(),
                    sizeof(operation_status_reply_));
        if (!fastfs_manager_operation_status_reply_is_valid(
                &operation_status_reply_) ||
            (((header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0) !=
             (operation_status_reply_.status != FASTFS_STATUS_OK))) {
            set_error(error_, "Manager operation STATUS reply/schema flag 无效");
            return false;
        }
        if (operation_status_reply_.status == FASTFS_STATUS_OK &&
            (!fastfs_request_key_equal(&operation_status_reply_.request_key,
                                       &status_request_key_) ||
             !fastfs_runtime_id_equal(&operation_status_reply_.mount_id,
                                      &status_mount_id_))) {
            set_error(error_, "Manager operation STATUS identity mismatch");
            return false;
        }
        return true;
    }

    void copy_operation_status_result()
    {
        if (operation_cancel_mode_) {
            if (operation_cancel_result_ == nullptr) return;
            operation_cancel_result_->cancel_reply = operation_status_reply_;
            operation_cancel_result_->operation_id = status_operation_id_;
            operation_cancel_result_->manager_capabilities = result_->manager_capabilities;
            operation_cancel_result_->manager_started = result_->manager_started;
            operation_cancel_result_->cancel_request_attempted =
                cancel_request_attempted_;
        } else {
            if (operation_status_result_ == nullptr) return;
            operation_status_result_->status_reply = operation_status_reply_;
            operation_status_result_->operation_id = status_operation_id_;
            operation_status_result_->manager_capabilities = result_->manager_capabilities;
            operation_status_result_->manager_started = result_->manager_started;
        }
    }

    bool query_operation_cancel()
    {
        fastfs_manager_operation_cancel_request request{};
        request.request_key = status_request_key_;
        if (!fastfs_manager_operation_cancel_request_is_valid(&request)) {
            set_error(error_, "caller outbox operation CANCEL key 无效");
            return false;
        }
        std::vector<uint8_t> response;
        fastfs_ipc_frame_header header{};
        cancel_request_attempted_ = true;
        if (!transact(FASTFS_MANAGER_MESSAGE_OPERATION_CANCEL,
                      &request, sizeof(request), &header, &response, error_)) return false;
        if (response.size() != sizeof(operation_status_reply_)) {
            set_error(error_, "Manager operation CANCEL reply 长度无效");
            return false;
        }
        std::memcpy(&operation_status_reply_, response.data(), sizeof(operation_status_reply_));
        if (!fastfs_manager_operation_status_reply_is_valid(&operation_status_reply_) ||
            (((header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0) !=
             (operation_status_reply_.status != FASTFS_STATUS_OK))) {
            set_error(error_, "Manager operation CANCEL reply/schema flag 无效");
            return false;
        }
        if (operation_status_reply_.status == FASTFS_STATUS_OK &&
            (operation_status_reply_.operation_state != FASTFS_MANAGER_OPERATION_CANCELLED ||
             !fastfs_request_key_equal(&operation_status_reply_.request_key, &status_request_key_) ||
             !fastfs_runtime_id_equal(&operation_status_reply_.mount_id, &status_mount_id_))) {
            set_error(error_, "Manager operation CANCEL identity/state mismatch");
            return false;
        }
        return true;
    }

    bool query_list()
    {
        std::vector<uint8_t> response;
        fastfs_ipc_frame_header header{};
        if (!transact(FASTFS_MANAGER_MESSAGE_LIST,
                      nullptr,
                      0,
                      &header,
                      &response,
                      error_) ||
            response.size() < sizeof(fastfs_manager_mount_list_reply)) {
            set_error(error_, "Manager LIST wire 失败");
            return false;
        }

        std::memcpy(&list_reply_,
                    response.data(),
                    sizeof(list_reply_));
        if (!fastfs_manager_mount_list_reply_is_valid(&list_reply_)) {
            set_error(error_, "Manager LIST reply header 无效");
            return false;
        }
        if (list_reply_.status != FASTFS_STATUS_OK) {
            set_error(error_, "Manager LIST 被拒绝");
            return false;
        }
        const size_t expected_size = sizeof(fastfs_manager_mount_list_reply) +
            static_cast<size_t>(list_reply_.record_count) *
                sizeof(fastfs_manager_mount_record);
        if (response.size() != expected_size) {
            set_error(error_, "Manager LIST response 长度不匹配");
            return false;
        }
        try {
            list_records_.assign(list_reply_.record_count,
                                 fastfs_manager_mount_record{});
        } catch (...) {
            set_error(error_, "无法分配 Manager LIST records");
            return false;
        }
        const uint8_t *record_bytes = response.data() +
            sizeof(fastfs_manager_mount_list_reply);
        for (size_t index = 0; index != list_records_.size(); ++index) {
            std::memcpy(&list_records_[index],
                        record_bytes + index * sizeof(fastfs_manager_mount_record),
                        sizeof(fastfs_manager_mount_record));
            if (!fastfs_manager_mount_record_is_valid(&list_records_[index])) {
                set_error(error_, "Manager LIST record 无效");
                list_records_.clear();
                return false;
            }
        }
        return true;
    }

    bool reconnect_and_refresh()
    {
        disconnect();
        Sleep(50);
        if (!connect_pipe_with_timeout(pipe_name_, timeout_ms_, &pipe_)) {
            set_error(error_, "Manager public pipe 断线后无法重连");
            return false;
        }
        if (!hello() || !refresh_status()) return false;
        result_->reconnected = true;
        return true;
    }

    bool run_process()
    {
        std::string executable;
        std::string working_directory;
        std::string argument;
        if (!to_utf8(executable_path_, FASTFS_MANAGER_RUN_MAX_PATH_BYTES,
                     &executable, error_) ||
            !to_utf8(working_directory_, FASTFS_MANAGER_RUN_MAX_PATH_BYTES,
                     &working_directory, error_) ||
            !to_utf8(argument_input_, FASTFS_MANAGER_RUN_MAX_ARGUMENT_BYTES,
                     &argument, error_)) {
            return false;
        }
        fastfs_process_run_request request{};
        request.struct_size = static_cast<uint32_t>(sizeof(request));
        request.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        request.request_key.struct_size = static_cast<uint32_t>(sizeof(request.request_key));
        request.request_key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        request.request_key.client_id = client_id_;
        if (!random_runtime_id(&request.request_key.request_id)) {
            set_error(error_, "无法生成 RUN request ID");
            return false;
        }
        request.mount_id = mount_id_;
        request.view_id = result_->status_reply.record.view_id;
        request.generation_id = result_->status_reply.record.generation_id;
        request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
        request.flags = FASTFS_PROCESS_FLAG_READ_ONLY |
                        FASTFS_PROCESS_FLAG_WAIT_FOR_EXIT |
                        FASTFS_PROCESS_FLAG_NO_FALLBACK;
        request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;

        size_t total = sizeof(request);
        fastfs_wire_span_init(&request.executable_path, total, executable.size());
        total += executable.size();
        if (!working_directory.empty()) {
            fastfs_wire_span_init(&request.working_directory, total,
                                  working_directory.size());
            total += working_directory.size();
        } else {
            fastfs_wire_span_init(&request.working_directory, 0, 0);
        }
        if (!argument.empty()) {
            fastfs_wire_span_init(&request.argument_blob, total, argument.size());
            total += argument.size();
        } else {
            fastfs_wire_span_init(&request.argument_blob, 0, 0);
        }
        if (total > FASTFS_MANAGER_MAX_PAYLOAD) {
            set_error(error_, "RUN payload 超出 Manager 上限");
            return false;
        }
        std::vector<uint8_t> payload;
        try {
            payload.assign(total, 0);
        } catch (...) {
            set_error(error_, "无法分配 RUN payload");
            return false;
        }
        std::memcpy(payload.data(), &request, sizeof(request));
        size_t offset = sizeof(request);
        std::memcpy(payload.data() + offset, executable.data(), executable.size());
        offset += executable.size();
        if (!working_directory.empty()) {
            std::memcpy(payload.data() + offset,
                        working_directory.data(),
                        working_directory.size());
            offset += working_directory.size();
        }
        if (!argument.empty()) {
            std::memcpy(payload.data() + offset, argument.data(), argument.size());
        }
        if (!fastfs_manager_run_request_is_valid(
                reinterpret_cast<const fastfs_process_run_request *>(payload.data()),
                payload.size())) {
            set_error(error_, "RUN payload 未通过本地契约校验");
            return false;
        }

        std::vector<uint8_t> response;
        fastfs_ipc_frame_header header{};
        if (!transact(FASTFS_MANAGER_MESSAGE_RUN,
                      payload.data(),
                      payload.size(),
                      &header,
                      &response,
                      error_) ||
            response.size() != sizeof(fastfs_manager_run_reply)) {
            set_error(error_, "Manager RUN wire 失败");
            return false;
        }
        std::memcpy(&result_->run_reply,
                    response.data(),
                    sizeof(result_->run_reply));
        if (!fastfs_manager_run_reply_is_valid(&result_->run_reply) ||
            result_->run_reply.status != FASTFS_STATUS_OK ||
            result_->run_reply.process_state != FASTFS_MANAGER_RUN_STATE_STOPPED ||
            result_->run_reply.exit_code_valid == 0) {
            set_error(error_, "Manager RUN 未返回 STOPPED/exit_code 事实");
            return false;
        }
        return true;
    }

    bool unmount(std::string *local_error)
    {
        if (!mount_active_) return true;
        std::vector<uint8_t> payload;
        if (!make_control_payload(&payload)) {
            set_error(local_error, "无法构造 UNMOUNT control payload");
            return false;
        }
        const ULONGLONG deadline = GetTickCount64() + timeout_ms_;
        for (;;) {
            std::vector<uint8_t> response;
            fastfs_ipc_frame_header header{};
            if (!transact(FASTFS_MANAGER_MESSAGE_UNMOUNT,
                          payload.data(),
                          payload.size(),
                          &header,
                          &response,
                          local_error) ||
                response.size() != sizeof(fastfs_manager_mount_reply)) {
                set_error(local_error, "Manager UNMOUNT wire 失败");
                return false;
            }
            std::memcpy(&result_->mount_reply,
                        response.data(),
                        sizeof(result_->mount_reply));
            if (!fastfs_manager_mount_reply_is_valid(&result_->mount_reply)) {
                set_error(local_error, "Manager UNMOUNT reply 无效");
                return false;
            }
            if (!fastfs_request_key_equal(&result_->mount_reply.request_key,
                                          &mount_key_)) {
                set_error(local_error, "Manager UNMOUNT request key 不匹配");
                return false;
            }
            if (result_->mount_reply.status != FASTFS_STATUS_OK) {
                set_error(local_error, "Manager UNMOUNT 被拒绝");
                return false;
            }
            if (result_->mount_reply.mount_state == FASTFS_MOUNT_STATE_STOPPED) {
                if (!fastfs_runtime_id_equal(&result_->mount_reply.mount_id,
                                             &mount_id_)) {
                    set_error(local_error, "Manager UNMOUNT mount ID 不匹配");
                    return false;
                }
                mount_active_ = false;
                return true;
            }
            if (result_->mount_reply.mount_state == FASTFS_MOUNT_STATE_FAILED ||
                GetTickCount64() >= deadline) {
                set_error(local_error, "Manager UNMOUNT 未在期限内达到 STOPPED");
                return false;
            }
            Sleep(kPollIntervalMs);
        }
    }

    bool finish(bool operation_ok)
    {
        std::string cleanup_error;
        const bool cleanup_ok = unmount(&cleanup_error);
        disconnect();
        const bool manager_ok = stop_owned_manager(&cleanup_error);
        if (!operation_ok || !cleanup_ok || !manager_ok) {
            if (error_ != nullptr && error_->empty()) {
                *error_ = cleanup_error.empty() ? "产品 Manager 生命周期未闭合"
                                                : cleanup_error;
            }
            return false;
        }
        return true;
    }

    void detach_persistent()
    {
        disconnect();
        if (manager_process_.hProcess != nullptr) {
            CloseHandle(manager_process_.hProcess);
            manager_process_.hProcess = nullptr;
        }
        if (stop_event_ != nullptr) {
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
        }
        mount_active_ = false;
        manager_started_ = false;
    }

    void disconnect()
    {
        if (pipe_ != INVALID_HANDLE_VALUE) {
            CloseHandle(pipe_);
            pipe_ = INVALID_HANDLE_VALUE;
        }
    }

    bool stop_owned_manager(std::string *error)
    {
        if (!manager_started_) return true;
        bool stopped = true;
        if (stop_event_ != nullptr) SetEvent(stop_event_);
        if (manager_process_.hProcess != nullptr) {
            const DWORD wait = WaitForSingleObject(manager_process_.hProcess,
                                                   kManagerStopTimeoutMs);
            stopped = wait == WAIT_OBJECT_0;
            if (!stopped) set_error(error, "产品 Manager 未在期限内退出");
            CloseHandle(manager_process_.hProcess);
            manager_process_.hProcess = nullptr;
        }
        if (stop_event_ != nullptr) {
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
        }
        manager_started_ = false;
        return stopped;
    }

    bool transact(uint32_t message_type,
                  const void *payload,
                  size_t payload_size,
                  fastfs_ipc_frame_header *response_header,
                  std::vector<uint8_t> *response_payload,
                  std::string *error,
                  const fastfs_runtime_id *request_frame_id = nullptr) const
    {
        if (pipe_ == INVALID_HANDLE_VALUE || response_header == nullptr ||
            response_payload == nullptr || payload_size > FASTFS_MANAGER_MAX_PAYLOAD) {
            set_error(error, "Manager transaction 参数无效");
            return false;
        }
        fastfs_ipc_frame_header request;
        fastfs_ipc_frame_header_init(&request);
        request.message_type = message_type;
        request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
        request.payload_size = payload_size;
        if (request_frame_id != nullptr) {
            request.request_id = *request_frame_id;
        } else if (!random_runtime_id(&request.request_id)) {
            set_error(error, "无法生成 Manager frame ID");
            return false;
        }
        if (!write_all(pipe_, &request, sizeof(request)) ||
            !write_all(pipe_, payload, payload_size) ||
            !read_all(pipe_, response_header, sizeof(*response_header))) {
            set_error(error, "Manager pipe 读写失败");
            return false;
        }
        if (response_header->message_type != message_type ||
            (response_header->flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) == 0 ||
            (response_header->flags & FASTFS_IPC_FRAME_FLAG_REQUEST) != 0 ||
            !fastfs_runtime_id_equal(&request.request_id,
                                     &response_header->request_id) ||
            response_header->payload_size > FASTFS_MANAGER_MAX_PAYLOAD) {
            set_error(error, "Manager response frame 不匹配");
            return false;
        }
        try {
            response_payload->assign(
                static_cast<size_t>(response_header->payload_size), 0);
        } catch (...) {
            set_error(error, "无法分配 Manager response payload");
            return false;
        }
        if (!read_all(pipe_, response_payload->data(), response_payload->size()) ||
            !fastfs_ipc_frame_is_valid(
                response_header,
                sizeof(*response_header) + response_payload->size(),
                FASTFS_MANAGER_MAX_PAYLOAD)) {
            set_error(error, "Manager response frame 校验失败");
            return false;
        }
        return true;
    }

    std::wstring source_input_;
    std::wstring mount_point_input_;
    std::wstring executable_input_;
    std::wstring working_directory_input_;
    std::wstring argument_input_;
    uint32_t timeout_input_ = kDefaultTimeoutMs;
    ProductManagerRunResult mount_run_result_{};
    ProductManagerRunResult *result_ = nullptr;
    ProductManagerMountResult *mount_result_ = nullptr;
    ProductManagerMountControlResult *control_result_ = nullptr;
    ProductManagerOperationStatusResult *operation_status_result_ = nullptr;
    ProductManagerOperationCancelResult *operation_cancel_result_ = nullptr;
    bool operation_cancel_mode_ = false;
    bool cancel_request_attempted_ = false;
    bool require_existing_manager_ = false;
    ProductManagerListResult *list_result_ = nullptr;
    std::string *error_ = nullptr;
    UserSessionIdentity identity_;
    fastfs_client_id client_id_{};
    fastfs_request_key mount_key_{};
    fastfs_mount_id mount_id_{};
    fastfs_mount_id control_mount_id_{};
    fastfs_runtime_id control_operation_id_{};
    ProductManagerRunResult control_run_result_{};
    ProductManagerRunResult operation_status_run_result_{};
    ProductManagerRunResult list_run_result_{};
    fastfs_manager_operation_status_reply operation_status_reply_{};
    fastfs_request_key status_request_key_{};
    fastfs_mount_id status_mount_id_{};
    fastfs_manager_mount_list_reply list_reply_{};
    std::vector<fastfs_manager_mount_record> list_records_;
    std::wstring source_;
    std::wstring mount_point_;
    std::wstring executable_path_;
    std::wstring working_directory_;
    std::wstring pipe_name_;
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    HANDLE stop_event_ = nullptr;
    PROCESS_INFORMATION manager_process_{};
    bool manager_started_ = false;
    bool mount_active_ = false;
    DWORD timeout_ms_ = kDefaultTimeoutMs;
    uint32_t lifetime_mode_ = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    fastfs_runtime_id operation_id_{};
    fastfs_runtime_id status_operation_id_{};
    std::wstring manager_namespace_suffix_;
    // FA10 第 2 票：per-mount reparse 策略覆盖位（只允许策略位）。
    uint64_t mount_flags_ = 0;
    std::vector<uint8_t> mount_payload_;
    bool mount_payload_prepared_ = false;
};

} // namespace

bool run_product_manager_entry(const ProductManagerRunConfig &config,
                               ProductManagerRunResult *result,
                               std::string *error)
{
    if (error != nullptr) error->clear();
    if (result != nullptr) *result = ProductManagerRunResult{};
    ProductManagerClient client(config, result, error);
    return client.run();
}

bool mount_product_manager_entry(const ProductManagerMountConfig &config,
                                 ProductManagerMountResult *result,
                                 std::string *error)
{
    if (error != nullptr) error->clear();
    if (result != nullptr) *result = ProductManagerMountResult{};
    ProductManagerClient client(config, result, error);
    return client.mount_only();
}

bool status_product_manager_entry(
    const ProductManagerMountControlConfig &config,
    ProductManagerMountControlResult *result,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (result != nullptr) *result = ProductManagerMountControlResult{};
    ProductManagerClient client(config, result, error);
    return client.status_only();
}

bool operation_status_product_manager_entry(
    const ProductManagerOperationStatusConfig &config,
    ProductManagerOperationStatusResult *result,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (result != nullptr) *result = ProductManagerOperationStatusResult{};
    ProductManagerClient client(config, result, error);
    return client.operation_status_only();
}

bool operation_cancel_product_manager_entry(
    const ProductManagerOperationCancelConfig &config,
    ProductManagerOperationCancelResult *result,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (result != nullptr) *result = ProductManagerOperationCancelResult{};
    ProductManagerClient client(config, result, error);
    return client.operation_cancel_only();
}

bool unmount_product_manager_entry(
    const ProductManagerMountControlConfig &config,
    ProductManagerMountControlResult *result,
    std::string *error)
{
    if (error != nullptr) error->clear();
    if (result != nullptr) *result = ProductManagerMountControlResult{};
    ProductManagerClient client(config, result, error);
    return client.unmount_only();
}

bool list_product_manager_entry(const ProductManagerListConfig &config,
                                ProductManagerListResult *result,
                                std::string *error)
{
    if (error != nullptr) error->clear();
    if (result != nullptr) *result = ProductManagerListResult{};
    ProductManagerClient client(config, result, error);
    return client.list_only();
}

} // namespace fastfs::manager
