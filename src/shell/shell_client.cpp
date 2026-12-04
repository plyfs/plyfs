#include "shell_client.h"
#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstring>
#include <vector>

namespace fastfs::shell {
namespace {
class Handle {
    HANDLE value_ = INVALID_HANDLE_VALUE;
public:
    explicit Handle(HANDLE value = INVALID_HANDLE_VALUE) : value_(value) {}
    ~Handle() { reset(); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    HANDLE get() const { return value_; }
    void reset(HANDLE value = INVALID_HANDLE_VALUE) {
        if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
        value_ = value;
    }
};
struct Deadline {
    ULONGLONG end;
    explicit Deadline(uint32_t budget) : end(GetTickCount64() + budget) {}
    DWORD left() const {
        ULONGLONG now = GetTickCount64();
        return now >= end ? 0 : static_cast<DWORD>(std::min<ULONGLONG>(end - now, MAXDWORD - 1));
    }
};

bool random_id(fastfs_runtime_id *id) {
    fastfs_runtime_id_init(id);
    return BCryptGenRandom(nullptr, id->bytes, sizeof(id->bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
        !fastfs_runtime_id_is_zero(id);
}

bool transfer(HANDLE pipe, void *buffer, size_t size, bool write, const Deadline &deadline) {
    auto *bytes = static_cast<uint8_t *>(buffer);
    size_t offset = 0;
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event.get()) return false;
    while (offset < size && deadline.left()) {
        ResetEvent(event.get());
        OVERLAPPED operation{};
        operation.hEvent = event.get();
        DWORD amount = 0;
        DWORD requested = static_cast<DWORD>(std::min<size_t>(size - offset, MAXDWORD));
        BOOL ok = write ? WriteFile(pipe, bytes + offset, requested, &amount, &operation)
                        : ReadFile(pipe, bytes + offset, requested, &amount, &operation);
        if (!ok) {
            if (GetLastError() != ERROR_IO_PENDING) return false;
            DWORD wait = WaitForSingleObject(event.get(), deadline.left());
            if (wait != WAIT_OBJECT_0) {
                // 取消并回收此 OVERLAPPED，避免栈/缓冲在内核仍持有时返回。
                CancelIoEx(pipe, &operation);
                GetOverlappedResult(pipe, &operation, &amount, TRUE);
                return false;
            }
            if (!GetOverlappedResult(pipe, &operation, &amount, FALSE)) return false;
        }
        if (!amount) return false;
        offset += amount;
    }
    return offset == size && deadline.left();
}

bool same_user_server(HANDLE pipe, const manager::UserSessionIdentity &identity) {
    ULONG pid = 0;
    DWORD session = MAXDWORD;
    if (!GetNamedPipeServerProcessId(pipe, &pid) || !ProcessIdToSessionId(pid, &session) ||
        session != identity.session_id) return false;
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    HANDLE raw = nullptr;
    if (!process.get() || !OpenProcessToken(process.get(), TOKEN_QUERY, &raw)) return false;
    Handle token(raw);
    DWORD size = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    if (!size) return false;
    std::vector<uint8_t> user(size);
    return GetTokenInformation(token.get(), TokenUser, user.data(), size, &size) &&
        EqualSid(reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid,
                 const_cast<uint8_t *>(identity.user_sid.data()));
}

bool bootstrap(const ClientOptions &options) {
    if (!options.allow_bootstrap || !options.test_namespace_suffix.empty() || options.product_directory.empty())
        return false;
    const std::wstring executable = options.product_directory + L"\\plyfs-manager.exe";
    std::wstring command = L"\"" + executable + L"\" --console";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
                         CREATE_NO_WINDOW, nullptr, options.product_directory.c_str(), &startup, &process))
        return false;
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
}

class Connection {
    Handle pipe_;
public:
    bool protocol_error = false;
    bool connect(const ClientOptions &options, const manager::UserSessionIdentity &identity,
                  const Deadline &deadline, bool may_start) {
        const std::wstring name = manager::manager_pipe_name_for(identity, options.test_namespace_suffix);
        bool tried_start = false;
        while (deadline.left()) {
            HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
            if (pipe != INVALID_HANDLE_VALUE) {
                pipe_.reset(pipe);
                DWORD mode = PIPE_READMODE_BYTE;
                return SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr) && same_user_server(pipe, identity);
            }
            DWORD error = GetLastError();
            if (error != ERROR_PIPE_BUSY && error != ERROR_FILE_NOT_FOUND) return false;
            if (error == ERROR_FILE_NOT_FOUND && may_start && !tried_start) {
                tried_start = true;
                if (!bootstrap(options)) return false;
            }
            Sleep(std::min<DWORD>(10, deadline.left()));
        }
        return false;
    }

    bool exchange(uint32_t type, const void *payload, size_t size, const Deadline &deadline,
                   fastfs_ipc_frame_header *response, std::vector<uint8_t> *body,
                   const fastfs_runtime_id *frame_id = nullptr) {
        fastfs_ipc_frame_header request;
        fastfs_ipc_frame_header_init(&request);
        request.message_type = type;
        request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
        request.payload_size = size;
        if (frame_id) request.request_id = *frame_id;
        else if (!random_id(&request.request_id)) return false;
        if (!transfer(pipe_.get(), &request, sizeof(request), true, deadline) ||
            !transfer(pipe_.get(), const_cast<void *>(payload), size, true, deadline) ||
            !transfer(pipe_.get(), response, sizeof(*response), false, deadline)) return false;
        if (response->struct_size != sizeof(*response) || response->abi_version != FASTFS_CONTRACT_ABI_VERSION ||
            response->magic != FASTFS_IPC_FRAME_MAGIC || response->header_size != sizeof(*response) ||
            response->message_type != type ||
            (response->flags & ~(FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR)) ||
            !(response->flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) ||
            !fastfs_runtime_id_equal(&request.request_id, &response->request_id) ||
            response->payload_size > FASTFS_MANAGER_MAX_PAYLOAD) {
            protocol_error = true;
            return false;
        }
        body->resize(static_cast<size_t>(response->payload_size));
        return transfer(pipe_.get(), body->data(), body->size(), false, deadline) &&
            fastfs_ipc_frame_is_valid(response, sizeof(*response) + body->size(), FASTFS_MANAGER_MAX_PAYLOAD);
    }

    bool hello(const fastfs_runtime_id &client, const Deadline &deadline) {
        fastfs_manager_hello request;
        fastfs_manager_hello_init(&request);
        request.client_kind = FASTFS_MANAGER_CLIENT_SHELL;
        request.client_instance_id = client;
        fastfs_ipc_frame_header header{};
        std::vector<uint8_t> body;
        if (!exchange(FASTFS_MANAGER_MESSAGE_HELLO, &request, sizeof(request), deadline, &header, &body)) return false;
        fastfs_manager_reply reply{};
        if (body.size() != sizeof(reply)) { protocol_error = true; return false; }
        std::memcpy(&reply, body.data(), sizeof(reply));
        if (!fastfs_manager_reply_is_valid(&reply) ||
            ((header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0) != (reply.status != FASTFS_STATUS_OK)) {
            protocol_error = true; return false;
        }
        return reply.status == FASTFS_STATUS_OK && reply.registration_valid &&
            reply.manager_state == FASTFS_MANAGER_STATE_READY;
    }
};

bool options_valid(const ClientOptions &options) {
    return options.timeout_ms > 0 && options.timeout_ms <= 1000 &&
        manager::manager_instance_namespace_suffix_is_valid(options.test_namespace_suffix);
}
} // namespace

bool submit_open(const std::wstring &source, const ClientOptions &options,
                 AcceptedMount *out, std::string *error) {
    if (out) *out = {};
    if (error) error->clear();
    if (!out || !options_valid(options)) return false;
    Deadline deadline(options.timeout_ms);
    try {
        if (source.empty() || source.size() > FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES) return false;
        int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, source.data(),
            static_cast<int>(source.size()), nullptr, 0, nullptr, nullptr);
        if (n <= 0 || n > static_cast<int>(FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES)) return false;
        std::string bytes(n, '\0');
        WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, source.data(), static_cast<int>(source.size()),
                             bytes.data(), n, nullptr, nullptr);
        fastfs_request_key key{};
        key.struct_size = sizeof(key); key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
        fastfs_runtime_id frame_id{};
        if (!random_id(&key.client_id) || !random_id(&key.request_id) || !random_id(&frame_id)) return false;
        manager::OpenMountExchange request;
        if (!manager::prepare_open_mount_exchange(key, bytes, frame_id, &request)) return false;
        manager::UserSessionIdentity identity;
        if (!manager::capture_current_user_session(&identity)) return false;
        bool manager_ready = false;
        for (int attempt = 0; attempt < 2 && deadline.left(); ++attempt) {
            Connection connection;
            if (!connection.connect(options, identity, deadline, attempt == 0) ||
                !connection.hello(key.client_id, deadline)) {
                if (connection.protocol_error) break;
                continue;
            }
            manager_ready = true;
            fastfs_ipc_frame_header response{};
            std::vector<uint8_t> body;
            if (!connection.exchange(FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, request.payload.data(),
                request.payload.size(), deadline, &response, &body, &request.header.request_id)) {
                if (connection.protocol_error) break;
                continue;
            }
            manager::OpenMountReply reply;
            if (!manager::parse_open_mount_response(request, response, body, &reply) ||
                reply.facts.status != FASTFS_STATUS_OK) break;
            out->key = reply.facts.request_key;
            out->mount_id = reply.facts.mount_id;
            out->mount_point = std::move(reply.mount_point);
            return true;
        }
        if (error) {
            if (!deadline.left()) *error = "Shell OPEN 受理超时";
            else if (manager_ready) *error = "Shell OPEN 被拒绝或响应无效";
            else *error = "PlyFS 服务或 Manager 未就绪";
        }
        return false;
    } catch (...) { }
    if (error) *error = deadline.left() ? "Shell OPEN 被拒绝或响应无效" : "Shell OPEN 受理超时";
    return false;
}

WaitResult wait_ready(const AcceptedMount &mount, const ClientOptions &options, uint32_t total_timeout_ms) {
    if (!options_valid(options) || total_timeout_ms == 0 || total_timeout_ms > 300000 ||
        !fastfs_request_key_is_valid(&mount.key) || fastfs_runtime_id_is_zero(&mount.key.client_id) ||
        fastfs_runtime_id_is_zero(&mount.key.request_id) || !fastfs_runtime_id_is_valid(&mount.mount_id) ||
        fastfs_runtime_id_is_zero(&mount.mount_id)) return WaitResult::Unavailable;
    Deadline total(total_timeout_ms);
    try {
        manager::UserSessionIdentity identity;
        if (!manager::capture_current_user_session(&identity)) return WaitResult::Unavailable;
        ClientOptions query_options = options;
        query_options.allow_bootstrap = false;
        uint64_t revision = 0;
        while (total.left()) {
            Deadline transaction(std::min<DWORD>(options.timeout_ms, total.left()));
            fastfs_ipc_frame_header header{};
            std::vector<uint8_t> body;
            {
                // 短连接轮询：离开作用域即断开连接，避免在 Sleep 退避期间长时间占用
                // Manager 单实例命名管道，阻塞并发的右键请求或 plyfs CLI 命令。
                Connection connection;
                if (!connection.connect(query_options, identity, transaction, false) ||
                    !connection.hello(mount.key.client_id, transaction))
                    return total.left() ? WaitResult::Unavailable : WaitResult::Timeout;
                fastfs_manager_operation_status_request request;
                fastfs_manager_operation_status_request_init(&request);
                request.request_key = mount.key;
                if (!connection.exchange(FASTFS_MANAGER_MESSAGE_OPERATION_STATUS, &request, sizeof(request),
                                          transaction, &header, &body))
                    return total.left() ? WaitResult::Unavailable : WaitResult::Timeout;
            }
            fastfs_manager_operation_status_reply reply{};
            if (body.size() != sizeof(reply)) return WaitResult::Unavailable;
            std::memcpy(&reply, body.data(), sizeof(reply));
            if (!fastfs_manager_operation_status_reply_is_valid(&reply) ||
                (header.flags & FASTFS_IPC_FRAME_FLAG_ERROR) || reply.status != FASTFS_STATUS_OK ||
                !fastfs_request_key_equal(&reply.request_key, &mount.key) ||
                !fastfs_runtime_id_equal(&reply.mount_id, &mount.mount_id) ||
                reply.manager_state != FASTFS_MANAGER_STATE_READY ||
                reply.current_service_epoch == 0 || reply.record_service_epoch != reply.current_service_epoch ||
                reply.journal_revision == 0 || reply.journal_revision < revision ||
                reply.terminal_state == FASTFS_OPERATION_TERMINAL_UNKNOWN ||
                reply.terminal_state == FASTFS_OPERATION_TERMINAL_STALE_EPOCH) return WaitResult::Failed;
            revision = reply.journal_revision;
            if (reply.operation_state == FASTFS_MANAGER_OPERATION_READY &&
                reply.terminal_state == FASTFS_OPERATION_TERMINAL_READY)
                return reply.registration_epoch == reply.current_service_epoch
                    ? WaitResult::Ready : WaitResult::Failed;
            // 当前 epoch 的 RECOVERY_PENDING 也可能只是 Worker 尚未完成注册。
            // summary 与 terminal 来自顺序查询，READY 边界可短暂跨快照；继续等完整证明。
            if ((reply.operation_state != FASTFS_MANAGER_OPERATION_ACCEPTED &&
                 reply.operation_state != FASTFS_MANAGER_OPERATION_IN_PROGRESS &&
                 reply.operation_state != FASTFS_MANAGER_OPERATION_RECOVERY_PENDING &&
                 reply.operation_state != FASTFS_MANAGER_OPERATION_READY) ||
                (reply.terminal_state != FASTFS_OPERATION_TERMINAL_PENDING &&
                 reply.terminal_state != FASTFS_OPERATION_TERMINAL_READY)) return WaitResult::Failed;
            Sleep(std::min<DWORD>(50, total.left()));
        }
    } catch (...) { return WaitResult::Unavailable; }
    return WaitResult::Timeout;
}
} // namespace fastfs::shell
