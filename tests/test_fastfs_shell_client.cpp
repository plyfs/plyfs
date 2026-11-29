// FA07.02：仅使用本进程 SID/session 下的唯一测试 pipe，不访问 Service 或真实挂载目录。
#include "shell/shell_runtime.h"
#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include <atomic>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {
using fastfs::shell::AcceptedMount;
using fastfs::shell::ClientOptions;
using fastfs::shell::WaitResult;
// Release 构建也执行断言。
#define CHECK(condition) do { if (!(condition)) throw std::runtime_error( \
    "line " + std::to_string(__LINE__) + ": " #condition); } while (false)

class Handle final {
    HANDLE value_;
public:
    explicit Handle(HANDLE value = INVALID_HANDLE_VALUE) : value_(value) {}
    ~Handle() { if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    HANDLE get() const { return value_; }
};

fastfs_runtime_id id(uint8_t value) {
    fastfs_runtime_id result;
    fastfs_runtime_id_init(&result);
    result.bytes[0] = value;
    return result;
}
AcceptedMount accepted() {
    AcceptedMount result;
    fastfs_manager_open_key_init(&result.key);
    result.key.client_id = id(11);
    result.key.request_id = id(12);
    result.mount_id = id(13);
    result.mount_point = "D:\\FA07-shell-fixture\\fake-mount";
    return result;
}
ClientOptions options() {
    static std::atomic<unsigned> sequence{0};
    ClientOptions result;
    result.allow_bootstrap = false;
    result.timeout_ms = 250;
    result.test_namespace_suffix = L"fa07-shell-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(++sequence);
    CHECK(!result.test_namespace_suffix.empty());
    CHECK(fastfs::manager::manager_instance_namespace_suffix_is_valid(result.test_namespace_suffix));
    return result;
}
enum class Scenario {
    Starting, Retry, WrongType, WrongId, Oversize, Truncated, BadSchema,
    Stalled, Busy, Ready, Failed, PendingReady, BadEpoch, BadRegistration,
    RevisionRollback, PendingForever, Unknown, Removed, WrongKey, WrongMount,
    RecoveryReady, RecoveryForever, SummaryAhead, ProjectionAhead
};

class FakeManager final {
    Handle stop_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    HANDLE pipe_ = INVALID_HANDLE_VALUE, busy_ = INVALID_HANDLE_VALUE;
    Scenario scenario_;
    std::thread thread_;
    fastfs_runtime_id first_frame_id_{}, hello_client_{};
    // stop/event 二选一；取消完成后才销毁 OVERLAPPED 与缓冲区。
    bool complete(OVERLAPPED *operation, DWORD *amount) {
        HANDLE waits[] = {stop_.get(), operation->hEvent};
        if (WaitForMultipleObjects(2, waits, FALSE, 1500) != WAIT_OBJECT_0 + 1) {
            CancelIoEx(pipe_, operation);
            GetOverlappedResult(pipe_, operation, amount, TRUE);
            return false;
        }
        return GetOverlappedResult(pipe_, operation, amount, FALSE) != FALSE;
    }
    bool transfer(void *data, size_t size, bool write) {
        auto *bytes = static_cast<uint8_t *>(data);
        Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event.get()) return false;
        size_t offset = 0;
        while (offset < size && WaitForSingleObject(stop_.get(), 0) == WAIT_TIMEOUT) {
            ResetEvent(event.get());
            OVERLAPPED operation{};
            operation.hEvent = event.get();
            DWORD amount = 0;
            BOOL ok = write ? WriteFile(pipe_, bytes + offset, static_cast<DWORD>(size - offset), &amount, &operation)
                            : ReadFile(pipe_, bytes + offset, static_cast<DWORD>(size - offset), &amount, &operation);
            if (!ok && (GetLastError() != ERROR_IO_PENDING || !complete(&operation, &amount))) return false;
            if (!amount) return false;
            offset += amount;
        }
        return offset == size;
    }
    bool connect() {
        Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event.get()) return false;
        OVERLAPPED operation{};
        operation.hEvent = event.get();
        if (ConnectNamedPipe(pipe_, &operation)) return true;
        DWORD error = GetLastError(), amount = 0;
        return error == ERROR_PIPE_CONNECTED ||
            (error == ERROR_IO_PENDING && complete(&operation, &amount));
    }
    bool read(fastfs_ipc_frame_header *header, std::vector<uint8_t> *body) {
        if (!transfer(header, sizeof(*header), false)) return false;
        if (header->payload_size > FASTFS_MANAGER_MAX_PAYLOAD ||
            header->flags != FASTFS_IPC_FRAME_FLAG_REQUEST ||
            fastfs_runtime_id_is_zero(&header->request_id)) { healthy = false; return false; }
        body->resize(static_cast<size_t>(header->payload_size));
        return transfer(body->data(), body->size(), false);
    }
    bool reply(const fastfs_ipc_frame_header &request, const void *body, size_t size, bool corrupt = false) {
        auto header = request;
        header.flags = FASTFS_IPC_FRAME_FLAG_RESPONSE;
        header.payload_size = size;
        if (corrupt && scenario_ == Scenario::WrongType) header.message_type = FASTFS_MANAGER_MESSAGE_STATUS;
        if (corrupt && scenario_ == Scenario::WrongId) header.request_id.bytes[0] ^= 0xff;
        if (corrupt && scenario_ == Scenario::Oversize) header.payload_size = FASTFS_MANAGER_MAX_PAYLOAD + 1;
        if (!transfer(&header, sizeof(header), true)) return false;
        // 头部已足以拒绝的情况不再写 body，避免与客户端立即断开产生测试竞争。
        if (corrupt && (scenario_ == Scenario::Oversize || scenario_ == Scenario::WrongType ||
                        scenario_ == Scenario::WrongId)) return true;
        if (corrupt && scenario_ == Scenario::Truncated) size /= 2;
        return transfer(const_cast<void *>(body), size, true);
    }
    bool handle_hello(const fastfs_ipc_frame_header &header, const std::vector<uint8_t> &body) {
        if (body.size() != sizeof(fastfs_manager_hello)) return false;
        fastfs_manager_hello hello;
        std::memcpy(&hello, body.data(), sizeof(hello));
        if (!fastfs_manager_hello_is_valid(&hello) || hello.client_kind != FASTFS_MANAGER_CLIENT_SHELL) return false;
        hello_client_ = hello.client_instance_id;
        ++hellos;
        if (scenario_ == Scenario::Stalled) { WaitForSingleObject(stop_.get(), 1500); return false; }
        fastfs_manager_reply response;
        fastfs_manager_reply_init(&response);
        response.manager_id = id(21);
        response.registration_valid = 1;
        response.service_epoch = 41;
        // HELLO 使用同 message_type，不能误用历史 HELLO_REPLY 常量。
        return reply(header, &response, sizeof(response));
    }
    bool handle_open(const fastfs_ipc_frame_header &header, const std::vector<uint8_t> &body) {
        ++opens;
        fastfs::manager::OpenMountRequest request;
        if (!fastfs::manager::decode_open_mount_request(body, &request) ||
            !fastfs_runtime_id_equal(&hello_client_, &request.key.client_id) ||
            request.source != "D:\\FA07-shell-fixture\\只读 sample.dwarfs") return false;
        last_key = request.key;
        if (opens == 1) { first_open = body; first_frame_id_ = header.request_id; }
        else if ((scenario_ != Scenario::Retry && scenario_ != Scenario::Truncated) || opens != 2 || first_open != body ||
                 !fastfs_runtime_id_equal(&first_frame_id_, &header.request_id)) return false;
        if (scenario_ == Scenario::Retry && opens == 1) return true;
        fastfs::manager::OpenMountReply response;
        fastfs_manager_open_mount_reply_init(&response.facts);
        response.facts.status = FASTFS_STATUS_OK;
        response.facts.manager_state = FASTFS_MANAGER_STATE_STARTING;
        response.facts.mount_state = FASTFS_MOUNT_STATE_STARTING;
        response.facts.disposition = opens == 1 ? FASTFS_MANAGER_OPEN_MOUNT_ACCEPTED_NEW : FASTFS_MANAGER_OPEN_MOUNT_REPLAYED;
        response.facts.request_key = request.key;
        response.facts.mount_id = accepted().mount_id;
        response.mount_point = accepted().mount_point;
        fastfs_wire_span_init(&response.facts.mount_point, sizeof(response.facts), response.mount_point.size());
        std::vector<uint8_t> payload;
        if (!fastfs::manager::encode_open_mount_reply(response, &payload)) return false;
        if (scenario_ == Scenario::BadSchema) payload.push_back(0);
        return reply(header, payload.data(), payload.size(), true);
    }
    bool handle_status(const fastfs_ipc_frame_header &header, const std::vector<uint8_t> &body) {
        ++statuses;
        if (body.size() != sizeof(fastfs_manager_operation_status_request)) return false;
        fastfs_manager_operation_status_request request;
        std::memcpy(&request, body.data(), sizeof(request));
        const auto mount = accepted();
        if (!fastfs_manager_operation_status_request_is_valid(&request) ||
            !fastfs_request_key_equal(&request.request_key, &mount.key) ||
            !fastfs_runtime_id_equal(&hello_client_, &mount.key.client_id)) return false;
        fastfs_manager_operation_status_reply response;
        fastfs_manager_operation_status_reply_init(&response);
        response.request_key = mount.key;
        response.mount_id = mount.mount_id;
        response.operation_state = FASTFS_MANAGER_OPERATION_READY;
        response.terminal_state = FASTFS_OPERATION_TERMINAL_READY;
        response.journal_revision = 10 + statuses;
        response.target_revision = 2; // 两个 revision 不要求相等。
        response.record_service_epoch = response.current_service_epoch = response.registration_epoch = 41;
        response.worker_observation = FASTFS_OPERATION_WORKER_EXACT_ALIVE;
        if (scenario_ == Scenario::PendingForever || scenario_ == Scenario::RevisionRollback ||
            (scenario_ == Scenario::PendingReady && statuses == 1)) {
            response.operation_state = FASTFS_MANAGER_OPERATION_IN_PROGRESS;
            response.terminal_state = FASTFS_OPERATION_TERMINAL_PENDING;
            response.registration_epoch = 0; // READY 前合法的未注册状态。
        }
        if (scenario_ == Scenario::RevisionRollback && statuses > 1) response.journal_revision = 1;
        if (scenario_ == Scenario::RecoveryForever ||
            (scenario_ == Scenario::RecoveryReady && statuses == 1)) {
            response.operation_state = FASTFS_MANAGER_OPERATION_RECOVERY_PENDING;
            response.terminal_state = FASTFS_OPERATION_TERMINAL_PENDING;
            response.registration_epoch = 0;
        }
        if (scenario_ == Scenario::SummaryAhead && statuses == 1) {
            response.terminal_state = FASTFS_OPERATION_TERMINAL_PENDING;
            response.registration_epoch = 0;
        }
        if (scenario_ == Scenario::ProjectionAhead && statuses == 1)
            response.operation_state = FASTFS_MANAGER_OPERATION_IN_PROGRESS;
        if (scenario_ == Scenario::Failed) {
            response.operation_state = FASTFS_MANAGER_OPERATION_FAILED;
            response.terminal_state = FASTFS_OPERATION_TERMINAL_FAILED;
        }
        if (scenario_ == Scenario::BadEpoch) response.record_service_epoch = 40;
        if (scenario_ == Scenario::BadRegistration) response.registration_epoch = 0;
        if (scenario_ == Scenario::Unknown) response.terminal_state = FASTFS_OPERATION_TERMINAL_UNKNOWN;
        if (scenario_ == Scenario::Removed) {
            response.operation_state = FASTFS_MANAGER_OPERATION_REMOVED;
            response.terminal_state = FASTFS_OPERATION_TERMINAL_REMOVED;
        }
        if (scenario_ == Scenario::WrongKey) response.request_key.request_id.bytes[0] ^= 1;
        if (scenario_ == Scenario::WrongMount) response.mount_id.bytes[0] ^= 1;
        return reply(header, &response, sizeof(response));
    }
    void run() noexcept {
        try {
            if (scenario_ == Scenario::Busy) { WaitForSingleObject(stop_.get(), 1500); return; }
            for (unsigned connection = 0; connection < 32; ++connection) {
                if (!connect()) return;
                for (;;) {
                    fastfs_ipc_frame_header header;
                    std::vector<uint8_t> body;
                    if (!read(&header, &body)) break;
                    bool ok = false;
                    if (header.message_type == FASTFS_MANAGER_MESSAGE_HELLO) ok = handle_hello(header, body);
                    else if (header.message_type == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT) ok = handle_open(header, body);
                    else if (header.message_type == FASTFS_MANAGER_MESSAGE_OPERATION_STATUS) ok = handle_status(header, body);
                    else { healthy = false; return; }
                    if (!ok) {
                        if (WaitForSingleObject(stop_.get(), 0) == WAIT_TIMEOUT && scenario_ != Scenario::Stalled) healthy = false;
                        break;
                    }
                    if (header.message_type == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT &&
                        ((scenario_ == Scenario::Retry && opens == 1) || scenario_ == Scenario::Truncated)) break;
                }
                // 成功响应后读取到客户端断开才 disconnect，避免丢弃尚未读取的响应。
                // 不调用 FlushFileBuffers，避免客户端退出后的同步无限等待。
                DisconnectNamedPipe(pipe_);
                if (WaitForSingleObject(stop_.get(), 0) != WAIT_TIMEOUT) return;
            }
        } catch (...) { healthy = false; }
    }
public:
    // 仅在 finish/join 后读取这些观察，避免与线程并发读取。
    bool healthy = true;
    unsigned opens = 0, statuses = 0, hellos = 0;
    std::vector<uint8_t> first_open;
    fastfs_request_key last_key{};
    FakeManager(const ClientOptions &opts, Scenario scenario) : scenario_(scenario) {
        CHECK(stop_.get() != nullptr);
        fastfs::manager::UserSessionIdentity identity;
        CHECK(fastfs::manager::capture_current_user_session(&identity));
        CHECK(!opts.test_namespace_suffix.empty());
        const auto name = fastfs::manager::manager_pipe_name_for(identity, opts.test_namespace_suffix);
        SECURITY_ATTRIBUTES attributes{};
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        DWORD error = 0;
        CHECK(fastfs::manager::build_user_security_attributes(identity, &attributes, &descriptor, &error));
        pipe_ = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
            FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE |
            PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, &attributes);
        LocalFree(descriptor);
        CHECK(pipe_ != INVALID_HANDLE_VALUE);
        if (scenario == Scenario::Busy) {
            busy_ = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
            if (busy_ == INVALID_HANDLE_VALUE) { CloseHandle(pipe_); pipe_ = INVALID_HANDLE_VALUE; CHECK(false); }
        }
        try { thread_ = std::thread([this] { run(); }); }
        catch (...) {
            if (busy_ != INVALID_HANDLE_VALUE) CloseHandle(busy_);
            CloseHandle(pipe_);
            throw;
        }
    }
    ~FakeManager() { finish(); }
    void finish() {
        if (!thread_.joinable()) return;
        SetEvent(stop_.get());
        thread_.join();
        if (busy_ != INVALID_HANDLE_VALUE) { CloseHandle(busy_); busy_ = INVALID_HANDLE_VALUE; }
        CloseHandle(pipe_);
        pipe_ = INVALID_HANDLE_VALUE;
    }
};

void submit_success(Scenario scenario, fastfs_request_key *key) {
    auto opts = options();
    FakeManager server(opts, scenario);
    AcceptedMount mount;
    std::string error;
    const auto start = GetTickCount64();
    bool result = fastfs::shell::submit_open(L"D:\\FA07-shell-fixture\\只读 sample.dwarfs", opts, &mount, &error);
    const auto elapsed = GetTickCount64() - start;
    server.finish();
    CHECK(result); CHECK(error.empty()); CHECK(elapsed <= 1000); CHECK(server.healthy);
    CHECK(server.opens == (scenario == Scenario::Retry ? 2u : 1u));
    CHECK(server.hellos == server.opens); CHECK(server.statuses == 0);
    CHECK(fastfs_request_key_equal(&mount.key, &server.last_key));
    const auto expected = accepted();
    CHECK(fastfs_runtime_id_equal(&mount.mount_id, &expected.mount_id));
    CHECK(mount.mount_point == expected.mount_point);
    CHECK(!fastfs_runtime_id_is_zero(&mount.key.client_id));
    CHECK(!fastfs_runtime_id_is_zero(&mount.key.request_id));
    CHECK(!fastfs_runtime_id_equal(&mount.key.client_id, &mount.key.request_id));
    *key = mount.key;
}
void submit_reject(Scenario scenario) {
    auto opts = options();
    FakeManager server(opts, scenario);
    auto mount = accepted();
    std::string error;
    const auto start = GetTickCount64();
    bool result = fastfs::shell::submit_open(L"D:\\FA07-shell-fixture\\只读 sample.dwarfs", opts, &mount, &error);
    const auto elapsed = GetTickCount64() - start;
    server.finish();
    CHECK(!result); CHECK(!error.empty()); CHECK(mount.mount_point.empty());
    CHECK(fastfs_runtime_id_is_zero(&mount.mount_id)); CHECK(elapsed <= 1000);
    CHECK(elapsed <= opts.timeout_ms + 150); // 抓住每次重试重置预算的错误。
    CHECK(server.healthy); CHECK(server.statuses == 0);
    if (scenario == Scenario::Busy || scenario == Scenario::Stalled) {
        CHECK(elapsed + 40 >= opts.timeout_ms);
        CHECK(server.opens == 0);
    }
    if (scenario == Scenario::WrongType || scenario == Scenario::WrongId ||
        scenario == Scenario::Oversize || scenario == Scenario::BadSchema) CHECK(server.opens == 1);
}
void wait_case(Scenario scenario, WaitResult expected, unsigned minimum_queries = 1) {
    auto opts = options();
    FakeManager server(opts, scenario);
    const auto start = GetTickCount64();
    const auto result = fastfs::shell::wait_ready(accepted(), opts, 240);
    const auto elapsed = GetTickCount64() - start;
    server.finish();
    CHECK(result == expected); CHECK(server.healthy); CHECK(server.opens == 0);
    CHECK(server.hellos >= 1 && server.hellos == server.statuses); CHECK(server.statuses >= minimum_queries); CHECK(elapsed <= 1000);
}
void helper_case(Scenario scenario, DWORD expected_exit) {
    auto opts = options();
    opts.product_directory = fastfs::shell::module_directory(nullptr);
    FakeManager server(opts, scenario);
    HANDLE child = nullptr;
    CHECK(fastfs::shell::launch_open_helper(accepted(), opts, 240, &child));
    Handle process(child);
    DWORD waited = WaitForSingleObject(process.get(), 3000);
    if (waited != WAIT_OBJECT_0) {
        // 仅终止本测试刚刚创建并持有句柄的 helper，失败时也不留下测试进程。
        TerminateProcess(process.get(), 99);
        WaitForSingleObject(process.get(), 1000);
    }
    DWORD code = MAXDWORD;
    CHECK(GetExitCodeProcess(process.get(), &code));
    server.finish();
    CHECK(waited == WAIT_OBJECT_0); CHECK(code == expected_exit); CHECK(server.healthy);
    CHECK(server.opens == 0); CHECK(server.statuses >= 1);
}
} // namespace

int main() {
    unsigned passed = 0;
    const auto run = [&passed](const char *name, auto test) {
        try { test(); ++passed; std::printf("PASS %s\n", name); }
        catch (const std::exception &error) {
            std::fprintf(stderr, "FAIL %s: %s\n", name, error.what()); throw;
        }
    };
    try {
        fastfs_request_key first{}, second{};
        run("STARTING immediately accepted / CLIENT_SHELL same-type hello", [&] { submit_success(Scenario::Starting, &first); });
        run("disconnect retries same key and exact payload once", [&] { submit_success(Scenario::Retry, &second); });
        run("independent submit generates distinct random keys", [&] {
            CHECK(!fastfs_runtime_id_equal(&first.client_id, &second.client_id));
            CHECK(!fastfs_runtime_id_equal(&first.request_id, &second.request_id));
        });
        run("wrong response type rejected", [] { submit_reject(Scenario::WrongType); });
        run("wrong response request id rejected", [] { submit_reject(Scenario::WrongId); });
        run("oversize response rejected", [] { submit_reject(Scenario::Oversize); });
        run("truncated response rejected", [] { submit_reject(Scenario::Truncated); });
        run("OPEN schema trailing byte rejected", [] { submit_reject(Scenario::BadSchema); });
        run("stalled hello shares total deadline", [] { submit_reject(Scenario::Stalled); });
        run("busy pipe shares total deadline", [] { submit_reject(Scenario::Busy); });
        run("missing isolated pipe shares total deadline", [] {
            auto opts = options(); auto mount = accepted(); std::string error;
            const auto start = GetTickCount64();
            CHECK(!fastfs::shell::submit_open(L"D:\\FA07-shell-fixture\\只读 sample.dwarfs", opts, &mount, &error));
            const auto elapsed = GetTickCount64() - start;
            CHECK(elapsed <= 1000); CHECK(elapsed <= opts.timeout_ms + 150);
            CHECK(elapsed + 40 >= opts.timeout_ms); CHECK(mount.mount_point.empty());
        });
        run("OPERATION_STATUS READY", [] { wait_case(Scenario::Ready, WaitResult::Ready); });
        run("OPERATION_STATUS FAILED", [] { wait_case(Scenario::Failed, WaitResult::Failed); });
        run("PENDING registration epoch zero then READY", [] { wait_case(Scenario::PendingReady, WaitResult::Ready, 2); });
        run("current epoch RECOVERY_PENDING then READY", [] { wait_case(Scenario::RecoveryReady, WaitResult::Ready, 2); });
        run("RECOVERY_PENDING remains bounded by total timeout", [] { wait_case(Scenario::RecoveryForever, WaitResult::Timeout, 2); });
        run("summary READY waits for terminal proof", [] { wait_case(Scenario::SummaryAhead, WaitResult::Ready, 2); });
        run("terminal READY waits for summary proof", [] { wait_case(Scenario::ProjectionAhead, WaitResult::Ready, 2); });
        run("record service epoch mismatch", [] { wait_case(Scenario::BadEpoch, WaitResult::Failed); });
        run("READY requires registration epoch", [] { wait_case(Scenario::BadRegistration, WaitResult::Failed); });
        run("journal revision rollback rejected", [] { wait_case(Scenario::RevisionRollback, WaitResult::Failed, 2); });
        run("PENDING reaches total timeout", [] { wait_case(Scenario::PendingForever, WaitResult::Timeout, 2); });
        run("unknown terminal rejected", [] { wait_case(Scenario::Unknown, WaitResult::Failed); });
        run("REMOVED cannot become READY", [] { wait_case(Scenario::Removed, WaitResult::Failed); });
        run("status key mismatch rejected", [] { wait_case(Scenario::WrongKey, WaitResult::Failed); });
        run("status mount mismatch rejected", [] { wait_case(Scenario::WrongMount, WaitResult::Failed); });
        run("real helper handoff READY exits zero without UI", [] { helper_case(Scenario::Ready, 0); });
        run("real helper waits through RECOVERY_PENDING", [] { helper_case(Scenario::RecoveryReady, 0); });
        run("real helper handoff timeout exits four", [] { helper_case(Scenario::PendingForever, 4); });
        run("real helper handoff FAILED exits five", [] { helper_case(Scenario::Failed, 5); });
    } catch (...) { return 1; }
    std::printf("%u/%u PASS\n", passed, passed);
    return 0;
}
