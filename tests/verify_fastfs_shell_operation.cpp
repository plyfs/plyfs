// FA07.07：显式手工观察工具，不安装、不加入 CTest、不启动 Manager。
// 唯一写请求是 retire 的双重确认 UNMOUNT；所有 journal 接口均为 load。
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstring>
#include <iostream>
#include <map>
#include <stdexcept>

namespace fm = fastfs::manager;
namespace {
struct Handle {
    HANDLE value;
    explicit Handle(HANDLE v = INVALID_HANDLE_VALUE) : value(v) {}
    ~Handle() { if (valid()) CloseHandle(value); }
    bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
};
void require(bool ok, const std::string &message) {
    if (!ok) throw std::runtime_error(message);
}
std::string utf8(const std::wstring &text) {
    if (text.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    require(n > 0, "无效 Unicode 文本");
    std::string out(n, '\0');
    require(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), out.data(), n, nullptr, nullptr) == n, "UTF-8 转换失败");
    return out;
}
std::string quoted(const std::string &text) {
    static const char digits[] = "0123456789abcdef";
    std::string out = "\"";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if (c < 32) { out += "\\u00"; out += digits[c >> 4]; out += digits[c & 15]; }
        else out += c;
    }
    return out + '"';
}
std::wstring hex(const fastfs_runtime_id &id) {
    static const wchar_t digits[] = L"0123456789abcdef";
    std::wstring out;
    for (auto b : id.bytes) { out += digits[b >> 4]; out += digits[b & 15]; }
    return out;
}
bool parse_id(const std::wstring &text, fastfs_runtime_id *out) {
    fastfs_runtime_id_init(out);
    if (text.size() != 32) return false;
    for (size_t i = 0; i < 32; ++i) {
        const auto c = text[i];
        const int digit = c >= L'0' && c <= L'9' ? c - L'0' : c >= L'a' && c <= L'f' ? c - L'a' + 10 : -1;
        if (digit < 0) return false;
        out->bytes[i / 2] |= static_cast<uint8_t>(digit << (i % 2 ? 0 : 4));
    }
    return !fastfs_runtime_id_is_zero(out);
}
bool same_path(const std::wstring &a, const std::wstring &b) {
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
        static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
bool same_key(const fastfs_request_key &a, const fastfs_request_key &b) {
    return fastfs_runtime_id_equal(&a.client_id, &b.client_id) &&
        fastfs_runtime_id_equal(&a.request_id, &b.request_id);
}
struct Deadline {
    ULONGLONG end = GetTickCount64() + 20000;
    DWORD left() const {
        const auto now = GetTickCount64();
        return now >= end ? 0 : static_cast<DWORD>(end - now);
    }
};
// 与 Shell client 一样使用有界 overlapped I/O；取消后回收栈上的 OVERLAPPED。
bool transfer(HANDLE pipe, void *data, size_t size, bool write, const Deadline &deadline) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event.valid()) return false;
    size_t offset = 0;
    while (offset < size && deadline.left()) {
        ResetEvent(event.value);
        OVERLAPPED op{}; op.hEvent = event.value;
        DWORD amount = 0;
        auto *part = static_cast<uint8_t *>(data) + offset;
        const DWORD count = static_cast<DWORD>(size - offset);
        const BOOL ok = write ? WriteFile(pipe, part, count, &amount, &op)
                              : ReadFile(pipe, part, count, &amount, &op);
        if (!ok) {
            if (GetLastError() != ERROR_IO_PENDING) return false;
            if (WaitForSingleObject(event.value, deadline.left()) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &op);
                GetOverlappedResult(pipe, &op, &amount, TRUE);
                return false;
            }
            if (!GetOverlappedResult(pipe, &op, &amount, FALSE)) return false;
        }
        if (!amount) return false;
        offset += amount;
    }
    return offset == size && deadline.left();
}
bool same_user_server(HANDLE pipe, const fm::UserSessionIdentity &identity) {
    ULONG pid = 0; DWORD session = MAXDWORD;
    if (!GetNamedPipeServerProcessId(pipe, &pid) || !ProcessIdToSessionId(pid, &session) ||
        session != identity.session_id) return false;
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    HANDLE raw = nullptr;
    if (!process.valid() || !OpenProcessToken(process.value, TOKEN_QUERY, &raw)) return false;
    Handle token(raw);
    DWORD size = 0;
    GetTokenInformation(token.value, TokenUser, nullptr, 0, &size);
    if (!size) return false;
    std::vector<uint8_t> user(size);
    return GetTokenInformation(token.value, TokenUser, user.data(), size, &size) &&
        EqualSid(reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid,
            const_cast<uint8_t *>(identity.user_sid.data()));
}
class Connection {
    Handle pipe_;
    Deadline deadline_;
public:
    Connection(const fm::UserSessionIdentity &identity, const std::wstring &suffix,
               const fastfs_runtime_id &client) {
        // 串行 listener 在断开后会重建 pipe；只重试此间隙，不 bootstrap Manager。
        const auto name = fm::manager_pipe_name_for(identity, suffix);
        const auto connect_end = GetTickCount64() + 2000;
        DWORD last_error = ERROR_SUCCESS;
        do {
            pipe_.value = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
            if (pipe_.valid()) break;
            last_error = GetLastError();
            if (last_error != ERROR_PIPE_BUSY && last_error != ERROR_FILE_NOT_FOUND) break;
            Sleep(10);
        } while (GetTickCount64() < connect_end && deadline_.left());
        require(pipe_.valid(), "Manager pipe 不可用（不自动启动）；Win32=" + std::to_string(last_error));
        DWORD mode = PIPE_READMODE_BYTE;
        require(SetNamedPipeHandleState(pipe_.value, &mode, nullptr, nullptr) &&
            same_user_server(pipe_.value, identity), "Manager pipe SID/session 不匹配");
        fastfs_manager_hello hello;
        fastfs_manager_hello_init(&hello);
        hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
        hello.client_instance_id = client;
        const auto reply = exchange<fastfs_manager_reply>(FASTFS_MANAGER_MESSAGE_HELLO, hello);
        require(fastfs_manager_reply_is_valid(&reply) && reply.status == FASTFS_STATUS_OK &&
            reply.manager_state == FASTFS_MANAGER_STATE_READY && reply.registration_valid,
            "Manager HELLO 未达到当前注册 READY");
    }
    template<class Reply, class Request>
    Reply exchange(uint32_t type, const Request &payload) {
        fastfs_ipc_frame_header request;
        fastfs_ipc_frame_header_init(&request);
        request.message_type = type; request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
        request.payload_size = sizeof(payload);
        require(BCryptGenRandom(nullptr, request.request_id.bytes, 16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 && !fastfs_runtime_id_is_zero(&request.request_id), "随机 frame ID 失败");
        fastfs_ipc_frame_header response{};
        require(transfer(pipe_.value, &request, sizeof(request), true, deadline_) &&
            transfer(pipe_.value, const_cast<Request *>(&payload), sizeof(payload), true, deadline_) &&
            transfer(pipe_.value, &response, sizeof(response), false, deadline_), "IPC 超时或连接中断");
        require(fastfs_ipc_frame_is_valid(&response, sizeof(response) + sizeof(Reply), FASTFS_MANAGER_MAX_PAYLOAD) &&
            response.payload_size == sizeof(Reply) && response.message_type == type &&
            (response.flags & FASTFS_IPC_FRAME_FLAG_RESPONSE) &&
            !(response.flags & ~(FASTFS_IPC_FRAME_FLAG_RESPONSE | FASTFS_IPC_FRAME_FLAG_ERROR)) &&
            fastfs_runtime_id_equal(&request.request_id, &response.request_id), "IPC frame 类型/长度/关联错误");
        Reply reply{};
        require(transfer(pipe_.value, &reply, sizeof(reply), false, deadline_), "IPC body 超时或中断");
        require(((response.flags & FASTFS_IPC_FRAME_FLAG_ERROR) != 0) == (reply.status != FASTFS_STATUS_OK),
            "IPC error flag 不一致");
        return reply;
    }
};
struct Context {
    fm::UserSessionIdentity identity;
    fm::ManagerRuntimePaths runtime;
    fm::ManagerMountRootPaths mounts;
    std::wstring suffix;
    explicit Context(const std::wstring &ns) : suffix(ns) {
        std::string error;
        require(fm::manager_instance_namespace_suffix_is_valid(suffix), "namespace 非法");
        require(fm::capture_current_user_session(&identity), "不能捕获当前 SID/session");
        require(fm::resolve_manager_runtime_paths(&runtime, &error), error);
        require(fm::resolve_manager_mount_root(&mounts, &error) == FASTFS_STATUS_OK, error);
        require(mounts.isolated == !suffix.empty(), "测试 namespace 与显式 runtime root 必须同时提供；默认模式禁止根覆盖");
        require(same_path(runtime.root, mounts.anchor + (mounts.isolated ? L"" : L"\\PlyFS\\runtime")),
            "LOCALAPPDATA runtime 与 Known Folder 不一致");
    }
};
void preflight(const Context &ctx) {
    const auto journal = ctx.runtime.root + L"\\mount-request-journal-v1";
    const DWORD attrs = GetFileAttributesW(journal.c_str());
    std::vector<std::wstring> names;
    size_t total = 0;
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        require((attrs & FILE_ATTRIBUTE_DIRECTORY) && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT), "journal 根不是普通目录");
        WIN32_FIND_DATAW entry{};
        HANDLE find = FindFirstFileW((journal + L"\\*").c_str(), &entry);
        require(find != INVALID_HANDLE_VALUE, "journal 无法枚举");
        DWORD error = ERROR_SUCCESS;
        do {
            const std::wstring name(entry.cFileName);
            if (name == L"." || name == L"..") continue;
            if (++total > 2048) { error = ERROR_TOO_MANY_NAMES; break; }
            fastfs_runtime_id client{}, request{};
            if (!(entry.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
                name.size() == 71 && name[32] == L'-' && name.substr(65) == L".fmreq" &&
                parse_id(name.substr(0, 32), &client) && parse_id(name.substr(33, 32), &request)) names.push_back(name);
        } while (FindNextFileW(find, &entry));
        if (!error) error = GetLastError();
        FindClose(find);
        require(error == ERROR_NO_MORE_FILES, "journal 枚举失败或超过 2048 项");
    } else {
        const DWORD code = GetLastError();
        require(code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND, "journal 属性查询失败");
    }
    std::sort(names.begin(), names.end());
    std::cout << "{\"ok\":true,\"mode\":\"preflight\",\"sid\":" << quoted(utf8(ctx.identity.user_sid_text))
        << ",\"session\":" << ctx.identity.session_id << ",\"runtime\":" << quoted(utf8(ctx.runtime.root))
        << ",\"mount_root\":" << quoted(utf8(ctx.mounts.mount_root))
        << ",\"journal_exists\":" << (attrs != INVALID_FILE_ATTRIBUTES ? "true" : "false")
        << ",\"journal_entries\":" << total << ",\"request_files\":[";
    for (size_t i = 0; i < names.size(); ++i) std::cout << (i ? "," : "") << quoted(utf8(names[i]));
    std::cout << "]}\n";
}
struct BoundRecord {
    fm::ManagerMountRequestRecord record;
    fm::MountRequestAcceptance acceptance;
    fm::MountRequestRetirement retirement;
    bool acceptance_present = false, accepted = false, retired = false;
    BoundRecord(const Context &ctx, const fastfs_request_key &key, const std::wstring &source) {
        std::string error;
        require(fm::load_manager_mount_request_record(ctx.runtime, ctx.identity, key, &record, &error) == FASTFS_STATUS_OK, error);
        fm::OpenMountRequest request;
        require(record.request_kind == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT &&
            fm::decode_open_mount_request(record.original_payload, &request) && same_key(key, request.key) &&
            request.source == utf8(source), "OPEN 原始 source/key 不匹配");
        require(same_path(record.lease.path, ctx.mounts.mount_root + L"\\" + hex(record.lease.mount_id)),
            "OPEN mount 不在当前默认根的指定叶子");
        fm::ManagerMountDirectoryProbe probe;
        require(fm::probe_manager_mount_directory(record.lease.path, &probe, &error), error);
        require(probe.directory == record.lease.directory && same_path(probe.final_path, record.lease.path), "mount 目录身份/最终路径变化");
        auto status = fm::load_manager_mount_acceptance(ctx.runtime, ctx.identity, key, &acceptance, &error);
        require(status == FASTFS_STATUS_OK || status == FASTFS_STATUS_NOT_FOUND, error);
        if (status == FASTFS_STATUS_OK) {
            require(matches(acceptance), "受理记录与 OPEN 身份不匹配");
            acceptance_present = true;
            accepted = acceptance.disposition == fm::MountRequestAcceptanceDisposition::Accepted;
        }
        status = fm::load_manager_mount_retirement(ctx.runtime, ctx.identity, key, &retirement, &error);
        require(status == FASTFS_STATUS_OK || status == FASTFS_STATUS_NOT_FOUND, error);
        if (status == FASTFS_STATUS_OK) {
            require(matches(retirement), "退役记录与 OPEN 身份不匹配");
            retired = retirement.proof.frontend_stopped && retirement.proof.worker_exited &&
                retirement.proof.owner_joined && retirement.proof.claim_released && retirement.proof.directory_retained;
            require(retired && retirement.disposition == fm::MountRequestTerminalDisposition::Released, "退役证明不完整");
        }
    }
    template<class T> bool matches(const T &fact) const {
        return same_key(fact.request_key, record.lease.request_key) &&
            fastfs_runtime_id_equal(&fact.mount_id, &record.lease.mount_id) &&
            same_path(fact.path, record.lease.path) && fact.directory == record.lease.directory;
    }
};
fastfs_manager_operation_status_reply read_operation(const Context &ctx, const BoundRecord &bound) {
    const auto &lease = bound.record.lease;
    Connection pipe(ctx.identity, ctx.suffix, lease.request_key.client_id);
    fastfs_manager_operation_status_request request;
    fastfs_manager_operation_status_request_init(&request); request.request_key = lease.request_key;
    const auto operation = pipe.exchange<fastfs_manager_operation_status_reply>(FASTFS_MANAGER_MESSAGE_OPERATION_STATUS, request);
    require(fastfs_manager_operation_status_reply_is_valid(&operation) && operation.status == FASTFS_STATUS_OK &&
        same_key(operation.request_key, lease.request_key) && fastfs_runtime_id_equal(&operation.mount_id, &lease.mount_id),
        "OPERATION_STATUS 不可用；valid=" + std::to_string(fastfs_manager_operation_status_reply_is_valid(&operation)) +
        ", status=" + std::to_string(operation.status) + ", key_match=" +
        std::to_string(same_key(operation.request_key, lease.request_key)) + ", mount_match=" +
        std::to_string(fastfs_runtime_id_equal(&operation.mount_id, &lease.mount_id)));
    require(!bound.accepted || operation.journal_revision >= bound.acceptance.accepted_revision, "journal revision 小于受理基线");
    return operation;
}
} // namespace

int wmain(int argc, wchar_t **argv) try {
    require(argc >= 2, "用法: preflight | inspect/status/retire --client <hex> --request <hex> --source <绝对路径> [--confirm-mount <hex>] [--namespace <测试后缀>]");
    const std::wstring mode(argv[1]);
    require(mode == L"preflight" || mode == L"inspect" || mode == L"status" || mode == L"retire", "未知模式");
    std::map<std::wstring, std::wstring> options;
    for (int i = 2; i < argc; i += 2) {
        const std::wstring name(argv[i]);
        require(i + 1 < argc && (name == L"--client" || name == L"--request" || name == L"--source" ||
            name == L"--namespace" || name == L"--confirm-mount") &&
            options.emplace(name, argv[i + 1]).second, "参数缺失、重复或未知");
    }
    Context ctx(options[L"--namespace"]);
    if (mode == L"preflight") {
        require(!options.count(L"--client") && !options.count(L"--request") && !options.count(L"--source") &&
            !options.count(L"--confirm-mount"), "preflight 只接受 namespace");
        preflight(ctx); return 0;
    }
    fastfs_request_key key{};
    key.struct_size = sizeof(key); key.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    require(parse_id(options[L"--client"], &key.client_id) && parse_id(options[L"--request"], &key.request_id) &&
        !options[L"--source"].empty(), "key 必须是非零小写 32 位 hex，且必须提供 source");
    BoundRecord bound(ctx, key, options[L"--source"]);
    const auto &lease = bound.record.lease;
    fastfs_runtime_id confirmed{};
    if (mode == L"retire") require(parse_id(options[L"--confirm-mount"], &confirmed) &&
        fastfs_runtime_id_equal(&confirmed, &lease.mount_id), "retire 必须额外明确确认同一个 mount_id");
    else require(!options.count(L"--confirm-mount"), "只有 retire 接受 confirm-mount");
    std::string extra;
    fastfs_manager_mount_control_request control;
    fastfs_manager_mount_control_request_init(&control);
    control.request_key = key; control.mount_id = lease.mount_id;
    if (mode == L"status") {
        const auto operation = read_operation(ctx, bound);
        fastfs_manager_mount_status_reply status{};
        {
            Connection pipe(ctx.identity, ctx.suffix, key.client_id);
            status = pipe.exchange<fastfs_manager_mount_status_reply>(FASTFS_MANAGER_MESSAGE_STATUS, control);
        }
        require(fastfs_manager_mount_status_reply_is_valid(&status) && status.status == FASTFS_STATUS_OK &&
            same_key(status.request_key, key) && status.record.mount_id_valid &&
            fastfs_runtime_id_equal(&status.record.mount_id, &lease.mount_id), "STATUS 无效或 key/mount 不匹配");
        extra = ",\"operation_state\":" + std::to_string(operation.operation_state) +
            ",\"terminal_state\":" + std::to_string(operation.terminal_state) +
            ",\"journal_revision\":" + std::to_string(operation.journal_revision) +
            ",\"target_revision\":" + std::to_string(operation.target_revision) +
            ",\"record_service_epoch\":" + std::to_string(operation.record_service_epoch) +
            ",\"current_service_epoch\":" + std::to_string(operation.current_service_epoch) +
            ",\"registration_epoch\":" + std::to_string(operation.registration_epoch) +
            ",\"worker_observation\":" + std::to_string(operation.worker_observation) +
            ",\"owner_released\":" + std::to_string(operation.owner_released) +
            ",\"claim_released\":" + std::to_string(operation.claim_released) +
            ",\"mount_state\":" + std::to_string(status.record.mount_state) +
            ",\"worker_identity_available\":" + (status.record.process_id && status.record.process_creation_time ? "true" : "false") +
            ",\"manager_worker_pid\":" + std::to_string(status.record.process_id) +
            ",\"manager_worker_creation_time\":" + std::to_string(status.record.process_creation_time);
    } else if (mode == L"retire" && !bound.retired) {
        // Manager 的 Service REMOVE wire 按 key 定位，必须在写请求前独立核对其 live mount。
        const auto operation = read_operation(ctx, bound);
        require(operation.current_service_epoch && operation.record_service_epoch == operation.current_service_epoch &&
            operation.terminal_state != FASTFS_OPERATION_TERMINAL_UNKNOWN &&
            operation.terminal_state != FASTFS_OPERATION_TERMINAL_STALE_EPOCH, "退役前 operation 权威不可用或属于旧 epoch；保留现场");
        Connection pipe(ctx.identity, ctx.suffix, key.client_id);
        const auto reply = pipe.exchange<fastfs_manager_mount_reply>(FASTFS_MANAGER_MESSAGE_UNMOUNT, control);
        require(fastfs_manager_mount_reply_is_valid(&reply) && reply.status == FASTFS_STATUS_OK &&
            same_key(reply.request_key, key) && fastfs_runtime_id_equal(&reply.mount_id, &lease.mount_id), "UNMOUNT 未确认指定 key/mount；保留现场");
        extra = ",\"result\":\"unmount_request_accepted\",\"journal_observed\":\"before_unmount_request\",\"mount_state\":" +
            std::to_string(reply.mount_state);
    } else if (mode == L"retire") {
        extra = ",\"result\":\"already_retired_with_full_proof\"";
    }
    // ok 只表示本次读取/请求有效；退役必须另查 REMOVED + 原 Worker HANDLE 退出 + 全部释放证明。
    std::cout << "{\"ok\":true,\"mode\":" << quoted(utf8(mode)) << ",\"client\":" << quoted(utf8(hex(key.client_id)))
        << ",\"request\":" << quoted(utf8(hex(key.request_id))) << ",\"mount\":" << quoted(utf8(hex(lease.mount_id)))
        << ",\"source\":" << quoted(utf8(options[L"--source"])) << ",\"mount_point\":" << quoted(utf8(lease.path))
        << ",\"volume_serial\":" << lease.directory.volume_serial << ",\"file_id\":";
    std::string file_id;
    const char digits[] = "0123456789abcdef";
    for (auto b : lease.directory.file_id) { file_id += digits[b >> 4]; file_id += digits[b & 15]; }
    std::cout << quoted(file_id) << ",\"acceptance_present\":" << (bound.acceptance_present ? "true" : "false")
        << ",\"acceptance_disposition\":" << (bound.acceptance_present ? static_cast<uint32_t>(bound.acceptance.disposition) : 0)
        << ",\"accepted\":" << (bound.accepted ? "true" : "false")
        << ",\"accepted_revision\":" << bound.acceptance.accepted_revision
        << ",\"accepted_service_epoch\":" << bound.acceptance.service_epoch
        << ",\"retired_with_full_proof\":" << (bound.retired ? "true" : "false")
        << ",\"release_proof\":{\"frontend_stopped\":" << (bound.retired && bound.retirement.proof.frontend_stopped ? "true" : "false")
        << ",\"worker_exited\":" << (bound.retired && bound.retirement.proof.worker_exited ? "true" : "false")
        << ",\"owner_joined\":" << (bound.retired && bound.retirement.proof.owner_joined ? "true" : "false")
        << ",\"claim_released\":" << (bound.retired && bound.retirement.proof.claim_released ? "true" : "false")
        << ",\"directory_retained\":" << (bound.retired && bound.retirement.proof.directory_retained ? "true" : "false")
        << "}" << extra << "}\n";
    return 0;
} catch (const std::exception &error) {
    std::cout << "{\"ok\":false,\"error\":" << quoted(error.what()) << "}\n";
    return 1;
}
