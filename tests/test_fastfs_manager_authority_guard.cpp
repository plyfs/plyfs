// FA06.09：显式 MOUNT/OPEN 对 live lease/journal authority 的共用消费门禁专项。
// 只读隔离 fixture：无 Service/Worker/真实挂载；验证重放/冲突/identity 判定，
// 并证明判定不发布、不创建、不修复、不删除任何现场。
#include "runtime/manager/manager_host.h"
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include "runtime/service/persistent_mount_catalog.h"
#include <sddl.h>
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace fm = fastfs::manager;
using Decision = fm::ManagerMountRequestAuthorityDecision;
namespace {
int passed = 0, failed = 0;
void check(const char *label, bool ok)
{
    std::printf("%s %s (win32=%lu)\n", ok ? "PASS" : "FAIL", label, GetLastError());
    std::fflush(stdout); ok ? ++passed : ++failed;
}
fastfs_runtime_id id(uint8_t seed)
{
    fastfs_runtime_id out; fastfs_runtime_id_init(&out); out.bytes[0] = seed; return out;
}
fastfs_request_key key(uint8_t seed)
{
    fastfs_request_key out; fastfs_manager_open_key_init(&out);
    out.client_id = id(seed); out.request_id = id(seed + 1); return out;
}
fm::ManagerRuntimePaths paths(const std::wstring &root)
{
    return {root, root + L"\\sessions", root + L"\\manager.json"};
}
std::string utf8(const std::wstring &text)
{
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(size, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
    return out;
}
std::wstring unique(const wchar_t *tag)
{
    static LONG counter = 0;
    return std::wstring(tag) + L"-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" +
        std::to_wstring(InterlockedIncrement(&counter));
}
struct Environment final {
    std::wstring old; bool present;
    explicit Environment(const std::wstring &value)
    {
        wchar_t buffer[32768]{}; SetLastError(0);
        const DWORD size = GetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", buffer, 32768);
        present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
        if (size < 32768) old.assign(buffer, size);
        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", value.c_str());
    }
    ~Environment() { SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", present ? old.c_str() : nullptr); }
};
struct Descriptor final {
    PSECURITY_DESCRIPTOR value = nullptr;
    Descriptor(const fm::UserSessionIdentity &identity, bool private_file)
    {
        const auto text = L"O:" + identity.user_sid_text + L"D:P(A;" +
            std::wstring(private_file ? L"" : L"OICI") + L";FA;;;" + identity.user_sid_text + L")" +
            (private_file ? L"" : L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1, &value, nullptr);
    }
    ~Descriptor() { if (value) LocalFree(value); }
};
bool directory(const std::wstring &path, const fm::UserSessionIdentity &identity, bool private_directory = false)
{
    Descriptor sd(identity, private_directory);
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd.value, FALSE};
    return sd.value && CreateDirectoryW(path.c_str(), &sa);
}
std::vector<uint8_t> read_bytes(const std::wstring &path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{}; GetFileSizeEx(file, &size);
    if (size.QuadPart < 0 || size.QuadPart > static_cast<LONGLONG>(fm::kManagerMountRequestRecordMaxBytes))
    { CloseHandle(file); return {}; }
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart)); DWORD count = 0;
    if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size())
        bytes.clear();
    CloseHandle(file); return bytes;
}
uint32_t count_entries(const std::wstring &path)
{
    const std::wstring pattern = path + L"\\*";
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW(pattern.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return UINT32_MAX;
    uint32_t count = 0;
    do {
        const std::wstring name(data.cFileName);
        if (name != L"." && name != L"..") ++count;
    } while (FindNextFileW(find, &data) != FALSE);
    FindClose(find);
    return count;
}
std::vector<uint8_t> mount_payload(const fastfs_request_key &request_key,
                                   const fastfs_mount_id &persistent_mount_id,
                                   const std::string &source, const std::string &mount_point)
{
    fastfs_manager_mount_request request; fastfs_manager_mount_request_init(&request);
    request.request_key = request_key; request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT; request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    request.persistent_mount_id = persistent_mount_id;
    fastfs_wire_span_init(&request.source, sizeof(request), source.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + source.size(), mount_point.size());
    std::vector<uint8_t> bytes(sizeof(request) + source.size() + mount_point.size());
    std::memcpy(bytes.data(), &request, sizeof(request));
    std::memcpy(bytes.data() + request.source.offset, source.data(), source.size());
    std::memcpy(bytes.data() + request.mount_point.offset, mount_point.data(), mount_point.size());
    return bytes;
}
std::vector<uint8_t> payload_for(const fm::MountPointLeaseSnapshot &lease, const std::wstring &source)
{
    return mount_payload(lease.request_key, lease.mount_id, utf8(source), utf8(lease.path));
}
std::vector<uint8_t> open_payload_bytes(const fastfs_request_key &request_key, const std::wstring &source)
{
    std::vector<uint8_t> bytes;
    fm::encode_open_mount_request(request_key, utf8(source), &bytes);
    return bytes;
}
bool reserve(const std::wstring &runtime, const std::wstring &source,
             const fm::UserSessionIdentity &identity, uint8_t seed,
             fm::ManagerMountRequestRecord *out)
{
    fm::MountPointLeaseRegistry registry(identity); bool replayed = false; std::string error;
    out->request_kind = FASTFS_MANAGER_MESSAGE_OPEN_MOUNT;
    const auto request_key = key(seed); fastfs_mount_id mount;
    return fastfs::service::temporary_mount_id(request_key, &mount) &&
        registry.reserve_automatic({runtime, runtime + L"\\mounts-v1", true}, mount, request_key,
            {source}, &out->lease, &replayed, &error) == FASTFS_STATUS_OK && !replayed &&
        fm::encode_open_mount_request(request_key, utf8(source), &out->original_payload);
}
bool transfer(HANDLE pipe, void *data, size_t size, bool writing)
{
    auto *bytes = static_cast<uint8_t *>(data);
    while (size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (event == nullptr) return false;
        OVERLAPPED overlapped{}; overlapped.hEvent = event;
        DWORD count = 0;
        const DWORD wanted = static_cast<DWORD>(std::min<size_t>(size, MAXDWORD));
        const BOOL immediate = writing
            ? WriteFile(pipe, bytes, wanted, &count, &overlapped)
            : ReadFile(pipe, bytes, wanted, &count, &overlapped);
        bool ok = immediate != FALSE;
        if (!ok && GetLastError() != ERROR_IO_PENDING) {
            CloseHandle(event);
            return false;
        }
        if (!ok) {
            if (WaitForSingleObject(event, 30000) == WAIT_OBJECT_0 &&
                GetOverlappedResult(pipe, &overlapped, &count, FALSE)) {
                ok = true;
            } else {
                CancelIoEx(pipe, &overlapped);
                GetOverlappedResult(pipe, &overlapped, &count, TRUE);
            }
        }
        CloseHandle(event);
        if (!ok || !count || count > size) return false;
        bytes += count; size -= count;
    }
    return true;
}
HANDLE connect_once(const std::wstring &name)
{
    return CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
}
HANDLE connect(const std::wstring &name)
{
    const ULONGLONG deadline = GetTickCount64() + 10000;
    do {
        HANDLE pipe = connect_once(name);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) break;
        Sleep(25);
    } while (GetTickCount64() < deadline);
    return INVALID_HANDLE_VALUE;
}
bool transact_open(HANDLE pipe, fm::OpenMountExchange &exchange, fm::OpenMountReply *reply)
{
    fastfs_ipc_frame_header response{};
    if (!transfer(pipe, &exchange.header, sizeof(exchange.header), true) ||
        !transfer(pipe, exchange.payload.data(), exchange.payload.size(), true) ||
        !transfer(pipe, &response, sizeof(response), false) ||
        response.payload_size < sizeof(fastfs_manager_open_mount_reply) ||
        response.payload_size > sizeof(fastfs_manager_open_mount_reply) +
            FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES) return false;
    std::vector<uint8_t> payload(static_cast<size_t>(response.payload_size));
    return transfer(pipe, payload.data(), payload.size(), false) &&
        fm::parse_open_mount_response(exchange, response, payload, reply);
}
uint64_t g_mount_sequence = 0;
bool transact_mount(HANDLE pipe, const std::vector<uint8_t> &payload, fastfs_manager_mount_reply *reply)
{
    fastfs_ipc_frame_header request; fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_MANAGER_MESSAGE_MOUNT;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = payload.size();
    ++g_mount_sequence;
    request.request_id.bytes[0] = 0x5b;
    std::memcpy(request.request_id.bytes + 4, &g_mount_sequence, sizeof(g_mount_sequence));
    fastfs_ipc_frame_header response{};
    if (!transfer(pipe, &request, sizeof(request), true) ||
        !transfer(pipe, const_cast<uint8_t *>(payload.data()), payload.size(), true) ||
        !transfer(pipe, &response, sizeof(response), false) ||
        response.message_type != FASTFS_MANAGER_MESSAGE_MOUNT ||
        response.payload_size != sizeof(*reply) ||
        !fastfs_runtime_id_equal(&request.request_id, &response.request_id) ||
        !fastfs_ipc_frame_is_valid(&response, sizeof(response) + response.payload_size,
                                   FASTFS_MANAGER_MAX_PAYLOAD)) return false;
    return transfer(pipe, reply, sizeof(*reply), false);
}
struct OpenProbeResult final {
    bool exchanged = false;
    uint32_t status = UINT32_MAX;
    bool zero_facts = false;
};
OpenProbeResult open_probe(const fm::UserSessionIdentity &identity, const std::wstring &suffix,
                           const fastfs_request_key &request_key, const std::wstring &source)
{
    OpenProbeResult result;
    fm::OpenMountExchange exchange;
    if (!fm::prepare_open_mount_exchange(request_key, utf8(source), id(0x60), &exchange)) return result;
    HANDLE pipe = connect(fm::manager_pipe_name_for(identity, suffix));
    if (pipe == INVALID_HANDLE_VALUE) return result;
    fm::OpenMountReply reply;
    result.exchanged = transact_open(pipe, exchange, &reply);
    CloseHandle(pipe);
    if (result.exchanged) {
        result.status = reply.facts.status;
        result.zero_facts = fastfs_runtime_id_is_zero(&reply.facts.mount_id) &&
            reply.mount_point.empty();
    }
    return result;
}
struct MountProbeResult final {
    bool exchanged = false;
    fastfs_manager_mount_reply reply{};
};
MountProbeResult mount_probe(const fm::UserSessionIdentity &identity, const std::wstring &suffix,
                             const std::vector<uint8_t> &payload)
{
    MountProbeResult result;
    HANDLE pipe = connect(fm::manager_pipe_name_for(identity, suffix));
    if (pipe == INVALID_HANDLE_VALUE) return result;
    result.exchanged = transact_mount(pipe, payload, &result.reply);
    CloseHandle(pipe);
    return result;
}
} // namespace

int main()
{
    fm::UserSessionIdentity identity;
    if (!fm::capture_current_user_session(&identity)) return 1;
    wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768);
    const std::wstring image(module), build = image.substr(0, image.find_last_of(L"\\/"));
    const std::wstring root = build + L"\\test-work\\fa06-authority-guard-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    const std::wstring source = root + L"\\合成源😀";
    const std::wstring source_other = root + L"\\替换源😀";
    check("唯一 fixture 显式当前用户 owner",
          directory(root, identity) && directory(source, identity) && directory(source_other, identity));
    if (failed) return 1;

    { // P1：空 authority——判定不生效、不创建 journal、不产生占用。
        const std::wstring runtime = root + L"\\p1-runtime";
        check("P1 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const std::wstring suffix = unique(L"fa06guard-p1");
        const std::wstring uncovered = runtime + L"\\p1-uncovered-mount";
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-guard-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        check("P1 空表启动成功且 live registry 为 0 条",
              started && host.running() && host.mount_request_lease_count() == 0);
        const auto p1_payload = mount_payload(key(11), id(13), utf8(source), utf8(uncovered));
        check("P1 空表判定 NotCovered：不猜占用、不创建",
              started &&
              host.mount_request_authority_decision_for_test(
                  FASTFS_MANAGER_MESSAGE_MOUNT, key(11), uncovered, p1_payload) ==
                      fm::ManagerMountRequestAuthorityDecision::NotCovered &&
              host.mount_request_authority_decision_for_test(
                  FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, key(13), L"", std::vector<uint8_t>{}) ==
                      fm::ManagerMountRequestAuthorityDecision::NotCovered);
        const auto mount_result = mount_probe(identity, suffix, p1_payload);
        check("P1 空表 MOUNT 仍为既有 registration BUSY，且不落任何记录/占用",
              mount_result.exchanged && mount_result.reply.status == FASTFS_STATUS_BUSY &&
              host.mount_request_lease_count() == 0 &&
              GetFileAttributesW((runtime + L"\\mount-request-journal-v1").c_str()) ==
                  INVALID_FILE_ATTRIBUTES);
        const auto open_result = open_probe(identity, suffix, key(13), source);
        check("P1 空表 OPEN 进入发布腿，无 Service 时零副作用返回 BUSY",
              open_result.exchanged && open_result.status == FASTFS_STATUS_BUSY &&
              open_result.zero_facts && host.mount_request_lease_count() == 0);
        host.stop();
        check("P1 Host 有界停止", !host.running() && host.state() == FASTFS_MANAGER_STATE_STOPPED);
    }

    { // P2/P3：已发布 authority——消费判定 + wire 拒绝 + 零副作用 + 重启不消费。
        const std::wstring runtime = root + L"\\p2-runtime";
        check("P2 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord open_record, mount_record, loaded;
        bool replayed = false; std::string error;
        check("P2 预留 OPEN leaf", reserve(runtime, source, identity, 10, &open_record));
        check("P2 预留 MOUNT leaf", reserve(runtime, source, identity, 20, &mount_record));
        mount_record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        mount_record.original_payload = payload_for(mount_record.lease, source);
        check("P2 两种请求分别无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, open_record, &loaded, &replayed, &error) == FASTFS_STATUS_OK && !replayed &&
              fm::publish_manager_mount_request_record(p, identity, mount_record, &loaded, &replayed, &error) == FASTFS_STATUS_OK && !replayed);
        const auto open_final = fm::manager_mount_request_record_path(p, open_record.lease.request_key);
        const auto mount_final = fm::manager_mount_request_record_path(p, mount_record.lease.request_key);
        const auto open_bytes = read_bytes(open_final), mount_bytes = read_bytes(mount_final);
        const std::wstring suffix = unique(L"fa06guard-p2");
        const std::wstring service_pipe = L"\\\\.\\pipe\\fastfs-fa06-guard-missing-" + unique(L"svc");
        const std::wstring fresh_mount = runtime + L"\\p2-fresh-mount";
        const auto cross_key_conflict_payload = mount_payload(key(30), id(32), utf8(source), utf8(mount_record.lease.path));
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P2 门禁安装 2 条 Reserved 占用", started && host.mount_request_lease_count() == 2);
            const auto decide = [&host](uint32_t type, const fastfs_request_key &k,
                                        const std::wstring &path, const std::vector<uint8_t> &bytes) {
                return host.mount_request_authority_decision_for_test(type, k, path, bytes);
            };
            check("P2 同 key 同类型同 payload → Replay",
                  started && decide(FASTFS_MANAGER_MESSAGE_MOUNT, key(20), mount_record.lease.path,
                                    mount_record.original_payload) == Decision::Replay);
            check("P2 同 key payload 改变 → ALREADY_EXISTS",
                  started && decide(FASTFS_MANAGER_MESSAGE_MOUNT, key(20), mount_record.lease.path,
                                    payload_for(mount_record.lease, source_other)) == Decision::AlreadyExists);
            check("P2 不同 key 命中同一占用路径 → ALREADY_EXISTS",
                  started && decide(FASTFS_MANAGER_MESSAGE_MOUNT, key(30), mount_record.lease.path,
                                    cross_key_conflict_payload) == Decision::AlreadyExists);
            check("P2 同 key 跨类型 → ALREADY_EXISTS",
                  started && decide(FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, key(20), L"",
                                    open_payload_bytes(key(20), source)) == Decision::AlreadyExists);
            check("P2 OPEN 同 key 同 payload → Replay",
                  started && decide(FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, key(10), L"",
                                    open_record.original_payload) == Decision::Replay);
            check("P2 OPEN 同 key payload 改变 → ALREADY_EXISTS",
                  started && decide(FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, key(10), L"",
                                    open_payload_bytes(key(10), source_other)) == Decision::AlreadyExists);
            check("P2 未覆盖 key/路径 → NotCovered",
                  started && decide(FASTFS_MANAGER_MESSAGE_MOUNT, key(40), fresh_mount,
                                    mount_payload(key(40), id(42), utf8(source), utf8(fresh_mount))) == Decision::NotCovered &&
                  decide(FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, key(41), L"",
                         open_payload_bytes(key(41), source)) == Decision::NotCovered);

            const auto mount_replay = mount_probe(identity, suffix, mount_record.original_payload);
            check("P2 wire：精确回放不是冲突，落到既有 registration BUSY",
                  started && mount_replay.exchanged && mount_replay.reply.status == FASTFS_STATUS_BUSY &&
                  mount_replay.reply.mount_state == FASTFS_MOUNT_STATE_FAILED &&
                  fastfs_runtime_id_is_zero(&mount_replay.reply.mount_id));
            const auto mount_conflict = mount_probe(identity, suffix, payload_for(mount_record.lease, source_other));
            check("P2 wire：同 key payload 改变返回 ALREADY_EXISTS",
                  started && mount_conflict.exchanged && mount_conflict.reply.status == FASTFS_STATUS_ALREADY_EXISTS);
            const auto mount_path_conflict = mount_probe(identity, suffix, cross_key_conflict_payload);
            check("P2 wire：不同 key 同一占用路径返回 ALREADY_EXISTS",
                  started && mount_path_conflict.exchanged &&
                  mount_path_conflict.reply.status == FASTFS_STATUS_ALREADY_EXISTS);
            const auto mount_uncovered = mount_probe(identity, suffix,
                mount_payload(key(40), id(42), utf8(source), utf8(fresh_mount)));
            check("P2 wire：未覆盖 MOUNT 未被 authority 拦下（registration BUSY）",
                  started && mount_uncovered.exchanged && mount_uncovered.reply.status == FASTFS_STATUS_BUSY);
            const auto open_replay = open_probe(identity, suffix, key(10), source);
            check("P2 wire：OPEN 缺少受理基线时回放 BUSY 且零事实",
                  started && open_replay.exchanged && open_replay.status == FASTFS_STATUS_BUSY &&
                  open_replay.zero_facts);
            host.record_admitted_operation_for_test(key(10), 42, 7);
            const auto open_unavailable = open_probe(identity, suffix, key(10), source);
            check("P2 wire：已有受理基线但 Service 不可得仍 BUSY，保留占用",
                  started && open_unavailable.exchanged &&
                  open_unavailable.status == FASTFS_STATUS_BUSY &&
                  open_unavailable.zero_facts && host.mount_request_lease_count() == 2);
            const auto open_cross = open_probe(identity, suffix, key(20), source);
            check("P2 wire：OPEN 同 key 跨类型 → ALREADY_EXISTS",
                  started && open_cross.exchanged && open_cross.status == FASTFS_STATUS_ALREADY_EXISTS &&
                  open_cross.zero_facts);
            const auto open_changed = open_probe(identity, suffix, key(10), source_other);
            check("P2 wire：OPEN payload 改变 → ALREADY_EXISTS",
                  started && open_changed.exchanged && open_changed.status == FASTFS_STATUS_ALREADY_EXISTS &&
                  open_changed.zero_facts);
            const auto open_uncovered = open_probe(identity, suffix, key(5), source);
            check("P2 wire：未覆盖 OPEN 进入发布腿，无 Service 时零副作用返回 BUSY",
                  started && open_uncovered.exchanged && open_uncovered.status == FASTFS_STATUS_BUSY &&
                  open_uncovered.zero_facts && host.mount_request_lease_count() == 2);
            host.stop();
        }
        check("P2 全部探针零副作用：2 条占用 / 2 条记录 / 2 个 leaf / 字节不变",
              count_entries(runtime + L"\\mount-request-journal-v1") == 2 &&
              count_entries(runtime + L"\\mounts-v1") == 2 &&
              !open_bytes.empty() && !mount_bytes.empty() &&
              read_bytes(open_final) == open_bytes && read_bytes(mount_final) == mount_bytes);

        { // P3：同 runtime 重启——占用重装、判定语义不变、记录不被消费。
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P3 重启后重新交付同一 2 条占用（记录不被消费）",
                  started && host.mount_request_lease_count() == 2);
            check("P3 重启后判定不变：Replay / 冲突 / 未覆盖",
                  started &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_MOUNT, key(20), mount_record.lease.path,
                      mount_record.original_payload) == Decision::Replay &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_MOUNT, key(30), mount_record.lease.path,
                      cross_key_conflict_payload) == Decision::AlreadyExists &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, key(10), L"",
                      open_record.original_payload) == Decision::Replay &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, key(41), L"",
                      open_payload_bytes(key(41), source)) == Decision::NotCovered);
            const auto open_cross = open_probe(identity, suffix, key(20), source);
            check("P3 重启后 wire 跨类型冲突仍为 ALREADY_EXISTS",
                  started && open_cross.exchanged && open_cross.status == FASTFS_STATUS_ALREADY_EXISTS);
            const auto mount_conflict = mount_probe(identity, suffix, payload_for(mount_record.lease, source_other));
            check("P3 重启后 wire payload 冲突仍为 ALREADY_EXISTS",
                  started && mount_conflict.exchanged && mount_conflict.reply.status == FASTFS_STATUS_ALREADY_EXISTS);
            host.stop();
        }
        check("P3 重启同样零副作用",
              count_entries(runtime + L"\\mount-request-journal-v1") == 2 &&
              count_entries(runtime + L"\\mounts-v1") == 2 &&
              read_bytes(open_final) == open_bytes && read_bytes(mount_final) == mount_bytes);
    }

    { // P4：live pin——运行中占用目录不能被替换/顶替，identity 不漂移。
        const std::wstring runtime = root + L"\\p4-runtime";
        check("P4 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record, loaded; bool replayed = false; std::string error;
        check("P4 预留 MOUNT leaf", reserve(runtime, source, identity, 50, &record));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = payload_for(record.lease, source);
        check("P4 无覆盖发布 MOUNT 记录",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) == FASTFS_STATUS_OK && !replayed);
        const auto final = fm::manager_mount_request_record_path(p, record.lease.request_key);
        const auto original_bytes = read_bytes(final);
        const std::wstring suffix = unique(L"fa06guard-p4");
        const std::wstring service_pipe = L"\\\\.\\pipe\\fastfs-fa06-guard-missing-" + unique(L"svc");
        const std::wstring retained = record.lease.path + L"-retained-old";
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P4 起点占用可重验（Replay）",
                  started && host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_MOUNT, record.lease.request_key, record.lease.path,
                      record.original_payload) == Decision::Replay);
            SetLastError(ERROR_SUCCESS);
            const bool moved = MoveFileW(record.lease.path.c_str(), retained.c_str()) != FALSE;
            const DWORD move_error = GetLastError();
            check("P4 live pin：运行中移走占用目录被 share-delete pin 拒绝",
                  !moved && move_error == ERROR_SHARING_VIOLATION);
            SetLastError(ERROR_SUCCESS);
            const bool removed = RemoveDirectoryW(record.lease.path.c_str()) != FALSE;
            const DWORD remove_error = GetLastError();
            check("P4 live pin：运行中删除占用目录同样被拒绝",
                  !removed && (remove_error == ERROR_SHARING_VIOLATION ||
                               remove_error == ERROR_ACCESS_DENIED));
            check("P4 pin 后 identity 未漂移：判定仍为 Replay，占用/记录/目录都保留",
                  started &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_MOUNT, record.lease.request_key, record.lease.path,
                      record.original_payload) == Decision::Replay &&
                  host.mount_request_lease_count() == 1 &&
                  GetFileAttributesW(retained.c_str()) == INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(record.lease.path.c_str()) != INVALID_FILE_ATTRIBUTES &&
                  read_bytes(final) == original_bytes);
            host.stop();
        }
        check("P4 停止释放 pin：同一路径此刻才可被移走（证明拒绝来自 live pin）",
              MoveFileW(record.lease.path.c_str(), retained.c_str()) != FALSE &&
              GetFileAttributesW(retained.c_str()) != INVALID_FILE_ATTRIBUTES);
    }

    std::printf("RESULT %d passed %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
