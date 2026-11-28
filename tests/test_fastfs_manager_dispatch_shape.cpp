// FA06.10：MOUNT 原始请求入账形状与可 dispatch 形状对齐专项。
// 产品 `fastfsctl mount` 实际发送的是 temporary + caps=0 + readonly/ProjFS/Normal；
// 本专项证明该形状可入账/可恢复/可被 authority 门禁消费，并保持历史 PROCESS_PLAN
// 形状兼容、拒绝其它 capability。只读隔离 fixture：无 Service/Worker/真实挂载。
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
/*
 * 构造一个 MOUNT 原始请求。lifetime_mode=TEMPORARY 时 persistent_mount_id 必须为零，
 * mount id 由 key 派生——这正是产品 `fastfsctl mount` 的形状。
 */
std::vector<uint8_t> mount_payload(const fastfs_request_key &request_key, uint64_t capabilities,
                                   uint32_t lifetime_mode, const fastfs_mount_id &persistent_mount_id,
                                   const std::string &source, const std::string &mount_point)
{
    fastfs_manager_mount_request request; fastfs_manager_mount_request_init(&request);
    request.request_key = request_key; request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT; request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = capabilities;
    request.lifetime_mode = lifetime_mode;
    if (lifetime_mode == FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT) {
        request.persistent_mount_id = persistent_mount_id;
    }
    fastfs_wire_span_init(&request.source, sizeof(request), source.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + source.size(), mount_point.size());
    std::vector<uint8_t> bytes(sizeof(request) + source.size() + mount_point.size());
    std::memcpy(bytes.data(), &request, sizeof(request));
    std::memcpy(bytes.data() + request.source.offset, source.data(), source.size());
    std::memcpy(bytes.data() + request.mount_point.offset, mount_point.data(), mount_point.size());
    return bytes;
}
/* 为 key 预留 Manager 管理的 carrier leaf（product shape：mount id 由 key 派生）。 */
bool reserve(const std::wstring &runtime, const std::wstring &source,
             const fm::UserSessionIdentity &identity, uint8_t seed,
             fm::ManagerMountRequestRecord *out, fastfs_mount_id *mount)
{
    fm::MountPointLeaseRegistry registry(identity); bool replayed = false; std::string error;
    const auto request_key = key(seed);
    return fastfs::service::temporary_mount_id(request_key, mount) &&
        registry.reserve_automatic({runtime, runtime + L"\\mounts-v1", true}, *mount, request_key,
            {source}, &out->lease, &replayed, &error) == FASTFS_STATUS_OK && !replayed;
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
uint64_t g_mount_sequence = 0;
bool transact_mount(HANDLE pipe, const std::vector<uint8_t> &payload, fastfs_manager_mount_reply *reply)
{
    fastfs_ipc_frame_header request; fastfs_ipc_frame_header_init(&request);
    request.message_type = FASTFS_MANAGER_MESSAGE_MOUNT;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = payload.size();
    ++g_mount_sequence;
    request.request_id.bytes[0] = 0x5c;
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
    const std::wstring root = build + L"\\test-work\\fa06-dispatch-shape-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    const std::wstring source = root + L"\\合成源😀";
    const std::wstring source_other = root + L"\\另一源😀";
    check("唯一 fixture 显式当前用户 owner",
          directory(root, identity) && directory(source, identity) && directory(source_other, identity));
    if (failed) return 1;

    { // P1：入账形状——产品形状可入账/可恢复，历史形状兼容，其它 capability 拒绝。
        const std::wstring runtime = root + L"\\p1-runtime";
        check("P1 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record, loaded; bool replayed = false; std::string error;
        fastfs_mount_id mount{};
        check("P1 预留 carrier leaf（mount id 由 key 派生）",
              reserve(runtime, source, identity, 20, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(20), 0, FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY,
            mount, utf8(source), utf8(record.lease.path));
        check("P1 产品形状（caps=0）无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        check("P1 同记录重放按同一事实接受",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && replayed);
        fm::ManagerMountRequestRecord conflict = record;
        conflict.original_payload = mount_payload(key(20), 0, FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY,
            mount, utf8(source_other), utf8(record.lease.path));
        check("P1 同 key 改 payload 仍不可覆盖",
              fm::publish_manager_mount_request_record(p, identity, conflict, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_ALREADY_EXISTS);
        fm::ManagerMountRequestRecord recovered;
        check("P1 产品形状可恢复且原始 payload 逐字节保留",
              fm::load_manager_mount_request_record(p, identity, key(20), &recovered, &error) ==
                  FASTFS_STATUS_OK && recovered.original_payload == record.original_payload &&
                  recovered.request_kind == FASTFS_MANAGER_MESSAGE_MOUNT);

        fm::ManagerMountRequestRecord legacy, legacy_loaded;
        fastfs_mount_id legacy_mount{};
        check("P1 预留第二个 carrier leaf",
              reserve(runtime, source, identity, 30, &legacy, &legacy_mount));
        legacy.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        legacy.original_payload = mount_payload(key(30), FASTFS_RUNTIME_CAP_PROCESS_PLAN,
            FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY, legacy_mount, utf8(source), utf8(legacy.lease.path));
        check("P1 历史 PROCESS_PLAN 形状仍可入账（既有 v1 记录兼容）",
              fm::publish_manager_mount_request_record(p, identity, legacy, &legacy_loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);

        fm::ManagerMountRequestRecord bypass, bypass_loaded;
        fastfs_mount_id bypass_mount{};
        check("P1 预留第三个 carrier leaf",
              reserve(runtime, source, identity, 40, &bypass, &bypass_mount));
        bypass.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        bypass.original_payload = mount_payload(key(40), FASTFS_RUNTIME_CAP_MOUNTED_BYPASS,
            FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY, bypass_mount, utf8(source), utf8(bypass.lease.path));
        check("P1 其它 capability（Mounted Bypass）拒绝入账",
              fm::publish_manager_mount_request_record(p, identity, bypass, &bypass_loaded, &replayed, &error) !=
                  FASTFS_STATUS_OK);
        fm::ManagerMountRequestRecord bypass_view, bypass_view_loaded;
        fastfs_mount_id bypass_view_mount{};
        check("P1 预留第四个 carrier leaf",
              reserve(runtime, source, identity, 50, &bypass_view, &bypass_view_mount));
        bypass_view.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        bypass_view.original_payload = mount_payload(key(50), FASTFS_RUNTIME_CAP_DIRECT_PROCESS_VIEW,
            FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY, bypass_view_mount, utf8(source),
            utf8(bypass_view.lease.path));
        check("P1 其它 capability（Direct Process View）拒绝入账",
              fm::publish_manager_mount_request_record(p, identity, bypass_view, &bypass_view_loaded,
                  &replayed, &error) != FASTFS_STATUS_OK);
        check("P1 拒绝的形状不落记录",
              count_entries(runtime + L"\\mount-request-journal-v1") == 2);
    }

    { // P2：Host 门禁与消费——产品形状可恢复安装并被 authority 门禁消费。
        const std::wstring runtime = root + L"\\p2-runtime";
        check("P2 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record, loaded; bool replayed = false; std::string error;
        fastfs_mount_id mount{};
        check("P2 预留 carrier leaf", reserve(runtime, source, identity, 20, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(20), 0, FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY,
            mount, utf8(source), utf8(record.lease.path));
        check("P2 产品形状记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const auto final = fm::manager_mount_request_record_path(p, record.lease.request_key);
        const auto original_bytes = read_bytes(final);
        const std::wstring suffix = unique(L"fa06shape-p2");
        const std::wstring service_pipe = L"\\\\.\\pipe\\fastfs-fa06-shape-missing-" + unique(L"svc");
        const auto changed = mount_payload(key(20), 0, FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY, mount,
            utf8(source_other), utf8(record.lease.path));
        const auto cross_key = mount_payload(key(60), 0, FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY,
            fastfs_runtime_id{}, utf8(source), utf8(record.lease.path));
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P2 门禁安装产品形状的 1 条占用", started && host.mount_request_lease_count() == 1);
            const auto decide = [&host](const fastfs_request_key &k, const std::wstring &path,
                                        const std::vector<uint8_t> &bytes) {
                return host.mount_request_authority_decision_for_test(
                    FASTFS_MANAGER_MESSAGE_MOUNT, k, path, bytes);
            };
            check("P2 同 key 同 payload → Replay",
                  started && decide(key(20), record.lease.path, record.original_payload) == Decision::Replay);
            check("P2 同 key payload 改变 → ALREADY_EXISTS",
                  started && decide(key(20), record.lease.path, changed) == Decision::AlreadyExists);
            check("P2 跨 key 同占用路径 → ALREADY_EXISTS",
                  started && decide(key(60), record.lease.path, cross_key) == Decision::AlreadyExists);
            check("P2 未覆盖 key/路径 → NotCovered",
                  started && decide(key(70), runtime + L"\\p2-fresh", mount_payload(key(70), 0,
                      FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY, fastfs_runtime_id{}, utf8(source),
                      utf8(runtime + L"\\p2-fresh"))) == Decision::NotCovered);
            const auto replay = mount_probe(identity, suffix, record.original_payload);
            check("P2 wire：精确回放落到既有 registration BUSY（不是冲突）",
                  started && replay.exchanged && replay.reply.status == FASTFS_STATUS_BUSY);
            const auto conflict = mount_probe(identity, suffix, changed);
            check("P2 wire：同 key 改 payload 返回 ALREADY_EXISTS",
                  started && conflict.exchanged && conflict.reply.status == FASTFS_STATUS_ALREADY_EXISTS);
            const auto path_conflict = mount_probe(identity, suffix, cross_key);
            check("P2 wire：跨 key 同占用路径返回 ALREADY_EXISTS",
                  started && path_conflict.exchanged &&
                  path_conflict.reply.status == FASTFS_STATUS_ALREADY_EXISTS);
            host.stop();
        }
        check("P2 探针零副作用：1 条占用 / 1 条记录 / 1 个 leaf / 字节不变",
              count_entries(runtime + L"\\mount-request-journal-v1") == 1 &&
              count_entries(runtime + L"\\mounts-v1") == 1 &&
              !original_bytes.empty() && read_bytes(final) == original_bytes);
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P2 重启后再次交付同一占用（记录不被消费）",
                  started && host.mount_request_lease_count() == 1 &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_MOUNT, key(20), record.lease.path,
                      record.original_payload) == Decision::Replay);
            const auto conflict = mount_probe(identity, suffix, changed);
            check("P2 重启后 wire 冲突仍为 ALREADY_EXISTS",
                  started && conflict.exchanged && conflict.reply.status == FASTFS_STATUS_ALREADY_EXISTS);
            host.stop();
        }
        check("P2 重启同样零副作用",
              count_entries(runtime + L"\\mount-request-journal-v1") == 1 &&
              count_entries(runtime + L"\\mounts-v1") == 1 &&
              read_bytes(final) == original_bytes);
    }

    std::printf("RESULT %d passed %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
