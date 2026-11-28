// FA06.07/08：Manager Host start() 恢复门禁 + live 租约表安装。
// 只读隔离 fixture：无 Service/Worker/挂载；门禁失败必须不公开 pipe、不交付部分表。
#include "runtime/manager/manager_host.h"
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include "runtime/service/persistent_mount_catalog.h"
#include <sddl.h>
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace fm = fastfs::manager;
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
bool write_new(const std::wstring &path, const std::vector<uint8_t> &bytes, const fm::UserSessionIdentity &identity)
{
    Descriptor sd(identity, true); SECURITY_ATTRIBUTES sa{sizeof(sa), sd.value, FALSE};
    if (!sd.value) return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD count = 0;
    const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
        count == bytes.size() && FlushFileBuffers(file); CloseHandle(file); return ok;
}
bool overwrite(const std::wstring &path, const std::vector<uint8_t> &bytes)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, TRUNCATE_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD count = 0;
    const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
        count == bytes.size() && FlushFileBuffers(file); CloseHandle(file); return ok;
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
std::vector<uint8_t> legacy_payload(const fm::MountPointLeaseSnapshot &lease, const std::wstring &source)
{
    fastfs_manager_mount_request request; fastfs_manager_mount_request_init(&request);
    request.request_key = lease.request_key; request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT; request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = FASTFS_RUNTIME_CAP_PROCESS_PLAN;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
    request.persistent_mount_id = lease.mount_id;
    const auto s = utf8(source), m = utf8(lease.path);
    fastfs_wire_span_init(&request.source, sizeof(request), s.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + s.size(), m.size());
    std::vector<uint8_t> bytes(sizeof(request) + s.size() + m.size());
    std::memcpy(bytes.data(), &request, sizeof(request));
    std::memcpy(bytes.data() + request.source.offset, s.data(), s.size());
    std::memcpy(bytes.data() + request.mount_point.offset, m.data(), m.size());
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
/*
 * FA06.15：OPEN 已进入发布腿（自动根流程）。本夹具没有 Service，因此停在发布腿的
 * 前置事实检查（Service registration）——返回 typed BUSY，且**零副作用**：不预留目录、
 * 不入账、不创建 plan/Worker。
 */
bool open_without_service_is_busy(const fm::UserSessionIdentity &identity,
                                  const std::wstring &suffix,
                                  uint8_t seed, const std::wstring &source)
{
    fm::OpenMountExchange exchange;
    if (!fm::prepare_open_mount_exchange(key(seed), utf8(source), id(seed + 2), &exchange)) return false;
    HANDLE pipe = connect(fm::manager_pipe_name_for(identity, suffix));
    if (pipe == INVALID_HANDLE_VALUE) return false;
    fm::OpenMountReply reply;
    const bool exchanged = transact_open(pipe, exchange, &reply);
    CloseHandle(pipe);
    return exchanged && reply.facts.status == FASTFS_STATUS_BUSY &&
        reply.mount_point.empty() && fastfs_runtime_id_is_zero(&reply.facts.mount_id);
}
} // namespace

int main()
{
    fm::UserSessionIdentity identity;
    if (!fm::capture_current_user_session(&identity)) return 1;
    wchar_t module[32768]{}; GetModuleFileNameW(nullptr, module, 32768);
    const std::wstring image(module), build = image.substr(0, image.find_last_of(L"\\/"));
    const std::wstring root = build + L"\\test-work\\fa06-recovery-gate-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    const std::wstring source = root + L"\\合成源😀";
    check("唯一 fixture 显式当前用户 owner", directory(root, identity) && directory(source, identity));
    if (failed) return 1;

    { // P1：无 journal——门禁交付空表、安装空 registry、OPEN 仍无副作用拒绝。
        const std::wstring runtime = root + L"\\p1-runtime";
        check("P1 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const std::wstring suffix = unique(L"fa06gate-p1");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-gate-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        check("P1 无 journal：恢复门禁成功并发布 READY",
              started && host.running() && host.state() == FASTFS_MANAGER_STATE_READY);
        check("P1 空表也安装 live registry（0 条），恢复不创建 journal 目录",
              started && host.mount_request_lease_count() == 0 &&
              GetFileAttributesW((runtime + L"\\mount-request-journal-v1").c_str()) == INVALID_FILE_ATTRIBUTES);
        check("P1 门禁后 OPEN 进入发布腿，无 Service 时零副作用返回 BUSY",
              started && open_without_service_is_busy(identity, suffix, 5, source) &&
              host.mount_request_lease_count() == 0 &&
              GetFileAttributesW((runtime + L"\\mount-request-journal-v1").c_str()) ==
                  INVALID_FILE_ATTRIBUTES);
        host.stop();
        check("P1 Host 有界停止", !host.running() && host.state() == FASTFS_MANAGER_STATE_STOPPED);
    }

    { // P2：混合 MOUNT/OPEN journal——安装 2 条 Reserved、重启再交付、字节不变。
        const std::wstring runtime = root + L"\\p2-runtime";
        check("P2 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord open_record, seed_record, mount_record, loaded;
        bool replayed = false; std::string error;
        check("P2 预留 OPEN leaf", reserve(runtime, source, identity, 10, &open_record));
        check("P2 预留旧 MOUNT leaf", reserve(runtime, source, identity, 20, &seed_record));
        mount_record = seed_record;
        mount_record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        mount_record.original_payload = legacy_payload(mount_record.lease, source);
        check("P2 两种请求分别无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, open_record, &loaded, &replayed, &error) == FASTFS_STATUS_OK && !replayed &&
              fm::publish_manager_mount_request_record(p, identity, mount_record, &loaded, &replayed, &error) == FASTFS_STATUS_OK && !replayed);
        const auto open_final = fm::manager_mount_request_record_path(p, open_record.lease.request_key);
        const auto mount_final = fm::manager_mount_request_record_path(p, mount_record.lease.request_key);
        const auto open_bytes = read_bytes(open_final), mount_bytes = read_bytes(mount_final);
        const std::wstring suffix = unique(L"fa06gate-p2");
        const std::wstring service_pipe = L"\\\\.\\pipe\\fastfs-fa06-gate-missing-" + unique(L"svc");
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P2 混合 journal：门禁成功且安装 2 条 Reserved 租约",
                  started && host.mount_request_lease_count() == 2);
            check("P2 有记录时未覆盖的 OPEN 同样走发布腿（无 Service → BUSY，不占用）",
                  started && open_without_service_is_busy(identity, suffix, 7, source) &&
                  host.mount_request_lease_count() == 2);
            host.stop();
        }
        check("P2 恢复只读：final 字节与目录未被修改/删除",
              !open_bytes.empty() && !mount_bytes.empty() &&
              read_bytes(open_final) == open_bytes && read_bytes(mount_final) == mount_bytes);
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            check("P2 同一 Host 重启再次交付同一 2 条占用（记录不被消费）",
                  host.start() && host.mount_request_lease_count() == 2);
            host.stop();
        }
    }

    { // P3：损坏记录——fail closed、不公开 pipe、不安装任何租约、现场保留。
        const std::wstring runtime = root + L"\\p3-runtime";
        check("P3 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record, loaded; bool replayed = false; std::string error;
        check("P3 预留并发布", reserve(runtime, source, identity, 30, &record) &&
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) == FASTFS_STATUS_OK);
        const auto final = fm::manager_mount_request_record_path(p, record.lease.request_key);
        auto original = read_bytes(final);
        auto corrupt = original; if (!corrupt.empty()) corrupt.back() ^= 1;
        check("P3 摘要字节篡改现场", !original.empty() && overwrite(final, corrupt));
        const std::wstring suffix = unique(L"fa06gate-p3");
        const std::wstring service_pipe = L"\\\\.\\pipe\\fastfs-fa06-gate-missing-" + unique(L"svc");
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P3 损坏记录：门禁 fail closed，Host 不启动且状态 FAILED",
                  !started && !host.running() && host.state() == FASTFS_MANAGER_STATE_FAILED &&
                  host.last_platform_error() == ERROR_INVALID_DATA);
            check("P3 失败时不安装任何租约", host.mount_request_lease_count() == 0);
            check("P3 未公开 pipe：单次连接直接失败",
                  connect_once(fm::manager_pipe_name_for(identity, suffix)) == INVALID_HANDLE_VALUE);
        }
        check("P3 失败不修复/不删除：损坏现场逐字节保留", read_bytes(final) == corrupt);
        check("P3 还原原始字节", overwrite(final, original));
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            check("P3 修复后同一 namespace 重新门禁并安装 1 条",
                  host.start() && host.mount_request_lease_count() == 1);
            host.stop();
        }
    }

    { // P4：未知条目——整表 fail closed，未知项与有效记录都保留。
        const std::wstring runtime = root + L"\\p4-runtime";
        check("P4 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record, loaded; bool replayed = false; std::string error;
        check("P4 预留并发布", reserve(runtime, source, identity, 40, &record) &&
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) == FASTFS_STATUS_OK);
        const auto final = fm::manager_mount_request_record_path(p, record.lease.request_key);
        const auto record_bytes = read_bytes(final);
        const auto journal = runtime + L"\\mount-request-journal-v1";
        check("P4 只在本轮私有 journal 增加未知条目",
              !record_bytes.empty() && write_new(journal + L"\\unknown.txt", {1, 2, 3}, identity));
        const std::wstring suffix = unique(L"fa06gate-p4");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-gate-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        check("P4 未知条目使整表门禁失败，不交付部分表",
              !host.start() && host.state() == FASTFS_MANAGER_STATE_FAILED &&
              host.mount_request_lease_count() == 0);
        check("P4 未知项与有效记录都保留",
              GetFileAttributesW((journal + L"\\unknown.txt").c_str()) != INVALID_FILE_ATTRIBUTES &&
              read_bytes(final) == record_bytes);
    }

    { // P5：同路径目录替换——旧 identity 不能被接管或恢复。
        const std::wstring runtime = root + L"\\p5-runtime";
        check("P5 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord original, replacement, loaded; bool replayed = false; std::string error;
        check("P5 目录替换前发布", reserve(runtime, source, identity, 50, &original) &&
              fm::publish_manager_mount_request_record(p, identity, original, &loaded, &replayed, &error) == FASTFS_STATUS_OK);
        check("P5 仅移动精确 owned leaf，旧 identity 现场保留",
              MoveFileW(original.lease.path.c_str(), (original.lease.path + L"-retained-old").c_str()) != FALSE);
        check("P5 原路径重新分配为不同 identity",
              reserve(runtime, source, identity, 50, &replacement) &&
              !(replacement.lease.directory == original.lease.directory));
        const std::wstring suffix = unique(L"fa06gate-p5");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-gate-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        check("P5 目录 identity 不一致：门禁 fail closed，不抢占",
              !host.start() && host.state() == FASTFS_MANAGER_STATE_FAILED &&
              host.mount_request_lease_count() == 0);
        check("P5 旧目录/新目录/记录全部保留",
              GetFileAttributesW((original.lease.path + L"-retained-old").c_str()) != INVALID_FILE_ATTRIBUTES &&
              GetFileAttributesW(original.lease.path.c_str()) != INVALID_FILE_ATTRIBUTES &&
              !read_bytes(fm::manager_mount_request_record_path(p, original.lease.request_key)).empty());
    }

    { // P6：canonical partial 残留被忽略，不读内容也不删除。
        const std::wstring runtime = root + L"\\p6-runtime";
        check("P6 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record, loaded; bool replayed = false; std::string error;
        check("P6 预留并发布", reserve(runtime, source, identity, 60, &record) &&
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) == FASTFS_STATUS_OK);
        const auto partial = runtime + L"\\mount-request-journal-v1\\.partial-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        check("P6 发布前残留构造", write_new(partial, {7, 7, 7}, identity));
        const std::wstring suffix = unique(L"fa06gate-p6");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-gate-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        check("P6 canonical partial 不阻断门禁，只安装 1 条真实占用",
              started && host.mount_request_lease_count() == 1);
        check("P6 partial 残留保留", read_bytes(partial) == std::vector<uint8_t>({7, 7, 7}));
        host.stop();
    }

    std::printf("SUMMARY %d PASS / %d FAIL; fixtures retained; no Service/Worker/mount\n", passed, failed);
    return failed ? 1 : 0;
}
