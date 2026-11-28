// FA06.12：终态处置（retirement）机制专项。
// 证明"占用可以被退役"：退役事实不可变、与入账记录交叉绑定、恢复后不再占用路径，
// 但历史原始请求事实仍然保留（重放 BUSY、改 payload ALREADY_EXISTS）。
// 只读隔离 fixture：无 Service/Worker/真实挂载。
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
    if (size.QuadPart < 0 || size.QuadPart > static_cast<LONGLONG>(fm::kManagerMountRetirementMaxBytes))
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
std::vector<uint8_t> mount_payload(const fastfs_request_key &request_key, const fastfs_mount_id &mount,
                                   const std::string &source, const std::string &mount_point)
{
    fastfs_manager_mount_request request; fastfs_manager_mount_request_init(&request);
    request.request_key = request_key; request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT; request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.required_capabilities = 0;
    request.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    fastfs_wire_span_init(&request.source, sizeof(request), source.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + source.size(), mount_point.size());
    std::vector<uint8_t> bytes(sizeof(request) + source.size() + mount_point.size());
    std::memcpy(bytes.data(), &request, sizeof(request));
    std::memcpy(bytes.data() + request.source.offset, source.data(), source.size());
    std::memcpy(bytes.data() + request.mount_point.offset, mount_point.data(), mount_point.size());
    return bytes;
}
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
fm::MountPointReleaseProof complete_proof()
{
    fm::MountPointReleaseProof proof;
    proof.frontend_stopped = true; proof.worker_exited = true; proof.owner_joined = true;
    proof.claim_released = true; proof.directory_retained = true;
    return proof;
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
        if (!ok && GetLastError() != ERROR_IO_PENDING) { CloseHandle(event); return false; }
        if (!ok) {
            if (WaitForSingleObject(event, 30000) == WAIT_OBJECT_0 &&
                GetOverlappedResult(pipe, &overlapped, &count, FALSE)) ok = true;
            else { CancelIoEx(pipe, &overlapped); GetOverlappedResult(pipe, &overlapped, &count, TRUE); }
        }
        CloseHandle(event);
        if (!ok || !count || count > size) return false;
        bytes += count; size -= count;
    }
    return true;
}
HANDLE connect(const std::wstring &name)
{
    const ULONGLONG deadline = GetTickCount64() + 10000;
    do {
        HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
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
    request.request_id.bytes[0] = 0x5d;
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
    const std::wstring root = build + L"\\test-work\\fa06-retirement-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    const std::wstring source = root + L"\\合成源😀";
    const std::wstring source_other = root + L"\\另一源😀";
    check("唯一 fixture 显式当前用户 owner",
          directory(root, identity) && directory(source, identity) && directory(source_other, identity));
    if (failed) return 1;

    { // P1：终态处置记录本身——不可变、同 key 不覆盖、证明必须完整、篡改被拒。
        const std::wstring runtime = root + L"\\p1-runtime";
        check("P1 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record; fastfs_mount_id mount{};
        check("P1 预留 carrier leaf", reserve(runtime, source, identity, 20, &record, &mount));
        fm::MountRequestRetirement retirement;
        retirement.request_key = key(20); retirement.mount_id = mount;
        retirement.path = record.lease.path; retirement.directory = record.lease.directory;
        retirement.disposition = fm::MountRequestTerminalDisposition::Released;
        retirement.proof = complete_proof();
        fm::MountRequestRetirement published; bool replayed = false; std::string error;
        check("P1 完整释放证明的终态处置可发布",
              fm::publish_manager_mount_retirement(p, identity, retirement, &published, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        check("P1 同一事实重放被接受",
              fm::publish_manager_mount_retirement(p, identity, retirement, &published, &replayed, &error) ==
                  FASTFS_STATUS_OK && replayed);
        auto different = retirement;
        // 同一 key、同一目录，但换一个 mount id：必须落到"同 key 不可覆盖"，而不是重放接受。
        different.mount_id = id(0x40);
        check("P1 同 key 不同事实不可覆盖",
              fm::publish_manager_mount_retirement(p, identity, different, &published, &replayed, &error) ==
                  FASTFS_STATUS_ALREADY_EXISTS);
        fm::MountRequestRetirement loaded;
        check("P1 终态处置可读回且事实一致",
              fm::load_manager_mount_retirement(p, identity, key(20), &loaded, &error) == FASTFS_STATUS_OK &&
              loaded.path == retirement.path && loaded.directory == retirement.directory &&
              loaded.disposition == fm::MountRequestTerminalDisposition::Released &&
              loaded.proof.frontend_stopped && loaded.proof.worker_exited && loaded.proof.owner_joined &&
              loaded.proof.claim_released && loaded.proof.directory_retained);
        auto incomplete = retirement;
        incomplete.request_key = key(21); incomplete.mount_id = mount;
        incomplete.proof.worker_exited = false;
        check("P1 释放证明不完整拒绝发布",
              fm::publish_manager_mount_retirement(p, identity, incomplete, &published, &replayed, &error) !=
                  FASTFS_STATUS_OK);
        const auto final = fm::manager_mount_retirement_path(p, key(20));
        const auto bytes = read_bytes(final);
        check("P1 终态处置文件非空且只有一条", !bytes.empty() && count_entries(runtime + L"\\mount-request-journal-v1") == 1);
        auto corrupt = bytes; if (!corrupt.empty()) corrupt.back() ^= 1;
        check("P1 篡改后拒绝读回", overwrite(final, corrupt) &&
              fm::load_manager_mount_retirement(p, identity, key(20), &loaded, &error) != FASTFS_STATUS_OK);
        check("P1 篡改现场保留", read_bytes(final) == corrupt);
    }

    { // P2：Host 门禁——已退役的入账记录不再恢复为占用，但历史事实仍可判定。
        const std::wstring runtime = root + L"\\p2-runtime";
        check("P2 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record, loaded; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P2 预留 carrier leaf", reserve(runtime, source, identity, 20, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(20), mount, utf8(source), utf8(record.lease.path));
        check("P2 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        fm::MountRequestRetirement retirement;
        retirement.request_key = key(20); retirement.mount_id = mount;
        retirement.path = record.lease.path; retirement.directory = record.lease.directory;
        retirement.disposition = fm::MountRequestTerminalDisposition::Released;
        retirement.proof = complete_proof();
        fm::MountRequestRetirement published;
        check("P2 终态处置无覆盖发布",
              fm::publish_manager_mount_retirement(p, identity, retirement, &published, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const auto record_path = fm::manager_mount_request_record_path(p, key(20));
        const auto retirement_path = fm::manager_mount_retirement_path(p, key(20));
        const auto record_bytes = read_bytes(record_path), retirement_bytes = read_bytes(retirement_path);
        const std::wstring suffix = unique(L"fa06ret-p2");
        const std::wstring service_pipe = L"\\\\.\\pipe\\fastfs-fa06-ret-missing-" + unique(L"svc");
        const auto changed = mount_payload(key(20), mount, utf8(source_other), utf8(record.lease.path));
        const auto cross_key = mount_payload(key(60), fastfs_runtime_id{}, utf8(source), utf8(record.lease.path));
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P2 门禁成功：退役事实交付、已退役记录不恢复为占用",
                  started && host.mount_request_retirement_count() == 1 && host.mount_request_lease_count() == 0);
            const auto decide = [&host](const fastfs_request_key &k, const std::wstring &path,
                                        const std::vector<uint8_t> &bytes) {
                return host.mount_request_authority_decision_for_test(
                    FASTFS_MANAGER_MESSAGE_MOUNT, k, path, bytes);
            };
            check("P2 已终态同 payload → BUSY（不再受理，也不当新受理）",
                  started && decide(key(20), record.lease.path, record.original_payload) == Decision::Busy);
            check("P2 已终态改 payload → ALREADY_EXISTS",
                  started && decide(key(20), record.lease.path, changed) == Decision::AlreadyExists);
            check("P2 退役后路径不再被占用 → NotCovered",
                  started && decide(key(60), record.lease.path, cross_key) == Decision::NotCovered);
            const auto replay = mount_probe(identity, suffix, record.original_payload);
            check("P2 wire：已终态同 key 返回 BUSY",
                  started && replay.exchanged && replay.reply.status == FASTFS_STATUS_BUSY);
            const auto conflict = mount_probe(identity, suffix, changed);
            check("P2 wire：已终态改 payload 返回 ALREADY_EXISTS",
                  started && conflict.exchanged && conflict.reply.status == FASTFS_STATUS_ALREADY_EXISTS);
            const auto fresh = mount_probe(identity, suffix, cross_key);
            check("P2 wire：退役路径不再触发 ALREADY_EXISTS",
                  started && fresh.exchanged && fresh.reply.status != FASTFS_STATUS_ALREADY_EXISTS);
            host.stop();
        }
        check("P2 探针零副作用：记录与终态事实字节不变",
              read_bytes(record_path) == record_bytes && read_bytes(retirement_path) == retirement_bytes);
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P2 重启后：终态事实仍交付、占用仍不恢复、判定不变",
                  started && host.mount_request_retirement_count() == 1 && host.mount_request_lease_count() == 0 &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_MOUNT, key(20), record.lease.path,
                      record.original_payload) == Decision::Busy);
            host.stop();
        }
    }

    { // P3：Host 退役写入腿——证明齐全才写终态事实；不完整证明保留占用。
        const std::wstring runtime = root + L"\\p3-runtime";
        check("P3 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord record, loaded; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P3 预留 carrier leaf", reserve(runtime, source, identity, 30, &record, &mount));
        record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
        record.original_payload = mount_payload(key(30), mount, utf8(source), utf8(record.lease.path));
        check("P3 入账记录无覆盖发布",
              fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const std::wstring suffix = unique(L"fa06ret-p3");
        const std::wstring service_pipe = L"\\\\.\\pipe\\fastfs-fa06-ret-missing-" + unique(L"svc");
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P3 起点安装 1 条占用", started && host.mount_request_lease_count() == 1 &&
                  host.mount_request_retirement_count() == 0);
            auto partial = complete_proof();
            partial.owner_joined = false;
            check("P3 证明不完整拒绝退役并保留占用",
                  started && !host.retire_mount_request(mount, key(30), partial, &error) &&
                  host.mount_request_retirement_count() == 0 &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_MOUNT, key(30), record.lease.path,
                      record.original_payload) == Decision::Replay);
            check("P3 证明完整时写出终态事实",
                  started && host.retire_mount_request(mount, key(30), complete_proof(), &error) &&
                  host.mount_request_retirement_count() == 1 &&
                  host.mount_request_authority_decision_for_test(
                      FASTFS_MANAGER_MESSAGE_MOUNT, key(30), record.lease.path,
                      record.original_payload) == Decision::Busy);
            check("P3 同 key 不得重复写终态事实",
                  !host.retire_mount_request(mount, key(30), complete_proof(), &error));
            host.stop();
        }
        check("P3 终态事实已落盘",
              !read_bytes(fm::manager_mount_retirement_path(p, key(30))).empty());
        {
            fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
            const bool started = host.start();
            check("P3 重启后占用不再恢复、终态事实仍交付",
                  started && host.mount_request_retirement_count() == 1 && host.mount_request_lease_count() == 0);
            host.stop();
        }
    }

    { // P4：终态处置没有对应入账记录——整表 fail closed，不交付部分占用。
        const std::wstring runtime = root + L"\\p4-runtime";
        check("P4 隔离 runtime 创建", directory(runtime, identity));
        Environment env(runtime);
        const auto p = paths(runtime);
        fm::ManagerMountRequestRecord orphan; fastfs_mount_id mount{}; bool replayed = false;
        std::string error;
        check("P4 预留 carrier leaf", reserve(runtime, source, identity, 40, &orphan, &mount));
        fm::MountRequestRetirement retirement;
        retirement.request_key = key(40); retirement.mount_id = mount;
        retirement.path = orphan.lease.path; retirement.directory = orphan.lease.directory;
        retirement.disposition = fm::MountRequestTerminalDisposition::Released;
        retirement.proof = complete_proof();
        fm::MountRequestRetirement published;
        check("P4 孤儿终态事实可发布",
              fm::publish_manager_mount_retirement(p, identity, retirement, &published, &replayed, &error) ==
                  FASTFS_STATUS_OK && !replayed);
        const std::wstring suffix = unique(L"fa06ret-p4");
        fm::ManagerHost host(L"\\\\.\\pipe\\fastfs-fa06-ret-missing-" + unique(L"svc"),
                             FASTFS_MANAGER_CAPABILITIES, suffix);
        check("P4 孤儿终态事实使整表门禁失败，不交付部分表",
              !host.start() && host.state() == FASTFS_MANAGER_STATE_FAILED &&
              host.mount_request_lease_count() == 0 && host.mount_request_retirement_count() == 0);
    }

    std::printf("RESULT %d passed %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
