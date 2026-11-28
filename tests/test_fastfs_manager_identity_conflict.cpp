// FA06.13：占用目录的 identity 级冲突探测专项。
// §4.2 要求"不同 key 命中同一已占用 path/identity 返回 ALREADY_EXISTS"。此前门禁只比对
// 规范化路径**文本**，同一目录经别名（链接/其它路径形式）命中时看不到冲突。
// 本专项证明：只读 identity 探测把别名命中识别为占用冲突，且不产生任何副作用。
#include "runtime/manager/manager_host.h"
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/service/persistent_mount_catalog.h"
#include <sddl.h>
#include <winioctl.h>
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
 * Windows 没有直接的 junction API（只有 reparse IOCTL，布局细节易错），这里调用系统
 * mklink /J。命令行由本进程完整加引号拼装，参数是自建 fixture 的绝对路径，不含任何
 * 需要 shell 解释的内容，也不做任何删除。
 */
bool create_junction(const std::wstring &link, const std::wstring &target)
{
    const std::wstring command = L"cmd.exe /d /c mklink /J \"" + link + L"\" \"" + target + L"\"";
    std::vector<wchar_t> buffer(command.begin(), command.end());
    buffer.push_back(L'\0');
    wchar_t temp_dir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, temp_dir);
    const std::wstring log_path = std::wstring(temp_dir) + L"fa06-mklink-output.txt";
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    HANDLE log = CreateFileW(log_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &security,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    startup.wShowWindow = SW_HIDE;
    startup.hStdOutput = log;
    startup.hStdError = log;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(nullptr, buffer.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info)) {
        if (log != INVALID_HANDLE_VALUE) CloseHandle(log);
        return false;
    }
    WaitForSingleObject(info.hProcess, 30000);
    DWORD code = 1;
    GetExitCodeProcess(info.hProcess, &code);
    CloseHandle(info.hThread);
    CloseHandle(info.hProcess);
    if (log != INVALID_HANDLE_VALUE) CloseHandle(log);
    if (code != 0) {
        HANDLE read = CreateFileW(log_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (read != INVALID_HANDLE_VALUE) {
            char text[512]{}; DWORD got = 0;
            if (ReadFile(read, text, sizeof(text) - 1, &got, nullptr) && got) {
                text[got] = '\0';
                std::printf("MKLINK_OUTPUT=%s\n", text);
            }
            CloseHandle(read);
        }
    }
    return code == 0;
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
    request.request_id.bytes[0] = 0x5e;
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
    const std::wstring root = build + L"\\test-work\\fa06-identity-conflict-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    std::printf("TEST_ROOT=%ls\n", root.c_str());
    const std::wstring source = root + L"\\合成源😀";
    check("唯一 fixture 显式当前用户 owner", directory(root, identity) && directory(source, identity));
    if (failed) return 1;

    const std::wstring runtime = root + L"\\runtime";
    check("隔离 runtime 创建", directory(runtime, identity));
    Environment env(runtime);
    const auto p = paths(runtime);
    fm::ManagerMountRequestRecord record, loaded; fastfs_mount_id mount{}; bool replayed = false;
    std::string error;
    check("预留 carrier leaf", reserve(runtime, source, identity, 20, &record, &mount));
    record.request_kind = FASTFS_MANAGER_MESSAGE_MOUNT;
    record.original_payload = mount_payload(key(20), mount, utf8(source), utf8(record.lease.path));
    check("入账记录无覆盖发布",
          fm::publish_manager_mount_request_record(p, identity, record, &loaded, &replayed, &error) ==
              FASTFS_STATUS_OK && !replayed);
    const auto record_path = fm::manager_mount_request_record_path(p, key(20));
    const auto record_bytes = read_bytes(record_path);

    /* 别名：junction 指向已占用目录——路径文本不同，identity 相同。 */
    const std::wstring alias = root + L"\\alias";
    check("junction 指向已占用目录", create_junction(alias, record.lease.path));
    fm::ManagerMountDirectoryProbe probe; std::string probe_error;
    check("只读探测把别名解析到同一目录 identity",
          fm::probe_manager_mount_directory(alias, &probe, &probe_error) &&
          probe.directory == record.lease.directory);
    check("别名路径文本与占用路径文本确实不同", alias != record.lease.path);

    const std::wstring suffix = unique(L"fa06ident");
    const std::wstring service_pipe = L"\\\\.\\pipe\\fastfs-fa06-ident-missing-" + unique(L"svc");
    const auto alias_payload = mount_payload(key(60), fastfs_runtime_id{}, utf8(source), utf8(alias));
    const auto fresh_payload = mount_payload(key(70), fastfs_runtime_id{}, utf8(source),
        utf8(runtime + L"\\never-existed-mount"));
    {
        fm::ManagerHost host(service_pipe, FASTFS_MANAGER_CAPABILITIES, suffix);
        const bool started = host.start();
        check("门禁安装 1 条占用", started && host.mount_request_lease_count() == 1);
        const auto decide = [&host](const fastfs_request_key &k, const std::wstring &path,
                                    const std::vector<uint8_t> &bytes) {
            return host.mount_request_authority_decision_for_test(
                FASTFS_MANAGER_MESSAGE_MOUNT, k, path, bytes);
        };
        check("别名命中同一目录 → ALREADY_EXISTS（identity 口径）",
              started && decide(key(60), alias, alias_payload) == Decision::AlreadyExists);
        check("未覆盖且目录不存在 → NotCovered（无 identity 事实，不猜占用）",
              started && decide(key(70), runtime + L"\\never-existed-mount", fresh_payload) ==
                  Decision::NotCovered);
        check("占用路径文本命中仍是 ALREADY_EXISTS",
              started && decide(key(60), record.lease.path, alias_payload) == Decision::AlreadyExists);
        const auto alias_result = mount_probe(identity, suffix, alias_payload);
        check("wire：别名命中返回 ALREADY_EXISTS",
              alias_result.exchanged && alias_result.reply.status == FASTFS_STATUS_ALREADY_EXISTS);
        const auto fresh_result = mount_probe(identity, suffix, fresh_payload);
        check("wire：未覆盖请求仍按既有路径走（不是 ALREADY_EXISTS）",
              fresh_result.exchanged && fresh_result.reply.status != FASTFS_STATUS_ALREADY_EXISTS);
        host.stop();
    }
    check("探测零副作用：记录字节与目录结构不变",
          read_bytes(record_path) == record_bytes &&
          count_entries(runtime + L"\\mount-request-journal-v1") == 1 &&
          count_entries(runtime + L"\\mounts-v1") == 1);

    std::printf("RESULT %d passed %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
