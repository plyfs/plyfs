/**
 * FA07.01-S0 / FA10 新基线的隔离 Service-owned readonly mount 门禁。
 * Service 子进程仅链接 test-core，无 SCM 管理入口；所有目录、pipe、
 * Manager public namespace 与 Worker runtime 均属于本轮唯一 fixture。
 * 失败现场保留；父进程 Job 只收容本测试创建的子进程。
 */
#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_mount_request_journal.h"
#include "runtime/manager/manager_open_mount_codec.h"
#include "runtime/manager/manager_service_client.h"
#include "runtime/manager/caller_mount_outbox.h"
#include "runtime/security/readonly_mount_root.h"
#include "runtime/service/service_host.h"
#include "runtime/worker/worker_session_inspector.h"
#include "runtime/worker/mount_plan_codec.h"
#include "shell/shell_runtime.h"

#include <aclapi.h>
#include <exdisp.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <iterator>
#include <string>
#include <vector>

namespace {
namespace fm = fastfs::manager;
namespace fs = fastfs::service;
namespace fw = fastfs::worker;
unsigned g_tests = 0, g_failures = 0;
void check(const char *name, bool ok)
{
    ++g_tests;
    if (!ok) ++g_failures;
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    std::fflush(stdout);
}

struct Handle final {
    HANDLE value = nullptr;
    explicit Handle(HANDLE h = nullptr) : value(h) {}
    ~Handle() { reset(); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
    void reset(HANDLE h = nullptr)
    {
        if (valid()) CloseHandle(value);
        value = h;
    }
};

std::wstring module_path()
{
    wchar_t path[32768]{};
    const DWORD size = GetModuleFileNameW(nullptr, path, std::size(path));
    return size && size < std::size(path) ? std::wstring(path, size) : L"";
}
std::wstring module_directory()
{
    const auto path = module_path();
    const auto slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"" : path.substr(0, slash);
}
std::wstring quoted(const std::wstring &value) { return L"\"" + value + L"\""; }
std::wstring environment(const wchar_t *name)
{
    wchar_t value[32768]{};
    const DWORD size = GetEnvironmentVariableW(name, value, std::size(value));
    return size && size < std::size(value) ? std::wstring(value, size) : L"";
}
bool environment_present(const wchar_t *name)
{
    SetLastError(ERROR_SUCCESS);
    return GetEnvironmentVariableW(name, nullptr, 0) != 0 ||
        GetLastError() != ERROR_ENVVAR_NOT_FOUND;
}
struct Environment final {
    const wchar_t *name;
    std::wstring old;
    bool present, changed;
    Environment(const wchar_t *key, const std::wstring &value)
        : name(key), old(environment(key)), present(environment_present(key)),
          changed(SetEnvironmentVariableW(key, value.c_str()) != FALSE) {}
    ~Environment() { SetEnvironmentVariableW(name, present ? old.c_str() : nullptr); }
};
bool make_directory(const std::wstring &path)
{
    // 每轮只新建目录；不复用未知目录或 reparse point。
    return !path.empty() && CreateDirectoryW(path.c_str(), nullptr) != FALSE;
}
bool protect_service_directory(const std::wstring &path, PSID sid,
                               bool machine_policy = false)
{
    uint8_t system[SECURITY_MAX_SID_SIZE]{}, administrators[SECURITY_MAX_SID_SIZE]{};
    DWORD system_size = sizeof(system), administrators_size = sizeof(administrators);
    if (machine_policy &&
        (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &system_size) ||
         !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators,
                             &administrators_size))) return false;
    PSID principals[] = {sid, system, administrators};
    EXPLICIT_ACCESSW entries[3]{};
    const DWORD count = machine_policy ? 3 : 1;
    for (DWORD index = 0; index != count; ++index) {
        entries[index].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[index].grfAccessMode = SET_ACCESS;
        entries[index].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[index].Trustee.ptstrName = reinterpret_cast<LPWSTR>(principals[index]);
    }
    PACL acl = nullptr;
    if (SetEntriesInAclW(count, entries, nullptr, &acl) != ERROR_SUCCESS) return false;
    const DWORD result = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),
        SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
        PROTECTED_DACL_SECURITY_INFORMATION, sid, nullptr, acl, nullptr);
    LocalFree(acl);
    return result == ERROR_SUCCESS;
}
std::string utf8(const std::wstring &value)
{
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(size > 0 ? size : 0, '\0');
    if (size > 0) WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
    return result;
}
bool write_proof(const std::wstring &path)
{
    Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr));
    constexpr char bytes[] = "FA07-POST-FA10-READONLY";
    DWORD written = 0;
    return file.valid() && WriteFile(file.value, bytes, sizeof(bytes) - 1,
        &written, nullptr) && written == sizeof(bytes) - 1 && FlushFileBuffers(file.value);
}
bool read_proof(const std::wstring &path)
{
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    char bytes[64]{};
    DWORD size = 0;
    return file.valid() && ReadFile(file.value, bytes, sizeof(bytes), &size, nullptr) &&
        std::string(bytes, size) == "FA07-POST-FA10-READONLY";
}

struct Child final {
    Handle process, thread;
    DWORD pid = 0;
    bool start(const std::wstring &image, const std::wstring &arguments, HANDLE job,
               HANDLE output = nullptr, HANDLE diagnostic = nullptr)
    {
        std::wstring text = quoted(image) + L" " + arguments;
        std::vector<wchar_t> command(text.begin(), text.end());
        command.push_back(L'\0');
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(STARTUPINFOW);
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
        Handle input;
        std::vector<uint8_t> attribute_storage;
        DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
        if (output && diagnostic) {
            // 只继承这三个 stdio HANDLE，不把 fixture 的 Job/pipe/Worker 句柄交给 CLI。
            input.reset(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                &attributes, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (!input.valid()) return false;
            SIZE_T size = 0;
            InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
            attribute_storage.resize(size);
            startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
                attribute_storage.data());
            if (!InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &size))
                return false;
            HANDLE inherited[] = {input.value, output, diagnostic};
            if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited),
                    nullptr, nullptr)) {
                DeleteProcThreadAttributeList(startup.lpAttributeList);
                return false;
            }
            startup.StartupInfo.cb = sizeof(startup);
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = input.value;
            startup.StartupInfo.hStdOutput = output;
            startup.StartupInfo.hStdError = diagnostic;
            flags |= EXTENDED_STARTUPINFO_PRESENT;
        }
        PROCESS_INFORMATION info{};
        const auto cwd = module_directory();
        const BOOL created = CreateProcessW(image.c_str(), command.data(), nullptr, nullptr,
            output && diagnostic, flags, nullptr, cwd.c_str(), &startup.StartupInfo, &info);
        if (startup.lpAttributeList) DeleteProcThreadAttributeList(startup.lpAttributeList);
        if (!created) return false;
        process.reset(info.hProcess);
        thread.reset(info.hThread);
        pid = info.dwProcessId;
        if (!AssignProcessToJobObject(job, process.value) ||
            ResumeThread(thread.value) == static_cast<DWORD>(-1)) {
            TerminateProcess(process.value, 1);
            WaitForSingleObject(process.value, 5000);
            return false;
        }
        return true;
    }
    bool wait(DWORD expected, DWORD timeout_ms = 15000)
    {
        DWORD code = ~0u;
        const bool exited = process.valid() &&
            WaitForSingleObject(process.value, timeout_ms) == WAIT_OBJECT_0 &&
            GetExitCodeProcess(process.value, &code);
        if (!exited || code != expected)
            std::printf("CHILD_EXIT pid=%lu code=%lu expected=%lu\n", pid, code, expected);
        return exited && code == expected;
    }
};

struct CliResult final {
    std::string output, diagnostic;
};
bool read_output(const std::wstring &path, std::string *output)
{
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    LARGE_INTEGER size{};
    if (!file.valid() || !GetFileSizeEx(file.value, &size) || size.QuadPart < 0 ||
        size.QuadPart > 65536) return false;
    output->resize(static_cast<size_t>(size.QuadPart));
    DWORD received = 0;
    return ReadFile(file.value, output->data(), static_cast<DWORD>(output->size()),
        &received, nullptr) && received == output->size();
}
bool run_cli(const std::wstring &root, const std::wstring &step,
             const std::wstring &arguments, HANDLE job, DWORD expected, CliResult *result,
             bool json = true, const std::wstring &image_name = L"fastfsctl.exe",
             DWORD wait_ms = 15000)
{
    const auto output_path = root + L"\\cli-" + step + (json ? L".stdout.json" : L".stdout.txt");
    const auto diagnostic_path = root + L"\\cli-" + step + L".stderr.log";
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
    Handle output(CreateFileW(output_path.c_str(), GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    Handle diagnostic(CreateFileW(diagnostic_path.c_str(), GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    Child cli;
    const bool started = output.valid() && diagnostic.valid() && cli.start(
        module_directory() + L"\\" + image_name, arguments, job, output.value, diagnostic.value);
    output.reset();
    diagnostic.reset();
    const bool exited = started && cli.wait(expected, wait_ms);
    const bool captured = read_output(output_path, &result->output) &&
        read_output(diagnostic_path, &result->diagnostic);
    std::printf("CLI step=%ls expected=%lu stdout=%s stderr=%s\n", step.c_str(), expected,
                result->output.c_str(), result->diagnostic.c_str());
    return exited && captured;
}
bool json_has(const CliResult &result, const char *field, const char *value)
{
    return result.output.find(std::string("\"") + field + "\":" + value) != std::string::npos;
}
std::string json_quote(const std::string &value)
{
    std::string out = "\"";
    for (const char ch : value) {
        if (ch == '\\' || ch == '"') out.push_back('\\');
        out.push_back(ch);
    }
    out.push_back('"');
    return out;
}
bool json_success(const CliResult &result, const char *command)
{
    const auto newline = result.output.find('\n');
    return result.diagnostic.empty() && !result.output.empty() && result.output.front() == '{' &&
        newline != std::string::npos && newline == result.output.size() - 1 &&
        json_has(result, "ok", "true") &&
        json_has(result, "command", (std::string("\"") + command + "\"").c_str());
}
bool json_mount_id(const CliResult &result, fastfs_mount_id *mount, std::wstring *text)
{
    // 只提取本程序固定字段；保存的整份 JSON 另由验收脚本解析校验。
    const std::string prefix = "\"mount_id\":\"";
    const auto at = result.output.find(prefix);
    if (at == std::string::npos) return false;
    const auto start = at + prefix.size();
    if (result.output.size() <= start + 32 || result.output[start + 32] != '"') return false;
    fastfs_runtime_id_init(mount);
    text->clear();
    for (unsigned index = 0; index < 32; ++index) {
        const char ch = result.output[start + index];
        const int nibble = ch >= '0' && ch <= '9' ? ch - '0' :
            ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1;
        if (nibble < 0) return false;
        mount->bytes[index / 2] |= static_cast<uint8_t>(nibble << (index % 2 ? 0 : 4));
        text->push_back(static_cast<wchar_t>(ch));
    }
    return !fastfs_runtime_id_is_zero(mount);
}
bool json_service_mount_status(const CliResult &result, const std::wstring &mount,
                               const char *state)
{
    // FA10 的公开 STATUS 仅桥接 Service operation 的 mount state；它不读取
    // Service 私有 Worker runtime，也不冒充 Manager-owned Worker 观察。
    return json_success(result, "status") &&
        json_has(result, "mount_id", ("\"" + utf8(mount) + "\"").c_str()) &&
        json_has(result, "mount_state", (std::string("\"") + state + "\"").c_str()) &&
        json_has(result, "observation", "\"untrusted\"") &&
        json_has(result, "worker_observed", "false") &&
        json_has(result, "registration_valid", "false") &&
        json_has(result, "view_id", "\"\"") && json_has(result, "generation_id", "\"\"");
}
bool json_service_mount_list(const CliResult &result, const std::wstring &mount,
                             const char *state, unsigned count)
{
    const auto prefix = "\"mount_id\":\"" + utf8(mount) + "\",\"mount_state\":\"" + state + "\"";
    const auto at = result.output.find(prefix);
    return json_success(result, "list") && json_has(result, "record_count",
        std::to_string(count).c_str()) && at != std::string::npos &&
        result.output.find(prefix, at + prefix.size()) == std::string::npos &&
        json_has(result, "worker_observed", "false") &&
        !json_has(result, "worker_observed", "true") &&
        result.output.find("\"source\"") == std::string::npos &&
        result.output.find("\"mount_point\"") == std::string::npos &&
        result.output.find("\"request_key\"") == std::string::npos;
}

HANDLE connect(const std::wstring &name)
{
    const ULONGLONG deadline = GetTickCount64() + 10000;
    do {
        HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
            SECURITY_IMPERSONATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) break;
        Sleep(25);
    } while (GetTickCount64() < deadline);
    return INVALID_HANDLE_VALUE;
}
bool transfer(HANDLE pipe, void *data, size_t size, bool writing)
{
    auto *bytes = static_cast<uint8_t *>(data);
    while (size) {
        Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event.valid()) return false;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event.value;
        DWORD count = 0;
        const DWORD wanted = static_cast<DWORD>(std::min<size_t>(size, MAXDWORD));
        const BOOL immediate = writing
            ? WriteFile(pipe, bytes, wanted, &count, &overlapped)
            : ReadFile(pipe, bytes, wanted, &count, &overlapped);
        if (!immediate) {
            if (GetLastError() != ERROR_IO_PENDING) return false;
            if (WaitForSingleObject(event.value, 30000) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &overlapped);
                GetOverlappedResult(pipe, &overlapped, &count, TRUE);
                return false;
            }
            if (!GetOverlappedResult(pipe, &overlapped, &count, FALSE)) return false;
        }
        if (!count || count > size) return false;
        bytes += count;
        size -= count;
    }
    return true;
}
fastfs_runtime_id id(uint8_t seed)
{
    fastfs_runtime_id value;
    fastfs_runtime_id_init(&value);
    value.bytes[0] = seed;
    return value;
}
template<typename Reply>
bool transact(HANDLE pipe, uint32_t type, const std::vector<uint8_t> &payload, Reply *reply)
{
    static uint64_t sequence = 0;
    fastfs_ipc_frame_header request, response;
    fastfs_ipc_frame_header_init(&request);
    request.message_type = type;
    request.flags = FASTFS_IPC_FRAME_FLAG_REQUEST;
    request.payload_size = payload.size();
    request.request_id = id(0x21);
    ++sequence;
    std::memcpy(request.request_id.bytes, &sequence, sizeof(sequence));
    return transfer(pipe, &request, sizeof(request), true) &&
        transfer(pipe, const_cast<uint8_t *>(payload.data()), payload.size(), true) &&
        transfer(pipe, &response, sizeof(response), false) &&
        response.message_type == type && response.payload_size == sizeof(*reply) &&
        fastfs_runtime_id_equal(&request.request_id, &response.request_id) &&
        fastfs_ipc_frame_is_valid(&response, sizeof(response) + sizeof(*reply),
                                   FASTFS_MANAGER_MAX_PAYLOAD) &&
        transfer(pipe, reply, sizeof(*reply), false);
}
template<typename T> std::vector<uint8_t> wire(const T &value)
{
    const auto *begin = reinterpret_cast<const uint8_t *>(&value);
    return {begin, begin + sizeof(value)};
}
bool transact_open_mount(HANDLE pipe, fm::OpenMountExchange exchange, fm::OpenMountReply *reply)
{
    fastfs_ipc_frame_header response{};
    if (!transfer(pipe, &exchange.header, sizeof(exchange.header), true) ||
        !transfer(pipe, exchange.payload.data(), exchange.payload.size(), true) ||
        !transfer(pipe, &response, sizeof(response), false) ||
        response.payload_size > sizeof(fastfs_manager_open_mount_reply) +
            FASTFS_MANAGER_OPEN_MOUNT_MAX_PATH_BYTES) return false;
    std::vector<uint8_t> payload(static_cast<size_t>(response.payload_size));
    return transfer(pipe, payload.data(), payload.size(), false) &&
        fm::parse_open_mount_response(exchange, response, payload, reply);
}
bool transact_operation_status(HANDLE pipe, const fastfs_request_key &key,
                               fastfs_manager_operation_status_reply *reply)
{
    fastfs_manager_operation_status_request request;
    fastfs_manager_operation_status_request_init(&request);
    request.request_key = key;
    return transact(pipe, FASTFS_MANAGER_MESSAGE_OPERATION_STATUS, wire(request), reply) &&
        fastfs_manager_operation_status_reply_is_valid(reply);
}
std::vector<uint8_t> mount_payload(const std::wstring &source, const std::wstring &mount,
                                 bool persistent, fastfs_request_key *key)
{
    fastfs_manager_mount_request request;
    fastfs_manager_mount_request_init(&request);
    request.request_key.client_id = id(0x31);
    request.request_key.request_id = id(persistent ? 0x52 : 0x51);
    request.frontend = FASTFS_FRONTEND_PROJFS;
    request.exposure_mode = FASTFS_EXPOSURE_NORMAL_MOUNT;
    request.flags = FASTFS_MOUNT_FLAG_READ_ONLY;
    request.lifetime_mode = persistent ? FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT
                                      : FASTFS_MANAGER_MOUNT_LIFETIME_TEMPORARY;
    if (persistent) request.persistent_mount_id = id(0x71);
    const auto source_text = utf8(source), mount_text = utf8(mount);
    fastfs_wire_span_init(&request.source, sizeof(request), source_text.size());
    fastfs_wire_span_init(&request.mount_point, sizeof(request) + source_text.size(),
                         mount_text.size());
    auto result = wire(request);
    result.insert(result.end(), source_text.begin(), source_text.end());
    result.insert(result.end(), mount_text.begin(), mount_text.end());
    *key = request.request_key;
    return result;
}
DWORD parent_pid(DWORD pid)
{
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (snapshot.valid() && Process32FirstW(snapshot.value, &entry)) do {
        if (entry.th32ProcessID == pid) return entry.th32ParentProcessID;
    } while (Process32NextW(snapshot.value, &entry));
    return 0;
}
bool worker_snapshot(const std::wstring &runtime, const fastfs_mount_id &mount,
                     fw::WorkerSessionSnapshot *snapshot)
{
    fw::WorkerSessionPaths paths;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    return fw::resolve_worker_session_paths(runtime, mount, &paths, &status, &error) &&
        fw::read_worker_session_state(paths, mount, snapshot, &status, &error);
}

// FA07.04：hook 只注入隔离 endpoint 并保留真实进程 HANDLE，所有结果由真实链路产生。
fastfs::shell::ClientOptions g_shell_options;
fastfs::shell::AcceptedMount g_shell_mount;
Handle g_shell_helper;
HANDLE g_shell_job = nullptr;
unsigned g_shell_submits = 0, g_shell_launches = 0;
bool shell_submit(const std::wstring &source, const fastfs::shell::ClientOptions &options,
                  fastfs::shell::AcceptedMount *mount, std::string *error)
{
    ++g_shell_submits;
    auto isolated = options;
    isolated.test_namespace_suffix = g_shell_options.test_namespace_suffix;
    isolated.allow_bootstrap = false;
    if (!fastfs::shell::submit_open(source, isolated, mount, error)) {
        std::printf("SHELL_SUBMIT_ERROR=%s\n", error ? error->c_str() : "");
        return false;
    }
    g_shell_options = isolated;
    g_shell_mount = *mount;
    return true;
}
bool shell_launch(const fastfs::shell::AcceptedMount &mount,
                  const fastfs::shell::ClientOptions &, uint32_t, HANDLE *)
{
    ++g_shell_launches;
    HANDLE process = nullptr;
    // 独立 helper 仍执行真实 handoff/wait_ready，夹具把预算限制为 30s。
    if (!fastfs::shell::launch_open_helper(mount, g_shell_options, 30000, &process)) return false;
    g_shell_helper.reset(process);
    if (AssignProcessToJobObject(g_shell_job, process) ||
        WaitForSingleObject(process, 0) == WAIT_OBJECT_0) return true;
    // 仅回收刚创建且无法收容的 helper；不按 PID 或名称操作任何 Explorer。
    TerminateProcess(process, 1);
    WaitForSingleObject(process, 5000);
    return false;
}

bool invoke_isolated_shell(const std::wstring &source,
                           const std::wstring &suffix, HANDLE job)
{
    const std::string manifest =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"FastFS.ShellLifecycle\" version=\"1.0.0.0\" processorArchitecture=\"amd64\"/>"
        "<file name=\"fastfs-shell-command-test.dll\"><comClass clsid=\"{15BE20FA-C4C0-458E-8BCF-6C90455AD271}\""
        " threadingModel=\"Both\"/></file></assembly>";
    // 与已有 reg-free 门禁一致：主 manifest 与被重定向的 DLL 同目录。
    const auto directory = module_directory();
    const auto path = directory + L"\\FA07.04-" + suffix + L".manifest";
    Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr));
    DWORD written = 0;
    if (!file.valid() || !WriteFile(file.value, manifest.data(), manifest.size(), &written, nullptr) ||
        written != manifest.size()) return false;
    file.reset();
    ACTCTXW description{};
    description.cbSize = sizeof(description);
    description.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    description.lpSource = path.c_str();
    description.lpAssemblyDirectory = directory.c_str();
    HANDLE context = CreateActCtxW(&description);
    ULONG_PTR cookie = 0;
    if (context == INVALID_HANDLE_VALUE) return false;
    const bool active = ActivateActCtx(context, &cookie) != FALSE;
    ACTCTX_SECTION_KEYED_DATA redirection{};
    redirection.cbSize = sizeof(redirection);
    // 激活前必须确认 SxS 重定向存在，绝不回落到当前用户已注册的产品 DLL。
    const bool redirected = active && FindActCtxSectionGuid(0, nullptr,
        ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &fastfs::shell::kCommandClsid, &redirection);
    const auto dll_path = directory + L"\\fastfs-shell-command-test.dll";
    HMODULE dll = redirected ? LoadLibraryW(dll_path.c_str()) : nullptr;
    using Hooks = void (WINAPI *)(fastfs::shell::SubmitHook, fastfs::shell::LaunchHook);
    auto hooks = dll ? reinterpret_cast<Hooks>(GetProcAddress(dll, "FastFsShellTestSetHooks")) : nullptr;
    wchar_t loaded[32768]{};
    const DWORD length = dll ? GetModuleFileNameW(dll, loaded, std::size(loaded)) : 0;
    const bool exact_dll = length && length < std::size(loaded) && _wcsicmp(loaded, dll_path.c_str()) == 0;
    g_shell_options.test_namespace_suffix = suffix;
    g_shell_job = job;
    IExplorerCommand *command = nullptr;
    IShellItem *item = nullptr;
    IShellItemArray *items = nullptr;
    HRESULT status = E_UNEXPECTED;
    if (hooks && exact_dll) {
        hooks(shell_submit, shell_launch);
        status = CoCreateInstance(fastfs::shell::kCommandClsid, nullptr, CLSCTX_INPROC_SERVER,
            IID_IExplorerCommand, reinterpret_cast<void **>(&command));
    }
    HMODULE implementation = nullptr;
    const bool test_command = SUCCEEDED(status) && command && GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>((*reinterpret_cast<void ***>(command))[0]), &implementation) && implementation == dll;
    std::printf("REGFREE_COM HRESULT=0x%08lx active=%u redirected=%u exact_dll=%u hooks=%u implementation_match=%u loaded=%ls\n",
        static_cast<unsigned long>(status), active, redirected, exact_dll, hooks != nullptr,
        test_command, loaded);
    check("reg-free CoCreateInstance 激活精确 test DLL，未使用真实注册", test_command);
    const bool selected = SUCCEEDED(SHCreateItemFromParsingName(source.c_str(), nullptr,
        IID_IShellItem, reinterpret_cast<void **>(&item))) &&
        SUCCEEDED(SHCreateShellItemArrayFromShellItem(item, IID_IShellItemArray,
            reinterpret_cast<void **>(&items)));
    EXPCMDSTATE state = ECS_HIDDEN;
    check("真实 ZIP Shell 单选启用且 GetState 无 IPC", selected && test_command &&
        SUCCEEDED(command->GetState(items, FALSE, &state)) && state == ECS_ENABLED && g_shell_submits == 0);
    const ULONGLONG start = GetTickCount64();
    status = selected && test_command ? command->Invoke(items, nullptr) : E_UNEXPECTED;
    const auto elapsed = GetTickCount64() - start;
    const bool invoked = SUCCEEDED(status) && g_shell_submits == 1 && g_shell_launches == 1 &&
        g_shell_helper.valid() && elapsed < 1000;
    std::printf("REAL_INVOKE HRESULT=0x%08lx elapsed_ms=%llu submits=%u launches=%u\n",
        static_cast<unsigned long>(status), elapsed, g_shell_submits, g_shell_launches);
    check("真实 Invoke 经隔离 OPEN IPC 与 helper 交接在 1000ms 内返回", invoked);
    if (items) items->Release();
    if (item) item->Release();
    if (command) command->Release();
    if (hooks) hooks(nullptr, nullptr);
    if (dll) FreeLibrary(dll);
    if (active) DeactivateActCtx(0, cookie);
    ReleaseActCtx(context);
    return invoked;
}

bool close_owned_explorer_window(const std::wstring &mount)
{
    IShellWindows *windows = nullptr;
    HRESULT status = CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_LOCAL_SERVER,
        IID_IShellWindows, reinterpret_cast<void **>(&windows));
    if (FAILED(status) || !windows) return false;
    bool seen = false, closed = false;
    const ULONGLONG deadline = GetTickCount64() + 10000;
    do {
        long count = 0;
        if (FAILED(windows->get_Count(&count))) break;
        for (long i = 0; i < count; ++i) {
            VARIANT index{}; index.vt = VT_I4; index.lVal = i;
            IDispatch *dispatch = nullptr;
            IWebBrowser2 *browser = nullptr;
            if (SUCCEEDED(windows->Item(index, &dispatch)) && dispatch) {
                dispatch->QueryInterface(IID_IWebBrowser2, reinterpret_cast<void **>(&browser));
                dispatch->Release();
            }
            if (!browser) continue;
            BSTR url = nullptr;
            SHANDLE_PTR hwnd = 0;
            wchar_t path[32768]{};
            DWORD size = std::size(path);
            if (SUCCEEDED(browser->get_LocationURL(&url)) && url &&
                SUCCEEDED(PathCreateFromUrlW(url, path, &size, 0)) &&
                _wcsicmp(path, mount.c_str()) == 0 &&
                SUCCEEDED(browser->get_HWND(&hwnd)) && IsWindowVisible(reinterpret_cast<HWND>(hwnd))) {
                DWORD pid = 0;
                GetWindowThreadProcessId(reinterpret_cast<HWND>(hwnd), &pid);
                std::printf("EXPLORER_WINDOW pid=%lu hwnd=%llu path=%ls\n", pid,
                    static_cast<unsigned long long>(hwnd), path);
                seen = true;
                closed = SUCCEEDED(browser->Quit());
            }
            SysFreeString(url);
            browser->Release();
            if (seen) break;
        }
        if (seen) break;
        Sleep(50);
    } while (GetTickCount64() < deadline);
    windows->Release();
    return seen && closed;
}

void shell_lifecycle(const std::wstring &root, const std::wstring &state,
                     const std::wstring &runtime, const std::wstring &suffix, HANDLE job,
                     const fm::UserSessionIdentity &identity,
                     const fm::ManagerRegistrationLease &observer, bool explorer, bool operation_probe)
{
    const std::wstring fixture = std::filesystem::u8path(UNIONFS_REAL_SOURCE_DIR).wstring() + L"\\tools\\posix\\fixtures";
    const auto zip = root + L"\\sample.zip";
    check("只复制仓库合成 ZIP 到本轮 source", CopyFileW((fixture + L"\\payload.zip").c_str(), zip.c_str(), TRUE));
    const auto probe = [&](const std::wstring &step, const std::wstring &args, DWORD expected, CliResult *result) {
        return run_cli(root, L"probe-" + step, args + L" --namespace " + quoted(suffix), job, expected,
            result, true, L"verify_fastfs_shell_operation.exe", 25000);
    };
    if (operation_probe) {
        CliResult result;
        check("观察工具预检不创建 journal", probe(L"preflight", L"preflight", 0, &result) &&
            json_has(result, "journal_exists", "false") && json_has(result, "request_files", "[]"));
    }
    Environment open_ui(L"FASTFS_SHELL_TEST_OPEN_EXPLORER", explorer ? suffix : L"");
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool invoked = open_ui.changed && SUCCEEDED(com) && invoke_isolated_shell(zip, suffix, job);
    DWORD helper_exit = ~0u;
    const bool helper_done = g_shell_helper.valid() &&
        WaitForSingleObject(g_shell_helper.value, 35000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(g_shell_helper.value, &helper_exit);
    check("真实外部 helper 完成 handoff/OPERATION_STATUS/READY 并退出 0", invoked && helper_done && helper_exit == 0);
    std::printf("SHELL_HELPER_EXIT=%lu MOUNT_POINT=%s\n", helper_exit, g_shell_mount.mount_point.c_str());
    const auto endpoint = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + suffix;
    fastfs_service_persistent_mount_operation_reply operation{};
    fastfs_status_t query_status = FASTFS_STATUS_INTERNAL;
    std::string error;
    const bool ready = invoked && fm::query_persistent_mount_operation_status_with_service(
        endpoint, observer, g_shell_mount.key, 1000, &operation, &query_status, &error) &&
        query_status == FASTFS_STATUS_OK && operation.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
        fastfs_runtime_id_equal(&operation.mount_id, &g_shell_mount.mount_id);
    fw::WorkerSessionSnapshot snapshot;
    const bool observed = ready && worker_snapshot(state + L"\\worker-runtime", g_shell_mount.mount_id, &snapshot) &&
        snapshot.state == FASTFS_WORKER_STATE_READY && snapshot.registration_valid && snapshot.service_epoch == observer.service_epoch;
    Handle worker(observed ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, snapshot.process_id) : nullptr);
    FILETIME creation{}, exited{}, kernel{}, user{};
    ULARGE_INTEGER created{};
    const bool times = worker.valid() && GetProcessTimes(worker.value, &creation, &exited, &kernel, &user);
    created.LowPart = creation.dwLowDateTime; created.HighPart = creation.dwHighDateTime;
    check("独立 Service 查询与真实 Worker 均为 READY", ready && observed && times && created.QuadPart == snapshot.process_creation_time);
    std::printf("SERVICE_STATUS status=%u op=%u revision=%llu observed=%u error=%s\n", query_status,
        operation.operation_state, operation.journal_revision, observed, error.c_str());
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        g_shell_mount.mount_point.data(), g_shell_mount.mount_point.size(), nullptr, 0);
    std::wstring mount(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        g_shell_mount.mount_point.data(), g_shell_mount.mount_point.size(), mount.data(), n);
    const bool isolated = !mount.empty() && mount.find(runtime + L"\\mounts-v1\\") == 0;
    std::string expected, actual;
    check("真实 ZIP 挂载内容与合成 payload 逐字节一致", ready && isolated &&
        read_output(fixture + L"\\payload.txt", &expected) && !expected.empty() &&
        read_output(mount + L"\\payload.txt", &actual) && expected == actual);
    Handle write(isolated ? CreateFileW((mount + L"\\payload.txt").c_str(), GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr) : INVALID_HANDLE_VALUE);
    const DWORD write_error = GetLastError();
    check("只读挂载拒绝 payload 写权限", ready && isolated && !write.valid() &&
        (write_error == ERROR_ACCESS_DENIED || write_error == ERROR_WRITE_PROTECT));
    if (explorer) check("真实 Explorer 出现当前挂载路径窗口且仅对该窗口 Quit",
        helper_done && helper_exit == 0 && isolated && close_owned_explorer_window(mount));
    const auto hex = [](const fastfs_runtime_id &value) {
        const wchar_t digits[] = L"0123456789abcdef";
        std::wstring out;
        for (auto b : value.bytes) { out += digits[b >> 4]; out += digits[b & 15]; }
        return out;
    };
    const auto binding = L" --client " + hex(g_shell_mount.key.client_id) + L" --request " +
        hex(g_shell_mount.key.request_id) + L" --source " + quoted(zip);
    Child worker_observer;
    const auto observer_ready = root + L"\\worker-observer-ready.json";
    const auto observer_output = root + L"\\worker-observer-exit.json";
    if (operation_probe) {
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
        Handle output(CreateFileW(observer_output.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        Handle diagnostic(CreateFileW((root + L"\\worker-observer.stderr.log").c_str(), GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        const auto args = L"--runtime-root " + ::quoted(state + L"\\worker-runtime") + L" --mount " + hex(g_shell_mount.mount_id) +
            L" --image " + ::quoted(snapshot.executable_path) + L" --sid " + ::quoted(std::wstring(snapshot.user_sid.begin(), snapshot.user_sid.end())) +
            L" --session " + std::to_wstring(snapshot.session_id) + L" --epoch " + std::to_wstring(snapshot.service_epoch) +
            L" --ready-file " + ::quoted(observer_ready);
        const bool started = output.valid() && diagnostic.valid() && worker_observer.start(
            module_directory() + L"\\verify_fastfs_worker_observation.exe", args, job, output.value, diagnostic.value);
        output.reset(); diagnostic.reset();
        CliResult ready_marker;
        const auto deadline = GetTickCount64() + 5000;
        while (started && GetTickCount64() < deadline && !read_output(observer_ready, &ready_marker.output)) Sleep(20);
        check("独立观察工具绑定 READY Worker 并持有原 HANDLE", started &&
            json_has(ready_marker, "original_handle_held", "true") &&
            json_has(ready_marker, "pid", std::to_string(snapshot.process_id).c_str()));
        CliResult inspect, status, wrong_source, no_confirmation, wrong_confirmation, unchanged;
        check("观察工具只读绑定原始 OPEN 与目录身份", probe(L"inspect", L"inspect" + binding, 0, &inspect) &&
            json_has(inspect, "accepted", "true") && json_has(inspect, "retired_with_full_proof", "false"));
        check("观察工具关联 READY；Service-owned 投影不提供 Worker PID", probe(L"status", L"status" + binding, 0, &status) &&
            json_has(status, "operation_state", std::to_string(FASTFS_MANAGER_OPERATION_READY).c_str()) &&
            json_has(status, "terminal_state", std::to_string(FASTFS_OPERATION_TERMINAL_READY).c_str()) &&
            json_has(status, "worker_identity_available", "false"));
        const auto bad_source = L" --client " + hex(g_shell_mount.key.client_id) + L" --request " +
            hex(g_shell_mount.key.request_id) + L" --source " + quoted(zip + L".wrong");
        auto other_mount = g_shell_mount.mount_id;
        other_mount.bytes[0] ^= 1;
        check("错误 source 在发送 UNMOUNT 前拒绝", probe(L"wrong-source", L"retire" + bad_source +
            L" --confirm-mount " + hex(g_shell_mount.mount_id), 1, &wrong_source) && json_has(wrong_source, "ok", "false"));
        check("缺少额外 mount 确认时拒绝退役", probe(L"no-confirmation", L"retire" + binding, 1, &no_confirmation) &&
            json_has(no_confirmation, "ok", "false"));
        check("错误 mount 确认在发送 UNMOUNT 前拒绝", probe(L"wrong-confirmation", L"retire" + binding +
            L" --confirm-mount " + hex(other_mount), 1, &wrong_confirmation) && json_has(wrong_confirmation, "ok", "false"));
        fw::WorkerSessionSnapshot still_ready;
        check("三项拒绝后仍是同一个 READY Worker", probe(L"unchanged", L"status" + binding, 0, &unchanged) &&
            json_has(unchanged, "operation_state", std::to_string(FASTFS_MANAGER_OPERATION_READY).c_str()) &&
            worker_snapshot(state + L"\\worker-runtime", g_shell_mount.mount_id, &still_ready) &&
            still_ready.state == FASTFS_WORKER_STATE_READY && still_ready.process_id == snapshot.process_id &&
            still_ready.process_creation_time == snapshot.process_creation_time &&
            worker.valid() && WaitForSingleObject(worker.value, 0) == WAIT_TIMEOUT);
        CliResult retired;
        check("观察工具按 key/mount 明确请求退役", probe(L"retire", L"retire" + binding +
            L" --confirm-mount " + hex(g_shell_mount.mount_id), 0, &retired) &&
            json_has(retired, "result", "\"unmount_request_accepted\"") &&
            json_has(retired, "mount_state", std::to_string(FASTFS_MOUNT_STATE_STOPPED).c_str()));
    }
    // Manager 当前串行处理连接；helper 完成后再建立清理客户端，不能占住预检连接。
    Handle pipe(connect(fm::manager_pipe_name_for(identity, suffix)));
    fastfs_manager_hello hello;
    fastfs_manager_hello_init(&hello);
    hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
    hello.client_instance_id = id(0xa1);
    fastfs_manager_reply hello_reply{};
    const bool cleanup_client = pipe.valid() && transact(pipe.value, FASTFS_MANAGER_MESSAGE_HELLO,
        wire(hello), &hello_reply) && hello_reply.status == FASTFS_STATUS_OK;
    fastfs_manager_mount_control_request control;
    fastfs_manager_mount_control_request_init(&control);
    control.mount_id = g_shell_mount.mount_id;
    control.request_key = g_shell_mount.key;
    fastfs_manager_mount_reply removed{};
    bool stopped = false;
    if (invoked && cleanup_client) {
        const ULONGLONG deadline = GetTickCount64() + 15000;
        do {
            if (!transact(pipe.value, FASTFS_MANAGER_MESSAGE_UNMOUNT, wire(control), &removed) ||
                removed.status != FASTFS_STATUS_OK) break;
            stopped = removed.mount_state == FASTFS_MOUNT_STATE_STOPPED;
            if (stopped) break;
            Sleep(100);
        } while (GetTickCount64() < deadline);
    }
    check("显式 UNMOUNT 收口为 STOPPED", stopped);
    check("隔离 Service durable Removed 且 Worker 原 HANDLE 退出", stopped &&
        fm::query_persistent_mount_operation_status_with_service(endpoint, observer, g_shell_mount.key,
            1000, &operation, &query_status, &error) && query_status == FASTFS_STATUS_OK &&
        operation.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
        worker.valid() && WaitForSingleObject(worker.value, 5000) == WAIT_OBJECT_0);
    fm::ManagerRuntimePaths paths{runtime, runtime + L"\\sessions", runtime + L"\\manager.json"};
    fm::MountRequestRetirement retirement;
    check("Manager 持久退役包含 Released 与五项释放证明", stopped &&
        fm::load_manager_mount_retirement(paths, identity, g_shell_mount.key, &retirement, &error) == FASTFS_STATUS_OK &&
        retirement.disposition == fm::MountRequestTerminalDisposition::Released &&
        retirement.proof.frontend_stopped && retirement.proof.worker_exited &&
        retirement.proof.owner_joined && retirement.proof.claim_released && retirement.proof.directory_retained);
    pipe.reset();
    if (operation_probe) {
        CliResult exited;
        check("独立观察工具证明原 Worker HANDLE 退出", worker_observer.wait(0, 5000) &&
            read_output(observer_output, &exited.output) && json_has(exited, "original_handle_exited", "true") &&
            json_has(exited, "pid", std::to_string(snapshot.process_id).c_str()));
        CliResult retired, removed;
        check("观察工具只读确认完整退役记录", probe(L"retired-proof", L"inspect" + binding, 0, &retired) &&
            json_has(retired, "retired_with_full_proof", "true"));
        check("观察工具终态关联 REMOVED", probe(L"removed", L"status" + binding, 0, &removed) &&
            json_has(removed, "operation_state", std::to_string(FASTFS_MANAGER_OPERATION_REMOVED).c_str()) &&
            json_has(removed, "terminal_state", std::to_string(FASTFS_OPERATION_TERMINAL_REMOVED).c_str()));
    }
    g_shell_helper.reset();
    if (SUCCEEDED(com)) CoUninitialize();
}

void cli_lifecycle(const std::wstring &root, const std::wstring &state,
                   const std::wstring &source, const std::wstring &suffix,
                   const std::wstring &manager_image, const std::wstring &manager_args,
                   HANDLE job, Child *manager, Child &service, uint64_t service_epoch,
                   const fm::ManagerRegistrationLease &observer,
                   HANDLE service_stop)
{
    Environment namespace_env(L"FASTFS_MANAGER_TEST_NAMESPACE", suffix);
    check("实际 CLI 只连接本轮唯一 Manager namespace", namespace_env.changed);
    if (!namespace_env.changed) return;
    fm::UserSessionIdentity identity;
    fm::ManagerRuntimePaths paths{root + L"\\manager-runtime",
        root + L"\\manager-runtime\\sessions", root + L"\\manager-runtime\\manager.json"};
    fm::CallerMountOutboxEntry unsent;
    std::string intent_error;
    const auto unsent_path = root + L"\\unsent-mount";
    check("只保存未 SUBMIT 的 caller intent，不创建 Worker 或载体",
        fm::capture_current_user_session(&identity) &&
        fm::prepare_caller_persistent_mount_outbox(paths, identity, id(0xd1), id(0xd2),
            utf8(source), utf8(unsent_path), 0, &unsent, &intent_error) ==
            fm::CallerMountOutboxPrepareStatus::Created);
    CliResult empty;
    check("未提交 intent 不成为 LIST 挂载，且读取不创建载体",
        run_cli(root, L"unsent-list", L"list --json", job, 0, &empty) &&
        json_success(empty, "list") && json_has(empty, "record_count", "0") &&
        json_has(empty, "records", "[]") &&
        GetFileAttributesW(unsent_path.c_str()) == INVALID_FILE_ATTRIBUTES);
    for (bool persistent : {false, true}) {
        const std::wstring step = persistent ? L"persistent" : L"temporary";
        const auto mount_path = root + L"\\" + step + L"-cli-mount";
        std::string error;
        fastfs::security::ReadonlyMountRoot carrier;
        const bool carrier_ready = carrier.open(mount_path, true, false, &error);
        carrier.reset();
        check("CLI fixture 使用严格 readonly carrier", carrier_ready);
        if (!carrier_ready) continue;
        const std::wstring operation_id = L"73112233445566778899aabbccddeeff";
        const std::wstring operation_option = persistent
            ? L" --persistent --operation-id " + operation_id : L"";
        const auto arguments = L"mount " + quoted(source) + L" --mount-point " +
            quoted(mount_path) + L" --mode readonly --wait-ready --json" + operation_option;
        CliResult mounted;
        fastfs_mount_id mount;
        std::wstring mount_text;
        const bool ready = run_cli(root, step + L"-mount", arguments, job, 0, &mounted) &&
            json_success(mounted, "mount") && json_has(mounted, "mount_state", "\"ready\"") &&
            json_has(mounted, "manager", "\"reused\"") && json_mount_id(mounted, &mount, &mount_text);
        check("实际 CLI MOUNT 返回单行 JSON READY/非零 mount-id/复用测试 Manager", ready);
        if (!ready) continue;
        fw::WorkerSessionSnapshot snapshot;
        const bool observed = worker_snapshot(state + L"\\worker-runtime", mount, &snapshot);
        Handle worker(observed ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                            FALSE, snapshot.process_id) : nullptr);
        FILETIME creation{}, exit{}, kernel{}, user{};
        ULARGE_INTEGER creation_value{};
        if (worker.valid() && GetProcessTimes(worker.value, &creation, &exit, &kernel, &user)) {
            creation_value.LowPart = creation.dwLowDateTime;
            creation_value.HighPart = creation.dwHighDateTime;
        }
        check("CLI 创建的真实 Worker 由本轮 Service 持有且身份/epoch 匹配",
              observed && worker.valid() && parent_pid(snapshot.process_id) == service.pid &&
              creation_value.QuadPart == snapshot.process_creation_time &&
              snapshot.registration_valid && snapshot.service_epoch == service_epoch);
        check("CLI 退出后挂载仍可读取真实 ProjFS 内容", read_proof(mount_path + L"\\proof.txt"));
        const auto status_arguments = L"status " + mount_text + L" --json";
        CliResult status;
        check("另一 CLI STATUS 投影同一 Service-owned READY，且不伪造 Worker 观察",
              run_cli(root, step + L"-status", status_arguments, job, 0, &status) &&
              json_service_mount_status(status, mount_text, "ready"));
        CliResult listed;
        check("实际 CLI LIST 精确列出 Service-owned READY，不泄漏路径/key 或冒充 Worker 观察",
              run_cli(root, step + L"-list", L"list --json", job, 0, &listed) &&
              json_service_mount_list(listed, mount_text, "ready", persistent ? 2 : 1));
        CliResult human_status, human_list;
        check("人类 STATUS/LIST 明确显示 not_observed 而非伪造 failed",
            run_cli(root, step + L"-human-status", L"status " + mount_text, job, 0, &human_status, false) &&
            human_status.output.find("worker_state: not_observed") != std::string::npos &&
            human_status.output.find("worker_observed: false") != std::string::npos &&
            run_cli(root, step + L"-human-list", L"list", job, 0, &human_list, false) &&
            human_list.output.find("worker_state=not_observed worker_observed=false") != std::string::npos);
        if (persistent) {
            const auto operation_status = L"status --operation-id " + operation_id + L" --json";
            CliResult operation;
            const bool durable_ready = run_cli(root, step + L"-operation-status",
                operation_status, job, 0, &operation) && json_success(operation, "status") &&
                json_has(operation, "operation_state", "\"ready\"");
            check("实际 CLI operation STATUS 从 caller outbox 关联 durable READY", durable_ready);
            CliResult replay;
            fastfs_mount_id replay_mount;
            std::wstring replay_text;
            fw::WorkerSessionSnapshot replay_snapshot;
            check("持久相同 operation-id 重试沿用同一 mount/Worker 身份",
                  run_cli(root, step + L"-retry", arguments, job, 0, &replay) &&
                  json_success(replay, "mount") && json_mount_id(replay, &replay_mount, &replay_text) &&
                  fastfs_runtime_id_equal(&mount, &replay_mount) &&
                  worker_snapshot(state + L"\\worker-runtime", mount, &replay_snapshot) &&
                  replay_snapshot.process_id == snapshot.process_id &&
                  replay_snapshot.process_creation_time == snapshot.process_creation_time);
            CliResult replay_list;
            check("相同 operation 重试不增加 LIST 重复项",
                run_cli(root, step + L"-retry-list", L"list --json", job, 0, &replay_list) &&
                json_service_mount_list(replay_list, mount_text, "ready", 2));
            const auto changed_path = mount_path + L"-conflict";
            const auto changed_arguments = L"mount " + quoted(source) + L" --mount-point " +
                quoted(changed_path) + L" --mode readonly --wait-ready --json" + operation_option;
            CliResult conflict;
            check("相同 operation-id 的不同 intent 本地拒绝且不创建新载体",
                  run_cli(root, step + L"-conflict", changed_arguments, job, 5, &conflict) &&
                  json_has(conflict, "ok", "false") && !conflict.diagnostic.empty() &&
                  GetFileAttributesW(changed_path.c_str()) == INVALID_FILE_ATTRIBUTES);
            CliResult cancelled;
            check("READY operation 的实际 CLI CANCEL 按合同返回 busy=5",
                  run_cli(root, step + L"-cancel", L"cancel --operation-id " + operation_id +
                      L" --json", job, 5, &cancelled) && json_has(cancelled, "ok", "false") &&
                  json_has(cancelled, "error", "\"busy\"") && !cancelled.diagnostic.empty());
            CliResult after_conflict;
            check("冲突/CANCEL 不改变 READY operation 的完整投影",
                  durable_ready && run_cli(root, step + L"-operation-unchanged", operation_status,
                      job, 0, &after_conflict) && json_success(after_conflict, "status") &&
                  after_conflict.output == operation.output);
            check("只终止本轮测试 Manager 原始 HANDLE",
                  TerminateProcess(manager->process.value, 23) && manager->wait(23));
            check("CLI 持久 Worker 在 Manager 退出后仍存活可读",
                  worker.valid() && WaitForSingleObject(worker.value, 0) == WAIT_TIMEOUT &&
                  read_proof(mount_path + L"\\proof.txt"));
            check("测试 Manager 同 namespace 重启", manager->start(manager_image, manager_args, job));
            fw::WorkerSessionSnapshot after_restart;
            CliResult restarted_status;
            check("实际 CLI STATUS 在 Manager 重启后恢复同一 READY Worker",
                  run_cli(root, step + L"-restarted-status", status_arguments, job, 0, &restarted_status) &&
                  json_service_mount_status(restarted_status, mount_text, "ready") &&
                  worker_snapshot(state + L"\\worker-runtime", mount, &after_restart) &&
                  after_restart.process_id == snapshot.process_id &&
                  after_restart.process_creation_time == snapshot.process_creation_time);
            CliResult restarted_list;
            check("Manager 重启后 LIST 从 caller outbox 恢复同一持久 READY",
                run_cli(root, step + L"-restarted-list", L"list --json", job, 0, &restarted_list) &&
                json_service_mount_list(restarted_list, mount_text, "ready", 2));
        }
        CliResult removed;
        const bool stopped = run_cli(root, step + L"-unmount", L"unmount " + mount_text +
            (persistent ? L" --operation-id " + operation_id : L"") + L" --json", job, 0, &removed) &&
            json_success(removed, "unmount") && json_has(removed, "mount_state", "\"stopped\"");
        check("实际 CLI UNMOUNT 经 Service REMOVE 收口 STOPPED", stopped);
        check("CLI 卸载后原始 Worker HANDLE 有界退出",
              worker.valid() && WaitForSingleObject(worker.value, 5000) == WAIT_OBJECT_0);
        CliResult stopped_status;
        check("实际 CLI STATUS 与 STOPPED 终态一致",
              stopped && run_cli(root, step + L"-stopped-status", status_arguments,
                  job, 0, &stopped_status) &&
              json_service_mount_status(stopped_status, mount_text, "stopped"));
        CliResult stopped_list;
        check("LIST 保留 Service 已确认的 STOPPED 终态且 Worker 明示未观察",
            stopped && run_cli(root, step + L"-stopped-list", L"list --json", job, 0, &stopped_list) &&
            json_service_mount_list(stopped_list, mount_text, "stopped", persistent ? 2 : 1));
        if (persistent) {
            CliResult removed_operation;
            check("实际 CLI operation STATUS 证明 durable Removed",
                  stopped && run_cli(root, step + L"-operation-removed", L"status --operation-id " +
                      operation_id + L" --json", job, 0, &removed_operation) &&
                  json_success(removed_operation, "status") &&
                  json_has(removed_operation, "operation_state", "\"removed\""));
        }
    }
    const auto auto_source = source;
    CliResult auto_mounted;
    fastfs_mount_id auto_mount{};
    std::wstring auto_mount_text;
    const bool auto_ready = run_cli(root, L"auto-temporary-mount",
        L"mount " + quoted(auto_source) + L" --mode readonly --wait-ready --json",
        job, 0, &auto_mounted) && json_success(auto_mounted, "mount") &&
        json_has(auto_mounted, "source", json_quote(utf8(auto_source)).c_str()) &&
        json_has(auto_mounted, "mount_state", "\"ready\"") &&
        json_mount_id(auto_mounted, &auto_mount, &auto_mount_text) &&
        !fastfs_runtime_id_is_zero(&auto_mount) &&
        !auto_mount_text.empty();
    const auto auto_mount_path = paths.root + L"\\mounts-v1\\" + auto_mount_text;
    const bool auto_path_ready = auto_ready &&
        json_has(auto_mounted, "mount_point", json_quote(utf8(auto_mount_path)).c_str()) &&
        GetFileAttributesW(auto_mount_path.c_str()) != INVALID_FILE_ATTRIBUTES &&
        read_proof(auto_mount_path + L"\\proof.txt");
    check("真实 CLI temporary OPEN 自动目录返回 source/path/id/READY", auto_path_ready);
    fw::WorkerSessionSnapshot auto_snapshot;
    Handle auto_worker(auto_path_ready && worker_snapshot(state + L"\\worker-runtime",
        auto_mount, &auto_snapshot) ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
        FALSE, auto_snapshot.process_id) : nullptr);
    FILETIME auto_creation{}, auto_exit{}, auto_kernel{}, auto_user{};
    ULARGE_INTEGER auto_creation_value{};
    const bool auto_times = auto_worker.valid() &&
        GetProcessTimes(auto_worker.value, &auto_creation, &auto_exit, &auto_kernel, &auto_user) != FALSE;
    if (auto_times) {
        auto_creation_value.LowPart = auto_creation.dwLowDateTime;
        auto_creation_value.HighPart = auto_creation.dwHighDateTime;
    }
    check("自动目录 Worker 由本轮 Service 创建且 CLI 退出后仍存活",
          auto_ready && auto_worker.valid() && auto_times &&
          auto_creation_value.QuadPart == auto_snapshot.process_creation_time &&
          parent_pid(auto_snapshot.process_id) == service.pid && auto_snapshot.registration_valid &&
          auto_snapshot.service_epoch == service_epoch &&
          WaitForSingleObject(auto_worker.value, 0) == WAIT_TIMEOUT);
    CliResult auto_status;
    check("自动目录跨命令 STATUS 投影 READY",
          auto_path_ready && run_cli(root, L"auto-temporary-status", L"status " + auto_mount_text + L" --json",
              job, 0, &auto_status) && json_service_mount_status(auto_status, auto_mount_text, "ready"));
    CliResult auto_removed;
    const bool auto_stopped = auto_path_ready && run_cli(root, L"auto-temporary-unmount",
        L"unmount " + auto_mount_text + L" --json", job, 0, &auto_removed) &&
        json_success(auto_removed, "unmount") && json_has(auto_removed, "mount_state", "\"stopped\"");
    check("自动目录 UNMOUNT 收口 STOPPED", auto_stopped);
    check("自动目录原 Worker HANDLE 有界退出",
          auto_worker.valid() && WaitForSingleObject(auto_worker.value, 5000) == WAIT_OBJECT_0);
    CliResult auto_stopped_status, auto_stopped_list;
    check("自动目录停止后 STATUS/LIST 保留 STOPPED 且总数为三项",
              auto_stopped && run_cli(root, L"auto-temporary-stopped-status",
              L"status " + auto_mount_text + L" --json", job, 0, &auto_stopped_status) &&
          json_service_mount_status(auto_stopped_status, auto_mount_text, "stopped") &&
          run_cli(root, L"auto-temporary-stopped-list", L"list --json", job, 0, &auto_stopped_list) &&
          json_service_mount_list(auto_stopped_list, auto_mount_text, "stopped", 3));
    const auto failed_source = root + L"\\invalid-auto-source.dwarfs";
    const bool failed_fixture = write_proof(failed_source);
    check("仅在本轮 fixture 创建存在但损坏的镜像", failed_fixture);
    CliResult auto_failed;
    const bool auto_failed_wire = failed_fixture && run_cli(root, L"auto-temporary-failed",
        L"mount " + quoted(failed_source) + L" --mode readonly --wait-ready --json",
        job, 5, &auto_failed);
    fastfs_mount_id failed_mount{};
    std::wstring failed_mount_text;
    const auto failed_source_json = json_quote(utf8(failed_source));
    const bool accepted_failed = auto_failed_wire &&
        json_has(auto_failed, "error", "\"manager_rejected\"") &&
        json_has(auto_failed, "accepted", "true") &&
        json_has(auto_failed, "mount_state", "\"failed\"") &&
        json_mount_id(auto_failed, &failed_mount, &failed_mount_text) &&
        !failed_mount_text.empty() && json_has(auto_failed, "source", failed_source_json.c_str());
    const auto failed_mount_path = paths.root + L"\\mounts-v1\\" + failed_mount_text;
    const bool failed_path_reported = accepted_failed &&
        json_has(auto_failed, "mount_point", json_quote(utf8(failed_mount_path)).c_str());
    check("自动目录已受理但 Worker 失败返回 accepted/id/path/FAILED JSON", accepted_failed);
    fw::MountWorkerPlan failed_plan;
    fastfs_status_t failed_plan_status = FASTFS_STATUS_INTERNAL;
    std::string failed_plan_error;
    const bool failed_plan_read = accepted_failed &&
        fw::read_mount_worker_plan(paths.sessions_root + L"\\.plan-v1-" + failed_mount_text + L".fplan",
            &failed_plan, &failed_plan_status, &failed_plan_error);
    fastfs_service_persistent_mount_operation_reply failed_operation{};
    fastfs_status_t failed_operation_status = FASTFS_STATUS_INTERNAL;
    const bool failed_service_status = failed_plan_read && observer.valid &&
        fm::query_persistent_mount_operation_status_with_service(
            std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + suffix, observer,
            failed_plan.request_key, 10000,
            &failed_operation, &failed_operation_status, &failed_plan_error);
    check("自动目录 FAILED 由独立 Service STATUS 证明且 JSON path/id/source 一致",
          failed_path_reported && failed_service_status && failed_operation_status == FASTFS_STATUS_OK &&
          failed_operation.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_FAILED &&
          fastfs_runtime_id_equal(&failed_operation.mount_id, &failed_mount) &&
          failed_operation.service_epoch == service_epoch);
    fm::ManagerMountRequestRecord failed_record;
    std::string failed_record_error;
    const bool failed_record_loaded = failed_plan_read &&
        fm::load_manager_mount_request_record(paths, identity, failed_plan.request_key,
            &failed_record, &failed_record_error) == FASTFS_STATUS_OK;
    fm::ManagerMountDirectoryProbe failed_directory_before;
    fm::MountRequestRetirement failed_retirement;
    check("FAILED 本身不退役，原目录身份与入账记录一致",
          failed_record_loaded && fm::probe_manager_mount_directory(failed_mount_path,
              &failed_directory_before, &failed_record_error) &&
          failed_directory_before.directory == failed_record.lease.directory &&
          fm::load_manager_mount_retirement(paths, identity, failed_plan.request_key,
              &failed_retirement, &failed_record_error) == FASTFS_STATUS_NOT_FOUND);
    CliResult failed_unmount;
    check("READY 前 FAILED 的 CLI UNMOUNT 完成 STOPPED 收口",
          accepted_failed && run_cli(root, L"auto-temporary-failed-unmount",
              L"unmount " + failed_mount_text + L" --json", job, 0, &failed_unmount) &&
          json_has(failed_unmount, "ok", "true") &&
          json_has(failed_unmount, "mount_state", "\"stopped\""));
    CliResult failed_status;
    fastfs_service_persistent_mount_operation_reply after_failed_remove{};
    check("FAILED 收口后 Service 为 Removed 且写入完整退役事实",
          accepted_failed && run_cli(root, L"auto-temporary-failed-status",
              L"status " + failed_mount_text + L" --json", job, 0, &failed_status) &&
          json_service_mount_status(failed_status, failed_mount_text, "stopped") &&
          failed_service_status && fm::query_persistent_mount_operation_status_with_service(
              std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + suffix, observer,
              failed_plan.request_key, 10000, &after_failed_remove,
              &failed_operation_status, &failed_plan_error) &&
          failed_operation_status == FASTFS_STATUS_OK &&
          after_failed_remove.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
          after_failed_remove.journal_revision > failed_operation.journal_revision &&
          fastfs_runtime_id_equal(&after_failed_remove.mount_id, &failed_mount) &&
          failed_record_loaded &&
          fm::load_manager_mount_retirement(paths, identity, failed_plan.request_key,
              &failed_retirement, &failed_plan_error) == FASTFS_STATUS_OK &&
          failed_retirement.disposition == fm::MountRequestTerminalDisposition::Released &&
          failed_retirement.proof.frontend_stopped &&
          failed_retirement.proof.worker_exited &&
          failed_retirement.proof.owner_joined &&
          failed_retirement.proof.claim_released &&
          failed_retirement.proof.directory_retained &&
          failed_retirement.directory == failed_record.lease.directory);
    fastfs_service_persistent_mount_operation_terminal_reply failed_terminal{};
    fastfs_status_t failed_terminal_status = FASTFS_STATUS_INTERNAL;
    check("FAILED 收口的独立 Service 投影有当前 epoch 精确死亡及 owner/claim 释放证明",
          failed_plan_read && fm::query_persistent_mount_operation_terminal_with_service(
              std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + suffix, observer,
              failed_plan.request_key, 10000, &failed_terminal, &failed_terminal_status,
              &failed_plan_error) && failed_terminal_status == FASTFS_STATUS_OK &&
          failed_terminal.terminal_state == FASTFS_OPERATION_TERMINAL_REMOVED &&
          failed_terminal.worker_observation == FASTFS_OPERATION_WORKER_EXACT_DEAD &&
          failed_terminal.owner_disposition == FASTFS_OPERATION_OWNER_NONE &&
          failed_terminal.owner_released == 1 && failed_terminal.claim_released == 1 &&
          failed_terminal.record_service_epoch == service_epoch &&
          failed_terminal.current_service_epoch == service_epoch &&
          failed_terminal.registration_epoch == service_epoch &&
          failed_terminal.record_revision == after_failed_remove.journal_revision);
    fm::ManagerMountDirectoryProbe failed_directory_after;
    check("FAILED 收口后保留同一个实际目录 identity",
          failed_record_loaded && fm::probe_manager_mount_directory(failed_mount_path,
              &failed_directory_after, &failed_record_error) &&
          failed_directory_after.directory == failed_directory_before.directory &&
          failed_directory_after.directory == failed_record.lease.directory);
    CliResult failed_unmount_again;
    check("FAILED 收口后的重复 UNMOUNT 幂等且仍为 STOPPED",
          accepted_failed && run_cli(root, L"auto-temporary-failed-unmount-again",
              L"unmount " + failed_mount_text + L" --json", job, 0, &failed_unmount_again) &&
          json_has(failed_unmount_again, "ok", "true") &&
          json_has(failed_unmount_again, "mount_state", "\"stopped\""));
    check("负向验收只停止本轮 test-core Service 原始 HANDLE",
        SetEvent(service_stop) && service.wait(0));
    CliResult unavailable;
    const auto before = GetTickCount64();
    check("Service 不可用时 LIST 有界失败，不返回部分 records",
        run_cli(root, L"unavailable-list", L"list --json", job, 5, &unavailable) &&
        json_has(unavailable, "ok", "false") &&
        !json_has(unavailable, "records", "[") && GetTickCount64() - before < 5000);
    const auto bad = paths.root + L"\\caller-mount-outbox\\bad.fmo";
    check("仅在本轮 outbox 创建错误索引负向 fixture", CreateDirectoryW(bad.c_str(), nullptr) != FALSE);
    Handle pipe(connect(fm::manager_pipe_name_for(identity, suffix)));
    fastfs_manager_hello hello;
    fastfs_manager_hello_init(&hello); hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
    hello.client_instance_id = id(0xe2);
    fastfs_manager_reply hello_reply{};
    fastfs_manager_mount_list_reply reply{};
    check("损坏索引返回 typed INVALID_DATA/零 records，而非断开或部分成功",
        pipe.valid() && transact(pipe.value, FASTFS_MANAGER_MESSAGE_HELLO, wire(hello), &hello_reply) &&
        hello_reply.status == FASTFS_STATUS_OK &&
        transact(pipe.value, FASTFS_MANAGER_MESSAGE_LIST, {}, &reply) &&
        reply.status == FASTFS_STATUS_INVALID_DATA && reply.record_count == 0);
    pipe.reset();
    CliResult corrupt_list;
    check("实际 CLI 对损坏索引返回 exit 5/失败 JSON，无部分列表",
        run_cli(root, L"corrupt-list", L"list --json", job, 5, &corrupt_list) &&
        json_has(corrupt_list, "ok", "false") && !json_has(corrupt_list, "records", "[") &&
        json_has(corrupt_list, "message", "\"Manager LIST 被拒绝\""));
}

int service_child(const wchar_t *pipe, const wchar_t *root, const wchar_t *event_name)
{
    const std::wstring endpoint(pipe), state(root);
    if (endpoint.find(FASTFS_SERVICE_TEST_PIPE_PREFIX) != 0 ||
        endpoint == FASTFS_SERVICE_PIPE_NAME || state.empty()) return 2;
    fm::UserSessionIdentity identity;
    std::string error;
    // 只写本轮唯一 fixture 的诊断，不依赖隐藏子进程的 console stdout。
    Handle diagnostic(CreateFileW((state + L"\\service-child.log").c_str(),
        GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    std::FILE *trace = _wfreopen((state + L"\\service-trace.log").c_str(), L"w", stderr);
    if (trace) std::setvbuf(trace, nullptr, _IONBF, 0);
    const auto report = [&](const std::string &message) {
        DWORD written = 0;
        if (diagnostic.valid()) WriteFile(diagnostic.value, message.data(),
            static_cast<DWORD>(message.size()), &written, nullptr);
    };
    Handle stop(OpenEventW(SYNCHRONIZE, FALSE, event_name));
    if (!stop.valid() || !fm::capture_current_user_session(&identity) ||
        !fs::configure_test_program_data_root(state, &error)) {
        report("state/event/identity: " + error + " platform=" + std::to_string(GetLastError()));
        return 3;
    }
    report("test ProgramData configured\n");
    fs::ServiceHost host(endpoint);
    const bool configured = host.configure_test_machine_store_parent(
            state + L"\\PlyFS\\service\\machine", &error) &&
        host.configure_test_persistent_mount_catalog_broker_sid(identity.user_sid, &error) &&
        host.configure_test_persistent_worker_supervisor(&error, {},
            module_directory() + L"\\plyfs-worker.exe", state + L"\\worker-runtime") &&
        host.configure_test_persistent_worker_stop_on_service_stop(&error);
    if (!configured || !host.start()) {
        report("SERVICE_ERROR=" + error + " platform=" +
            std::to_string(host.last_platform_error()) + "\n");
        std::printf("SERVICE_ERROR=%s platform=%lu\n", error.c_str(), host.last_platform_error());
        return 3;
    }
    HANDLE waits[] = {host.stop_event(), stop.value};
    WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    host.request_stop();
    host.stop();
    return 0;
}
} // namespace

int wmain(int argc, wchar_t **argv)
{
    // 必须在任何 sandbox、Job 或 pipe 创建之前拒绝外部 Service。
    if (environment_present(L"FASTFS_TEST_EXTERNAL_SERVICE")) {
        std::printf("FASTFS_TEST_EXTERNAL_SERVICE 已设置；未创建 sandbox 或连接 pipe。\n");
        return 1;
    }
    if (argc == 5 && std::wcscmp(argv[1], L"--service-child") == 0)
        return service_child(argv[2], argv[3], argv[4]);
    const bool cli_mode = argc == 2 && std::wcscmp(argv[1], L"--cli-lifecycle") == 0;
    const bool explorer_mode = argc == 2 && std::wcscmp(argv[1], L"--shell-explorer-lifecycle") == 0;
    const bool operation_probe = argc == 2 && std::wcscmp(argv[1], L"--shell-operation-probe") == 0;
    const bool shell_mode = explorer_mode || operation_probe || (argc == 2 && std::wcscmp(argv[1], L"--shell-lifecycle") == 0);
    if (argc != 1 && !cli_mode && !shell_mode) return 2;

    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job.valid() || !SetInformationJobObject(job.value,
            JobObjectExtendedLimitInformation, &limits, sizeof(limits))) return 1;
    const auto manager_image = module_directory() + L"\\plyfs-manager.exe";
    {
        Child rejected;
        check("固定生产 pipe override 在 Host 启动前 exit 2",
              rejected.start(manager_image, L"--console --service-pipe " +
                  quoted(FASTFS_SERVICE_PIPE_NAME), job.value) && rejected.wait(2));
        Child invalid;
        check("测试 pipe 非法字符在 Host 启动前 exit 2",
              invalid.start(manager_image, L"--console --service-pipe " +
                  quoted(std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + L"bad/slash"),
                  job.value) && invalid.wait(2));
        Child oversized;
        check("测试 pipe suffix 超过 namespace 的 64 字符上限时 exit 2",
              oversized.start(manager_image, L"--console --service-pipe " +
                  quoted(std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + std::wstring(65, L'a')),
                  job.value) && oversized.wait(2));
        Child empty;
        check("空测试 pipe suffix 在 Host 启动前 exit 2",
              empty.start(manager_image, L"--console --service-pipe " +
                  quoted(FASTFS_SERVICE_TEST_PIPE_PREFIX), job.value) && empty.wait(2));
        Environment external(L"FASTFS_TEST_EXTERNAL_SERVICE", L"1");
        Child probe;
        check("external-Service 开关在创建 sandbox/pipe 前 exit 1",
              external.changed && probe.start(module_path(), L"", job.value) && probe.wait(1));
    }

    uint8_t administrator_sid[SECURITY_MAX_SID_SIZE]{};
    DWORD administrator_size = sizeof(administrator_sid);
    BOOL administrator_enabled = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
            administrator_sid, &administrator_size) ||
        !CheckTokenMembership(nullptr, administrator_sid, &administrator_enabled)) return 1;
    if (!administrator_enabled) {
        std::printf("SKIP: 隔离真实 readonly ProjFS provider 需要启用的 Administrators token；"
                    "负向门禁已完成，未创建 mount fixture。\n");
        return g_failures ? 1 : 77;
    }

    const auto suffix = std::wstring(cli_mode ? L"FA06." : L"FA07.") +
        std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const auto root = module_directory() + L"\\test-work\\test_fastfs_manager_mount-" + suffix;
    const auto state = root + L"\\service-state", runtime = root + L"\\manager-runtime";
    const auto source = root + L"\\source", cache = root + L"\\cache";
    const auto endpoint = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) + suffix;
    const auto service_event_name = L"Local\\FastFS.Test." + suffix;
    const auto manager_event_name = L"Local\\FastFS.Manager.Test." + suffix;
    fm::UserSessionIdentity identity;
    const bool roots = fm::capture_current_user_session(&identity) &&
        make_directory(root) && make_directory(state) &&
        make_directory(state + L"\\PlyFS") && make_directory(state + L"\\PlyFS\\service") &&
        protect_service_directory(state + L"\\PlyFS\\service", identity.user_sid.data(), true) &&
        make_directory(state + L"\\PlyFS\\service\\machine") &&
        protect_service_directory(state + L"\\PlyFS\\service\\machine",
                                  identity.user_sid.data(), true) &&
        make_directory(state + L"\\worker-runtime") && make_directory(runtime) &&
        protect_service_directory(runtime, identity.user_sid.data()) &&
        make_directory(source) && make_directory(cache) && write_proof(source + L"\\proof.txt");
    check("唯一 Service/Manager/Worker/cache 根位于本轮 build-tree fixture", roots);
    if (!roots) return 1;
    Environment runtime_env(L"FASTFS_MANAGER_RUNTIME_ROOT", runtime);
    Environment cache_env(L"UNIONFS_CACHE_DIR", cache);
    // ZIP 会实例化 CacheStore，旧 sidecar 迁移源必须同样隔离。
    Environment legacy_env(L"UNIONFS_SIDECAR_DIR", cache);
    check("隔离 runtime/current/legacy cache 注入成功", runtime_env.changed && cache_env.changed && legacy_env.changed);
    std::printf("TEST_ROOT=%ls\nSERVICE_PIPE=%ls\nSERVICE_HOST=%ls --service-child\n",
                root.c_str(), endpoint.c_str(), module_path().c_str());
    Handle service_stop(CreateEventW(nullptr, TRUE, FALSE, service_event_name.c_str()));
    Handle manager_stop(CreateEventW(nullptr, TRUE, FALSE, manager_event_name.c_str()));
    Child service, manager;
    const auto manager_args = L"--console --service-pipe " + quoted(endpoint) +
        L" --stop-event " + quoted(manager_event_name);
    const bool started = runtime_env.changed && cache_env.changed && legacy_env.changed && service_stop.valid() &&
        manager_stop.valid() && service.start(module_path(), L"--service-child " +
            quoted(endpoint) + L" " + quoted(state) + L" " + quoted(service_event_name), job.value);
    check("仅启动无 SCM 入口的隔离 test-core Service 子进程", started);
    fastfs_service_reply capabilities{};
    fastfs_status_t service_status = FASTFS_STATUS_INTERNAL;
    std::string error;
    check("唯一 Service pipe 公告持久/临时 operation 能力",
          started && fm::query_service_capabilities_with_service(endpoint, 10000,
              &capabilities, &service_status, &error) && service_status == FASTFS_STATUS_OK &&
          fastfs_capabilities_satisfy(capabilities.capabilities,
              FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_V1 |
              FASTFS_SERVICE_CAP_TEMPORARY_MOUNT_OPERATION_V1 |
              FASTFS_SERVICE_CAP_PERSISTENT_MOUNT_OPERATION_TERMINAL_V1, nullptr));
    fm::ManagerRegistrationLease observer;
    const auto observer_id = id(0xe1);
    const bool observer_ready = started && fm::register_manager_with_service(endpoint,
        observer_id, 10000, &observer, &service_status, &error);
    check("隔离观察者只在本轮 Service 注册", observer_ready && observer.valid);
    check("Manager CLI 使用同一 test pipe 启动", started &&
          manager.start(manager_image, manager_args, job.value));
    const auto public_pipe = fm::manager_pipe_name_for(identity, suffix);
    check("测试 Manager public pipe 与产品默认名称不同",
          !public_pipe.empty() && public_pipe != fm::manager_pipe_name_for(identity));
    check("Manager namespace 拒绝路径分隔符",
          fm::manager_pipe_name_for(identity, L"invalid/slash").empty());
    Handle pipe(connect(public_pipe));
    check("可连接唯一测试 Manager public pipe", pipe.valid());
    fastfs_manager_hello hello;
    fastfs_manager_hello_init(&hello);
    hello.client_kind = FASTFS_MANAGER_CLIENT_TEST;
    hello.client_instance_id = id(0x11);
    fastfs_manager_reply hello_reply{};
    check("Manager HELLO 证明注册成功", pipe.valid() &&
          transact(pipe.value, FASTFS_MANAGER_MESSAGE_HELLO, wire(hello), &hello_reply) &&
          hello_reply.status == FASTFS_STATUS_OK && hello_reply.registration_valid);

    if (shell_mode) {
        // 不让预检客户端占用串行 listener，真实 Invoke/helper 会建立各自的连接。
        pipe.reset();
        if (observer_ready && hello_reply.status == FASTFS_STATUS_OK)
            shell_lifecycle(root, state, runtime, suffix, job.value, identity, observer, explorer_mode, operation_probe);
        check("测试 Manager 有界优雅停止", SetEvent(manager_stop.value) && manager.wait(0, 15000));
        check("隔离 test-core Service 有界优雅停止", SetEvent(service_stop.value) && service.wait(0));
        std::printf("%s %s: %u PASS / %u FAIL / %u total\n", operation_probe ? "FA07.07" : "FA07.04",
            explorer_mode ? "Explorer" : "Invoke",
            g_tests - g_failures, g_failures, g_tests);
        return g_failures ? 1 : 0;
    }

    struct OpenTrace {
        bool valid = false;
        fastfs_request_key key{};
        fastfs_mount_id mount{};
        std::wstring path;
        fm::OpenMountExchange exchange;
        fm::ManagerMountRequestRecord record{};
        fm::MountRequestAcceptance acceptance{};
        uint64_t ready_revision = 0;
        Handle worker_handle;
    } accepted_trace;

    if (!cli_mode) {
        fastfs_request_key open_key;
        fastfs_manager_open_key_init(&open_key);
        open_key.client_id = id(0xd1);
        open_key.request_id = id(0xd2);
        fm::OpenMountExchange open;
        check("OPEN_MOUNT 使用消息 17 与独立 frame id",
              fm::prepare_open_mount_exchange(open_key, "D:\\FA06.05-missing-source\\image.dwarfs",
                  id(0xd3), &open));
        fm::OpenMountReply rejected;
        check("真实隔离 Manager 的 OPEN_MOUNT 进入发布腿，不再是无副作用 UNSUPPORTED",
              pipe.valid() && transact_open_mount(pipe.value, open, &rejected) &&
              rejected.facts.status != FASTFS_STATUS_UNSUPPORTED);
        check("相同 OPEN 原始请求重试被 authority 判为占用，不伪造受理成功",
              pipe.valid() && transact_open_mount(pipe.value, open, &rejected) &&
              rejected.facts.status == FASTFS_STATUS_BUSY && rejected.facts.disposition == 0);
        auto malformed = open.payload;
        malformed.push_back(0);
        fastfs_manager_open_mount_reply invalid{};
        check("未知 payload 尾部在 handler 中以 PROTOCOL 拒绝",
              pipe.valid() && transact(pipe.value, FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, malformed, &invalid) &&
              invalid.status == FASTFS_STATUS_PROTOCOL &&
              fastfs_manager_open_mount_reply_is_valid(&invalid, sizeof(invalid)));
        check("截断 OPEN header 返回规范零事实 PROTOCOL",
              pipe.valid() && transact(pipe.value, FASTFS_MANAGER_MESSAGE_OPEN_MOUNT, {}, &invalid) &&
              invalid.status == FASTFS_STATUS_PROTOCOL &&
              fastfs_manager_open_mount_reply_is_valid(&invalid, sizeof(invalid)));
        fastfs_manager_mount_list_reply empty{};
        check("OPEN 拒绝后 LIST 仍无 mount 事实",
              pipe.valid() && transact(pipe.value, FASTFS_MANAGER_MESSAGE_LIST, {}, &empty) &&
              empty.status == FASTFS_STATUS_OK && empty.record_count == 0);
        check("OPEN 已入账：自动目录与请求 journal 都已建立（占用可由终态退役释放）",
              GetFileAttributesW((runtime + L"\\mounts-v1").c_str()) != INVALID_FILE_ATTRIBUTES &&
              GetFileAttributesW((runtime + L"\\mount-request-journal-v1").c_str()) != INVALID_FILE_ATTRIBUTES);

        fastfs_request_key accepted_key;
        fastfs_manager_open_key_init(&accepted_key);
        accepted_key.client_id = id(0xd4);
        accepted_key.request_id = id(0xd5);
        fm::OpenMountExchange accepted_open;
        const bool accepted_request = fm::prepare_open_mount_exchange(
            accepted_key, utf8(source), id(0xd6), &accepted_open);
        fm::OpenMountReply accepted;
        const bool accepted_wire = pipe.valid() && accepted_request &&
            transact_open_mount(pipe.value, accepted_open, &accepted);
        int mount_point_size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            accepted.mount_point.data(), static_cast<int>(accepted.mount_point.size()),
            nullptr, 0);
        std::wstring accepted_mount_point(mount_point_size > 0 ? mount_point_size : 0, L'\0');
        if (mount_point_size > 0) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            accepted.mount_point.data(), static_cast<int>(accepted.mount_point.size()),
            accepted_mount_point.data(), mount_point_size);
        const DWORD accepted_attributes = GetFileAttributesW(accepted_mount_point.c_str());
        check("真实 source 的 OPEN 首次受理返回 OK/STARTING/accepted_new",
              accepted_wire && accepted.facts.status == FASTFS_STATUS_OK &&
              accepted.facts.mount_state == FASTFS_MOUNT_STATE_STARTING &&
              accepted.facts.disposition == FASTFS_MANAGER_OPEN_MOUNT_ACCEPTED_NEW);
        check("OPEN 首次受理保留原 key、非零 mount-id、实际 mount 目录与 wire span",
              accepted_wire && fastfs_request_key_is_valid(&accepted.facts.request_key) &&
              fastfs_request_key_equal(&accepted.facts.request_key, &accepted_key) &&
              !fastfs_runtime_id_is_zero(&accepted.facts.mount_id) &&
              accepted.facts.mount_point.offset == sizeof(accepted.facts) &&
              accepted.facts.mount_point.size == accepted.mount_point.size() &&
              !accepted_mount_point.empty() &&
              accepted_mount_point.find(runtime + L"\\mounts-v1\\") == 0 &&
              accepted_attributes != INVALID_FILE_ATTRIBUTES &&
              (accepted_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
        fastfs_service_persistent_mount_operation_reply accepted_operation{};
        fw::WorkerSessionSnapshot accepted_snapshot;
        bool accepted_ready = false;
        const ULONGLONG accepted_deadline = GetTickCount64() + 30000;
        do {
            fastfs_status_t accepted_status = FASTFS_STATUS_INTERNAL;
            if (accepted_wire && observer_ready &&
                fm::query_persistent_mount_operation_status_with_service(
                    endpoint, observer, accepted_key, 1000, &accepted_operation,
                    &accepted_status, &error) && accepted_status == FASTFS_STATUS_OK &&
                accepted_operation.status == FASTFS_STATUS_OK &&
                accepted_operation.operation_state ==
                    FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
                fastfs_runtime_id_equal(&accepted_operation.mount_id,
                                        &accepted.facts.mount_id)) {
                accepted_ready = worker_snapshot(state + L"\\worker-runtime",
                    accepted.facts.mount_id, &accepted_snapshot);
                if (accepted_ready) break;
            }
            Sleep(100);
        } while (GetTickCount64() < accepted_deadline);
        const uint64_t accepted_revision = accepted_operation.journal_revision;
        check("首次 OPEN 的 Service operation 到达 READY 且 Worker 可观察",
              accepted_ready && accepted_revision != 0);
        if (accepted_ready) {
            fm::ManagerRuntimePaths open_paths{runtime,
                runtime + L"\\sessions", runtime + L"\\manager.json"};
            std::string journal_error;
            const auto loaded_record = fm::load_manager_mount_request_record(
                open_paths, identity, accepted_key, &accepted_trace.record, &journal_error);
            const auto loaded_acceptance = fm::load_manager_mount_acceptance(
                open_paths, identity, accepted_key, &accepted_trace.acceptance, &journal_error);
            accepted_trace.valid = loaded_record == FASTFS_STATUS_OK &&
                loaded_acceptance == FASTFS_STATUS_OK &&
                accepted_trace.record.request_kind == FASTFS_MANAGER_MESSAGE_OPEN_MOUNT &&
                accepted_trace.acceptance.disposition == fm::MountRequestAcceptanceDisposition::Accepted &&
                accepted_trace.acceptance.accepted_revision != 0 &&
                accepted_trace.acceptance.accepted_revision <= accepted_revision;
            accepted_trace.key = accepted_key;
            accepted_trace.mount = accepted.facts.mount_id;
            accepted_trace.path = accepted_mount_point;
            accepted_trace.exchange = accepted_open;
            accepted_trace.ready_revision = accepted_revision;
            accepted_trace.worker_handle.reset(OpenProcess(
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                accepted_snapshot.process_id));
            FILETIME creation{}, exit_time{}, kernel{}, user{};
            ULARGE_INTEGER creation_value{};
            const bool process_times = accepted_trace.worker_handle.valid() &&
                GetProcessTimes(accepted_trace.worker_handle.value, &creation,
                    &exit_time, &kernel, &user) != FALSE;
            if (process_times) {
                creation_value.LowPart = creation.dwLowDateTime;
                creation_value.HighPart = creation.dwHighDateTime;
            }
            check("OPEN READY 时受理事实、原始记录与精确 Worker 身份一致",
                  accepted_trace.valid &&
                  fastfs_request_key_equal(&accepted_trace.record.lease.request_key, &accepted_key) &&
                  fastfs_runtime_id_equal(&accepted_trace.record.lease.mount_id, &accepted.facts.mount_id) &&
                  accepted_trace.record.lease.path == accepted_mount_point &&
                  accepted_trace.record.original_payload == accepted_open.payload &&
                  fastfs_request_key_equal(&accepted_trace.acceptance.request_key, &accepted_key) &&
                  fastfs_runtime_id_equal(&accepted_trace.acceptance.mount_id,
                                          &accepted_trace.record.lease.mount_id) &&
                  accepted_trace.acceptance.path == accepted_trace.record.lease.path &&
                  accepted_trace.acceptance.service_epoch == observer.service_epoch &&
                  accepted_trace.acceptance.directory == accepted_trace.record.lease.directory &&
                  accepted_trace.worker_handle.valid() && process_times &&
                  creation_value.QuadPart == accepted_snapshot.process_creation_time &&
                  parent_pid(accepted_snapshot.process_id) == service.pid &&
                  accepted_snapshot.registration_valid &&
                  accepted_snapshot.service_epoch == observer.service_epoch);
        }
        fm::OpenMountReply replay;
        const bool replay_wire = pipe.valid() && accepted_wire &&
            transact_open_mount(pipe.value, accepted_trace.exchange, &replay);
        fw::WorkerSessionSnapshot replay_snapshot;
        check("同 key 同 raw payload OPEN 重放返回 REPLAYED/READY 且复用 mount/path/Worker",
              replay_wire && replay.facts.status == FASTFS_STATUS_OK &&
              replay.facts.disposition == FASTFS_MANAGER_OPEN_MOUNT_REPLAYED &&
              replay.facts.mount_state == FASTFS_MOUNT_STATE_READY &&
              fastfs_request_key_equal(&replay.facts.request_key, &accepted_key) &&
              fastfs_runtime_id_equal(&replay.facts.mount_id, &accepted.facts.mount_id) &&
              replay.mount_point == accepted.mount_point && accepted_ready &&
              worker_snapshot(state + L"\\worker-runtime", replay.facts.mount_id,
                              &replay_snapshot) &&
              replay_snapshot.process_id == accepted_snapshot.process_id &&
              replay_snapshot.process_creation_time == accepted_snapshot.process_creation_time);
        fastfs_service_persistent_mount_operation_reply after_replay_operation{};
        fastfs_status_t after_replay_status = FASTFS_STATUS_INTERNAL;
        const bool after_replay = observer_ready &&
            fm::query_persistent_mount_operation_status_with_service(
                endpoint, observer, accepted_key, 10000, &after_replay_operation,
                &after_replay_status, &error);
        check("OPEN 重放不改变 Service operation revision",
              after_replay && after_replay_status == FASTFS_STATUS_OK &&
              after_replay_operation.status == FASTFS_STATUS_OK &&
              after_replay_operation.operation_state ==
                  FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
              fastfs_request_key_equal(&after_replay_operation.request_key, &accepted_key) &&
              fastfs_runtime_id_equal(&after_replay_operation.mount_id,
                                      &accepted.facts.mount_id) &&
              after_replay_operation.service_epoch == observer.service_epoch &&
              after_replay_operation.journal_revision == accepted_revision);
        fm::OpenMountExchange changed_open;
        const bool changed_request = fm::prepare_open_mount_exchange(
            accepted_key, utf8(source) + "\\proof.txt", id(0xd7), &changed_open);
        fm::OpenMountReply changed_reply;
        const bool changed_wire = pipe.valid() && changed_request &&
            transact_open_mount(pipe.value, changed_open, &changed_reply);
        check("同 key 改 source 的 OPEN 返回 ALREADY_EXISTS 零事实",
              changed_wire && changed_reply.facts.status == FASTFS_STATUS_ALREADY_EXISTS &&
              changed_reply.facts.disposition == 0 &&
              fastfs_runtime_id_is_zero(&changed_reply.facts.mount_id) &&
              changed_reply.mount_point.empty());
        fastfs_service_persistent_mount_operation_reply after_conflict_operation{};
        fastfs_status_t after_conflict_status = FASTFS_STATUS_INTERNAL;
        const bool after_conflict = observer_ready &&
            fm::query_persistent_mount_operation_status_with_service(
                endpoint, observer, accepted_key, 10000, &after_conflict_operation,
                &after_conflict_status, &error);
        check("同 key 改 source 不改变原 Service operation/Worker",
              after_conflict && after_conflict_status == FASTFS_STATUS_OK &&
              after_conflict_operation.status == FASTFS_STATUS_OK &&
              after_conflict_operation.operation_state ==
                  FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
              fastfs_request_key_equal(&after_conflict_operation.request_key, &accepted_key) &&
              fastfs_runtime_id_equal(&after_conflict_operation.mount_id,
                                      &accepted.facts.mount_id) &&
              after_conflict_operation.service_epoch == observer.service_epoch &&
              after_conflict_operation.journal_revision == accepted_revision &&
              worker_snapshot(state + L"\\worker-runtime", accepted.facts.mount_id,
                              &replay_snapshot) &&
              replay_snapshot.process_id == accepted_snapshot.process_id &&
              replay_snapshot.process_creation_time == accepted_snapshot.process_creation_time);
    }

    if (cli_mode) {
        // 关闭诊断 raw IPC；验收主体必须使用真实 fastfsctl EXE。
        pipe.reset();
        cli_lifecycle(root, state, source, suffix, manager_image, manager_args,
                      job.value, &manager, service, observer.service_epoch, observer, service_stop.value);
    } else for (bool persistent : {false, true}) {
        const auto mount = root + (persistent ? L"\\persistent-mount" : L"\\temporary-mount");
        fastfs::security::ReadonlyMountRoot carrier;
        const bool carrier_ready = carrier.open(mount, true, false, &error);
        carrier.reset();
        check("本轮 readonly mount carrier 已准备", carrier_ready);
        fastfs::security::ReadonlyMountRoot provider_preflight;
        const bool provider_ready = carrier_ready && provider_preflight.open(mount, false, true, &error);
        provider_preflight.reset();
        check("隔离 provider token 具备严格 readonly carrier 所需写权限", provider_ready);
        fastfs_request_key key;
        auto payload = mount_payload(source, mount, persistent, &key);
        auto *request = reinterpret_cast<fastfs_manager_mount_request *>(payload.data());
        check("构造符合当前合同的 MOUNT payload",
              fastfs_manager_mount_request_is_valid(request, payload.size()));
        fastfs_manager_mount_reply reply{};
        bool ready = false;
        if (pipe.valid() && provider_ready) {
            const ULONGLONG deadline = GetTickCount64() + 30000;
            do {
                if (!transact(pipe.value, FASTFS_MANAGER_MESSAGE_MOUNT, payload, &reply) ||
                    reply.status != FASTFS_STATUS_OK) break;
                ready = reply.mount_state == FASTFS_MOUNT_STATE_READY;
                if (ready) break;
                Sleep(100);
            } while (GetTickCount64() < deadline);
        }
        std::printf("MOUNT lifetime=%s status=%u state=%u\n",
                    persistent ? "persistent" : "temporary", reply.status, reply.mount_state);
        check("MOUNT 经 Service operation SUBMIT 到达 READY", ready &&
              fastfs_manager_mount_reply_is_valid(&reply) && !fastfs_runtime_id_is_zero(&reply.mount_id));
        fw::WorkerSessionSnapshot snapshot;
        const bool snapshot_ready = ready && worker_snapshot(state + L"\\worker-runtime",
                                                            reply.mount_id, &snapshot);
        Handle worker(snapshot_ready ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                                   FALSE, snapshot.process_id) : nullptr);
        FILETIME creation{}, exit{}, kernel{}, user{};
        ULARGE_INTEGER creation_value{};
        if (worker.valid() && GetProcessTimes(worker.value, &creation, &exit, &kernel, &user)) {
            creation_value.LowPart = creation.dwLowDateTime;
            creation_value.HighPart = creation.dwHighDateTime;
        }
        check("真实 Worker 原始身份匹配且由隔离 Service 创建",
              snapshot_ready && worker.valid() && parent_pid(snapshot.process_id) == service.pid &&
              creation_value.QuadPart == snapshot.process_creation_time &&
              snapshot.registration_valid && snapshot.service_epoch == observer.service_epoch);
        check("真实 ProjFS 内容读取正确", ready && read_proof(mount + L"\\proof.txt"));
        fastfs_service_persistent_mount_operation_reply operation{};
        check("Service STATUS 证明同一 mount 的 durable READY",
              observer_ready && ready && fm::query_persistent_mount_operation_status_with_service(
                  endpoint, observer, key, 10000, &operation, &service_status, &error) &&
              service_status == FASTFS_STATUS_OK &&
              operation.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
              fastfs_runtime_id_equal(&operation.mount_id, &reply.mount_id));
        fastfs_manager_mount_reply replay{};
        fw::WorkerSessionSnapshot replay_snapshot;
        check("相同 key 重放 READY 且不产生第二个 Worker",
              ready && transact(pipe.value, FASTFS_MANAGER_MESSAGE_MOUNT, payload, &replay) &&
              replay.status == FASTFS_STATUS_OK && replay.mount_state == FASTFS_MOUNT_STATE_READY &&
              fastfs_runtime_id_equal(&replay.mount_id, &reply.mount_id) &&
              worker_snapshot(state + L"\\worker-runtime", reply.mount_id, &replay_snapshot) &&
              replay_snapshot.process_id == snapshot.process_id &&
              replay_snapshot.process_creation_time == snapshot.process_creation_time);
        auto changed = mount_payload(source, mount + L"-changed", persistent, &key);
        fastfs_manager_mount_reply conflict{};
        const bool conflict_received = ready &&
            transact(pipe.value, FASTFS_MANAGER_MESSAGE_MOUNT, changed, &conflict);
        std::printf("CONFLICT lifetime=%s received=%u status=%u state=%u\n",
                    persistent ? "persistent" : "temporary", conflict_received,
                    conflict.status, conflict.mount_state);
        // FA10 Service operation 将 journal Conflict 映射为 BUSY；这是当前
        // MOUNT 的 fail-closed 合同，不能套用旧 Manager-owned ALREADY_EXISTS。
        check("同 key 改变目标路径按 Service operation 合同返回 BUSY",
              conflict_received && conflict.status == FASTFS_STATUS_BUSY &&
              fastfs_manager_mount_reply_is_valid(&conflict));
        fw::WorkerSessionSnapshot after_conflict;
        check("冲突请求不替换原 Worker PID/creation-time",
              ready && worker_snapshot(state + L"\\worker-runtime", reply.mount_id,
                                       &after_conflict) &&
              after_conflict.process_id == snapshot.process_id &&
              after_conflict.process_creation_time == snapshot.process_creation_time);
        fastfs_service_persistent_mount_operation_reply conflict_operation{};
        check("冲突请求不改变原 Service operation 的 READY/mount/revision",
              observer_ready && ready && fm::query_persistent_mount_operation_status_with_service(
                  endpoint, observer, key, 10000, &conflict_operation, &service_status, &error) &&
              service_status == FASTFS_STATUS_OK &&
              conflict_operation.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_READY &&
              fastfs_runtime_id_equal(&conflict_operation.mount_id, &operation.mount_id) &&
              conflict_operation.journal_revision == operation.journal_revision);
        if (persistent && ready) {
            pipe.reset();
            check("只终止本测试 Manager 并等待原始 HANDLE 退出",
                  TerminateProcess(manager.process.value, 23) && manager.wait(23));
            check("持久 Worker 在 Manager 退出后仍存活且可读",
                  worker.valid() && WaitForSingleObject(worker.value, 0) == WAIT_TIMEOUT &&
                  read_proof(mount + L"\\proof.txt"));
            check("新 Manager 在同一隔离 namespace 重启",
                  manager.start(manager_image, manager_args, job.value));
            pipe.reset(connect(public_pipe));
            check("重启 Manager 连接与 HELLO 注册成功", pipe.valid() &&
                  transact(pipe.value, FASTFS_MANAGER_MESSAGE_HELLO, wire(hello), &hello_reply) &&
                  hello_reply.status == FASTFS_STATUS_OK && hello_reply.registration_valid);
            fw::WorkerSessionSnapshot after_restart;
            check("Manager 重启沿用同一 Worker PID/creation-time",
                  worker_snapshot(state + L"\\worker-runtime", reply.mount_id, &after_restart) &&
                  after_restart.process_id == snapshot.process_id &&
                  after_restart.process_creation_time == snapshot.process_creation_time);
            if (accepted_trace.valid && pipe.valid()) {
                fastfs_service_persistent_mount_operation_reply open_service_terminal{};
                fastfs_status_t open_service_status = FASTFS_STATUS_INTERNAL;
                bool open_service_removed = false;
                const ULONGLONG service_deadline = GetTickCount64() + 30000;
                do {
                    if (observer_ready &&
                        fm::query_persistent_mount_operation_status_with_service(
                            endpoint, observer, accepted_trace.key, 1000,
                            &open_service_terminal, &open_service_status, &error) &&
                        open_service_status == FASTFS_STATUS_OK &&
                        open_service_terminal.operation_state ==
                            FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED) {
                        open_service_removed = true;
                        break;
                    }
                    Sleep(100);
                } while (GetTickCount64() < service_deadline);
                fm::ManagerRuntimePaths open_paths{runtime,
                    runtime + L"\\sessions", runtime + L"\\manager.json"};
                fm::MountRequestRetirement before_status_retirement;
                std::string before_status_error;
                check("Manager 重启后 Service 先收口 OPEN 为 Removed 且尚无 fmret",
                      open_service_removed && open_service_terminal.status == FASTFS_STATUS_OK &&
                      fastfs_request_key_equal(&open_service_terminal.request_key,
                          &accepted_trace.key) &&
                      fastfs_runtime_id_equal(&open_service_terminal.mount_id,
                          &accepted_trace.mount) &&
                      open_service_terminal.service_epoch == accepted_trace.acceptance.service_epoch &&
                      open_service_terminal.journal_revision >= accepted_trace.ready_revision &&
                      accepted_trace.worker_handle.valid() &&
                      WaitForSingleObject(accepted_trace.worker_handle.value, 0) == WAIT_OBJECT_0 &&
                      fm::load_manager_mount_retirement(open_paths, identity,
                          accepted_trace.key, &before_status_retirement,
                          &before_status_error) == FASTFS_STATUS_NOT_FOUND);
                fastfs_manager_operation_status_reply open_terminal{};
                const ULONGLONG open_deadline = GetTickCount64() + 30000;
                bool open_removed = false;
                do {
                    if (transact_operation_status(pipe.value, accepted_trace.key, &open_terminal) &&
                        open_terminal.status == FASTFS_STATUS_OK &&
                        open_terminal.operation_state == FASTFS_MANAGER_OPERATION_REMOVED) {
                        open_removed = true;
                        break;
                    }
                    Sleep(100);
                } while (GetTickCount64() < open_deadline);
                check("Manager 重启后 public OPERATION_STATUS 证明原 OPEN 已 REMOVED",
                      open_removed &&
                      fastfs_request_key_equal(&open_terminal.request_key, &accepted_trace.key) &&
                      fastfs_runtime_id_equal(&open_terminal.mount_id, &accepted_trace.mount) &&
                      open_terminal.worker_observation == FASTFS_OPERATION_WORKER_EXACT_DEAD &&
                      open_terminal.terminal_state == FASTFS_OPERATION_TERMINAL_REMOVED &&
                      open_terminal.owner_released != 0 && open_terminal.claim_released != 0 &&
                      accepted_trace.worker_handle.valid() &&
                      WaitForSingleObject(accepted_trace.worker_handle.value, 0) == WAIT_OBJECT_0 &&
                      open_terminal.record_service_epoch == accepted_trace.acceptance.service_epoch &&
                      open_terminal.current_service_epoch == observer.service_epoch &&
                      open_terminal.registration_epoch == observer.service_epoch &&
                      open_terminal.journal_revision >= accepted_trace.ready_revision);
                fm::MountRequestRetirement retirement;
                std::string retirement_error;
                check("原 OPEN 的 fmret 可读且为 Released 五项证明齐全",
                      fm::load_manager_mount_retirement(open_paths, identity,
                          accepted_trace.key, &retirement, &retirement_error) == FASTFS_STATUS_OK &&
                      retirement.disposition == fm::MountRequestTerminalDisposition::Released &&
                      fastfs_request_key_equal(&retirement.request_key, &accepted_trace.key) &&
                      fastfs_runtime_id_equal(&retirement.mount_id, &accepted_trace.mount) &&
                      retirement.path == accepted_trace.path &&
                      retirement.directory == accepted_trace.record.lease.directory &&
                      retirement.proof.frontend_stopped &&
                      retirement.proof.worker_exited && retirement.proof.owner_joined &&
                      retirement.proof.claim_released && retirement.proof.directory_retained);
                fm::OpenMountReply retired_replay;
                const bool retired_replay_wire = transact_open_mount(
                    pipe.value, accepted_trace.exchange, &retired_replay);
                fm::OpenMountExchange retired_changed_open;
                const bool retired_changed_request = fm::prepare_open_mount_exchange(
                    accepted_trace.key, utf8(source) + "\\proof.txt", id(0xd8),
                    &retired_changed_open);
                fm::OpenMountReply retired_changed;
                const bool retired_changed_wire = retired_changed_request &&
                    transact_open_mount(pipe.value, retired_changed_open, &retired_changed);
                fastfs_service_persistent_mount_operation_reply after_retirement_operation{};
                fastfs_status_t after_retirement_status = FASTFS_STATUS_INTERNAL;
                const bool after_retirement = observer_ready &&
                    fm::query_persistent_mount_operation_status_with_service(
                        endpoint, observer, accepted_trace.key, 10000,
                        &after_retirement_operation, &after_retirement_status, &error);
                check("退役后原 OPEN 重放为 BUSY、改 payload 为 ALREADY_EXISTS 零事实",
                      retired_replay_wire && retired_replay.facts.status == FASTFS_STATUS_BUSY &&
                      retired_replay.facts.disposition == 0 &&
                      fastfs_runtime_id_is_zero(&retired_replay.facts.mount_id) &&
                      retired_replay.mount_point.empty() && retired_changed_wire &&
                      retired_changed.facts.status == FASTFS_STATUS_ALREADY_EXISTS &&
                      retired_changed.facts.disposition == 0 &&
                      fastfs_runtime_id_is_zero(&retired_changed.facts.mount_id) &&
                      retired_changed.mount_point.empty() && after_retirement &&
                      after_retirement_status == FASTFS_STATUS_OK &&
                      after_retirement_operation.operation_state ==
                          FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED &&
                      fastfs_request_key_equal(&after_retirement_operation.request_key,
                          &accepted_trace.key) &&
                      fastfs_runtime_id_equal(&after_retirement_operation.mount_id,
                          &accepted_trace.mount) &&
                      after_retirement_operation.service_epoch == observer.service_epoch &&
                      after_retirement_operation.journal_revision == open_terminal.journal_revision &&
                      accepted_trace.worker_handle.valid() &&
                      WaitForSingleObject(accepted_trace.worker_handle.value, 0) == WAIT_OBJECT_0);
            }
        }
        fastfs_manager_mount_control_request control;
        fastfs_manager_mount_control_request_init(&control);
        control.request_key = key;
        control.mount_id = reply.mount_id;
        fastfs_manager_mount_status_reply status{};
        check("Manager STATUS 投影 Service-owned READY",
              ready && pipe.valid() && transact(pipe.value, FASTFS_MANAGER_MESSAGE_STATUS,
                  wire(control), &status) && status.status == FASTFS_STATUS_OK &&
              status.record.mount_state == FASTFS_MOUNT_STATE_READY);
        fastfs_manager_mount_reply removed{};
        bool stopped = false;
        if (ready && pipe.valid()) {
            const ULONGLONG deadline = GetTickCount64() + 30000;
            do {
                if (!transact(pipe.value, FASTFS_MANAGER_MESSAGE_UNMOUNT, wire(control), &removed) ||
                    removed.status != FASTFS_STATUS_OK) break;
                stopped = removed.mount_state == FASTFS_MOUNT_STATE_STOPPED;
                if (stopped) break;
                Sleep(100);
            } while (GetTickCount64() < deadline);
        }
        check("Manager UNMOUNT 经 Service REMOVE 到达 STOPPED", stopped);
        check("Service durable operation 收口为 Removed",
              observer_ready && stopped && fm::query_persistent_mount_operation_status_with_service(
                  endpoint, observer, key, 10000, &operation, &service_status, &error) &&
              service_status == FASTFS_STATUS_OK &&
              operation.operation_state == FASTFS_SERVICE_PERSISTENT_MOUNT_OPERATION_REMOVED);
        check("卸载后精确 Worker HANDLE 已退出",
              worker.valid() && WaitForSingleObject(worker.value, 5000) == WAIT_OBJECT_0);
        check("STOPPED STATUS 与 Service 终态一致",
              stopped && transact(pipe.value, FASTFS_MANAGER_MESSAGE_STATUS, wire(control), &status) &&
              status.status == FASTFS_STATUS_OK && status.record.mount_state == FASTFS_MOUNT_STATE_STOPPED);
    }
    pipe.reset();
    // CLI 负向用例已停止 Service；尚未退役的 FAILED key 会耗尽产品 15s 清理预算。
    // 夹具留出线程 join 余量，只证明进程退出，不把它当作 FAILED 已释放。
    check("测试 Manager 有界优雅停止", SetEvent(manager_stop.value) &&
          manager.wait(0, 15000));
    if (!cli_mode && accepted_trace.valid) {
        fm::ManagerInstance recovery_lock;
        std::string recovery_error;
        const auto acquired = recovery_lock.acquire(&recovery_error, suffix);
        fm::ManagerRuntimePaths recovery_paths{runtime,
            runtime + L"\\sessions", runtime + L"\\manager.json"};
        fm::ManagerMountRequestRecovery recovery;
        const auto recovered = acquired == FASTFS_STATUS_OK &&
            fm::recover_all_manager_mount_request_records(recovery_paths, identity,
                &recovery, &recovery_error) == FASTFS_STATUS_OK;
        fm::MountRequestRetirement retirement;
        fm::ManagerMountRequestRecord record;
        fm::MountRequestAcceptance acceptance;
        const auto retirement_status = fm::load_manager_mount_retirement(
            recovery_paths, identity, accepted_trace.key, &retirement, &recovery_error);
        const auto record_status = fm::load_manager_mount_request_record(
            recovery_paths, identity, accepted_trace.key, &record, &recovery_error);
        const auto acceptance_status = fm::load_manager_mount_acceptance(
            recovery_paths, identity, accepted_trace.key, &acceptance, &recovery_error);
        fm::MountPointLeaseSnapshot absent;
        const auto lease_status = recovered && recovery.leases
            ? recovery.leases->snapshot(accepted_trace.mount, accepted_trace.key, &absent)
            : FASTFS_STATUS_INTERNAL;
        const bool recovered_record = std::any_of(recovery.records.begin(), recovery.records.end(),
            [&](const fm::ManagerMountRequestRecord &item) {
                return fastfs_request_key_equal(&item.lease.request_key, &accepted_trace.key) &&
                    fastfs_runtime_id_equal(&item.lease.mount_id, &accepted_trace.mount);
            });
        const bool recovered_acceptance = std::any_of(recovery.acceptances.begin(),
            recovery.acceptances.end(), [&](const fm::MountRequestAcceptance &item) {
                return fastfs_request_key_equal(&item.request_key, &accepted_trace.key) &&
                    fastfs_runtime_id_equal(&item.mount_id, &accepted_trace.mount);
            });
        const bool recovered_retirement = std::any_of(recovery.retirements.begin(),
            recovery.retirements.end(), [&](const fm::MountRequestRetirement &item) {
                return fastfs_request_key_equal(&item.request_key, &accepted_trace.key) &&
                    fastfs_runtime_id_equal(&item.mount_id, &accepted_trace.mount);
            });
        check("Manager 优雅停止后独占恢复保留 OPEN 原始记录/受理/退役事实且不恢复占用",
              recovered && retirement_status == FASTFS_STATUS_OK &&
              record_status == FASTFS_STATUS_OK && acceptance_status == FASTFS_STATUS_OK &&
              recovered_record && recovered_acceptance && recovered_retirement &&
              lease_status == FASTFS_STATUS_NOT_FOUND &&
              fastfs_request_key_equal(&record.lease.request_key, &accepted_trace.key) &&
              fastfs_runtime_id_equal(&record.lease.mount_id, &accepted_trace.mount) &&
              record.request_kind == accepted_trace.record.request_kind &&
              record.lease.path == accepted_trace.record.lease.path &&
              record.lease.directory == accepted_trace.record.lease.directory &&
              record.original_payload == accepted_trace.record.original_payload &&
              fastfs_request_key_equal(&acceptance.request_key, &accepted_trace.key) &&
              acceptance.disposition == accepted_trace.acceptance.disposition &&
              acceptance.accepted_revision == accepted_trace.acceptance.accepted_revision &&
              acceptance.service_epoch == accepted_trace.acceptance.service_epoch &&
              fastfs_runtime_id_equal(&acceptance.mount_id, &record.lease.mount_id) &&
              acceptance.path == record.lease.path &&
              acceptance.directory == record.lease.directory &&
              retirement.disposition == fm::MountRequestTerminalDisposition::Released &&
              retirement.path == accepted_trace.record.lease.path &&
              retirement.directory == accepted_trace.record.lease.directory);
    }
    check("隔离 test-core Service 有界优雅停止", SetEvent(service_stop.value) && service.wait(0));
    std::printf("%s: %u PASS / %u FAIL / %u total\n",
                cli_mode ? "FA06.02 真实 CLI" : "FA07 新基线",
                g_tests - g_failures, g_failures, g_tests);
    return g_failures ? 1 : 0;
}
