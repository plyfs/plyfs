/**
 * @file test_fastfs_shared_content_store_cross_user.cpp
 *
 * FA10A：真实第二用户 Store domain authorization E2E。
 *
 * 这是一个显式手工测试，不注册到普通 CTest：父进程必须以提升权限运行，
 * 并通过 --peer-pid 指定已登录的第二用户进程。默认测试只启动隔离 console
 * Service，不触碰 SCM/LocalService 生产实例；--production-unbound-lookup
 * 是只读生产 pipe 探针，不发送 STORE_RESERVE，不创建生产 Store domain。
 */
#include "runtime/resources/shared_content_store/service_store_client.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

namespace {

int g_tests = 0;
int g_failures = 0;

#define CHECK(name, expression) do {                                      \
    ++g_tests;                                                            \
    if (expression) {                                                     \
        std::printf("  PASS: %s\n", name);                              \
    } else {                                                              \
        std::printf("  FAIL: %s\n", name);                              \
        ++g_failures;                                                     \
    }                                                                     \
} while (0)

void make_id(fastfs_runtime_id *output, uint8_t seed)
{
    fastfs_runtime_id_init(output);
    for (size_t index = 0; index != sizeof(output->bytes); ++index)
        output->bytes[index] = static_cast<uint8_t>(seed + index + 1);
}

void make_probe_id(fastfs_runtime_id *output, uint8_t seed)
{
    make_id(output, seed);
    const uint64_t nonce = (static_cast<uint64_t>(GetCurrentProcessId()) << 32) ^
        GetTickCount64();
    for (size_t index = 0; index != sizeof(output->bytes); ++index) {
        const uint8_t byte = static_cast<uint8_t>(
            nonce >> ((index % sizeof(nonce)) * 8));
        output->bytes[index] ^= byte;
    }
}

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    const std::wstring path(buffer, length);
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

bool ensure_directory(const std::wstring &path)
{
    if (path.empty()) return false;
    if (CreateDirectoryW(path.c_str(), nullptr) != FALSE) return true;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool write_new_ascii_file(const std::wstring &path, const std::string &value)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = WriteFile(file, value.data(), static_cast<DWORD>(value.size()),
                              &written, nullptr);
    CloseHandle(file);
    return ok != FALSE && written == value.size();
}

bool read_ascii_file(const std::wstring &path, std::string *output)
{
    if (output == nullptr) return false;
    output->clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    char buffer[1024] = {};
    DWORD read = 0;
    const BOOL ok = ReadFile(file, buffer, sizeof(buffer) - 1, &read, nullptr);
    CloseHandle(file);
    if (ok == FALSE) return false;
    output->assign(buffer, read);
    return true;
}

std::wstring ascii_to_wide(const char *value)
{
    if (value == nullptr) return {};
    const int length = MultiByteToWideChar(CP_ACP, 0, value, -1, nullptr, 0);
    if (length <= 1) return {};
    std::wstring output(static_cast<size_t>(length), L'\0');
    if (MultiByteToWideChar(CP_ACP, 0, value, -1, output.data(), length) <= 0)
        return {};
    output.resize(static_cast<size_t>(length - 1));
    return output;
}

bool create_service(const std::wstring &service_path,
                    const std::wstring &event_name,
                    const std::wstring &program_data,
                    const std::wstring &pipe_name,
                    PROCESS_INFORMATION *output)
{
    if (output == nullptr) return false;
    std::memset(output, 0, sizeof(*output));
    const std::wstring command =
        L"\"" + service_path + L"\" --console --stop-event \"" +
        event_name + L"\" --pipe-name \"" + pipe_name + L"\"";
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');

    wchar_t old_buffer[32768] = {};
    const DWORD old_length = GetEnvironmentVariableW(
        L"ProgramData", old_buffer,
        static_cast<DWORD>(sizeof(old_buffer) / sizeof(old_buffer[0])));
    if (SetEnvironmentVariableW(L"ProgramData", program_data.c_str()) == FALSE)
        return false;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    const std::wstring working_directory = module_directory();
    const BOOL created = CreateProcessW(
        nullptr, command_line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
        nullptr, working_directory.empty() ? nullptr : working_directory.c_str(),
        &startup, output);
    if (old_length != 0 && old_length < sizeof(old_buffer) / sizeof(old_buffer[0]))
        SetEnvironmentVariableW(L"ProgramData", old_buffer);
    else
        SetEnvironmentVariableW(L"ProgramData", nullptr);
    return created != FALSE;
}

bool stop_service(PROCESS_INFORMATION *process, HANDLE stop_event)
{
    if (process == nullptr || process->hProcess == nullptr ||
        stop_event == nullptr) return false;
    SetEvent(stop_event);
    const bool exited = WaitForSingleObject(process->hProcess, 5000) == WAIT_OBJECT_0;
    if (!exited) {
        TerminateProcess(process->hProcess, 1);
        WaitForSingleObject(process->hProcess, 2000);
    }
    DWORD exit_code = 1;
    const bool clean = exited &&
        GetExitCodeProcess(process->hProcess, &exit_code) != FALSE &&
        exit_code == 0;
    CloseHandle(process->hThread);
    CloseHandle(process->hProcess);
    process->hThread = nullptr;
    process->hProcess = nullptr;
    return clean;
}

fastfs::shared_content_store::BuildKey make_key(
    const fastfs_runtime_id &cache_domain_id)
{
    fastfs::shared_content_store::BuildKey key;
    key.cache_domain_id = cache_domain_id;
    key.object_domain = fastfs::shared_content_store::ObjectDomain::DecodedFile;
    key.producer = "fa10a.cross-user/v1";
    key.reader_compat_version = 12;
    key.source_identity = {0x31, 0x42, 0x53};
    key.logical_selector = "entry/cross-user.bin";
    for (size_t index = 0; index != key.options_digest.size(); ++index)
        key.options_digest[index] = static_cast<uint8_t>(0x60 + index);
    key.logical_size = 13;
    return key;
}

/* Keep the Windows ABI declaration local to this opt-in test. */
struct NativeStartupInfo final {
    DWORD cb;
    LPWSTR lpReserved;
    LPWSTR lpDesktop;
    LPWSTR lpTitle;
    DWORD dwX;
    DWORD dwY;
    DWORD dwXSize;
    DWORD dwYSize;
    DWORD dwXCountChars;
    DWORD dwYCountChars;
    DWORD dwFillAttribute;
    DWORD dwFlags;
    WORD wShowWindow;
    WORD cbReserved2;
    LPBYTE lpReserved2;
    HANDLE hStdInput;
    HANDLE hStdOutput;
    HANDLE hStdError;
};

struct NativeProcessInformation final {
    HANDLE process;
    HANDLE thread;
    DWORD process_id;
    DWORD thread_id;
};

using CreateProcessWithTokenWFn = BOOL (WINAPI *)(
    HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR,
    NativeStartupInfo *, NativeProcessInformation *);

bool launch_as_peer(DWORD peer_pid,
                    const std::wstring &executable,
                    const std::wstring &command,
                    PROCESS_INFORMATION *output,
                    DWORD *error)
{
    if (output == nullptr) return false;
    std::memset(output, 0, sizeof(*output));
    if (error != nullptr) *error = ERROR_SUCCESS;

    constexpr DWORD kProcessQueryLimitedInformation = 0x1000;
    constexpr DWORD kTokenDuplicate = 0x0002;
    constexpr DWORD kTokenQuery = 0x0008;
    constexpr DWORD kTokenAssignPrimary = 0x0001;
    constexpr DWORD kTokenAdjustDefault = 0x0080;
    constexpr DWORD kTokenAdjustSessionId = 0x0100;
    constexpr DWORD kSecurityImpersonation = 2;
    constexpr DWORD kTokenPrimary = 1;

    HANDLE process = OpenProcess(kProcessQueryLimitedInformation, FALSE, peer_pid);
    if (process == nullptr) {
        if (error != nullptr) *error = GetLastError();
        return false;
    }
    HANDLE source_token = nullptr;
    HANDLE primary_token = nullptr;
    const DWORD source_access = kTokenDuplicate | kTokenQuery;
    if (OpenProcessToken(process, source_access, &source_token) == FALSE) {
        if (error != nullptr) *error = GetLastError();
        CloseHandle(process);
        return false;
    }
    const DWORD primary_access = kTokenAssignPrimary | kTokenDuplicate |
        kTokenQuery | kTokenAdjustDefault | kTokenAdjustSessionId;
    if (DuplicateTokenEx(source_token, primary_access, nullptr,
                          static_cast<SECURITY_IMPERSONATION_LEVEL>(
                              kSecurityImpersonation),
                          static_cast<TOKEN_TYPE>(kTokenPrimary),
                          &primary_token) == FALSE) {
        if (error != nullptr) *error = GetLastError();
        CloseHandle(source_token);
        CloseHandle(process);
        return false;
    }

    HMODULE advapi = LoadLibraryW(L"advapi32.dll");
    auto create_with_token = advapi == nullptr
        ? nullptr
        : reinterpret_cast<CreateProcessWithTokenWFn>(
              GetProcAddress(advapi, "CreateProcessWithTokenW"));
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    NativeStartupInfo startup{};
    startup.cb = sizeof(startup);
    NativeProcessInformation child{};
    const BOOL created = create_with_token != nullptr &&
        create_with_token(primary_token, 0, executable.c_str(),
                          command_line.data(), CREATE_NO_WINDOW, nullptr,
                          module_directory().c_str(), &startup, &child);
    if (created == FALSE) {
        if (error != nullptr) *error = GetLastError();
    } else {
        output->hProcess = child.process;
        output->hThread = child.thread;
        output->dwProcessId = child.process_id;
        output->dwThreadId = child.thread_id;
    }
    if (advapi != nullptr) FreeLibrary(advapi);
    CloseHandle(primary_token);
    CloseHandle(source_token);
    CloseHandle(process);
    return created != FALSE;
}

int cross_user_child(const char *pipe_name, const wchar_t *marker_path)
{
    fastfs_runtime_id client_id;
    fastfs_runtime_id cache_domain_id;
    fastfs_runtime_id request_id;
    make_id(&client_id, 140);
    make_id(&cache_domain_id, 120);
    make_id(&request_id, 160);

    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.service_pipe_name = ascii_to_wide(pipe_name);
    options.client_id = client_id;
    options.cache_domain_id = cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    auto client = fastfs::shared_content_store::ServiceStoreClient::open(
        options, &status, &error);
    if (client == nullptr) {
        const std::string result = "CHILD_OPEN_FAILED|status=" +
            std::to_string(static_cast<int>(status));
        write_new_ascii_file(marker_path, result);
        return 1;
    }

    fastfs::shared_content_store::ServiceStoreReserveResult reserve;
    const bool request_sent = client->reserve(
        make_key(cache_domain_id), request_id, &reserve, &error);
    const bool denied = request_sent &&
        reserve.status == FASTFS_STATUS_ACCESS_DENIED;
    const std::string result = (denied ? "CHILD_RESERVE_DENIED|status=" :
                                "CHILD_RESERVE_UNEXPECTED|status=") +
        std::to_string(static_cast<int>(reserve.status));
    if (!write_new_ascii_file(marker_path, result)) return 1;
    return denied ? 0 : 1;
}

int cross_user_pipe_child(const char *pipe_name, const wchar_t *marker_path)
{
    const std::wstring pipe = ascii_to_wide(pipe_name);
    HANDLE handle = CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                nullptr, OPEN_EXISTING, 0, nullptr);
    if (handle == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY) {
        if (WaitNamedPipeW(pipe.c_str(), 3000) != FALSE) {
            handle = CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                 nullptr, OPEN_EXISTING, 0, nullptr);
        }
    }
    if (handle == INVALID_HANDLE_VALUE) {
        const std::string result = "CHILD_PIPE_OPEN_FAILED|error=" +
            std::to_string(static_cast<unsigned long>(GetLastError()));
        write_new_ascii_file(marker_path, result);
        return 1;
    }
    CloseHandle(handle);
    return write_new_ascii_file(marker_path, "CHILD_PIPE_OPEN_OK") ? 0 : 1;
}

int run_production_unbound_lookup_probe()
{
    fastfs_runtime_id client_id;
    fastfs_runtime_id cache_domain_id;
    fastfs_runtime_id request_id;
    make_probe_id(&client_id, 210);
    make_probe_id(&cache_domain_id, 220);
    make_probe_id(&request_id, 230);

    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.service_pipe_name = FASTFS_SERVICE_PIPE_NAME;
    options.client_id = client_id;
    options.cache_domain_id = cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    auto client = fastfs::shared_content_store::ServiceStoreClient::open(
        options, &status, &error);
    CHECK("production Store read-only probe registration succeeds",
          client != nullptr && status == FASTFS_STATUS_OK);
    if (client == nullptr) {
        std::printf("  PRODUCTION_LOOKUP_OPEN_STATUS: %d\n",
                    static_cast<int>(status));
        if (!error.empty())
            std::printf("  PRODUCTION_LOOKUP_OPEN_ERROR: %s\n", error.c_str());
        return 1;
    }

    fastfs::shared_content_store::BuildKey key;
    key.cache_domain_id = cache_domain_id;
    key.object_domain = fastfs::shared_content_store::ObjectDomain::DecodedFile;
    key.producer = "fa10a.production-readonly-probe/v1";
    key.reader_compat_version = 12;
    key.source_identity = {0x71, 0x72, 0x73};
    key.logical_selector = "entry/unbound-production-probe.bin";
    for (size_t index = 0; index != key.options_digest.size(); ++index)
        key.options_digest[index] = static_cast<uint8_t>(0x90 + index);
    key.logical_size = 0;

    fastfs::shared_content_store::ServiceStoreLookupResult lookup;
    const bool request_sent = client->lookup(
        key, request_id, &lookup, &error);
    std::printf("  PRODUCTION_LOOKUP_STATUS: %d\n",
                static_cast<int>(lookup.status));
    std::printf("  PRODUCTION_LOOKUP_STATE: %d\n",
                static_cast<int>(lookup.state));
    CHECK("unbound production Store domain lookup is rejected",
          request_sent && lookup.status == FASTFS_STATUS_ACCESS_DENIED);
    return g_failures == 0 ? 0 : 1;
}

int run_production_pipe_probe(DWORD peer_pid)
{
    const std::wstring module_dir = module_directory();
    const std::wstring suffix = std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring marker = module_dir +
        L"\\test-work\\store-production-pipe-" + suffix + L".result";
    const std::wstring executable = module_dir +
        L"\\test_fastfs_shared_content_store_cross_user.exe";
    const std::wstring production_pipe = FASTFS_SERVICE_PIPE_NAME;
    CHECK("production pipe result marker does not pre-exist",
          GetFileAttributesW(marker.c_str()) == INVALID_FILE_ATTRIBUTES);
    CHECK("production Service pipe is present",
          WaitNamedPipeW(production_pipe.c_str(), 1000) != FALSE ||
              GetLastError() == ERROR_PIPE_BUSY);

    const std::wstring child_command =
        L"\"" + executable + L"\" --cross-user-pipe-child \"" +
        production_pipe + L"\" \"" + marker + L"\"";
    PROCESS_INFORMATION child{};
    DWORD launch_error = ERROR_SUCCESS;
    const bool child_created = launch_as_peer(
        peer_pid, executable, child_command, &child, &launch_error);
    CHECK("second-user pipe probe starts from its real token", child_created);
    if (!child_created)
        std::printf("  PIPE_LAUNCH_ERROR: %lu\n",
                    static_cast<unsigned long>(launch_error));

    bool child_exited = false;
    DWORD child_exit_code = 1;
    if (child_created) {
        child_exited = WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0;
        if (child_exited) GetExitCodeProcess(child.hProcess, &child_exit_code);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    CHECK("second-user pipe probe exits cleanly", child_exited && child_exit_code == 0);

    std::string child_result;
    const bool marker_read = read_ascii_file(marker, &child_result);
    std::printf("  PRODUCTION_PIPE_RESULT: %s\n",
                marker_read ? child_result.c_str() : "MARKER_UNREADABLE");
    CHECK("production pipe ACL permits the authenticated second user",
          marker_read && child_result == "CHILD_PIPE_OPEN_OK");
    return g_failures == 0 ? 0 : 1;
}

int run_parent(DWORD peer_pid)
{
    const std::wstring module_dir = module_directory();
    const std::wstring service_path = module_dir +
        L"\\fastfs-service-reconcile-test.exe";
    const std::wstring suffix = std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64());
    const std::wstring sandbox = module_dir + L"\\test-work\\store-cross-user-" +
        suffix;
    const std::wstring marker = module_dir + L"\\test-work\\store-cross-user-" +
        suffix + L".result";
    const std::wstring pipe_name = std::wstring(FASTFS_SERVICE_TEST_PIPE_PREFIX) +
        L"StoreCrossUser." + suffix;
    const std::wstring event_name = L"Local\\FastFS.Test.StoreCrossUser." + suffix;

    CHECK("cross-user Service sandbox is created", ensure_directory(sandbox));
    CHECK("cross-user Service executable exists",
          GetFileAttributesW(service_path.c_str()) != INVALID_FILE_ATTRIBUTES);
    CHECK("cross-user result marker does not pre-exist",
          GetFileAttributesW(marker.c_str()) == INVALID_FILE_ATTRIBUTES);
    if (module_dir.empty() ||
        GetFileAttributesW(service_path.c_str()) == INVALID_FILE_ATTRIBUTES)
        return 1;

    HANDLE stop_event = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
    CHECK("cross-user Service stop event is created", stop_event != nullptr);
    if (stop_event == nullptr) return 1;

    PROCESS_INFORMATION service{};
    const bool service_created = create_service(
        service_path, event_name, sandbox, pipe_name, &service);
    CHECK("cross-user isolated Service starts", service_created);
    if (!service_created) {
        CloseHandle(stop_event);
        return 1;
    }

    fastfs_runtime_id client_id;
    fastfs_runtime_id cache_domain_id;
    fastfs_runtime_id request_id;
    make_id(&client_id, 100);
    make_id(&cache_domain_id, 120);
    make_id(&request_id, 130);
    fastfs::shared_content_store::ServiceStoreClientOptions options;
    options.service_pipe_name = pipe_name;
    options.client_id = client_id;
    options.cache_domain_id = cache_domain_id;
    options.timeout_ms = 5000;
    fastfs_status_t status = FASTFS_STATUS_INTERNAL;
    std::string error;
    auto client = fastfs::shared_content_store::ServiceStoreClient::open(
        options, &status, &error);
    CHECK("parent Worker registration succeeds", client != nullptr &&
          status == FASTFS_STATUS_OK);

    fastfs::shared_content_store::ServiceStoreReserveResult parent_reserve;
    const bool parent_reserved = client != nullptr && client->reserve(
        make_key(cache_domain_id), request_id, &parent_reserve, &error);
    CHECK("parent reserve binds the Store security domain", parent_reserved &&
          parent_reserve.status == FASTFS_STATUS_OK &&
          parent_reserve.disposition ==
              fastfs::shared_content_store::ReservationDisposition::Build);
    client.reset();

    const std::wstring child_command =
        L"\"" + module_dir + L"\\test_fastfs_shared_content_store_cross_user.exe\"" +
        L" --cross-user-child \"" + pipe_name + L"\" \"" + marker + L"\"";
    PROCESS_INFORMATION child{};
    DWORD launch_error = ERROR_SUCCESS;
    const bool child_created = parent_reserved && launch_as_peer(
        peer_pid, module_dir + L"\\test_fastfs_shared_content_store_cross_user.exe",
        child_command, &child, &launch_error);
    CHECK("second-user Store child starts from its real token", child_created);

    bool child_exited = false;
    DWORD child_exit_code = 1;
    if (child_created) {
        child_exited = WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0;
        if (child_exited) GetExitCodeProcess(child.hProcess, &child_exit_code);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    CHECK("second-user child exits cleanly", child_exited && child_exit_code == 0);

    std::string child_result;
    const bool marker_read = read_ascii_file(marker, &child_result);
    std::printf("  CHILD_RESULT: %s\n", marker_read ? child_result.c_str() :
                "MARKER_UNREADABLE");
    CHECK("second-user reserve is rejected by Store domain authorization",
          marker_read && child_result.find("CHILD_RESERVE_DENIED|status=") == 0);

    const bool service_stopped = stop_service(&service, stop_event);
    CHECK("cross-user isolated Service stops cleanly", service_stopped);
    CloseHandle(stop_event);
    return g_failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc == 2 &&
        std::strcmp(argv[1], "--production-unbound-lookup") == 0) {
        std::printf("==== FA10A production Store read-only probe ====\n");
        const int result = run_production_unbound_lookup_probe();
        std::printf("==== RESULT: %d tests, %d failures ====\n",
                    g_tests, g_failures);
        return result;
    }

    if (argc == 4 && (std::strcmp(argv[1], "--cross-user-child") == 0 ||
                      std::strcmp(argv[1], "--cross-user-pipe-child") == 0)) {
        wchar_t marker_path[32768] = {};
        const int length = MultiByteToWideChar(
            CP_ACP, 0, argv[3], -1, marker_path,
            static_cast<int>(sizeof(marker_path) / sizeof(marker_path[0])));
        if (length <= 0) return 2;
        if (std::strcmp(argv[1], "--cross-user-pipe-child") == 0)
            return cross_user_pipe_child(argv[2], marker_path);
        return cross_user_child(argv[2], marker_path);
    }

    if ((argc != 3 && argc != 4) || std::strcmp(argv[1], "--peer-pid") != 0) {
        std::printf("usage: test_fastfs_shared_content_store_cross_user.exe "
                    "--peer-pid <FastFSTestUser process id> [--production-pipe]\n"
                    "       test_fastfs_shared_content_store_cross_user.exe "
                    "--production-unbound-lookup\n");
        return 2;
    }
    char *end = nullptr;
    const unsigned long parsed = std::strtoul(argv[2], &end, 10);
    if (end == argv[2] || *end != '\0' || parsed == 0 || parsed > 0xffffffffUL) {
        std::printf("invalid peer pid\n");
        return 2;
    }

    std::printf("==== FA10A real cross-user Store authorization ====\n");
    if (argc == 4 && std::strcmp(argv[3], "--production-pipe") == 0) {
        const int result = run_production_pipe_probe(
            static_cast<DWORD>(parsed));
        std::printf("==== RESULT: %d tests, %d failures ====\n",
                    g_tests, g_failures);
        return result;
    }
    if (argc != 3) {
        std::printf("invalid arguments\n");
        return 2;
    }
    const int result = run_parent(static_cast<DWORD>(parsed));
    std::printf("==== RESULT: %d tests, %d failures ====\n",
                g_tests, g_failures);
    return result;
}
