/**
 * FA06 `fastfsctl probe/mount/list/status/unmount` 的黑盒契约测试。
 *
 * 测试通过同目录 fastfsctl.exe 验证真实 stdout/stderr 和退出码，不启动
 * Service/Manager，也不触碰 Archive/DwarFS 解码路径。control 命令使用
 * 不存在的 runtime root，验证合法 mount-id 在缺少 immutable plan 时
 * fail-closed，避免为了测试而启动真实 Manager。
 */

#include <windows.h>

#include <cstdio>
#include <string>

namespace {

std::wstring module_directory()
{
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
    if (length == 0 || length >= sizeof(buffer) / sizeof(buffer[0])) return {};
    std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

bool quote_argument(const std::wstring &value, std::wstring *quoted)
{
    if (quoted == nullptr || value.find(L'\0') != std::wstring::npos) return false;
    *quoted = L"\"";
    for (wchar_t ch : value) {
        if (ch == L'\"') {
            quoted->append(L"\\\"");
        } else {
            quoted->push_back(ch);
        }
    }
    quoted->push_back(L'\"');
    return true;
}

struct CommandResult {
    DWORD exit_code = STILL_ACTIVE;
    std::string stdout_output;
    std::string stderr_output;
};

bool read_pipe(HANDLE pipe, std::string *output)
{
    if (pipe == nullptr || output == nullptr) return false;
    char buffer[4096];
    DWORD received = 0;
    while (ReadFile(pipe, buffer, sizeof(buffer), &received, nullptr) &&
           received != 0) {
        output->append(buffer, buffer + received);
    }
    return true;
}

bool run_command(const std::wstring &command_line, CommandResult *result)
{
    if (result == nullptr) return false;
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.bInheritHandle = TRUE;

    HANDLE stdout_read = nullptr;
    HANDLE stdout_write = nullptr;
    HANDLE stderr_read = nullptr;
    HANDLE stderr_write = nullptr;
    if (!CreatePipe(&stdout_read, &stdout_write, &attributes, 0) ||
        !CreatePipe(&stderr_read, &stderr_write, &attributes, 0)) {
        if (stdout_read != nullptr) CloseHandle(stdout_read);
        if (stdout_write != nullptr) CloseHandle(stdout_write);
        if (stderr_read != nullptr) CloseHandle(stderr_read);
        if (stderr_write != nullptr) CloseHandle(stderr_write);
        return false;
    }
    if (!SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(stderr_read, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(stdout_read);
        CloseHandle(stdout_write);
        CloseHandle(stderr_read);
        CloseHandle(stderr_write);
        return false;
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = stdout_write;
    startup.hStdError = stderr_write;
    PROCESS_INFORMATION process{};
    std::wstring mutable_command = command_line;
    mutable_command.push_back(L'\0');
    const BOOL created = CreateProcessW(nullptr,
                                        mutable_command.data(),
                                        nullptr,
                                        nullptr,
                                        TRUE,
                                        CREATE_NO_WINDOW,
                                        nullptr,
                                        nullptr,
                                        &startup,
                                        &process);
    CloseHandle(stdout_write);
    CloseHandle(stderr_write);
    if (!created) {
        CloseHandle(stdout_read);
        CloseHandle(stderr_read);
        return false;
    }

    const bool stdout_ok = read_pipe(stdout_read, &result->stdout_output);
    const bool stderr_ok = read_pipe(stderr_read, &result->stderr_output);
    CloseHandle(stdout_read);
    CloseHandle(stderr_read);
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &result->exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return stdout_ok && stderr_ok;
}

bool expect(bool condition, const char *message)
{
    if (condition) return true;
    std::fprintf(stderr, "FAIL: %s\n", message);
    return false;
}

struct Environment final {
    const wchar_t *name;
    std::wstring old;
    bool present;
    explicit Environment(const wchar_t *key) : name(key)
    {
        wchar_t buffer[32768]{};
        SetLastError(ERROR_SUCCESS);
        const DWORD size = GetEnvironmentVariableW(key, buffer, 32768);
        present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
        if (size < 32768) old.assign(buffer, size);
    }
    ~Environment() { SetEnvironmentVariableW(name, present ? old.c_str() : nullptr); }
};

} // namespace

int wmain()
{
    Environment namespace_env(L"FASTFS_MANAGER_TEST_NAMESPACE");
    if (!expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_TEST_NAMESPACE", nullptr) != FALSE,
                "无法清除继承的测试 namespace")) return 1;
    const std::wstring directory = module_directory();
    if (!expect(!directory.empty(), "无法确定测试程序目录")) return 1;
    const std::wstring fastfsctl = directory + L"\\fastfsctl.exe";
    const std::wstring fixture = directory + L"\\fastfsctl-probe-fixture.squashfs";

    HANDLE fixture_file = CreateFileW(fixture.c_str(),
                                      GENERIC_WRITE,
                                      0,
                                      nullptr,
                                      CREATE_ALWAYS,
                                      FILE_ATTRIBUTE_NORMAL,
                                      nullptr);
    if (!expect(fixture_file != INVALID_HANDLE_VALUE, "无法创建 probe fixture")) {
        return 1;
    }
    const char squashfs_magic[] = {'h', 's', 'q', 's'};
    DWORD written = 0;
    const BOOL write_ok = WriteFile(fixture_file,
                                    squashfs_magic,
                                    sizeof(squashfs_magic),
                                    &written,
                                    nullptr);
    CloseHandle(fixture_file);
    if (!expect(write_ok && written == sizeof(squashfs_magic),
                "无法写入 probe fixture")) {
        DeleteFileW(fixture.c_str());
        return 1;
    }

    std::wstring quoted_exe;
    std::wstring quoted_fixture;
    if (!expect(quote_argument(fastfsctl, &quoted_exe) &&
                    quote_argument(fixture, &quoted_fixture),
                "无法构造 fastfsctl 命令行")) {
        DeleteFileW(fixture.c_str());
        return 1;
    }

    bool ok = true;
    CommandResult success;
    ok = expect(run_command(quoted_exe + L" probe " + quoted_fixture +
                                L" --json",
                            &success),
                "fastfsctl probe 启动失败") && ok;
    ok = expect(success.exit_code == 0, "probe 成功退出码不是 0") && ok;
    ok = expect(success.stdout_output.find("\"ok\":true") !=
                    std::string::npos,
                "probe 缺少 ok=true JSON") && ok;
    ok = expect(success.stdout_output.find("\"backend\":\"squashfs\"") !=
                    std::string::npos,
                "probe 未报告 squashfs backend") && ok;
    ok = expect(success.stdout_output.find("\"confidence\":\"signature\"") !=
                    std::string::npos,
                "probe 未报告 signature confidence") && ok;
    ok = expect(success.stderr_output.empty(),
                "probe 成功时 stderr 不应有诊断") && ok;

    CommandResult rejected;
    ok = expect(run_command(quoted_exe + L" probe " +
                                quoted_fixture + L".missing --json",
                            &rejected),
                "fastfsctl probe rejected case 启动失败") && ok;
    ok = expect(rejected.exit_code == 4,
                "source rejected 退出码不是 4") && ok;
    ok = expect(rejected.stdout_output.find("\"ok\":false") !=
                    std::string::npos,
                "rejected case 缺少 ok=false JSON") && ok;
    ok = expect(rejected.stdout_output.find("\"error\":\"source_rejected\"") !=
                    std::string::npos,
                "rejected case 缺少稳定错误码") && ok;
    ok = expect(rejected.stderr_output.find("probe rejected") !=
                    std::string::npos,
                "rejected case 缺少 stderr 人类诊断") && ok;

    CommandResult usage;
    ok = expect(run_command(quoted_exe + L" probe --json", &usage),
                "fastfsctl usage case 启动失败") && ok;
    ok = expect(usage.exit_code == 2, "usage 退出码不是 2") && ok;
    ok = expect(usage.stdout_output.empty(),
                "usage 错误不应污染 stdout") && ok;
    ok = expect(usage.stderr_output.find("usage: fastfsctl probe") !=
                    std::string::npos,
                "usage case 缺少 usage 文本") && ok;

    CommandResult mount_rejected;
    ok = expect(run_command(quoted_exe +
                                L" mount relative-source --mount-point "
                                L"C:\\fastfsctl-test-mount --mode readonly "
                                L"--wait-ready --json",
                            &mount_rejected),
                "fastfsctl mount local gate 启动失败") && ok;
    ok = expect(mount_rejected.exit_code == 5,
                "mount manager rejected 退出码不是 5") && ok;
    ok = expect(mount_rejected.stdout_output.find(
                    "\"command\":\"mount\"") != std::string::npos &&
                    mount_rejected.stdout_output.find(
                        "\"error\":\"manager_rejected\"") !=
                        std::string::npos,
                "mount rejected case 缺少稳定 JSON 错误") && ok;
    ok = expect(mount_rejected.stderr_output.find("mount rejected") !=
                    std::string::npos,
                "mount rejected case 缺少 stderr 人类诊断") && ok;

    CommandResult auto_local_gate;
    ok = expect(run_command(quoted_exe +
                                L" mount relative-source --mode readonly --wait-ready --json",
                            &auto_local_gate),
                "自动目录 mount local gate 启动失败") && ok;
    ok = expect(auto_local_gate.exit_code == 5 &&
                    auto_local_gate.stdout_output.find("\"error\":\"manager_rejected\"") !=
                        std::string::npos,
                "自动目录相对 source 沿用 manager_rejected/exit5") && ok;

    // P0.2：省略 --mode readonly / --wait-ready 时默认生效并走通参数解析
    CommandResult default_flags_gate;
    ok = expect(run_command(quoted_exe +
                                L" mount relative-source --mount-point C:\\fastfsctl-test-mount --json",
                            &default_flags_gate),
                "省略默认参数 mount local gate 启动失败") && ok;
    ok = expect(default_flags_gate.exit_code == 5 &&
                    default_flags_gate.stdout_output.find("\"error\":\"manager_rejected\"") !=
                        std::string::npos,
                "省略 --mode / --wait-ready 应走通参数解析至 manager_rejected(exit 5)") && ok;

    CommandResult auto_persistent;
    ok = expect(run_command(quoted_exe +
                                L" mount C:\\fastfsctl-auto-source --mode readonly --wait-ready "
                                L"--persistent --operation-id 00112233445566778899aabbccddeeff --json",
                            &auto_persistent),
                "自动目录 persistent usage 启动失败") && ok;
    ok = expect(auto_persistent.exit_code == 2 && auto_persistent.stdout_output.empty() &&
                    auto_persistent.stderr_output.find("--mount-point") != std::string::npos,
                "自动目录 persistent 必须拒绝并提示 --mount-point") && ok;

    CommandResult auto_policy;
    ok = expect(run_command(quoted_exe +
                                L" mount C:\\fastfsctl-auto-source --mode readonly --wait-ready "
                                L"--reparse-policy warn --json",
                            &auto_policy),
                "自动目录 reparse-policy usage 启动失败") && ok;
    ok = expect(auto_policy.exit_code == 2 && auto_policy.stdout_output.empty() &&
                    auto_policy.stderr_output.find("--mount-point") != std::string::npos,
                "自动目录显式 reparse-policy 必须拒绝并提示 --mount-point") && ok;

    CommandResult empty_mount_point;
    ok = expect(run_command(quoted_exe +
                                L" mount C:\\fastfsctl-auto-source --mount-point \"\" "
                                L"--mode readonly --wait-ready --json",
                            &empty_mount_point),
                "显式空 mount-point usage 启动失败") && ok;
    ok = expect(empty_mount_point.exit_code == 2 && empty_mount_point.stdout_output.empty(),
                "显式空 mount-point 必须参数层拒绝") && ok;

    CommandResult persistent_without_id;
    ok = expect(run_command(quoted_exe +
                                L" mount relative-source --mount-point "
                                L"C:\\fastfsctl-persistent-mount --mode readonly "
                                L"--wait-ready --persistent --json",
                            &persistent_without_id),
                "persistent mount 缺 operation-id case 启动失败") && ok;
    ok = expect(persistent_without_id.exit_code == 2 &&
                    persistent_without_id.stdout_output.empty() &&
                    persistent_without_id.stderr_output.find("operation-id") !=
                        std::string::npos,
                "persistent mount 必须显式要求 operation-id") && ok;

    CommandResult persistent_invalid_id;
    ok = expect(run_command(quoted_exe +
                                L" mount relative-source --mount-point "
                                L"C:\\fastfsctl-persistent-mount --mode readonly "
                                L"--wait-ready --persistent --operation-id not-hex --json",
                            &persistent_invalid_id),
                "persistent mount 无效 operation-id case 启动失败") && ok;
    ok = expect(persistent_invalid_id.exit_code == 2 &&
                    persistent_invalid_id.stdout_output.empty() &&
                    persistent_invalid_id.stderr_output.find("operation-id") !=
                        std::string::npos,
                "persistent mount 拒绝非 32 位十六进制 operation-id") && ok;

    CommandResult temporary_with_operation_id;
    ok = expect(run_command(quoted_exe +
                                L" mount relative-source --mount-point "
                                L"C:\\fastfsctl-persistent-mount --mode readonly "
                                L"--wait-ready --operation-id "
                                L"00112233445566778899aabbccddeeff --json",
                            &temporary_with_operation_id),
                "temporary mount 携带 operation-id case 启动失败") && ok;
    ok = expect(temporary_with_operation_id.exit_code == 2 &&
                    temporary_with_operation_id.stdout_output.empty() &&
                    temporary_with_operation_id.stderr_output.find("只能与 --persistent") !=
                        std::string::npos,
                "temporary mount 不接受持久 operation-id") && ok;

    CommandResult run_rejected;
    ok = expect(run_command(
                    quoted_exe +
                        L" run relative-source --mount-point "
                        L"C:\\fastfsctl-test-run-mount --mode readonly "
                        L"--wait-ready --json -- \"C:\\Windows\\System32\\whoami.exe\"",
                    &run_rejected),
                "fastfsctl run local gate 启动失败") && ok;
    ok = expect(run_rejected.exit_code == 5,
                "run manager rejected 退出码不是 5") && ok;
    ok = expect(run_rejected.stdout_output.find(
                    "\"command\":\"run\"") != std::string::npos &&
                    run_rejected.stdout_output.find(
                        "\"error\":\"manager_rejected\"") !=
                        std::string::npos,
                "run rejected case 缺少稳定 JSON 错误") && ok;
    ok = expect(run_rejected.stderr_output.find("run rejected") !=
                    std::string::npos,
                "run rejected case 缺少 stderr 人类诊断") && ok;

    CommandResult run_usage;
    ok = expect(run_command(
                    quoted_exe +
                        L" run relative-source --mount-point "
                        L"C:\\fastfsctl-test-run-mount --mode readonly "
                        L"--wait-ready --json",
                    &run_usage),
                "fastfsctl run usage case 启动失败") && ok;
    ok = expect(run_usage.exit_code == 2,
                "run 缺少 executable 退出码不是 2") && ok;
    ok = expect(run_usage.stdout_output.empty() &&
                    run_usage.stderr_output.find("usage: fastfsctl") !=
                        std::string::npos,
                "run usage case 未保持 stdout/stderr 分离") && ok;

    CommandResult list_usage;
    ok = expect(run_command(quoted_exe + L" list unexpected --json",
                            &list_usage),
                "fastfsctl list usage case 启动失败") && ok;
    ok = expect(list_usage.exit_code == 2,
                "list 参数错误退出码不是 2") && ok;
    ok = expect(list_usage.stdout_output.empty() &&
                    list_usage.stderr_output.find("usage: fastfsctl") !=
                        std::string::npos,
                "list 参数错误未保持 stdout/stderr 分离") && ok;

    wchar_t previous_root[32768] = {};
    const DWORD previous_length = GetEnvironmentVariableW(
        L"FASTFS_MANAGER_RUNTIME_ROOT",
        previous_root,
        static_cast<DWORD>(sizeof(previous_root) / sizeof(previous_root[0])));
    const bool had_previous_root = previous_length != 0 &&
        previous_length < sizeof(previous_root) / sizeof(previous_root[0]);
    const std::wstring previous_root_text(
        previous_root,
        had_previous_root ? previous_length : 0);
    const std::wstring control_root = directory +
        L"\\fastfsctl-control-missing-" +
        std::to_wstring(static_cast<unsigned long long>(GetCurrentProcessId())) +
        L"-" + std::to_wstring(static_cast<unsigned long long>(GetTickCount64()));
    ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                        control_root.c_str()) != FALSE,
                "无法设置隔离 control runtime root") && ok;

    const std::wstring control_mount_id =
        L"00112233445566778899aabbccddeeff";
    CommandResult operation_status_missing_outbox;
    ok = expect(run_command(
                    quoted_exe + L" status --operation-id " +
                        control_mount_id + L" --json",
                    &operation_status_missing_outbox),
                "fastfsctl operation status missing outbox 启动失败") && ok;
    ok = expect(operation_status_missing_outbox.exit_code == 5 &&
                    operation_status_missing_outbox.stdout_output.find(
                        "\"error\":\"operation_status_unavailable\"") !=
                        std::string::npos &&
                    GetFileAttributesW(control_root.c_str()) ==
                        INVALID_FILE_ATTRIBUTES,
                "有效 operation-id 在本地 outbox 缺失时 fail closed 且不创建 runtime") && ok;

    CommandResult operation_cancel_missing_outbox;
    ok = expect(run_command(quoted_exe + L" cancel --operation-id " +
                                control_mount_id + L" --json",
                            &operation_cancel_missing_outbox),
                "fastfsctl operation cancel missing outbox 启动失败") && ok;
    ok = expect(operation_cancel_missing_outbox.exit_code == 5 &&
                    operation_cancel_missing_outbox.stdout_output.find(
                        "\"command\":\"cancel\"") != std::string::npos &&
                    operation_cancel_missing_outbox.stdout_output.find(
                        "\"error\":\"cancel_not_sent\"") != std::string::npos &&
                    GetFileAttributesW(control_root.c_str()) ==
                        INVALID_FILE_ATTRIBUTES,
                "有效 cancel operation-id 在本地 outbox 缺失时 fail closed 且不创建 runtime") && ok;

    CommandResult operation_cancel_invalid;
    ok = expect(run_command(quoted_exe + L" cancel --operation-id not-hex --json",
                            &operation_cancel_invalid),
                "fastfsctl operation cancel malformed ID 启动失败") && ok;
    ok = expect(operation_cancel_invalid.exit_code == 2 &&
                    operation_cancel_invalid.stdout_output.empty(),
                "cancel operation-id 非法时在 Manager IPC 前拒绝") && ok;

    CommandResult operation_cancel_extra;
    ok = expect(run_command(quoted_exe + L" cancel --operation-id " +
                                control_mount_id + L" extra",
                            &operation_cancel_extra),
                "fastfsctl operation cancel extra argument 启动失败") && ok;
    ok = expect(operation_cancel_extra.exit_code == 2,
                "cancel 拒绝额外位置参数") && ok;

    CommandResult operation_status_invalid;
    ok = expect(run_command(
                    quoted_exe + L" status --operation-id not-hex --json",
                    &operation_status_invalid),
                "fastfsctl operation status malformed ID 启动失败") && ok;
    ok = expect(operation_status_invalid.exit_code == 2 &&
                    operation_status_invalid.stdout_output.empty(),
                "operation-id 参数非法时必须在 Manager IPC 前拒绝") && ok;

    CommandResult operation_status_zero;
    ok = expect(run_command(
                    quoted_exe +
                        L" status --operation-id 00000000000000000000000000000000",
                    &operation_status_zero),
                "fastfsctl operation status zero ID 启动失败") && ok;
    ok = expect(operation_status_zero.exit_code == 2,
                "零 operation ID 必须作为 usage 错误拒绝") && ok;

    CommandResult operation_status_missing_id;
    ok = expect(run_command(
                    quoted_exe + L" status --operation-id",
                    &operation_status_missing_id),
                "fastfsctl operation status missing ID 启动失败") && ok;
    ok = expect(operation_status_missing_id.exit_code == 2,
                "operation-id 缺少值必须作为 usage 错误拒绝") && ok;

    CommandResult operation_status_extra_mount_id;
    ok = expect(run_command(
                    quoted_exe + L" status --operation-id " +
                        control_mount_id + L" " + control_mount_id,
                    &operation_status_extra_mount_id),
                "fastfsctl operation status extra mount ID 启动失败") && ok;
    ok = expect(operation_status_extra_mount_id.exit_code == 2,
                "operation-id 与 mount-id 位置参数不得混用") && ok;

    CommandResult unmount_operation_id;
    ok = expect(run_command(
                    quoted_exe + L" unmount --operation-id " +
                        control_mount_id,
                    &unmount_operation_id),
                "fastfsctl unmount operation-id 缺 mount ID 启动失败") && ok;
    ok = expect(unmount_operation_id.exit_code == 2 &&
                    unmount_operation_id.stderr_output.find(
                        "缺少 mount-id") != std::string::npos,
                "unmount operation-id 仍要求显式 mount-id") && ok;

    CommandResult status_rejected;
    ok = expect(run_command(quoted_exe + L" status " + control_mount_id +
                                L" --json",
                            &status_rejected),
                "fastfsctl status control gate 启动失败") && ok;
    ok = expect(status_rejected.exit_code == 5,
                "status manager rejected 退出码不是 5") && ok;
    ok = expect(status_rejected.stdout_output.find(
                    "\"command\":\"status\"") != std::string::npos &&
                    status_rejected.stdout_output.find(
                        "\"error\":\"manager_rejected\"") !=
                        std::string::npos,
                "status rejected case 缺少稳定 JSON 错误") && ok;
    ok = expect(status_rejected.stderr_output.find("status rejected") !=
                    std::string::npos,
                "status rejected case 缺少 stderr 人类诊断") && ok;

    CommandResult unmount_rejected;
    ok = expect(run_command(quoted_exe + L" unmount " + control_mount_id +
                                L" --json",
                            &unmount_rejected),
                "fastfsctl unmount control gate 启动失败") && ok;
    ok = expect(unmount_rejected.exit_code == 5,
                "unmount manager rejected 退出码不是 5") && ok;
    ok = expect(unmount_rejected.stdout_output.find(
                    "\"command\":\"unmount\"") != std::string::npos &&
                    unmount_rejected.stdout_output.find(
                        "\"error\":\"manager_rejected\"") !=
                        std::string::npos,
                "unmount rejected case 缺少稳定 JSON 错误") && ok;
    ok = expect(unmount_rejected.stderr_output.find("unmount rejected") !=
                    std::string::npos,
                "unmount rejected case 缺少 stderr 人类诊断") && ok;

    CommandResult status_usage;
    ok = expect(run_command(quoted_exe + L" status not-a-mount-id --json",
                            &status_usage),
                "fastfsctl status malformed-id 启动失败") && ok;
    ok = expect(status_usage.exit_code == 2,
                "status malformed-id 退出码不是 2") && ok;
    ok = expect(status_usage.stdout_output.empty() &&
                    status_usage.stderr_output.find("mount-id") !=
                        std::string::npos,
                "status malformed-id 未在参数层拒绝") && ok;

    // FA06.01：合法测试 namespace 也不得 bootstrap 默认 Manager。
    const auto test_namespace = L"FA06.Missing." + std::to_wstring(GetCurrentProcessId()) +
        L"." + std::to_wstring(GetTickCount64());
    ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_TEST_NAMESPACE",
                                        test_namespace.c_str()) != FALSE,
                "无法设置唯一缺失 Manager namespace") && ok;
    CommandResult missing_manager;
    ok = expect(run_command(quoted_exe + L" list --json", &missing_manager) &&
                    missing_manager.exit_code == 5 &&
                    missing_manager.stdout_output.find("\"ok\":false") != std::string::npos &&
                    GetFileAttributesW(control_root.c_str()) == INVALID_FILE_ATTRIBUTES,
                "缺失测试 Manager 必须拒绝且不创建默认 Manager/runtime") && ok;
    for (const std::wstring &invalid : {std::wstring(), std::wstring(L"bad/slash"),
                                       std::wstring(65, L'a'), std::wstring(L"bad\\slash")}) {
        ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_TEST_NAMESPACE", invalid.c_str()) != FALSE,
                    "无法设置负向 namespace") && ok;
        CommandResult invalid_namespace;
        ok = expect(run_command(quoted_exe + L" list --json", &invalid_namespace) &&
                        invalid_namespace.exit_code == 2 &&
                        (invalid_namespace.stdout_output ==
                            "{\"ok\":false,\"error\":\"invalid_test_namespace\"}\n" ||
                         invalid_namespace.stdout_output ==
                            "{\"ok\":false,\"error\":\"invalid_test_namespace\"}\r\n") &&
                        !invalid_namespace.stderr_output.empty() &&
                        GetFileAttributesW(control_root.c_str()) == INVALID_FILE_ATTRIBUTES,
                    "非法/空/超长 namespace 必须在连接和创建根之前拒绝") && ok;
    }
    ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_TEST_NAMESPACE",
                                        test_namespace.c_str()) != FALSE,
                "无法恢复合法测试 namespace") && ok;
    for (const wchar_t *invalid_root : {L"relative-root", L"", L"\\\\server\\share",
                                       L"D:\\bad*root", L"D:\\bad?root"}) {
        ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", invalid_root) != FALSE,
                    "无法设置负向 runtime root") && ok;
        CommandResult invalid_runtime;
        ok = expect(run_command(quoted_exe + L" list --json", &invalid_runtime) &&
                        invalid_runtime.exit_code == 2 &&
                        invalid_runtime.stdout_output.find("invalid_test_namespace") != std::string::npos,
                    "测试 namespace 必须配合显式普通 drive-absolute runtime") && ok;
    }
    ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT", nullptr) != FALSE,
                "无法清除负向 runtime") && ok;
    CommandResult missing_runtime;
    ok = expect(run_command(quoted_exe + L" list --json", &missing_runtime) &&
                    missing_runtime.exit_code == 2,
                "缺失 runtime 时不得采用产品默认根") && ok;
    CommandResult probe_with_test_environment;
    ok = expect(run_command(quoted_exe + L" probe " + quoted_fixture + L" --json",
                            &probe_with_test_environment) &&
                    probe_with_test_environment.exit_code == 0 &&
                    probe_with_test_environment.stderr_output.empty(),
                "纯 probe 不受 Manager 测试环境影响") && ok;

    // FA11 REL-1 真实拒绝向量核对（黑盒运行真实 fastfsctl.exe，不启动 SCM/Manager）
    {
        ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_TEST_NAMESPACE",
                                            test_namespace.c_str()) != FALSE &&
                        SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                                control_root.c_str()) != FALSE,
                    "无法设置 REL-1 隔离测试环境") && ok;

        // 1) 写模式 / COW 拒绝（mount readwrite / mount cow / run readwrite）
        for (const wchar_t *cmd : {
                 L" mount C:\\fastfs-rel1-src --mount-point C:\\fastfs-rel1-mnt --mode readwrite --wait-ready --json",
                 L" mount C:\\fastfs-rel1-src --mount-point C:\\fastfs-rel1-mnt --mode cow --wait-ready --json",
                 L" run C:\\fastfs-rel1-src --mount-point C:\\fastfs-rel1-mnt --mode readwrite --wait-ready --json -- C:\\Windows\\System32\\whoami.exe"}) {
            CommandResult res;
            ok = expect(run_command(quoted_exe + cmd, &res) &&
                            res.exit_code == 2 && res.stdout_output.empty() &&
                            res.stderr_output.find("只支持 --mode readonly") !=
                                std::string::npos,
                        "REL-1 写模式/COW 必须被 fastfsctl 显式拒绝（exit 2）") && ok;
        }

        // 2) WinFsp / Dokan / Auto 前端选择拒绝
        for (const wchar_t *fe : {L"winfsp", L"dokan", L"auto"}) {
            CommandResult res;
            const std::wstring cmd =
                L" mount C:\\fastfs-rel1-src --mount-point C:\\fastfs-rel1-mnt --mode readonly --wait-ready --frontend " +
                std::wstring(fe) + L" --json";
            ok = expect(run_command(quoted_exe + cmd, &res) &&
                            res.exit_code == 2 && res.stdout_output.empty() &&
                            res.stderr_output.find("参数无效") != std::string::npos,
                        "REL-1 产品入口不得开放 --frontend（winfsp/dokan/auto）") && ok;
        }

        // 3) 未开放能力子命令拒绝（跨用户共享 / GC / Explorer OPEN_MOUNT / FastGit / Direct Process View）
        for (const wchar_t *subcmd :
             {L" share", L" gc", L" open-mount", L" clone", L" bypass"}) {
            CommandResult res;
            ok = expect(run_command(quoted_exe + subcmd, &res) &&
                            res.exit_code == 2 && res.stdout_output.empty() &&
                            res.stderr_output.find("该命令尚未开放") !=
                                std::string::npos,
                        "REL-1 未开放能力子命令必须显式拒绝") && ok;
        }

        // 4) 非法 --reparse-policy 值拒绝
        {
            CommandResult res;
            ok = expect(run_command(
                            quoted_exe +
                                L" mount C:\\fastfs-rel1-src --mount-point C:\\fastfs-rel1-mnt --mode readonly --wait-ready --reparse-policy allow --json",
                            &res) &&
                            res.exit_code == 2 && res.stdout_output.empty() &&
                            res.stderr_output.find("fail|warn|ignore") !=
                                std::string::npos,
                        "REL-1 非法 --reparse-policy 值必须被拒绝") && ok;
        }

        // 5) 全零 ID 拒绝（status / cancel --operation-id）
        {
            CommandResult zero_status;
            ok = expect(run_command(
                            quoted_exe +
                                L" status 00000000000000000000000000000000 --json",
                            &zero_status) &&
                            zero_status.exit_code == 2 &&
                            zero_status.stdout_output.empty() &&
                            zero_status.stderr_output.find("非零的 32 个十六进制字符") !=
                                std::string::npos,
                        "REL-1 status 必须拒绝全零 mount-id") && ok;

            CommandResult zero_cancel;
            ok = expect(run_command(
                            quoted_exe +
                                L" cancel --operation-id 00000000000000000000000000000000 --json",
                            &zero_cancel) &&
                            zero_cancel.exit_code == 2 &&
                            zero_cancel.stdout_output.empty() &&
                            zero_cancel.stderr_output.find("非零的 32 个十六进制字符") !=
                                std::string::npos,
                        "REL-1 cancel 必须拒绝全零 operation-id") && ok;
        }

        // 6) 盘符挂载点 M: 与 run 相对可执行文件在 IPC 前 fail-closed（不启动 Manager / 不建 runtime）
        {
            CommandResult drive_mount;
            ok = expect(run_command(
                            quoted_exe +
                                L" mount C:\\Windows --mount-point M: --mode readonly --wait-ready --json",
                            &drive_mount) &&
                            drive_mount.exit_code == 5 &&
                            drive_mount.stdout_output.find(
                                "\"error\":\"manager_rejected\"") != std::string::npos &&
                            GetFileAttributesW(control_root.c_str()) ==
                                INVALID_FILE_ATTRIBUTES,
                        "REL-1 盘符挂载点 M: 必须在 IPC 前拒绝且不创建 runtime") && ok;

            CommandResult relative_exe;
            ok = expect(run_command(
                            quoted_exe +
                                L" run C:\\Windows --mount-point C:\\fastfs-rel1-mnt --mode readonly --wait-ready --json -- whoami.exe",
                            &relative_exe) &&
                            relative_exe.exit_code == 5 &&
                            relative_exe.stdout_output.find(
                                "\"error\":\"manager_rejected\"") != std::string::npos &&
                            GetFileAttributesW(control_root.c_str()) ==
                                INVALID_FILE_ATTRIBUTES,
                        "REL-1 run 相对可执行文件必须在 IPC 前拒绝且不创建 runtime") && ok;
        }
        ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_TEST_NAMESPACE",
                                            nullptr) != FALSE,
                    "无法清理 REL-1 测试 namespace") && ok;
    }

    if (had_previous_root) {
        ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                            previous_root_text.c_str()) != FALSE,
                    "无法恢复 FASTFS_MANAGER_RUNTIME_ROOT") && ok;
    } else {
        ok = expect(SetEnvironmentVariableW(L"FASTFS_MANAGER_RUNTIME_ROOT",
                                            nullptr) != FALSE,
                    "无法清理 FASTFS_MANAGER_RUNTIME_ROOT") && ok;
    }

    DeleteFileW(fixture.c_str());

    // 验证统一品牌命令 plyfs.exe（若同目录已构建）
    const std::wstring plyfs_exe = module_directory() + L"\\plyfs.exe";
    if (GetFileAttributesW(plyfs_exe.c_str()) != INVALID_FILE_ATTRIBUTES) {
        std::wstring quoted_plyfs;
        ok = expect(quote_argument(plyfs_exe, &quoted_plyfs), "引用 plyfs.exe 失败") && ok;

        CommandResult plyfs_help;
        ok = expect(run_command(quoted_plyfs + L" --help", &plyfs_help) &&
                        plyfs_help.exit_code == 0 &&
                        plyfs_help.stdout_output.find("plyfs inspect") != std::string::npos &&
                        plyfs_help.stdout_output.find("--direct") != std::string::npos,
                    "plyfs.exe --help 必须包含 plyfs inspect 与 --direct") && ok;

        CommandResult plyfs_ver;
        ok = expect(run_command(quoted_plyfs + L" --version", &plyfs_ver) &&
                        plyfs_ver.exit_code == 0 &&
                        plyfs_ver.stdout_output.rfind("plyfs ", 0) == 0 &&
                        plyfs_ver.stdout_output.find('.') != std::string::npos,
                    "plyfs.exe --version 必须输出 plyfs <semver>") && ok;

        CommandResult plyfs_direct_missing;
        ok = expect(run_command(quoted_plyfs + L" mount C:\\fastfs-rel1-src --direct",
                                &plyfs_direct_missing) &&
                        plyfs_direct_missing.exit_code == 2 &&
                        plyfs_direct_missing.stderr_output.find("--direct") != std::string::npos,
                    "plyfs.exe mount --direct 缺少挂载目录时必须返回 exit 2") && ok;
    }

    std::printf("fastfsctl CLI contract: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
