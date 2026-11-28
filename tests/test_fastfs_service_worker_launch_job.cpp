#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

namespace {

bool check(const char *label, bool passed)
{
    std::printf("%s: %s\n", passed ? "PASS" : "FAIL", label);
    return passed;
}

std::wstring quote_argument(const std::wstring &argument)
{
    std::wstring result(1, L'"');
    size_t backslashes = 0;
    for (wchar_t ch : argument) {
        if (ch == L'\\') {
            ++backslashes;
            continue;
        }
        if (ch == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(L'"');
            backslashes = 0;
            continue;
        }
        result.append(backslashes, L'\\');
        backslashes = 0;
        result.push_back(ch);
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}

bool query_single_process(HANDLE job, DWORD expected_pid)
{
    JOBOBJECT_BASIC_PROCESS_ID_LIST process_ids{};
    DWORD returned = 0;
    if (QueryInformationJobObject(
            job, JobObjectBasicProcessIdList, &process_ids,
            sizeof(process_ids), &returned) == FALSE) {
        return false;
    }
    return process_ids.NumberOfAssignedProcesses == 1 &&
           process_ids.NumberOfProcessIdsInList == 1 &&
           process_ids.ProcessIdList[0] == expected_pid;
}

int run_child(const wchar_t *job_handle_text, const wchar_t *gate_handle_text)
{
    const auto raw_handle = std::wcstoull(job_handle_text, nullptr, 10);
    HANDLE job = reinterpret_cast<HANDLE>(
        static_cast<std::uintptr_t>(raw_handle));
    const auto raw_gate = std::wcstoull(gate_handle_text, nullptr, 10);
    HANDLE gate = reinterpret_cast<HANDLE>(
        static_cast<std::uintptr_t>(raw_gate));
    DWORD handle_flags = 0;
    if (job == nullptr || GetHandleInformation(job, &handle_flags) == FALSE ||
        SetHandleInformation(job, HANDLE_FLAG_INHERIT, 0) == FALSE ||
        GetHandleInformation(job, &handle_flags) == FALSE ||
        (handle_flags & HANDLE_FLAG_INHERIT) != 0 || gate == nullptr ||
        GetHandleInformation(gate, &handle_flags) == FALSE ||
        SetHandleInformation(gate, HANDLE_FLAG_INHERIT, 0) == FALSE ||
        GetHandleInformation(gate, &handle_flags) == FALSE ||
        (handle_flags & HANDLE_FLAG_INHERIT) != 0)
        return 22;

    const DWORD wait = WaitForSingleObject(gate, 20000);
    CloseHandle(gate);
    return wait == WAIT_OBJECT_0 ? 0 : 21;
}

int run_parent()
{
    const std::wstring suffix = std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    const std::wstring job_name = L"Local\\FastFS.Test.LaunchJob." + suffix;
    const std::wstring gate_name =
        L"Local\\FastFS.Test.LaunchJobGate." + suffix;
    SetLastError(ERROR_SUCCESS);
    HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, gate_name.c_str());
    if (gate == nullptr || GetLastError() == ERROR_ALREADY_EXISTS) {
        check("创建隔离 child start-gate event", false);
        if (gate != nullptr) CloseHandle(gate);
        return 1;
    }

    SetLastError(ERROR_SUCCESS);
    HANDLE job = CreateJobObjectW(nullptr, job_name.c_str());
    if (job == nullptr || GetLastError() == ERROR_ALREADY_EXISTS) {
        check("创建唯一命名 Job", false);
        if (job != nullptr) CloseHandle(job);
        CloseHandle(gate);
        return 1;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    bool ok = check("Job 限制为单一启动进程且不设关闭即杀进程",
        SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                &limits, sizeof(limits)) != FALSE);

    SIZE_T attribute_bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 3, 0, &attribute_bytes);
    std::vector<unsigned char> attribute_storage;
    try {
        attribute_storage.resize(attribute_bytes);
    } catch (...) {
        CloseHandle(job);
        CloseHandle(gate);
        return 1;
    }
    auto *attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
        attribute_storage.data());
    const bool attributes_initialized = InitializeProcThreadAttributeList(
        attributes, 3, 0, &attribute_bytes) != FALSE;
    HANDLE child_job_query = nullptr;
    const bool child_handle_duplicated = DuplicateHandle(
        GetCurrentProcess(), job, GetCurrentProcess(), &child_job_query,
        JOB_OBJECT_QUERY, TRUE, 0) != FALSE;
    ok = check("为 child 复制仅含 JOB_OBJECT_QUERY 的可继承句柄",
               child_handle_duplicated) && ok;
    HANDLE child_gate_wait = nullptr;
    const bool child_gate_duplicated = DuplicateHandle(
        GetCurrentProcess(), gate, GetCurrentProcess(), &child_gate_wait,
        SYNCHRONIZE, TRUE, 0) != FALSE;
    ok = check("为 child 复制仅含 SYNCHRONIZE 的 gate 句柄",
               child_gate_duplicated) && ok;
    HANDLE inherited_handles[] = {child_job_query, child_gate_wait};
    const bool handle_attribute_set = attributes_initialized &&
        child_handle_duplicated && child_gate_duplicated &&
        UpdateProcThreadAttribute(
            attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherited_handles, sizeof(inherited_handles), nullptr,
            nullptr) != FALSE;
    HANDLE job_list[] = {job};
    const bool job_attribute_set = handle_attribute_set &&
        UpdateProcThreadAttribute(
            attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, job_list,
            sizeof(job_list), nullptr, nullptr) != FALSE;
    ok = check("仅继承句柄列表与 CreateProcess Job 绑定属性均已设置",
               job_attribute_set) && ok;

    wchar_t module_path[32768]{};
    const DWORD module_length = GetModuleFileNameW(
        nullptr, module_path, static_cast<DWORD>(std::size(module_path)));
    std::wstring command;
    if (module_length > 0 && module_length < std::size(module_path)) {
        command = quote_argument(std::wstring(module_path, module_length));
        command.append(L" --child ");
        command.append(std::to_wstring(
            reinterpret_cast<std::uintptr_t>(child_job_query)));
        command.push_back(L' ');
        command.append(std::to_wstring(
            reinterpret_cast<std::uintptr_t>(child_gate_wait)));
    } else {
        ok = check("读取测试 EXE 路径", false) && ok;
    }
    std::vector<wchar_t> mutable_command;
    try {
        mutable_command.assign(command.begin(), command.end());
        mutable_command.push_back(L'\0');
    } catch (...) {
        mutable_command.clear();
        ok = false;
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION process_info{};
    const bool child_created = job_attribute_set && !mutable_command.empty() &&
        CreateProcessW(module_path, mutable_command.data(), nullptr, nullptr,
                       TRUE,
                       CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                       nullptr, nullptr, &startup.StartupInfo,
                       &process_info) != FALSE;
    ok = check("使用 PROC_THREAD_ATTRIBUTE_JOB_LIST 创建 gated child",
               child_created) && ok;
    if (attributes_initialized) DeleteProcThreadAttributeList(attributes);

    if (!child_created) {
        if (child_job_query != nullptr) CloseHandle(child_job_query);
        if (child_gate_wait != nullptr) CloseHandle(child_gate_wait);
        CloseHandle(job);
        CloseHandle(gate);
        return 1;
    }

    CloseHandle(process_info.hThread);

    ok = check("原 Job 句柄可查询唯一 child PID",
               query_single_process(job, process_info.dwProcessId)) && ok;
    ok = check("受限 QUERY duplicate 可查询唯一 child PID",
               query_single_process(child_job_query,
                                    process_info.dwProcessId)) && ok;
    const BOOL changed_job = SetInformationJobObject(
        child_job_query, JobObjectExtendedLimitInformation, &limits,
        sizeof(limits));
    ok = check("受限 duplicate 不具备 SET_ATTRIBUTES 权限",
               changed_job == FALSE && GetLastError() == ERROR_ACCESS_DENIED) &&
         ok;
    const BOOL terminated_job = TerminateJobObject(child_job_query,
                                                    ERROR_CANCELLED);
    ok = check("受限 duplicate 不具备 TERMINATE 权限",
               terminated_job == FALSE &&
                   GetLastError() == ERROR_ACCESS_DENIED) && ok;
    const BOOL signaled_gate = SetEvent(child_gate_wait);
    ok = check("child 的 wait-only gate handle 不具备 SetEvent 权限",
               signaled_gate == FALSE &&
                   GetLastError() == ERROR_ACCESS_DENIED) && ok;

    if (child_job_query != nullptr) CloseHandle(child_job_query);
    if (child_gate_wait != nullptr) CloseHandle(child_gate_wait);
    CloseHandle(job);
    CloseHandle(gate);
    job = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, job_name.c_str());
    gate = OpenEventW(EVENT_MODIFY_STATE, FALSE, gate_name.c_str());
    ok = check("关闭创建方句柄后 child 仍存活",
               WaitForSingleObject(process_info.hProcess, 0) == WAIT_TIMEOUT) && ok;
    ok = check("新句柄可重开命名 Job 并找到同一 child PID",
               job != nullptr &&
                   query_single_process(job, process_info.dwProcessId)) && ok;

    ok = check("child 的 wait-only handle pin 允许新 Host 重开 start gate",
               gate != nullptr) && ok;
    if (gate != nullptr) SetEvent(gate);
    const DWORD child_exit_wait = WaitForSingleObject(process_info.hProcess,
                                                       10000);
    DWORD child_exit_code = STILL_ACTIVE;
    const bool child_exited = child_exit_wait == WAIT_OBJECT_0 &&
        GetExitCodeProcess(process_info.hProcess, &child_exit_code) != FALSE &&
        child_exit_code == 0;
    ok = check("显式释放后测试 child 正常退出", child_exited) && ok;

    if (!child_exited) {
        /* 只对本测试自己以 PROCESS_INFORMATION 创建的精确进程做兜底清理。 */
        TerminateProcess(process_info.hProcess, ERROR_CANCELLED);
        WaitForSingleObject(process_info.hProcess, 5000);
    }
    if (job != nullptr) CloseHandle(job);
    if (gate != nullptr) CloseHandle(gate);
    CloseHandle(process_info.hProcess);
    return ok ? 0 : 1;
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    if (argc == 4 && std::wcscmp(argv[1], L"--child") == 0)
        return run_child(argv[2], argv[3]);
    return run_parent();
}
