// SL-4.11：独立运行器与专用helper；不执行Git，不使用挂载或真实index。
#include "gitfs/git_process.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <future>
#include <fstream>
#include <map>
#include <stdexcept>

using namespace gitfs;
namespace {
unsigned total = 0, failed = 0;
void check(bool ok, const char *label) {
    ++total;
    if (!ok) ++failed;
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
}
std::optional<std::wstring> environment(const wchar_t *key) {
    LPWCH block = GetEnvironmentStringsW();
    if (!block) throw std::runtime_error("GetEnvironmentStringsW");
    std::optional<std::wstring> found;
    for (const wchar_t *p = block; *p; ) {
        std::wstring entry(p);
        const auto equal = entry.find(L'=', entry[0] == L'=' ? 1 : 0);
        if (equal != std::wstring::npos && CompareStringOrdinal(entry.c_str(), static_cast<int>(equal), key, -1, TRUE) == CSTR_EQUAL)
            found = entry.substr(equal + 1);
        p += entry.size() + 1;
    }
    FreeEnvironmentStringsW(block);
    return found;
}
struct RestoreEnvironment {
    std::map<std::wstring, std::optional<std::wstring>> old;
    void set(const wchar_t *key, const wchar_t *value) {
        old.emplace(key, environment(key));
        if (!SetEnvironmentVariableW(key, value)) throw std::runtime_error("test environment setup");
    }
    ~RestoreEnvironment() { for (const auto &entry : old) SetEnvironmentVariableW(entry.first.c_str(), entry.second ? entry.second->c_str() : nullptr); }
};
struct Frames {
    const std::string &data;
    size_t offset = 0;
    uint32_t u32() {
        if (offset > data.size() || data.size() - offset < sizeof(uint32_t)) throw std::runtime_error("short u32");
        uint32_t value;
        std::memcpy(&value, data.data() + offset, sizeof(value));
        offset += sizeof(value);
        return value;
    }
    std::wstring wide() {
        const auto count = u32();
        if (count > (data.size() - offset) / sizeof(wchar_t)) throw std::runtime_error("short wide");
        std::wstring value(count, L'\0');
        std::memcpy(value.data(), data.data() + offset, count * sizeof(wchar_t));
        offset += count * sizeof(wchar_t);
        return value;
    }
};
std::string pattern(size_t size, unsigned salt) {
    std::string data(size, '\0');
    for (size_t n = 0; n != size; ++n) data[n] = static_cast<char>((n * 37 + salt) % 256);
    if (size >= 4) { data[0] = '\0'; data[1] = static_cast<char>(0xff); data[2] = '\r'; data[3] = '\n'; }
    return data;
}
bool terminated(const ProcessResult &result) {
    if (!result.started || !result.exited || !result.exit_code_valid) return false;
    HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, result.pid);
    if (!process) return GetLastError() == ERROR_INVALID_PARAMETER;
    const auto waited = WaitForSingleObject(process, 0);
    CloseHandle(process);
    return waited == WAIT_OBJECT_0;
}
ProcessRequest request(const std::wstring &helper, const std::wstring &cwd, const wchar_t *mode) {
    ProcessRequest value;
    value.executable = helper;
    value.cwd = cwd;
    value.arguments = {mode};
    value.timeout_ms = 10000;
    return value;
}
void inspect(const std::wstring &helper, const std::wstring &cwd) {
    RestoreEnvironment restore;
    restore.set(L"FG_PROCESS_OVERRIDE", L"parent override");
    restore.set(L"FG_PROCESS_DELETE", L"parent delete");
    restore.set(L"FG_PROCESS_EMPTY", L"parent nonempty");
    restore.set(L"FG_PROCESS_NEW", nullptr);
    restore.set(L"FG_PROCESS_KEEP", L"继承值");
    std::map<std::wstring, std::optional<std::wstring>> before;
    for (const auto &entry : restore.old) before[entry.first] = environment(entry.first.c_str());
    auto value = request(helper, cwd, L"inspect");
    const std::vector<std::wstring> arguments = {L"", L"中文 参数", L"a b", L"a\"b", L"trail \\", L"\\\"\\end\\", L"\t\""};
    value.arguments.insert(value.arguments.end(), arguments.begin(), arguments.end());
    value.environment = {{L"fg_process_override", L"子进程值"}, {L"fg_process_delete", std::nullopt},
        {L"FG_PROCESS_EMPTY", L""}, {L"FG_PROCESS_NEW", L"新增"}};
    const auto result = run_process(value);
    check(result.success() && result.out.size() > 4 && result.err.empty(), "显式helper / Unicode cwd与环境执行成功");
    Frames frames{result.out};
    check(frames.u32() == arguments.size(), "参数数量保留，空参数未丢失");
    for (const auto &argument : arguments) check(frames.wide() == argument, "参数原值：Unicode / 空格 / 引号 / 尾反斜杠");
    check(std::filesystem::path(frames.wide()) == std::filesystem::path(cwd), "子进程实际cwd准确");
    check(frames.u32() == 1 && frames.wide() == L"子进程值", "环境覆盖大小写等价键且无重复");
    check(frames.u32() == 0, "环境删除按键名大小写规则生效");
    check(frames.u32() == 1 && frames.wide().empty(), "环境空值存在，与缺席区分");
    check(frames.u32() == 1 && frames.wide() == L"新增", "私有block新增变量");
    check(frames.u32() == 1 && frames.wide() == L"继承值" && frames.offset == result.out.size(), "未编辑环境项原值继承且记录完整");
    bool unchanged = true;
    for (const auto &entry : before) unchanged = unchanged && environment(entry.first.c_str()) == entry.second;
    check(unchanged, "父进程相应环境前后完全不变");
    check(terminated(result) && result.cleanup_complete, "环境组直接子进程结束且自有资源收束");

    value.environment.push_back({L"FG_PROCESS_OVERRIDE", L"duplicate"});
    const auto duplicate = run_process(value);
    check(!duplicate.started && duplicate.prepare_error == ERROR_INVALID_PARAMETER && duplicate.cleanup_complete,
          "大小写等价重复edit明确拒绝，未启动子进程");
    HANDLE unrelated = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    check(unrelated && SetHandleInformation(unrelated, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "创建非白名单的可继承测试事件");
    auto inheritance = request(helper, cwd, L"inherit");
    inheritance.arguments.push_back(std::to_wstring(reinterpret_cast<uintptr_t>(unrelated)));
    const auto isolated = run_process(inheritance);
    check(isolated.success() && isolated.out == "ISOLATED" && WaitForSingleObject(unrelated, 0) == WAIT_TIMEOUT,
          "子进程只继承三路标准句柄，不能设置父进程的其他可继承事件");
    check(terminated(isolated) && isolated.cleanup_complete, "句柄隔离组直接子进程收束");
    if (unrelated) CloseHandle(unrelated);
}
void bytes(const std::wstring &helper, const std::wstring &cwd) {
    auto value = request(helper, cwd, L"bytes");
    value.input = pattern(1048689, 53);
    const auto result = run_process(value);
    uint64_t count = value.input.size(), hash = 14695981039346656037ull;
    for (unsigned char ch : value.input) { hash ^= ch; hash *= 1099511628211ull; }
    auto expected = pattern(196613, 7);
    expected.append(reinterpret_cast<const char *>(&count), sizeof(count));
    expected.append(reinterpret_cast<const char *>(&hash), sizeof(hash));
    check(result.success() && result.stdin_complete && result.stdin_written == value.input.size(), "大输入完整提交，stdin EOF正常交付");
    check(result.out == expected, "stdout原始字节完整且helper消费的输入长度 / 摘要准确");
    check(result.err == pattern(214127, 19), "stderr大流原始NUL / 非UTF8 / CRLF完整，不发生顺序互等");
    check(terminated(result) && result.cleanup_complete, "字节组进程及三路I/O收束");
    value.output_limit = 64;
    const auto limited = run_process(value);
    check(!limited.complete() && limited.stdout_error == ERROR_BUFFER_OVERFLOW && !limited.stdout_complete,
          "输出上限明确报告不完整，不静默截断为成功");
    check(terminated(limited) && limited.cleanup_complete, "超限也完成直接子进程收束");
}
void exits(const std::wstring &helper, const std::wstring &cwd) {
    const auto empty = run_process(request(helper, cwd, L"empty"));
    check(empty.success() && empty.out.empty() && empty.err.empty() && empty.stdin_written == 0,
          "合法空stdin / stdout / stderr正常成功");
    check(terminated(empty) && empty.cleanup_complete, "空输出组收束");
    const auto nonzero = run_process(request(helper, cwd, L"exit"));
    const char output[] = {'e', '\0', static_cast<char>(0xff), '\r', '\n'};
    check(nonzero.complete() && !nonzero.success() && nonzero.exit_code == 23 && nonzero.out == std::string(output, sizeof(output)),
          "非零退出保留有效原始码及字节，区别于传输失败");
    check(terminated(nonzero) && nonzero.cleanup_complete, "非零退出组收束");
    auto missing = request(helper, cwd, L"empty");
    missing.executable = (std::filesystem::path(cwd) / L"nonexistent-helper.exe").wstring();
    const auto absent = run_process(missing);
    check(!absent.started && !absent.exit_code_valid && absent.start_error == ERROR_FILE_NOT_FOUND && absent.cleanup_complete,
          "启动失败保留Win32错误，不伪造普通子进程退出码");
    missing.executable = L"relative-helper.exe";
    const auto relative = run_process(missing);
    check(!relative.started && relative.prepare_error == ERROR_INVALID_PARAMETER && relative.cleanup_complete, "拒绝exe搜索或相对路径启动");
}
void timeout_and_closed_input(const std::wstring &helper, const std::wstring &cwd) {
    auto value = request(helper, cwd, L"timeout");
    value.timeout_ms = 3000;
    const auto timeout = run_process(value);
    std::printf("TIMEOUT_RESULT exited=%d code_valid=%d cleanup_complete=%d cleanup_error=%u wait=%u job=%u tree=%d\n",
        timeout.exited, timeout.exit_code_valid, timeout.cleanup_complete, timeout.cleanup_error, timeout.wait_error, timeout.job_error, timeout.tree_complete);
    check(timeout.started && timeout.timed_out && !timeout.complete() && timeout.out == "READY",
          "helper READY握手已发生，超时保留此前字节及独立标志");
    check(terminated(timeout) && timeout.cleanup_complete, "超时终止直接子进程，取消 / 完成在途IO后返回");
    check(!timeout.start_error && !timeout.wait_error && !timeout.cleanup_error, "超时未被后续取消覆盖为其他主错误");
    auto early = request(helper, cwd, L"close-input");
    early.input = pattern(4 * 1024 * 1024, 31);
    const auto closed = run_process(early);
    check(closed.started && closed.exit_code_valid && closed.exit_code == 0 && closed.out == "CLOSED",
          "helper已关闭输入且exit0，输出和退出码仍完整保留");
    check(!closed.success() && !closed.stdin_complete && closed.stdin_error && closed.stdin_written < early.input.size(),
          "提前关闭导致不完整输入明确失败，exit0不能掩盖");
    check(closed.stdout_complete && closed.stderr_complete && terminated(closed) && closed.cleanup_complete,
          "输入失败仍排空输出并完成直接子进程 / 自有资源收束");
}
void descendants(const std::wstring &helper, const std::wstring &cwd, bool timeout) {
    const auto prefix = L"Local\\FastGitTree-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64()) + (timeout ? L"-timeout" : L"-normal");
    const auto leaf_name = prefix + L"-leaf", release_name = prefix + L"-release", ready_name = prefix + L"-ready";
    HANDLE leaf = CreateEventW(nullptr, TRUE, FALSE, leaf_name.c_str());
    HANDLE release = CreateEventW(nullptr, TRUE, FALSE, release_name.c_str());
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, ready_name.c_str());
    if (!leaf || !release || !ready) throw std::runtime_error("tree test events");
    const auto pids_path = std::filesystem::path(cwd) / (timeout ? L"tree-timeout.pids" : L"tree-normal.pids");
    auto value = request(helper, cwd, timeout ? L"tree-timeout" : L"tree-normal");
    value.arguments.insert(value.arguments.end(), {leaf_name, release_name, ready_name, pids_path.wstring()});
    value.timeout_ms = timeout ? 3000 : 10000;
    auto future = std::async(std::launch::async, [&] { return run_process(value); });
    const bool handshake = WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0;
    check(handshake, "受控后代READY与PID原件握手，无固定sleep");
    uint32_t pids[2]{};
    std::ifstream input(pids_path, std::ios::binary);
    input.read(reinterpret_cast<char *>(pids), sizeof(pids));
    HANDLE parent = pids[0] ? OpenProcess(SYNCHRONIZE, FALSE, pids[0]) : nullptr;
    const auto parent_open_error = parent ? ERROR_SUCCESS : GetLastError();
    HANDLE child = pids[1] ? OpenProcess(SYNCHRONIZE, FALSE, pids[1]) : nullptr;
    check(handshake && input.gcount() == sizeof(pids) && child &&
        WaitForSingleObject(child, 0) == WAIT_TIMEOUT, "持有实际后代句柄，归属进程仍在门闩等待");
    if (!timeout) {
        const bool parent_done = parent ? WaitForSingleObject(parent, 5000) == WAIT_OBJECT_0 :
            parent_open_error == ERROR_INVALID_PARAMETER;
        check(parent_done && future.wait_for(std::chrono::milliseconds(0)) == std::future_status::timeout,
            "直接子进程已退出且管道可关闭，运行器仍等待Job后代");
        SetEvent(release);
    }
    const auto result = future.get();
    std::printf("TREE_RESULT timeout=%d exited=%d code_valid=%d cleanup_complete=%d cleanup_error=%u wait=%u job=%u tree=%d\n",
        result.timed_out, result.exited, result.exit_code_valid, result.cleanup_complete, result.cleanup_error, result.wait_error, result.job_error, result.tree_complete);
    check(result.job_assigned && result.tree_complete && result.cleanup_complete &&
        !result.job_error && terminated(result), "Job创建归属及活跃计数归零后才返回");
    check(child && WaitForSingleObject(child, 0) == WAIT_OBJECT_0, "已持有的实际后代句柄确认终止");
    check(result.out == "TREE_READY" && (timeout ? result.timed_out && result.tree_terminated && !result.success() :
        result.success() && !result.tree_terminated), "正常放行与超时终止分别保留输出及结果");
    SetEvent(release);
    if (child) CloseHandle(child);
    if (parent) CloseHandle(parent);
    CloseHandle(ready); CloseHandle(release); CloseHandle(leaf);
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    try {
        if (argc != 2) throw std::runtime_error("absolute helper argument required");
        const auto cwd = std::filesystem::current_path() /
            (L"运行 空格-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
        check(std::filesystem::create_directory(cwd), "创建并保留唯一测试工作目录下的Unicode cwd");
        const std::wstring helper = argv[1];
        inspect(helper, cwd.wstring());
        bytes(helper, cwd.wstring());
        exits(helper, cwd.wstring());
        timeout_and_closed_input(helper, cwd.wstring());
        descendants(helper, cwd.wstring(), false);
        descendants(helper, cwd.wstring(), true);
    } catch (const std::exception &error) {
        check(false, error.what());
    }
    std::printf("SL-4.12 process: %u/%u PASS\n", total - failed, total);
    return failed ? 1 : 0;
}
