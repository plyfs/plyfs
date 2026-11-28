// SL-4.12：一个新普通本地仓库，真实scratch清位与发布；无挂载或用户仓库。
#include "gitfs/view_mutation_git.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <stdexcept>

using namespace gitfs;
namespace fs = std::filesystem;
namespace {
unsigned total = 0, failed = 0;
void check(bool condition, const char *label) {
    ++total; if (!condition) ++failed;
    std::printf("%s: %s\n", condition ? "PASS" : "FAIL", label);
    if (!condition) throw std::runtime_error(label); // 首个未预期差异停止，不执行后续发布。
}
std::string utf8(const std::wstring &text) {
    if (text.empty()) return "";
    const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (!size) throw std::runtime_error("UTF-8 path");
    std::string value(size, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), value.data(), size, nullptr, nullptr);
    return value;
}
std::string hex(const std::string &bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (unsigned char ch : bytes) { text += digits[ch >> 4]; text += digits[ch & 15]; }
    return text;
}
std::string read(const fs::path &path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("read fixture file");
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
void write(const fs::path &path, const std::string &bytes) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file || !file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()))) throw std::runtime_error("write fixture file");
    file.close(); if (!file) throw std::runtime_error("close fixture file");
}
std::string id(const fs::path &path) {
    HANDLE file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    BY_HANDLE_FILE_INFORMATION info{};
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, &info)) throw std::runtime_error("fixture identity");
    CloseHandle(file);
    return std::to_string(info.dwVolumeSerialNumber) + ":" + std::to_string(info.nFileIndexHigh) + ":" + std::to_string(info.nFileIndexLow);
}
std::optional<std::wstring> environment(const std::wstring &key) {
    LPWCH block = GetEnvironmentStringsW();
    if (!block) throw std::runtime_error("environment snapshot");
    std::optional<std::wstring> value;
    for (const wchar_t *p = block; *p; ) {
        const std::wstring entry(p); p += entry.size() + 1;
        const auto equal = entry.find(L'=');
        if (equal != std::wstring::npos && CompareStringOrdinal(entry.c_str(), static_cast<int>(equal), key.c_str(), -1, TRUE) == CSTR_EQUAL)
            value = entry.substr(equal + 1);
    }
    FreeEnvironmentStringsW(block); return value;
}
struct RestoreEnvironment {
    std::map<std::wstring, std::optional<std::wstring>> old, poisoned;
    void set(const std::wstring &key, const std::wstring &value) {
        old.emplace(key, environment(key));
        if (!SetEnvironmentVariableW(key.c_str(), value.c_str())) throw std::runtime_error("poison environment");
        poisoned[key] = environment(key);
    }
    bool unchanged() const {
        for (const auto &entry : poisoned) if (environment(entry.first) != entry.second) return false;
        return true;
    }
    ~RestoreEnvironment() { for (const auto &entry : old) SetEnvironmentVariableW(entry.first.c_str(), entry.second ? entry.second->c_str() : nullptr); }
};
bool same_events(const std::vector<ViewMutation> &a, const std::vector<ViewMutation> &b) {
    if (a.size() != b.size()) return false;
    for (size_t n = 0; n != a.size(); ++n)
        if (a[n].kind != b[n].kind || a[n].scope != b[n].scope || a[n].relative_path != b[n].relative_path ||
            a[n].destination_scope != b[n].destination_scope || a[n].destination_path != b[n].destination_path) return false;
    return true;
}
void log_process(const std::string &name, const ProcessRequest &request, const ProcessResult &result) {
    std::printf("COMMAND %s exe_utf8_hex=%s cwd_utf8_hex=%s\n", name.c_str(), hex(utf8(request.executable)).c_str(), hex(utf8(request.cwd)).c_str());
    for (const auto &arg : request.arguments) std::printf("ARG %s\n", hex(utf8(arg)).c_str());
    for (const auto &edit : request.environment) std::printf("ENV %s %s\n", utf8(edit.key).c_str(), edit.value ? hex(utf8(*edit.value)).c_str() : "<deleted>");
    std::printf("RAW stdin=%s stdout=%s stderr=%s\n", hex(request.input).c_str(), hex(result.out).c_str(), hex(result.err).c_str());
    std::printf("PROCESS start=%d exit_valid=%d exit=%u timeout=%d prepare=%u start_error=%u wait=%u internal=%u stdin=%u stdout=%u stderr=%u cleanup=%u job=%u job_assigned=%d tree_complete=%d tree_terminated=%d closed=%d\n",
        result.started, result.exit_code_valid, result.exit_code, result.timed_out, result.prepare_error, result.start_error, result.wait_error,
        result.internal_error, result.stdin_error, result.stdout_error, result.stderr_error, result.cleanup_error, result.job_error,
        result.job_assigned, result.tree_complete, result.tree_terminated, result.cleanup_complete);
}
void log_result(const char *name, const MutationGitResult &result) {
    std::printf("TRANSACTION %s publication=%u error=%u system=%u cleanup=%u complete=%d writers_closed=%d detail=%s\n",
        name, static_cast<unsigned>(result.publication), static_cast<unsigned>(result.error), result.system_error,
        result.cleanup_error, result.cleanup_complete, result.writers_closed, result.detail.c_str());
    for (const auto &command : result.commands) log_process(std::string(name) + "/" + command.phase, command.request, command.result);
    for (const auto &artifact : result.artifacts) std::printf("ARTIFACT path_utf8_hex=%s identity=%s final_identity=%s owned=%d state=%s\n",
        hex(utf8(artifact.path)).c_str(), artifact.identity.c_str(), artifact.final_identity.c_str(), artifact.owned, artifact.final_state.c_str());
    std::fflush(stdout);
}
struct Fixture {
    fs::path root, git, control, index;
    std::wstring executable, helper;
    std::string original, head, head_ref;
    std::map<fs::path, std::string> files;
    MutationGitRequest request;
    ProcessResult seed(const std::vector<std::wstring> &arguments, bool bound = true) {
        ProcessRequest process;
        process.executable = executable; process.cwd = root.wstring(); process.timeout_ms = 10000;
        if (bound) process.arguments = {L"--git-dir=" + git.wstring(), L"--work-tree=" + root.wstring()};
        process.arguments.insert(process.arguments.end(), {L"-c", L"core.hooksPath=" + (control / L"template").wstring(),
            L"-c", L"core.fsmonitor=false", L"-c", L"index.threads=1", L"-c", L"index.version=2", L"-c", L"safe.directory=" + root.wstring()});
        process.arguments.insert(process.arguments.end(), arguments.begin(), arguments.end());
        LPWCH block = GetEnvironmentStringsW();
        if (!block) throw std::runtime_error("seed environment");
        for (const wchar_t *p = block; *p; ) {
            std::wstring entry(p); p += entry.size() + 1;
            const auto equal = entry.find(L'=');
            auto key = entry.substr(0, equal);
            if (key.size() >= 4 && CompareStringOrdinal(key.c_str(), 4, L"GIT_", 4, TRUE) == CSTR_EQUAL)
                process.environment.push_back({key, std::nullopt});
        }
        FreeEnvironmentStringsW(block);
        // 上面清理继承键后仅追加不重复的固定键。
        auto set = [&](const std::wstring &key, const std::wstring &value) {
            for (auto &edit : process.environment) if (CompareStringOrdinal(edit.key.c_str(), -1, key.c_str(), -1, TRUE) == CSTR_EQUAL) { edit.value = value; return; }
            process.environment.push_back({key, value});
        };
        set(L"GIT_CONFIG_NOSYSTEM", L"1");
        set(L"GIT_CONFIG_SYSTEM", (control / L"empty-config").wstring());
        set(L"GIT_CONFIG_GLOBAL", (control / L"empty-config").wstring());
        set(L"GIT_TERMINAL_PROMPT", L"0"); set(L"GIT_NO_LAZY_FETCH", L"1");
        auto result = run_process(process); log_process("fixture", process, result);
        check(result.success(), "新合成夹具的显式真实Git命令成功且Job收束");
        return result;
    }
    void setup() {
        check(root == fs::current_path() / L"fixture" && !fs::exists(root) && fs::create_directory(root), "只创建执行原件冻结的唯一新夹具根");
        control = root / L".fixture-control"; git = root / L".git"; index = git / L"index";
        fs::create_directory(control); fs::create_directory(control / L"template"); write(control / L"empty-config", "");
        seed({L"init", L"--template=" + (control / L"template").wstring(), L"--initial-branch=main", L"."}, false);
        fs::create_directory(root / L"dir");
        files[root / L"alpha.txt"] = std::string("alpha\0data\r\n", 12);
        files[root / L"dir/中文.txt"] = "unicode path\r\n";
        files[root / L"keep.txt"] = "keep skip and assume\n";
        files[root / L"plain.txt"] = "plain\n";
        for (const auto &file : files) write(file.first, file.second);
        seed({L"add", L"--", L"alpha.txt", L"dir/中文.txt", L"keep.txt", L"plain.txt"});
        seed({L"-c", L"user.name=FastGit Fixture", L"-c", L"user.email=fixture@invalid", L"commit", L"-m", L"SL-4.12 local synthetic seed"});
        seed({L"update-index", L"--skip-worktree", L"--", L"alpha.txt", L"dir/中文.txt", L"keep.txt"});
        seed({L"update-index", L"--assume-unchanged", L"--", L"alpha.txt", L"keep.txt"});
        original = read(index); head = read(git / L"HEAD"); head_ref = read(git / L"refs/heads/main");
        request.executable = executable; request.git_dir = git.wstring(); request.work_tree = root.wstring(); request.index = index.wstring();
        request.binding.control_paths = {L".fixture-control", L".fastgit"};
        request.events = {{ViewMutationKind::Changed, ViewMutationScope::Path, L"alpha.txt", ViewMutationScope::Path, {}}};
    }
    MutationGitResult apply(const char *name, const MutationGitRequest &value) {
        const auto result = apply_view_mutations_git(value); log_result(name, result); return result;
    }
    void restore_index() { check(!fs::exists(index.wstring() + L".lock"), "恢复本票夹具前真实锁已收束"); write(index, original); }
    void unpublished(const MutationGitResult &result, MutationGitError expected) {
        check(result.publication == IndexPublication::NotPublished && result.error == expected && !result.success(), "预期失败保留分层原因且未发布");
        check(result.cleanup_complete && result.writers_closed && !fs::exists(index.wstring() + L".lock"), "失败的写入者及自有真实锁收束");
        check(read(index) == original, "发布前失败保留live原字节");
        check(same_events(result.events, request.events), "失败逐字段保留原事件、两端路径/范围与顺序");
    }
};
void remove_foreign_fixture_lock(const fs::path &path, const std::string &expected, const fs::path &root) {
    check(path == root / L".git/index.lock" && fs::exists(path) && id(path) == expected,
        "回收本测试外来锁前核对精确绝对路径、存在与文件身份");
    std::printf("REMOVE_OWN_FIXTURE_LOCK path_utf8_hex=%s identity=%s\n", hex(utf8(path.wstring())).c_str(), expected.c_str());
    HANDLE file = CreateFileW(path.c_str(), DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    FILE_DISPOSITION_INFO disposition{TRUE};
    const bool removed = file != INVALID_HANDLE_VALUE && SetFileInformationByHandle(file, FileDispositionInfo, &disposition, sizeof(disposition));
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    check(removed && !fs::exists(path), "仅按本测试拥有的锁句柄回收，不递归删除");
}
void exercise(Fixture &fixture) {
    auto request = fixture.request;
    const auto original_stage = fixture.seed({L"ls-files", L"--stage", L"--full-name", L"-z"}).out;
    const auto original_flags = fixture.seed({L"ls-files", L"-v", L"--full-name", L"-z"}).out;
    check(original_flags.find(std::string("s alpha.txt\0", 12)) != std::string::npos && original_flags.find("s keep.txt") != std::string::npos,
        "真实夹具含候选与非候选skip加assume-unchanged");
    const auto foreign_index = fixture.control / L"foreign-index";
    write(foreign_index, "FOREIGN-INDEX-SENTINEL");
    const auto foreign_config = fixture.control / L"foreign-config";
    write(foreign_config, "[core]\nfsmonitor = must-not-execute\n");
    RestoreEnvironment environment;
    environment.set(L"GIT_DIR", (fixture.control / L"wrong-dir").wstring());
    environment.set(L"GIT_WORK_TREE", fixture.control.wstring());
    environment.set(L"GIT_INDEX_FILE", foreign_index.wstring());
    environment.set(L"GIT_CONFIG_GLOBAL", foreign_config.wstring());
    environment.set(L"GIT_CONFIG_COUNT", L"1"); environment.set(L"GIT_CONFIG_KEY_0", L"core.fsmonitor"); environment.set(L"GIT_CONFIG_VALUE_0", L"must-not-execute");

    request.events.push_back({ViewMutationKind::Changed, ViewMutationScope::Subtree, L"dir", ViewMutationScope::Path, {}});
    auto result = fixture.apply("commit_exact_candidates", request);
    check(result.success() && result.publication == IndexPublication::Published && result.plan.paths.size() == 2, "真实Git清两候选并实际发布index");
    check(result.commands.size() == 3 && result.commands[1].request.input == std::string("alpha.txt\0dir/\xe4\xb8\xad\xe6\x96\x87.txt\0", 25),
        "命令只在scratch上snapshot/update/verify，候选原始UTF-8 NUL批量传入");
    const auto flags = fixture.seed({L"ls-files", L"-v", L"--full-name", L"-z"}).out;
    check(flags.find("h alpha.txt") != std::string::npos && flags.find("H dir/") != std::string::npos && flags.find("s keep.txt") != std::string::npos && flags.find("H plain.txt") != std::string::npos,
        "候选skip清除、非候选skip与全部assume-unchanged保持");
    check(fixture.seed({L"ls-files", L"--stage", L"--full-name", L"-z"}).out == original_stage, "成功后完整path/mode/OID/stage由真实Git核对相同");
    check(environment.unchanged() && read(foreign_index) == "FOREIGN-INDEX-SENTINEL", "继承Git重定向/配置注入被隔离，父环境与外来index未变");
    fixture.restore_index(); request = fixture.request;

    auto empty = request; empty.events[0].relative_path = L"untracked-new.txt";
    const auto before_id = id(fixture.index);
    result = fixture.apply("no_change", empty);
    check(result.success() && result.publication == IndexPublication::NoChange && result.plan.paths.empty() && result.commands.size() == 1 &&
        read(fixture.index) == fixture.original && id(fixture.index) == before_id, "空候选只snapshot，不发布、不重写live身份或字节");

    auto invalid = request;
    invalid.events.push_back({ViewMutationKind::Changed, ViewMutationScope::Path, L"../invalid", ViewMutationScope::Path, {}});
    result = fixture.apply("mixed_invalid_batch", invalid);
    check(result.error == MutationGitError::Plan && same_events(result.events, invalid.events) && result.plan.paths.empty() && result.commands.size() == 1 &&
        result.cleanup_complete && read(fixture.index) == fixture.original, "混合有效/无效事件整批拒绝，无部分清位且原事件保留");

    const fs::path lock = fixture.index.wstring() + L".lock";
    check(!fs::exists(lock), "外来锁用例前无真实锁");
    write(lock, std::string("FOREIGN-LOCK\0KNOWN", 18));
    const auto lock_id = id(lock), lock_bytes = read(lock);
    result = fixture.apply("foreign_lock_preserved", request);
    check(result.error == MutationGitError::Lock && result.commands.empty() && read(lock) == lock_bytes && id(lock) == lock_id &&
        read(fixture.index) == fixture.original, "外来真实index.lock冲突明确失败，已知字节/身份完全保留");
    remove_foreign_fixture_lock(lock, lock_id, fixture.root);

    auto git_failure = request;
    git_failure.test_hook = [](auto point, const auto &phase, const auto &, ProcessRequest *process) {
        if (point == MutationGitTestPoint::BeforeCommand && phase == "update") process->arguments.push_back(L"--sl4-12-invalid-option");
    };
    result = fixture.apply("scratch_git_failure", git_failure); fixture.unpublished(result, MutationGitError::Process);
    check(result.commands.size() == 2 && result.commands.back().result.complete() && result.commands.back().result.exit_code != 0 &&
        !result.commands.back().result.err.empty(), "真实scratch Git失败保存非零码与原始stderr，传输完整");

    auto postcheck = request;
    postcheck.test_hook = [&](auto point, const auto &, const auto &scratch, auto *) {
        if (point == MutationGitTestPoint::AfterUpdate) write(scratch, fixture.original);
    };
    result = fixture.apply("postcheck_rejects_change", postcheck); fixture.unpublished(result, MutationGitError::Postcondition);
    check(result.commands.size() == 2 && result.commands.back().result.success(), "真实update成功后仅注入scratch后置差异，验证拒绝发布");

    auto generation = request;
    const auto changed_live = fixture.original + "noncooperative-generation";
    generation.test_hook = [&](auto point, const auto &, const auto &, auto *) {
        if (point == MutationGitTestPoint::BeforePublish) write(fixture.index, changed_live);
    };
    result = fixture.apply("live_generation_mismatch", generation);
    check(result.error == MutationGitError::Generation && result.publication == IndexPublication::NotPublished &&
        result.cleanup_complete && read(fixture.index) == changed_live, "同代失配不发布，保留绕过锁的注入结果而不覆盖");
    fixture.restore_index();

    HANDLE deny_delete = INVALID_HANDLE_VALUE;
    auto publish_failure = request;
    publish_failure.test_hook = [&](auto point, const auto &, const auto &, auto *) {
        if (point == MutationGitTestPoint::BeforePublish) deny_delete = CreateFileW(fixture.index.c_str(), GENERIC_READ,
            FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    };
    result = fixture.apply("publish_failure", publish_failure);
    if (deny_delete != INVALID_HANDLE_VALUE) CloseHandle(deny_delete);
    fixture.unpublished(result, MutationGitError::Publish);
    check(result.system_error != 0, "真实Windows共享约束导致发布失败，原始错误保留");

    auto cleanup_failure = request;
    cleanup_failure.test_hook = [](auto point, const auto &, const auto &, auto *) {
        if (point == MutationGitTestPoint::BeforeCleanup) throw std::runtime_error("injected cleanup reporting failure");
    };
    result = fixture.apply("published_cleanup_failure", cleanup_failure);
    check(result.publication == IndexPublication::Published && result.cleanup_error && !result.cleanup_complete && !result.success() &&
        read(fixture.index) != fixture.original && !fs::exists(lock), "发布后收尾失败如实报告已发布加清理失败，不能声称live未变");
    fixture.restore_index();

    const auto prefix = L"Local\\FastGitIndexTimeout-" + std::to_wstring(GetCurrentProcessId());
    const auto leaf_name = prefix + L"-leaf", release_name = prefix + L"-release", ready_name = prefix + L"-ready";
    HANDLE leaf = CreateEventW(nullptr, TRUE, FALSE, leaf_name.c_str());
    HANDLE release = CreateEventW(nullptr, TRUE, FALSE, release_name.c_str());
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, ready_name.c_str());
    check(leaf && release && ready, "仅创建本测试受控后代事件");
    auto timeout = request;
    timeout.test_hook = [&](auto point, const auto &phase, const auto &, ProcessRequest *process) {
        if (point == MutationGitTestPoint::BeforeCommand && phase == "update") {
            process->executable = fixture.helper; process->arguments = {L"tree-timeout", leaf_name, release_name, ready_name,
                (fixture.control / L"timeout.pids").wstring()}; process->timeout_ms = 3000;
        }
    };
    result = fixture.apply("scratch_writer_timeout", timeout);
    SetEvent(release); CloseHandle(leaf); CloseHandle(release); CloseHandle(ready);
    fixture.unpublished(result, MutationGitError::Process);
    check(result.commands.size() == 2 && result.commands.back().result.timed_out && result.commands.back().result.out == "TREE_READY" &&
        result.commands.back().result.job_assigned && result.commands.back().result.tree_complete && result.commands.back().result.tree_terminated,
        "只替换scratch update阶段为受控写入树超时，全部收束后才回收真实锁");

    auto corrupt = fixture.original; corrupt.back() ^= 1; write(fixture.index, corrupt);
    result = fixture.apply("invalid_index_checksum", request);
    check(result.error == MutationGitError::IndexFormat && result.commands.empty() && result.cleanup_complete && read(fixture.index) == corrupt,
        "尾摘要不正确在执行Git前拒绝并保持该输入");
    fixture.restore_index();
    const auto config_path = fixture.git / L"config";
    const auto config = read(config_path);
    write(config_path, config + "\n[include]\npath = unknown-external\n");
    result = fixture.apply("unsupported_config", request);
    check(result.error == MutationGitError::Config && result.commands.empty() && !fs::exists(lock) && read(fixture.index) == fixture.original,
        "未知include配置在锁和Git执行之前明确拒绝，不自动转换");
    write(config_path, config);
    check(read(fixture.git / L"HEAD") == fixture.head && read(fixture.git / L"refs/heads/main") == fixture.head_ref &&
        fixture.seed({L"ls-files", L"--stage", L"--full-name", L"-z"}).out == original_stage,
        "全部有限用例后HEAD与原始完整stage内容未变");
    for (const auto &file : fixture.files) check(read(file.first) == file.second, "夹具工作区文件原字节未变");
    check(environment.unchanged() && read(foreign_index) == "FOREIGN-INDEX-SENTINEL", "所有事务结束后父环境与外来重定向目标仍未变");
}
} // namespace
int wmain(int argc, wchar_t **argv) {
    try {
        if (argc != 4) throw std::runtime_error("absolute Git/helper/frozen fixture required");
        Fixture fixture;
        fixture.executable = argv[1]; fixture.helper = argv[2]; fixture.root = argv[3];
        fixture.setup(); exercise(fixture);
    } catch (const std::exception &error) {
        if (!failed) { ++total; ++failed; }
        std::printf("STOP: %s\n", error.what());
    }
    std::printf("SL-4.12 Git: %u/%u PASS\n", total - failed, total);
    return failed ? 1 : 0;
}
