// SL-4.14命名专项的唯一新仓库与真实CLI夹具；不编入产品。
#pragma once
#include "gitfs_coordination_test_util.h"
#include <future>
#include <map>
namespace consumer_test {
using namespace coordination_test;
using namespace std::chrono_literals;
inline unsigned total = 0;
inline void check(bool ok, const char *label) {
    ++total; std::printf("%s: %s\n", ok ? "PASS" : "FAIL", label); std::fflush(stdout); require(ok, label);
}
inline ViewMutation changed(const std::wstring &path) {
    return {ViewMutationKind::Changed, ViewMutationScope::Path, path, ViewMutationScope::Path, {}};
}
struct Fixture {
    fs::path root, control, git, index;
    std::wstring executable, helper;
    std::string head, ref, stage;
    std::map<fs::path, std::string> files;
    std::map<std::wstring, std::optional<std::wstring>> old_environment, poisoned_environment;
    std::string foreign_identity;
    MutationGitRequest request;
    static std::optional<std::wstring> env(const std::wstring &key) {
        LPWCH block = GetEnvironmentStringsW(); require(block != nullptr, "environment snapshot"); std::optional<std::wstring> value;
        for (const wchar_t *at = block; *at;) { std::wstring entry(at); at += entry.size() + 1; const auto eq = entry.find(L'=');
            if (eq != std::wstring::npos && CompareStringOrdinal(entry.c_str(), static_cast<int>(eq), key.c_str(), -1, TRUE) == CSTR_EQUAL) value = entry.substr(eq + 1); }
        FreeEnvironmentStringsW(block); return value;
    }
    void poison(const std::wstring &key, const std::wstring &value) {
        old_environment.emplace(key, env(key)); require(SetEnvironmentVariableW(key.c_str(), value.c_str()) != FALSE, "set own test environment"); poisoned_environment[key] = env(key);
    }
    ~Fixture() { for (const auto &entry : old_environment) SetEnvironmentVariableW(entry.first.c_str(), entry.second ? entry.second->c_str() : nullptr); }
    ProcessResult seed(std::vector<std::wstring> arguments, bool bound = true) {
        ProcessRequest p; p.executable = executable; p.cwd = root.wstring(); p.timeout_ms = 10000;
        if (bound) p.arguments = {L"--git-dir=" + git.wstring(), L"--work-tree=" + root.wstring()};
        p.arguments.insert(p.arguments.end(), {L"-c", L"core.hooksPath=" + (control / L"template").wstring(), L"-c", L"core.fsmonitor=false",
            L"-c", L"index.threads=1", L"-c", L"index.version=2", L"-c", L"safe.directory=" + root.wstring()});
        p.arguments.insert(p.arguments.end(), arguments.begin(), arguments.end());
        LPWCH block = GetEnvironmentStringsW(); require(block != nullptr, "seed environment");
        for (const wchar_t *at = block; *at;) {
            const std::wstring entry(at); at += entry.size() + 1; const auto equal = entry.find(L'=');
            const auto key = entry.substr(0, equal);
            if (key.size() >= 4 && CompareStringOrdinal(key.c_str(), 4, L"GIT_", 4, TRUE) == CSTR_EQUAL) p.environment.push_back({key, std::nullopt});
        }
        FreeEnvironmentStringsW(block);
        auto set = [&](const std::wstring &key, const std::wstring &value) {
            for (auto &edit : p.environment) if (CompareStringOrdinal(edit.key.c_str(), -1, key.c_str(), -1, TRUE) == CSTR_EQUAL) { edit.value = value; return; }
            p.environment.push_back({key, value});
        };
        set(L"GIT_CONFIG_NOSYSTEM", L"1"); set(L"GIT_CONFIG_SYSTEM", (control / L"empty-config").wstring()); set(L"GIT_CONFIG_GLOBAL", (control / L"empty-config").wstring());
        set(L"GIT_TERMINAL_PROMPT", L"0"); set(L"GIT_NO_LAZY_FETCH", L"1");
        auto result = run_process(p); log_command("fixture", p, result); require(result.success(), "fixture Git command"); return result;
    }
    void setup() {
        check(root == fs::current_path() / L"fixture" && !fs::exists(root) && fs::create_directory(root), "只创建运行前冻结的唯一新合成仓库根");
        git = root / L".git"; index = git / L"index"; control = root / L".fixture-control";
        fs::create_directory(control); fs::create_directory(control / L"template"); write(control / L"empty-config", "");
        seed({L"init", L"--template=" + (control / L"template").wstring(), L"--initial-branch=main", L"."}, false);
        fs::create_directory(root / L"dir");
        files[root / L"alpha.txt"] = std::string("alpha\0binary\r\n", 14);
        files[root / L"dir/中文.txt"] = "unicode path\r\n"; files[root / L"keep.txt"] = "keep skip and assume\n"; files[root / L"plain.txt"] = "plain\n";
        for (const auto &file : files) write(file.first, file.second);
        seed({L"add", L"--", L"alpha.txt", L"dir/中文.txt", L"keep.txt", L"plain.txt"});
        seed({L"-c", L"user.name=FastGit Fixture", L"-c", L"user.email=fixture@invalid", L"commit", L"-m", L"SL-4.14 synthetic source integration"});
        seed({L"update-index", L"--skip-worktree", L"--", L"alpha.txt", L"dir/中文.txt", L"keep.txt"});
        seed({L"update-index", L"--assume-unchanged", L"--", L"alpha.txt", L"keep.txt"});
        head = read(git / L"HEAD"); ref = read(git / L"refs/heads/main"); stage = seed({L"ls-files", L"--stage", L"--full-name", L"-z"}).out;
        request = git_request(executable, root);
        const auto foreign = control / L"foreign-index"; write(foreign, "FOREIGN-INDEX-SENTINEL"); foreign_identity = file_id(foreign);
        poison(L"GIT_DIR", control.wstring()); poison(L"GIT_WORK_TREE", control.wstring()); poison(L"GIT_INDEX_FILE", foreign.wstring());
        poison(L"GIT_CONFIG_COUNT", L"1"); poison(L"GIT_CONFIG_KEY_0", L"core.fsmonitor"); poison(L"GIT_CONFIG_VALUE_0", L"must-not-execute");
    }
    std::map<std::string, char> flags() {
        const auto bytes = seed({L"ls-files", L"-v", L"--full-name", L"-z"}).out;
        std::map<std::string, char> values; size_t start = 0;
        while (start < bytes.size()) { const auto end = bytes.find('\0', start); require(end != std::string::npos && end >= start + 3 && bytes[start + 1] == ' ', "flags NUL format"); values.emplace(bytes.substr(start + 2, end - start - 2), bytes[start]); start = end + 1; }
        return values;
    }
    void protect() {
        bool env_same = true; for (const auto &entry : poisoned_environment) env_same = env_same && env(entry.first) == entry.second;
        check(env_same && read(control / L"foreign-index") == "FOREIGN-INDEX-SENTINEL" && file_id(control / L"foreign-index") == foreign_identity,
            "owner/真实CLI/失败关闭均保持父环境与外来index字节/身份");
        check(read(git / L"HEAD") == head && read(git / L"refs/heads/main") == ref, "HEAD符号文件及实际分支提交保持");
        check(seed({L"ls-files", L"--stage", L"--full-name", L"-z"}).out == stage, "全量stage路径/OID/mode保持");
        bool same = true; for (const auto &file : files) same = same && read(file.first) == file.second;
        check(same && !fs::exists(index.wstring() + L".lock"), "工作区原字节保持且真实锁已收束");
    }
};
struct Gates {
    std::wstring name;
    Event acquired, go, managed, end, leaf_ready, leaf_release;
    explicit Gates(const std::string &operation) : name(L"Local\\fastgit-sl4-test-" + std::to_wstring(GetCurrentProcessId()) + L"-" + fs::path(operation).wstring()),
        acquired(name + L"-acquired"), go(name + L"-go"), managed(name + L"-managed"), end(name + L"-end"), leaf_ready(name + L"-leaf-ready"), leaf_release(name + L"-leaf-release") {}
};
struct Client {
    ProcessRequest request;
    std::future<ProcessResult> future;
    Gates &gates;
    ~Client() {
        if (future.valid()) {
            SetEvent(gates.go.handle); SetEvent(gates.end.handle);
            try { const auto result = future.get(); log_command("client/unwind", request, result); std::printf("CLIENT_UNWIND_OUTPUT\n%s\n", result.out.c_str()); }
            catch (...) { std::printf("CLIENT_UNWIND observation failed\n"); }
            std::fflush(stdout);
        }
    }
    Client(Fixture &f, CoordinationEndpoint endpoint, const std::string &operation, const std::string &mode, Gates &g, CoordinationCode expected) : gates(g) {
        request.executable = f.helper; request.cwd = f.root.wstring(); request.timeout_ms = 30000;
        request.arguments = {f.executable, f.root.wstring(), endpoint.pipe, std::to_wstring(endpoint.owner.pid), std::to_wstring(endpoint.owner.creation_time),
            fs::path(endpoint.repository).wstring(), fs::path(endpoint.generation).wstring(), fs::path(endpoint.content_generation).wstring(), fs::path(operation).wstring(),
            fs::path(mode).wstring(), g.name, std::to_wstring(static_cast<unsigned>(expected))};
        future = std::async(std::launch::async, [copy = request] { return run_process(copy); });
    }
    ProcessResult finish(bool killed = false) {
        auto result = future.get(); log_command("client", request, result); std::printf("CLIENT_OUTPUT_BEGIN\n%sCLIENT_OUTPUT_END\n", result.out.c_str()); std::fflush(stdout);
        check(killed ? result.complete() && result.exit_code != 0 : result.success(), "真实CLI及测试runner Job/IO完整收束"); return result;
    }
};
} // namespace consumer_test
