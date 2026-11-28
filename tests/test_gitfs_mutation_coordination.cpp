// SL-4.13：一个新普通仓库，真实owner/CLI/Job与两命令set_all；无挂载。
#include "gitfs_coordination_test_util.h"
#include <algorithm>
#include <atomic>
#include <future>
#include <map>
using namespace coordination_test;
using namespace std::chrono_literals;
namespace {
unsigned total = 0;
ViewMutationCoordination *active_owner = nullptr;
std::atomic<bool> aborting{false};
struct OwnerEvidence;
OwnerEvidence *active_evidence = nullptr;
struct OwnerEvidence {
    ViewMutationCoordination &owner;
    bool saved = false;
    explicit OwnerEvidence(ViewMutationCoordination &value) : owner(value) { active_owner = &owner; active_evidence = this; }
    ~OwnerEvidence() {
        if (!saved) {
            try { owner.request_close(); log_status("unwind", owner.close()); }
            catch (const std::exception &e) { std::printf("OWNER_UNWIND error=%s\n", e.what()); log_status("unwind-partial", owner.status()); }
        }
        active_owner = nullptr; active_evidence = nullptr;
    }
};
void check(bool ok, const char *label) { ++total; std::printf("%s: %s\n", ok ? "PASS" : "FAIL", label); std::fflush(stdout); require(ok, label); }
ViewMutation changed(const std::wstring &path) { return {ViewMutationKind::Changed, ViewMutationScope::Path, path, ViewMutationScope::Path, {}}; }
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
        seed({L"-c", L"user.name=FastGit Fixture", L"-c", L"user.email=fixture@invalid", L"commit", L"-m", L"SL-4.13 synthetic local coordination"});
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
    ~Client() {
        if (future.valid()) {
            try { const auto result = future.get(); log_command("client/unwind", request, result); std::printf("CLIENT_UNWIND_OUTPUT\n%s\n", result.out.c_str()); }
            catch (...) { std::printf("CLIENT_UNWIND observation failed\n"); }
            std::fflush(stdout);
        }
    }
    Client(Fixture &f, CoordinationEndpoint endpoint, const std::string &operation, const std::string &mode, Gates &g, CoordinationCode expected) {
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
CoordinationOptions options(Fixture &f, CoordinationInputDomain domain = CoordinationInputDomain::ControlledNoCallbacks) {
    CoordinationOptions o; o.git = f.request; o.input_domain = domain; o.lease_timeout_ms = 15000; return o;
}
void normal(ViewMutationCoordination &owner, const std::wstring &path) {
    const auto sequence = owner.accept(changed(path)); check(sequence != 0 && owner.wait_for_completion(sequence, 10s), "真实普通事务完成并确认可见路径");
}
void closed(ViewMutationCoordination &owner, const char *name, Fixture &f) {
    const auto state = owner.close(); log_status(name, state);
    if (active_evidence && &active_evidence->owner == &owner) active_evidence->saved = true;
    check(state.phase == CoordinationPhase::Closed && state.worker_exited && state.server_exited && !state.lease_active &&
        state.assigned_client_jobs == state.closed_client_jobs && !state.client_job_error, "关闭收齐worker/IPC及全部客户端Job实际归零");
    const auto bytes = read(f.index), identity = file_id(f.index); const auto commands = state.git.size();
    check(owner.accept(changed(L"plain.txt")) == 0 && !owner.wait_for_completion(state.accepted + 1, 0ms), "关闭后立即拒绝新输入并唤醒未完成等待");
    check(read(f.index) == bytes && file_id(f.index) == identity && owner.status().git.size() == commands, "关闭后拒绝路径不执行Git且index字节/身份保持");
    f.protect();
}
void remove_own_foreign_lock(const fs::path &path, const std::string &expected, Fixture &f) {
    check(path == f.root / L".git/index.lock" && fs::exists(path) && file_id(path) == expected, "回收外来夹具锁前核对精确绝对路径/存在/身份");
    std::printf("REMOVE_OWN_FIXTURE_LOCK path_hex=%s identity=%s\n", hex(utf8(path.wstring())).c_str(), expected.c_str());
    HANDLE file = CreateFileW(path.c_str(), DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    FILE_DISPOSITION_INFO dispose{TRUE}; require(file != INVALID_HANDLE_VALUE && SetFileInformationByHandle(file, FileDispositionInfo, &dispose, sizeof(dispose)), "remove owned fixture lock"); CloseHandle(file);
    check(!fs::exists(path), "仅回收本测试拥有的已核对锁句柄");
}
void exercise(Fixture &f) {
    std::string previous_generation;
    {
        std::printf("CASE real_setall_inflight_and_replays\n");
        Event before(L""), release(L""); std::atomic<bool> block{false};
        auto o = options(f); o.test_hook = [&](CoordinationTestPoint point) { if (point == CoordinationTestPoint::BeforeNormal && block.exchange(false)) { before.set(); release.wait(); } };
        ViewMutationCoordination owner(o); OwnerEvidence evidence(owner); check(owner.start(), "独立owner核对仓库/内容并开放真实IPC");
        previous_generation = owner.endpoint().generation;
        const auto same_process = coordination_exchange(owner.endpoint(), coordination_begin_message(owner.endpoint(), "same-owner"));
        check(same_process.code == CoordinationCode::Identity && owner.status().phase == CoordinationPhase::Running && owner.status().epoch == 0, "同owner进程拒绝发生在状态推进前");
        ViewMutationCoordination duplicate(o); check(!duplicate.start(), "同一实际仓库拒绝第二个owner且不执行Git");
        normal(owner, L"alpha.txt"); block = true; const auto sequence = owner.accept(changed(L"dir/中文.txt")); before.wait();
        Gates gates("success"); Client client(f, owner.endpoint(), "success", "replay", gates, CoordinationCode::Ok);
        check(owner.wait_for_phase(CoordinationPhase::Quiescing, 5s), "Begin先封普通准入并等待真实在途事务");
        check(!gates.acquired.signaled() && owner.status().begin_watermark == sequence && owner.status().acknowledged == 1, "在途未结束时不确认租约且水位/ack准确");
        release.set(); gates.acquired.wait();
        check(owner.wait_for_completion(sequence, 1s) && owner.status().phase == CoordinationPhase::Leased &&
            owner.status().lease_visible_paths.size() == 2, "排空管理前水位后确认租约并保存两个已确认路径");
        const auto index_before = read(f.index);
        for (const auto &test : std::vector<std::pair<std::string, CoordinationCode>>{{"hold", CoordinationCode::Busy}, {"wrong-repo", CoordinationCode::Binding},
                {"wrong-generation", CoordinationCode::Stale}, {"wrong-client", CoordinationCode::Identity}, {"wrong-version", CoordinationCode::Protocol}, {"wrong-owner", CoordinationCode::Identity}}) {
            Gates rejected("reject-" + test.first); Client competitor(f, owner.endpoint(), "reject-" + test.first, test.first, rejected, test.second); competitor.finish();
            check(read(f.index) == index_before && owner.status().phase == CoordinationPhase::Leased, "竞争/错绑定拒绝保持原索引和现有租约");
        }
        gates.go.set(); gates.managed.wait(); auto flags = f.flags();
        check((flags["alpha.txt"] == 's') && flags[utf8(L"dir/中文.txt")] == 'S' && flags["keep.txt"] == 's', "真实两命令set_all确实重新置skip且assume保持");
        gates.end.set(); client.finish(); check(owner.status().phase == CoordinationPhase::Running, "同代恢复完成后才重新开放准入");
        flags = f.flags(); check(flags["alpha.txt"] == 'h' && flags[utf8(L"dir/中文.txt")] == 'H' && flags["keep.txt"] == 's' && flags["plain.txt"] == 'S', "仅恢复已确认路径的skip，非候选及全部assume保持");
        closed(owner, "success", f);
    }
    {
        std::printf("CASE quarantined_input\n"); ViewMutationCoordination owner(options(f)); OwnerEvidence evidence(owner); check(owner.start() && owner.endpoint().generation != previous_generation, "新owner显式生成新generation"); normal(owner, L"alpha.txt");
        Gates gates("ambiguous"); Client client(f, owner.endpoint(), "ambiguous", "setall", gates, CoordinationCode::AmbiguousInput); gates.acquired.wait();
        const auto sequence = owner.accept(changed(L"keep.txt")); const auto count = owner.status().git.size();
        check(sequence != 0 && owner.status().inputs.back().state == CoordinationInputState::Quarantined && owner.status().git.size() == count, "租约期输入保留在隔离epoch且不执行正常清位");
        gates.go.set(); gates.managed.wait(); gates.end.set(); client.finish(); const auto s = owner.status();
        check(s.phase == CoordinationPhase::Failed && s.failure == CoordinationCode::AmbiguousInput && s.visible_paths == std::vector<std::string>{"alpha.txt"} &&
            s.inputs.back().sequence == sequence && s.inputs.back().event.relative_path == L"keep.txt" && !owner.wait_for_completion(sequence, 0ms), "End不吞隔离原事件/已确认路径，不ack或恢复健康");
        closed(owner, "ambiguous", f);
    }
    {
        std::printf("CASE unproven_empty_source\n"); ViewMutationCoordination owner(options(f, CoordinationInputDomain::UnprovenSource)); OwnerEvidence evidence(owner); check(owner.start(), "未证明来源的owner可启动但无恢复特权");
        Gates gates("no-barrier"); Client client(f, owner.endpoint(), "no-barrier", "hold", gates, CoordinationCode::AmbiguousInput);
        gates.acquired.wait(); gates.go.set(); gates.managed.wait(); gates.end.set(); client.finish();
        check(owner.status().failure == CoordinationCode::AmbiguousInput && owner.status().inputs.empty(), "即使空队列也不把End当异步源完成屏障"); closed(owner, "no-barrier", f);
    }
    {
        std::printf("CASE input_during_reconciliation\n"); Event before(L""), release(L""); auto o = options(f);
        o.test_hook = [&](CoordinationTestPoint point) { if (point == CoordinationTestPoint::BeforeReconcile) { before.set(); release.wait(); } };
        ViewMutationCoordination owner(o); OwnerEvidence evidence(owner); check(owner.start(), "重协调竞争owner启动"); normal(owner, L"alpha.txt");
        Gates gates("reconcile-input"); Client client(f, owner.endpoint(), "reconcile-input", "setall", gates, CoordinationCode::AmbiguousInput);
        gates.acquired.wait(); gates.go.set(); gates.managed.wait(); gates.end.set(); before.wait();
        const auto sequence = owner.accept(changed(L"plain.txt")); release.set(); client.finish();
        check(owner.status().failure == CoordinationCode::AmbiguousInput && !owner.wait_for_completion(sequence, 0ms) && owner.status().inputs.back().state == CoordinationInputState::Quarantined,
            "恢复过程中新增隔离输入在最终提交前复查并保持未ack"); closed(owner, "reconcile-input", f);
    }
    {
        std::printf("CASE reconcile_foreign_lock_failure\n"); Event before(L""), release(L""); auto o = options(f);
        o.test_hook = [&](CoordinationTestPoint point) { if (point == CoordinationTestPoint::BeforeReconcile) { before.set(); release.wait(); } };
        ViewMutationCoordination owner(o); OwnerEvidence evidence(owner); check(owner.start(), "重协调失败owner启动"); normal(owner, L"alpha.txt");
        Gates gates("reconcile-fail"); Client client(f, owner.endpoint(), "reconcile-fail", "setall", gates, CoordinationCode::Transaction);
        gates.acquired.wait(); gates.go.set(); gates.managed.wait(); gates.end.set(); before.wait();
        const auto path = f.root / L".git/index.lock";
        HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        require(file != INVALID_HANDLE_VALUE, "create known foreign lock"); const std::string sentinel = "FOREIGN-COORDINATION-LOCK"; DWORD size = 0;
        require(WriteFile(file, sentinel.data(), static_cast<DWORD>(sentinel.size()), &size, nullptr) && size == sentinel.size(), "foreign lock bytes"); CloseHandle(file);
        const auto identity = file_id(path), bytes = read(f.index); release.set(); client.finish(); const auto s = owner.status();
        const auto found = std::find_if(s.git.begin(), s.git.end(), [](const auto &r) { return r.phase == "end/reconcile"; });
        check(s.failure == CoordinationCode::Transaction && found != s.git.end() && found->transaction.error == MutationGitError::Lock && s.visible_paths == std::vector<std::string>{"alpha.txt"}, "真实恢复事务锁失败完整保留结果与已确认路径");
        check(read(f.index) == bytes && read(path) == sentinel && file_id(path) == identity, "失败保持管理后index及外来锁字节/身份");
        remove_own_foreign_lock(path, identity, f); closed(owner, "reconcile-fail", f);
    }
    {
        std::printf("CASE content_generation_changed\n"); ViewMutationCoordination owner(options(f)); OwnerEvidence evidence(owner); check(owner.start(), "内容换代owner启动"); normal(owner, L"alpha.txt");
        Gates gates("generation"); Client client(f, owner.endpoint(), "generation", "setall", gates, CoordinationCode::Generation);
        gates.acquired.wait(); gates.go.set(); gates.managed.wait(); const auto after_management = read(f.index);
        const auto ref_path = f.git / L"refs/heads/main"; check(read(ref_path) == f.ref, "注入前只核对本票夹具真实ref"); write(ref_path, std::string(40, '0') + "\n");
        gates.end.set(); client.finish(); check(owner.status().failure == CoordinationCode::Generation && read(f.index) == after_management && read(ref_path) == std::string(40, '0') + "\n", "内容换代拒绝恢复并保持注入ref和管理后index");
        owner.close(); check(!owner.status().lease_active && owner.status().worker_exited && owner.status().server_exited, "复原自有ref前owner及写者均已关闭");
        std::printf("RESTORE_OWN_FIXTURE_REF path_hex=%s\n", hex(utf8(ref_path.wstring())).c_str()); write(ref_path, f.ref); closed(owner, "generation", f);
    }
    {
        std::printf("CASE client_orphan_job\n"); ViewMutationCoordination owner(options(f)); OwnerEvidence evidence(owner); check(owner.start(), "异常CLI后代owner启动"); normal(owner, L"alpha.txt");
        Gates gates("orphan"); Client client(f, owner.endpoint(), "orphan", "orphan", gates, CoordinationCode::Ok);
        gates.acquired.wait(); gates.go.set(); gates.managed.wait();
        const auto pid = static_cast<DWORD>(std::stoul(read(f.control / L"orphan.pid")));
        HANDLE descendant = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid); check(descendant && WaitForSingleObject(descendant, 0) == WAIT_TIMEOUT, "持有实际受控后代句柄并证明尚存活");
        gates.end.set(); client.finish();
        check(owner.wait_for_phase(CoordinationPhase::Failed, 5s), "CLI未End退出被真实进程观察发现");
        check(WaitForSingleObject(descendant, 5000) == WAIT_OBJECT_0, "owner收束自己的租约Job并使后代句柄终止"); CloseHandle(descendant);
        check(owner.status().failure == CoordinationCode::Abandoned && owner.status().visible_paths == std::vector<std::string>{"alpha.txt"} && owner.accept(changed(L"keep.txt")) == 0,
            "异常退出保留路径/原因并封闭正常写入"); closed(owner, "orphan", f);
    }
    {
        std::printf("CASE lease_deadline\n"); auto o = options(f); o.lease_timeout_ms = 1000;
        ViewMutationCoordination owner(o); OwnerEvidence evidence(owner); check(owner.start(), "短期限租约owner启动");
        Gates gates("deadline"); Client client(f, owner.endpoint(), "deadline", "hold", gates, CoordinationCode::Ok); gates.acquired.wait();
        check(owner.wait_for_phase(CoordinationPhase::Failed, 5s), "实际租约截止由等待器观察，不依赖固定sleep"); client.finish(true);
        check(owner.status().failure == CoordinationCode::Timeout, "超时保留原因且本次客户端Job收束"); closed(owner, "deadline", f);
    }
    {
        std::printf("CASE client_explicit_fail\n"); ViewMutationCoordination owner(options(f)); OwnerEvidence evidence(owner); check(owner.start(), "Fail协议owner启动");
        Gates gates("client-fail"); Client client(f, owner.endpoint(), "client-fail", "fail", gates, CoordinationCode::ClientFailed);
        gates.acquired.wait(); gates.go.set(); gates.managed.wait(); gates.end.set(); client.finish();
        check(owner.status().failure == CoordinationCode::ClientFailed, "匹配Fail关闭写者但不恢复健康"); closed(owner, "client-fail", f);
    }
    {
        std::printf("CASE owner_close_with_client_and_waiter\n"); ViewMutationCoordination owner(options(f)); OwnerEvidence evidence(owner); check(owner.start(), "关闭屏障owner启动");
        Gates gates("closing"); Client client(f, owner.endpoint(), "closing", "hold", gates, CoordinationCode::Closed); gates.acquired.wait();
        const auto sequence = owner.accept(changed(L"keep.txt")); auto waiter = std::async(std::launch::async, [&] { return owner.wait_for_completion(sequence, 10s); });
        auto closing = std::async(std::launch::async, [&] { return owner.close(); });
        check(owner.wait_for_phase(CoordinationPhase::Closing, 5s) && !waiter.get(), "关闭封两类准入并唤醒未ack等待者");
        check(closing.wait_for(0ms) != std::future_status::ready && owner.accept(changed(L"plain.txt")) == 0, "活动CLI未退场时关闭不返回，新输入明确拒绝");
        Gates rejected("close-reject"); Client competitor(f, owner.endpoint(), "close-reject", "hold", rejected, CoordinationCode::Closed); competitor.finish();
        gates.go.set(); gates.managed.wait(); gates.end.set(); client.finish(); const auto state = closing.get();
        check(state.inputs.back().state == CoordinationInputState::Quarantined && state.acknowledged < state.accepted, "关闭保留隔离输入原件且不伪造ack"); closed(owner, "closing", f);
    }
}
} // namespace
int wmain(int argc, wchar_t **argv) {
    try {
        failure_hook = [] { aborting = true; if (active_owner) active_owner->request_close(); };
        require(argc == 4, "explicit Git/helper/fixture"); Fixture fixture; fixture.executable = argv[1]; fixture.helper = argv[2]; fixture.root = argv[3];
        fixture.setup(); exercise(fixture); std::printf("SL-4.13 coordination: %u/%u PASS\n", total, total); return 0;
    } catch (const std::exception &e) { std::printf("STOP: %s; no subsequent cases; inflight work drained and recorded; retained fixture\n", e.what()); std::fflush(stdout); return 1; }
}
