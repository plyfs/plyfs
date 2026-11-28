// FG-N4 AS-1：M-1 前置验证 + AS-1a/1b/1c/1e + convert/merge 原生 set_all + PL-5 防抖/压实 + FG-N4.2a 只读加速专项
#include "backends/git_backend.h"
#include "backends/git_object_store.h"
#include "backends/git_shared_cache.h"
#include "gitfs/checkout.h"
#include "gitfs/cmd_parse.h"
#include "gitfs/host_runtime.h"
#include "gitfs/lifecycle.h"
#include "gitfs/lifecycle_gate.h"
#include "gitfs/merge.h"
#include "gitfs/skip_worktree.h"
#include "gitfs/supervisor_ipc.h"
#include "gitfs/supervisor_runtime.h"
#include "gitfs/view_mutation_coordination.h"
#include "gitfs/view_mutation_git.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace gitfs;
namespace fs = std::filesystem;

namespace {

unsigned total = 0;
unsigned failed = 0;

void check(bool condition, const char *label) {
    ++total;
    if (!condition) {
        ++failed;
        std::printf("FAIL: %s\n", label);
        throw std::runtime_error(label);
    }
    std::printf("PASS: %s\n", label);
}

std::string read_bytes(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw std::runtime_error("read_bytes failed");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_bytes(const fs::path &p, const std::string &bytes) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out || !out.write(bytes.data(), static_cast<std::streamsize>(bytes.size())))
        throw std::runtime_error("write_bytes failed");
    out.close();
    if (!out) throw std::runtime_error("close failed");
}

struct ScopedEnv {
    std::string key;
    std::string prev;
    bool had_prev = false;
    ScopedEnv(const char *k, const char *val) : key(k) {
        DWORD n = GetEnvironmentVariableA(k, nullptr, 0);
        if (n > 0) {
            had_prev = true;
            prev.assign(n, '\0');
            DWORD got = GetEnvironmentVariableA(k, &prev[0], n);
            prev.resize(got);
        }
        SetEnvironmentVariableA(k, val);
    }
    ~ScopedEnv() {
        if (had_prev) SetEnvironmentVariableA(key.c_str(), prev.c_str());
        else SetEnvironmentVariableA(key.c_str(), nullptr);
    }
};

ProcessResult run_git_isolated(const std::wstring &git_exe, const fs::path &cwd,
                               const fs::path &empty_cfg,
                               const std::vector<std::wstring> &args,
                               bool hook_bypass = false) {
    ProcessRequest req;
    req.executable = git_exe;
    req.cwd = cwd.wstring();
    req.arguments = args;
    req.environment = {
        {L"GIT_CONFIG_NOSYSTEM", L"1"},
        {L"GIT_CONFIG_SYSTEM", empty_cfg.wstring()},
        {L"GIT_CONFIG_GLOBAL", empty_cfg.wstring()},
        {L"GIT_TERMINAL_PROMPT", L"0"},
        {L"GIT_OPTIONAL_LOCKS", L"0"},
    };
    if (hook_bypass) {
        req.environment.push_back({L"FASTGIT_HOOK_BYPASS", L"1"});
    }
    return run_process(req);
}

void run_git_ok(const std::wstring &git_exe, const fs::path &cwd,
                const fs::path &empty_cfg,
                const std::vector<std::wstring> &args,
                const char *err_label,
                bool hook_bypass = false) {
    auto r = run_git_isolated(git_exe, cwd, empty_cfg, args, hook_bypass);
    if (!r.success()) {
        std::printf("GIT ERR [%s]: exit=%u out=%s err=%s\n",
                    err_label, r.exit_code, r.out.c_str(), r.err.c_str());
        throw std::runtime_error(err_label);
    }
}

std::string trim_nl(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}

std::vector<std::string> split_nul(const std::string &raw) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nul = raw.find('\0', pos);
        if (nul == std::string::npos) nul = raw.size();
        if (nul > pos) out.push_back(raw.substr(pos, nul - pos));
        pos = nul + 1;
    }
    return out;
}

fs::path create_repo(const std::wstring &git_exe, const fs::path &dir,
                     const fs::path &empty_tpl, const fs::path &empty_cfg,
                     const std::vector<std::pair<std::string, std::string>> &files) {
    fs::create_directories(dir);
    run_git_ok(git_exe, dir, empty_cfg,
               {L"init", L"--template=" + empty_tpl.wstring(), L"--initial-branch=main", L"."},
               "git init");
    run_git_ok(git_exe, dir, empty_cfg, {L"config", L"core.autocrlf", L"false"}, "cfg autocrlf");
    run_git_ok(git_exe, dir, empty_cfg, {L"config", L"index.version", L"2"}, "cfg index.version");
    run_git_ok(git_exe, dir, empty_cfg, {L"config", L"user.name", L"As1Test"}, "cfg user.name");
    run_git_ok(git_exe, dir, empty_cfg, {L"config", L"user.email", L"as1@example.invalid"}, "cfg user.email");
    for (const auto &[rel, content] : files) {
        write_bytes(dir / fs::path(utf8_to_wide(rel)), content);
    }
    if (!files.empty()) {
        run_git_ok(git_exe, dir, empty_cfg, {L"add", L"--all"}, "git add");
        run_git_ok(git_exe, dir, empty_cfg, {L"commit", L"-m", L"init"}, "git commit");
    }
    return dir;
}

std::map<std::string, char> parse_ls_files_v(const std::string &raw) {
    std::map<std::string, char> m;
    for (const auto &line : split_nul(raw)) {
        if (line.size() > 2 && line[1] == ' ') {
            m[line.substr(2)] = line[0];
        }
    }
    return m;
}

MutationGitRequest make_native_req(const fs::path &repo) {
    MutationGitRequest req;
    req.executable = L"C:\\nonexistent\\must-not-run-git.exe";
    req.work_tree = repo.wstring();
    req.git_dir = (repo / L".git").wstring();
    req.index = (repo / L".git" / L"index").wstring();
    req.native_index_io = true;
    return req;
}

} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc >= 8 && std::wcscmp(argv[1], L"--n41a-sup-req") == 0) {
        const std::wstring pipe = argv[2];
        const std::wstring op_w = argv[3];
        const std::wstring req_id_w = argv[4];
        const std::wstring target = argv[5];
        const std::wstring data_dir = (std::wcscmp(argv[6], L"-") == 0) ? std::wstring() : std::wstring(argv[6]);
        const uint32_t flags = static_cast<uint32_t>(std::wcstoul(argv[7], nullptr, 10));
        SupervisorRequest req{};
        if (op_w == L"convert") req.op = static_cast<uint32_t>(SupervisorOp::Convert);
        else if (op_w == L"mount") req.op = static_cast<uint32_t>(SupervisorOp::Mount);
        else if (op_w == L"unmount") req.op = static_cast<uint32_t>(SupervisorOp::Unmount);
        else return 20;
        req.flags = flags;
        const std::string rid = wide_to_utf8(req_id_w);
        if (rid.size() >= sizeof(req.request_id) ||
            target.size() >= sizeof(req.target) / sizeof(wchar_t) ||
            data_dir.size() >= sizeof(req.data_dir) / sizeof(wchar_t)) {
            return 21;
        }
        std::memcpy(req.request_id, rid.data(), rid.size());
        std::wmemcpy(req.target, target.data(), target.size());
        std::wmemcpy(req.data_dir, data_dir.data(), data_dir.size());
        SupervisorResponse resp{};
        std::string ipc_err;
        if (!supervisor_ipc_call(pipe, req, &resp, 8000, &ipc_err) || !resp.accepted) {
            std::fprintf(stderr, "n41a-sup-req rejected: code=%u err=%s detail=%s\n",
                         resp.gate_code, ipc_err.c_str(), resp.detail);
            return 22;
        }
        return 0;
    }
    if (argc >= 5 && std::wcscmp(argv[1], L"--bench-sandbox") == 0) {
        const fs::path base_repo = argv[2];
        const fs::path bench_root = argv[3];
        const uint32_t slot_count = std::max<uint32_t>(1u, std::min<uint32_t>(16u, static_cast<uint32_t>(std::wcstoul(argv[4], nullptr, 10))));
        wchar_t self_buf[MAX_PATH]{};
        const DWORD self_n = GetModuleFileNameW(nullptr, self_buf, MAX_PATH);
        if (self_n == 0 || self_n >= MAX_PATH) return 30;
        const fs::path dwarfs_union = fs::path(std::wstring(self_buf, self_n)).parent_path() / L"dwarfs-union.exe";
        if (!fs::is_regular_file(dwarfs_union)) return 31;
        const fs::path empty_cfg = bench_root / L"empty-gitconfig";
        write_bytes(empty_cfg, "");

        const std::wstring ns_tag = L"fg-n52-bench-" + std::to_wstring(GetCurrentProcessId());
        const fs::path sup_root = bench_root / L"sup-root";
        const fs::path ledger_path = sup_root / L"gate" / L"ledger";
        const fs::path rt_dir = sup_root / L"runtime";
        const fs::path slots_dir = bench_root / L"slots";
        fs::create_directories(ledger_path.parent_path());
        fs::create_directories(rt_dir);
        fs::create_directories(slots_dir);
        GateResult lr_init{};
        if (!LifecycleGate::initialize_ledger_explicit(ledger_path.wstring(), &lr_init) || !lr_init)
            return 32;
        HANDLE sd_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!sd_ev) return 33;

        GateNamespace ns{
            L"Local\\fastgit-" + ns_tag + L"-mtx",
            ledger_path.wstring(),
            L"Local\\fastgit-" + ns_tag + L"-done",
            200
        };
        SupervisorConfig scfg;
        scfg.pipe_name = L"\\\\.\\pipe\\" + ns_tag;
        scfg.host_executable = dwarfs_union.wstring();
        scfg.runtime_dir = rt_dir.wstring();
        scfg.requester_exit_timeout_ms = 10000;
        scfg.host_ready_timeout_ms = 25000;
        scfg.host_exit_timeout_ms = 30000;
        scfg.shutdown_event = sd_ev;
        scfg.max_slots = slot_count + 4;
        scfg.slots_dir = slots_dir.wstring();

        std::unique_ptr<SupervisorServer> srv;
        if (!SupervisorServer::open_testing(ns, scfg, srv) || !srv) {
            CloseHandle(sd_ev);
            return 34;
        }
        int srv_rc = -1;
        std::string srv_err;
        std::thread srv_thread([&]() { srv_rc = srv->run(&srv_err); });

        auto dir_bytes = [](const fs::path &p) -> uint64_t {
            uint64_t sum = 0;
            std::error_code ec;
            for (const auto &it : fs::recursive_directory_iterator(p, fs::directory_options::skip_permission_denied, ec)) {
                if (!ec && it.is_regular_file(ec)) sum += it.file_size(ec);
            }
            return sum;
        };
        auto run_du = [&](const fs::path &cwd, const std::vector<std::wstring> &args) -> ProcessResult {
            ProcessRequest pr;
            pr.executable = dwarfs_union.wstring();
            pr.cwd = cwd.wstring();
            pr.timeout_ms = 60000;
            pr.arguments = args;
            pr.environment = {
                {L"GIT_CONFIG_NOSYSTEM", L"1"},
                {L"GIT_CONFIG_SYSTEM", empty_cfg.wstring()},
                {L"GIT_CONFIG_GLOBAL", empty_cfg.wstring()},
                {L"GIT_TERMINAL_PROMPT", L"0"},
                {L"GIT_NO_LAZY_FETCH", L"1"},
            };
            return run_process(pr);
        };
        auto query_slot = [&](const std::wstring &target) -> SupervisorResponse {
            SupervisorRequest q{};
            q.op = static_cast<uint32_t>(SupervisorOp::Query);
            const size_t n = std::min(target.size(), sizeof(q.target) / sizeof(wchar_t) - 1);
            if (n) std::wmemcpy(q.target, target.data(), n);
            SupervisorResponse resp{};
            std::string qerr;
            for (int a = 0; a < 50; ++a) {
                if (supervisor_ipc_call(scfg.pipe_name, q, &resp, 5000, &qerr) && resp.accepted)
                    return resp;
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return resp;
        };

        std::vector<fs::path> sb_paths(slot_count), sb_data(slot_count);
        for (uint32_t i = 0; i < slot_count; ++i) {
            sb_paths[i] = bench_root / (L"sup_sb_" + std::to_wstring(i));
            sb_data[i] = bench_root / (L"sup_data_" + std::to_wstring(i));
        }
        bool ok = true;
        auto t0 = std::chrono::steady_clock::now();
        {
            std::vector<std::thread> ths;
            std::atomic<uint32_t> bad{0};
            for (uint32_t i = 0; i < slot_count; ++i) {
                ths.emplace_back([&, i]() {
                    ProcessResult r = run_du(bench_root, {
                        L"gitfs", L"sandbox", L"create",
                        sb_paths[i].wstring(), base_repo.wstring(),
                        L"--branch", L"bench/agent-" + std::to_wstring(i),
                        L"--data-dir", sb_data[i].wstring(),
                        L"--supervised", L"--supervisor-pipe", scfg.pipe_name
                    });
                    if (!r.success()) bad.fetch_add(1);
                });
            }
            for (auto &t : ths) t.join();
            if (bad.load() != 0) ok = false;
            for (uint32_t i = 0; i < slot_count && ok; ++i) {
                bool m = false;
                for (int k = 0; k < 400; ++k) {
                    const auto q = query_slot(sb_paths[i].wstring());
                    if (q.blocked != 0) break;
                    if (q.mounted == 1 && q.endpoint_pipe[0] != L'\0') { m = true; break; }
                    std::this_thread::sleep_for(std::chrono::milliseconds(25));
                }
                if (!m) ok = false;
            }
        }
        auto t1 = std::chrono::steady_clock::now();
        uint64_t total_data_bytes = 0;
        for (uint32_t i = 0; i < slot_count && ok; ++i) {
            if (!fs::exists(sb_paths[i] / L"d00" / L"f_00000.txt")) ok = false;
            write_bytes(sb_paths[i] / (L"agent_cow_" + std::to_wstring(i) + L".txt"),
                        "bench-agent-" + std::to_string(i) + "\n");
            total_data_bytes += dir_bytes(sb_data[i]);
        }
        auto t2 = std::chrono::steady_clock::now();
        {
            std::vector<std::thread> ths;
            for (uint32_t i = 0; i < slot_count; ++i) {
                ths.emplace_back([&, i]() {
                    run_du(bench_root, {
                        L"gitfs", L"unmount", sb_paths[i].wstring(),
                        L"--supervised", L"--supervisor-pipe", scfg.pipe_name
                    });
                });
            }
            for (auto &t : ths) t.join();
            for (uint32_t i = 0; i < slot_count; ++i) {
                for (int k = 0; k < 400; ++k) {
                    const auto q = query_slot(sb_paths[i].wstring());
                    if (q.mounted == 0 &&
                        (q.state == static_cast<uint32_t>(LedgerKind::Idle) ||
                         q.state == static_cast<uint32_t>(LedgerKind::Closed)))
                        break;
                    std::this_thread::sleep_for(std::chrono::milliseconds(25));
                }
                std::string derr;
                if (fastgit_sandbox_destroy(sb_paths[i].wstring(), true, sb_data[i].wstring(), &derr) != 0)
                    ok = false;
            }
        }
        auto t3 = std::chrono::steady_clock::now();
        {
            SupervisorRequest sd{};
            sd.op = static_cast<uint32_t>(SupervisorOp::Shutdown);
            SupervisorResponse resp{};
            std::string sderr;
            supervisor_ipc_call(scfg.pipe_name, sd, &resp, 5000, &sderr);
        }
        SetEvent(sd_ev);
        if (srv_thread.joinable()) srv_thread.join();
        srv.reset();
        CloseHandle(sd_ev);

        const double cm_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        const double rw_ms = std::chrono::duration<double, std::milli>(t2 - t1).count();
        const double cl_ms = std::chrono::duration<double, std::milli>(t3 - t2).count();
        std::printf("BENCH_JSON:{\"ok\":%s,\"slots\":%u,\"create_mount_ms\":%.2f,"
                    "\"read_write_verify_ms\":%.2f,\"unmount_destroy_ms\":%.2f,"
                    "\"data_bytes\":%llu,\"srv_rc\":%d}\n",
                    ok ? "true" : "false", slot_count, cm_ms, rw_ms, cl_ms,
                    static_cast<unsigned long long>(total_data_bytes), srv_rc);
        return (ok && srv_rc == 0) ? 0 : 35;
    }
    if (argc >= 5 && std::wcscmp(argv[1], L"--n6-read-worker") == 0) {
        const fs::path target_repo = argv[2];
        const std::wstring pipe_arg = argv[3];
        const size_t limit = static_cast<size_t>(std::wcstoul(argv[4], nullptr, 10));
        if (pipe_arg != L"-") {
            SetEnvironmentVariableW(L"FASTGIT_OBJECT_CACHE_PIPE", pipe_arg.c_str());
        }
        auto t0 = std::chrono::steady_clock::now();
        auto store = GitObjectStore::open(target_repo.wstring());
        if (!store || !store->is_loaded()) return 41;
        std::string head_sha, tree_sha;
        if (store->resolve_head(&head_sha) != 0 || store->commit_tree(head_sha, &tree_sha) != 0)
            return 42;
        std::vector<std::string> blob_shas;
        auto collect = [&](auto &self, const std::string &tsha) -> bool {
            std::shared_ptr<const std::vector<GitTreeEntry>> ents;
            if (store->read_tree_shared(tsha, &ents) != 0 || !ents) return false;
            for (const auto &e : *ents) {
                if (e.is_dir()) {
                    if (!self(self, e.sha_hex)) return false;
                } else if (!e.is_gitlink()) {
                    blob_shas.push_back(e.sha_hex);
                }
            }
            return true;
        };
        if (!collect(collect, tree_sha)) return 43;
        const size_t count = (limit == 0 || limit > blob_shas.size()) ? blob_shas.size() : limit;
        uint64_t bytes_total = 0;
        uint64_t checksum = 14695981039346656037ULL;
        for (size_t i = 0; i < count; ++i) {
            GitObjectType bt = GitObjectType::Unknown;
            std::shared_ptr<const std::vector<uint8_t>> bv;
            if (store->read_blob_view(blob_shas[i], &bt, &bv) != 0 || !bv) return 44;
            bytes_total += bv->size();
            for (uint8_t b : *bv) {
                checksum ^= b;
                checksum *= 1099511628211ULL;
            }
        }
        const double ms = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - t0).count();
        std::printf("READ_JSON:{\"ok\":true,\"blobs\":%zu,\"bytes\":%llu,\"checksum\":%llu,"
                    "\"l2_enabled\":%s,\"l2_hits\":%llu,\"l2_misses\":%llu,"
                    "\"l2_puts\":%llu,\"l2_errors\":%llu,\"l0_decompresses\":%llu,\"elapsed_ms\":%.2f}\n",
                    count,
                    static_cast<unsigned long long>(bytes_total),
                    static_cast<unsigned long long>(checksum),
                    store->l2_enabled() ? "true" : "false",
                    static_cast<unsigned long long>(store->l2_hits()),
                    static_cast<unsigned long long>(store->l2_misses()),
                    static_cast<unsigned long long>(store->l2_puts()),
                    static_cast<unsigned long long>(store->l2_errors()),
                    static_cast<unsigned long long>(store->l0_blob_decompresses()),
                    ms);
        return 0;
    }
    try {
        check(argc == 3, "require <git.exe> <new_fixture_root>");
        const std::wstring git_exe = argv[1];
        const fs::path root = fs::path(argv[2]);
        check(root.filename() == L"fixture" && !fs::exists(root),
              "exclusive new fixture root does not exist");
        if (!root.parent_path().empty()) {
            fs::create_directories(root.parent_path());
        }
        check(fs::create_directory(root), "exclusive fixture root created");

        const fs::path empty_tpl = root / L"empty-tpl";
        const fs::path empty_cfg = root / L"empty-cfg";
        fs::create_directories(empty_tpl);
        write_bytes(empty_cfg, "");

        // ------------------------------------------------------------------
        // 1. M-1 前置验证：git checkout <ref> -- <subset> 保留其余条目 skip-worktree
        // ------------------------------------------------------------------
        {
            const fs::path r = create_repo(git_exe, root / L"m1_precheck", empty_tpl, empty_cfg,
                {{"u0.txt", "U0\n"}, {"u1.txt", "U1\n"}, {"d.txt", "D0\n"}, {"c.txt", "C0\n"}});
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"-b", L"feat"}, "m1 branch");
            write_bytes(r / L"c.txt", "C1\n");
            run_git_ok(git_exe, r, empty_cfg, {L"add", L"c.txt"}, "m1 add feat");
            run_git_ok(git_exe, r, empty_cfg, {L"commit", L"-m", L"feat"}, "m1 commit feat");
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"main"}, "m1 back main");

            // u0/u1/c 设 S，d 保留 H 且有工作区脏内容
            run_git_ok(git_exe, r, empty_cfg,
                       {L"update-index", L"--skip-worktree", L"--", L"u0.txt", L"u1.txt", L"c.txt"},
                       "m1 set skip");
            write_bytes(r / L"d.txt", "D-dirty\n");
            fs::remove(r / L"u0.txt");
            run_git_ok(git_exe, r, empty_cfg,
                       {L"update-index", L"--no-skip-worktree", L"--", L"c.txt"},
                       "m1 clear c skip");
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"feat", L"--", L"c.txt"},
                       "m1 partial checkout");
            auto flags = parse_ls_files_v(
                run_git_isolated(git_exe, r, empty_cfg, {L"ls-files", L"-v", L"-z"}).out);
            check(flags["u0.txt"] == 'S' && flags["u1.txt"] == 'S' && flags["d.txt"] == 'H',
                  "M-1: git checkout <ref> -- <paths> preserves skip bits on unchanged entries");
        }

        // ------------------------------------------------------------------
        // 2. AS-1a：read_tree_shared / stat_object / resolve_head stamp / 禁用开关
        // ------------------------------------------------------------------
        {
            ScopedEnv cache_on("FASTGIT_TREE_CACHE_MB", "16");
            const fs::path r = create_repo(git_exe, root / L"as1a_cache", empty_tpl, empty_cfg,
                {{"a.txt", "alpha-payload\n"}, {"sub/b.txt", "beta\n"}});
            const std::string c_main = trim_nl(
                run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out);
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"-b", L"b2"}, "as1a branch");
            write_bytes(r / L"sub/c.txt", "gamma\n");
            run_git_ok(git_exe, r, empty_cfg, {L"add", L"--all"}, "as1a add");
            run_git_ok(git_exe, r, empty_cfg, {L"commit", L"-m", L"b2"}, "as1a commit b2");
            const std::string c_b2 = trim_nl(
                run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out);
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"main"}, "as1a back main");

            auto store = GitObjectStore::open(r.wstring());
            check(store && store->is_loaded(), "AS-1a: open store");

            std::string h1;
            check(store->resolve_head(&h1) == 0 && h1 == c_main, "AS-1a: resolve_head loose main");
            std::string t_main;
            check(store->commit_tree(h1, &t_main) == 0 && t_main.size() == 40, "AS-1a: commit_tree");

            std::shared_ptr<const std::vector<GitTreeEntry>> tp1, tp2;
            std::vector<GitTreeEntry> tvec;
            check(store->read_tree_shared(t_main, &tp1) == 0 && tp1 && !tp1->empty(),
                  "AS-1a: first read_tree_shared");
            const uint64_t hits_before = store->tree_cache_hits();
            check(store->read_tree_shared(t_main, &tp2) == 0 && tp2 &&
                  store->tree_cache_hits() > hits_before,
                  "AS-1a: second read_tree_shared hits tree cache");
            check(store->read_tree(t_main, &tvec) == 0 && tvec.size() == tp1->size(),
                  "AS-1a: read_tree matches read_tree_shared");

            // stat_object hit + miss
            GitPathResult pr;
            check(store->resolve_path(L"a.txt", &pr) == 0, "AS-1a: resolve_path a.txt");
            GitObjectType ot = GitObjectType::Unknown;
            uint64_t sz = 0;
            const uint64_t sh_before = store->stat_cache_hits();
            check(store->stat_object(pr.sha_hex, &ot, &sz) == 0 &&
                  store->stat_cache_hits() > sh_before &&
                  ot == GitObjectType::Blob && sz == 14,
                  "AS-1a: stat_object hits stat cache & matches size");
            check(store->stat_object(std::string(40, '0'), &ot, &sz) == ENOENT,
                  "AS-1a: nonexistent OID returns ENOENT");

            // 切分支与 packed-refs stamp 失效验证
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"b2"}, "as1a switch b2");
            std::string h2;
            check(store->resolve_head(&h2) == 0 && h2 == c_b2,
                  "AS-1a: resolve_head stamp invalidates on branch switch");
            run_git_ok(git_exe, r, empty_cfg, {L"pack-refs", L"--all"}, "as1a pack-refs");
            std::string h2_packed;
            check(store->resolve_head(&h2_packed) == 0 && h2_packed == c_b2,
                  "AS-1a: resolve_head works with packed-refs");
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"main"}, "as1a back main2");
            std::string h_back;
            check(store->resolve_head(&h_back) == 0 && h_back == c_main,
                  "AS-1a: resolve_head invalidates back from packed-refs to loose/packed");

            // FASTGIT_TREE_CACHE_MB=0 禁用验证
            ScopedEnv cache_off("FASTGIT_TREE_CACHE_MB", "0");
            auto store0 = GitObjectStore::open(r.wstring());
            check(store0 && store0->is_loaded(), "AS-1a: open store with FASTGIT_TREE_CACHE_MB=0");
            std::shared_ptr<const std::vector<GitTreeEntry>> zp1, zp2;
            check(store0->read_tree_shared(t_main, &zp1) == 0 &&
                  store0->read_tree_shared(t_main, &zp2) == 0 &&
                  store0->tree_cache_hits() == 0,
                  "AS-1a: FASTGIT_TREE_CACHE_MB=0 disables tree cache");
        }

        // ------------------------------------------------------------------
        // 3. AS-1b：diff_trees vs git diff --name-only -z --no-renames 全场景 + 剪枝
        // ------------------------------------------------------------------
        {
            std::vector<std::pair<std::string, std::string>> files_a;
            // 未变大子树（250 文件），验证 SHA 剪枝不展开
            for (int d = 0; d < 5; ++d) {
                for (int i = 0; i < 50; ++i) {
                    files_a.push_back({"unchanged/sub" + std::to_string(d) + "/u_" +
                                       std::to_string(i) + ".txt",
                                       "U-" + std::to_string(d) + "-" + std::to_string(i)});
                }
            }
            files_a.push_back({"gone/s1/d1.txt", "del1"});
            files_a.push_back({"gone/s2/d2.txt", "del2"});
            files_a.push_back({"mod.bin", std::string("\x00\x01\xff\xfe", 4)});
            files_a.push_back({"empty.txt", ""});
            files_a.push_back({"exec.sh", "#!/bin/sh\necho hi\n"});
            files_a.push_back({"f2d", "was-file"});
            files_a.push_back({"d2f/leaf.txt", "was-dir"});
            files_a.push_back({"old_name.txt", "rename-body-12345"});
            for (int i = 0; i < 160; ++i) {
                files_a.push_back({"bulk/b_" + std::to_string(i) + ".txt",
                                   "v1-" + std::to_string(i)});
            }

            const fs::path r = create_repo(git_exe, root / L"as1b_diff", empty_tpl, empty_cfg, files_a);
            const std::string c_a = trim_nl(
                run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out);

            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"-b", L"target"}, "as1b branch");
            fs::remove_all(r / L"gone");
            write_bytes(r / L"added_root.txt", "root-added");
            write_bytes(r / L"deep/x/y/new.txt", "deep-added");
            write_bytes(r / L"mod.bin", std::string("\x00\x02\xaa", 3));
            write_bytes(r / L"empty.txt", "now-nonempty");
            run_git_ok(git_exe, r, empty_cfg, {L"update-index", L"--chmod=+x", L"exec.sh"}, "as1b chmod");
            fs::remove(r / L"f2d");
            write_bytes(r / L"f2d/leaf.txt", "now-dir");
            fs::remove_all(r / L"d2f");
            write_bytes(r / L"d2f", "now-file");
            fs::remove(r / L"old_name.txt");
            write_bytes(r / L"new_name.txt", "rename-body-12345");
            for (int i = 0; i < 150; ++i) {
                write_bytes(r / fs::path(L"bulk/b_" + std::to_wstring(i) + L".txt"),
                            "v2-" + std::to_string(i));
            }
            for (int i = 160; i < 310; ++i) {
                write_bytes(r / fs::path(L"bulk/b_" + std::to_wstring(i) + L".txt"),
                            "v2-new-" + std::to_string(i));
            }
            run_git_ok(git_exe, r, empty_cfg, {L"add", L"--all"}, "as1b add target");
            run_git_ok(git_exe, r, empty_cfg, {L"commit", L"-m", L"target"}, "as1b commit target");
            const std::string c_b = trim_nl(
                run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out);

            auto gdiff = run_git_isolated(git_exe, r, empty_cfg,
                {L"diff", L"--name-only", L"-z", L"--no-renames", L"main", L"target"});
            check(gdiff.success(), "AS-1b: reference git diff");
            std::vector<std::string> git_paths = split_nul(gdiff.out);
            std::sort(git_paths.begin(), git_paths.end());

            ScopedEnv cache_on("FASTGIT_TREE_CACHE_MB", "16");
            auto store = GitObjectStore::open(r.wstring());
            std::string ta, tb, derr;
            check(store->commit_tree(c_a, &ta) == 0 && store->commit_tree(c_b, &tb) == 0,
                  "AS-1b: commit_tree A/B");
            std::vector<TreeDiffEntry> diffs;
            std::vector<std::string> missing_blobs;
            const uint64_t miss0 = store->tree_cache_misses();
            check(store->diff_trees(ta, tb, &diffs, &derr, &missing_blobs) == 0,
                  "AS-1b: diff_trees succeeded");
            const uint64_t miss_used = store->tree_cache_misses() - miss0;

            std::vector<std::string> cpp_paths;
            cpp_paths.reserve(diffs.size());
            for (const auto &d : diffs) cpp_paths.push_back(d.path);
            std::sort(cpp_paths.begin(), cpp_paths.end());

            check(cpp_paths == git_paths && missing_blobs.empty(),
                  "AS-1b: diff_trees paths 100% match git diff --name-only -z --no-renames");
            // 仅读取根 + deep/x/y + gone/s1/s2 + f2d + d2f + bulk，unchanged/sub0..4 应被剪枝（<=18 trees）
            check(miss_used <= 20, "AS-1b: identical subtrees pruned during diff_trees");
        }

        // ------------------------------------------------------------------
        // 4. AS-1c + convert + merge 原生 fast path 与 incremental vs full 对齐
        // ------------------------------------------------------------------
        {
            ScopedEnv layout_w("FASTGIT_LAYOUT", "w");
            // test_gitfs_as1.exe 非 CLI 入口，@CLI@ gitfs status 无法识别；Section 4 设 FASTGIT_HOOK_BYPASS=1 测核心逻辑。
            ScopedEnv hook_bypass("FASTGIT_HOOK_BYPASS", "1");
            auto build_co_repo = [&](const std::wstring &name) {
                const fs::path r = create_repo(git_exe, root / name, empty_tpl, empty_cfg,
                    {{"keep_clean.txt", "KC\n"}, {"keep_dirty.txt", "KD\n"},
                     {"del_in_feat.txt", "DEL\n"}, {"mod.txt", "V1\n"}, {"sub/old.txt", "SO\n"}});
                run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"-b", L"feat"}, "co feat");
                fs::remove(r / L"del_in_feat.txt");
                write_bytes(r / L"mod.txt", "V2\n");
                write_bytes(r / L"added.txt", "ADD\n");
                write_bytes(r / L"sub/new.txt", "SN\n");
                run_git_ok(git_exe, r, empty_cfg, {L"add", L"--all"}, "co feat add");
                run_git_ok(git_exe, r, empty_cfg, {L"commit", L"-m", L"feat"}, "co feat commit");

                run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"-b", L"feat2"}, "co feat2");
                write_bytes(r / L"merged.txt", "M2\n");
                run_git_ok(git_exe, r, empty_cfg, {L"add", L"--all"}, "co feat2 add");
                run_git_ok(git_exe, r, empty_cfg, {L"commit", L"-m", L"feat2"}, "co feat2 commit");

                run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"main"}, "co back main");
                // untracked user file for convert cow verification
                write_bytes(r / L"user_note.txt", "mine\n");
                return r;
            };

            const fs::path r_inc = build_co_repo(L"co_inc");
            const fs::path r_full = build_co_repo(L"co_full");

            EnableResult er_inc, er_full;
            std::string err;
            check(fastgit_enable(r_inc.wstring(), &er_inc, &err) == 0 &&
                  er_inc.removed_files == 5 && er_inc.cow_files == 1,
                  "convert(W): fast path removed 5 clean files, moved 1 user file to cow");
            check(fastgit_enable(r_full.wstring(), &er_full, &err) == 0,
                  "convert(W): second fixture convert ok");

            // 模拟 Mounted 状态 + 构造一个变化集外已水合脏文件 keep_dirty.txt
            auto prep_mounted_and_dirty = [&](const fs::path &r) {
                const std::string mounted_json =
                    "{\"pid\": " + std::to_string(GetCurrentProcessId()) + "}\n";
                write_bytes(r / L".git" / L"fastgit" / L"meta" / L"mounted.json", mounted_json);
                run_git_ok(git_exe, r, empty_cfg,
                           {L"update-index", L"--no-skip-worktree", L"--", L"keep_dirty.txt"},
                           "clear keep_dirty skip", true);
                write_bytes(r / L"keep_dirty.txt", "KD-modified\n");
            };
            prep_mounted_and_dirty(r_inc);
            prep_mounted_and_dirty(r_full);

            {
                ScopedEnv db("FASTGIT_DIFF_BACKEND", "tree");
                ScopedEnv rm("FASTGIT_SKIP_RESET_MODE", "incremental");
                const int rc = fastgit_checkout(r_inc.wstring(), L"feat", false, &err);
                if (rc != 0) std::printf("AS-1c inc err: %s\n", err.c_str());
                check(rc == 0, "AS-1c: fastgit_checkout incremental succeeds");
            }
            {
                ScopedEnv db("FASTGIT_DIFF_BACKEND", "git");
                ScopedEnv rm("FASTGIT_SKIP_RESET_MODE", "full");
                const int rc = fastgit_checkout(r_full.wstring(), L"feat", false, &err);
                if (rc != 0) std::printf("AS-1c full err: %s\n", err.c_str());
                check(rc == 0, "AS-1c: fastgit_checkout full+native succeeds");
            }

            auto flags_inc = parse_ls_files_v(
                run_git_isolated(git_exe, r_inc, empty_cfg, {L"ls-files", L"-v", L"-z"}, true).out);
            auto flags_full = parse_ls_files_v(
                run_git_isolated(git_exe, r_full, empty_cfg, {L"ls-files", L"-v", L"-z"}, true).out);
            check(flags_inc == flags_full &&
                  flags_inc["keep_dirty.txt"] == 'H' &&
                  flags_inc["keep_clean.txt"] == 'S' &&
                  flags_inc["added.txt"] == 'S' &&
                  flags_inc["mod.txt"] == 'S' &&
                  flags_inc.count("del_in_feat.txt") == 0,
                  "AS-1c: incremental ls-files -v matches full 100%, dirty=H, targets=S");

            run_git_ok(git_exe, r_inc, empty_cfg, {L"fsck", L"--strict"}, "AS-1c inc fsck", true);
            run_git_ok(git_exe, r_full, empty_cfg, {L"fsck", L"--strict"}, "AS-1c full fsck", true);

            // fastgit_merge 验证（合并 feat2 后 native set_all 全部回 S；先清理物理残余与 dirty）
            run_git_ok(git_exe, r_full, empty_cfg, {L"checkout", L"--", L"keep_dirty.txt"},
                       "clean dirty", true);
            fs::remove(r_full / L"keep_dirty.txt");
            fs::remove(r_full / L"added.txt");
            fs::remove(r_full / L"mod.txt");
            fs::remove_all(r_full / L"sub");
            const int mrc = fastgit_merge(r_full.wstring(), {L"feat2"}, &err);
            if (mrc != 0) std::printf("merge err: %s\n", err.c_str());
            check(mrc == 0, "merge: fastgit_merge succeeds with native set_all");
            auto flags_m = parse_ls_files_v(
                run_git_isolated(git_exe, r_full, empty_cfg, {L"ls-files", L"-v", L"-z"}, true).out);
            check(flags_m["merged.txt"] == 'S' && flags_m["keep_clean.txt"] == 'S',
                  "merge: all tracked paths marked S after fastgit_merge");
        }

        // ------------------------------------------------------------------
        // 5. AS-1e：fetch_lazy_batch 空清单与本地 file:/// partial clone promisor 批量拉取
        // ------------------------------------------------------------------
        {
            const fs::path bare = root / L"as1e_origin.git";
            const fs::path seed = create_repo(git_exe, root / L"as1e_seed", empty_tpl, empty_cfg,
                {{"p.txt", "promisor-small\n"}, {"big.bin", "promisor-payload-123456\n"}});
            run_git_ok(git_exe, root, empty_cfg,
                       {L"clone", L"--bare", seed.wstring(), bare.wstring()}, "as1e bare clone");
            run_git_ok(git_exe, bare, empty_cfg,
                       {L"config", L"uploadpack.allowFilter", L"true"}, "as1e allowFilter");

            std::string url = wide_to_utf8(bare.wstring());
            for (char &c : url) if (c == '\\') c = '/';
            const std::wstring file_url = L"file:///" + utf8_to_wide(url);

            const fs::path client = root / L"as1e_client";
            run_git_ok(git_exe, root, empty_cfg,
                       {L"-c", L"protocol.file.allow=always", L"clone", L"--no-checkout",
                        L"--filter=blob:none", file_url, client.wstring()},
                       "as1e partial clone");
            run_git_ok(git_exe, client, empty_cfg,
                       {L"config", L"protocol.file.allow", L"always"}, "as1e client allow file");

            auto store = GitObjectStore::open(client.wstring());
            check(store && store->is_loaded(), "AS-1e: open partial clone store");
            size_t fetched0 = 99;
            check(store->fetch_lazy_batch({}, &fetched0) == 0 && fetched0 == 0,
                  "AS-1e: empty fetch_lazy_batch is no-op");

            const std::string head_sha = trim_nl(
                run_git_isolated(git_exe, client, empty_cfg, {L"rev-parse", L"HEAD"}).out);
            std::string head_tree;
            check(store->commit_tree(head_sha, &head_tree) == 0, "AS-1e: commit_tree");
            std::vector<TreeDiffEntry> init_diffs;
            std::vector<std::string> missing_blobs;
            check(store->diff_trees("", head_tree, &init_diffs, nullptr, &missing_blobs) == 0 &&
                  missing_blobs.size() == 2,
                  "AS-1e: diff_trees identifies missing promisor blobs");

            size_t fetched = 0;
            check(store->fetch_lazy_batch(missing_blobs, &fetched) == 0 && fetched == 2,
                  "AS-1e: fetch_lazy_batch fetches both missing blobs");
            GitPathResult pr;
            check(store->resolve_path(L"big.bin", &pr) == 0, "AS-1e: resolve_path big.bin");
            GitObjectType bt = GitObjectType::Unknown;
            std::vector<uint8_t> bytes;
            check(store->read_object(pr.sha_hex, &bt, &bytes) == 0 &&
                  std::string(bytes.begin(), bytes.end()) == "promisor-payload-123456\n",
                  "AS-1e: fetched blob readable from cache/odb");
        }

        // ------------------------------------------------------------------
        // 6. PL-5：batch_coalesce_ms = 25 + compact_acknowledged = true 压测
        // ------------------------------------------------------------------
        {
            std::vector<std::pair<std::string, std::string>> files;
            files.reserve(2000);
            for (int i = 0; i < 2000; ++i) {
                char buf[32];
                std::snprintf(buf, sizeof(buf), "d%02d/f%04d.txt", i / 100, i);
                files.emplace_back(buf, "X\n");
            }
            const fs::path r = create_repo(git_exe, root / L"pl5_coalesce", empty_tpl, empty_cfg, files);
            auto req = make_native_req(r);
            const auto set_all = apply_set_all_skip_worktree_native(req);
            check(set_all.success(), "PL-5: native set_all on 2000 entries");

            CoordinationOptions opts;
            opts.git = req;
            opts.input_domain = CoordinationInputDomain::ControlledNoCallbacks;
            opts.input_limit = 512;
            opts.compact_acknowledged = true;
            opts.batch_coalesce_ms = 25;

            ViewMutationCoordination owner(opts);
            check(owner.start(false), "PL-5: coordinator start");

            uint64_t last_seq = 0;
            bool wave_ok = true;
            for (int wave = 0; wave < 10 && wave_ok; ++wave) {
                for (int j = 0; j < 200; ++j) {
                    const int idx = wave * 200 + j;
                    char buf[32];
                    std::snprintf(buf, sizeof(buf), "d%02d\\f%04d.txt", idx / 100, idx);
                    ViewMutation ev{ViewMutationKind::Changed, ViewMutationScope::Path,
                                    utf8_to_wide(buf), ViewMutationScope::Path, {}};
                    last_seq = owner.accept(ev);
                    if (last_seq == 0) { wave_ok = false; break; }
                }
                if (wave_ok && !owner.wait_for_completion(last_seq, std::chrono::milliseconds(30000))) {
                    wave_ok = false;
                }
            }
            check(wave_ok && last_seq == 2000,
                  "PL-5: 10 waves x 200 events (total 2000 > input_limit=512) accepted & drained");

            const auto st = owner.close();
            size_t apply_count = 0;
            for (const auto &g : st.git) {
                if (g.phase == "normal/apply") ++apply_count;
            }
            std::printf("PL-5 stats: inputs=%zu trace=%zu git=%zu apply=%zu\n",
                        st.inputs.size(), st.trace.size(), st.git.size(), apply_count);
            check(st.phase == CoordinationPhase::Closed && st.failure == CoordinationCode::Ok &&
                  st.accepted == 2000 && st.acknowledged == 2000,
                  "PL-5: closed Ok with accepted == acknowledged == 2000");
            check(st.inputs.empty() && st.trace.size() <= 300 && st.git.size() <= 300 &&
                  apply_count > 0 && apply_count <= 30,
                  "PL-5: compact_acknowledged compacted inputs and batch_coalesce_ms coalesced txns");

            auto ls = parse_ls_files_v(
                run_git_isolated(git_exe, r, empty_cfg, {L"ls-files", L"-v", L"-z"}).out);
            bool all_h = (ls.size() == 2000);
            for (const auto &[_, ch] : ls) {
                if (ch != 'H') { all_h = false; break; }
            }
            check(all_h, "PL-5: all 2000 entries cleared to H in .git/index");

            check(apply_set_all_skip_worktree_native(req).success(),
                  "PL-5: reset all 2000 back to S");
            run_git_ok(git_exe, r, empty_cfg, {L"fsck", L"--strict"}, "PL-5 fsck");
        }

        // ------------------------------------------------------------------
        // 7. FG-N4.2a：PackStore 窗口页缓存 / O(1) 树查找 / GitBackend DirEntry 缓存
        // ------------------------------------------------------------------
        {
            ScopedEnv pack_cache_on("FASTGIT_PACK_CACHE_MB", "16");
            std::vector<std::pair<std::string, std::string>> files;
            files.reserve(505);
            for (int i = 0; i < 500; ++i) {
                char buf[40];
                std::snprintf(buf, sizeof(buf), "bigdir/f%03d.txt", i);
                files.emplace_back(buf, "payload-" + std::to_string(i) + "\n");
            }
            files.emplace_back("bigdir/MixedCaseFile.txt", "mixed-case-body\n");

            const fs::path r = create_repo(git_exe, root / L"n42a_read", empty_tpl, empty_cfg, files);
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"-b", L"b2"}, "n42a branch");
            write_bytes(r / L"bigdir" / L"extra_b2.txt", "b2-only\n");
            run_git_ok(git_exe, r, empty_cfg, {L"add", L"--all"}, "n42a add b2");
            run_git_ok(git_exe, r, empty_cfg, {L"commit", L"-m", L"b2"}, "n42a commit b2");
            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"main"}, "n42a back main");
            run_git_ok(git_exe, r, empty_cfg, {L"repack", L"-a", L"-d"}, "n42a repack");

            auto store = GitObjectStore::open(r.wstring());
            check(store && store->is_loaded(), "N4.2a: open packed repo store");
            check(store->pack_window_cache_hits() == 0 && store->pack_window_cache_misses() == 0,
                  "N4.2a: pack window counters start at 0");

            GitPathResult pr_exact, pr_icase, pr_missing;
            check(store->resolve_path(L"bigdir\\MixedCaseFile.txt", &pr_exact) == 0,
                  "N4.2a: O(1) exact lookup MixedCaseFile.txt");
            check(store->resolve_path(L"bigdir\\mixedcasefile.txt", &pr_icase) == 0 &&
                  pr_icase.sha_hex == pr_exact.sha_hex,
                  "N4.2a: O(1) D3 case-insensitive fallback lookup matches exact SHA");
            check(store->resolve_path(L"bigdir\\DOES_NOT_EXIST.txt", &pr_missing) == ENOENT,
                  "N4.2a: O(1) missing entry returns ENOENT");

            // 读取多个 packed blob 验证 1MB 页窗口复用命中
            for (int i = 0; i < 20; ++i) {
                char wbuf[64];
                std::snprintf(wbuf, sizeof(wbuf), "bigdir\\f%03d.txt", i);
                GitPathResult pr;
                GitObjectType bt = GitObjectType::Unknown;
                std::vector<uint8_t> data;
                check(store->resolve_path(utf8_to_wide(wbuf), &pr) == 0 &&
                      store->read_object(pr.sha_hex, &bt, &data) == 0,
                      "N4.2a: read packed blob in batch");
            }
            check(store->pack_window_cache_hits() > 0 && store->pack_window_cache_misses() >= 1,
                  "N4.2a: PackStore 1MB window cache hit counter incremented");

            // FASTGIT_PACK_CACHE_MB=0 禁用页缓存
            {
                ScopedEnv pack_cache_off("FASTGIT_PACK_CACHE_MB", "0");
                auto store0 = GitObjectStore::open(r.wstring());
                check(store0 && store0->is_loaded(), "N4.2a: open store with FASTGIT_PACK_CACHE_MB=0");
                GitPathResult pr0;
                GitObjectType bt0 = GitObjectType::Unknown;
                std::vector<uint8_t> d0;
                check(store0->resolve_path(L"bigdir\\f000.txt", &pr0) == 0 &&
                      store0->read_object(pr0.sha_hex, &bt0, &d0) == 0 &&
                      store0->pack_window_cache_hits() == 0 &&
                      store0->pack_window_cache_misses() == 0,
                      "N4.2a: FASTGIT_PACK_CACHE_MB=0 disables pack window cache");
            }

            // GitBackend DirEntry cache + 切分支自动失效切换
            GitBackend backend(r.wstring());
            check(backend.is_loaded(), "N4.2a: GitBackend loaded");
            std::vector<DirEntry> d1, d2, d3;
            check(backend.readdir(L"bigdir", &d1) == 0 && d1.size() == 501,
                  "N4.2a: GitBackend first readdir on main returns 501 entries");
            check(backend.readdir(L"bigdir", &d2) == 0 && d2.size() == d1.size(),
                  "N4.2a: GitBackend cached readdir matches size");
            bool names_match = (d1.size() == d2.size());
            for (size_t i = 0; i < d1.size() && names_match; ++i) {
                if (d1[i].name != d2[i].name || d1[i].file_size != d2[i].file_size)
                    names_match = false;
            }
            check(names_match, "N4.2a: GitBackend cached DirEntry entries match byte-for-byte");

            run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"b2"}, "n42a switch to b2");
            check(backend.readdir(L"bigdir", &d3) == 0 && d3.size() == 502,
                  "N4.2a: GitBackend readdir sees 502 entries after HEAD switches to b2");
        }

        // ------------------------------------------------------------------
        // 8. FG-N4.2b：convert 干净子树并行删除 + .gitignore 保护 + fastgit_reap_trash 守卫
        // ------------------------------------------------------------------
        {
            const std::string git_dir_utf8 = wide_to_utf8(fs::path(git_exe).parent_path().wstring());
            DWORD path_len = GetEnvironmentVariableA("PATH", nullptr, 0);
            std::string orig_path(path_len, '\0');
            if (path_len > 0) {
                DWORD got = GetEnvironmentVariableA("PATH", &orig_path[0], path_len);
                orig_path.resize(got);
            }
            std::string merged_path = git_dir_utf8 + (orig_path.empty() ? "" : ";" + orig_path);
            ScopedEnv with_git_path("PATH", merged_path.c_str());
            ScopedEnv layout_w("FASTGIT_LAYOUT", "w");

            // (a) 混合仓：干净子树 + dirty 追踪文件 + 未跟踪文件 + .gitignore 文件与目录（含子目录内忽略文件）
            std::vector<std::pair<std::string, std::string>> files;
            files.reserve(502);
            files.emplace_back(".gitignore", "*.secret\nignored_dir/\n");
            files.emplace_back("tracked_dirty.txt", "original-body\n");
            for (int d = 0; d < 10; ++d) {
                for (int f = 0; f < 50; ++f) {
                    char buf[64];
                    std::snprintf(buf, sizeof(buf), "clean/s%02d/f%03d.txt", d, f);
                    files.emplace_back(buf, "clean-payload-" + std::to_string(d * 50 + f) + "\n");
                }
            }
            const fs::path r = create_repo(git_exe, root / L"n42b_clean_ignored", empty_tpl, empty_cfg, files);
            write_bytes(r / L"tracked_dirty.txt", "user-edited-body\n");
            write_bytes(r / L"mixed" / L"untracked.txt", "user-untracked\n");
            write_bytes(r / L"local.secret", "root-secret\n");
            write_bytes(r / L"ignored_dir" / L"secret.bin", "dir-secret\n");
            write_bytes(r / L"clean" / L"s03" / L"sub.secret", "nested-secret\n");

            EnableResult er;
            std::string err;
            check(fastgit_enable(r.wstring(), &er, &err) == 0, "N4.2b: fastgit_enable succeeds");
            check(er.removed_files == 501, "N4.2b: exact 501 clean files removed across parallel+tainted subtrees");
            check(er.cow_files == 5, "N4.2b: exact 5 user/dirty/untracked/ignored files preserved in cow");

            const fs::path cow = fs::path(er.data_root) / L"cow";
            check(read_bytes(cow / L"tracked_dirty.txt") == "user-edited-body\n",
                  "N4.2b: dirty tracked file preserved in cow");
            check(read_bytes(cow / L"mixed" / L"untracked.txt") == "user-untracked\n",
                  "N4.2b: untracked file preserved in cow");
            check(read_bytes(cow / L"local.secret") == "root-secret\n",
                  "N4.2b: .gitignore root file preserved in cow");
            check(read_bytes(cow / L"ignored_dir" / L"secret.bin") == "dir-secret\n",
                  "N4.2b: .gitignore directory content preserved in cow");
            check(read_bytes(cow / L"clean" / L"s03" / L"sub.secret") == "nested-secret\n",
                  "N4.2b: .gitignore file inside clean/s03 prevented whole-dir delete and moved to cow");
            check(!fs::exists(cow / L"clean" / L"s00"), "N4.2b: clean subtree clean/s00 not copied to cow");
            check(!fs::exists(fs::path(er.data_root) / L".old") &&
                  !fs::exists(r / L".fastgit-stage"),
                  "N4.2b: stage/.old removed");

            // (b) fastgit_reap_trash fail-closed 守卫与合法并行清理
            {
                const fs::path bad_name = root / L"not-a-trash-dir";
                write_bytes(bad_name / L".fastgit-trash-marker", "FASTGIT_SAFE_TRASH_V1\n");
                write_bytes(bad_name / L"keep.txt", "keep\n");
                std::string rerr;
                check(fastgit_reap_trash(bad_name.wstring(), &rerr) != 0 &&
                      fs::exists(bad_name / L"keep.txt"),
                      "N4.2b: fastgit_reap_trash rejects dir without fastgit-trash- prefix");

                const fs::path no_marker = root / L"fastgit-trash-nomarker";
                write_bytes(no_marker / L"keep.txt", "keep\n");
                check(fastgit_reap_trash(no_marker.wstring(), &rerr) != 0 &&
                      fs::exists(no_marker / L"keep.txt"),
                      "N4.2b: fastgit_reap_trash rejects dir without .fastgit-trash-marker");

                const fs::path bad_marker = root / L"fastgit-trash-badmarker";
                write_bytes(bad_marker / L".fastgit-trash-marker", "WRONG_MARKER\n");
                write_bytes(bad_marker / L"keep.txt", "keep\n");
                check(fastgit_reap_trash(bad_marker.wstring(), &rerr) != 0 &&
                      fs::exists(bad_marker / L"keep.txt"),
                      "N4.2b: fastgit_reap_trash rejects dir with mismatched marker content");

                const fs::path valid_trash = root / L"fastgit-trash-valid-001";
                write_bytes(valid_trash / L".fastgit-trash-marker", "FASTGIT_SAFE_TRASH_V1\n");
                for (int d = 0; d < 40; ++d) {
                    for (int f = 0; f < 5; ++f) {
                        char pbuf[64];
                        std::snprintf(pbuf, sizeof(pbuf), "sub%02d/item%d.txt", d, f);
                        write_bytes(valid_trash / utf8_to_wide(pbuf), "trash\n");
                    }
                }
                const fs::path ro_file = valid_trash / L"sub00" / L"ro.txt";
                write_bytes(ro_file, "readonly-trash\n");
                SetFileAttributesW(ro_file.wstring().c_str(), FILE_ATTRIBUTE_READONLY);
                check(fastgit_reap_trash(valid_trash.wstring(), &rerr) == 0 &&
                      !fs::exists(valid_trash),
                      "N4.2b: fastgit_reap_trash clears valid 40-subdir trash including readonly file");
            }

            // (c) FASTGIT_CONVERT_ASYNC_CLEANUP=1 在非 CLI 测试进程内应安全退回同步 8 线程删除
            {
                std::vector<std::pair<std::string, std::string>> fasync;
                fasync.reserve(61);
                for (int d = 0; d < 6; ++d) {
                    for (int f = 0; f < 10; ++f) {
                        char pbuf[64];
                        std::snprintf(pbuf, sizeof(pbuf), "deep/sub%d/f%02d.txt", d, f);
                        fasync.emplace_back(pbuf, "async-clean\n");
                    }
                }
                fasync.emplace_back("dirty.txt", "before\n");
                const fs::path ra = create_repo(git_exe, root / L"n42b_async_fallback",
                                                empty_tpl, empty_cfg, fasync);
                write_bytes(ra / L"dirty.txt", "after\n");

                ScopedEnv async_on("FASTGIT_CONVERT_ASYNC_CLEANUP", "1");
                EnableResult era;
                std::string erra;
                check(fastgit_enable(ra.wstring(), &era, &erra) == 0,
                      "N4.2b: non-CLI FASTGIT_CONVERT_ASYNC_CLEANUP=1 falls back to sync cleanly");
                check(era.removed_files == 60 && era.cow_files == 1,
                      "N4.2b: async fallback counts 60 removed and 1 cow file");
                bool any_trash = false;
                for (const auto &ent : fs::directory_iterator(fs::path(era.data_root))) {
                    if (ent.path().filename().wstring().rfind(L"fastgit-trash-", 0) == 0)
                        any_trash = true;
                }
                check(!any_trash, "N4.2b: non-CLI fallback spawns no fastgit-trash dir");
            }
        }

        // ------------------------------------------------------------------
        // 9. FG-N4.2c：原生 UNTR/FSMN 扩展 + .git/config 托管 + fsmonitor 协议/管道守卫
        // ------------------------------------------------------------------
        {
            const std::string git_dir_utf8 = wide_to_utf8(fs::path(git_exe).parent_path().wstring());
            DWORD path_len = GetEnvironmentVariableA("PATH", nullptr, 0);
            std::string orig_path(path_len, '\0');
            if (path_len > 0) {
                DWORD got = GetEnvironmentVariableA("PATH", &orig_path[0], path_len);
                orig_path.resize(got);
            }
            std::string merged_path = git_dir_utf8 + (orig_path.empty() ? "" : ";" + orig_path);
            ScopedEnv with_git_path("PATH", merged_path.c_str());

            // (a) 原生 UNTR + FSMN 生成与 PL-5 保留/置脏
            {
                std::vector<std::pair<std::string, std::string>> files;
                files.reserve(202);
                files.emplace_back(".gitignore", "*.tmp\nignored/\n");
                files.emplace_back("sub/.gitignore", "*.log\n");
                for (int d = 0; d < 10; ++d) {
                    for (int f = 0; f < 20; ++f) {
                        char pbuf[64];
                        std::snprintf(pbuf, sizeof(pbuf), "d%02d/f%03d.txt", d, f);
                        files.emplace_back(pbuf, "fsm-body\n");
                    }
                }
                const fs::path r = create_repo(git_exe, root / L"n42c_untr_fsmn",
                                               empty_tpl, empty_cfg, files);
                write_bytes(r / L".git" / L"info" / L"exclude", "*.bak\n");

                MutationGitRequest req;
                req.executable = L"C:\\nonexistent\\must-not-run-git.exe";
                req.work_tree = r.wstring();
                req.git_dir = (r / L".git").wstring();
                req.index = (r / L".git" / L"index").wstring();
                req.native_index_io = true;
                req.seed_fsmonitor_extensions = true;
                const MutationGitResult res = apply_set_all_skip_worktree_native(req);
                check(res.success(), "N4.2c: seed UNTR+FSMN via apply_set_all_skip_worktree_native");

                const std::string idx1 = read_bytes(r / L".git" / L"index");
                check(idx1.find("UNTR") != std::string::npos &&
                      idx1.find("FSMN") != std::string::npos &&
                      idx1.find("fg:seed:0") != std::string::npos,
                      "N4.2c: seeded .git/index contains UNTR and FSMN(fg:seed:0)");
                check(run_git_isolated(git_exe, r, empty_cfg, {L"fsck", L"--full"}).success(),
                      "N4.2c: git fsck --full passes after seeding UNTR+FSMN");
                const ProcessResult st1 = run_git_isolated(
                    git_exe, r, empty_cfg,
                    {L"-c", L"core.fsmonitor=false", L"--no-optional-locks", L"status", L"--porcelain"});
                check(st1.success() && st1.out.empty() &&
                      st1.err.find("untracked cache is disabled") == std::string::npos,
                      "N4.2c: git status accepts seeded UNTR without ident/warning rejection");

                // PL-5 清 skip 时保留 UNTR 并在 FSMN 标记脏位
                MutationGitRequest req2;
                req2.executable = L"C:\\nonexistent\\must-not-run-git.exe";
                req2.work_tree = r.wstring();
                req2.git_dir = (r / L".git").wstring();
                req2.index = (r / L".git" / L"index").wstring();
                req2.native_index_io = true;
                req2.preserve_fsmonitor_extensions = true;
                req2.events = {
                    {ViewMutationKind::Changed, ViewMutationScope::Path, L"d00\\f000.txt", ViewMutationScope::Path, {}},
                    {ViewMutationKind::Changed, ViewMutationScope::Path, L"d05\\f010.txt", ViewMutationScope::Path, {}},
                };
                const MutationGitResult res2 = apply_view_mutations_git(req2);
                check(res2.success(), "N4.2c: preserve UNTR+FSMN across PL-5 clear succeeds");
                const std::string idx2 = read_bytes(r / L".git" / L"index");
                check(idx2.find("UNTR") != std::string::npos &&
                      idx2.find("FSMN") != std::string::npos &&
                      idx2.find("fg:seed:0") != std::string::npos,
                      "N4.2c: UNTR and FSMN(fg:seed:0) preserved across PL-5 clear");
                check(run_git_isolated(git_exe, r, empty_cfg, {L"fsck", L"--full"}).success(),
                      "N4.2c: git fsck --full passes after preserving/updating UNTR+FSMN");
            }

            // (b) .git/config 托管块写入 + fastgit_restore 干净移除 + 索引播种
            {
                const fs::path r = create_repo(git_exe, root / L"n42c_cfg_lifecycle",
                                               empty_tpl, empty_cfg, {{"a.txt", "A\n"}, {"dir/b.txt", "B\n"}});
                ScopedEnv layout_w("FASTGIT_LAYOUT", "w");
                ScopedEnv cli_ov("FASTGIT_FSMONITOR_CLI", "D:\\fastgit\\bin\\dwarfs-union.exe");
                EnableResult er;
                std::string err;
                check(fastgit_enable(r.wstring(), &er, &err) == 0,
                      "N4.2c: fastgit_enable succeeds with fsmonitor config install");
                const std::string cfg_after_conv = read_bytes(r / L".git" / L"config");
                check(cfg_after_conv.find("# fastgit: begin fsmonitor\n") != std::string::npos &&
                      cfg_after_conv.find("fsmonitor = D:/fastgit/bin/dwarfs-union.exe\n") != std::string::npos &&
                      cfg_after_conv.find("fsmonitorHookVersion = 2\n") != std::string::npos &&
                      cfg_after_conv.find("untrackedCache = true\n") != std::string::npos &&
                      cfg_after_conv.find("# fastgit: end fsmonitor\n") != std::string::npos,
                      "N4.2c: convert installs managed core.fsmonitor block with forward slashes");
                const std::string idx_after_conv = read_bytes(r / L".git" / L"index");
                check(idx_after_conv.find("UNTR") != std::string::npos &&
                      idx_after_conv.find("FSMN") != std::string::npos &&
                      idx_after_conv.find("fg:seed:0") != std::string::npos,
                      "N4.2c: convert seeds UNTR and FSMN in .git/index");

                check(fastgit_restore(r.wstring(), &err) == 0,
                      "N4.2c: fastgit_restore removes managed fsmonitor block");
                const std::string cfg_after_rest = read_bytes(r / L".git" / L"config");
                check(cfg_after_rest.find("# fastgit: begin fsmonitor") == std::string::npos &&
                      cfg_after_rest.find("[core]") != std::string::npos,
                      "N4.2c: restore cleanly strips managed fsmonitor block and preserves original [core]");
            }

            // (c) 管道名规范化一致性与 hook fail-closed
            {
                check(fastgit_fsmonitor_pipe_name(L"D:\\Repo\\MyProj") ==
                      fastgit_fsmonitor_pipe_name(L"d:/repo/myproj/"),
                      "N4.2c: pipe name canonicalizes case, slash, and trailing separator");

                const fs::path unmounted = root / L"n42c_unmounted";
                fs::create_directories(unmounted);
                wchar_t saved_cwd[MAX_PATH]{};
                DWORD cwd_len = GetCurrentDirectoryW(MAX_PATH, saved_cwd);
                SetCurrentDirectoryW(unmounted.wstring().c_str());

                wchar_t a0[] = L"dwarfs-union.exe";
                wchar_t a1_v1[] = L"1";
                wchar_t a1_v2[] = L"2";
                wchar_t a2[] = L"fg:seed:0";
                wchar_t *argv_v1[3] = {a0, a1_v1, a2};
                wchar_t *argv_v2[3] = {a0, a1_v2, a2};
                check(fastgit_fsmonitor_hook_main(3, argv_v1) != 0,
                      "N4.2c: hook fails closed on protocol v1");
                check(fastgit_fsmonitor_hook_main(3, argv_v2) != 0,
                      "N4.2c: hook fails closed when repository pipe is absent");
                {
                    ScopedEnv fsm_off("FASTGIT_FSMONITOR", "0");
                    check(fastgit_fsmonitor_hook_main(3, argv_v2) != 0,
                          "N4.2c: hook fails closed when FASTGIT_FSMONITOR=0");
                }

                if (cwd_len > 0 && cwd_len < MAX_PATH) SetCurrentDirectoryW(saved_cwd);
            }
        }

        // ------------------------------------------------------------------
        // 10. FG-N4.1a：gitfs checkout --supervised 监督协调租约全链路
        // ------------------------------------------------------------------
        {
            // (a) cmd_parse 正反例
            {
                GitfsCommandPlan plan;
                std::wstring perr;
                check(parse_gitfs_command({L"checkout", L"D:\\r", L"feat", L"--supervised"}, &plan, &perr) &&
                      plan.supervised && plan.subcommand == L"checkout" &&
                      plan.positional.size() == 2 && plan.positional[1] == L"feat",
                      "N4.1a: cmd_parse accepts checkout --supervised");
                check(parse_gitfs_command({L"checkout", L"D:\\r", L"feat", L"--force",
                                           L"--data-dir", L"D:\\d", L"--supervisor-pipe", L"\\\\.\\pipe\\n41a",
                                           L"--supervised"},
                                          &plan, &perr) &&
                      plan.supervised && plan.force && plan.data_dir == L"D:\\d" &&
                      plan.supervisor_pipe == L"\\\\.\\pipe\\n41a",
                      "N4.1a: cmd_parse accepts --force --data-dir --supervisor-pipe --supervised");
                check(!parse_gitfs_command({L"checkout", L"D:\\r", L"feat", L"--supervisor-pipe", L"\\\\.\\pipe\\n41a"},
                                           &plan, &perr),
                      "N4.1a: cmd_parse rejects --supervisor-pipe without --supervised");
                check(!parse_gitfs_command({L"checkout", L"D:\\r", L"feat", L"--supervised",
                                            L"--supervisor-pipe", L"bad-pipe"},
                                           &plan, &perr),
                      "N4.1a: cmd_parse rejects non-pipe --supervisor-pipe");
            }

            // (b) 缺失监督者管道 fail-closed 返回 Unavailable
            {
                std::string cerr;
                const int rc = fastgit_checkout_supervised(
                    (root / L"missing_repo").wstring(), L"main", false,
                    L"\\\\.\\pipe\\fastgit-n41a-absent-" + std::to_wstring(GetCurrentProcessId()),
                    L"", &cerr);
                check(rc != 0 && cerr.find("Unavailable") != std::string::npos,
                      "N4.1a: fastgit_checkout_supervised fails closed Unavailable on absent pipe");
            }

            // (c) 三进程受控 Z + ProjFS 挂载下的 checkout --supervised 端到端闭环
            {
                wchar_t self_buf[MAX_PATH]{};
                const DWORD self_n = GetModuleFileNameW(nullptr, self_buf, MAX_PATH);
                check(self_n > 0 && self_n < MAX_PATH, "N4.1a: locate test_gitfs_as1 executable");
                const fs::path self_exe(std::wstring(self_buf, self_n));
                const fs::path dwarfs_union = self_exe.parent_path() / L"dwarfs-union.exe";
                check(fs::is_regular_file(dwarfs_union), "N4.1a: locate sibling dwarfs-union.exe");

                const fs::path r = create_repo(git_exe, root / L"n41a_sup_checkout", empty_tpl, empty_cfg,
                    {{"keep.txt", "keep\n"}, {"mod.txt", "mod-main\n"}, {"del.txt", "del-main\n"}});
                const std::string sha_main = trim_nl(
                    run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out);
                run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"-b", L"feature"}, "n41a branch");
                write_bytes(r / L"mod.txt", "mod-feature\n");
                write_bytes(r / L"add.txt", "add-feature\n");
                write_bytes(r / L"newdir/sub/nested.txt", "nested-feature\n");
                fs::remove(r / L"del.txt");
                run_git_ok(git_exe, r, empty_cfg, {L"add", L"--all"}, "n41a add feature");
                run_git_ok(git_exe, r, empty_cfg, {L"commit", L"-m", L"feature"}, "n41a commit feature");
                const std::string sha_feat = trim_nl(
                    run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out);
                run_git_ok(git_exe, r, empty_cfg, {L"checkout", L"main"}, "n41a back main");

                const fs::path sup_root = root / L"n41a_sup";
                const fs::path ledger_path = sup_root / L"gate" / L"ledger";
                const fs::path rt_dir = sup_root / L"runtime";
                const fs::path z_dir = sup_root / L"z_data";
                fs::create_directories(ledger_path.parent_path());
                fs::create_directories(rt_dir);

                GateResult lr_init{};
                const auto lr = LifecycleGate::initialize_ledger_explicit(ledger_path.wstring(), &lr_init);
                check(bool(lr) && bool(lr_init), "N4.1a: initialize isolated testing ledger");

                const std::wstring tag = L"n41a-" + std::to_wstring(GetCurrentProcessId());
                const std::wstring sup_pipe = L"\\\\.\\pipe\\fastgit-n41a-sup-" + std::to_wstring(GetCurrentProcessId());
                HANDLE sd_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                check(sd_ev != nullptr, "N4.1a: create supervisor shutdown event");

                GateNamespace ns{
                    L"Local\\fastgit-n41a-mtx-" + tag,
                    ledger_path.wstring(),
                    L"Local\\fastgit-n41a-done-" + tag,
                    200
                };
                SupervisorConfig scfg;
                scfg.pipe_name = sup_pipe;
                scfg.host_executable = dwarfs_union.wstring();
                scfg.runtime_dir = rt_dir.wstring();
                scfg.requester_exit_timeout_ms = 10000;
                scfg.host_ready_timeout_ms = 20000;
                scfg.host_exit_timeout_ms = 25000;
                scfg.shutdown_event = sd_ev;

                std::unique_ptr<SupervisorServer> srv;
                const auto sor = SupervisorServer::open_testing(ns, scfg, srv);
                check(bool(sor) && srv != nullptr, "N4.1a: open testing SupervisorServer");

                std::string srv_err;
                int srv_rc = -1;
                std::thread srv_thread([&]() { srv_rc = srv->run(&srv_err); });

                auto cleanup_sup = [&]() noexcept {
                    if (sd_ev) SetEvent(sd_ev);
                    if (srv_thread.joinable()) {
                        try { srv_thread.join(); } catch (...) {}
                    }
                    srv.reset();
                    if (sd_ev) {
                        CloseHandle(sd_ev);
                        sd_ev = nullptr;
                    }
                };

                auto query_sup = [&]() -> SupervisorResponse {
                    SupervisorRequest q{};
                    q.op = static_cast<uint32_t>(SupervisorOp::Query);
                    SupervisorResponse resp{};
                    std::string qerr;
                    for (int attempt = 0; attempt < 50; ++attempt) {
                        if (supervisor_ipc_call(sup_pipe, q, &resp, 5000, &qerr) && resp.accepted)
                            return resp;
                        std::this_thread::sleep_for(std::chrono::milliseconds(40));
                    }
                    throw std::runtime_error("N4.1a query_sup failed: " + qerr);
                };

                auto send_sup_req = [&](const std::wstring &op, const std::wstring &rid,
                                        const std::wstring &data_dir_arg, uint32_t flags) {
                    ProcessRequest pr;
                    pr.executable = self_exe.wstring();
                    pr.cwd = sup_root.wstring();
                    pr.timeout_ms = 15000;
                    pr.arguments = {
                        L"--n41a-sup-req", sup_pipe, op, rid, r.wstring(),
                        data_dir_arg.empty() ? L"-" : data_dir_arg, std::to_wstring(flags)
                    };
                    const ProcessResult res = run_process(pr);
                    if (!res.success()) {
                        throw std::runtime_error("N4.1a helper req failed: " + res.err);
                    }
                };

                auto run_du_isolated = [&](const std::vector<std::wstring> &args) -> ProcessResult {
                    ProcessRequest pr;
                    pr.executable = dwarfs_union.wstring();
                    pr.cwd = r.wstring();
                    pr.timeout_ms = 60000;
                    pr.arguments = args;
                    pr.environment = {
                        {L"GIT_CONFIG_NOSYSTEM", L"1"},
                        {L"GIT_CONFIG_SYSTEM", empty_cfg.wstring()},
                        {L"GIT_CONFIG_GLOBAL", empty_cfg.wstring()},
                        {L"GIT_TERMINAL_PROMPT", L"0"},
                        {L"GIT_NO_LAZY_FETCH", L"1"},
                    };
                    return run_process(pr);
                };

                auto wait_idle = [&](uint64_t min_epoch) -> SupervisorResponse {
                    for (int i = 0; i < 400; ++i) {
                        const auto s = query_sup();
                        check(s.blocked == 0, "N4.1a: supervisor stays unblocked waiting idle");
                        if (s.mounted == 0 && s.epoch >= min_epoch &&
                            (s.state == static_cast<uint32_t>(LedgerKind::Idle) ||
                             s.state == static_cast<uint32_t>(LedgerKind::Closed))) {
                            return s;
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    throw std::runtime_error("N4.1a timeout waiting supervisor idle");
                };

                auto wait_mounted = [&]() -> SupervisorResponse {
                    for (int i = 0; i < 400; ++i) {
                        const auto s = query_sup();
                        check(s.blocked == 0, "N4.1a: supervisor stays unblocked waiting mounted");
                        if (s.mounted == 1 && s.endpoint_pipe[0] != L'\0')
                            return s;
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    throw std::runtime_error("N4.1a timeout waiting supervisor mounted");
                };

                bool mounted_active = false;
                try {
                    // 1) convert Z
                    const auto q0 = query_sup();
                    send_sup_req(L"convert", L"n41a-conv", z_dir.wstring(), kSupervisorFlagLayoutZ);
                    wait_idle(q0.epoch + 1);

                    // 2) mount ProjFS
                    send_sup_req(L"mount", L"n41a-mnt", L"-", kSupervisorFlagFrontendProjFs);
                    wait_mounted();
                    mounted_active = true;

                    // 3) 本地未提交修改冲突拒绝，宿主保持正常挂载且无 Blocked
                    write_bytes(r / L"mod.txt", "mod-dirty-conflict\n");
                    const ProcessResult co_conflict = run_du_isolated({
                        L"gitfs", L"checkout", r.wstring(), L"feature",
                        L"--supervised", L"--supervisor-pipe", sup_pipe
                    });
                    if (co_conflict.success() || co_conflict.err.find("mod.txt") == std::string::npos) {
                        std::printf("  [diag co_conflict] exit=%d to=%d out=[%s] err=[%s]\n",
                                    co_conflict.exit_code, co_conflict.timed_out ? 1 : 0,
                                    co_conflict.out.c_str(), co_conflict.err.c_str());
                    }
                    check(!co_conflict.success() && co_conflict.err.find("mod.txt") != std::string::npos,
                          "N4.1a: supervised checkout without --force rejects dirty worktree conflict");
                    {
                        const auto sm = query_sup();
                        check(sm.blocked == 0 && sm.mounted == 1,
                              "N4.1a: host/supervisor stay clean after conflict rejection");
                    }

                    // 4) --force checkout feature 成功
                    const ProcessResult co_feat = run_du_isolated({
                        L"gitfs", L"checkout", r.wstring(), L"feature",
                        L"--force", L"--supervised", L"--supervisor-pipe", sup_pipe
                    });
                    if (!co_feat.success()) {
                        std::printf("  [diag co_feat] exit=%d to=%d out=[%s] err=[%s]\n",
                                    co_feat.exit_code, co_feat.timed_out ? 1 : 0,
                                    co_feat.out.c_str(), co_feat.err.c_str());
                    }
                    check(co_feat.success(), "N4.1a: supervised checkout feature --force succeeds");
                    check(trim_nl(run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out) == sha_feat,
                          "N4.1a: HEAD advanced to feature after supervised checkout");
                    check(read_bytes(r / L"add.txt") == "add-feature\n" &&
                          read_bytes(r / L"mod.txt") == "mod-feature\n" &&
                          read_bytes(r / L"newdir/sub/nested.txt") == "nested-feature\n" &&
                          !fs::exists(r / L"del.txt"),
                          "N4.1a: feature files visible and del.txt removed in mounted view");
                    check(run_git_isolated(git_exe, r, empty_cfg,
                                           {L"--no-optional-locks", L"status", L"--porcelain"}).out.empty(),
                          "N4.1a: git status clean after supervised checkout feature");

                    // 5) 切分支后首次 PL-5 写入仍能正常清 skip-worktree，无 Generation 错
                    write_bytes(r / L"mod.txt", "mod-pl5-after-checkout\n");
                    bool pl5_ok = false;
                    for (int i = 0; i < 200; ++i) {
                        auto flags = parse_ls_files_v(
                            run_git_isolated(git_exe, r, empty_cfg, {L"ls-files", L"-v", L"-z"}).out);
                        const auto st_after = run_git_isolated(
                            git_exe, r, empty_cfg,
                            {L"--no-optional-locks", L"status", L"--porcelain"});
                        if (flags["mod.txt"] == 'H' && st_after.out.find("mod.txt") != std::string::npos) {
                            pl5_ok = true;
                            break;
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(25));
                    }
                    check(pl5_ok, "N4.1a: post-checkout PL-5 still clears skip-worktree and surfaces modification");
                    {
                        const auto sm2 = query_sup();
                        check(sm2.blocked == 0 && sm2.mounted == 1,
                              "N4.1a: supervisor stays healthy after post-checkout PL-5");
                    }

                    // 6) 二次代际迁移 checkout main --force 成功
                    const ProcessResult co_main = run_du_isolated({
                        L"gitfs", L"checkout", r.wstring(), L"main",
                        L"--force", L"--supervised", L"--supervisor-pipe", sup_pipe
                    });
                    if (!co_main.success()) {
                        std::printf("  [diag co_main] exit=%d to=%d out=[%s] err=[%s]\n",
                                    co_main.exit_code, co_main.timed_out ? 1 : 0,
                                    co_main.out.c_str(), co_main.err.c_str());
                    }
                    check(co_main.success(), "N4.1a: second supervised checkout main --force succeeds");
                    check(trim_nl(run_git_isolated(git_exe, r, empty_cfg, {L"rev-parse", L"HEAD"}).out) == sha_main,
                          "N4.1a: HEAD restored to main after second supervised checkout");
                    check(fs::exists(r / L"del.txt") && !fs::exists(r / L"add.txt") &&
                          !fs::exists(r / L"newdir") &&
                          read_bytes(r / L"mod.txt") == "mod-main\n" &&
                          read_bytes(r / L"keep.txt") == "keep\n",
                          "N4.1a: main tree restored after second supervised checkout");

                    // 7) 受控 unmount 干净收尾，绝无 Blocked
                    const auto q_before_unm = query_sup();
                    send_sup_req(L"unmount", L"n41a-unm", L"-", 0);
                    const auto q_end = wait_idle(q_before_unm.epoch);
                    mounted_active = false;
                    check(q_end.blocked == 0 && q_end.mounted == 0 && q_end.last_op_error[0] == '\0',
                          "N4.1a: supervised unmount cleanly returned to Idle/Closed without Blocked");

                    cleanup_sup();
                    check(srv_rc == 0, "N4.1a: SupervisorServer exited cleanly");
                } catch (...) {
                    if (mounted_active) {
                        try {
                            send_sup_req(L"unmount", L"n41a-err-unm", L"-", 0);
                            for (int i = 0; i < 200; ++i) {
                                const auto s = query_sup();
                                if (s.mounted == 0) break;
                                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                            }
                        } catch (...) {}
                    }
                    cleanup_sup();
                    throw;
                }
            }
        }

        // ------------------------------------------------------------------
        // 11. FG-N5.1：多槽并发注册表（Multi-Slot Registry）端到端验证
        // ------------------------------------------------------------------
        {
            // (a) cmd_parse 多槽参数与全命令 --supervisor-pipe 正反例
            {
                GitfsCommandPlan plan;
                std::wstring perr;
                check(parse_gitfs_command({L"supervisor-run", L"--multi-slot"}, &plan, &perr) &&
                      plan.subcommand == L"supervisor-run" && plan.multi_slot && plan.max_slots == 0,
                      "N5.1: cmd_parse accepts supervisor-run --multi-slot");
                check(parse_gitfs_command({L"supervisor-run", L"--multi-slot", L"--max-slots", L"8"}, &plan, &perr) &&
                      plan.multi_slot && plan.max_slots == 8,
                      "N5.1: cmd_parse accepts --multi-slot --max-slots 8");
                check(parse_gitfs_command({L"supervisor-run", L"--max-slots", L"4"}, &plan, &perr) &&
                      plan.multi_slot && plan.max_slots == 4,
                      "N5.1: cmd_parse implies multi_slot with --max-slots 4");
                check(!parse_gitfs_command({L"supervisor-run", L"--max-slots", L"1"}, &plan, &perr) &&
                      !parse_gitfs_command({L"supervisor-run", L"--max-slots", L"65"}, &plan, &perr) &&
                      !parse_gitfs_command({L"supervisor-run", L"--max-slots", L"abc"}, &plan, &perr),
                      "N5.1: cmd_parse rejects out-of-range/non-numeric --max-slots");
                check(parse_gitfs_command({L"supervisor-slots"}, &plan, &perr) &&
                      plan.subcommand == L"supervisor-slots" && plan.supervisor_pipe.empty(),
                      "N5.1: cmd_parse accepts supervisor-slots");
                check(parse_gitfs_command({L"supervisor-slots", L"--supervisor-pipe", L"\\\\.\\pipe\\n51"}, &plan, &perr) &&
                      plan.supervisor_pipe == L"\\\\.\\pipe\\n51",
                      "N5.1: cmd_parse accepts supervisor-slots --supervisor-pipe");
                check(!parse_gitfs_command({L"supervisor-slots", L"extra"}, &plan, &perr) &&
                      !parse_gitfs_command({L"supervisor-slots", L"--supervisor-pipe", L"bad-pipe"}, &plan, &perr),
                      "N5.1: cmd_parse rejects extra pos or invalid pipe on supervisor-slots");
                check(parse_gitfs_command({L"mount", L"D:\\r", L"--supervised", L"--supervisor-pipe", L"\\\\.\\pipe\\n51"},
                                          &plan, &perr) &&
                      plan.supervised && plan.supervisor_pipe == L"\\\\.\\pipe\\n51",
                      "N5.1: cmd_parse accepts --supervisor-pipe on mount --supervised");
                check(!parse_gitfs_command({L"mount", L"D:\\r", L"--supervisor-pipe", L"\\\\.\\pipe\\n51"}, &plan, &perr),
                      "N5.1: cmd_parse rejects --supervisor-pipe without --supervised on mount");
            }

            // (b) 单一多槽 SupervisorServer 并发 3 仓 Z+ProjFS convert/mount/PL-5/checkout + 冲突拦截 + 故障隔离 + 重启保持
            {
                wchar_t self_buf[MAX_PATH]{};
                const DWORD self_n = GetModuleFileNameW(nullptr, self_buf, MAX_PATH);
                check(self_n > 0 && self_n < MAX_PATH, "N5.1: locate self exe");
                const fs::path self_exe(std::wstring(self_buf, self_n));
                const fs::path dwarfs_union = self_exe.parent_path() / L"dwarfs-union.exe";
                check(fs::is_regular_file(dwarfs_union), "N5.1: locate sibling dwarfs-union.exe");

                auto make_two_branch_repo = [&](const std::wstring &name) -> fs::path {
                    const fs::path rp = create_repo(
                        git_exe, root / name, empty_tpl, empty_cfg,
                        {{"keep.txt", "keep-" + wide_to_utf8(name) + "\n"},
                         {"file.txt", "main-" + wide_to_utf8(name) + "\n"}});
                    run_git_ok(git_exe, rp, empty_cfg, {L"checkout", L"-b", L"feature"}, "n51 branch");
                    write_bytes(rp / L"file.txt", "feat-" + wide_to_utf8(name) + "\n");
                    write_bytes(rp / L"feat_only.txt", "feat-only\n");
                    run_git_ok(git_exe, rp, empty_cfg, {L"add", L"--all"}, "n51 add");
                    run_git_ok(git_exe, rp, empty_cfg, {L"commit", L"-m", L"feature"}, "n51 commit");
                    run_git_ok(git_exe, rp, empty_cfg, {L"checkout", L"main"}, "n51 main");
                    return rp;
                };

                const fs::path repo_a = make_two_branch_repo(L"n51_repo_a");
                const fs::path repo_b = make_two_branch_repo(L"n51_repo_b");
                const fs::path repo_c = make_two_branch_repo(L"n51_repo_c");
                const fs::path repo_d_bad = root / L"n51_nonexistent_repo"; // 不存在 → Convert 必败触发 Blocked
                const fs::path repo_overlap = make_two_branch_repo(L"n51_repo_overlap");

                const fs::path sup_root = root / L"n51_sup";
                const fs::path ledger_path = sup_root / L"gate" / L"ledger";
                const fs::path slots_dir = sup_root / L"slots";
                const fs::path rt_dir = sup_root / L"runtime";
                const fs::path z_a = sup_root / L"z_a";
                const fs::path z_b = sup_root / L"z_b";
                const fs::path z_c = sup_root / L"z_c";
                fs::create_directories(ledger_path.parent_path());
                fs::create_directories(rt_dir);

                GateResult lr_init{};
                check(bool(LifecycleGate::initialize_ledger_explicit(ledger_path.wstring(), &lr_init)) && bool(lr_init),
                      "N5.1: initialize multi-slot root ledger");

                const std::wstring tag = L"n51-" + std::to_wstring(GetCurrentProcessId());
                const std::wstring sup_pipe = L"\\\\.\\pipe\\fastgit-n51-sup-" + std::to_wstring(GetCurrentProcessId());
                HANDLE sd_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                check(sd_ev != nullptr, "N5.1: create shutdown event");

                GateNamespace ns{
                    L"Local\\fastgit-n51-mtx-" + tag,
                    ledger_path.wstring(),
                    L"Local\\fastgit-n51-done-" + tag,
                    200
                };
                SupervisorConfig scfg;
                scfg.pipe_name = sup_pipe;
                scfg.host_executable = dwarfs_union.wstring();
                scfg.runtime_dir = rt_dir.wstring();
                scfg.requester_exit_timeout_ms = 10000;
                scfg.host_ready_timeout_ms = 25000;
                scfg.host_exit_timeout_ms = 30000;
                scfg.shutdown_event = sd_ev;
                scfg.max_slots = 4;
                scfg.slots_dir = slots_dir.wstring();

                std::unique_ptr<SupervisorServer> srv;
                check(bool(SupervisorServer::open_testing(ns, scfg, srv)) && srv != nullptr,
                      "N5.1: open multi-slot SupervisorServer(max_slots=4)");

                std::string srv_err;
                int srv_rc = -1;
                std::thread srv_thread([&]() { srv_rc = srv->run(&srv_err); });

                auto cleanup_sup = [&]() noexcept {
                    if (sd_ev) SetEvent(sd_ev);
                    if (srv_thread.joinable()) {
                        try { srv_thread.join(); } catch (...) {}
                    }
                    srv.reset();
                    if (sd_ev) {
                        CloseHandle(sd_ev);
                        sd_ev = nullptr;
                    }
                };

                auto query_target = [&](const std::wstring &target) -> SupervisorResponse {
                    SupervisorRequest q{};
                    q.op = static_cast<uint32_t>(SupervisorOp::Query);
                    const size_t n = std::min(target.size(), sizeof(q.target) / sizeof(wchar_t) - 1);
                    if (n) std::wmemcpy(q.target, target.data(), n);
                    SupervisorResponse resp{};
                    std::string qerr;
                    for (int attempt = 0; attempt < 50; ++attempt) {
                        if (supervisor_ipc_call(sup_pipe, q, &resp, 5000, &qerr) && resp.accepted)
                            return resp;
                        std::this_thread::sleep_for(std::chrono::milliseconds(40));
                    }
                    throw std::runtime_error("N5.1 query_target failed: " + qerr);
                };

                auto try_sup_req = [&](const std::wstring &op, const std::wstring &rid,
                                       const fs::path &target, const std::wstring &data_dir_arg,
                                       uint32_t flags) -> ProcessResult {
                    ProcessRequest pr;
                    pr.executable = self_exe.wstring();
                    pr.cwd = sup_root.wstring();
                    pr.timeout_ms = 15000;
                    pr.arguments = {
                        L"--n41a-sup-req", sup_pipe, op, rid, target.wstring(),
                        data_dir_arg.empty() ? L"-" : data_dir_arg, std::to_wstring(flags)
                    };
                    return run_process(pr);
                };

                auto send_sup_req_ok = [&](const std::wstring &op, const std::wstring &rid,
                                           const fs::path &target, const std::wstring &data_dir_arg,
                                           uint32_t flags) {
                    const ProcessResult res = try_sup_req(op, rid, target, data_dir_arg, flags);
                    if (!res.success()) {
                        throw std::runtime_error("N5.1 helper req failed: " + res.err);
                    }
                };

                auto run_du_in = [&](const fs::path &cwd, const std::vector<std::wstring> &args) -> ProcessResult {
                    ProcessRequest pr;
                    pr.executable = dwarfs_union.wstring();
                    pr.cwd = cwd.wstring();
                    pr.timeout_ms = 60000;
                    pr.arguments = args;
                    pr.environment = {
                        {L"GIT_CONFIG_NOSYSTEM", L"1"},
                        {L"GIT_CONFIG_SYSTEM", empty_cfg.wstring()},
                        {L"GIT_CONFIG_GLOBAL", empty_cfg.wstring()},
                        {L"GIT_TERMINAL_PROMPT", L"0"},
                        {L"GIT_NO_LAZY_FETCH", L"1"},
                    };
                    return run_process(pr);
                };

                auto wait_slot_idle = [&](const fs::path &rp, uint64_t min_epoch) -> SupervisorResponse {
                    for (int i = 0; i < 400; ++i) {
                        const auto s = query_target(rp.wstring());
                        check(s.blocked == 0, "N5.1: slot stays unblocked waiting idle");
                        if (s.mounted == 0 && s.epoch >= min_epoch &&
                            (s.state == static_cast<uint32_t>(LedgerKind::Idle) ||
                             s.state == static_cast<uint32_t>(LedgerKind::Closed))) {
                            return s;
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    throw std::runtime_error("N5.1 timeout waiting slot idle");
                };

                auto wait_slot_mounted = [&](const fs::path &rp) -> SupervisorResponse {
                    for (int i = 0; i < 400; ++i) {
                        const auto s = query_target(rp.wstring());
                        check(s.blocked == 0, "N5.1: slot stays unblocked waiting mounted");
                        if (s.mounted == 1 && s.endpoint_pipe[0] != L'\0')
                            return s;
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    throw std::runtime_error("N5.1 timeout waiting slot mounted");
                };

                bool mnt_a = false, mnt_b = false, mnt_c = false;
                try {
                    // 1) 并发 3 槽 convert Z
                    {
                        std::thread t1([&]() { send_sup_req_ok(L"convert", L"n51-ca", repo_a, z_a.wstring(), kSupervisorFlagLayoutZ); });
                        std::thread t2([&]() { send_sup_req_ok(L"convert", L"n51-cb", repo_b, z_b.wstring(), kSupervisorFlagLayoutZ); });
                        std::thread t3([&]() { send_sup_req_ok(L"convert", L"n51-cc", repo_c, z_c.wstring(), kSupervisorFlagLayoutZ); });
                        t1.join();
                        t2.join();
                        t3.join();
                    }
                    wait_slot_idle(repo_a, 1);
                    wait_slot_idle(repo_b, 1);
                    wait_slot_idle(repo_c, 1);

                    // 2) 并发 3 槽 mount ProjFS
                    {
                        std::thread t1([&]() { send_sup_req_ok(L"mount", L"n51-ma", repo_a, L"-", kSupervisorFlagFrontendProjFs); });
                        std::thread t2([&]() { send_sup_req_ok(L"mount", L"n51-mb", repo_b, L"-", kSupervisorFlagFrontendProjFs); });
                        std::thread t3([&]() { send_sup_req_ok(L"mount", L"n51-mc", repo_c, L"-", kSupervisorFlagFrontendProjFs); });
                        t1.join();
                        t2.join();
                        t3.join();
                    }
                    const auto sa = wait_slot_mounted(repo_a); mnt_a = true;
                    const auto sb = wait_slot_mounted(repo_b); mnt_b = true;
                    const auto sc = wait_slot_mounted(repo_c); mnt_c = true;

                    check(sa.host_pid != sb.host_pid && sb.host_pid != sc.host_pid && sa.host_pid != sc.host_pid,
                          "N5.1: 3 concurrent slots have distinct mounted host_pid");
                    check(std::wstring(sa.endpoint_pipe) != std::wstring(sb.endpoint_pipe) &&
                          std::wstring(sb.endpoint_pipe) != std::wstring(sc.endpoint_pipe),
                          "N5.1: 3 concurrent slots have distinct CoordinationEndpoint pipes");

                    // 3) 聚合 Query + supervisor-slots CLI 核对
                    {
                        const auto agg = query_target(L"");
                        check(agg.accepted == 1 && agg.mounted == 3 && agg.blocked == 0,
                              "N5.1: aggregate Query reports mounted=3 blocked=0");
                        const ProcessResult slots_cli = run_du_in(sup_root, {
                            L"gitfs", L"supervisor-slots", L"--supervisor-pipe", sup_pipe
                        });
                        check(slots_cli.success() &&
                              slots_cli.out.find("n51_repo_a") != std::string::npos &&
                              slots_cli.out.find("n51_repo_b") != std::string::npos &&
                              slots_cli.out.find("n51_repo_c") != std::string::npos &&
                              slots_cli.out.find("[fastgit-slots] total=3") != std::string::npos,
                              "N5.1: supervisor-slots lists all 3 active slots");
                        const ProcessResult status_b = run_du_in(repo_b, {
                            L"gitfs", L"status", repo_b.wstring(), L"--supervised", L"--supervisor-pipe", sup_pipe
                        });
                        check(status_b.success() &&
                              status_b.out.find("mounted=1") != std::string::npos &&
                              status_b.out.find("blocked=0") != std::string::npos,
                              "N5.1: status --supervised --supervisor-pipe routes to target slot");
                    }

                    // 4) 跨槽冲突拦截：重复挂载 repo_a 或使用与 repo_a 重叠的 z_a 必须返回 Busy(2)
                    {
                        const ProcessResult dup_mnt = try_sup_req(
                            L"mount", L"n51-dup-ma", repo_a, L"-", kSupervisorFlagFrontendProjFs);
                        check(dup_mnt.exit_code == 22 && dup_mnt.err.find("code=2") != std::string::npos,
                              "N5.1: duplicate mount on repo_a rejected as Busy");

                        const ProcessResult ov_conv = try_sup_req(
                            L"convert", L"n51-ov", repo_overlap, z_a.wstring(), kSupervisorFlagLayoutZ);
                        check(ov_conv.exit_code == 22 && ov_conv.err.find("code=2") != std::string::npos,
                              "N5.1: overlapping data_dir convert rejected as Busy");

                        const auto agg = query_target(L"");
                        check(agg.mounted == 3 && agg.blocked == 0,
                              "N5.1: busy rejections leave all 3 mounted slots unharmed");
                    }

                    // 5) 三槽并发读写(PL-5) + repo_b 受控 checkout --supervised
                    {
                        write_bytes(repo_a / L"file.txt", "a-pl5-write\n");
                        write_bytes(repo_c / L"file.txt", "c-pl5-write\n");
                        const ProcessResult co_b = run_du_in(repo_b, {
                            L"gitfs", L"checkout", repo_b.wstring(), L"feature",
                            L"--force", L"--supervised", L"--supervisor-pipe", sup_pipe
                        });
                        check(co_b.success() &&
                              read_bytes(repo_b / L"file.txt") == "feat-n51_repo_b\n" &&
                              read_bytes(repo_b / L"feat_only.txt") == "feat-only\n",
                              "N5.1: checkout --supervised succeeds on slot B while slots A/C mounted");

                        auto wait_pl5 = [&](const fs::path &rp) -> bool {
                            for (int i = 0; i < 200; ++i) {
                                auto flags = parse_ls_files_v(
                                    run_git_isolated(git_exe, rp, empty_cfg, {L"ls-files", L"-v", L"-z"}).out);
                                if (flags["file.txt"] == 'H') return true;
                                std::this_thread::sleep_for(std::chrono::milliseconds(25));
                            }
                            return false;
                        };
                        check(wait_pl5(repo_a) && wait_pl5(repo_c),
                              "N5.1: PL-5 clears skip-worktree concurrently on slots A and C");
                    }

                    // 6) 故障隔离：Slot D 失败进入 Blocked，绝不传染 A/B/C
                    {
                        send_sup_req_ok(L"convert", L"n51-bad-d", repo_d_bad, L"-", 0);
                        bool d_blocked = false;
                        for (int i = 0; i < 200; ++i) {
                            const auto sd_resp = query_target(repo_d_bad.wstring());
                            if (sd_resp.blocked == 1) {
                                d_blocked = true;
                                break;
                            }
                            std::this_thread::sleep_for(std::chrono::milliseconds(50));
                        }
                        check(d_blocked, "N5.1: failing slot D transitions cleanly to Blocked");

                        const auto agg = query_target(L"");
                        check(agg.blocked == 1 && agg.mounted == 3,
                              "N5.1: aggregate Query shows blocked=1 and mounted=3");

                        const auto qa = query_target(repo_a.wstring());
                        const auto qb = query_target(repo_b.wstring());
                        const auto qc = query_target(repo_c.wstring());
                        check(qa.blocked == 0 && qa.mounted == 1 &&
                              qb.blocked == 0 && qb.mounted == 1 &&
                              qc.blocked == 0 && qc.mounted == 1,
                              "N5.1: slots A/B/C remain healthy and unblocked despite slot D Blocked");

                        // 槽位 D 阻塞后，槽位 B 仍可执行 checkout main --supervised
                        const ProcessResult co_b2 = run_du_in(repo_b, {
                            L"gitfs", L"checkout", repo_b.wstring(), L"main",
                            L"--force", L"--supervised", L"--supervisor-pipe", sup_pipe
                        });
                        check(co_b2.success() && read_bytes(repo_b / L"file.txt") == "main-n51_repo_b\n",
                              "N5.1: slot B still executes supervised checkout after slot D Blocked");

                        // 已达 max_slots=4 上限后，第 5 个工作区必须返回 Busy(2)
                        const ProcessResult cap_e = try_sup_req(
                            L"convert", L"n51-cap-e", root / L"n51_repo_cap_e", L"-", 0);
                        check(cap_e.exit_code == 22 && cap_e.err.find("code=2") != std::string::npos,
                              "N5.1: 5th workspace rejected as Busy when max_slots=4 reached");
                    }

                    // 7) Shutdown 在仍有挂载时必须拒绝 Busy
                    {
                        SupervisorRequest sd_req{};
                        sd_req.op = static_cast<uint32_t>(SupervisorOp::Shutdown);
                        SupervisorResponse sd_resp{};
                        std::string sderr;
                        check(supervisor_ipc_call(sup_pipe, sd_req, &sd_resp, 5000, &sderr) &&
                              !sd_resp.accepted && sd_resp.gate_code == static_cast<uint32_t>(GateCode::Busy),
                              "N5.1: Shutdown rejects Busy while slots remain mounted");
                    }

                    // 8) 并发卸载全部 3 个挂载槽位，随后 Shutdown 干净退出
                    send_sup_req_ok(L"unmount", L"n51-ua", repo_a, L"-", 0);
                    send_sup_req_ok(L"unmount", L"n51-ub", repo_b, L"-", 0);
                    send_sup_req_ok(L"unmount", L"n51-uc", repo_c, L"-", 0);
                    wait_slot_idle(repo_a, 1); mnt_a = false;
                    wait_slot_idle(repo_b, 1); mnt_b = false;
                    wait_slot_idle(repo_c, 1); mnt_c = false;

                    {
                        SupervisorRequest sd_req{};
                        sd_req.op = static_cast<uint32_t>(SupervisorOp::Shutdown);
                        SupervisorResponse sd_resp{};
                        std::string sderr;
                        check(supervisor_ipc_call(sup_pipe, sd_req, &sd_resp, 5000, &sderr) && sd_resp.accepted == 1,
                              "N5.1: Shutdown succeeds once all mounted slots unmount");
                    }
                    if (srv_thread.joinable()) srv_thread.join();
                    srv.reset();
                    check(srv_rc == 0, "N5.1: multi-slot SupervisorServer exited cleanly with rc=0");

                    // 9) 同名/同 slots_dir 重启后：持久化 Blocked 槽位仍被识别且绝不自动重置
                    ResetEvent(sd_ev);
                    std::unique_ptr<SupervisorServer> srv2;
                    check(bool(SupervisorServer::open_testing(ns, scfg, srv2)) && srv2 != nullptr,
                          "N5.1: reopen multi-slot SupervisorServer across restart");
                    int srv2_rc = -1;
                    std::string srv2_err;
                    std::thread srv2_thread([&]() { srv2_rc = srv2->run(&srv2_err); });
                    const auto post_agg = query_target(L"");
                    const auto post_d = query_target(repo_d_bad.wstring());
                    const auto post_a = query_target(repo_a.wstring());
                    check(post_agg.blocked == 1 && post_agg.mounted == 0 &&
                          post_d.blocked == 1 && post_a.blocked == 0,
                          "N5.1: persisted Blocked slot D preserved across restart while slot A remains healthy");
                    SetEvent(sd_ev);
                    if (srv2_thread.joinable()) srv2_thread.join();
                    srv2.reset();
                    CloseHandle(sd_ev);
                    sd_ev = nullptr;
                    check(srv2_rc == 0, "N5.1: restarted SupervisorServer exited cleanly");
                } catch (...) {
                    auto safe_unm = [&](const fs::path &rp, bool &flag, const wchar_t *rid) {
                        if (!flag) return;
                        try {
                            try_sup_req(L"unmount", rid, rp, L"-", 0);
                            for (int i = 0; i < 150; ++i) {
                                if (query_target(rp.wstring()).mounted == 0) break;
                                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                            }
                        } catch (...) {}
                        flag = false;
                    };
                    safe_unm(repo_a, mnt_a, L"n51-err-ua");
                    safe_unm(repo_b, mnt_b, L"n51-err-ub");
                    safe_unm(repo_c, mnt_c, L"n51-err-uc");
                    cleanup_sup();
                    throw;
                }
            }
        }

        // ------------------------------------------------------------------
        // 12. FG-N5.2：COW Agent 沙盒（alternates + native skip index + 生命周期 + 多槽并发 E2E）
        // ------------------------------------------------------------------
        {
            // (a) cmd_parse sandbox 参数正反例
            {
                GitfsCommandPlan plan;
                std::wstring perr;
                check(parse_gitfs_command({L"sandbox", L"create", L"D:\\sb1", L"D:\\base",
                                           L"--ref", L"HEAD", L"--branch", L"agent/1",
                                           L"--data-dir", L"D:\\d1", L"--supervised",
                                           L"--supervisor-pipe", L"\\\\.\\pipe\\p52"},
                                          &plan, &perr) &&
                      plan.subcommand == L"sandbox" && plan.sandbox_action == L"create" &&
                      plan.sandbox_ref == L"HEAD" && plan.sandbox_branch == L"agent/1" &&
                      plan.data_dir == L"D:\\d1" && plan.supervised &&
                      plan.supervisor_pipe == L"\\\\.\\pipe\\p52" &&
                      plan.positional.size() == 2,
                      "N5.2: cmd_parse accepts sandbox create");
                check(parse_gitfs_command({L"sandbox", L"fork", L"D:\\sb2", L"D:\\sb1",
                                           L"--branch", L"agent/2", L"--supervised"},
                                          &plan, &perr) &&
                      plan.sandbox_action == L"fork" && plan.sandbox_branch == L"agent/2" && plan.supervised,
                      "N5.2: cmd_parse accepts sandbox fork --supervised");
                check(parse_gitfs_command({L"sandbox", L"snapshot", L"D:\\sb1", L"snap1", L"--data-dir", L"D:\\d1"},
                                          &plan, &perr) &&
                      plan.sandbox_action == L"snapshot" && plan.positional.size() == 2,
                      "N5.2: cmd_parse accepts sandbox snapshot");
                check(parse_gitfs_command({L"sandbox", L"reset", L"D:\\sb1", L"--to", L"snap1"}, &plan, &perr) &&
                      plan.sandbox_action == L"reset" && plan.reset_to == L"snap1" && !plan.reset_base,
                      "N5.2: cmd_parse accepts sandbox reset --to");
                check(parse_gitfs_command({L"sandbox", L"reset", L"D:\\sb1", L"--base"}, &plan, &perr) &&
                      plan.sandbox_action == L"reset" && plan.reset_base && plan.reset_to.empty(),
                      "N5.2: cmd_parse accepts sandbox reset --base");
                check(parse_gitfs_command({L"sandbox", L"list"}, &plan, &perr) &&
                      plan.sandbox_action == L"list" && plan.positional.empty(),
                      "N5.2: cmd_parse accepts sandbox list empty");
                check(parse_gitfs_command({L"sandbox", L"destroy", L"D:\\sb1", L"--force"}, &plan, &perr) &&
                      plan.sandbox_action == L"destroy" && plan.force,
                      "N5.2: cmd_parse accepts sandbox destroy --force");
                check(!parse_gitfs_command({L"sandbox"}, &plan, &perr) &&
                      !parse_gitfs_command({L"sandbox", L"unknown"}, &plan, &perr) &&
                      !parse_gitfs_command({L"sandbox", L"reset", L"D:\\sb1"}, &plan, &perr) &&
                      !parse_gitfs_command({L"sandbox", L"reset", L"D:\\sb1", L"--to", L"s", L"--base"}, &plan, &perr) &&
                      !parse_gitfs_command({L"sandbox", L"destroy", L"D:\\sb1", L"--supervised"}, &plan, &perr) &&
                      !parse_gitfs_command({L"sandbox", L"snapshot", L"D:\\sb1", L"s", L"--supervised"}, &plan, &perr) &&
                      !parse_gitfs_command({L"sandbox", L"create", L"D:\\sb1", L"D:\\base",
                                            L"--supervisor-pipe", L"\\\\.\\pipe\\p52"}, &plan, &perr),
                      "N5.2: cmd_parse rejects malformed/unsupported sandbox options");
            }

            // (b) GitObjectStore 递归 alternates（packed + loose + 相对引号路径 + 注释 + A->B->A 环路）
            {
                const fs::path alt_root = root / L"n52_alt";
                const fs::path alt_base = create_repo(
                    git_exe, alt_root / L"base_pack", empty_tpl, empty_cfg,
                    {{"packed.txt", "from-base-pack\n"}});
                run_git_ok(git_exe, alt_base, empty_cfg, {L"gc", L"--aggressive"}, "n52 gc base_pack");
                std::string packed_sha = trim_nl(
                    run_git_isolated(git_exe, alt_base, empty_cfg, {L"rev-parse", L"HEAD:packed.txt"}).out);

                const fs::path alt_mid = alt_root / L"mid with spaces";
                const fs::path alt_mid_obj = alt_mid / L".git" / L"objects";
                const fs::path alt_leaf = create_repo(
                    git_exe, alt_root / L"leaf", empty_tpl, empty_cfg,
                    {{"leaf.txt", "from-leaf\n"}});
                fs::create_directories(alt_mid);
                run_git_ok(git_exe, alt_root, empty_cfg,
                           {L"init", L"--template", empty_tpl.wstring(), alt_mid.wstring()}, "n52 init mid");
                write_bytes(alt_root / L"loose_src.txt", "from-mid-loose\n");
                std::string loose_sha = trim_nl(
                    run_git_isolated(git_exe, alt_mid, empty_cfg,
                                     {L"hash-object", L"-w", (alt_root / L"loose_src.txt").wstring()}).out);
                check(loose_sha.size() == 40, "N5.2: created mid loose blob");

                // mid alternates: 相对带引号路径指向 base_pack（相对于 objects/ 是 ../../../base_pack/.git/objects） + 环路回指 leaf + 注释行
                std::string leaf_obj_u8 = wide_to_utf8((alt_leaf / L".git" / L"objects").wstring());
                for (char &c : leaf_obj_u8) if (c == '\\') c = '/';
                write_bytes(alt_mid_obj / L"info" / L"alternates",
                            "# comment line\n\"../../../base_pack/.git/objects\"\n\"" + leaf_obj_u8 + "\"\n");
                std::string mid_obj_u8 = wide_to_utf8(alt_mid_obj.wstring());
                for (char &c : mid_obj_u8) if (c == '\\') c = '/';
                write_bytes(alt_leaf / L".git" / L"objects" / L"info" / L"alternates",
                            "# leaf -> mid (cycle back to leaf safely ignored)\n\"" + mid_obj_u8 + "\"\n");

                auto astore = GitObjectStore::open(alt_leaf.wstring());
                check(astore && astore->is_loaded(), "N5.2: open leaf store with cyclic/chained alternates");
                std::shared_ptr<const std::vector<uint8_t>> bv;
                GitObjectType bt = GitObjectType::Unknown;
                uint64_t bsz = 0;
                check(astore->read_blob_view(packed_sha, &bt, &bv) == 0 && bt == GitObjectType::Blob &&
                      bv && std::string(bv->begin(), bv->end()) == "from-base-pack\n",
                      "N5.2: read_blob_view resolves depth-2 pack object via alternates");
                check(astore->stat_object(packed_sha, &bt, &bsz) == 0 && bsz == 15,
                      "N5.2: stat_object resolves depth-2 pack object via alternates");
                check(astore->read_blob_view(loose_sha, &bt, &bv) == 0 &&
                      bv && std::string(bv->begin(), bv->end()) == "from-mid-loose\n",
                      "N5.2: read_blob_view resolves depth-1 loose object via quoted alternates");
                check(astore->stat_object("0123456789012345678901234567890123456789", &bt, &bsz) == ENOENT,
                      "N5.2: missing SHA cleanly returns ENOENT without cycle hang");
            }

            // (c) write_skip_index_from_tree_native 零 checkout 生成 DIRC v3 全 S index（含非 ASCII 排序）
            {
                const std::string utf8_sub = "\xe4\xb8\xad\xe6\x96\x87/\xe6\xb5\x8b\xe8\xaf\x95-\xce\xb1.txt";
                const fs::path nidx_repo = root / L"n52_native_idx";
                run_git_ok(git_exe, root, empty_cfg, {L"init", L"--template", empty_tpl.wstring(), nidx_repo.wstring()},
                           "n52 init native idx");
                run_git_ok(git_exe, nidx_repo, empty_cfg, {L"config", L"core.quotepath", L"false"}, "n52 quotepath");
                write_bytes(nidx_repo / L"A_upper.txt", "A\n");
                write_bytes(nidx_repo / L"a_lower.txt", "a\n");
                write_bytes(nidx_repo / L"sub" / L"nested.txt", "nested\n");
                write_bytes(fs::path(nidx_repo / utf8_to_wide(utf8_sub)), "utf8\n");
                run_git_ok(git_exe, nidx_repo, empty_cfg, {L"add", L"-A"}, "n52 add");
                run_git_ok(git_exe, nidx_repo, empty_cfg,
                           {L"-c", L"user.name=T", L"-c", L"user.email=t@e", L"commit", L"-m", L"init"},
                           "n52 commit");

                // 用 GitObjectStore 读取 commit tree 条目并删除物理文件与 index，测试纯原生生成
                auto store = GitObjectStore::open(nidx_repo.wstring());
                std::string head_sha, tree_sha;
                check(store && store->resolve_head(&head_sha) == 0 && store->commit_tree(head_sha, &tree_sha) == 0,
                      "N5.2: open native idx repo tree");
                std::vector<NativeTreeIndexEntry> entries;
                auto walk = [&](auto &self, const std::string &pref, const std::string &tsha) -> void {
                    std::shared_ptr<const std::vector<GitTreeEntry>> ents;
                    check(store->read_tree_shared(tsha, &ents) == 0 && ents, "N5.2: read_tree_shared");
                    for (const auto &e : *ents) {
                        std::string full = pref + e.name;
                        if (e.is_dir()) { self(self, full + "/", e.sha_hex); continue; }
                        entries.push_back({full, e.mode == 0100755 ? "100755" : "100644", e.sha_hex, true});
                    }
                };
                walk(walk, "", tree_sha);
                std::reverse(entries.begin(), entries.end()); // 刻意打乱输入顺序验证无符号排序

                fs::remove(nidx_repo / L".git" / L"index");
                fs::remove(nidx_repo / L"A_upper.txt");
                fs::remove(nidx_repo / L"a_lower.txt");
                fs::remove_all(nidx_repo / L"sub");
                fs::remove_all(nidx_repo / utf8_to_wide("\xe4\xb8\xad\xe6\x96\x87"));

                const MutationGitResult gen = write_skip_index_from_tree_native(
                    (nidx_repo / L".git").wstring(), nidx_repo.wstring(), entries, false);
                if (!gen.success()) std::printf("native gen err: %s\n", gen.detail.c_str());
                check(gen.success(), "N5.2: write_skip_index_from_tree_native succeeds");

                const auto lsf = parse_ls_files_v(
                    run_git_isolated(git_exe, nidx_repo, empty_cfg, {L"ls-files", L"-v", L"-z"}).out);
                check(lsf.size() == 4 && lsf.at("A_upper.txt") == 'S' && lsf.at("a_lower.txt") == 'S' &&
                      lsf.at("sub/nested.txt") == 'S' && lsf.at(utf8_sub) == 'S',
                      "N5.2: git ls-files -v confirms all 4 entries marked CE_SKIP_WORKTREE (including non-ASCII)");
                check(trim_nl(run_git_isolated(git_exe, nidx_repo, empty_cfg, {L"status", L"--porcelain"}).out).empty(),
                      "N5.2: git status clean on zero-checkout native DIRC v3 index");
                run_git_ok(git_exe, nidx_repo, empty_cfg, {L"fsck", L"--strict"}, "n52 fsck");
            }

            // (d) 多槽 SupervisorServer 端到端沙盒生命周期（create --supervised + 隔离写 + mount 保护 + snapshot + fork + reset + list + destroy）
            {
                wchar_t self_buf[MAX_PATH]{};
                const DWORD self_n = GetModuleFileNameW(nullptr, self_buf, MAX_PATH);
                check(self_n > 0 && self_n < MAX_PATH, "N5.2: locate self exe");
                const fs::path self_exe(std::wstring(self_buf, self_n));
                const fs::path dwarfs_union = self_exe.parent_path() / L"dwarfs-union.exe";
                check(fs::is_regular_file(dwarfs_union), "N5.2: locate sibling dwarfs-union.exe");

                const fs::path base_repo = create_repo(
                    git_exe, root / L"n52_e2e_base", empty_tpl, empty_cfg,
                    {{"README.md", "base-readme\n"},
                     {"src/app.txt", "base-app\n"},
                     {"sub/data.bin", "base-data\n"},
                     {".gitignore", "*.log\n"}});
                run_git_ok(git_exe, base_repo, empty_cfg, {L"gc"}, "n52 e2e gc base");

                const fs::path sup_root = root / L"n52_sup_root";
                const fs::path ledger_path = sup_root / L"gate" / L"ledger";
                const fs::path rt_dir = sup_root / L"runtime";
                const fs::path slots_dir = root / L"n52_sup_slots";
                const fs::path pool_dir = root / L"n52_pool";
                fs::create_directories(ledger_path.parent_path());
                fs::create_directories(rt_dir);
                fs::create_directories(slots_dir);
                fs::create_directories(pool_dir);
                GateResult lr_init{};
                check(bool(LifecycleGate::initialize_ledger_explicit(ledger_path.wstring(), &lr_init)) && bool(lr_init),
                      "N5.2: initialize isolated deployment ledger");

                const std::wstring ns_tag = L"fg-n52-" + std::to_wstring(GetCurrentProcessId());
                const std::wstring sup_pipe = L"\\\\.\\pipe\\" + ns_tag;
                HANDLE sd_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                check(sd_ev != nullptr, "N5.2: create shutdown event");

                GateNamespace ns{
                    L"Local\\fastgit-" + ns_tag + L"-mtx",
                    ledger_path.wstring(),
                    L"Local\\fastgit-" + ns_tag + L"-done",
                    200
                };
                SupervisorConfig scfg;
                scfg.pipe_name = sup_pipe;
                scfg.host_executable = dwarfs_union.wstring();
                scfg.runtime_dir = rt_dir.wstring();
                scfg.requester_exit_timeout_ms = 10000;
                scfg.host_ready_timeout_ms = 25000;
                scfg.host_exit_timeout_ms = 30000;
                scfg.shutdown_event = sd_ev;
                scfg.max_slots = 4;
                scfg.slots_dir = slots_dir.wstring();

                std::unique_ptr<SupervisorServer> srv;
                check(bool(SupervisorServer::open_testing(ns, scfg, srv)) && srv != nullptr,
                      "N5.2: open multi-slot SupervisorServer");
                int srv_rc = -1;
                std::string srv_err;
                std::thread srv_thread([&]() { srv_rc = srv->run(&srv_err); });

                auto cleanup_sup = [&]() noexcept {
                    if (sd_ev) SetEvent(sd_ev);
                    if (srv_thread.joinable()) {
                        try { srv_thread.join(); } catch (...) {}
                    }
                    srv.reset();
                    if (sd_ev) { CloseHandle(sd_ev); sd_ev = nullptr; }
                };
                auto query_target = [&](const std::wstring &target) -> SupervisorResponse {
                    SupervisorRequest q{};
                    q.op = static_cast<uint32_t>(SupervisorOp::Query);
                    const size_t n = std::min(target.size(), sizeof(q.target) / sizeof(wchar_t) - 1);
                    if (n) std::wmemcpy(q.target, target.data(), n);
                    SupervisorResponse resp{};
                    std::string qerr;
                    for (int a = 0; a < 50; ++a) {
                        if (supervisor_ipc_call(sup_pipe, q, &resp, 5000, &qerr) && resp.accepted)
                            return resp;
                        std::this_thread::sleep_for(std::chrono::milliseconds(40));
                    }
                    throw std::runtime_error("N5.2 query_target failed: " + qerr);
                };
                auto wait_mounted = [&](const fs::path &rp) {
                    for (int i = 0; i < 400; ++i) {
                        const auto s = query_target(rp.wstring());
                        check(s.blocked == 0, "N5.2: slot stays unblocked waiting mount");
                        if (s.mounted == 1 && s.endpoint_pipe[0] != L'\0') return;
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    throw std::runtime_error("N5.2 timeout waiting mounted");
                };
                auto wait_idle = [&](const fs::path &rp) {
                    for (int i = 0; i < 400; ++i) {
                        const auto s = query_target(rp.wstring());
                        check(s.blocked == 0, "N5.2: slot stays unblocked waiting idle");
                        if (s.mounted == 0 &&
                            (s.state == static_cast<uint32_t>(LedgerKind::Idle) ||
                             s.state == static_cast<uint32_t>(LedgerKind::Closed)))
                            return;
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    throw std::runtime_error("N5.2 timeout waiting idle");
                };
                auto run_du = [&](const std::vector<std::wstring> &args) -> ProcessResult {
                    ProcessRequest pr;
                    pr.executable = dwarfs_union.wstring();
                    pr.cwd = root.wstring();
                    pr.timeout_ms = 60000;
                    pr.arguments = args;
                    pr.environment = {
                        {L"GIT_CONFIG_NOSYSTEM", L"1"},
                        {L"GIT_CONFIG_SYSTEM", empty_cfg.wstring()},
                        {L"GIT_CONFIG_GLOBAL", empty_cfg.wstring()},
                        {L"GIT_TERMINAL_PROMPT", L"0"},
                        {L"GIT_NO_LAZY_FETCH", L"1"},
                    };
                    return run_process(pr);
                };

                const fs::path s1 = root / L"n52_s1";
                const fs::path s2 = root / L"n52_s2";
                const fs::path s3 = root / L"n52_s3";
                const fs::path d1 = pool_dir / L"d1";
                const fs::path d2 = pool_dir / L"d2";
                const fs::path d3 = pool_dir / L"d3";
                bool m1 = false, m2 = false;
                try {
                    // 并发 sandbox create --supervised 挂载 2 个独立沙盒
                    {
                        ProcessResult r1, r2;
                        std::thread t1([&]() {
                            r1 = run_du({L"gitfs", L"sandbox", L"create", s1.wstring(), base_repo.wstring(),
                                         L"--branch", L"agent/1", L"--data-dir", d1.wstring(),
                                         L"--supervised", L"--supervisor-pipe", sup_pipe});
                        });
                        std::thread t2([&]() {
                            r2 = run_du({L"gitfs", L"sandbox", L"create", s2.wstring(), base_repo.wstring(),
                                         L"--branch", L"agent/2", L"--data-dir", d2.wstring(),
                                         L"--supervised", L"--supervisor-pipe", sup_pipe});
                        });
                        t1.join();
                        t2.join();
                        check(r1.success() && r2.success(), "N5.2: concurrent sandbox create --supervised succeeds");
                    }
                    wait_mounted(s1); m1 = true;
                    wait_mounted(s2); m2 = true;

                    // 1) 读一致性与并发隔离写入
                    check(read_bytes(s1 / L"README.md") == "base-readme\n" &&
                          read_bytes(s1 / L"src" / L"app.txt") == "base-app\n" &&
                          read_bytes(s2 / L"sub" / L"data.bin") == "base-data\n",
                          "N5.2: both mounted sandboxes read base repo packed files transparently");

                    write_bytes(s1 / L"README.md", "agent1-mod\n");
                    write_bytes(s1 / L"agent1_only.txt", "only-in-s1\n");
                    const std::string s1_readme = read_bytes(s1 / L"README.md");
                    const std::string s1_a1 = read_bytes(s1 / L"agent1_only.txt");
                    const std::string s2_readme = read_bytes(s2 / L"README.md");
                    const DWORD s2_a1_attr = GetFileAttributesW((s2 / L"agent1_only.txt").c_str());
                    const DWORD s2_a1_err = GetLastError();
                    bool s2_dir_clean = true;
                    {
                        std::error_code ec;
                        for (const auto &de : fs::directory_iterator(s2, ec)) {
                            if (de.path().filename() == L"agent1_only.txt") s2_dir_clean = false;
                        }
                    }
                    const std::string base_readme = read_bytes(base_repo / L"README.md");
                    const bool iso_ok = (s1_readme == "agent1-mod\n" && s1_a1 == "only-in-s1\n" &&
                                         s2_readme == "base-readme\n" &&
                                         s2_a1_attr == INVALID_FILE_ATTRIBUTES && s2_a1_err == ERROR_FILE_NOT_FOUND &&
                                         s2_dir_clean && base_readme == "base-readme\n");
                    if (!iso_ok) {
                        std::printf("  [diag iso] s1_r=%zu s2_r=[%s] attr=0x%lx gle=%lu dir_clean=%d base_r=[%s]\n",
                                    s1_readme.size(), s2_readme.c_str(), s2_a1_attr, s2_a1_err,
                                    s2_dir_clean ? 1 : 0, base_readme.c_str());
                    }
                    check(iso_ok,
                          "N5.2: writes in s1 stay completely isolated from s2 and base_repo");

                    // 2) s1 内提交 + fail-closed 挂载保护（挂载态拒绝 destroy 与 reset）
                    run_git_ok(git_exe, s1, empty_cfg,
                               {L"--git-dir", (d1 / L".git").wstring(), L"--work-tree", s1.wstring(),
                                L"add", L"README.md", L"agent1_only.txt"},
                               "n52 s1 add", true);
                    run_git_ok(git_exe, s1, empty_cfg,
                               {L"--git-dir", (d1 / L".git").wstring(), L"--work-tree", s1.wstring(),
                                L"-c", L"user.name=Agent1", L"-c", L"user.email=a1@test",
                                L"commit", L"-m", L"agent1 commit"},
                               "n52 s1 commit", true);
                    check(!fs::exists(base_repo / L"agent1_only.txt"),
                          "N5.2: s1 commit does not mutate base_repo");

                    std::string gerr;
                    check(fastgit_sandbox_destroy(s1.wstring(), true, L"", &gerr) != 0 &&
                          fastgit_sandbox_reset(s1.wstring(), L"", true, L"", &gerr) != 0,
                          "N5.2: mounted sandbox refuses destroy(--force) and reset fail-closed");

                    // 3) 卸载 s1 & s2
                    check(run_du({L"gitfs", L"unmount", s1.wstring(), L"--supervised", L"--supervisor-pipe", sup_pipe}).success() &&
                          run_du({L"gitfs", L"unmount", s2.wstring(), L"--supervised", L"--supervisor-pipe", sup_pipe}).success(),
                          "N5.2: supervised unmount both sandboxes");
                    wait_idle(s1); m1 = false;
                    wait_idle(s2); m2 = false;

                    // 4) snapshot + fork（在 s1 创建快照 snap1 并 fork s3 继承 s1 提交与分支）
                    check(fastgit_sandbox_snapshot(s1.wstring(), L"snap1", L"", &gerr) == 0,
                          "N5.2: snapshot s1 -> snap1");
                    SandboxInfo f3;
                    {
                        SandboxCreateOptions fopts;
                        fopts.branch = L"agent/3";
                        fopts.data_dir = d3.wstring();
                        check(fastgit_sandbox_fork(s3.wstring(), s1.wstring(), fopts, &f3, &gerr) == 0 &&
                              f3.branch == "agent/3" && !f3.head_commit.empty(),
                              "N5.2: fork s1 -> s3 succeeds");
                    }

                    // 5) s1 再改提交 + reset --to snap1 + reset --base
                    const std::string snap1_head = f3.head_commit;
                    write_bytes(d1 / L"cow" / L"extra_dirty.txt", "dirty\n");
                    check(fastgit_sandbox_reset(s1.wstring(), L"snap1", false, L"", &gerr) == 0 &&
                          !fs::exists(d1 / L"cow" / L"extra_dirty.txt"),
                          "N5.2: reset --to snap1 restores snapshot and drops post-snap dirty cow");
                    {
                        auto st1 = GitObjectStore::open((d1 / L".git").wstring());
                        std::string h1;
                        check(st1 && st1->resolve_head(&h1) == 0 && h1 == snap1_head,
                              "N5.2: reset --to snap1 preserves snap1 HEAD commit");
                    }
                    check(fastgit_sandbox_reset(s1.wstring(), L"", true, L"", &gerr) == 0,
                          "N5.2: reset --base succeeds");
                    {
                        auto st1 = GitObjectStore::open((d1 / L".git").wstring());
                        std::string h1;
                        check(st1 && st1->resolve_head(&h1) == 0 && h1 != snap1_head,
                              "N5.2: reset --base rolls back HEAD to base_commit");
                    }

                    // 6) list + safe destroy 守卫 + 彻底清理
                    std::vector<SandboxInfo> listed;
                    check(fastgit_sandbox_list(pool_dir.wstring(), &listed, &gerr) == 0 && listed.size() == 3,
                          "N5.2: sandbox list enumerates s1, s2, s3 in pool");
                    check(fastgit_sandbox_destroy(base_repo.wstring(), true, L"", &gerr) != 0,
                          "N5.2: sandbox destroy refuses non-sandbox base repository");
                    write_bytes(s1 / L"unexpected.txt", "keep-me\n");
                    check(fastgit_sandbox_destroy(s1.wstring(), false, L"", &gerr) != 0,
                          "N5.2: sandbox destroy without --force refuses non-empty sandbox dir");
                    fs::remove(s1 / L"unexpected.txt");

                    check(fastgit_sandbox_destroy(s1.wstring(), false, L"", &gerr) == 0 &&
                          fastgit_sandbox_destroy(s2.wstring(), false, L"", &gerr) == 0 &&
                          fastgit_sandbox_destroy(s3.wstring(), false, L"", &gerr) == 0 &&
                          !fs::exists(s1) && !fs::exists(d1) &&
                          !fs::exists(s2) && !fs::exists(d2) &&
                          !fs::exists(s3) && !fs::exists(d3),
                          "N5.2: sandbox destroy cleans up worktrees and data roots completely");

                    {
                        SupervisorRequest sd_req{};
                        sd_req.op = static_cast<uint32_t>(SupervisorOp::Shutdown);
                        SupervisorResponse sd_resp{};
                        std::string sderr;
                        check(supervisor_ipc_call(sup_pipe, sd_req, &sd_resp, 5000, &sderr) && sd_resp.accepted == 1,
                              "N5.2: multi-slot Shutdown succeeds");
                    }
                    cleanup_sup();
                    check(srv_rc == 0, "N5.2: SupervisorServer exited cleanly");
                } catch (...) {
                    if (m1) {
                        try { run_du({L"gitfs", L"unmount", s1.wstring(), L"--supervised", L"--supervisor-pipe", sup_pipe}); wait_idle(s1); } catch (...) {}
                    }
                    if (m2) {
                        try { run_du({L"gitfs", L"unmount", s2.wstring(), L"--supervised", L"--supervisor-pipe", sup_pipe}); wait_idle(s2); } catch (...) {}
                    }
                    cleanup_sup();
                    throw;
                }
            }
        }

        // ------------------------------------------------------------------
        // 13. FG-N6 / AS-2：节点级共享对象缓存（存储/配额/防篡改/ENOSPC/跨进程 E2E）
        // ------------------------------------------------------------------
        {
            // (a) cmd_parse 正反例（cache-run / cache-status / cache-stop）
            {
                GitfsCommandPlan plan;
                std::wstring perr;
                check(parse_gitfs_command({L"cache-run", L"--cache-dir", L"D:\\c",
                                           L"--cache-pipe", L"\\\\.\\pipe\\fgc-1",
                                           L"--budget-mb", L"256",
                                           L"--shutdown-event", L"Local\\fgc-ev"}, &plan, &perr) &&
                      plan.subcommand == L"cache-run" && plan.cache_dir == L"D:\\c" &&
                      plan.cache_pipe == L"\\\\.\\pipe\\fgc-1" &&
                      plan.cache_budget_set && plan.cache_budget_mb == 256 &&
                      plan.shutdown_event == L"Local\\fgc-ev",
                      "N6: cmd_parse accepts cache-run with all flags");
                check(parse_gitfs_command({L"cache-run", L"--budget-mb", L"0"}, &plan, &perr) &&
                      plan.cache_budget_set && plan.cache_budget_mb == 0,
                      "N6: cmd_parse accepts cache-run --budget-mb 0 (unlimited)");
                check(parse_gitfs_command({L"cache-status", L"--cache-pipe", L"\\\\.\\pipe\\fgc-1"}, &plan, &perr) &&
                      plan.subcommand == L"cache-status" && plan.cache_pipe == L"\\\\.\\pipe\\fgc-1",
                      "N6: cmd_parse accepts cache-status");
                check(parse_gitfs_command({L"cache-stop", L"--cache-pipe", L"\\\\.\\pipe\\fgc-1"}, &plan, &perr) &&
                      plan.subcommand == L"cache-stop",
                      "N6: cmd_parse accepts cache-stop");
                check(!parse_gitfs_command({L"cache-run", L"--cache-pipe", L"badpipe"}, &plan, &perr) &&
                      !parse_gitfs_command({L"cache-run", L"--budget-mb", L"abc"}, &plan, &perr) &&
                      !parse_gitfs_command({L"cache-status", L"extra"}, &plan, &perr) &&
                      !parse_gitfs_command({L"cache-run", L"--supervised"}, &plan, &perr) &&
                      !parse_gitfs_command({L"cache-stop", L"--cache-dir", L"D:\\c"}, &plan, &perr),
                      "N6: cmd_parse rejects invalid cache flags/positional/supervised");
            }

            // (b) SharedObjectCacheStore 无 IPC 单元验证（A-4 / A-5 / A-6 / A-7）
            {
                const fs::path sentinel = root / L"n6_outside_sentinel.txt";
                write_bytes(sentinel, "keep-sentinel-intact\n");
                const fs::path store_dir = root / L"n6_unit_store";
                SharedObjectCacheConfig sc;
                sc.cache_dir = store_dir.wstring();
                sc.has_explicit_budget = true;
                sc.budget_bytes = 256;
                sc.per_repo_budget_bytes = 200;
                std::string serr;
                auto st = SharedObjectCacheStore::open(sc, &serr);
                check(st != nullptr && fs::exists(store_dir / L"objects") &&
                      fs::exists(store_dir / L"tmp") && fs::exists(store_dir / L"usage.json"),
                      "N6: SharedObjectCacheStore initializes git objects/tmp/usage.json");

                const std::string rk = fgoc_compute_repo_key(root.wstring());
                check(fgoc_is_valid_repo_key(rk), "N6: fgoc_compute_repo_key returns valid 32-hex key");
                const std::string p1(100, 'A'), p2(100, 'B'), p3(120, 'C');
                const std::string s1_sha = fgoc_sha1_git_blob(reinterpret_cast<const uint8_t *>(p1.data()), p1.size());
                const std::string s2_sha = fgoc_sha1_git_blob(reinterpret_cast<const uint8_t *>(p2.data()), p2.size());
                const std::string s3_sha = fgoc_sha1_git_blob(reinterpret_cast<const uint8_t *>(p3.data()), p3.size());

                check(st->put(rk, s1_sha, reinterpret_cast<const uint8_t *>(p1.data()), p1.size()) == FgocStatus::Ok &&
                      st->put(rk, s2_sha, reinterpret_cast<const uint8_t *>(p2.data()), p2.size()) == FgocStatus::Ok &&
                      st->put(rk, s2_sha, reinterpret_cast<const uint8_t *>(p2.data()), p2.size()) == FgocStatus::Ok &&
                      st->put(rk, s1_sha, reinterpret_cast<const uint8_t *>(p3.data()), p3.size()) == FgocStatus::BadRequest,
                      "N6: store PUT dedup and SHA mismatch BadRequest");

                const fs::path obj1 = store_dir / L"objects" / utf8_to_wide(rk.substr(0, 2)) /
                                      utf8_to_wide(rk) / utf8_to_wide(s1_sha.substr(0, 2)) /
                                      utf8_to_wide(s1_sha.substr(2));
                check(fs::is_regular_file(obj1) && fs::file_size(obj1) == 100,
                      "N6 (A-7): cache file layout mirrors git objects/<rk[0:2]>/<rk>/<sha[0:2]>/<sha[2:]>");

                // A-4：篡改 obj1 首字节 → GET 返回 NotFound 并删坏文件
                {
                    std::string bad = p1;
                    bad[0] = 'Z';
                    write_bytes(obj1, bad);
                    std::vector<uint8_t> got;
                    check(st->get(rk, s1_sha, &got) == FgocStatus::NotFound && !fs::exists(obj1) &&
                          st->stat(rk).corrupt_evictions == 1,
                          "N6 (A-4): store evicts tampered blob and refuses corrupted read");
                }

                // A-5：注入 ENOSPC → PUT 报 NoSpace 且既有可读条目不受损
                {
                    st->set_inject_enospc(true);
                    check(st->put(rk, s3_sha, reinterpret_cast<const uint8_t *>(p3.data()), p3.size()) == FgocStatus::NoSpace,
                          "N6 (A-5): injected ENOSPC cleanly returns NoSpace");
                    st->set_inject_enospc(false);
                    std::vector<uint8_t> got2;
                    check(st->get(rk, s2_sha, &got2) == FgocStatus::Ok &&
                          std::string(got2.begin(), got2.end()) == p2,
                          "N6 (A-5): existing cached blob remains readable after ENOSPC");
                }

                // A-3 + A-6：重开后仍保留 s2，写入 s3 超配额触发 LRU 逐出 s2 且根外哨兵纹丝不动
                st.reset();
                auto st2 = SharedObjectCacheStore::open(sc, &serr);
                check(st2 != nullptr && st2->stat(rk).file_count == 1 &&
                      st2->put(rk, s3_sha, reinterpret_cast<const uint8_t *>(p3.data()), p3.size()) == FgocStatus::Ok &&
                      st2->stat(rk).lru_evictions >= 1 && st2->stat(rk).total_bytes <= 200 &&
                      read_bytes(sentinel) == "keep-sentinel-intact\n",
                      "N6 (A-3/A-6): persisted scan, LRU quota eviction, and root boundary safety");
            }

            // (c) 真跨进程多沙盒 E2E（A-1 仅解压 1 次 / A-2 杀守护进程 fail-open / A-3 重启保留 / A-4 端到端篡改回退）
            {
                wchar_t self_buf[MAX_PATH]{};
                const DWORD self_n = GetModuleFileNameW(nullptr, self_buf, MAX_PATH);
                check(self_n > 0 && self_n < MAX_PATH, "N6: locate self exe");
                const fs::path self_exe(std::wstring(self_buf, self_n));
                const fs::path dwarfs_union = self_exe.parent_path() / L"dwarfs-union.exe";
                check(fs::is_regular_file(dwarfs_union), "N6: locate sibling dwarfs-union.exe");

                std::vector<std::pair<std::string, std::string>> files;
                for (int i = 0; i < 8; ++i) {
                    files.push_back({"b_" + std::to_string(i) + ".txt",
                                     "payload-n6-" + std::to_string(i) + "-" + std::string(2048, static_cast<char>('a' + i)) + "\n"});
                }
                const fs::path base_repo = create_repo(git_exe, root / L"n6_base", empty_tpl, empty_cfg, files);
                run_git_ok(git_exe, base_repo, empty_cfg, {L"gc", L"--aggressive"}, "n6 gc base");

                const fs::path sb1 = root / L"n6_sb1";
                const fs::path sb2 = root / L"n6_sb2";
                const fs::path d1 = root / L"n6_d1";
                const fs::path d2 = root / L"n6_d2";
                std::string sb_err;
                check(fastgit_sandbox_create(sb1.wstring(), base_repo.wstring(), {L"HEAD", L"n6/1", d1.wstring()}, nullptr, &sb_err) == 0 &&
                      fastgit_sandbox_create(sb2.wstring(), base_repo.wstring(), {L"HEAD", L"n6/2", d2.wstring()}, nullptr, &sb_err) == 0,
                      "N6: created two N5.2 COW sandboxes sharing packed base");

                const fs::path l2_dir = root / L"n6_l2_daemon_cache";
                const std::wstring pipe_name = L"\\\\.\\pipe\\fg-n6-test-" + std::to_wstring(GetCurrentProcessId());
                const std::wstring sd_ev_name = L"Local\\fg-n6-stop-" + std::to_wstring(GetCurrentProcessId());
                HANDLE sd_ev = CreateEventW(nullptr, TRUE, FALSE, sd_ev_name.c_str());
                check(sd_ev != nullptr, "N6: create daemon stop event");

                auto launch_daemon = [&]() -> HANDLE {
                    std::wstring cmd = L"\"" + dwarfs_union.wstring() + L"\" gitfs cache-run --cache-dir \"" +
                                       l2_dir.wstring() + L"\" --cache-pipe \"" + pipe_name +
                                       L"\" --budget-mb 32 --shutdown-event \"" + sd_ev_name + L"\"";
                    std::vector<wchar_t> cmd_mut(cmd.begin(), cmd.end());
                    cmd_mut.push_back(L'\0');
                    STARTUPINFOW si{};
                    si.cb = sizeof(si);
                    PROCESS_INFORMATION pi{};
                    if (!CreateProcessW(dwarfs_union.wstring().c_str(), cmd_mut.data(), nullptr, nullptr,
                                        FALSE, CREATE_NO_WINDOW, nullptr, root.wstring().c_str(), &si, &pi)) {
                        return nullptr;
                    }
                    CloseHandle(pi.hThread);
                    return pi.hProcess;
                };
                auto run_du = [&](const std::vector<std::wstring> &args) -> ProcessResult {
                    ProcessRequest pr;
                    pr.executable = dwarfs_union.wstring();
                    pr.cwd = root.wstring();
                    pr.timeout_ms = 15000;
                    pr.arguments = args;
                    return run_process(pr);
                };
                auto wait_daemon_ready = [&]() {
                    for (int i = 0; i < 100; ++i) {
                        const ProcessResult st = run_du({L"gitfs", L"cache-status", L"--cache-pipe", pipe_name});
                        if (st.success() && st.out.find("running=1") != std::string::npos) return;
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));
                    }
                    throw std::runtime_error("N6 daemon failed to become ready");
                };
                auto run_worker = [&](const fs::path &git_dir) -> ProcessResult {
                    ProcessRequest pr;
                    pr.executable = self_exe.wstring();
                    pr.cwd = root.wstring();
                    pr.timeout_ms = 15000;
                    pr.arguments = {L"--n6-read-worker", git_dir.wstring(), pipe_name, L"0"};
                    return run_process(pr);
                };
                auto extract_u64 = [](const std::string &json, const char *key) -> uint64_t {
                    std::string pat = std::string("\"") + key + "\":";
                    size_t p = json.find(pat);
                    if (p == std::string::npos) return UINT64_MAX;
                    p += pat.size();
                    return std::strtoull(json.c_str() + p, nullptr, 10);
                };

                HANDLE h_daemon = launch_daemon();
                check(h_daemon != nullptr, "N6: spawned cache-run daemon");
                auto cleanup_daemon = [&]() noexcept {
                    if (sd_ev) SetEvent(sd_ev);
                    if (h_daemon) {
                        if (WaitForSingleObject(h_daemon, 3000) == WAIT_TIMEOUT)
                            TerminateProcess(h_daemon, 1);
                        CloseHandle(h_daemon);
                        h_daemon = nullptr;
                    }
                    if (sd_ev) { CloseHandle(sd_ev); sd_ev = nullptr; }
                };

                try {
                    wait_daemon_ready();

                    // Worker 1 (sb1) 冷读 8 blobs → 解压 8 次并写入 L2
                    const ProcessResult w1 = run_worker(d1 / L".git");
                    check(w1.success() &&
                          extract_u64(w1.out, "l0_decompresses") == 8 &&
                          extract_u64(w1.out, "l2_puts") == 8 &&
                          extract_u64(w1.out, "l2_hits") == 0,
                          "N6: worker 1 decompresses 8 blobs from base pack and populates L2");

                    // Worker 2 (sb2 独立进程 + 独立沙盒) 读同一批 blobs → 0 次解压，8 次 L2 命中 (A-1)
                    const ProcessResult w2 = run_worker(d2 / L".git");
                    check(w2.success() &&
                          extract_u64(w2.out, "l0_decompresses") == 0 &&
                          extract_u64(w2.out, "l2_hits") == 8 &&
                          extract_u64(w1.out, "checksum") == extract_u64(w2.out, "checksum"),
                          "N6 (A-1): worker 2 on sb2 reads 8/8 from L2 with ZERO decompression & exact checksum");

                    // A-4：在磁盘篡改 1 个已缓存对象 → Worker 3 自动检出并回落 L0，返回完全正确内容
                    {
                        bool corrupted_one = false;
                        for (const auto &it : fs::recursive_directory_iterator(l2_dir / L"objects")) {
                            if (it.is_regular_file() && it.path().filename().wstring().size() == 38) {
                                std::string raw = read_bytes(it.path());
                                raw[0] ^= static_cast<char>(0x55);
                                write_bytes(it.path(), raw);
                                corrupted_one = true;
                                break;
                            }
                        }
                        check(corrupted_one, "N6 (A-4): corrupted 1 cached blob file on disk");
                        const ProcessResult w3 = run_worker(d2 / L".git");
                        const ProcessResult st_after = run_du({L"gitfs", L"cache-status", L"--cache-pipe", pipe_name});
                        check(w3.success() &&
                              extract_u64(w3.out, "checksum") == extract_u64(w1.out, "checksum") &&
                              extract_u64(w3.out, "l0_decompresses") == 1 &&
                              extract_u64(w3.out, "l2_hits") == 7 &&
                              st_after.out.find("corrupt=1") != std::string::npos,
                              "N6 (A-4): tampered entry falls back cleanly to L0 and is evicted on server");
                    }

                    // A-2：强杀 daemon → 既有/新打开 store 均 fail-open 回落 L0 读全成功
                    {
                        ScopedEnv pipe_env("FASTGIT_OBJECT_CACHE_PIPE", wide_to_utf8(pipe_name).c_str());
                        auto live_store = GitObjectStore::open((d2 / L".git").wstring());
                        check(live_store && live_store->l2_enabled(), "N6: pre-kill store has l2_enabled=true");
                        TerminateProcess(h_daemon, 9);
                        WaitForSingleObject(h_daemon, 3000);
                        CloseHandle(h_daemon);
                        h_daemon = nullptr;

                        std::string tree_sha, head_sha;
                        check(live_store->resolve_head(&head_sha) == 0 && live_store->commit_tree(head_sha, &tree_sha) == 0,
                              "N6 (A-2): resolve tree after daemon kill");
                        std::shared_ptr<const std::vector<GitTreeEntry>> ents;
                        check(live_store->read_tree_shared(tree_sha, &ents) == 0 && ents && ents->size() == 8,
                              "N6 (A-2): read tree after daemon kill");
                        for (const auto &e : *ents) {
                            GitObjectType bt = GitObjectType::Unknown;
                            std::shared_ptr<const std::vector<uint8_t>> bv;
                            check(live_store->read_blob_view(e.sha_hex, &bt, &bv) == 0 && bv && !bv->empty(),
                                  "N6 (A-2): live store fails open cleanly to L0 after daemon killed");
                        }
                        check(live_store->l2_errors() >= 1 && live_store->l0_blob_decompresses() == 8,
                              "N6 (A-2): recorded L2 error + L0 fallback decompresses without blocking");
                    }

                    // A-3：同 cache-dir 重启 daemon → Worker 4 立即命中持久化 L2
                    ResetEvent(sd_ev);
                    h_daemon = launch_daemon();
                    check(h_daemon != nullptr, "N6 (A-3): relaunch daemon on persisted cache-dir");
                    wait_daemon_ready();
                    const ProcessResult w4 = run_worker(d1 / L".git");
                    check(w4.success() &&
                          extract_u64(w4.out, "l2_hits") == 8 &&
                          extract_u64(w4.out, "l0_decompresses") == 0 &&
                          extract_u64(w4.out, "checksum") == extract_u64(w1.out, "checksum"),
                          "N6 (A-3): relaunched daemon serves persisted 8/8 blobs from L2");

                    check(run_du({L"gitfs", L"cache-stop", L"--cache-pipe", pipe_name}).success(),
                          "N6: cache-stop gracefully shuts down daemon");
                    check(WaitForSingleObject(h_daemon, 5000) == WAIT_OBJECT_0,
                          "N6: daemon process exits after cache-stop");
                    CloseHandle(h_daemon);
                    h_daemon = nullptr;
                    CloseHandle(sd_ev);
                    sd_ev = nullptr;

                    check(fastgit_sandbox_destroy(sb1.wstring(), false, d1.wstring(), &sb_err) == 0 &&
                          fastgit_sandbox_destroy(sb2.wstring(), false, d2.wstring(), &sb_err) == 0,
                          "N6: clean up sandboxes");
                } catch (...) {
                    cleanup_daemon();
                    throw;
                }
            }
        }

    } catch (const std::exception &e) {
        if (failed == 0) ++failed;
        std::printf("STOP: %s\n", e.what());
    }
    std::printf("FG-N4 AS-1: %u/%u PASS\n", total - failed, total);
    return failed ? 1 : 0;
}
