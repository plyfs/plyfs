/**
 * @file checkout.cpp
 *
 * fastgit checkout 拦截实现（M3-3）。
 *
 * 拦截语义（与原生 git checkout 对齐）：
 *   - 前置：布局 Mounted（挂载中虚拟视图）——非挂载态工作树为空无文件可操作
 *   - 变化集 = HEAD→target 的 diff --name-only --no-renames（-z 原始字节，
 *     无引号转义；改名替换的旧名必须在集合内，FG-W3 D2）
 *   - 水合修改检测 = 工作树脏文件（unstaged + staged）∩ 变化集 → 拒绝
 *     （--force 丢弃）；dirty 集合同时用于步骤 8 的 skip 位恢复
 *   - 遮蔽修改检测（FG-W3 D1）= 变化集内实体内容 ≠ index blob（skip 位让
 *     上一步的 git diff 短路）→ 拒绝（--force 丢弃）；原生 git checkout
 *     在同等状态下同样拒绝，禁止静默覆盖
 *   - 删变化集虚拟文件（挂载点 DeleteFileW → ProjFS tombstone；新文件
 *     不存在忽略；目录条目防御性 RemoveDirectoryW）
 *   - 清变化集 skip → 真实 `git checkout <target> --`（git 经挂载点
 *     .git junction 直达数据根仓库；文件已删 + skip 已清 → 正常写入）
 *   - checkout 失败 → 变化集 skip 回滚 + 重物化被预删文件（FG-W3 D2：
 *     只回滚 skip 会把变化集留在白障删除态，视图与 index 不一致）
 *   - 成功后 set_all 全树 skip，再恢复 dirty 文件 skip 位（水合修改在
 *     git status 保持可见，与 VFSForGit 用户修改语义一致）
 */

#include "checkout.h"
#include "git_cli.h"
#include "lfs.h"
#include "lifecycle.h"
#include "skip_worktree.h"
#include "supervisor_ipc.h"
#include "view_mutation_coordination.h"
#include "view_mutation_git.h"
#include "../backends/git_object_store.h"
#include <windows.h>
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <set>
#include <vector>

namespace gitfs {

namespace {

std::wstring utf8_to_wide_rel(const std::string &p) {
    std::wstring w = utf8_to_wide(p);
    for (wchar_t &c : w) {
        if (c == L'/') c = L'\\';
    }
    return w;
}

bool same_normalized_path(const std::wstring &a, const std::wstring &b) {
    if (a.empty() || b.empty()) return false;
    auto na = std::filesystem::path(a).lexically_normal().make_preferred().native();
    auto nb = std::filesystem::path(b).lexically_normal().make_preferred().native();
    while (na.size() > 3 && (na.back() == L'\\' || na.back() == L'/')) na.pop_back();
    while (nb.size() > 3 && (nb.back() == L'\\' || nb.back() == L'/')) nb.pop_back();
    return CompareStringOrdinal(na.c_str(), -1, nb.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::wstring safe_wcstr(const wchar_t *p, size_t max_len) {
    if (!p) return {};
    size_t len = 0;
    while (len < max_len && p[len] != L'\0') ++len;
    return std::wstring(p, len);
}

std::string safe_cstr(const char *p, size_t max_len) {
    if (!p) return {};
    size_t len = 0;
    while (len < max_len && p[len] != '\0') ++len;
    return std::string(p, len);
}

/// checkout 失败回滚：把被预删（步骤 5）的变化集文件按 index 版本重物化。
/// FG-W3 D2：只回滚 skip 位会让文件留在白障（tombstone）删除态——视图缺失
/// 而 `git status` 表面干净，必须把 index 仍跟踪的路径写回挂载点。
/// @param detail 失败原因（调用方决定是否提示 stop/重新挂载）
/// @return 0 全部恢复或无需恢复；-1 恢复失败
int restore_deleted_view_files(const std::wstring &repo,
                               const std::vector<std::string> &changed,
                               std::string *detail) {
    GitCli cli(repo);
    std::vector<GitCli::IndexEntry> entries;
    if (!cli.ls_files(&entries)) {
        *detail = "ls-files 失败";
        return -1;
    }
    std::set<std::string> tracked;
    for (const auto &e : entries)
        if (e.stage == 0) tracked.insert(e.path);
    std::vector<std::string> missing;
    for (const auto &p : changed) {
        if (!tracked.count(p)) continue;   // 目标独有路径：删除前即不存在
        std::wstring full = repo + L"\\" + utf8_to_wide_rel(p);
        DWORD a = GetFileAttributesW(full.c_str());
        // 缺失或 tombstone（reparse）都算"已删除"形态
        if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_REPARSE_POINT))
            missing.push_back(p);
    }
    if (missing.empty()) return 0;
    // checkout-index 写实体前需清 skip（与 merge 水合流程同语义）
    if (!cli.update_index_skip_worktree(missing, false)) {
        *detail = "清 skip 失败";
        return -1;
    }
    std::string stdin_text;
    for (const auto &p : missing) {
        stdin_text += p;
        stdin_text.push_back('\0');
    }
    auto cr = cli.run({L"checkout-index", L"-f", L"-z", L"--stdin"}, &stdin_text);
    if (cr.exit_code != 0) {
        cli.update_index_skip_worktree(missing, true);   // best-effort 复位
        *detail = "重物化失败: " + cr.err;
        return -1;
    }
    cli.update_index_skip_worktree(missing, true);
    cli.run({L"update-index", L"--refresh"});   // stat 对齐（失败不阻塞）
    return 0;
}

std::string env_or_default(const char *name, const char *fallback) {
    if (!name) return fallback;
    DWORD n = GetEnvironmentVariableA(name, nullptr, 0);
    if (n == 0) return fallback;
    std::string val(n, '\0');
    DWORD got = GetEnvironmentVariableA(name, &val[0], n);
    if (got == 0) return fallback;
    val.resize(got);
    return val.empty() ? std::string(fallback) : val;
}

int set_all_skip_worktree_fast(const std::wstring &repo,
                               const std::wstring &cli_data_dir,
                               std::string *err) {
    std::wstring data_root = resolve_data_root(repo, cli_data_dir);
    std::wstring git_dir = data_root.empty() ? (repo + L"\\.git")
                                             : repo_git_dir(repo, data_root);
    MutationGitRequest req;
    req.work_tree = repo;
    req.git_dir = git_dir;
    req.index = git_dir + L"\\index";
    req.allow_detached_git_dir = !data_root.empty() && !layout_is_w(repo, data_root);
    req.allow_overlay_work_tree = true;
    req.native_index_io = true;
    {
        wchar_t fsm_env[16]{};
        const DWORD nf = GetEnvironmentVariableW(L"FASTGIT_FSMONITOR", fsm_env, 16);
        req.preserve_fsmonitor_extensions = !(nf > 0 && wcscmp(fsm_env, L"0") == 0);
    }
    if (!data_root.empty() && layout_is_z(data_root)) {
        req.binding.control_paths = {L".fastgit"};
    }
    MutationGitResult nat = apply_set_all_skip_worktree_native(req);
    if (nat.success()) return 0;
    SkipWorktreeManager swm(repo);
    return swm.set_all(err);
}

int fastgit_checkout_impl(const std::wstring &repo, const std::wstring &target,
                          bool force, const std::wstring &cli_data_dir,
                          bool *mutated_out, bool *rollback_ok_out,
                          std::string *err) {
    if (err) err->clear();
    if (mutated_out) *mutated_out = false;
    if (rollback_ok_out) *rollback_ok_out = true;

    // 1. 前置校验：布局完整 + 挂载中（拦截流程操作的是虚拟视图文件）
    FastgitState st;
    if (fastgit_repair(repo, &st, err, cli_data_dir) != 0)
        return -1;
    if (st != FastgitState::Mounted) {
        if (err) *err = "checkout 需要挂载态（请先 gitfs mount <repo>）";
        return -1;
    }
    // 挂载点 .git junction 透传 → git 直达数据根仓库（工作树 = 挂载点）
    GitCli cli(repo);

    // 2. target 校验（rev-parse --verify <ref>^{commit}）。
    //    DWIM（git checkout 自动建分支语义）：本地无 target 时试 origin/<target>
    std::wstring checkout_ref = target;
    bool dwim = false;   // 用 origin/<target> 并 `checkout -b <target>`
    std::string target_sha = cli.rev_parse_commit(target);
    if (target_sha.empty()) {
        std::wstring remote = L"origin/" + target;
        target_sha = cli.rev_parse_commit(remote);
        if (!target_sha.empty()) {
            dwim = true;
            checkout_ref = remote;
        } else {
            if (err) *err = "目标 " + wide_to_utf8(target) + " 不是有效 commit（rev-parse 失败）";
            return -1;
        }
    }
    std::string head_sha = cli.rev_parse_commit(L"HEAD");
    if (head_sha.empty()) {
        if (err) *err = "HEAD 不可解析";
        return -1;
    }
    if (head_sha == target_sha)
        return 0;   // 已在目标 commit——无变化，快速返回

    // 3. 变化集（HEAD → target 的相对路径，UTF-8）
    std::vector<std::string> changed;
    std::vector<std::string> target_changed_paths;
    bool used_tree_diff = false;
    const std::string diff_backend = env_or_default("FASTGIT_DIFF_BACKEND", "auto");
    if (diff_backend != "git") {
        auto store = GitObjectStore::open(repo);
        std::string head_tree, target_tree, derr;
        std::vector<TreeDiffEntry> diffs;
        std::vector<std::string> missing_blobs;
        if (store && store->is_loaded() &&
            store->commit_tree(head_sha, &head_tree) == 0 &&
            store->commit_tree(target_sha, &target_tree) == 0 &&
            store->diff_trees(head_tree, target_tree, &diffs, &derr, &missing_blobs) == 0) {
            if (!missing_blobs.empty()) {
                std::set<std::string> miss_set(missing_blobs.begin(), missing_blobs.end());
                std::vector<std::string> need_fetch;
                for (const auto &d : diffs) {
                    if (d.kind != TreeDiffKind::Deleted && !d.new_sha.empty() &&
                        miss_set.count(d.new_sha)) {
                        need_fetch.push_back(d.new_sha);
                    }
                }
                if (!need_fetch.empty()) {
                    std::sort(need_fetch.begin(), need_fetch.end());
                    need_fetch.erase(std::unique(need_fetch.begin(), need_fetch.end()),
                                     need_fetch.end());
                    store->fetch_lazy_batch(need_fetch);
                }
            }
            changed.reserve(diffs.size());
            target_changed_paths.reserve(diffs.size());
            for (const auto &d : diffs) {
                changed.push_back(d.path);
                if (d.kind != TreeDiffKind::Deleted && d.new_mode != 0160000u) {
                    target_changed_paths.push_back(d.path);
                }
            }
            used_tree_diff = true;
        } else if (diff_backend == "tree") {
            if (err) {
                *err = "diff_trees 变化集获取失败: " +
                       (derr.empty() ? std::string("store/commit 加载失败") : derr);
            }
            return -1;
        }
    }
    if (!used_tree_diff) {
        if (!cli.diff_name_only(L"HEAD", checkout_ref, &changed)) {
            if (err) *err = "diff 变化集获取失败";
            return -1;
        }
    }

    // 4. 水合修改检测：工作树脏文件（unstaged + staged）∪ 变化集交集。
    //    dirty 集合同时用于步骤 8 的 skip 位恢复（水合修改保持可见）
    std::vector<std::string> dirty;
    {
        std::set<std::string> dirtyset;
        std::vector<std::string> d1, d2;
        cli.diff_name_only_worktree(&d1);
        cli.diff_cached_name_only(&d2);
        dirtyset.insert(d1.begin(), d1.end());
        dirtyset.insert(d2.begin(), d2.end());
        dirty.assign(dirtyset.begin(), dirtyset.end());
        if (!force) {
            std::vector<std::string> conflicts;
            for (const auto &p : changed)
                if (dirtyset.count(p))
                    conflicts.push_back(p);
            if (!conflicts.empty()) {
                if (err) {
                    *err = "以下文件有未提交修改，将被覆盖（加 --force 丢弃后继续）:\n";
                    for (size_t i = 0; i < conflicts.size() && i < 10; i++)
                        *err += "  " + conflicts[i] + "\n";
                    if (conflicts.size() > 10)
                        *err += "  ...（共 " + std::to_string(conflicts.size()) + " 个）\n";
                }
                return -1;
            }
        }
    }

    // 4.5 遮蔽修改检测（FG-W3 D1）：工作树实体内容 ≠ index blob。
    //     skip 位让 git diff（步骤 4）对未清 skip 的用户写入短路，这里用
    //     内容哈希补齐；原生 `git checkout` 在同等状态下同样拒绝，禁止
    //     静默覆盖（删除变化集 + 清 skip 会抹掉 git 自己的 verify 依据）。
    if (!force) {
        std::vector<std::string> masked;
        std::string merr;
        if (scan_masked_modifications(repo, resolve_data_root(repo, cli_data_dir), changed,
                                      &masked, &merr) != 0) {
            if (err) *err = "遮蔽修改检测失败（fail-closed）: " + merr;
            return -1;
        }
        if (!masked.empty()) {
            if (err) {
                *err = "以下文件的修改被 skip-worktree 遮蔽（内容与 index 不一致），"
                       "checkout 将覆盖（加 --force 丢弃后继续）:\n";
                for (size_t i = 0; i < masked.size() && i < 10; i++)
                    *err += "  " + masked[i] + "\n";
                if (masked.size() > 10)
                    *err += "  ...（共 " + std::to_string(masked.size()) + " 个）\n";
            }
            return -1;
        }
    }

    if (mutated_out) *mutated_out = true;

    // 5. 删变化集虚拟文件（挂载点 → ProjFS tombstone；checkout 重写前
    //    必须先移除旧条目，否则与虚拟 stat 冲突）
    for (const auto &p : changed) {
        std::wstring full = repo + L"\\" + utf8_to_wide_rel(p);
        if (!DeleteFileW(full.c_str()))
            RemoveDirectoryW(full.c_str());   // 目录条目（diff 只列文件，防御）
    }

    // 6. 清变化集 skip（checkout 写入阶段 git 需管理这些文件）
    cli.update_index_skip_worktree(changed, false);

    // 7. 真实 checkout（文件已删 + skip 已清 → 通过 verify_uptodate 并写入）。
    //    DWIM：本地无 target 分支 → `checkout -b <target> origin/<target>`
    std::vector<std::wstring> co_args = dwim
        ? std::vector<std::wstring>{L"checkout", L"-b", target, checkout_ref, L"--"}
        : std::vector<std::wstring>{L"checkout", checkout_ref, L"--"};
    auto r = cli.run(co_args);
    if (r.exit_code != 0) {
        // 失败回滚：恢复变化集 skip + 重物化被预删文件（FG-W3 D2：只回滚
        // skip 会让变化集留在白障删除态，视图与 index 不一致）
        cli.update_index_skip_worktree(changed, true);
        std::string detail;
        if (restore_deleted_view_files(repo, changed, &detail) != 0) {
            if (rollback_ok_out) *rollback_ok_out = false;
            if (err) {
                *err = "git checkout 失败: " + r.err + "\n视图回滚失败（" + detail +
                       "）；请 `gitfs stop` 后重新挂载以恢复视图";
            }
            return -1;
        }
        if (err) *err = "git checkout 失败: " + r.err;
        return -1;
    }

    // 8. 重设 skip：优先 AS-1c 增量设位（仅对 target 变化集非删除路径 set_paths，
    //    保留未变路径已有 skip 与 dirty-changed 实体的 H 状态）；显式 full
    //    模式、增量失败或 git diff 回退时使用纯二进制全量 set_all + dirty 恢复。
    {
        SkipWorktreeManager swm(repo);
        std::string serr;
        const std::string reset_mode = env_or_default("FASTGIT_SKIP_RESET_MODE", "incremental");
        bool done = false;
        if (reset_mode != "full" && used_tree_diff) {
            if (target_changed_paths.empty() ||
                swm.set_paths(target_changed_paths, true, &serr) == 0) {
                done = true;
            }
        }
        if (!done) {
            if (set_all_skip_worktree_fast(repo, cli_data_dir, &serr) != 0) {
                if (rollback_ok_out) *rollback_ok_out = false;
                if (err) *err = "checkout 成功但 skip 重设失败: " + serr;
                return -1;
            }
            if (!dirty.empty()) {
                std::set<std::string> changed_set(changed.begin(), changed.end());
                std::vector<std::string> restore;
                for (const auto &d : dirty)
                    if (!changed_set.count(d))
                        restore.push_back(d);
                if (!restore.empty())
                    swm.set_paths(restore, false, &serr);
            }
        }
    }
    // M4-4 LFS：切分支后调 `git lfs pull`（仅 LFS 仓库）——拉新分支的
    // LFS blob + 物化到工作树。非 LFS 仓库 is_lfs_repo 返回 false，跳过。
    // 失败非阻塞（warn）：用户首次 cat LFS 文件会触发 smudge 链（若 filter
    // 装了）或看到指针（filter 未装），可手动 lfs pull 修复。
    if (is_lfs_repo(repo)) {
        std::string lfs_err;
        if (lfs_pull(repo, &lfs_err) != 0) {
            fprintf(stderr, "[fastgit] 警告：LFS pull 失败（不阻塞 checkout，"
                    "可手动 git lfs pull 修复）: %s\n", lfs_err.c_str());
        }
    }
    return 0;
}

} // namespace

int fastgit_checkout(const std::wstring &repo, const std::wstring &target,
                     bool force, std::string *err,
                     const std::wstring &cli_data_dir) {
    return fastgit_checkout_impl(repo, target, force, cli_data_dir, nullptr, nullptr, err);
}

int fastgit_checkout_supervised(const std::wstring &repo, const std::wstring &target,
                                bool force, const std::wstring &supervisor_pipe,
                                const std::wstring &cli_data_dir, std::string *err) {
    if (err) err->clear();
    if (repo.empty() || target.empty()) {
        if (err) *err = "受控 checkout 需要非空 <repo> 与 <target>";
        return -1;
    }

    const std::wstring pipe = supervisor_pipe.empty() ? std::wstring(kSupervisorProductionPipe) : supervisor_pipe;
    SupervisorRequest sreq{};
    sreq.op = static_cast<uint32_t>(SupervisorOp::Query);
    const size_t tlen = std::min(repo.size(), sizeof(sreq.target) / sizeof(wchar_t) - 1);
    if (tlen) std::wmemcpy(sreq.target, repo.data(), tlen);
    SupervisorResponse sresp{};
    std::string ipc_err;
    if (!supervisor_ipc_call(pipe, sreq, &sresp, 5000, &ipc_err)) {
        if (err) {
            std::string prefix = (ipc_err.find("Unavailable") == std::string::npos)
                                     ? ("Unavailable: " + ipc_err)
                                     : ipc_err;
            *err = prefix + "（production_admission=false，不回退到无门控旧入口）";
        }
        return -1;
    }
    if (!sresp.accepted || sresp.blocked != 0) {
        if (err) {
            *err = "独立监督者 G 拒绝受控 checkout（blocked=" + std::to_string(sresp.blocked) +
                   ", state=" + std::to_string(sresp.state) + ", detail=" +
                   safe_cstr(sresp.detail, sizeof(sresp.detail)) + "）";
        }
        return -1;
    }
    if (sresp.mounted == 0) {
        if (err) *err = "受控 checkout 拒绝：当前未处于受控挂载态（需先 gitfs mount --supervised）";
        return -1;
    }

    const std::wstring mounted_repo = safe_wcstr(sresp.mounted_repo, sizeof(sresp.mounted_repo) / sizeof(wchar_t));
    if (!same_normalized_path(repo, mounted_repo)) {
        if (err) {
            *err = "受控 checkout 拒绝：目标路径与当前受控挂载仓库不匹配（mounted=" +
                   wide_to_utf8(mounted_repo) + "）";
        }
        return -1;
    }

    CoordinationEndpoint ep;
    ep.pipe = safe_wcstr(sresp.endpoint_pipe, sizeof(sresp.endpoint_pipe) / sizeof(wchar_t));
    ep.owner.pid = sresp.host_pid;
    ep.owner.creation_time = sresp.host_creation;
    ep.repository = safe_cstr(sresp.endpoint_repo, sizeof(sresp.endpoint_repo));
    ep.generation = safe_cstr(sresp.endpoint_gen, sizeof(sresp.endpoint_gen));
    ep.content_generation = safe_cstr(sresp.endpoint_cgen, sizeof(sresp.endpoint_cgen));
    if (ep.pipe.empty() || ep.owner.pid == 0 || ep.owner.creation_time == 0 ||
        ep.repository.empty() || ep.generation.empty()) {
        if (err) *err = "受控 checkout 拒绝：监督者返回的宿主协调端点信息不完整";
        return -1;
    }

    {
        auto qmsg = coordination_begin_message(ep, "checkout-query");
        qmsg.action = CoordinationAction::Query;
        const auto qrep = coordination_exchange(ep, qmsg, 5000);
        if (!qrep.success() || qrep.content_generation.empty()) {
            if (err) {
                *err = "受控 checkout 拒绝：查询宿主协调端点失败 code=" +
                       std::to_string(static_cast<int>(qrep.code)) + " detail=" + qrep.detail;
            }
            return -1;
        }
        ep.content_generation = qrep.content_generation;
    }

    // 轻量只读预检：未变更（HEAD == target）或尚未挂载时在申领租约前快速返回
    {
        FastgitState st = FastgitState::NormalRepo;
        if (fastgit_repair(repo, &st, err, cli_data_dir) != 0)
            return -1;
        if (st != FastgitState::Mounted) {
            if (err) *err = "checkout 需要挂载态（请先 gitfs mount --supervised <repo>）";
            return -1;
        }
        GitCli cli(repo);
        std::string target_sha = cli.rev_parse_commit(target);
        if (target_sha.empty()) {
            target_sha = cli.rev_parse_commit(L"origin/" + target);
        }
        if (target_sha.empty()) {
            if (err) *err = "目标 " + wide_to_utf8(target) + " 不是有效 commit（rev-parse 失败）";
            return -1;
        }
        const std::string head_sha = cli.rev_parse_commit(L"HEAD");
        if (!head_sha.empty() && head_sha == target_sha) {
            return 0;
        }
    }

    const std::string op_id = supervisor_generate_request_id("cli-checkout");
    auto bmsg = coordination_begin_message(ep, op_id);
    bmsg.action = CoordinationAction::Begin;
    bmsg.allow_generation_change = true;
    const auto brep = coordination_exchange(ep, bmsg, 30000);
    if (!brep.success() || brep.lease.empty() || brep.epoch == 0) {
        if (err) {
            *err = "受控 checkout 拒绝：申请代际迁移协调租约失败 code=" +
                   std::to_string(static_cast<int>(brep.code)) + " detail=" + brep.detail;
        }
        return -1;
    }

    bool mutated = false;
    bool rollback_ok = true;
    const int rc = fastgit_checkout_impl(repo, target, force, cli_data_dir, &mutated, &rollback_ok, err);

    const bool clean_finish = (rc == 0) || !mutated || rollback_ok;
    auto emsg = coordination_begin_message(ep, op_id);
    emsg.action = clean_finish ? CoordinationAction::End : CoordinationAction::Fail;
    emsg.epoch = brep.epoch;
    emsg.lease = brep.lease;
    emsg.writers_closed = true;
    emsg.allow_generation_change = true;
    const auto erep = coordination_exchange(ep, emsg, 30000);

    if (!clean_finish)
        return -1;
    if (!erep.success()) {
        if (rc == 0 && err) {
            *err = "checkout 已执行但协调租约提交/刷新代际失败 code=" +
                   std::to_string(static_cast<int>(erep.code)) + " detail=" + erep.detail;
        }
        return -1;
    }
    return rc;
}

} // namespace gitfs
