/**
 * @file merge.cpp
 *
 * fastgit merge 拦截实现（M4-2，MIT）。策略与背景见 merge.h。
 *
 * 水合清单解析（实测格式，git 2.5x ort 策略）：
 *   error: Your local changes to the following files would be overwritten by merge:
 *   	b.txt
 *   	d.txt
 *   Please commit your changes or stash them before you merge.
 * 收集 "would be overwritten by merge:" 之后的所有 tab 缩进行。
 */

#include "merge.h"
#include "git_cli.h"
#include "lifecycle.h"
#include "skip_worktree.h"
#include "view_mutation_git.h"
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace gitfs {

namespace {

/// 从 merge 失败 stderr 解析"将被覆盖"文件清单（一次报全，实测）。
/// @return false 非此错误类（无清单可提取）
bool parse_overwritten_files(const std::string &stderr_text,
                             std::vector<std::string> *files) {
    files->clear();
    const char *marker = "would be overwritten by merge:";
    size_t pos = stderr_text.find(marker);
    if (pos == std::string::npos)
        return false;
    pos += strlen(marker);
    // 逐行收集 tab 缩进的文件路径（UTF-8 原始字节）
    while (pos < stderr_text.size()) {
        size_t eol = stderr_text.find('\n', pos);
        if (eol == std::string::npos) eol = stderr_text.size();
        std::string line = stderr_text.substr(pos, eol - pos);
        pos = eol + 1;
        if (line.empty() || line[0] != '\t') {
            if (line.empty()) continue;
            break;   // 非缩进行（"Please commit..."）→ 清单结束
        }
        std::string p = line.substr(1);
        while (!p.empty() && (p.back() == '\r' || p.back() == ' '))
            p.pop_back();
        if (!p.empty()) files->push_back(p);
    }
    return !files->empty();
}

/// 去重（同文件可能多轮水合）→ 按 git pathspec 无需转义（update-index/
/// checkout-index 直接吃路径）
void dedup(std::vector<std::string> *v) {
    std::sort(v->begin(), v->end());
    v->erase(std::unique(v->begin(), v->end()), v->end());
}

} // namespace

int fastgit_merge(const std::wstring &repo,
                  const std::vector<std::wstring> &args, std::string *err) {
    err->clear();
    // 1. 前置校验：挂载态（拦截流程操作的是虚拟视图文件）
    FastgitState st;
    if (fastgit_repair(repo, &st, err) != 0)
        return -1;
    if (st != FastgitState::Mounted) {
        *err = "merge 需要挂载态（请先 gitfs mount <repo>）";
        return -1;
    }
    GitCli cli(repo);

    // --abort 特判：透传（恢复 pre-merge index，skip 位原状；set_all 会
    // 误伤用户 merge 前的水合修改）
    for (const auto &a : args)
        if (a == L"--abort") {
            std::vector<std::wstring> m = {L"merge"};
            m.insert(m.end(), args.begin(), args.end());
            auto r = cli.run(m);
            if (r.exit_code != 0)
                *err = "git merge --abort 失败: " + r.err;
            return r.exit_code == 0 ? 0 : -1;
        }

    // 2. 迭代水合重试（上限防死循环；正常一轮收敛）
    std::vector<std::string> hydrated;   // 本次拦截水合过的文件（诊断）
    const int kMaxRounds = 8;
    for (int round = 0; round < kMaxRounds; round++) {
        std::vector<std::wstring> m = {L"merge"};
        m.insert(m.end(), args.begin(), args.end());
        auto r = cli.run(m);

        if (r.exit_code == 0) {
            // 3. 成功：全树 skip 重设（虚拟化开关复位）。水合实体文件仍留在
            //    工作树（内容=merge 结果=HEAD，skip=1 对 git 不可见）——
            //    M4-3 实证：ProjFS 不支持实体→占位转换（无官方 API；删除会
            //    产生 tombstone 遮蔽视图且 PrjWritePlaceholderInfo 不移除
            //    tombstone；对已存在文件占位返回 S_OK 但静默无效），故水合
            //    实体保留（空间代价 = 水合文件大小，属 merge 语义必需）。
            std::wstring data_root = resolve_data_root(repo);
            std::wstring git_dir = data_root.empty() ? (repo + L"\\.git")
                                                     : repo_git_dir(repo, data_root);
            MutationGitRequest req;
            req.work_tree = repo;
            req.git_dir = git_dir;
            req.index = git_dir + L"\\index";
            req.allow_detached_git_dir = !data_root.empty() && !layout_is_w(repo, data_root);
            req.allow_overlay_work_tree = true;
            req.native_index_io = true;
            if (!data_root.empty() && layout_is_z(data_root)) {
                req.binding.control_paths = {L".fastgit"};
            }
            MutationGitResult nat = apply_set_all_skip_worktree_native(req);
            std::string serr;
            int rc = 0;
            if (!nat.success()) {
                SkipWorktreeManager swm(repo);
                rc = swm.set_all(&serr);
            }
            if (!hydrated.empty()) {
                fprintf(stdout, "[fastgit] merge 水合 %zu 个文件后成功，skip 已重设\n",
                        hydrated.size());
                fprintf(stdout,
                        "[fastgit] 提示: %zu 个文件保持实体（ProjFS 不支持实体→占位回收，"
                        "M4-3 实测；如需释放空间可 gitfs stop 后重挂）\n",
                        hydrated.size());
            }
            if (rc != 0) {
                *err = "merge 成功但 skip 重设失败: " + serr;
                return -1;
            }
            return 0;
        }

        // 失败：解析"将被覆盖"清单 → 水合重试；其他错误（冲突等）如实上报
        std::vector<std::string> files;
        if (!parse_overwritten_files(r.err, &files)) {
            // 冲突/其他消息多在 stdout（"CONFLICT (content)..." 实测走
            // stdout，stderr 只有 "error:" 前缀类）；stdout 为空再退回 stderr
            std::string detail = r.out;
            if (detail.empty()) detail = r.err;
            if (detail.size() > 800) detail.resize(800);
            *err = "git merge 失败: " + detail;
            return -1;
        }
        dedup(&files);
        // 水合重试前的遮蔽修改检测（FG-W3 D1 同族）：重试会清 skip +
        // checkout-index -f 强制以 index 版本覆盖实体文件；对"内容确实
        // 不同"的未提交修改必须 fail-closed（原生 git merge 同样拒绝），
        // 只对 stat 不可靠的虚拟占位符放行重试。
        {
            std::vector<std::string> masked;
            std::string merr;
            if (scan_masked_modifications(repo, resolve_data_root(repo), files,
                                          &masked, &merr) != 0) {
                *err = "遮蔽修改检测失败（fail-closed）: " + merr;
                return -1;
            }
            if (!masked.empty()) {
                *err = "以下文件的修改被 skip-worktree 遮蔽（内容与 index 不一致），"
                       "merge 将覆盖；请先提交/暂存或清理这些修改:\n";
                for (size_t i = 0; i < masked.size() && i < 10; i++)
                    *err += "  " + masked[i] + "\n";
                if (masked.size() > 10)
                    *err += "  ...（共 " + std::to_string(masked.size()) + " 个）\n";
                return -1;
            }
        }
        hydrated.insert(hydrated.end(), files.begin(), files.end());
        // 清 skip + 实体化（内容=index blob）+ stat 对齐
        if (!cli.update_index_skip_worktree(files, false)) {
            *err = "水合失败（update-index 清 skip 失败）";
            return -1;
        }
        {
            std::string stdin_text;
            for (const auto &p : files) {
                stdin_text += p;
                stdin_text.push_back('\0');
            }
            auto cr = cli.run({L"checkout-index", L"-f", L"-z", L"--stdin"},
                              &stdin_text);
            if (cr.exit_code != 0) {
                *err = "水合失败（checkout-index 实体化失败）: " + cr.err;
                return -1;
            }
        }
        auto rr = cli.run({L"update-index", L"--refresh"});
        if (rr.exit_code != 0) {
            // refresh 失败（如文件被并发修改）不阻塞重试——merge 会再报
            // 清单，下一轮处理；记录诊断
            fprintf(stderr, "[fastgit] update-index --refresh: %s\n",
                    rr.err.c_str());
        }
    }

    *err = "merge 水合迭代未收敛（超过 " + std::to_string(kMaxRounds) +
           " 轮仍有文件被拒）";
    return -1;
}

} // namespace gitfs
