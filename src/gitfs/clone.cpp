/**
 * @file clone.cpp
 *
 * fastgit clone 实现（M3-4 + M4-1）。三步：clone [--filter] --no-checkout
 * → read-tree HEAD → fastgit_enable。clone 与 read-tree 都走系统 git
 * （GitCli），语义零改写。
 */

#include "clone.h"
#include "git_cli.h"
#include "lifecycle.h"
#include "lfs.h"
#include <windows.h>

namespace gitfs {

int fastgit_clone(const std::wstring &url, const std::wstring &dir, bool full,
                  std::string *err, const std::wstring &data_dir) {
    err->clear();
    // 1. git clone [--filter=blob:none] --no-checkout
    //    （目标已存在且非空 → git 自己报错）
    GitCli cli(L"");   // clone 前仓库不存在，不带 -C
    std::vector<std::wstring> args = {L"clone"};
    if (!full)
        args.push_back(L"--filter=blob:none");   // M4-1：默认 partial
    args.push_back(L"--no-checkout");
    args.push_back(url);
    args.push_back(dir);
    auto r = cli.run(args);
    if (r.exit_code != 0) {
        *err = "git clone 失败: " + r.err;
        return -1;
    }
    // 2. read-tree HEAD：clone --no-checkout 后 index 为空，
    //    skip-worktree 全量设置（enable）需要 index 有 HEAD 树条目
    GitCli cli2(dir);
    auto r2 = cli2.run({L"read-tree", L"HEAD"});
    if (r2.exit_code != 0) {
        *err = "read-tree HEAD 失败: " + r2.err;
        return -1;
    }
    // 3. enable：工作树为空（--no-checkout 零物化）→ 无用户文件，
    //    纯布局转换（rename → 数据根）+ skip 全设
    EnableResult res;
    if (fastgit_enable(dir, &res, err, data_dir) != 0)
        return -1;
    // M4-4 LFS（2026-10-19 FG-W3 D3-a/D3-b 修复）：
    //   - 检测与 install 必须在**数据根**上做——enable 末尾 .git 已移入
    //     data_root/.git，repo/.git 不存在（§9.8 实证坑 3：is_lfs_repo
    //     必须传 data_root）。
    //   - clone 走 fastgit_enable（不是 fastgit_convert）→ LFS install
    //     不在其中，必须这里显式装；否则 smudge 不触发、`git lfs pull`
    //     静默 no-op，视图全程停在指针（D3-b）。
    //   - 预取（仅 full 模式）对数据根执行；**不做** pre-mount 物化：
    //     挂载点此时是空目录，物化无语义，且 `git -C <挂载点> lfs ...`
    //     会因无 .git 命中外层仓库。物化交给挂载后的 checkout / smudge。
    std::wstring data_root = res.data_root.empty() ? resolve_data_root(dir, data_dir) : res.data_root;
    std::wstring lfs_dir = git_op_dir(dir, data_root);   // 真实 .git 所在目录
    if (is_lfs_repo(lfs_dir)) {
        std::string lfs_err;
        if (lfs_install_local(lfs_dir, &lfs_err) != 0) {
            fprintf(stderr, "[fastgit] 警告：LFS filter 装失败（不影响 clone "
                    "主流程，可手动 git lfs install --local 修复）: %s\n",
                    lfs_err.c_str());
        } else if (full) {
            if (lfs_fetch(lfs_dir, /*full=*/true, &lfs_err) != 0) {
                fprintf(stderr, "[fastgit] 警告：LFS fetch 失败（不阻塞 clone，"
                        "可手动 git lfs fetch --all 修复）: %s\n",
                        lfs_err.c_str());
            }
        }
    }
    return 0;
}

} // namespace gitfs
