/**
 * @file lfs.cpp
 *
 * lfs.h 实现。所有 lfs 子命令通过 GitCli::run_with_env 注入
 * FASTGIT_HOOK_BYPASS=1 放行 pre-command hook 拦截（数据根内调 git lfs
 * 会被 hook 拒，详见 lifecycle.cpp HookBypassScope 注释）。
 */

#include "lfs.h"
#include "git_cli.h"
#include <cstdio>
#include <vector>
#include <windows.h>

namespace gitfs {

namespace {

/// 把 LFS 子命令包装为 BYPASS env 的 GitCli 调用
int run_lfs(const std::wstring &repo, const std::vector<std::wstring> &args,
            std::string *err, int timeout_ms = 120000) {
    GitCli cli(repo);
    auto r = cli.run_with_env(args, {"FASTGIT_HOOK_BYPASS=1"}, nullptr, timeout_ms);
    if (r.exit_code != 0) {
        if (err) {
            std::string msg = r.err;
            if (msg.empty()) msg = r.out;
            if (msg.size() > 600) msg.resize(600);
            *err = "git lfs " + std::to_string(r.exit_code) + ": " + msg;
        }
        return -1;
    }
    return 0;
}

/// 取 HEAD 树 .gitattributes 内容（`git show HEAD:.gitattributes`）——
/// LFS 仓库必有 `*.bin filter=lfs diff=lfs merge=lfs -text` 之类行
/// 必须用 run_with_env(BYPASS)：is_lfs_repo 在数据根内被调用，pre-command
/// hook 拒 git show（exit_code=1），不传 BYPASS 永远返回空 → 误判非 LFS。
std::string head_gitattributes(const std::wstring &repo) {
    GitCli cli(repo);
    auto r = cli.run_with_env({L"show", L"HEAD:.gitattributes"},
                              {"FASTGIT_HOOK_BYPASS=1"});
    if (r.exit_code != 0) return {};
    return r.out;
}

bool has_lfs_filter_line(const std::string &attrs) {
    // 匹配 `filter=lfs`（空格或行尾包围，区分大小写——LFS 规范要求小写）
    if (attrs.empty()) return false;
    const std::string needle = "filter=lfs";
    size_t pos = 0;
    while ((pos = attrs.find(needle, pos)) != std::string::npos) {
        // 前置：行首 / 空白
        bool left_ok = (pos == 0) ||
                       attrs[pos - 1] == ' ' || attrs[pos - 1] == '\t';
        // 后置：空白 / 行尾
        size_t end = pos + needle.size();
        bool right_ok = (end >= attrs.size()) ||
                        attrs[end] == ' ' || attrs[end] == '\t' ||
                        attrs[end] == '\r' || attrs[end] == '\n';
        if (left_ok && right_ok) return true;
        pos = end;
    }
    return false;
}

} // namespace

bool is_lfs_repo(const std::wstring &repo) {
    // 双重检测：HEAD 树 .gitattributes 含 filter=lfs 行 OR .git/lfs/ 已存在
    // （partial clone 场景下 .gitattributes 可能在 working tree 但 HEAD 树可能
    //  已包含，二者任一命中即判 LFS）
    std::string attrs = head_gitattributes(repo);
    if (has_lfs_filter_line(attrs)) return true;
    // .git/lfs/ 目录存在 = lfs 已 fetch 过一次（lfs install / fetch 副作用）
    std::wstring dot_git_lfs = repo + L"\\.git\\lfs";
    if (GetFileAttributesW(dot_git_lfs.c_str()) != INVALID_FILE_ATTRIBUTES)
        return true;
    return false;
}

int lfs_install_local(const std::wstring &repo, std::string *err) {
    if (err) err->clear();
    // 装 filter（[filter "lfs"] 段）+ 4 hooks（post-checkout / post-commit /
    // post-merge / pre-push）到 .git/config 和 .git/hooks/。BYPASS 让数据根
    // 内 git lfs 不被 pre-command hook 拒。
    //
    // --force：M4-4 实测发现 git lfs install --local 在 .git/lfs/ 已存在
    // 时会跳过 filter 段写入（仅更新 hooks），导致 fastgit_enable 阶段（首次
    // LFS 检测触发）写不出 filter 段——smudge 链路不通，文件 smudge 不触发。
    // --force 强制重写 filter 段 + hooks（idempotent）。LFS repo 第一次
    // 装 .git/lfs/ 不存在时 --force 无副作用。
    return run_lfs(repo, {L"lfs", L"install", L"--local", L"--force"}, err);
}

int lfs_fetch(const std::wstring &repo, bool full, std::string *err) {
    if (err) err->clear();
    if (!full) return 0;   // 按需 lazy：clone partial 模式不预 fetch
    return run_lfs(repo, {L"lfs", L"fetch", L"--all"}, err, 600000);  // 10min
}

bool lfs_filter_installed(const std::wstring &repo, std::string *err) {
    // `git config --get filter.lfs.smudge` 命中 = filter 已装（仓库级或
    // 全局级都算）。BYPASS：数据根内 git 会被 pre-command hook 拒。
    GitCli cli(repo);
    auto r = cli.run_with_env({L"config", L"--get", L"filter.lfs.smudge"},
                              {"FASTGIT_HOOK_BYPASS=1"});
    std::string value = r.out;
    while (!value.empty() &&
           (value.back() == '\r' || value.back() == '\n' || value.back() == ' '))
        value.pop_back();
    if (r.exit_code != 0 || value.empty()) {
        if (err) {
            *err = "仓库未安装 LFS filter（config 里没有 filter.lfs.smudge；"
                   "需 git lfs install --local）";
        }
        return false;
    }
    return true;
}

int lfs_checkout(const std::wstring &repo, std::string *err) {
    if (err) err->clear();
    // 未装 filter 时 `git lfs checkout` 会 exit 0 但什么也不做（只打印
    // "Git LFS is not installed"）——必须自己判，否则物化失败无声无息。
    if (!lfs_filter_installed(repo, err)) return -1;
    // 写已 fetch 的对象到工作树；不下载。restore 阶段用：把已存在的
    // LFS blob 物化到工作树（stop 后传统 git 直接拿真 LFS 内容）。
    return run_lfs(repo, {L"lfs", L"checkout"}, err, 300000);  // 5min
}

int lfs_pull(const std::wstring &repo, std::string *err) {
    if (err) err->clear();
    // 同 lfs_checkout：未装 filter 时 pull 的 checkout 段是静默 no-op。
    if (!lfs_filter_installed(repo, err)) return -1;
    // fetch + checkout 组合；切分支后调。30min 超时（首次拉大量 LFS）
    return run_lfs(repo, {L"lfs", L"pull"}, err, 1800000);
}

} // namespace gitfs
