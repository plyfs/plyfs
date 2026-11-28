/**
 * @file git_cli.h
 *
 * GitCli — git plumbing 组合层（fast-git wrapper 的"手"，MIT）。
 *
 * M1 核心机制（docs/FastGit.md §5.3-5.5）：不拦截 git 命令的每一个
 * 文件 I/O，而是组合 plumbing（read-tree / ls-files / update-index / rev-parse /
 * update-ref）操纵 index 的 skip-worktree 位，触发 git 内置短路。
 * 本类封装"调系统 git + 捕获输出"的公共部分，命令语义组合在调用方实现。
 *
 * SL-4.16：使用私有环境、显式EOF与普通Job收束；不改变调用者的Git命令语义。
 */

#pragma once
#include "git_process.h"
#include <cstdint>
#include <string>
#include <vector>

namespace gitfs {

/// git 进程运行结果
struct GitRunResult {
    int exit_code = -1;         // 只有完整执行才映射原码；不完整保持-1。
    bool timed_out = false;
    std::string out;            // stdout 原始字节（UTF-8，不裁剪）
    std::string err;            // stderr 原始字节
    std::wstring command_line;  // 诊断用完整命令行
    std::string execution_detail; // 适配/执行诊断独立于两路子进程原始字节。
    ProcessResult process;     // 启动/IO/Job/收束及原始退出码，非零Git退出不等于传输失败。
    bool complete() const { return process.complete(); }
    bool success() const { return process.success(); }
};

struct GitCliOptions {
    std::wstring executable; // 空值探测Git；非空必须绝对路径，不经PATH或shell。
    std::wstring cwd; // 空值在每次请求构造时捕获当前目录；不把-C目录误作cwd。
    std::vector<ProcessEnvironmentEdit> environment;
    size_t output_limit = 64u * 1024u * 1024u; // 各输出流上限；不完整不得成功。
};

/// git 命令执行器（自动前缀 git.exe + `-C <repo_dir>`）
class GitCli {
public:
    /// 探测系统 git：GIT_EXE 环境变量 > 常见安装路径（ms-git / git-for-windows）
    static std::wstring find_git();

    /// @param repo_dir 仓库根（工作树根 或 .git 目录）。为空 = 不传 -C。
    explicit GitCli(const std::wstring &repo_dir);
    GitCli(const std::wstring &repo_dir, GitCliOptions options);

    /// 运行 git（args 不含 "git"；自动 `git -C repo_dir ...`）。
    /// @param stdin_text 输入原字节；nullptr / 空串均最终交付EOF，不继承终端。
    /// @param timeout_ms 覆盖普通Job后代和IO；超时收束后返回timed_out。
    /// @return 结构体；exit_code 语义见 GitRunResult
    GitRunResult run(const std::vector<std::wstring> &args,
                     const std::string *stdin_text = nullptr,
                     uint32_t timeout_ms = 60000) const;

    /// 运行 git，环境变量追加（M4-4 LFS 用：FASTGIT_HOOK_BYPASS=1 放行
    /// 数据根 pre-command hook 拦截）。KEY=VALUE严格按UTF-8适配到私有block；
    /// 空值保留，坏输入/大小写重复键拒绝；不改父环境。删除使用typed接口。
    GitRunResult run_with_env(const std::vector<std::wstring> &args,
                              const std::vector<std::string> &env,
                              const std::string *stdin_text = nullptr,
                              uint32_t timeout_ms = 60000) const;

    /// 实例策略与本次编辑合并后仍不允许重复键；nullopt删除，空值保留。
    GitRunResult run_with_environment(const std::vector<std::wstring> &args,
                              const std::vector<ProcessEnvironmentEdit> &environment,
                              const std::string *stdin_text = nullptr,
                              uint32_t timeout_ms = 60000) const;

    // ---- 常用 plumbing 便捷封装（组合语义见调用方 / 测试） ----

    /// ls-files -s 输出解析结果
    struct IndexEntry {
        std::string mode;   // "100644" ...
        std::string sha;    // 40-hex
        int stage = 0;
        std::string path;   // UTF-8，相对仓库根
    };

    /// `git rev-parse --verify <ref>^{commit}` → commit SHA（失败返回空串）
    std::string rev_parse_commit(const std::wstring &ref) const;

    /// `git ls-files -s` → 全部 index 条目（成功且非空返回 true）
    bool ls_files(std::vector<IndexEntry> *out) const;

    /// 批量设置/清除 skip-worktree 位（`update-index --skip-worktree -z --stdin`）。
    /// paths = 相对路径（UTF-8，NUL 分隔写入 stdin）。
    /// @param set true = --skip-worktree（虚拟化）；false = --no-skip-worktree
    bool update_index_skip_worktree(const std::vector<std::string> &paths,
                                    bool set) const;

    /// `git status --porcelain -z` → 原始输出（NUL 分隔，路径不转义）
    bool status_porcelain_z(std::string *out) const;

    /// `git diff --name-only -z --no-renames <from> <to>` → 相对路径列表
    /// （NUL 分隔，原始字节无引号转义；M3-3 checkout 变化集用）。
    /// 禁用改名检测：改名替换的旧名必须留在集合内（FG-W3 D2）。
    bool diff_name_only(const std::wstring &from, const std::wstring &to,
                        std::vector<std::string> *out) const;

    /// `git diff --name-only -z`（工作树 vs index，unstaged 修改）
    bool diff_name_only_worktree(std::vector<std::string> *out) const;

    /// `git diff --cached --name-only -z`（index vs HEAD，staged 修改）
    bool diff_cached_name_only(std::vector<std::string> *out) const;

    /// `git config <key>` → 值（未设置返回空串）
    std::string config_get(const std::wstring &key) const;

private:
    std::wstring repo_dir_;
    std::wstring git_exe_;
    GitCliOptions options_;
};

} // namespace gitfs
