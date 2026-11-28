// SL-4.12：独立普通index事务；尚未接consumer、旧调用者或挂载。
#pragma once
#include "git_process.h"
#include "view_mutation_plan.h"
#ifdef FASTGIT_MUTATION_GIT_TESTING
#include <functional>
#endif

namespace gitfs {
enum class IndexPublication { NotPublished, NoChange, Published };
enum class MutationGitError {
    None, Binding, Config, Lock, Read, IndexFormat, Process, Plan,
    Postcondition, Generation, Write, Publish, Internal
};
struct MutationGitArtifact {
    std::wstring path;
    std::string identity, final_state;
    bool owned = false;
    std::string final_identity; // 原始获得身份与最终身份分别保留；Git可替换scratch。
};
struct MutationGitCommand {
    std::string phase;
    ProcessRequest request;
    ProcessResult result;
};
#ifdef FASTGIT_MUTATION_GIT_TESTING
enum class MutationGitTestPoint { BeforeCommand, AfterUpdate, BeforePublish, AfterPublish, BeforeCleanup };
using MutationGitTestHook = std::function<void(MutationGitTestPoint, const std::string &,
    const std::wstring &, ProcessRequest *)>;
#endif
struct MutationGitRequest {
    std::wstring executable, git_dir, work_tree, index;
    MutationPlanBinding binding;
    std::vector<ViewMutation> events;
    uint32_t timeout_ms = 10000; // 每条命令的工作期限；非整笔事务硬实时期限。
    bool allow_detached_git_dir = false; // 仅由 FastGit X/Z 受控挂载显式开启，允许独立非重解析 <data_root>/.git
    bool allow_overlay_work_tree = false; // 仅由 Dokan/WinFsp 受控挂载显式开启，允许叶目录为核内卷挂载点
    bool native_index_io = false; // FG-N1 1A：纯 C++ 二进制读写标准 DIRC v2/v3，不拉起外部 git.exe
    bool seed_fsmonitor_extensions = false; // FG-N4.2c：convert 全量 set_all 时写入初始 UNTR + FSMN("fg:seed:0")
    bool preserve_fsmonitor_extensions = false; // FG-N4.2c：PL-5 清位时保留 UNTR 并更新 FSMN 脏位图
#ifdef FASTGIT_MUTATION_GIT_TESTING
    MutationGitTestHook test_hook; // 只在命名测试目标编译，生产接线不含故障缝隙。
#endif
};
struct MutationGitResult {
    IndexPublication publication = IndexPublication::NotPublished;
    MutationGitError error = MutationGitError::None;
    uint32_t system_error = 0, cleanup_error = 0;
    std::string detail;
    std::string stage_snapshot; // FG-N1 1A：直接由 DIRC 条目生成的规范 stage-z 快照
    bool cleanup_complete = false, writers_closed = true;
    MutationPlanResult plan;
    std::vector<ViewMutation> events; // 失败不吞原事件；消费提交由未来owner负责。
    std::vector<MutationGitCommand> commands;
    std::vector<MutationGitArtifact> artifacts;
    bool success() const {
        return publication != IndexPublication::NotPublished && error == MutationGitError::None && cleanup_complete;
    }
};

// 仅普通独立SHA-1仓库、已存在DIRC v2/v3；配置/标志/扩展支持域见结果文档。
// 一次调用取得真实index.lock，scratch执行/验证并同目录发布。所有scratch保留诊断，
// 仅回收身份核对后的自有真实lock；不会协调绕过Git锁的写入或承诺断电持久性。
MutationGitResult apply_view_mutations_git(const MutationGitRequest &request);
// FG-N1 1A：纯 C++ 二进制将所有 stage-0 常规条目（100644/100755/120000）置入 CE_SKIP_WORKTREE。
MutationGitResult apply_set_all_skip_worktree_native(const MutationGitRequest &request);

struct NativeTreeIndexEntry {
    std::string path;          // POSIX 相对路径（UTF-8，不含前导斜杠）
    std::string mode;          // "100644" / "100755" / "120000" / "160000"
    std::string oid;           // 40-char 小写十六进制 SHA-1
    bool skip_worktree = true; // 常规条目是否置入 CE_SKIP_WORKTREE
};

// FG-N5.2：纯 C++ 从 tree 条目列表直接生成 DIRC v3 全 CE_SKIP_WORKTREE .git/index（零 checkout）。
MutationGitResult write_skip_index_from_tree_native(
    const std::wstring &git_dir,
    const std::wstring &work_tree,
    const std::vector<NativeTreeIndexEntry> &entries,
    bool seed_fsmonitor = false);
} // namespace gitfs
