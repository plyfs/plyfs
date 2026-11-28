/**
 * @file fastgit_linux.h
 *
 * FA12 LNX-5：Linux FastGit 生命周期（convert / mount / status / checkout / unmount / repair / restore）。
 *
 * 数据布局（对齐产品合同）：
 *   <repo>/              FUSE3 挂载点（convert 后为空目录；挂载期间提供 GitLowerSource + cow 视图）
 *   <repo>.fastgit/
 *     ├── .git/          原仓库 .git 移入（挂载期间通过虚拟 /.git gitfile 直达）
 *     ├── cow/           未提交修改 / 未跟踪 / .wh / .wh..opq
 *     ├── snapshots/     Overlay 快照目录
 *     └── meta/          0700 目录：state.json / mounted.json / ready / control.sock / mount.log
 */

#pragma once

#include "../readonly_lower.h"

#include <string>
#include <vector>

namespace plyfs_fuse::fastgit {

enum class FastgitRepoState {
    NormalRepo = 0,
    Enabled = 1,
    Mounted = 2,
    MountedStale = 3,
    Partial = 4,
};

const char *repo_state_name(FastgitRepoState s) noexcept;

struct StatusInfo {
    FastgitRepoState state = FastgitRepoState::Partial;
    std::string repo_path;
    std::string data_root;
    pid_t worker_pid = -1;
    std::string head_commit;
    std::string detail;
};

struct ConvertSummary {
    std::string repo_path;
    std::string data_root;
    int removed_clean_files = 0;
    int moved_cow_files = 0;
    int whiteout_files = 0;
};

struct MountOptions {
    std::string overlay_bin;
    std::string data_dir;
    SymlinkPolicy symlink_policy = SymlinkPolicy::RejectEscape;
};

struct SandboxCreateOptions {
    std::string ref = "HEAD";
    std::string branch;
    std::string data_dir;
    bool mount_after_create = false;
    MountOptions mount_options{};
};

struct SandboxInfo {
    std::string sandbox_path;
    std::string data_root;
    std::string base_repo;
    std::string base_commit;
    std::string head_commit;
    std::string branch;
    bool mounted = false;
    std::vector<std::string> snapshots;
};

std::string data_root_for(const std::string &repo_path);
std::string resolve_data_root(const std::string &canon_repo,
                              const std::string &explicit_data_dir = "");

int inspect_status(const std::string &repo_path,
                   StatusInfo *out,
                   std::string *err_out = nullptr,
                   const std::string &explicit_data_dir = "");

int convert_repo(const std::string &repo_path,
                 ConvertSummary *out = nullptr,
                 std::string *err_out = nullptr,
                 const std::string &explicit_data_dir = "");

int mount_repo(const std::string &repo_path,
               const MountOptions &opts = {},
               std::string *err_out = nullptr);

int checkout_repo(const std::string &repo_path,
                  const std::string &target,
                  bool force,
                  int *git_exit_code_out = nullptr,
                  std::string *err_out = nullptr,
                  const std::string &explicit_data_dir = "");

int unmount_repo(const std::string &repo_path,
                 std::string *err_out = nullptr,
                 const std::string &explicit_data_dir = "");

int repair_repo(const std::string &repo_path,
                StatusInfo *out = nullptr,
                std::string *err_out = nullptr,
                const std::string &explicit_data_dir = "");

int restore_repo(const std::string &repo_path,
                 std::string *err_out = nullptr,
                 const std::string &explicit_data_dir = "");

int sandbox_create(const std::string &sandbox_path,
                   const std::string &base_repo,
                   const SandboxCreateOptions &opts = {},
                   SandboxInfo *out = nullptr,
                   std::string *err_out = nullptr);

int sandbox_fork(const std::string &new_sandbox,
                 const std::string &src_sandbox,
                 const SandboxCreateOptions &opts = {},
                 SandboxInfo *out = nullptr,
                 std::string *err_out = nullptr,
                 const std::string &src_data_dir = "");

int sandbox_snapshot(const std::string &sandbox_path,
                     const std::string &snap_name,
                     const std::string &explicit_data_dir = "",
                     std::string *err_out = nullptr);

int sandbox_reset(const std::string &sandbox_path,
                  const std::string &reset_to,
                  bool reset_base,
                  const std::string &explicit_data_dir = "",
                  std::string *err_out = nullptr);

int sandbox_list(const std::string &query_dir,
                 std::vector<SandboxInfo> *items_out,
                 std::string *err_out = nullptr);

int sandbox_destroy(const std::string &sandbox_path,
                    bool force = false,
                    const std::string &explicit_data_dir = "",
                    std::string *err_out = nullptr);

} // namespace plyfs_fuse::fastgit
