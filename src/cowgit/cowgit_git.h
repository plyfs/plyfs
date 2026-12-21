/**
 * @file cowgit_git.h
 *
 * Portable Git CLI invocation, dual-base repository detection (Native Git vs
 * `.cowgit` managed repo), lightweight isolated `.git` initialization using
 * `objects/info/alternates` + `gc.auto=0`, and worktree/promote helpers.
 */

#pragma once

#include "cowgit_store.h"

#include <filesystem>
#include <string>
#include <vector>

namespace cowgit {

namespace fs = std::filesystem;

struct ProcessResult {
    int exit_code = -1;
    bool timed_out = false;
    std::string stdout_str;
    std::string stderr_str;
};

/// Run a subprocess without shell interpolation and capture stdout/stderr.
/// When `timeout_ms > 0`, terminates the process group/tree after `timeout_ms`
/// milliseconds and sets `timed_out = true`, `exit_code = 124`.
ProcessResult run_process(const std::vector<std::string> &argv,
                          const fs::path &cwd = {},
                          int timeout_ms = 0);

/// Run a subprocess, feed `input` to its stdin, and capture stdout/stderr.
ProcessResult run_process_with_input(const std::vector<std::string> &argv,
                                     const std::string &input,
                                     int timeout_ms = 0);

/// Run an interactive subprocess inheriting stdin/stdout/stderr and return exit code.
int run_interactive_process(const std::vector<std::string> &argv,
                            const fs::path &cwd);

enum class BaseRepoKind {
    NativeGit = 0,
    ManagedCowgit = 1,
};

struct BaseRepoInfo {
    BaseRepoKind kind = BaseRepoKind::NativeGit;
    fs::path repo_root;
    fs::path git_dir;         // actual .git directory (resolved if gitfile)
    fs::path common_git_dir;  // common git dir (for worktree bases)
    fs::path objects_dir;     // <common_git_dir>/objects
    fs::path lfs_dir;         // <common_git_dir>/lfs (empty if not present)
    std::string head_commit;
    std::string head_branch;  // empty if detached
    fs::path cowgit_root;     // resolved `.cowgit/` root for this base
    StoreEntry managed_entry; // valid when kind == ManagedCowgit
};

/// Detect base repository starting from `path` (walks up via `git rev-parse --show-toplevel`
/// or matches a `.cowgit` managed repo).
bool detect_base_repo(const fs::path &path,
                      const std::string &explicit_store_dir,
                      BaseRepoInfo *out,
                      std::string *err_out = nullptr);

/// Ensure `.cowgit/` is listed in `<common_git_dir>/info/exclude` if `.cowgit/` resides inside `repo_root`.
void ensure_cowgit_excluded(const BaseRepoInfo &base);

/// Initialize an isolated lightweight `.git/` directory for a sandbox:
/// - Shares base `objects/` read-only via `objects/info/alternates` (zero pack copy!)
/// - Shares base `lfs/` via `lfs.storage` if present
/// - Sets `gc.auto = 0` to prevent repack write amplification
/// - Copies HEAD, refs/, packed-refs, and optionally index (when `include_dirty`)
bool init_sandbox_git_dir(const BaseRepoInfo &base,
                          const fs::path &sandbox_git_dir,
                          const fs::path &cache_dir,
                          bool include_dirty,
                          std::string *err_out = nullptr,
                          bool disable_symlinks = false);

/// Populate `<git_dir>/index` cleanly for `commit_sha` using a HEAD-keyed `.raw.idx`
/// template cache in `index_cache_dir` (when non-empty), falling back to `git read-tree`.
bool populate_index_for_commit(const fs::path &git_dir,
                               const std::string &commit_sha,
                               const fs::path &index_cache_dir,
                               std::string *err_out = nullptr);

/// Create standard `git worktree` metadata (without checking out files!)
/// and return the created worktree gitdir path (`<common_git_dir>/worktrees/<wt_name>`).
bool create_worktree_metadata(const BaseRepoInfo &base,
                              const std::string &wt_name,
                              const std::string &branch,
                              bool create_branch,
                              const std::string &start_ref,
                              const fs::path &mount_point,
                              fs::path *wt_git_dir_out,
                              std::string *err_out = nullptr,
                              bool disable_symlinks = false);

/// Remove standard `git worktree` metadata from base repo (`<common_git_dir>/worktrees/<wt_name>`).
bool remove_worktree_metadata(const fs::path &base_repo,
                              const fs::path &wt_git_dir,
                              std::string *err_out = nullptr);

/// Delete a local branch ref (`refs/heads/<branch>`) created during a rolled-back worktree add.
bool delete_local_branch_ref(const fs::path &common_git_dir,
                             const std::string &branch);

/// Append normalized env submount prefixes to a sandbox's private `<git_dir>/info/exclude`
/// so edits under mounted env directories stay private to Git inside the sandbox without
/// touching the base repository's configuration.
void append_submounts_to_git_exclude(const fs::path &sandbox_git_dir,
                                     const std::vector<std::string> &env_submounts);

/// Pull commits made in a sandbox into the base repository as a new/updated branch via `git fetch`.
/// When `env_submounts` is non-empty, refuses to promote if any commit between `base_commit` and
/// `HEAD` touches a path under an env submount prefix.
bool promote_sandbox_to_branch(const fs::path &base_repo,
                               const fs::path &sandbox_git_dir,
                               const std::string &target_branch,
                               std::string *err_out = nullptr,
                               const std::vector<std::string> &env_submounts = {},
                               const std::string &base_commit = "");

/// Clone a remote/local repository directly into a bare-like `.git` directory for `cowgit clone`.
bool git_partial_clone_gitdir(const std::string &url,
                              const fs::path &dest_git_dir,
                              bool full_clone,
                              std::string *err_out = nullptr,
                              bool disable_symlinks = false);

} // namespace cowgit
