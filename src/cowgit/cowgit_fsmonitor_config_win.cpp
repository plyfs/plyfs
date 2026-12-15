// Per-mount Git configuration for the opt-in WinFsp monitor.
#include "cowgit_fsmonitor_win.h"
#include "cowgit_git.h"

#include <windows.h>

namespace cowgit {
namespace {

constexpr char kOwner[] = "cowgit-fsmonitor-v1";

// Git invokes hook commands with shell metacharacters via sh. Use a bare
// path for the fast case, otherwise quote the whole argument for that shell.
std::string hook_command(const fs::path &exe) {
    const std::string path = exe.generic_u8string();
    if (path.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                               "0123456789_./:-") == std::string::npos)
        return path;
    std::string quoted = "'";
    for (char c : path) {
        if (c == '\'') quoted += "'\\''";
        else quoted += c;
    }
    return quoted + "'";
}

bool plain_file(const fs::path &path) {
    const auto attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES &&
           !(attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
}

std::string monitor_conflict(const fs::path &dir, const std::string &gitdir) {
    auto current = run_process({"git", "--git-dir", gitdir, "config", "--includes",
                                "--get-regexp", R"(^core\.(fsmonitor|fsmonitorhookversion)$)"}, dir);
    if (current.exit_code == 0)
        return "existing core.fsmonitor or core.fsmonitorHookVersion takes precedence";
    if (current.exit_code != 1 || !current.stderr_str.empty())
        return "cannot establish the effective Git monitor settings";
    return {};
}

} // namespace

std::string check_worktree_monitor(const fs::path &dir, const fs::path &exe) {
    if (dir.parent_path().filename() != "worktrees" || exe.empty() ||
        _wcsicmp(exe.filename().c_str(), L"git.exe") == 0)
        return "requires a linked worktree and a standalone CowGit executable";

    // Never enable the extension ourselves or rely on --worktree writes:
    // Git can use the shared config when per-worktree config is disabled.
    const auto gitdir = dir.generic_u8string();
    const auto ext = run_process({"git", "--git-dir", gitdir, "config", "--local",
                                  "--bool", "--get", "extensions.worktreeConfig"}, dir);
    if (ext.exit_code != 0 || (ext.stdout_str != "true\n" && ext.stdout_str != "true\r\n"))
        return "requires extensions.worktreeConfig already enabled in the shared repository";

    return monitor_conflict(dir, gitdir);
}

std::string bind_worktree_monitor(const fs::path &dir, const fs::path &exe) {
    const auto gitdir = dir.generic_u8string();
    const auto config = dir / "config.worktree";
    const auto lock = dir / "config.worktree.lock";
    const auto owner = dir / kOwner;
    // New WinFsp checkouts already have core.symlinks in this file. Lock
    // before checking for conflicts and let Git edit only our private copy.
    if (!plain_file(config) || !CopyFileW(config.c_str(), lock.c_str(), TRUE))
        return "config.worktree is missing, not a regular file, or locked";
    struct Unlock {
        fs::path path;
        ~Unlock() { if (!path.empty()) DeleteFileW(path.c_str()); }
    } unlock{lock};
    const auto conflict = monitor_conflict(dir, gitdir);
    if (!conflict.empty()) return conflict;

    const auto hook = hook_command(exe);
    auto edit = run_process({"git", "config", "--file", lock.generic_u8string(),
                             "--add", "core.fsmonitor", hook}, dir);
    if (edit.exit_code != 0) return "Git could not prepare the worktree hook";
    // Save the exact value for shutdown and for recovery after a worker crash.
    if (GetFileAttributesW(owner.c_str()) != INVALID_FILE_ATTRIBUTES ||
        !write_text_file_atomic(owner, hook))
        return "cannot record ownership of the worktree hook";
    if (!MoveFileExW(lock.c_str(), config.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(owner.c_str());
        return "cannot publish the worktree hook";
    }
    unlock.path.clear();
    auto effective = run_process({"git", "--git-dir", gitdir, "config", "--includes",
                                  "--get", "core.fsmonitor"}, dir);
    if (effective.exit_code != 0 ||
        (effective.stdout_str != hook + "\n" && effective.stdout_str != hook + "\r\n")) {
        if (!unbind_worktree_monitor(dir))
            return "cannot verify the hook; retry unmount to remove it";
        return "Git did not select the worktree hook";
    }
    return {};
}

bool unbind_worktree_monitor(const fs::path &dir) {
    if (dir.parent_path().filename() != "worktrees") return true;
    const auto owner = dir / kOwner;
    if (GetFileAttributesW(owner.c_str()) == INVALID_FILE_ATTRIBUTES)
        return GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND;
    std::string hook;
    if (!plain_file(owner) || !read_text_file(owner, &hook) || hook.empty()) return false;
    const auto config = dir / "config.worktree";
    const auto attrs = GetFileAttributesW(config.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
    } else {
        if (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        // Match the installed value only. A replacement hook and all other
        // settings belong to the user, even if edited during this mount.
        const auto file = config.generic_u8string();
        const auto unset = run_process({"git", "config", "--file", file, "--fixed-value",
                                        "--unset", "core.fsmonitor", hook});
        if (unset.exit_code != 0) {
            auto left = run_process({"git", "config", "--file", file, "--fixed-value",
                                     "--get-all", "core.fsmonitor", hook});
            if (left.exit_code != 1 || !left.stderr_str.empty()) return false;
        }
    }
    return DeleteFileW(owner.c_str()) != 0;
}

} // namespace cowgit
