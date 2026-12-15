#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

class VfsFrontend;

namespace cowgit {

// The initial cursor is valid only in the worker that proved this checkout.
std::string detached_head(const std::filesystem::path &head, uint64_t *checkout = nullptr);
std::string fresh_monitor_generation(const std::string &head);

// The worker owns the subscription and pipe until just before frontend stop.
struct WorktreeMonitor {
    virtual ~WorktreeMonitor() = default;
};

std::unique_ptr<WorktreeMonitor> start_worktree_monitor(
    VfsFrontend &frontend, const std::wstring &mount, const std::wstring &upper,
    const std::wstring &gitdir, bool fresh_cursor, bool detached_clock = true);

// Check before preparing a fresh index; recheck conflicts under the config lock.
std::string check_worktree_monitor(const std::filesystem::path &dir,
                                   const std::filesystem::path &exe);

// Empty diagnostic means the hook is installed. Removal also works after
// a worker crash and never relies on the repository's current config scope.
std::string bind_worktree_monitor(const std::filesystem::path &dir,
                                   const std::filesystem::path &exe);
bool unbind_worktree_monitor(const std::filesystem::path &dir);

int run_fsmonitor_hook(int argc, char **argv);

} // namespace cowgit
