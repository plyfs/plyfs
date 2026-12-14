#pragma once

#include <memory>
#include <string>

class Backend;

namespace cowgit {

// Worktree-local policy only; timestamps always come from HEAD, never the marker.
inline constexpr char kCheckoutClockMarker[] = "cowgit-detached-clock-v1";

// Opt-in WinFsp lower factory for the initial mount of a detached worktree.
std::unique_ptr<Backend> create_fresh_git_lower(const std::wstring &git_dir);
std::unique_ptr<Backend> create_monitored_git_lower(const std::wstring &git_dir);

} // namespace cowgit
