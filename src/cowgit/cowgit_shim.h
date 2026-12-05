/**
 * @file cowgit_shim.h
 *
 * Reversible, opt-in PATH Git shim (`cowgit shim enable|disable|status`)
 * and transparent pass-through dispatcher when invoked as `git` / `git.exe`.
 *
 * Pure MIT.
 */

#pragma once

#include <string>
#include <vector>

namespace cowgit {

/// Return true if argv[0] indicates invocation via the `git` PATH shim.
bool invoked_as_git_shim(const char *argv0);

/// Run transparent Git pass-through (intercepting `git worktree add` only when
/// CowGit config/store is present, and `git clone` only inside a `workspace init` root).
/// Returns exit code of the underlying command.
int run_git_shim_dispatch(int argc, char **argv);

/// Handle `cowgit shim enable|disable|status [--json]`.
int cmd_shim(const std::vector<std::string> &args, bool as_json);

} // namespace cowgit
