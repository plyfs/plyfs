/**
 * @file cowgit_mcp.h
 *
 * Pure-MIT zero-dependency stdio JSON-RPC 2.0 MCP server for CowGit (`cowgit mcp`).
 * Exposes 18 atomic sandbox, worktree & zero-extract plyfs inspection tools to AI coding agents (Antigravity, Claude Code, Cursor, Codex, etc.).
 */

#pragma once

#include <string>
#include <vector>

namespace cowgit {

/// Run the stdio JSON-RPC 2.0 MCP server loop until EOF.
/// Returns 0 on clean shutdown.
int run_mcp_server(const std::string &explicit_store_dir);

/// Dispatch `cowgit mcp` (server) or `cowgit mcp install|uninstall [...]`.
int cmd_mcp(const std::vector<std::string> &args,
            const std::string &explicit_store_dir,
            bool as_json);

} // namespace cowgit
