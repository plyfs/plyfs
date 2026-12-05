/**
 * @file cowgit_mcp.h
 *
 * Pure-MIT zero-dependency stdio JSON-RPC 2.0 MCP server for CowGit (`cowgit mcp`).
 * Exposes 7 atomic sandbox tools to AI coding agents (Claude Code, Cursor, Codex, etc.).
 */

#pragma once

#include <string>

namespace cowgit {

/// Run the stdio JSON-RPC 2.0 MCP server loop until EOF.
/// Returns 0 on clean shutdown.
int run_mcp_server(const std::string &explicit_store_dir);

} // namespace cowgit
