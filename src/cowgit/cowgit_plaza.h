/**
 * @file cowgit_plaza.h
 *
 * Lightweight local multi-agent coordination plaza & file-scope lease registry
 * stored under `<cowgit_root>/plaza/` (ignored via `.git/info/exclude`).
 */

#pragma once

#include "cowgit_store.h"

#include <cstdint>
#include <string>
#include <vector>

namespace cowgit {

struct PlazaLease {
    std::string lease_id;
    std::string agent;
    std::string worktree_id;
    std::vector<std::string> scope;
    std::string summary;
    std::int64_t created_epoch = 0;
    std::int64_t expires_epoch = 0;
};

struct PlazaMessage {
    std::int64_t ts_epoch = 0;
    std::string type; // LEASE | CROSS_NOTICE | NEED_ACTION | MERGED
    std::string agent;
    std::string worktree_id;
    std::string summary;
    std::vector<std::string> scope;
};

/// Return true if two relative path scopes overlap (exact, prefix/subdir, or wildcard).
bool plaza_scopes_overlap(const std::string &a, const std::string &b);

/// Claim a file-scope lease. Detects T1 (non-blocking) vs T2 (conflicting active lease).
/// Returns true if claim succeeded (or force=true), false if blocked by T2 conflict or I/O error.
bool plaza_claim_lease(const fs::path &cg_root,
                       const std::string &agent,
                       const std::string &worktree_id,
                       const std::vector<std::string> &scope,
                       const std::string &summary,
                       std::int64_t ttl_sec,
                       bool force,
                       std::string *out_json,
                       std::string *err_out = nullptr);

/// Release a lease by lease_id, agent name, or worktree_id.
bool plaza_release_lease(const fs::path &cg_root,
                         const std::string &target,
                         std::string *out_json,
                         std::string *err_out = nullptr);

/// Read compact plaza status (active leases + rolling feed, auto-pruning expired leases).
bool plaza_get_status(const fs::path &cg_root,
                      std::size_t feed_limit,
                      std::string *out_json,
                      std::string *err_out = nullptr);

/// Append a structured message (LEASE | CROSS_NOTICE | NEED_ACTION | MERGED) to the rolling feed.
bool plaza_post_message(const fs::path &cg_root,
                        const std::string &type,
                        const std::string &agent,
                        const std::string &worktree_id,
                        const std::string &summary,
                        const std::vector<std::string> &scope,
                        std::string *out_json,
                        std::string *err_out = nullptr);

/// Garbage-collect expired leases and trim rolling feed to the last 20 entries.
bool plaza_run_gc(const fs::path &cg_root,
                  std::string *out_json,
                  std::string *err_out = nullptr);

/// CLI entry point for `cowgit plaza` / `cowgit lease`.
int cmd_plaza(const std::vector<std::string> &args,
              const std::string &explicit_store_dir,
              bool as_json);

} // namespace cowgit
