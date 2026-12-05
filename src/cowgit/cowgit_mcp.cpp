/**
 * @file cowgit_mcp.cpp
 *
 * Pure-MIT stdio JSON-RPC 2.0 MCP server (`cowgit mcp`).
 * Supports both newline-delimited JSON-RPC (MCP 2024-11-05 stdio transport)
 * and Content-Length framed messages transparently.
 */

#include "cowgit_mcp.h"

#include "cowgit_config.h"
#include "cowgit_diff.h"
#include "cowgit_engine.h"
#include "cowgit_git.h"
#include "cowgit_json.h"
#include "cowgit_store.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifndef COWGIT_VERSION_STRING
#define COWGIT_VERSION_STRING "0.3.1"
#endif

namespace cowgit {

namespace {

bool read_mcp_message(std::string *out, bool *used_content_length) {
    if (!out) return false;
    out->clear();
    if (used_content_length) *used_content_length = false;

    std::string line;
    while (std::getline(std::cin, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.empty()) continue;

        // Content-Length framing (LSP / legacy MCP clients)
        std::string lower = line;
        for (char &c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (lower.rfind("content-length:", 0) == 0) {
            const std::size_t len = static_cast<std::size_t>(std::strtoull(line.c_str() + 15, nullptr, 10));
            // Consume remaining headers until blank line
            while (std::getline(std::cin, line)) {
                while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
                if (line.empty()) break;
            }
            if (len == 0 || len > 16u * 1024u * 1024u) return false;
            out->resize(len);
            if (!std::cin.read(&(*out)[0], static_cast<std::streamsize>(len))) return false;
            if (used_content_length) *used_content_length = true;
            return true;
        }

        // Standard MCP stdio transport: one JSON-RPC message per line
        *out = line;
        return true;
    }
    return false;
}

void write_mcp_message(const std::string &payload, bool use_content_length) {
    if (use_content_length) {
        std::printf("Content-Length: %zu\r\n\r\n%s", payload.size(), payload.c_str());
    } else {
        std::printf("%s\n", payload.c_str());
    }
    std::fflush(stdout);
}

// Extract raw JSON value for "id" (may be integer, string, or null)
bool extract_json_id(const std::string &msg, std::string *id_raw) {
    const std::string needle = "\"id\"";
    std::size_t p = msg.find(needle);
    if (p == std::string::npos) return false;
    p = msg.find(':', p + needle.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < msg.size() && std::isspace(static_cast<unsigned char>(msg[p]))) ++p;
    if (p >= msg.size()) return false;
    if (msg[p] == '"') {
        std::size_t q = p + 1;
        while (q < msg.size()) {
            if (msg[q] == '\\' && q + 1 < msg.size()) { q += 2; continue; }
            if (msg[q] == '"') { ++q; break; }
            ++q;
        }
        *id_raw = msg.substr(p, q - p);
        return true;
    }
    std::size_t q = p;
    while (q < msg.size() && msg[q] != ',' && msg[q] != '}' && !std::isspace(static_cast<unsigned char>(msg[q]))) {
        ++q;
    }
    *id_raw = msg.substr(p, q - p);
    return !id_raw->empty();
}

// Extract nested JSON object by key (e.g., "params", "arguments")
bool extract_json_object(const std::string &src, const std::string &key, std::string *out) {
    const std::string needle = "\"" + key + "\"";
    std::size_t p = src.find(needle);
    if (p == std::string::npos) return false;
    p = src.find(':', p + needle.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
    if (p >= src.size() || src[p] != '{') return false;
    int depth = 0;
    bool in_str = false;
    for (std::size_t i = p; i < src.size(); ++i) {
        const char c = src[i];
        if (in_str) {
            if (c == '\\' && i + 1 < src.size()) { ++i; continue; }
            if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') in_str = true;
        else if (c == '{') ++depth;
        else if (c == '}') {
            --depth;
            if (depth == 0) {
                *out = src.substr(p, i - p + 1);
                return true;
            }
        }
    }
    return false;
}

std::string build_tools_list_json() {
    return
        "{\"tools\":["
        "{\"name\":\"sandbox_create\","
        "\"description\":\"Create an instant Copy-on-Write isolated sandbox from a Git repository (inherits dirty edits and ignored deps without copying .git packs).\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository (defaults to current working directory).\"},"
        "\"name\":{\"type\":\"string\",\"description\":\"Optional short slug name for the sandbox.\"},"
        "\"include_dirty\":{\"type\":\"boolean\",\"description\":\"Include uncommitted edits and gitignored dependencies (default true).\"},"
        "\"frontend\":{\"type\":\"string\",\"description\":\"Optional mount engine override (auto|fuse3|dokan|winfsp|apfs).\"}"
        "}}},"
        "{\"name\":\"sandbox_list\","
        "\"description\":\"List active and unmounted CowGit sandboxes in the repository store (useful after context compaction or session resume).\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional path to the base Git repository (defaults to current working directory).\"}"
        "}}},"
        "{\"name\":\"sandbox_snapshot\","
        "\"description\":\"Take a lightweight checkpoint snapshot of the sandbox COW layer before risky operations.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"label\":{\"type\":\"string\",\"description\":\"Optional human-readable snapshot label.\"}"
        "}}},"
        "{\"name\":\"sandbox_reset\","
        "\"description\":\"Roll back the sandbox to a previous snapshot or clean initial state. Ensure no shell CWD is inside the sandbox view before calling.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"snapshot_id\":{\"type\":\"string\",\"description\":\"Optional snapshot ID or label (omit to reset to initial state).\"}"
        "}}},"
        "{\"name\":\"sandbox_diff\","
        "\"description\":\"List files added, modified, or deleted in the sandbox COW layer.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"stat_only\":{\"type\":\"boolean\",\"description\":\"Return summary counts only.\"}"
        "}}},"
        "{\"name\":\"sandbox_apply\","
        "\"description\":\"Apply verified sandbox file changes back to the base repository working tree.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"dry_run\":{\"type\":\"boolean\",\"description\":\"Preview changes without modifying base repo.\"}"
        "}}},"
        "{\"name\":\"sandbox_promote\","
        "\"description\":\"Fetch commits created inside the sandbox into a named branch in the base repository.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\",\"branch\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"branch\":{\"type\":\"string\",\"description\":\"Target branch name in the base repository.\"}"
        "}}},"
        "{\"name\":\"sandbox_destroy\","
        "\"description\":\"Unmount and completely remove a sandbox and its temporary store.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"}"
        "}}},"
        "{\"name\":\"worktree_add\","
        "\"description\":\"Create an instant Copy-on-Write Git worktree with clean HEAD semantics plus selective COW sharing of gitignored dependencies (e.g. node_modules, .venv) from .cowgit.toml or share_ignored.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository (defaults to current working directory).\"},"
        "\"branch\":{\"type\":\"string\",\"description\":\"Branch name to create (or checkout when create_branch=false).\"},"
        "\"create_branch\":{\"type\":\"boolean\",\"description\":\"Create a new branch named 'branch' (default true when branch is set).\"},"
        "\"start_ref\":{\"type\":\"string\",\"description\":\"Start commit/ref for the worktree (default HEAD).\"},"
        "\"path\":{\"type\":\"string\",\"description\":\"Optional mount path (defaults to .cowgit/worktrees/<id>/view).\"},"
        "\"share_ignored\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"Optional extra gitignored paths to share via COW (merged with .cowgit.toml).\"},"
        "\"frontend\":{\"type\":\"string\",\"description\":\"Optional mount engine override (auto|fuse3|dokan|winfsp|apfs).\"}"
        "}}},"
        "{\"name\":\"worktree_list\","
        "\"description\":\"List CowGit COW worktrees and their mount status.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional path to the base Git repository (defaults to current working directory).\"}"
        "}}},"
        "{\"name\":\"worktree_remove\","
        "\"description\":\"Unmount and remove a CowGit COW worktree and prune its Git worktree metadata.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"worktree_id\"],\"properties\":{"
        "\"worktree_id\":{\"type\":\"string\",\"description\":\"Worktree ID or mounted path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"}"
        "}}}"
        "]}";
}

fs::path resolve_store_root_for_list(const std::string &base_repo,
                                     const std::string &explicit_store_dir) {
    std::error_code ec;
    const fs::path probe = base_repo.empty() ? fs::current_path(ec) : fs::path(base_repo);
    BaseRepoInfo base;
    if (detect_base_repo(probe, explicit_store_dir, &base, nullptr)) {
        return base.cowgit_root;
    }
    return resolve_cowgit_root(probe, explicit_store_dir, nullptr, true);
}

bool resolve_mcp_entry(const std::string &id_or_path,
                       const std::string &base_repo,
                       const std::string &explicit_store_dir,
                       fs::path *cg_root_out,
                       StoreEntry *entry_out,
                       std::string *err_out) {
    std::error_code ec;
    std::vector<fs::path> candidates;
    if (!base_repo.empty()) {
        BaseRepoInfo base;
        if (detect_base_repo(base_repo, explicit_store_dir, &base, nullptr)) {
            candidates.push_back(base.cowgit_root);
        }
        candidates.push_back(resolve_cowgit_root(base_repo, explicit_store_dir, nullptr, true));
        candidates.push_back(resolve_cowgit_root(base_repo, explicit_store_dir, nullptr, false));
    }
    if (fs::exists(id_or_path, ec)) {
        const fs::path p = normalize_abs_path(id_or_path);
        candidates.push_back(resolve_cowgit_root(p, explicit_store_dir, nullptr, true));
        candidates.push_back(resolve_cowgit_root(p, explicit_store_dir, nullptr, false));
    }
    const fs::path cwd = normalize_abs_path(fs::current_path(ec));
    candidates.push_back(resolve_cowgit_root(cwd, explicit_store_dir, nullptr, true));
    candidates.push_back(resolve_cowgit_root(cwd, explicit_store_dir, nullptr, false));
    candidates.push_back(cwd / kCowgitDirName);

    for (const auto &cg : candidates) {
        if (cg.empty()) continue;
        if (find_registry_entry(cg, id_or_path, entry_out)) {
            if (cg_root_out) *cg_root_out = cg;
            return true;
        }
    }
    if (err_out) *err_out = "cowgit entry not found: " + id_or_path;
    return false;
}

std::string make_tool_result(const std::string &payload_json, bool is_error) {
    return "{\"content\":[{\"type\":\"text\",\"text\":" + json::quote(payload_json) +
           "}],\"isError\":" + (is_error ? "true" : "false") + "}";
}

std::string handle_tool_call(const std::string &tool_name,
                             const std::string &args_json,
                             const std::string &explicit_store_dir) {
    if (tool_name == "sandbox_create") {
        std::string base_repo;
        std::string name;
        std::string frontend = "auto";
        bool include_dirty = true;
        json::get_string(args_json, "base_repo", &base_repo);
        json::get_string(args_json, "name", &name);
        json::get_string(args_json, "frontend", &frontend);
        json::get_bool(args_json, "include_dirty", &include_dirty);

        const fs::path base_p = base_repo.empty() ? fs::current_path() : fs::path(base_repo);
        BaseRepoInfo base;
        std::string err;
        if (!detect_base_repo(base_p, explicit_store_dir, &base, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        if (!ensure_cowgit_root(base.cowgit_root, false, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        const std::string repo_slug = sanitize_slug(base.repo_root.filename().string(), "repo");
        const std::string sb_slug = sanitize_slug(name.empty() ? "agent" : name, "agent");
        const std::string id = repo_slug + "__" + sb_slug + "-" + generate_short_id(repo_slug + sb_slug);
        const fs::path sb_store = base.cowgit_root / "sandboxes" / id;
        const fs::path view_dir = sb_store / "view";
        const fs::path git_dir = sb_store / ".git";
        const fs::path cow_dir = sb_store / "cow";
        const fs::path snaps_dir = sb_store / "snapshots";
        const fs::path meta_dir = sb_store / "meta";

        std::error_code ec;
        fs::create_directories(view_dir, ec);
        fs::create_directories(cow_dir, ec);
        fs::create_directories(snaps_dir, ec);
        fs::create_directories(meta_dir, ec);

        if (!init_sandbox_git_dir(base, git_dir, base.cowgit_root / "cache", include_dirty, &err)) {
            fs::remove_all(sb_store, ec);
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }

        StoreEntry e;
        e.kind = EntryKind::Sandbox;
        e.id = id;
        e.name = sb_slug;
        e.base_repo = to_generic_string(base.repo_root);
        e.store_dir_abs = to_generic_string(sb_store);
        e.store_dir_rel = to_generic_string(fs::relative(sb_store, base.cowgit_root, ec));
        e.mount_point_abs = to_generic_string(view_dir);
        e.mount_point_rel = to_generic_string(fs::relative(view_dir, base.cowgit_root, ec));
        e.git_dir_abs = to_generic_string(git_dir);
        e.cow_dir_abs = to_generic_string(cow_dir);
        e.snapshots_dir_abs = to_generic_string(snaps_dir);
        e.meta_dir_abs = to_generic_string(meta_dir);
        e.branch = base.head_branch;
        e.base_commit = base.head_commit;
        e.frontend = (frontend.empty() || frontend == "auto") ? default_platform_frontend() : frontend;
        e.include_dirty = include_dirty;
        write_entry_state(e);

        MountOptions mopts;
        mopts.frontend = frontend.empty() ? "auto" : frontend;
        mopts.base_is_managed_repo = (base.kind == BaseRepoKind::ManagedCowgit);
        if (mopts.base_is_managed_repo) {
            mopts.base_repo_cow_dir = base.managed_entry.cow_dir_abs;
        }
        if (!engine_mount(e, mopts, &err)) {
            fs::remove_all(sb_store, ec);
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        upsert_registry_entry(base.cowgit_root, e);
        const std::string res = "{\"ok\":true,\"id\":" + json::quote(e.id) +
                                ",\"path\":" + json::quote(e.mount_point_abs) +
                                ",\"base_repo\":" + json::quote(e.base_repo) +
                                ",\"frontend\":" + json::quote(e.frontend) + "}";
        return make_tool_result(res, false);
    }

    if (tool_name == "sandbox_list") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        const fs::path cg_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
        std::vector<StoreEntry> all;
        load_registry(cg_root, &all);
        std::ostringstream os;
        os << "{\"ok\":true,\"cowgit_root\":" << json::quote(to_generic_string(cg_root))
           << ",\"sandboxes\":[";
        bool first = true;
        for (const auto &e : all) {
            if (e.kind != EntryKind::Sandbox) continue;
            const MountStatus st = engine_status(e);
            if (!first) os << ",";
            first = false;
            os << "{\"id\":" << json::quote(e.id)
               << ",\"name\":" << json::quote(e.name)
               << ",\"path\":" << json::quote(e.mount_point_abs)
               << ",\"base_repo\":" << json::quote(e.base_repo)
               << ",\"branch\":" << json::quote(e.branch)
               << ",\"frontend\":" << json::quote(e.frontend)
               << ",\"mounted\":" << (st.mounted ? "true" : "false") << "}";
        }
        os << "]}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "worktree_add") {
        std::string base_repo;
        std::string branch;
        std::string start_ref = "HEAD";
        std::string explicit_path;
        std::string frontend = "auto";
        std::vector<std::string> req_share;
        json::get_string(args_json, "base_repo", &base_repo);
        json::get_string(args_json, "branch", &branch);
        json::get_string(args_json, "start_ref", &start_ref);
        json::get_string(args_json, "path", &explicit_path);
        json::get_string(args_json, "frontend", &frontend);
        json::get_string_array(args_json, "share_ignored", &req_share);
        bool create_branch = !branch.empty();
        json::get_bool(args_json, "create_branch", &create_branch);
        if (start_ref.empty()) start_ref = "HEAD";
        if (frontend.empty()) frontend = "auto";

        const fs::path base_p = base_repo.empty() ? fs::current_path() : fs::path(base_repo);
        BaseRepoInfo base;
        std::string err;
        if (!detect_base_repo(base_p, explicit_store_dir, &base, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        if (!ensure_cowgit_root(base.cowgit_root, false, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }

        const std::string repo_slug = sanitize_slug(base.repo_root.filename().string(), "repo");
        const std::string wt_label = !branch.empty()
                                         ? sanitize_slug(branch, "wt")
                                         : (!explicit_path.empty()
                                                ? sanitize_slug(fs::path(explicit_path).filename().string(), "wt")
                                                : "wt");
        const std::string short_id = generate_short_id(base.repo_root.string() + wt_label);
        const std::string entry_id = repo_slug + "__" + wt_label + "-" + short_id;

        const fs::path wt_store = base.cowgit_root / "worktrees" / entry_id;
        const fs::path mount_point = explicit_path.empty()
                                         ? (wt_store / "view")
                                         : normalize_abs_path(explicit_path);
        const fs::path cow_dir = wt_store / "cow";
        const fs::path snaps_dir = wt_store / "snapshots";
        const fs::path meta_dir = wt_store / "meta";

        std::error_code ec;
        fs::create_directories(cow_dir, ec);
        fs::create_directories(snaps_dir, ec);
        fs::create_directories(meta_dir, ec);

        std::vector<std::string> raw_ignored = req_share;
        const RepoCowgitConfig rcfg = load_repo_config(base.repo_root);
        raw_ignored.insert(raw_ignored.end(), rcfg.share_ignored.begin(), rcfg.share_ignored.end());
        WorkspaceConfig wcfg;
        if (load_workspace_config(base.cowgit_root, &wcfg)) {
            raw_ignored.insert(raw_ignored.end(),
                               wcfg.default_share_ignored.begin(),
                               wcfg.default_share_ignored.end());
        }
        const std::vector<std::string> share_ignored =
            normalize_share_ignored(raw_ignored, base.repo_root);

        fs::path wt_git_dir;
        if (!create_worktree_metadata(base, entry_id, branch, create_branch,
                                      start_ref, mount_point, &wt_git_dir, &err)) {
            fs::remove_all(wt_store, ec);
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }

        StoreEntry e;
        e.kind = EntryKind::Worktree;
        e.id = entry_id;
        e.name = wt_label;
        e.base_repo = to_generic_string(base.repo_root);
        e.store_dir_abs = to_generic_string(wt_store);
        e.store_dir_rel = to_generic_string(fs::relative(wt_store, base.cowgit_root, ec));
        e.mount_point_abs = to_generic_string(mount_point);
        e.mount_point_rel = to_generic_string(fs::relative(mount_point, base.cowgit_root, ec));
        e.git_dir_abs = to_generic_string(wt_git_dir);
        e.cow_dir_abs = to_generic_string(cow_dir);
        e.snapshots_dir_abs = to_generic_string(snaps_dir);
        e.meta_dir_abs = to_generic_string(meta_dir);
        e.branch = branch;
        e.base_commit = base.head_commit;
        e.frontend = (frontend == "auto") ? default_platform_frontend() : frontend;
        e.include_dirty = false;
        e.share_ignored = share_ignored;

        if (!write_entry_state(e, &err)) {
            remove_worktree_metadata(base.repo_root, wt_git_dir);
            fs::remove_all(wt_store, ec);
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }

        MountOptions mopts;
        mopts.frontend = frontend;
        if (!engine_mount(e, mopts, &err)) {
            remove_worktree_metadata(base.repo_root, wt_git_dir);
            fs::remove_all(wt_store, ec);
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }

        upsert_registry_entry(base.cowgit_root, e);
        const std::string res = "{\"ok\":true,\"id\":" + json::quote(e.id) +
                                ",\"path\":" + json::quote(e.mount_point_abs) +
                                ",\"base_repo\":" + json::quote(e.base_repo) +
                                ",\"branch\":" + json::quote(e.branch) +
                                ",\"frontend\":" + json::quote(e.frontend) +
                                ",\"share_ignored\":" + json::string_array(e.share_ignored) + "}";
        return make_tool_result(res, false);
    }

    if (tool_name == "worktree_list") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        const fs::path cg_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
        std::vector<StoreEntry> all;
        load_registry(cg_root, &all);
        std::ostringstream os;
        os << "{\"ok\":true,\"cowgit_root\":" << json::quote(to_generic_string(cg_root))
           << ",\"worktrees\":[";
        bool first = true;
        for (const auto &e : all) {
            if (e.kind != EntryKind::Worktree) continue;
            const MountStatus st = engine_status(e);
            if (!first) os << ",";
            first = false;
            os << "{\"id\":" << json::quote(e.id)
               << ",\"name\":" << json::quote(e.name)
               << ",\"path\":" << json::quote(e.mount_point_abs)
               << ",\"base_repo\":" << json::quote(e.base_repo)
               << ",\"branch\":" << json::quote(e.branch)
               << ",\"frontend\":" << json::quote(e.frontend)
               << ",\"mounted\":" << (st.mounted ? "true" : "false")
               << ",\"share_ignored\":" << json::string_array(e.share_ignored) << "}";
        }
        os << "]}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "worktree_remove") {
        std::string worktree_id;
        std::string base_repo;
        json::get_string(args_json, "worktree_id", &worktree_id);
        json::get_string(args_json, "base_repo", &base_repo);
        if (worktree_id.empty()) {
            return make_tool_result("{\"ok\":false,\"error\":\"missing required argument: worktree_id\"}", true);
        }
        fs::path cg_root;
        StoreEntry entry;
        std::string err;
        if (!resolve_mcp_entry(worktree_id, base_repo, explicit_store_dir, &cg_root, &entry, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        if (entry.kind != EntryKind::Worktree) {
            return make_tool_result("{\"ok\":false,\"error\":\"entry is not a worktree: " + entry.id + "\"}", true);
        }
        if (!engine_unmount(entry, false, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        remove_worktree_metadata(entry.base_repo, entry.git_dir_abs);
        std::error_code ec;
        const fs::path mp(entry.mount_point_abs);
        if (fs::is_directory(mp, ec)) {
#ifdef __APPLE__
            remove_all_force(mp, ec);
#else
            prepare_mountpoint_for_mount(mp, true);
#endif
        }
        remove_all_force(entry.store_dir_abs, ec);
        remove_registry_entry(cg_root, entry.id);
        return make_tool_result("{\"ok\":true,\"removed\":" + json::quote(entry.id) + "}", false);
    }

    std::string sandbox_id;
    std::string base_repo;
    json::get_string(args_json, "sandbox_id", &sandbox_id);
    json::get_string(args_json, "base_repo", &base_repo);
    if (sandbox_id.empty()) {
        return make_tool_result("{\"ok\":false,\"error\":\"missing required argument: sandbox_id\"}", true);
    }

    fs::path cg_root;
    StoreEntry entry;
    std::string err;
    if (!resolve_mcp_entry(sandbox_id, base_repo, explicit_store_dir, &cg_root, &entry, &err)) {
        return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
    }

    if (tool_name == "sandbox_snapshot") {
        std::string label;
        json::get_string(args_json, "label", &label);
        SnapshotInfo snap;
        if (!create_cow_snapshot(entry.cow_dir_abs, entry.snapshots_dir_abs, entry.git_dir_abs, label, &snap, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        const std::string res = "{\"ok\":true,\"snapshot_id\":" + json::quote(snap.id) +
                                ",\"label\":" + json::quote(snap.label) +
                                ",\"created_at\":" + json::quote(snap.created_at) + "}";
        return make_tool_result(res, false);
    }

    if (tool_name == "sandbox_reset") {
        std::string snap_id;
        json::get_string(args_json, "snapshot_id", &snap_id);
        const bool was_mounted = engine_status(entry).mounted;
#ifndef __APPLE__
        if (was_mounted && !engine_unmount(entry, false, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
#endif
        if (!reset_cow_to_snapshot(entry.cow_dir_abs, entry.snapshots_dir_abs, entry.git_dir_abs, snap_id, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
#ifndef __APPLE__
        if (was_mounted) {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            if (!engine_mount(entry, mopts, &err)) {
                return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
            }
        }
#else
        (void)was_mounted;
#endif
        return make_tool_result("{\"ok\":true,\"id\":" + json::quote(entry.id) +
                                ",\"snapshot_id\":" + json::quote(snap_id) + "}", false);
    }

    if (tool_name == "sandbox_diff") {
        bool stat_only = false;
        json::get_bool(args_json, "stat_only", &stat_only);
        std::vector<CowChange> changes;
        if (!scan_cow_changes(entry.base_repo, entry.cow_dir_abs, &changes, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        std::size_t added = 0, modified = 0, deleted = 0;
        for (const auto &c : changes) {
            if (c.kind == ChangeKind::Added) ++added;
            else if (c.kind == ChangeKind::Modified) ++modified;
            else ++deleted;
        }
        std::ostringstream os;
        os << "{\"ok\":true,\"id\":" << json::quote(entry.id)
           << ",\"added\":" << added << ",\"modified\":" << modified << ",\"deleted\":" << deleted;
        if (!stat_only) {
            os << ",\"changes\":[";
            for (std::size_t i = 0; i < changes.size(); ++i) {
                if (i > 0) os << ",";
                os << "{\"kind\":" << json::quote(change_kind_name(changes[i].kind))
                   << ",\"path\":" << json::quote(changes[i].rel_path)
                   << ",\"bytes\":" << changes[i].size << "}";
            }
            os << "]";
        }
        os << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "sandbox_apply") {
        bool dry_run = false;
        json::get_bool(args_json, "dry_run", &dry_run);
        std::vector<CowChange> applied;
        if (!apply_cow_changes(entry.base_repo, entry.cow_dir_abs, entry.base_repo, dry_run, &applied, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        return make_tool_result("{\"ok\":true,\"dry_run\":" + std::string(dry_run ? "true" : "false") +
                                ",\"applied_count\":" + std::to_string(applied.size()) + "}", false);
    }

    if (tool_name == "sandbox_promote") {
        std::string branch;
        json::get_string(args_json, "branch", &branch);
        if (branch.empty()) {
            return make_tool_result("{\"ok\":false,\"error\":\"missing required argument: branch\"}", true);
        }
        if (!promote_sandbox_to_branch(entry.base_repo, entry.git_dir_abs, branch, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        return make_tool_result("{\"ok\":true,\"branch\":" + json::quote(branch) +
                                ",\"base_repo\":" + json::quote(entry.base_repo) + "}", false);
    }

    if (tool_name == "sandbox_destroy") {
        if (!engine_unmount(entry, false, &err)) {
            return make_tool_result("{\"ok\":false,\"error\":" + json::quote(err) + "}", true);
        }
        std::error_code ec;
        remove_all_force(entry.store_dir_abs, ec);
        remove_registry_entry(cg_root, entry.id);
        return make_tool_result("{\"ok\":true,\"destroyed\":" + json::quote(entry.id) + "}", false);
    }

    return make_tool_result("{\"ok\":false,\"error\":\"unknown tool: " + tool_name + "\"}", true);
}

} // namespace

int run_mcp_server(const std::string &explicit_store_dir) {
    std::string msg;
    bool use_cl = false;
    while (read_mcp_message(&msg, &use_cl)) {
        std::string method;
        json::get_string(msg, "method", &method);
        std::string id_raw;
        const bool has_id = extract_json_id(msg, &id_raw);

        if (method == "notifications/initialized" || !has_id) {
            continue; // JSON-RPC notification: no reply
        }

        if (method == "initialize") {
            const std::string resp =
                "{\"jsonrpc\":\"2.0\",\"id\":" + id_raw + ",\"result\":{"
                "\"protocolVersion\":\"2024-11-05\","
                "\"capabilities\":{\"tools\":{}},"
                "\"serverInfo\":{\"name\":\"cowgit\",\"version\":" +
                json::quote(COWGIT_VERSION_STRING) + "}}}";
            write_mcp_message(resp, use_cl);
            continue;
        }

        if (method == "ping") {
            write_mcp_message("{\"jsonrpc\":\"2.0\",\"id\":" + id_raw + ",\"result\":{}}", use_cl);
            continue;
        }

        if (method == "tools/list") {
            write_mcp_message("{\"jsonrpc\":\"2.0\",\"id\":" + id_raw + ",\"result\":" +
                              build_tools_list_json() + "}", use_cl);
            continue;
        }

        if (method == "tools/call") {
            std::string params;
            std::string tool_name;
            std::string args_obj = "{}";
            if (extract_json_object(msg, "params", &params)) {
                json::get_string(params, "name", &tool_name);
                extract_json_object(params, "arguments", &args_obj);
            }
            const std::string result = handle_tool_call(tool_name, args_obj, explicit_store_dir);
            write_mcp_message("{\"jsonrpc\":\"2.0\",\"id\":" + id_raw + ",\"result\":" + result + "}", use_cl);
            continue;
        }

        write_mcp_message(
            "{\"jsonrpc\":\"2.0\",\"id\":" + id_raw +
            ",\"error\":{\"code\":-32601,\"message\":" + json::quote("Method not found: " + method) + "}}",
            use_cl);
    }
    return 0;
}

} // namespace cowgit
