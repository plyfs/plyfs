/**
 * @file cowgit_main.cpp
 *
 * Unified cross-platform `cowgit` (and `git-cow` plugin) CLI entrypoint (Pure MIT).
 */

#include "cowgit_config.h"
#include "cowgit_diff.h"
#include "cowgit_engine.h"
#include "cowgit_git.h"
#include "cowgit_json.h"
#include "cowgit_mcp.h"
#include "cowgit_shim.h"
#include "cowgit_store.h"
#ifdef _WIN32
#include "runtime/config/plyfs_config.h"
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef COWGIT_VERSION_STRING
#ifdef PLYFS_VERSION_STRING
#define COWGIT_VERSION_STRING PLYFS_VERSION_STRING
#else
#define COWGIT_VERSION_STRING "0.3.5"
#endif
#endif

namespace {

using namespace cowgit;

void print_usage() {
    std::printf(
        "cowgit %s — Instant Copy-on-Write Git Workspaces & AI Agent Sandboxes (powered by PlyFS)\n\n"
        "Usage: cowgit [--store-dir <dir>] [--json] <command> [args...]\n\n"
        "Instant Sandbox Flow:\n"
        "  run [--name <n>] [--keep] [--no-dirty] [--on-exit ask|apply|discard|keep] [--] <cmd...>\n"
        "                                    Run command/agent in an instant COW sandbox of current repo\n\n"
        "Sandbox Lifecycle:\n"
        "  sandbox create [base] [--name <n>] [--no-dirty] [--frontend <f>]\n"
        "  sandbox list [base]\n"
        "  sandbox snapshot <id> [--label <text>]\n"
        "  sandbox reset <id> [--snapshot <snap_id>]\n"
        "  sandbox diff <id> [--stat]\n"
        "  sandbox apply <id> [--dry-run]\n"
        "  sandbox promote <id> --branch <name>\n"
        "  sandbox destroy <id> [--force]\n\n"
        "COW Worktrees (respects standard git worktree semantics + COW ignored deps):\n"
        "  worktree add [path] [-b <branch>] [ref] [--share-ignored <p>] [--base <dir>]\n"
        "  worktree list [base]\n"
        "  worktree remove <id|path> [--force]\n"
        "  worktree mount <id|path>\n"
        "  worktree unmount <id|path>\n\n"
        "Managed Repositories & Workspace:\n"
        "  workspace init [dir]              Initialize a unified .cowgit/ managed dev root\n"
        "  clone <url> [dir] [--full]        Clone into a .cowgit managed repo\n"
        "  import <src-repo> [dest]          Import existing repo copy into .cowgit managed storage\n"
        "  convert --in-place <repo> [--yes] Convert existing repo in-place (opt-in, transactional)\n"
        "  mount <id|path>                   Mount a managed repo/worktree/sandbox\n"
        "  unmount <id|path>                 Unmount and write zero-panic sentinel\n"
        "  status [id|path]                  Inspect entry status (or list all entries if omitted)\n"
        "  restore <id|path>                 Convert managed repo back to standard standalone Git\n"
        "  list [dir]                        List all entries in nearest .cowgit/ store\n"
        "  recover [dir] [--frontend <f>] [--dry-run]\n"
        "                                    Clean dangling mounts and re-mount disconnected entries\n"
        "  prune [dir] [--dry-run]           Clean orphaned store entries\n"
        "  doctor                            Check Git, mount engine, shim, and workspace readiness\n\n"
        "AI Agent & Git Integration:\n"
        "  mcp                               Start stdio JSON-RPC 2.0 MCP server (11 sandbox & worktree tools)\n"
        "  mcp install [--agy|--claude|--codex|--cursor]  Register CowGit MCP in agent configs\n"
        "  shim <enable|disable|status>      Manage opt-in reversible PATH Git shim\n\n"
        "Options:\n"
        "  --store-dir <dir>                 Override .cowgit/ store root\n"
        "  --json                            Machine-readable JSON output\n"
        "  -v, --version                     Show version\n"
        "  -h, --help                        Show help\n",
        COWGIT_VERSION_STRING);
}

void print_error(bool as_json, const std::string &msg) {
    if (as_json) {
        std::printf("{\"ok\": false, \"error\": %s}\n", json::quote(msg).c_str());
    } else {
        std::fprintf(stderr, "cowgit: %s\n", msg.c_str());
    }
}

std::string derive_repo_name_from_url(const std::string &url) {
    std::string u = url;
    while (!u.empty() && (u.back() == '/' || u.back() == '\\')) u.pop_back();
    const std::size_t slash = u.find_last_of("/\\:");
    std::string leaf = (slash == std::string::npos) ? u : u.substr(slash + 1);
    if (leaf.size() > 4 && leaf.compare(leaf.size() - 4, 4, ".git") == 0) {
        leaf.resize(leaf.size() - 4);
    }
    return sanitize_slug(leaf, "repo");
}

bool create_sandbox_impl(const fs::path &base_path,
                         const std::string &explicit_store_dir,
                         const std::string &name_opt,
                         bool include_dirty,
                         const std::string &frontend,
                         StoreEntry *entry_out,
                         std::string *err_out,
                         const std::vector<std::string> &cli_submounts = {}) {
    BaseRepoInfo base;
    if (!detect_base_repo(base_path, explicit_store_dir, &base, err_out)) {
        return false;
    }
    if (!ensure_cowgit_root(base.cowgit_root, false, err_out)) {
        return false;
    }
    ensure_cowgit_excluded(base);

    const std::string repo_slug = sanitize_slug(base.repo_root.filename().string(), "repo");
    const std::string sb_slug = sanitize_slug(name_opt.empty() ? "sb" : name_opt, "sb");
    const std::string short_id = generate_short_id(base.repo_root.string() + sb_slug);
    const std::string entry_id = repo_slug + "__" + sb_slug + "-" + short_id;

    const fs::path sb_dir = base.cowgit_root / "sandboxes" / entry_id;
    const RepoCowgitConfig rcfg = load_repo_config(base.repo_root);
    fs::path view_dir;
    if (!resolve_entry_mount_point(base.repo_root, sb_dir / "view", rcfg, entry_id, "", &view_dir, err_out)) {
        return false;
    }
    const fs::path git_dir = sb_dir / ".git";
    const fs::path cow_dir = sb_dir / "cow";
    const fs::path snaps_dir = sb_dir / "snapshots";
    const fs::path meta_dir = sb_dir / "meta";

    std::error_code ec;
    fs::create_directories(cow_dir, ec);
    fs::create_directories(snaps_dir, ec);
    fs::create_directories(meta_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating sandbox dirs: " + ec.message();
        return false;
    }

    const std::string resolved_frontend =
        (frontend.empty() || frontend == "auto") ? default_platform_frontend() : frontend;
#ifdef _WIN32
    const bool disable_symlinks = (resolved_frontend == "winfsp");
#else
    const bool disable_symlinks = false;
#endif

    if (!init_sandbox_git_dir(base, git_dir, base.cowgit_root / "cache", include_dirty,
                              err_out, disable_symlinks)) {
        fs::remove_all(sb_dir, ec);
        return false;
    }

    StoreEntry e;
    e.kind = EntryKind::Sandbox;
    e.id = entry_id;
    e.name = name_opt.empty() ? sb_slug : name_opt;
    e.base_repo = to_generic_string(base.repo_root);
    e.store_dir_abs = to_generic_string(sb_dir);
    e.store_dir_rel = to_generic_string(fs::relative(sb_dir, base.cowgit_root, ec));
    e.mount_point_abs = to_generic_string(view_dir);
    e.mount_point_rel = to_generic_string(fs::relative(view_dir, base.cowgit_root, ec));
    e.git_dir_abs = to_generic_string(git_dir);
    e.cow_dir_abs = to_generic_string(cow_dir);
    e.snapshots_dir_abs = to_generic_string(snaps_dir);
    e.meta_dir_abs = to_generic_string(meta_dir);
    e.branch = base.head_branch;
    e.base_commit = base.head_commit;
    e.frontend = resolved_frontend;
    e.include_dirty = include_dirty;

    // For clean sandboxes or managed-repo bases, also inherit configured ignored deps
    if (!include_dirty || base.kind == BaseRepoKind::ManagedCowgit) {
        e.share_ignored = normalize_share_ignored(rcfg.share_ignored, base.repo_root);
    }
    // Composite env submounts (CLI --submount overrides/extends .cowgit.toml [env.*])
    {
        std::vector<std::string> raw_sm = cli_submounts;
        raw_sm.insert(raw_sm.end(), rcfg.env_submounts.begin(), rcfg.env_submounts.end());
        e.env_submounts = normalize_env_submounts(raw_sm, base.repo_root);
    }

    if (!write_entry_state(e, err_out)) {
        fs::remove_all(sb_dir, ec);
        return false;
    }

    MountOptions mopts;
    mopts.frontend = frontend;
    mopts.base_is_managed_repo = (base.kind == BaseRepoKind::ManagedCowgit);
    if (mopts.base_is_managed_repo) {
        mopts.base_repo_cow_dir = base.managed_entry.cow_dir_abs;
    }

    if (!engine_mount(e, mopts, err_out)) {
        cleanup_external_mountpoint(e);
        fs::remove_all(sb_dir, ec);
        return false;
    }

    if (!upsert_registry_entry(base.cowgit_root, e, err_out)) {
        engine_unmount(e, false);
        cleanup_external_mountpoint(e);
        fs::remove_all(sb_dir, ec);
        return false;
    }

    if (entry_out) *entry_out = std::move(e);
    return true;
}

bool destroy_entry_impl(const fs::path &cowgit_root,
                        const StoreEntry &entry,
                        bool force,
                        std::string *err_out) {
    (void)force;
    if (!engine_unmount(entry, false, err_out)) {
        return false;
    }
    if (entry.kind == EntryKind::Worktree) {
        remove_worktree_metadata(entry.base_repo, entry.git_dir_abs);
    }
    cleanup_external_mountpoint(entry);
    std::error_code ec;
    remove_all_force(entry.store_dir_abs, ec);
    if (ec) {
        if (err_out) *err_out = "failed removing store dir: " + ec.message();
        return false;
    }
    return remove_registry_entry(cowgit_root, entry.id, err_out);
}

bool resolve_entry_anywhere(const std::string &id_or_path,
                            const std::string &explicit_store_dir,
                            fs::path *cowgit_root_out,
                            StoreEntry *entry_out,
                            std::string *err_out) {
    std::error_code ec;
    const fs::path cwd = normalize_abs_path(fs::current_path(ec));
    // Try store root from target path first, then from CWD
    std::vector<fs::path> candidates;
    candidates.push_back(resolve_cowgit_root(id_or_path, explicit_store_dir));
    candidates.push_back(resolve_cowgit_root(cwd, explicit_store_dir));
    candidates.push_back(cwd / kCowgitDirName);

    for (const auto &root : candidates) {
        if (fs::is_directory(root, ec)) {
            if (find_registry_entry(root, id_or_path, entry_out)) {
                if (cowgit_root_out) *cowgit_root_out = root;
                return true;
            }
        }
    }
    if (err_out) *err_out = "cowgit entry not found: " + id_or_path;
    return false;
}

int cmd_workspace(const std::vector<std::string> &args,
                  const std::string &explicit_store_dir,
                  bool as_json) {
    if (args.empty() || args[0] != "init") {
        print_error(as_json, "usage: cowgit workspace init [dir]");
        return 2;
    }
    const fs::path target_dir =
        (args.size() >= 2) ? normalize_abs_path(args[1]) : normalize_abs_path(fs::current_path());
    const fs::path cg_root =
        explicit_store_dir.empty() ? (target_dir / kCowgitDirName) : normalize_abs_path(explicit_store_dir);

    std::string err;
    if (!ensure_cowgit_root(cg_root, true, &err)) {
        print_error(as_json, err);
        return 1;
    }
    if (as_json) {
        std::printf("{\"ok\": true, \"workspace_dir\": %s, \"cowgit_root\": %s}\n",
                    json::quote(to_generic_string(target_dir)).c_str(),
                    json::quote(to_generic_string(cg_root)).c_str());
    } else {
        std::printf("Initialized CowGit managed workspace at %s\n"
                    "Store root: %s\n"
                    "All `cowgit clone`, `import`, `worktree`, and `sandbox` commands under this folder\n"
                    "will automatically share this .cowgit/ store and object cache.\n",
                    to_generic_string(target_dir).c_str(),
                    to_generic_string(cg_root).c_str());
    }
    return 0;
}

int cmd_sandbox(const std::vector<std::string> &args,
                const std::string &explicit_store_dir,
                bool as_json) {
    if (args.empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
        std::printf(
            "Usage: cowgit sandbox <subcommand> [args...]\n\n"
            "Subcommands:\n"
            "  create [base] [--name <n>] [--no-dirty] [--frontend <f>]\n"
            "  list [base]\n"
            "  snapshot <id> [--label <text>]\n"
            "  reset <id> [--snapshot <snap_id>]\n"
            "  diff <id> [--stat]\n"
            "  apply <id> [--dry-run]\n"
            "  promote <id> --branch <name>\n"
            "  destroy <id> [--force]\n");
        return args.empty() ? 2 : 0;
    }
    const std::string &sub = args[0];
    std::string err;

    if (sub == "create") {
        std::string base_path = ".";
        std::string name;
        std::string frontend = "auto";
        bool include_dirty = true;
        std::vector<std::string> cli_submounts;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-h" || args[i] == "--help") {
                std::printf("Usage: cowgit sandbox create [base] [--name <n>] [--no-dirty] [--frontend <f>] [--submount <rel=src>]\n");
                return 0;
            } else if (args[i] == "--name" && i + 1 < args.size()) {
                name = args[++i];
            } else if (args[i] == "--frontend" && i + 1 < args.size()) {
                frontend = args[++i];
            } else if (args[i] == "--submount" && i + 1 < args.size()) {
                cli_submounts.push_back(args[++i]);
            } else if (args[i] == "--no-dirty") {
                include_dirty = false;
            } else if (!args[i].empty() && args[i][0] != '-') {
                base_path = args[i];
            } else {
                print_error(as_json, "unknown option: " + args[i]);
                return 2;
            }
        }
        StoreEntry e;
        if (!create_sandbox_impl(base_path, explicit_store_dir, name, include_dirty,
                                 frontend, &e, &err, cli_submounts)) {
            print_error(as_json, err);
            return 1;
        }
        const std::string warn = engine_last_mount_warning();
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"name\": %s, \"view_path\": %s, "
                        "\"base_repo\": %s, \"git_dir\": %s, \"cow_dir\": %s, \"frontend\": %s",
                        json::quote(e.id).c_str(),
                        json::quote(e.name).c_str(),
                        json::quote(e.mount_point_abs).c_str(),
                        json::quote(e.base_repo).c_str(),
                        json::quote(e.git_dir_abs).c_str(),
                        json::quote(e.cow_dir_abs).c_str(),
                        json::quote(e.frontend).c_str());
            if (!warn.empty()) {
                std::printf(", \"warning\": %s", json::quote(warn).c_str());
            }
            std::printf("}\n");
        } else {
            std::printf("Created sandbox %s\n  view : %s\n  base : %s\n  cow  : %s\n",
                        e.id.c_str(), e.mount_point_abs.c_str(),
                        e.base_repo.c_str(), e.cow_dir_abs.c_str());
            if (!warn.empty()) {
                std::fprintf(stderr, "Warning: %s\n", warn.c_str());
            }
        }
        return 0;
    }

    if (sub == "list") {
        if (args.size() >= 2 && (args[1] == "-h" || args[1] == "--help")) {
            std::printf("Usage: cowgit sandbox list [base]\n");
            return 0;
        }
        const fs::path base_p = (args.size() >= 2 && args[1][0] != '-') ? fs::path(args[1]) : fs::current_path();
        const fs::path cg_root = resolve_cowgit_root(base_p, explicit_store_dir);
        std::vector<StoreEntry> all;
        load_registry(cg_root, &all);
        std::vector<StoreEntry> sbs;
        for (auto &e : all) {
            if (e.kind == EntryKind::Sandbox) sbs.push_back(std::move(e));
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"sandboxes\": [");
            for (std::size_t i = 0; i < sbs.size(); ++i) {
                const MountStatus st = engine_status(sbs[i]);
                std::vector<CowChange> changes;
                scan_cow_changes(sbs[i].base_repo, sbs[i].cow_dir_abs, &changes);
                if (i > 0) std::printf(", ");
                std::printf("{\"id\": %s, \"name\": %s, \"view_path\": %s, \"mounted\": %s, \"changes\": %zu}",
                            json::quote(sbs[i].id).c_str(),
                            json::quote(sbs[i].name).c_str(),
                            json::quote(sbs[i].mount_point_abs).c_str(),
                            st.mounted ? "true" : "false",
                            changes.size());
            }
            std::printf("]}\n");
        } else {
            if (sbs.empty()) {
                std::printf("No sandboxes found in %s\n", to_generic_string(cg_root).c_str());
            }
            for (const auto &e : sbs) {
                const MountStatus st = engine_status(e);
                std::vector<CowChange> changes;
                scan_cow_changes(e.base_repo, e.cow_dir_abs, &changes);
                std::printf("%-36s  %-9s  changes=%-4zu  %s\n",
                            e.id.c_str(), st.mounted ? "mounted" : "unmounted",
                            changes.size(), e.mount_point_abs.c_str());
            }
        }
        return 0;
    }

    if (args.size() >= 2 && (args[1] == "-h" || args[1] == "--help")) {
        std::printf("Usage: cowgit sandbox %s <id> [options]\n", sub.c_str());
        return 0;
    }
    if (args.size() < 2) {
        print_error(as_json, "missing sandbox id for: cowgit sandbox " + sub);
        return 2;
    }

    fs::path cg_root;
    StoreEntry entry;
    if (!resolve_entry_anywhere(args[1], explicit_store_dir, &cg_root, &entry, &err)) {
        print_error(as_json, err);
        return 1;
    }

    if (sub == "snapshot") {
        std::string label;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--label" && i + 1 < args.size()) label = args[++i];
        }
        const bool need_quiesce = is_block_overlay_cow(entry.cow_dir_abs) && engine_status(entry).mounted;
        if (need_quiesce && !engine_unmount(entry, false, &err)) {
            print_error(as_json, err);
            return 1;
        }
        SnapshotInfo snap;
        const bool snap_ok = create_cow_snapshot(entry.cow_dir_abs, entry.snapshots_dir_abs,
                                                 entry.git_dir_abs, label, &snap, &err);
        if (need_quiesce) {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            std::string rem_err;
            if (!engine_mount(entry, mopts, &rem_err) && snap_ok) {
                print_error(as_json, "snapshot created but remount failed: " + rem_err);
                return 1;
            }
        }
        if (!snap_ok) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"sandbox_id\": %s, \"snapshot_id\": %s, \"label\": %s, \"head_commit\": %s}\n",
                        json::quote(entry.id).c_str(),
                        json::quote(snap.id).c_str(),
                        json::quote(snap.label).c_str(),
                        json::quote(snap.head_commit).c_str());
        } else {
            std::printf("Snapshot %s created for sandbox %s\n", snap.id.c_str(), entry.id.c_str());
        }
        return 0;
    }

    if (sub == "reset") {
        std::string snap_id;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--snapshot" && i + 1 < args.size()) snap_id = args[++i];
        }
        const bool was_mounted = engine_status(entry).mounted;
#ifndef __APPLE__
        if (was_mounted) {
            if (!engine_unmount(entry, false, &err)) {
                print_error(as_json, err);
                return 1;
            }
        }
#endif
        if (!reset_cow_to_snapshot(entry.cow_dir_abs, entry.snapshots_dir_abs,
                                   entry.git_dir_abs, snap_id, &err)) {
            print_error(as_json, err);
            return 1;
        }
#ifndef __APPLE__
        if (was_mounted) {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            if (!engine_mount(entry, mopts, &err)) {
                print_error(as_json, err);
                return 1;
            }
        }
#else
        (void)was_mounted;
#endif
        if (as_json) {
            std::printf("{\"ok\": true, \"sandbox_id\": %s, \"snapshot_id\": %s}\n",
                        json::quote(entry.id).c_str(),
                        json::quote(snap_id.empty() ? "initial" : snap_id).c_str());
        } else {
            std::printf("Reset sandbox %s to %s\n",
                        entry.id.c_str(), snap_id.empty() ? "initial state" : snap_id.c_str());
        }
        return 0;
    }

    if (sub == "diff") {
        bool stat_only = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--stat") stat_only = true;
        }
        std::vector<CowChange> changes;
        std::size_t ignored_env_changes = 0;
        std::string diff_text;
        if (!format_cow_diff(entry.base_repo, entry.cow_dir_abs, stat_only,
                             &changes, &diff_text, &err, &ignored_env_changes)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"sandbox_id\": %s, \"env_paths_count\": %zu, \"changes\": [",
                        json::quote(entry.id).c_str(), ignored_env_changes);
            for (std::size_t i = 0; i < changes.size(); ++i) {
                if (i > 0) std::printf(", ");
                std::printf("{\"path\": %s, \"kind\": %s, \"size\": %llu}",
                            json::quote(changes[i].rel_path).c_str(),
                            json::quote(change_kind_name(changes[i].kind)).c_str(),
                            static_cast<unsigned long long>(changes[i].size));
            }
            std::printf("], \"diff\": %s}\n", json::quote(diff_text).c_str());
        } else {
            if (changes.empty()) {
                std::printf("(no changes in sandbox %s)\n", entry.id.c_str());
            } else {
                std::fwrite(diff_text.data(), 1, diff_text.size(), stdout);
            }
            if (ignored_env_changes > 0) {
                std::printf("Ignored %zu env path(s) under env submounts\n", ignored_env_changes);
            }
        }
        return 0;
    }

    if (sub == "apply") {
        bool dry_run = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--dry-run") dry_run = true;
        }
        std::vector<CowChange> applied;
        std::size_t ignored_env_changes = 0;
        if (!apply_cow_changes(entry.base_repo, entry.cow_dir_abs, entry.base_repo,
                               dry_run, &applied, &err, &ignored_env_changes)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"sandbox_id\": %s, \"target\": %s, \"dry_run\": %s, \"applied_count\": %zu, \"env_paths_count\": %zu}\n",
                        json::quote(entry.id).c_str(),
                        json::quote(entry.base_repo).c_str(),
                        dry_run ? "true" : "false",
                        applied.size(), ignored_env_changes);
        } else {
            std::printf("%s %zu change(s) from %s -> %s\n",
                        dry_run ? "Would apply" : "Applied",
                        applied.size(), entry.id.c_str(), entry.base_repo.c_str());
            if (ignored_env_changes > 0) {
                std::printf("Ignored %zu env path(s) under env submounts\n", ignored_env_changes);
            }
        }
        return 0;
    }

    if (sub == "promote") {
        std::string branch;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if ((args[i] == "--branch" || args[i] == "-b") && i + 1 < args.size()) {
                branch = args[++i];
            }
        }
        if (branch.empty()) {
            print_error(as_json, "usage: cowgit sandbox promote <id> --branch <name>");
            return 2;
        }
        if (!promote_sandbox_to_branch(entry.base_repo, entry.git_dir_abs, branch, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"sandbox_id\": %s, \"base_repo\": %s, \"branch\": %s}\n",
                        json::quote(entry.id).c_str(),
                        json::quote(entry.base_repo).c_str(),
                        json::quote(branch).c_str());
        } else {
            std::printf("Promoted sandbox %s commits to branch '%s' in %s\n",
                        entry.id.c_str(), branch.c_str(), entry.base_repo.c_str());
        }
        return 0;
    }

    if (sub == "destroy") {
        bool force = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--force" || args[i] == "-f") force = true;
        }
        if (!destroy_entry_impl(cg_root, entry, force, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"destroyed\": %s}\n", json::quote(entry.id).c_str());
        } else {
            std::printf("Destroyed sandbox %s\n", entry.id.c_str());
        }
        return 0;
    }

    print_error(as_json, "unknown sandbox subcommand: " + sub);
    return 2;
}

int cmd_run(const std::vector<std::string> &args,
            const std::string &explicit_store_dir,
            bool as_json) {
    std::string name;
    bool keep = false;
    bool include_dirty = true;
    std::string on_exit = "ask"; // ask | apply | discard | keep
    std::vector<std::string> cmd_argv;

    for (std::size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--") {
            for (std::size_t j = i + 1; j < args.size(); ++j) cmd_argv.push_back(args[j]);
            break;
        }
        if (args[i] == "-h" || args[i] == "--help") {
            std::printf(
                "Usage: cowgit run [--name <n>] [--keep] [--no-dirty] "
                "[--on-exit ask|apply|discard|keep] [--] <cmd...>\n\n"
                "Runs <cmd...> inside an isolated Copy-on-Write sandbox of the current Git repository.\n");
            return 0;
        }
        if (args[i] == "--name" && i + 1 < args.size()) {
            name = args[++i];
        } else if (args[i] == "--keep") {
            keep = true;
            on_exit = "keep";
        } else if (args[i] == "--no-dirty") {
            include_dirty = false;
        } else if (args[i] == "--on-exit" && i + 1 < args.size()) {
            on_exit = args[++i];
        } else {
            for (std::size_t j = i; j < args.size(); ++j) cmd_argv.push_back(args[j]);
            break;
        }
    }
    if (cmd_argv.empty()) {
        print_error(as_json, "usage: cowgit run [--name <n>] [--keep] [--no-dirty] [--on-exit ask|apply|discard|keep] [--] <cmd...>");
        return 2;
    }

    StoreEntry sb;
    std::string err;
    if (!create_sandbox_impl(".", explicit_store_dir, name.empty() ? "run" : name,
                             include_dirty, "auto", &sb, &err)) {
        print_error(as_json, err);
        return 1;
    }

    const fs::path cg_root = resolve_cowgit_root(sb.base_repo, explicit_store_dir);
    if (!as_json) {
        std::fprintf(stderr, "[cowgit] Running in isolated COW sandbox: %s (base untouched: %s)\n",
                     sb.mount_point_abs.c_str(), sb.base_repo.c_str());
    }

    const int child_rc = run_interactive_process(cmd_argv, sb.mount_point_abs);

    std::vector<CowChange> changes;
    scan_cow_changes(sb.base_repo, sb.cow_dir_abs, &changes);

    if (on_exit == "ask" && !as_json) {
        if (changes.empty()) {
            on_exit = "discard";
            std::fprintf(stderr, "[cowgit] Sandbox finished (exit=%d, 0 file changes). Cleaning up.\n", child_rc);
        } else {
            while (true) {
                std::fprintf(stderr,
                             "\n[cowgit] Sandbox finished (exit=%d, %zu file(s) changed, original repo untouched).\n"
                             "  [d] View diff  [a] Apply to %s  [k] Keep sandbox  [x] Discard\n> ",
                             child_rc, changes.size(), sb.base_repo.c_str());
                std::fflush(stderr);
                std::string line;
                if (!std::getline(std::cin, line)) {
                    on_exit = "keep";
                    break;
                }
                if (line == "d" || line == "D") {
                    std::string diff_txt;
                    format_cow_diff(sb.base_repo, sb.cow_dir_abs, false, nullptr, &diff_txt);
                    std::fwrite(diff_txt.data(), 1, diff_txt.size(), stdout);
                    continue;
                }
                if (line == "a" || line == "A") { on_exit = "apply"; break; }
                if (line == "x" || line == "X") { on_exit = "discard"; break; }
                if (line == "k" || line == "K") { on_exit = "keep"; break; }
            }
        }
    }

    if (on_exit == "apply") {
        std::vector<CowChange> applied;
        if (!apply_cow_changes(sb.base_repo, sb.cow_dir_abs, sb.base_repo, false, &applied, &err)) {
            print_error(as_json, "apply failed (sandbox kept at " + sb.id + "): " + err);
            return 1;
        }
        if (!keep) destroy_entry_impl(cg_root, sb, true, nullptr);
        if (as_json) {
            std::printf("{\"ok\": true, \"exit_code\": %d, \"action\": \"apply\", \"applied_count\": %zu}\n",
                        child_rc, applied.size());
        } else {
            std::fprintf(stderr, "[cowgit] Applied %zu change(s) to %s and cleaned up sandbox.\n",
                         applied.size(), sb.base_repo.c_str());
        }
    } else if (on_exit == "discard") {
        destroy_entry_impl(cg_root, sb, true, nullptr);
        if (as_json) {
            std::printf("{\"ok\": true, \"exit_code\": %d, \"action\": \"discard\", \"changes\": %zu}\n",
                        child_rc, changes.size());
        } else if (!changes.empty()) {
            std::fprintf(stderr, "[cowgit] Discarded %zu sandbox change(s); original repo untouched.\n",
                         changes.size());
        }
    } else {
        if (as_json) {
            std::printf("{\"ok\": true, \"exit_code\": %d, \"action\": \"keep\", \"sandbox_id\": %s, \"view_path\": %s, \"changes\": %zu}\n",
                        child_rc, json::quote(sb.id).c_str(), json::quote(sb.mount_point_abs).c_str(), changes.size());
        } else {
            std::fprintf(stderr, "[cowgit] Kept sandbox %s at %s (%zu change(s)).\n",
                         sb.id.c_str(), sb.mount_point_abs.c_str(), changes.size());
        }
    }

    return child_rc;
}

int cmd_worktree(const std::vector<std::string> &args,
                 const std::string &explicit_store_dir,
                 bool as_json) {
    if (args.empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
        std::printf(
            "Usage: cowgit worktree <subcommand> [args...]\n\n"
            "Subcommands:\n"
            "  add [path] [-b <branch>] [ref] [--share-ignored <p>] [--base <dir>] [--frontend <f>]\n"
            "  list [base]\n"
            "  remove <id|path> [--force]\n"
            "  mount <id|path>\n"
            "  unmount <id|path>\n");
        return args.empty() ? 2 : 0;
    }
    const std::string &sub = args[0];
    std::string err;

    if (sub == "add") {
        std::string explicit_path;
        std::string branch;
        bool create_branch = false;
        std::string start_ref = "HEAD";
        std::string base_opt = ".";
        std::string frontend = "auto";
        std::vector<std::string> cli_share;
        std::vector<std::string> cli_submounts;

        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-h" || args[i] == "--help") {
                std::printf("Usage: cowgit worktree add [path] [-b <branch>] [ref] [--share-ignored <p>] [--base <dir>] [--frontend <f>] [--submount <rel=src>]\n");
                return 0;
            } else if (args[i] == "-b" && i + 1 < args.size()) {
                branch = args[++i];
                create_branch = true;
            } else if (args[i] == "--base" && i + 1 < args.size()) {
                base_opt = args[++i];
            } else if (args[i] == "--frontend" && i + 1 < args.size()) {
                frontend = args[++i];
            } else if (args[i] == "--share-ignored" && i + 1 < args.size()) {
                cli_share.push_back(args[++i]);
            } else if (args[i] == "--submount" && i + 1 < args.size()) {
                cli_submounts.push_back(args[++i]);
            } else if (!args[i].empty() && args[i][0] != '-') {
                if (explicit_path.empty()) explicit_path = args[i];
                else start_ref = args[i];
            } else {
                print_error(as_json, "unknown option: " + args[i]);
                return 2;
            }
        }

        BaseRepoInfo base;
        if (!detect_base_repo(base_opt, explicit_store_dir, &base, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (!ensure_cowgit_root(base.cowgit_root, false, &err)) {
            print_error(as_json, err);
            return 1;
        }
        ensure_cowgit_excluded(base);

        const std::string repo_slug = sanitize_slug(base.repo_root.filename().string(), "repo");
        const std::string wt_label = !branch.empty()
                                         ? sanitize_slug(branch, "wt")
                                         : (!explicit_path.empty()
                                                ? sanitize_slug(fs::path(explicit_path).filename().string(), "wt")
                                                : "wt");
        const std::string short_id = generate_short_id(base.repo_root.string() + wt_label);
        const std::string entry_id = repo_slug + "__" + wt_label + "-" + short_id;

        const fs::path wt_store = base.cowgit_root / "worktrees" / entry_id;
        const RepoCowgitConfig rcfg = load_repo_config(base.repo_root);
        fs::path mount_point;
        if (!resolve_entry_mount_point(base.repo_root, wt_store / "view", rcfg, entry_id,
                                       explicit_path, &mount_point, &err)) {
            print_error(as_json, err);
            return 1;
        }
        const fs::path cow_dir = wt_store / "cow";
        const fs::path snaps_dir = wt_store / "snapshots";
        const fs::path meta_dir = wt_store / "meta";

        std::error_code ec;
        fs::create_directories(cow_dir, ec);
        fs::create_directories(snaps_dir, ec);
        fs::create_directories(meta_dir, ec);

        // Merge repo config (.cowgit.toml / .cursor/worktrees.json) + workspace config + CLI flags
        std::vector<std::string> raw_ignored = cli_share;
        raw_ignored.insert(raw_ignored.end(), rcfg.share_ignored.begin(), rcfg.share_ignored.end());
        WorkspaceConfig wcfg;
        if (load_workspace_config(base.cowgit_root, &wcfg)) {
            raw_ignored.insert(raw_ignored.end(),
                               wcfg.default_share_ignored.begin(),
                               wcfg.default_share_ignored.end());
        }
        const std::vector<std::string> share_ignored =
            normalize_share_ignored(raw_ignored, base.repo_root);

        const std::string resolved_frontend =
            (frontend.empty() || frontend == "auto") ? default_platform_frontend() : frontend;
#ifdef _WIN32
        const bool disable_symlinks = (resolved_frontend == "winfsp");
#else
        const bool disable_symlinks = false;
#endif

        fs::path wt_git_dir;
        if (!create_worktree_metadata(base, entry_id, branch, create_branch,
                                      start_ref, mount_point, &wt_git_dir, &err,
                                      disable_symlinks)) {
            fs::remove_all(wt_store, ec);
            print_error(as_json, err);
            return 1;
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
        e.frontend = resolved_frontend;
        e.include_dirty = false;
        e.share_ignored = share_ignored;
        {
            std::vector<std::string> raw_sm = cli_submounts;
            raw_sm.insert(raw_sm.end(), rcfg.env_submounts.begin(), rcfg.env_submounts.end());
            e.env_submounts = normalize_env_submounts(raw_sm, base.repo_root);
        }

        if (!write_entry_state(e, &err)) {
            remove_worktree_metadata(base.repo_root, wt_git_dir);
            fs::remove_all(wt_store, ec);
            print_error(as_json, err);
            return 1;
        }

        MountOptions mopts;
        mopts.frontend = frontend;
        if (!engine_mount(e, mopts, &err)) {
            remove_worktree_metadata(base.repo_root, wt_git_dir);
            cleanup_external_mountpoint(e);
            fs::remove_all(wt_store, ec);
            print_error(as_json, err);
            return 1;
        }

        upsert_registry_entry(base.cowgit_root, e);

        const std::string warn = engine_last_mount_warning();
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"path\": %s, \"branch\": %s, \"frontend\": %s, \"share_ignored\": %s",
                        json::quote(e.id).c_str(),
                        json::quote(e.mount_point_abs).c_str(),
                        json::quote(e.branch).c_str(),
                        json::quote(e.frontend).c_str(),
                        json::string_array(e.share_ignored).c_str());
            if (!warn.empty()) {
                std::printf(", \"warning\": %s", json::quote(warn).c_str());
            }
            std::printf("}\n");
        } else {
            std::printf("Created COW worktree %s\n  path   : %s\n  branch : %s\n",
                        e.id.c_str(), e.mount_point_abs.c_str(),
                        e.branch.empty() ? "(detached)" : e.branch.c_str());
            if (!e.share_ignored.empty()) {
                std::printf("  shared : %s\n", json::string_array(e.share_ignored).c_str());
            }
            if (!warn.empty()) {
                std::fprintf(stderr, "Warning: %s\n", warn.c_str());
            }
        }
        return 0;
    }

    if (sub == "list") {
        if (args.size() >= 2 && (args[1] == "-h" || args[1] == "--help")) {
            std::printf("Usage: cowgit worktree list [base]\n");
            return 0;
        }
        const fs::path base_p = (args.size() >= 2 && args[1][0] != '-') ? fs::path(args[1]) : fs::current_path();
        const fs::path cg_root = resolve_cowgit_root(base_p, explicit_store_dir);
        std::vector<StoreEntry> all;
        load_registry(cg_root, &all);
        if (as_json) {
            std::printf("{\"ok\": true, \"worktrees\": [");
            bool first = true;
            for (const auto &e : all) {
                if (e.kind != EntryKind::Worktree) continue;
                const MountStatus st = engine_status(e);
                if (!first) std::printf(", ");
                first = false;
                std::printf("{\"id\": %s, \"path\": %s, \"branch\": %s, \"mounted\": %s}",
                            json::quote(e.id).c_str(),
                            json::quote(e.mount_point_abs).c_str(),
                            json::quote(e.branch).c_str(),
                            st.mounted ? "true" : "false");
            }
            std::printf("]}\n");
        } else {
            for (const auto &e : all) {
                if (e.kind != EntryKind::Worktree) continue;
                const MountStatus st = engine_status(e);
                std::printf("%-36s  %-9s  %-16s  %s\n",
                            e.id.c_str(), st.mounted ? "mounted" : "unmounted",
                            e.branch.empty() ? "(detached)" : e.branch.c_str(),
                            e.mount_point_abs.c_str());
            }
        }
        return 0;
    }

    if (args.size() < 2) {
        print_error(as_json, "missing worktree id/path for: cowgit worktree " + sub);
        return 2;
    }

    fs::path cg_root;
    StoreEntry entry;
    if (!resolve_entry_anywhere(args[1], explicit_store_dir, &cg_root, &entry, &err)) {
        print_error(as_json, err);
        return 1;
    }

    if (sub == "remove") {
        if (!destroy_entry_impl(cg_root, entry, true, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"removed\": %s}\n", json::quote(entry.id).c_str());
        } else {
            std::printf("Removed worktree %s\n", entry.id.c_str());
        }
        return 0;
    }
    if (sub == "mount") {
        MountOptions mopts;
        mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
        if (!engine_mount(entry, mopts, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) std::printf("{\"ok\": true, \"mounted\": %s}\n", json::quote(entry.mount_point_abs).c_str());
        else std::printf("Mounted worktree %s at %s\n", entry.id.c_str(), entry.mount_point_abs.c_str());
        return 0;
    }
    if (sub == "unmount") {
        if (!engine_unmount(entry, true, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) std::printf("{\"ok\": true, \"unmounted\": %s}\n", json::quote(entry.mount_point_abs).c_str());
        else std::printf("Unmounted worktree %s\n", entry.id.c_str());
        return 0;
    }

    print_error(as_json, "unknown worktree subcommand: " + sub);
    return 2;
}

int cmd_clone_or_import(bool is_import,
                        const std::vector<std::string> &args,
                        const std::string &explicit_store_dir,
                        bool as_json) {
    std::string src;
    std::string dest;
    std::string frontend = "auto";
    bool full_clone = is_import;
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--full") full_clone = true;
        else if (args[i] == "--frontend" && i + 1 < args.size()) frontend = args[++i];
        else if (!args[i].empty() && args[i][0] != '-') {
            if (src.empty()) src = args[i];
            else if (dest.empty()) dest = args[i];
        }
    }
    if (src.empty()) {
        print_error(as_json, is_import ? "usage: cowgit import <src-repo> [dest]"
                                       : "usage: cowgit clone <url> [dir] [--full]");
        return 2;
    }

    const std::string repo_name = dest.empty()
                                      ? derive_repo_name_from_url(src)
                                      : sanitize_slug(fs::path(dest).filename().string(), "repo");
    const fs::path mount_point = dest.empty()
                                     ? normalize_abs_path(fs::current_path() / repo_name)
                                     : normalize_abs_path(dest);
    const fs::path cg_root = resolve_cowgit_root(mount_point, explicit_store_dir);

    std::string err;
    if (!ensure_cowgit_root(cg_root, false, &err)) {
        print_error(as_json, err);
        return 1;
    }

    const std::string entry_id = repo_name + "-" + generate_short_id(mount_point.string());
    const fs::path repo_store = cg_root / "repos" / entry_id;
    const fs::path git_dir = repo_store / ".git";
    const fs::path cow_dir = repo_store / "cow";
    const fs::path snaps_dir = repo_store / "snapshots";
    const fs::path meta_dir = repo_store / "meta";

    std::error_code ec;
    fs::create_directories(cow_dir, ec);
    fs::create_directories(snaps_dir, ec);
    fs::create_directories(meta_dir, ec);

    const std::string resolved_frontend =
        (frontend.empty() || frontend == "auto") ? default_platform_frontend() : frontend;
#ifdef _WIN32
    const bool disable_symlinks = (resolved_frontend == "winfsp");
#else
    const bool disable_symlinks = false;
#endif
    const std::string clone_src = is_import ? normalize_abs_path(src).string() : src;
    if (!git_partial_clone_gitdir(clone_src, git_dir, full_clone, &err, disable_symlinks)) {
        fs::remove_all(repo_store, ec);
        print_error(as_json, err);
        return 1;
    }

    StoreEntry e;
    e.kind = EntryKind::Repo;
    e.id = entry_id;
    e.name = repo_name;
    e.base_repo = to_generic_string(mount_point);
    e.store_dir_abs = to_generic_string(repo_store);
    e.store_dir_rel = to_generic_string(fs::relative(repo_store, cg_root, ec));
    e.mount_point_abs = to_generic_string(mount_point);
    e.mount_point_rel = to_generic_string(fs::relative(mount_point, cg_root, ec));
    e.git_dir_abs = to_generic_string(git_dir);
    e.cow_dir_abs = to_generic_string(cow_dir);
    e.snapshots_dir_abs = to_generic_string(snaps_dir);
    e.meta_dir_abs = to_generic_string(meta_dir);
    e.frontend = resolved_frontend;

    if (!write_entry_state(e, &err)) {
        fs::remove_all(repo_store, ec);
        print_error(as_json, err);
        return 1;
    }

    MountOptions mopts;
    mopts.frontend = frontend;
    if (!engine_mount(e, mopts, &err)) {
        fs::remove_all(repo_store, ec);
        print_error(as_json, err);
        return 1;
    }

    upsert_registry_entry(cg_root, e);

    if (as_json) {
        std::printf("{\"ok\": true, \"id\": %s, \"path\": %s, \"store_dir\": %s, \"restore_cmd\": %s}\n",
                    json::quote(e.id).c_str(),
                    json::quote(e.mount_point_abs).c_str(),
                    json::quote(e.store_dir_abs).c_str(),
                    json::quote("cowgit restore \"" + e.mount_point_abs + "\"").c_str());
    } else {
        std::printf("CowGit repository ready at %s\n"
                    "  store   : %s\n"
                    "  restore : Convert back to standard Git anytime with:\n"
                    "            cowgit restore \"%s\"\n",
                    e.mount_point_abs.c_str(),
                    e.store_dir_abs.c_str(),
                    e.mount_point_abs.c_str());
    }
    return 0;
}

int cmd_restore(const std::vector<std::string> &args,
                const std::string &explicit_store_dir,
                bool as_json) {
    if (args.empty()) {
        print_error(as_json, "usage: cowgit restore <id|path>");
        return 2;
    }
    fs::path cg_root;
    StoreEntry entry;
    std::string err;
    if (!resolve_entry_anywhere(args[0], explicit_store_dir, &cg_root, &entry, &err)) {
        print_error(as_json, err);
        return 1;
    }
    if (entry.kind != EntryKind::Repo) {
        print_error(as_json, "restore only applies to managed repos (use 'sandbox apply' or 'worktree remove')");
        return 2;
    }

    const fs::path mp(entry.mount_point_abs);
    std::error_code ec;
    std::vector<CowChange> applied;
#ifdef __APPLE__
    const fs::path stashed = fs::path(entry.meta_dir_abs) / "apfs-stashed-view";
    if (fs::is_directory(stashed, ec)) {
        if (!prepare_mountpoint_for_mount(mp, true, &err)) {
            print_error(as_json, err);
            return 1;
        }
        fs::rename(stashed, mp, ec);
        if (ec) {
            print_error(as_json, "failed restoring stashed APFS working tree: " + ec.message());
            return 1;
        }
    } else if (!fs::is_directory(mp, ec)) {
        if (!prepare_mountpoint_for_mount(mp, false, &err)) {
            print_error(as_json, err);
            return 1;
        }
    } else {
        fs::remove(mp / "_COWGIT_NOT_MOUNTED.txt", ec);
    }
    fs::remove(fs::path(entry.meta_dir_abs) / "apfs.mounted", ec);
    if (fs::exists(mp / ".git", ec)) {
        remove_all_force(mp / ".git", ec);
    }
    fs::rename(entry.git_dir_abs, mp / ".git", ec);
    if (ec) {
        print_error(as_json, "failed moving .git back: " + ec.message());
        return 1;
    }
    if (!apply_cow_changes(mp, entry.cow_dir_abs, mp, false, &applied, &err)) {
        print_error(as_json, "failed reapplying cow edits: " + err);
        return 1;
    }
#else
    const bool block_overlay = is_block_overlay_cow(entry.cow_dir_abs);
    const fs::path restore_stage = fs::path(entry.meta_dir_abs) / "restore-stage";
    if (block_overlay) {
        if (!engine_status(entry).mounted) {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            if (!engine_mount(entry, mopts, &err)) {
                print_error(as_json, "failed mounting block-overlay repo to extract uncommitted edits: " + err);
                return 1;
            }
        }
        if (!stage_view_changes_for_restore(mp, entry.cow_dir_abs, restore_stage, &applied, &err)) {
            print_error(as_json, err);
            return 1;
        }
    }

    if (!engine_unmount(entry, false, &err)) {
        print_error(as_json, err);
        return 1;
    }

    if (!prepare_mountpoint_for_mount(mp, false, &err)) {
        print_error(as_json, err);
        return 1;
    }

    // Move real .git back into mountpoint
    fs::rename(entry.git_dir_abs, mp / ".git", ec);
    if (ec) {
        print_error(as_json, "failed moving .git back: " + ec.message());
        return 1;
    }

    // Materialize tracked working tree via native git checkout
    auto co = run_process({"git", "checkout", "-f", "HEAD"}, mp);
    if (co.exit_code != 0) {
        print_error(as_json, "git checkout HEAD failed during restore: " + co.stderr_str);
        return 1;
    }

    // Re-apply COW edits & deletions on top
    if (block_overlay) {
        if (!apply_staged_restore_changes(restore_stage, applied, mp, &err)) {
            print_error(as_json, "failed reapplying staged block-overlay edits: " + err);
            return 1;
        }
    } else if (!apply_cow_changes(mp, entry.cow_dir_abs, mp, false, &applied, &err)) {
        print_error(as_json, "failed reapplying cow edits: " + err);
        return 1;
    }
#endif

    remove_all_force(entry.store_dir_abs, ec);
    remove_registry_entry(cg_root, entry.id);

    if (as_json) {
        std::printf("{\"ok\": true, \"restored\": %s, \"reapplied_changes\": %zu}\n",
                    json::quote(entry.mount_point_abs).c_str(), applied.size());
    } else {
        std::printf("Restored standard standalone Git repository at %s (%zu COW edit(s) preserved).\n",
                    entry.mount_point_abs.c_str(), applied.size());
    }
    return 0;
}

int cmd_list(const std::vector<std::string> &args,
             const std::string &explicit_store_dir,
             bool as_json) {
    bool global_mode = false;
    bool as_tsv = false;
    std::string target_arg;
    for (const auto &a : args) {
        if (a == "-h" || a == "--help") {
            std::printf("Usage: cowgit list [dir] [--global] [--tsv]\n");
            return 0;
        } else if (a == "--global" || a == "-g") {
            global_mode = true;
        } else if (a == "--tsv") {
            as_tsv = true;
        } else if (!a.empty() && a[0] != '-') {
            target_arg = a;
        }
    }

    if (global_mode) {
        std::vector<fs::path> roots = load_global_cowgit_roots();
        // Also include the local store discovered from CWD/target if not yet registered.
        std::error_code ec;
        const fs::path probe = target_arg.empty() ? fs::current_path(ec) : fs::path(target_arg);
        bool found_local = false;
        const fs::path local_root = resolve_cowgit_root(probe, explicit_store_dir, &found_local, true);
        if (found_local) {
            const std::string ls = to_generic_string(normalize_abs_path(local_root));
            bool dup = false;
            for (const auto &r : roots) {
                if (to_generic_string(r) == ls) { dup = true; break; }
            }
            if (!dup) roots.push_back(normalize_abs_path(local_root));
        }

        struct GlobalItem {
            std::string cowgit_root;
            StoreEntry entry;
            MountStatus st;
        };
        std::vector<GlobalItem> items;
        for (const auto &r : roots) {
            std::vector<StoreEntry> entries;
            load_registry(r, &entries);
            for (auto &e : entries) {
                MountStatus st = engine_status(e);
                items.push_back({to_generic_string(r), std::move(e), std::move(st)});
            }
        }

        if (as_tsv) {
            // Format: kind\tmounted\tfrontend\tpid\tid\tmount_point\tbase_repo\tcowgit_root
            for (const auto &it : items) {
                std::printf("%s\t%d\t%s\t%lld\t%s\t%s\t%s\t%s\n",
                            entry_kind_name(it.entry.kind),
                            it.st.mounted ? 1 : 0,
                            it.st.frontend.c_str(),
                            it.st.pid,
                            it.entry.id.c_str(),
                            it.entry.mount_point_abs.c_str(),
                            it.entry.base_repo.c_str(),
                            it.cowgit_root.c_str());
            }
            return 0;
        }
        if (as_json) {
            std::size_t active_count = 0, managed_repo_count = 0;
            for (const auto &it : items) {
                if (it.st.mounted) ++active_count;
                if (it.entry.kind == EntryKind::Repo) ++managed_repo_count;
            }
            std::printf("{\"ok\": true, \"global\": true, \"stores\": %zu, \"active_mounts\": %zu, \"managed_repos\": %zu, \"entries\": [",
                        roots.size(), active_count, managed_repo_count);
            for (std::size_t i = 0; i < items.size(); ++i) {
                if (i > 0) std::printf(", ");
                std::printf("{\"kind\": %s, \"id\": %s, \"mounted\": %s, \"frontend\": %s, \"pid\": %lld, \"path\": %s, \"base_repo\": %s, \"cowgit_root\": %s}",
                            json::quote(entry_kind_name(items[i].entry.kind)).c_str(),
                            json::quote(items[i].entry.id).c_str(),
                            items[i].st.mounted ? "true" : "false",
                            json::quote(items[i].st.frontend).c_str(),
                            items[i].st.pid,
                            json::quote(items[i].entry.mount_point_abs).c_str(),
                            json::quote(items[i].entry.base_repo).c_str(),
                            json::quote(items[i].cowgit_root).c_str());
            }
            std::printf("]}\n");
            return 0;
        }
        std::printf("Global CowGit Index (%zu store(s), %zu entry/entries)\n", roots.size(), items.size());
        for (const auto &it : items) {
            std::printf("  [%-8s]  %-36s  %-9s  (%-6s)  %s\n",
                        entry_kind_name(it.entry.kind), it.entry.id.c_str(),
                        it.st.mounted ? "mounted" : "unmounted",
                        it.st.frontend.c_str(),
                        it.entry.mount_point_abs.c_str());
        }
        return 0;
    }

    const fs::path p = !target_arg.empty() ? fs::path(target_arg) : fs::current_path();
    const fs::path cg_root = resolve_cowgit_root(p, explicit_store_dir, nullptr, true);
    std::vector<StoreEntry> entries;
    load_registry(cg_root, &entries);
    if (as_tsv) {
        for (const auto &e : entries) {
            const MountStatus st = engine_status(e);
            std::printf("%s\t%d\t%s\t%lld\t%s\t%s\t%s\t%s\n",
                        entry_kind_name(e.kind),
                        st.mounted ? 1 : 0,
                        st.frontend.c_str(),
                        st.pid,
                        e.id.c_str(),
                        e.mount_point_abs.c_str(),
                        e.base_repo.c_str(),
                        to_generic_string(cg_root).c_str());
        }
        return 0;
    }
    if (as_json) {
        std::printf("{\"ok\": true, \"cowgit_root\": %s, \"entries\": [",
                    json::quote(to_generic_string(cg_root)).c_str());
        for (std::size_t i = 0; i < entries.size(); ++i) {
            const MountStatus st = engine_status(entries[i]);
            if (i > 0) std::printf(", ");
            std::printf("{\"kind\": %s, \"id\": %s, \"mounted\": %s, \"frontend\": %s, \"path\": %s}",
                        json::quote(entry_kind_name(entries[i].kind)).c_str(),
                        json::quote(entries[i].id).c_str(),
                        st.mounted ? "true" : "false",
                        json::quote(st.frontend).c_str(),
                        json::quote(entries[i].mount_point_abs).c_str());
        }
        std::printf("]}\n");
    } else {
        std::printf("Store: %s (%zu entry/entries)\n",
                    to_generic_string(cg_root).c_str(), entries.size());
        for (const auto &e : entries) {
            const MountStatus st = engine_status(e);
            std::printf("  [%-8s]  %-36s  %-9s  %s\n",
                        entry_kind_name(e.kind), e.id.c_str(),
                        st.mounted ? "mounted" : "unmounted",
                        e.mount_point_abs.c_str());
        }
    }
    return 0;
}

int cmd_prune(const std::vector<std::string> &args,
              const std::string &explicit_store_dir,
              bool as_json) {
    bool dry_run = false;
    std::string target_arg;
    for (const auto &a : args) {
        if (a == "--dry-run" || a == "-n") dry_run = true;
        else if (!a.empty() && a[0] != '-') target_arg = a;
    }
    const fs::path p = target_arg.empty() ? fs::current_path() : fs::path(target_arg);
    const fs::path cg_root = resolve_cowgit_root(p, explicit_store_dir, nullptr, true);

    std::vector<StoreEntry> entries;
    load_registry(cg_root, &entries);

    std::vector<std::string> pruned_ids;
    std::vector<std::string> pruned_dirs;
    std::vector<StoreEntry> kept;
    std::error_code ec;

    for (const auto &e : entries) {
        const bool store_exists = fs::exists(e.store_dir_abs, ec);
        const MountStatus st = engine_status(e);
        bool remove_entry = !store_exists;
        if (!remove_entry && e.kind == EntryKind::Sandbox && !st.mounted &&
            !e.base_repo.empty() && !fs::exists(e.base_repo, ec)) {
            remove_entry = true;
        }
        if (remove_entry) {
            pruned_ids.push_back(e.id);
            if (!dry_run && store_exists && !st.mounted) {
                remove_all_force(e.store_dir_abs, ec);
            }
        } else {
            kept.push_back(e);
        }
    }

    if (!dry_run && !pruned_ids.empty()) {
        save_registry(cg_root, kept);
    }

    // Check for orphaned directories inside .cowgit/sandboxes and .cowgit/worktrees
    auto has_id = [&](const std::string &id) {
        for (const auto &k : kept) {
            if (k.id == id) return true;
        }
        return false;
    };
    for (const char *sub_dir : {"sandboxes", "worktrees"}) {
        const fs::path bucket = cg_root / sub_dir;
        if (!fs::is_directory(bucket, ec)) continue;
        for (const auto &it : fs::directory_iterator(bucket, ec)) {
            if (!it.is_directory(ec)) continue;
            const std::string name = it.path().filename().string();
            if (!has_id(name)) {
                StoreEntry probe;
                probe.mount_point_abs = to_generic_string(it.path() / "view");
                if (!engine_status(probe).mounted) {
                    pruned_dirs.push_back(to_generic_string(it.path()));
                    if (!dry_run) remove_all_force(it.path(), ec);
                }
            }
        }
    }

    if (as_json) {
        std::printf("{\"ok\": true, \"dry_run\": %s, \"pruned_entries\": %zu, \"pruned_dirs\": %zu}\n",
                    dry_run ? "true" : "false", pruned_ids.size(), pruned_dirs.size());
    } else {
        std::printf("%sPruned %zu stale registry entry/entries and %zu orphaned directory/directories in %s.\n",
                    dry_run ? "[dry-run] " : "",
                    pruned_ids.size(), pruned_dirs.size(),
                    to_generic_string(cg_root).c_str());
    }
    return 0;
}

int cmd_recover(const std::vector<std::string> &args,
                const std::string &explicit_store_dir,
                bool as_json) {
    bool dry_run = false;
    bool resume_dokan = false;
    bool cleanup_only = false;
    std::string frontend_override;
    std::string target_dir;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "-h" || a == "--help") {
            std::printf(
                "Usage: cowgit recover [dir] [--frontend <f>] [--dry-run] [--cleanup-only] [--resume-dokan]\n\n"
                "Scans the nearest .cowgit/ registry, cleans dangling mount junctions,\n"
                "and re-mounts any entries whose worker exited after a crash or upgrade.\n"
                "  --cleanup-only   Clean dangling mountpoints and write sentinels without mounting any driver\n"
                "  --resume-dokan   Clear Dokany unclean-reboot quarantine and resume Dokany mounts serially\n");
            return 0;
        } else if (a == "--dry-run") {
            dry_run = true;
        } else if (a == "--resume-dokan" || a == "--clear-quarantine") {
            resume_dokan = true;
        } else if (a == "--cleanup-only") {
            cleanup_only = true;
        } else if (a == "--frontend" && i + 1 < args.size()) {
            frontend_override = args[++i];
        } else if (!a.empty() && a[0] != '-') {
            target_dir = a;
        } else {
            print_error(as_json, "unknown option: " + a);
            return 2;
        }
    }

    const fs::path base_p = target_dir.empty() ? fs::current_path() : fs::path(target_dir);
    const fs::path cg_root = resolve_cowgit_root(base_p, explicit_store_dir);
    std::vector<StoreEntry> entries;
    load_registry(cg_root, &entries);

    const EngineDoctorInfo doc = engine_doctor();
    bool dokan_available = false;
    bool winfsp_available = false;
    for (const auto &fe : doc.available_frontends) {
        if (fe == "dokan") dokan_available = true;
        if (fe == "winfsp") winfsp_available = true;
    }

    DokanQuarantineInfo quarantine = engine_check_dokan_quarantine(cg_root, entries);
    if (resume_dokan && quarantine.tripped && !dry_run) {
        engine_clear_dokan_quarantine(cg_root);
        quarantine.tripped = false;
        if (!as_json) {
            std::printf("  [recover]   Cleared Dokany unclean-reboot quarantine; mounting Dokany entries serially.\n");
        }
    }

    std::size_t already_mounted = 0;
    std::size_t recovered = 0;
    std::size_t quarantined = 0;
    std::size_t cleaned = 0;
    std::size_t failed = 0;
    std::size_t dokan_mounts_done = 0;
    std::ostringstream items_json;
    bool first = true;

    for (auto &e : entries) {
        const MountStatus st = engine_status(e);
        if (st.mounted) {
            ++already_mounted;
            if (as_json) {
                if (!first) items_json << ",";
                first = false;
                items_json << "{\"id\":" << json::quote(e.id)
                           << ",\"status\":\"already_mounted\""
                           << ",\"path\":" << json::quote(e.mount_point_abs) << "}";
            } else {
                std::printf("  [ok]        %s (already mounted at %s)\n",
                            e.id.c_str(), e.mount_point_abs.c_str());
            }
            continue;
        }

        if (cleanup_only) {
            std::string cerr;
            if (!dry_run) {
                (void)engine_cleanup_dangling_entry(e, true, &cerr);
            }
            ++cleaned;
            if (as_json) {
                if (!first) items_json << ",";
                first = false;
                items_json << "{\"id\":" << json::quote(e.id)
                           << ",\"status\":\"" << (dry_run ? "would_clean" : "cleaned") << "\""
                           << ",\"path\":" << json::quote(e.mount_point_abs)
                           << ",\"cow_dir\":" << json::quote(e.cow_dir_abs)
                           << ",\"git_dir\":" << json::quote(e.git_dir_abs) << "}";
            } else {
                std::printf("  [%s]   %s -> safe unmounted at %s (upper=%s)\n",
                            dry_run ? "dry-run" : "cleaned",
                            e.id.c_str(), e.mount_point_abs.c_str(), e.cow_dir_abs.c_str());
            }
            continue;
        }

        MountOptions mopts;
        bool fell_back_from_dokan = false;
        if (!frontend_override.empty()) {
            mopts.frontend = frontend_override;
        } else if ((e.frontend == "dokan" || e.frontend == "dokany") &&
                   (!dokan_available || (quarantine.tripped && winfsp_available)) && doc.ready) {
            mopts.frontend = "auto";
            fell_back_from_dokan = true;
            if (!as_json) {
                std::printf("  [recover]   %s: switching from Dokany 2 to '%s'\n",
                            e.id.c_str(), doc.default_frontend.c_str());
            }
        } else {
            mopts.frontend = e.frontend.empty() ? "auto" : e.frontend;
        }

        const bool will_use_dokan =
            (mopts.frontend == "dokan" || mopts.frontend == "dokany") ||
            (mopts.frontend == "auto" && doc.default_frontend == "dokan");

        if (quarantine.tripped && will_use_dokan) {
            if (!dry_run) {
                (void)engine_cleanup_dangling_entry(e, true, nullptr);
            }
            ++quarantined;
            if (as_json) {
                if (!first) items_json << ",";
                first = false;
                items_json << "{\"id\":" << json::quote(e.id)
                           << ",\"status\":\"quarantined\""
                           << ",\"reason\":" << json::quote(quarantine.reason)
                           << ",\"path\":" << json::quote(e.mount_point_abs)
                           << ",\"cow_dir\":" << json::quote(e.cow_dir_abs)
                           << ",\"git_dir\":" << json::quote(e.git_dir_abs) << "}";
            } else {
                std::printf("  [quarantine] %s: paused Dokany auto-remount after unclean reboot (%s)\n"
                            "               cleaned dangling mountpoint at %s\n"
                            "               your uncommitted data is intact at: %s\n"
                            "               recommended: install WinFsp (https://winfsp.dev/rel/) or update Dokany 2 (https://github.com/dokan-dev/dokany/releases)\n"
                            "               or resume Dokany once system is idle: `cowgit recover --resume-dokan`\n",
                            e.id.c_str(), quarantine.reason.c_str(),
                            e.mount_point_abs.c_str(), e.cow_dir_abs.c_str());
            }
            continue;
        }

        if (dry_run) {
            ++recovered;
            if (as_json) {
                if (!first) items_json << ",";
                first = false;
                items_json << "{\"id\":" << json::quote(e.id)
                           << ",\"status\":\"would_recover\""
                           << ",\"path\":" << json::quote(e.mount_point_abs) << "}";
            } else {
                std::printf("  [dry-run]   %s (%s) -> would re-mount at %s\n",
                            e.id.c_str(), entry_kind_name(e.kind), e.mount_point_abs.c_str());
            }
            continue;
        }

        if (will_use_dokan && dokan_mounts_done > 0) {
            // Pace consecutive Dokany mounts to avoid kernel/minifilter burst storms.
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }

        std::string err;
        if (engine_mount(e, mopts, &err)) {
            if (will_use_dokan) ++dokan_mounts_done;
            if (fell_back_from_dokan) {
                e.frontend = doc.default_frontend;
                write_entry_state(e, nullptr);
                upsert_registry_entry(cg_root, e);
            }
            ++recovered;
            if (as_json) {
                if (!first) items_json << ",";
                first = false;
                items_json << "{\"id\":" << json::quote(e.id)
                           << ",\"status\":\"recovered\""
                           << ",\"path\":" << json::quote(e.mount_point_abs) << "}";
            } else {
                std::printf("  [recovered] %s (%s) -> %s\n",
                            e.id.c_str(), entry_kind_name(e.kind), e.mount_point_abs.c_str());
            }
        } else {
            ++failed;
            if (as_json) {
                if (!first) items_json << ",";
                first = false;
                items_json << "{\"id\":" << json::quote(e.id)
                           << ",\"status\":\"failed\""
                           << ",\"path\":" << json::quote(e.mount_point_abs)
                           << ",\"error\":" << json::quote(err) << "}";
            } else {
                std::fprintf(stderr, "  [failed]    %s (%s): %s\n",
                             e.id.c_str(), e.mount_point_abs.c_str(), err.c_str());
            }
        }
    }

    if (as_json) {
        std::printf("{\"ok\": %s, \"dry_run\": %s, \"cleanup_only\": %s, \"cowgit_root\": %s, "
                    "\"dokan_quarantined\": %s, \"already_mounted\": %zu, \"recovered\": %zu, "
                    "\"quarantined\": %zu, \"cleaned\": %zu, \"failed\": %zu, "
                    "\"results\": [%s]}\n",
                    (failed == 0) ? "true" : "false",
                    dry_run ? "true" : "false",
                    cleanup_only ? "true" : "false",
                    json::quote(to_generic_string(cg_root)).c_str(),
                    quarantine.tripped ? "true" : "false",
                    already_mounted, recovered, quarantined, cleaned, failed,
                    items_json.str().c_str());
    } else if (entries.empty()) {
        std::printf("No registered cowgit entries in %s\n", to_generic_string(cg_root).c_str());
    } else {
        std::printf("Recover summary: %zu already mounted, %zu %s, %zu quarantined, %zu cleaned, %zu failed.\n",
                    already_mounted, recovered,
                    dry_run ? "would recover" : "recovered", quarantined, cleaned, failed);
    }
    return failed == 0 ? 0 : 1;
}

int cmd_doctor(const std::string &explicit_store_dir, bool as_json) {
    auto git_res = run_process({"git", "--version"});
    const bool git_ok = (git_res.exit_code == 0);
    std::string git_ver = git_ok ? git_res.stdout_str : "not found";
    while (!git_ver.empty() &&
           (git_ver.back() == '\n' || git_ver.back() == '\r' || git_ver.back() == ' ' || git_ver.back() == '\t')) {
        git_ver.pop_back();
    }

    const EngineDoctorInfo eng = engine_doctor();

    std::error_code ec;
    const fs::path cwd = normalize_abs_path(fs::current_path(ec));
    BaseRepoInfo repo_info;
    const bool in_repo = detect_base_repo(cwd, explicit_store_dir, &repo_info);

    const fs::path cg_root = resolve_cowgit_root(cwd, explicit_store_dir);
    std::vector<StoreEntry> reg_entries;
    load_registry(cg_root, &reg_entries);
    const DokanQuarantineInfo quarantine = engine_check_dokan_quarantine(cg_root, reg_entries);

    const bool ready = git_ok && eng.ready;
    if (as_json) {
        std::printf("{\"ok\": %s, \"version\": %s, \"platform\": %s, "
                    "\"git_ok\": %s, \"git_version\": %s, "
                    "\"engine_ready\": %s, \"default_frontend\": %s, "
                    "\"available_frontends\": %s, \"engine_detail\": %s, "
                    "\"dokan_quarantined\": %s, \"dokan_quarantine_reason\": %s, "
                    "\"in_git_repo\": %s, \"repo_root\": %s}\n",
                    ready ? "true" : "false",
                    json::quote(COWGIT_VERSION_STRING).c_str(),
                    json::quote(eng.platform).c_str(),
                    git_ok ? "true" : "false",
                    json::quote(git_ver).c_str(),
                    eng.ready ? "true" : "false",
                    json::quote(eng.default_frontend).c_str(),
                    json::string_array(eng.available_frontends).c_str(),
                    json::quote(eng.detail).c_str(),
                    quarantine.tripped ? "true" : "false",
                    json::quote(quarantine.reason).c_str(),
                    in_repo ? "true" : "false",
                    json::quote(in_repo ? to_generic_string(repo_info.repo_root) : "").c_str());
    } else {
        std::printf("cowgit %s doctor (%s)\n", COWGIT_VERSION_STRING, eng.platform.c_str());
        std::printf("  git       : %s (%s)\n", git_ok ? "OK" : "MISSING", git_ver.c_str());
        std::printf("  engine    : %s (default=%s) — %s\n",
                    eng.ready ? "OK" : "NOT READY",
                    eng.default_frontend.c_str(),
                    eng.detail.c_str());
        if (quarantine.tripped) {
            std::printf("  dokany    : QUARANTINED (%s; entry=%s) — run `cowgit recover --cleanup-only` or `cowgit recover --resume-dokan`\n",
                        quarantine.reason.c_str(), quarantine.entry_id.c_str());
        }
        if (in_repo) {
            std::printf("  workspace : git repo detected (%s)\n",
                        to_generic_string(repo_info.repo_root).c_str());
        } else {
            std::printf("  workspace : not inside a git repo (cwd=%s)\n",
                        to_generic_string(cwd).c_str());
        }
    }
    return ready ? 0 : 1;
}

} // namespace

int main(int argc, char **argv) {
    if (argc >= 2 && std::string(argv[1]) == "--cowgit-cli") {
        // Explicit CLI dispatch marker (used when shim/git.exe is a file copy on Windows).
        for (int i = 1; i + 1 < argc; ++i) {
            argv[i] = argv[i + 1];
        }
        --argc;
    } else if (argc > 0 && invoked_as_git_shim(argv[0])) {
        return run_git_shim_dispatch(argc, argv);
    }

#ifdef _WIN32
    // Load unified PlyFS user/system config.toml and propagate defaults (e.g. default_frontend)
    // without overriding explicit environment variables or CLI flags.
    (void)plyfs::config::load_and_apply_runtime_config(false);
#endif

    std::string explicit_store_dir;
    bool as_json = false;
    std::vector<std::string> pos;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (pos.empty() && a == "--store-dir" && i + 1 < argc) {
            explicit_store_dir = argv[++i];
        } else if (a == "--json") {
            as_json = true;
        } else if (pos.empty() && (a == "-v" || a == "--version")) {
            std::printf("cowgit %s\n", COWGIT_VERSION_STRING);
            return 0;
        } else if (pos.empty() && (a == "-h" || a == "--help")) {
            print_usage();
            return 0;
        } else {
            pos.push_back(a);
        }
    }

    if (pos.empty()) {
        print_usage();
        return 0;
    }

    const std::string cmd = pos[0];
    std::vector<std::string> sub(pos.begin() + 1, pos.end());

    if (cmd == "_mount-worker") return engine_run_worker(sub);
    if (cmd == "mcp") return cmd_mcp(sub, explicit_store_dir, as_json);
    if (cmd == "shim") return cmd_shim(sub, as_json);
    if (cmd == "workspace") return cmd_workspace(sub, explicit_store_dir, as_json);
    if (cmd == "sandbox") return cmd_sandbox(sub, explicit_store_dir, as_json);
    if (cmd == "run") return cmd_run(sub, explicit_store_dir, as_json);
    if (cmd == "worktree") return cmd_worktree(sub, explicit_store_dir, as_json);
    if (cmd == "clone") return cmd_clone_or_import(false, sub, explicit_store_dir, as_json);
    if (cmd == "import") return cmd_clone_or_import(true, sub, explicit_store_dir, as_json);
    if (cmd == "restore") return cmd_restore(sub, explicit_store_dir, as_json);
    if (cmd == "list") return cmd_list(sub, explicit_store_dir, as_json);
    if (cmd == "recover") return cmd_recover(sub, explicit_store_dir, as_json);
    if (cmd == "prune") return cmd_prune(sub, explicit_store_dir, as_json);
    if (cmd == "doctor") return cmd_doctor(explicit_store_dir, as_json);

    if (cmd == "mount" || cmd == "unmount" || cmd == "status") {
        if (!sub.empty() && (sub[0] == "-h" || sub[0] == "--help")) {
            if (cmd == "unmount") {
                std::printf("Usage: cowgit unmount <id|path>\n"
                            "       cowgit unmount --all [--frontend <name>] [--dry-run]\n");
            } else {
                std::printf("Usage: cowgit %s %s\n",
                            cmd.c_str(),
                            cmd == "status" ? "[id|path]" : "<id|path>");
            }
            return 0;
        }
        if (cmd == "unmount" && !sub.empty() && sub[0] == "--all") {
            std::string fe_filter;
            bool dry_run = false;
            for (std::size_t i = 1; i < sub.size(); ++i) {
                if (sub[i] == "--frontend" && i + 1 < sub.size()) fe_filter = sub[++i];
                else if (sub[i] == "--dry-run" || sub[i] == "-n") dry_run = true;
            }
            for (char &c : fe_filter) {
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            }
            std::vector<fs::path> roots = load_global_cowgit_roots();
            std::error_code ec;
            bool found_local = false;
            const fs::path local_root = resolve_cowgit_root(fs::current_path(ec), explicit_store_dir, &found_local, true);
            if (found_local) {
                const std::string ls = to_generic_string(normalize_abs_path(local_root));
                bool dup = false;
                for (const auto &r : roots) {
                    if (to_generic_string(r) == ls) { dup = true; break; }
                }
                if (!dup) roots.push_back(normalize_abs_path(local_root));
            }
            std::size_t unmounted = 0, failed = 0;
            std::ostringstream fail_json;
            bool first_fail = true;
            for (const auto &r : roots) {
                std::vector<StoreEntry> entries;
                load_registry(r, &entries);
                for (const auto &e : entries) {
                    const MountStatus st = engine_status(e);
                    if (!st.mounted) continue;
                    std::string fe_low = st.frontend;
                    for (char &c : fe_low) {
                        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                    }
                    if (!fe_filter.empty() && fe_low != fe_filter) continue;
                    if (dry_run) {
                        ++unmounted;
                        if (!as_json) {
                            std::printf("  [dry-run] would unmount %s (%s) at %s\n",
                                        e.id.c_str(), st.frontend.c_str(), e.mount_point_abs.c_str());
                        }
                        continue;
                    }
                    std::string uerr;
                    if (engine_unmount(e, true, &uerr)) {
                        ++unmounted;
                        if (!as_json) {
                            std::printf("  [ok] unmounted %s (%s) at %s\n",
                                        e.id.c_str(), st.frontend.c_str(), e.mount_point_abs.c_str());
                        }
                    } else {
                        ++failed;
                        if (as_json) {
                            if (!first_fail) fail_json << ",";
                            first_fail = false;
                            fail_json << "{\"id\":" << json::quote(e.id)
                                      << ",\"path\":" << json::quote(e.mount_point_abs)
                                      << ",\"error\":" << json::quote(uerr) << "}";
                        } else {
                            std::fprintf(stderr, "  [failed] %s at %s: %s\n",
                                         e.id.c_str(), e.mount_point_abs.c_str(), uerr.c_str());
                        }
                    }
                }
            }
            if (as_json) {
                std::printf("{\"ok\": %s, \"dry_run\": %s, \"unmounted\": %zu, \"failed\": %zu, \"failures\": [%s]}\n",
                            failed == 0 ? "true" : "false",
                            dry_run ? "true" : "false",
                            unmounted, failed, fail_json.str().c_str());
            } else {
                std::printf("%s: %zu unmounted, %zu failed.\n",
                            dry_run ? "Dry-run complete" : "Unmount all complete",
                            unmounted, failed);
            }
            return failed == 0 ? 0 : 1;
        }
        if (sub.empty()) {
            if (cmd == "status") {
                return cmd_list({}, explicit_store_dir, as_json);
            }
            print_error(as_json, "usage: cowgit " + cmd + " <id|path>");
            return 2;
        }
        fs::path cg_root;
        StoreEntry entry;
        std::string err;
        if (!resolve_entry_anywhere(sub[0], explicit_store_dir, &cg_root, &entry, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (cmd == "mount") {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            if (!engine_mount(entry, mopts, &err)) {
                print_error(as_json, err);
                return 1;
            }
            const std::string warn = engine_last_mount_warning();
            if (as_json) {
                std::printf("{\"ok\": true, \"mounted\": %s", json::quote(entry.mount_point_abs).c_str());
                if (!warn.empty()) std::printf(", \"warning\": %s", json::quote(warn).c_str());
                std::printf("}\n");
            } else {
                std::printf("Mounted %s at %s\n", entry.id.c_str(), entry.mount_point_abs.c_str());
                if (!warn.empty()) std::fprintf(stderr, "Warning: %s\n", warn.c_str());
            }
            return 0;
        }
        if (cmd == "unmount") {
            if (!engine_unmount(entry, true, &err)) {
                print_error(as_json, err);
                return 1;
            }
            if (as_json) std::printf("{\"ok\": true, \"unmounted\": %s}\n", json::quote(entry.mount_point_abs).c_str());
            else std::printf("Unmounted %s (sentinel written at %s)\n", entry.id.c_str(), entry.mount_point_abs.c_str());
            return 0;
        }
        const MountStatus st = engine_status(entry);
        std::vector<CowChange> changes;
        scan_cow_changes(entry.base_repo, entry.cow_dir_abs, &changes);
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"kind\": %s, \"mounted\": %s, \"pid\": %lld, \"changes\": %zu, \"path\": %s}\n",
                        json::quote(entry.id).c_str(),
                        json::quote(entry_kind_name(entry.kind)).c_str(),
                        st.mounted ? "true" : "false",
                        st.pid, changes.size(),
                        json::quote(entry.mount_point_abs).c_str());
        } else {
            std::printf("ID      : %s (%s)\nStatus  : %s (pid=%lld)\nPath    : %s\nChanges : %zu\n",
                        entry.id.c_str(), entry_kind_name(entry.kind),
                        st.detail.c_str(), st.pid, entry.mount_point_abs.c_str(), changes.size());
        }
        return 0;
    }

    if (cmd == "convert") {
        bool in_place = false;
        bool yes = false;
        std::string target;
        std::string frontend = "auto";
        for (std::size_t i = 0; i < sub.size(); ++i) {
            const auto &a = sub[i];
            if (a == "--in-place") in_place = true;
            else if (a == "--yes" || a == "-y") yes = true;
            else if (a == "--frontend" && i + 1 < sub.size()) frontend = sub[++i];
            else if (!a.empty() && a[0] != '-') target = a;
        }
        if (!in_place || target.empty()) {
            print_error(as_json, "usage: cowgit convert --in-place <repo> [--frontend <f>] [--yes]\n"
                                 "(For zero-touch usage, prefer `cowgit run`, `cowgit sandbox`, `cowgit worktree`, or `cowgit import`)");
            return 2;
        }
        std::string err;
        if (!engine_preflight_inplace_convert(target, &err)) {
            print_error(as_json, err);
            return 1;
        }
        BaseRepoInfo base;
        if (!detect_base_repo(target, explicit_store_dir, &base, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (base.kind != BaseRepoKind::NativeGit) {
            print_error(as_json, "repository is already managed by CowGit: " + base.repo_root.string());
            return 1;
        }
        // A store inside the repository would be removed by the working-tree
        // cleanup.  Check both lexical paths (to catch an in-repo junction)
        // and weakly-canonical paths (to catch aliases and case variants)
        // before ensure_cowgit_root creates or touches anything.
        std::string configured_store = explicit_store_dir;
        if (configured_store.empty()) {
            if (const char *env_store = std::getenv("COWGIT_STORE_DIR"); env_store && *env_store) {
                configured_store = env_store;
            }
        }
        auto lexical_abs = [](const fs::path &p) {
            std::error_code path_ec;
            const fs::path abs = fs::absolute(p, path_ec);
            return (path_ec ? p : abs).lexically_normal();
        };
        auto path_key = [](fs::path p) {
            std::string value = to_generic_string(p.lexically_normal());
            while (value.size() > 1 && (value.back() == '/' || value.back() == '\\')) value.pop_back();
#ifdef _WIN32
            for (char &c : value) {
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            }
#endif
            return value;
        };
        auto same_or_below = [&](const fs::path &candidate, const fs::path &parent) {
            const std::string c = path_key(candidate);
            const std::string p = path_key(parent);
            return c == p || (c.size() > p.size() && c.compare(0, p.size(), p) == 0 &&
                              c[p.size()] == '/');
        };
        // Filesystem identity catches long and 8.3 aliases that MinGW's
        // weakly_canonical may leave spelled differently.
        auto has_repo_ancestor = [&](fs::path candidate) {
            candidate = lexical_abs(candidate);
            while (!candidate.empty()) {
                std::error_code ec;
                if (fs::equivalent(candidate, base.repo_root, ec) && !ec) return true;
                const fs::path parent = candidate.parent_path();
                if (parent == candidate) break;
                candidate = parent;
            }
            return false;
        };
        const fs::path repo_lex = lexical_abs(base.repo_root);
        const fs::path store_real = normalize_abs_path(base.cowgit_root);
        if (has_repo_ancestor(base.cowgit_root) ||
            (!configured_store.empty() && has_repo_ancestor(configured_store)) ||
            same_or_below(lexical_abs(base.cowgit_root), repo_lex) ||
            same_or_below(store_real, normalize_abs_path(base.repo_root)) ||
            (!configured_store.empty() &&
             (same_or_below(lexical_abs(configured_store), repo_lex) ||
              same_or_below(normalize_abs_path(fs::path(configured_store)),
                            normalize_abs_path(base.repo_root))))) {
            print_error(as_json, "refusing in-place conversion: store must be outside the repository tree (" +
                                  base.cowgit_root.string() + ")");
            return 1;
        }
        if (!yes) {
            std::fprintf(stderr,
                         "WARNING: In-place conversion moves .git into .cowgit/repos/ and mounts %s as a COW view.\n"
                         "You can always revert with: cowgit restore \"%s\"\n"
                         "Proceed? [y/N]: ",
                         base.repo_root.string().c_str(),
                         base.repo_root.string().c_str());
            std::fflush(stderr);
            std::string ans;
            if (!std::getline(std::cin, ans) || (ans != "y" && ans != "Y")) {
                std::fprintf(stderr, "Aborted.\n");
                return 1;
            }
        }
        // Fail-closed: require clean tracked tree or copy untracked/modified into cow/
        if (!ensure_cowgit_root(base.cowgit_root, false, &err)) {
            print_error(as_json, err);
            return 1;
        }
        const std::string repo_name = sanitize_slug(base.repo_root.filename().string(), "repo");
        const std::string entry_id = repo_name + "-" + generate_short_id(base.repo_root.string());
        const fs::path repo_store = base.cowgit_root / "repos" / entry_id;
        const fs::path git_dir = repo_store / ".git";
        const fs::path cow_dir = repo_store / "cow";
        const fs::path snaps_dir = repo_store / "snapshots";
        const fs::path meta_dir = repo_store / "meta";
        std::error_code ec;
        if (fs::exists(repo_store, ec)) {
            print_error(as_json, "conversion store already exists; refusing to overwrite: " + repo_store.string());
            return 1;
        }
        if (ec) {
            print_error(as_json, "failed checking conversion store: " + ec.message());
            return 1;
        }
        fs::create_directories(cow_dir, ec);
        if (ec) {
            print_error(as_json, "failed creating conversion store: " + ec.message());
            return 1;
        }
        fs::create_directories(snaps_dir, ec);
        if (ec) {
            const std::string create_err = ec.message();
            fs::remove_all(repo_store, ec);
            print_error(as_json, "failed creating conversion snapshots directory: " + create_err);
            return 1;
        }
        fs::create_directories(meta_dir, ec);
        if (ec) {
            const std::string create_err = ec.message();
            fs::remove_all(repo_store, ec);
            print_error(as_json, "failed creating conversion metadata directory: " + create_err);
            return 1;
        }

        StoreEntry e;
        e.kind = EntryKind::Repo;
        e.id = entry_id;
        e.name = repo_name;
        e.base_repo = to_generic_string(base.repo_root);
        e.store_dir_abs = to_generic_string(repo_store);
        ec.clear();
        e.store_dir_rel = to_generic_string(fs::relative(repo_store, base.cowgit_root, ec));
        if (ec) {
            const std::string path_err = ec.message();
            fs::remove_all(repo_store, ec);
            print_error(as_json, "failed resolving conversion store path: " + path_err);
            return 1;
        }
        ec.clear();
        e.mount_point_abs = to_generic_string(base.repo_root);
        e.mount_point_rel = to_generic_string(fs::relative(base.repo_root, base.cowgit_root, ec));
        if (ec) {
            const std::string path_err = ec.message();
            fs::remove_all(repo_store, ec);
            print_error(as_json, "failed resolving conversion mount path: " + path_err);
            return 1;
        }
        e.git_dir_abs = to_generic_string(git_dir);
        e.cow_dir_abs = to_generic_string(cow_dir);
        e.snapshots_dir_abs = to_generic_string(snaps_dir);
        e.meta_dir_abs = to_generic_string(meta_dir);
        e.frontend = (frontend == "auto") ? default_platform_frontend() : frontend;

        // Persist the recovery metadata before moving any unique user data.
        if (!write_entry_state(e, &err)) {
            fs::remove_all(repo_store, ec);
            print_error(as_json, "failed writing conversion state before moving data: " + err);
            return 1;
        }
        // Keep a discoverable recovery entry until the transaction is fully
        // rolled back or the mount has been registered successfully.
        if (!upsert_registry_entry(base.cowgit_root, e, &err)) {
            fs::remove_all(repo_store, ec);
            print_error(as_json, "failed recording conversion recovery entry: " + err);
            return 1;
        }

        std::vector<std::pair<fs::path, fs::path>> moved_dirty;
        std::vector<std::pair<fs::path, fs::path>> copied_dirty;
        auto restore_moved_dirty = [&](std::string *restore_err) {
            bool ok = true;
            for (auto it = moved_dirty.rbegin(); it != moved_dirty.rend(); ++it) {
                const fs::path &src = it->first;
                const fs::path &dst = it->second;
                std::error_code rec;
                const auto src_st = fs::symlink_status(src, rec);
                const bool src_exists = !rec && src_st.type() != fs::file_type::not_found;
                rec.clear();
                const auto dst_st = fs::symlink_status(dst, rec);
                const bool dst_exists = !rec && dst_st.type() != fs::file_type::not_found;
                if (rec) {
                    // Keep the status error; do not guess that either copy is absent.
                } else if (src_exists && dst_exists) {
                    if (restore_err && restore_err->empty()) {
                        *restore_err = "restore collision: both source and secured copy exist (" +
                                       src.string() + " and " + dst.string() + "); both were retained";
                    }
                    ok = false;
                } else if (!src_exists && dst_exists) {
                    fs::create_directories(src.parent_path(), rec);
                    if (!rec) fs::rename(dst, src, rec);
                } else if (!src_exists && !dst_exists) {
                    rec = std::make_error_code(std::errc::no_such_file_or_directory);
                }
                if (rec) {
                    ok = false;
                    if (restore_err && restore_err->empty()) {
                        *restore_err = "failed restoring " + src.string() + ": " + rec.message();
                    }
                }
            }
            return ok;
        };
        auto restore_copied_dirty = [&](std::string *restore_err) {
            for (const auto &pair : copied_dirty) {
                const fs::path &src = pair.first;
                const fs::path &dst = pair.second;
                std::error_code rec;
                const auto st = fs::symlink_status(dst, rec);
                if (rec || !fs::exists(st)) {
                    if (restore_err && restore_err->empty()) {
                        *restore_err = "secured copy missing: " + dst.string();
                    }
                    return false;
                }
                fs::create_directories(src.parent_path(), rec);
                if (rec) {
                    if (restore_err && restore_err->empty()) *restore_err = rec.message();
                    return false;
                }
                if (fs::is_symlink(st)) {
                    const fs::path target = fs::read_symlink(dst, rec);
                    if (!rec) {
                        remove_all_force(src, rec);
                        if (!rec) fs::create_symlink(target, src, rec);
                    }
                } else if (fs::is_regular_file(st)) {
                    fs::copy_file(dst, src, fs::copy_options::overwrite_existing, rec);
                } else {
                    rec = std::make_error_code(std::errc::operation_not_supported);
                }
                if (rec) {
                    if (restore_err && restore_err->empty()) {
                        *restore_err = "failed restoring secured copy " + src.string() + ": " + rec.message();
                    }
                    return false;
                }
            }
            return true;
        };
        auto rollback_after_git_move = [&](std::string *rollback_err) {
            fs::rename(git_dir, base.repo_root / ".git", ec);
            if (ec) {
                if (rollback_err) *rollback_err = "failed restoring .git: " + ec.message();
                return false;
            }
            auto restore_r = run_process({"git", "restore", "--worktree", "--source=HEAD", "--", "."},
                                         base.repo_root);
            if (restore_r.exit_code != 0) {
                if (rollback_err) *rollback_err = "failed restoring worktree while preserving index: " +
                                                  restore_r.stderr_str;
                return false;
            }
            std::string restore_err;
            if (!restore_moved_dirty(&restore_err) || !restore_copied_dirty(&restore_err)) {
                if (rollback_err) *rollback_err = restore_err;
                return false;
            }
            return true;
        };
        auto discard_unmoved_store = [&](std::string *cleanup_err) {
            std::error_code cleanup_ec;
            fs::remove_all(repo_store, cleanup_ec);
            if (cleanup_ec) {
                if (cleanup_err) *cleanup_err = "conversion store retained at " + repo_store.string() +
                                                " (cleanup failed: " + cleanup_ec.message() + ")";
                return false;
            }
            std::string registry_err;
            if (!remove_registry_entry(base.cowgit_root, entry_id, &registry_err)) {
                if (cleanup_err) *cleanup_err = "conversion store removed, but recovery registry cleanup failed: " +
                                                registry_err;
                return false;
            }
            return true;
        };

        // Preserve dirty, untracked, and gitignored files/dirs (e.g. .env, node_modules) in cow/
        auto st_r = run_process({"git", "status", "--porcelain", "--untracked-files=normal",
                                 "--ignored=matching", "-z"}, base.repo_root);
        if (st_r.exit_code != 0) {
            std::string cleanup_err;
            discard_unmoved_store(&cleanup_err);
            print_error(as_json, "failed reading repository status; no data was moved: " +
                                  st_r.stderr_str + (cleanup_err.empty() ? "" : " (" + cleanup_err + ")"));
            return 1;
        }
        struct ConvertStatus {
            std::string xy;
            std::string rel;
            std::string original_rel;
        };
        std::vector<ConvertStatus> statuses;
        if (!st_r.stdout_str.empty()) {
            const std::string &s = st_r.stdout_str;
            std::size_t p = 0;
            while (p < s.size()) {
                const std::size_t nul = s.find('\0', p);
                if (nul == std::string::npos) {
                    ec = std::make_error_code(std::errc::invalid_argument);
                    break;
                }
                const std::string rec = s.substr(p, nul - p);
                p = nul + 1;
                if (rec.size() < 3 || rec[2] != ' ') {
                    ec = std::make_error_code(std::errc::invalid_argument);
                    break;
                }
                ConvertStatus status;
                status.xy = rec.substr(0, 2);
                status.rel = rec.substr(3);
                while (!status.rel.empty() && (status.rel.back() == '/' || status.rel.back() == '\\')) {
                    status.rel.pop_back();
                }
                if (status.rel.empty() || status.rel == ".git") continue;
                if (status.xy[0] == 'R' || status.xy[1] == 'R' ||
                    status.xy[0] == 'C' || status.xy[1] == 'C') {
                    const std::size_t nul2 = s.find('\0', p);
                    if (nul2 == std::string::npos) {
                        ec = std::make_error_code(std::errc::invalid_argument);
                        break;
                    }
                    status.original_rel = s.substr(p, nul2 - p);
                    p = nul2 + 1;
                }
                statuses.push_back(std::move(status));
            }
        }
        if (ec) {
            std::string cleanup_err;
            discard_unmoved_store(&cleanup_err);
            print_error(as_json, "failed parsing repository status; no data was moved: " + ec.message() +
                                  (cleanup_err.empty() ? "" : " (" + cleanup_err + ")"));
            return 1;
        }
        // Deletions, renames/copies, and conflict/type-change records cannot
        // be reconstructed without changing the index.  Reject them before
        // moving any user data; ordinary M/A statuses remain supported,
        // including staged A plus a different unstaged worktree value.
        for (const auto &status : statuses) {
            for (char code : status.xy) {
                if (code == 'D' || code == 'R' || code == 'C' || code == 'U' || code == 'T') {
                    std::string cleanup_err;
                    discard_unmoved_store(&cleanup_err);
                    print_error(as_json, "in-place conversion refuses status '" + status.xy +
                                          "' for " + status.rel +
                                          "; preserve the original index/worktree first" +
                                          (cleanup_err.empty() ? "" : " (" + cleanup_err + ")"));
                    return 1;
                }
            }
        }
        for (const auto &status : statuses) {
            const fs::path src_f = base.repo_root / status.rel;
            const fs::path dst_f = cow_dir / status.rel;
            const auto src_st = fs::symlink_status(src_f, ec);
            if (status.xy == "!!" || status.xy == "??") {
                // O(1) same-volume move preserves untracked/ignored files and large dirs (node_modules).
                fs::create_directories(dst_f.parent_path(), ec);
                if (!ec) fs::rename(src_f, dst_f, ec);
                if (ec) break;
                moved_dirty.emplace_back(src_f, dst_f);
            } else if (fs::is_regular_file(src_st)) {
                fs::create_directories(dst_f.parent_path(), ec);
                if (!ec) fs::copy_file(src_f, dst_f, fs::copy_options::overwrite_existing, ec);
                if (ec) break;
                copied_dirty.emplace_back(src_f, dst_f);
            } else if (fs::is_symlink(src_st)) {
                fs::create_directories(dst_f.parent_path(), ec);
                if (!ec) {
                    const fs::path target_f = fs::read_symlink(src_f, ec);
                    if (!ec) fs::create_symlink(target_f, dst_f, ec);
                }
                if (ec) break;
                copied_dirty.emplace_back(src_f, dst_f);
            } else {
                ec = std::make_error_code(std::errc::operation_not_supported);
                break;
            }
        }
        if (ec) {
            std::string restore_err;
            const bool restored = restore_moved_dirty(&restore_err);
            std::string cleanup_err;
            if (restored) discard_unmoved_store(&cleanup_err);
            print_error(as_json, "failed securing dirty files; " +
                                  (restored ? std::string("source data was restored") :
                                   std::string("conversion store retained at ") + repo_store.string()) +
                                  ": " + ec.message() +
                                  (restore_err.empty() ? "" : " (" + restore_err + ")") +
                                  (cleanup_err.empty() ? "" : " (" + cleanup_err + ")"));
            return 1;
        }

        // Move .git atomically into store
        fs::rename(base.repo_root / ".git", git_dir, ec);
        if (ec) {
            std::string restore_err;
            const bool restored = restore_moved_dirty(&restore_err);
            std::string cleanup_err;
            if (restored) discard_unmoved_store(&cleanup_err);
            print_error(as_json, "failed moving .git; " +
                                  (restored ? std::string("source data was restored") :
                                   std::string("conversion store retained at ") + repo_store.string()) +
                                  ": " + ec.message() +
                                  (restore_err.empty() ? "" : " (" + restore_err + ")") +
                                  (cleanup_err.empty() ? "" : " (" + cleanup_err + ")"));
            return 1;
        }
        // Remove working tree files now that .git and dirty edits are secured in store
        for (const auto &it : fs::directory_iterator(base.repo_root, ec)) {
            if (ec) break;
            if (normalize_abs_path(it.path()) == normalize_abs_path(base.cowgit_root)) continue;
            remove_all_force(it.path(), ec);
            if (ec) break;
        }
        if (ec) {
            std::string rollback_err;
            rollback_after_git_move(&rollback_err);
            if (rollback_err.empty()) {
                std::string cleanup_err;
                discard_unmoved_store(&cleanup_err);
                if (!cleanup_err.empty()) rollback_err = cleanup_err;
            }
            print_error(as_json, "conversion cleanup failed; repository recovery was " +
                                  (rollback_err.empty() ? std::string("completed") :
                                   std::string("not completed; preserve store ") + repo_store.string() +
                                   " and retry recovery: " + rollback_err));
            return 1;
        }
        MountOptions mopts;
        mopts.frontend = frontend;
        if (!engine_mount(e, mopts, &err)) {
            // Transactional rollback: every step is checked.  If any recovery
            // step fails, retain repo_store and its registry entry so the
            // secured COW data remains available for manual recovery.
            std::string rollback_err;
            rollback_after_git_move(&rollback_err);
            if (rollback_err.empty()) {
                std::string cleanup_err;
                discard_unmoved_store(&cleanup_err);
                if (!cleanup_err.empty()) rollback_err = cleanup_err;
            }
            if (rollback_err.empty()) {
                print_error(as_json, "mount failed; repository and dirty data were restored: " + err);
            } else {
                print_error(as_json, "mount failed; recovery incomplete, preserve conversion store " +
                                      repo_store.string() + " and retry recovery: " + rollback_err +
                                      " (original mount error: " + err + ")");
            }
            return 1;
        }
        if (!upsert_registry_entry(base.cowgit_root, e, &err)) {
            // The mount is live and the preflight recovery entry is still in
            // place; never destroy the working store on a registry write error.
            print_error(as_json, "mounted conversion, but failed refreshing registry entry; store retained at " +
                                  repo_store.string() + ": " + err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"path\": %s, \"restore_cmd\": %s}\n",
                        json::quote(e.id).c_str(),
                        json::quote(e.mount_point_abs).c_str(),
                        json::quote("cowgit restore \"" + e.mount_point_abs + "\"").c_str());
        } else {
            std::printf("Converted %s in-place (store: %s).\n"
                        "Restore to standard Git anytime with:\n  cowgit restore \"%s\"\n",
                        e.mount_point_abs.c_str(), e.store_dir_abs.c_str(), e.mount_point_abs.c_str());
        }
        return 0;
    }

    print_error(as_json, "unknown command: " + cmd);
    return 2;
}
