/**
 * @file cowgit_main.cpp
 *
 * Unified cross-platform `cowgit` (and `git-cow` plugin) CLI entrypoint (Pure MIT).
 */

#include "cowgit_config.h"
#include "cowgit_profiles.h"
#include "cowgit_diff.h"
#include "cowgit_engine.h"
#include "cowgit_git.h"
#include "cowgit_json.h"
#include "cowgit_mcp.h"
#include "cowgit_plaza.h"
#include "cowgit_shim.h"
#include "cowgit_store.h"
#ifdef _WIN32
#include "runtime/config/plyfs_config.h"
#include "cowgit_fsmonitor_win.h"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#endif
#ifdef PLYFS_HAVE_SLAB_BACKEND
#include "unionfs/slab_backend.h"
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#ifndef _WIN32
#include <sys/stat.h>
#endif
#include <fstream>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#ifndef COWGIT_VERSION_STRING
#ifdef PLYFS_VERSION_STRING
#define COWGIT_VERSION_STRING PLYFS_VERSION_STRING
#else
#define COWGIT_VERSION_STRING "0.5.7"
#endif
#endif

namespace {

using namespace cowgit;

#ifdef _WIN32
constexpr char kMonitorOption[] = " [--fsmonitor]";
#else
constexpr char kMonitorOption[] = "";
#endif

void print_usage() {
    std::printf(
        "cowgit %s — Instant Copy-on-Write Git Workspaces & AI Agent Sandboxes (powered by PlyFS)\n\n"
        "Usage: cowgit [-C <dir>] [--store-dir <dir>] [--json] <command> [args...]\n\n"
        "Instant Sandbox Flow:\n"
        "  run [--name <n>] [--keep] [--no-dirty] [--upper slab|local] [--on-exit ask|apply|discard|keep] [--] <cmd...>\n"
        "                                    Run command/agent in an instant COW sandbox of current repo\n\n"
        "Sandbox Lifecycle:\n"
        "  sandbox create [base] [--name <n>] [--no-dirty] [--frontend <f>] [--upper slab|local]\n"
        "  sandbox list [base]\n"
        "  sandbox snapshot <id> [--label <text>]\n"
        "  sandbox reset <id> [--snapshot <snap_id>]\n"
        "  sandbox reset-env <id> [--mount <prefix>]\n"
        "  sandbox diff <id> [--stat]\n"
        "  sandbox apply <id> [--dry-run]\n"
        "  sandbox promote <id> --branch <name>\n"
        "  sandbox destroy <id> [--force] [--purge]\n\n"
        "COW Worktrees (respects standard git worktree semantics + COW ignored deps):\n"
        "  worktree add [path] [-b <branch>] [ref] [--share-ignored <p>] [--base <dir>]%s\n"
        "  worktree list [base]\n"
        "  worktree remove <id|path> [--force] [--purge]\n"
        "  worktree mount <id|path|--all> [--adopt-stray] [--quiet]%s\n"
        "  worktree remount [id|path] [--adopt-stray] [--quiet]\n"
        "  worktree unmount <id|path>\n"
        "  worktree switch <id|path> [ref] [-c <branch>] [--detach] [--force]\n"
        "  worktree reset <id|path> [--hard] [ref]\n"
        "  worktree clean <id|path> -f [-d] [-x] [-n|--dry-run]\n"
        "  worktree stash <push|list|pop|apply|drop> <id|path> [-m <msg>] [-u]\n"
        "  worktree reset-env <id|path> [--mount <prefix>]\n\n"
        "Env Store (Indexed DwarFS Dependency Snapshots):\n"
        "  env seal <dir> [--bind <repo>] [--mount <rel>] [--name <n>]\n"
        "  env snapshots                     List sealed snapshots and shared DwarFS storage\n"
        "  env prune [--drop <key>...] [--dry-run]\n"
        "  env reset <id|path> [--mount <prefix>]\n"
        "  env capture|list|stats|gc [...]   Single-image env store commands\n\n"
        "SlabUpper Storage Maintenance & Offline Salvage:\n"
        "  slab stats <id|path>              Inspect upper.slab live size, LZ4 ratio, and external blobs\n"
        "  slab compact <id|path>            Compact upper.slab dead space and rewrite Tail Index Footer\n"
        "  salvage <id|path|upper.slab> [--out <dir>] [--patch <file>] [--include-submounts]\n"
        "                                    Driver-free offline recovery from upper.slab or cow/ dir\n"
        "  trash <list|restore|purge> [...]  Manage 7-day soft-deleted worktrees & sandboxes\n\n"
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
        "  recover [dir] [--all] [--frontend <f>] [--dry-run]\n"
        "                                    Clean dangling mounts and re-mount disconnected entries\n"
        "  service <install|uninstall|status|run>\n"
        "                                    Manage zero-admin boot/logon auto-recover service\n"
        "  prune [dir] [--dry-run]           Clean orphaned store entries\n"
        "  doctor                            Check Git, mount engine, shim, and workspace readiness\n\n"
        "AI Agent & Git Integration:\n"
        "  mcp                               Start stdio JSON-RPC 2.0 MCP server (19 PlyFS & CowGit tools)\n"
        "  mcp status|install|uninstall [--agy|--claude|--codex|--cursor|--gemini|--all]\n"
        "                                    Check or register CowGit MCP in AI agent configs\n"
        "  setup [targets...] [options]      Zero-friction onboarding alias (mcp status / mcp install)\n"
        "  shim <enable|disable|status>      Manage opt-in reversible PATH Git shim\n\n"
        "Options:\n"
        "  -C <dir>                          Run as if started in <dir> (like git -C)\n"
        "  --store-dir <dir>                 Override .cowgit/ store root\n"
        "  --json                            Machine-readable JSON output\n"
        "  -v, --version                     Show version\n"
        "  -h, --help                        Show help\n",
        COWGIT_VERSION_STRING, kMonitorOption, kMonitorOption);
}

const char *default_local_upper_label() noexcept {
#if defined(_WIN32)
    return "ntfs";
#elif defined(__APPLE__)
    return "apfs";
#else
    return "posix";
#endif
}

bool binary_in_path(const std::string &name) {
    const char *path_env = std::getenv("PATH");
    if (!path_env || !*path_env) return false;
#ifdef _WIN32
    const char sep = ';';
#else
    const char sep = ':';
#endif
    std::string p(path_env);
    std::size_t start = 0;
    while (start <= p.size()) {
        std::size_t end = p.find(sep, start);
        if (end == std::string::npos) end = p.size();
        std::string dir = p.substr(start, end - start);
        if (!dir.empty()) {
            std::error_code ec;
            fs::path cand = fs::path(dir) / name;
            if (fs::is_regular_file(cand, ec)) return true;
#ifdef _WIN32
            fs::path cand_exe = fs::path(dir) / (name + ".exe");
            if (fs::is_regular_file(cand_exe, ec)) return true;
#endif
        }
        if (end == p.size()) break;
        start = end + 1;
    }
    return false;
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
                         const std::vector<std::string> &cli_submounts = {},
                         const std::string &upper_backend = "",
                         const std::vector<std::string> &cli_scratch = {},
                         bool no_profile = false,
                         bool env_auto = false) {
    BaseRepoInfo base;
    std::string detect_err;
    bool is_git_repo = detect_base_repo(base_path, explicit_store_dir, &base, &detect_err);
    fs::path root_dir;
    fs::path cowgit_root;
    std::error_code ec;

    if (is_git_repo) {
        root_dir = base.repo_root;
        cowgit_root = base.cowgit_root;
    } else {
        // Phase 3: General non-Git directory sandbox support
        const fs::path abs_base = normalize_abs_path(base_path);
        if (!fs::is_directory(abs_base, ec)) {
            if (err_out) *err_out = detect_err.empty() ? ("base directory does not exist: " + to_generic_string(abs_base)) : detect_err;
            return false;
        }
        if (!include_dirty) {
            if (err_out) *err_out = "--no-dirty requires a Git repository (non-Git directory sandboxes always mount the directory as lower)";
            return false;
        }
        root_dir = abs_base;
        cowgit_root = resolve_cowgit_root(abs_base, explicit_store_dir);
    }

    if (!ensure_cowgit_root(cowgit_root, false, err_out)) {
        return false;
    }
    if (is_git_repo) {
        ensure_cowgit_excluded(base);
    }

    const std::string repo_slug = sanitize_slug(to_generic_string(root_dir.filename()), "dir");
    const std::string sb_slug = sanitize_slug(name_opt.empty() ? "sb" : name_opt, "sb");
    const std::string short_id = generate_short_id(to_generic_string(root_dir) + sb_slug);
    const std::string entry_id = repo_slug + "__" + sb_slug + "-" + short_id;

    const fs::path sb_dir = cowgit_root / "sandboxes" / entry_id;
    const RepoCowgitConfig rcfg = load_repo_config(root_dir);
    fs::path view_dir;
    if (!resolve_entry_mount_point(root_dir, sb_dir / "view", rcfg, entry_id, "", &view_dir, err_out)) {
        return false;
    }
    const fs::path git_dir = sb_dir / ".git";
    const fs::path cow_dir = sb_dir / "cow";
    const fs::path snaps_dir = sb_dir / "snapshots";
    const fs::path meta_dir = sb_dir / "meta";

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

    if (is_git_repo) {
        if (!init_sandbox_git_dir(base, git_dir, cowgit_root / "cache", include_dirty,
                                  err_out, disable_symlinks)) {
            fs::remove_all(sb_dir, ec);
            return false;
        }
    }

    StoreEntry e;
    e.kind = EntryKind::Sandbox;
    e.id = entry_id;
    e.name = name_opt.empty() ? sb_slug : name_opt;
    e.base_repo = to_generic_string(root_dir);
    e.store_dir_abs = to_generic_string(sb_dir);
    e.store_dir_rel = to_generic_string(fs::relative(sb_dir, cowgit_root, ec));
    e.mount_point_abs = to_generic_string(view_dir);
    e.mount_point_rel = to_generic_string(fs::relative(view_dir, cowgit_root, ec));
    e.git_dir_abs = is_git_repo ? to_generic_string(git_dir) : "";
    e.cow_dir_abs = to_generic_string(cow_dir);
    e.snapshots_dir_abs = to_generic_string(snaps_dir);
    e.meta_dir_abs = to_generic_string(meta_dir);
    e.branch = is_git_repo ? base.head_branch : "";
    e.base_commit = is_git_repo ? base.head_commit : "";
    e.frontend = resolved_frontend;
    e.upper_backend = resolve_upper_backend(upper_backend, rcfg.upper_mode, resolved_frontend);
    e.include_dirty = include_dirty;

    // For clean sandboxes or managed-repo bases, also inherit configured ignored deps
    if (is_git_repo && (!include_dirty || base.kind == BaseRepoKind::ManagedCowgit)) {
        e.share_ignored = normalize_share_ignored(rcfg.share_ignored, root_dir);
    }
    // Composite env submounts (CLI --submount > --env auto lockfile match > config [env.*])
    {
        std::vector<std::string> raw_sm = cli_submounts;
        if (env_auto) {
            const auto matches = resolve_auto_env_matches(
                root_dir, is_git_repo ? base.common_git_dir.string() : "", "",
                no_profile || rcfg.no_profile);
            for (const auto &m : matches) {
                if (m.matched && !m.mount_target.empty() && !m.source_path.empty()) {
                    raw_sm.push_back(m.mount_target + "=" + m.source_path);
                }
            }
        }
        raw_sm.insert(raw_sm.end(), rcfg.env_submounts.begin(), rcfg.env_submounts.end());
        e.env_submounts = normalize_env_submounts(raw_sm, root_dir);
    }
    {
        const ProfileDetectionResult prof =
            detect_ecosystem_profiles(root_dir, no_profile || rcfg.no_profile);
        e.active_profiles = prof.matched_profiles;
        std::vector<std::string> raw_scratch = cli_scratch;
        raw_scratch.insert(raw_scratch.end(), rcfg.scratch_paths.begin(), rcfg.scratch_paths.end());
        raw_scratch.insert(raw_scratch.end(), prof.scratch_paths.begin(), prof.scratch_paths.end());
        e.scratch_submounts = materialize_scratch_submounts(raw_scratch, sb_dir);
    }
    if (is_git_repo) {
        append_submounts_to_git_exclude(git_dir, e.env_submounts);
        append_submounts_to_git_exclude(git_dir, e.scratch_submounts);
    }

    if (!write_entry_state(e, err_out)) {
        fs::remove_all(sb_dir, ec);
        return false;
    }

    MountOptions mopts;
    mopts.frontend = frontend;
    mopts.upper_backend = e.upper_backend;
    mopts.base_is_managed_repo = (is_git_repo && base.kind == BaseRepoKind::ManagedCowgit);
    if (mopts.base_is_managed_repo) {
        mopts.base_repo_cow_dir = base.managed_entry.cow_dir_abs;
    }

    if (!engine_mount(e, mopts, err_out)) {
        cleanup_external_mountpoint(e);
        fs::remove_all(sb_dir, ec);
        return false;
    }

    if (!upsert_registry_entry(cowgit_root, e, err_out)) {
        engine_unmount(e, false);
        cleanup_external_mountpoint(e);
        fs::remove_all(sb_dir, ec);
        return false;
    }

    if (entry_out) *entry_out = std::move(e);
    return true;
}

fs::path cowgit_unmount_history_path() {
#ifdef _WIN32
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        return fs::path(std::wstring(buf, n)) / L"PlyFS" / L"unmount-history.jsonl";
    }
    return {};
#else
    const char *xdg = std::getenv("XDG_STATE_HOME");
    if (xdg && *xdg) {
        return fs::path(xdg) / "plyfs" / "unmount-history.jsonl";
    }
    const char *home = std::getenv("HOME");
    if (home && *home) {
        return fs::path(home) / ".local" / "state" / "plyfs" / "unmount-history.jsonl";
    }
    return {};
#endif
}

uint64_t dir_physical_bytes(const fs::path &root) {
    std::error_code ec;
    if (root.empty() || !fs::exists(root, ec)) return 0;
    uint64_t total = 0;
    auto add_file_phys = [&](const fs::path &p) {
#ifndef _WIN32
        struct stat st{};
        if (::lstat(p.c_str(), &st) == 0) {
            if (S_ISREG(st.st_mode)) {
                total += (st.st_blocks > 0) ? (static_cast<uint64_t>(st.st_blocks) * 512ULL)
                                            : static_cast<uint64_t>(st.st_size);
            }
            return;
        }
#endif
        std::error_code fec;
        if (fs::is_regular_file(p, fec)) {
            const auto sz = fs::file_size(p, fec);
            if (!fec) total += static_cast<uint64_t>(sz);
        }
    };
    if (fs::is_regular_file(root, ec)) {
        add_file_phys(root);
        return total;
    }
    for (auto it = fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        add_file_phys(it->path());
    }
    return total;
}

uint64_t entry_upper_disk_bytes(const StoreEntry &e) {
    uint64_t total = dir_physical_bytes(path_from_utf8(e.cow_dir_abs));
    for (const auto &spec : e.scratch_submounts) {
        const auto eq = spec.find('=');
        if (eq != std::string::npos && eq + 1 < spec.size()) {
            total += dir_physical_bytes(path_from_utf8(spec.substr(eq + 1)));
        }
    }
    return total;
}

uint64_t entry_scratch_disk_bytes(const StoreEntry &e) {
    uint64_t total = 0;
    std::error_code ec;
    auto dir_bytes = [&](const fs::path &dir) {
        if (dir.empty() || !fs::exists(dir, ec)) return;
        for (fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end;
             it != end; it.increment(ec)) {
            if (ec) { ec.clear(); continue; }
            if (it->is_regular_file(ec)) {
                auto sz = it->file_size(ec);
                if (!ec) total += static_cast<uint64_t>(sz);
            }
        }
    };
    for (const auto &spec : e.scratch_submounts) {
        const auto eq = spec.find('=');
        if (eq != std::string::npos && eq + 1 < spec.size()) {
            dir_bytes(path_from_utf8(spec.substr(eq + 1)));
        }
    }
    if (!e.store_dir_abs.empty()) {
        dir_bytes(path_from_utf8(e.store_dir_abs) / "scratch");
    }
    return total;
}

std::string format_human_bytes(uint64_t bytes) {
    char buf[32];
    const double b = static_cast<double>(bytes);
    if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.2f GB", b / (1024.0 * 1024.0 * 1024.0));
    } else if (bytes >= 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f MB", b / (1024.0 * 1024.0));
    } else if (bytes >= 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", b / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    }
    return std::string(buf);
}

uint64_t upper_soft_quota_bytes() {
    const char *env = std::getenv("COWGIT_UPPER_SOFT_QUOTA_MB");
    if (env && *env) {
        try {
            const unsigned long long mb = std::stoull(env);
            if (mb > 0) return mb * 1024ULL * 1024ULL;
        } catch (...) {}
    }
    return 4096ULL * 1024ULL * 1024ULL; // 4 GiB default soft quota
}

bool has_cargo_share_target(const fs::path &repo_root, const std::vector<std::string> &share_ignored) {
    std::error_code ec;
    if (!fs::is_regular_file(repo_root / "Cargo.toml", ec)) return false;
    for (const auto &p : share_ignored) {
        if (p == "target" || p.rfind("target/", 0) == 0) return true;
    }
    return false;
}

std::string utc_timestamp_iso8601() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &tt);
#else
    gmtime_r(&tt, &tm_utc);
#endif
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return std::string(buf);
}

std::string utc_timestamp_compact() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &tt);
#else
    gmtime_r(&tt, &tm_utc);
#endif
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d%02d%02d_%02d%02d%02d",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return std::string(buf);
}

void append_cowgit_unmount_history(const std::string &kind,
                                   const StoreEntry &entry,
                                   const std::string &cow_path,
                                   const std::string &remount_cmd) {
    const fs::path hp = cowgit_unmount_history_path();
    if (hp.empty()) return;
    std::error_code ec;
    fs::create_directories(hp.parent_path(), ec);
    std::ofstream ofs(hp, std::ios::binary | std::ios::app);
    if (!ofs) return;
    ofs << "{\"ts\":" << json::quote(utc_timestamp_iso8601())
        << ",\"kind\":" << json::quote(kind)
        << ",\"id\":" << json::quote(entry.id)
        << ",\"source\":" << json::quote(entry.base_repo)
        << ",\"mount_point\":" << json::quote(entry.mount_point_abs)
        << ",\"cow_path\":" << json::quote(cow_path)
        << ",\"upper_mode\":" << json::quote(entry.upper_backend.empty() ? "slab" : entry.upper_backend)
        << ",\"remount_cmd\":" << json::quote(remount_cmd)
        << "}\n";
}

size_t purge_expired_trash_in_root(const fs::path &cowgit_root,
                                   int older_than_days = 7,
                                   bool purge_all = false) {
    size_t removed = 0;
    std::error_code ec;
    const fs::path trash_root = cowgit_root / "trash";
    if (!fs::is_directory(trash_root, ec)) return 0;
    const auto now_ft = fs::file_time_type::clock::now();
    for (const auto &it : fs::directory_iterator(trash_root, ec)) {
        if (!it.is_directory(ec)) continue;
        bool should_rm = purge_all;
        if (!should_rm) {
            std::error_code tec;
            const auto mtime = it.last_write_time(tec);
            if (!tec) {
                const auto age_hours =
                    std::chrono::duration_cast<std::chrono::hours>(now_ft - mtime).count();
                if (age_hours >= older_than_days * 24) should_rm = true;
            }
        }
        if (should_rm) {
            std::error_code rec;
            remove_all_force(it.path(), rec);
            if (!rec) ++removed;
        }
    }
    return removed;
}

bool destroy_entry_impl(const fs::path &cowgit_root,
                        const StoreEntry &entry,
                        bool force,
                        std::string *err_out,
                        bool purge = false,
                        std::string *trash_path_out = nullptr) {
    (void)force;
    if (!engine_unmount(entry, false, err_out)) {
        return false;
    }
    if (entry.kind == EntryKind::Worktree) {
        remove_worktree_metadata(entry.base_repo, entry.git_dir_abs);
    }
    cleanup_external_mountpoint(entry);
    std::error_code ec;
    if (!purge && fs::exists(entry.store_dir_abs, ec)) {
        const fs::path trash_root = cowgit_root / "trash";
        fs::create_directories(trash_root, ec);
        std::string trash_name = entry.id + "_" + utc_timestamp_compact();
        fs::path trash_dest = trash_root / trash_name;
        int suffix = 1;
        while (fs::exists(trash_dest, ec)) {
            trash_dest = trash_root / (trash_name + "_" + std::to_string(suffix++));
        }
        fs::rename(entry.store_dir_abs, trash_dest, ec);
        if (ec) {
            // Cross-device fallback: copy then remove
            ec.clear();
            fs::copy(entry.store_dir_abs, trash_dest,
                     fs::copy_options::recursive | fs::copy_options::copy_symlinks, ec);
            if (!ec) {
                remove_all_force(entry.store_dir_abs, ec);
            }
        }
        if (ec) {
            if (err_out) *err_out = "failed moving store dir to soft-trash: " + ec.message();
            return false;
        }
        {
            std::ofstream meta(trash_dest / "trash-meta.json", std::ios::binary | std::ios::trunc);
            if (meta) {
                meta << "{\n"
                     << "  \"id\": " << json::quote(entry.id) << ",\n"
                     << "  \"kind\": " << json::quote(entry_kind_name(entry.kind)) << ",\n"
                     << "  \"base_repo\": " << json::quote(entry.base_repo) << ",\n"
                     << "  \"mount_point_abs\": " << json::quote(entry.mount_point_abs) << ",\n"
                     << "  \"upper_backend\": " << json::quote(entry.upper_backend) << ",\n"
                     << "  \"trashed_at\": " << json::quote(utc_timestamp_iso8601()) << "\n"
                     << "}\n";
            }
        }
        const std::string trash_str = trash_dest.string();
        if (trash_path_out) *trash_path_out = trash_str;
        append_cowgit_unmount_history(
            "cowgit-trash", entry, trash_str,
            "cowgit trash restore " + trash_dest.filename().string());
        // Best-effort automatic GC of soft-trash entries older than 7 days.
        (void)purge_expired_trash_in_root(cowgit_root, 7, false);
    } else {
        remove_all_force(entry.store_dir_abs, ec);
        if (ec) {
            if (err_out) *err_out = "failed removing store dir: " + ec.message();
            return false;
        }
    }
    return remove_registry_entry(cowgit_root, entry.id, err_out);
}

int reset_env_entry_impl(const StoreEntry &entry,
                         const std::string &mount_prefix,
                         bool as_json) {
    std::string err;
    std::vector<std::string> targets;
    bool had_changes = false;
    if (!inspect_env_submount_upper(entry.cow_dir_abs, entry.env_submounts, mount_prefix,
                                    &targets, &had_changes, &err)) {
        print_error(as_json, err);
        return 1;
    }
    double usable_ms = 0.0;
    double stage_ms = 0.0;
    double reclaim_ms = 0.0;
    std::string reclaim_warn;
    if (had_changes) {
        const auto t_start = std::chrono::steady_clock::now();
        const bool was_mounted = engine_status(entry).mounted;
        if (was_mounted && !engine_unmount(entry, false, &err)) {
            print_error(as_json, err);
            return 1;
        }
        SubmountResetResult res;
        if (!detach_env_submount_upper(entry.cow_dir_abs, entry.env_submounts, mount_prefix, &res, &err)) {
            if (was_mounted) {
                MountOptions mopts;
                mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
                engine_mount(entry, mopts, nullptr);
            }
            print_error(as_json, err);
            return 1;
        }
        stage_ms = res.stage_ms;
        if (was_mounted) {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            if (!engine_mount(entry, mopts, &err)) {
                print_error(as_json, err);
                return 1;
            }
        }
        usable_ms = std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() - t_start)
                        .count();
        std::string rerr;
        if (!reclaim_detached_submount(res.reclaim_dir, &reclaim_ms, &rerr)) {
            reclaim_warn = rerr;
        }
    }
    if (as_json) {
        std::printf("{\"ok\": true, \"id\": %s, \"reset_mounts\": %s, \"had_changes\": %s, "
                    "\"stage_ms\": %.3f, \"usable_ms\": %.3f, \"reclaim_ms\": %.3f",
                    json::quote(entry.id).c_str(),
                    json::string_array(targets).c_str(),
                    had_changes ? "true" : "false",
                    stage_ms, usable_ms, reclaim_ms);
        if (!reclaim_warn.empty()) {
            std::printf(", \"warning\": %s", json::quote(reclaim_warn).c_str());
        }
        std::printf("}\n");
    } else {
        if (!had_changes) {
            std::printf("Env submount(s) %s in %s already clean (0 private changes).\n",
                        json::string_array(targets).c_str(), entry.id.c_str());
        } else {
            std::printf("Reset env submount(s) %s in %s (usable in %.1f ms, detach %.2f ms, reclaim %.1f ms)\n",
                        json::string_array(targets).c_str(), entry.id.c_str(),
                        usable_ms, stage_ms, reclaim_ms);
            if (!reclaim_warn.empty()) {
                std::fprintf(stderr, "Warning: %s\n", reclaim_warn.c_str());
            }
        }
    }
    return 0;
}

std::vector<std::string> resolve_python_command() {
    if (const char *py = std::getenv("PLYFS_PYTHON"); py && *py) {
        return {std::string(py)};
    }
#ifdef _WIN32
    const std::vector<std::vector<std::string>> candidates = {
        {"python"},
        {"py", "-3"},
        {"python3"},
    };
#else
    const std::vector<std::vector<std::string>> candidates = {
        {"python3"},
        {"python"},
    };
#endif
    for (const auto &cand : candidates) {
        std::vector<std::string> probe = cand;
        probe.push_back("-c");
        probe.push_back("import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)");
        const ProcessResult r = run_process(probe);
        if (r.exit_code == 0) {
            return cand;
        }
    }
    return {};
}

bool resolve_entry_anywhere(const std::string &id_or_path,
                            const std::string &explicit_store_dir,
                            fs::path *cowgit_root_out,
                            StoreEntry *entry_out,
                            std::string *err_out);

int cmd_slab(const std::vector<std::string> &args,
             const std::string &explicit_store_dir,
             bool as_json) {
    if (args.empty() || args[0] == "-h" || args[0] == "--help") {
        std::printf(
            "Usage: cowgit slab <stats|compact|verify|repair> <id|path> [--json]\n\n"
            "  stats <id|path>    Inspect upper.slab size, live bytes, LZ4 ratio, ECC stripes, and external blobs\n"
            "  compact <id|path>  Compact upper.slab (quiesces if mounted) and rewrite RS-protected Footer\n"
            "  verify <id|path>   Scrub all 4 KiB pages, superblock slots, and RS(255,223) footer (read-only)\n"
            "  repair <id|path>   Scrub and self-heal damaged superblock/footer/data pages in place via ECC\n");
        return 0;
    }
#ifndef PLYFS_HAVE_SLAB_BACKEND
    (void)explicit_store_dir;
    print_error(as_json, "SlabUpper backend is not built into this binary");
    return 1;
#else
    const std::string sub = args[0];
    if (sub != "stats" && sub != "compact" && sub != "verify" && sub != "repair") {
        print_error(as_json, "unknown slab subcommand: " + sub);
        return 2;
    }
    if (args.size() < 2) {
        print_error(as_json, "usage: cowgit slab " + sub + " <id|path>");
        return 2;
    }
    fs::path cg_root;
    StoreEntry entry;
    std::string err;
    std::error_code ec;
    fs::path target_path(args[1]);
    fs::path slab_target;
    std::string target_id;
    bool has_entry = false;
    if (fs::is_regular_file(target_path, ec) && target_path.extension() == ".slab") {
        slab_target = target_path;
        target_id = target_path.string();
    } else if (fs::is_regular_file(target_path / "upper.slab", ec)) {
        slab_target = target_path / "upper.slab";
        target_id = target_path.string();
    } else if (resolve_entry_anywhere(args[1], explicit_store_dir, &cg_root, &entry, &err)) {
        has_entry = true;
        target_id = entry.id;
        slab_target = fs::path(entry.cow_dir_abs) / "upper.slab";
        if (!fs::is_regular_file(slab_target, ec)) {
            print_error(as_json, "entry does not use SlabUpper (no upper.slab in " + entry.cow_dir_abs + ")");
            return 1;
        }
    } else {
        print_error(as_json, err);
        return 1;
    }
    const fs::path slab_file = slab_target;
    const std::wstring slab_open_w = slab_file.wstring();

    if (sub == "stats") {
        auto slab = plyfs::make_slab_backend_readonly(slab_open_w);
        plyfs::SlabStats st{};
        if (!slab || !plyfs::slab_backend_stats(slab.get(), &st)) {
            print_error(as_json, "failed inspecting upper.slab");
            return 1;
        }
        const double dead_pct = (st.slab_bytes > 0 && st.slab_bytes > st.live_bytes)
            ? (100.0 * static_cast<double>(st.slab_bytes - st.live_bytes) / static_cast<double>(st.slab_bytes))
            : 0.0;
        if (as_json) {
            std::printf(
                "{\"ok\": true, \"id\": %s, \"format_version\": %u, \"slab_bytes\": %llu, \"live_bytes\": %llu, "
                "\"dead_pct\": %.1f, \"file_count\": %llu, \"dir_count\": %llu, "
                "\"compressed_chunks\": %llu, \"compressed_raw_bytes\": %llu, "
                "\"compressed_stored_bytes\": %llu, \"external_blob_count\": %llu, "
                "\"external_blob_bytes\": %llu, \"ecc_stripe_k\": %u, \"ecc_stripes\": %llu, "
                "\"ecc_repaired_pages\": %llu, \"ecc_repaired_footers\": %llu, \"loaded_from_footer\": %s}\n",
                json::quote(target_id).c_str(),
                st.format_version,
                static_cast<unsigned long long>(st.slab_bytes),
                static_cast<unsigned long long>(st.live_bytes),
                dead_pct,
                static_cast<unsigned long long>(st.file_count),
                static_cast<unsigned long long>(st.dir_count),
                static_cast<unsigned long long>(st.compressed_chunks),
                static_cast<unsigned long long>(st.compressed_raw_bytes),
                static_cast<unsigned long long>(st.compressed_stored_bytes),
                static_cast<unsigned long long>(st.external_blob_count),
                static_cast<unsigned long long>(st.external_blob_bytes),
                st.ecc_stripe_k,
                static_cast<unsigned long long>(st.ecc_stripes),
                static_cast<unsigned long long>(st.ecc_repaired_pages),
                static_cast<unsigned long long>(st.ecc_repaired_footers),
                st.loaded_from_footer ? "true" : "false");
        } else {
            std::printf("SlabUpper stats for %s (PLYSLAB%u)\n"
                        "  slab file  : %s (%llu B, live %llu B, dead %.1f%%)\n"
                        "  entries    : %llu files, %llu dirs (footer: %s)\n"
                        "  LZ4 chunks : %llu (%llu B -> %llu B)\n"
                        "  ECC stripes: %llu (K=%u, repaired pages=%llu, footers=%llu)\n"
                        "  ext blobs  : %llu (%llu B)\n",
                        target_id.c_str(), st.format_version, slab_file.string().c_str(),
                        static_cast<unsigned long long>(st.slab_bytes),
                        static_cast<unsigned long long>(st.live_bytes),
                        dead_pct,
                        static_cast<unsigned long long>(st.file_count),
                        static_cast<unsigned long long>(st.dir_count),
                        st.loaded_from_footer ? "yes" : "no",
                        static_cast<unsigned long long>(st.compressed_chunks),
                        static_cast<unsigned long long>(st.compressed_raw_bytes),
                        static_cast<unsigned long long>(st.compressed_stored_bytes),
                        static_cast<unsigned long long>(st.ecc_stripes),
                        st.ecc_stripe_k,
                        static_cast<unsigned long long>(st.ecc_repaired_pages),
                        static_cast<unsigned long long>(st.ecc_repaired_footers),
                        static_cast<unsigned long long>(st.external_blob_count),
                        static_cast<unsigned long long>(st.external_blob_bytes));
        }
        return 0;
    }

    if (sub == "verify" || sub == "repair") {
        const bool do_repair = (sub == "repair");
        const bool was_mounted = do_repair && has_entry && engine_status(entry).mounted;
        if (was_mounted && !engine_unmount(entry, false, &err)) {
            print_error(as_json, "failed unmounting before repair: " + err);
            return 1;
        }
        plyfs::SlabScrubReport rep{};
        bool healthy = false;
        {
            auto slab = do_repair ? plyfs::make_slab_backend(slab_open_w)
                                  : plyfs::make_slab_backend_readonly(slab_open_w);
            if (!slab) {
                print_error(as_json, "failed opening upper.slab");
                return 1;
            }
            healthy = plyfs::slab_backend_scrub_and_repair(slab.get(), &rep, do_repair);
        }
        if (was_mounted) {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            std::string merr;
            engine_mount(entry, mopts, &merr);
        }
        if (as_json) {
            std::printf(
                "{\"ok\": %s, \"healthy\": %s, \"id\": %s, \"repaired\": %s, "
                "\"stripes_checked\": %llu, \"pages_checked\": %llu, \"corrupted_pages\": %llu, "
                "\"repaired_pages\": %llu, \"unrecoverable_pages\": %llu, "
                "\"footer_repaired_bytes\": %llu, \"superblock_repaired\": %s}\n",
                healthy ? "true" : "false",
                rep.healthy ? "true" : "false",
                json::quote(target_id).c_str(),
                do_repair ? "true" : "false",
                static_cast<unsigned long long>(rep.stripes_checked),
                static_cast<unsigned long long>(rep.pages_checked),
                static_cast<unsigned long long>(rep.corrupted_pages),
                static_cast<unsigned long long>(rep.repaired_pages),
                static_cast<unsigned long long>(rep.unrecoverable_pages),
                static_cast<unsigned long long>(rep.footer_repaired_bytes),
                rep.superblock_repaired ? "true" : "false");
        } else {
            std::printf("SlabUpper %s for %s: %s\n"
                        "  stripes=%llu, pages=%llu, corrupted=%llu, repaired=%llu, unrecoverable=%llu\n"
                        "  footer_repaired_bytes=%llu, superblock_repaired=%s\n",
                        sub.c_str(), target_id.c_str(), rep.healthy ? "HEALTHY" : "DAMAGED",
                        static_cast<unsigned long long>(rep.stripes_checked),
                        static_cast<unsigned long long>(rep.pages_checked),
                        static_cast<unsigned long long>(rep.corrupted_pages),
                        static_cast<unsigned long long>(rep.repaired_pages),
                        static_cast<unsigned long long>(rep.unrecoverable_pages),
                        static_cast<unsigned long long>(rep.footer_repaired_bytes),
                        rep.superblock_repaired ? "yes" : "no");
        }
        return healthy ? 0 : 1;
    }

    // sub == "compact"
    const bool was_mounted = has_entry && engine_status(entry).mounted;
    if (was_mounted && !engine_unmount(entry, false, &err)) {
        print_error(as_json, "failed unmounting before compact: " + err);
        return 1;
    }
    const auto t0 = std::chrono::steady_clock::now();
    plyfs::SlabStats before{}, after{};
    bool ok = false;
    {
        auto slab = plyfs::make_slab_backend(slab_open_w);
        if (slab && plyfs::slab_backend_stats(slab.get(), &before)) {
            ok = plyfs::slab_backend_compact(slab.get()) &&
                 plyfs::slab_backend_stats(slab.get(), &after);
        }
    }
    const double ms = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - t0).count();
    if (was_mounted) {
        MountOptions mopts;
        mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
        mopts.upper_backend = entry.upper_backend;
        std::string rem_err;
        if (!engine_mount(entry, mopts, &rem_err)) {
            print_error(as_json, "compacted but remount failed: " + rem_err);
            return 1;
        }
    }
    if (!ok) {
        print_error(as_json, "failed compacting upper.slab");
        return 1;
    }
    const double reclaimed_pct = before.slab_bytes > 0
        ? (100.0 * (1.0 - static_cast<double>(after.slab_bytes) / static_cast<double>(before.slab_bytes)))
        : 0.0;
    if (as_json) {
        std::printf("{\"ok\": true, \"id\": %s, \"before_bytes\": %llu, \"after_bytes\": %llu, "
                    "\"reclaimed_pct\": %.1f, \"compact_ms\": %.2f}\n",
                    json::quote(entry.id).c_str(),
                    static_cast<unsigned long long>(before.slab_bytes),
                    static_cast<unsigned long long>(after.slab_bytes),
                    reclaimed_pct, ms);
    } else if (after.slab_bytes > before.slab_bytes) {
        const unsigned long long delta =
            static_cast<unsigned long long>(after.slab_bytes - before.slab_bytes);
        std::printf("Compacted %s: %llu B -> %llu B (+%llu B index/footer overhead) in %.2f ms\n",
                    entry.id.c_str(),
                    static_cast<unsigned long long>(before.slab_bytes),
                    static_cast<unsigned long long>(after.slab_bytes),
                    delta, ms);
    } else {
        std::printf("Compacted %s: %llu B -> %llu B (%.1f%% reclaimed) in %.2f ms\n",
                    entry.id.c_str(),
                    static_cast<unsigned long long>(before.slab_bytes),
                    static_cast<unsigned long long>(after.slab_bytes),
                    reclaimed_pct, ms);
    }
    return 0;
#endif
}

int cmd_salvage(const std::vector<std::string> &args,
                const std::string &explicit_store_dir,
                bool as_json) {
    if (args.empty() || args[0] == "-h" || args[0] == "--help") {
        std::printf(
            "Usage: cowgit salvage <id|mount_path|cow_dir|upper.slab> [options]\n\n"
            "Driver-free offline recovery from SlabUpper (upper.slab) or loose cow/ upper layers.\n"
            "Works even if WinFsp/FUSE is uninstalled, the mount worker crashed, or the registry is missing.\n\n"
            "Options:\n"
            "  --out <dir>            Export all Added/Modified files + SALVAGE_MANIFEST.txt to <dir>\n"
            "  --patch <file>         Write a unified diff .patch file (applicable with `git apply`)\n"
            "  --base <dir>           Override base repository directory for diff/modified classification\n"
            "  --include-submounts    Include upper writes under env submounts (excluded by default)\n"
            "  --json                 Machine-readable JSON output\n");
        return 0;
    }

    std::string target;
    std::string out_dir_str;
    std::string patch_file_str;
    std::string base_override;
    bool include_submounts = false;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "--out" && i + 1 < args.size()) {
            out_dir_str = args[++i];
        } else if (a == "--patch" && i + 1 < args.size()) {
            patch_file_str = args[++i];
        } else if (a == "--base" && i + 1 < args.size()) {
            base_override = args[++i];
        } else if (a == "--include-submounts") {
            include_submounts = true;
        } else if (!a.empty() && a[0] != '-' && target.empty()) {
            target = a;
        } else {
            print_error(as_json, "unknown or incomplete option for salvage: " + a);
            return 2;
        }
    }
    if (target.empty()) {
        print_error(as_json, "usage: cowgit salvage <id|mount_path|cow_dir|upper.slab> [--out <dir>] [--patch <file>]");
        return 2;
    }

    fs::path cow_source;
    fs::path base_dir;
    std::vector<std::string> submounts;
    std::string resolved_id;

    // 1. Prefer raw file/dir if target directly points at an upper.slab file or cow/ dir
    std::error_code ec;
    const fs::path raw_cand = normalize_abs_path(target);
    bool resolved_from_registry = false;
    if (fs::is_regular_file(raw_cand, ec) &&
        (raw_cand.extension() == ".slab" || raw_cand.filename() == "upper.slab")) {
        cow_source = raw_cand;
        resolved_id = raw_cand.filename().string();
    } else {
        fs::path cg_root;
        StoreEntry entry;
        std::string rerr;
        if (resolve_entry_anywhere(target, explicit_store_dir, &cg_root, &entry, &rerr)) {
            resolved_from_registry = true;
            resolved_id = entry.id;
            cow_source = fs::path(entry.cow_dir_abs);
            if (!entry.base_repo.empty()) base_dir = fs::path(entry.base_repo);
            submounts = entry.env_submounts;
        } else if (fs::is_directory(raw_cand, ec)) {
            // Allow pointing directly at a cow/ directory or an entry store dir containing cow/
            if (fs::is_regular_file(raw_cand / "upper.slab", ec)) {
                cow_source = raw_cand;
            } else if (fs::is_directory(raw_cand / "cow", ec)) {
                cow_source = raw_cand / "cow";
            } else {
                cow_source = raw_cand;
            }
            resolved_id = raw_cand.filename().string();
        } else {
            print_error(as_json, rerr.empty() ? ("cannot resolve salvage target: " + target) : rerr);
            return 1;
        }
    }

    if (!base_override.empty()) {
        base_dir = normalize_abs_path(base_override);
    }

    const fs::path out_dir = out_dir_str.empty() ? fs::path{} : normalize_abs_path(out_dir_str);
    const fs::path patch_file = patch_file_str.empty() ? fs::path{} : normalize_abs_path(patch_file_str);

    SalvageResult res;
    std::string err;
    if (!salvage_cow_changes(base_dir, cow_source, out_dir, patch_file,
                             include_submounts, &res, &err, submounts)) {
        print_error(as_json, err);
        return 1;
    }

    const bool preview_only = out_dir.empty() && patch_file.empty();
    if (as_json) {
        std::ostringstream files_json;
        files_json << "[";
        for (std::size_t i = 0; i < res.changes.size(); ++i) {
            if (i > 0) files_json << ",";
            const auto &c = res.changes[i];
            files_json << "{\"path\":" << json::quote(c.rel_path)
                       << ",\"kind\":" << json::quote(change_kind_name(c.kind))
                       << ",\"size\":" << c.size << "}";
        }
        files_json << "]";
        std::printf(
            "{\"ok\": true, \"id\": %s, \"from_registry\": %s, \"source\": %s, "
            "\"backend\": %s, \"loaded_from_footer\": %s, \"preview_only\": %s, "
            "\"change_count\": %llu, \"files_exported\": %llu, \"files_failed\": %llu, \"total_bytes\": %llu, "
            "\"deletions_recorded\": %llu, \"out_dir\": %s, \"manifest_file\": %s, "
            "\"patch_written\": %s, \"patch_file\": %s, \"warnings\": %s, \"changes\": %s}\n",
            json::quote(resolved_id).c_str(),
            resolved_from_registry ? "true" : "false",
            json::quote(to_generic_string(cow_source)).c_str(),
            json::quote(res.backend_kind).c_str(),
            res.loaded_from_footer ? "true" : "false",
            preview_only ? "true" : "false",
            static_cast<unsigned long long>(res.changes.size()),
            static_cast<unsigned long long>(res.files_exported),
            static_cast<unsigned long long>(res.files_failed),
            static_cast<unsigned long long>(res.total_bytes),
            static_cast<unsigned long long>(res.deletions_recorded),
            json::quote(out_dir.empty() ? std::string{} : to_generic_string(out_dir)).c_str(),
            json::quote(res.manifest_file.empty() ? std::string{} : to_generic_string(res.manifest_file)).c_str(),
            res.patch_written ? "true" : "false",
            json::quote(patch_file.empty() ? std::string{} : to_generic_string(patch_file)).c_str(),
            json::string_array(res.warnings).c_str(),
            files_json.str().c_str());
        return 0;
    }

    if (preview_only) {
        std::printf("CowGit Offline Salvage Preview (%s, backend=%s):\n",
                    resolved_id.c_str(), res.backend_kind.c_str());
        std::printf("  source : %s\n", to_generic_string(cow_source).c_str());
        if (res.changes.empty()) {
            std::printf("  (no uncommitted changes found in upper layer)\n");
        } else {
            uint64_t preview_bytes = 0;
            for (const auto &c : res.changes) {
                const char tag = (c.kind == ChangeKind::Added) ? 'A'
                                 : (c.kind == ChangeKind::Deleted ? 'D' : 'M');
                std::printf("  %c  %s", tag, c.rel_path.c_str());
                if (c.kind != ChangeKind::Deleted) {
                    std::printf(" (%llu B)", static_cast<unsigned long long>(c.size));
                    preview_bytes += c.size;
                }
                std::printf("\n");
            }
            std::printf("\nTotal: %llu change(s), %llu bytes recoverable.\n"
                        "To export files: cowgit salvage \"%s\" --out \"./salvaged-%s\"\n"
                        "To write patch : cowgit salvage \"%s\" --patch \"./salvaged-%s.patch\"\n",
                        static_cast<unsigned long long>(res.changes.size()),
                        static_cast<unsigned long long>(preview_bytes),
                        target.c_str(), sanitize_slug(resolved_id, "work").c_str(),
                        target.c_str(), sanitize_slug(resolved_id, "work").c_str());
        }
        return 0;
    }

    std::printf("CowGit Offline Salvage Complete (%s, backend=%s):\n",
                resolved_id.c_str(), res.backend_kind.c_str());
    if (!out_dir.empty()) {
        std::printf("  exported : %llu file(s) (%llu B) -> %s\n",
                    static_cast<unsigned long long>(res.files_exported),
                    static_cast<unsigned long long>(res.total_bytes),
                    to_generic_string(out_dir).c_str());
        std::printf("  manifest : %s\n", to_generic_string(res.manifest_file).c_str());
    }
    if (res.deletions_recorded > 0) {
        std::printf("  deletions: %llu path(s) recorded\n",
                    static_cast<unsigned long long>(res.deletions_recorded));
    }
    if (res.patch_written) {
        std::printf("  patch    : %s\n", to_generic_string(patch_file).c_str());
    }
    if (res.files_failed > 0 || !res.warnings.empty()) {
        std::printf("  warnings : %llu file(s) failed to export\n",
                    static_cast<unsigned long long>(res.files_failed));
        for (const auto &w : res.warnings) {
            std::printf("    ! %s\n", w.c_str());
        }
    }
    return 0;
}

int cmd_sandbox(const std::vector<std::string> &args,
                const std::string &explicit_store_dir,
                bool as_json);
int cmd_run(const std::vector<std::string> &args,
            const std::string &explicit_store_dir,
            bool as_json);

int cmd_env(const std::vector<std::string> &args,
            const std::string &explicit_store_dir,
            bool as_json) {
    if (args.empty() || args[0] == "-h" || args[0] == "--help") {
        std::printf(
            "Usage: cowgit env <subcommand> [args...]\n\n"
            "Ecosystem Profiles & Lockfile-Hash Auto-Matching:\n"
            "  inspect [dir] [--no-profile] [--json]\n"
            "                                    Inspect detected profiles, scratch paths, lockfile bindings & env vars\n"
            "  register <src> --lockfile <f> [--mount <rel>] [--name <n>] [--json]\n"
            "                                    Register an env image or dir keyed by exact lockfile SHA-256\n"
            "  resolve [dir] [--ref <git-ref>] [--no-profile] [--json]\n"
            "                                    Resolve lockfile-matched env submounts (--env auto preview)\n\n"
            "General CoW Sandboxes (works on ANY Git or non-Git directory):\n"
            "  sandbox <create|list|snapshot|reset|reset-env|diff|apply|destroy> [...]\n"
            "  run [options] [--] <cmd...>       Run command in an instant CoW sandbox of current directory\n\n"
            "Indexed DwarFS Snapshot Store:\n"
            "  seal <dir> [--bind <repo>] [--mount <rel>] [--name <n>] [--json]\n"
            "                                    Seal directory into indexed .plyenv DwarFS snapshot\n"
            "  snapshots [--json]                List sealed snapshots and shared DwarFS storage\n"
            "  prune [--drop <key>...] [--dry-run] [--json]\n"
            "                                    Drop snapshots and GC unreferenced DwarFS segments\n\n"
            "Workspace Private Env Layer:\n"
            "  reset <id|path> [--mount <prefix>]\n"
            "                                    Fast-reset private COW layer of env submount(s)\n\n"
            "Single-Image Store:\n"
            "  capture <dir> [-t <fmt>] [--lockfile <f>] [--bind <repo>] [--mount <rel>] [--name <n>]\n"
            "  list [--json]                     List single-image captures\n"
            "  stats [--json]                    Show single-image capture statistics\n"
            "  gc [--all] [--dry-run]            Remove dangling (or --all) single-image captures\n");
        return 0;
    }

    const std::string &sub = args[0];
    if (sub == "inspect") {
        std::string target_dir = ".";
        bool no_profile = false;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-h" || args[i] == "--help") {
                std::printf("Usage: cowgit env inspect [dir] [--no-profile] [--json]\n"
                            "Shows detected ecosystem profiles, scratch submount paths, lockfile -> env bindings,\n"
                            "injected runtime env vars, and active layered config files.\n");
                return 0;
            } else if (args[i] == "--no-profile") {
                no_profile = true;
            } else if (!args[i].empty() && args[i][0] != '-') {
                target_dir = args[i];
            } else {
                print_error(as_json, "unknown option for env inspect: " + args[i]);
                return 2;
            }
        }
        std::error_code ec;
        fs::path root = normalize_abs_path(fs::path(target_dir));
        BaseRepoInfo base;
        if (detect_base_repo(root, explicit_store_dir, &base, nullptr)) {
            root = base.repo_root;
        }
        const RepoCowgitConfig rcfg = load_repo_config(root);
        const ProfileDetectionResult prof =
            detect_ecosystem_profiles(root, no_profile || rcfg.no_profile);
        std::vector<std::string> all_scratch = rcfg.scratch_paths;
        all_scratch.insert(all_scratch.end(), prof.scratch_paths.begin(), prof.scratch_paths.end());
        all_scratch = normalize_scratch_prefixes(all_scratch);

        if (as_json) {
            std::ostringstream os;
            os << "{\"ok\": true"
               << ", \"root\": " << json::quote(to_generic_string(root))
               << ", \"disabled\": " << (prof.disabled ? "true" : "false")
               << ", \"profiles\": " << json::string_array(prof.matched_profiles)
               << ", \"scratch_paths\": " << json::string_array(all_scratch)
               << ", \"env_bindings\": [";
            for (std::size_t i = 0; i < prof.env_bindings.size(); ++i) {
                if (i > 0) os << ", ";
                const auto &b = prof.env_bindings[i];
                os << "{\"profile\": " << json::quote(b.profile_name)
                   << ", \"lockfile\": " << json::quote(b.lockfile)
                   << ", \"mount_target\": " << json::quote(b.mount_target) << "}";
            }
            os << "], \"env_vars\": {";
            for (std::size_t i = 0; i < prof.env_vars.size(); ++i) {
                if (i > 0) os << ", ";
                os << json::quote(prof.env_vars[i].first) << ": " << json::quote(prof.env_vars[i].second);
            }
            os << "}, \"config_sources\": {"
               << "\"repo\": " << json::quote(rcfg.source_file)
               << ", \"global\": " << json::quote(rcfg.global_source_file)
               << ", \"local\": " << json::quote(rcfg.local_source_file)
               << "}}\n";
            std::fputs(os.str().c_str(), stdout);
        } else {
            std::printf("PlyFS Env Inspect (%s)\n", to_generic_string(root).c_str());
            std::printf("  profiles      : %s\n",
                        prof.disabled ? "disabled (--no-profile)"
                                      : (prof.matched_profiles.empty() ? "none" : json::string_array(prof.matched_profiles).c_str()));
            std::printf("  scratch_paths : %s\n",
                        all_scratch.empty() ? "none" : json::string_array(all_scratch).c_str());
            if (!prof.env_bindings.empty()) {
                std::printf("  env_bindings  :\n");
                for (const auto &b : prof.env_bindings) {
                    std::printf("    - [%s] %s -> %s\n",
                                b.profile_name.c_str(), b.lockfile.c_str(),
                                b.mount_target.empty() ? "(lockfile only)" : b.mount_target.c_str());
                }
            }
            if (!prof.env_vars.empty()) {
                std::printf("  env_vars      :\n");
                for (const auto &ev : prof.env_vars) {
                    std::printf("    - %s=%s\n", ev.first.c_str(), ev.second.c_str());
                }
            }
            if (!rcfg.local_source_file.empty()) std::printf("  local_config  : %s\n", rcfg.local_source_file.c_str());
            if (!rcfg.global_source_file.empty()) std::printf("  global_config : %s\n", rcfg.global_source_file.c_str());
            if (!rcfg.source_file.empty() && rcfg.source_file != rcfg.local_source_file) {
                std::printf("  repo_config   : %s\n", rcfg.source_file.c_str());
            }
        }
        return 0;
    }
    if (sub == "reset") {
        if (args.size() < 2 || args[1] == "-h" || args[1] == "--help") {
            std::printf("Usage: cowgit env reset <id|path> [--mount <prefix>]\n");
            return args.size() >= 2 ? 0 : 2;
        }
        std::string mount_prefix;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if ((args[i] == "--mount" || args[i] == "-m") && i + 1 < args.size()) {
                mount_prefix = args[++i];
            } else {
                print_error(as_json, "unknown option for env reset: " + args[i]);
                return 2;
            }
        }
        fs::path cg_root;
        StoreEntry entry;
        std::string err;
        if (!resolve_entry_anywhere(args[1], explicit_store_dir, &cg_root, &entry, &err)) {
            print_error(as_json, err);
            return 1;
        }
        return reset_env_entry_impl(entry, mount_prefix, as_json);
    }
    if (sub == "sandbox") {
        std::vector<std::string> sub_args(args.begin() + 1, args.end());
        return cmd_sandbox(sub_args, explicit_store_dir, as_json);
    }
    if (sub == "run") {
        std::vector<std::string> sub_args(args.begin() + 1, args.end());
        return cmd_run(sub_args, explicit_store_dir, as_json);
    }
    if (sub == "register") {
        std::string source_path;
        std::string lockfile_path;
        std::string mount_target;
        std::string name;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-h" || args[i] == "--help") {
                std::printf("Usage: cowgit env register <source_path> --lockfile <file> [--mount <rel>] [--name <n>] [--json]\n");
                return 0;
            } else if (args[i] == "--lockfile" && i + 1 < args.size()) {
                lockfile_path = args[++i];
            } else if ((args[i] == "--mount" || args[i] == "-m") && i + 1 < args.size()) {
                mount_target = args[++i];
            } else if (args[i] == "--name" && i + 1 < args.size()) {
                name = args[++i];
            } else if (!args[i].empty() && args[i][0] != '-' && source_path.empty()) {
                source_path = args[i];
            } else {
                print_error(as_json, "unknown option for env register: " + args[i]);
                return 2;
            }
        }
        if (source_path.empty() || lockfile_path.empty()) {
            print_error(as_json, "usage: cowgit env register <source_path> --lockfile <file> [--mount <rel>] [--name <n>]");
            return 2;
        }
        std::string sha256;
        fs::path idx_file;
        std::string err;
        if (!register_lockfile_env(source_path, lockfile_path, mount_target, name,
                                   &sha256, &idx_file, &err)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"lockfile_sha256\": %s, \"index_file\": %s, \"source_path\": %s}\n",
                        json::quote(sha256).c_str(),
                        json::quote(to_generic_string(idx_file)).c_str(),
                        json::quote(to_generic_string(normalize_abs_path(source_path))).c_str());
        } else {
            std::printf("Registered lockfile env\n  sha256 : %s\n  source : %s\n  index  : %s\n",
                        sha256.c_str(),
                        to_generic_string(normalize_abs_path(source_path)).c_str(),
                        to_generic_string(idx_file).c_str());
        }
        return 0;
    }
    if (sub == "resolve") {
        std::string target_dir = ".";
        std::string git_ref;
        bool no_profile = false;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-h" || args[i] == "--help") {
                std::printf("Usage: cowgit env resolve [dir] [--ref <git-ref>] [--no-profile] [--json]\n");
                return 0;
            } else if (args[i] == "--ref" && i + 1 < args.size()) {
                git_ref = args[++i];
            } else if (args[i] == "--no-profile") {
                no_profile = true;
            } else if (!args[i].empty() && args[i][0] != '-') {
                target_dir = args[i];
            } else {
                print_error(as_json, "unknown option for env resolve: " + args[i]);
                return 2;
            }
        }
        fs::path root = normalize_abs_path(fs::path(target_dir));
        std::string common_git;
        BaseRepoInfo base;
        if (detect_base_repo(root, explicit_store_dir, &base, nullptr)) {
            root = base.repo_root;
            common_git = base.common_git_dir.string();
        }
        const RepoCowgitConfig rcfg = load_repo_config(root);
        const auto matches = resolve_auto_env_matches(root, common_git, git_ref,
                                                      no_profile || rcfg.no_profile);
        if (as_json) {
            std::ostringstream os;
            os << "{\"ok\": true, \"root\": " << json::quote(to_generic_string(root))
               << ", \"ref\": " << json::quote(git_ref)
               << ", \"matches\": [";
            for (std::size_t i = 0; i < matches.size(); ++i) {
                if (i > 0) os << ", ";
                const auto &m = matches[i];
                os << "{\"profile\": " << json::quote(m.profile_name)
                   << ", \"lockfile\": " << json::quote(m.lockfile)
                   << ", \"lockfile_sha256\": " << json::quote(m.lockfile_sha256)
                   << ", \"mount_target\": " << json::quote(m.mount_target)
                   << ", \"matched\": " << (m.matched ? "true" : "false")
                   << ", \"source_path\": " << json::quote(m.source_path)
                   << ", \"name\": " << json::quote(m.env_name) << "}";
            }
            os << "]}\n";
            std::fputs(os.str().c_str(), stdout);
        } else {
            std::printf("PlyFS Env Resolve (%s%s)\n",
                        to_generic_string(root).c_str(),
                        git_ref.empty() ? "" : (" @ " + git_ref).c_str());
            if (matches.empty()) {
                std::printf("  (no lockfiles detected)\n");
            }
            for (const auto &m : matches) {
                if (m.matched) {
                    std::printf("  [HIT ] %-18s %s -> %s=%s\n",
                                m.lockfile.c_str(), m.lockfile_sha256.substr(0, 12).c_str(),
                                m.mount_target.c_str(), m.source_path.c_str());
                } else {
                    std::printf("  [MISS] %-18s %s (target: %s)\n",
                                m.lockfile.c_str(), m.lockfile_sha256.substr(0, 12).c_str(),
                                m.mount_target.empty() ? "-" : m.mount_target.c_str());
                }
            }
        }
        return 0;
    }

    const bool known_py_sub =
        (sub == "seal" || sub == "snapshots" || sub == "prune" ||
         sub == "capture" || sub == "list" || sub == "stats" || sub == "gc");
    if (!known_py_sub) {
        print_error(as_json, "unknown env subcommand: " + sub);
        return 2;
    }

    const fs::path script = resolve_env_tool_script();
    if (script.empty()) {
        print_error(as_json,
                    "plyfs-env.py not found next to cowgit installation "
                    "(checked ../share/plyfs/tools, ./tools, ../tools; set PLYFS_ENV_TOOL to override)");
        return 1;
    }

    const std::vector<std::string> py_cmd = resolve_python_command();
    if (py_cmd.empty()) {
        print_error(as_json,
                    "cowgit env requires Python 3.9+ (install Python 3 or set PLYFS_PYTHON)");
        return 1;
    }

    std::vector<std::string> argv = py_cmd;
    argv.push_back(script.string());
    bool has_help_flag = false;
    for (const auto &a : args) {
        if (a == "-h" || a == "--help") has_help_flag = true;
        argv.push_back(a);
    }
    const bool supports_json =
        (sub == "seal" || sub == "snapshots" || sub == "prune" || sub == "list" || sub == "stats");
    if (as_json && supports_json && !has_help_flag) {
        argv.push_back("--json");
    }
    return run_interactive_process(argv, {});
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
            "  reset-env <id> [--mount <prefix>]\n"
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
        std::string upper_backend;
        bool include_dirty = true;
        bool no_profile = false;
        bool env_auto = false;
        std::vector<std::string> cli_submounts;
        std::vector<std::string> cli_scratch;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-h" || args[i] == "--help") {
                std::printf("Usage: cowgit sandbox create [base] [--name <n>] [--no-dirty] [--frontend <f>] [--upper slab|local] [--submount <rel=src>] [--scratch <p>] [--env auto|none] [--no-profile]\n");
                return 0;
            } else if (args[i] == "--name" && i + 1 < args.size()) {
                name = args[++i];
            } else if (args[i] == "--frontend" && i + 1 < args.size()) {
                frontend = args[++i];
            } else if ((args[i] == "--upper" || args[i] == "--upper-backend") && i + 1 < args.size()) {
                upper_backend = args[++i];
            } else if (args[i] == "--submount" && i + 1 < args.size()) {
                cli_submounts.push_back(args[++i]);
            } else if (args[i] == "--scratch" && i + 1 < args.size()) {
                cli_scratch.push_back(args[++i]);
            } else if (args[i] == "--no-profile") {
                no_profile = true;
            } else if (args[i] == "--env" && i + 1 < args.size()) {
                const std::string mode = args[++i];
                if (mode == "auto") env_auto = true;
                else if (mode == "none" || mode == "off") env_auto = false;
                else { print_error(as_json, "unknown --env mode: " + mode + " (expected auto|none)"); return 2; }
            } else if (args[i] == "--env=auto") {
                env_auto = true;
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
        if (!create_sandbox_impl(path_from_utf8(base_path), explicit_store_dir, name, include_dirty,
                                 frontend, &e, &err, cli_submounts, upper_backend,
                                 cli_scratch, no_profile, env_auto)) {
            print_error(as_json, err);
            return 1;
        }
        const std::string warn = engine_last_mount_warning();
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"name\": %s, \"view_path\": %s, "
                        "\"base_repo\": %s, \"git_dir\": %s, \"cow_dir\": %s, \"frontend\": %s, \"upper_backend\": %s",
                        json::quote(e.id).c_str(),
                        json::quote(e.name).c_str(),
                        json::quote(e.mount_point_abs).c_str(),
                        json::quote(e.base_repo).c_str(),
                        json::quote(e.git_dir_abs).c_str(),
                        json::quote(e.cow_dir_abs).c_str(),
                        json::quote(e.frontend).c_str(),
                        json::quote(e.upper_backend.empty() ? default_local_upper_label() : e.upper_backend).c_str());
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
        const fs::path base_p = (args.size() >= 2 && args[1][0] != '-') ? path_from_utf8(args[1]) : fs::current_path();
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
                scan_cow_changes(sbs[i].base_repo, sbs[i].cow_dir_abs, &changes, nullptr, sbs[i].env_submounts);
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
                scan_cow_changes(e.base_repo, e.cow_dir_abs, &changes, nullptr, e.env_submounts);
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

    if (sub == "reset-env") {
        std::string mount_prefix;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if ((args[i] == "--mount" || args[i] == "-m") && i + 1 < args.size()) {
                mount_prefix = args[++i];
            }
        }
        return reset_env_entry_impl(entry, mount_prefix, as_json);
    }

    if (sub == "diff") {
        bool stat_only = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--stat") stat_only = true;
        }
        std::vector<CowChange> changes;
        std::string diff_text;
        if (!format_cow_diff(entry.base_repo, entry.cow_dir_abs, stat_only,
                             &changes, &diff_text, &err, entry.env_submounts)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"sandbox_id\": %s, \"changes\": [", json::quote(entry.id).c_str());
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
        }
        return 0;
    }

    if (sub == "apply") {
        bool dry_run = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--dry-run") dry_run = true;
        }
        std::vector<CowChange> applied;
        if (!apply_cow_changes(entry.base_repo, entry.cow_dir_abs, entry.base_repo,
                               dry_run, &applied, &err, entry.env_submounts)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"sandbox_id\": %s, \"target\": %s, \"dry_run\": %s, \"applied_count\": %zu}\n",
                        json::quote(entry.id).c_str(),
                        json::quote(entry.base_repo).c_str(),
                        dry_run ? "true" : "false",
                        applied.size());
        } else {
            std::printf("%s %zu change(s) from %s -> %s\n",
                        dry_run ? "Would apply" : "Applied",
                        applied.size(), entry.id.c_str(), entry.base_repo.c_str());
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
        if (entry.git_dir_abs.empty()) {
            print_error(as_json, "sandbox promote requires a Git-backed sandbox (use 'sandbox apply' for non-Git directory sandboxes)");
            return 1;
        }
        if (!promote_sandbox_to_branch(entry.base_repo, entry.git_dir_abs, branch, &err,
                                       entry.env_submounts, entry.base_commit)) {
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
        bool purge = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--force" || args[i] == "-f") force = true;
            else if (args[i] == "--purge") purge = true;
        }
        std::string trash_path;
        if (!destroy_entry_impl(cg_root, entry, force, &err, purge, &trash_path)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            if (!purge && !trash_path.empty()) {
                std::printf("{\"ok\": true, \"destroyed\": %s, \"trashed\": true, \"trash_path\": %s}\n",
                            json::quote(entry.id).c_str(), json::quote(trash_path).c_str());
            } else {
                std::printf("{\"ok\": true, \"destroyed\": %s, \"purged\": true}\n",
                            json::quote(entry.id).c_str());
            }
        } else if (!purge && !trash_path.empty()) {
            const std::string tname = fs::path(trash_path).filename().string();
            std::printf("Removed sandbox %s (moved to 7-day soft-trash: %s)\n"
                        "  Restore : cowgit trash restore %s\n"
                        "  Salvage : cowgit salvage %s --out <dir>\n",
                        entry.id.c_str(), trash_path.c_str(), tname.c_str(), trash_path.c_str());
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
    std::string upper_backend;
    bool keep = false;
    bool include_dirty = true;
    bool no_profile = false;
    bool env_auto = false;
    std::vector<std::string> cli_scratch;
    std::string on_exit = "ask"; // ask | apply | discard | keep
    std::vector<std::string> cmd_argv;

    for (std::size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--") {
            for (std::size_t j = i + 1; j < args.size(); ++j) cmd_argv.push_back(args[j]);
            break;
        }
        if (args[i] == "-h" || args[i] == "--help") {
            std::printf(
                "Usage: cowgit run [--name <n>] [--keep] [--no-dirty] [--upper slab|local] "
                "[--on-exit ask|apply|discard|keep] [--] <cmd...>\n\n"
                "Runs <cmd...> inside an isolated Copy-on-Write sandbox of the current Git repository.\n");
            return 0;
        }
        if (args[i] == "--name" && i + 1 < args.size()) {
            name = args[++i];
        } else if ((args[i] == "--upper" || args[i] == "--upper-backend") && i + 1 < args.size()) {
            upper_backend = args[++i];
        } else if (args[i] == "--keep") {
            keep = true;
            on_exit = "keep";
        } else if (args[i] == "--no-dirty") {
            include_dirty = false;
        } else if (args[i] == "--no-profile") {
            no_profile = true;
        } else if (args[i] == "--env" && i + 1 < args.size()) {
            const std::string mode = args[++i];
            if (mode == "auto") env_auto = true;
            else if (mode == "none" || mode == "off") env_auto = false;
            else { print_error(as_json, "unknown --env mode: " + mode + " (expected auto|none)"); return 2; }
        } else if (args[i] == "--env=auto") {
            env_auto = true;
        } else if (args[i] == "--scratch" && i + 1 < args.size()) {
            cli_scratch.push_back(args[++i]);
        } else if (args[i] == "--on-exit" && i + 1 < args.size()) {
            on_exit = args[++i];
        } else {
            for (std::size_t j = i; j < args.size(); ++j) cmd_argv.push_back(args[j]);
            break;
        }
    }
    if (cmd_argv.empty()) {
        print_error(as_json, "usage: cowgit run [--name <n>] [--keep] [--no-dirty] [--upper slab|local] [--on-exit ask|apply|discard|keep] [--] <cmd...>");
        return 2;
    }

    StoreEntry sb;
    std::string err;
    if (!create_sandbox_impl(".", explicit_store_dir, name.empty() ? "run" : name,
                             include_dirty, "auto", &sb, &err, {}, upper_backend,
                             cli_scratch, no_profile, env_auto)) {
        print_error(as_json, err);
        return 1;
    }

    const fs::path cg_root = resolve_cowgit_root(sb.base_repo, explicit_store_dir);
    if (!as_json) {
        std::fprintf(stderr, "[cowgit] Running in isolated COW sandbox: %s (base untouched: %s)\n",
                     sb.mount_point_abs.c_str(), sb.base_repo.c_str());
    }

    // Inject declarative profile runtime env vars (only when not already set by user).
    {
        const RepoCowgitConfig rcfg_run = load_repo_config(sb.base_repo);
        const ProfileDetectionResult prof_run =
            detect_ecosystem_profiles(sb.base_repo, no_profile || rcfg_run.no_profile);
        for (const auto &ev : prof_run.env_vars) {
            if (!std::getenv(ev.first.c_str())) {
#ifdef _WIN32
                _putenv_s(ev.first.c_str(), ev.second.c_str());
#else
                ::setenv(ev.first.c_str(), ev.second.c_str(), 0);
#endif
            }
        }
    }

    const int child_rc = run_interactive_process(cmd_argv, sb.mount_point_abs);

    std::vector<CowChange> changes;
    scan_cow_changes(sb.base_repo, sb.cow_dir_abs, &changes, nullptr, sb.env_submounts);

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
                    format_cow_diff(sb.base_repo, sb.cow_dir_abs, false, nullptr, &diff_txt, nullptr, sb.env_submounts);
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
        if (!apply_cow_changes(sb.base_repo, sb.cow_dir_abs, sb.base_repo, false, &applied, &err, sb.env_submounts)) {
            print_error(as_json, "apply failed (sandbox kept at " + sb.id + "): " + err);
            return 1;
        }
        if (!keep) destroy_entry_impl(cg_root, sb, true, nullptr, true);
        if (as_json) {
            std::printf("{\"ok\": true, \"exit_code\": %d, \"action\": \"apply\", \"applied_count\": %zu}\n",
                        child_rc, applied.size());
        } else {
            std::fprintf(stderr, "[cowgit] Applied %zu change(s) to %s and cleaned up sandbox.\n",
                         applied.size(), sb.base_repo.c_str());
        }
    } else if (on_exit == "discard") {
        destroy_entry_impl(cg_root, sb, true, nullptr, true);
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
            "  add [path] [-b <branch>] [ref] [--share-ignored <p>] [--base <dir>] [--frontend <f>]%s\n"
            "  list [base]\n"
            "  remove <id|path> [--force]\n"
            "  mount <id|path>%s\n"
            "  unmount <id|path>\n"
            "  switch <id|path> [ref] [-c <new-branch>] [--detach] [--force]\n"
            "  reset <id|path> [--hard] [ref]\n"
            "  clean <id|path> -f [-d] [-x] [-n|--dry-run]\n"
            "  stash <push|list|pop|apply|drop> <id|path> [-m <msg>] [-u]\n"
            "  reset-env <id|path> [--mount <prefix>]\n", kMonitorOption, kMonitorOption);
#ifdef _WIN32
        std::printf("\n  --fsmonitor  WinFsp FSMonitor v2 hook for this mount (supports branched &\n"
            "               detached worktrees; requires extensions.worktreeConfig=true).\n");
#endif
        return args.empty() ? 2 : 0;
    }
    const std::string &sub = args[0];
    std::string err;

    if (sub == "add") {
        std::string explicit_path;
        std::string branch;
        bool create_branch = false;
        bool detach = false;
        std::string start_ref = "HEAD";
        bool fsmonitor = false;
        std::string base_opt = ".";
        std::string frontend = "auto";
        std::string upper_backend;
        std::vector<std::string> cli_share;
        std::vector<std::string> cli_submounts;
        std::vector<std::string> cli_scratch;
        bool no_profile = false;
        bool env_auto = false;

        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-h" || args[i] == "--help") {
                std::printf("Usage: cowgit worktree add [path] [-b <branch>] [--detach] [ref] [--share-ignored <p>] [--base <dir>] [--frontend <f>] [--upper slab|local] [--submount <rel=src>]%s\n"
                            "Tip: --share-ignored target speeds up same-branch builds; for parallel builds across different branches, isolate CARGO_TARGET_DIR per worktree.\n",
                            kMonitorOption);
                return 0;
#ifdef _WIN32
            } else if (args[i] == "--fsmonitor") {
                fsmonitor = true;
#endif
            } else if (args[i] == "-b" && i + 1 < args.size()) {
                branch = args[++i];
                create_branch = true;
            } else if (args[i] == "-d" || args[i] == "--detach") {
                detach = true;
            } else if (args[i] == "--base" && i + 1 < args.size()) {
                base_opt = args[++i];
            } else if (args[i] == "--frontend" && i + 1 < args.size()) {
                frontend = args[++i];
            } else if ((args[i] == "--upper" || args[i] == "--upper-backend") && i + 1 < args.size()) {
                upper_backend = args[++i];
            } else if (args[i] == "--share-ignored" && i + 1 < args.size()) {
                cli_share.push_back(args[++i]);
            } else if (args[i] == "--submount" && i + 1 < args.size()) {
                cli_submounts.push_back(args[++i]);
            } else if (args[i] == "--scratch" && i + 1 < args.size()) {
                cli_scratch.push_back(args[++i]);
            } else if (args[i] == "--no-profile") {
                no_profile = true;
            } else if (args[i] == "--env" && i + 1 < args.size()) {
                const std::string mode = args[++i];
                if (mode == "auto") env_auto = true;
                else if (mode == "none" || mode == "off") env_auto = false;
                else { print_error(as_json, "unknown --env mode: " + mode + " (expected auto|none)"); return 2; }
            } else if (args[i] == "--env=auto") {
                env_auto = true;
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

        // Match `git worktree add <path> <existing-branch>`: if positional ref is an existing
        // local branch (and neither -b nor --detach was given), attach to that branch instead
        // of leaving the worktree in detached HEAD.
        if (!create_branch && !detach && branch.empty() && !start_ref.empty() && start_ref != "HEAD") {
            const std::string cand_ref = "refs/heads/" + start_ref;
            auto chk = run_process({"git", "--git-dir", base.common_git_dir.string(),
                                    "show-ref", "--verify", "--quiet", cand_ref});
            if (chk.exit_code == 0) {
                auto wtl = run_process({"git", "--git-dir", base.common_git_dir.string(),
                                        "worktree", "list", "--porcelain"});
                if (wtl.exit_code == 0) {
                    std::istringstream iss(wtl.stdout_str);
                    std::string line, cur_wt;
                    auto trim_l = [](std::string s) {
                        while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
                        return s;
                    };
                    while (std::getline(iss, line)) {
                        line = trim_l(line);
                        if (line.rfind("worktree ", 0) == 0) {
                            cur_wt = line.substr(9);
                        } else if (line == ("branch " + cand_ref)) {
                            print_error(as_json, "'" + start_ref + "' is already used by worktree at '" + cur_wt + "'");
                            return 1;
                        }
                    }
                }
                branch = start_ref;
            }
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
        const RepoCowgitConfig rcfg = load_repo_config(base.repo_root);
        fs::path mount_point;
        if (!resolve_entry_mount_point(base.repo_root, wt_store / "view", rcfg, entry_id,
                                       explicit_path, &mount_point, &err)) {
            print_error(as_json, err);
            return 1;
        }
        // Refuse creating a duplicate worktree onto a path already registered as an active CowGit entry.
        {
            const std::string want_mp = to_generic_string(normalize_abs_path(mount_point));
            std::vector<StoreEntry> reg_entries;
            load_registry(base.cowgit_root, &reg_entries);
            for (const auto &reg_e : reg_entries) {
                const std::string reg_mp = to_generic_string(normalize_abs_path(reg_e.mount_point_abs));
#ifdef _WIN32
                auto low_s = [](std::string s) {
                    for (char &c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                    return s;
                };
                const bool same_mp = (low_s(reg_mp) == low_s(want_mp));
#else
                const bool same_mp = (reg_mp == want_mp);
#endif
                if (same_mp) {
                    if (engine_status(reg_e).mounted) {
                        print_error(as_json, "mountpoint is already in use by active entry '" + reg_e.id +
                                             "' (" + reg_e.mount_point_abs + "); remove or unmount it first");
                        return 1;
                    }
                    print_error(as_json,
                                "existing unmounted " + std::string(entry_kind_name(reg_e.kind)) +
                                " '" + reg_e.id + "' is already bound to '" + reg_e.mount_point_abs + "'.\n"
                                "hint: run 'cowgit worktree mount " + reg_e.mount_point_abs +
                                "' to restore it (with all untracked files),\n"
                                "      or 'cowgit worktree remove " + reg_e.mount_point_abs +
                                " --force' to discard it first.");
                    return 1;
                }
            }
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
        e.upper_backend = resolve_upper_backend(upper_backend, rcfg.upper_mode, resolved_frontend);
        e.fsmonitor = fsmonitor;
        e.include_dirty = false;
        e.share_ignored = share_ignored;
        {
            std::vector<std::string> raw_sm = cli_submounts;
            if (env_auto) {
                const auto matches = resolve_auto_env_matches(
                    base.repo_root, base.common_git_dir.string(), start_ref,
                    no_profile || rcfg.no_profile);
                for (const auto &m : matches) {
                    if (m.matched && !m.mount_target.empty() && !m.source_path.empty()) {
                        raw_sm.push_back(m.mount_target + "=" + m.source_path);
                    }
                }
            }
            raw_sm.insert(raw_sm.end(), rcfg.env_submounts.begin(), rcfg.env_submounts.end());
            e.env_submounts = normalize_env_submounts(raw_sm, base.repo_root);
        }
        {
            const ProfileDetectionResult prof =
                detect_ecosystem_profiles(base.repo_root, no_profile || rcfg.no_profile);
            e.active_profiles = prof.matched_profiles;
            std::vector<std::string> raw_scratch = cli_scratch;
            raw_scratch.insert(raw_scratch.end(), rcfg.scratch_paths.begin(), rcfg.scratch_paths.end());
            raw_scratch.insert(raw_scratch.end(), prof.scratch_paths.begin(), prof.scratch_paths.end());
            e.scratch_submounts = materialize_scratch_submounts(raw_scratch, wt_store);
        }

        if (!write_entry_state(e, &err)) {
            remove_worktree_metadata(base.repo_root, wt_git_dir);
            if (create_branch && !branch.empty()) delete_local_branch_ref(base.common_git_dir, branch);
            fs::remove_all(wt_store, ec);
            print_error(as_json, err);
            return 1;
        }

        MountOptions mopts;
        mopts.frontend = frontend;
        mopts.upper_backend = e.upper_backend;
        mopts.fresh_worktree = true;
        mopts.fsmonitor = fsmonitor;
        if (!engine_mount(e, mopts, &err)) {
            remove_worktree_metadata(base.repo_root, wt_git_dir);
            if (create_branch && !branch.empty()) delete_local_branch_ref(base.common_git_dir, branch);
            cleanup_external_mountpoint(e);
            fs::remove_all(wt_store, ec);
            print_error(as_json, err);
            return 1;
        }

        upsert_registry_entry(base.cowgit_root, e);

        std::string warn = engine_last_mount_warning();
        if (has_cargo_share_target(base.repo_root, e.share_ignored)) {
            const std::string cargo_warn =
                "Cargo workspace detected with --share-ignored target: concurrent cargo builds across "
                "worktrees hash absolute paths into .fingerprint and can amplify COW upper size (+70% to GBs). "
                "Prefer a shared host CARGO_TARGET_DIR (e.g. export CARGO_TARGET_DIR=$HOME/.cache/cargo-target) "
                "or per-worktree --scratch target instead.";
            if (!warn.empty()) warn += "; ";
            warn += cargo_warn;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"path\": %s, \"branch\": %s, \"frontend\": %s, \"upper_backend\": %s, \"share_ignored\": %s, \"env_submounts\": %s",
                        json::quote(e.id).c_str(),
                        json::quote(e.mount_point_abs).c_str(),
                        json::quote(e.branch).c_str(),
                        json::quote(e.frontend).c_str(),
                        json::quote(e.upper_backend.empty() ? default_local_upper_label() : e.upper_backend).c_str(),
                        json::string_array(e.share_ignored).c_str(),
                        json::string_array(e.env_submounts).c_str());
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
        const fs::path base_p = (args.size() >= 2 && args[1][0] != '-') ? path_from_utf8(args[1]) : fs::current_path();
        const fs::path cg_root = resolve_cowgit_root(base_p, explicit_store_dir);
        std::vector<StoreEntry> all;
        load_registry(cg_root, &all);
        const uint64_t quota_bytes = upper_soft_quota_bytes();
        uint64_t total_upper_bytes = 0;
        if (as_json) {
            std::printf("{\"ok\": true, \"worktrees\": [");
            bool first = true;
            for (const auto &e : all) {
                if (e.kind != EntryKind::Worktree) continue;
                const MountStatus st = engine_status(e);
                const uint64_t ubytes = entry_upper_disk_bytes(e);
                const uint64_t sbytes = entry_scratch_disk_bytes(e);
                total_upper_bytes += ubytes + sbytes;
                if (!first) std::printf(", ");
                first = false;
                const std::string ds = e.desired_state.empty() ? "mounted" : e.desired_state;
                std::printf("{\"id\": %s, \"path\": %s, \"branch\": %s, \"mounted\": %s, \"desired_state\": %s, \"upper_bytes\": %llu, \"upper_human\": %s, \"scratch_bytes\": %llu, \"scratch_human\": %s}",
                            json::quote(e.id).c_str(),
                            json::quote(e.mount_point_abs).c_str(),
                            json::quote(e.branch).c_str(),
                            st.mounted ? "true" : "false",
                            json::quote(ds).c_str(),
                            static_cast<unsigned long long>(ubytes),
                            json::quote(format_human_bytes(ubytes)).c_str(),
                            static_cast<unsigned long long>(sbytes),
                            json::quote(format_human_bytes(sbytes)).c_str());
            }
            std::printf("], \"total_upper_bytes\": %llu, \"total_upper_human\": %s",
                        static_cast<unsigned long long>(total_upper_bytes),
                        json::quote(format_human_bytes(total_upper_bytes)).c_str());
            if (total_upper_bytes >= quota_bytes) {
                const std::string qw =
                    "total worktree upper/scratch usage (" + format_human_bytes(total_upper_bytes) +
                    ") exceeds soft quota (" + format_human_bytes(quota_bytes) +
                    "); run 'cowgit worktree clean <id> -fdx' or use a shared CARGO_TARGET_DIR.";
                std::printf(", \"quota_warning\": %s", json::quote(qw).c_str());
            }
            std::printf("}\n");
        } else {
            std::size_t pending_remount = 0;
            for (const auto &e : all) {
                if (e.kind != EntryKind::Worktree) continue;
                const MountStatus st = engine_status(e);
                const uint64_t ubytes = entry_upper_disk_bytes(e);
                const uint64_t sbytes = entry_scratch_disk_bytes(e);
                total_upper_bytes += ubytes + sbytes;
                const bool wants_mount = (e.desired_state != "unmounted");
                if (!st.mounted && wants_mount) ++pending_remount;
                std::printf("%-36s  %-9s  UPPER:%9s  SCRATCH:%9s  %-16s  %s\n",
                            e.id.c_str(), st.mounted ? "mounted" : "unmounted",
                            format_human_bytes(ubytes).c_str(),
                            format_human_bytes(sbytes).c_str(),
                            e.branch.empty() ? "(detached)" : e.branch.c_str(),
                            e.mount_point_abs.c_str());
            }
            if (total_upper_bytes >= quota_bytes) {
                std::printf("warning: total worktree upper/scratch usage is %s (soft quota %s); "
                            "run 'cowgit worktree clean <id> -fdx' or share CARGO_TARGET_DIR to reclaim space.\n",
                            format_human_bytes(total_upper_bytes).c_str(),
                            format_human_bytes(quota_bytes).c_str());
            }
            if (pending_remount > 0) {
                std::printf("hint: %zu unmounted worktree(s) expected to be mounted (e.g. after reboot); "
                            "run 'cowgit worktree mount --all' to restore.\n",
                            pending_remount);
            }
        }
        return 0;
    }

    if (sub == "stash") {
        auto is_stash_action = [](const std::string &s) {
            return s == "push" || s == "list" || s == "pop" || s == "apply" || s == "drop";
        };
        if (args.size() < 2 || args[1] == "-h" || args[1] == "--help") {
            std::printf(
                "Usage: cowgit worktree stash <push|list|pop|apply|drop> <id|path> [options]\n\n"
                "O(1) SlabUpper snapshot-backed worktree stash (preserves branch refs & FSMonitor):\n"
                "  push <id|path> [-m <msg>] [-u|--include-untracked]   Snapshot upper layer and clean tracked shadows\n"
                "  list <id|path>                                       List stashed snapshots (newest = stash@{0})\n"
                "  pop <id|path> [stash@{n}|snap_id]                    Restore snapshot and drop it\n"
                "  apply <id|path> [stash@{n}|snap_id]                  Restore snapshot without dropping it\n"
                "  drop <id|path> [stash@{n}|snap_id]                   Delete a stashed snapshot\n");
            return 0;
        }
        std::string action = "push";
        std::string target_arg;
        std::size_t opt_start = 2;
        if (is_stash_action(args[1])) {
            action = args[1];
            if (args.size() < 3) {
                print_error(as_json, "usage: cowgit worktree stash " + action + " <id|path>");
                return 2;
            }
            target_arg = args[2];
            opt_start = 3;
        } else {
            target_arg = args[1];
            if (args.size() >= 3 && is_stash_action(args[2])) {
                action = args[2];
                opt_start = 3;
            }
        }
        fs::path s_cg_root;
        StoreEntry s_entry;
        if (!resolve_entry_anywhere(target_arg, explicit_store_dir, &s_cg_root, &s_entry, &err)) {
            print_error(as_json, err);
            return 1;
        }
        std::string label;
        std::string ref_spec;
        bool include_untracked = false;
        for (std::size_t i = opt_start; i < args.size(); ++i) {
            const auto &a = args[i];
            if ((a == "-m" || a == "--message" || a == "--label") && i + 1 < args.size()) {
                label = args[++i];
            } else if (a == "-u" || a == "--include-untracked") {
                include_untracked = true;
            } else if (!a.empty() && a[0] != '-' && ref_spec.empty()) {
                ref_spec = a;
            }
        }
        const fs::path stash_dir = fs::path(s_entry.snapshots_dir_abs) / "stash";
        auto resolve_stash_id = [&](const std::string &spec, SnapshotInfo *out_info) -> bool {
            std::vector<SnapshotInfo> snaps;
            list_cow_snapshots(stash_dir, &snaps);
            if (snaps.empty()) return false;
            if (spec.empty() || spec == "stash@{0}") {
                if (out_info) *out_info = snaps.back();
                return true;
            }
            if (spec.rfind("stash@{", 0) == 0 && spec.back() == '}') {
                const std::string num_s = spec.substr(7, spec.size() - 8);
                try {
                    const std::size_t idx = static_cast<std::size_t>(std::stoul(num_s));
                    if (idx < snaps.size()) {
                        if (out_info) *out_info = snaps[snaps.size() - 1 - idx];
                        return true;
                    }
                } catch (...) {}
                return false;
            }
            for (auto it = snaps.rbegin(); it != snaps.rend(); ++it) {
                if (it->id == spec || (!it->label.empty() && it->label == spec)) {
                    if (out_info) *out_info = *it;
                    return true;
                }
            }
            return false;
        };

        if (action == "list") {
            std::vector<SnapshotInfo> snaps;
            list_cow_snapshots(stash_dir, &snaps);
            if (as_json) {
                std::printf("{\"ok\": true, \"id\": %s, \"stashes\": [", json::quote(s_entry.id).c_str());
                for (std::size_t i = 0; i < snaps.size(); ++i) {
                    const auto &sn = snaps[snaps.size() - 1 - i];
                    if (i > 0) std::printf(", ");
                    std::printf("{\"ref\": \"stash@{%zu}\", \"id\": %s, \"label\": %s, \"created_at\": %s, \"head_commit\": %s}",
                                i, json::quote(sn.id).c_str(), json::quote(sn.label).c_str(),
                                json::quote(sn.created_at).c_str(), json::quote(sn.head_commit).c_str());
                }
                std::printf("]}\n");
            } else if (snaps.empty()) {
                std::printf("No stashes for %s\n", s_entry.id.c_str());
            } else {
                for (std::size_t i = 0; i < snaps.size(); ++i) {
                    const auto &sn = snaps[snaps.size() - 1 - i];
                    std::printf("stash@{%zu}: %s  [%s]  %s\n",
                                i, sn.id.c_str(),
                                sn.head_commit.size() >= 7 ? sn.head_commit.substr(0, 7).c_str() : sn.head_commit.c_str(),
                                sn.label.empty() ? "(no message)" : sn.label.c_str());
                }
            }
            return 0;
        }

        if (action == "drop") {
            SnapshotInfo chosen;
            if (!resolve_stash_id(ref_spec, &chosen)) {
                print_error(as_json, "stash entry not found" + (ref_spec.empty() ? std::string{} : (": " + ref_spec)));
                return 1;
            }
            if (!delete_cow_snapshot(stash_dir, chosen.id, &err)) {
                print_error(as_json, err);
                return 1;
            }
            if (as_json) std::printf("{\"ok\": true, \"dropped\": %s}\n", json::quote(chosen.id).c_str());
            else std::printf("Dropped stash %s\n", chosen.id.c_str());
            return 0;
        }

        const auto t_start = std::chrono::steady_clock::now();
        const bool was_mounted = engine_status(s_entry).mounted;
        std::error_code ec;
        const bool want_fsmonitor = s_entry.fsmonitor ||
            fs::is_regular_file(fs::path(s_entry.git_dir_abs) / "cowgit-fsmonitor-v1", ec);

        if (action == "push") {
            SalvageResult upper_scan;
            if (!salvage_cow_changes({}, s_entry.cow_dir_abs, {}, {}, false, &upper_scan, &err, s_entry.env_submounts)) {
                print_error(as_json, err);
                return 1;
            }
            if (upper_scan.changes.empty()) {
                if (as_json) std::printf("{\"ok\": true, \"id\": %s, \"stashed\": false, \"reason\": \"clean\"}\n",
                                         json::quote(s_entry.id).c_str());
                else std::printf("No local upper changes to stash in %s\n", s_entry.id.c_str());
                return 0;
            }

            std::vector<std::string> to_prune;
            if (!include_untracked) {
                auto rv = run_process({"git", "--git-dir", s_entry.git_dir_abs, "rev-parse", "--verify", "HEAD^{commit}"});
                std::string head_sha = rv.stdout_str;
                while (!head_sha.empty() && (head_sha.back() == '\n' || head_sha.back() == '\r' || head_sha.back() == ' ')) head_sha.pop_back();
                if (rv.exit_code == 0 && !head_sha.empty()) {
                    std::string batch_in;
                    for (const auto &c : upper_scan.changes) batch_in += head_sha + ":" + c.rel_path + "\n";
                    auto cf = run_process_with_input(
                        {"git", "--git-dir", s_entry.git_dir_abs, "cat-file", "--batch-check=%(objecttype)"}, batch_in);
                    if (cf.exit_code == 0) {
                        std::istringstream iss(cf.stdout_str);
                        for (const auto &c : upper_scan.changes) {
                            std::string l;
                            if (std::getline(iss, l)) {
                                while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
                                if (l == "blob" || l == "tree") to_prune.push_back(c.rel_path);
                            }
                        }
                    }
                }
            }

            if (was_mounted && !engine_unmount(s_entry, false, &err)) {
                print_error(as_json, err);
                return 1;
            }
            SnapshotInfo snap;
            bool ok = create_cow_snapshot(s_entry.cow_dir_abs, stash_dir, s_entry.git_dir_abs,
                                          label.empty() ? "WIP" : label, &snap, &err);
            if (ok) {
                if (include_untracked && s_entry.env_submounts.empty()) {
                    ok = wipe_upper_fast(s_entry.cow_dir_abs, &err);
                } else if (include_untracked) {
                    std::vector<std::string> all_rel;
                    for (const auto &c : upper_scan.changes) all_rel.push_back(c.rel_path);
                    ok = prune_upper_paths(s_entry.cow_dir_abs, all_rel, nullptr, &err);
                } else if (!to_prune.empty()) {
                    ok = prune_upper_paths(s_entry.cow_dir_abs, to_prune, nullptr, &err);
                }
            }
            if (was_mounted) {
                MountOptions mopts;
                mopts.frontend = s_entry.frontend.empty() ? "auto" : s_entry.frontend;
                mopts.upper_backend = s_entry.upper_backend;
                mopts.fsmonitor = want_fsmonitor;
                std::string merr;
                if (!engine_mount(s_entry, mopts, &merr) && ok) {
                    ok = false;
                    err = merr;
                }
            }
            if (!ok) {
                print_error(as_json, err);
                return 1;
            }
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_start).count();
            if (as_json) {
                std::printf("{\"ok\": true, \"id\": %s, \"stashed\": true, \"snapshot_id\": %s, "
                            "\"label\": %s, \"include_untracked\": %s, \"elapsed_ms\": %.2f}\n",
                            json::quote(s_entry.id).c_str(), json::quote(snap.id).c_str(),
                            json::quote(snap.label).c_str(), include_untracked ? "true" : "false", ms);
            } else {
                std::printf("Saved COW stash %s (%s) in %.1f ms\n",
                            snap.id.c_str(), snap.label.c_str(), ms);
            }
            return 0;
        }

        SnapshotInfo chosen;
        if (!resolve_stash_id(ref_spec, &chosen)) {
            print_error(as_json, "stash entry not found" + (ref_spec.empty() ? std::string{} : (": " + ref_spec)));
            return 1;
        }
        if (was_mounted && !engine_unmount(s_entry, false, &err)) {
            print_error(as_json, err);
            return 1;
        }
        bool ok = reset_cow_to_snapshot(s_entry.cow_dir_abs, stash_dir, s_entry.git_dir_abs,
                                        chosen.id, &err, /*restore_head=*/false);
        if (ok && action == "pop") {
            (void)delete_cow_snapshot(stash_dir, chosen.id, nullptr);
        }
        if (was_mounted) {
            MountOptions mopts;
            mopts.frontend = s_entry.frontend.empty() ? "auto" : s_entry.frontend;
            mopts.upper_backend = s_entry.upper_backend;
            mopts.fsmonitor = want_fsmonitor;
            std::string merr;
            if (!engine_mount(s_entry, mopts, &merr) && ok) {
                ok = false;
                err = merr;
            }
        }
        if (!ok) {
            print_error(as_json, err);
            return 1;
        }
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_start).count();
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"op\": %s, \"snapshot_id\": %s, \"elapsed_ms\": %.2f}\n",
                        json::quote(s_entry.id).c_str(), json::quote(action).c_str(),
                        json::quote(chosen.id).c_str(), ms);
        } else {
            std::printf("%s COW stash %s (%s) in %.1f ms\n",
                        action == "pop" ? "Popped" : "Applied",
                        chosen.id.c_str(), chosen.label.c_str(), ms);
        }
        return 0;
    }

    if (sub == "remove") {
        bool purge = false;
        std::string target_arg;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-h" || args[i] == "--help") {
                std::printf("Usage: cowgit worktree remove [-f|--force] [--purge] <id|path>\n");
                return 0;
            } else if (args[i] == "--purge") {
                purge = true;
            } else if (args[i] == "-f" || args[i] == "--force") {
                // accepted for parity with `git worktree remove --force <path>`
            } else if (!args[i].empty() && args[i][0] != '-' && target_arg.empty()) {
                target_arg = args[i];
            } else {
                print_error(as_json, "unknown option for worktree remove: " + args[i]);
                return 2;
            }
        }
        if (target_arg.empty()) {
            print_error(as_json, "missing worktree id/path for: cowgit worktree remove");
            return 2;
        }
        fs::path cg_root;
        StoreEntry entry;
        if (!resolve_entry_anywhere(target_arg, explicit_store_dir, &cg_root, &entry, &err)) {
            print_error(as_json, err);
            return 1;
        }
        std::string trash_path;
        if (!destroy_entry_impl(cg_root, entry, true, &err, purge, &trash_path)) {
            print_error(as_json, err);
            return 1;
        }
        if (as_json) {
            if (!purge && !trash_path.empty()) {
                std::printf("{\"ok\": true, \"removed\": %s, \"trashed\": true, \"trash_path\": %s}\n",
                            json::quote(entry.id).c_str(), json::quote(trash_path).c_str());
            } else {
                std::printf("{\"ok\": true, \"removed\": %s, \"purged\": true}\n",
                            json::quote(entry.id).c_str());
            }
        } else if (!purge && !trash_path.empty()) {
            const std::string tname = fs::path(trash_path).filename().string();
            std::printf("Removed worktree %s (moved to 7-day soft-trash: %s)\n"
                        "  Restore : cowgit trash restore %s\n"
                        "  Salvage : cowgit salvage %s --out <dir>\n",
                        entry.id.c_str(), trash_path.c_str(), tname.c_str(), trash_path.c_str());
        } else {
            std::printf("Removed worktree %s\n", entry.id.c_str());
        }
        return 0;
    }

    auto mount_with_stray_policy = [](const StoreEntry &e,
                                      const MountOptions &mopts,
                                      bool adopt_stray,
                                      std::size_t *adopted_out,
                                      std::string *merr) -> bool {
        if (adopted_out) *adopted_out = 0;
        fs::path stage_dir;
        std::size_t staged_count = 0;
        if (adopt_stray && !engine_status(e).mounted) {
            if (!stage_stray_mountpoint_files(e, &stage_dir, &staged_count, merr)) {
                return false;
            }
        }
        if (!engine_mount(e, mopts, merr)) {
            if (!stage_dir.empty()) {
                rollback_staged_stray_files(stage_dir, path_from_utf8(e.mount_point_abs));
            }
            return false;
        }
        if (!stage_dir.empty()) {
            std::string aerr;
            if (!apply_staged_stray_files(stage_dir, path_from_utf8(e.mount_point_abs), &aerr)) {
                if (merr) {
                    *merr = "mounted worktree, but adopting stray files from " +
                            to_generic_string(stage_dir) + " failed: " + aerr;
                }
                return false;
            }
            if (adopted_out) *adopted_out = staged_count;
        }
        return true;
    };

    if (sub == "mount" || sub == "remount") {
        bool mount_all = (sub == "remount");
        bool explicit_all = false;
        bool adopt_stray = false;
        bool quiet = false;
        bool cli_fsm = false;
        (void)cli_fsm;
        std::string target_arg;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--all") {
                mount_all = true;
                explicit_all = true;
            } else if (args[i] == "--adopt-stray") {
                adopt_stray = true;
            } else if (args[i] == "--quiet" || args[i] == "-q") {
                quiet = true;
            } else if (args[i] == "--fsmonitor") {
#ifdef _WIN32
                cli_fsm = true;
#else
                print_error(as_json, "--fsmonitor is only supported on Windows");
                return 2;
#endif
            } else if (!args[i].empty() && args[i][0] == '-') {
                print_error(as_json, std::string("usage: cowgit worktree ") + sub +
                            " [<id|path>|--all] [--adopt-stray] [--quiet]" + kMonitorOption);
                return 2;
            } else if (target_arg.empty()) {
                target_arg = args[i];
                if (!explicit_all) mount_all = false;
            } else {
                print_error(as_json, std::string("usage: cowgit worktree ") + sub +
                            " [<id|path>|--all] [--adopt-stray] [--quiet]" + kMonitorOption);
                return 2;
            }
        }

        if (mount_all) {
            std::vector<fs::path> roots;
            bool found_local = false;
            const fs::path local_root = resolve_cowgit_root(fs::current_path(), explicit_store_dir, &found_local);
            if (found_local) {
                roots.push_back(local_root);
            } else {
                roots = load_global_cowgit_roots();
            }
            std::size_t already_mounted = 0, mounted_now = 0, skipped_unmounted = 0, failed = 0, adopted_total = 0;
            std::ostringstream items_json;
            bool first_item = true;
            for (const auto &r : roots) {
                std::vector<StoreEntry> entries;
                load_registry(r, &entries);
                for (auto &e : entries) {
                    if (e.kind != EntryKind::Worktree) continue;
                    const MountStatus st = engine_status(e);
                    if (st.mounted) {
                        ++already_mounted;
                        continue;
                    }
                    if (e.desired_state == "unmounted") {
                        ++skipped_unmounted;
                        continue;
                    }
                    MountOptions mopts;
                    mopts.frontend = e.frontend.empty() ? "auto" : e.frontend;
                    mopts.upper_backend = e.upper_backend;
#ifdef _WIN32
                    mopts.fsmonitor = cli_fsm || e.fsmonitor;
#endif
                    std::size_t adopted = 0;
                    std::string merr;
                    if (mount_with_stray_policy(e, mopts, adopt_stray, &adopted, &merr)) {
                        ++mounted_now;
                        adopted_total += adopted;
                        e.desired_state = "mounted";
                        write_entry_state(e);
                        upsert_registry_entry(r, e);
                        if (as_json) {
                            if (!first_item) items_json << ",";
                            first_item = false;
                            items_json << "{\"id\":" << json::quote(e.id)
                                       << ",\"status\":\"mounted\",\"path\":" << json::quote(e.mount_point_abs)
                                       << ",\"adopted_stray\":" << adopted << "}";
                        } else if (!quiet) {
                            if (adopted > 0) {
                                std::printf("Mounted worktree %s at %s (adopted %zu stray item(s))\n",
                                            e.id.c_str(), e.mount_point_abs.c_str(), adopted);
                            } else {
                                std::printf("Mounted worktree %s at %s\n", e.id.c_str(), e.mount_point_abs.c_str());
                            }
                        }
                    } else {
                        ++failed;
                        if (as_json) {
                            if (!first_item) items_json << ",";
                            first_item = false;
                            items_json << "{\"id\":" << json::quote(e.id)
                                       << ",\"status\":\"failed\",\"error\":" << json::quote(merr) << "}";
                        } else if (!quiet) {
                            std::fprintf(stderr, "Failed to mount worktree %s (%s): %s\n",
                                         e.id.c_str(), e.mount_point_abs.c_str(), merr.c_str());
                        }
                    }
                }
            }
            if (as_json) {
                std::printf("{\"ok\": %s, \"mounted\": %zu, \"already_mounted\": %zu, "
                            "\"skipped_unmounted\": %zu, \"adopted_stray\": %zu, \"failed\": %zu, \"items\": [%s]}\n",
                            failed == 0 ? "true" : "false", mounted_now, already_mounted,
                            skipped_unmounted, adopted_total, failed, items_json.str().c_str());
            } else if (!quiet || mounted_now > 0 || failed > 0) {
                std::printf("Worktree %s --all: %zu mounted, %zu already mounted, %zu intentionally unmounted, %zu failed.\n",
                            sub.c_str(), mounted_now, already_mounted, skipped_unmounted, failed);
            }
            return failed == 0 ? 0 : 1;
        }

        if (target_arg.empty()) {
            print_error(as_json, "missing worktree id/path for: cowgit worktree " + sub);
            return 2;
        }
        fs::path cg_root;
        StoreEntry entry;
        if (!resolve_entry_anywhere(target_arg, explicit_store_dir, &cg_root, &entry, &err)) {
            print_error(as_json, err);
            return 1;
        }
        MountOptions mopts;
        mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
        mopts.upper_backend = entry.upper_backend;
#ifdef _WIN32
        mopts.fsmonitor = cli_fsm || entry.fsmonitor;
#endif
        std::size_t adopted = 0;
        if (!mount_with_stray_policy(entry, mopts, adopt_stray, &adopted, &err)) {
            print_error(as_json, err);
            return 1;
        }
        bool state_changed = false;
        if (entry.desired_state != "mounted") {
            entry.desired_state = "mounted";
            state_changed = true;
        }
#ifdef _WIN32
        if (cli_fsm && !entry.fsmonitor) {
            entry.fsmonitor = true;
            state_changed = true;
        }
#endif
        if (state_changed) {
            write_entry_state(entry);
            upsert_registry_entry(cg_root, entry);
        }
        const auto warn = engine_last_mount_warning();
        if (as_json) {
            std::printf("{\"ok\": true, \"mounted\": %s, \"adopted_stray\": %zu",
                        json::quote(entry.mount_point_abs).c_str(), adopted);
            if (!warn.empty()) std::printf(", \"warning\": %s", json::quote(warn).c_str());
            std::printf("}\n");
        } else if (!quiet) {
            if (adopted > 0) {
                std::printf("Mounted worktree %s at %s (adopted %zu stray item(s))\n",
                            entry.id.c_str(), entry.mount_point_abs.c_str(), adopted);
            } else {
                std::printf("Mounted worktree %s at %s\n", entry.id.c_str(), entry.mount_point_abs.c_str());
            }
            if (!warn.empty()) std::fprintf(stderr, "Warning: %s\n", warn.c_str());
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
    if (sub == "unmount") {
        if (!engine_unmount(entry, true, &err)) {
            print_error(as_json, err);
            return 1;
        }
        entry.desired_state = "unmounted";
        write_entry_state(entry);
        upsert_registry_entry(cg_root, entry);
        if (as_json) std::printf("{\"ok\": true, \"unmounted\": %s}\n", json::quote(entry.mount_point_abs).c_str());
        else std::printf("Unmounted worktree %s\n", entry.id.c_str());
        return 0;
    }

    if (sub == "clean") {
        if (entry.kind != EntryKind::Worktree && entry.kind != EntryKind::Repo) {
            print_error(as_json, "virtual clean is only supported for CowGit worktrees and managed repos");
            return 3;
        }
        bool force = false;
        bool include_dirs = false;
        bool include_ignored = false;
        bool dry_run = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--force") force = true;
            else if (a == "--dry-run") dry_run = true;
            else if (a.size() >= 2 && a[0] == '-' && a[1] != '-') {
                for (std::size_t k = 1; k < a.size(); ++k) {
                    if (a[k] == 'f') force = true;
                    else if (a[k] == 'd') include_dirs = true;
                    else if (a[k] == 'x') include_ignored = true;
                    else if (a[k] == 'n') dry_run = true;
                    else {
                        print_error(as_json, "unsupported clean flag: " + a);
                        return 3;
                    }
                }
            } else {
                print_error(as_json, "unsupported clean argument: " + a);
                return 3;
            }
        }
        if (!force && !dry_run) {
            print_error(as_json, "refusing to clean without -f/--force or -n/--dry-run");
            return 1;
        }
        const auto t_start = std::chrono::steady_clock::now();
        auto trim_str = [](std::string s) {
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
            return s;
        };
        const std::string gitdir_s = entry.git_dir_abs;
        auto rv = run_process({"git", "--git-dir", gitdir_s, "rev-parse", "--verify", "HEAD^{commit}"});
        if (rv.exit_code != 0) {
            print_error(as_json, "cannot resolve HEAD before virtual clean");
            return 3;
        }
        const std::string head_sha = trim_str(rv.stdout_str);

        SalvageResult upper_scan;
        if (!salvage_cow_changes({}, entry.cow_dir_abs, {}, {}, false, &upper_scan, &err, entry.env_submounts)) {
            print_error(as_json, "failed inspecting upper layer: " + err);
            return 3;
        }

        std::vector<std::string> untracked_candidates;
        bool has_tracked_upper = false;
        if (!upper_scan.changes.empty()) {
            std::string batch_in;
            batch_in.reserve(upper_scan.changes.size() * 80);
            for (const auto &c : upper_scan.changes) {
                batch_in += head_sha + ":" + c.rel_path + "\n";
            }
            auto cf = run_process_with_input(
                {"git", "--git-dir", gitdir_s, "cat-file", "--batch-check=%(objecttype)"}, batch_in);
            if (cf.exit_code != 0) {
                print_error(as_json, "git cat-file check failed before virtual clean");
                return 3;
            }
            std::istringstream iss(cf.stdout_str);
            for (const auto &c : upper_scan.changes) {
                std::string l;
                if (!std::getline(iss, l)) return 3;
                l = trim_str(l);
                const bool in_head = (l == "blob" || l == "tree");
                if (in_head || c.kind == ChangeKind::Deleted) {
                    has_tracked_upper = true;
                } else {
                    if (!include_dirs && c.rel_path.find('/') != std::string::npos) {
                        has_tracked_upper = true;
                        continue;
                    }
                    untracked_candidates.push_back(c.rel_path);
                }
            }
        }

        std::vector<std::string> to_clean;
        if (!include_ignored && !untracked_candidates.empty()) {
            std::string ci_in;
            for (const auto &p : untracked_candidates) {
                ci_in += p;
                ci_in.push_back('\0');
            }
            auto ci = run_process_with_input(
                {"git", "--git-dir", gitdir_s, "--work-tree", entry.mount_point_abs,
                 "check-ignore", "--stdin", "-z"}, ci_in);
            std::unordered_set<std::string> ignored;
            std::size_t pos = 0;
            while (pos < ci.stdout_str.size()) {
                std::size_t nul = ci.stdout_str.find('\0', pos);
                if (nul == std::string::npos) nul = ci.stdout_str.size();
                if (nul > pos) ignored.insert(ci.stdout_str.substr(pos, nul - pos));
                pos = nul + 1;
            }
            for (const auto &p : untracked_candidates) {
                if (ignored.count(p) == 0) to_clean.push_back(p);
                else has_tracked_upper = true;
            }
        } else {
            to_clean = std::move(untracked_candidates);
        }

        if (dry_run || to_clean.empty()) {
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_start).count();
            if (as_json) {
                std::printf("{\"ok\": true, \"id\": %s, \"dry_run\": %s, \"removed_count\": %llu, "
                            "\"whole_slab_wipe\": false, \"elapsed_ms\": %.2f, \"paths\": %s}\n",
                            json::quote(entry.id).c_str(), dry_run ? "true" : "false",
                            static_cast<unsigned long long>(to_clean.size()), ms,
                            json::string_array(to_clean).c_str());
            } else {
                for (const auto &p : to_clean) {
                    std::printf("Would remove %s\n", p.c_str());
                }
            }
            return 0;
        }

        const bool was_mounted = engine_status(entry).mounted;
        std::error_code ec;
        const bool want_fsmonitor = entry.fsmonitor ||
            fs::is_regular_file(fs::path(gitdir_s) / "cowgit-fsmonitor-v1", ec);
        if (was_mounted) {
            std::string uerr;
            if (!engine_unmount(entry, false, &uerr)) {
                print_error(as_json, "cannot quiesce mountpoint for virtual clean: " + uerr);
                return 3;
            }
        }

        const bool can_whole_wipe = !has_tracked_upper && entry.env_submounts.empty() &&
                                    (to_clean.size() == upper_scan.changes.size());
        bool ok = false;
        std::size_t removed_count = 0;
        if (can_whole_wipe) {
            ok = wipe_upper_fast(entry.cow_dir_abs, &err);
            if (ok) removed_count = to_clean.size();
        } else {
            ok = prune_upper_paths(entry.cow_dir_abs, to_clean, &removed_count, &err);
        }
        if (ok && include_ignored && !entry.scratch_submounts.empty()) {
            for (const auto &spec : entry.scratch_submounts) {
                const auto eq = spec.find('=');
                if (eq == std::string::npos || eq + 1 >= spec.size()) continue;
                const fs::path sdir = path_from_utf8(spec.substr(eq + 1));
                std::error_code sec;
                if (fs::is_directory(sdir, sec)) {
                    std::string serr;
                    if (wipe_upper_fast(sdir, &serr)) {
                        ++removed_count;
                    }
                }
            }
        }

        if (was_mounted) {
            MountOptions rm_opts;
            rm_opts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            rm_opts.upper_backend = entry.upper_backend;
            rm_opts.fsmonitor = want_fsmonitor;
            std::string merr;
            if (!engine_mount(entry, rm_opts, &merr) && ok) {
                ok = false;
                err = "cleaned upper but remount failed: " + merr;
            }
        }
        if (!ok) {
            print_error(as_json, err);
            return 1;
        }

        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_start).count();
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"dry_run\": false, \"removed_count\": %llu, "
                        "\"whole_slab_wipe\": %s, \"elapsed_ms\": %.2f}\n",
                        json::quote(entry.id).c_str(),
                        static_cast<unsigned long long>(removed_count),
                        can_whole_wipe ? "true" : "false", ms);
        } else {
            std::printf("Removed %llu untracked file(s) via virtual clean in %.1f ms (%s)\n",
                        static_cast<unsigned long long>(removed_count), ms,
                        can_whole_wipe ? "O(1) slab wipe" : "in-memory slab prune");
        }
        return 0;
    }
    if (sub == "reset-env") {
        std::string mount_prefix;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if ((args[i] == "--mount" || args[i] == "-m") && i + 1 < args.size()) {
                mount_prefix = args[++i];
            }
        }
        return reset_env_entry_impl(entry, mount_prefix, as_json);
    }

    if (sub == "switch" || sub == "reset") {
        const bool is_reset = (sub == "reset");
        if (entry.kind != EntryKind::Worktree && entry.kind != EntryKind::Repo) {
            print_error(as_json, "virtual " + sub + " is only supported for CowGit worktrees and managed repos");
            return 3;
        }
        std::string target_ref;
        std::string new_branch;
        bool detach = false;
        bool force = false;
        bool hard = false;
        for (std::size_t i = 2; i < args.size(); ++i) {
            const auto &a = args[i];
            if (!is_reset && (a == "-c" || a == "-b" || a == "--create") && i + 1 < args.size()) {
                new_branch = args[++i];
            } else if (!is_reset && (a == "-d" || a == "--detach")) {
                detach = true;
            } else if (a == "-f" || a == "--force") {
                force = true;
            } else if (is_reset && a == "--hard") {
                hard = true;
            } else if (!a.empty() && a[0] != '-' && target_ref.empty()) {
                target_ref = a;
            } else {
                print_error(as_json, "unsupported option for worktree " + sub + ": " + a);
                return 3;
            }
        }
        if (is_reset && !hard) {
            print_error(as_json, "virtual worktree reset currently accelerates `--hard` (use native git for --soft/--mixed)");
            return 3;
        }
        if (!is_reset && target_ref.empty() && new_branch.empty()) {
            print_error(as_json, "usage: cowgit worktree switch <id|path> [ref] [-c <new-branch>] [--detach] [--force]");
            return 2;
        }
        if (target_ref.empty()) target_ref = "HEAD";

        const auto t_start = std::chrono::steady_clock::now();
        auto trim_str = [](std::string s) {
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
            return s;
        };
        const std::string gitdir_s = entry.git_dir_abs;

        // 1. Resolve current HEAD and target commit
        auto old_rv = run_process({"git", "--git-dir", gitdir_s, "rev-parse", "--verify", "HEAD^{commit}"});
        if (old_rv.exit_code != 0) {
            print_error(as_json, "cannot resolve current HEAD: " + trim_str(old_rv.stderr_str));
            return 3;
        }
        const std::string old_sha = trim_str(old_rv.stdout_str);

        auto tgt_rv = run_process({"git", "--git-dir", gitdir_s, "rev-parse", "--verify", target_ref + "^{commit}"});
        if (tgt_rv.exit_code != 0) {
            print_error(as_json, "invalid ref '" + target_ref + "': " + trim_str(tgt_rv.stderr_str));
            return 1;
        }
        const std::string target_sha = trim_str(tgt_rv.stdout_str);

        // 2. Determine target branch / HEAD content & enforce Git worktree branch exclusivity
        std::string final_branch;
        std::string head_content;
        std::string current_head_raw;
        read_text_file(fs::path(gitdir_s) / "HEAD", &current_head_raw);
        current_head_raw = trim_str(current_head_raw);
        std::string current_symref;
        if (current_head_raw.rfind("ref: ", 0) == 0) {
            current_symref = trim_str(current_head_raw.substr(5));
        }

        if (is_reset) {
            if (!current_symref.empty() && current_symref.rfind("refs/heads/", 0) == 0) {
                final_branch = current_symref.substr(11);
            }
        } else if (!new_branch.empty()) {
            const std::string full_ref = "refs/heads/" + new_branch;
            auto chk = run_process({"git", "--git-dir", gitdir_s, "show-ref", "--verify", "--quiet", full_ref});
            if (chk.exit_code == 0) {
                print_error(as_json, "branch already exists: " + new_branch);
                return 1;
            }
            final_branch = new_branch;
            head_content = "ref: " + full_ref + "\n";
        } else if (!detach) {
            const std::string cand_ref = "refs/heads/" + target_ref;
            auto chk = run_process({"git", "--git-dir", gitdir_s, "show-ref", "--verify", "--quiet", cand_ref});
            if (chk.exit_code == 0) {
                if (current_symref != cand_ref) {
                    auto wtl = run_process({"git", "--git-dir", gitdir_s, "worktree", "list", "--porcelain"});
                    if (wtl.exit_code == 0) {
                        std::istringstream iss(wtl.stdout_str);
                        std::string line, cur_wt;
                        const std::string self_mp = to_generic_string(normalize_abs_path(entry.mount_point_abs));
                        while (std::getline(iss, line)) {
                            line = trim_str(line);
                            if (line.rfind("worktree ", 0) == 0) {
                                cur_wt = to_generic_string(normalize_abs_path(line.substr(9)));
                            } else if (line == ("branch " + cand_ref)) {
#ifdef _WIN32
                                auto low = [](std::string s) {
                                    for (char &c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                                    return s;
                                };
                                const bool same_wt = (low(cur_wt) == low(self_mp));
#else
                                const bool same_wt = (cur_wt == self_mp);
#endif
                                if (!same_wt) {
                                    print_error(as_json, "'" + target_ref + "' is already used by worktree at '" + cur_wt + "'");
                                    return 1;
                                }
                            }
                        }
                    }
                }
                final_branch = target_ref;
                head_content = "ref: " + cand_ref + "\n";
            } else {
                head_content = target_sha + "\n";
            }
        } else {
            head_content = target_sha + "\n";
        }

        // 3. Safety check for uncommitted tracked changes on `switch` without `--force`
        const bool was_mounted = engine_status(entry).mounted;
        if (!is_reset && !force && was_mounted) {
            auto dst = run_process({"git", "--git-dir", gitdir_s, "--work-tree", entry.mount_point_abs,
                                    "status", "--porcelain=v1", "-z", "--untracked-files=no"});
            if (dst.exit_code != 0) {
                print_error(as_json, "git status check failed before virtual switch");
                return 3;
            }
            if (!dst.stdout_str.empty()) {
                print_error(as_json, "local tracked modifications present (commit, stash, or pass --force)");
                return 3;
            }
        }

        // 4. Inspect upper layer (O(upper_entries), NOT O(repo_size)) to classify shadows vs untracked files
        SalvageResult upper_scan;
        if (!salvage_cow_changes({}, entry.cow_dir_abs, {}, {}, false, &upper_scan, &err, entry.env_submounts)) {
            print_error(as_json, "failed inspecting upper layer before virtual " + sub + ": " + err);
            return 3;
        }

        std::vector<std::string> shadows_to_prune;
        if (!upper_scan.changes.empty()) {
            std::string batch_in;
            batch_in.reserve(upper_scan.changes.size() * 128);
            for (const auto &c : upper_scan.changes) {
                batch_in += old_sha + ":" + c.rel_path + "\n";
                batch_in += target_sha + ":" + c.rel_path + "\n";
            }
            auto cf = run_process_with_input(
                {"git", "--git-dir", gitdir_s, "cat-file", "--batch-check=%(objecttype)"}, batch_in);
            if (cf.exit_code != 0) {
                print_error(as_json, "git cat-file check failed before virtual " + sub);
                return 3;
            }
            std::istringstream iss(cf.stdout_str);
            for (const auto &c : upper_scan.changes) {
                std::string old_line, tgt_line;
                if (!std::getline(iss, old_line) || !std::getline(iss, tgt_line)) {
                    print_error(as_json, "unexpected cat-file output during virtual " + sub);
                    return 3;
                }
                old_line = trim_str(old_line);
                tgt_line = trim_str(tgt_line);
                const bool in_old = (old_line == "blob" || old_line == "tree");
                const bool in_tgt = (tgt_line == "blob" || tgt_line == "tree");
                if (!in_old && in_tgt && c.kind != ChangeKind::Deleted) {
                    if (!is_reset && !force) {
                        print_error(as_json, "untracked working tree file '" + c.rel_path +
                                             "' would be overwritten by " + sub);
                        return 1;
                    }
                    shadows_to_prune.push_back(c.rel_path);
                } else if (in_old || (in_tgt && c.kind == ChangeKind::Deleted)) {
                    shadows_to_prune.push_back(c.rel_path);
                }
            }
        }

        // 5. Perform O(1) virtual lower hot-swap (in-place when zero shadows; brief quiesce when pruning shadows)
        std::error_code ec;
        const bool had_fsmonitor = fs::is_regular_file(fs::path(gitdir_s) / "cowgit-fsmonitor-v1", ec);
        bool did_unmount = false;
        std::size_t pruned_count = 0;

        if (!shadows_to_prune.empty()) {
            if (was_mounted) {
                std::string uerr;
                if (!engine_unmount(entry, false, &uerr)) {
                    print_error(as_json, "cannot quiesce mountpoint to prune tracked upper shadows: " + uerr);
                    return 3;
                }
                did_unmount = true;
            }
            if (!prune_upper_paths(entry.cow_dir_abs, shadows_to_prune, &pruned_count, &err)) {
                if (did_unmount) {
                    MountOptions rm_opts;
                    rm_opts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
                    rm_opts.upper_backend = entry.upper_backend;
                    rm_opts.fsmonitor = had_fsmonitor;
                    engine_mount(entry, rm_opts, nullptr);
                }
                print_error(as_json, err);
                return 1;
            }
        }

        // 6. Atomically update Git refs/HEAD + populate clean index from HEAD-keyed cache
        if (is_reset) {
            if (!current_symref.empty()) {
                auto ur = run_process({"git", "--git-dir", gitdir_s, "update-ref", current_symref, target_sha});
                if (ur.exit_code != 0) {
                    print_error(as_json, "failed updating ref " + current_symref + ": " + trim_str(ur.stderr_str));
                    return 1;
                }
            } else {
                if (!write_text_file_atomic(fs::path(gitdir_s) / "HEAD", target_sha + "\n", &err)) {
                    print_error(as_json, err);
                    return 1;
                }
            }
        } else {
            if (!new_branch.empty()) {
                auto ur = run_process({"git", "--git-dir", gitdir_s, "update-ref",
                                       "refs/heads/" + new_branch, target_sha});
                if (ur.exit_code != 0) {
                    print_error(as_json, "failed creating branch '" + new_branch + "': " + trim_str(ur.stderr_str));
                    return 1;
                }
            }
            if (!write_text_file_atomic(fs::path(gitdir_s) / "HEAD", head_content, &err)) {
                print_error(as_json, err);
                return 1;
            }
        }

        const fs::path idx_cache = cg_root / "cache" / "index";
        if (!populate_index_for_commit(gitdir_s, target_sha, idx_cache, &err)) {
            print_error(as_json, err);
            return 1;
        }

        entry.branch = final_branch;
        write_entry_state(entry);
        upsert_registry_entry(cg_root, entry);

        if (did_unmount) {
            MountOptions rm_opts;
            rm_opts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            rm_opts.upper_backend = entry.upper_backend;
            rm_opts.fsmonitor = had_fsmonitor;
            if (!engine_mount(entry, rm_opts, &err)) {
                print_error(as_json, "virtual " + sub + " updated HEAD/index but remount failed: " + err);
                return 1;
            }
        }

        const double elapsed_ms = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - t_start).count();
        if (as_json) {
            std::printf("{\"ok\": true, \"id\": %s, \"op\": %s, \"branch\": %s, \"commit\": %s, "
                        "\"in_place\": %s, \"pruned_shadows\": %llu, \"elapsed_ms\": %.2f}\n",
                        json::quote(entry.id).c_str(),
                        json::quote(sub).c_str(),
                        json::quote(final_branch).c_str(),
                        json::quote(target_sha).c_str(),
                        did_unmount ? "false" : "true",
                        static_cast<unsigned long long>(pruned_count),
                        elapsed_ms);
        } else {
            if (is_reset) {
                std::printf("HEAD is now at %s (virtual reset --hard in %.1f ms, in_place=%s, pruned=%llu)\n",
                            target_sha.substr(0, 7).c_str(), elapsed_ms,
                            did_unmount ? "no" : "yes",
                            static_cast<unsigned long long>(pruned_count));
            } else if (!final_branch.empty()) {
                std::printf("Switched to %sbranch '%s' at %s (virtual hot-swap in %.1f ms, in_place=%s, pruned=%llu)\n",
                            new_branch.empty() ? "" : "a new ",
                            final_branch.c_str(), target_sha.substr(0, 7).c_str(), elapsed_ms,
                            did_unmount ? "no" : "yes",
                            static_cast<unsigned long long>(pruned_count));
            } else {
                std::printf("HEAD is now at %s (detached, virtual hot-swap in %.1f ms, in_place=%s, pruned=%llu)\n",
                            target_sha.substr(0, 7).c_str(), elapsed_ms,
                            did_unmount ? "no" : "yes",
                            static_cast<unsigned long long>(pruned_count));
            }
        }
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
    if (!apply_cow_changes(mp, entry.cow_dir_abs, mp, false, &applied, &err, entry.env_submounts)) {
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
        if (!stage_view_changes_for_restore(mp, entry.cow_dir_abs, restore_stage, &applied, &err, entry.env_submounts)) {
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
    } else if (!apply_cow_changes(mp, entry.cow_dir_abs, mp, false, &applied, &err, entry.env_submounts)) {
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
    bool recover_all = false;
    bool adopt_stray = false;
    std::string frontend_override;
    std::string target_dir;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "-h" || a == "--help") {
            std::printf(
                "Usage: cowgit recover [dir] [--all] [--adopt-stray] [--frontend <f>] [--dry-run] [--cleanup-only] [--resume-dokan]\n\n"
                "Scans the nearest .cowgit/ registry (or all known roots with --all), cleans dangling mount junctions,\n"
                "and re-mounts any entries whose worker exited after a crash, reboot, or upgrade.\n"
                "  --all            Recover across all known .cowgit/ roots in the machine-wide workspace index\n"
                "  --cleanup-only   Clean dangling mountpoints and write sentinels without mounting any driver\n"
                "  --resume-dokan   Clear Dokany unclean-reboot quarantine and resume Dokany mounts serially\n");
            return 0;
        } else if (a == "--all" || a == "--global" || a == "-g") {
            recover_all = true;
        } else if (a == "--dry-run") {
            dry_run = true;
        } else if (a == "--resume-dokan" || a == "--clear-quarantine") {
            resume_dokan = true;
        } else if (a == "--adopt-stray") {
            adopt_stray = true;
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

    std::vector<fs::path> target_roots;
    if (recover_all) {
        target_roots = load_global_cowgit_roots();
        std::error_code ec;
        bool found_local = false;
        const fs::path local_root = resolve_cowgit_root(
            target_dir.empty() ? fs::current_path(ec) : fs::path(target_dir),
            explicit_store_dir, &found_local, true);
        if (found_local) {
            const std::string ls = to_generic_string(normalize_abs_path(local_root));
            bool present = false;
            for (const auto &r : target_roots) {
                if (to_generic_string(normalize_abs_path(r)) == ls) { present = true; break; }
            }
            if (!present) target_roots.push_back(local_root);
        }
    } else {
        const fs::path base_p = target_dir.empty() ? fs::current_path() : fs::path(target_dir);
        target_roots.push_back(resolve_cowgit_root(base_p, explicit_store_dir));
    }

    const fs::path cg_root = target_roots.empty() ? fs::path{} : target_roots.front();
    const EngineDoctorInfo doc = engine_doctor();
    bool dokan_available = false;
    bool winfsp_available = false;
    for (const auto &fe : doc.available_frontends) {
        if (fe == "dokan") dokan_available = true;
        if (fe == "winfsp") winfsp_available = true;
    }

    std::size_t already_mounted = 0;
    std::size_t recovered = 0;
    std::size_t quarantined = 0;
    std::size_t cleaned = 0;
    std::size_t failed = 0;
    std::size_t dokan_mounts_done = 0;
    std::size_t total_entries = 0;
    bool any_quarantined = false;
    std::ostringstream items_json;
    bool first = true;

    for (const auto &cur_root : target_roots) {
        if (!dry_run) {
            (void)purge_expired_trash_in_root(cur_root, 7, false);
        }
        std::vector<StoreEntry> entries;
        load_registry(cur_root, &entries);
        total_entries += entries.size();

        DokanQuarantineInfo quarantine = engine_check_dokan_quarantine(cur_root, entries);
        if (resume_dokan && quarantine.tripped && !dry_run) {
            engine_clear_dokan_quarantine(cur_root);
            quarantine.tripped = false;
            if (!as_json) {
                std::printf("  [recover]   Cleared Dokany unclean-reboot quarantine; mounting Dokany entries serially.\n");
            }
        }
        if (quarantine.tripped) any_quarantined = true;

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

            if (!cleanup_only && e.desired_state == "unmounted") {
                if (as_json) {
                    if (!first) items_json << ",";
                    first = false;
                    items_json << "{\"id\":" << json::quote(e.id)
                               << ",\"status\":\"skipped_unmounted\""
                               << ",\"path\":" << json::quote(e.mount_point_abs) << "}";
                } else {
                    std::printf("  [skipped]   %s (intentionally unmounted at %s)\n",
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
            mopts.upper_backend = e.upper_backend;
#ifdef _WIN32
            mopts.fsmonitor = e.fsmonitor;
#endif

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
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
            }

            std::string err;
            std::error_code pre_ec;
            const bool missing_git_meta =
                !(e.kind == EntryKind::Sandbox && e.include_dirty) &&
                !e.git_dir_abs.empty() && !fs::exists(e.git_dir_abs, pre_ec);
            if (missing_git_meta) {
                err = "git metadata missing at " + e.git_dir_abs +
                      " (base repo may have been moved or deleted; clean up with 'cowgit worktree remove " +
                      e.id + " --force')";
            }
            fs::path r_stage_dir;
            std::size_t r_adopted = 0;
            bool r_staged_ok = true;
            if (!missing_git_meta && adopt_stray) {
                r_staged_ok = stage_stray_mountpoint_files(e, &r_stage_dir, &r_adopted, &err);
            }
            bool r_mounted = false;
            if (!missing_git_meta && r_staged_ok) {
                r_mounted = engine_mount(e, mopts, &err);
                if (!r_mounted && !r_stage_dir.empty()) {
                    rollback_staged_stray_files(r_stage_dir, path_from_utf8(e.mount_point_abs));
                } else if (r_mounted && !r_stage_dir.empty()) {
                    std::string aerr;
                    if (!apply_staged_stray_files(r_stage_dir, path_from_utf8(e.mount_point_abs), &aerr)) {
                        err = "recovered mount, but adopting stray files failed: " + aerr;
                        r_mounted = false;
                    }
                }
            }
            (void)r_adopted;
            if (r_mounted) {
                if (will_use_dokan) ++dokan_mounts_done;
                if (fell_back_from_dokan) {
                    e.frontend = doc.default_frontend;
                    write_entry_state(e, nullptr);
                    upsert_registry_entry(cur_root, e);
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
    }

    if (as_json) {
        std::printf("{\"ok\": %s, \"all\": %s, \"roots_scanned\": %zu, \"dry_run\": %s, \"cleanup_only\": %s, "
                    "\"cowgit_root\": %s, \"dokan_quarantined\": %s, \"already_mounted\": %zu, "
                    "\"recovered\": %zu, \"quarantined\": %zu, \"cleaned\": %zu, \"failed\": %zu, "
                    "\"results\": [%s]}\n",
                    (failed == 0) ? "true" : "false",
                    recover_all ? "true" : "false",
                    target_roots.size(),
                    dry_run ? "true" : "false",
                    cleanup_only ? "true" : "false",
                    json::quote(cg_root.empty() ? std::string{} : to_generic_string(cg_root)).c_str(),
                    any_quarantined ? "true" : "false",
                    already_mounted, recovered, quarantined, cleaned, failed,
                    items_json.str().c_str());
    } else if (total_entries == 0) {
        if (recover_all) {
            std::printf("No registered cowgit entries across %zu known root(s).\n", target_roots.size());
        } else {
            std::printf("No registered cowgit entries in %s\n", to_generic_string(cg_root).c_str());
        }
    } else {
        std::printf("Recover summary (%zu root(s)): %zu already mounted, %zu %s, %zu quarantined, %zu cleaned, %zu failed.\n",
                    target_roots.size(), already_mounted, recovered,
                    dry_run ? "would recover" : "recovered", quarantined, cleaned, failed);
    }
    return failed == 0 ? 0 : 1;
}

int cmd_service(const std::vector<std::string> &args,
                const std::string &explicit_store_dir,
                bool as_json) {
    const std::string sub = args.empty() ? "status" : args[0];
    if (sub == "-h" || sub == "--help") {
        std::printf(
            "Usage: cowgit service <install|uninstall|status|run> [--json]\n\n"
            "Manages zero-admin user logon auto-recover so CowGit mounts come back online\n"
            "automatically after a reboot or crash (Windows HKCU Run / Linux systemd --user / macOS LaunchAgent).\n");
        return 0;
    }
    if (sub == "run") {
        std::vector<std::string> rargs = {"--all"};
        for (std::size_t i = 1; i < args.size(); ++i) rargs.push_back(args[i]);
        return cmd_recover(rargs, explicit_store_dir, as_json);
    }

    const fs::path self_exe = current_executable_path();
    const std::vector<fs::path> known_roots = load_global_cowgit_roots();
    std::size_t known_entries = 0;
    for (const auto &r : known_roots) {
        std::vector<StoreEntry> entries;
        load_registry(r, &entries);
        known_entries += entries.size();
    }

#ifdef _WIN32
    const char *env_val_name = std::getenv("COWGIT_SERVICE_REG_VALUE");
    const std::string val_name_utf8 = (env_val_name && *env_val_name) ? std::string(env_val_name) : std::string("CowGitAutoRecover");
    const std::wstring val_name_w = fs::u8path(val_name_utf8).wstring();
    const wchar_t *kRunKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const std::wstring desired_cmd_w = L"\"" + self_exe.wstring() + L"\" service run";

    auto query_installed = [&](std::string *cmd_out) -> bool {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS) {
            return false;
        }
        DWORD type = 0, cb = 0;
        bool ok = (RegQueryValueExW(hk, val_name_w.c_str(), nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
                   (type == REG_SZ || type == REG_EXPAND_SZ) && cb > 0);
        if (ok && cmd_out) {
            std::wstring buf(cb / sizeof(wchar_t) + 1, L'\0');
            if (RegQueryValueExW(hk, val_name_w.c_str(), nullptr, &type,
                                 reinterpret_cast<BYTE *>(buf.data()), &cb) == ERROR_SUCCESS) {
                while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
                *cmd_out = fs::path(buf).u8string();
            }
        }
        RegCloseKey(hk);
        return ok;
    };

    if (sub == "status") {
        std::string reg_cmd;
        const bool installed = query_installed(&reg_cmd);
        if (as_json) {
            std::printf("{\"ok\": true, \"platform\": \"windows\", \"mechanism\": \"hkcu_run\", "
                        "\"value_name\": %s, \"installed\": %s, \"command\": %s, "
                        "\"known_roots\": %zu, \"known_entries\": %zu}\n",
                        json::quote(val_name_utf8).c_str(),
                        installed ? "true" : "false",
                        json::quote(reg_cmd).c_str(),
                        known_roots.size(), known_entries);
        } else {
            std::printf("CowGit Auto-Recover Service (Windows HKCU\\...\\Run)\n"
                        "  status        : %s\n"
                        "  registry key  : %s\n"
                        "  command       : %s\n"
                        "  tracked roots : %zu (%zu workspace(s))\n",
                        installed ? "installed" : "not installed",
                        val_name_utf8.c_str(),
                        installed ? reg_cmd.c_str() : "(none)",
                        known_roots.size(), known_entries);
        }
        return 0;
    }

    if (sub == "install") {
        if (self_exe.empty()) {
            print_error(as_json, "cannot resolve cowgit executable path");
            return 1;
        }
        HKEY hk = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kRunKey, 0, nullptr, 0,
                            KEY_SET_VALUE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
            print_error(as_json, "failed opening HKCU Run registry key");
            return 1;
        }
        const DWORD cb = static_cast<DWORD>((desired_cmd_w.size() + 1) * sizeof(wchar_t));
        const LSTATUS rc = RegSetValueExW(hk, val_name_w.c_str(), 0, REG_SZ,
                                          reinterpret_cast<const BYTE *>(desired_cmd_w.c_str()), cb);
        RegCloseKey(hk);
        if (rc != ERROR_SUCCESS) {
            print_error(as_json, "failed writing HKCU Run entry (code=" + std::to_string(rc) + ")");
            return 1;
        }
        const std::string cmd_utf8 = fs::path(desired_cmd_w).u8string();
        if (as_json) {
            std::printf("{\"ok\": true, \"installed\": true, \"value_name\": %s, \"command\": %s, "
                        "\"known_roots\": %zu, \"known_entries\": %zu}\n",
                        json::quote(val_name_utf8).c_str(),
                        json::quote(cmd_utf8).c_str(),
                        known_roots.size(), known_entries);
        } else {
            std::printf("Installed CowGit logon auto-recover (%s -> %s).\n"
                        "All %zu workspace(s) across %zu root(s) will remount automatically on sign-in.\n",
                        val_name_utf8.c_str(), cmd_utf8.c_str(), known_entries, known_roots.size());
        }
        return 0;
    }

    if (sub == "uninstall") {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
            (void)RegDeleteValueW(hk, val_name_w.c_str());
            RegCloseKey(hk);
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"installed\": false, \"value_name\": %s}\n",
                        json::quote(val_name_utf8).c_str());
        } else {
            std::printf("Uninstalled CowGit logon auto-recover (%s).\n", val_name_utf8.c_str());
        }
        return 0;
    }
#elif defined(__APPLE__)
    const fs::path plist = get_user_home_dir() / "Library" / "LaunchAgents" / "dev.plyfs.cowgit.recover.plist";
    std::error_code ec;
    if (sub == "status") {
        const bool installed = fs::is_regular_file(plist, ec);
        if (as_json) {
            std::printf("{\"ok\": true, \"platform\": \"macos\", \"mechanism\": \"launchd_agent\", "
                        "\"installed\": %s, \"unit_path\": %s, \"known_roots\": %zu, \"known_entries\": %zu}\n",
                        installed ? "true" : "false", json::quote(to_generic_string(plist)).c_str(),
                        known_roots.size(), known_entries);
        } else {
            std::printf("CowGit Auto-Recover Service (macOS LaunchAgent): %s (%s)\n",
                        installed ? "installed" : "not installed", to_generic_string(plist).c_str());
        }
        return 0;
    }
    if (sub == "install") {
        std::ostringstream xml;
        xml << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            << "<plist version=\"1.0\"><dict>\n"
            << "  <key>Label</key><string>dev.plyfs.cowgit.recover</string>\n"
            << "  <key>ProgramArguments</key><array><string>" << to_generic_string(self_exe)
            << "</string><string>service</string><string>run</string></array>\n"
            << "  <key>RunAtLoad</key><true/>\n"
            << "</dict></plist>\n";
        std::string werr;
        if (!write_text_file_atomic(plist, xml.str(), &werr)) {
            print_error(as_json, werr);
            return 1;
        }
        if (as_json) std::printf("{\"ok\": true, \"installed\": true, \"unit_path\": %s}\n", json::quote(to_generic_string(plist)).c_str());
        else std::printf("Installed macOS LaunchAgent at %s\n", to_generic_string(plist).c_str());
        return 0;
    }
    if (sub == "uninstall") {
        fs::remove(plist, ec);
        if (as_json) std::printf("{\"ok\": true, \"installed\": false, \"unit_path\": %s}\n", json::quote(to_generic_string(plist)).c_str());
        else std::printf("Uninstalled macOS LaunchAgent (%s)\n", to_generic_string(plist).c_str());
        return 0;
    }
#else
    const fs::path home_dir = get_user_home_dir();
    const fs::path unit = home_dir / ".config" / "systemd" / "user" / "cowgit-recover.service";
    const fs::path profile_rc = home_dir / ".profile";
    const fs::path bash_rc = home_dir / ".bashrc";
    constexpr const char *kAutoBegin = "# >>> cowgit-autoremount >>>";
    constexpr const char *kAutoEnd = "# <<< cowgit-autoremount <<<";
    std::error_code ec;

    auto systemd_user_available = [&]() -> bool {
        auto sr = run_process({"systemctl", "--user", "show-environment"});
        return sr.exit_code == 0;
    };
    auto has_rc_block = [&](const fs::path &rc) -> bool {
        std::string body;
        return read_text_file(rc, &body) && body.find(kAutoBegin) != std::string::npos;
    };
    auto upsert_rc_block = [&](const fs::path &rc, const std::string &block, std::string *werr) -> bool {
        std::string body;
        (void)read_text_file(rc, &body);
        const std::size_t bpos = body.find(kAutoBegin);
        const std::size_t epos = body.find(kAutoEnd);
        if (bpos != std::string::npos && epos != std::string::npos && epos >= bpos) {
            std::size_t after = epos + std::strlen(kAutoEnd);
            if (after < body.size() && body[after] == '\n') ++after;
            body.replace(bpos, after - bpos, block);
        } else {
            if (!body.empty() && body.back() != '\n') body.push_back('\n');
            body += block;
        }
        return write_text_file_atomic(rc, body, werr);
    };
    auto remove_rc_block = [&](const fs::path &rc) {
        std::string body;
        if (!read_text_file(rc, &body)) return;
        const std::size_t bpos = body.find(kAutoBegin);
        const std::size_t epos = body.find(kAutoEnd);
        if (bpos == std::string::npos || epos == std::string::npos || epos < bpos) return;
        std::size_t after = epos + std::strlen(kAutoEnd);
        if (after < body.size() && body[after] == '\n') ++after;
        body.erase(bpos, after - bpos);
        (void)write_text_file_atomic(rc, body, nullptr);
    };
    auto check_linux_linger = [&]() -> std::pair<bool, std::string> {
        const char *u = std::getenv("USER");
        std::string user_name = (u && *u) ? std::string(u) : std::string{};
        std::vector<std::string> cmd = {"loginctl", "show-user"};
        if (!user_name.empty()) cmd.push_back(user_name);
        cmd.push_back("-p");
        cmd.push_back("Linger");
        cmd.push_back("--value");
        auto lr = run_process(cmd);
        if (lr.exit_code != 0) return {true, ""}; // loginctl unavailable (e.g. container); skip warning
        std::string v = lr.stdout_str;
        while (!v.empty() && (v.back() == '\n' || v.back() == '\r' || v.back() == ' ')) v.pop_back();
        if (v == "yes") return {true, ""};
        std::string who = user_name.empty() ? "$USER" : user_name;
        return {false, "systemd user linger is not enabled (Linger=" + (v.empty() ? "no" : v) +
                           "); auto-recover may not run until interactive login. Enable with: sudo loginctl enable-linger " + who};
    };

    const bool has_systemd = systemd_user_available();
    if (sub == "status") {
        const bool systemd_installed = fs::is_regular_file(unit, ec);
        const bool profile_installed = has_rc_block(profile_rc) || has_rc_block(bash_rc);
        const bool installed = has_systemd ? systemd_installed : (profile_installed || systemd_installed);
        const char *mech = has_systemd ? "systemd_user" : (profile_installed ? "shell_profile" : "shell_profile");
        const fs::path active_path = has_systemd ? unit : profile_rc;
        const auto linger = has_systemd ? check_linux_linger() : std::pair<bool, std::string>{true, ""};
        if (as_json) {
            std::printf("{\"ok\": true, \"platform\": \"linux\", \"mechanism\": %s, "
                        "\"systemd_available\": %s, \"installed\": %s, \"unit_path\": %s, "
                        "\"known_roots\": %zu, \"known_entries\": %zu, "
                        "\"linger_enabled\": %s, \"linger_warning\": %s}\n",
                        json::quote(mech).c_str(),
                        has_systemd ? "true" : "false",
                        installed ? "true" : "false", json::quote(to_generic_string(active_path)).c_str(),
                        known_roots.size(), known_entries,
                        linger.first ? "true" : "false",
                        json::quote(linger.second).c_str());
        } else {
            std::printf("CowGit Auto-Recover Service (%s): %s (%s)\n",
                        has_systemd ? "systemd --user" : "shell profile fallback (no systemd --user)",
                        installed ? "installed" : "not installed",
                        to_generic_string(active_path).c_str());
            if (!linger.first) {
                std::printf("  Warning: %s\n", linger.second.c_str());
            }
        }
        return 0;
    }
    if (sub == "install") {
        if (!has_systemd) {
            std::ostringstream blk;
            blk << kAutoBegin << "\n"
                << "if [ -x \"" << to_generic_string(self_exe) << "\" ]; then\n"
                << "  \"" << to_generic_string(self_exe) << "\" worktree mount --all --quiet >/dev/null 2>&1 || true\n"
                << "fi\n"
                << kAutoEnd << "\n";
            std::string werr;
            if (!upsert_rc_block(profile_rc, blk.str(), &werr)) {
                print_error(as_json, werr);
                return 1;
            }
            if (fs::is_regular_file(bash_rc, ec)) {
                (void)upsert_rc_block(bash_rc, blk.str(), nullptr);
            }
            if (as_json) {
                std::printf("{\"ok\": true, \"mechanism\": \"shell_profile\", \"systemd_available\": false, "
                            "\"installed\": true, \"unit_path\": %s}\n",
                            json::quote(to_generic_string(profile_rc)).c_str());
            } else {
                std::printf("systemd --user is unavailable (container environment); installed shell auto-remount hook in %s%s\n",
                            to_generic_string(profile_rc).c_str(),
                            fs::is_regular_file(bash_rc, ec) ? " and ~/.bashrc" : "");
            }
            return 0;
        }
        std::ostringstream ini;
        ini << "[Unit]\nDescription=CowGit Auto-Recover Virtual Workspaces\nAfter=default.target\n\n"
            << "[Service]\nType=oneshot\nKillMode=process\nExecStart=\"" << to_generic_string(self_exe) << "\" service run\n\n"
            << "[Install]\nWantedBy=default.target\n";
        std::string werr;
        if (!write_text_file_atomic(unit, ini.str(), &werr)) {
            print_error(as_json, werr);
            return 1;
        }
        (void)run_process({"systemctl", "--user", "daemon-reload"});
        (void)run_process({"systemctl", "--user", "enable", "cowgit-recover.service"});
        const auto linger = check_linux_linger();
        if (as_json) {
            std::printf("{\"ok\": true, \"mechanism\": \"systemd_user\", \"systemd_available\": true, "
                        "\"installed\": true, \"unit_path\": %s, "
                        "\"linger_enabled\": %s, \"linger_warning\": %s}\n",
                        json::quote(to_generic_string(unit)).c_str(),
                        linger.first ? "true" : "false",
                        json::quote(linger.second).c_str());
        } else {
            std::printf("Installed systemd user service at %s\n", to_generic_string(unit).c_str());
            if (!linger.first) {
                std::printf("Warning: %s\n", linger.second.c_str());
            }
        }
        return 0;
    }
    if (sub == "uninstall") {
        if (has_systemd) {
            (void)run_process({"systemctl", "--user", "disable", "cowgit-recover.service"});
            fs::remove(unit, ec);
            (void)run_process({"systemctl", "--user", "daemon-reload"});
        } else {
            fs::remove(unit, ec);
        }
        remove_rc_block(profile_rc);
        remove_rc_block(bash_rc);
        const fs::path active_path = has_systemd ? unit : profile_rc;
        if (as_json) std::printf("{\"ok\": true, \"installed\": false, \"unit_path\": %s}\n", json::quote(to_generic_string(active_path)).c_str());
        else std::printf("Uninstalled CowGit auto-recover hook (%s)\n", to_generic_string(active_path).c_str());
        return 0;
    }
#endif
    print_error(as_json, "unknown service subcommand: " + sub + " (expected install|uninstall|status|run)");
    return 2;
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

    const fs::path env_tool = resolve_env_tool_script();
    std::vector<std::string> env_builders;
    for (const char *b : {"mkdwarfs", "mksquashfs", "mkfs.erofs"}) {
        if (binary_in_path(b)) env_builders.emplace_back(b);
    }
    const bool has_mkdwarfs = std::find(env_builders.begin(), env_builders.end(), "mkdwarfs") != env_builders.end();
    std::size_t pending_remount = 0;
    {
        std::vector<fs::path> doc_roots = load_global_cowgit_roots();
        if (in_repo) {
            bool found_cur = false;
            const fs::path cur_r = resolve_cowgit_root(repo_info.repo_root, explicit_store_dir, &found_cur);
            if (found_cur) doc_roots.push_back(cur_r);
        }
        std::vector<std::string> seen_ids;
        for (const auto &r : doc_roots) {
            std::vector<StoreEntry> entries;
            load_registry(r, &entries);
            for (const auto &e : entries) {
                if (std::find(seen_ids.begin(), seen_ids.end(), e.id) != seen_ids.end()) continue;
                seen_ids.push_back(e.id);
                if (e.desired_state != "unmounted" && !engine_status(e).mounted) {
                    ++pending_remount;
                }
            }
        }
    }
    const bool ready = git_ok && eng.ready;
    if (as_json) {
        std::printf("{\"ok\": %s, \"version\": %s, \"platform\": %s, "
                    "\"git_ok\": %s, \"git_version\": %s, "
                    "\"engine_ready\": %s, \"default_frontend\": %s, "
                    "\"available_frontends\": %s, \"engine_detail\": %s, "
                    "\"env_tool_ok\": %s, \"env_tool\": %s, \"env_builders\": %s, "
                    "\"dokan_quarantined\": %s, \"dokan_quarantine_reason\": %s, "
                    "\"pending_remount\": %zu, \"in_git_repo\": %s, \"repo_root\": %s}\n",
                    ready ? "true" : "false",
                    json::quote(COWGIT_VERSION_STRING).c_str(),
                    json::quote(eng.platform).c_str(),
                    git_ok ? "true" : "false",
                    json::quote(git_ver).c_str(),
                    eng.ready ? "true" : "false",
                    json::quote(eng.default_frontend).c_str(),
                    json::string_array(eng.available_frontends).c_str(),
                    json::quote(eng.detail).c_str(),
                    env_tool.empty() ? "false" : "true",
                    json::quote(env_tool.empty() ? "" : to_generic_string(env_tool)).c_str(),
                    json::string_array(env_builders).c_str(),
                    quarantine.tripped ? "true" : "false",
                    json::quote(quarantine.reason).c_str(),
                    pending_remount,
                    in_repo ? "true" : "false",
                    json::quote(in_repo ? to_generic_string(repo_info.repo_root) : "").c_str());
    } else {
        std::printf("cowgit %s doctor (%s)\n", COWGIT_VERSION_STRING, eng.platform.c_str());
        std::printf("  git       : %s (%s)\n", git_ok ? "OK" : "MISSING", git_ver.c_str());
        std::printf("  engine    : %s (default=%s) — %s\n",
                    eng.ready ? "OK" : "NOT READY",
                    eng.default_frontend.c_str(),
                    eng.detail.c_str());
        if (env_tool.empty()) {
            std::printf("  env tool  : MISSING\n");
        } else if (has_mkdwarfs) {
            std::printf("  env tool  : OK (%s; builders: %s)\n",
                        to_generic_string(env_tool).c_str(),
                        json::string_array(env_builders).c_str());
        } else if (!env_builders.empty()) {
            std::printf("  env tool  : PARTIAL (%s; builders: %s — install mkdwarfs for `env seal`)\n",
                        to_generic_string(env_tool).c_str(),
                        json::string_array(env_builders).c_str());
        } else {
            std::printf("  env tool  : PARTIAL (%s; no image builders found — install mkdwarfs/squashfs-tools/erofs-utils)\n",
                        to_generic_string(env_tool).c_str());
        }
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
        if (pending_remount > 0) {
            std::printf("  recovery  : %zu unmounted workspace(s) pending remount — run `cowgit worktree mount --all` or `cowgit recover --all`\n",
                        pending_remount);
        }
    }
    return ready ? 0 : 1;
}

} // namespace

int cmd_enable_disable(bool enable,
                       const std::vector<std::string> &args,
                       const std::string &explicit_store_dir,
                       bool as_json) {
    if (!args.empty() && (args[0] == "-h" || args[0] == "--help")) {
        std::printf(
            "Usage: cowgit %s [--json]\n\n"
            "%s CowGit for the current repository without polluting tracked files.\n"
            "Writes `enabled = %s` to `.git/cowgit.toml` (untracked by Git).\n",
            enable ? "enable" : "disable",
            enable ? "Enable" : "Disable",
            enable ? "true" : "false");
        return 0;
    }
    std::error_code ec;
    const fs::path cwd = normalize_abs_path(fs::current_path(ec));
    BaseRepoInfo base;
    std::string err;
    if (!detect_base_repo(cwd, explicit_store_dir, &base, &err)) {
        print_error(as_json, err.empty() ? "not inside a Git repository" : err);
        return 1;
    }
    const fs::path local_cfg = base.common_git_dir / "cowgit.toml";
    std::string existing;
    read_text_file(local_cfg, &existing);

    const std::string target_line = std::string("enabled = ") + (enable ? "true" : "false");
    std::ostringstream out;
    bool replaced = false;
    bool in_section = false;
    std::istringstream iss(existing);
    std::string line;
    while (std::getline(iss, line)) {
        std::string trimmed = line;
        while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back()))) trimmed.pop_back();
        std::size_t p0 = 0;
        while (p0 < trimmed.size() && std::isspace(static_cast<unsigned char>(trimmed[p0]))) ++p0;
        trimmed = trimmed.substr(p0);
        if (!trimmed.empty() && trimmed.front() == '[') {
            if (!replaced && !in_section) {
                out << target_line << "\n";
                replaced = true;
            }
            in_section = true;
        }
        if (!in_section && !replaced) {
            const std::size_t eq = trimmed.find('=');
            if (eq != std::string::npos) {
                std::string k = trimmed.substr(0, eq);
                while (!k.empty() && std::isspace(static_cast<unsigned char>(k.back()))) k.pop_back();
                if (k == "enabled") {
                    out << target_line << "\n";
                    replaced = true;
                    continue;
                }
            }
        }
        out << line << "\n";
    }
    if (!replaced) {
        if (existing.empty()) {
            out << "# Machine-local CowGit overrides (untracked by Git)\n";
        }
        out << target_line << "\n";
    }
    std::string werr;
    if (!write_text_file_atomic(local_cfg, out.str(), &werr)) {
        print_error(as_json, werr);
        return 1;
    }
    if (as_json) {
        std::printf("{\"ok\": true, \"enabled\": %s, \"repo_root\": %s, \"config_file\": %s}\n",
                    enable ? "true" : "false",
                    json::quote(to_generic_string(base.repo_root)).c_str(),
                    json::quote(to_generic_string(local_cfg)).c_str());
    } else {
        std::printf("%s CowGit for %s (wrote `enabled = %s` to %s; untracked by Git)\n",
                    enable ? "Enabled" : "Disabled",
                    to_generic_string(base.repo_root).c_str(),
                    enable ? "true" : "false",
                    to_generic_string(local_cfg).c_str());
    }
    return 0;
}

int cmd_trash(const std::vector<std::string> &args,
              const std::string &explicit_store_dir,
              bool as_json) {
    if (args.empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
        std::printf(
            "Usage: cowgit trash <list|restore|purge> [args...]\n\n"
            "Manage 7-day soft-deleted worktrees and sandboxes:\n"
            "  list                              List soft-trashed items in .cowgit/trash/\n"
            "  restore <name> [--to <dir>]       Restore a trashed directory to disk for inspection/salvage\n"
            "  purge [--all | --older-than <d>]  Permanently delete expired trash items (default: >7 days)\n");
        return 0;
    }
    const std::string sub = args[0];
    std::string err;
    fs::path cg_root;
    {
        std::error_code ec;
        const fs::path cwd = fs::current_path(ec);
        cg_root = resolve_cowgit_root(cwd, explicit_store_dir);
    }
    const fs::path trash_root = cg_root / "trash";

    if (sub == "list") {
        std::vector<std::pair<std::string, std::string>> items;
        std::error_code ec;
        if (fs::is_directory(trash_root, ec)) {
            for (const auto &it : fs::directory_iterator(trash_root, ec)) {
                if (!it.is_directory(ec)) continue;
                items.emplace_back(it.path().filename().string(), it.path().string());
            }
        }
        std::sort(items.begin(), items.end());
        if (as_json) {
            std::printf("{\"ok\": true, \"trash_root\": %s, \"items\": [",
                        json::quote(trash_root.string()).c_str());
            for (size_t i = 0; i < items.size(); ++i) {
                if (i > 0) std::printf(",");
                std::printf("{\"name\": %s, \"path\": %s}",
                            json::quote(items[i].first).c_str(),
                            json::quote(items[i].second).c_str());
            }
            std::printf("]}\n");
            return 0;
        }
        if (items.empty()) {
            std::printf("Soft-trash is empty (%s).\n", trash_root.string().c_str());
            return 0;
        }
        std::printf("Soft-trashed items (%zu in %s):\n", items.size(), trash_root.string().c_str());
        for (const auto &kv : items) {
            std::printf("  %s\n    Restore: cowgit trash restore %s\n", kv.first.c_str(), kv.first.c_str());
        }
        return 0;
    }

    if (sub == "restore") {
        if (args.size() < 2) {
            print_error(as_json, "missing trash item name: cowgit trash restore <name> [--to <dir>]");
            return 2;
        }
        const std::string name = args[1];
        if (name.empty() || name == "." || name == ".." ||
            name.find('/') != std::string::npos || name.find('\\') != std::string::npos ||
            name.find("..") != std::string::npos) {
            print_error(as_json, "invalid trash item name (must be a single directory name inside .cowgit/trash): " + name);
            return 2;
        }
        std::string dest_arg;
        for (size_t i = 2; i < args.size(); ++i) {
            if ((args[i] == "--to" || args[i] == "-o") && i + 1 < args.size()) dest_arg = args[++i];
        }
        const fs::path src = trash_root / name;
        std::error_code ec;
        if (!fs::is_directory(src, ec)) {
            print_error(as_json, "trash item not found: " + src.string());
            return 1;
        }
        const fs::path dest = dest_arg.empty() ? (cg_root / "restored" / name) : fs::path(dest_arg);
        if (fs::exists(dest, ec)) {
            print_error(as_json, "restore destination already exists: " + dest.string());
            return 1;
        }
        fs::create_directories(dest.parent_path(), ec);
        fs::rename(src, dest, ec);
        if (ec) {
            ec.clear();
            fs::copy(src, dest, fs::copy_options::recursive | fs::copy_options::copy_symlinks, ec);
            if (!ec) remove_all_force(src, ec);
        }
        if (ec) {
            print_error(as_json, "failed restoring trash item: " + ec.message());
            return 1;
        }
        if (as_json) {
            std::printf("{\"ok\": true, \"restored\": %s, \"path\": %s}\n",
                        json::quote(name).c_str(), json::quote(dest.string()).c_str());
        } else {
            std::printf("Restored %s to %s\n  Inspect/export with: cowgit salvage %s --out <dir>\n",
                        name.c_str(), dest.string().c_str(), dest.string().c_str());
        }
        return 0;
    }

    if (sub == "purge") {
        bool purge_all = false;
        int older_than_days = 7;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--all") purge_all = true;
            else if (args[i] == "--older-than" && i + 1 < args.size()) {
                older_than_days = std::max(0, std::atoi(args[++i].c_str()));
            }
        }
        const size_t removed = purge_expired_trash_in_root(cg_root, older_than_days, purge_all);
        if (as_json) {
            std::printf("{\"ok\": true, \"purged\": %zu}\n", removed);
        } else {
            std::printf("Purged %zu soft-trash item(s) from %s\n", removed, trash_root.string().c_str());
        }
        return 0;
    }

    print_error(as_json, "unknown trash subcommand: " + sub);
    return 2;
}

int main(int argc, char **argv) {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    std::vector<std::string> win_utf8_storage;
    std::vector<char *> win_utf8_argv;
    {
        int wargc = 0;
        LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
        if (wargv && wargc > 0) {
            win_utf8_storage.reserve(static_cast<std::size_t>(wargc));
            win_utf8_argv.reserve(static_cast<std::size_t>(wargc) + 1);
            for (int wi = 0; wi < wargc; ++wi) {
                const wchar_t *ws = wargv[wi];
                std::string u8;
                if (ws && *ws) {
                    int wlen = static_cast<int>(std::wcslen(ws));
                    int need = WideCharToMultiByte(CP_UTF8, 0, ws, wlen, nullptr, 0, nullptr, nullptr);
                    if (need > 0) {
                        u8.resize(static_cast<std::size_t>(need));
                        WideCharToMultiByte(CP_UTF8, 0, ws, wlen, &u8[0], need, nullptr, nullptr);
                    }
                }
                win_utf8_storage.push_back(std::move(u8));
            }
            LocalFree(wargv);
            for (auto &s : win_utf8_storage) {
                win_utf8_argv.push_back(&s[0]);
            }
            win_utf8_argv.push_back(nullptr);
            argc = static_cast<int>(win_utf8_storage.size());
            argv = win_utf8_argv.data();
        }
    }
#endif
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
    // A bare executable path lets Git invoke the v2 hook without a shell.
    // Keep the explicit subcommand for existing worktree configurations.
    if (argc == 3 && std::strcmp(argv[1], "2") == 0)
        return cowgit::run_fsmonitor_hook(argc, argv);
    if (argc >= 2 && std::strcmp(argv[1], "_fsmonitor") == 0)
        return cowgit::run_fsmonitor_hook(argc - 1, argv + 1);
    // Load unified PlyFS user/system config.toml and propagate defaults (e.g. default_frontend)
    // without overriding explicit environment variables or CLI flags.
    (void)plyfs::config::load_and_apply_runtime_config(false);
#endif

    std::string explicit_store_dir;
    bool as_json = false;
    std::vector<std::string> pos;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (pos.empty() && a == "-C" && i + 1 < argc) {
            std::error_code ch_ec;
            fs::current_path(path_from_utf8(argv[++i]), ch_ec);
            if (ch_ec) {
                print_error(as_json, std::string("cannot change directory to '") + argv[i] + "': " + ch_ec.message());
                return 1;
            }
        } else if (pos.empty() && a == "--store-dir" && i + 1 < argc) {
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
    if (cmd == "setup") {
        if (sub.empty()) return cmd_mcp({"status"}, explicit_store_dir, as_json);
        if (sub[0] == "status" || sub[0] == "install" || sub[0] == "uninstall" ||
            sub[0] == "help" || sub[0] == "-h" || sub[0] == "--help") {
            return cmd_mcp(sub, explicit_store_dir, as_json);
        }
        std::vector<std::string> fwd = {"install"};
        fwd.insert(fwd.end(), sub.begin(), sub.end());
        return cmd_mcp(fwd, explicit_store_dir, as_json);
    }
    if (cmd == "enable") return cmd_enable_disable(true, sub, explicit_store_dir, as_json);
    if (cmd == "disable") return cmd_enable_disable(false, sub, explicit_store_dir, as_json);
    if (cmd == "shim") return cmd_shim(sub, as_json);
    if (cmd == "workspace") return cmd_workspace(sub, explicit_store_dir, as_json);
    if (cmd == "sandbox") return cmd_sandbox(sub, explicit_store_dir, as_json);
    if (cmd == "run") return cmd_run(sub, explicit_store_dir, as_json);
    if (cmd == "worktree") return cmd_worktree(sub, explicit_store_dir, as_json);
    if (cmd == "env") return cmd_env(sub, explicit_store_dir, as_json);
    if (cmd == "plaza" || cmd == "lease") return cmd_plaza(sub, explicit_store_dir, as_json);
    if (cmd == "slab") return cmd_slab(sub, explicit_store_dir, as_json);
    if (cmd == "salvage") return cmd_salvage(sub, explicit_store_dir, as_json);
    if (cmd == "trash") return cmd_trash(sub, explicit_store_dir, as_json);
    if (cmd == "clone") return cmd_clone_or_import(false, sub, explicit_store_dir, as_json);
    if (cmd == "import") return cmd_clone_or_import(true, sub, explicit_store_dir, as_json);
    if (cmd == "restore") return cmd_restore(sub, explicit_store_dir, as_json);
    if (cmd == "list") return cmd_list(sub, explicit_store_dir, as_json);
    if (cmd == "recover") return cmd_recover(sub, explicit_store_dir, as_json);
    if (cmd == "service") return cmd_service(sub, explicit_store_dir, as_json);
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
            mopts.upper_backend = entry.upper_backend;
#ifdef _WIN32
            mopts.fsmonitor = entry.fsmonitor;
#endif
            if (!engine_mount(entry, mopts, &err)) {
                print_error(as_json, err);
                return 1;
            }
            if (entry.desired_state != "mounted") {
                entry.desired_state = "mounted";
                write_entry_state(entry);
                upsert_registry_entry(cg_root, entry);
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
            entry.desired_state = "unmounted";
            write_entry_state(entry);
            upsert_registry_entry(cg_root, entry);
            const std::string remount_cmd = "cowgit mount " + entry.id;
            append_cowgit_unmount_history("cowgit-unmount", entry, entry.cow_dir_abs, remount_cmd);
            if (as_json) {
                std::printf("{\"ok\": true, \"unmounted\": %s, \"remount_cmd\": %s}\n",
                            json::quote(entry.mount_point_abs).c_str(),
                            json::quote(remount_cmd).c_str());
            } else {
                std::printf("Unmounted %s (sentinel written at %s)\n"
                            "  Write layer preserved at: %s\n"
                            "  Remount anytime        : %s\n",
                            entry.id.c_str(), entry.mount_point_abs.c_str(),
                            entry.cow_dir_abs.c_str(), remount_cmd.c_str());
            }
            return 0;
        }
        const MountStatus st = engine_status(entry);
        std::vector<CowChange> changes;
        scan_cow_changes(entry.base_repo, entry.cow_dir_abs, &changes, nullptr, entry.env_submounts);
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
        fs::create_directories(cow_dir, ec);
        fs::create_directories(snaps_dir, ec);
        fs::create_directories(meta_dir, ec);

        // Preserve dirty, untracked, and gitignored files/dirs (e.g. .env, node_modules) in cow/
        auto st_r = run_process({"git", "status", "--porcelain", "--ignored=matching", "-z"}, base.repo_root);
        if (st_r.exit_code == 0 && !st_r.stdout_str.empty()) {
            const std::string &s = st_r.stdout_str;
            std::size_t p = 0;
            while (p + 3 < s.size()) {
                const std::size_t nul = s.find('\0', p);
                if (nul == std::string::npos) break;
                const std::string rec = s.substr(p, nul - p);
                p = nul + 1;
                if (rec.size() > 3) {
                    const std::string xy = rec.substr(0, 2);
                    std::string rel = rec.substr(3);
                    while (!rel.empty() && (rel.back() == '/' || rel.back() == '\\')) rel.pop_back();
                    if (rel.empty() || rel == ".git") continue;
                    const fs::path src_f = base.repo_root / rel;
                    const fs::path dst_f = cow_dir / rel;
                    if (xy == "!!" || xy == "??") {
                        // O(1) same-volume move preserves untracked/ignored files and large dirs (node_modules)
                        fs::create_directories(dst_f.parent_path(), ec);
                        fs::rename(src_f, dst_f, ec);
                    } else if (fs::is_regular_file(src_f, ec)) {
                        fs::create_directories(dst_f.parent_path(), ec);
                        fs::copy_file(src_f, dst_f, fs::copy_options::overwrite_existing, ec);
                    }
                }
            }
        }

        // Move .git atomically into store
        fs::rename(base.repo_root / ".git", git_dir, ec);
        if (ec) {
            fs::remove_all(repo_store, ec);
            print_error(as_json, "failed moving .git (is another process holding it?): " + ec.message());
            return 1;
        }
        // Remove working tree files now that .git and dirty edits are secured in store
        for (const auto &it : fs::directory_iterator(base.repo_root, ec)) {
            remove_all_force(it.path(), ec);
        }

        StoreEntry e;
        e.kind = EntryKind::Repo;
        e.id = entry_id;
        e.name = repo_name;
        e.base_repo = to_generic_string(base.repo_root);
        e.store_dir_abs = to_generic_string(repo_store);
        e.store_dir_rel = to_generic_string(fs::relative(repo_store, base.cowgit_root, ec));
        e.mount_point_abs = to_generic_string(base.repo_root);
        e.mount_point_rel = to_generic_string(fs::relative(base.repo_root, base.cowgit_root, ec));
        e.git_dir_abs = to_generic_string(git_dir);
        e.cow_dir_abs = to_generic_string(cow_dir);
        e.snapshots_dir_abs = to_generic_string(snaps_dir);
        e.meta_dir_abs = to_generic_string(meta_dir);
        e.frontend = (frontend == "auto") ? default_platform_frontend() : frontend;

        write_entry_state(e);
        MountOptions mopts;
        mopts.frontend = frontend;
        if (!engine_mount(e, mopts, &err)) {
            // Transactional rollback: restore .git & checkout HEAD
            fs::rename(git_dir, base.repo_root / ".git", ec);
            run_process({"git", "checkout", "-f", "HEAD"}, base.repo_root);
            apply_cow_changes(base.repo_root, cow_dir, base.repo_root, false, nullptr);
            fs::remove_all(repo_store, ec);
            print_error(as_json, "mount failed (rolled back cleanly): " + err);
            return 1;
        }
        upsert_registry_entry(base.cowgit_root, e);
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
