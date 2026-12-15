/**
 * @file test_cowgit_submount_isolation.cpp
 *
 * Verifies that CowGit diff, conflict detection, apply, sandbox .git/info/exclude,
 * and promote isolate configured env submounts while keeping adjacent source edits visible.
 */

#include "cowgit/cowgit_diff.h"
#include "cowgit/cowgit_git.h"
#include "cowgit/cowgit_store.h"
#ifdef PLYFS_HAVE_SLAB_BACKEND
#include "unionfs/slab_backend.h"
#endif

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_failed = 0;

void check(bool cond, const std::string &msg) {
    if (cond) {
        std::cout << "[PASS] " << msg << "\n";
    } else {
        std::cerr << "[FAIL] " << msg << "\n";
        ++g_failed;
    }
}

void write_file(const fs::path &p, const std::string &data) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << data;
}

std::string read_file(const fs::path &p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(ifs)),
                       std::istreambuf_iterator<char>());
}

bool has_change(const std::vector<cowgit::CowChange> &changes,
                const std::string &path,
                cowgit::ChangeKind kind) {
    for (const auto &c : changes) {
        if (c.rel_path == path && c.kind == kind) return true;
    }
    return false;
}

void test_prefix_matching() {
    const std::vector<std::string> specs = {
        "node_modules=C:/env/js.plyenv",
        "packages\\web\\node_modules=C:/env/web.plyenv",
        "/node_modules/=C:/env/dup.plyenv",
    };
    const auto prefixes = cowgit::extract_submount_prefixes(specs);
    check(prefixes.size() == 2 &&
              prefixes[0] == "node_modules" &&
              prefixes[1] == "packages/web/node_modules",
          "extract_submount_prefixes normalizes and deduplicates");

    check(cowgit::is_under_submount_prefix("node_modules", prefixes),
          "exact submount root matches");
    check(cowgit::is_under_submount_prefix("node_modules/pkg/index.js", prefixes),
          "descendant under submount matches");
    check(cowgit::is_under_submount_prefix("packages/web/node_modules/a/b.js", prefixes),
          "nested submount descendant matches");
    check(!cowgit::is_under_submount_prefix("node_modules_notes.txt", prefixes),
          "sibling file sharing prefix characters is NOT excluded");
    check(!cowgit::is_under_submount_prefix("node_modules_backup/a.js", prefixes),
          "sibling directory sharing prefix characters is NOT excluded");
    check(!cowgit::is_under_submount_prefix("src/node_modules/a.js", prefixes),
          "different parent with same leaf name is NOT excluded");
    check(!cowgit::is_under_submount_prefix("packages/web/src/index.ts", prefixes),
          "source file next to nested submount is NOT excluded");
    check(!cowgit::is_under_submount_prefix("packages/api/node_modules/a.js", prefixes),
          "other workspace package node_modules is NOT excluded");
#ifdef _WIN32
    check(cowgit::is_under_submount_prefix("NODE_MODULES/Pkg/Index.js", prefixes),
          "Windows case-insensitive submount match");
#endif
}

void test_diff_conflict_and_apply(const fs::path &root) {
    const fs::path base = root / "base_repo";
    const fs::path store = root / "sb_store";
    const fs::path cow = store / "cow";
    const fs::path meta = store / "meta";
    std::error_code ec;
    fs::create_directories(base, ec);
    fs::create_directories(cow, ec);
    fs::create_directories(meta, ec);

    write_file(base / "src/app.js", "console.log('v1');\n");
    write_file(base / "old.txt", "remove me\n");
    write_file(base / "node_modules/existing.js", "base dep\n");

    cowgit::StoreEntry entry;
    entry.kind = cowgit::EntryKind::Sandbox;
    entry.id = "repo__sb-test";
    entry.name = "sb";
    entry.base_repo = cowgit::to_generic_string(base);
    entry.store_dir_abs = cowgit::to_generic_string(store);
    entry.cow_dir_abs = cowgit::to_generic_string(cow);
    entry.meta_dir_abs = cowgit::to_generic_string(meta);
    entry.env_submounts = {
        "node_modules=C:/env/js.plyenv",
        "packages/web/node_modules=C:/env/web.plyenv",
    };
    std::string err;
    check(cowgit::write_entry_state(entry, &err), "write state.json with env_submounts");

    // Populate cow/ with both submount mutations and adjacent source edits.
    write_file(cow / "node_modules/pkg/cache.js", "private cache\n");
    write_file(cow / "node_modules/existing.js.wh", "");
    write_file(cow / "packages/web/node_modules/dep.js", "private web dep\n");
    write_file(cow / "node_modules_notes.txt", "keep visible\n");
    write_file(cow / "src/app.js", "console.log('v2');\n");
    write_file(cow / "packages/web/src/index.ts", "export const ok = true;\n");
    write_file(cow / "old.txt.wh", "");

    // 1. scan_cow_changes with explicit excludes AND via state.json fallback (empty explicit list)
    for (int mode = 0; mode < 2; ++mode) {
        std::vector<cowgit::CowChange> changes;
        const std::vector<std::string> explicit_ex = (mode == 0) ? entry.env_submounts : std::vector<std::string>{};
        check(cowgit::scan_cow_changes(base, cow, &changes, &err, explicit_ex),
              mode == 0 ? "scan_cow_changes (explicit)" : "scan_cow_changes (state.json fallback)");
        check(changes.size() == 4 &&
                  has_change(changes, "node_modules_notes.txt", cowgit::ChangeKind::Added) &&
                  has_change(changes, "old.txt", cowgit::ChangeKind::Deleted) &&
                  has_change(changes, "packages/web/src/index.ts", cowgit::ChangeKind::Added) &&
                  has_change(changes, "src/app.js", cowgit::ChangeKind::Modified),
              mode == 0 ? "scan excludes submounts and keeps source edits (explicit)"
                        : "scan excludes submounts and keeps source edits (state.json fallback)");
    }

    // 2. format_cow_diff excludes submount content
    std::vector<cowgit::CowChange> diff_changes;
    std::string diff_text;
    check(cowgit::format_cow_diff(base, cow, false, &diff_changes, &diff_text, &err, entry.env_submounts),
          "format_cow_diff succeeds");
    check(diff_text.find("src/app.js") != std::string::npos &&
              diff_text.find("packages/web/src/index.ts") != std::string::npos &&
              diff_text.find("node_modules_notes.txt") != std::string::npos &&
              diff_text.find("node_modules/pkg/cache.js") == std::string::npos &&
              diff_text.find("node_modules/existing.js") == std::string::npos,
          "formatted diff shows source edits and omits submount edits");

    // 3. detect_apply_conflicts ignores base changes under submount but detects source conflicts
    const fs::path state_json = meta / "state.json";
    const auto future_time = fs::last_write_time(state_json, ec) + std::chrono::seconds(5);
    fs::last_write_time(base / "node_modules/existing.js", future_time, ec);
    std::vector<std::string> conflicts;
    check(cowgit::detect_apply_conflicts(base, cow, base, state_json, &conflicts, &err, entry.env_submounts) &&
              conflicts.empty(),
          "detect_apply_conflicts ignores base edits under excluded submount");
    fs::last_write_time(base / "src/app.js", future_time, ec);
    check(cowgit::detect_apply_conflicts(base, cow, base, state_json, &conflicts, &err, entry.env_submounts) &&
              conflicts.size() == 1 && conflicts[0] == "src/app.js",
          "detect_apply_conflicts still flags real source conflict");

    // 4. apply_cow_changes applies source edits only and leaves submount paths untouched in base
    std::vector<cowgit::CowChange> applied;
    check(cowgit::apply_cow_changes(base, cow, base, false, &applied, &err, entry.env_submounts),
          "apply_cow_changes succeeds");
    check(applied.size() == 4, "applied exactly 4 non-submount changes");
    check(read_file(base / "src/app.js") == "console.log('v2');\n", "source edit applied to base");
    check(read_file(base / "packages/web/src/index.ts") == "export const ok = true;\n",
          "adjacent file next to nested submount applied to base");
    check(read_file(base / "node_modules_notes.txt") == "keep visible\n",
          "sibling file sharing prefix chars applied to base");
    check(!fs::exists(base / "old.txt", ec), "non-submount deletion applied to base");
    check(!fs::exists(base / "node_modules/pkg/cache.js", ec),
          "submount added file did NOT leak to base");
    check(fs::exists(base / "node_modules/existing.js", ec) &&
              read_file(base / "node_modules/existing.js") == "base dep\n",
          "submount whiteout did NOT delete base file");
    check(!fs::exists(base / "packages/web/node_modules/dep.js", ec),
          "nested submount added file did NOT leak to base");
    check(fs::exists(cow / "node_modules/pkg/cache.js", ec),
          "submount edit remained private in cow/");
}

void test_git_exclude_and_promote(const fs::path &root) {
    const fs::path base_repo = root / "git_base";
    const fs::path sb_git = root / "sb_git";
    const fs::path sb_work = root / "sb_work";
    std::error_code ec;
    fs::create_directories(base_repo, ec);
    fs::create_directories(sb_work, ec);

    // Intentionally NO .gitignore in base_repo to prove sandbox exclude & promote guard work independently.
    write_file(base_repo / "src/app.js", "export const v = 1;\n");
    auto r1 = cowgit::run_process({"git", "init", "-q", "-b", "main"}, base_repo);
    auto r2 = cowgit::run_process({"git", "config", "user.name", "Test"}, base_repo);
    auto r3 = cowgit::run_process({"git", "config", "user.email", "test@example.invalid"}, base_repo);
    auto r4 = cowgit::run_process({"git", "add", "src/app.js"}, base_repo);
    auto r5 = cowgit::run_process({"git", "commit", "-qm", "init"}, base_repo);
    check(r1.exit_code == 0 && r2.exit_code == 0 && r3.exit_code == 0 &&
              r4.exit_code == 0 && r5.exit_code == 0,
          "initialized temporary base Git repository");

    cowgit::BaseRepoInfo info;
    std::string err;
    check(cowgit::detect_base_repo(base_repo, "", &info, &err), "detect_base_repo succeeds");
    const std::string base_exclude_before = read_file(info.common_git_dir / "info/exclude");

    check(cowgit::init_sandbox_git_dir(info, sb_git, {}, false, &err, false),
          "init_sandbox_git_dir succeeds");
    const std::vector<std::string> env_submounts = {
        "node_modules=C:/env/js.plyenv",
        "packages/web/node_modules=C:/env/web.plyenv",
    };
    cowgit::append_submounts_to_git_exclude(sb_git, env_submounts);

    check(read_file(info.common_git_dir / "info/exclude") == base_exclude_before,
          "base repo info/exclude remains untouched");

    // Materialize tracked file into sb_work and add both submount edits and source edit.
    auto co = cowgit::run_process({"git", "--git-dir", sb_git.string(), "--work-tree", sb_work.string(),
                                   "checkout", "-f", "HEAD"});
    check(co.exit_code == 0, "checked out sandbox worktree");
    write_file(sb_work / "src/app.js", "export const v = 2;\n");
    write_file(sb_work / "node_modules/pkg/priv.js", "private dep edit\n");
    write_file(sb_work / "packages/web/node_modules/priv2.js", "private web dep edit\n");

    auto st = cowgit::run_process({"git", "--git-dir", sb_git.string(), "--work-tree", sb_work.string(),
                                   "status", "--porcelain=v1"});
    check(st.exit_code == 0 &&
              st.stdout_str.find("src/app.js") != std::string::npos &&
              st.stdout_str.find("node_modules") == std::string::npos,
          "sandbox git status hides submount edits and shows source edit");

    // Commit via `git add -A` and promote cleanly.
    auto add_ok = cowgit::run_process({"git", "--git-dir", sb_git.string(), "--work-tree", sb_work.string(),
                                       "add", "-A"});
    auto cmt_ok = cowgit::run_process({"git", "--git-dir", sb_git.string(), "--work-tree", sb_work.string(),
                                       "commit", "-qm", "source change"});
    check(add_ok.exit_code == 0 && cmt_ok.exit_code == 0, "sandbox commit with add -A succeeded");

    check(cowgit::promote_sandbox_to_branch(base_repo, sb_git, "feat/clean", &err,
                                            env_submounts, info.head_commit),
          "promote_sandbox_to_branch succeeds for clean source commit");
    auto ls_clean = cowgit::run_process({"git", "-C", base_repo.string(), "ls-tree", "-r", "--name-only", "feat/clean"});
    check(ls_clean.exit_code == 0 &&
              ls_clean.stdout_str.find("src/app.js") != std::string::npos &&
              ls_clean.stdout_str.find("node_modules") == std::string::npos,
          "promoted branch contains source edit and zero submount files");

    // Force-stage a submount file and verify promote fails closed!
    auto fadd = cowgit::run_process({"git", "--git-dir", sb_git.string(), "--work-tree", sb_work.string(),
                                     "add", "-f", "node_modules/pkg/priv.js"});
    auto fcmt = cowgit::run_process({"git", "--git-dir", sb_git.string(), "--work-tree", sb_work.string(),
                                     "commit", "-qm", "forced submount leak"});
    check(fadd.exit_code == 0 && fcmt.exit_code == 0, "created forced submount commit for negative test");

    err.clear();
    const bool leak_promoted = cowgit::promote_sandbox_to_branch(
        base_repo, sb_git, "feat/leaked", &err, env_submounts, info.head_commit);
    check(!leak_promoted && err.find("node_modules/pkg/priv.js") != std::string::npos,
          "promote_sandbox_to_branch refuses commit touching env submount");
    auto has_leaked_branch = cowgit::run_process(
        {"git", "-C", base_repo.string(), "show-ref", "--verify", "--quiet", "refs/heads/feat/leaked"});
    check(has_leaked_branch.exit_code != 0, "refused promote did NOT create target branch");

    // Even if a subsequent commit deletes the leaked file, history still touches the submount -> must still refuse.
    auto rm_leak = cowgit::run_process({"git", "--git-dir", sb_git.string(), "--work-tree", sb_work.string(),
                                        "rm", "-qf", "node_modules/pkg/priv.js"});
    auto rm_cmt = cowgit::run_process({"git", "--git-dir", sb_git.string(), "--work-tree", sb_work.string(),
                                       "commit", "-qm", "remove leaked file"});
    check(rm_leak.exit_code == 0 && rm_cmt.exit_code == 0, "created follow-up removal commit");
    err.clear();
    const bool hist_promoted = cowgit::promote_sandbox_to_branch(
        base_repo, sb_git, "feat/hist-leaked", &err, env_submounts, info.head_commit);
    check(!hist_promoted && err.find("node_modules/pkg/priv.js") != std::string::npos,
          "promote_sandbox_to_branch still refuses historical submount leak in promoted range");
}

void test_env_submount_fast_reset(const fs::path &root) {
    const fs::path store = root / "reset_store";
    const fs::path cow = store / "cow";
    const fs::path meta = store / "meta";
    std::error_code ec;
    fs::create_directories(cow, ec);
    fs::create_directories(meta, ec);

    const std::vector<std::string> env_submounts = {
        "node_modules=C:/env/js.plyenv",
        "packages/web/node_modules=C:/env/web.plyenv",
    };

    write_file(cow / "src/app.js", "keep source edit\n");
    write_file(cow / "node_modules_notes.txt", "keep sibling\n");
    write_file(cow / "packages/web/src/index.ts", "keep nested source\n");
    write_file(cow / "node_modules/pkg/private.js", "drop me\n");
    write_file(cow / "node_modules.wh", "");
    write_file(cow / "packages/web/node_modules/dep.js", "drop later\n");

    std::string err;
    std::vector<std::string> targets;
    bool had_changes = false;

    // Unknown submount must fail closed.
    check(!cowgit::inspect_env_submount_upper(cow, env_submounts, "nonexistent", &targets, &had_changes, &err),
          "inspect_env_submount_upper rejects unknown mount prefix");

    // Reset only `node_modules` first: leaves `packages/web/node_modules` and all source files intact.
    check(cowgit::inspect_env_submount_upper(cow, env_submounts, "node_modules", &targets, &had_changes, &err) &&
              had_changes && targets.size() == 1 && targets[0] == "node_modules",
          "inspect_env_submount_upper detects private changes under node_modules");

    cowgit::SubmountResetResult res1;
    check(cowgit::detach_env_submount_upper(cow, env_submounts, "node_modules", &res1, &err) &&
              res1.had_changes && !res1.reclaim_dir.empty(),
          "detach_env_submount_upper detaches node_modules in O(1)");
    check(!fs::exists(cow / "node_modules", ec) && !fs::exists(cow / "node_modules.wh", ec),
          "cow/node_modules and its whiteout removed immediately on detach");
    check(fs::exists(res1.reclaim_dir, ec), "detached entries staged in .reclaim dir before physical delete");
    check(read_file(cow / "src/app.js") == "keep source edit\n" &&
              read_file(cow / "node_modules_notes.txt") == "keep sibling\n" &&
              read_file(cow / "packages/web/src/index.ts") == "keep nested source\n" &&
              read_file(cow / "packages/web/node_modules/dep.js") == "drop later\n",
          "single-submount detach preserves unrelated source edits and other submounts");

    double reclaim_ms = -1.0;
    check(cowgit::reclaim_detached_submount(res1.reclaim_dir, &reclaim_ms, &err) &&
              reclaim_ms >= 0.0 && !fs::exists(res1.reclaim_dir, ec),
          "reclaim_detached_submount physically removes staging dir");

    // Re-checking `node_modules` now reports clean no-op.
    check(cowgit::inspect_env_submount_upper(cow, env_submounts, "node_modules", &targets, &had_changes, &err) &&
              !had_changes,
          "node_modules reports clean after reset");

    // Reset all configured submounts (empty mount_prefix) clears remaining `packages/web/node_modules`.
    cowgit::SubmountResetResult res2;
    check(cowgit::detach_env_submount_upper(cow, env_submounts, "", &res2, &err) &&
              res2.had_changes && res2.reset_prefixes.size() == 2,
          "detach all submounts clears remaining packages/web/node_modules");
    check(!fs::exists(cow / "packages/web/node_modules", ec),
          "nested submount upper removed");
    check(read_file(cow / "src/app.js") == "keep source edit\n" &&
              read_file(cow / "packages/web/src/index.ts") == "keep nested source\n",
          "all-submount reset still preserves source files next to nested submount");
    check(cowgit::reclaim_detached_submount(res2.reclaim_dir, &reclaim_ms, &err) &&
              !fs::exists(store / ".reclaim", ec),
          "reclaim removes empty .reclaim parent directory");
}

void test_env_tool_discovery(const fs::path &root) {
    // 1. Standard install layout: <prefix>/bin/ -> <prefix>/share/plyfs/tools/plyfs-env.py
    const fs::path install_prefix = root / "layout_install";
    const fs::path install_bin = install_prefix / "bin";
    const fs::path install_script = install_prefix / "share/plyfs/tools/plyfs-env.py";
    std::error_code ec;
    fs::create_directories(install_bin, ec);
    write_file(install_script, "#!/usr/bin/env python3\n");
    check(cowgit::to_generic_string(cowgit::resolve_env_tool_script(install_bin)) ==
              cowgit::to_generic_string(cowgit::normalize_abs_path(install_script)),
          "resolve_env_tool_script finds ../share/plyfs/tools/plyfs-env.py");

    // 2. Side-by-side portable layout: <dir>/tools/plyfs-env.py
    const fs::path portable_dir = root / "layout_portable";
    const fs::path portable_script = portable_dir / "tools/plyfs-env.py";
    write_file(portable_script, "#!/usr/bin/env python3\n");
    check(cowgit::to_generic_string(cowgit::resolve_env_tool_script(portable_dir)) ==
              cowgit::to_generic_string(cowgit::normalize_abs_path(portable_script)),
          "resolve_env_tool_script finds ./tools/plyfs-env.py");

    // 3. In-tree single-config build dir: <repo>/build/ -> <repo>/tools/plyfs-env.py
    const fs::path build_repo = root / "layout_build";
    const fs::path build_dir = build_repo / "build";
    const fs::path build_script = build_repo / "tools/plyfs-env.py";
    fs::create_directories(build_dir, ec);
    write_file(build_script, "#!/usr/bin/env python3\n");
    check(cowgit::to_generic_string(cowgit::resolve_env_tool_script(build_dir)) ==
              cowgit::to_generic_string(cowgit::normalize_abs_path(build_script)),
          "resolve_env_tool_script finds ../tools/plyfs-env.py");

    // 4. Explicit override beats layout search
    const fs::path custom_script = root / "custom_env.py";
    write_file(custom_script, "#!/usr/bin/env python3\n");
    check(cowgit::to_generic_string(cowgit::resolve_env_tool_script(install_bin, custom_script.string())) ==
              cowgit::to_generic_string(cowgit::normalize_abs_path(custom_script)),
          "resolve_env_tool_script honors explicit override path");

    // 5. Missing script returns empty path
    const fs::path empty_dir = root / "layout_empty/bin";
    fs::create_directories(empty_dir, ec);
    check(cowgit::resolve_env_tool_script(empty_dir).empty(),
          "resolve_env_tool_script returns empty when script is absent");
}

void test_concurrent_registry_updates(const fs::path &root) {
    const fs::path cg_root = root / "concurrent_store/.cowgit";
    std::string err;
    check(cowgit::ensure_cowgit_root(cg_root, false, &err), "ensure_cowgit_root for concurrency test");

    constexpr int kThreads = 8;
    constexpr int kPerThread = 4;
    std::atomic<int> failures{0};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            for (int k = 0; k < kPerThread; ++k) {
                cowgit::StoreEntry e;
                e.kind = cowgit::EntryKind::Sandbox;
                e.id = "sb-t" + std::to_string(t) + "-k" + std::to_string(k);
                e.name = e.id;
                e.base_repo = cowgit::to_generic_string(root / "repo");
                e.mount_point_abs = cowgit::to_generic_string(cg_root / "sandboxes" / e.id / "view");
                std::string local_err;
                if (!cowgit::upsert_registry_entry(cg_root, e, &local_err)) {
                    failures.fetch_add(1);
                }
            }
        });
    }
    for (auto &w : workers) w.join();
    check(failures.load() == 0, "concurrent upsert_registry_entry had zero failures");

    std::vector<cowgit::StoreEntry> entries;
    check(cowgit::load_registry(cg_root, &entries) && entries.size() == static_cast<std::size_t>(kThreads * kPerThread),
          "concurrent upsert_registry_entry preserved all 32 entries with zero lost updates");

    // Concurrently remove even-numbered entries while reading
    workers.clear();
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            for (int k = 0; k < kPerThread; k += 2) {
                const std::string id = "sb-t" + std::to_string(t) + "-k" + std::to_string(k);
                std::string local_err;
                if (!cowgit::remove_registry_entry(cg_root, id, &local_err)) {
                    failures.fetch_add(1);
                }
            }
            std::vector<cowgit::StoreEntry> snap;
            if (!cowgit::load_registry(cg_root, &snap)) {
                failures.fetch_add(1);
            }
        });
    }
    for (auto &w : workers) w.join();
    check(failures.load() == 0, "concurrent remove_registry_entry + load_registry had zero failures");

    entries.clear();
    check(cowgit::load_registry(cg_root, &entries) && entries.size() == static_cast<std::size_t>(kThreads * (kPerThread / 2)),
          "concurrent remove_registry_entry left exact 16 surviving entries");
    std::set<std::string> ids;
    for (const auto &e : entries) ids.insert(e.id);
    bool all_odd_present = (ids.size() == static_cast<std::size_t>(kThreads * (kPerThread / 2)));
    for (int t = 0; t < kThreads; ++t) {
        for (int k = 1; k < kPerThread; k += 2) {
            if (ids.find("sb-t" + std::to_string(t) + "-k" + std::to_string(k)) == ids.end()) {
                all_odd_present = false;
            }
        }
    }
    check(all_odd_present, "exact odd-indexed entries survived concurrent deletes");
}

void test_offline_salvage(const fs::path &root) {
    const fs::path base = root / "salv_base";
    const fs::path ntfs_cow = root / "salv_ntfs_cow";
    const fs::path ntfs_out = root / "salv_ntfs_out";
    std::error_code ec;
    fs::create_directories(base, ec);
    fs::create_directories(ntfs_cow, ec);

    write_file(base / "src/a.txt", "base-a\n");
    write_file(base / "src/del.txt", "to-delete\n");
    write_file(ntfs_cow / "src/a.txt", "edited-a\n");
    write_file(ntfs_cow / "src/new.txt", "brand-new\n");
    write_file(ntfs_cow / "src/.wh.del.txt", "");

    cowgit::SalvageResult nres;
    std::string err;
    check(cowgit::salvage_cow_changes(base, ntfs_cow, ntfs_out, {}, false, &nres, &err),
          "offline salvage of loose NTFS upper succeeds: " + err);
    check(nres.backend_kind == "ntfs" && nres.files_exported == 2 && nres.deletions_recorded == 1,
          "NTFS salvage exported 2 files and recorded 1 deletion");
    check(read_file(ntfs_out / "src/a.txt") == "edited-a\n" &&
              read_file(ntfs_out / "src/new.txt") == "brand-new\n",
          "NTFS salvage preserved exact file contents");
    check(read_file(nres.manifest_file).find("D  src/del.txt") != std::string::npos,
          "NTFS salvage manifest records deleted path");

#ifdef PLYFS_HAVE_SLAB_BACKEND
    const fs::path slab_cow = root / "salv_slab_cow";
    const fs::path slab_out = root / "salv_slab_out";
    fs::create_directories(slab_cow, ec);
    {
        auto slab = plyfs::make_slab_backend(slab_cow.wstring());
        check(slab != nullptr, "create SlabBackend for salvage test");
        if (slab) {
            slab->mkdir(L"src");
            FileHandle fh = nullptr;
            if (slab->create(L"src\\a.txt", 0x80, &fh) == 0) {
                const std::string data = "slab-edited-a\n";
                size_t wr = 0;
                slab->write(fh, data.data(), data.size(), 0, &wr);
                slab->close(fh);
            }
            if (slab->create(L"src\\new.txt", 0x80, &fh) == 0) {
                const std::string data = "slab-new\n";
                size_t wr = 0;
                slab->write(fh, data.data(), data.size(), 0, &wr);
                slab->close(fh);
            }
            if (slab->create(L"src\\.wh.del.txt", 0x80, &fh) == 0) {
                slab->close(fh);
            }
            plyfs::slab_backend_sync(slab.get());
        }
    }
    // Simulate crash corruption by appending garbage bytes to the WAL tail
    {
        std::ofstream ofs(slab_cow / "upper.slab", std::ios::binary | std::ios::app);
        const char junk[29] = "CORRUPT_TAIL_SIMULATION_1234";
        ofs.write(junk, sizeof(junk));
    }

    cowgit::SalvageResult sres;
    err.clear();
    check(cowgit::salvage_cow_changes({}, slab_cow / "upper.slab", slab_out, {}, false, &sres, &err),
          "driver-free raw upper.slab salvage survives corrupt tail: " + err);
    check(sres.backend_kind == "slab" && sres.files_exported == 2 && sres.deletions_recorded == 1,
          "raw slab salvage exported 2 files and recorded 1 deletion without base_dir");
    check(read_file(slab_out / "src/a.txt") == "slab-edited-a\n" &&
              read_file(slab_out / "src/new.txt") == "slab-new\n",
          "raw slab salvage recovered exact bytes past corrupt tail");
    check(read_file(sres.manifest_file).find("D  src/del.txt") != std::string::npos,
          "raw slab salvage manifest records whiteout deletion");

    // Verify prune_upper_paths removes only specified tracked shadows & whiteouts,
    // leaving untracked files untouched in both SlabUpper and loose NTFS upper.
    std::size_t pruned_n = 0;
    err.clear();
    check(cowgit::prune_upper_paths(slab_cow, {"src/a.txt", "src/del.txt"}, &pruned_n, &err) && pruned_n >= 2,
          "prune_upper_paths removed tracked shadow & whiteout from SlabUpper: " + err);
    cowgit::SalvageResult after_prune;
    check(cowgit::salvage_cow_changes({}, slab_cow, {}, {}, false, &after_prune, &err),
          "salvage after prune succeeds");
    check(after_prune.changes.size() == 1 && after_prune.changes[0].rel_path == "src/new.txt",
          "prune_upper_paths preserved untracked src/new.txt in SlabUpper");
#endif

    std::size_t ntfs_pruned = 0;
    err.clear();
    check(cowgit::prune_upper_paths(ntfs_cow, {"src/a.txt", "src/del.txt"}, &ntfs_pruned, &err) && ntfs_pruned >= 2,
          "prune_upper_paths removed tracked shadow & whiteout from NTFS upper: " + err);
    check(!fs::exists(ntfs_cow / "src/a.txt", ec) &&
              !fs::exists(ntfs_cow / "src/.wh.del.txt", ec) &&
              fs::exists(ntfs_cow / "src/new.txt", ec),
          "prune_upper_paths preserved untracked src/new.txt in NTFS upper");
}

} // namespace

int main() {
    const fs::path root = fs::temp_directory_path() /
                          ("plyfs-cowgit-submount-test-" + cowgit::generate_short_id("submount-test"));
    std::error_code ec;
    cowgit::remove_all_force(root, ec);
    fs::create_directories(root, ec);

    test_prefix_matching();
    test_diff_conflict_and_apply(root);
    test_git_exclude_and_promote(root);
    test_env_submount_fast_reset(root);
    test_env_tool_discovery(root);
    test_concurrent_registry_updates(root);
    test_offline_salvage(root);

    cowgit::remove_all_force(root, ec);
    if (g_failed != 0) {
        std::cerr << g_failed << " test(s) failed.\n";
        return 1;
    }
    std::cout << "All cowgit submount isolation tests passed.\n";
    return 0;
}
