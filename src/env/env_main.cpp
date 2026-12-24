#include "env_common.h"
#include "env_container.h"
#include "env_dedup.h"
#include "env_devdrive.h"
#include "env_idx02.h"
#include "env_npm_proxy.h"
#include "env_park.h"
#include "env_profiles.h"
#include "env_rpc.h"
#include "env_store.h"
#include "env_fingerprint.h"
#include "env_cas.h"
#include "env_memo.h"

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

namespace {
using namespace plyfs_env;

void print_usage() {
    std::cout
        << "usage: plyfs-env <command> [options]\n"
        << "\nCommands:\n"
        << "  capture <source>     Capture environment directory into single image\n"
        << "  seal <source>        Seal directory into content-addressed snapshots\n"
        << "  snapshots            List sealed snapshots\n"
        << "  prune                Prune snapshots and orphan segments\n"
        << "  list                 List captured environments\n"
        << "  stats                Show captured environment store statistics\n"
        << "  gc                   Garbage-collect orphaned or all captured images\n"
        << "  index build|lookup   Build or query PLYIDX02 binary directory index\n"
        << "  profile [repo]       Detect/apply 4+1 ecosystem profiles\n"
        << "  status [path]        Show repo/store/overlay status\n"
        << "  snapshot <action>    Manage live overlay snapshots via control-sock\n"
        << "  park <source>        Archive idle environment directory\n"
        << "  wake <arc> <dest>    Restore parked archive (full or single --file)\n"
        << "  dedup <target>       Block-level CoW dedup (FIDEDUPERANGE / ReFS)\n"
        << "  npm-proxy            Run root-path HTTP/1.1 npm CAS registry proxy\n"
        << "  npm-ci [cmd...]      Run npm command through local CAS proxy\n"
        << "  park-scan <root>     Scan and optionally auto-park idle env directories\n"
        << "  prune-inc <target>   Prune stale Rust incremental/ sessions (keeps newest N)\n"
        << "  container unpack|repack|verify-preflate  Bit-exact ZIP/JAR/APK tools\n"
        << "  devdrive status|plan Detect filesystem and plan PlyDevDrive tiers\n"
        << "  fingerprint [path]   Static host envelope & clone fallback chain probe\n"
        << "  cas gc|evict         Content-addressed store GC and LRU budget eviction\n"
        << "  memo [opts] -- cmd   Opt-in command memoization backed by plyfs-cas\n";
}

std::string need_arg(const std::vector<std::string> &args, size_t &i, const std::string &flag) {
    if (i + 1 >= args.size()) throw EnvError("missing value for " + flag, 2);
    return args[++i];
}

int dispatch(const std::vector<std::string> &args) {
    if (args.empty() || args[0] == "-h" || args[0] == "--help") {
        print_usage();
        return 0;
    }
    const std::string &cmd = args[0];
    fs::path store = default_store_root();

    if (cmd == "capture") {
        CaptureOptions opts;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "-t" || a == "--format") opts.format = need_arg(args, i, a);
            else if (a == "--lockfile") opts.lockfile = need_arg(args, i, a);
            else if (a == "--name") opts.name = need_arg(args, i, a);
            else if (a == "--mount") opts.mount = need_arg(args, i, a);
            else if (a == "--bind") opts.bind_repo = need_arg(args, i, a);
            else if (a == "--force") opts.force = true;
            else if (a == "--no-inspect") opts.no_inspect = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else pos.push_back(a);
        }
        if (pos.empty()) throw EnvError("capture requires <source>", 2);
        opts.source = path_from_utf8(pos[0]);
        return cmd_capture(opts, store);
    }

    if (cmd == "seal") {
        SealOptions opts;
        bool as_json = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--bind") opts.bind_repo = need_arg(args, i, a);
            else if (a == "--mount") opts.mount = need_arg(args, i, a);
            else if (a == "--name") opts.name = need_arg(args, i, a);
            else if (a == "--json") as_json = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else pos.push_back(a);
        }
        if (pos.empty()) throw EnvError("seal requires <source>", 2);
        opts.source = path_from_utf8(pos[0]);
        Json r = seal_snapshot(opts, store);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "Sealed snapshot " << r.get("key")->as_string()
                      << " -> " << r.get("manifest")->as_string()
                      << " (" << r.get("files")->as_int() << " files, "
                      << r.get("segments")->as_int() << " segments)\n";
        }
        return 0;
    }

    if (cmd == "snapshots") {
        bool as_json = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--json") as_json = true;
            else throw EnvError("unknown flag: " + args[i], 2);
        }
        Json r = list_snapshots(store);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "Snapshots in " << path_utf8(store) << ": "
                      << r.get("snapshots")->as_array().size() << " ("
                      << r.get("segments")->as_int() << " segments, "
                      << human_bytes(static_cast<uint64_t>(r.get("image_bytes")->as_int())) << ")\n";
        }
        return 0;
    }

    if (cmd == "prune") {
        std::vector<std::string> drops;
        bool dry_run = false, as_json = false;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--drop") drops.push_back(need_arg(args, i, a));
            else if (a == "--dry-run") dry_run = true;
            else if (a == "--json") as_json = true;
            else throw EnvError("unknown flag: " + a, 2);
        }
        Json r = prune_snapshots(store, drops, dry_run);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "Prune complete: kept " << r.get("kept_snapshots")->as_int()
                      << " snapshot(s), removed " << r.get("removed_segments")->as_array().size()
                      << " segment(s), reclaimed "
                      << human_bytes(static_cast<uint64_t>(r.get("reclaimed_bytes")->as_int())) << "\n";
        }
        return 0;
    }

    if (cmd == "list") {
        bool as_json = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--json") as_json = true;
            else throw EnvError("unknown flag: " + args[i], 2);
        }
        Json r = list_envs(store);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            const auto &envs = r.get("envs")->as_array();
            if (envs.empty()) {
                std::cout << "No captured environments in " << path_utf8(store) << "\n";
            } else {
                char buf[256];
                std::snprintf(buf, sizeof(buf), "%-16s %-16s %-12s %7s %9s %8s %6s\n",
                              "KEY", "NAME", "FORMAT", "FILES", "ORIG MiB", "IMG MiB", "RATIO");
                std::cout << buf;
                for (const auto &e : envs) {
                    double orig = e.get("source_bytes") ? e.get("source_bytes")->as_double() / (1024.0 * 1024.0) : 0.0;
                    double img = e.get("image_bytes") ? e.get("image_bytes")->as_double() / (1024.0 * 1024.0) : 0.0;
                    double rat = e.get("ratio") ? e.get("ratio")->as_double() * 100.0 : 0.0;
                    std::snprintf(buf, sizeof(buf), "%-16s %-16s %-12s %7lld %9.2f %8.2f %5.1f%%\n",
                                  e.get("key") ? e.get("key")->as_string().c_str() : "",
                                  e.get("name") ? e.get("name")->as_string().c_str() : "",
                                  e.get("format") ? e.get("format")->as_string().c_str() : "",
                                  static_cast<long long>(e.get("files") ? e.get("files")->as_int() : 0),
                                  orig, img, rat);
                    std::cout << buf;
                }
            }
        }
        return 0;
    }

    if (cmd == "stats") {
        bool as_json = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--json") as_json = true;
            else throw EnvError("unknown flag: " + args[i], 2);
        }
        Json r = stats_envs(store);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "Store: " << path_utf8(store) << "\n"
                      << "Envs : " << r.get("env_count")->as_int()
                      << " (" << r.get("total_files_collapsed")->as_int() << " files)\n"
                      << "Saved: " << human_bytes(static_cast<uint64_t>(r.get("saved_bytes")->as_int())) << "\n";
        }
        return 0;
    }

    if (cmd == "gc") {
        bool all = false, dry_run = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--all") all = true;
            else if (args[i] == "--dry-run") dry_run = true;
            else throw EnvError("unknown flag: " + args[i], 2);
        }
        return cmd_gc(store, all, dry_run);
    }

    if (cmd == "index") {
        if (args.size() < 2) throw EnvError("index requires subcommand: build | lookup", 2);
        const std::string &sub = args[1];
        if (sub == "build") {
            std::string out_override;
            bool no_hash = false, as_json = false;
            std::vector<std::string> pos;
            for (size_t i = 2; i < args.size(); ++i) {
                const auto &a = args[i];
                if (a == "--out") out_override = need_arg(args, i, a);
                else if (a == "--no-hash") no_hash = true;
                else if (a == "--json") as_json = true;
                else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
                else pos.push_back(a);
            }
            if (pos.empty()) throw EnvError("index build requires <source>", 2);
            fs::path src = path_from_utf8(pos[0]);
            fs::path out_dir = out_override.empty()
                                   ? (store / "idx02" / src.filename())
                                   : path_from_utf8(out_override);
            Json r = build_plyidx02(src, out_dir, !no_hash);
            if (as_json) {
                std::cout << r.dump(2) << "\n";
            } else {
                std::cout << "Built PLYIDX02 gen-" << r.get("generation")->as_int()
                          << " -> " << r.get("index_path")->as_string()
                          << " (" << r.get("entries")->as_int() << " entries, crc32="
                          << r.get("crc32")->as_string() << ")\n";
            }
            return 0;
        }
        if (sub == "lookup") {
            bool as_json = false;
            std::vector<std::string> pos;
            for (size_t i = 2; i < args.size(); ++i) {
                if (args[i] == "--json") as_json = true;
                else if (starts_with(args[i], "-")) throw EnvError("unknown flag: " + args[i], 2);
                else pos.push_back(args[i]);
            }
            if (pos.size() < 2) throw EnvError("index lookup requires <index_path> <rel_path>", 2);
            Json r = lookup_plyidx02(path_from_utf8(pos[0]), pos[1]);
            bool found = r.get("found")->as_bool();
            if (as_json) {
                std::cout << r.dump(2) << "\n";
            } else if (found) {
                const auto *ent = r.get("entry");
                std::cout << ent->get("kind")->as_string() << " " << ent->get("path")->as_string()
                          << " (" << ent->get("size")->as_int() << " B)\n";
            } else {
                std::cout << "NOT FOUND: " << pos[1] << "\n";
            }
            return found ? 0 : 1;
        }
        throw EnvError("unknown index subcommand: " + sub, 2);
    }

    if (cmd == "profile") {
        bool apply = false, as_json = false;
        std::string repo = ".";
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--apply") apply = true;
            else if (args[i] == "--json") as_json = true;
            else if (starts_with(args[i], "-")) throw EnvError("unknown flag: " + args[i], 2);
            else repo = args[i];
        }
        fs::path repo_p = path_from_utf8(repo);
        Json prof = detect_ecosystem_profile(repo_p);
        if (apply) {
            fs::path toml_p = apply_profile_to_cowgit_toml(repo_p, prof);
            prof.set("applied_to", path_utf8(toml_p));
        }
        if (as_json) {
            std::cout << prof.dump(2) << "\n";
        } else {
            std::cout << "Archetype: " << prof.get("archetype")->as_string() << "\n";
            for (const auto &p : prof.get("profiles")->as_array()) {
                std::cout << "  - " << p.get("id")->as_string() << " (" << p.get("mode")->as_string()
                          << "): " << p.get("guidance")->as_string() << "\n";
            }
            if (apply) std::cout << "Applied to: " << prof.get("applied_to")->as_string() << "\n";
        }
        return 0;
    }

    if (cmd == "status") {
        std::string target = ".";
        bool with_du = false, as_json = false;
        std::string sock;
        int limit = 256;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--du") with_du = true;
            else if (a == "--sock") sock = need_arg(args, i, a);
            else if (a == "--limit") limit = std::stoi(need_arg(args, i, a));
            else if (a == "--json") as_json = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else target = a;
        }
        Json r = compute_status(path_from_utf8(target), store, with_du, sock, limit);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "Path     : " << r.get("path")->as_string() << "\n"
                      << "Archetype: " << r.get("profile")->get("archetype")->as_string() << "\n"
                      << "Store    : " << r.get("store")->as_string()
                      << " (" << r.get("store_envs")->as_int() << " envs)\n";
        }
        return 0;
    }

    if (cmd == "snapshot") {
        std::string sock;
        bool as_json = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--sock") sock = need_arg(args, i, a);
            else if (a == "--json") as_json = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else pos.push_back(a);
        }
        if (pos.empty()) throw EnvError("snapshot requires <action> [name]", 2);
        std::string action = pos[0];
        std::string name = pos.size() >= 2 ? pos[1] : "";
        Json r = handle_snapshot_cmd(sock, action, name);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else if (action == "list") {
            for (const auto &s : r.get("snapshots")->as_array()) {
                std::cout << s.as_string() << "\n";
            }
        } else {
            std::cout << "snapshot " << action << " " << name << ": ok\n";
        }
        return 0;
    }

    if (cmd == "park") {
        ParkOptions opts;
        bool as_json = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--out") opts.out_override = path_from_utf8(need_arg(args, i, a));
            else if (a == "--keep-source") opts.keep_source = true;
            else if (a == "--tar") opts.force_tar = true;
            else if (a == "--level") opts.zstd_level = std::stoi(need_arg(args, i, a));
            else if (a == "--min-idle-sec") opts.min_idle_sec = std::stod(need_arg(args, i, a));
            else if (a == "--force") opts.force = true;
            else if (a == "--prune-inc") opts.prune_inc = true;
            else if (a == "--keep-inc") opts.keep_inc = std::stoi(need_arg(args, i, a));
            else if (a == "--json") as_json = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else pos.push_back(a);
        }
        if (pos.empty()) throw EnvError("park requires <source>", 2);
        Json r = park_directory(path_from_utf8(pos[0]), opts, store);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "Parked " << r.get("source")->as_string() << " -> "
                      << r.get("archive")->as_string() << " (" << r.get("format")->as_string();
            if (r.has("compression_level")) {
                std::cout << " L" << r.get("compression_level")->as_int();
            }
            std::cout << ")\n";
        }
        return 0;
    }

    if (cmd == "wake") {
        std::string single_file;
        bool as_json = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--file") single_file = need_arg(args, i, a);
            else if (a == "--json") as_json = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else pos.push_back(a);
        }
        if (pos.size() < 2) throw EnvError("wake requires <archive> <dest>", 2);
        Json r = wake_archive(path_from_utf8(pos[0]), path_from_utf8(pos[1]), single_file);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "Woke " << r.get("archive")->as_string() << " -> "
                      << r.get("dest")->as_string() << "\n";
        }
        return 0;
    }

    if (cmd == "dedup") {
        DedupOptions opts;
        bool as_json = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--cooldown") opts.cooldown_sec = std::stod(need_arg(args, i, a));
            else if (a == "--min-size") opts.min_size = std::stoull(need_arg(args, i, a));
            else if (a == "--dry-run") opts.dry_run = true;
            else if (a == "--json") as_json = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else pos.push_back(a);
        }
        if (pos.empty()) throw EnvError("dedup requires <target>", 2);
        opts.target = path_from_utf8(pos[0]);
        Json r = dedup_directory(opts);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "Dedup " << r.get("root")->as_string() << ": "
                      << r.get("deduped_files")->as_int() << " files, saved "
                      << human_bytes(static_cast<uint64_t>(r.get("saved_bytes")->as_int())) << "\n";
        }
        return 0;
    }

    if (cmd == "npm-proxy") {
        std::string upstream = "https://registry.npmjs.org";
        std::string host = "127.0.0.1";
        int port = 0;
        fs::path cache_dir = store / "npm-cas";
        bool once_health = false, as_json = false;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--upstream") upstream = need_arg(args, i, a);
            else if (a == "--host") host = need_arg(args, i, a);
            else if (a == "--port") port = std::stoi(need_arg(args, i, a));
            else if (a == "--cache-dir") cache_dir = path_from_utf8(need_arg(args, i, a));
            else if (a == "--once-health") once_health = true;
            else if (a == "--json") as_json = true;
            else throw EnvError("unknown flag: " + a, 2);
        }
        return cmd_npm_proxy(upstream, host, port, cache_dir, once_health, as_json);
    }

    if (cmd == "npm-ci") {
        std::string upstream = "https://registry.npmjs.org";
        fs::path cache_dir = store / "npm-cas";
        std::optional<fs::path> cwd;
        std::vector<std::string> child_cmd;
        bool in_remainder = false;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (in_remainder) {
                child_cmd.push_back(a);
                continue;
            }
            if (a == "--") {
                in_remainder = true;
            } else if (a == "--upstream") {
                upstream = need_arg(args, i, a);
            } else if (a == "--cache-dir") {
                cache_dir = path_from_utf8(need_arg(args, i, a));
            } else if (a == "--cwd") {
                cwd = path_from_utf8(need_arg(args, i, a));
            } else {
                in_remainder = true;
                child_cmd.push_back(a);
            }
        }
        return cmd_npm_ci(upstream, cache_dir, cwd, child_cmd);
    }

    if (cmd == "park-scan") {
        ParkScanOptions opts;
        bool as_json = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--idle-days") opts.idle_days = std::stod(need_arg(args, i, a));
            else if (a == "--max-depth") opts.max_depth = std::stoi(need_arg(args, i, a));
            else if (a == "--name") opts.names.insert(need_arg(args, i, a));
            else if (a == "--all-dirs") opts.all_dirs = true;
            else if (a == "--dry-run") opts.dry_run = true;
            else if (a == "--apply") opts.apply = true;
            else if (a == "--tar") opts.force_tar = true;
            else if (a == "--keep-source") opts.keep_source = true;
            else if (a == "--level") opts.zstd_level = std::stoi(need_arg(args, i, a));
            else if (a == "--min-idle-sec") opts.min_idle_sec = std::stod(need_arg(args, i, a));
            else if (a == "--force") opts.force = true;
            else if (a == "--prune-inc") opts.prune_inc = true;
            else if (a == "--keep-inc") opts.keep_inc = std::stoi(need_arg(args, i, a));
            else if (a == "--json") as_json = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else pos.push_back(a);
        }
        if (pos.empty()) throw EnvError("park-scan requires <root>", 2);
        opts.root = path_from_utf8(pos[0]);
        Json r = park_scan(opts, store);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << "park-scan " << r.get("root")->as_string() << ": "
                      << r.get("candidates_count")->as_int() << " candidate(s), "
                      << r.get("parked_count")->as_int() << " parked, reclaimed "
                      << r.get("reclaimed_human")->as_string() << "\n";
        }
        return 0;
    }


    if (cmd == "prune-inc") {
        PruneIncOptions opts;
        bool as_json = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            const auto &a = args[i];
            if (a == "--keep") opts.keep = std::stoi(need_arg(args, i, a));
            else if (a == "--apply") opts.apply = true;
            else if (a == "--dry-run") opts.dry_run = true;
            else if (a == "--min-idle-sec") opts.min_idle_sec = std::stod(need_arg(args, i, a));
            else if (a == "--force") opts.force = true;
            else if (a == "--json") as_json = true;
            else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
            else pos.push_back(a);
        }
        if (pos.empty()) throw EnvError("prune-inc requires <target>", 2);
        opts.target = path_from_utf8(pos[0]);
        Json r = prune_incremental_cache(opts);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else if (r.get("skipped_active") && r.get("skipped_active")->as_bool()) {
            std::cout << "Skipped active target " << r.get("target")->as_string()
                      << ": " << r.get("active_reason")->as_string() << "\n";
        } else {
            std::cout << "prune-inc " << r.get("target")->as_string()
                      << (r.get("dry_run")->as_bool() ? " (dry-run): " : ": ")
                      << r.get("stale_dirs")->as_int() << " stale ("
                      << r.get("removed_dirs")->as_int() << " removed), kept "
                      << r.get("kept_dirs")->as_int() << ", "
                      << (r.get("dry_run")->as_bool() ? "reclaimable " : "reclaimed ")
                      << r.get("reclaimed_human")->as_string() << "\n";
        }
        return 0;
    }

    if (cmd == "container") {
        if (args.size() < 2) throw EnvError("container requires subcommand: unpack | repack | verify-preflate", 2);
        const std::string &sub = args[1];
        if (sub == "unpack") {
            std::string codec = "store";
            bool as_json = false;
            std::vector<std::string> pos;
            for (size_t i = 2; i < args.size(); ++i) {
                const auto &a = args[i];
                if (a == "--codec") codec = need_arg(args, i, a);
                else if (a == "--json") as_json = true;
                else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
                else pos.push_back(a);
            }
            if (pos.size() < 2) throw EnvError("container unpack requires <archive> <out>", 2);
            Json r = container_unpack(path_from_utf8(pos[0]), path_from_utf8(pos[1]), codec);
            if (as_json) std::cout << r.dump(2) << "\n";
            else std::cout << "Unpacked " << r.get("entries")->as_int() << " entries to " << r.get("out_dir")->as_string() << "\n";
            return 0;
        }
        if (sub == "repack") {
            bool as_json = false;
            std::vector<std::string> pos;
            for (size_t i = 2; i < args.size(); ++i) {
                if (args[i] == "--json") as_json = true;
                else if (starts_with(args[i], "-")) throw EnvError("unknown flag: " + args[i], 2);
                else pos.push_back(args[i]);
            }
            if (pos.size() < 2) throw EnvError("container repack requires <unpacked_dir> <out>", 2);
            Json r = container_repack(path_from_utf8(pos[0]), path_from_utf8(pos[1]));
            if (as_json) std::cout << r.dump(2) << "\n";
            else std::cout << "Repacked " << r.get("out_archive")->as_string()
                           << " bit_exact=" << (r.get("bit_exact")->as_bool() ? "true" : "false") << "\n";
            return r.get("bit_exact")->as_bool() ? 0 : 1;
        }
        if (sub == "verify-preflate") {
            int level = 9;
            bool as_json = false;
            std::vector<std::string> pos;
            for (size_t i = 2; i < args.size(); ++i) {
                const auto &a = args[i];
                if (a == "-c" || a == "--level") level = std::stoi(need_arg(args, i, a));
                else if (a == "--json") as_json = true;
                else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
                else pos.push_back(a);
            }
            if (pos.empty()) throw EnvError("container verify-preflate requires <target>", 2);
            Json r = container_verify_preflate(path_from_utf8(pos[0]), level);
            if (as_json) std::cout << r.dump(2) << "\n";
            else std::cout << "verify-preflate: ok=" << (r.get("ok")->as_bool() ? "true" : "false")
                           << " files=" << r.get("files_processed")->as_int()
                           << " mismatches=" << r.get("mismatches")->as_int() << "\n";
            return r.get("ok")->as_bool() ? 0 : 1;
        }
        throw EnvError("unknown container subcommand: " + sub, 2);
    }

    if (cmd == "devdrive") {
        if (args.size() < 2) throw EnvError("devdrive requires subcommand: status | plan", 2);
        const std::string &sub = args[1];
        if (sub == "status") {
            std::string target = ".";
            bool as_json = false;
            for (size_t i = 2; i < args.size(); ++i) {
                if (args[i] == "--json") as_json = true;
                else if (starts_with(args[i], "-")) throw EnvError("unknown flag: " + args[i], 2);
                else target = args[i];
            }
            Json r = devdrive_status(path_from_utf8(target));
            if (as_json) std::cout << r.dump(2) << "\n";
            else std::cout << "FS: " << r.get("filesystem")->as_string()
                           << " profile=" << r.get("recommended_profile")->as_string() << "\n";
            return 0;
        }
        if (sub == "plan") {
            std::string target = ".";
            int slab_kib = 64, idle_days = 14, quota_gib = 50;
            bool as_json = false;
            for (size_t i = 2; i < args.size(); ++i) {
                const auto &a = args[i];
                if (a == "--slab-kib") slab_kib = std::stoi(need_arg(args, i, a));
                else if (a == "--idle-days") idle_days = std::stoi(need_arg(args, i, a));
                else if (a == "--quota-gib") quota_gib = std::stoi(need_arg(args, i, a));
                else if (a == "--json") as_json = true;
                else if (starts_with(a, "-")) throw EnvError("unknown flag: " + a, 2);
                else target = a;
            }
            Json r = devdrive_plan(path_from_utf8(target), slab_kib, idle_days, quota_gib);
            if (as_json) std::cout << r.dump(2) << "\n";
            else std::cout << r.get("toml_snippet")->as_string();
            return 0;
        }
        throw EnvError("unknown devdrive subcommand: " + sub, 2);
    }


    if (cmd == "fingerprint") {
        std::string target = ".";
        bool as_json = true;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--json") as_json = true;
            else if (starts_with(args[i], "-")) throw EnvError("unknown flag: " + args[i], 2);
            else target = args[i];
        }
        Json r = host_envelope_to_json(probe_host_envelope(path_from_utf8(target)));
        std::cout << r.dump(as_json ? 2 : 0) << "\n";
        return 0;
    }

    if (cmd == "cas") {
        if (args.size() < 2) throw EnvError("cas requires subcommand: gc | evict", 2);
        const std::string &sub = args[1];
        bool dry_run = false;
        if (sub == "gc") {
            int64_t grace_ms = 0;
            for (size_t i = 2; i < args.size(); ++i) {
                if (args[i] == "--grace-ms") grace_ms = std::stoll(need_arg(args, i, args[i]));
                else if (args[i] == "--dry-run") dry_run = true;
                else if (args[i] == "--json") {}
                else throw EnvError("unknown flag: " + args[i], 2);
            }
            std::cout << cas_gc(store, grace_ms, dry_run).dump(2) << "\n";
            return 0;
        }
        if (sub == "evict") {
            uint64_t budget = 1024ULL * 1024ULL * 1024ULL;
            for (size_t i = 2; i < args.size(); ++i) {
                if (args[i] == "--budget") budget = std::stoull(need_arg(args, i, args[i]));
                else if (args[i] == "--dry-run") dry_run = true;
                else if (args[i] == "--json") {}
                else throw EnvError("unknown flag: " + args[i], 2);
            }
            std::cout << cas_evict(store, budget, dry_run).dump(2) << "\n";
            return 0;
        }
        throw EnvError("unknown cas subcommand: " + sub, 2);
    }

    if (cmd == "memo") {
        MemoOptions mopts;
        bool as_json = false;
        size_t sep = args.size();
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--") { sep = i + 1; break; }
            if (args[i] == "--allow-env") {
                std::string raw = need_arg(args, i, args[i]);
                size_t p = 0;
                while (p < raw.size()) {
                    size_t c = raw.find(',', p);
                    if (c == std::string::npos) { mopts.allow_env.push_back(raw.substr(p)); break; }
                    mopts.allow_env.push_back(raw.substr(p, c - p));
                    p = c + 1;
                }
            } else if (args[i] == "--workdir") {
                mopts.workdir = path_from_utf8(need_arg(args, i, args[i]));
            } else if (args[i] == "--max-blob-bytes") {
                mopts.max_cached_blob_bytes = std::stoull(need_arg(args, i, args[i]));
            } else if (args[i] == "--json") {
                as_json = true;
            } else {
                sep = i;
                break;
            }
        }
        for (size_t i = sep; i < args.size(); ++i) mopts.argv.push_back(args[i]);
        Json r = run_memoized_command(mopts, store);
        if (as_json) {
            std::cout << r.dump(2) << "\n";
        } else {
            std::cout << r.get("stdout")->as_string();
            std::cerr << r.get("stderr")->as_string();
        }
        return static_cast<int>(r.get("exit_code")->as_int());
    }

    throw EnvError("unknown command: " + cmd, 2);
}
}  // namespace

int main(int argc, char **argv) {
    std::vector<std::string> args;
    args.reserve(argc > 1 ? static_cast<size_t>(argc - 1) : 0);
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
    try {
        return dispatch(args);
    } catch (const plyfs_env::EnvError &e) {
        std::cerr << "error: " << e.what() << "\n";
        return e.exit_code();
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
