#include "env_park.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <ctime>
#include <fstream>
#include <map>
#include <sstream>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace plyfs_env {

const std::set<std::string> &default_park_candidate_names() {
    static const std::set<std::string> kNames = {
        "node_modules", ".venv", "venv", "target", "build", ".gradle", "vendor", "__pycache__"
    };
    return kNames;
}

namespace {

double path_mtime_epoch(const fs::path &p) {
#ifdef _WIN32
    std::error_code ec;
    auto ft = fs::last_write_time(p, ec);
    if (!ec) {
        auto now_f = fs::file_time_type::clock::now();
        double age = std::chrono::duration<double>(now_f - ft).count();
        return static_cast<double>(std::time(nullptr)) - age;
    }
    return 0.0;
#else
    struct stat st{};
    if (::lstat(p.c_str(), &st) == 0) {
        return static_cast<double>(st.st_mtime);
    }
    return 0.0;
#endif
}

double dir_latest_mtime_epoch(const fs::path &root, int max_depth = -1) {
    double latest = path_mtime_epoch(root);
    std::error_code ec;
    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        if (max_depth >= 0 && it.depth() >= max_depth) {
            it.disable_recursion_pending();
        }
        double ts = path_mtime_epoch(it->path());
        if (ts > latest) latest = ts;
    }
    return latest;
}

struct SavedMtime {
    bool valid = false;
#ifdef _WIN32
    fs::file_time_type ft{};
#else
    struct timespec ts[2]{};
#endif
};

SavedMtime capture_dir_mtime(const fs::path &dir) {
    SavedMtime s;
#ifdef _WIN32
    std::error_code ec;
    s.ft = fs::last_write_time(dir, ec);
    s.valid = !ec;
#else
    struct stat st{};
    if (::stat(dir.c_str(), &st) == 0) {
#if defined(__APPLE__)
        s.ts[0] = st.st_atimespec;
        s.ts[1] = st.st_mtimespec;
#else
        s.ts[0] = st.st_atim;
        s.ts[1] = st.st_mtim;
#endif
        s.valid = true;
    }
#endif
    return s;
}

void restore_dir_mtime(const fs::path &dir, const SavedMtime &s) {
    if (!s.valid) return;
#ifdef _WIN32
    std::error_code ec;
    fs::last_write_time(dir, s.ft, ec);
#else
    ::utimensat(AT_FDCWD, dir.c_str(), s.ts, 0);
#endif
}

bool path_is_same_or_within(const std::string &candidate, const std::string &base) {
    if (candidate.empty() || base.empty()) return false;
    if (candidate == base) return true;
    if (candidate.size() > base.size() && starts_with(candidate, base)) {
        char sep = candidate[base.size()];
        return sep == '/' || sep == '\\';
    }
    return false;
}

#ifdef __linux__
bool is_digits_only(const std::string &s) {
    if (s.empty()) return false;
    for (unsigned char c : s) {
        if (!std::isdigit(c)) return false;
    }
    return true;
}

const std::set<std::string> &build_tool_basenames() {
    static const std::set<std::string> kTools = {
        "cargo", "rustc", "rustdoc", "clippy-driver", "sccache",
        "cc1", "cc1plus", "clang", "clang++", "gcc", "g++",
        "ld", "ld.lld", "lld", "mold", "ar",
        "ninja", "cmake", "make", "gmake",
        "gradle", "javac", "npm", "pnpm", "yarn", "go",
        "mksquashfs", "unsquashfs"
    };
    return kTools;
}

std::string read_proc_raw(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

std::vector<std::string> split_nul(const std::string &raw) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start < raw.size()) {
        size_t nul = raw.find('\0', start);
        if (nul == std::string::npos) {
            out.push_back(raw.substr(start));
            break;
        }
        if (nul > start) {
            out.push_back(raw.substr(start, nul - start));
        }
        start = nul + 1;
    }
    return out;
}
#endif

}  // namespace

ActiveGuardResult check_active_directory(const fs::path &dir, double min_idle_sec) {
    ActiveGuardResult res;
    std::error_code ec;
    fs::path canon = fs::weakly_canonical(dir, ec);
    if (ec) canon = fs::absolute(dir, ec);
    std::string canon_str = to_generic_utf8(canon);
    while (canon_str.size() > 1 && canon_str.back() == '/') canon_str.pop_back();
    std::string parent_str = to_generic_utf8(canon.parent_path());
    while (parent_str.size() > 1 && parent_str.back() == '/') parent_str.pop_back();

    double now = static_cast<double>(std::time(nullptr));
    double latest = dir_latest_mtime_epoch(canon);
    res.idle_sec = std::max(0.0, now - latest);

#ifdef __linux__
    const int self_pid = static_cast<int>(::getpid());
    const auto &tools = build_tool_basenames();
    std::error_code pec;
    for (const auto &ent : fs::directory_iterator("/proc", pec)) {
        if (pec) break;
        std::string name = path_utf8(ent.path().filename());
        if (!is_digits_only(name)) continue;
        int pid = 0;
        try {
            pid = std::stoi(name);
        } catch (...) {
            continue;
        }
        if (pid == self_pid) continue;

        auto argv = split_nul(read_proc_raw(ent.path() / "cmdline"));
        if (argv.empty()) continue;

        std::string exe_base = path_utf8(fs::path(argv[0]).filename());
        bool is_build_tool = tools.count(exe_base) > 0;
        if (!is_build_tool) continue;

        bool matched = false;
        // 1. Check cmdline arguments referencing target path
        for (size_t i = 1; i < argv.size(); ++i) {
            if (argv[i].find(canon_str) != std::string::npos) {
                matched = true;
                break;
            }
        }
        // 2. Check CARGO_TARGET_DIR in /proc/<pid>/environ
        if (!matched) {
            auto env_entries = split_nul(read_proc_raw(ent.path() / "environ"));
            for (const auto &kv : env_entries) {
                if (starts_with(kv, "CARGO_TARGET_DIR=")) {
                    std::string val = kv.substr(17);
                    std::error_code vec;
                    fs::path vp = fs::weakly_canonical(path_from_utf8(val), vec);
                    std::string vstr = to_generic_utf8(vec ? path_from_utf8(val) : vp);
                    while (vstr.size() > 1 && vstr.back() == '/') vstr.pop_back();
                    if (path_is_same_or_within(vstr, canon_str) || path_is_same_or_within(canon_str, vstr)) {
                        matched = true;
                        break;
                    }
                }
            }
        }
        // 3. Check process cwd inside target or parent project directory (for standard <repo>/target)
        if (!matched) {
            std::error_code cec;
            fs::path cwd_p = fs::read_symlink(ent.path() / "cwd", cec);
            if (!cec) {
                std::string cwd_str = to_generic_utf8(cwd_p);
                while (cwd_str.size() > 1 && cwd_str.back() == '/') cwd_str.pop_back();
                if (path_is_same_or_within(cwd_str, canon_str)) {
                    matched = true;
                } else if (path_utf8(canon.filename()) == "target" &&
                           !parent_str.empty() &&
                           path_is_same_or_within(cwd_str, parent_str)) {
                    matched = true;
                }
            }
        }

        if (matched) {
            res.pids.push_back(pid);
            if (!res.active) {
                res.active = true;
                res.reason = "active build process (" + exe_base + " pid=" + std::to_string(pid) + ")";
            }
        }
    }
#endif

    if (!res.active && min_idle_sec > 0.0 && res.idle_sec < min_idle_sec) {
        res.active = true;
        char buf[128];
        std::snprintf(buf, sizeof(buf), "recently modified (%.1fs < %.0fs min_idle_sec)",
                      res.idle_sec, min_idle_sec);
        res.reason = buf;
    }
    return res;
}

Json prune_incremental_cache(const PruneIncOptions &opts) {
    std::error_code ec;
    fs::path target = fs::weakly_canonical(opts.target, ec);
    if (ec) target = fs::absolute(opts.target);
    if (!fs::is_directory(target, ec)) {
        throw EnvError("target is not a directory: " + path_utf8(target));
    }

    int keep = std::max(0, opts.keep);
    bool do_apply = opts.apply && !opts.dry_run;

    Json res = Json::object();
    res.set("ok", true);
    res.set("target", path_utf8(target));
    res.set("dry_run", !do_apply);
    res.set("keep", keep);

    if (opts.check_active && !opts.force) {
        auto guard = check_active_directory(target, opts.min_idle_sec);
        if (guard.active) {
            res.set("skipped_active", true);
            res.set("active_reason", guard.reason);
            res.set("total_crates", 0);
            res.set("kept_dirs", 0);
            res.set("stale_dirs", 0);
            res.set("removed_dirs", 0);
            res.set("reclaimed_bytes", 0);
            res.set("reclaimed_human", human_bytes(0));
            return res;
        }
    }

    // Collect incremental/ directories (either target itself or up to depth 3 inside target)
    std::vector<fs::path> inc_roots;
    if (path_utf8(target.filename()) == "incremental") {
        inc_roots.push_back(target);
    } else {
        std::function<void(const fs::path &, int)> find_inc = [&](const fs::path &dir, int depth) {
            if (depth > 3) return;
            std::error_code dec;
            for (const auto &ent : fs::directory_iterator(dir, dec)) {
                if (dec) break;
                std::error_code sec;
                auto st = fs::symlink_status(ent.path(), sec);
                if (sec || fs::is_symlink(st) || !fs::is_directory(st)) continue;
                std::string name = path_utf8(ent.path().filename());
                if (name == "incremental") {
                    inc_roots.push_back(ent.path());
                } else if (depth < 3 && name != "deps" && name != "build" && name != ".fingerprint") {
                    find_inc(ent.path(), depth + 1);
                }
            }
        };
        find_inc(target, 1);
    }

    int64_t total_crates = 0;
    int64_t kept_dirs = 0;
    int64_t stale_dirs = 0;
    int64_t removed_dirs = 0;
    uint64_t reclaimed_bytes = 0;

    for (const auto &inc_dir : inc_roots) {
        SavedMtime saved = capture_dir_mtime(inc_dir);

        struct SessionDir {
            fs::path path;
            double mtime;
        };
        std::map<std::string, std::vector<SessionDir>> groups;

        std::error_code dec;
        for (const auto &ent : fs::directory_iterator(inc_dir, dec)) {
            if (dec) break;
            std::error_code sec;
            auto st = fs::symlink_status(ent.path(), sec);
            if (sec || fs::is_symlink(st) || !fs::is_directory(st)) continue;
            std::string name = path_utf8(ent.path().filename());
            size_t dash = name.rfind('-');
            if (dash == std::string::npos || dash == 0 || dash + 1 >= name.size()) continue;
            std::string crate_prefix = name.substr(0, dash);
            double mt = dir_latest_mtime_epoch(ent.path(), 2);
            groups[crate_prefix].push_back({ent.path(), mt});
        }

        bool modified_this_inc = false;
        for (auto &kv : groups) {
            ++total_crates;
            auto &vec = kv.second;
            std::sort(vec.begin(), vec.end(), [](const SessionDir &a, const SessionDir &b) {
                if (a.mtime != b.mtime) return a.mtime > b.mtime;
                return path_utf8(a.path) > path_utf8(b.path);
            });
            for (size_t i = 0; i < vec.size(); ++i) {
                if (static_cast<int>(i) < keep) {
                    ++kept_dirs;
                    continue;
                }
                ++stale_dirs;
                uint64_t sz = physical_dir_bytes(vec[i].path);
                if (sz == 0) {
                    std::error_code fec;
                    fs::recursive_directory_iterator it(vec[i].path, fs::directory_options::skip_permission_denied, fec);
                    for (; !fec && it != fs::recursive_directory_iterator(); it.increment(fec)) {
                        if (it->is_regular_file(fec)) sz += fs::file_size(it->path(), fec);
                    }
                }
                reclaimed_bytes += sz;
                if (do_apply) {
                    std::error_code rec;
                    fs::remove_all(vec[i].path, rec);
                    if (!rec) {
                        ++removed_dirs;
                        modified_this_inc = true;
                    }
                }
            }
        }
        if (do_apply && modified_this_inc) {
            restore_dir_mtime(inc_dir, saved);
        }
    }

    res.set("skipped_active", false);
    res.set("total_crates", total_crates);
    res.set("kept_dirs", kept_dirs);
    res.set("stale_dirs", stale_dirs);
    res.set("removed_dirs", removed_dirs);
    res.set("reclaimed_bytes", reclaimed_bytes);
    res.set("reclaimed_human", human_bytes(reclaimed_bytes));
    return res;
}

Json park_directory(
    const fs::path &source,
    const ParkOptions &opts,
    const fs::path &store_root) {
    std::error_code ec;
    fs::path src = fs::weakly_canonical(source, ec);
    if (ec) src = fs::absolute(source);
    if (!fs::is_directory(src, ec)) {
        throw EnvError("source is not a directory: " + path_utf8(src));
    }

    if (opts.check_active && !opts.force) {
        auto guard = check_active_directory(src, opts.min_idle_sec);
        if (guard.active) {
            throw EnvError("refusing to park active directory: " + guard.reason, 3);
        }
    }

    std::optional<Json> prune_res;
    if (opts.prune_inc) {
        PruneIncOptions popts;
        popts.target = src;
        popts.keep = opts.keep_inc;
        popts.apply = true;
        popts.check_active = false;  // already verified above
        prune_res = prune_incremental_cache(popts);
    }

    int zstd_level = std::max(1, std::min(22, opts.zstd_level));
    auto mksq = opts.force_tar ? std::nullopt : find_executable("mksquashfs");
    bool use_sqsh = mksq.has_value();
    std::string fmt = use_sqsh ? "squashfs-zstd" : "tar.gz";
    std::string ext = use_sqsh ? ".sqsh" : ".tar.gz";

    fs::path out_path;
    if (opts.out_override.has_value()) {
        out_path = *opts.out_override;
        if (ends_with(to_lower(path_utf8(out_path)), ".tar.gz") ||
            ends_with(to_lower(path_utf8(out_path)), ".tgz")) {
            use_sqsh = false;
            fmt = "tar.gz";
        }
    } else {
        fs::path parked_dir = store_root / "parked";
        fs::create_directories(parked_dir);
        out_path = parked_dir / (path_utf8(src.filename()) + ext);
    }
    if (!out_path.parent_path().empty()) fs::create_directories(out_path.parent_path());

    uint64_t orig_bytes = physical_dir_bytes(src);
    if (orig_bytes == 0) {
        // Fallback to logical bytes if filesystem reports 0 blocks
        fs::recursive_directory_iterator it(src, fs::directory_options::skip_permission_denied, ec);
        for (; !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
            if (it->is_regular_file(ec)) orig_bytes += fs::file_size(it->path(), ec);
        }
    }

    fs::path tmp_out = out_path.parent_path() / (".park-tmp-" + random_hex(8) + ext);
    try {
        if (use_sqsh) {
            auto pr = run_process(
                {path_utf8(*mksq), path_utf8(src), path_utf8(tmp_out),
                 "-comp", "zstd", "-Xcompression-level", std::to_string(zstd_level),
                 "-noappend", "-quiet"},
                std::nullopt, {}, std::nullopt, true);
            if (pr.exit_code != 0) {
                throw EnvError("mksquashfs failed: " + pr.stderr_data);
            }
        } else {
            auto tar = find_executable("tar");
            if (!tar) throw EnvError("tar not found on PATH");
            auto pr = run_process(
                {path_utf8(*tar), "-czf", path_utf8(tmp_out), "-C", path_utf8(src), "."},
                std::nullopt, {}, std::nullopt, true);
            if (pr.exit_code != 0) {
                throw EnvError("tar -czf failed: " + pr.stderr_data);
            }
        }
        fs::rename(tmp_out, out_path);
    } catch (...) {
        fs::remove(tmp_out, ec);
        throw;
    }

    uint64_t packed_bytes = fs::file_size(out_path, ec);
    double ratio = orig_bytes > 0 ? static_cast<double>(packed_bytes) / static_cast<double>(orig_bytes) : 0.0;

    Json meta = Json::object();
    meta.set("source", path_utf8(src));
    meta.set("archive", path_utf8(out_path));
    meta.set("format", fmt);
    if (use_sqsh) {
        meta.set("compression_level", zstd_level);
    }
    meta.set("original_bytes", orig_bytes);
    meta.set("packed_bytes", packed_bytes);
    meta.set("ratio", ratio);
    meta.set("created_at", utc_now_iso8601());
    if (prune_res.has_value()) {
        meta.set("pruned_incremental", *prune_res);
    }

    fs::path sidecar = path_from_utf8(path_utf8(out_path) + ".park.json");
    atomic_write_string(sidecar, meta.dump(2) + "\n");

    if (!opts.keep_source) {
        fs::remove_all(src);
    }
    return meta;
}

Json park_directory(
    const fs::path &source,
    const std::optional<fs::path> &out_override,
    const fs::path &store_root,
    bool keep_source,
    bool force_tar) {
    ParkOptions opts;
    opts.out_override = out_override;
    opts.keep_source = keep_source;
    opts.force_tar = force_tar;
    opts.zstd_level = 3;
    opts.check_active = false;
    return park_directory(source, opts, store_root);
}

Json wake_archive(
    const fs::path &archive,
    const fs::path &dest,
    const std::string &single_file) {
    std::error_code ec;
    if (!fs::is_regular_file(archive, ec)) {
        throw EnvError("archive not found: " + path_utf8(archive));
    }
    fs::create_directories(dest);
    std::string lower_name = to_lower(path_utf8(archive));

    std::string rel = single_file;
    std::replace(rel.begin(), rel.end(), '\\', '/');
    while (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());

    if (ends_with(lower_name, ".sqsh") || ends_with(lower_name, ".squashfs")) {
        auto unsq = find_executable("unsquashfs");
        if (!unsq) throw EnvError("unsquashfs not found on PATH");
        std::vector<std::string> cmd = {path_utf8(*unsq), "-f", "-d", path_utf8(dest), path_utf8(archive)};
        if (!rel.empty()) cmd.push_back(rel);
        auto pr = run_process(cmd, std::nullopt, {}, std::nullopt, true);
        if (pr.exit_code != 0) {
            throw EnvError("unsquashfs failed: " + pr.stderr_data);
        }
    } else {
        auto tar = find_executable("tar");
        if (!tar) throw EnvError("tar not found on PATH");
        std::vector<std::string> cmd = {path_utf8(*tar), "-xzf", path_utf8(archive), "-C", path_utf8(dest)};
        if (!rel.empty()) {
            // Try "./rel" first, fallback to "rel"
            auto cmd_dot = cmd;
            cmd_dot.push_back("./" + rel);
            auto pr = run_process(cmd_dot, std::nullopt, {}, std::nullopt, true);
            if (pr.exit_code != 0) {
                cmd.push_back(rel);
                auto pr2 = run_process(cmd, std::nullopt, {}, std::nullopt, true);
                if (pr2.exit_code != 0) {
                    throw EnvError("tar extract failed for " + rel + ": " + pr2.stderr_data);
                }
            }
        } else {
            auto pr = run_process(cmd, std::nullopt, {}, std::nullopt, true);
            if (pr.exit_code != 0) {
                throw EnvError("tar -xzf failed: " + pr.stderr_data);
            }
        }
    }

    Json res = Json::object();
    res.set("ok", true);
    res.set("archive", path_utf8(archive));
    res.set("dest", path_utf8(dest));
    if (rel.empty()) res.set("file", nullptr);
    else res.set("file", rel);
    return res;
}

Json park_scan(const ParkScanOptions &opts, const fs::path &store_root) {
    std::error_code ec;
    fs::path root = fs::weakly_canonical(opts.root, ec);
    if (ec) root = fs::absolute(opts.root);
    if (!fs::is_directory(root, ec)) {
        throw EnvError("scan root is not a directory: " + path_utf8(root));
    }

    const auto &target_names = opts.names.empty() ? default_park_candidate_names() : opts.names;
    double now = static_cast<double>(std::time(nullptr));

    struct Cand {
        fs::path path;
        std::string name;
        double idle_days;
        uint64_t phys_bytes;
    };
    std::vector<Cand> cands;
    Json skipped_active = Json::array();

    std::function<void(const fs::path &, int)> scan = [&](const fs::path &dir, int depth) {
        if (depth > opts.max_depth) return;
        std::error_code dec;
        for (const auto &ent : fs::directory_iterator(dir, dec)) {
            if (dec) break;
            std::error_code sec;
            auto st = fs::symlink_status(ent.path(), sec);
            if (sec || fs::is_symlink(st) || !fs::is_directory(st)) continue;
            std::string name = path_utf8(ent.path().filename());
            if (name == ".git") continue;
            bool match = opts.all_dirs || target_names.count(name) > 0;
            if (match) {
                if (!opts.force) {
                    auto guard = check_active_directory(ent.path(), opts.min_idle_sec);
                    if (guard.active) {
                        Json sj = Json::object();
                        sj.set("path", path_utf8(ent.path()));
                        sj.set("reason", guard.reason);
                        skipped_active.push_back(std::move(sj));
                        continue;
                    }
                }
                double latest = dir_latest_mtime_epoch(ent.path());
                double idle = std::max(0.0, (now - latest) / 86400.0);
                if (idle >= opts.idle_days) {
                    uint64_t pb = physical_dir_bytes(ent.path());
                    cands.push_back({ent.path(), name, idle, pb});
                }
                continue;  // don't descend into matched env dir
            }
            scan(ent.path(), depth + 1);
        }
    };
    scan(root, 1);

    std::sort(cands.begin(), cands.end(), [](const Cand &a, const Cand &b) {
        return a.phys_bytes > b.phys_bytes;
    });

    bool do_apply = opts.apply && !opts.dry_run;
    Json cand_arr = Json::array();
    Json parked_arr = Json::array();
    uint64_t reclaimed = 0;

    std::string run_ts = std::to_string(static_cast<long long>(now));
    bool use_sqsh = !opts.force_tar && find_executable("mksquashfs").has_value();
    std::string ext = use_sqsh ? ".sqsh" : ".tar.gz";

    for (size_t i = 0; i < cands.size(); ++i) {
        const auto &c = cands[i];
        Json cj = Json::object();
        cj.set("path", path_utf8(c.path));
        cj.set("name", c.name);
        cj.set("idle_days", std::round(c.idle_days * 100.0) / 100.0);
        cj.set("physical_bytes", c.phys_bytes);
        cj.set("physical_human", human_bytes(c.phys_bytes));
        cand_arr.push_back(std::move(cj));

        if (do_apply) {
            fs::path parked_dir = store_root / "parked";
            fs::create_directories(parked_dir);
            std::string p_parent = path_utf8(c.path.parent_path().filename());
            std::string arc_name = p_parent + "_" + c.name + "_" + run_ts + "_" + std::to_string(i) + ext;
            ParkOptions popts;
            popts.out_override = parked_dir / arc_name;
            popts.keep_source = opts.keep_source;
            popts.force_tar = opts.force_tar;
            popts.zstd_level = opts.zstd_level;
            popts.check_active = !opts.force;
            popts.min_idle_sec = opts.min_idle_sec;
            popts.force = opts.force;
            popts.prune_inc = opts.prune_inc;
            popts.keep_inc = opts.keep_inc;
            Json p_res = park_directory(c.path, popts, store_root);
            uint64_t orig = static_cast<uint64_t>(p_res.get("original_bytes")->as_int());
            uint64_t pack = static_cast<uint64_t>(p_res.get("packed_bytes")->as_int());
            if (!opts.keep_source && orig > pack) reclaimed += (orig - pack);
            parked_arr.push_back(std::move(p_res));
        }
    }

    Json res = Json::object();
    res.set("ok", true);
    res.set("root", path_utf8(root));
    res.set("idle_days_threshold", opts.idle_days);
    res.set("dry_run", !do_apply);
    res.set("candidates_count", cands.size());
    res.set("candidates", std::move(cand_arr));
    res.set("skipped_active_count", skipped_active.as_array().size());
    res.set("skipped_active", std::move(skipped_active));
    res.set("parked_count", parked_arr.as_array().size());
    res.set("parked", std::move(parked_arr));
    res.set("reclaimed_bytes", reclaimed);
    res.set("reclaimed_human", human_bytes(reclaimed));
    return res;
}

}  // namespace plyfs_env
