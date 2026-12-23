#include "env_park.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <ctime>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace plyfs_env {

const std::set<std::string> &default_park_candidate_names() {
    static const std::set<std::string> kNames = {
        "node_modules", ".venv", "venv", "target", "build", ".gradle", "vendor", "__pycache__"
    };
    return kNames;
}

namespace {
double dir_latest_mtime_epoch(const fs::path &root) {
    double latest = 0.0;
    auto check_p = [&](const fs::path &p) {
#ifdef _WIN32
        std::error_code ec;
        auto ft = fs::last_write_time(p, ec);
        if (!ec) {
            auto now_f = fs::file_time_type::clock::now();
            double age = std::chrono::duration<double>(now_f - ft).count();
            double ts = static_cast<double>(std::time(nullptr)) - age;
            if (ts > latest) latest = ts;
        }
#else
        struct stat st{};
        if (::lstat(p.c_str(), &st) == 0) {
            double ts = static_cast<double>(st.st_mtime);
            if (ts > latest) latest = ts;
        }
#endif
    };
    check_p(root);
    std::error_code ec;
    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        check_p(it->path());
    }
    return latest;
}
}  // namespace

Json park_directory(
    const fs::path &source,
    const std::optional<fs::path> &out_override,
    const fs::path &store_root,
    bool keep_source,
    bool force_tar) {
    std::error_code ec;
    fs::path src = fs::weakly_canonical(source, ec);
    if (ec) src = fs::absolute(source);
    if (!fs::is_directory(src, ec)) {
        throw EnvError("source is not a directory: " + path_utf8(src));
    }

    auto mksq = force_tar ? std::nullopt : find_executable("mksquashfs");
    bool use_sqsh = mksq.has_value();
    std::string fmt = use_sqsh ? "squashfs-zstd" : "tar.gz";
    std::string ext = use_sqsh ? ".sqsh" : ".tar.gz";

    fs::path out_path;
    if (out_override.has_value()) {
        out_path = *out_override;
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
                 "-comp", "zstd", "-noappend", "-quiet"},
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
    meta.set("original_bytes", orig_bytes);
    meta.set("packed_bytes", packed_bytes);
    meta.set("ratio", ratio);
    meta.set("created_at", utc_now_iso8601());

    fs::path sidecar = path_from_utf8(path_utf8(out_path) + ".park.json");
    atomic_write_string(sidecar, meta.dump(2) + "\n");

    if (!keep_source) {
        fs::remove_all(src);
    }
    return meta;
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
            Json p_res = park_directory(c.path, parked_dir / arc_name, store_root, opts.keep_source, opts.force_tar);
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
    res.set("parked_count", parked_arr.as_array().size());
    res.set("parked", std::move(parked_arr));
    res.set("reclaimed_bytes", reclaimed);
    res.set("reclaimed_human", human_bytes(reclaimed));
    return res;
}

}  // namespace plyfs_env
