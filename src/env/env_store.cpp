#include "env_store.h"
#include "env_profiles.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace plyfs_env {

namespace {
constexpr uint64_t kFiletimeEpoch = 116444736000000000ULL;

std::string format_ext(const std::string &fmt) {
    if (fmt == "dwarfs") return ".dwarfs";
    if (fmt == "erofs" || fmt == "erofs-lz4" || fmt == "erofs-lz4hc") return ".erofs";
    if (fmt == "squashfs-lz4" || fmt == "squashfs-zstd") return ".sqsh";
    throw EnvError("unsupported format: " + fmt, 2);
}

uint64_t file_mtime_filetime(const fs::path &p) {
#ifdef _WIN32
    std::error_code ec;
    auto ft = fs::last_write_time(p, ec);
    if (ec) return kFiletimeEpoch;
    auto dur = std::chrono::duration_cast<std::chrono::nanoseconds>(ft.time_since_epoch()).count();
    // MinGW file_clock epoch differs from Unix; clamp safely
    if (dur < 0) return kFiletimeEpoch;
    return static_cast<uint64_t>(dur / 100);
#else
    struct stat st{};
    if (::lstat(p.c_str(), &st) != 0) throw EnvError("lstat failed: " + path_utf8(p));
#if defined(__APPLE__)
    int64_t ns = static_cast<int64_t>(st.st_mtimespec.tv_sec) * 1000000000LL +
                 static_cast<int64_t>(st.st_mtimespec.tv_nsec);
#else
    int64_t ns = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL +
                 static_cast<int64_t>(st.st_mtim.tv_nsec);
#endif
    int64_t ft = ns / 100 + static_cast<int64_t>(kFiletimeEpoch);
    if (ft < 0) throw EnvError("mtime out of FILETIME range");
    return static_cast<uint64_t>(ft);
#endif
}

bool is_path_inside(const fs::path &child, const fs::path &parent) {
    std::error_code ec;
    fs::path c = fs::weakly_canonical(child, ec);
    if (ec) c = fs::absolute(child);
    fs::path p = fs::weakly_canonical(parent, ec);
    if (ec) p = fs::absolute(parent);
    std::string cs = to_generic_utf8(c);
    std::string ps = to_generic_utf8(p);
    while (ps.size() > 1 && ps.back() == '/') ps.pop_back();
    if (cs == ps) return true;
    return starts_with(cs, ps + "/");
}

std::map<std::string, std::string> load_catalog(const fs::path &snaps_dir) {
    std::map<std::string, std::string> cat;
    fs::path idx = snaps_dir / "index.tsv";
    std::error_code ec;
    if (!fs::is_regular_file(idx, ec)) return cat;
    std::string text = read_file_bytes(idx);
    for (const auto &line : split_lines(text)) {
        if (line.empty()) continue;
        auto tab = line.find('\t');
        if (tab == std::string::npos) continue;
        std::string oid = line.substr(0, tab);
        std::string seg = line.substr(tab + 1);
        if (oid.size() == 64 && seg.size() == 32) {
            cat[oid] = seg;
        }
    }
    return cat;
}

void save_catalog(const fs::path &snaps_dir, const std::map<std::string, std::string> &cat) {
    std::string out;
    for (const auto &kv : cat) {
        out += kv.first;
        out.push_back('\t');
        out += kv.second;
        out.push_back('\n');
    }
    atomic_write_string(snaps_dir / "index.tsv", out);
}

struct ParsedManifest {
    std::string key;
    fs::path path;
    uint64_t files = 0;
    std::set<std::string> segments;
    std::set<std::string> objects;
};

ParsedManifest parse_manifest_file(const fs::path &p) {
    std::string raw = read_file_bytes(p);
    auto lines = split_lines(raw);
    if (lines.empty() || lines[0] != "PLYFS-ENV\t1") {
        throw EnvError("corrupt manifest header: " + path_utf8(p));
    }
    ParsedManifest pm;
    pm.path = p;
    pm.key = path_utf8(p.stem());
    for (size_t i = 1; i < lines.size(); ++i) {
        const auto &line = lines[i];
        if (line.empty()) continue;
        std::vector<std::string> cols;
        size_t pos = 0;
        while (pos <= line.size()) {
            size_t t = line.find('\t', pos);
            if (t == std::string::npos) {
                cols.push_back(line.substr(pos));
                break;
            }
            cols.push_back(line.substr(pos, t - pos));
            pos = t + 1;
        }
        if (cols[0] == "D") {
            if (cols.size() != 3) throw EnvError("corrupt D record in manifest: " + path_utf8(p));
        } else if (cols[0] == "F") {
            if (cols.size() != 6) throw EnvError("corrupt F record in manifest: " + path_utf8(p));
            const std::string &seg = cols[3];
            const std::string &oid = cols[4];
            if (seg.size() != 32 || oid.size() != 64) {
                throw EnvError("corrupt segment/oid in manifest: " + path_utf8(p));
            }
            pm.files++;
            pm.segments.insert(seg);
            pm.objects.insert(oid);
        } else {
            throw EnvError("unknown manifest record type in: " + path_utf8(p));
        }
    }
    return pm;
}

double file_age_seconds(const fs::path &p) {
#ifdef _WIN32
    std::error_code ec;
    auto ft = fs::last_write_time(p, ec);
    if (ec) return 0.0;
    auto now = fs::file_time_type::clock::now();
    return std::chrono::duration<double>(now - ft).count();
#else
    struct stat st{};
    if (::lstat(p.c_str(), &st) != 0) return 0.0;
    double now = static_cast<double>(std::time(nullptr));
    return now - static_cast<double>(st.st_mtime);
#endif
}

std::string sanitize_default_name(const std::string &raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (std::isalnum(c) || c == '_' || c == '-') out.push_back(static_cast<char>(c));
        else out.push_back('_');
    }
    return out.empty() ? "env" : out;
}
}  // namespace

int cmd_capture(const CaptureOptions &opts, const fs::path &store_root) {
    std::error_code ec;
    if (!fs::is_directory(opts.source, ec)) {
        throw EnvError("source is not a directory: " + path_utf8(opts.source), 2);
    }
    std::string ext = format_ext(opts.format);
    if (!opts.lockfile.empty() && !fs::is_regular_file(path_from_utf8(opts.lockfile), ec)) {
        throw EnvError("lockfile not found: " + opts.lockfile, 2);
    }

    fs::path src = fs::weakly_canonical(opts.source, ec);
    if (ec) src = fs::absolute(opts.source);

    // Count files/dirs and compute key
    uint64_t n_files = 0, n_dirs = 0, src_bytes = 0;
    std::vector<std::string> finger_lines;
    fs::recursive_directory_iterator it(src, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        std::error_code sec;
        auto st = fs::symlink_status(it->path(), sec);
        if (sec) continue;
        if (fs::is_directory(st)) {
            ++n_dirs;
        } else if (fs::is_regular_file(st)) {
            ++n_files;
            uint64_t sz = fs::file_size(it->path(), sec);
            src_bytes += sz;
            if (opts.lockfile.empty()) {
                std::string rel = to_generic_utf8(it->path().lexically_relative(src));
                finger_lines.push_back(rel + ":" + std::to_string(sz));
            }
        }
    }

    Sha256 h;
    std::string hdr = "os=" + os_name_lower() + ";arch=" + arch_name_lower() + ";fmt=" + opts.format + "\n";
    h.update(hdr.data(), hdr.size());
    std::string lock_sha;
    if (!opts.lockfile.empty()) {
        std::string lf_bytes = read_file_bytes(path_from_utf8(opts.lockfile));
        std::string prefix = "lockfile:";
        h.update(prefix.data(), prefix.size());
        h.update(lf_bytes.data(), lf_bytes.size());
        lock_sha = sha256_hex_bytes(lf_bytes.data(), lf_bytes.size());
    } else {
        std::sort(finger_lines.begin(), finger_lines.end());
        for (const auto &l : finger_lines) {
            h.update(l.data(), l.size());
            h.update("\n", 1);
        }
    }
    uint8_t digest[32];
    h.finalize(digest);
    std::string key = to_hex(digest, 32).substr(0, 16);

    fs::create_directories(store_root);
    fs::path out_img = store_root / (key + ext);
    fs::path meta_path = store_root / (key + ".json");
    std::string env_name = opts.name.empty() ? path_utf8(src.filename()) : opts.name;
    std::string mount_rel = opts.mount.empty() ? path_utf8(src.filename()) : opts.mount;

    bool cached = fs::is_regular_file(out_img, ec) && !opts.force;
    if (cached) {
        std::cout << "[cache hit] " << path_utf8(out_img) << " (already captured for key " << key << ")\n";
    } else {
        // Locate mkfs-tool.py or mkdwarfs
        auto py = find_executable("python3");
        if (!py) py = find_executable("python");
        fs::path mkfs_tool = fs::current_path() / "tools" / "mkfs-tool.py";
        if (py && fs::is_regular_file(mkfs_tool, ec)) {
            std::vector<std::string> cmd = {
                path_utf8(*py), path_utf8(mkfs_tool), "pack", path_utf8(src),
                "-t", opts.format, "-o", path_utf8(out_img)
            };
            if (opts.no_inspect) cmd.push_back("--no-inspect");
            auto pr = run_process(cmd, std::nullopt, {}, std::nullopt, false);
            if (pr.exit_code != 0) return pr.exit_code;
        } else if (opts.format == "dwarfs") {
            auto mk = find_executable("mkdwarfs");
            if (!mk) throw EnvError("mkdwarfs not found on PATH");
            auto pr = run_process({path_utf8(*mk), "-i", path_utf8(src), "-o", path_utf8(out_img)},
                                  std::nullopt, {}, std::nullopt, false);
            if (pr.exit_code != 0) return pr.exit_code;
        } else {
            throw EnvError("mkfs-tool.py not found for format: " + opts.format);
        }
        if (!fs::is_regular_file(out_img, ec)) return 1;
    }

    uint64_t img_bytes = fs::file_size(out_img, ec);
    double ratio = src_bytes > 0 ? static_cast<double>(img_bytes) / static_cast<double>(src_bytes) : 0.0;
    Json meta = Json::object();
    meta.set("key", key);
    meta.set("name", env_name);
    meta.set("format", opts.format);
    meta.set("image_path", path_utf8(out_img));
    meta.set("source_path", path_utf8(src));
    meta.set("files", n_files);
    meta.set("dirs", n_dirs);
    meta.set("source_bytes", src_bytes);
    meta.set("image_bytes", img_bytes);
    meta.set("ratio", ratio);
    meta.set("created_at", utc_now_iso8601());
    atomic_write_string(meta_path, meta.dump(2) + "\n");

    if (!lock_sha.empty()) {
        fs::path li_dir = store_root / "lockindex";
        fs::create_directories(li_dir);
        Json li = Json::object();
        li.set("lockfile_sha256", lock_sha);
        li.set("lockfile_name", path_utf8(path_from_utf8(opts.lockfile).filename()));
        li.set("mount_target", mount_rel);
        li.set("source_path", path_utf8(src));
        li.set("name", env_name);
        li.set("created_at", utc_now_iso8601());
        atomic_write_string(li_dir / (lock_sha + ".json"), li.dump(2) + "\n");
    }

    double src_mb = static_cast<double>(src_bytes) / (1024.0 * 1024.0);
    double img_mb = static_cast<double>(img_bytes) / (1024.0 * 1024.0);
    double saved_mb = std::max(0.0, src_mb - img_mb);
    char line[256];
    std::cout << "Captured env '" << env_name << "' -> " << path_utf8(out_img) << "\n";
    std::cout << "  key   : " << key << " (" << opts.format << ")\n";
    std::cout << "  files : " << n_files << " files, " << n_dirs << " dirs\n";
    std::snprintf(line, sizeof(line), "  size  : %.2f MiB -> %.2f MiB (%.1f%%, saved %.2f MiB)\n",
                  src_mb, img_mb, ratio * 100.0, saved_mb);
    std::cout << line;

    if (!opts.bind_repo.empty()) {
        fs::path toml_p = bind_cowgit_toml(path_from_utf8(opts.bind_repo), env_name, mount_rel, out_img);
        std::cout << "  bound : " << path_utf8(toml_p) << " ([env." << env_name
                  << "] mount='" << mount_rel << "')\n";
    }
    return 0;
}

Json seal_snapshot(const SealOptions &opts, const fs::path &store_root) {
    std::error_code ec;
    if (!fs::is_directory(opts.source, ec)) {
        throw EnvError("source is not a directory: " + path_utf8(opts.source));
    }
    fs::path src = fs::weakly_canonical(opts.source, ec);
    if (ec) src = fs::absolute(opts.source);
    if (is_symlink_or_reparse(opts.source)) {
        throw EnvError("source cannot be a symlink");
    }
    if (is_path_inside(store_root, src)) {
        throw EnvError("store cannot be inside source directory");
    }

    // Pre-validate --bind arguments before any work
    std::string env_name;
    std::string mount_rel;
    fs::path bind_repo;
    if (!opts.bind_repo.empty()) {
        bind_repo = path_from_utf8(opts.bind_repo);
        env_name = opts.name.empty() ? sanitize_default_name(path_utf8(src.filename())) : opts.name;
        mount_rel = opts.mount.empty() ? path_utf8(src.filename()) : opts.mount;
        check_env_name(env_name);
        mount_rel = check_mount_path(mount_rel);
        if (is_symlink_or_reparse(bind_repo / ".cowgit.toml")) {
            throw EnvError("refusing to modify symlinked .cowgit.toml");
        }
    } else if (!opts.mount.empty() || !opts.name.empty()) {
        throw EnvError("--mount and --name require --bind");
    }

    struct DirItem {
        std::string rel;
        uint64_t mtime_ft;
    };
    struct FileItem {
        std::string rel;
        fs::path full;
        uint64_t size;
        uint64_t mtime_ft;
        std::string oid;
    };

    std::vector<DirItem> dirs;
    std::vector<FileItem> files;
    uint64_t source_bytes = 0;

    // Recursive walk with symlink rejection, component checks, and case-insensitive collision check
    std::function<void(const fs::path &, const std::string &)> walk =
        [&](const fs::path &dir, const std::string &prefix) {
            std::set<std::string> lower_names;
            std::vector<fs::directory_entry> entries;
            for (const auto &ent : fs::directory_iterator(dir)) entries.push_back(ent);
            std::sort(entries.begin(), entries.end(), [](const auto &a, const auto &b) {
                return path_utf8(a.path().filename()) < path_utf8(b.path().filename());
            });
            for (const auto &ent : entries) {
                fs::path p = ent.path();
                std::string name = path_utf8(p.filename());
                check_component(name);
                if (!lower_names.insert(to_lower(name)).second) {
                    throw EnvError("case-insensitive name collision: " + name);
                }
                if (is_symlink_or_reparse(p)) {
                    throw EnvError("symlink not allowed in sealed snapshot: " + path_utf8(p));
                }
                std::string rel = prefix.empty() ? name : (prefix + "/" + name);
                auto st = fs::symlink_status(p);
                if (fs::is_directory(st)) {
                    dirs.push_back({rel, file_mtime_filetime(p)});
                    walk(p, rel);
                } else if (fs::is_regular_file(st)) {
                    uint64_t sz = fs::file_size(p);
                    uint64_t ft = file_mtime_filetime(p);
                    std::string oid = blake2b_hex_file(p, 32);
                    source_bytes += sz;
                    files.push_back({rel, p, sz, ft, oid});
                } else {
                    throw EnvError("unsupported non-regular file in snapshot: " + path_utf8(p));
                }
            }
        };
    walk(src, "");

    fs::path snaps_dir = store_root / "snapshots";
    fs::create_directories(snaps_dir);
    auto catalog = load_catalog(snaps_dir);

    // Identify which objects are already in catalog vs new
    std::map<std::string, fs::path> new_objs;
    uint64_t reused_files = 0;
    std::set<std::string> referenced_existing_segs;
    for (const auto &f : files) {
        auto it = catalog.find(f.oid);
        if (it != catalog.end()) {
            referenced_existing_segs.insert(it->second);
            ++reused_files;
        } else {
            if (new_objs.find(f.oid) == new_objs.end()) {
                new_objs[f.oid] = f.full;
            } else {
                ++reused_files;
            }
        }
    }

    // Fail closed if any referenced existing segment image is missing on disk
    for (const auto &seg : referenced_existing_segs) {
        if (!fs::is_regular_file(snaps_dir / (seg + ".dwarfs"), ec)) {
            throw EnvError("missing backing segment image: " + seg + ".dwarfs");
        }
    }

    uint64_t added_image_bytes = 0;
    if (!new_objs.empty()) {
        auto mkdwarfs = find_executable("mkdwarfs");
        if (!mkdwarfs) throw EnvError("mkdwarfs is required on PATH to seal new objects");

        std::string seg_id = random_hex(16);  // 32-char hex
        fs::path stage_dir = snaps_dir / (".seal-" + random_hex(8));
        fs::path tmp_img = snaps_dir / (".seal-img-" + seg_id + ".dwarfs");
        fs::path final_img = snaps_dir / (seg_id + ".dwarfs");
        try {
            fs::create_directories(stage_dir);
            std::string input_list;
            for (const auto &kv : new_objs) {
                fs::path dst = stage_dir / kv.first;
                // Hardlink if possible, else copy
                std::error_code lec;
                fs::create_hard_link(kv.second, dst, lec);
                if (lec) {
                    fs::copy_file(kv.second, dst, fs::copy_options::overwrite_existing);
                }
                input_list += kv.first + "\n";
            }
            auto pr = run_process(
                {path_utf8(*mkdwarfs), "-i", path_utf8(stage_dir), "-o", path_utf8(tmp_img),
                 "--input-list=-", "--order=none", "-S", "17", "-C", "zstd:level=9",
                 "--no-history", "--no-create-timestamp", "--log-level=warn"},
                std::nullopt, {}, input_list, true);
            if (pr.exit_code != 0) {
                throw EnvError("mkdwarfs failed (rc=" + std::to_string(pr.exit_code) + "): " + pr.stderr_data);
            }
            fs::rename(tmp_img, final_img);
            fsync_dir_path(snaps_dir);
            added_image_bytes = fs::file_size(final_img);
            for (const auto &kv : new_objs) catalog[kv.first] = seg_id;
            save_catalog(snaps_dir, catalog);
            std::error_code rmec;
            fs::remove_all(stage_dir, rmec);
        } catch (...) {
            std::error_code rmec;
            fs::remove_all(stage_dir, rmec);
            fs::remove(tmp_img, rmec);
            throw;
        }
    }

    // Build deterministic manifest
    std::string manifest = "PLYFS-ENV\t1\n";
    for (const auto &d : dirs) {
        manifest += "D\t" + std::to_string(d.mtime_ft) + "\t" + d.rel + "\n";
    }
    std::set<std::string> used_segs;
    for (const auto &f : files) {
        const std::string &seg = catalog.at(f.oid);
        used_segs.insert(seg);
        manifest += "F\t" + std::to_string(f.mtime_ft) + "\t" + std::to_string(f.size) +
                    "\t" + seg + "\t" + f.oid + "\t" + f.rel + "\n";
    }
    std::string key = blake2b_hex_bytes(manifest.data(), manifest.size(), 32);
    fs::path manifest_path = snaps_dir / (key + ".plyenv");
    if (!fs::is_regular_file(manifest_path, ec)) {
        atomic_write_string(manifest_path, manifest);
    }

    Json res = Json::object();
    res.set("key", key);
    res.set("manifest", path_utf8(manifest_path));
    res.set("files", files.size());
    res.set("dirs", dirs.size());
    res.set("source_bytes", source_bytes);
    res.set("manifest_bytes", manifest.size());
    res.set("segments", used_segs.size());
    res.set("new_objects", new_objs.size());
    res.set("reused_files", reused_files);
    res.set("added_image_bytes", added_image_bytes);

    if (!bind_repo.empty()) {
        fs::path bound = bind_cowgit_toml(bind_repo, env_name, mount_rel, manifest_path);
        res.set("bound", path_utf8(bound));
    }
    return res;
}

Json list_snapshots(const fs::path &store_root) {
    fs::path snaps_dir = store_root / "snapshots";
    Json snaps_arr = Json::array();
    uint64_t image_bytes = 0, manifest_bytes = 0, index_bytes = 0;
    uint64_t seg_count = 0;

    std::error_code ec;
    if (fs::is_directory(snaps_dir, ec)) {
        std::vector<fs::path> manifests;
        for (const auto &ent : fs::directory_iterator(snaps_dir, ec)) {
            if (!ent.is_regular_file(ec)) continue;
            auto ext = ent.path().extension();
            if (ext == ".plyenv") {
                manifests.push_back(ent.path());
                manifest_bytes += fs::file_size(ent.path(), ec);
            } else if (ext == ".dwarfs") {
                ++seg_count;
                image_bytes += fs::file_size(ent.path(), ec);
            } else if (ent.path().filename() == "index.tsv" || ent.path().filename() == "index.sqlite") {
                index_bytes += fs::file_size(ent.path(), ec);
            }
        }
        std::sort(manifests.begin(), manifests.end());
        for (const auto &mp : manifests) {
            auto pm = parse_manifest_file(mp);
            Json s = Json::object();
            s.set("key", pm.key);
            s.set("manifest", path_utf8(pm.path));
            s.set("files", pm.files);
            s.set("segments", pm.segments.size());
            snaps_arr.push_back(std::move(s));
        }
    }

    Json res = Json::object();
    res.set("store", path_utf8(store_root));
    res.set("snapshots", std::move(snaps_arr));
    res.set("segments", seg_count);
    res.set("image_bytes", image_bytes);
    res.set("manifest_bytes", manifest_bytes);
    res.set("index_bytes", index_bytes);
    return res;
}

Json prune_snapshots(
    const fs::path &store_root,
    const std::vector<std::string> &drop_keys,
    bool dry_run,
    double orphan_age_sec) {
    fs::path snaps_dir = store_root / "snapshots";
    std::error_code ec;

    std::set<std::string> drop_set(drop_keys.begin(), drop_keys.end());
    std::map<std::string, fs::path> all_manifests;
    std::map<std::string, fs::path> all_segments;
    std::vector<fs::path> stale_orphans;

    if (fs::is_directory(snaps_dir, ec)) {
        for (const auto &ent : fs::directory_iterator(snaps_dir, ec)) {
            std::string fname = path_utf8(ent.path().filename());
            if (ent.is_regular_file(ec) && ends_with(fname, ".plyenv")) {
                all_manifests[path_utf8(ent.path().stem())] = ent.path();
            } else if (ent.is_regular_file(ec) && ends_with(fname, ".dwarfs")) {
                all_segments[path_utf8(ent.path().stem())] = ent.path();
            } else if (starts_with(fname, ".seal-")) {
                if (file_age_seconds(ent.path()) >= orphan_age_sec) {
                    stale_orphans.push_back(ent.path());
                }
            }
        }
    }

    // Fail closed if any requested drop key is unknown
    for (const auto &dk : drop_set) {
        if (all_manifests.find(dk) == all_manifests.end()) {
            throw EnvError("unknown snapshot key: " + dk);
        }
    }

    // Parse all kept manifests (fail closed on ANY corrupt kept manifest!)
    std::set<std::string> live_segs;
    std::set<std::string> live_objs;
    uint64_t kept_snapshots = 0;
    for (const auto &kv : all_manifests) {
        if (drop_set.count(kv.first)) continue;
        auto pm = parse_manifest_file(kv.second);
        live_segs.insert(pm.segments.begin(), pm.segments.end());
        live_objs.insert(pm.objects.begin(), pm.objects.end());
        ++kept_snapshots;
    }

    std::vector<std::string> removed_segments;
    uint64_t kept_segments = 0;
    uint64_t reclaimed_bytes = 0;
    for (const auto &kv : all_segments) {
        if (live_segs.count(kv.first)) {
            ++kept_segments;
        } else {
            removed_segments.push_back(kv.first);
            reclaimed_bytes += fs::file_size(kv.second, ec);
        }
    }
    std::sort(removed_segments.begin(), removed_segments.end());

    std::vector<std::string> removed_orphans;
    for (const auto &op : stale_orphans) {
        removed_orphans.push_back(path_utf8(op.filename()));
        reclaimed_bytes += physical_dir_bytes(op);
    }
    std::sort(removed_orphans.begin(), removed_orphans.end());

    auto catalog = load_catalog(snaps_dir);
    uint64_t removed_objects = 0;
    std::map<std::string, std::string> new_catalog;
    for (const auto &kv : catalog) {
        if (live_objs.count(kv.first) && live_segs.count(kv.second)) {
            new_catalog[kv.first] = kv.second;
        } else {
            ++removed_objects;
        }
    }

    if (!dry_run && fs::is_directory(snaps_dir, ec)) {
        for (const auto &dk : drop_set) {
            reclaimed_bytes += fs::file_size(all_manifests[dk], ec);
            fs::remove(all_manifests[dk], ec);
        }
        save_catalog(snaps_dir, new_catalog);
        for (const auto &seg : removed_segments) {
            fs::remove(all_segments[seg], ec);
        }
        for (const auto &op : stale_orphans) {
            fs::remove_all(op, ec);
        }
    }

    Json dropped_arr = Json::array();
    for (const auto &dk : drop_set) dropped_arr.push_back(dk);
    Json rem_seg_arr = Json::array();
    for (const auto &s : removed_segments) rem_seg_arr.push_back(s);
    Json rem_orp_arr = Json::array();
    for (const auto &o : removed_orphans) rem_orp_arr.push_back(o);

    Json res = Json::object();
    res.set("store", path_utf8(store_root));
    res.set("dry_run", dry_run);
    res.set("dropped_snapshots", std::move(dropped_arr));
    res.set("kept_snapshots", kept_snapshots);
    res.set("removed_segments", std::move(rem_seg_arr));
    res.set("kept_segments", kept_segments);
    res.set("removed_objects", removed_objects);
    res.set("removed_orphans", std::move(rem_orp_arr));
    res.set("reclaimed_bytes", reclaimed_bytes);
    return res;
}

Json list_envs(const fs::path &store_root) {
    Json envs = Json::array();
    std::error_code ec;
    if (fs::is_directory(store_root, ec)) {
        std::vector<fs::path> metas;
        for (const auto &ent : fs::directory_iterator(store_root, ec)) {
            if (ent.is_regular_file(ec) && ent.path().extension() == ".json") {
                metas.push_back(ent.path());
            }
        }
        std::sort(metas.begin(), metas.end());
        for (const auto &mp : metas) {
            try {
                Json m = Json::parse(read_file_bytes(mp));
                bool exists = false;
                if (const auto *ip = m.get("image_path"); ip && ip->is_string()) {
                    exists = fs::is_regular_file(path_from_utf8(ip->as_string()), ec);
                }
                m.set("exists", exists);
                m.set("meta_path", path_utf8(mp));
                envs.push_back(std::move(m));
            } catch (...) {
            }
        }
    }
    Json res = Json::object();
    res.set("store", path_utf8(store_root));
    res.set("envs", std::move(envs));
    return res;
}

Json stats_envs(const fs::path &store_root) {
    Json lst = list_envs(store_root);
    uint64_t env_count = 0, total_files = 0, source_bytes = 0, image_bytes = 0;
    for (const auto &e : lst.get("envs")->as_array()) {
        ++env_count;
        if (auto *v = e.get("files")) total_files += static_cast<uint64_t>(v->as_int());
        if (auto *v = e.get("source_bytes")) source_bytes += static_cast<uint64_t>(v->as_int());
        if (auto *v = e.get("image_bytes")) image_bytes += static_cast<uint64_t>(v->as_int());
    }
    uint64_t saved = source_bytes > image_bytes ? (source_bytes - image_bytes) : 0;
    double ratio = source_bytes > 0 ? static_cast<double>(image_bytes) / static_cast<double>(source_bytes) : 0.0;
    Json res = Json::object();
    res.set("store", path_utf8(store_root));
    res.set("env_count", env_count);
    res.set("total_files_collapsed", total_files);
    res.set("source_bytes", source_bytes);
    res.set("image_bytes", image_bytes);
    res.set("saved_bytes", saved);
    res.set("ratio", ratio);
    return res;
}

int cmd_gc(const fs::path &store_root, bool all, bool dry_run) {
    std::error_code ec;
    if (!fs::is_directory(store_root, ec)) {
        std::cout << "Env store does not exist; nothing to clean.\n";
        return 0;
    }
    int removed = 0;
    for (const auto &ent : fs::directory_iterator(store_root, ec)) {
        if (!ent.is_regular_file(ec) || ent.path().extension() != ".json") continue;
        std::string key = path_utf8(ent.path().stem());
        fs::path img_path;
        bool img_exists = false;
        try {
            Json m = Json::parse(read_file_bytes(ent.path()));
            if (auto *ip = m.get("image_path"); ip && ip->is_string()) {
                img_path = path_from_utf8(ip->as_string());
                img_exists = fs::is_regular_file(img_path, ec);
            }
        } catch (...) {
        }
        if (all || !img_exists) {
            if (dry_run) {
                std::cout << "[dry-run] would remove " << key << " (" << path_utf8(img_path) << ")\n";
            } else {
                if (!img_path.empty()) fs::remove(img_path, ec);
                fs::remove(ent.path(), ec);
                std::cout << "Removed " << key << " (" << path_utf8(img_path.filename()) << ")\n";
            }
            ++removed;
        }
    }
    std::cout << "GC complete: " << removed << " item(s) " << (dry_run ? "matched" : "removed") << ".\n";
    return 0;
}

}  // namespace plyfs_env
