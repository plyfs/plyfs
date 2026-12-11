/**
 * @file cowgit_diff.cpp
 */

#include "cowgit_diff.h"
#include "cowgit_git.h"
#include "cowgit_json.h"
#include "cowgit_store.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <unordered_set>

#ifdef __APPLE__
#include <copyfile.h>
#include <errno.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#endif

namespace cowgit {

namespace {

constexpr const char *kWhiteoutPrefix = ".wh.";
constexpr const char *kWhiteoutSuffix = ".wh";
constexpr const char *kOpaqueWhiteout = ".wh..opq";
constexpr uint64_t kSparseCowBlockSize = 65536u;

std::vector<std::string> env_submount_prefixes(const std::vector<std::string> &specs) {
    std::vector<std::string> prefixes;
    for (const auto &spec : specs) {
        const std::size_t eq = spec.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        std::string prefix = spec.substr(0, eq);
        for (char &c : prefix) {
            if (c == '\\') c = '/';
        }
        while (!prefix.empty() && prefix.front() == '/') prefix.erase(prefix.begin());
        while (!prefix.empty() && prefix.back() == '/') prefix.pop_back();
        if (prefix.empty() || prefix == "." || prefix == ".git" || prefix.rfind(".git/", 0) == 0) continue;
        if (std::find(prefixes.begin(), prefixes.end(), prefix) == prefixes.end()) {
            prefixes.push_back(std::move(prefix));
        }
    }
    return prefixes;
}

enum class EnvPathRelation {
    None,
    Submount,
    Ancestor,
};

std::string env_compare_path(std::string path) {
    for (char &c : path) {
        if (c == '\\') c = '/';
#ifdef _WIN32
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
#endif
    }
    while (!path.empty() && path.front() == '/') path.erase(path.begin());
    while (!path.empty() && path.back() == '/') path.pop_back();
    return path;
}

EnvPathRelation classify_env_submount_path(const fs::path &rel_path,
                                           const std::vector<std::string> &prefixes,
                                           std::string *matched_prefix_out = nullptr) {
    if (prefixes.empty()) return EnvPathRelation::None;
    const std::string rel = env_compare_path(rel_path.generic_string());
    for (const auto &prefix : prefixes) {
        const std::string comparable_prefix = env_compare_path(prefix);
        const bool rel_is_prefix = rel == comparable_prefix ||
            (rel.size() > comparable_prefix.size() &&
             rel.compare(0, comparable_prefix.size(), comparable_prefix) == 0 &&
             rel[comparable_prefix.size()] == '/');
        const bool path_is_prefix = !rel.empty() &&
            comparable_prefix.size() > rel.size() &&
            comparable_prefix.compare(0, rel.size(), rel) == 0 &&
            comparable_prefix[rel.size()] == '/';
        if (rel_is_prefix || path_is_prefix) {
            if (matched_prefix_out) *matched_prefix_out = prefix;
            return rel_is_prefix ? EnvPathRelation::Submount : EnvPathRelation::Ancestor;
        }
    }
    return EnvPathRelation::None;
}

bool is_env_submount_path(const fs::path &rel_path,
                          const std::vector<std::string> &prefixes) {
    return classify_env_submount_path(rel_path, prefixes) == EnvPathRelation::Submount;
}

bool is_env_submount_ancestor(const fs::path &rel_path,
                              const std::vector<std::string> &prefixes,
                              std::string *matched_prefix_out = nullptr) {
    return classify_env_submount_path(rel_path, prefixes, matched_prefix_out) ==
           EnvPathRelation::Ancestor;
}

std::vector<std::string> load_env_submount_prefixes(const fs::path &cow_dir,
                                                    bool *state_readable_out = nullptr) {
    StoreEntry entry;
    const fs::path state = cow_dir.parent_path() / "meta" / "state.json";
    const bool readable = read_entry_state(state, &entry);
    if (state_readable_out) *state_readable_out = readable;
    if (!readable) return {};
    return env_submount_prefixes(entry.env_submounts);
}

void report_unsafe_env_ancestor(const fs::path &path,
                                const std::vector<std::string> &prefixes,
                                std::string *err_out) {
    if (!err_out || !err_out->empty()) return;
    std::string prefix;
    if (is_env_submount_ancestor(path, prefixes, &prefix)) {
        *err_out = "refusing change at '" + to_generic_string(path) +
                   "': it is an ancestor of env submount '" + prefix +
                   "'; unmount or change the env submount explicitly first";
    }
}

bool has_cowmap_sidecar(const fs::path &cow_file, fs::path *cowmap_out = nullptr) {
    std::error_code ec;
    fs::path cm = cow_file;
    cm += ".cowmap";
    if (fs::is_regular_file(cm, ec)) {
        if (cowmap_out) *cowmap_out = std::move(cm);
        return true;
    }
    return false;
}

/// Reconstruct a full logical file from a Windows block-level sparse COW upper
/// file (`cow_file` + `cowmap_file`) merged with unmodified 64 KiB blocks from
/// `base_file`. Writes atomically via a temporary file so `dst_file == base_file`
/// is always safe.
bool materialize_sparse_cow_to_file(const fs::path &base_file,
                                    const fs::path &cow_file,
                                    const fs::path &cowmap_file,
                                    const fs::path &dst_file,
                                    std::string *err_out) {
    std::error_code ec;
    const uint64_t logical_size = fs::file_size(cow_file, ec);
    if (ec) {
        if (err_out) *err_out = "failed stating sparse cow file: " + ec.message();
        return false;
    }
    std::vector<uint8_t> bitmap;
    {
        std::ifstream mf(cowmap_file, std::ios::binary);
        if (!mf) {
            if (err_out) *err_out = "failed opening cowmap: " + cowmap_file.string();
            return false;
        }
        mf.seekg(0, std::ios::end);
        const auto sz = mf.tellg();
        if (sz > 0) {
            bitmap.resize(static_cast<std::size_t>(sz));
            mf.seekg(0, std::ios::beg);
            mf.read(reinterpret_cast<char *>(bitmap.data()), sz);
        }
    }

    std::ifstream cow_in(cow_file, std::ios::binary);
    if (!cow_in) {
        if (err_out) *err_out = "failed opening sparse cow file: " + cow_file.string();
        return false;
    }
    std::ifstream base_in;
    uint64_t base_size = 0;
    if (!base_file.empty() && fs::is_regular_file(base_file, ec)) {
        base_size = fs::file_size(base_file, ec);
        base_in.open(base_file, std::ios::binary);
    }

    fs::create_directories(dst_file.parent_path(), ec);
    const fs::path tmp_dst = dst_file.string() + ".cowgit-merge." + generate_short_id(dst_file.string());
    {
        std::ofstream out(tmp_dst, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (err_out) *err_out = "failed creating temp merge file: " + tmp_dst.string();
            return false;
        }
        std::vector<char> buf(kSparseCowBlockSize);
        const uint64_t total_blocks = (logical_size + kSparseCowBlockSize - 1) / kSparseCowBlockSize;
        for (uint64_t b = 0; b < total_blocks; ++b) {
            const uint64_t off = b * kSparseCowBlockSize;
            const std::size_t want = static_cast<std::size_t>(
                std::min<uint64_t>(kSparseCowBlockSize, logical_size - off));
            const uint64_t byte_idx = b / 8u;
            const uint8_t mask = static_cast<uint8_t>(1u << (b % 8u));
            const bool dirty = (byte_idx < bitmap.size()) && ((bitmap[static_cast<std::size_t>(byte_idx)] & mask) != 0);

            std::memset(buf.data(), 0, want);
            if (dirty) {
                cow_in.seekg(static_cast<std::streamoff>(off), std::ios::beg);
                cow_in.read(buf.data(), static_cast<std::streamsize>(want));
                cow_in.clear();
            } else if (base_in.is_open() && off < base_size) {
                const std::size_t base_want = static_cast<std::size_t>(
                    std::min<uint64_t>(want, base_size - off));
                base_in.seekg(static_cast<std::streamoff>(off), std::ios::beg);
                base_in.read(buf.data(), static_cast<std::streamsize>(base_want));
                base_in.clear();
            }
            out.write(buf.data(), static_cast<std::streamsize>(want));
            if (!out) {
                if (err_out) *err_out = "write failed during sparse COW merge: " + tmp_dst.string();
                out.close();
                fs::remove(tmp_dst, ec);
                return false;
            }
        }
    }
    if (base_in.is_open()) base_in.close();
    cow_in.close();

    remove_all_force(dst_file, ec);
    fs::rename(tmp_dst, dst_file, ec);
    if (ec) {
        fs::copy_file(tmp_dst, dst_file, fs::copy_options::overwrite_existing, ec);
        fs::remove(tmp_dst, ec);
        if (ec) {
            if (err_out) *err_out = "failed finalizing sparse COW merge into " + dst_file.string() + ": " + ec.message();
            return false;
        }
    }
    return true;
}

std::string now_utc_str() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &t);
#else
    gmtime_r(&t, &tm_utc);
#endif
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return buf;
}

bool copy_tree(const fs::path &src, const fs::path &dst, std::string *err_out) {
    std::error_code ec;
    fs::create_directories(dst, ec);
    if (ec) {
        if (err_out) *err_out = "mkdir failed: " + dst.string() + ": " + ec.message();
        return false;
    }
    if (!fs::exists(src, ec)) return true;
    for (const auto &it : fs::recursive_directory_iterator(
             src, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) {
            if (err_out) *err_out = "walk failed: " + ec.message();
            return false;
        }
        const fs::path rel = fs::relative(it.path(), src, ec);
        if (ec) continue;
        const fs::path out_p = dst / rel;
        const auto st = fs::symlink_status(it.path(), ec);
        if (fs::is_symlink(st)) {
            fs::create_directories(out_p.parent_path(), ec);
            const fs::path target = fs::read_symlink(it.path(), ec);
            fs::remove(out_p, ec);
            fs::create_symlink(target, out_p, ec);
        } else if (fs::is_directory(st)) {
            fs::create_directories(out_p, ec);
        } else if (fs::is_regular_file(st)) {
            fs::create_directories(out_p.parent_path(), ec);
            fs::copy_file(it.path(), out_p, fs::copy_options::overwrite_existing, ec);
            if (ec) {
                if (err_out) *err_out = "copy_file failed: " + ec.message();
                return false;
            }
        }
    }
    return true;
}

bool clear_directory_contents(const fs::path &dir, std::string *err_out) {
    std::error_code ec;
    if (!fs::exists(dir, ec)) {
        fs::create_directories(dir, ec);
        return !ec;
    }
    for (const auto &it : fs::directory_iterator(dir, ec)) {
        if (ec) {
            if (err_out) *err_out = "list failed: " + ec.message();
            return false;
        }
        fs::remove_all(it.path(), ec);
        if (ec) {
            if (err_out) *err_out = "remove_all failed: " + ec.message();
            return false;
        }
    }
    return true;
}

void scan_dir_rec(const fs::path &base_dir,
                  const fs::path &cow_dir,
                  const fs::path &rel_dir,
                  const std::vector<std::string> &env_prefixes,
                  std::vector<CowChange> *out,
                  std::size_t *ignored_env_changes_out,
                  std::string *err_out) {
    std::error_code ec;
    const fs::path cur_cow = rel_dir.empty() ? cow_dir : (cow_dir / rel_dir);
    if (!fs::is_directory(cur_cow, ec)) return;

    bool is_opaque = false;
    std::unordered_set<std::string> present_names;
    std::vector<fs::directory_entry> entries;
    for (const auto &e : fs::directory_iterator(cur_cow, ec)) {
        entries.push_back(e);
    }

    for (const auto &e : entries) {
        const std::string name = e.path().filename().string();
        if (rel_dir.empty() && (name == ".git" || name == ".GIT")) continue;
        if (name == kOpaqueWhiteout || name == ".opaque") {
            is_opaque = true;
            continue;
        }
        if (name.find(".cowtmp.") != std::string::npos) continue;
        if (name.size() > 7 && name.compare(name.size() - 7, 7, ".cowmap") == 0) continue;
        if (rel_dir.empty() && name.rfind(".plyfs-overlay.", 0) == 0) continue;
        std::string wh_target;
        if (name.rfind(kWhiteoutPrefix, 0) == 0 && name.size() > 4) {
            wh_target = name.substr(4);
        } else if (name.size() > 3 && name.compare(name.size() - 3, 3, kWhiteoutSuffix) == 0) {
            wh_target = name.substr(0, name.size() - 3);
        }
        if (!wh_target.empty()) {
            const fs::path target_rel = rel_dir.empty() ? fs::path(wh_target) : (rel_dir / wh_target);
            report_unsafe_env_ancestor(target_rel, env_prefixes, err_out);
            if (is_env_submount_path(target_rel, env_prefixes)) {
                if (ignored_env_changes_out) ++*ignored_env_changes_out;
                continue;
            }
            if (!base_dir.empty() && fs::exists(fs::symlink_status(base_dir / target_rel, ec))) {
                out->push_back({to_generic_string(target_rel), ChangeKind::Deleted, 0});
            }
            continue;
        }
        present_names.insert(name);
        const fs::path child_rel = rel_dir.empty() ? fs::path(name) : (rel_dir / name);
        const auto st = fs::symlink_status(e.path(), ec);
        const bool child_is_env_ancestor = is_env_submount_ancestor(child_rel, env_prefixes);
        if (child_is_env_ancestor && !fs::is_directory(st)) {
            report_unsafe_env_ancestor(child_rel, env_prefixes, err_out);
            continue;
        }
        if (is_env_submount_path(child_rel, env_prefixes)) {
            if (ignored_env_changes_out) ++*ignored_env_changes_out;
            continue;
        }
        if (fs::is_directory(st)) {
            scan_dir_rec(base_dir, cow_dir, child_rel, env_prefixes, out,
                         ignored_env_changes_out, err_out);
        } else {
            const bool existed = !base_dir.empty() && fs::exists(base_dir / child_rel, ec);
            uint64_t sz = 0;
            if (fs::is_regular_file(st)) sz = fs::file_size(e.path(), ec);
            out->push_back({to_generic_string(child_rel),
                            existed ? ChangeKind::Modified : ChangeKind::Added,
                            sz});
        }
    }

    if (is_opaque && is_env_submount_ancestor(rel_dir, env_prefixes)) {
        report_unsafe_env_ancestor(rel_dir, env_prefixes, err_out);
    }
    if (is_opaque && !base_dir.empty()) {
        const fs::path cur_base = rel_dir.empty() ? base_dir : (base_dir / rel_dir);
        if (fs::is_directory(cur_base, ec)) {
            for (const auto &be : fs::directory_iterator(cur_base, ec)) {
                const std::string bname = be.path().filename().string();
                if (rel_dir.empty() && bname == ".git") continue;
                if (present_names.count(bname) == 0) {
                    const fs::path target_rel = rel_dir.empty() ? fs::path(bname) : (rel_dir / bname);
                    report_unsafe_env_ancestor(target_rel, env_prefixes, err_out);
                    if (is_env_submount_path(target_rel, env_prefixes)) continue;
                    out->push_back({to_generic_string(target_rel), ChangeKind::Deleted, 0});
                }
            }
        }
    }
}

bool files_identical_bytes(const fs::path &a, const fs::path &b) {
    std::error_code ec;
    const auto sa = fs::symlink_status(a, ec);
    const auto sb = fs::symlink_status(b, ec);
    if (sa.type() != sb.type()) return false;
    if (fs::is_symlink(sa)) {
        return fs::read_symlink(a, ec) == fs::read_symlink(b, ec);
    }
    if (!fs::is_regular_file(sa)) return true;
    if (fs::file_size(a, ec) != fs::file_size(b, ec)) return false;
    std::ifstream fa(a, std::ios::binary);
    std::ifstream fb(b, std::ios::binary);
    if (!fa || !fb) return false;
    char ba[8192], bb[8192];
    while (fa && fb) {
        fa.read(ba, sizeof(ba));
        fb.read(bb, sizeof(bb));
        if (fa.gcount() != fb.gcount()) return false;
        if (fa.gcount() > 0 && std::memcmp(ba, bb, static_cast<std::size_t>(fa.gcount())) != 0) {
            return false;
        }
    }
    return true;
}

bool has_block_overlay_file(const fs::path &cow_dir) {
    std::error_code ec;
    if (!fs::is_directory(cow_dir, ec)) return false;
    for (const auto &it : fs::directory_iterator(cow_dir, ec)) {
        if (ec) break;
        const std::string name = it.path().filename().string();
        if (name.rfind(".plyfs-overlay.", 0) == 0) {
            return true;
        }
    }
    return false;
}

struct BlockOverlayContext {
    fs::path view_dir;
    fs::path git_dir;
    fs::path state_json;
    std::vector<std::string> env_prefixes;
    EntryKind kind = EntryKind::Sandbox;
    bool include_dirty = true;
    bool mounted = false;
    bool state_readable = false;
};

bool resolve_block_overlay_context(const fs::path &cow_dir, BlockOverlayContext *out) {
    if (!has_block_overlay_file(cow_dir)) return false;
    if (!out) return true;
    *out = {};
    const fs::path store = cow_dir.parent_path();
    out->state_json = store / "meta" / "state.json";
    StoreEntry entry;
    if (read_entry_state(out->state_json, &entry)) {
        out->state_readable = true;
        out->view_dir = fs::path(entry.mount_point_abs);
        out->git_dir = fs::path(entry.git_dir_abs);
        out->env_prefixes = env_submount_prefixes(entry.env_submounts);
        out->kind = entry.kind;
        out->include_dirty = entry.include_dirty;
    } else {
        out->view_dir = store / "view";
        out->git_dir = store / ".git";
    }
    std::error_code ec;
    const bool dir_ok = !out->view_dir.empty() && fs::is_directory(out->view_dir, ec);
    const bool has_sentinel = dir_ok && fs::exists(out->view_dir / kSentinelFileName, ec);
    out->mounted = dir_ok && !has_sentinel;
    return true;
}

bool scan_git_porcelain_changes(const fs::path &view_dir,
                                const fs::path &git_dir,
                                const std::vector<std::string> &env_prefixes,
                                std::vector<CowChange> *out,
                                std::string *err_out,
                                std::size_t *ignored_env_changes_out) {
    std::vector<std::string> argv = {"git"};
    if (!git_dir.empty()) {
        argv.push_back("--git-dir");
        argv.push_back(git_dir.string());
        argv.push_back("--work-tree");
        argv.push_back(view_dir.string());
    }
    argv.push_back("status");
    argv.push_back("--porcelain=v1");
    argv.push_back("-z");
    argv.push_back("--untracked-files=all");
    auto res = run_process(argv, view_dir);
    if (res.exit_code != 0) {
        if (err_out) *err_out = "git status failed on mounted block-overlay view: " + res.stderr_str;
        return false;
    }
    const std::string &buf = res.stdout_str;
    std::size_t pos = 0;
    std::error_code ec;
    while (pos < buf.size()) {
        std::size_t nul = buf.find('\0', pos);
        if (nul == std::string::npos) nul = buf.size();
        const std::string rec = buf.substr(pos, nul - pos);
        pos = (nul < buf.size()) ? (nul + 1) : buf.size();
        if (rec.size() < 4) continue;
        const char x = rec[0];
        const char y = rec[1];
        std::string path_str = rec.substr(3);
        std::string orig_path;
        if (x == 'R' || y == 'R' || x == 'C' || y == 'C') {
            std::size_t nul2 = buf.find('\0', pos);
            if (nul2 == std::string::npos) nul2 = buf.size();
            orig_path = buf.substr(pos, nul2 - pos);
            pos = (nul2 < buf.size()) ? (nul2 + 1) : buf.size();
        }
        const bool path_is_env = is_env_submount_path(fs::path(path_str), env_prefixes);
        const bool orig_is_env = !orig_path.empty() &&
                                  is_env_submount_path(fs::path(orig_path), env_prefixes);
        const bool path_is_env_ancestor = is_env_submount_ancestor(fs::path(path_str), env_prefixes);
        const bool orig_is_env_ancestor = !orig_path.empty() &&
                                          is_env_submount_ancestor(fs::path(orig_path), env_prefixes);
        report_unsafe_env_ancestor(fs::path(path_str), env_prefixes, err_out);
        if (!orig_path.empty()) {
            report_unsafe_env_ancestor(fs::path(orig_path), env_prefixes, err_out);
        }
        if (orig_is_env && ignored_env_changes_out) ++*ignored_env_changes_out;
        if (path_str.empty() || path_str == ".git" || path_str.rfind(".git/", 0) == 0 ||
            path_str == kSentinelFileName || path_str.rfind(".plyfs-overlay.", 0) == 0) {
            continue;
        }
        if (path_is_env_ancestor || orig_is_env_ancestor) continue;
        if ((x == 'R' || y == 'R') && !orig_path.empty() && !orig_is_env) {
            out->push_back({orig_path, ChangeKind::Deleted, 0});
        }
        if (path_is_env) {
            if (ignored_env_changes_out) ++*ignored_env_changes_out;
            continue;
        }
        if (x == 'D' || y == 'D') {
            out->push_back({path_str, ChangeKind::Deleted, 0});
        } else if ((x == '?' && y == '?') || x == 'A' || y == 'A' || x == 'R' || y == 'R' || x == 'C' || y == 'C') {
            const fs::path vp = view_dir / path_str;
            const auto st = fs::symlink_status(vp, ec);
            uint64_t sz = fs::is_regular_file(st) ? fs::file_size(vp, ec) : 0;
            out->push_back({path_str, ChangeKind::Added, sz});
        } else {
            const fs::path vp = view_dir / path_str;
            const auto st = fs::symlink_status(vp, ec);
            uint64_t sz = fs::is_regular_file(st) ? fs::file_size(vp, ec) : 0;
            out->push_back({path_str, ChangeKind::Modified, sz});
        }
    }
    return true;
}

void scan_view_diff_rec(const fs::path &baseline_dir,
                        const fs::path &view_dir,
                        const fs::path &rel_dir,
                        const std::vector<std::string> &env_prefixes,
                        bool has_t0,
                        fs::file_time_type t0,
                        std::vector<CowChange> *out,
                        std::size_t *ignored_env_changes_out,
                        std::string *err_out) {
    std::error_code ec;
    const fs::path cur_v = rel_dir.empty() ? view_dir : (view_dir / rel_dir);
    const fs::path cur_b = rel_dir.empty() ? baseline_dir : (baseline_dir / rel_dir);

    std::unordered_set<std::string> seen;
    if (fs::is_directory(cur_v, ec)) {
        for (const auto &it : fs::directory_iterator(cur_v, ec)) {
            if (ec) break;
            const std::string name = it.path().filename().string();
            if (rel_dir.empty() && (name == ".git" || name == ".GIT" || name == kCowgitDirName ||
                                    name == kSentinelFileName || name.rfind(".plyfs-overlay.", 0) == 0)) {
                continue;
            }
            seen.insert(name);
            const fs::path child_rel = rel_dir.empty() ? fs::path(name) : (rel_dir / name);
            const auto vst = fs::symlink_status(it.path(), ec);
            if (is_env_submount_ancestor(child_rel, env_prefixes) && !fs::is_directory(vst)) {
                report_unsafe_env_ancestor(child_rel, env_prefixes, err_out);
                continue;
            }
            if (is_env_submount_path(child_rel, env_prefixes)) {
                if (ignored_env_changes_out) ++*ignored_env_changes_out;
                continue;
            }
            const fs::path base_p = baseline_dir / child_rel;
            if (fs::is_directory(vst)) {
                scan_view_diff_rec(baseline_dir, view_dir, child_rel, env_prefixes,
                                   has_t0, t0, out, ignored_env_changes_out, err_out);
            } else {
                const auto bst = fs::symlink_status(base_p, ec);
                const bool base_exists = fs::exists(bst);
                uint64_t vsz = fs::is_regular_file(vst) ? fs::file_size(it.path(), ec) : 0;
                if (!base_exists) {
                    out->push_back({to_generic_string(child_rel), ChangeKind::Added, vsz});
                } else {
                    if (has_t0 && fs::is_regular_file(vst) && fs::is_regular_file(bst)) {
                        std::error_code fec1, fec2;
                        const uint64_t bsz = fs::file_size(base_p, fec1);
                        if (!fec1 && bsz == vsz) {
                            const auto bm = fs::last_write_time(base_p, fec1);
                            const auto vm = fs::last_write_time(it.path(), fec2);
                            if (!fec1 && !fec2 && bm == vm && vm < t0) {
                                continue;
                            }
                        }
                    }
                    if (!files_identical_bytes(base_p, it.path())) {
                        out->push_back({to_generic_string(child_rel), ChangeKind::Modified, vsz});
                    }
                }
            }
        }
    }
    if (!baseline_dir.empty() && fs::is_directory(cur_b, ec)) {
        for (const auto &it : fs::directory_iterator(cur_b, ec)) {
            if (ec) break;
            const std::string name = it.path().filename().string();
            if (rel_dir.empty() && (name == ".git" || name == ".GIT" || name == kCowgitDirName ||
                                    name == kSentinelFileName)) {
                continue;
            }
            if (seen.count(name) > 0) continue;
            const fs::path child_rel = rel_dir.empty() ? fs::path(name) : (rel_dir / name);
            report_unsafe_env_ancestor(child_rel, env_prefixes, err_out);
            if (is_env_submount_ancestor(child_rel, env_prefixes)) continue;
            if (is_env_submount_path(child_rel, env_prefixes)) continue;
            const auto bst = fs::symlink_status(it.path(), ec);
            if (fs::is_directory(bst)) {
                scan_view_diff_rec(baseline_dir, view_dir, child_rel, env_prefixes,
                                   has_t0, t0, out, ignored_env_changes_out, err_out);
            } else {
                out->push_back({to_generic_string(child_rel), ChangeKind::Deleted, 0});
            }
        }
    }
}

#ifdef __APPLE__
bool is_apfs_workspace(const fs::path &cow_dir, fs::path *view_out, fs::path *baseline_out) {
    std::error_code ec;
    const fs::path store = cow_dir.parent_path();
    const fs::path view = store / "view";
    const fs::path baseline = store / "meta" / "apfs-baseline";
    if (fs::is_directory(view, ec) && fs::is_directory(baseline, ec)) {
        if (view_out) *view_out = view;
        if (baseline_out) *baseline_out = baseline;
        return true;
    }
    return false;
}

void scan_apfs_diff_rec(const fs::path &baseline_dir,
                        const fs::path &view_dir,
                        const fs::path &rel_dir,
                        const std::vector<std::string> &env_prefixes,
                        std::vector<CowChange> *out,
                        std::size_t *ignored_env_changes_out,
                        std::string *err_out) {
    scan_view_diff_rec(baseline_dir, view_dir, rel_dir, env_prefixes,
                       false, fs::file_time_type{}, out, ignored_env_changes_out, err_out);
}

bool apfs_clone_or_copy(const fs::path &src, const fs::path &dst, std::string *err_out) {
    if (::clonefile(src.c_str(), dst.c_str(), CLONE_NOFOLLOW) == 0) return true;
    const int ce = errno;
    if (ce == ENOTSUP || ce == EXDEV || ce == EINVAL) {
        copyfile_state_t st = ::copyfile_state_alloc();
        const int rc = ::copyfile(src.c_str(), dst.c_str(), st,
                                  COPYFILE_ALL | COPYFILE_RECURSIVE | COPYFILE_NOFOLLOW);
        ::copyfile_state_free(st);
        if (rc == 0) return true;
    }
    if (err_out) *err_out = "APFS clone failed: " + src.string() + " -> " + dst.string();
    return false;
}
#endif

} // namespace

const char *change_kind_name(ChangeKind k) noexcept {
    switch (k) {
        case ChangeKind::Added: return "added";
        case ChangeKind::Modified: return "modified";
        case ChangeKind::Deleted: return "deleted";
    }
    return "modified";
}

bool is_block_overlay_cow(const fs::path &cow_dir) {
    return has_block_overlay_file(cow_dir);
}

bool stage_view_changes_for_restore(const fs::path &base_dir,
                                    const fs::path &cow_dir,
                                    const fs::path &stage_dir,
                                    std::vector<CowChange> *changes_out,
                                    std::string *err_out) {
    BlockOverlayContext bctx;
    if (!resolve_block_overlay_context(cow_dir, &bctx)) {
        if (changes_out) changes_out->clear();
        return true;
    }
    if (!bctx.mounted) {
        if (err_out) {
            *err_out = "block-overlay workspace is not mounted at " + bctx.view_dir.string() +
                       " (mount it first before restoring)";
        }
        return false;
    }
    std::vector<CowChange> changes;
    if (!scan_cow_changes(base_dir, cow_dir, &changes, err_out)) {
        return false;
    }
    std::error_code ec;
    remove_all_force(stage_dir, ec);
    fs::create_directories(stage_dir, ec);
    for (const auto &c : changes) {
        if (c.kind == ChangeKind::Deleted) continue;
        if (c.rel_path == ".git" || c.rel_path.rfind(".git/", 0) == 0) continue;
        const fs::path src = bctx.view_dir / c.rel_path;
        const fs::path dst = stage_dir / c.rel_path;
        fs::create_directories(dst.parent_path(), ec);
        const auto st = fs::symlink_status(src, ec);
        if (fs::is_symlink(st)) {
            const fs::path target = fs::read_symlink(src, ec);
            fs::create_symlink(target, dst, ec);
        } else if (fs::is_regular_file(st)) {
            fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
        }
        if (ec) {
            if (err_out) *err_out = "failed staging " + c.rel_path + " for restore: " + ec.message();
            return false;
        }
    }
    if (changes_out) *changes_out = std::move(changes);
    return true;
}

bool apply_staged_restore_changes(const fs::path &stage_dir,
                                  const std::vector<CowChange> &changes,
                                  const fs::path &target_dir,
                                  std::string *err_out) {
    std::error_code ec;
    for (const auto &c : changes) {
        if (c.rel_path == ".git" || c.rel_path.rfind(".git/", 0) == 0) continue;
        const fs::path dst = target_dir / c.rel_path;
        if (c.kind == ChangeKind::Deleted) {
            remove_all_force(dst, ec);
            if (ec) {
                if (err_out) *err_out = "failed deleting " + dst.string() + ": " + ec.message();
                return false;
            }
        } else {
            const fs::path src = stage_dir / c.rel_path;
            const auto st = fs::symlink_status(src, ec);
            if (!fs::exists(st)) continue;
            fs::create_directories(dst.parent_path(), ec);
            if (fs::is_symlink(st)) {
                const fs::path target = fs::read_symlink(src, ec);
                remove_all_force(dst, ec);
                fs::create_symlink(target, dst, ec);
            } else {
                if (fs::exists(dst, ec)) remove_all_force(dst, ec);
                fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
            }
            if (ec) {
                if (err_out) *err_out = "failed replaying staged " + c.rel_path + ": " + ec.message();
                return false;
            }
        }
    }
    return true;
}

bool scan_cow_changes(const fs::path &base_dir,
                      const fs::path &cow_dir,
                      std::vector<CowChange> *out,
                      std::string *err_out,
                      std::size_t *ignored_env_changes_out) {
    if (!out) return false;
    out->clear();
    std::string local_err;
    std::string *scan_err_out = err_out ? err_out : &local_err;
    scan_err_out->clear();
    if (ignored_env_changes_out) *ignored_env_changes_out = 0;
    std::error_code ec;
#ifdef __APPLE__
    fs::path apfs_view, apfs_base;
    if (is_apfs_workspace(cow_dir, &apfs_view, &apfs_base)) {
        bool state_readable = false;
        const auto env_prefixes = load_env_submount_prefixes(cow_dir, &state_readable);
        scan_apfs_diff_rec(apfs_base, apfs_view, {}, env_prefixes, out,
                           ignored_env_changes_out, scan_err_out);
        if (!state_readable) {
            *scan_err_out = "cannot verify env submounts: failed reading " +
                            (cow_dir.parent_path() / "meta" / "state.json").string();
            return false;
        }
        if (!scan_err_out->empty()) return false;
        std::sort(out->begin(), out->end(), [](const CowChange &a, const CowChange &b) {
            return a.rel_path < b.rel_path;
        });
        return true;
    }
#endif
    BlockOverlayContext bctx;
    if (resolve_block_overlay_context(cow_dir, &bctx)) {
        if (!bctx.state_readable) {
            *scan_err_out = "cannot verify env submounts: failed reading " + bctx.state_json.string();
            return false;
        }
        if (!bctx.mounted) {
            *scan_err_out = "block-overlay workspace is unmounted (" + bctx.view_dir.string() +
                            "); run `cowgit mount <id>` first before diff/apply";
            return false;
        }
        if (bctx.kind == EntryKind::Repo || !bctx.include_dirty || base_dir.empty()) {
            if (!scan_git_porcelain_changes(bctx.view_dir, bctx.git_dir, bctx.env_prefixes,
                                             out, scan_err_out, ignored_env_changes_out)) {
                return false;
            }
        } else {
            std::error_code tec;
            fs::file_time_type t0{};
            const bool has_t0 = !bctx.state_json.empty() && fs::exists(bctx.state_json, tec);
            if (has_t0) t0 = fs::last_write_time(bctx.state_json, tec);
            scan_view_diff_rec(base_dir, bctx.view_dir, {}, bctx.env_prefixes,
                               has_t0 && !tec, t0, out, ignored_env_changes_out, scan_err_out);
        }
        if (!scan_err_out->empty()) return false;
        std::sort(out->begin(), out->end(), [](const CowChange &a, const CowChange &b) {
            return a.rel_path < b.rel_path;
        });
        return true;
    }
    if (!fs::is_directory(cow_dir, ec)) return true;
    bool state_readable = false;
    const auto env_prefixes = load_env_submount_prefixes(cow_dir, &state_readable);
    if (!state_readable) {
        *scan_err_out = "cannot verify env submounts: failed reading " +
                        (cow_dir.parent_path() / "meta" / "state.json").string();
        return false;
    }
    scan_dir_rec(base_dir, cow_dir, {}, env_prefixes, out, ignored_env_changes_out, scan_err_out);
    if (!scan_err_out->empty()) return false;
    std::sort(out->begin(), out->end(), [](const CowChange &a, const CowChange &b) {
        return a.rel_path < b.rel_path;
    });
    return true;
}

bool format_cow_diff(const fs::path &base_dir,
                     const fs::path &cow_dir,
                     bool stat_only,
                     std::vector<CowChange> *changes_out,
                     std::string *diff_text_out,
                     std::string *err_out,
                     std::size_t *ignored_env_changes_out) {
    std::vector<CowChange> changes;
    if (!scan_cow_changes(base_dir, cow_dir, &changes, err_out, ignored_env_changes_out)) return false;

    std::ostringstream os;
    for (const auto &c : changes) {
        char tag = 'M';
        if (c.kind == ChangeKind::Added) tag = 'A';
        else if (c.kind == ChangeKind::Deleted) tag = 'D';
        os << tag << "  " << c.rel_path << "\n";
    }
    if (!stat_only && !changes.empty()) {
        fs::path src_root = cow_dir;
        fs::path old_root = base_dir;
#ifdef __APPLE__
        fs::path apfs_view, apfs_base;
        if (is_apfs_workspace(cow_dir, &apfs_view, &apfs_base)) {
            src_root = apfs_view;
            old_root = apfs_base;
        } else
#endif
        {
            BlockOverlayContext bctx;
            if (resolve_block_overlay_context(cow_dir, &bctx) && bctx.mounted) {
                src_root = bctx.view_dir;
            }
        }
        os << "\n";
        for (const auto &c : changes) {
            if (c.kind == ChangeKind::Deleted) {
                os << "--- a/" << c.rel_path << "\n+++ /dev/null\n@@ deleted @@\n";
                continue;
            }
            const fs::path new_p = src_root / c.rel_path;
            const fs::path old_p = (c.kind == ChangeKind::Modified && !old_root.empty())
                                       ? (old_root / c.rel_path)
#ifdef _WIN32
                                       : fs::path("NUL");
#else
                                       : fs::path("/dev/null");
#endif
            fs::path cm_path;
            if (has_cowmap_sidecar(new_p, &cm_path)) {
                os << "--- a/" << c.rel_path << "\n+++ b/" << c.rel_path
                   << "\n@@ sparse-COW binary/large file modified (" << c.size << " bytes) @@\n";
                continue;
            }
            auto r = run_process({"git", "diff", "--no-index", "--no-color",
                                  old_p.string(), new_p.string()});
            if (!r.stdout_str.empty()) {
                os << r.stdout_str;
            }
        }
    }

    if (changes_out) *changes_out = std::move(changes);
    if (diff_text_out) *diff_text_out = os.str();
    return true;
}

bool detect_apply_conflicts(const fs::path &base_dir,
                            const fs::path &cow_dir,
                            const fs::path &target_dir,
                            const fs::path &baseline_marker_file,
                            std::vector<std::string> *conflicts_out,
                            std::string *err_out) {
    if (conflicts_out) conflicts_out->clear();
    std::error_code ec;
    if (baseline_marker_file.empty() || !fs::exists(baseline_marker_file, ec)) {
        return true;
    }
    const auto baseline_mtime = fs::last_write_time(baseline_marker_file, ec);
    if (ec) return true;

    std::vector<CowChange> changes;
    if (!scan_cow_changes(base_dir, cow_dir, &changes, err_out)) {
        return false;
    }
    for (const auto &c : changes) {
        if (c.rel_path == ".git" || c.rel_path.rfind(".git/", 0) == 0) continue;
        const fs::path dst = target_dir / c.rel_path;
        std::error_code fec;
        if (!fs::exists(fs::symlink_status(dst, fec))) continue;
        const auto dst_mtime = fs::last_write_time(dst, fec);
        if (!fec && dst_mtime > baseline_mtime) {
            if (conflicts_out) conflicts_out->push_back(c.rel_path);
        }
    }
    return true;
}

bool apply_cow_changes(const fs::path &base_dir,
                       const fs::path &cow_dir,
                       const fs::path &target_dir,
                       bool dry_run,
                       std::vector<CowChange> *applied_out,
                       std::string *err_out,
                       std::size_t *ignored_env_changes_out) {
    std::vector<CowChange> changes;
    if (!scan_cow_changes(base_dir, cow_dir, &changes, err_out, ignored_env_changes_out)) return false;

    std::error_code ec;
    fs::path src_root = cow_dir;
#ifdef __APPLE__
    fs::path apfs_view, apfs_base;
    if (is_apfs_workspace(cow_dir, &apfs_view, &apfs_base)) {
        src_root = apfs_view;
    } else
#endif
    {
        BlockOverlayContext bctx;
        if (resolve_block_overlay_context(cow_dir, &bctx) && bctx.mounted) {
            src_root = bctx.view_dir;
        }
    }
    for (const auto &c : changes) {
        if (c.rel_path == ".git" || c.rel_path.rfind(".git/", 0) == 0) continue;
        if (dry_run) continue;

        const fs::path dst = target_dir / c.rel_path;
        if (c.kind == ChangeKind::Deleted) {
            remove_all_force(dst, ec);
            if (ec) {
                if (err_out) *err_out = "failed deleting " + dst.string() + ": " + ec.message();
                return false;
            }
        } else {
            const fs::path src = src_root / c.rel_path;
            const auto st = fs::symlink_status(src, ec);
            fs::create_directories(dst.parent_path(), ec);
            fs::path cm_path;
            if (!fs::is_symlink(st) && has_cowmap_sidecar(src, &cm_path)) {
                const fs::path base_src = base_dir.empty() ? fs::path{} : (base_dir / c.rel_path);
                if (!materialize_sparse_cow_to_file(base_src, src, cm_path, dst, err_out)) {
                    return false;
                }
                continue;
            }
            if (fs::is_symlink(st)) {
                const fs::path target = fs::read_symlink(src, ec);
                remove_all_force(dst, ec);
                fs::create_symlink(target, dst, ec);
            } else {
                if (fs::exists(dst, ec)) remove_all_force(dst, ec);
                fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
            }
            if (ec) {
                if (err_out) *err_out = "failed applying " + c.rel_path + ": " + ec.message();
                return false;
            }
        }
    }

    if (applied_out) *applied_out = std::move(changes);
    return true;
}

bool create_cow_snapshot(const fs::path &cow_dir,
                         const fs::path &snapshots_dir,
                         const fs::path &git_dir,
                         const std::string &label,
                         SnapshotInfo *out,
                         std::string *err_out) {
    std::error_code ec;
    fs::create_directories(snapshots_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating snapshots dir: " + ec.message();
        return false;
    }

    SnapshotInfo info;
    info.id = "snap-" + generate_short_id(cow_dir.string() + label);
    info.label = label;
    info.created_at = now_utc_str();
    if (!git_dir.empty() && fs::is_directory(git_dir, ec)) {
        auto hr = run_process({"git", "--git-dir", git_dir.string(), "rev-parse", "HEAD"});
        if (hr.exit_code == 0) {
            std::string h = hr.stdout_str;
            while (!h.empty() && (h.back() == '\n' || h.back() == '\r')) h.pop_back();
            info.head_commit = h;
        }
    }

    const fs::path snap_dir = snapshots_dir / info.id;
#ifdef __APPLE__
    fs::path apfs_view, apfs_base;
    if (is_apfs_workspace(cow_dir, &apfs_view, &apfs_base)) {
        fs::create_directories(snap_dir, ec);
        if (!apfs_clone_or_copy(apfs_view, snap_dir / "view", err_out)) return false;
    } else
#endif
    if (!copy_tree(cow_dir, snap_dir / "cow", err_out)) return false;

    std::ostringstream meta;
    meta << "{\n"
         << "  \"id\": " << json::quote(info.id) << ",\n"
         << "  \"label\": " << json::quote(info.label) << ",\n"
         << "  \"created_at\": " << json::quote(info.created_at) << ",\n"
         << "  \"head_commit\": " << json::quote(info.head_commit) << "\n"
         << "}\n";
    if (!write_text_file_atomic(snap_dir / "meta.json", meta.str(), err_out)) return false;

    if (out) *out = std::move(info);
    return true;
}

bool list_cow_snapshots(const fs::path &snapshots_dir,
                        std::vector<SnapshotInfo> *out) {
    if (!out) return false;
    out->clear();
    std::error_code ec;
    if (!fs::is_directory(snapshots_dir, ec)) return true;
    for (const auto &it : fs::directory_iterator(snapshots_dir, ec)) {
        if (!it.is_directory(ec)) continue;
        std::string txt;
        if (!read_text_file(it.path() / "meta.json", &txt)) continue;
        SnapshotInfo s;
        if (!json::get_string(txt, "id", &s.id)) continue;
        json::get_string(txt, "label", &s.label);
        json::get_string(txt, "created_at", &s.created_at);
        json::get_string(txt, "head_commit", &s.head_commit);
        out->push_back(std::move(s));
    }
    std::sort(out->begin(), out->end(), [](const SnapshotInfo &a, const SnapshotInfo &b) {
        return a.created_at < b.created_at;
    });
    return true;
}

bool reset_cow_to_snapshot(const fs::path &cow_dir,
                           const fs::path &snapshots_dir,
                           const fs::path &git_dir,
                           const std::string &snapshot_id,
                           std::string *err_out) {
    std::error_code ec;
#ifdef __APPLE__
    fs::path apfs_view, apfs_base;
    if (is_apfs_workspace(cow_dir, &apfs_view, &apfs_base)) {
        fs::path restore_src = apfs_base;
        fs::path snap_dir;
        if (!snapshot_id.empty()) {
            snap_dir = snapshots_dir / snapshot_id;
            if (!fs::is_directory(snap_dir, ec)) {
                std::vector<SnapshotInfo> snaps;
                list_cow_snapshots(snapshots_dir, &snaps);
                for (auto it = snaps.rbegin(); it != snaps.rend(); ++it) {
                    if (!it->label.empty() && it->label == snapshot_id) {
                        snap_dir = snapshots_dir / it->id;
                        break;
                    }
                }
            }
            if (!fs::is_directory(snap_dir / "view", ec)) {
                if (err_out) *err_out = "snapshot not found: " + snapshot_id;
                return false;
            }
            restore_src = snap_dir / "view";
        }
        // Replace contents of apfs_view (preserving view directory inode & .git file)
        for (const auto &it : fs::directory_iterator(apfs_view, ec)) {
            if (it.path().filename() == ".git") continue;
            remove_all_force(it.path(), ec);
        }
        for (const auto &it : fs::directory_iterator(restore_src, ec)) {
            if (it.path().filename() == ".git") continue;
            if (!apfs_clone_or_copy(it.path(), apfs_view / it.path().filename(), err_out)) {
                return false;
            }
        }
        std::string txt;
        if (!snap_dir.empty() && !git_dir.empty() && read_text_file(snap_dir / "meta.json", &txt)) {
            std::string hc;
            if (json::get_string(txt, "head_commit", &hc) && !hc.empty()) {
                run_process({"git", "--git-dir", git_dir.string(), "update-ref", "--no-deref", "HEAD", hc});
                run_process({"git", "--git-dir", git_dir.string(), "read-tree", "HEAD"});
            }
        }
        return true;
    }
#endif
    if (snapshot_id.empty()) {
        return clear_directory_contents(cow_dir, err_out);
    }

    fs::path snap_dir = snapshots_dir / snapshot_id;
    if (!fs::is_directory(snap_dir, ec)) {
        std::vector<SnapshotInfo> snaps;
        list_cow_snapshots(snapshots_dir, &snaps);
        for (auto it = snaps.rbegin(); it != snaps.rend(); ++it) {
            if (!it->label.empty() && it->label == snapshot_id) {
                snap_dir = snapshots_dir / it->id;
                break;
            }
        }
    }
    if (!fs::is_directory(snap_dir, ec)) {
        if (err_out) *err_out = "snapshot not found: " + snapshot_id;
        return false;
    }

    if (!clear_directory_contents(cow_dir, err_out)) return false;
    if (!copy_tree(snap_dir / "cow", cow_dir, err_out)) return false;

    // Optionally reset sandbox HEAD if snapshot recorded a commit
    std::string txt;
    if (!git_dir.empty() && read_text_file(snap_dir / "meta.json", &txt)) {
        std::string hc;
        if (json::get_string(txt, "head_commit", &hc) && !hc.empty()) {
            run_process({"git", "--git-dir", git_dir.string(), "update-ref", "--no-deref", "HEAD", hc});
            run_process({"git", "--git-dir", git_dir.string(), "read-tree", "HEAD"});
        }
    }
    return true;
}

} // namespace cowgit
