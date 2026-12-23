/**
 * @file cowgit_diff.cpp
 */

#include "cowgit_diff.h"
#include "cowgit_git.h"
#include "cowgit_json.h"
#include "cowgit_store.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <set>
#include <sstream>
#include <unordered_set>

#ifdef PLYFS_HAVE_SLAB_BACKEND
#include "unionfs/slab_backend.h"
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#endif

#ifdef __APPLE__
#include <copyfile.h>
#include <errno.h>
#include <sys/clonefile.h>
#endif

namespace cowgit {

namespace {

constexpr const char *kWhiteoutPrefix = ".wh.";
constexpr const char *kWhiteoutSuffix = ".wh";
constexpr const char *kOpaqueWhiteout = ".wh..opq";
constexpr uint64_t kSparseCowBlockSize = 65536u;

std::string normalize_rel_prefix(std::string p) {
    for (char &c : p) {
        if (c == '\\') c = '/';
    }
    while (!p.empty() && p.front() == '/') p.erase(p.begin());
    while (!p.empty() && p.back() == '/') p.pop_back();
    return p;
}

std::string fold_path_for_match(std::string p) {
    p = normalize_rel_prefix(std::move(p));
#ifdef _WIN32
    for (char &c : p) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
#endif
    return p;
}

std::vector<std::string> resolve_effective_excludes(const fs::path &cow_dir,
                                                    const std::vector<std::string> &explicit_excludes) {
    std::vector<std::string> combined = explicit_excludes;
    if (!cow_dir.empty()) {
        const fs::path state_json = cow_dir.parent_path() / "meta" / "state.json";
        StoreEntry entry;
        if (read_entry_state(state_json, &entry)) {
            if (!entry.env_submounts.empty()) {
                combined.insert(combined.end(), entry.env_submounts.begin(), entry.env_submounts.end());
            }
            if (!entry.scratch_submounts.empty()) {
                combined.insert(combined.end(), entry.scratch_submounts.begin(), entry.scratch_submounts.end());
            }
        }
    }
    return extract_submount_prefixes(combined);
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
        // Use lexically_relative (NOT fs::relative) so symlinks are never dereferenced to their target path!
        const fs::path rel = it.path().lexically_relative(src);
        if (rel.empty()) continue;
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
                  const std::vector<std::string> &exclude_prefixes,
                  std::vector<CowChange> *out) {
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
            const std::string target_str = to_generic_string(target_rel);
            if (is_under_submount_prefix(target_str, exclude_prefixes)) continue;
            if (!base_dir.empty() && fs::exists(fs::symlink_status(base_dir / target_rel, ec))) {
                out->push_back({target_str, ChangeKind::Deleted, 0});
            }
            continue;
        }
        present_names.insert(name);
        const fs::path child_rel = rel_dir.empty() ? fs::path(name) : (rel_dir / name);
        const std::string child_str = to_generic_string(child_rel);
        if (is_under_submount_prefix(child_str, exclude_prefixes)) continue;
        const auto st = fs::symlink_status(e.path(), ec);
        if (fs::is_directory(st)) {
            scan_dir_rec(base_dir, cow_dir, child_rel, exclude_prefixes, out);
        } else {
            const bool existed = !base_dir.empty() && fs::exists(base_dir / child_rel, ec);
            uint64_t sz = 0;
            if (fs::is_regular_file(st)) sz = fs::file_size(e.path(), ec);
            out->push_back({child_str,
                            existed ? ChangeKind::Modified : ChangeKind::Added,
                            sz});
        }
    }

    if (is_opaque && !base_dir.empty()) {
        const fs::path cur_base = rel_dir.empty() ? base_dir : (base_dir / rel_dir);
        if (fs::is_directory(cur_base, ec)) {
            for (const auto &be : fs::directory_iterator(cur_base, ec)) {
                const std::string bname = be.path().filename().string();
                if (rel_dir.empty() && bname == ".git") continue;
                if (present_names.count(bname) == 0) {
                    const fs::path target_rel = rel_dir.empty() ? fs::path(bname) : (rel_dir / bname);
                    const std::string target_str = to_generic_string(target_rel);
                    if (is_under_submount_prefix(target_str, exclude_prefixes)) continue;
                    out->push_back({target_str, ChangeKind::Deleted, 0});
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
    EntryKind kind = EntryKind::Sandbox;
    bool include_dirty = true;
    bool mounted = false;
};

bool resolve_block_overlay_context(const fs::path &cow_dir, BlockOverlayContext *out) {
    if (!has_block_overlay_file(cow_dir)) return false;
    if (!out) return true;
    *out = {};
    const fs::path store = cow_dir.parent_path();
    out->state_json = store / "meta" / "state.json";
    StoreEntry entry;
    if (read_entry_state(out->state_json, &entry)) {
        out->view_dir = fs::path(entry.mount_point_abs);
        out->git_dir = fs::path(entry.git_dir_abs);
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
                                const std::vector<std::string> &exclude_prefixes,
                                std::vector<CowChange> *out,
                                std::string *err_out) {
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
        if (path_str.empty() || path_str == ".git" || path_str.rfind(".git/", 0) == 0 ||
            path_str == kSentinelFileName || path_str.rfind(".plyfs-overlay.", 0) == 0) {
            continue;
        }
        if ((x == 'R' || y == 'R') && !orig_path.empty() &&
            !is_under_submount_prefix(orig_path, exclude_prefixes)) {
            out->push_back({orig_path, ChangeKind::Deleted, 0});
        }
        if (is_under_submount_prefix(path_str, exclude_prefixes)) {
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
                        bool has_t0,
                        fs::file_time_type t0,
                        const std::vector<std::string> &exclude_prefixes,
                        std::vector<CowChange> *out) {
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
            const std::string child_str = to_generic_string(child_rel);
            if (is_under_submount_prefix(child_str, exclude_prefixes)) continue;
            const fs::path base_p = baseline_dir / child_rel;
            const auto vst = fs::symlink_status(it.path(), ec);
            if (fs::is_directory(vst)) {
                scan_view_diff_rec(baseline_dir, view_dir, child_rel, has_t0, t0, exclude_prefixes, out);
            } else {
                const auto bst = fs::symlink_status(base_p, ec);
                const bool base_exists = fs::exists(bst);
                uint64_t vsz = fs::is_regular_file(vst) ? fs::file_size(it.path(), ec) : 0;
                if (!base_exists) {
                    out->push_back({child_str, ChangeKind::Added, vsz});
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
                        out->push_back({child_str, ChangeKind::Modified, vsz});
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
            const std::string child_str = to_generic_string(child_rel);
            if (is_under_submount_prefix(child_str, exclude_prefixes)) continue;
            const auto bst = fs::symlink_status(it.path(), ec);
            if (fs::is_directory(bst)) {
                scan_view_diff_rec(baseline_dir, view_dir, child_rel, has_t0, t0, exclude_prefixes, out);
            } else {
                out->push_back({child_str, ChangeKind::Deleted, 0});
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
                        const std::vector<std::string> &exclude_prefixes,
                        std::vector<CowChange> *out) {
    scan_view_diff_rec(baseline_dir, view_dir, rel_dir, false, fs::file_time_type{}, exclude_prefixes, out);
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

std::vector<std::string> extract_submount_prefixes(const std::vector<std::string> &env_submounts) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    for (const auto &raw : env_submounts) {
        const std::size_t eq = raw.find('=');
        std::string pfx = (eq != std::string::npos) ? raw.substr(0, eq) : raw;
        while (!pfx.empty() && std::isspace(static_cast<unsigned char>(pfx.front()))) pfx.erase(pfx.begin());
        while (!pfx.empty() && std::isspace(static_cast<unsigned char>(pfx.back()))) pfx.pop_back();
        pfx = normalize_rel_prefix(std::move(pfx));
        if (pfx.empty() || pfx == "." || pfx.find("..") != std::string::npos) continue;
        const std::string key = fold_path_for_match(pfx);
        if (seen.insert(key).second) {
            out.push_back(std::move(pfx));
        }
    }
    return out;
}

bool is_under_submount_prefix(const std::string &rel_path,
                              const std::vector<std::string> &submount_prefixes) {
    if (submount_prefixes.empty() || rel_path.empty()) return false;
    const std::string norm = fold_path_for_match(rel_path);
    if (norm.empty()) return false;
    for (const auto &raw_pfx : submount_prefixes) {
        const std::string pfx = fold_path_for_match(raw_pfx);
        if (pfx.empty()) continue;
        if (norm == pfx) return true;
        if (norm.size() > pfx.size() &&
            norm.compare(0, pfx.size(), pfx) == 0 &&
            norm[pfx.size()] == '/') {
            return true;
        }
    }
    return false;
}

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
                                    std::string *err_out,
                                    const std::vector<std::string> &exclude_prefixes) {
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
    if (!scan_cow_changes(base_dir, cow_dir, &changes, err_out, exclude_prefixes)) {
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

#ifdef PLYFS_HAVE_SLAB_BACKEND
bool is_slab_upper_cow(const fs::path &cow_dir) {
    std::error_code ec;
    if (fs::is_regular_file(cow_dir, ec)) {
        const std::string ext = cow_dir.extension().string();
        if (ext == ".slab" || cow_dir.filename().string() == "upper.slab") return true;
    }
    return fs::is_regular_file(cow_dir / "upper.slab", ec);
}

std::string slab_wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
#ifdef _WIN32
    return fs::path(w).u8string();
#else
    std::string out;
    out.reserve(w.size());
    for (wchar_t wc : w) {
        uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
#endif
}

std::wstring slab_utf8_to_wide(const std::string &s) {
    if (s.empty()) return {};
#ifdef _WIN32
    return fs::u8path(s).wstring();
#else
    std::wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        uint8_t b = static_cast<uint8_t>(s[i]);
        if (b < 0x80u) {
            out.push_back(static_cast<wchar_t>(b));
            ++i;
        } else if ((b & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            uint32_t cp = ((b & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 2;
        } else if ((b & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            uint32_t cp = ((b & 0x0Fu) << 12) |
                          ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                          (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 3;
        } else if ((b & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            uint32_t cp = ((b & 0x07u) << 18) |
                          ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                          ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) |
                          (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 4;
        } else {
            ++i;
        }
    }
    return out;
#endif
}

std::wstring slab_path_to_wide(const fs::path &p) {
#ifdef _WIN32
    return p.wstring();
#else
    return slab_utf8_to_wide(p.string());
#endif
}

void scan_slab_dir_rec(const fs::path &base_dir,
                       Backend *slab,
                       const std::wstring &rel_w,
                       const std::string &rel_prefix,
                       const std::vector<std::string> &excludes,
                       std::vector<CowChange> *out,
                       bool record_unverified_deletes = false) {
    std::vector<DirEntry> entries;
    if (slab->readdir(rel_w, &entries) != 0) return;
    std::error_code ec;
    bool is_opaque = false;
    std::unordered_set<std::string> present_names;
    for (const auto &de : entries) {
        const std::string fname = slab_wide_to_utf8(de.name);
        if (fname.empty()) continue;
        if (fname == ".opaque" || fname == kOpaqueWhiteout) {
            is_opaque = true;
            continue;
        }
        if (fname.find(".cowtmp.") != std::string::npos) continue;
        if (fname.size() > 7 && fname.compare(fname.size() - 7, 7, ".cowmap") == 0) continue;

        const bool is_dir = (de.attributes & 0x10u) != 0;
        const std::string child_rel = rel_prefix.empty() ? fname : (rel_prefix + "/" + fname);
        if (child_rel == ".git" || child_rel.rfind(".git/", 0) == 0) continue;

        // Whiteout prefix (.wh.<name>) or suffix (<name>.wh)
        std::string orig_name;
        if (!is_dir && fname.rfind(kWhiteoutPrefix, 0) == 0 && fname.size() > 4) {
            orig_name = fname.substr(4);
        } else if (!is_dir && fname.size() > 3 && fname.compare(fname.size() - 3, 3, kWhiteoutSuffix) == 0) {
            orig_name = fname.substr(0, fname.size() - 3);
        }
        if (!orig_name.empty()) {
            const std::string orig_rel = rel_prefix.empty() ? orig_name : (rel_prefix + "/" + orig_name);
            if (is_under_submount_prefix(orig_rel, excludes)) continue;
            if (record_unverified_deletes ||
                (!base_dir.empty() && fs::exists(fs::symlink_status(base_dir / orig_rel, ec)))) {
                CowChange ch;
                ch.rel_path = orig_rel;
                ch.kind = ChangeKind::Deleted;
                out->push_back(std::move(ch));
            }
            continue;
        }
        if (is_under_submount_prefix(child_rel, excludes)) continue;
        present_names.insert(fname);

        const std::wstring child_w = rel_w.empty() ? de.name : (rel_w + L"\\" + de.name);
        if (is_dir) {
            scan_slab_dir_rec(base_dir, slab, child_w, child_rel, excludes, out, record_unverified_deletes);
        } else {
            CowChange ch;
            ch.rel_path = child_rel;
            ch.size = de.file_size;
            const bool exists_in_base =
                !base_dir.empty() && fs::exists(fs::symlink_status(base_dir / child_rel, ec));
            ch.kind = exists_in_base ? ChangeKind::Modified : ChangeKind::Added;
            out->push_back(std::move(ch));
        }
    }

    if (is_opaque && !base_dir.empty()) {
        const fs::path cur_base = rel_prefix.empty() ? base_dir : (base_dir / rel_prefix);
        if (fs::is_directory(cur_base, ec)) {
            for (const auto &be : fs::directory_iterator(cur_base, ec)) {
                const std::string bname = be.path().filename().string();
                if (rel_prefix.empty() && (bname == ".git" || bname == ".GIT")) continue;
                if (present_names.count(bname) == 0) {
                    const std::string orig_rel = rel_prefix.empty() ? bname : (rel_prefix + "/" + bname);
                    if (is_under_submount_prefix(orig_rel, excludes)) continue;
                    out->push_back({orig_rel, ChangeKind::Deleted, 0});
                }
            }
        }
    }
}

#ifdef _WIN32
std::wstring win_long_wide_path(const fs::path &p) {
    std::error_code ec;
    fs::path abs_p = p.is_absolute() ? p : fs::absolute(p, ec);
    std::wstring w = abs_p.wstring();
    std::replace(w.begin(), w.end(), L'/', L'\\');
    if (w.size() >= 240 && w.rfind(L"\\\\?\\", 0) != 0) {
        if (w.rfind(L"\\\\", 0) == 0) {
            w = L"\\\\?\\UNC\\" + w.substr(2);
        } else {
            w = L"\\\\?\\" + w;
        }
    }
    return w;
}

fs::path win_long_fs_path(const fs::path &p) {
    return fs::path(win_long_wide_path(p));
}

void win_create_parent_dirs(const std::wstring &file_path) {
    const std::size_t last_sep = file_path.find_last_of(L'\\');
    if (last_sep == std::wstring::npos) return;
    const std::wstring dir = file_path.substr(0, last_sep);
    // Start after drive prefix ("C:\" or "\\?\C:\")
    std::size_t start = 0;
    if (dir.rfind(L"\\\\?\\UNC\\", 0) == 0) start = 8;
    else if (dir.rfind(L"\\\\?\\", 0) == 0) start = 7;
    else if (dir.size() >= 3 && dir[1] == L':') start = 3;
    for (std::size_t pos = start; pos < dir.size(); ) {
        std::size_t next = dir.find(L'\\', pos);
        const std::wstring sub = (next == std::wstring::npos) ? dir : dir.substr(0, next);
        if (!sub.empty()) {
            CreateDirectoryW(sub.c_str(), nullptr);
        }
        if (next == std::wstring::npos) break;
        pos = next + 1;
    }
}
#else
const fs::path &win_long_fs_path(const fs::path &p) {
    return p;
}
#endif

bool read_slab_entry_to_file(Backend *slab,
                             const std::string &rel_path,
                             const fs::path &dst,
                             std::string *err_out) {
    std::wstring rel_w = slab_utf8_to_wide(rel_path);
    std::replace(rel_w.begin(), rel_w.end(), L'/', L'\\');
    FileStat st{};
    if (slab->stat(rel_w, &st) != 0) {
        if (err_out) *err_out = "slab stat failed for " + rel_path;
        return false;
    }
#ifdef _WIN32
    const std::wstring dst_w = win_long_wide_path(dst);
    win_create_parent_dirs(dst_w);
    FileHandle fh = nullptr;
    if (slab->open(rel_w, &fh, false) != 0) {
        if (err_out) *err_out = "slab open failed for " + rel_path;
        return false;
    }
    HANDLE h_out = CreateFileW(dst_w.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h_out == INVALID_HANDLE_VALUE) {
        slab->close(fh);
        if (err_out) *err_out = "failed opening output file " + dst.string();
        return false;
    }
    std::vector<char> buf(65536);
    uint64_t off = 0;
    while (off < st.file_size) {
        const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), st.file_size - off));
        size_t got = 0;
        if (slab->read(fh, buf.data(), want, off, &got) != 0) {
            slab->close(fh);
            CloseHandle(h_out);
            DeleteFileW(dst_w.c_str());
            if (err_out) {
                *err_out = "slab read failed for " + rel_path +
                           " (missing external blob in upper.blobs/ or unrecoverable disk corruption)";
            }
            return false;
        }
        if (got == 0) break;
        DWORD written = 0;
        if (!WriteFile(h_out, buf.data(), static_cast<DWORD>(got), &written, nullptr) || written != got) {
            slab->close(fh);
            CloseHandle(h_out);
            DeleteFileW(dst_w.c_str());
            if (err_out) *err_out = "write failed for " + dst.string();
            return false;
        }
        off += got;
    }
    slab->close(fh);
    CloseHandle(h_out);
    return true;
#else
    const fs::path dst_io = win_long_fs_path(dst);
    std::error_code ec;
    fs::create_directories(dst_io.parent_path(), ec);
    if (plyfs::slab_is_symlink_attrs(st.attributes)) {
        std::string target;
        if (plyfs::slab_backend_read_symlink(slab, rel_w, &target) == 0 && !target.empty()) {
            fs::remove(dst_io, ec);
            fs::create_symlink(target, dst_io, ec);
            if (!ec) return true;
        }
    }
    FileHandle fh = nullptr;
    if (slab->open(rel_w, &fh, false) != 0) {
        if (err_out) *err_out = "slab open failed for " + rel_path;
        return false;
    }
    std::ofstream ofs(dst_io, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        slab->close(fh);
        if (err_out) *err_out = "failed opening output file " + dst.string();
        return false;
    }
    std::vector<char> buf(65536);
    uint64_t off = 0;
    while (off < st.file_size) {
        const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), st.file_size - off));
        size_t got = 0;
        if (slab->read(fh, buf.data(), want, off, &got) != 0) {
            slab->close(fh);
            ofs.close();
            fs::remove(dst_io, ec);
            if (err_out) {
                *err_out = "slab read failed for " + rel_path +
                           " (missing external blob in upper.blobs/ or unrecoverable disk corruption)";
            }
            return false;
        }
        if (got == 0) break;
        ofs.write(buf.data(), static_cast<std::streamsize>(got));
        if (!ofs) {
            slab->close(fh);
            ofs.close();
            fs::remove(dst_io, ec);
            if (err_out) *err_out = "write failed for " + dst.string();
            return false;
        }
        off += got;
    }
    slab->close(fh);
    ofs.close();
    if (plyfs::slab_has_posix_mode(st.attributes)) {
        const uint32_t pm = plyfs::slab_decode_posix_mode(st.attributes, false);
        ::chmod(dst_io.c_str(), static_cast<mode_t>(pm));
    }
    return true;
#endif
}
#endif

bool scan_cow_changes(const fs::path &base_dir,
                      const fs::path &cow_dir,
                      std::vector<CowChange> *out,
                      std::string *err_out,
                      const std::vector<std::string> &exclude_prefixes) {
    if (!out) return false;
    out->clear();
    const std::vector<std::string> excludes = resolve_effective_excludes(cow_dir, exclude_prefixes);
    std::error_code ec;
#ifdef __APPLE__
    fs::path apfs_view, apfs_base;
    if (is_apfs_workspace(cow_dir, &apfs_view, &apfs_base)) {
        scan_apfs_diff_rec(apfs_base, apfs_view, {}, excludes, out);
        std::sort(out->begin(), out->end(), [](const CowChange &a, const CowChange &b) {
            return a.rel_path < b.rel_path;
        });
        return true;
    }
#endif
    BlockOverlayContext bctx;
    if (resolve_block_overlay_context(cow_dir, &bctx)) {
        if (!bctx.mounted) {
            if (err_out) {
                *err_out = "block-overlay workspace is unmounted (" + bctx.view_dir.string() +
                           "); run `cowgit mount <id>` first before diff/apply";
            }
            return false;
        }
        if (bctx.kind == EntryKind::Repo || !bctx.include_dirty || base_dir.empty()) {
            if (!scan_git_porcelain_changes(bctx.view_dir, bctx.git_dir, excludes, out, err_out)) {
                return false;
            }
        } else {
            std::error_code tec;
            fs::file_time_type t0{};
            const bool has_t0 = !bctx.state_json.empty() && fs::exists(bctx.state_json, tec);
            if (has_t0) t0 = fs::last_write_time(bctx.state_json, tec);
            scan_view_diff_rec(base_dir, bctx.view_dir, {}, has_t0 && !tec, t0, excludes, out);
        }
        std::sort(out->begin(), out->end(), [](const CowChange &a, const CowChange &b) {
            return a.rel_path < b.rel_path;
        });
        return true;
    }
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (is_slab_upper_cow(cow_dir)) {
        auto slab = plyfs::make_slab_backend_readonly(slab_path_to_wide(cow_dir));
        if (!slab) {
            if (err_out) *err_out = "failed opening slab upper: " + cow_dir.string();
            return false;
        }
        scan_slab_dir_rec(base_dir, slab.get(), L"", {}, excludes, out);
        std::sort(out->begin(), out->end(), [](const CowChange &a, const CowChange &b) {
            return a.rel_path < b.rel_path;
        });
        return true;
    }
#endif
    if (!fs::is_directory(cow_dir, ec)) return true;
    scan_dir_rec(base_dir, cow_dir, {}, excludes, out);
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
                     const std::vector<std::string> &exclude_prefixes) {
    std::vector<CowChange> changes;
    if (!scan_cow_changes(base_dir, cow_dir, &changes, err_out, exclude_prefixes)) return false;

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
#ifdef PLYFS_HAVE_SLAB_BACKEND
        std::unique_ptr<Backend> slab_ro;
        if (is_slab_upper_cow(cow_dir)) {
            slab_ro = plyfs::make_slab_backend_readonly(slab_path_to_wide(cow_dir));
        }
#endif
        os << "\n";
        for (const auto &c : changes) {
            if (c.kind == ChangeKind::Deleted) {
                os << "--- a/" << c.rel_path << "\n+++ /dev/null\n@@ deleted @@\n";
                continue;
            }
            const fs::path old_p = (c.kind == ChangeKind::Modified && !old_root.empty())
                                       ? (old_root / c.rel_path)
#ifdef _WIN32
                                       : fs::path("NUL");
#else
                                       : fs::path("/dev/null");
#endif
#ifdef PLYFS_HAVE_SLAB_BACKEND
            if (slab_ro) {
                std::error_code tec;
                const fs::path tmp_diff =
                    fs::temp_directory_path(tec) / ("cowgit_slab_diff_" + generate_short_id(c.rel_path));
                if (read_slab_entry_to_file(slab_ro.get(), c.rel_path, tmp_diff, err_out)) {
                    auto r = run_process({"git", "diff", "--no-index", "--no-color",
                                          old_p.string(), tmp_diff.string()});
                    if (!r.stdout_str.empty()) {
                        os << r.stdout_str;
                    }
                    fs::remove(tmp_diff, tec);
                }
                continue;
            }
#endif
            const fs::path new_p = src_root / c.rel_path;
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
                            std::string *err_out,
                            const std::vector<std::string> &exclude_prefixes) {
    if (conflicts_out) conflicts_out->clear();
    std::error_code ec;
    if (baseline_marker_file.empty() || !fs::exists(baseline_marker_file, ec)) {
        return true;
    }
    const auto baseline_mtime = fs::last_write_time(baseline_marker_file, ec);
    if (ec) return true;

    const std::vector<std::string> excludes = resolve_effective_excludes(cow_dir, exclude_prefixes);
    std::vector<CowChange> changes;
    if (!scan_cow_changes(base_dir, cow_dir, &changes, err_out, excludes)) {
        return false;
    }
    for (const auto &c : changes) {
        if (c.rel_path == ".git" || c.rel_path.rfind(".git/", 0) == 0) continue;
        if (is_under_submount_prefix(c.rel_path, excludes)) continue;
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
                       const std::vector<std::string> &exclude_prefixes) {
    const std::vector<std::string> excludes = resolve_effective_excludes(cow_dir, exclude_prefixes);
    std::vector<CowChange> changes;
    if (!scan_cow_changes(base_dir, cow_dir, &changes, err_out, excludes)) return false;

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
#ifdef PLYFS_HAVE_SLAB_BACKEND
    std::unique_ptr<Backend> slab_ro;
    if (is_slab_upper_cow(cow_dir)) {
        slab_ro = plyfs::make_slab_backend_readonly(slab_path_to_wide(cow_dir));
        if (!slab_ro) {
            if (err_out) *err_out = "failed opening slab upper for apply: " + cow_dir.string();
            return false;
        }
    }
#endif
    for (const auto &c : changes) {
        if (c.rel_path == ".git" || c.rel_path.rfind(".git/", 0) == 0) continue;
        if (is_under_submount_prefix(c.rel_path, excludes)) continue;
        if (dry_run) continue;

        const fs::path dst = target_dir / c.rel_path;
        if (c.kind == ChangeKind::Deleted) {
            remove_all_force(dst, ec);
            if (ec) {
                if (err_out) *err_out = "failed deleting " + dst.string() + ": " + ec.message();
                return false;
            }
        } else {
#ifdef PLYFS_HAVE_SLAB_BACKEND
            if (slab_ro) {
                if (fs::exists(dst, ec)) remove_all_force(dst, ec);
                if (!read_slab_entry_to_file(slab_ro.get(), c.rel_path, dst, err_out)) {
                    return false;
                }
                continue;
            }
#endif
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
                           std::string *err_out,
                           bool restore_head) {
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
    if (restore_head && !git_dir.empty() && read_text_file(snap_dir / "meta.json", &txt)) {
        std::string hc;
        if (json::get_string(txt, "head_commit", &hc) && !hc.empty()) {
            run_process({"git", "--git-dir", git_dir.string(), "update-ref", "--no-deref", "HEAD", hc});
            run_process({"git", "--git-dir", git_dir.string(), "read-tree", "HEAD"});
        }
    }
    return true;
}

bool delete_cow_snapshot(const fs::path &snapshots_dir,
                         const std::string &snapshot_id,
                         std::string *err_out) {
    if (snapshot_id.empty()) {
        if (err_out) *err_out = "missing snapshot id";
        return false;
    }
    std::error_code ec;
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
    remove_all_force(snap_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed deleting snapshot: " + ec.message();
        return false;
    }
    return true;
}

namespace {

bool resolve_submount_reset_targets(const fs::path &cow_dir,
                                    const std::vector<std::string> &env_submounts,
                                    const std::string &mount_prefix,
                                    std::vector<std::string> *targets_out,
                                    std::string *err_out) {
    if (is_block_overlay_cow(cow_dir)) {
        if (err_out) *err_out = "env submount reset is not supported for block-overlay workspaces";
        return false;
    }
#ifdef __APPLE__
    if (is_apfs_workspace(cow_dir, nullptr, nullptr)) {
        if (err_out) *err_out = "env submount reset is not yet supported for APFS clone workspaces";
        return false;
    }
#endif
    const std::vector<std::string> all = resolve_effective_excludes(cow_dir, env_submounts);
    if (all.empty()) {
        if (err_out) *err_out = "workspace has no configured env submounts";
        return false;
    }
    if (mount_prefix.empty()) {
        if (targets_out) *targets_out = all;
        return true;
    }
    const std::string want = fold_path_for_match(mount_prefix);
    if (want.empty()) {
        if (err_out) *err_out = "invalid env submount prefix: " + mount_prefix;
        return false;
    }
    for (const auto &pfx : all) {
        if (fold_path_for_match(pfx) == want) {
            if (targets_out) *targets_out = {pfx};
            return true;
        }
    }
    if (err_out) *err_out = "env submount not found in workspace: " + mount_prefix;
    return false;
}

void collect_submount_upper_paths(const fs::path &cow_dir,
                                  const std::vector<std::string> &targets,
                                  std::vector<fs::path> *paths_out) {
    std::error_code ec;
    for (const auto &pfx : targets) {
        const fs::path target = cow_dir / pfx;
        const fs::path parent = target.parent_path();
        const std::string leaf = target.filename().string();
        const fs::path candidates[3] = {
            target,
            parent / (std::string(kWhiteoutPrefix) + leaf),
            parent / (leaf + kWhiteoutSuffix),
        };
        for (const auto &cand : candidates) {
            if (fs::exists(fs::symlink_status(cand, ec))) {
                paths_out->push_back(cand);
            }
        }
    }
}

#ifdef PLYFS_HAVE_SLAB_BACKEND
std::wstring to_slab_rel_w(const std::string &pfx) {
    std::wstring w = slab_utf8_to_wide(pfx);
    std::replace(w.begin(), w.end(), L'/', L'\\');
    while (!w.empty() && w.front() == L'\\') w.erase(w.begin());
    while (!w.empty() && w.back() == L'\\') w.pop_back();
    return w;
}

void collect_slab_submount_paths(Backend *slab,
                                 const std::vector<std::string> &targets,
                                 std::vector<std::wstring> *paths_out) {
    for (const auto &pfx : targets) {
        const std::wstring target = to_slab_rel_w(pfx);
        if (target.empty()) continue;
        const size_t slash = target.rfind(L'\\');
        const std::wstring parent = (slash == std::wstring::npos) ? L"" : target.substr(0, slash);
        const std::wstring leaf = (slash == std::wstring::npos) ? target : target.substr(slash + 1);
        const std::wstring wh_pre = parent.empty()
            ? (L".wh." + leaf)
            : (parent + L"\\.wh." + leaf);
        const std::wstring wh_suf = target + L".wh";
        const std::wstring cands[3] = {target, wh_pre, wh_suf};
        for (const auto &c : cands) {
            if (slab->path_exists(c)) {
                paths_out->push_back(c);
            }
        }
    }
}

bool remove_slab_tree_rec(Backend *slab, const std::wstring &rel_w) {
    FileStat st{};
    if (slab->stat(rel_w, &st) != 0) return true;
    if (!st.is_directory) {
        return slab->unlink(rel_w) == 0;
    }
    std::vector<DirEntry> entries;
    if (slab->readdir(rel_w, &entries) != 0) return false;
    for (const auto &de : entries) {
        const std::wstring child = rel_w.empty() ? de.name : (rel_w + L"\\" + de.name);
        if (!remove_slab_tree_rec(slab, child)) return false;
    }
    return slab->rmdir(rel_w) == 0;
}
#endif

} // namespace

bool inspect_env_submount_upper(const fs::path &cow_dir,
                                const std::vector<std::string> &env_submounts,
                                const std::string &mount_prefix,
                                std::vector<std::string> *targets_out,
                                bool *had_changes_out,
                                std::string *err_out) {
    std::vector<std::string> targets;
    if (!resolve_submount_reset_targets(cow_dir, env_submounts, mount_prefix, &targets, err_out)) {
        return false;
    }
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (is_slab_upper_cow(cow_dir)) {
        auto slab = plyfs::make_slab_backend_readonly(slab_path_to_wide(cow_dir));
        std::vector<std::wstring> existing_slab;
        if (slab) {
            collect_slab_submount_paths(slab.get(), targets, &existing_slab);
        }
        if (targets_out) *targets_out = std::move(targets);
        if (had_changes_out) *had_changes_out = !existing_slab.empty();
        return true;
    }
#endif
    std::vector<fs::path> existing;
    collect_submount_upper_paths(cow_dir, targets, &existing);
    if (targets_out) *targets_out = std::move(targets);
    if (had_changes_out) *had_changes_out = !existing.empty();
    return true;
}

bool detach_env_submount_upper(const fs::path &cow_dir,
                               const std::vector<std::string> &env_submounts,
                               const std::string &mount_prefix,
                               SubmountResetResult *out,
                               std::string *err_out) {
    if (!out) return false;
    *out = {};
    const auto t0 = std::chrono::steady_clock::now();

    std::vector<std::string> targets;
    if (!resolve_submount_reset_targets(cow_dir, env_submounts, mount_prefix, &targets, err_out)) {
        return false;
    }
    out->reset_prefixes = targets;

#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (is_slab_upper_cow(cow_dir)) {
        auto slab = plyfs::make_slab_backend(slab_path_to_wide(cow_dir));
        if (!slab) {
            if (err_out) *err_out = "failed opening slab upper for env reset: " + cow_dir.string();
            return false;
        }
        std::vector<std::wstring> existing_slab;
        collect_slab_submount_paths(slab.get(), targets, &existing_slab);
        if (existing_slab.empty()) {
            out->had_changes = false;
            out->stage_ms = std::chrono::duration<double, std::milli>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
            return true;
        }
        for (const auto &rel_w : existing_slab) {
            if (!remove_slab_tree_rec(slab.get(), rel_w)) {
                if (err_out) *err_out = "failed clearing slab env submount path";
                return false;
            }
        }
        out->had_changes = true;
        out->stage_ms = std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        return true;
    }
#endif

    std::vector<fs::path> existing;
    collect_submount_upper_paths(cow_dir, targets, &existing);
    if (existing.empty()) {
        out->had_changes = false;
        out->stage_ms = std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        return true;
    }

    std::error_code ec;
    const fs::path reclaim_root = cow_dir.parent_path() / ".reclaim";
    const fs::path reclaim_dir = reclaim_root / ("env-" + generate_short_id(cow_dir.string() + now_utc_str()));
    fs::create_directories(reclaim_dir, ec);
    if (ec) {
        if (err_out) *err_out = "failed creating reclaim staging dir: " + ec.message();
        return false;
    }

    std::vector<std::pair<fs::path, fs::path>> moved;
    moved.reserve(existing.size());
    for (std::size_t i = 0; i < existing.size(); ++i) {
        const fs::path &src = existing[i];
        const fs::path dst = reclaim_dir / (std::to_string(i) + "-" + src.filename().string());
        fs::rename(src, dst, ec);
        if (ec) {
            const std::string msg = "failed detaching " + src.string() + ": " + ec.message();
            // Roll back any already-moved entries so upper state stays consistent.
            for (auto it = moved.rbegin(); it != moved.rend(); ++it) {
                std::error_code rec;
                fs::rename(it->second, it->first, rec);
            }
            std::error_code rec;
            fs::remove(reclaim_dir, rec);
            if (err_out) *err_out = msg;
            return false;
        }
        moved.emplace_back(src, dst);
    }

    out->had_changes = true;
    out->reclaim_dir = reclaim_dir;
    out->stage_ms = std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
    return true;
}

bool reclaim_detached_submount(const fs::path &reclaim_dir,
                               double *reclaim_ms_out,
                               std::string *err_out) {
    const auto t0 = std::chrono::steady_clock::now();
    if (reclaim_dir.empty()) {
        if (reclaim_ms_out) *reclaim_ms_out = 0.0;
        return true;
    }
    std::error_code ec;
    if (fs::exists(fs::symlink_status(reclaim_dir, ec))) {
        remove_all_force(reclaim_dir, ec);
        if (ec) {
            if (err_out) *err_out = "failed reclaiming " + reclaim_dir.string() + ": " + ec.message();
            return false;
        }
    }
    std::error_code pec;
    fs::remove(reclaim_dir.parent_path(), pec); // remove .reclaim parent if empty
    if (reclaim_ms_out) {
        *reclaim_ms_out = std::chrono::duration<double, std::milli>(
                              std::chrono::steady_clock::now() - t0)
                              .count();
    }
    return true;
}

bool salvage_cow_changes(const fs::path &base_dir,
                         const fs::path &cow_or_slab_path,
                         const fs::path &out_dir,
                         const fs::path &patch_file,
                         bool include_submounts,
                         SalvageResult *out,
                         std::string *err_out,
                         const std::vector<std::string> &exclude_prefixes) {
    if (!out) return false;
    *out = {};
    out->out_dir = out_dir;
    out->patch_file = patch_file;

    std::error_code ec;
    if (cow_or_slab_path.empty() || !fs::exists(cow_or_slab_path, ec)) {
        if (err_out) *err_out = "salvage source does not exist: " + cow_or_slab_path.string();
        return false;
    }

    const fs::path effective_cow_dir =
        fs::is_regular_file(cow_or_slab_path, ec) ? cow_or_slab_path.parent_path() : cow_or_slab_path;
    const std::vector<std::string> excludes =
        include_submounts ? std::vector<std::string>{}
                          : resolve_effective_excludes(effective_cow_dir, exclude_prefixes);

    std::vector<CowChange> changes;
#ifdef PLYFS_HAVE_SLAB_BACKEND
    std::unique_ptr<Backend> slab_ro;
    if (is_slab_upper_cow(cow_or_slab_path)) {
        out->backend_kind = "slab";
        slab_ro = plyfs::make_slab_backend_readonly(slab_path_to_wide(cow_or_slab_path));
        if (!slab_ro) {
            if (err_out) {
                *err_out = "failed opening SlabUpper for offline salvage: " + cow_or_slab_path.string();
            }
            return false;
        }
        plyfs::SlabStats st{};
        if (plyfs::slab_backend_stats(slab_ro.get(), &st)) {
            out->loaded_from_footer = st.loaded_from_footer;
        }
        scan_slab_dir_rec(base_dir, slab_ro.get(), L"", {}, excludes, &changes, base_dir.empty());
    } else
#endif
    if (fs::is_directory(cow_or_slab_path, ec)) {
        if (has_block_overlay_file(cow_or_slab_path)) {
            if (err_out) {
                *err_out = "block-overlay image cannot be salvaged driver-free; mount it first and use `cowgit restore`";
            }
            return false;
        }
        out->backend_kind = "ntfs";
        // For raw loose-dir salvage without base_dir, also capture whiteouts directly
        if (base_dir.empty()) {
            // Walk manually so whiteouts are recorded even without base_dir
            std::function<void(const fs::path &)> walk = [&](const fs::path &rel_dir) {
                const fs::path cur = rel_dir.empty() ? cow_or_slab_path : (cow_or_slab_path / rel_dir);
                std::error_code wec;
                for (const auto &e : fs::directory_iterator(cur, wec)) {
                    const std::string name = e.path().filename().string();
                    if (rel_dir.empty() && (name == ".git" || name == ".GIT")) continue;
                    if (name == kOpaqueWhiteout || name == ".opaque") continue;
                    if (name.find(".cowtmp.") != std::string::npos) continue;
                    if (name.size() > 7 && name.compare(name.size() - 7, 7, ".cowmap") == 0) continue;
                    std::string wh_target;
                    if (name.rfind(kWhiteoutPrefix, 0) == 0 && name.size() > 4) {
                        wh_target = name.substr(4);
                    } else if (name.size() > 3 && name.compare(name.size() - 3, 3, kWhiteoutSuffix) == 0) {
                        wh_target = name.substr(0, name.size() - 3);
                    }
                    if (!wh_target.empty()) {
                        const fs::path target_rel = rel_dir.empty() ? fs::path(wh_target) : (rel_dir / wh_target);
                        const std::string target_str = to_generic_string(target_rel);
                        if (!is_under_submount_prefix(target_str, excludes)) {
                            changes.push_back({target_str, ChangeKind::Deleted, 0});
                        }
                        continue;
                    }
                    const fs::path child_rel = rel_dir.empty() ? fs::path(name) : (rel_dir / name);
                    const std::string child_str = to_generic_string(child_rel);
                    if (is_under_submount_prefix(child_str, excludes)) continue;
                    const auto st = fs::symlink_status(e.path(), wec);
                    if (fs::is_directory(st)) {
                        walk(child_rel);
                    } else {
                        const uint64_t sz = fs::is_regular_file(st) ? fs::file_size(e.path(), wec) : 0;
                        changes.push_back({child_str, ChangeKind::Added, sz});
                    }
                }
            };
            walk({});
        } else {
            scan_dir_rec(base_dir, cow_or_slab_path, {}, excludes, &changes);
        }
    } else {
        if (err_out) {
            *err_out = "unsupported salvage target (expected cow directory or upper.slab): " +
                       cow_or_slab_path.string();
        }
        return false;
    }

    std::sort(changes.begin(), changes.end(), [](const CowChange &a, const CowChange &b) {
        return a.rel_path < b.rel_path;
    });
    if (changes.empty() && out->backend_kind.empty()) {
        out->backend_kind = "empty";
    }

    for (const auto &c : changes) {
        if (c.kind == ChangeKind::Deleted) {
            ++out->deletions_recorded;
        }
    }

    // Export files when out_dir is requested (best-effort: continue salvaging healthy files even if one external blob is missing)
    std::set<std::string> failed_paths;
    if (!out_dir.empty()) {
        fs::create_directories(out_dir, ec);
        if (ec) {
            if (err_out) *err_out = "failed creating salvage output dir: " + ec.message();
            return false;
        }
        uint64_t attempted = 0;
        std::string last_file_err;
        for (const auto &c : changes) {
            if (c.kind == ChangeKind::Deleted) continue;
            ++attempted;
            const fs::path dst = out_dir / fs::u8path(c.rel_path);
            const fs::path dst_io = win_long_fs_path(dst);
            fs::create_directories(dst_io.parent_path(), ec);
#ifdef PLYFS_HAVE_SLAB_BACKEND
            if (slab_ro) {
                std::string f_err;
                if (!read_slab_entry_to_file(slab_ro.get(), c.rel_path, dst, &f_err)) {
                    ++out->files_failed;
                    failed_paths.insert(c.rel_path);
                    last_file_err = f_err;
                    out->warnings.push_back(f_err);
                    continue;
                }
                ++out->files_exported;
                out->total_bytes += c.size;
                continue;
            }
#endif
            const fs::path src = cow_or_slab_path / fs::u8path(c.rel_path);
            fs::path cowmap_p;
            if (has_cowmap_sidecar(src, &cowmap_p)) {
                const fs::path base_f = base_dir.empty() ? fs::path{} : (base_dir / fs::u8path(c.rel_path));
                std::string f_err;
                if (!materialize_sparse_cow_to_file(base_f, src, cowmap_p, dst, &f_err)) {
                    ++out->files_failed;
                    failed_paths.insert(c.rel_path);
                    last_file_err = f_err;
                    out->warnings.push_back(f_err);
                    continue;
                }
            } else {
                const auto st = fs::symlink_status(src, ec);
                if (fs::is_symlink(st)) {
                    const fs::path target = fs::read_symlink(src, ec);
                    fs::remove(dst, ec);
                    fs::create_symlink(target, dst, ec);
                } else {
                    fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
                }
                if (ec) {
                    const std::string f_err = "failed exporting " + c.rel_path + ": " + ec.message();
                    ++out->files_failed;
                    failed_paths.insert(c.rel_path);
                    last_file_err = f_err;
                    out->warnings.push_back(f_err);
                    ec.clear();
                    continue;
                }
            }
            ++out->files_exported;
            out->total_bytes += c.size;
        }
        if (attempted > 0 && out->files_exported == 0 && out->files_failed == attempted) {
            if (err_out) *err_out = last_file_err.empty() ? "all salvage file exports failed" : last_file_err;
            return false;
        }

        // Write human-readable manifest recording all exported files, failed files, and deletions
        out->manifest_file = out_dir / "SALVAGE_MANIFEST.txt";
        std::ostringstream man;
        man << "# CowGit Offline Salvage Manifest\n"
            << "# Generated : " << now_utc_str() << "\n"
            << "# Source    : " << to_generic_string(cow_or_slab_path) << "\n"
            << "# Backend   : " << out->backend_kind << "\n"
            << "# Exported  : " << out->files_exported << " file(s) (" << out->total_bytes << " bytes)\n"
            << "# Failed    : " << out->files_failed << " file(s)\n"
            << "# Deletions : " << out->deletions_recorded << " path(s) (recorded below; not auto-deleted)\n\n";
        for (const auto &c : changes) {
            const bool is_failed = (failed_paths.find(c.rel_path) != failed_paths.end());
            const char tag = is_failed ? '!'
                             : (c.kind == ChangeKind::Added ? 'A'
                                : (c.kind == ChangeKind::Deleted ? 'D' : 'M'));
            man << tag << "  " << c.rel_path;
            if (is_failed) {
                man << "  [FAILED: missing external blob or unreadable data]";
            } else if (c.kind != ChangeKind::Deleted) {
                man << "  (" << c.size << " B)";
            }
            man << "\n";
        }
        if (!write_text_file_atomic(out->manifest_file, man.str(), err_out)) {
            return false;
        }
    }

    // Generate unified .patch file when requested
    if (!patch_file.empty()) {
        std::ostringstream patch;
        for (const auto &c : changes) {
            if (c.kind == ChangeKind::Deleted) {
                const fs::path old_p = (!base_dir.empty() && fs::is_regular_file(base_dir / fs::u8path(c.rel_path), ec))
                                           ? (base_dir / fs::u8path(c.rel_path))
                                           : fs::path{};
                if (!old_p.empty()) {
#ifdef _WIN32
                    const std::string devnull = "NUL";
#else
                    const std::string devnull = "/dev/null";
#endif
                    auto dr = run_process({"git", "diff", "--no-index", "--", old_p.string(), devnull});
                    if (!dr.stdout_str.empty()) {
                        std::istringstream iss(dr.stdout_str);
                        std::string line;
                        while (std::getline(iss, line)) {
                            if (line.rfind("diff --git ", 0) == 0) {
                                patch << "diff --git a/" << c.rel_path << " b/" << c.rel_path << "\n";
                            } else if (line.rfind("--- ", 0) == 0) {
                                patch << "--- a/" << c.rel_path << "\n";
                            } else if (line.rfind("+++ ", 0) == 0) {
                                patch << "+++ /dev/null\n";
                            } else {
                                patch << line << "\n";
                            }
                        }
                        continue;
                    }
                }
                patch << "--- a/" << c.rel_path << "\n+++ /dev/null\n";
                continue;
            }
            const bool has_old = !base_dir.empty() &&
                                 fs::is_regular_file(base_dir / fs::u8path(c.rel_path), ec);
            const fs::path old_p = has_old ? (base_dir / fs::u8path(c.rel_path))
#ifdef _WIN32
                                           : fs::path("NUL");
#else
                                           : fs::path("/dev/null");
#endif
            fs::path new_p;
            fs::path tmp_cleanup;
#ifdef PLYFS_HAVE_SLAB_BACKEND
            if (slab_ro) {
                std::error_code tec;
                tmp_cleanup = fs::temp_directory_path(tec) /
                              ("cowgit_salvage_patch_" + generate_short_id(c.rel_path));
                std::string f_err;
                if (!read_slab_entry_to_file(slab_ro.get(), c.rel_path, tmp_cleanup, &f_err)) {
                    if (failed_paths.insert(c.rel_path).second) {
                        ++out->files_failed;
                        out->warnings.push_back(f_err);
                    }
                    continue;
                }
                new_p = tmp_cleanup;
            } else
#endif
            {
                const fs::path src = cow_or_slab_path / fs::u8path(c.rel_path);
                fs::path cowmap_p;
                if (has_cowmap_sidecar(src, &cowmap_p)) {
                    std::error_code tec;
                    tmp_cleanup = fs::temp_directory_path(tec) /
                                  ("cowgit_salvage_patch_" + generate_short_id(c.rel_path));
                    const fs::path base_f = base_dir.empty() ? fs::path{} : (base_dir / fs::u8path(c.rel_path));
                    if (!materialize_sparse_cow_to_file(base_f, src, cowmap_p, tmp_cleanup, err_out)) {
                        return false;
                    }
                    new_p = tmp_cleanup;
                } else {
                    new_p = src;
                }
            }
            auto dr = run_process({"git", "diff", "--no-index", "--", old_p.string(), new_p.string()});
            if (!tmp_cleanup.empty()) {
                std::error_code rec;
                fs::remove(tmp_cleanup, rec);
            }
            if (!dr.stdout_str.empty()) {
                // Rewrite absolute paths in git diff --no-index headers to clean a/<rel> b/<rel>
                std::istringstream iss(dr.stdout_str);
                std::string line;
                while (std::getline(iss, line)) {
                    if (line.rfind("diff --git ", 0) == 0) {
                        patch << "diff --git a/" << c.rel_path << " b/" << c.rel_path << "\n";
                    } else if (line.rfind("--- ", 0) == 0) {
                        patch << "--- " << (has_old ? ("a/" + c.rel_path) : "/dev/null") << "\n";
                    } else if (line.rfind("+++ ", 0) == 0) {
                        patch << "+++ b/" << c.rel_path << "\n";
                    } else {
                        patch << line << "\n";
                    }
                }
            }
        }
        if (!write_text_file_atomic(patch_file, patch.str(), err_out)) {
            return false;
        }
        out->patch_written = true;
    }

    out->changes = std::move(changes);
    return true;
}

bool prune_upper_paths(const fs::path &cow_dir,
                       const std::vector<std::string> &rel_paths,
                       std::size_t *removed_count_out,
                       std::string *err_out) {
    if (removed_count_out) *removed_count_out = 0;
    if (rel_paths.empty() || cow_dir.empty()) return true;
    std::error_code ec;
    if (!fs::exists(cow_dir, ec)) return true;

    std::size_t removed = 0;
#ifdef PLYFS_HAVE_SLAB_BACKEND
    if (is_slab_upper_cow(cow_dir)) {
        auto slab = plyfs::make_slab_backend(slab_path_to_wide(cow_dir));
        if (!slab) {
            if (err_out) *err_out = "failed opening SlabUpper for shadow prune: " + cow_dir.string();
            return false;
        }
        auto prune_empty_slab_parents = [&](std::wstring parent_w) {
            while (!parent_w.empty()) {
                std::vector<DirEntry> entries;
                if (slab->readdir(parent_w, &entries) != 0 || !entries.empty()) break;
                if (slab->rmdir(parent_w) != 0) break;
                const size_t sep = parent_w.find_last_of(L'\\');
                if (sep == std::wstring::npos) break;
                parent_w.resize(sep);
            }
        };
        for (const auto &raw_rel : rel_paths) {
            const std::string norm = normalize_rel_prefix(raw_rel);
            if (norm.empty() || norm == ".git" || norm.rfind(".git/", 0) == 0) continue;
            std::wstring rel_w = slab_utf8_to_wide(norm);
            std::replace(rel_w.begin(), rel_w.end(), L'/', L'\\');
            const size_t sep = rel_w.find_last_of(L'\\');
            const std::wstring parent_w = (sep == std::wstring::npos) ? L"" : rel_w.substr(0, sep);
            const std::wstring leaf_w = (sep == std::wstring::npos) ? rel_w : rel_w.substr(sep + 1);
            const std::wstring wh_prefix = parent_w.empty() ? (L".wh." + leaf_w) : (parent_w + L"\\.wh." + leaf_w);
            const std::wstring wh_suffix = rel_w + L".wh";
            const std::wstring cowmap_w = rel_w + L".cowmap";

            bool touched = false;
            if (slab->unlink(rel_w) == 0) { ++removed; touched = true; }
            if (slab->unlink(wh_prefix) == 0) { ++removed; touched = true; }
            if (slab->unlink(wh_suffix) == 0) { ++removed; touched = true; }
            (void)slab->unlink(cowmap_w);
            if (touched && !parent_w.empty()) {
                prune_empty_slab_parents(parent_w);
            }
        }
        (void)plyfs::slab_backend_write_footer(slab.get());
        if (removed_count_out) *removed_count_out = removed;
        return true;
    }
#endif

    for (const auto &raw_rel : rel_paths) {
        const std::string norm = normalize_rel_prefix(raw_rel);
        if (norm.empty() || norm == ".git" || norm.rfind(".git/", 0) == 0) continue;
        const fs::path rel_p = fs::u8path(norm);
        const fs::path target = cow_dir / rel_p;
        const fs::path parent = target.parent_path();
        const std::string leaf = rel_p.filename().string();
        const fs::path wh_prefix = parent / (std::string(kWhiteoutPrefix) + leaf);
        const fs::path wh_suffix = parent / (leaf + kWhiteoutSuffix);
        const fs::path cowmap = target.string() + ".cowmap";

        auto rm_one = [&](const fs::path &p) -> bool {
            std::error_code rec;
            const auto st = fs::symlink_status(p, rec);
            if (!fs::exists(st)) return false;
            remove_all_force(p, rec);
            if (rec && fs::is_directory(st)) {
                // Issue #48 item 3: if removing a submount/busy dir root returns EBUSY,
                // gracefully fall back to emptying its contents in place.
                if (rec == std::errc::device_or_resource_busy) {
                    std::string cerr;
                    return clear_directory_contents(p, &cerr);
                }
            }
            return !rec;
        };
        bool touched = false;
        if (rm_one(target)) { ++removed; touched = true; }
        if (rm_one(wh_prefix)) { ++removed; touched = true; }
        if (rm_one(wh_suffix)) { ++removed; touched = true; }
        (void)rm_one(cowmap);
        if (touched) {
            fs::path cur = parent;
            while (!cur.empty() && cur != cow_dir) {
                std::error_code rec;
                if (!fs::is_empty(cur, rec) || rec) break;
                if (!fs::remove(cur, rec) || rec) break;
                cur = cur.parent_path();
            }
        }
    }
    if (removed_count_out) *removed_count_out = removed;
    return true;
}

bool wipe_upper_fast(const fs::path &cow_dir, std::string *err_out) {
    if (cow_dir.empty()) return true;
    return clear_directory_contents(cow_dir, err_out);
}

} // namespace cowgit
