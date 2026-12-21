/**
 * @file cowgit_engine_macos.cpp
 *
 * macOS CowGit engine backed by native APFS `clonefile(2)`.
 * Zero kext, zero SIP disablement, Universal arm64 + x86_64.
 *
 * Pure MIT.
 */

#include "cowgit_engine.h"
#include "cowgit_git.h"

#include <copyfile.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstring>
#include <string>
#include <vector>

namespace cowgit {

namespace {

bool clone_tree_apfs_or_copy(const fs::path &src,
                             const fs::path &dst,
                             std::string *err_out) {
    // Fast path: APFS zero-copy clonefile(2)
    if (::clonefile(src.c_str(), dst.c_str(), CLONE_NOFOLLOW) == 0) {
        return true;
    }
    const int clone_err = errno;
    // Fallback for non-APFS volumes (e.g. HFS+/exFAT/network) via copyfile(3)
    if (clone_err == ENOTSUP || clone_err == EXDEV || clone_err == EINVAL) {
        copyfile_state_t st = ::copyfile_state_alloc();
        const int rc = ::copyfile(src.c_str(), dst.c_str(), st,
                                  COPYFILE_ALL | COPYFILE_RECURSIVE | COPYFILE_NOFOLLOW);
        ::copyfile_state_free(st);
        if (rc == 0) return true;
        if (err_out) {
            *err_out = "copyfile fallback failed (" + src.string() + " -> " + dst.string() +
                       "): " + std::strerror(errno);
        }
        return false;
    }
    if (err_out) {
        *err_out = "clonefile failed (" + src.string() + " -> " + dst.string() +
                   "): " + std::strerror(clone_err);
    }
    return false;
}

bool clone_dir_contents_excluding_git(const fs::path &src_dir,
                                      const fs::path &dst_dir,
                                      std::string *err_out) {
    std::error_code ec;
    fs::create_directories(dst_dir, ec);
    if (ec) {
        if (err_out) *err_out = "create_directories failed: " + dst_dir.string() + ": " + ec.message();
        return false;
    }
    for (const auto &it : fs::directory_iterator(src_dir, ec)) {
        if (ec) {
            if (err_out) *err_out = "directory_iterator failed: " + ec.message();
            return false;
        }
        const std::string name = it.path().filename().string();
        if (name == ".git") continue;
        if (!clone_tree_apfs_or_copy(it.path(), dst_dir / name, err_out)) {
            return false;
        }
    }
    return true;
}

bool write_protected_gitfile(const fs::path &view_dir,
                             const std::string &git_dir_abs,
                             std::string *err_out) {
    const fs::path gf = view_dir / ".git";
    std::error_code ec;
    if (fs::exists(gf, ec)) {
        ::chmod(gf.c_str(), 0644);
        fs::remove(gf, ec);
    }
    if (!write_text_file_atomic(gf, "gitdir: " + git_dir_abs + "\n", err_out)) {
        return false;
    }
    ::chmod(gf.c_str(), 0444);
    return true;
}

bool overlay_cow_into_view(const fs::path &cow_dir,
                           const fs::path &dst_dir,
                           std::string *err_out) {
    std::error_code ec;
    if (!fs::is_directory(cow_dir, ec)) return true;
    for (const auto &it : fs::directory_iterator(cow_dir, ec)) {
        if (ec) {
            if (err_out) *err_out = "directory_iterator failed on cow dir: " + ec.message();
            return false;
        }
        const std::string name = it.path().filename().string();
        if (name == ".git") continue;
        const fs::path dst = dst_dir / name;
        const auto st = fs::symlink_status(it.path(), ec);
        if (fs::is_directory(st)) {
            if (fs::is_directory(dst, ec)) {
                if (!overlay_cow_into_view(it.path(), dst, err_out)) return false;
                fs::remove(it.path(), ec);
                continue;
            }
            if (fs::exists(fs::symlink_status(dst, ec))) remove_all_force(dst, ec);
            fs::rename(it.path(), dst, ec);
            if (ec) {
                ec.clear();
                if (!clone_tree_apfs_or_copy(it.path(), dst, err_out)) return false;
                remove_all_force(it.path(), ec);
            }
        } else {
            if (fs::exists(fs::symlink_status(dst, ec))) remove_all_force(dst, ec);
            fs::rename(it.path(), dst, ec);
            if (ec) {
                ec.clear();
                if (!clone_tree_apfs_or_copy(it.path(), dst, err_out)) return false;
                remove_all_force(it.path(), ec);
            }
        }
    }
    return true;
}

bool is_materialized_marker_present(const StoreEntry &entry) {
    std::error_code ec;
    return fs::is_regular_file(fs::path(entry.meta_dir_abs) / "apfs.mounted", ec);
}

} // namespace

const char *default_platform_frontend() noexcept {
    return "apfs";
}

EngineDoctorInfo engine_doctor() {
    EngineDoctorInfo info;
    info.platform = "macos";
    info.default_frontend = "apfs";
    info.available_frontends.push_back("apfs");
    info.ready = true;
    info.detail = "Native zero-kext macOS APFS clonefile(2) engine ready";
    return info;
}

bool engine_mount(const StoreEntry &entry,
                  const MountOptions &opts,
                  std::string *err_out) {
    (void)opts;
    const MountStatus st = engine_status(entry);
    if (st.mounted) return true;

    const fs::path mp(entry.mount_point_abs);
    const fs::path meta(entry.meta_dir_abs);
    const fs::path stashed = meta / "apfs-stashed-view";
    const fs::path baseline = meta / "apfs-baseline";
    const fs::path mounted_marker = meta / "apfs.mounted";

    std::error_code ec;
    fs::create_directories(meta, ec);
    fs::create_directories(entry.cow_dir_abs, ec);

    // If previously unmounted cleanly, restore stashed APFS directory atomically (O(1) rename)
    if (fs::is_directory(stashed, ec)) {
        if (!prepare_mountpoint_for_mount(mp, /*remove_dir_for_mount=*/true, err_out)) {
            return false;
        }
        fs::rename(stashed, mp, ec);
        if (ec) {
            if (err_out) *err_out = "failed restoring stashed APFS view: " + ec.message();
            return false;
        }
        write_text_file_atomic(mounted_marker, "apfs\n");
        return true;
    }

    // If APFS sandbox view was already initialized (e.g. remount after soft unmount/reset), preserve it
    if (entry.kind == EntryKind::Sandbox && fs::is_directory(baseline, ec) &&
        fs::is_directory(mp, ec) && fs::exists(mp / ".git", ec)) {
        write_text_file_atomic(mounted_marker, "apfs\n");
        return true;
    }

    if (!prepare_mountpoint_for_mount(mp, /*remove_dir_for_mount=*/false, err_out)) {
        return false;
    }

    if (entry.kind == EntryKind::Sandbox) {
        if (entry.include_dirty) {
            if (!clone_dir_contents_excluding_git(entry.base_repo, mp, err_out)) {
                return false;
            }
        } else {
            auto co = run_process(
                {"git", "--git-dir=" + entry.git_dir_abs,
                 "--work-tree=" + entry.mount_point_abs, "checkout", "-f", "HEAD"});
            if (co.exit_code != 0) {
                if (err_out) *err_out = "git checkout failed for clean APFS sandbox: " + co.stderr_str;
                return false;
            }
        }
        // Capture zero-copy APFS baseline clone for instant diff/apply/reset
        if (!fs::exists(baseline, ec)) {
            if (!clone_dir_contents_excluding_git(mp, baseline, err_out)) {
                return false;
            }
        }
        if (!entry.git_dir_abs.empty()) {
            if (!write_protected_gitfile(mp, entry.git_dir_abs, err_out)) {
                return false;
            }
        }
    } else if (entry.kind == EntryKind::Worktree) {
        auto co = run_process(
            {"git", "--git-dir=" + entry.git_dir_abs,
             "--work-tree=" + entry.mount_point_abs, "checkout", "-f", "HEAD"});
        if (co.exit_code != 0) {
            if (err_out) *err_out = "git checkout failed for APFS worktree: " + co.stderr_str;
            return false;
        }
        // Selective zero-copy APFS clone of configured gitignored deps (node_modules, .env, ...)
        for (const auto &rel : entry.share_ignored) {
            const fs::path src = fs::path(entry.base_repo) / rel;
            if (!fs::exists(src, ec)) continue;
            const fs::path dst = mp / rel;
            fs::create_directories(dst.parent_path(), ec);
            if (!fs::exists(dst, ec)) {
                if (!clone_tree_apfs_or_copy(src, dst, err_out)) {
                    return false;
                }
            }
        }
        if (!write_protected_gitfile(mp, entry.git_dir_abs, err_out)) {
            return false;
        }
    } else {
        // Managed Repo
        auto co = run_process(
            {"git", "--git-dir=" + entry.git_dir_abs,
             "--work-tree=" + entry.mount_point_abs, "checkout", "-f", "HEAD"});
        if (co.exit_code != 0) {
            if (err_out) *err_out = "git checkout failed for APFS managed repo: " + co.stderr_str;
            return false;
        }
        if (!overlay_cow_into_view(entry.cow_dir_abs, mp, err_out)) {
            return false;
        }
        if (!write_protected_gitfile(mp, entry.git_dir_abs, err_out)) {
            return false;
        }
    }

    write_text_file_atomic(mounted_marker, "apfs\n");
    return true;
}

bool engine_unmount(const StoreEntry &entry,
                    bool write_sentinel,
                    std::string *err_out) {
    const fs::path mp(entry.mount_point_abs);
    const fs::path meta(entry.meta_dir_abs);
    const fs::path stashed = meta / "apfs-stashed-view";
    const fs::path mounted_marker = meta / "apfs.mounted";

    std::error_code ec;
    if (is_materialized_marker_present(entry) && fs::is_directory(mp, ec)) {
        if (write_sentinel) {
            fs::remove_all(stashed, ec);
            fs::create_directories(meta, ec);
            fs::rename(mp, stashed, ec);
            if (ec) {
                if (err_out) *err_out = "failed stashing APFS view on unmount: " + ec.message();
                return false;
            }
        }
    }
    fs::remove(mounted_marker, ec);

    if (write_sentinel) {
        if (!write_unmounted_sentinel(entry, err_out)) {
            return false;
        }
    }
    return true;
}

MountStatus engine_status(const StoreEntry &entry) {
    MountStatus st;
    st.frontend = "apfs";
    st.pid = -1;
    std::error_code ec;
    const bool active = is_materialized_marker_present(entry) &&
                        fs::is_directory(entry.mount_point_abs, ec);
    st.mounted = active;
    st.detail = active ? "mounted (apfs clonefile)" : "unmounted";
    return st;
}

bool engine_preflight_inplace_convert(const fs::path &repo_path,
                                      std::string *err_out) {
    const fs::path abs_repo = normalize_abs_path(repo_path);
    const fs::path cwd = normalize_abs_path(fs::current_path());
    const std::string repo_s = to_generic_string(abs_repo);
    const std::string cwd_s = to_generic_string(cwd);
    if (cwd_s == repo_s ||
        (cwd_s.size() > repo_s.size() &&
         cwd_s.compare(0, repo_s.size(), repo_s) == 0 &&
         cwd_s[repo_s.size()] == '/')) {
        if (err_out) {
            *err_out = "cannot run `convert --in-place` while your shell is inside the target repository.\n"
                       "Please `cd ..` first and re-run: cowgit convert --in-place \"" +
                       repo_s + "\"";
        }
        return false;
    }
    return true;
}

int engine_run_worker(const std::vector<std::string> &) {
    return 2;
}

DokanQuarantineInfo engine_check_dokan_quarantine(const fs::path &,
                                                  const std::vector<StoreEntry> &) {
    return {};
}

std::vector<LockHolderInfo> engine_list_lock_holders(const fs::path &) {
    return {};
}

std::string engine_last_mount_warning() {
    return {};
}

void engine_clear_dokan_quarantine(const fs::path &) {}

bool engine_cleanup_dangling_entry(const StoreEntry &entry,
                                   bool write_sentinel,
                                   std::string *err_out) {
    if (write_sentinel) {
        return write_unmounted_sentinel(entry, err_out);
    }
    return true;
}

} // namespace cowgit
