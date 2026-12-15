/**
 * @file cowgit_engine.h
 *
 * Thin platform engine abstraction for CowGit:
 *   - Linux:   FUSE3 (`plyfs-fuse-overlay`)
 *   - Windows: WinFsp (primary) + Dokany 2 (secondary) via `OverlayFs`
 *   - macOS:   Native APFS `clonefile(2)`
 */

#pragma once

#include "cowgit_store.h"

#include <string>
#include <vector>

namespace cowgit {

struct MountOptions {
    std::string frontend = "auto"; // auto | fuse3 | dokan | winfsp | apfs
    std::string upper_backend;     // "" / "auto" / "ntfs" | "slab"
    bool base_is_managed_repo = false;
    std::string base_repo_cow_dir; // if base is a managed repo with existing cow/
    int timeout_ms = 10000;
    bool fresh_worktree = false; // only the first mount immediately after read-tree
    bool fsmonitor = false; // opt in for this WinFsp mount only
};

struct MountStatus {
    bool mounted = false;
    long long pid = -1;
    std::string frontend;
    std::string detail;
};

struct EngineDoctorInfo {
    std::string platform;
    std::string default_frontend;
    bool ready = false;
    std::string detail;
    std::vector<std::string> available_frontends;
};

struct DokanQuarantineInfo {
    bool tripped = false;
    std::string reason;
    std::string entry_id;
    std::string mount_point;
};

struct LockHolderInfo {
    long long pid = -1;
    std::string app_name;
};

/// List processes currently holding open handles under a mountpoint (Windows Restart Manager; empty elsewhere).
std::vector<LockHolderInfo> engine_list_lock_holders(const fs::path &mount_point);

/// Optional non-fatal diagnostic warning from the most recent `engine_mount()` call in this process
/// (e.g., Windows parent Job Object forbids breakaway so the mount worker exits when the shell closes).
std::string engine_last_mount_warning();

/// Inspect entries for unclean-reboot Dokany sessions and return quarantine state.
DokanQuarantineInfo engine_check_dokan_quarantine(const fs::path &cg_root,
                                                  const std::vector<StoreEntry> &entries);

/// Clear Dokany BSOD/unclean-reboot quarantine for a `.cowgit/` store.
void engine_clear_dokan_quarantine(const fs::path &cg_root);

/// Clean dangling mountpoint reparse point without mounting any driver; optionally write sentinel.
bool engine_cleanup_dangling_entry(const StoreEntry &entry,
                                   bool write_sentinel,
                                   std::string *err_out = nullptr);

/// Return default engine name for current OS ("fuse3", "dokan", "apfs").
const char *default_platform_frontend() noexcept;

/// Probe platform mount engine readiness for `cowgit doctor`.
EngineDoctorInfo engine_doctor();

/// Mount a StoreEntry (Sandbox, Worktree, or ManagedRepo) according to its mode.
bool engine_mount(const StoreEntry &entry,
                  const MountOptions &opts,
                  std::string *err_out = nullptr);

/// Gracefully unmount a StoreEntry and optionally write `_COWGIT_NOT_MOUNTED.txt`.
bool engine_unmount(const StoreEntry &entry,
                    bool write_sentinel,
                    std::string *err_out = nullptr);

/// Inspect whether a StoreEntry is currently mounted and healthy.
MountStatus engine_status(const StoreEntry &entry);

/// Preflight check before `convert --in-place` (checks CWD & open handles on Windows).
bool engine_preflight_inplace_convert(const fs::path &repo_path,
                                      std::string *err_out = nullptr);

/// Internal detached mount worker entrypoint (used by Windows Dokany/WinFsp engine).
int engine_run_worker(const std::vector<std::string> &args);

} // namespace cowgit
