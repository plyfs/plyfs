#pragma once

#include <windows.h>
#include <cstddef>
#include <string>

namespace fastfs::security {

struct ProjFsPreflightReport final {
    bool dll_present = false;
    bool driver_present = false;
    bool service_registered = false;
    bool service_running = false;
    bool service_state_unknown = false;
    DWORD service_current_state = 0;
    DWORD last_error = 0;
    std::wstring dll_path;
    std::wstring driver_path;

    bool ready() const noexcept {
        return dll_present && driver_present &&
               (service_running || (service_registered && service_state_unknown));
    }
};

struct ProjFsShadowCleanupReport final {
    bool dry_run = false;
    bool root_had_projfs_reparse = false;
    bool root_reparse_cleared = false;
    size_t scanned_entries = 0;
    size_t removed_placeholders = 0;
    size_t removed_tombstones = 0;
    size_t removed_empty_virtual_dirs = 0;
    size_t preserved_full_files = 0;
    size_t skipped_nonempty_dirs = 0;
};

// 检测当前 Windows 机器是否启用 Projected File System (Client-ProjFS)。
ProjFsPreflightReport probe_projfs_environment();

// 生成面向终端用户的中文/英文诊断与一键启用命令指引。
std::string format_projfs_remediation_hint(const ProjFsPreflightReport &report);
std::string format_projfs_remediation_hint(const ProjFsPreflightReport &report, bool zh);

// 清理异常退出目录残留的纯虚拟 ProjFS placeholder/tombstone 与根重解析标记。
// 严格保留用户已水合或新建实体文件，并拒绝系统关键目录、卷根与非 ProjFS 重解析点。
bool cleanup_stale_projfs_shadow(const std::wstring &target_dir,
                                 bool dry_run,
                                 ProjFsShadowCleanupReport *out,
                                 std::string *error);

} // namespace fastfs::security
