#include "projfs_preflight.h"

#include <winioctl.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <vector>

namespace fastfs::security {
namespace {

constexpr ULONG kProjfsReparseTag = 0x9000001CUL;
constexpr ULONG kProjfsTombstoneTag = 0xA0000022UL;
constexpr UINT32 kPrjStatePlaceholder = 0x00000001U;
constexpr UINT32 kPrjStateHydratedPlaceholder = 0x00000002U;
constexpr UINT32 kPrjStateDirtyPlaceholder = 0x00000004U;
constexpr UINT32 kPrjStateFull = 0x00000008U;
constexpr UINT32 kPrjStateTombstone = 0x00000010U;
constexpr UINT32 kPrjStateInvalid = 0xFFFFFFFFU;
constexpr unsigned kMaxShadowDepth = 64U;
constexpr size_t kMaxShadowEntries = 200000U;

using PrjGetOnDiskFileStateFn = HRESULT(WINAPI *)(PCWSTR, UINT32 *);

bool file_exists_non_dir(const std::wstring &path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring lowercase_ascii(const std::wstring &s) {
    std::wstring out = s;
    for (wchar_t &ch : out) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
    }
    return out;
}

bool normalize_safe_local_dir(const std::wstring &raw,
                              std::wstring *normalized,
                              std::string *error) {
    if (raw.empty() || raw.find(L'\0') != std::wstring::npos) {
        if (error) *error = "目标目录为空或包含 NUL 字符";
        return false;
    }
    for (wchar_t ch : raw) {
        if (ch < 0x20 || ch == L'*' || ch == L'?' || ch == L'"' ||
            ch == L'<' || ch == L'>' || ch == L'|') {
            if (error) *error = "目标目录包含非法控制字符或通配符";
            return false;
        }
    }
    // 拒绝 UNC / \\?\ 设备前缀。
    if (raw.size() >= 2 &&
        ((raw[0] == L'\\' && raw[1] == L'\\') || (raw[0] == L'/' && raw[1] == L'/'))) {
        if (error) *error = "cleanup-shadow 不接受 UNC 或设备路径";
        return false;
    }
    if (raw.size() < 3 ||
        !((raw[0] >= L'A' && raw[0] <= L'Z') || (raw[0] >= L'a' && raw[0] <= L'z')) ||
        raw[1] != L':' || (raw[2] != L'\\' && raw[2] != L'/')) {
        if (error) *error = "cleanup-shadow 要求本地盘符绝对路径（如 C:\\mount\\dir）";
        return false;
    }
    if (raw.find(L':', 2) != std::wstring::npos) {
        if (error) *error = "cleanup-shadow 不接受备用数据流（ADS）路径";
        return false;
    }

    const DWORD need = GetFullPathNameW(raw.c_str(), 0, nullptr, nullptr);
    if (need == 0 || need > 32768) {
        if (error) *error = "规范化目标路径失败";
        return false;
    }
    std::wstring buf(need, L'\0');
    const DWORD got = GetFullPathNameW(raw.c_str(), need, buf.data(), nullptr);
    if (got == 0 || got >= need) {
        if (error) *error = "规范化目标路径失败";
        return false;
    }
    buf.resize(got);
    while (buf.size() > 3 && (buf.back() == L'\\' || buf.back() == L'/')) {
        buf.pop_back();
    }
    if (buf.size() <= 3) {
        if (error) *error = "拒绝直接对卷根目录执行 cleanup-shadow";
        return false;
    }
    const std::wstring lower = lowercase_ascii(buf);
    const std::wstring tail = lower.substr(2);
    if (tail == L"\\windows" || tail == L"\\program files" ||
        tail == L"\\program files (x86)" || tail == L"\\programdata" ||
        tail == L"\\users") {
        if (error) *error = "拒绝直接对系统顶层目录执行 cleanup-shadow";
        return false;
    }
    *normalized = std::move(buf);
    return true;
}

bool query_reparse_tag(const std::wstring &path, ULONG *tag_out, bool *is_reparse_out) {
    *tag_out = 0;
    *is_reparse_out = false;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) return true;
    *is_reparse_out = true;

    HANDLE h = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        WIN32_FIND_DATAW fd{};
        HANDLE fh = FindFirstFileW(path.c_str(), &fd);
        if (fh == INVALID_HANDLE_VALUE) return false;
        FindClose(fh);
        *tag_out = fd.dwReserved0;
        return true;
    }
    BYTE buf[MAXIMUM_REPARSE_DATA_BUFFER_SIZE]{};
    DWORD bytes = 0;
    const BOOL ok = DeviceIoControl(
        h, FSCTL_GET_REPARSE_POINT, nullptr, 0, buf, sizeof(buf), &bytes, nullptr);
    CloseHandle(h);
    if (!ok || bytes < 8) {
        WIN32_FIND_DATAW fd{};
        HANDLE fh = FindFirstFileW(path.c_str(), &fd);
        if (fh != INVALID_HANDLE_VALUE) {
            FindClose(fh);
            *tag_out = fd.dwReserved0;
            return true;
        }
        return false;
    }
    *tag_out = *reinterpret_cast<const ULONG *>(buf);
    return true;
}

bool clear_readonly_attr_if_needed(const std::wstring &path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
        return SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY) != FALSE;
    }
    return true;
}

struct ReparseDeleteHeader final {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
};

bool delete_projfs_reparse_point(const std::wstring &dir_path, std::string *error) {
    HANDLE h = CreateFileW(
        dir_path.c_str(), GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (error) {
            *error = "打开目录移除 ProjFS 重解析点失败 (win32=" + std::to_string(e) +
                     ")；若仍有挂载进程占用请先卸载后再试";
        }
        return false;
    }
    ReparseDeleteHeader req{kProjfsReparseTag, 0, 0};
    DWORD dummy = 0;
    const BOOL ok = DeviceIoControl(
        h, FSCTL_DELETE_REPARSE_POINT, &req, sizeof(req), nullptr, 0, &dummy, nullptr);
    const DWORD e = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(h);
    if (!ok && e != ERROR_NOT_A_REPARSE_POINT) {
        if (error) {
            *error = "FSCTL_DELETE_REPARSE_POINT 失败 (win32=" + std::to_string(e) +
                     ")；请确认对应挂载进程已完全停止";
        }
        return false;
    }
    return true;
}

bool cleanup_dir_recursive(const std::wstring &dir_path,
                           unsigned depth,
                           bool is_root,
                           bool dry_run,
                           PrjGetOnDiskFileStateFn get_state_fn,
                           ProjFsShadowCleanupReport *report,
                           bool *dir_now_empty_out,
                           std::string *error) {
    *dir_now_empty_out = true;
    if (depth > kMaxShadowDepth) {
        if (error) *error = "cleanup-shadow 超出最大目录深度限制 (64)";
        return false;
    }
    WIN32_FIND_DATAW fd{};
    const std::wstring pattern = dir_path + L"\\*";
    HANDLE find = FindFirstFileW(pattern.c_str(), &fd);
    if (find == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND) return true;
        if (error) *error = "枚举目录失败 (win32=" + std::to_string(e) + ")";
        return false;
    }

    bool ok = true;
    bool all_children_cleared = true;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        if (++report->scanned_entries > kMaxShadowEntries) {
            if (error) *error = "cleanup-shadow 超出单次最大扫描条目限制 (200000)";
            ok = false;
            break;
        }
        const std::wstring child = dir_path + L"\\" + fd.cFileName;
        const bool is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        const bool is_reparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        const ULONG tag = is_reparse ? fd.dwReserved0 : 0;

        if (is_reparse && tag != kProjfsReparseTag && tag != kProjfsTombstoneTag) {
            // 非 ProjFS 重解析点（如用户自定义 symlink / junction）：绝不跟随或删除。
            if (!is_dir) ++report->preserved_full_files;
            else ++report->skipped_nonempty_dirs;
            all_children_cleared = false;
            continue;
        }

        UINT32 prj_state = kPrjStateInvalid;
        if (get_state_fn) {
            UINT32 st = 0;
            if (SUCCEEDED(get_state_fn(child.c_str(), &st))) {
                prj_state = st;
            }
        }

        if (!is_dir) {
            const bool is_tombstone = (tag == kProjfsTombstoneTag) ||
                (prj_state != kPrjStateInvalid && (prj_state & kPrjStateTombstone) != 0);
            const bool is_unhydrated_placeholder =
                (prj_state != kPrjStateInvalid) &&
                ((prj_state & kPrjStatePlaceholder) != 0) &&
                ((prj_state & kPrjStateHydratedPlaceholder) == 0) &&
                ((prj_state & kPrjStateDirtyPlaceholder) == 0) &&
                ((prj_state & kPrjStateFull) == 0);

            if (is_tombstone) {
                ++report->removed_tombstones;
                if (!dry_run) {
                    clear_readonly_attr_if_needed(child);
                    if (!DeleteFileW(child.c_str())) {
                        all_children_cleared = false;
                    }
                }
            } else if (is_unhydrated_placeholder) {
                ++report->removed_placeholders;
                if (!dry_run) {
                    clear_readonly_attr_if_needed(child);
                    if (!DeleteFileW(child.c_str())) {
                        all_children_cleared = false;
                    }
                }
            } else {
                ++report->preserved_full_files;
                all_children_cleared = false;
            }
            continue;
        }

        bool child_empty = true;
        if (!cleanup_dir_recursive(child, depth + 1, false, dry_run,
                                   get_state_fn, report, &child_empty, error)) {
            ok = false;
            break;
        }
        const bool dir_is_virtual = is_reparse ||
            (prj_state != kPrjStateInvalid &&
             ((prj_state & kPrjStateTombstone) != 0 ||
              ((prj_state & kPrjStatePlaceholder) != 0 &&
               (prj_state & kPrjStateFull) == 0 &&
               (prj_state & kPrjStateDirtyPlaceholder) == 0)));
        if (child_empty && dir_is_virtual) {
            if (!dry_run) {
                clear_readonly_attr_if_needed(child);
                if (is_reparse && tag == kProjfsReparseTag) {
                    std::string dummy_err;
                    delete_projfs_reparse_point(child, &dummy_err);
                }
                if (RemoveDirectoryW(child.c_str())) {
                    ++report->removed_empty_virtual_dirs;
                } else {
                    ++report->skipped_nonempty_dirs;
                    all_children_cleared = false;
                }
            } else {
                ++report->removed_empty_virtual_dirs;
            }
        } else {
            ++report->skipped_nonempty_dirs;
            all_children_cleared = false;
        }
    } while (FindNextFileW(find, &fd));

    FindClose(find);
    (void)is_root;
    *dir_now_empty_out = all_children_cleared;
    return ok;
}

} // namespace

ProjFsPreflightReport probe_projfs_environment() {
    ProjFsPreflightReport report{};
    wchar_t sysdir[MAX_PATH]{};
    const UINT n = GetSystemDirectoryW(sysdir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring base(sysdir, n);
        report.dll_path = base + L"\\ProjectedFSLib.dll";
        report.driver_path = base + L"\\drivers\\prjflt.sys";
        report.dll_present = file_exists_non_dir(report.dll_path);
        report.driver_present = file_exists_non_dir(report.driver_path);
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, L"prjflt", SERVICE_QUERY_STATUS);
        if (svc) {
            report.service_registered = true;
            SERVICE_STATUS ss{};
            if (QueryServiceStatus(svc, &ss)) {
                report.service_current_state = ss.dwCurrentState;
                report.service_running = (ss.dwCurrentState == SERVICE_RUNNING);
            } else {
                report.last_error = GetLastError();
            }
            CloseServiceHandle(svc);
        } else {
            const DWORD err = GetLastError();
            report.last_error = err;
            if (err == ERROR_ACCESS_DENIED) {
                report.service_registered = true;
                report.service_state_unknown = true;
            }
        }
        CloseServiceHandle(scm);
    } else {
        report.last_error = GetLastError();
    }
    return report;
}

std::string format_projfs_remediation_hint(const ProjFsPreflightReport &report, bool zh) {
    if (report.ready()) {
        return zh
            ? "ProjFS (Client-ProjFS / prjflt) 已就绪（Windows 原生，无需第三方驱动）。"
            : "ProjFS (Client-ProjFS / prjflt) is ready (built-in Windows driver, no third-party driver needed).";
    }
    if (!zh) {
        std::string out = "Windows Projected File System (Client-ProjFS) is not ready:";
        if (!report.dll_present) out += " [missing ProjectedFSLib.dll]";
        if (!report.driver_present) out += " [missing prjflt.sys]";
        if (!report.service_registered) out += " [prjflt service not registered]";
        else if (!report.service_running && !report.service_state_unknown) {
            out += " [prjflt service not running, state=" + std::to_string(report.service_current_state) + "]";
        }
        out += "\nRecommended fix (run in an Administrator PowerShell):\n"
               "  Enable-WindowsOptionalFeature -Online -FeatureName Client-ProjFS -NoRestart\n"
               "Or run `plyfs doctor --fix` from an Administrator terminal.\n"
               "Alternatively, on editions without ProjFS, install WinFsp (`winget install WinFsp.WinFsp`)\n"
               "or Dokany 2 (`winget install Dokan-dev.Dokany`) together with the optional GPL/LGPL plugins.\n"
               "Without any mount driver, driverless inspection still works: `plyfs inspect <source>`.";
        return out;
    }
    std::string out = "检测到 Windows Projected File System (Client-ProjFS) 未就绪：";
    if (!report.dll_present) out += " [缺失 ProjectedFSLib.dll]";
    if (!report.driver_present) out += " [缺失 prjflt.sys]";
    if (!report.service_registered) out += " [prjflt 服务未注册]";
    else if (!report.service_running && !report.service_state_unknown) {
        out += " [prjflt 服务未运行, state=" + std::to_string(report.service_current_state) + "]";
    }
    out += "\n推荐修复方式（以管理员权限打开 PowerShell 执行）：\n"
           "  Enable-WindowsOptionalFeature -Online -FeatureName Client-ProjFS -NoRestart\n"
           "或在管理员终端中直接执行：`plyfs doctor --fix`\n"
           "如果当前系统版本不支持 ProjFS，可安装补充驱动（需配合可选 GPL/LGPL 插件）：\n"
           "  winget install WinFsp.WinFsp  或  winget install Dokan-dev.Dokany\n"
           "无挂载驱动时仍可免驱动查看内容：`plyfs inspect <source>`。";
    return out;
}

std::string format_projfs_remediation_hint(const ProjFsPreflightReport &report) {
    return format_projfs_remediation_hint(report, true);
}

bool cleanup_stale_projfs_shadow(const std::wstring &target_dir,
                                 bool dry_run,
                                 ProjFsShadowCleanupReport *out,
                                 std::string *error) {
    if (!out) {
        if (error) *error = "内部参数错误：out 指针为空";
        return false;
    }
    *out = {};
    out->dry_run = dry_run;

    std::wstring normalized;
    if (!normalize_safe_local_dir(target_dir, &normalized, error)) {
        return false;
    }

    const DWORD attrs = GetFileAttributesW(normalized.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (error) *error = "目标目录不存在或无法访问";
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        if (error) *error = "目标路径不是目录";
        return false;
    }

    ULONG root_tag = 0;
    bool root_is_reparse = false;
    if (!query_reparse_tag(normalized, &root_tag, &root_is_reparse)) {
        if (error) *error = "查询目标目录重解析点属性失败";
        return false;
    }
    if (root_is_reparse && root_tag != kProjfsReparseTag) {
        if (error) {
            *error = "目标目录是非 ProjFS 重解析点（如符号链接/目录联接），已拒绝操作";
        }
        return false;
    }
    out->root_had_projfs_reparse = (root_is_reparse && root_tag == kProjfsReparseTag);

    HMODULE prj_dll = LoadLibraryExW(
        L"ProjectedFSLib.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    PrjGetOnDiskFileStateFn get_state_fn = nullptr;
    if (prj_dll) {
        get_state_fn = reinterpret_cast<PrjGetOnDiskFileStateFn>(
            GetProcAddress(prj_dll, "PrjGetOnDiskFileState"));
    }

    bool root_empty = true;
    const bool walked = cleanup_dir_recursive(
        normalized, 0, true, dry_run, get_state_fn, out, &root_empty, error);

    if (prj_dll) FreeLibrary(prj_dll);
    if (!walked) return false;

    if (out->root_had_projfs_reparse && !dry_run) {
        if (!delete_projfs_reparse_point(normalized, error)) {
            return false;
        }
        out->root_reparse_cleared = true;
    }
    return true;
}

} // namespace fastfs::security
