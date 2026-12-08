/**
 * @file projfs_frontend.cpp
 *
 * ProjFsFrontend — 基于 Windows ProjFS 的 VfsFrontend 实现（无 GPL）。
 *
 * 数据源通过 vfsbridge 后端注册表获取（Dwarfs、SquashFS、Archive、Git
 * 或目录），本 DLL **不直接接触 dwarfs.dll**
 * （零 LoadLibrary），
 * 保持 MIT 纯净。
 *
 * 架构：
 *   - ProjFS 内核原生提供 overlay 语义（合并/COW/tombstone）
 *   - provider 回调只用 Backend 接口（stat/open/read/readdir）
 *   - lower 数据源 = Dwarfs/Archive/NTFS Backend（由 vfsbridge 插件注册）
 *
 * 布局：
 *   config.mount_point = 虚拟化根（NTFS 目录）
 *   config.lower_path  = .dwarfs 镜像 或 NTFS 目录（自动识别）
 *
 * 构建：链接 vfsbridge.dll + ProjectedFSLib（无任何 GPL 库）
 */

#include "../../vfsbridge/vfsbridge.h"
#include "../../contracts/fastfs_runtime_contract.h"
#include "../../runtime/mount_plan/format_probe.h"
#include "../../runtime/security/projfs_preflight.h"
#include "../../runtime/security/readonly_mount_root.h"
#include "projfs_min.h"
#include "projfs_readonly_policy.h"
#include "pe_imports.h"
#include "projfs_view_source.h"
#include "projfs_mutation_bridge.h"
#include "projfs_test_trace.h"
#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <atomic>
#include <algorithm>
#include <memory>
#include <thread>
#include <cstdio>
#include <cstring>
#include <list>

namespace {

struct RootIdentity final {
    DWORD volume_serial = 0;
    DWORD file_index_high = 0;
    DWORD file_index_low = 0;
};

bool parse_drive_letter_mount_point(const std::wstring &mp, wchar_t *letter_out) {
    if (mp.size() != 2 && mp.size() != 3) return false;
    const wchar_t c = mp[0];
    if (!((c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z'))) return false;
    if (mp[1] != L':') return false;
    if (mp.size() == 3 && mp[2] != L'\\' && mp[2] != L'/') return false;
    if (letter_out) {
        *letter_out = (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - L'a' + L'A') : c;
    }
    return true;
}

bool is_drive_letter_in_use(wchar_t letter) {
    const unsigned bit = static_cast<unsigned>(letter - L'A');
    if (bit < 26u && (GetLogicalDrives() & (1u << bit)) != 0) {
        return true;
    }
    wchar_t dev[3] = {letter, L':', L'\0'};
    wchar_t target[1024]{};
    return QueryDosDeviceW(dev, target, static_cast<DWORD>(std::size(target))) != 0;
}

bool is_ntfs_volume_path(const std::wstring &dir_path) {
    if (dir_path.size() < 2 || dir_path[1] != L':') return false;
    wchar_t root[4] = {dir_path[0], L':', L'\\', L'\0'};
    wchar_t fs_name[64]{};
    if (!GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr,
                               fs_name, static_cast<DWORD>(std::size(fs_name)))) {
        return false;
    }
    return _wcsicmp(fs_name, L"NTFS") == 0;
}

bool ensure_directory_tree(const std::wstring &path) {
    if (path.empty()) return false;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    const size_t sep = path.find_last_of(L"\\/");
    if (sep != std::wstring::npos && sep > 2) {
        if (!ensure_directory_tree(path.substr(0, sep))) {
            return false;
        }
    }
    if (CreateDirectoryW(path.c_str(), nullptr)) return true;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

bool create_projfs_drive_staging_dir(wchar_t letter,
                                     std::wstring *dir_out,
                                     std::string *error_out) {
    std::vector<std::wstring> bases;
    wchar_t env_buf[MAX_PATH * 4]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", env_buf,
                                      static_cast<DWORD>(std::size(env_buf)));
    if (n > 0 && n < std::size(env_buf)) {
        std::wstring b(env_buf, n);
        while (!b.empty() && (b.back() == L'\\' || b.back() == L'/')) b.pop_back();
        bases.push_back(b + L"\\PlyFS\\projfs-drives");
    }
    n = GetTempPathW(static_cast<DWORD>(std::size(env_buf)), env_buf);
    if (n > 0 && n < std::size(env_buf)) {
        std::wstring b(env_buf, n);
        while (!b.empty() && (b.back() == L'\\' || b.back() == L'/')) b.pop_back();
        bases.push_back(b + L"\\PlyFS\\projfs-drives");
    }

    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();
    for (const auto &base : bases) {
        if (!is_ntfs_volume_path(base)) continue;
        if (!ensure_directory_tree(base)) continue;
        for (unsigned attempt = 0; attempt < 16; ++attempt) {
            wchar_t leaf[64]{};
            std::swprintf(leaf, std::size(leaf), L"%lc_%lu_%llu_%u",
                          letter, static_cast<unsigned long>(pid),
                          static_cast<unsigned long long>(tick), attempt);
            const std::wstring candidate = base + L"\\" + leaf;
            if (CreateDirectoryW(candidate.c_str(), nullptr)) {
                if (dir_out) *dir_out = candidate;
                return true;
            }
        }
    }
    if (error_out) {
        *error_out = "ProjFS: failed to create temporary NTFS staging directory for drive letter mount";
    }
    return false;
}

void notify_shell_drive_change(wchar_t letter, bool added) {
    using ShChangeNotifyFn = void(WINAPI *)(LONG, UINT, LPCVOID, LPCVOID);
    HMODULE shell32 = GetModuleHandleW(L"shell32.dll");
    bool loaded = false;
    if (!shell32) {
        shell32 = LoadLibraryW(L"shell32.dll");
        loaded = (shell32 != nullptr);
    }
    if (shell32) {
        auto fn = reinterpret_cast<ShChangeNotifyFn>(
            GetProcAddress(shell32, "SHChangeNotify"));
        if (fn) {
            constexpr LONG kShcneDriveAdd = 0x00000100L;
            constexpr LONG kShcneDriveRemoved = 0x00000080L;
            constexpr UINT kShcnfPathW = 0x0005u;
            wchar_t drv[4] = {letter, L':', L'\\', L'\0'};
            fn(added ? kShcneDriveAdd : kShcneDriveRemoved, kShcnfPathW, drv, nullptr);
        }
        if (loaded) FreeLibrary(shell32);
    }
}

std::wstring strip_trailing_slashes(std::wstring p) {
    while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/')) {
        p.pop_back();
    }
    return p;
}

bool bind_drive_letter_to_dir(wchar_t letter,
                              const std::wstring &target_dir,
                              std::string *error_out) {
    wchar_t dev[3] = {letter, L':', L'\0'};
    const std::wstring clean_dir = strip_trailing_slashes(target_dir);
    if (!DefineDosDeviceW(0, dev, clean_dir.c_str())) {
        if (error_out) {
            *error_out = "ProjFS: DefineDosDeviceW failed for drive " +
                         std::string(1, static_cast<char>(letter)) +
                         ": (err=" + std::to_string(GetLastError()) + ")";
        }
        return false;
    }
    notify_shell_drive_change(letter, true);
    return true;
}

void unbind_drive_letter_from_dir(wchar_t letter, const std::wstring &target_dir) {
    if (letter == L'\0') return;
    wchar_t dev[3] = {letter, L':', L'\0'};
    const std::wstring clean_dir = strip_trailing_slashes(target_dir);
    bool removed = DefineDosDeviceW(
        DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE, dev, clean_dir.c_str()) != FALSE;
    if (!removed) {
        const std::wstring raw_target = L"\\??\\" + clean_dir;
        removed = DefineDosDeviceW(
            DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE | DDD_RAW_TARGET_PATH,
            dev, raw_target.c_str()) != FALSE;
        if (!removed) {
            wchar_t cur[1024]{};
            if (QueryDosDeviceW(dev, cur, static_cast<DWORD>(std::size(cur))) != 0 &&
                _wcsicmp(cur, raw_target.c_str()) == 0) {
                DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, nullptr);
            }
        }
    }
    notify_shell_drive_change(letter, false);
}

void remove_staging_dir_recursive(const std::wstring &dir) {
    if (dir.empty()) return;
    const std::wstring clean = strip_trailing_slashes(dir);
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((clean + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) {
                continue;
            }
            const std::wstring child = clean + L"\\" + fd.cFileName;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
                SetFileAttributesW(child.c_str(),
                                   fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
            }
            constexpr DWORD kIoReparseTagProjFs = 0x9000001Cu;
            const bool is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            const bool is_reparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            const bool is_projfs_placeholder = is_reparse && fd.dwReserved0 == kIoReparseTagProjFs;
            if (is_dir && (!is_reparse || is_projfs_placeholder)) {
                remove_staging_dir_recursive(child);
            } else if (is_dir) {
                RemoveDirectoryW(child.c_str());
            } else {
                DeleteFileW(child.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    const DWORD attrs = GetFileAttributesW(clean.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0) {
        SetFileAttributesW(clean.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    RemoveDirectoryW(clean.c_str());
}

bool capture_root_identity(const std::wstring &path, RootIdentity *out)
{
    if (out == nullptr) return false;
    HANDLE handle = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool ok = GetFileInformationByHandle(handle, &info) != FALSE;
    CloseHandle(handle);
    if (!ok || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }
    out->volume_serial = info.dwVolumeSerialNumber;
    out->file_index_high = info.nFileIndexHigh;
    out->file_index_low = info.nFileIndexLow;
    return true;
}

bool root_is_empty_nonreparse(const std::wstring &path,
                              const RootIdentity &expected)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    RootIdentity current{};
    if (!capture_root_identity(path, &current) ||
        current.volume_serial != expected.volume_serial ||
        current.file_index_high != expected.file_index_high ||
        current.file_index_low != expected.file_index_low) {
        return false;
    }
    const std::wstring pattern = path.empty() ||
        (path.back() != L'\\' && path.back() != L'/')
        ? path + L"\\*" : path + L"*";
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW(pattern.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return false;
    bool empty = true;
    do {
        if (wcscmp(data.cFileName, L".") != 0 &&
            wcscmp(data.cFileName, L"..") != 0) {
            empty = false;
            break;
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return empty;
}

bool root_identity_is_stable(const std::wstring &path,
                             const RootIdentity &expected)
{
    RootIdentity current{};
    return capture_root_identity(path, &current) &&
           current.volume_serial == expected.volume_serial &&
           current.file_index_high == expected.file_index_high &&
           current.file_index_low == expected.file_index_low;
}

bool guid_is_zero(const GUID &value)
{
    static const GUID zero{};
    return std::memcmp(&value, &zero, sizeof(GUID)) == 0;
}

bool guid_equal(const GUID &left, const GUID &right)
{
    return std::memcmp(&left, &right, sizeof(GUID)) == 0;
}

struct RootEntryProof final {
    std::wstring name;
    bool is_directory = false;
};

bool same_root_entry_name(const std::wstring &left,
                          const std::wstring &right)
{
    return CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()),
                                right.c_str(), static_cast<int>(right.size()),
                                TRUE) == CSTR_EQUAL;
}

const RootEntryProof *find_root_entry(
    const std::vector<RootEntryProof> &entries, const std::wstring &name)
{
    for (const auto &entry : entries) {
        if (same_root_entry_name(entry.name, name)) return &entry;
    }
    return nullptr;
}

bool collect_strict_root_entries(
    Backend *backend, std::vector<RootEntryProof> *out)
{
    if (!backend || !out) return false;
    out->clear();
    std::vector<DirEntry> listed;
    if (backend->readdir(L"", &listed) != 0) return false;
    for (const auto &entry : listed) {
        if (entry.name.empty() || entry.name == L"." ||
            entry.name == L".." ||
            entry.name.find_first_of(L"\\/") != std::wstring::npos ||
            (entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            find_root_entry(*out, entry.name) != nullptr) {
            return false;
        }
        FileStat stat{};
        if (backend->stat(entry.name, &stat) != 0 ||
            (stat.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            stat.is_directory !=
                ((entry.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0)) {
            return false;
        }
        out->push_back({entry.name, stat.is_directory});
    }
    return true;
}

bool scan_strict_root_after_start(
    const std::wstring &root, const RootIdentity &expected_identity,
    const std::vector<RootEntryProof> &expected, std::string *failure)
{
    auto reject = [failure](const char *reason) {
        if (failure) *failure = reason;
        return false;
    };
    if (!root_identity_is_stable(root, expected_identity))
        return reject("root identity changed before scan");
    PRJ_FILE_STATE root_state = PRJ_FILE_STATE_INVALID;
    const HRESULT root_state_hr = PrjGetOnDiskFileState(
        root.c_str(), &root_state);
    if (FAILED(root_state_hr) || root_state == PRJ_FILE_STATE_INVALID ||
        (root_state & PRJ_FILE_STATE_PLACEHOLDER) == 0) {
        return reject("virtualization root is not a placeholder");
    }
    const std::wstring pattern = root + L"*";
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW(pattern.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return reject("FindFirstFile failed");

    std::vector<RootEntryProof> observed;
    bool ok = true;
    do {
        const std::wstring name = data.cFileName;
        if (name == L"." || name == L"..") continue;
        const RootEntryProof *expected_entry =
            find_root_entry(expected, name);
        if (!expected_entry ||
            expected_entry->is_directory !=
                ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) ||
            find_root_entry(observed, name) != nullptr) {
            if (!expected_entry) {
                if (failure) *failure = "unexpected top-level entry";
            } else if (expected_entry->is_directory !=
                       ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)) {
                if (failure) *failure = "top-level entry type changed";
            } else {
                if (failure) *failure = "duplicate top-level entry";
            }
            ok = false;
            break;
        }

        PRJ_FILE_STATE state = PRJ_FILE_STATE_INVALID;
        const std::wstring item_path = root + name;
        /* 枚举结果是 ProjFS 注入的虚拟项；只读打开属性句柄，触发公开
         * placeholder-info 回调，使随后 state 查询针对真实缓存状态。 */
        HANDLE item = CreateFileW(
            item_path.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
                FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (item == INVALID_HANDLE_VALUE) {
            if (failure) *failure = "top-level placeholder open failed";
            ok = false;
            break;
        }
        CloseHandle(item);
        const HRESULT state_hr = PrjGetOnDiskFileState(item_path.c_str(),
                                                        &state);
        if (FAILED(state_hr) || state == PRJ_FILE_STATE_INVALID ||
            (state & PRJ_FILE_STATE_PLACEHOLDER) == 0) {
            if (failure) *failure = "top-level entry is not a placeholder";
            ok = false;
            break;
        }
        observed.push_back({name, expected_entry->is_directory});
    } while (FindNextFileW(find, &data));

    const DWORD enumeration_error = GetLastError();
    FindClose(find);
    if (ok && enumeration_error != ERROR_NO_MORE_FILES)
        return reject("FindNextFile did not finish cleanly");
    if (ok && observed.size() != expected.size())
        return reject("top-level entry count changed");
    if (ok && !root_identity_is_stable(root, expected_identity))
        return reject("root identity changed after scan");
    return ok;
}

} // namespace

// ------------------------------------------------------------------
// ProjFsFrontend
// ------------------------------------------------------------------
class ProjFsFrontend : public VfsFrontend {
public:
    ProjFsFrontend(const FrontendConfig &config)
        : config_(config) {
        stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        g_self = this;
    }

    ~ProjFsFrontend() override {
        unmount();
        if (g_self == this) {
            g_self = nullptr;
        }
        if (stop_event_) {
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
        }
    }

    int mount() override {
        if (mounted_)
            return 0;

        ResetEvent(stop_event_);

        // 1. 组装 lower 层列表（从底到顶）：显式 lower_paths 优先，
        // 否则回退单 lower_path（向后兼容）
        std::vector<std::wstring> lower_paths = config_.lower_paths;
        if (lower_paths.empty() && !config_.lower_path.empty())
            lower_paths.push_back(config_.lower_path);
        const bool preopened = config_.preopened_readonly_lower != nullptr;
        if (lower_paths.empty() && !preopened) {
            error_ = "no lower path specified";
            return 1;
        }

        if (preopened &&
            ((config_.mount_flags & FASTFS_MOUNT_FLAG_READ_ONLY) == 0 ||
             (config_.mount_flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 ||
             !config_.upper_path.empty() || lower_paths.size() > 1 ||
             !config_.preopened_readonly_lower->is_readonly())) {
            error_ = "preopened lower requires one readonly ProjFS source without upper";
            return 1;
        }

        if (preopened) {
            // 预打开后端本身就是唯一 lower。路径可省略；即便为了兼容
            // 传入一个占位路径，也绝不对它 probe/open 或依赖它读取。
            // Backend 及其 pin guard 必须活到 ProjFS 停止回调后。
            idle_ttl_sec_ = read_projfs_idle_ttl_sec();
            BackendCacheHints hints;
            hints.prefer_zero_data_cache = true;
            hints.has_idle_ttl_sec = true;
            hints.idle_ttl_sec = idle_ttl_sec_;
            config_.preopened_readonly_lower->configure_cache(hints);
            lowers_.push_back(config_.preopened_readonly_lower);
        } else {
            idle_ttl_sec_ = read_projfs_idle_ttl_sec();
            BackendCacheHints hints;
            hints.prefer_zero_data_cache = true;
            hints.has_idle_ttl_sec = true;
            hints.idle_ttl_sec = idle_ttl_sec_;
            // 逐层使用统一 FormatProbe 创建后端。插件是否已加载只由 plan
            // 的 backend 决定，不能在此复制后缀判断。
            for (const auto &lp : lower_paths) {
                BackendPlan plan;
                if (!config_.lower_backend_name.empty()) {
                    plan.backend_name = config_.lower_backend_name;
                    plan.effective_source_path = lp;
                } else {
                    std::string probe_error;
                    if (!vfsbridge_resolve_backend(lp, &plan, &probe_error)) {
                        error_ = probe_error + ": " + to_utf8(lp);
                        return 1;
                    }
                }
                std::unique_ptr<Backend> bk;
                const std::string &bk_name = !plan.backend_name.empty()
                    ? plan.backend_name
                    : std::string(vfsbridge_backend_type_name(plan.backend));
                const std::wstring &effective_lp =
                    !plan.effective_source_path.empty() ? plan.effective_source_path : lp;
                if (!vfsbridge_backend_registered_by_name(bk_name)) {
                    const wchar_t *plugin = !plan.plugin_dll.empty()
                        ? plan.plugin_dll.c_str()
                        : vfsbridge_backend_plugin_name(plan.backend);
                    error_ = "backend plugin not loaded: " +
                        (plugin ? to_utf8(plugin) : bk_name);
                    return 1;
                }
                bk = vfsbridge_create_backend_by_name(bk_name, effective_lp);
                if (!bk) {
                    error_ = "open lower failed: " + to_utf8(lp) +
                        " (err=" + std::to_string(GetLastError()) + ")";
                    return 1;
                }
                bk->configure_cache(hints);
                lowers_.push_back(std::shared_ptr<Backend>(std::move(bk)));
            }
        }

        // 2. 虚拟化根（mount_point 目录，需含尾部反斜杠供 ProjFS 使用）
        // 若用户传入盘符（如 X: / X:\），自动分配内部临时 NTFS 虚拟化根并在
        // PrjStartVirtualizing 成功后通过 Win32 DefineDosDeviceW 绑定盘符，
        // 卸载时自动精确解绑并清理临时目录（免用户手动 subst）。
        std::wstring root = config_.mount_point;
        if (root.empty()) {
            error_ = "empty ProjFS mount root";
            return 1;
        }
        wchar_t requested_drive = L'\0';
        if (parse_drive_letter_mount_point(root, &requested_drive)) {
            if (config_.service_owned_provider) {
                error_ = "ProjFS: service-owned provider requires a local NTFS directory path, not a drive letter";
                return 1;
            }
            if (is_drive_letter_in_use(requested_drive)) {
                error_ = "ProjFS: drive " + std::string(1, static_cast<char>(requested_drive)) +
                         ": is already in use";
                return 1;
            }
            std::wstring staging_dir;
            if (!create_projfs_drive_staging_dir(requested_drive, &staging_dir, &error_)) {
                return 1;
            }
            subst_drive_letter_ = requested_drive;
            subst_staging_dir_ = staging_dir;
            subst_drive_bound_ = false;
            root = staging_dir;
        }
        struct MountStagingRollback {
            ProjFsFrontend *self = nullptr;
            bool committed = false;
            ~MountStagingRollback() {
                if (!committed && self) {
                    self->cleanup_subst_drive_resources();
                }
            }
        } staging_rollback{this, false};
        // 目录路径确保尾部反斜杠
        if (root.back() != L'\\')
            root.push_back(L'\\');
        const bool readonly = (config_.mount_flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0;
        if (readonly && config_.service_owned_provider) {
            if ((config_.mount_flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) != 0 ||
                !config_.upper_path.empty()) {
                error_ = "strict readonly ProjFS does not accept COW or an upper layer";
                return 1;
            }
            // 只有已完成 Service-owned provider 身份证明的 Worker 才能
            // 创建/复用严格只读载体；普通 Worker 不得冒充 Service provider。
            // 新根按父目录读范围建立原生 ACL；已有根只核查，绝不静默改权限。
            // 持有不分享 DELETE 的路径锚点，直到 provider/回调停止后释放。
            // FA10 第 2 票：per-mount reparse 策略覆盖（未指定则用机器级默认）。
            fastfs::security::ReparsePolicy reparse_policy =
                fastfs::security::mount_audit_policy().reparse;
            fastfs::security::ReparsePolicy parsed_policy{};
            if (fastfs::security::reparse_policy_from_mount_flags(
                    config_.mount_flags, &parsed_policy)) {
                reparse_policy = parsed_policy;
            }
            const int reparse_policy_value = static_cast<int>(reparse_policy);
            if (!readonly_root_.open(root, true,
                                     true, &error_,
                                     config_.service_owned_provider,
                                     &reparse_policy_value)) return 1;
        } else if (GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES) {
            if (!CreateDirectoryW(root.c_str(), nullptr)) {
                error_ = "create root failed: " + std::to_string(GetLastError());
                return 1;
            }
        }

        RootIdentity root_identity{};
        if (!capture_root_identity(root, &root_identity)) {
            error_ = "capture ProjFS root identity failed";
            return 1;
        }

        /*
         * PrjStopVirtualizing 停止 provider 后会保留 virtualization root
         * 的 placeholder 标记。持久 Worker 在同一挂载点恢复时，不能再次
         * 对这个目录调用 PrjMarkDirectoryAsPlaceholder；那会把正常的
         * restart 误判成 root 冲突。先读取公开的 on-disk state，记录本次
         * 是“首次 Mark”还是“接管已有 ProjFS root”。已有 root 仍必须在
         * Start 后通过同一 root identity 与 strict enumeration proof；这
         * 个分支不放宽路径、reparse 或 lower evidence 校验。
         */
        PRJ_FILE_STATE existing_root_state = PRJ_FILE_STATE_INVALID;
        const HRESULT existing_root_state_hr = PrjGetOnDiskFileState(
            root.c_str(), &existing_root_state);
        const bool root_already_placeholder =
            SUCCEEDED(existing_root_state_hr) &&
            existing_root_state != PRJ_FILE_STATE_INVALID &&
            (existing_root_state & PRJ_FILE_STATE_PLACEHOLDER) != 0;

        /* 只有 readonly、无 upper、单一 lower 且同一长期 Backend 能返回
         * snapshot evidence 时才进入 verified-source opt-in。其余前端仍
         * 提供旧的 merged source，但 Worker 不得把它升格为 descriptor。 */
        BackendSnapshotEvidence strict_evidence{};
        const bool root_empty_before_mark =
            root_is_empty_nonreparse(root, root_identity) ||
            root_already_placeholder;
        const bool strict_candidate =
            (config_.mount_flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0 &&
            (config_.mount_flags & FASTFS_MOUNT_FLAG_COPY_ON_WRITE) == 0 &&
            config_.upper_path.empty() && lowers_.size() == 1 &&
            lowers_[0]->snapshot_evidence(&strict_evidence) == 0 &&
            strict_evidence.valid() && root_empty_before_mark;
        std::vector<RootEntryProof> strict_expected_root;
        if (strict_candidate &&
            !collect_strict_root_entries(lowers_[0].get(),
                                         &strict_expected_root)) {
            error_ = "collect strict ProjFS root entries failed";
            lowers_.clear();
            return 1;
        }

        // 3. 首次挂载标记为占位符目录；已有 placeholder 由本次 provider 接管。
        GUID instance_id{};
        bool marked_this_mount = false;
        HRESULT hr = S_OK;
        if (!root_already_placeholder) {
            hr = CoCreateGuid(&instance_id);
            if (FAILED(hr) || guid_is_zero(instance_id)) {
                error_ = "CoCreateGuid for ProjFS root proof failed: " + hr_hex(hr);
                return 1;
            }
            hr = PrjMarkDirectoryAsPlaceholder(root.c_str(), nullptr,
                                               nullptr, &instance_id);
            if (FAILED(hr)) {
                error_ = "MarkDirectoryAsPlaceholder failed: " + hr_hex(hr);
                const auto pf = fastfs::security::probe_projfs_environment();
                if (!pf.ready()) {
                    error_ += "\n" + fastfs::security::format_projfs_remediation_hint(pf);
                } else if (hr == HRESULT_FROM_WIN32(ERROR_REPARSE_TAG_MISMATCH) ||
                           hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
                    error_ += "\n提示：目录存在异常重解析标记或残留 placeholder，可先运行 `fastfsctl cleanup-shadow <挂载目录>` 清理。";
                }
                return 1;
            }
            marked_this_mount = true;
        }

        // 4. 启动虚拟化
        PRJ_CALLBACKS callbacks = {};
        callbacks.StartDirectoryEnumerationCallback = cb_start_enum;
        callbacks.EndDirectoryEnumerationCallback = cb_end_enum;
        callbacks.GetDirectoryEnumerationCallback = cb_get_enum;
        callbacks.GetPlaceholderInfoCallback = cb_get_placeholder_info;
        callbacks.GetFileDataCallback = cb_get_file_data;
        callbacks.QueryFileNameCallback = cb_query_name;
        callbacks.NotificationCallback = cb_notification;
        callbacks.CancelCommandCallback = cb_cancel;

        {
            std::lock_guard<std::mutex> lock(view_mutex_);
            strict_mode_ = strict_candidate;
            if (strict_candidate) {
                view_source_ = std::make_shared<ProjFsViewSource>(
                    lowers_[0].get(), strict_evidence,
                    [this, root, root_identity] {
                        /* Start 后只重验同一 NTFS root 对象。不能在
                         * ProjFsViewSource 的 mutex 内枚举 projected root，
                         * 否则枚举可能回调此 source 并形成锁循环。 */
                        return root_identity_is_stable(root, root_identity) &&
                            (!config_.service_owned_provider ||
                             readonly_root_.revalidate(nullptr));
                    });
            } else {
                view_source_ = std::make_shared<ProjFsViewSource>(
                    config_.mount_point,
                    [this](const std::wstring &path, std::vector<DirEntry> *out) {
                        return readdir_merged(path, out);
                    },
                    [this](const std::wstring &path, void *buffer, size_t size,
                           uint64_t offset, size_t *bytes_read) {
                        return read_merged(path, buffer, size,
                                           offset, bytes_read);
                    });
            }
        }

        mutation_bridge_.prepare(); // 每次启动使用新代，早于任何 ProjFS callback。

        notification_mapping_.NotificationBitMask =
            static_cast<PRJ_NOTIFY_TYPES>(
                PRJ_NOTIFY_NEW_FILE_CREATED |
                PRJ_NOTIFY_FILE_OVERWRITTEN |
                PRJ_NOTIFY_PRE_DELETE |
                PRJ_NOTIFY_PRE_RENAME |
                PRJ_NOTIFY_PRE_SET_HARDLINK |
                PRJ_NOTIFY_FILE_PRE_CONVERT_TO_FULL |
                PRJ_NOTIFY_FILE_RENAMED |
                PRJ_NOTIFY_FILE_HANDLE_CLOSED_FILE_MODIFIED |
                PRJ_NOTIFY_FILE_HANDLE_CLOSED_FILE_DELETED);
        notification_mapping_.NotificationRoot = L"";

        PRJ_STARTVIRTUALIZING_OPTIONS options = {};
        options.Flags = PRJ_FLAG_USE_NEGATIVE_PATH_CACHE;
        options.PoolThreadCount = 8;
        options.ConcurrentThreadCount = 8;
        options.NotificationMappings = &notification_mapping_;
        options.NotificationMappingsCount = 1;

        hr = PrjStartVirtualizing(root.c_str(), &callbacks, this,
                                  &options, &g_ctx_);
        if (FAILED(hr) || g_ctx_ == nullptr) {
            error_ = "PrjStartVirtualizing failed: " + hr_hex(hr);
            const auto pf = fastfs::security::probe_projfs_environment();
            if (!pf.ready()) {
                error_ += "\n" + fastfs::security::format_projfs_remediation_hint(pf);
            } else {
                error_ += "\n提示：若为上次异常退出残留的 placeholder 状态冲突，可先运行 `plyfs cleanup-shadow <挂载目录>` 后重试。";
            }
            if (g_ctx_) {
                PrjStopVirtualizing(g_ctx_);
                g_ctx_ = nullptr;
            }
            mutation_bridge_.close();
            detach_view_source();
            return 1;
        }

        /*
         * 1B-P0.2：只使用公开的 context -> InstanceInfo 合同确认本次
         * Start 仍绑定到 Mark 的同一 root instance。历史按句柄读取
         * instance ID 的接口会在本机 ProjectedFSLib 内崩溃，禁止回归。
         */
        PRJ_VIRTUALIZATION_INSTANCE_INFO instance_info{};
        hr = PrjGetVirtualizationInstanceInfo(g_ctx_, &instance_info);
        if (FAILED(hr) || guid_is_zero(instance_info.InstanceID) ||
            (marked_this_mount && !guid_equal(instance_id,
                                               instance_info.InstanceID)) ||
            instance_info.WriteAlignment == 0 ||
            !root_identity_is_stable(root, root_identity)) {
            error_ = "ProjFS root proof failed after StartVirtualizing: " +
                hr_hex(hr);
            PrjStopVirtualizing(g_ctx_);
            g_ctx_ = nullptr;
            mutation_bridge_.close();
            detach_view_source();
            return 1;
        }

        /*
         * ProjFS 首次枚举时会把 provider 条目注入用户视图；这里主动走一
         * 次真实顶层枚举，确认 strict lower 的 expected set 没有被合并
         * callback 静默吞错或引入未知项。PrjGetOnDiskFileState 可能再次
         * 进入 callback，所以本段刻意不持有 view_mutex_。
         */
        std::string strict_root_failure;
        bool strict_root_ok = true;
        if (strict_candidate) {
            strict_root_proof_active_.store(true, std::memory_order_release);
            strict_root_ok = scan_strict_root_after_start(
                root, root_identity, strict_expected_root,
                &strict_root_failure);
            strict_root_proof_active_.store(false, std::memory_order_release);
            if (strict_root_ok) {
                BackendSnapshotEvidence after{};
                if (lowers_[0]->snapshot_evidence(&after) != 0 ||
                    after != strict_evidence) {
                    strict_root_ok = false;
                    strict_root_failure = "backend evidence changed after scan";
                }
            }
        }
        // 普通 Worker 可以使用 strict source/descriptor，但没有
        // ReadonlyMountRoot pin；只有 Service-owned provider 重验载体 ACL。
        if (strict_root_ok && readonly && config_.service_owned_provider &&
            !readonly_root_.revalidate(&strict_root_failure))
            strict_root_ok = false;
        if (!strict_root_ok) {
            error_ = "ProjFS strict root enumeration proof failed: " +
                strict_root_failure;
            std::fprintf(stderr, "[ProjFS] %s\n", error_.c_str());
            PrjStopVirtualizing(g_ctx_);
            g_ctx_ = nullptr;
            mutation_bridge_.close();
            detach_view_source();
            strict_mode_ = false;
            return 1;
        }

        if (subst_drive_letter_ != L'\0') {
            if (!bind_drive_letter_to_dir(subst_drive_letter_, subst_staging_dir_, &error_)) {
                PrjStopVirtualizing(g_ctx_);
                g_ctx_ = nullptr;
                mutation_bridge_.close();
                detach_view_source();
                strict_mode_ = false;
                return 1;
            }
            subst_drive_bound_ = true;
        }
        staging_rollback.committed = true;

        mounted_ = true;

        // 目录/Git lower 可能被挂载进程之外的 writer 修改；ProjFS
        // notification 只能覆盖虚拟根下的 upper 变更，因此额外订阅
        // lower 的 ReadDirectoryChangesW。事件丢失时发布 Global，宁可
        // 让下一代重建也不继续使用旧 ContentId。
        if (!preopened) start_lower_watchers(lower_paths);

        // 启动后台预取
        start_prefetch();
        return 0;
    }

    int run() override {
        if (!mounted_)
            return 1;
        // PL01: 复用 run() 等待循环定期驱动空闲缓存回收，不增加额外线程。
        const DWORD interval_ms = 30000;
        for (;;) {
            const DWORD wr = WaitForSingleObject(stop_event_, interval_ms);
            if (wr == WAIT_OBJECT_0)
                break;
            if (wr == WAIT_TIMEOUT) {
                if (idle_ttl_sec_ > 0) {
                    cache_trim_idle(idle_ttl_sec_ * 1000ULL);
                    for (auto &lower : lowers_) {
                        if (lower)
                            lower->trim_idle_caches(idle_ttl_sec_);
                    }
                }
                continue;
            }
            break;
        }
        return 0;
    }

    void stop() override {
        SetEvent(stop_event_);
    }

    std::shared_ptr<VfsViewSource> view_source() override {
        std::lock_guard<std::mutex> lock(view_mutex_);
        return view_source_;
    }

    std::shared_ptr<ViewMutationSource> mutation_source() override {
        return mutation_bridge_.source();
    }

    void unmount() override {
        stop();
        // 若通过内置 DefineDosDeviceW 绑定了盘符，先解除盘符映射再停止虚拟化，
        // 避免卸载期间新访问继续落入即将关闭的虚拟根。
        if (subst_drive_bound_ && subst_drive_letter_ != L'\0') {
            unbind_drive_letter_from_dir(subst_drive_letter_, subst_staging_dir_);
            subst_drive_bound_ = false;
        }
        stop_lower_watchers();
        if (prefetch_thread_.joinable()) {
            prefetch_thread_.join();
        }
        // 停止虚拟化并等待回调退场后，才能关闭 Backend/section 和其上游 pin；
        // 提前清除 handle cache 会让在途 ProjFS read 访问已释放的 lower。
        if (g_ctx_) {
            PrjStopVirtualizing(g_ctx_);
            g_ctx_ = nullptr;
        }
        mutation_bridge_.close();
        detach_view_source();
        cache_clear();
        lowers_.clear();
        readonly_root_.reset();
        strict_mode_ = false;
        mounted_ = false;
        if (!subst_staging_dir_.empty()) {
            remove_staging_dir_recursive(subst_staging_dir_);
            subst_staging_dir_.clear();
        }
        subst_drive_letter_ = L'\0';
    }

    const char *name() const override { return "ProjFS"; }

    const std::string &last_error() const override { return error_; }

private:
    static HRESULT backend_error_to_hresult(int rc) {
        if (rc == 0) return S_OK;
        if (rc == ENOENT) return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
        return HRESULT_FROM_WIN32(ERROR_READ_FAULT);
    }

    int readdir_for_provider(const std::wstring &path,
                             std::vector<DirEntry> *out) const {
        if (strict_mode_) {
            if (lowers_.size() != 1) return EIO;
            return lowers_[0]->readdir(path, out);
        }
        return readdir_merged(path, out);
    }

    int stat_for_provider(const std::wstring &path, FileStat *out) const {
        if (strict_mode_) {
            if (lowers_.size() != 1) return EIO;
            return lowers_[0]->stat(path, out);
        }
        int lower_index = -1;
        return find_lower(path, &lower_index, out);
    }

    int read_for_provider(const std::wstring &path, void *buf, uint32_t size,
                          uint64_t offset, size_t *bytes_read) {
        if (!strict_mode_) return read_merged(path, buf, size, offset,
                                              bytes_read);
        if (lowers_.size() != 1) return EIO;
        FileHandle fh = nullptr;
        int rc = lowers_[0]->open(path, &fh, false);
        if (rc != 0 || !fh) return rc != 0 ? rc : EIO;
        rc = lowers_[0]->read(fh, buf, size, offset, bytes_read);
        const int close_rc = lowers_[0]->close(fh);
        return rc != 0 ? rc : close_rc;
    }

    // ------------------------------------------------------------------
    // 路径工具
    // ------------------------------------------------------------------
    static std::wstring to_backend_path(const std::wstring &virtual_path) {
        // ProjFS 路径以 \ 开头（相对虚拟化根），转成后端相对路径（无前导 \）
        std::wstring rel = virtual_path;
        if (!rel.empty() && rel[0] == L'\\') rel = rel.substr(1);
        return rel;
    }

    static std::string to_utf8(const std::wstring &ws) {
        if (ws.empty()) return {};
        int len = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(),
                                       nullptr, 0, nullptr, nullptr);
        if (len <= 0) return "?";
        std::string out((size_t)len, '\0');
        WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(),
                            out.data(), len, nullptr, nullptr);
        return out;
    }

    static std::string hr_hex(HRESULT hr) {
        char buf[16];
        sprintf(buf, "0x%08x", (unsigned)hr);
        return buf;
    }

    // FileStat → PRJ_FILE_BASIC_INFO
    static void stat_to_basic(const FileStat &st, PRJ_FILE_BASIC_INFO *info) {
        info->IsDirectory = st.is_directory;
        info->FileSize = st.file_size;
        info->FileAttributes = st.is_directory
            ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
        info->CreationTime.QuadPart = (LONGLONG)st.creation_time;
        info->LastAccessTime.QuadPart = (LONGLONG)st.last_access_time;
        info->LastWriteTime.QuadPart = (LONGLONG)st.last_write_time;
        info->ChangeTime.QuadPart = (LONGLONG)st.last_write_time;
    }

    // ------------------------------------------------------------------
    // 多 Lower 合并辅助（从高到低：最后加入的层优先级最高）
    // ------------------------------------------------------------------

    // 仅 ENOENT 允许查低层；错误与真实层号分开，避免将获取故障伪装成缺失。
    int find_lower(const std::wstring &path, int *out_index,
                   FileStat *out_st = nullptr) const {
        *out_index = -1;
        for (int i = (int)lowers_.size() - 1; i >= 0; i--) {
            FileStat st;
            const int rc = lowers_[i]->stat(path, &st);
            if (rc == 0) {
                if (out_st) *out_st = st;
                *out_index = i;
                return 0;
            }
            if (rc != ENOENT) return rc;
        }
        return ENOENT;
    }

    // 合并所有 lower 的 readdir（高层优先，去重）
    int readdir_merged(const std::wstring &path,
                       std::vector<DirEntry> *out) const {
        std::set<std::wstring> seen;
        for (int i = (int)lowers_.size() - 1; i >= 0; i--) {
            FileStat st;
            if (!path.empty() &&
                (lowers_[i]->stat(path, &st) != 0 || !st.is_directory))
                continue;
            std::vector<DirEntry> entries;
            if (lowers_[i]->readdir(path, &entries) != 0)
                continue;
            for (auto &e : entries) {
                if (e.name == L"." || e.name == L"..")
                    continue;
                if (seen.find(e.name) != seen.end())
                    continue;
                seen.insert(e.name);
                out->push_back(std::move(e));
            }
        }
        return 0;
    }

    // ------------------------------------------------------------------
    // Handle 缓存：避免 read_merged 每次 open/close；
    // 通过 handle_cache_mutex_ + shared_ptr 引用计数避免并发读与淘汰竞争导致 UAF。
    // ------------------------------------------------------------------
    struct HandleGuard {
        std::shared_ptr<Backend> owner;
        FileHandle fh = nullptr;
        ~HandleGuard() {
            if (owner && fh) owner->close(fh);
        }
    };
    struct CachedHandle {
        std::wstring path;
        int lower_idx = -1;
        std::shared_ptr<HandleGuard> guard;
        uint64_t last_access_ms = 0;
    };

    static constexpr size_t MAX_CACHED_HANDLES = 64;

    static uint64_t monotonic_ms() noexcept {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    static uint64_t read_projfs_idle_ttl_sec() noexcept {
        wchar_t buf[64]{};
        const DWORD n = GetEnvironmentVariableW(
            L"PLYFS_CACHE_IDLE_TTL_SEC", buf, static_cast<DWORD>(std::size(buf)));
        if (n == 0 || n >= std::size(buf))
            return 90;
        uint64_t val = 0;
        bool has_digit = false;
        for (DWORD i = 0; i < n; ++i) {
            const wchar_t ch = buf[i];
            if (ch == L' ' || ch == L'\t') continue;
            if (ch < L'0' || ch > L'9') return 90;
            has_digit = true;
            const uint64_t d = static_cast<uint64_t>(ch - L'0');
            if (val > (UINT64_MAX - d) / 10ULL) return 90;
            val = val * 10ULL + d;
        }
        if (!has_digit) return 90;
        return std::min<uint64_t>(val, 86400ULL);
    }

    // 尝试从缓存中获取 handle，返回带生命周期保护的 shared_ptr
    std::shared_ptr<HandleGuard> cache_get_handle(const std::wstring &path, int lower_idx) {
        std::lock_guard<std::mutex> lk(handle_cache_mutex_);
        const uint64_t now = monotonic_ms();
        for (auto it = handle_cache_.begin(); it != handle_cache_.end(); ++it) {
            if (it->path == path && it->lower_idx == lower_idx) {
                auto guard = it->guard;
                it->last_access_ms = now;
                // LRU：移到末尾（最近使用）
                handle_cache_.splice(handle_cache_.end(), handle_cache_, it);
                return guard;
            }
        }
        return {};
    }

    // 将 handle 加入缓存（淘汰旧条目在锁外释放，避免在锁内调用 backend->close）
    void cache_put_handle(const std::wstring &path, int lower_idx,
                          std::shared_ptr<HandleGuard> guard) {
        std::vector<std::shared_ptr<HandleGuard>> evicted;
        const uint64_t now = monotonic_ms();
        {
            std::lock_guard<std::mutex> lk(handle_cache_mutex_);
            for (auto it = handle_cache_.begin(); it != handle_cache_.end(); ++it) {
                if (it->path == path && it->lower_idx == lower_idx) {
                    evicted.push_back(std::move(it->guard));
                    handle_cache_.erase(it);
                    break;
                }
            }
            while (handle_cache_.size() >= MAX_CACHED_HANDLES) {
                evicted.push_back(std::move(handle_cache_.front().guard));
                handle_cache_.pop_front();
            }
            handle_cache_.push_back({path, lower_idx, std::move(guard), now});
        }
    }

    // 按空闲 TTL 清理陈旧句柄（锁外释放，避免在锁内调用 backend->close）
    void cache_trim_idle(uint64_t idle_ms) {
        std::vector<std::shared_ptr<HandleGuard>> evicted;
        const uint64_t now = monotonic_ms();
        {
            std::lock_guard<std::mutex> lk(handle_cache_mutex_);
            while (!handle_cache_.empty()) {
                const auto &front = handle_cache_.front();
                if (idle_ms == 0 ||
                    (now >= front.last_access_ms && (now - front.last_access_ms) >= idle_ms)) {
                    evicted.push_back(std::move(handle_cache_.front().guard));
                    handle_cache_.pop_front();
                } else {
                    break;
                }
            }
        }
    }

    // 清空缓存（unmount 时调用）
    void cache_clear() {
        std::list<CachedHandle> doomed;
        {
            std::lock_guard<std::mutex> lk(handle_cache_mutex_);
            doomed.swap(handle_cache_);
        }
    }

    // 从第一个存在该文件的 lower 读取（线程安全带 handle 缓存）
    int read_merged(const std::wstring &path, void *buf, size_t size,
                    uint64_t offset, size_t *bytes_read) {
        int li = -1;
        const int lookup_rc = find_lower(path, &li);
        if (lookup_rc != 0)
            return lookup_rc;
        auto owner = lowers_[li];
        auto guard = cache_get_handle(path, li);
        if (!guard) {
            FileHandle fh = nullptr;
            const int open_rc = owner->open(path, &fh, false);
            if (open_rc != 0 || !fh)
                return open_rc != 0 ? open_rc : EIO;
            guard = std::make_shared<HandleGuard>();
            guard->owner = owner;
            guard->fh = fh;
            cache_put_handle(path, li, guard);
        }
        return owner->read(guard->fh, buf, size, offset, bytes_read);
    }

    // ------------------------------------------------------------------
    // 枚举会话
    // ------------------------------------------------------------------
    struct EnumEntry {
        std::wstring name;
        PRJ_FILE_BASIC_INFO info;
    };
    struct EnumSession {
        std::vector<EnumEntry> entries;
        size_t cursor = 0;
        std::wstring search_expression;
        bool search_captured = false;
    };

    std::map<GUID, EnumSession, bool(*)(const GUID&, const GUID&)> sessions_{
        [](const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) < 0; }};

    // ------------------------------------------------------------------
    // ProjFS 回调（静态，经 g_self 访问实例）
    // ------------------------------------------------------------------
    static ProjFsFrontend *g_self;

    static HRESULT CALLBACK cb_start_enum(const PRJ_CALLBACK_DATA *cb,
                                          const GUID *enumId) {
        ProjFsFrontend *self = g_self;
        if (!self || self->lowers_.empty()) return E_INVALIDARG;
        EnumSession sess;
        std::wstring dp = to_backend_path(
            cb->FilePathName ? cb->FilePathName : L"");

        std::vector<DirEntry> entries;
        const int read_rc = self->readdir_for_provider(dp, &entries);
        if (read_rc != 0) return backend_error_to_hresult(read_rc);
        for (auto &e : entries) {
            if (e.name.empty() || e.name == L"." || e.name == L".." ||
                (e.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                return HRESULT_FROM_WIN32(ERROR_READ_FAULT);
            }
            EnumEntry ee;
            ee.name = e.name;
            stat_to_basic_from_entry(e, &ee.info);
            ee.info.FileAttributes = fastfs::projfs::readonly_attributes(
                ee.info.FileAttributes, ee.info.IsDirectory != FALSE,
                (self->config_.mount_flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0);
            sess.entries.push_back(std::move(ee));
        }
        std::sort(sess.entries.begin(), sess.entries.end(),
                  [](const EnumEntry &a, const EnumEntry &b) {
                      return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0;
                  });
        sess.cursor = 0;
        {
            std::lock_guard<std::mutex> lk(self->sessions_mutex_);
            self->sessions_[*enumId] = std::move(sess);
        }
        return S_OK;
    }

    static void stat_to_basic_from_entry(const DirEntry &e, PRJ_FILE_BASIC_INFO *info) {
        info->IsDirectory = (e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        info->FileSize = e.file_size;
        info->FileAttributes = e.attributes;
        info->CreationTime.QuadPart = (LONGLONG)e.creation_time;
        info->LastAccessTime.QuadPart = (LONGLONG)e.last_access_time;
        info->LastWriteTime.QuadPart = (LONGLONG)e.last_write_time;
        info->ChangeTime.QuadPart = (LONGLONG)e.last_write_time;
    }

    static HRESULT CALLBACK cb_end_enum(const PRJ_CALLBACK_DATA *cb,
                                        const GUID *enumId) {
        if (g_self) {
            std::lock_guard<std::mutex> lk(g_self->sessions_mutex_);
            g_self->sessions_.erase(*enumId);
        }
        return S_OK;
    }

    static HRESULT CALLBACK cb_get_enum(const PRJ_CALLBACK_DATA *cb,
                                        const GUID *enumId,
                                        PCWSTR searchExpression,
                                        PRJ_DIR_ENTRY_BUFFER_HANDLE buffer) {
        ProjFsFrontend *self = g_self;
        if (!self) return E_INVALIDARG;
        std::lock_guard<std::mutex> lk(self->sessions_mutex_);
        auto it = self->sessions_.find(*enumId);
        if (it == self->sessions_.end())
            return E_INVALIDARG;
        EnumSession &sess = it->second;

        const bool restart = (cb->Flags & PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN) != 0;
        if (restart) {
            sess.cursor = 0;
            sess.search_captured = false;
        }
        if (!sess.search_captured) {
            if (searchExpression && searchExpression[0] != L'\0') {
                sess.search_expression = searchExpression;
            } else {
                sess.search_expression.clear();
            }
            sess.search_captured = true;
        }

        const bool single_entry =
            (cb->Flags & PRJ_CB_DATA_FLAG_ENUM_RETURN_SINGLE_ENTRY) != 0;
        size_t added = 0;
        while (sess.cursor < sess.entries.size()) {
            EnumEntry &e = sess.entries[sess.cursor];
            if (!sess.search_expression.empty() &&
                !PrjFileNameMatch(e.name.c_str(), sess.search_expression.c_str())) {
                sess.cursor++;
                continue;
            }
            HRESULT hr = PrjFillDirEntryBuffer(e.name.c_str(), &e.info, buffer);
            if (hr != S_OK) {
                return (added == 0) ? hr : S_OK;
            }
            sess.cursor++;
            added++;
            if (single_entry) break;
        }
        return S_OK;
    }

    static HRESULT CALLBACK cb_get_placeholder_info(const PRJ_CALLBACK_DATA *cb) {
#ifdef FASTFS_PROJFS_TEST_TRACE
        fastfs::projfs::test_trace::Call trace(2, 0, -1, cb ? cb->FilePathName : nullptr);
        return trace.finish(cb_get_placeholder_info_impl(cb, &trace));
#else
        return cb_get_placeholder_info_impl(cb);
#endif
    }

    static HRESULT cb_get_placeholder_info_impl(const PRJ_CALLBACK_DATA *cb
#ifdef FASTFS_PROJFS_TEST_TRACE
        , fastfs::projfs::test_trace::Call *trace
#endif
    ) {
        ProjFsFrontend *self = g_self;
        if (!self || self->lowers_.empty()) return E_INVALIDARG;
        std::wstring dp = to_backend_path(
            cb->FilePathName ? cb->FilePathName : L"");
        FileStat st;
        const int stat_rc = self->stat_for_provider(dp, &st);
        if (stat_rc != 0)
            return backend_error_to_hresult(stat_rc);

        PRJ_PLACEHOLDER_INFO info = {};
        stat_to_basic(st, &info.FileBasicInfo);
        info.FileBasicInfo.FileAttributes = fastfs::projfs::readonly_attributes(
            info.FileBasicInfo.FileAttributes, st.is_directory,
            (self->config_.mount_flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0);
        info.VersionInfo.ContentID[0] = 1;
        info.VersionInfo.ProviderID[0] = 2;

#ifdef FASTFS_PROJFS_TEST_TRACE
        trace->write_begin(st.is_directory);
#endif
        const HRESULT result = PrjWritePlaceholderInfo(
            cb->NamespaceVirtualizationContext, cb->FilePathName,
            &info, sizeof(info));
#ifdef FASTFS_PROJFS_TEST_TRACE
        trace->write_end(result);
#endif
        return result;
    }

    static HRESULT CALLBACK cb_get_file_data(const PRJ_CALLBACK_DATA *cb,
                                             UINT64 byteOffset, UINT32 length) {
        ProjFsFrontend *self = g_self;
        if (!self || self->lowers_.empty()) return E_INVALIDARG;
        if (length == 0) return S_OK;
        std::wstring dp = to_backend_path(
            cb->FilePathName ? cb->FilePathName : L"");

        // 按 4 MiB（页与扇区对齐）分片写入，避免超大请求一次性分配过大对齐缓冲，
        // 并在短读时循环补齐；遇到提前 EOF/读错直接返回错误而不静默填零。
        constexpr UINT32 kMaxChunk = 4u * 1024u * 1024u;
        const UINT32 alloc_len = (length < kMaxChunk) ? length : kMaxChunk;
        PVOID buf = PrjAllocateAlignedBuffer(
            cb->NamespaceVirtualizationContext, alloc_len);
        if (!buf)
            return E_OUTOFMEMORY;

        UINT64 cur_offset = byteOffset;
        UINT32 remaining = length;
        HRESULT hr = S_OK;
        while (remaining > 0) {
            const UINT32 want = (remaining < alloc_len) ? remaining : alloc_len;
            UINT32 filled = 0;
            while (filled < want) {
                size_t rd = 0;
                const int rc = self->read_for_provider(
                    dp, static_cast<BYTE *>(buf) + filled,
                    want - filled, cur_offset + filled, &rd);
                if (rc != 0 || rd == 0) {
                    hr = HRESULT_FROM_WIN32(ERROR_READ_FAULT);
                    break;
                }
                filled += static_cast<UINT32>(rd);
            }
            if (FAILED(hr)) break;
            hr = PrjWriteFileData(cb->NamespaceVirtualizationContext,
                                  &cb->DataStreamId, buf, cur_offset, filled);
            if (FAILED(hr)) break;
            cur_offset += filled;
            remaining -= filled;
        }
        PrjFreeAlignedBuffer(buf);
        return hr;
    }

    static HRESULT CALLBACK cb_query_name(const PRJ_CALLBACK_DATA *cb) {
        return S_OK;
    }

    static HRESULT CALLBACK cb_notification(const PRJ_CALLBACK_DATA *cb,
                                            BOOLEAN isDir,
                                            PRJ_NOTIFICATION notification,
                                            PCWSTR destName,
                                            PRJ_NOTIFICATION_PARAMETERS *params) {
#ifdef FASTFS_PROJFS_TEST_TRACE
        fastfs::projfs::test_trace::Call trace(1, static_cast<uint32_t>(notification),
            isDir ? 1 : 0, cb ? cb->FilePathName : nullptr, destName);
        return trace.finish(cb_notification_impl(cb, isDir, notification, destName, params));
#else
        return cb_notification_impl(cb, isDir, notification, destName, params);
#endif
    }

    static HRESULT cb_notification_impl(const PRJ_CALLBACK_DATA *cb,
                                       BOOLEAN isDir, PRJ_NOTIFICATION notification,
                                       PCWSTR destName, PRJ_NOTIFICATION_PARAMETERS *params) {
        ProjFsFrontend *self = g_self;
        if (!self)
            return S_OK;
        if (self->strict_root_proof_active_.load(std::memory_order_acquire))
            return S_OK;
        // 前置通知可否决操作；只读时不能让物化、删除、改名或硬链接进入 COW。
        // 不依赖 FILE_OPENED（无 desired-access 信息），也不改变源或 mount root ACL。
        if (fastfs::projfs::readonly_notification_denied(
                (self->config_.mount_flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0,
                notification))
            return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
        std::wstring path = to_backend_path(
            cb && cb->FilePathName ? cb->FilePathName : L"");
        std::wstring destination = to_backend_path(destName ? destName : L"");
        std::shared_ptr<ProjFsViewSource> source;
        {
            std::lock_guard<std::mutex> lock(self->view_mutex_);
            source = self->view_source_;
        }
        if (!source)
            return S_OK;
        switch (notification) {
        case PRJ_NOTIFICATION_PRE_DELETE:
        case PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_DELETED:
            source->notify_tombstone(path);
            break;
        case PRJ_NOTIFICATION_PRE_RENAME:
            source->notify_change({ViewChangeKind::Subtree, path, 0});
            if (!destination.empty())
                source->notify_change({ViewChangeKind::Subtree,
                                       destination, 0});
            break;
        case PRJ_NOTIFICATION_FILE_RENAMED:
            source->notify_change({ViewChangeKind::Subtree, path, 0});
            if (!destination.empty())
                source->notify_change({ViewChangeKind::Subtree,
                                       destination, 0});
            break;
        default:
            source->notify_change({isDir ? ViewChangeKind::Subtree
                                         : ViewChangeKind::Path,
                                   path, 0});
            break;
        }
        self->mutation_bridge_.notify(notification, isDir != FALSE, path, destination);
        (void)params;
        return S_OK;
    }

    static VOID CALLBACK cb_cancel(const PRJ_CALLBACK_DATA *cb) {
    }

    // ------------------------------------------------------------------
    // 成员
    // ------------------------------------------------------------------
    std::vector<std::shared_ptr<Backend>> lowers_;  // 从底到顶的只读层
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT g_ctx_ = nullptr;
    HANDLE stop_event_ = nullptr;
    bool mounted_ = false;
    std::string error_;
    FrontendConfig config_;
    fastfs::security::ReadonlyMountRoot readonly_root_;
    std::thread prefetch_thread_;
    std::atomic<bool> prefetch_done_{false};
    std::mutex handle_cache_mutex_;
    std::list<CachedHandle> handle_cache_;  // LRU handle 缓存
    uint64_t idle_ttl_sec_ = 90;
    std::mutex sessions_mutex_;
    std::mutex view_mutex_;
    std::shared_ptr<ProjFsViewSource> view_source_;
    fastfs::projfs::ProjFsMutationBridge mutation_bridge_;
    bool strict_mode_ = false;
    std::atomic<bool> strict_root_proof_active_{false};
    PRJ_NOTIFICATION_MAPPING notification_mapping_{};

    std::vector<std::thread> lower_watchers_;
    wchar_t subst_drive_letter_ = L'\0';
    std::wstring subst_staging_dir_;
    bool subst_drive_bound_ = false;

    void cleanup_subst_drive_resources() {
        if (subst_drive_bound_ && subst_drive_letter_ != L'\0') {
            unbind_drive_letter_from_dir(subst_drive_letter_, subst_staging_dir_);
            subst_drive_bound_ = false;
        }
        if (!subst_staging_dir_.empty()) {
            remove_staging_dir_recursive(subst_staging_dir_);
            subst_staging_dir_.clear();
        }
        subst_drive_letter_ = L'\0';
    }

    void detach_view_source() {
        std::lock_guard<std::mutex> lock(view_mutex_);
        if (view_source_)
            view_source_->detach();
        view_source_.reset();
    }

    void publish_lower_change(ViewChangeKind kind,
                              const std::wstring &relative_path) {
        std::shared_ptr<ProjFsViewSource> source;
        {
            std::lock_guard<std::mutex> lock(view_mutex_);
            source = view_source_;
        }
        if (source)
            source->notify_external_change({kind, relative_path, 0});
    }

    void watch_lower_directory(const std::wstring &root) {
        HANDLE directory = CreateFileW(
            root.c_str(), FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            nullptr);
        if (directory == INVALID_HANDLE_VALUE) {
            publish_lower_change(ViewChangeKind::Global, L"");
            return;
        }

        HANDLE io_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!io_event) {
            CloseHandle(directory);
            publish_lower_change(ViewChangeKind::Global, L"");
            return;
        }
        std::vector<BYTE> buffer(64 * 1024);
        constexpr DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME |
            FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_ATTRIBUTES |
            FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE |
            FILE_NOTIFY_CHANGE_CREATION;

        for (;;) {
            OVERLAPPED overlapped{};
            overlapped.hEvent = io_event;
            ResetEvent(io_event);
            BOOL issued = ReadDirectoryChangesW(
                directory, buffer.data(), static_cast<DWORD>(buffer.size()),
                TRUE, filter, nullptr, &overlapped, nullptr);
            if (!issued && GetLastError() != ERROR_IO_PENDING) {
                publish_lower_change(ViewChangeKind::Global, L"");
                break;
            }

            HANDLE waits[] = {stop_event_, io_event};
            DWORD wait = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (wait == WAIT_OBJECT_0) {
                CancelIoEx(directory, &overlapped);
                break;
            }
            if (wait != WAIT_OBJECT_0 + 1) {
                publish_lower_change(ViewChangeKind::Global, L"");
                break;
            }

            DWORD bytes = 0;
            if (!GetOverlappedResult(directory, &overlapped, &bytes, FALSE)) {
                DWORD detail = GetLastError();
                if (detail != ERROR_OPERATION_ABORTED)
                    publish_lower_change(ViewChangeKind::Global, L"");
                break;
            }
            if (bytes == 0) {
                publish_lower_change(ViewChangeKind::Global, L"");
                continue;
            }

            bool global = false;
            DWORD offset = 0;
            do {
                if (offset + sizeof(FILE_NOTIFY_INFORMATION) > bytes) {
                    global = true;
                    break;
                }
                auto *info = reinterpret_cast<FILE_NOTIFY_INFORMATION *>(
                    buffer.data() + offset);
                size_t name_chars = info->FileNameLength / sizeof(wchar_t);
                if (name_chars == 0 ||
                    offset + offsetof(FILE_NOTIFY_INFORMATION, FileName) +
                            info->FileNameLength > bytes) {
                    global = true;
                    break;
                }
                std::wstring relative(info->FileName, name_chars);
                ViewChangeKind kind = ViewChangeKind::Path;
                switch (info->Action) {
                case FILE_ACTION_ADDED:
                case FILE_ACTION_REMOVED:
                case FILE_ACTION_RENAMED_OLD_NAME:
                case FILE_ACTION_RENAMED_NEW_NAME:
                    kind = ViewChangeKind::Subtree;
                    break;
                case FILE_ACTION_MODIFIED:
                    kind = ViewChangeKind::Path;
                    break;
                default:
                    global = true;
                    break;
                }
                if (!global)
                    publish_lower_change(kind, relative);
                if (info->NextEntryOffset == 0)
                    break;
                if (info->NextEntryOffset <
                    offsetof(FILE_NOTIFY_INFORMATION, FileName) ||
                    offset + info->NextEntryOffset >= bytes) {
                    global = true;
                    break;
                }
                offset += info->NextEntryOffset;
            } while (offset < bytes);
            if (global)
                publish_lower_change(ViewChangeKind::Global, L"");
        }

        CloseHandle(io_event);
        CloseHandle(directory);
    }

    void start_lower_watchers(const std::vector<std::wstring> &lower_paths) {
        stop_lower_watchers();
        for (const auto &path : lower_paths) {
            DWORD attrs = GetFileAttributesW(path.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES ||
                (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)
                continue;
            try {
                lower_watchers_.emplace_back(
                    [this, path] { watch_lower_directory(path); });
            } catch (...) {
                // watcher 线程创建失败不应阻塞挂载；通过 Global dirty
                // 关闭当前代际 fast path，仍由挂载视图保证正确性。
                publish_lower_change(ViewChangeKind::Global, L"");
            }
        }
    }

    void stop_lower_watchers() {
        if (lower_watchers_.empty())
            return;
        SetEvent(stop_event_);
        for (auto &watcher : lower_watchers_) {
            if (watcher.joinable())
                watcher.join();
        }
        lower_watchers_.clear();
    }

    // ------------------------------------------------------------------
    // 后台预取：先按 PE 依赖链优先读（DLL 链），再扫各 lower 根目录小文件
    // 缓解 ProjFS 首读小文件的固定回调开销（~1ms/文件）
    // ------------------------------------------------------------------
    void start_prefetch() {
        if (prefetch_thread_.joinable())
            return;
        prefetch_done_ = false;
        prefetch_thread_ = std::thread([this] {
            auto t0 = std::chrono::steady_clock::now();
            size_t prefetched = 0;
            std::vector<char> buf(1024 * 1024);

            auto is_stopping = [this]() -> bool {
                return stop_event_ &&
                       WaitForSingleObject(stop_event_, 0) == WAIT_OBJECT_0;
            };

            // 1. 依赖链优先：找根目录第一个 *.exe，解析其导入表（2 层递归），
            //    把依赖 DLL 先读入缓存（应用启动阶段最关键的文件）
            auto read_file_cached = [&](const std::wstring &rel,
                                        uint64_t fsize) -> bool {
                if (is_stopping()) return false;
                if (fsize == 0 || fsize > 1024 * 1024) return false;
                size_t rd = 0;
                return read_merged(rel, buf.data(), static_cast<size_t>(fsize), 0, &rd) == 0
                       && rd > 0;
            };

            // 收集各 lower 根目录条目（高层优先）
            std::map<std::wstring, uint64_t> root_files;   // 名 → 大小
            for (int li = (int)lowers_.size() - 1; li >= 0; li--) {
                std::vector<DirEntry> entries;
                if (lowers_[li]->readdir(L"", &entries) != 0)
                    continue;
                for (auto &e : entries) {
                    if (!(e.attributes & FILE_ATTRIBUTE_DIRECTORY) &&
                        root_files.find(e.name) == root_files.end())
                        root_files[e.name] = e.file_size;
                }
            }

            // 找第一个 *.exe 并解析依赖链
            std::vector<std::wstring> dep_paths;
            for (auto &kv : root_files) {
                if (kv.first.size() > 4 &&
                    _wcsicmp(kv.first.substr(kv.first.size() - 4).c_str(),
                             L".exe") == 0) {
                    // 读 exe 头部（1MB 内）解析导入表
                    std::vector<char> exe_buf((size_t)std::min<uint64_t>(
                        kv.second, 1024 * 1024));
                    size_t rd = 0;
                    if (read_merged(kv.first, exe_buf.data(),
                                    (uint32_t)exe_buf.size(), 0, &rd) == 0 &&
                        rd > 0) {
                        std::vector<std::string> dlls =
                            parse_pe_imports(exe_buf.data(), rd);
                        for (auto &dll : dlls) {
                            std::wstring wdll(dll.begin(), dll.end());
                            if (root_files.find(wdll) != root_files.end()) {
                                dep_paths.push_back(wdll);
                                // 2 层：再解析 DLL 的依赖
                                std::vector<char> dll_buf((size_t)std::min<uint64_t>(
                                    root_files[wdll], 1024 * 1024));
                                size_t rd2 = 0;
                                if (read_merged(wdll, dll_buf.data(),
                                                (uint32_t)dll_buf.size(), 0,
                                                &rd2) == 0 && rd2 > 0) {
                                    auto dlls2 =
                                        parse_pe_imports(dll_buf.data(), rd2);
                                    for (auto &d2 : dlls2) {
                                        std::wstring wd2(d2.begin(), d2.end());
                                        if (root_files.find(wd2) != root_files.end() &&
                                            dep_paths.end() == std::find(
                                                dep_paths.begin(), dep_paths.end(),
                                                wd2))
                                            dep_paths.push_back(wd2);
                                    }
                                }
                            }
                        }
                    }
                    break;   // 只分析第一个 exe
                }
            }

            // 预取依赖链（顺序：exe → 直接依赖 → 传递依赖）
            for (auto &rel : dep_paths) {
                if (is_stopping()) break;
                auto it = root_files.find(rel);
                if (it != root_files.end() && read_file_cached(rel, it->second))
                    prefetched++;
            }

            // 2. 其余小文件（<=1MB）
            for (auto &kv : root_files) {
                if (is_stopping()) break;
                if (kv.first.size() > 4 &&
                    _wcsicmp(kv.first.substr(kv.first.size() - 4).c_str(),
                             L".exe") == 0)
                    continue;   // exe 已在依赖链阶段处理
                if (read_file_cached(kv.first, kv.second))
                    prefetched++;
            }

            auto t1 = std::chrono::steady_clock::now();
            double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
            fprintf(stderr, "[ProjFS] prefetch done: %zu files (deps %zu) in %.1f ms\n",
                    prefetched, dep_paths.size(), ms);
            prefetch_done_ = true;
        });
    }
};

ProjFsFrontend *ProjFsFrontend::g_self = nullptr;

// ------------------------------------------------------------------
// 插件导出（projfs-frontend.dll，无 GPL）
// ------------------------------------------------------------------
VFSBRIDGE_EXPORT_PLUGIN_ABI()

#ifdef FASTFS_PROJFS_TEST_TRACE
// 只在显式测试构建导出，控制线程drain；不改变公共插件ABI版本或注册协议。
extern "C" __declspec(dllexport) uint32_t fastfs_projfs_test_trace_drain(
    ProjfsTestTraceEmit emit, void *context, uint64_t *dropped) {
    return fastfs::projfs::test_trace::drain(emit, context, dropped);
}
#endif

static std::unique_ptr<VfsFrontend> create_projfs_frontend(const FrontendConfig &config) {
    auto f = std::make_unique<ProjFsFrontend>(config);
    return f;
}

// ProjFS 可用性检测（本插件 DLL 内探测 prjflt.sys，系统组件无 GPL）
static bool projfs_available() {
    return GetFileAttributesA("C:\\Windows\\System32\\drivers\\prjflt.sys")
           != INVALID_FILE_ATTRIBUTES;
}

// 插件初始化入口：宿主 LoadLibrary 本 DLL 后调用
extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    vfsbridge_register(FrontendType::ProjFs, create_projfs_frontend,
                       projfs_available);
}
