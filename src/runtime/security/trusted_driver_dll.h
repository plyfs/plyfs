/**
 * @file trusted_driver_dll.h
 *
 * 统一的外部内核驱动用户态 DLL 准入校验器（WinFsp: winfsp-x64.dll，Dokany 2: dokan2.dll）。
 *
 * Service-owned Worker 准入边界（同时适用于 WinFsp 与 Dokany 2）：
 *   1. 受控来源解析（绝不扫描用户 PATH 或当前目录）：
 *      - WinFsp: HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir -> HKLM\SOFTWARE\WinFsp\InstallDir
 *                -> %ProgramFiles(x86)%\WinFsp\bin\winfsp-x64.dll
 *                -> %ProgramFiles%\WinFsp\bin\winfsp-x64.dll
 *      - Dokan : %SystemRoot%\System32\dokan2.dll
 *   2. 路径防劫持：文件自身与驱动器根以下全部祖先目录均不得为 reparse point / junction。
 *   3. 句柄 Pin（防 TOCTOU）：以仅共享读（FILE_SHARE_READ，禁止写/删共享）打开文件句柄，
 *      贯穿 ACL 校验、WinVerifyTrust 离线签名校验与 LoadLibraryExW 加载。
 *   4. 管理员只读 ACL 校验：文件及驱动器根以下各祖先目录的 Owner 必须是 SYSTEM /
 *      Administrators / TrustedInstaller，且非管理员 SID 不得拥有写/改/删/改权位。
 *   5. 离线 Authenticode 校验：动态加载 System32 wintrust.dll 并直接对已 Pin 句柄调用
 *      WinVerifyTrust（WTD_REVOKE_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL，零联网卡顿，
 *      不硬编码版本哈希或证书指纹）。
 *   6. 隔离加载 + 导出符号校验：以 LOAD_LIBRARY_SEARCH_SYSTEM32 加载（禁止从驱动目录
 *      做二次 DLL Sideloading），校验模块文件身份与核心导出符号一致。
 */

#ifndef FASTFS_TRUSTED_DRIVER_DLL_H
#define FASTFS_TRUSTED_DRIVER_DLL_H

#include <cstdint>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <softpub.h>
#include <wintrust.h>
#endif

namespace fastfs::security {

enum class DriverDllKind {
    WinFsp,
    Dokan,
};

struct TrustedDriverDllOptions {
    bool require_authenticode = true;
    bool require_admin_acl = true;
    bool load_into_process = true;
    bool check_required_export = true;
};

struct TrustedDriverDllResult {
    bool ok = false;
    bool file_missing = false;
    std::wstring resolved_path;
#ifdef _WIN32
    HMODULE module = nullptr;
#else
    void *module = nullptr;
#endif
    bool already_loaded = false;
    bool signature_verified = false;
    bool acl_verified = false;
    std::string reason;
};

#ifdef _WIN32
namespace detail {

struct ScopedWinHandle final {
    HANDLE h = INVALID_HANDLE_VALUE;
    ~ScopedWinHandle() {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) {
            CloseHandle(h);
        }
    }
    ScopedWinHandle() = default;
    explicit ScopedWinHandle(HANDLE v) : h(v) {}
    ScopedWinHandle(const ScopedWinHandle &) = delete;
    ScopedWinHandle &operator=(const ScopedWinHandle &) = delete;
};

struct ScopedLocalMem final {
    HLOCAL ptr = nullptr;
    ~ScopedLocalMem() {
        if (ptr != nullptr) {
            LocalFree(ptr);
        }
    }
};

struct ScopedSid final {
    PSID sid = nullptr;
    ~ScopedSid() {
        if (sid != nullptr) {
            FreeSid(sid);
        }
    }
};

inline bool is_ascii_alpha(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

inline std::wstring normalize_slashes(std::wstring p) {
    for (wchar_t &c : p) {
        if (c == L'/') c = L'\\';
    }
    while (p.size() > 3 && p.back() == L'\\') {
        p.pop_back();
    }
    return p;
}

inline bool is_absolute_drive_path(const std::wstring &p) {
    if (p.size() < 4) return false;
    if (!is_ascii_alpha(p[0]) || p[1] != L':' || p[2] != L'\\') return false;
    if (p.find(L"\\..\\") != std::wstring::npos ||
        (p.size() >= 3 && p.compare(p.size() - 3, 3, L"\\..") == 0)) {
        return false;
    }
    return true;
}

inline bool regular_file_exists_no_dir(const std::wstring &path) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES &&
           (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

inline bool query_hklm_string_value(const wchar_t *subkey,
                                    const wchar_t *value_name,
                                    std::wstring *out) {
    if (out != nullptr) out->clear();
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD bytes = 0;
    const LONG q1 = RegQueryValueExW(key, value_name, nullptr, &type, nullptr, &bytes);
    if (q1 != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) ||
        bytes == 0 || bytes > 65536) {
        RegCloseKey(key);
        return false;
    }
    std::wstring buf(bytes / sizeof(wchar_t) + 1, L'\0');
    const LONG q2 = RegQueryValueExW(
        key, value_name, nullptr, &type,
        reinterpret_cast<LPBYTE>(buf.data()), &bytes);
    RegCloseKey(key);
    if (q2 != ERROR_SUCCESS) return false;
    while (!buf.empty() && buf.back() == L'\0') {
        buf.pop_back();
    }
    if (buf.empty()) return false;
    if (type == REG_EXPAND_SZ) {
        std::vector<wchar_t> expanded(32768, L'\0');
        const DWORD n = ExpandEnvironmentStringsW(
            buf.c_str(), expanded.data(), static_cast<DWORD>(expanded.size()));
        if (n > 0 && n < expanded.size()) {
            buf.assign(expanded.data(), n - 1);
        }
    }
    if (out != nullptr) *out = std::move(buf);
    return true;
}

inline std::wstring get_env_wide(const wchar_t *name) {
    std::vector<wchar_t> buf(4096, L'\0');
    const DWORD n = GetEnvironmentVariableW(
        name, buf.data(), static_cast<DWORD>(buf.size()));
    if (n == 0 || n >= buf.size()) return {};
    return std::wstring(buf.data(), n);
}

inline bool is_trusted_admin_sid(PSID sid) {
    if (sid == nullptr || !IsValidSid(sid)) return false;

    BYTE system_sid[SECURITY_MAX_SID_SIZE]{};
    DWORD system_size = sizeof(system_sid);
    if (CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid, &system_size) &&
        EqualSid(sid, system_sid)) {
        return true;
    }

    BYTE admins_sid[SECURITY_MAX_SID_SIZE]{};
    DWORD admins_size = sizeof(admins_sid);
    if (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins_sid, &admins_size) &&
        EqualSid(sid, admins_sid)) {
        return true;
    }

    // NT SERVICE\TrustedInstaller:
    // S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    ScopedSid ti_sid;
    if (AllocateAndInitializeSid(
            &nt_auth, 6,
            80u,
            956008885u,
            3418522649u,
            1831038044u,
            1853292631u,
            2271478464u,
            0u, 0u,
            &ti_sid.sid) &&
        EqualSid(sid, ti_sid.sid)) {
        return true;
    }

    return false;
}

inline bool verify_handle_admin_only_write_acl(HANDLE h,
                                               bool is_directory,
                                               std::string *reason) {
    PSID owner_sid = nullptr;
    PACL dacl = nullptr;
    ScopedLocalMem sd;
    const DWORD sec_rc = GetSecurityInfo(
        h,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner_sid,
        nullptr,
        &dacl,
        nullptr,
        &sd.ptr);
    if (sec_rc != ERROR_SUCCESS) {
        if (reason) *reason = "acl_query_failed";
        return false;
    }
    if (!is_trusted_admin_sid(owner_sid)) {
        if (reason) *reason = "untrusted_owner_sid";
        return false;
    }
    if (dacl == nullptr) {
        // NULL DACL grants full access to Everyone.
        if (reason) *reason = "null_dacl_rejected";
        return false;
    }

    ACL_SIZE_INFORMATION acl_info{};
    if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
        if (reason) *reason = "dacl_info_failed";
        return false;
    }

    const DWORD dangerous_mask =
        FILE_WRITE_DATA |
        FILE_APPEND_DATA |
        FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES |
        DELETE |
        WRITE_DAC |
        WRITE_OWNER |
        GENERIC_WRITE |
        GENERIC_ALL |
        (is_directory ? FILE_DELETE_CHILD : 0u);

    for (DWORD i = 0; i < acl_info.AceCount; ++i) {
        LPVOID raw_ace = nullptr;
        if (!GetAce(dacl, i, &raw_ace) || raw_ace == nullptr) {
            if (reason) *reason = "dacl_ace_read_failed";
            return false;
        }
        const auto *hdr = reinterpret_cast<const ACE_HEADER *>(raw_ace);
        if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            continue;
        }
        // INHERIT_ONLY_ACE (e.g. CREATOR OWNER) does not apply to this object itself.
        if ((hdr->AceFlags & INHERIT_ONLY_ACE) != 0) {
            continue;
        }
        const auto *allow_ace = reinterpret_cast<const ACCESS_ALLOWED_ACE *>(raw_ace);
        if ((allow_ace->Mask & dangerous_mask) == 0) {
            continue;
        }
        PSID trustee = const_cast<PSID>(reinterpret_cast<const void *>(&allow_ace->SidStart));
        if (!is_trusted_admin_sid(trustee)) {
            if (reason) *reason = is_directory ? "directory_writable_by_non_admin"
                                               : "file_writable_by_non_admin";
            return false;
        }
    }
    return true;
}

inline bool resolve_final_dos_path(HANDLE h, std::wstring *out) {
    if (out != nullptr) out->clear();
    std::vector<wchar_t> buf(32768, L'\0');
    const DWORD n = GetFinalPathNameByHandleW(
        h, buf.data(), static_cast<DWORD>(buf.size()),
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (n == 0 || n >= buf.size()) return false;
    std::wstring p(buf.data(), n);
    if (p.size() >= 4 && p.compare(0, 4, L"\\\\?\\") == 0) {
        p.erase(0, 4);
    }
    p = normalize_slashes(std::move(p));
    if (!is_absolute_drive_path(p)) return false;
    if (out != nullptr) *out = std::move(p);
    return true;
}

inline bool verify_ancestor_dirs_no_reparse_and_acl(const std::wstring &file_path,
                                                    bool check_acl,
                                                    bool allow_admin_reparse,
                                                    std::string *reason) {
    std::wstring cur = file_path;
    for (;;) {
        const size_t slash = cur.find_last_of(L'\\');
        if (slash == std::wstring::npos || slash <= 2) {
            // Reached drive root (e.g. "C:\"); stop here because Windows
            // drive roots grant Authenticated Users CreateDirectories by default.
            break;
        }
        cur.resize(slash);
        const DWORD attr = GetFileAttributesW(cur.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            if (reason) *reason = "ancestor_directory_missing";
            return false;
        }
        const bool is_reparse = (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if (is_reparse && !allow_admin_reparse) {
            if (reason) *reason = "reparse_point_ancestor_rejected";
            return false;
        }
        // Always enforce admin-only write ACL on any reparse-point ancestor
        // (e.g. WinFsp 2.2+ official SxS junction `Program Files (x86)\WinFsp\bin`
        // owned by SYSTEM is trusted, while any user-writable junction is rejected).
        if (check_acl || is_reparse) {
            ScopedWinHandle dir_h(CreateFileW(
                cur.c_str(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr));
            if (dir_h.h == INVALID_HANDLE_VALUE) {
                if (reason) *reason = "ancestor_directory_open_failed";
                return false;
            }
            BY_HANDLE_FILE_INFORMATION dir_info{};
            if (!GetFileInformationByHandle(dir_h.h, &dir_info) ||
                (dir_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                if (reason) *reason = "ancestor_directory_open_failed";
                return false;
            }
            const bool handle_is_reparse =
                (dir_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (handle_is_reparse && !allow_admin_reparse) {
                if (reason) *reason = "reparse_point_ancestor_rejected";
                return false;
            }
            std::string acl_reason;
            if (!verify_handle_admin_only_write_acl(dir_h.h, true, &acl_reason)) {
                if (reason) {
                    *reason = handle_is_reparse
                        ? "untrusted_reparse_point_ancestor_rejected"
                        : acl_reason;
                }
                return false;
            }
        }
    }
    return true;
}

inline bool verify_pinned_handle_authenticode_offline(HANDLE pinned_handle,
                                                      const std::wstring &path,
                                                      std::string *reason) {
    HMODULE wintrust = GetModuleHandleW(L"wintrust.dll");
    bool loaded_here = false;
    if (wintrust == nullptr) {
        wintrust = LoadLibraryExW(L"wintrust.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        loaded_here = (wintrust != nullptr);
    }
    if (wintrust == nullptr) {
        if (reason) *reason = "wintrust_dll_unavailable";
        return false;
    }

    using WinVerifyTrustFn = LONG(WINAPI *)(HWND, GUID *, LPVOID);
    auto verify_fn = reinterpret_cast<WinVerifyTrustFn>(
        GetProcAddress(wintrust, "WinVerifyTrust"));
    if (verify_fn == nullptr) {
        if (loaded_here) FreeLibrary(wintrust);
        if (reason) *reason = "wintrust_export_missing";
        return false;
    }

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path.c_str();
    file_info.hFile = pinned_handle;
    file_info.pgKnownSubject = nullptr;

    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &file_info;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

    const LONG status = verify_fn(
        static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wtd);

    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)verify_fn(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wtd);

    if (loaded_here) {
        FreeLibrary(wintrust);
    }

    if (status != ERROR_SUCCESS) {
        if (reason) *reason = "authenticode_verification_failed";
        return false;
    }
    return true;
}

inline bool same_file_identity(const BY_HANDLE_FILE_INFORMATION &a,
                               const BY_HANDLE_FILE_INFORMATION &b) noexcept {
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
           a.nFileIndexHigh == b.nFileIndexHigh &&
           a.nFileIndexLow == b.nFileIndexLow &&
           a.nFileSizeHigh == b.nFileSizeHigh &&
           a.nFileSizeLow == b.nFileSizeLow;
}

inline bool module_matches_file_identity(HMODULE mod,
                                         const BY_HANDLE_FILE_INFORMATION &expected) {
    std::vector<wchar_t> mod_path(32768, L'\0');
    const DWORD len = GetModuleFileNameW(
        mod, mod_path.data(), static_cast<DWORD>(mod_path.size()));
    if (len == 0 || len >= mod_path.size()) return false;
    ScopedWinHandle mh(CreateFileW(
        mod_path.data(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (mh.h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION actual{};
    if (!GetFileInformationByHandle(mh.h, &actual)) return false;
    return same_file_identity(expected, actual);
}

inline const wchar_t *driver_dll_basename(DriverDllKind kind) noexcept {
    return kind == DriverDllKind::WinFsp ? L"winfsp-x64.dll" : L"dokan2.dll";
}

inline bool driver_exports_present(HMODULE mod, DriverDllKind kind) {
    if (mod == nullptr) return false;
    if (kind == DriverDllKind::WinFsp) {
        return GetProcAddress(mod, "FspFileSystemCreate") != nullptr &&
               GetProcAddress(mod, "FspFileSystemStartDispatcher") != nullptr;
    }
    return GetProcAddress(mod, "DokanDriverVersion") != nullptr &&
           GetProcAddress(mod, "DokanMain") != nullptr;
}

} // namespace detail

inline std::wstring resolve_driver_dll_path(DriverDllKind kind) {
    if (kind == DriverDllKind::Dokan) {
        wchar_t sys_dir[MAX_PATH + 1]{};
        const UINT n = GetSystemDirectoryW(sys_dir, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            const std::wstring candidate =
                detail::normalize_slashes(std::wstring(sys_dir, n) + L"\\dokan2.dll");
            if (detail::regular_file_exists_no_dir(candidate)) {
                return candidate;
            }
        }
        return {};
    }

    // WinFsp: prefer admin-writable HKLM InstallDir (supports custom install dirs
    // such as D:\WinFsp without ever scanning user PATH), then standard Program Files.
    std::vector<std::wstring> candidates;
    std::wstring reg_dir;
    if (detail::query_hklm_string_value(
            L"SOFTWARE\\WOW6432Node\\WinFsp", L"InstallDir", &reg_dir)) {
        candidates.push_back(detail::normalize_slashes(reg_dir) + L"\\bin\\winfsp-x64.dll");
    }
    if (detail::query_hklm_string_value(
            L"SOFTWARE\\WinFsp", L"InstallDir", &reg_dir)) {
        candidates.push_back(detail::normalize_slashes(reg_dir) + L"\\bin\\winfsp-x64.dll");
    }
    const std::wstring pf86 = detail::get_env_wide(L"ProgramFiles(x86)");
    if (!pf86.empty()) {
        candidates.push_back(detail::normalize_slashes(pf86) + L"\\WinFsp\\bin\\winfsp-x64.dll");
    }
    const std::wstring pf = detail::get_env_wide(L"ProgramFiles");
    if (!pf.empty()) {
        candidates.push_back(detail::normalize_slashes(pf) + L"\\WinFsp\\bin\\winfsp-x64.dll");
    }

    for (const std::wstring &cand : candidates) {
        if (detail::is_absolute_drive_path(cand) &&
            detail::regular_file_exists_no_dir(cand)) {
            return cand;
        }
    }
    return {};
}

inline TrustedDriverDllResult verify_and_load_trusted_driver_dll_at_path(
    const std::wstring &raw_path,
    DriverDllKind kind,
    const TrustedDriverDllOptions &opts = {}) {
    TrustedDriverDllResult out{};
    const std::wstring path = detail::normalize_slashes(raw_path);
    out.resolved_path = path;

    if (path.empty()) {
        out.file_missing = true;
        out.reason = "driver_dll_not_found";
        return out;
    }
    if (!detail::is_absolute_drive_path(path)) {
        out.reason = "driver_dll_path_not_absolute";
        return out;
    }

    const DWORD leaf_attr = GetFileAttributesW(path.c_str());
    if (leaf_attr == INVALID_FILE_ATTRIBUTES) {
        out.file_missing = true;
        out.reason = "driver_dll_not_found";
        return out;
    }
    if ((leaf_attr & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        out.reason = "driver_dll_is_directory";
        return out;
    }
    if ((leaf_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        out.reason = "reparse_point_leaf_rejected";
        return out;
    }

    // Check every ancestor directory of the input path: allow admin-only SxS
    // junctions (such as WinFsp 2.2+'s SYSTEM-owned `WinFsp\bin -> SxS\...\bin`),
    // while strictly rejecting any non-admin/user-writable junction.
    if (!detail::verify_ancestor_dirs_no_reparse_and_acl(
            path, opts.require_admin_acl, true, &out.reason)) {
        return out;
    }

    // Pin the file with FILE_SHARE_READ only (no write/delete share) across
    // final-path resolution, ACL verification, Authenticode verification, and LoadLibraryExW.
    detail::ScopedWinHandle pinned(CreateFileW(
        path.c_str(),
        GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (pinned.h == INVALID_HANDLE_VALUE) {
        out.reason = "driver_dll_pin_open_failed";
        return out;
    }

    BY_HANDLE_FILE_INFORMATION file_info{};
    if (!GetFileInformationByHandle(pinned.h, &file_info) ||
        (file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (file_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        out.reason = "driver_dll_invalid_pinned_file";
        return out;
    }

    // Resolve the canonical physical path of the pinned handle (eliminating
    // any SxS junction) and verify its physical ancestor chain has NO reparse
    // points and (when required) admin-only write ACL.
    std::wstring final_path;
    if (!detail::resolve_final_dos_path(pinned.h, &final_path)) {
        out.reason = "driver_dll_final_path_failed";
        return out;
    }
    out.resolved_path = final_path;
    if (!detail::verify_ancestor_dirs_no_reparse_and_acl(
            final_path, opts.require_admin_acl, false, &out.reason)) {
        return out;
    }

    if (opts.require_admin_acl) {
        if (!detail::verify_handle_admin_only_write_acl(pinned.h, false, &out.reason)) {
            return out;
        }
        out.acl_verified = true;
    }

    if (opts.require_authenticode) {
        if (!detail::verify_pinned_handle_authenticode_offline(
                pinned.h, final_path, &out.reason)) {
            return out;
        }
        out.signature_verified = true;
    }

    if (!opts.load_into_process) {
        out.ok = true;
        out.reason = "verified";
        return out;
    }

    HMODULE existing = GetModuleHandleW(detail::driver_dll_basename(kind));
    if (existing != nullptr) {
        if (!detail::module_matches_file_identity(existing, file_info)) {
            out.reason = "untrusted_module_already_loaded";
            return out;
        }
        if (opts.check_required_export && !detail::driver_exports_present(existing, kind)) {
            out.reason = "required_driver_exports_missing";
            return out;
        }
        out.ok = true;
        out.module = existing;
        out.already_loaded = true;
        out.reason = "verified_already_loaded";
        return out;
    }

    // Load from the resolved physical path using System32-only dependency search
    // (blocks DLL sideloading from the driver's directory). Pinned handle stays
    // open until after load+identity check.
    HMODULE mod = LoadLibraryExW(
        final_path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (mod == nullptr) {
        out.reason = "load_library_failed";
        return out;
    }

    if (!detail::module_matches_file_identity(mod, file_info)) {
        FreeLibrary(mod);
        out.reason = "loaded_module_identity_mismatch";
        return out;
    }

    if (opts.check_required_export && !detail::driver_exports_present(mod, kind)) {
        FreeLibrary(mod);
        out.reason = "required_driver_exports_missing";
        return out;
    }

    out.ok = true;
    out.module = mod;
    out.already_loaded = false;
    out.reason = "verified_and_loaded";
    return out;
}

inline TrustedDriverDllResult verify_and_load_trusted_driver_dll(
    DriverDllKind kind,
    const TrustedDriverDllOptions &opts = {}) {
    const std::wstring path = resolve_driver_dll_path(kind);
    return verify_and_load_trusted_driver_dll_at_path(path, kind, opts);
}

inline bool probe_trusted_winfsp_runtime(bool allow_unsigned = false,
                                         std::string *reason_out = nullptr) {
    TrustedDriverDllOptions opts{};
    opts.require_authenticode = !allow_unsigned;
    opts.require_admin_acl = true;
    opts.load_into_process = false;
    opts.check_required_export = false;
    const TrustedDriverDllResult r =
        verify_and_load_trusted_driver_dll(DriverDllKind::WinFsp, opts);
    if (reason_out != nullptr) *reason_out = r.reason;
    return r.ok;
}

#else

inline std::wstring resolve_driver_dll_path(DriverDllKind) { return {}; }
inline TrustedDriverDllResult verify_and_load_trusted_driver_dll_at_path(
    const std::wstring &, DriverDllKind, const TrustedDriverDllOptions & = {}) {
    TrustedDriverDllResult r{};
    r.reason = "unsupported_platform";
    return r;
}
inline TrustedDriverDllResult verify_and_load_trusted_driver_dll(
    DriverDllKind, const TrustedDriverDllOptions & = {}) {
    TrustedDriverDllResult r{};
    r.reason = "unsupported_platform";
    return r;
}
inline bool probe_trusted_winfsp_runtime(bool = false, std::string * = nullptr) {
    return false;
}

#endif // _WIN32

} // namespace fastfs::security

#endif // FASTFS_TRUSTED_DRIVER_DLL_H
