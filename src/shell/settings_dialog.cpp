#include "settings_dialog.h"
#include "unmount_history_model.h"

#include "../runtime/config/plyfs_config.h"
#include "../runtime/manifest/plugin_manifest.h"
#include "../runtime/security/dokany_crash_guard.h"
#include "../runtime/security/trusted_driver_dll.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <winver.h>

#include <algorithm>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifndef BCM_SETSHIELD
#define BCM_SETSHIELD 0x160C
#endif

namespace fastfs::shell {
namespace {

constexpr WORD kWinFspTargetMaj = 2;
constexpr WORD kWinFspTargetMin = 2;
constexpr WORD kWinFspTargetBld = 26323;
constexpr WORD kWinFspTargetRev = 0;

constexpr WORD kDokanTargetMaj = 2;
constexpr WORD kDokanTargetMin = 3;
constexpr WORD kDokanTargetBld = 1;
constexpr WORD kDokanTargetRev = 1000;

std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string wide_to_utf8(const std::wstring &ws) {
    if (ws.empty()) return {};
    const int n = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

bool ends_with_ci(const std::wstring &s, const wchar_t *suffix) {
    const size_t slen = wcslen(suffix);
    if (s.size() < slen) return false;
    const size_t off = s.size() - slen;
    for (size_t i = 0; i < slen; ++i) {
        if (std::towlower(s[off + i]) != std::towlower(suffix[i])) return false;
    }
    return true;
}

int compare_ver4(WORD a1, WORD a2, WORD a3, WORD a4,
                 WORD b1, WORD b2, WORD b3, WORD b4) noexcept {
    if (a1 != b1) return a1 < b1 ? -1 : 1;
    if (a2 != b2) return a2 < b2 ? -1 : 1;
    if (a3 != b3) return a3 < b3 ? -1 : 1;
    if (a4 != b4) return a4 < b4 ? -1 : 1;
    return 0;
}

bool read_file_version4(const std::wstring &path,
                        WORD *maj, WORD *min, WORD *bld, WORD *rev) {
    DWORD dummy = 0;
    const DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (sz == 0) return false;
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return false;
    VS_FIXEDFILEINFO *ffi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID *>(&ffi), &len) ||
        ffi == nullptr || len < sizeof(VS_FIXEDFILEINFO)) {
        return false;
    }
    if (maj) *maj = HIWORD(ffi->dwFileVersionMS);
    if (min) *min = LOWORD(ffi->dwFileVersionMS);
    if (bld) *bld = HIWORD(ffi->dwFileVersionLS);
    if (rev) *rev = LOWORD(ffi->dwFileVersionLS);
    return true;
}

bool is_process_elevated() noexcept {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD cb = sizeof(elev);
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elev, cb, &cb);
    CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
}

bool is_projfs_ready_local() noexcept {
    wchar_t sys[MAX_PATH + 1]{};
    const UINT n = GetSystemDirectoryW(sys, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    const std::wstring base(sys, n);
    if (GetFileAttributesW((base + L"\\ProjectedFSLib.dll").c_str()) == INVALID_FILE_ATTRIBUTES)
        return false;
    if (GetFileAttributesW((base + L"\\drivers\\prjflt.sys").c_str()) == INVALID_FILE_ATTRIBUTES)
        return false;
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\prjflt",
                      0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD start_val = 0;
    DWORD cb = sizeof(start_val);
    DWORD type = 0;
    const LONG rc = RegQueryValueExW(key, L"Start", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(&start_val), &cb);
    RegCloseKey(key);
    if (rc == ERROR_SUCCESS && type == REG_DWORD && start_val == 4) {
        return false;
    }
    return true;
}

void query_dokan_service_state(bool *disabled_out, bool *running_out) noexcept {
    if (disabled_out) *disabled_out = false;
    if (running_out) *running_out = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, L"dokan2", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (svc) {
        SERVICE_STATUS_PROCESS st{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<BYTE *>(&st), sizeof(st), &needed)) {
            if (running_out) *running_out = (st.dwCurrentState == SERVICE_RUNNING);
        }
        DWORD cfg_bytes = 0;
        QueryServiceConfigW(svc, nullptr, 0, &cfg_bytes);
        if (cfg_bytes > 0 && cfg_bytes < 65536) {
            std::vector<BYTE> buf(cfg_bytes);
            auto *cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(buf.data());
            if (QueryServiceConfigW(svc, cfg, cfg_bytes, &cfg_bytes)) {
                if (disabled_out) *disabled_out = (cfg->dwStartType == SERVICE_DISABLED);
            }
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

bool pick_cache_folder(HWND owner, bool zh, std::wstring *out_dir) {
    if (out_dir) out_dir->clear();
    bool ok = false;
    IFileOpenDialog *dialog = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_PPV_ARGS(&dialog))) && dialog) {
        DWORD opts = 0;
        if (SUCCEEDED(dialog->GetOptions(&opts))) {
            dialog->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        }
        dialog->SetTitle(zh ? L"\u9009\u62e9\u78c1\u76d8\u7f13\u5b58\u76ee\u5f55"
                            : L"Choose Disk Cache Directory");
        if (SUCCEEDED(dialog->Show(owner))) {
            IShellItem *item = nullptr;
            if (SUCCEEDED(dialog->GetResult(&item)) && item) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    if (out_dir) *out_dir = path;
                    ok = out_dir && !out_dir->empty();
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dialog->Release();
    }
    return ok;
}

// Control IDs for native Win32 Settings Window
enum ControlId : int {
    IDC_LBL_WINFSP_VAL = 1001,
    IDC_LBL_DOKAN_VAL  = 1002,
    IDC_LBL_PROJFS_VAL = 1003,
    IDC_CMB_FRONTEND   = 1004,
    IDC_BTN_REFRESH    = 1005,
    IDC_BTN_DOCTOR     = 1006,
    IDC_BTN_CLEAR_Q    = 1007,

    IDC_CMB_PROFILE    = 1101,
    IDC_EDT_TTL        = 1102,
    IDC_EDT_BLOCK_MB   = 1103,
    IDC_EDT_CACHE_DIR  = 1104,
    IDC_BTN_BROWSE_DIR = 1105,
    IDC_EDT_CACHE_MB   = 1106,

    IDC_CHK_UNSIGNED   = 1201,

    IDC_CMB_UPD_MODE   = 1221,
    IDC_CMB_UPD_CHAN   = 1222,
    IDC_BTN_CHECK_UPD  = 1223,

    IDC_LST_HISTORY    = 1251,
    IDC_LBL_HIST_STAT  = 1252,
    IDC_BTN_HIST_REF   = 1253,
    IDC_BTN_HIST_RMNT  = 1254,
    IDC_BTN_HIST_SLVG  = 1255,

    IDC_BTN_RESET      = 1301,
    IDC_BTN_OPEN_DIR   = 1302,
    IDC_BTN_SAVE_USER  = 1303,
    IDC_BTN_SAVE_SYS   = 1304,
    IDC_BTN_CLOSE      = 1305,
};

struct SettingsDialogState final {
    std::wstring product_dir;
    bool zh = false;
    bool elevated = false;
    int dpi = 96;
    HFONT font = nullptr;
    HFONT font_bold = nullptr;
    bool suppress_profile_sync = false;
    plyfs::config::PlyfsConfig system_cfg;
    plyfs::config::PlyfsConfig working_cfg;
    std::vector<std::string> frontend_values;
    std::vector<UnmountHistoryEntry> history_entries;

    int S(int px) const noexcept {
        return MulDiv(px, dpi, 96);
    }

    HWND ctrl(HWND hwnd, int id) const noexcept {
        return GetDlgItem(hwnd, id);
    }

    std::wstring get_text(HWND hwnd, int id) const {
        HWND c = ctrl(hwnd, id);
        if (!c) return {};
        const int len = GetWindowTextLengthW(c);
        if (len <= 0) return {};
        std::wstring s(static_cast<size_t>(len) + 1, L'\0');
        const int got = GetWindowTextW(c, s.data(), len + 1);
        s.resize(got > 0 ? static_cast<size_t>(got) : 0);
        return s;
    }

    void refresh_driver_labels(HWND hwnd) {
        const auto d = probe_settings_driver_summary();
        std::wstring wf_txt;
        if (!d.winfsp_installed) {
            wf_txt = zh ? L"\u672a\u5b89\u88c5\uff08\u63a8\u8350\uff1awinget install WinFsp.WinFsp\uff09"
                        : L"Not installed (recommended: winget install WinFsp.WinFsp)";
        } else if (d.winfsp_trusted) {
            wf_txt = (zh ? L"\u5df2\u5c31\u7eea (v" : L"Ready (v") + d.winfsp_version +
                     (zh ? L"\uff0c\u7b7e\u540d\u6709\u6548" : L", signed");
            if (d.winfsp_update_available) {
                wf_txt += zh ? L"\uff0c\u53ef\u66f4\u65b0\u81f3 2.2.26323"
                             : L", update 2.2.26323 available";
            }
            wf_txt += L")";
        } else {
            wf_txt = (zh ? L"\u5df2\u5b89\u88c5 (v" : L"Installed (v") + d.winfsp_version +
                     (zh ? L"\uff0c\u672a\u901a\u8fc7\u670d\u52a1\u4fa7\u7b7e\u540d/ACL \u6821\u9a8c)"
                         : L", failed service signature/ACL trust check)");
        }
        SetWindowTextW(ctrl(hwnd, IDC_LBL_WINFSP_VAL), wf_txt.c_str());

        std::wstring dk_txt;
        if (!d.dokan_installed) {
            dk_txt = zh ? L"\u672a\u5b89\u88c5\uff08\u53ef\u9009\u5907\u9009\u5f15\u64ce\uff09"
                        : L"Not installed (optional secondary engine)";
        } else if (d.dokan_quarantined) {
            dk_txt = (zh ? L"\u5df2\u89e6\u53d1\u84dd\u5c4f\u7194\u65ad (v"
                         : L"Quarantined after unclean reboot (v") +
                     d.dokan_version + L")";
        } else if (d.dokan_service_disabled) {
            dk_txt = (zh ? L"\u5df2\u5b89\u88c5 (v" : L"Installed (v") + d.dokan_version +
                     (zh ? L"\uff0c\u670d\u52a1\u5df2\u7981\u7528" : L", service disabled");
            if (d.dokan_update_available) {
                dk_txt += zh ? L"\uff0c\u53ef\u66f4\u65b0\u81f3 2.3.1.1000"
                             : L", update 2.3.1.1000 available";
            }
            dk_txt += L")";
        } else if (d.dokan_service_running) {
            dk_txt = (zh ? L"\u5df2\u5c31\u7eea (v" : L"Ready (v") + d.dokan_version;
            if (d.dokan_update_available) {
                dk_txt += zh ? L"\uff0c\u53ef\u66f4\u65b0\u81f3 2.3.1.1000"
                             : L", update 2.3.1.1000 available";
            }
            dk_txt += L")";
        } else {
            dk_txt = (zh ? L"\u5df2\u5b89\u88c5 (v" : L"Installed (v") + d.dokan_version +
                     (zh ? L"\uff0c\u670d\u52a1\u672a\u8fd0\u884c)" : L", service stopped)");
        }
        SetWindowTextW(ctrl(hwnd, IDC_LBL_DOKAN_VAL), dk_txt.c_str());

        const wchar_t *pf_txt = d.projfs_ready
            ? (zh ? L"\u5df2\u5f00\u542f\uff08\u7cfb\u7edf\u5185\u7f6e\u515c\u5e95 / \u6280\u672f\u9a8c\u8bc1\uff09"
                  : L"Enabled (built-in fallback / technical validation)")
            : (zh ? L"\u672a\u5f00\u542f\uff08\u53ef\u9009\uff09" : L"Not enabled (optional)");
        SetWindowTextW(ctrl(hwnd, IDC_LBL_PROJFS_VAL), pf_txt);

        EnableWindow(ctrl(hwnd, IDC_BTN_CLEAR_Q), d.dokan_quarantined ? TRUE : FALSE);
    }

    void populate_controls_from_cfg(HWND hwnd, const plyfs::config::PlyfsConfig &cfg) {
        suppress_profile_sync = true;
        int fe_idx = 0;
        for (size_t i = 0; i < frontend_values.size(); ++i) {
            if (frontend_values[i] == cfg.default_frontend) {
                fe_idx = static_cast<int>(i);
                break;
            }
        }
        SendMessageW(ctrl(hwnd, IDC_CMB_FRONTEND), CB_SETCURSEL, fe_idx, 0);

        int prof_idx = 1; // Balanced
        if (cfg.memory_profile == plyfs::config::MemoryProfile::Low) prof_idx = 0;
        else if (cfg.memory_profile == plyfs::config::MemoryProfile::Performance) prof_idx = 2;
        SendMessageW(ctrl(hwnd, IDC_CMB_PROFILE), CB_SETCURSEL, prof_idx, 0);

        SetWindowTextW(ctrl(hwnd, IDC_EDT_TTL), std::to_wstring(cfg.idle_ttl_sec).c_str());
        SetWindowTextW(ctrl(hwnd, IDC_EDT_BLOCK_MB),
                       std::to_wstring(cfg.dwarfs_block_cache_mb).c_str());
        SetWindowTextW(ctrl(hwnd, IDC_EDT_CACHE_DIR),
                       utf8_to_wide(cfg.disk_cache_dir).c_str());
        SetWindowTextW(ctrl(hwnd, IDC_EDT_CACHE_MB),
                       cfg.has_disk_cache_budget_mb
                           ? std::to_wstring(cfg.disk_cache_budget_mb).c_str()
                           : L"");
        SendMessageW(ctrl(hwnd, IDC_CHK_UNSIGNED), BM_SETCHECK,
                     cfg.allow_unsigned_driver_dll ? BST_CHECKED : BST_UNCHECKED, 0);
        int upd_mode_idx = 0; // notify
        if (cfg.update_mode == "auto") upd_mode_idx = 1;
        else if (cfg.update_mode == "off") upd_mode_idx = 2;
        SendMessageW(ctrl(hwnd, IDC_CMB_UPD_MODE), CB_SETCURSEL, upd_mode_idx, 0);
        int upd_chan_idx = (cfg.update_channel == "beta") ? 1 : 0;
        SendMessageW(ctrl(hwnd, IDC_CMB_UPD_CHAN), CB_SETCURSEL, upd_chan_idx, 0);
        suppress_profile_sync = false;
    }

    bool collect_cfg_from_controls(HWND hwnd,
                                   bool for_system,
                                   plyfs::config::PlyfsConfig *out,
                                   std::wstring *err_msg) {
        plyfs::config::PlyfsConfig cfg = working_cfg;
        const int fe_idx = static_cast<int>(
            SendMessageW(ctrl(hwnd, IDC_CMB_FRONTEND), CB_GETCURSEL, 0, 0));
        if (fe_idx >= 0 && static_cast<size_t>(fe_idx) < frontend_values.size()) {
            cfg.default_frontend = frontend_values[static_cast<size_t>(fe_idx)];
        } else {
            cfg.default_frontend = "auto";
        }

        const int prof_idx = static_cast<int>(
            SendMessageW(ctrl(hwnd, IDC_CMB_PROFILE), CB_GETCURSEL, 0, 0));
        switch (prof_idx) {
        case 0: cfg.memory_profile = plyfs::config::MemoryProfile::Low; break;
        case 2: cfg.memory_profile = plyfs::config::MemoryProfile::Performance; break;
        default: cfg.memory_profile = plyfs::config::MemoryProfile::Balanced; break;
        }

        std::string key_err;
        const std::string ttl_s = wide_to_utf8(get_text(hwnd, IDC_EDT_TTL));
        if (!plyfs::config::set_config_key_value("idle_ttl_sec", ttl_s, &cfg, false, &key_err)) {
            if (err_msg) *err_msg = utf8_to_wide(key_err);
            return false;
        }
        const std::string blk_s = wide_to_utf8(get_text(hwnd, IDC_EDT_BLOCK_MB));
        if (!plyfs::config::set_config_key_value("dwarfs_block_cache_mb", blk_s, &cfg, false, &key_err)) {
            if (err_msg) *err_msg = utf8_to_wide(key_err);
            return false;
        }
        cfg.disk_cache_dir = wide_to_utf8(get_text(hwnd, IDC_EDT_CACHE_DIR));
        const std::string bud_s = wide_to_utf8(get_text(hwnd, IDC_EDT_CACHE_MB));
        if (!plyfs::config::set_config_key_value("disk_cache_budget_mb", bud_s, &cfg, false, &key_err)) {
            if (err_msg) *err_msg = utf8_to_wide(key_err);
            return false;
        }
        const bool chk_unsigned =
            SendMessageW(ctrl(hwnd, IDC_CHK_UNSIGNED), BM_GETCHECK, 0, 0) == BST_CHECKED;
        cfg.allow_unsigned_driver_dll = for_system ? chk_unsigned : false;
        const int upd_mode_idx = static_cast<int>(
            SendMessageW(ctrl(hwnd, IDC_CMB_UPD_MODE), CB_GETCURSEL, 0, 0));
        switch (upd_mode_idx) {
        case 1: cfg.update_mode = "auto"; break;
        case 2: cfg.update_mode = "off"; break;
        default: cfg.update_mode = "notify"; break;
        }
        const int upd_chan_idx = static_cast<int>(
            SendMessageW(ctrl(hwnd, IDC_CMB_UPD_CHAN), CB_GETCURSEL, 0, 0));
        cfg.update_channel = (upd_chan_idx == 1) ? "beta" : "stable";
        if (out) *out = cfg;
        return true;
    }

    void on_profile_changed(HWND hwnd) {
        if (suppress_profile_sync) return;
        const int prof_idx = static_cast<int>(
            SendMessageW(ctrl(hwnd, IDC_CMB_PROFILE), CB_GETCURSEL, 0, 0));
        auto prof = plyfs::config::MemoryProfile::Balanced;
        if (prof_idx == 0) prof = plyfs::config::MemoryProfile::Low;
        else if (prof_idx == 2) prof = plyfs::config::MemoryProfile::Performance;
        plyfs::config::PlyfsConfig tmp = working_cfg;
        plyfs::config::apply_memory_profile_defaults(prof, &tmp);
        SetWindowTextW(ctrl(hwnd, IDC_EDT_TTL), std::to_wstring(tmp.idle_ttl_sec).c_str());
        SetWindowTextW(ctrl(hwnd, IDC_EDT_BLOCK_MB),
                       std::to_wstring(tmp.dwarfs_block_cache_mb).c_str());
    }

    void on_save_user(HWND hwnd) {
        plyfs::config::PlyfsConfig cfg;
        std::wstring err;
        if (!collect_cfg_from_controls(hwnd, false, &cfg, &err)) {
            MessageBoxW(hwnd, err.c_str(), L"PlyFS", MB_OK | MB_ICONWARNING);
            return;
        }
        const bool want_unsigned =
            SendMessageW(ctrl(hwnd, IDC_CHK_UNSIGNED), BM_GETCHECK, 0, 0) == BST_CHECKED;
        const std::string path = plyfs::config::resolve_user_config_path();
        std::string save_err;
        if (!plyfs::config::save_config_file(path, cfg, &save_err)) {
            MessageBoxW(hwnd, utf8_to_wide(save_err).c_str(), L"PlyFS", MB_OK | MB_ICONERROR);
            return;
        }
        working_cfg = cfg;
        std::wstring msg = (zh ? L"\u5df2\u4fdd\u5b58\u7528\u6237\u914d\u7f6e\u5230\uff1a\n"
                               : L"Saved user configuration to:\n") +
                           utf8_to_wide(path);
        if (want_unsigned && !system_cfg.allow_unsigned_driver_dll) {
            msg += zh
                ? L"\n\n\u6ce8\u610f\uff1a\u201c\u5141\u8bb8\u672a\u7b7e\u540d\u9a71\u52a8 DLL\u201d\u4ec5\u5bf9\u7cfb\u7edf\u7ea7\u914d\u7f6e\u751f\u6548\uff0c\u8bf7\u70b9\u51fb\u201c\u5e94\u7528\u5230\u7cfb\u7edf\u914d\u7f6e\u201d\u3002"
                : L"\n\nNote: 'Allow unsigned driver DLL' only takes effect in system config; click 'Apply to System Config'.";
        }
        if (cfg.update_mode == "auto" && system_cfg.update_mode != "auto") {
            msg += zh
                ? L"\n\n\u63d0\u793a\uff1a\u65e0 UAC \u540e\u53f0\u81ea\u52a8\u66f4\u65b0\u9700\u8981\u5199\u5165\u7cfb\u7edf\u7ea7\u914d\u7f6e\uff0c\u8bf7\u70b9\u51fb\u201c\u5e94\u7528\u5230\u7cfb\u7edf\u914d\u7f6e\u201d\u4ee5\u751f\u6548\u3002"
                : L"\n\nNote: Silent background auto-update without UAC reads system config; click 'Apply to System' to enable.";
        }
        MessageBoxW(hwnd, msg.c_str(), L"PlyFS", MB_OK | MB_ICONINFORMATION);
    }

    void finish_system_save_ui(HWND hwnd,
                               const plyfs::config::PlyfsConfig &cfg,
                               const std::string &sys_path) {
        system_cfg = cfg;
        working_cfg = cfg;
        const std::string user_path = plyfs::config::resolve_user_config_path();
        const std::wstring w_user_path = utf8_to_wide(user_path);
        const bool user_cfg_exists =
            !w_user_path.empty() &&
            GetFileAttributesW(w_user_path.c_str()) != INVALID_FILE_ATTRIBUTES;
        if (user_cfg_exists) {
            const std::wstring prompt =
                (zh ? L"\u5df2\u5e94\u7528\u5230\u7cfb\u7edf/\u670d\u52a1\u914d\u7f6e\uff1a\n"
                    : L"Applied to system/service configuration:\n") +
                utf8_to_wide(sys_path) +
                (zh ? L"\n\n\u68c0\u6d4b\u5230\u5f53\u524d\u7528\u6237\u5b58\u5728\u72ec\u7acb\u914d\u7f6e\u6587\u4ef6\uff08"
                    : L"\n\nA per-user config file also exists (") +
                w_user_path +
                (zh ? L"\uff09\uff0c\u666e\u901a\u7528\u6237\u6a21\u5f0f\u4e0b\u7528\u6237\u914d\u7f6e\u4f1a\u4f18\u5148\u8986\u76d6\u7cfb\u7edf\u914d\u7f6e\uff08\u672a\u7b7e\u540d\u9a71\u52a8\u5f00\u5173\u9664\u5916\uff09\u3002\n\n\u662f\u5426\u540c\u65f6\u540c\u6b65\u66f4\u65b0\u5f53\u524d\u7528\u6237\u914d\u7f6e\uff1f"
                    : L"), which overrides system settings in user mode (except the unsigned driver switch).\n\nSync these settings to your user config as well?");
            if (MessageBoxW(hwnd, prompt.c_str(), L"PlyFS", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                plyfs::config::PlyfsConfig user_cfg = cfg;
                user_cfg.allow_unsigned_driver_dll = false;
                std::string uerr;
                if (!plyfs::config::save_config_file(user_path, user_cfg, &uerr)) {
                    MessageBoxW(hwnd, utf8_to_wide(uerr).c_str(), L"PlyFS", MB_OK | MB_ICONERROR);
                }
            }
            return;
        }
        const std::wstring msg =
            (zh ? L"\u5df2\u5e94\u7528\u5230\u7cfb\u7edf/\u670d\u52a1\u914d\u7f6e\uff1a\n"
                : L"Applied to system/service configuration:\n") +
            utf8_to_wide(sys_path);
        MessageBoxW(hwnd, msg.c_str(), L"PlyFS", MB_OK | MB_ICONINFORMATION);
    }

    void on_save_system(HWND hwnd) {
        plyfs::config::PlyfsConfig cfg;
        std::wstring err;
        if (!collect_cfg_from_controls(hwnd, true, &cfg, &err)) {
            MessageBoxW(hwnd, err.c_str(), L"PlyFS", MB_OK | MB_ICONWARNING);
            return;
        }
        const std::string sys_path = plyfs::config::resolve_system_config_path();
        if (elevated) {
            std::string save_err;
            if (!plyfs::config::save_config_file(sys_path, cfg, &save_err)) {
                MessageBoxW(hwnd, utf8_to_wide(save_err).c_str(), L"PlyFS", MB_OK | MB_ICONERROR);
                return;
            }
            finish_system_save_ui(hwnd, cfg, sys_path);
            return;
        }

        // Write validated temp file and invoke elevated self with --apply-system-config
        wchar_t tmp_dir[MAX_PATH + 1]{};
        if (GetTempPathW(MAX_PATH, tmp_dir) == 0) return;
        const std::wstring tmp_file = std::wstring(tmp_dir) +
            L"plyfs-syscfg-" + std::to_wstring(GetCurrentProcessId()) +
            L"-" + std::to_wstring(GetTickCount64()) + L".toml";
        std::string tmp_err;
        if (!plyfs::config::save_config_file(wide_to_utf8(tmp_file), cfg, &tmp_err)) {
            MessageBoxW(hwnd, utf8_to_wide(tmp_err).c_str(), L"PlyFS", MB_OK | MB_ICONERROR);
            return;
        }
        wchar_t self_exe[32768]{};
        const DWORD n = GetModuleFileNameW(nullptr, self_exe, static_cast<DWORD>(std::size(self_exe)));
        if (n == 0 || n >= std::size(self_exe)) {
            DeleteFileW(tmp_file.c_str());
            return;
        }
        const std::wstring params = L"--apply-system-config \"" + tmp_file + L"\"";
        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = hwnd;
        sei.lpVerb = L"runas";
        sei.lpFile = self_exe;
        sei.lpParameters = params.c_str();
        sei.nShow = SW_HIDE;
        if (!ShellExecuteExW(&sei)) {
            DeleteFileW(tmp_file.c_str());
            return;
        }
        if (sei.hProcess) {
            WaitForSingleObject(sei.hProcess, 30000);
            DWORD rc = 1;
            GetExitCodeProcess(sei.hProcess, &rc);
            CloseHandle(sei.hProcess);
            DeleteFileW(tmp_file.c_str());
            if (rc == 0) {
                finish_system_save_ui(hwnd, cfg, sys_path);
            } else {
                MessageBoxW(
                    hwnd,
                    zh ? L"\u5199\u5165\u7cfb\u7edf\u914d\u7f6e\u5931\u8d25\u3002"
                       : L"Failed to apply system configuration.",
                    L"PlyFS", MB_OK | MB_ICONERROR);
            }
        }
    }

    void on_run_doctor(HWND hwnd) {
        const std::wstring exe = product_dir + L"\\plyfs.exe";
        const std::wstring params =
            L"/c \"chcp 65001 >nul && \"" + exe + L"\" doctor && echo. && pause\"";
        ShellExecuteW(hwnd, L"open", L"cmd.exe", params.c_str(), product_dir.c_str(), SW_SHOWNORMAL);
    }

    void on_check_update(HWND hwnd) {
        const std::wstring exe = product_dir + L"\\plyfs.exe";
        const std::wstring params =
            L"/c \"chcp 65001 >nul && \"" + exe + L"\" update --check && echo. && pause\"";
        ShellExecuteW(hwnd, L"open", L"cmd.exe", params.c_str(), product_dir.c_str(), SW_SHOWNORMAL);
    }

    void on_open_config_dir(HWND hwnd) {
        const std::string p = plyfs::config::resolve_user_config_path();
        if (p.empty()) return;
        std::wstring dir = utf8_to_wide(p);
        const size_t slash = dir.find_last_of(L"\\/");
        if (slash != std::wstring::npos) dir.resize(slash);
        CreateDirectoryW(dir.c_str(), nullptr);
        ShellExecuteW(hwnd, L"explore", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }

    static std::filesystem::path resolve_unmount_history_path() {
        wchar_t buf[MAX_PATH]{};
        const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            return std::filesystem::path(std::wstring(buf, n)) / L"PlyFS" / L"unmount-history.jsonl";
        }
        return {};
    }

    static std::string wide_to_utf8_local(const std::wstring &w) {
        if (w.empty()) return {};
        const int need = WideCharToMultiByte(
            CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
        if (need <= 0) return {};
        std::string out(static_cast<size_t>(need), '\0');
        WideCharToMultiByte(
            CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), need, nullptr, nullptr);
        return out;
    }

    void refresh_unmount_history(HWND hwnd) {
        history_entries = load_unmount_history_file(resolve_unmount_history_path(), 100);
        HWND lb = ctrl(hwnd, IDC_LST_HISTORY);
        if (lb) {
            SendMessageW(lb, LB_RESETCONTENT, 0, 0);
            for (const auto &entry : history_entries) {
                const std::wstring row = utf8_to_wide(format_history_row_summary(entry));
                SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(row.c_str()));
            }
            if (!history_entries.empty()) {
                SendMessageW(lb, LB_SETCURSEL, 0, 0);
            }
        }
        HWND stat = ctrl(hwnd, IDC_LBL_HIST_STAT);
        if (stat) {
            std::wstring msg;
            if (history_entries.empty()) {
                msg = zh ? L"\u6682\u65e0\u5378\u8f7d\u5386\u53f2\u8bb0\u5f55"
                         : L"No unmount history found.";
            } else {
                msg = zh ? (L"\u5171 " + std::to_wstring(history_entries.size()) + L" \u6761\u8bb0\u5f55\uff08\u6700\u65b0\u5728\u524d\uff09")
                         : (std::to_wstring(history_entries.size()) + L" entries (newest first)");
            }
            SetWindowTextW(stat, msg.c_str());
        }
    }

    const UnmountHistoryEntry *selected_history_entry(HWND hwnd) const {
        HWND lb = ctrl(hwnd, IDC_LST_HISTORY);
        if (!lb) return nullptr;
        const LRESULT sel = SendMessageW(lb, LB_GETCURSEL, 0, 0);
        if (sel == LB_ERR || sel < 0 || static_cast<size_t>(sel) >= history_entries.size()) {
            return nullptr;
        }
        return &history_entries[static_cast<size_t>(sel)];
    }

    void on_history_remount(HWND hwnd) {
        const auto *entry = selected_history_entry(hwnd);
        if (!entry) {
            MessageBoxW(hwnd,
                        zh ? L"\u8bf7\u5148\u9009\u62e9\u4e00\u6761\u5378\u8f7d\u8bb0\u5f55\u3002"
                           : L"Please select an unmount history entry first.",
                        L"PlyFS", MB_OK | MB_ICONINFORMATION);
            return;
        }
        const std::string cmd = build_remount_command(*entry);
        if (cmd.empty()) {
            MessageBoxW(hwnd,
                        zh ? L"\u8be5\u8bb0\u5f55\u7f3a\u5c11\u53ef\u7528\u7684\u91cd\u6302\u547d\u4ee4\u3002"
                           : L"This entry does not have a remount command.",
                        L"PlyFS", MB_OK | MB_ICONWARNING);
            return;
        }
        const std::wstring params =
            L"/c \"chcp 65001 >nul && " + utf8_to_wide(cmd) + L" && echo. && pause\"";
        ShellExecuteW(hwnd, L"open", L"cmd.exe", params.c_str(),
                      product_dir.empty() ? nullptr : product_dir.c_str(), SW_SHOWNORMAL);
    }

    void on_history_salvage(HWND hwnd) {
        const auto *entry = selected_history_entry(hwnd);
        if (!entry) {
            MessageBoxW(hwnd,
                        zh ? L"\u8bf7\u5148\u9009\u62e9\u4e00\u6761\u5378\u8f7d\u8bb0\u5f55\u3002"
                           : L"Please select an unmount history entry first.",
                        L"PlyFS", MB_OK | MB_ICONINFORMATION);
            return;
        }
        if (entry->cow_path.empty()) {
            MessageBoxW(hwnd,
                        zh ? L"\u8be5\u8bb0\u5f55\u6ca1\u6709\u53ef\u5bfc\u51fa\u7684 overlay / cow \u8def\u5f84\u3002"
                           : L"This entry has no overlay/cow path to salvage.",
                        L"PlyFS", MB_OK | MB_ICONWARNING);
            return;
        }
        std::wstring out_dir;
        if (!pick_cache_folder(hwnd, zh, &out_dir) || out_dir.empty()) {
            return;
        }
        const std::wstring plyfs_exe = product_dir + L"\\plyfs.exe";
        const std::wstring rescue_exe = product_dir + L"\\plyfs-rescue.exe";
        const bool use_rescue = (!product_dir.empty() &&
                                 GetFileAttributesW(plyfs_exe.c_str()) == INVALID_FILE_ATTRIBUTES &&
                                 GetFileAttributesW(rescue_exe.c_str()) != INVALID_FILE_ATTRIBUTES);
        const std::string cmd = build_salvage_command(*entry, wide_to_utf8_local(out_dir), use_rescue);
        const std::wstring params =
            L"/c \"chcp 65001 >nul && " + utf8_to_wide(cmd) + L" && echo. && pause\"";
        ShellExecuteW(hwnd, L"open", L"cmd.exe", params.c_str(),
                      product_dir.empty() ? nullptr : product_dir.c_str(), SW_SHOWNORMAL);
    }
};

HWND add_child(HWND parent, const wchar_t *cls, const wchar_t *text,
               DWORD style, DWORD ex_style, int x, int y, int w, int h,
               int id, HFONT font) {
    HWND c = CreateWindowExW(
        ex_style, cls, text, WS_CHILD | WS_VISIBLE | style,
        x, y, w, h, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        GetModuleHandleW(nullptr), nullptr);
    if (c && font) {
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
    return c;
}

LRESULT CALLBACK settings_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto *st = reinterpret_cast<SettingsDialogState *>(
        GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        auto *cs = reinterpret_cast<CREATESTRUCTW *>(lp);
        st = reinterpret_cast<SettingsDialogState *>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        const bool zh = st->zh;
        auto S = [&](int v) { return st->S(v); };

        // Fonts
        LOGFONTW lf{};
        lf.lfHeight = -MulDiv(9, st->dpi, 72);
        lf.lfWeight = FW_NORMAL;
        wcscpy_s(lf.lfFaceName, zh ? L"Microsoft YaHei UI" : L"Segoe UI");
        st->font = CreateFontIndirectW(&lf);
        lf.lfWeight = FW_SEMIBOLD;
        st->font_bold = CreateFontIndirectW(&lf);

        const int pad = S(14);
        const int gw = S(556);
        int y = pad;

        // ---- Group 1: Mount Engine & Drivers ----
        const int g1_h = S(176);
        add_child(hwnd, L"BUTTON",
                  zh ? L"\u6302\u8f7d\u5f15\u64ce\u4e0e\u9a71\u52a8\u72b6\u6001" : L"Mount Engine && Drivers",
                  BS_GROUPBOX, 0, pad, y, gw, g1_h, 0, st->font_bold);
        int iy = y + S(24);
        add_child(hwnd, L"STATIC", L"WinFsp:", 0, 0, pad + S(14), iy, S(86), S(20), 0, st->font_bold);
        add_child(hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, pad + S(104), iy, S(438), S(20), IDC_LBL_WINFSP_VAL, st->font);
        iy += S(24);
        add_child(hwnd, L"STATIC", L"Dokany 2:", 0, 0, pad + S(14), iy, S(86), S(20), 0, st->font_bold);
        add_child(hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, pad + S(104), iy, S(438), S(20), IDC_LBL_DOKAN_VAL, st->font);
        iy += S(24);
        add_child(hwnd, L"STATIC", L"ProjFS:", 0, 0, pad + S(14), iy, S(86), S(20), 0, st->font_bold);
        add_child(hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, pad + S(104), iy, S(438), S(20), IDC_LBL_PROJFS_VAL, st->font);
        iy += S(30);
        add_child(hwnd, L"STATIC",
                  zh ? L"\u9ed8\u8ba4\u6302\u8f7d\u5f15\u64ce\uff1a" : L"Default Frontend:",
                  0, 0, pad + S(14), iy + S(3), S(116), S(20), 0, st->font);
        HWND cmb_fe = add_child(hwnd, L"COMBOBOX", L"",
                                CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                pad + S(134), iy, S(408), S(160), IDC_CMB_FRONTEND, st->font);
        st->frontend_values = {"auto", "winfsp", "dokan", "projfs"};
        SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"\u81ea\u52a8 \u2014 WinFsp > Dokan > ProjFS\uff08\u63a8\u8350\uff09"
               : L"Auto - WinFsp > Dokan > ProjFS (Recommended)"));
        SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"WinFsp\uff08\u63a8\u8350\u96f6\u76d8\u5199\u5165\u4e3b\u5f15\u64ce\uff09"
               : L"WinFsp (Recommended primary zero-write engine)"));
        SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"Dokany 2\uff08\u53ef\u9009\u5907\u9009\u5f15\u64ce\uff09"
               : L"Dokany 2 (Optional secondary engine)"));
        SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"Windows ProjFS\uff08\u514d\u9a71\u515c\u5e95 / \u6280\u672f\u9a8c\u8bc1\uff09"
               : L"Windows ProjFS (Built-in fallback / validation)"));
        {
            const std::wstring plug_dir = st->product_dir.empty()
                ? fastfs::manifest::executable_plugins_directory()
                : (st->product_dir + L"\\plugins");
            fastfs::manifest::PluginManifest pm;
            std::string pm_err;
            if (!plug_dir.empty() && fastfs::manifest::load_plugin_manifest(plug_dir, &pm, &pm_err)) {
                const auto ext_fes = fastfs::manifest::list_external_frontends(pm);
                for (const auto &fe : ext_fes) {
                    st->frontend_values.push_back(fe.frontend);
                    std::wstring label;
                    const std::string &src_label =
                        (zh && !fe.display_name_zh.empty()) ? fe.display_name_zh
                        : (!fe.display_name.empty() ? fe.display_name : fe.frontend);
                    const int wlen = MultiByteToWideChar(
                        CP_UTF8, 0, src_label.data(), static_cast<int>(src_label.size()), nullptr, 0);
                    if (wlen > 0) {
                        label.resize(static_cast<size_t>(wlen));
                        MultiByteToWideChar(
                            CP_UTF8, 0, src_label.data(), static_cast<int>(src_label.size()),
                            label.data(), wlen);
                    } else {
                        label.assign(fe.frontend.begin(), fe.frontend.end());
                    }
                    if (fe.display_name.empty() && fe.display_name_zh.empty()) {
                        label += zh ? L"\uff08\u5916\u90e8\u524d\u7aef\u63d2\u4ef6\uff09" : L" (External frontend plugin)";
                    }
                    SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
                }
            }
        }

        iy += S(34);
        add_child(hwnd, L"BUTTON", zh ? L"\u5237\u65b0\u72b6\u6001" : L"Refresh",
                  BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(14), iy, S(96), S(26), IDC_BTN_REFRESH, st->font);
        add_child(hwnd, L"BUTTON", zh ? L"\u8fd0\u884c\u73af\u5883\u8bca\u65ad (doctor)" : L"Run Doctor",
                  BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(118), iy, S(162), S(26), IDC_BTN_DOCTOR, st->font);
        add_child(hwnd, L"BUTTON", zh ? L"\u89e3\u9664 Dokany \u7194\u65ad" : L"Clear Dokan Quarantine",
                  BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(288), iy, S(172), S(26), IDC_BTN_CLEAR_Q, st->font);

        y += g1_h + S(12);

        // ---- Group 2: Memory & Cache ----
        const int g2_h = S(174);
        add_child(hwnd, L"BUTTON",
                  zh ? L"\u5185\u5b58\u6863\u4f4d\u4e0e\u7f13\u5b58" : L"Memory && Cache",
                  BS_GROUPBOX, 0, pad, y, gw, g2_h, 0, st->font_bold);
        iy = y + S(26);
        add_child(hwnd, L"STATIC", zh ? L"\u5185\u5b58\u6863\u4f4d\uff1a" : L"Memory Profile:",
                  0, 0, pad + S(14), iy + S(3), S(130), S(20), 0, st->font);
        HWND cmb_prof = add_child(hwnd, L"COMBOBOX", L"",
                                  CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                  pad + S(150), iy, S(220), S(120), IDC_CMB_PROFILE, st->font);
        SendMessageW(cmb_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"\u4f4e\u5360\u7528 (Low)" : L"Low"));
        SendMessageW(cmb_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"\u5747\u8861 (Balanced)" : L"Balanced"));
        SendMessageW(cmb_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"\u9ad8\u6027\u80fd (Performance)" : L"Performance"));

        iy += S(32);
        add_child(hwnd, L"STATIC", zh ? L"\u7a7a\u95f2\u6e05\u7406 TTL (\u79d2)\uff1a" : L"Idle Cleanup TTL (sec):",
                  0, 0, pad + S(14), iy + S(3), S(130), S(20), 0, st->font);
        add_child(hwnd, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, WS_EX_CLIENTEDGE,
                  pad + S(150), iy, S(100), S(24), IDC_EDT_TTL, st->font);

        add_child(hwnd, L"STATIC", zh ? L"DwarFS \u5757\u7f13\u5b58 (MiB)\uff1a" : L"DwarFS Block Cache (MiB):",
                  0, 0, pad + S(270), iy + S(3), S(158), S(20), 0, st->font);
        add_child(hwnd, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, WS_EX_CLIENTEDGE,
                  pad + S(434), iy, S(108), S(24), IDC_EDT_BLOCK_MB, st->font);

        iy += S(34);
        add_child(hwnd, L"STATIC", zh ? L"\u78c1\u76d8\u7f13\u5b58\u76ee\u5f55\uff1a" : L"Disk Cache Dir:",
                  0, 0, pad + S(14), iy + S(3), S(130), S(20), 0, st->font);
        add_child(hwnd, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE,
                  pad + S(150), iy, S(310), S(24), IDC_EDT_CACHE_DIR, st->font);
        add_child(hwnd, L"BUTTON", zh ? L"\u6d4f\u89c8..." : L"Browse...",
                  BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(468), iy, S(74), S(24), IDC_BTN_BROWSE_DIR, st->font);

        iy += S(34);
        add_child(hwnd, L"STATIC", zh ? L"\u78c1\u76d8\u7f13\u5b58\u4e0a\u9650 (MiB)\uff1a" : L"Disk Cache Budget (MiB):",
                  0, 0, pad + S(14), iy + S(3), S(130), S(20), 0, st->font);
        add_child(hwnd, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, WS_EX_CLIENTEDGE,
                  pad + S(150), iy, S(100), S(24), IDC_EDT_CACHE_MB, st->font);
        add_child(hwnd, L"STATIC",
                  zh ? L"\uff08\u7559\u7a7a\u4f7f\u7528\u9ed8\u8ba4\u76ee\u5f55\u4e0e\u9ed8\u8ba4\u9884\u7b97\uff09"
                     : L"(Leave blank for default dir/budget)",
                  0, 0, pad + S(262), iy + S(3), S(280), S(20), 0, st->font);

        y += g2_h + S(12);

        // ---- Group 3: Security (System Config Only) ----
        const int g3_h = S(84);
        add_child(hwnd, L"BUTTON",
                  zh ? L"\u670d\u52a1\u5b89\u5168\u7b56\u7565\uff08\u4ec5\u7cfb\u7edf\u7ea7\u914d\u7f6e\u751f\u6548\uff09"
                     : L"Service Security Policy (System Config Only)",
                  BS_GROUPBOX, 0, pad, y, gw, g3_h, 0, st->font_bold);
        add_child(hwnd, L"BUTTON",
                  zh ? L"\u5141\u8bb8\u670d\u52a1\u52a0\u8f7d\u7ba1\u7406\u5458\u53d7\u63a7\u76ee\u5f55\u4e0b\u7684\u672a\u7b7e\u540d\u81ea\u7f16\u8bd1\u9a71\u52a8 DLL"
                     : L"Allow service to load unsigned self-built driver DLLs in admin directories",
                  BS_AUTOCHECKBOX | WS_TABSTOP, 0,
                  pad + S(14), y + S(26), S(528), S(22), IDC_CHK_UNSIGNED, st->font);
        add_child(hwnd, L"STATIC",
                  zh ? L"\u9ed8\u8ba4\u5173\u95ed\uff08\u5f3a\u5236\u79bb\u7ebf Authenticode \u7b7e\u540d\u6821\u9a8c\uff09\u3002\u4ec5\u901a\u8fc7\u4e0b\u65b9\u201c\u5e94\u7528\u5230\u7cfb\u7edf\u914d\u7f6e\u201d\u5199\u5165\u751f\u6548\u3002"
                     : L"Disabled by default (enforces offline Authenticode verification). Applies only via 'Apply to System'.",
                  0, 0, pad + S(14), y + S(52), S(528), S(22), 0, st->font);

        y += g3_h + S(12);

        // ---- Group 3b: Updates ----
        const int g3b_h = S(64);
        add_child(hwnd, L"BUTTON",
                  zh ? L"\u8f6f\u4ef6\u66f4\u65b0\uff08Ed25519 \u7b7e\u540d\u6821\u9a8c\uff09"
                     : L"Software Updates (Ed25519 Verified)",
                  BS_GROUPBOX, 0, pad, y, gw, g3b_h, 0, st->font_bold);
        iy = y + S(26);
        add_child(hwnd, L"STATIC", zh ? L"\u6a21\u5f0f\uff1a" : L"Mode:",
                  0, 0, pad + S(14), iy + S(3), S(44), S(20), 0, st->font);
        HWND cmb_um = add_child(hwnd, L"COMBOBOX", L"",
                                CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                pad + S(60), iy, S(184), S(120), IDC_CMB_UPD_MODE, st->font);
        SendMessageW(cmb_um, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"\u4ec5\u63d0\u9192\uff08\u9ed8\u8ba4\uff09" : L"Notify only (Default)"));
        SendMessageW(cmb_um, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"\u81ea\u52a8\u9759\u9ed8\u66f4\u65b0\uff08\u65e0 UAC\uff09" : L"Auto silent update"));
        SendMessageW(cmb_um, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
            zh ? L"\u5173\u95ed" : L"Off"));

        add_child(hwnd, L"STATIC", zh ? L"\u9891\u9053\uff1a" : L"Channel:",
                  0, 0, pad + S(254), iy + S(3), S(54), S(20), 0, st->font);
        HWND cmb_uc = add_child(hwnd, L"COMBOBOX", L"",
                                CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                pad + S(310), iy, S(102), S(100), IDC_CMB_UPD_CHAN, st->font);
        SendMessageW(cmb_uc, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"stable"));
        SendMessageW(cmb_uc, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"beta"));

        add_child(hwnd, L"BUTTON", zh ? L"\u7acb\u5373\u68c0\u67e5\u66f4\u65b0" : L"Check Now",
                  BS_PUSHBUTTON | WS_TABSTOP, 0,
                  pad + S(422), iy - S(1), S(120), S(26), IDC_BTN_CHECK_UPD, st->font);

        y += g3b_h + S(12);

        // ---- Group 4: Unmount History & One-Click Recovery ----
        const int g4_h = S(178);
        add_child(hwnd, L"BUTTON",
                  zh ? L"\u5378\u8f7d\u5386\u53f2\u4e0e\u4e00\u952e\u91cd\u6302"
                     : L"Unmount History && Recovery",
                  BS_GROUPBOX, 0, pad, y, gw, g4_h, 0, st->font_bold);
        add_child(hwnd, L"LISTBOX", L"",
                  LBS_NOTIFY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP | LBS_NOINTEGRALHEIGHT,
                  WS_EX_CLIENTEDGE,
                  pad + S(14), y + S(24), S(528), S(106), IDC_LST_HISTORY, st->font);
        add_child(hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0,
                  pad + S(14), y + S(140), S(204), S(20), IDC_LBL_HIST_STAT, st->font);
        add_child(hwnd, L"BUTTON", zh ? L"\u5237\u65b0\u5386\u53f2" : L"Refresh",
                  BS_PUSHBUTTON | WS_TABSTOP, 0,
                  pad + S(224), y + S(136), S(86), S(28), IDC_BTN_HIST_REF, st->font);
        add_child(hwnd, L"BUTTON", zh ? L"\u4e00\u952e\u91cd\u6302" : L"Remount",
                  BS_PUSHBUTTON | WS_TABSTOP, 0,
                  pad + S(318), y + S(136), S(104), S(28), IDC_BTN_HIST_RMNT, st->font);
        add_child(hwnd, L"BUTTON", zh ? L"\u514d\u9a71\u52a8\u5bfc\u51fa..." : L"Salvage...",
                  BS_PUSHBUTTON | WS_TABSTOP, 0,
                  pad + S(430), y + S(136), S(112), S(28), IDC_BTN_HIST_SLVG, st->font);

        y += g4_h + S(16);

        // ---- Bottom Action Bar ----
        add_child(hwnd, L"BUTTON", zh ? L"\u6062\u590d\u9ed8\u8ba4" : L"Reset",
                  BS_PUSHBUTTON | WS_TABSTOP, 0, pad, y, S(84), S(30), IDC_BTN_RESET, st->font);
        add_child(hwnd, L"BUTTON", zh ? L"\u6253\u5f00\u914d\u7f6e\u76ee\u5f55" : L"Config Folder",
                  BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(92), y, S(104), S(30), IDC_BTN_OPEN_DIR, st->font);
        add_child(hwnd, L"BUTTON", zh ? L"\u4fdd\u5b58\u7528\u6237\u914d\u7f6e" : L"Save User",
                  BS_DEFPUSHBUTTON | WS_TABSTOP, 0, pad + S(214), y, S(112), S(30), IDC_BTN_SAVE_USER, st->font);
        HWND btn_sys = add_child(hwnd, L"BUTTON",
                                 zh ? L"\u5e94\u7528\u5230\u7cfb\u7edf\u914d\u7f6e" : L"Apply to System",
                                 BS_PUSHBUTTON | WS_TABSTOP, 0,
                                 pad + S(334), y, S(144), S(30), IDC_BTN_SAVE_SYS, st->font);
        if (!st->elevated && btn_sys) {
            SendMessageW(btn_sys, BCM_SETSHIELD, 0, TRUE);
        }
        add_child(hwnd, L"BUTTON", zh ? L"\u5173\u95ed" : L"Close",
                  BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(486), y, S(70), S(30), IDC_BTN_CLOSE, st->font);

        // Load configs & populate
        st->system_cfg = plyfs::config::load_effective_config(true).config;
        st->working_cfg = plyfs::config::load_effective_config(false).config;
        st->working_cfg.allow_unsigned_driver_dll = st->system_cfg.allow_unsigned_driver_dll;
        st->populate_controls_from_cfg(hwnd, st->working_cfg);
        st->refresh_driver_labels(hwnd);
        st->refresh_unmount_history(hwnd);
        return 0;
    }
    case WM_COMMAND: {
        if (!st) break;
        const int id = LOWORD(wp);
        const int code = HIWORD(wp);
        if (id == IDC_CMB_PROFILE && code == CBN_SELCHANGE) {
            st->on_profile_changed(hwnd);
            return 0;
        }
        if (code != BN_CLICKED) break;
        switch (id) {
        case IDC_BTN_REFRESH:
            st->refresh_driver_labels(hwnd);
            return 0;
        case IDC_BTN_DOCTOR:
            st->on_run_doctor(hwnd);
            return 0;
        case IDC_BTN_CHECK_UPD:
            st->on_check_update(hwnd);
            return 0;
        case IDC_BTN_CLEAR_Q:
            clear_user_dokan_quarantine();
            st->refresh_driver_labels(hwnd);
            MessageBoxW(
                hwnd,
                st->zh ? L"\u5df2\u89e3\u9664 Dokany \u84dd\u5c4f\u7194\u65ad\u72b6\u6001\u3002"
                       : L"Cleared Dokany unclean-reboot quarantine state.",
                L"PlyFS", MB_OK | MB_ICONINFORMATION);
            return 0;
        case IDC_BTN_BROWSE_DIR: {
            std::wstring picked;
            if (pick_cache_folder(hwnd, st->zh, &picked)) {
                SetWindowTextW(st->ctrl(hwnd, IDC_EDT_CACHE_DIR), picked.c_str());
            }
            return 0;
        }
        case IDC_BTN_RESET: {
            plyfs::config::PlyfsConfig def;
            plyfs::config::apply_memory_profile_defaults(
                plyfs::config::MemoryProfile::Balanced, &def);
            st->populate_controls_from_cfg(hwnd, def);
            return 0;
        }
        case IDC_BTN_HIST_REF:
            st->refresh_unmount_history(hwnd);
            return 0;
        case IDC_BTN_HIST_RMNT:
            st->on_history_remount(hwnd);
            return 0;
        case IDC_BTN_HIST_SLVG:
            st->on_history_salvage(hwnd);
            return 0;
        case IDC_BTN_OPEN_DIR:
            st->on_open_config_dir(hwnd);
            return 0;
        case IDC_BTN_SAVE_USER:
            st->on_save_user(hwnd);
            return 0;
        case IDC_BTN_SAVE_SYS:
            st->on_save_system(hwnd);
            return 0;
        case IDC_BTN_CLOSE:
        case IDCANCEL:
            DestroyWindow(hwnd);
            return 0;
        default:
            break;
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (st) {
            if (st->font) { DeleteObject(st->font); st->font = nullptr; }
            if (st->font_bold) { DeleteObject(st->font_bold); st->font_bold = nullptr; }
        }
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

std::wstring compute_adjacent_mount_path(const std::wstring &source_path) {
    if (source_path.empty()) return {};
    std::wstring clean = source_path;
    for (wchar_t &c : clean) {
        if (c == L'/') c = L'\\';
    }
    while (clean.size() > 3 && clean.back() == L'\\') {
        clean.pop_back();
    }
    const size_t slash = clean.find_last_of(L'\\');
    if (slash == std::wstring::npos || slash + 1 >= clean.size()) {
        return {};
    }
    const std::wstring parent = clean.substr(0, slash);
    std::wstring name = clean.substr(slash + 1);
    if (name.empty() || name == L"." || name == L"..") return {};

    // Strip known compound archive suffixes first, then single extension.
    static constexpr const wchar_t *kCompoundSuffixes[] = {
        L".tar.zst", L".tar.gz", L".tar.xz", L".tar.bz2", L".tar.lz4",
    };
    bool stripped_compound = false;
    for (const wchar_t *suf : kCompoundSuffixes) {
        if (ends_with_ci(name, suf) && name.size() > wcslen(suf)) {
            name.resize(name.size() - wcslen(suf));
            stripped_compound = true;
            break;
        }
    }
    if (!stripped_compound) {
        const size_t dot = name.find_last_of(L'.');
        if (dot != std::wstring::npos && dot > 0) {
            name.resize(dot);
        }
    }
    while (!name.empty() && (name.back() == L' ' || name.back() == L'.')) {
        name.pop_back();
    }
    if (name.empty()) name = L"mounted";

    const std::wstring prefix = (parent.size() == 2 && parent[1] == L':')
        ? (parent + L"\\")
        : (parent + L"\\");

    const std::wstring base = prefix + name;
    if (GetFileAttributesW(base.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return base;
    }
    for (int i = 1; i <= 99; ++i) {
        const std::wstring cand = (i == 1)
            ? (base + L" (mounted)")
            : (base + L" (mounted " + std::to_wstring(i) + L")");
        if (GetFileAttributesW(cand.c_str()) == INVALID_FILE_ATTRIBUTES) {
            return cand;
        }
    }
    return {};
}

std::wstring resolve_user_dokan_quarantine_path() {
    PWSTR local_app = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local_app)) && local_app) {
        std::wstring out = std::wstring(local_app) + L"\\PlyFS\\dokan-quarantine.json";
        CoTaskMemFree(local_app);
        return out;
    }
    wchar_t buf[4096]{};
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, 4096);
    if (n > 0 && n < 4096) {
        return std::wstring(buf, n) + L"\\PlyFS\\dokan-quarantine.json";
    }
    return {};
}

bool clear_user_dokan_quarantine() {
    const std::wstring qpath = resolve_user_dokan_quarantine_path();
    if (qpath.empty()) return false;
    fastfs::security::clear_dokan_quarantine(std::filesystem::path(qpath));
    std::filesystem::path notice = std::filesystem::path(qpath).parent_path() / "dokan-quarantine-notice.txt";
    std::error_code ec;
    std::filesystem::remove(notice, ec);
    return true;
}

SettingsDriverSummary probe_settings_driver_summary() {
    SettingsDriverSummary out{};

    const std::wstring wf_path =
        fastfs::security::resolve_driver_dll_path(fastfs::security::DriverDllKind::WinFsp);
    if (!wf_path.empty()) {
        out.winfsp_installed = true;
        out.winfsp_trusted = fastfs::security::probe_trusted_winfsp_runtime(false);
        WORD maj = 0, min = 0, bld = 0, rev = 0;
        if (read_file_version4(wf_path, &maj, &min, &bld, &rev)) {
            out.winfsp_version = std::to_wstring(maj) + L"." +
                                 std::to_wstring(min) + L"." +
                                 std::to_wstring(bld);
            out.winfsp_update_available =
                compare_ver4(maj, min, bld, rev,
                             kWinFspTargetMaj, kWinFspTargetMin,
                             kWinFspTargetBld, kWinFspTargetRev) < 0;
        }
    }

    const std::wstring dk_path =
        fastfs::security::resolve_driver_dll_path(fastfs::security::DriverDllKind::Dokan);
    if (!dk_path.empty()) {
        out.dokan_installed = true;
        WORD maj = 0, min = 0, bld = 0, rev = 0;
        if (read_file_version4(dk_path, &maj, &min, &bld, &rev)) {
            out.dokan_version = std::to_wstring(maj) + L"." +
                                std::to_wstring(min) + L"." +
                                std::to_wstring(bld) + L"." +
                                std::to_wstring(rev);
            out.dokan_update_available =
                compare_ver4(maj, min, bld, rev,
                             kDokanTargetMaj, kDokanTargetMin,
                             kDokanTargetBld, kDokanTargetRev) < 0;
        }
        query_dokan_service_state(&out.dokan_service_disabled, &out.dokan_service_running);
    }

    const std::wstring qpath = resolve_user_dokan_quarantine_path();
    if (!qpath.empty()) {
        const auto q = fastfs::security::read_dokan_quarantine(std::filesystem::path(qpath));
        out.dokan_quarantined = q.tripped;
        out.dokan_quarantine_reason = q.reason;
    }

    out.projfs_ready = is_projfs_ready_local();
    return out;
}

bool apply_system_config_from_temp_file(const std::wstring &temp_toml_path,
                                        std::string *error) {
    if (error) error->clear();
    if (temp_toml_path.empty()) {
        if (error) *error = "empty temp config path";
        return false;
    }
    std::ifstream ifs(std::filesystem::path(temp_toml_path), std::ios::binary);
    if (!ifs) {
        if (error) *error = "cannot read temp config file";
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ifs.close();

    plyfs::config::PlyfsConfig cfg;
    plyfs::config::apply_memory_profile_defaults(plyfs::config::MemoryProfile::Balanced, &cfg);
    plyfs::config::parse_config_toml_into(oss.str(), &cfg, nullptr);

    const std::string sys_path = plyfs::config::resolve_system_config_path();
    const bool ok = plyfs::config::save_config_file(sys_path, cfg, error);
    DeleteFileW(temp_toml_path.c_str());
    return ok;
}

int run_settings_dialog(const std::wstring &product_dir, bool zh) {
    // Hide any auto-attached console window if launched directly (e.g. Start Menu shortcut).
    if (HWND con = GetConsoleWindow()) {
        ShowWindow(con, SW_HIDE);
    }

    HRESULT com_hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icc);

    SettingsDialogState st{};
    st.product_dir = product_dir;
    st.zh = zh;
    st.elevated = is_process_elevated();
    HDC hdc = GetDC(nullptr);
    if (hdc) {
        st.dpi = GetDeviceCaps(hdc, LOGPIXELSX);
        ReleaseDC(nullptr, hdc);
    }
    if (st.dpi < 96) st.dpi = 96;

    const wchar_t *kClassName = L"PlyFSSettingsDialogClassV1";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = settings_wnd_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kClassName;
    RegisterClassExW(&wc);

    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT rc{0, 0, st.S(584), st.S(786)};
    AdjustWindowRectEx(&rc, style, FALSE, 0);
    const int win_w = rc.right - rc.left;
    const int win_h = rc.bottom - rc.top;
    const int scr_w = GetSystemMetrics(SM_CXSCREEN);
    const int scr_h = GetSystemMetrics(SM_CYSCREEN);
    const int pos_x = std::max(0, (scr_w - win_w) / 2);
    const int pos_y = std::max(0, (scr_h - win_h) / 2);

    HWND hwnd = CreateWindowExW(
        WS_EX_CONTROLPARENT,
        kClassName,
        zh ? L"PlyFS \u8bbe\u7f6e" : L"PlyFS Settings",
        style,
        pos_x, pos_y, win_w, win_h,
        nullptr, nullptr, GetModuleHandleW(nullptr), &st);
    if (!hwnd) {
        if (SUCCEEDED(com_hr)) CoUninitialize();
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            DestroyWindow(hwnd);
            continue;
        }
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (SUCCEEDED(com_hr)) CoUninitialize();
    return 0;
}

} // namespace fastfs::shell
